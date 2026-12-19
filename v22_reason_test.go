package audit_test

import (
	"math/rand"
	"os"
	"slices"
	"strconv"
	"testing"

	"go.opentelemetry.io/otel/attribute"

	"github.com/krateo-platformops/audit"
)

// A denial reason that the strict omit rule leaves out is one the record as
// written forbids: put back beside the keys that were written, it is reported
// by Check, except in a pure cycle (the one place a key is omitted whether or
// not the record as written forbids it; counted and logged). (A reason with a fault of its own is reported too, as a bad value).
// The rule omits a reason when the outcome, the status, the path or
// an object key it needs was itself omitted for a fault, and a reason kept
// beside those would make the output of EmitChecked fail Check. Every
// omission of a reason in the counted faults (pairs and random triples on the
// five bases) and the hostile fuzz is held to it.
func TestEmitPAM_AnOmittedReasonIsForbiddenInTheRecordAsWritten(t *testing.T) {
	bases := map[string]audit.Event{"req": requestEvent(), "open": streamEvent(audit.RecordPhaseOpen), "close": closeEvent(), "replay": replayEvent(), "denied": deniedEvent()}
	order := []string{"close", "denied", "open", "replay", "req"}
	fs := faults()
	r := rand.New(rand.NewSource(41))
	n := 600
	if v, err := strconv.Atoi(os.Getenv("AUDIT_FUZZ_N")); err == nil && v > 0 {
		n = v
	}
	ctx := emitCtx(t)
	var events []audit.Event
	for i := 0; i < n; i++ {
		for _, bn := range order {
			ev := bases[bn]
			for c := 1 + r.Intn(4); c > 0; c-- {
				fs[r.Intn(len(fs))].set(&ev)
			}
			events = append(events, ev, fuzzEvent(r, bases[bn]))
		}
	}
	omitted, kept, cycles := 0, 0, 0
	for i, ev := range events {
		if ev.DenialReason == "" {
			continue
		}
		before := audit.FixedPointCycles()
		written, refused := audit.StrictInOrder(ctx, audit.WriterPAM, ev, func([]attribute.KeyValue) {})
		if !slices.Contains(refused, audit.KeyDenialReason) {
			kept++
			continue
		}
		omitted++
		if audit.FixedPointCycles() != before {
			// A pure cycle omits every key of it, by design, valid in the record as written or not.
			cycles++
			continue
		}
		with := append(slices.Clone(written), attribute.String(audit.KeyDenialReason, ev.DenialReason))
		if !slices.ContainsFunc(audit.Check(audit.WriterPAM, with), func(v audit.Violation) bool { return v.Key == audit.KeyDenialReason }) {
			t.Errorf("event %d: the reason %q is omitted, and Check does not report it in the record as written (%v)", i, ev.DenialReason, written)
		}
	}
	t.Logf("REASONS events=%d reason_omitted=%d (of which in a pure cycle %d) reason_kept=%d", len(events), omitted, cycles, kept)
	if omitted == 0 {
		t.Errorf("the corpus omits no reason, so the test proves nothing")
	}
}
