package audit_test

import (
	"context"
	"fmt"
	"maps"
	"math/rand"
	"os"
	"slices"
	"sort"
	"strconv"
	"testing"

	"go.opentelemetry.io/otel/attribute"

	"github.com/krateo-platformops/audit"
)

// What the strict omit rule keeps and refuses must not depend on the order in
// which the attributes arrive (the rule has refinements and fallbacks that walk
// the keys in turn): for every event of the counted corpus and of the hostile
// fuzz, the kept keys with their values and the set of refused keys are the
// same under several random permutations of the attribute list (the pure
// cycle of TestEmitPAM_APureCycleOmitsEveryKeyOfIt is one of the events). The rule
// iterates no map in a way that reaches the result, so the attribute order is
// the only order there is.
func TestEmitPAM_TheOmitRuleDoesNotDependOnTheOrderOfTheAttributes(t *testing.T) {
	bases := map[string]audit.Event{"req": requestEvent(), "open": streamEvent(audit.RecordPhaseOpen), "close": closeEvent(), "replay": replayEvent(), "denied": deniedEvent()}
	failed := closeEvent()
	failed.Outcome, failed.StatusCode, failed.TokenAudience = audit.OutcomeFailure, 500, ""
	bases["failed close"] = failed
	fs := faults()
	r := rand.New(rand.NewSource(23))
	var events []audit.Event
	var names []string
	bnames := slices.Sorted(maps.Keys(bases))
	for _, bn := range bnames {
		base := bases[bn]
		for i := range fs {
			for j := i; j < len(fs); j++ {
				ev := base
				fs[i].set(&ev)
				fs[j].set(&ev)
				events, names = append(events, ev), append(names, bn+" + "+fs[i].name+" + "+fs[j].name)
			}
		}
	}
	cyc := deniedEvent()
	cyc.DenialReason, cyc.Subresource, cyc.Duration = audit.DenialReasonPathNotCanonical, "failure", nil
	events, names = append(events, cyc), append(names, "the pure cycle")
	n := 300
	if v, err := strconv.Atoi(os.Getenv("AUDIT_FUZZ_N")); err == nil && v > 0 {
		n = v
	}
	for i := 0; i < n; i++ {
		for _, bn := range bnames {
			base := bases[bn]
			events, names = append(events, fuzzEvent(r, base)), append(names, fmt.Sprintf("fuzz %d on %s", i, bn))
		}
	}
	audit.ResetFixedPointCycles()
	ctx := emitCtx(t)
	shown := 0
	for i, ev := range events {
		wantKept, wantRefused := strictOutcome(ctx, ev, func([]attribute.KeyValue) {})
		for p := 0; p < 6; p++ {
			gotKept, gotRefused := strictOutcome(ctx, ev, func(a []attribute.KeyValue) { r.Shuffle(len(a), func(x, y int) { a[x], a[y] = a[y], a[x] }) })
			if !slices.Equal(wantKept, gotKept) || !slices.Equal(wantRefused, gotRefused) {
				if shown++; shown <= 5 {
					t.Errorf("%s: the result depends on the order of the attributes\n kept    %v\n refused %v\n versus\n kept    %v\n refused %v", names[i], wantKept, wantRefused, gotKept, gotRefused)
				}
				break
			}
		}
	}
	t.Logf("ORDER events=%d permutations_each=6 differing=%d fixed_point_cycles=%d", len(events), shown, audit.FixedPointCycles())
	if shown > 0 {
		t.Errorf("%d events gave a different result under a different attribute order", shown)
	}
}

// strictOutcome runs the strict omit rule on the attributes of ev arranged by
// order, and returns the kept keys with values and the refused keys, sorted.
func strictOutcome(ctx context.Context, ev audit.Event, order func([]attribute.KeyValue)) (kept, refused []string) {
	k, refused := audit.StrictInOrder(ctx, audit.WriterPAM, ev, order)
	for _, kv := range k {
		kept = append(kept, string(kv.Key)+"="+kv.Value.Emit())
	}
	sort.Strings(kept)
	sort.Strings(refused)
	return kept, refused
}
