package audit

import (
	"slices"
	"testing"

	"go.opentelemetry.io/otel/attribute"
)

// The request writer that does not know whether a write was a dry run omits the key and says so
// (v0.34.0); the mark is the request writer's only.
func TestDryRun_UnknownIsMarkedOnTheRequestWriter(t *testing.T) {
	write := Event{Action: "call", Verb: "create", Outcome: OutcomeSuccess, ServerAddress: "h"}
	unknown := write
	unknown.DryRunUnknown = true
	both := unknown
	both.DryRun = true

	a := emitAccess(t, WriterRequest, unknown)
	if _, ok := valOf(a, KeyDryRun); ok {
		t.Errorf("request, unknown: dry_run written")
	}
	if !slices.Contains(incompleteMarkers(a), "dry_run") {
		t.Errorf("request, unknown: no mark: %v", incompleteMarkers(a))
	}
	// Check's answer for any marked key is "incomplete" (a gap the record names), nothing else
	var onKey []Violation
	for _, v := range Check(WriterRequest, a) {
		if v.Key == KeyDryRun || v.Key == KeyIncomplete {
			onKey = append(onKey, v)
		}
	}
	if len(onKey) != 1 || onKey[0] != (Violation{Key: KeyDryRun, Reason: ReasonIncomplete}) {
		t.Errorf("request, unknown: Check says %v, want exactly %s incomplete", onKey, KeyDryRun)
	}
	// a known answer is written, and not marked
	for name, ev := range map[string]Event{"false": write, "true": both} {
		b := emitAccess(t, WriterRequest, ev)
		if v, ok := valOf(b, KeyDryRun); !ok || v.AsBool() != (name == "true") {
			t.Errorf("request, %s: dry_run = %v (%v)", name, v, ok)
		}
		if slices.Contains(incompleteMarkers(b), "dry_run") {
			t.Errorf("request, %s: marked", name)
		}
	}
	// the action writer writes its answer whatever the flag says
	c := emitAccess(t, WriterAction, unknown)
	if _, ok := valOf(c, KeyDryRun); !ok || slices.Contains(incompleteMarkers(c), "dry_run") {
		t.Errorf("action, unknown: the key must be written and no mark (%v)", incompleteMarkers(c))
	}
	// Check: a mark beside the key, and a mark on another writer, are faults; a read needs no key
	bad := append(slices.Clone(a), attribute.Bool(KeyDryRun, false))
	if !hasViolation(Check(WriterRequest, bad), KeyDryRun, ReasonMarkedButPresent) {
		t.Errorf("a mark beside the key is not refused: %v", Check(WriterRequest, bad))
	}
	if !hasViolation(Check(WriterAction, a), KeyIncomplete, ReasonBadFormat) {
		t.Errorf("the mark on the action writer is not refused: %v", Check(WriterAction, a))
	}
}

// A requested access basis with a success is no contradiction when it is not known whether the
// write was a dry run.
func TestDryRun_TheMarkFollowsInTheBasisCondition(t *testing.T) {
	rec := []attribute.KeyValue{attribute.String(KeyAccessBasis, "requested"), attribute.String(KeyOutcome, OutcomeSuccess)}
	if !Holds(CondAccessBasisContradictsOutcome, rec) {
		t.Fatal("requested + success without dry_run must contradict")
	}
	if Holds(CondAccessBasisContradictsOutcome, append(slices.Clone(rec), attribute.String(KeyIncomplete, "dry_run"))) {
		t.Error("requested + success marked dry_run must not contradict")
	}
}

// A mark that is explicit only is never raised for a key that is merely absent: a request write
// without dry_run, and a gateway record without source_ips, are missing keys of the writer.
func TestExplicitOnlyMarkers_AreNotRaisedForAnAbsentKey(t *testing.T) {
	req := []attribute.KeyValue{attribute.String(KeyAction, "call"), attribute.String(KeyVerb, "create"), attribute.String(KeyOutcome, OutcomeSuccess)}
	if m := missingMarkers([]Writer{WriterRequest}, req); slices.Contains(m, "dry_run") {
		t.Errorf("dry_run marked without being asked: %v", m)
	}
	if m := missingMarkers([]Writer{WriterRequest}, req, "dry_run"); !slices.Contains(m, "dry_run") {
		t.Errorf("dry_run not marked when asked: %v", m)
	}
	gw := []attribute.KeyValue{attribute.String(KeyAction, "call")}
	if m := missingMarkers([]Writer{WriterGateway}, gw); slices.Contains(m, "source_ips") {
		t.Errorf("source_ips marked without being asked: %v", m)
	}
	if m := missingMarkers([]Writer{WriterGateway}, gw, "source_ips"); !slices.Contains(m, "source_ips") {
		t.Errorf("source_ips not marked when asked: %v", m)
	}
}
