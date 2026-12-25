package audit

import (
	"slices"
	"testing"

	"go.opentelemetry.io/otel/attribute"
)

// krateo.audit.items (v0.34.0): one record stands for N items, only when nothing was executed.
func TestItems_OnlyWhenNothingWasExecuted(t *testing.T) {
	for _, w := range []Writer{WriterRequest, WriterGateway, WriterAction, WriterController} {
		for _, tc := range []struct {
			name    string
			ev      Event
			written bool
		}{
			{"denied", Event{Action: "call", Verb: "create", Outcome: OutcomeDenied, DenialReason: "policy_refused", ServerAddress: "h", Items: 5}, true},
			{"dry run not executed", Event{Action: "call", Verb: "create", Outcome: OutcomeDenied, DenialReason: DenialReasonDryRunNotExecuted, ServerAddress: "h", Items: 2}, true},
			{"a real write", Event{Action: "call", Verb: "create", Outcome: OutcomeSuccess, ServerAddress: "h", Items: 5}, false},
			{"a failed write", Event{Action: "call", Verb: "create", Outcome: OutcomeFailure, ServerAddress: "h", Items: 5}, false},
			{"one item", Event{Action: "call", Verb: "create", Outcome: OutcomeDenied, DenialReason: "policy_refused", ServerAddress: "h", Items: 1}, false},
		} {
			got := emitAccess(t, w, tc.ev)
			_, ok := valOf(got, KeyItems)
			if ok != tc.written {
				t.Errorf("%s, %s: items written = %v, want %v", w, tc.name, ok, tc.written)
			}
			for _, v := range Check(w, got) {
				if v.Key == KeyItems {
					t.Errorf("%s, %s: Check says %v", w, tc.name, v)
				}
			}
		}
		// Check: the key is refused on a record whose outcome says it was executed, and below 2.
		base := []attribute.KeyValue{attribute.String(KeyAction, "call"), attribute.String(KeyOutcome, OutcomeSuccess)}
		if got := Check(w, append(slices.Clone(base), attribute.Int64(KeyItems, 3))); !hasViolation(got, KeyItems, ReasonUnexpected) {
			t.Errorf("%s: items on a success is not unexpected: %v", w, got)
		}
		den := []attribute.KeyValue{attribute.String(KeyAction, "call"), attribute.String(KeyOutcome, OutcomeDenied)}
		if got := Check(w, append(slices.Clone(den), attribute.Int64(KeyItems, 1))); !hasViolation(got, KeyItems, ReasonOutOfRange) {
			t.Errorf("%s: items = 1 is not below the minimum: %v", w, got)
		}
	}
}

func hasViolation(vs []Violation, key string, r Reason) bool {
	for _, v := range vs {
		if v.Key == key && v.Reason == r {
			return true
		}
	}
	return false
}
