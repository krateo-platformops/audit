package audit

import (
	"testing"

	"github.com/krateo-platformops/audit/internal/record"
	"go.opentelemetry.io/otel/attribute"
)

// A prefix read counts every omitted key under the prefix as read: a condition
// that asks whether the record carries ANY key under a prefix (condition caused:
// any cause_ref key) is read by an omitted key under it, though it names none.
// Without that, the search would take the condition for one nothing omitted can
// change, and drop a key it governs.
func TestConditionReads_APrefixReadCountsTheOmittedKeysUnderIt(t *testing.T) {
	present := record.New(map[string]attribute.Value{KeyUserName: attribute.StringValue("alice")})
	under := []attribute.KeyValue{attribute.String(causeRefPrefix+"name", "x")}
	if !conditionReads(CondCaused, present, under) {
		t.Error("an omitted key under the prefix is not counted as read by the prefix condition")
	}
	elsewhere := []attribute.KeyValue{attribute.String(KeyVerb, "get")}
	if conditionReads(CondCaused, present, elsewhere) {
		t.Error("an omitted key outside the prefix is counted as read")
	}
	// The exception form (client provenance reads every client key but two).
	if !conditionReads(CondClientProvenance, present, []attribute.KeyValue{attribute.String(KeyClientConfirmationID, "00000000-0000-4000-8000-0000000000aa")}) {
		t.Error("an omitted client key is not counted as read by client provenance")
	}
}
