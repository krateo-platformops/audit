package audittest

import (
	"testing"

	"github.com/krateo-platformops/audit"
	"go.opentelemetry.io/otel/attribute"
)

// v0.27.0 (C2): a refused exchange without a caller is correct, and removing
// krateo.action from it also removes the exemption that depends on it, so
// Check then reports user.name too. That is a finding about a key whose
// condition reads the removed key, so it is related; a finding about any other
// key is not.
func refusedExchangeWithNoCaller() []attribute.KeyValue {
	return []attribute.KeyValue{
		attribute.String(audit.KeyEventName, "audit"), attribute.String(audit.KeySchemaVersion, "1"),
		attribute.String(audit.KeyAction, audit.ActionTokenExchange), attribute.String(audit.KeyVerb, "post"),
		attribute.String(audit.KeyHTTPMethod, "POST"),
		attribute.String(audit.KeyOutcome, audit.OutcomeDenied), attribute.String(audit.KeyLegacyOutcome, audit.OutcomeDenied),
		attribute.String(audit.KeyDenialReason, audit.DenialReasonSubjectTokenInvalid),
	}
}

func TestRelatedTo_AKeyWhoseCheckConditionReadsTheRemovedKey(t *testing.T) {
	attrs := refusedExchangeWithNoCaller()
	// precondition: with krateo.action gone the caller is required, and the schema says
	// the condition flips (otherwise this test proves nothing)
	without := Without(attrs, audit.KeyAction)
	if audit.Holds(audit.CondCallerRequired, attrs) || !audit.Holds(audit.CondCallerRequired, without) {
		t.Fatal("precondition: removing krateo.action does not make the caller required")
	}
	got := relatedTo(audit.WriterRequest, audit.KeyAction, attrs, without)
	for _, k := range []string{audit.KeyAction, audit.KeyUserName, audit.KeyActorClass} {
		if !got[k] {
			t.Errorf("removing krateo.action: %s is not related", k)
		}
	}
	// removing another key leaves the condition as it was: the caller's keys are not related
	other := Without(attrs, audit.KeyHTTPMethod)
	rel := relatedTo(audit.WriterRequest, audit.KeyHTTPMethod, attrs, other)
	for _, k := range []string{audit.KeyUserName, audit.KeyActorClass, audit.KeyUserAgent, audit.KeyDenialReason} {
		if rel[k] {
			t.Errorf("removing %s: %s is related", audit.KeyHTTPMethod, k)
		}
	}
	// a key that is not under a condition that changed is not related either
	for _, k := range []string{audit.KeyUserAgent, audit.KeySessionID, audit.KeyVerb} {
		if got[k] {
			t.Errorf("removing krateo.action: %s is related", k)
		}
	}
}
