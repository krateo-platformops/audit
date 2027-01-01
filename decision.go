package audit

import (
	"slices"

	"go.opentelemetry.io/otel/attribute"

	"github.com/krateo-platformops/audit/internal/record"
)

// The decision on an access request (v0.39.0), the controller writer's.

// ActionAccessRequestDecision is the krateo.action of one decision on an access
// request: krateo.audit.decision says what was decided, and on a rejection
// krateo.audit.decision_reason says why, from a closed list, and
// krateo.audit.decision_text_given whether a text was written with it. The text
// is not part of the record.
const ActionAccessRequestDecision = "accessrequest.decision"

// The values of krateo.audit.decision.
const (
	DecisionApproved = "approved"
	DecisionRejected = "rejected"
)

// The values of krateo.audit.decision_reason. DecisionReasonNotGiven is a fact
// of its own, that no reason was given, and no gap of the record: Emit never
// fills it in.
const (
	DecisionReasonIncomplete    = "incomplete"
	DecisionReasonNotEligible   = "not_eligible"
	DecisionReasonDuplicate     = "duplicate"
	DecisionReasonNotRecognised = "not_recognised"
	DecisionReasonOther         = "other"
	DecisionReasonNotGiven      = "not_given"
)

var (
	decisions       = []string{DecisionApproved, DecisionRejected}
	decisionReasons = []string{DecisionReasonIncomplete, DecisionReasonNotEligible, DecisionReasonDuplicate, DecisionReasonNotRecognised, DecisionReasonOther, DecisionReasonNotGiven}
)

// Decisions returns the values of krateo.audit.decision.
func Decisions() []string { return slices.Clone(decisions) }

// DecisionReasons returns the values of krateo.audit.decision_reason.
func DecisionReasons() []string { return slices.Clone(decisionReasons) }

// accessRequestRejected is the condition access_request_rejected.
func accessRequestRejected(present *record.Record) bool {
	return actionIs(present, ActionAccessRequestDecision) && strOf(present, KeyDecision) == DecisionRejected
}

// decisionAttributes are the keys of a decision on an access request. Each is
// written only where the schema allows it and only with a value of its list: any
// other is left out, and Check reports a rejection without its reason.
func decisionAttributes(ev Event) []attribute.KeyValue {
	if ev.Action != ActionAccessRequestDecision || !slices.Contains(decisions, ev.Decision) {
		return nil
	}
	out := []attribute.KeyValue{attribute.String(KeyDecision, ev.Decision)}
	if ev.Decision != DecisionRejected {
		return out
	}
	if slices.Contains(decisionReasons, ev.DecisionReason) {
		out = append(out, attribute.String(KeyDecisionReason, ev.DecisionReason))
	}
	if ev.DecisionTextGiven != nil {
		out = append(out, attribute.Bool(KeyDecisionTextGiven, *ev.DecisionTextGiven))
	}
	return out
}
