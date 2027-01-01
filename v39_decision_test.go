package audit

import (
	"slices"
	"strings"
	"testing"

	"go.opentelemetry.io/otel/attribute"
)

// v0.39.0: the decision on an access request, the controller writer's.

func decisionRec(kvs ...attribute.KeyValue) []attribute.KeyValue {
	return with(with(baseRecord(WriterController), attribute.String(KeyAction, ActionAccessRequestDecision)), kvs...)
}

func TestV39Decision_TheRules(t *testing.T) {
	d := func(v string) attribute.KeyValue { return attribute.String(KeyDecision, v) }
	r := func(v string) attribute.KeyValue { return attribute.String(KeyDecisionReason, v) }
	text := attribute.Bool(KeyDecisionTextGiven, true)
	for name, tc := range map[string]struct {
		rec  []attribute.KeyValue
		want []Violation
	}{
		"approved":                    {decisionRec(d(DecisionApproved)), nil},
		"rejected":                    {decisionRec(d(DecisionRejected), r(DecisionReasonDuplicate)), nil},
		"rejected, no reason given":   {decisionRec(d(DecisionRejected), r(DecisionReasonNotGiven)), nil},
		"rejected, with a text":       {decisionRec(d(DecisionRejected), r(DecisionReasonOther), text), nil},
		"rejected, without a text":    {decisionRec(d(DecisionRejected), r(DecisionReasonOther), attribute.Bool(KeyDecisionTextGiven, false)), nil},
		"no decision":                 {decisionRec(), nil}, // as a record of any action before v0.39.0
		"rejected, no reason":         {decisionRec(d(DecisionRejected)), []Violation{vio(KeyDecisionReason, ReasonMissing)}},
		"approved with a reason":      {decisionRec(d(DecisionApproved), r(DecisionReasonOther)), []Violation{un(KeyDecisionReason)}},
		"approved, no reason given":   {decisionRec(d(DecisionApproved), r(DecisionReasonNotGiven)), []Violation{un(KeyDecisionReason)}},
		"approved with a text":        {decisionRec(d(DecisionApproved), text), []Violation{un(KeyDecisionTextGiven)}},
		"a reason and no decision":    {decisionRec(r(DecisionReasonOther)), []Violation{un(KeyDecisionReason)}},
		"another decision":            {decisionRec(d("accepted")), []Violation{vio(KeyDecision, ReasonBadEnum)}},
		"a reason in another writing": {decisionRec(d(DecisionRejected), r("notEligible")), []Violation{vio(KeyDecisionReason, ReasonBadEnum)}},
		"a text as the reason":        {decisionRec(d(DecisionRejected), r("we know this person")), []Violation{vio(KeyDecisionReason, ReasonBadEnum)}},
		"a text in the place of true": {decisionRec(d(DecisionRejected), r(DecisionReasonOther), attribute.String(KeyDecisionTextGiven, "yes")), []Violation{vio(KeyDecisionTextGiven, ReasonBadType)}},
		"on another action": {with(baseRecord(WriterController), d(DecisionRejected), r(DecisionReasonOther), text),
			[]Violation{un(KeyDecision), un(KeyDecisionReason), un(KeyDecisionTextGiven)}},
	} {
		if got := Check(WriterController, tc.rec); !sameViolations(got, tc.want) {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
	for _, v := range DecisionReasons() {
		if got := Check(WriterController, decisionRec(d(DecisionRejected), r(v))); len(got) != 0 {
			t.Errorf("reason %s: %v", v, got)
		}
	}
	for k, want := range map[string][]string{KeyDecision: Decisions(), KeyDecisionReason: DecisionReasons()} {
		if spec, _ := LookupKey(k); !slices.Equal(spec.Values, want) {
			t.Errorf("%s: the schema has %v, the package %v", k, spec.Values, want)
		}
	}
	Decisions()[0], DecisionReasons()[0] = "x", "x"
	if Decisions()[0] == "x" || DecisionReasons()[0] == "x" {
		t.Error("a list is shared")
	}
	for _, w := range []Writer{WriterRequest, WriterGateway, WriterAction, WriterPAM, WriterIdentityProvider} {
		for _, kv := range []attribute.KeyValue{d(DecisionApproved), r(DecisionReasonOther), text} {
			if got := Check(w, with(baseRecord(w), kv)); !has(got, vio(string(kv.Key), ReasonNotForWriter)) {
				t.Errorf("%s on %s: %v", kv.Key, w, got)
			}
		}
	}
}

func TestV39Decision_Emit(t *testing.T) {
	yes, no := true, false
	ev := func(d, r string, text *bool) Event {
		return Event{Action: ActionAccessRequestDecision, Verb: "patch", UserName: "alice", ActorClass: ClassHuman, Outcome: OutcomeSuccess,
			ServerAddress: "api.example.com", Decision: d, DecisionReason: r, DecisionTextGiven: text}
	}
	keys := []string{KeyDecision, KeyDecisionReason, KeyDecisionTextGiven}
	for _, tc := range []struct {
		name    string
		ev      Event
		written []string
		missing bool
	}{
		{"approved", ev(DecisionApproved, "", nil), keys[:1], false},
		{"approved, with a reason and a text", ev(DecisionApproved, DecisionReasonOther, &yes), keys[:1], false},
		{"rejected", ev(DecisionRejected, DecisionReasonNotEligible, nil), keys[:2], false},
		{"rejected, a text", ev(DecisionRejected, DecisionReasonNotEligible, &yes), keys, false},
		{"rejected, no text", ev(DecisionRejected, DecisionReasonNotGiven, &no), keys, false},
		{"rejected, no reason", ev(DecisionRejected, "", nil), keys[:1], true},
		{"rejected, a typed text as the reason", ev(DecisionRejected, "we know bob", nil), keys[:1], true},
		{"another word", ev("accepted", DecisionReasonOther, &yes), nil, false},
	} {
		got := emitAccess(t, WriterController, tc.ev)
		for _, k := range keys {
			if _, there := valOf(got, k); there != slices.Contains(tc.written, k) {
				t.Errorf("%s: %s on the record is %v", tc.name, k, there)
			}
		}
		for _, kv := range got {
			if strings.Contains(kv.Value.Emit(), "we know bob") {
				t.Errorf("%s: the text is in %s", tc.name, kv.Key)
			}
		}
		if _, marked := valOf(got, KeyIncomplete); marked {
			t.Errorf("%s: marked %v", tc.name, incompleteMarkers(got))
		}
		if v := Check(WriterController, got); has(v, vio(KeyDecisionReason, ReasonMissing)) != tc.missing || len(v) > 1 || len(v) == 1 && !tc.missing {
			t.Errorf("%s: Check = %v", tc.name, v)
		}
	}
	if got := emitAccess(t, WriterController, ev(DecisionRejected, DecisionReasonOther, &no)); func() bool { v, _ := valOf(got, KeyDecisionTextGiven); return v.AsBool() }() {
		t.Error("no text was written, and the record says one was")
	}
	// who decided and who asked, beside the controller itself
	people := ev(DecisionApproved, "", nil)
	people.UserName, people.ActorClass = "system:serviceaccount:example-ns:example-controller", ClassController
	people.ActedByName, people.ActedBySource, people.AffectedUser = "carol", ActedBySourceAdmission, "bob"
	got := emitAccess(t, WriterController, people)
	if valOfString(got, KeyActedByName) != "carol" || valOfString(got, KeyAffectedUser) != "bob" || len(Check(WriterController, got)) != 0 {
		t.Errorf("who decided and who asked: %v, Check = %v", got, Check(WriterController, got))
	}
	// on another action, and with another writer, none of them
	other := ev(DecisionRejected, DecisionReasonOther, &yes)
	other.Action = ActionAccessRequestExpire
	for name, got := range map[string][]attribute.KeyValue{"another action": emitAccess(t, WriterController, other),
		"the request writer": emitAccess(t, WriterRequest, ev(DecisionRejected, DecisionReasonOther, &yes)), "the action writer": emitAccess(t, WriterAction, ev(DecisionRejected, DecisionReasonOther, &yes))} {
		for _, k := range keys {
			if _, there := valOf(got, k); there {
				t.Errorf("%s: %s is on the record", name, k)
			}
		}
	}
}
