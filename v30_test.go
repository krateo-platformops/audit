package audit

import (
	"slices"
	"testing"

	"go.opentelemetry.io/otel/attribute"
)

// ---------------------------------------------------------------------------
// v0.30.0: a refused read of a group, a write delegated to a RESTAction, and
// the nightly comparison.

func TestV30_GroupReadIsARefusalOnly(t *testing.T) {
	read := func(outcome string, reason string) []attribute.KeyValue {
		r := without(groupRec(ActionGroupRead, RecordPhaseResult, ""), KeyOutcome, KeyLegacyOutcome)
		if outcome == "" {
			return r
		}
		r = with(r, attribute.String(KeyOutcome, outcome), attribute.String(KeyLegacyOutcome, outcome))
		if reason != "" {
			r = with(r, attribute.String(KeyDenialReason, reason))
		}
		return r
	}
	for _, c := range []struct {
		name string
		rec  []attribute.KeyValue
		want []Violation
	}{
		{"refused with a reason", read(OutcomeDenied, DenialReasonNotAdministrator), nil},
		{"refused, group known", read(OutcomeDenied, DenialReasonGroupProtected), nil},
		{"refused, a listing names no group", without(read(OutcomeDenied, DenialReasonNotAdministrator), KeyMembershipGroup), nil},
		{"refused after the group is known, no group", without(read(OutcomeDenied, DenialReasonGroupProtected), KeyMembershipGroup), nil},
		{"a success is not recorded", read(OutcomeSuccess, ""), []Violation{vio(KeyOutcome, ReasonUnexpected)}},
		{"a failure is not recorded", read(OutcomeFailure, ""), []Violation{vio(KeyOutcome, ReasonUnexpected)}},
		{"no outcome", read("", ""), []Violation{vio(KeyOutcome, ReasonMissing)}},
	} {
		got := Check(WriterAction, c.rec)
		if !sameViolations(got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
	// an intent is never written for a read: only the result phase is allowed
	intent := with(read(OutcomeDenied, DenialReasonNotAdministrator), attribute.String(KeyRecordPhase, RecordPhaseIntent))
	if got := Check(WriterAction, intent); len(got) == 0 {
		t.Error("an intent of a read conforms")
	}
	if !slices.Contains(GroupActions(), ActionGroupRead) || ActionGroupRead != "group.read" {
		t.Errorf("GroupActions() = %v", GroupActions())
	}
}

// delegatedEvent is a controller's record of a write it delegated to a
// RESTAction: it called snowplow, so it has no method, no status and no verb.
func delegatedEvent(outcome string, restaction bool) Event {
	ev := Event{
		Action: "rest.write", Outcome: outcome, ServerAddress: "https://snowplow.example.com",
		Namespace: "example-ns", Group: "example.krateo.io", Version: "v1alpha1", Resource: "examples", Kind: "Example",
		ObjectName: "example-1", ObjectUID: "00000000-0000-4000-8000-0000000000aa", ObjectGeneration: 3,
		Cause: CauseRef{Group: "example.krateo.io", Version: "v1alpha1", Resource: "examples", Namespace: "example-ns", Name: "example-1",
			UID: "00000000-0000-4000-8000-0000000000aa", Generation: 3},
		Preview: PreviewFalse,
	}
	if restaction {
		ev.RESTActionNamespace, ev.RESTActionName = "example-ns", "example-restaction"
	}
	return ev
}

func TestV30_DelegatedWriteNeedsNoVerb(t *testing.T) {
	e, rec := newEmitter(t, WithWriter(WriterController), WithActor("system:serviceaccount:example:example-controller", ClassController))
	e.Emit(spanCtx(t), delegatedEvent(OutcomeSuccess, true))
	e.Emit(spanCtx(t), delegatedEvent(OutcomeSuccess, false))
	if len(rec.records) != 2 {
		t.Fatalf("records = %d", len(rec.records))
	}
	named, unnamed := attrs(rec.records[0]), attrs(rec.records[1])
	if got := Check(WriterController, kvs(named)); len(got) != 0 {
		t.Errorf("a delegated write that names its RESTAction: %v", got)
	}
	if _, marked := named[KeyIncomplete]; marked {
		t.Errorf("the named record is marked incomplete: %v", named[KeyIncomplete])
	}
	if named[KeyRESTActionName].AsString() != "example-restaction" || named[KeyRESTActionNamespace].AsString() != "example-ns" {
		t.Errorf("the RESTAction is not on the record: %v %v", named[KeyRESTActionName], named[KeyRESTActionNamespace])
	}
	// without the name the verb is a gap, as before
	if got := Check(WriterController, kvs(unnamed)); !slices.Contains(got, vio(KeyVerb, ReasonIncomplete)) && !slices.Contains(got, vio(KeyVerb, ReasonMissing)) {
		t.Errorf("no verb and no RESTAction: %v", got)
	}
	if m, ok := unnamed[KeyIncomplete]; !ok || m.AsString() == "" {
		t.Errorf("the unnamed record is not marked: %v", unnamed)
	}
	// the name on another writer's record is still refused
	if got := Check(WriterGateway, with(baseRecord(WriterGateway), attribute.String(KeyRESTActionName, "example-restaction"))); !slices.Contains(got, vio(KeyRESTActionName, ReasonNotForWriter)) {
		t.Errorf("the gateway writer: %v", got)
	}
}

func TestV30_CompareRecord(t *testing.T) {
	good := func(mod func(*Event)) Event {
		ev := Event{
			UserName: "example-compare", ActorClass: ClassController, Action: ActionAuditCompare, Verb: "get", Outcome: OutcomeSuccess,
			ServerAddress: "idp.example.com", CompareDay: "2026-12-22", CompareSource: "user_events", CompareFinal: ptrBool(false),
			IdentityProvider: IdentityProvider{Realm: "example-realm"},
			CompareAtSource:  ptrInt(12), CompareInTrail: ptrInt(12), CompareFetchedAgain: ptrInt(0), CompareStillMissing: ptrInt(0),
			CompareOnlyInTrail: ptrInt(0), CompareRefused: ptrInt(0), CompareUnknownType: ptrInt(0),
		}
		if mod != nil {
			mod(&ev)
		}
		return ev
	}
	emit := func(w Writer, ev Event) map[string]attribute.Value {
		e, rec := newEmitter(t, WithWriter(w))
		e.Emit(spanCtx(t), ev)
		return attrs(rec.records[0])
	}
	any := func(g map[string]attribute.Value, keys []string) bool {
		for _, k := range keys {
			if _, ok := g[k]; ok {
				return true
			}
		}
		return false
	}
	numbers := []string{KeyCompareAtSource, KeyCompareInTrail, KeyCompareFetchedAgain, KeyCompareStillMissing, KeyCompareOnlyInTrail, KeyCompareRefused, KeyCompareUnknownType}
	always := []string{KeyCompareDay, KeyCompareFinal, KeyCompareSource, KeyIdentityProviderRealm}
	keys := append(append([]string{KeyCompareNotComparableReason}, always...), numbers...)
	violations := func(rec []attribute.KeyValue) []Violation { return Check(WriterAction, rec) }
	// a comparable record: every key, 0 written, a missing one reported, still_missing above 0 conforms
	got := emit(WriterAction, good(nil))
	for _, k := range append(slices.Clone(always), numbers...) {
		if _, ok := got[k]; !ok {
			t.Errorf("%s is not on the record", k)
		}
	}
	if _, ok := got[KeyCompareNotComparableReason]; ok {
		t.Error("a reason on a comparable record")
	}
	if v := got[KeyCompareStillMissing]; v.AsInt64() != 0 {
		t.Errorf("a good day's 0 is not written: %v", v)
	}
	if v := got[KeyCompareFinal]; v.AsBool() {
		t.Errorf("final false was written as true")
	}
	rec := kvs(got)
	for _, k := range append(slices.Clone(always), numbers...) {
		if v := violations(without(rec, k)); !slices.Contains(v, vio(k, ReasonMissing)) {
			t.Errorf("without %s: %v", k, v)
		}
	}
	missing := kvs(emit(WriterAction, good(func(e *Event) { e.CompareStillMissing = ptrInt(3) })))
	if v := violations(missing); slices.ContainsFunc(v, func(x Violation) bool { return x.Key == KeyCompareStillMissing || x.Key == KeyOutcome }) {
		t.Errorf("still_missing above 0 with a success: %v", v)
	}
	if v := violations(with(without(rec, KeyOutcome), attribute.String(KeyOutcome, OutcomeFailure))); !slices.Contains(v, vio(KeyOutcome, ReasonUnexpected)) {
		t.Errorf("a comparable record with a failure: %v", v)
	}
	// a second look is written too
	if g := emit(WriterAction, good(func(e *Event) { e.CompareFinal = ptrBool(true) })); !g[KeyCompareFinal].AsBool() {
		t.Error("final true was not written")
	}
	// a stream that could not be compared: the reason, the failure, and none of the numbers
	for _, reason := range []string{"events_off", "type_not_enabled", "retention_too_short", "source_unreachable"} {
		nc := emit(WriterAction, good(func(e *Event) { e.CompareNotComparableReason = reason; e.Outcome = OutcomeFailure }))
		if any(nc, numbers) {
			t.Errorf("%s: a number was written: %v", reason, presence(nc, numbers...))
		}
		if nc[KeyCompareNotComparableReason].AsString() != reason {
			t.Errorf("%s: the reason is not on the record", reason)
		}
		if v := violations(kvs(nc)); len(v) != 0 {
			t.Errorf("%s: %v", reason, v)
		}
	}
	nc := kvs(emit(WriterAction, good(func(e *Event) { e.CompareNotComparableReason = "events_off"; e.Outcome = OutcomeFailure })))
	for _, k := range numbers {
		if v := violations(with(nc, attribute.Int64(k, 0))); !slices.Contains(v, vio(k, ReasonUnexpected)) {
			t.Errorf("a not comparable record with %s: %v", k, v)
		}
	}
	if v := violations(with(without(nc, KeyOutcome), attribute.String(KeyOutcome, OutcomeSuccess))); !slices.Contains(v, vio(KeyOutcome, ReasonUnexpected)) {
		t.Errorf("a not comparable record with a success: %v", v)
	}
	if v := violations(with(nc, attribute.String(KeyCompareNotComparableReason, "other"))); !slices.Contains(v, vio(KeyCompareNotComparableReason, ReasonBadEnum)) {
		t.Errorf("a reason of another kind: %v", v)
	}
	if v := violations(with(rec, attribute.String(KeyCompareSource, "events"))); !slices.Contains(v, vio(KeyCompareSource, ReasonBadEnum)) {
		t.Errorf("a source of another kind: %v", v)
	}
	// no name, address or id: the realm is the identity provider's, and it has the realm format
	if v := violations(with(rec, attribute.String(KeyIdentityProviderRealm, "a?b"))); !slices.Contains(v, vio(KeyIdentityProviderRealm, ReasonBadFormat)) {
		t.Errorf("a realm with a query: %v", v)
	}
	// left out where it does not belong, and for another declared writer
	if g := emit(WriterAction, good(func(e *Event) { e.Action = "tool.call" })); any(g, append(slices.Clone(numbers), KeyCompareDay, KeyCompareFinal, KeyCompareSource, KeyCompareNotComparableReason)) {
		t.Errorf("on another action: %v", presence(g, keys...))
	}
	if g := emit(WriterController, good(nil)); any(g, append(slices.Clone(numbers), KeyCompareDay, KeyCompareFinal, KeyCompareSource, KeyCompareNotComparableReason)) {
		t.Errorf("for the controller writer: %v", presence(g, keys...))
	}
	// a day that is not a day, a negative count
	if g := emit(WriterAction, good(func(e *Event) { e.CompareDay = "22-12-2026" })); any(g, []string{KeyCompareDay}) {
		t.Error("a bad day was written")
	}
	if g := emit(WriterAction, good(func(e *Event) { e.CompareAtSource = ptrInt(-1) })); any(g, []string{KeyCompareAtSource}) {
		t.Error("a negative count was written")
	}
	// on another action, and for another writer
	if v := violations(with(without(rec, KeyAction), attribute.String(KeyAction, "tool.call"))); !slices.Contains(v, vio(KeyCompareDay, ReasonUnexpected)) {
		t.Errorf("the day on another action: %v", v)
	}
	if v := Check(WriterController, with(baseRecord(WriterController), attribute.String(KeyCompareDay, "2026-12-22"))); !slices.Contains(v, vio(KeyCompareDay, ReasonNotForWriter)) {
		t.Errorf("the day for the controller writer: %v", v)
	}
	for _, d := range []string{"2026-12-22", "2026-01-01", "2026-12-31"} {
		if !ValidISODay(d) {
			t.Errorf("%s is refused", d)
		}
	}
	for _, d := range []string{"", "2026-13-01", "2026-00-10", "2026-12-32", "2026-12-00", "26-12-22", "2026-1-2", "2026-12-22T00:00", " 2026-12-22"} {
		if ValidISODay(d) {
			t.Errorf("%q is accepted", d)
		}
	}
}

func TestV30_ReviewDecision(t *testing.T) {
	decide := func(by, class string, mod func(*Event)) (Event, Writer) {
		ev := Event{
			UserName: "example-actor", ActorClass: Class(class), Action: ActionCampaignDecide, Verb: "update", Outcome: OutcomeSuccess,
			AffectedUser: "example-person", ReviewDecision: "keep", ReviewDecidedBy: by,
		}
		if mod != nil {
			mod(&ev)
		}
		return ev, WriterController
	}
	emit := func(ev Event) []attribute.KeyValue {
		e, rec := newEmitter(t, WithWriter(WriterController))
		e.Emit(spanCtx(t), ev)
		return kvs(attrs(rec.records[0]))
	}
	for _, by := range []string{"person", "deadline", "person_unattested"} {
		for _, class := range []string{"human", "controller", "service", "agent"} {
			ev, _ := decide(by, class, nil)
			want := (by == "person" && class == "human") || (by != "person" && class == "controller")
			v := Check(WriterController, emit(ev))
			mismatch := slices.ContainsFunc(v, func(x Violation) bool { return x.Key == KeyActorClass && x.Reason == ReasonUnexpected })
			if mismatch == want {
				t.Errorf("decided_by %s, class %s: the class is reported as %v: %v", by, class, mismatch, v)
			}
			for _, x := range v {
				if x.Key == KeyReviewDecision || x.Key == KeyReviewDecidedBy {
					t.Errorf("decided_by %s, class %s: %v", by, class, x)
				}
			}
		}
	}
	// both keys are required on a decision, refused elsewhere, and of a closed set
	ev, _ := decide("person", "human", nil)
	rec := emit(ev)
	for _, k := range []string{KeyReviewDecision, KeyReviewDecidedBy} {
		if v := Check(WriterController, without(rec, k)); !slices.Contains(v, vio(k, ReasonMissing)) {
			t.Errorf("without %s: %v", k, v)
		}
		if v := Check(WriterController, with(without(rec, KeyAction), attribute.String(KeyAction, "example.action"))); !slices.Contains(v, vio(k, ReasonUnexpected)) {
			t.Errorf("%s on another action: %v", k, v)
		}
	}
	if v := Check(WriterController, with(rec, attribute.String(KeyReviewDecision, "maybe"))); !slices.Contains(v, vio(KeyReviewDecision, ReasonBadEnum)) {
		t.Errorf("a decision of another kind: %v", v)
	}
	if v := Check(WriterController, with(rec, attribute.String(KeyReviewDecidedBy, "someone"))); !slices.Contains(v, vio(KeyReviewDecidedBy, ReasonBadEnum)) {
		t.Errorf("decided_by of another kind: %v", v)
	}
	for _, d := range []string{"keep", "revoke"} {
		e2, _ := decide("deadline", "controller", func(e *Event) { e.ReviewDecision = d })
		if got := attrsOf(emit(e2))[KeyReviewDecision]; got.AsString() != d {
			t.Errorf("decision %s: %v", d, got)
		}
	}
	// another writer has neither key, and Emit leaves them out there
	e3, _ := decide("person", "human", nil)
	e, r := newEmitter(t, WithWriter(WriterAction))
	e.Emit(spanCtx(t), e3)
	if g := attrs(r.records[0]); presence(g, KeyReviewDecision, KeyReviewDecidedBy)[KeyReviewDecision] || presence(g, KeyReviewDecidedBy)[KeyReviewDecidedBy] {
		t.Errorf("for the action writer: %v", presence(g, KeyReviewDecision, KeyReviewDecidedBy))
	}
	if v := Check(WriterAction, with(baseRecord(WriterAction), attribute.String(KeyReviewDecision, "keep"))); !slices.Contains(v, vio(KeyReviewDecision, ReasonNotForWriter)) {
		t.Errorf("the decision for the action writer: %v", v)
	}
}

func TestV30_AccessMark(t *testing.T) {
	for _, action := range AccessMarkActions() {
		ev := Event{UserName: "example-controller", ActorClass: ClassController, Action: action, Verb: "update", Outcome: OutcomeSuccess, AffectedUser: "example-person"}
		e, rec := newEmitter(t, WithWriter(WriterController))
		e.Emit(spanCtx(t), ev)
		r := kvs(attrs(rec.records[0]))
		if v := Check(WriterController, without(r, KeyAffectedUser)); !slices.Contains(v, vio(KeyAffectedUser, ReasonMissing)) {
			t.Errorf("%s without the person: %v", action, v)
		}
		if v := Check(WriterController, r); slices.ContainsFunc(v, func(x Violation) bool { return x.Key == KeyAffectedUser }) {
			t.Errorf("%s with the person: %v", action, v)
		}
		if v := Check(WriterController, with(without(r, KeyAction), attribute.String(KeyAction, "example.action"), attribute.String(KeyAffectedUser, "example-person"))); slices.ContainsFunc(v, func(x Violation) bool { return x.Key == KeyAffectedUser }) {
			t.Errorf("the person on another action is optional: %v", v)
		}
		if v := Check(WriterController, without(with(without(r, KeyAction), attribute.String(KeyAction, "example.action")), KeyAffectedUser)); slices.ContainsFunc(v, func(x Violation) bool { return x.Key == KeyAffectedUser }) {
			t.Errorf("no person on another action: %v", v)
		}
	}
}
