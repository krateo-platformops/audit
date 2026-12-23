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
			ServerAddress: "idp.example.com", CompareDay: "2026-12-22",
			CompareCountA: ptrInt(12), CompareCountB: ptrInt(12), CompareFetchedAgain: ptrInt(0), CompareStillMissing: ptrInt(0),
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
	keys := []string{KeyCompareDay, KeyCompareCountA, KeyCompareCountB, KeyCompareFetchedAgain, KeyCompareStillMissing, KeyCompareReportedExtra}
	got := emit(WriterAction, good(nil))
	for _, k := range keys[:5] {
		if _, ok := got[k]; !ok {
			t.Errorf("%s is not on the record", k)
		}
	}
	if v := got[KeyCompareStillMissing]; v.AsInt64() != 0 {
		t.Errorf("a good day's 0 is not written: %v", v)
	}
	if _, ok := got[KeyCompareReportedExtra]; ok {
		t.Error("reported_extra written though not stated")
	}
	// left out where it does not belong, and for another declared writer
	if g := emit(WriterAction, good(func(e *Event) { e.Action = "tool.call" })); any(g, keys) {
		t.Errorf("on another action: %v", presence(g, keys...))
	}
	if g := emit(WriterController, good(nil)); any(g, keys) {
		t.Errorf("for the controller writer: %v", presence(g, keys...))
	}
	// a day that is not a day, a negative count
	if g := emit(WriterAction, good(func(e *Event) { e.CompareDay = "22-12-2026" })); any(g, keys[:1]) {
		t.Error("a bad day was written")
	}
	if g := emit(WriterAction, good(func(e *Event) { e.CompareCountA = ptrInt(-1) })); any(g, keys[1:2]) {
		t.Error("a negative count was written")
	}
	// each required key missing is reported; the optional one is not
	rec := kvs(emit(WriterAction, good(func(e *Event) { e.CompareReportedExtra = ptrInt(2) })))
	if _, ok := attrsOf(rec)[KeyCompareReportedExtra]; !ok {
		t.Error("reported_extra not written when stated")
	}
	for _, k := range keys[:5] {
		if v := Check(WriterAction, without(rec, k)); !slices.Contains(v, vio(k, ReasonMissing)) {
			t.Errorf("without %s: %v", k, v)
		}
	}
	if v := Check(WriterAction, without(rec, KeyCompareReportedExtra)); slices.ContainsFunc(v, func(x Violation) bool { return x.Key == KeyCompareReportedExtra }) {
		t.Errorf("reported_extra is required: %v", v)
	}
	// on another action, and for another writer
	if v := Check(WriterAction, with(without(rec, KeyAction), attribute.String(KeyAction, "tool.call"))); !slices.Contains(v, vio(KeyCompareDay, ReasonUnexpected)) {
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
