package audit

import (
	"context"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/otel/attribute"
)

// v0.32.0: the five steps of an emergency-access grant, the controller
// writer's. Every rule has a control: the valid record of the action passes,
// the same record with one change does not.

const v32GrantUID = "00000000-0000-4000-8000-0000000000c1"

// GrantRequestID of v32GrantUID, computed once by hand: the base64url, with no
// padding, of the first 16 bytes of SHA-256("grant:" + uid).
const v32GrantUIDRequestID = "CfzyAc3_CaxsQuK0Pt0RLg"

// grantRecord is the valid record of a grant step, as the controller writes it.
func grantRecord(action string) []attribute.KeyValue {
	rec := append(without(baseRecord(WriterController), KeyServerAddress, KeyAction, KeyVerb),
		attribute.String(KeyAction, action),
		attribute.String(KeyVerb, "update"),
		attribute.Bool(KeyPreview, false),
		attribute.String(KeyRecordPhase, RecordPhaseResult),
		attribute.String(KeyRequestID, GrantRequestID(v32GrantUID)),
		attribute.String(KeyObjectAPIGroup, GrantAPIGroup),
		attribute.String(KeyObjectAPIVersion, "v1alpha1"),
		attribute.String(KeyObjectResource, GrantResource),
		attribute.String(KeyObjectName, "example-grant"),
		attribute.String(KeyObjectUID, v32GrantUID),
		attribute.String(KeyAffectedUser, "example-user"),
		attribute.String(KeyGrantScopeName, "example-right"),
		attribute.String(KeyTimeSource, TimeSourceStored),
		attribute.String(KeyGrantScope, GrantScopeView),
		attribute.String(KeyGrantTargetNamespace, "example-ns"),
		attribute.Bool(KeyGrantJustificationGiven, true),
	)
	if action != ActionGrantExpire {
		rec = append(rec, attribute.String(KeyActedByName, "example-person"), attribute.String(KeyActedBySource, ActedBySourceAdmission))
	}
	if action == ActionGrantApprove || action == ActionGrantRevoke || action == ActionGrantExpire {
		rec = append(rec, attribute.String(KeyGrantNotBefore, "2026-12-24T10:00:00Z"), attribute.String(KeyGrantExpiresAt, "2026-12-24T11:00:00Z"))
	}
	return rec
}

func TestGrant_RequestID(t *testing.T) {
	if got := GrantRequestID(v32GrantUID); got != v32GrantUIDRequestID {
		t.Errorf("GrantRequestID = %q, want %q", got, v32GrantUIDRequestID)
	}
	if GrantRequestID("a") == GrantRequestID("b") || len(GrantRequestID("a")) != 22 || strings.ContainsAny(GrantRequestID("a"), "=+/") {
		t.Error("the request id is not 22 characters of base64url without padding, one per uid")
	}
}

func TestGrant_EveryActionHasAValidRecord(t *testing.T) {
	for _, a := range GrantStepActions {
		if got := Check(WriterController, grantRecord(a)); len(got) != 0 {
			t.Errorf("%s: %v", a, got)
		}
	}
	if !slicesEqual(GrantActions(), []string{"grant.request", "grant.approve", "grant.deny", "grant.revoke", "grant.expire"}) {
		t.Errorf("GrantActions = %v", GrantActions())
	}
}

func slicesEqual(a, b []string) bool { return strings.Join(a, "\x00") == strings.Join(b, "\x00") }

func TestGrant_Required(t *testing.T) {
	for _, a := range GrantStepActions {
		for _, k := range []string{KeyRecordPhase, KeyObjectUID, KeyObjectName, KeyObjectAPIGroup, KeyObjectResource, KeyAffectedUser, KeyGrantScopeName, KeyTimeSource, KeyRequestID} {
			if got := Check(WriterController, without(grantRecord(a), k)); !has(got, miss(k)) {
				t.Errorf("%s without %s: %v", a, k, got)
			}
		}
	}
}

func TestGrant_ActedBy(t *testing.T) {
	for _, a := range []string{ActionGrantRequest, ActionGrantApprove, ActionGrantDeny} {
		if got := Check(WriterController, without(grantRecord(a), KeyActedByName, KeyActedBySource)); !has(got, miss(KeyActedByName)) {
			t.Errorf("%s without a person: %v", a, got)
		}
	}
	// a revoke the program did itself names nobody, and says so
	if got := Check(WriterController, with(without(grantRecord(ActionGrantRevoke), KeyActedByName, KeyActedBySource), attribute.Bool(KeyActedByProgram, true))); len(got) != 0 {
		t.Errorf("a revoke by the program: %v", got)
	}
	// nobody does an expiry
	if got := Check(WriterController, with(grantRecord(ActionGrantExpire), attribute.String(KeyActedByName, "example-person"), attribute.String(KeyActedBySource, ActedBySourceAdmission))); !has(got, un(KeyActedByName)) {
		t.Errorf("an expiry with a person: %v", got)
	}
	// the source goes with the name
	if got := Check(WriterController, without(grantRecord(ActionGrantApprove), KeyActedBySource)); !has(got, miss(KeyActedBySource)) {
		t.Errorf("a name without a source: %v", got)
	}
	if got := Check(WriterController, with(without(grantRecord(ActionGrantRevoke), KeyActedByName, KeyActedBySource), attribute.String(KeyActedBySource, ActedBySourceAdmission))); !has(got, un(KeyActedBySource)) {
		t.Errorf("a source without a name: %v", got)
	}
	for _, v := range []string{ActedBySourceAdmission, ActedBySourceObjectStatus} {
		if got := Check(WriterController, with(without(grantRecord(ActionGrantApprove), KeyActedBySource), attribute.String(KeyActedBySource, v))); len(got) != 0 {
			t.Errorf("source %s: %v", v, got)
		}
	}
	if got := Check(WriterController, with(without(grantRecord(ActionGrantApprove), KeyActedBySource), attribute.String(KeyActedBySource, "guessed"))); !has(got, Violation{Key: KeyActedBySource, Reason: ReasonBadEnum}) {
		t.Errorf("a source outside the set: %v", got)
	}
	// optional on the controller's other actions
	other := with(without(baseRecord(WriterController), KeyServerAddress), attribute.String(KeyActedByName, "example-person"), attribute.String(KeyActedBySource, ActedBySourceObjectStatus))
	if got := Check(WriterController, other); has(got, un(KeyActedByName)) || has(got, un(KeyActedBySource)) {
		t.Errorf("acted_by on another action: %v", got)
	}
}

func TestGrant_Identity(t *testing.T) {
	// the actor is the controller's own account, class controller
	if got := Check(WriterController, with(grantRecord(ActionGrantApprove), attribute.String(KeyActorClass, "human"))); !has(got, un(KeyActorClass)) {
		t.Errorf("a human actor: %v", got)
	}
	// the request id is the Grant's
	if got := Check(WriterController, with(grantRecord(ActionGrantApprove), attribute.String(KeyRequestID, GrantRequestID("another-uid")))); !has(got, un(KeyRequestID)) {
		t.Errorf("another grant's request id: %v", got)
	}
	// the phase is result
	if got := Check(WriterController, with(grantRecord(ActionGrantApprove), attribute.String(KeyRecordPhase, RecordPhaseIntent))); !has(got, un(KeyRecordPhase)) {
		t.Errorf("an intent: %v", got)
	}
	// the object is a Grant
	if got := Check(WriterController, with(grantRecord(ActionGrantApprove), attribute.String(KeyObjectAPIGroup, "example.io"))); !has(got, un(KeyObjectAPIGroup)) {
		t.Errorf("another group: %v", got)
	}
	if got := Check(WriterController, with(grantRecord(ActionGrantApprove), attribute.String(KeyObjectResource, "secrets"))); !has(got, un(KeyObjectResource)) {
		t.Errorf("another resource: %v", got)
	}
}

func TestGrant_ScopeAndTargetNamespace(t *testing.T) {
	rec := grantRecord(ActionGrantApprove)
	for _, v := range []string{GrantScopeView, GrantScopeChange} {
		if got := Check(WriterController, with(rec, attribute.String(KeyGrantScope, v))); len(got) != 0 {
			t.Errorf("scope %s: %v", v, got)
		}
	}
	if got := Check(WriterController, with(rec, attribute.String(KeyGrantScope, "admin"))); !has(got, Violation{Key: KeyGrantScope, Reason: ReasonBadEnum}) {
		t.Errorf("a scope outside the set: %v", got)
	}
	// never required: both missing, the scope alone
	if got := Check(WriterController, without(rec, KeyGrantScope, KeyGrantTargetNamespace)); len(got) != 0 {
		t.Errorf("neither: %v", got)
	}
	if got := Check(WriterController, without(rec, KeyGrantTargetNamespace)); len(got) != 0 {
		t.Errorf("the scope alone (cluster-wide): %v", got)
	}
	// the namespace only together with the scope
	if got := Check(WriterController, without(rec, KeyGrantScope)); !has(got, un(KeyGrantTargetNamespace)) {
		t.Errorf("a namespace without a scope: %v", got)
	}
	if got := Check(WriterController, with(rec, attribute.String(KeyGrantTargetNamespace, "Bad_NS"))); !has(got, Violation{Key: KeyGrantTargetNamespace, Reason: ReasonBadFormat}) {
		t.Errorf("a bad namespace: %v", got)
	}
	// the justification: a flag, never the text
	if got := Check(WriterController, with(rec, attribute.Bool(KeyGrantJustificationGiven, false))); len(got) != 0 {
		t.Errorf("justification false: %v", got)
	}
	if got := Check(WriterController, with(rec, attribute.String(KeyGrantJustificationGiven, "because"))); !has(got, Violation{Key: KeyGrantJustificationGiven, Reason: ReasonBadType}) {
		t.Errorf("justification as text: %v", got)
	}
	if got := Check(WriterController, without(rec, KeyGrantJustificationGiven)); len(got) != 0 {
		t.Errorf("no justification flag: %v", got)
	}
}

func TestGrant_Times(t *testing.T) {
	both := []string{KeyGrantNotBefore, KeyGrantExpiresAt}
	// required on an approve whose time stands on the object
	if got := Check(WriterController, without(grantRecord(ActionGrantApprove), both...)); !has(got, miss(KeyGrantNotBefore)) || !has(got, miss(KeyGrantExpiresAt)) {
		t.Errorf("stored without times: %v", got)
	}
	// optional with observed and unknown
	for _, src := range []string{TimeSourceObserved, TimeSourceUnknown} {
		rec := with(grantRecord(ActionGrantApprove), attribute.String(KeyTimeSource, src))
		if got := Check(WriterController, rec); len(got) != 0 {
			t.Errorf("%s with times: %v", src, got)
		}
		if got := Check(WriterController, without(rec, both...)); len(got) != 0 {
			t.Errorf("%s without times: %v", src, got)
		}
	}
	// optional on revoke and expire
	for _, a := range []string{ActionGrantRevoke, ActionGrantExpire} {
		if got := Check(WriterController, without(grantRecord(a), both...)); len(got) != 0 {
			t.Errorf("%s without times: %v", a, got)
		}
	}
	// refused on request and deny
	for _, a := range []string{ActionGrantRequest, ActionGrantDeny} {
		got := Check(WriterController, with(grantRecord(a), attribute.String(KeyGrantNotBefore, "2026-12-24T10:00:00Z"), attribute.String(KeyGrantExpiresAt, "2026-12-24T11:00:00Z")))
		if !has(got, un(KeyGrantNotBefore)) || !has(got, un(KeyGrantExpiresAt)) {
			t.Errorf("%s with times: %v", a, got)
		}
		if got := Check(WriterController, grantRecord(a)); len(got) != 0 {
			t.Errorf("%s without times: %v", a, got)
		}
	}
	// both or neither
	for _, a := range []string{ActionGrantApprove, ActionGrantRevoke, ActionGrantExpire} {
		rec := with(grantRecord(a), attribute.String(KeyTimeSource, TimeSourceObserved))
		if got := Check(WriterController, without(rec, KeyGrantExpiresAt)); !has(got, un(KeyGrantNotBefore)) {
			t.Errorf("%s with not_before alone: %v", a, got)
		}
		if got := Check(WriterController, without(rec, KeyGrantNotBefore)); !has(got, un(KeyGrantExpiresAt)) {
			t.Errorf("%s with expires_at alone: %v", a, got)
		}
	}
	// the form
	if got := Check(WriterController, with(grantRecord(ActionGrantApprove), attribute.String(KeyGrantNotBefore, "tomorrow"))); !has(got, Violation{Key: KeyGrantNotBefore, Reason: ReasonBadFormat}) {
		t.Errorf("a bad time: %v", got)
	}
}

func TestGrant_OtherWritersMayNotWriteTheKeys(t *testing.T) {
	for _, kv := range []attribute.KeyValue{
		attribute.String(KeyActedByName, "example-person"), attribute.String(KeyActedBySource, ActedBySourceAdmission), attribute.Bool(KeyActedByProgram, true),
		attribute.String(KeyGrantScope, GrantScopeView), attribute.String(KeyGrantTargetNamespace, "example-ns"),
		attribute.String(KeyGrantNotBefore, "2026-12-24T10:00:00Z"), attribute.String(KeyGrantExpiresAt, "2026-12-24T11:00:00Z"),
		attribute.Bool(KeyGrantJustificationGiven, true),
	} {
		for _, w := range []Writer{WriterRequest, WriterGateway, WriterAction, WriterPAM, WriterIdentityProvider} {
			if got := Check(w, with(baseRecord(w), kv)); len(got) == 0 {
				t.Errorf("%s accepted %s", w, kv.Key)
			}
		}
	}
}

func TestGrant_Conditions(t *testing.T) {
	act := func(a string) []attribute.KeyValue { return []attribute.KeyValue{attribute.String(KeyAction, a)} }
	for _, tc := range []struct {
		c     Condition
		attrs []attribute.KeyValue
		want  bool
	}{
		{CondGrantExpire, act(ActionGrantExpire), true}, {CondGrantExpire, act(ActionGrantRevoke), false},
		{CondGrantPersonStep, act(ActionGrantDeny), true}, {CondGrantPersonStep, act(ActionGrantRequest), true}, {CondGrantPersonStep, act(ActionGrantApprove), true}, {CondActedByExpected, act(ActionGrantRequest), true}, {CondActedByExpected, act(ActionGrantRevoke), true}, {CondActedByExpected, act(ActionGrantExpire), false}, {CondGrantPersonStep, act(ActionGrantRevoke), false}, {CondGrantPersonStep, act(ActionGrantExpire), false},
		{CondActedByNamed, []attribute.KeyValue{attribute.String(KeyActedByName, "x")}, true}, {CondActedByNamed, act(ActionGrantApprove), false},
		{CondActedByExpected, with(act(ActionGrantRevoke), attribute.Bool(KeyActedByProgram, true)), false},
		{CondActedByExpected, with(act(ActionGrantApprove), attribute.Bool(KeyActedByProgram, true)), true},
		{CondActedByProgramAllowed, act(ActionGrantRevoke), true}, {CondActedByProgramAllowed, act(ActionGrantExpire), false}, {CondActedByProgramAllowed, act(ActionGrantApprove), false},
		{CondActedByProgramAllowed, with(act(ActionGrantRevoke), attribute.String(KeyActedByName, "x")), false},
		{CondActedByProgramAllowed, with(act(ActionGrantRevoke), attribute.String(KeyIncomplete, "verb,acted_by_name")), false},
		{CondActedByProgramAllowed, with(act(ActionGrantRevoke), attribute.String(KeyIncomplete, "verb")), true},
		{CondGrantTimesAllowed, act(ActionGrantRevoke), true}, {CondGrantTimesAllowed, act(ActionGrantDeny), false}, {CondGrantTimesAllowed, act(ActionGrantRequest), false},
		{CondGrantTimesRequired, grantRecord(ActionGrantApprove), true},
		{CondGrantTimesRequired, with(grantRecord(ActionGrantApprove), attribute.String(KeyTimeSource, TimeSourceObserved)), false},
		{CondGrantTimesRequired, grantRecord(ActionGrantRevoke), false},
		{CondGrantTimesUnpaired, without(grantRecord(ActionGrantApprove), KeyGrantExpiresAt), true},
		{CondGrantTimesUnpaired, grantRecord(ActionGrantApprove), false}, {CondGrantTimesUnpaired, without(grantRecord(ActionGrantApprove), KeyGrantNotBefore, KeyGrantExpiresAt), false},
		{CondGrantTargetWithoutScope, without(grantRecord(ActionGrantApprove), KeyGrantScope), true},
		{CondGrantTargetWithoutScope, grantRecord(ActionGrantApprove), false}, {CondGrantTargetWithoutScope, without(grantRecord(ActionGrantApprove), KeyGrantTargetNamespace), false},
		{CondGrantObjectMismatch, with(grantRecord(ActionGrantDeny), attribute.String(KeyObjectResource, "pods")), true},
		{CondGrantObjectMismatch, grantRecord(ActionGrantDeny), false},
		{CondGrantRequestIDMismatch, with(grantRecord(ActionGrantDeny), attribute.String(KeyRequestID, "other")), true},
		{CondGrantRequestIDMismatch, grantRecord(ActionGrantDeny), false},
		{CondGrantPhaseMismatch, with(grantRecord(ActionGrantDeny), attribute.String(KeyRecordPhase, RecordPhaseIntent)), true},
		{CondGrantPhaseMismatch, grantRecord(ActionGrantDeny), false},
		{CondPersonNamed, grantRecord(ActionGrantExpire), true},
		{CondReviewActorMismatch, with(grantRecord(ActionGrantExpire), attribute.String(KeyActorClass, "service")), true},
		{CondReviewActorMismatch, grantRecord(ActionGrantExpire), false},
	} {
		if got := Holds(tc.c, tc.attrs); got != tc.want {
			t.Errorf("%s on %v = %v, want %v", tc.c, tc.attrs, got, tc.want)
		}
	}
}

func TestGrant_Emit(t *testing.T) {
	withClock(t, idpNow)
	at := idpNow.Add(-time.Minute)
	zone := time.FixedZone("x", 2*3600)
	yes := true
	ev := func(action string) Event {
		return Event{UserName: "system:serviceaccount:example:example-controller", ActorClass: ClassController, Action: action, Verb: "update",
			Outcome: OutcomeSuccess, TimeSource: TimeSourceStored, Time: at, Preview: PreviewFalse, Version: "v1alpha1", ObjectName: "example-grant", ObjectUID: v32GrantUID,
			AffectedUser: "example-user", GrantScopeName: "example-right", GrantScope: GrantScopeView, GrantTargetNamespace: "example-ns",
			ActedByName: "example-person", ActedBySource: ActedBySourceAdmission, GrantJustificationGiven: &yes,
			GrantNotBefore: time.Date(2026, 12, 24, 12, 0, 0, 0, zone), GrantExpiresAt: time.Date(2026, 12, 24, 13, 0, 0, 0, zone)}
	}
	emit := func(e Event) map[string]attribute.Value {
		em, r := newEmitter(t, WithWriter(WriterController))
		if err := em.EmitChecked(context.Background(), e); err != nil {
			t.Fatal(err)
		}
		return attrs(only(t, r))
	}
	got := emit(ev(ActionGrantApprove))
	for k, want := range map[string]string{
		KeyRequestID: v32GrantUIDRequestID, KeyRecordPhase: RecordPhaseResult, KeyObjectAPIGroup: GrantAPIGroup, KeyObjectResource: GrantResource,
		KeyGrantNotBefore: "2026-12-24T10:00:00Z", KeyGrantExpiresAt: "2026-12-24T11:00:00Z", KeyActedByName: "example-person",
	} {
		if v, ok := got[k]; !ok || v.AsString() != want {
			t.Errorf("%s = %v (%v), want %s", k, v, ok, want)
		}
	}
	// request and deny never carry the period; expire never a person
	for _, a := range []string{ActionGrantRequest, ActionGrantDeny} {
		g := emit(ev(a))
		if _, ok := g[KeyGrantNotBefore]; ok {
			t.Errorf("%s wrote not_before", a)
		}
	}
	if g := emit(ev(ActionGrantExpire)); g[KeyActedByName].AsString() != "" || g[KeyActedBySource].AsString() != "" {
		t.Error("an expiry wrote a person")
	}
	// one time alone is not written
	one := ev(ActionGrantApprove)
	one.GrantExpiresAt = time.Time{}
	if g := emit(one); g[KeyGrantNotBefore].AsString() != "" {
		t.Error("not_before written without expires_at")
	}
	// a namespace without a scope is not written
	ns := ev(ActionGrantApprove)
	ns.GrantScope = ""
	if g := emit(ns); g[KeyGrantTargetNamespace].AsString() != "" {
		t.Error("target_namespace written without a scope")
	}
	// what Emit writes passes Check, for each action
	for _, a := range GrantStepActions {
		e := ev(a)
		if a == ActionGrantExpire {
			e.ActedByName, e.ActedBySource = "", ""
		}
		em, r := newEmitter(t, WithWriter(WriterController))
		if err := em.EmitChecked(context.Background(), e); err != nil {
			t.Fatal(err)
		}
		var list []attribute.KeyValue
		rec := only(t, r)
		rec.WalkAttributes(func(kv attribute.KeyValue) bool { list = append(list, kv); return true })
		if v := Check(WriterController, list); len(v) != 0 {
			t.Errorf("%s: Emit wrote what Check refuses: %v", a, v)
		}
	}
}
