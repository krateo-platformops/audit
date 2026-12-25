package audit

// v0.35.0: the person who did one of the three steps of a grant that a person does (grant.request,
// grant.approve, grant.deny) can be named as not known: the key and its source are absent and the
// marker acted_by_name is in krateo.audit.incomplete. A step with no named person stays visible.

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/otel/attribute"
)

var personSteps = []string{ActionGrantRequest, ActionGrantApprove, ActionGrantDeny}

func markedActedBy(attrs []attribute.KeyValue) []attribute.KeyValue {
	return with(attrs, attribute.String(KeyIncomplete, MarkerActedByName))
}

func TestActedBy_TheMarkExcusesTheNameOfThePersonSteps(t *testing.T) {
	for _, a := range personSteps {
		noName := without(grantRecord(a), KeyActedByName, KeyActedBySource)
		got := Check(WriterController, markedActedBy(noName))
		if !slicesEqualViolations(got, []Violation{{Key: KeyActedByName, Reason: ReasonIncomplete}}) {
			t.Errorf("%s without a name, marked: %v, want only incomplete for the name", a, got)
		}
		if has(Check(WriterController, noName), miss(KeyActedByName)) == false {
			t.Errorf("%s without a name and no mark is not reported as missing", a)
		}
		// the name and the mark together are a finding
		both := Check(WriterController, markedActedBy(grantRecord(a)))
		if !has(both, Violation{Key: KeyActedByName, Reason: ReasonMarkedButPresent}) {
			t.Errorf("%s with the name and the mark: %v, want marked-but-present", a, both)
		}
		// the mark excuses the name and nothing else: the person the step was about is still required
		noUser := markedActedBy(without(grantRecord(a), KeyActedByName, KeyActedBySource, KeyAffectedUser))
		if got := Check(WriterController, noUser); !has(got, miss(KeyAffectedUser)) {
			t.Errorf("%s without the name and the affected user, marked: %v, want the affected user missing", a, got)
		}
		// the source still goes with the name
		if got := Check(WriterController, markedActedBy(without(grantRecord(a), KeyActedByName))); !has(got, un(KeyActedBySource)) {
			t.Errorf("%s with a source and no name, marked: %v", a, got)
		}
	}
}

func slicesEqualViolations(a, b []Violation) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// grant.expire has nobody to name, so the mark is refused. grant.revoke: a name; or no name and the marker
// (the person is not known); or neither (the program revoked it itself). Name and marker together are a finding.
func TestActedBy_ExpireAndRevoke(t *testing.T) {
	expire := without(grantRecord(ActionGrantExpire), KeyActedByName, KeyActedBySource)
	if got := Check(WriterController, expire); len(got) != 0 {
		t.Errorf("an expiry: %v", got)
	}
	if got := Check(WriterController, markedActedBy(expire)); !has(got, Violation{Key: KeyIncomplete, Reason: ReasonBadFormat}) {
		t.Errorf("an expiry marked acted_by_name: %v, want the list refused", got)
	}
	revoke := without(grantRecord(ActionGrantRevoke), KeyActedByName, KeyActedBySource)
	if got := Check(WriterController, revoke); len(got) != 0 {
		t.Errorf("a revoke without a name: %v", got)
	}
	if got := Check(WriterController, markedActedBy(revoke)); !slicesEqualViolations(got, []Violation{{Key: KeyActedByName, Reason: ReasonIncomplete}}) {
		t.Errorf("a revoke without a name, marked: %v, want only incomplete for the name", got)
	}
	if got := Check(WriterController, markedActedBy(grantRecord(ActionGrantRevoke))); !has(got, Violation{Key: KeyActedByName, Reason: ReasonMarkedButPresent}) {
		t.Errorf("a revoke with a name and the mark: %v, want marked-but-present", got)
	}
	// a name and the mark on a membership.leave stay valid, as in v0.34.0
	leave := with(baseRecord(WriterController), attribute.String(KeyAction, ActionMembershipLeave), attribute.String(KeyActedByName, "example-person"), attribute.String(KeyActedBySource, ActedBySourceAdmission))
	if got := Check(WriterController, markedActedBy(leave)); has(got, Violation{Key: KeyActedByName, Reason: ReasonMarkedButPresent}) {
		t.Errorf("name and mark on a membership.leave: %v", got)
	}
}

func valOfString(a []attribute.KeyValue, k string) string {
	v, _ := valOf(a, k)
	return v.AsString()
}

func actedByEvent(action string, more func(*Event)) Event {
	yes := true
	ev := Event{UserName: "system:serviceaccount:example:example-controller", ActorClass: ClassController, Action: action, Verb: "update",
		Outcome: OutcomeSuccess, TimeSource: TimeSourceStored, Time: idpNow.Add(-time.Minute), Preview: PreviewFalse, Version: "v1alpha1", ObjectName: "example-grant", ObjectUID: v32GrantUID,
		AffectedUser: "example-user", GrantScopeName: "example-right", GrantScope: GrantScopeView, GrantTargetNamespace: "example-ns",
		ActedByName: "example-person", ActedBySource: ActedBySourceAdmission, GrantJustificationGiven: &yes,
		GrantNotBefore: idpNow.Add(-time.Hour), GrantExpiresAt: idpNow.Add(time.Hour)}
	if more != nil {
		more(&ev)
	}
	return ev
}

func emitGrantStep(t *testing.T, ev Event) []attribute.KeyValue {
	t.Helper()
	e, r := newEmitter(t, WithWriter(WriterController))
	if err := e.EmitChecked(context.Background(), ev); err != nil {
		t.Fatal(err)
	}
	var out []attribute.KeyValue
	rec := only(t, r)
	rec.WalkAttributes(func(kv attribute.KeyValue) bool { out = append(out, kv); return true })
	return out
}

func TestActedBy_EmitNamesAGapAndNeverInventsAName(t *testing.T) {
	withClock(t, idpNow)
	for _, a := range personSteps {
		got := emitGrantStep(t, actedByEvent(a, func(e *Event) { e.ActedByName, e.ActedBySource = "", "" }))
		if _, here := valOf(got, KeyActedByName); here {
			t.Errorf("%s: a name was written", a)
		}
		if _, here := valOf(got, KeyActedBySource); here {
			t.Errorf("%s: a source was written", a)
		}
		if m := valOfStrings(got, KeyIncomplete); !containsString(m, MarkerActedByName) {
			t.Errorf("%s without a name: the record is marked %v", a, m)
		}
		if bad := Check(WriterController, got); !slicesEqualViolations(bad, []Violation{{Key: KeyActedByName, Reason: ReasonIncomplete}}) {
			t.Errorf("%s without a name: Check says %v, want incomplete for the name only", a, bad)
		}
		// a name: no mark, nothing changed
		named := emitGrantStep(t, actedByEvent(a, nil))
		if m := valOfStrings(named, KeyIncomplete); containsString(m, MarkerActedByName) {
			t.Errorf("%s with a name is marked %v", a, m)
		}
		if bad := Check(WriterController, named); len(bad) != 0 {
			t.Errorf("%s with a name: %v", a, bad)
		}
		// a name that cannot be written is no name: the gap is named, nothing is invented
		bad := emitGrantStep(t, actedByEvent(a, func(e *Event) { e.ActedByName = "a\x00b" }))
		if _, here := valOf(bad, KeyActedByName); here {
			t.Errorf("%s: a name with a control character was written", a)
		}
		if m := valOfStrings(bad, KeyIncomplete); !containsString(m, MarkerActedByName) {
			t.Errorf("%s with an unwritable name: the record is marked %v", a, m)
		}
	}
	// no mark on an expiry without a person
	got := emitGrantStep(t, actedByEvent(ActionGrantExpire, func(e *Event) { e.ActedByName, e.ActedBySource = "", "" }))
	if m := valOfStrings(got, KeyIncomplete); containsString(m, MarkerActedByName) {
		t.Errorf("an expiry without a person is marked %v", m)
	}
	if bad := Check(WriterController, got); len(bad) != 0 {
		t.Errorf("an expiry without a person: %v", bad)
	}
}

func TestActedBy_EmitARevoke(t *testing.T) {
	withClock(t, idpNow)
	noName := func(e *Event) { e.ActedByName, e.ActedBySource = "", "" }
	marked := func(attrs []attribute.KeyValue) bool {
		return containsString(valOfStrings(attrs, KeyIncomplete), MarkerActedByName)
	}
	// no name and nothing said: not known, marked
	got := emitGrantStep(t, actedByEvent(ActionGrantRevoke, noName))
	if !marked(got) {
		t.Errorf("a revoke without a name and without ActedByProgram is not marked")
	}
	if bad := Check(WriterController, got); !slicesEqualViolations(bad, []Violation{{Key: KeyActedByName, Reason: ReasonIncomplete}}) {
		t.Errorf("a revoke without a name: Check says %v, want incomplete for the name only", bad)
	}
	// the program did it itself: no name, no marker
	got = emitGrantStep(t, actedByEvent(ActionGrantRevoke, func(e *Event) { noName(e); e.ActedByProgram = true }))
	if marked(got) {
		t.Errorf("a revoke the program did itself is marked")
	}
	if _, here := valOf(got, KeyActedByName); here {
		t.Errorf("a revoke the program did itself has a name")
	}
	if bad := Check(WriterController, got); len(bad) != 0 {
		t.Errorf("a revoke the program did itself: %v", bad)
	}
	// a name: as before, no marker
	got = emitGrantStep(t, actedByEvent(ActionGrantRevoke, nil))
	if marked(got) {
		t.Errorf("a revoke with a name is marked")
	}
	if bad := Check(WriterController, got); len(bad) != 0 {
		t.Errorf("a revoke with a name: %v", bad)
	}
	// a name that cannot be written is no name; the field does not say it was the program
	got = emitGrantStep(t, actedByEvent(ActionGrantRevoke, func(e *Event) { e.ActedByName = "a\x00b" }))
	if !marked(got) {
		t.Errorf("a revoke with an unwritable name is not marked")
	}
	// a name and the field together: the name is written, the field is ignored, Emit says so
	e, r := newEmitter(t, WithWriter(WriterController))
	err := e.EmitChecked(context.Background(), actedByEvent(ActionGrantRevoke, func(ev *Event) { ev.ActedByProgram = true }))
	if !errors.Is(err, ErrActedByProgramHasName) {
		t.Errorf("a revoke with a name and ActedByProgram: error %v, want ErrActedByProgramHasName", err)
	}
	var list []attribute.KeyValue
	rec := only(t, r)
	rec.WalkAttributes(func(kv attribute.KeyValue) bool { list = append(list, kv); return true })
	if v, here := valOf(list, KeyActedByName); !here || v.AsString() != "example-person" {
		t.Errorf("the name is not written: %v %v", v, here)
	}
	if marked(list) {
		t.Errorf("a revoke with a name and ActedByProgram is marked")
	}
	// ActedByProgram on another step says nothing and gives no error
	for _, a := range personSteps {
		if err := emitErr(t, actedByEvent(a, func(ev *Event) { ev.ActedByProgram = true })); err != nil {
			t.Errorf("%s with ActedByProgram: %v", a, err)
		}
	}
}

func emitErr(t *testing.T, ev Event) error {
	t.Helper()
	e, _ := newEmitter(t, WithWriter(WriterController))
	return e.EmitChecked(context.Background(), ev)
}

func valOfStrings(a []attribute.KeyValue, k string) []string {
	v, ok := valOf(a, k)
	if !ok {
		return nil
	}
	return strings.Split(v.AsString(), ",")
}

func containsString(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}
