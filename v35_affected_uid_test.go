package audit

// v0.35.0: krateo.audit.affected_user.uid is optional on user.delete, for the controller writer.

import (
	"slices"
	"testing"

	"go.opentelemetry.io/otel/attribute"
)

func userDeleteEvent(action, uid string) Event {
	return Event{Action: action, Verb: "delete", Outcome: OutcomeSuccess, ServerAddress: "h", AffectedUser: "example-person", AffectedUserUID: uid,
		Cause: CauseRef{Version: "v1", Resource: "users", Name: "example-user-cr", UID: "00000000-0000-4000-8000-000000000009", Group: "example.krateo.io", Generation: 1}}
}

// The controller writer may write the key on exactly these actions, of every action the library knows.
func TestAffectedUID_TheActionsThatMayHaveIt(t *testing.T) {
	allowed := []string{ActionMembershipJoin, ActionMembershipLeave, ActionMembershipBaseline, ActionMembershipRequest, ActionMembershipWithdraw, ActionUserDelete,
		"deactivate.user", "reactivate.user", "session.logout", "revoke.client_grant", ActionAccountInvitationRetentionDelete, ActionUserLifecycleRetentionDelete} // v0.38.0
	uid := attribute.String(KeyAffectedUserUID, exampleUID)
	for _, a := range slices.Concat(notAllowedActions, notAllowedConstants, []string{"user.create", "user.delete.example"}) {
		rec := with(baseRecord(WriterController), attribute.String(KeyAction, a), uid)
		want := !slices.Contains(allowed, a)
		if got := has(Check(WriterController, rec), un(KeyAffectedUserUID)); got != want {
			t.Errorf("%s with the id: unexpected is %v, want %v", a, got, want)
		}
		if got := slices.Contains(notAllowedFindings(WriterController, rec), notAllowedFinding{NotAllowedUnexpectedKey, KeyAffectedUserUID}); got != want {
			t.Errorf("%s with the id: the report of Emit is %v, want %v", a, got, want)
		}
	}
	if got := Check(WriterController, with(without(baseRecord(WriterController), KeyAction), uid)); !has(got, un(KeyAffectedUserUID)) {
		t.Errorf("a record without an action, with the id: %v, want unexpected", got)
	}
}

// On user.delete the record with the id and the record without it get the same answer.
func TestAffectedUID_OptionalOnUserDelete(t *testing.T) {
	base := with(baseRecord(WriterController), attribute.String(KeyAction, ActionUserDelete), attribute.String(KeyAffectedUser, "example-person"))
	bare := Check(WriterController, base)
	for _, v := range bare {
		if v.Key == KeyAffectedUserUID || v.Key == KeyIncomplete {
			t.Errorf("a user.delete without the id: %v", v)
		}
	}
	if got := Check(WriterController, with(base, attribute.String(KeyAffectedUserUID, exampleUID))); !slicesEqualViolations(got, bare) {
		t.Errorf("a user.delete with the id: %v, without it: %v", got, bare)
	}
	for bad, reason := range map[string]Reason{"": ReasonEmpty, "a\x00b": ReasonBadFormat} {
		if got := Check(WriterController, with(base, attribute.String(KeyAffectedUserUID, bad))); !has(got, Violation{Key: KeyAffectedUserUID, Reason: reason}) {
			t.Errorf("a user.delete with the id %q: %v, want %s", bad, got, reason)
		}
	}
}

func TestAffectedUID_OtherWritersOnUserDelete(t *testing.T) {
	uid := attribute.String(KeyAffectedUserUID, exampleUID)
	for w, reason := range map[Writer]Reason{WriterRequest: ReasonUnexpected, WriterAction: ReasonUnexpected, WriterIdentityProvider: ReasonUnexpected,
		WriterGateway: ReasonNotForWriter, WriterPAM: ReasonNotForWriter} {
		if got := Check(w, with(baseRecord(w), attribute.String(KeyAction, ActionUserDelete), uid)); !has(got, Violation{Key: KeyAffectedUserUID, Reason: reason}) {
			t.Errorf("the %s writer, a user.delete with the id: %v, want %s", w, got, reason)
		}
	}
}

func TestAffectedUID_EmitOnUserDelete(t *testing.T) {
	marked := func(a []attribute.KeyValue) bool {
		return containsString(valOfStrings(a, KeyIncomplete), "affected_user_uid")
	}
	got := emitAccess(t, WriterController, userDeleteEvent(ActionUserDelete, exampleUID))
	if v, ok := valOf(got, KeyAffectedUserUID); !ok || v.AsString() != exampleUID {
		t.Errorf("the id is not written: %v %v", v, ok)
	}
	bare := emitAccess(t, WriterController, userDeleteEvent(ActionUserDelete, ""))
	if _, ok := valOf(bare, KeyAffectedUserUID); ok {
		t.Error("an id nobody gave is written")
	}
	if marked(got) || marked(bare) {
		t.Errorf("a user.delete is marked affected_user_uid: with the id %v, without it %v", marked(got), marked(bare))
	}
	// the key is the only difference between the two records, and Check says the same of both
	if a, b := Check(WriterController, got), Check(WriterController, bare); !slicesEqualViolations(a, b) {
		t.Errorf("with the id: %v, without it: %v", a, b)
	}
	if a, b := len(got), len(bare); a != b+1 {
		t.Errorf("%d attributes with the id, %d without it", a, b)
	}
	if got := emitAccess(t, WriterController, userDeleteEvent(ActionAccessRequestExpire, exampleUID)); !has(Check(WriterController, got), un(KeyAffectedUserUID)) {
		t.Error("an accessrequest.expire with the id is not a finding")
	}
}
