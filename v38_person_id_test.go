package audit

// v0.38.0: krateo.audit.affected_user.uid is optional on some actions of the
// controller writer, and only ever a UUID there.

import (
	"slices"
	"testing"

	"go.opentelemetry.io/otel/attribute"
)

// notPersonIDs are texts that are no id: a name, an address, an id that holds a
// name, a UUID in capitals and one with more around it.
var notPersonIDs = []string{"example-person", "person@example.org", "f:" + exampleUID + ":example-person", "0B7C1D2E-0000-4000-8000-000000000001", exampleUID + " ", "0"}

func personIDEvent(action, uid string) Event {
	return Event{Action: action, Verb: "update", Outcome: OutcomeSuccess, UserName: "system:serviceaccount:example-ns:example", ActorClass: ClassController,
		ServerAddress: "idp.example.org", AffectedUser: "example-person", AffectedUserUID: uid}
}

func TestV38PersonID_TheActions(t *testing.T) {
	want := []string{"deactivate.user", "reactivate.user", "session.logout", "revoke.client_grant", "accountinvitation.retention_delete", "userlifecycle.retention_delete"}
	if got := PersonIDActions(); !slices.Equal(got, want) {
		t.Fatalf("PersonIDActions() = %v", got)
	}
	PersonIDActions()[0] = "x"
	if PersonIDActions()[0] == "x" {
		t.Error("a caller can change PersonIDActions")
	}
}

// With the id and without it the record gets the same answer, and the id is the
// only difference between the two.
func TestV38PersonID_OptionalAndNeverMarked(t *testing.T) {
	for _, a := range PersonIDActions() {
		for _, o := range []string{OutcomeSuccess, OutcomeFailure, OutcomeDenied} {
			ev := personIDEvent(a, exampleUID)
			ev.Outcome = o
			full := emitAccess(t, WriterController, ev)
			ev.AffectedUserUID = ""
			bare := emitAccess(t, WriterController, ev)
			if got := valOfString(full, KeyAffectedUserUID); got != exampleUID {
				t.Errorf("%s %s: the id is %q", a, o, got)
			}
			if _, there := valOf(bare, KeyAffectedUserUID); there {
				t.Errorf("%s %s: an id nobody gave is written", a, o)
			}
			if x, y := Check(WriterController, full), Check(WriterController, bare); !slicesEqualViolations(x, y) || len(y) != 0 {
				t.Errorf("%s %s: with the id %v, without it %v", a, o, x, y)
			}
			if len(full) != len(bare)+1 {
				t.Errorf("%s %s: %d attributes with the id, %d without it", a, o, len(full), len(bare))
			}
			if slices.Contains(append(incompleteMarkers(full), incompleteMarkers(bare)...), MarkerAffectedUserUID) {
				t.Errorf("%s %s: marked %s", a, o, MarkerAffectedUserUID)
			}
		}
	}
}

// A refusal made before the person was looked up has no id: the writer gives
// none, and the record conforms with no mark.
func TestV38PersonID_ARefusalBeforeTheLookupHasNone(t *testing.T) {
	for _, a := range PersonIDActions() {
		ev := personIDEvent(a, "")
		ev.Outcome, ev.DenialReason = OutcomeDenied, DenialReasonEndpointNotAllowed
		got := emitAccess(t, WriterController, ev)
		if _, there := valOf(got, KeyAffectedUserUID); there {
			t.Errorf("%s: the id is on the record", a)
		}
		if v := Check(WriterController, got); len(v) != 0 {
			t.Errorf("%s: Check = %v", a, v)
		}
		if _, there := valOf(got, KeyIncomplete); there {
			t.Errorf("%s: marked %v", a, incompleteMarkers(got))
		}
	}
}

// A name or an address in the field does not reach the record, and Check
// reports one that did.
func TestV38PersonID_ANameOrAnAddressIsNoID(t *testing.T) {
	for _, a := range PersonIDActions() {
		for _, bad := range notPersonIDs {
			ev := personIDEvent(a, bad)
			ev.RecordPhase, ev.RequestID = RecordPhaseResult, exampleReqID
			got := emitAccess(t, WriterController, ev)
			if v, there := valOf(got, KeyAffectedUserUID); there {
				t.Errorf("%s: %q is written as the id", a, v.AsString())
			}
			if v := Check(WriterController, got); len(v) != 0 {
				t.Errorf("%s with %q left out: Check = %v", a, bad, v)
			}
			if key, ok := RecordKeyOf(got); !ok || key != ev.RecordKey() {
				t.Errorf("%s with %q: the key of the Event is %q, of the record %q", a, bad, ev.RecordKey(), key)
			}
			if v := Check(WriterController, with(got, attribute.String(KeyAffectedUserUID, bad))); !slicesEqualViolations(v, []Violation{un(KeyAffectedUserUID)}) {
				t.Errorf("%s with the id %q: Check = %v, want unexpected", a, bad, v)
			}
		}
	}
	// the control: another action's id is judged as before
	rec := with(baseRecord(WriterController), attribute.String(KeyAction, ActionMembershipJoin), attribute.String(KeyAffectedUserUID, "example-id"))
	if got := Check(WriterController, rec); has(got, un(KeyAffectedUserUID)) {
		t.Errorf("a %s with an id that is no UUID: %v", ActionMembershipJoin, got)
	}
}
