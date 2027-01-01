package audit

// v0.38.0: the records of a person put down for deletion after a period
// (user.deletion_request, user.deletion_withdraw), the action writer's, and a
// controller's deletion of records after a period. The tests of v0.37.0 run on
// the first two as well: they are among UserAccessActions.

import (
	"slices"
	"testing"

	"go.opentelemetry.io/otel/attribute"
)

const v38ObjectUID = "00000000-0000-4000-8000-0000000000b1"

func deletionEvent(action string) Event {
	return Event{Action: action, Verb: "update", HTTPMethod: "PUT", UserName: "example-administrator", ActorClass: ClassHuman,
		Group: "example.org", Version: "v1", Resource: "examples", ObjectName: "example-object", ObjectUID: v38ObjectUID, ObjectScope: "cluster", Preview: PreviewFalse,
		RequestID: exampleReqID, AffectedUser: "example-user", AffectedUserUID: exampleUID}
}

func TestV38Deletion_RequestAndWithdraw(t *testing.T) {
	for _, a := range []string{"user.deletion_request", "user.deletion_withdraw"} {
		if !slices.Contains(UserAccessActions(), a) {
			t.Fatalf("%s is not one of UserAccessActions", a)
		}
		full := func(o string, set func(*Event)) Event {
			ev := deletionEvent(a)
			ev.RecordPhase, ev.Outcome = RecordPhaseResult, o
			set(&ev)
			return ev
		}
		for name, ev := range map[string]Event{
			"the intent":      full("", func(e *Event) { e.RecordPhase = RecordPhaseIntent }),
			"done":            full(OutcomeSuccess, func(e *Event) { e.StatusCode = 200 }),
			"failed":          full(OutcomeFailure, func(*Event) {}),
			"not known":       full(OutcomeUnknown, func(*Event) {}),
			"refused, looked": full(OutcomeDenied, func(e *Event) { e.DenialReason = DenialReasonStateConflict }),
		} {
			got := emitAccess(t, WriterAction, ev)
			for k, want := range map[string]string{KeyAffectedUser: "example-user", KeyAffectedUserUID: exampleUID, KeyObjectUID: v38ObjectUID, KeyRequestID: exampleReqID, KeyUserName: "example-administrator"} {
				if v := valOfString(got, k); v != want {
					t.Errorf("%s, %s: %s is %q, want %q", a, name, k, v, want)
				}
			}
			if v := Check(WriterAction, got); len(v) != 0 {
				t.Errorf("%s, %s: Check = %v", a, name, v)
			}
			if _, there := valOf(got, KeyIncomplete); there {
				t.Errorf("%s, %s: marked %v", a, name, incompleteMarkers(got))
			}
		}
		// refused before anybody was looked up: the short form, with no name and no text for an id
		short := full(OutcomeDenied, func(e *Event) { e.DenialReason, e.AffectedUserUID = DenialReasonNotAdministrator, "person@example.org" })
		got := emitAccess(t, WriterAction, short)
		for _, k := range []string{KeyAffectedUser, KeyAffectedUserUID, KeyObjectName} {
			if _, there := valOf(got, k); there {
				t.Errorf("%s refused before the lookup: %s is on the record", a, k)
			}
		}
		if m := incompleteMarkers(got); !slices.Equal(m, []string{MarkerRefusedValue}) {
			t.Errorf("%s refused before the lookup: marked %v", a, m)
		}
		if v := Check(WriterAction, got); len(v) != 0 {
			t.Errorf("%s refused before the lookup: Check = %v", a, v)
		}
	}
}

// The verb and the method are those of the write: none is bound to the actions.
func TestV38Deletion_PatchAndCreate(t *testing.T) {
	for _, a := range []string{"user.deletion_request", "user.deletion_withdraw"} {
		for verb, method := range map[string]string{"patch": "PATCH", "create": "POST"} {
			for _, phase := range []string{RecordPhaseIntent, RecordPhaseResult} {
				ev := deletionEvent(a)
				ev.Verb, ev.HTTPMethod, ev.RecordPhase = verb, method, phase
				if phase == RecordPhaseResult {
					ev.Outcome = OutcomeSuccess
				}
				got := emitAccess(t, WriterAction, ev)
				if valOfString(got, KeyVerb) != verb || valOfString(got, KeyHTTPMethod) != method {
					t.Errorf("%s, %s: the verb is %q and the method %q, want %s and %s", a, phase, valOfString(got, KeyVerb), valOfString(got, KeyHTTPMethod), verb, method)
				}
				if v := Check(WriterAction, got); len(v) != 0 {
					t.Errorf("%s, %s, %s: Check = %v", a, phase, verb, v)
				}
				if _, there := valOf(got, KeyIncomplete); there {
					t.Errorf("%s, %s, %s: marked %v", a, phase, verb, incompleteMarkers(got))
				}
			}
		}
	}
}

func TestV38Deletion_AfterAPeriod(t *testing.T) {
	for _, a := range []string{"accountinvitation.retention_delete", "userlifecycle.retention_delete"} {
		for _, uid := range []string{exampleUID, ""} {
			ev := deletionEvent(a)
			ev.Verb, ev.HTTPMethod, ev.UserName, ev.ActorClass = "delete", "DELETE", "system:serviceaccount:example-ns:example", ClassController
			ev.AffectedUser, ev.AffectedUserUID = "", uid
			ev.RecordPhase = RecordPhaseIntent
			intent := emitAccess(t, WriterController, ev)
			ev.RecordPhase, ev.Outcome, ev.StatusCode = RecordPhaseResult, OutcomeSuccess, 200
			result := emitAccess(t, WriterController, ev)
			for name, rec := range map[string][]attribute.KeyValue{"the intent": intent, "the result": result} {
				if v := Check(WriterController, rec); len(v) != 0 {
					t.Errorf("%s, %s, id %q: Check = %v", a, name, uid, v)
				}
				if valOfString(rec, KeyObjectUID) != v38ObjectUID || valOfString(rec, KeyRequestID) != exampleReqID || valOfString(rec, KeyAffectedUserUID) != uid {
					t.Errorf("%s, %s, id %q: the object, the request or the id is not as given: %v", a, name, uid, rec)
				}
				if _, there := valOf(rec, KeyIncomplete); there {
					t.Errorf("%s, %s, id %q: marked %v", a, name, uid, incompleteMarkers(rec))
				}
			}
			if _, there := valOf(intent, KeyOutcome); there {
				t.Errorf("%s: the intent has an outcome", a)
			}
		}
	}
}
