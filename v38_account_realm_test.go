package audit

// v0.38.0: krateo.audit.identity_provider.realm, the realm the account id
// belongs to, is optional on nine actions of the controller and action writers.

import (
	"slices"
	"strings"
	"testing"

	"go.opentelemetry.io/otel/attribute"
)

// notRealms are texts that are no realm_name.
var notRealms = []string{"example?realm", "example\nrealm", "example\u200brealm", strings.Repeat("r", 129)}

// realmEvents are complete Events of the writers' actions, by writer.
func realmEvents() map[Writer][]Event {
	out := map[Writer][]Event{}
	for _, a := range []string{"deactivate.user", "reactivate.user", "session.logout", "revoke.client_grant"} {
		out[WriterController] = append(out[WriterController], personIDEvent(a, exampleUID))
	}
	del := userDeleteEvent(ActionUserDelete, exampleUID)
	del.UserName, del.ActorClass = "system:serviceaccount:example-ns:example", ClassController
	out[WriterController] = append(out[WriterController], del)
	for _, a := range UserAccessActions() {
		ev := deletionEvent(a)
		ev.RecordPhase, ev.Outcome, ev.StatusCode = RecordPhaseResult, OutcomeSuccess, 200
		out[WriterAction] = append(out[WriterAction], ev)
	}
	return out
}

func TestV38Realm_TheActions(t *testing.T) {
	want := []string{"deactivate.user", "reactivate.user", "session.logout", "revoke.client_grant", "user.delete", "user.deactivate", "user.reactivate", "user.deletion_request", "user.deletion_withdraw"}
	if got := AccountRealmActions(); !slices.Equal(got, want) {
		t.Fatalf("AccountRealmActions() = %v", got)
	}
	AccountRealmActions()[0] = "x"
	if AccountRealmActions()[0] == "x" {
		t.Error("a caller can change AccountRealmActions")
	}
	realm := attribute.String(KeyIdentityProviderRealm, "example-realm")
	for _, w := range []Writer{WriterController, WriterAction} {
		for _, a := range slices.Concat(notAllowedActions, notAllowedConstants, []string{"user.create", "user.delete.example"}) {
			rec := with(baseRecord(w), attribute.String(KeyAction, a), realm)
			may := slices.Contains(want, a) || w == WriterAction && a == ActionAuditCompare
			if got := has(Check(w, rec), un(KeyIdentityProviderRealm)); got == may {
				t.Errorf("%s writer, %s with the realm: unexpected is %v", w, a, got)
			}
			if got := slices.Contains(notAllowedFindings(w, rec), notAllowedFinding{NotAllowedUnexpectedKey, KeyIdentityProviderRealm}); got == may {
				t.Errorf("%s writer, %s with the realm: the report of Emit is %v", w, a, got)
			}
			if got := RequiredKeys(w, without(rec, KeyIdentityProviderRealm)); slices.Contains(got, KeyIdentityProviderRealm) != (w == WriterAction && a == ActionAuditCompare) {
				t.Errorf("%s writer, %s: the realm is required: %v", w, a, got)
			}
		}
	}
	for _, w := range []Writer{WriterRequest, WriterGateway, WriterPAM} {
		if got := Check(w, with(baseRecord(w), attribute.String(KeyAction, ActionUserDelete), realm)); !has(got, vio(KeyIdentityProviderRealm, ReasonNotForWriter)) {
			t.Errorf("%s writer with the realm: %v", w, got)
		}
	}
}

// With the realm and without it the record gets the same answer, and the realm
// is the only difference between the two. What is no realm_name is left out
// with no mark.
func TestV38Realm_OptionalAndNeverMarked(t *testing.T) {
	for w, evs := range realmEvents() {
		for _, ev := range evs {
			bare := emitAccess(t, w, ev)
			if v := Check(w, bare); len(v) != 0 {
				t.Errorf("%s without the realm: Check = %v", ev.Action, v)
			}
			if _, there := valOf(bare, KeyIncomplete); there {
				t.Errorf("%s without the realm: marked %v", ev.Action, incompleteMarkers(bare))
			}
			ev.IdentityProvider.Realm = "example-realm"
			full := emitAccess(t, w, ev)
			if got := valOfString(full, KeyIdentityProviderRealm); got != "example-realm" {
				t.Errorf("%s: the realm is %q", ev.Action, got)
			}
			if v := Check(w, full); len(v) != 0 {
				t.Errorf("%s with the realm: Check = %v", ev.Action, v)
			}
			if len(full) != len(bare)+1 {
				t.Errorf("%s: %d attributes with the realm, %d without it", ev.Action, len(full), len(bare))
			}
			for _, bad := range notRealms {
				ev.IdentityProvider.Realm = bad
				got := emitAccess(t, w, ev)
				if _, there := valOf(got, KeyIdentityProviderRealm); there || len(got) != len(bare) {
					t.Errorf("%s: %q is written as the realm, or the record is another: %v", ev.Action, bad, got)
				}
				if _, there := valOf(got, KeyIncomplete); there {
					t.Errorf("%s with %q left out: marked %v", ev.Action, bad, incompleteMarkers(got))
				}
				if v := Check(w, with(bare, attribute.String(KeyIdentityProviderRealm, bad))); !slicesEqualViolations(v, []Violation{vio(KeyIdentityProviderRealm, ReasonBadFormat)}) {
					t.Errorf("%s with the realm %q: Check = %v, want bad-format", ev.Action, bad, v)
				}
			}
		}
	}
}

// A refusal made before the person was looked up names no account, so it has
// no realm either.
func TestV38Realm_NotOnARefusalBeforeTheLookup(t *testing.T) {
	for _, a := range UserAccessActions() {
		ev := deletionEvent(a)
		ev.RecordPhase, ev.Outcome, ev.DenialReason = RecordPhaseResult, OutcomeDenied, DenialReasonNotAdministrator
		ev.AffectedUser, ev.AffectedUserUID, ev.ObjectName = "", "", ""
		ev.IdentityProvider.Realm = "example-realm"
		got := emitAccess(t, WriterAction, ev)
		if _, there := valOf(got, KeyIdentityProviderRealm); there {
			t.Errorf("%s: the realm is on the record", a)
		}
		if m := incompleteMarkers(got); !slices.Equal(m, []string{MarkerRefusedValue}) {
			t.Errorf("%s: marked %v, want refused_value", a, m)
		}
		if v := Check(WriterAction, got); len(v) != 0 {
			t.Errorf("%s: Check = %v", a, v)
		}
		if v := Check(WriterAction, with(got, attribute.String(KeyIdentityProviderRealm, "example-realm"))); !has(v, early(KeyIdentityProviderRealm)) {
			t.Errorf("%s with the realm: Check = %v", a, v)
		}
		ev.IdentityProvider.Realm = ""
		if got := emitAccess(t, WriterAction, ev); valOfString(got, KeyIncomplete) != "" {
			t.Errorf("%s without the realm: marked %v", a, incompleteMarkers(got))
		}
	}
}
