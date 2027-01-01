package audit

// v0.34.0: where a membership came from, the baseline of memberships, local accounts and invitations,
// the Helm hook, and the newsletter action.

import (
	"slices"
	"strings"
	"testing"

	"go.opentelemetry.io/otel/attribute"
)

func ctlViolations(a []attribute.KeyValue) []string {
	var out []string
	for _, v := range Check(WriterController, a) {
		if strings.HasPrefix(v.Key, "krateo.audit.membership.") || v.Key == KeyBaselineGroups || v.Key == KeyGroupMemberCount ||
			v.Key == KeyHelmHook || v.Key == KeyIncomplete || v.Key == KeyAffectedUserUID {
			out = append(out, v.Key+": "+string(v.Reason))
		}
	}
	return out
}

func membershipEvent(action string, more func(*Event)) Event {
	ev := Event{Action: action, Verb: "create", Outcome: OutcomeSuccess, ServerAddress: "h", MembershipGroup: "/org-a/dev", AffectedUser: "example-person"}
	if more != nil {
		more(&ev)
	}
	return ev
}

func TestV33RC2_OriginIsWrittenOnlyWithItsReference(t *testing.T) {
	inv := func(e *Event) {
		e.MembershipOrigin, e.OriginRefAPIGroup, e.OriginRefResource, e.OriginRefUID = "invitation", "identity.krateo.io", "accountinvitations", "uid-1"
		e.OriginRefNamespace, e.OriginRefName = "example-ns", "example-person"
	}
	a := emitAccess(t, WriterController, membershipEvent(ActionMembershipJoin, inv))
	for _, k := range []string{KeyMembershipOrigin, KeyMembershipOriginRefAPIGroup, KeyMembershipOriginRefResource, KeyMembershipOriginRefUID, KeyMembershipOriginRefNamespace, KeyMembershipOriginRefName} {
		if _, ok := valOf(a, k); !ok {
			t.Errorf("%s missing from an invitation's membership", k)
		}
	}
	if v := ctlViolations(a); len(v) != 0 {
		t.Errorf("Check refuses the invitation record: %v", v)
	}
	// an access request never carries a name or a namespace
	b := emitAccess(t, WriterController, membershipEvent(ActionMembershipJoin, func(e *Event) {
		inv(e)
		e.MembershipOrigin, e.OriginRefResource = "access_request", "accessrequests"
	}))
	for _, k := range []string{KeyMembershipOriginRefNamespace, KeyMembershipOriginRefName} {
		if _, ok := valOf(b, k); ok {
			t.Errorf("%s written for an access request", k)
		}
	}
	// a reference that is not whole: origin is not known, never "direct"
	c := emitAccess(t, WriterController, membershipEvent(ActionMembershipLeave, func(e *Event) {
		e.MembershipOrigin, e.OriginRefAPIGroup, e.OriginRefResource = "invitation", "identity.krateo.io", "accountinvitations"
	}))
	if _, ok := valOf(c, KeyMembershipOrigin); ok {
		t.Errorf("an invitation with no uid was written as an origin")
	}
	if !slices.Contains(incompleteMarkers(c), "membership_origin") {
		t.Errorf("markers = %v, want membership_origin", incompleteMarkers(c))
	}
	// nothing said: not known, marked, never direct
	d := emitAccess(t, WriterController, membershipEvent(ActionMembershipJoin, nil))
	if _, ok := valOf(d, KeyMembershipOrigin); ok || !slices.Contains(incompleteMarkers(d), "membership_origin") {
		t.Errorf("an unknown origin: key written=%v markers=%v", ok, incompleteMarkers(d))
	}
	// direct
	e := emitAccess(t, WriterController, membershipEvent(ActionMembershipJoin, func(e *Event) { e.MembershipOrigin = "direct" }))
	if v, ok := valOf(e, KeyMembershipOrigin); !ok || v.AsString() != "direct" {
		t.Errorf("direct not written")
	}
}

func TestV33RC2_ALeaveWithoutWhoCausedItIsMarked(t *testing.T) {
	a := emitAccess(t, WriterController, membershipEvent(ActionMembershipLeave, func(e *Event) { e.MembershipOrigin = "direct" }))
	if !slices.Contains(incompleteMarkers(a), "acted_by_name") {
		t.Errorf("markers = %v, want acted_by_name", incompleteMarkers(a))
	}
	b := emitAccess(t, WriterController, membershipEvent(ActionMembershipLeave, func(e *Event) {
		e.MembershipOrigin, e.ActedByName, e.ActedBySource = "direct", "example-admin", "admission"
	}))
	if slices.Contains(incompleteMarkers(b), "acted_by_name") {
		t.Errorf("marked although the person is known")
	}
	c := emitAccess(t, WriterController, membershipEvent(ActionMembershipJoin, func(e *Event) { e.MembershipOrigin = "direct" }))
	if slices.Contains(incompleteMarkers(c), "acted_by_name") {
		t.Errorf("a join is marked acted_by_name")
	}
}

func TestV33RC2_TheBaselineHasThreeShapes(t *testing.T) {
	n := func(v int64) *int64 { return &v }
	person := emitAccess(t, WriterController, membershipEvent(ActionMembershipBaseline, func(e *Event) { e.GroupMemberCount = n(3); e.AffectedUserUID = "uid-1" }))
	empty := emitAccess(t, WriterController, Event{Action: ActionMembershipBaseline, Verb: "get", Outcome: OutcomeSuccess, ServerAddress: "h", MembershipGroup: "/org-a/empty", GroupMemberCount: n(0)})
	closing := emitAccess(t, WriterController, Event{Action: ActionMembershipBaseline, Verb: "get", Outcome: OutcomeSuccess, ServerAddress: "h", BaselineGroups: n(2)})
	for name, a := range map[string][]attribute.KeyValue{"person": person, "empty group": empty, "closing": closing} {
		if v := ctlViolations(a); len(v) != 0 {
			t.Errorf("%s: Check refuses: %v", name, v)
		}
	}
	// the closing record without its count, and the count on a person's record
	noCount := emitAccess(t, WriterController, Event{Action: ActionMembershipBaseline, Verb: "get", Outcome: OutcomeSuccess, ServerAddress: "h"})
	found := false
	for _, v := range Check(WriterController, noCount) {
		found = found || v.Key == KeyBaselineGroups
	}
	if !found {
		t.Errorf("a closing record without baseline.groups passes Check")
	}
	wrong := emitAccess(t, WriterController, membershipEvent(ActionMembershipBaseline, func(e *Event) { e.GroupMemberCount = n(1); e.BaselineGroups = n(2) }))
	found = false
	for _, v := range Check(WriterController, wrong) {
		found = found || v.Key == KeyBaselineGroups
	}
	if !found {
		t.Errorf("baseline.groups on a record with a group passes Check")
	}
}

func accountWrite(more func(*Event)) Event {
	ev := Event{Action: "call", Verb: "update", Group: "basic.authn.krateo.io", Resource: "users", Outcome: OutcomeSuccess, StatusCode: 200, AccessBasis: "result", ServerAddress: "h"}
	more(&ev)
	return ev
}

func TestV33RC2_AccountAndInvitationGroups(t *testing.T) {
	a := emitAccess(t, WriterRequest, accountWrite(func(e *Event) {
		e.AccountGroups = []string{"b", "a", "a", "bad\nline"}
		e.AccountGroupsBefore = []string{"a"}
	}))
	if got := listIn(t, a, KeyAccountGroups); !slices.Equal(got, []string{"a", "b"}) {
		t.Errorf("account.groups = %v", got)
	}
	if n := intIn(t, a, KeyAccountGroupsCount); n != 3 {
		t.Errorf("count = %d, want 3", n)
	}
	b := emitAccess(t, WriterRequest, accountWrite(func(e *Event) { e.AccountGroups = []string{"a"} }))
	if !slices.Contains(incompleteMarkers(b), "account_groups_before") || slices.Contains(incompleteMarkers(a), "account_groups_before") {
		t.Errorf("the list before is marked when it is not known, and only then: %v, %v", incompleteMarkers(b), incompleteMarkers(a))
	}
	c := emitAccess(t, WriterRequest, accountWrite(func(e *Event) {}))
	if !slices.Contains(incompleteMarkers(c), "account_groups") {
		t.Errorf("unknown account groups not marked: %v", incompleteMarkers(c))
	}
	inv := Event{Action: "call", Verb: "create", Group: "identity.krateo.io", Resource: "accountinvitations", Outcome: OutcomeSuccess, StatusCode: 201,
		AccessBasis: "result", ServerAddress: "h", InvitationGroups: []string{"/org-a/dev", "org-a", "/org-a/dev"}}
	d := emitAccess(t, WriterRequest, inv)
	if got := listIn(t, d, KeyInvitationGroups); !slices.Equal(got, []string{"/org-a/dev"}) {
		t.Errorf("invitation.groups = %v, want only the full path", got)
	}
	if n := intIn(t, d, KeyInvitationGroupsCount); n != 2 {
		t.Errorf("invitation.groups_count = %d, want 2", n)
	}
	if !slices.Contains(incompleteMarkers(d), MarkerAccessListEntry) {
		t.Errorf("a group that is not a full path is not reported: %v", incompleteMarkers(d))
	}
	if v := accessViolations(d); len(v) != 0 {
		t.Errorf("Check refuses the invitation: %v", v)
	}
	// the controller never writes these keys
	e := emitAccess(t, WriterController, accountWrite(func(e *Event) { e.AccountGroups = []string{"a"} }))
	for _, kv := range e {
		if accountKeys[string(kv.Key)] {
			t.Errorf("the controller writer wrote %s", kv.Key)
		}
	}
}

func TestV33RC2_HelmHookAndNewsletter(t *testing.T) {
	a := emitAccess(t, WriterController, Event{Action: "helm.install", Verb: "create", Outcome: OutcomeSuccess, ServerAddress: "h", HelmHook: true})
	if v, ok := valOf(a, KeyHelmHook); !ok || !v.AsBool() {
		t.Errorf("helm_hook not written")
	}
	b := emitAccess(t, WriterController, Event{Action: "helm.install", Verb: "create", Outcome: OutcomeSuccess, ServerAddress: "h"})
	if _, ok := valOf(b, KeyHelmHook); ok {
		t.Errorf("helm_hook written for false")
	}
	c := emitAccess(t, WriterRequest, Event{Action: "call", Verb: "create", Outcome: OutcomeSuccess, ServerAddress: "h", HelmHook: true})
	if _, ok := valOf(c, KeyHelmHook); ok {
		t.Errorf("the request writer wrote helm_hook")
	}
	if !slices.Contains(CRMActions(), ActionCRMNewsletterSubscribe) {
		t.Errorf("crm.newsletter_subscribe is not a CRM action")
	}
	d := emitAccess(t, WriterController, Event{Action: ActionCRMNewsletterSubscribe, Verb: "create", Outcome: OutcomeSuccess, ServerAddress: "h", CRMProvider: "hubspot"})
	if v, ok := valOf(d, KeyCRMProvider); !ok || v.AsString() != "hubspot" {
		t.Errorf("crm.provider not written on the newsletter action")
	}
}

// accessrequest.expire and user.delete (the controller writer's): the person is required on both, and
// user.delete names the object the controller reconciled.
func TestV33Rc2_ExpireAndUserDelete(t *testing.T) {
	keyReasons := func(a []attribute.KeyValue, keys ...string) []string {
		var out []string
		for _, v := range Check(WriterController, a) {
			if slices.Contains(keys, v.Key) {
				out = append(out, v.Key+": "+string(v.Reason))
			}
		}
		return out
	}
	cause := CauseRef{Version: "v1", Resource: "users", Name: "example-user-cr", UID: "00000000-0000-4000-8000-000000000009", Group: "basic.authn.krateo.io", Generation: 1}
	ev := func(action string, person string, c CauseRef) Event {
		return Event{Action: action, Verb: "delete", Outcome: OutcomeSuccess, ServerAddress: "h", AffectedUser: person, Cause: c}
	}
	person := []string{KeyAffectedUser}
	causeKeys := []string{KeyCauseAPIVersion, KeyCauseResource, KeyCauseName, KeyCauseUID}
	for _, act := range []string{ActionAccessRequestExpire, ActionUserDelete} {
		if got := keyReasons(emitAccess(t, WriterController, ev(act, "example-person", cause)), append(person, causeKeys...)...); len(got) != 0 {
			t.Errorf("%s with the person and the cause: %v", act, got)
		}
		if got := keyReasons(emitAccess(t, WriterController, ev(act, "", cause)), person...); !slices.Contains(got, KeyAffectedUser+": "+string(ReasonMissing)) {
			t.Errorf("%s without the person: %v", act, got)
		}
	}
	// the cause is required on user.delete only
	if got := keyReasons(emitAccess(t, WriterController, ev(ActionUserDelete, "example-person", CauseRef{})), causeKeys...); len(got) != len(causeKeys) {
		t.Errorf("user.delete without a cause: %v, want every key of %v reported", got, causeKeys)
	}
	if got := keyReasons(emitAccess(t, WriterController, ev(ActionAccessRequestExpire, "example-person", CauseRef{})), causeKeys...); len(got) != 0 {
		t.Errorf("accessrequest.expire without a cause: %v", got)
	}
}
