package audit

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"go.opentelemetry.io/otel/attribute"
)

// v0.39.0: what an administrator's action of an identity provider was about, and
// the administrator who uses the session of an account. Each rule with the record
// that keeps it and the one that breaks it.

const (
	idpGroupID      = "7c1d2e3f-4a5b-4c6d-8e7f-0a1b2c3d4e5f"
	idpOtherAdminID = "1f2e3d4c-5b6a-4978-8695-a4b3c2d1e0f9"
)

func idpMarks(ms ...string) attribute.KeyValue {
	return attribute.String(KeyIncomplete, strings.Join(ms, ","))
}

// idpEmit writes ev with an Emitter of the identity_provider writer.
func idpEmit(t *testing.T, ev Event) ([]attribute.KeyValue, error) {
	t.Helper()
	withClock(t, idpNow)
	e, r := newEmitter(t, WithWriter(WriterIdentityProvider))
	err := e.EmitChecked(context.Background(), ev)
	rec := only(t, r)
	var out []attribute.KeyValue
	rec.WalkAttributes(func(kv attribute.KeyValue) bool { out = append(out, kv); return true })
	return out, err
}

// mustEmit is idpEmit of an Event nothing of which is refused.
func mustEmit(t *testing.T, ev Event) []attribute.KeyValue {
	t.Helper()
	rec, err := idpEmit(t, ev)
	if err != nil {
		t.Errorf("%s: EmitChecked: %v", ev.Action, err)
	}
	return rec
}

// omittedBy says whether err is an EmitError that names key.
func omittedBy(err error, key string) bool {
	var ee *EmitError
	return errors.As(err, &ee) && slices.Contains(ee.Omitted, key)
}

func wantOnly(t *testing.T, name string, rec []attribute.KeyValue, want ...Violation) {
	t.Helper()
	if got := Check(WriterIdentityProvider, rec); !sameViolations(got, want) {
		t.Errorf("%s: Check = %v, want %v", name, got, want)
	}
}

func wantMarkers(t *testing.T, name string, rec []attribute.KeyValue, want ...string) {
	t.Helper()
	got := incompleteMarkers(rec)
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("%s: markers %v, want %v", name, got, want)
	}
}

// ---------------------------------------------------------------------------
// The person, the group and the path.

func TestV39_AnAdministratorActionNamesThePerson(t *testing.T) {
	uid, name := attribute.String(KeyAffectedUserUID, idpAccountID), attribute.String(KeyAffectedUser, "bob")
	for _, a := range IdentityProviderAdminActions() {
		for _, o := range idpOutcomes {
			rec := idpRecord(a, o)
			wantOnly(t, a+" about nobody", rec)
			wantOnly(t, a+" with the id", with(rec, uid))
			wantOnly(t, a+" with both", with(rec, uid, name))
			// an administrator may act on their own account
			wantOnly(t, a+" on the own account", with(rec, attribute.String(KeyAffectedUserUID, idpActorID), attribute.String(KeyAffectedUser, "alice")))
			ev := idpEvent(a, o)
			ev.AffectedUserUID, ev.AffectedUser = idpAccountID, "bob"
			got := mustEmit(t, ev)
			if valOfString(got, KeyAffectedUserUID) != idpAccountID || valOfString(got, KeyAffectedUser) != "bob" {
				t.Errorf("%s %s: the person is not on the record: %v", a, o, got)
			}
			wantOnly(t, a+" emitted", got)
			wantMarkers(t, a+" emitted", got)
		}
	}
	for _, a := range []string{ActionIDPSignin, ActionIDPSignout} {
		wantOnly(t, a, with(idpRecord(a, OutcomeSuccess), uid, name), un(KeyAffectedUser), un(KeyAffectedUserUID))
	}
	// on an account action nothing changed: the id is required on a success
	if got := Check(WriterIdentityProvider, without(idpRecord(ActionIDPEmailChanged, OutcomeSuccess), KeyAffectedUserUID)); !has(got, vio(KeyAffectedUserUID, ReasonMissing)) {
		t.Errorf("an account action without the account: %v", got)
	}
}

func TestV39_AnAdministratorActionNamesTheGroup(t *testing.T) {
	id, path := attribute.String(KeyIdentityProviderGroupID, idpGroupID), attribute.String(KeyMembershipGroup, "/org-a/dev")
	for _, a := range IdentityProviderActions() {
		rec := idpRecord(a, OutcomeSuccess)
		if slices.Contains(IdentityProviderAdminActions(), a) {
			wantOnly(t, a, with(rec, id))
			wantOnly(t, a, with(rec, path))
			wantOnly(t, a, with(rec, id, path))
			wantOnly(t, a, with(rec, attribute.String(KeyIdentityProviderGroupID, "a@b")), vio(KeyIdentityProviderGroupID, ReasonBadFormat))
			wantOnly(t, a, with(rec, attribute.String(KeyMembershipGroup, "org-a/dev")), vio(KeyMembershipGroup, ReasonBadFormat))
			ev := idpEvent(a, OutcomeSuccess)
			ev.IdentityProvider.GroupID, ev.MembershipGroup = idpGroupID, "/org-a/dev"
			got := mustEmit(t, ev)
			if valOfString(got, KeyIdentityProviderGroupID) != idpGroupID || valOfString(got, KeyMembershipGroup) != "/org-a/dev" {
				t.Errorf("%s: the group is not on the record: %v", a, got)
			}
			wantMarkers(t, a, got)
			continue
		}
		wantOnly(t, a, with(rec, id, path), un(KeyIdentityProviderGroupID), un(KeyMembershipGroup))
	}
	// the path is of no other writer on these actions
	for _, a := range IdentityProviderAdminActions() {
		for _, w := range []Writer{WriterAction, WriterController} {
			if got := Check(w, with(baseRecord(w), attribute.String(KeyAction, a), path)); !has(got, un(KeyMembershipGroup)) {
				t.Errorf("%s writer, %s with a group: %v", w, a, got)
			}
		}
	}
}

// The marks that say a name or a path was looked up and not found: only when the
// Event says so, and only beside the id they are about.
func TestV39_WhatWasLookedUpAndNotFoundIsMarked(t *testing.T) {
	bad := vio(KeyIncomplete, ReasonBadFormat)
	uid, id := attribute.String(KeyAffectedUserUID, idpAccountID), attribute.String(KeyIdentityProviderGroupID, idpGroupID)
	admin := idpRecord(ActionIDPAdminUpdate, OutcomeSuccess)
	account := without(idpRecord(ActionIDPEmailChanged, OutcomeSuccess), KeyAffectedUser)
	wantOnly(t, "the name, an administrator action", with(admin, uid, idpMarks(MarkerAffectedUserName)))
	wantOnly(t, "the name, an account action", with(account, idpMarks(MarkerAffectedUserName)))
	wantOnly(t, "the name, without the id", with(admin, idpMarks(MarkerAffectedUserName)), bad)
	wantOnly(t, "the name and its mark", with(admin, uid, attribute.String(KeyAffectedUser, "bob"), idpMarks(MarkerAffectedUserName)), vio(KeyAffectedUser, ReasonMarkedButPresent))
	wantOnly(t, "the name, a sign-in", with(idpRecord(ActionIDPSignin, OutcomeSuccess), idpMarks(MarkerAffectedUserName)), bad)
	wantOnly(t, "the path", with(admin, id, idpMarks("membership_group")))
	wantOnly(t, "the path, without the id", with(admin, idpMarks("membership_group")), bad)
	wantOnly(t, "the path, an account action", with(account, idpMarks("membership_group")), bad)

	ev := idpEvent(ActionIDPAdminUpdate, OutcomeSuccess)
	ev.AffectedUserUID, ev.IdentityProvider.GroupID = idpAccountID, idpGroupID
	wantMarkers(t, "nothing said", mustEmit(t, ev))
	ev.IdentityProvider.AffectedUserNameUnknown, ev.IdentityProvider.MembershipGroupUnknown = true, true
	got := mustEmit(t, ev)
	wantMarkers(t, "both unknown", got, MarkerAffectedUserName, "membership_group")
	wantOnly(t, "both unknown", got)
	ev.AffectedUser, ev.MembershipGroup = "bob", "/org-a/dev"
	wantMarkers(t, "unknown, and given", mustEmit(t, ev))
	// a path that is no full path is the same gap
	ev.IdentityProvider.MembershipGroupUnknown, ev.MembershipGroup = false, "org-a"
	got, err := idpEmit(t, ev)
	wantMarkers(t, "no full path", got, "membership_group")
	if !omittedBy(err, KeyMembershipGroup) || strings.Contains(err.Error(), "org-a") {
		t.Errorf("no full path: error %v", err)
	}
	wantOnly(t, "no full path", got)
	// said where nobody and no group is named: nothing to mark
	bare := idpEvent(ActionIDPAdminUpdate, OutcomeSuccess)
	bare.IdentityProvider.AffectedUserNameUnknown, bare.IdentityProvider.MembershipGroupUnknown = true, true
	got = mustEmit(t, bare)
	wantMarkers(t, "nobody named", got)
	wantOnly(t, "nobody named", got)
}

func TestV39_AResourcePathIsThereOrMarked(t *testing.T) {
	for _, a := range IdentityProviderAdminActions() {
		for _, o := range idpOutcomes {
			bare := without(idpRecord(a, o), KeyIdentityProviderResourcePath)
			wantOnly(t, a+" without a path", bare, vio(KeyIdentityProviderResourcePath, ReasonMissing))
			wantOnly(t, a+" marked", with(bare, idpMarks(MarkerResourcePath)), vio(KeyIdentityProviderResourcePath, ReasonIncomplete))
			wantOnly(t, a+" the path and its mark", with(idpRecord(a, o), idpMarks(MarkerResourcePath)), vio(KeyIdentityProviderResourcePath, ReasonMarkedButPresent))
			ev := idpEvent(a, o)
			ev.IdentityProvider.ResourcePath = ""
			wantMarkers(t, a, mustEmit(t, ev), MarkerResourcePath)
			ev.IdentityProvider.ResourcePath = "users?search=bob"
			got, err := idpEmit(t, ev)
			wantMarkers(t, a+" refused", got, MarkerResourcePath)
			if !omittedBy(err, KeyIdentityProviderResourcePath) {
				t.Errorf("%s: a path that is refused: %v", a, err)
			}
		}
	}
	wantOnly(t, "a sign-in", with(idpRecord(ActionIDPSignin, OutcomeSuccess), idpMarks(MarkerResourcePath)), vio(KeyIncomplete, ReasonBadFormat))
	// the type of the resource has no mark
	if got := Check(WriterIdentityProvider, with(without(idpRecord(ActionIDPAdminUpdate, OutcomeSuccess), KeyIdentityProviderResourceType), idpMarks(MarkerResourcePath))); !has(got, vio(KeyIdentityProviderResourceType, ReasonMissing)) {
		t.Errorf("no resource type: %v", got)
	}
}

// ---------------------------------------------------------------------------
// The groups of a created account.

func groupPaths(n, size int) []string {
	var out []string
	for i := 0; i < n; i++ {
		p := fmt.Sprintf("/g%04d/", i)
		out = append(out, p+strings.Repeat("a", size-len(p)))
	}
	return out
}

func TestV39_TheGroupsOfACreatedAccount(t *testing.T) {
	list := func(v ...string) attribute.KeyValue {
		return attribute.StringSlice(KeyIdentityProviderGroupsAtReading, append([]string{}, v...))
	}
	count := func(n int64) attribute.KeyValue { return attribute.Int64(KeyIdentityProviderGroupsAtReadingCount, n) }
	l, c := KeyIdentityProviderGroupsAtReading, KeyIdentityProviderGroupsAtReadingCount
	ok := idpRecord(ActionIDPAdminCreate, OutcomeSuccess)
	for name, tc := range map[string]struct {
		kvs  []attribute.KeyValue
		want []Violation
	}{
		"nothing said":          {nil, nil},
		"asked, none":           {[]attribute.KeyValue{list(), count(0)}, nil},
		"two":                   {[]attribute.KeyValue{list("/a", "/b/c"), count(2)}, nil},
		"cut":                   {[]attribute.KeyValue{list("/a"), count(70), idpMarks(MarkerValueLeftOut)}, nil},
		"an entry left out":     {[]attribute.KeyValue{list("/a"), count(2), idpMarks(MarkerAccessListEntry)}, nil},
		"not known":             {[]attribute.KeyValue{idpMarks(MarkerGroupsAtReading)}, nil},
		"the list alone":        {[]attribute.KeyValue{list("/a")}, []Violation{vio(c, ReasonMissing)}},
		"the count alone":       {[]attribute.KeyValue{count(1)}, []Violation{vio(l, ReasonMissing)}},
		"the count, marked":     {[]attribute.KeyValue{count(1), idpMarks(MarkerGroupsAtReading)}, []Violation{vio(l, ReasonMissing)}},
		"the list and its mark": {[]attribute.KeyValue{list("/a"), count(1), idpMarks(MarkerGroupsAtReading)}, []Violation{vio(l, ReasonMarkedButPresent)}},
		"an entry mark, alone":  {[]attribute.KeyValue{idpMarks(MarkerAccessListEntry)}, []Violation{vio(KeyIncomplete, ReasonBadFormat)}},
		"not sorted":            {[]attribute.KeyValue{list("/b", "/a"), count(2)}, []Violation{vio(l, ReasonBadFormat)}},
		"twice":                 {[]attribute.KeyValue{list("/a", "/a"), count(2)}, []Violation{vio(l, ReasonDuplicate)}},
		"no full path":          {[]attribute.KeyValue{list("a"), count(1)}, []Violation{vio(l, ReasonBadFormat)}},
		"a count below the list": {[]attribute.KeyValue{list("/a", "/b"), count(1)},
			[]Violation{vio(c, ReasonOutOfRange)}},
		"cut, not marked":                {[]attribute.KeyValue{list("/a"), count(70)}, []Violation{vio(KeyIncomplete, ReasonMissing)}},
		"no entry, not marked":           {[]attribute.KeyValue{list(), count(1)}, []Violation{vio(KeyIncomplete, ReasonMissing)}},
		"cut, another gap marked":        {[]attribute.KeyValue{list("/a"), count(70), idpMarks(MarkerRefusedValue)}, []Violation{vio(KeyIncomplete, ReasonMissing)}},
		"an entry of 512 bytes":          {[]attribute.KeyValue{list(groupPaths(1, 512)...), count(1)}, nil},
		"an entry of 513 bytes":          {[]attribute.KeyValue{list(groupPaths(1, 513)...), count(1)}, []Violation{vio(l, ReasonTooLong)}},
		"an entry of 513 bytes, and cut": {[]attribute.KeyValue{list(groupPaths(1, 513)...), count(2), idpMarks(MarkerValueLeftOut)}, []Violation{vio(l, ReasonTooLong)}},
		"50 entries of 200 bytes":        {[]attribute.KeyValue{list(groupPaths(50, 200)...), count(50)}, []Violation{vio(l, ReasonTooLong)}},

		"a count below zero": {[]attribute.KeyValue{list("/a"), count(-1)}, []Violation{vio(c, ReasonOutOfRange)}},
		"51":                 {[]attribute.KeyValue{list(groupPaths(51, 10)...), count(51)}, []Violation{vio(l, ReasonOutOfRange)}},
	} {
		if name == "51" {
			if got := Check(WriterIdentityProvider, with(ok, tc.kvs...)); !has(got, tc.want[0]) {
				t.Errorf("%s: %v", name, got)
			}
			continue
		}
		wantOnly(t, name, with(ok, tc.kvs...), tc.want...)
	}
	// only on a created account
	for name, rec := range map[string][]attribute.KeyValue{
		"denied":         idpRecord(ActionIDPAdminCreate, OutcomeDenied),
		"failed":         idpRecord(ActionIDPAdminCreate, OutcomeFailure),
		"a group":        with(ok, attribute.String(KeyIdentityProviderResourceType, "GROUP")),
		"an update":      idpRecord(ActionIDPAdminUpdate, OutcomeSuccess),
		"a self-service": idpRecord(ActionIDPAccountCreated, OutcomeSuccess),
	} {
		wantOnly(t, name, with(rec, list("/a"), count(1)), un(l), un(c))
		wantOnly(t, name+", marked", with(rec, idpMarks(MarkerGroupsAtReading)), vio(KeyIncomplete, ReasonBadFormat))
	}
}

// realmPaths are paths of a resource of the type REALM, and whether each names one
// account and nothing else.
var realmPaths = map[string]bool{
	"users/" + idpAccountID:                true,
	"users/f:example:alice":                true,
	"users/" + strings.Repeat("a", 1018):   true,
	"users/" + idpAccountID + "/x":         false,
	"users/" + idpAccountID + "/":          false,
	"users/":                               false,
	"users":                                false,
	"users//" + idpAccountID:               false,
	"/users/" + idpAccountID:               false,
	"a/users/" + idpAccountID:              false,
	"xusers/" + idpAccountID:               false,
	"Users/" + idpAccountID:                false,
	"groups/" + idpGroupID:                 false,
	"groups/" + idpGroupID + "/users/id-1": false,
}

// The creation of an account whose event gives the type of the realm: the path
// says that it is an account, and only users/ and one id does.
func TestV39_TheGroupsOfAnAccountUnderTheTypeOfTheRealm(t *testing.T) {
	l, c := KeyIdentityProviderGroupsAtReading, KeyIdentityProviderGroupsAtReadingCount
	groups := []attribute.KeyValue{attribute.StringSlice(l, []string{"/a"}), attribute.Int64(c, 1)}
	of := func(action, outcome, kind, path string) []attribute.KeyValue {
		return with(idpRecord(action, outcome), attribute.String(KeyIdentityProviderResourceType, kind), attribute.String(KeyIdentityProviderResourcePath, path))
	}
	realm, user := IdentityProviderResourceTypeRealm, IdentityProviderResourceTypeUser
	for path, account := range realmPaths {
		rec := of(ActionIDPAdminCreate, OutcomeSuccess, realm, path)
		wantOnly(t, path+", no groups", rec)
		ev := idpEvent(ActionIDPAdminCreate, OutcomeSuccess)
		ev.IdentityProvider.ResourceType, ev.IdentityProvider.ResourcePath = realm, path
		ev.IdentityProvider.GroupsAtReadingUnknown = true
		unknown := mustEmit(t, ev)
		ev.IdentityProvider.GroupsAtReading = []string{"/a"}
		got, err := idpEmit(t, ev)
		wantOnly(t, path+", emitted", got)
		if account {
			wantOnly(t, path, with(rec, groups...))
			wantOnly(t, path+", marked", with(rec, idpMarks(MarkerGroupsAtReading)))
			wantMarkers(t, path+", not known", unknown, MarkerGroupsAtReading)
			wantMarkers(t, path+", emitted", got)
			if err != nil || !slices.Equal(listIn(t, got, l), []string{"/a"}) || intIn(t, got, c) != 1 {
				t.Errorf("%s: the groups are not on the record: %v, error %v", path, got, err)
			}
			continue
		}
		wantOnly(t, path, with(rec, groups...), un(l), un(c))
		wantOnly(t, path+", marked", with(rec, idpMarks(MarkerGroupsAtReading)), vio(KeyIncomplete, ReasonBadFormat))
		wantMarkers(t, path+", not known", unknown)
		wantMarkers(t, path+", emitted", got, MarkerRefusedValue)
		if _, there := valOf(got, l); there || !omittedBy(err, l) || !omittedBy(err, c) {
			t.Errorf("%s: the groups are not refused: %v, error %v", path, got, err)
		}
	}
	// a path its format refuses names no account, and goes with the groups
	for name, path := range map[string]string{"a query": "users/a?b", "a fragment": "users/a#b", "a line break": "users/a\n", "1025 characters": "users/" + strings.Repeat("a", 1019)} {
		wantOnly(t, name, with(of(ActionIDPAdminCreate, OutcomeSuccess, realm, path), groups...), vio(KeyIdentityProviderResourcePath, ReasonBadFormat), un(l), un(c))
		ev := idpEvent(ActionIDPAdminCreate, OutcomeSuccess)
		ev.IdentityProvider.ResourceType, ev.IdentityProvider.ResourcePath, ev.IdentityProvider.GroupsAtReading = realm, path, []string{"/a"}
		got, err := idpEmit(t, ev)
		if _, there := valOf(got, l); there || !omittedBy(err, l) || !omittedBy(err, c) {
			t.Errorf("%s: the groups are not refused: %v, error %v", name, got, err)
		}
		wantMarkers(t, name, got, MarkerResourcePath, MarkerRefusedValue)
	}
	noPath := with(without(of(ActionIDPAdminCreate, OutcomeSuccess, realm, "x"), KeyIdentityProviderResourcePath), idpMarks(MarkerResourcePath))
	wantOnly(t, "no path", with(noPath, groups...), vio(KeyIdentityProviderResourcePath, ReasonIncomplete), un(l), un(c))
	// the other limits stay, and the type USER asks for no path of its own
	own := "users/" + idpAccountID
	wantOnly(t, "denied", with(of(ActionIDPAdminCreate, OutcomeDenied, realm, own), groups...), un(l), un(c))
	wantOnly(t, "an update", with(of(ActionIDPAdminUpdate, OutcomeSuccess, realm, own), groups...), un(l), un(c))
	wantOnly(t, "the type of a group", with(of(ActionIDPAdminCreate, OutcomeSuccess, "GROUP", own), groups...), un(l), un(c))
	wantOnly(t, "the type of an account, another path", with(of(ActionIDPAdminCreate, OutcomeSuccess, user, own+"/x"), groups...))
}

func TestV39_EmitWritesTheGroupsOfACreatedAccount(t *testing.T) {
	l, c := KeyIdentityProviderGroupsAtReading, KeyIdentityProviderGroupsAtReadingCount
	emit := func(groups []string, unknown bool) []attribute.KeyValue {
		ev := idpEvent(ActionIDPAdminCreate, OutcomeSuccess)
		ev.IdentityProvider.GroupsAtReading, ev.IdentityProvider.GroupsAtReadingUnknown = groups, unknown
		got := mustEmit(t, ev)
		wantOnly(t, fmt.Sprintf("%d groups", len(groups)), got)
		return got
	}
	for _, unknown := range []bool{false, true} {
		got := emit(nil, unknown)
		if _, there := valOf(got, l); there {
			t.Error("a list nobody gave")
		}
		if _, there := valOf(got, c); there {
			t.Error("a count nobody gave")
		}
		if unknown {
			wantMarkers(t, "not known", got, MarkerGroupsAtReading)
		} else {
			wantMarkers(t, "nothing said", got)
		}
	}
	for _, tc := range []struct {
		name  string
		in    []string
		kept  int
		count int64
		marks []string
	}{
		{"none", []string{}, 0, 0, nil},
		{"two, twice and not sorted", []string{"/b", "/a", "/b"}, 2, 2, nil},
		{"50", groupPaths(50, 20), 50, 50, nil},
		{"70", groupPaths(70, 20), 50, 70, []string{MarkerValueLeftOut}},
		{"50 of 512 bytes", groupPaths(50, 512), 8192 / (512 + 6), 50, []string{MarkerValueLeftOut}},
		{"one of 513 bytes", append(groupPaths(2, 20), groupPaths(3, 513)[2]), 2, 3, []string{MarkerAccessListEntry}},
		{"one no full path", []string{"/a", "b"}, 1, 2, []string{MarkerAccessListEntry}},
		{"none that fits", []string{"b"}, 0, 1, []string{MarkerAccessListEntry}},
		{"both", append(groupPaths(60, 20), "b"), 50, 61, []string{MarkerAccessListEntry, MarkerValueLeftOut}},
	} {
		got := emit(tc.in, true) // a list that is given is known
		kept := listIn(t, got, l)
		if len(kept) != tc.kept || intIn(t, got, c) != tc.count || !slices.IsSorted(kept) {
			t.Errorf("%s: %d entries, count %d, want %d and %d", tc.name, len(kept), intIn(t, got, c), tc.kept, tc.count)
		}
		wantMarkers(t, tc.name, got, tc.marks...)
	}
	// on any other record the list is refused, and the record says that something was
	ev := idpEvent(ActionIDPAdminCreate, OutcomeDenied)
	ev.IdentityProvider.GroupsAtReading = []string{"/a"}
	got, err := idpEmit(t, ev)
	if _, there := valOf(got, l); there || !omittedBy(err, l) || !omittedBy(err, c) {
		t.Errorf("a denied create with groups: %v, error %v", got, err)
	}
	wantMarkers(t, "a denied create", got, MarkerRefusedValue)
	wantOnly(t, "a denied create", got)
	ev.IdentityProvider.GroupsAtReading, ev.IdentityProvider.GroupsAtReadingUnknown = nil, true
	wantMarkers(t, "a denied create, not known", mustEmit(t, ev))
}

// ---------------------------------------------------------------------------
// A session an administrator opened.

func TestV39_ImpersonatedIsTheAdministratorsAction(t *testing.T) {
	a := ActionIDPAccountImpersonated
	if !slices.Contains(IdentityProviderAccountActions(), a) || !slices.Contains(IdentityProviderSessionActions(), a) || slices.Contains(ImpersonatorActions(), a) {
		t.Error("an account action, with a session, and no impersonator of its own")
	}
	for _, o := range idpOutcomes {
		rec := idpRecord(a, o)
		wantOnly(t, o, rec)
		wantOnly(t, o+", a session and a realm", with(rec, linkHash(), attribute.String(KeyIdentityProviderActorRealm, "management")))
		noID := with(without(rec, KeyUserID, KeyActorClass), attribute.String(KeyAffectedUserUID, idpAccountID), attribute.String(KeyAffectedUser, "bob"))
		wantOnly(t, o+", no id", noID, vio(KeyUserID, ReasonMissing))
		wantOnly(t, o+", no id, marked", with(noID, idpMarks(MarkerActorID)), vio(KeyUserID, ReasonIncomplete))
		// the account as the actor
		own := with(rec, attribute.String(KeyAffectedUserUID, idpActorID))
		wantOnly(t, o+", the account's id", own, un(KeyUserID), un(KeyUserName), un(KeyActorClass))
		byName := with(noID, attribute.String(KeyAffectedUser, "alice"), idpMarks(MarkerActorID))
		wantOnly(t, o+", the account's name", byName, un(KeyUserName))
		// the realm of the event itself is no other realm
		wantOnly(t, o+", the name in the event's own realm", with(byName, attribute.String(KeyIdentityProviderActorRealm, "example-realm")), un(KeyUserName))
		// the same name in another realm is another person
		wantOnly(t, o+", the name in another realm", with(byName, attribute.String(KeyIdentityProviderActorRealm, "management")), vio(KeyUserID, ReasonIncomplete))
	}
	if got := Check(WriterIdentityProvider, without(idpRecord(a, OutcomeSuccess), KeyAffectedUserUID)); !has(got, vio(KeyAffectedUserUID, ReasonMissing)) {
		t.Errorf("no account: %v", got)
	}
	// the mark is of this action only, and another action's own account is no finding
	wantOnly(t, "the mark on a sign-in", with(without(idpRecord(ActionIDPSignin, OutcomeSuccess), KeyUserID, KeyActorClass), idpMarks(MarkerActorID)),
		vio(KeyIncomplete, ReasonBadFormat), vio(KeyUserID, ReasonMissing))
	wantOnly(t, "an own credential", with(idpRecord(ActionIDPCredentialSet, OutcomeSuccess), attribute.String(KeyAffectedUserUID, idpActorID)))
	// no impersonator on it
	wantOnly(t, "an impersonator", with(idpRecord(a, OutcomeSuccess), attribute.String(KeyIdentityProviderImpersonatorID, idpOtherAdminID)), un(KeyIdentityProviderImpersonatorID))
	wantOnly(t, "the impersonator's mark", with(idpRecord(a, OutcomeSuccess), idpMarks(MarkerImpersonatorID)), vio(KeyIncomplete, ReasonBadFormat))
}

// The event of an opened session may name no application: an administrator whose
// class is not known is marked, and nothing else is asked. On every other action
// the application is still required.
func TestV39_AnOpenedSessionNeedsNoApplication(t *testing.T) {
	gap := vio(KeyActorClass, ReasonIncomplete)
	for _, a := range IdentityProviderActions() {
		if a == ActionIDPResetRequested {
			continue // it has no actor
		}
		for _, o := range idpOutcomes {
			named := with(without(idpRecord(a, o), KeyActorClass), idpMarks("actor_class"))
			wantOnly(t, a+" "+o+", an application", named, gap)
			rec := without(named, KeyIdentityProviderClientID)
			ev := idpEvent(a, o)
			ev.ActorClass, ev.IdentityProvider.ClientID = "", ""
			if a == ActionIDPAccountImpersonated {
				wantOnly(t, a+" "+o, rec, gap)
				got := mustEmit(t, ev)
				wantMarkers(t, a+" "+o+", emitted", got, "actor_class")
				wantOnly(t, a+" "+o+", emitted", got, gap)
				continue
			}
			wantOnly(t, a+" "+o, rec, gap, vio(KeyIdentityProviderClientID, ReasonMissing))
			got, _ := idpEmit(t, ev)
			wantOnly(t, a+" "+o+", emitted", got, gap, vio(KeyIdentityProviderClientID, ReasonMissing))
		}
	}
	// with a class it was never required
	wantOnly(t, "a class", without(idpRecord(ActionIDPAccountImpersonated, OutcomeSuccess), KeyIdentityProviderClientID))
	wantOnly(t, "a class, a sign-in", without(idpRecord(ActionIDPSignin, OutcomeSuccess), KeyIdentityProviderClientID))
}

func TestV39_EmitNeverNamesTheAccountAsTheAdministrator(t *testing.T) {
	for _, o := range idpOutcomes {
		ev := idpEvent(ActionIDPAccountImpersonated, o)
		ev.AffectedUserUID, ev.AffectedUser = idpAccountID, "bob"
		good := mustEmit(t, ev)
		wantOnly(t, o, good)
		wantMarkers(t, o, good)
		unknown := ev
		unknown.UserID, unknown.UserName, unknown.ActorClass = "", "", ""
		got := mustEmit(t, unknown)
		wantMarkers(t, o+", nobody named", got, MarkerActorID)
		wantOnly(t, o+", nobody named", got, vio(KeyUserID, ReasonIncomplete))
		if _, there := valOf(got, KeyUserName); there {
			t.Errorf("%s: a name nobody gave: %v", o, got)
		}
		byID, byName, other := ev, ev, ev
		byID.UserID, byID.UserName = idpAccountID, "bob"
		byName.UserID, byName.UserName = "", "bob"
		other.UserID, other.UserName, other.ActorClass, other.IdentityProvider.ActorRealm = "", "bob", "", "management"
		for name, own := range map[string]Event{"its id": byID, "its name": byName} {
			got, err := idpEmit(t, own)
			for _, k := range []string{KeyUserID, KeyUserName, KeyActorClass} {
				if _, there := valOf(got, k); there {
					t.Errorf("%s, the account by %s: %s is on the record", o, name, k)
				}
			}
			if !omittedBy(err, KeyUserName) || omittedBy(err, KeyUserID) != (name == "its id") || strings.Contains(err.Error(), "bob") {
				t.Errorf("%s, the account by %s: error %v", o, name, err)
			}
			wantMarkers(t, o+", by "+name, got, MarkerActorID)
			wantOnly(t, o+", by "+name, got, vio(KeyUserID, ReasonIncomplete))
			if valOfString(got, KeyAffectedUserUID) != idpAccountID || valOfString(got, KeyAffectedUser) != "bob" {
				t.Errorf("%s, by %s: the account is not on the record", o, name)
			}
		}
		if got := mustEmit(t, other); valOfString(got, KeyUserName) != "bob" {
			t.Errorf("%s: the same name in another realm was left out: %v", o, got)
		}
	}
	// the other actions: a person's own account stays the actor
	ev := idpEvent(ActionIDPCredentialSet, OutcomeSuccess)
	ev.AffectedUserUID = ev.UserID
	if got := mustEmit(t, ev); valOfString(got, KeyUserID) != idpActorID || valOfString(got, KeyUserName) != "alice" {
		t.Errorf("an own credential: %v", got)
	}
}

// An id or a realm that cannot be written, and the realm of the event itself, are
// no sign of another person: the account's name never stands as the
// administrator's beside them.
func TestV39_ARefusedValueDoesNotHideTheAccount(t *testing.T) {
	for _, o := range idpOutcomes {
		for name, set := range map[string]func(*Event){
			"an id with a line break": func(ev *Event) { ev.UserID = "a\nb" },
			"an id that is too long":  func(ev *Event) { ev.UserID = strings.Repeat("a", 1001) },
			"a realm that is refused": func(ev *Event) { ev.IdentityProvider.ActorRealm = "a?b" },
			"both refused":            func(ev *Event) { ev.UserID, ev.IdentityProvider.ActorRealm = "a\nb", "a?b" },
			"the event's own realm":   func(ev *Event) { ev.IdentityProvider.ActorRealm = ev.IdentityProvider.Realm },
			"the account's refused id": func(ev *Event) {
				ev.UserID, ev.AffectedUserUID, ev.AffectedUser = "a\nb", "a\nb", ""
			},
		} {
			ev := idpEvent(ActionIDPAccountImpersonated, o)
			ev.UserID, ev.UserName, ev.AffectedUserUID, ev.AffectedUser = "", "bob", idpAccountID, "bob"
			set(&ev)
			got, err := idpEmit(t, ev)
			for _, k := range []string{KeyUserID, KeyUserName, KeyActorClass} {
				if _, there := valOf(got, k); there {
					t.Errorf("%s, %s: %s is on the record", o, name, k)
				}
			}
			if !omittedBy(err, KeyUserName) || omittedBy(err, KeyUserID) != (ev.UserID != "") || strings.Contains(err.Error(), "bob") {
				t.Errorf("%s, %s: error %v", o, name, err)
			}
			if !slices.Contains(incompleteMarkers(got), MarkerActorID) {
				t.Errorf("%s, %s: markers %v", o, name, incompleteMarkers(got))
			}
			for _, v := range Check(WriterIdentityProvider, got) {
				if v.Reason != ReasonMissing && v.Reason != ReasonIncomplete {
					t.Errorf("%s, %s: %v", o, name, v)
				}
			}
		}
		// another name beside an id that is refused stays: it is not the account's
		ev := idpEvent(ActionIDPAccountImpersonated, o)
		ev.UserID, ev.UserName, ev.AffectedUserUID, ev.AffectedUser = "a\nb", "carol", idpAccountID, "bob"
		got, err := idpEmit(t, ev)
		if valOfString(got, KeyUserName) != "carol" || !omittedBy(err, KeyUserID) || omittedBy(err, KeyUserName) {
			t.Errorf("%s, another name: %v, error %v", o, got, err)
		}
	}
}

// An id of the person that cannot be written is never left out without a word.
func TestV39_ARefusedIdOfThePersonIsNamed(t *testing.T) {
	for _, a := range append(IdentityProviderAdminActions(), ActionIDPAccountImpersonated) {
		for _, o := range idpOutcomes {
			for name, id := range map[string]string{"a line break": "someone\nelse", "too long": strings.Repeat("someone", 200)} {
				ev := idpEvent(a, o)
				ev.AffectedUserUID = id
				got, err := idpEmit(t, ev)
				if _, there := valOf(got, KeyAffectedUserUID); there {
					t.Errorf("%s %s, %s: the id is on the record", a, o, name)
				}
				if !omittedBy(err, KeyAffectedUserUID) || strings.Contains(err.Error(), "someone") {
					t.Errorf("%s %s, %s: error %v", a, o, name, err)
				}
				wantMarkers(t, a+" "+o+", "+name, got, MarkerRefusedValue)
			}
		}
	}
}

func TestV39_ARecordNamesTheAdministratorInTheSession(t *testing.T) {
	id := attribute.String(KeyIdentityProviderImpersonatorID, idpOtherAdminID)
	name := attribute.String(KeyIdentityProviderImpersonatorName, "carol")
	realm := attribute.String(KeyIdentityProviderImpersonatorRealm, "management")
	missing, gap := vio(KeyIdentityProviderImpersonatorID, ReasonMissing), vio(KeyIdentityProviderImpersonatorID, ReasonIncomplete)
	for _, a := range IdentityProviderActions() {
		rec := idpRecord(a, OutcomeSuccess)
		if !slices.Contains(ImpersonatorActions(), a) {
			wantOnly(t, a, with(rec, id, name, realm), un(KeyIdentityProviderImpersonatorID), un(KeyIdentityProviderImpersonatorName), un(KeyIdentityProviderImpersonatorRealm))
			wantOnly(t, a+", marked", with(rec, idpMarks(MarkerImpersonatorID)), vio(KeyIncomplete, ReasonBadFormat))
			continue
		}
		wantOnly(t, a, with(rec, id))
		wantOnly(t, a, with(rec, id, name, realm))
		wantOnly(t, a+", the name", with(rec, name), missing)
		wantOnly(t, a+", the realm", with(rec, realm), missing)
		wantOnly(t, a+", the name, marked", with(rec, name, idpMarks(MarkerImpersonatorID)), gap)
		wantOnly(t, a+", the mark alone", with(rec, idpMarks(MarkerImpersonatorID)))
		wantOnly(t, a+", the id and its mark", with(rec, id, idpMarks(MarkerImpersonatorID)), vio(KeyIdentityProviderImpersonatorID, ReasonMarkedButPresent))
		wantOnly(t, a+", no realm", with(rec, id, attribute.String(KeyIdentityProviderImpersonatorRealm, "a?b")), vio(KeyIdentityProviderImpersonatorRealm, ReasonBadFormat))
		if ImpersonatedSession(rec) {
			t.Errorf("%s: an ordinary record is read as an administrator's", a)
		}
		for what, i := range map[string]Impersonator{"the id": {ID: idpOtherAdminID}, "all": {ID: idpOtherAdminID, Name: "carol", Realm: "management", Unknown: true},
			"the name": {Name: "carol"}, "the realm": {Realm: "management"}, "nothing": {Unknown: true}, "an id that is no text": {ID: "a\nb"}} {
			ev := idpEvent(a, OutcomeSuccess)
			ev.IdentityProvider.Impersonator = i
			got, err := idpEmit(t, ev)
			if (err != nil) != (what == "an id that is no text") {
				t.Errorf("%s, %s: %v", a, what, err)
			}
			if !ImpersonatedSession(got) {
				t.Errorf("%s, %s: the record does not say that an administrator was in the session: %v", a, what, got)
			}
			if i.ID == idpOtherAdminID {
				wantMarkers(t, a+", "+what, got)
			} else {
				wantMarkers(t, a+", "+what, got, MarkerImpersonatorID)
			}
			if got := Check(WriterIdentityProvider, got); slices.ContainsFunc(got, func(v Violation) bool { return v != gap }) {
				t.Errorf("%s, %s: %v", a, what, got)
			}
		}
	}
	// where it may not stand it is refused, and the record says that something was
	ev := idpEvent(ActionIDPAdminUpdate, OutcomeSuccess)
	ev.IdentityProvider.Impersonator = Impersonator{ID: idpOtherAdminID}
	got, err := idpEmit(t, ev)
	if !omittedBy(err, KeyIdentityProviderImpersonatorID) {
		t.Errorf("an impersonator on an administrator action: %v", err)
	}
	wantMarkers(t, "an administrator action", got, MarkerRefusedValue)
	if !ImpersonatedSession(idpRecord(ActionIDPAccountImpersonated, OutcomeDenied)) || ImpersonatedSession(nil) {
		t.Error("ImpersonatedSession on the action itself, and on no record")
	}
}

// An actor whose account could not be looked up has no class: it is marked, and
// never a program.
func TestV39_AnActorThatCouldNotBeLookedUpIsNoProgram(t *testing.T) {
	ev := idpEvent(ActionIDPAdminUpdate, OutcomeSuccess)
	ev.ActorClass = ""
	got := mustEmit(t, ev)
	wantMarkers(t, "no class", got, "actor_class")
	if _, there := valOf(got, KeyActorClass); there {
		t.Errorf("a class nobody gave: %v", got)
	}
	spec, _ := LookupKey(KeyActorClass)
	if !strings.Contains(spec.Description, "not known to be a program") {
		t.Error("the description does not say that a marked class is no program")
	}
}

// ---------------------------------------------------------------------------
// Other writers, and the size.

func TestV39_TheKeysAndMarkersAreThisWritersOnly(t *testing.T) {
	for _, w := range []Writer{WriterRequest, WriterGateway, WriterAction, WriterController, WriterPAM} {
		for _, kv := range []attribute.KeyValue{
			attribute.String(KeyIdentityProviderGroupID, "a"), attribute.StringSlice(KeyIdentityProviderGroupsAtReading, []string{"/a"}),
			attribute.Int64(KeyIdentityProviderGroupsAtReadingCount, 1), attribute.String(KeyIdentityProviderImpersonatorID, "a"),
			attribute.String(KeyIdentityProviderImpersonatorName, "a"), attribute.String(KeyIdentityProviderImpersonatorRealm, "a"),
		} {
			if got := Check(w, with(baseRecord(w), kv)); !has(got, vio(string(kv.Key), ReasonNotForWriter)) {
				t.Errorf("%s on %s: %v", kv.Key, w, got)
			}
		}
		for _, m := range []string{MarkerActorID, MarkerImpersonatorID, MarkerResourcePath, MarkerGroupsAtReading} {
			if MarkerAllowed(m, w) {
				t.Errorf("%s may name %s", w, m)
			}
			if got := Check(w, with(baseRecord(w), idpMarks(m))); !has(got, vio(KeyIncomplete, ReasonBadFormat)) {
				t.Errorf("%s on %s: %v", m, w, got)
			}
		}
	}
}

// The largest records of this writer, every text at the limit of its format with
// characters of three bytes: nothing of them is cut or left out to fit the record,
// so the administrator is never what goes.
func TestV39_TheLargestRecordKeepsEveryKey(t *testing.T) {
	text := func(n int) string { return strings.Repeat("\u65e5", n) }
	names := func(n int) []string {
		var out []string
		for i := 0; i < n; i++ {
			out = append(out, fmt.Sprintf("f%02d", i)+strings.Repeat("a", 125))
		}
		return out
	}
	for _, a := range IdentityProviderActions() {
		ev := idpEvent(a, OutcomeSuccess)
		if a != ActionIDPResetRequested {
			ev.UserID, ev.UserName = text(1000), text(999)+"a"
		}
		ev.SourceEvent = SourceEvent{ID: strings.Repeat("a", 128), Type: "L" + strings.Repeat("A", 63)}
		p := &ev.IdentityProvider
		p.Realm, p.ActorRealm, p.ClientID = text(128), text(128), text(1000)
		if slices.Contains(IdentityProviderSessionActions(), a) {
			p.SessionSHA256 = linkVectorHash
		}
		if a == ActionIDPSignin || slices.Contains(IdentityProviderAccountActions(), a) {
			p.Broker = text(1000)
		}
		if slices.Contains(IdentityProviderAccountActions(), a) || slices.Contains(IdentityProviderAdminActions(), a) {
			ev.AffectedUserUID, ev.AffectedUser = text(998)+"bb", text(998)+"cc"
		}
		if slices.Contains(ImpersonatorActions(), a) {
			p.Impersonator = Impersonator{ID: text(1000), Name: text(1000), Realm: text(128)}
		}
		if len(ev.ChangedFields) > 0 {
			ev.ChangedFields = names(32)
		}
		if slices.Contains(IdentityProviderAdminActions(), a) {
			p.ResourceType, p.ResourcePath, p.GroupID, ev.MembershipGroup = "USER", text(1024), strings.Repeat("a", 128), "/"+text(999)
			if a == ActionIDPAdminCreate {
				p.GroupsAtReading = groupPaths(60, 150)
			}
		}
		got, err := idpEmit(t, ev)
		for _, k := range KeysAskedFor(ev) {
			if _, there := valOf(got, k); !there && !omittedBy(err, k) {
				t.Errorf("%s: %s is not on the record", a, k)
			}
		}
		if slices.Contains(ImpersonatorActions(), a) {
			if valOfString(got, KeyIdentityProviderImpersonatorID) != p.Impersonator.ID || valOfString(got, KeyIdentityProviderImpersonatorName) != p.Impersonator.Name {
				t.Errorf("%s: the administrator is cut or left out", a)
			}
		}
		for _, m := range incompleteMarkers(got) {
			if m == MarkerNameCut || m == MarkerValueLength || m == MarkerValueLeftOut && a != ActionIDPAdminCreate {
				t.Errorf("%s: something was cut: %v", a, incompleteMarkers(got))
			}
		}
		n := recordSize(got, MaxValueBytes)
		t.Logf("%s: at most %d bytes, limit %d", a, n, MaxRecordBytes)
		if n > MaxRecordBytes-recordReserve {
			t.Errorf("%s: %d bytes", a, n)
		}
	}
}

// The sum over the schema: what always stays on a record, whatever the writer.
func TestV39_TheWorstCaseOfARecord(t *testing.T) {
	other := 0
	for _, k := range Keys() {
		if k.Type != TypeString && k.Type != TypeStringSlice && !protectedKey(k.Name) {
			other += len(k.Name) + attrOverhead + 16
		}
	}
	const worst = 116310
	if got := MaxProtectedBytes + other + MaxValueBytes + 64 + recordReserve; got != worst || got > MaxRecordBytes {
		t.Errorf("the worst case of a record is %d bytes, the docs say %d, the limit is %d", got, worst, MaxRecordBytes)
	}
}

// The path of a group belongs to an administrator's action only. Beside an action this writer may not
// write, which is left out of the record, the path goes too, as in v0.38.0, and no marker says that a
// group is missing.
func TestV39_AGroupBesideAnotherActionIsLeftOut(t *testing.T) {
	for _, a := range []string{"call", ActionMembershipJoin, ActionGroupCreate, ActionIDPSignin} {
		ev := idpEvent(a, OutcomeSuccess)
		ev.MembershipGroup = "/org-a/dev"
		got, err := idpEmit(t, ev)
		if slices.ContainsFunc(got, func(kv attribute.KeyValue) bool { return string(kv.Key) == KeyMembershipGroup }) {
			t.Errorf("%s: the group is written: %v", a, got)
		}
		if !omittedBy(err, KeyMembershipGroup) || strings.Contains(err.Error(), "org-a") {
			t.Errorf("%s: error %v", a, err)
		}
		if slices.Contains(incompleteMarkers(got), "membership_group") {
			t.Errorf("%s: a missing group is marked: %v", a, incompleteMarkers(got))
		}
		ev.MembershipGroup = "org-a" // no full path
		if got, _ = idpEmit(t, ev); slices.Contains(incompleteMarkers(got), "membership_group") {
			t.Errorf("%s: a path that is no full path is marked: %v", a, incompleteMarkers(got))
		}
	}
	ev := idpEvent(ActionIDPAdminUpdate, OutcomeSuccess)
	ev.IdentityProvider.GroupID, ev.MembershipGroup = idpGroupID, "/org-a/dev"
	if got := valOfString(mustEmit(t, ev), KeyMembershipGroup); got != "/org-a/dev" {
		t.Errorf("an administrator's action: the group is %q", got)
	}
}
