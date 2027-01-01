package audit

// v0.37.0: ending and restoring a person's access (user.deactivate, user.reactivate; v0.38.0: user.deletion_request,
// user.deletion_withdraw), and a refused read of a
// person or of the list of people (user.read), the action writer's.

import (
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/baggage"
)

// accessRec is, built by hand, an action writer's record of one of the two
// actions: alice acts, bob is the person; phase and outcome as in groupRec.
func accessRec(action, phase, outcome string) []attribute.KeyValue {
	r := without(groupRec(ActionMembershipJoin, phase, outcome), KeyMembershipGroup)
	return with(r, attribute.String(KeyAction, action))
}

// accessRefused is a refusal; one made before the person was looked up has no name.
func accessRefused(action, reason string) []attribute.KeyValue {
	r := refused(accessRec(action, RecordPhaseResult, ""), reason)
	if slices.Contains(ReasonsBeforePersonLookup(), reason) {
		r = without(r, KeyAffectedUser)
	}
	return r
}

// early is the violation of a key, or a value, that a refusal made before the person was looked up does not carry.
func early(k string) Violation { return vio(k, ReasonNotOnEarlyRefusal) }

func accessMarks(m string) attribute.KeyValue { return attribute.String(KeyIncomplete, m) }

func TestUserAccess_TheTwoActionsConform(t *testing.T) {
	if got := UserAccessActions(); !slices.Equal(got, []string{"user.deactivate", "user.reactivate", "user.deletion_request", "user.deletion_withdraw"}) { // the last two: v0.38.0
		t.Fatalf("UserAccessActions() = %v", got)
	}
	if got := UserAccessReasons(); !slices.Equal(got, []string{"own_access", "last_administrator", "account_protected", "protection_unknown", "state_conflict"}) {
		t.Fatalf("UserAccessReasons() = %v", got)
	}
	for _, a := range UserAccessActions() {
		recs := [][]attribute.KeyValue{
			accessRec(a, RecordPhaseIntent, ""),
			accessRec(a, RecordPhaseResult, OutcomeSuccess),
			accessRec(a, RecordPhaseResult, OutcomeFailure),
			accessRec(a, RecordPhaseResult, OutcomeUnknown),
		}
		for _, r := range slices.Concat(UserAccessReasons(), ReasonsBeforePersonLookup()) {
			recs = append(recs, accessRefused(a, r))
		}
		for i, rec := range recs {
			if got := Check(WriterAction, rec); len(got) != 0 {
				t.Errorf("%s, record %d: %v", a, i, got)
			}
		}
	}
	// the returned slices are copies
	ReasonsBeforePersonLookup()[0] = "x"
	if want := append(ReasonsExcusingGroup(), "subject_not_a_person"); !slices.Equal(ReasonsBeforePersonLookup(), want) {
		t.Errorf("ReasonsBeforePersonLookup() = %v, want %v", ReasonsBeforePersonLookup(), want)
	}
	UserAccessActions()[0], UserAccessReasons()[0], GroupOnlyReasons()[0] = "x", "x", "x"
	if UserAccessActions()[0] != ActionUserDeactivate || UserAccessReasons()[0] != DenialReasonOwnAccess || GroupOnlyReasons()[0] != DenialReasonGroupProtected {
		t.Error("a caller can change the package's lists")
	}
}

func TestUserAccess_ThePhaseAndTheRequestID(t *testing.T) {
	for _, a := range UserAccessActions() {
		ok := accessRec(a, RecordPhaseResult, OutcomeSuccess)
		if got := Check(WriterAction, without(ok, KeyRecordPhase, KeyRequestID)); !has(got, vio(KeyRecordPhase, ReasonMissing)) {
			t.Errorf("%s, no phase: %v", a, got)
		}
		if got := Check(WriterAction, without(ok, KeyRequestID)); !has(got, vio(KeyRequestID, ReasonMissing)) {
			t.Errorf("%s, no request id: %v", a, got)
		}
		if got := Check(WriterAction, with(ok, attribute.String(KeyRecordPhase, RecordPhaseOpen))); !has(got, vio(KeyRecordPhase, ReasonBadEnum)) {
			t.Errorf("%s, the phase open: %v", a, got)
		}
		if got := Check(WriterAction, refused(accessRec(a, RecordPhaseIntent, ""), DenialReasonOwnAccess)); !has(got, vio(KeyOutcome, ReasonUnexpected)) {
			t.Errorf("%s, a denied intent: %v", a, got)
		}
		for k, v := range map[string]attribute.KeyValue{
			KeyMembershipGroup:  attribute.String(KeyMembershipGroup, "/tenants/test"),
			KeyGroupMemberCount: attribute.Int64(KeyGroupMemberCount, 3),
		} {
			if got := Check(WriterAction, with(ok, v)); !has(got, un(k)) {
				t.Errorf("%s with %s: %v", a, k, got)
			}
		}
	}
	if slices.ContainsFunc(UserAccessActions(), func(a string) bool { return slices.Contains(GroupActions(), a) }) {
		t.Error("these actions are not group actions: a group would be required on them")
	}
}

func TestUserAccess_AReasonBelongsToItsActions(t *testing.T) {
	bad := un(KeyDenialReason)
	for _, r := range UserAccessReasons() {
		for _, a := range GroupActions() {
			if got := Check(WriterAction, refused(groupRec(a, RecordPhaseResult, ""), r)); !has(got, bad) {
				t.Errorf("%s refused with %s: %v, want unexpected", a, r, got)
			}
		}
		if got := Check(WriterAction, with(deniedRecord(baseRecord(WriterAction)), attribute.String(KeyDenialReason, r))); !has(got, bad) {
			t.Errorf("rest.write refused with %s: %v, want unexpected", r, got)
		}
		if got := Check(WriterController, with(deniedRecord(baseRecord(WriterController)), attribute.String(KeyDenialReason, r))); !has(got, vio(KeyDenialReason, ReasonBadEnum)) {
			t.Errorf("the controller writer with %s: %v, want bad-enum", r, got)
		}
	}
	for _, r := range GroupOnlyReasons() {
		for _, a := range UserAccessActions() {
			if got := Check(WriterAction, accessRefused(a, r)); !has(got, bad) {
				t.Errorf("%s refused with %s: %v, want unexpected", a, r, got)
			}
		}
		// the control: on a group action the reason stays valid
		if got := Check(WriterAction, refused(groupRec(ActionGroupDelete, RecordPhaseResult, ""), r)); len(got) != 0 {
			t.Errorf("group.delete refused with %s: %v", r, got)
		}
	}
	// every reason of the action writer is on exactly one side, or on both
	d, _ := LookupKey(KeyDenialReason)
	for _, r := range d.Writers[WriterAction].Values {
		n := 0
		for _, l := range [][]string{UserAccessReasons(), GroupOnlyReasons(), ReasonsBeforePersonLookup()} {
			if slices.Contains(l, r) {
				n++
			}
		}
		if n != 1 {
			t.Errorf("the reason %s is on %d of the three lists, want 1", r, n)
		}
	}
}

func TestUserAccess_TheNameIsThereOrMarked(t *testing.T) {
	miss, gap := vio(KeyAffectedUser, ReasonMissing), vio(KeyAffectedUser, ReasonIncomplete)
	badList := vio(KeyIncomplete, ReasonBadFormat)
	for _, a := range UserAccessActions() {
		recs := [][]attribute.KeyValue{accessRec(a, RecordPhaseIntent, ""), accessRec(a, RecordPhaseResult, OutcomeSuccess), accessRec(a, RecordPhaseResult, OutcomeFailure)}
		for _, r := range UserAccessReasons() {
			recs = append(recs, accessRefused(a, r))
		}
		for i, rec := range recs {
			if got := Check(WriterAction, without(rec, KeyAffectedUser)); !slicesEqualViolations(got, []Violation{miss}) {
				t.Errorf("%s, record %d, no name and no mark: %v", a, i, got)
			}
			if got := Check(WriterAction, with(without(rec, KeyAffectedUser), accessMarks(MarkerAffectedUserName))); !slicesEqualViolations(got, []Violation{gap}) {
				t.Errorf("%s, record %d, the name marked: %v", a, i, got)
			}
			if got := Check(WriterAction, with(rec, accessMarks(MarkerAffectedUserName))); !slicesEqualViolations(got, []Violation{vio(KeyAffectedUser, ReasonMarkedButPresent)}) {
				t.Errorf("%s, record %d, the name and its mark: %v", a, i, got)
			}
		}
	}
	// the mark is the action writer's, on the two actions only, and the identity_provider writer's (v0.39.0)
	for _, w := range Writers() {
		if got := MarkerAllowed(MarkerAffectedUserName, w); got != (w == WriterAction || w == WriterIdentityProvider) {
			t.Errorf("MarkerAllowed(affected_user_name, %s) = %v", w, got)
		}
	}
	join := without(groupRec(ActionMembershipJoin, RecordPhaseResult, OutcomeSuccess), KeyAffectedUser)
	if got := Check(WriterAction, join); len(got) != 0 {
		t.Errorf("a membership.join without a name: %v", got)
	}
	if got := Check(WriterAction, with(join, accessMarks(MarkerAffectedUserName))); !slicesEqualViolations(got, []Violation{badList}) {
		t.Errorf("a membership.join with the name marked: %v, want the list refused", got)
	}
}

func TestUserAccess_TheIDIsThereOrTheAccountIsGone(t *testing.T) {
	miss, badList := vio(KeyAffectedUserUID, ReasonMissing), vio(KeyIncomplete, ReasonBadFormat)
	mark := accessMarks(MarkerAffectedUserUID)
	for _, a := range UserAccessActions() {
		recs := map[string][]attribute.KeyValue{
			"intent": accessRec(a, RecordPhaseIntent, ""), "success": accessRec(a, RecordPhaseResult, OutcomeSuccess),
			"failure": accessRec(a, RecordPhaseResult, OutcomeFailure), "unknown": accessRec(a, RecordPhaseResult, OutcomeUnknown),
		}
		for _, r := range UserAccessReasons() {
			recs[r] = accessRefused(a, r)
		}
		for name, rec := range recs {
			gone := without(rec, KeyAffectedUserUID)
			if got := Check(WriterAction, gone); !slicesEqualViolations(got, []Violation{miss}) {
				t.Errorf("%s %s, no id and no mark: %v", a, name, got)
			}
			got := Check(WriterAction, with(gone, mark))
			if name == DenialReasonStateConflict || name == DenialReasonProtectionUnknown {
				if !slicesEqualViolations(got, []Violation{vio(KeyAffectedUserUID, ReasonIncomplete)}) {
					t.Errorf("%s %s, the id marked: %v", a, name, got)
				}
				if got := Check(WriterAction, with(rec, mark)); !slicesEqualViolations(got, []Violation{vio(KeyAffectedUserUID, ReasonMarkedButPresent)}) {
					t.Errorf("%s %s, the id and its mark: %v", a, name, got)
				}
				continue
			}
			if !has(got, miss) || !has(got, badList) || len(got) != 2 {
				t.Errorf("%s %s, the id marked: %v, want the mark refused and the id missing", a, name, got)
			}
		}
		for _, bad := range []string{"", "a\x00b"} {
			if got := Check(WriterAction, with(recs["success"], attribute.String(KeyAffectedUserUID, bad))); len(got) == 0 {
				t.Errorf("%s: the id %q conforms", a, bad)
			}
		}
		// both gaps on one record: no id, and no name is known
		for _, r := range []string{DenialReasonStateConflict, DenialReasonProtectionUnknown} {
			both := with(without(recs[r], KeyAffectedUserUID, KeyAffectedUser), accessMarks(MarkerAffectedUserName+","+MarkerAffectedUserUID))
			if got := Check(WriterAction, both); len(got) != 2 || !has(got, vio(KeyAffectedUserUID, ReasonIncomplete)) || !has(got, vio(KeyAffectedUser, ReasonIncomplete)) {
				t.Errorf("%s %s, both marked: %v", a, r, got)
			}
		}
	}
	// a membership change of the action writer: the mark excuses nothing, as before
	leave := with(without(groupRec(ActionMembershipLeave, RecordPhaseResult, OutcomeSuccess), KeyAffectedUserUID), mark)
	if got := Check(WriterAction, leave); !has(got, miss) || !has(got, badList) || len(got) != 2 {
		t.Errorf("a membership.leave with the id marked: %v", got)
	}
}

// A refusal before the person was looked up names nobody, and needs no mark.
func TestUserAccess_ARefusalBeforeThePersonIsKnown(t *testing.T) {
	for _, a := range UserAccessActions() {
		for _, r := range ReasonsBeforePersonLookup() {
			if got := Check(WriterAction, without(accessRefused(a, r), KeyAffectedUserUID, KeyAffectedUser)); len(got) != 0 {
				t.Errorf("%s refused with %s, nobody named: %v", a, r, got)
			}
		}
		for _, r := range UserAccessReasons() {
			got := Check(WriterAction, without(accessRefused(a, r), KeyAffectedUserUID, KeyAffectedUser))
			if !has(got, vio(KeyAffectedUserUID, ReasonMissing)) || !has(got, vio(KeyAffectedUser, ReasonMissing)) {
				t.Errorf("%s refused with %s, nobody named: %v, want both missing", a, r, got)
			}
		}
	}
}

// The affected user may be the actor on one record only: denied, own_access.
func TestUserAccess_OwnAccess(t *testing.T) {
	self := vio(KeyAffectedUser, ReasonAffectedUserIsActor)
	alice := attribute.String(KeyAffectedUser, "alice")
	for _, a := range UserAccessActions() {
		if got := Check(WriterAction, with(accessRefused(a, DenialReasonOwnAccess), alice)); len(got) != 0 {
			t.Errorf("%s of one's own access, refused as own_access: %v", a, got)
		}
		for _, r := range slices.Concat(UserAccessReasons(), ReasonsBeforePersonLookup()) {
			if r == DenialReasonOwnAccess {
				continue
			}
			want := []Violation{self}
			if slices.Contains(ReasonsBeforePersonLookup(), r) {
				want = []Violation{early(KeyAffectedUser), self} // no name at all there
			}
			if got := Check(WriterAction, with(accessRefused(a, r), alice)); !slicesEqualViolations(got, want) {
				t.Errorf("%s of one's own access, refused with %s: %v, want %v", a, r, got, want)
			}
		}
		if got := Check(WriterAction, with(accessRec(a, RecordPhaseIntent, ""), alice)); !slicesEqualViolations(got, []Violation{self}) {
			t.Errorf("%s of one's own access, the intent: %v", a, got)
		}
		for _, o := range []string{OutcomeSuccess, OutcomeFailure, OutcomeUnknown} {
			if got := Check(WriterAction, with(accessRec(a, RecordPhaseResult, o), alice)); !slicesEqualViolations(got, []Violation{self}) {
				t.Errorf("%s of one's own access, %s: %v", a, o, got)
			}
			// the reason alone opens nothing
			if got := Check(WriterAction, with(accessRec(a, RecordPhaseResult, o), alice, attribute.String(KeyDenialReason, DenialReasonOwnAccess))); !has(got, self) || !has(got, un(KeyDenialReason)) {
				t.Errorf("%s of one's own access, %s with own_access: %v", a, o, got)
			}
		}
	}
	// nor does it on another action
	if got := Check(WriterAction, with(refused(groupRec(ActionGroupCreate, RecordPhaseResult, ""), DenialReasonOwnAccess), alice)); !has(got, self) {
		t.Errorf("group.create refused as own_access: %v", got)
	}
}

// The exception for one's own access is the action writer's alone.
func TestUserAccess_OwnAccessIsTheActionWritersAlone(t *testing.T) {
	self := vio(KeyAffectedUser, ReasonAffectedUserIsActor)
	for _, w := range Writers() {
		for _, a := range UserAccessActions() {
			rec := with(accessRefused(a, DenialReasonOwnAccess), attribute.String(KeyAffectedUser, "alice"), attribute.String(KeyUserName, "alice"))
			if got := has(Check(w, rec), self); got != (w != WriterAction) {
				t.Errorf("%s of one's own access, refused as own_access, on the %s writer: affected-user-is-actor reported %v", a, w, got)
			}
		}
	}
}

func TestUserAccess_EmitMarksWhatIsNotKnown(t *testing.T) {
	base := func(action string, more func(*Event)) Event {
		ev := Event{Action: action, Verb: "put", UserName: "alice", ActorClass: ClassHuman, ServerAddress: "idp.example.com",
			RecordPhase: RecordPhaseResult, Outcome: OutcomeSuccess, RequestID: exampleReqID, AffectedUser: "bob", AffectedUserUID: exampleUID}
		more(&ev)
		return ev
	}
	deny := func(r string) func(*Event) {
		return func(e *Event) {
			e.Outcome, e.DenialReason, e.AffectedUser, e.AffectedUserUID = OutcomeDenied, r, "", ""
		}
	}
	name, uid := vio(KeyAffectedUser, ReasonIncomplete), vio(KeyAffectedUserUID, ReasonIncomplete)
	for _, a := range UserAccessActions() {
		for _, tc := range []struct {
			name  string
			more  func(*Event)
			marks []string
			want  []Violation
		}{
			{"both known", func(*Event) {}, nil, nil},
			{"an intent", func(e *Event) { e.RecordPhase, e.Outcome = RecordPhaseIntent, "" }, nil, nil},
			{"no name", func(e *Event) { e.AffectedUser = "" }, []string{MarkerAffectedUserName}, []Violation{name}},
			{"no id", func(e *Event) { e.AffectedUserUID = "" }, nil, []Violation{vio(KeyAffectedUserUID, ReasonMissing)}},
			{"the account is gone", func(e *Event) { deny(DenialReasonStateConflict)(e); e.AffectedUser = "bob" }, []string{MarkerAffectedUserUID}, []Violation{uid}},
			{"the protection could not be found out", func(e *Event) { deny(DenialReasonProtectionUnknown)(e); e.AffectedUser = "bob" }, []string{MarkerAffectedUserUID}, []Violation{uid}},
			{"the last administrator, no id", func(e *Event) { deny(DenialReasonLastAdministrator)(e); e.AffectedUser = "bob" }, nil, []Violation{vio(KeyAffectedUserUID, ReasonMissing)}},
			{"refused before the person was looked up", deny(DenialReasonNotAdministrator), nil, nil},
			{"refused, the caller is not a person", deny(DenialReasonSubjectNotAPerson), nil, nil},
			{"one's own access, no name", func(e *Event) { deny(DenialReasonOwnAccess)(e); e.AffectedUserUID = exampleUID }, []string{MarkerAffectedUserName}, []Violation{name}},
			{"one's own access", func(e *Event) {
				deny(DenialReasonOwnAccess)(e)
				e.AffectedUser, e.AffectedUserUID = "alice", exampleUID
			}, nil, nil},
		} {
			got := emitAccess(t, WriterAction, base(a, tc.more))
			if m := valOfStrings(got, KeyIncomplete); !slices.Equal(m, tc.marks) {
				t.Errorf("%s, %s: marked %v, want %v", a, tc.name, m, tc.marks)
			}
			if v := Check(WriterAction, got); !slicesEqualViolations(v, tc.want) {
				t.Errorf("%s, %s: %v, want %v", a, tc.name, v, tc.want)
			}
		}
	}
}

// Nothing changes for the records of v0.36.0: a membership change of the
// action writer without the person's id or name is not marked, whichever
// writer the marks belong to now.
func TestUserAccess_OtherRecordsAreNotMarked(t *testing.T) {
	for _, a := range []string{ActionMembershipJoin, ActionMembershipLeave, ActionGroupCreate, "rest.write"} {
		ev := Event{Action: a, Verb: "put", UserName: "alice", ActorClass: ClassHuman, ServerAddress: "idp.example.com", Outcome: OutcomeSuccess}
		if a != "rest.write" {
			ev.RecordPhase, ev.RequestID, ev.MembershipGroup = RecordPhaseResult, exampleReqID, "/tenants/test"
		}
		m := valOfStrings(emitAccess(t, WriterAction, ev), KeyIncomplete)
		if containsString(m, MarkerAffectedUserName) || containsString(m, MarkerAffectedUserUID) {
			t.Errorf("%s: marked %v", a, m)
		}
	}
}

// readRec is, built by hand, a refused read of one person; without the id it is
// a refused read of the list.
func readRec(reason string) []attribute.KeyValue {
	r := without(groupRec(ActionGroupRead, RecordPhaseResult, ""), KeyMembershipGroup)
	return refused(with(r, attribute.String(KeyAction, ActionUserRead), attribute.String(KeyAffectedUserUID, exampleUID)), reason)
}

func TestUserRead_ARefusedReadConforms(t *testing.T) {
	for _, r := range ReasonsBeforePersonLookup() {
		if v, _ := valOf(readRec(r), KeyVerb); v.AsString() != "get" {
			t.Fatalf("the verb of a refused read is %q, want get", v.AsString())
		}
		for name, rec := range map[string][]attribute.KeyValue{"a person": readRec(r), "the list": without(readRec(r), KeyAffectedUserUID)} {
			if got := Check(WriterAction, rec); len(got) != 0 {
				t.Errorf("%s refused with %s: %v", name, r, got)
			}
		}
	}
	for _, r := range slices.Concat(UserAccessReasons(), GroupOnlyReasons()) {
		if got := Check(WriterAction, readRec(r)); !slicesEqualViolations(got, []Violation{un(KeyDenialReason)}) {
			t.Errorf("user.read refused with %s: %v, want unexpected", r, got)
		}
	}
	// subject_not_a_person is the action writer's on the three actions only
	for _, a := range GroupActions() {
		if got := Check(WriterAction, refused(groupRec(a, RecordPhaseResult, ""), DenialReasonSubjectNotAPerson)); !has(got, un(KeyDenialReason)) {
			t.Errorf("%s refused with subject_not_a_person: %v, want unexpected", a, got)
		}
	}
}

func TestUserRead_OnlyARefusalIsRecorded(t *testing.T) {
	base := without(readRec(DenialReasonNotAdministrator), KeyDenialReason)
	for _, o := range []string{OutcomeSuccess, OutcomeFailure, OutcomeUnknown} {
		rec := with(without(base, KeyLegacyOutcome), attribute.String(KeyOutcome, o))
		if got := Check(WriterAction, rec); !has(got, un(KeyOutcome)) {
			t.Errorf("outcome %s: %v", o, got)
		}
	}
	if got := Check(WriterAction, without(base, KeyOutcome, KeyLegacyOutcome)); !has(got, miss(KeyOutcome)) {
		t.Errorf("no outcome: %v", got)
	}
	if got := Check(WriterAction, with(base, attribute.String(KeyRecordPhase, RecordPhaseIntent))); !has(got, vio(KeyRecordPhase, ReasonBadEnum)) {
		t.Errorf("an intent: %v", got)
	}
	if got := Check(WriterAction, without(base, KeyRecordPhase, KeyRequestID)); !has(got, miss(KeyRecordPhase)) {
		t.Errorf("no phase: %v", got)
	}
}

func TestUserRead_NamesNobodyAndTheIDIsAUUID(t *testing.T) {
	rec := readRec(DenialReasonNotAdministrator)
	if got := Check(WriterAction, with(rec, attribute.String(KeyAffectedUser, "bob"))); !slicesEqualViolations(got, []Violation{early(KeyAffectedUser)}) {
		t.Errorf("with a name: %v", got)
	}
	if got := Check(WriterAction, with(rec, attribute.String(KeyMembershipGroup, "/tenants/test"))); !has(got, un(KeyMembershipGroup)) {
		t.Errorf("with a group: %v", got)
	}
	for _, m := range []string{MarkerAffectedUserName, MarkerAffectedUserUID} {
		if got := Check(WriterAction, with(without(rec, KeyAffectedUserUID), accessMarks(m))); !slicesEqualViolations(got, []Violation{vio(KeyIncomplete, ReasonBadFormat)}) {
			t.Errorf("the list, marked %s: %v", m, got)
		}
	}
	malformed := []string{"bob", "person@example.com", "0B7C1D2E-0000-4000-8000-000000000001", exampleUID + "0", "../" + exampleUID, exampleUID + "\n"}
	for _, uid := range malformed {
		if got := Check(WriterAction, with(rec, attribute.String(KeyAffectedUserUID, uid))); !has(got, early(KeyAffectedUserUID)) && !has(got, vio(KeyAffectedUserUID, ReasonBadFormat)) {
			t.Errorf("the id %q: %v, want a finding", uid, got)
		}
	}
	// the control: the form is asked for on user.read only
	if got := Check(WriterAction, with(accessRec(ActionUserDeactivate, RecordPhaseResult, OutcomeSuccess), attribute.String(KeyAffectedUserUID, "opaque-1"))); len(got) != 0 {
		t.Errorf("user.deactivate with an id that is no UUID: %v", got)
	}

	ev := Event{Action: ActionUserRead, Verb: "get", UserName: "alice", ActorClass: ClassHuman, ServerAddress: "idp.example.com",
		RecordPhase: RecordPhaseResult, Outcome: OutcomeDenied, DenialReason: DenialReasonNotAdministrator, RequestID: exampleReqID}
	for _, uid := range append([]string{"", exampleUID}, malformed...) {
		ev.AffectedUserUID = uid
		got := emitAccess(t, WriterAction, ev)
		want := ""
		if uid == exampleUID {
			want = uid
		}
		if w := valOfString(got, KeyAffectedUserUID); w != want {
			t.Errorf("Emit with the id %q writes %q, want %q", uid, w, want)
		}
		if v := Check(WriterAction, got); len(v) != 0 {
			t.Errorf("Emit with the id %q: %v", uid, v)
		}
		if m := valOfStrings(got, KeyIncomplete); slices.Contains(m, MarkerRefusedValue) != (uid != want) {
			t.Errorf("Emit with the id %q: marked %v", uid, m)
		}
	}
}

// requestTextEvent is a refusal whose Event gives everything such a record does
// not carry, on an object and with a request URI.
func requestTextEvent(action, reason string) Event {
	return Event{Message: "refused: bob", Action: action, Verb: "get", UserName: "alice", ActorClass: ClassHuman,
		Group: "example.org", Version: "v1", Resource: "examples", ObjectName: "object-of-bob", ObjectScope: "cluster", Preview: PreviewFalse,
		RecordPhase: RecordPhaseResult, Outcome: OutcomeDenied, DenialReason: reason, RequestID: exampleReqID,
		AffectedUser: "bob", AffectedUserUID: "bob@example.com", RequestURI: "/people?search=bob", ObjectUID: "uid-of-bob", URLPath: "/people/bob", UserID: "bob",
		IdentityProvider: IdentityProvider{ResourcePath: "users/bob"}, Cause: CauseRef{Name: "bob"}}
}

// fillText is a text no key of such a record may carry, except where it says who asks.
const fillText = "bob@example.com /x?y=z"

// fill sets v, whatever its type, to something: a text to fillText.
func fill(t *testing.T, v reflect.Value) {
	t.Helper()
	switch v.Kind() {
	case reflect.String:
		v.SetString(fillText)
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		v.SetInt(1)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		v.SetUint(1)
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
		fill(t, v.Elem())
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 1, 1))
		fill(t, v.Index(0))
	case reflect.Struct:
		if v.Type() == reflect.TypeOf(time.Time{}) {
			v.Set(reflect.ValueOf(time.Unix(1700000000, 0)))
			return
		}
		for i := range v.NumField() {
			if v.Type().Field(i).IsExported() {
				fill(t, v.Field(i))
			}
		}
	default:
		t.Fatalf("a field of a kind this test does not fill: %s", v.Kind())
	}
}

// The fields of the Event, by what a refusal made before the person was looked
// up does with them: written in some form, or left out.
var (
	fieldsWritten = []string{
		"UserName", "UserRoles", "ActorClass", "EndUserID", "OnBehalfOf", "Delegation", "ImpersonatedUser", "ImpersonatedRoles", "AffectedUserUID",
		"Action", "Verb", "Outcome", "DenialReason", "Preview", "DryRun", "DryRunUnknown", "SourceIPsOmitted", "Group", "Version", "Resource",
		"ObjectName", "ObjectScope", "ObjectUID", "ServerAddress", "SourceIPs", "ClaimedAddresses", "ClientAddress", "ReceivedTime", "RequestID", "RecordPhase", "Time",
	}
	fieldsLeftOut = []string{
		"Message", "ApproverUserName", "AffectedUser", "GroupMemberCount", "PolicyCode", "ErrorType", "AuthenticationMethods",
		"AuthenticationMethodsUnreadable", "AuthenticationTime", "AuthenticationStepUp", "AccessRecipients", "AccessRecipientsBefore", "AccessBasis",
		"AccessRulesAdded", "AccessRulesRemoved", "AccessRuleNamesChanged", "ApprovalState", "Repeated", "HTTPMethod", "StatusCode", "CheckResult",
		"AuthorizationKey", "MembershipGroup", "MembershipOrigin", "OriginRefAPIGroup", "OriginRefResource", "OriginRefUID", "OriginRefNamespace",
		"OriginRefName", "BaselineGroups", "HelmHook", "AccountGroups", "AccountGroupsBefore", "InvitationGroups", "CRMProvider", "IdentityClaim",
		"ReservedForClaim", "NoChange", "AffectedUserClaim", "SessionSigninBlocked", "SessionCredentialsRemoved", "SessionCredentialsRemaining",
		"SessionIssuedBefore", "CompareDay", "CompareSource", "CompareFinal", "CompareNotComparableReason", "CompareAtSource", "CompareInTrail",
		"CompareFetchedAgain", "CompareStillMissing", "CompareOnlyInTrail", "CompareRefused", "CompareUnknownType", "GapCount", "GapFirst", "GapLast",
		"GapReason", "Items", "ConsentKind", "ConsentTextVersion", "ConsentGivenAt", "LookupIdentityClaim", "LookupNamesFound", "ReviewDecision",
		"ReviewDecidedBy", "ReviewSubjectKind", "ReviewSubjectName", "ReviewSubjectNamespace", "AccessRoleKind", "AccessRoleName", "ReviewCampaign",
		"ReviewDecidedAt", "AssertedCause", "TokenAudience", "Namespace", "Subresource", "Kind", "ObjectGeneration", "ObjectResourceVersion",
		"ContentSHA256", "Client", "Cause", "RequestURI", "UserAgent", "RESTActionNamespace", "RESTActionName", "RESTActionStage", "EndpointRefNamespace",
		"EndpointRefName", "URLPath", "Duration", "Container", "PAM", "Content", "TimeSource", "GrantScopeName", "ActedByName", "ActedBySource",
		"ActedByProgram", "GrantScope", "GrantTargetNamespace", "GrantNotBefore", "GrantExpiresAt", "GrantJustificationGiven", "UserID", "SourceEvent",
		"IdentityProvider", "CredentialType", "ChangedFields", "RequiredActions", "AffectedUserNoClaim", "MovedToClaim", "MoveReason", "AssertedReference",
		"Decision", "DecisionReason", "DecisionTextGiven",
	}
)

// fieldsSilent are those of fieldsLeftOut that no program needs to leave empty:
// what is set on every record, and what cannot name a person. No mark.
var fieldsSilent = []string{
	"Message", "GroupMemberCount", "AuthenticationMethodsUnreadable", "AuthenticationTime", "AuthenticationStepUp", "AccessRuleNamesChanged",
	"HTTPMethod", "StatusCode", "BaselineGroups", "HelmHook", "NoChange", "AffectedUserNoClaim", "SessionSigninBlocked", "SessionCredentialsRemoved",
	"SessionCredentialsRemaining", "SessionIssuedBefore", "CompareFinal", "CompareAtSource", "CompareInTrail", "CompareFetchedAgain",
	"CompareStillMissing", "CompareOnlyInTrail", "CompareRefused", "CompareUnknownType", "GapCount", "GapFirst", "GapLast", "Items", "ConsentGivenAt",
	"LookupNamesFound", "ReviewDecidedAt", "ObjectGeneration", "UserAgent", "Duration", "ActedByProgram", "GrantNotBefore", "GrantExpiresAt",
	"GrantJustificationGiven", "DecisionTextGiven",
}

// docs/schema.md shows the same keys as EarlyRefusalKeys, in the condition
// person_from_request: neither list changes without the other.
func TestUserAccess_TheSchemaPageShowsTheList(t *testing.T) {
	doc, err := os.ReadFile("docs/schema.md")
	if err != nil {
		t.Fatal(err)
	}
	_, line, ok := strings.Cut(string(doc), "\n- `person_from_request`:")
	line, _, _ = strings.Cut(line, "\n")
	_, list, there := strings.Cut(line, "The keys are ")
	list, _, end := strings.Cut(list, ";")
	if !ok || !there || !end {
		t.Fatal("docs/schema.md shows no list of keys at person_from_request")
	}
	var shown []string
	for _, k := range strings.Split(list, ", ") {
		shown = append(shown, strings.Trim(k, "`"))
	}
	want := EarlyRefusalKeys()
	slices.Sort(shown)
	slices.Sort(want)
	if !slices.Equal(shown, want) {
		t.Errorf("docs/schema.md shows\n%v\nand EarlyRefusalKeys is\n%v", shown, want)
	}
}

// A client can set session.id to a text: it is not on such a record, with no
// mark, and stays on every other.
func TestUserAccess_NoSessionIDOnAnEarlyRefusal(t *testing.T) {
	m, err := baggage.NewMember(BaggageSessionKey, "bob.example")
	if err != nil {
		t.Fatal(err)
	}
	b, err := baggage.New(m)
	if err != nil {
		t.Fatal(err)
	}
	for reason, want := range map[string]string{DenialReasonNotAdministrator: "", DenialReasonLastAdministrator: "bob.example"} {
		e, rec, _ := newBareEmitter(t, WithWriter(WriterAction))
		e.Emit(baggage.ContextWithBaggage(spanCtx(t), b), Event{Action: ActionUserDeactivate, Verb: "patch", UserName: "alice", ActorClass: ClassHuman,
			ServerAddress: "idp.example.com", RecordPhase: RecordPhaseResult, Outcome: OutcomeDenied, DenialReason: reason, RequestID: exampleReqID})
		var got []attribute.KeyValue
		r := only(t, rec)
		r.WalkAttributes(func(kv attribute.KeyValue) bool { got = append(got, kv); return true })
		if v := valOfString(got, KeySessionID); v != want {
			t.Errorf("refused with %s: session.id is %q, want %q", reason, v, want)
		}
		if slices.Contains(valOfStrings(got, KeyIncomplete), MarkerRefusedValue) {
			t.Errorf("refused with %s: marked refused_value", reason)
		}
	}
}

// A new field of the Event is decided on before it is there: in one of the two
// lists, or this test fails. Emit leaves it out until its key is one of
// EarlyRefusalKeys.
func TestUserAccess_EveryFieldIsDecided(t *testing.T) {
	typ := reflect.TypeOf(Event{})
	if n := len(fieldsWritten) + len(fieldsLeftOut); n != typ.NumField() {
		t.Errorf("%d fields decided on, the Event has %d", n, typ.NumField())
	}
	for i := range typ.NumField() {
		n := typ.Field(i).Name
		if slices.Contains(fieldsWritten, n) == slices.Contains(fieldsLeftOut, n) {
			t.Errorf("Event.%s: say in one of the two lists whether a refusal before the person was looked up carries it", n)
		}
	}
}

// Every field of the Event, one at a time and all together, on every writer and
// on none: the record of a refusal made before the person was looked up has the
// keys of EarlyRefusalKeys and no other, and a text only where it says who asks. A field added to the Event is tried without
// anybody naming it here.
func TestUserAccess_OnlyTheListIsWritten(t *testing.T) {
	who := []string{KeyUserName, KeyUserRoles, KeyLegacyEndUserID, KeyActorClass, KeyOnBehalfOf, KeyDelegation, KeyImpersonatedUser, KeyImpersonatedRoles}
	typ := reflect.TypeOf(Event{})
	for _, w := range append([]Writer{""}, Writers()...) {
		for _, a := range append(UserAccessActions(), ActionUserRead) {
			for i := -1; i < typ.NumField(); i++ {
				ev := Event{Action: a, Verb: "get", UserName: "alice", ActorClass: ClassHuman, ServerAddress: "idp.example.com", Time: time.Now(),
					RecordPhase: RecordPhaseResult, Outcome: OutcomeDenied, DenialReason: DenialReasonNotAdministrator, RequestID: exampleReqID}
				name := "every field"
				for j := range typ.NumField() {
					if n := typ.Field(j).Name; i == j || i < 0 && n != "Action" && n != "Time" && n != "Outcome" && n != "DenialReason" {
						if i == j {
							name = n
						}
						fill(t, reflect.ValueOf(&ev).Elem().Field(j))
					}
				}
				if name == "Action" {
					continue // then it is another record
				}
				var opts []Option
				if w != "" {
					opts = append(opts, WithWriter(w))
				}
				e, rec, _ := newBareEmitter(t, opts...)
				e.Emit(spanCtx(t), ev)
				if w == WriterIdentityProvider && len(rec.records) == 0 {
					continue // no time, no record
				}
				r := only(t, rec)
				var attrs []attribute.KeyValue
				r.WalkAttributes(func(kv attribute.KeyValue) bool {
					k := string(kv.Key)
					attrs = append(attrs, kv)
					if !slices.Contains(EarlyRefusalKeys(), k) {
						t.Errorf("%s writer, %s, Event.%s: Emit writes %s, which is not one of EarlyRefusalKeys", w, a, name, k)
					}
					if strings.Contains(kv.Value.Emit(), "bob") && !slices.Contains(who, k) {
						t.Errorf("%s writer, %s, Event.%s: its text is in %s", w, a, name, k)
					}
					return true
				})
				if w == WriterAction && has(Check(w, attrs), vio(KeyIncomplete, ReasonBadFormat)) {
					t.Errorf("%s, Event.%s: a mark the writer may not name: %v", a, name, valOfStrings(attrs, KeyIncomplete))
				}
				if marked := slices.Contains(valOfStrings(attrs, KeyIncomplete), MarkerRefusedValue); marked && slices.Contains(fieldsSilent, name) && !StrictEmit(w) {
					t.Errorf("%s writer, %s, Event.%s: marked refused_value", w, a, name)
				} else if w == WriterAction && a == ActionUserRead && slices.Contains(fieldsLeftOut, name) {
					t.Logf("FIELD %s: left out, marked %v", name, marked)
				}
				if strings.Contains(r.Body().AsString(), "bob") {
					t.Errorf("%s writer, %s, Event.%s: its text is in the body", w, a, name)
				}
			}
		}
	}
}

// What such a record keeps, what says that something was left out, and that
// Check accepts it.
func TestUserAccess_NothingOfThePersonFromTheRequest(t *testing.T) {
	keep := map[string]string{KeyUserName: "alice", KeyActorClass: "human", KeyOutcome: OutcomeDenied, KeyRecordPhase: RecordPhaseResult,
		KeyRequestID: exampleReqID, KeyVerb: "get", KeyObjectAPIGroup: "example.org", KeyObjectAPIVersion: "v1", KeyObjectResource: "examples", KeyObjectScope: "cluster"}
	for _, a := range append(UserAccessActions(), ActionUserRead) {
		for _, r := range append(ReasonsBeforePersonLookup(), "") {
			all := requestTextEvent(a, r)
			got := emitAccess(t, WriterAction, all)
			for _, k := range []string{KeyAffectedUser, KeyAffectedUserUID, KeyRequestURI, KeyObjectName, KeyLegacyResourceName, KeyObjectUID, KeyLegacyObjectUID,
				KeyURLPath, KeyUserID, KeyIdentityProviderResourcePath, KeyCauseName} {
				if _, there := valOf(got, k); there {
					t.Errorf("%s, %q: Emit writes %s", a, r, k)
				}
			}
			for k, want := range keep {
				if v := valOfString(got, k); v != want {
					t.Errorf("%s, %q: %s is %q, want %q", a, r, k, v, want)
				}
			}
			if valOfString(got, KeyAction) != a || valOfString(got, KeyDenialReason) != r {
				t.Errorf("%s, %q: the action or the reason is not there", a, r)
			}
			if m := valOfStrings(got, KeyIncomplete); !slices.Equal(m, []string{MarkerRefusedValue}) {
				t.Errorf("%s, %q: marked %v, want refused_value", a, r, m)
			}
			want := []Violation(nil)
			if r == "" {
				want = []Violation{miss(KeyDenialReason)}
			}
			if v := Check(WriterAction, got); !slicesEqualViolations(v, want) {
				t.Errorf("%s, %q: %v, want %v", a, r, v, want)
			}
			if k, ok := RecordKeyOf(got); !ok || k != all.RecordKey() {
				t.Errorf("%s, %q: the key of the Event is not the key of its record", a, r)
			}
			if body, want := accessBody(t, all), strings.TrimSpace(strings.Join([]string{a, RecordPhaseResult, "get", OutcomeDenied, r}, " ")); body != want {
				t.Errorf("%s, %q: the body is %q, want %q", a, r, body, want)
			}
			// each value alone: what is left out, and what is marked
			none := Event{Action: a, Verb: "get", UserName: "alice", ActorClass: ClassHuman, Group: "example.org", Version: "v1", Resource: "examples", Preview: PreviewFalse,
				RecordPhase: RecordPhaseResult, Outcome: OutcomeDenied, DenialReason: r, RequestID: exampleReqID, AffectedUserUID: exampleUID, SourceIPs: []string{"192.0.2.1", "[2001:db8::1]:443"}}
			for name, tc := range map[string]struct {
				set  func(*Event)
				mark bool
			}{
				"nothing":            {func(*Event) {}, false},
				"a message":          {func(e *Event) { e.Message = "refused: bob" }, false}, // ignored, as the body is always the library's
				"the name":           {func(e *Event) { e.AffectedUser = "bob" }, true},
				"an id, no UUID":     {func(e *Event) { e.AffectedUserUID = "bob" }, true},
				"the request URI":    {func(e *Event) { e.RequestURI = "/people/bob" }, true},
				"the object":         {func(e *Event) { e.ObjectName = "bob" }, true},
				"a UUID as name":     {func(e *Event) { e.ObjectName = exampleUID }, a == ActionUserRead},
				"the object's id":    {func(e *Event) { e.ObjectUID = "bob" }, true},
				"a UUID as uid":      {func(e *Event) { e.ObjectUID = exampleUID }, false},
				"the kind":           {func(e *Event) { e.Kind = "Bob" }, true},
				"the namespace":      {func(e *Event) { e.Namespace = "bob" }, true},
				"the subresource":    {func(e *Event) { e.Subresource = "bob" }, true},
				"the user agent":     {func(e *Event) { e.UserAgent = "bob" }, false}, // set on every record: no mark
				"the HTTP method":    {func(e *Event) { e.HTTPMethod = "BOB" }, false},
				"the URL path":       {func(e *Event) { e.URLPath = "/people/bob" }, true},
				"one word as group":  {func(e *Event) { e.Group = "bob" }, true},
				"a forwarded text":   {func(e *Event) { e.SourceIPs = []string{"bob", "192.0.2.1", "fe80::1%bob"} }, true},
				"a text as group":    {func(e *Event) { e.Group = "bob@example.com" }, true},
				"a text as resource": {func(e *Event) { e.Resource, e.ServerAddress = "x?y=bob", "idp.example.com" }, true},
				"a text as version":  {func(e *Event) { e.Version = "bob" }, true},
			} {
				ev := none
				tc.set(&ev)
				got := emitAccess(t, WriterAction, ev)
				if m := valOfStrings(got, KeyIncomplete); slices.Contains(m, MarkerRefusedValue) != tc.mark {
					t.Errorf("%s, %q, with %s: marked %v, want the mark %v", a, r, name, m, tc.mark)
				}
				for _, kv := range got {
					if strings.Contains(strings.ToLower(kv.Value.Emit()), "bob") {
						t.Errorf("%s, %q, with %s: its text is in %s", a, r, name, kv.Key)
					}
				}
				if v, _ := valOf(got, KeySourceIPs); name == "a forwarded text" && !slices.Equal(v.AsStringSlice(), []string{"192.0.2.1"}) || name != "a forwarded text" && len(v.AsStringSlice()) != 2 {
					t.Errorf("%s, %q, with %s: the source addresses are %v", a, r, name, v.AsStringSlice())
				}
				if want := name != "an id, no UUID"; (valOfString(got, KeyAffectedUserUID) == exampleUID) != want {
					t.Errorf("%s, %q, with %s: the UUID is there: %v, want %v", a, r, name, !want, want)
				}
				if want := name == "a UUID as name" && a != ActionUserRead; (valOfString(got, KeyObjectName) == exampleUID) != want {
					t.Errorf("%s, %q, with %s: the object's name is %q", a, r, name, valOfString(got, KeyObjectName))
				}
				for _, v := range Check(WriterAction, got) {
					if v != miss(KeyDenialReason) && (name != "a text as version" || v != miss(KeyObjectAPIVersion)) && (name != "a text as resource" || v != miss(KeyObjectResource)) {
						t.Errorf("%s, %q, with %s: %v", a, r, name, v)
					}
				}
			}
		}
	}
}

// A refusal of the three actions says why; no other record of them has to.
func TestUserAccess_ARefusalSaysWhy(t *testing.T) {
	why := miss(KeyDenialReason)
	for _, a := range UserAccessActions() {
		for _, r := range UserAccessReasons() {
			if got := Check(WriterAction, without(accessRefused(a, r), KeyDenialReason, KeyAffectedUser)); !slicesEqualViolations(got, []Violation{why}) {
				t.Errorf("%s, a refusal without its reason %s: %v", a, r, got)
			}
		}
		for _, o := range []string{OutcomeSuccess, OutcomeFailure, OutcomeUnknown} {
			if got := Check(WriterAction, accessRec(a, RecordPhaseResult, o)); len(got) != 0 {
				t.Errorf("%s, %s: %v", a, o, got)
			}
		}
		if got := Check(WriterAction, accessRec(a, RecordPhaseIntent, "")); len(got) != 0 {
			t.Errorf("%s, the intent: %v", a, got)
		}
	}
	if got := Check(WriterAction, without(readRec(DenialReasonNotAdministrator), KeyDenialReason)); !slicesEqualViolations(got, []Violation{why}) {
		t.Errorf("user.read without a reason: %v", got)
	}
	// the control: a group action is judged as before
	if got := Check(WriterAction, without(refused(groupRec(ActionGroupRead, RecordPhaseResult, ""), DenialReasonNotAdministrator), KeyDenialReason)); len(got) != 0 {
		t.Errorf("group.read without a reason: %v", got)
	}
}

// accessBody is the LogRecord body Emit writes for ev on the action writer.
func accessBody(t *testing.T, ev Event) string {
	t.Helper()
	e, rec, _ := newBareEmitter(t, WithWriter(WriterAction))
	e.Emit(spanCtx(t), ev)
	r := only(t, rec)
	return r.Body().AsString()
}

// An outcome or a reason that does not fit stays in the record, for Check to report.
func TestUserAccess_WhatHappenedIsNeverLeftOut(t *testing.T) {
	ev := requestTextEvent(ActionUserRead, DenialReasonGroupInUse)
	ev.Outcome = OutcomeSuccess
	got := emitAccess(t, WriterAction, ev)
	if valOfString(got, KeyOutcome) != OutcomeSuccess || valOfString(got, KeyDenialReason) != DenialReasonGroupInUse {
		t.Errorf("the outcome or the reason was left out: %v", got)
	}
	if v := Check(WriterAction, got); !has(v, un(KeyOutcome)) || !has(v, un(KeyDenialReason)) {
		t.Errorf("Check reports %v", v)
	}
}

// Only the records lookedUp names are written in full. Anything else is written
// in the short form, never dropped, and Check reports what does not belong there.
func TestUserAccess_InFullOnlyWhereThePersonWasLookedUp(t *testing.T) {
	type rec struct{ phase, outcome, reason string }
	early := []rec{{RecordPhaseResult, "", ""}, {"", "", ""}, {RecordPhaseIntent, OutcomeDenied, ""}, {RecordPhaseIntent, "", DenialReasonNotAdministrator}, {RecordPhaseIntent, "", "no-such-reason"}}
	for _, o := range []string{"Denied", "DENIED", "denied ", " denied", "refused", "error", "Failure", "Success", "Unknown", "UNKNOWN", OutcomeDenied} {
		early = append(early, rec{RecordPhaseResult, o, ""}, rec{RecordPhaseIntent, o, ""}, rec{"", o, ""})
	}
	for _, o := range []string{OutcomeSuccess, OutcomeFailure, OutcomeUnknown, OutcomeDenied, "Denied", ""} {
		for _, r := range append(append(ReasonsBeforePersonLookup(), GroupOnlyReasons()...), "not-administrator", "Own_Access", DenialReasonDryRunNotExecuted) {
			early = append(early, rec{RecordPhaseResult, o, r})
		}
	}
	for _, r := range UserAccessReasons() {
		early = append(early, rec{RecordPhaseIntent, "", r})
		for _, o := range []string{"", "Denied", "denied ", "refused", "Unknown", "UNKNOWN"} {
			early = append(early, rec{RecordPhaseResult, o, r})
		}
	}
	late := []rec{{RecordPhaseIntent, "", ""}}
	for _, o := range []string{OutcomeSuccess, OutcomeFailure, OutcomeUnknown} {
		late = append(late, rec{RecordPhaseResult, o, ""}, rec{RecordPhaseIntent, o, ""}, rec{"", o, ""})
	}
	for _, o := range []string{OutcomeDenied, OutcomeSuccess, OutcomeFailure, OutcomeUnknown} {
		for _, r := range UserAccessReasons() {
			late = append(late, rec{RecordPhaseResult, o, r})
		}
	}
	event := func(a string, c rec) Event {
		ev := requestTextEvent(a, c.reason)
		ev.RecordPhase, ev.Outcome, ev.Time = c.phase, c.outcome, time.Now()
		return ev
	}
	byHand := func(a string, c rec) []attribute.KeyValue {
		r := without(accessRec(a, RecordPhaseResult, OutcomeSuccess), KeyRecordPhase, KeyOutcome, KeyLegacyOutcome)
		for k, v := range map[string]string{KeyRecordPhase: c.phase, KeyOutcome: c.outcome, KeyDenialReason: c.reason, KeyRequestURI: "/people/bob"} {
			if v != "" {
				r = with(r, attribute.String(k, v))
			}
		}
		return r
	}
	for _, a := range append(UserAccessActions(), ActionUserRead) {
		for _, c := range early {
			ev := event(a, c)
			for _, w := range append(Writers(), "") {
				got := emitAccess(t, w, ev)
				for _, kv := range got {
					if strings.Contains(strings.ToLower(kv.Value.Emit()), "bob") {
						t.Errorf("%q writer, %s %+v: a text of the request is in %s", w, a, c, kv.Key)
					}
				}
				if k, ok := RecordKeyOf(got); ok && w == WriterAction && k != ev.RecordKey() {
					t.Errorf("%s %+v: the key of the Event is not the key of its record", a, c)
				}
			}
			if body := accessBody(t, ev); strings.Contains(body, "bob") {
				t.Errorf("%s %+v: the body is %q", a, c, body)
			}
			if got := Check(WriterAction, byHand(a, c)); !has(got, vio(KeyRequestURI, ReasonNotOnEarlyRefusal)) {
				t.Errorf("%s %+v, with a request URI: %v", a, c, got)
			}
		}
		if a == ActionUserRead {
			for _, c := range late { // a read is never written in full
				if got := emitAccess(t, WriterAction, event(a, c)); valOfString(got, KeyAffectedUser) != "" || valOfString(got, KeyAffectedUserUID) != "" {
					t.Errorf("%s %+v: the person of the request is there", a, c)
				}
			}
			continue
		}
		for _, c := range late {
			for _, w := range []Writer{WriterAction, ""} {
				if got := emitAccess(t, w, event(a, c)); valOfString(got, KeyAffectedUser) != "bob" || valOfString(got, KeyAffectedUserUID) != "bob@example.com" {
					t.Errorf("%q writer, %s %+v: the person who was looked up is not there", w, a, c)
				}
			}
			if got := Check(WriterAction, byHand(a, c)); has(got, vio(KeyRequestURI, ReasonNotOnEarlyRefusal)) {
				t.Errorf("%s %+v, with a request URI: %v", a, c, got)
			}
		}
	}
}

// The verb, the phase, the outcome, the reason and the request id are values of
// their lists or formats: any other text is left out and marked, and Check
// reports what is then missing.
func TestUserAccess_NoFreeTextInAListedKey(t *testing.T) {
	for _, a := range append(UserAccessActions(), ActionUserRead) {
		for k, set := range map[string]func(*Event){
			KeyVerb: func(e *Event) { e.Verb = "bob" }, KeyRecordPhase: func(e *Event) { e.RecordPhase = "bob" }, KeyOutcome: func(e *Event) { e.Outcome = "bob" },
			KeyDenialReason: func(e *Event) { e.DenialReason = "bob" }, KeyRequestID: func(e *Event) { e.RequestID = "bob@example.com" },
		} {
			ev := Event{Action: a, Verb: "get", UserName: "alice", ActorClass: ClassHuman, ServerAddress: "idp.example.com",
				RecordPhase: RecordPhaseResult, Outcome: OutcomeDenied, DenialReason: DenialReasonNotAdministrator, RequestID: exampleReqID}
			set(&ev)
			got := emitAccess(t, WriterAction, ev)
			for _, kv := range got {
				if strings.Contains(kv.Value.Emit(), "bob") {
					t.Errorf("%s, a text as %s: it is in %s", a, k, kv.Key)
				}
			}
			if strings.Contains(accessBody(t, ev), "bob") {
				t.Errorf("%s, a text as %s: it is in the body", a, k)
			}
			if !slices.Contains(valOfStrings(got, KeyIncomplete), MarkerRefusedValue) {
				t.Errorf("%s, a text as %s: not marked", a, k)
			}
			if v := Check(WriterAction, got); !slices.ContainsFunc(v, func(o Violation) bool { return o.Key == k }) {
				t.Errorf("%s, a text as %s: %v", a, k, v)
			}
		}
	}
}

// Every other record keeps what the Event gives, whichever writer is declared, or none.
func TestUserAccess_OtherRecordsKeepTheirValues(t *testing.T) {
	for _, tc := range []struct {
		w              Writer
		action, reason string
	}{
		{WriterAction, ActionUserDeactivate, DenialReasonLastAdministrator}, {WriterAction, ActionUserReactivate, DenialReasonStateConflict},
		{WriterAction, ActionGroupRead, DenialReasonNotAdministrator}, {WriterAction, ActionMembershipJoin, DenialReasonNotAdministrator},
		{WriterAction, "rest.read", DenialReasonNotAdministrator}, {WriterRequest, "user.get", DenialReasonNotAdministrator}, {"", "user.get", DenialReasonNotAdministrator},
		{"", ActionUserDeactivate, DenialReasonLastAdministrator},
	} {
		ev := requestTextEvent(tc.action, tc.reason)
		got := emitAccess(t, tc.w, ev)
		for k, want := range map[string]string{KeyAffectedUser: "bob", KeyAffectedUserUID: "bob@example.com", KeyRequestURI: ev.RequestURI, KeyObjectName: ev.ObjectName,
			KeyObjectUID: ev.ObjectUID, KeyURLPath: ev.URLPath} {
			if v := valOfString(got, k); v != want {
				t.Errorf("%s writer, %s refused with %s: %s is %q, want %q", tc.w, tc.action, tc.reason, k, v, want)
			}
		}
		if tc.w == WriterAction {
			if body := accessBody(t, ev); body != ev.Message {
				t.Errorf("%s refused with %s: the body is %q", tc.action, tc.reason, body)
			}
		}
		if m := valOfStrings(got, KeyIncomplete); slices.Contains(m, MarkerRefusedValue) {
			t.Errorf("%s writer, %s refused with %s: marked %v", tc.w, tc.action, tc.reason, m)
		}
		if ev.RecordKey() != RecordKey(ev.RequestID, ev.RecordPhase, ev.Action, ev.AffectedUserUID) {
			t.Errorf("%s refused with %s: another record key", tc.action, tc.reason)
		}
	}
}

// Check reports every key outside the list, and every value of another form, on
// a record written by hand, and the mark anywhere else.
func TestUserAccess_CheckReportsWhatCanOnlyComeFromTheRequest(t *testing.T) {
	for _, r := range append(ReasonsBeforePersonLookup(), "") {
		for _, a := range append(UserAccessActions(), ActionUserRead) {
			rec := with(readRec(DenialReasonNotAdministrator), attribute.String(KeyAction, a))
			if rec = without(rec, KeyDenialReason); r != "" {
				rec = with(rec, attribute.String(KeyDenialReason, r))
			}
			object := onObjectTarget(rec)
			for _, k := range Keys() {
				if slices.Contains(EarlyRefusalKeys(), k.Name) || k.Name == KeyMembershipGroup {
					continue
				}
				v := attribute.String(k.Name, "bob")
				switch k.Type {
				case TypeBool:
					v = attribute.Bool(k.Name, true)
				case TypeInt:
					v = attribute.Int64(k.Name, 1)
				case TypeStringSlice:
					v = attribute.StringSlice(k.Name, []string{"bob"})
				}
				if got := Check(WriterAction, with(rec, v)); !slices.ContainsFunc(got, func(o Violation) bool { return o.Key == k.Name }) {
					t.Errorf("%s refused with %q, with %s: %v", a, r, k.Name, got)
				}
			}
			for _, tc := range []struct {
				kv  attribute.KeyValue
				bad bool
			}{
				{attribute.String(KeyAffectedUserUID, "bob@example.com"), true}, {attribute.String(KeyAffectedUserUID, exampleUID), false},
				{attribute.String(KeyObjectUID, "uid-of-bob"), true}, {attribute.String(KeyObjectUID, exampleUID), false},
				{attribute.String(KeyObjectName, "bob"), true}, {attribute.String(KeyObjectName, exampleUID), a == ActionUserRead},
				{attribute.String(KeyObjectAPIGroup, "bob@example.com"), true}, {attribute.String(KeyObjectAPIGroup, "bob"), true}, {attribute.String(KeyObjectAPIGroup, "example.org"), false},
				{attribute.String(KeyObjectAPIVersion, "bob"), true}, {attribute.String(KeyObjectAPIVersion, "v1beta1"), false},
				{attribute.String(KeyObjectResource, "x?y=bob"), true}, {attribute.String(KeyObjectResource, "examples"), false},
				{attribute.StringSlice(KeySourceIPs, []string{"bob", "192.0.2.1"}), true}, {attribute.StringSlice(KeySourceIPs, []string{"192.0.2.1", "2001:db8::1"}), false},
			} {
				if got := has(Check(WriterAction, with(object, tc.kv)), early(string(tc.kv.Key))); got != tc.bad {
					t.Errorf("%s refused with %q, with %s=%s: reported %v, want %v", a, r, tc.kv.Key, tc.kv.Value.Emit(), got, tc.bad)
				}
			}
			if got := Check(WriterRequest, with(rec, attribute.String(KeyRequestURI, "/people/bob"))); !has(got, early(KeyRequestURI)) {
				t.Errorf("request writer, %s refused with %q, with a request URI: %v", a, r, got)
			}
			for _, w := range Writers() {
				if got := Check(w, with(rec, attribute.String(KeyAffectedUserUID, "bob"))); !slices.ContainsFunc(got, func(o Violation) bool { return o.Key == KeyAffectedUserUID }) {
					t.Errorf("%s writer, %s refused with %q, an id that is no UUID: %v", w, a, r, got)
				}
				if got := Check(w, with(rec, accessMarks(MarkerRefusedValue))); has(got, vio(KeyIncomplete, ReasonBadFormat)) {
					t.Errorf("%s writer, %s refused with %q, marked refused_value: %v", w, a, r, got)
				}
			}
			if got := Check(WriterAction, with(rec, accessMarks(MarkerAffectedUserName))); !has(got, vio(KeyIncomplete, ReasonBadFormat)) {
				t.Errorf("%s refused with %q, the name marked: %v, want the list refused", a, r, got)
			}
		}
	}
	for _, k := range EarlyRefusalKeys() {
		if _, ok := LookupKey(k); !ok {
			t.Errorf("%s is one of EarlyRefusalKeys and not in the schema", k)
		}
	}
	EarlyRefusalKeys()[0] = "x"
	if EarlyRefusalKeys()[0] == "x" {
		t.Error("a caller can change the list")
	}
	bad := vio(KeyIncomplete, ReasonBadFormat)
	for what, rec := range map[string][]attribute.KeyValue{
		"a success": accessRec(ActionUserDeactivate, RecordPhaseResult, OutcomeSuccess), "own_access": accessRefused(ActionUserDeactivate, DenialReasonOwnAccess),
		"state_conflict": accessRefused(ActionUserReactivate, DenialReasonStateConflict), "a group read": without(refused(groupRec(ActionGroupRead, RecordPhaseResult, ""), DenialReasonNotAdministrator)),
	} {
		if got := Check(WriterAction, with(rec, accessMarks(MarkerRefusedValue))); !slicesEqualViolations(got, []Violation{bad}) {
			t.Errorf("%s, marked refused_value: %v, want the list refused", what, got)
		}
	}
}

// onObjectTarget is rec with a made-up cluster-scoped object as its target,
// instead of the external endpoint.
func onObjectTarget(rec []attribute.KeyValue) []attribute.KeyValue {
	return with(without(rec, KeyServerAddress), attribute.String(KeyObjectAPIGroup, "example.org"),
		attribute.String(KeyObjectAPIVersion, "v1"), attribute.String(KeyObjectResource, "examples"),
		attribute.String(KeyObjectName, "example-object"), attribute.Bool(KeyPreview, false))
}

// A record of the two actions names an object or an external
// endpoint: each conforms, both together and neither are a finding.
func TestUserAccess_TheTargetIsAnObjectOrAnEndpoint(t *testing.T) {
	for _, a := range UserAccessActions() {
		for name, rec := range map[string][]attribute.KeyValue{
			"intent":  accessRec(a, RecordPhaseIntent, ""),
			"success": accessRec(a, RecordPhaseResult, OutcomeSuccess),
			"failure": accessRec(a, RecordPhaseResult, OutcomeFailure),
			"unknown": accessRec(a, RecordPhaseResult, OutcomeUnknown),
			"refused": accessRefused(a, DenialReasonLastAdministrator),
		} {
			object := onObjectTarget(rec)
			for _, tc := range []struct {
				name string
				rec  []attribute.KeyValue
				want []Violation
			}{
				{"the endpoint", rec, nil},
				{"the object", object, nil},
				{"the object, its scope said", with(object, attribute.String(KeyObjectScope, "cluster")), nil},
				{"both", with(object, attribute.String(KeyServerAddress, "idp.example.com")), []Violation{vio(RuleTarget, ReasonTwoTargets)}},
				{"the object, created", with(object, attribute.String(KeyVerb, "create")), nil},
				{"the object, patched", with(object, attribute.String(KeyVerb, "patch")), nil},
				{"the endpoint, create", with(rec, attribute.String(KeyVerb, "create")), nil},
				{"the endpoint, patch", with(rec, attribute.String(KeyVerb, "patch")), nil},
				{"neither", without(rec, KeyServerAddress), []Violation{vio(RuleTarget, ReasonMissing)}},
				{"the object, preview not said", without(object, KeyPreview), []Violation{vio(KeyPreview, ReasonMissing)}},
			} {
				if got := Check(WriterAction, tc.rec); !slicesEqualViolations(got, tc.want) {
					t.Errorf("%s, %s, %s: %v, want %v", a, name, tc.name, got, tc.want)
				}
			}
		}
	}
}

// Emit writes preview=false as said, with no mark; not said, it marks it.
func TestUserAccess_EmitOnTheObject(t *testing.T) {
	ev := Event{Action: ActionUserDeactivate, Verb: "patch", UserName: "alice", ActorClass: ClassHuman,
		Group: "example.org", Version: "v1", Resource: "examples", ObjectName: "example-object", ObjectScope: "cluster", Preview: PreviewFalse,
		RecordPhase: RecordPhaseResult, Outcome: OutcomeSuccess, RequestID: exampleReqID, AffectedUser: "bob", AffectedUserUID: exampleUID}
	got := emitAccess(t, WriterAction, ev)
	if v, ok := valOf(got, KeyPreview); !ok || v.AsBool() {
		t.Errorf("preview is %v, there %v; want false", v, ok)
	}
	if _, ok := valOf(got, KeyIncomplete); ok {
		t.Errorf("a complete record is marked: %v", got)
	}
	if v := Check(WriterAction, got); len(v) != 0 {
		t.Errorf("the object, preview=false: %v", v)
	}
	ev.Preview = PreviewUnknown
	if v := Check(WriterAction, emitAccess(t, WriterAction, ev)); !slicesEqualViolations(v, []Violation{vio(KeyPreview, ReasonIncomplete)}) {
		t.Errorf("the object, preview not said: %v", v)
	}
}
