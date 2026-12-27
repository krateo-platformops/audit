package audit

// v0.37.0: ending and restoring a person's access (user.deactivate, user.reactivate), and a refused read of a
// person or of the list of people (user.read), the action writer's.

import (
	"slices"
	"testing"

	"go.opentelemetry.io/otel/attribute"
)

// accessRec is, built by hand, an action writer's record of one of the two
// actions: alice acts, bob is the person; phase and outcome as in groupRec.
func accessRec(action, phase, outcome string) []attribute.KeyValue {
	r := without(groupRec(ActionMembershipJoin, phase, outcome), KeyMembershipGroup)
	return with(r, attribute.String(KeyAction, action))
}

func accessRefused(action, reason string) []attribute.KeyValue {
	return refused(accessRec(action, RecordPhaseResult, ""), reason)
}

func accessMarks(m string) attribute.KeyValue { return attribute.String(KeyIncomplete, m) }

func TestUserAccess_TheTwoActionsConform(t *testing.T) {
	if got := UserAccessActions(); !slices.Equal(got, []string{"user.deactivate", "user.reactivate"}) {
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
	if slices.Contains(GroupActions(), ActionUserDeactivate) || slices.Contains(GroupActions(), ActionUserReactivate) {
		t.Error("the two actions are not group actions: a group would be required on them")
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
	// the mark is the action writer's, on the two actions only
	for _, w := range Writers() {
		if got := MarkerAllowed(MarkerAffectedUserName, w); got != (w == WriterAction) {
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
			if got := Check(WriterAction, with(accessRefused(a, r), alice)); !slicesEqualViolations(got, []Violation{self}) {
				t.Errorf("%s of one's own access, refused with %s: %v", a, r, got)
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
		return func(e *Event) { e.Outcome, e.DenialReason, e.AffectedUser, e.AffectedUserUID = OutcomeDenied, r, "", "" }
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
			{"one's own access", func(e *Event) { deny(DenialReasonOwnAccess)(e); e.AffectedUser, e.AffectedUserUID = "alice", exampleUID }, nil, nil},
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
	if got := Check(WriterAction, with(rec, attribute.String(KeyAffectedUser, "bob"))); !slicesEqualViolations(got, []Violation{un(KeyAffectedUser)}) {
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
		if got := Check(WriterAction, with(rec, attribute.String(KeyAffectedUserUID, uid))); !has(got, un(KeyAffectedUserUID)) {
			t.Errorf("the id %q: %v, want unexpected", uid, got)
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
