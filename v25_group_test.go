package audit

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"go.opentelemetry.io/otel/attribute"
)

// Version compatibility: for a record that uses none of what v0.25.0 gave the
// action and controller writers (a phase, a request id, a denial reason for
// the action writer, the outcome unknown), Check, RequiredKeys, the gap
// markers and every Emit record are byte for byte what v0.24.0 said and wrote
// (testdata/v0.24.0, written by v0.24.0's own code). The records that use it
// are outside the comparison on both sides (v20_diff_gen_test.go).
func TestDifferential_V0240(t *testing.T) { differentialAgainst(t, "v0.24.0") }

// v0.25.0 wrote the same digests on this corpus as v0.24.0 (it draws nothing
// the group release changed), so its golden is the same file.
func TestDifferential_V0250(t *testing.T) { differentialAgainst(t, "v0.25.0") }

// v0.33.0 (the tag e582d35d): its corpus is written by v0.33.0's own code, with the same file
// (v20_diff_gen_test.go), by the run of the candidate, and committed as testdata/v0.33.0/differential.txt.
func TestDifferential_V0330(t *testing.T) { differentialAgainst(t, "v0.33.0") }

// A record that uses nothing of v0.38.0 is judged and written as v0.37.0 did.
func TestDifferential_V0370(t *testing.T) { differentialAgainst(t, "v0.37.0") }

// A record that uses nothing of v0.39.0 is judged and written as v0.38.0 did.
func TestDifferential_V0380(t *testing.T) { differentialAgainst(t, "v0.38.0") }

// ---------------------------------------------------------------------------
// v0.25.0: group management for the action writer, and the two phases of a
// change (intent, result) for the action and controller writers.

// groupActionsV25 are the five group actions of v0.25.0: the ones with an intent
// and a result. group.read (v0.30.0) is a refusal only and has its own tests.
func groupActionsV25() []string {
	return slices.DeleteFunc(GroupActions(), func(a string) bool { return a == ActionGroupRead })
}

var groupVerbs = map[string]string{
	ActionGroupCreate: "post", ActionGroupDescribe: "get", ActionGroupDelete: "delete",
	ActionMembershipJoin: "put", ActionMembershipLeave: "delete", ActionGroupRead: "get",
}

const (
	exampleReqID = "Q3k9mX1b7nT0aVx2pLw8Zg"
	exampleUID   = "0b7c1d2e-0000-4000-8000-000000000001"
)

// groupRec builds, by hand, an action writer's record of a group action: the
// person acting is alice, a human; phase and outcome as given ("" leaves them
// out); the group, the person's id (on a membership action) and the member
// count (on group.delete) as the rules require, for a record that is not a
// refusal before the group is known.
func groupRec(action, phase, outcome string) []attribute.KeyValue {
	r := without(baseRecord(WriterAction), KeyOutcome, KeyLegacyOutcome, KeyDryRun)
	r = with(r,
		attribute.String(KeyUserName, "alice"), attribute.String(KeyLegacyEndUserID, "alice"), attribute.String(KeyActorClass, "human"),
		attribute.String(KeyAction, action), attribute.String(KeyVerb, groupVerbs[action]),
		attribute.String(KeyServerAddress, "idp.example.com"),
		attribute.String(KeyMembershipGroup, "/tenants/test"))
	if groupVerbs[action] != "get" {
		r = with(r, attribute.Bool(KeyDryRun, false))
	}
	if phase != "" {
		r = with(r, attribute.String(KeyRecordPhase, phase), attribute.String(KeyRequestID, exampleReqID))
	}
	if outcome != "" {
		r = with(r, attribute.String(KeyOutcome, outcome))
		if outcome != OutcomeUnknown {
			r = with(r, attribute.String(KeyLegacyOutcome, outcome))
		}
	}
	if action == ActionMembershipJoin || action == ActionMembershipLeave {
		r = with(r, attribute.String(KeyAffectedUserUID, exampleUID), attribute.String(KeyAffectedUser, "bob"))
	}
	if action == ActionGroupDelete {
		r = with(r, attribute.Int64(KeyGroupMemberCount, 3))
	}
	return r
}

func refused(r []attribute.KeyValue, reason string) []attribute.KeyValue {
	return with(r, attribute.String(KeyOutcome, OutcomeDenied), attribute.String(KeyLegacyOutcome, OutcomeDenied), attribute.String(KeyDenialReason, reason))
}

func vio(k string, r Reason) Violation { return Violation{Key: k, Reason: r} }

func TestGroup_EveryActionIntentAndResultConform(t *testing.T) {
	for _, a := range groupActionsV25() {
		for _, rec := range [][]attribute.KeyValue{
			groupRec(a, RecordPhaseIntent, ""),
			groupRec(a, RecordPhaseResult, OutcomeSuccess),
			groupRec(a, RecordPhaseResult, OutcomeFailure),
			groupRec(a, RecordPhaseResult, OutcomeUnknown),
			refused(groupRec(a, RecordPhaseResult, ""), DenialReasonGroupProtected),
		} {
			if got := Check(WriterAction, rec); len(got) != 0 {
				t.Errorf("%s: %v", a, got)
			}
		}
	}
	if !slices.Equal(GroupActions(), []string{"group.create", "group.describe", "group.delete", "group.read", "membership.join", "membership.leave"}) {
		t.Errorf("GroupActions() = %v", GroupActions())
	}
}

func TestGroup_PhaseIsRequiredAndClosed(t *testing.T) {
	for _, a := range groupActionsV25() {
		if got := Check(WriterAction, without(groupRec(a, RecordPhaseResult, OutcomeSuccess), KeyRecordPhase, KeyRequestID)); !has(got, vio(KeyRecordPhase, ReasonMissing)) {
			t.Errorf("%s, no phase: %v", a, got)
		}
		for _, bad := range []string{"request", "open", "close", "Intent", ""} {
			if got := Check(WriterAction, with(groupRec(a, RecordPhaseResult, OutcomeSuccess), attribute.String(KeyRecordPhase, bad))); len(got) == 0 {
				t.Errorf("%s, phase %q conforms", a, bad)
			}
		}
	}
	// another action of the action writer carries no phase
	other := with(baseRecord(WriterAction), attribute.String(KeyRecordPhase, RecordPhaseResult), attribute.String(KeyRequestID, exampleReqID))
	if got := Check(WriterAction, other); !has(got, vio(KeyRecordPhase, ReasonNotForAction)) {
		t.Errorf("a phase on rest.write: %v", got)
	}
}

func TestGroup_OutcomeFollowsThePhase(t *testing.T) {
	for _, a := range groupActionsV25() {
		// an intent has no outcome
		if got := Check(WriterAction, with(groupRec(a, RecordPhaseIntent, ""), attribute.String(KeyOutcome, OutcomeSuccess), attribute.String(KeyLegacyOutcome, OutcomeSuccess))); !has(got, vio(KeyOutcome, ReasonUnexpected)) {
			t.Errorf("%s: an intent with an outcome: %v", a, got)
		}
		// a result has one
		if got := Check(WriterAction, without(groupRec(a, RecordPhaseResult, OutcomeSuccess), KeyOutcome, KeyLegacyOutcome)); !has(got, vio(KeyOutcome, ReasonMissing)) {
			t.Errorf("%s: a result without an outcome: %v", a, got)
		}
		// unknown only on a result
		if got := Check(WriterAction, with(groupRec(a, RecordPhaseIntent, ""), attribute.String(KeyOutcome, OutcomeUnknown))); !has(got, vio(KeyOutcome, ReasonUnexpected)) {
			t.Errorf("%s: unknown on an intent: %v", a, got)
		}
	}
	// unknown with no phase, on the action and controller writers
	for _, w := range []Writer{WriterAction, WriterController} {
		if got := Check(w, with(baseRecord(w), attribute.String(KeyOutcome, OutcomeUnknown))); !has(got, vio(KeyOutcome, ReasonUnexpected)) {
			t.Errorf("%s: unknown with no phase: %v", w, got)
		}
	}
	// unknown on any other writer
	for _, w := range []Writer{WriterRequest, WriterGateway, WriterPAM} {
		if got := Check(w, with(baseRecord(w), attribute.String(KeyOutcome, OutcomeUnknown))); !has(got, vio(KeyOutcome, ReasonUnexpected)) {
			t.Errorf("%s: unknown: %v", w, got)
		}
	}
	// the three outcomes elsewhere are as before
	for _, w := range Writers() {
		for _, o := range []string{OutcomeSuccess, OutcomeFailure} {
			rec := with(baseRecord(w), attribute.String(KeyOutcome, o))
			if w != WriterPAM {
				rec = with(rec, attribute.String(KeyLegacyOutcome, o))
			}
			if got := Check(w, rec); has(got, vio(KeyOutcome, ReasonUnexpected)) || has(got, vio(KeyOutcome, ReasonBadEnum)) {
				t.Errorf("%s %s: %v", w, o, got)
			}
		}
	}
}

func TestGroup_RequestIDGoesWithThePhase(t *testing.T) {
	for _, w := range []Writer{WriterAction, WriterController} {
		rec := baseRecord(w)
		if w == WriterAction {
			rec = groupRec(ActionGroupCreate, RecordPhaseResult, OutcomeSuccess)
		} else {
			rec = with(rec, attribute.String(KeyRecordPhase, RecordPhaseResult), attribute.String(KeyRequestID, exampleReqID))
		}
		if got := Check(w, rec); len(got) != 0 {
			t.Errorf("%s: %v", w, got)
		}
		if got := Check(w, without(rec, KeyRequestID)); !has(got, vio(KeyRequestID, ReasonMissing)) {
			t.Errorf("%s, a phase without an id: %v", w, got)
		}
		for _, bad := range []string{"a b", "", strings.Repeat("a", 129), "a/b"} {
			if got := Check(w, with(rec, attribute.String(KeyRequestID, bad))); len(got) == 0 {
				t.Errorf("%s: id %q conforms", w, bad)
			}
		}
	}
	// request, gateway: still not theirs
	for _, w := range []Writer{WriterRequest, WriterGateway} {
		if got := Check(w, with(baseRecord(w), attribute.String(KeyRequestID, exampleReqID))); !has(got, vio(KeyRequestID, ReasonNotForWriter)) {
			t.Errorf("%s: %v", w, got)
		}
	}
}

func TestGroup_TheGroupIsRequiredExceptOnAnEarlyRefusal(t *testing.T) {
	early := ReasonsExcusingGroup()
	if !slices.Equal(early, []string{"not_administrator", "human_required", "group_names_not_full", "step_up_required", "origin_not_allowed"}) {
		t.Fatalf("ReasonsExcusingGroup() = %v", early)
	}
	for _, a := range groupActionsV25() {
		base := groupRec(a, RecordPhaseResult, OutcomeSuccess)
		if got := Check(WriterAction, without(base, KeyMembershipGroup)); !has(got, vio(KeyMembershipGroup, ReasonMissing)) {
			t.Errorf("%s, no group: %v", a, got)
		}
		for _, bad := range []string{"tenants/test", "/", "/tenants/", "test", ""} {
			if got := Check(WriterAction, with(base, attribute.String(KeyMembershipGroup, bad))); len(got) == 0 {
				t.Errorf("%s: group %q conforms", a, bad)
			}
		}
		for _, r := range early { // a refusal before the group is known has none of them
			rec := without(refused(base, r), KeyMembershipGroup, KeyAffectedUserUID, KeyGroupMemberCount)
			if got := Check(WriterAction, rec); len(got) != 0 {
				t.Errorf("%s refused %s: %v", a, r, got)
			}
		}
		// any other reason still names the group
		other := without(refused(base, DenialReasonGroupInUse), KeyMembershipGroup)
		if got := Check(WriterAction, other); !has(got, vio(KeyMembershipGroup, ReasonMissing)) {
			t.Errorf("%s refused group_in_use, no group: %v", a, got)
		}
	}
	// the key on an action that is not a group action
	if got := Check(WriterAction, with(baseRecord(WriterAction), attribute.String(KeyMembershipGroup, "/tenants/test"))); !has(got, vio(KeyMembershipGroup, ReasonUnexpected)) {
		t.Errorf("a group on rest.write: %v", got)
	}
}

func TestGroup_ReasonLists(t *testing.T) {
	if got := len(ReasonsExcusingGroup()); got != 5 {
		t.Errorf("group list has %d reasons, want 5", got)
	}
	person := ReasonsExcusingPerson()
	if len(person) != 6 || person[5] != DenialReasonGroupProtected {
		t.Errorf("person list: %v", person)
	}
	for i, r := range ReasonsExcusingGroup() {
		if person[i] != r {
			t.Errorf("person list does not start with the group list: %v", person)
		}
	}
	// the returned slices are copies
	ReasonsExcusingGroup()[0], ReasonsExcusingPerson()[0] = "x", "x"
	if ReasonsExcusingGroup()[0] == "x" || ReasonsExcusingPerson()[0] == "x" {
		t.Error("a list was changed through its copy")
	}
}

func TestGroup_PersonsID(t *testing.T) {
	for _, a := range []string{ActionMembershipJoin, ActionMembershipLeave} {
		base := groupRec(a, RecordPhaseResult, OutcomeSuccess)
		if got := Check(WriterAction, without(base, KeyAffectedUserUID)); !has(got, vio(KeyAffectedUserUID, ReasonMissing)) {
			t.Errorf("%s, no uid: %v", a, got)
		}
		// the name stays optional
		if got := Check(WriterAction, without(base, KeyAffectedUser)); len(got) != 0 {
			t.Errorf("%s, no name: %v", a, got)
		}
		for _, r := range ReasonsExcusingGroup() {
			if got := Check(WriterAction, without(refused(base, r), KeyAffectedUserUID, KeyMembershipGroup)); len(got) != 0 {
				t.Errorf("%s refused %s: %v", a, r, got)
			}
		}
		// group_protected: the id is optional (written when known), the group stays required
		gp := refused(base, DenialReasonGroupProtected)
		if got := Check(WriterAction, without(gp, KeyAffectedUserUID)); len(got) != 0 {
			t.Errorf("%s refused group_protected, no uid: %v", a, got)
		}
		if got := Check(WriterAction, gp); len(got) != 0 {
			t.Errorf("%s refused group_protected, with uid: %v", a, got)
		}
		if got := Check(WriterAction, without(gp, KeyAffectedUserUID, KeyMembershipGroup)); !has(got, vio(KeyMembershipGroup, ReasonMissing)) {
			t.Errorf("%s refused group_protected, no group: %v", a, got)
		}
		// every other reason that names the group still needs the id
		for _, r := range []string{DenialReasonGroupInUse, DenialReasonGroupChanged} {
			if got := Check(WriterAction, without(refused(base, r), KeyAffectedUserUID)); !has(got, vio(KeyAffectedUserUID, ReasonMissing)) {
				t.Errorf("%s refused %s, no uid: %v", a, r, got)
			}
		}
		for _, bad := range []string{"", "a\nb", strings.Repeat("a", 1001)} {
			if got := Check(WriterAction, with(base, attribute.String(KeyAffectedUserUID, bad))); len(got) == 0 {
				t.Errorf("%s: uid %q conforms", a, bad)
			}
		}
	}
	// only on membership actions
	if got := Check(WriterAction, with(groupRec(ActionGroupCreate, RecordPhaseIntent, ""), attribute.String(KeyAffectedUserUID, exampleUID))); !has(got, vio(KeyAffectedUserUID, ReasonUnexpected)) {
		t.Errorf("uid on group.create: %v", got)
	}
	// not for the gateway and pam writers; the request writer's (v0.26.0) only on
	// a bad_credentials refusal, so on any other record it is unexpected
	for _, w := range []Writer{WriterGateway, WriterPAM} {
		if got := Check(w, with(baseRecord(w), attribute.String(KeyAffectedUserUID, exampleUID))); !has(got, vio(KeyAffectedUserUID, ReasonNotForWriter)) {
			t.Errorf("%s: %v", w, got)
		}
	}
	if got := Check(WriterRequest, with(baseRecord(WriterRequest), attribute.String(KeyAffectedUserUID, exampleUID))); !has(got, vio(KeyAffectedUserUID, ReasonUnexpected)) {
		t.Errorf("request: %v", got)
	}
	if k, _ := LookupKey(KeyAffectedUserUID); !k.Identity || k.Asserted {
		t.Errorf("the person's id is identity data: %+v", k)
	}
}

func TestGroup_MemberCountOnGroupDelete(t *testing.T) {
	for _, ph := range []string{RecordPhaseIntent, RecordPhaseResult} {
		o := ""
		if ph == RecordPhaseResult {
			o = OutcomeSuccess
		}
		base := groupRec(ActionGroupDelete, ph, o)
		if got := Check(WriterAction, without(base, KeyGroupMemberCount)); !has(got, vio(KeyGroupMemberCount, ReasonMissing)) {
			t.Errorf("%s, no count: %v", ph, got)
		}
		for _, n := range []int64{0, 1, 10000} {
			if got := Check(WriterAction, with(base, attribute.Int64(KeyGroupMemberCount, n))); len(got) != 0 {
				t.Errorf("%s, count %d: %v", ph, n, got)
			}
		}
		if got := Check(WriterAction, with(base, attribute.Int64(KeyGroupMemberCount, -1))); !has(got, vio(KeyGroupMemberCount, ReasonOutOfRange)) {
			t.Errorf("%s, count -1: %v", ph, got)
		}
		if got := Check(WriterAction, with(base, attribute.String(KeyGroupMemberCount, "3"))); !has(got, vio(KeyGroupMemberCount, ReasonBadType)) {
			t.Errorf("%s, a string count: %v", ph, got)
		}
	}
	for _, a := range []string{ActionGroupCreate, ActionGroupDescribe, ActionMembershipLeave} {
		if got := Check(WriterAction, with(groupRec(a, RecordPhaseIntent, ""), attribute.Int64(KeyGroupMemberCount, 3))); !has(got, vio(KeyGroupMemberCount, ReasonUnexpected)) {
			t.Errorf("count on %s: %v", a, got)
		}
	}
	// a refusal may carry the count (written when known) and need not
	for _, r := range []string{DenialReasonGroupInUse, DenialReasonGroupChanged, DenialReasonGroupTooLarge, DenialReasonHumanRequired} {
		withC, withoutC := refused(groupRec(ActionGroupDelete, RecordPhaseResult, ""), r), without(refused(groupRec(ActionGroupDelete, RecordPhaseResult, ""), r), KeyGroupMemberCount)
		if early := slices.Contains(ReasonsExcusingGroup(), r); !early {
			if got := Check(WriterAction, withC); len(got) != 0 {
				t.Errorf("%s with the count: %v", r, got)
			}
			if got := Check(WriterAction, withoutC); len(got) != 0 {
				t.Errorf("%s without the count: %v", r, got)
			}
		}
	}
	// a result that is not denied still needs it
	for _, o := range []string{OutcomeSuccess, OutcomeFailure, OutcomeUnknown} {
		if got := Check(WriterAction, without(groupRec(ActionGroupDelete, RecordPhaseResult, o), KeyGroupMemberCount)); !has(got, vio(KeyGroupMemberCount, ReasonMissing)) {
			t.Errorf("result %s without the count: %v", o, got)
		}
	}
}

func TestGroup_SelfChangeIsAllowedOnMembershipOnly(t *testing.T) {
	for _, a := range groupActionsV25() {
		rec := with(groupRec(a, RecordPhaseResult, OutcomeSuccess), attribute.String(KeyAffectedUser, "alice"))
		got := Check(WriterAction, rec)
		self := has(got, vio(KeyAffectedUser, ReasonAffectedUserIsActor))
		if want := a != ActionMembershipJoin && a != ActionMembershipLeave; self != want {
			t.Errorf("%s: affected user = actor reported %v, want %v (%v)", a, self, want, got)
		}
	}
	// everything else keeps the rule, on both writers
	for _, w := range []Writer{WriterAction, WriterController} {
		r := with(baseRecord(w), attribute.String(KeyAffectedUser, mustStr(baseRecord(w), KeyUserName)))
		if got := Check(w, r); !has(got, vio(KeyAffectedUser, ReasonAffectedUserIsActor)) {
			t.Errorf("%s: %v", w, got)
		}
		j := with(baseRecord(w), attribute.String(KeyAction, ActionMembershipJoin), attribute.String(KeyAffectedUser, mustStr(baseRecord(w), KeyUserName)))
		if got := Check(w, j); has(got, vio(KeyAffectedUser, ReasonAffectedUserIsActor)) {
			t.Errorf("%s join: %v", w, got)
		}
	}
}

func mustStr(attrs []attribute.KeyValue, k string) string {
	for _, kv := range attrs {
		if string(kv.Key) == k {
			return kv.Value.AsString()
		}
	}
	return ""
}

func TestGroup_DenialReasons(t *testing.T) {
	want := []string{"group_protected", "group_declared", "group_in_use", "group_too_large", "group_changed", "group_names_not_full", "not_administrator", "human_required", "step_up_required", "origin_not_allowed"}
	d, _ := LookupKey(KeyDenialReason)
	// v0.37.0 adds the reasons of its three actions (v37_user_access_test.go)
	if got := d.Writers[WriterAction].Values; !slices.Equal(got, slices.Concat(want, UserAccessReasons(), []string{DenialReasonSubjectNotAPerson})) {
		t.Fatalf("the action writer's reasons %v", got)
	}
	if DenialReasonStepUpRequired != "step_up_required" {
		t.Error("step_up_required is the request writer's constant too")
	}
	for _, r := range want {
		rec := refused(groupRec(ActionMembershipJoin, RecordPhaseResult, ""), r)
		if slices.Contains(ReasonsExcusingGroup(), r) {
			rec = without(rec, KeyAffectedUserUID, KeyMembershipGroup)
		}
		if got := Check(WriterAction, rec); len(got) != 0 {
			t.Errorf("%s: %v", r, got)
		}
	}
	for _, r := range []string{"group_not_allowed", "name_reserved", "rbac_not_allowed", "Not_Administrator", "free text"} {
		if got := Check(WriterAction, refused(groupRec(ActionGroupCreate, RecordPhaseResult, ""), r)); !has(got, vio(KeyDenialReason, ReasonBadEnum)) {
			t.Errorf("%s: %v", r, got)
		}
	}
	// a refusal is one record: a denied intent is not possible
	if got := Check(WriterAction, refused(groupRec(ActionGroupCreate, RecordPhaseIntent, ""), DenialReasonGroupProtected)); !has(got, vio(KeyOutcome, ReasonUnexpected)) {
		t.Errorf("a denied intent: %v", got)
	}
}

// The controller writer: the phases are optional on any action, so every
// record valid before stays valid, and a controller that writes them writes
// both records with one id.
func TestGroup_ControllerPhasesAreOptional(t *testing.T) {
	old := baseRecord(WriterController)
	if got := Check(WriterController, old); len(got) != 0 {
		t.Fatalf("a record with no phase: %v", got)
	}
	join := with(old, attribute.String(KeyAction, ActionMembershipJoin), attribute.String(KeyMembershipGroup, "/tenants/test"))
	if got := Check(WriterController, join); len(got) != 0 {
		t.Errorf("a join with no phase, no uid: %v", got)
	}
	if got := Check(WriterController, with(join, attribute.String(KeyIncomplete, "affected_user_uid"))); len(got) != 0 {
		t.Errorf("a join with the uid marked: %v", got)
	}
	if got := Check(WriterController, with(join, attribute.String(KeyAffectedUserUID, exampleUID))); len(got) != 0 {
		t.Errorf("a join with a uid: %v", got)
	}
	intent := without(with(join, attribute.String(KeyRecordPhase, RecordPhaseIntent), attribute.String(KeyRequestID, exampleReqID)), KeyOutcome, KeyLegacyOutcome)
	if got := Check(WriterController, intent); len(got) != 0 {
		t.Errorf("an intent: %v", got)
	}
	result := with(join, attribute.String(KeyRecordPhase, RecordPhaseResult), attribute.String(KeyRequestID, exampleReqID))
	for _, o := range []string{OutcomeSuccess, OutcomeFailure, OutcomeUnknown} {
		if got := Check(WriterController, with(result, attribute.String(KeyOutcome, o))); has(got, vio(KeyOutcome, ReasonUnexpected)) || has(got, vio(KeyOutcome, ReasonBadEnum)) {
			t.Errorf("a result %s: %v", o, got)
		}
	}
	if got := Check(WriterController, with(intent, attribute.String(KeyOutcome, OutcomeSuccess))); !has(got, vio(KeyOutcome, ReasonUnexpected)) {
		t.Errorf("an intent with an outcome: %v", got)
	}
	if got := Check(WriterController, without(result, KeyRequestID)); !has(got, vio(KeyRequestID, ReasonMissing)) {
		t.Errorf("a phase with no id: %v", got)
	}
	// any controller action may carry the phases (a retention delete included)
	del := with(old, attribute.String(KeyAction, "retention.delete"), attribute.String(KeyRecordPhase, RecordPhaseResult), attribute.String(KeyRequestID, exampleReqID))
	if got := Check(WriterController, del); len(got) != 0 {
		t.Errorf("a retention delete result: %v", got)
	}
	if got := Check(WriterController, with(del, attribute.String(KeyRecordPhase, "request"))); !has(got, vio(KeyRecordPhase, ReasonBadEnum)) {
		t.Errorf("another phase: %v", got)
	}
}

func TestGroup_NewRequestID(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 5000; i++ {
		id := NewRequestID()
		if !ValidOpaqueID(id) || len(id) != 22 || seen[id] {
			t.Fatalf("id %q: valid %v, seen %v", id, ValidOpaqueID(id), seen[id])
		}
		seen[id] = true
	}
}

func TestGroup_EmitMintsAndKeepsTheID(t *testing.T) {
	for _, w := range []Writer{WriterAction, WriterController} {
		e, rec := newEmitter(t, WithWriter(w))
		ctx := spanCtx(t)
		ev := Event{Action: ActionMembershipJoin, Verb: "put", UserName: "alice", ActorClass: ClassHuman, ServerAddress: "idp.example.com",
			RecordPhase: RecordPhaseIntent, MembershipGroup: "/tenants/test", AffectedUserUID: exampleUID}
		e.Emit(ctx, ev) // no id: minted
		e.Emit(ctx, ev) // a second, independent change
		id := NewRequestID()
		ev.RequestID = id
		e.Emit(ctx, ev)
		ev.RecordPhase, ev.Outcome = RecordPhaseResult, OutcomeSuccess
		e.Emit(ctx, ev)
		var ids []string
		for _, r := range rec.records {
			a := attrs(r)
			ids = append(ids, a[KeyRequestID].AsString())
			if !ValidOpaqueID(a[KeyRequestID].AsString()) {
				t.Errorf("%s: id %q", w, a[KeyRequestID].AsString())
			}
			if strings.Contains(a[KeyIncomplete].AsString(), MarkerWriter) {
				t.Errorf("%s: the record is marked as written by the wrong writer: %q", w, a[KeyIncomplete].AsString())
			}
		}
		if ids[0] == ids[1] || ids[2] != id || ids[3] != id {
			t.Errorf("%s: ids %v", w, ids)
		}
		// the intent carries no outcome (and no v0.3 copy); the result has both
		if _, ok := attrs(rec.records[0])[KeyOutcome]; ok {
			t.Errorf("%s: an intent with an outcome", w)
		}
		if _, ok := attrs(rec.records[0])[KeyLegacyOutcome]; ok {
			t.Errorf("%s: an intent with a v0.3 outcome", w)
		}
		if a := attrs(rec.records[3]); a[KeyOutcome].AsString() != OutcomeSuccess || a[KeyLegacyOutcome].AsString() != OutcomeSuccess {
			t.Errorf("%s: a result: %v", w, a)
		}
		if rec.records[0].SeverityText() != "INFO" || rec.records[3].SeverityText() != "INFO" {
			t.Errorf("%s: severities %s %s", w, rec.records[0].SeverityText(), rec.records[3].SeverityText())
		}
		// the emitted intent and result conform for the writer
		for _, i := range []int{0, 3} {
			var kvs []attribute.KeyValue
			for k, v := range attrs(rec.records[i]) {
				kvs = append(kvs, attribute.KeyValue{Key: attribute.Key(k), Value: v})
			}
			if w == WriterAction {
				if got := Check(w, kvs); len(got) != 0 {
					t.Errorf("%s record %d: %v", w, i, got)
				}
			}
		}
	}
	// the request writer still takes a request id and a phase for a pam field
	e, rec := newEmitter(t, WithWriter(WriterRequest))
	e.Emit(spanCtx(t), Event{Action: "call", RequestID: "x", RecordPhase: RecordPhaseResult})
	if !strings.Contains(attrs(only(t, rec))[KeyIncomplete].AsString(), MarkerWriter) {
		t.Error("the request writer's record with a pam field is no longer marked")
	}
}

func TestGroup_UnknownOutcomeHasNoV03Copy(t *testing.T) {
	e, rec := newEmitter(t, WithWriter(WriterAction))
	e.Emit(spanCtx(t), Event{Action: ActionGroupDescribe, Verb: "get", UserName: "alice", ActorClass: ClassHuman, ServerAddress: "idp.example.com",
		RecordPhase: RecordPhaseResult, Outcome: OutcomeUnknown, MembershipGroup: "/tenants/test"})
	a := attrs(only(t, rec))
	if a[KeyOutcome].AsString() != OutcomeUnknown {
		t.Errorf("outcome %v", a[KeyOutcome])
	}
	if _, ok := a[KeyLegacyOutcome]; ok {
		t.Error("the v0.3 outcome carries a value of v0.25.0")
	}
	if rec.records[0].SeverityText() != "ERROR" {
		t.Errorf("severity %s", rec.records[0].SeverityText())
	}
}

func TestGroup_ControllerMarksAMembershipWithoutThePersonsID(t *testing.T) {
	for _, tc := range []struct {
		action, uid string
		marked      bool
	}{
		{ActionMembershipJoin, "", false}, {ActionMembershipLeave, "", true},
		{ActionMembershipJoin, exampleUID, false}, {"call", "", false},
	} {
		e, rec := newEmitter(t, WithWriter(WriterController))
		e.Emit(spanCtx(t), Event{Action: tc.action, Verb: "create", UserName: "alice", ActorClass: ClassHuman, ServerAddress: "idp.example.com", AffectedUserUID: tc.uid})
		got := strings.Contains(attrs(only(t, rec))[KeyIncomplete].AsString(), "affected_user_uid")
		if got != tc.marked {
			t.Errorf("%s uid %q: marked %v, want %v", tc.action, tc.uid, got, tc.marked)
		}
	}
	// the marker is the controller's, and from v0.37.0 the action writer's
	for _, w := range Writers() {
		if got := MarkerAllowed("affected_user_uid", w); got != (w == WriterController || w == WriterAction) {
			t.Errorf("MarkerAllowed(affected_user_uid, %s) = %v", w, got)
		}
	}
}

func TestGroup_EmitWritesTheCountOnlyWhenSet(t *testing.T) {
	e, rec := newEmitter(t, WithWriter(WriterAction))
	zero, three := int64(0), int64(3)
	for _, n := range []*int64{nil, &zero, &three} {
		e.Emit(spanCtx(t), Event{Action: ActionGroupDelete, Verb: "delete", UserName: "alice", ActorClass: ClassHuman, ServerAddress: "idp.example.com",
			RecordPhase: RecordPhaseIntent, MembershipGroup: "/tenants/test", GroupMemberCount: n})
	}
	for i, want := range []string{"", "0", "3"} {
		v, ok := attrs(rec.records[i])[KeyGroupMemberCount]
		if ok != (want != "") || (ok && v.Emit() != want) {
			t.Errorf("record %d: count %v %v, want %q", i, v, ok, want)
		}
	}
}

// ---------------------------------------------------------------------------
// The record key.

func TestRecordKey_NoTwoRecordsOfOneDeletionShareOne(t *testing.T) {
	const people = 10000
	seen := make(map[string]string, people+2)
	add := func(k, what string) {
		if prev, dup := seen[k]; dup {
			t.Fatalf("%s and %s have the key %q", prev, what, k)
		}
		seen[k] = what
	}
	id := NewRequestID()
	add(RecordKey(id, RecordPhaseIntent, ActionGroupDelete, ""), "the group.delete intent")
	for i := 0; i < people; i++ {
		add(RecordKey(id, RecordPhaseIntent, ActionMembershipLeave, fmt.Sprintf("uid-%d", i)), fmt.Sprintf("leave %d", i))
	}
	add(RecordKey(id, RecordPhaseResult, ActionGroupDelete, ""), "the group.delete result")
	if len(seen) != people+2 {
		t.Fatalf("%d keys for %d records", len(seen), people+2)
	}
}

func TestRecordKey_IsInjective(t *testing.T) {
	// the parts cannot be moved between fields, whatever characters they hold
	seen := map[string][4]string{}
	parts := []string{"", "a", "1", "1:a", "a:1", ":", "11:", "0:", "intent", "result", "membership.leave", "a\x00b", "é"}
	for _, a := range parts {
		for _, b := range parts {
			for _, c := range parts {
				for _, d := range parts {
					k := RecordKey(a, b, c, d)
					if prev, dup := seen[k]; dup && prev != [4]string{a, b, c, d} {
						t.Fatalf("%q and %q share %q", prev, [4]string{a, b, c, d}, k)
					}
					seen[k] = [4]string{a, b, c, d}
				}
			}
		}
	}
	// same inputs, same key: a repeated delivery is recognised
	if RecordKey("i", "intent", "membership.join", "u") != RecordKey("i", "intent", "membership.join", "u") {
		t.Error("not deterministic")
	}
}

func TestRecordKey_FromAnEventAndFromARecord(t *testing.T) {
	ev := Event{Action: ActionMembershipLeave, RecordPhase: RecordPhaseIntent, RequestID: exampleReqID, AffectedUserUID: exampleUID}
	rec := groupRec(ActionMembershipLeave, RecordPhaseIntent, "")
	k, ok := RecordKeyOf(rec)
	if !ok || k != ev.RecordKey() || k != RecordKey(exampleReqID, RecordPhaseIntent, ActionMembershipLeave, exampleUID) {
		t.Errorf("RecordKeyOf = %q %v, Event.RecordKey = %q", k, ok, ev.RecordKey())
	}
	if _, ok := RecordKeyOf(without(rec, KeyRecordPhase)); ok {
		t.Error("a record with no phase has a key")
	}
	if _, ok := RecordKeyOf(without(rec, KeyRequestID)); ok {
		t.Error("a record with no id has a key")
	}
	// the result of the same person is another record
	if k2, _ := RecordKeyOf(with(rec, attribute.String(KeyRecordPhase, RecordPhaseResult))); k2 == k {
		t.Error("an intent and its result share a key")
	}
}

// An early refusal that does carry the group, the person's id and the count
// (they were known) is valid: the rules excuse them, they do not forbid them.
func TestGroup_EarlyRefusalMayCarryWhatIsKnown(t *testing.T) {
	for _, r := range ReasonsExcusingGroup() {
		for _, a := range groupActionsV25() {
			rec := refused(groupRec(a, RecordPhaseResult, ""), r) // carries the group, the id, the count
			if got := Check(WriterAction, rec); len(got) != 0 {
				t.Errorf("%s refused %s, with everything it knows: %v", a, r, got)
			}
		}
	}
}
