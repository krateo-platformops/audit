package audit

// v0.34.0: membership.request and membership.withdraw, the controller writer's records of the
// GroupMembership object (created, deleted), written after an invitation or an approved access
// request. membership.join stays the record that a membership took effect.

import (
	"slices"
	"testing"

	"go.opentelemetry.io/otel/attribute"
)

// membershipObjectKeys are the keys these two actions' rules are about; the rest of a record is
// judged by the tests of the rest of the schema.
var membershipObjectKeys = []string{
	KeyVerb, KeyOutcome, KeyErrorType, KeyAffectedUser, KeyIncomplete,
	KeyObjectAPIGroup, KeyObjectResource, KeyObjectName, KeyObjectUID,
	KeyMembershipGroup, KeyMembershipOrigin, KeyMembershipOriginRefAPIGroup, KeyMembershipOriginRefResource,
	KeyMembershipOriginRefUID, KeyMembershipOriginRefNamespace, KeyMembershipOriginRefName,
	KeyCauseAPIVersion, KeyCauseResource, KeyCauseName, KeyCauseUID, KeyCauseGeneration,
}

// membershipObjectRecord is a record of the controller writer that names everything the two actions
// require: the object, the group, the person, an invitation as the origin and the cause.
func membershipObjectRecord(action string) []attribute.KeyValue {
	verb := "create"
	if action == ActionMembershipWithdraw {
		verb = "delete"
	}
	return with(baseRecord(WriterController),
		attribute.String(KeyAction, action),
		attribute.String(KeyVerb, verb),
		attribute.String(KeyObjectAPIGroup, "identity.krateo.io"),
		attribute.String(KeyObjectAPIVersion, "v1"),
		attribute.String(KeyObjectResource, "groupmemberships"),
		attribute.String(KeyObjectName, "example-membership"),
		attribute.String(KeyObjectUID, "00000000-0000-4000-8000-000000000001"),
		attribute.String(KeyMembershipGroup, "/org-a/dev"),
		attribute.String(KeyAffectedUser, "example-person"),
		attribute.String(KeyMembershipOrigin, "invitation"),
		attribute.String(KeyMembershipOriginRefAPIGroup, "identity.krateo.io"),
		attribute.String(KeyMembershipOriginRefResource, "accountinvitations"),
		attribute.String(KeyMembershipOriginRefUID, "00000000-0000-4000-8000-000000000002"),
		attribute.String(KeyCauseAPIVersion, "v1"),
		attribute.String(KeyCauseResource, "accountinvitations"),
		attribute.String(KeyCauseName, "example-person"),
		attribute.String(KeyCauseUID, "00000000-0000-4000-8000-000000000002"),
		attribute.Int64(KeyCauseGeneration, 1),
	)
}

// membershipObjectViolations are the violations of the record on the keys above, as "key: reason".
func membershipObjectViolations(attrs []attribute.KeyValue) []string {
	var out []string
	for _, v := range Check(WriterController, attrs) {
		// a key that is absent and marked is the marked gap (ReasonIncomplete), not a violation
		if slices.Contains(membershipObjectKeys, v.Key) && v.Reason != ReasonIncomplete {
			out = append(out, v.Key+": "+string(v.Reason))
		}
	}
	slices.Sort(out)
	return out
}

func TestMembershipObject_Check(t *testing.T) {
	both := []string{ActionMembershipRequest, ActionMembershipWithdraw}
	missing := func(keys ...string) []string {
		var out []string
		for _, k := range keys {
			out = append(out, k+": "+string(ReasonMissing))
		}
		slices.Sort(out)
		return out
	}
	unexpected := func(keys ...string) []string {
		var out []string
		for _, k := range keys {
			out = append(out, k+": "+string(ReasonUnexpected))
		}
		slices.Sort(out)
		return out
	}
	for _, act := range both {
		good := membershipObjectRecord(act)
		for _, tc := range []struct {
			name  string
			attrs []attribute.KeyValue
			want  []string
		}{
			{"a complete record", good, nil},
			{"a refused create or delete says why in error.type, with no uid",
				with(without(good, KeyObjectUID), attribute.String(KeyOutcome, OutcomeFailure), attribute.String(KeyErrorType, ErrorTypeDelegatedRefused)), nil},
			{"a failure without error.type", with(without(good, KeyObjectUID), attribute.String(KeyOutcome, OutcomeFailure)), missing(KeyErrorType)},
			{"a failure with a uid is fine", with(good, attribute.String(KeyOutcome, OutcomeFailure), attribute.String(KeyErrorType, ErrorTypeTransport)), nil},
			{"a success without the uid", without(good, KeyObjectUID), missing(KeyObjectUID)},
			{"a success with error.type", with(good, attribute.String(KeyErrorType, ErrorTypeTransport)), unexpected(KeyErrorType)},
			{"without the object's name and group", without(good, KeyObjectName, KeyObjectAPIGroup), missing(KeyObjectName, KeyObjectAPIGroup)},
			{"without the group", without(good, KeyMembershipGroup), missing(KeyMembershipGroup)},
			{"without the group but marked", with(without(good, KeyMembershipGroup), attribute.String(KeyIncomplete, "membership_group")), nil},
			{"without the person", without(good, KeyAffectedUser), missing(KeyAffectedUser)},
			{"without the origin", without(good, KeyMembershipOrigin, KeyMembershipOriginRefAPIGroup, KeyMembershipOriginRefResource, KeyMembershipOriginRefUID), missing(KeyMembershipOrigin)},
			// kog: the controller has the object in hand, so a mark excuses nothing here.
			{"without the origin, marked: the mark excuses nothing", with(without(good, KeyMembershipOrigin, KeyMembershipOriginRefAPIGroup, KeyMembershipOriginRefResource, KeyMembershipOriginRefUID), attribute.String(KeyIncomplete, "membership_origin")), missing(KeyMembershipOrigin)},
			{"an access request as the origin", with(good, attribute.String(KeyMembershipOrigin, "access_request")), nil},
			{"direct is not a value of these actions", with(without(good, KeyMembershipOriginRefAPIGroup, KeyMembershipOriginRefResource, KeyMembershipOriginRefUID), attribute.String(KeyMembershipOrigin, "direct")), unexpected(KeyMembershipOrigin)},
			{"an invitation without its reference", without(good, KeyMembershipOriginRefUID, KeyMembershipOriginRefResource), missing(KeyMembershipOriginRefUID, KeyMembershipOriginRefResource)},
			{"an invitation's name and namespace", with(good, attribute.String(KeyMembershipOriginRefName, "example-person"), attribute.String(KeyMembershipOriginRefNamespace, "example-ns")), nil},
			// An access request's name is a hash of a mail address and is never recorded.
			{"an access request with a name", with(good, attribute.String(KeyMembershipOrigin, "access_request"), attribute.String(KeyMembershipOriginRefName, "example-person")), unexpected(KeyMembershipOriginRefName)},
			{"without the cause", without(good, KeyCauseAPIVersion, KeyCauseResource, KeyCauseName, KeyCauseUID, KeyCauseGeneration),
				missing(KeyCauseAPIVersion, KeyCauseResource, KeyCauseName, KeyCauseUID, KeyCauseGeneration)},
			{"without the cause's generation", without(good, KeyCauseGeneration), missing(KeyCauseGeneration)},
			// No rule of the library refuses the form of the person's name on a controller record,
			// for any action (the name is data as stored, not text a person typed): the same here.
			{"a mail address as the person's name is written as given", with(good, attribute.String(KeyAffectedUser, "example@example.org")), nil},
		} {
			t.Run(act+": "+tc.name, func(t *testing.T) {
				if got := membershipObjectViolations(tc.attrs); !slices.Equal(got, tc.want) {
					t.Errorf("Check: %v, want %v", got, tc.want)
				}
			})
		}
	}
	// The verb is the one of the action.
	if got := membershipObjectViolations(with(membershipObjectRecord(ActionMembershipRequest), attribute.String(KeyVerb, "delete"))); !slices.Equal(got, unexpected(KeyVerb)) {
		t.Errorf("a membership.request with the verb delete: %v", got)
	}
	if got := membershipObjectViolations(with(membershipObjectRecord(ActionMembershipWithdraw), attribute.String(KeyVerb, "create"))); !slices.Equal(got, unexpected(KeyVerb)) {
		t.Errorf("a membership.withdraw with the verb create: %v", got)
	}
}

// Nothing already valid becomes invalid, and the rules of the other membership actions stay: the
// uid of membership.join is not asked for by the new conditions, and an origin is not asked of
// membership.join and membership.leave without the v0.34.0 signal.
func TestMembershipObject_OtherActionsUnchanged(t *testing.T) {
	for _, act := range []string{ActionMembershipJoin, ActionMembershipLeave} {
		rec := with(baseRecord(WriterController), attribute.String(KeyAction, act))
		if got := membershipObjectViolations(rec); len(got) != 0 {
			t.Errorf("%s as v0.33.0 wrote it: %v", act, got)
		}
		// the uid, the object's name and the cause are not asked of them
		withGroup := with(rec, attribute.String(KeyMembershipGroup, "/org-a/dev"), attribute.String(KeyMembershipOrigin, "direct"))
		if got := membershipObjectViolations(withGroup); len(got) != 0 {
			t.Errorf("%s with a group and a direct origin: %v", act, got)
		}
	}
	// direct is a value of join and leave still
	if got := membershipObjectViolations(with(baseRecord(WriterController), attribute.String(KeyAction, ActionMembershipLeave), attribute.String(KeyMembershipOrigin, "direct"))); len(got) != 0 {
		t.Errorf("membership.leave, direct: %v", got)
	}
	// the two new actions are the controller writer's
	for _, w := range []Writer{WriterRequest, WriterAction, WriterGateway} {
		for _, act := range []string{ActionMembershipRequest, ActionMembershipWithdraw} {
			rec := with(baseRecord(w), attribute.String(KeyAction, act), attribute.String(KeyMembershipOrigin, "invitation"))
			found := false
			for _, v := range Check(w, rec) {
				if v.Key == KeyMembershipOrigin {
					found = true
				}
			}
			if !found {
				t.Errorf("%s: the origin is not refused on the %s writer", act, w)
			}
		}
	}
}

func TestMembershipObject_Conditions(t *testing.T) {
	type m = map[Condition]bool
	req := m{CondMembershipObjectStep: true, CondMembershipOriginAllowed: true, CondMembershipOriginExpected: true, CondMembershipObjectNamed: true,
		CondCaused: true, CondPersonNamed: true, CondMembershipChange: false, CondGroupNamedAllowed: true, CondMembershipOrBaseline: true, CondAffectedUIDAllowed: true}
	for _, tc := range []struct {
		act  string
		want m
	}{
		{ActionMembershipRequest, req},
		{ActionMembershipWithdraw, req},
		{ActionMembershipJoin, m{CondMembershipObjectStep: false, CondMembershipOriginAllowed: true, CondMembershipOriginExpected: false, CondMembershipObjectNamed: false, CondCaused: false, CondMembershipChange: true}},
		{ActionMembershipLeave, m{CondMembershipObjectStep: false, CondMembershipOriginAllowed: true, CondMembershipOriginExpected: false, CondMembershipObjectNamed: false, CondCaused: false, CondMembershipChange: true}},
		{ActionMembershipBaseline, m{CondMembershipObjectStep: false, CondMembershipOriginAllowed: false, CondMembershipObjectNamed: false, CondMembershipOrBaseline: true, CondAffectedUIDAllowed: true, CondGroupNamedAllowed: true}},
		{ActionUserDelete, m{CondMembershipObjectStep: false, CondMembershipOriginAllowed: false, CondMembershipObjectNamed: false, CondMembershipOrBaseline: false, CondAffectedUIDAllowed: true, CondGroupNamedAllowed: false, CondMembershipChange: false}},
		{ActionAccessRequestExpire, m{CondMembershipOrBaseline: false, CondAffectedUIDAllowed: false}},
		{"call", m{CondMembershipObjectStep: false, CondMembershipOriginAllowed: false, CondMembershipOrBaseline: false, CondAffectedUIDAllowed: false, CondGroupNamedAllowed: false}},
		{"", m{CondMembershipObjectStep: false, CondMembershipOriginAllowed: false, CondMembershipObjectNamed: false}},
	} {
		attrs := []attribute.KeyValue{attribute.String(KeyAction, tc.act)}
		for c, want := range tc.want {
			if got := Holds(c, attrs); got != want {
				t.Errorf("action %q: %s = %v, want %v", tc.act, c, got, want)
			}
		}
	}
	// the uid is expected on a success of the new actions (and of a grant step), the error.type on a failure
	for _, tc := range []struct {
		act, outcome string
		uid, failed  bool
	}{
		{ActionMembershipRequest, OutcomeSuccess, true, false},
		{ActionMembershipRequest, OutcomeFailure, false, true},
		{ActionMembershipWithdraw, OutcomeSuccess, true, false},
		{ActionMembershipWithdraw, OutcomeFailure, false, true},
		{ActionMembershipWithdraw, OutcomeUnknown, false, true},
		{ActionMembershipWithdraw, OutcomeDenied, false, false},
		{ActionMembershipJoin, OutcomeSuccess, false, false},
		{ActionGrantRequest, OutcomeSuccess, true, false},
		{ActionGrantRequest, OutcomeFailure, true, false},
	} {
		attrs := []attribute.KeyValue{attribute.String(KeyAction, tc.act), attribute.String(KeyOutcome, tc.outcome)}
		if got := Holds(CondMembershipObjectUIDExpected, attrs); got != tc.uid {
			t.Errorf("%s %s: membership_object_uid_expected = %v, want %v", tc.act, tc.outcome, got, tc.uid)
		}
		if got := Holds(CondMembershipObjectFailed, attrs); got != tc.failed {
			t.Errorf("%s %s: membership_object_failed = %v, want %v", tc.act, tc.outcome, got, tc.failed)
		}
	}
	// the verb, and the origin direct
	for _, tc := range []struct {
		act, verb string
		wrong     bool
	}{
		{ActionMembershipRequest, "create", false}, {ActionMembershipRequest, "delete", true}, {ActionMembershipRequest, "", false},
		{ActionMembershipWithdraw, "delete", false}, {ActionMembershipWithdraw, "create", true}, {ActionMembershipWithdraw, "", false},
		{ActionMembershipJoin, "delete", false}, {"call", "delete", false},
	} {
		attrs := []attribute.KeyValue{attribute.String(KeyAction, tc.act)}
		if tc.verb != "" {
			attrs = append(attrs, attribute.String(KeyVerb, tc.verb))
		}
		if got := Holds(CondControllerVerbRefused, attrs); got != tc.wrong {
			t.Errorf("%s with verb %q: controller_verb_refused = %v, want %v", tc.act, tc.verb, got, tc.wrong)
		}
	}
	if !Holds(CondControllerVerbRefused, []attribute.KeyValue{attribute.String(KeyRESTActionName, "example")}) {
		t.Error("controller_verb_refused no longer holds for a RESTAction call")
	}
	for _, tc := range []struct {
		act, origin string
		direct      bool
	}{
		{ActionMembershipRequest, "direct", true}, {ActionMembershipWithdraw, "direct", true},
		{ActionMembershipRequest, "invitation", false}, {ActionMembershipJoin, "direct", false},
	} {
		attrs := []attribute.KeyValue{attribute.String(KeyAction, tc.act), attribute.String(KeyMembershipOrigin, tc.origin)}
		if got := Holds(CondMembershipObjectDirect, attrs); got != tc.direct {
			t.Errorf("%s origin %s: membership_object_direct = %v, want %v", tc.act, tc.origin, got, tc.direct)
		}
	}
}

// Emit: the two actions are written with their object, their group, their person and their origin;
// the origin is never direct; a group that is not a full path is omitted and marked.
func TestMembershipObject_Emit(t *testing.T) {
	cause := CauseRef{Group: "identity.krateo.io", Version: "v1", Resource: "accountinvitations", Name: "example-person", UID: "00000000-0000-4000-8000-000000000002", Generation: 1}
	ev := func(action string, more func(*Event)) Event {
		e := Event{Action: action, Verb: "create", Outcome: OutcomeSuccess, ServerAddress: "h",
			Group: "identity.krateo.io", Version: "v1", Resource: "groupmemberships", ObjectName: "example-membership",
			ObjectUID: "00000000-0000-4000-8000-000000000001", MembershipGroup: "/org-a/dev", AffectedUser: "example-person", Cause: cause,
			MembershipOrigin: "invitation", OriginRefAPIGroup: "identity.krateo.io", OriginRefResource: "accountinvitations", OriginRefUID: "00000000-0000-4000-8000-000000000002"}
		if action == ActionMembershipWithdraw {
			e.Verb = "delete"
		}
		if more != nil {
			more(&e)
		}
		return e
	}
	for _, act := range []string{ActionMembershipRequest, ActionMembershipWithdraw} {
		a := emitAccess(t, WriterController, ev(act, nil))
		if got := membershipObjectViolations(a); len(got) != 0 {
			t.Errorf("%s: %v", act, got)
		}
		for _, k := range []string{KeyMembershipGroup, KeyMembershipOrigin, KeyMembershipOriginRefUID, KeyCauseUID, KeyCauseGeneration, KeyObjectUID} {
			if _, ok := valOf(a, k); !ok {
				t.Errorf("%s: %s not written", act, k)
			}
		}
		// direct is not written; the gap is named by the marker, as for an origin that is not known
		b := emitAccess(t, WriterController, ev(act, func(e *Event) {
			e.MembershipOrigin, e.OriginRefAPIGroup, e.OriginRefResource, e.OriginRefUID = "direct", "", "", ""
		}))
		if _, ok := valOf(b, KeyMembershipOrigin); ok {
			t.Errorf("%s: direct was written", act)
		}
		if got := membershipObjectViolations(b); !slices.Equal(got, []string{KeyMembershipOrigin + ": " + string(ReasonMissing)}) {
			t.Errorf("%s with no origin: %v, want the origin reported missing (a mark excuses nothing here)", act, got)
		}
		if v, ok := valOf(b, KeyIncomplete); !ok || !slices.Contains(incompleteMarkers(b), "membership_origin") {
			t.Errorf("%s with no origin: the marker membership_origin is not written (%v)", act, v)
		}
		// a group that is not a full path is omitted and marked
		c := emitAccess(t, WriterController, ev(act, func(e *Event) { e.MembershipGroup = "dev" }))
		if _, ok := valOf(c, KeyMembershipGroup); ok {
			t.Errorf("%s: a bare group name was written", act)
		}
		if v, ok := valOf(c, KeyIncomplete); !ok || !slices.Contains(incompleteMarkers(c), "membership_group") {
			t.Errorf("%s with a bare group: the marker membership_group is not written (%v)", act, v)
		}
		if got := membershipObjectViolations(c); len(got) != 0 {
			t.Errorf("%s with a bare group: %v", act, got)
		}
	}
}

// The group of membership.request and membership.withdraw is required when it is a full path
// (v0.34.0). A bare group is left out by Emit and marked membership_group: Check then gives the
// answer it gives for every marked key (incomplete), and a record with a bare group and no mark,
// or with no group and no mark, is still a finding.
func TestMembershipObject_TheGroupIsRequiredAsAFullPath(t *testing.T) {
	groupOf := func(a []attribute.KeyValue) (out []Violation) {
		for _, v := range Check(WriterController, a) {
			if v.Key == KeyMembershipGroup {
				out = append(out, v)
			}
		}
		return out
	}
	for _, act := range []string{ActionMembershipRequest, ActionMembershipWithdraw} {
		good := membershipObjectRecord(act)
		for _, tc := range []struct {
			name  string
			attrs []attribute.KeyValue
			want  []Violation
		}{
			{"a full path", good, nil},
			{"a bare group in the record, without the mark", with(good, attribute.String(KeyMembershipGroup, "dev")), []Violation{{Key: KeyMembershipGroup, Reason: ReasonBadFormat}}},
			{"no group, with the mark (what Emit writes for a bare group)", with(without(good, KeyMembershipGroup), attribute.String(KeyIncomplete, "membership_group")), []Violation{{Key: KeyMembershipGroup, Reason: ReasonIncomplete}}},
			{"no group, without the mark", without(good, KeyMembershipGroup), []Violation{{Key: KeyMembershipGroup, Reason: ReasonMissing}}},
		} {
			if got := groupOf(tc.attrs); !slices.Equal(got, tc.want) {
				t.Errorf("%s, %s: %v, want %v", act, tc.name, got, tc.want)
			}
		}
	}
}
