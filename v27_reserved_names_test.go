package audit

import (
	"slices"
	"strings"
	"testing"

	"go.opentelemetry.io/otel/attribute"
)

// v0.27.0, part B: authn's reserved names. A good and a bad record per rule.

const reservedClaim = `["oidc","https://idp.example.com/realms/krateo","00000000-0000-4000-8000-000000000001"]`

// reservation is authn's record of a username reserve or release that wrote
// the clientconfig Secret: the caller is the service (a mapping's), the verb
// and the method are those of the write of the Secret, and the account the
// name is for is in krateo.audit.reserved_for.claim.
func reservation(action string) []attribute.KeyValue {
	verb, method, status := "create", "POST", 201
	if action == ActionAuthnUsernameRelease {
		verb, method, status = "delete", "DELETE", 200
	}
	return with(without(onObject(baseRecord(WriterRequest), "", "secrets", ""), KeyDryRun, KeyUserRoles),
		attribute.String(KeyAction, action), attribute.String(KeyVerb, verb), attribute.String(KeyHTTPMethod, method),
		attribute.Int(KeyHTTPStatusCode, status),
		attribute.String(KeyUserName, "example-service"), attribute.String(KeyLegacyEndUserID, "example-service"),
		attribute.String(KeyActorClass, string(ClassService)),
		attribute.String(KeyObjectName, "example-user-clientconfig"), attribute.String(KeyLegacyResourceName, "example-user-clientconfig"),
		attribute.String(KeyObjectUID, "00000000-0000-4000-8000-0000000000a1"),
		attribute.Bool(KeyDryRun, false),
		attribute.String(KeyRequestURI, "/usernames/"+strings.TrimPrefix(action, "authn.username.")),
		attribute.String(KeyReservedForClaim, reservedClaim))
}

// noChange is a reservation that wrote nothing: no status code, no object uid,
// and the statement that nothing changed.
func noChange(action string) []attribute.KeyValue {
	return with(without(reservation(action), KeyHTTPStatusCode, KeyObjectUID), attribute.Bool(KeyNoChange, true))
}

// refusedReservation is a reservation refused by authn itself (denied, no status code).
func refusedReservation(action, reason string, claim bool) []attribute.KeyValue {
	r := with(deniedRecord(without(reservation(action), KeyObjectUID)), attribute.String(KeyDenialReason, reason))
	if !claim {
		r = without(r, KeyReservedForClaim)
	}
	return r
}

func TestV27B_GoodRecordsConform(t *testing.T) {
	for _, a := range UsernameReservationActions() {
		for name, rec := range map[string][]attribute.KeyValue{
			"a write":                reservation(a),
			"no change":              noChange(a),
			"name in use":            refusedReservation(a, DenialReasonNameInUse, true),
			"another name_ reason":   refusedReservation(a, DenialReasonNameClaimed, true),
			"not allowed, no claim":  refusedReservation(a, DenialReasonUsernameReserveNotAllowed, false),
			"not allowed, a claim":   refusedReservation(a, DenialReasonUsernameReserveNotAllowed, true),
			"invalid request, none":  refusedReservation(a, DenialReasonInvalidRequest, false),
			"invalid request, claim": refusedReservation(a, DenialReasonInvalidRequest, true),
			"no mapping, none":       refusedReservation(a, DenialReasonNoMapping, false),
			"a failure, no claim":    without(with(reservation(a), attribute.String(KeyOutcome, OutcomeFailure), attribute.String(KeyLegacyOutcome, OutcomeFailure), attribute.Int(KeyHTTPStatusCode, 503)), KeyReservedForClaim, KeyObjectUID),
			"a failure, a claim":     without(with(reservation(a), attribute.String(KeyOutcome, OutcomeFailure), attribute.String(KeyLegacyOutcome, OutcomeFailure), attribute.Int(KeyHTTPStatusCode, 503)), KeyObjectUID),
		} {
			if got := Check(WriterRequest, rec); len(got) != 0 {
				t.Errorf("%s, %s: %v", a, name, got)
			}
		}
	}
}

func TestV27B_EachRuleHasABadRecord(t *testing.T) {
	v := func(k string, r Reason) Violation { return Violation{Key: k, Reason: r} }
	for _, a := range UsernameReservationActions() {
		ok := reservation(a)
		for _, tc := range []struct {
			name  string
			attrs []attribute.KeyValue
			want  []Violation
		}{
			{"a success with no claim", without(ok, KeyReservedForClaim), []Violation{v(KeyReservedForClaim, ReasonMissing)}},
			{"name_in_use with no claim", refusedReservation(a, DenialReasonNameInUse, false), []Violation{v(KeyReservedForClaim, ReasonMissing)}},
			{"a name_ reason with no claim", refusedReservation(a, DenialReasonNameBound, false), []Violation{v(KeyReservedForClaim, ReasonMissing)}},
			{"a claim of another form", with(ok, attribute.String(KeyReservedForClaim, "example-user")), []Violation{v(KeyReservedForClaim, ReasonBadFormat)}},
			{"a claim that is not a string", with(ok, attribute.Int(KeyReservedForClaim, 1)), []Violation{v(KeyReservedForClaim, ReasonBadType)}},
			{"a claim on another action", with(ok, attribute.String(KeyAction, "call")), []Violation{v(KeyReservedForClaim, ReasonUnexpected)}},
			{"a claim on a sign-in", with(ok, attribute.String(KeyAction, "authn.login.basic")), []Violation{v(KeyReservedForClaim, ReasonUnexpected)}},
			{"no_change false", with(noChange(a), attribute.Bool(KeyNoChange, false)), []Violation{v(KeyNoChange, ReasonBadEnum)}},
			{"no_change with a status code", with(noChange(a), attribute.Int(KeyHTTPStatusCode, 201)), []Violation{v(KeyHTTPStatusCode, ReasonUnexpected)}},
			{"no_change with an object uid", with(noChange(a), attribute.String(KeyObjectUID, "00000000-0000-4000-8000-0000000000a1")), []Violation{v(KeyObjectUID, ReasonUnexpected)}},
			{"no_change on a refusal", with(refusedReservation(a, DenialReasonNameInUse, true), attribute.Bool(KeyNoChange, true)), []Violation{v(KeyNoChange, ReasonUnexpected)}},
			{"no_change on a failure", with(noChange(a), attribute.String(KeyOutcome, OutcomeFailure), attribute.String(KeyLegacyOutcome, OutcomeFailure)), []Violation{v(KeyNoChange, ReasonUnexpected)}},
			{"no_change on another action", with(noChange(a), attribute.String(KeyAction, "authn.username.check")), []Violation{v(KeyNoChange, ReasonUnexpected), v(KeyReservedForClaim, ReasonUnexpected)}},
			{"no_change not a bool", with(noChange(a), attribute.String(KeyNoChange, "true")), []Violation{v(KeyNoChange, ReasonBadType)}},
		} {
			got := Check(WriterRequest, tc.attrs)
			slices.SortFunc(got, func(x, y Violation) int { return strings.Compare(x.Key, y.Key) })
			slices.SortFunc(tc.want, func(x, y Violation) int { return strings.Compare(x.Key, y.Key) })
			if !slices.Equal(got, tc.want) {
				t.Errorf("%s, %s: %v, want %v", a, tc.name, got, tc.want)
			}
		}
	}
}

// The two keys belong to the request writer only.
func TestV27B_OtherWritersMayNotWriteThem(t *testing.T) {
	for _, w := range []Writer{WriterGateway, WriterAction, WriterController, WriterPAM} {
		for _, kv := range []attribute.KeyValue{attribute.String(KeyReservedForClaim, reservedClaim), attribute.Bool(KeyNoChange, true)} {
			got := Check(w, with(baseRecord(w), kv))
			if !slices.Contains(got, Violation{Key: string(kv.Key), Reason: ReasonNotForWriter}) {
				t.Errorf("%s: %s on %s: %v", kv.Key, kv.Value.Emit(), w, got)
			}
		}
	}
}

func TestV27B_TheReasonsAreRequestReasonsBoundToNoAction(t *testing.T) {
	for _, r := range []string{DenialReasonUsernameReserveNotAllowed, DenialReasonNameInUse} {
		if !slices.Contains(requestDenialReasons(t), r) {
			t.Errorf("%s is not a request denial reason", r)
		}
		if slices.Contains(SignInReasons(), r) {
			t.Errorf("%s is a sign-in reason", r)
		}
		// valid on any action of the request writer, as the older reasons
		if got := Check(WriterRequest, with(deniedRecord(baseRecord(WriterRequest)), attribute.String(KeyDenialReason, r))); len(got) != 0 {
			t.Errorf("%s on a call: %v", r, got)
		}
	}
	if DenialReasonUsernameReserveNotAllowed != "username_reserve_not_allowed" || DenialReasonNameInUse != "name_in_use" {
		t.Error("a reason's literal changed")
	}
}

// The exception to v0.26.0's rule for sign-ins and exchanges: on these two
// actions the verb and the method are those of the write of the Secret, not of
// the served request (both routes are POST). A release says delete and DELETE,
// a reserve create and POST, and a release that changed nothing still says what
// it would have written. The schema's descriptions of the two keys say so.
func TestV27B_VerbAndMethodAreThoseOfTheSecretsWrite(t *testing.T) {
	for _, tc := range []struct {
		action, verb, method string
	}{
		{ActionAuthnUsernameReserve, "create", "POST"},
		{ActionAuthnUsernameRelease, "delete", "DELETE"},
	} {
		for name, rec := range map[string][]attribute.KeyValue{"a write": reservation(tc.action), "no change": noChange(tc.action)} {
			if v, m := attrString(rec, KeyVerb), attrString(rec, KeyHTTPMethod); v != tc.verb || m != tc.method {
				t.Fatalf("control: %s %s has verb %s method %s", tc.action, name, v, m)
			}
			if got := Check(WriterRequest, rec); len(got) != 0 {
				t.Errorf("%s, %s: %v", tc.action, name, got)
			}
		}
	}
	for _, name := range []string{KeyVerb, KeyHTTPMethod} {
		var found bool
		for _, k := range Keys() {
			if k.Name == name {
				found = true
				for _, a := range UsernameReservationActions() {
					if !strings.Contains(k.Description, a) {
						t.Errorf("the description of %s does not name %s", name, a)
					}
				}
			}
		}
		if !found {
			t.Fatalf("no key %s", name)
		}
	}
}

func attrString(attrs []attribute.KeyValue, k string) string {
	for _, kv := range attrs {
		if string(kv.Key) == k {
			return kv.Value.AsString()
		}
	}
	return ""
}

func TestV27B_UsernameReservationActionsIsACopy(t *testing.T) {
	got := UsernameReservationActions()
	if !slices.Equal(got, []string{"authn.username.reserve", "authn.username.release"}) {
		t.Fatalf("%v", got)
	}
	got[0] = "x"
	if UsernameReservationActions()[0] != "authn.username.reserve" {
		t.Error("shared with the next call")
	}
}

// A record valid in v0.26.0 stays valid: the two keys are optional or tied to the
// two new actions, so no existing record gains a rule.
func TestV27B_ConditionsHoldOnlyOnTheTwoActions(t *testing.T) {
	for _, tc := range []struct {
		c     Condition
		attrs []attribute.KeyValue
		want  bool
	}{
		{CondUsernameReservation, reservation(ActionAuthnUsernameReserve), true},
		{CondUsernameReservation, usernameCheckRecord(CheckResultAvailable), false},
		{CondReservedForRequired, reservation(ActionAuthnUsernameRelease), true},
		{CondReservedForRequired, refusedReservation(ActionAuthnUsernameRelease, DenialReasonNameInUse, true), true},
		{CondReservedForRequired, refusedReservation(ActionAuthnUsernameRelease, DenialReasonNoMapping, true), false},
		{CondReservedForRequired, with(reservation(ActionAuthnUsernameRelease), attribute.String(KeyAction, "call")), false},
		{CondNoChangeAllowed, reservation(ActionAuthnUsernameReserve), true},
		{CondNoChangeAllowed, refusedReservation(ActionAuthnUsernameReserve, DenialReasonNameInUse, true), false},
		{CondNoChange, noChange(ActionAuthnUsernameRelease), true},
		{CondNoChange, reservation(ActionAuthnUsernameRelease), false},
	} {
		if got := Holds(tc.c, tc.attrs); got != tc.want {
			t.Errorf("%s: Holds = %v, want %v", tc.c, got, tc.want)
		}
	}
}
