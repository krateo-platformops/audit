package audit

import (
	"slices"
	"testing"
	"time"

	"go.opentelemetry.io/otel/attribute"
)

// ---------------------------------------------------------------------------
// v0.31.0: a person ends their own access (authn.logout).

func logoutEvent(outcome string) Event {
	ev := Event{
		UserName: "example-person", ActorClass: ClassHuman,
		Action: ActionAuthnLogout, Verb: "post", HTTPMethod: "POST", Outcome: outcome,
		URLPath: "/logout", RequestURI: "/logout", SourceIPs: []string{"192.0.2.10"},
	}
	switch outcome {
	case OutcomeSuccess:
		ev.StatusCode = 200
		ev.SessionCredentialsRemoved, ev.SessionIssuedBefore = ptrInt(2), time.Unix(1700000000, 0)
	case OutcomeFailure:
		ev.StatusCode = 503
	}
	return ev
}

func TestV31_LogoutRecords(t *testing.T) {
	logoutKeys := []string{KeySessionCredentialsRemoved, KeySessionCredentialsRemaining, KeySessionIssuedBefore, KeyNoChange,
		KeyAffectedUser, KeyAffectedUserClaim, KeySessionSigninBlocked, KeyAssertedCauseName}
	for _, c := range []struct {
		name string
		ev   Event
		want []string
	}{
		{"ended", logoutEvent(OutcomeSuccess), []string{KeySessionCredentialsRemoved, KeySessionIssuedBefore}},
		{"nothing was left: no change, no status code", func() Event {
			ev := logoutEvent(OutcomeSuccess)
			ev.SessionCredentialsRemoved, ev.NoChange, ev.StatusCode = ptrInt(0), true, 0
			return ev
		}(), []string{KeySessionCredentialsRemoved, KeySessionIssuedBefore, KeyNoChange}},
		{"failed: 503 with what went and what is left", func() Event {
			ev := logoutEvent(OutcomeFailure)
			ev.SessionCredentialsRemoved, ev.SessionCredentialsRemaining = ptrInt(1), ptrInt(2)
			return ev
		}(), []string{KeySessionCredentialsRemoved, KeySessionCredentialsRemaining}},
		{"failed, saying nothing of the count", logoutEvent(OutcomeFailure), nil},
		{"refused: the caller is not a person", func() Event {
			ev := logoutEvent(OutcomeDenied)
			ev.ActorClass, ev.DenialReason = ClassService, DenialReasonSubjectNotAPerson
			return ev
		}(), nil},
		{"refused: the sign-in had been ended", func() Event {
			ev := logoutEvent(OutcomeDenied)
			ev.DenialReason = DenialReasonSessionEnded
			return ev
		}(), nil},
	} {
		got := emitSession(t, c.ev)
		for _, k := range logoutKeys {
			if _, ok := got[k]; ok != slices.Contains(c.want, k) {
				t.Errorf("%s: %s on the record = %v", c.name, k, ok)
			}
		}
	}
}

func TestV31_LogoutRules(t *testing.T) {
	rec := func(outcome string) []attribute.KeyValue { return kvs(emitSession(t, logoutEvent(outcome))) }
	has := func(rec []attribute.KeyValue, v Violation) bool { return slices.Contains(Check(WriterRequest, rec), v) }
	ok := rec(OutcomeSuccess)
	// required on a success
	for _, k := range []string{KeySessionCredentialsRemoved, KeySessionIssuedBefore} {
		if !has(without(ok, k), vio(k, ReasonMissing)) {
			t.Errorf("a success without %s: %v", k, Check(WriterRequest, without(ok, k)))
		}
	}
	// refused: the person is the actor, and no one else is named
	for _, kv := range []attribute.KeyValue{
		attribute.String(KeyAffectedUser, "example-other"),
		attribute.String(KeyAffectedUserClaim, sessionClaim),
		attribute.Bool(KeySessionSigninBlocked, false),
		attribute.String(KeyAssertedCauseName, "example"),
	} {
		if !has(with(ok, kv), vio(string(kv.Key), ReasonUnexpected)) {
			t.Errorf("%s on a logout: %v", kv.Key, Check(WriterRequest, with(ok, kv)))
		}
	}
	// the actor of a logout that was carried out is a person
	for _, outcome := range []string{OutcomeSuccess, OutcomeFailure} {
		for _, class := range []string{"service", "agent", "controller"} {
			if !has(with(rec(outcome), attribute.String(KeyActorClass, class)), vio(KeyActorClass, ReasonUnexpected)) {
				t.Errorf("%s with class %s: not reported", outcome, class)
			}
		}
		if has(rec(outcome), vio(KeyActorClass, ReasonUnexpected)) {
			t.Errorf("%s with class human is reported", outcome)
		}
	}
	denied := with(without(rec(OutcomeDenied), KeyActorClass), attribute.String(KeyActorClass, "service"), attribute.String(KeyDenialReason, DenialReasonSubjectNotAPerson))
	if has(denied, vio(KeyActorClass, ReasonUnexpected)) {
		t.Error("a refused logout of a service is reported")
	}
	// a denial reason of the end of a sign-in is not one of a logout
	if !has(with(without(denied, KeyDenialReason), attribute.String(KeyDenialReason, DenialReasonSessionEndNotAllowed)), vio(KeyDenialReason, ReasonUnexpected)) {
		t.Error("session_end_not_allowed on a logout")
	}
	// a failure may say what went and what is left; a success may not say what is left
	if has(with(rec(OutcomeFailure), attribute.Int64(KeySessionCredentialsRemaining, 2)), vio(KeySessionCredentialsRemaining, ReasonUnexpected)) {
		t.Error("remaining on a failed logout")
	}
	if !has(with(ok, attribute.Int64(KeySessionCredentialsRemaining, 2)), vio(KeySessionCredentialsRemaining, ReasonUnexpected)) {
		t.Error("remaining on a successful logout")
	}
	// the end of a session still has its own rules, and logout is not one of its actions
	if slices.Contains(SessionActions(), ActionAuthnLogout) || !slices.Equal(LogoutActions(), []string{ActionAuthnLogout}) {
		t.Errorf("SessionActions %v, LogoutActions %v", SessionActions(), LogoutActions())
	}
	if !slices.Contains(NoChangeActions(), ActionAuthnLogout) {
		t.Error("no_change is not allowed on a logout")
	}
}

// ---------------------------------------------------------------------------
// session_ended on snowplow's calls.

func TestV31_SessionEndedOnTheCalls(t *testing.T) {
	for _, a := range []string{"call", "call.dryRun", "export", "debug.shadowParity", "restaction", ActionAuthnLogout} {
		if !slices.Contains(ReasonActions(DenialReasonSessionEnded), a) {
			t.Errorf("session_ended is not allowed on %s", a)
		}
	}
	// v0.33.0: a dry run resolves the credential where a real call does
	if !slices.Contains(ReasonActions(DenialReasonSessionEnded), "restaction.dryRun") {
		t.Error("session_ended is not allowed on restaction.dryRun")
	}
	for _, r := range []string{DenialReasonSessionEndNotAllowed, DenialReasonAccountBlocked} {
		if slices.Contains(ReasonActions(r), "call") || slices.Contains(ReasonActions(r), "restaction") {
			t.Errorf("%s leaked onto the calls", r)
		}
	}
}

// ---------------------------------------------------------------------------
// authn.username.lookup: which platform names belong to an identity.

func lookupEvent(outcome string) Event {
	ev := Event{
		UserName: "example-service", ActorClass: ClassService,
		Action: ActionAuthnUsernameLookup, Verb: "post", HTTPMethod: "POST", Outcome: outcome,
		URLPath: "/usernames/lookup", RequestURI: "/usernames/lookup", SourceIPs: []string{"192.0.2.10"},
	}
	if outcome == OutcomeSuccess {
		ev.StatusCode = 200
		ev.LookupIdentityClaim, ev.LookupNamesFound = sessionClaim, ptrInt(2)
	}
	return ev
}

func TestV31_LookupRecords(t *testing.T) {
	rec := func(ev Event) []attribute.KeyValue { return kvs(emitSession(t, ev)) }
	ok := rec(lookupEvent(OutcomeSuccess))
	got := map[string]bool{}
	for _, kv := range ok {
		got[string(kv.Key)] = true
	}
	if !got[KeyLookupIdentityClaim] || !got[KeyLookupNamesFound] || got[KeyAffectedUserClaim] {
		t.Errorf("a lookup that found names: %v", got)
	}
	has := func(r []attribute.KeyValue, v Violation) bool { return slices.Contains(Check(WriterRequest, r), v) }
	for _, k := range []string{KeyLookupIdentityClaim, KeyLookupNamesFound} {
		if !has(without(ok, k), vio(k, ReasonMissing)) {
			t.Errorf("a success without %s: %v", k, Check(WriterRequest, without(ok, k)))
		}
	}
	// the claim as authn holds it: only when at least one name was found
	withClaim := with(ok, attribute.String(KeyAffectedUserClaim, sessionClaim))
	if has(withClaim, vio(KeyAffectedUserClaim, ReasonUnexpected)) {
		t.Errorf("the claim with names found: %v", Check(WriterRequest, withClaim))
	}
	none := with(without(withClaim, KeyLookupNamesFound), attribute.Int64(KeyLookupNamesFound, 0))
	if !has(none, vio(KeyAffectedUserClaim, ReasonUnexpected)) {
		t.Error("the claim with no names found is not reported")
	}
	// the two keys belong to this action only
	call := with(ok, attribute.String(KeyAction, "authn.username.check"))
	for _, k := range []string{KeyLookupIdentityClaim, KeyLookupNamesFound} {
		if !has(call, vio(k, ReasonUnexpected)) {
			t.Errorf("%s on another action is not reported", k)
		}
	}
	if !has(with(without(ok, KeyLookupIdentityClaim), attribute.String(KeyLookupIdentityClaim, "not a claim")), vio(KeyLookupIdentityClaim, ReasonBadFormat)) {
		t.Error("a malformed claim is not reported")
	}
	if !has(with(without(ok, KeyLookupNamesFound), attribute.Int64(KeyLookupNamesFound, -1)), vio(KeyLookupNamesFound, ReasonOutOfRange)) {
		t.Error("a negative count is not reported")
	}
	// both keys belong to a success only: on a refused or failed lookup Check reports them
	for _, outcome := range []string{OutcomeDenied, OutcomeFailure} {
		bad := with(ok, attribute.String(KeyOutcome, outcome), attribute.String(KeyLegacyOutcome, outcome))
		for _, k := range []string{KeyLookupIdentityClaim, KeyLookupNamesFound} {
			if !has(bad, vio(k, ReasonUnexpected)) {
				t.Errorf("%s on a %s lookup is not reported: %v", k, outcome, Check(WriterRequest, bad))
			}
		}
	}
	// a refusal writes neither key
	denied := kvs(emitSession(t, func() Event {
		ev := lookupEvent(OutcomeDenied)
		ev.LookupIdentityClaim, ev.LookupNamesFound = sessionClaim, ptrInt(1)
		ev.DenialReason = DenialReasonUsernameLookupNotAllowed
		return ev
	}()))
	for _, kv := range denied {
		if k := string(kv.Key); k == KeyLookupIdentityClaim || k == KeyLookupNamesFound {
			t.Errorf("%s on a refused lookup", k)
		}
	}
}
