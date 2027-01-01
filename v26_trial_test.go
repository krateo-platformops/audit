package audit

import (
	"context"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.opentelemetry.io/otel/attribute"
)

// v0.26.0 after authn's trial of the first release candidate. A good and a bad
// record per rule, and a mutation of each of the two rules that change what is
// valid: who may be absent on a refused exchange, and where policy_refused may
// be written.

// An exchange refused for its subject token knows nobody: user.name,
// user.roles and krateo.audit.actor_class may be absent, with no marker, and
// may be present. On any other action a missing name is a gap.
func TestSignIn_CallerOptional(t *testing.T) {
	if got, want := CallerOptionalReasons(), []string{"subject_token_invalid", "subject_token_expired"}; !slices.Equal(got, want) {
		t.Errorf("CallerOptionalReasons() = %v", got)
	}
	if got, want := CallerOptionalActions(), []string{"token.exchange", "grant.exchange", "authn.username.move"}; !slices.Equal(got, want) {
		t.Errorf("CallerOptionalActions() = %v", got)
	}
	CallerOptionalReasons()[0] = "x"
	CallerOptionalActions()[0] = "x"
	if CallerOptionalReasons()[0] != "subject_token_invalid" || CallerOptionalActions()[0] != "token.exchange" {
		t.Error("a helper's result is shared with the next call")
	}
	// the two reasons are NOT reasons of an unknown caller: that would make a present name unexpected
	for _, r := range CallerOptionalReasons() {
		if slices.Contains(CallerUnknownReasons(), r) {
			t.Errorf("%s is in CallerUnknownReasons", r)
		}
	}
	nameless := []string{KeyUserName, KeyLegacyEndUserID, KeyActorClass}
	for _, a := range CallerOptionalActions() {
		for _, r := range CallerOptionalReasons() {
			known := signInRec(a, r)
			if got := Check(WriterRequest, known); len(got) != 0 {
				t.Errorf("%s %s with a caller: %v", a, r, got)
			}
			// good: nobody known, no marker
			if got := Check(WriterRequest, without(known, nameless...)); len(got) != 0 {
				t.Errorf("%s %s with nobody known: %v", a, r, got)
			}
			// good: the roles may be there or not
			if got := Check(WriterRequest, with(without(known, nameless...), attribute.StringSlice(KeyUserRoles, []string{"devs"}))); has(got, vio(KeyUserRoles, ReasonUnexpected)) {
				t.Errorf("%s %s with roles and no name: %v", a, r, got)
			}
			// the marker of v0.25.0 stays valid: a marker whose keys are absent is no violation
			if got := Check(WriterRequest, with(without(known, nameless...), attribute.String(KeyIncomplete, "actor,actor_class"))); len(got) != 0 {
				t.Errorf("%s %s marked actor,actor_class with both absent: %v", a, r, got)
			}
			// the name alone, with no class, is no gap either
			if got := Check(WriterRequest, without(known, KeyActorClass)); len(got) != 0 {
				t.Errorf("%s %s with a name and no class: %v", a, r, got)
			}
		}
	}
	// the mutation: the same record that is not an exchange refused for its
	// subject token has a caller, so the missing name and class are gaps
	for _, c := range []struct{ action, reason string }{
		{ActionTokenExchange, DenialReasonAccountDisabled},       // another reason
		{ActionTokenExchange, DenialReasonPolicyRefused},         // another sign-in reason with a known caller
		{"authn.delegate", DenialReasonSubjectTokenInvalid},      // the same reason on another action
		{"authn.delegate", DenialReasonSubjectTokenExpired},      // ditto
		{ActionAuthnLoginBasic, DenialReasonSubjectTokenInvalid}, // a login action is no exchange
		{ActionAuthnDelegateCredential, DenialReasonSubjectTokenInvalid},
	} {
		rec := without(signInRec(c.action, c.reason), nameless...)
		got := Check(WriterRequest, rec)
		if !has(got, vio(KeyUserName, ReasonMissing)) || !has(got, vio(KeyActorClass, ReasonMissing)) {
			t.Errorf("%s %s with nobody known and no marker conforms or lacks the gap: %v", c.action, c.reason, got)
		}
		// marked, the gap is acknowledged: incomplete, not missing
		if got := Check(WriterRequest, with(rec, attribute.String(KeyIncomplete, "actor,actor_class"))); has(got, vio(KeyUserName, ReasonMissing)) || !has(got, vio(KeyUserName, ReasonIncomplete)) {
			t.Errorf("%s %s marked: %v", c.action, c.reason, got)
		}
	}
}

// Emit: with no name, an exchange refused for its subject token has no actor and
// no gap to mark, and not the Emitter's own principal; on any other action the
// Emitter's actor is written as before.
func TestSignIn_EmitOfAnExchangeRefusedForItsSubjectToken(t *testing.T) {
	for _, a := range CallerOptionalActions() {
		for _, r := range CallerOptionalReasons() {
			e, rec := newEmitter(t, WithWriter(WriterRequest))
			e.Emit(context.Background(), Event{Action: a, Verb: "post", HTTPMethod: "POST", Outcome: OutcomeDenied, DenialReason: r})
			got := attrs(only(t, rec))
			for _, k := range []string{KeyUserName, KeyUserRoles, KeyActorClass, KeyLegacyEndUserID} {
				if _, ok := got[k]; ok {
					t.Errorf("%s %s: Emit wrote %s", a, r, k)
				}
			}
			if inc, ok := got[KeyIncomplete]; ok && strings.Contains(inc.AsString(), "actor") {
				t.Errorf("%s %s: Emit marked the actor: %s", a, r, inc.AsString())
			}
			// a name that is given is written, as today
			e, rec = newEmitter(t, WithWriter(WriterRequest))
			e.Emit(context.Background(), Event{Action: a, Verb: "post", HTTPMethod: "POST", Outcome: OutcomeDenied, DenialReason: r, UserName: "alice"})
			if got := attrs(only(t, rec)); got[KeyUserName].AsString() != "alice" {
				t.Errorf("%s %s: a given name: %v", a, r, got[KeyUserName])
			}
		}
	}
	// the control: the same reason on authn.delegate keeps the Emitter's actor
	e, rec := newEmitter(t, WithWriter(WriterRequest))
	e.Emit(context.Background(), Event{Action: "authn.delegate", Outcome: OutcomeDenied, DenialReason: DenialReasonSubjectTokenInvalid})
	if got := attrs(only(t, rec)); got[KeyUserName].AsString() != testActor {
		t.Errorf("authn.delegate: user.name %v", got[KeyUserName])
	}
}

// policy_refused is also written on authn.delegate.credential, with its
// policy_code and a known caller, and none of the other seven reasons is.
func TestSignIn_PolicyRefusedOnTheDelegatedCredential(t *testing.T) {
	good := signInRec(ActionAuthnDelegateCredential, DenialReasonPolicyRefused)
	if got := Check(WriterRequest, good); len(got) != 0 {
		t.Errorf("policy_refused on authn.delegate.credential: %v", got)
	}
	if got := Check(WriterRequest, without(good, KeyPolicyCode)); !has(got, vio(KeyPolicyCode, ReasonMissing)) {
		t.Errorf("without its policy code: %v", got)
	}
	if got := Check(WriterRequest, without(good, KeyUserName, KeyLegacyEndUserID, KeyActorClass)); !has(got, vio(KeyUserName, ReasonMissing)) {
		t.Errorf("the caller is known there, so a missing name is a gap: %v", got)
	}
	for _, r := range SignInReasons() {
		if r == DenialReasonPolicyRefused {
			continue
		}
		if got := Check(WriterRequest, signInRec(ActionAuthnDelegateCredential, r)); !has(got, vio(KeyDenialReason, ReasonUnexpected)) {
			t.Errorf("%s on authn.delegate.credential: %v", r, got)
		}
	}
	// the mutation: the exception is for that one action, not for authn.delegate or any other
	for _, a := range []string{"authn.delegate", "authn.delegate.token", "call", "authn.username.check"} {
		if got := Check(WriterRequest, signInRec(a, DenialReasonPolicyRefused)); !has(got, vio(KeyDenialReason, ReasonUnexpected)) {
			t.Errorf("policy_refused on %s: %v", a, got)
		}
	}
	// ReasonActions says the same
	if got := ReasonActions(DenialReasonPolicyRefused); !slices.Equal(got, append(SignInActions(), ActionAuthnDelegateCredential)) {
		t.Errorf("ReasonActions(policy_refused) = %v", got)
	}
	for _, r := range SignInReasons() {
		if r != DenialReasonPolicyRefused && !slices.Equal(ReasonActions(r), SignInActions()) {
			t.Errorf("ReasonActions(%s) = %v", r, ReasonActions(r))
		}
	}
	if ReasonActions(DenialReasonInvalidRequest) != nil || ReasonActions("") != nil {
		t.Error("a reason that is no sign-in reason is bound to no action")
	}
	ReasonActions(DenialReasonPolicyRefused)[0] = "x"
	if SignInActions()[0] == "x" || ReasonActions(DenialReasonPolicyRefused)[0] == "x" {
		t.Error("ReasonActions shares its result")
	}
}

// The five constants are exactly the values the format's pattern accepts.
func TestAuthenticationMethods_AreExactlyThePatternsValues(t *testing.T) {
	want := []string{"password", "otp", "security_key", "external_idp", "external_second_factor"}
	if got := AuthenticationMethods(); !slices.Equal(got, want) {
		t.Errorf("AuthenticationMethods() = %v", got)
	}
	got := map[string]bool{}
	for _, m := range []string{AuthenticationMethodPassword, AuthenticationMethodOTP, AuthenticationMethodSecurityKey,
		AuthenticationMethodExternalIDP, AuthenticationMethodExternalSecondFactor} {
		if got[m] {
			t.Errorf("%s twice", m)
		}
		got[m] = true
	}
	// the alternatives of the pattern, read from the pattern itself
	pat := formatPatterns[FormatAuthenticationMethod].String()
	m := regexp.MustCompile(`^\^\(([a-z_|]+)\)\$$`).FindStringSubmatch(pat)
	if m == nil {
		t.Fatalf("the pattern %q has an unexpected shape", pat)
	}
	alts := strings.Split(m[1], "|")
	slices.Sort(alts)
	all := AuthenticationMethods()
	slices.Sort(all)
	if !slices.Equal(alts, all) {
		t.Errorf("the pattern accepts %v, the constants are %v", alts, all)
	}
	for _, a := range AuthenticationMethods() {
		if !ValidAuthenticationMethod(a) {
			t.Errorf("%s is not valid", a)
		}
	}
	for _, bad := range []string{"", "Password", "pasword", "password ", "otp|password", "external", "sms"} {
		if ValidAuthenticationMethod(bad) {
			t.Errorf("%q is valid", bad)
		}
	}
	AuthenticationMethods()[0] = "x"
	if AuthenticationMethods()[0] != "password" {
		t.Error("AuthenticationMethods shares its result")
	}
}
