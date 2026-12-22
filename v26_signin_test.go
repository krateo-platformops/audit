package audit

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/otel/attribute"
)

// v0.26.0: refused sign-ins (class request). A good and a bad record per rule,
// and a mutation of each of the rules the release is about: which reasons have
// an unknown caller, who may name the account, and the summary of repeated
// attempts.

// signInRec is the request writer's record of one refused sign-in attempt: the
// path is its target, no object, no status code.
func signInRec(action, reason string) []attribute.KeyValue {
	r := []attribute.KeyValue{
		attribute.String(KeyEventName, "audit"), attribute.String(KeySchemaVersion, "1"),
		attribute.String(KeyAction, action), attribute.String(KeyVerb, "post"),
		attribute.String(KeyHTTPMethod, "POST"),
		attribute.String(KeyRequestURI, "/login"), attribute.String(KeyURLPath, "/login"),
		attribute.StringSlice(KeySourceIPs, []string{"203.0.113.7"}),
		attribute.String(KeySessionID, "s1"),
		attribute.String(KeyOutcome, OutcomeDenied), attribute.String(KeyLegacyOutcome, OutcomeDenied),
		attribute.String(KeyDenialReason, reason),
		attribute.Bool(KeyDryRun, false),
	}
	if !slices.Contains(CallerUnknownReasons(), reason) { // the caller is known
		r = with(r, attribute.String(KeyUserName, "alice"), attribute.String(KeyLegacyEndUserID, "alice"), attribute.String(KeyActorClass, "human"))
	}
	if reason == DenialReasonPolicyRefused {
		r = with(r, attribute.String(KeyPolicyCode, "password-policy"))
	}
	return r
}

// summaryRec is the summary of repeated attempts of an unknown caller: no
// request of its own.
func summaryRec(action, reason string) []attribute.KeyValue {
	r := without(signInRec(action, reason), KeyHTTPMethod, KeyRequestURI, KeyURLPath, KeySourceIPs, KeySessionID)
	return with(r,
		attribute.Int64(KeyRepeatedCount, 41),
		attribute.Int64(KeyRepeatedFirstTime, 1766361601000000000),
		attribute.Int64(KeyRepeatedLastTime, 1766361659000000000))
}

func TestSignIn_HelpersListWhatTheSchemaSays(t *testing.T) {
	if got, want := CallerUnknownReasons(), []string{"bad_credentials", "unknown_account", "ambiguous_account", "code_rejected", "id_token_rejected"}; !slices.Equal(got, want) {
		t.Errorf("CallerUnknownReasons() = %v", got)
	}
	if got, want := SignInReasons(), []string{"bad_credentials", "unknown_account", "ambiguous_account", "code_rejected", "id_token_rejected", "account_disabled", "policy_refused", "sign_in_method_not_allowed"}; !slices.Equal(got, want) {
		t.Errorf("SignInReasons() = %v", got)
	}
	if got, want := SignInActions(), []string{"authn.login.basic", "authn.login.ldap", "authn.login.oidc", "authn.login.oauth", "authn.login.serviceaccount", "authn.stepup.oidc", "token.exchange", "grant.exchange"}; !slices.Equal(got, want) {
		t.Errorf("SignInActions() = %v", got)
	}
	// the helpers return copies
	CallerUnknownReasons()[0] = "x"
	SignInReasons()[0] = "x"
	SignInActions()[0] = "x"
	if CallerUnknownReasons()[0] != "bad_credentials" || SignInReasons()[0] != "bad_credentials" || SignInActions()[0] != "authn.login.basic" {
		t.Error("a helper's result is shared with the next call")
	}
	// every reason is a denial reason of the request writer, and no other writer's
	for _, r := range SignInReasons() {
		if !slices.Contains(requestDenialReasons(t), r) {
			t.Errorf("%s is not a request denial reason", r)
		}
	}
}

// Every one of the eight reasons, on every one of the eight actions, conforms.
func TestSignIn_EveryReasonOnEveryActionConforms(t *testing.T) {
	for _, a := range SignInActions() {
		for _, r := range SignInReasons() {
			if got := Check(WriterRequest, signInRec(a, r)); len(got) != 0 {
				t.Errorf("%s refused %s: %v", a, r, got)
			}
		}
	}
}

// The reasons are bound to the eight actions: on any other action, or on a
// record with no action, Check reports the reason unexpected.
func TestSignIn_ReasonsAreBoundToTheirActions(t *testing.T) {
	for _, a := range []string{"call", "authn.delegate", "authn.username.check", "rest.write", "authn.login", "authn.login.saml"} {
		for _, r := range SignInReasons() {
			if got := Check(WriterRequest, signInRec(a, r)); !has(got, vio(KeyDenialReason, ReasonUnexpected)) {
				t.Errorf("%s refused %s: %v", a, r, got)
			}
		}
	}
	if got := Check(WriterRequest, without(signInRec(ActionAuthnLoginBasic, DenialReasonUnknownAccount), KeyAction)); !has(got, vio(KeyDenialReason, ReasonUnexpected)) {
		t.Errorf("no action: %v", got)
	}
	// a reason of v0.25.0 stays valid on any action, as before
	r := with(baseRecord(WriterRequest), attribute.String(KeyOutcome, OutcomeDenied), attribute.String(KeyLegacyOutcome, OutcomeDenied),
		attribute.String(KeyDenialReason, DenialReasonInvalidRequest))
	r = without(r, KeyHTTPStatusCode)
	if got := Check(WriterRequest, r); len(got) != 0 {
		t.Errorf("an old reason on call: %v", got)
	}
	// the other writers do not know the reasons
	for _, w := range []Writer{WriterGateway, WriterAction, WriterController} {
		got := Check(w, with(baseRecord(w), attribute.String(KeyOutcome, OutcomeDenied), attribute.String(KeyLegacyOutcome, OutcomeDenied),
			attribute.String(KeyDenialReason, DenialReasonBadCredentials)))
		if !has(got, vio(KeyDenialReason, ReasonBadEnum)) && !has(got, vio(KeyDenialReason, ReasonNotForWriter)) {
			t.Errorf("%s accepts bad_credentials: %v", w, got)
		}
	}
}

// Rule 2: the caller is unknown with five of the reasons. The five keys that
// name a caller are forbidden, and their absence is no gap.
func TestSignIn_CallerUnknown(t *testing.T) {
	callerKeys := map[string]attribute.KeyValue{
		KeyUserName:   attribute.String(KeyUserName, "alice"),
		KeyUserRoles:  attribute.StringSlice(KeyUserRoles, []string{"devs"}),
		KeyActorClass: attribute.String(KeyActorClass, "human"),
		KeyOnBehalfOf: attribute.String(KeyOnBehalfOf, "bob"),
		KeyDelegation: attribute.StringSlice(KeyDelegation, []string{"human:alice"}),
	}
	for _, r := range CallerUnknownReasons() {
		good := signInRec(ActionAuthnLoginBasic, r)
		if got := Check(WriterRequest, good); len(got) != 0 {
			t.Errorf("%s without a caller: %v", r, got)
		}
		for k, kv := range callerKeys {
			bad := with(good, kv)
			if k == KeyOnBehalfOf || k == KeyDelegation {
				bad = with(bad, attribute.String(KeyUserName, "alice"))
				if k == KeyDelegation {
					bad = with(bad, attribute.String(KeyOnBehalfOf, "bob"))
				}
			}
			if got := Check(WriterRequest, bad); !has(got, vio(k, ReasonUnexpected)) {
				t.Errorf("%s with %s: %v", r, k, got)
			}
		}
	}
	// the mutation: the same record with a reason that is not one of the five
	// has a caller, so its absence is a gap and the keys are demanded
	for _, r := range []string{DenialReasonAccountDisabled, DenialReasonPolicyRefused} {
		rec := without(signInRec(ActionAuthnLoginBasic, r), KeyUserName, KeyLegacyEndUserID, KeyActorClass)
		got := Check(WriterRequest, rec)
		if !has(got, vio(KeyUserName, ReasonMissing)) || !has(got, vio(KeyActorClass, ReasonMissing)) {
			t.Errorf("%s with no caller: %v", r, got)
		}
		// marked, the gap is acknowledged: incomplete, not missing
		if got := Check(WriterRequest, with(rec, attribute.String(KeyIncomplete, "actor"))); has(got, vio(KeyUserName, ReasonMissing)) || !has(got, vio(KeyUserName, ReasonIncomplete)) {
			t.Errorf("%s marked actor: %v", r, got)
		}
	}
	// the exchange's reasons that exist already: both ways stay valid
	for _, r := range []string{DenialReasonSubjectTokenInvalid, DenialReasonSubjectTokenExpired} {
		known := with(signInRec(ActionTokenExchange, r), attribute.String(KeyUserName, "alice"), attribute.String(KeyActorClass, "human"))
		if got := Check(WriterRequest, known); len(got) != 0 {
			t.Errorf("%s with a caller: %v", r, got)
		}
		// no caller and no marker: a gap; marked: acknowledged (incomplete, not missing), as before v0.26.0
		if got := Check(WriterRequest, with(without(known, KeyUserName, KeyLegacyEndUserID, KeyActorClass), attribute.String(KeyIncomplete, "actor,actor_class"))); has(got, vio(KeyUserName, ReasonMissing)) || has(got, vio(KeyActorClass, ReasonMissing)) {
			t.Errorf("%s with no caller, marked: %v", r, got)
		}
		if got := Check(WriterRequest, without(known, KeyUserName)); !has(got, vio(KeyUserName, ReasonMissing)) {
			t.Errorf("%s with no caller and no marker: %v", r, got)
		}
	}
	// a record that is not a refusal has its caller as before
	if got := Check(WriterRequest, without(baseRecord(WriterRequest), KeyUserName, KeyLegacyEndUserID)); !has(got, vio(KeyUserName, ReasonMissing)) {
		t.Errorf("a success without user.name: %v", got)
	}
}

// Emit: an unknown caller is no gap, a known one is, and a summary carries no
// no_trace_context.
func TestSignIn_EmitWritesNoActorAndNoMarkerForAnUnknownCaller(t *testing.T) {
	for _, r := range CallerUnknownReasons() {
		e, rec := newEmitter(t, WithWriter(WriterRequest))
		e.Emit(context.Background(), Event{Action: ActionAuthnLoginBasic, Verb: "post", HTTPMethod: "POST", Outcome: OutcomeDenied, DenialReason: r})
		a := attrs(only(t, rec))
		for _, k := range []string{KeyUserName, KeyUserRoles, KeyActorClass, KeyOnBehalfOf, KeyDelegation, KeyLegacyEndUserID} {
			if _, ok := a[k]; ok {
				t.Errorf("%s: Emit wrote %s", r, k)
			}
		}
		if inc, ok := a[KeyIncomplete]; ok && strings.Contains(inc.AsString(), "actor") {
			t.Errorf("%s: Emit marked the actor: %s", r, inc.AsString())
		}
	}
	// the control: with a reason that is not one of the five, the Emitter's
	// actor is written as usual, and a record with none is marked
	e, rec := newEmitter(t, WithWriter(WriterRequest))
	e.Emit(context.Background(), Event{Action: ActionAuthnLoginBasic, Outcome: OutcomeDenied, DenialReason: DenialReasonAccountDisabled})
	if a := attrs(only(t, rec)); a[KeyUserName].AsString() != testActor {
		t.Errorf("account_disabled: user.name %v", a[KeyUserName])
	}
}

// Rule 3: the account named on a bad_credentials record, and only there.
func TestSignIn_TheAccountIsNamedOnlyWithBadCredentials(t *testing.T) {
	named := with(signInRec(ActionAuthnLoginBasic, DenialReasonBadCredentials),
		attribute.String(KeyAffectedUser, "example-user"), attribute.String(KeyAffectedUserUID, "00000000-0000-4000-8000-0000000000aa"))
	if got := Check(WriterRequest, named); len(got) != 0 {
		t.Errorf("bad_credentials naming the account: %v", got)
	}
	// optional: an account may have no uid, and the name may be absent
	for _, k := range []string{KeyAffectedUser, KeyAffectedUserUID} {
		if got := Check(WriterRequest, without(named, k)); len(got) != 0 {
			t.Errorf("bad_credentials without %s: %v", k, got)
		}
	}
	// the mutation: every other reason forbids both
	for _, r := range SignInReasons() {
		if r == DenialReasonBadCredentials {
			continue
		}
		rec := with(signInRec(ActionAuthnLoginBasic, r), attribute.String(KeyAffectedUser, "example-user"), attribute.String(KeyAffectedUserUID, "00000000-0000-4000-8000-0000000000aa"))
		got := Check(WriterRequest, rec)
		if !has(got, vio(KeyAffectedUser, ReasonUnexpected)) || !has(got, vio(KeyAffectedUserUID, ReasonUnexpected)) {
			t.Errorf("%s naming an account: %v", r, got)
		}
	}
	// and so does a record with no sign-in reason
	if got := Check(WriterRequest, with(baseRecord(WriterRequest), attribute.String(KeyAffectedUser, "bob"))); !has(got, vio(KeyAffectedUser, ReasonUnexpected)) {
		t.Errorf("a call naming an affected user: %v", got)
	}
	// the account's name is the actor on no record: it may not be the caller's
	// own name either, so the existing rule still holds beside it
	// the membership rule of v0.25.0 is unchanged for the action writer
	if got := Check(WriterAction, groupRec(ActionMembershipJoin, RecordPhaseResult, OutcomeSuccess)); len(got) != 0 {
		t.Errorf("a membership.join: %v", got)
	}
	if got := Check(WriterAction, with(baseRecord(WriterAction), attribute.String(KeyAffectedUserUID, exampleUID))); !has(got, vio(KeyAffectedUserUID, ReasonUnexpected)) {
		t.Errorf("a uid on rest.write: %v", got)
	}
}

// The policy code: required with policy_refused, forbidden otherwise, of its own format.
func TestSignIn_PolicyCode(t *testing.T) {
	good := signInRec(ActionAuthnLoginLDAP, DenialReasonPolicyRefused)
	if got := Check(WriterRequest, good); len(got) != 0 {
		t.Errorf("policy_refused with its code: %v", got)
	}
	if got := Check(WriterRequest, without(good, KeyPolicyCode)); !has(got, vio(KeyPolicyCode, ReasonMissing)) {
		t.Errorf("policy_refused without its code: %v", got)
	}
	for _, bad := range []string{"", "Password-Policy", "password_policy", "a b", strings.Repeat("a", 64), "p\u00e9"} {
		if got := Check(WriterRequest, with(good, attribute.String(KeyPolicyCode, bad))); len(got) == 0 {
			t.Errorf("policy code %q conforms", bad)
		}
	}
	for _, r := range SignInReasons() {
		if r == DenialReasonPolicyRefused {
			continue
		}
		if got := Check(WriterRequest, with(signInRec(ActionAuthnLoginBasic, r), attribute.String(KeyPolicyCode, "password-policy"))); !has(got, vio(KeyPolicyCode, ReasonUnexpected)) {
			t.Errorf("%s with a policy code: %v", r, got)
		}
	}
	// the other writers do not write it
	if got := Check(WriterAction, with(baseRecord(WriterAction), attribute.String(KeyPolicyCode, "password-policy"))); !has(got, vio(KeyPolicyCode, ReasonNotForWriter)) {
		t.Errorf("an action writer's policy code: %v", got)
	}
	// Emit writes it when valid and drops it when not
	e, rec := newEmitter(t, WithWriter(WriterRequest))
	e.Emit(context.Background(), Event{Action: ActionAuthnLoginBasic, Outcome: OutcomeDenied, DenialReason: DenialReasonPolicyRefused, PolicyCode: "password-policy"})
	if a := attrs(only(t, rec)); a[KeyPolicyCode].AsString() != "password-policy" {
		t.Errorf("Emit's policy code: %v", a[KeyPolicyCode])
	}
	e, rec = newEmitter(t, WithWriter(WriterRequest))
	e.Emit(context.Background(), Event{Action: ActionAuthnLoginBasic, Outcome: OutcomeDenied, DenialReason: DenialReasonPolicyRefused, PolicyCode: "Not A Code"})
	if _, ok := attrs(only(t, rec))[KeyPolicyCode]; ok {
		t.Error("Emit wrote an invalid policy code")
	}
}

// Rule 5: the summary of repeated attempts.
func TestSignIn_Summary(t *testing.T) {
	good := summaryRec(ActionAuthnLoginBasic, DenialReasonBadCredentials)
	if got := Check(WriterRequest, good); len(got) != 0 {
		t.Fatalf("a summary: %v", got)
	}
	// every reason that may be on a refusal may be on its summary
	for _, a := range SignInActions() {
		for _, r := range SignInReasons() {
			if got := Check(WriterRequest, summaryRec(a, r)); len(got) != 0 {
				t.Errorf("a summary of %s refused %s: %v", a, r, got)
			}
		}
	}
	// all three or none
	for _, k := range []string{KeyRepeatedCount, KeyRepeatedFirstTime, KeyRepeatedLastTime} {
		if got := Check(WriterRequest, without(good, k)); !has(got, vio(k, ReasonMissing)) {
			t.Errorf("a summary without %s: %v", k, got)
		}
		alone := without(good, KeyRepeatedCount, KeyRepeatedFirstTime, KeyRepeatedLastTime)
		alone = with(alone, attribute.Int64(k, 2))
		if got := Check(WriterRequest, alone); len(got) == 0 {
			t.Errorf("%s alone conforms", k)
		}
	}
	// a record that is no summary has none of them: three keys of none
	one := signInRec(ActionAuthnLoginBasic, DenialReasonBadCredentials)
	if got := Check(WriterRequest, one); len(got) != 0 {
		t.Errorf("one attempt: %v", got)
	}
	// the count is at least 1; the last is not before the first
	if got := Check(WriterRequest, with(good, attribute.Int64(KeyRepeatedCount, 0))); !has(got, vio(KeyRepeatedCount, ReasonOutOfRange)) {
		t.Errorf("count 0: %v", got)
	}
	if got := Check(WriterRequest, with(good, attribute.Int64(KeyRepeatedCount, 1))); len(got) != 0 {
		t.Errorf("count 1: %v", got)
	}
	if got := Check(WriterRequest, with(good, attribute.Int64(KeyRepeatedLastTime, 1766361600000000000))); !has(got, vio(KeyRepeatedLastTime, ReasonOutOfRange)) {
		t.Errorf("last before first: %v", got)
	}
	if got := Check(WriterRequest, with(good, attribute.Int64(KeyRepeatedLastTime, 1766361601000000000))); len(got) != 0 {
		t.Errorf("last equal to first: %v", got)
	}
	// only on a denied record of the request writer
	if got := Check(WriterRequest, with(good, attribute.String(KeyOutcome, OutcomeSuccess), attribute.String(KeyLegacyOutcome, OutcomeSuccess))); !has(got, vio(KeyRepeatedCount, ReasonUnexpected)) {
		t.Errorf("a summary that is not denied: %v", got)
	}
	if got := Check(WriterAction, with(baseRecord(WriterAction), attribute.Int64(KeyRepeatedCount, 3))); !has(got, vio(KeyRepeatedCount, ReasonNotForWriter)) {
		t.Errorf("an action writer's summary: %v", got)
	}
	// the mutation: on a summary the keys of one attempt's request are
	// forbidden; on one attempt they are required, and a summary's absence is no gap
	forbidden := map[string]attribute.KeyValue{
		KeyHTTPMethod:          attribute.String(KeyHTTPMethod, "POST"),
		KeyRequestURI:          attribute.String(KeyRequestURI, "/login"),
		KeyURLPath:             attribute.String(KeyURLPath, "/login"),
		KeySourceIPs:           attribute.StringSlice(KeySourceIPs, []string{"203.0.113.7"}),
		KeyClientAddress:       attribute.String(KeyClientAddress, "203.0.113.7"),
		KeyUserAgent:           attribute.String(KeyUserAgent, "example-browser/1.0"),
		KeyRequestReceivedTime: attribute.Int64(KeyRequestReceivedTime, 1766361601000000000),
		KeySessionID:           attribute.String(KeySessionID, "s1"),
		KeyHTTPMethodOriginal:  attribute.String(KeyHTTPMethodOriginal, "get"),
		KeyClientSource:        attribute.String(KeyClientSource, "agent"),
		KeyClientRejected:      attribute.Bool(KeyClientRejected, false),
	}
	for k, kv := range forbidden {
		bad := with(good, kv)
		if k == KeyHTTPMethodOriginal {
			bad = with(bad, attribute.String(KeyHTTPMethod, "_OTHER"))
		}
		if got := Check(WriterRequest, bad); !has(got, vio(k, ReasonUnexpected)) {
			t.Errorf("a summary with %s: %v", k, got)
		}
	}
	for _, k := range []string{KeyHTTPMethod, KeyRequestURI, KeySourceIPs, KeySessionID} {
		if got := Check(WriterRequest, without(one, k)); !has(got, vio(k, ReasonMissing)) {
			t.Errorf("one attempt without %s: %v", k, got)
		}
	}
	// no target on a summary, and no target marker; one attempt needs its target
	if got := Check(WriterRequest, without(one, KeyURLPath)); !has(got, vio(RuleTarget, ReasonMissing)) {
		t.Errorf("one attempt with no target: %v", got)
	}
}

func TestSignIn_EmitOfASummaryAddsNoMarkerAndNoTraceContext(t *testing.T) {
	first := time.Unix(1766361601, 0)
	last := first.Add(58 * time.Second)
	for _, w := range []Writer{WriterRequest, ""} {
		var opts []Option
		if w != "" {
			opts = append(opts, WithWriter(w))
		}
		e, rec := newEmitter(t, opts...)
		e.Emit(context.Background(), Event{Action: ActionAuthnLoginBasic, Verb: "post", Outcome: OutcomeDenied, DenialReason: DenialReasonBadCredentials,
			Repeated: &Repeated{Count: 41, First: first, Last: last}})
		a := attrs(only(t, rec))
		if _, ok := a[KeyNoTraceContext]; ok {
			t.Errorf("writer %q: a summary is flagged no_trace_context", w)
		}
		if inc, ok := a[KeyIncomplete]; ok {
			t.Errorf("writer %q: a summary is marked %s", w, inc.AsString())
		}
		if a[KeyRepeatedCount].AsInt64() != 41 || a[KeyRepeatedFirstTime].AsInt64() != first.UnixNano() || a[KeyRepeatedLastTime].AsInt64() != last.UnixNano() {
			t.Errorf("writer %q: the repeated keys: %v", w, a)
		}
	}
	// the control: a single attempt with no trace context is flagged, as before
	e, rec := newEmitter(t, WithWriter(WriterRequest))
	e.Emit(context.Background(), Event{Action: ActionAuthnLoginBasic, Outcome: OutcomeDenied, DenialReason: DenialReasonBadCredentials})
	if _, ok := attrs(only(t, rec))[KeyNoTraceContext]; !ok {
		t.Error("a single attempt with no trace context is not flagged")
	}
	// a summary with a missing part is reported by Check, not repaired
	e, rec = newEmitter(t, WithWriter(WriterRequest))
	e.Emit(context.Background(), Event{Action: ActionAuthnLoginBasic, Outcome: OutcomeDenied, DenialReason: DenialReasonBadCredentials,
		Repeated: &Repeated{Count: 0, First: first, Last: last}})
	if _, ok := attrs(only(t, rec))[KeyRepeatedCount]; ok {
		t.Error("Emit wrote a count below 1")
	}
}

// requestDenialReasons is the closed set of krateo.audit.denial_reason for the
// request writer.
func requestDenialReasons(t *testing.T) []string {
	t.Helper()
	for _, k := range Keys() {
		if k.Name == KeyDenialReason {
			return k.Writers[WriterRequest].Values
		}
	}
	t.Fatal("no denial_reason key")
	return nil
}

// authn#255: krateo.audit.authentication.methods, the ways a person proved who
// they are.
func TestSignIn_Methods(t *testing.T) {
	m := func(v ...string) attribute.KeyValue { return attribute.StringSlice(KeyAuthenticationMethods, v) }
	success := func(action string, methods ...string) []attribute.KeyValue {
		r := with(without(signInRec(action, DenialReasonAccountDisabled), KeyDenialReason, KeyHTTPStatusCode),
			attribute.String(KeyOutcome, OutcomeSuccess), attribute.String(KeyLegacyOutcome, OutcomeSuccess))
		if len(methods) > 0 {
			r = with(r, m(methods...))
		}
		return r
	}
	if got := MethodsActions(); !slices.Equal(got, []string{"authn.login.basic", "authn.login.ldap", "authn.login.oidc", "authn.login.oauth", "authn.login.serviceaccount", "authn.stepup.oidc"}) {
		t.Errorf("MethodsActions() = %v", got)
	}
	// good: on a success of each action, any of the five values, together as the schema allows
	for _, a := range MethodsActions() {
		for _, ms := range [][]string{{"password"}, {"password", "otp"}, {"security_key"}, {"external_idp"}, {"external_idp", "external_second_factor"},
			{"external_second_factor", "otp"}, {"external_idp", "security_key"}, {"password", "security_key"}} {
			if got := Check(WriterRequest, success(a, ms...)); len(got) != 0 {
				t.Errorf("%s with %v: %v", a, ms, got)
			}
		}
		// absent is not stated: no gap
		if got := Check(WriterRequest, success(a)); len(got) != 0 {
			t.Errorf("%s with no methods: %v", a, got)
		}
	}
	// bad: a value outside the five, a repeated value, an empty list
	for _, bad := range [][]string{{"passkey"}, {"password", "Password"}, {""}, {"password,otp"}} {
		if got := Check(WriterRequest, success(ActionAuthnLoginBasic, bad...)); !has(got, vio(KeyAuthenticationMethods, ReasonBadFormat)) && !has(got, vio(KeyAuthenticationMethods, ReasonEmpty)) {
			t.Errorf("methods %q conform: %v", bad, got)
		}
	}
	if got := Check(WriterRequest, success(ActionAuthnLoginBasic, "password", "otp", "password")); !has(got, vio(KeyAuthenticationMethods, ReasonDuplicate)) {
		t.Errorf("a repeated value: %v", got)
	}
	if got := Check(WriterRequest, with(success(ActionAuthnLoginBasic), attribute.StringSlice(KeyAuthenticationMethods, nil))); len(got) == 0 {
		t.Error("an empty list conforms")
	}
	// the refusal of a known caller, password included
	deniedKnown := with(signInRec(ActionAuthnLoginBasic, DenialReasonSignInMethodNotAllowed), m("password"))
	if got := Check(WriterRequest, deniedKnown); len(got) != 0 {
		t.Errorf("sign_in_method_not_allowed with password: %v", got)
	}
	// the mutation: forbidden while the caller is unknown, and on a summary
	for _, r := range CallerUnknownReasons() {
		if got := Check(WriterRequest, with(signInRec(ActionAuthnLoginBasic, r), m("password"))); !has(got, vio(KeyAuthenticationMethods, ReasonUnexpected)) {
			t.Errorf("%s with methods: %v", r, got)
		}
	}
	if got := Check(WriterRequest, with(summaryRec(ActionAuthnLoginBasic, DenialReasonAccountDisabled), m("password"))); !has(got, vio(KeyAuthenticationMethods, ReasonUnexpected)) {
		t.Errorf("a summary with methods: %v", got)
	}
	// and on any other action, and on a service account's login the field is allowed but left out by the writer
	for _, a := range []string{"call", "token.exchange", "grant.exchange", "authn.delegate"} {
		if got := Check(WriterRequest, with(signInRec(a, DenialReasonAccountDisabled), m("password"))); !has(got, vio(KeyAuthenticationMethods, ReasonUnexpected)) {
			t.Errorf("%s with methods: %v", a, got)
		}
	}
	if got := Check(WriterGateway, with(baseRecord(WriterGateway), m("password"))); !has(got, vio(KeyAuthenticationMethods, ReasonNotForWriter)) {
		t.Errorf("the gateway writer's methods: %v", got)
	}
	// a further value is one edit of the pattern: every value the validator knows is the schema's
	for _, v := range []string{"password", "otp", "security_key", "external_idp", "external_second_factor"} {
		if !ValidAuthenticationMethod(v) {
			t.Errorf("%s is not a method", v)
		}
	}
	// insufficient_assurance, which exists already, is allowed on a login and needs no action binding
	if got := Check(WriterRequest, with(signInRec(ActionAuthnLoginBasic, DenialReasonInsufficientAssurance), m("password"))); len(got) != 0 {
		t.Errorf("insufficient_assurance on a login: %v", got)
	}
}

// A summary of wrong passwords may name the account, as stored: the group is
// of one account (everything the summary states is true for all attempts).
func TestSignIn_SummaryNamesTheAccountWithBadCredentials(t *testing.T) {
	named := with(summaryRec(ActionAuthnLoginBasic, DenialReasonBadCredentials),
		attribute.String(KeyAffectedUser, "example-user"),
		attribute.String(KeyAffectedUserUID, "00000000-0000-4000-8000-0000000000aa"))
	if got := Check(WriterRequest, named); len(got) != 0 {
		t.Errorf("a bad_credentials summary naming the account: %v", got)
	}
	other := with(summaryRec(ActionAuthnLoginBasic, DenialReasonUnknownAccount), attribute.String(KeyAffectedUser, "example-user"))
	if got := Check(WriterRequest, other); !has(got, vio(KeyAffectedUser, ReasonUnexpected)) {
		t.Errorf("an unknown_account summary naming an account: %v", got)
	}
}

// authn#258: reserved_group is a request reason of a known caller, treated like
// system_group and platform_group.
func TestSignIn_ReservedGroup(t *testing.T) {
	for _, l := range [][]string{SignInReasons(), CallerUnknownReasons()} {
		if slices.Contains(l, DenialReasonReservedGroup) {
			t.Errorf("reserved_group is in %v", l)
		}
	}
	for _, a := range []string{ActionAuthnLoginBasic, ActionAuthnLoginOIDC, ActionAuthnStepupOIDC, "authn.delegate", "call"} {
		r := with(signInRec(a, DenialReasonAccountDisabled), attribute.String(KeyDenialReason, DenialReasonReservedGroup))
		if got := Check(WriterRequest, r); len(got) != 0 {
			t.Errorf("reserved_group on %s: %v", a, got)
		}
	}
}
