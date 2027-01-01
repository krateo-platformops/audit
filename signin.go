package audit

import (
	"slices"
	"time"

	"go.opentelemetry.io/otel/attribute"

	"github.com/krateo-platformops/audit/internal/record"
)

// The krateo.action literals of a sign-in (v0.26.0): authn's four logins, the
// ServiceAccount login and OIDC step-up. They are the request writer's. The
// two exchanges that may be refused for a sign-in reason, token.exchange and
// grant.exchange, are ActionTokenExchange and ActionGrantExchange.
const (
	// ActionAuthnLoginBasic: a login with a username and a password.
	ActionAuthnLoginBasic = "authn.login.basic"
	// ActionAuthnLoginLDAP: a login against a directory.
	ActionAuthnLoginLDAP = "authn.login.ldap"
	// ActionAuthnLoginOIDC: a login through an OpenID Connect provider.
	ActionAuthnLoginOIDC = "authn.login.oidc"
	// ActionAuthnLoginOAuth: a login through an OAuth provider.
	ActionAuthnLoginOAuth = "authn.login.oauth"
	// ActionAuthnLoginServiceAccount: a ServiceAccount's login.
	ActionAuthnLoginServiceAccount = "authn.login.serviceaccount"
	// ActionAuthnStepupOIDC: an OpenID Connect step-up of a signed-in session.
	ActionAuthnStepupOIDC = "authn.stepup.oidc"
)

// ActionAuthnDelegateCredential is the krateo.action of authn's /delegate when
// it works on a credential (v0.26.0 writes policy_refused on it, and on no other
// action beyond the sign-in ones).
const ActionAuthnDelegateCredential = "authn.delegate.credential" // #nosec G101 -- an action name, never a credential

// The krateo.action of authn's reserved names (v0.27.0): POST /usernames/reserve
// and POST /usernames/release. UsernameReservationActions lists both.
const (
	ActionAuthnUsernameReserve = "authn.username.reserve"
	ActionAuthnUsernameRelease = "authn.username.release"
)

var usernameReservationActions = []string{ActionAuthnUsernameReserve, ActionAuthnUsernameRelease}

// UsernameReservationActions returns authn.username.reserve and
// authn.username.release (v0.27.0): the actions krateo.audit.reserved_for.claim
// and krateo.audit.no_change may be written on.
func UsernameReservationActions() []string { return slices.Clone(usernameReservationActions) }

// The five ways a person proves who they are at a sign-in (format
// authentication_method, v0.26.0), the values of
// krateo.audit.authentication.methods. AuthenticationMethods lists them all.
const (
	// AuthenticationMethodPassword: a password.
	AuthenticationMethodPassword = "password"
	// AuthenticationMethodOTP: a one-time code.
	AuthenticationMethodOTP = "otp"
	// AuthenticationMethodSecurityKey: a WebAuthn credential of any kind: a
	// hardware key, one on the device, or one synchronised in software. It says
	// nothing about hardware.
	AuthenticationMethodSecurityKey = "security_key"
	// AuthenticationMethodExternalIDP: signed in through the customer's own
	// identity system. It says nothing about a factor.
	AuthenticationMethodExternalIDP = "external_idp"
	// AuthenticationMethodExternalSecondFactor: the customer's identity system
	// also confirmed a second factor, and our identity provider vouches for it;
	// which one is not known.
	AuthenticationMethodExternalSecondFactor = "external_second_factor"
)

var authenticationMethods = []string{AuthenticationMethodPassword, AuthenticationMethodOTP, AuthenticationMethodSecurityKey,
	AuthenticationMethodExternalIDP, AuthenticationMethodExternalSecondFactor}

// AuthenticationMethods returns the five values of format authentication_method,
// the ones ValidAuthenticationMethod accepts and no others. What counts as a
// proven second factor is otp, security_key or external_second_factor;
// password alone, or external_idp alone, is not one.
func AuthenticationMethods() []string { return slices.Clone(authenticationMethods) }

// callerUnknownReasons are the denial reasons of a sign-in refused before any
// account was identified: no one is the caller, so the record carries no actor.
var callerUnknownReasons = []string{DenialReasonBadCredentials, DenialReasonUnknownAccount, DenialReasonAmbiguousAccount,
	DenialReasonCodeRejected, DenialReasonIdTokenRejected}

// signInReasons are the eight denial reasons v0.26.0 adds for a refused
// sign-in: the five with an unknown caller, then account_disabled (the caller
// is known), policy_refused (it carries krateo.audit.policy_code) and
// sign_in_method_not_allowed (the caller is known).
var signInReasons = append(slices.Clone(callerUnknownReasons), DenialReasonAccountDisabled, DenialReasonPolicyRefused, DenialReasonSignInMethodNotAllowed)

// callerOptionalReasons and callerOptionalActions are the refusals of a
// credential exchange whose subject token was not accepted: nobody is known, yet
// a writer may name one. They are NOT in callerUnknownReasons: there a present
// name would be unexpected.
var callerOptionalReasons = []string{DenialReasonSubjectTokenInvalid, DenialReasonSubjectTokenExpired}
var callerOptionalActions = []string{ActionTokenExchange, ActionGrantExchange, ActionAuthnUsernameMove}

// signInActions are the krateo.action values that may carry a sign-in reason.
var signInActions = []string{ActionAuthnLoginBasic, ActionAuthnLoginLDAP, ActionAuthnLoginOIDC, ActionAuthnLoginOAuth,
	ActionAuthnLoginServiceAccount, ActionAuthnStepupOIDC, ActionTokenExchange, ActionGrantExchange}

// methodsActions are the krateo.action values that may carry
// krateo.audit.authentication.methods: authn's logins and OIDC step-up.
var methodsActions = []string{ActionAuthnLoginBasic, ActionAuthnLoginLDAP, ActionAuthnLoginOIDC, ActionAuthnLoginOAuth,
	ActionAuthnLoginServiceAccount, ActionAuthnStepupOIDC}

// methodsCallActions are the calls of a signed-in person that may carry it too:
// snowplow's (v0.33.0) and the move of a username (v0.38.0).
var methodsCallActions = []string{"call", "call.dryRun", "restaction", "restaction.dryRun", ActionAuthnUsernameMove}

// MethodsCallActions returns the krateo.action values, beside MethodsActions,
// that may carry krateo.audit.authentication.methods, .time and .step_up: call,
// call.dryRun, restaction and restaction.dryRun (v0.33.0) and
// authn.username.move (v0.38.0).
func MethodsCallActions() []string { return slices.Clone(methodsCallActions) }

// MethodsActions returns the krateo.action values that may carry
// krateo.audit.authentication.methods (v0.26.0, authn#255): the five logins and
// the OIDC step-up. The key is also forbidden while the caller is unknown and on
// a summary of repeated attempts (the condition methods_allowed).
func MethodsActions() []string { return slices.Clone(methodsActions) }

// CallerOptionalReasons returns the denial reasons of an exchange whose subject
// token was not accepted (v0.26.0): subject_token_invalid and
// subject_token_expired. With CallerOptionalActions they make the condition
// caller_optional: user.name, user.roles and krateo.audit.actor_class may be
// absent, with no marker, and may be present. Not CallerUnknownReasons: there a
// present name would be unexpected.
func CallerOptionalReasons() []string { return slices.Clone(callerOptionalReasons) }

// CallerOptionalActions returns the krateo.action values on which
// CallerOptionalReasons leave the caller optional: token.exchange,
// grant.exchange and, from v0.38.0, authn.username.move, whose record then says
// nothing of whom or what was asked for either. On any other action (authn.delegate, for one) a missing
// user.name is a gap and needs the marker.
func CallerOptionalActions() []string { return slices.Clone(callerOptionalActions) }

// ReasonActions returns the krateo.action values a bound denial reason may be
// written on, for a reason of BoundReasons; nil for any other (those are bound to
// no action). For the eight sign-in reasons (v0.26.0) it is SignInActions, and
// for policy_refused also authn.delegate.credential. For the reasons of v0.29.0:
// session_end_not_allowed on SessionActions; session_ended on SignInActions (the
// five logins, the OIDC step-up and both token exchanges) and on authn.delegate
// and authn.delegate.credential (and, from v0.31.0, authn.logout and snowplow's call, call.dryRun, export, debug.shadowParity and restaction, and from v0.33.0 restaction.dryRun); account_blocked on the logins, the OIDC step-up
// (MethodsActions) and authn.delegate and authn.delegate.credential. From v0.32.0
// username_lookup_not_allowed on authn.username.lookup only; username_check_not_allowed,
// bound to no action, is refused on authn.username.lookup (Check reports it unexpected). From v0.38.0
// those of UsernameMoveReasons on authn.username.move only, those of
// UsernameRetireReasons on authn.username.retire only, and session_ended and
// account_blocked on the move too (of the caller); dry_run_not_executed, bound to
// no action, is refused on the move.
func ReasonActions(reason string) []string {
	switch {
	case reason == DenialReasonSessionEndNotAllowed:
		return slices.Clone(sessionActions)
	case reason == DenialReasonSessionEnded:
		return append(slices.Clone(signInActions), ActionAuthnDelegate, ActionAuthnDelegateCredential, ActionAuthnLogout, "call", "call.dryRun", "export", "debug.shadowParity", "restaction", "restaction.dryRun", ActionAuthnUsernameMove)
	case reason == DenialReasonAccountBlocked:
		return append(slices.Clone(methodsActions), ActionAuthnDelegate, ActionAuthnDelegateCredential, ActionAuthnUsernameMove)
	case reason == DenialReasonUsernameLookupNotAllowed:
		return []string{ActionAuthnUsernameLookup}
	case slices.Contains(usernameMoveReasons, reason):
		return []string{ActionAuthnUsernameMove}
	case slices.Contains(usernameRetireReasons, reason):
		return []string{ActionAuthnUsernameRetire}
	case !slices.Contains(signInReasons, reason):
		return nil
	case reason == DenialReasonPolicyRefused:
		return append(slices.Clone(signInActions), ActionAuthnDelegateCredential)
	}
	return slices.Clone(signInActions)
}

// CallerUnknownReasons returns the denial reasons of a refused sign-in whose
// caller was never identified (v0.26.0): bad_credentials, unknown_account,
// ambiguous_account, code_rejected and id_token_rejected. On such a record
// user.name, user.roles, krateo.audit.actor_class, krateo.audit.on_behalf_of.user.name
// and krateo.audit.delegation are forbidden, and their absence is no gap:
// Check demands no marker and Emit writes none. account_disabled is not among
// them: its caller is known. The condition is caller_known.
func CallerUnknownReasons() []string { return slices.Clone(callerUnknownReasons) }

// SignInReasons returns the eight denial reasons v0.26.0 adds for a refused
// sign-in: CallerUnknownReasons, then account_disabled, policy_refused and
// sign_in_method_not_allowed (the caller is known).
// They are written on a record whose krateo.action is one of SignInActions;
// on any other action Check reports the reason unexpected.
func SignInReasons() []string { return slices.Clone(signInReasons) }

// SignInActions returns the krateo.action values that may carry a sign-in
// reason: the six of authn's logins and step-up, token.exchange and
// grant.exchange (v0.26.0).
func SignInActions() []string { return slices.Clone(signInActions) }

// validMethods reports whether every element is of format authentication_method
// and none repeats.
func validMethods(methods []string) bool {
	for i, m := range methods {
		if !ValidAuthenticationMethod(m) || slices.Contains(methods[:i], m) {
			return false
		}
	}
	return true
}

// repeatedPrefix is the prefix of the three keys of a summary of repeated
// attempts.
const repeatedPrefix = "krateo.audit.repeated."

// callerUnknown reports whether the record's denial reason is one of
// CallerUnknownReasons.
func callerUnknown(present *record.Record) bool {
	r, ok := present.Get(KeyDenialReason)
	return ok && r.Type() == attribute.STRING && slices.Contains(callerUnknownReasons, r.AsString())
}

// callerOptional reports whether the record is a refused exchange of a subject
// token that was not accepted: a reason of CallerOptionalReasons on an action of
// CallerOptionalActions.
func callerOptional(present *record.Record) bool {
	r, ok := present.Get(KeyDenialReason)
	return ok && r.Type() == attribute.STRING && slices.Contains(callerOptionalReasons, r.AsString()) &&
		actionIs(present, callerOptionalActions...)
}

// signInOffAction reports whether the record carries a sign-in reason on an
// action that may not carry that reason (ReasonActions).
func signInOffAction(present *record.Record) bool {
	r, ok := present.Get(KeyDenialReason)
	if !ok || r.Type() != attribute.STRING || !slices.Contains(signInReasons, r.AsString()) {
		return false
	}
	return !actionIs(present, ReasonActions(r.AsString())...)
}

// isRepeated reports whether the record carries any of the three keys of a
// summary of repeated attempts.
func isRepeated(present map[string]attribute.Value) bool {
	for k := range present {
		if len(k) >= len(repeatedPrefix) && k[:len(repeatedPrefix)] == repeatedPrefix {
			return true
		}
	}
	return false
}

// Repeated says that a record stands for several refused attempts that were
// not recorded one by one (v0.26.0): a writer that refuses the same failed
// sign-in many times in a short time writes the first attempt of a group as a
// record of its own, and the attempts after it as one summary. The count is
// per writer process; a reader adds the summaries of every process to the
// single records, and a crash loses the pending count. On a summary the keys
// of one attempt's request (the addresses, the user agent, the received time,
// the method, the URI and the path, the session id, the client provenance)
// are not written, and Emit adds neither no_trace_context nor a marker for
// them.
type Repeated struct {
	Count int64     // krateo.audit.repeated.count: at least 1
	First time.Time // krateo.audit.repeated.first_time_unix_nano
	Last  time.Time // krateo.audit.repeated.last_time_unix_nano: not before First
}
