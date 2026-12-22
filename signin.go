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

// callerUnknownReasons are the denial reasons of a sign-in refused before any
// account was identified: no one is the caller, so the record carries no actor.
var callerUnknownReasons = []string{DenialReasonBadCredentials, DenialReasonUnknownAccount, DenialReasonAmbiguousAccount,
	DenialReasonCodeRejected, DenialReasonIdTokenRejected}

// signInReasons are the eight denial reasons v0.26.0 adds for a refused
// sign-in: the five with an unknown caller, then account_disabled (the caller
// is known), policy_refused (it carries krateo.audit.policy_code) and
// sign_in_method_not_allowed (the caller is known).
var signInReasons = append(slices.Clone(callerUnknownReasons), DenialReasonAccountDisabled, DenialReasonPolicyRefused, DenialReasonSignInMethodNotAllowed)

// signInActions are the krateo.action values that may carry a sign-in reason.
var signInActions = []string{ActionAuthnLoginBasic, ActionAuthnLoginLDAP, ActionAuthnLoginOIDC, ActionAuthnLoginOAuth,
	ActionAuthnLoginServiceAccount, ActionAuthnStepupOIDC, ActionTokenExchange, ActionGrantExchange}

// methodsActions are the krateo.action values that may carry
// krateo.audit.authentication.methods: authn's logins and OIDC step-up.
var methodsActions = []string{ActionAuthnLoginBasic, ActionAuthnLoginLDAP, ActionAuthnLoginOIDC, ActionAuthnLoginOAuth,
	ActionAuthnLoginServiceAccount, ActionAuthnStepupOIDC}

// MethodsActions returns the krateo.action values that may carry
// krateo.audit.authentication.methods (v0.26.0, authn#255): the five logins and
// the OIDC step-up. The key is also forbidden while the caller is unknown and on
// a summary of repeated attempts (the condition methods_allowed).
func MethodsActions() []string { return slices.Clone(methodsActions) }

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

// signInOffAction reports whether the record carries a sign-in reason on an
// action that may not carry one.
func signInOffAction(present *record.Record) bool {
	r, ok := present.Get(KeyDenialReason)
	return ok && r.Type() == attribute.STRING && slices.Contains(signInReasons, r.AsString()) && !actionIs(present, signInActions...)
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
