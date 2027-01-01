package audit

import (
	"slices"

	"github.com/krateo-platformops/audit/internal/record"
)

// The krateo.action of authn's calls that end a sign-in (v0.29.0, authn#260):
// authn.session.end removes the credentials of a person's sign-in and may block
// the person from signing in again, authn.session.unblock lifts the block. The
// record's actor is the service that called authn; the person is
// krateo.audit.affected_user.name. SessionActions lists both.
const (
	ActionAuthnSessionEnd     = "authn.session.end"
	ActionAuthnSessionUnblock = "authn.session.unblock"
	// MarkerAffectedUserClaim is the marker of an authn.session.end success
	// that removed credentials, of an authn.username.move success or of an
	// authn.username.retire success that changed something (both v0.38.0), and whose record lacks
	// krateo.audit.affected_user.claim: the credentials held none, or one that
	// is not of its format.
	MarkerAffectedUserClaim = "affected_user_claim"
)

// ActionAuthnDelegate is the krateo.action of authn's /delegate exchange of a
// token (it has been written since v0.7.0; the constant is new in v0.29.0). A
// /delegate that works on a credential is ActionAuthnDelegateCredential.
const ActionAuthnDelegate = "authn.delegate"

var sessionActions = []string{ActionAuthnSessionEnd, ActionAuthnSessionUnblock}

// ActionAuthnLogout is the krateo.action of a person ending their own access
// (v0.31.0): the actor is the person (class human), no one else is named, so
// affected_user.*, session.signin_blocked and asserted.cause_ref.* are refused.
// It is not one of SessionActions, which all name an affected person; it is
// one of LogoutActions and, with authn.session.end, of the actions that count
// the credentials they removed.
const ActionAuthnLogout = "authn.logout"

var logoutActions = []string{ActionAuthnLogout}

// ActionAuthnUsernameLookup is the krateo.action of authn's lookup of which
// platform names belong to an identity (v0.31.0). The record says what was
// asked for (krateo.audit.lookup.identity_claim) and how many names were
// found (krateo.audit.lookup.names_found), both required with the outcome
// success; the identity's claim as authn holds it
// (krateo.audit.affected_user.claim) may be written only when at least one name
// was found. It names no person.
const ActionAuthnUsernameLookup = "authn.username.lookup"

// LogoutActions returns authn.logout (v0.31.0).
func LogoutActions() []string { return slices.Clone(logoutActions) }

// removalActions are the actions that remove the credentials of a sign-in and
// say how many: authn.session.end and authn.logout.
var removalActions = []string{ActionAuthnSessionEnd, ActionAuthnLogout}

// SessionActions returns authn.session.end and authn.session.unblock (v0.29.0):
// the actions that name the person in krateo.audit.affected_user.name (required with outcome success, otherwise written when known)
// and may carry krateo.audit.affected_user.claim, the asserted cause
// (krateo.audit.asserted.cause_ref.*) and the denial reason
// session_end_not_allowed.
func SessionActions() []string { return slices.Clone(sessionActions) }

// noChangeActions are the actions krateo.audit.no_change may be written on.
var noChangeActions = append(slices.Clone(usernameReservationActions), ActionAuthnSessionUnblock, ActionAuthnLogout, ActionAuthnUsernameMove, ActionAuthnUsernameRetire)

// NoChangeActions returns the krateo.action values krateo.audit.no_change may be
// written on, with the outcome success: authn.username.reserve and
// authn.username.release (v0.27.0), authn.session.unblock (v0.29.0, nothing
// was blocked), authn.logout (v0.31.0, nothing of the sign-in was left),
// authn.username.move (v0.38.0, the username already belonged to that account)
// and authn.username.retire (v0.38.0, the username was already retired).
func NoChangeActions() []string { return slices.Clone(noChangeActions) }

// sessionReasons are the denial reasons v0.29.0 adds for the request writer's
// records about ending a sign-in. The caller is known in each of them.
var sessionReasons = []string{DenialReasonSessionEndNotAllowed, DenialReasonSessionEnded, DenialReasonAccountBlocked}

// boundReasons are the denial reasons that may be written on certain actions
// only: the eight sign-in reasons, the three of v0.29.0, the lookup's own,
// the nine of a move of a username and the six of its retirement (v0.38.0).
var boundReasons = slices.Concat(signInReasons, sessionReasons, []string{DenialReasonUsernameLookupNotAllowed}, usernameMoveReasons, usernameRetireReasons)

// SessionReasons returns the three denial reasons v0.29.0 adds for the request
// writer about ending a sign-in: session_end_not_allowed (on SessionActions),
// session_ended (a token or a sign-in under way refused because the person's
// sign-in had been ended) and account_blocked (the person is blocked on this
// installation; account_disabled keeps meaning disabled at the identity
// source). ReasonActions says on which actions each may be written.
func SessionReasons() []string { return slices.Clone(sessionReasons) }

// BoundReasons returns the denial reasons that may be written on certain actions
// only (ReasonActions): SignInReasons, SessionReasons, username_lookup_not_allowed,
// UsernameMoveReasons and UsernameRetireReasons. On any other action
// Check reports them unexpected (the condition bound_reason_off_action).
func BoundReasons() []string { return slices.Clone(boundReasons) }

// boundReasonOffAction reports whether the record carries a bound reason on an
// action that may not carry that reason (ReasonActions).
func boundReasonOffAction(rec *record.Record) bool {
	r := strOf(rec, KeyDenialReason)
	if r == DenialReasonUsernameCheckNotAllowed {
		// the check's reason; the lookup has its own (v0.32.0)
		return actionIs(rec, ActionAuthnUsernameLookup)
	}
	if r == DenialReasonDryRunNotExecuted {
		// a move says it with krateo.audit.dry_run (v0.38.0)
		return actionIs(rec, ActionAuthnUsernameMove)
	}
	if !slices.Contains(boundReasons, r) {
		return false
	}
	return !actionIs(rec, ReasonActions(r)...)
}

// sessionKeys are the keys of v0.29.0 that only the request writer has, on the
// actions of SessionActions, and those of a move and a retirement of a username (v0.38.0): Emit drops them for any other declared writer.
var sessionKeys = map[string]bool{
	KeyLookupIdentityClaim: true, KeyLookupNamesFound: true,
	KeyAffectedUserClaim: true, KeySessionSigninBlocked: true, KeySessionCredentialsRemoved: true,
	KeySessionCredentialsRemaining: true, KeySessionIssuedBefore: true,
	KeyAssertedCauseAPIGroup: true, KeyAssertedCauseAPIVersion: true, KeyAssertedCauseResource: true,
	KeyAffectedUserNoClaim: true,
	KeyMovedToClaim:        true, KeyMoveReason: true, KeyAssertedReference: true,
	KeyAssertedCauseNamespace: true, KeyAssertedCauseName: true, KeyAssertedCauseUID: true, KeyAssertedCauseGeneration: true,
}

// sessionClaimRequired is the condition session_claim_required.
func sessionClaimRequired(present *record.Record) bool {
	n, ok := intOf(present, KeySessionCredentialsRemoved)
	return actionIs(present, ActionAuthnSessionEnd) && strOf(present, KeyOutcome) == OutcomeSuccess && ok && n >= 1
}
