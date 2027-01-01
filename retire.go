package audit

import (
	"slices"
	"strings"

	"github.com/krateo-platformops/audit/internal/record"
)

// ActionAuthnUsernameRetire is the krateo.action of authn's call with which a
// service retires a username (v0.38.0), the request writer's: only the name is
// kept, and nobody gets it. One record at the end of each call, whatever its
// outcome. The actor is the service that called authn; Event.AffectedUser is the
// username, the object its Person (Event.Resource and the fields beside it), and
// Event.AssertedCause what the caller said caused the call.
//
// Event.AffectedUserClaim is the account authn itself read as the username's,
// never the one the caller named. It is written only where authn has read it: on
// the success that retired the username (required, or marked
// MarkerAffectedUserClaim when it cannot be written; or Event.AffectedUserNoClaim
// says that no account is known for the username), on a failure when known, and on
// a refusal with DenialReasonRetireNotBlocked, DenialReasonRetireNotEnded or
// DenialReasonRetireClaimantMismatch. With Event.NoChange, any other reason or
// any other outcome Emit leaves it out, with no mark. Event.IdentityClaim is
// never written on a retirement.
//
// Event.SessionCredentialsRemoved is how many credential Secrets were removed,
// required on a success. Event.NoChange says that the username was already
// retired and nothing was left to remove: beside a count of 1 or more Emit
// ignores it. A failure that states either count is
// one that was done in part: the username is retired already, and
// Event.SessionCredentialsRemaining says how many Secrets are still there. A
// failure that changed nothing states neither.
const ActionAuthnUsernameRetire = "authn.username.retire"

// usernameRetireReasons are the denial reasons of authn.username.retire alone.
var usernameRetireReasons = slices.Concat([]string{DenialReasonRetireNotAllowed, DenialReasonRetireNotAPerson}, retireHolderReasons, []string{DenialReasonRetireIdentityUnknown})

// retireHolderReasons are those authn gives after it read whose the username is.
var retireHolderReasons = []string{DenialReasonRetireNotBlocked, DenialReasonRetireNotEnded, DenialReasonRetireClaimantMismatch}

// UsernameRetireReasons returns the six denial reasons that belong to
// authn.username.retire alone (v0.38.0): Check reports them unexpected on any
// other action.
func UsernameRetireReasons() []string { return slices.Clone(usernameRetireReasons) }

// assertedCauseActions are the actions whose caller may say what caused the
// call: those of SessionActions, and authn.username.retire.
var assertedCauseActions = append(slices.Clone(sessionActions), ActionAuthnUsernameRetire)

// retireHolderRead reports whether a retirement with this outcome and reason is
// one on which authn has read whose the username is, so that its account may be
// on the record. Anything else, an outcome or a reason off its list included,
// says nothing of an account.
func retireHolderRead(outcome, reason string, noChange bool) bool {
	switch outcome {
	case OutcomeSuccess:
		return !noChange
	case OutcomeFailure:
		return true
	case OutcomeDenied:
		return slices.Contains(retireHolderReasons, reason)
	}
	return false
}

// retireClaimAllowed is authn.username.retire's part of the condition
// affected_claim_allowed, and retireClaimOf the same for an Event.
func retireClaimAllowed(present *record.Record) bool {
	return actionIs(present, ActionAuthnUsernameRetire) &&
		retireHolderRead(strOf(present, KeyOutcome), strOf(present, KeyDenialReason), present.Has(KeyNoChange))
}

func retireClaimOf(ev Event) bool {
	return ev.Action == ActionAuthnUsernameRetire && retireHolderRead(ev.Outcome, ev.DenialReason, noChangeOf(ev))
}

// noClaimOf reports whether Emit writes Event.AffectedUserNoClaim: on a username
// that was retired now, with no account named and no credential removed. Named and
// denied at once, the account wins; with a credential removed there was a sign-in,
// so the missing account is a gap, and is marked.
func noClaimOf(ev Event) bool {
	return ev.AffectedUserNoClaim && ev.Action == ActionAuthnUsernameRetire && ev.Outcome == OutcomeSuccess && !noChangeOf(ev) &&
		ev.AffectedUserClaim == "" && (ev.SessionCredentialsRemoved == nil || *ev.SessionCredentialsRemoved < 1)
}

// noClaimAllowed is the condition no_claim_allowed, the same for a record.
func noClaimAllowed(present *record.Record) bool {
	n, ok := intOf(present, KeySessionCredentialsRemoved)
	return retireSucceeded(present) && !present.Has(KeyNoChange) && !present.Has(KeyAffectedUserClaim) && !(ok && n >= 1) &&
		!slices.Contains(strings.Split(strOf(present, KeyIncomplete), ","), MarkerAffectedUserClaim)
}

// retireNothingRemoved reports whether the record states no credential removed by
// a retirement, so that krateo.audit.no_change may stand on it; true on any other
// action.
func retireNothingRemoved(present *record.Record) bool {
	n, ok := intOf(present, KeySessionCredentialsRemoved)
	return !(actionIs(present, ActionAuthnUsernameRetire) && ok && n >= 1)
}

// retireClaimRequired is authn.username.retire's part of the condition
// affected_claim_required.
func retireClaimRequired(present *record.Record) bool {
	return retireSucceeded(present) && !present.Has(KeyNoChange) && !present.Has(KeyAffectedUserNoClaim)
}

// retireSucceeded reports whether the record is of a username that is retired,
// now or already.
func retireSucceeded(present *record.Record) bool {
	return actionIs(present, ActionAuthnUsernameRetire) && strOf(present, KeyOutcome) == OutcomeSuccess
}

// affectedUserWritten reports whether Emit writes Event.AffectedUser as far as
// the move and the retirement of a username decide it: there only a printable
// name, and on a move only when the caller's token was accepted.
func affectedUserWritten(ev Event) bool {
	switch ev.Action {
	case ActionAuthnUsernameMove:
		return moveNamed(ev) && ValidPrintableText(ev.AffectedUser)
	case ActionAuthnUsernameRetire:
		return ValidPrintableText(ev.AffectedUser)
	}
	return true
}
