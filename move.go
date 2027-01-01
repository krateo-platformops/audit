package audit

import (
	"slices"

	"go.opentelemetry.io/otel/attribute"

	"github.com/krateo-platformops/audit/internal/record"
)

// ActionAuthnUsernameMove is the krateo.action of authn's call with which an
// administrator moves a username to the same person's new account (v0.38.0), the
// request writer's: one record at the end of each call, whatever its outcome.
// The actor is the administrator; Event.AffectedUser is the username,
// Event.AffectedUserClaim the account it belonged to before,
// Event.MovedToClaim the one it is moved to, Event.MoveReason why, and
// Event.AssertedReference the administrator's own ticket number. Every record
// says whether it was a dry run (Event.DryRun, krateo.audit.dry_run): one that
// passed every check has the outcome success and says nothing of credentials or
// of no change, one that was refused has the refusal's own reason. With a reason
// of CallerOptionalReasons (the caller's token was not accepted) the record
// carries none of the fields named here.
const ActionAuthnUsernameMove = "authn.username.move"

// usernameMoveReasons are the denial reasons of authn.username.move alone.
var usernameMoveReasons = []string{DenialReasonMoveNotAllowed, DenialReasonMoveOwnAccount, DenialReasonMoveUserBlocked,
	DenialReasonMoveFromMismatch, DenialReasonMoveToHasName, DenialReasonMoveToNotConfigured, DenialReasonMoveLookupIncomplete,
	DenialReasonMoveNotAPerson, DenialReasonMoveNotHeld}

// UsernameMoveReasons returns the nine denial reasons that belong to
// authn.username.move alone (v0.38.0): Check reports them unexpected on any
// other action.
func UsernameMoveReasons() []string { return slices.Clone(usernameMoveReasons) }

// moveReasons are the values of krateo.audit.move.reason.
var moveReasons = []string{MoveReasonAccountRecreated, MoveReasonProviderChanged, MoveReasonOther}

// MoveReasons returns the closed list of krateo.audit.move.reason (v0.38.0):
// account_recreated, provider_changed and other.
func MoveReasons() []string { return slices.Clone(moveReasons) }

// countedActions are the actions that say how many credentials they removed:
// those that end a sign-in, and the move and the retirement of a username.
var countedActions = append(slices.Clone(removalActions), ActionAuthnUsernameMove, ActionAuthnUsernameRetire)

// usernameMove is the condition username_move: a move whose caller's token was
// accepted, so that the record may say what was asked for.
func usernameMove(present *record.Record) bool {
	return actionIs(present, ActionAuthnUsernameMove) && !callerOptional(present)
}

// moveDryRun reports whether the record is of a move that was only a dry run.
func moveDryRun(present *record.Record) bool {
	v, ok := present.Get(KeyDryRun)
	return actionIs(present, ActionAuthnUsernameMove) && ok && v.Type() == attribute.BOOL && v.AsBool()
}

// moveNamed is username_move for an Event, and noChangeOf whether Emit writes
// Event.NoChange: not on a retirement that removed a credential, which changed
// something.
func moveNamed(ev Event) bool {
	return ev.Action == ActionAuthnUsernameMove && !slices.Contains(callerOptionalReasons, ev.DenialReason)
}

func noChangeOf(ev Event) bool {
	return ev.NoChange && ev.Outcome == OutcomeSuccess && slices.Contains(noChangeActions, ev.Action) &&
		!(ev.Action == ActionAuthnUsernameMove && ev.DryRun) &&
		!(ev.Action == ActionAuthnUsernameRetire && ev.SessionCredentialsRemoved != nil && *ev.SessionCredentialsRemoved >= 1)
}

// moveSucceeded is the condition username_move_succeeded.
func moveSucceeded(present *record.Record) bool {
	return usernameMove(present) && strOf(present, KeyOutcome) == OutcomeSuccess
}

// ownMoveRefused reports whether the record is of an administrator who asked to
// move their own username and was refused for that: the one record of the move
// on which the affected user may be the actor. The exception is the request
// writer's alone: the caller asks for the writer.
func ownMoveRefused(present *record.Record) bool {
	return actionIs(present, ActionAuthnUsernameMove) && strOf(present, KeyOutcome) == OutcomeDenied && strOf(present, KeyDenialReason) == DenialReasonMoveOwnAccount
}

// actorNotHuman reports whether the record is of one of the actions, was not
// denied and names an actor of another class than human.
func actorNotHuman(present *record.Record, actions ...string) bool {
	c, ok := present.Get(KeyActorClass)
	return actionIs(present, actions...) && strOf(present, KeyOutcome) != OutcomeDenied && ok && c.Type() == attribute.STRING && c.AsString() != string(ClassHuman)
}

// moveAttributes are the keys of a move that no other action has, each only
// when it is of its form: Emit never writes what Check refuses.
func moveAttributes(ev Event) []attribute.KeyValue {
	if !moveNamed(ev) {
		return nil
	}
	var out []attribute.KeyValue
	if ValidIdentityClaim(ev.AffectedUserClaim) {
		out = append(out, attribute.String(KeyAffectedUserClaim, ev.AffectedUserClaim))
	}
	if ValidIdentityClaim(ev.MovedToClaim) {
		out = append(out, attribute.String(KeyMovedToClaim, ev.MovedToClaim))
	}
	if slices.Contains(moveReasons, ev.MoveReason) {
		out = append(out, attribute.String(KeyMoveReason, ev.MoveReason))
	}
	if ValidReferenceNumber(ev.AssertedReference) {
		out = append(out, attribute.String(KeyAssertedReference, ev.AssertedReference))
	}
	return out
}

// signerTimeoutActions are the actions that ask the cluster for a certificate.
var signerTimeoutActions = []string{ActionAuthnLoginBasic, ActionAuthnLoginLDAP, ActionAuthnLoginOAuth, ActionAuthnLoginOIDC,
	ActionAuthnLoginServiceAccount, ActionAuthnStepupOIDC, ActionAuthnDelegateCredential, ActionGrantExchange}

// SignerTimeoutActions returns the krateo.action values the request writer may
// write ErrorTypeSignerTimeout on (v0.38.0), with the outcome failure: the
// certificate request was accepted, and the cluster's signer issued no
// certificate in time.
func SignerTimeoutActions() []string { return slices.Clone(signerTimeoutActions) }

// The test record (v0.38.0): a program sends one at a fixed interval on each way
// a record takes to the audit table.
const (
	// ActionAuditTest is the krateo.action of a test record, the action
	// writer's. It says nothing of a person and nothing that happened.
	ActionAuditTest = "audit.test"
	// ScopeAuditTest is the instrumentation scope of the test records. Every
	// record of this scope is a test record, and nothing else may use the scope.
	ScopeAuditTest = "github.com/krateo-platformops/observability/audit-test"
)

// AuditTestEvent is the Event of a test record (v0.38.0) for the way named
// path: host, or host and port, of what the record is sent through
// (server.address). The actor is the program's own service account, set with
// WithActor. Emit it on an Emitter of the scope ScopeAuditTest that declares
// WriterAction. It names no person, no address of a person and no object.
func AuditTestEvent(path string) Event {
	return Event{Action: ActionAuditTest, Verb: "get", Outcome: OutcomeSuccess, ServerAddress: path}
}
