package audit

import (
	"errors"
	"slices"
	"time"

	"go.opentelemetry.io/otel/attribute"

	"github.com/krateo-platformops/audit/internal/record"
)

// The krateo.action literals of the identity_provider writer (v0.27.0): what
// an identity provider recorded itself and a reader fetched from the
// provider's own event store. Nothing in a name or a text is specific to one
// provider. IdentityProviderActions lists them all.
const (
	// ActionIDPSignin: a person signed in, or tried to.
	ActionIDPSignin = "idp.signin"
	// ActionIDPSignout: a person signed out.
	ActionIDPSignout = "idp.signout"
	// ActionIDPCredentialSet: a credential of an account was set or changed.
	ActionIDPCredentialSet = "idp.account.credential_set" // #nosec G101 -- a name this schema declares, never a credential
	// ActionIDPCredentialRemoved: a credential of an account was removed.
	ActionIDPCredentialRemoved = "idp.account.credential_removed" // #nosec G101 -- a name this schema declares, never a credential
	// ActionIDPResetRequested: a reset of an account's credential was asked
	// for. Anybody can ask, so the record has no actor.
	ActionIDPResetRequested = "idp.account.reset_requested"
	// ActionIDPEmailChanged: the e-mail address of an account was changed.
	// Neither the old nor the new address is in the record.
	ActionIDPEmailChanged = "idp.account.email_changed"
	// ActionIDPEmailVerified: the e-mail address of an account was verified.
	ActionIDPEmailVerified = "idp.account.email_verified"
	// ActionIDPProfileChanged: the profile of an account was changed; the
	// record names the fields, never their values.
	ActionIDPProfileChanged = "idp.account.profile_changed"
	// ActionIDPSetupLinkUsed: a person used a link to set an account up. In
	// practice it is written only with outcome failure (used, expired or garbled
	// link): a link that worked is not stored as an event, and what was done
	// with it shows in the credential and address events. No rule: success stays
	// allowed.
	ActionIDPSetupLinkUsed = "idp.account.setup_link_used"
	// ActionIDPProviderLinked: an outside identity provider was linked to an
	// account, so the person can sign in through it from now on (v0.32.0). The
	// alias of the outside provider is krateo.audit.identity_provider.broker;
	// the person's name or id at that provider is never in the record.
	ActionIDPProviderLinked = "idp.account.provider_linked"
	// ActionIDPProviderUnlinked: an outside identity provider was unlinked from
	// an account (v0.32.0). Same record as ActionIDPProviderLinked.
	ActionIDPProviderUnlinked = "idp.account.provider_unlinked"
	// ActionIDPAccountCreated: an account came into being through a sign-in or
	// by self-registration (v0.32.0). When it came through an outside provider,
	// krateo.audit.identity_provider.broker names it; the person's name or id
	// at that provider is never written. An administrator's creation of an
	// account is not this action: it is idp.admin.create.
	ActionIDPAccountCreated = "idp.account.created"
	// ActionIDPAccountImpersonated: an administrator opened a session of an
	// account (v0.39.0). The actor is the administrator: Event.UserID, or the
	// marker actor_id when it is not known, on every outcome, with
	// Event.IdentityProvider.ActorRealm when it is not the realm of the event.
	// A class that is not known is marked, and asks for no ClientID: the
	// provider's event may name no application.
	// The account is the affected user, its id required on a success. An account
	// action (IdentityProviderAccountActions), and never the account owner's own.
	ActionIDPAccountImpersonated = "idp.account.impersonated"
	// ActionIDPAdminCreate: an administrator created a resource of the
	// provider.
	ActionIDPAdminCreate = "idp.admin.create"
	// ActionIDPAdminUpdate: an administrator updated a resource.
	ActionIDPAdminUpdate = "idp.admin.update"
	// ActionIDPAdminDelete: an administrator deleted a resource.
	ActionIDPAdminDelete = "idp.admin.delete"
	// ActionIDPAdminAction: an administrator ran an action on a resource that
	// is not a create, an update or a delete.
	ActionIDPAdminAction = "idp.admin.action"
)

var (
	idpAccountActions = []string{ActionIDPCredentialSet, ActionIDPCredentialRemoved, ActionIDPResetRequested,
		ActionIDPEmailChanged, ActionIDPEmailVerified, ActionIDPProfileChanged, ActionIDPSetupLinkUsed,
		ActionIDPProviderLinked, ActionIDPProviderUnlinked, ActionIDPAccountCreated, ActionIDPAccountImpersonated}
	idpAdminActions = []string{ActionIDPAdminCreate, ActionIDPAdminUpdate, ActionIDPAdminDelete, ActionIDPAdminAction}
	idpActions      = slices.Concat([]string{ActionIDPSignin, ActionIDPSignout}, idpAccountActions, idpAdminActions)
)

// IdentityProviderActions returns the closed list of krateo.action literals of
// the identity_provider writer (v0.27.0), in the order the schema lists them.
func IdentityProviderActions() []string { return slices.Clone(idpActions) }

// IdentityProviderAccountActions returns the actions of the identity_provider
// writer that are about an account (idp.account.*): the ones that carry
// krateo.audit.affected_user.uid. Who acted is another matter: on
// idp.account.impersonated it is an administrator, and any other may be of a
// session an administrator opened (ImpersonatedSession).
func IdentityProviderAccountActions() []string { return slices.Clone(idpAccountActions) }

// IdentityProviderAdminActions returns the actions of the identity_provider
// writer that an administrator did (idp.admin.*): the ones that carry
// krateo.audit.identity_provider.resource_type and resource_path (or the marker
// resource_path, v0.39.0).
func IdentityProviderAdminActions() []string { return slices.Clone(idpAdminActions) }

// The kinds of credential an account action set or removed (the values of
// krateo.audit.credential.type): a closed set, with CredentialTypeOther for
// whatever a reader does not know.
const (
	CredentialTypePassword             = "password"              // #nosec G101 -- a name this schema declares, never a credential
	CredentialTypeOTP                  = "otp"                   // #nosec G101 -- a name this schema declares, never a credential
	CredentialTypeWebAuthn             = "webauthn"              // #nosec G101 -- a name this schema declares, never a credential
	CredentialTypeWebAuthnPasswordless = "webauthn-passwordless" // #nosec G101 -- a name this schema declares, never a credential
	CredentialTypeRecoveryAuthnCodes   = "recovery-authn-codes"  // #nosec G101 -- a name this schema declares, never a credential
	CredentialTypeOther                = "other"                 // #nosec G101 -- a name this schema declares, never a credential
)

// MaxTimeSkew is how far in the future an Event.Time may be (v0.27.0): a
// clock that is a little ahead is no fault, a time further on is refused.
// There is no limit in the past: a reader's first fetch goes back to the
// provider's retention.
const MaxTimeSkew = 5 * time.Minute

// The errors of Event.Time (v0.27.0), reported by EmitChecked.
var (
	// ErrTimeRequired: the identity_provider writer's record needs the time
	// the provider gave the event, and Event.Time is zero. The record is not
	// written: a made-up time would be a wrong fact in an audit trail.
	ErrTimeRequired = errors.New("audit: the identity_provider writer needs Event.Time, the time the provider gave the event")
	// ErrTimeInFuture: Event.Time is more than MaxTimeSkew after now. The
	// record is not written.
	ErrTimeInFuture = errors.New("audit: Event.Time is more than 5 minutes in the future")
	// ErrTimeNotForWriter: Event.Time is set on a writer that does not take it
	// (every writer but identity_provider). The record is written, with the
	// time of the call as always, and the time the Event gave is ignored.
	ErrTimeNotForWriter = errors.New("audit: Event.Time is only for the identity_provider writer, and the controller writer with a TimeSource")
	// ErrTimeSourceNeedsTime: the controller writer's TimeSource is stored or
	// observed and Event.Time is zero. The record is not written: a made-up
	// time would be a wrong fact (v0.32.0).
	ErrTimeSourceNeedsTime = errors.New("audit: a TimeSource of stored or observed needs Event.Time")
	// ErrTimeSourceUnknownHasTime: the TimeSource is unknown and Event.Time is
	// set: the two contradict each other. The record is not written.
	ErrTimeSourceUnknownHasTime = errors.New("audit: a TimeSource of unknown has no Event.Time")
	// ErrActedByProgramHasName: a grant.revoke Event has an ActedByName and also says the program revoked
	// the grant itself (v0.35.0). The record is written, with the name; the field is ignored.
	ErrActedByProgramHasName = errors.New("audit: Event.ActedByProgram contradicts Event.ActedByName; the name is written")
)

// timeError is the error Event.Time gives on an Emitter of writer w at now, and
// whether the record is still written.
func timeError(w Writer, source string, t, now time.Time) (err error, write bool) {
	if w == WriterController {
		switch {
		case (source == TimeSourceStored || source == TimeSourceObserved) && t.IsZero():
			return ErrTimeSourceNeedsTime, false
		case (source == TimeSourceStored || source == TimeSourceObserved) && t.After(now.Add(MaxTimeSkew)):
			return ErrTimeInFuture, false
		case source == TimeSourceUnknown && !t.IsZero():
			return ErrTimeSourceUnknownHasTime, false
		case source == TimeSourceStored || source == TimeSourceObserved || source == TimeSourceUnknown:
			return nil, true
		}
	}
	switch {
	case w == WriterIdentityProvider && t.IsZero():
		return ErrTimeRequired, false
	case w == WriterIdentityProvider && t.After(now.Add(MaxTimeSkew)):
		return ErrTimeInFuture, false
	case w != WriterIdentityProvider && !t.IsZero():
		return ErrTimeNotForWriter, true
	}
	return nil, true
}

// clock is the time of a call; a test of this package replaces it.
var clock = time.Now

func idpActionIs(present *record.Record, actions []string) bool { return actionIs(present, actions...) }

// outcomeIs reports whether krateo.audit.outcome is o.
func outcomeIs(present *record.Record, o string) bool { return strOf(present, KeyOutcome) == o }

// evalIdentityProviderCondition evaluates the conditions of the
// identity_provider writer (v0.27.0); known is false for any other condition.
func evalIdentityProviderCondition(c Condition, present *record.Record) (holds, known bool) {
	has := func(k string) bool { _, ok := present.Get(k); return ok }
	switch c {
	case CondIDPSignin:
		return actionIs(present, ActionIDPSignin), true
	case CondIDPAccount:
		return idpActionIs(present, idpAccountActions), true
	case CondIDPCredential:
		return actionIs(present, ActionIDPCredentialSet, ActionIDPCredentialRemoved), true
	case CondIDPCredentialSucceeded:
		return actionIs(present, ActionIDPCredentialSet, ActionIDPCredentialRemoved) && outcomeIs(present, OutcomeSuccess), true
	case CondIDPAccountSucceeded:
		return idpActionIs(present, idpAccountActions) && outcomeIs(present, OutcomeSuccess), true
	case CondIDPProviderLinkSucceeded:
		return actionIs(present, ActionIDPProviderLinked, ActionIDPProviderUnlinked) && outcomeIs(present, OutcomeSuccess), true
	case CondIDPProfileChanged:
		return actionIs(present, ActionIDPProfileChanged), true
	case CondIDPSetupLink:
		return actionIs(present, ActionIDPSetupLinkUsed), true
	case CondIDPAdmin:
		return idpActionIs(present, idpAdminActions), true
	case CondIDPNoActor:
		return actionIs(present, ActionIDPResetRequested) ||
			idpActorIsAccount(strOf(present, KeyAction), strOf(present, KeyUserID), strOf(present, KeyUserName), strOf(present, KeyIdentityProviderActorRealm), strOf(present, KeyIdentityProviderRealm),
				strOf(present, KeyAffectedUserUID), strOf(present, KeyAffectedUser)), true
	case CondNotSucceeded:
		o := strOf(present, KeyOutcome)
		return o != "" && o != OutcomeSuccess, true
	case CondIDPActorRequired:
		return idpActionIs(present, idpActions) && !actionIs(present, ActionIDPResetRequested) && outcomeIs(present, OutcomeSuccess) ||
			actionIs(present, ActionIDPAccountImpersonated), true
	case CondIDPActorKnown:
		return has(KeyUserID), true
	case CondIDPActorUnclassified:
		return has(KeyUserID) && !has(KeyActorClass) && !actionIs(present, ActionIDPAccountImpersonated), true
	}
	return evalIDPAdminCondition(c, present)
}

// listProblems are the findings about the lists of the identity_provider
// writer (v0.27.0): changed_fields and required_actions are sorted, without a
// repeated name, and at most maxListedNames long.
const maxListedNames = 32

func listProblems(present map[string]attribute.Value) []Violation {
	var out []Violation
	for _, k := range []string{KeyChangedFields, KeyRequiredActions} {
		v, ok := present[k]
		if !ok || !hasType(TypeStringSlice, v) {
			continue
		}
		l := stringList(v)
		switch {
		case len(l) > maxListedNames:
			out = append(out, Violation{Key: k, Reason: ReasonOutOfRange})
		case !slices.IsSorted(l):
			out = append(out, Violation{Key: k, Reason: ReasonBadFormat})
		case len(slices.Compact(slices.Clone(l))) != len(l):
			out = append(out, Violation{Key: k, Reason: ReasonDuplicate})
		}
	}
	return out
}
