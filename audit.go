// Package audit emits the canonical Krateo AuditEvent as an OTLP LogRecord on
// the shared OTel Collector -> ClickHouse plane, and checks records against
// the one audit schema, schema/v1.yaml (krateo-platformops/installer#716). The
// collector routes event.name="audit" records to the krateo_audit table.
//
// It is the one emitter shared by every Krateo component that audits what it
// does, whichever runtime it is built on (provider-runtime or
// unstructured-runtime): it depends only on the OTel APIs.
//
// Correlation, two keys:
//   - trace_id: the Logs SDK stamps TraceId/SpanId from the span on ctx, joining
//     the audit row to the traces/logs the action caused.
//   - the written object's identity: ObjectUID + ObjectGeneration (and
//     ObjectResourceVersion where known). snowplow records them for the write
//     that created or changed an object; a controller records the same pair,
//     for the object it reconciled, as Cause.UID + Cause.Generation
//     (krateo.audit.cause_ref.*), so its row for the reconcile that acted on
//     that generation joins back to the user's request — and to its
//     session.id — on (uid, generation), without mutating the object. The
//     controller's own ObjectUID and ObjectGeneration name the object it
//     wrote.
//
// session.id is read from W3C baggage when present (request-path components);
// a reconcile has no inbound baggage, which is why the object identity exists.
//
// Audit attributes carry identity on purpose. Nothing in this package logs
// them; a Violation names a key and a reason, never a value.
package audit

import (
	"context"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/krateo-platformops/audit/internal/record"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/baggage"
	"go.opentelemetry.io/otel/log"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"
)

// EventName is the discriminator stamped on every audit record: the LogRecord
// EventName and the event.name attribute. The collector and every query filter
// on LogAttributes['event.name'] = 'audit'.
const EventName = "audit"

// BaggageSessionKey is the W3C baggage member carrying the business/session
// correlation id (minted by snowplow, never a bespoke header).
const BaggageSessionKey = "session.id"

// Outcome values (krateo.audit.outcome). Anything other than OutcomeSuccess is
// emitted at ERROR, and a record with none (an intent) at INFO.
const (
	OutcomeSuccess = "success"
	OutcomeFailure = "failure"
	OutcomeDenied  = "denied"
	// OutcomeUnknown (v0.25.0): the call was sent and no answer came, so the
	// change may or may not have happened. Only on a result record
	// (RecordPhaseResult); Check reports it on any other record as
	// unexpected.
	OutcomeUnknown = "unknown"
)

// Preview says whether the target is in the preview sandbox
// (krateo.audit.preview). The zero value is "not determined".
type Preview uint8

// The preview states.
const (
	// PreviewUnknown: not determined. For a Kubernetes target, namespaced or
	// cluster-scoped, the record is marked krateo.audit.incomplete=preview.
	PreviewUnknown Preview = iota
	// PreviewFalse: the target is not in a namespace labelled
	// krateo.io/purpose=preview-sandbox, or is cluster-scoped.
	PreviewFalse
	// PreviewTrue: the target's Namespace carries the label
	// krateo.io/purpose=preview-sandbox, as read from apiserver state.
	PreviewTrue
)

// PreviewOf returns PreviewTrue or PreviewFalse.
func PreviewOf(sandbox bool) Preview {
	if sandbox {
		return PreviewTrue
	}
	return PreviewFalse
}

// Link is one link of a signed delegation (RFC 8693 act) chain.
type Link struct {
	// Class is the link's principal class. "" when the token did not say; the
	// link is then written ":<subject>".
	Class   Class
	Subject string
}

// Event is the caller-facing input. Every field is optional; an unset field is
// omitted from the record, never written empty. The record a field becomes is
// in the comment after it; docs/api.md has the whole contract.
//
// Never put a credential in any field. In particular Message must not echo an
// upstream response body, and ServerAddress names an endpoint by host[:port]
// only: a path, query or userinfo can carry a secret. Emit enforces the latter by
// reducing ServerAddress to host[:port], so passing the request URL is safe, but
// that is defence in depth, not permission to put a secret in any other field.
// Never put identity in Message either: the affected user goes in AffectedUser.
type Event struct {
	// Message is the LogRecord body. A strict writer's Emit (StrictEmit, v0.19.0:
	// pam) ignores it and builds the body from the record, and so does every
	// writer's on user.read and on a user.deactivate or user.reactivate refused
	// before the person was looked up (v0.37.0).
	Message string

	// The actor: who performs the action. When UserName is empty and the
	// Emitter has a WithActor principal, that principal is the actor and
	// UserRoles and ActorClass are ignored, so one record never mixes two
	// principals. With neither, the record is still emitted, as these fields
	// give it, marked krateo.audit.incomplete=actor: a record is never
	// dropped.
	UserName   string   // user.name
	UserRoles  []string // user.roles
	ActorClass Class    // krateo.audit.actor_class; omitted (and marked) unless Known or ClassPublic

	// Deprecated: enduser.id is deprecated in semconv and is removed when
	// migration window W1 closes. Emit writes it only when it is set here, as
	// v0.3 did, and never adds it; a value that differs from user.name is a
	// Check violation.
	EndUserID string

	OnBehalfOf string // krateo.audit.on_behalf_of.user.name: a delegated token's sub
	Delegation []Link // krateo.audit.delegation: the act chain, outermost first, ending with the subject

	// ApproverUserName is the username of the person who approved the grant a
	// grant.exchange record is about -> krateo.audit.approver.user.name. Never a
	// display name. Emit writes it only when it is of format printable_text; a
	// malformed value is omitted and the marker approver is named in
	// krateo.audit.incomplete.
	ApproverUserName string

	ImpersonatedUser  string   // krateo.audit.impersonated_user.name
	ImpersonatedRoles []string // krateo.audit.impersonated_user.roles

	// AffectedUser is the user the action was done TO, when that is not the
	// actor (a revoked grant's subject, a deactivated account) ->
	// krateo.audit.affected_user.name. On an action writer's actions of
	// UserAccessActions (v0.37.0) it is the person's platform name; empty
	// marks the record affected_user_name, unless the refusal came before the
	// person was looked up. On authn.username.move and authn.username.retire
	// (v0.38.0) a name that is no printable text is left out with no mark; on a
	// success Check then reports it missing. On a retirement refused because the
	// name is the caller's own leave it empty: there the affected user is never the actor.
	AffectedUser string
	// AffectedUserUID is the identity provider's unchanging id of the person
	// a membership action was done to -> krateo.audit.affected_user.uid
	// (v0.25.0). Identity data. Omitted when empty; a controller's
	// membership.leave without it is marked affected_user_uid (a
	// membership.join is not: the person is looked up later). Optional on a
	// controller's user.delete (v0.35.0), where nothing marks its absence, and on
	// its actions of PersonIDActions (v0.38.0): there only a UUID is written, any
	// other text is left out with no mark.
	// Required on an action writer's actions of UserAccessActions
	// (v0.37.0), except on a refusal before the person was looked up; empty with
	// the denial reason state_conflict or protection_unknown (the account is
	// gone, or could not be read) marks the record affected_user_uid. On such an
	// early refusal and on user.read (v0.37.0) it is optional and only a UUID is
	// written; AffectedUser stays empty there. Emit leaves any other value out
	// and marks the record refused_value.
	AffectedUserUID string
	// GroupMemberCount is the number of people in a group when it is deleted
	// -> krateo.audit.group.member_count (v0.25.0), on both group.delete
	// records. A pointer, since 0 is a count: nil omits the key.
	GroupMemberCount *int64
	// PolicyCode is the code of the policy that refused a sign-in ->
	// krateo.audit.policy_code (v0.26.0), required with the denial reason
	// policy_refused and forbidden with any other. Written only when it is of
	// format policy_code (ValidPolicyCode), 1 to 63 of [a-z0-9-]: a code the
	// policy's owner chose, never free text.
	PolicyCode string
	// ErrorType is why a change did not complete -> error.type (v0.28.0), of the
	// controller and the action writer (one of ErrorTypes(), on an Event whose
	// Outcome is OutcomeFailure or OutcomeUnknown) and of the pam writer
	// (ErrorTypeTransport or ErrorTypeNoAnswer, with OutcomeFailure, on the
	// record of a request: RecordPhase request), and of the request writer
	// (v0.38.0: ErrorTypeSignerTimeout, with OutcomeFailure, on an action of
	// SignerTimeoutActions). Optional. Emit leaves out a
	// value that is not on the writer's list, any value on an Event with another
	// outcome, and any value on another writer; the record then conforms without it.
	ErrorType string
	// AuthenticationMethods are the ways the person proved who they are ->
	// krateo.audit.authentication.methods (v0.26.0, authn#255): password, otp,
	// security_key, external_idp, external_second_factor, each at most once.
	// Written only when every value is of format authentication_method and none
	// repeats; empty means not stated (no gap, no marker). One invalid or
	// repeated value drops the WHOLE list, and the record then says "not
	// stated": the writer checks each value with ValidAuthenticationMethod
	// before it sends. Leave it out while the
	// caller is unknown, on a summary and on an action that is not a login or a
	// step-up (MethodsActions): Check reports it there.
	AuthenticationMethods []string
	// AuthenticationMethodsUnreadable says the token carried a claim of
	// methods that could not be read (a wrong type, an empty list, an empty or
	// non-text element): the key is left out and the record names the marker
	// authentication_methods (v0.33.0). A missing claim is no gap: leave this
	// false. Emit sets the same marker itself when it drops a list for a value
	// that is of no format or repeats. Never on a delegated token.
	AuthenticationMethodsUnreadable bool
	// AuthenticationTime is the identity provider's time of the person's last
	// authentication -> krateo.audit.authentication.time (v0.33.0, RFC 3339):
	// not the moment a factor was entered. The zero time is left out, with no
	// marker. Never written on a delegated token. Absent never means no second
	// factor.
	AuthenticationTime time.Time
	// AuthenticationStepUp says the token comes from a step-up ->
	// krateo.audit.authentication.step_up (v0.33.0). False is left out with no
	// marker. It alone is never proof of a second factor.
	AuthenticationStepUp bool

	// The right a write to a role binding, a cluster role binding, a role or a
	// cluster role gave (v0.33.0; the request writer and the controller
	// writer). Emit writes every list the same way for every writer: repeats
	// removed, sorted, cut (50 recipients, 200 permissions; the record names value_left_out) and counted, an entry
	// that does not fit the list's format left out and counted, and the marker
	// access_list_entry named. The writer hands over the full list, in any
	// order. A list that is nil is not known (the key is left out and marked);
	// one that is empty but not nil is none (count 0).
	//
	// AccessRoleKind and AccessRoleName (above, campaign.decide) are also the
	// role a binding grants; empty is not known (the key is left out and marked
	// access_role). AccessRecipients are `User/<name>`, `Group/<name>` or
	// `ServiceAccount/<namespace>/<name>` (format access_recipient), after the
	// change or as asked for, by AccessBasis; AccessRecipientsBefore are those
	// of the old object, only from the writer's copy or its own read, and are
	// left out by Emit when the write created the binding (an update or a
	// patch answered 201). AccessBasis says where the values come from: result
	// (the API server's answer), requested (what the call asked for: a refusal,
	// a failure, a dry run that was not sent) or cached (the writer's copy
	// from before the call). Neither role nor recipients known: leave it empty.
	// A delete answered 404 has no role and no recipients: Emit leaves them
	// out.
	// An entry of AccessRecipients, AccessRecipientsBefore, AccessRulesAdded or
	// AccessRulesRemoved that starts with "/" or with a space is never recordable (a subject of
	// a kind the writer does not know, an ambiguous permission): it is left out, counted, the
	// record names access_list_entry, and its text appears nowhere.
	AccessRecipients       []string
	AccessRecipientsBefore []string
	AccessBasis            string
	// AccessRulesAdded and AccessRulesRemoved are what a write to a role or a
	// cluster role gave and took, as permissions (format access_permission):
	// a DIFFERENCE, never the rules before and after. AccessRuleNamesChanged:
	// the set of object names some permission is limited to changed.
	AccessRulesAdded, AccessRulesRemoved []string
	AccessRuleNamesChanged               bool
	// ApprovalState is whether the platform has an approval step for this kind
	// of action, and what it said -> krateo.audit.approval.state: no_approval_step
	// (the writes of role bindings today), approved or not_approved. Never
	// "not needed".
	ApprovalState string
	// Repeated, when set, makes the record a summary of repeated attempts
	// (v0.26.0): krateo.audit.repeated.count, .first_time_unix_nano and
	// .last_time_unix_nano. A summary is a denied record of the request writer
	// with no request of its own: Emit adds neither no_trace_context nor a
	// marker for the keys of one attempt's request, and the Event should set
	// none of them. A count below 1 and a time that is zero are omitted, so the
	// record then fails Check as missing a repeated key.
	Repeated *Repeated

	Action     string // krateo.action (the emit site's literal, e.g. "call", "rest.write")
	Verb       string // krateo.audit.verb (create, update, ..., or the lowercase method)
	HTTPMethod string // http.request.method; a method semconv does not name becomes _OTHER
	StatusCode int    // http.response.status_code (0 => omitted)
	Outcome    string // krateo.audit.outcome: OutcomeSuccess | OutcomeFailure | OutcomeDenied
	// DenialReason says why the writer itself refused, on an OutcomeDenied
	// record only -> krateo.audit.denial_reason. One of the closed values the
	// writer's class declares (the generated DenialReason* constants), never
	// free text; Check reports any other value, or the key on a record that is
	// not denied.
	DenialReason string
	// CheckResult is what a check the writer ran concluded, on a record whose
	// Action is a check -> krateo.audit.check_result. One of the closed values
	// that action declares (the generated CheckResult* constants, e.g. for
	// authn.username.check), never free text; Check reports any other value,
	// or the key on an action that declares none.
	CheckResult string
	// AuthorizationKey names the one authorization-bearing annotation or
	// label a controller declined to overwrite, as <kind>:<key>
	// (krateo.audit.authorization_key, v0.14.0; AuthorizationKeyValue builds
	// it): only with DenialReason DenialReasonKeptExistingValue, one record
	// per key, never a value.
	AuthorizationKey string
	// MembershipGroup is the group the action added the affected user to or
	// removed them from, as its full path (krateo.audit.membership.group):
	// the record names the group itself, whether or not the object that
	// asked for the change still exists. Written only when it is of format
	// group_path (ValidGroupPath); otherwise omitted and marked. Only on the
	// actions ActionMembershipJoin and ActionMembershipLeave, and (v0.34.0) the baseline,
	// ActionMembershipRequest and ActionMembershipWithdraw, which require it.
	MembershipGroup string
	// MembershipOrigin is what asked for the membership (v0.34.0, the controller
	// writer's, on membership.join and membership.leave; also, never "direct", on
	// membership.request and membership.withdraw): "invitation",
	// "access_request" or "direct" -> krateo.audit.membership.origin. "direct" ONLY when it is
	// known that neither an invitation nor an access request stands behind it. Empty is not
	// known: the key is left out and the marker membership_origin names it, never direct. An
	// invitation or an access request with no OriginRefAPIGroup, OriginRefResource or OriginRefUID
	// is not known either (origin and reference are both left out). The controller reads the
	// invitation or request, compares the uid and checks that it asks for this person and group
	// before it sets any of these; it never trusts the reference on the membership object alone.
	MembershipOrigin string
	// OriginRefAPIGroup, OriginRefResource and OriginRefUID are the object behind the
	// membership (krateo.audit.membership.origin_ref.*). OriginRefNamespace and
	// OriginRefName only for an invitation (its name is always the username); never the
	// name of an access request (a hash of a mail address).
	OriginRefAPIGroup, OriginRefResource, OriginRefUID, OriginRefNamespace, OriginRefName string
	// BaselineGroups is the number of groups of a baseline of memberships (v0.34.0)
	// -> krateo.audit.baseline.groups, on the closing record of the list (action
	// membership.baseline, no group, no person). nil is left out.
	BaselineGroups *int64
	// HelmHook is true for the records of objects a Helm hook creates or deletes (v0.34.0, the
	// controller writer's) -> krateo.audit.helm_hook. One record per creation and one per
	// deletion, a replacement both, each with its own uid. false is left out.
	HelmHook bool
	// AccountGroups, AccountGroupsBefore and InvitationGroups (v0.34.0, the request writer's) are
	// the groups of a local account after and before a write to it, and the groups an invitation
	// asks for. Like the lists of the right (see AccessRecipients): nil is not known (left out and
	// marked account_groups or invitation_groups, and account_groups_before (v0.40.0) on an accepted
	// update or patch of an account unless the basis is "requested"), empty is none, and Emit removes
	// repeats, sorts, cuts at 50 and counts. A request, not a membership. With StatusCode 201 there was no
	// before: Emit writes neither AccountGroupsBefore nor its marker (v0.40.0).
	AccountGroups, AccountGroupsBefore, InvitationGroups []string
	// CRMProvider is the CRM system the action talked to, as a lowercase
	// provider token chosen by the writer (krateo.audit.crm.provider,
	// v0.23.0), for example "hubspot". Never free text, never personal data.
	// Written only when it is of format provider_token (ValidProviderToken);
	// a non-empty value that is not one is omitted and marked. Omitted when
	// empty. Only on the actions ActionCRMRequestCopy, ActionCRMOutcomeUpdate
	// and ActionAccessRequestCRMCleanup.
	CRMProvider string
	// IdentityClaim is the verified identity's claim on a sign-in record
	// (krateo.audit.identity.claim, v0.15.0): authn's
	// storage.EncodeClaim(strategy, issuer, subject), built after the
	// identity was verified, never from request input. Emit writes it only
	// when it is of format identity_claim (ValidIdentityClaim), and Check
	// refuses it beside ClassPublic.
	IdentityClaim string
	// ReservedForClaim is the account a username is reserved or released for
	// (krateo.audit.reserved_for.claim, v0.27.0), in the form of IdentityClaim:
	// authn's storage.EncodeClaim(strategy, issuer, subject). Only on
	// ActionAuthnUsernameReserve and ActionAuthnUsernameRelease (UsernameReservationActions),
	// and only when it is of format identity_claim (ValidIdentityClaim): on any
	// other action, or when malformed, it is omitted, as Emit never writes a
	// value its own Check refuses. Required there on a success and when the
	// denial reason starts with name_; Check then reports it missing.
	ReservedForClaim string
	// NoChange states that the action succeeded and nothing was written
	// (krateo.audit.no_change, v0.27.0): the same account reserves a name it
	// already holds, or there was nothing to release. true writes the key, false
	// writes nothing. Only with Outcome success on an action of NoChangeActions
	// (never on a dry run of ActionAuthnUsernameMove), otherwise it is ignored. With it Emit leaves
	// StatusCode and ObjectUID out even if they are set (Check refuses them
	// beside it), and neither is a gap.
	NoChange bool
	// AffectedUserClaim is the claim of the identity whose sign-in was ended or
	// unblocked (krateo.audit.affected_user.claim, v0.29.0), in the form of
	// IdentityClaim: authn's storage.EncodeClaim(strategy, issuer, subject), as
	// authn holds it on the credential it removed. Only on ActionAuthnSessionEnd
	// and ActionAuthnSessionUnblock (SessionActions), and only when it is of
	// format identity_claim (ValidIdentityClaim): otherwise, or when malformed,
	// Emit leaves it out. Required on an ActionAuthnSessionEnd with Outcome
	// success when SessionCredentialsRemoved is at least 1; Check then reports it
	// missing. The person's name is AffectedUser, required on both actions with Outcome success and otherwise written when known, never a placeholder.
	// Also on ActionAuthnUsernameMove (v0.38.0): the account the username belonged
	// to before, as authn held it on the credential, never what the caller typed;
	// with Outcome success required, or left out and marked when the credential
	// held none. Also on ActionAuthnUsernameRetire (v0.38.0): the account authn
	// read as the username's, never the one the caller named; see there for the
	// records it is written on, and AffectedUserNoClaim for a username of which no
	// account is known.
	AffectedUserClaim string
	// AffectedUserNoClaim says that authn looked, and that no account is known for
	// the username (krateo.audit.affected_user.no_claim, v0.38.0): true writes the
	// key, and AffectedUserClaim is then no gap; false writes nothing, and a missing
	// AffectedUserClaim is marked. Only on ActionAuthnUsernameRetire with Outcome
	// success and no NoChange, with AffectedUserClaim empty and no credential
	// removed; otherwise it is ignored.
	AffectedUserNoClaim bool
	// MovedToClaim is the account a username is moved to
	// (krateo.audit.moved_to.claim, v0.38.0), in the form of IdentityClaim: what
	// the caller asked for, the administrator, not verified to be the same person.
	// With DenialReasonMoveNotAllowed the caller is no administrator. Only on
	// ActionAuthnUsernameMove, required there with Outcome success; on a denied
	// or failed record set it only when its issuer is configured, so leave it empty
	// with DenialReasonMoveToNotConfigured: Emit can't tell. Emit leaves it
	// out anywhere else and when it is not of format identity_claim. Never write
	// it, or AffectedUserClaim, on a log line.
	MovedToClaim string
	// MoveReason is why a username is moved (krateo.audit.move.reason, v0.38.0):
	// one of MoveReasons. Only on ActionAuthnUsernameMove, required there with
	// Outcome success; Emit leaves out any other value.
	MoveReason string
	// AssertedReference is the number of the administrator's own ticket for a
	// move (krateo.audit.asserted.reference, v0.38.0): 1 to 64 of
	// [A-Za-z0-9._/#-] (ValidReferenceNumber). The caller's statement, not
	// verified. Optional, only on ActionAuthnUsernameMove; Emit leaves out a value
	// that does not fit, with no mark.
	AssertedReference string
	// SessionSigninBlocked says whether ending the sign-in also blocked the
	// person from signing in again (krateo.audit.session.signin_blocked,
	// v0.29.0): nil omits it, true and false are both written. Only on
	// ActionAuthnSessionEnd with Outcome success, where it is required; Emit
	// leaves it out anywhere else.
	SessionSigninBlocked *bool
	// SessionCredentialsRemoved is how many credentials the ending removed
	// (krateo.audit.session.credentials_removed, v0.29.0): nil omits it, 0 is
	// written (a repeat, the sign-in was already ended). Only on
	// ActionAuthnSessionEnd, ActionAuthnLogout, ActionAuthnUsernameMove and ActionAuthnUsernameRetire (both v0.38.0) with Outcome success, where it is required, or
	// failure, where it counts a partial removal; Emit leaves it out anywhere
	// else, on a dry run of a move and when it is negative.
	SessionCredentialsRemoved *int64
	// SessionCredentialsRemaining is how many credentials the ending could not
	// remove (krateo.audit.session.credentials_remaining, v0.29.0): 1 or more.
	// Only on the same actions with Outcome failure; Emit leaves it out
	// anywhere else and when it is below 1. Optional.
	SessionCredentialsRemaining *int64
	// SessionIssuedBefore is the time before which every token of the person is
	// refused once the sign-in is ended
	// (krateo.audit.session.issued_before_time_unix_nano, v0.29.0), written as
	// nanoseconds since the Unix epoch. Zero omits it. Only on
	// ActionAuthnSessionEnd, optional.
	SessionIssuedBefore time.Time
	// CompareDay is the day an ActionAuditCompare record covers
	// (krateo.audit.compare.day, v0.30.0): YYYY-MM-DD in UTC (format iso_day).
	// Only on ActionAuditCompare, where it is required; Emit leaves it out
	// anywhere else and when it is not of that form. The realm compared is
	// IdentityProvider.Realm.
	CompareDay string
	// CompareSource is the stream compared, user_events or admin_events
	// (krateo.audit.compare.source), and CompareFinal whether this is the
	// second look at the day (krateo.audit.compare.final): a nil pointer is
	// "not stated", a pointer to false is written. Only on ActionAuditCompare.
	CompareSource string
	CompareFinal  *bool
	// CompareNotComparableReason says why the stream could not be compared
	// (krateo.audit.compare.not_comparable_reason, v0.30.0): events_off,
	// type_not_enabled, retention_too_short or source_unreachable. The outcome
	// is then failure, and Emit writes none of the numbers below, so that no
	// one reads 0 and 0 as complete.
	CompareNotComparableReason string
	// CompareAtSource is how many events the source holds for the day,
	// CompareInTrail how many of them the audit table holds,
	// CompareFetchedAgain how many that were missing were fetched again,
	// CompareStillMissing how many are still missing after that,
	// CompareOnlyInTrail how many the audit table holds that the source no
	// longer has, CompareRefused how many the writer refused and
	// CompareUnknownType how many were of a type the comparison does not know
	// (krateo.audit.compare.*, v0.30.0). A nil pointer is "not stated"; a
	// pointer to 0 is written, because 0 is the answer of a good day. Only on
	// ActionAuditCompare without a reason; a negative count is left out.
	CompareAtSource, CompareInTrail, CompareFetchedAgain, CompareStillMissing, CompareOnlyInTrail, CompareRefused, CompareUnknownType *int64
	// GapCount, GapFirst, GapLast and GapReason are the record of what could not be sent
	// (krateo.audit.gap.*, v0.34.0): how many records, the time of the first and of the last, and
	// why (GapQueueFull, GapRefused, GapTooLarge or GapShutdown). Only on ActionAuditGap, where
	// all four are required; see GapEvent.
	GapCount          int64
	GapFirst, GapLast time.Time
	GapReason         string
	// Items is how many items one record stands for (krateo.audit.items, v0.34.0): 2 or more, written
	// only when the outcome says that nothing was executed (OutcomeDenied, or the denial reason
	// dry_run_not_executed); otherwise it is left out, as 0 and 1 are.
	Items int64
	// ConsentKind, ConsentTextVersion and ConsentGivenAt are the keys of a recorded consent
	// (krateo.audit.consent.kind, text_version and given_at, v0.35.0), the controller writer's, on
	// ActionConsentRecord, where all three are required and no mark excuses them, and optional on the
	// controller's other actions (ActionConsentWithdraw, or the record of a write to a CRM that records the
	// consent too), where they are all three or none. A kind is one of ConsentKinds, a text version is an id
	// of 1 to 64 characters, optionally a slash and 1 to 31 more (96 at most), a time is written in UTC and is
	// not later than the time of the record itself. A value that does not fit is not written and not cut;
	// Check then reports the key as missing.
	ConsentKind, ConsentTextVersion string
	ConsentGivenAt                  time.Time
	// Decision, DecisionReason and DecisionTextGiven are what was decided on an
	// access request (krateo.audit.decision, decision_reason and
	// decision_text_given, v0.39.0), the controller writer's, on
	// ActionAccessRequestDecision only. Decision is one of Decisions. With
	// DecisionRejected, DecisionReason is one of DecisionReasons and required:
	// DecisionReasonNotGiven says that no reason was given, and Emit never fills
	// it in. DecisionTextGiven says whether a text was written (nil is not
	// stated); the text itself has no place here. A value that is not on its list,
	// and either of the two without DecisionRejected, is not written.
	Decision, DecisionReason string
	DecisionTextGiven        *bool
	// LookupIdentityClaim is the identity claim a caller of
	// ActionAuthnUsernameLookup asked about
	// (krateo.audit.lookup.identity_claim, v0.31.0), of format identity_claim,
	// and LookupNamesFound how many platform names belong to it
	// (krateo.audit.lookup.names_found; nil is "not stated", a pointer to 0 is
	// written). Both only on that action, where they are required with the
	// outcome success; Emit leaves them out anywhere else.
	LookupIdentityClaim string
	LookupNamesFound    *int64
	// ReviewDecision (keep or revoke) and ReviewDecidedBy (person, deadline or
	// person_unattested) are the decision of ActionCampaignDecide
	// (krateo.audit.review.decision and .decided_by, v0.30.0), the controller
	// writer's. Both are required there; Emit leaves them out anywhere else and
	// when they are not of the closed set.
	ReviewDecision, ReviewDecidedBy string
	// ReviewSubjectKind (User, Group or ServiceAccount), ReviewSubjectName and
	// ReviewSubjectNamespace (ServiceAccount only) name the one subject of the
	// grant a decision is about (krateo.audit.review.subject_*, v0.30.0). For a
	// User, AffectedUser is the same name. An unknown kind is left out, so
	// Check reports it missing.
	ReviewSubjectKind, ReviewSubjectName, ReviewSubjectNamespace string
	// AccessRoleKind (ClusterRole or Role), AccessRoleName and ReviewCampaign
	// say which right the binding of a decision granted and which campaign
	// decided about it (krateo.audit.access.role_kind, .role_name and
	// .campaign, v0.32.0); all three are required on ActionCampaignDecide.
	// ReviewDecidedAt is the time a person decided (krateo.audit.review.decided_at,
	// RFC 3339): required with decided_by person, optional with
	// person_unattested, never written with deadline; the zero time is not
	// stated. A role kind of another value or a name that is not of its
	// format is left out, so Check reports it missing.
	AccessRoleKind, AccessRoleName, ReviewCampaign string
	ReviewDecidedAt                                time.Time
	// AssertedCause is what the caller of ActionAuthnSessionEnd,
	// ActionAuthnSessionUnblock or ActionAuthnUsernameRetire (v0.38.0) said caused the call
	// (krateo.audit.asserted.cause_ref.*, v0.29.0), exactly as the caller
	// stated it. It is NOT verified, and it is never read as Cause
	// (krateo.audit.cause_ref.*, which a controller establishes itself and which
	// sets the retention class of a record). Only on those three; Emit leaves
	// it out anywhere else. Optional.
	AssertedCause CauseRef
	// TokenAudience is the audience of the token a /delegate exchange issued,
	// or the requested audience it refused with
	// DenialReasonAudienceNotAllowed (krateo.audit.token.audience, v0.15.0),
	// which is always set on such a refusal: that audience is always well
	// formed, since a malformed requested audience is refused with
	// DenialReasonInvalidRequest and never set here. Emit writes it only
	// when it is of format token_audience (ValidTokenAudience), a defence
	// against a writer bug, not a path a writer takes.
	TokenAudience string
	Preview       Preview
	// DryRun marks a write the authority was asked to validate and not
	// persist (Kubernetes dryRun=All) -> krateo.audit.dry_run=true. A request
	// or action writer (WithWriter) gets dry_run=false on every other write
	// record; a read never carries the key. The action literal is the
	// caller's either way (snowplow writes call.dryRun). Every record of
	// ActionAuthnUsernameMove carries the key (v0.38.0).
	DryRun bool
	// DryRunUnknown says that the request writer does not know whether the write was a dry run
	// (v0.34.0): the key krateo.audit.dry_run is left out and the record names the marker dry_run.
	// DryRun true wins over it. Only the request writer marks; any other writer ignores it.
	DryRunUnknown bool
	// SourceIPsOmitted says that the gateway left the chain of forwarded addresses out whole, because
	// it was longer than the gateway records (v0.34.0): SourceIPs holds what the gateway kept (the last
	// hop alone, or nothing), Emit writes it as given, and the record names the marker source_ips: the
	// rest of the chain is missing. Check accepts the key and the marker together on this writer. Only
	// the gateway writer; any other writer ignores it.
	SourceIPsOmitted bool

	// The Kubernetes object acted on: for a controller, the object it wrote
	// (the apiserver's objectRef of that write). During W1 each is also
	// written under its v0.3 key (k8s.resource.*, k8s.object.*).
	Namespace   string // k8s.namespace.name
	Group       string // krateo.audit.object_ref.api_group (omit for the core group)
	Version     string // krateo.audit.object_ref.api_version
	Resource    string // krateo.audit.object_ref.resource: the plural, always set for a Kubernetes object
	Subresource string // krateo.audit.object_ref.subresource
	Kind        string // krateo.audit.object_ref.kind (optional; never instead of Resource)
	ObjectName  string // krateo.audit.object_ref.name
	// ObjectScope says where the object lives: cluster or namespaced
	// (krateo.audit.object_ref.scope). Empty = not known. Emit sets namespaced
	// itself when there is a namespace; only the writer knows cluster.
	ObjectScope string

	// Identity of the object written or acted on — the Option-B join key.
	ObjectUID             string // krateo.audit.object_ref.uid
	ObjectGeneration      int64  // krateo.audit.object_ref.generation (0 => omitted)
	ObjectResourceVersion string // krateo.audit.object_ref.resource_version

	// ContentSHA256 is the content fingerprint of a write that creates or
	// replaces an object's content (Verb create or update) ->
	// krateo.audit.object_ref.content_sha256. Compute it with the package's
	// ContentSHA256 before the write, from the object the write sends. It is
	// never set for a credential target (a Secret): ContentSHA256 refuses
	// one, and Check reports the key there.
	ContentSHA256 string

	// Client is the provenance a client asserted about this write, as the
	// writer validated it (snowplow's X-Krateo-Provenance header) ->
	// krateo.audit.client.*. Asserted: never identity, outcome or target.
	Client ClientProvenance

	// Cause is, for a controller, the object it reconciled: the custom
	// resource whose reconcile made this write -> krateo.audit.cause_ref.*.
	// Set it on every record of a reconcile, also when the object written is
	// that resource itself. Only a controller writes it. Its UID and
	// Generation join the record to the request that wrote that generation.
	// It has no v0.3 key.
	Cause CauseRef

	// server.address — host[:port] of an external endpoint. A URL is accepted:
	// Emit drops its scheme, userinfo, path, query and fragment. A value with no
	// parseable host is omitted, never written raw.
	ServerAddress string

	// What the writer received, for a writer that serves requests.
	RequestURI string // krateo.request.uri: path and query only
	// SourceIPs is the address of the connection, one entry (krateo.request.source_ips), when the
	// writer fills ClaimedAddresses: RequestAddresses gives both. A writer that does not may still
	// put forwarded entries before it: readers take only the last entry as established.
	SourceIPs []string
	// ClaimedAddresses are the addresses that headers of the request claim
	// (krateo.request.claimed_addresses, v0.40.0), as RequestAddresses returns them: never
	// established, never a policy key. Emit writes each in its canonical form
	// (NormalizeClientAddress) without port and brackets, leaves out what holds no address, with no
	// marker, and keeps the last MaxClaimedAddresses (marker claimed_addresses_cut). Always a list,
	// also for one address. Fill it only once the log collector treats the key as it treats
	// krateo.request.source_ips.
	ClaimedAddresses []string
	// ClientAddress is the address of the client that made the request, as
	// established by a trusted edge in front of the writer
	// (krateo.request.client_address, v0.24.0). Set it only when that edge
	// vouches for it (for example a gateway that knows which proxies it
	// trusts); leave it empty otherwise, which means "not established" and is
	// no gap. Never fill it from a header a client can write. It is not
	// identity of an account and never a policy key; it is handled as
	// identity data because an address can be personal data. Exactly one bare
	// IPv4 or IPv6 address: Emit writes an IPv4-mapped IPv6 address as plain
	// IPv4 and an IPv6 address in its canonical short form
	// (NormalizeClientAddress); a value that is not an address (a port, a
	// zone, brackets, a host name, spaces, two addresses) is omitted, with no
	// marker. Not the last entry of SourceIPs, which is the TCP peer and may
	// be a proxy.
	ClientAddress string
	UserAgent     string    // user_agent.original, cut at 1024 bytes as the apiserver does
	ReceivedTime  time.Time // krateo.request.received_time_unix_nano (zero => omitted)

	// The RESTAction stage that performed the action.
	RESTActionNamespace string // krateo.restaction.namespace
	RESTActionName      string // krateo.restaction.name
	RESTActionStage     string // krateo.restaction.stage
	// EndpointRefNamespace and EndpointRefName name the endpointRef a
	// RESTAction stage dialled ServerAddress through
	// (krateo.audit.endpoint_ref.*, v0.12.0): only on a record whose target
	// is ServerAddress. Emit never writes a name of a per-user clientconfig
	// Secret (it embeds a username): such a name, or any EndpointRefName not
	// of format endpoint_ref_name, is omitted.
	EndpointRefNamespace string
	EndpointRefName      string
	// URLPath is a non-resource path the request served (url.path, v0.12.0),
	// the request writer's third target form, e.g. "/debug/shadow-parity":
	// never beside an object or ServerAddress. No query.
	URLPath string

	// The pam writer's keys (v0.19.0): the privileged-access proxy records one
	// request, or the open and the close of a stream, and the recording of a
	// session by reference. A record of any other writer leaves them unset
	// (Check reports one that sets them: not-for-writer).

	// RequestID is the gateway's id of the request -> krateo.audit.request_id.
	// Stable across the writer's export retries; the open and the close record
	// of one stream share it. For the action and controller writers (v0.25.0)
	// it is the id of one change: its intent and its result, and every record
	// of a change with several, share it. When the Event has a RecordPhase and
	// no RequestID, Emit mints one (NewRequestID); a writer that writes the
	// second record of a change sets the id of the first. Never take it from
	// a client.
	RequestID string
	// RecordPhase is which record of a request this is ->
	// krateo.audit.record_phase: RecordPhaseRequest, RecordPhaseOpen or
	// RecordPhaseClose, as the Action declares, or (v0.25.0, the action and
	// controller writers) RecordPhaseIntent or RecordPhaseResult.
	RecordPhase string
	// Duration is how long the request, or the stream from open to close, took
	// -> krateo.audit.duration_ms (whole milliseconds). Nil omits the key,
	// which an open record must; a zero duration is written as 0.
	Duration *time.Duration
	// Container is the container an exec or attach request targeted ->
	// krateo.audit.object_ref.container, when the caller named one.
	Container string
	// PAM is the stream and the grant of a pam record.
	PAM PAM
	// Content is the stored recording of a session, by reference.
	Content Content

	// The identity_provider writer's keys (v0.27.0): an event an identity
	// provider recorded itself, fetched by a reader from the provider's own
	// event store. A record of any other writer leaves them unset (Check
	// reports one that sets them: not-for-writer). Emit never writes a value
	// the schema refuses for the writer, as for pam: it omits it and marks the
	// gap, and it does not sort, deduplicate or shorten a list.

	// Time is the time the provider gave the event. For the identity_provider
	// writer it is required, and it is the record's Timestamp (the observed
	// time stays the time of the call). EmitChecked returns ErrTimeRequired for
	// a zero time and ErrTimeInFuture for one more than MaxTimeSkew after the
	// call, and in both cases nothing is written: a made-up time would be a
	// wrong fact. There is no lower limit: the first fetch of a reader goes
	// back as far as the provider keeps its events. For any other writer a set
	// Time is ignored (the record has the time of the call) and EmitChecked
	// returns ErrTimeNotForWriter.
	Time time.Time
	// TimeSource says where the controller writer's time of a step comes
	// from -> krateo.audit.time_source (v0.32.0): TimeSourceStored,
	// TimeSourceObserved (then Event.Time is the record's Timestamp) or
	// TimeSourceUnknown (then Event.Time is zero and the record has no
	// Timestamp, only the observed time). Required on the grant steps.
	TimeSource string
	// GrantScopeName is the name of the released right of a grant step ->
	// krateo.audit.grant.scope_name (v0.32.0), a dns_label. A value of another
	// form is left out and marked grant_scope_name. Required on the grant
	// steps (GrantStepActions), the controller writer's only.
	GrantScopeName string
	// The other keys of a grant step (v0.32.0), the controller writer's.
	// ActedByName is the person who did the step -> krateo.audit.acted_by.name
	// (never on grant.expire) and ActedBySource says whether anybody verified it
	// (ActedBySource*), written with the name only. GrantScope (GrantScope*),
	// GrantTargetNamespace (only with a scope) and GrantJustificationGiven (never
	// the text) are optional. GrantNotBefore and GrantExpiresAt are written in
	// UTC, both or neither, on grant.approve, grant.revoke and grant.expire only.
	// On a grant step Emit sets krateo.audit.request_id from ObjectUID
	// (GrantRequestID), the phase result, and the object's api group and resource
	// when the Event leaves them empty.
	ActedByName, ActedBySource string
	// ActedByProgram says, on ActionGrantRevoke with no ActedByName, that the program revoked the grant itself
	// (v0.35.0) -> krateo.audit.acted_by.program, true. Without it a revoke with no name is marked
	// acted_by_name, "not known": a writer that does not say it did it itself claims nothing. With a name the
	// field is ignored, and Emit returns ErrActedByProgramHasName after it wrote the record.
	ActedByProgram                   bool
	GrantScope, GrantTargetNamespace string
	GrantNotBefore, GrantExpiresAt   time.Time
	GrantJustificationGiven          *bool
	// UserID is the provider's own unchanging id of the actor, when known ->
	// user.id. Identity data. Not on idp.account.reset_requested, which has no
	// actor. Never a name: user.name is the reader's lookup of this id. On
	// idp.account.impersonated (v0.39.0) it is the administrator's: empty marks
	// the record actor_id, and the id of the account itself (AffectedUserUID) is
	// left out and marked in the same way, with the name and the class;
	// EmitChecked then returns an error.
	UserID string
	// SourceEvent is the provider's own id and type of the event.
	SourceEvent SourceEvent
	// IdentityProvider is what the provider says about where the event
	// happened and what it was about.
	IdentityProvider IdentityProvider
	// CredentialType is the kind of credential an account action set or
	// removed -> krateo.audit.credential.type: one of the CredentialType*
	// values. Required when idp.account.credential_set or credential_removed
	// succeeded.
	CredentialType string
	// ChangedFields are the NAMES of the account fields a profile change
	// touched -> krateo.audit.changed_fields, never a value: sorted, without a
	// repeated name, at most 32, and a name that is an address or a name=value
	// pair is refused. An e-mail address is the name "email".
	ChangedFields []string
	// RequiredActions are the actions a person is asked to take on
	// idp.account.setup_link_used -> krateo.audit.required_actions, sorted,
	// without a repeated name.
	RequiredActions []string
}

// SourceEvent is the identity provider's own id and type of an event
// (v0.27.0).
type SourceEvent struct {
	// ID is the provider's id of the event -> krateo.audit.source_event.id,
	// format opaque_id. Two records of one realm with the same ID are the same
	// event: the library has no memory and refuses neither.
	ID string
	// Type is the provider's type of the event ->
	// krateo.audit.source_event.type, such as LOGIN_ERROR (format upper_token).
	Type string
}

// IdentityProvider is where an identity provider's event happened and what it
// was about (v0.27.0).
type IdentityProvider struct {
	// Realm is the realm or directory the event belongs to ->
	// krateo.audit.identity_provider.realm. On the actions of
	// AccountRealmActions (v0.38.0) the realm the account id belongs to, as
	// configured: optional, and left out with no mark when it is no realm_name.
	Realm string
	// ActorRealm is the actor's realm when it is not the event's ->
	// krateo.audit.identity_provider.actor_realm.
	ActorRealm string
	// ClientID is the application the person used ->
	// krateo.audit.identity_provider.client_id. Required when an actor is known
	// and its class could not be established (the actor_class is marked), except
	// on ActionIDPAccountImpersonated (v0.39.0), whose event may name none.
	ClientID string
	// Broker is the alias of the outside provider that vouched for the person
	// -> krateo.audit.identity_provider.broker.
	Broker string
	// SessionSHA256 is the hash of the provider's session id ->
	// krateo.audit.identity_provider.session_sha256 (v0.32.0), formed with
	// IdentityProviderSessionHash by both writers, so that the provider's record
	// of a sign-in and authn's record of it carry the same value. The hash of no
	// input is left out. Allowed on idp.signin, idp.signout, idp.account.*, and
	// on authn.login.oidc, authn.login.oauth, authn.stepup.oidc and authn.logout.
	SessionSHA256 string
	// ErrorCode is the provider's code for why the event was refused or failed
	// -> krateo.audit.identity_provider.error_code. Required when the outcome is
	// not success, and forbidden on a success.
	ErrorCode string
	// ResourceType and ResourcePath are what an administrator acted on ->
	// krateo.audit.identity_provider.resource_type and resource_path. Required
	// on idp.admin.*, forbidden elsewhere. A path has no query and no fragment.
	// An empty path, or one the format refuses, marks the record resource_path
	// (v0.39.0).
	ResourceType string
	ResourcePath string
	// GroupID is the provider's id of the group an administrator's action was
	// about -> krateo.audit.identity_provider.group_id (v0.39.0), only on
	// idp.admin.*. The group's path is Event.MembershipGroup.
	GroupID string
	// GroupsAtReading are the full paths of the groups of an account an
	// administrator created, as the provider gave them when the event was read ->
	// krateo.audit.identity_provider.groups_at_reading and groups_at_reading_count
	// (v0.39.0). nil is "not known" and writes nothing; an empty list is "none".
	// Give every group or nil: of a list that was read in part only, say
	// GroupsAtReadingUnknown, since Emit counts what it is given.
	// Only on ActionIDPAdminCreate with OutcomeSuccess and the resource type
	// IdentityProviderResourceTypeUser, or IdentityProviderResourceTypeRealm with
	// a path of IdentityProviderUserPathPattern (users/<id>). Emit removes the
	// repeats, sorts the list and counts it; an entry that is no full path is left
	// out (marker access_list_entry), and a list above 50 entries or 8,192 bytes is
	// cut (marker value_left_out).
	GroupsAtReading []string
	// GroupsAtReadingUnknown says that the groups were asked for and could not be
	// read: the record is marked groups_at_reading. It changes nothing beside a
	// list.
	GroupsAtReadingUnknown bool
	// AffectedUserNameUnknown says that the name of the person in
	// Event.AffectedUserUID was looked up and not found: an account or an
	// administrator action without Event.AffectedUser is marked
	// affected_user_name (v0.39.0).
	AffectedUserNameUnknown bool
	// MembershipGroupUnknown says that the path of the group was looked up and not
	// found: an administrator action without Event.MembershipGroup is marked
	// membership_group (v0.39.0). A path that is no full path is left out and
	// marked in the same way.
	MembershipGroupUnknown bool
	// Impersonator is the administrator in whose hands the session of the account
	// was (v0.39.0).
	Impersonator Impersonator
}

// PAM is the stream and the break-glass grant a pam record names (v0.19.0).
type PAM struct {
	// SessionID is the exec, attach or port-forward stream id ->
	// krateo.audit.pam.session_id, a UUID: on both records of a pam.stream and
	// on a pam.replay. Not session.id, the baggage correlation id. Emit
	// writes it only when it is of format uuid.
	SessionID string
	// GrantID is the approved break-glass grant that authorises the request
	// -> krateo.audit.pam.grant_id, when the identity came from one. An opaque
	// id, not identity.
	GrantID string
}

// Content is a session recording's reference, never its bytes (v0.19.0): on
// the close record of a pam.stream, and ObjectKey also on a pam.replay.
type Content struct {
	// ObjectKey is the opaque key of the stored recording ->
	// krateo.audit.content.object_key, sessions/YYYY/MM/DD/<uuid>.cast or
	// .pfwd. Emit writes it only when it is of format pam_object_key
	// (ValidPAMObjectKey), so a name can never be written in it.
	ObjectKey string
	// SHA256 is the lowercase hex SHA-256 of the final stored bytes, set only
	// after the store's locked commit -> krateo.audit.content.sha256. Written
	// only when it is of format sha256_hex (ValidSHA256Hex).
	SHA256 string
	// Capture is how the capture ended -> krateo.audit.content.capture:
	// ContentCaptureComplete, ContentCaptureTerminatedAtCap,
	// ContentCaptureFailed, ContentCapturePartial or ContentCaptureStreamCut.
	Capture string
	// CaptureReason is why the end piece was not stored, or nothing was ->
	// krateo.audit.content.capture_reason (v0.32.0): ContentCaptureReason*.
	// Set with ContentCapturePartial (required there) or ContentCaptureFailed.
	CaptureReason string
	// Check is what a replay found when it checked the recording ->
	// krateo.audit.content.check (v0.32.0): ContentCheck*.
	Check string
	// GivenHeadSHA256 is the last hash the CALLER gave to a replay that checks
	// the recording -> krateo.audit.content.given_head_sha256 (v0.32.0). Written
	// with ContentCheckOk and ContentCheckMismatch only; it is the value given,
	// not one read from the audit store.
	GivenHeadSHA256 string
	// Pieces is the number of stored pieces of a recording kept in pieces, the
	// end piece included -> krateo.audit.content.pieces (v0.32.0). Zero omits
	// the key; a value is written only when it is at least 1.
	Pieces int64
	// HeadSHA256 is the lowercase hex SHA-256 of the LAST stored piece of a
	// recording kept in pieces -> krateo.audit.content.head_sha256 (v0.32.0).
	// Written only when it is of format sha256_hex (ValidSHA256Hex). Never set
	// together with SHA256.
	HeadSHA256 string
	// Bytes are the byte counts of the recording; nil omits a count, a
	// pointer to 0 writes 0.
	Bytes ContentBytes
}

// ContentBytes are the recorded byte counts of a stream (v0.19.0):
// krateo.audit.content.bytes.{stdin,stdout,stderr,forward}.
type ContentBytes struct {
	Stdin, Stdout, Stderr, Forward *int64
}

// Int64 returns a pointer to v, for the optional counts of ContentBytes.
func Int64(v int64) *int64 { return &v }

// CauseRef names the Kubernetes object a controller reconciled, as the
// apiserver's objectRef names an object (Event.Cause). The zero value names
// none; an unset field is omitted.
type CauseRef struct {
	Group      string // krateo.audit.cause_ref.api_group (omit for the core group)
	Version    string // krateo.audit.cause_ref.api_version
	Resource   string // krateo.audit.cause_ref.resource: the plural
	Namespace  string // krateo.audit.cause_ref.namespace
	Name       string // krateo.audit.cause_ref.name
	UID        string // krateo.audit.cause_ref.uid
	Generation int64  // krateo.audit.cause_ref.generation (0 => omitted)
}

// Emitter wraps one OTel Logs API Logger. Build it once from the process
// LoggerProvider and inject it. A nil Emitter (or one with a nil logger) is a
// no-op, so a component with OTLP logs disabled never panics and needs no
// nil-guard at each call site.
type Emitter struct {
	logger log.Logger
	actor  *principal
	writer Writer

	incomplete metric.Int64Counter
	unattached metric.Int64Counter
	notAllowed metric.Int64Counter // nil when WithoutNotAllowedReport
}

type principal struct {
	name  string
	roles []string
	class Class
}

// Option configures an Emitter.
type Option func(*options)

type options struct {
	actor  *principal
	writer Writer
	meters metric.MeterProvider

	noNotAllowed bool
}

// WithActor makes username, of class class, the actor of every record whose
// Event names none: a controller or tool executor reporting its own principal.
// For a controller, username is system:serviceaccount:<namespace>:<name> and
// class is ClassController.
func WithActor(username string, class Class) Option {
	return func(o *options) { o.actor = &principal{name: username, class: class} }
}

// ExportMaxBatch is the most records a writer sends in one request: set it
// with sdklog.WithExportMaxBatchSize(audit.ExportMaxBatch) on the batch
// processor. The collectors take at most ExportMaxRequestBytes (8 MiB) per
// request, and a request above it is refused, and the Go
// SDK limits a request by the number of records only (default 512). A record
// with every list full (v0.33.0: 50 recipients before and after at up to 1000
// characters each, 200 permissions added and removed) is about 121 kB as
// JSON; 64 of them stay under the limit, 512 do not (about 52 MB). The lists
// are not cut in bytes: the audit record is worth more than a smaller request.
// The test internal/otlpwire TestExportMaxBatch_FullRecordsFitTheLimit
// computes it from the real encoding, so a longer list later turns it red.
const (
	ExportMaxBatch        = 64
	ExportMaxRequestBytes = 8 << 20
)

// WithWriter declares the writer class the Emitter records for, so Emit marks
// every gap that class must mark. Without it, Emit marks a gap only when every
// writer class that can write the key would have to.
func WithWriter(w Writer) Option { return func(o *options) { o.writer = w } }

// WithMeterProvider sets where the Emitter counts incomplete records. The
// default is the global MeterProvider (otel.GetMeterProvider).
func WithMeterProvider(mp metric.MeterProvider) Option {
	return func(o *options) { o.meters = mp }
}

// MetricIncomplete counts the records Emit emitted marked
// krateo.audit.incomplete, one point per marker: {marker="actor"} is a record
// emitted with no actor. The attribute names a marker, never a value of the
// record.
const MetricIncomplete = "krateo.audit.records.incomplete"

// MetricRecordedMarkerUnattached counts the records Emit emitted whose
// krateo.audit.recorded marker reached no trace: no WithRecordedMarker holder
// on ctx, and no recording span. {reason="no_span"}: no span at all;
// {reason="not_recording"}: the span on ctx had ended or does not record. The
// record itself was emitted. No identity in the attribute.
const MetricRecordedMarkerUnattached = "krateo.audit.recorded_marker.unattached"

const meterName = "github.com/krateo-platformops/audit"

// New returns an Emitter bound to logger, typically
// provider.Logger("<your module>/audit").
func New(logger log.Logger, opts ...Option) *Emitter {
	var o options
	for _, opt := range opts {
		opt(&o)
	}
	if o.meters == nil {
		o.meters = otel.GetMeterProvider()
	}
	m := o.meters.Meter(meterName)
	incomplete, _ := m.Int64Counter(MetricIncomplete, metric.WithUnit("{record}"),
		metric.WithDescription("Audit records emitted marked krateo.audit.incomplete, by marker. actor: the record named no actor."))
	unattached, _ := m.Int64Counter(MetricRecordedMarkerUnattached, metric.WithUnit("{record}"),
		metric.WithDescription("Audit records emitted whose krateo.audit.recorded marker reached no trace: no WithRecordedMarker holder, and no recording span on ctx. by reason: no_span, not_recording."))
	em := &Emitter{logger: logger, actor: o.actor, writer: o.writer, incomplete: incomplete, unattached: unattached}
	if !o.noNotAllowed {
		em.notAllowed, _ = m.Int64Counter(MetricNotAllowed, metric.WithUnit("{record}"),
			metric.WithDescription("Audit records a writer that is not strict wrote with a combination its rules do not allow (a denial reason on an action that may not carry it, a key outside its condition), by kind, action, reason. The record is unchanged."))
	}
	return em
}

// Emit writes one canonical AuditEvent. ctx should carry the active span (so the
// SDK stamps TraceId/SpanId) and, on a request path, the W3C baggage (so
// session.id is captured).
//
// Emit is the one writer, and it never drops a record:
//   - a record missing a key its writer must write, the actor included (no
//     Event.UserName and no WithActor), is emitted without it and marked
//     krateo.audit.incomplete=<markers>, and each marker is counted under
//     MetricIncomplete;
//   - it rejects nothing: a key outside the schema is a Check finding in the
//     writer's tests, never a reason not to emit;
//   - it never writes an inbound session.id its own Check rejects: a baggage
//     session.id that is not of format session_id (ValidSessionID) is
//     omitted. The request writer must establish a valid id, so its record
//     is then marked session; for the gateway and action writers a
//     malformed client value is refused input, omitted plainly with no
//     marker. A request writer puts a valid id on ctx first, as authn's
//     request middleware does (it keeps a valid inbound id and mints one
//     otherwise);
//   - the one record it does not write is an identity_provider record whose
//     Event.Time is zero or more than MaxTimeSkew in the future: a made-up
//     time would be a wrong fact (EmitChecked returns ErrTimeRequired or
//     ErrTimeInFuture; Emit says nothing);
//   - it sets the LogRecord EventName and the event.name attribute, stamps
//     krateo.audit.schema_version, writes the v0.3 keys beside their
//     replacements (W1), and makes every string valid UTF-8 (Sanitize);
//   - once the logger has taken the record (it reports itself enabled for
//     it), it marks the request recorded: on ctx's WithRecordedMarker holder
//     when one is installed, else SpanKeyRecorded=true on the span active on
//     ctx while that span records. With neither, the marker reaches no trace:
//     that is counted under MetricRecordedMarkerUnattached and logged once
//     per process at WARN, and the record stays emitted. A nil Emitter or
//     logger, or a disabled logger, marks and counts nothing.
func (e *Emitter) Emit(ctx context.Context, ev Event) {
	_ = e.emit(ctx, ev)
}

// EmitChecked is Emit that says whether anything was refused (v0.19.0). It runs
// the same code and writes the same record, and returns what Emit discards.
//
// For a strict writer (StrictEmit) it returns a non-nil *EmitError when Emit
// omitted a key it refused, or when the record it wrote does not conform for a
// reason other than a gap (missing, incomplete): a consumer that must not
// serve on a record that does not conform fails the request closed on it. The
// record is written all the same, with the gap marked, so the refusal leaves a
// trace. The error names keys and reasons and never a value: a refused value
// may be the secret.
//
// For a writer that is not strict it always returns nil in this release. nil
// there does not mean the record conforms: it means nothing was checked; run
// Check for that.
func (e *Emitter) EmitChecked(ctx context.Context, ev Event) error {
	return e.emit(ctx, ev)
}

// EmitError is what EmitChecked returns for a strict writer's record that had
// a key refused or does not conform: the keys Emit omitted and the violations
// of the record as written, other than gaps. Keys and reasons, never values.
type EmitError struct {
	Writer     Writer
	Omitted    []string
	Violations []Violation
}

func (e *EmitError) Error() string {
	var parts []string
	if len(e.Omitted) > 0 {
		parts = append(parts, "omitted "+strings.Join(e.Omitted, ", "))
	}
	if len(e.Violations) > 0 {
		vs := make([]string, len(e.Violations))
		for i, v := range e.Violations {
			vs[i] = v.Key + ": " + string(v.Reason)
		}
		parts = append(parts, "does not conform: "+strings.Join(vs, ", "))
	}
	return "audit: strict writer " + string(e.Writer) + " refused a value: " + strings.Join(parts, "; ")
}

func (e *Emitter) emit(ctx context.Context, ev Event) error {
	if e == nil || e.logger == nil {
		return nil
	}
	if e.writer == WriterController && slices.Contains(GrantStepActions, ev.Action) {
		// A grant step (v0.32.0): the request id is the Grant's, so that every step
		// of one grant shares it; the phase is result.
		if ev.ObjectUID != "" {
			ev.RequestID = GrantRequestID(ev.ObjectUID)
		}
		if ev.RecordPhase == "" {
			ev.RecordPhase = RecordPhaseResult
		}
		if ev.Group == "" {
			ev.Group = GrantAPIGroup
		}
		if ev.Resource == "" {
			ev.Resource = GrantResource
		}
	}
	if ev.RecordPhase != "" && ev.RequestID == "" && (e.writer == WriterAction || e.writer == WriterController) {
		// The id of a change is the library's (v0.25.0), never the client's.
		ev.RequestID = NewRequestID()
	}
	// A refusal made before anybody was looked up (v0.37.0), whichever writer is declared, or none.
	early := fromRequest(ev.Action, ev.RecordPhase, ev.Outcome, ev.DenialReason)
	now := clock()
	timeErr, write := timeError(e.writer, ev.TimeSource, ev.Time, now)
	if !write {
		return timeErr
	}
	attrs := attributes(ctx, ev, e.actorOf(ev))
	idpAttrs, groupLeftOut, groupsCut := idpAdminAttributes(ev)
	attrs = append(attrs, idpAttrs...)
	if e.writer == WriterIdentityProvider && slices.Contains(idpAdminActions, ev.Action) && ev.MembershipGroup != "" && !ValidGroupPath(ev.MembershipGroup) {
		// A path that is no full path (v0.39.0): the strict step refuses it, so that the gap is marked and EmitChecked names it.
		attrs = append(attrs, attribute.String(KeyMembershipGroup, ev.MembershipGroup))
	}
	if e.writer == WriterIdentityProvider && idpPersonRefused(ev) {
		// An id of the person that is no printable text (v0.39.0): the strict step refuses it, so that the record is marked and EmitChecked names it.
		attrs = append(attrs, attribute.String(KeyAffectedUserUID, ev.AffectedUserUID))
	}
	{
		// The time of the record itself: the time of the step for a controller that gives one, else the time of the call.
		recordAt := now
		if stepTime(e.writer, ev.TimeSource) {
			recordAt = ev.Time
		}
		attrs = append(attrs, consentAttributes(ev, recordAt)...)
		attrs = append(attrs, decisionAttributes(ev)...)
	}
	if ev.Action == ActionAuditGap && e.writer != "" {
		// The record of a gap names no actor, no verb and no request (v0.34.0): whatever the schema
		// calls unexpected on it is not written, whatever the Emitter would add by default.
		bad := map[string]bool{}
		for _, v := range Check(e.writer, attrs) {
			if v.Reason == ReasonUnexpected {
				bad[v.Key] = true
			}
		}
		attrs = slices.DeleteFunc(attrs, func(kv attribute.KeyValue) bool { return bad[string(kv.Key)] })
	}
	accessLeftOut, accessCut := false, false
	if e.writer == "" || e.writer == WriterRequest || e.writer == WriterController {
		// The right a write to a role binding or a role gave (v0.33.0): the
		// lists are made here, so that every writer writes them the same way.
		var extra []attribute.KeyValue
		extra, accessLeftOut, accessCut = accessAttributes(ev)
		attrs = append(attrs, extra...)
		more, leftOut2, cut2 := groupListAttributes(ev)
		attrs = append(attrs, more...)
		accessLeftOut = accessLeftOut || leftOut2
		accessCut = accessCut || cut2
	}
	if e.writer == "" || e.writer == WriterRequest {
		attrs = append(attrs, authenticationAttributes(ev)...)
	}
	if e.writer != "" && e.writer != WriterRequest && e.writer != WriterController {
		attrs = slices.DeleteFunc(attrs, func(kv attribute.KeyValue) bool { return accessKeys[string(kv.Key)] })
	}
	if e.writer != "" && e.writer != WriterController {
		// The controller's only (v0.34.0): where a membership came from, the baseline's count, the hook.
		attrs = slices.DeleteFunc(attrs, func(kv attribute.KeyValue) bool { return controllerOnlyKeys[string(kv.Key)] })
	}
	if e.writer != "" && e.writer != WriterRequest {
		attrs = slices.DeleteFunc(attrs, func(kv attribute.KeyValue) bool { return accountKeys[string(kv.Key)] })
	}
	if e.writer == WriterGateway || e.writer == WriterPAM || e.writer == WriterIdentityProvider {
		// The scope of the object (v0.33.0) is the request, controller and action writers'.
		attrs = slices.DeleteFunc(attrs, func(kv attribute.KeyValue) bool { return kv.Key == KeyObjectScope })
	}
	if !errorTypeAllowed(e.writer, ev) {
		// error.type (v0.28.0): the controller's, the action's, pam's and (v0.38.0) the request writer's, each with its own list and outcome.
		attrs = slices.DeleteFunc(attrs, func(kv attribute.KeyValue) bool { return kv.Key == KeyErrorType })
	}
	if e.writer != WriterRequest && e.writer != "" {
		// Ending a sign-in (v0.29.0) is the request writer's: any other declared writer has none of these keys.
		attrs = slices.DeleteFunc(attrs, func(kv attribute.KeyValue) bool { return sessionKeys[string(kv.Key)] })
	}
	if e.writer != WriterAction && e.writer != "" {
		// The comparison (v0.30.0) is the action writer's: any other declared writer has none of these keys.
		attrs = slices.DeleteFunc(attrs, func(kv attribute.KeyValue) bool { return compareKeys[string(kv.Key)] })
	}
	// The link of one sign-in's two records (v0.32.0) is for its own actions only.
	attrs = slices.DeleteFunc(attrs, func(kv attribute.KeyValue) bool {
		return !signInLinkKeyAllowed(e.writer, ev.Action, string(kv.Key))
	})
	if e.writer != WriterController && e.writer != "" {
		// The decision of an access review (v0.30.0) is the controller's: any other declared writer has none of these keys.
		attrs = slices.DeleteFunc(attrs, func(kv attribute.KeyValue) bool { return reviewKeys[string(kv.Key)] })
	}
	if e.writer == WriterIdentityProvider {
		// The provider's event was no request of ours: it has no trace and no
		// session, and Emit adds neither.
		attrs = slices.DeleteFunc(attrs, func(kv attribute.KeyValue) bool {
			return kv.Key == KeyNoTraceContext || kv.Key == KeySessionID
		})
	}
	if dry, ok := e.dryRun(ev, attrs); ok {
		attrs = append(attrs, attribute.Bool(KeyDryRun, dry))
	}
	attrs = withLegacyKeysFor(e.writer, attrs)
	requestTextLeftOut := false
	if early {
		// Only the keys of EarlyRefusalKeys: what is added to the record above needs no thought here.
		attrs, requestTextLeftOut = earlyRefusalAttributes(ev.Action, attrs)
		// an id that is no printable text never became an attribute
		requestTextLeftOut = requestTextLeftOut || ev.AffectedUserUID != "" && !ValidUUID(ev.AffectedUserUID)
	}
	// Every value has a size limit (v0.33.0): ONE rule over every key, so that a key added later
	// is limited too. A value that was cut, or an entry that was left out, is marked.
	var leftOutBytes int
	attrs, leftOutBytes = dropLongWhole(attrs)
	roleTotals := roleCounts(attrs)
	cutByKey := map[string][]string{}
	limitValuesBy(attrs, func(k, m string) { cutByKey[k] = append(cutByKey[k], m) })
	if ev.UserAgentCut() {
		// the apiserver's own bound: the value ends with the suffix, and the record says it was cut
		cutByKey[KeyUserAgent] = append(cutByKey[KeyUserAgent], MarkerUserAgentCut)
	}
	var extraMarkers []string
	if groupsCut {
		cutByKey[KeyIdentityProviderGroupsAtReading] = append(cutByKey[KeyIdentityProviderGroupsAtReading], MarkerValueLeftOut)
	}
	if accessCut {
		// an access list above its total limit (entries or bytes): the list is made, and cut, in
		// buildAccessList, so that limitValues finds one that fits
		extraMarkers = append(extraMarkers, MarkerValueLeftOut)
	}
	if leftOutBytes > 0 {
		// a value of a format that is whole or not at all was too long: left out, never cut
		extraMarkers = append(extraMarkers, MarkerValueLeftOut)
		attrs = append(attrs, attribute.Int64(KeyLeftOutBytes, int64(leftOutBytes)))
	}
	var refused []string
	if StrictEmit(e.writer) {
		attrs, refused = strictAttributes(e.writer, attrs)
		// a count is written only for a list the writer may write: one the strict step dropped has none
		roleTotals = rolesStillThere(roleTotals, attrs)
	}
	// a marker of a cut stays only for a key the record still has
	cutMarkers := markersOfKeys(cutByKey, attrs, extraMarkers)
	body := ev.Message
	if StrictEmit(e.writer) || early {
		body = strictBody(e.writer, attrs)
	}
	if !utf8.ValidString(body) {
		body = validUTF8(body)
	}
	if len(body) > MaxValueBytes {
		body = cutBytes(body, MaxValueBytes)
		if !slices.Contains(cutMarkers, MarkerValueLength) {
			cutMarkers = append(cutMarkers, MarkerValueLength)
		}
	}
	// The net under the limits of each value: the whole record fits MaxRecordBytes.
	var fitMarkers []string
	var fitLeftOut int
	attrs, fitMarkers, fitLeftOut = fitRecord(attrs, len(body))
	if fitLeftOut > 0 {
		attrs = setLeftOut(attrs, fitLeftOut)
	}
	for _, m := range fitMarkers {
		if !slices.Contains(cutMarkers, m) {
			cutMarkers = append(cutMarkers, m)
		}
	}
	// a list of groups that is shorter than it was says how many there are
	var roleMarkers []string
	attrs, roleMarkers = withRoleCounts(attrs, roleTotals)
	for _, m := range roleMarkers {
		if !slices.Contains(cutMarkers, m) {
			cutMarkers = append(cutMarkers, m)
		}
	}
	var explicit []string
	if ev.SourceIPsOmitted {
		explicit = append(explicit, "source_ips")
	}
	if ev.DryRunUnknown {
		explicit = append(explicit, "dry_run")
	}
	judged := attrs
	if requestTextLeftOut {
		// The mark is part of what says that nobody was looked up (v0.38.0): the
		// gaps are those of the record as it is written.
		judged = append(slices.Clone(attrs), attribute.String(KeyIncomplete, MarkerRefusedValue))
	}
	markers := missingMarkers(e.markingWriters(attrs), judged, explicit...)
	if ev.SourceIPsOmitted && e.writer == WriterGateway {
		// the key may be there, with what the gateway kept: the mark says that the rest of the chain is not
		markers = insertMarker(markers, "source_ips")
	}
	for _, m := range cutMarkers {
		if e.writer == "" || MarkerAllowed(m, e.writer) {
			markers = insertMarker(markers, m)
		}
	}
	if requestTextLeftOut {
		// A refusal before anybody was looked up (v0.37.0): a value that can only come from the request was left out.
		markers = insertMarker(markers, MarkerRefusedValue)
	}
	if accessLeftOut && (e.writer == "" || MarkerAllowed(MarkerAccessListEntry, e.writer)) {
		markers = insertMarker(markers, MarkerAccessListEntry)
	}
	if methodsUnreadable(ev) && (e.writer == "" || e.writer == WriterRequest) {
		markers = insertMarker(markers, "authentication_methods")
	}
	if ev.MembershipGroup != "" && !ValidGroupPath(ev.MembershipGroup) &&
		(ev.Action == ActionMembershipJoin || ev.Action == ActionMembershipLeave || ev.Action == ActionMembershipRequest || ev.Action == ActionMembershipWithdraw) &&
		e.writer != WriterIdentityProvider && // its own actions are marked by idpAdminMarkers
		(e.writer == "" || MarkerAllowed("membership_group", e.writer)) {
		// A group the Event names that is not a full path: omitted above, and
		// the gap is named. An absent group is no gap (the key is optional).
		markers = insertMarker(markers, "membership_group")
	}
	if e.writer == "" || e.writer == WriterIdentityProvider {
		// What the reader of an identity provider asked for and did not find (v0.39.0).
		for _, m := range idpAdminMarkers(ev, attrs, groupLeftOut) {
			markers = insertMarker(markers, m)
		}
	}
	if ev.CRMProvider != "" && !ValidProviderToken(ev.CRMProvider) &&
		slices.Contains(crmActions, ev.Action) &&
		(e.writer == "" || MarkerAllowed("crm_provider", e.writer)) {
		// A provider the Event names that is not a token: omitted above, and
		// the gap is named. An absent provider is no gap (the key is optional).
		markers = insertMarker(markers, "crm_provider")
	}
	if ev.Action == ActionGrantExchange && ev.ApproverUserName != "" && !ValidPrintableText(ev.ApproverUserName) && (e.writer == "" || MarkerAllowed(MarkerApprover, e.writer)) {
		// A malformed approver is left out; the gap is named only where the key
		// could be required (a grant.exchange record). On any other action the
		// value is simply not written.
		markers = insertMarker(markers, MarkerApprover)
	}
	if e.writer == WriterController && ev.AffectedUserUID == "" &&
		ev.Action == ActionMembershipLeave && MarkerAllowed("affected_user_uid", e.writer) {
		// A membership.leave whose person's id the controller did not read:
		// the gap is named (v0.25.0). The key is optional, so a record that
		// carries neither the id nor the mark is valid. A membership.join is
		// not marked: the controller records the creation of the object and
		// looks the person up later.
		markers = insertMarker(markers, "affected_user_uid")
	}
	if e.writer == WriterController && ev.Action == ActionMembershipLeave && ev.ActedByName == "" && MarkerAllowed("acted_by_name", e.writer) {
		// Who caused a membership to end can be unknown (v0.34.0): the gap is
		// named, never filled with the person who invited them.
		markers = insertMarker(markers, "acted_by_name")
	}
	if e.writer != WriterPAM && ev.hasPAMFields(e.writer) && !(early && e.writer == WriterAction) {
		// pam fields, but not the pam writer's rules: nothing withheld the v0.3
		// keys and no gap of pam's own was marked. Say so.
		markers = insertMarker(markers, MarkerWriter)
	}
	if slices.ContainsFunc(refused, func(k string) bool {
		i, ok := schemaIndex[k]
		return !ok || schemaKeys[i].Marker == "" || !slices.Contains(markers, schemaKeys[i].Marker)
	}) {
		// A refused value whose gap the key's own marker does not name.
		markers = insertMarker(markers, MarkerRefusedValue)
	}
	if len(markers) > 0 {
		attrs = append(attrs, attribute.String(KeyIncomplete, strings.Join(markers, ",")))
		for _, m := range markers {
			e.incomplete.Add(ctx, 1, metric.WithAttributes(attribute.String("marker", m)))
		}
	}
	result := timeErr
	if result == nil && ev.Action == ActionGrantRevoke && ev.ActedByProgram && ev.ActedByName != "" {
		// the Event says both that somebody revoked it and that the program did: the name is written, the field is ignored
		result = ErrActedByProgramHasName
	}
	if StrictEmit(e.writer) {
		var bad []Violation
		for _, v := range Check(e.writer, attrs) {
			if v.Reason != ReasonMissing && v.Reason != ReasonIncomplete {
				bad = append(bad, v)
			}
		}
		omitted := slices.Clone(refused)
		if ownActorLeftOut(ev) {
			// The account stood as the actor of idp.account.impersonated (v0.39.0): the gap is marked actor_id.
			for _, f := range []struct{ k, v string }{{KeyUserID, ev.UserID}, {KeyUserName, ev.UserName}} {
				if f.v != "" {
					omitted = append(omitted, f.k)
				}
			}
		}
		if len(omitted) > 0 || len(bad) > 0 {
			result = &EmitError{Writer: e.writer, Omitted: omitted, Violations: bad}
		}
	}
	for i, kv := range attrs {
		attrs[i] = Sanitize(kv)
	}
	e.reportNotAllowed(ctx, attrs)

	var rec log.Record
	at := now
	if e.writer == WriterIdentityProvider || stepTime(e.writer, ev.TimeSource) {
		at = ev.Time
	}
	// An unknown source leaves the Timestamp out: the time of the call is not
	// the time of the step, and the record has the observed time only.
	if !(e.writer == WriterController && ev.TimeSource == TimeSourceUnknown) {
		rec.SetTimestamp(at)
	}
	rec.SetObservedTimestamp(now)
	rec.SetEventName(EventName)
	rec.SetBody(SanitizeValue(attribute.StringValue(body)))
	if ev.Outcome == OutcomeSuccess || ev.Outcome == "" {
		rec.SetSeverity(log.SeverityInfo)
		rec.SetSeverityText("INFO")
	} else {
		rec.SetSeverity(log.SeverityError)
		rec.SetSeverityText("ERROR")
	}
	rec.AddAttributes(attrs...)

	// Emit always hands the record over (a record is never dropped here), and
	// marks the request recorded only when the logger says it processes the
	// record: a disabled logger drops it, and a dropped record must not keep a
	// trace on its behalf. A marker with no target is never silent: it is
	// counted, and logged once per process.
	handed := e.logger.Enabled(ctx, log.EnabledParameters{Severity: rec.Severity(), EventName: EventName})
	e.logger.Emit(ctx, rec)
	if !handed {
		return result
	}
	if reason := markRecorded(ctx); reason != "" {
		e.unattached.Add(ctx, 1, metric.WithAttributes(attribute.String("reason", reason)))
		warnUnattached(reason)
	}
	return result
}

// dryRun is the krateo.audit.dry_run value Emit writes, if any: true whenever
// the Event says the write was a dry run; false only on a record the declared
// writer class must carry the key on (a request or action writer's write). A
// v0.3 caller declares no writer and sets no DryRun, so its records gain no
// key.
func (e *Emitter) dryRun(ev Event, attrs []attribute.KeyValue) (value, write bool) {
	if ev.DryRun {
		return true, true
	}
	if ev.DryRunUnknown && e.writer == WriterRequest {
		return false, false // the answer is not known: the key is absent and missingMarkers names it
	}
	if e.writer == "" {
		return false, false
	}
	present := make(map[string]attribute.Value, len(attrs))
	for _, kv := range attrs {
		present[string(kv.Key)] = kv.Value
	}
	return false, mustWrite(schemaKeys[schemaIndex[KeyDryRun]].Writers[e.writer], record.New(present))
}

// actorOf is the record's actor: the Event's when it names one, else the
// Emitter's WithActor principal, else the Event's fields as given (a record
// with no user.name, which Emit marks actor).
func (e *Emitter) actorOf(ev Event) principal {
	if e.writer == WriterIdentityProvider {
		// The actor is the one the provider named, never the Emitter's own
		// principal (the reader is not the actor), and it has no roles here.
		return principal{name: ev.UserName, class: ev.ActorClass}
	}
	if ev.UserName == "" && (slices.Contains(callerUnknownReasons, ev.DenialReason) ||
		slices.Contains(callerOptionalReasons, ev.DenialReason) && slices.Contains(callerOptionalActions, ev.Action)) {
		// A sign-in refused before any account was identified (v0.26.0) has no
		// actor: not the Emitter's principal either, and no gap to mark. Nor has
		// an exchange refused for its subject token, on exactly the actions of
		// CallerOptionalActions (nobody is known there); on any other action a
		// missing name is a gap, as before.
		return principal{}
	}
	if ev.UserName == "" && e.actor != nil && e.actor.name != "" {
		return *e.actor
	}
	return principal{name: ev.UserName, roles: ev.UserRoles, class: ev.ActorClass}
}

// markingWriters is the writer classes whose gaps Emit marks: the declared
// one, or every class (missingMarkers then keeps the gaps all of them share).
func (e *Emitter) markingWriters(attrs []attribute.KeyValue) []Writer {
	if e.writer != "" {
		return []Writer{e.writer}
	}
	// A writer-less Emitter marks what every writer that may have written
	// the record would find a gap. A writer scoped to its own actions (pam,
	// schema: action_scoped) is one of them only when the record's action is
	// one of its own; every other writer always is, as before v0.19.0.
	action := ""
	for _, kv := range attrs {
		if string(kv.Key) == KeyAction && kv.Value.Type() == attribute.STRING {
			action = kv.Value.AsString()
		}
	}
	var ws []Writer
	for _, w := range schemaWriters {
		if !ActionScoped(w) || slices.Contains(declaredActions(w), action) {
			ws = append(ws, w)
		}
	}
	return ws
}

// attributes builds the record's schema-v1 attributes from ev (no v0.3 keys,
// no markers, not yet sanitised).
func attributes(ctx context.Context, ev Event, actor principal) []attribute.KeyValue {
	attrs := make([]attribute.KeyValue, 0, 40)
	add := func(k, v string) {
		if v != "" {
			attrs = append(attrs, attribute.String(k, v))
		}
	}
	strs := func(k string, v []string) {
		if len(v) > 0 {
			attrs = append(attrs, attribute.StringSlice(k, slices.Clone(v)))
		}
	}
	num := func(k string, v int64) {
		if v != 0 {
			attrs = append(attrs, attribute.Int64(k, v))
		}
	}

	add(KeyEventName, EventName)
	add(KeySchemaVersion, SchemaVersion)

	ownActor := ownActorLeftOut(ev)
	if ownActor {
		actor = principal{}
	}
	add(KeyUserName, actor.name)
	strs(KeyUserRoles, actor.roles)
	if actor.class.recorded() {
		add(KeyActorClass, string(actor.class))
	}
	add(KeyLegacyEndUserID, ev.EndUserID)
	add(KeyOnBehalfOf, ev.OnBehalfOf)
	if ValidPrintableText(ev.ApproverUserName) {
		add(KeyApproverUserName, ev.ApproverUserName)
	}
	strs(KeyDelegation, delegation(ev.Delegation))
	add(KeyImpersonatedUser, ev.ImpersonatedUser)
	strs(KeyImpersonatedRoles, ev.ImpersonatedRoles)
	if affectedUserWritten(ev) {
		add(KeyAffectedUser, ev.AffectedUser)
	}
	if !ownActor {
		add(KeyUserID, ev.UserID)
	}
	add(KeySourceEventID, ev.SourceEvent.ID)
	add(KeySourceEventType, ev.SourceEvent.Type)
	if !accountRealmLeftOut(ev) {
		add(KeyIdentityProviderRealm, ev.IdentityProvider.Realm)
	}
	add(KeyIdentityProviderActorRealm, ev.IdentityProvider.ActorRealm)
	add(KeyIdentityProviderClientID, ev.IdentityProvider.ClientID)
	add(KeyIdentityProviderBroker, ev.IdentityProvider.Broker)
	if validSessionHash(ev.IdentityProvider.SessionSHA256) {
		add(KeyIdentityProviderSessionSHA256, ev.IdentityProvider.SessionSHA256)
	}
	add(KeyIdentityProviderErrorCode, ev.IdentityProvider.ErrorCode)
	add(KeyIdentityProviderResourceType, ev.IdentityProvider.ResourceType)
	add(KeyIdentityProviderResourcePath, ev.IdentityProvider.ResourcePath)
	add(KeyCredentialType, ev.CredentialType)
	strs(KeyChangedFields, ev.ChangedFields)
	strs(KeyRequiredActions, ev.RequiredActions)
	if ValidPolicyCode(ev.PolicyCode) {
		add(KeyPolicyCode, ev.PolicyCode)
	}
	add(KeyErrorType, ev.ErrorType) // emit keeps it only where errorTypeAllowed
	if methods := ev.AuthenticationMethods; len(methods) > 0 && validMethods(methods) && len(ev.Delegation) == 0 && ev.OnBehalfOf == "" {
		attrs = append(attrs, attribute.StringSlice(KeyAuthenticationMethods, slices.Clone(methods)))
	}
	if r := ev.Repeated; r != nil {
		if r.Count >= 1 {
			attrs = append(attrs, attribute.Int64(KeyRepeatedCount, r.Count))
		}
		if !r.First.IsZero() {
			attrs = append(attrs, attribute.Int64(KeyRepeatedFirstTime, r.First.UnixNano()))
		}
		if !r.Last.IsZero() {
			attrs = append(attrs, attribute.Int64(KeyRepeatedLastTime, r.Last.UnixNano()))
		}
	}
	if ValidPrintableText(ev.AffectedUserUID) && !personIDLeftOut(ev) {
		add(KeyAffectedUserUID, ev.AffectedUserUID)
	}
	if ev.GroupMemberCount != nil && *ev.GroupMemberCount >= 0 {
		attrs = append(attrs, attribute.Int64(KeyGroupMemberCount, *ev.GroupMemberCount))
	}
	attrs = append(attrs, membershipOriginAttributes(ev)...)
	if ev.BaselineGroups != nil && *ev.BaselineGroups >= 0 {
		attrs = append(attrs, attribute.Int64(KeyBaselineGroups, *ev.BaselineGroups))
	}
	if ev.HelmHook {
		attrs = append(attrs, attribute.Bool(KeyHelmHook, true))
	}

	add(KeyAction, ev.Action)
	add(KeyVerb, ev.Verb)
	method, original := httpMethod(ev.HTTPMethod)
	add(KeyHTTPMethod, method)
	add(KeyHTTPMethodOriginal, original)
	// A reservation that wrote nothing states so, and then has no status code and no
	// object uid: Emit never writes what Check refuses beside krateo.audit.no_change.
	noChange := noChangeOf(ev)
	if !noChange {
		num(KeyHTTPStatusCode, int64(ev.StatusCode))
	}
	add(KeyOutcome, ev.Outcome)
	add(KeyDenialReason, ev.DenialReason)
	add(KeyCheckResult, ev.CheckResult)
	add(KeyAuthorizationKey, ev.AuthorizationKey)
	// Only a token; a value that is not one is omitted and marked by emit.
	if ValidProviderToken(ev.CRMProvider) {
		add(KeyCRMProvider, ev.CRMProvider)
	}
	// Only a full path; a value that is not one is omitted and marked by emit.
	if ValidGroupPath(ev.MembershipGroup) {
		add(KeyMembershipGroup, ev.MembershipGroup)
	}
	// The claim and the audience only when they are of their formats: Emit
	// never writes a value its own Check refuses, and a malformed requested
	// audience is recorded without the value.
	if ev.Action != ActionAuthnUsernameRetire && ValidIdentityClaim(ev.IdentityClaim) {
		add(KeyIdentityClaim, ev.IdentityClaim)
	}
	if ValidTokenAudience(ev.TokenAudience) {
		add(KeyTokenAudience, ev.TokenAudience)
	}
	if slices.Contains(usernameReservationActions, ev.Action) && ValidIdentityClaim(ev.ReservedForClaim) {
		add(KeyReservedForClaim, ev.ReservedForClaim)
	}
	if noChange {
		attrs = append(attrs, attribute.Bool(KeyNoChange, true))
	}
	// Ending a sign-in (v0.29.0): each key only where its own rule allows it, so
	// Emit never writes what Check refuses (emit drops them all for a writer other
	// than the request writer).
	if ev.Action == ActionAuthnUsernameLookup {
		if ev.Outcome == OutcomeSuccess && ValidIdentityClaim(ev.LookupIdentityClaim) {
			add(KeyLookupIdentityClaim, ev.LookupIdentityClaim)
		}
		if ev.Outcome == OutcomeSuccess && ev.LookupNamesFound != nil && *ev.LookupNamesFound >= 0 {
			attrs = append(attrs, attribute.Int64(KeyLookupNamesFound, *ev.LookupNamesFound))
		}
		if ev.Outcome == OutcomeSuccess && ev.LookupNamesFound != nil && *ev.LookupNamesFound >= 1 && ValidIdentityClaim(ev.AffectedUserClaim) {
			add(KeyAffectedUserClaim, ev.AffectedUserClaim)
		}
	}
	attrs = append(attrs, moveAttributes(ev)...)
	if (slices.Contains(sessionActions, ev.Action) || retireClaimOf(ev)) && ValidIdentityClaim(ev.AffectedUserClaim) {
		add(KeyAffectedUserClaim, ev.AffectedUserClaim)
	}
	if noClaimOf(ev) {
		attrs = append(attrs, attribute.Bool(KeyAffectedUserNoClaim, true))
	}
	if slices.Contains(assertedCauseActions, ev.Action) {
		add(KeyAssertedCauseAPIGroup, ev.AssertedCause.Group)
		add(KeyAssertedCauseAPIVersion, ev.AssertedCause.Version)
		add(KeyAssertedCauseResource, ev.AssertedCause.Resource)
		add(KeyAssertedCauseNamespace, ev.AssertedCause.Namespace)
		add(KeyAssertedCauseName, ev.AssertedCause.Name)
		add(KeyAssertedCauseUID, ev.AssertedCause.UID)
		num(KeyAssertedCauseGeneration, ev.AssertedCause.Generation)
	}
	if ev.Action == ActionAuthnSessionEnd && ev.Outcome == OutcomeSuccess && ev.SessionSigninBlocked != nil {
		attrs = append(attrs, attribute.Bool(KeySessionSigninBlocked, *ev.SessionSigninBlocked))
	}
	if slices.Contains(countedActions, ev.Action) && !(ev.Action == ActionAuthnUsernameMove && ev.DryRun) {
		if (ev.Outcome == OutcomeSuccess || ev.Outcome == OutcomeFailure) && ev.SessionCredentialsRemoved != nil && *ev.SessionCredentialsRemoved >= 0 {
			attrs = append(attrs, attribute.Int64(KeySessionCredentialsRemoved, *ev.SessionCredentialsRemoved))
		}
		if ev.Outcome == OutcomeFailure && ev.SessionCredentialsRemaining != nil && *ev.SessionCredentialsRemaining >= 1 {
			attrs = append(attrs, attribute.Int64(KeySessionCredentialsRemaining, *ev.SessionCredentialsRemaining))
		}
		if !ev.SessionIssuedBefore.IsZero() && slices.Contains(removalActions, ev.Action) {
			attrs = append(attrs, attribute.Int64(KeySessionIssuedBefore, ev.SessionIssuedBefore.UnixNano()))
		}
	}
	if ev.Action == ActionAuditCompare {
		if ValidISODay(ev.CompareDay) {
			add(KeyCompareDay, ev.CompareDay)
		}
		if slices.Contains(compareSources, ev.CompareSource) {
			add(KeyCompareSource, ev.CompareSource)
		}
		if ev.CompareFinal != nil {
			attrs = append(attrs, attribute.Bool(KeyCompareFinal, *ev.CompareFinal))
		}
		if ev.CompareNotComparableReason != "" {
			// A reason the library does not know is written nowhere, and neither are the numbers:
			// a record of 0 and 0 would read as complete. Check reports the missing keys.
			if slices.Contains(compareReasons, ev.CompareNotComparableReason) {
				add(KeyCompareNotComparableReason, ev.CompareNotComparableReason)
			}
		} else {
			for _, c := range []struct {
				k string
				v *int64
			}{{KeyCompareAtSource, ev.CompareAtSource}, {KeyCompareInTrail, ev.CompareInTrail}, {KeyCompareFetchedAgain, ev.CompareFetchedAgain},
				{KeyCompareStillMissing, ev.CompareStillMissing}, {KeyCompareOnlyInTrail, ev.CompareOnlyInTrail}, {KeyCompareRefused, ev.CompareRefused},
				{KeyCompareUnknownType, ev.CompareUnknownType}} {
				if c.v != nil && *c.v >= 0 {
					attrs = append(attrs, attribute.Int64(c.k, *c.v))
				}
			}
		}
	}
	if ev.Action == ActionAuditGap && validGap(ev) {
		attrs = append(attrs, attribute.Int64(KeyGapCount, ev.GapCount), attribute.Int64(KeyGapFirst, ev.GapFirst.UnixNano()),
			attribute.Int64(KeyGapLast, ev.GapLast.UnixNano()))
		add(KeyGapReason, ev.GapReason)
	}
	if ev.Items >= 2 && (ev.Outcome == OutcomeDenied || ev.DenialReason == DenialReasonDryRunNotExecuted) {
		attrs = append(attrs, attribute.Int64(KeyItems, ev.Items))
	}
	if ev.Action == ActionCampaignDecide {
		if slices.Contains(reviewDecisions, ev.ReviewDecision) {
			add(KeyReviewDecision, ev.ReviewDecision)
		}
		if slices.Contains(reviewDecidedBys, ev.ReviewDecidedBy) {
			add(KeyReviewDecidedBy, ev.ReviewDecidedBy)
		}
		if slices.Contains(reviewSubjectKinds, ev.ReviewSubjectKind) {
			add(KeyReviewSubjectKind, ev.ReviewSubjectKind)
			add(KeyReviewSubjectName, ev.ReviewSubjectName)
			if ev.ReviewSubjectKind == "ServiceAccount" {
				add(KeyReviewSubjectNamespace, ev.ReviewSubjectNamespace)
			}
		}
		if slices.Contains(reviewRoleKinds, ev.AccessRoleKind) {
			add(KeyAccessRoleKind, ev.AccessRoleKind)
		}
		if ValidFormat(FormatK8sNameSegment, ev.AccessRoleName) {
			add(KeyAccessRoleName, ev.AccessRoleName)
		}
		if ValidFormat(FormatK8sObjectName, ev.ReviewCampaign) {
			add(KeyReviewCampaign, ev.ReviewCampaign)
		}
		if !ev.ReviewDecidedAt.IsZero() && ev.ReviewDecidedBy == "person" {
			add(KeyReviewDecidedAt, ev.ReviewDecidedAt.UTC().Format(time.RFC3339Nano))
		}
	}
	if ev.ActedByName != "" && ev.Action != ActionGrantExpire && ValidPrintableText(ev.ActedByName) {
		add(KeyActedByName, ev.ActedByName)
		if slices.Contains(actedBySources, ev.ActedBySource) {
			add(KeyActedBySource, ev.ActedBySource)
		}
	}
	if ev.ActedByProgram && ev.ActedByName == "" && ev.Action == ActionGrantRevoke {
		// The program itself ended the grant (v0.35.0). A revoke with neither this key nor a name is marked
		// acted_by_name (condition acted_by_expected): the default is "not known", never "the program".
		attrs = append(attrs, attribute.Bool(KeyActedByProgram, true))
	}
	if slices.Contains(GrantStepActions, ev.Action) {
		if slices.Contains(grantScopes, ev.GrantScope) {
			add(KeyGrantScope, ev.GrantScope)
			if ValidFormat(FormatK8sNamespace, ev.GrantTargetNamespace) {
				add(KeyGrantTargetNamespace, ev.GrantTargetNamespace)
			}
		}
		if slices.Contains(grantTimesActions, ev.Action) && !ev.GrantNotBefore.IsZero() && !ev.GrantExpiresAt.IsZero() {
			add(KeyGrantNotBefore, FormatGrantTime(ev.GrantNotBefore))
			add(KeyGrantExpiresAt, FormatGrantTime(ev.GrantExpiresAt))
		}
		if ev.GrantJustificationGiven != nil {
			attrs = append(attrs, attribute.Bool(KeyGrantJustificationGiven, *ev.GrantJustificationGiven))
		}
	}
	if ev.Preview != PreviewUnknown {
		attrs = append(attrs, attribute.Bool(KeyPreview, ev.Preview == PreviewTrue))
	}

	add(KeyNamespace, ev.Namespace)
	add(KeyObjectAPIGroup, ev.Group)
	add(KeyObjectAPIVersion, ev.Version)
	add(KeyObjectResource, ev.Resource)
	add(KeyObjectSubresource, ev.Subresource)
	add(KeyObjectKind, ev.Kind)
	add(KeyObjectName, ev.ObjectName)
	add(KeyObjectScope, objectScopeOf(ev))
	if !noChange {
		add(KeyObjectUID, ev.ObjectUID)
	}
	num(KeyObjectGeneration, ev.ObjectGeneration)
	add(KeyObjectResourceVersion, ev.ObjectResourceVersion)
	add(KeyObjectContentSHA256, ev.ContentSHA256)
	add(KeyCauseAPIGroup, ev.Cause.Group)
	add(KeyCauseAPIVersion, ev.Cause.Version)
	add(KeyCauseResource, ev.Cause.Resource)
	add(KeyCauseNamespace, ev.Cause.Namespace)
	add(KeyCauseName, ev.Cause.Name)
	add(KeyCauseUID, ev.Cause.UID)
	num(KeyCauseGeneration, ev.Cause.Generation)
	add(KeyServerAddress, hostPort(ev.ServerAddress))

	add(KeyRequestURI, ev.RequestURI)
	strs(KeySourceIPs, ev.SourceIPs)
	strs(KeyClaimedAddresses, onlyAddresses(ev.ClaimedAddresses))
	// Only a bare address, normalised; anything else is omitted, no marker:
	// an absent client address is "not established", never a gap.
	if a, ok := NormalizeClientAddress(ev.ClientAddress); ok {
		add(KeyClientAddress, a)
	}
	add(KeyUserAgent, truncateUserAgent(ev.UserAgent))
	if !ev.ReceivedTime.IsZero() {
		num(KeyRequestReceivedTime, ev.ReceivedTime.UnixNano())
	}
	// The inbound session.id only when it is of format session_id: Emit
	// never writes a record its own Check rejects. An invalid one is
	// omitted, and marked session where the writer must write it.
	if m := baggage.FromContext(ctx).Member(BaggageSessionKey); m.Key() != "" && ValidSessionID(m.Value()) {
		add(KeySessionID, m.Value())
	}
	add(KeyRESTActionNamespace, ev.RESTActionNamespace)
	add(KeyRESTActionName, ev.RESTActionName)
	add(KeyRESTActionStage, ev.RESTActionStage)
	add(KeyEndpointRefNamespace, ev.EndpointRefNamespace)
	if ValidEndpointRefName(ev.EndpointRefName) {
		add(KeyEndpointRefName, ev.EndpointRefName)
	}
	add(KeyURLPath, ev.URLPath)
	add(KeyRequestID, ev.RequestID)
	add(KeyRecordPhase, ev.RecordPhase)
	add(KeyTimeSource, ev.TimeSource)
	if ValidDNSLabel(ev.GrantScopeName) {
		add(KeyGrantScopeName, ev.GrantScopeName)
	}
	if ev.Duration != nil {
		attrs = append(attrs, attribute.Int64(KeyDurationMS, ev.Duration.Milliseconds()))
	}
	add(KeyObjectContainer, ev.Container)
	add(KeyPAMGrantID, ev.PAM.GrantID)
	// The stream id and the recording's reference only when they are of their
	// formats: Emit never writes a name where an opaque id belongs.
	if ValidUUID(ev.PAM.SessionID) {
		add(KeyPAMSessionID, ev.PAM.SessionID)
	}
	if ValidPAMObjectKey(ev.Content.ObjectKey) {
		add(KeyContentObjectKey, ev.Content.ObjectKey)
	}
	if ValidSHA256Hex(ev.Content.SHA256) {
		add(KeyContentSHA256, ev.Content.SHA256)
	}
	add(KeyContentCapture, ev.Content.Capture)
	add(KeyContentCaptureReason, ev.Content.CaptureReason)
	add(KeyContentCheck, ev.Content.Check)
	if ev.Content.Pieces >= 1 {
		attrs = append(attrs, attribute.Int64(KeyContentPieces, ev.Content.Pieces))
	}
	if ValidSHA256Hex(ev.Content.HeadSHA256) {
		add(KeyContentHeadSHA256, ev.Content.HeadSHA256)
	}
	if ValidSHA256Hex(ev.Content.GivenHeadSHA256) {
		add(KeyContentGivenHeadSHA256, ev.Content.GivenHeadSHA256)
	}
	for _, c := range []struct {
		k string
		v *int64
	}{{KeyContentBytesStdin, ev.Content.Bytes.Stdin}, {KeyContentBytesStdout, ev.Content.Bytes.Stdout},
		{KeyContentBytesStderr, ev.Content.Bytes.Stderr}, {KeyContentBytesForward, ev.Content.Bytes.Forward}} {
		if c.v != nil {
			attrs = append(attrs, attribute.Int64(c.k, *c.v))
		}
	}
	attrs = append(attrs, ev.Client.attributes()...)

	// TraceId/SpanId are LogRecord fields the SDK stamps from ctx, not
	// attributes. Flag a record emitted with no trace context so it is findable.
	// A summary of repeated attempts (v0.26.0) is written from a flush, on no
	// request, so it has no trace context to lack: it is not flagged.
	if sc := trace.SpanContextFromContext(ctx); !sc.IsValid() && ev.Repeated == nil {
		attrs = append(attrs, attribute.Bool(KeyNoTraceContext, true))
	}
	return attrs
}

// delegation renders a chain as krateo.audit.delegation entries,
// <class>:<subject>. An unknown class is written as "".
func delegation(chain []Link) []string {
	if len(chain) == 0 {
		return nil
	}
	out := make([]string, len(chain))
	for i, l := range chain {
		c := l.Class
		if !c.Known() {
			c = ""
		}
		out[i] = string(c) + ":" + l.Subject
	}
	return out
}

// httpMethod is method as semconv records it: a method it names stays, and
// any other (lowercase included) becomes _OTHER, with the method as given
// returned as original for http.request.method_original. original is ""
// when nothing was rewritten.
func httpMethod(method string) (recorded, original string) {
	if method == "" {
		return "", ""
	}
	if k := schemaKeys[schemaIndex[KeyHTTPMethod]]; slices.Contains(k.Values, method) {
		return method, ""
	}
	return "_OTHER", method
}

// The apiserver's User-Agent bound and marker (k8s.io/apiserver
// pkg/audit/request.go maxUserAgentLength, userAgentTruncateSuffix).
const (
	maxUserAgentLength      = 1024
	userAgentTruncateSuffix = "...TRUNCATED"
)

// UserAgentCut reports whether Emit cuts the Event's user agent (it is longer than the bound): the
// record then carries the marker user_agent_cut.
func (ev Event) UserAgentCut() bool { return len(validUTF8(ev.UserAgent)) > maxUserAgentLength }

// truncateUserAgent is the apiserver's maybeTruncateUserAgent, on characters:
// a User-Agent longer than maxUserAgentLength bytes keeps at most that many
// bytes and gets userAgentTruncateSuffix. The cut steps back to the start of
// the character it would split, and invalid bytes are replaced first, so the
// result is valid UTF-8 within the bound.
func truncateUserAgent(ua string) string {
	ua = validUTF8(ua)
	if len(ua) <= maxUserAgentLength {
		return ua
	}
	cut := maxUserAgentLength
	for cut > 0 && !utf8.RuneStart(ua[cut]) {
		cut--
	}
	return ua[:cut] + userAgentTruncateSuffix
}

// hostPort reduces addr to the host[:port] it names, as url.URL.Host spells it
// (an IPv6 literal keeps its brackets). It drops any scheme, userinfo, path,
// query and fragment. It returns "" when addr has no parseable host, so Emit
// omits server.address rather than write the raw value: the raw value is exactly
// what may carry a secret.
func hostPort(addr string) string {
	if addr == "" {
		return ""
	}
	// A value with no scheme ("host:port", "host/path") is read as an authority.
	// "://" counts as a scheme separator only before any path, query or fragment,
	// so a URL embedded in a query ("host/cb?next=https://...") does not.
	if i := strings.Index(addr, "://"); i < 0 || strings.ContainsAny(addr[:i], "/?#") {
		addr = "//" + addr
	}
	u, err := url.Parse(addr)
	if err != nil || u.Hostname() == "" {
		return ""
	}
	return strings.TrimSuffix(u.Host, ":") // "host:" has an empty port
}

// MarkerRefusedValue is the standalone marker of a strict writer's record
// whose Emit refused a value (v0.19.0) for a key with no marker of its own, and
// of a refusal made before the person was looked up (v0.37.0) whose Event gave a
// value such a record does not carry (EarlyRefusalKeys): left out, not wrong.
const MarkerRefusedValue = "refused_value"

// strictAttributes is attrs without the keys a strict writer omits, by this
// rule, stated once (docs/usage.md repeats it word for word):
//
//   - First pass, on the record as given: omit every key whose own value Check
//     refuses, that is every Check reason except missing, incomplete,
//     unexpected and not-for-action: a key outside the schema or not for the
//     writer, of the wrong type, set, format or bounds, a duplicate, a v0.3 key
//     that disagrees with its replacement; and a krateo.action the writer
//     declares no set for; and a value of a per-action key that NO action
//     allows (Check cannot say so once the action is omitted, and it is wrong
//     whatever the action was). A key omitted is never altered or stripped.
//   - Second pass, on what remains: omit every key Check reports unexpected or
//     not-for-action, that is a key the rest of the record forbids (content on
//     an open record, a status beside a denial, a status that contradicts the
//     outcome, a path that contradicts the record), EXCEPT a key that is
//     forbidden only because a first-pass omission changed what forbids it:
//     the action was omitted (not-for-action), or a condition that governs the
//     key decides otherwise for some values the omitted keys could have had
//     (conditionReads). That key is kept: its own value is fine, the record
//     is written not conforming, with the gap marked, and EmitChecked returns
//     an error.
//   - The second pass runs in rounds to a fixed point (v0.22.0), on the record
//     as it will be written. A round reads the keys Check reports unexpected
//     or not-for-action and sets aside the excused ones just named. It omits
//     each that no single other reported or excused key explains, that is each
//     still reported, and not excused, whatever one other such key is removed
//     from the record (forbidden by the rest of the record, not only by a key
//     about to go).
//     If there is none, it omits each excused key whose removal frees a
//     reported key (a key kept only on the chance that an omitted key allowed
//     it never forbids a key that is valid without it), and if there is none
//     either, every reported key. The next round judges what is left again.
//     Each round only removes, so it ends, and it ends when nothing is
//     reported.
//
// So no recording reference (a stream id, an object key, a hash, a capture)
// whose own value is valid is dropped because of another key's fault. Every
// key taken out is in refused.
func strictAttributes(w Writer, attrs []attribute.KeyValue) (kept []attribute.KeyValue, refused []string) {
	declared := declaredActions(w)
	kept = slices.Clone(attrs)
	var omitted []attribute.KeyValue
	omit := func(drop func(string) bool) {
		kept = slices.DeleteFunc(kept, func(kv attribute.KeyValue) bool {
			if !drop(string(kv.Key)) {
				return false
			}
			if !slices.Contains(refused, string(kv.Key)) {
				refused = append(refused, string(kv.Key))
			}
			omitted = append(omitted, kv)
			return true
		})
	}
	own := map[string]bool{}
	if i := slices.IndexFunc(kept, func(kv attribute.KeyValue) bool { return string(kv.Key) == KeyAction }); i >= 0 && len(declared) > 0 &&
		(kept[i].Value.Type() != attribute.STRING || !slices.Contains(declared, kept[i].Value.AsString())) {
		own[KeyAction] = true
	}
	for _, v := range Check(w, kept) {
		switch v.Reason {
		case ReasonMissing, ReasonIncomplete, ReasonUnexpected, ReasonNotForAction:
		default:
			own[v.Key] = true
		}
	}
	// A per-action value outside every action's set is wrong by itself: with the
	// action omitted, Check cannot say so (it reports the key not-for-action),
	// and the value must not be kept for that reason.
	for _, kv := range kept {
		i, ok := schemaIndex[string(kv.Key)]
		if !ok {
			continue
		}
		sets := schemaKeys[i].Writers[w].ActionValues
		if sets == nil {
			continue
		}
		if kv.Value.Type() != attribute.STRING || !slices.ContainsFunc(slices.Collect(maps.Values(sets)), func(vs []string) bool { return slices.Contains(vs, kv.Value.AsString()) }) {
			own[string(kv.Key)] = true
		}
	}
	if w == WriterIdentityProvider && !slices.ContainsFunc(kept, func(kv attribute.KeyValue) bool {
		return string(kv.Key) == KeyAction && kv.Value.Type() == attribute.STRING && slices.Contains(idpAdminActions, kv.Value.AsString())
	}) {
		// The path of a group is only for an administrator's action (v0.39.0): beside an action this
		// writer may not write it is left out, as in v0.38.0, and not kept for the action's sake.
		own[KeyMembershipGroup] = true
	}
	omit(func(k string) bool { return own[k] })

	for {
		present := make(map[string]attribute.Value, len(kept))
		for _, kv := range kept {
			present[string(kv.Key)] = kv.Value
		}
		var reported, excused []string // forbidden; forbidden only because of an omitted key (kept)
		for _, v := range Check(w, kept) {
			if v.Reason != ReasonUnexpected && v.Reason != ReasonNotForAction {
				continue
			}
			if _, here := present[v.Key]; !here {
				continue
			}
			if refusedBecauseOfOmitted(w, v, record.New(present), omitted) {
				if !slices.Contains(excused, v.Key) {
					excused = append(excused, v.Key)
				}
			} else if !slices.Contains(reported, v.Key) {
				reported = append(reported, v.Key)
			}
		}
		excused = slices.DeleteFunc(excused, func(k string) bool { return slices.Contains(reported, k) })
		if len(reported) == 0 {
			break
		}
		omitNow := map[string]bool{}
		// A key is a root when no other single doubtful key explains it: it is
		// still forbidden (and not excused) with any one other reported or
		// excused key removed. Removing all of them at once would let a
		// key look forbidden because the keys that make it valid went too (a
		// subresource that goes takes the recorded stream with it), or look
		// valid because the keys that show it is not (the object a path
		// contradicts).
		doubtful := append(slices.Clone(reported), excused...)
		var roots []string
		for _, k := range reported {
			if !slices.ContainsFunc(doubtful, func(j string) bool {
				return j != k && !stillForbidden(w, kept, k, []string{j}, omitted)
			}) {
				roots = append(roots, k)
			}
		}
		for _, k := range roots {
			omitNow[k] = true
		}
		// Otherwise every reported key is forbidden by another doubtful key. A
		// key kept only on the chance that an omitted key would have allowed it
		// goes if its presence is all that forbids a reported key; a reported
		// key goes only when no such key explains it. A pure cycle (A forbidden
		// only by B, B only by A) is left with neither: both are omitted, the
		// safe direction, and the record says so.
		if len(omitNow) == 0 {
			for _, e := range excused {
				if slices.ContainsFunc(reported, func(k string) bool { return !stillForbidden(w, withoutKey(kept, e), k, reported, omitted) }) {
					omitNow[e] = true
				}
			}
		}
		if len(omitNow) == 0 {
			fixedPointCycles.Add(1)
			for _, k := range reported {
				omitNow[k] = true
			}
		}
		omit(func(k string) bool { return omitNow[k] })
	}
	return kept, refused
}

// stillForbidden reports whether key k is still forbidden, and not excused by
// an omitted key (refusedBecauseOfOmitted), on kept with every other key of
// reported removed: k is forbidden by the rest of the record and not only by
// a key that is itself about to be omitted.
func stillForbidden(w Writer, kept []attribute.KeyValue, k string, reported []string, omitted []attribute.KeyValue) bool {
	rest := slices.DeleteFunc(slices.Clone(kept), func(kv attribute.KeyValue) bool {
		return string(kv.Key) != k && slices.Contains(reported, string(kv.Key))
	})
	present := make(map[string]attribute.Value, len(rest))
	for _, kv := range rest {
		present[string(kv.Key)] = kv.Value
	}
	return slices.ContainsFunc(Check(w, rest), func(v Violation) bool {
		return v.Key == k && (v.Reason == ReasonUnexpected || v.Reason == ReasonNotForAction) && !refusedBecauseOfOmitted(w, v, record.New(present), omitted)
	})
}

// withoutKey is kept without the key k.
func withoutKey(kept []attribute.KeyValue, k string) []attribute.KeyValue {
	return slices.DeleteFunc(slices.Clone(kept), func(kv attribute.KeyValue) bool { return string(kv.Key) == k })
}

// refusedBecauseOfOmitted reports whether violation v (unexpected or
// not-for-action) holds because of a key strictAttributes omitted: the key's
// value is per action and the action was omitted, or a condition that governs
// the key reads an omitted key (some value of it makes the condition decide
// otherwise than its absence does).
func refusedBecauseOfOmitted(w Writer, v Violation, present *record.Record, omitted []attribute.KeyValue) bool {
	i, ok := schemaIndex[v.Key]
	if !ok {
		return false
	}
	spec := &schemaKeys[i]
	if v.Reason == ReasonNotForAction {
		return slices.ContainsFunc(omitted, func(kv attribute.KeyValue) bool { return string(kv.Key) == KeyAction })
	}
	for _, c := range []Condition{spec.OnlyWhen, spec.NotWhen, spec.Writers[w].OnlyWhen, spec.Writers[w].NotWhen} {
		if c == "" {
			continue
		}
		if conditionReads(c, present, omitted) {
			return true
		}
	}
	return false
}

// conditionReads reports whether condition c, evaluated on present, depends on
// the keys strictAttributes omitted: it decides otherwise when some of them are
// given values they could have had (the key's own original value, each value
// its closed sets name, a few generic ones, or none) than with all of them
// absent.
//
// The search varies only the omitted keys the condition actually READS. It
// starts from what c reads with every omitted key absent, tries every
// combination of values for those keys, and whenever some combination makes c
// read another omitted key it adds that key and tries again, until c reads
// nothing new. A key c never reads under any combination it was tried with
// cannot change its answer, because c is a pure function of what it reads
// (every read goes through internal/record). A prefix read counts every
// omitted key under the prefix as read.
//
// The search is bounded by maxJointProbes combinations. Past it conditionReads
// answers true: the key is kept, the record is written not conforming with the
// gap marked, and EmitChecked returns an error.
func conditionReads(c Condition, present *record.Record, omitted []attribute.KeyValue) bool {
	with := present.Clone()
	with.Trace()
	base, _ := evalCondition(c, with)
	touched := func() map[string]bool {
		keys, prefixes := with.Reads()
		out := map[string]bool{}
		for _, kv := range omitted {
			k := string(kv.Key)
			hit := keys[k]
			for p := range prefixes {
				hit = hit || strings.HasPrefix(k, p)
			}
			if hit {
				out[k] = true
			}
		}
		return out
	}
	relevant := touched()
	for {
		var rel []attribute.KeyValue
		for _, kv := range omitted {
			if relevant[string(kv.Key)] {
				rel = append(rel, kv)
			}
		}
		sets := make([][]attribute.Value, len(rel)) // an invalid Value stands for "absent"
		total := 1
		for i, kv := range rel {
			sets[i] = append([]attribute.Value{{}, kv.Value}, keyProbes(string(kv.Key))...)
			total *= len(sets[i])
			if total > jointProbeCap {
				jointProbesCapped.Add(1)
				noteJointProbes(total)
				return true
			}
		}
		noteJointProbes(total)
		differs, grew := false, false
		var walk func(i int)
		walk = func(i int) {
			if differs || grew {
				return
			}
			if i == len(rel) {
				got, _ := evalCondition(c, with)
				if got != base {
					differs = true
					return
				}
				for k := range touched() {
					if !relevant[k] {
						relevant[k] = true
						grew = true
					}
				}
				return
			}
			k := string(rel[i].Key)
			for _, p := range sets[i] {
				if p.Type() == attribute.INVALID {
					with.Delete(k)
				} else {
					with.Set(k, p)
				}
				walk(i + 1)
			}
			with.Delete(k)
		}
		walk(0)
		if differs {
			return true
		}
		if !grew {
			return false
		}
	}
}

// maxJointProbes bounds conditionReads' search, in combinations of values of
// the omitted keys (20000, as docs/usage.md says; a test keeps the two in
// step). Past it conditionReads answers true: the key is KEPT, the record is
// written not conforming with the gap marked, and EmitChecked returns an error.
const maxJointProbes = 20000

// jointProbeCap is the bound in force: maxJointProbes, lowered only by a test
// in this package. jointProbesLargest and jointProbesCapped count, for the
// tests, the largest number of combinations a search needed and the searches
// that went past the bound.
var (
	jointProbeCap      = maxJointProbes
	jointProbesLargest atomic.Int64
	jointProbesCapped  atomic.Int64
	// fixedPointCycles counts the rounds of strictAttributes that found no key
	// to omit by the finer rules and omitted every reported key (a cycle).
	fixedPointCycles atomic.Int64
)

func noteJointProbes(n int) {
	for {
		cur := jointProbesLargest.Load()
		if int64(n) <= cur || jointProbesLargest.CompareAndSwap(cur, int64(n)) {
			return
		}
	}
}

// keyProbes are the values conditionReads tries key k with: what the schema
// says k may hold (its closed sets, per writer and per action, the actions
// themselves for the action key), the stream subresources for a subresource,
// "probe" (a string nothing compares with), the numbers a condition compares
// a count or a status with, and the bools.
func keyProbes(k string) []attribute.Value {
	var out []attribute.Value
	seen := map[string]bool{}
	add := func(set ...string) {
		for _, s := range set {
			if !seen[s] {
				seen[s] = true
				out = append(out, attribute.StringValue(s))
			}
		}
	}
	add("probe")
	if i, ok := schemaIndex[k]; ok {
		spec := &schemaKeys[i]
		switch spec.Type {
		case "int":
			for _, n := range []int64{0, 1, 101, 200, 404} {
				out = append(out, attribute.Int64Value(n))
			}
			return out
		case "bool":
			return []attribute.Value{attribute.BoolValue(true), attribute.BoolValue(false)}
		}
		add(spec.Values...)
		for _, r := range spec.Writers {
			add(r.Values...)
			for a, vs := range r.ActionValues {
				if k == KeyAction {
					add(a)
				}
				add(vs...)
			}
		}
	}
	if k == KeyAction {
		add(ActionAuditGap, ActionPAMRequest, ActionPAMStream, ActionPAMReplay, ActionMembershipJoin, ActionMembershipLeave, ActionMembershipBaseline, ActionCRMRequestCopy, ActionCRMOutcomeUpdate, ActionCRMNewsletterSubscribe, ActionAccessRequestCRMCleanup, ActionAccessRequestExpire, ActionUserDelete, ActionMembershipRequest, ActionMembershipWithdraw, ActionConsentRecord, ActionConsentWithdraw, ActionAccessRequestDecision)
	}
	if k == KeyObjectSubresource {
		add(streamSubresources...)
	}
	return out
}

// declaredActions are the krateo.action literals writer w declares: the
// actions of every per-action closed set it has.
func declaredActions(w Writer) []string {
	out := slices.Clone(schemaWriterActions[w])
	for i := range schemaKeys {
		for a := range schemaKeys[i].Writers[w].ActionValues {
			if !slices.Contains(out, a) {
				out = append(out, a)
			}
		}
	}
	slices.Sort(out)
	return out
}

// strictBody is the LogRecord body of a strict writer's record, built from
// the record itself: its action, phase, verb, outcome, denial reason and
// status code, each a value the writer's Check has already passed, so the
// body is never free text.
func strictBody(w Writer, attrs []attribute.KeyValue) string {
	present := make(map[string]attribute.Value, len(attrs))
	for _, kv := range attrs {
		present[string(kv.Key)] = kv.Value
	}
	var parts []string
	for _, k := range []string{KeyAction, KeyRecordPhase, KeyVerb, KeyOutcome, KeyDenialReason, KeyHTTPStatusCode} {
		v, ok := present[k]
		if !ok {
			continue
		}
		switch v.Type() {
		case attribute.STRING:
			parts = append(parts, v.AsString())
		case attribute.INT64:
			parts = append(parts, strconv.FormatInt(v.AsInt64(), 10))
		}
	}
	return strings.Join(parts, " ")
}

// MarkerWriter is the standalone marker of a pam record written by an Emitter
// that does not declare WriterPAM (v0.19.0).
const MarkerWriter = "writer"

// hasPAMFields reports whether the Event sets a field only the pam writer
// writes.
func (ev Event) hasPAMFields(w Writer) bool {
	// The request id and the phase are also the action and controller writers'
	// (v0.25.0).
	if w != WriterAction && w != WriterController && (ev.RequestID != "" || ev.RecordPhase != "") {
		return true
	}
	return ev.Duration != nil || ev.Container != "" ||
		ev.PAM != (PAM{}) || ev.Content != (Content{})
}

// insertMarker adds marker m to markers, in the schema's marker order.
func insertMarker(markers []string, m string) []string {
	if slices.Contains(markers, m) {
		return markers
	}
	out := append(slices.Clone(markers), m)
	slices.SortStableFunc(out, func(a, b string) int { return slices.Index(schemaMarkers, a) - slices.Index(schemaMarkers, b) })
	return out
}

// ErrorTypes is the closed list of error.type (v0.28.0) of the controller and
// the action writer, in the schema's order; the constants ErrorTypeTransport and
// the like are generated from it. The pam writer has ErrorTypeTransport and
// ErrorTypeNoAnswer only, the request writer ErrorTypeSignerTimeout only
// (ErrorTypesFor).
func ErrorTypes() []string {
	return []string{ErrorTypeDelegatedRefused, ErrorTypeDelegatedFailed, ErrorTypeVendorRefused, ErrorTypeVendorFailed,
		ErrorTypeRateLimited, ErrorTypeTransport, ErrorTypeNoAnswer, ErrorTypeValidation, ErrorTypeOther}
}

// ErrorTypesFor is the list of error.type writer w may write: ErrorTypes for the
// controller and the action writer, transport and no_answer for pam,
// signer_timeout for the request writer (v0.38.0), none for any other.
func ErrorTypesFor(w Writer) []string {
	switch w {
	case WriterController, WriterAction:
		return ErrorTypes()
	case WriterPAM:
		return []string{ErrorTypeTransport, ErrorTypeNoAnswer}
	case WriterRequest:
		return []string{ErrorTypeSignerTimeout}
	}
	return nil
}

// ValidErrorType reports whether s is on the list of error.type of the controller
// and the action writer.
func ValidErrorType(s string) bool { return slices.Contains(ErrorTypes(), s) }

// errorTypeAllowed reports whether Emit writes error.type for ev on writer w:
// the value is on the writer's list, the outcome is failure or unknown, for
// pam the outcome is failure on the record of a request, and for the request
// writer it is failure on an action of SignerTimeoutActions.
func errorTypeAllowed(w Writer, ev Event) bool {
	if !slices.Contains(ErrorTypesFor(w), ev.ErrorType) {
		return false
	}
	if w == WriterPAM {
		return ev.Outcome == OutcomeFailure && ev.RecordPhase == RecordPhaseRequest
	}
	if w == WriterRequest {
		return ev.Outcome == OutcomeFailure && slices.Contains(signerTimeoutActions, ev.Action)
	}
	return ev.Outcome == OutcomeFailure || ev.Outcome == OutcomeUnknown
}
