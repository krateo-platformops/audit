---
type: API
title: audit — API
description: The exported Go API of the audit package (emitter, schema, checker, claim parser, sanitiser), audittest, cmd/auditschema, and how each Event field maps to a record attribute.
resource: github.com/krateo-platformops/audit
tags: [library, audit, api]
timestamp: 2027-01-01T00:00:00Z
---

# API

The record contract itself, key by key, is [schema.md](./schema.md), generated
from `schema/v1.yaml`.

## Emitter

```go
const EventName = "audit"             // LogRecord EventName and the event.name attribute
const BaggageSessionKey = "session.id"
const SchemaVersion = "1"             // krateo.audit.schema_version (generated)
const (
	OutcomeSuccess = "success"
	OutcomeFailure = "failure"
	OutcomeDenied  = "denied"
)

func New(logger log.Logger, opts ...Option) *Emitter
func (e *Emitter) Emit(ctx context.Context, ev Event) // nil-safe
func (e *Emitter) EmitChecked(ctx context.Context, ev Event) error // v0.19.0: Emit that reports a strict writer's refusal (*EmitError: keys and reasons, never values); nil always for a writer that is not strict

func WithActor(username string, class Class) Option // the actor of every record whose Event names none
func WithWriter(w Writer) Option                    // which writer class's gaps Emit marks, and whether it writes dry_run=false
func WithMeterProvider(mp metric.MeterProvider) Option

const MetricIncomplete = "krateo.audit.records.incomplete" // {marker=...}; marker="actor": emitted with no actor
const MetricRecordedMarkerUnattached = "krateo.audit.recorded_marker.unattached" // {reason=no_span|not_recording}: the recorded marker reached no trace
```

`Emit` is the one writer, and **it never drops a record**:

- **A gap is recorded, never hidden.** A record that lacks a key the writer
  must write is emitted without it, with `krateo.audit.incomplete=<markers>`,
  and each marker is counted under `MetricIncomplete`. That includes the actor:
  an `Event` with no `UserName`, on an Emitter built without `WithActor`, is
  emitted marked `actor`. With `WithWriter`, the declared class's rules decide
  which gaps are marked; without it, a gap is marked only when every writer
  class that can write the key would have to.
- **It rejects nothing.** A key outside the schema is a `Check` finding in the
  writer's tests, never a reason not to emit.
- It sets the LogRecord Timestamp, EventName and severity (`success` or unset →
  INFO, otherwise ERROR), stamps `event.name` and
  `krateo.audit.schema_version`, writes the v0.3 keys beside their
  replacements (W1, see [schema.md](./schema.md)), and makes every string valid
  UTF-8 (`Sanitize`).

## Event

| `Event` field | attribute | notes |
|---|---|---|
| `Message` | LogRecord body | closed-set text: no upstream body, no identity |
| `UserName`, `UserRoles`, `ActorClass` | `user.name`, `user.roles`, `krateo.audit.actor_class` | the actor; when `UserName` is empty and the Emitter has `WithActor`, its principal, and the Event's roles and class are ignored. With neither, the Event's fields are written as given and the record is marked `actor`. A class that is not `Known` is omitted and marked, except `ClassPublic` (v0.15.0), which is written: the request writer's class for a request that carried no credential, served as its public identity |
| `EndUserID` | `enduser.id` | **Deprecated**: written only when set, as v0.3 did; `Emit` never adds it |
| `OnBehalfOf`, `Delegation` | `krateo.audit.on_behalf_of.user.name`, `krateo.audit.delegation` | a delegated token's `sub` and its act chain, each `Link` written `<class>:<subject>` |
| `ImpersonatedUser`, `ImpersonatedRoles` | `krateo.audit.impersonated_user.{name,roles}` | |
| `AffectedUser` | `krateo.audit.affected_user.name` | the user the action was done to, when that is not the actor. On `authn.username.move` (v0.38.0) the username that is moved, and on `authn.username.retire` (v0.38.0) the one that is retired, required on a success. On `user.deactivate` and `user.reactivate` (v0.37.0) required, or marked `audit.MarkerAffectedUserName`; on their records in the short form (unless the record shows that the person was looked up), and on `user.read`, never written: Emit leaves it out and marks the record `audit.MarkerRefusedValue` |
| `Action` | `krateo.action` | the emit site's literal |
| `Verb` | `krateo.audit.verb` | the apiserver's verb, or the lowercase method |
| `HTTPMethod` | `http.request.method` (+ `http.request.method_original`) | a method semconv does not name, lowercase included, becomes `_OTHER`, and the method as given is written in `http.request.method_original` |
| `StatusCode` | `http.response.status_code` | omitted when 0 |
| `Outcome` | `krateo.audit.outcome` (+ `outcome`) | |
| `DenialReason` | `krateo.audit.denial_reason` | on an `OutcomeDenied` record only; one of the writer class's own closed values, spelled through the generated `DenialReason*` constants (`DenialReasonNameClaimed`, `DenialReasonKeptResourcePolicy`, ...). No v0.3 key |
| `AuthorizationKey` | `krateo.audit.authorization_key` | v0.14.0, controller only: the one authorization-bearing annotation or label a controller declined to overwrite, `<kind>:<key>` (build it with `AuthorizationKeyValue`). Exactly when `DenialReason` is `DenialReasonKeptExistingValue`; one record per key; never a value |
| `MembershipGroup` | `krateo.audit.membership.group` | identity: the group the action added the affected user to or removed them from, always its full path (`/org-a/dev`), never a bare name. Only on the actions `ActionMembershipJoin` (`membership.join`) and `ActionMembershipLeave` (`membership.leave`), and optional on them in this release (condition `membership_change`; writers SHOULD write it, a later release may require it). Written only when of format `group_path` (`ValidGroupPath`: a full path, no trailing `/`, no `//`, valid UTF-8, 1000 characters at most, no control or format character); a present value that is not one is omitted and marked `membership_group` (controller records only). Controller writer only today (the request, action, gateway and pam writers are `not_applicable`; widening later is additive). Never in a span or an ordinary log |
| `CRMProvider` | `krateo.audit.crm.provider` | v0.23.0, controller only: the CRM system the action talked to, as a lowercase provider token (`hubspot`); a closed format, not a vocabulary. Only on the actions `ActionCRMRequestCopy` (`crm.request_copy`), `ActionCRMOutcomeUpdate` (`crm.outcome_update`) and `ActionAccessRequestCRMCleanup` (`accessrequest.crm_cleanup`), optional on them (condition `crm_action`). Written only when of format `provider_token` (`ValidProviderToken`); a non-empty value that is not one is omitted and marked `crm_provider` (controller records only); empty is omitted. Not identity |
| `IdentityClaim` | `krateo.audit.identity.claim` | v0.15.0, request writer (authn's sign-ins): the verified identity's claim, exactly `storage.EncodeClaim(strategy, issuer, subject)`; identity. Written only when of format `identity_claim` (`ValidIdentityClaim`); never beside `ClassPublic`, and never on `authn.username.retire` (v0.38.0) |
| `TokenAudience` | `krateo.audit.token.audience` | v0.15.0, request writer (authn's `/delegate`): the issued token's audience on success, or the refused one with `DenialReasonAudienceNotAllowed`; written only when of format `token_audience` (`ValidTokenAudience`), so a malformed requested audience is never written |
| `Preview` | `krateo.audit.preview` | `PreviewUnknown` (omitted, and marked for any Kubernetes object), `PreviewFalse` (also for a cluster-scoped object), `PreviewTrue`; `PreviewOf(bool)` |
| `DryRun` | `krateo.audit.dry_run` | `true` whenever set. `false` only on a write record (`Verb` in `WriteVerbs()`) of an Emitter declared `WithWriter(WriterRequest)` or `WithWriter(WriterAction)`. Never on a read or a controller record, and never added for an Emitter that declares no writer (a v0.3 caller). The `Action` literal is the caller's either way |
| `Namespace` | `k8s.namespace.name` | |
| `Group`, `Version`, `Resource`, `Subresource`, `Kind`, `ObjectName` | `krateo.audit.object_ref.{api_group,api_version,resource,subresource,kind,name}` (+ `k8s.resource.*`) | a Kubernetes object always names its `Resource`. `user.read`, and a `user.deactivate` or `user.reactivate` unless the record shows that the person was looked up, carries of them only group, version and resource, and a name that is a UUID (never on `user.read`) |
| `ObjectUID`, `ObjectGeneration`, `ObjectResourceVersion` | `krateo.audit.object_ref.{uid,generation,resource_version}` (+ `k8s.object.*`) | the written object's identity, the request side of the join; generation omitted when 0. For a controller, the object it wrote. On `user.read`, and on a `user.deactivate` or `user.reactivate` unless the record shows that the person was looked up (v0.37.0), only a uid that is a UUID is written |
| `ContentSHA256` | `krateo.audit.object_ref.content_sha256` | a `create` or `update` that writes content only; the `c1:<hex>` value `ContentSHA256` computes from the request body as sent; never for a credential target (a Secret, a token request or review). No v0.3 key |
| `Client` (`ClientProvenance{Rejected, Source, AgentSessionID, ConfirmationID, ConfirmedSet, RequestedAt}`) | `krateo.audit.client.{rejected,source,agent_session_id,confirmation_id,confirmed_set.*,requested_at}` | what a client asserted about a write, as the writer validated it (request and action writers, writes only). `Rejected` set: written alone. `ConfirmedSet` (`*ConfirmedSet{Count, Irreversible, SHA256, Op}`): all four keys, `Op` from 0. `RequestedAt`: RFC 3339 in UTC with milliseconds, omitted when zero. Never identity, outcome or target |
| `Cause` (`CauseRef{Group, Version, Resource, Namespace, Name, UID, Generation}`) | `krateo.audit.cause_ref.{api_group,api_version,resource,namespace,name,uid,generation}` | controllers only: the object reconciled. `UID` and `Generation` are the controller side of the join; generation omitted when 0. No v0.3 key |
| `ServerAddress` | `server.address` | **host[:port] only**: `Emit` drops any scheme, userinfo, path, query and fragment, and omits a value with no parseable host |
| `RequestURI`, `SourceIPs`, `UserAgent`, `ReceivedTime` | `krateo.request.uri`, `krateo.request.source_ips`, `user_agent.original`, `krateo.request.received_time_unix_nano` | what a request-serving writer received; the User-Agent is cut at 1024 bytes on a character. On `user.read`, and on a `user.deactivate` or `user.reactivate` unless the record shows that the person was looked up (v0.37.0), there is no request URI and no User-Agent, and the source addresses are IP addresses only |
| `ClaimedAddresses` | `krateo.request.claimed_addresses` | v0.40.0, request, gateway and action writers (optional), identity: the addresses named by the request's headers. The writer records what the headers say and does not establish it: it is not the address of the client and not a policy key. Fill it with `audit.RequestAddresses`, and `SourceIPs` with the address of the connection alone. Always a list of strings, also for one address. Emit writes each address in canonical form, without port and brackets, leaves out what holds no address, with no marker, and keeps the last `MaxClaimedAddresses` entries (marker `claimed_addresses_cut`). A writer may send the key only once the log collector treats it as it treats `krateo.request.source_ips` (see usage.md) |
| `ClientAddress` | `krateo.request.client_address` | v0.24.0, request, gateway, action and pam writers (optional; never the controller's): the address of the client that made the request, **as established by a trusted edge in front of the writer**. Set it only when that edge vouches for it (for example a gateway that knows which proxies it trusts); leave it empty otherwise, which means "not established" and is no gap (no marker, no condition). **Never fill it from a header a client can write.** It is not identity of an account and never a policy key; it is handled as identity data (`identity: true`: kept out of spans and ordinary logs, covered by the leak detector) because an address can be personal data. Exactly one bare IPv4 or IPv6 address, format `canonical_ip_address` (`audit.ValidCanonicalIPAddress`): `Emit` writes an IPv4-mapped IPv6 address as plain IPv4 and an IPv6 address in its canonical short form (`audit.NormalizeClientAddress`), and omits, with no marker, a value that is not an address (a port, a zone, brackets, a host name, spaces, two addresses, leading zeros). `Check` refuses a value that is not in that form (`bad-format`). The last entry of `SourceIPs` is the TCP peer, not this |
| `AffectedUserUID` | `krateo.audit.affected_user.uid` | v0.25.0, identity: the identity provider's unchanging id of the person a `membership.join` or `membership.leave` was done to. Required for the action writer except on the refusals `ReasonsExcusingPerson()` lists (the five of `ReasonsExcusingGroup()` and `group_protected`), where it is optional; optional for the controller writer, whose `membership.leave` without it is marked `affected_user_uid` (a `membership.join` is not); optional on `user.delete` (v0.35.0) and on the actions of `audit.PersonIDActions()` (v0.38.0), where only a UUID is written and any other text is left out with no mark; required of the action writer on `user.deactivate` and `user.reactivate` (v0.37.0) except on the six refusals of `ReasonsBeforePersonLookup()`, and marked `affected_user_uid` when it is empty with `state_conflict` or `protection_unknown`. On `user.read`, and on the two actions unless the record shows that the person was looked up, it is optional and only a UUID (`audit.ValidUUID`) is written: Emit leaves any other value out and marks the record `audit.MarkerRefusedValue` |
| `GroupMemberCount` (`*int64`) | `krateo.audit.group.member_count` | v0.25.0, action writer: the number of people in a group being deleted, on both `group.delete` records (required except on a refusal, where it is written when known); nil omits it, 0 is written |
| `PolicyCode` | `krateo.audit.policy_code` | v0.26.0, request writer: the code of the policy that refused a sign-in (`policy_refused`), format `policy_code` (1 to 63 of `[a-z0-9-]`, `audit.ValidPolicyCode`); written only when valid; required with `policy_refused`, forbidden with any other reason |
| `ErrorType` | `error.type` | v0.28.0, controller, action and pam writers, and from v0.38.0 the request writer with one value of its own, `signer_timeout` (`audit.ErrorTypeSignerTimeout`, only with `Outcome` `failure` on an action of `audit.SignerTimeoutActions()`): why a change did not complete, one of `audit.ErrorTypes()` (`delegated_refused`, `delegated_failed`, `vendor_refused`, `vendor_failed`, `rate_limited`, `transport`, `no_answer`, `validation`, `_OTHER`; constants `audit.ErrorTypeTransport` and the like); pam has `transport` and `no_answer` only (`audit.ErrorTypesFor`), only with `Outcome` `failure` on the record of a request. Optional, and only with `Outcome` `failure` or `unknown`; Emit leaves it out on any other outcome, on any other writer and when the value is not on the writer's list, and Check then says nothing. |
| `AffectedUserClaim` | `krateo.audit.affected_user.claim` | v0.29.0, request writer, `audit.SessionActions()`, a lookup that found names, and `authn.username.move` (v0.38.0: the account the username belonged to before; required on a success, or marked) and `authn.username.retire` (v0.38.0: the account authn read as the username's, never the one the caller named): the claim of the identity whose sign-in was ended or unblocked, format `identity_claim` (`audit.ValidIdentityClaim`); required on an `authn.session.end` with success when `SessionCredentialsRemoved` is at least 1 (omitted and marked `affected_user_claim` when the credentials held none), optional otherwise; Emit leaves out a value that is not a claim and any value on another action |
| `SessionSigninBlocked` (`*bool`), `SessionCredentialsRemoved`, `SessionCredentialsRemaining` (`*int64`), `SessionIssuedBefore` (`time.Time`) | `krateo.audit.session.{signin_blocked,credentials_removed,credentials_remaining,issued_before_time_unix_nano}` | v0.29.0, request writer, `authn.session.end` (`audit.ActionAuthnSessionEnd`), and the two counts also on `authn.logout`, `authn.username.move` (v0.38.0, not on a dry run) and `authn.username.retire` (v0.38.0): whether the person is blocked from signing in again (required with success; `false` is written), how many credentials were removed (0 or more; required with success, allowed with failure), how many could not be (1 or more, failure only), and the bound the ending set. nil, the zero time and a value below the floor omit the key; Emit leaves each out where it is not allowed |
| `audit.ActionAuthnLogout`, `audit.LogoutActions()` | `krateo.action` `authn.logout` | v0.31.0, request writer: a person ends their own access. Actor class human (unless refused); `AffectedUser`, `SessionSigninBlocked` and `AssertedCause` are refused; a success needs `SessionCredentialsRemoved` and `SessionIssuedBefore`, with `NoChange` when nothing was left; a failure may say `SessionCredentialsRemoved` and `SessionCredentialsRemaining` |
| `audit.ActionAuthnUsernameMove`, `audit.UsernameMoveReasons()`, `audit.MethodsCallActions()` | `krateo.action` `authn.username.move` | v0.38.0, request writer: an administrator moves a username to the same person's new account. Actor class human (unless refused). A success needs `AffectedUser`, `AffectedUserClaim` (or its mark), `MovedToClaim`, `MoveReason` and, when it was no dry run, `SessionCredentialsRemoved`. `DryRun` is written on every record. With `subject_token_expired` or `subject_token_invalid` Emit writes none of these fields |
| `audit.ActionAuthnUsernameRetire`, `audit.UsernameRetireReasons()` | `krateo.action` `authn.username.retire` | v0.38.0, request writer: authn can retire a username: only the name is kept, and nobody gets it. A success needs `AffectedUser`, `SessionCredentialsRemoved` and `AffectedUserClaim` (or `AffectedUserNoClaim`, or the mark), or `NoChange` and no account: it was already retired. A failure that states a count was done in part. `AssertedCause` is what the caller said caused the call |
| `AffectedUserNoClaim` | `krateo.audit.affected_user.no_claim` | v0.38.0, `authn.username.retire` only, on a success without `NoChange`: no account is known for the username, so its absence is no gap. Only `true` is written, and only with `AffectedUserClaim` empty and no credential removed |
| `MovedToClaim` | `krateo.audit.moved_to.claim` | v0.38.0, identity, `authn.username.move` only: the account the username is moved to, format `identity_claim`. What the caller asked for, not verified to be the same person; with `move_not_allowed` the caller is no administrator; empty with `move_to_not_configured` |
| `MoveReason` | `krateo.audit.move.reason` | v0.38.0, `authn.username.move` only: `account_recreated`, `provider_changed` or `other` (`audit.MoveReasons()`, constants `audit.MoveReasonOther` and the like) |
| `AssertedReference` | `krateo.audit.asserted.reference` | v0.38.0, `authn.username.move` only, optional: the number of the administrator's own ticket, 1 to 64 of `[A-Za-z0-9._/#-]` (`audit.ValidReferenceNumber`). The caller's statement. Emit leaves out a value that does not fit, with no mark |
| `audit.AuditTestEvent(path)`, `audit.ScopeAuditTest` | `krateo.action` `audit.test` | v0.38.0, action writer: the Event of a test record for the way named `path` (`server.address`), to be emitted under the scope `audit.ScopeAuditTest` |
| `CompareDay`, `CompareSource`, `CompareFinal` (`*bool`), `CompareNotComparableReason`, `CompareAtSource`, `CompareInTrail`, `CompareFetchedAgain`, `CompareStillMissing`, `CompareOnlyInTrail`, `CompareRefused`, `CompareUnknownType` (the counts are `*int64`), and `IdentityProvider.Realm` | `krateo.audit.compare.{day,source,final,not_comparable_reason,at_source,in_trail,fetched_again,still_missing,only_in_trail,refused,unknown_type}` and `krateo.audit.identity_provider.realm` | v0.30.0, action writer, `audit.ActionAuditCompare` only: one record per realm and source every night. The day (format `iso_day`, UTC), the source (`user_events` or `admin_events`), `final` (false or true, both written) and the realm are always required. Seven counts are required when the stream could be compared; with `CompareNotComparableReason` (`events_off`, `type_not_enabled`, `retention_too_short`, `source_unreachable`) set the outcome is `failure` and none of the counts may be written (Emit leaves them out). nil omits a count and a pointer to 0 is written; Emit leaves the keys out anywhere else and for another declared writer
| `ReviewDecision`, `ReviewDecidedBy`, `ReviewSubjectKind`, `ReviewSubjectName`, `ReviewSubjectNamespace` | `krateo.audit.review.{decision,decided_by,subject_kind,subject_name,subject_namespace}` | v0.30.0, controller writer, `audit.ActionCampaignDecide` (`campaign.decide`) only: `keep` or `revoke`, and `person`, `deadline` or `person_unattested`; both required there. `person` needs the actor class human, the other two controller (Check reports the class otherwise); the subject (`User`, `Group` or `ServiceAccount`, with a name, and a namespace for a ServiceAccount) is required, and `AffectedUser` is required for a User (the subject's name) and unexpected for the others |
| `AccessRoleKind`, `AccessRoleName`, `ReviewCampaign`, `ReviewDecidedAt` (`time.Time`) | `krateo.audit.access.{role_kind,role_name} and krateo.audit.review.{campaign,decided_at}` | v0.32.0, controller writer, `audit.ActionCampaignDecide` only. `AccessRoleKind` is `ClusterRole` or `Role`, `AccessRoleName` the role's name (format `k8s_name_segment`: a ClusterRole's name may contain colons) and `ReviewCampaign` the campaign's name (format `k8s_object_name`); all three are required on every decision, so the trail still says which right was removed after the binding is deleted. `ReviewDecidedAt` is written in RFC 3339 (UTC): required with `ReviewDecidedBy` person (the API server's creation time of the decision), never with `deadline` and never with `person_unattested`, where the only time is one the client wrote itself (Emit leaves it out in both; Check reports it unexpected). Emit leaves out a role kind, name or campaign that is not of the set or the format, so Check reports it missing. New conditions `review_decided_by_person`, `review_decided_by_no_person` |
| `IdentityProvider.SessionSHA256` | `krateo.audit.identity_provider.session_sha256` | v0.32.0, optional, never marked. `SessionSHA256` is `audit.IdentityProviderSessionHash(sessionID)` ("" for no session id; the hash of no input is refused) on the identity_provider writer's `idp.signin`, `idp.signout`, `idp.account.*` and the request writer's `authn.login.oidc` and `authn.stepup.oidc` (a verified ID token; `authn.login.oauth` has none, `authn.logout` has neither value); `ClientID` is now also the request writer's on `authn.login.oidc`, `authn.login.oauth` and `authn.stepup.oidc`. Emit leaves each out elsewhere. New conditions `idp_link_actions`, `idp_session_link_actions`, `idp_session_actions`, `idp_session_hash_null` |
| `audit.ActionAccessMarkSet`, `audit.ActionAccessMarkRemove` (`audit.AccessMarkActions()`) | `krateo.action` `access.mark.set`, `access.mark.remove` | v0.30.0, controller writer: the namespace of a person was marked as without access, or the mark removed; `AffectedUser` is required |
| `RESTActionNamespace`, `RESTActionName` | `krateo.restaction.namespace`, `krateo.restaction.name` | v0.30.0 also the controller writer's (optional): on a write it delegated to a RESTAction. A name present means `krateo.audit.verb` is not required |
| `audit.ActionGroupRead` | `krateo.action` `group.read` | v0.30.0, action writer: a refused read of a group, outcome `denied` only |
| `audit.ActionUserDeletionRequest`, `audit.ActionUserDeletionWithdraw` (also of `audit.UserAccessActions()`) | `krateo.action` `user.deletion_request`, `user.deletion_withdraw` | v0.38.0, action writer: records of a person were put down for deletion after a period, or that was taken back; written by the rules of `user.deactivate`. A request also ends the person's access; no separate `user.deactivate` is written |
| `audit.ActionAccountInvitationRetentionDelete`, `audit.ActionUserLifecycleRetentionDelete` | `krateo.action` `accountinvitation.retention_delete`, `userlifecycle.retention_delete` | v0.38.0, controller writer: an object was deleted after its period; an intent and a result; the object by its uid, `AffectedUserUID` optional (`audit.PersonIDActions()`) |
| `IdentityProvider.GroupID`, and `AffectedUser`, `AffectedUserUID`, `MembershipGroup` on `audit.IdentityProviderAdminActions()` | `krateo.audit.identity_provider.group_id`, `krateo.audit.affected_user.{name,uid}`, `krateo.audit.membership.group` | v0.39.0, identity_provider writer, optional: the person and the group an administrator's action was about. `IdentityProvider.AffectedUserNameUnknown` marks `affected_user_name` beside the person's id (on account actions too), `IdentityProvider.MembershipGroupUnknown` marks `membership_group` beside the group's id |
| `IdentityProvider.GroupsAtReading`, `IdentityProvider.GroupsAtReadingUnknown` | `krateo.audit.identity_provider.groups_at_reading`, `groups_at_reading_count` | v0.39.0, identity_provider writer, on an `idp.admin.create` that succeeded, of the resource type `audit.IdentityProviderResourceTypeUser`, or of `audit.IdentityProviderResourceTypeRealm` with a path of `audit.IdentityProviderUserPathPattern` (`users/<id>` and nothing more): the groups of the account when the event was read. nil is not known (no key; the second field marks `groups_at_reading`), an empty list is none. Emit sorts, removes repeats, counts, and cuts at 50 entries and 8,192 bytes (`value_left_out`); an entry that does not fit is left out (`access_list_entry`). Check reports a list shorter than its count without one of the two marks (`krateo.audit.incomplete`, `missing`), and one above the limits (`too-long`) on every record |
| `audit.ActionIDPAccountImpersonated` | `krateo.action` `idp.account.impersonated` | v0.39.0, identity_provider writer: an administrator opened a session of an account. `UserID` is the administrator, or the record is marked `audit.MarkerActorID`; the account is `AffectedUserUID`. The account's own id or name as the actor is left out, and `EmitChecked` returns an error. An actor without a class is marked `actor_class` and needs no `IdentityProvider.ClientID` here, as it does on every other action |
| `IdentityProvider.Impersonator` (`audit.Impersonator{ID, Name, Realm, Unknown}`), `audit.ImpersonatorActions()`, `audit.ImpersonatedSession(attrs)` | `krateo.audit.identity_provider.impersonator.{id,name,realm}` | v0.39.0, identity_provider writer: the administrator in whose hands the session of the account was; without an id the record is marked `audit.MarkerImpersonatorID`. The function tells a reader whether a record is of such a session |
| `audit.MarkerResourcePath` | `krateo.audit.incomplete` `resource_path` | v0.39.0, identity_provider writer: an `idp.admin.*` without a path, or with one that is refused |
| `audit.ActionAccessRequestDecision`, `Decision`, `DecisionReason`, `DecisionTextGiven` (`*bool`) | `krateo.action` `accessrequest.decision`, `krateo.audit.decision`, `decision_reason`, `decision_text_given` | v0.39.0, controller writer: `audit.Decisions()`, and with `audit.DecisionRejected` one of `audit.DecisionReasons()` (required, no marker) and whether a text was written (nil is not stated). Values off the lists, and the last two without a rejection, are left out |
| `IdentityProvider.Realm` on `audit.AccountRealmActions()` | `krateo.audit.identity_provider.realm` | v0.38.0, controller and action writer, optional and never marked: the realm the account id belongs to, as configured. Emit leaves out a value that is not of the format `realm_name`, with no mark |
| `audit.ActionUserDeactivate`, `audit.ActionUserReactivate` (`audit.UserAccessActions()`) | `krateo.action` `user.deactivate`, `user.reactivate` | v0.37.0, action writer: a person's access was ended or restored, an intent and a result or one denied result. Their own denial reasons are `audit.UserAccessReasons()`; `audit.GroupOnlyReasons()` are refused on them |
| `audit.ActionUserRead` | `krateo.action` `user.read` | v0.37.0, action writer: a refused read of a person or of the list of people, outcome `denied` only; the id is a UUID or absent, never a name |
| `AssertedCause` (`CauseRef`) | `krateo.audit.asserted.cause_ref.{api_group,api_version,resource,namespace,name,uid,generation}` | v0.29.0, request writer, `audit.SessionActions()` and (v0.38.0) `authn.username.retire` only: what the caller said caused the call, exactly as stated and NOT verified; never read as `Cause` (`krateo.audit.cause_ref.*`), which sets the retention class |
| `DenialReason` (`session_end_not_allowed`, `session_ended`, `account_blocked`; the controller writer's `endpoint_not_allowed`) | `krateo.audit.denial_reason` | v0.29.0: the three of the request writer, each only on the actions `audit.ReasonActions` lists (`audit.SessionReasons()`, `audit.BoundReasons()`); `account_blocked` is the person blocked on this installation, `account_disabled` stays the identity source's. `endpoint_not_allowed`: the target host is not on the list of permitted endpoints, nothing was sent |
| `NoChange` | `krateo.audit.no_change` | v0.27.0 on `authn.username.reserve` and `authn.username.release`; from v0.29.0 also on `authn.session.unblock` with success: nothing was blocked; from v0.38.0 also on `authn.username.move`, not on a dry run: the username already belonged to that account; and on `authn.username.retire`: it was already retired (`audit.NoChangeActions()`) |
| `audit.KeysAskedFor(ev)` | | v0.29.0: the keys the fields set on an `Event` ask Emit to write; `audittest.AssertNothingLeftOut` compares them with the record |
| `AuthenticationMethods` | `krateo.audit.authentication.methods` | v0.26.0 (authn#255), request writer: the ways the person proved who they are (`password`, `otp`, `security_key`, `external_idp`, `external_second_factor`), each once; written only when every value is valid and none repeats (one bad value drops the whole list and the record says "not stated": check each with `audit.ValidAuthenticationMethod`); empty is not stated (no gap, no marker). Allowed on `audit.MethodsActions()` with a known caller on one attempt, forbidden otherwise. A proven second factor is `otp`, `security_key` or `external_second_factor` |
| `Repeated` (`*audit.Repeated{Count, First, Last}`) | `krateo.audit.repeated.{count,first_time_unix_nano,last_time_unix_nano}` | v0.26.0, request writer, a denied record: the summary of repeated attempts. All three or none; `Count` at least 1, `Last` not before `First`. On it the keys of one attempt's request are forbidden and not marked, it names no target, and `Emit` writes no `no_trace_context`. Counted per writer process |
| `DenialReason` (sign-in reasons), `AffectedUser`, `AffectedUserUID` | `krateo.audit.denial_reason`, `krateo.audit.affected_user.{name,uid}` | v0.26.0: `audit.SignInReasons()` on `audit.SignInActions()`; with `audit.CallerUnknownReasons()` there is no caller (`UserName`, roles, class, `OnBehalfOf`, `Delegation` forbidden, no marker, and `Emit` does not borrow the Emitter's actor); the account is named (as stored) only with `bad_credentials` |
| `RequestID`, `RecordPhase` (action and controller writers) | `krateo.audit.request_id`, `krateo.audit.record_phase` | v0.25.0: the two records of a change, `RecordPhaseIntent` (no outcome) and `RecordPhaseResult` (with one, `OutcomeUnknown` when the call was sent and no answer came). `Emit` mints an id (`NewRequestID`) for a phase with none; never take one from a client. `RecordKey`, `Event.RecordKey` and `RecordKeyOf` give the key of one record of a change |
| `RESTActionNamespace`, `RESTActionName`, `RESTActionStage` | `krateo.restaction.{namespace,name,stage}` | |
| `EndpointRefNamespace`, `EndpointRefName` | `krateo.audit.endpoint_ref.{namespace,name}` | v0.12.0: the endpointRef a stage dialled `ServerAddress` through, only on a record whose target is `ServerAddress`. `Emit` never writes a name of a per-user clientconfig Secret (it embeds a username), nor any name not of format `endpoint_ref_name` |
| `RequestID`, `RecordPhase`, `Duration`, `Container`, `PAM{SessionID,GrantID}`, `Content{ObjectKey,SHA256,Capture,Bytes}` | `krateo.audit.request_id`, `record_phase`, `duration_ms`, `object_ref.container`, `pam.session_id`, `pam.grant_id`, `content.*` | v0.19.0, pam writer only (privileged-access proxy). `Duration` is a `*time.Duration` written in ms (nil omits); the byte counts are `*int64` (`audit.Int64`; a pointer to 0 is written). `PAM.SessionID` is written only when a UUID, `Content.ObjectKey` only when of format `pam_object_key`, `Content.SHA256` only when `sha256_hex` |
| `URLPath` | `url.path` | v0.12.0: the request writer's third target, a non-resource path it served (`/debug/shadow-parity`); never beside an object or `ServerAddress`; no query |
| read from W3C baggage on `ctx` | `session.id` | |
| set automatically | `krateo.audit.no_trace_context` | `true` when `ctx` carries no valid span |
| the span on `ctx` | TraceId / SpanId | LogRecord fields stamped by the SDK, not attributes |

Unset fields are omitted, never written empty.

## Schema

```go
type Writer string // WriterRequest (H) | WriterGateway (G) | WriterAction (T) | WriterController (C) | WriterPAM (P, v0.19.0)
type Class string  // ClassHuman | ClassAgent | ClassController | ClassService; (Class).Known(). ClassPublic (v0.15.0): not Known, the request writer's only
type Preview uint8 // PreviewUnknown | PreviewFalse | PreviewTrue
type Link struct{ Class Class; Subject string }
type CauseRef struct{ Group, Version, Resource, Namespace, Name, UID string; Generation int64 }
type ClientProvenance struct {
	Rejected                               string // ClientRejectedOversize | ClientRejectedEncoding | ClientRejectedVersion | ClientRejectedSchema
	Source, AgentSessionID, ConfirmationID string // Source: ClientSourcePortal
	ConfirmedSet                           *ConfirmedSet
	RequestedAt                            time.Time
}
type ConfirmedSet struct{ Count int64; Irreversible bool; SHA256 string; Op int64 }
type CredentialTarget struct{ Group, Resource, Subresource string } // Subresource "": any

func ContentSHA256(group, resource, subresource string, obj any) (string, error) // "c1:<hex>"; ErrCredentialTarget where Check refuses the key
func AuthorizationAnnotations() []string // the authorization-bearing annotations: content (v0.13.0 adds authn.krateo.io/username); not what c1 reads
func AuthorizationLabels() []string      // the authorization-bearing labels (v0.13.0): content; form c1 counts no label
func ContentFormC1Annotations() []string // v0.13.0: c1's annotation keys, FROZEN at v0.12.0's two (strategy, groups); a new set is a new form
const MetadataKindAnnotation, MetadataKindLabel = "annotation", "label" // v0.14.0
func AuthorizationKeyValue(kind, key string) (string, bool) // v0.14.0: "<kind>:<key>" for krateo.audit.authorization_key; false for a key not declared as that kind
const ContentFormC1 = "c1"
var ErrCredentialTarget error

type Requirement struct {
	Level    Level     // required | conditional | optional | not_established | not_applicable
	When     string    // for conditional: when the key is required
	Check    Condition // the condition Check evaluates for When, or ""
	Markable bool      // omitted and named in krateo.audit.incomplete when not established
	Values   []string  // this writer's own closed set, for a key whose values depend on the writer
	OnlyWhen Condition // v0.19.0: the condition this writer may write the key under, and only under
	Format   string    // v0.19.0: a format this writer's value is also of (pam: printable_text)
	Min, Max *int64    // v0.19.0: this writer's bounds on an int key (pam's status: 100 to 599)
	// ActionValues is the closed set per krateo.action, for a key whose
	// values depend on the record's action (krateo.audit.check_result)
	ActionValues map[string][]string
	// MarkableWhen is the condition this writer may name the key's marker
	// under, and only under (v0.37.0); "" is wherever the key is markable
	MarkableWhen Condition
}

const KeyEventName = "event.name" // ... one Key* constant per key, generated
const DenialReasonKeptResourcePolicy = "kept_resource_policy" // ... one constant per per-writer value, generated
const CheckResultAvailable = "available"                       // ... one constant per per-action value, generated

func Keys() []KeySpec                  // every key: type, semconv status, enum, marker, identity, per-writer Requirement
func LookupKey(name string) (KeySpec, bool)
func Writers() []Writer
func Markers() []string                // what krateo.audit.incomplete may list
func MarkerAllowed(m string, w Writer) bool // v0.19.0: whether w's record may list m (pam's own markers are valid on a pam record only)
func StrictEmit(w Writer) bool         // v0.19.0: pam is strict, Emit never writes a value its Check refuses and builds the body itself
func CanonicalPath(path string) bool         // v0.22.0: whether a request path is canonical (no empty, `.` or `..` segment, no encoded `/` or `.`); the path reader derives nothing from a path that is not
func NonCanonicalPathExpressions() []string // v0.22.0: the RE2 expressions CanonicalPath applies, for the live SQL
func ScopeOrgs() []string              // v0.19.0: the organisations whose module paths may declare a scope (Population.Historical is outside)
func Target() TargetRule               // object_ref.resource or server.address, per writer; TargetRule.KeysFor(w) adds w's own (url.path for request)
func Conditions() []Condition          // the conditions Check evaluates on a record
func CredentialTargets() []CredentialTarget                   // where a credential-free key is never written
func IsCredentialTarget(group, resource, subresource string) bool
func Populations() []Population        // instrumentation scope -> writer, in krateo_audit
func LegacyControls() []Population
func LegacyKey(key string) string      // the v0.3 twin of a key, during W1
func SchemaYAML() []byte               // schema/v1.yaml
```

## The addresses of a request

```go
func RequestAddresses(r *http.Request) (connection string, claimed []string) // v0.40.0
```

`connection` is the address of the TCP peer (`RemoteAddr`), without its port and zone, and empty when there is none.
`claimed` holds the addresses of every `X-Forwarded-For` line, then that of `X-Real-Ip`, one at most. Of an entry with a
port or brackets the address stays; an entry without an address that can be written is left out. Both are in canonical
form. At most the last 1,024 entries of `X-Forwarded-For` are looked at, and an entry above 64 bytes is left out. It reads
only `Header` and `RemoteAddr`. Call it with `RemoteAddr` as the server set it.

## A controller's actor

v0.12.0. A controller names itself from the downward API its chart sets
(see [usage](./usage.md), Adopting v0.12.0, for the chart's two entries).

```go
const EnvPodNamespace = "POD_NAMESPACE"             // fieldRef metadata.namespace
const EnvPodServiceAccount = "POD_SERVICE_ACCOUNT"  // fieldRef spec.serviceAccountName
func ControllerActor() string                       // ServiceAccountActor of the two; "" when either is unset or invalid
func ServiceAccountActor(namespace, name string) string // system:serviceaccount:<namespace>:<name>; "" unless namespace is a DNS-1123 label and name a DNS-1123 subdomain
```

On `""` the controller passes no `WithActor`, and Emit marks every record
`actor`.

## Value formats

The formats a key may declare (`format:` in schema/v1.yaml), as exported
validators, generated from the schema (v0.11.0, audit#32). `Check` uses
exactly these, so a writer that validates an untrusted value with them (an
inbound header, a baggage member) agrees with `Check`, and no writer keeps
its own copy of a pattern.

```go
const FormatOpaqueID = "opaque_id"     // ... one Format* constant per format, generated
func ValidOpaqueID(s string) bool      // ... one Valid* function per format, generated
func ValidSessionID(s string) bool     // session.id's format (v0.11.0): 1 to 128 of [A-Za-z0-9._-]
func ValidK8sNamespace(s string) bool  // endpoint_ref.namespace's format (v0.12.0): a DNS-1123 label
func ValidEndpointRefName(s string) bool // endpoint_ref.name's (v0.12.0): never a per-user clientconfig Secret's name
func ValidURLPath(s string) bool       // url.path's (v0.12.0): "/" and up to 1000 more, no query, fragment or whitespace
func ValidFormat(format, value string) bool // value of format, as Check enforces it; false for an undeclared format
func ValidValue(key, value string) error    // key's declared format: nil, *FormatError, or ErrUnknownKey wrapped
func Formats() []string                // every declared format, in schema order

type FormatError struct{ Key, Format string } // names the key and the format, never the value
var ErrUnknownKey error
```

`ValidValue` checks the format only, not the key's type, enum or emptiness. A
string-list key's format (`krateo.audit.delegation`) applies to each
element; pass one element. A key that declares no format accepts any value.

## Checker

```go
func Check(w Writer, attrs []attribute.KeyValue) []Violation
func CheckRecord(w Writer, eventName string, attrs []attribute.KeyValue) []Violation // + the LogRecord EventName
func CheckStrict(w Writer, attrs []attribute.KeyValue) []Violation                   // v0.33.0: as Check, for a record of the current library (see below)
func CheckRecordStrict(w Writer, eventName string, attrs []attribute.KeyValue) []Violation // CheckStrict + the LogRecord EventName
func RequiredKeys(w Writer, attrs []attribute.KeyValue) []string                   // what Check requires of this record
func Holds(c Condition, attrs []attribute.KeyValue) bool                            // a condition, as Check evaluates it
func WriteVerbs() []string                                                          // the verbs that make a record a write (condition write)
func ContentWriteVerbs() []string                                                   // create, update: the records a content hash may be on

type Violation struct{ Key string; Reason Reason } // never a value
```

`Reason` is one of `missing`, `incomplete` (absent and marked), `not-in-schema`
(the closed set: any key outside the schema), `not-for-writer` (not
established by, or not applicable to, this writer), `bad-type`, `bad-enum`,
`bad-format`, `empty`, `invalid-utf8`, `duplicate`, `marked-but-present`,
`unexpected` (written outside the condition the schema allows it under, its
`only_when`: `http.request.method_original` with a method other than
`_OTHER`, or with none; `krateo.audit.denial_reason` on a record that is not
`denied`; or under the condition it is never written under, its `not_when`:
`http.response.status_code` on a `denied` record, a client key beside
`krateo.audit.client.rejected`), `not-for-target` (a credential-free key,
the content hash, on a credential target), `not-for-action` (a key whose
values depend on the record's `krateo.action`, `krateo.audit.check_result`,
on an action that declares no set for it, or on a record with no action),
`not-on-early-refusal` (v0.37.0: a key, or a value of a form, that `user.read`, or a `user.deactivate` or
`user.reactivate` unless the record shows that the person was looked up, does not carry; `audit.EarlyRefusalKeys()`),
`too-long` (v0.33.0: a value above the size limits, on a record that shows
v0.33.0, or in `krateo.audit.identity_provider.groups_at_reading`;
`audit.MaxValueBytes`, `MaxAccessEntryBytes`, `MaxAccessListBytes`),
`out-of-range` (an int below its
minimum, or not below its `less_than` key: `confirmed_set.op` not below
`confirmed_set.count`), `two-targets`, `legacy-without-replacement`,
`legacy-disagrees`,
`affected-user-is-actor`, `unknown-writer`, `bad-event-name`.
`Violation.Key` is an attribute key, `RuleTarget` (`"target"`) or
`KeyLogRecordEventName`.

## The recorded span marker

```go
const SpanKeyRecorded = "krateo.audit.recorded" // on the Server span: the request wrote an audit record

func WithRecordedMarker(ctx context.Context) context.Context // install the holder Emit sets (kept if one is already there)
func Recorded(ctx context.Context) bool                     // did Emit hand a record to the logger on ctx's holder?
func MarkRecorded(ctx context.Context, span trace.Span)     // set SpanKeyRecorded=true on span if so; call before span.End()
func RecordedMiddleware(next http.Handler) http.Handler     // the HTTP server wrapper doing all three; place it inside otelhttp
```

Once the logger has taken a record (it reports itself enabled for it), `Emit`
marks the request:
- **with a holder** on `ctx` (`WithRecordedMarker`, installed by the server
  wrapper), it sets the holder only, never the span on `ctx`. The span active
  at `Emit` time may be a stage's client span. The wrapper then marks the
  Server span from the holder with `MarkRecorded`;
- **without one**, it sets `SpanKeyRecorded=true` on `trace.SpanFromContext(ctx)`,
  but only while that span records (`IsRecording()`). That is right when the
  Server span is the active one.
- **with neither** (no span on `ctx`, a span that has already ended, or one
  that does not record), the marker reaches no trace. The OTel SDK drops
  attributes set on an ended span without an error, so `Emit` does not try.
  The record is still emitted. The miss is counted under
  `MetricRecordedMarkerUnattached`, `{reason="no_span"}` or
  `{reason="not_recording"}`, and logged once per process at WARN through
  `slog.Default()`, with the key and the reason only.

A nil Emitter or logger, or a disabled logger, marks and counts nothing. The marker is a
boolean, only ever `true`, and never identity (snowplow#848). It is a span
attribute, not a record key: `Check` reports it on a record as `not-in-schema`.
Concurrent `Emit`s on one holder or one span are safe.

## Claim, sanitiser, dual-write

```go
func ParseClaim[P ~string](claim P) (Class, bool) // audit.ParseClaim(ui.ActorPrincipal()); "" or unknown -> ("", false): omit. Never ClassPublic
func Sanitize(kv attribute.KeyValue) attribute.KeyValue // the key and every string, at any depth, valid UTF-8
func SanitizeValue(v attribute.Value) attribute.Value
func WithLegacyKeys(attrs []attribute.KeyValue) []attribute.KeyValue // W1: add each v0.3 twin; removed when W1 closes
```

`ParseClaim` takes plumbing's `jwtutil.Principal` as it is (any type whose
underlying type is `string`), so this package does not import plumbing.

## audittest

```go
func NewRecorder(t testing.TB) *Recorder // a real sdklog LoggerProvider that keeps every record
func (r *Recorder) Logger(scope string) log.Logger
func (r *Recorder) Records() []sdklog.Record
func (r *Recorder) Only(t testing.TB) sdklog.Record
func (r *Recorder) Reset()

func Attributes(rec sdklog.Record) []attribute.KeyValue
func Without(attrs []attribute.KeyValue, key string) []attribute.KeyValue

func AssertConformant(t testing.TB, w audit.Writer, rec sdklog.Record, opts ...Option) // judges with audit.CheckRecordStrict
func AssertViolation(t testing.TB, w audit.Writer, attrs []attribute.KeyValue, key string)
func AssertRemovalDetected(t testing.TB, w audit.Writer, rec sdklog.Record, key string, opts ...Option) // the falsifier
func AssertRequiredKeysDetected(t testing.TB, w audit.Writer, rec sdklog.Record, opts ...Option)       // ... for every required key
func AssertEnumsDetected(t testing.TB, w audit.Writer, rec sdklog.Record, opts ...Option)              // ... for every closed set on the record
func AllowIncomplete(keys ...string) Option

type ContentCase struct{ Name string; Before, After map[string]any; Changed bool }
func AuthorizationMetadataCases() []ContentCase // v0.13.0: what a content comparator must say for each declared annotation and label, changed, added or removed, and for undeclared ones
```

## cmd/auditschema

```sh
go run github.com/krateo-platformops/audit/cmd/auditschema check -writer gateway records.json
go run github.com/krateo-platformops/audit/cmd/auditschema sql
```

`check` reads OTLP/JSON (an `ExportLogsServiceRequest`, one LogRecord, or an
array of them) and prints one line per violation, key and reason only. An
input it cannot decode is reported by position, field or key and a reason,
never by its value. Exit 1 when a record breaks the schema, 2 on a usage or
input error. With `-accept-marked-gaps` (v0.36.0, off by default) an
`incomplete` key is accepted and counted on a line of its own; see
[usage](./usage.md#testing-a-writer). `sql` prints the
`krateo_audit` conformance queries; see [usage](./usage.md#checking-the-live-table).
