---
type: Log
title: audit — log
description: Curated history of the audit package.
resource: github.com/krateo-platformops/audit
tags: [library, audit, log]
timestamp: 2027-01-01T00:00:00Z
---

# Log

- **2027-01-01**: v0.40.0. Additive: a record that uses none of it is judged and written as in v0.39.0, except the record
  of a write to a local account: see the groups before a change, below.
  - **The addresses named by a request's headers have a field of their own.** `krateo.request.claimed_addresses`
    (`Event.ClaimedAddresses`), optional for the request, gateway and action writers, identity: the entries of every
    `X-Forwarded-For` line, in order, then the address of `X-Real-Ip`, one at most, when it is not among them. Always a
    list of strings, also for one address; format `ip_address_or_network` (a network only where the log collector shortened
    an address; one `::/0` can stand for several addresses it left out). Emit writes only addresses, in canonical form,
    without port and brackets; an entry that holds no such address is left out with no mark, so the list can have gaps. At
    most the last 32 entries and 2,048 bytes
    (`audit.MaxClaimedAddresses`, `MaxClaimedAddressesBytes`); a longer list has the new marker `claimed_addresses_cut`
    (`audit.MarkerClaimedAddressesCut`).
  - **A writer may send the key only once the log collector treats it as it treats `krateo.request.source_ips`**: shortened
    under the same conditions, and kept out of everything that is not an audit record. The version meant to do so first is
    `otel-collector-daemonset` 0.1.77; what counts is what the collector in use does, not its number. Readers and the
    collector move first: an older version of this library reports the key as `not-in-schema`, and a record with the new
    marker as `bad-format`.
  - **`audit.RequestAddresses(req)`** returns the address of the connection, for `Event.SourceIPs`, and the claimed addresses,
    for `Event.ClaimedAddresses`. One function for every writer that serves requests.
  - **`krateo.request.source_ips`: text only, its rules are unchanged.** Beside the new key it holds the address of the
    connection and nothing else. A record with forwarded entries in it stays valid. One rule reads both: the last entry is
    the connection; everything before it, and everything in the new key, is claimed.
  - A refusal made before the person was looked up may carry the key (`audit.EarlyRefusalKeys()`).
  - A record with the key or its marker shows that its writer is newer than v0.33.0 (condition `v33_signal`): `Check` and
    `auditschema sql` report a value above its limit in it (`too-long`), also a list of claimed addresses.
  - **The groups an account had before a change are there, or marked.** The new marker `account_groups_before` in
    `krateo.audit.incomplete` says that the groups the account had before the write are not known. Emit sets it
    by itself when `Event.AccountGroupsBefore` is nil: on an update or a patch of a local account that the API server
    accepted, not answered with 201, not to a subresource, unless `krateo.audit.access.basis` is `requested`. A record
    without a basis, as when the writer knows no groups at all, is marked too. With the code 201 there was no before, so Emit
    no longer writes a list that is handed over. Both change the records of a writer that changes nothing. `Check` asks for
    the list or the marker only on a record that shows v0.40.0 (the new condition `account_before_expected`), so a record
    written before stays valid. Readers move first: an older version of this library reports the marker as `bad-format`.
- **2027-01-01**: v0.39.0. Additive: a record that uses none of it is judged and written as in v0.38.0, with the two
  exceptions named below (the path of a resource, the label of a counter) and two in Check, both about
  `krateo.audit.membership.group`: on `idp.admin.*` the key of a writer that may not carry it is reported once, as
  `not-for-writer`, and no longer as `unexpected` too; on another action of the identity_provider writer it is
  `unexpected` now, where it was `not-for-writer`.
  Update the readers of records first, then the writers: a reader with v0.38.0 reports the new keys, markers and the new
  action of the identity_provider writer as violations.
  - **What an administrator's action was about.** On `idp.admin.*` the identity_provider writer may name the person,
    `krateo.audit.affected_user.uid` and `.name`, and the group: `krateo.audit.identity_provider.group_id`
    (`Event.IdentityProvider.GroupID`, new, identity) as the event names it, and `krateo.audit.membership.group`
    (`Event.MembershipGroup`) as the path the group had when the event was read. All optional. The person may be the
    administrator. New condition `idp_account_or_admin`; `group_named_allowed` holds on these actions too, and the action
    writer's key is refused on them as before.
  - **The groups of an account an administrator created**, as they were when the event was read:
    `krateo.audit.identity_provider.groups_at_reading` (identity) and `groups_at_reading_count`
    (`Event.IdentityProvider.GroupsAtReading`), on `idp.admin.create` with the outcome `success` and the resource type
    `USER`, or `REALM` where the path of the resource is `users/<id>` and nothing more. Both or none. An empty list is
    none, nil is not known. At most 50 full paths and 8,192 bytes, sorted, and the
    count is the real number. They do not say that anybody was added to a group. Check reports a list above these limits
    (`too-long`), and one that is shorter than its count without `value_left_out` or `access_list_entry`
    (`krateo.audit.incomplete`, `missing`). New conditions `idp_user_created`, `idp_groups_listed` and
    `idp_groups_counted`.
  - **Gaps that are named only when the Event says so**: `groups_at_reading` (`GroupsAtReadingUnknown`),
    `affected_user_name` (`AffectedUserNameUnknown`, only beside the person's id) and `membership_group`
    (`MembershipGroupUnknown`, only beside the group's id). A list that was cut is marked `value_left_out`, an entry that
    does not fit `access_list_entry`.
  - **An id of the person that cannot be written** is refused on an `idp.admin.*` and on `idp.account.impersonated`: the
    record is marked `refused_value` and `EmitChecked` returns an error.
  - **The path of a resource may be absent.** An `idp.admin.*` without `krateo.audit.identity_provider.resource_path` is
    marked `resource_path`. A path that is refused is marked so too, where the mark was `refused_value`.
  - **`idp.account.impersonated`** (`audit.ActionIDPAccountImpersonated`): an administrator opened a session of an account.
    An account action: the account is `krateo.audit.affected_user.uid`, required on a success. The actor is the
    administrator: `user.id` is required on every outcome, or marked `actor_id`. The account itself is never the actor: Emit
    leaves such an id, name and class out, marks the record `actor_id` and `EmitChecked` returns an error; Check reports
    them `unexpected`. With no id it is known by its name, unless the actor's realm is another than the event's; an id or a
    realm that is refused does not change that. An administrator whose class is not known is marked `actor_class`, and
    `krateo.audit.identity_provider.client_id` is not required then, since the event may name no application; on every other
    action it is, as before. New condition `idp_impersonated`; `idp_actor_required` and `idp_no_actor` are wider,
    `idp_actor_unclassified` does not hold on this action.
  - **The administrator in the session of an account.** `krateo.audit.identity_provider.impersonator.id` and `.name`
    (identity) and `.realm` (`Event.IdentityProvider.Impersonator`), on the actions of `audit.ImpersonatorActions()`. The id
    is present or marked `impersonator_id` as soon as anything is said of the administrator; the marker alone says that
    nothing is known of them. `audit.ImpersonatedSession(attrs)` answers for a reader whether a record is of such a session,
    `idp.account.impersonated` included. New conditions `idp_impersonator_actions` and `idp_impersonator_named`.
  - **An actor whose account could not be looked up** has no class and is marked `actor_class`: not known to be a person, and
    not known to be a program. The description of `krateo.audit.actor_class` says so.
  - **The decision on an access request.** `accessrequest.decision` (`audit.ActionAccessRequestDecision`), the controller
    writer's: `krateo.audit.decision` (`Event.Decision`, `approved` or `rejected`), and on a rejection
    `krateo.audit.decision_reason` (`Event.DecisionReason`, required: `incomplete`, `not_eligible`, `duplicate`,
    `not_recognised`, `other` or `not_given`) and, optional, `krateo.audit.decision_text_given` (`Event.DecisionTextGiven`).
    The text is not part of the record. New conditions `access_request_decision` and `access_request_rejected`. In
    `krateo.audit.records.not_allowed` the label `action` of this action is its name now.
  - **The live query** of the identity_provider writer no longer counts an account or an administrator action in
    `affected_user_is_actor`, as Check does.
  - `audit.IdentityProvider` has a list now, so two of them cannot be compared with `==`.
  - **Size.** The limits are unchanged (`audit.MaxRecordBytes` 120,000); the largest record there can be is 116,310 bytes.
- **2026-12-31**: v0.38.0. Additive: a record that uses none of it is judged and written as in v0.37.0.
  - **A username is moved to the same person's new account.** `authn.username.move` (`audit.ActionAuthnUsernameMove`),
    the request writer's: one record at the end of each call. The actor is the administrator, a person. The username is
    `krateo.audit.affected_user.name`, the account it belonged to `krateo.audit.affected_user.claim` (or the marker
    `affected_user_claim`), and three keys are new: `krateo.audit.moved_to.claim` (`Event.MovedToClaim`, identity),
    `krateo.audit.move.reason` (`Event.MoveReason`: `account_recreated`, `provider_changed` or `other`,
    `audit.MoveReasons()`), all four required on a success, and `krateo.audit.asserted.reference`
    (`Event.AssertedReference`, optional, of the new format `reference_number`), the administrator's own ticket.
    `krateo.audit.session.credentials_removed` is required on a success, and `credentials_remaining`, `no_change` and
    the keys about the caller's sign-in (`audit.MethodsCallActions()`) are allowed as on the calls beside it.
  - **Every record of a move says whether it was a dry run** (`krateo.audit.dry_run`, or the marker `dry_run`). One that
    passed every check has the outcome `success`, one that was refused the refusal's own reason; neither says anything of
    credentials or of no change, and `dry_run_not_executed` is `unexpected` on a move. New condition `dry_run_stated`.
  - **Nine denial reasons of its own** (`audit.UsernameMoveReasons()`, `unexpected` on any other action):
    `move_not_allowed`, `move_own_account`, `move_user_blocked`, `move_from_mismatch`, `move_to_has_name`,
    `move_to_not_configured`, `move_lookup_incomplete`, `move_not_a_person` and `move_not_held`. `session_ended` and
    `account_blocked` may be written there too, of the caller. Only with `move_own_account` may the affected user be the actor.
  - **The caller's token was not accepted.** `authn.username.move` joins `audit.CallerOptionalActions()`: with
    `subject_token_expired` or `subject_token_invalid` the record needs no caller, and says nothing of what was asked for.
  - **authn can retire a username: only the name is kept, and nobody gets it.** `authn.username.retire`
    (`audit.ActionAuthnUsernameRetire`), the request writer's. One record at the end of each call. The actor is the
    service that called authn, the username `krateo.audit.affected_user.name`, the object its Person, and
    `krateo.audit.asserted.cause_ref.*` what the caller said caused the call. A success states
    `krateo.audit.session.credentials_removed` and whose the username was, `krateo.audit.affected_user.claim` (or the marker
    `affected_user_claim`); `krateo.audit.no_change` says that it was already retired. A failure that states
    `credentials_removed` or `credentials_remaining` was done in part. New conditions `asserted_cause_allowed`,
    `no_claim_allowed` and `username_retire`.
    - One new key, `krateo.audit.affected_user.no_claim` (bool, only ever `true`, `Event.AffectedUserNoClaim`): no account is
      known for the username. A username retired now has exactly one of the account, this key and the marker.
    - Six denial reasons of its own (`audit.UsernameRetireReasons()`, `unexpected` on any other action):
      `retire_not_allowed`, `retire_not_a_person`, `retire_not_blocked`, `retire_not_ended`, `retire_claimant_mismatch`
      and `retire_identity_unknown`.
    - The account on the record is the one authn read, never the one the caller named. Where authn has read none (a repeat,
      a refusal with any other reason, an unknown outcome) Emit leaves it out and Check reports it `unexpected`.
      `krateo.audit.identity.claim` is never on a retirement, and `no_change` never beside a credential that was removed.
  - **The person's id on four actions of a controller.** `krateo.audit.affected_user.uid` is optional for the controller
    writer on `deactivate.user`, `reactivate.user`, `session.logout` and `revoke.client_grant` (`audit.PersonIDActions()`),
    where it was `unexpected`: the id the writer noted from its own lookup, only ever a UUID. Emit leaves any other text out.
    In `krateo.audit.records.not_allowed` the label `action` of these four is their name now, no longer `other`.
  - **Records for deletion after a period.** Four actions. `user.deletion_request` (`audit.ActionUserDeletionRequest`) and
    `user.deletion_withdraw` (`audit.ActionUserDeletionWithdraw`), the action writer's, join `audit.UserAccessActions()` and
    have the rules of `user.deactivate`; a request also ends the person's access, with no separate `user.deactivate`.
    `accountinvitation.retention_delete` (`audit.ActionAccountInvitationRetentionDelete`) and `userlifecycle.retention_delete`
    (`audit.ActionUserLifecycleRetentionDelete`) are the controller writer's, with the person's id as on
    `deactivate.user`.
  - **The realm of an account.** `krateo.audit.identity_provider.realm` (`Event.IdentityProvider.Realm`) is optional for the
    controller and action writers on the nine actions of `audit.AccountRealmActions()`: the realm the account id belongs to,
    as configured. Never demanded and never marked. New conditions `account_realm_action` and `realm_allowed`. On another
    action of the controller writer the key is `unexpected` now, where it was `not-for-writer`.
  - **`error.type` of the request writer: `signer_timeout`** (`audit.ErrorTypeSignerTimeout`): the certificate request was
    accepted, and the cluster's signer issued no certificate in time. Optional, only with the outcome `failure`, on the eight
    actions of `audit.SignerTimeoutActions()`. `audit.ErrorTypes()` is unchanged. A value of another writer on a request
    record is `bad-enum` or `unexpected` now, where it was `not-for-writer`.
  - **A test record.** `audit.test` (`audit.ActionAuditTest`, `audit.AuditTestEvent`), the action writer's, under the scope
    `github.com/krateo-platformops/observability/audit-test` (`audit.ScopeAuditTest`): a program sends one at a fixed
    interval on each way to the audit table. Every record of this scope is a test record, and nothing else may use the scope.
  - **An intent with a word that is not on its list.** On `user.deactivate` and `user.reactivate` Emit leaves such an outcome
    or reason out and marks the record `refused_value`; Check now reads the mark, and reports neither the person nor the mark.
  - **A limit.** `audit.MaxProtectedBytes` is 106,000, where it was 100,000: a move has one account more. The limit of each
    value and of a record (`audit.MaxRecordBytes`, 120,000) is unchanged.
  - **A second limit for the permissions of a role**: 100,000 object names on either side, beside the first one. Above it
    the lists are absent and marked, as before. Text only.
  - **Dependencies.** otlploghttp 0.24.0 with the OpenTelemetry Go modules 1.48.0. The exporter now sends a batch that
    holds a text which is not valid UTF-8, with that text as bytes; Emit makes every text valid before, as it did.
    Its timeout (10 s by default) now limits an export with all its repeats; before, it limited each try. A program that
    uses the batch processor with the exporter's repeats on gives a batch up after 10 s instead of up to 30 s: set the
    timeout, or use the queue. A partial success is also read when the Content-Type has parameters. Export after Shutdown
    returns an error.
  - **The export queue.** An answer that says to try again (429, 502, 503, 504) is repeated also when the exporter's own
    timeout or the end of the call's context ended its repeats, and whatever the body of the answer quotes. An answer
    marked gzip that has no body says nothing about what the receiver did: it is repeated only for
    `WithQueueUnknownLimit`.
- **2026-12-29**: v0.37.0. Additive: a record that uses none of it is as in v0.36.0, byte for byte.
  - **Two actions for ending and restoring a person's access.** `user.deactivate` (`audit.ActionUserDeactivate`) and
    `user.reactivate` (`audit.ActionUserReactivate`), the action writer's: an intent and a result, or one denied
    result, sharing `krateo.audit.request_id`. `audit.UserAccessActions()` lists them; they are not group actions.
  - **A refused read of a person or of the list of people.** `user.read` (`audit.ActionUserRead`), the action writer's:
    one result, outcome `denied` only; a successful read is not recorded, on purpose. For one person it carries
    `krateo.audit.affected_user.uid` when known, a UUID or nothing, and never a name; a
    listing names nobody, and no marker says so. It carries no `krateo.request.uri` and no
    `krateo.audit.object_ref.name`. Reasons: the six of a refusal before the person was looked up.
  - **Five denial reasons**, on the first two actions only (`audit.UserAccessReasons()`; `unexpected` on any other):
    `own_access`, `last_administrator`, `account_protected`, `protection_unknown` and `state_conflict`. The two actions
    also take `not_administrator`, `human_required`, `group_names_not_full`, `step_up_required`, `origin_not_allowed`
    and `subject_not_a_person`, for a refusal before the person was looked up (`audit.ReasonsBeforePersonLookup()`). The
    last is new for the action writer, and `unexpected` on its other actions except `user.read`, which takes it too. The reasons about a group
    (`audit.GroupOnlyReasons()`) are `unexpected` on them.
  - **A refusal says why.** On the three actions `krateo.audit.denial_reason` is required with outcome `denied`.
  - **The person.** `krateo.audit.affected_user.uid` is required. With `state_conflict` or `protection_unknown` it may be
    absent and marked `affected_user_uid` (the account is gone, or could not be read). `krateo.audit.affected_user.name` is required or marked with the new
    marker `affected_user_name` (no platform name exists yet, or it could not be found out). On a refusal before the
    person was looked up the id is optional and always a UUID, and the name is never written. Emit writes the marks itself.
  - **A refusal before the person was looked up carries a fixed list of keys** (`audit.EarlyRefusalKeys()`): on `user.read`,
    and on the two actions unless the record shows that the person was looked up: the outcome `success`, `failure` or
    `unknown` with no reason or one of `audit.UserAccessReasons()`, the outcome `denied` with one of them, or an intent. An
    outcome that is absent or no word of the list, and any other reason, is written in the short form. What the program sets itself, the person who asks, the source address
    (IP addresses only), the type of the target, and an id only when it is a UUID. A name of the object: only a UUID, and none on `user.read`. Emit leaves any
    other key or value out, and marks the record `refused_value` (`audit.MarkerRefusedValue`) when the value could name a
    person: left out, not wrong. The User-Agent, the HTTP method, `session.id`, a number, a yes or no, a time and a value of a list go without a mark. The
    LogRecord body is built from the record; `Event.Message` is not used. `Check` reports a key or a value that is not of the
    list as `not-on-early-refusal` (`audit.ReasonNotOnEarlyRefusal`), the live queries count it in the column of the same name (a text among the source
    addresses is reported by `Check` alone). The rule goes by the action, whichever writer an
    Emitter declares, or none. `refused_value` is `bad-format` on any other record of a writer that is not strict, as
    before. `Event.RecordKey()` is the key of the record as written.
  - **The affected user may be the actor on one record of these actions**: outcome `denied`, reason `own_access`.
    Anywhere else on them, and on every other writer, it stays `affected-user-is-actor`, in `Check` and in the live
    queries.
  - **A marker that holds on some records only.** `Requirement.MarkableWhen` (`markable_when` in the schema) is the
    condition a writer may name a key's marker under; anywhere else the marker makes `krateo.audit.incomplete`
    `bad-format` and excuses nothing. A membership change of the action writer is judged as before.
  - **rest-dynamic-controller's scope.** `github.com/krateo-platformops/rest-dynamic-controller/audit` (controller) is a population, so
    `auditschema sql` reads its rows. The bare `rest-dynamic-controller/audit` stays for the older ones. These records carry the
    mark `preview`, and older ones lack more keys: findings that show up now are about rows that were not read before.
  - **The counter `krateo.audit.queue.not_sent` starts at 0 for each reason.**
  - **Order of the update.** An older `auditschema` or `Check` reports the new actions, reasons and marker as findings;
    update the reader's library before the writer uses them. Nothing drops such a record.
- **2026-12-26**: v0.36.0. Additive: a record that uses none of it is as in v0.35.0, byte for byte.
  - **Two values for the pam writer.** `krateo.audit.content.capture` gains `stream_cut` (`audit.ContentCaptureStreamCut`):
    everything the proxy received is stored, the end piece included, but the stream from the API server ended without its
    status message or a close frame, so the end of the session's output may be missing. It has the rules of
    `terminated_at_cap`. `krateo.audit.content.check` gains `too_large` (`audit.ContentCheckTooLarge`): a `pam.replay` was
    not served because the recording is larger than the service is set to open; only with the outcome `failure`, and it
    says nothing about whether the recording is intact.
  - **The descriptions of a recording's end.** `complete`: everything the proxy received until the session's end is
    stored, the end piece included; it does not say that the proxy received everything the command wrote. For large outputs,
    compare the size or checksum with the source.
    `terminated_at_cap`: the recording is what the proxy received up to that point. `content.capture_reason` says why the
    end piece was not stored, or nothing was. No rule changes.
  - **`auditschema check -accept-marked-gaps`.** Off by default. With it, a key that is absent and named by its marker in
    `krateo.audit.incomplete` is accepted and counted on a line of its own; every other violation stays one.
- **2026-12-25**: v0.35.0, the queue. It says when the receiver cannot be reached and when it can again, and how many
  records wait: the lines `OTLP export failed` and `OTLP export works again` through `WithQueueLogger` (off with
  `WithQueueStateLog(false)`), `Queue.Waiting()`, and the gauges `krateo.audit.queue.waiting` and
  `krateo.audit.queue.waiting.oldest_age`. An HTTP answer with the status 408, 429, 502, 503 or 504 is repeated
  whatever its body says. Both lines are at the level Warn, so that a program that logs from Warn up shows both.
- **2026-12-25**: v0.35.0. Additive, except two rules that are stricter: the marker
  `acted_by_name` on `grant.expire`, and together with a name on a grant step a person did or on a revoke, was accepted and is now refused;
  and a `grant.revoke` has exactly one of a name, the marker and the new key `krateo.audit.acted_by.program`: Emit writes the marker
  when there is no name and `Event.ActedByProgram` is not set (the bytes of a revoke with no name change; no program writes it live yet).
  - **Keys for a recorded consent.** The controller writer's actions `consent.record` and
    `consent.withdraw` and three keys, `krateo.audit.consent.kind` (a closed list: `newsletter`),
    `krateo.audit.consent.text_version` (an id of 1 to 64 characters, optionally a slash and 1 to 31 more,
    96 at most, never cut) and `krateo.audit.consent.given_at` (RFC 3339 in UTC, not later than the
    record). All three or none: required on `consent.record` with no mark to excuse them, optional on the
    controller's other actions (`consent.withdraw`, or the record of a write to a CRM that records the consent
    too), not allowed on other writers. Two formats are new: `consent_text_version` and
    `rfc3339_utc`. A record without these keys is as in v0.34.0.
  - **The person of a grant step, when the name is not known.** On `grant.request`, `grant.approve` and
    `grant.deny` the marker `acted_by_name` excuses `krateo.audit.acted_by.name` (Check answers
    `incomplete`); Emit raises it when the name is empty or cannot be written. The name and the marker
    together are a finding, and the marker on `grant.expire` is refused. `grant.revoke` has three forms: a name; no name and
    the marker (the name is not known); or the new key `krateo.audit.acted_by.program`.
  - **The program itself ended the grant.** `krateo.audit.acted_by.program` (bool, only ever `true`, the controller writer's,
    only on `grant.revoke`) says that the program itself ended the grant. Emit writes it when `Event.ActedByProgram` is set and
    `Event.ActedByName` is empty. Check asks for exactly one of the name, the marker and this key: none of them is
    `missing` on `krateo.audit.acted_by.name`, the key beside a name or the marker is `unexpected`, and `false` is `bad-enum`.
    With a name and `ActedByProgram` together Emit writes the name, not the key, and returns `ErrActedByProgramHasName`.
    New condition `acted_by_program_allowed`; the live queries count the name and the marker together in the column
    `acted_by_name_and_mark`.
  - **One key more on `user.delete`.** `krateo.audit.affected_user.uid` is optional on `user.delete`, for the controller
    writer: no marker names a missing one. New condition `affected_uid_allowed`; `membership_or_baseline` is unchanged.
- **2026-12-24**: v0.34.0 (in preparation, not tagged). Everything is additive.
  - **Two actions of the controller writer.** `accessrequest.expire` (an access
    request ran out of time) and `user.delete` (a user was deleted). On both
    `krateo.audit.affected_user.name` is required (the condition `person_named`);
    on `user.delete` the object the controller reconciled is required too
    (`krateo.audit.cause_ref.*`, the condition `caused`). Both are new, so no
    older record is judged by them.
  - **Two actions of the GroupMembership object.** `membership.request` (the
    controller created the object, after an invitation or an approved access
    request) and `membership.withdraw` (it deleted the object). The object is not
    yet a membership: `membership.join` stays the record that it took effect.
    A result only. Required: `krateo.audit.verb` (`create`, or `delete`),
    `outcome`, the object (`object_ref.*`, its uid on a success, and on a failure
    `error.type`), `membership.group`, `affected_user.name`, `membership.origin`
    (`invitation` or `access_request`, with its `origin_ref.*`; no mark excuses the
    origin there) and the object the
    controller reconciled (`cause_ref.*`, with its generation). The conditions
    `membership_object_step` and `membership_origin_allowed` are new; the
    origin's rules of `membership.join` and `membership.leave` are unchanged.
  - **Where a membership came from.** `krateo.audit.membership.origin`
    (`invitation`, `access_request` or `direct`), with `origin_ref.api_group`,
    `resource` and `uid`, and `namespace` and `name` for an invitation only,
    written by the controller on `membership.join` and `membership.leave`.
    `direct` only when it is known that nothing stands behind the membership;
    without a whole reference the origin is not written and the marker
    `membership_origin` is named. A `membership.leave` names the marker
    `acted_by_name` when the person who caused it is not given.
  - **A baseline of memberships.** The action `membership.baseline`
    (controller writer): one record per person and group, one for an empty
    group, one shared `request_id`, and a closing record with no group that
    carries `krateo.audit.baseline.groups`. `group.member_count` is also allowed
    on a group of the baseline. That a list is complete is a rule of the query.
  - **Local accounts and invitations.** `account.groups`,
    `account.groups_before` and `invitation.groups` with a count each (request
    writer, markers `account_groups` and `invitation_groups`): a request, not a
    membership. Entries are removed of repeats, sorted, cut at 50 and counted.
  - **Two more.** `krateo.audit.helm_hook` (controller writer, true only: the
    records of objects a Helm hook creates or deletes), and the action
    `crm.newsletter_subscribe` (same fields as `crm.outcome_update`, no address and no
    text).
  - **An export queue.** `audit.NewQueue` is a log processor to use in place of
    the batch processor: it holds records up to a number and a size, sends them
    in requests limited by number and encoded size, repeats a request the
    receiver did not get to see (a refused connection, a reset, no endpoint, a
    timeout, 408, 429, 502, 503, 504) with a growing wait, cuts a request the
    receiver refused in two until one record is left, and counts the records it
    could not send, by reason (`queue_full`, `refused`, `too_large`, `shutdown`),
    in the metric `krateo.audit.queue.not_sent` and in `Queue.NotSent()`.
    The answer of the receiver is read by the OTLP rules: a network fault and an answer
    that says to try again are repeated without a limit; every other answer is final and cuts the
    request in two; an answer that says a request was partly accepted is never repeated or cut (the
    records it names are counted as refused); an error that says nothing about the receiver is
    repeated for `WithQueueUnknownLimit` (5 minutes), then cut in two. The wait for room ends with the
    context of the caller. `Queue` holds its records in memory only. A gap record that is
    not sent gives its numbers back, and at shutdown one line per reason names what no gap record
    has reported; `Queue.NotSentBy(reason)` counts for one reason.
  - **A record of what could not be sent.** The action `audit.gap` (writers
    request, gateway, action and controller; outcome `failure`; no person, no
    verb and no request keys): `krateo.audit.gap.count`, `first_unix_nano`,
    `last_unix_nano` and `reason`. A record says how many records could not be
    sent, since when and why. `audit.GapEvent` makes it; the queue hands a `Gap`
    to the function given with `WithQueueGapReporter`.
  - **One record for several items.** `krateo.audit.items` (2 or more), only when
    the outcome says that nothing was executed (`denied`, or the denial reason
    `dry_run_not_executed`); `Check` reports it as unexpected on any other record.
  - **Three marks.** `user_agent_cut` (the user agent was cut at 1,024 bytes and
    ends with `...TRUNCATED`); `source_ips` for the gateway writer
    (`Event.SourceIPsOmitted`: the chain of forwarded addresses was left
    out of the record: the key holds the last hop alone or is absent, and the
    mark says the rest is missing, which `Check` answers with `incomplete`); and
    `dry_run` for the request writer (`Event.DryRunUnknown`: it is not known
    whether the write was a dry run, so `krateo.audit.dry_run` is left out).
    The two markers of the gateway and the request writer are raised only when
    the Event says so; a record that simply lacks the key is still missing it.
  - **A name.** `krateo.audit.content_sha256` is called a content fingerprint in
    the texts.
  - **Older records stay valid.** The rules above judge a record only if it shows
    that its writer knows v0.34.0: it carries one of the new keys or markers (the
    condition `v34_signal`), as v33_signal does for v0.33.0. A record of v0.33.0 is
    never judged by them: `krateo.audit.object_ref.scope` is no signal, a v0.33.0
    writer writes it on any record. `Emit` always writes the key or the marker, and
    `audit.CheckStrict` judges every record as if it showed both signals.
- **2026-12-24**: v0.33.0 (in preparation, not tagged). Everything is additive.
  - **Keys for changes to role bindings and roles.** The request writer and
    the controller writer can now say who got a right and what a role allows:
    `krateo.audit.access.recipients` and `recipients_count` (the recipients
    after the change, or as asked for), `recipients_before` and its count (the
    old object), `basis` (`result`, `requested` or `cached`: where the values
    come from), `rules_added`, `rules_removed`, their counts and
    `rule_names_changed` (what a role gained and lost, as a difference), and
    `krateo.audit.access.role_kind` and `role_name` on the writes of role
    bindings (until now only on `campaign.decide`). `Emit` makes every list the
    same way for every writer: repeats removed, sorted, cut (50 recipients, 200
    permissions) and counted. An entry that does not fit the list's format
    (`access_recipient`, `access_permission`) is left out, counted, and the
    record names the new marker `access_list_entry`: one odd entry never removes
    the list. A record that was valid before stays valid: `Check` requires the new
    keys of a write to a role binding or a role only of a record that shows it knows
    v0.33.0 (it carries one of the new keys or markers; the condition `v33_signal`),
    and `Emit` always writes the key or the marker. `audit.CheckStrict` and `audit.CheckRecordStrict`, which
    `audittest`'s `AssertConformant`, `AssertRemovalDetected` and `AssertEnumsDetected` use, judge every record as if it showed the signal;
    `Check` and `CheckRecord` keep judging a stored record as before. The text of an entry that is left out appears
    nowhere. A binding for one person names the person as
    `krateo.audit.affected_user.name`.
  - **How many records in one request.** `audit.ExportMaxBatch` (64) is the
    most records a writer sends in one request: set it with
    `sdklog.WithExportMaxBatchSize(audit.ExportMaxBatch)`. The collectors take
    at most 8 MiB (`audit.ExportMaxRequestBytes`) per request; the Go SDK limits a request by
    the number of records only (default 512). A record with every list full is
    about 121 kB as JSON, so 512 of them are about 52 MB and 64 about 7.7 MB.
    `internal/otlpwire`'s `TestExportMaxBatch_FullRecordsFitTheLimit` computes the size
    from the real encoding (protobuf and OTLP/JSON) of the longest records the size
    limits allow, so a limit that is raised later turns it red.
  - **Every value has a size limit.** A string value is at most
    `audit.MaxValueBytes` (4,096) bytes; a longer one is cut at a character boundary
    and the record names the new marker `value_length` (a text that is still there but cut). The rule is one rule at the
    end of `Emit`, over every key, and it also covers the body. An entry of the four
    access lists is at most `audit.MaxAccessEntryBytes` (512) bytes and a list at
    most `audit.MaxAccessListBytes` (32,768) bytes in all: an entry that is too
    long is left out, counted and named `access_list_entry` (never cut), and a list
    stops at the first entry that no longer fits or at its number of entries, the record
    names `value_left_out` and the count says how many there are. Any other list of
    strings has the same two limits per entry and per list, and is marked
    `value_left_out`. The writers cut at the same place by using the
    constants. `krateo.request.source_ips` has its own limit
    (`audit.MaxSourceIPs`, 32 entries, and `MaxSourceIPsBytes`, 2,048 bytes): a long
    list keeps its last 32 entries (fewer when 2,048 bytes are reached first), in order, the
    last one always; an entry above 512 bytes is cut and keeps its place; both are named by
    the new marker `source_ips_cut` (the marker `source_ips` keeps its meaning, the
    addresses are not known). Every other list of strings has a general limit
    (`MaxListEntries`, 50, and `MaxListBytes`, 8,192): the first entries are kept, an
    entry above 512 bytes is left out (never cut), and the record names `value_left_out`; a test
    goes over every list key of the schema.
    In a list every entry counts as its text plus 6 bytes (`audit.MaxAccessListBytes`,
    `MaxSourceIPsBytes`, `MaxListBytes` are counted so). The 4,096-byte rule covers every
    text the caller can set, names and the record's body included. A name that was
    cut (a person, an object, a host, a group) is a name that is not complete, so the
    record names the new marker `name_cut`, not `value_length`.
    A record is at most `audit.MaxRecordBytes` (120,000), checked at the end of `Emit`.
    If the values are still too large together, it cuts in this order: free text
    (a string of a key that is not protected, the largest first, to 1,024 bytes), then
    the lists that are not access lists, then the four access lists (the last entries
    go, one stays and the count says how many there are). The actor, the action, the
    verb, the object, the outcome and the person are never cut by it. `Check` reports
    a value above the limits (`too-long`) only on a record that shows v0.33.0; a
    record stored before stays valid.
    The groups of a person (`user.roles`, `krateo.audit.impersonated_user.roles`) have
    `audit.MaxRolesBytes` (32,768) bytes in all and no limit of 50 entries; an entry
    above 512 bytes is cut and the record names `name_cut`. When the list does not fit,
    the groups the record names as the basis of an access (the groups among the
    recipients of a role binding, the group of a membership) come first, the record
    names `roles_cut`, and `krateo.audit.user.roles_count`
    (`krateo.audit.impersonated_user.roles_count`) gives the number of groups; it is
    written only when the list is shorter than it was. If the count is larger than the
    list, the list is not complete: a group missing from it does not mean that the
    person was not a member. `krateo.audit.delegation` has `audit.MaxDelegationEntries`
    (64) entries and `audit.MaxDelegationBytes` (16,384) bytes; an entry above 512 bytes
    is cut (`name_cut`), and a chain that does not fit keeps its first entries and its
    last one (`value_left_out`). A value of a format that is compared as a whole or
    checked by its form (a claim, a hash, an id, a time; `audit.Formats` says which)
    is never cut: above its limit (`audit.StringLimit`, 8,192 bytes for a claim, 4,096
    for the others) the key is not written, the record names `value_left_out` and
    `krateo.audit.left_out_bytes` has the length. The values that say who acted, for
    whom, what, on which object or target and with which result are protected: each
    has a limit of its own (a name 4,096 bytes, any other value
    `audit.MaxProtectedValueBytes`, 256), and together with the claims they stay below
    `audit.MaxProtectedBytes` (100,000); a test over the schema proves the sum. So the
    record is at most `audit.MaxRecordBytes` for every combination of values. What was
    cut is named: `value_length` and `source_ips_cut` mean details shortened (a text is
    still there); `name_cut`, `access_list_entry`, `value_left_out` and `roles_cut` mean
    that something is missing.
  - **Where the object lives.** `krateo.audit.object_ref.scope` (`cluster` or
    `namespaced`; request, controller and action writers). Absent means not
    known, with no marker. `Emit` writes `namespaced` itself when the event has
    a namespace and a Kubernetes target (not for the core `namespaces`
    resource); only the writer says `cluster`, from the API server's discovery,
    never from an empty namespace. `cluster` together with a namespace is a
    contradiction, except for the core `namespaces`: `Emit` leaves the scope out
    and `Check` reports it (condition `object_scope_contradicts`). Readers: a
    missing namespace is a gap unless the scope is `cluster`.
  - **The second factor and the approval step.** `krateo.audit.authentication.methods`
    is also written on `call`, `call.dryRun`, `restaction` and
    `restaction.dryRun`, with the new marker `authentication_methods` for a claim
    that cannot be read; `authentication.time` and `authentication.step_up` say
    when and how the person last signed in; `krateo.audit.approval.state` says
    whether the platform has an approval step for the action. None of them is
    written on a delegated token.
  - **session_ended on restaction.dryRun.** `session_ended` is now also allowed
    on `restaction.dryRun`: a dry run resolves the caller's credential where a
    real call does, so an ended sign-in is refused and recorded there too.
    v0.31.0 left it out.
  - **A combination a writer should not write is counted.** A writer that is
    not strict (request, gateway, action, controller) writes what it is given;
    until now only `Check` said when a record broke a rule, and only where it
    was run. `Emit` now counts such a record under
    `krateo.audit.records.not_allowed`, by `kind` (`reason_off_action` for a
    denial reason on an action that may not carry it, `unexpected_key` for any
    other key outside its condition, with the `key`), `action` and `reason`.
    The labels come from fixed lists, anything else is `other`, and no value
    of the record is ever a label. One log line per combination and process,
    at most 256. The record is unchanged and always written. It is on by
    default; `WithoutNotAllowedReport()` switches it off. The strict writers
    refuse such a record in `EmitChecked` and are not counted. The count and
    `Check` agree: it counts a key exactly when `Check` reports it unexpected.
- **2026-12-24**: v0.32.0, the identity provider's records (writer
  `identity_provider`) and the link to authn's. Everything is additive.
  - **One sign-in, two records.** New key
    `krateo.audit.identity_provider.session_sha256` (format `sha256_hex`): the
    hash of the provider's session id, never the id, formed by
    `audit.IdentityProviderSessionHash` so that both writers do it the same way
    (test vector: `IdentityProviderSessionHash("example-session-id")` is
    `647036fec4233804e508628db8108f47e818508b2de6b459f56114dccc262c9a`). The
    hash of no input is refused, and the helper returns "" for no session id.
    It is allowed on the identity_provider writer's `idp.signin`, `idp.signout`
    and `idp.account.*`, and on the request writer's `authn.login.oidc` and
    `authn.stepup.oidc` (a verified ID token: `authn.login.oauth` has none and
    `authn.logout` has no value). `krateo.audit.identity_provider.client_id` is
    now also the request writer's, on `authn.login.oidc`, `authn.login.oauth`
    and `authn.stepup.oidc` (before, it was not for the request writer: a
    behaviour change). Both keys are optional, never marked and refused on every
    other action; Emit leaves them out there, Check reports them unexpected, and
    the SQL form counts them. New conditions `idp_link_actions`,
    `idp_session_link_actions`, `idp_session_actions` and
    `idp_session_hash_null`; new helpers `SignInLinkActions`,
    `SignInSessionActions` and `IdentityProviderSessionActions`; new Event field
    `IdentityProvider.SessionSHA256`. A view that hides a provider's record for
    a sign-in authn also recorded matches on the hash AND the same client id
    within a window of time, never on the hash alone.
  - **Three new actions of the identity_provider writer**, all account actions
    (affected user required on a success, time of the event, `session_sha256`
    and `client_id` optional); the writer's closed list now has sixteen actions.
    `idp.account.provider_linked` and `idp.account.provider_unlinked`: an outside
    identity provider was linked to an account, or unlinked from it.
    `krateo.audit.identity_provider.broker` (the outside provider's alias) is
    required on a success of both (new condition
    `idp_provider_link_succeeded`) and its description covers both uses; a
    failure takes an error code and needs no broker. `idp.account.created`: an
    account came into being through a sign-in or by self-registration; `broker`
    is optional on it and set only when it came through an outside provider. An
    administrator's creation of an account is `idp.admin.create`, not this
    action. The person's name or id at the outside provider is never written:
    there is no key for it.
- **2026-12-23**: v0.32.0, what a `campaign.decide` record says (controller
  writer; no released program writes it yet, so the keys are required at once,
  an exception for this action only; no other action is loosened or
  tightened). Four keys: `krateo.audit.access.role_kind` (`ClusterRole` or
  `Role`), `krateo.audit.access.role_name` (format `k8s_name_segment`, a
  ClusterRole's name may contain colons) and `krateo.audit.review.campaign`
  (format `k8s_object_name`), all three required on every decision and
  refused elsewhere; and `krateo.audit.review.decided_at` (format `rfc3339`),
  required with decided_by `person` (the API server's creation time of the
  AccessReviewDecision), refused with `deadline` and refused with
  `person_unattested` (there the only time is one the client wrote itself,
  claimed and not proven; no separate key carries it). New
  conditions `review_decided_by_person` and `review_decided_by_no_person`. Docs: the verb is `update`; the comment is
  deliberately not a field; `deadline` with `keep` is a valid record.
- **2026-12-23**: v0.32.0, authn's lookup refusal: the denial reason
  `username_lookup_not_allowed` (request writer, bound to
  `authn.username.lookup`, the caller's mapping does not allow the lookup), and
  `username_check_not_allowed` is now refused on `authn.username.lookup`
  (`bound_reason_off_action`; v0.31.0 had no record that used it there).
- **2026-12-23**: v0.32.0, session recordings kept in pieces (branch
  `feat/pam-recording-pieces`, based on v0.31.0). Everything is additive: a record valid before stays
  valid with the same result, except a pam.replay, which nothing writes yet
  (coverage.md: not audited): its new keys are required at once.
  - Three keys of the pam writer, on the close record of a recorded stream:
    `krateo.audit.content.pieces` (int, at least 1; its presence says the
    recording is kept in pieces), `krateo.audit.content.head_sha256` (hash of
    the last stored piece; with `pieces`, never with `content.sha256`; marker
    `content_head_hash`) and `krateo.audit.content.capture_reason`
    (`recording_failed`, `protocol`, `not_started`; required with `partial`,
    optional with `failed`, unexpected otherwise).
  - `krateo.audit.content.capture` gains `partial` (`audit.ContentCapturePartial`):
    pieces were stored, the end piece was not. A partial capture counts as
    stored: it needs `object_key`, `pieces`, `head_sha256` and a reason.
  - New conditions `pam_capture_partial`, `pam_capture_reasoned`,
    `pam_in_pieces`, `pam_whole_stored`; `pam_capture_stored` now includes
    `partial`, and `content.sha256` is required only on a whole recording.
  - `content.bytes.stdin` is "as counted" (text only). `Event.Content` gains
    `Pieces`, `HeadSHA256` and `CaptureReason`.
  - For a recording in pieces `content.object_key` is the prefix
    `sessions/yyyy/mm/dd/<uuid>/` (new pattern branch of `pam_object_key`); on a
    close record the prefix form exactly when `pieces` is present
    (`pam_key_contradicts_pieces`), and the extension rule holds for the
    one-object form only. `capture_reason` `not_started` only with `failed`
    (`pam_not_started_partial`); a `head_sha256` of 64 zeros or of no input is
    refused (`pam_null_head`).
  - `krateo.audit.time_source` (`stored`, `observed`, `unknown`; constants
    `audit.TimeSource*`; the controller writer's only), required on
    `grant.request`, `.approve`, `.deny`, `.revoke` and `.expire`
    (`audit.GrantStepActions`, condition `grant_step`), optional on its other
    actions. `Event.TimeSource`: with stored or observed `Event.Time` is the
    record's Timestamp; with unknown the record has no Timestamp, only the
    observed time. `EmitChecked` returns `ErrTimeSourceNeedsTime` (stored or
    observed, no time) and `ErrTimeSourceUnknownHasTime`, and writes nothing.
  - `krateo.audit.grant.scope_name` (`dns_label`, marker `grant_scope_name`,
    `Event.GrantScopeName`): the released right's name, required on the five
    grant actions, the controller's only.
  - The five steps of a grant: actions `grant.request`, `.approve`, `.deny`,
    `.revoke`, `.expire` (`audit.ActionGrant*`, `audit.GrantActions()`), the
    controller writer's. New keys `krateo.audit.acted_by.name` and `.source`
    (`admission`, `object_status`; the source required with the name),
    `krateo.audit.grant.scope` (`view`, `change`), `.target_namespace` (only
    with a scope), `.not_before` and `.expires_at` (both or neither; required on
    an approval whose time source is stored; refused on request and deny),
    `.justification_given`. The Grant is the object (api group
    `breakglass.krateo.io`, resource `grants`, name and uid required);
    `affected_user.name` and `record_phase` (`result`) are required, the actor is
    class controller, and `request_id` is `audit.GrantRequestID(uid)`, which Emit
    sets. New conditions `grant_expire`, `grant_person_step`, `acted_by_named`,
    `grant_times_allowed`, `grant_times_required`, `grant_times_unpaired`,
    `grant_target_without_scope`, `grant_object_mismatch`,
    `grant_request_id_mismatch`, `grant_phase_mismatch`; `person_named` and
    `review_actor_mismatch` also cover the grant steps. `Event` gains
    `ActedByName`, `ActedBySource`, `GrantScope`, `GrantTargetNamespace`,
    `GrantNotBefore`, `GrantExpiresAt` and `GrantJustificationGiven`.
  - The replay: a new action `pam.replay.list` (phase request, verb list,
    method GET; no session, no key, no filter; a path with a UUID is refused);
    denial reasons `replay_not_allowed` (`pam.replay`, `pam.replay.list`) and
    `replay_own_session` (`pam.replay` only; names the session, no key);
    `krateo.audit.content.check` (`ok`, `unconfirmed`, `incomplete` with a
    success; `mismatch`, `broken`, `not_found`, `unavailable` with a failure;
    absent on a refusal), where `ok` means the chain holds and matches the three
    values the caller gave from the closing record, `unconfirmed` that it holds
    and the caller gave fewer, `mismatch` that it holds and they do not match;
    `krateo.audit.content.given_head_sha256` (the last hash the caller gave,
    required with `ok` and `mismatch`, refused otherwise, never marked);
    `pam_check_given` (a pam.replay whose check is `ok` or `mismatch`) and
    `pam_null_given_head` (the given hash is 64 zeros or the hash of no input)
    and `pam_pieces_allowed` (`content.pieces` on a recording's close record
    and on a pam.replay that was served or failed, not on a refusal or a
    listing; on a served replay it is present exactly when the object key is
    the prefix form, on a failed one it may be there and never must)
    join the pam conditions, so the schema now evaluates
    the forty-three conditions of pam;
    `krateo.audit.affected_user.name` valid for the pam writer on a pam.replay
    that succeeded (required) or failed (optional); the session id also on a
    failed replay and on `replay_own_session`; the status code is no longer
    required on a pam.replay. New conditions `pam_replay_answered`,
    `pam_replay_person`, `pam_replay_own_session`,
    `pam_check_contradicts_outcome`, `pam_status_expected`. `Event.Content`
    gains `Check`.
  - `krateo.audit.pam.grant_id` is no longer required on a `pam.replay` or a
    `pam.replay.list`, and an answered one is not marked incomplete for it:
    whoever replays comes with a token of its own audience and a group, never
    with a grant (new condition `pam_authorised_by_grant`; pam.request and pam.stream
    still need it). A `pam.replay` may still carry a grant, as every version
    allowed; a `pam.replay.list` (new in this version) never does, and Check
    reports it unexpected (new condition `pam_replay_listing`).
  - The command line stays out of every record; a test emits an exec whose
    command appears in the request URI and the path and finds it nowhere.
- **2026-12-23**: v0.31.0. Everything is additive:
  every record valid in v0.30.0 stays valid with the same result.
  - **A person ends their own access.** `authn.logout` (request writer,
    `audit.ActionAuthnLogout`, `audit.LogoutActions()`; not one of
    `audit.SessionActions()`, which all name an affected person). The actor is
    the person: class human unless the logout was refused (new condition
    `logout_actor_not_human`). `krateo.audit.affected_user.*`,
    `krateo.audit.session.signin_blocked` and `krateo.audit.asserted.cause_ref.*`
    are refused. A success requires `krateo.audit.session.credentials_removed`
    and `krateo.audit.session.issued_before_time_unix_nano` (required on this
    action, optional on `authn.session.end`), and writes `krateo.audit.no_change`
    when nothing was left; a failure (503) may say what went and what is left;
    a refusal carries `subject_not_a_person` or `session_ended`
    (`audit.ReasonActions`), not `session_end_not_allowed`. The conditions
    `session_end`, `session_end_counted` and `session_end_failed` now hold for
    both actions; `session_removal_succeeded` and `logout_succeeded` are new.
  - **Which platform names belong to an identity.** `authn.username.lookup`
    (request writer, `audit.ActionAuthnUsernameLookup`), modelled on
    `authn.username.check`. New keys `krateo.audit.lookup.identity_claim`
    (format identity_claim, required with the outcome success) and
    `krateo.audit.lookup.names_found` (int, 0 or more, required with the
    outcome success). `krateo.audit.affected_user.claim` may also be written on
    it, only with the outcome success and `names_found` of at least 1
    (condition `affected_claim_allowed`). Event fields `LookupIdentityClaim`
    and `LookupNamesFound`.
    The claim key sits under `krateo.audit.lookup.`, not `krateo.audit.asserted.`, because an asserted key is never an identity.
  - **session_ended on snowplow's calls.** `session_ended` is now also allowed
    on `call`, `call.dryRun`, `export`, `debug.shadowParity`, `restaction` and
    `authn.logout`, never on `restaction.dryRun`: the token was issued before
    the moment the person's sign-in was ended. A token that is unreadable,
    without an issue time, or no credential at all stays
    `session_credential_missing`.
  - **Tests and texts.** An unknown comparison source is left out and reported
    missing. The condition `group_known` does not hold for `group.read`
    (v0.30.0 behaviour, now written down): a refusal of a read says nothing of
    the group or the person, so neither is required of it; for the five other
    group actions it is as before.

- **2026-12-23**: v0.30.0. Everything is additive:
  every record valid in v0.29.0 stays valid with the same result (the
  compatibility corpus draws no key and no action of this release).
  - **A refused read of a group.** `group.read` (action writer,
    `audit.ActionGroupRead`, the sixth of `audit.GroupActions()`): only a
    refused read is recorded, one `result`, outcome `denied` (Check reports any
    other outcome), with a denial reason of the group changes; the group is
    named when known, and a listing names none and is not marked. A successful
    read is not recorded, on purpose.
  - **A write delegated to a RESTAction.** The controller writer may now write
    `krateo.restaction.namespace` and `krateo.restaction.name` (`Event.RESTActionNamespace`,
    `RESTActionName`). With the name present (the new condition
    `restaction_called`) `krateo.audit.verb` is not required and Emit does not
    mark it; `server.address` is snowplow's; the outcome is failure as soon as
    snowplow lists one failed stage. A record without the name is as before.
  - **The nightly comparison.** `audit.compare` (action writer,
    `audit.ActionAuditCompare`), one record per realm and source every night:
    `krateo.audit.compare.day` (new format `iso_day`), `.final`, `.source`
    (`user_events` or `admin_events`) and the realm
    (`krateo.audit.identity_provider.realm`, now also the action writer's on
    this action) always; seven counts (`at_source`, `in_trail`, `fetched_again`,
    `still_missing`, `only_in_trail`, `refused`, `unknown_type`) when the stream
    could be compared, with outcome success; or `.not_comparable_reason`
    (`events_off`, `type_not_enabled`, `retention_too_short`,
    `source_unreachable`), outcome failure and none of the counts (new
    condition `compare_comparable`); a reason the library does not know is written nowhere, and neither are the counts. Closed words and numbers only. The
    retention class is decided where records are stored.
  - **An access review decision.** `campaign.decide` (controller writer) with
    `krateo.audit.review.decision` (keep or revoke) and
    `krateo.audit.review.decided_by` (person, deadline or person_unattested),
    both required there; decided_by person requires the actor class human,
    the other two controller (new conditions `campaign_decide` and
    `review_actor_mismatch`). The one subject of the grant is named by
    `krateo.audit.review.subject_kind` (User, Group, ServiceAccount),
    `.subject_name` and `.subject_namespace` (ServiceAccount only);
    `krateo.audit.affected_user.name` is required for a User and unexpected
    for the others (new conditions `review_subject_service_account`,
    `person_named` and `review_person_unexpected`).
  - **Marking a namespace.** `access.mark.set` and `access.mark.remove`
    (controller writer): `krateo.audit.affected_user.name` is required on both
    (new condition `access_mark`); no new key.
  - **Corrected texts.** `helm.uninstall` is the deletion of a release's
    objects, by helm or by the controller before it. docs/usage.md says that a
    repeated 409 is counted, not recorded.
  - **A stated gap.** docs/coverage.md names that a generated controller's
    record carries no `krateo.audit.preview`, and the way round.
- **2026-12-23**: v0.29.0. Everything is additive:
  every record valid in v0.28.0 stays valid with the same result (the
  compatibility corpus draws no key and no action of this release).
  - **Ending a sign-in (authn#260).** Two actions of the request writer,
    `authn.session.end` and `authn.session.unblock` (`audit.SessionActions()`).
    The actor is the service that called authn; the person is
    `krateo.audit.affected_user.name`, now allowed on these actions (the new
    condition `affected_user_named`) and required with outcome success only; on a denied or failed record it is optional, written when known, never a placeholder (new condition `session_succeeded`).
    New keys: `krateo.audit.affected_user.claim` (format `identity_claim`,
    required on an end with success when `credentials_removed` is at least 1),
    `krateo.audit.session.signin_blocked` (bool, required on an end with
    success, `true` and `false` both written), `credentials_removed` (0 or
    more, required on an end with success, allowed with failure for a partial
    removal), `credentials_remaining` (1 or more, failure only),
    `issued_before_time_unix_nano` (an end only), and the seven
    `krateo.audit.asserted.cause_ref.*` keys, the caller's unverified statement
    of what caused the call, never read as `cause_ref`. `krateo.audit.no_change`
    is also allowed on an unblock with success (nothing was blocked). New
    conditions: `session_action`, `session_end`, `session_end_succeeded`,
    `session_end_counted`, `session_end_failed`, `session_claim_required`,
    `affected_user_named`, `bound_reason_off_action`; `no_change_allowed` now
    also holds for the unblock. Event fields: `AffectedUserClaim`,
    `SessionSigninBlocked`, `SessionCredentialsRemoved`,
    `SessionCredentialsRemaining`, `SessionIssuedBefore`, `AssertedCause`.
    An end that removed credentials older than the claim has no claim to write:
    the record is marked `affected_user_claim` (`audit.MarkerAffectedUserClaim`,
    since rc.2), so the gap is `incomplete` and not `missing`.
  - **Denial reasons.** For the request writer: `session_end_not_allowed` (on
    both session actions), `session_ended` (a token or a sign-in under way
    refused because the person's sign-in had been ended: `authn.login.*`, the
    OIDC step-up, `authn.delegate`, `authn.delegate.credential` and both token
    exchanges) and `account_blocked` (the person is blocked on this
    installation: `authn.login.*`, the step-up, `authn.delegate` and
    `authn.delegate.credential`; `account_disabled` stays the identity
    source's). Check reports each on any other action as `unexpected` through
    the new condition `bound_reason_off_action`, which replaces
    `sign_in_reason_off_action` as the key's `not_when` and gives the same
    result on the eight reasons of v0.26.0 (the old condition stays declared).
    For the controller writer: `endpoint_not_allowed`, the target host is not
    on the list of permitted endpoints and nothing was sent. New:
    `audit.SessionReasons()`, `audit.BoundReasons()`, `audit.NoChangeActions()`,
    `audit.ActionAuthnDelegate`.
  - **`error.type` wording.** `validation` no longer says "refused by the
    writer's own check": it is "the request could not be formed (missing or
    invalid input); no rule forbade it and nothing was sent". A rule of ours that
    forbids a call, with nothing sent, is no `error.type`: the record is denied
    and says why in `krateo.audit.denial_reason`. The schema and docs/usage.md
    say so.
  - **`audittest.AssertNothingLeftOut`** (with `audittest.AllowOmitted` and
    `audit.KeysAskedFor`) fails when a field set on an `Event` is not on the
    emitted record, naming the key: Emit leaves a key out when the writer, the
    action or the outcome do not fit it, and an Emitter built without
    `WithWriter` leaves out `error.type` (and marks fewer gaps, writes no
    `dry_run=false` and mints no request id for a phased record), while the keys
    of another declared writer are dropped. A test fails when `Event` gains a
    field the key table does not know. docs/usage.md now says at the top that
    `WithWriter` is needed for those keys.

  - **Corrected.** Since v0.25.0 the texts said that `group.describe` means a group was read. It is the change of a group's description, with an intent and a result, or one denied result. Only the wording changed; no record, key or rule did. Read old `group.describe` records as a change.
- **2026-12-23**: v0.28.0. Everything is additive:
  every record valid in v0.27.0 stays valid with the same result.
  - **`error.type` (`Event.ErrorType`).** Why a change did not complete, one of
    `delegated_refused`, `delegated_failed`, `vendor_refused`, `vendor_failed`,
    `rate_limited` (429), `transport` (the connection never came about, so
    nothing happened), `no_answer` (sent, no answer, so the change may have
    happened), `validation` and `_OTHER` (`audit.ErrorTypes()`; docs/usage.md has
    the table of which class when). Semconv stable, optional. The controller and
    the action writer have the whole list, only with outcome `failure` or
    `unknown` (the new condition `failed_or_unknown`); the pam writer has
    `transport` and `no_answer` only, only with outcome `failure` and only on the
    record of a request (the new condition `request_record_failed`), never on the
    open or close record of a stream. On `success` or `denied` Check reports it as
    `unexpected`, on another writer as `not-for-writer`, off the writer's list as
    `bad-enum`. Emit leaves out a value off the list, any value with another
    outcome and any value on a writer that has none, so Check then says nothing.
    The generator accepts `_OTHER` as a writer's value, and generates the constants
    (`audit.ErrorTypeTransport`, `audit.ErrorTypeOther`).
  - **Documentation only:** `idp.account.setup_link_used` is in practice written
    only with outcome `failure`, because a provider may not store a link that
    worked. No rule changes; success stays allowed.

- **2026-12-23**: v0.27.0. Everything is additive: every record
  valid in v0.26.0 stays valid with the same result, with one exception:
  `authn.username.reserve` and `authn.username.release`, which v0.26.0 accepted
  as unknown actions without the new key, now need
  `krateo.audit.reserved_for.claim` on a success and on a `name_` refusal.
  - **Emit can write the two keys of the reserved names (rc.2).** `Event` has
    `ReservedForClaim` and `NoChange`; rc.1 had the keys in the schema and in
    Check but no field to write them. Emit writes the claim only on the two
    actions and only when it is of format identity_claim, and `no_change` only
    for a success on those actions, then leaves out the status code and the
    object uid. A new test fails when a key some writer may write is
    referenced by no code of the emit path.
  - **`user.id` is required on success (part A).** On the identity_provider
    writer the actor's id is required when the outcome is success, except on
    `idp.account.reset_requested` (no actor), and stays optional on a denied or
    failed attempt; no marker. New condition `idp_actor_required`. The writer's
    population is `identity-lifecycle/audit/idp`. `docs/usage.md` has the
    reader's table of what `EmitChecked` returns.
  - **A new writer, `identity_provider` (part A).** An event an identity provider
    recorded itself and a reader fetched from the provider's own event store
    (`audit.WriterIdentityProvider`, code `I`). Strict (as pam: Emit never writes
    a value the schema refuses for it) and action scoped, with a closed list of
    thirteen `krateo.action` literals, `idp.signin`, `idp.signout`,
    `idp.account.*` (credential_set, credential_removed, reset_requested,
    email_changed, email_verified, profile_changed, setup_link_used) and
    `idp.admin.*` (create, update, delete, action); the list is a new key of a
    writer in the schema (`actions:`), and Check reports any other action as
    bad-enum on `krateo.action`. Outcomes are success, denied (the provider
    refused) and failure (something was tried and did not work); `unknown` is
    refused. No verb, method, status code, trace, delegation, session, object or
    endpoint: those keys are not applicable (a new target mode `none`: the
    record names no target, which is no gap and has no marker), and Emit adds
    neither `no_trace_context` nor a session id.
    - **Time.** `Event.Time` is the time the provider gave the event: required
      for this writer, and the record's Timestamp (the observed time stays the
      time of the call). A zero time (`ErrTimeRequired`) and a time more than
      `MaxTimeSkew` (5 minutes) after the call (`ErrTimeInFuture`) are refused:
      the record is not written and `EmitChecked` returns the error; this is the
      one record Emit does not write. There is no lower limit. A set `Time` on
      any other writer is ignored, the record is written with the time of the
      call, and `EmitChecked` returns `ErrTimeNotForWriter`.
    - **Keys.** New: `krateo.audit.source_event.id` (opaque_id, required: two
      records of one realm with the same id are the same event, and the library
      refuses neither), `source_event.type` (`upper_token`, required),
      `identity_provider.realm` (required), `.actor_realm`, `.client_id`
      (required when an actor is known and its class could not be established),
      `.broker`, `.error_code` (required when the outcome is not success, else
      refused), `.resource_type` and `.resource_path` (required on `idp.admin.*`,
      else refused; a path has no `?`, `#` or line break and at most 1024
      characters), `user.id` (the actor's id), `krateo.audit.credential.type`
      (a closed set, required on the success of a credential action),
      `krateo.audit.changed_fields` (names, sorted, no repeat, at most 32, no
      `=`, `:` or `@`; required on `idp.account.profile_changed`) and
      `krateo.audit.required_actions`. Existing keys the writer also writes:
      `user.name` and `krateo.audit.affected_user.name` (the reader's lookup of
      the id at the time of fetching, never taken from the event; if the account
      is gone only the id remains, with no marker), `krateo.audit.actor_class`
      (markable, four classes, no `unknown`), `krateo.audit.affected_user.uid`
      (required on the success of an account action), `krateo.audit.authentication.methods`
      (on `idp.signin` only: the key's `only_when` moves from the key to the
      request writer, with the same effect for it) and
      `krateo.request.client_address` (one exact address). `idp.account.reset_requested`
      has no actor: `user.name`, `user.id` and `actor_class` are refused there.
      The rule that an affected user is never the actor does not apply to an
      account action of this writer.
    - **Library.** New formats `upper_token`, `error_code`, `realm_name`,
      `resource_path`, `field_name` and `required_action`; the actions are
      `audit.IdentityProviderActions`, `IdentityProviderAccountActions` and
      `IdentityProviderAdminActions`; the standalone marker `refused_value` is
      also this writer's. The differential corpus leaves the new keys out of its
      draws, as for the keys of earlier releases.
  - **`audittest` falsifier (C2).** `AssertRequiredKeysDetected` and
    `AssertRemovalDetected` failed on a correct refused exchange without a caller
    (`subject_token_invalid` or `subject_token_expired` on `token.exchange` and
    `grant.exchange`): removing `krateo.action` also removes the exemption that
    depends on it, so `user.name` was reported as well. A removal still counts as
    detected when the removed key is among the findings; a further finding is
    allowed only for a key whose condition reads the removed key (its `check`
    condition holds differently once the key is gone), otherwise the helper would
    accept any noise.
  - **`krateo.request.source_ips` may hold a network (part C).** From the
    collector `otel-collector-daemonset` 0.1.59 a visitor's address is
    shortened, except for sign-ins, refusals and administrators' actions, so an
    entry may be `203.0.113.0/24` or `2001:db8:1::/48`: the request came from
    somewhere in it, never from which address. The new format
    `ip_address_or_network` (`audit.FormatIPAddressOrNetwork`, with the exported
    validator `ValidFormat`) takes one canonical address or a network in
    canonical form with no host bits set. It is attached to no writer's key: the
    request, gateway and action writers took any text in this key before and
    still do, so no record of v0.26.0 changes its result; the pam writer keeps
    `ip_address`. `krateo.request.client_address` stays ONE exact address: a
    network is refused there.
  - **authn's reserved names (part B).** The actions
    `authn.username.reserve` and `authn.username.release`
    (`audit.ActionAuthnUsernameReserve`, `audit.ActionAuthnUsernameRelease`,
    `audit.UsernameReservationActions`); the denial reasons
    `username_reserve_not_allowed` and `name_in_use` (request writer, bound to
    no action, as the older reasons; `name_in_use`: a release is refused
    because the person has already signed in with that name, so it is in use
    and no longer just reserved; a name held by another account stays
    `name_claimed`). The key `krateo.audit.reserved_for.claim`
    (format `identity_claim`, the form of `krateo.audit.identity.claim`): the
    account the name is reserved for, and on a release the account the release
    was ASKED FOR, not the account that held the name (releasing a name that
    somebody else holds, or one nobody reserved, succeeds and touches nothing).
    The actor is the service. Required on these two actions on success and
    when the denial reason starts with `name_`; optional with
    `username_reserve_not_allowed`, `invalid_request`, `no_mapping` and on a
    failure; refused on any other action. The key `krateo.audit.no_change`
    (bool, only `true`): the action succeeded and nothing was written (the same
    account reserves again, nothing to release); allowed on these two actions
    with outcome success only. With it `http.response.status_code` and
    `krateo.audit.object_ref.uid` are refused; without it, on a success, both
    are expected as on any write. An exception to v0.26.0's rule for sign-ins
    and exchanges: the verb and `http.request.method` on these two actions are
    those of the write of the Secret (create/POST for a reserve, delete/DELETE
    for a release), not the served request's (both routes are POST, and a
    release would look like a create); with `no_change` they say what would
    have been written.

- **2026-12-22**: v0.26.0. Refused sign-ins, class `request`, as agreed with
  the authentication service. Every record valid in v0.25.0 stays valid (the
  corpus of `testdata/v0.25.0`, `TestDifferential_V0250`, and the older ones);
  a record that names none of the new reasons or keys is checked as before.
  - Eight denial reasons of the request writer: `bad_credentials`,
    `unknown_account`, `ambiguous_account`, `code_rejected`,
    `id_token_rejected`, `account_disabled`, `policy_refused`,
    `sign_in_method_not_allowed` (`audit.SignInReasons`; the caller is known
    with the last three). `insufficient_assurance`, which exists already, may
    also be written on `authn.login.*`. They are bound to the eight actions that may
    carry them (`audit.SignInActions`: `authn.login.basic`, `.ldap`, `.oidc`,
    `.oauth`, `.serviceaccount`, `authn.stepup.oidc`, `token.exchange`,
    `grant.exchange`): on any other action, or on a record with no action,
    `Check` reports the reason `unexpected`. No other denial reason is bound
    to an action; `subject_token_invalid` and `subject_token_expired` exist
    already and keep both forms.
  - A refusal with an unknown caller: with `bad_credentials`,
    `unknown_account`, `ambiguous_account`, `code_rejected` and
    `id_token_rejected` (`audit.CallerUnknownReasons`) no one was identified,
    so `user.name`, `user.roles`, `krateo.audit.actor_class`,
    `krateo.audit.on_behalf_of.user.name` and `krateo.audit.delegation` are
    forbidden (`unexpected`), and their absence is no gap: `Check` demands no
    marker and `Emit` writes none (and does not borrow the Emitter's own
    actor). `account_disabled` knows its caller, as usual.
  - `krateo.audit.affected_user.name` and `.uid` are open to the request
    writer, only with `bad_credentials` (the account exists): the account's
    name as stored, never what was typed and never anything derived from it (a
    hash, a length); optional, since an account may have no id. Forbidden with
    every other reason.
  - `krateo.audit.policy_code` (`Event.PolicyCode`, format `policy_code`: 1 to
    63 of `[a-z0-9-]`): required with `policy_refused`, forbidden otherwise.
  - The summary of repeated attempts (`Event.Repeated`, `audit.Repeated`):
    `krateo.audit.repeated.count` (at least 1),
    `krateo.audit.repeated.first_time_unix_nano` and
    `.last_time_unix_nano` (the last not before the first): all three or
    none, on a denied record of the request writer. At least the first attempt
    of a group gets a record of its own. The count is per writer process, so a
    reader adds the summaries of every process to the single records; a crash
    loses the pending count. On a summary the keys of one attempt's request
    are forbidden and their absence is no gap: the source addresses, the
    client address, the user agent, the received time, the method, the URI and
    the path, the session id and the client provenance. A summary names no
    target. `Emit` adds neither `no_trace_context` nor any marker for them.
  - To make this possible `user.name`, `krateo.request.uri`,
    `krateo.request.source_ips`, `http.request.method` and `session.id` are
    conditional for the request writer instead of required outright (the
    conditions `caller_known` and `individual`): on every other record they
    are required and marked as before. `krateo.audit.actor_class` has the
    condition `caller_known` for the request writer.
  - `reserved_group` (authn#258), a denial reason of the request writer for a
    known caller who carries a group whose name the installation has reserved,
    or that is not a full path although the installation requires one. Like
    `system_group` and `platform_group`: not bound to actions, not in
    `audit.SignInReasons`, not in `audit.CallerUnknownReasons`; written on
    `authn.login.*`, `authn.stepup.oidc` and `authn.delegate`.
  - A summary is grouped so that everything it states is true for all its
    attempts: the same action, reason and, if it names the account, the same
    account (`bad_credentials` only); an attempt for another account belongs
    to another summary.
  - `krateo.audit.authentication.methods` (authn#255): a list, each value at
    most once (a repeat is `duplicate`), of `password`, `otp`, `security_key`
    (every WebAuthn credential, not only hardware), `external_idp` (signed in
    through the customer's own identity system: says nothing about a factor)
    and `external_second_factor` (that system also confirmed a second factor
    and ours vouches for it; which one is not known). `external_idp` and
    `external_second_factor` may stand together, and each with `otp` or
    `security_key`. A proven second factor is `otp`, `security_key` or
    `external_second_factor`; `external_idp` or `password` alone is not one.
    Optional (absent means not stated: no gap, no marker; never derived from
    the assurance level); allowed on `authn.login.*` and `authn.stepup.oidc`
    (`audit.MethodsActions`), on a success and on a refusal with a known
    caller (`sign_in_method_not_allowed` carries `password`), forbidden while
    the caller is unknown and on a summary. A service account's login leaves
    it out. The values are the pattern of the format `authentication_method`:
    a further value is one edit there.
  - These records carry no object, only the path, as `token.exchange` does;
    that is how the writers write them, not a rule `Check` enforces.
  - Examples: `examples/refused-sign-ins/*.json` (a wrong password, an unknown
    account, a rejected ID token, a disabled account, a policy refusal, a
    summary, an administrator with password and otp, a sign-in through the
    customer's identity system with its second factor) as OTLP export requests naming the scope
    `github.com/krateo-platformops/authn/audit` (writer class `request`).
  - The rule that the last time is not before the first is checked by hand in
    `Check` and has no SQL form (as `less_than`).
  - After authn's trial of the first release candidate:
    - An exchange refused for its subject token knows nobody. With
      `subject_token_invalid` or `subject_token_expired` on `token.exchange`
      or `grant.exchange` (`audit.CallerOptionalReasons`,
      `audit.CallerOptionalActions`, the condition `caller_optional`),
      `user.name`, `user.roles` and `krateo.audit.actor_class` may be absent
      with no marker, and may be present: every record valid in v0.25.0 stays
      valid. `Emit` writes no marker there and does not borrow the Emitter's
      own actor when the event names no one. On every other action (`authn.delegate`
      for one) a missing name is a gap and needs the marker, as before. The
      two reasons are NOT in `audit.CallerUnknownReasons`: a present name would
      then be `unexpected`. To say "required unless optional" the request
      writer's `user.name` and `krateo.audit.actor_class` are demanded under
      the new condition `caller_required` (`caller_known` and not
      `caller_optional`); `caller_known` stays the condition a name may be
      written under. Both conditions have an SQL form.
    - `policy_refused` may also be written on `authn.delegate.credential`
      (`audit.ActionAuthnDelegateCredential`), with its `policy_code` and a
      known caller, and none of the other seven sign-in reasons may. A reason
      has its own set of actions (`audit.ReasonActions`); `audit.SignInActions`
      is the set of the other seven.
    - Text only: `http.request.method` and `krateo.audit.verb` say that for a
      record with no request to another authority (a sign-in, a credential
      exchange) they are the method of the request the writer served, the verb
      in lower case.
    - `audit.AuthenticationMethodPassword`, `...OTP`, `...SecurityKey`,
      `...ExternalIDP` and `...ExternalSecondFactor`, and
      `audit.AuthenticationMethods()` returning all five; a test holds that
      they are exactly the values the pattern of the format accepts.

- **2026-12-22**: v0.25.0. Group management for the action writer, and the
  two phases of a change. Every record valid in v0.24.0 stays valid (the
  corpus of `testdata/v0.24.0`, `TestDifferential_V0240`); the changes in
  what an Emitter writes are listed last.
  - **Before the group service is switched on:** Install the portal version that reads the action scope before the group service is switched on; an older one doesn't show its changes on the Audit page. The records are written
    under the instrumentation scope
    `github.com/krateo-platformops/identity-lifecycle/audit/action`, the
    action writer's; a reader that selects records by scope must include it.
  - Actions of the action writer (`audit.GroupActions`): `group.create`,
    `group.describe`, `group.delete` (new, `ActionGroupCreate`,
    `ActionGroupDescribe`, `ActionGroupDelete`), and `membership.join` and
    `membership.leave` (the controller's, now also the action writer's). The
    actor is a person, an agent or a service, as `actor_class` says; its
    rules are unchanged. A new population (scope) for the group service,
    writer `action`.
  - `krateo.audit.record_phase` gains `intent` (written before the change,
    with no outcome) and `result` (after it, with the outcome). Required for
    the five actions of the action writer, whose set is `intent`, `result`.
    The controller writer's phase is optional on any action (`intent`,
    `result`), so a record without one stays valid and a controller that
    writes the two phases, its retention deletes included, can. The schema
    names no controller retention action; the phases are not tied to one.
    pam's phases (`request`, `open`, `close`) are unchanged.
  - `krateo.audit.request_id` is also the action and controller writers',
    required when the record carries a phase, the same on both records of a
    change. `audit.NewRequestID` mints it; `Emit` mints one for an Event that
    has a phase and no id (action and controller writers). Never taken from
    a client.
  - New outcome `unknown` (`OutcomeUnknown`): the call was sent and no answer
    came. On a result only. Rules, one condition (`outcome_phase_conflict`),
    reported `unexpected` on `krateo.audit.outcome`: an intent with an
    outcome, `unknown` on a record that is not a result, `unknown` on any
    writer that has no results (request, gateway, pam). A result with no
    outcome is `missing`, as before. The v0.3 `outcome` accepts the value and
    `Emit` never writes it.
  - `krateo.audit.affected_user.uid` (`Event.AffectedUserUID`): the identity
    provider's unchanging id of the person, identity data, format
    `printable_text`, only on `membership.join` and `membership.leave`.
    Required for the action writer except on a refusal before the person is
    known (`not_administrator`, `human_required`, `group_names_not_full`,
    `step_up_required`, `origin_not_allowed`, and `group_protected`:
    `audit.ReasonsExcusingPerson`), where it is optional and written when
    known; the group stays required on `group_protected`
    (`audit.ReasonsExcusingGroup` is the five without it). Optional for the
    controller writer, with the marker `affected_user_uid` on
    `membership.leave` only (the controller's only marker). `affected_user.name` stays optional.
  - The person acting on their own membership: `affected_user.name` may equal
    `user.name` on `membership.join` and `membership.leave`. The rule
    (`affected-user-is-actor`) stays for every other action and writer.
  - `krateo.audit.membership.group` on all five actions, required for the
    action writer except on the five refusals above; the controller writer's
    stays optional and on join and leave only. The group is a full path.
  - `krateo.audit.group.member_count` (`Event.GroupMemberCount`, an int, at
    least 0): the number of people in a group being deleted, on both
    `group.delete` records; required on the intent and on a result that is not
    denied, optional on a refusal (written when known).
  - Denial reasons of the action writer: `group_protected`, `group_declared`,
    `group_in_use`, `group_too_large` (more people than one step can delete),
    `group_changed`, `group_names_not_full`,
    `not_administrator`, `human_required`, `step_up_required`,
    `origin_not_allowed`. `step_up_required` already was the request writer's
    value, with another cause; the others are new. A refusal is one record:
    phase `result`, outcome `denied`, no intent.
  - A group's deletion: the `group.delete` intent with the count, one
    `membership.leave` intent per person, all with one request id, then one
    `group.delete` result that settles them all.
  - `audit.RecordKey(requestID, phase, action, uid)`, `Event.RecordKey` and
    `audit.RecordKeyOf`: the key of one record of a change, to match an
    exporter's acknowledgement and to recognise a record delivered twice. Each
    part is length-prefixed, so no two records of a change share a key.
  - Examples for readers: `examples/group-records/*.json` (a pair, a lone
    intent, an unknown, a refusal, a deletion with three people, a self-join),
    as OTLP export requests that name the scope
    `github.com/krateo-platformops/identity-lifecycle/audit/action` (writer
    class `action`); `TestGroupExamplesConform` checks it in every file.
  - Changed output of an Emitter: a controller's `membership.leave`
    with no `AffectedUserUID` is now marked `affected_user_uid` (the record
    stays valid); a `membership.join` without it is not marked, because the
    controller records the creation of the object and looks the person up
    later. Against v0.24.0 and earlier the differential therefore shows fewer
    changed bytes than a marker on both actions would; for the action and
    controller writers a `RequestID` or `RecordPhase` no longer marks the
    record `writer` (the request and gateway writers' still do).
  - A tightening of the messages, not of validity: the action writer's
    `denial_reason` was `not-for-writer` and is now `bad-enum` for a value
    outside its set.

- **2026-12-22**: v0.24.0. Additive: no content hash changes and
  `schema_version` stays `"1"`; no record that was valid becomes invalid, and
  a record without the new key is byte for byte what v0.23.0 wrote and said
  (the corpus of `testdata/v0.23.0`, run by `TestDifferential_V0230`).
  - `krateo.request.client_address` (`Event.ClientAddress`): the address of
    the client that made the request, as established by a trusted edge in
    front of the writer. A writer sets it only when that edge vouches for it
    (for example a gateway that knows which proxies it trusts) and leaves it
    out otherwise; its absence means "not established" and is no gap: there
    is no condition and no marker. It must never be filled from a header a
    client can write. It is not identity of an account and never a policy key.
    Optional for the request, gateway, action and pam writers; not applicable
    to the controller writer (`Check` reports it `not-for-writer`).
  - `identity: true`, like `krateo.request.source_ips`: an address can be
    personal data. The flag keeps the key out of spans and ordinary log
    lines, puts it on the SQL leak detector's list of keys that may appear
    only in the audit table, and lists it in the identity-bearing keys of the
    schema documentation.
  - A new format, `canonical_ip_address` (`audit.ValidCanonicalIPAddress`):
    an `ip_address` that is also in canonical form (no `::ffff:` mapped
    form, lowercase short IPv6, no leading zeros). The existing
    `ip_address` format and `krateo.request.source_ips` keep their rules, so
    no existing record changes status. `audit.NormalizeClientAddress` is the
    form `Emit` writes.
  - `Emit` normalises (IPv4-mapped IPv6 as plain IPv4, IPv6 in netip's
    short form) and omits a value that is not one bare address, without a
    marker. The strict pam writer follows the same rule (a bad optional value
    is omitted); a record built by hand with a bad value is omitted by its
    omit rule and reported by `EmitChecked`.
  - The description of `krateo.request.source_ips` is clarified, its rules
    are not changed: the last entry is the TCP peer the writer saw, which
    may be a proxy or a load balancer, and the earlier entries are claims;
    the client's address is the new key.

- **2026-12-21**: v0.23.0. Additive: no content hash changes and
  `schema_version` stays `"1"`; no record that was valid becomes invalid
  except a pam denial that names a grant it cannot have named (below).
  - pam: `krateo.audit.pam.grant_id` is the grant the verified token names.
    On an answered record that grant authorised the call; on a denied record
    it is the grant the token named, which may be unapproved, revoked or
    missing. The pam writer's entry covers denied records (optional there; it
    stays required on an answered one).
  - A rule for it, in the schema's own mechanism (`not_when`, the new
    condition `grant_unread`): the key is unexpected on a denial whose reason
    is `grant_claim_invalid`, `audience_missing` or `audience_mismatch`, where
    the refusal came before the token named a grant. It is unconstrained on
    `delegation_refused` and `subject_invalid`. Emit omits it there, as for any
    other key a rule refuses; the SQL form of the condition is generated from
    the same list (`audit.GrantUnreadReasons`). This is a tightening: a pam
    writer that wrote a grant on one of those three denials now has the key
    refused by `Check`.
  - `krateo.audit.crm.provider` (`Event.CRMProvider`): the CRM system a CRM
    action talked to, as a lowercase provider token chosen by the writer
    (`hubspot`). A closed format (`provider_token`, `^[a-z][a-z0-9-]{0,62}$`),
    not a closed vocabulary, so a new provider needs no schema change. The
    controller writer's, optional, and only on `crm.request_copy`,
    `crm.outcome_update` and `accessrequest.crm_cleanup` (the new condition
    `crm_action`, `audit.ActionCRMRequestCopy`, `ActionCRMOutcomeUpdate`,
    `ActionAccessRequestCRMCleanup`). Emit omits a non-empty value that is not
    a token and marks `crm_provider` (the controller writer's only); an empty
    value is omitted and not marked. Not identity.

- **2026-12-19**: v0.22.0. Additive: no content hash changes and
  `schema_version` stays `"1"`; no other writer's judgement changes, and no
  record of the request, gateway, action or controller writer.
  - pam: the denial reason `path_not_canonical` (the proxy refused a path
    that has an empty segment, a `.` or `..` segment, or a percent-encoded `/`
    or `.`), on `pam.request` and `pam.stream` and not on `pam.replay`, with
    the shape of the other refusals before a stream (denied only; no stream
    id, content, duration or status). It names no object: the proxy refused
    the path before it read anything from it, so `k8s.namespace.name` and
    `object_ref.api_group`, `api_version`, `resource`, `name` and
    `subresource` are `unexpected` on it, and a `pam.stream` refused for it
    needs no subresource. `url.path`, as received, is the evidence. The same
    keys stay allowed on the other three refusals before a stream.
  - `audit.CanonicalPath` and `audit.NonCanonicalPathExpressions`: the one
    definition of a canonical path, used by the path reader and by the live
    SQL. The reader derives nothing from a path that is not canonical, where
    it collapsed `//` before.
  - The schema now evaluates the twenty-six conditions of pam: the
    twenty-four of v0.19.0, `pam_reason_contradicts_path` (a
    `path_not_canonical` denial whose `url.path` is canonical is refused) and
    `pam_path_not_read` (a `path_not_canonical` denial names no object).
    `pam_path_contradicts_record` also refuses an answered record whose
    `url.path` is not canonical, and has one equivalence: a denied record
    that names the subresource `proxy` on a path in the deprecated
    `/api/{version}/proxy/...` form (which RequestInfo reads as verb `proxy`
    with no subresource, and the reader still does) does not contradict it,
    because both forms reach the API server's proxy handler; on a record that
    was not denied it does.
  - A deliberate, narrow exception to the rule that a minor release never makes
    a previously valid record invalid, of the same kind as v0.20.0's. Under
    v0.19.0 the pam reader collapsed an empty segment, took `.` and `..` as
    names, and decoded an encoded `/` or `.`, so an answered pam record whose
    `url.path` had such a part, and named the object the collapsed or decoded
    path gave, was valid. Now an answered pam record whose `url.path` is not
    canonical is not: `Check` reports `url.path` `unexpected`. Nothing else
    about it changes: a path that is canonical, with one trailing slash, a
    prefix or any other escape, is read as before. The exception applies only
    where no released writer has records that fail it: pam is new in v0.19.0
    (tagged 2026-12-19), and its only writer, the agp PAM hop
    (agentgateway-policies#266), is unreleased, so no pam record exists
    outside tests.
  - pam: the strict omit rule of `Emit` runs to a fixed point, in rounds. A
    key that is forbidden only because another key, itself omitted in the same
    emit, is present is judged again against the record as it will be written
    and kept if it is then valid. Under v0.19.0 a refusal reason on an
    answered stream open (forbidden by the outcome) took the stream id with it,
    because both were omitted in one step; now the reason is omitted and
    marked and the stream id stays. A pure cycle (A forbidden only by B, B only
    by A) omits every key of it, the safe direction, and `EmitChecked` errors;
    the schema produces one (a `path_not_canonical` refusal beside a canonical
    `url.path` and a subresource the path does not carry), and a test holds
    it. `Emit` output changes for a strict pam record with several faults, in
    two ways. It keeps a true value that v0.21.0 omitted (a stream id, a
    duration, a path, a subresource). And it can omit a value v0.21.0 kept:
    on 60,000 random strict pam attribute sets, 316 refusal reasons that
    v0.21.0 kept beside an omitted outcome, path or status are omitted now,
    and in every one the reason is forbidden in the record as it is written
    (a test checks that adding an omitted reason back is reported by `Check`),
    so keeping it would have made the output of `EmitChecked` fail `Check`.
    The one exception is a pure cycle, which omits every key of it by design
    (3 of 5,337 omissions of a reason in the test's corpus).
    v0.19.0's only writer, the agp PAM hop (agentgateway-policies#266), is
    unreleased, so no released writer's records change. The golden
    differential below does not change: none of its pam events falls in these
    cases.
  - Compatibility: for the generated corpus of `testdata/v0.19.0/differential.txt`,
    `Check`, `RequiredKeys`, the gap markers and `Emit` are identical to
    v0.19.0's for every record that does not use a new value, key or action,
    and, for the pam writer only, that does not carry a `url.path` that is not
    canonical (the one change above: exactly one record of the corpus, the one whose `url.path` is `https://example.com/a`, and the test asserts that count). `path_not_canonical` is a value, not a
    key: it is not in the corpus's pool of values, so the corpus draws exactly
    what it drew before and never uses it.
- **2026-12-19**: v0.21.0 (additive). A new optional key, `krateo.audit.membership.group`
  (`Event.MembershipGroup`, `audit.KeyMembershipGroup`): the group an action
  added the affected user to, or removed them from, as its full path
  (`/org-a/dev`). It is identity-bearing (`identity: true`: never in a span
  or an ordinary log).
  - Two generic action literals: `membership.join` (a user was added to a
    group) and `membership.leave` (a user was removed from one)
    (`audit.ActionMembershipJoin`, `audit.ActionMembershipLeave`), and the
    condition `membership_change` that holds on them. The key is allowed only
    on them (`only_when: membership_change`, else `unexpected`) and is
    optional for the controller writer there: a record of those actions
    without it conforms, writers SHOULD write it, and a later release may
    require it (`request`, `action`, `gateway` and `pam` are
    `not_applicable`; widening later is additive).
  - A new format, `group_path` (`audit.ValidGroupPath`, `audit.FormatGroupPath`):
    `/` and non-empty segments (no trailing `/`, no `//`), valid UTF-8, 1000
    characters at most (the bound `printable_text` and `url_path` already
    use), and no control, format or line or paragraph separator character. A
    value of another form is `bad-format` (`invalid-utf8` for invalid UTF-8)
    in `Check`.
  - A new marker, `membership_group`, valid on controller records only (on
    any other writer's record it is `bad-format`, as before). `Emit` omits a
    group that is present but not a full path, never writes a repaired form,
    and marks the gap with it, on the two literals. An absent group is not a
    gap and is not marked. The controller writer is not a strict writer: it
    gets the format through `Check`, as before.
  - What changes in `Emit` output: only a record whose action is one of the
    two literals, and only by the marker `membership_group` when its
    `MembershipGroup` is present and invalid (a controller or writer-less
    Emitter); with the group valid or absent the record is the same as
    before plus the key if written. Nothing else changes: no record of an
    earlier release, no other action, no other writer, and no content hash.
- **2026-12-19**: v0.20.0. The grant exchange and the token exchange of authn
  (authn#226). Additive: no record of an earlier release changes, and no
  content hash; `schema_version` stays `"1"`.
  - The request writer gains seven denial reasons, denied records only and
    never beside a status code: `grant_not_found`, `grant_expired`,
    `grant_revoked`, `grant_not_active`, `grant_not_approved`,
    `requester_mismatch` and `credential_grant_mismatch` (four are pam's too,
    with the same names and meanings). A grant is an approval object that
    authorises privileged access; the schema states how the first four are told
    apart and in which order the checks run.
  - Two `krateo.action` literals, the request writer's: `grant.exchange` and
    `token.exchange`, each its own literal, so a reader tells them apart from
    each other and from `/delegate` records, which keep theirs. They are
    registered in `docs/schema.md`.
  - The four reasons shared with pam (`grant_not_active`, `grant_not_approved`,
    `requester_mismatch`, `credential_grant_mismatch`) were `bad-enum` on the
    request writer and are now valid there: one vocabulary for both writers.
  - A new key, `krateo.audit.approver.user.name` (`Event.ApproverUserName`,
    identity): the approver's username, of format `printable_text`, the
    request writer's only, and only on a `grant.exchange` that succeeded or was
    refused as `grant_not_approved` (the condition `grant_exchange_approver`).
    It is required on a `grant.exchange` success (condition
    `grant_exchange_approved`), or omitted and marked `approver`; optional on
    `grant_not_approved`. `Emit` omits a malformed value and names the marker.
    authn's printed success set has no approver, so it stops conforming on that
    one point until authn writes it.
  - `krateo.audit.token.audience` is required (or omitted and marked the new
    marker `audience`) on a `token.exchange` success (condition
    `audience_exchange_issued`): the one audience issued. Every other action's
    rule is as before; no existing record carries `token.exchange`.
  - A deliberate, narrow exception to the rule that a minor release never makes
    a previously valid record invalid. Under v0.18.0 and v0.19.0 the action
    literal of a request record was free, so a record with action
    `grant.exchange` or `token.exchange` was valid without the approver or the
    audience. Now two shapes are not: a `grant.exchange` success without
    `krateo.audit.approver.user.name`, and a `token.exchange` success without
    `krateo.audit.token.audience` (each unless marked `approver` or `audience`).
    An exchange success always has an approver and an audience; they are
    required so the record proves who approved and for whom the token is. The
    exception applies only where no released writer has records that fail it:
    `grant.exchange` first appears in authn 0.74.0 (tagged 2026-12-19), which
    writes it only when its privileged-access credentials namespace is set; no
    earlier release carries it, and the only running cluster has no such
    setting. `token.exchange` is written by authn 0.75.0 (tagged 2026-12-19),
    off by default and set nowhere, and every success it writes carries the one
    issued audience (a denial sets it only for `audience_not_allowed`), so the
    audience requirement fails none of its records. The approver requirement is
    the one authn adopts in its next release.
  - The markers `approver` and `audience` are valid only on the request writer
    (any other writer that lists one gets `bad-format` on the marker list).
  - Compatibility: for a generated corpus, `Check`, `RequiredKeys` and the gap
    markers of every record that does not use a new value, key or action, and `Emit`'s
    output for each writer and for a writer-less `Emitter` (for events that do
    not use the two new literals), are identical to
    v0.19.0's (`testdata/v0.19.0/differential.txt`); records authn writes today,
    with `invalid_request` as the reason, stay valid.
- **2026-12-17**: v0.19.0. Additive: no record of an earlier release
  changes, and no content hash; `schema_version` stays `"1"`.
  - A new writer class, `pam` (`audit.WriterPAM`), for the privileged-access
    proxy in front of the Kubernetes API: `krateo.action` `pam.request`,
    `pam.stream` (an `open` and a `close` record) and `pam.replay`. A
    recording's bytes are never in a record, only an opaque object key and a
    hash.
  - New keys, pam's only: `krateo.audit.request_id`,
    `krateo.audit.record_phase`, `krateo.audit.duration_ms`,
    `krateo.audit.pam.session_id`, `krateo.audit.pam.grant_id`,
    `krateo.audit.object_ref.container` and the recording's
    `krateo.audit.content.*` (`object_key`, `sha256`, `bytes.*`, `capture`).
  - The schema evaluates the twenty-four conditions `pam_timed`, `pam_answered`, `pam_recorded_stream`, `pam_served_replay`, `pam_session`, `pam_session_required`, `pam_stream_target`, `pam_capture_stored`, `pam_object_stored`, `pam_stdio_stream`, `pam_forward_stream`, `pam_subresource_fits`, `pam_path_contradicts_record`, `pam_status_contradicts_outcome`, `pam_verb_contradicts_record`, `pam_method_contradicts_record`, `pam_denied_close`, `pam_refused_before_stream`, `pam_delegated`, `pam_stdio_stored`, `pam_forward_stored`, `pam_null_digest`, `pam_key_extension_mismatch` and `pam_container_target` on the record.
  - pam's population scope is
    `github.com/krateo-agentiko/agentgateway-policies/cert-replay-hop/audit`
    (pam-hop). A scope is now a module path under an organisation the schema
    lists (`scope_orgs`: `github.com/krateo-platformops` and
    `github.com/krateo-agentiko`); only a population marked `historical` is
    outside the rule, which is the one bare scope.
  - pam's denial reasons: `audience_mismatch`, `audience_missing`,
    `subject_invalid`, `grant_claim_invalid`, `grant_not_active`,
    `grant_not_approved`, `requester_mismatch`, `credential_invalid`,
    `credential_mismatch`, `credential_grant_mismatch`, `delegation_refused`,
    `protocol_not_allowed`, `subresource_not_allowed`, `upgrade_not_allowed`. A denial is pam-hop's own refusal; a forwarded
    apiserver 403, the 503 and the 500 are failures. The schema describes
    them without naming an implementation's claim, prefix or annotation;
    `docs/coverage.md` names those.
  - Review round 3 adds the denial reasons `subresource_not_allowed` (the proxy
    does not allow this subresource) and `upgrade_not_allowed` (the proxy
    forwards no protocol upgrade on this request), pam's only, and aligns
    `protocol_not_allowed` with them (it no longer allows a stream id or a
    duration: only the unreleased pam writer has the value). The three are not
    values of a `pam.replay`'s denial reason: pam's `denial_reason` is a per-action
    set (a key may now mix per-writer sets for some writers with per-action sets
    for others, as long as no one writer has both). Valid on a denied record,
    with, for `subresource_not_allowed`, `krateo.audit.object_ref.subresource` required and well formed (not
    limited to the stream set); all three have no stream id, content, duration or status
    (the condition `pam_refused_before_stream`, which takes those keys out of
    `pam_timed`, `pam_session` and `pam_session_required`; `pam_stream_target`
    also holds for the reason, so the subresource is required).
  - Strict emit: pam is a strict writer (`audit.StrictEmit`). `Emit` omits
    keys by the two-pass rule of `docs/usage.md` (first every key whose own
    value `Check` refuses, then every key the rest of the record forbids,
    except one forbidden only because a first-pass omission changed what
    forbids it), and `EmitChecked` returns an error when it omitted a key or
    the record does not conform. It omits the
    value, never strips it (a query in `url.path` is not cut, the path is
    left out), and names the gap in `krateo.audit.incomplete` by the key's own
    marker, or by the new standalone marker `refused_value` for a key with
    none. The LogRecord body of a strict writer is built by the library from
    the record (action, phase, verb, outcome, denial reason, status);
    `Event.Message` is ignored. Every other writer's `Emit` is unchanged.
  - Review findings: pam's markers (`subresource`, `stream_id`,
    `content_object_key`, `content_hash`, `refused_value` and `writer`) are valid in
    `krateo.audit.incomplete` on a pam record only, so an existing writer's
    record that carried one is again `bad-format`; `pam.session_id` has the
    marker `stream_id`; `grant_id` is a Kubernetes object name; a served
    `pam.replay` requires its object key and session id, and a refused or
    failed one names no recording; the recording key's date is a calendar
    date and its extension (`.cast` or `.pfwd`) fits the subresource;
    `capture=failed`, a port-forward key on an exec close, forwarded bytes on
    an exec, a plain `pam.request` addressing exec, attach or port-forward,
    and content on a denied close are refused; a served pam record has a
    status of 100 to 599, and a denied one none; pam's `user.name`,
    `user_agent.original` and `url.path` are 1 to 1000 characters with no
    control character, for pam alone (the shared formats and every other
    writer are unchanged).
  - The schema language: a replaced (v0.3) key may take a writer out
    (`writers: {pam: not_applicable}`); a writer may declare its own
    `only_when`, `format`, `minimum` and `maximum` on a key; a key's marker
    may be limited to some writers (`marker_only`); a writer may be strict
    (`strict_emit`); the standalone markers `writer` and `refused_value`.
  - What changes for an existing writer, and what does not. Its `Check`
    verdict on every record it could write is unchanged (no record flips
    between valid and invalid), as are its `RequiredKeys`, and its `Emit`
    output for the records it writes; `go test` proves it against the records
    v0.18.0 accepted and a differential over generated records. Three things
    do change. For the thirteen new key names, an old writer's `Check` reason
    changes from `not-in-schema` to `not-for-writer`: the key now exists in
    the schema. In the SQL from `auditschema sql`, nine membership lists gain
    the pam keys (nine lines; no line of an existing writer loses or reorders
    a key). And a writer-less `Emitter` marks differently for `pam.*`
    actions only: there it also counts the pam writer, and marks the pam
    keys' markers; for every other action it marks exactly what v0.18.0
    marked, which `go test` checks against the markers of the writers v0.18.0
    had.
  - Review round 2: pam text keys are bounded and have no control or
    format character; names, API versions and source addresses have their
    formats; `user.roles` is conditional on the token carrying groups, and
    `source_ips` and the received time are markable; a served record has a
    status of 100 to 399 for `success` and 400 to 599 for `failure`, 101 only
    on a stream, and a verb consistent with the method (one table, in
    [usage.md](./usage.md)); a served or failed record names its grant, and
    `delegation_refused` names its delegation keys; a complete capture counts
    its bytes, a denied stream close is refused, and the nil UUID, year 0000
    and the all-zero or empty-input hash of a recording with bytes are
    refused. The schema language gains `not_when` on a writer's requirement.
  - Review round 3: `url.path` is read as the Kubernetes API server reads it
    (`requestinfo.go` at v1.31.0, derived by one function, with Kubernetes'
    own cases as its table test), not by how it ends. A path whose derived
    subresource is exec, attach, portforward or log must be a stream record
    that names it, with or without object keys; named object keys must equal
    the derivation, but for the namespace of a namespace object and a name a
    list or watch took from a selector; a path that is no API path claims
    nothing. The stream subresources are the Kubernetes API's
    session-carrying ones plus log, in the library, and which a proxy serves
    is in [coverage.md](./coverage.md). Strict `Emit` omits only a key whose
    own value is refused, then the keys refused only for the shape of the
    record, and never one governed by a key it omitted, so no valid recording
    reference is lost to an unrelated bad field; the record is written with
    the gap marked. `EmitChecked` is `Emit` that returns an `*EmitError` (keys
    and reasons, never a value) when a strict writer omitted a key or wrote a
    record that does not conform beyond a gap; `Emit` is unchanged, and a
    writer that is not strict always gets nil. A `pam.request` is never a watch, a `pam.replay` is a
    read (verb `get`, method `GET`, and a UUID in its path is its session's),
    and the open record of an exec, attach or portforward stream that
    succeeded has status 101. The verb and status tables are in Go and the
    schema's text is tested against them. A writer may be `action_scoped`
    (pam): an `Emitter` with no writer counts it among the writers that may
    have written a record only when the action is one it declares.
  - `Emit` and `Event` write the pam records: `RequestID`, `RecordPhase`,
    `Duration`, `Container`, `PAM`, `Content`.
- **2026-12-17**: v0.18.0. Additive: no record of an earlier release
  changes, and no content hash.
  - Three new request denial reasons for authn's refusals of a
    namespace-scoped `/delegate` (authn#207), each on a denied record with no
    status code:
    `namespace_not_allowed` (`audit.DenialReasonNamespaceNotAllowed`),
    `namespace_unavailable` (`audit.DenialReasonNamespaceUnavailable`) and
    `ttl_exceeds_policy` (`audit.DenialReasonTtlExceedsPolicy`). authn's
    answer to the caller does not tell the first two apart, so only the
    record names the reason.
- **2026-11-28**: docs only; no code, record, content hash or reason value
  changes. The gateway writer's description in `schema/v1.yaml` now names the
  count the collector releases for a hop refused before verification,
  `krateo.gateway.refused_hops` (observability#230, 3.1.122), and its three
  dimensions: `route.class`, `reason` and `http.status`.
- **2026-11-28**: docs only; no code, no record and no content hash change,
  and no new reason value. The owner's ruling: a refusal made before the
  caller is verified is counted, never a row, and that covers the gateway. A
  hop the gateway refuses before it has a verified identity gets no
  `krateo_audit` record; the collector counts it by route class and reason,
  with no identity, path or source address. The rule is stated once, in the
  gateway writer's description in `schema/v1.yaml` (generated into
  [schema.md](./schema.md#writers)); [coverage.md](./coverage.md) and
  [usage.md](./usage.md) point to it.
- **2026-11-28**: v0.17.0. Additive: no record of an earlier release
  changes, and no content hash.
  - A new request denial reason, `audience_mismatch`
    (`audit.DenialReasonAudienceMismatch`, snowplow#1596): a recipient
    refused a bearer token that verified but whose `aud` names only other
    recipients (or is an empty list). A token with no `aud` is accepted and
    never this. The earlier rule, that an audience mismatch is part of
    verification, a counted refusal and never a row, is changed on the
    owner's ruling: the signature is verified when the audience is looked at,
    so the sender is known, and the refusal is recorded with it. A token that
    does not verify is still counted and never a row. Denied, no status code.
  - [coverage.md](./coverage.md): snowplow's inventory gains the row for a
    verified token refused for the wrong audience, and its Exclusions say
    that one is no longer counted-only. [usage.md](./usage.md) tells a
    consumer to test `ErrAudienceMismatch` before `ErrTokenInvalid`, which
    plumbing wraps it with.
- **2026-11-21**: v0.16.0. Additive: no record of an earlier release
  changes, and no content hash.
  - A new request denial reason, `subject_not_a_person`
    (`audit.DenialReasonSubjectNotAPerson`, authn#165): authn's `/delegate`
    verified an identity provider's subject token, but it carries no user
    session. It is a service account's (client credentials), not a
    person's, so no one can be acted for (403 `SubjectNotAPerson`). The
    token is valid, so not `subject_token_invalid`. Security-relevant: a
    client-credentials token reached an audience the exchange accepts. On a
    denied record only, with no status code, like the other `/delegate`
    refusals.
- **2026-11-13**: v0.15.0. Additive: no record of an earlier release
  changes, and no content hash.
  - A new request key, `krateo.audit.identity.claim`
    (`Event.IdentityClaim`, audit#37): the verified identity's claim on
    authn's sign-ins (the four logins, the ServiceAccount login, OIDC
    step-up), on success, denied and failure, exactly
    `storage.EncodeClaim(strategy, subject.Issuer, subject.ID)`, the string
    an administrator writes to `authn.krateo.io/claim`. Identity, handled
    as `user.name`. A new format, `identity_claim`
    (`audit.ValidIdentityClaim`): a JSON array of three strings as Go's
    `encoding/json` renders it (byte for byte, so the record and the
    annotation are one string), the strategy one of basic, ldap, oauth,
    oidc, serviceaccount, the subject not empty. Not applicable to the
    other writers. Which actions carry it is the writer's obligation:
    `Check` enforces no `krateo.action` value.
  - A new request key, `krateo.audit.token.audience`
    (`Event.TokenAudience`, authn#155, the rulings on audit#37 as amended
    after authn's input): the audience of a `/delegate` token on success
    (only when one was requested), or the requested audience of an
    `audience_not_allowed` refusal, always: that audience is always well
    formed, since a malformed one is `invalid_request`. Bounded by
    format, not by values, since the allowlist is each actor mapping's
    `spec.delegation.audiences`: a new format, `token_audience`
    (`audit.ValidTokenAudience`), a DNS-1123 subdomain (lowercase, at most
    253) or an `https://` URI of at most 2048 characters whose host is a
    strict DNS-1123 subdomain, with an optional port (1 to 65535, no
    leading zero) and a path of unreserved characters only (no userinfo,
    query, fragment, percent-encoding, empty, `.` or `..` segment; the
    ruling on the review of #40). A new condition,
    `issued_or_audience_refused`, is its `only_when`: `Check` refuses it on
    a failure and on any refusal but `audience_not_allowed`, so a malformed
    audience's `invalid_request` carries no value. Emit writes either new
    key only when it is of its format.
  - Two request denial reasons: `subject_not_signed_in` (`/delegate`'s
    subject token verified, but its username has no credential Secret: the
    person never signed in to the portal; routine; the record names the
    Secret resource as a login record does, no status code) and
    `audience_not_allowed` (the requested audience is not in the actor
    mapping's allowlist, RFC 8693 `invalid_target`). The schema's comments
    map `name_held_legacy` (a Secret with no claim) and `name_claimed`
    (another identity's claim) onto `/delegate`, add "wrong iss or aud" to
    `subject_token_invalid`, and say `platform_group` and
    `group_not_allowed` apply to `/delegate`'s subject token too.
  - A new actor class, `public` (`audit.ClassPublic`, audit#38): a request
    that carried no credential at all, served as the writer's configured
    public identity (snowplow's opt-in `krateo:public`, snowplow#1334,
    merged as snowplow#1393). The request writer's only: the actor class's
    closed sets are now per writer (`Requirement.Values`, generated
    `audit.ActorClass*` constants), the four credential classes for every
    writer and `public` added for the request writer; `KeySpec.Values` of
    the key is now empty. `ClassPublic` is not `Known`, so `ParseClaim`
    never returns it and no delegation link is of it; Emit writes it. A
    new condition, `public_actor`, is `not_when` of
    `krateo.audit.identity.claim`, `on_behalf_of` and `delegation`:
    `Check` refuses the class beside a key that names a person.
    `impersonated_user.*` stays allowed: for a public visitor it names the
    public identity itself.
  - Compatibility: `testdata/v0.14.1/` (34 records audit v0.14.1's own
    `Emit` wrote, v0.14.0's claimant results and kept values included)
    gives v0.14.1's own report, and every earlier replay is unchanged.

- **2026-11-13**: v0.14.1. Docs and coverage only: no code, schema rule,
  record or content hash changes (schema/v1.yaml's comments are updated).
  - [coverage.md](./coverage.md)'s authn rows cite one commit, authn's
    `main` at `3dd1695b` (after authn#146, #147 and #150 to #153 merged),
    for both the emit sites and the conformance evidence. Every emit line
    and test citation is re-derived at that commit; `auditlogtest.Only` is
    cited at its exact range, `auditlogtest.go:37-43`.
  - The logins are "audited": every outcome of all four strategies is
    checked on real records (authn#152, and authn#153 for OAuth's and LDAP's
    denied login). The ServiceAccount login is "audited" too.
  - authn#146 merged: `/usernames/check` writes the claimant's results
    (`name_claimed_by_claimant`, `name_claimed_by_another`), and its row and
    the schema's `check_result` comment are re-derived from the merged code;
    the claimant's records are checked through the route
    (`claimant_test.go:126`).
  - authn#147 merged: the startup backfill writes `kept_existing_value`
    records (`authn.identity.inconsistent`, one per conflicting key, only
    with exact naming on). Its row is "audited" (`exact_test.go:303`), and
    the schema comment and usage.md say it is merged.
  - The "audited, conformance not yet proven" definition says it also
    covers a path whose own records are checked, but not for every outcome
    it lists.

- **2026-11-12**: v0.14.0. Additive: no record of an earlier
  release changes, and no content hash.
  - `authn.username.check` gains two check results,
    `name_claimed_by_claimant` and `name_claimed_by_another`: the name is
    claimed, and the claim is, or is not, the claimant's (authn#146,
    pending merge, at `967e455e`: `config.CheckUsernameFor`,
    `go/authn/internal/helpers/kube/config/availability.go:69-104`;
    `routes/usernames/check.go` `readRequest` `:250-274`,
    `Claimant.claim` `:79-87`). The writer's obligation, stated in the
    schema since `Check` never sees the request: these only when the
    request carried a claimant, bare `name_claimed` only when it didn't.
    The claimant's identity is never recorded.
  - The controller's denial reason `kept_existing_value`: the writer
    declined to overwrite an authorization-bearing value already present
    (verb update, outcome denied, no status code). With it, a new controller
    key, `krateo.audit.authorization_key` (`Event.AuthorizationKey`), the
    kept key as `<kind>:<key>`, whose closed set the generator builds from
    `authorization_metadata` (`values_from`). A new condition,
    `kept_existing_value`, makes `Check` hold the pair both ways: the key
    without the reason is `unexpected`, the reason without the key
    `missing`. One record per conflicting key, never a value.
    `AuthorizationKeyValue(kind, key)` spells a declared key. Nothing was
    sent, so the record has no `http.request.method` and no status code.
    First user: authn's startup identity backfill (authn#147, pending
    merge; line pins follow its merge), only with exact naming on
    (`exactUsernames.enabled`, off by default). Until it adopts v0.14.0,
    the backfill logs each differing key (key and uid, never a value) and
    records nothing; its planned literal is `authn.identity.inconsistent`
    (coverage.md: "planned: ... (authn#147)", a new form for a literal an
    unmerged emitter will write, allowed only on a "not audited" row). The authn controller population's `who` names that
    backfill.
  - [coverage.md](./coverage.md), "Naming a derived credential Secret":
    the derived-name rule (nameless unless the derivation leaves the
    username unchanged) is scoped to refusals and username checks. A
    successful write names its real target: on authn's default path since
    authn#148 (authn 0.45.0, `dc732f89`), the name guard's claimless branch
    (`guard.go:158-166`, `name_held_legacy`) and `Put`'s 409 re-check
    (`storage/storage.go:194-216`, `ErrHeldByAnother`) prove a Secret
    written before claims is the username's with plumbing's
    `endpoints.OwnsSecret` before writing it.
  - The population `github.com/krateo-platformops/oasgen-provider/audit`
    (controller): oasgen-provider's RBAC (`rbac.apply`, `rbac.delete`)
    and admission-policy (`admissionpolicy.apply`) writes
    (oasgen-provider#543). rest-dynamic-controller's bare scope is noted as
    a historical exception; a new scope is the module path plus `/audit`.
  - The `krateo.action` registry gains core-provider's controller literals,
    each described by its code path at core-provider@b1f9b5f:
    `rbac.apply`, `rbac.delete`, `secret.apply`, `authn.mapping.apply`,
    `composition.mirror`, `composition.hub.delete`, `composition.migrate`.
    No `secret.delete`: no core-provider site deletes a credential Secret.
  - [coverage.md](./coverage.md): core-provider's rows cite b1f9b5f, each
    with its scope, literals and emit sites (released in core-provider
    2.13.87). A fifth status, "audited, conformance not yet proven", for a
    path that emits but whose own records no owner test has run
    `AssertConformant` on. Only the composition RBAC set is "audited",
    proven by core-provider's `audit_envtest_test.go:137`. The cdc's helm
    child-write row: up to 2.13.86 the cdc counted a write that changes
    only an authorization annotation or label as `metadata_only` and
    recorded nothing (core-provider#465). It is fixed in core-provider#467
    (`a644558`), released in 2.13.87: every cdc upgrade, reconcile and
    rollback declares both authorization lists, rollbacks through
    plumbing's `RollbackConfig`. No test runs `AssertConformant` on a real
    authorization-metadata-only record yet, so the row is "audited,
    conformance not yet proven".
    The cdc's other rows are re-derived at b1f9b5f: a new uninstall row is
    "audited" (its real records are checked by core-provider's
    integration suite, `composition_test.go:1811`); the prune and the kept
    deletion are "audited, conformance not yet proven".
  - [coverage.md](./coverage.md)'s status rule: "audited" now means an
    owner test runs the path's real records through the schema's checker
    (`AssertConformant`, or `auditschema check` for a projected record), for
    every outcome the row lists, and the row names it after "Conformance:".
    The coverage test enforces both on every row (a path that says an
    outcome is "not proven" is never audited). Audited on that rule:
    snowplow's RESTAction stage; authn's `/delegate`, mapping-lookup
    refusals, OIDC step-up (from authn#150's merge, `8e275506`),
    `/usernames/check` (from authn#136's merge, `d733a5ad`), the service
    certificate issue (from authn#151's merge, `a222a326`, success and
    failure), step-up sweep, identity backfill and annotation sync (tests at
    authn@1365bf03; the route tests check each record through
    `auditlogtest.Only`); and the three agent-gateway rows, whose fixture's
    provenance (agentgateway v1.5.0, agentgateway-policies' access-log CEL;
    not re-captured in CI) is named. "Audited, conformance not yet proven"
    for an outcome no test checks: authn's logins and ServiceAccount login
    (failure; denied too for the latter), the cdc's uninstall and
    core-provider's RBAC set (failure). The krateo.action column's
    planned form is documented, with a unit test of its guard.
  - `http.request.method` is `not_when: kept_existing_value`: Check refuses
    a method on a declined write. The verb `update` stays the writer's
    obligation, not checked.
  - The `rbac.apply` and `rbac.delete` registry rows describe any
    controller's RBAC write (core-provider's sites, and oasgen-provider's
    planned ones). `admissionpolicy.apply` is not registered: no emit site
    writes it yet.
  - Compatibility: `testdata/v0.13.0/` (30 records audit v0.13.0's own
    `Emit` wrote, its `rbac_not_allowed` refusal included) gives v0.13.0's
    own report, and every earlier replay is unchanged.

- **2026-11-12**: v0.13.0. Additive: one more declared annotation, one more
  request denial reason; no record shape, rule or content hash changes.
  - The authorization-bearing labels: `AuthorizationLabels()`
    (`authn.krateo.io/principal`, `authn.krateo.io/username-label`). authn
    will stamp them on every session Secret (planned, per authn#144, behind
    `exactUsernames.enabled`, off by default), and acmp's tenant onboarding
    reads them. The AUDIT-4 lead ruled them content (2026-11-12).
  - One more authorization annotation, `authn.krateo.io/username`
    (plumbing v1.58.0's `endpoints.UsernameAnnotation`): the exact username a
    session Secret holds the credential of. A reader proves the Secret is the
    requester's by it before using it (plumbing `endpoints.OwnsSecret`;
    snowplow#1382, planned, will read it so), so it decides credential
    ownership. acmp's tenant onboarding requires the session Secret's name
    to equal the annotation's value + `-clientconfig`. authn will stamp it
    on every session Secret (planned, per authn#144, behind
    `exactUsernames.enabled`, off by default).
    `AuthorizationAnnotations()` now returns three keys.
  - One schema list for both kinds: `content_annotations` becomes
    `authorization_metadata`, each entry with its kind (annotation or
    label), its key and its reason. Both functions are generated from the
    list. The generator refuses an unknown kind, an unqualified key, a key
    repeated within one kind (one key may be declared once as each kind),
    an entry with no reason or a blank one, and a list with no annotation
    or no label.
  - Content, as [coverage.md](./coverage.md) ruling 1 now states it: the
    desired state plus the declared annotations and labels, compared by key
    and value, a key only as its declared kind.
    `audittest.AuthorizationMetadataCases()` is that rule as cases, for a
    comparator to run. The comparator is plumbing's `kubeutil/content`,
    which counts labels from v1.59.0 (`DiffersWith`, `content.Keys`);
    usage.md shows a writer calling it with both lists.
  - The content hash, form c1, is frozen: its annotation keys are an
    explicit list, `ContentFormC1Annotations()`, equal to v0.12.0's two
    (`authn.krateo.io/strategy`, `authn.krateo.io/groups`), and no label. It
    no longer reads `AuthorizationAnnotations()`, so growing the declared
    list (`authn.krateo.io/username` now) never changes a c1 hash; every c1
    value is the one v0.12.0 computed. Hashing another key set is a new
    form, c2. The new keys' carrier, the session Secret, is a credential
    target, which has no hash.
  - A request denial reason, `rbac_not_allowed`
    (`DenialReasonRbacNotAllowed`): the writer's own RBAC evaluation refused
    a verified caller before its handler ran and before any dial for the
    request. With the cache off the evaluation is a SelfSubjectAccessReview,
    still the writer's own decision. Denied, no status code. First user:
    snowplow's DebugAuthz on `POST /debug/shadow-parity`, which evaluates the
    non-resource URL through `rbac.EvaluateRBAC` (schema/v1.yaml cites
    snowplow `219a076e`, `go/snowplow/debug_routes.go:211`, `:308`, and
    `internal/handlers/middleware/debugauthz.go:85-88`, `:93-99`). An
    authority's 403, such as the apiserver answering 403, is not this
    reason: it stays a failure with the authority's status code, as before.
  - Compatibility: `testdata/v0.12.0/` (29 records audit v0.12.0's own
    `Emit` wrote, the v0.12.0 shapes included) gives v0.12.0's own report,
    and every earlier replay is unchanged.

- **2026-11-12**: v0.12.0 (audit#22, for snowplow#1283 and snowplow's
  adoption). Additive.
  - `krateo.audit.endpoint_ref.{namespace,name}` (`Event.EndpointRefNamespace`,
    `EndpointRefName`), request writer, optional: the endpointRef a
    RESTAction stage dialled `server.address` through. Only when
    `server.address` is the target (a new condition, `endpoint_target`), and
    credential-free. New formats `k8s_namespace` (a DNS-1123 label) and
    `endpoint_ref_name` (1 to 253 of `[a-z0-9.-]`, never a per-user
    clientconfig Secret's name: one ending in `-clientconfig` or
    `-clientconfig-stepup` embeds a username). `Emit` never writes such a
    name.
  - `url.path` (`Event.URLPath`, OTel semconv; format `url_path`, `/` and up
    to 1000 more, no query, fragment or whitespace): the request writer's
    third target form. The target rule gains `writer_keys` (request:
    `url.path`), `TargetRule.WriterKeys` and `KeysFor(w)`. `Check`, the
    marker logic, the falsifier and the live SQL count a writer's own
    target keys; `two_targets` is now any pair. Every other writer keeps
    `object_ref` and `server.address`, and `url.path` is `not-for-writer`
    there. First user: snowplow's `POST /debug/shadow-parity`, whose literal
    `debug.shadowParity` joins the registry.
  - The request writer's denial reasons gain snowplow's twelve, each cited
    in schema/v1.yaml at snowplow `219a076e`: `destination_refused`,
    `per_user_credential_ref`, `endpoint_ref_malformed`,
    `internal_identity_context`, `write_refused`, `dry_run_not_executed`,
    `dependency_failed`, `uaf_on_write_verb`, `invalid_path`,
    `template_error`, `session_credential_missing`, `step_up_required`. A
    refusal before resolution may know no address and marks `target`; a
    NotFound or Forbidden Secret, a page-budget cut and a refused redirect
    stay failures.
  - [coverage.md](./coverage.md): the Exclusions no longer say every
    snowplow 401 is pre-verification. The pre-verification causes
    (TokenMissing, TokenInvalid, TokenExpired, KeyNotPublished) are counted;
    a verified caller refused for a missing session or step-up credential
    gets a row, owned by snowplow#1381. snowplow's rows are re-derived from
    snowplow `main` at `219a076e` with file:line. snowplow writes with this
    library since snowplow#1348 (audit v0.6.0), so the "own emitter" text is
    gone. The `/call`, `/call/dry-run` and `/export` rows stay non-conformant,
    pending snowplow#1379. The RESTAction stage row is audited, though the
    endpointRef is not yet written (snowplow#1283). The inline dry-run and
    refused-before-dial stage rows are now not audited (snowplow#1381's
    rule: a refused request gets a row when admitted it would have had one).
    `write_refused` has a requester only on an export's read (a new row, not
    audited, snowplow#1381); background work has none and stays rowless. The reads row is split by identity.
  - The registry accepts camel-case words in a literal (`call.dryRun`,
    `debug.shadowParity`). The SQL column-count test now matches whole
    aliases, since `endpoint_ref.name`'s prefixes `endpoint_ref.namespace`'s.
  - A controller's own actor: `ControllerActor()`, `ServiceAccountActor`,
    `EnvPodNamespace` (`POD_NAMESPACE`) and `EnvPodServiceAccount`
    (`POD_SERVICE_ACCOUNT`). It returns `system:serviceaccount:<ns>:<name>`
    from the chart's downward API, or `""` when either is unset or not a
    name Kubernetes gives; then no `WithActor`, and records are marked
    `actor`. It replaces the copies in access-review
    (`internal/auditing/auditing.go`, `Actor`, at `e986af18`) and
    identity-lifecycle (same file, at `8f9bb41a`), which return `""` only
    when a part is unset; core-provider and oasgen-provider adopt it
    instead of copying.
  - authn is on v0.11.0: authn#139 merged as
    `07b288d26bba0670f2631106ccc6023427373c22`, whose session.id check is
    `return v, audit.ValidSessionID(v)` in `SessionID`
    (`go/authn/internal/auditlog/middleware.go:37`). The v0.11.0 entry's
    citation of `498828bf` stays true for that commit.
  - Compatibility: `testdata/v0.11.0/` (25 records audit v0.11.0's own `Emit`
    wrote) gives v0.11.0's own report, and every earlier replay is
    unchanged.
- **2026-11-12**: v0.11.0 (audit#32, for authn#139). The schema's value
  formats become exported validators, generated from a new `formats:`
  section of schema/v1.yaml (id, Go name, description, and the pattern when a
  regular expression states the whole rule): `ValidOpaqueID` and one
  `Valid*` per format, `ValidFormat(format, value)`, `ValidValue(key,
  value)` (a `*FormatError` that names the key and format, never the value;
  `ErrUnknownKey` for an undeclared key) and `Formats()`. `Check` applies a
  key's format through `ValidFormat`, element by element for a string list;
  the check.go regexes are gone, and a test fails if any declared pattern is
  copied into another file of the module. The generator refuses an
  undeclared format, an unanchored or invalid pattern, and a repeated or
  undescribed format; docs/schema.md's format list comes from the YAML.
  Tests: every declared format has its rule and generated validator; one
  table (an email, a newline inside and at either end, 128 and 129
  characters, empty, unicode, and each format's boundaries) runs through
  `Check` and every export, and they agree; every element of a list is
  checked. **One rule tightens** (the AUDIT-4 lead's ruling, 2026-11-12):
  `session.id` declares the new format `session_id`, 1 to 128 of
  `[A-Za-z0-9._-]` (`ValidSessionID`), where any value passed before. The
  shape is snowplow's (it accepts and mints it), and identity-lifecycle's
  UUIDs fit it; `Check` reports any other value as `bad-format` on every
  writer of the key. Its rows: a dotted id, a UUID, 16 hex characters, a
  trace id, 128 and 129 characters, empty, whitespace, `;`, `,`, `=`,
  non-ASCII, an email. Every `session.id` in the v0.4.0, v0.5.0, v0.8.0,
  v0.9.1 and v0.10.0 compatibility fixtures (65 values) is of the format,
  and every replay gives its version's own report. Compatibility:
  `testdata/v0.10.0/` holds 25 records audit v0.10.0's own `Emit` wrote,
  and this release gives v0.10.0's own report. New API and one tightened
  rule that no recorded writer's output breaks: a minor version per
  docs/release.md, under its tightening rule (added in this release).

  **The tightening, and each registered writer's status** (the release
  note docs/release.md asks for):
  - `session.id` must be of format `session_id`; it was any value.
  - authn: conformant. It keeps a valid inbound id and mints one otherwise
    (authn#139 at `498828bf`, `internal/auditlog/middleware.go:52-63`; a
    minted id is 32 lowercase hex, `:74-78`).
  - snowplow, `internal/support/audit`: conformant. Its accepted shape is the
    same pattern, at most 128 characters (snowplow `219a076e`,
    `go/snowplow/internal/support/audit/audit.go:88-96`).
  - this library's `Emit`: conformant by construction. It never writes an
    invalid inbound `session.id`; it omits it and marks it `session`, with
    the key markable for the request writer. Proved by
    `TestEmit_InvalidInboundSessionIDIsOmittedAndMarked`,
    `TestEmit_InvalidInboundSessionIDConformsMarked` and the fuzz test
    `FuzzEmit_RecordPassesItsOwnCheck` (for any inbound value, the record
    passes its own `Check`).
  - observability's gateway projection: conformant. It copies
    `baggage_session` into `session.id` only when the value matches the
    format, and otherwise writes nothing and sets no marker
    (krateo-platformops/observability `6f5c2b15603a9166d8d1ad5fdcc6e20ed1ca8825`,
    "write session.id only in the session_id format (0.1.29)", #166,
    `charts/otel-collector-daemonset/values.yaml:621`). The earlier 0.1.28
    copied any non-empty value (`a73bda4`, `values.yaml:616`), so an inbound
    value outside the format would have become a `session.id` that `Check`
    reports `bad-format`.
  - The gateway and action writers' `session.id` is conditional on inbound
    baggage carrying a `session_id`-formatted value: a malformed client
    value is omitted plainly, with no marker. Only the request writer's
    missing id is marked `session`.
  - The compatibility fixtures v0.4.0 to v0.10.0 hold only
    `example-session`, so their replays don't prove that real writers fit;
    the per-writer evidence above does.
  - The character set is pinned by hand-written rows that don't derive from
    the generated pattern (`TestSessionID_CharacterSetIsPinned`): widening
    it to `:` or `/` and regenerating turns the test red.
- **2026-11-12**: v0.10.0 (audit#29, authn#136). Two request-writer denial
  reasons. `name_not_issued` (`DenialReasonNameNotIssued`, plumbing's
  `usernames.ErrNotIssued`): a sign-in for a username authn would issue in
  another form, one the clientconfig Secret's name derivation would rewrite;
  denied, no status code, no `check_result`, naming the Secret resource with
  no name under the aliasing rule below. `invalid_request`
  (`DenialReasonInvalidRequest`): on
  `authn.username.check`, a verified, mapped and opted-in caller sent a body
  with no username, or one that isn't JSON, so authn answers 400 and the
  check never runs (the AUDIT-4 lead's ruling of 2026-11-12). Denied, no
  status code, no `check_result`; with no username the record names the
  Secret resource without a name, and its verb and method are marked, as
  `name_missing`'s are. Both are the request writer's alone: `bad-enum` on a
  controller, `not-for-writer` on the gateway and action writers. The
  derived column fixtures pick them up from the schema. Compatibility:
  `testdata/v0.9.1/` holds 23 records audit v0.9.1's own `Emit` wrote (each
  username-check result, `username_check_not_allowed`, a failed lookup, and
  the v0.6.0 to v0.8.0 shapes), with v0.9.1's own `auditschema` report; this
  release gives the same report. [coverage.md](./coverage.md) states the
  rule for naming a derived credential Secret: `object_ref.name` is the
  derived name only when `MakeDNS1123Compatible(username) == username`,
  otherwise the resource with no name, because the derivation aliases
  distinct usernames. Additive, so a minor version per docs/release.md.
- **2026-11-12**: [coverage.md](./coverage.md), authn's rows refreshed from
  authn's code at authn@0fa999e0 (authn#123 merged; audit v0.8.0), each row
  citing its emit site and recorder by file and line, and the authn PR that
  shipped it (authn#123, authn#131, authn#133): the four logins, the
  ServiceAccount login, the mapping-lookup refusals and failures (marked
  incomplete by design), the step-up, `/delegate`, the step-up sweep, the
  service certificate, and two controller rows the inventory lacked:
  `authn.identity.backfilled` (which answers open question 1) and
  `authn.servicecert.annotated`. `/usernames/check` is listed from authn#136
  at `751f089d`, pending its merge. Docs only.
- **2026-11-12**: docs and the action-literal registry only, no release (no
  exported API, schema rule or record changes). The registry gains the
  controller literal `helm.rollback` (cdc: Observe clearing a release stuck
  pending past the grace, and Delete's rollback; real child patches, creates
  and deletes, from plumbing#140's per-child verdicts), pinned by
  `TestActionLiterals_RegistryIsWellFormed`. [coverage.md](./coverage.md):
  the cdc and core-provider notes state two expected cases (a child never
  attempted after a failed create gets no record, the AUDIT-4 lead's ruling of
  2026-11-12 in reply to core-provider#423; a child whose Namespace
  can't be read is marked `incomplete=preview`, never guessed `false`), and
  authn's `/delegate` row now matches authn's shipped record (verb `create`
  on the mapping's `token` subresource, authn@0fa999e0
  `internal/auditlog/delegate.go:39-44`).
- **2026-11-12**: v0.9.1 (audit#26, audit#25). A fix in `audittest`, no
  schema or record change.
  - `AssertRemovalDetected`, and so `AssertRequiredKeysDetected`, failed on
    every conformant `authn.username.check` success record (authn, building
    authn#136): removing `krateo.action` makes `Check` report
    `krateo.audit.check_result` `not-for-action`, correctly, and the
    falsifier counted that as collateral damage. Its relation of keys is now
    read from the schema in one more way: when `krateo.action` is removed or
    changed, every key whose closed set the writer declares per action
    (`Requirement.ActionValues`) is related. No key is named. Tests: the
    removal falsifier and `AssertRequiredKeysDetected` on an
    `authn.username.check` success record (v0.9.0's suite never ran them),
    and the relation pinned per writer and per key.
  - The `krateo.action` literal registry in docs/schema.md: its statement of
    which rules read `krateo.action` is now derived from the schema's
    per-action sets, not typed, and a test fails when an action a
    per-action set declares is not registered under the writer that
    declares it.
- **2026-11-12**: v0.9.0 (audit#23). One optional key,
  `krateo.audit.check_result` (`Event.CheckResult`): what a check the writer
  ran concluded. Its closed set is declared per writer **and per action**
  (`actions:` on a writer's requirement, `Requirement.ActionValues`,
  generated `CheckResult*` constants), the way `denial_reason` is declared
  per writer. The first action is authn's `authn.username.check` (`POST
  /usernames/check`, which identity-lifecycle's AccessRequest controller
  calls so it can drop its RBAC on Secrets), request writer, with the set
  `available`, `reserved`, `name_claimed`, `name_held_legacy`,
  `name_provisioned`, `name_bound`, `invalid`. `Check` reports a value
  outside the record's action's set as `bad-enum`, and the key on an action
  that declares no set (or a record with no action) as the new reason
  `not-for-action`; every other writer class gets `not-for-writer`. The
  key appears only on a success, when the check ran: a new condition,
  `succeeded` (outcome `success`), is its `only_when`, so a failure (the
  lookup failed) or a denied record (the check never ran) carrying it is
  `unexpected`. One request denial reason for the same route,
  `username_check_not_allowed`: the caller's TokenReview passed but its
  mapping has not opted in (`spec.usernameCheck.allowed`), 403, naming the
  checked name's clientconfig Secret, with no status code and no check
  result. authn's other refusals there reuse v0.8.0's `no_mapping`,
  `ambiguous_mapping` and `not_a_service_account`, naming the mapping
  resource without a name. Compatibility: `testdata/v0.8.0/` holds records
  audit v0.8.0's own `Emit` wrote (gen, pinned to v0.8.0: the content hash,
  client provenance and its rejection, a delegated call, the denial reasons
  v0.6.0 to v0.8.0 added, a failure row, a kept deletion), with v0.8.0's own
  `auditschema` report on them; this release gives the same report.
  `http.request.method`'s description now states the rule writers already
  follow (authn's methodOf, authn@0fa999e0): the method is derived from the
  verb of the authority request the writer sent, never the method of the
  request it served; no rule changed.
  docs/schema.md gains a registry of `krateo.action` literals, documentation
  only (schema v1 enforces no literal; `TestCheck_ActionLiteralsAreNotEnforced`
  pins that): core-provider's helm literals for cdc (core-provider#423),
  `helm.install`, `helm.upgrade`, `helm.reconcile` and `helm.uninstall`,
  and authn's `authn.username.check`.
  `auditschema sql` counts both (`bad_` and `not_for_action_` columns on the
  request writer's rules), and the column test runs them on fixture rows
  derived from the schema: every value of every action, a value outside the
  set, an action with no set, and no action. `audittest.AssertEnumsDetected`
  exercises per-action sets. The collector's `logs/audit` pipeline
  (observability@2d92f2b8) drops only attributes whose key names a
  credential (`authorization`, `cookie`) and redacts JWT-shaped values, so
  `krateo_audit` stores this key in `LogAttributes` with no observability
  change. Additive, so a minor version per docs/release.md.
- **2026-11-11**: v0.8.0 (audit#20, authn#132). The AUDIT-4 lead ruled that
  every refusal of an identity that has already verified gets a row. Six
  request-writer denial reasons for authn, each denied with no status code,
  with authn's own meanings (authn@9e352bde, quoted in schema/v1.yaml):
  - the step-up, after the ID token verified: `stepup_not_enabled` (step-up
    is not enabled for the OIDCConfig, `spec.stepUp`), `insufficient_assurance`
    (the ID token's acr is not one of the step-up's acr values), and
    `stale_authentication` (no `auth_time`, or older than the step-up's
    maxAge);
  - a ServiceAccount login, after the TokenReview authenticated the caller:
    `not_a_service_account` (the authenticated username is not a
    ServiceAccount's), `no_mapping` (no mapping admits the ServiceAccount, an
    allowlist miss), and `ambiguous_mapping` (more than one does). The two
    mapping records name the mapping resource without a name, like
    `name_missing`.

  Not denial reasons: `AudienceMismatch` is part of verification (a counted
  pre-verification refusal, no row). `MappingLookupFailed` is a failure row
  carrying the apiserver's code for the lookup when it answered, and none when
  nothing answered. `StepUpMisconfigured` is a failure row with no status
  code. `http.response.status_code` is the authority's answer, never authn's
  own HTTP status. Additive, so a minor version per docs/release.md.
- **2026-11-11**: v0.7.0 (audit#18). Two request-writer denial reasons for
  authn's `/delegate`, which verifies the actor but refuses the subject
  token. The caller's answer is one cause either way (401
  SubjectTokenInvalid); the record keeps the two apart, as denied with no
  status code. `subject_token_expired` (routine): the token verified but has
  expired, or expires within authn's 1 s margin. `subject_token_invalid`
  (security-relevant): the token did not verify (a bad signature, an unknown
  or retired kid, a key retired to revoke tokens included, malformed, a wrong
  alg, or no exp). plumbing's jwtutil returns only ErrTokenExpired and
  ErrTokenInvalid for authn's local key set, so there is no finer split.
  Additive, so a minor version per docs/release.md: no record that was valid changes.
- **2026-11-11**: schema v1 for v0.6.0 (audit#12, audit#13; AUDIT-4,
  installer#410). Backward compatible: a test replays records v0.5.0's own
  `Emit` wrote (`testdata/v0.5.0`, generated by `testdata/v0.5.0/gen` on
  v0.5.0) and expects v0.5.0's own `auditschema` report, beside the v0.4.0
  replay. One rule is tighter, and no compatibility record meets it:
  - **No status code on a denied record** (audit#13).
    `http.response.status_code` is `not_when: denied`, so `Check` and the
    live query (`unexpected_http_response_status_code`) report it there.
    Schema v1 always defined the key as the authority's answer and `denied`
    as the writer's own refusal; no v0.4.0 or v0.5.0 compatibility record
    that is denied carries a code. A writer that wrote one now fails its
    `Check`, which makes this a tightening rather than a pure addition. It
    ships in a minor release because the AUDIT-4 lead ruled that a denied
    record carries no code, and no compatibility record carries one.
  - `krateo.audit.object_ref.content_sha256` (`Event.ContentSHA256`): the
    tamper-evidence anchor of a `create` or `update` (condition
    `content_write`), `c1:` and the lowercase hex SHA-256 of the object's
    canonical content in form **c1**. The form is fixed before the tag
    because changing it would invalidate every stored hash: any later change
    is `c2`, and `Check` refuses a prefix other than `c1` (format
    `content_hash`). `audit.ContentSHA256(group, resource, subresource, obj)`
    computes it from the request body as sent: a ConfigMap's `data` and
    `binaryData`, any other object's top-level fields but `apiVersion`,
    `kind`, `metadata` and `status`; plus, for every kind,
    `metadata.annotations` kept to the declared authorization annotations
    (`AuthorizationAnnotations()`, schema `content_annotations`:
    `authn.krateo.io/strategy`, `authn.krateo.io/groups`, from authn's
    `storage.AuthorizationAnnotations`; plumbing's `helm/v3/verdicts.go`
    declares none); object members that are null left out at every depth;
    as canonical JSON (sorted keys, no whitespace, minimal escaping,
    integers only). [schema.md](./schema.md) defines c1 and a test vector
    that `TestContentSHA256_Vector` computes. **Never on a credential
    target**: the schema's new `credential_targets` (core `secrets` with any
    subresource, `serviceaccounts/token`, `tokenreviews.authentication.k8s.io`;
    the schema lists the kinds checked and left out) and a key's
    `credential_free` make `Check` report it there as `not-for-target`, and
    the live query count it (`not_for_target_...`); `ContentSHA256` refuses
    the same targets (`ErrCredentialTarget`).
  - `krateo.audit.client.*` (`Event.Client`, a `ClientProvenance`), the
    client-asserted provenance of snowplow#1333's `X-Krateo-Provenance`
    header: `source` (`portal`), `agent_session_id`, `confirmation_id`,
    `confirmed_set.{count,irreversible,sha256,op}`, `requested_at`, and
    `rejected` (`oversize`, `encoding`, `version`, `schema`). Asserted (the
    asserted prefixes are now `krateo.audit.asserted.` and
    `krateo.audit.client.`), never identity, marked or required, never a
    target; request and action writers, on a write only. `source` is
    required beside any other client key; the confirmed set's four keys come
    together and `op` is below `count`. With `rejected`, no other client key
    may be written (`not_when: client_rejected`), and `Emit` writes it
    alone.
  - Request denial reasons `delegation_not_allowed` and
    `delegation_too_deep` (authn's `/delegate` refusals, authn#123) and
    `platform_group` (an identity source asserted a `krateo:` group; not
    `system_group`, a Kubernetes `system:` group), and `name_missing` (an
    identity source verified an identity but returned no username: an OIDC
    claim absent or empty, an OAuth RESTAction with no username, an LDAP
    entry with no uid; authn refuses it with 403. The record is denied, has
    no status code, and names the Secret resource without a name. It closes
    the LOW from authn#123's review, which recorded the case as a failure).
  - Populations `github.com/krateo-platformops/access-review/audit` and
    `github.com/krateo-platformops/identity-lifecycle/audit`, controller;
    the shared `github.com/krateo-platformops/audit` row stays for the rows
    written before each moved.
  - Populations `github.com/krateo-platformops/composition-dynamic-controller/audit`
    and `github.com/krateo-platformops/core-provider/audit`, controller, for
    core-provider's emitters (module paths from each go.mod). The cdc runs
    one Deployment per CompositionDefinition version, so its rows are
    selected by scope, not ServiceName; a population's new `note` says so
    under the table in [schema.md](./schema.md).
  - [schema.md](./schema.md): the generation range join (a reconcile at
    generation *G* covers the request writes in (*P*, *G*], *P* its
    previous reconcile's generation; every one is returned, none is picked)
    and the decider of a decision (acmp's Q6: no key; the actor of the
    request rows the join returns). The query is documentation; it is not
    run by a test.
  - Schema grammar: `not_when`, `credential_free` with `credential_targets`,
    `minimum` and `less_than` on an int key, the formats `sha256_hex`, `content_hash`,
    `uuid`, `opaque_id` and `rfc3339`. `Check` gains the reasons
    `not-for-target` and `out-of-range`; `KeySpec` gains `NotWhen`,
    `CredentialFree`, `Min` and `LessThan`. The generator refuses an unknown
    `not_when`, `not_when` equal to `only_when`, an unprefixed or repeated content annotation, `credential_free` with no
    targets, a format or bound on the wrong type, `less_than` naming no
    other int key, and an asserted key that is required, marked or a target.
  - docs/coverage.md is unchanged: its rows describe merged code, and
    access-review and identity-lifecycle still emit on the shared scope.
- **2026-11-11**: [coverage.md](./coverage.md), the cross-component audit
  inventory (audit#9; AUDIT-4, installer#410). One row per mutating path per
  component, in one table per writer class and one for the paths no writer
  records: what changes, the writer class, where the identity comes from,
  the status (audited, audited and non-conformant, not audited, or out of
  scope with its reason), the owner issue, and the scope, `krateo.action`,
  verb and outcomes where they are known. It covers snowplow, authn, the
  agent path (gateway, cert-replay-hop, kagent tools), the controllers (cdc,
  core-provider, rest-dynamic-controller, oasgen-provider, access-review,
  identity-lifecycle), the installer, the frontend and the readers. The
  2026-11-09 boundary rulings, the exclusions and the stated limit are
  written once; the kept deletion is the v0.5.0 key
  `denial_reason=kept_resource_policy`. A status describes merged code
  only. An owner's emit-site PR updates its rows in the same change. The
  page names no identity, not even a placeholder.
  `TestCoverage_EveryRowMeetsTheAcceptance` fails when a row has no owner
  issue or no out-of-scope reason, a writer class or status outside the
  closed sets, a scope that is not a population of its own writer in
  `schema/v1.yaml`, or an audited path with no scope, and when the page
  holds a placeholder such as `<user>`. Docs and a test only; no code or
  schema change.
- **2026-11-11**: schema v1 gains two keys, for v0.5.0 (audit#8, audit#10;
  AUDIT-4, installer#410). Additive: every v0.4.0 record stays valid (a test
  replays records v0.4.0's own `Emit` wrote and expects v0.4.0's own check
  report), and the v0.3 keys are still written beside their replacements: W1
  now closes in a later release, not in v0.5.0.
  - `krateo.audit.cause_ref.{api_group,api_version,resource,namespace,name,uid,generation}`
    (`Event.Cause`, a `CauseRef`): the object a controller **reconciled**,
    while `object_ref` names the object it **wrote**. Controller only (every
    other writer: not applicable); optional, and once a row names a cause its
    `api_version`, `resource`, `name` and `uid` are required. snowplow joins
    a controller row to the request that caused it on `cause_ref.uid` /
    `generation` = the request row's `object_ref.uid` / `generation`
    ([schema.md](./schema.md) has the query).
  - `krateo.audit.denial_reason` (`Event.DenialReason`): why the writer
    itself refused, only on a `denied` record (anywhere else `unexpected`),
    from a closed set **per writer class** (`values:` on a writer's
    requirement, `Requirement.Values`, generated `DenialReason*`
    constants). `request`: authn's refusals, its name guard
    (`name_reserved`, `name_claimed`, `name_held_legacy`,
    `name_provisioned`, `name_bound`, `system_group`) and its OIDC
    `allowedGroups` gate (`group_not_allowed`: a verified identity in none
    of the admitted groups, 403 GroupNotAllowed); `controller`: `kept_resource_policy`, a delete helm
    declined because of `helm.sh/resource-policy: keep` (verb `delete`,
    outcome `denied`). The kept deletion is that key, not a body value:
    `Check` reads attributes only.
  - authn is a `request` writer (the class now reads "a request a component
    served for a caller"), on its own scope
    `github.com/krateo-platformops/authn/audit`, with its background writes
    on `github.com/krateo-platformops/authn/audit/controller`. The generator
    refuses a scope listed twice: the live queries judge a scope's rows by
    the one writer it is listed under.
  - `audittest.AssertEnumsDetected`, the falsifier for the closed sets.
  - Go API: `audit.Requirement` gains `Values []string`, so it is no longer
    comparable with `==` (a struct holding a slice). No record changes; a
    caller that compared two `Requirement`s compares their fields instead.
  - [schema.md](./schema.md) shows the kept-deletion and pruned-child
    records as Go literals, copied by the generator from
    `contract_records_test.go`, whose tests emit and check them.
  - The generator refuses a requirement field it does not know. That found
    the `when` texts of three keys, which the YAML had cut at a comma ("a successful,
    non-dry-run write" read as "a successful"); they are quoted now. The
    texts are descriptive only: no rule changed.
- **2026-11-09**: audit schema v1 (installer#716), for v0.4.0.
  `schema/v1.yaml` is the one record contract: every attribute, its type and
  semconv status, and per writer class (request, gateway, action, controller)
  whether it is required, conditional, optional, not established or not
  applicable. `go generate` turns it into the `Key*` constants, the checker's
  rule table and [schema.md](./schema.md); a test fails when they are stale.
  New: `Check`/`CheckRecord`/`RequiredKeys`, `ParseClaim`, `Sanitize`,
  `WithLegacyKeys`, the `audittest` package and `cmd/auditschema`. `Emit` now:
  - **never drops a record**: one that lacks a key its writer must write is
    emitted without it, marked in `krateo.audit.incomplete` and counted under
    `krateo.audit.records.incomplete{marker}`. A record that names no actor is
    marked `actor`. `WithActor` sets the actor of a controller or tool
    executor. A caller that only bumps keeps every record and every attribute
    it emitted on v0.3;
  - sets the LogRecord EventName and Timestamp, and stamps
    `krateo.audit.schema_version=1`;
  - writes the new keys (`krateo.audit.outcome`, `krateo.audit.object_ref.*`,
    `krateo.audit.actor_class`, `verb`, `preview`, delegation, impersonation,
    `affected_user`, the request facts) and, during migration window W1, the
    v0.3 keys beside them with the same value (`outcome`, `k8s.resource.*`,
    `k8s.object.*`). v0.5.0 removes the v0.3 keys (postponed: see
    2026-11-11). `enduser.id` is written only when the caller sets
    `EndUserID`, as in v0.3, and never added;
  - makes every string valid UTF-8, at any depth (snowplow#1261: one invalid
    string made the OTLP exporter drop the whole batch);
  - writes `user.roles` as a string slice (an OTLP array of strings, as
    before), and an HTTP method semconv does not name (lowercase included)
    as `_OTHER`, with the method as given in `http.request.method_original`,
    so no v0.3 value is lost;
  - requires `krateo.audit.preview` for every Kubernetes target, `false` for
    a cluster-scoped one (installer#716 §2.4);
  - writes `krateo.audit.dry_run` (AUDIT-9). It is `true` from `Event.DryRun`,
    and `false` on the other write records of a declared request or action
    writer. Never on a read or a controller record, and never added to a v0.3
    caller's records;
  - marks the request recorded for the tail sampler,
    `krateo.audit.recorded=true` on its Server span, once the logger has
    taken a record. Through a `WithRecordedMarker` holder and
    `RecordedMiddleware`, or on the active span when no holder is installed
    and that span records. A marker that reaches no trace (no holder, and no
    span, an ended one or one that does not record) is counted under
    `krateo.audit.recorded_marker.unattached{reason}` and logged once per
    process at WARN; the record is still emitted.
  Every v0.3 field and constant still compiles; `Event.EndUserID` is
  deprecated.
- **2026-10-29**: requires Go 1.26 (`go 1.26.0`, was 1.25.6), and the module's
  own builds use `toolchain go1.26.10`. At go1.25.6, `govulncheck` reports seven
  standard-library vulnerabilities (`net/http`, `crypto/x509`, `net/url`) that a
  patched toolchain doesn't have; with go1.26.10 it reports none. Consumers
  should build with Go ≥ 1.26.10. No dependency, API or behaviour change.
- **2026-10-29**: `Emit` reduces `ServerAddress` to host[:port] before writing
  `server.address`. It drops any scheme, userinfo, path, query and fragment, so
  a caller that passes a full URL no longer writes the path or query (which can
  carry a token) into the 365-day trail. A value with no parseable host is
  omitted, never written raw. The API is unchanged; the emitted value changes
  only for callers that passed more than host[:port].
- **2026-10-29**: builds on the Logs API from `go.opentelemetry.io/otel/log`
  v0.21.0 onward. v0.21.0 moved the record value types (`KeyValue`, `Value`,
  `String`, `Int64`, ...) to `go.opentelemetry.io/otel/attribute`, so v0.1.0 did
  not compile in any program that used `otel/log` v0.21 or later, including the
  stable v1.47. The module now requires the lowest version that has the new
  types (otel v1.45.0, log and sdk/log v0.21.0), so consumers keep their own
  versions. CI builds and tests the package with `otel/log` v0.21.0, v0.22.0 and
  v1.47.0. The emitted record is unchanged: same attribute names, types and
  values.
- **2026-10-28**: initial version. Lifted from the identical emitters in the
  user-lifecycle and access-review controllers, and extended with the object
  identity fields (`k8s.object.uid`, `k8s.object.generation`,
  `k8s.object.resource_version`), `server.address` and
  `k8s.resource.subresource`. Tests run the real OTel Logs SDK pipeline.
