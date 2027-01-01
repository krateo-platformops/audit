---
type: Architecture
title: audit — coverage
description: The cross-component audit inventory (AUDIT-4, installer#410). Every mutating path of every Krateo component, per writer class, with its identity source, status, owner issue, and the scope, action, verb and outcomes its records carry.
resource: github.com/krateo-platformops/audit
tags: [library, audit, coverage, inventory]
timestamp: 2026-12-22T00:00:00Z
---

# Coverage

This page lists every path in Krateo that changes something. It is the
checked-in inventory that AUDIT-4 asks for ([installer#410]; this page is
[audit#9]). Each row is judged against [schema v1](./schema.md). Snowplow
owns this page. Each component's owner keeps that component's rows
correct.

There is one table per writer class, and one for the paths no writer
records. Each row is one mutating path of one component.

## Reading a row

| column | meaning |
|---|---|
| component | the process that performs the change |
| path (what changes) | the route, tool or reconcile step, and the object or endpoint it changes |
| writer class | `request`, `gateway`, `action`, `controller` or `pam`, as defined in [schema.md](./schema.md#writers). `—` means no writer records this path, by decision |
| identity source | where the emit site gets the actor |
| status | one of the five values below |
| owner issue | the issue that closes the gap, or the issue that records the decision. Where a merged PR added the emit site, it follows as `emit:` |
| scope | the instrumentation scope of the emitter's logger. It must be a population of the same writer in `schema/v1.yaml`, so that `auditschema sql` judges the rows by that writer's rules. A path that is audited names its scope |
| krateo.action | the action literal the records carry, spelled `...`. On a "not audited" row whose owner has an unmerged emitter, the literal it will write, as planned: `...` (owner#n), for example planned: `admissionpolicy.apply` (oasgen-provider#543). A planned literal on any other status is refused |
| verb | `krateo.audit.verb`, the verb sent |
| outcomes | the outcomes the path can record |

The four schema columns are blank where they aren't known yet. The owner
fills them in with the emit site.

The five status values:

- **audited**: the owner's default branch emits a schema v1 record on this
  path, and an owner test runs this path's real records through the
  schema's checker: `audittest.AssertConformant`, or `auditschema check`
  (the same `Check`) for a projected record, for every outcome the row
  lists (success, a refusal, a failure). The row names that test in its
  path, after "Conformance:" (v0.14.0). A row whose path says an outcome is
  "not proven" is not audited.
- **audited, conformance not yet proven** (v0.14.0): the owner's default
  branch emits a record on this path, but no owner test checks this path's
  own records yet, or not for every outcome it lists. A test of the shared
  recorder with records built by
  hand doesn't count, nor does one that passes when the path writes no
  record. The status never assumes conformance.
- **audited, non-conformant**: a record is emitted, but `Check` (or the
  schema's body rule) rejects it. The owner issue lists the gaps.
- **not audited**: the path changes something and no record is emitted.
- **out of scope (reason)**: no record, by a decision. The reason is
  written in the row, so no exclusion is inherited silently.

A status describes merged code only. An open pull request doesn't change a
status, and a plan, a branch or a deploy note never makes a path audited.
The row's owner issue links to the PR.

No identity appears on this page: component, path and object names only.
An object whose name embeds a user name is described in words ("the
user's clientconfig Secret"), never spelled out, not even with a
placeholder.

`TestCoverage_EveryRowMeetsTheAcceptance` enforces the column rules above:
the writer class, the status, the owner issue, the out-of-scope reason and
the scope. Of the identity rule, it enforces the shapes a pattern can
see: no placeholder in angle brackets, no email address, and no
clientconfig Secret spelled by its user-named name. A person's name has no
such shape, so keeping names off this page is a review rule.

## Owner rule

An owner's PR that adds, changes or removes an emit site updates that
component's rows here in the same change. When the emit site lives in
another repository, the PR body carries the new rows, and they land here,
in a PR that links it, before the work is reported as done. Owner issues
link back to [audit#9]. A new installer hook Job that writes is also added
to the AUDIT-5 list ([installer#411]) in the same PR ([installer#781]).

A component's own detail stays with the component. Snowplow's
[audit coverage](https://github.com/krateo-platformops/snowplow/blob/main/go/snowplow/docs/architecture/audit-coverage.md)
lists every attribute it writes and every route it serves. This page has
one row per path.

## Boundary rulings

These are the owner's rulings of 2026-11-09 ([installer#410], scope comment),
stated once here for every row below.

1. **Creates and deletes pass the ".spec changes" test** of AUDIT-7
   ([installer#413]). A create moves the desired state from absent to
   present, and a delete moves it from present to absent. Desired state,
   ruled by the AUDIT-4 lead on 2026-11-11 for [plumbing#106], is every
   top-level field except `apiVersion`, `kind`, `metadata` and `status`:
   `.spec` where it exists, and also ConfigMap and Secret `data`, `type` and
   `immutable`, RBAC `rules`, `subjects`, `roleRef` and `aggregationRule`
   (compared as sets), and an admission configuration's `webhooks`.
   **Content** is that desired state plus the authorization-bearing
   annotations and labels the schema declares
   ([schema.md](./schema.md#authorization-bearing-metadata):
   `audit.AuthorizationAnnotations()`, `audit.AuthorizationLabels()`),
   compared by key and value. A write that changes one of them, adds it
   or removes it is a content change, even with the desired state
   unchanged: authorization reads them. An undeclared annotation or label
   is metadata (v0.13.0, ruled by the AUDIT-4 lead on 2026-11-12).
2. **A kept deletion is a controller row.** That is a delete that helm
   declined because of `helm.sh/resource-policy: keep`. The row has verb
   `delete`, outcome `denied`, and `krateo.audit.denial_reason` =
   `kept_resource_policy` (v0.5.0, [audit#8]). The reason is that key, not
   a body value: `Check` reads attributes only
   ([schema.md](./schema.md#kept-deletions-and-pruned-children)).
3. **rest-dynamic-controller records every external mutating call it
   sends.** Each record carries the CR's uid and generation and the
   endpoint's `server.address`. `*.krateo.io` doesn't gate an external
   write: the external write is the action itself.
4. **Controller writes to RBAC, admission and credential Secrets are in
   scope**, as a named exception to [installer#413] condition 1 (target
   `*.krateo.io`). For these objects, condition 2 becomes "their rules,
   subjects or data changed".

## Naming a derived credential Secret

The rule below is for the records that name a credential Secret only by
deriving its name from a username, with no Secret in hand: a **refusal**
(a sign-in or step-up refused before anything was written) and a
**username check** (`authn.username.check`, which writes nothing). It is not
for a successful write: a write names its real target, the Secret the
apiserver created or updated, as `object_ref` names any written object (v0.14.0).
authn proves a Secret written before claims existed is the username's with
plumbing's `endpoints.OwnsSecret` (v1.58.0 `endpoints/names.go:73-81`)
before it writes it, and never replaces one that isn't, so the written
target is the username's own. This is the default path since [authn#148]
(released in authn 0.45.0, at `dc732f89`, under
`go/authn/internal/helpers/kube/config/`): the name guard's claimless
branch adopts such a Secret only when its certificate was issued to the
username, else refuses with `name_held_legacy` (`guard.go:158-166`), and
`Put` re-checks on a create answered 409, refusing with `ErrHeldByAnother`
(`storage/storage.go:194-216`). The derived name is plumbing's `endpoints.SecretName`:
`kubeutil.MakeDNS1123Compatible(username)` plus `-clientconfig`
(plumbing v1.51.0 `endpoints/endpoints.go:107-109`,
`kubeutil/dns1123.go:18-32`). The derivation lowercases the username, drops
every character outside `[-a-z0-9]` and any leading run that isn't `[a-z0-9]`,
and cuts the result to 63 characters (`kubeutil/dns1123.go:9`, `:27-29`). So
usernames that differ only in case, in characters the derivation drops, or
beyond its 63-character limit derive the same Secret name. A username made
only of dropped characters derives an empty name, and the Secret name
`-clientconfig`, which isn't a valid object name; the rule below never names
such a Secret, since the derivation changed the username.

On a refusal or a username check:

- `krateo.audit.object_ref.name` is the derived Secret name only when the
  derivation leaves the username unchanged
  (`MakeDNS1123Compatible(username) == username`).
- Otherwise the record names the Secret resource with no name, as a
  `name_missing` record does. A sign-in with such a username that an
  identity source chose is refused with `name_not_issued` (audit v0.10.0;
  authn#141 at `2fb07895`, `internal/helpers/kube/config/guard.go:57-65`, `:126`, `:143-152`). An administrator-provisioned name (a basic User, a
  ServiceAccount mapping) keeps signing in. Its refusals and checks stay
  nameless under this rule ([authn#140]); its successful writes name the
  Secret written.

A refused sign-in that stops before a Secret is in view (an unknown account, a wrong
password, a refused code or token) names no Secret at all: its target is the path of the
endpoint, and `affected_user` is the account on a wrong password only.

The reason is aliasing: a query for one user's Secret must never show checks
or refusals for names that weren't theirs. A successful write has no such
risk, since it names the object that was written.

## Exclusions

None of these is a row anyone emits. Each is a decision.

- **Installer hook Jobs** (shell `kubectl`) are out of AUDIT-4. The library
  can't reach them. Each Job is listed as an AUDIT-5 admission acceptance
  case ([installer#411], [installer#781]).
- **Authentication failures before verification** by authn are recorded, in
  a bounded way (authn 0.101.0, `go/authn/`). A refused sign-in is one record
  of the action the caller attempted: `authn.login.basic`, `authn.login.ldap`,
  `authn.login.oauth`, `authn.login.oidc`, `authn.stepup.oidc`, `token.exchange`
  or `grant.exchange` (`internal/auditlog/signin.go:155`; emit sites
  `internal/routes/auth/basic/login.go:155`, `ldap/login.go:136`,
  `oauth/login.go:152`, `oidc/login.go:190`, `exchange/exchange.go:170`,
  `pam/pam.go:263`). The outcome is `denied`, the reason one of
  `unknown_account`, `bad_credentials`, `ambiguous_account`, `code_rejected`,
  `id_token_rejected`, `subject_token_invalid`, `subject_token_expired` or
  `account_disabled` (`internal/auditlog/auditlog.go:359-400`; audit v0.26.0, the
  library of `go.mod` is v0.34.0). The record names no object: its target is the
  path of the endpoint, with no query for a basic login, and nothing the caller
  typed is written. Only a wrong password names an account, the one authn
  stores (`affected_user`), and only the right password of a disabled account
  names a caller (`signin.go:123-127`, `:178-185`). The ServiceAccount login
  (`authn.login.serviceaccount`) has no such record for a token the TokenReview did
  not authenticate.
  The records of callers nobody identified are grouped by a flood limit, per
  process (`internal/auditlog/limiter.go:11-24`, `:31-34`, `:72-109`): the
  group is the action, the reason and, for `bad_credentials` only, the account;
  the first five attempts of a group in a minute are written one by one, the
  rest are counted into one record per group, `sign-in refused, repeated`, with
  the count and the times of the first and the last (`limiter.go:129-146`),
  written when the window ends or at shutdown. A group holds at most 4,096
  accounts at once; past it an attempt joins the group of its action and reason
  with no account. A refusal of a known caller is always written one by one. A
  reader adds the summaries of every process. What is still not recorded: the
  other failures before verification, which show in authn's generic
  `http.server.request.count`, by route and status, when its metrics are on
  (`internal/telemetry/metrics_middleware.go`).
  snowplow refuses a caller before verification in its UserConfig
  middleware, before any handler runs: a missing, invalid or expired token,
  or one signed by a key authn no longer publishes (TokenMissing,
  TokenInvalid, TokenExpired, KeyNotPublished; snowplow `219a076e`,
  `go/snowplow/internal/handlers/middleware/credential_status.go:64-80`).
  Those are counted, never rows, and stay visible in the gateway's access
  log. The gateway is no exception: a hop it refuses before it has a verified
  identity is counted, never a row (the rule is the gateway writer's, in
  [schema.md](./schema.md#writers)). Not every snowplow 401 is one of them: a **verified** caller refused
  because its session or step-up credential Secret is missing
  (`session_credential_missing`, `step_up_required`;
  `credential_status.go:195-199`, via `userconfig.go:363-364`) gets a row,
  with its denial reason (audit v0.12.0). So does a **verified** token
  refused because its `aud` names only other recipients, or is an empty list
  ([snowplow#1596]; `audience_mismatch`, audit v0.17.0): the signature
  verified, so the sender is known. A token with no `aud` is accepted.
- **Tool-server actions that run on the tool server's own ServiceAccount**
  (the kagent helm, istio, cilium, argo and shell tools) can't be
  attributed to a person by any hop. No record can name the human, so
  nothing here records them.

## Known gap: `krateo.audit.preview` on a generated controller's record

A record of a generated controller (rest-dynamic-controller) carries no
`krateo.audit.preview`, and it is not marked: it is exempt. The controller has no
right to read Namespaces, and a new cluster-wide right for a key that decides
nothing was not given. A reader of the trail must not read the absence as
"not a sandbox". The way round, for the same object and generation: the record
of the click (snowplow's, which sets preview from its own Namespace reader) and
the record of the composition controller (core-provider's composition-dynamic-controller,
for each object a release writes: it sets preview from the label of that object's
Namespace, and leaves it unknown and marked when the Namespace cannot be read)
both carry preview for that namespace.

## Stated limit

Content parity with the Kubernetes apiserver's audit log is reachable. A
completeness guarantee isn't, without admission (AUDIT-5,
[installer#411]). The apiserver's audit log is written by the thing being
protected. Krateo's trail is written by each component that performs an
action, so a path that fails to emit leaves no trace, and nothing else
notices. Present the trail as "what each component did, and for whom",
never as a record of everything that happened to an object.

## request (H)

snowplow writes with this library since [snowplow#1348] (merged
2026-11-11), on audit v0.6.0 (`go/snowplow/go.mod:15`). The rows below cite
snowplow's `main` at `219a076e`, relative to `go/snowplow/`.

- **The writer.** `internal/support/audit/audit.go` builds the Emitter
  declared as the request writer (`New`, `:201-207`), on the scope at `:75`.
- **What every record gets.** `Emit` (`:237-253`) adds the actor, the
  `.dryRun` action suffix, the received request's source IPs, User-Agent and
  URI, and the target's preview flag.
- **The actor.** `setActor` (`:271-288`) reads the actor only from the JWT
  the UserConfig middleware verified. Its class comes from the signed
  `principal` claim, through `ParseClaim`, and is never defaulted. A
  delegated token adds `on_behalf_of` and `delegation`.
- **Outcomes.** A dialled write's outcome, code and body come from what was
  observed at the dial (`internal/credhttp/answer.go:119-133`, `Outcome`). A
  destination snowplow's policy refused is `denied` with no code. The
  `destination_refused` reason is not yet written: that is
  [snowplow#1381]'s.
- **Agents.** An agent's `/call` records are written on the same scope, as
  the action writer (T), per the population. They are not listed apart.
- **A public visitor** ([snowplow#1393], merged; snowplow `main` at
  `8b728b17`). With the opt-in public identity on, a request with no
  Authorization header field at all (`tokenless`,
  `internal/handlers/middleware/public_identity.go:124`) is served as user
  `krateo:public`, group `system:unauthenticated` (`:76`, `:79`, `:149`),
  by impersonation, through the same routes and emit sites as the rows
  below. Its records name that user and no actor class: `setActor`
  (`internal/support/audit/audit.go:269`, `:279`) finds no `principal`
  claim, so each is marked `actor_class`. audit v0.15.0 adds the class for
  it, `public` (audit#38), which snowplow writes once it adopts v0.15.0;
  the rows' statuses describe merged code and don't change until then.
- **Tests.** snowplow's arms run `audittest.AssertConformant` on every
  record shape: the `AssertConformant` calls at
  `internal/handlers/audit_parity_1291_test.go:146` and `:228`, and
  `internal/resolvers/restactions/api/stage_audit_parity_1291_test.go:208`.
- **Gaps `Check` can't see.** Where a row is non-conformant, the record
  names something other than what the schema defines: the object dialled, or
  the request that was served. [snowplow#1379] (open) moves the writer to
  v0.10.0 and closes the `/call` and `/export` gaps. Those rows are pending
  it.

authn emits on `main` (authn@3dd1695b, audit v0.14.0 in `go/authn/go.mod:26`;
[authn#123], [authn#131] and [authn#133] merged). The rows below cite authn's code at that commit,
relative to `go/authn/`; the recorders are in `internal/auditlog/`. A
login's target is the credential Secret authn wrote (or, refused or failed
before the write, the one it would have written), its verb is the verb
authn sent for that Secret, and its method follows from that verb
(`auditlog.go:118-137`, `methodOf` at `:155-169`). A refusal carries no
status code (`auditlog.go:105-109`, `:113`). The query of the request authn
served is dropped except the parameters its route reads, so no OAuth or OIDC
`code` or `state` reaches the record (`auditlog.go:171-202`). The CSR that a
login creates, approves and deletes is an intermediate step, not a row.
ui-token-hop's own `POST` to authn's LoginURL, which mints the bearer it
then sends on, is one of these logins: the login rows cover it. A
`/delegate` record is shaped as a Kubernetes TokenRequest: verb `create`,
method `POST`, on the `token` subresource of the actor's
`serviceaccount.authn.krateo.io` mapping, with no status code, since authn
issues the token itself (`internal/auditlog/delegate.go:39-44`, `:59-60`);
the verb `get` in [authn#119]'s text is superseded by it. A ServiceAccount
caller the TokenReview verified but that no single mapping admits is
recorded on the mapping resource without a name and with no verb, so its
actor class, verb, method and preview are marked incomplete by design
(`internal/auditlog/mapping.go:29-68`; authn's own arm allows exactly those
four, `internal/routes/auth/serviceaccount/login_audit_test.go:94`). The
rows cite authn's `main` at `3dd1695b` (after [authn#136], [authn#146], [authn#147], [authn#150]
to [authn#153] merged), for both the emit sites and the conformance evidence:
a test that drives the real route or controller and runs `AssertConformant`
on what it records. The recorder's own tests in `internal/auditlog/` build
the event by hand and don't count. audit v0.15.0 adds what authn will
write next: the verified identity's claim on the sign-in rows (the logins,
the ServiceAccount login, OIDC step-up), `krateo.audit.identity.claim`
(audit#37), and, for `/delegate` with an identity provider's subject
token ([authn#155], open), the issued token's audience,
`krateo.audit.token.audience`, and two denial reasons,
`subject_not_signed_in` and `audience_not_allowed`. authn writes none of
them at `3dd1695b`, so no row's status changes until it does.
audit v0.16.0 adds one more `/delegate` denial reason authn will write,
`subject_not_a_person` ([authn#165]): a verified identity-provider subject
token that carries no user session (a service account's). It changes no
row's status until authn writes it.
audit v0.18.0 adds three more denial reasons authn will write on the
namespace-scoped `/delegate` refusals, `namespace_not_allowed`,
`namespace_unavailable` and `ttl_exceeds_policy` ([authn#207]). It changes no
row's status until authn writes them.
audit v0.20.0 adds the grant exchange and the token exchange
([authn#226] is the owner issue; the grant exchange's emit site is merged,
[authn#225]): two `krateo.action` literals, `grant.exchange` and
`token.exchange`, seven request-writer denial reasons (`grant_not_found`,
`grant_expired`, `grant_revoked`, `grant_not_active`, `grant_not_approved`,
`requester_mismatch`, `credential_grant_mismatch`) and one key,
`krateo.audit.approver.user.name`. Until authn writes the reasons it records
each as `invalid_request`, which stays valid. authn's printed 31-key success set conforms except for the approver, which
authn adds in its next release. The grant exchange's key sets are
as authn printed them from its own emitter, each run through
`audit.CheckRecord` for the request writer with no violation (no trace
context; verb `create`; object `breakglass.krateo.io/v1alpha1` `grants`,
subresource `credential`, kind `Grant`; actor class `human`; `preview` false;
no status code, on a success too, since authn issues the credential itself and
no authority answers):

- success, 31 keys: `event.name`, `http.request.method`, `k8s.object.uid`,
  `k8s.resource.group`, `.kind`, `.name`, `.resource`, `.subresource`,
  `.version`, `krateo.action`, `krateo.audit.actor_class`,
  `krateo.audit.dry_run`, `krateo.audit.no_trace_context`,
  `krateo.audit.object_ref.api_group`, `.api_version`, `.kind`, `.name`,
  `.resource`, `.subresource`, `.uid`, `krateo.audit.outcome`,
  `krateo.audit.preview`, `krateo.audit.schema_version`, `krateo.audit.verb`,
  `krateo.request.received_time_unix_nano`, `krateo.request.source_ips`,
  `krateo.request.uri`, `outcome`, `session.id`, `user.name`, `user.roles`.
- denied after the grant was read, `grant_not_approved`, 32 keys: the success
  set and `krateo.audit.denial_reason`.
- denied before the grant is read (step-up missing), 30 keys: that set without
  `k8s.object.uid` and `krateo.audit.object_ref.uid`.
- denied `grant_not_found`, 30 keys, printed from authn's code later: the same
  set as the step-up refusal (no uid keys).
- failed, the grant read failed, 29 keys, printed from authn's code later: the
  30-key set without `krateo.audit.denial_reason`.
- failed after the grant read, 31 keys, printed from authn's code later: the
  success set, outcome `failure`.

`krateo.audit.approver.user.name` is on none of the printed sets: authn does not
write it yet. It is the approver's username, required on a success (so the
printed success set conforms once authn writes the approver) and, on a
`grant_not_approved` refusal, optional: present only for a self-approval and
absent when nobody approved.

| component | path (what changes) | writer class | identity source | status | owner issue | scope | krateo.action | verb | outcomes |
|---|---|---|---|---|---|---|---|---|---|
| snowplow | `POST`, `PUT`, `PATCH`, `DELETE /call`: an object, written with the caller's own credential. Emit: `internal/handlers/call.go:242-275`, the record built by `requestAuditEvent` (`internal/handlers/audit_event.go:34-48`); routes `main.go:268-298` | request | the caller's JWT, verified by the UserConfig middleware and read from the request context (`audit.go:271-288`) | audited, non-conformant: the object recorded can differ from the object dialled, for a name or subresource that is not one path segment ([snowplow#1257]), and a create can record the query's name instead of the object the apiserver wrote ([snowplow#1378]). Pending [snowplow#1379] | [snowplow#1257], [snowplow#1378]; fix: [snowplow#1379]; emit: [snowplow#116], [snowplow#1348] | `github.com/krateo-platformops/snowplow/audit` | `call` | create, update, patch, delete (`audit.KubernetesVerb` on the dialled URI, `call.go:262`) | success, failure, denied (a refused destination, `answer.go:126-128`) |
| snowplow | `POST`, `PUT`, `PATCH /call/dry-run`: nothing persisted; the apiserver admits or refuses the write. Emit: as `/call` (`call.go:264`, `ev.DryRun`); the suffix `audit.go:242-244`; routes `main.go:291-296` | request | as `/call` | audited, non-conformant: as `/call`. Pending [snowplow#1379] | [snowplow#1257]; fix: [snowplow#1379]; emit: [snowplow#461], [snowplow#1348] | `github.com/krateo-platformops/snowplow/audit` | `call.dryRun` | create, update, patch | success, failure, denied |
| snowplow | a RESTAction `api[]` stage with a write verb, dialled by a customer request (`GET /call`, `POST /call/read`, `/export`): the caller's apiserver object (no `endpointRef`), or a named endpoint (`server.address`). Emit: `internal/resolvers/restactions/api/stage_audit.go:179-183`, the record built by `stageAuditEvent` (`:102-164`); only a customer's own resolve (`:107-109`). Conformance: `internal/resolvers/restactions/api/stage_audit_parity_1291_test.go:208` (`TestAudit1291_Stage_P_C_V_EveryShapeKeepsItsKeysAndConforms`) runs `AssertConformant` on the records of real `/call` resolves | request | the request's verified caller; one record per dialled call | audited | the endpointRef a stage dialled through, audit v0.12.0's `krateo.audit.endpoint_ref.*`, not yet written: [snowplow#1283]; emit: [snowplow#902], [snowplow#1348] | `github.com/krateo-platformops/snowplow/audit` | `restaction`, `restaction.dryRun` | the stage's write verb (the apiserver's for an apiserver object, `:139`; else the lowercase method, `:153`) | success, failure, denied (a refused destination) |
| snowplow | `GET`, `POST /export`: nothing changes; data leaves as a file built from the caller's own `/call`. Emit: `internal/handlers/export.go:249-264` (`auditExport`), called after a render or send (`:271`, `:300`); routes `main.go:313-326` | request | as `/call` | audited, non-conformant: the exits before the render emit nothing: an unsupported format or mismatched header labels (`export.go:174-186`), a failed page from the `/call` lane, a row path that does not evaluate, or the page collection (`:213-237`) ([snowplow#986]). Pending [snowplow#1379] | [snowplow#986]; fix: [snowplow#1379]; emit: [snowplow#116], [snowplow#1348] | `github.com/krateo-platformops/snowplow/audit` | `export` | get (the read its `/call` lane dials, `audit_event.go` `dialledVerb`) | success, failure |
| snowplow | `POST /debug/shadow-parity`: toggles a per-process dark parity measurement; it can't change an authorization verdict (`internal/handlers/debug_shadow_parity.go:92-100`, `rbac.SetShadowParityEnabled`). Its target is the non-resource path, `url.path` (audit v0.12.0). No emit; route `debug_routes.go:308` | request | the caller's JWT (RefreshAuth), authorized for verb `post` on the path by DebugAuthz (`debug_routes.go:208-216`, since [snowplow#1362]) | not audited | [snowplow#909] | | `debug.shadowParity` | post | success; denied (`rbac_not_allowed`, audit v0.13.0: DebugAuthz's own `rbac.EvaluateRBAC` verdict on the non-resource URL refused the caller, `internal/handlers/middleware/debugauthz.go:85-88`, `:93-99`; no status code) |
| snowplow | a verified caller refused because its session or step-up credential Secret is missing (`internal/handlers/middleware/credential_status.go:195-199`, via `userconfig.go:363-364`) | request | the verified token | not audited | [snowplow#1381] | | | | denied (`session_credential_missing`, `step_up_required`) |
| snowplow | a verified token refused for the wrong audience: its `aud` names only other recipients, or is an empty list (a token with no `aud` is accepted); UserConfig and RefreshAuth, before any handler (snowplow#1596) | request | the verified token (plumbing returns its claims with `ErrAudienceMismatch`) | not audited | [snowplow#1596] | | | | denied (`audience_mismatch`) |
| snowplow | a RESTAction write stage in a background resolve (the refresher, a cohort seed, a prewarm, a demand revalidation, or a background hop: a `/call` snowplow makes to itself for one of them), refused before the dial (`internal/resolvers/restactions/api/background_write.go:155-173`; origins `internal/cache/background_writes.go:129-144`). The stage record is written only for a customer's own resolve (`stage_audit.go:107-109`) | request | none: no person is behind it | out of scope (nothing is sent, and no one requested it: background work has no requester and writes no record, [snowplow#903], [snowplow#1381]) | [snowplow#1381] | | | | |
| snowplow | a RESTAction write stage in an export's resolve (`GET`, `POST /export`: the export's read is not the customer's own write), refused before the dial (`background_write.go:155-173`; origin `internal/cache/background_writes.go:145-147`, [snowplow#970]) | request | the export's verified caller: the refused write had a requester | not audited | [snowplow#1381] | | | | denied (`write_refused`) |
| snowplow | a RESTAction write stage in an inline dry-run draft (`POST /call/read`): refused before egress (`internal/resolvers/restactions/api/resolve.go:831-840`, [snowplow#443]) | request | the caller | not audited | [snowplow#1381] | | | | denied (`dry_run_not_executed`) |
| snowplow | a RESTAction write stage refused or abandoned before the dial, in a customer's resolve. The refusals: a refused destination (`internal/credhttp/send.go:371`), a per-user credential Secret named as the endpointRef (`api/per_user_ref.go:52-56`), a malformed endpointRef (`api/endpoints.go:125-127`, `:150`), the internal identity context (`api/provenance.go:32-38`), a write verb on a UAF-governed stage (`api/uaf_non_read.go:66-69`), a failed dependency (`api/dependent_write.go:49`), an invalid path or a failed template (`api/undialled_write.go:70-90`). Also an endpoint Secret the apiserver answered NotFound or Forbidden for | request | the caller | not audited | [snowplow#1381] | | | | denied, each with its reason (`destination_refused`, `per_user_credential_ref`, `endpoint_ref_malformed`, `internal_identity_context`, `uaf_on_write_verb`, `dependency_failed`, `invalid_path`, `template_error`); failure with the apiserver's code for the Secret's NotFound or Forbidden |
| authn | basic, LDAP, OAuth and OIDC login: creates or updates the user's clientconfig Secret. Emit: `internal/routes/auth/basic/login.go:154`, `ldap/login.go:135`, `oauth/login.go:212`, `oidc/login.go:96`; recorder `internal/auditlog/auditlog.go:88-116`; literals `auditlog.go:33`, `:38`, strategies `internal/helpers/kube/config/storage/identity.go:54-57`. Conformance: at authn@3dd1695b, under `internal/routes/auth/`, `auditlogtest.Only` (`internal/auditlog/auditlogtest/auditlogtest.go:37-43`; `OnlyWriteFailed`, `:74-76`, calls it) runs `AssertConformant` on the record the real route writes: basic success `basic/login_test.go:273`, denied `:311`, failure `:335`; LDAP through `loginAs` (`ldap/login_test.go:243`), denied driven by `TestLoginRefusalAfterTheBindIsRecorded` (`:417`); OAuth success `oauth/subject_test.go:99`, failure `:147`, denied `:164` (`TestLoginRefusalIsRecorded`, `:154`); OIDC success `oidc/allowedgroups_test.go:93`, denied `:107`, failure `:140` | request | the identity the strategy verified, class human (each call passes `jwtutil.PrincipalHuman`); a row only after verification | audited | [authn#119]; emit: [authn#123]; refusal reasons: [authn#131] | `github.com/krateo-platformops/authn/audit` | `authn.login.basic`, `authn.login.ldap`, `authn.login.oauth`, `authn.login.oidc` | the verb sent for the Secret | success, denied (`auditlog.go:268-278`), failure |
| authn | ServiceAccount login: creates or updates the clientconfig Secret owned by the mapping. Emit: `internal/routes/auth/serviceaccount/login.go:126`; recorder `auditlog.go:88-116`. Conformance: at authn@3dd1695b, `auditlogtest.Only` (`internal/auditlog/auditlogtest/auditlogtest.go:37-43`; `OnlyWriteFailed`, `:74-76`, calls it) runs `AssertConformant` on the record the real route writes: success `internal/routes/auth/serviceaccount/handler_test.go:153`, denied `login_audit_test.go:139`, failure `:152` (`TestIssuanceOutcomesAfterTheMappingAreRecorded`) | request | the ServiceAccount the TokenReview verified, of its mapping's declared class | audited | [authn#119]; emit: [authn#123] | `github.com/krateo-platformops/authn/audit` | `authn.login.serviceaccount` | the verb sent for the Secret | success, denied, failure |
| authn | a ServiceAccount the TokenReview verified, refused or failed at the mapping lookup, on `/serviceaccount/login` and `/delegate`: names the mapping resource without a name, no verb. Emit: `internal/routes/auth/serviceaccount/login.go:104` and `internal/routes/delegate/delegate.go:126`, through `RecordUnmapped` (`serviceaccount/login.go:259-272`); recorder `internal/auditlog/mapping.go:41-68`. Conformance: `internal/routes/auth/serviceaccount/login_audit_test.go:93` (`TestRefusalsAfterVerificationAreRecorded`) and `internal/routes/delegate/delegate_test.go:427` (`TestActorRefusalsAfterVerificationAreRecorded`) run `AssertConformant` on the records the real routes write (at authn@3dd1695b) | request | the TokenReview's username; actor class, verb, method and preview marked incomplete by design | audited | [authn#119]; emit: [authn#133] | `github.com/krateo-platformops/authn/audit` | `authn.login.serviceaccount`, `authn.delegate` | none (marked) | denied (`no_mapping`, `ambiguous_mapping`, `not_a_service_account`, `mapping.go:16-27`), failure with the apiserver's answer to the lookup (`:62-64`) |
| authn | OIDC step-up: creates or updates the user's step-up clientconfig Secret. Emit: `internal/routes/auth/oidc/stepup.go:260`; recorder `auditlog.go:88-116`; literal `auditlog.go:34`. Conformance: at authn@3dd1695b, `auditlogtest.Only` (`internal/auditlog/auditlogtest/auditlogtest.go:37-43`; `OnlyWriteFailed`, `:74-76`, calls it) runs `AssertConformant` on the record the real route writes: a granted step-up, `internal/routes/auth/oidc/stepup_test.go:278` (`TestStepUpGrantsAShortLivedCredential`, `:250`), its refusals and a failure, `:338`, allowedGroups checked first, `:429`, and the allowedGroups refusal of a step-up, `oidc/allowedgroups_test.go:125` | request | the identity the IdP verified, class human | audited | [authn#119]; emit: [authn#123]; post-verification refusals: [authn#133] | `github.com/krateo-platformops/authn/audit` | `authn.stepup.oidc` | the verb sent for the Secret | success, denied (`stepup_not_enabled`, `insufficient_assurance`, `stale_authentication`, `auditlog.go:279-282`), failure |
| authn | `POST /delegate`: signs a delegated JWT for an actor its mapping admits; recorded as a create on the mapping's `token` subresource. Emit: `internal/routes/delegate/delegate.go:133`, `:142`, `:150`, `:168`, `:172`; recorder `internal/auditlog/delegate.go:49-97`; literal `auditlog.go:32`. Conformance: at authn@3dd1695b, `auditlogtest.Only` (`internal/auditlog/auditlogtest/auditlogtest.go:37-43`) runs `AssertConformant` on the record the real route writes, `internal/routes/delegate/delegate_test.go:185` (an issued token), `:277` (a signing failure), `:293`, `:373` (refusals); its mapping-lookup refusals, `:427` | request | the actor, of its mapping's class; the subject goes to `on_behalf_of`, the chain to `delegation` (`delegate.go:86-94`) | audited | [authn#119]; emit: [authn#123]; subject-token refusals: [authn#131] | `github.com/krateo-platformops/authn/audit` | `authn.delegate` | create | success, denied (`delegation_not_allowed`, `subject_token_expired`, `subject_token_invalid`, `delegation_too_deep`, `delegate.go:22-34`), failure |
| authn | the grant exchange: a person exchanges a credential for one bound to an approved grant, recorded as a create on the grant's `credential` subresource (`breakglass.krateo.io/v1alpha1`, `grants`, kind `Grant`). Emit site merged as [authn#225] (authn@23172cc); the key sets, from authn's own emitter, are listed above the table. No status code, success included. Conformance: authn ran each printed set through `audit.CheckRecord` for the request writer, 0 violations, from a test run; the owner test and its file:line are not yet named here | request | the requester, the verified token's user, class human; the approver (`krateo.audit.approver.user.name`), required on a success (conforms once it writes the approver) and on a `grant_not_approved` self-approval only | audited, conformance not yet proven | [authn#226]; emit: [authn#225] | `github.com/krateo-platformops/authn/audit` | `grant.exchange` | create | success, denied (`grant_not_found`, `grant_expired`, `grant_revoked`, `grant_not_active`, `grant_not_approved`, `requester_mismatch`, `credential_grant_mismatch`; today `invalid_request`), failure (no denial reason) |
| authn | the token exchange: a person's own fresh credential is exchanged for a short token bound to one configured audience, with no delegation and no mapping object. The record carries the one audience issued in `krateo.audit.token.audience`, required on a success. Written by authn 0.75.0 when an audience is configured (off by default). Key sets as authn printed them from its emitter, each passing `AssertConformant`: every outcome carries event.name, http.request.method, krateo.action, krateo.audit.actor_class, krateo.audit.dry_run, krateo.audit.no_trace_context, krateo.audit.outcome, krateo.audit.preview, krateo.audit.schema_version, krateo.audit.verb, krateo.request.received_time_unix_nano, krateo.request.source_ips, krateo.request.uri, outcome, session.id, url.path (`/exchange`, no query), user.name, user.roles (18); issued adds krateo.audit.token.audience (19); denied `audience_not_allowed` adds the denial reason and the requested audience (20); denied `step_up_required`, `stale_authentication` or `invalid_request` adds the denial reason (19); failed has the shared set (18). No object_ref or k8s.* key and no status code; no record when the bearer is missing or does not verify | request | the person whose credential is exchanged | audited, conformance not yet proven | [authn#226] | `github.com/krateo-platformops/authn/audit` | `token.exchange` | | success, denied, failure |
| authn | a refused sign-in before verification: an unknown account, a wrong password, an ambiguous account, a refused code, an ID token or a subject token that did not verify, the right password of a disabled account; one record, grouped by a flood limit past five a minute (authn 0.101.0: `internal/auditlog/signin.go:155`, `limiter.go:72-109`; emit sites listed in Exclusions) | request | none for an unknown caller; the caller for a disabled account | audited, conformance not yet proven | [authn#119] | `github.com/krateo-platformops/authn/audit` | `authn.login.basic`, `authn.login.ldap`, `authn.login.oauth`, `authn.login.oidc`, `authn.stepup.oidc`, `token.exchange`, `grant.exchange` | per route (the method of the request) | denied |
| authn | `POST /usernames/check`: whether a username is free; a read of the checked name's clientconfig Secret, verb get. Merged as [authn#136], with the claimant's results from [authn#146]; at authn@3dd1695b (audit v0.14.0): route `internal/routes/usernames/check.go:129-204`, recorder `internal/auditlog/usernames.go:60-100`, literal `usernames.go:16`. Conformance: `internal/routes/usernames/check_audit_test.go:51` runs `AssertConformant` on every record the real route writes (`TestCheckRecords`, `TestCheckRefusalRecords`, `TestCheckMappingLookupRecords`, and the claimant's results, `claimant_test.go:126`, `TestCheckWithAClaimantRecords`) | request | the caller's mapping, of its declared class (`usernames.go:66-67`, `:81-82`); an unmapped caller as in the mapping-lookup row (`check.go:150`) | audited | [authn#136]; claimant results: [authn#146] | `github.com/krateo-platformops/authn/audit` | `authn.username.check` | get | success with `krateo.audit.check_result` (`check.go:195`, `checkResult` `:237-242`; with a claimant in the request, `name_claimed_by_claimant` or `name_claimed_by_another` for a claimed name (`claimedResults`, `:227-231`), never the claimant: the request's `claimant` (`:53-57`, `:64-68`), read by `readRequest` (`:267-291`) into a claim (`Claimant.claim`, `:79-87`) that `config.CheckUsernameFor` compares, `internal/helpers/kube/config/availability.go:94-162`, the comparison `:105-114`), denied (`username_check_not_allowed`, `check.go:163`; `invalid_request` for an unreadable body, one with no username, or a claimant that names no identity, `check.go:172`, naming the Secret resource with no name, and a derived name only as "Naming a derived credential Secret" says), failure (`check.go:180`, `:189`) |
| authn | an administrator moves a username to the same person's new account; one record at the end of the call | request | the caller, from their own verified token | not audited | [authn#330] | `github.com/krateo-platformops/authn/audit` | planned: `authn.username.move` (authn#330) | | success, denied, failure |
| authn | authn can retire a username (`authn.username.retire`): only the name is kept, and nobody gets it; one record at the end of the call | request | the caller's verified ServiceAccount token | not audited | — | `github.com/krateo-platformops/authn/audit` | | update | success, denied, failure |
| kagent-controller | its REST writes (sessions, runs, agent edits), reached from the kagent UI through ui-token-hop and the agent gateway | request | the Krateo bearer ui-token-hop mints and swaps in | not audited | [kagent#31] | | | | |

## gateway (G)

These rows are written by the observability collector's
`logs/gateway-audit` projection, merged as `4da2a25` in
otel-collector-daemonset 0.1.27. 0.1.28 (`a73bda4`, [observability#158])
also counts every gateway record it does not project. The projection reads
the access-log facts agentgateway-policies emits (0.2.28 or later for
complete records). `krateo.action` is `gateway.` followed by the protocol (`a2a`, `mcp`, `llm`). The verb is the
lowercase HTTP method the gateway proxied, and every acting hop on these
paths is a `post`. A hop the gateway refused before dialing still names its
target: `server.address` is the route's configured backend. Every row is
tested in observability's `check-gateway-audit` workflow against the real
agentgateway's output with `auditschema check -writer gateway`.
A hop refused before the gateway verified the caller has no row; see the
gateway writer in [schema.md](./schema.md#writers).
[observability#156] tracks the remaining test gaps. The live
`auditschema sql` check follows the roll.

| component | path (what changes) | writer class | identity source | status | owner issue | scope | krateo.action | verb | outcomes |
|---|---|---|---|---|---|---|---|---|---|
| agent gateway | an A2A call to an agent (a request with an `a2a.method`). Conformance: observability@f4659c1a `tests/gateway-audit-docker.py:281-300` runs the collector's projection and checks every projected record with `auditschema check -writer gateway` (CI: `.github/workflows/check-gateway-audit.yaml`). Its input, `tests/fixtures/gateway-access-log.otlp.jsonl`, was captured from agentgateway v1.5.0 running agentgateway-policies' rendered access-log CEL (`gateway-audit-docker.py:4-6`); the denied and failure hops are variants the script derives from those records. CI doesn't regenerate the capture, so a proxy or CEL change needs a re-capture | gateway | the token the gateway verified: `principal` and the `act` chain; `user.name` is the outermost actor | audited | [observability#138], [agentgateway-policies#79]; emit: [observability#155] | `github.com/krateo-platformops/observability/gateway-audit` | `gateway.a2a` | the lowercase method proxied (`post` for this path) | `success`, `failure` (the backend answered 4xx/5xx, the gateway failed to reach it, or another gateway-side failure), `denied` (the gateway itself refused: authentication, authorization, rate limit, guardrail, overload) |
| agent gateway | an MCP `tools/call`, `resources/read` or `prompts/get`, and any MCP method on neither the projected nor the excluded list. Conformance: observability@f4659c1a `tests/gateway-audit-docker.py:281-300` runs the collector's projection and checks every projected record with `auditschema check -writer gateway` (CI: `.github/workflows/check-gateway-audit.yaml`). Its input, `tests/fixtures/gateway-access-log.otlp.jsonl`, was captured from agentgateway v1.5.0 running agentgateway-policies' rendered access-log CEL (`gateway-audit-docker.py:4-6`); the denied and failure hops are variants the script derives from those records. CI doesn't regenerate the capture, so a proxy or CEL change needs a re-capture | gateway | as above | audited | [observability#138], [agentgateway-policies#79]; emit: [observability#155] | `github.com/krateo-platformops/observability/gateway-audit` | `gateway.mcp` | the lowercase method proxied (`post` for this path) | `success`, `failure` (the backend answered 4xx/5xx, the gateway failed to reach it, or another gateway-side failure), `denied` (the gateway itself refused: authentication, authorization, rate limit, guardrail, overload) |
| agent gateway | an LLM completion. Conformance: observability@f4659c1a `tests/gateway-audit-docker.py:281-300` runs the collector's projection and checks every projected record with `auditschema check -writer gateway` (CI: `.github/workflows/check-gateway-audit.yaml`). Its input, `tests/fixtures/gateway-access-log.otlp.jsonl`, was captured from agentgateway v1.5.0 running agentgateway-policies' rendered access-log CEL (`gateway-audit-docker.py:4-6`); the denied and failure hops are variants the script derives from those records. CI doesn't regenerate the capture, so a proxy or CEL change needs a re-capture | gateway | as above | audited | [observability#138], [agentgateway-policies#79]; emit: [observability#155] | `github.com/krateo-platformops/observability/gateway-audit` | `gateway.llm` | the lowercase method proxied (`post` for this path) | `success`, `failure` (the backend answered 4xx/5xx, the gateway failed to reach it, or another gateway-side failure), `denied` (the gateway itself refused: authentication, authorization, rate limit, guardrail, overload) |
| agent gateway | a plain HTTP hop (protocol `http`), such as ui-token-hop's `/api/...` traffic to kagent-controller | gateway | as above | out of scope (not projected: the write is recorded where it is applied, at kagent: not audited yet, kagent#31; counted in `krateo.gateway_audit.excluded` by protocol, route and method) | [observability#138], [kagent#31]; emit: [observability#158] | | | | |
| agent gateway | MCP session plumbing, agent-card fetches, model listing, and requests that matched no route | gateway | as above | out of scope (not an acting hop; counted in `krateo.gateway_audit.excluded`) | [observability#138] | | | | |

## action (T)

The action record at cert-replay-hop is snowplow's to build. It shares the
gateway's TraceId once the agent propagates the inbound A2A trace context
to the tool call (part 2 of [kagent#31]).

| component | path (what changes) | writer class | identity source | status | owner issue | scope | krateo.action | verb | outcomes |
|---|---|---|---|---|---|---|---|---|---|
| cert-replay-hop | the apiserver write a `k8s_*` tool sends, forwarded under `TOKEN_PASSTHROUGH` | action | the token the hop verifies, per event; `WithActor` is never used, because it would name the hop's ServiceAccount | not audited | [agentgateway-policies#79], [kagent#31] | | | | |
| observability | a test record on each way a record takes to the audit table (`audit.test`); it changes nothing | action | the sender's own ServiceAccount (`WithActor`) | not audited | — | `github.com/krateo-platformops/observability/audit-test` | | get | success |
| identity-lifecycle | records of a person are put down for deletion after a period, or that is taken back (`user.deletion_request`, `user.deletion_withdraw`) | action | the caller's verified token | not audited | — | `github.com/krateo-platformops/identity-lifecycle/audit/action` | | update | success, denied, failure, unknown |

## controller (C)

The actor is the controller's own ServiceAccount, passed with `WithActor`.
`object_ref` names the object written, and `cause_ref` names the CR
reconciled ([audit#8], v0.5.0). Each controller also needs the
[installer#413] predicate at the emit site, and a counter for every write
the predicate drops, by reason.

- **authn**'s background credential writes are emitted since [authn#123]
  (the rows below cite authn@3dd1695b).
- **core-provider**'s own writes are emitted since [core-provider#464]
  (merged as core-provider@b1f9b5f; released in core-provider 2.13.87),
  on the scope
  `github.com/krateo-platformops/core-provider/audit` with the seven
  controller literals schema.md registers. Only the composition RBAC set
  has a test that runs `AssertConformant` on its own records, and only on
  successes, so every core-provider row is "audited, conformance not yet
  proven".
- **cdc** emits a record per helm child write since [core-provider#459]
  (released in core-provider 2.13.86): creates, updates and patches,
  prunes, uninstall deletes and kept deletions, one record per child
  verdict (`internal/auditrec/verdict.go:57-97`). Its rows below cite
  core-provider@b1f9b5f. A child write that changes only an authorization
  annotation or label was not recorded up to 2.13.86 ([core-provider#465]);
  it is fixed in [core-provider#467] (`a644558`), released in core-provider 2.13.87. A
  delete or a kept deletion is never such a change. Real records are
  checked with `AssertConformant` only on the install, the heal and the
  uninstall, by the integration suite CI runs on kind, and only on
  successes, so no cdc row is "audited" yet. [core-provider#423] waits
  on [plumbing#106] (the uncapped per-object verdict, merged as
  plumbing#120) and on audit v0.5.0. It also renders
  `spec.principal: controller` on every cdc authn mapping, so cdc's tokens
  carry the class `controller`, not `service`. The installer's pin flips,
  which prune and recreate leaves, are executed by cdc and core-provider,
  so their rows cover them. Two cases are expected, not gaps:
  - A child helm never attempted, because an earlier create failed, gets
    **no** record. The failed create is the record; the count of children
    not attempted belongs to the Composition's status and metric, not to
    the trail.
  - A child whose Namespace can't be read (one an uninstall's cascade
    deleted included) is recorded with preview unknown: the record omits
    `krateo.audit.preview` and marks it, `krateo.audit.incomplete=preview`.
    It is never guessed `false`.
- **rest-dynamic-controller** emits on audit v0.3.0. **oasgen-provider**
  emits nothing.
- **access-review** emits on audit v0.3.0, under the shared scope (split by
  ServiceName). The records carry no actor, the revoked user is in
  `user.name`, user names are in the body, and there is no verb or
  preview. [access-review#28] moves every site to schema v1 on v0.5.0 and
  retires `campaign.close` (a second record for the evidence create).
  v0.6.0 gives access-review its own scope and adds
  `object_ref.content_sha256` for the evidence ConfigMap ([audit#12]).
- **identity-lifecycle** emits on audit v0.3.0, under the shared scope. It
  records no failure, writes the affected user in `user.name`, sets no
  `server.address` on IdP writes, and puts user names in the body.
  [identity-lifecycle#27] moves every site to schema v1 on v0.5.0 and
  retires the `deprovision` summary record (it writes nothing of its own).

| component | path (what changes) | writer class | identity source | status | owner issue | scope | krateo.action | verb | outcomes |
|---|---|---|---|---|---|---|---|---|---|
| authn | the step-up Secret sweep: deletes an expired step-up clientconfig Secret. Emit: `internal/stepupsweep/sweep.go:131`; recorder `internal/auditlog/controller.go:76-99`; literal `controller.go:16`. Conformance: `internal/stepupsweep/sweep_test.go:142` (`TestSweepRecordsEachDelete`: a delete and a refused one) | controller | authn's own ServiceAccount, class controller (`controller.go:56-63`) | audited | [authn#119]; emit: [authn#123] | `github.com/krateo-platformops/authn/audit/controller` | `authn.stepup.expired` | delete | success, failure with the apiserver's code |
| authn | service certificate issue or renewal: writes authn's own clientconfig Secret. Emit: `internal/certrenewal/renewal.go:289`; recorder `controller.go:116-139`; literal `controller.go:19`. Conformance: the real renewer's records, since [authn#151]: a stored certificate, `internal/certrenewal/audit_test.go:364` (`TestARenewalThatStoresTheCertificateIsRecorded`, `:332`: create 201, and update 200 after a 409), and a renewal that fails before the write, `:92` (`TestARenewalThatFailsBeforeTheWriteIsRecorded`, `:43`) | controller | authn's own ServiceAccount | audited | [authn#119]; emit: [authn#123] | `github.com/krateo-platformops/authn/audit/controller` | `authn.servicecert.issued` | the verb sent (plumbing `StoreWritten`); marked when unknown | success, failure |
| authn | identity backfill at startup: stamps the authorization-bearing identity annotations (strategy, groups), with exact naming on also the username annotation and the principal and username-label labels, or the owner, on a credential Secret written before authn recorded them; a full update. Emit: `internal/identitybackfill/backfill.go:226`; recorder `controller.go:145-165`; literal `controller.go:20-23`. Conformance: `internal/identitybackfill/backfill_test.go:177` (`TestRun`) and `:289` (`TestRunRecordsARefusedWriteAsAFailure`) | controller | authn's own ServiceAccount | audited | [authn#119]; emit: [authn#123], [authn#147] | `github.com/krateo-platformops/authn/audit/controller` | `authn.identity.backfilled` | update | success, failure |
| authn | identity backfill at startup, with exact naming on: a credential Secret whose username annotation, principal label or username-label already holds a value other than its certificate proves is left as found, nothing sent. The backfill compares those keys only with exact naming on (`internal/identitybackfill/backfill.go:157`, `exactUsernames.enabled`, off by default), so authn's default path writes no such record. Emit: `backfill.go:172`, one record per conflicting key; recorder `internal/auditlog/controller.go:180-198` (`IdentityKept`); literal `controller.go:31`. Conformance: `internal/identitybackfill/exact_test.go:303` (`TestRunLogsEachConflictingKey`, `:246`) runs `AssertConformant` on the record the real backfill writes for each key (at authn@3dd1695b) | controller | authn's own ServiceAccount | audited | [authn#147] | `github.com/krateo-platformops/authn/audit/controller` | `authn.identity.inconsistent` | update | denied (`kept_existing_value`, audit v0.14.0: one record per conflicting key, `krateo.audit.authorization_key` naming it, never a value; no method, no status code) |
| authn | its own credential's identity annotations brought in line with its certificate, recorded only when authorization-bearing metadata changed (`r.naming.AuthorizationDiffers`). Emit: `internal/certrenewal/renewal.go:504-513`; recorder `controller.go:145-165`; literal `controller.go:24-26`. Conformance: `internal/certrenewal/audit_test.go:164` (`TestSyncAnnotationsRecordsOnlyAuthorizationChanges`: a success and a refused write) | controller | authn's own ServiceAccount | audited | [authn#119]; emit: [authn#123] | `github.com/krateo-platformops/authn/audit/controller` | `authn.servicecert.annotated` | update | success, failure |
| authn | the leader-election Lease that elects the replica doing authn's own-identity work (`internal/leader/leader.go:24-26`); no emit | controller | authn's own ServiceAccount | out of scope (not `*.krateo.io`, and not an RBAC, admission or credential write) | [authn#119] | | | | |
| cdc | helm install or upgrade of a Composition's child: create, update or patch. Emit at core-provider@b1f9b5f (since [core-provider#459], released in 2.13.86): `go/composition-dynamic-controller/internal/composition/composition.go:1020` (install), `:1002` (upgrade), `:644`, `:1232` (reconcile), `:518`, `:1478` (rollback); literals `internal/auditrec/verdict.go:23-30`. Up to 2.13.86, a child write that changed only an authorization-bearing annotation or label was counted `metadata_only` (`composition_audit_excluded_total`) and not recorded ([core-provider#465]): the cdc passed no `ContentAnnotations` to plumbing's helm verdicts (`helm/helm.go:368`), and plumbing's helm config had no `ContentLabels`. Fixed in [core-provider#467] (`a644558`), released in core-provider 2.13.87: every cdc upgrade, reconcile and rollback declares `audit.AuthorizationAnnotations()` and `audit.AuthorizationLabels()` (`internal/composition/helmphase.go:97-118` at `a644558`, `upgradeConfig` and `rollbackConfig`, used at `composition.go:513`, `:618`, `:991`, `:1207`, `:1460`), rollbacks through plumbing's `RollbackConfig` (2.13.87's cdc pins plumbing v1.65.0). Not proven: the integration suite checks real install and heal records with `AssertConformant` (`internal/composition/composition_test.go:343`, `:910`), but no test produces a real authorization-metadata-only record | controller | cdc's own ServiceAccount | audited, conformance not yet proven | [core-provider#423], [plumbing#106]; issue: [core-provider#465]; fix: [core-provider#467] (merged as `a644558`, released in core-provider 2.13.87); emit: [core-provider#459] | `github.com/krateo-platformops/composition-dynamic-controller/audit` | `helm.install`, `helm.upgrade`, `helm.reconcile`, `helm.rollback` | | |
| cdc | helm prune of a child the new revision no longer renders. Emit at core-provider@b1f9b5f: a deleted child's verdict (`go/composition-dynamic-controller/internal/auditrec/verdict.go:81-84`) in the records of `internal/composition/composition.go:1002` (`Create`, upgrade), `:644` (`Observe`, self-heal) and `:1232` (`Update`) (reconcile), `:518` (`Observe`) and `:1478` (`Delete`) (rollback). Not proven: the integration suite's heal step checks every record it writes (`internal/composition/composition_test.go:910`, `AssertConformant` at `audit_e2e_test.go:87`), and its comment says the heal prunes a child, but no step requires a prune record, so a run that prunes nothing passes | controller | cdc's own ServiceAccount | audited, conformance not yet proven | [core-provider#423], [plumbing#106]; emit: [core-provider#459] | `github.com/krateo-platformops/composition-dynamic-controller/audit` | `helm.upgrade`, `helm.reconcile`, `helm.rollback` | delete | success, failure |
| cdc | helm uninstall of a Composition: the delete of each child. Emit at core-provider@b1f9b5f: a deleted child's verdict (`go/composition-dynamic-controller/internal/auditrec/verdict.go:81-84`) in the records of `internal/composition/composition.go:1523` (`Delete`). Conformance: the integration suite's uninstall step requires a `helm.uninstall` delete record for every child the install recorded, checks each with `AssertConformant` (`internal/composition/composition_test.go:1811`, `audit_e2e_test.go:87`) and each against the cluster; CI runs it on kind (`.github/workflows/integration-cdc.yaml:54-55`). Not proven for failure: every delete in that step succeeds | controller | cdc's own ServiceAccount | audited, conformance not yet proven | [core-provider#423]; emit: [core-provider#459] | `github.com/krateo-platformops/composition-dynamic-controller/audit` | `helm.uninstall` | delete | success, failure |
| cdc | a kept deletion: a child helm declined to delete (`resource-policy: keep`), on an uninstall, or on an upgrade, reconcile or rollback that no longer renders it. Emit at core-provider@b1f9b5f: a kept child's verdict (`go/composition-dynamic-controller/internal/auditrec/verdict.go:73-75`: verb delete, no method, denied, `kept_resource_policy`) in the records of `internal/composition/composition.go:1523`, `:1002`, `:644`, `:1232`, `:518`, `:1478`. Not proven: only unit tests run `AssertConformant` on it, on hand-built verdicts (`internal/auditrec/verdict_test.go:46`, `:99`; `recorder_test.go:125`, `:185`); no test produces a real kept deletion | controller | cdc's own ServiceAccount | audited, conformance not yet proven | [core-provider#423], [plumbing#106]; emit: [core-provider#459] | `github.com/krateo-platformops/composition-dynamic-controller/audit` | `helm.uninstall`, `helm.upgrade`, `helm.reconcile`, `helm.rollback` | delete | denied (`kept_resource_policy`) |
| core-provider | the authn mapping `serviceaccount.authn.krateo.io`: create, update. Emit at core-provider@b1f9b5f: a composition's apiRef mapping, `internal/tools/deploy/authnmapping.go:121` (`applyAuthnServiceAccountMapping`), and core-provider's own singleton mapping, `:170` (`ensureSelfAuthnMapping`), both through `applyRecorded` (`auditwrite.go:16`) | controller | core-provider's own ServiceAccount | audited, conformance not yet proven | [core-provider#423]; emit: [core-provider#464] (released in core-provider 2.13.87) | `github.com/krateo-platformops/core-provider/audit` | `authn.mapping.apply` | create, update | success, failure |
| core-provider | the spoke mirror Composition: create, update, delete. Emit at core-provider@b1f9b5f: `internal/controllers/compositionmirror/compositionmirror.go:634` (create) and `:678` (update) in `mirrorDown`, which sends no update for a mirror that already matches the hub (`:609-612`); `:751` (delete) in `garbageCollect`, for a mirror with no hub counterpart | controller | core-provider's own ServiceAccount | audited, conformance not yet proven | [core-provider#423]; emit: [core-provider#464] (released in core-provider 2.13.87) | `github.com/krateo-platformops/core-provider/audit` | `composition.mirror` | create, update, delete | success, failure |
| core-provider | the hub Composition delete: every hub Composition of a remote CompositionDefinition being deleted. Emit at core-provider@b1f9b5f: `internal/controllers/compositionmirror/compositionmirror.go:372` (`deleteAllHubCompositions`), called by `reconcileDelete` at `:303` | controller | core-provider's own ServiceAccount | audited, conformance not yet proven | [core-provider#423]; emit: [core-provider#464] (released in core-provider 2.13.87) | `github.com/krateo-platformops/core-provider/audit` | `composition.hub.delete` | delete | success, failure |
| core-provider | the migration of a Composition to a CompositionDefinition's new version, the path that can lose a Composition's spec. Emit at core-provider@b1f9b5f: `internal/controllers/compositiondefinitions/helpers/getters/getters.go:381` (`updateCompositionWithRetry`), from `UpdateCompositionsVersion` (`:190`). Not proven: the recorder's own test runs `AssertConformant` on a `composition.migrate` update built by hand (`internal/tools/auditrec/auditrec_test.go:306`, `TestRecordUpdate`), not on this path's records | controller | core-provider's own ServiceAccount | audited, conformance not yet proven | [core-provider#423]; emit: [core-provider#464] (released in core-provider 2.13.87) | `github.com/krateo-platformops/core-provider/audit` | `composition.migrate` | update | success, failure |
| core-provider | a composition's RBAC set (named exception): its ServiceAccount, ClusterRole, ClusterRoleBinding, Role and RoleBinding, installed and removed. Emit at core-provider@b1f9b5f: `internal/tools/deploy/deploy.go:225-271` (`installRBACResources`) and `:376-408` (`uninstallRBACResources`), through `applyRecorded` and `uninstallRecorded` (`auditwrite.go:16`, `:25`). Conformance: `internal/tools/deploy/audit_envtest_test.go:137` runs `AssertConformant` on every record of a first install, a rule change and an uninstall against a real apiserver (`TestAuditRecordsDeployRBACEnvtest`, run by core-provider's envtest CI job), every one a success. Not proven for failure: only the recorder's unit tests build a failed write's record, by hand | controller | core-provider's own ServiceAccount | audited, conformance not yet proven | [core-provider#423]; emit: [core-provider#464] (released in core-provider 2.13.87) | `github.com/krateo-platformops/core-provider/audit` | `rbac.apply`, `rbac.delete` | create, update, delete | success, failure |
| core-provider | core-provider's other RBAC writes (named exception): the credentials Secret's Role and RoleBinding (`internal/tools/deploy/deploy.go:450`, `:474`; removed at `:806`, `:820`), the RESTAction read-set ClusterRole and binding (`restactionrbac.go:148`, `:152`), the chart-inspector RBAC projected onto a spoke (`chartinspector.go:110-131`; removed at `:301`), a derived binding re-subjected to a new ServiceAccount (`resubject.go:119`), and dangling controller bindings with the roles no other binding references (`danglingrbac.go:204`, `:244`). At core-provider@b1f9b5f | controller | core-provider's own ServiceAccount | audited, conformance not yet proven | [core-provider#423]; emit: [core-provider#464] (released in core-provider 2.13.87) | `github.com/krateo-platformops/core-provider/audit` | `rbac.apply`, `rbac.delete` | create, update, delete | success, failure |
| core-provider | credential Secrets (named exception): a Secret the chart-inspector pod references, copied from the hub onto a spoke. Emit at core-provider@b1f9b5f: `internal/tools/deploy/chartinspector.go:220` (`projectPodRefs`). No core-provider site deletes a credential Secret, so there is no `secret.delete` | controller | core-provider's own ServiceAccount | audited, conformance not yet proven | [core-provider#423]; emit: [core-provider#464] (released in core-provider 2.13.87) | `github.com/krateo-platformops/core-provider/audit` | `secret.apply` | create, update | success, failure |
| core-provider | CRDs, Deployments, labels and status | controller | core-provider's own ServiceAccount | out of scope ([installer#413] condition 1; counted by the excluded-writes counter) | [core-provider#423] | | | | |
| rest-dynamic-controller | an external `POST`, `PUT`, `PATCH` or `DELETE` to the API a RestDefinition describes | controller | none today; its own ServiceAccount is known to the process but not passed | audited, non-conformant (audit v0.3.0: no actor, error text in the body, `Kind` without `Resource`, no verb on delegated sites, emitted after its span ended) | [oasgen-provider#543] | `rest-dynamic-controller/audit` | `rest.write` | | |
| oasgen-provider | ClusterRoles, Roles, their bindings and ServiceAccounts (named exception) | controller | oasgen-provider's own ServiceAccount | not audited | [oasgen-provider#543] (its scope registered in audit v0.14.0) | `github.com/krateo-platformops/oasgen-provider/audit` | `rbac.apply`, `rbac.delete` | | |
| oasgen-provider | MutatingAdmissionPolicy and its binding (named exception) | controller | oasgen-provider's own ServiceAccount | not audited | [oasgen-provider#543] (its scope registered in audit v0.14.0) | `github.com/krateo-platformops/oasgen-provider/audit` | `admissionpolicy.apply` | | |
| oasgen-provider | CRDs, Deployments and label patches | controller | oasgen-provider's own ServiceAccount | out of scope ([installer#413] condition 1; counted by the excluded-writes counter) | [oasgen-provider#543] | | | | |
| access-review | creates the immutable snapshot ConfigMap | controller | none today; the fix passes the controller's ServiceAccount | audited, non-conformant | [access-review#25] | `github.com/krateo-platformops/audit` | `campaign.snapshot` | | |
| access-review | creates the evidence ConfigMap that closes a campaign | controller | as above | audited, non-conformant | [access-review#25] | `github.com/krateo-platformops/audit` | `campaign.evidence` | | |
| access-review | deletes a RoleBinding or ClusterRoleBinding, or removes revoked subjects from one (named exception) | controller | as above; the revoked subject belongs in `affected_user` | audited, non-conformant | [access-review#25] | `github.com/krateo-platformops/audit` | `revoke.binding` | | |
| access-review | a deleted campaign keeps its snapshot and evidence ConfigMaps (a kept deletion) | controller | as above | audited, non-conformant | [access-review#25] | `github.com/krateo-platformops/audit` | `campaign.remove` | | |
| access-review | status writes and unchanged reconciles | controller | as above | out of scope ([installer#413]; counted) | [access-review#25] | | | | |
| identity-lifecycle | deactivate: disables the account at the IdP | controller | none today (the affected user is written as `user.name`); the fix passes the controller's ServiceAccount | audited, non-conformant | [identity-lifecycle#24] | `github.com/krateo-platformops/audit` | | | |
| identity-lifecycle | logout: revokes the account's IdP sessions | controller | as above | audited, non-conformant | [identity-lifecycle#24] | `github.com/krateo-platformops/audit` | | | |
| identity-lifecycle | revoke: deletes the user's RoleBinding or ClusterRoleBinding (named exception) | controller | as above | audited, non-conformant | [identity-lifecycle#24] | `github.com/krateo-platformops/audit` | | | |
| identity-lifecycle | revoke: deletes the user's downstream identity CR | controller | as above | audited, non-conformant | [identity-lifecycle#24] | `github.com/krateo-platformops/audit` | | | |
| identity-lifecycle | group membership join: creates the `KeycloakUserGroupMembership` object (keycloak-config-kog >= 0.23.0) that asks the KOG to add the user to the group. Success means the membership REQUEST object was created, not that the user is in the group: the outcome is the KOG object's `status.member`, and the identity-provider call itself is a mutating call of the KOG's rest-dynamic-controller, recorded by it (the rest-dynamic-controller row above, which has its own status). A Kubernetes write: `object_ref` is the KOG object, `cause_ref` the `GroupMembership`, no `server.address`; the group (full path) is in `krateo.audit.membership.group`. Bodies: `membership requested`, `membership request failed`. Not recorded for a membership that already holds, or one adopted from an existing member (counted `already_applied`) | controller | the controller's ServiceAccount | audited, conformance not yet proven | [identity-lifecycle#102] | `github.com/krateo-platformops/identity-lifecycle/audit` | `membership.join` | create | success, failure |
| identity-lifecycle | group membership leave: deletes that object, which asks the KOG to remove the user from the group (a deleted `GroupMembership`, or the leaver). Success means the delete of the request object was accepted; the KOG verifies the leave before the object is gone, and the identity-provider call is recorded by the KOG's rest-dynamic-controller. The group (full path) is in `krateo.audit.membership.group`, which `cause_ref` cannot supply once the `GroupMembership` is gone. Bodies: `membership withdrawn`, `membership withdrawal failed` | controller | as above | audited, conformance not yet proven | [identity-lifecycle#102] | `github.com/krateo-platformops/identity-lifecycle/audit` | `membership.leave` | delete | success, failure |
| identity-lifecycle | AccessRequest tenant join: the join to the tenant group goes through a `GroupMembership` too (named after the request, with a `-join` suffix), so it has the same shape as every other membership above: the same action `membership.join`, the same `KeycloakUserGroupMembership` create as `object_ref`, `cause_ref` the `GroupMembership`, no `server.address`, the same bodies and the group (full path) in `krateo.audit.membership.group`. A reader of that action sees one shape. The join ADOPTS a user who is already a member of the group: an adopted membership is counted `already_applied` and writes NO `membership.join` record (nothing was added, so no record claims it) | controller | as above | audited, conformance not yet proven | [identity-lifecycle#101] | `github.com/krateo-platformops/identity-lifecycle/audit` | `membership.join` | create | success, failure |
| identity-lifecycle | an AccountInvitation or a UserLifecycle is deleted after its period (`accountinvitation.retention_delete`, `userlifecycle.retention_delete`) | controller | the controller's own ServiceAccount (`WithActor`) | not audited | — | `github.com/krateo-platformops/identity-lifecycle/audit` | | delete | success, failure, unknown |
| identity-lifecycle | status writes, unchanged reconciles and idempotent no-ops | controller | as above | out of scope ([installer#413]; counted) | [identity-lifecycle#24] | | | | |
| break-glass controller | the steps of an emergency-access grant (v0.32.0), one record per step: a request, an approval, a denial, a revoke and an expiry of a `Grant` (`breakglass.krateo.io`, `grants`; the object carries its name and uid, and every step of one grant shares the request id derived from the uid, so the steps join); the actor is the controller itself, the person who did the step is `acted_by.name` and `acted_by.source` says whether an admission policy or only the object's status vouches for the name; a revoke the program itself did carries `acted_by.program` instead; each step names the grant's scope, its scope name and where its time came from (`time_source`: stored, observed or unknown). A step that failed is a failure record of the same action. The emitter is not built yet | controller | the controller's own ServiceAccount, class controller; the person it acted for is `affected_user.name`, and the person who did the step is `acted_by.name` (never the actor) | not audited | — | | | | success; a failed step is a failure |

## pam (P)

pam-hop is the privileged-access proxy in front of the Kubernetes API (audit
v0.19.0). Its status is "not audited" until its emit site is on its default
branch and a test runs its records through `audittest.AssertConformant`.

| component | path (what changes) | writer class | identity source | status | owner issue | scope | krateo.action | verb | outcomes |
|---|---|---|---|---|---|---|---|---|---|
| pam-hop | a Kubernetes API request an administrator makes through the proxy, as a short-lived client certificate: one record per request | pam | the authn token, verified per request; a delegated token (`act`) is refused | not audited | [agentgateway-policies#266] | `github.com/krateo-agentiko/agentgateway-policies/cert-replay-hop/audit` | planned: `pam.request` (agentgateway-policies#266) | as the apiserver derives it | success; failure (the apiserver's status, a forwarded 403 included); denied (`audience_mismatch`, `audience_missing`, `subject_invalid`, `grant_claim_invalid`, `grant_not_active`, `grant_not_approved`, `requester_mismatch`, `credential_invalid`, `credential_mismatch`, `credential_grant_mismatch`, `delegation_refused`, `protocol_not_allowed`) |
| pam-hop | a watch, and an exec, attach or port-forward stream: an `open` and a `close` record sharing `request_id`; an exec, attach or port-forward close also names its recording | pam | as above | not audited | [agentgateway-policies#266] | `github.com/krateo-agentiko/agentgateway-policies/cert-replay-hop/audit` | planned: `pam.stream` (agentgateway-policies#266) | create or get (a watch: watch) | as above |
| pam-hop | a recorded stream whose recording is kept in pieces (v0.32.0): the close record adds `content.pieces` (the stored pieces, the end piece included) and `content.head_sha256` (the hash of the last stored piece) instead of `content.sha256`; `content.capture` may be `partial` (the end piece was not stored), which needs a `content.capture_reason`, or `stream_cut` (v0.36.0: the end piece was stored, and the end of the session's output may be missing), which has none; the command line of an exec is in no record | pam | as above | not audited | [agentgateway-policies#266] | `github.com/krateo-agentiko/agentgateway-policies/cert-replay-hop/audit` | planned: `pam.stream` (agentgateway-policies#266) | as the stream's | as the stream's |
| pam-hop | a fetch of a stored session recording, one record per opened recording (v0.32.0: it adds `content.check`, required on a success and a failure, and `affected_user.name`, the person recorded, required on a success; `object_key` is the prefix of the pieces or the one object; a failure names the session and no key; no status code is required) | pam | as above | not audited | [agentgateway-policies#266] | `github.com/krateo-agentiko/agentgateway-policies/cert-replay-hop/audit` | planned: `pam.replay` (agentgateway-policies#266) | get | as above, also denied (`replay_not_allowed`, `replay_own_session`) |
| pam-hop | a listing of the recordings a person may replay (v0.32.0): one record, no session, no key, no filter text | pam | as above | not audited | [agentgateway-policies#266] | `github.com/krateo-agentiko/agentgateway-policies/cert-replay-hop/audit` | planned: `pam.replay.list` (agentgateway-policies#266) | list | as above, also denied (`replay_not_allowed`) |
| pam-hop | a request the proxy refuses because of its subresource, before serving anything: one denied record, a `pam.stream` (phase `open`) for exec, attach and portforward, a `pam.request` for any other subresource (`log` may be either) | pam | as above | not audited | [agentgateway-policies#281] | `github.com/krateo-agentiko/agentgateway-policies/cert-replay-hop/audit` | planned: `pam.stream` (agentgateway-policies#281) | as the request's | denied (`subresource_not_allowed`) |

### What pam-hop's records describe

Streams: the library's stream subresources are Kubernetes's (exec, attach, portforward and log); this table, not the schema, says which of them pam-hop serves, and it is the only place that does.

The schema describes pam's denial reasons without naming an implementation.
These are the names pam-hop uses for them:

- the user prefix of a token's subject: `krateo:pam:user:` (`subject_invalid`:
  a subject without it, or with an empty user after it; `requester_mismatch`:
  the grant's requester against the user the subject names);
- the grant claim: `pam_grant` (`grant_claim_invalid`, `credential_mismatch`);
- the credential Secret's annotation naming the grant it was issued for:
  `breakglass.krateo.io/grant-uid` (`credential_invalid`: missing;
  `credential_grant_mismatch`: it differs from the live grant's UID);
- the refusals made before a stream (`subresource_not_allowed`,
  `upgrade_not_allowed`, `protocol_not_allowed`): the order pam-hop applies
  when more than one fits is subresource, then upgrade, then protocol; the
  library does not enforce it. `path_not_canonical` (v0.22.0, a path with an
  empty segment, a `.` or `..` segment, or an encoded `/` or `.`) is a fourth
  of them, and the only one that names no object (the path was refused
  unread); its place in that order is pam-hop's and is not stated here. The upgrade protocol `protocol_not_allowed`
  refuses is SPDY (a WebSocket upgrade is accepted);
- the step-up group the PAM token does not carry: `krateo:loa:2` (there is no
  `step_up_required` or step-up value in pam's set).

## no writer

These paths have no writer, by decision. The portal is not a writer: every
portal write goes through snowplow's `/call`, so snowplow's `/call` row
records it. [snowplow#1333] replaces the portal's second `POST` (the
AuditRecord CR) with a request header, `X-Krateo-Provenance`. snowplow
attaches its fields to the `/call` record as the client-asserted
`krateo.audit.client.*` keys, kept apart from the verified keys
([audit#12], v0.6.0). Identity, actor class, target and outcome never come
from the header. The readers at the end change nothing. They are listed so
that no reader is mistaken for a gap. The four agent issues removed the
write-capable `k8s_check_service_connectivity` tool from read-only agents.
All four are closed, and the gateway denies the tool to every caller.

| component | path (what changes) | writer class | identity source | status | owner issue | scope | krateo.action | verb | outcomes |
|---|---|---|---|---|---|---|---|---|---|
| snowplow | a refusal before verification on any route: a missing, invalid or expired token, or one signed by a key authn no longer publishes (TokenMissing, TokenInvalid, TokenExpired, KeyNotPublished; `internal/handlers/middleware/credential_status.go:64-80`). Not a verified token for the wrong audience: that is the row above | — | none: no verified identity | out of scope (see Exclusions) | [installer#410] | | | | |
| snowplow | `POST /convert` | — | none | out of scope (not mounted: the route is commented out, `main.go:1364`) | [installer#410] | | | | |
| snowplow | `POST /telemetry/v1/traces`: browser spans on the trace plane (`main.go:237-247`, `mountTelemetryRoute`, behind RefreshAuth) | — | the caller's verified JWT | out of scope (no platform state changes) | [snowplow#1291] | | | | |
| snowplow | snowplow's own writes to the cluster | — | snowplow's ServiceAccount | out of scope (there are none: the grant is `get`, `list`, `watch` on every resource, `create` on the non-persistent access reviews, and `impersonate` for reads; `helm/snowplow/templates/clusterrole.yaml:21-38`, `:60-95`) | [installer#410] | | | | |
| kagent tools | helm, istio, cilium, argo and shell tool writes, run on the tool server's own ServiceAccount | — | the tool server's ServiceAccount only | out of scope (see Exclusions) | [installer#412] | | | | |
| kagent agents | an agent's tool call | — | the caller's token, passed through to the tool | out of scope (an agent writes only through a tool; its writes are the tool rows) | [agentiko#160], [installer-agent#28], [incident-agent#26], [snowplow-agent#21] | | | | |
| installer | the `post-install`, `post-upgrade` self-bootstrap hook Job | — | the Job's ServiceAccount, seen only by admission | out of scope (shell hook Job: an AUDIT-5 acceptance case) | [installer#781], [installer#411] | | | | |
| installer | the `pre-delete` bootstrap teardown hook Job: deletes the installer CompositionDefinition | — | as above (the self-bootstrap ServiceAccount) | out of scope (shell hook Job: an AUDIT-5 acceptance case) | [installer#781], [installer#411] | | | | |
| installer | the `pre-delete` ordered teardown hook Job: deletes Compositions and PVCs | — | as above (cdc's ServiceAccount) | out of scope (shell hook Job: an AUDIT-5 acceptance case) | [installer#781], [installer#411] | | | | |
| installer | the `post-delete` cleanup hook Job | — | as above | out of scope (shell hook Job: an AUDIT-5 acceptance case) | [installer#781], [installer#411] | | | | |
| installer | pin flips that prune and recreate a Composition's leaves | — | executed by cdc and core-provider | out of scope (recorded as the cdc and core-provider rows) | [installer#781] | | | | |
| any client | a direct `kubectl` write to `*.krateo.io`, bypassing every Krateo component | — | the apiserver's authenticated user, seen only by admission | out of scope (AUDIT-5 admission) | [installer#411] | | | | |
| frontend | a portal write (create, update, delete) through `/call` | — | the signed-in user's token, verified by snowplow | out of scope (not a writer: snowplow's `/call` row records it) | [snowplow#1333] | | | | |
| frontend | the second `POST` per write that creates an `auditrecords.audit.krateo.io` CR (a client-written trail) | — | as above | out of scope (not a writer: recorded as a `/call` write; to be retired by AUDIT-8) | [snowplow#1333], [snowplow#850], [installer#414] | | | | |
| snowplow | reads: `GET /call`, `POST /call/read`, `GET /list`, `GET /rbac` (`main.go:1378-1472`, behind UserConfig), and `GET /debug/*` (`debug_routes.go:208-216`, behind RefreshAuth and DebugAuthz) | — | the caller's verified JWT | out of scope (reads; AUDIT-4 covers mutations) | [installer#410] | | | | |
| snowplow | reads with no identity: `GET /api-info/names` (`main.go:1373-1375`), `GET /capabilities` (`:1479`), `GET /health`, `GET /readyz`, `GET /swagger/` (`:1363-1367`) | — | none: no identity is read | out of scope (reads; AUDIT-4 covers mutations) | [installer#410] | | | | |
| snowplow | `GET`, `POST /refreshes` (the live-refresh subscription, `main.go:1447-1458`, behind RefreshAuth) and `POST /jq` (evaluates over the request body, no I/O, `:1481`, behind UserConfig) | — | the caller's verified JWT | out of scope (no state changes) | [installer#410] | | | | |
| snowplow | a request with no Authorization header field, served as a dedicated impersonated identity that no authenticator can issue; access is RBAC only. Opt-in, merged as [snowplow#1393] (snowplow `main` at `8b728b17`): every route authorized by the caller's identity takes it, the `/call` writes included (`public_identity.go:42-120`, `mountCallWriteRoutes` at `:117`), and `GET /rbac` never does (`:113`) | — | the dedicated public identity (`krateo:public`, `internal/handlers/middleware/public_identity.go:149`) | out of scope (recorded as the request rows: its writes go through the same routes and emit sites; actor class `public` from audit v0.15.0, marked `actor_class` until snowplow adopts it) | [snowplow#1334], [snowplow#1393] | | | | |
| sse-proxy | the portal's audit view, read from `krateo_audit` | — | the viewer's token | out of scope (a reader of the trail) | [installer#410] | | | | |

## Open questions

Each open question is asked on its owner's issue; the link goes to the comment. An answered one says where its row is.

1. **authn's identity backfill on Secrets.** *Answered by authn's code.*
   [Asked on authn#119](https://github.com/krateo-platformops/authn/issues/119#issuecomment-6800345899).
   It writes the authorization-bearing identity annotations, or the owner,
   of a credential Secret, and authn records it as a controller row,
   `authn.identity.backfilled` (authn@3dd1695b
   `internal/identitybackfill/backfill.go:226`,
   `internal/auditlog/controller.go:20-23`, `:145-165`). It is in the
   controller table.
2. **ui-token-hop** in agentgateway-policies. *Answered by observability
   (2026-11-11, relayed by the AUDIT-4 lead).* It is a reverse proxy with no
   method filter: `/api/...` goes through the agent gateway to
   kagent-controller, and everything else to kagent-ui. It swaps in a Krateo
   bearer it mints itself, by its own `POST` to authn's LoginURL. So it has
   no row of its own: kagent-controller's REST writes are request rows
   ([kagent#31]), the gateway counts the hop without projecting it, and the
   LoginURL `POST` is one of authn's login rows.
3. **oasgen-provider and credential Secrets.** [oasgen-provider#543] puts
   credential Secrets in scope, but the write list read at `fadf5ed3` names
   none. Does oasgen-provider write a credential Secret?
   [Asked on oasgen-provider#543](https://github.com/krateo-platformops/oasgen-provider/issues/543#issuecomment-6800346558).
4. **identity-lifecycle's AccessRequest** ([identity-lifecycle#28], a draft
   stacked on #27). It adds controller writes (an IdP user create, a group
   join, an action email, a CRM form and contact update), and a public
   intake that creates AccessRequest objects with no verified caller. The
   controller rows land with that PR. Is the intake's create a row, and if
   so, which writer class and which actor?
   [Asked on identity-lifecycle#24](https://github.com/krateo-platformops/identity-lifecycle/issues/24#issuecomment-6800347833).
5. **The preview label on the sandbox Namespace.** The frontend sets the
   label that writers read for `krateo.audit.preview`. Does it set it
   through `/call` (then snowplow's `/call` row covers it), or by another
   path? [Asked on snowplow#1333](https://github.com/krateo-platformops/snowplow/issues/1333#issuecomment-6800348688).

[audit#8]: https://github.com/krateo-platformops/audit/issues/8
[audit#9]: https://github.com/krateo-platformops/audit/issues/9
[audit#12]: https://github.com/krateo-platformops/audit/issues/12
[audit#22]: https://github.com/krateo-platformops/audit/issues/22
[installer#410]: https://github.com/krateo-platformops/installer/issues/410
[installer#411]: https://github.com/krateo-platformops/installer/issues/411
[installer#412]: https://github.com/krateo-platformops/installer/issues/412
[installer#413]: https://github.com/krateo-platformops/installer/issues/413
[installer#414]: https://github.com/krateo-platformops/installer/issues/414
[installer#781]: https://github.com/krateo-platformops/installer/issues/781
[snowplow#116]: https://github.com/krateo-platformops/snowplow/pull/116
[snowplow#461]: https://github.com/krateo-platformops/snowplow/pull/461
[snowplow#850]: https://github.com/krateo-platformops/snowplow/issues/850
[snowplow#902]: https://github.com/krateo-platformops/snowplow/pull/902
[snowplow#909]: https://github.com/krateo-platformops/snowplow/issues/909
[snowplow#970]: https://github.com/krateo-platformops/snowplow/issues/970
[snowplow#986]: https://github.com/krateo-platformops/snowplow/issues/986
[snowplow#1257]: https://github.com/krateo-platformops/snowplow/issues/1257
[snowplow#1283]: https://github.com/krateo-platformops/snowplow/issues/1283
[snowplow#1291]: https://github.com/krateo-platformops/snowplow/issues/1291
[snowplow#1333]: https://github.com/krateo-platformops/snowplow/issues/1333
[snowplow#1334]: https://github.com/krateo-platformops/snowplow/issues/1334
[snowplow#1393]: https://github.com/krateo-platformops/snowplow/pull/1393
[snowplow#443]: https://github.com/krateo-platformops/snowplow/issues/443
[snowplow#903]: https://github.com/krateo-platformops/snowplow/issues/903
[snowplow#1348]: https://github.com/krateo-platformops/snowplow/pull/1348
[snowplow#1362]: https://github.com/krateo-platformops/snowplow/issues/1362
[snowplow#1378]: https://github.com/krateo-platformops/snowplow/issues/1378
[snowplow#1379]: https://github.com/krateo-platformops/snowplow/pull/1379
[snowplow#1381]: https://github.com/krateo-platformops/snowplow/issues/1381
[authn#119]: https://github.com/krateo-platformops/authn/issues/119
[authn#123]: https://github.com/krateo-platformops/authn/pull/123
[authn#131]: https://github.com/krateo-platformops/authn/pull/131
[authn#133]: https://github.com/krateo-platformops/authn/pull/133
[authn#136]: https://github.com/krateo-platformops/authn/pull/136
[authn#140]: https://github.com/krateo-platformops/authn/issues/140
[authn#146]: https://github.com/krateo-platformops/authn/pull/146
[authn#147]: https://github.com/krateo-platformops/authn/pull/147
[authn#148]: https://github.com/krateo-platformops/authn/pull/148
[authn#150]: https://github.com/krateo-platformops/authn/pull/150
[authn#151]: https://github.com/krateo-platformops/authn/pull/151
[authn#152]: https://github.com/krateo-platformops/authn/pull/152
[authn#153]: https://github.com/krateo-platformops/authn/pull/153
[authn#155]: https://github.com/krateo-platformops/authn/issues/155
[observability#138]: https://github.com/krateo-platformops/observability/issues/138
[observability#155]: https://github.com/krateo-platformops/observability/pull/155
[observability#156]: https://github.com/krateo-platformops/observability/issues/156
[observability#158]: https://github.com/krateo-platformops/observability/pull/158
[agentgateway-policies#79]: https://github.com/krateo-agentiko/agentgateway-policies/issues/79
[kagent#31]: https://github.com/krateo-agentiko/kagent/issues/31
[agentiko#160]: https://github.com/krateo-agentiko/agentiko/issues/160
[installer-agent#28]: https://github.com/krateo-agentiko/installer-agent/issues/28
[incident-agent#26]: https://github.com/krateo-agentiko/incident-agent/issues/26
[snowplow-agent#21]: https://github.com/krateo-agentiko/snowplow-agent/issues/21
[plumbing#106]: https://github.com/krateo-platformops/plumbing/issues/106
[core-provider#423]: https://github.com/krateo-platformops/core-provider/issues/423
[core-provider#464]: https://github.com/krateo-platformops/core-provider/pull/464
[core-provider#459]: https://github.com/krateo-platformops/core-provider/pull/459
[core-provider#465]: https://github.com/krateo-platformops/core-provider/issues/465
[core-provider#467]: https://github.com/krateo-platformops/core-provider/pull/467
[oasgen-provider#543]: https://github.com/krateo-platformops/oasgen-provider/issues/543
[access-review#25]: https://github.com/krateo-platformops/access-review/issues/25
[access-review#28]: https://github.com/krateo-platformops/access-review/pull/28
[identity-lifecycle#24]: https://github.com/krateo-platformops/identity-lifecycle/issues/24
[identity-lifecycle#27]: https://github.com/krateo-platformops/identity-lifecycle/pull/27
[identity-lifecycle#28]: https://github.com/krateo-platformops/identity-lifecycle/pull/28
[identity-lifecycle#101]: https://github.com/krateo-platformops/identity-lifecycle/issues/101
[identity-lifecycle#102]: https://github.com/krateo-platformops/identity-lifecycle/issues/102
[authn#165]: https://github.com/krateo-platformops/authn/issues/165
[snowplow#1596]: https://github.com/krateo-platformops/snowplow/issues/1596
[authn#207]: https://github.com/krateo-platformops/authn/issues/207
[authn#225]: https://github.com/krateo-platformops/authn/pull/225
[authn#226]: https://github.com/krateo-platformops/authn/issues/226
[agentgateway-policies#266]: https://github.com/krateo-agentiko/agentgateway-policies/issues/266
[agentgateway-policies#281]: https://github.com/krateo-agentiko/agentgateway-policies/issues/281
[authn#330]: https://github.com/krateo-platformops/authn/issues/330
