---
type: Usage
title: audit — usage
description: Install the package, when and how to emit, who the actor is, adopting v0.4.0, v0.5.0, v0.6.0, v0.7.0, v0.8.0, v0.9.0, v0.10.0, v0.11.0, v0.12.0, v0.13.0, v0.14.0, v0.15.0, v0.16.0, v0.17.0, v0.18.0, v0.19.0 and v0.20.0, testing a writer against the schema, and checking the live table.
resource: github.com/krateo-platformops/audit
tags: [library, audit, usage]
timestamp: 2027-01-01T00:00:00Z
---

# Usage

## Install

```sh
go get github.com/krateo-platformops/audit@latest
```

The module requires Go ≥ 1.26 (see `go.mod`). Build with **Go ≥ 1.26.10**: the
`go` line is only the language floor, and the standard library comes from your
toolchain. Older 1.26 patches carry `net/http`, `crypto/x509` and `net/url`
vulnerabilities that `govulncheck` reports against code using this package. The
floating `golang:1.26` images track the latest 1.26 patch.

This repo's `go.mod` also carries `toolchain go1.26.10`, so its own builds,
tests and scans use a patched standard library. Go ignores a dependency's
`toolchain` line, so it does not raise your floor; set your own if you scan with
an older Go.

Build one `Emitter` at startup from the process `LoggerProvider` and inject it.
A nil `*Emitter`, or one built with a nil logger, is a no-op, so a component
with OTLP logs switched off needs no guard at each call site.

**Build it with `audit.WithWriter`.** An Emitter built without it still writes
most keys, but four things differ, and none of them fails: it leaves out
`error.type` (every writer has its own list of values, or none);
it writes no `dry_run=false` and mints no request id for a record with a phase;
it marks a gap only when every writer class that can write the key would have to,
so a record can look complete when it is not. An Emitter that names another
*declared* writer drops the keys of ending a sign-in (v0.29.0), which are the
request writer's. The test that catches a key left out is
`audittest.AssertNothingLeftOut` (see "Testing a writer").

## When to emit

- **One event per write, after the call**, carrying the authority's answer
  (`Outcome`, `StatusCode`). A timeout or transport error comes back as an
  error, so it is still recorded, as `Outcome: failure`. Don't add a pre-call
  "intent" record: it doubles the volume and adds an attempted-but-unknown state
  every reader has to handle.
- **Known limit:** if the process dies between the external call and the emit,
  that call leaves no record. A reconciling controller retries the write, and
  the retry is audited.
- **Audit export must never block the action.** Export runs asynchronously
  through the OTel SDK. If the collector is unreachable, the write still
  happens. Expose an export-failure metric, so a dropped record shows up as a
  number rather than a silent gap.

**Never put a credential in any field.** The trail is kept for 365 days. A path
or query can carry a secret (webhook tokens, signed URLs), and so can an upstream
response body. That is why `ServerAddress` is host[:port] only and `Message` must
not echo a response body: write a closed-set text, such as "external write
failed", never `err.Error()`.

`Emit` enforces the `ServerAddress` rule itself: it reduces the value to
host[:port], so passing the request URL records only its host and port. A value
with no parseable host is omitted, never written raw. That reduction is a
safety net, not permission to put a secret in any other field.

**Never log audit attributes.** They carry identity on purpose. They go to the
audit LoggerProvider and nowhere else: not to a span, not to an ordinary log
line. `Check` and `audittest` report keys and reasons, never values.

## Who the actor is

`user.name` is whoever performs the action, as their credential proves it.
`krateo.audit.actor_class` is that principal's class.

- **A controller or tool executor** reports its own principal: build the
  Emitter with `audit.WithActor("system:serviceaccount:<ns>:<sa>",
  audit.ClassController)` (a tool executor: `audit.ClassAgent`).
- **A writer that serves authn tokens** takes the actor from the token. With
  plumbing's `jwtutil` v1.34.0 or later:

  ```go
  ev.UserName = ui.Actor() // the outermost act subject on a delegated token
  ev.UserRoles = ui.Groups
  if c, ok := audit.ParseClaim(ui.ActorPrincipal()); ok {
  	ev.ActorClass = c
  } // else omit it: Emit marks krateo.audit.incomplete=actor_class. Never default to human.
  if ui.Act != nil {
  	ev.OnBehalfOf = ui.Username // the token's sub, the person
  	for a := ui.Act; a != nil; a = a.Act {
  		c, _ := audit.ParseClaim(a.Principal)
  		ev.Delegation = append(ev.Delegation, audit.Link{Class: c, Subject: a.Sub})
  	}
  	c, _ := audit.ParseClaim(ui.Principal)
  	ev.Delegation = append(ev.Delegation, audit.Link{Class: c, Subject: ui.Username})
  }
  ```

- **An unauthenticated visitor** (v0.15.0) is a request that carried no
  credential at all, which the writer served as its configured public
  identity (snowplow's opt-in `krateo:public`). It has no token, so there is
  no claim to parse: the writer sets `ActorClass: audit.ClassPublic` itself,
  and `UserName` to the public identity's fixed name, never a person's.
  The class is the request writer's only. Never set it on a request that
  presented a credential, however broken: that one is refused, not served
  as public.
- **The affected user is not the actor.** When an action is done *to* a user
  (a revoked grant's subject, a deactivated account), that user goes in
  `AffectedUser`, never in `UserName` and never in `Message`.

## Preview

Set `Preview` on every record that names a Kubernetes object. It is
`PreviewOf(true)` when the target is a namespaced object whose Namespace
carries the label `krateo.io/purpose=preview-sandbox`, as read from apiserver
state by the writer (a namespace lister or a get on its own client), and
`PreviewOf(false)` otherwise, a cluster-scoped object included. Leave it
`PreviewUnknown` when the Namespace could not be read: the record is then
marked `krateo.audit.incomplete=preview`. A record that names only an
external endpoint carries no preview. Never read the label from the object
itself: whoever creates an object writes its labels.

## Dry runs

A writer that serves requests or performs actions (snowplow, a tool executor)
builds its Emitter with `WithWriter(audit.WriterRequest)` or
`WithWriter(audit.WriterAction)`, and sets `Event.DryRun` on a write the
authority was asked to validate and not persist (Kubernetes `dryRun=All`).
Every write record then carries `krateo.audit.dry_run`: `true` for a dry run,
`false` otherwise. A read carries none, and neither does a controller record.
Readers use the key, not a `.dryRun` suffix on `krateo.action`. That suffix is
the writer's own literal, and snowplow keeps it.

## Marking the trace of a request that wrote a record

observability's tail sampler keeps a trace whole when its Server span carries
`krateo.audit.recorded=true` (`audit.SpanKeyRecorded`). `Emit` sets it once
the logger has taken a record:

- **An HTTP writer** wraps its handler with `audit.RecordedMiddleware`, placed
  inside the middleware that starts the Server span:

  ```go
  handler := otelhttp.NewHandler(audit.RecordedMiddleware(mux), "server")
  ```

  It installs a holder on the request context. Every `Emit` on that context, or
  on one derived from it (a stage's client span included), sets the holder.
  When the handler exits, by returning or by panicking, it marks the Server
  span.
- **A writer whose Server span is started elsewhere** does the same by hand:
  `ctx = audit.WithRecordedMarker(ctx)` where the Server span is active, then
  `audit.MarkRecorded(ctx, serverSpan)` before the span ends.
- **With no holder installed**, `Emit` sets the attribute on the span active
  on its `ctx`, while that span records. That is right when that span is the
  Server span, and wrong when it is a client span, which is why the holder
  exists.
- **A controller with no Server span** (rest-dynamic-controller) installs the
  holder at its reconcile's root span, `ctx = audit.WithRecordedMarker(ctx)`,
  and calls `audit.MarkRecorded(ctx, rootSpan)` before that span ends. The
  root span must still be recording when the reconcile emits. Emitting after
  the otelhttp client span has ended, with no holder, marks nothing.
- **What the code guarantees about a marker that may reach no trace.** With
  no holder and no recording span on `ctx` (no span, an ended one, or one
  that does not record), the record is still emitted, the miss is counted
  under `krateo.audit.recorded_marker.unattached{reason}` (`no_span` or
  `not_recording`), and one WARN per process names the key and the reason.
  With a holder, `RecordedMiddleware` marks the Server span whenever the
  handler exits, a panic included. A writer that calls `MarkRecorded` by hand
  gets the same only if it calls it before its span ends on every exit path
  (a `defer` placed after the span's own deferred `End`); nothing counts a
  holder that is set and never read.

The marker is a boolean, only ever `true`, and never carries identity.

## Adopting v0.4.0

v0.4.0 adds the schema and keeps every v0.3 field compiling. **A plain bump
keeps every record**: each one the caller emitted on v0.3 is still emitted,
with every attribute and value v0.3 wrote. On top of that:

1. **New keys are written beside the old ones** (W1): `krateo.audit.outcome`
   beside `outcome`, `krateo.audit.object_ref.*` beside `k8s.resource.*` and
   `k8s.object.*`. Readers of the old keys keep working. The release that
   closes W1 removes the old keys (v0.5.x still writes them). `enduser.id`
   is not added: it stays only where a caller sets `EndUserID`.
2. **Gaps are marked.** A record that lacks what its writer must write is
   emitted marked `krateo.audit.incomplete` (a v0.3 record with no actor:
   `actor`), and counted under `krateo.audit.records.incomplete{marker}`.

Then adopt the schema, per emit site, to clear the marks: set `WithActor`;
set `Verb`; set `Resource` (the plural) whenever the record names a
Kubernetes object; set `Preview` for every Kubernetes object (`false` for a
cluster-scoped one); move an affected
user to `AffectedUser`; replace an upstream error text in `Message` with a
closed-set text; and test the site (next section).

## Adopting v0.5.0

v0.5.0 is additive: a v0.4.0 record is still valid, a plain bump changes no
record, and the v0.3 keys are still written beside their replacements (W1
continues). It adds two keys a writer may now set
([schema.md](./schema.md)):

1. **`Event.Cause`** (`krateo.audit.cause_ref.*`, controllers only): the
   object the controller reconciled, while `Namespace`, `Group`, `Version`,
   `Resource`, `ObjectName` and `ObjectUID` now name the object it **wrote**.
   A v0.4 controller named the reconciled object in `object_ref`; move it to
   `Cause` and put the written object (or, for an external write, only
   `ServerAddress`) where it was. Set `Cause` on every record of a reconcile,
   with its `UID` and `Generation`: they are the join key.
2. **`Event.DenialReason`** (`krateo.audit.denial_reason`): why the writer
   itself refused, on an `OutcomeDenied` record only, spelled through the
   generated `audit.DenialReason*` constants. Each writer class has its own
   closed set: authn's name guard for `request`, `kept_resource_policy` for
   `controller`. A writer that needs a new value adds it to `schema/v1.yaml`
   in a minor release, never as free text.

authn writes as a `request` writer on the scope
`github.com/krateo-platformops/authn/audit`, and its background credential
writes as a `controller` writer on `github.com/krateo-platformops/authn/audit/controller`,
so the live queries report each apart.

## Adopting v0.6.0

A v0.5.0 record is still valid (a test replays records v0.5.0's own `Emit`
wrote and expects v0.5.0's own check report), and a plain bump changes no
record. One rule is tighter, as the schema already defined it:

1. **No status code on a denied record.** `denied` means the writer itself
   refused, so no authority answered and there is no
   `http.response.status_code`. `Check` now reports one there as
   `unexpected`. Leave `StatusCode` at 0 on an `OutcomeDenied` Event.

What a writer may now set ([schema.md](./schema.md)):

2. **`Event.ContentSHA256`** (`krateo.audit.object_ref.content_sha256`): on a
   `create` or `update` that writes content, the `c1:<hex>` value
   `audit.ContentSHA256(group, resource, subresource, obj)` returns for the
   request body as sent, with the target as `object_ref` names it. Never for
   a credential target (a Secret, a token request or review):
   `ContentSHA256` refuses it (`ErrCredentialTarget`) and `Check` reports the
   key there as `not-for-target`.
3. **`Event.Client`** (`krateo.audit.client.*`, request and action writers):
   what the portal asserted in its provenance header, after the writer
   validated it. Set `Client.Rejected` instead when the header was rejected;
   `Emit` then writes it alone.
4. **Four request denial reasons** for authn: `DenialReasonDelegationNotAllowed`
   and `DenialReasonDelegationTooDeep` for `/delegate`;
   `DenialReasonPlatformGroup` for an identity source that asserted a
   `krateo:` group; and `DenialReasonNameMissing` for a verified identity
   that came back with no username. Each is a denied record with no status
   code. A `name_missing` record names the Secret resource but no Secret.

access-review and identity-lifecycle each emit on their own scope,
`github.com/krateo-platformops/access-review/audit` and
`github.com/krateo-platformops/identity-lifecycle/audit`. The shared scope
`github.com/krateo-platformops/audit` stays a controller population for the
rows written before the move.

## Adopting v0.7.0

v0.7.0 is additive. It gives authn's `/delegate` a reason for refusing a
subject token after the actor verified: `DenialReasonSubjectTokenExpired`
(the token has expired, or expires within authn's 1 s margin) and
`DenialReasonSubjectTokenInvalid` (the token did not verify). Both go on a
denied record with no status code; the caller still gets one 401.

## Adopting v0.8.0

v0.8.0 is additive. Every refusal of an identity that has already verified
is a denied record with a closed reason and no status code. It adds six,
for authn:

- the step-up, after the ID token verified: `DenialReasonStepupNotEnabled`
  (step-up is not enabled for the OIDCConfig), `DenialReasonInsufficientAssurance`
  (the ID token's acr is not one of the step-up's acr values) and
  `DenialReasonStaleAuthentication` (no `auth_time`, or older than the
  step-up's maxAge);
- a ServiceAccount login, after the TokenReview authenticated the caller:
  `DenialReasonNotAServiceAccount` (the username is not a ServiceAccount's),
  `DenialReasonNoMapping` (no mapping admits the ServiceAccount) and
  `DenialReasonAmbiguousMapping` (more than one does). The two mapping
  records name the mapping resource without a name.

A token that does not verify never gets a row; an audience mismatch does
(`DenialReasonAudienceMismatch`, v0.17.0): the token verified, so the sender is
known. This holds for the gateway writer too: see its entry in
[schema.md](./schema.md#writers) for a hop refused before verification.
Failures after verification are `failure` rows, not denials, and their
status code is the authority's answer, never authn's own HTTP status. A
failed mapping lookup carries the apiserver's code when the apiserver
answered, and no code when nothing answered. A misconfigured step-up
carries no status code.

## Adopting v0.9.0

v0.9.0 is additive: a plain bump changes no record. It adds one optional
key, **`Event.CheckResult`** (`krateo.audit.check_result`): what a check
the writer ran concluded, on a record whose `Action` is a check. Its closed
set is declared **per action** in `schema/v1.yaml` (a requirement's
`actions:`), not per writer, and spelled through the generated
`audit.CheckResult*` constants.

The first action is authn's `authn.username.check` (`POST
/usernames/check`, audit#23): a request record, verb `get`, targeting the
clientconfig Secret the name guard protects, outcome `success` whenever the
check completed and `failure` when a lookup failed, never `denied`. Its set
is `CheckResultAvailable`, `CheckResultReserved`,
`CheckResultNameClaimed`, `CheckResultNameHeldLegacy`,
`CheckResultNameProvisioned`, `CheckResultNameBound` and
`CheckResultInvalid`. authn owns each value's meaning.

The key appears **only on a success**, when the check ran (a new condition,
`succeeded`, as its `only_when`). A `failure` (the lookup failed) and a
`denied` record (the check never ran) carry none; `Check` reports it there
as `unexpected`.

authn's refusals on this action are denied records with no status code and
no check result:

- `DenialReasonUsernameCheckNotAllowed` (`username_check_not_allowed`, new):
  the caller's TokenReview passed, but its mapping has not opted in
  (`spec.usernameCheck.allowed`), so authn answers 403. The record names the
  checked name's clientconfig Secret.
- v0.8.0's `DenialReasonNoMapping`, `DenialReasonAmbiguousMapping` and
  `DenialReasonNotAServiceAccount`, which name the mapping resource without
  a name, as on `/delegate`. A denial reason is the request writer's on any
  action, so the schema allows them here unchanged.

`Check` reports a value outside the set of the record's action as
`bad-enum`, and the key on any action that declares no set (a record with
no `krateo.action` included) as the new `not-for-action`. Every writer
class other than `request` cannot write it (`not-for-writer`). An action
gains a value, or the key gains an action, in a minor release.

## Adopting v0.10.0

v0.10.0 is additive: a plain bump changes no record. It adds two request
denial reasons (audit#29).

`DenialReasonNameNotIssued` (`name_not_issued`) is for a sign-in whose
username an identity source chose and authn would issue in another form, one
the clientconfig Secret's name derivation would rewrite (authn#141 at `2fb07895`, `internal/helpers/kube/config/guard.go:57-65`, `:126`, `:143-152`).
An administrator-provisioned name (a basic User, a ServiceAccount mapping) is
not refused: it keeps signing in, and its records stay nameless under the
same naming rule (authn#140). The record is denied, with no status code and
no `check_result`, and names the Secret resource without a name: the derived
name would be another username's (coverage.md, "Naming a derived credential
Secret").

`DenialReasonInvalidRequest` (`invalid_request`) is for authn's
`authn.username.check`: a verified, mapped and opted-in caller
sent a body with no username, or one that isn't JSON, so authn answers 400
and the check never runs. The record is denied, with no status code and no
`check_result`. With no username it names the Secret resource without a
name, as `name_missing` does. Like every denial reason, both are the request
writer's alone: `Check` reports it `bad-enum` on a controller and
`not-for-writer` on the gateway and action writers.

## Adopting v0.11.0

v0.11.0 adds API and changes no record or rule. The schema's value formats are
exported validators, generated from schema/v1.yaml (audit#32):
`audit.ValidOpaqueID(s)` and one `Valid*` per format, the generic
`audit.ValidFormat(format, s)`, and `audit.ValidValue(key, s)`, which applies
a key's declared format and returns a `*FormatError` naming the key and the
format, never the value. `Check` uses exactly these.

A writer that takes a value from an untrusted source validates it with them
before writing it, and drops any copy of a pattern it keeps (authn, snowplow,
the gateway).

**One rule tightens: `session.id` is now of format `session_id`**, 1 to 128
of `[A-Za-z0-9._-]` (`audit.ValidSessionID`). Until v0.11.0 any value
passed. The shape is snowplow's, the id's origin: its minted ids (16 hex
characters, or the request's trace id) and identity-lifecycle's (a UUID) fit
it, and dots are safe in baggage and on a log line. `Check` now reports any
other `session.id` as `bad-format`, on every writer that writes it. A writer
that takes the id from inbound baggage refuses a value that isn't of this
format (`ValidSessionID`, or `ValidValue(KeySessionID, s)`) and mints its
own instead.

**Emit never writes an invalid inbound `session.id`.** A baggage `session.id`
that isn't of format `session_id` is left out of the record, per writer:
- the request writer must establish a valid id, so with none on the context
  Emit omits the key and marks it `session` in `krateo.audit.incomplete` (the
  key is markable for it from v0.11.0): the gap is stated, never filled with
  a value `Check` would refuse;
- for the gateway and action writers the key is conditional on inbound
  baggage carrying a `session_id`-formatted value, so a malformed client
  value is refused input, not a gap: Emit omits it plainly, with no marker.
 A writer that wants an id on the
record puts a valid one on the context first, as authn's request middleware
does: it keeps a valid inbound id and mints one otherwise. Every `session.id` that v0.4.0, v0.5.0, v0.8.0, v0.9.1 and
v0.10.0 wrote in this module's compatibility fixtures is of the format.

## Adopting v0.12.0

v0.12.0 is additive (audit#22): a plain bump changes no record.

- **Which endpointRef a stage dialled through.** `Event.EndpointRefNamespace`
  and `Event.EndpointRefName` (`krateo.audit.endpoint_ref.*`, request writer,
  optional), only on a record whose target is `ServerAddress`; `Check`
  reports them anywhere else as `unexpected`. They name the Endpoint
  reference, never credential data. The name is never a per-user clientconfig
  Secret's (one ending in `-clientconfig` or `-clientconfig-stepup` embeds a
  username): `Check` reports it `bad-format`, and `Emit` never writes it.
- **A non-resource path as the target.** `Event.URLPath` (`url.path`, OTel
  semconv) is the request writer's third target form, for a route it served
  that names no object and no endpoint, such as snowplow's
  `POST /debug/shadow-parity` (action `debug.shadowParity`, verb `post`). The
  request writer's target rule is now exactly one of `object_ref`,
  `server.address` and `url.path`; `TargetRule.KeysFor(w)` lists a writer's
  target keys. Every other writer keeps its two, and `url.path` there is
  `not-for-writer`.
- **snowplow's refusals.** Twelve request denial reasons, each a denied
  record with no status code: `destination_refused`,
  `per_user_credential_ref`, `endpoint_ref_malformed`,
  `internal_identity_context`, `write_refused`, `dry_run_not_executed`,
  `dependency_failed`, `uaf_on_write_verb`, `invalid_path`, `template_error`,
  `session_credential_missing`, `step_up_required` (schema/v1.yaml cites
  each refusal site in snowplow). A refusal before the endpoint is resolved
  may know no address: the record marks `target` rather than invent one.
  `per_user_credential_ref` never names the Secret it refused.
  `write_refused` is written only when the refused write had a requester:
  in snowplow, an export's read (snowplow#970). Background work has none and
  writes no record (snowplow#1381). Not denials: a
  Secret the apiserver answered NotFound or Forbidden for, a page-budget
  cut, and a refused 3xx redirect stay failures with the authority's code.
- **A controller's own actor.** `audit.ControllerActor()` returns
  `system:serviceaccount:<namespace>:<name>` from the downward-API variables
  `audit.EnvPodNamespace` (`POD_NAMESPACE`) and `audit.EnvPodServiceAccount`
  (`POD_SERVICE_ACCOUNT`), and `""` when either is unset or is not a name
  Kubernetes gives (a DNS-1123 label for the namespace, a DNS-1123
  subdomain for the ServiceAccount). With `""`, pass no `WithActor`: every
  record is then marked `actor`, and names no principal it is not.
  `audit.ServiceAccountActor(namespace, name)` is the same rule on values
  in hand. It replaces each controller's own copy (access-review and
  identity-lifecycle carry one). The chart sets both from the pod's own
  fields, and should refuse an override of either (an `extraEnv` entry, say):

  ```yaml
  env:
    - name: POD_NAMESPACE
      valueFrom:
        fieldRef:
          fieldPath: metadata.namespace
    - name: POD_SERVICE_ACCOUNT
      valueFrom:
        fieldRef:
          fieldPath: spec.serviceAccountName
  ```

  ```go
  opts := []audit.Option{audit.WithWriter(audit.WriterController)}
  if actor := audit.ControllerActor(); actor != "" {
  	opts = append(opts, audit.WithActor(actor, audit.ClassController))
  }
  emitter := audit.New(logger, opts...)
  ```

## Adopting v0.13.0

v0.13.0 is additive: a plain bump changes no record and no content hash.
A content comparator that takes `audit.AuthorizationAnnotations()` now also
counts `authn.krateo.io/username`.

- **Authorization-bearing labels.** `audit.AuthorizationLabels()` returns
  `authn.krateo.io/principal` and `authn.krateo.io/username-label`, which
  authn will stamp on every session Secret (planned, per authn#144, behind
  `exactUsernames.enabled`, off by default) and which acmp's tenant
  onboarding reads. It sits beside
  `audit.AuthorizationAnnotations()`, and both are generated from one
  schema list, `authorization_metadata`, where each entry declares its
  kind, its key and why it is content.
- **One more authorization annotation.** `audit.AuthorizationAnnotations()`
  adds `authn.krateo.io/username` (plumbing v1.58.0's
  `endpoints.UsernameAnnotation`): the exact username a session Secret
  holds the credential of, by which a reader proves the Secret is the
  requester's (`endpoints.OwnsSecret`; snowplow#1382, planned, will read
  it so). acmp's tenant onboarding requires the session Secret's name to
  equal the annotation's value + `-clientconfig`. authn will stamp it on
  every session Secret (planned, per authn#144, behind
  `exactUsernames.enabled`, off by default).
- **What content is.** The desired state (coverage.md, boundary ruling 1)
  plus the declared annotations and labels, compared by key and value. A
  write that changes a declared annotation or label, adds it or removes it
  is a content change; an undeclared one is metadata; a key counts only as
  the kind it is declared as. The comparator is plumbing's
  `kubeutil/content`, which takes both lists from v1.59.0
  (`content.DiffersWith`, `content.Keys`). `content.Differs` is unchanged
  and counts the annotations only, so a writer moves to `DiffersWith` to
  count the labels:

  ```go
  import (
  	"github.com/krateo-platformops/audit"
  	"github.com/krateo-platformops/plumbing/kubeutil/content"
  )

  // before and after are runtime.Object values, the object as it was and as the write leaves it.
  changed, err := content.DiffersWith(before, after, content.Keys{
  	Annotations: audit.AuthorizationAnnotations(),
  	Labels:      audit.AuthorizationLabels(),
  })
  ```

  `content.CanonicalWith(obj, keys)` is the form it compares.
- **Testing a comparator.** `audittest.AuthorizationMetadataCases()` is the
  rule as cases, derived from the schema: run each `Before` and `After`
  through the comparator (as `&unstructured.Unstructured{Object: c.Before}`
  for `DiffersWith`), and its verdict must be `Changed`.
- **The content hash.** Form c1's key set is frozen:
  `audit.ContentFormC1Annotations()`, v0.12.0's two annotations
  (`authn.krateo.io/strategy`, `authn.krateo.io/groups`), and no label. It
  is not `audit.AuthorizationAnnotations()`, so declaring
  `authn.krateo.io/username` (or any later key) never changes a c1 hash. A
  comparator counts every declared key, so it can report a content change
  that c1 does not hash. To check a c1 hash against the annotations,
  compare `ContentFormC1Annotations()`. Hashing another key set is a new
  form, c2. The new keys' carrier, the session Secret, is a credential
  target, which carries no content hash.
- **The writer's own RBAC refusal.** `audit.DenialReasonRbacNotAllowed`
  (`rbac_not_allowed`), a request denial reason: the writer itself
  evaluated Kubernetes RBAC for a verified caller and refused before its
  handler ran and before any dial for the request. With the cache off the
  evaluation is a SelfSubjectAccessReview, still the writer's own decision.
  A denied record with no status code. In snowplow, DebugAuthz
  refusing `POST /debug/shadow-parity` (schema/v1.yaml cites the sites).
  An authority's 403, such as the apiserver answering 403, is not this
  reason: it stays a failure with the authority's status code.

## Adopting v0.14.0

v0.14.0 is additive: a plain bump changes no record and no content hash.

- **A username check's claimant.** `authn.username.check` gains two
  results, `audit.CheckResultNameClaimedByClaimant` and
  `audit.CheckResultNameClaimedByAnother`: the name is claimed, and the
  claim is (or is not) the claimant's, the identity the request said it
  expects (authn#146, merged; authn writes them). The writer's obligation, which
  `Check` can't verify because it never sees the request: write these two
  only when the request carried a claimant, and bare `name_claimed` only
  when it didn't. Never record the claimant's identity.
- **A kept value.** A controller that declines to overwrite an
  authorization-bearing annotation or label an object already holds with
  another value writes a denied `update` with
  `audit.DenialReasonKeptExistingValue` and the key it kept in
  `Event.AuthorizationKey` (`krateo.audit.authorization_key`), one record
  per key, never a value. Nothing was sent, so the record has no
  `HTTPMethod` and no status code: for a controller, `http.request.method`
  is conditional on an HTTP request having been made, as on a kept
  deletion:

  ```go
  key, ok := audit.AuthorizationKeyValue(audit.MetadataKindAnnotation, "authn.krateo.io/username")
  if ok {
  	e.Emit(ctx, audit.Event{Action: "authn.identity.inconsistent", Verb: "update",
  		Outcome: audit.OutcomeDenied, DenialReason: audit.DenialReasonKeptExistingValue, AuthorizationKey: key,
  		Namespace: ns, Version: "v1", Resource: "secrets", Kind: "Secret", ObjectName: name, Preview: preview})
  }
  ```

  The key's closed set is generated from `authorization_metadata`
  (`<kind>:<key>`), so it grows with that list. `Check` reports the key
  without the reason as `unexpected` and the reason without the key as
  `missing`. First user: authn's startup identity backfill (authn#147,
  merged; it writes `authn.identity.inconsistent`), which compares those keys only with exact naming on
  (`exactUsernames.enabled`, off by default): on authn's default path it
  writes no such record.
- **Naming a derived credential Secret** ([coverage.md](./coverage.md)) now
  applies to refusals and username checks only: a successful write names
  the Secret it wrote.
- **oasgen-provider's population**,
  `github.com/krateo-platformops/oasgen-provider/audit` (controller), for
  its RBAC and admission-policy writes (oasgen-provider#543). A new scope is
  the emitting module's path plus `/audit`; rest-dynamic-controller's bare
  `rest-dynamic-controller/audit` is a historical exception. Its
  `admissionpolicy.apply` is not in the `krateo.action` registry yet: no
  emit site writes it, and a literal is registered with its emit site.
  `rbac.apply` and `rbac.delete` are registered (core-provider writes them)
  and say oasgen-provider will write them too.

## Adopting v0.15.0

v0.15.0 is additive: a plain bump changes no record and no content hash,
and every record an earlier release wrote stays valid.

- **The verified identity's claim** (audit#37). authn's sign-in records
  (the four logins, the ServiceAccount login, OIDC step-up) carry
  `Event.IdentityClaim` (`krateo.audit.identity.claim`): exactly
  `storage.EncodeClaim(strategy, subject.Issuer, subject.ID)`, built after
  the identity verified, on success, denied and failure alike, so an
  administrator can read from a denied record the string to write to the
  `authn.krateo.io/claim` annotation. Never from request input; not on
  `/delegate` or `/usernames/check`. It is identity, handled as `user.name`
  is. `Check` refuses any other shape (format `identity_claim`, with
  `audit.ValidIdentityClaim`), and Emit omits a value of another shape.

  ```go
  ev.IdentityClaim = storage.EncodeClaim(strategy, subject.Issuer, subject.ID) // e.g. ["oidc","https://idp.example.com/realms/krateo","<sub>"]
  ```

- **A `/delegate` token's audience** (authn#155). `Event.TokenAudience`
  (`krateo.audit.token.audience`): on success, the audience the token was
  issued for, only when one was requested; on a refusal with
  `audit.DenialReasonAudienceNotAllowed` (not in the actor mapping's
  `spec.delegation.audiences`, RFC 8693 `invalid_target`), always the
  requested audience: it is always well formed, since a malformed one is
  `invalid_request`, never `audience_not_allowed`. It is bounded by format,
  not by values (`audit.ValidTokenAudience`): a DNS-1123 subdomain
  (lowercase, at most 253), or an absolute URI of at most 2048 characters: `https://`, a host that is a strict DNS-1123 subdomain (lowercase, at most 253, labels 1 to 63 of `[a-z0-9-]` not starting or ending with `-`), an optional `:port` (decimal 1 to 65535, no leading zero, never empty), and an optional path: empty, or `/`-separated segments of `[A-Za-z0-9._~-]` only, none empty except a single trailing `/`, none `.` or `..`. So no userinfo, query, fragment or percent-encoding: none of `@ ; ? # %` can appear. For example
  `https://agentiko.example.com/a2a` or `https://agentiko.example.com:8443/`;
  never `https://x.example.com/alice@example.com`, `/john%20doe`, `/%00`,
  `/;user=alice`, an uppercase host, port `0`, `080` or `65536`, `//`, a
  `.` segment, or anything longer than 2048. A malformed requested audience is
  `audit.DenialReasonInvalidRequest`, recorded without it: Emit drops a
  malformed value, and `Check` refuses the key on any record that is not a
  success or an `audience_not_allowed` refusal.
- **`/delegate` with an identity provider's subject token** (authn#155).
  The subject's username must have a credential Secret that already
  carries exactly that identity's claim; three causes, three reasons, each
  naming the username's credential Secret, with no status code:
  `audit.DenialReasonSubjectNotSignedIn` (new: no credential Secret, the
  person has never signed in; routine), `DenialReasonNameHeldLegacy` (a
  Secret with no claim) and `DenialReasonNameClaimed` (another identity's
  claim; security-relevant). `subject_token_invalid` also covers a wrong
  `iss` or `aud`, and `platform_group` and `group_not_allowed` apply to the
  subject token too.
- **The public actor class** (audit#38). `audit.ClassPublic`, the request
  writer's only, for a request that carried no credential at all and was
  served as the writer's configured public identity (snowplow's opt-in
  public identity, snowplow#1334). It is not `Known`, so `ParseClaim`
  never returns it and no delegation link is of it: the writer sets it
  itself. `Check` refuses it on any other writer, and beside
  `krateo.audit.identity.claim`, `on_behalf_of` or `delegation`, which
  name a person. A writer that recorded such records marked
  `actor_class` now writes the class instead.
- **The actor class's closed sets are per writer.** `KeySpec.Values` of
  `krateo.audit.actor_class` is now empty; each writer's set is in
  `Requirement.Values` (generated constants `audit.ActorClass*`). The four
  credential classes are every writer's; only the request writer's adds
  `public`.

## Adopting v0.16.0

v0.16.0 is additive: a plain bump changes no record and no content hash,
and every record an earlier release wrote stays valid.

- **`/delegate` refusing a subject that is not a person** (authn#165).
  `audit.DenialReasonSubjectNotAPerson`, the request writer's only, on a
  denied record with no status code: an identity provider's subject token
  verified, but it carries no user session (a service account's client
  credentials token), so the exchange names no person to act for. Not
  `subject_token_invalid`, which is a token that did not verify.

## Adopting v0.17.0

v0.17.0 is additive: a plain bump changes no record and no content hash,
and every record an earlier release wrote stays valid.

- **A recipient refusing a token meant for others** (snowplow#1596).
  `audit.DenialReasonAudienceMismatch`, the request writer's only, on a
  denied record with no status code: the bearer token verified, but its
  `aud` names only other recipients, or is an empty list. A token with no
  `aud` is accepted, never this. Record it only from claims that verified
  (plumbing's `ErrAudienceMismatch` returns them), so the actor and its
  class are the token's signed ones; a token that did not verify is counted,
  never a row. This replaces the v0.16 rule that an audience mismatch never
  gets a row.
  **Test for it FIRST.** plumbing's validator returns `ErrAudienceMismatch`
  wrapped with `ErrTokenInvalid` (`jwtutil/validate.go`, `fmt.Errorf("%w:
  %w", ErrTokenInvalid, ErrAudienceMismatch)`), so `errors.Is(err,
  jwtutil.ErrTokenInvalid)` is also true for it. A consumer that tests
  `ErrTokenInvalid` before `ErrAudienceMismatch` sends it down the counted,
  no-row branch and never writes the row.

## Adopting v0.18.0

v0.18.0 is additive: a plain bump changes no record and no content hash,
and every record an earlier release wrote stays valid.

- **authn refusing a namespace-scoped delegation** (authn#207).
  `audit.DenialReasonNamespaceNotAllowed`, `audit.DenialReasonNamespaceUnavailable`
  and `audit.DenialReasonTtlExceedsPolicy`, the request writer's only, each on
  a denied record with no status code. Write `namespace_not_allowed` when the
  delegation policy does not admit the requested namespace,
  `namespace_unavailable` when that namespace does not exist or is
  terminating, and `ttl_exceeds_policy` when the requested token ttl is
  greater than the policy's maximum. authn's answer to the caller does not
  tell the first two apart, so a caller cannot probe which namespaces exist;
  only the record names the reason.

## Adopting v0.19.0

v0.19.0 is additive: a plain bump changes no record and no content hash,
and every record an earlier release wrote stays valid. `schema_version` stays
`"1"`.

- **A new writer class, `pam`** (`audit.WriterPAM`): the privileged-access
  proxy in front of the Kubernetes API. An administrator with an authn token
  reaches the apiserver as a short-lived client certificate. One record is
  written per request (`krateo.action` `pam.request`, phase `request`); a
  watch, and an exec, attach or port-forward stream, get an `open` record and
  a `close` record (`pam.stream`) that share `krateo.audit.request_id`; a
  fetch of a stored session recording is `pam.replay`. The actions are
  `audit.ActionPAMRequest`, `ActionPAMStream` and `ActionPAMReplay`.
  `krateo.audit.record_phase` is declared per action, so `Check` reports a
  phase an action does not declare as `bad-enum`, and a pam record of any
  other action as `not-for-action`.
- **What a pam record carries.** The request writer's keys, with these
  differences. Required: `user.roles`, `url.path` (the path it served, beside
  the object that path names: pam's target is at least one of the two, not
  exactly one), `krateo.request.received_time_unix_nano`,
  `krateo.request.source_ips`, `krateo.audit.request_id` and
  `krateo.audit.record_phase`; and a status code of 100 to 599 on every
  answered record (outcome `success` or `failure`), none on a denied one. The
  actor class is conditional and markable as for the request writer, but
  never `public`. `krateo.audit.verb` keeps its closed set: exec, attach and
  port-forward are `create` or `get` with `krateo.audit.object_ref.subresource`
  `exec`, `attach` or `portforward`, which a plain `pam.request` never
  addresses. Never written: `krateo.request.uri`, `server.address`, the
  impersonation keys and the controller's `cause_ref` keys. pam's
  `user.name`, `user_agent.original` and `url.path` are 1 to 1000 characters
  with no control character; that holds for pam alone, and every other
  writer's text is as before.
- **Rules between keys.** The stream subresources are the Kubernetes API's
  session-carrying stream subresources (exec, attach, portforward) plus log:
  exec, attach, portforward and log. The set is the library's, taken from
  Kubernetes; which of them a proxy serves is in [coverage.md](./coverage.md),
  and serving another needs no schema release.
  - *What the path check is for.* A pam writer records the path it sends to
    the Kubernetes API server: a proxy served under a prefix removes its own
    prefix before recording. The checker's tolerance of a leading prefix is a
    courtesy for consistency checking, not a control, and a prefix that itself
    contains an `api` or `apis` segment defeats it (the path is read from the
    first such segment: `/api/gw/api/v1/namespaces/a/pods/p/exec` is not
    judged as the exec of pod `p`, and the library pins that as a known
    non-detection). The checker refuses records that contradict THEMSELVES; it
    cannot know what really happened, and a writer that records a false path
    is outside what a schema can catch: that is what a consumer's own tests
    against `audit.Check` and the recording store are for.
  - *`log` is a request or a stream.* A path that derives `log` must name
    `log` on the record, as a `pam.request` (a plain GET) or as a `pam.stream`
    (a followed log), and never as a watch or a replay. A `log` stream's open
    may answer 200 or 101; an exec, attach or portforward open answers 101.
  - *`url.path` is read as the Kubernetes API server reads it* (the schema's
    condition `pam_path_contradicts_record`, not a match on how the path
    ends). The object is derived from the path (`requestinfo.go` of
    kubernetes/kubernetes at v1.31.0): the first `api` or `apis` segment
    starts it, so a prefix is tolerated; a path that is not canonical (below)
    is not read at all and derives nothing, and a canonical path is
    percent-decoded once and one trailing slash trimmed; core or named group,
    then the version; an optional `namespaces/<ns>` (`status` and `finalize`
    after it are the namespace's own subresources); the resource, name and
    subresource; the deprecated `/watch/` and `/proxy/` forms before the
    resource (a proxy has no subresource); whatever follows the subresource is
    a tail (`pods/p/proxy/x/y` is the `proxy` subresource of pod `p`). A path
    that is not a resource path (too few segments, a session path) claims
    nothing. Then: when the derived subresource is one of the four, the
    record must be a stream record that names it, whether or not it names any
    object (a `pam.stream` that is not a watch whose `object_ref.subresource`
    is that one, or marked missing; for `log` only, a `pam.request` naming
    `log` is also allowed, as a log that is not followed is no stream), and a
    `pam.request`, a `pam.replay` or a watch on such a path is refused; and
    when the record names a namespace, resource, name or subresource, they
    must equal what the path derives. There are three exceptions: the namespace
    of a namespace object; a denied record that names the subresource `proxy`
    on a path in the deprecated `/proxy/` form, which has no subresource (the
    refusal of the same request in the subresource form names `proxy`, and
    both reach the API server's proxy handler; on a record that was not denied
    the subresource is what the path derives, none); and a name a list or
    watch took from a field selector. The apiserver sets that name only when the verb came from the
    method and the query (a GET or HEAD with no name, which is a list, or
    `?watch=true`) and the selector is one `metadata.name`, so the record's
    verb is `list` or `watch`, the path ends at the collection, and the path
    has no deprecated `/watch/` or `/proxy/` form (those forms do not parse
    selectors). A path with an `api` segment inside its prefix is read from
    the first one, as the apiserver is behind the prefix.
  - *Text and names.* A pam text key and every element of a list key are 1 to
    1000 characters with no control or format character (C0, DEL, C1, U+2028
    and U+2029, bidirectional and zero-width characters), and the namespace,
    object name, resource, API group and version, the `on_behalf_of` name, the
    `user.roles` elements and the `source_ips` have their own formats
    (Kubernetes names, an IP address). `user.roles` is conditional on the
    token carrying groups (a pam token has no groups claim), so a record
    without it is valid; `source_ips` and the received time are markable.
  - *Status.* A `success` record has a status of 100 to 399 and a `failure`
    one 400 to 599; 101 only on a stream; and the open record of an exec,
    attach or portforward stream that succeeded has status 101, the protocol
    switch that opened it. The table is in Go (`audit.StatusRanges`) and the
    schema's text is tested against it.
  - *Verb and method.* A record keeps the verb and the method in agreement,
    by this one table: GET is get, list or watch; HEAD is get or head; POST is
    create or post; PUT is update or put; PATCH is patch; DELETE is delete or
    deletecollection; OPTIONS is options; any other method constrains no
    verb. Beside it, a `pam.request` never has the verb `watch` (a watch is a
    `pam.stream`), and a `pam.replay` is a read: the verb `get` and the method
    `GET`; where its path carries a UUID, it is the record's own session id and
    no other. The table is in Go (`audit.VerbsOfMethod`) and the schema's
    text is tested against it.
  - *Grant, delegation, recordings.* A `success` or `failure` record names
    its grant (markable as `grant_id`), and a `delegation_refused` denial
    names its delegation keys. A complete capture counts its bytes; a denied
    stream close is refused; the nil UUID, year 0000 in the object key, and
    the all-zero or empty-input hash of a recording that counted bytes are
    refused.
- **New keys, pam's only.** `krateo.audit.request_id` (stable across export
  retries; the open and close records of one stream share it),
  `krateo.audit.record_phase` (`request`, `open` or `close`),
  `krateo.audit.duration_ms` (on `request` and `close`, refused on `open`),
  `krateo.audit.pam.session_id` (the stream id, required on both records of a
  recorded stream and on a served `pam.replay`, optional on a refused or
  failed one; marker `stream_id`; not `session.id`, which stays the baggage
  correlation id), `krateo.audit.pam.grant_id` (the approved break-glass
  grant, a Kubernetes object name; **identity**, because a grant's name is
  chosen by people, so it stays out of spans and ordinary logs; presenting it
  grants nothing), `krateo.audit.object_ref.container` (the exec, attach or
  log target container, a DNS-1123 label, only on those subresources), and
  the recording's `krateo.audit.content.*` keys, written on the `close`
  record of a recorded stream only (`object_key` also on a served
  `pam.replay`): `object_key` (opaque, no principal, namespace or pod name;
  its extension is `.cast` for exec and attach and `.pfwd` for port-forward,
  and `Check` reports the other as `unexpected`), `sha256` (of the final
  stored bytes, after the locked commit; not `object_ref.content_sha256`,
  which hashes the Kubernetes object), `bytes.stdin`, `.stdout` and
  `.stderr` (exec and attach only), `.forward` (port-forward only) and
  `capture` (`complete`, `terminated_at_cap`, `failed`; `partial` since
  v0.32.0, `stream_cut` since v0.36.0). A recording's bytes
  are never in a record. A **recorded stream** is a `pam.stream` of `exec`,
  `attach` or `portforward`. A **watch** is a `pam.stream` too, but has no
  session id and no content: `Check` reports either on it as `unexpected`.
  When `capture` is `complete`, `terminated_at_cap` or `stream_cut` the `object_key` and the
  `sha256` are required, and neither may be written when it is `failed` or on
  a denied close; a writer that cannot give one omits it and marks
  `content_object_key` or `content_hash`, which `Check` reports `incomplete`.
  A **served** replay (outcome `success`) must name its `object_key` the same
  way; a refused or failed replay names no recording.
- **A recording kept in pieces (v0.32.0).** On the close record of a recorded
  stream only: `content.pieces` (int, at least 1: the stored pieces, the end
  piece included; its presence says "kept in pieces") and
  `content.head_sha256` (the hash of the LAST stored piece, which chains to the
  ones before it). A recording in pieces has `head_sha256` and no `sha256`,
  and a whole one has `sha256` and no `head_sha256`: exactly one of the two
  when something was stored, and `Check` reports the other as `unexpected`.
  `object_key` is then the PREFIX `sessions/yyyy/mm/dd/<uuid>/` (trailing
  slash, no extension; the pieces are `<prefix><8 digits>`): on a close record
  the prefix form exactly when `pieces` is there, and the `.cast` / `.pfwd`
  extension rule holds for the one-object form only. `head_sha256` is refused
  when it is 64 zeros or the hash of no input: the end piece carries the chain
  and is never empty.
  `capture` gains a fourth value, `partial`: pieces were stored and the end
  piece was not (`complete`, `terminated_at_cap` and `stream_cut` mean the end
  piece is stored). `partial` requires `pieces`, `head_sha256`, `object_key` and the new
  `content.capture_reason` (`recording_failed` or `protocol`); the reason is
  also allowed, and optional, with `failed`, which alone may say `not_started`
  (a stored piece says the recording did start); it is unexpected with
  anything else. A writer that cannot give the head hash marks
  `content_head_hash`. `bytes.stdin` is now "as counted": the input itself may
  be left out of the recording. The command line of an exec is in no record.
  Every record valid before stays valid: the new keys appear only where the
  writer chooses them.
- **The source of a step's time (v0.32.0).** The controller writer says where
  the time of a step of a grant's life comes from in `krateo.audit.time_source`
  (`Event.TimeSource`): `stored` (the time stands on the object), `observed`
  (the controller saw the step, at most two minutes after its last reading
  without it, and stored that time on the object) or `unknown` (the program
  cannot say when it happened). It is required on `grant.request`,
  `grant.approve`, `grant.deny`, `grant.revoke` and `grant.expire`, optional on
  the writer's other actions, and no other writer writes it. With `stored` or
  `observed`, `Event.Time` is the record's Timestamp and must be set. With
  `unknown` the record has NO Timestamp, only the observed time (the time of
  sending), and `Event.Time` must be zero: Emit never fills in the time of the
  call as the time of a step. For `grant.approve`, `stored` is the moment the
  grant became active, at most one pass of the controller after the click; an
  approval withdrawn before that is `observed`. `krateo.audit.grant.scope_name`
  (`Event.GrantScopeName`, a `dns_label`) names the released right as the
  platform's configuration does: required on the five grant actions, written
  nowhere else; a value of another form is refused by `Check` and left out by
  `Emit`, which marks `grant_scope_name`; the value is never quoted. `Check` sees the attributes only, so the
  pairing of source and time is Emit's (`EmitChecked` errors above).
- **The steps of a grant (v0.32.0).** The controller writer writes one record
  per step of an emergency-access grant: `grant.request`, `grant.approve`,
  `grant.deny`, `grant.revoke`, `grant.expire`, outcome `success` when the step
  took effect (a step that failed is a `failure` record of the same action),
  phase `result`. The actor is the controller's own service account, class
  `controller` (a human actor is refused); `affected_user.name` is the person
  the grant is for (required); `krateo.audit.acted_by.name` is the person who
  did the step (required on a request, an approval and a denial; absent on an
  expiry; a revoke has exactly one of the name, the marker `acted_by_name` and
  `krateo.audit.acted_by.program`, which says that the program itself ended the
  grant) with `krateo.audit.acted_by.source`, required with the name:
  `admission` (an admission policy guarantees the name is the signed-in user who
  wrote it) or `object_status` (the program read it from the object; nobody
  verified it).
  The object is the Grant: `object_ref.api_group` `breakglass.krateo.io`,
  `resource` `grants`, `name` and `uid` (all required), `namespace` when it is
  namespaced; another group or resource is refused. `krateo.audit.request_id`
  is `audit.GrantRequestID(uid)`, the base64url (no padding) of the first 16
  bytes of SHA-256("grant:" + uid): Emit sets it, and all steps of one grant
  share it, so that the chain joins. With the phase `result`, the record key
  (request id, phase, action, the person's uid) is equal for a step written
  twice and different for each step; readers count
  `uniqExact(request_id, record_phase, action)`. The record's Timestamp is the
  time of the step (see `time_source`), the observed time the time of sending.
  `krateo.audit.grant.scope_name` (required) names the released right;
  `grant.scope` (`view` or `change`) and `grant.target_namespace` are never
  required, and the namespace only together with the scope: with the scope and
  no namespace the right is cluster-wide, with no scope the right was removed or
  changed in the configuration after the request, and its kind and namespace are
  unknown. `grant.not_before` and `grant.expires_at` (RFC 3339, written in UTC
  by Emit from a `time.Time`) are always both or neither; required on a
  `grant.approve` whose `time_source` is `stored`, optional on an approval with
  `observed` or `unknown` and on `grant.revoke` and `grant.expire`, refused on
  `grant.request` and `grant.deny`. `grant.justification_given` is a flag, never
  the text. The retention class of the five actions is class A (24 months),
  decided where records are stored, by the action name.
- **The replay of a recording (v0.32.0).** `pam.replay` stays one record per
  opened recording; its `object_key` is the prefix form exactly when
  `content.pieces` is present (the number of pieces of the recording that was
  opened; with `incomplete`, and on a failed replay such as `mismatch`, the
  number that ARE THERE; a failed replay may carry it and never must; never on a
  refusal or a listing). The number the closing record names is not on the
  replay: compare it with `content.pieces` on the closing record of the same
  recording, found with `krateo.audit.pam.session_id`, which a replay, failed
  or served, and the closing record both carry. New: `content.check`
  (`ok`, `unconfirmed` or `incomplete` with outcome `success`; `mismatch`,
  `broken`, `not_found`, `unavailable` or `too_large` with outcome `failure`; absent on a
  refusal; any other pairing is unexpected). `ok` means the chain holds AND it
  matches the three values the caller gave from the closing record (session id,
  number of pieces, last hash); `unconfirmed`, the chain holds but the caller
  did not give all three; `mismatch`, the chain holds but the values given do
  not match, so the recording is not shown (it names the session, never an
  object key; this includes a recording without its end piece whose closing
  record names more pieces than are there, 20 named and 18 there, with the given
  hash). `incomplete` is the end piece missing (the session ended because the
  store failed) AND the values given, if all three, matching what is there; it
  never carries the given hash. `ok` and `mismatch` also carry `content.given_head_sha256`
  (`Content.GivenHeadSHA256`): the last hash the CALLER gave, not read from
  the audit store, in the format of `content.head_sha256` with the same
  refusal of 64 zeros and of the hash of no input; required with those two
  values, refused with every other value and on every other action, never
  marked, `affected_user.name` (the person recorded, as the recorder
  stored it, never from the caller: required on a success, written when known
  on a failure, absent on a refusal, never equal to `user.name`), and the
  session id on a success, a failure and `replay_own_session`. A failure names
  the session and no `object_key`. When the session id asked for is no UUID,
  the writer cannot name it and the caller's text is never written: the
  session id is left out and marked `stream_id`, `content.check` is
  `not_found`, the outcome is `failure`, and `Check` accepts the record as
  marked incomplete. `http.response.status_code` is not required
  on a `pam.replay` (`content.check` says more); its other rules stay. A
  listing is its own action, `pam.replay.list` (phase `request`, verb `list`,
  method `GET`): one record per listing, no session, no key, no filter text.
  Two denial reasons: `replay_not_allowed` (signed in, not in the group that
  may replay; `pam.replay` and `pam.replay.list`, checked first) and
  `replay_own_session` (the viewer is the person recorded; `pam.replay` only;
  the record names the session). There is no `pam.replay.close`.
- **Denial reasons.** A `denied` pam record is pam-hop's own refusal, made
  before it forwarded anything, with no status code, and it always names its
  reason (`krateo.audit.denial_reason` is required on a denied pam record: a
  denied record with none is a forwarded refusal mislabelled). Its closed
  set: `audience_mismatch` (the request writer's value, reused: the token's
  `aud` names other recipients), `audience_missing` (the token has no `aud`;
  pam-hop requires its own audience), `subject_invalid` (the token verified,
  but its subject is missing, is not one of the proxy's users, or names an
  empty user, or its `username` claim disagrees with it: never a signature,
  issuer or expiry failure, which are counted and never rows; `user.name` is
  only the verified subject's user, omitted and marked `actor` when there is
  none), `grant_claim_invalid` (the grant claim is missing, or not a
  Kubernetes object name), `grant_not_active` (the grant is absent, not phase
  Active, revoked or past its expiry, or its credential Secret is absent or
  the certificate is outside its validity. The grant's state is checked first (phase and revocation, then expiry, then approval): a grant that is not phase Active, including a pending Requested one with no approver, is grant_not_active, never grant_not_approved.),
  `grant_not_approved` (the grant's approver is empty or is the requester: a
  separation-of-duties failure, only for a grant that is otherwise Active and
  unexpired. The grant's state is checked first (phase and revocation, then expiry, then approval): a grant that is not phase Active, including a pending Requested one with no approver, is grant_not_active, never grant_not_approved.),
  `requester_mismatch` (the live grant's requester differs from the token's
  user; `user.name` is the token's user, never the requester),
  `credential_invalid` (the credential Secret exists but is malformed or
  names no grant: platform-side state issued by authn, never caused by the
  caller; the record never names the Secret), `credential_mismatch` (the
  certificate does not match the token), `credential_grant_mismatch` (the
  Secret names another grant than the live one: a surviving credential
  presented for a re-created grant of the same name; security-relevant),
  `delegation_refused` (the token carries `act`) and, since v0.22.0, a fourth
  refusal made before any stream existed, `path_not_canonical` (see Adopting
  v0.22.0), beside three that are told apart by one boundary:
  `subresource_not_allowed` (the proxy does not allow this subresource,
  upgrade or not), `upgrade_not_allowed` (the proxy forwards no protocol
  upgrade on this request, whatever the protocol) and `protocol_not_allowed`
  (an upgrade is accepted here, but not with this protocol; the protocol a
  proxy refuses, SPDY for pam-hop, is in `docs/coverage.md`). The order a
  proxy applies when more than one fits (subresource, then upgrade, then
  protocol) is the consumer's behaviour and is not enforced by the library.
  None of the three is a value of a `pam.replay`'s denial reason: a replay is
  a read of a stored recording, with no subresource and no upgrade, and
  `denial_reason` is a per-action set for pam, so `Check` reports it
  `bad-enum` there. All three carry no stream id, no content, no duration and no status (each
  present is `unexpected`) and are valid on a denied record only;
  `protocol_not_allowed` was looser before this release's review (a stream id
  or a duration was allowed on it) and is now the same. `subresource_not_allowed`
  has one more rule: the record names the refused
  refused subresource in `krateo.audit.object_ref.subresource` (required, any
  well-formed subresource name: which one a proxy refuses is that proxy's
  coverage), the action follows what the path derives (exec, attach and
  portforward give a `pam.stream` record, with the phase `open`; `log` a
  request or a stream; any other subresource, `proxy` included, a
  `pam.request`), and it carries no stream id, no content, no duration and no
  status; each of them present is `unexpected`. It is valid on a denied
  record only. A strict consumer writes it with `EmitChecked`, which returns
  nil for this shape. The claim, prefix and annotation names
  are pam-hop's, in `docs/coverage.md`, not the schema's. There is no
  `rbac_not_allowed`: pam-hop runs no authorization check of its own, so an
  apiserver 403 it forwards is `outcome` failure with the apiserver's status.
  The 503 when the audit record could not be delivered and the 500 when it
  failed its own `Check` are failures too, never denials, and carry no
  `krateo.audit.token.audience`. On a served record
  `krateo.audit.token.audience` is the presented token's own `aud` (pam's
  audience), not one pam issued. `on_behalf_of` and `delegation` are written
  on a pam record only when denied (a delegated token is refused with
  `delegation_refused`).
- **Formats.** `krateo.audit.pam.session_id` is a UUID (format `uuid`);
  `krateo.audit.content.object_key` is `sessions/YYYY/MM/DD/<uuid>.cast` or
  `.pfwd`, the date a real calendar date (the new format `pam_object_key`,
  `audit.ValidPAMObjectKey`), so a principal, namespace or pod name cannot be
  in it. `request_id` is the id the writer mints, one per request (format
  `opaque_id`); it is not the gateway's id, which a client could set:
  correlate with the gateway through trace context. `object_ref.container`
  is a DNS-1123 label (the new format `dns_label`), `grant_id` a Kubernetes
  object name (`k8s_object_name`), and pam's free text `printable_text`.
- **No v0.3 keys.** The schema now lets a replaced key take a writer out
  (`writers: {pam: not_applicable}` on the key): pam writes none of
  `outcome`, `enduser.id`, `k8s.resource.*` or `k8s.object.*`, `Check`
  reports one `not-for-writer`, and `Emit` adds none for a pam Emitter. The
  other writers' dual-write is unchanged.
- **Incomplete is not a violation.** A pam writer that cannot establish a
  markable key (`user.name`, `krateo.audit.actor_class`, the stream id, the
  recording's key and hash) omits it and names its marker in
  `krateo.audit.incomplete`: `Check` reports it `incomplete`, never
  `missing`, so a reader can refuse a record on a violation and serve and
  audit one that is only incomplete. A marker of pam's own keys is valid on a
  pam record only; on another writer's it makes `krateo.audit.incomplete`
  `bad-format`, as before v0.19.0.
- **Write pam records with `Emit`**, from an Emitter built with
  `audit.WithWriter(audit.WriterPAM)`. New `Event` fields: `RequestID`,
  `RecordPhase`, `Duration` (a `*time.Duration`, written in whole
  milliseconds; nil omits the key, as an open record must), `Container`,
  `PAM` (`SessionID`, `GrantID`) and `Content` (`ObjectKey`, `SHA256`,
  `Capture`, and `Bytes`, whose four counts are `*int64`: build them with
  `audit.Int64`, and a pointer to 0 is written). pam is a **strict** writer
  (`audit.StrictEmit(audit.WriterPAM)`): Emit omits keys by this rule, in
  order. First pass, on the record as given: every key whose own value Check
  refuses (a key not in the schema or not for pam, a path with a query, a
  container name that is a command, a grant that is a token, a status out of
  range, a verb or capture outside its set, a control character in a name or
  user agent, a stream id, object key or hash that is not of its format), and
  a value of a per-action key that no action at all allows. Second pass, on
  what remains: every key Check reports `unexpected` or `not-for-action`,
  that is a key the rest of the record forbids (content on an open record, a
  status beside a denial, a status that contradicts the outcome, a path that
  contradicts the record), EXCEPT a key that is forbidden only because a
  omission changed what forbids it (the action was omitted, or a
  condition that governs the key decides otherwise for some values the omitted
  keys could have had): that key is kept, the record is written not
  conforming with the gap marked, and `EmitChecked` returns an error. The
  second pass runs in rounds, to a fixed point, on the record as it will be
  written: a round takes the keys Check reports `unexpected` or
  `not-for-action` (those just excepted aside), and omits each that no single
  other reported or excepted key explains, that is each that is still
  reported, and not excepted, whatever one other such key is removed (it is
  forbidden by the rest of the record, not only by a key that is itself about
  to go); if there is none, it omits each excepted key whose removal frees a
  reported key (a key kept only on the chance that an omitted key allowed it
  never forbids a key that is valid without it), and if there is none either,
  every reported key (a cycle, below); the next round judges what is left
  again, and the rule stops when nothing is reported. Each round only
  removes a key, so it ends. The result does not depend on the order of the
  attributes (a test shuffles them). In a pure cycle, key A forbidden only by
  B and B only by A, neither key is valid without the other and no finer rule
  can choose, so both are omitted (the safe direction: no value is written that
  the record itself forbids), both are named, the record is marked and
  `EmitChecked` returns an error. The schema as shipped produces one, with
  three keys: a refusal as `path_not_canonical` beside a canonical `url.path`
  (the reason is forbidden by the path), a `url.path` that does not read as
  the `object_ref.subresource` the record names (the path is forbidden by the
  subresource), and that subresource (a refusal as `path_not_canonical` names
  none, so the reason forbids it). Every key of the cycle, and the object keys
  the reason forbids, are omitted, none for a fault of its own; a test holds
  the record and the keys. Nothing else is omitted and nothing is altered, so no recording
  reference (stream id, object key, hash, capture) whose own value is valid is
  lost to another key's fault: a refusal reason on an answered stream open is
  forbidden by the outcome and forbids a stream id in turn; the reason goes
  (and is marked) and the stream id stays.
  The search for "a condition decides otherwise for some values the omitted
  keys could have had" varies only the omitted keys the condition actually
  reads: it starts from what the condition reads with every omitted key absent,
  tries every combination of values for those keys (absent, the original
  value, each value the schema names for the key), and adds any omitted key
  that a tried combination makes the condition read, until it reads nothing
  new. A key the condition never reads cannot change its answer (every read
  goes through `internal/record`). It is bounded, as a backstop, at
  20000 combinations (the constant `maxJointProbes`): past the bound the key is
  KEPT, the record is written not conforming with the gap marked, and
  `EmitChecked` returns an error. A test fails if any event of the counted
  corpus or of the fuzz corpus reaches the bound, and another keeps this number
  in step with the constant.
  The keys whose standing depends on another key's value, and what stays
  when that key is the one omitted: `record_phase` (the action: a phase some
  action allows stays, one no action allows goes), `duration_ms` (the
  phase), `pam.session_id` (action, subresource), `content.*` (phase,
  subresource, outcome, capture; the object key and hash also the
  capture), `object_ref.container` (subresource), `object_ref.subresource`
  (action, verb), `http.response.status_code` (outcome, action, phase),
  `url.path` (the object keys, verb, action) and `verb` (method, action):
  each stays when a key it depends on is omitted for a bad value of its own.
  `TestEmitPAM_KeysScopedByAnOmittedKeyStay` has one record for each case, and
  `TestEmitPAM_NoTrueRecordingReferenceIsDroppedForAnotherFault` counts the
  references over a corpus of faulted events, and none is lost but to its own
  refusal.
  Each omitted key is named in `krateo.audit.incomplete`: by the key's own
  marker when the key has one (`actor`, `verb`, `subresource`, `stream_id`,
  `content_object_key`, `content_hash`, `grant_id`, ...) and by the
  standalone marker `refused_value` when it has none. The record then may not
  conform: `Check` reports the omitted key `incomplete` or `missing`, and
  a key kept for that reason `unexpected`, never a bad value. The LogRecord
  body of a pam record is built by Emit from the record (action, phase, verb,
  outcome, denial reason, status), and `Event.Message` is ignored, so a
  command line cannot reach the log through it. Emit keeps its other
  guarantees: it never drops a record, and a missing `user.name` or actor
  class is omitted and marked (and counted). An Emitter that does not declare
  `WriterPAM` but is given pam fields still writes the record, with the v0.3
  keys, and marks it `writer` in `krateo.audit.incomplete`: declare the
  writer. Test an emit site with
  `audittest.AssertConformant(t, audit.WriterPAM, r)`,
  `AssertRequiredKeysDetected` and `AssertEnumsDetected`.
  An `Emitter` that does not declare the pam writer is not strict, even when
  it is given pam fields: it writes what it is given, as before.
- **A strict consumer calls `EmitChecked` and fails closed.**
  Plain `Emit` of a strict writer can write a record that does not conform in exactly one case:
  a key kept because the key that governs it was omitted (the second pass of
  the omit rule above, or a search that went past its bound). The record then
  carries the gap in `krateo.audit.incomplete`, `Check` reports the kept key
  `unexpected` or `not-for-action`, and `EmitChecked` returns a non-nil error.
  Every other record `Emit` writes conforms, a gap (`missing`, `incomplete`)
  excepted. A strict consumer therefore must call `EmitChecked`, because
  `Emit` discards that error.
  `EmitChecked(ctx, ev) error` runs exactly the code of `Emit` and writes the
  same record; `Emit` discards what `EmitChecked` returns and its signature
  and behaviour are unchanged. For a strict writer the error is non-nil
  (an `*audit.EmitError`) when a key was refused and omitted, or when the
  record written does not conform for a reason other than a gap (`missing`,
  `incomplete`). The error names keys and reasons and never a value: a refused
  value may be the secret. The record is written all the same, with the gap
  marked. A consumer that must not serve on a record that does not conform
  calls `EmitChecked` and fails the request closed on a non-nil error. For a
  writer that is not strict `EmitChecked` always returns nil in this release:
  nil there does not mean the record conforms, it means nothing was checked;
  run `audit.Check` for that.
  `auditschema check -writer pam` only verifies records already written; it
  is not a way to write them. `auditschema sql` generates the live queries
  for a scope (see the coverage table for the scope a consumer uses).
- **Population scopes.** A scope is a module path under an organisation the
  schema lists (`audit.ScopeOrgs()`: `github.com/krateo-platformops`,
  `github.com/krateo-agentiko`) and ends in `/audit`; only a population
  marked historical (`audit.Population.Historical`) is outside that rule.

## Adopting v0.20.0

v0.20.0 is additive: a plain bump changes no record and no content
hash, and every record an earlier release wrote stays valid, `invalid_request`
records included. `schema_version` stays `"1"`. It is the grant exchange and
the token exchange of authn (authn#226).

- **Two action literals**, the request writer's: `audit.ActionGrantExchange`
  (`grant.exchange`: a credential is exchanged for one bound to an approved
  grant) and `audit.ActionTokenExchange` (`token.exchange`: a person's own
  fresh credential is exchanged for a short token bound to one configured
  audience, with no delegation and no mapping object). A grant is an approval
  object that authorises privileged access. Each has its own literal, so a
  reader tells them apart from each other and from a delegated-token exchange,
  whose records keep `authn.delegate`. `Check` enforces no `krateo.action`
  value on the request writer; the literals are registered in
  `docs/schema.md`.
- **Seven denial reasons**, the request writer's, each on a denied record with
  no status code (no authority answered; authn issues the credential itself):
  `audit.DenialReasonGrantNotFound`, `GrantExpired`, `GrantRevoked`,
  `GrantNotActive`, `GrantNotApproved`, `RequesterMismatch` and
  `CredentialGrantMismatch`. The last four are pam's too, with the same names
  and meanings; they were `bad-enum` on the request writer and are now valid
  there: one vocabulary for both writers. At a grant exchange the four reasons grant_not_found,
  grant_revoked, grant_expired and grant_not_active do not overlap, and the
  checks run in the order requester, revocation, expiry, state, approval, so a
  grant that fails several reports the first; the full sentence is in
  `schema/v1.yaml`. A writer that has recorded these as `invalid_request` moves
  to the specific reason in its own release; both stay valid.
- **The approver**, `audit.Event.ApproverUserName` ->
  `krateo.audit.approver.user.name` (identity). The approver's username, never
  a display name, of format `printable_text` (1 to 1000 characters, no control
  or format character; the format pam's `user.name` has). The request writer
  only, and only on a `grant.exchange` record that succeeded or that was
  refused as `grant_not_approved`; on any other record `Check` reports it
  `unexpected`, and on any other writer `not-for-writer`. On
  `grant_not_approved` write it only for a self-approval (the approver is the
  requester), and leave it out when nobody approved. `Emit` omits a value that
  is not of its format and names the marker `approver` in
  `krateo.audit.incomplete`; the request writer is not strict, so nothing else
  about the record changes. **Required on a `grant.exchange` success** (an
  exchanged grant was approved, so its approver is known), or omitted and
  marked `approver`; optional on a `grant_not_approved` refusal. This is the
  one point where a record authn writes today stops conforming: authn's
  printed success set (31 keys) has no approver, so `Check` reports it
  `missing` until authn adopts this release and writes the key.
- **The token exchange's audience.** On a `token.exchange` record that issued
  its token, `krateo.audit.token.audience` is the one audience issued, as
  v0.15.0 already holds it for a delegated token: a single value of format
  `token_audience`, never a list, and only on a success. **Required on a
  `token.exchange` success**, or omitted and marked `audience`
  (`audit.MarkerAudience`); every other action's rule is as before. No
  existing record carries `token.exchange`, so this tightens nothing that
  exists.

## Adopting v0.21.0

Additive: a plain bump changes no record and no content hash, and a record the
controller writer emits today stays valid.

- **What it is.** `krateo.audit.membership.group` (`Event.MembershipGroup`)
  names the group a user was added to, or removed from, as its full path
  (`/org-a/dev`). It is identity data (never in a span or an ordinary log), and
  is the controller writer's only.
- **The two actions.** `audit.ActionMembershipJoin` (`membership.join`: a user
  was added to a group) and `audit.ActionMembershipLeave` (`membership.leave`:
  a user was removed from one). The key is allowed on those two actions and
  refused on every other (`unexpected`). On them the controller writer SHOULD
  write it, and a later release may require it. In this release it is
  optional: a `membership.join` or `membership.leave` record without it
  conforms, and Emit does not mark an absent group.
  `membership.leave` and `membership.join` carry `object_ref.uid` when the writer knows it; the check does
  not demand it.
- **The format.** A full path: a leading `/`, non-empty segments, no trailing
  `/`, no `//`, valid UTF-8, at most 1000 characters, and no control, format
  (soft hyphen, zero-width, bidirectional and tag characters) or line or
  paragraph separator character. Nested paths, spaces and letters of any
  script are fine. Validate with `audit.ValidGroupPath` before you set the
  field. A value that is present but not a full path is omitted by Emit, never
  written repaired, and the marker `membership_group` (valid on controller
  records only) names the gap.
- **Not strict.** The controller writer is not strict: Emit writes a group that
  `Check` would refuse (on an action other than the two, `Check` reports it
  `unexpected`), and a misspelt action literal (`membership.Join`) silently
  drops the condition, since the match is exact. Test your records with
  `audit.Check`.

## Adopting v0.22.0

v0.22.0 is additive: a plain bump changes no record, no content hash and no
other writer's judgement, and every record an earlier release wrote stays
valid except one that carried a path that is not canonical (below), which
`Check` now reads differently. `schema_version` stays `"1"`.

- **A new denial reason, `path_not_canonical`, for the `pam` writer**: the
  proxy refused the request because its path is not in canonical form. It is
  a value of `denial_reason` on a `pam.request` and a `pam.stream` and not on
  a `pam.replay`, and it has the shape of the other refusals made before any
  stream existed: valid on a denied record only, with no stream id, no
  content, no duration and no status (each present is `unexpected`). It also
  names no object: the proxy refused the path before it read anything from
  it, so `k8s.namespace.name` and `object_ref.api_group`, `api_version`,
  `resource`, `name` and `subresource` are `unexpected` on it (condition
  `pam_path_not_read`), and a `pam.stream` refused for it does not need a
  subresource. This replaces any "no subresource required" reading: no object
  at all is allowed, so naming a subresource cannot pull `api_version` and
  `resource` in. The same keys stay allowed on the other three refusals made
  before a stream, which read the path. `url.path`, as it was received, is the
  evidence: it is written when it passes its format, and otherwise omitted and
  marked as for any other key.
- **What canonical means, in one place**: `audit.CanonicalPath(path)` reports
  it, and `audit.NonCanonicalPathExpressions()` returns the RE2 expressions it
  applies (the live SQL applies the same). A path is NOT canonical when it
  has any of:
  1. an empty segment: `//` anywhere, including a doubled slash at the start
     or the end of the path;
  2. a `.` segment or a `..` segment;
  3. a percent-encoded `/` or `.`: `%2f`, `%2F`, `%2e`, `%2E`.

  Nothing else is non-canonical: one leading slash and one trailing slash
  (`.../exec/` is read as `.../exec`, as the Kubernetes API server reads
  it), a path without a leading slash, an invalid percent-escape, any other
  percent-encoded character (`%65xec` is `exec`; `%252e` is the text `%2e`)
  and the empty path are canonical, because the path reader treats each as
  it stands. The path reader uses the same function: it derives nothing from
  a path that is not canonical, so a path it derives an object from is
  canonical by definition (a test holds the two together, on a table and on
  generated paths).
- **What changes in how `url.path` is judged** (condition
  `pam_path_contradicts_record`). Before, the reader collapsed `//`, so
  `.../pods/p//exec` was read as the exec of pod `p`; now a path with an empty
  segment is not read, and its record is judged on the new rules instead:
  an answered record (a success or a failure) whose `url.path` is not
  canonical is refused as a contradiction (the proxy forwarded a path it
  refuses), and a record denied as `path_not_canonical` whose `url.path` is
  canonical is refused too (condition `pam_reason_contradicts_path`, which
  reports the reason `unexpected`; a record whose `url.path` was omitted and
  marked says nothing). A record denied for another reason makes no claim
  about its path. A path with a `.` or `..` segment, or an encoded `/` or `.`, was read
  segment by segment after the decode (a `..` as a name); it is now not read
  and is subject to the same two rules.
- **The legacy proxy form** is read as before, and exactly as the Kubernetes
  API server's RequestInfo reads it: `/api/v1/proxy/...` and its named-group
  equivalents derive verb `proxy` and no subresource. One equivalence is new,
  on a DENIED record only: a refusal of a path in that form may name the
  subresource `proxy` (a `subresource_not_allowed` refusal of it does, as the
  refusal of the same request in the subresource form does), because both
  forms reach the API server's proxy handler. Naming any other subresource
  is refused as before, and so is a record that was not denied (a success or
  a failure) that names `proxy` on a path in the deprecated form.
- **A deliberate exception** to "a release never makes a valid record
  invalid", stated in docs/log.md: an answered pam record whose `url.path`
  is not canonical was valid under v0.19.0 when it named what the collapsed
  or decoded path gave, and is not now. pam has no released writer.

## Adopting v0.23.0

Additive, with one narrow tightening. A plain bump changes no content hash and
no record the controller, request, action or gateway writer emits today.

- **`grant_id` on a denial (pam).** `krateo.audit.pam.grant_id` is the grant
  the verified token names. On an answered record it authorised the call; on a
  denied record it is the grant the token named, which may be unapproved,
  revoked or missing, and it is optional there. It is refused (`unexpected`)
  on a denial whose reason is `grant_claim_invalid`, `audience_missing` or
  `audience_mismatch` (condition `grant_unread`), because the refusal came
  before the token named a grant; Emit omits it there. On `delegation_refused`
  and `subject_invalid` it is unconstrained. A pam writer that wrote a grant on
  one of the three refusals must stop writing it.
- **`krateo.audit.crm.provider`.** `Event.CRMProvider` names the CRM system a
  CRM action talked to, as a lowercase token (`hubspot`): 1 to 63 of
  `[a-z0-9-]`, starting with a letter. Validate with
  `audit.ValidProviderToken`. It is the controller writer's, optional, and
  allowed only on `audit.ActionCRMRequestCopy`, `ActionCRMOutcomeUpdate` and
  `ActionAccessRequestCRMCleanup`. A non-empty value that is not a token is
  omitted by Emit and the marker `crm_provider` names the gap; an empty value
  is omitted and not marked. Never free text, never personal data.

## Adopting v0.24.0

Additive. A plain bump changes no content hash and no record any writer emits
today: a record without the new key is byte for byte what v0.23.0 wrote.

- **`krateo.request.client_address`.** `Event.ClientAddress` is the address of
  the client that made the request, **as established by a trusted edge in
  front of the writer**. Set it only when that edge vouches for it (for
  example a gateway that knows which proxies it trusts); leave it empty
  otherwise. Empty means "not established", which is no gap: nothing is
  marked and `Check` does not report it missing. **Never fill it from a
  header a client can write** (`X-Forwarded-For`, `Forwarded`, a client's own
  claim): that is what `krateo.request.claimed_addresses` records, as claims
  (before v0.40.0 the earlier entries of `krateo.request.source_ips`). It is
  not identity of an account and never a policy key; do not authorise on it.
- It is optional for the request, gateway, action and pam writers, and
  refused for the controller writer.
- **Form.** Exactly one bare IPv4 or IPv6 address, no port, no zone, no
  brackets. `Emit` writes an IPv4-mapped IPv6 address (`::ffff:203.0.113.7`)
  as plain IPv4 and an IPv6 address in its canonical short form
  (`audit.NormalizeClientAddress`), and omits a value that is not an address
  (a port, a zone, brackets, a host name, two addresses, spaces, leading
  zeros), with no marker. `Check` refuses a record whose value is not already
  in that form (`bad-format`, format `canonical_ip_address`,
  `audit.ValidCanonicalIPAddress`); hand-built records are normalised with
  `NormalizeClientAddress` first. The strict pam writer omits a bad value, as
  it does for any bad optional value.
- **Identity data.** `identity: true`, as for `krateo.request.source_ips`: an
  address can be personal data. Like every identity key it goes to the audit
  record only, never to a span, a metric label or an ordinary log line, and
  the leak detector (`auditschema sql`) searches the other tables for it.
- **`krateo.request.source_ips`** is unchanged. Its last entry is the TCP peer
  the writer saw, which may be a proxy or a load balancer, and the earlier
  entries are claims by whoever forwarded the request. Read the client's
  address from the new key, when it is there.

## Adopting v0.26.0

Additive: every record valid in v0.25.0 stays valid.

- **Refused sign-ins (request writer).** Write one record per refused
  attempt, with a reason of `audit.SignInReasons()` and an action of
  `audit.SignInActions()`. `Check` reports a sign-in reason on any other
  action. The path is the target; no object.
- **No caller.** With a reason of `audit.CallerUnknownReasons()` nobody was
  identified: leave out `UserName`, roles, class, `OnBehalfOf` and
  `Delegation` (they are errors), and expect no marker. With
  `account_disabled` the caller is known and is written as usual.
- **The account.** Only with `bad_credentials`, `AffectedUser` is the
  account's name as stored and `AffectedUserUID` its id when it has one.
  Never what was typed, and never anything derived from it.
- **Methods.** `Event.AuthenticationMethods` is
  `krateo.audit.authentication.methods` (a list, each value once, of
  `password`, `otp`, `security_key`, `external_idp`, `external_second_factor`)
  on a login or step-up of a known caller, or leave it out (not stated, no
  gap). `external_idp` says nothing about a factor; a proven second factor is
  `otp`, `security_key` or `external_second_factor`.
- **Policy.** `policy_refused` needs `Event.PolicyCode`
  (`audit.ValidPolicyCode`: 1 to 63 of `a-z`, `0-9`, `-`); no other reason
  carries it.
- **Repeated attempts.** Give the first attempt of a group its own record, and
  write the attempts that follow as one summary with `Event.Repeated`
  (`Count` at least 1, `First`, `Last`). Leave out the keys of a request (the
  addresses, the user agent, the method, the URI, the session); a summary
  names no target and is not marked. The count is per writer process: a reader
  adds the summaries of every process to the single records, and a crash
  loses the pending count.

## Adopting v0.25.0

Additive: every record valid in v0.24.0 stays valid. What changes is what an
Emitter writes in three cases, listed last.

**Before the group service is switched on:** Install the portal version that reads the action scope before the group service is switched on; an older one doesn't show its changes on the Audit page.

- **The scope.** The group service's records are written under the
  instrumentation scope
  `github.com/krateo-platformops/identity-lifecycle/audit/action`, the action
  writer's. A reader that selects audit records by scope has to include it;
  nothing in a record's attributes says which scope it came from.

- **Group actions (action writer).** `audit.GroupActions()`: `group.create`,
  `group.describe` (the change of a group's description), `group.delete`,
  `group.read` (v0.30.0, below), `membership.join`, `membership.leave`.
  Every one carries `krateo.audit.record_phase`, `krateo.audit.request_id`,
  `krateo.audit.membership.group` (a full path, with the leading slash) and
  the identity provider in `server.address`. No Kubernetes object is named.
- **Two records per change.** Mint one id with `audit.NewRequestID()` and
  write an `intent` (`audit.RecordPhaseIntent`, **no outcome**) before the
  change, then a `result` (`audit.RecordPhaseResult`, with the outcome) after
  it, both with that id. When the call was sent and no answer came, the
  outcome is `audit.OutcomeUnknown`: only on a result. An intent with an
  outcome, a result without one, and `unknown` anywhere else are errors
  (`unexpected` or `missing` on `krateo.audit.outcome`). A refusal is **one**
  record: phase `result`, outcome `denied`, no intent. Do not take the id
  from a client. The change is made only once the intent is acknowledged: match
  the acknowledgement with `audit.RecordKey` (below).
- **A group's deletion.** The `group.delete` intent with
  `Event.GroupMemberCount`, one `membership.leave` intent per person (each
  with that person's `AffectedUserUID`), all with the same id, then one
  `group.delete` result, with the count again, whose outcome holds for all of
  them.
- **The person.** On `membership.join` and `membership.leave`,
  `Event.AffectedUserUID` is the provider's unchanging id (required for the
  action writer) and `AffectedUser` the name (optional). A person acting on
  their own membership may name themselves: the rule that the affected user
  is never the actor holds for every other action.
- **Refusing a group.delete as too large** (`group_too_large`) is one `result`,
  `denied`, naming the group; the count is optional on any refusal (write it
  when known) and required on the intent and on a result that is not denied.
- **Refusals before the group or the person is known** (`not_administrator`,
  `human_required`, `group_names_not_full`, `step_up_required`,
  `origin_not_allowed`; `audit.ReasonsExcusingGroup()`) need not carry the
  group, the person's id or the count, and may carry them when they are
  known. `group_protected` names the group and may come before the person is
  looked up: there the group is required and the person's id is optional,
  written when known (`audit.ReasonsExcusingPerson()` is the five and
  `group_protected`). Every other reason names the group and, on a membership
  action, the person.
- **A refused read (`group.read`, v0.30.0).** Only a refused read is
  recorded; a successful read of a group's people is not, on purpose. The
  record is one `result` (no intent), outcome `denied` (Check reports any
  other outcome on `group.read`), with a denial reason of the group changes
  and the group when it is known: a listing names none and is not marked.
  Write every refusal, and keep at most 10 records per person, group and hour,
  then a log line without names. That limit is counted per replica of the
  service, not across them.
- **Record key.** `audit.RecordKey(requestID, phase, action, affectedUserUID)`
  (or `Event.RecordKey()`, or `audit.RecordKeyOf(attrs)` on a record read
  back) is the key of one record of a change: use it for the exporter's
  acknowledgement and to recognise a record delivered twice. It carries the
  person's id, so it is identity data.
- **Controller writer.** The phase is optional on any action. A controller
  that writes the two phases (its retention deletes included) writes both,
  with one id; one that writes none is unchanged.
- **What an Emitter now does differently.** (1) A controller's
  `membership.leave` with no `AffectedUserUID` is marked `affected_user_uid`;
  a `membership.join` without it is not (the person is looked up later); the
  record is valid either way. (2) For the action and
  controller writers a `RequestID` or `RecordPhase` on an Event no longer
  marks the record `writer`; the request and gateway writers' still do. (3)
  An Event with a phase and no id gets a minted one on those two writers.

## Adopting v0.27.0

Every record valid in v0.26.0 stays valid, except those of `authn.username.reserve` and `authn.username.release`: v0.26.0 accepted them as unknown actions without
`krateo.audit.reserved_for.claim`, and now that key is required on a success and
on a `name_` refusal. Set `Event.ReservedForClaim` (authn's claim of the account
the name is for) and, when nothing was written, `Event.NoChange` (Emit then
leaves out the status code and the object uid).

The `identity_provider` writer is for a reader of an identity provider's own
events: each event becomes one record of `krateo.action` `idp.*`, written with
`audit.WithWriter(audit.WriterIdentityProvider)`. Two things differ from the
other writers.

A reader MUST use `EmitChecked`. The record's time is the time the provider
gave the event (`Event.Time`), never the time of the call, so a record without
a valid time is not written at all, and `Emit` says nothing about a record it
did not write. The reader's position may move past an event only after
`EmitChecked` returned without an error AND the batch was flushed
successfully.

| `EmitChecked` returns | Written? | What the reader does |
|---|---|---|
| `ErrTimeRequired` | no | Permanent: the event has no time. Count it and pass over it. |
| `ErrTimeInFuture` | no | May solve itself (the clock of the provider is ahead of ours by more than `MaxTimeSkew`, 5 minutes). Try again on later passes; give up after an hour. |
| `*EmitError` | yes, without the refused keys | Never send the event again: the record is already there. The error names keys and reasons, never values. |
| `ErrTimeNotForWriter` | yes, with the time of the call | A bug in the caller: `Event.Time` is for the identity_provider writer, and for the controller writer with a `TimeSource`. |
| `ErrTimeSourceNeedsTime` | no | The controller writer's `TimeSource` is `stored` or `observed` and `Event.Time` is zero: a made-up time would be a wrong fact (v0.32.0). |
| `ErrTimeSourceUnknownHasTime` | no | The `TimeSource` is `unknown` and `Event.Time` is set: the two contradict each other (v0.32.0). |
| a flush error (the exporter's, not this package's) | unknown | Repeat; the position stays. This package does not de-duplicate: a repeated event is recognised by `krateo.audit.source_event.id`, which the consumer reads. |
| nil | yes | Move on. A missing required key is a gap, not an error: `audit.Check` reports it. |

Lists (`changed_fields`, `required_actions`) must be sorted, without repeats and
at most 32 long; `Emit` never sorts them for you. `user.id` is required when the
action succeeded (except `idp.account.reset_requested`, which has no actor) and
optional when it was denied or failed; on `idp.account.impersonated` (v0.39.0) it
is required, or marked `actor_id`, with any outcome.

## Adopting v0.28.0

Everything is additive: every record valid in v0.27.0 stays valid with the same
result. A writer may say why a change did not complete with `Event.ErrorType`,
written as `error.type` (the OpenTelemetry key, stable).

Which writers: the controller and the action writer have the whole list; the
pam writer has `transport` and `no_answer` only, only with `Outcome` `failure`,
and only on the record of a request (`RecordPhase` request), never on the open
or close record of a stream. For the action writer `unknown` is an outcome of a
result record only, as before.

| Value | Which class when |
|---|---|
| `delegated_refused` | the component the change was delegated to answered 4xx, except 429 |
| `delegated_failed` | that component answered 5xx, or an answer that cannot be used |
| `vendor_refused` | the vendor answered 4xx, except 429. "Vendor" is every outside system, a CRM included |
| `vendor_failed` | the vendor answered 5xx, or an answer that cannot be used |
| `rate_limited` | 429: refused for now, try later |
| `transport` | the connection never came about, so nothing happened |
| `no_answer` | the request was sent and no answer came, so the change may or may not have happened |
| `validation` | the request could not be formed (missing or invalid input); no rule forbade it, and nothing was sent |
| (no class) | a rule of ours forbids it and nothing was sent: no `error.type`; `Outcome` `denied` plus `DenialReason` |
| `_OTHER` | any other cause |

**A repeated 409.** A write refused with 409 that the writer repeats is counted,
not recorded. Every other refusal and every no-answer is recorded. When the
attempts end without success, one `failure` record says so. The counting is the
writer's: the library has no rule for it.

The key is optional. It goes only with `Outcome` `failure` or `unknown` (an
`unknown` outcome with `no_answer` is the natural pair, but the schema does not
force it), never with `success` or `denied`: a refusal by the writer itself is
`denied` and says why in `DenialReason`. Emit leaves the key out when the value
is not on the writer's list (`audit.ErrorTypesFor`, `audit.ValidErrorType`), when
the outcome is another one, for pam when the record is not that of a request,
and on any other writer, and Check then says nothing: a record without it
conforms. `audit.Check` reports the key on a `success` or `denied` record as
`unexpected`, on a writer that has none as `not-for-writer`, and a value off
the writer's list as `bad-enum`.

`idp.account.setup_link_used` (the identity provider writer) is in practice
written only with outcome `failure` (a link used, expired or garbled): a provider may
not store a link that worked, and what was done with it shows in the
credential and address events. This is a note and no rule: `success` stays
allowed.

## Every value has a size limit (v0.33.0)

A string value of a record is at most `audit.MaxValueBytes` (4,096) bytes. `Emit`
cuts a longer one at a character boundary and names the marker `value_length`; it
does this for every key, so a key added later is limited as well. An entry of the
four access lists is at most `audit.MaxAccessEntryBytes` (512) bytes and a list at
most `audit.MaxAccessListBytes` (32,768) bytes in all: an entry that is too long is
left out (never cut), counted and named `access_list_entry`, and a list stops at the
first entry that no longer fits or at its number of entries (50 recipients, 200
permissions): the record then names `value_left_out`, and the count has the real number. Any other list of strings keeps its first 50 entries and 8,192 bytes; an entry above 512 bytes is left out
(never cut); the record names `value_left_out`. `krateo.request.source_ips` keeps its last 32
entries (fewer when 2,048 bytes are reached first); an entry above 512 bytes is cut and keeps its
place; both are named `source_ips_cut`. `krateo.request.claimed_addresses` (v0.40.0) has the same
two limits and names `claimed_addresses_cut`. A writer that cuts a value itself, for a field of its
own, cuts at the same place by using these constants. Check reports `too-long` for a
value above the limits on a record that shows v0.33.0 only.

The groups of a person (`Event.UserRoles`, `Event.ImpersonatedRoles`) have
`audit.MaxRolesBytes` (32,768) bytes in all and no limit of 50 entries; an entry
above `audit.MaxAccessEntryBytes` is cut (`name_cut`). When the list does not fit,
the groups the record names as the basis of an access come first and the key
`krateo.audit.user.roles_count` (`krateo.audit.impersonated_user.roles_count`) says
how many groups there are. A step of `Event.Delegation` is cut the same way
(`name_cut`); a chain of more than `audit.MaxDelegationEntries` steps or
`audit.MaxDelegationBytes` bytes keeps its first steps and its last one. A value of a
format that is compared as a whole (a claim, a hash, an id, a time) is never cut: above
`audit.StringLimit` it is not written and the record names `value_left_out`. The record as a whole is at most
`audit.MaxRecordBytes` bytes whatever the values are.

## The export queue (v0.34.0)

`audit.NewQueue(exporter, options...)` is a log processor to use in place of the batch
processor: `sdklog.NewLoggerProvider(sdklog.WithProcessor(audit.NewQueue(exp)))`. It holds the
records in a queue limited by number and by bytes (`WithQueueLimits`, 64 MiB and 100,000 by
default); when the queue is full `Emit` waits up to `WithQueueWait` (2 s) for room, and a record
that still does not fit is counted. The wait is in the goroutine that calls `Emit`, so a request
handler that emits waits too; it ends when the context of the call ends (the record is then counted
as not sent), and `WithQueueWait(0)` turns it off (`Emit` returns at once and the record is
counted). The byte limit counts the estimated size of what a record holds (keys, values and body),
not the memory Go uses for it, and the encoding of one request is held on top of it. A request has
at most `audit.QueueMaxRecords` (512) records and `audit.QueueMaxRequestBytes` (7.5 MiB) encoded
bytes.

What the queue does with the answer of the receiver follows the OTLP specification:

- A network fault (a refused connection, a reset, no endpoint, a timeout) and an answer that says to
  try again are repeated, with a growing wait, without a limit. Over HTTP those are 429, 502, 503 and
  504 (408 too); over gRPC `Canceled`, `DeadlineExceeded`, `Aborted`, `OutOfRange`, `Unavailable` and
  `DataLoss`, and `ResourceExhausted` only when the answer carries `RetryInfo`.
- Every other answer is final (`audit.IsFinalRefusal`): over HTTP every other status (500 and 501
  too), over gRPC every other code (`ResourceExhausted` for the size of the message is a final answer
  for size), a request above the size the exporter takes, and an error while encoding. The request is
  cut in two and the parts are sent, so that one refused record does not take the others with it; a
  record that is refused on its own is counted.
- An answer that says a request was partly accepted (HTTP 200 or gRPC OK with `partial_success`) is
  never repeated and never cut: the records the receiver names as rejected are counted as refused (at
  most the size of the request), and the request is released. A message with no rejected record
  counts nothing. A 2xx whose answer cannot be read means that the receiver took the request: it is
  not repeated.
- An error that says nothing about what the receiver did is repeated, but only for
  `WithQueueUnknownLimit` (5 minutes by default); after that the request is cut in two and counted, so
  that one record cannot block the queue.

The exporter repeats a request by itself before it gives the queue an error (`otlploghttp` by default,
with a first pause of 5 s, inside the exporter's own timeout, 10 s unless `WithTimeout` or
OTEL_EXPORTER_OTLP_TIMEOUT sets another). Switch that off, so that the queue is the one that repeats:
`otlploghttp.WithRetry(otlploghttp.RetryConfig{Enabled: false})`, and the same for `otlploggrpc`
(`otlploggrpc.WithRetry(otlploggrpc.RetryConfig{Enabled: false})`). The queue classifies the errors with the
exporter's own repeats on and off.

The queue says when the receiver cannot be reached and when it can again, and how many records wait
(v0.35.0). When sending changes from working to failing, because the receiver did not answer (a refused
connection, a name that does not exist, a time-out, an answer that says to try again), the logger given
to `WithQueueLogger` gets one line at the level Warn, `OTLP export failed`, with `signal="audit"`,
`errorClass` (`refused_connection`, `no_such_host`, `timeout`, `unavailable` or `other`, never the text of the
error), `waiting` (the number of records that wait) and `since` (when it began); while it lasts the line is
written again at most once an hour. When a request is taken again, one line at the level Warn too, `OTLP export
works again`, with `signal="audit"`, `since` and `waiting`; both lines are at the level Warn, so that a program that logs from Warn up shows both. A refusal of the receiver is no failure of this kind.
`WithQueueStateLog(false)` turns both lines off, for a program that writes them itself. `Queue.Waiting()`
returns the number of records and bytes that wait or are being sent, and `Since`, when the oldest was taken
(zero when none waits). Two gauges on the meter provider of the queue, with no attributes, say the same:
`krateo.audit.queue.waiting` (records) and `krateo.audit.queue.waiting.oldest_age` (seconds); both are 0 when
nothing waits. An HTTP answer with the status 408, 429, 502, 503 or 504 is repeated whatever its body says.

`Queue.NotSent()` is the number counted, and the metric `krateo.audit.queue.not_sent` counts the
same by `reason` (`queue_full`, `refused`, `too_large` or `shutdown`, and nothing else). It starts at
0 for each reason. Set the meter provider before you make the queue, or pass it with
`WithQueueMeterProvider`: what is counted before the global provider is set is in `Queue.NotSent()` and not
in the metric. If records are counted before the first export, the first exported value is that number, so a
rule should count a new series as an increase.
The numbers for `refused`, `too_large` and `shutdown` can include records the receiver stored without its
answer arriving; `queue_full` counts only records that never entered the queue.
`WithQueueGapReporter` is called, with no lock held, once there is room again, with a `Gap` (the
number, the time of the first and of the last record, the reason, the writer): pass it to
`Emit(ctx, audit.GapEvent(gap))` of the writer that uses the queue. The record, action `audit.gap`,
says how many records could not be sent, since when and why (`krateo.audit.gap.count`,
`.first_unix_nano`, `.last_unix_nano`, `.reason`); it has the outcome `failure`, names no person and
no request, and holds nothing of the records it counts. There is one record per reason, and what is
counted in between is added up (`WithQueueGapInterval`, one minute by default). The call is made
with a context that lets the queue take that record when it is full. One queue can serve two writers
(for example the request and the controller writer of one process): the record of a gap is written by
the writer the reporter uses, and it counts the whole queue, not one writer. A record of a gap that is not
sent (refused, too large, or left when the queue shuts down) gives its numbers back to the queue: the
records are not counted a second time, the record itself is not counted, and the next report of that
reason waits twice as long as the last one, up to an hour. A request that was partly accepted gives the
numbers back only when all of its records were refused. The numbers come back only if the reporter emits the gap record into the same queue. A gap whose record was not sent is reported again with its numbers; a reporter that also counts or logs them itself should use `Queue.NotSentBy(reason)` and write only the difference. With no reporter given, the numbers stay in the
queue and `Shutdown` names them. Once `Shutdown` has begun no gap record is reported any more: it
writes one log line (a number only, same message, keys `count`, `reason` and `metric`) for each reason
that has something no gap record has reported, and `Queue.NotSentBy(reason)` is `Queue.NotSent()` for
one reason. Shut the metrics provider down after the log provider, so that the last counts are exported. The queue is held in memory only: what waits in it does not
survive a process that is killed, and `WithQueueLimits` decides how much can wait. `Shutdown` sends what is
in the queue until its context ends and counts the rest: pass it a context with a deadline shorter
than the grace period of the pod (`terminationGracePeriodSeconds`), or the process is stopped before
the queue has given up.

With the queue, hand a record over once; the queue repeats it by itself. A program that waits for a
confirmation and writes the same record again adds a second copy.

`ForceFlush` returns nil at a moment when nothing waits and nothing is being sent: what was in the queue
at the call was accepted or counted as not sent. It also waits for records added during the call; an error
of its context says nothing about a single record. Write a record again only after nil without a
confirmation, with the same record id.

## Adopting v0.34.0: from a person to a group

Additive: a record that was valid stays valid. The chain a membership goes
through, and the record of each step (the controller writer's):

person, `invitation` or access request, `membership.request` (the controller
created the GroupMembership object), `membership.join` (the membership took
effect), group. The other way: `membership.withdraw` (the controller deleted the
object), `membership.leave`.

- **`membership.request` and `membership.withdraw`** record the object only, and
  only its result: nothing is written before the call. `krateo.audit.verb` is
  `create` or `delete`; `krateo.audit.object_ref.*` names the GroupMembership,
  with its uid when the outcome is `success`; on a `failure` or `unknown` the
  key `error.type` says why instead. `krateo.audit.membership.group` (a full
  path) and `krateo.audit.affected_user.name` are required, and
  `krateo.audit.membership.origin` is `invitation` or `access_request`, with its
  `origin_ref.*` (`direct` is refused on these two actions, and no mark excuses
  the origin or the person's name there: the controller has the object in hand).
  `krateo.audit.user.name` is the controller's own service account; the person who
  invited or approved is reached through `cause_ref.*`. The controller deletes the
  object only when an invitation is withdrawn before the first sign-in: when
  someone deletes the object or its namespace by hand, only the later
  `membership.leave` is recorded, and a `membership.leave` long after the request
  usually carries the mark `membership_origin`.
  `krateo.audit.cause_ref.*`, with its generation, is the object the controller
  reconciled, the invitation or the access request.
- **They are not a membership.** Ask for a person's memberships with
  `membership.join` and `membership.leave`. The two new actions show that the
  object was asked for and when, and `cause_ref.uid` joins them to the record of
  the write that caused them.
- **The person's name** is written as stored, with the same rule as every other
  controller action (no format check of its own). A mail address is not
  recorded as an access request's name: `origin_ref.name` is refused with an
  access request.

## Keys for a recorded consent (v0.35.0)

The controller writer has two new actions: `consent.record` (`audit.ActionConsentRecord`), a consent a
person gave was recorded, and `consent.withdraw` (`audit.ActionConsentWithdraw`), a consent was
withdrawn. `consent.record` says that a consent was recorded, not that anything was written elsewhere.
Outcome success on both; the object is named as on the writer's other records (`krateo.audit.object_ref.*`).

- **The three keys.** `krateo.audit.consent.kind` (`Event.ConsentKind`, one of `audit.ConsentKinds()`:
  `newsletter`), `krateo.audit.consent.text_version` (`Event.ConsentTextVersion`) and
  `krateo.audit.consent.given_at` (`Event.ConsentGivenAt`, RFC 3339 in UTC with the offset `Z`, not
  later than the time of the record itself). A text version is an id of 1 to 64 characters of
  `[A-Za-z0-9._-]` that starts with a letter or a digit, optionally followed by a slash and 1 to 31 of
  `[A-Za-z0-9-]` (for example `2026-12/it`), 96 characters at most, with no space.
- **All three or none.** On `consent.record` all three are required, and no mark excuses any of them. On
  every other action of the controller, `consent.withdraw` and also the record of a write to a CRM that
  records the consent too (the keys go on that record; no second record is written), they are optional, but
  all three or none: one or two present means the others are `missing`. On `consent.withdraw`, `given_at`
  is the time of the consent that is withdrawn, and the time of the record is the time of the withdrawal.
  No other writer has the keys.
- **What Emit does.** It writes each key whose value fits. A value that does not fit (a kind outside the
  list, a text version of another shape, a time that is not set or is later than the record) is not
  written and not cut or corrected, and no mark names it. Check then reports the key as `missing`, not
  `incomplete`, because the writer has the object in hand and so nothing excuses the key. A record is
  never clean when one of the keys was left out.
- **What Check does not see.** Check judges the attributes only, not the time of the record, so
  that `given_at` is not later than the record is Emit's rule and a reader's that has both. The
  form (UTC, `Z`) is Check's.
- **Records without the keys** are as in v0.34.0, byte for byte, and a record that was valid stays
  valid.

## Fields a writer fills when known (v0.35.0)

On a `revoke.binding` a writer fills `krateo.audit.access.role_name` and `krateo.audit.access.role_kind` when known, and on a
refused or failed `membership.join` it fills `error.type` when known. Check does not demand them: a record
without them is valid, as it was in v0.34.0. Making them required would come only with a new schema version.

`krateo.audit.affected_user.uid` (`Event.AffectedUserUID`) is optional on `user.delete`, for the controller writer.
No marker names a missing one, and `Check` reports neither its presence nor its absence.

From v0.38.0 it is also optional for the controller writer on `deactivate.user`, `reactivate.user`, `session.logout` and
`revoke.client_grant`, and on the two actions of a deletion after a period, below (`audit.PersonIDActions()` has all six).
Set only the id the writer noted from its own lookup of the person, and leave it empty while none is noted, so on a refusal
made before the lookup too. It is always a UUID (`audit.ValidUUID`): `Emit`
leaves any other text out, a name or a mail address included, with no mark, and `Check` reports it as `unexpected`. Whose
id a UUID is `Emit` cannot tell.

From v0.38.0 `krateo.audit.identity_provider.realm` (`Event.IdentityProvider.Realm`) is optional for the controller writer
and the action writer on `deactivate.user`, `reactivate.user`, `session.logout`, `revoke.client_grant`, `user.delete`,
`user.deactivate`, `user.reactivate`, `user.deletion_request` and `user.deletion_withdraw` (`audit.AccountRealmActions()`):
the realm the account id belongs to, as configured, never a value of a request. `Check` does not demand it, and nothing
marks its absence. `Emit` leaves a value out that is not of the format `realm_name` (`audit.ValidRealmName`), with no mark,
and `Check` reports one as `bad-format`. Leave it empty on a refusal made before the person was looked up: `Emit` leaves a
realm out there and marks the record `refused_value`, as it does with any text.

Example: `Event{Action: "revoke.binding", AccessRoleKind: "ClusterRole", AccessRoleName: "example-role"}`.
Example: `Event{Action: audit.ActionMembershipJoin, Outcome: audit.OutcomeFailure, ErrorType: "vendor_refused"}`.
Example: `Event{Action: audit.ActionUserDelete, AffectedUser: "example-user", AffectedUserUID: "00000000-0000-4000-8000-000000000001"}`.

## The person of a step of a grant, when the name is not known (v0.35.0)

On `grant.request`, `grant.approve` and `grant.deny`, the steps a person did,
`krateo.audit.acted_by.name` stays required. When the name is not known the step is still written:
the key and `krateo.audit.acted_by.source` are absent, and the record names the marker `acted_by_name`
in `krateo.audit.incomplete`, so that Check answers `incomplete` for the key. Emit raises the marker
itself when `Event.ActedByName` is empty or cannot be written, and never makes up a name. The marker
excuses the name and nothing else: the person the step was about (`affected_user`) is still required. The
name and the marker together on one of the three steps are a finding (`marked-but-present`), and the
marker on `grant.expire`, which nobody does, is refused. A record with a name is as in v0.34.0.

`grant.expire` means the time of the grant ran out: nobody did it, and it has no name and no marker.
`grant.revoke` means somebody, or the program itself, took the grant away before that. A revoke has exactly one
of three:

- `krateo.audit.acted_by.name`: a person did it.
- The marker `acted_by_name` in `krateo.audit.incomplete`: the name is not known. Check answers `incomplete` for
  the name.
- `krateo.audit.acted_by.program`, a boolean that is only ever `true`: the program itself ended the grant.

With none of the three, Check answers `missing` for the name. Two of them are a finding: the name and the marker
together are `marked-but-present`, and the program key beside either is `unexpected`. The value `false` is
`bad-enum`, and the key on any other action is `unexpected` (on any other writer, `not-for-writer`). A writer that
does not use Emit writes the key itself, as a boolean.

Emit writes the program key only when `Event.ActedByProgram` is true and `Event.ActedByName` is empty; with no
name and nothing said it raises the marker, so a writer that does not say anything claims nothing. With a name,
`ActedByProgram` is ignored and Emit returns `ErrActedByProgramHasName` after it wrote the record.

Example: `Event{Action: audit.ActionGrantRevoke, ActedByProgram: true}`.

## A stream that was cut off, and a recording too large to open (v0.36.0)

Two values more for the pam writer. A record that uses neither is as in v0.35.0, byte for byte.

- **`krateo.audit.content.capture`: `stream_cut`** (`audit.ContentCaptureStreamCut`). Everything the proxy received
  is stored, the end piece included, but the stream from the API server ended without its status message or a close
  frame, so the end of the session's output may be missing. Its rules are those of `terminated_at_cap`: the recording
  counts as stored, so `content.object_key` and the byte counts are required; in pieces it has `content.pieces` and
  `content.head_sha256`, as one object `content.sha256`; and `content.capture_reason` is `unexpected`. When the size
  cap was reached the value is `terminated_at_cap`, and `stream_cut` only when the API server's side ended first.
- **A replay of a recording with `stream_cut`.** `content.check` is `ok` when the chain holds and all three values the
  caller gave match, and `unconfirmed` when the caller did not give all three, as for `complete`. The check says
  whether the recording is what was stored, not whether the session was whole.
- **`krateo.audit.content.capture`: `complete`.** Everything the proxy received until the session's end is stored, the
  end piece included; it does not say that the proxy received everything the command wrote. For large outputs,
  compare the size or checksum with the source.
- **`krateo.audit.content.check`: `too_large`** (`audit.ContentCheckTooLarge`). A `pam.replay` was not served, because
  the recording is larger than the service is set to open. Only with the outcome `failure`: on a success, and on a
  refusal, it is `unexpected`. `content.given_head_sha256` is not written with it, `content.pieces` may be, as with
  the other failures. It says nothing about whether the recording is intact.

## Adopting v0.40.0

Everything is additive: a record that uses none of it is judged and written as in v0.39.0. There is one exception, the record
of a write to a local account, also of a writer that changes nothing: an accepted change without the groups before has a new
marker, and a list of groups before is no longer written with the code 201 (see below).

**The addresses named by a request's headers have a field of their own.** A writer that serves requests takes both from
one function:

```go
connection, claimed := audit.RequestAddresses(req)
if connection != "" {
	ev.SourceIPs = []string{connection} // krateo.request.source_ips: the connection, and nothing else
}
ev.ClaimedAddresses = claimed // krateo.request.claimed_addresses: what the headers say
```

- **Order: a writer may send `krateo.request.claimed_addresses` only once the log collector treats it as it treats
  `krateo.request.source_ips`**: shortened under the same conditions, and kept out of everything that is not an audit
  record. An address can be personal data, and the collector goes by the name of the key. The version meant to do so first
  is `otel-collector-daemonset` 0.1.77; what counts is what the collector in use does, not its number. Readers move first
  too: an older version of this library reports the key as `not-in-schema`. Without `ClaimedAddresses` a writer on this
  version writes the addresses as before.
- **The sizes of the whole record are judged** once it carries the key or its marker: `Check` and `auditschema sql` then report
  every value above its limit as `too-long`, not only this list (condition `v33_signal`). Emit cuts every value to its limit,
  so this concerns a writer that makes its records without Emit: it cuts its values itself (see "Every value has a
  size limit").
- **The connection** is the TCP peer, without port and zone. It may be a proxy. Call the function with `RemoteAddr` as the
  server set it: some middleware overwrites it from a header, and a claim would then arrive as the connection. When it
  cannot be read, leave `SourceIPs` empty: a claimed address never takes its place. `Check` reports such a record of the
  request writer as `krateo.request.source_ips: missing`, and rightly so; Go's HTTP server always sets an address.
- **Claimed** are the entries of every `X-Forwarded-For` line, in order, then the address of `X-Real-Ip`, one at most, when
  it is not among them. Anybody can write these headers: never authorise on them, and never copy one to `ClientAddress`.
  Only exact addresses are written, in canonical form: of an entry with a port or brackets the address stays, and an entry
  that holds no such address (a name, an address with a zone) is left out with no mark. So the list can have gaps, and a
  record without the key says that no header held an address that can be written, or that its writer does not write the key.
- **An entry that is a network** was shortened by the log collector. The writer never writes one. `0.0.0.0/0` and `::/0` are
  no networks a request came from: the collector writes them for an address it cannot shorten with certainty, and of a list
  with more than 8 entries it keeps the first 8 and the last and writes one `::/0` for all the others. So one `::/0` can
  stand for several addresses, and the number of entries is not the number of addresses.
- **Always a list of strings**, also for one address. Of a long list the last 32 entries stay, marked `claimed_addresses_cut`.
- **Reading old and new records.** The last entry of `krateo.request.source_ips` is the connection. Everything before it,
  and everything in `krateo.request.claimed_addresses`, is claimed.

**The groups an account had before a change are there, or marked.** `Event.AccountGroupsBefore` is nil when the writer does
not know them; an empty list says that the account had none.

- When it is nil, Emit sets the marker `account_groups_before` by itself: on an update or a patch of a local account that the
  API server accepted, not answered with 201 and not to a subresource, unless `krateo.audit.access.basis` is `requested`. Emit
  leaves the basis out when the writer hands over no list of groups at all; such a record has the marker too. Nothing to do
  for a writer, and a sentence about it in the message is no longer needed.
- With the code 201 the write created the account: there was no before. Emit writes neither the marker nor a list that is
  handed over, as for `krateo.audit.access.recipients_before`.
- `Check` and `auditschema sql` ask for the list or the marker only on a record that shows v0.40.0: it carries
  `krateo.request.claimed_addresses`, or names `claimed_addresses_cut` or `account_groups_before`. A record written before
  stays valid. `CheckStrict` asks for it on every record.
- **Readers first:** an older version of this library reports the marker as `bad-format`.

## Adopting v0.38.0

Everything is additive: a record that uses none of it is judged and written as in v0.37.0.

**A username is moved to the same person's new account** (`audit.ActionAuthnUsernameMove`, the request writer's). An
administrator moves a username to the same person's new account; authn writes one record at the end of the call:

```go
ev := audit.Event{
	Action: audit.ActionAuthnUsernameMove, Verb: "post", HTTPMethod: "POST", Outcome: audit.OutcomeSuccess, StatusCode: 200,
	DryRun:                    false,       // on every record
	AffectedUser:              username,    // the username that is moved
	AffectedUserClaim:         oldClaim,    // the account it belonged to, as the credential held it; "" is marked
	MovedToClaim:              newClaim,    // the account the administrator asked for
	MoveReason:                audit.MoveReasonAccountRecreated,
	AssertedReference:         "INC-1234",  // optional, the administrator's own ticket
	SessionCredentialsRemoved: &removed,    // not on a dry run
}
```

- **A success** needs all of them but the ticket. When the username already belonged to that account set `NoChange` and
  a count of 0, and leave `StatusCode` out.
- **A dry run** (`DryRun` true) that passed every check is a `success`, without `SessionCredentialsRemoved`,
  `SessionCredentialsRemaining` and `NoChange`: nothing was written. One that was refused has the refusal's own
  reason. `dry_run_not_executed` is not used here.
- **A refusal or a failure** carries what is known. `AffectedUserClaim` is only what authn holds, never what the caller
  typed; `MovedToClaim` only when its issuer is configured: leave it empty with `move_to_not_configured`. It is what the caller
  asked for, and with `move_not_allowed` the caller is no administrator. A failure may set the two counts.
- **Reasons**: the nine of `audit.UsernameMoveReasons()`, on this action only:

| reason | meaning |
|---|---|
| `move_not_allowed` | the caller may not move usernames |
| `move_own_account` | the administrator asked for their own username; the only record on which the affected user may be the actor |
| `move_user_blocked` | the person to be moved is blocked on this installation (`account_blocked`: the caller is) |
| `move_from_mismatch` | the username does not belong to the account named as the old one, or its credential records none |
| `move_to_has_name` | the new account has a username already |
| `move_to_not_configured` | the new account's provider is not configured on this installation |
| `move_lookup_incomplete` | which usernames exist could not be read completely, so nothing was changed |
| `move_not_a_person` | the username is a service's, a reserved one or a system one |
| `move_not_held` | nobody holds the username, or it is only reserved |

- **The caller's token was not accepted** (`subject_token_expired`, `subject_token_invalid`): the record needs no caller, and
  says nothing of what was asked for: `Emit` leaves out the username, both accounts, the reason and the ticket, with no
  mark. Set no `ObjectName`, `Message`, `URLPath` or `RequestURI` that repeats what was asked for: `Emit` can't tell.
- Never write either account on a log line or in `Message`.

**authn can retire a username: only the name is kept, and nobody gets it** (`audit.ActionAuthnUsernameRetire`, the request
writer's). A service calls authn, and authn writes one record at the end of the call:

```go
ev := audit.Event{
	Action: audit.ActionAuthnUsernameRetire, Verb: "update", HTTPMethod: "POST", Outcome: audit.OutcomeSuccess, StatusCode: 200,
	Group: "person.authn.krateo.io", Version: version, Resource: "people", ObjectName: username, ObjectUID: uid,
	Preview:                   audit.PreviewFalse,
	AffectedUser:              username,
	AffectedUserClaim:         heldClaim, // the account authn read as the username's; "" is marked
	SessionCredentialsRemoved: &removed,  // how many credential Secrets were removed, 0 included
	AssertedCause:             cause,     // what the caller said caused the call
}
```

- **The target is the Person.** Leave `URLPath` empty: a record of the request writer has exactly one target, and `Check`
  reports two as `two-targets`. `RequestURI` and `SourceIPs` are set as on any other call.
- **No account is known for the username** (authn holds none for it): a success with `AffectedUserNoClaim` true, a count
  of 0 and `AffectedUserClaim` empty. Set it only when authn looked and found none: without it an empty `AffectedUserClaim`
  is a gap, marked `affected_user_claim`, and `Check` answers `incomplete`. The two together, the key beside the marker, or
  the key with a credential removed are `unexpected`; `Emit` ignores the field there.
- **Already retired, and nothing left to remove**: a success with `NoChange` and a count of 0. `Emit` leaves the status
  code, the object's uid and the account out. A repeat that still removes a Secret is a success without `NoChange`; its
  account is the one that Secret held, or is marked: beside a count of 1 or more `Emit` ignores `NoChange`, and `Check`
  reports it as `unexpected`.
- **A failure** that changed nothing states neither count. One that was done in part (the Person is written, a Secret is
  still there) sets `SessionCredentialsRemoved`, 0 included, and `SessionCredentialsRemaining` when it is known.
  Any status code may stand there, a 409 for a setting that is missing too; a failure has no denial reason.
- **The account** is never the one the caller named, on no record: set `AffectedUserClaim` only from what authn has read.
  `Emit` writes it on a success without `NoChange`, on a failure, and with the three reasons below that say so; anywhere else it
  leaves it out, with no mark, and `Check` reports it as `unexpected`. `IdentityClaim` is never written here. Do not repeat
  the one the caller named in `Message`, `URLPath`, `RequestURI`, `ObjectName` or on a log line: `Emit` can't tell.
- **The caller's own text.** `AssertedCause` is written as the caller stated it, on a refusal too: it is free text and can
  hold a name or an account. Readers treat it as unverified.
- **The caller's own name.** When the call is refused because the name to retire is the caller's own, leave `AffectedUser`
  empty: the affected user is never the actor, and `Check` answers `affected-user-is-actor`.
- **Reasons**: the six of `audit.UsernameRetireReasons()`, on this action only:

| reason | meaning | account |
|---|---|---|
| `retire_not_allowed` | the caller may not retire usernames | never |
| `retire_not_a_person` | the name is not a person's | never |
| `retire_not_blocked` | the person is not blocked on this installation | when known |
| `retire_not_ended` | the person's sign-in has been ended, and something issued to the person before may still be valid | when known |
| `retire_claimant_mismatch` | the username belongs to another account than the one the caller named | the one it belongs to, when known |
| `retire_identity_unknown` | a stored sign-in of the username does not say whose it is, so the account the caller named cannot be checked | never |

**`signer_timeout`** (`audit.ErrorTypeSignerTimeout`): the certificate request was accepted, and the cluster's signer
issued no certificate in time. The request writer may set it as `Event.ErrorType` with the outcome `failure` on the
actions of `audit.SignerTimeoutActions()`: the five logins, `authn.stepup.oidc`, `authn.delegate.credential` and
`grant.exchange`. It is optional, and the only value that writer has.

**A test record**: a program that checks the ways to the audit table sends `audit.AuditTestEvent(path)` at a fixed
interval, on an Emitter that declares `audit.WriterAction` and a logger of the scope `audit.ScopeAuditTest`.
Every record of this scope is a test record, and nothing else may use the scope.

**The permissions of a role** have a second limit beside the first: 100,000 object names on either side, a name counted
once for each permission limited to it. Above either, leave the lists out and mark them.

## Ending and restoring a person's access (v0.37.0)

Two actions of the action writer, `user.deactivate` and `user.reactivate`, and `user.read` for a refused read.
A record that uses none of them is as in v0.36.0, byte for byte.

- **Two records per change, or one refusal**, as for a group action: an `intent` with no outcome before the change, a
  `result` with the outcome after it, both with one `audit.NewRequestID()`. A refusal is one `result`, `denied`, with
  a reason and no intent. The reason is required: `Check` reports a refusal without one as `missing`, on `user.read` too.
- **The person.** `Event.AffectedUserUID` is the identity provider's unchanging id, never a name or a mail address. It
  is required. `Event.AffectedUser` is the platform name. Leave it empty when no platform name exists yet or it could
  not be found out: `Emit` then marks the record `affected_user_name`, and `Check` answers `incomplete` for the key.
  Once the person was looked up, the writer passes on the provider's id as it is, and an id that holds a name (some
  directories make such ids) must not be written: the writer has to see to that. `Emit` cannot tell: it writes any
  printable id there, with no mark. An id the writer leaves out is `missing` in `Check`, except with `state_conflict` or
  `protection_unknown`: with such a directory these records are never complete.
- **Refused before the person was looked up** (`not_administrator`, `human_required`, `group_names_not_full`,
  `step_up_required`, `origin_not_allowed`, `subject_not_a_person`: `audit.ReasonsBeforePersonLookup()`): the id is
  optional and always a UUID (`audit.ValidUUID`), the name is never written, and nothing marks their absence.
- **What such a refusal, and `user.read`, may carry.** What the Event says of the person can only come from the request
  there, so the record has the keys of `audit.EarlyRefusalKeys()` and no other: the time, the action, the verb, the phase,
  the outcome, the reason, the request id, the trace, the person who asks, the source address (IP addresses only), and the
  target. The target is `ServerAddress`, or an object by `Group`, `Version`, `Resource`, `Preview` and `ObjectScope`; its
  name only when it is a UUID (never on `user.read`), its uid only when it is a UUID. Group (it has a dot), version and resource are written only in the form Kubernetes
  gives them, and one word can still pass as a resource: all three are fixed values in the program, never something from
  the request. So is `ServerAddress`: one word passes as a host, and `first.last` passes as a host and as a group. `Emit` leaves every other key or value out and marks the record `refused_value`
  (`audit.MarkerRefusedValue`) when the value could name a person; that means left out, not wrong, and `Check` accepts the
  record. The User-Agent, the HTTP method, `session.id`, a number, a yes or no, a time and a value of a list go without a mark. On a record written another way `Check` reports it as
  `not-on-early-refusal`. The LogRecord body is built from the record: `Event.Message` is not used, and nothing marks that.
  The rule goes by the action, whichever writer the Emitter declares, or none. The two actions
  are written in full in three cases only: the outcome is `success`, `failure` or `unknown`, with no reason or one of
  `audit.UserAccessReasons()`; the outcome is `denied`, with one of them; or the record is an intent, with no outcome and
  no reason. Everything else is written in the short form: an outcome in another spelling, none, or another reason. Use the
  library's constants for the outcome. An intent with such an outcome or reason is written in the short form and marked, and
  from v0.38.0 `Check` accepts it: the mark tells it from a plain intent. A refusal written as `failure` with no reason cannot be told from a change that was
  tried: write `audit.OutcomeDenied` and the reason.
- **The reasons of these two actions** (`audit.UserAccessReasons()`), `unexpected` on any other action:

| reason | meaning |
|---|---|
| `own_access` | the person asked for a change of their own access |
| `last_administrator` | nobody would be left who can administer |
| `account_protected` | the account is protected from this change |
| `protection_unknown` | whether the account is protected could not be found out, so nothing was changed |
| `state_conflict` | the person's record or its state does not allow the change now; which case it was is in the writer's own log, by `krateo.audit.request_id` |

- **The account is gone, or could not be read.** Only with `state_conflict` or `protection_unknown` may the id be absent:
  `Emit` marks the record
  `affected_user_uid`. With any other reason or outcome that mark makes `krateo.audit.incomplete` `bad-format`, and
  the id is `missing`.
- **The target** is a Kubernetes object or an external endpoint (`ServerAddress`), never both. An action may name a
  cluster-scoped object: set `Preview` to `audit.PreviewFalse` and `ObjectScope` to `cluster`.
- **The person is the actor** only on a record with the outcome `denied` and the reason `own_access`. On every other
  record of these actions `Check` reports `affected-user-is-actor`.

- **A refused read (`user.read`).** Only a refused read of a person or of the list of people is recorded; a successful
  one is not, on purpose. The record is one `result`, outcome `denied`, with `not_administrator`,
  `subject_not_a_person`, `human_required`, `step_up_required`, `origin_not_allowed` or `group_names_not_full`. For one
  person set `Event.AffectedUserUID` when known, always a UUID. The record carries what is listed above and nothing else:
  no name, no request URI, no name of an object. A listing names nobody, and nothing marks that. Write every refusal, with the same limit as for
  `group.read` and the same log line after it: no key of the record says how many were left out.

Example: `Event{Action: audit.ActionUserDeactivate, RecordPhase: audit.RecordPhaseResult, Outcome: audit.OutcomeDenied, DenialReason: audit.DenialReasonStateConflict, AffectedUser: "example-user"}`.

### Records for deletion after a period (v0.38.0)

- **`user.deletion_request` and `user.deletion_withdraw`**, the action writer's. With the first an administrator puts the
  records of a person down for deletion after a period. It also ends the person's access; no separate `user.deactivate` is
  written. The second takes the request back. Taking it back restores no access: that is `user.reactivate`. Both are among
  `audit.UserAccessActions()`, and everything said above of `user.deactivate` holds: the two records, the person's id and
  name, the reasons, the short form of a refusal made before the lookup.
- **`accountinvitation.retention_delete` and `userlifecycle.retention_delete`**, the controller writer's: the object was
  deleted after its period. Write an `intent` before and a `result` after, with one `RequestID`. `Check` does not demand
  the phases of a controller. `AffectedUserUID` is optional and only a UUID: on `userlifecycle.retention_delete` set it
  always when the object holds one. Nothing marks a missing one.
- On all four the object is the Kubernetes object, with its uid in `ObjectUID`. `ObjectName` is written as given: leave it
  empty when it holds a name or a mail address.
- The verb is that of the write, such as `create` with `POST` or `patch` with `PATCH`: no verb is bound to these actions.

## Adopting v0.32.0: the link between a sign-in's two records

A sign-in leaves two records: the identity provider's (`idp.signin`, written by
the identity_provider writer) and authn's (`authn.login.oidc` or
`authn.stepup.oidc`, written by the request writer; `authn.login.oauth` has no
ID token, so its two records stay two lines).
To tell that they are one sign-in, both carry
`krateo.audit.identity_provider.session_sha256`: the SHA-256 of the provider's
session id, formed with `audit.IdentityProviderSessionHash(sessionID)` (lowercase
hex, over the UTF-8 bytes exactly as the provider gives the id, no trimming and no
prefix; the id itself is never written). The helper returns "" when there is no
session id, and then the record has no key. Test vector:
`IdentityProviderSessionHash("example-session-id")` is
`647036fec4233804e508628db8108f47e818508b2de6b459f56114dccc262c9a`.
The hash of no input is refused. Set `Event.IdentityProvider.SessionSHA256` on
the provider's `idp.signin`, `idp.signout` and `idp.account.*` records when the
event names a session, and on authn's two actions above, only from a verified ID
token (also on a refusal after that). `authn.logout` has neither value.

`Event.IdentityProvider.ClientID` (`krateo.audit.identity_provider.client_id`) is
now also written by authn on `authn.login.oidc`, `authn.login.oauth` and
`authn.stepup.oidc`: the client it uses at the provider.

Both values are optional and never marked: absent is never an error (an old
record, a token without a session id). On every other action Emit leaves them
out and Check reports them `unexpected`. Reading: the hash alone does not identify a
sign-in (one provider session serves many applications and many sign-ins), so
a page that hides the provider's record uses the hash AND the same client id
within a window of time, and exports keep both records.
One value can match several sign-in events of the identity provider: the sign-in
and each step-up of that session. A failed attempt carries no session value; it
can only be matched by person, client and time.

`idp.account.provider_linked` and `idp.account.provider_unlinked` (the identity
provider writer, v0.32.0): an outside identity provider was linked to an account
(the person can sign in through it from now on) or unlinked from it. They are
account actions like the others: the affected user's id, the time of the event,
and `session_sha256` and `client_id` when known. `Event.IdentityProvider.Broker`
(`krateo.audit.identity_provider.broker`) is the alias of the outside provider and
is required on a success. The person's name or id at the outside provider is never
written: there is no key for it, so leave it out of the event.

`idp.account.created` (v0.32.0): an account came into being through a sign-in or
by self-registration. It is an account action like the others (affected user
required on success; `session_sha256` and `client_id` optional).
`Event.IdentityProvider.Broker` is optional here: set it only when the account
came through an outside provider. An administrator's creation of an account is
not this action: it is `idp.admin.create`. A `provider_linked` or
`provider_unlinked` that failed takes the provider's error code and needs no
broker.

## What an administrator's action was about (v0.39.0)

The `idp.admin.*` records of the identity_provider writer may name the person and
the group. Set what the event or the reader's lookup gives, and say what was
looked up and not found: Emit does not guess which of the two an empty field is.

| Fact | `Event` field | Key | Not found |
|---|---|---|---|
| the person's id | `AffectedUserUID` | `krateo.audit.affected_user.uid` | nothing marks it |
| the person's name | `AffectedUser` | `krateo.audit.affected_user.name` | `IdentityProvider.AffectedUserNameUnknown`, marker `affected_user_name` |
| the group's id | `IdentityProvider.GroupID` | `krateo.audit.identity_provider.group_id` | nothing marks it |
| the group's path | `MembershipGroup` | `krateo.audit.membership.group` | `IdentityProvider.MembershipGroupUnknown`, marker `membership_group` |
| a created account's groups | `IdentityProvider.GroupsAtReading` | `krateo.audit.identity_provider.groups_at_reading`, `groups_at_reading_count` | `IdentityProvider.GroupsAtReadingUnknown`, marker `groups_at_reading` |
| the path of the resource | `IdentityProvider.ResourcePath` | `krateo.audit.identity_provider.resource_path` | an empty path, marker `resource_path` |

The name, the path of the group and the groups are as they were when the event
was READ. `GroupsAtReading` nil is "not known", an empty list is "none": show the
first as unknown and the second as no groups. The list never says that the action
added the person to a group. When the count is larger than the list, show "n of
m". Give every group: of a list that could be read in part only, leave the field nil
and set `GroupsAtReadingUnknown`, since Emit counts what it is given. Emit marks a
list it shortens (`value_left_out`, `access_list_entry`); a record whose list is
shorter than its count without one of the two is reported
`krateo.audit.incomplete: missing`. A list goes only on an `idp.admin.create`
that succeeded, of the resource type `USER`
(`audit.IdentityProviderResourceTypeUser`), or of the type `REALM`
(`audit.IdentityProviderResourceTypeRealm`) when the path of the resource is
`users/<id>` and nothing more: one id, nothing before `users/`, no further slash
(`audit.IdentityProviderUserPathPattern`). Anywhere else `EmitChecked` names it
as refused. Write the type and the path as the provider gives them.

## The session of an account in an administrator's hands (v0.39.0)

`idp.account.impersonated` says that an administrator opened a session of an
account. `Event.UserID` and `Event.UserName` are the ADMINISTRATOR, with
`Event.IdentityProvider.ActorRealm` when they belong to another realm, and
`Event.AffectedUserUID` and `Event.AffectedUser` the account, never the other way
round. When the administrator is not known leave `UserID` empty: the record is
marked `actor_id`. Set `Event.AffectedUserUID` whenever the event names the account,
on an attempt that failed too: it is what Emit compares `UserID` with, so without it
the account's id would stand as the administrator's. An `ActorRealm` equal to
`Event.IdentityProvider.Realm` counts as none. When the class of the
administrator is not known leave `ActorClass` empty: the record is marked
`actor_class`, and `Event.IdentityProvider.ClientID` is not required here, since
the event may name no application. Set it when the event does.

On `idp.signin`, `idp.signout` and every other `idp.account.*`
(`audit.ImpersonatorActions()`), `Event.IdentityProvider.Impersonator` names the
administrator in whose hands the session was: `ID`, `Name`, `Realm`, or `Unknown`
when nothing is known but that there was one. `UserID` stays the account there.

A reader asks `audit.ImpersonatedSession(attrs)` whose action a record is. It is true for `idp.account.impersonated`, for a
record with any `krateo.audit.identity_provider.impersonator.*` key, and for one
that names the marker `impersonator_id`. An actor class that is marked is not
known: count such an actor neither as a person nor as a program.

## The decision on an access request (v0.39.0)

`accessrequest.decision` (`audit.ActionAccessRequestDecision`, the controller
writer's) says what was decided: `Event.Decision` is `audit.DecisionApproved` or
`audit.DecisionRejected`. With a rejection set `Event.DecisionReason`, one of
`audit.DecisionReasons()`. `audit.DecisionReasonNotGiven` says that no reason was
given; Emit never fills it in, and a rejection without a reason is reported
`missing`. `Event.DecisionTextGiven` says whether a text was written (nil: not
stated). The text is not part of the record: a reason that is not on the list is
left out. Check does not demand `krateo.audit.decision`, so test for it in the
writer. The person who decided is `Event.ActedByName`, with `Event.ActedBySource`
for how far the name can be trusted; the person who asked is `Event.AffectedUser`.
The actor (`user.name`) is the controller itself and neither of the two.

## Adopting v0.31.0

Everything is additive: every record valid in v0.30.0 stays valid with the same
result.

- **`authn.logout`** (request writer): a person ends their own access. The
  actor is the person, so `ActorClass` is `ClassHuman` (a refused logout of a
  caller that is not a person may carry another class) and no one else is named:
  leave out `AffectedUser`, `SessionSigninBlocked` and `AssertedCause`, Check
  reports them. A success sets `SessionCredentialsRemoved` (0 or more) and
  `SessionIssuedBefore`, both required, and `NoChange` when nothing of the
  sign-in was left (then no status code). A failure (status 503) may set
  `SessionCredentialsRemoved` and `SessionCredentialsRemaining`. A refusal
  carries `DenialReasonSubjectNotAPerson` or `DenialReasonSessionEnded`, never
  `session_end_not_allowed`. A token that is expired or invalid leaves no
  record that names a person. `SessionActions()` does not contain it; it is
  `LogoutActions()`.

- **`authn.username.lookup`** (request writer): which platform names belong
  to an identity. On a success set `LookupIdentityClaim` (what was asked
  for) and `LookupNamesFound` (0 or more), both required. `AffectedUserClaim`
  may be set only when `LookupNamesFound` is at least 1. On a refusal set
  neither.
  From v0.32.0 a refusal because the caller's mapping does not allow the
  lookup (`spec.usernameLookup.allowed`) is `DenialReasonUsernameLookupNotAllowed`
  (`username_lookup_not_allowed`, request writer), allowed on this action only;
  `Check` reports it unexpected on any other. `username_check_not_allowed` now
  belongs to the check alone: on `authn.username.lookup` it is reported
  unexpected (`bound_reason_off_action`).
- **`session_ended`** is now also allowed on `call`, `call.dryRun`, `export`,
  `debug.shadowParity` and `restaction` (not `restaction.dryRun`): the token
  was issued before the moment the person's sign-in was ended. A token that is
  unreadable, without an issue time, or no credential at all stays
  `session_credential_missing`.

## Adopting v0.30.0

Everything is additive: every record valid in v0.29.0 stays valid with the same
result.

- **`group.read`** (action writer): a refused read of a group, outcome `denied`
  only, phase `result`, with a denial reason of the group changes (see "Group
  actions").
- **A write delegated to a RESTAction** (controller writer). The controller
  called snowplow, not the endpoint, so set `RESTActionNamespace` and
  `RESTActionName`: with the name present `krateo.audit.verb` is not required
  and is not marked, and `server.address`, when you write it, is snowplow's.
  The outcome is `failure` as soon as snowplow lists one failed stage; the
  message says the RESTAction was called, never that an external write
  succeeded. snowplow records each stage that wrote, as `restaction`. The verb
  must be left out, not only may be: the controller did not perform it, snowplow
  did, so a record with both the name and a verb is reported as unexpected. A
  record without the name stays as it was.
- **`audit.compare`** (action writer): the nightly comparison of one stream of
  the identity provider's events with the audit table, one record per realm and
  per source (`CompareSource`: `user_events` or `admin_events`) every night,
  also when all is well. Always: `CompareDay` (`YYYY-MM-DD`, UTC, by event
  time), `CompareFinal` (false for the first look, true for the second; a
  pointer to false is written), `IdentityProvider.Realm` (the realm is not a
  person). When the stream could be compared the outcome is `success`,
  whatever was found, and all seven counts are required (`CompareAtSource`,
  `CompareInTrail`, `CompareFetchedAgain`, `CompareStillMissing`,
  `CompareOnlyInTrail`, `CompareRefused`, `CompareUnknownType`; a pointer to 0
  is written). A count of events still missing above 0 is for an alert, not a
  failure of the comparison. When it could not be compared, set
  `CompareNotComparableReason` (`events_off`, `type_not_enabled`,
  `retention_too_short` or `source_unreachable`): the outcome is then
  `failure` and no count may be written, so that no one reads 0 and 0 as
  complete (a reason the library does not know is written nowhere, and neither
  are the counts, so Check reports them missing). No name, address or id goes
  into it. Verb `get`. The retention
  class is decided where records are stored.
- **`campaign.decide`** (controller writer): one decision of an access review.
  The object is the binding, `AffectedUser` the person whose access is
  concerned, `ReviewDecision` is `keep` or `revoke` and `ReviewDecidedBy` is one
  of `person` (attested at admission: the actor is that person, class human,
  and the cause, `AssertedCause`, names the AccessReviewDecision), `deadline`
  (the program decided at the end of the campaign: the actor is the program's
  service account, class controller, and the cause names the
  AccessReviewCampaign) and `person_unattested` (the decision was written into
  the campaign itself: the actor is the program's service account, class
  controller, the cause is the campaign, and the name someone claimed is not
  written anywhere in the record). Check requires the class human for `person`
  and controller for the other two; that the cause names the right kind of
  object is for the writer, the library cannot check it. A decision is about
  one grant with exactly one subject: `ReviewSubjectKind` (`User`, `Group` or
  `ServiceAccount`) and `ReviewSubjectName` are required, and
  `ReviewSubjectNamespace` is required for a ServiceAccount and unexpected for
  the other two. For a User, `AffectedUser` is required and the same name as
  `ReviewSubjectName`, so that a search for a person finds the decision; for a
  Group or a ServiceAccount it is unexpected. A binding with several subjects
  gives several records, one each. An unknown kind is left out by Emit, so
  Check reports it missing. From v0.32.0 a decision also says which right it
  removed and for which campaign, whoever decided: `AccessRoleKind`
  (`ClusterRole` or `Role`), `AccessRoleName` (a ClusterRole's name may contain
  colons) and `ReviewCampaign` are required, so that the trail still says it
  after the binding is deleted. `ReviewDecidedAt` (the time a person decided)
  is required with `person` (the API server's creation time of the decision)
  and refused with `deadline` and with `person_unattested`, where the only time
  is one the client wrote itself, claimed and not proven. The verb of a decision is `update`. The comment a person gave is
  deliberately not a field, and a `deadline` decision with the decision `keep`
  is a valid record.
- **`access.mark.set` and `access.mark.remove`** (controller writer): the
  namespace of a person was marked as without access, or the mark was removed.
  The object is the namespace, `AffectedUser` the person (required), and the
  cause the UserLifecycle object. Write one record per real change, not one per
  pass of the controller.
- **Texts.** `helm.uninstall` is the deletion of a release's objects, by helm or
  by the controller before it. `group.describe` is the change of a group's
  description (corrected in v0.29.0).

## Adopting v0.29.0

Everything is additive: every record valid in v0.28.0 stays valid with the same
result. v0.29.0 adds what authn writes when a service ends a person's sign-in,
three denial reasons, one for the controller writer, and a test helper.

**Ending a sign-in** (authn#260), the request writer's. Two actions,
`audit.ActionAuthnSessionEnd` (`authn.session.end`) and
`audit.ActionAuthnSessionUnblock` (`authn.session.unblock`;
`audit.SessionActions()` lists both). The actor is the service that called
authn, never the person: the person is `Event.AffectedUser`
(`krateo.audit.affected_user.name`), required on both actions with outcome `success`; on a denied or failed record it is optional, written when known and never a placeholder (the caller may not be mapped, the body may be unreadable or have no username).

| Event field | Key | Rule |
|---|---|---|
| `AffectedUserClaim` | `krateo.audit.affected_user.claim` | the identity's claim, format `identity_claim`; required on an end with `Outcome` success when `SessionCredentialsRemoved` is at least 1 (or omitted and marked `affected_user_claim`, see below), optional otherwise (an unblock too) |
| `SessionSigninBlocked` (`*bool`) | `krateo.audit.session.signin_blocked` | required on an end with success; `true` and `false` are both written, `nil` omits it |
| `SessionCredentialsRemoved` (`*int64`) | `krateo.audit.session.credentials_removed` | 0 or more; required on an end with success (0 is a repeat: the sign-in was already ended); allowed on an end with failure (a partial removal) |
| `SessionCredentialsRemaining` (`*int64`) | `krateo.audit.session.credentials_remaining` | 1 or more; only on an end with failure, optional |
| `SessionIssuedBefore` (`time.Time`) | `krateo.audit.session.issued_before_time_unix_nano` | nanoseconds since the Unix epoch; only on an end, optional; the zero time omits it |
| `NoChange` | `krateo.audit.no_change` | now also on an unblock with success: nothing was blocked. Emit then leaves out the status code and the object uid, as for a reservation |
| `AssertedCause` (`CauseRef`) | `krateo.audit.asserted.cause_ref.{api_group,api_version,resource,namespace,name,uid,generation}` | what the caller said caused the call, optional, both actions |

Credentials from before claims have none. An end that removed them succeeds
without a claim: leave `AffectedUserClaim` empty, and Emit names the gap
(`krateo.audit.incomplete` = `affected_user_claim`,
`audit.MarkerAffectedUserClaim`), as it does for a malformed claim. The record is
marked, never filled with what the caller typed. `Check` reports it as
`incomplete`; a test of such a record passes with
`audittest.AllowIncomplete(audit.KeyAffectedUserClaim)`.

A nil pointer means "not stated" and the key is left out; a pointer to `false` or to `0` is written, because `signin_blocked=false` and `credentials_removed=0` are both meaningful on a success.

`AssertedCause` is the caller's statement and authn does not verify it. It is
never read as `Cause` (`krateo.audit.cause_ref.*`), which a controller
establishes itself and which sets the retention class of a record: the asserted
keys live under `krateo.audit.asserted.` for that reason, and nothing reads them
as a cause. How long a record is kept is decided where the records are stored,
not here: both actions belong to the class of administrators' actions, kept as
the sign-ins are, with the address of the caller kept the same way.

Emit leaves out a key where it is not allowed (the claim on another action,
`signin_blocked` on a failure, `credentials_remaining` on a success, a negative
count) and for any declared writer other than the request writer; Check reports
the same key written another way as `unexpected` (or `not-for-writer`, or
`out-of-range` for a count below its floor).

**Three denial reasons for the request writer**, each only on the actions named
(`audit.ReasonActions` lists them; Check reports them anywhere else as
`unexpected`; `audit.SessionReasons()`, `audit.BoundReasons()`):

| Reason | Meaning | Actions |
|---|---|---|
| `session_end_not_allowed` | the caller may not end or unblock a sign-in | `authn.session.end`, `authn.session.unblock` |
| `session_ended` | a token or a sign-in under way was refused because the person's sign-in had been ended | `authn.login.*`, `authn.stepup.oidc`, `authn.delegate`, `authn.delegate.credential`, `token.exchange`, `grant.exchange` |
| `account_blocked` | the person is blocked on THIS installation | `authn.login.*`, `authn.stepup.oidc`, `authn.delegate`, `authn.delegate.credential` |

`account_disabled` keeps its meaning: the account is disabled at the identity
source. `account_blocked` is the installation's own block, set by ending a
sign-in. In all three the caller is known (none is among
`audit.CallerUnknownReasons()`).

**`endpoint_not_allowed`**, a denial reason of the controller writer: the target
host is not on the list of permitted endpoints, and nothing was sent. It is a
rule of ours that forbids the call, so the record is `denied` with this reason
and has no `error.type` (see the table in v0.28.0). `validation` now says what it
always meant: the request could not be formed, no rule forbade it.

**A test that fails when Emit left something out.**
`audittest.AssertNothingLeftOut(t, ev, rec)` compares the keys the fields set on
`ev` ask for (`audit.KeysAskedFor`) with the record and fails, naming each key
that is missing and never a value. `audittest.AllowOmitted(keys...)` accepts a
key left out on purpose. It catches `error.type` on an Emitter built without
`WithWriter`, the keys of another declared writer, and a value set where the writer, the action or the outcome do not allow it. Run it
beside `AssertConformant`, which cannot see a key that was never written.

## Testing a writer

Drive each emit site through the real SDK and assert the record conforms for
your writer class, then prove the check fails when the site stops writing a
key:

```go
rec := audittest.NewRecorder(t)
e := audit.New(rec.Logger("test/audit"), audit.WithActor(sa, audit.ClassController))
runTheEmitSite(ctx, e)
r := rec.Only(t)
audittest.AssertConformant(t, audit.WriterController, r)
audittest.AssertRequiredKeysDetected(t, audit.WriterController, r)
audittest.AssertEnumsDetected(t, audit.WriterController, r)
```

`AssertConformant` cannot see a key that Emit never wrote: a record without an
optional key conforms. Add `audittest.AssertNothingLeftOut(t, ev, r)` with the
`Event` you emitted (v0.29.0): it fails, naming the key, when a field you set is
not on the record, which is what `error.type` on an Emitter built without `WithWriter`, a key
set on the wrong action and a value of the wrong outcome all do. A key you set
on purpose where it is not allowed is accepted with `audittest.AllowOmitted`.

`AssertRequiredKeysDetected` removes each key `Check` requires of that record,
one at a time, and fails unless `Check` then reports it missing.
`AssertEnumsDetected` replaces each value the writer may only pick from a
closed set (the verb, the outcome, a denial reason) with one outside it, and
fails unless `Check` then reports it `bad-enum`. Both mutate the checker's
input, never its logic. A site that legitimately cannot establish a
key (a token minted before the principal claim) passes
`audittest.AllowIncomplete(audit.KeyActorClass)`.

A writer not written in Go validates its records with
`auditschema check -writer <class> records.json` (OTLP/JSON).

A key that is absent and named by its marker in `krateo.audit.incomplete` is
`incomplete`, and the record breaks the schema: exit 1. With
`-accept-marked-gaps` (v0.36.0, off by default) such a key is accepted:

```sh
auditschema check -writer pam -accept-marked-gaps records.json
```

Its line ends with `(accepted)`, the record does not break the schema because of
it, and a last line counts what was accepted (`2 marked gap(s) in 1 record(s)
accepted`). Everything else stays a finding, also of the markers: a gap that is
not marked or has the marker of another key (`missing`), a marker the writer may
not use (`bad-format`), a marker of a key that is there (`marked-but-present`).
As without the switch, a marker of an absent key that the record does not need
is no finding. What `Check` answers with `incomplete` is what is accepted: also
a marked target, and a gateway's `krateo.request.source_ips` that holds the last
hop alone beside its marker.

## Checking the live table

`auditschema sql` prints the conformance queries for `default.krateo_audit`,
generated from the same schema as `Check`:

- **required keys** per population (scope name × service × schema × class ×
  key), with `missing` and `missing_unmarked`. Controls: the impossible key
  `claude.no.such.key` must be missing on every row, and the pre-schema gateway
  rows (`ScopeName = 'request'`) must lack `event.name`;
- **rules** on schema-1 rows: unmet conditional keys, enums, the closed set,
  keys a writer cannot establish, the target rule, the W1 pairs, an affected
  user equal to the actor. Every column must be 0;
- **the leak detector**: no identity key on `otel_traces` or `otel_logs`, with
  `krateo_audit` as the positive control and an impossible-key rerun.

Run them read-only (`clickhouse-client --readonly 1`) with `--param_start` and
`--param_end`. Zero rows in a window is not conformance.

## Correlating a reconcile with the request that caused it

A reconcile has no inbound request, so there is no `session.id` in its baggage.
The link back to the person is the **object's identity**:

- the write that created or changed the object records its `uid`, `generation`
  and `resourceVersion`;
- the controller records the `uid` and the `generation` of the object it
  reconciled in `Event.Cause` (`krateo.audit.cause_ref.uid`,
  `krateo.audit.cause_ref.generation`: the object's `metadata.generation` as
  read at reconcile start; a status `observedGeneration` is not required),
  and the object it wrote in `object_ref`.

Joining the request row's `(krateo.audit.object_ref.uid,
krateo.audit.object_ref.generation)` to the controller row's
`(krateo.audit.cause_ref.uid, krateo.audit.cause_ref.generation)` in
`krateo_audit` ties the controller's write to the user's request and its
`session.id` ([schema.md](./schema.md) has the query). A controller row
written before v0.5.0 named the reconciled object in `object_ref` (or the v0.3
`k8s.object.uid`, `k8s.object.generation` during W1): a join over those rows
reads `object_ref` where `cause_ref` is absent.

- a DELETE's request row carries no generation, so a reconcile it caused
  joins on `uid` alone;

- a `kubectl` or GitOps write produces a generation with no request-side record,
  so it is correctly not attributed to anyone's session;
- a resync on an unchanged generation joins to the original write.

A controller that writes its own spec, or a CR without a status subresource, can
bump `generation` itself. Record the `resourceVersion` it read for an exact
match in those cases.
