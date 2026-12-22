---
type: Example
title: audit — refused-sign-ins example
description: The records of a refused sign-in as OTLP JSON, one file per case a reader meets, each checked against the request writer's rules.
resource: github.com/krateo-platformops/audit
tags: [library, audit, example]
timestamp: 2026-12-22T00:00:00Z
---

# refused-sign-ins

One JSON file per case a reader of the sign-in audit trail meets (v0.26.0).
Each file is an OTLP export request (`resourceLogs`, as the collector receives
it) whose `scopeLogs` names the scope the authentication service writes under,
**`github.com/krateo-platformops/authn/audit`**, and so the writer class
**`request`**. The records of every file conform for the request writer:

```sh
go run ./cmd/auditschema check -writer request < examples/refused-sign-ins/wrong-password.json
```

| File | What it shows |
|---|---|
| `wrong-password.json` | `bad_credentials`: the account exists and the secret did not match. The caller is unknown, so there is no `user.name`, no roles, no actor class and no gap marker; the only record that may name the account, as stored (`affected_user.name`, and `.uid` if it has one) |
| `unknown-account.json` | `unknown_account`: the caller is unknown, and no account is named (what was typed is never written) |
| `id-token-rejected.json` | `id_token_rejected`: an identity provider's ID token did not verify; the caller is unknown |
| `disabled-account.json` | `account_disabled`: the account was identified, so the record has its actor as usual |
| `policy-refusal.json` | `policy_refused`: a policy refused the sign-in; `krateo.audit.policy_code` names the policy (1 to 63 of `[a-z0-9-]`) |
| `admin-password-otp.json` | an administrator's sign-in that succeeded, with `authentication.methods` `password` and `otp`: a proven second factor |
| `external-idp-second-factor.json` | a sign-in through the customer's identity system with `external_idp` and `external_second_factor`: the system also confirmed a second factor |
| `summary.json` | the summary of repeated attempts: 41 wrong passwords for one account (`affected_user.name`, as stored): attempts are grouped so that all the summary states is true for every one of them, so an attempt for another account belongs to another summary. `krateo.audit.repeated.count`, `.first_time_unix_nano` and `.last_time_unix_nano`; no address, no user agent, no URI, no session and no target, and none of them a gap |

The first attempt of a group of repeated refusals has a record of its own (one
of the first five files); the attempts that follow are counted. The count is
per writer process, so a reader adds the summaries of every process to the
single records; a crash loses the count not yet written. The addresses are in the first attempt's own record: the summary does not say whether the later attempts came from the same address.
