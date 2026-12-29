---
type: Example
title: audit — user-access example
description: The records of ending and restoring a person's access, and of a refused read, as OTLP JSON, one file per case a reader meets, each checked against the action writer's rules.
resource: github.com/krateo-platformops/audit
tags: [library, audit, example]
timestamp: 2026-12-29T00:00:00Z
---

# user-access

One JSON file per case of the actions `user.deactivate`, `user.reactivate` and
`user.read` (v0.37.0). Each file is an OTLP export request
(`resourceLogs`, as the collector receives it). The writer class is **`action`**,
and the records of every file conform for it:

```sh
go run ./cmd/auditschema check -writer action < examples/user-access/pair.json
```

| File | What it shows |
|---|---|
| `pair.json` | `user.deactivate`: an `intent` (no outcome) and its `result` (success), one request id; the target is a Kubernetes object, here a made-up cluster-scoped one |
| `refusal.json` | a refusal is one record: `result`, `denied`, a reason, and no person (refused before the person was looked up); the target is an external endpoint, `server.address` |
| `own-access.json` | a person asked for a change of their own access: `denied` with `own_access`, the one record of these actions whose `affected_user.name` may equal `user.name`; the target is an object, as in `pair.json` |
| `read-refused.json` | `user.read`: a refused read of the list of people, one record that names nobody |

The scope name, `service.name` and the identifiers are placeholders. The
scope in the files is made up: a reader who filters by scope puts in the
writer's own. The test in `cmd/auditschema/v37_examples_test.go` checks every
file.
