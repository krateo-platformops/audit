---
type: Example
title: audit — group-records example
description: The records of the group service as OTLP JSON, one file per case a reader meets, each checked against the action writer's rules.
resource: github.com/krateo-platformops/audit
tags: [library, audit, example]
timestamp: 2026-12-22T00:00:00Z
---

# group-records

One JSON file per case a reader of the group service's audit trail meets
(v0.25.0). Each file is an OTLP export request (`resourceLogs`, as the
collector receives it) whose `scopeLogs` names the scope the group service
writes under, **`github.com/krateo-platformops/identity-lifecycle/audit/action`**,
and so the writer class **`action`**; a reader that selects records by scope has
to include it. The records of every file conform for the action writer:

```sh
go run ./cmd/auditschema check -writer action < examples/group-records/pair.json
```

| File | What it shows |
|---|---|
| `pair.json` | `group.create`: an `intent` (no outcome) and its `result` (success), one request id |
| `lone-intent.json` | a `membership.join` intent with no result yet: the change may or may not have happened |
| `unknown.json` | a `membership.leave` intent and a result with outcome `unknown`: the call was sent and no answer came |
| `refusal.json` | a refusal is one record: `result`, `denied`, a reason, and no group, person or count (refused before they were known) |
| `deletion-three-people.json` | a group's deletion: the `group.delete` intent with the count, one `membership.leave` intent per person, and one `group.delete` result; one request id |
| `self-join.json` | a person adding themselves: `affected_user.name` equals `user.name`, allowed on `membership.join` and `membership.leave` only |

`audit.RecordKey` (request id, phase, action, person's id) is unique across the
records of one file. The identifiers are placeholders. The tests in
`cmd/auditschema/group_examples_test.go` check every file.
