---
type: ExampleIndex
title: audit — examples
description: Index of the runnable examples for the audit package.
resource: github.com/krateo-platformops/audit
tags: [library, audit, examples]
timestamp: 2026-12-27T00:00:00Z
---

# Examples

- [refused-sign-ins](../examples/refused-sign-ins): the records of a refused
  sign-in (v0.26.0) as OTLP JSON, written under the scope
  `github.com/krateo-platformops/authn/audit` (writer class `request`): a wrong
  password, an unknown account, a rejected ID token, a disabled account, a
  policy refusal and a summary of repeated attempts. Each conforms for the
  request writer (`auditschema check -writer request`).
- [group-records](../examples/group-records): the records of the group
  service (v0.25.0) as OTLP JSON, written under the scope
  `github.com/krateo-platformops/identity-lifecycle/audit/action` (writer class
  `action`), one file per case a reader meets: a pair, a
  lone intent, an unknown result, a refusal, a deletion with three people and
  a person adding themselves. Each conforms for the action writer
  (`auditschema check -writer action`).
- [user-access](../examples/user-access): the records of ending and restoring
  a person's access (v0.37.0) as OTLP JSON (writer class `action`): a pair, a
  refusal before the person was looked up, and a person who asked for a change
  of their own access, and a refused read of the list of people. Each conforms for the action writer
  (`auditschema check -writer action`).
- [emit-to-stdout](../examples/emit-to-stdout/README.md): builds a
  LoggerProvider with a stdout exporter, starts a span, and emits one audit
  record, so you can see the exact record shape without a collector.
