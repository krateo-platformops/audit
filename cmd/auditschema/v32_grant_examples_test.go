package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/krateo-platformops/audit"
)

// One valid record for each of the five steps of a grant (v0.32.0), as authn's
// builder sends them with invented names, as OTLP/JSON, through the same
// decoder and the same Check the command uses.
func grantJSON(action string) string {
	uid := "00000000-0000-4000-8000-0000000000c1"
	s := func(k, v string) map[string]any {
		return map[string]any{"key": k, "value": map[string]any{"stringValue": v}}
	}
	attrs := []map[string]any{
		s("event.name", "audit"), s(audit.KeySchemaVersion, "1"),
		s(audit.KeyUserName, "system:serviceaccount:example-system:example-controller"), s(audit.KeyLegacyEndUserID, "system:serviceaccount:example-system:example-controller"),
		s(audit.KeyActorClass, "controller"), s(audit.KeyAction, action), s(audit.KeyVerb, "update"),
		{"key": audit.KeyPreview, "value": map[string]any{"boolValue": false}},
		s(audit.KeyOutcome, "success"), s(audit.KeyLegacyOutcome, "success"),
		s(audit.KeyRecordPhase, "result"), s(audit.KeyRequestID, audit.GrantRequestID(uid)),
		s(audit.KeyObjectAPIGroup, audit.GrantAPIGroup), s(audit.KeyObjectAPIVersion, "v1alpha1"), s(audit.KeyObjectResource, audit.GrantResource),
		s(audit.KeyObjectName, "example-grant"), s(audit.KeyObjectUID, uid),
		s(audit.KeyAffectedUser, "example-user"), s(audit.KeyGrantScopeName, "example-right"),
		s(audit.KeyTimeSource, "stored"), s(audit.KeyGrantScope, "view"), s(audit.KeyGrantTargetNamespace, "example-ns"),
		{"key": audit.KeyGrantJustificationGiven, "value": map[string]any{"boolValue": true}},
	}
	if action != audit.ActionGrantExpire {
		attrs = append(attrs, s(audit.KeyActedByName, "example-person"), s(audit.KeyActedBySource, "admission"))
	}
	if action == audit.ActionGrantApprove || action == audit.ActionGrantRevoke || action == audit.ActionGrantExpire {
		attrs = append(attrs, s(audit.KeyGrantNotBefore, "2026-12-24T10:00:00Z"), s(audit.KeyGrantExpiresAt, "2026-12-24T11:00:00Z"))
	}
	b, _ := json.Marshal(map[string]any{"eventName": "audit", "attributes": attrs})
	return string(b)
}

func TestGrantExamplesConform(t *testing.T) {
	for _, a := range audit.GrantActions() {
		t.Run(a, func(t *testing.T) {
			recs, err := decodeRecords(strings.NewReader(grantJSON(a)))
			if err != nil || len(recs) != 1 {
				t.Fatalf("decode: %v (%d records)", err, len(recs))
			}
			if v := audit.CheckRecord(audit.WriterController, recs[0].eventName, recs[0].attrs); len(v) != 0 {
				t.Errorf("%v", v)
			}
			// the control: one rule broken, the check says so
			bad := strings.Replace(grantJSON(a), audit.GrantResource, "secrets", 1)
			recs, _ = decodeRecords(strings.NewReader(bad))
			if v := audit.CheckRecord(audit.WriterController, recs[0].eventName, recs[0].attrs); len(v) == 0 {
				t.Error("a wrong resource passes")
			}
		})
	}
}
