package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.opentelemetry.io/otel/attribute"

	"github.com/krateo-platformops/audit"
)

// groupScope is the instrumentation scope of the group service's records, whose
// writer is the action writer (schema "Where each writer's records land").
const groupScope = "github.com/krateo-platformops/identity-lifecycle/audit/action"

// examples/group-records holds the records a reader of the group service's
// audit trail meets (v0.25.0), as OTLP JSON: each file conforms for the action
// writer, no two of its records share a key, and its records of one change
// share one request id.
func TestGroupExamplesConform(t *testing.T) {
	files, err := filepath.Glob("../../examples/group-records/*.json")
	if err != nil || len(files) != 6 {
		t.Fatalf("%d example files, %v", len(files), err)
	}
	for _, f := range files {
		t.Run(filepath.Base(f), func(t *testing.T) {
			in, err := os.Open(f)
			if err != nil {
				t.Fatal(err)
			}
			defer in.Close()
			recs, err := decodeRecords(in)
			if err != nil || len(recs) == 0 {
				t.Fatalf("decode: %v (%d records)", err, len(recs))
			}
			keys := map[string]bool{}
			ids := map[string]bool{}
			for i, r := range recs {
				// the scope the group service writes under: the one place a
				// reader learns which records are the action writer's
				if r.scopeName != groupScope {
					t.Errorf("record %d: scope %q, want %q", i, r.scopeName, groupScope)
				}
				if v := audit.CheckRecord(audit.WriterAction, r.eventName, r.attrs); len(v) != 0 {
					t.Errorf("record %d: %v", i, v)
				}
				k, ok := audit.RecordKeyOf(r.attrs)
				if !ok {
					t.Fatalf("record %d has no key", i)
				}
				if keys[k] {
					t.Errorf("record %d repeats a key", i)
				}
				keys[k] = true
				for _, kv := range r.attrs {
					if string(kv.Key) == audit.KeyRequestID {
						ids[kv.Value.AsString()] = true
					}
				}
				for _, kv := range r.attrs {
					if kv.Value.Type() == attribute.STRING && strings.Contains(kv.Value.AsString(), "@") {
						t.Errorf("record %d: %s holds an e-mail-like value", i, kv.Key)
					}
				}
			}
			if len(ids) != 1 {
				t.Errorf("%d request ids in one file, want 1", len(ids))
			}
		})
	}
}

// signInScope is the instrumentation scope of authn's request writer, under
// which the refused sign-ins are written.
const signInScope = "github.com/krateo-platformops/authn/audit"

// examples/refused-sign-ins holds the records of a refused sign-in (v0.26.0),
// as OTLP JSON: each file conforms for the request writer under authn's scope.
func TestRefusedSignInExamplesConform(t *testing.T) {
	files, err := filepath.Glob("../../examples/refused-sign-ins/*.json")
	if err != nil || len(files) != 8 {
		t.Fatalf("%d example files, %v", len(files), err)
	}
	for _, f := range files {
		t.Run(filepath.Base(f), func(t *testing.T) {
			in, err := os.Open(f)
			if err != nil {
				t.Fatal(err)
			}
			defer in.Close()
			recs, err := decodeRecords(in)
			if err != nil || len(recs) == 0 {
				t.Fatalf("decode: %v (%d records)", err, len(recs))
			}
			for i, r := range recs {
				if r.scopeName != signInScope {
					t.Errorf("record %d: scope %q, want %q", i, r.scopeName, signInScope)
				}
				if v := audit.CheckRecord(audit.WriterRequest, r.eventName, r.attrs); len(v) != 0 {
					t.Errorf("record %d: %v", i, v)
				}
				for _, kv := range r.attrs {
					if kv.Value.Type() == attribute.STRING && strings.Contains(kv.Value.AsString(), "@") {
						t.Errorf("record %d: %s holds an e-mail-like value", i, kv.Key)
					}
				}
			}
		})
	}
}
