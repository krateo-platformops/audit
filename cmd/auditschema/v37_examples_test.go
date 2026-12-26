package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/krateo-platformops/audit"
)

// examples/user-access holds the records of ending and restoring a person's
// access, and a refused read (v0.37.0), as OTLP JSON: each conforms for the action writer, and the
// records of one file are one change.
func TestUserAccessExamplesConform(t *testing.T) {
	files, err := filepath.Glob("../../examples/user-access/*.json")
	if err != nil || len(files) != 4 {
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
			keys, ids := map[string]bool{}, map[string]bool{}
			for i, r := range recs {
				if v := audit.CheckRecord(audit.WriterAction, r.eventName, r.attrs); len(v) != 0 {
					t.Errorf("record %d: %v", i, v)
				}
				k, ok := audit.RecordKeyOf(r.attrs)
				if !ok || keys[k] {
					t.Errorf("record %d has no key of its own", i)
				}
				keys[k] = true
				for _, kv := range r.attrs {
					if string(kv.Key) == audit.KeyRequestID {
						ids[kv.Value.AsString()] = true
					}
				}
			}
			if len(ids) != 1 {
				t.Errorf("%d request ids in one file, want 1", len(ids))
			}
		})
	}
}
