package audit

// v0.33.0: ONE record with every list full (50 recipients before and after,
// 200 permissions added and removed, every entry at its longest allowed (512 bytes)). It must be
// written whole, pass Check on the keys of this work, and (with
// AUDIT_WRITE_FULL=<file>) be dumped as JSON for the ClickHouse test, which
// stores it in krateo_audit and reads it back.

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"go.opentelemetry.io/otel/attribute"
)

func fullAccessEvents() (binding, role Event) {
	long := strings.Repeat("a", 500) // "User/" + 500 + 4 digits: 509 bytes, under MaxAccessEntryBytes
	var rec, before, added, removed []string
	for i := 0; i < 60; i++ { // more than the cut: 60 distinct, 50 written
		rec = append(rec, fmt.Sprintf("User/%s%04d", long, i))
		before = append(before, fmt.Sprintf("Group/%s%04d", long, i))
	}
	for i := 0; i < 230; i++ { // more than the cut: 230 distinct, 200 written
		added = append(added, fmt.Sprintf("get example%d.example.org/resource%d", i, i))
		removed = append(removed, fmt.Sprintf("list example%d.example.org/resource%d (3 named)", i, i))
	}
	binding = bindingWrite("update", 200, func(e *Event) { e.AccessRecipients, e.AccessRecipientsBefore = rec, before })
	role = Event{Action: "call", Verb: "update", Group: "rbac.authorization.k8s.io", Resource: "clusterroles", Outcome: OutcomeSuccess, StatusCode: 200,
		AccessBasis: "result", ServerAddress: "h", AccessRulesAdded: added, AccessRulesRemoved: removed, AccessRuleNamesChanged: true}
	return
}

func TestV33Access_EveryListFullInOneRecord(t *testing.T) {
	b, r := fullAccessEvents()
	a := emitAccess(t, WriterRequest, b)
	if got := listIn(t, a, KeyAccessRecipients); len(got) != 50 {
		t.Errorf("recipients = %d, want 50", len(got))
	}
	if n := intIn(t, a, KeyAccessRecipientsCount); n != 60 {
		t.Errorf("recipients_count = %d, want 60", n)
	}
	if got := listIn(t, a, KeyAccessRecipientsBefore); len(got) != 50 {
		t.Errorf("recipients_before = %d, want 50", len(got))
	}
	if v := accessViolations(a); len(v) != 0 {
		t.Errorf("Check refuses the full binding record: %v", v)
	}
	c := emitAccess(t, WriterRequest, r)
	if got := listIn(t, c, KeyAccessRulesAdded); len(got) != 200 {
		t.Errorf("rules_added = %d, want 200", len(got))
	}
	if n := intIn(t, c, KeyAccessRulesAddedCount); n != 230 {
		t.Errorf("rules_added_count = %d, want 230", n)
	}
	if v := accessViolations(c); len(v) != 0 {
		t.Errorf("Check refuses the full role record: %v", v)
	}
	if p := os.Getenv("AUDIT_WRITE_FULL"); p != "" {
		out := map[string]map[string]any{"binding": flat(a), "role": flat(c)}
		raw, _ := json.Marshal(out)
		if err := os.WriteFile(p, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// flat is the record the way the exporter stores it in LogAttributes: every
// value a string, a list as its JSON text.
func flat(a []attribute.KeyValue) map[string]any {
	m := map[string]any{}
	for _, kv := range a {
		m[string(kv.Key)] = kv.Value.Emit()
	}
	return m
}

func benchAccess(b *testing.B, ev Event) {
	rec := &recorder{}
	lp := newBenchProvider(rec)
	e := New(lp.Logger("bench"), WithActor(testActor, ClassController), WithWriter(WriterRequest))
	ctx := b.Context()
	b.ReportAllocs()
	for b.Loop() {
		e.Emit(ctx, ev)
		rec.records = rec.records[:0]
	}
}

// A binding write with every list full, and one with none: what the lists cost.
func BenchmarkEmit_AccessListsFull(b *testing.B) {
	bd, _ := fullAccessEvents()
	benchAccess(b, bd)
}

func BenchmarkEmit_BindingNoLists(b *testing.B) { benchAccess(b, bindingWrite("create", 201, nil)) }
