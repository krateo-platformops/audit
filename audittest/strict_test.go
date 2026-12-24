package audittest_test

// v0.33.0: audittest judges a record as one written by this library (audit.CheckRecordStrict):
// a write to a role binding or a role that carries neither the new keys nor their markers is
// refused by AssertConformant, while Check (a stored, older record) still accepts it. A record
// with only the markers is accepted by both.

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/audit/audittest"
	"go.opentelemetry.io/otel/attribute"
	otellog "go.opentelemetry.io/otel/log"
	sdklog "go.opentelemetry.io/otel/sdk/log"
)

// handRecord is a record written by hand through the log API, from attributes.
func handRecord(t *testing.T, eventName string, attrs []attribute.KeyValue) sdklog.Record {
	t.Helper()
	rec := audittest.NewRecorder(t)
	var r otellog.Record
	r.SetEventName(eventName)
	r.AddAttributes(attrs...)
	rec.Logger("hand/audit").Emit(context.Background(), r)
	return rec.Only(t)
}

func TestAssertConformant_IsStrictAboutTheV033Keys(t *testing.T) {
	binding := audit.Event{Action: "call", Verb: "create", Group: "rbac.authorization.k8s.io", Version: "v1", Resource: "rolebindings", ObjectName: "example-binding",
		Namespace: "example-ns", Outcome: audit.OutcomeSuccess, StatusCode: 201, ServerAddress: "h",
		AccessRoleKind: "ClusterRole", AccessRoleName: "example-role", AccessBasis: "result", AccessRecipients: []string{"Group/example-team"}}
	role := audit.Event{Action: "call", Verb: "create", Group: "rbac.authorization.k8s.io", Version: "v1", Resource: "clusterroles", ObjectName: "example-role",
		Outcome: audit.OutcomeSuccess, StatusCode: 201, ServerAddress: "h",
		AccessBasis: "result", AccessRulesAdded: []string{"get /pods"}, AccessRulesRemoved: []string{}}
	for _, tc := range []struct {
		name string
		w    audit.Writer
		ev   audit.Event
		keys []string // the keys of v0.33.0 the write must carry (or mark); access.role_name is optional next to access.role_kind
		mark string   // the markers that name them
	}{
		{"request, binding", audit.WriterRequest, binding, []string{audit.KeyAccessRecipients, audit.KeyAccessRoleKind}, "access_role,access_recipients"},
		{"controller, binding", audit.WriterController, binding, []string{audit.KeyAccessRecipients, audit.KeyAccessRoleKind}, "access_role,access_recipients"},
		{"request, role", audit.WriterRequest, role, []string{audit.KeyAccessRulesAdded, audit.KeyAccessRulesRemoved}, "access_rules_added,access_rules_removed"},
		{"controller, role", audit.WriterController, role, []string{audit.KeyAccessRulesAdded, audit.KeyAccessRulesRemoved}, "access_rules_added,access_rules_removed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := audittest.NewRecorder(t)
			audit.New(rec.Logger("test/audit"), audit.WithWriter(tc.w), audit.WithActor("example-person", audit.ClassHuman)).Emit(spanCtx(t), tc.ev)
			written := rec.Only(t)
			attrs := audittest.Attributes(written)
			for _, k := range tc.keys {
				if !slices.ContainsFunc(attrs, func(kv attribute.KeyValue) bool { return string(kv.Key) == k }) {
					t.Fatalf("Emit did not write %s: the test has nothing to take away", k)
				}
			}
			// what an older writer wrote: none of the v0.33.0 keys, no marker for them
			old := slices.DeleteFunc(slices.Clone(attrs), func(kv attribute.KeyValue) bool {
				k := string(kv.Key)
				return strings.HasPrefix(k, "krateo.audit.access.") || k == audit.KeyIncomplete || k == audit.KeyApprovalState ||
					k == audit.KeyAuthenticationTime || k == audit.KeyAuthenticationStepUp
			})
			inaccess := func(vs []audit.Violation) (out []string) {
				for _, v := range vs {
					if strings.HasPrefix(v.Key, "krateo.audit.access.") {
						out = append(out, v.String())
					}
				}
				return
			}
			if got := inaccess(audit.Check(tc.w, old)); len(got) != 0 {
				t.Errorf("Check refuses an older record on the new keys: %v", got)
			}
			oldRec := handRecord(t, written.EventName(), old)
			msgs := failures(t, func(tb testing.TB) { audittest.AssertConformant(tb, tc.w, oldRec) })
			for _, k := range tc.keys {
				if !slices.ContainsFunc(msgs, func(m string) bool { return strings.Contains(m, k) }) {
					t.Errorf("AssertConformant does not report %s on a record with neither the key nor its marker: %q", k, msgs)
				}
			}
			// only the markers: neither Check nor AssertConformant reports a key missing; the gap is named
			// (incomplete), which AllowIncomplete accepts
			marked := append(slices.Clone(old), attribute.String(audit.KeyIncomplete, tc.mark))
			for _, v := range audit.Check(tc.w, marked) {
				if strings.HasPrefix(v.Key, "krateo.audit.access.") && v.Reason != audit.ReasonIncomplete {
					t.Errorf("Check on the markers: %s", v)
				}
			}
			markedRec := handRecord(t, written.EventName(), marked)
			msgs = failures(t, func(tb testing.TB) {
				audittest.AssertConformant(tb, tc.w, markedRec, audittest.AllowIncomplete(append(slices.Clone(tc.keys), audit.KeyAccessRoleName)...))
			})
			for _, m := range msgs {
				if strings.Contains(m, "krateo.audit.access.") {
					t.Errorf("AssertConformant on the markers: %q", m)
				}
			}
		})
	}
}
