package audit

// v0.33.0: three records as the library writes them, for the people who test
// the Audit page. With AUDIT_WRITE_SAMPLES=<file> the test dumps them as JSON
// (attributes as the exporter stores them, a list as its JSON text, plus an
// invented resource). Every name in them is invented.

import (
	"encoding/json"
	"os"
	"testing"
	"time"
)

func sampleEvents() map[string]Event {
	person := func(e *Event) {
		e.UserName, e.UserRoles, e.ActorClass = "example-admin", []string{"example-admins"}, ClassHuman
		e.AuthenticationMethods = []string{"password", "otp"}
		e.AuthenticationTime = time.Date(2026, 12, 24, 9, 30, 0, 0, time.UTC)
		e.AuthenticationStepUp = true
		e.ApprovalState = "no_approval_step"
		e.Action = "call"
		e.Outcome = OutcomeSuccess
		e.ServerAddress = "api.example.com"
	}
	crb := Event{Verb: "create", Group: "rbac.authorization.k8s.io", Version: "v1", Resource: "clusterrolebindings", Kind: "ClusterRoleBinding",
		ObjectName: "example-view-binding", ObjectUID: "00000000-0000-4000-8000-000000000001", ObjectScope: "cluster", StatusCode: 201,
		AccessRoleKind: "ClusterRole", AccessRoleName: "example-viewer", AccessBasis: "result",
		AccessRecipients: []string{"User/example-person"}, AffectedUser: "example-person"}
	person(&crb)
	rb := Event{Verb: "update", Group: "rbac.authorization.k8s.io", Version: "v1", Resource: "rolebindings", Kind: "RoleBinding", Namespace: "example-ns",
		ObjectName: "example-edit-binding", ObjectUID: "00000000-0000-4000-8000-000000000002", StatusCode: 200,
		AccessRoleKind: "Role", AccessRoleName: "example-editor", AccessBasis: "result",
		AccessRecipients:       []string{"Group/example-team", "User/example-person"},
		AccessRecipientsBefore: []string{"Group/example-team"}}
	person(&rb)
	ns := Event{Verb: "create", Version: "v1", Resource: "namespaces", Kind: "Namespace", Namespace: "example-new-ns",
		ObjectName: "example-new-ns", ObjectUID: "00000000-0000-4000-8000-000000000003", ObjectScope: "cluster", StatusCode: 201}
	person(&ns)
	return map[string]Event{"clusterrolebinding-created": crb, "rolebinding-updated": rb, "namespace-created": ns}
}

func TestV33Samples_PassCheckAndCarryTheScope(t *testing.T) {
	want := map[string]string{"clusterrolebinding-created": "cluster", "rolebinding-updated": "namespaced", "namespace-created": "cluster"}
	out := map[string]map[string]any{}
	for name, ev := range sampleEvents() {
		a := emitAccess(t, WriterRequest, ev)
		if v, ok := valOf(a, KeyObjectScope); !ok || v.AsString() != want[name] {
			t.Errorf("%s: scope = %q, %v; want %s", name, v.AsString(), ok, want[name])
		}
		for _, v := range Check(WriterRequest, a) {
			if v.Key == KeyObjectScope || v.Key == KeyAccessBasis || v.Key == KeyAccessRecipients {
				t.Errorf("%s: Check reports %s", name, v)
			}
		}
		out[name] = map[string]any{"attributes": flat(a), "resource": map[string]string{
			"service.name": "example-snowplow", "k8s.pod.name": "example-snowplow-0", "k8s.namespace.name": "example-system"}}
	}
	if p := os.Getenv("AUDIT_WRITE_SAMPLES"); p != "" {
		raw, _ := json.MarshalIndent(out, "", "  ")
		if err := os.WriteFile(p, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}
