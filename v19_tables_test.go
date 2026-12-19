package audit_test

import (
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/krateo-platformops/audit"
)

// conditionDescription is the description the schema gives condition id.
func conditionDescription(t *testing.T, id string) string {
	t.Helper()
	raw, err := os.ReadFile("schema/v1.yaml")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^  - id: ` + id + `\n    go: \w+\n    description: "(.*)"$`).FindSubmatch(raw)
	if m == nil {
		t.Fatalf("the schema has no condition %s with a description", id)
	}
	return string(m[1])
}

// or joins words as "a, b or c".
func or(ws []string) string {
	if len(ws) == 1 {
		return ws[0]
	}
	return strings.Join(ws[:len(ws)-1], ", ") + " or " + ws[len(ws)-1]
}

// Third review, M2: each table is stated once in Go and the schema's text is
// held to it, so widening the Go table (OPTIONS gaining get, success taking 4xx)
// fails here instead of passing the suite.
func TestPAM_TheTablesInTheSchemaAreTheTablesInGo(t *testing.T) {
	verbs := audit.VerbsOfMethod()
	order := []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}
	var rows []string
	for _, m := range order {
		vs, ok := verbs[m]
		if !ok {
			t.Fatalf("the verb table has no row for %s", m)
		}
		rows = append(rows, fmt.Sprintf("%s is %s", m, or(vs)))
	}
	if len(verbs) != len(order) {
		t.Errorf("the verb table has %d methods, the schema's sentence names %d", len(verbs), len(order))
	}
	d := conditionDescription(t, "pam_verb_contradicts_record")
	if want := strings.Join(rows, "; "); !strings.Contains(d, want) {
		t.Errorf("the schema's verb table is not Go's:\nschema: %s\n    go: %s", d, want)
	}
	for _, w := range []string{
		fmt.Sprintf("a pam.request never has the verb %s", audit.PAMRequestRefusedVerb),
		fmt.Sprintf("a pam.replay is a read, with the verb %s", audit.PAMReplayVerb),
	} {
		if !strings.Contains(d, w) {
			t.Errorf("the schema's verb sentence does not say %q", w)
		}
	}
	if m := conditionDescription(t, "pam_method_contradicts_record"); !strings.Contains(m, fmt.Sprintf("a pam.replay is a read, with the method %s", audit.PAMReplayMethod)) {
		t.Errorf("the schema's method sentence is not Go's: %s", m)
	}

	st := audit.StatusRanges()
	if len(st) != 2 {
		t.Errorf("the status table has %d outcomes, the schema's sentence names 2", len(st))
	}
	sd := conditionDescription(t, "pam_status_contradicts_outcome")
	for _, o := range []string{audit.OutcomeSuccess, audit.OutcomeFailure} {
		r := st[o]
		if want := fmt.Sprintf("a %s whose status is not %d to %d", o, r[0], r[1]); !strings.Contains(sd, want) {
			t.Errorf("the schema's status table does not say %q: %s", want, sd)
		}
	}
	if want := fmt.Sprintf("a success open record of an %s stream whose status is not 101", or(audit.RecordedSubresources())); !strings.Contains(sd, want) {
		t.Errorf("the schema's status text does not say %q: %s", want, sd)
	}
}

// Third review, L1: a replay is a read, a request is never a watch, a recorded
// stream's open record is a protocol switch.
func TestPAM_AnActionKeepsToItsVerbAndItsStatus(t *testing.T) {
	const other = "00000000-0000-4000-8000-0000000000ff"
	runRecs(t, []rec{
		{"a replay by POST", "replay", mod{set: map[string]any{"http.request.method": "POST", "krateo.audit.verb": "create"}}, "http.request.method:unexpected krateo.audit.verb"},
		{"a replay with another verb", "replay", mod{set: map[string]any{"krateo.audit.verb": "list"}}, "krateo.audit.verb:unexpected"},
		{"a replay by HEAD", "replay", mod{set: map[string]any{"http.request.method": "HEAD", "krateo.audit.verb": "head"}}, "http.request.method:unexpected krateo.audit.verb:unexpected"},
		{"a replay whose path names another session", "replay", mod{set: map[string]any{"url.path": "/sessions/" + other + "/replay"}}, "url.path:unexpected"},
		{"a replay whose path names two sessions", "replay", mod{set: map[string]any{"url.path": "/sessions/" + emitStream + "/" + other}}, "url.path:unexpected"},
		{"a replay whose path names its own session in capitals", "replay", mod{set: map[string]any{"url.path": "/sessions/" + strings.ToUpper(emitStream) + "/replay"}}, "OK"},
		{"a replay whose path names no session", "replay", mod{set: map[string]any{"url.path": "/replay"}}, "OK"},
		{"a request that is a watch", "req", mod{set: map[string]any{"krateo.audit.verb": "watch"}}, "krateo.audit.verb:unexpected"},
		{"an exec open that did not switch protocols", "open", mod{set: map[string]any{"http.response.status_code": 200}}, "http.response.status_code:unexpected"},
		{"an attach open that did not switch protocols", "open", mod{set: map[string]any{"http.response.status_code": 200, "krateo.audit.object_ref.subresource": "attach", "url.path": "/api/v1/namespaces/tenant-a/pods/web-0/attach"}}, "http.response.status_code:unexpected"},
		{"a portforward open that did not switch protocols", "open", mod{set: map[string]any{"http.response.status_code": 200, "krateo.audit.object_ref.subresource": "portforward", "url.path": "/api/v1/namespaces/tenant-a/pods/web-0/portforward"}, del: []string{"krateo.audit.object_ref.container"}}, "http.response.status_code:unexpected"},
		{"a log open that answers 200", "log open", mod{set: map[string]any{"http.response.status_code": 200}}, "OK"},
		{"a failed exec open", "open", mod{set: map[string]any{"krateo.audit.outcome": "failure", "http.response.status_code": 500}, del: []string{"krateo.audit.token.audience"}}, "OK"},
		{"an exec open that switched protocols", "open", mod{}, "OK"},
	})
}
