package audit_test

// v0.37.0: rest-dynamic-controller writes on its module path. Both of its scopes are populations, and a record in
// the shape it writes conforms, but for the preview flag it cannot know.

import (
	"context"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/audit/audittest"
)

const (
	rdcScope    = "github.com/krateo-platformops/rest-dynamic-controller/audit"
	rdcOldScope = "rest-dynamic-controller/audit"
)

func TestPopulations_RestDynamicControllersTwoScopes(t *testing.T) {
	doc, err := os.ReadFile("docs/schema.md")
	if err != nil {
		t.Fatal(err)
	}
	for scope, historical := range map[string]bool{rdcScope: false, rdcOldScope: true} {
		i := slices.IndexFunc(audit.Populations(), func(p audit.Population) bool { return p.Scope == scope })
		if i < 0 {
			t.Errorf("no population %s", scope)
			continue
		}
		if p := audit.Populations()[i]; p.Writer != audit.WriterController || p.Historical != historical {
			t.Errorf("%s: %+v", scope, p)
		}
		if !strings.Contains(string(doc), "| `"+scope+"` | `controller` |") {
			t.Errorf("docs/schema.md does not show %s", scope)
		}
	}
	// the page shows each population, and none that is not one
	_, table, _ := strings.Cut(string(doc), "\n| instrumentation scope | writer | who |\n")
	table, _, _ = strings.Cut(table, "\n\n")
	var shown, want []string
	for _, l := range strings.Split(table, "\n")[1:] {
		shown = append(shown, strings.Trim(strings.SplitN(l, "|", 3)[1], " `"))
	}
	for _, p := range append(audit.Populations(), audit.LegacyControls()...) {
		want = append(want, p.Scope)
	}
	slices.Sort(shown)
	slices.Sort(want)
	if !slices.Equal(shown, want) {
		t.Errorf("docs/schema.md shows the scopes\n%v\nand the library has\n%v", shown, want)
	}
}

// rdcEvents are the Events of rest-dynamic-controller, with made-up values.
func rdcEvents() map[string]audit.Event {
	event := func(method string, status int, outcome string) audit.Event {
		return audit.Event{Message: "external write", ObjectUID: "0b7c1d2e-0000-4000-8000-000000000002", ObjectGeneration: 7, ObjectResourceVersion: "1234",
			Namespace: "example-system", Group: "example.ogen.krateo.io", Version: "v1alpha1", Kind: "Example", ObjectName: "example-1", Resource: "examples",
			Cause: audit.CauseRef{Group: "example.ogen.krateo.io", Version: "v1alpha1", Resource: "examples", Namespace: "example-system", Name: "example-1",
				UID: "0b7c1d2e-0000-4000-8000-000000000002", Generation: 7},
			ServerAddress: "https://api.example.com/v1/examples/1", Action: "rest.write", HTTPMethod: method, Verb: strings.ToLower(method), StatusCode: status, Outcome: outcome}
	}
	delegated := func(outcome string) audit.Event {
		ev := event("", 0, outcome)
		ev.RESTActionNamespace, ev.RESTActionName = "example-system", "example-action"
		return ev
	}
	denied := event("POST", 0, audit.OutcomeDenied)
	denied.DenialReason = audit.DenialReasonEndpointNotAllowed
	return map[string]audit.Event{
		"created": event("POST", 201, audit.OutcomeSuccess), "deleted": event("DELETE", 204, audit.OutcomeSuccess),
		"answered with an error": event("PUT", 409, audit.OutcomeFailure), "no answer": event("PATCH", 0, audit.OutcomeFailure),
		"endpoint not permitted": denied, "through a RESTAction": delegated(audit.OutcomeSuccess), "through a RESTAction, failed": delegated(audit.OutcomeFailure),
	}
}

func TestPopulations_RestDynamicControllersRecordsConform(t *testing.T) {
	want := []audit.Violation{{Key: audit.KeyPreview, Reason: audit.ReasonIncomplete}}
	for name, ev := range rdcEvents() {
		rec := audittest.NewRecorder(t)
		audit.New(rec.Logger(rdcScope), audit.WithWriter(audit.WriterController),
			audit.WithActor("system:serviceaccount:example-system:example", audit.ClassController)).Emit(context.Background(), ev)
		r := rec.Only(t)
		if got := audit.CheckRecord(audit.WriterController, r.EventName(), audittest.Attributes(r)); !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", name, got, want)
		}
	}
}
