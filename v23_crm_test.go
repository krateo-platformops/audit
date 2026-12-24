package audit

import (
	"slices"
	"strings"
	"testing"

	"go.opentelemetry.io/otel/attribute"
)

// v0.23.0: krateo.audit.crm.provider, the CRM system a CRM action talked to.

var crmTestActions = []string{ActionCRMRequestCopy, ActionCRMOutcomeUpdate, ActionCRMNewsletterSubscribe, ActionAccessRequestCRMCleanup} // v0.34.0 adds the newsletter action

func TestProviderToken_Format(t *testing.T) {
	for _, tc := range []struct {
		v    string
		want bool
	}{
		{"hubspot", true}, {"a", true}, {"salesforce-sandbox", true}, {"crm2", true}, {"a-", true},
		{strings.Repeat("a", 63), true},
		{strings.Repeat("a", 64), false}, {"HubSpot", false}, {"HUBSPOT", false}, {"hub spot", false}, {"", false},
		{"2crm", false}, {"-crm", false}, {"hub_spot", false}, {"hub.spot", false}, {"hubspot\n", false}, {" hubspot", false},
		{"hubspöt", false}, {"a@b.com", false},
	} {
		if got := ValidProviderToken(tc.v); got != tc.want {
			t.Errorf("ValidProviderToken(%q) = %v, want %v", tc.v, got, tc.want)
		}
	}
}

func TestCheck_CRMProvider(t *testing.T) {
	if KeyCRMProvider != "krateo.audit.crm.provider" {
		t.Fatalf("KeyCRMProvider = %q", KeyCRMProvider)
	}
	rec := func(action, v string) []attribute.KeyValue {
		return with(baseRecord(WriterController), attribute.String(KeyAction, action), attribute.String(KeyCRMProvider, v))
	}
	for _, a := range crmTestActions {
		if got := Check(WriterController, rec(a, "hubspot")); len(got) != 0 {
			t.Errorf("%s: %v", a, got)
		}
		if got := Check(WriterController, with(baseRecord(WriterController), attribute.String(KeyAction, a))); len(got) != 0 {
			t.Errorf("%s with no provider (optional): %v", a, got)
		}
		for _, v := range []string{"HubSpot", "hub spot", "2crm", strings.Repeat("a", 64)} {
			if got := Check(WriterController, rec(a, v)); !has(got, Violation{Key: KeyCRMProvider, Reason: ReasonBadFormat}) {
				t.Errorf("%s provider %q: %v", a, v, got)
			}
		}
		if got := Check(WriterController, rec(a, "")); !has(got, Violation{Key: KeyCRMProvider, Reason: ReasonEmpty}) {
			t.Errorf("%s empty provider: %v", a, got)
		}
	}
	if got := Check(WriterController, rec("call", "hubspot")); !has(got, Violation{Key: KeyCRMProvider, Reason: ReasonUnexpected}) {
		t.Errorf("any other action: %v", got)
	}
	for _, w := range []Writer{WriterRequest, WriterAction, WriterGateway} {
		got := Check(w, with(baseRecord(w), attribute.String(KeyAction, ActionCRMRequestCopy), attribute.String(KeyCRMProvider, "hubspot")))
		if !has(got, Violation{Key: KeyCRMProvider, Reason: ReasonNotForWriter}) {
			t.Errorf("%s: %v", w, got)
		}
	}
	if k, ok := LookupKey(KeyCRMProvider); !ok || k.Identity || k.OnlyWhen != CondCRMAction || k.Format != FormatProviderToken {
		t.Errorf("LookupKey: %+v %v", k, ok)
	}
	if !slices.Equal(CRMActions(), crmTestActions) {
		t.Errorf("CRMActions() = %v", CRMActions())
	}
}

func TestCRMAction_Condition(t *testing.T) {
	for action, want := range map[string]bool{
		"crm.request_copy": true, "crm.outcome_update": true, "accessrequest.crm_cleanup": true,
		"crm": false, "crm.request": false, "call": false, "": false,
	} {
		if got := Holds(CondCRMAction, []attribute.KeyValue{attribute.String(KeyAction, action)}); got != want {
			t.Errorf("crm_action on %q = %v, want %v", action, got, want)
		}
	}
}

func TestMarkerCRMProviderIsControllerOnly(t *testing.T) {
	for _, w := range Writers() {
		if got := MarkerAllowed("crm_provider", w); got != (w == WriterController) {
			t.Errorf("MarkerAllowed(crm_provider, %s) = %v", w, got)
		}
	}
}

// Emit: a valid token round-trips, an invalid one is omitted and marked, an
// empty one is omitted and not marked, and the key is purely additive.
func TestEmit_CRMProvider(t *testing.T) {
	for _, a := range crmTestActions {
		e, rec := newEmitter(t)
		e.Emit(spanCtx(t), Event{Action: a, AffectedUser: "example-user", CRMProvider: "hubspot"})
		got := attrs(only(t, rec))
		if got[KeyCRMProvider].AsString() != "hubspot" || strings.Contains(got[KeyIncomplete].AsString(), "crm_provider") {
			t.Errorf("%s: %v", a, got)
		}
		var kvs []attribute.KeyValue
		for k, v := range got {
			kvs = append(kvs, attribute.KeyValue{Key: attribute.Key(k), Value: v})
		}
		if v := Check(WriterController, kvs); slices.Contains(v, Violation{Key: KeyCRMProvider, Reason: ReasonUnexpected}) || slices.Contains(v, Violation{Key: KeyCRMProvider, Reason: ReasonBadFormat}) {
			t.Errorf("%s: %v", a, v)
		}
		for _, bad := range []string{"HubSpot", "hub spot", "2crm", strings.Repeat("a", 64), "a@b.com"} {
			e, rec := newEmitter(t)
			e.Emit(spanCtx(t), Event{Action: a, AffectedUser: "example-user", CRMProvider: bad})
			got := attrs(only(t, rec))
			if _, ok := got[KeyCRMProvider]; ok {
				t.Errorf("%s provider %q written", a, bad)
			}
			if !strings.Contains(got[KeyIncomplete].AsString(), "crm_provider") {
				t.Errorf("%s provider %q: incomplete = %q", a, bad, got[KeyIncomplete].AsString())
			}
		}
		e, rec = newEmitter(t)
		e.Emit(spanCtx(t), Event{Action: a, AffectedUser: "example-user"})
		got = attrs(only(t, rec))
		if _, ok := got[KeyCRMProvider]; ok || strings.Contains(got[KeyIncomplete].AsString(), "crm_provider") {
			t.Errorf("%s with no provider: %v", a, got)
		}
	}
}
