package audit_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/audit"
	"go.opentelemetry.io/otel/attribute"
)

// HIGH-1 (second review): a strict writer's Emit omits any key Check would
// refuse for any reason but a gap: a key the writer may not write at all, a
// key outside its action's set, a key under a condition that does not hold.
// It never alters a value, and it marks the gap.

func hasKey(attrs []attribute.KeyValue, k string) bool {
	_, ok := attrOf(attrs, k)
	return ok
}

func onlyGaps(t *testing.T, name string, attrs []attribute.KeyValue) {
	t.Helper()
	for _, v := range audit.Check(audit.WriterPAM, attrs) {
		shape := (v.Reason == audit.ReasonUnexpected || v.Reason == audit.ReasonNotForAction) && hasKey(attrs, audit.KeyIncomplete)
		if v.Reason != audit.ReasonMissing && v.Reason != audit.ReasonIncomplete && !shape {
			t.Errorf("%s: Emit wrote a record Check refuses: %s: %s", name, v.Key, v.Reason)
		}
	}
}

func TestEmitPAM_StrictOmitsAKeyThePAMWriterMayNotWrite(t *testing.T) {
	ev := closeEvent()
	ev.RequestURI = "/api/v1/namespaces/a/pods/p/exec?command=cat&command=/etc/shadow&token=SECRET"
	ev.ServerAddress = "evil.example:443"
	ev.ObjectUID, ev.Kind = "u1", "Pod"
	ev.Client.Source = "portal"
	ev.EndUserID = "mallory"
	ev.AffectedUser = "carol"
	ev.ImpersonatedUser = "root"
	ev.CheckResult = "allowed"
	ev.Message = "typed: SECRET"
	r, attrs := emitRecord(t, audit.WriterPAM, ev)
	for _, k := range []string{audit.KeyRequestURI, audit.KeyServerAddress, "krateo.audit.object_ref.uid", "krateo.audit.object_ref.kind",
		"krateo.audit.client.source", "enduser.id", "krateo.audit.affected_user.name", "krateo.audit.impersonated_user.name", "krateo.audit.check_result"} {
		if hasKey(attrs, k) {
			t.Errorf("Emit wrote %s on a pam record", k)
		}
	}
	onlyGaps(t, "close", attrs)
	if !slices.Contains(markersOfRecord(attrs), audit.MarkerRefusedValue) {
		t.Errorf("the refusal is not marked: %v", markersOfRecord(attrs))
	}
	if strings.Contains(r.Body().AsString(), "SECRET") {
		t.Errorf("body %q", r.Body().AsString())
	}
	for _, kv := range attrs {
		if strings.Contains(kv.Value.Emit(), "SECRET") {
			t.Errorf("%s carries the refused value", kv.Key)
		}
	}
}

// The mutant that makes strict emit ignore the per-action closed sets must die.
func TestEmitPAM_StrictHonoursThePerActionSets(t *testing.T) {
	for name, tc := range map[string]struct{ action, phase string }{
		"request with a close phase":  {audit.ActionPAMRequest, audit.RecordPhaseClose},
		"request with an open phase":  {audit.ActionPAMRequest, audit.RecordPhaseOpen},
		"stream with a request phase": {audit.ActionPAMStream, audit.RecordPhaseRequest},
		"replay with an open phase":   {audit.ActionPAMReplay, audit.RecordPhaseOpen},
		"an action pam does not have": {"pam.bogus", audit.RecordPhaseRequest},
		"an action of another writer": {"gateway.mcp", audit.RecordPhaseRequest},
	} {
		ev := requestEvent()
		ev.Action, ev.RecordPhase = tc.action, tc.phase
		_, attrs := emitRecord(t, audit.WriterPAM, ev)
		onlyGaps(t, name, attrs)
		if !slices.Contains(markersOfRecord(attrs), audit.MarkerRefusedValue) && !hasKey(attrs, audit.KeyIncomplete) {
			t.Errorf("%s: the gap is not marked", name)
		}
	}
	ev := requestEvent()
	ev.RecordPhase = audit.RecordPhaseClose
	_, attrs := emitRecord(t, audit.WriterPAM, ev)
	if hasKey(attrs, audit.KeyRecordPhase) {
		t.Error("a request record carries the close phase")
	}
}

// A key under a condition that fails is omitted, whatever the condition.
func TestEmitPAM_StrictOmitsAKeyOutsideItsCondition(t *testing.T) {
	cases := map[string]struct {
		mutate func(*audit.Event)
		gone   string
	}{
		"a status on a denied record":           {func(e *audit.Event) { *e = deniedEvent(); e.StatusCode = 403 }, "http.response.status_code"},
		"a denial reason on a success":          {func(e *audit.Event) { e.DenialReason = audit.DenialReasonGrantNotActive }, "krateo.audit.denial_reason"},
		"a session id on a request":             {func(e *audit.Event) { e.PAM.SessionID = emitStream }, "krateo.audit.pam.session_id"},
		"content on an open record":             {func(e *audit.Event) { *e = streamEvent(audit.RecordPhaseOpen); e.Content.ObjectKey = emitKey }, "krateo.audit.content.object_key"},
		"on_behalf_of on a success":             {func(e *audit.Event) { e.OnBehalfOf = "bob" }, "krateo.audit.on_behalf_of.user.name"},
		"a 404 status on a success":             {func(e *audit.Event) { e.StatusCode = 404 }, "http.response.status_code"},
		"a 200 status on a failure":             {func(e *audit.Event) { e.Outcome = audit.OutcomeFailure; e.TokenAudience = "" }, "http.response.status_code"},
		"the delete verb on a GET":              {func(e *audit.Event) { e.Verb = "delete" }, "krateo.audit.verb"},
		"a path that names another object":      {func(e *audit.Event) { e.URLPath = "/api/v1/namespaces/other/secrets/db" }, "url.path"},
		"an exec path with another subresource": {func(e *audit.Event) { *e = closeEvent(); e.Subresource = "proxy" }, ""},
		"a duration on an open record":          {func(e *audit.Event) { *e = streamEvent(audit.RecordPhaseOpen); d := time.Second; e.Duration = &d }, "krateo.audit.duration_ms"},
	}
	for name, tc := range cases {
		ev := requestEvent()
		tc.mutate(&ev)
		_, attrs := emitRecord(t, audit.WriterPAM, ev)
		onlyGaps(t, name, attrs)
		// The refused key's value is never on the record, altered or not. (Which
		// of two keys that contradict each other is refused is the schema's
		// rule, so only the unambiguous cases name one.)
		if tc.gone != "" && hasKey(attrs, tc.gone) {
			t.Errorf("%s: %s is still on the record", name, tc.gone)
		}
	}
}
