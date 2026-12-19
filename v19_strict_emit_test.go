package audit_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/audit/audittest"
	"go.opentelemetry.io/otel/attribute"
	sdklog "go.opentelemetry.io/otel/sdk/log"
)

// H1 (v0.19.0): a strict writer's Emit never writes a value its own Check
// refuses. It omits the value (never strips it), marks the gap, and builds the
// body from the record. Every probe goes through Emit, not through Check on
// a hand-built record.

func emitRecord(t *testing.T, w audit.Writer, ev audit.Event) (sdklog.Record, []attribute.KeyValue) {
	t.Helper()
	rec := audittest.NewRecorder(t)
	var opts []audit.Option
	if w != "" {
		opts = append(opts, audit.WithWriter(w))
	}
	audit.New(rec.Logger("test/audit"), opts...).Emit(emitCtx(t), ev)
	r := rec.Only(t)
	return r, audittest.Attributes(r)
}

func attrOf(attrs []attribute.KeyValue, k string) (attribute.Value, bool) {
	for _, kv := range attrs {
		if string(kv.Key) == k {
			return kv.Value, true
		}
	}
	return attribute.Value{}, false
}

func markersOfRecord(attrs []attribute.KeyValue) []string {
	v, ok := attrOf(attrs, audit.KeyIncomplete)
	if !ok {
		return nil
	}
	return strings.Split(v.AsString(), ",")
}

func TestEmitPAM_StrictNeverWritesAValueItsCheckRefuses(t *testing.T) {
	const secret = "hunter2"
	for name, tc := range map[string]struct {
		mutate func(*audit.Event)
		key    string
		marker string // the marker the gap is named by
	}{
		"a query in the path (an exec command line)": {func(e *audit.Event) {
			e.URLPath = "/api/v1/namespaces/a/pods/p/exec?command=cat&command=/etc/shadow&token=" + secret
		}, audit.KeyURLPath, audit.MarkerRefusedValue},
		"a control character in the path": {func(e *audit.Event) { e.URLPath = "/api/v1/\x1b[31m" }, audit.KeyURLPath, audit.MarkerRefusedValue},
		"a container that is a command":   {func(e *audit.Event) { e.Container = "app; rm -rf /" }, audit.KeyObjectContainer, audit.MarkerRefusedValue},
		"a request id with spaces":        {func(e *audit.Event) { e.RequestID = "bad id with spaces" }, audit.KeyRequestID, audit.MarkerRefusedValue},
		"a grant that is a token":         {func(e *audit.Event) { e.PAM.GrantID = "eyJhbGciOiJSUzI1NiJ9." + secret + ".sig" }, audit.KeyPAMGrantID, audit.MarkerRefusedValue},
		"a capture outside its set":       {func(e *audit.Event) { e.Content.Capture = "bogus" }, audit.KeyContentCapture, audit.MarkerRefusedValue},
		"a negative byte count":           {func(e *audit.Event) { e.Content.Bytes.Stdin = audit.Int64(-5) }, audit.KeyContentBytesStdin, audit.MarkerRefusedValue},
		"a status out of range":           {func(e *audit.Event) { e.StatusCode = 700 }, audit.KeyHTTPStatusCode, audit.MarkerRefusedValue},
		"a verb outside the set":          {func(e *audit.Event) { e.Verb = "exec" }, audit.KeyVerb, "verb"},
		"an outcome outside the set":      {func(e *audit.Event) { e.Outcome = "bogus" }, audit.KeyOutcome, audit.MarkerRefusedValue},
		"a user agent with a control":     {func(e *audit.Event) { e.UserAgent = "ua\x00" + secret }, audit.KeyUserAgent, audit.MarkerRefusedValue},
		"a user name with a control":      {func(e *audit.Event) { e.UserName = "alice\x1b[0m" }, audit.KeyUserName, "actor"},
		"a stream id that is a name":      {func(e *audit.Event) { e.PAM.SessionID = "alice" }, audit.KeyPAMSessionID, "stream_id"},
		"an object key that is a name":    {func(e *audit.Event) { e.Content.ObjectKey = "sessions/2026/12/17/alice.cast" }, audit.KeyContentObjectKey, "content_object_key"},
		"an object key dated February 30": {func(e *audit.Event) {
			e.Content.ObjectKey = "sessions/2026/02/30/00000000-0000-4000-8000-0000000000bb.cast"
		}, audit.KeyContentObjectKey, "content_object_key"},
		"a hash that is not hex": {func(e *audit.Event) { e.Content.SHA256 = "not-a-hash" }, audit.KeyContentSHA256, "content_hash"},
	} {
		t.Run(name, func(t *testing.T) {
			ev := closeEvent()
			tc.mutate(&ev)
			ev.Message = "typed: " + secret
			r, attrs := emitRecord(t, audit.WriterPAM, ev)
			if _, here := attrOf(attrs, tc.key); here {
				t.Errorf("%s was written", tc.key)
			}
			for _, kv := range attrs {
				if strings.Contains(kv.Value.Emit(), secret) || strings.Contains(kv.Value.Emit(), "exec?command") {
					t.Errorf("%s carries the refused value: %q", kv.Key, kv.Value.Emit())
				}
			}
			if !slices.Contains(markersOfRecord(attrs), tc.marker) {
				t.Errorf("the gap is not marked %s: %v", tc.marker, markersOfRecord(attrs))
			}
			// Check never reports a value (bad format, enum or range): only a gap.
			for _, v := range audit.CheckRecord(audit.WriterPAM, r.EventName(), attrs) {
				switch v.Reason {
				case audit.ReasonBadFormat, audit.ReasonBadEnum, audit.ReasonOutOfRange, audit.ReasonInvalidUTF8, audit.ReasonBadType, audit.ReasonEmpty:
					t.Errorf("Emit wrote a value its Check refuses: %v", v)
				}
			}
			if strings.Contains(r.Body().AsString(), secret) {
				t.Errorf("the body carries the secret: %q", r.Body().AsString())
			}
		})
	}
}

// The body is the library's, from the record: Event.Message is never used.
func TestEmitPAM_StrictBodyIsGeneratedFromTheRecord(t *testing.T) {
	ev := requestEvent()
	ev.Message = "typed: hunter2 /etc/shadow"
	r, _ := emitRecord(t, audit.WriterPAM, ev)
	if got, want := r.Body().AsString(), "pam.request request get success 200"; got != want {
		t.Errorf("body %q, want %q", got, want)
	}
	den := deniedEvent()
	den.Message = "x"
	if r, _ := emitRecord(t, audit.WriterPAM, den); r.Body().AsString() != "pam.request request get denied grant_not_active" {
		t.Errorf("a denied record's body: %q", r.Body().AsString())
	}
	// An action the writer does not declare is refused, so the body does not carry it.
	other := requestEvent()
	other.Action = "pam.other: hunter2"
	r, attrs := emitRecord(t, audit.WriterPAM, other)
	if _, here := attrOf(attrs, audit.KeyAction); here || strings.Contains(r.Body().AsString(), "hunter2") {
		t.Errorf("an undeclared action survived: %v / %q", here, r.Body().AsString())
	}
	// A control: a writer that is not strict keeps Event.Message, and its values as given.
	r, attrs = emitRecord(t, audit.WriterRequest, audit.Event{UserName: "alice", Message: "kept", Outcome: audit.OutcomeSuccess, StatusCode: 700,
		URLPath: "/p?q=1", Action: "call", Verb: "get", Namespace: "ns", Version: "v1", Resource: "pods"})
	if r.Body().AsString() != "kept" {
		t.Errorf("the request writer's body: %q", r.Body().AsString())
	}
	if v, _ := attrOf(attrs, audit.KeyURLPath); v.AsString() != "/p?q=1" {
		t.Errorf("the request writer's url.path was changed: %v", v)
	}
	if v, _ := attrOf(attrs, audit.KeyHTTPStatusCode); v.AsInt64() != 700 {
		t.Errorf("the request writer's status was changed: %v", v)
	}
	if audit.StrictEmit(audit.WriterRequest) || !audit.StrictEmit(audit.WriterPAM) {
		t.Error("StrictEmit: only pam is strict")
	}
}

// A valid record is untouched: no marker, nothing omitted.
func TestEmitPAM_StrictLeavesAValidRecordAlone(t *testing.T) {
	for name, ev := range map[string]audit.Event{"request": requestEvent(), "close": closeEvent(), "open": streamEvent(audit.RecordPhaseOpen), "replay": replayEvent(), "denied": deniedEvent()} {
		_, attrs := emitRecord(t, audit.WriterPAM, ev)
		if _, marked := attrOf(attrs, audit.KeyIncomplete); marked {
			t.Errorf("%s: marked %v", name, markersOfRecord(attrs))
		}
	}
}

// A refused value on a key the record may not carry anyway stays a gap named
// by the key's own marker when it has one: no second marker is added.
func TestEmitPAM_StrictUsesTheKeysOwnMarker(t *testing.T) {
	ev := closeEvent()
	ev.Content.ObjectKey = "alice"
	_, attrs := emitRecord(t, audit.WriterPAM, ev)
	if m := markersOfRecord(attrs); !slices.Equal(m, []string{"content_object_key"}) {
		t.Errorf("markers %v, want only content_object_key", m)
	}
	// A refused free-text value that the record does not need is still marked.
	ev = requestEvent()
	ev.UserAgent = "a\x00b"
	_, attrs = emitRecord(t, audit.WriterPAM, ev)
	if m := markersOfRecord(attrs); !slices.Equal(m, []string{audit.MarkerRefusedValue}) {
		t.Errorf("markers %v, want only refused_value", m)
	}
}

// The writer a non-strict Emitter has is exactly as before: byte for byte
// the same record whatever a strict writer does.
func TestEmit_NonStrictWritersAreUnchangedByStrictEmit(t *testing.T) {
	ev := audit.Event{UserName: "alice", Outcome: audit.OutcomeSuccess, Action: "call", Verb: "get", Namespace: "ns", Version: "v1", Resource: "pods",
		ObjectName: "p", StatusCode: 200, URLPath: "/x?y", UserAgent: "ua\x1b", ReceivedTime: time.Unix(1765987200, 0), Message: "m"}
	for _, w := range []audit.Writer{audit.WriterRequest, audit.WriterGateway, audit.WriterAction, audit.WriterController, ""} {
		r, attrs := emitRecord(t, w, ev)
		if r.Body().AsString() != "m" {
			t.Errorf("writer %q: body %q", w, r.Body().AsString())
		}
		for _, k := range []string{audit.KeyURLPath, audit.KeyUserAgent} {
			if _, ok := attrOf(attrs, k); !ok && w != audit.WriterController && w != audit.WriterGateway {
				t.Errorf("writer %q dropped %s", w, k)
			}
		}
		if slices.Contains(markersOfRecord(attrs), audit.MarkerRefusedValue) {
			t.Errorf("writer %q raised refused_value", w)
		}
	}
}
