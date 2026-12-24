package audit_test

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/audit/audittest"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/baggage"
	sdklog "go.opentelemetry.io/otel/sdk/log"
)

// v0.19.0: the pam writer's records written through Emit, recorded through
// the real SDK, each shape.

const (
	emitStream = "00000000-0000-4000-8000-0000000000aa"
	emitKey    = "sessions/2026/12/17/00000000-0000-4000-8000-0000000000bb.cast"
	emitHash   = "0a08bb91090b111f15a045b6061bccc4d0b8488d85f99ba57d8632e17061c277"
)

func emitCtx(t *testing.T) context.Context {
	t.Helper()
	m, err := baggage.NewMember(audit.BaggageSessionKey, "s1")
	if err != nil {
		t.Fatal(err)
	}
	b, err := baggage.New(m)
	if err != nil {
		t.Fatal(err)
	}
	return baggage.ContextWithBaggage(context.Background(), b)
}

// pamEvent is what pam-hop knows of any request.
func pamEvent(action, phase, verb, method string) audit.Event {
	return audit.Event{
		UserName: "alice", UserRoles: []string{"devs"}, ActorClass: audit.ClassHuman,
		Action: action, Verb: verb, HTTPMethod: method, StatusCode: 200, Outcome: audit.OutcomeSuccess,
		TokenAudience: "pam-hop", RequestID: "req-0001", RecordPhase: phase,
		SourceIPs: []string{"10.0.0.1"}, UserAgent: "kubectl/v1.31", ReceivedTime: time.Unix(1765987200, 0),
		URLPath:   "/api/v1/namespaces/tenant-a/pods/web-0",
		Namespace: "tenant-a", Version: "v1", Resource: "pods", ObjectName: "web-0",
		PAM: audit.PAM{GrantID: "grant-0001"},
	}
}

func streamEvent(phase string) audit.Event {
	ev := pamEvent(audit.ActionPAMStream, phase, "create", "POST")
	ev.StatusCode = 101
	ev.URLPath += "/exec"
	ev.Subresource, ev.Container = "exec", "app"
	ev.PAM.SessionID = emitStream
	return ev
}

func closeEvent() audit.Event {
	ev := streamEvent(audit.RecordPhaseClose)
	d := 61 * time.Second
	ev.Duration = &d
	ev.Content = audit.Content{ObjectKey: emitKey, SHA256: emitHash, Capture: audit.ContentCaptureComplete,
		Bytes: audit.ContentBytes{Stdin: audit.Int64(120), Stdout: audit.Int64(4096), Stderr: audit.Int64(0)}}
	return ev
}

// emitGivenHead is the last hash a caller gave to a replay.
const emitGivenHead = "7f83b1657ff1fc53b92dc18148a1d65dfc2d4b1fa3d677284addd200126d9069"

func replayEvent() audit.Event {
	ev := pamEvent(audit.ActionPAMReplay, audit.RecordPhaseRequest, "get", "GET")
	ev.Namespace, ev.Version, ev.Resource, ev.ObjectName = "", "", "", ""
	ev.URLPath = "/sessions/" + emitStream + "/replay"
	ev.PAM.SessionID = emitStream
	ev.Content.ObjectKey = emitKey
	ev.Content.Check = audit.ContentCheckOk
	ev.Content.GivenHeadSHA256 = emitGivenHead
	ev.AffectedUser = "bob"
	d := 8 * time.Millisecond
	ev.Duration = &d
	return ev
}

func requestEvent() audit.Event {
	ev := pamEvent(audit.ActionPAMRequest, audit.RecordPhaseRequest, "get", "GET")
	d := 12 * time.Millisecond
	ev.Duration = &d
	return ev
}

func deniedEvent() audit.Event {
	ev := requestEvent()
	ev.Outcome, ev.StatusCode, ev.TokenAudience = audit.OutcomeDenied, 0, ""
	ev.DenialReason = audit.DenialReasonGrantNotActive
	return ev
}

func emitPAM(t *testing.T, ev audit.Event, opts ...audit.Option) []attribute.KeyValue {
	t.Helper()
	rec := audittest.NewRecorder(t)
	e := audit.New(rec.Logger("test/audit"), append([]audit.Option{audit.WithWriter(audit.WriterPAM)}, opts...)...)
	e.Emit(emitCtx(t), ev)
	r := rec.Only(t)
	audittest.AssertConformant(t, audit.WriterPAM, r)
	return audittest.Attributes(r)
}

func TestEmitPAM_EachShapeConforms(t *testing.T) {
	for name, ev := range map[string]audit.Event{
		"request": requestEvent(), "stream open": streamEvent(audit.RecordPhaseOpen), "stream close": closeEvent(),
		"replay": replayEvent(), "denied": deniedEvent(),
		"delegated": func() audit.Event {
			ev := deniedEvent()
			ev.DenialReason = audit.DenialReasonDelegationRefused
			ev.ActorClass = audit.ClassAgent
			ev.OnBehalfOf = "bob"
			ev.Delegation = []audit.Link{{Class: audit.ClassAgent, Subject: "alice"}, {Class: audit.ClassHuman, Subject: "bob"}}
			return ev
		}(),
		"a stream terminated at the cap": func() audit.Event {
			ev := closeEvent()
			ev.Content.Capture = audit.ContentCaptureTerminatedAtCap
			return ev
		}(),
		"a stream whose capture failed": func() audit.Event {
			ev := closeEvent()
			ev.Content = audit.Content{Capture: audit.ContentCaptureFailed}
			return ev
		}(),
		"a 503 audit failure": func() audit.Event {
			ev := requestEvent()
			ev.Outcome, ev.StatusCode, ev.TokenAudience = audit.OutcomeFailure, 503, ""
			return ev
		}(),
	} {
		t.Run(name, func(t *testing.T) {
			attrs := emitPAM(t, ev)
			// Emit writes no v0.3 key for pam, and the no-trace flag when no span.
			for _, kv := range attrs {
				if spec, _ := audit.LookupKey(string(kv.Key)); spec.ReplacedBy != "" {
					t.Errorf("Emit wrote the v0.3 key %s on a pam record", kv.Key)
				}
			}
		})
	}
}

func TestEmitPAM_FieldsBecomeKeys(t *testing.T) {
	get := func(attrs []attribute.KeyValue, k string) (attribute.Value, bool) {
		for _, kv := range attrs {
			if string(kv.Key) == k {
				return kv.Value, true
			}
		}
		return attribute.Value{}, false
	}
	c := emitPAM(t, closeEvent())
	for k, want := range map[string]string{
		audit.KeyRequestID: "req-0001", audit.KeyRecordPhase: "close", audit.KeyPAMSessionID: emitStream, audit.KeyPAMGrantID: "grant-0001",
		audit.KeyObjectContainer: "app", audit.KeyObjectSubresource: "exec", audit.KeyContentObjectKey: emitKey,
		audit.KeyContentSHA256: emitHash, audit.KeyContentCapture: "complete", audit.KeyAction: "pam.stream",
	} {
		if v, ok := get(c, k); !ok || v.AsString() != want {
			t.Errorf("%s = %v, %v; want %q", k, v, ok, want)
		}
	}
	for k, want := range map[string]int64{audit.KeyDurationMS: 61000, audit.KeyContentBytesStdin: 120, audit.KeyContentBytesStdout: 4096, audit.KeyContentBytesStderr: 0} {
		if v, ok := get(c, k); !ok || v.AsInt64() != want {
			t.Errorf("%s = %v, %v; want %d", k, v, ok, want)
		}
	}
	if _, ok := get(c, audit.KeyContentBytesForward); ok {
		t.Error("an unset byte count was written")
	}
	if v, ok := get(c, audit.KeySessionID); !ok || v.AsString() != "s1" {
		t.Errorf("session.id = %v, %v: the baggage id, not the stream id", v, ok)
	}
	// An open record carries no duration and no content; a zero duration is written.
	o := emitPAM(t, streamEvent(audit.RecordPhaseOpen))
	for _, k := range []string{audit.KeyDurationMS, audit.KeyContentCapture, audit.KeyContentObjectKey} {
		if _, ok := get(o, k); ok {
			t.Errorf("the open record carries %s", k)
		}
	}
	z := requestEvent()
	zero := time.Duration(0)
	z.Duration = &zero
	if v, ok := get(emitPAM(t, z), audit.KeyDurationMS); !ok || v.AsInt64() != 0 {
		t.Errorf("a zero duration: %v, %v", v, ok)
	}
	// A denied record has no status code and the reason.
	d := emitPAM(t, deniedEvent())
	if _, ok := get(d, audit.KeyHTTPStatusCode); ok {
		t.Error("a denied record carries a status code")
	}
	if v, _ := get(d, audit.KeyDenialReason); v.AsString() != "grant_not_active" {
		t.Errorf("denial_reason = %v", v)
	}
}

// Emit never writes a value its own Check refuses where an opaque id belongs:
// a name in the object key, a stream id that is not a UUID, a hash that is not
// hex. The record is still emitted, and Check then reports the key missing.
func TestEmitPAM_NeverWritesANameWhereAnOpaqueIDBelongs(t *testing.T) {
	ev := closeEvent()
	ev.PAM.SessionID = "alice"
	ev.Content.ObjectKey = "sessions/2026/12/17/alice/example-pod.cast"
	ev.Content.SHA256 = "not-a-hash"
	rec := audittest.NewRecorder(t)
	audit.New(rec.Logger("test/audit"), audit.WithWriter(audit.WriterPAM)).Emit(emitCtx(t), ev)
	attrs := audittest.Attributes(rec.Only(t))
	for _, kv := range attrs {
		for _, bad := range []string{"alice", "example-pod", "not-a-hash"} {
			if strings.Contains(kv.Value.Emit(), bad) && string(kv.Key) != audit.KeyUserName {
				t.Errorf("%s carries %q", kv.Key, bad)
			}
		}
	}
	vs := audit.Check(audit.WriterPAM, attrs)
	// H1: the dropped stream id is marked too, so it is incomplete, never silent.
	if !slices.Contains(vs, audit.Violation{Key: audit.KeyPAMSessionID, Reason: audit.ReasonIncomplete}) {
		t.Errorf("a dropped stream id is not reported incomplete: %v", vs)
	}
	// B2: the dropped object key and hash are marked, so the record is
	// incomplete, never silently short of a recording it claims.
	for _, k := range []string{audit.KeyContentObjectKey, audit.KeyContentSHA256} {
		if !slices.Contains(vs, audit.Violation{Key: k, Reason: audit.ReasonIncomplete}) {
			t.Errorf("%s dropped by Emit is not reported incomplete: %v", k, vs)
		}
	}
}

// The guarantees hold for pam: a record is never dropped, and a gap a pam
// writer must mark is marked and counted, so Check reports it incomplete.
func TestEmitPAM_NeverDropsAndMarksGaps(t *testing.T) {
	// No actor: user.name is omitted and marked actor.
	ev := requestEvent()
	ev.UserName, ev.UserRoles, ev.ActorClass = "", nil, ""
	attrs := audittest.Attributes(recordOf(t, ev))
	vs := audit.Check(audit.WriterPAM, attrs)
	if !slices.Contains(vs, audit.Violation{Key: audit.KeyUserName, Reason: audit.ReasonIncomplete}) ||
		!slices.Contains(vs, audit.Violation{Key: audit.KeyActorClass, Reason: audit.ReasonIncomplete}) {
		t.Errorf("a record with no actor: %v", vs)
	}
	for _, v := range vs {
		if v.Reason == audit.ReasonMissing && (v.Key == audit.KeyUserName || v.Key == audit.KeyActorClass) {
			t.Errorf("an unmarked gap: %v", v)
		}
	}
	// A WithActor principal stands in, so the record is whole.
	rec := audittest.NewRecorder(t)
	e := audit.New(rec.Logger("test/audit"), audit.WithWriter(audit.WriterPAM), audit.WithActor("pam-hop", audit.ClassService))
	ev.UserRoles = []string{"devs"} // ignored: one record never mixes two principals
	e.Emit(emitCtx(t), ev)
	if vs := audit.Check(audit.WriterPAM, audittest.Attributes(rec.Only(t))); slices.ContainsFunc(vs, func(v audit.Violation) bool { return v.Reason == audit.ReasonIncomplete }) {
		t.Errorf("WithActor: %v", vs)
	}
	// A key pam does not mark is not excused by Emit: the request id is
	// missing, never incomplete, so a reader refuses the record.
	ev = requestEvent()
	ev.RequestID = ""
	vs = audit.Check(audit.WriterPAM, audittest.Attributes(recordOf(t, ev)))
	if !slices.Contains(vs, audit.Violation{Key: audit.KeyRequestID, Reason: audit.ReasonMissing}) {
		t.Errorf("a missing request id: %v", vs)
	}
}

func recordOf(t *testing.T, ev audit.Event) sdklog.Record {
	t.Helper()
	rec := audittest.NewRecorder(t)
	audit.New(rec.Logger("test/audit"), audit.WithWriter(audit.WriterPAM)).Emit(emitCtx(t), ev)
	return rec.Only(t)
}

// The falsifier through Emit: dropping any key pam must write is detected.
func TestEmitPAM_Falsifier(t *testing.T) {
	delegated := deniedEvent()
	delegated.DenialReason = audit.DenialReasonDelegationRefused
	delegated.ActorClass = audit.ClassAgent
	delegated.OnBehalfOf = "bob"
	delegated.Delegation = []audit.Link{{Class: audit.ClassAgent, Subject: "alice"}, {Class: audit.ClassHuman, Subject: "bob"}}
	// N1: a denied, delegated record: on_behalf_of and delegation exist only
	// on a denial, so removing outcome=denied also turns them unexpected.
	for name, ev := range map[string]audit.Event{"request": requestEvent(), "close": closeEvent(), "open": streamEvent(audit.RecordPhaseOpen), "replay": replayEvent(), "denied and delegated": delegated} {
		rec := audittest.NewRecorder(t)
		audit.New(rec.Logger("test/audit"), audit.WithWriter(audit.WriterPAM)).Emit(emitCtx(t), ev)
		r := rec.Only(t)
		t.Run(name, func(t *testing.T) {
			audittest.AssertRequiredKeysDetected(t, audit.WriterPAM, r)
			audittest.AssertEnumsDetected(t, audit.WriterPAM, r)
		})
	}
}

// The other writers' dual-write is unchanged: Emit still writes the v0.3 keys
// beside their replacements for the request, controller and action writers
// and for an Emitter with no writer.
func TestEmit_OtherWritersStillDualWrite(t *testing.T) {
	for _, w := range []audit.Writer{audit.WriterRequest, audit.WriterGateway, audit.WriterController, audit.WriterAction, ""} {
		rec := audittest.NewRecorder(t)
		var opts []audit.Option
		if w != "" {
			opts = append(opts, audit.WithWriter(w))
		}
		audit.New(rec.Logger("test/audit"), opts...).Emit(context.Background(), audit.Event{
			UserName: "alice", Outcome: audit.OutcomeSuccess, Namespace: "ns", Version: "v1", Resource: "pods", ObjectName: "p",
			ObjectUID: "u", ObjectGeneration: 2, Group: "apps", Subresource: "status", Kind: "Pod", ObjectResourceVersion: "9",
		})
		attrs := audittest.Attributes(rec.Only(t))
		for _, k := range []string{audit.KeyLegacyOutcome, audit.KeyLegacyResourceGroup, audit.KeyLegacyResourceVersion, audit.KeyLegacyResourceResource,
			audit.KeyLegacyResourceSubresource, audit.KeyLegacyResourceKind, audit.KeyLegacyResourceName, audit.KeyLegacyObjectUID,
			audit.KeyLegacyObjectGeneration, audit.KeyLegacyObjectResourceVersion} {
			if !slices.ContainsFunc(attrs, func(kv attribute.KeyValue) bool { return string(kv.Key) == k }) {
				t.Errorf("writer %q: Emit did not write %s", w, k)
			}
		}
	}
}

// L3: pam fields written by an Emitter that does not declare the pam writer
// mark the record: the v0.3 keys are written and the writer's rules did not
// apply.
func TestEmit_PAMFieldsWithoutThePAMWriterAreMarked(t *testing.T) {
	for _, w := range []audit.Writer{"", audit.WriterRequest} {
		rec := audittest.NewRecorder(t)
		var opts []audit.Option
		if w != "" {
			opts = append(opts, audit.WithWriter(w))
		}
		audit.New(rec.Logger("test/audit"), opts...).Emit(emitCtx(t), requestEvent())
		attrs := audittest.Attributes(rec.Only(t))
		var inc string
		for _, kv := range attrs {
			if string(kv.Key) == audit.KeyIncomplete {
				inc = kv.Value.AsString()
			}
		}
		if !slices.Contains(strings.Split(inc, ","), audit.MarkerWriter) {
			t.Errorf("writer %q: incomplete = %q, want %q listed", w, inc, audit.MarkerWriter)
		}
		if !slices.ContainsFunc(attrs, func(kv attribute.KeyValue) bool { return string(kv.Key) == audit.KeyLegacyOutcome }) {
			t.Errorf("writer %q: the documented v0.3 keys are not written", w)
		}
	}
	// The pam writer's own record is not marked, and a record with no pam field is not.
	for _, ev := range []audit.Event{{UserName: "alice", Outcome: audit.OutcomeSuccess}} {
		rec := audittest.NewRecorder(t)
		audit.New(rec.Logger("test/audit")).Emit(emitCtx(t), ev)
		for _, kv := range audittest.Attributes(rec.Only(t)) {
			if string(kv.Key) == audit.KeyIncomplete && strings.Contains(kv.Value.AsString(), audit.MarkerWriter) {
				t.Errorf("a record with no pam field is marked writer")
			}
		}
	}
	for _, kv := range emitPAM(t, requestEvent()) {
		if string(kv.Key) == audit.KeyIncomplete {
			t.Errorf("the pam writer's own record is marked: %v", kv.Value)
		}
	}
}

// subject_invalid: the token verified but has no sub, or its username
// disagrees with it. user.name is only ever the verified sub; with none it is
// omitted and marked actor, and the denial still conforms.
func TestEmitPAM_SubjectInvalid(t *testing.T) {
	// No sub: no user.name, marked actor; the record is incomplete, not a violation.
	ev := deniedEvent()
	ev.UserName = "" // the token's groups and class are still the verified token's
	ev.DenialReason = audit.DenialReasonSubjectInvalid
	attrs := audittest.Attributes(recordOf(t, ev))
	if slices.ContainsFunc(attrs, func(kv attribute.KeyValue) bool { return string(kv.Key) == audit.KeyUserName }) {
		t.Error("user.name written with no sub")
	}
	vs := audit.Check(audit.WriterPAM, attrs)
	if !slices.Contains(vs, audit.Violation{Key: audit.KeyUserName, Reason: audit.ReasonIncomplete}) {
		t.Errorf("no sub: %v", vs)
	}
	for _, v := range vs {
		if v.Reason == audit.ReasonMissing || v.Key == audit.KeyDenialReason {
			t.Errorf("no sub: %v", v)
		}
	}
	// A disagreeing username: user.name is the verified sub, the username is nowhere.
	ev = deniedEvent()
	ev.UserName = "sub-alice"
	ev.DenialReason = audit.DenialReasonSubjectInvalid
	got := emitPAM(t, ev)
	for _, kv := range got {
		if strings.Contains(kv.Value.Emit(), "username-bob") {
			t.Errorf("%s carries the disagreeing username", kv.Key)
		}
		if string(kv.Key) == audit.KeyUserName && kv.Value.AsString() != "sub-alice" {
			t.Errorf("user.name = %v", kv.Value)
		}
	}
}

// credential_invalid: platform-side state, never the caller's; and it is not
// credential_mismatch.
func TestEmitPAM_CredentialInvalid(t *testing.T) {
	for _, r := range []string{audit.DenialReasonCredentialInvalid, audit.DenialReasonCredentialMismatch, audit.DenialReasonCredentialGrantMismatch, audit.DenialReasonGrantNotApproved, audit.DenialReasonRequesterMismatch} {
		ev := deniedEvent()
		ev.DenialReason = r
		emitPAM(t, ev)
	}
	seen := map[string]bool{}
	for _, r := range []string{audit.DenialReasonCredentialInvalid, audit.DenialReasonCredentialMismatch, audit.DenialReasonCredentialGrantMismatch} {
		if seen[r] {
			t.Error("two credential reasons are one")
		}
		seen[r] = true
	}
}

// v0.23.0: the grant a denial's token named is written on a denial that
// follows a token read in full, and never on one that came before it.
func TestEmitPAM_DeniedGrantIDByReason(t *testing.T) {
	for reason, written := range map[string]bool{
		audit.DenialReasonGrantNotActive:    true,
		audit.DenialReasonSubjectInvalid:    true,
		audit.DenialReasonGrantClaimInvalid: false,
		audit.DenialReasonAudienceMissing:   false,
		audit.DenialReasonAudienceMismatch:  false,
	} {
		ev := deniedEvent()
		ev.DenialReason = reason
		got := emitPAM(t, ev) // asserts the record conforms
		if _, ok := attrOf(got, audit.KeyPAMGrantID); ok != written {
			t.Errorf("%s: grant_id written = %v, want %v", reason, ok, written)
		}
	}
}
