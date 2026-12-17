package audit

import (
	"slices"
	"strings"
	"testing"

	"go.opentelemetry.io/otel/attribute"
)

// v0.18.0: the pam writer, the privileged-access proxy in front of the
// Kubernetes API. One record per request; a watch or a stream (exec, attach,
// port-forward) gets an open record and a close record that share
// krateo.audit.request_id. A recording's bytes are never in a record.

const (
	pamHash = "0a08bb91090b111f15a045b6061bccc4d0b8488d85f99ba57d8632e17061c277"
	pamKey  = "sessions/2026/12/17/00000000-0000-4000-8000-0000000000bb.cast"
)

// pamBase holds the keys every pam record carries, whatever its action.
func pamBase(action, phase, verb, method string) []attribute.KeyValue {
	return []attribute.KeyValue{
		attribute.String(KeyEventName, "audit"),
		attribute.String(KeySchemaVersion, "1"),
		attribute.String(KeyUserName, "alice"),
		attribute.StringSlice(KeyUserRoles, []string{"devs"}),
		attribute.String(KeyActorClass, "human"),
		attribute.String(KeyAction, action),
		attribute.String(KeyVerb, verb),
		attribute.String(KeyHTTPMethod, method),
		attribute.String(KeyOutcome, OutcomeSuccess),
		attribute.Int(KeyHTTPStatusCode, 200),
		attribute.String(KeyTokenAudience, "pam-hop"),
		attribute.String(KeyRequestID, "req-0001"),
		attribute.String(KeyRecordPhase, phase),
		attribute.StringSlice(KeySourceIPs, []string{"10.0.0.1"}),
		attribute.String(KeyUserAgent, "kubectl/v1.31"),
		attribute.Int64(KeyRequestReceivedTime, 1765987200000000000),
		attribute.String(KeySessionID, "s1"),
	}
}

// pamRequestRecord is a pam.request: a get of a pod in a namespace.
func pamRequestRecord() []attribute.KeyValue {
	return append(pamBase(ActionPAMRequest, RecordPhaseRequest, "get", "GET"),
		attribute.String(KeyURLPath, "/api/v1/namespaces/tenant-a/pods/web-0"),
		attribute.String(KeyNamespace, "tenant-a"),
		attribute.String(KeyObjectAPIVersion, "v1"),
		attribute.String(KeyObjectResource, "pods"),
		attribute.String(KeyObjectName, "web-0"),
		attribute.Int64(KeyDurationMS, 12),
	)
}

// pamStreamOpen is the open record of an exec stream.
func pamStreamOpen() []attribute.KeyValue {
	return append(without(pamBase(ActionPAMStream, RecordPhaseOpen, "create", "POST"), KeyHTTPStatusCode),
		attribute.Int(KeyHTTPStatusCode, 101),
		attribute.String(KeyURLPath, "/api/v1/namespaces/tenant-a/pods/web-0/exec"),
		attribute.String(KeyNamespace, "tenant-a"),
		attribute.String(KeyObjectAPIVersion, "v1"),
		attribute.String(KeyObjectResource, "pods"),
		attribute.String(KeyObjectSubresource, "exec"),
		attribute.String(KeyObjectName, "web-0"),
		attribute.String(KeyObjectContainer, "app"),
		attribute.String(KeyPAMSessionID, "stream-0001"),
		attribute.String(KeyPAMGrantID, "grant-0001"),
	)
}

// pamStreamClose is the close record of that stream.
func pamStreamClose() []attribute.KeyValue {
	return append(without(pamStreamOpen(), KeyRecordPhase),
		attribute.String(KeyRecordPhase, RecordPhaseClose),
		attribute.Int64(KeyDurationMS, 61000),
		attribute.String(KeyContentObjectKey, pamKey),
		attribute.String(KeyContentSHA256, pamHash),
		attribute.Int64(KeyContentBytesStdin, 120),
		attribute.Int64(KeyContentBytesStdout, 4096),
		attribute.Int64(KeyContentBytesStderr, 0),
		attribute.String(KeyContentCapture, ContentCaptureComplete),
	)
}

// pamReplayRecord is a fetch of that recording: a non-resource path.
func pamReplayRecord() []attribute.KeyValue {
	return append(pamBase(ActionPAMReplay, RecordPhaseRequest, "get", "GET"),
		attribute.String(KeyURLPath, "/sessions/stream-0001/replay"),
		attribute.String(KeyPAMSessionID, "stream-0001"),
		attribute.String(KeyContentObjectKey, pamKey),
		attribute.Int64(KeyDurationMS, 8),
	)
}

// pamDelegated is a pam.request whose token was delegated.
func pamDelegated() []attribute.KeyValue {
	return with(pamRequestRecord(),
		attribute.String(KeyActorClass, "agent"),
		attribute.String(KeyOnBehalfOf, "bob"),
		attribute.StringSlice(KeyDelegation, []string{"agent:alice", "human:bob"}),
	)
}

// pamDenied is a pam.request the proxy refused: no status code from an
// authority, no token audience (only an issued token's is written).
func pamDenied() []attribute.KeyValue {
	return with(without(pamRequestRecord(), KeyHTTPStatusCode, KeyTokenAudience),
		attribute.String(KeyOutcome, OutcomeDenied),
		attribute.String(KeyDenialReason, DenialReasonStepUpRequired),
	)
}

func TestPAM_WriterAndActions(t *testing.T) {
	if WriterPAM != "pam" {
		t.Errorf("WriterPAM = %q", WriterPAM)
	}
	if !slices.Contains(Writers(), WriterPAM) {
		t.Errorf("Writers() lacks pam: %v", Writers())
	}
	for c, v := range map[string]string{ActionPAMRequest: "pam.request", ActionPAMStream: "pam.stream", ActionPAMReplay: "pam.replay",
		RecordPhaseRequest: "request", RecordPhaseOpen: "open", RecordPhaseClose: "close",
		ContentCaptureComplete: "complete", ContentCaptureTerminatedAtCap: "terminated_at_cap", ContentCaptureFailed: "failed"} {
		if c != v {
			t.Errorf("constant %q, want %q", c, v)
		}
	}
	// The action set krateo.audit.record_phase declares is the literals' set,
	// and the phases are per action.
	cc, _ := LookupKey(KeyContentCapture)
	if !slices.Equal(cc.Values, []string{ContentCaptureComplete, ContentCaptureTerminatedAtCap, ContentCaptureFailed}) {
		t.Errorf("capture values %v", cc.Values)
	}
	d, _ := LookupKey(KeyRecordPhase)
	sets := d.Writers[WriterPAM].ActionValues
	want := map[string][]string{ActionPAMRequest: {"request"}, ActionPAMStream: {"open", "close"}, ActionPAMReplay: {"request"}}
	if len(sets) != len(want) {
		t.Fatalf("record_phase sets %v", sets)
	}
	for a, vs := range want {
		if !slices.Equal(sets[a], vs) {
			t.Errorf("record_phase on %s = %v, want %v", a, sets[a], vs)
		}
	}
}

func TestPAM_ConformantRecords(t *testing.T) {
	for name, rec := range map[string][]attribute.KeyValue{
		"request":      pamRequestRecord(),
		"stream open":  pamStreamOpen(),
		"stream close": pamStreamClose(),
		"replay":       pamReplayRecord(),
		"delegated":    pamDelegated(),
		"denied":       pamDenied(),
		"a stream close that failed to store": with(without(pamStreamClose(), KeyContentObjectKey, KeyContentSHA256),
			attribute.String(KeyContentCapture, ContentCaptureFailed)),
		"a stream terminated at the cap": with(pamStreamClose(), attribute.String(KeyContentCapture, ContentCaptureTerminatedAtCap)),
		"a port-forward close": with(without(pamStreamClose(), KeyContentBytesStdin, KeyContentBytesStdout, KeyContentBytesStderr, KeyObjectContainer, KeyObjectSubresource),
			attribute.String(KeyObjectSubresource, "portforward"), attribute.Int64(KeyContentBytesForward, 2048)),
		"a cluster-scoped request":       without(pamRequestRecord(), KeyNamespace, KeyObjectName),
		"a non-resource request":         without(pamRequestRecord(), KeyNamespace, KeyObjectAPIVersion, KeyObjectResource, KeyObjectName),
		"no user agent, no baggage":      without(pamRequestRecord(), KeyUserAgent, KeySessionID),
		"no trace context":               with(pamRequestRecord(), attribute.Bool(KeyNoTraceContext, true)),
		"a group resource":               with(pamRequestRecord(), attribute.String(KeyObjectAPIGroup, "apps")),
		"a method semconv does not name": with(pamRequestRecord(), attribute.String(KeyHTTPMethod, "_OTHER"), attribute.String(KeyHTTPMethodOriginal, "purge")),
	} {
		if vs := Check(WriterPAM, rec); len(vs) > 0 {
			t.Errorf("%s: %v", name, vs)
		}
	}
	// The same keys are not for any other writer.
	for _, w := range []Writer{WriterRequest, WriterGateway, WriterAction, WriterController} {
		for _, k := range []string{KeyRequestID, KeyRecordPhase, KeyDurationMS, KeyPAMSessionID, KeyPAMGrantID, KeyObjectContainer,
			KeyContentObjectKey, KeyContentSHA256, KeyContentBytesStdin, KeyContentBytesStdout, KeyContentBytesStderr, KeyContentBytesForward, KeyContentCapture} {
			if r := Check(w, []attribute.KeyValue{attribute.String(k, "x")}); !slices.Contains(r, Violation{Key: k, Reason: ReasonNotForWriter}) {
				t.Errorf("%s: %s is not reported not-for-writer: %v", w, k, r)
			}
		}
	}
}

// The falsifier: Check fails on a pam record that lacks a key it must write,
// and on one that carries a key off the schema.
func TestPAM_FalsifierDetectsMissingAndOffSchemaKeys(t *testing.T) {
	for name, rec := range map[string][]attribute.KeyValue{
		"request": pamRequestRecord(), "stream open": pamStreamOpen(), "stream close": pamStreamClose(), "replay": pamReplayRecord(),
	} {
		req := RequiredKeys(WriterPAM, rec)
		if len(req) < 13 {
			t.Errorf("%s: only %d required keys: %v", name, len(req), req)
		}
		for _, k := range req {
			got := Check(WriterPAM, without(rec, k))
			// A markable key dropped with no marker is missing: a gap nobody named.
			if !slices.Contains(got, Violation{Key: k, Reason: ReasonMissing}) {
				t.Errorf("%s: dropping %s is not reported missing: %v", name, k, got)
			}
		}
		if got := Check(WriterPAM, with(rec, attribute.String("pam.invented", "x"))); !slices.Contains(got, Violation{Key: "pam.invented", Reason: ReasonNotInSchema}) {
			t.Errorf("%s: an off-schema key is not reported: %v", name, got)
		}
	}
	// The keys the close, the replay and a delegation need are required there.
	for _, tc := range []struct {
		name string
		rec  []attribute.KeyValue
		keys []string
	}{
		{"close", pamStreamClose(), []string{KeyPAMSessionID, KeyDurationMS, KeyContentCapture}},
		{"open", pamStreamOpen(), []string{KeyPAMSessionID}},
		{"replay", pamReplayRecord(), []string{KeyPAMSessionID, KeyDurationMS}},
		{"request", pamRequestRecord(), []string{KeyDurationMS, KeyObjectResource, KeyObjectAPIVersion, KeyTokenAudience}},
	} {
		for _, k := range tc.keys {
			if got := Check(WriterPAM, without(tc.rec, k)); !slices.Contains(got, Violation{Key: k, Reason: ReasonMissing}) {
				t.Errorf("%s: dropping %s is not reported missing: %v", tc.name, k, got)
			}
		}
	}
	// A delegation is required beside its subject, as for the request writer.
	if got := Check(WriterPAM, without(pamDelegated(), KeyDelegation)); !slices.Contains(got, Violation{Key: KeyDelegation, Reason: ReasonMissing}) {
		t.Errorf("delegation: %v", got)
	}
	if got := Check(WriterPAM, without(pamDelegated(), KeyOnBehalfOf)); !slices.Contains(got, Violation{Key: KeyOnBehalfOf, Reason: ReasonMissing}) {
		t.Errorf("a delegated record without its subject: %v", got)
	}
}

func TestPAM_ContentIsOnlyOnAClosedStreamOrAReplay(t *testing.T) {
	un := func(k string) Violation { return Violation{Key: k, Reason: ReasonUnexpected} }
	content := []attribute.KeyValue{
		attribute.String(KeyContentSHA256, pamHash),
		attribute.Int64(KeyContentBytesStdin, 1), attribute.Int64(KeyContentBytesStdout, 1),
		attribute.Int64(KeyContentBytesStderr, 1), attribute.Int64(KeyContentBytesForward, 1),
		attribute.String(KeyContentCapture, ContentCaptureComplete),
		attribute.String(KeyContentObjectKey, pamKey),
	}
	for _, tc := range []struct {
		name string
		rec  []attribute.KeyValue
		bad  []string // the content keys reported unexpected
	}{
		{"an open record", with(pamStreamOpen(), content...), []string{KeyContentSHA256, KeyContentBytesStdin, KeyContentBytesStdout, KeyContentBytesStderr, KeyContentBytesForward, KeyContentCapture, KeyContentObjectKey}},
		{"a pam.request", with(pamRequestRecord(), content...), []string{KeyContentSHA256, KeyContentBytesStdin, KeyContentBytesStdout, KeyContentBytesStderr, KeyContentBytesForward, KeyContentCapture, KeyContentObjectKey}},
		// A replay names its recording and nothing of the capture.
		{"a replay", with(pamReplayRecord(), content...), []string{KeyContentSHA256, KeyContentBytesStdin, KeyContentBytesStdout, KeyContentBytesStderr, KeyContentBytesForward, KeyContentCapture}},
		{"a close", with(pamStreamClose(), content...), nil},
	} {
		got := Check(WriterPAM, tc.rec)
		for _, k := range tc.bad {
			if !slices.Contains(got, un(k)) {
				t.Errorf("%s: %s is not reported unexpected: %v", tc.name, k, got)
			}
		}
		for _, v := range got {
			if v.Reason == ReasonUnexpected && !slices.Contains(tc.bad, v.Key) {
				t.Errorf("%s: %s reported unexpected: %v", tc.name, v.Key, got)
			}
		}
	}
	// duration_ms is refused on the open record, and the stream id on a plain request.
	if got := Check(WriterPAM, with(pamStreamOpen(), attribute.Int64(KeyDurationMS, 1))); !slices.Contains(got, un(KeyDurationMS)) {
		t.Errorf("duration on an open record: %v", got)
	}
	if got := Check(WriterPAM, with(pamRequestRecord(), attribute.String(KeyPAMSessionID, "stream-0001"))); !slices.Contains(got, un(KeyPAMSessionID)) {
		t.Errorf("pam.session_id on a pam.request: %v", got)
	}
	// The grant is on any pam record the identity came from one for.
	if got := Check(WriterPAM, with(pamRequestRecord(), attribute.String(KeyPAMGrantID, "grant-0001"))); len(got) > 0 {
		t.Errorf("grant on a request: %v", got)
	}
}

func TestPAM_ValuesAndBoundsAreChecked(t *testing.T) {
	for _, tc := range []struct {
		name string
		rec  []attribute.KeyValue
		want Violation
	}{
		{"a negative duration", with(pamRequestRecord(), attribute.Int64(KeyDurationMS, -1)), Violation{KeyDurationMS, ReasonOutOfRange}},
		{"negative stdin", with(pamStreamClose(), attribute.Int64(KeyContentBytesStdin, -1)), Violation{KeyContentBytesStdin, ReasonOutOfRange}},
		{"negative stdout", with(pamStreamClose(), attribute.Int64(KeyContentBytesStdout, -5)), Violation{KeyContentBytesStdout, ReasonOutOfRange}},
		{"negative stderr", with(pamStreamClose(), attribute.Int64(KeyContentBytesStderr, -1)), Violation{KeyContentBytesStderr, ReasonOutOfRange}},
		{"negative forward", with(pamStreamClose(), attribute.Int64(KeyContentBytesForward, -1)), Violation{KeyContentBytesForward, ReasonOutOfRange}},
		{"a bad capture", with(pamStreamClose(), attribute.String(KeyContentCapture, "truncated")), Violation{KeyContentCapture, ReasonBadEnum}},
		{"an uppercase hash", with(pamStreamClose(), attribute.String(KeyContentSHA256, strings.ToUpper(pamHash))), Violation{KeyContentSHA256, ReasonBadFormat}},
		{"a short hash", with(pamStreamClose(), attribute.String(KeyContentSHA256, pamHash[:63])), Violation{KeyContentSHA256, ReasonBadFormat}},
		{"a c1 content hash", with(pamStreamClose(), attribute.String(KeyContentSHA256, "c1:"+pamHash)), Violation{KeyContentSHA256, ReasonBadFormat}},
		{"a phase outside the action's set", with(pamRequestRecord(), attribute.String(KeyRecordPhase, RecordPhaseOpen)), Violation{KeyRecordPhase, ReasonBadEnum}},
		{"a close on a replay", with(pamReplayRecord(), attribute.String(KeyRecordPhase, RecordPhaseClose)), Violation{KeyRecordPhase, ReasonBadEnum}},
		{"a phase no action declares", with(pamRequestRecord(), attribute.String(KeyRecordPhase, "half")), Violation{KeyRecordPhase, ReasonBadEnum}},
		{"an action pam does not declare", with(pamRequestRecord(), attribute.String(KeyAction, "pam.other")), Violation{KeyRecordPhase, ReasonNotForAction}},
		{"a denial reason outside pam's set", with(pamDenied(), attribute.String(KeyDenialReason, DenialReasonGroupNotAllowed)), Violation{KeyDenialReason, ReasonBadEnum}},
		{"an actor class public", with(pamRequestRecord(), attribute.String(KeyActorClass, string(ClassPublic))), Violation{KeyActorClass, ReasonBadEnum}},
		{"a status code on a denial", with(pamDenied(), attribute.Int(KeyHTTPStatusCode, 403)), Violation{KeyHTTPStatusCode, ReasonUnexpected}},
		{"a bad url path", with(pamRequestRecord(), attribute.String(KeyURLPath, "/pods?watch=true")), Violation{KeyURLPath, ReasonBadFormat}},
		{"a server address", with(pamRequestRecord(), attribute.String(KeyServerAddress, "api.example.com")), Violation{KeyServerAddress, ReasonNotForWriter}},
		{"the request uri", with(pamRequestRecord(), attribute.String(KeyRequestURI, "/api/v1/pods")), Violation{KeyRequestURI, ReasonNotForWriter}},
		{"no target at all", without(pamReplayRecord(), KeyURLPath), Violation{RuleTarget, ReasonMissing}},
		{"a denial reason on a success", with(pamRequestRecord(), attribute.String(KeyDenialReason, DenialReasonStepUpRequired)), Violation{KeyDenialReason, ReasonUnexpected}},
		{"a token audience on a denial", with(pamDenied(), attribute.String(KeyTokenAudience, "pam-hop")), Violation{KeyTokenAudience, ReasonUnexpected}},
	} {
		if got := Check(WriterPAM, tc.rec); !slices.Contains(got, tc.want) {
			t.Errorf("%s: %v not reported: %v", tc.name, tc.want, got)
		}
	}
	// A path and an object together are one request, not two targets, for pam.
	if got := Check(WriterPAM, pamRequestRecord()); slices.Contains(got, Violation{Key: RuleTarget, Reason: ReasonTwoTargets}) {
		t.Errorf("pam's path and object: %v", got)
	}
}

// k8s.resource.* are the v0.3 names, written beside their replacements. A
// pam record never carries them; the schema language declares a replaced key
// at the levels of its replacement, so what Check enforces is the pair rule:
// the legacy key is never written without its replacement or with another
// value. See the PR description of v0.18.0.
func TestPAM_LegacyKeysAreOnlyEverTheReplacementsTwin(t *testing.T) {
	if got := Check(WriterPAM, with(without(pamRequestRecord(), KeyObjectResource), attribute.String(KeyLegacyResourceResource, "pods"))); !slices.Contains(got, Violation{Key: KeyLegacyResourceResource, Reason: ReasonLegacyWithoutReplacement}) {
		t.Errorf("a legacy key without its replacement: %v", got)
	}
	if got := Check(WriterPAM, with(pamRequestRecord(), attribute.String(KeyLegacyResourceResource, "secrets"))); !slices.Contains(got, Violation{Key: KeyLegacyResourceResource, Reason: ReasonLegacyDisagrees}) {
		t.Errorf("a legacy key that disagrees: %v", got)
	}
	for _, rec := range [][]attribute.KeyValue{pamRequestRecord(), pamStreamOpen(), pamStreamClose(), pamReplayRecord(), pamDelegated(), pamDenied()} {
		for _, kv := range rec {
			if spec, _ := LookupKey(string(kv.Key)); spec.ReplacedBy != "" {
				t.Errorf("the pam fixture writes the v0.3 key %s", kv.Key)
			}
		}
	}
}

func TestPAM_VerbSetIsUnchanged(t *testing.T) {
	// Not a pam verb: exec, attach and port-forward arrive as create or get
	// with a subresource.
	for _, v := range []string{"exec", "attach", "portforward", "connect", "proxy"} {
		rec := with(pamStreamOpen(), attribute.String(KeyVerb, v))
		if got := Check(WriterPAM, rec); !slices.Contains(got, Violation{Key: KeyVerb, Reason: ReasonBadEnum}) {
			t.Errorf("verb %q: %v", v, got)
		}
	}
	for _, tc := range []struct{ verb, method, sub string }{
		{"create", "POST", "exec"}, {"get", "GET", "exec"}, {"create", "POST", "attach"}, {"get", "GET", "attach"},
		{"create", "POST", "portforward"}, {"get", "GET", "portforward"},
	} {
		rec := with(pamStreamOpen(), attribute.String(KeyVerb, tc.verb), attribute.String(KeyHTTPMethod, tc.method), attribute.String(KeyObjectSubresource, tc.sub))
		if got := Check(WriterPAM, rec); len(got) > 0 {
			t.Errorf("%s %s: %v", tc.verb, tc.sub, got)
		}
	}
	d, _ := LookupKey(KeyVerb)
	if !slices.Equal(d.Values, []string{"get", "list", "watch", "create", "update", "patch", "delete", "deletecollection", "head", "post", "put", "options"}) {
		t.Errorf("the verb set changed: %v", d.Values)
	}
}

// A markable key a pam writer cannot establish is omitted with its marker in
// krateo.audit.incomplete: Check reports it incomplete, not as a violation of
// the missing kind, so a reader that refuses on missing and serves on
// incomplete tells them apart.
func TestPAM_IncompleteIsNotAViolation(t *testing.T) {
	marked := with(without(pamRequestRecord(), KeyActorClass), attribute.String(KeyIncomplete, "actor_class"))
	got := Check(WriterPAM, marked)
	if !slices.Equal(got, []Violation{{Key: KeyActorClass, Reason: ReasonIncomplete}}) {
		t.Errorf("a marked actor class: %v", got)
	}
	// The same omission with no marker is missing.
	if got := Check(WriterPAM, without(pamRequestRecord(), KeyActorClass)); !slices.Equal(got, []Violation{{Key: KeyActorClass, Reason: ReasonMissing}}) {
		t.Errorf("an unmarked actor class: %v", got)
	}
	// user.name is markable too (the actor marker): no record is dropped.
	m := with(without(pamRequestRecord(), KeyUserName), attribute.String(KeyIncomplete, "actor"))
	if got := Check(WriterPAM, m); !slices.Equal(got, []Violation{{Key: KeyUserName, Reason: ReasonIncomplete}}) {
		t.Errorf("a marked user name: %v", got)
	}
	// A key that is not markable cannot be excused by a marker: the request id.
	n := with(without(pamRequestRecord(), KeyRequestID), attribute.String(KeyIncomplete, "actor_class"))
	if got := Check(WriterPAM, n); !slices.Contains(got, Violation{Key: KeyRequestID, Reason: ReasonMissing}) {
		t.Errorf("a missing request id: %v", got)
	}
	// And a marker for a key that is present is reported.
	p := with(pamRequestRecord(), attribute.String(KeyIncomplete, "actor_class"))
	if got := Check(WriterPAM, p); !slices.Contains(got, Violation{Key: KeyActorClass, Reason: ReasonMarkedButPresent}) {
		t.Errorf("a marker beside its key: %v", got)
	}
}

func TestPAM_Conditions(t *testing.T) {
	phase := func(p string) []attribute.KeyValue { return []attribute.KeyValue{attribute.String(KeyRecordPhase, p)} }
	act := func(a string) []attribute.KeyValue { return []attribute.KeyValue{attribute.String(KeyAction, a)} }
	for _, tc := range []struct {
		c     Condition
		attrs []attribute.KeyValue
		want  bool
	}{
		{CondPAMTimed, phase(RecordPhaseRequest), true}, {CondPAMTimed, phase(RecordPhaseClose), true}, {CondPAMTimed, phase(RecordPhaseOpen), false}, {CondPAMTimed, nil, false},
		{CondPAMClosed, phase(RecordPhaseClose), true}, {CondPAMClosed, phase(RecordPhaseOpen), false}, {CondPAMClosed, phase(RecordPhaseRequest), false},
		{CondPAMRecorded, phase(RecordPhaseClose), true}, {CondPAMRecorded, act(ActionPAMReplay), true}, {CondPAMRecorded, act(ActionPAMRequest), false}, {CondPAMRecorded, phase(RecordPhaseOpen), false},
		{CondPAMSession, act(ActionPAMStream), true}, {CondPAMSession, act(ActionPAMReplay), true}, {CondPAMSession, act(ActionPAMRequest), false}, {CondPAMSession, nil, false},
	} {
		if got := Holds(tc.c, tc.attrs); got != tc.want {
			t.Errorf("%s on %v = %v, want %v", tc.c, tc.attrs, got, tc.want)
		}
	}
}

// The existing writers are untouched: their records conform as before and the
// pam keys' absence from them is not a violation.
func TestPAM_OtherWritersAreUnchanged(t *testing.T) {
	for _, w := range []Writer{WriterRequest, WriterGateway, WriterAction, WriterController} {
		if vs := Check(w, baseRecord(w)); len(vs) > 0 {
			t.Errorf("%s: %v", w, vs)
		}
	}
	// pam is not one of the markers' writers for krateo.action: it is required.
	if d, _ := LookupKey(KeyAction); d.Writers[WriterPAM].Level != LevelRequired || d.Writers[WriterPAM].Markable {
		t.Errorf("krateo.action for pam: %+v", d.Writers[WriterPAM])
	}
}

// BenchmarkCheckPAMRequest is the per-record cost of Check on a typical
// pam.request record.
func BenchmarkCheckPAMRequest(b *testing.B) {
	rec := pamRequestRecord()
	if vs := Check(WriterPAM, rec); len(vs) > 0 {
		b.Fatal(vs)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Check(WriterPAM, rec)
	}
}
