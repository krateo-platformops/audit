package audit

import (
	"os"
	"slices"
	"strings"
	"testing"

	"go.opentelemetry.io/otel/attribute"
)

// v0.19.0: the pam writer, the privileged-access proxy in front of the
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
		attribute.String(KeyPAMGrantID, "grant-0001"),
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
		attribute.String(KeyPAMSessionID, "00000000-0000-4000-8000-0000000000aa"),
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
		attribute.String(KeyURLPath, "/sessions/00000000-0000-4000-8000-0000000000aa/replay"),
		attribute.String(KeyPAMSessionID, "00000000-0000-4000-8000-0000000000aa"),
		attribute.String(KeyContentObjectKey, pamKey),
		attribute.String(KeyContentCheck, ContentCheckOk),
		attribute.String(KeyContentGivenHeadSHA256, replayGivenHead),
		attribute.String(KeyAffectedUser, "bob"),
		attribute.Int64(KeyDurationMS, 8),
		attribute.String(KeyPAMGrantID, "grant-0001"),
	)
}

// pamDenied is a pam.request the proxy refused: no status code from an
// authority, no token audience (only an issued token's is written).
func pamDenied() []attribute.KeyValue {
	return with(without(pamRequestRecord(), KeyHTTPStatusCode, KeyTokenAudience),
		attribute.String(KeyOutcome, OutcomeDenied),
		attribute.String(KeyDenialReason, DenialReasonGrantNotActive),
	)
}

// pamDelegated is a pam.request refused because its token was delegated:
// the actor chain is recorded on the denial, and only there.
func pamDelegated() []attribute.KeyValue {
	return with(pamDenied(),
		attribute.String(KeyActorClass, "agent"),
		attribute.String(KeyDenialReason, DenialReasonDelegationRefused),
		attribute.String(KeyOnBehalfOf, "bob"),
		attribute.StringSlice(KeyDelegation, []string{"agent:alice", "human:bob"}),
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
		ContentCaptureComplete: "complete", ContentCaptureTerminatedAtCap: "terminated_at_cap", ContentCaptureFailed: "failed", ContentCapturePartial: "partial"} {
		if c != v {
			t.Errorf("constant %q, want %q", c, v)
		}
	}
	// The action set krateo.audit.record_phase declares is the literals' set,
	// and the phases are per action.
	cc, _ := LookupKey(KeyContentCapture)
	if !slices.Equal(cc.Values, []string{ContentCaptureComplete, ContentCaptureTerminatedAtCap, ContentCaptureFailed, ContentCapturePartial}) {
		t.Errorf("capture values %v", cc.Values)
	}
	d, _ := LookupKey(KeyRecordPhase)
	sets := d.Writers[WriterPAM].ActionValues
	want := map[string][]string{ActionPAMRequest: {"request"}, ActionPAMStream: {"open", "close"}, ActionPAMReplay: {"request"}, ActionPAMReplayList: {"request"}}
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
			attribute.String(KeyObjectSubresource, "portforward"), attribute.Int64(KeyContentBytesForward, 2048),
			attribute.String(KeyContentObjectKey, "sessions/2026/12/17/00000000-0000-4000-8000-0000000000bb.pfwd"),
			attribute.String(KeyURLPath, "/api/v1/namespaces/tenant-a/pods/web-0/portforward")),
		"a cluster-scoped request":       with(without(pamRequestRecord(), KeyNamespace), attribute.String(KeyURLPath, "/api/v1/pods/web-0")),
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
			if (k == KeyRequestID || k == KeyRecordPhase) && (w == WriterAction || w == WriterController) {
				continue // v0.25.0: the two phases of a change are theirs too
			}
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
		// An exec close carries standard input and output, not forwarded bytes (L1).
		{"a close", with(pamStreamClose(), content...), []string{KeyContentBytesForward}},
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
	if got := Check(WriterPAM, with(pamRequestRecord(), attribute.String(KeyPAMSessionID, "00000000-0000-4000-8000-0000000000aa"))); !slices.Contains(got, un(KeyPAMSessionID)) {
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
		{"a denial reason on a success", with(pamRequestRecord(), attribute.String(KeyDenialReason, DenialReasonGrantNotActive)), Violation{KeyDenialReason, ReasonUnexpected}},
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

// The v0.3 names (k8s.resource.*, k8s.object.*, outcome, enduser.id) are
// not applicable to pam: a replaced key may take a writer out in the schema.
// A pam record carrying one fails, with or without its replacement, and the
// other writers' dual-write is unchanged.
func TestPAM_LegacyKeysAreRefused(t *testing.T) {
	n := 0
	for _, k := range Keys() {
		if k.ReplacedBy == "" {
			continue
		}
		n++
		if l := k.Writers[WriterPAM].Level; l != LevelNotApplicable {
			t.Errorf("%s for pam = %v, want not_applicable", k.Name, l)
		}
		for _, w := range []Writer{WriterRequest, WriterController} {
			if k.Name == "enduser.id" {
				continue
			}
			if l := k.Writers[w].Level; l != LevelOptional && l != LevelNotApplicable && l != LevelNotEstablished {
				t.Errorf("%s for %s = %v: a replaced key is optional or not written", k.Name, w, l)
			}
		}
		rec := with(pamRequestRecord(), attribute.String(k.Name, "x"))
		if got := Check(WriterPAM, rec); !slices.Contains(got, Violation{Key: k.Name, Reason: ReasonNotForWriter}) {
			t.Errorf("pam writing %s is not refused: %v", k.Name, got)
		}
	}
	if n != 11 {
		t.Errorf("%d replaced keys, want 11", n)
	}
	// With its replacement and the same value, as a request writer writes it.
	if got := Check(WriterPAM, with(pamRequestRecord(), attribute.String(KeyLegacyResourceResource, "pods"))); !slices.Contains(got, Violation{Key: KeyLegacyResourceResource, Reason: ReasonNotForWriter}) {
		t.Errorf("k8s.resource.resource beside its replacement: %v", got)
	}
	for _, rec := range [][]attribute.KeyValue{pamRequestRecord(), pamStreamOpen(), pamStreamClose(), pamReplayRecord(), pamDelegated(), pamDenied()} {
		for _, kv := range rec {
			if spec, _ := LookupKey(string(kv.Key)); spec.ReplacedBy != "" {
				t.Errorf("the pam fixture writes the v0.3 key %s", kv.Key)
			}
		}
	}
	// The existing writers still write and accept their v0.3 keys, as before.
	req := baseRecord(WriterRequest)
	if got := Check(WriterRequest, with(req, attribute.String(KeyLegacyResourceGroup, "apps"), attribute.String(KeyObjectAPIGroup, "apps"))); len(got) > 0 {
		t.Errorf("the request writer's k8s.resource.group: %v", got)
	}
	for _, v := range Check(WriterController, with(baseRecord(WriterController), attribute.String(KeyObjectUID, "u"), attribute.String(KeyLegacyObjectUID, "u"))) {
		if v.Key == KeyLegacyObjectUID || v.Key == KeyObjectUID {
			t.Errorf("the controller's k8s.object.uid: %v", v)
		}
	}
	got := WithLegacyKeys([]attribute.KeyValue{attribute.String(KeyOutcome, "success"), attribute.String(KeyObjectResource, "pods")})
	if len(got) != 4 || !carriesKey(got, KeyLegacyOutcome) || !carriesKey(got, KeyLegacyResourceResource) {
		t.Errorf("WithLegacyKeys changed: %v", got)
	}
}

func carriesKey(attrs []attribute.KeyValue, k string) bool {
	return slices.ContainsFunc(attrs, func(kv attribute.KeyValue) bool { return string(kv.Key) == k })
}

// A denied pam record is pam-hop's own refusal, with no status code. An
// apiserver 403 pam-hop forwards, the 503 of an audit delivery failure and
// the 500 of a record that failed its own Check are failures, never denials.
func TestPAM_DenialReasons(t *testing.T) {
	for _, r := range []string{DenialReasonAudienceMismatch, DenialReasonAudienceMissing, DenialReasonSubjectInvalid, DenialReasonGrantNotApproved, DenialReasonRequesterMismatch, DenialReasonCredentialGrantMismatch, DenialReasonGrantNotActive, DenialReasonCredentialInvalid,
		DenialReasonCredentialMismatch, DenialReasonDelegationRefused, DenialReasonGrantClaimInvalid, DenialReasonProtocolNotAllowed} {
		denied := pamDenied()
		if r == DenialReasonDelegationRefused {
			denied = pamDelegated() // the token's act chain is named on this denial
		}
		if slices.Contains(RefusalsBeforeAStream(), r) {
			denied = without(denied, KeyDurationMS) // a refusal before any stream timed nothing
		}
		if slices.Contains(GrantUnreadReasons(), r) {
			denied = without(denied, KeyPAMGrantID) // v0.23.0: the refusal came before the token named a grant
		}
		if got := Check(WriterPAM, with(denied, attribute.String(KeyDenialReason, r))); len(got) > 0 {
			t.Errorf("%s: %v", r, got)
		}
		// Not beside a status code, not on a failure, not for another writer.
		if got := Check(WriterPAM, with(pamDenied(), attribute.String(KeyDenialReason, r), attribute.Int(KeyHTTPStatusCode, 403))); !slices.Contains(got, Violation{Key: KeyHTTPStatusCode, Reason: ReasonUnexpected}) {
			t.Errorf("%s with a status: %v", r, got)
		}
		fail := with(without(pamRequestRecord(), KeyTokenAudience), attribute.String(KeyOutcome, OutcomeFailure), attribute.Int(KeyHTTPStatusCode, 503), attribute.String(KeyDenialReason, r))
		if got := Check(WriterPAM, fail); !slices.Contains(got, Violation{Key: KeyDenialReason, Reason: ReasonUnexpected}) {
			t.Errorf("%s on a failure: %v", r, got)
		}
		if got := Check(WriterRequest, with(deniedRecord(baseRecord(WriterRequest)), attribute.String(KeyDenialReason, r))); r != DenialReasonAudienceMismatch && !slices.Contains(grantExchangeReasons, r) && !slices.Contains(got, Violation{Key: KeyDenialReason, Reason: ReasonBadEnum}) {
			t.Errorf("%s on the request writer: %v", r, got)
		}
	}
	// step_up_required keeps the request writer's meaning, a Secret: pam checks a claim.
	if got := Check(WriterPAM, with(pamDenied(), attribute.String(KeyDenialReason, DenialReasonStepUpRequired))); !slices.Contains(got, Violation{Key: KeyDenialReason, Reason: ReasonBadEnum}) {
		t.Errorf("step_up_required on pam: %v", got)
	}
	// Only pam writes the reasons it adds (the list below), and rbac_not_allowed is not one of
	// pam's: pam-hop runs no authorization check of its own.
	d, _ := LookupKey(KeyDenialReason)
	for _, r := range []string{"grant_not_active", "credential_mismatch", "delegation_refused", "grant_claim_invalid", "protocol_not_allowed", "audience_missing", "subject_invalid", "credential_invalid", "grant_not_approved", "requester_mismatch", "credential_grant_mismatch"} {
		for _, w := range []Writer{WriterRequest, WriterController} {
			// The grant exchange (the release after v0.19.0) gives the request
			// writer the values it shares with pam: grant_exchange_test.go.
			if w == WriterRequest && slices.Contains(grantExchangeReasons, r) {
				continue
			}
			if slices.Contains(d.Writers[w].Values, r) {
				t.Errorf("%s is a %s value", r, w)
			}
		}
	}
	if slices.Contains(d.Writers[WriterPAM].Values, "rbac_not_allowed") {
		t.Error("rbac_not_allowed is a pam value")
	}
	if got := Check(WriterPAM, with(pamDenied(), attribute.String(KeyDenialReason, DenialReasonRbacNotAllowed))); !slices.Contains(got, Violation{Key: KeyDenialReason, Reason: ReasonBadEnum}) {
		t.Errorf("rbac_not_allowed on pam: %v", got)
	}
	// An apiserver 403 forwarded, a 503 and a 500: failures with their status.
	for _, code := range []int{403, 503, 500} {
		rec := with(without(pamRequestRecord(), KeyTokenAudience), attribute.String(KeyOutcome, OutcomeFailure), attribute.Int(KeyHTTPStatusCode, code))
		if got := Check(WriterPAM, rec); len(got) > 0 {
			t.Errorf("a failure with status %d: %v", code, got)
		}
		// Written as a denial it is wrong: a denied record has no status.
		if got := Check(WriterPAM, with(rec, attribute.String(KeyOutcome, OutcomeDenied))); !slices.Contains(got, Violation{Key: KeyHTTPStatusCode, Reason: ReasonUnexpected}) {
			t.Errorf("a denied record with status %d: %v", code, got)
		}
	}
}

// The stream id is a UUID and the object key is sessions/YYYY/MM/DD/<uuid>.
func TestPAM_Formats(t *testing.T) {
	for _, tc := range []struct {
		k, v string
		ok   bool
	}{
		{KeyPAMSessionID, "00000000-0000-4000-8000-0000000000aa", true},
		{KeyPAMSessionID, "alice", false},
		{KeyPAMSessionID, "00000000-0000-4000-8000-0000000000AA", false},
		{KeyContentObjectKey, pamKey, true},
		{KeyContentObjectKey, "sessions/2026/12/17/00000000-0000-4000-8000-0000000000bb.pfwd", true},
		{KeyContentObjectKey, "sessions/2026/12/17/alice.cast", false},
		{KeyContentObjectKey, "sessions/2026/12/17/example-ns/example-pod.cast", false},
		{KeyContentObjectKey, "sessions/2026/12/17/00000000-0000-4000-8000-0000000000bb.json", false},
	} {
		if got := ValidValue(tc.k, tc.v) == nil; got != tc.ok {
			t.Errorf("ValidValue(%s, %q) = %v, want %v", tc.k, tc.v, got, tc.ok)
		}
	}
	// request_id is the writer's minted opaque id.
	if d, _ := LookupKey(KeyRequestID); d.Format != FormatOpaqueID {
		t.Errorf("request_id format %q", d.Format)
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
		rec := with(without(pamStreamOpen(), KeyObjectContainer), attribute.String(KeyVerb, tc.verb), attribute.String(KeyHTTPMethod, tc.method), attribute.String(KeyObjectSubresource, tc.sub),
			attribute.String(KeyURLPath, "/api/v1/namespaces/tenant-a/pods/web-0/"+tc.sub))
		if tc.sub != "portforward" {
			rec = with(rec, attribute.String(KeyObjectContainer, "app"))
		}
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
	kv := func(k, v string) attribute.KeyValue { return attribute.String(k, v) }
	row := func(kvs ...attribute.KeyValue) []attribute.KeyValue { return kvs }
	closeOf := func(o, sr string, more ...attribute.KeyValue) []attribute.KeyValue {
		return append(row(kv(KeyAction, ActionPAMStream), kv(KeyRecordPhase, RecordPhaseClose), kv(KeyOutcome, o), kv(KeyObjectSubresource, sr)), more...)
	}
	capture := func(c string) attribute.KeyValue { return kv(KeyContentCapture, c) }
	for _, tc := range []struct {
		c     Condition
		attrs []attribute.KeyValue
		want  bool
	}{
		{CondPAMTimed, row(kv(KeyRecordPhase, RecordPhaseRequest)), true}, {CondPAMTimed, row(kv(KeyRecordPhase, RecordPhaseClose)), true},
		{CondPAMTimed, row(kv(KeyRecordPhase, RecordPhaseOpen)), false}, {CondPAMTimed, nil, false},
		{CondPAMAnswered, row(kv(KeyOutcome, OutcomeSuccess)), true}, {CondPAMAnswered, row(kv(KeyOutcome, OutcomeFailure)), true},
		{CondPAMAnswered, row(kv(KeyOutcome, OutcomeDenied)), false}, {CondPAMAnswered, nil, false},
		// A recorded stream: a close, a recorded subresource, and answered.
		{CondPAMRecordedStream, closeOf(OutcomeSuccess, "exec"), true}, {CondPAMRecordedStream, closeOf(OutcomeFailure, "attach"), true},
		{CondPAMRecordedStream, closeOf(OutcomeSuccess, "portforward"), true},
		{CondPAMRecordedStream, closeOf(OutcomeDenied, "exec"), false},                                            // a denied record closes nothing
		{CondPAMRecordedStream, row(kv(KeyRecordPhase, RecordPhaseClose), kv(KeyOutcome, OutcomeSuccess)), false}, // a watch closing
		{CondPAMRecordedStream, closeOf(OutcomeSuccess, "log"), false},
		{CondPAMRecordedStream, row(kv(KeyRecordPhase, RecordPhaseOpen), kv(KeyOutcome, OutcomeSuccess), kv(KeyObjectSubresource, "exec")), false},
		{CondPAMRecordedStream, row(kv(KeyObjectSubresource, "exec")), false},
		// A served replay: a replay that succeeded.
		{CondPAMServedReplay, row(kv(KeyAction, ActionPAMReplay), kv(KeyOutcome, OutcomeSuccess)), true},
		{CondPAMServedReplay, row(kv(KeyAction, ActionPAMReplay), kv(KeyOutcome, OutcomeDenied)), false},
		{CondPAMServedReplay, row(kv(KeyAction, ActionPAMReplay), kv(KeyOutcome, OutcomeFailure)), false},
		{CondPAMServedReplay, row(kv(KeyAction, ActionPAMRequest), kv(KeyOutcome, OutcomeSuccess)), false},
		{CondPAMSession, row(kv(KeyAction, ActionPAMStream), kv(KeyObjectSubresource, "exec")), true}, {CondPAMSession, row(kv(KeyAction, ActionPAMReplay)), true},
		{CondPAMSession, row(kv(KeyAction, ActionPAMStream)), false}, // a watch
		{CondPAMSession, row(kv(KeyAction, ActionPAMRequest), kv(KeyObjectSubresource, "exec")), false}, {CondPAMSession, nil, false},
		// The session id is required on a recorded stream (any outcome) and a served replay.
		{CondPAMSessionRequired, row(kv(KeyAction, ActionPAMStream), kv(KeyObjectSubresource, "exec")), true},
		{CondPAMSessionRequired, row(kv(KeyAction, ActionPAMReplay), kv(KeyOutcome, OutcomeSuccess)), true},
		{CondPAMSessionRequired, row(kv(KeyAction, ActionPAMReplay), kv(KeyOutcome, OutcomeDenied)), false}, // optional there
		{CondPAMSessionRequired, row(kv(KeyAction, ActionPAMStream)), false},
		// A recording is stored on a recorded stream's close with a stored capture.
		{CondPAMCaptureStored, closeOf(OutcomeSuccess, "exec", capture("complete")), true},
		{CondPAMCaptureStored, closeOf(OutcomeSuccess, "exec", capture("terminated_at_cap")), true},
		{CondPAMCaptureStored, closeOf(OutcomeSuccess, "exec", capture("failed")), false}, {CondPAMCaptureStored, closeOf(OutcomeSuccess, "exec"), false},
		{CondPAMCaptureStored, closeOf(OutcomeDenied, "exec", capture("complete")), false}, // a denied close stores nothing
		{CondPAMCaptureStored, row(capture("complete")), false},                            // not a stream's close
		{CondPAMObjectStored, closeOf(OutcomeSuccess, "exec", capture("complete")), true},
		{CondPAMObjectStored, row(kv(KeyAction, ActionPAMReplay), kv(KeyOutcome, OutcomeSuccess)), true},
		{CondPAMObjectStored, row(kv(KeyAction, ActionPAMReplay), kv(KeyOutcome, OutcomeDenied)), false},
		{CondPAMObjectStored, closeOf(OutcomeSuccess, "exec", capture("failed")), false},
		{CondPAMStdioStream, closeOf(OutcomeSuccess, "exec"), true}, {CondPAMStdioStream, closeOf(OutcomeSuccess, "attach"), true},
		{CondPAMStdioStream, closeOf(OutcomeSuccess, "portforward"), false}, {CondPAMForwardStream, closeOf(OutcomeSuccess, "portforward"), true},
		{CondPAMForwardStream, closeOf(OutcomeSuccess, "exec"), false},
		{CondPAMSubresourceFits, row(kv(KeyAction, ActionPAMRequest), kv(KeyObjectSubresource, "exec")), false},
		{CondPAMSubresourceFits, row(kv(KeyAction, ActionPAMRequest), kv(KeyObjectSubresource, "status")), true},
		{CondPAMSubresourceFits, row(kv(KeyAction, ActionPAMStream), kv(KeyObjectSubresource, "exec")), true}, {CondPAMSubresourceFits, nil, true},
		{CondPAMKeyExtensionMismatch, row(kv(KeyObjectSubresource, "exec"), kv(KeyContentObjectKey, "sessions/2026/12/17/00000000-0000-4000-8000-0000000000bb.pfwd")), true},
		{CondPAMKeyExtensionMismatch, row(kv(KeyObjectSubresource, "portforward"), kv(KeyContentObjectKey, "sessions/2026/12/17/00000000-0000-4000-8000-0000000000bb.cast")), true},
		{CondPAMKeyExtensionMismatch, row(kv(KeyObjectSubresource, "exec"), kv(KeyContentObjectKey, "sessions/2026/12/17/00000000-0000-4000-8000-0000000000bb.cast")), false},
		{CondPAMKeyExtensionMismatch, row(kv(KeyObjectSubresource, "attach"), kv(KeyContentObjectKey, "sessions/2026/12/17/00000000-0000-4000-8000-0000000000bb.cast")), false},
		{CondPAMKeyExtensionMismatch, row(kv(KeyContentObjectKey, "sessions/2026/12/17/00000000-0000-4000-8000-0000000000bb.pfwd")), false}, // a replay names no subresource
		{CondPAMContainerTarget, row(kv(KeyObjectSubresource, "exec")), true}, {CondPAMContainerTarget, row(kv(KeyObjectSubresource, "log")), true},
		{CondPAMContainerTarget, row(kv(KeyObjectSubresource, "status")), false}, {CondPAMContainerTarget, nil, false},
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

// A watch is a pam.stream too: it has no session, no recording and no
// content (B1). Only an exec, attach or port-forward stream is recorded.
func TestPAM_WatchHasNoSessionAndNoContent(t *testing.T) {
	watch := func(phase string) []attribute.KeyValue {
		rec := without(pamBase(ActionPAMStream, phase, "watch", "GET"), KeyHTTPStatusCode)
		rec = append(rec, attribute.Int(KeyHTTPStatusCode, 200),
			attribute.String(KeyURLPath, "/api/v1/namespaces/tenant-a/pods"), attribute.String(KeyNamespace, "tenant-a"),
			attribute.String(KeyObjectAPIVersion, "v1"), attribute.String(KeyObjectResource, "pods"), attribute.String(KeyPAMGrantID, "grant-0001"))
		if phase == RecordPhaseClose {
			rec = append(rec, attribute.Int64(KeyDurationMS, 90000))
		}
		return rec
	}
	for _, p := range []string{RecordPhaseOpen, RecordPhaseClose} {
		if got := Check(WriterPAM, watch(p)); len(got) > 0 {
			t.Errorf("a watch %s: %v", p, got)
		}
	}
	for _, k := range []string{KeyPAMSessionID, KeyContentCapture, KeyContentObjectKey, KeyContentSHA256, KeyContentBytesStdout} {
		v := attribute.String(k, "x")
		if k == KeyPAMSessionID {
			v = attribute.String(k, "00000000-0000-4000-8000-0000000000aa")
		} else if k == KeyContentCapture {
			v = attribute.String(k, ContentCaptureComplete)
		} else if k == KeyContentObjectKey {
			v = attribute.String(k, pamKey)
		} else if k == KeyContentSHA256 {
			v = attribute.String(k, pamHash)
		} else {
			v = attribute.Int64(k, 1)
		}
		if got := Check(WriterPAM, with(watch(RecordPhaseClose), v)); !slices.Contains(got, Violation{Key: k, Reason: ReasonUnexpected}) {
			t.Errorf("%s on a watch close: %v", k, got)
		}
	}
	// A recorded stream needs its session on both records; a replay too.
	for _, rec := range [][]attribute.KeyValue{pamStreamOpen(), pamStreamClose(), pamReplayRecord()} {
		if got := Check(WriterPAM, without(rec, KeyPAMSessionID)); !slices.Contains(got, Violation{Key: KeyPAMSessionID, Reason: ReasonMissing}) {
			t.Errorf("a recorded stream without its session: %v", got)
		}
	}
	// A recorded close needs its capture.
	if got := Check(WriterPAM, without(pamStreamClose(), KeyContentCapture)); !slices.Contains(got, Violation{Key: KeyContentCapture, Reason: ReasonMissing}) {
		t.Errorf("a recorded close without capture: %v", got)
	}
}

// B2: a stored recording's object key and hash are required, and a writer
// that cannot give one marks it, so the record is incomplete, never silent.
func TestPAM_StoredRecordingMustBeNamed(t *testing.T) {
	for _, tc := range []struct{ drop, marker string }{{KeyContentObjectKey, "content_object_key"}, {KeyContentSHA256, "content_hash"}} {
		for _, capture := range []string{ContentCaptureComplete, ContentCaptureTerminatedAtCap} {
			rec := with(pamStreamClose(), attribute.String(KeyContentCapture, capture))
			if got := Check(WriterPAM, without(rec, tc.drop)); !slices.Equal(got, []Violation{{Key: tc.drop, Reason: ReasonMissing}}) {
				t.Errorf("%s dropped, capture %s: %v", tc.drop, capture, got)
			}
			if got := Check(WriterPAM, with(without(rec, tc.drop), attribute.String(KeyIncomplete, tc.marker))); !slices.Equal(got, []Violation{{Key: tc.drop, Reason: ReasonIncomplete}}) {
				t.Errorf("%s dropped and marked, capture %s: %v", tc.drop, capture, got)
			}
		}
		// A failed capture stored nothing: no key is required, and none may be marked present.
		failed := with(without(pamStreamClose(), KeyContentObjectKey, KeyContentSHA256), attribute.String(KeyContentCapture, ContentCaptureFailed))
		if got := Check(WriterPAM, failed); len(got) > 0 {
			t.Errorf("a failed capture: %v", got)
		}
	}
	// A replay must name its recording.
	if got := Check(WriterPAM, without(pamReplayRecord(), KeyContentObjectKey)); !slices.Contains(got, Violation{Key: KeyContentObjectKey, Reason: ReasonMissing}) {
		t.Errorf("a replay without its object key: %v", got)
	}
}

func TestPAM_IdentityAndIDKeys(t *testing.T) {
	// M3: the grant id can carry a person's name, so it is identity.
	if d, _ := LookupKey(KeyPAMGrantID); !d.Identity {
		t.Error("pam.grant_id is not identity")
	}
	// request_id is the writer's minted opaque id: a name with an @ is refused.
	for v, ok := range map[string]bool{"req-0001": true, "0a08bb91": true, "alice@example.com": false, "a b": false, "": false} {
		if got := ValidValue(KeyRequestID, v) == nil; got != ok {
			t.Errorf("request_id %q valid = %v, want %v", v, got, ok)
		}
	}
	// The container is a DNS-1123 label, and only on exec, attach and log (L5).
	for v, ok := range map[string]bool{"app": true, "sidecar-1": true, "App": false, "a_b": false, "-a": false, "a.b": false, "alice@example.com": false, strings.Repeat("a", 64): false} {
		if got := ValidValue(KeyObjectContainer, v) == nil; got != ok {
			t.Errorf("container %q valid = %v, want %v", v, got, ok)
		}
	}
	for _, sub := range []string{"exec", "attach", "log"} {
		if got := Check(WriterPAM, with(pamStreamOpen(), attribute.String(KeyObjectSubresource, sub))); slices.Contains(got, Violation{Key: KeyObjectContainer, Reason: ReasonUnexpected}) {
			t.Errorf("container on %s: %v", sub, got)
		}
	}
	for _, sub := range []string{"status", "portforward"} {
		if got := Check(WriterPAM, with(pamStreamOpen(), attribute.String(KeyObjectSubresource, sub))); !slices.Contains(got, Violation{Key: KeyObjectContainer, Reason: ReasonUnexpected}) {
			t.Errorf("container on %s: %v", sub, got)
		}
	}
	if got := Check(WriterPAM, with(pamRequestRecord(), attribute.String(KeyObjectContainer, "app"))); !slices.Contains(got, Violation{Key: KeyObjectContainer, Reason: ReasonUnexpected}) {
		t.Errorf("container on a get of a pod: %v", got)
	}
	if got := Check(WriterPAM, with(pamStreamOpen(), attribute.String(KeyObjectContainer, "App"))); !slices.Contains(got, Violation{Key: KeyObjectContainer, Reason: ReasonBadFormat}) {
		t.Errorf("a bad container: %v", got)
	}
}

// M4: a denied pam record names its reason: every pam refusal is a listed one.
// L1: a delegation is recorded only on a denial.
func TestPAM_DeniedNamesItsReasonAndDelegationOnlyOnADenial(t *testing.T) {
	if got := Check(WriterPAM, without(pamDenied(), KeyDenialReason)); !slices.Contains(got, Violation{Key: KeyDenialReason, Reason: ReasonMissing}) {
		t.Errorf("a denial with no reason: %v", got)
	}
	served := with(pamRequestRecord(), attribute.String(KeyOnBehalfOf, "bob"), attribute.StringSlice(KeyDelegation, []string{"agent:alice", "human:bob"}))
	got := Check(WriterPAM, served)
	for _, k := range []string{KeyOnBehalfOf, KeyDelegation} {
		if !slices.Contains(got, Violation{Key: k, Reason: ReasonUnexpected}) {
			t.Errorf("%s on a served pam record: %v", k, got)
		}
	}
	if got := Check(WriterRequest, with(baseRecord(WriterRequest), attribute.String(KeyOnBehalfOf, "bob"), attribute.StringSlice(KeyDelegation, []string{"agent:alice", "human:bob"}))); len(got) > 0 {
		t.Errorf("the request writer's delegation changed: %v", got)
	}
	d, _ := LookupKey(KeyOnBehalfOf)
	if d.Writers[WriterPAM].OnlyWhen != CondDenied || d.OnlyWhen != "" {
		t.Errorf("on_behalf_of: %+v", d.Writers[WriterPAM])
	}
}

// N3: a key the record may not carry is not also reported missing. A served
// pam record with a delegation chain and no on_behalf_of reports the chain
// unexpected and nothing missing; the other writers' result is unchanged.
func TestPAM_AForbiddenKeyIsNotAlsoMissing(t *testing.T) {
	served := with(pamRequestRecord(), attribute.StringSlice(KeyDelegation, []string{"agent:alice", "human:bob"}))
	got := Check(WriterPAM, served)
	if !slices.Contains(got, Violation{Key: KeyDelegation, Reason: ReasonUnexpected}) {
		t.Errorf("delegation on a served record: %v", got)
	}
	for _, v := range got {
		if v.Reason == ReasonMissing || v.Reason == ReasonIncomplete {
			t.Errorf("a key the record may not carry reported %v: %v", v, got)
		}
	}
	// Denied, the same record does owe on_behalf_of.
	denied := with(pamDenied(), attribute.StringSlice(KeyDelegation, []string{"agent:alice", "human:bob"}))
	if got := Check(WriterPAM, denied); !slices.Contains(got, Violation{Key: KeyOnBehalfOf, Reason: ReasonMissing}) {
		t.Errorf("a denied delegated record with no on_behalf_of: %v", got)
	}
	// The request writer, which has no only_when there, still owes it.
	rq := with(baseRecord(WriterRequest), attribute.StringSlice(KeyDelegation, []string{"agent:alice", "human:bob"}))
	if got := Check(WriterRequest, rq); !slices.Contains(got, Violation{Key: KeyOnBehalfOf, Reason: ReasonMissing}) {
		t.Errorf("request writer: %v", got)
	}
}

// N4: a pam.stream that is not a watch names its subresource, or marks it. An
// exec close without it reports that gap, not eight unexpected keys.
func TestPAM_StreamNamesItsSubresource(t *testing.T) {
	for name, rec := range map[string][]attribute.KeyValue{"open": pamStreamOpen(), "close": pamStreamClose()} {
		bare := without(rec, KeyObjectSubresource)
		got := Check(WriterPAM, bare)
		if !slices.Contains(got, Violation{Key: KeyObjectSubresource, Reason: ReasonMissing}) {
			t.Errorf("%s with no subresource: %v", name, got)
		}
		marked := with(bare, attribute.String(KeyIncomplete, "subresource"))
		if got := Check(WriterPAM, marked); !slices.Contains(got, Violation{Key: KeyObjectSubresource, Reason: ReasonIncomplete}) {
			t.Errorf("%s marked: %v", name, got)
		}
	}
	// A watch has none.
	watch := without(with(pamStreamOpen(), attribute.String(KeyVerb, "watch")), KeyObjectSubresource)
	for _, v := range Check(WriterPAM, watch) {
		if v.Key == KeyObjectSubresource {
			t.Errorf("a watch with no subresource: %v", v)
		}
	}
}

// The precedence between the two grant reasons, pinned (the line "The grant's
// state is checked first (phase and revocation, then expiry, then approval):
// a grant that is not phase Active, including a pending Requested one with no
// approver, is grant_not_active, never grant_not_approved"): a denied record
// for a pending grant, which has no approver, carries grant_not_active and
// conforms; and both descriptions state that line word for word, in the
// schema comments and in docs/usage.md.
func TestPAM_PendingGrantIsGrantNotActive(t *testing.T) {
	pending := with(pamDenied(), attribute.String(KeyDenialReason, DenialReasonGrantNotActive))
	if got := Check(WriterPAM, pending); len(got) > 0 {
		t.Errorf("a denied record for a pending grant (grant_not_active): %v", got)
	}
	const line = "The grant's state is checked first (phase and revocation, then expiry, then approval): a grant that is not phase Active, including a pending Requested one with no approver, is grant_not_active, never grant_not_approved."
	squash := func(s string) string {
		s = strings.NewReplacer("#", " ", "`", "").Replace(s)
		return strings.Join(strings.Fields(s), " ")
	}
	for _, f := range []string{"schema/v1.yaml", "docs/usage.md"} {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if n := strings.Count(squash(string(raw)), line); n != 2 {
			t.Errorf("%s states the precedence %d times, want once under each of grant_not_active and grant_not_approved", f, n)
		}
	}
}

// L2: a writer outside the W1 set (the four that wrote v0.3 keys) must be
// taken out of every replaced key, so no new writer inherits one.
func TestSchema_NewWritersWriteNoV03Key(t *testing.T) {
	w1 := []Writer{WriterRequest, WriterGateway, WriterAction, WriterController}
	for _, w := range Writers() {
		if slices.Contains(w1, w) {
			continue
		}
		for _, k := range Keys() {
			if k.ReplacedBy != "" && k.Writers[w].Level > LevelNotEstablished {
				t.Errorf("writer %s may write the v0.3 key %s: add `writers: {%s: not_applicable}` to it", w, k.Name, w)
			}
			if k.ReplacedBy != "" && !slices.Contains(k.NoDualWrite, w) {
				t.Errorf("%s does not exclude %s from its dual-write", k.Name, w)
			}
		}
	}
	// The four W1 writers are excluded from nothing.
	for _, k := range Keys() {
		for _, w := range w1 {
			if slices.Contains(k.NoDualWrite, w) {
				t.Errorf("%s excludes %s", k.Name, w)
			}
		}
	}
}

// step_up_claim_missing is gone: the PAM token has no groups claim, so the
// value is outside pam's set.
func TestPAM_StepUpClaimMissingIsRemoved(t *testing.T) {
	if got := Check(WriterPAM, with(pamDenied(), attribute.String(KeyDenialReason, "step_up_claim_missing"))); !slices.Contains(got, Violation{Key: KeyDenialReason, Reason: ReasonBadEnum}) {
		t.Errorf("step_up_claim_missing on pam: %v", got)
	}
}

// subject_invalid and credential_invalid are pam's, denied only, with no status.
func TestPAM_SubjectAndCredentialInvalid(t *testing.T) {
	for _, r := range []string{DenialReasonSubjectInvalid, DenialReasonCredentialInvalid, DenialReasonGrantNotApproved, DenialReasonRequesterMismatch, DenialReasonCredentialGrantMismatch} {
		if got := Check(WriterPAM, with(pamDenied(), attribute.String(KeyDenialReason, r))); len(got) > 0 {
			t.Errorf("%s: %v", r, got)
		}
		if got := Check(WriterPAM, with(pamRequestRecord(), attribute.String(KeyDenialReason, r))); !slices.Contains(got, Violation{Key: KeyDenialReason, Reason: ReasonUnexpected}) {
			t.Errorf("%s on a success: %v", r, got)
		}
		// The reason under test is set, and it is the only thing wrong
		// besides the status: the record fails for the status code alone.
		withStatus := with(pamDenied(), attribute.String(KeyDenialReason, r), attribute.Int(KeyHTTPStatusCode, 401))
		if got := Check(WriterPAM, withStatus); !slices.Equal(got, []Violation{{Key: KeyHTTPStatusCode, Reason: ReasonUnexpected}}) {
			t.Errorf("%s with a status: %v", r, got)
		}
		for _, w := range []Writer{WriterRequest, WriterController} {
			if w == WriterRequest && slices.Contains(grantExchangeReasons, r) {
				continue // the request writer's value too, since the grant exchange
			}
			if got := Check(w, with(deniedRecord(baseRecord(w)), attribute.String(KeyDenialReason, r))); !slices.Contains(got, Violation{Key: KeyDenialReason, Reason: ReasonBadEnum}) {
				t.Errorf("%s on %s: %v", r, w, got)
			}
		}
	}
	// With no sub, user.name is omitted and marked actor: incomplete, not a violation.
	rec := with(without(pamDenied(), KeyUserName), attribute.String(KeyDenialReason, DenialReasonSubjectInvalid), attribute.String(KeyIncomplete, "actor"))
	if got := Check(WriterPAM, rec); !slices.Equal(got, []Violation{{Key: KeyUserName, Reason: ReasonIncomplete}}) {
		t.Errorf("no sub: %v", got)
	}
}
