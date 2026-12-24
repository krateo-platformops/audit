package audit_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/krateo-platformops/audit"
)

const (
	podPath   = "/api/v1/namespaces/tenant-a/pods/web-0"
	subDenial = "krateo.audit.denial_reason"
	subKey    = "krateo.audit.object_ref.subresource"
)

// refusal is a denied record of the pam writer refused before any stream
// existed: the denied shape with the reason, the subresource and the path set,
// and the keys a refusal never carries (the duration) removed.
func refusal(reason, action, phase, sub, path string, more map[string]any, del ...string) mod {
	set := map[string]any{subDenial: reason, "krateo.action": action, "krateo.audit.record_phase": phase, "url.path": path}
	if sub != "" {
		set[subKey] = sub
	}
	for k, v := range more {
		set[k] = v
	}
	return mod{set: set, del: append([]string{"krateo.audit.duration_ms"}, del...)}
}

// A refusal before any stream: subresource_not_allowed (round 3, owner's rules).
func TestPAM_SubresourceNotAllowed(t *testing.T) {
	const r = "subresource_not_allowed"
	noObject := []string{"k8s.namespace.name", "krateo.audit.object_ref.api_version", "krateo.audit.object_ref.resource", "krateo.audit.object_ref.name"}
	svc := map[string]any{"krateo.audit.object_ref.resource": "services", "krateo.audit.object_ref.name": "s:80"}
	node := map[string]any{"krateo.audit.object_ref.resource": "nodes", "krateo.audit.object_ref.name": "n1"}
	stream := func(sub string) mod { return refusal(r, "pam.stream", "open", sub, podPath+"/"+sub, nil) }
	runRecs(t, []rec{
		// A stream subresource is refused as a stream record: no session, no content, no status.
		{"exec", "denied", stream("exec"), "OK"},
		{"attach", "denied", stream("attach"), "OK"},
		{"portforward", "denied", stream("portforward"), "OK"},
		{"log as a stream", "denied", stream("log"), "OK"},
		{"log as a request", "denied", refusal(r, "pam.request", "request", "log", podPath+"/log", nil), "OK"},
		// A subresource that is no stream's: a request record, any well-formed name.
		{"a pod proxy with a tail", "denied", refusal(r, "pam.request", "request", "proxy", podPath+"/proxy/x/y", nil), "OK"},
		{"a service proxy with a tail", "denied", refusal(r, "pam.request", "request", "proxy", "/api/v1/namespaces/tenant-a/services/s:80/proxy/x", svc), "OK"},
		{"a node proxy with a tail", "denied", refusal(r, "pam.request", "request", "proxy", "/api/v1/nodes/n1/proxy/x/y", node, "k8s.namespace.name"), "OK"},
		{"a well-formed name outside the four", "denied", refusal(r, "pam.request", "request", "ephemeralcontainers", podPath+"/ephemeralcontainers", nil), "OK"},
		// The subresource is required, and well formed.
		{"no subresource, as a stream", "denied", refusal(r, "pam.stream", "open", "", podPath+"/exec", nil, noObject...), krateoMissing},
		{"no subresource, as a request", "denied", refusal(r, "pam.request", "request", "", podPath+"/proxy/x", nil, noObject...), krateoMissing},
		{"a subresource with bad characters", "denied", refusal(r, "pam.request", "request", "Bad Sub!", podPath+"/proxy", nil), subKey + ":bad-format"},
		{"a subresource over the length", "denied", refusal(r, "pam.request", "request", strings.Repeat("a", 64), podPath+"/proxy", nil), subKey + ":bad-format"},
		// Only a denial: never a served or a failed record.
		{"on a success", "denied", refusal(r, "pam.request", "request", "proxy", podPath+"/proxy", map[string]any{"krateo.audit.outcome": "success", "http.response.status_code": 200, "krateo.audit.token.audience": "pam-hop"}), subDenial + ":unexpected"},
		{"on a failure", "denied", refusal(r, "pam.request", "request", "proxy", podPath+"/proxy", map[string]any{"krateo.audit.outcome": "failure", "http.response.status_code": 500, "krateo.audit.token.audience": "pam-hop"}), subDenial + ":unexpected"},
		// Nothing of a stream or of an answer.
		{"with a status", "denied", refusal(r, "pam.stream", "open", "exec", podPath+"/exec", map[string]any{"http.response.status_code": 403}), "http.response.status_code:unexpected"},
		{"with a session id", "denied", refusal(r, "pam.stream", "open", "exec", podPath+"/exec", map[string]any{"krateo.audit.pam.session_id": "00000000-0000-4000-8000-0000000000aa"}), "krateo.audit.pam.session_id:unexpected"},
		{"with a content key", "denied", refusal(r, "pam.stream", "open", "exec", podPath+"/exec", map[string]any{"krateo.audit.content.object_key": keyCast}), "krateo.audit.content.object_key:unexpected"},
		{"with a capture", "denied", refusal(r, "pam.stream", "open", "exec", podPath+"/exec", map[string]any{"krateo.audit.content.capture": "complete"}), "krateo.audit.content.capture:unexpected"},
		{"with a duration", "denied", mod{set: refusal(r, "pam.stream", "open", "exec", podPath+"/exec", map[string]any{"krateo.audit.duration_ms": 5}).set}, "krateo.audit.duration_ms:unexpected"},
		// The path must derive the subresource the record names, and a stream subresource is a stream.
		{"a subresource the path does not derive", "denied", refusal(r, "pam.request", "request", "proxy", podPath+"/status", nil), "url.path:unexpected"},
		{"exec named on a request record", "denied", refusal(r, "pam.request", "request", "exec", podPath+"/exec", nil), subKey + ":unexpected"},
		// A refusal is the one denied shape that names a stream subresource with no session; any other denial still needs one.
		{"another denial of a stream, with no session id", "denied", mod{set: map[string]any{"krateo.action": "pam.stream", "krateo.audit.record_phase": "open", subKey: "exec", "url.path": podPath + "/exec"}, del: []string{"krateo.audit.duration_ms"}}, "krateo.audit.pam.session_id:missing"},
	})
}

const krateoMissing = subKey + ":missing"

// Through strict Emit the shape is written intact, and EmitChecked says so.
func TestEmitPAM_ARefusalBeforeAStreamIsWrittenIntact(t *testing.T) {
	for name, mutate := range map[string]func(*audit.Event){
		"exec stream": func(e *audit.Event) {
			e.Action, e.RecordPhase, e.Subresource, e.URLPath = audit.ActionPAMStream, "open", "exec", podPath+"/exec"
		},
		"attach stream": func(e *audit.Event) {
			e.Action, e.RecordPhase, e.Subresource, e.URLPath = audit.ActionPAMStream, "open", "attach", podPath+"/attach"
		},
		"portforward stream": func(e *audit.Event) {
			e.Action, e.RecordPhase, e.Subresource, e.URLPath = audit.ActionPAMStream, "open", "portforward", podPath+"/portforward"
		},
		"log stream": func(e *audit.Event) {
			e.Action, e.RecordPhase, e.Subresource, e.URLPath = audit.ActionPAMStream, "open", "log", podPath+"/log"
		},
		"log request":   func(e *audit.Event) { e.Subresource, e.URLPath = "log", podPath+"/log" },
		"proxy request": func(e *audit.Event) { e.Subresource, e.URLPath = "proxy", podPath+"/proxy/x/y" },
	} {
		ev := deniedEvent()
		ev.Duration = nil
		ev.DenialReason = audit.DenialReasonSubresourceNotAllowed
		mutate(&ev)
		err, attrs := emitCheckedRecord(t, audit.WriterPAM, ev)
		if err != nil {
			t.Errorf("%s: EmitChecked returned %v", name, err)
		}
		if got := audit.Check(audit.WriterPAM, attrs); len(got) > 0 {
			t.Errorf("%s: the record does not conform: %s", name, shown(got))
		}
		if hasKey(attrs, audit.KeyIncomplete) {
			t.Errorf("%s: something was omitted or marked", name)
		}
	}
}

// upgrade_not_allowed and protocol_not_allowed are refusals before a stream as
// well, and the three are pinned alike: denied only, no stream id, content,
// duration or status; the subresource optional, and agreeing with the path when
// named (round 3, owner's last addition).
func TestPAM_UpgradeAndProtocolRefusalsHaveTheSameShape(t *testing.T) {
	for _, r := range []string{"upgrade_not_allowed", "protocol_not_allowed"} {
		stream := func(more map[string]any) mod {
			return refusal(r, "pam.stream", "open", "exec", podPath+"/exec", more)
		}
		runRecs(t, []rec{
			{r + ": a denied request with a subresource", "denied", refusal(r, "pam.request", "request", "proxy", podPath+"/proxy/x", nil), "OK"},
			{r + ": a denied request without one", "denied", refusal(r, "pam.request", "request", "", podPath, nil), "OK"},
			{r + ": a denied stream", "denied", stream(nil), "OK"},
			{r + ": on a success", "denied", refusal(r, "pam.request", "request", "", podPath, map[string]any{"krateo.audit.outcome": "success", "http.response.status_code": 200, "krateo.audit.token.audience": "pam-hop"}), subDenial + ":unexpected"},
			{r + ": on a failure", "denied", refusal(r, "pam.request", "request", "", podPath, map[string]any{"krateo.audit.outcome": "failure", "http.response.status_code": 500, "krateo.audit.token.audience": "pam-hop"}), subDenial + ":unexpected"},
			{r + ": with a status", "denied", stream(map[string]any{"http.response.status_code": 403}), "http.response.status_code:unexpected"},
			{r + ": with a session id", "denied", stream(map[string]any{"krateo.audit.pam.session_id": "00000000-0000-4000-8000-0000000000aa"}), "krateo.audit.pam.session_id:unexpected"},
			{r + ": with a content key", "denied", stream(map[string]any{"krateo.audit.content.object_key": keyCast}), "krateo.audit.content.object_key:unexpected"},
			{r + ": with a capture", "denied", stream(map[string]any{"krateo.audit.content.capture": "complete"}), "krateo.audit.content.capture:unexpected"},
			{r + ": with a duration", "denied", mod{set: stream(map[string]any{"krateo.audit.duration_ms": 5}).set}, "krateo.audit.duration_ms:unexpected"},
			{r + ": a subresource the path does not derive", "denied", refusal(r, "pam.request", "request", "proxy", podPath+"/status", nil), "url.path:unexpected"},
		})
		for name, mutate := range map[string]func(*audit.Event){
			"request with a subresource": func(e *audit.Event) { e.Subresource, e.URLPath = "proxy", podPath+"/proxy/x" },
			"request without one":        func(e *audit.Event) {},
			"stream": func(e *audit.Event) {
				e.Action, e.RecordPhase, e.Subresource, e.URLPath = audit.ActionPAMStream, "open", "exec", podPath+"/exec"
			},
		} {
			ev := deniedEvent()
			ev.Duration = nil
			ev.DenialReason = r
			mutate(&ev)
			err, attrs := emitCheckedRecord(t, audit.WriterPAM, ev)
			if err != nil || hasKey(attrs, audit.KeyIncomplete) || len(audit.Check(audit.WriterPAM, attrs)) > 0 {
				t.Errorf("%s, %s: written intact: err=%v marked=%v violations=%v", r, name, err, hasKey(attrs, audit.KeyIncomplete), audit.Check(audit.WriterPAM, attrs))
			}
		}
	}
}

// A stream the proxy ended mid-session (a grant revoked or expired) closes as a
// failure or a success, never as a denial: its close keeps its session id, its
// duration and its recording reference, and conforms. A close that is denied
// does not conform today, whichever the reason: the refusal reasons are
// written before any stream exists, as the open or the request record.
func TestEmitPAM_ACloseOfAStreamCutMidSessionKeepsItsReferences(t *testing.T) {
	for name, capture := range map[string]string{"capped": audit.ContentCaptureTerminatedAtCap, "failed capture": audit.ContentCaptureFailed, "complete": audit.ContentCaptureComplete} {
		ev := closeEvent()
		ev.Outcome, ev.StatusCode, ev.TokenAudience = audit.OutcomeFailure, 500, ""
		ev.Content.Capture = capture
		if capture == audit.ContentCaptureFailed {
			ev.Content.ObjectKey, ev.Content.SHA256 = "", ""
		}
		err, attrs := emitCheckedRecord(t, audit.WriterPAM, ev)
		if err != nil || len(audit.Check(audit.WriterPAM, attrs)) > 0 || hasKey(attrs, audit.KeyIncomplete) {
			t.Errorf("%s: err=%v violations=%v", name, err, audit.Check(audit.WriterPAM, attrs))
		}
		for _, k := range []string{audit.KeyPAMSessionID, audit.KeyDurationMS, audit.KeyContentCapture} {
			if !hasKey(attrs, k) {
				t.Errorf("%s: %s is absent", name, k)
			}
		}
	}
	// A denied close is no shape the schema allows, for any reason.
	var recs []rec
	for _, r := range []string{"grant_not_active", "grant_not_approved", "subresource_not_allowed", "upgrade_not_allowed", "protocol_not_allowed"} {
		recs = append(recs, rec{"a denied close, " + r, "denied", mod{set: map[string]any{subDenial: r, "krateo.action": "pam.stream", "krateo.audit.record_phase": "close", subKey: "exec",
			"krateo.audit.pam.session_id": "00000000-0000-4000-8000-0000000000aa", "url.path": podPath + "/exec"}}, "krateo.audit.record_phase:unexpected"})
	}
	runRecs(t, recs)
}

// A pam.replay is a read of a stored recording: it has no subresource and no
// upgrade, so none of the three refusals before a stream is a value of its
// denial reason (the schema's per-action set, not a rule in code). Any other
// denial reason of a replay, and each of the three on a request or a stream,
// still conform.
func TestPAM_NoRefusalBeforeAStreamOnAReplay(t *testing.T) {
	deniedReplay := func(reason string) mod {
		return mod{set: map[string]any{"krateo.audit.outcome": "denied", subDenial: reason},
			del: []string{"http.response.status_code", "krateo.audit.token.audience", "krateo.audit.content.object_key", "krateo.audit.content.check", "krateo.audit.content.given_head_sha256", "krateo.audit.affected_user.name"}}
	}
	var recs []rec
	for _, r := range []string{"subresource_not_allowed", "upgrade_not_allowed", "protocol_not_allowed"} {
		recs = append(recs,
			rec{"a denied replay with " + r, "replay", deniedReplay(r), subDenial + ":bad-enum"},
			rec{r + " on a request still conforms", "denied", refusal(r, "pam.request", "request", "proxy", podPath+"/proxy/x", nil), "OK"},
			rec{r + " on a stream still conforms", "denied", refusal(r, "pam.stream", "open", "exec", podPath+"/exec", nil), "OK"},
		)
	}
	// The controls: the three still conform on a request and a stream (TestPAM_SubresourceNotAllowed
	// and TestPAM_UpgradeAndProtocolRefusalsHaveTheSameShape hold the rows), and every other denial of a replay does.
	for _, r := range []string{"grant_not_active", "grant_not_approved", "credential_invalid", "credential_mismatch", "audience_missing"} {
		m := deniedReplay(r)
		if slices.Contains(audit.GrantUnreadReasons(), r) {
			m.del = append(m.del, "krateo.audit.pam.grant_id") // v0.23.0: no grant named before the refusal
		}
		recs = append(recs, rec{"a denied replay with " + r, "replay", m, "OK"})
	}
	runRecs(t, recs)
}
