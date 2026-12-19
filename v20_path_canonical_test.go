package audit_test

import (
	"testing"

	"go.opentelemetry.io/otel/attribute"

	"github.com/krateo-platformops/audit"
)

// attrString reports whether attrs has key k with exactly the value v.
func attrString(attrs []attribute.KeyValue, k, v string) bool {
	for _, a := range attrs {
		if string(a.Key) == k {
			return a.Value.Type() == attribute.STRING && a.Value.AsString() == v
		}
	}
	return false
}

const notCanonical = "path_not_canonical"

// path_not_canonical (v0.20.0): the proxy refused a request path that is not in
// canonical form, before it read anything else. The shape is the other
// refusals before a stream: denied only, no stream id, content, duration or
// status; valid on pam.request and pam.stream, not on pam.replay.
func TestPAM_PathNotCanonical(t *testing.T) {
	noObject := []string{"k8s.namespace.name", "krateo.audit.object_ref.api_version", "krateo.audit.object_ref.resource", "krateo.audit.object_ref.name"}
	req := func(path string, more map[string]any) mod {
		return refusal(notCanonical, "pam.request", "request", "", path, more, noObject...)
	}
	stream := func(path string, more map[string]any) mod {
		return refusal(notCanonical, "pam.stream", "open", "", path, more, noObject...)
	}
	var recs []rec
	// Each class of non-canonical path, on a request and on a stream, written as received.
	for name, p := range map[string]string{
		"an empty segment":                 "/api/v1/namespaces/tenant-a//pods/web-0",
		"a doubled leading slash":          "//api/v1/pods",
		"a doubled trailing slash":         "/api/v1/pods//",
		"a dot segment":                    "/api/v1/namespaces/tenant-a/./pods/web-0",
		"a dot-dot segment":                "/api/v1/namespaces/tenant-a/../tenant-b/pods/web-0",
		"a trailing dot-dot":               "/api/v1/namespaces/tenant-a/pods/..",
		"an encoded slash":                 "/api/v1/namespaces/tenant-a/pods/web-0%2fexec",
		"an encoded slash, upper case":     "/api/v1/namespaces/tenant-a/pods/web-0%2Fexec",
		"an encoded dot":                   "/api/v1/namespaces/tenant-a/pods/%2e%2e/web-0",
		"an encoded dot, upper case":       "/api/v1/namespaces/tenant-a/pods/%2E/web-0",
		"an encoded dot in a longer name":  "/api/v1/namespaces/tenant-a/pods/web%2e0",
		"a legacy proxy path with a dot":   "/api/v1/proxy/namespaces/tenant-a/pods/web-0/../x",
		"a path the reader does not read":  "/healthz/../metrics",
		"a prefix with an empty segment":   "/k8s//clusters/c1/api/v1/pods",
		"a stream path with an empty part": "/api/v1/namespaces/tenant-a/pods/web-0//exec",
	} {
		recs = append(recs,
			rec{"a denied request, " + name, "denied", req(p, nil), "OK"},
			rec{"a denied stream, " + name, "denied", stream(p, nil), "OK"},
			rec{"an answered request, " + name, "req", mod{set: map[string]any{"url.path": p}, del: noObject}, "url.path:unexpected"},
			rec{"an answered stream, " + name, "open", mod{set: map[string]any{"url.path": p}}, "url.path:unexpected"},
			rec{"a replay, " + name, "replay", mod{set: map[string]any{"url.path": p}}, "url.path:unexpected"},
			// A refusal for another reason makes no claim about the path.
			rec{"a denial for another reason, " + name, "denied", mod{set: map[string]any{"url.path": p}, del: noObject}, "OK"},
		)
	}
	// Canonical forms the proxy does not refuse: one leading and one trailing slash, a prefix, a version called like a dot name.
	for name, p := range map[string]string{
		"a trailing slash":             "/api/v1/namespaces/tenant-a/pods/web-0/",
		"a prefix":                     "/k8s/clusters/c1/api/v1/namespaces/tenant-a/pods/web-0",
		"a name with dots":             "/api/v1/namespaces/tenant-a/pods/web.0.a",
		"a name that starts with dots": "/api/v1/namespaces/tenant-a/pods/..web",
		"a percent-encoded letter":     "/api/v1/namespaces/tenant-a/pods/%77eb-0",
		"an encoded percent sign":      "/api/v1/namespaces/tenant-a/pods/web%252e0",
		"the root":                     "/",
	} {
		recs = append(recs,
			rec{"a denied request with " + name + " and path_not_canonical", "denied", req(p, nil), subDenial + ":unexpected"},
			rec{"an answered request with " + name, "req", mod{set: map[string]any{"url.path": p}, del: noObject}, "OK"},
		)
	}
	// The shape of the refusal.
	p := "/api/v1/namespaces/tenant-a//pods/web-0"
	recs = append(recs,
		rec{"on a success", "denied", req(p, map[string]any{"krateo.audit.outcome": "success", "http.response.status_code": 200, "krateo.audit.token.audience": "pam-hop"}), subDenial + ":unexpected"},
		rec{"on a failure", "denied", req(p, map[string]any{"krateo.audit.outcome": "failure", "http.response.status_code": 500, "krateo.audit.token.audience": "pam-hop"}), subDenial + ":unexpected"},
		rec{"with a status", "denied", stream(p, map[string]any{"http.response.status_code": 403}), "http.response.status_code:unexpected"},
		rec{"with a session id", "denied", stream(p, map[string]any{"krateo.audit.pam.session_id": "00000000-0000-4000-8000-0000000000aa"}), "krateo.audit.pam.session_id:unexpected"},
		rec{"with a content key", "denied", stream(p, map[string]any{"krateo.audit.content.object_key": keyCast}), "krateo.audit.content.object_key:unexpected"},
		rec{"with a capture", "denied", stream(p, map[string]any{"krateo.audit.content.capture": "complete"}), "krateo.audit.content.capture:unexpected"},
		rec{"with a duration", "denied", mod{set: stream(p, map[string]any{"krateo.audit.duration_ms": 5}).set, del: noObject}, "krateo.audit.duration_ms:unexpected"},
		rec{"a denied replay", "replay", mod{set: map[string]any{"krateo.audit.outcome": "denied", subDenial: notCanonical, "url.path": p},
			del: []string{"http.response.status_code", "krateo.audit.token.audience", "krateo.audit.content.object_key"}}, subDenial + ":bad-enum"},
		rec{"a denied close", "denied", mod{set: map[string]any{subDenial: notCanonical, "krateo.action": "pam.stream", "krateo.audit.record_phase": "close", subKey: "exec",
			"krateo.audit.pam.session_id": "00000000-0000-4000-8000-0000000000aa", "url.path": p}}, "krateo.audit.record_phase:unexpected"},
	)
	runRecs(t, recs)
}

// url.path is written as received when it passes its format, and otherwise
// omitted and marked: the strict writer never writes a value its format refuses.
func TestEmitPAM_PathNotCanonicalWritesThePathAsReceived(t *testing.T) {
	for _, p := range []string{"/api/v1/namespaces/tenant-a//pods/web-0", "/api/v1/namespaces/a/pods/../../x", "/api/v1/pods/%2e%2E", "//"} {
		ev := deniedEvent()
		ev.Duration, ev.Subresource, ev.DenialReason, ev.URLPath = nil, "", audit.DenialReasonPathNotCanonical, p
		ev.Namespace, ev.Version, ev.Resource, ev.ObjectName = "", "", "", ""
		err, attrs := emitCheckedRecord(t, audit.WriterPAM, ev)
		if err != nil || hasKey(attrs, audit.KeyIncomplete) || len(audit.Check(audit.WriterPAM, attrs)) > 0 {
			t.Errorf("%q: err=%v marked=%v violations=%v", p, err, hasKey(attrs, audit.KeyIncomplete), audit.Check(audit.WriterPAM, attrs))
		}
		if !attrString(attrs, audit.KeyURLPath, p) {
			t.Errorf("%q: url.path was not written as received", p)
		}
	}
	// A path its format refuses (a space, a query) is omitted and marked, and the error says so.
	for _, p := range []string{"/api/v1/pods//x y", "/api/v1/pods//x?watch=1"} {
		ev := deniedEvent()
		ev.Duration, ev.Subresource, ev.DenialReason, ev.URLPath = nil, "", audit.DenialReasonPathNotCanonical, p
		ev.Namespace, ev.Version, ev.Resource, ev.ObjectName = "", "", "", ""
		err, attrs := emitCheckedRecord(t, audit.WriterPAM, ev)
		if hasKey(attrs, audit.KeyURLPath) || !hasKey(attrs, audit.KeyIncomplete) {
			t.Errorf("%q: the path is written (%v) or the gap is not marked (%v)", p, hasKey(attrs, audit.KeyURLPath), hasKey(attrs, audit.KeyIncomplete))
		}
		if err == nil {
			t.Errorf("%q: EmitChecked reports no gap", p)
		}
	}
}

// A reason that says the path is not canonical beside a path that is: the
// strict writer omits the reason and marks it, and EmitChecked says so. A
// path omitted for its format leaves the reason alone.
func TestEmitPAM_PathNotCanonicalReasonBesideACanonicalPath(t *testing.T) {
	ev := deniedEvent()
	ev.Duration, ev.Subresource, ev.DenialReason, ev.URLPath = nil, "", audit.DenialReasonPathNotCanonical, "/api/v1/namespaces/tenant-a/pods/web-0"
	err, attrs := emitCheckedRecord(t, audit.WriterPAM, ev)
	if err == nil || hasKey(attrs, audit.KeyDenialReason) || !hasKey(attrs, audit.KeyIncomplete) {
		t.Errorf("the reason beside a canonical path: err=%v reason written=%v marked=%v", err, hasKey(attrs, audit.KeyDenialReason), hasKey(attrs, audit.KeyIncomplete))
	}
}
