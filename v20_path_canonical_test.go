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

// path_not_canonical (v0.22.0): the proxy refused a request path that is not in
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

// The legacy proxy form (`/api/{v}/proxy/...`, verb proxy, no subresource in
// the path, exactly as RequestInfo reads it): a DENIED record may name the
// subresource `proxy`, because both forms reach the API server's proxy
// handler. Nowhere else.
func TestPAM_LegacyProxyPathAndTheSubresourceProxy(t *testing.T) {
	const legacy = "/api/v1/proxy/namespaces/tenant-a/pods/web-0/x"
	served := func(sub string) mod {
		m := mod{set: map[string]any{"url.path": legacy}}
		if sub == "" {
			m.del = []string{subKey}
		} else {
			m.set[subKey] = sub
		}
		return m
	}
	recs := []rec{
		// (1) The refusal of the legacy form names proxy, for any denial.
		{"a refused legacy proxy path names proxy", "denied", refusal("subresource_not_allowed", "pam.request", "request", "proxy", legacy, nil), "OK"},
		{"a denial for another reason names proxy", "denied", mod{set: map[string]any{"url.path": legacy, subKey: "proxy"}}, "OK"},
		{"a denial for another reason naming no subresource", "denied", mod{set: map[string]any{"url.path": legacy}, del: []string{subKey}}, "OK"},
		// (2) The same denied record naming another subresource is refused.
		{"a refused legacy proxy path naming status", "denied", refusal("subresource_not_allowed", "pam.request", "request", "status", legacy, nil), "url.path:unexpected"},
		{"a refused legacy proxy path naming log", "denied", refusal("subresource_not_allowed", "pam.request", "request", "log", legacy, nil), "url.path:unexpected"},
		{"a denial for another reason naming status", "denied", mod{set: map[string]any{"url.path": legacy, subKey: "status"}}, "url.path:unexpected"},
		// (3) A record that was not denied: the subresource is what the path derives, none.
		{"a served legacy proxy path naming proxy", "req", served("proxy"), "url.path:unexpected"},
		{"a served legacy proxy path naming nothing", "req", served(""), "OK"},
		{"a failure on the legacy path naming proxy", "req", mod{set: map[string]any{"url.path": legacy, subKey: "proxy", "krateo.audit.outcome": "failure", "http.response.status_code": 500}}, "url.path:unexpected"},
		// The subresource form of the same request names proxy, as before, on any record.
		{"the subresource form served naming proxy", "req", mod{set: map[string]any{"url.path": podPath + "/proxy/x", subKey: "proxy"}}, "OK"},
		{"the subresource form refused naming proxy", "denied", refusal("subresource_not_allowed", "pam.request", "request", "proxy", podPath+"/proxy/x", nil), "OK"},
		// The watch form is no proxy: the equivalence does not reach it.
		{"a denied legacy watch path naming proxy", "denied", mod{set: map[string]any{"url.path": "/api/v1/watch/namespaces/tenant-a/pods/web-0", subKey: "proxy"}}, "url.path:unexpected"},
	}
	runRecs(t, recs)
}

// Records that conformed under v0.19.0: an answered pam request whose path,
// once the reader collapsed the slashes or decoded it, named the object the
// record names. They are refused now exactly when the path is not canonical,
// and each canonical spelling beside them still conforms.
func TestPAM_ARecordThatConformedBeforeIsRefusedOnlyForANonCanonicalPath(t *testing.T) {
	const base = "/api/v1/namespaces/tenant-a/pods/web-0"
	var recs []rec
	for p, canonical := range map[string]bool{
		base:                      true,
		base + "/":                true,
		"/k8s/clusters/c1" + base: true,
		"/api/v1/namespaces/tenant-a/pods/%77eb-0": true,
		"//api/v1/namespaces/tenant-a/pods/web-0":  false,
		"/api/v1//namespaces/tenant-a/pods/web-0":  false,
		"/api/v1/namespaces/tenant-a//pods/web-0":  false,
		"/api/v1/namespaces/tenant-a/pods//web-0":  false,
		base + "//": false,
		"/api/v1/namespaces/tenant-a/pods/./web-0":    false,
		"/api/v1/namespaces/tenant-a/pods/x/../web-0": false,
		"/api/v1/namespaces/tenant-a/pods/web%2d0":    true,
		"/api/v1/namespaces/tenant-a/pods/web%2e0":    false,
		"/api/v1/namespaces/tenant-a/pods%2fweb-0":    false,
		"/api/v1/namespaces/tenant-a/pods%2Fweb-0":    false,
	} {
		want := "OK"
		if !canonical {
			want = "url.path:unexpected"
		}
		recs = append(recs, rec{"an answered request, path " + p, "req", mod{set: map[string]any{"url.path": p}}, want})
	}
	runRecs(t, recs)
}

// A refusal as path_not_canonical names no object (v0.22.0, pam_path_not_read):
// the proxy refused the path before it read anything from it, so the record
// has no namespace, group, version, resource, name or subresource, and
// url.path as received is the evidence. The same keys stay allowed on the
// other three refusals before a stream, which read the path.
func TestPAM_PathNotCanonicalNamesNoObject(t *testing.T) {
	noObject := []string{"k8s.namespace.name", "krateo.audit.object_ref.api_version", "krateo.audit.object_ref.resource", "krateo.audit.object_ref.name"}
	keys := map[string]any{
		"k8s.namespace.name":                  "tenant-a",
		"krateo.audit.object_ref.api_group":   "apps",
		"krateo.audit.object_ref.api_version": "v1",
		"krateo.audit.object_ref.resource":    "deployments",
		"krateo.audit.object_ref.name":        "web",
		"krateo.audit.object_ref.subresource": "scale",
	}
	const bad = "/apis/apps/v1/namespaces/tenant-a//deployments/web/scale"
	const good = "/apis/apps/v1/namespaces/tenant-a/deployments/web/scale"
	var recs []rec
	for _, action := range []struct{ name, act, phase string }{{"request", "pam.request", "request"}, {"stream", "pam.stream", "open"}} {
		// Each key alone is unexpected on the reason; the record without any of them is fine.
		recs = append(recs, rec{"no object, as a " + action.name, "denied", refusal(notCanonical, action.act, action.phase, "", bad, nil, noObject...), "OK"})
		for k, v := range keys {
			recs = append(recs, rec{k + " on path_not_canonical, as a " + action.name, "denied", refusal(notCanonical, action.act, action.phase, "", bad, map[string]any{k: v}, noObject...), k + ":unexpected"})
		}
		// The whole derived object beside the path: every key is reported.
		recs = append(recs, rec{"the whole object on path_not_canonical, as a " + action.name, "denied", refusal(notCanonical, action.act, action.phase, "", bad, keys), "k8s.namespace.name:unexpected krateo.audit.object_ref.api_group:unexpected krateo.audit.object_ref.api_version:unexpected krateo.audit.object_ref.resource:unexpected krateo.audit.object_ref.name:unexpected krateo.audit.object_ref.subresource:unexpected"})
	}
	// Controls: the same keys on the three other refusals before a stream are allowed (they read the path).
	for _, r := range []string{"subresource_not_allowed", "upgrade_not_allowed", "protocol_not_allowed"} {
		recs = append(recs, rec{"the whole object on " + r + ", as a request", "denied", refusal(r, "pam.request", "request", "scale", good, keys), "OK"})
	}
	// A record denied for any other reason, with the same object, is still fine.
	other := refusal("grant_not_active", "pam.request", "request", "scale", good, keys)
	other.del = nil // a denial that is not a refusal before a stream keeps its duration
	recs = append(recs, rec{"the whole object on a denial for another reason", "denied", other, "OK"})
	runRecs(t, recs)
}
