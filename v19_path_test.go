package audit_test

import "testing"

// Third review, HIGH-2 and HIGH-3: url.path is judged on what the Kubernetes
// API server derives from it (requestinfo.go), not on how it ends. Nothing
// legitimate is refused, and a stream is a stream whichever way the path is
// spelled and whether or not the record names an object.
func TestPAM_PathIsJudgedOnWhatKubernetesDerives(t *testing.T) {
	const pod = "/api/v1/namespaces/tenant-a/pods/web-0"
	noObject := []string{"k8s.namespace.name", "krateo.audit.object_ref.api_version", "krateo.audit.object_ref.resource", "krateo.audit.object_ref.name",
		"krateo.audit.object_ref.subresource", "krateo.audit.object_ref.container"}
	path := func(p string) map[string]any { return map[string]any{"url.path": p} }
	recs := []rec{
		// Legitimate requests the suffix rule refused.
		{"a pod proxy with a tail", "req", mod{set: map[string]any{"url.path": pod + "/proxy/x/y", "krateo.audit.object_ref.subresource": "proxy"}}, "OK"},
		{"a service proxy", "req", mod{set: map[string]any{"url.path": "/api/v1/namespaces/tenant-a/services/s:80/proxy/", "krateo.audit.object_ref.resource": "services", "krateo.audit.object_ref.name": "s:80", "krateo.audit.object_ref.subresource": "proxy"}}, "OK"},
		{"a node proxy", "req", mod{set: map[string]any{"url.path": "/api/v1/nodes/n1/proxy/stats", "krateo.audit.object_ref.resource": "nodes", "krateo.audit.object_ref.name": "n1", "krateo.audit.object_ref.subresource": "proxy"}, del: []string{"k8s.namespace.name"}}, "OK"},
		{"a trailing slash", "req", mod{set: path(pod + "/")}, "OK"},
		{"a prefix", "req", mod{set: path("/k8s/clusters/c1" + pod)}, "OK"},
		{"doubled slashes: not canonical, and the request was answered (v0.22.0; OK before)", "req", mod{set: path("//api/v1//namespaces/tenant-a/pods//web-0/")}, "url.path:unexpected"},
		{"a get by name that is a list narrowed by a selector", "req", mod{set: map[string]any{"url.path": "/api/v1/namespaces/tenant-a/pods", "krateo.audit.verb": "list"}}, "OK"},
		{"a watch narrowed to one name by a selector", "watch open", mod{set: map[string]any{"krateo.audit.object_ref.name": "web-0"}}, "OK"},
		{"the legacy watch path", "watch open", mod{set: path("/api/v1/watch/namespaces/tenant-a/pods")}, "OK"},
		{"a legacy proxy path", "req", mod{set: path("/api/v1/proxy/namespaces/tenant-a/pods/web-0/x"), del: []string{"krateo.audit.object_ref.subresource"}}, "OK"},
		{"a namespace subresource", "req", mod{set: map[string]any{"url.path": "/api/v1/namespaces/tenant-a/status", "krateo.audit.object_ref.resource": "namespaces", "krateo.audit.object_ref.name": "tenant-a", "krateo.audit.object_ref.subresource": "status"}}, "OK"},
		{"a log request, which is not recorded", "req", mod{set: map[string]any{"url.path": pod + "/log", "krateo.audit.object_ref.subresource": "log"}}, "OK"},
		// The exception for a selector is exactly that.
		{"a name the path does not carry, on a get", "req", mod{set: map[string]any{"url.path": "/api/v1/namespaces/tenant-a/pods"}}, "url.path:unexpected"},
		{"a name the path does not carry, behind the legacy watch form", "watch open", mod{set: map[string]any{"url.path": "/api/v1/watch/namespaces/tenant-a/pods", "krateo.audit.object_ref.name": "web-0"}}, "url.path:unexpected"},
		{"a name the path does not carry, on a subresource", "req", mod{set: map[string]any{"url.path": "/api/v1/namespaces/tenant-a/pods", "krateo.audit.verb": "list", "krateo.audit.object_ref.subresource": "status"}}, "url.path:unexpected"},
		// A path that is not an API path claims nothing.
		{"no claim: a session path", "replay", mod{}, "OK"},
		{"no claim: nothing after the verb", "req", mod{set: path("/api/v1/watch")}, "OK"},
		// Streams, with no object named at all.
		{"exec with no object, as a request", "req", mod{set: path(pod + "/exec"), del: noObject}, "url.path:unexpected"},
		{"exec with a trailing slash, no object", "req", mod{set: path(pod + "/exec/"), del: noObject}, "url.path:unexpected"},
		{"exec with a doubled slash, no object", "req", mod{set: path("/api/v1/namespaces/tenant-a/pods/web-0//exec"), del: noObject}, "url.path:unexpected"},
		{"exec behind a prefix, no object", "req", mod{set: path("/k8s/clusters/c1" + pod + "/exec"), del: noObject}, "url.path:unexpected"},
		{"exec percent-encoded, no object", "req", mod{set: path(pod + "/%65xec"), del: noObject}, "url.path:unexpected"},
		{"exec with a tail, no object", "req", mod{set: path(pod + "/exec/x"), del: noObject}, "url.path:unexpected"},
		{"attach, no object, as a request", "req", mod{set: path(pod + "/attach"), del: noObject}, "url.path:unexpected"},
		{"portforward, no object, as a request", "req", mod{set: path(pod + "/portforward"), del: noObject}, "url.path:unexpected"},
		{"log, no object, as a request", "req", mod{set: path(pod + "/log"), del: noObject}, "url.path:unexpected"},
		{"a watch on an exec path with a trailing slash, no object", "watch open", mod{set: path(pod + "/exec/"), del: noObject}, "url.path:unexpected"},
		{"a watch on an attach path, no object", "watch open", mod{set: path(pod + "/attach"), del: noObject}, "url.path:unexpected"},
		{"a replay of an exec path", "replay", mod{set: path(pod + "/exec")}, "url.path:unexpected"},
		{"exec through the proxy subresource is a proxy, not an exec", "req", mod{set: path(pod + "/proxy/exec"), del: noObject}, "OK"},
		{"exec through the legacy proxy path is no subresource", "req", mod{set: path("/api/v1/proxy/namespaces/tenant-a/pods/web-0/exec"), del: noObject}, "OK"},
		{"EXEC is not a stream", "req", mod{set: path(pod + "/EXEC"), del: noObject}, "OK"},
		{"a pod named exec, no object", "req", mod{set: path("/api/v1/namespaces/tenant-a/pods/exec"), del: noObject}, "OK"},
		// A stream the record names, on a path that says another.
		{"an exec stream on a path that does not end in exec", "open", mod{set: path(pod)}, "url.path:unexpected"},
		{"an exec stream whose path says attach", "open", mod{set: path(pod + "/attach")}, "url.path:unexpected"},
		{"an exec stream whose path has a trailing slash", "open", mod{set: path(pod + "/exec/")}, "OK"},
	}
	runRecs(t, recs)
}
