package audit

import "testing"

// The derivation of an object from a URL path: the cases of
// requestinfo_test.go of kubernetes/kubernetes at v1.31.0 (the path-derived
// fields; a name a selector gives is not in a path), the paths of the third
// review's probes, and the owner's rules (prefix, slashes, no claim).
func TestKubePath(t *testing.T) {
	type want struct{ ns, res, name, sub, verb string }
	for _, tc := range []struct {
		why, path string
		ok        bool
		w         want
	}{
		// Kubernetes' own: resource paths.
		{"k8s: namespaces list", "/api/v1/namespaces", true, want{"", "namespaces", "", "", ""}},
		{"k8s: a namespace", "/api/v1/namespaces/other", true, want{"other", "namespaces", "other", "", ""}},
		{"k8s: pods of a namespace", "/api/v1/namespaces/other/pods", true, want{"other", "pods", "", "", ""}},
		{"k8s: a pod", "/api/v1/namespaces/other/pods/foo", true, want{"other", "pods", "foo", "", ""}},
		{"k8s: pods of every namespace", "/api/v1/pods", true, want{"", "pods", "", "", ""}},
		// Special verbs.
		{"k8s: proxy", "/api/v1/proxy/namespaces/other/pods/foo", true, want{"other", "pods", "foo", "", "proxy"}},
		{"k8s: proxy with a tail", "/api/v1/proxy/namespaces/other/pods/foo/subpath/not/a/subresource", true, want{"other", "pods", "foo", "", "proxy"}},
		{"proxy, named group (RequestInfo reads the special verb after the version for any prefix)", "/apis/apps/v1/proxy/namespaces/other/deployments/foo/x", true, want{"other", "deployments", "foo", "", "proxy"}},
		{"k8s: watch", "/api/v1/watch/pods", true, want{"", "pods", "", "", "watch"}},
		{"k8s: watch in a namespace", "/api/v1/watch/namespaces/other/pods", true, want{"other", "pods", "", "", "watch"}},
		{"watch of a name", "/api/v1/watch/namespaces/other/pods/foo", true, want{"other", "pods", "foo", "", "watch"}},
		// Subresources.
		{"k8s: status", "/api/v1/namespaces/other/pods/foo/status", true, want{"other", "pods", "foo", "status", ""}},
		{"k8s: proxy subresource and its tail", "/api/v1/namespaces/other/pods/foo/proxy/subpath", true, want{"other", "pods", "foo", "proxy", ""}},
		{"k8s: finalize of a namespace", "/api/v1/namespaces/other/finalize", true, want{"other", "namespaces", "other", "finalize", ""}},
		{"k8s: status of a namespace", "/api/v1/namespaces/other/status", true, want{"other", "namespaces", "other", "status", ""}},
		{"a namespace subresource with a tail", "/api/v1/namespaces/other/status/x", true, want{"other", "namespaces", "other", "status", ""}},
		{"a resource that only starts like one", "/api/v1/namespaces/other/statuses/x", true, want{"other", "statuses", "x", "", ""}},
		// Groups and versions.
		{"k8s: a group", "/apis/extensions/v1beta3/namespaces/other/pods", true, want{"other", "pods", "", "", ""}},
		{"k8s: scale", "/apis/apps/v1/namespaces/a/deployments/d/scale", true, want{"a", "deployments", "d", "scale", ""}},
		{"aggregated API", "/apis/metrics.k8s.io/v1beta1/namespaces/a/pods/p", true, want{"a", "pods", "p", "", ""}},
		{"cluster-scoped", "/api/v1/nodes/n1", true, want{"", "nodes", "n1", "", ""}},
		// What the apiserver treats as a stream, and what only looks like one.
		{"exec", "/api/v1/namespaces/a/pods/p/exec", true, want{"a", "pods", "p", "exec", ""}},
		{"exec, trailing slash", "/api/v1/namespaces/a/pods/p/exec/", true, want{"a", "pods", "p", "exec", ""}},
		{"exec, doubled slash is not canonical (v0.22.0: collapsed before)", "/api/v1/namespaces/a/pods/p//exec", false, want{}},
		{"exec, percent-encoded", "/api/v1/namespaces/a/pods/p/%65xec", true, want{"a", "pods", "p", "exec", ""}},
		{"exec, behind a prefix", "/k8s/clusters/c1/api/v1/namespaces/a/pods/p/exec", true, want{"a", "pods", "p", "exec", ""}},
		{"exec, behind a prefix and slashes is not canonical (v0.22.0: collapsed before)", "//k8s//clusters/c1/api/v1/namespaces/a/pods/p/exec//", false, want{}},
		{"exec, behind a prefix and one trailing slash", "/k8s/clusters/c1/api/v1/namespaces/a/pods/p/exec/", true, want{"a", "pods", "p", "exec", ""}},
		{"an exec tail is still exec", "/api/v1/namespaces/a/pods/p/exec/x", true, want{"a", "pods", "p", "exec", ""}},
		{"exec via a proxy subresource is proxy", "/api/v1/namespaces/a/pods/p/proxy/exec", true, want{"a", "pods", "p", "proxy", ""}},
		{"exec via the proxy verb is no subresource", "/api/v1/proxy/namespaces/a/pods/p/exec", true, want{"a", "pods", "p", "", "proxy"}},
		{"EXEC is not exec", "/api/v1/namespaces/a/pods/p/EXEC", true, want{"a", "pods", "p", "EXEC", ""}},
		{"a pod named exec", "/api/v1/namespaces/a/pods/exec", true, want{"a", "pods", "exec", "", ""}},
		{"a namespace named exec", "/api/v1/namespaces/exec/pods/p", true, want{"exec", "pods", "p", "", ""}},
		{"a pod named log, its log", "/api/v1/namespaces/a/pods/log/log", true, want{"a", "pods", "log", "log", ""}},
		{"log", "/api/v1/namespaces/a/pods/p/log", true, want{"a", "pods", "p", "log", ""}},
		{"attach", "/api/v1/namespaces/a/pods/p/attach", true, want{"a", "pods", "p", "attach", ""}},
		{"portforward", "/api/v1/namespaces/a/pods/p/portforward", true, want{"a", "pods", "p", "portforward", ""}},
		// Proxies with tails, names with colons, trailing slashes.
		{"a pod proxy with a tail", "/api/v1/namespaces/a/pods/p/proxy/x/y", true, want{"a", "pods", "p", "proxy", ""}},
		{"a service proxy", "/api/v1/namespaces/a/services/s:80/proxy/", true, want{"a", "services", "s:80", "proxy", ""}},
		{"a node proxy", "/api/v1/nodes/n1/proxy/stats", true, want{"", "nodes", "n1", "proxy", ""}},
		{"a trailing slash", "/api/v1/namespaces/a/pods/p/", true, want{"a", "pods", "p", "", ""}},
		// A prefix that is itself called api: the first segment starts the path.
		{"a version called api", "/api/api/v1/namespaces/a/pods", true, want{"", "v1", "namespaces", "a", ""}},
		// No claim.
		{"the root", "/", false, want{}},
		{"empty", "", false, want{}},
		{"k8s: just a version", "/api/version/", false, want{}},
		{"k8s: just prefix, group and version", "/apis/group/version/", false, want{}},
		{"k8s: bad prefix", "/badprefix/version/resource", false, want{}},
		{"k8s: a group missing", "/apis/version/resource", false, want{}},
		{"k8s: group without enough steps", "/apis/extensions/v1beta1", false, want{}},
		{"k8s: one step", "/api", false, want{}},
		{"watch with nothing after it", "/api/v1/watch", false, want{}},
		{"proxy with nothing after it", "/api/v1/proxy", false, want{}},
		{"a session path", "/sessions/00000000-0000-4000-8000-0000000000aa/replay", false, want{}},
		{"a health check", "/healthz", false, want{}},
		{"apis is not api", "/apis/v1/namespaces", false, want{}},
	} {
		got, ok := parseKubePath(tc.path)
		if ok != tc.ok {
			t.Errorf("%s: %q parses = %v, want %v", tc.why, tc.path, ok, tc.ok)
			continue
		}
		if g := (want{got.Namespace, got.Resource, got.Name, got.Subresource, got.Verb}); ok && g != tc.w {
			t.Errorf("%s: %q = %+v, want %+v", tc.why, tc.path, g, tc.w)
		}
	}
}
