package audit_test

import "testing"

// Round 3, owner's decisions on log and on a prefix. A path that derives log
// must name log, as a request or as a stream; a log stream's open may answer
// 200 or 101, an exec open only 101; a watch or a replay on a log path is
// refused. A prefix containing an api segment is a documented non-detection.
func TestPAM_LogPathsAndTheLimitOfThePrefix(t *testing.T) {
	const logPath = "/api/v1/namespaces/tenant-a/pods/web-0/log"
	set := func(kv ...any) map[string]any {
		m := map[string]any{}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i].(string)] = kv[i+1]
		}
		return m
	}
	noObject := []string{"k8s.namespace.name", "krateo.audit.object_ref.api_version", "krateo.audit.object_ref.resource", "krateo.audit.object_ref.name"}
	runRecs(t, []rec{
		{"log as a request", "req", mod{set: set("url.path", logPath, "krateo.audit.object_ref.subresource", "log")}, "OK"},
		{"log as a stream open, 200", "log open", mod{set: set("http.response.status_code", 200)}, "OK"},
		{"log as a stream open, 101", "log open", mod{set: set("http.response.status_code", 101)}, "OK"},
		{"a log path with no subresource named, as a request", "req", mod{set: set("url.path", logPath)}, "url.path:unexpected"},
		{"a log path with no subresource named, as a stream", "log open", mod{del: []string{"krateo.audit.object_ref.subresource"}}, "ANY"},
		{"a log path named as attach, as a request", "req", mod{set: set("url.path", logPath, "krateo.audit.object_ref.subresource", "attach")}, "ANY"},
		{"a log path named as exec, as a stream", "log open", mod{set: set("krateo.audit.object_ref.subresource", "exec")}, "ANY"},
		{"an exec open that answers 200", "open", mod{set: set("http.response.status_code", 200)}, "http.response.status_code:unexpected"},
		{"a watch on a log path", "watch open", mod{set: set("url.path", logPath)}, "url.path:unexpected"},
		{"a replay on a log path", "replay", mod{set: set("url.path", logPath)}, "url.path:unexpected"},
		// The limit, pinned: the path is read from its first api segment, so a prefix that
		// itself contains one is not judged. A future change that claims to fix this
		// must change this row (and the usage text that says it is a limit).
		{"NON-DETECTION: an exec path behind a prefix with an api segment, as a plain read", "req", mod{set: set("url.path", "/api/gw/api/v1/namespaces/a/pods/p/exec"), del: noObject}, "OK"},
	})
}
