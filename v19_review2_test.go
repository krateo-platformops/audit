package audit_test

import (
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/audit"
	"go.opentelemetry.io/otel/attribute"
)

// The second review of #57 (v0.19.0): HIGH-1 (strict emit), HIGH-2 (the path
// and the subresource agree), MEDIUM-1 to MEDIUM-4 and LOW-1 to LOW-4. The
// probes of the reviewer (zz_* in its clone) are adopted here as assertions:
// the table below is its probe 2 to 4, the hostile-value matrix its probe 1,
// the fuzz is v19_fuzz_test.go.

// mod edits a record: set replaces or adds a key, del removes one.
type mod struct {
	set map[string]any
	del []string
}

func apply(base []attribute.KeyValue, m mod) []attribute.KeyValue {
	var out []attribute.KeyValue
	for _, kv := range base {
		k := string(kv.Key)
		if _, ok := m.set[k]; ok || slices.Contains(m.del, k) {
			continue
		}
		out = append(out, kv)
	}
	keys := make([]string, 0, len(m.set))
	for k := range m.set {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		switch x := m.set[k].(type) {
		case string:
			out = append(out, attribute.String(k, x))
		case int:
			out = append(out, attribute.Int64(k, int64(x)))
		case []string:
			out = append(out, attribute.StringSlice(k, x))
		}
	}
	return out
}

// shown is Check's result as "key:reason" words.
func shown(vs []audit.Violation) string {
	if len(vs) == 0 {
		return "OK"
	}
	var s []string
	for _, v := range vs {
		s = append(s, v.Key+":"+string(v.Reason))
	}
	return strings.Join(s, " ")
}

const (
	keyCast = "sessions/2026/12/17/66666666-7777-4888-8999-aaaaaaaaaaaa.cast"
	keyPfwd = "sessions/2026/12/17/66666666-7777-4888-8999-aaaaaaaaaaaa.pfwd"
)

// shapes are the pam records Emit writes for a valid event of each kind.
func shapes(t *testing.T) map[string][]attribute.KeyValue {
	t.Helper()
	pf := closeEvent()
	pf.Subresource, pf.Container, pf.URLPath = "portforward", "", "/api/v1/namespaces/tenant-a/pods/web-0/portforward"
	pf.Content.ObjectKey = keyPfwd
	pf.Content.Bytes = audit.ContentBytes{Forward: audit.Int64(10)}
	watch := pamEvent(audit.ActionPAMStream, audit.RecordPhaseOpen, "watch", "GET")
	watch.URLPath = "/api/v1/namespaces/tenant-a/pods"
	watch.ObjectName = ""
	logs := pamEvent(audit.ActionPAMStream, audit.RecordPhaseOpen, "get", "GET")
	logs.URLPath += "/log"
	logs.Subresource, logs.Container = "log", "app"
	status := requestEvent()
	status.URLPath += "/status"
	status.Subresource = "status"
	out := map[string][]attribute.KeyValue{}
	for name, ev := range map[string]audit.Event{
		"req": requestEvent(), "open": streamEvent(audit.RecordPhaseOpen), "close": closeEvent(), "replay": replayEvent(),
		"denied": deniedEvent(), "pf close": pf, "watch open": watch, "log open": logs, "status req": status,
	} {
		_, out[name] = emitRecord(t, audit.WriterPAM, ev)
		if vs := audit.Check(audit.WriterPAM, out[name]); len(vs) > 0 {
			t.Fatalf("the %s shape does not conform: %s", name, shown(vs))
		}
	}
	return out
}

// rec is one probe: a shape, an edit, and what Check must say. want is "OK"
// (conforms), "ANY" (some violation), or the words that must all appear.
type rec struct {
	name string
	base string
	m    mod
	want string
}

func runRecs(t *testing.T, recs []rec) {
	t.Helper()
	sh := shapes(t)
	for _, c := range recs {
		got := shown(audit.Check(audit.WriterPAM, apply(sh[c.base], c.m)))
		switch {
		case c.want == "OK" && got != "OK", c.want == "ANY" && got == "OK":
			t.Errorf("%s: want %s, got %s", c.name, c.want, got)
		case c.want != "OK" && c.want != "ANY":
			for _, w := range strings.Fields(c.want) {
				if !strings.Contains(got, w) {
					t.Errorf("%s: want %s in %q", c.name, w, got)
				}
			}
		}
	}
}

// HIGH-2: nothing hides a recorded stream. The path, the subresource, the
// verb and the object agree, and a stream's subresource is a closed set.
func TestPAM_PathSubresourceAndObjectAgree(t *testing.T) {
	var recs []rec
	noContent := mod{del: []string{"krateo.audit.content.object_key", "krateo.audit.content.sha256", "krateo.audit.content.capture",
		"krateo.audit.content.bytes.stdin", "krateo.audit.content.bytes.stdout", "krateo.audit.content.bytes.stderr", "krateo.audit.pam.session_id"}}
	for _, sub := range []string{"Exec", "exec ", "pods/exec", "foo", "port-forward", "status", "proxy", "ephemeralcontainers"} {
		m := mod{set: map[string]any{"krateo.audit.object_ref.subresource": sub}, del: noContent.del}
		recs = append(recs, rec{"an exec path with subresource " + sub + ", no recording", "close", m, "ANY"})
	}
	recs = append(recs,
		rec{"exec path, subresource absent, verb get, no recording", "close", mod{del: append([]string{"krateo.audit.object_ref.subresource"}, noContent.del...)}, "ANY"},
		rec{"a watch on an exec path", "close", mod{set: map[string]any{"krateo.audit.verb": "watch", "http.request.method": "GET"}, del: append([]string{"krateo.audit.object_ref.subresource"}, noContent.del...)}, "ANY"},
		rec{"exec close on another resource", "close", mod{set: map[string]any{"krateo.audit.object_ref.resource": "configmaps"}}, "url.path:unexpected"},
		rec{"exec close on another object name", "close", mod{set: map[string]any{"krateo.audit.object_ref.name": "other-0"}}, "url.path:unexpected"},
		rec{"exec close in another namespace", "close", mod{set: map[string]any{"k8s.namespace.name": "other"}}, "url.path:unexpected"},
		rec{"a path that names another object", "req", mod{set: map[string]any{"url.path": "/api/v1/namespaces/other/secrets/db"}}, "url.path:unexpected"},
		rec{"a path that is no Kubernetes path claims nothing", "req", mod{set: map[string]any{"url.path": "/"}}, "OK"},
		rec{"a subresource the path does not carry", "req", mod{set: map[string]any{"krateo.audit.object_ref.subresource": "status"}}, "url.path:unexpected"},
		rec{"a stream subresource the path does not carry", "open", mod{set: map[string]any{"url.path": "/api/v1/namespaces/tenant-a/pods/web-0"}}, "url.path:unexpected"},
		rec{"an unknown subresource on a stream", "log open", mod{set: map[string]any{"krateo.audit.object_ref.subresource": "foo", "url.path": "/api/v1/namespaces/tenant-a/pods/web-0/foo"}}, "ANY"},
		// What stays valid.
		rec{"a log stream, which is not recorded", "log open", mod{}, "OK"},
		rec{"a status request", "status req", mod{}, "OK"},
		rec{"a watch of a list", "watch open", mod{}, "OK"},
		rec{"a pod named exec", "req", mod{set: map[string]any{"krateo.audit.object_ref.name": "exec", "url.path": "/api/v1/namespaces/tenant-a/pods/exec"}}, "OK"},
		rec{"a namespaced object in a group", "req", mod{set: map[string]any{"krateo.audit.object_ref.api_group": "apps", "krateo.audit.object_ref.api_version": "v1", "krateo.audit.object_ref.resource": "deployments", "krateo.audit.object_ref.name": "web", "url.path": "/apis/apps/v1/namespaces/tenant-a/deployments/web"}}, "OK"},
		rec{"a namespace object", "req", mod{set: map[string]any{"krateo.audit.object_ref.resource": "namespaces", "krateo.audit.object_ref.name": "tenant-a", "url.path": "/api/v1/namespaces/tenant-a"}}, "OK"},
	)
	runRecs(t, recs)
}

// HIGH-2: the stream subresources are exec, attach, portforward (recorded)
// and log (a followed log is streamed, and not recorded). A pam.stream that is
// not a watch names one of them.
func TestPAM_AStreamsSubresourceIsAClosedSet(t *testing.T) {
	sh := shapes(t)
	for _, sub := range []string{"exec", "attach", "portforward", "log"} {
		rec := apply(sh["open"], mod{set: map[string]any{"krateo.audit.object_ref.subresource": sub, "url.path": "/api/v1/namespaces/tenant-a/pods/web-0/" + sub}})
		if sub == "log" || sub == "portforward" {
			rec = apply(rec, mod{del: []string{"krateo.audit.object_ref.container"}})
		}
		if sub == "log" {
			rec = apply(rec, mod{del: []string{"krateo.audit.pam.session_id"}})
		}
		if got := shown(audit.Check(audit.WriterPAM, rec)); got != "OK" {
			t.Errorf("%s: %s", sub, got)
		}
	}
	for _, sub := range []string{"status", "scale", "proxy", "Exec", "pods/exec", "x y"} {
		rec := apply(sh["open"], mod{set: map[string]any{"krateo.audit.object_ref.subresource": sub, "url.path": "/api/v1/namespaces/tenant-a/pods/web-0/" + sub}, del: []string{"krateo.audit.pam.session_id", "krateo.audit.object_ref.container"}})
		if got := shown(audit.Check(audit.WriterPAM, rec)); got == "OK" {
			t.Errorf("a stream of subresource %q conforms", sub)
		}
	}
}

// MEDIUM-1: every pam text key and list element has a bound and refuses
// control and format characters (C0, DEL, C1, U+2028/2029, bidi, zero-width),
// whatever record it is on.
func TestPAM_EveryTextKeyIsBoundedAndPrintable(t *testing.T) {
	hostile := map[string]string{
		"newline": "a\nb", "esc": "a\x1b[31mb", "nul": "a\x00b", "del": "a\x7fb", "C1-CSI": "a\u009b31mb", "NEL": "a\u0085b",
		"LS": "a\u2028b", "PS": "a\u2029b", "bidi-RLO": "a\u202eb", "bidi-isolate": "a\u2066b", "zwsp": "a\u200bb", "zwj": "a\u200db", "bom": "a\ufeffb",
		"long100k": strings.Repeat("a", 100000), "long1001": strings.Repeat("a", 1001), "long300": strings.Repeat("a", 300),
	}
	// A key's valid value may legitimately be long (a user agent, a path), so
	// the 300-character probe only applies to a Kubernetes name.
	names := map[string]bool{"k8s.namespace.name": true, "krateo.audit.object_ref.name": true, "krateo.audit.object_ref.resource": true,
		"krateo.audit.object_ref.api_group": true, "krateo.audit.object_ref.api_version": true, "krateo.audit.object_ref.container": true}
	delegated := apply(shapes(t)["denied"], mod{set: map[string]any{"krateo.audit.denial_reason": "delegation_refused", "krateo.audit.actor_class": "agent",
		"krateo.audit.on_behalf_of.user.name": "bob", "krateo.audit.delegation": []string{"agent:alice", "human:bob"}}})
	sh := shapes(t)
	sh["delegated"] = delegated
	probed := map[string]bool{}
	for sn, base := range sh {
		for i, kv := range base {
			k := string(kv.Key)
			for hn, h := range hostile {
				if hn == "long300" && !names[k] {
					continue
				}
				mut := slices.Clone(base)
				switch kv.Value.Type() {
				case attribute.STRING:
					mut[i] = attribute.String(k, h)
				case attribute.STRINGSLICE:
					mut[i] = attribute.StringSlice(k, []string{h})
				default:
					continue
				}
				probed[k] = true
				// Only a violation on the very key counts: the record may be
				// refused for another reason too (a path that no longer fits).
				if !slices.ContainsFunc(audit.Check(audit.WriterPAM, mut), func(v audit.Violation) bool { return v.Key == k }) {
					t.Errorf("%s: %s accepts %s", sn, k, hn)
				}
			}
		}
	}
	for _, k := range []string{"user.name", "user.roles", "krateo.request.source_ips", "k8s.namespace.name", "krateo.audit.object_ref.name",
		"krateo.audit.object_ref.resource", "krateo.audit.object_ref.api_version", "krateo.audit.on_behalf_of.user.name", "krateo.audit.delegation",
		"user_agent.original", "url.path", "krateo.audit.pam.grant_id", "krateo.audit.request_id", "krateo.audit.token.audience"} {
		if !probed[k] {
			t.Errorf("%s was never probed: the shapes do not carry it", k)
		}
	}
}

// MEDIUM-1: a Kubernetes name has a name format, an address an address format.
func TestPAM_NamesAndAddressesHaveFormats(t *testing.T) {
	recs := []rec{
		{"namespace uppercase", "req", mod{set: map[string]any{"k8s.namespace.name": "Tenant", "url.path": "/api/v1/namespaces/Tenant/pods/web-0"}}, "k8s.namespace.name:bad-format"},
		{"namespace with a dot", "req", mod{set: map[string]any{"k8s.namespace.name": "a.b"}}, "k8s.namespace.name:bad-format"},
		{"resource with a slash", "req", mod{set: map[string]any{"krateo.audit.object_ref.resource": "pods/exec"}}, "krateo.audit.object_ref.resource:bad-format"},
		{"api_version with a query", "req", mod{set: map[string]any{"krateo.audit.object_ref.api_version": "v1?x=y"}}, "krateo.audit.object_ref.api_version:bad-format"},
		{"name that is a query", "req", mod{set: map[string]any{"krateo.audit.object_ref.name": "x?command=cat"}}, "krateo.audit.object_ref.name:bad-format"},
		{"name with a colon (an RBAC name)", "req", mod{set: map[string]any{"krateo.audit.object_ref.name": "system:node", "url.path": "/api/v1/namespaces/tenant-a/pods/system:node"}}, "OK"},
		{"source ip that is a name", "req", mod{set: map[string]any{"krateo.request.source_ips": []string{"evil.example"}}}, "krateo.request.source_ips:bad-format"},
		{"source ip with a zone", "req", mod{set: map[string]any{"krateo.request.source_ips": []string{"fe80::1%eth0"}}}, "krateo.request.source_ips:bad-format"},
		{"source ips v4 and v6", "req", mod{set: map[string]any{"krateo.request.source_ips": []string{"203.0.113.7", "2001:db8::1"}}}, "OK"},
		{"role with a newline", "req", mod{set: map[string]any{"user.roles": []string{"devs", "a\nb"}}}, "user.roles:bad-format"},
		{"role with a colon", "req", mod{set: map[string]any{"user.roles": []string{"system:masters"}}}, "OK"},
	}
	runRecs(t, recs)
}

// MEDIUM-2: no groups claim, no roles: a normal pam record omits user.roles,
// as the other writers' records do. A gap in the source address or the
// received time is marked, not a schema break.
func TestPAM_RolesAreConditionalAndTheNetworkFactsMarkable(t *testing.T) {
	runRecs(t, []rec{
		{"no roles", "req", mod{del: []string{"user.roles"}}, "OK"},
		{"empty roles", "req", mod{set: map[string]any{"user.roles": []string{}}}, "user.roles:empty"},
		{"no source ip, unmarked", "req", mod{del: []string{"krateo.request.source_ips"}}, "krateo.request.source_ips:missing"},
		{"no source ip, marked", "req", mod{del: []string{"krateo.request.source_ips"}, set: map[string]any{"krateo.audit.incomplete": "source_ips"}}, "krateo.request.source_ips:incomplete"},
		{"no received time, unmarked", "req", mod{del: []string{"krateo.request.received_time_unix_nano"}}, "krateo.request.received_time_unix_nano:missing"},
		{"no received time, marked", "req", mod{del: []string{"krateo.request.received_time_unix_nano"}, set: map[string]any{"krateo.audit.incomplete": "received_time"}}, "krateo.request.received_time_unix_nano:incomplete"},
		{"received time zero", "req", mod{set: map[string]any{"krateo.request.received_time_unix_nano": 0}}, "krateo.request.received_time_unix_nano:out-of-range"},
	})
	// Through Emit: a subject_invalid denial has no user and no roles, and the
	// zero receive time and the missing address are omitted and marked.
	ev := deniedEvent()
	ev.UserRoles, ev.UserName, ev.ActorClass = nil, "", ""
	ev.DenialReason = audit.DenialReasonSubjectInvalid
	ev.ReceivedTime = time.Time{}
	ev.SourceIPs = nil
	_, attrs := emitRecord(t, audit.WriterPAM, ev)
	got := shown(audit.Check(audit.WriterPAM, attrs))
	for _, bad := range []string{"user.roles", "krateo.request.source_ips:missing", "received_time_unix_nano:missing"} {
		if strings.Contains(got, bad) {
			t.Errorf("a refused token's record: %s", got)
		}
	}
	for _, m := range []string{"actor", "source_ips", "received_time"} {
		if !slices.Contains(markersOfRecord(attrs), m) {
			t.Errorf("marker %s not in %v", m, markersOfRecord(attrs))
		}
	}
}

// MEDIUM-3: an answered record's outcome follows its status class; 101 is a
// stream's; the verb is one the method can mean (the table in docs/usage.md).
func TestPAM_StatusFollowsOutcomeAndVerbFollowsMethod(t *testing.T) {
	failure := mod{set: map[string]any{"krateo.audit.outcome": "failure", "http.response.status_code": 503}, del: []string{"krateo.audit.token.audience"}}
	runRecs(t, []rec{
		{"success 200", "req", mod{}, "OK"},
		{"success 301", "req", mod{set: map[string]any{"http.response.status_code": 301}}, "OK"},
		{"success 404", "req", mod{set: map[string]any{"http.response.status_code": 404}}, "http.response.status_code:unexpected"},
		{"success 503", "req", mod{set: map[string]any{"http.response.status_code": 503}}, "http.response.status_code:unexpected"},
		{"failure 503", "req", failure, "OK"},
		{"failure 404", "req", mod{set: map[string]any{"krateo.audit.outcome": "failure", "http.response.status_code": 404}, del: failure.del}, "OK"},
		{"failure 200", "req", mod{set: map[string]any{"krateo.audit.outcome": "failure"}, del: failure.del}, "http.response.status_code:unexpected"},
		{"failure 101", "close", mod{set: map[string]any{"krateo.audit.outcome": "failure"}, del: failure.del}, "http.response.status_code:unexpected"},
		{"101 on a request", "req", mod{set: map[string]any{"http.response.status_code": 101}}, "http.response.status_code:unexpected"},
		{"101 on a replay", "replay", mod{set: map[string]any{"http.response.status_code": 101}}, "http.response.status_code:unexpected"},
		{"101 on a stream", "open", mod{}, "OK"},
		{"get with GET", "req", mod{}, "OK"},
		{"list with GET", "req", mod{set: map[string]any{"krateo.audit.verb": "list"}}, "OK"},
		{"delete with GET", "req", mod{set: map[string]any{"krateo.audit.verb": "delete"}}, "krateo.audit.verb:unexpected"},
		{"create with GET", "req", mod{set: map[string]any{"krateo.audit.verb": "create"}}, "krateo.audit.verb:unexpected"},
		{"get with POST", "req", mod{set: map[string]any{"http.request.method": "POST"}}, "krateo.audit.verb:unexpected"},
		{"create with POST", "req", mod{set: map[string]any{"http.request.method": "POST", "krateo.audit.verb": "create"}}, "OK"},
		{"update with PUT", "req", mod{set: map[string]any{"http.request.method": "PUT", "krateo.audit.verb": "update"}}, "OK"},
		{"patch with PATCH", "req", mod{set: map[string]any{"http.request.method": "PATCH", "krateo.audit.verb": "patch"}}, "OK"},
		{"delete with DELETE", "req", mod{set: map[string]any{"http.request.method": "DELETE", "krateo.audit.verb": "delete"}}, "OK"},
		{"deletecollection with DELETE", "req", mod{set: map[string]any{"http.request.method": "DELETE", "krateo.audit.verb": "deletecollection"}}, "OK"},
		{"update with DELETE", "req", mod{set: map[string]any{"http.request.method": "DELETE", "krateo.audit.verb": "update"}}, "krateo.audit.verb:unexpected"},
		{"watch with GET", "watch open", mod{}, "OK"},
		{"watch with POST", "watch open", mod{set: map[string]any{"http.request.method": "POST"}}, "krateo.audit.verb:unexpected"},
		{"a denied record carries no status", "denied", mod{set: map[string]any{"http.response.status_code": 403}}, "http.response.status_code:unexpected"},
	})
}

// MEDIUM-4: a served record names its grant (markable); a delegation_refused
// denial names the delegation it refused.
func TestPAM_AServedRecordNamesItsGrant(t *testing.T) {
	runRecs(t, []rec{
		{"success with no grant", "req", mod{del: []string{"krateo.audit.pam.grant_id"}}, "krateo.audit.pam.grant_id:missing"},
		{"success with no grant, marked", "req", mod{del: []string{"krateo.audit.pam.grant_id"}, set: map[string]any{"krateo.audit.incomplete": "grant_id"}}, "krateo.audit.pam.grant_id:incomplete"},
		{"failure with no grant", "req", mod{set: map[string]any{"krateo.audit.outcome": "failure", "http.response.status_code": 500}, del: []string{"krateo.audit.pam.grant_id", "krateo.audit.token.audience"}}, "krateo.audit.pam.grant_id:missing"},
		{"a served stream with no grant", "close", mod{del: []string{"krateo.audit.pam.grant_id"}}, "krateo.audit.pam.grant_id:missing"},
		{"a served replay with no grant is not missing (v0.32.0: whoever replays has none)", "replay", mod{del: []string{"krateo.audit.pam.grant_id"}}, "OK"},
		{"a denial with no grant (it may not have resolved one)", "denied", mod{del: []string{"krateo.audit.pam.grant_id"}}, "OK"},
		{"delegation_refused with no delegation keys", "denied", mod{set: map[string]any{"krateo.audit.denial_reason": "delegation_refused"}}, "krateo.audit.delegation:missing krateo.audit.on_behalf_of.user.name:missing"},
		{"delegation_refused with both", "denied", mod{set: map[string]any{"krateo.audit.denial_reason": "delegation_refused", "krateo.audit.actor_class": "agent",
			"krateo.audit.on_behalf_of.user.name": "bob", "krateo.audit.delegation": []string{"agent:alice", "human:bob"}}}, "OK"},
		{"another denial with no delegation keys", "denied", mod{}, "OK"},
	})
}

// LOW-3: nothing that reads as a result is accepted when it is a null one.
func TestPAM_NullResultsAreRefused(t *testing.T) {
	const emptySHA = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	zeroBytes := map[string]any{"krateo.audit.content.bytes.stdin": 0, "krateo.audit.content.bytes.stdout": 0, "krateo.audit.content.bytes.stderr": 0}
	deniedClose := mod{set: map[string]any{"krateo.action": "pam.stream", "krateo.audit.record_phase": "close", "krateo.audit.object_ref.subresource": "exec", "krateo.audit.pam.session_id": "00000000-0000-4000-8000-0000000000aa"},
		del: []string{"krateo.audit.object_ref.container"}}
	runRecs(t, []rec{
		{"complete capture, no byte counts", "close", mod{del: []string{"krateo.audit.content.bytes.stdin", "krateo.audit.content.bytes.stdout", "krateo.audit.content.bytes.stderr"}}, "krateo.audit.content.bytes.stdin:missing"},
		{"complete capture, no forward count", "pf close", mod{del: []string{"krateo.audit.content.bytes.forward"}}, "krateo.audit.content.bytes.forward:missing"},
		{"a denied stream close", "denied", deniedClose, "krateo.audit.record_phase:unexpected"},
		{"a denied stream open", "denied", mod{set: map[string]any{"krateo.action": "pam.stream", "krateo.audit.record_phase": "open", "krateo.audit.object_ref.subresource": "exec", "krateo.audit.pam.session_id": "00000000-0000-4000-8000-0000000000aa", "url.path": "/api/v1/namespaces/tenant-a/pods/web-0/exec"}, del: []string{"krateo.audit.duration_ms"}}, "OK"},
		{"nil uuid in the key", "close", mod{set: map[string]any{"krateo.audit.content.object_key": "sessions/2026/12/17/00000000-0000-0000-0000-000000000000.cast"}}, "krateo.audit.content.object_key:bad-format"},
		{"year 0000 in the key", "close", mod{set: map[string]any{"krateo.audit.content.object_key": "sessions/0000/01/01/66666666-7777-4888-8999-aaaaaaaaaaaa.cast"}}, "krateo.audit.content.object_key:bad-format"},
		{"year 0001 in the key", "close", mod{set: map[string]any{"krateo.audit.content.object_key": "sessions/0001/01/01/66666666-7777-4888-8999-aaaaaaaaaaaa.cast"}}, "OK"},
		{"nil session id", "close", mod{set: map[string]any{"krateo.audit.pam.session_id": "00000000-0000-0000-0000-000000000000"}}, "krateo.audit.pam.session_id:bad-format"},
		{"all-zero hash of a recording with bytes", "close", mod{set: map[string]any{"krateo.audit.content.sha256": strings.Repeat("0", 64)}}, "krateo.audit.content.sha256:unexpected"},
		{"hash of the empty input of a recording with bytes", "close", mod{set: map[string]any{"krateo.audit.content.sha256": emptySHA}}, "krateo.audit.content.sha256:unexpected"},
		{"hash of the empty input, zero bytes", "close", mod{set: map[string]any{"krateo.audit.content.sha256": emptySHA, "krateo.audit.content.bytes.stdin": 0, "krateo.audit.content.bytes.stdout": 0, "krateo.audit.content.bytes.stderr": 0}}, "OK"},
		{"zero bytes with a real hash", "close", mod{set: zeroBytes}, "OK"},
	})
}

// LOW-1 and LOW-4: the two sentences of the docs that were not literally true.
func TestDocs_SayWhatTheReleaseChangesForExistingWriters(t *testing.T) {
	logmd, err := os.ReadFile("docs/log.md")
	if err != nil {
		t.Fatal(err)
	}
	usage, err := os.ReadFile("docs/usage.md")
	if err != nil {
		t.Fatal(err)
	}
	entry := string(logmd)[:strings.Index(string(logmd), "**2026-12-17**: v0.18.0")]
	for _, w := range []string{
		"`not-in-schema` to `not-for-writer`", "nine membership lists", "a writer-less `Emitter`",
	} {
		if !strings.Contains(entry, w) {
			t.Errorf("docs/log.md's v0.19.0 entry does not say %q", w)
		}
	}
	if strings.Contains(entry, "its `Check` result, its\n    `RequiredKeys`, its `Emit` output and its live SQL columns are as in\n    v0.18.0") {
		t.Error("docs/log.md still says an existing writer's Check result and SQL columns are as in v0.18.0")
	}
	for _, w := range []string{"An `Emitter` that does not declare the pam writer is not strict", "the verb and the method", "exec, attach, portforward and log"} {
		if !strings.Contains(string(usage), w) {
			t.Errorf("docs/usage.md does not say %q", w)
		}
	}
	if strings.Contains(string(usage), "whichever field it came from") && !strings.Contains(string(usage), "any key Check would refuse") {
		t.Error("docs/usage.md's strict-emit sentence is not the one Emit keeps")
	}
	_ = fmt.Sprint()
}

// MEDIUM-1, as a property of the schema: no text key pam may write is
// unbounded. Every string or string[] key pam can write has a closed set
// (its own, or per action) or a format.
func TestPAM_NoTextKeyIsUnbounded(t *testing.T) {
	n := 0
	for _, k := range audit.Keys() {
		r := k.Writers[audit.WriterPAM]
		if r.Level == audit.LevelNotApplicable || r.Level == audit.LevelNotEstablished {
			continue
		}
		if k.Type != audit.TypeString && k.Type != audit.TypeStringSlice {
			continue
		}
		n++
		if len(k.Values) == 0 && len(r.Values) == 0 && len(r.ActionValues) == 0 && k.Format == "" && r.Format == "" {
			t.Errorf("%s: pam may write it with no closed set and no format", k.Name)
		}
	}
	if n < 20 {
		t.Errorf("only %d pam text keys found", n)
	}
}
