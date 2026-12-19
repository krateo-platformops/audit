package main

import (
	"regexp"
	"strings"
	"testing"
)

// The CLI accepts a pam writer's OTLP/JSON records, reports a breach by key
// and reason, and never prints a value (v0.19.0).
func TestCheck_V0180PAMRecords(t *testing.T) {
	sub := func(base, old, new string) string {
		t.Helper()
		out := strings.Replace(base, old, new, 1)
		if out == base {
			t.Fatalf("precondition: %q does not occur", old)
		}
		return out
	}
	const audience = `{"key":"krateo.audit.token.audience","value":{"stringValue":"pam-hop"}},`
	for _, tc := range []struct {
		name, writer, record string
		want                 []string
	}{
		{"a pam.request", "pam", pamRequest, nil},
		{"a stream's open record", "pam", pamStreamOpen, nil},
		{"a stream's close record", "pam", pamStreamClose, nil},
		{"a replay", "pam", pamReplay, nil},
		{"a request writer's key set on pam", "request", pamRequest, []string{"krateo.audit.record_phase: not-for-writer", "krateo.audit.request_id: not-for-writer", "krateo.audit.pam.grant_id: not-for-writer", "krateo.audit.duration_ms: not-for-writer", "krateo.request.uri: missing", "krateo.audit.preview: missing", "target: two-targets"}},
		{"content on an open record", "pam", sub(pamStreamClose, `"close"`, `"open"`),
			[]string{"krateo.audit.duration_ms: unexpected", "krateo.audit.content.object_key: unexpected", "krateo.audit.content.sha256: unexpected", "krateo.audit.content.bytes.stdin: unexpected", "krateo.audit.content.bytes.stdout: unexpected", "krateo.audit.content.bytes.stderr: unexpected", "krateo.audit.content.capture: unexpected"}},
		{"a negative duration", "pam", sub(pamRequest, `"intValue":"12"`, `"intValue":"-1"`), []string{"krateo.audit.duration_ms: out-of-range"}},
		{"a negative byte count", "pam", sub(pamStreamClose, `"intValue":"4096"`, `"intValue":"-4096"`), []string{"krateo.audit.content.bytes.stdout: out-of-range"}},
		{"the v0.3 key beside its replacement", "pam", sub(pamRequest, `{"key":"krateo.audit.object_ref.resource","value":{"stringValue":"pods"}},`, `{"key":"krateo.audit.object_ref.resource","value":{"stringValue":"pods"}},{"key":"k8s.resource.resource","value":{"stringValue":"pods"}},`),
			[]string{"k8s.resource.resource: not-for-writer"}},
		{"a stream id that is not a UUID", "pam", sub(pamStreamOpen, "00000000-0000-4000-8000-0000000000aa", "alice"), []string{"krateo.audit.pam.session_id: bad-format"}},
		{"an object key with a name", "pam", sub(pamStreamClose, "sessions/2026/12/17/00000000-0000-4000-8000-0000000000bb.cast", "sessions/2026/12/17/alice.cast"), []string{"krateo.audit.content.object_key: bad-format"}},
		{"a 503 audit delivery failure is a failure, not a denial", "pam", sub(sub(sub(pamRequest, `"stringValue":"success"`, `"stringValue":"failure"`), `"intValue":"200"`, `"intValue":"503"`), audience, ""), nil},
		{"a failure carrying a denial reason", "pam", sub(sub(pamRequest, `{"key":"krateo.audit.outcome","value":{"stringValue":"success"}},`, `{"key":"krateo.audit.outcome","value":{"stringValue":"failure"}},{"key":"krateo.audit.denial_reason","value":{"stringValue":"grant_not_active"}},`), audience, ""), []string{"krateo.audit.denial_reason: unexpected", "http.response.status_code: unexpected"}}, // a 200 is no failure's status
		{"a recorded close without its hash", "pam", sub(pamStreamClose, `{"key":"krateo.audit.content.sha256","value":{"stringValue":"0a08bb91090b111f15a045b6061bccc4d0b8488d85f99ba57d8632e17061c277"}},`, ""), []string{"krateo.audit.content.sha256: missing"}},
		{"a recorded close without its hash, marked", "pam", sub(sub(pamStreamClose, `{"key":"krateo.audit.content.sha256","value":{"stringValue":"0a08bb91090b111f15a045b6061bccc4d0b8488d85f99ba57d8632e17061c277"}},`, ""), `{"key":"krateo.audit.content.capture"`, `{"key":"krateo.audit.incomplete","value":{"stringValue":"content_hash"}},{"key":"krateo.audit.content.capture"`), []string{"krateo.audit.content.sha256: incomplete"}},
		{"a denied record with no reason", "pam", sub(sub(pamRequest, `"stringValue":"success"`, `"stringValue":"denied"`), `{"key":"http.response.status_code","value":{"intValue":"200"}},`, ""), []string{"krateo.audit.denial_reason: missing", "krateo.audit.token.audience: unexpected"}},
		{"step_up_required is not pam's", "pam", sub(sub(sub(pamRequest, `"stringValue":"success"`, `"stringValue":"denied"`), `{"key":"http.response.status_code","value":{"intValue":"200"}},`, `{"key":"krateo.audit.denial_reason","value":{"stringValue":"step_up_required"}},`), audience, ""), []string{"krateo.audit.denial_reason: bad-enum"}},
		{"a bad capture", "pam", sub(pamStreamClose, `"complete"`, `"truncated"`), []string{"krateo.audit.content.capture: bad-enum", "krateo.audit.content.object_key: unexpected", "krateo.audit.content.sha256: unexpected"}},
		{"an uppercase hash", "pam", sub(pamStreamClose, `0a08bb91`, `0A08BB91`), []string{"krateo.audit.content.sha256: bad-format"}},
		{"a verb outside the set", "pam", sub(pamStreamOpen, `"create"`, `"exec"`), []string{"krateo.audit.verb: bad-enum"}},
		{"an action pam does not declare", "pam", sub(pamRequest, `"pam.request"`, `"pam.other"`), []string{"krateo.audit.record_phase: not-for-action"}},
		{"the v0.3 key without its replacement", "pam", sub(pamRequest, `{"key":"krateo.audit.object_ref.resource","value":{"stringValue":"pods"}}`, `{"key":"k8s.resource.resource","value":{"stringValue":"pods"}}`),
			[]string{"k8s.resource.resource: not-for-writer", "k8s.resource.resource: legacy-without-replacement", "krateo.audit.object_ref.resource: missing", "url.path: unexpected"}}, // the record names a namespace and a name, and the path another resource
		{"an actor class omitted and marked", "pam",
			sub(sub(pamRequest, `{"key":"krateo.audit.actor_class","value":{"stringValue":"human"}},`, ""), `{"key":"krateo.audit.request_id"`, `{"key":"krateo.audit.incomplete","value":{"stringValue":"actor_class"}},{"key":"krateo.audit.request_id"`),
			[]string{"krateo.audit.actor_class: incomplete"}},
		{"an actor class omitted and not marked", "pam", sub(pamRequest, `{"key":"krateo.audit.actor_class","value":{"stringValue":"human"}},`, ""), []string{"krateo.audit.actor_class: missing"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, out, errs := runIt(t, tc.record, "check", "-writer", tc.writer)
			if errs != "" {
				t.Fatalf("stderr: %s", errs)
			}
			var got []string
			for _, l := range regexp.MustCompile(`(?m)^stdin: record 0: (.*)$`).FindAllStringSubmatch(out, -1) {
				got = append(got, l[1])
			}
			if !sameSet(got, tc.want) {
				t.Errorf("violations:\n got %q\nwant %q", got, tc.want)
			}
			if wantCode := map[bool]int{true: 0, false: 1}[len(tc.want) == 0]; code != wantCode {
				t.Errorf("exit %d, want %d", code, wantCode)
			}
			for _, value := range []string{"example-admin", "example-pod", "example-ns", "00000000-0000-4000-8000-0000000000aa", "grant-0001", "0a08bb91", "sessions/2026"} {
				if strings.Contains(out, value) {
					t.Errorf("the output carries the value %q:\n%s", value, out)
				}
			}
		})
	}
}

// sameSet compares two violation lists regardless of order.
func sameSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	m := map[string]int{}
	for _, s := range a {
		m[s]++
	}
	for _, s := range b {
		m[s]--
	}
	for _, n := range m {
		if n != 0 {
			return false
		}
	}
	return true
}
