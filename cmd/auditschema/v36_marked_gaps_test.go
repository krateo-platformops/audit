package main

import (
	"strings"
	"testing"
)

// swap replaces old, which must be in rec exactly once.
func swap(t *testing.T, rec, old, replacement string) string {
	t.Helper()
	if n := strings.Count(rec, old); n != 1 {
		t.Fatalf("precondition: %q is in the record %d times", old, n)
	}
	return strings.Replace(rec, old, replacement, 1)
}

// -accept-marked-gaps (v0.36.0): a key that is absent and named by its marker
// is accepted and counted on its own; every other finding stays one, with the
// switch and without it.
func TestCheck_AcceptMarkedGaps(t *testing.T) {
	const grant = `{"key":"krateo.audit.pam.grant_id","value":{"stringValue":"grant-0001"}},`
	mark := func(m string) string {
		return `{"key":"krateo.audit.incomplete","value":{"stringValue":"` + m + `"}},`
	}
	gap := swap(t, pamRequest, grant, mark("grant_id"))
	gapAndVerb := swap(t, gap, `{"key":"krateo.audit.verb","value":{"stringValue":"get"}}`, `{"key":"krateo.audit.verb","value":{"stringValue":"GET"}}`)
	twoGaps := swap(t, swap(t, pamRequest, grant, mark("grant_id,received_time")),
		`{"key":"krateo.request.received_time_unix_nano","value":{"intValue":"1765987200000000000"}},`, "")
	const accepted = "stdin: record 0: krateo.audit.pam.grant_id: incomplete (accepted)\n"
	for _, tc := range []struct {
		name, writer, in string
		plain            int    // the exit code without the switch
		with             int    // the exit code with it
		want             string // in the output with the switch
		counts           string // the end of the output with the switch
	}{
		{"nothing missing", "pam", pamRequest, 0, 0, "0 of 1 record(s) break", "0 marked gap(s) in 0 record(s) accepted\n"},
		{"a marked gap", "pam", gap, 1, 0, accepted, "0 of 1 record(s) break schema 1 for writer pam\n1 marked gap(s) in 1 record(s) accepted\n"},
		{"two marked gaps", "pam", twoGaps, 1, 0, accepted, "0 of 1 record(s) break schema 1 for writer pam\n2 marked gap(s) in 1 record(s) accepted\n"},
		{"the last hop, and the chain marked", "gateway", swap(t, gatewayRecord, `"attributes":[`, `"attributes":[`+mark("source_ips")), 1, 0, "stdin: record 0: krateo.request.source_ips: incomplete (accepted)\n", "1 marked gap(s) in 1 record(s) accepted\n"},
		{"a gap that is not marked", "pam", swap(t, pamRequest, grant, ""), 1, 1, "krateo.audit.pam.grant_id: missing\n", "0 marked gap(s) in 0 record(s) accepted\n"},
		{"the marker of another key", "pam", swap(t, pamRequest, grant, mark("stream_id")), 1, 1, "krateo.audit.pam.grant_id: missing\n", "0 marked gap(s) in 0 record(s) accepted\n"},
		{"a marker of a key that is there", "pam", swap(t, pamRequest, grant, grant+mark("grant_id")), 1, 1, "krateo.audit.pam.grant_id: marked-but-present\n", "0 marked gap(s) in 0 record(s) accepted\n"},
		{"a marked gap beside a marker of a key that is there", "pam", swap(t, pamRequest, grant, mark("grant_id,verb")), 1, 1, "krateo.audit.verb: marked-but-present\n", "1 marked gap(s) in 1 record(s) accepted\n"},
		{"a marker outside the list", "pam", swap(t, pamRequest, grant, mark("no_such_marker")), 1, 1, "krateo.audit.incomplete: bad-format\n", "0 marked gap(s) in 0 record(s) accepted\n"},
		{"a marker of another writer", "gateway", swap(t, gatewayRecord, `"attributes":[`, `"attributes":[`+mark("content_head_hash")), 1, 1, "krateo.audit.incomplete: bad-format\n", "0 marked gap(s) in 0 record(s) accepted\n"},
		{"a marked gap beside another finding", "pam", gapAndVerb, 1, 1, "krateo.audit.verb: bad-enum\n", "1 of 1 record(s) break schema 1 for writer pam\n1 marked gap(s) in 1 record(s) accepted\n"},
		{"three records", "pam", "[" + pamRequest + "," + gap + "," + gapAndVerb + "]", 1, 1, "stdin: record 1: krateo.audit.pam.grant_id: incomplete (accepted)\n", "1 of 3 record(s) break schema 1 for writer pam\n2 marked gap(s) in 2 record(s) accepted\n"},
	} {
		code, out, errs := runIt(t, tc.in, "check", "-writer", tc.writer)
		if code != tc.plain || strings.Contains(out, "accepted") {
			t.Errorf("%s, without the switch: exit %d, want %d\n%s%s", tc.name, code, tc.plain, out, errs)
		}
		code, out, errs = runIt(t, tc.in, "check", "-writer", tc.writer, "-accept-marked-gaps")
		if code != tc.with || !strings.Contains(out, tc.want) || !strings.HasSuffix(out, tc.counts) {
			t.Errorf("%s, with the switch: exit %d, want %d, %q and at the end %q\n%s%s", tc.name, code, tc.with, tc.want, tc.counts, out, errs)
		}
	}
}

// Without the switch a marked gap breaks the schema, and the output is this
// text exactly.
func TestCheck_AMarkedGapWithoutTheSwitch(t *testing.T) {
	in := swap(t, pamRequest, `{"key":"krateo.audit.pam.grant_id","value":{"stringValue":"grant-0001"}}`, `{"key":"krateo.audit.incomplete","value":{"stringValue":"grant_id"}}`)
	for _, args := range [][]string{{"check", "-writer", "pam"}, {"check", "-writer", "pam", "-accept-marked-gaps=false"}} {
		code, out, _ := runIt(t, in, args...)
		if want := "stdin: record 0: krateo.audit.pam.grant_id: incomplete\n1 of 1 record(s) break schema 1 for writer pam\n"; code != 1 || out != want {
			t.Errorf("%v: exit %d, output %q, want %q", args, code, out, want)
		}
	}
}
