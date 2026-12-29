package audit

import (
	"os"
	"slices"
	"strings"
	"testing"

	"go.opentelemetry.io/otel/attribute"
)

// The review findings of v0.19.0 (M1 to M4, L1 to L4), each as a probe on
// Check. H1 (Emit) is in v19_strict_emit_test.go.

func un(k string) Violation                { return Violation{Key: k, Reason: ReasonUnexpected} }
func miss(k string) Violation              { return Violation{Key: k, Reason: ReasonMissing} }
func has(vs []Violation, v Violation) bool { return slices.Contains(vs, v) }

// deniedReplay is a replay the proxy refused before it looked a recording up.
func deniedReplay() []attribute.KeyValue {
	return with(without(pamReplayRecord(), KeyHTTPStatusCode, KeyTokenAudience, KeyContentObjectKey, KeyPAMSessionID, KeyContentCheck, KeyContentGivenHeadSHA256, KeyAffectedUser),
		attribute.String(KeyOutcome, OutcomeDenied), attribute.String(KeyDenialReason, DenialReasonGrantNotActive))
}

// M1: grant_id is a Kubernetes object name, so a token or a sentence is refused.
func TestPAM_GrantIDIsAKubernetesObjectName(t *testing.T) {
	for _, v := range []string{"example-grant", "g", "a.b-c"} {
		if got := Check(WriterPAM, with(pamRequestRecord(), attribute.String(KeyPAMGrantID, v))); len(got) > 0 {
			t.Errorf("grant %q: %v", v, got)
		}
	}
	for _, v := range []string{"eyJhbGciOiJSUzI1NiJ9.SECRETPAYLOAD.sig", "Alice Smith!", "a b", strings.Repeat("a", 254), "a\x00b"} {
		if got := Check(WriterPAM, with(pamRequestRecord(), attribute.String(KeyPAMGrantID, v))); !has(got, Violation{Key: KeyPAMGrantID, Reason: ReasonBadFormat}) {
			t.Errorf("grant %.20q: %v", v, got)
		}
	}
}

// M2: a marker only pam can raise is not valid on another writer's record
// (the standalone writer marker included: a record that carries it also
// carries keys the writer may not write), as before v0.19.0.
func TestMarkers_OfPAMsOwnKeysAreNotValidOnOtherWriters(t *testing.T) {
	pamOnly := []string{"subresource", "stream_id", "content_object_key", "content_hash", "content_head_hash", MarkerRefusedValue, MarkerWriter}
	for _, w := range []Writer{WriterRequest, WriterGateway, WriterAction, WriterController} {
		for _, m := range pamOnly {
			got := Check(w, with(baseRecord(w), attribute.String(KeyIncomplete, m)))
			if !has(got, Violation{Key: KeyIncomplete, Reason: ReasonBadFormat}) {
				t.Errorf("%s with marker %s: %v", w, m, got)
			}
			// v0.37.0: any writer has refused_value on a refusal made before the person was looked up, not on this record
			if MarkerAllowed(m, w) != (m == MarkerRefusedValue) {
				t.Errorf("MarkerAllowed(%s, %s) = %v", m, w, MarkerAllowed(m, w))
			}
		}
		// A marker the writer already had is as before.
		if got := Check(w, with(without(baseRecord(w), KeyUserName, KeyLegacyEndUserID), attribute.String(KeyIncomplete, "actor"))); slices.Contains(got, Violation{Key: KeyIncomplete, Reason: ReasonBadFormat}) {
			t.Errorf("%s with the actor marker: %v", w, got)
		}
	}
	for _, m := range pamOnly {
		if !MarkerAllowed(m, WriterPAM) {
			t.Errorf("MarkerAllowed(%s, pam) is false", m)
		}
	}
	// A pam record may raise its own: a gap of a stream id, honestly marked.
	rec := with(without(pamStreamClose(), KeyPAMSessionID), attribute.String(KeyIncomplete, "stream_id"))
	if got := Check(WriterPAM, rec); !slices.Equal(got, []Violation{{Key: KeyPAMSessionID, Reason: ReasonIncomplete}}) {
		t.Errorf("a marked stream id: %v", got)
	}
	if got := Check(WriterPAM, without(pamStreamClose(), KeyPAMSessionID)); !has(got, miss(KeyPAMSessionID)) {
		t.Errorf("an unmarked missing stream id: %v", got)
	}
}

// M3: a served replay names its recording and its session; a denied or failed
// one names no recording, and its session id is optional.
func TestPAM_OnlyAServedReplayNamesItsRecording(t *testing.T) {
	if got := Check(WriterPAM, pamReplayRecord()); len(got) > 0 {
		t.Errorf("a served replay: %v", got)
	}
	if got := Check(WriterPAM, without(pamReplayRecord(), KeyContentObjectKey)); !has(got, miss(KeyContentObjectKey)) {
		t.Errorf("a served replay with no key: %v", got)
	}
	if got := Check(WriterPAM, without(pamReplayRecord(), KeyPAMSessionID)); !has(got, miss(KeyPAMSessionID)) {
		t.Errorf("a served replay with no session: %v", got)
	}
	if got := Check(WriterPAM, deniedReplay()); len(got) > 0 {
		t.Errorf("a denied replay, with no key and no session: %v", got)
	}
	failed := without(with(deniedReplay(), attribute.String(KeyOutcome, OutcomeFailure), attribute.Int(KeyHTTPStatusCode, 404),
		attribute.String(KeyPAMSessionID, "00000000-0000-4000-8000-0000000000aa"), attribute.String(KeyContentCheck, ContentCheckNotFound)), KeyDenialReason)
	if got := Check(WriterPAM, failed); len(got) > 0 {
		t.Errorf("a failed replay (404), with no key: %v", got)
	}
	if got := Check(WriterPAM, with(deniedReplay(), attribute.String(KeyPAMSessionID, "00000000-0000-4000-8000-0000000000aa"))); len(got) > 0 {
		t.Errorf("a denied replay that names the session: %v", got)
	}
	// The recording is named only when one was served.
	if got := Check(WriterPAM, with(deniedReplay(), attribute.String(KeyContentObjectKey, pamKey))); !has(got, un(KeyContentObjectKey)) {
		t.Errorf("a denied replay with a key: %v", got)
	}
	if got := Check(WriterPAM, with(failed, attribute.String(KeyContentObjectKey, pamKey))); !has(got, un(KeyContentObjectKey)) {
		t.Errorf("a failed replay with a key: %v", got)
	}
}

// M4b: the schema names no implementation identifier (the user prefix, a claim
// name, an annotation); docs/coverage.md does.
func TestSchema_NamesNoImplementationIdentifier(t *testing.T) {
	yaml, err := os.ReadFile("schema/v1.yaml")
	if err != nil {
		t.Fatal(err)
	}
	cov, err := os.ReadFile("docs/coverage.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"krateo:pam:user:", "pam_grant", "breakglass.krateo.io/grant-uid", "krateo:loa"} {
		if strings.Contains(string(yaml), id) {
			t.Errorf("schema/v1.yaml names the implementation identifier %q: describe it generically and put the name in docs/coverage.md", id)
		}
		if !strings.Contains(string(cov), id) {
			t.Errorf("docs/coverage.md does not name %q", id)
		}
	}
	for _, k := range Keys() {
		for _, id := range []string{"krateo:pam", "pam_grant", "grant-uid"} {
			if strings.Contains(k.Description, id) {
				t.Errorf("%s's description names %q", k.Name, id)
			}
		}
	}
}

// M4c: the recording key's extension fits the subresource, and its date is a date.
func TestPAM_RecordingKeyFitsItsSubresource(t *testing.T) {
	const cast, pfwd = "sessions/2026/12/17/00000000-0000-4000-8000-0000000000bb.cast", "sessions/2026/12/17/00000000-0000-4000-8000-0000000000bb.pfwd"
	exec := pamStreamClose()
	forward := with(without(pamStreamClose(), KeyContentBytesStdin, KeyContentBytesStdout, KeyContentBytesStderr, KeyObjectContainer),
		attribute.String(KeyObjectSubresource, "portforward"), attribute.Int64(KeyContentBytesForward, 2), attribute.String(KeyContentObjectKey, pfwd),
		attribute.String(KeyURLPath, "/api/v1/namespaces/tenant-a/pods/web-0/portforward"))
	if got := Check(WriterPAM, exec); len(got) > 0 {
		t.Errorf("an exec close with a .cast key: %v", got)
	}
	if got := Check(WriterPAM, forward); len(got) > 0 {
		t.Errorf("a port-forward close with a .pfwd key: %v", got)
	}
	if got := Check(WriterPAM, with(exec, attribute.String(KeyContentObjectKey, pfwd))); !has(got, un(KeyContentObjectKey)) {
		t.Errorf("an exec close with a .pfwd key: %v", got)
	}
	if got := Check(WriterPAM, with(forward, attribute.String(KeyContentObjectKey, cast))); !has(got, un(KeyContentObjectKey)) {
		t.Errorf("a port-forward close with a .cast key: %v", got)
	}
	// An attach is an exec's kind.
	if got := Check(WriterPAM, with(exec, attribute.String(KeyObjectSubresource, "attach"), attribute.String(KeyURLPath, "/api/v1/namespaces/tenant-a/pods/web-0/attach"))); len(got) > 0 {
		t.Errorf("an attach close with a .cast key: %v", got)
	}
	// A replay names no subresource, so either extension is a recording's.
	for _, k := range []string{cast, pfwd} {
		if got := Check(WriterPAM, with(pamReplayRecord(), attribute.String(KeyContentObjectKey, k))); len(got) > 0 {
			t.Errorf("a replay of %s: %v", k, got)
		}
	}
	// The date is a calendar date.
	if got := Check(WriterPAM, with(exec, attribute.String(KeyContentObjectKey, "sessions/2026/02/30/00000000-0000-4000-8000-0000000000bb.cast"))); !has(got, Violation{Key: KeyContentObjectKey, Reason: ReasonBadFormat}) {
		t.Errorf("a key dated February 30: %v", got)
	}
}

// L1: contradictory content records are refused.
func TestPAM_ContradictoryContentRecordsAreRefused(t *testing.T) {
	failed := with(pamStreamClose(), attribute.String(KeyContentCapture, ContentCaptureFailed))
	got := Check(WriterPAM, failed)
	for _, k := range []string{KeyContentObjectKey, KeyContentSHA256} {
		if !has(got, un(k)) {
			t.Errorf("capture=failed with %s: %v", k, got)
		}
	}
	// A failed capture with neither is honest.
	if got := Check(WriterPAM, without(failed, KeyContentObjectKey, KeyContentSHA256)); len(got) > 0 {
		t.Errorf("capture=failed with no key and no hash: %v", got)
	}
	// An exec close has no forwarded bytes, a port-forward close no standard streams.
	if got := Check(WriterPAM, with(pamStreamClose(), attribute.Int64(KeyContentBytesForward, 5))); !has(got, un(KeyContentBytesForward)) {
		t.Errorf("an exec close with forwarded bytes: %v", got)
	}
	forward := with(without(pamStreamClose(), KeyContentBytesStdin, KeyContentBytesStdout, KeyContentBytesStderr, KeyObjectContainer, KeyContentObjectKey),
		attribute.String(KeyObjectSubresource, "portforward"), attribute.String(KeyContentObjectKey, "sessions/2026/12/17/00000000-0000-4000-8000-0000000000bb.pfwd"))
	if got := Check(WriterPAM, with(forward, attribute.Int64(KeyContentBytesStdin, 5))); !has(got, un(KeyContentBytesStdin)) {
		t.Errorf("a port-forward close with stdin bytes: %v", got)
	}
	// A plain request never addresses a stream's subresource.
	for _, sr := range []string{"exec", "attach", "portforward"} {
		if got := Check(WriterPAM, with(pamRequestRecord(), attribute.String(KeyObjectSubresource, sr))); !has(got, un(KeyObjectSubresource)) {
			t.Errorf("a pam.request with subresource %s: %v", sr, got)
		}
	}
	if got := Check(WriterPAM, with(pamRequestRecord(), attribute.String(KeyObjectSubresource, "status"), attribute.String(KeyURLPath, "/api/v1/namespaces/tenant-a/pods/web-0/status"))); len(got) > 0 {
		t.Errorf("a pam.request with subresource status: %v", got)
	}
	// A denied close names no content: nothing was forwarded, so nothing recorded.
	denied := with(without(pamStreamClose(), KeyHTTPStatusCode, KeyTokenAudience), attribute.String(KeyOutcome, OutcomeDenied), attribute.String(KeyDenialReason, DenialReasonGrantNotActive))
	got = Check(WriterPAM, denied)
	if !has(got, un(KeyRecordPhase)) {
		t.Errorf("a denied stream close: %v", got)
	}
	for _, k := range []string{KeyContentObjectKey, KeyContentSHA256, KeyContentCapture, KeyContentBytesStdin, KeyContentBytesStdout, KeyContentBytesStderr} {
		if !has(got, un(k)) {
			t.Errorf("a denied close with %s: %v", k, got)
		}
	}
	// The other writers are not affected by any of it: pam's own conditions.
	for _, w := range []Writer{WriterRequest, WriterGateway, WriterAction, WriterController} {
		if got := Check(w, with(baseRecord(w), attribute.String(KeyObjectSubresource, "exec"))); has(got, un(KeyObjectSubresource)) {
			t.Errorf("%s: subresource exec is unexpected", w)
		}
	}
}

// L2: a served pam record has a status of 100 to 599; a denied one has none.
func TestPAM_ServedRecordsNeedAStatusInRange(t *testing.T) {
	for _, st := range []int{200, 399} {
		if got := Check(WriterPAM, with(pamRequestRecord(), attribute.Int(KeyHTTPStatusCode, st))); len(got) > 0 {
			t.Errorf("status %d: %v", st, got)
		}
	}
	for _, st := range []int{400, 403, 503, 599} {
		failure := without(with(pamRequestRecord(), attribute.String(KeyOutcome, OutcomeFailure), attribute.Int(KeyHTTPStatusCode, st)), KeyTokenAudience)
		if got := Check(WriterPAM, failure); len(got) > 0 {
			t.Errorf("failure status %d: %v", st, got)
		}
	}
	for _, st := range []int{0, 99, 600, 700, -1} {
		if got := Check(WriterPAM, with(pamRequestRecord(), attribute.Int(KeyHTTPStatusCode, st))); !has(got, Violation{Key: KeyHTTPStatusCode, Reason: ReasonOutOfRange}) {
			t.Errorf("status %d: %v", st, got)
		}
	}
	if got := Check(WriterPAM, without(pamRequestRecord(), KeyHTTPStatusCode)); !has(got, miss(KeyHTTPStatusCode)) {
		t.Errorf("a success with no status: %v", got)
	}
	failure := with(pamRequestRecord(), attribute.String(KeyOutcome, OutcomeFailure))
	failure = without(failure, KeyTokenAudience, KeyHTTPStatusCode)
	if got := Check(WriterPAM, failure); !has(got, miss(KeyHTTPStatusCode)) {
		t.Errorf("a failure with no status: %v", got)
	}
	if got := Check(WriterPAM, pamDenied()); len(got) > 0 {
		t.Errorf("a denied record, which carries none: %v", got)
	}
	if got := Check(WriterPAM, with(pamDenied(), attribute.Int(KeyHTTPStatusCode, 200))); !has(got, un(KeyHTTPStatusCode)) {
		t.Errorf("a denied record with a status: %v", got)
	}
	// The range is pam's: every other writer's status is as before.
	for _, w := range []Writer{WriterRequest, WriterGateway, WriterAction} {
		if got := Check(w, with(baseRecord(w), attribute.Int(KeyHTTPStatusCode, 700))); has(got, Violation{Key: KeyHTTPStatusCode, Reason: ReasonOutOfRange}) {
			t.Errorf("%s: status 700 is out of range", w)
		}
	}
}

// L3: pam's free text is bounded and has no control character; no other
// writer's is changed.
func TestPAM_FreeTextIsBoundedAndHasNoControlCharacter(t *testing.T) {
	for _, k := range []string{KeyUserName, KeyUserAgent, KeyURLPath} {
		bad := []string{"a\x00b", "a\x1bb", "a\x7fb", "a\nb"}
		if k == KeyURLPath {
			bad = []string{"/a\x00b", "/a\x1bb", "/a\x7fb", "/a\nb", "/" + strings.Repeat("a", 1000)}
		} else {
			bad = append(bad, strings.Repeat("a", 1001))
		}
		for _, v := range bad {
			if got := Check(WriterPAM, with(pamRequestRecord(), attribute.String(k, v))); !has(got, Violation{Key: k, Reason: ReasonBadFormat}) {
				t.Errorf("pam %s = %.12q: %v", k, v, got)
			}
		}
		good := "kubectl/v1.31 (linux/amd64)"
		if k == KeyURLPath {
			good = "/api/v1/namespaces/tenant-a/pods/web-0"
		}
		if got := Check(WriterPAM, with(pamRequestRecord(), attribute.String(k, good))); len(got) > 0 {
			t.Errorf("pam %s = %q: %v", k, good, got)
		}
	}
	// The shared formats and keys are unchanged: another writer still accepts
	// a control character in a user agent and a 100,000-character one.
	for _, w := range []Writer{WriterRequest, WriterGateway, WriterAction} {
		for _, v := range []string{"ua\x1b[0m", strings.Repeat("a", 100000)} {
			if got := Check(w, with(baseRecord(w), attribute.String(KeyUserAgent, v))); has(got, Violation{Key: KeyUserAgent, Reason: ReasonBadFormat}) {
				t.Errorf("%s: a user agent is bad-format: %v", w, got)
			}
		}
	}
	if got := Check(WriterRequest, with(baseRecord(WriterRequest), attribute.String(KeyUserName, "a\x1bb"))); has(got, Violation{Key: KeyUserName, Reason: ReasonBadFormat}) {
		t.Errorf("the request writer's user.name: %v", got)
	}
}

// L4: the docs name the conditions the schema declares, and the owner issue.
func TestDocs_NameThePAMConditionsAndTheOwnerIssue(t *testing.T) {
	log, err := os.ReadFile("docs/log.md")
	if err != nil {
		t.Fatal(err)
	}
	cov, err := os.ReadFile("docs/coverage.md")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(log), "pam_closed") {
		t.Error("docs/log.md names pam_closed, which no schema condition is")
	}
	n := 0
	for _, c := range Conditions() {
		if strings.HasPrefix(string(c), "pam_") {
			n++
			if !strings.Contains(string(log), "`"+string(c)+"`") {
				t.Errorf("docs/log.md does not name the condition %s", c)
			}
		}
	}
	if n == 0 {
		t.Error("no pam condition")
	}
	if !strings.Contains(string(log), "the "+spelled(n)+" conditions") {
		t.Errorf("docs/log.md does not say there are %s pam conditions", spelled(n))
	}
	row := string(cov)[strings.Index(string(cov), "| pam-hop |"):]
	row = row[:strings.Index(row, "\n")]
	if !strings.Contains(row, "agentgateway-policies#266") || strings.Contains(row, "audit#57") || strings.Contains(row, "http") {
		t.Errorf("the pam-hop row's owner issue is not the bare agentgateway-policies#266: %s", row)
	}
}

func spelled(n int) string {
	words := []string{"zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten", "eleven", "twelve", "thirteen", "fourteen", "fifteen", "sixteen", "seventeen", "eighteen", "nineteen", "twenty", "twenty-one", "twenty-two", "twenty-three", "twenty-four", "twenty-five", "twenty-six", "twenty-seven", "twenty-eight", "twenty-nine", "thirty", "thirty-one", "thirty-two", "thirty-three", "thirty-four", "thirty-five", "thirty-six", "thirty-seven", "thirty-eight", "thirty-nine", "forty", "forty-one", "forty-two", "forty-three", "forty-four", "forty-five"}
	return words[n]
}

// N3 for pam (the per-writer only_when): Check never reports a key missing or
// incomplete on a record where the key is forbidden. For every pam record
// shape and every key pam may write: if adding the key makes it unexpected,
// leaving it out reports neither missing nor incomplete.
func TestPAM_AForbiddenKeyIsNeverAlsoMissing(t *testing.T) {
	shapes := map[string][]attribute.KeyValue{
		"request": pamRequestRecord(), "open": pamStreamOpen(), "close": pamStreamClose(),
		"replay": pamReplayRecord(), "denied": pamDenied(), "denied replay": deniedReplay(),
	}
	// The values a key takes anywhere in these shapes, and one of its type:
	// a key is forbidden on a record when every one of them is refused there as
	// unexpected (a value that only contradicts the key's own is no such case).
	candidates := func(spec KeySpec) []attribute.KeyValue {
		var out []attribute.KeyValue
		for _, rec := range shapes {
			for _, kv := range rec {
				if string(kv.Key) == spec.Name {
					out = append(out, kv)
				}
			}
		}
		switch spec.Type {
		case TypeInt:
			out = append(out, attribute.Int64(spec.Name, 1))
		case TypeStringSlice:
			out = append(out, attribute.StringSlice(spec.Name, []string{"a"}))
		case TypeBool:
			out = append(out, attribute.Bool(spec.Name, true))
		default:
			out = append(out, attribute.String(spec.Name, "x"))
		}
		return out
	}
	checked := 0
	for name, rec := range shapes {
		for _, spec := range Keys() {
			if spec.Writers[WriterPAM].Level == LevelNotApplicable || spec.Writers[WriterPAM].Level == LevelNotEstablished {
				continue
			}
			// Whether it is forbidden here is the schema's: add it, in a form
			// Check reads as present, to a record that lacks it.
			base := without(rec, spec.Name)
			forbidden := true
			for _, c := range candidates(spec) {
				if !has(Check(WriterPAM, with(base, c)), un(spec.Name)) {
					forbidden = false
					break
				}
			}
			if !forbidden {
				continue
			}
			checked++
			for _, v := range Check(WriterPAM, base) {
				if v.Key == spec.Name && (v.Reason == ReasonMissing || v.Reason == ReasonIncomplete) {
					t.Errorf("%s: %s is forbidden and also %s", name, spec.Name, v.Reason)
				}
			}
		}
	}
	if checked < 20 {
		t.Errorf("only %d forbidden-key cases were probed", checked)
	}
}

// A marker an existing writer cannot raise marks nothing there, and its
// bad-format is reported where the list's own format always was: the record
// is judged as before v0.19.0.
func TestMarkers_AnUnraisableMarkerMarksNothing(t *testing.T) {
	for _, w := range []Writer{WriterRequest, WriterGateway, WriterAction, WriterController} {
		rec := with(baseRecord(w), attribute.String(KeyObjectSubresource, "status"), attribute.String(KeyIncomplete, "subresource"))
		got := Check(w, rec)
		if !slices.Equal(got, []Violation{{Key: KeyIncomplete, Reason: ReasonBadFormat}}) && !has(got, Violation{Key: KeyIncomplete, Reason: ReasonBadFormat}) {
			t.Errorf("%s: %v", w, got)
		}
		for _, v := range got {
			if v.Reason == ReasonMarkedButPresent {
				t.Errorf("%s: %v", w, got)
			}
		}
	}
}
