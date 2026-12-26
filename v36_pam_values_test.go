package audit

import (
	"slices"
	"testing"

	"go.opentelemetry.io/otel/attribute"
)

// v0.36.0: krateo.audit.content.capture stream_cut, and
// krateo.audit.content.check too_large.

func TestV36_Values(t *testing.T) {
	if ContentCaptureStreamCut != "stream_cut" || ContentCheckTooLarge != "too_large" {
		t.Errorf("constants %q, %q", ContentCaptureStreamCut, ContentCheckTooLarge)
	}
	d, _ := LookupKey(KeyContentCheck)
	if !slices.Equal(d.Values, []string{ContentCheckOk, ContentCheckUnconfirmed, ContentCheckIncomplete, ContentCheckMismatch,
		ContentCheckBroken, ContentCheckNotFound, ContentCheckUnavailable, ContentCheckTooLarge}) {
		t.Errorf("content.check values %v", d.Values)
	}
}

// v36Record is a named record.
type v36Record struct {
	name string
	rec  []attribute.KeyValue
}

// v36Captures are close records of recorded streams, whole and in pieces, with
// and without each key a stored recording needs or refuses, and records that
// close nothing. capture is the value each of them carries.
func v36Captures(capture string) []v36Record {
	c := attribute.String(KeyContentCapture, capture)
	reason := attribute.String(KeyContentCaptureReason, ContentCaptureReasonProtocol)
	whole, pieces := with(pamStreamClose(), c), with(piecesClose(), c)
	forward := with(without(pieces, KeyContentBytesStdin, KeyContentBytesStdout, KeyContentBytesStderr, KeyObjectContainer),
		attribute.String(KeyObjectSubresource, "portforward"), attribute.Int64(KeyContentBytesForward, 2048),
		attribute.String(KeyURLPath, "/api/v1/namespaces/tenant-a/pods/web-0/portforward"))
	bare := without(pieces, KeyHTTPStatusCode, KeyTokenAudience)
	out := []v36Record{
		{"whole", whole},
		{"in pieces", pieces},
		{"forward, in pieces", forward},
		{"in pieces, failure", with(bare, attribute.String(KeyOutcome, OutcomeFailure), attribute.Int(KeyHTTPStatusCode, 500))},
		{"whole, a reason", with(whole, reason)},
		{"in pieces, a reason", with(pieces, reason)},
		{"in pieces, not started", with(pieces, attribute.String(KeyContentCaptureReason, ContentCaptureReasonNotStarted))},
		{"in pieces, both hashes", with(pieces, attribute.String(KeyContentSHA256, pamHash))},
		{"in pieces, one-object key", with(pieces, attribute.String(KeyContentObjectKey, pamKey))},
		{"in pieces, head hash marked", with(without(pieces, KeyContentHeadSHA256), attribute.String(KeyIncomplete, "content_head_hash"))},
		{"whole, hash marked", with(without(whole, KeyContentSHA256), attribute.String(KeyIncomplete, "content_hash"))},
		{"whole, key marked", with(without(whole, KeyContentObjectKey), attribute.String(KeyIncomplete, "content_object_key"))},
		{"nothing stored", without(whole, KeyContentSHA256, KeyContentObjectKey)},
		{"forward without its count", without(forward, KeyContentBytesForward)},
		{"an open record", with(pamStreamOpen(), c)},
		{"a request", with(pamRequestRecord(), c)},
		{"a replay", with(pamReplayRecord(), c)},
		{"a denied close", with(bare, attribute.String(KeyOutcome, OutcomeDenied), attribute.String(KeyDenialReason, DenialReasonGrantNotActive))},
	}
	for _, k := range []string{KeyContentPieces, KeyContentHeadSHA256, KeyContentObjectKey, KeyContentBytesStdin, KeyContentBytesStdout, KeyContentBytesStderr} {
		out = append(out, v36Record{"in pieces without " + k, without(pieces, k)})
	}
	return out
}

// stream_cut follows every rule of terminated_at_cap: the same answer of Check
// on every shape, and the same answer of every condition.
func TestV36_StreamCutIsAsTerminatedAtCap(t *testing.T) {
	cut := v36Captures(ContentCaptureStreamCut)
	for i, capped := range v36Captures(ContentCaptureTerminatedAtCap) {
		if a, b := Check(WriterPAM, capped.rec), Check(WriterPAM, cut[i].rec); !slices.Equal(a, b) {
			t.Errorf("%s: terminated_at_cap %v, stream_cut %v", capped.name, a, b)
		}
		for _, c := range Conditions() {
			if a, b := Holds(c, capped.rec), Holds(c, cut[i].rec); a != b {
				t.Errorf("%s: condition %s holds %v with terminated_at_cap, %v with stream_cut", capped.name, c, a, b)
			}
		}
	}
}

// The same rules, by hand: what Check must say of each named shape (nil: it
// conforms).
func TestV36_StreamCut(t *testing.T) {
	recs := v36Captures(ContentCaptureStreamCut)
	for _, tc := range []struct {
		name string
		want []Violation
	}{
		{"whole", nil},
		{"in pieces", nil},
		{"forward, in pieces", nil},
		{"in pieces, failure", nil},
		{"in pieces, a reason", []Violation{un(KeyContentCaptureReason)}},
		{"whole, a reason", []Violation{un(KeyContentCaptureReason)}},
		{"in pieces, both hashes", []Violation{un(KeyContentSHA256)}},
		{"in pieces, one-object key", []Violation{un(KeyContentObjectKey)}},
		{"in pieces without " + KeyContentPieces, []Violation{un(KeyContentHeadSHA256), miss(KeyContentSHA256)}},
		{"in pieces without " + KeyContentHeadSHA256, []Violation{miss(KeyContentHeadSHA256)}},
		{"in pieces without " + KeyContentObjectKey, []Violation{miss(KeyContentObjectKey)}},
		{"in pieces without " + KeyContentBytesStdin, []Violation{miss(KeyContentBytesStdin)}},
		{"forward without its count", []Violation{miss(KeyContentBytesForward)}},
		{"in pieces, head hash marked", []Violation{{Key: KeyContentHeadSHA256, Reason: ReasonIncomplete}}},
		{"an open record", []Violation{un(KeyContentCapture)}},
		{"a request", []Violation{un(KeyContentCapture)}},
		{"a replay", []Violation{un(KeyContentCapture)}},
		{"a denied close", []Violation{un(KeyContentCapture)}},
	} {
		i := slices.IndexFunc(recs, func(r v36Record) bool { return r.name == tc.name })
		if i < 0 {
			t.Fatalf("no record %q", tc.name)
		}
		got := Check(WriterPAM, recs[i].rec)
		if tc.want == nil && len(got) > 0 {
			t.Errorf("%s: %v", tc.name, got)
		}
		for _, v := range tc.want {
			if !has(got, v) {
				t.Errorf("%s: want %v in %v", tc.name, v, got)
			}
		}
	}
}

// A replay of a recording with stream_cut is judged as one with complete: ok
// when the chain holds and the three values the caller gave match, unconfirmed
// when the caller did not give all three. The check says whether the recording
// is what was stored, not whether the session was whole.
func TestV36_ReplayOfAStreamCutRecording(t *testing.T) {
	value := func(rec []attribute.KeyValue, key string) string {
		i := slices.IndexFunc(rec, func(kv attribute.KeyValue) bool { return string(kv.Key) == key })
		if i < 0 {
			t.Fatalf("%s is not on the record", key)
		}
		return rec[i].Value.Emit()
	}
	for _, capture := range []string{ContentCaptureComplete, ContentCaptureStreamCut} {
		closing := with(piecesClose(), attribute.String(KeyContentCapture, capture))
		if got := Check(WriterPAM, closing); len(got) > 0 {
			t.Errorf("%s, the closing record: %v", capture, got)
		}
		ok, unconfirmed := replayInPieces(ContentCheckOk, 3), replayInPieces(ContentCheckUnconfirmed, 3)
		for _, replay := range [][]attribute.KeyValue{ok, unconfirmed} {
			if got := Check(WriterPAM, replay); len(got) > 0 {
				t.Errorf("%s, a replay with the check %s: %v", capture, value(replay, KeyContentCheck), got)
			}
			// both records are about the same recording
			for _, k := range []string{KeyPAMSessionID, KeyContentPieces, KeyContentObjectKey} {
				if a, b := value(closing, k), value(replay, k); a != b {
					t.Errorf("%s: %s is %q on the closing record, %q on the replay", capture, k, a, b)
				}
			}
		}
		// ok: the last hash given is the closing record's; without it the record is refused
		if a, b := value(closing, KeyContentHeadSHA256), value(ok, KeyContentGivenHeadSHA256); a != b {
			t.Errorf("%s: the last hash is %q, the hash given %q", capture, a, b)
		}
		if got := Check(WriterPAM, without(ok, KeyContentGivenHeadSHA256)); !has(got, miss(KeyContentGivenHeadSHA256)) {
			t.Errorf("%s: ok without the hash given: %v", capture, got)
		}
		// unconfirmed: no hash given
		if got := Check(WriterPAM, with(unconfirmed, attribute.String(KeyContentGivenHeadSHA256, replayGivenHead))); !has(got, un(KeyContentGivenHeadSHA256)) {
			t.Errorf("%s: unconfirmed with a hash given: %v", capture, got)
		}
		// the replay does not repeat how the capture ended
		if got := Check(WriterPAM, with(ok, attribute.String(KeyContentCapture, capture))); !has(got, un(KeyContentCapture)) {
			t.Errorf("%s: the capture on a replay: %v", capture, got)
		}
	}
}

// too_large is a failure's: a replay that was not served.
func TestV36_TooLarge(t *testing.T) {
	failed := replayFailed(ContentCheckTooLarge, 413)
	for _, r := range []v36Record{
		{"a failure", failed},
		{"a failure, with the pieces", with(failed, attribute.Int64(KeyContentPieces, 400))},
		{"a failure, no status", without(failed, KeyHTTPStatusCode)},
		{"a failure, the person not known", without(failed, KeyAffectedUser)},
	} {
		if got := Check(WriterPAM, r.rec); len(got) > 0 {
			t.Errorf("%s: %v", r.name, got)
		}
	}
	check := attribute.String(KeyContentCheck, ContentCheckTooLarge)
	session := attribute.String(KeyPAMSessionID, replaySession)
	for _, tc := range []struct {
		name string
		rec  []attribute.KeyValue
		want Violation
	}{
		{"on a success", replayWithCheck(ContentCheckTooLarge), un(KeyContentCheck)},
		{"on a success, in pieces", replayInPieces(ContentCheckTooLarge, 400), un(KeyContentCheck)},
		{"on a refusal", with(replayRefused(DenialReasonReplayNotAllowed), check), un(KeyContentCheck)},
		{"on the own session", with(replayRefused(DenialReasonReplayOwnSession), session, check), un(KeyContentCheck)},
		{"on a listing", with(replayList(), check), un(KeyContentCheck)},
		{"on a stream close", with(pamStreamClose(), check), un(KeyContentCheck)},
		{"with the given hash", with(failed, attribute.String(KeyContentGivenHeadSHA256, replayGivenHead)), un(KeyContentGivenHeadSHA256)},
		{"with an object key", with(failed, attribute.String(KeyContentObjectKey, pamPrefix)), un(KeyContentObjectKey)},
		{"without the session", without(failed, KeyPAMSessionID), miss(KeyPAMSessionID)},
	} {
		if got := Check(WriterPAM, tc.rec); !has(got, tc.want) {
			t.Errorf("%s: want %v in %v", tc.name, tc.want, got)
		}
	}
	// the same conditions as unavailable, on a failure and on a success
	for _, pair := range [][2][]attribute.KeyValue{
		{replayFailed(ContentCheckUnavailable, 503), replayFailed(ContentCheckTooLarge, 503)},
		{replayWithCheck(ContentCheckUnavailable), replayWithCheck(ContentCheckTooLarge)},
	} {
		for _, c := range Conditions() {
			if a, b := Holds(c, pair[0]), Holds(c, pair[1]); a != b {
				t.Errorf("condition %s holds %v with unavailable, %v with too_large", c, a, b)
			}
		}
	}
}

// Both values are the pam writer's only.
func TestV36_OtherWritersMayNotWriteThem(t *testing.T) {
	for _, kv := range []attribute.KeyValue{attribute.String(KeyContentCapture, ContentCaptureStreamCut), attribute.String(KeyContentCheck, ContentCheckTooLarge)} {
		for _, w := range []Writer{WriterRequest, WriterGateway, WriterAction, WriterController} {
			if got := Check(w, with(baseRecord(w), kv)); !has(got, Violation{Key: string(kv.Key), Reason: ReasonNotForWriter}) {
				t.Errorf("%s: %v", w, got)
			}
		}
	}
}
