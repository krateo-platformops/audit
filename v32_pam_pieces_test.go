package audit

import (
	"crypto/sha256"
	"fmt"
	"slices"
	"strings"
	"testing"

	"go.opentelemetry.io/otel/attribute"
)

// v0.32.0: the recording of a session kept in pieces (content.pieces,
// content.head_sha256, content.capture partial, content.capture_reason).

// pamPrefix is the key of a recording kept in pieces: the prefix of the pieces.
const pamPrefix = "sessions/2026/12/17/00000000-0000-4000-8000-0000000000bb/"

const pamHead = "7f83b1657ff1fc53b92dc18148a1d65dfc2d4b1fa3d677284addd200126d9069"

// piecesClose is the close record of a recording kept in pieces: the end piece
// is stored (capture complete), so it has a head hash and no content.sha256.
func piecesClose() []attribute.KeyValue {
	return with(without(pamStreamClose(), KeyContentSHA256, KeyContentObjectKey),
		attribute.String(KeyContentObjectKey, pamPrefix),
		attribute.Int64(KeyContentPieces, 3),
		attribute.String(KeyContentHeadSHA256, pamHead),
	)
}

// partialClose is a recording whose end piece was not stored.
func partialClose() []attribute.KeyValue {
	return with(without(piecesClose(), KeyContentCapture),
		attribute.String(KeyContentCapture, ContentCapturePartial),
		attribute.String(KeyContentCaptureReason, ContentCaptureReasonRecordingFailed),
	)
}

func TestPieces_RecordsThatConform(t *testing.T) {
	for name, rec := range map[string][]attribute.KeyValue{
		"complete, in pieces": piecesClose(),
		"terminated at cap, in pieces": with(without(piecesClose(), KeyContentCapture),
			attribute.String(KeyContentCapture, ContentCaptureTerminatedAtCap)),
		"partial, reason recording_failed": partialClose(),
		"partial, reason protocol": with(without(partialClose(), KeyContentCaptureReason),
			attribute.String(KeyContentCaptureReason, ContentCaptureReasonProtocol)),
		"one piece":                         with(without(piecesClose(), KeyContentPieces), attribute.Int64(KeyContentPieces, 1)),
		"the old whole recording":           pamStreamClose(),
		"old failed, no reason":             with(without(pamStreamClose(), KeyContentObjectKey, KeyContentSHA256), attribute.String(KeyContentCapture, ContentCaptureFailed)),
		"a replay of a recording in pieces": with(pamReplayRecord(), attribute.String(KeyContentObjectKey, pamPrefix), attribute.Int64(KeyContentPieces, 3)),
		"failed, with a reason": with(without(pamStreamClose(), KeyContentObjectKey, KeyContentSHA256, KeyContentCapture),
			attribute.String(KeyContentCapture, ContentCaptureFailed), attribute.String(KeyContentCaptureReason, ContentCaptureReasonNotStarted)),
	} {
		if got := Check(WriterPAM, rec); len(got) > 0 {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestPieces_Refusals(t *testing.T) {
	failed := without(pamStreamClose(), KeyContentObjectKey, KeyContentSHA256, KeyContentCapture)
	failed = with(failed, attribute.String(KeyContentCapture, ContentCaptureFailed))
	for name, tc := range map[string]struct {
		rec  []attribute.KeyValue
		want Violation
	}{
		// both hash keys together
		"both hashes, in pieces: the whole-object hash is refused": {
			with(piecesClose(), attribute.String(KeyContentSHA256, pamHash)), Violation{Key: KeyContentSHA256, Reason: ReasonUnexpected}},
		"both hashes, partial": {
			with(partialClose(), attribute.String(KeyContentSHA256, pamHash)), Violation{Key: KeyContentSHA256, Reason: ReasonUnexpected}},
		"a head hash on a whole recording (no pieces)": {
			with(pamStreamClose(), attribute.String(KeyContentHeadSHA256, pamHead)), Violation{Key: KeyContentHeadSHA256, Reason: ReasonUnexpected}},
		// exactly one of the two when something was stored
		"in pieces without a head hash":    {without(piecesClose(), KeyContentHeadSHA256), miss(KeyContentHeadSHA256)},
		"a whole recording without a hash": {without(pamStreamClose(), KeyContentSHA256), miss(KeyContentSHA256)},
		// partial
		"partial without a reason": {without(partialClose(), KeyContentCaptureReason), miss(KeyContentCaptureReason)},
		"partial without pieces":   {without(partialClose(), KeyContentPieces), miss(KeyContentPieces)},
		"partial without a key":    {without(partialClose(), KeyContentObjectKey), miss(KeyContentObjectKey)},
		// not_started says nothing was stored, so it is never partial's reason
		"partial with not_started": {
			with(without(partialClose(), KeyContentCaptureReason), attribute.String(KeyContentCaptureReason, ContentCaptureReasonNotStarted)),
			Violation{Key: KeyContentCaptureReason, Reason: ReasonUnexpected}},
		// the head hash of nothing is never a chain's end
		"a head hash of 64 zeros": {
			with(without(piecesClose(), KeyContentHeadSHA256), attribute.String(KeyContentHeadSHA256, strings.Repeat("0", 64))),
			Violation{Key: KeyContentHeadSHA256, Reason: ReasonUnexpected}},
		"the head hash of no input": {
			with(without(piecesClose(), KeyContentHeadSHA256), attribute.String(KeyContentHeadSHA256, fmt.Sprintf("%x", sha256.Sum256(nil)))),
			Violation{Key: KeyContentHeadSHA256, Reason: ReasonUnexpected}},
		"a head hash of no input on a partial recording": {
			with(without(partialClose(), KeyContentHeadSHA256), attribute.String(KeyContentHeadSHA256, fmt.Sprintf("%x", sha256.Sum256(nil)))),
			Violation{Key: KeyContentHeadSHA256, Reason: ReasonUnexpected}},
		// the key's form says whether the recording is in pieces
		"the prefix without pieces": {
			with(without(pamStreamClose(), KeyContentObjectKey), attribute.String(KeyContentObjectKey, pamPrefix)),
			Violation{Key: KeyContentObjectKey, Reason: ReasonUnexpected}},
		"pieces with a .cast key": {
			with(without(piecesClose(), KeyContentObjectKey), attribute.String(KeyContentObjectKey, pamKey)),
			Violation{Key: KeyContentObjectKey, Reason: ReasonUnexpected}},
		"a prefix without the trailing slash": {
			with(without(piecesClose(), KeyContentObjectKey), attribute.String(KeyContentObjectKey, strings.TrimSuffix(pamPrefix, "/"))),
			Violation{Key: KeyContentObjectKey, Reason: ReasonBadFormat}},
		"a prefix with an extension": {
			with(without(piecesClose(), KeyContentObjectKey), attribute.String(KeyContentObjectKey, strings.TrimSuffix(pamPrefix, "/")+".cast/")),
			Violation{Key: KeyContentObjectKey, Reason: ReasonBadFormat}},
		// a reason on a capture whose end piece was stored
		"complete with a reason": {
			with(pamStreamClose(), attribute.String(KeyContentCaptureReason, ContentCaptureReasonProtocol)), Violation{Key: KeyContentCaptureReason, Reason: ReasonUnexpected}},
		"complete in pieces with a reason": {
			with(piecesClose(), attribute.String(KeyContentCaptureReason, ContentCaptureReasonProtocol)), Violation{Key: KeyContentCaptureReason, Reason: ReasonUnexpected}},
		"terminated at cap with a reason": {
			with(without(pamStreamClose(), KeyContentCapture), attribute.String(KeyContentCapture, ContentCaptureTerminatedAtCap),
				attribute.String(KeyContentCaptureReason, ContentCaptureReasonProtocol)), Violation{Key: KeyContentCaptureReason, Reason: ReasonUnexpected}},
		// values
		"a reason outside the set": {
			with(without(partialClose(), KeyContentCaptureReason), attribute.String(KeyContentCaptureReason, "disk_full")), Violation{Key: KeyContentCaptureReason, Reason: ReasonBadEnum}},
		"zero pieces": {
			with(without(piecesClose(), KeyContentPieces), attribute.Int64(KeyContentPieces, 0)), Violation{Key: KeyContentPieces, Reason: ReasonOutOfRange}},
		"a head hash that is not hex": {
			with(without(piecesClose(), KeyContentHeadSHA256), attribute.String(KeyContentHeadSHA256, "not-a-hash")), Violation{Key: KeyContentHeadSHA256, Reason: ReasonBadFormat}},
		"an upper-case head hash": {
			with(without(piecesClose(), KeyContentHeadSHA256), attribute.String(KeyContentHeadSHA256, fmt.Sprintf("%X", sha256.Sum256([]byte("Hello World!"))))), Violation{Key: KeyContentHeadSHA256, Reason: ReasonBadFormat}},
		// nothing stored: no pieces
		"pieces on a failed capture": {
			with(failed, attribute.Int64(KeyContentPieces, 2)), Violation{Key: KeyContentPieces, Reason: ReasonUnexpected}},
		"a head hash on a failed capture": {
			with(failed, attribute.String(KeyContentHeadSHA256, pamHead)), Violation{Key: KeyContentHeadSHA256, Reason: ReasonUnexpected}},
		"pieces on an open record": {
			with(pamStreamOpen(), attribute.Int64(KeyContentPieces, 2)), Violation{Key: KeyContentPieces, Reason: ReasonUnexpected}},
	} {
		if got := Check(WriterPAM, tc.rec); !has(got, tc.want) {
			t.Errorf("%s: want %v in %v", name, tc.want, got)
		}
	}
}

// A writer that stored the pieces and cannot give the head hash marks it, and
// the record is incomplete, not silent.
func TestPieces_HeadHashMarker(t *testing.T) {
	rec := with(without(piecesClose(), KeyContentHeadSHA256), attribute.String(KeyIncomplete, "content_head_hash"))
	if got := Check(WriterPAM, rec); !slices.Equal(got, []Violation{{Key: KeyContentHeadSHA256, Reason: ReasonIncomplete}}) {
		t.Errorf("a marked head hash: %v", got)
	}
	// the marker is pam's own
	for _, w := range []Writer{WriterRequest, WriterGateway, WriterAction, WriterController} {
		if MarkerAllowed("content_head_hash", w) {
			t.Errorf("MarkerAllowed(content_head_hash, %s)", w)
		}
	}
	if !MarkerAllowed("content_head_hash", WriterPAM) {
		t.Error("MarkerAllowed(content_head_hash, pam) is false")
	}
}

// Only pam writes the new keys.
func TestPieces_OtherWritersMayNotWriteThem(t *testing.T) {
	for _, k := range []attribute.KeyValue{
		attribute.Int64(KeyContentPieces, 2), attribute.String(KeyContentHeadSHA256, pamHead),
		attribute.String(KeyContentCaptureReason, ContentCaptureReasonProtocol),
	} {
		for _, w := range []Writer{WriterRequest, WriterGateway, WriterAction, WriterController} {
			if got := Check(w, with(baseRecord(w), k)); len(got) == 0 {
				t.Errorf("%s accepted %s", w, k.Key)
			}
		}
	}
}

func TestPieces_Conditions(t *testing.T) {
	closeWith := func(more ...attribute.KeyValue) []attribute.KeyValue {
		return with(without(pamStreamClose(), KeyContentCapture, KeyContentSHA256, KeyContentObjectKey), more...)
	}
	capt := func(c string) attribute.KeyValue { return attribute.String(KeyContentCapture, c) }
	pcs := attribute.Int64(KeyContentPieces, 2)
	open := with(without(pamStreamOpen()), capt(ContentCapturePartial))
	for _, tc := range []struct {
		c     Condition
		attrs []attribute.KeyValue
		want  bool
	}{
		// stored: partial now counts
		{CondPAMCaptureStored, closeWith(capt(ContentCapturePartial)), true},
		{CondPAMCaptureStored, closeWith(capt(ContentCaptureFailed)), false},
		{CondPAMObjectStored, closeWith(capt(ContentCapturePartial)), true},
		{CondPAMCapturePartial, closeWith(capt(ContentCapturePartial)), true},
		{CondPAMCapturePartial, closeWith(capt(ContentCaptureComplete)), false},
		{CondPAMCapturePartial, closeWith(capt(ContentCaptureFailed)), false},
		{CondPAMCapturePartial, closeWith(), false},
		{CondPAMCapturePartial, open, false}, // not a close
		{CondPAMCaptureReasoned, closeWith(capt(ContentCapturePartial)), true},
		{CondPAMCaptureReasoned, closeWith(capt(ContentCaptureFailed)), true},
		{CondPAMCaptureReasoned, closeWith(capt(ContentCaptureComplete)), false},
		{CondPAMCaptureReasoned, closeWith(capt(ContentCaptureTerminatedAtCap)), false},
		{CondPAMCaptureReasoned, closeWith(), false},
		{CondPAMInPieces, closeWith(capt(ContentCaptureComplete), pcs), true},
		{CondPAMInPieces, closeWith(capt(ContentCapturePartial), pcs), true},
		{CondPAMInPieces, closeWith(capt(ContentCaptureComplete)), false},
		{CondPAMInPieces, closeWith(capt(ContentCaptureFailed), pcs), false}, // nothing stored
		{CondPAMWholeStored, closeWith(capt(ContentCaptureComplete)), true},
		{CondPAMWholeStored, closeWith(capt(ContentCaptureTerminatedAtCap)), true},
		{CondPAMWholeStored, closeWith(capt(ContentCaptureComplete), pcs), false},
		{CondPAMWholeStored, closeWith(capt(ContentCaptureFailed)), false},
		{CondPAMWholeStored, closeWith(capt(ContentCapturePartial)), true}, // pieces missing: the missing pieces key is reported on its own
	} {
		if got := Holds(tc.c, tc.attrs); got != tc.want {
			t.Errorf("%s on %v = %v, want %v", tc.c, tc.attrs, got, tc.want)
		}
	}
}

// Values of the new capture reason and the capture key.
func TestPieces_Values(t *testing.T) {
	cr, _ := LookupKey(KeyContentCaptureReason)
	if !slices.Equal(cr.Values, []string{ContentCaptureReasonRecordingFailed, ContentCaptureReasonProtocol, ContentCaptureReasonNotStarted}) {
		t.Errorf("capture_reason values %v", cr.Values)
	}
	for c, v := range map[string]string{ContentCaptureReasonRecordingFailed: "recording_failed", ContentCaptureReasonProtocol: "protocol", ContentCaptureReasonNotStarted: "not_started"} {
		if c != v {
			t.Errorf("constant %q, want %q", c, v)
		}
	}
	if p, ok := LookupKey(KeyContentPieces); !ok || p.Min == nil || *p.Min != 1 {
		t.Errorf("pieces: %+v", p)
	}
}
