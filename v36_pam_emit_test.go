package audit_test

import (
	"testing"

	"github.com/krateo-platformops/audit"
)

// v0.36.0: Emit writes the two values, and what it writes passes Check.
func TestEmitPAM_StreamCutAndTooLarge(t *testing.T) {
	cut := piecesEvent()
	cut.Content.Capture = audit.ContentCaptureStreamCut
	tooLarge := replayEvent()
	tooLarge.Outcome, tooLarge.StatusCode, tooLarge.TokenAudience = audit.OutcomeFailure, 413, ""
	tooLarge.Content = audit.Content{Check: audit.ContentCheckTooLarge, Pieces: 400}
	for _, tc := range []struct {
		key, value string
		ev         audit.Event
	}{
		{audit.KeyContentCapture, "stream_cut", cut},
		{audit.KeyContentCheck, "too_large", tooLarge},
	} {
		err, attrs := emitCheckedRecord(t, audit.WriterPAM, tc.ev)
		if v := audit.Check(audit.WriterPAM, attrs); err != nil || len(v) > 0 || hasKey(attrs, audit.KeyIncomplete) {
			t.Errorf("%s: err=%v violations=%v", tc.value, err, v)
		}
		if v, _ := attrOf(attrs, tc.key); v.Emit() != tc.value {
			t.Errorf("%s: %s = %q", tc.value, tc.key, v.Emit())
		}
		if v, ok := attrOf(attrs, audit.KeyContentPieces); !ok || v.AsInt64() != tc.ev.Content.Pieces {
			t.Errorf("%s: pieces = %v %v", tc.value, v, ok)
		}
	}
	// A reason beside stream_cut, and too_large on a success, are left out and marked.
	cut.Content.CaptureReason = audit.ContentCaptureReasonProtocol
	served := replayEvent()
	served.Content.Check, served.Content.GivenHeadSHA256 = audit.ContentCheckTooLarge, ""
	for key, ev := range map[string]audit.Event{audit.KeyContentCaptureReason: cut, audit.KeyContentCheck: served} {
		err, attrs := emitCheckedRecord(t, audit.WriterPAM, ev)
		if err == nil || hasKey(attrs, key) || !hasKey(attrs, audit.KeyIncomplete) {
			t.Errorf("%s: err=%v, written %v, marked %v", key, err, hasKey(attrs, key), hasKey(attrs, audit.KeyIncomplete))
		}
	}
}
