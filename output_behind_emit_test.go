package audit_test

import (
	"slices"
	"testing"

	"go.opentelemetry.io/otel/attribute"

	"github.com/krateo-platformops/audit"
)

// writtenWithout are the attributes but the key k, as text, in their order.
func writtenWithout(attrs []attribute.KeyValue, k string) []string {
	var out []string
	for _, kv := range attrs {
		if string(kv.Key) != k {
			out = append(out, string(kv.Key)+"="+kv.Value.Emit())
		}
	}
	return out
}

// nil writes nothing, true and false are both written as booleans, and the
// rest of the record is the same.
func TestEmitPAM_OutputBehind(t *testing.T) {
	attach := closeEvent()
	attach.Subresource, attach.URLPath = "attach", "/api/v1/namespaces/tenant-a/pods/web-0/attach"
	for _, tc := range []struct {
		name string
		ev   audit.Event
	}{{"an exec, whole", closeEvent()}, {"an exec, in pieces", piecesEvent()}, {"an attach", attach}} {
		err, absent := emitCheckedRecord(t, audit.WriterPAM, tc.ev)
		if err != nil || hasKey(absent, audit.KeyContentOutputBehindAtEnd) || hasKey(absent, audit.KeyIncomplete) {
			t.Errorf("%s, nil: err=%v %v", tc.name, err, absent)
		}
		for _, behind := range []bool{true, false} {
			ev := tc.ev
			ev.Content.OutputBehindAtEnd = &behind
			err, attrs := emitCheckedRecord(t, audit.WriterPAM, ev)
			v, ok := attrOf(attrs, audit.KeyContentOutputBehindAtEnd)
			if err != nil || !ok || v.Type() != attribute.BOOL || v.AsBool() != behind {
				t.Errorf("%s, %v: err=%v written %v %v", tc.name, behind, err, ok, v)
			}
			if got := audit.Check(audit.WriterPAM, attrs); len(got) > 0 {
				t.Errorf("%s, %v: %v", tc.name, behind, got)
			}
			if a, b := writtenWithout(attrs, audit.KeyContentOutputBehindAtEnd), writtenWithout(absent, ""); !slices.Equal(a, b) {
				t.Errorf("%s, %v: the rest of the record is\n%q\nwithout the key\n%q", tc.name, behind, a, b)
			}
		}
	}
}

// On a record that may not carry it the value is left out, never written as
// something else: the gap is marked and EmitChecked returns an error.
func TestEmitPAM_OutputBehindRefused(t *testing.T) {
	captured := func(capture string) audit.Event {
		ev := piecesEvent()
		ev.Content.Capture = capture
		return ev
	}
	partial := captured(audit.ContentCapturePartial)
	partial.Content.CaptureReason = audit.ContentCaptureReasonRecordingFailed
	failed := closeEvent()
	failed.Content = audit.Content{Capture: audit.ContentCaptureFailed, Bytes: failed.Content.Bytes}
	forward := piecesEvent()
	forward.Subresource, forward.Container, forward.URLPath = "portforward", "", "/api/v1/namespaces/tenant-a/pods/web-0/portforward"
	forward.Content.Bytes = audit.ContentBytes{Forward: audit.Int64(2048)}
	for _, tc := range []struct {
		name string
		ev   audit.Event
	}{
		{"terminated at the cap", captured(audit.ContentCaptureTerminatedAtCap)},
		{"cut off", captured(audit.ContentCaptureStreamCut)},
		{"partial", partial},
		{"failed", failed},
		{"a port-forward", forward},
		{"an open record", streamEvent(audit.RecordPhaseOpen)},
		{"a request", requestEvent()},
		{"a replay", replayEvent()},
	} {
		err, absent := emitCheckedRecord(t, audit.WriterPAM, tc.ev)
		if err != nil || hasKey(absent, audit.KeyContentOutputBehindAtEnd) || hasKey(absent, audit.KeyIncomplete) {
			t.Errorf("%s, nil: err=%v %v", tc.name, err, absent)
		}
		for _, behind := range []bool{true, false} {
			ev := tc.ev
			ev.Content.OutputBehindAtEnd = &behind
			err, attrs := emitCheckedRecord(t, audit.WriterPAM, ev)
			if err == nil || hasKey(attrs, audit.KeyContentOutputBehindAtEnd) || !slices.Contains(markersOfRecord(attrs), audit.MarkerRefusedValue) {
				t.Errorf("%s, %v: err=%v written %v markers %v", tc.name, behind, err, hasKey(attrs, audit.KeyContentOutputBehindAtEnd), markersOfRecord(attrs))
			}
			if a, b := writtenWithout(attrs, audit.KeyIncomplete), writtenWithout(absent, ""); !slices.Equal(a, b) {
				t.Errorf("%s, %v: the rest of the record is\n%q\nwithout the value\n%q", tc.name, behind, a, b)
			}
		}
	}
}
