package audit_test

import (
	"strings"
	"testing"

	"github.com/krateo-platformops/audit"
)

const emitHead = "7f83b1657ff1fc53b92dc18148a1d65dfc2d4b1fa3d677284addd200126d9069"

func piecesEvent() audit.Event {
	ev := closeEvent()
	ev.Content.SHA256 = ""
	ev.Content.ObjectKey = "sessions/2026/12/17/00000000-0000-4000-8000-0000000000bb/"
	ev.Content.Pieces = 3
	ev.Content.HeadSHA256 = emitHead
	return ev
}

// v0.32.0: Emit writes a recording kept in pieces, and a record that Emit
// writes passes Check for the pam writer.
func TestEmitPAM_RecordingInPieces(t *testing.T) {
	_, attrs := emitRecord(t, audit.WriterPAM, piecesEvent())
	if v := audit.Check(audit.WriterPAM, attrs); len(v) > 0 {
		t.Fatalf("Check refuses what Emit wrote: %v", v)
	}
	if v, ok := attrOf(attrs, audit.KeyContentPieces); !ok || v.AsInt64() != 3 {
		t.Errorf("pieces: %v %v", v, ok)
	}
	if v, ok := attrOf(attrs, audit.KeyContentHeadSHA256); !ok || v.AsString() != emitHead {
		t.Errorf("head hash: %v %v", v, ok)
	}
	if hasKey(attrs, audit.KeyContentSHA256) {
		t.Error("a recording in pieces carries content.sha256")
	}
}

func TestEmitPAM_PartialRecording(t *testing.T) {
	ev := piecesEvent()
	ev.Content.Capture = audit.ContentCapturePartial
	ev.Content.CaptureReason = audit.ContentCaptureReasonProtocol
	_, attrs := emitRecord(t, audit.WriterPAM, ev)
	if v := audit.Check(audit.WriterPAM, attrs); len(v) > 0 {
		t.Fatalf("Check refuses what Emit wrote: %v", v)
	}
	if v, ok := attrOf(attrs, audit.KeyContentCaptureReason); !ok || v.AsString() != "protocol" {
		t.Errorf("capture_reason: %v %v", v, ok)
	}
	// A partial capture without a reason is a gap Emit reports through Check, never hides.
	ev.Content.CaptureReason = ""
	_, attrs = emitRecord(t, audit.WriterPAM, ev)
	found := false
	for _, v := range audit.Check(audit.WriterPAM, attrs) {
		if v.Key == audit.KeyContentCaptureReason && v.Reason == audit.ReasonMissing {
			found = true
		}
	}
	if !found {
		t.Error("a partial capture without a reason was not reported missing")
	}
}

// Both hash keys set: Emit keeps the record valid by writing neither extra.
func TestEmitPAM_BothHashesAreNeverWritten(t *testing.T) {
	ev := piecesEvent()
	ev.Content.SHA256 = emitHash
	_, attrs := emitRecord(t, audit.WriterPAM, ev)
	if hasKey(attrs, audit.KeyContentSHA256) && hasKey(attrs, audit.KeyContentHeadSHA256) {
		t.Fatal("a record with both hash keys was written")
	}
}

// The command line of an exec stays out of every record, also of a recording
// kept in pieces: the event carries it in the request URI and in the path's
// query, which pam refuses; nothing of it may reach an attribute or the body.
func TestEmitPAM_ExecCommandAppearsNowhere(t *testing.T) {
	const cmd = "ZZCOMMANDMARK"
	for name, mutate := range map[string]func(*audit.Event){
		"complete, in pieces": func(e *audit.Event) {},
		"partial": func(e *audit.Event) {
			e.Content.Capture = audit.ContentCapturePartial
			e.Content.CaptureReason = audit.ContentCaptureReasonRecordingFailed
		},
	} {
		ev := piecesEvent()
		mutate(&ev)
		ev.RequestURI = "/api/v1/namespaces/tenant-a/pods/web-0/exec?command=" + cmd + "&command=--token&stdin=true"
		ev.URLPath = "/api/v1/namespaces/tenant-a/pods/web-0/exec?command=" + cmd
		ev.Message = "exec " + cmd
		r, attrs := emitRecord(t, audit.WriterPAM, ev)
		if strings.Contains(r.Body().AsString(), cmd) {
			t.Errorf("%s: the body carries the command: %q", name, r.Body().AsString())
		}
		for _, kv := range attrs {
			if strings.Contains(kv.Value.Emit(), cmd) {
				t.Errorf("%s: %s carries the command", name, kv.Key)
			}
		}
	}
}
