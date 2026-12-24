package audit_test

import (
	"strings"
	"testing"

	"github.com/krateo-platformops/audit"
)

// v0.32.0: somebody asks for a recording by a session id that is no UUID. The
// writer cannot name it, and the caller's text must be in no key of the record:
// the session id is left out and marked stream_id, the check is not_found, the
// outcome a failure, and Check accepts the record as marked incomplete.
func TestReplay_MalformedSessionIDIsMarkedAndNeverWritten(t *testing.T) {
	const hostile = "x'; DROP TABLE audit;-- $(rm -rf /) <script>"
	ev := replayEvent()
	ev.Outcome, ev.StatusCode = audit.OutcomeFailure, 404
	ev.PAM.SessionID = hostile
	ev.Content.ObjectKey, ev.Content.Check, ev.Content.GivenHeadSHA256 = "", audit.ContentCheckNotFound, ""
	ev.AffectedUser = ""
	ev.URLPath = "/sessions/replay" // the writer's own text, never the caller's
	_, attrs := emitRecord(t, audit.WriterPAM, ev)
	for _, kv := range attrs {
		if strings.Contains(kv.Value.Emit(), "DROP TABLE") || strings.Contains(kv.Value.Emit(), "rm -rf") || strings.Contains(kv.Value.Emit(), "<script>") {
			t.Errorf("the caller's text is in %s", kv.Key)
		}
	}
	if hasKey(attrs, audit.KeyPAMSessionID) {
		t.Error("a session id that is no UUID was written")
	}
	if v, _ := attrOf(attrs, audit.KeyIncomplete); !strings.Contains(v.Emit(), "stream_id") {
		t.Errorf("not marked stream_id: %v", v.Emit())
	}
	if v, _ := attrOf(attrs, audit.KeyContentCheck); v.Emit() != audit.ContentCheckNotFound {
		t.Errorf("check = %v", v.Emit())
	}
	// the gap is named by its marker, so Check reports it as incomplete and nothing else
	if got := audit.Check(audit.WriterPAM, attrs); len(got) != 1 || got[0] != (audit.Violation{Key: audit.KeyPAMSessionID, Reason: audit.ReasonIncomplete}) {
		t.Errorf("Check does not accept the marked record as incomplete: %v", got)
	}
}
