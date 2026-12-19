package audit_test

import (
	"strings"
	"testing"

	"github.com/krateo-platformops/audit"
)

// The strict omit rule runs to a fixed point (v0.22.0): a key forbidden only
// because another key that is itself about to be omitted is present is judged
// again against the record as it will be written, and kept if it is then
// valid. A refusal reason on an answered stream open is forbidden by the
// outcome (a reason is for a denial) and forbids a stream id in turn; the
// reason goes, and the stream id, which is true, stays.
func TestEmitPAM_AReasonOmittedForItsOwnFaultTakesNoTrueValueWithIt(t *testing.T) {
	for _, reason := range []string{audit.DenialReasonSubresourceNotAllowed, audit.DenialReasonUpgradeNotAllowed, audit.DenialReasonProtocolNotAllowed, audit.DenialReasonPathNotCanonical} {
		for _, sub := range []string{"exec", "attach", "portforward"} {
			ev := streamEvent(audit.RecordPhaseOpen)
			ev.Subresource, ev.URLPath, ev.DenialReason = sub, "/api/v1/namespaces/tenant-a/pods/web-0/"+sub, reason
			if sub == "portforward" {
				ev.Container = ""
			}
			err, attrs := emitCheckedRecord(t, audit.WriterPAM, ev)
			name := reason + " on an answered " + sub + " open"
			if v, ok := attrOf(attrs, audit.KeyPAMSessionID); !ok || v.AsString() != emitStream {
				t.Errorf("%s: the stream id was dropped", name)
			}
			if hasKey(attrs, audit.KeyDenialReason) {
				t.Errorf("%s: the reason, which an answered record cannot carry, was written", name)
			}
			if inc, _ := attrOf(attrs, audit.KeyIncomplete); !strings.Contains(inc.AsString(), audit.MarkerRefusedValue) {
				t.Errorf("%s: the omitted reason is not marked: %q", name, inc.AsString())
			}
			if err == nil {
				t.Errorf("%s: EmitChecked reports no gap", name)
			}
		}
	}
	// Controls: a malformed stream id is still omitted, with or without a reason.
	for _, reason := range []string{"", audit.DenialReasonSubresourceNotAllowed} {
		ev := streamEvent(audit.RecordPhaseOpen)
		ev.PAM.SessionID, ev.DenialReason = "not-a-uuid", reason
		_, attrs := emitCheckedRecord(t, audit.WriterPAM, ev)
		if hasKey(attrs, audit.KeyPAMSessionID) {
			t.Errorf("a malformed stream id (reason %q) was written", reason)
		}
	}
	// And a denied record keeps its reason and has no stream id: nothing changes.
	ev := streamEvent(audit.RecordPhaseOpen)
	ev.Outcome, ev.StatusCode, ev.TokenAudience, ev.Duration = audit.OutcomeDenied, 0, "", nil
	ev.DenialReason, ev.PAM.SessionID = audit.DenialReasonSubresourceNotAllowed, ""
	err, attrs := emitCheckedRecord(t, audit.WriterPAM, ev)
	if err != nil || !hasKey(attrs, audit.KeyDenialReason) || len(audit.Check(audit.WriterPAM, attrs)) > 0 {
		t.Errorf("a refusal: err=%v, reason written %v, violations %v", err, hasKey(attrs, audit.KeyDenialReason), audit.Check(audit.WriterPAM, attrs))
	}
}
