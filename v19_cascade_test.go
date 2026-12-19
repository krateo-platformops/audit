package audit_test

import (
	"strings"
	"testing"

	"github.com/krateo-platformops/audit"
)

// Third review, M1: strict emit omits only the keys whose own value Check
// refuses, each named by its marker. A recording reference that is valid by
// itself (the stream id, the object key, the hash) is never dropped because of
// an unrelated bad field: the record is written with the gap marked, and Check
// then says what is still wrong.
func TestEmitPAM_AnUnrelatedBadFieldNeverDropsARecordingReference(t *testing.T) {
	refs := []string{audit.KeyPAMSessionID, audit.KeyContentObjectKey, audit.KeyContentSHA256}
	for name, tc := range map[string]struct {
		mutate  func(*audit.Event)
		omitted string
		marker  string
	}{
		"a subresource in capitals":  {func(e *audit.Event) { e.Subresource = "Exec" }, audit.KeyObjectSubresource, "subresource"},
		"a grant that is a token":    {func(e *audit.Event) { e.PAM.GrantID = "a b" }, audit.KeyPAMGrantID, "grant_id"},
		"a capture outside its set":  {func(e *audit.Event) { e.Content.Capture = "zzz" }, audit.KeyContentCapture, "refused_value"},
		"a phase outside its set":    {func(e *audit.Event) { e.RecordPhase = "zzz" }, audit.KeyRecordPhase, "refused_value"},
		"an outcome outside its set": {func(e *audit.Event) { e.Outcome = "bogus" }, audit.KeyOutcome, "refused_value"},
		"an action outside its set":  {func(e *audit.Event) { e.Action = "zzz" }, audit.KeyAction, "action"},
		"a verb outside its set":     {func(e *audit.Event) { e.Verb = "zzz" }, audit.KeyVerb, "verb"},
		"a resource in capitals":     {func(e *audit.Event) { e.Resource = "Pods" }, audit.KeyObjectResource, "refused_value"},
		"a status of 700":            {func(e *audit.Event) { e.StatusCode = 700 }, audit.KeyHTTPStatusCode, "refused_value"},
	} {
		ev := closeEvent()
		tc.mutate(&ev)
		_, attrs := emitRecord(t, audit.WriterPAM, ev)
		if hasKey(attrs, tc.omitted) {
			t.Errorf("%s: %s is still on the record", name, tc.omitted)
		}
		for _, k := range refs {
			if !hasKey(attrs, k) {
				t.Errorf("%s: the valid reference %s was dropped", name, k)
			}
		}
		inc, _ := attrOf(attrs, audit.KeyIncomplete)
		if !strings.Contains(inc.AsString(), tc.marker) {
			t.Errorf("%s: krateo.audit.incomplete is %q, want it to name %s", name, inc.AsString(), tc.marker)
		}
		for _, v := range audit.Check(audit.WriterPAM, attrs) {
			switch v.Reason {
			case audit.ReasonMissing, audit.ReasonIncomplete, audit.ReasonUnexpected, audit.ReasonNotForAction:
			default:
				t.Errorf("%s: Emit left a refused value: %s %s", name, v.Key, v.Reason)
			}
		}
	}
}

// What is wrong in the shape of the record alone is still omitted, though:
// only a key that depends on an omitted one is kept.
func TestEmitPAM_AKeyWrongOnItsOwnShapeIsStillOmitted(t *testing.T) {
	ev := closeEvent()
	ev.Subresource = "Exec" // refused: omitted; the stream id depends on it, and stays
	ev.OnBehalfOf = "bob"   // a success never carries it: omitted
	_, attrs := emitRecord(t, audit.WriterPAM, ev)
	if hasKey(attrs, audit.KeyOnBehalfOf) {
		t.Error("on_behalf_of on a success is still on the record")
	}
	if !hasKey(attrs, audit.KeyPAMSessionID) {
		t.Error("the stream id was dropped")
	}
}

// A value that is wrong under every action is refused by itself, though the
// action that Check would judge it by was omitted: the phase of a record
// whose action is outside the set never reaches the record or its body.
func TestEmitPAM_AValueOfNoActionIsOmittedWhenTheActionIs(t *testing.T) {
	ev := closeEvent()
	ev.Action = "watch"
	ev.RecordPhase = "ZZ-hostile\x1b[31m"
	rr, attrs := emitRecord(t, audit.WriterPAM, ev)
	if hasKey(attrs, audit.KeyRecordPhase) {
		t.Error("a phase no action allows is on the record")
	}
	if b := rr.Body().AsString(); strings.Contains(b, "ZZ") || strings.Contains(b, "\x1b") {
		t.Errorf("the body carries the phase: %q", b)
	}
	if err, _ := emitCheckedRecord(t, audit.WriterPAM, ev); err == nil {
		t.Error("EmitChecked is nil for an omitted action and phase")
	}
}
