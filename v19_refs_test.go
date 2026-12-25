package audit_test

import (
	"fmt"
	"math/rand"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/krateo-platformops/audit"
)

// Round 3, M1, the counted demonstration: strict Emit never loses a recording
// reference (a stream id, an object key, a hash, a capture) that was true on
// the event, because of a fault in ANOTHER field. A reference is judged here
// by the corpus, not by the code under test: each base event is built by hand
// with reference values that are valid by construction (literals of the right
// format) and a record that is valid by construction (every other test of this package emits and
// checks the same bases and finds no violation); a fault is a value no valid
// event holds (a hostile string, an out-of-range number, a control character).
// The reference is excused only when the fault is in its OWN field, where
// refusing it is the rule. Every other absence counts, and the count must be 0.
type fault struct {
	name string
	own  string // the reference key this fault refuses by being its own value, if any
	set  func(*audit.Event)
}

func faults() []fault {
	neg := -5 * time.Second
	return []fault{
		{"user.name", "", func(e *audit.Event) { e.UserName = "a\x00b" }},
		{"actor class", "", func(e *audit.Event) { e.ActorClass = "zzz" }},
		{"action", "", func(e *audit.Event) { e.Action = "zzz" }},
		{"verb", "", func(e *audit.Event) { e.Verb = "zzz" }},
		{"status", "", func(e *audit.Event) { e.StatusCode = 700 }},
		{"outcome", "", func(e *audit.Event) { e.Outcome = "bogus" }},
		{"denial reason", "", func(e *audit.Event) { e.DenialReason = "zzz" }},
		{"token audience", "", func(e *audit.Event) { e.TokenAudience = "a b\n" }},
		{"namespace", "", func(e *audit.Event) { e.Namespace = "UP PER" }},
		{"version", "", func(e *audit.Event) { e.Version = "V 1" }},
		{"resource", "", func(e *audit.Event) { e.Resource = "Pods" }},
		{"subresource", "", func(e *audit.Event) { e.Subresource = "Exec!" }},
		{"object name", "", func(e *audit.Event) { e.ObjectName = "A B" }},
		{"url path", "", func(e *audit.Event) { e.URLPath = "/x?q=1" }},
		// v0.22.0: each refusal reason before a stream on a record that was not
		// denied (the reason is forbidden by the outcome, and forbids a stream id
		// in turn), a path that is not canonical on an answered record, and a
		// legacy proxy path that derives no subresource.
		{"denial reason subresource_not_allowed", "", func(e *audit.Event) { e.DenialReason = audit.DenialReasonSubresourceNotAllowed }},
		{"denial reason upgrade_not_allowed", "", func(e *audit.Event) { e.DenialReason = audit.DenialReasonUpgradeNotAllowed }},
		{"denial reason protocol_not_allowed", "", func(e *audit.Event) { e.DenialReason = audit.DenialReasonProtocolNotAllowed }},
		{"denial reason path_not_canonical", "", func(e *audit.Event) { e.DenialReason = audit.DenialReasonPathNotCanonical }},
		{"url path that is not canonical", "", func(e *audit.Event) { e.URLPath = "/api/v1/namespaces/tenant-a//pods/web-0/exec" }},
		{"url path of the legacy proxy form", "", func(e *audit.Event) { e.URLPath = "/api/v1/proxy/namespaces/tenant-a/pods/web-0/exec" }},
		{"request id", "", func(e *audit.Event) { e.RequestID = "a\nb" }},
		{"phase", "", func(e *audit.Event) { e.RecordPhase = "zzz" }},
		{"duration", "", func(e *audit.Event) { e.Duration = &neg }},
		{"container", "", func(e *audit.Event) { e.Container = "rm -rf /" }},
		{"grant id", "", func(e *audit.Event) { e.PAM.GrantID = "a b" }},
		{"user agent", "", func(e *audit.Event) { e.UserAgent = "a\x00b" }},
		{"source ips", "", func(e *audit.Event) { e.SourceIPs = []string{"nope"} }},
		{"on behalf of, which a success never has", "", func(e *audit.Event) { e.OnBehalfOf = "bob" }},
		{"stdin count", "", func(e *audit.Event) { e.Content.Bytes.Stdin = audit.Int64(-1) }},
		{"stream id (own)", audit.KeyPAMSessionID, func(e *audit.Event) { e.PAM.SessionID = "not-a-uuid" }},
		{"object key (own)", audit.KeyContentObjectKey, func(e *audit.Event) { e.Content.ObjectKey = "sessions/../x" }},
		{"hash (own)", audit.KeyContentSHA256, func(e *audit.Event) { e.Content.SHA256 = "xyz" }},
		{"capture (own)", audit.KeyContentCapture, func(e *audit.Event) { e.Content.Capture = "zzz" }},
	}
}

func TestEmitPAM_NoTrueRecordingReferenceIsDroppedForAnotherFault(t *testing.T) {
	const keyPf = "sessions/2026/12/17/00000000-0000-4000-8000-0000000000cc.pfwd"
	pf := closeEvent()
	pf.Subresource, pf.Container, pf.URLPath = "portforward", "", "/api/v1/namespaces/tenant-a/pods/web-0/portforward"
	pf.Content.ObjectKey, pf.Content.Bytes = keyPf, audit.ContentBytes{Forward: audit.Int64(10)}
	failed := closeEvent()
	failed.Outcome, failed.StatusCode, failed.TokenAudience = audit.OutcomeFailure, 500, ""
	bases := map[string]audit.Event{"exec close": closeEvent(), "portforward close": pf, "failed exec close": failed, "served replay": replayEvent(), "exec open": streamEvent(audit.RecordPhaseOpen)}
	fs := faults()
	var combos [][]fault
	for i := range fs {
		combos = append(combos, []fault{fs[i]})
		for j := i + 1; j < len(fs); j++ {
			combos = append(combos, []fault{fs[i], fs[j]})
		}
	}
	r := rand.New(rand.NewSource(11))
	for n := 0; n < 3000; n++ {
		combos = append(combos, []fault{fs[r.Intn(len(fs))], fs[r.Intn(len(fs))], fs[r.Intn(len(fs))]})
	}
	audit.ResetJointProbeStats()
	var events, carrying, refs, absent, excused atomic.Int64
	type job struct {
		name string
		base audit.Event
		c    []fault
	}
	var jobs []job
	for name, base := range bases {
		for _, c := range combos {
			jobs = append(jobs, job{name, base, c})
		}
	}
	// the events are independent (the library's counters are atomic): shared among the CPUs
	parallelEach(len(jobs), func(n int) {
		name, base, c := jobs[n].name, jobs[n].base, jobs[n].c
		ev := base
		ev.Content.Bytes = base.Content.Bytes
		own := map[string]bool{}
		for _, f := range c {
			f.set(&ev)
			if f.own != "" {
				own[f.own] = true
			}
		}
		_, attrs := emitRecord(t, audit.WriterPAM, ev)
		events.Add(1)
		want := map[string]string{}
		if base.PAM.SessionID != "" {
			want[audit.KeyPAMSessionID] = base.PAM.SessionID
		}
		if base.Content.ObjectKey != "" {
			want[audit.KeyContentObjectKey] = base.Content.ObjectKey
		}
		if base.Content.SHA256 != "" {
			want[audit.KeyContentSHA256] = base.Content.SHA256
		}
		if base.Content.Capture != "" {
			want[audit.KeyContentCapture] = base.Content.Capture
		}
		if len(want) > 0 {
			carrying.Add(1)
		}
		for k, v := range want {
			refs.Add(1)
			if got, ok := attrOf(attrs, k); ok && got.AsString() == v {
				continue
			}
			absent.Add(1)
			if own[k] {
				excused.Add(1)
				continue
			}
			t.Errorf("%s: %s was dropped by faults %v", name, k, faultNames(c))
		}
	})
	largest, capped := audit.JointProbeStats()
	t.Logf("JOINT SEARCH largest=%d bound=%d capped=%d", largest, audit.MaxJointProbes, capped)
	if capped > 0 {
		t.Errorf("%d searches of the corpus went past the bound of %d combinations", capped, audit.MaxJointProbes)
	}
	t.Logf("COUNTS events=%d carrying_a_reference=%d reference_instances=%d absent=%d excused_by_own_value=%d unexcused=%d", events.Load(), carrying.Load(), refs.Load(), absent.Load(), excused.Load(), absent.Load()-excused.Load())
}

func faultNames(c []fault) []string {
	out := make([]string, len(c))
	for i, f := range c {
		out[i] = f.name
	}
	return out
}

// Every key whose standing depends on another key's value, and what becomes of
// it when that key is the one omitted: a key whose own value is valid and that
// is governed by an omitted key stays (the record is written non-conforming
// with the gap marked, and EmitChecked says so); a key wrong by its own value
// goes whatever else happened.
func TestEmitPAM_KeysScopedByAnOmittedKeyStay(t *testing.T) {
	const (
		dur = "krateo.audit.duration_ms"
		ph  = "krateo.audit.record_phase"
	)
	pf := closeEvent()
	pf.Subresource, pf.Container, pf.URLPath = "portforward", "", "/api/v1/namespaces/tenant-a/pods/web-0/portforward"
	pf.Content.ObjectKey, pf.Content.Bytes = "sessions/2026/12/17/00000000-0000-4000-8000-0000000000cc.pfwd", audit.ContentBytes{Forward: audit.Int64(10)}
	allContent := []string{audit.KeyContentObjectKey, audit.KeyContentSHA256, audit.KeyContentCapture, "krateo.audit.content.bytes.stdout"}
	for _, c := range []struct {
		name    string
		base    audit.Event
		fault   func(*audit.Event)
		stays   []string
		omitted []string
	}{
		{"action omitted: a phase some action allows stays (per-action value)", closeEvent(), func(e *audit.Event) { e.Action = "zzz" }, []string{ph, audit.KeyPAMSessionID, dur}, []string{audit.KeyAction}},
		{"phase omitted: content and duration, which phase scopes, stay", closeEvent(), func(e *audit.Event) { e.RecordPhase = "zzz" }, append([]string{dur, audit.KeyPAMSessionID}, allContent...), []string{ph}},
		{"outcome omitted: content, which an answered close scopes, stays", closeEvent(), func(e *audit.Event) { e.Outcome = "bogus" }, append([]string{audit.KeyPAMSessionID, dur}, allContent...), []string{audit.KeyOutcome}},
		{"subresource omitted: the stream id, content and container stay", closeEvent(), func(e *audit.Event) { e.Subresource = "Exec!" }, append([]string{audit.KeyPAMSessionID, "krateo.audit.object_ref.container"}, allContent...), []string{audit.KeyObjectSubresource}},
		{"capture omitted: the object key and hash, which a stored capture scopes, stay", closeEvent(), func(e *audit.Event) { e.Content.Capture = "zzz" }, []string{audit.KeyContentObjectKey, audit.KeyContentSHA256, audit.KeyPAMSessionID}, []string{audit.KeyContentCapture}},
		{"portforward: the outcome omitted keeps the forward count and the key", pf, func(e *audit.Event) { e.Outcome = "bogus" }, []string{audit.KeyContentObjectKey, "krateo.audit.content.bytes.forward"}, []string{audit.KeyOutcome}},
		{"a served replay with its outcome omitted keeps its recording", replayEvent(), func(e *audit.Event) { e.Outcome = "bogus" }, []string{audit.KeyContentObjectKey, audit.KeyPAMSessionID}, []string{audit.KeyOutcome}},
		{"a value wrong by itself goes whatever else happened: the phase no action allows", closeEvent(), func(e *audit.Event) { e.Action = "zzz"; e.RecordPhase = "ZZ" }, []string{audit.KeyPAMSessionID}, []string{audit.KeyAction, ph}},
		{"a key the shape forbids, with nothing omitted that governs it, goes", closeEvent(), func(e *audit.Event) { e.OnBehalfOf = "bob" }, []string{audit.KeyPAMSessionID}, []string{audit.KeyOnBehalfOf}},
	} {
		ev := c.base
		c.fault(&ev)
		err, attrs := emitCheckedRecord(t, audit.WriterPAM, ev)
		if err == nil {
			t.Errorf("%s: EmitChecked is nil", c.name)
		}
		for _, k := range c.stays {
			if !hasKey(attrs, k) {
				t.Errorf("%s: %s was dropped", c.name, k)
			}
		}
		for _, k := range c.omitted {
			if hasKey(attrs, k) {
				t.Errorf("%s: %s is still on the record", c.name, k)
			}
		}
	}
}

// The bound can fire: lowered, a search past it keeps the key, the record is not
// conforming and EmitChecked says so; and the corpus tests above fail on it.
func TestEmitPAM_ThePastTheBoundKeepsTheKeyAndSaysSo(t *testing.T) {
	ev := closeEvent()
	ev.Outcome, ev.RecordPhase, ev.Subresource = "bogus", "zzz", "Exec!"
	audit.ResetJointProbeStats()
	old := audit.SetJointProbeCap(1)
	defer audit.SetJointProbeCap(old)
	err, attrs := emitCheckedRecord(t, audit.WriterPAM, ev)
	if _, capped := audit.JointProbeStats(); capped == 0 {
		t.Error("a bound of 1 was never reached")
	}
	if err == nil {
		t.Error("EmitChecked is nil past the bound")
	}
	for _, k := range []string{audit.KeyPAMSessionID, audit.KeyContentObjectKey, audit.KeyContentSHA256} {
		if !hasKey(attrs, k) {
			t.Errorf("%s was dropped past the bound", k)
		}
	}
}

// docs/usage.md states the bound the code has.
func TestEmitPAM_TheDocStatesTheBound(t *testing.T) {
	b, err := os.ReadFile("docs/usage.md")
	if err != nil {
		t.Fatal(err)
	}
	if want := fmt.Sprintf("%d combinations", audit.MaxJointProbes); !strings.Contains(string(b), want) {
		t.Errorf("docs/usage.md does not say %q", want)
	}
	if !strings.Contains(string(b), "maxJointProbes") {
		t.Error("docs/usage.md does not name the constant maxJointProbes")
	}
}
