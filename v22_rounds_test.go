package audit_test

import (
	"errors"
	"slices"
	"sort"
	"testing"

	"github.com/krateo-platformops/audit"
)

// omittedKeys is the sorted set of keys EmitChecked says it left out.
func omittedKeys(t *testing.T, err error) []string {
	t.Helper()
	var ee *audit.EmitError
	if !errors.As(err, &ee) {
		t.Fatalf("EmitChecked returned %v, want an *EmitError", err)
	}
	o := slices.Clone(ee.Omitted)
	sort.Strings(o)
	return o
}

func eventWith(base audit.Event, names ...string) audit.Event {
	ev := base
	for _, f := range faults() {
		if slices.Contains(names, f.name) {
			f.set(&ev)
		}
	}
	return ev
}

// The strict omit rule runs in rounds, and what a later round frees or forbids
// is pinned here: a cap at one round, or at two, changes each of these
// records. Each is a record with several faults, a key of which is forbidden
// only because of another key that the first round omits (or that a second
// round omits), so the written record is the fixed point of the rule and not
// the first round's. The expected keys are the whole of what is omitted: the
// keys with a fault of their own, and every key the rest of the record then
// forbids; no other key goes.
func TestEmitPAM_TheOmitRuleNeedsMoreThanOneRound(t *testing.T) {
	for _, c := range []struct {
		name    string
		base    audit.Event
		faults  []string
		rounds  int // rounds that omit something; a cap below it changes the record
		omitted []string
	}{
		{"an invalid outcome, a bad namespace and a reason for a canonical path", requestEvent(), []string{"outcome", "namespace", "denial reason path_not_canonical"}, 2,
			[]string{"k8s.namespace.name", "krateo.audit.denial_reason", "krateo.audit.outcome", "url.path"}},
		{"an invalid action, a bad resource and namespace, a reason for a canonical path", deniedEvent(), []string{"action", "denial reason path_not_canonical", "resource", "namespace"}, 3,
			[]string{"k8s.namespace.name", "krateo.action", "krateo.audit.denial_reason", "krateo.audit.duration_ms", "krateo.audit.object_ref.api_version", "krateo.audit.object_ref.name", "krateo.audit.object_ref.resource", "krateo.audit.record_phase", "url.path"}},
		{"an invalid action, a bad name and namespace, a reason for a canonical path", deniedEvent(), []string{"namespace", "object name", "denial reason path_not_canonical", "action"}, 3,
			[]string{"k8s.namespace.name", "krateo.action", "krateo.audit.denial_reason", "krateo.audit.duration_ms", "krateo.audit.object_ref.api_version", "krateo.audit.object_ref.name", "krateo.audit.object_ref.resource", "krateo.audit.record_phase", "url.path"}},
	} {
		err, attrs := emitCheckedRecord(t, audit.WriterPAM, eventWith(c.base, c.faults...))
		if got := omittedKeys(t, err); !slices.Equal(got, c.omitted) {
			t.Errorf("%s (%d rounds): omitted\n got  %q\n want %q", c.name, c.rounds, got, c.omitted)
		}
		// The written record is a fixed point: nothing it still carries is forbidden for a reason that is not an omitted key's.
		for _, v := range audit.Check(audit.WriterPAM, attrs) {
			if (v.Reason == audit.ReasonUnexpected || v.Reason == audit.ReasonNotForAction) && !hasKey(attrs, audit.KeyIncomplete) {
				t.Errorf("%s: %s %s on a record that does not say it is incomplete", c.name, v.Key, v.Reason)
			}
		}
	}
}

// A pure cycle (A forbidden only because B is present, B only because A is) has
// no key to start from: every key of it is omitted, the safe direction, each is
// named, the record says it is incomplete and EmitChecked returns an error.
// The schema produces one: a refusal as path_not_canonical beside a canonical
// url.path (the reason is forbidden by the path), a path that does not read as
// the subresource the record names (the path is forbidden by the subresource),
// and a subresource, which the reason forbids (a refusal that read no path
// names no object). No key is omitted for a fault of its own.
func TestEmitPAM_APureCycleOmitsEveryKeyOfIt(t *testing.T) {
	ev := deniedEvent()
	ev.DenialReason, ev.Subresource, ev.Duration = audit.DenialReasonPathNotCanonical, "failure", nil
	audit.ResetFixedPointCycles()
	err, attrs := emitCheckedRecord(t, audit.WriterPAM, ev)
	if n := audit.FixedPointCycles(); n != 1 {
		t.Errorf("the record reached the cycle branch %d times, want 1", n)
	}
	want := []string{"k8s.namespace.name", "krateo.audit.denial_reason", "krateo.audit.object_ref.api_version", "krateo.audit.object_ref.name", "krateo.audit.object_ref.resource", "krateo.audit.object_ref.subresource", "url.path"}
	if got := omittedKeys(t, err); !slices.Equal(got, want) {
		t.Errorf("the cycle omitted\n got  %q\n want %q", got, want)
	}
	for _, k := range want {
		if hasKey(attrs, k) {
			t.Errorf("%s is written", k)
		}
	}
	if !hasKey(attrs, audit.KeyIncomplete) {
		t.Errorf("the record does not say it is incomplete")
	}
	for _, v := range audit.Check(audit.WriterPAM, attrs) {
		if v.Reason == audit.ReasonUnexpected || v.Reason == audit.ReasonNotForAction {
			t.Errorf("the record still carries %s %s", v.Key, v.Reason)
		}
	}
}
