package audit

import (
	"slices"
	"testing"

	"go.opentelemetry.io/otel/attribute"
)

// The gateway that left the chain of forwarded addresses out whole marks source_ips (v0.34.0).
func TestSourceIPs_TheGatewayMarksAChainItLeftOut(t *testing.T) {
	ev := func(ips []string, omitted bool) Event {
		return Event{Action: "call", Verb: "get", Outcome: OutcomeSuccess, ServerAddress: "h", HTTPMethod: "GET",
			SourceIPs: ips, SourceIPsOmitted: omitted}
	}
	violations := func(a []attribute.KeyValue) []Violation {
		var out []Violation
		for _, v := range Check(WriterGateway, a) {
			if v.Key == KeySourceIPs || v.Key == KeyIncomplete {
				out = append(out, v)
			}
		}
		return out
	}
	ips := []string{"203.0.113.7", "198.51.100.2"}

	// the flag, with and without addresses: no key, the mark, and Check is content
	for name, e := range map[string]Event{"flag with addresses": ev(ips, true), "flag without addresses": ev(nil, true), "flag with the last hop only": ev(ips[1:], true)} {
		a := emitAccess(t, WriterGateway, e)
		if _, ok := valOf(a, KeySourceIPs); ok {
			t.Errorf("%s: source_ips written", name)
		}
		if !slices.Contains(incompleteMarkers(a), "source_ips") {
			t.Errorf("%s: no mark (%v)", name, incompleteMarkers(a))
		}
		// Check's answer for any marked key is "incomplete" (a gap the record names), nothing else
		if v := violations(a); len(v) != 1 || v[0] != (Violation{Key: KeySourceIPs, Reason: ReasonIncomplete}) {
			t.Errorf("%s: Check says %v, want exactly %s incomplete", name, v, KeySourceIPs)
		}
	}
	// no flag, addresses: written, not marked
	a := emitAccess(t, WriterGateway, ev(ips, false))
	if got := listIn(t, a, KeySourceIPs); !slices.Equal(got, ips) || slices.Contains(incompleteMarkers(a), "source_ips") {
		t.Errorf("no flag: %v, marks %v", got, incompleteMarkers(a))
	}
	// no flag, no addresses: nothing changes, the key is missing as before
	b := emitAccess(t, WriterGateway, ev(nil, false))
	if !hasViolation(Check(WriterGateway, b), KeySourceIPs, ReasonMissing) {
		t.Errorf("no flag, no addresses: not missing: %v", Check(WriterGateway, b))
	}
	// another writer ignores the flag, and the mark on it is a bad list
	c := emitAccess(t, WriterAction, ev(ips, true))
	if _, ok := valOf(c, KeySourceIPs); !ok {
		t.Errorf("action writer: the flag was not ignored")
	}
	g := emitAccess(t, WriterGateway, ev(ips, true)) // carries the mark and no key
	for _, w := range []Writer{WriterRequest, WriterAction} {
		if !hasViolation(Check(w, g), KeyIncomplete, ReasonBadFormat) {
			t.Errorf("the mark on the %s writer is not refused: %v", w, Check(w, g))
		}
	}
}
