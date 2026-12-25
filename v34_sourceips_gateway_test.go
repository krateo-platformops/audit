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

	// the flag with the last hop alone (what the gateway keeps): written as given, with the mark, and
	// Check answers exactly "incomplete" for the key, as for the mark without the key
	h := emitAccess(t, WriterGateway, ev(ips[1:], true))
	if got := listIn(t, h, KeySourceIPs); !slices.Equal(got, ips[1:]) {
		t.Errorf("flag with the last hop: source_ips = %v, want %v", got, ips[1:])
	}
	if !slices.Contains(incompleteMarkers(h), "source_ips") {
		t.Errorf("flag with the last hop: no mark (%v)", incompleteMarkers(h))
	}
	want := []Violation{{Key: KeySourceIPs, Reason: ReasonIncomplete}}
	if v := violations(h); !slices.Equal(v, want) {
		t.Errorf("flag with the last hop: Check says %v, want exactly %v", v, want)
	}
	// the shape of the collector's row: the last hop and the mark
	row := []attribute.KeyValue{}
	for _, kv := range emitAccess(t, WriterGateway, ev(ips, false)) {
		switch string(kv.Key) {
		case KeySourceIPs:
			kv = attribute.StringSlice(KeySourceIPs, ips[1:])
		case KeyIncomplete:
			continue
		}
		row = append(row, kv)
	}
	row = append(row, attribute.String(KeyIncomplete, "source_ips"))
	if v := violations(row); !slices.Equal(v, want) {
		t.Errorf("the collector's row (last hop and mark): Check says %v, want exactly %v", v, want)
	}
	// the flag without addresses: no key, the mark, and Check says incomplete
	n := emitAccess(t, WriterGateway, ev(nil, true))
	if _, ok := valOf(n, KeySourceIPs); ok {
		t.Errorf("flag without addresses: source_ips written")
	}
	if v := violations(n); len(v) != 1 || v[0] != (Violation{Key: KeySourceIPs, Reason: ReasonIncomplete}) {
		t.Errorf("flag without addresses: Check says %v, want exactly %s incomplete", v, KeySourceIPs)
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
	g := emitAccess(t, WriterGateway, ev(ips, true)) // carries the mark
	for _, w := range []Writer{WriterRequest, WriterAction} {
		if !hasViolation(Check(w, g), KeyIncomplete, ReasonBadFormat) {
			t.Errorf("the mark on the %s writer is not refused: %v", w, Check(w, g))
		}
	}
	// the exception is for the pair only: another key beside its own mark, on the gateway writer
	// (the mark "method" is allowed there), stays marked-but-present
	m := []attribute.KeyValue{}
	for _, kv := range emitAccess(t, WriterGateway, ev(ips, false)) {
		if string(kv.Key) != KeyIncomplete { // the list of marks once only
			m = append(m, kv)
		}
	}
	m = append(m, attribute.String(KeyIncomplete, "method"))
	if _, ok := valOf(m, KeyHTTPMethod); !ok {
		t.Fatalf("the test row has no %s", KeyHTTPMethod)
	}
	if !hasViolation(Check(WriterGateway, m), KeyHTTPMethod, ReasonMarkedButPresent) {
		t.Errorf("the gateway writer: %s beside its mark is not marked-but-present: %v", KeyHTTPMethod, Check(WriterGateway, m))
	}
}
