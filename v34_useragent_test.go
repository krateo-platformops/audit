package audit

import (
	"slices"
	"strings"
	"testing"
)

// A user agent above 1,024 bytes is cut with the suffix and the record says so (v0.34.0).
func TestUserAgent_ACutValueIsMarked(t *testing.T) {
	for _, w := range []Writer{WriterRequest, WriterGateway, WriterAction} {
		for _, tc := range []struct {
			name string
			ua   string
			cut  bool
		}{
			{"short", "curl/8.0", false},
			{"exactly the bound", strings.Repeat("a", maxUserAgentLength), false},
			{"one byte above", strings.Repeat("a", maxUserAgentLength+1), true},
			{"long", strings.Repeat("a", 5000), true},
		} {
			a := emitAccess(t, w, Event{Action: "call", Verb: "get", Outcome: OutcomeSuccess, ServerAddress: "h", UserAgent: tc.ua})
			v, ok := valOf(a, KeyUserAgent)
			if !ok {
				t.Fatalf("%s, %s: no user agent", w, tc.name)
			}
			if got := strings.HasSuffix(v.AsString(), userAgentTruncateSuffix); got != tc.cut {
				t.Errorf("%s, %s: suffix = %v, want %v", w, tc.name, got, tc.cut)
			}
			if got := slices.Contains(incompleteMarkers(a), MarkerUserAgentCut); got != tc.cut {
				t.Errorf("%s, %s: marker = %v, want %v (%v)", w, tc.name, got, tc.cut, incompleteMarkers(a))
			}
			for _, vi := range Check(w, a) {
				if vi.Key == KeyIncomplete {
					t.Errorf("%s, %s: Check says %v", w, tc.name, vi)
				}
			}
		}
	}
}
