package audit

import (
	"slices"
	"testing"

	"go.opentelemetry.io/otel/attribute"
)

// The refusals before a stream belong to pam alone: bad-enum on every other writer.
func TestPAM_RefusalReasonsArePAMsOnly(t *testing.T) {
	for _, r := range RefusalsBeforeAStream() {
		for _, w := range []Writer{WriterRequest, WriterGateway, WriterAction, WriterController} {
			attrs := append(baseRecord(w), attribute.String(KeyDenialReason, r))
			got := Check(w, attrs)
			// A writer that has no denial reason refuses the key itself.
			if !slices.Contains(got, Violation{Key: KeyDenialReason, Reason: ReasonBadEnum}) && !slices.Contains(got, Violation{Key: KeyDenialReason, Reason: ReasonNotForWriter}) {
				t.Errorf("%s: %s is not refused: %v", w, r, got)
			}
		}
	}
}
