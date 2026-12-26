package main

import (
	"go.opentelemetry.io/otel/attribute"

	"github.com/krateo-platformops/audit"
)

// v36Rows are the rows the conditions decide on with the values of v0.36.0:
// a close record with the capture stream_cut on each subresource and outcome,
// with and without pieces, a reason and each form of the key; and the check
// too_large on each action and outcome, with and without pieces and the hash
// the caller gave.
func v36Rows() [][]attribute.KeyValue {
	s := attribute.String
	pieces := attribute.Int64(audit.KeyContentPieces, 3)
	var rows [][]attribute.KeyValue
	for _, o := range []string{audit.OutcomeSuccess, audit.OutcomeFailure, audit.OutcomeDenied} {
		for _, sub := range []string{"exec", "attach", "portforward", "log"} {
			for _, ph := range []string{audit.RecordPhaseOpen, audit.RecordPhaseClose} {
				row := func(more ...attribute.KeyValue) []attribute.KeyValue {
					return append([]attribute.KeyValue{s(audit.KeyAction, audit.ActionPAMStream), s(audit.KeyRecordPhase, ph), s(audit.KeyOutcome, o),
						s(audit.KeyObjectSubresource, sub), s(audit.KeyContentCapture, audit.ContentCaptureStreamCut)}, more...)
				}
				rows = append(rows, row(), row(pieces),
					row(s(audit.KeyContentCaptureReason, audit.ContentCaptureReasonNotStarted)),
					row(s(audit.KeyContentObjectKey, "sessions/2026/12/17/u/"), pieces),
					row(s(audit.KeyContentObjectKey, "sessions/2026/12/17/u/")),
					row(s(audit.KeyContentObjectKey, "sessions/2026/12/17/u.cast"), pieces))
			}
		}
		for _, a := range []string{audit.ActionPAMReplay, audit.ActionPAMReplayList, audit.ActionPAMRequest} {
			row := func(more ...attribute.KeyValue) []attribute.KeyValue {
				return append([]attribute.KeyValue{s(audit.KeyAction, a), s(audit.KeyOutcome, o), s(audit.KeyContentCheck, audit.ContentCheckTooLarge)}, more...)
			}
			rows = append(rows, row(), row(pieces), row(s(audit.KeyContentGivenHeadSHA256, "7f83b1657ff1fc53b92dc18148a1d65dfc2d4b1fa3d677284addd200126d9069")))
		}
	}
	return rows
}
