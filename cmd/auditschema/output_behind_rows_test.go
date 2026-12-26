package main

import (
	"go.opentelemetry.io/otel/attribute"

	"github.com/krateo-platformops/audit"
)

// outputBehindRows are the rows condition pam_output_behind_allowed decides
// on: every action, phase, stream kind, outcome and capture it reads.
func outputBehindRows() [][]attribute.KeyValue {
	s := attribute.String
	d, _ := audit.LookupKey(audit.KeyContentCapture)
	var rows [][]attribute.KeyValue
	for _, action := range []string{audit.ActionPAMStream, audit.ActionPAMRequest, audit.ActionPAMReplay} {
		for _, phase := range []string{audit.RecordPhaseOpen, audit.RecordPhaseClose} {
			for _, sub := range []string{"exec", "attach", "portforward", "log"} {
				for _, outcome := range []string{audit.OutcomeSuccess, audit.OutcomeFailure, audit.OutcomeDenied} {
					row := []attribute.KeyValue{s(audit.KeyAction, action), s(audit.KeyRecordPhase, phase), s(audit.KeyObjectSubresource, sub), s(audit.KeyOutcome, outcome)}
					rows = append(rows, row)
					for _, c := range d.Values {
						rows = append(rows, setKey(row, s(audit.KeyContentCapture, c)))
					}
				}
			}
		}
	}
	return rows
}
