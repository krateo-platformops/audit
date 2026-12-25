package main

import (
	"go.opentelemetry.io/otel/attribute"

	"github.com/krateo-platformops/audit"
)

// v35Rows are the rows the condition of the consent keys decides on: no key,
// each key alone, two, all three, an empty value of each, on the record, the
// withdrawal and another action.
func v35Rows() [][]attribute.KeyValue {
	s := attribute.String
	var rows [][]attribute.KeyValue
	keys := []attribute.KeyValue{
		s(audit.KeyConsentKind, "newsletter"),
		s(audit.KeyConsentTextVersion, "v1"),
		s(audit.KeyConsentGivenAt, "2026-12-25T09:00:00Z"),
	}
	empties := []attribute.KeyValue{
		s(audit.KeyConsentKind, ""),
		s(audit.KeyConsentTextVersion, ""),
		s(audit.KeyConsentGivenAt, ""),
	}
	for _, act := range []string{"", audit.ActionConsentRecord, audit.ActionConsentWithdraw, "call"} {
		base := func(more ...attribute.KeyValue) []attribute.KeyValue {
			var row []attribute.KeyValue
			if act != "" {
				row = append(row, s(audit.KeyAction, act))
			}
			return append(row, more...)
		}
		rows = append(rows, base())
		for i := range keys {
			rows = append(rows, base(keys[i]))
			rows = append(rows, base(empties[i]))
			for j := i + 1; j < len(keys); j++ {
				rows = append(rows, base(keys[i], keys[j]))
			}
		}
		rows = append(rows, base(keys...))
		rows = append(rows, base(empties...))
	}
	return rows
}
