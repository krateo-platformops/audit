package main

import (
	"slices"

	"go.opentelemetry.io/otel/attribute"

	"github.com/krateo-platformops/audit"
)

// v40Rows are the rows the condition account_before_expected decides on: writes to a local account by
// verb, outcome, basis, code and subresource, with and without each sign of v0.40.0.
func v40Rows() [][]attribute.KeyValue {
	s := attribute.String
	signs := [][]attribute.KeyValue{
		nil,
		{attribute.StringSlice(audit.KeyClaimedAddresses, []string{"203.0.113.7"})},
		{s(audit.KeyIncomplete, audit.MarkerClaimedAddressesCut)},
		{s(audit.KeyIncomplete, "account_groups_before")},
		{s(audit.KeyIncomplete, "account_groups")},
	}
	var rows [][]attribute.KeyValue
	for _, v := range []string{"create", "update", "patch", "delete"} {
		for _, o := range []string{"", audit.OutcomeSuccess, audit.OutcomeDenied} {
			for _, b := range []string{"", "result", "requested", "cached"} {
				for _, code := range []int64{0, 200, 201} {
					for _, sub := range []string{"", "status"} {
						row := []attribute.KeyValue{s(audit.KeyAction, "call"), s(audit.KeyObjectAPIGroup, "basic.authn.krateo.io"), s(audit.KeyObjectResource, "users"), s(audit.KeyVerb, v)}
						for _, kv := range [][2]string{{audit.KeyOutcome, o}, {audit.KeyAccessBasis, b}, {audit.KeyObjectSubresource, sub}} {
							if kv[1] != "" {
								row = append(row, s(kv[0], kv[1]))
							}
						}
						if code != 0 {
							row = append(row, attribute.Int64(audit.KeyHTTPStatusCode, code))
						}
						for _, sign := range signs {
							rows = append(rows, append(slices.Clone(row), sign...))
						}
					}
				}
			}
		}
	}
	return rows
}
