package main

import (
	"slices"
	"testing"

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

// v35ActedByRows are the rows the conditions of the acted_by keys decide on:
// every combination of the name, the marker and the program key, on every step
// of a grant, on another action and without one.
func v35ActedByRows() [][]attribute.KeyValue {
	s := attribute.String
	var rows [][]attribute.KeyValue
	for _, act := range append([]string{"", "call"}, audit.GrantActions()...) {
		for _, name := range []bool{false, true} {
			for _, marks := range []string{"", "acted_by_name", "verb,acted_by_name", "verb"} {
				for _, program := range []bool{false, true} {
					row := []attribute.KeyValue{}
					if act != "" {
						row = append(row, s(audit.KeyAction, act))
					}
					if name {
						row = append(row, s(audit.KeyActedByName, "example-person"))
					}
					if marks != "" {
						row = append(row, s(audit.KeyIncomplete, marks))
					}
					if program {
						row = append(row, attribute.Bool(audit.KeyActedByProgram, true))
					}
					rows = append(rows, row)
				}
			}
		}
	}
	return rows
}

// v35AffectedUIDRows are the rows the condition affected_uid_allowed decides
// on: the actions it holds for and others, with and without the key, and the key
// with what is no UUID.
func v35AffectedUIDRows() [][]attribute.KeyValue {
	s := attribute.String
	var rows [][]attribute.KeyValue
	for _, act := range append(audit.PersonIDActions(), audit.ActionMembershipJoin, audit.ActionMembershipLeave, audit.ActionMembershipBaseline, audit.ActionMembershipRequest, audit.ActionMembershipWithdraw,
		audit.ActionUserDelete, audit.ActionAccessRequestExpire, audit.ActionGroupDelete, audit.ActionGrantExpire, audit.ActionAuditCompare, "user.create", "call") {
		rows = append(rows, []attribute.KeyValue{s(audit.KeyAction, act)},
			[]attribute.KeyValue{s(audit.KeyAction, act), s(audit.KeyAffectedUserUID, "00000000-0000-4000-8000-0000000000cc")},
			[]attribute.KeyValue{s(audit.KeyAction, act), s(audit.KeyAffectedUserUID, "person@example.org")},
			[]attribute.KeyValue{s(audit.KeyAction, act), s(audit.KeyAffectedUserUID, "x00000000-0000-4000-8000-0000000000cc")})
	}
	return append(rows, []attribute.KeyValue{s(audit.KeyAffectedUserUID, "00000000-0000-4000-8000-0000000000cc")})
}

// The column acted_by_name_and_mark counts a row exactly when Check reports
// the name and the marker together.
func TestSQL_ActedByNameAndMarkCountsWhatCheckReports(t *testing.T) {
	_, sql, _ := runIt(t, "", "sql")
	pred := countIfOf(t, rulesQuery(t, sql, audit.WriterController), "acted_by_name_and_mark")
	counted, notCounted := 0, 0
	for _, r := range fixtureRows(t, audit.WriterController) {
		got, err := evalSQL(pred, rowOf(r.attrs))
		if err != nil {
			t.Fatalf("%v\n%s", err, pred)
		}
		want := slices.Contains(audit.Check(audit.WriterController, r.attrs), audit.Violation{Key: audit.KeyActedByName, Reason: audit.ReasonMarkedButPresent})
		if got != want {
			t.Errorf("row %q: SQL counts %v, Check reports %v", r.name, got, want)
		}
		if got {
			counted++
		} else {
			notCounted++
		}
	}
	if counted == 0 || notCounted == 0 {
		t.Errorf("counted on %d rows, not counted on %d; the column needs both", counted, notCounted)
	}
}
