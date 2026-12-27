package main

import (
	"slices"
	"testing"

	"go.opentelemetry.io/otel/attribute"

	"github.com/krateo-platformops/audit"
)

// v37Rows are the rows the conditions of v0.37.0 decide on: the three actions and
// others, each outcome and each denial reason of the action writer.
func v37Rows() [][]attribute.KeyValue {
	s := attribute.String
	d, _ := audit.LookupKey(audit.KeyDenialReason)
	var rows [][]attribute.KeyValue
	for _, a := range append(audit.UserAccessActions(), "", audit.ActionUserRead, audit.ActionMembershipJoin, audit.ActionMembershipLeave, audit.ActionGroupCreate, audit.ActionGroupRead, audit.ActionUserDelete, "rest.write") {
		for _, r := range append([]string{""}, d.Writers[audit.WriterAction].Values...) {
			for _, o := range []string{"", audit.OutcomeSuccess, audit.OutcomeDenied} {
				var row []attribute.KeyValue
				for k, v := range map[string]string{audit.KeyAction: a, audit.KeyDenialReason: r, audit.KeyOutcome: o} {
					if v != "" {
						row = append(row, s(k, v))
					}
				}
				rows = append(rows, row)
			}
		}
	}
	for _, a := range []string{audit.ActionUserRead, audit.ActionUserDeactivate} {
		for _, uid := range v37UIDs {
			rows = append(rows, []attribute.KeyValue{s(audit.KeyAction, a), s(audit.KeyAffectedUserUID, uid)})
		}
	}
	return rows
}

// v37UIDs are a UUID and values that are none.
var v37UIDs = []string{"0b7c1d2e-0000-4000-8000-000000000001", "0B7C1D2E-0000-4000-8000-000000000001", "0b7c1d2e-0000-4000-8000-0000000000011", "bob"}

// v37FixtureRows are the action writer's rows of the two actions: the person's
// id and name each there, absent, and absent and marked, on a success, on each
// reason, and with the person acting as the person affected.
func v37FixtureRows(rich []attribute.KeyValue) []fixtureRow {
	s := attribute.String
	drop := func(attrs []attribute.KeyValue, keys ...string) []attribute.KeyValue {
		return dropKeys(attrs, func(k string) bool { return slices.Contains(keys, k) })
	}
	var actor string
	for _, kv := range rich {
		if string(kv.Key) == audit.KeyUserName {
			actor = kv.Value.AsString()
		}
	}
	d, _ := audit.LookupKey(audit.KeyDenialReason)
	var rows []fixtureRow
	for _, a := range audit.UserAccessActions() {
		base := drop(setKey(rich, s(audit.KeyAction, a), s(audit.KeyRecordPhase, audit.RecordPhaseResult)), audit.KeyMembershipGroup, audit.KeyGroupMemberCount, audit.KeyDenialReason)
		recs := map[string][]attribute.KeyValue{
			audit.OutcomeSuccess:             setKey(base, s(audit.KeyOutcome, audit.OutcomeSuccess)),
			audit.OutcomeSuccess + " as own": setKey(base, s(audit.KeyOutcome, audit.OutcomeSuccess), s(audit.KeyDenialReason, audit.DenialReasonOwnAccess)),
		}
		for _, r := range d.Writers[audit.WriterAction].Values {
			recs[r] = setKey(base, s(audit.KeyOutcome, audit.OutcomeDenied), s(audit.KeyDenialReason, r))
		}
		for name, rec := range recs {
			rows = append(rows, fixtureRow{a + " " + name, rec},
				fixtureRow{a + " " + name + ", the actor's own", setKey(rec, s(audit.KeyAffectedUser, actor))})
			for k, m := range map[string]string{audit.KeyAffectedUser: audit.MarkerAffectedUserName, audit.KeyAffectedUserUID: audit.MarkerAffectedUserUID} {
				rows = append(rows, fixtureRow{a + " " + name + " without " + k, drop(rec, k)},
					fixtureRow{a + " " + name + " without " + k + ", marked", setKey(drop(rec, k), s(audit.KeyIncomplete, m))})
			}
		}
	}
	read := setKey(drop(rich, audit.KeyMembershipGroup, audit.KeyGroupMemberCount, audit.KeyAffectedUser),
		s(audit.KeyAction, audit.ActionUserRead), s(audit.KeyRecordPhase, audit.RecordPhaseResult), s(audit.KeyOutcome, audit.OutcomeDenied))
	for _, r := range d.Writers[audit.WriterAction].Values {
		rows = append(rows, fixtureRow{"a read refused with " + r, setKey(read, s(audit.KeyDenialReason, r))})
	}
	read = setKey(read, s(audit.KeyDenialReason, audit.DenialReasonNotAdministrator))
	rows = append(rows, fixtureRow{"a read of the list refused", drop(read, audit.KeyAffectedUserUID)},
		fixtureRow{"a read with a name", setKey(read, s(audit.KeyAffectedUser, "example-affected"))},
		fixtureRow{"a read, success", drop(setKey(read, s(audit.KeyOutcome, audit.OutcomeSuccess)), audit.KeyDenialReason)},
		fixtureRow{"a read, no phase", drop(read, audit.KeyRecordPhase)},
		fixtureRow{"a read, an intent", setKey(read, s(audit.KeyRecordPhase, audit.RecordPhaseIntent))})
	for _, uid := range v37UIDs {
		rows = append(rows, fixtureRow{"a read with the id " + uid, setKey(read, s(audit.KeyAffectedUserUID, uid))})
	}
	return rows
}

// The column affected_user_is_actor counts a row of the two actions exactly
// when Check reports it: every one but the refusal with own_access.
func TestSQL_AffectedUserIsActorOnTheTwoAccessActions(t *testing.T) {
	_, sql, _ := runIt(t, "", "sql")
	pred := countIfOf(t, rulesQuery(t, sql, audit.WriterAction), "affected_user_is_actor")
	counted, notCounted := 0, 0
	for _, r := range v37FixtureRows(richRow(t, audit.WriterAction)) {
		got, err := evalSQL(pred, rowOf(r.attrs))
		if err != nil {
			t.Fatalf("%v\n%s", err, pred)
		}
		want := slices.Contains(audit.Check(audit.WriterAction, r.attrs), audit.Violation{Key: audit.KeyAffectedUser, Reason: audit.ReasonAffectedUserIsActor})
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
		t.Errorf("counted on %d rows, not counted on %d; the arm needs both", counted, notCounted)
	}
}

// The exception for own_access is in the action writer's query alone: on every
// other writer the column counts such a row, as Check reports it.
func TestSQL_OwnAccessIsTheActionWritersAlone(t *testing.T) {
	_, sql, _ := runIt(t, "", "sql")
	s := attribute.String
	others := 0
	for _, w := range audit.Writers() {
		pred := countIfOf(t, rulesQuery(t, sql, w), "affected_user_is_actor")
		for _, a := range audit.UserAccessActions() {
			rich := dropKeys(richRow(t, w), func(k string) bool { return k == audit.KeyObjectAPIGroup }) // not a write of a role binding, which has its own exception
			row := setKey(rich, s(audit.KeyAction, a), s(audit.KeyOutcome, audit.OutcomeDenied), s(audit.KeyDenialReason, audit.DenialReasonOwnAccess),
				s(audit.KeyUserName, "example-actor"), s(audit.KeyAffectedUser, "example-actor"))
			got, err := evalSQL(pred, rowOf(row))
			if err != nil {
				t.Fatalf("%v\n%s", err, pred)
			}
			checked := slices.Contains(audit.Check(w, row), audit.Violation{Key: audit.KeyAffectedUser, Reason: audit.ReasonAffectedUserIsActor})
			if want := w != audit.WriterAction; got != want || checked != want {
				t.Errorf("%s on the %s writer: SQL counts %v, Check reports %v, want %v", a, w, got, checked, want)
			}
			if w != audit.WriterAction {
				others++
			}
		}
	}
	if others == 0 {
		t.Error("no other writer was looked at")
	}
}
