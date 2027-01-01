package main

import (
	"slices"
	"testing"

	"go.opentelemetry.io/otel/attribute"

	"github.com/krateo-platformops/audit"
)

// v38Rows are the rows the conditions of v0.38.0 decide on: the move and the
// retirement of a username and other actions, by outcome, reason and actor class, the actions
// that ask for a certificate, and an intent with and without a mark.
func v38Rows() [][]attribute.KeyValue {
	s := attribute.String
	var rows [][]attribute.KeyValue
	for _, a := range append(audit.SignerTimeoutActions(), "", audit.ActionAuthnUsernameMove, audit.ActionAuthnUsernameRetire, audit.ActionAuthnUsernameLookup, audit.ActionAuthnLogout, audit.ActionAuthnSessionEnd, audit.ActionTokenExchange, "call") {
		for _, o := range []string{"", audit.OutcomeSuccess, audit.OutcomeFailure, audit.OutcomeDenied} {
			for _, r := range append(append(audit.UsernameMoveReasons(), audit.UsernameRetireReasons()...), "", audit.DenialReasonDryRunNotExecuted, audit.DenialReasonSessionEndNotAllowed, audit.DenialReasonSessionEnded,
				audit.DenialReasonAccountBlocked, audit.DenialReasonSubjectTokenExpired, audit.DenialReasonSubjectTokenInvalid, audit.DenialReasonNameNotIssued) {
				for _, c := range []string{"", "human", "service"} {
					var row []attribute.KeyValue
					for _, kv := range [][2]string{{audit.KeyAction, a}, {audit.KeyOutcome, o}, {audit.KeyDenialReason, r}, {audit.KeyActorClass, c}} {
						if kv[1] != "" {
							row = append(row, s(kv[0], kv[1]))
						}
					}
					rows = append(rows, row, append(slices.Clone(row), attribute.Bool(audit.KeyDryRun, true)), append(slices.Clone(row), attribute.Bool(audit.KeyDryRun, false), s(audit.KeyVerb, "post")), append(slices.Clone(row), attribute.Bool(audit.KeyNoChange, true)))
				}
			}
			for _, n := range []int64{0, 1, 10} {
				if a != "" && o != "" {
					rows = append(rows, []attribute.KeyValue{s(audit.KeyAction, a), s(audit.KeyOutcome, o), attribute.Int64(audit.KeySessionCredentialsRemoved, n)})
				}
			}
		}
	}
	// whose the username was: each of the account, the statement that none is known, the mark, the count and no change
	for _, a := range []string{audit.ActionAuthnUsernameRetire, audit.ActionAuthnUsernameMove} {
		for _, o := range []string{audit.OutcomeSuccess, audit.OutcomeFailure} {
			for n := 0; n < 1<<5; n++ {
				row := []attribute.KeyValue{s(audit.KeyAction, a), s(audit.KeyOutcome, o)}
				for i, kv := range []attribute.KeyValue{s(audit.KeyAffectedUserClaim, fixtureValue[audit.KeyAffectedUserClaim].AsString()), attribute.Bool(audit.KeyAffectedUserNoClaim, true),
					s(audit.KeyIncomplete, audit.MarkerAffectedUserClaim), attribute.Int64(audit.KeySessionCredentialsRemoved, 1), attribute.Bool(audit.KeyNoChange, true)} {
					if n&(1<<i) != 0 {
						row = append(row, kv)
					}
				}
				rows = append(rows, row)
			}
		}
	}
	for _, a := range append(audit.UserAccessActions(), audit.ActionUserRead, audit.ActionGroupCreate) {
		for _, p := range []string{audit.RecordPhaseIntent, audit.RecordPhaseResult} {
			for _, m := range []string{audit.MarkerRefusedValue, audit.MarkerAffectedUserName, audit.MarkerAffectedUserName + "," + audit.MarkerRefusedValue, audit.MarkerRefusedValue + "_x"} {
				row := []attribute.KeyValue{s(audit.KeyAction, a), s(audit.KeyRecordPhase, p), s(audit.KeyIncomplete, m)}
				rows = append(rows, row, append(slices.Clone(row), s(audit.KeyOutcome, audit.OutcomeSuccess)), append(slices.Clone(row), s(audit.KeyDenialReason, audit.DenialReasonOwnAccess)))
			}
		}
	}
	return rows
}

// v38FixtureRows are the request writer's rows of a move and of a retirement,
// each key there and absent, on each outcome and reason, and of a certificate not issued in time.
func v38FixtureRows(rich []attribute.KeyValue) []fixtureRow {
	s := attribute.String
	drop := func(attrs []attribute.KeyValue, keys ...string) []attribute.KeyValue {
		return dropKeys(attrs, func(k string) bool { return slices.Contains(keys, k) })
	}
	ok := drop(setKey(rich, s(audit.KeyAction, audit.ActionAuthnUsernameMove), s(audit.KeyActorClass, "human"), s(audit.KeyOutcome, audit.OutcomeSuccess),
		s(audit.KeyUserName, "example-administrator")), audit.KeyDenialReason)
	refused := func(r string) []attribute.KeyValue {
		return setKey(ok, s(audit.KeyOutcome, audit.OutcomeDenied), s(audit.KeyDenialReason, r))
	}
	recs := map[string][]attribute.KeyValue{"that succeeded": ok, "that failed": setKey(ok, s(audit.KeyOutcome, audit.OutcomeFailure)), "with no change": setKey(ok, attribute.Bool(audit.KeyNoChange, true))}
	recs["that passed a dry run"] = drop(setKey(ok, attribute.Bool(audit.KeyDryRun, true)), audit.KeySessionCredentialsRemoved, audit.KeySessionCredentialsRemaining, audit.KeyNoChange)
	recs["dry run with a count"] = setKey(ok, attribute.Bool(audit.KeyDryRun, true))
	recs["with a read verb"] = setKey(ok, s(audit.KeyVerb, "get"))
	for _, r := range append(audit.UsernameMoveReasons(), audit.DenialReasonDryRunNotExecuted, audit.DenialReasonSessionEndNotAllowed, audit.DenialReasonSessionEnded,
		audit.DenialReasonAccountBlocked, audit.DenialReasonSubjectTokenExpired, audit.DenialReasonSubjectTokenInvalid) {
		recs["refused with "+r] = refused(r)
	}
	var rows []fixtureRow
	for name, rec := range recs {
		rows = append(rows, fixtureRow{"a move " + name, rec},
			fixtureRow{"a move " + name + ", of a service", setKey(rec, s(audit.KeyActorClass, "service"))},
			fixtureRow{"a move " + name + ", the actor's own", setKey(rec, s(audit.KeyAffectedUser, "example-administrator"))},
			fixtureRow{"another action " + name, setKey(rec, s(audit.KeyAction, "example.action"))},
			fixtureRow{"a move " + name + ", no old account, marked", setKey(drop(rec, audit.KeyAffectedUserClaim), s(audit.KeyIncomplete, audit.MarkerAffectedUserClaim))})
		for _, k := range []string{audit.KeyAffectedUser, audit.KeyAffectedUserClaim, audit.KeyMovedToClaim, audit.KeyMoveReason, audit.KeyAssertedReference, audit.KeySessionCredentialsRemoved, audit.KeyDryRun, audit.KeyUserName} {
			rows = append(rows, fixtureRow{"a move " + name + " without " + k, drop(rec, k)})
		}
	}
	rows = append(rows, fixtureRow{"a move with a reason off the list", setKey(ok, s(audit.KeyMoveReason, "because"))},
		fixtureRow{"a move to what is no account", setKey(ok, s(audit.KeyMovedToClaim, "example"))},
		fixtureRow{"a move with a sentence for a reference", setKey(ok, s(audit.KeyAssertedReference, "a sentence"))})
	// a username that is retired
	retired := drop(setKey(rich, s(audit.KeyAction, audit.ActionAuthnUsernameRetire), s(audit.KeyActorClass, "service"), s(audit.KeyOutcome, audit.OutcomeSuccess)),
		audit.KeyDenialReason, audit.KeyNoChange, audit.KeyAffectedUserNoClaim)
	retirements := map[string][]attribute.KeyValue{"that succeeded": retired, "with no change": setKey(retired, attribute.Bool(audit.KeyNoChange, true)),
		"that failed": setKey(retired, s(audit.KeyOutcome, audit.OutcomeFailure)), "of unknown outcome": setKey(retired, s(audit.KeyOutcome, audit.OutcomeUnknown))}
	for _, r := range append(audit.UsernameRetireReasons(), audit.DenialReasonMoveNotAllowed, audit.DenialReasonSessionEndNotAllowed, audit.DenialReasonInvalidRequest) {
		retirements["refused with "+r] = setKey(retired, s(audit.KeyOutcome, audit.OutcomeDenied), s(audit.KeyDenialReason, r))
	}
	for name, rec := range retirements {
		rows = append(rows, fixtureRow{"a retirement " + name, rec},
			fixtureRow{"a retirement " + name + ", an account and none known", setKey(rec, attribute.Bool(audit.KeyAffectedUserNoClaim, true))},
			fixtureRow{"a retirement " + name + ", none known, a credential removed", setKey(drop(rec, audit.KeyAffectedUserClaim), attribute.Bool(audit.KeyAffectedUserNoClaim, true))},
			fixtureRow{"a retirement " + name + ", none known", setKey(drop(rec, audit.KeyAffectedUserClaim), attribute.Bool(audit.KeyAffectedUserNoClaim, true), attribute.Int64(audit.KeySessionCredentialsRemoved, 0))},
			fixtureRow{"a retirement " + name + ", none known, marked", setKey(drop(rec, audit.KeyAffectedUserClaim), attribute.Bool(audit.KeyAffectedUserNoClaim, true), attribute.Int64(audit.KeySessionCredentialsRemoved, 0), s(audit.KeyIncomplete, audit.MarkerAffectedUserClaim))},
			fixtureRow{"a retirement " + name + ", no account, marked", setKey(drop(rec, audit.KeyAffectedUserClaim), s(audit.KeyIncomplete, audit.MarkerAffectedUserClaim))})
		for _, k := range []string{audit.KeyAffectedUser, audit.KeyAffectedUserClaim, audit.KeySessionCredentialsRemoved, audit.KeySessionCredentialsRemaining, audit.KeyAssertedCauseName} {
			rows = append(rows, fixtureRow{"a retirement " + name + " without " + k, drop(rec, k)})
		}
	}
	for _, a := range append(audit.SignerTimeoutActions(), audit.ActionTokenExchange, "call") {
		for _, o := range []string{audit.OutcomeFailure, audit.OutcomeSuccess, audit.OutcomeUnknown} {
			for _, v := range []string{audit.ErrorTypeSignerTimeout, audit.ErrorTypeTransport} {
				rows = append(rows, fixtureRow{a + " " + o + " with error.type " + v, drop(setKey(rich, s(audit.KeyAction, a), s(audit.KeyOutcome, o), s(audit.KeyErrorType, v)), audit.KeyDenialReason)})
			}
		}
	}
	return rows
}

// The column affected_user_is_actor counts a move as Check reports it: never the
// refusal with move_own_account on the request writer, and every other.
func TestSQL_AffectedUserIsActorOnAMove(t *testing.T) {
	_, sql, _ := runIt(t, "", "sql")
	pred := countIfOf(t, rulesQuery(t, sql, audit.WriterRequest), "affected_user_is_actor")
	counted, excepted := 0, 0
	for _, r := range v38FixtureRows(richRow(t, audit.WriterRequest)) {
		got, err := evalSQL(pred, rowOf(r.attrs))
		if err != nil {
			t.Fatalf("%v\n%s", err, pred)
		}
		if want := slices.Contains(audit.Check(audit.WriterRequest, r.attrs), audit.Violation{Key: audit.KeyAffectedUser, Reason: audit.ReasonAffectedUserIsActor}); got != want {
			t.Errorf("row %q: SQL counts %v, Check reports %v", r.name, got, want)
		}
		if got {
			counted++
		}
		if r.name == "a move refused with move_own_account, the actor's own" {
			excepted++
			if got {
				t.Errorf("row %q is counted", r.name)
			}
		}
	}
	if counted == 0 || excepted != 1 {
		t.Errorf("%d rows counted, the excepted row seen %d times; the arm needs both", counted, excepted)
	}
}
