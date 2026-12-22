package audit

import (
	"testing"

	"go.opentelemetry.io/otel/attribute"
)

// v0.27.0 (rc.2): the two keys of authn's reserved names go through Emit, not
// only through hand-built attributes, and what Emit writes passes Check.

func reservationEvent(action, outcome string) Event {
	ev := Event{
		UserName: "example-service", ActorClass: ClassService,
		Action: action, Verb: "create", HTTPMethod: "POST", Outcome: outcome,
		Namespace: "example-system", Version: "v1", Resource: "secrets", ObjectName: "example-user-clientconfig",
		Preview: PreviewFalse, DryRun: false,
		RequestURI: "/usernames/x", SourceIPs: []string{"192.0.2.10"},
		ReservedForClaim: reservedClaim,
	}
	if action == ActionAuthnUsernameRelease {
		ev.Verb, ev.HTTPMethod = "delete", "DELETE"
	}
	if outcome == OutcomeSuccess {
		ev.StatusCode, ev.ObjectUID = 201, "00000000-0000-4000-8000-0000000000a1"
	}
	return ev
}

func emitReservation(t *testing.T, ev Event) (map[string]attribute.Value, error) {
	t.Helper()
	e, rec := newEmitter(t, WithWriter(WriterRequest))
	err := e.EmitChecked(WithSessionIDForTest(t, spanCtx(t), "sess-1"), ev)
	if len(rec.records) != 1 {
		t.Fatalf("records = %d, want 1", len(rec.records))
	}
	return attrs(rec.records[0]), err
}

func TestV27B_EmitWritesTheReservationKeys(t *testing.T) {
	for _, a := range UsernameReservationActions() {
		write := reservationEvent(a, OutcomeSuccess)
		unchanged := reservationEvent(a, OutcomeSuccess)
		unchanged.StatusCode, unchanged.ObjectUID, unchanged.NoChange = 0, "", true
		unchangedWithStatus := reservationEvent(a, OutcomeSuccess) // the caller sets a status and a uid too
		unchangedWithStatus.NoChange = true
		refused := reservationEvent(a, OutcomeDenied)
		refused.DenialReason = DenialReasonNameClaimed
		notAllowed := reservationEvent(a, OutcomeDenied)
		notAllowed.DenialReason = DenialReasonUsernameReserveNotAllowed
		notAllowedNoClaim := notAllowed
		notAllowedNoClaim.ReservedForClaim = ""
		failure := reservationEvent(a, OutcomeFailure)
		failure.StatusCode = 500
		failure.ObjectUID = "00000000-0000-4000-8000-0000000000a1"
		failureNoChange := failure // no change is for a success only: ignored
		failureNoChange.NoChange = true
		for name, c := range map[string]struct {
			ev        Event
			claim     bool
			noChange  bool
			status    bool
			objectUID bool
		}{
			"a write":                           {write, true, false, true, true},
			"no change":                         {unchanged, true, true, false, false},
			"no change, with a status and uid":  {unchangedWithStatus, true, true, false, false},
			"refused for a name_ reason":        {refused, true, false, false, false},
			"refused, not allowed, a claim":     {notAllowed, true, false, false, false},
			"refused, not allowed, no claim":    {notAllowedNoClaim, false, false, false, false},
			"a failure":                         {failure, true, false, true, true},
			"a failure with no change asserted": {failureNoChange, true, false, true, true},
		} {
			got, err := emitReservation(t, c.ev)
			if err != nil {
				t.Errorf("%s %s: EmitChecked: %v", a, name, err)
			}
			for k, want := range map[string]bool{KeyReservedForClaim: c.claim, KeyNoChange: c.noChange, KeyHTTPStatusCode: c.status, KeyObjectUID: c.objectUID} {
				if _, ok := got[k]; ok != want {
					t.Errorf("%s %s: %s present = %v, want %v", a, name, k, ok, want)
				}
			}
			if v, ok := got[KeyNoChange]; ok && !v.AsBool() {
				t.Errorf("%s %s: no_change written as false", a, name)
			}
			if v := Check(WriterRequest, kvs(got)); len(v) != 0 {
				t.Errorf("%s %s: Check reports %v", a, name, v)
			}
		}
	}
}

// The two keys are for the reservation actions only, and the claim only when it
// is well formed: Emit writes nothing its own Check refuses.
func TestV27B_EmitOmitsTheReservationKeysWhereTheyDoNotBelong(t *testing.T) {
	other := reservationEvent("call", OutcomeSuccess)
	other.NoChange = true
	got, _ := emitReservation(t, other)
	for _, k := range []string{KeyReservedForClaim, KeyNoChange} {
		if _, ok := got[k]; ok {
			t.Errorf("%s written on another action", k)
		}
	}
	for _, bad := range []string{"not a claim", `["oidc","x"]`, "[]"} {
		ev := reservationEvent(ActionAuthnUsernameReserve, OutcomeSuccess)
		ev.ReservedForClaim = bad
		got, _ := emitReservation(t, ev)
		if _, ok := got[KeyReservedForClaim]; ok {
			t.Errorf("a malformed claim %q was written", bad)
		}
		// the record is then missing a required key: a gap Check reports, not a wrong value
		if v := Check(WriterRequest, kvs(got)); !has(v, vio(KeyReservedForClaim, ReasonMissing)) {
			t.Errorf("a malformed claim %q: Check reports %v, want the claim missing", bad, v)
		}
	}
}
