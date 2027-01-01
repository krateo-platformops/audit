package audit

import (
	"slices"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/otel/attribute"
)

// ---------------------------------------------------------------------------
// v0.38.0: a username is moved to the same person's new account
// (authn.username.move).

const movedToClaim = `["oidc","https://idp.example.com/realms/krateo","00000000-0000-4000-8000-000000000002"]`

func moveEvent(outcome string) Event {
	ev := Event{
		UserName: "example-administrator", ActorClass: ClassHuman,
		Action: ActionAuthnUsernameMove, Verb: "post", HTTPMethod: "POST", Outcome: outcome,
		AffectedUser: "example-user", AffectedUserClaim: sessionClaim, MovedToClaim: movedToClaim, MoveReason: MoveReasonAccountRecreated,
		AssertedReference: "INC-1234",
		URLPath:           "/usernames/move", RequestURI: "/usernames/move", SourceIPs: []string{"192.0.2.10"},
	}
	switch outcome {
	case OutcomeSuccess:
		ev.StatusCode, ev.SessionCredentialsRemoved = 200, ptrInt(2)
	case OutcomeFailure:
		ev.StatusCode = 503
	}
	return ev
}

func moveRefused(reason string) Event {
	ev := moveEvent(OutcomeDenied)
	ev.DenialReason = reason
	return ev
}

var moveKeys = []string{KeyAffectedUser, KeyAffectedUserClaim, KeyMovedToClaim, KeyMoveReason, KeyAssertedReference}

func TestV38Move_TheRecordsConform(t *testing.T) {
	mod := func(ev Event, f func(*Event)) Event { f(&ev); return ev }
	for _, c := range []struct {
		name string
		ev   Event
		want []string // the keys of a move that must be there; the others of the list must not
	}{
		{"moved", moveEvent(OutcomeSuccess), append(slices.Clone(moveKeys), KeySessionCredentialsRemoved)},
		{"moved, no ticket", mod(moveEvent(OutcomeSuccess), func(e *Event) { e.AssertedReference = "" }), append(slices.Clone(moveKeys[:4]), KeySessionCredentialsRemoved)},
		{"the name already belonged to that account", mod(moveEvent(OutcomeSuccess), func(e *Event) {
			e.NoChange, e.SessionCredentialsRemoved, e.StatusCode = true, ptrInt(0), 0
		}), append(slices.Clone(moveKeys), KeySessionCredentialsRemoved, KeyNoChange)},
		{"failed", moveEvent(OutcomeFailure), moveKeys},
		{"failed, saying what went and what is left", mod(moveEvent(OutcomeFailure), func(e *Event) {
			e.SessionCredentialsRemoved, e.SessionCredentialsRemaining = ptrInt(1), ptrInt(1)
		}), append(slices.Clone(moveKeys), KeySessionCredentialsRemoved, KeySessionCredentialsRemaining)},
		{"failed, nothing known", Event{UserName: "example-administrator", ActorClass: ClassHuman, Action: ActionAuthnUsernameMove, Verb: "post", HTTPMethod: "POST",
			Outcome: OutcomeFailure, StatusCode: 503, URLPath: "/usernames/move", RequestURI: "/usernames/move", SourceIPs: []string{"192.0.2.10"}}, nil},
		{"a dry run that passed", mod(moveEvent(OutcomeSuccess), func(e *Event) {
			// what a dry run cannot say is left out
			e.DryRun, e.NoChange, e.SessionCredentialsRemaining = true, true, ptrInt(1)
		}), moveKeys},
		{"a dry run that was refused", mod(moveRefused(DenialReasonMoveToHasName), func(e *Event) { e.DryRun = true }), moveKeys},
		{"a dry run that failed", mod(moveEvent(OutcomeFailure), func(e *Event) { e.DryRun, e.SessionCredentialsRemoved = true, ptrInt(1) }), moveKeys},
		{"refused, the credential records no account", mod(moveRefused(DenialReasonMoveFromMismatch), func(e *Event) { e.AffectedUserClaim = "" }),
			[]string{KeyAffectedUser, KeyMovedToClaim, KeyMoveReason, KeyAssertedReference}},
		{"refused, the caller's token has expired", moveRefused(DenialReasonSubjectTokenExpired), nil},
		{"refused, the caller's token is invalid, nobody named", mod(moveRefused(DenialReasonSubjectTokenInvalid), func(e *Event) { e.UserName, e.ActorClass = "", "" }), nil},
		{"refused, the caller is a service", mod(moveRefused(DenialReasonMoveNotAllowed), func(e *Event) { e.ActorClass = ClassService }), moveKeys},
		{"signed in some time ago", mod(moveRefused(DenialReasonStaleAuthentication), func(e *Event) {
			e.AuthenticationMethods, e.AuthenticationTime = []string{"password", "otp"}, time.Unix(1700000000, 0)
		}), moveKeys},
		{"keys of other actions are left out", mod(moveEvent(OutcomeSuccess), func(e *Event) {
			e.SessionSigninBlocked, e.SessionIssuedBefore, e.SessionCredentialsRemaining = ptrBool(true), time.Unix(1700000000, 0), ptrInt(1)
			e.AssertedCause, e.ReservedForClaim = CauseRef{Name: "example"}, sessionClaim
		}), append(slices.Clone(moveKeys), KeySessionCredentialsRemoved)},
	} {
		got := emitSession(t, c.ev)
		for _, k := range append(slices.Clone(moveKeys), KeySessionCredentialsRemoved, KeySessionCredentialsRemaining, KeyNoChange, KeySessionSigninBlocked,
			KeySessionIssuedBefore, KeyAssertedCauseName, KeyReservedForClaim) {
			if _, ok := got[k]; ok != slices.Contains(c.want, k) {
				t.Errorf("%s: %s on the record = %v", c.name, k, ok)
			}
		}
		if v := Check(WriterRequest, kvs(got)); len(v) != 0 {
			t.Errorf("%s: Check = %v", c.name, v)
		}
		if m, ok := got[KeyIncomplete]; ok {
			t.Errorf("%s: marked %v", c.name, m)
		}
		if v, ok := got[KeyDryRun]; !ok || v.AsBool() != c.ev.DryRun {
			t.Errorf("%s: dry_run is %v (there: %v), want %v", c.name, v, ok, c.ev.DryRun)
		}
	}
	methods := emitSession(t, mod(moveEvent(OutcomeSuccess), func(e *Event) { e.AuthenticationMethods = []string{"password", "otp"} }))
	if _, ok := methods[KeyAuthenticationMethods]; !ok {
		t.Error("the methods of the caller's sign-in are not on the record")
	}
}

// The caller's sign-in on a move: when it was and that it was a step-up are on
// the record, and methods that cannot be read are marked, not written.
func TestV38Move_TheCallersSignIn(t *testing.T) {
	ev := moveEvent(OutcomeSuccess)
	ev.AuthenticationMethods, ev.AuthenticationTime, ev.AuthenticationStepUp = []string{"password", "otp"}, time.Unix(1700000000, 0), true
	got := emitSession(t, ev)
	if v := got[KeyAuthenticationTime].AsString(); v != "2023-11-14T22:13:20Z" {
		t.Errorf("the time of the sign-in is %q", v)
	}
	if v, ok := got[KeyAuthenticationStepUp]; !ok || !v.AsBool() {
		t.Errorf("the step-up is %v (there: %v)", v, ok)
	}
	if v := Check(WriterRequest, kvs(got)); len(v) != 0 {
		t.Errorf("Check = %v", v)
	}
	ev.AuthenticationMethods = []string{"password", "password"} // a repeated value cannot be read
	marked := kvs(emitSession(t, ev))
	if _, ok := valOf(marked, KeyAuthenticationMethods); ok || !slices.Contains(incompleteMarkers(marked), "authentication_methods") {
		t.Errorf("methods that cannot be read: written %v, marked %v", ok, incompleteMarkers(marked))
	}
}

// withTimeFor gives ev the time the identity_provider writer must name: without
// one it writes no record. Every other writer names none.
func withTimeFor(w Writer, ev Event) Event {
	if w == WriterIdentityProvider {
		ev.Time = time.Now()
	}
	return ev
}

// An Emitter that declares another writer writes none of the keys of a move,
// on the action itself too.
func TestV38Move_AnotherWriterWritesNoneOfItsKeys(t *testing.T) {
	for _, w := range []Writer{WriterRequest, WriterGateway, WriterAction, WriterController, WriterPAM, WriterIdentityProvider} {
		e, rec := newEmitter(t, WithWriter(w))
		e.Emit(spanCtx(t), withTimeFor(w, moveEvent(OutcomeSuccess)))
		got := attrs(only(t, rec))
		for _, k := range []string{KeyMovedToClaim, KeyMoveReason, KeyAssertedReference, KeyAffectedUserClaim, KeySessionCredentialsRemoved} {
			if _, ok := got[k]; ok != (w == WriterRequest) { // the request writer is the control
				t.Errorf("the %s writer: %s written = %v", w, k, ok)
			}
		}
	}
}

func TestV38Move_WhatASuccessNeeds(t *testing.T) {
	ok := kvs(emitSession(t, moveEvent(OutcomeSuccess)))
	for _, k := range []string{KeyAffectedUser, KeyAffectedUserClaim, KeyMovedToClaim, KeyMoveReason, KeySessionCredentialsRemoved} {
		if got := Check(WriterRequest, without(ok, k)); !slicesEqualViolations(got, []Violation{vio(k, ReasonMissing)}) {
			t.Errorf("a success without %s: %v", k, got)
		}
		for _, ev := range []Event{moveEvent(OutcomeFailure), moveRefused(DenialReasonMoveNotAllowed)} {
			if got := Check(WriterRequest, without(kvs(emitSession(t, ev)), k)); len(got) != 0 {
				t.Errorf("%s without %s: %v", ev.Outcome, k, got)
			}
		}
	}
	if got := Check(WriterRequest, without(ok, KeyAssertedReference)); len(got) != 0 {
		t.Errorf("without a ticket: %v", got)
	}
	// the credential held no account: Emit marks it, and the mark is the answer
	ev := moveEvent(OutcomeSuccess)
	ev.AffectedUserClaim = ""
	got := emitSession(t, ev)
	if m := got[KeyIncomplete].AsString(); m != MarkerAffectedUserClaim {
		t.Errorf("no old account: marked %q", m)
	}
	if v := Check(WriterRequest, kvs(got)); !slicesEqualViolations(v, []Violation{vio(KeyAffectedUserClaim, ReasonIncomplete)}) {
		t.Errorf("no old account, marked: %v", v)
	}
}

// Every record says whether it was a dry run, whatever its verb and outcome, and
// a dry run says nothing of credentials or of no change.
func TestV38Move_TheDryRun(t *testing.T) {
	for _, ev := range []Event{moveEvent(OutcomeSuccess), moveEvent(OutcomeFailure), moveRefused(DenialReasonMoveNotAllowed), moveRefused(DenialReasonSubjectTokenExpired)} {
		for _, verb := range []string{"post", "update", "get"} {
			ev.Verb = verb
			rec := kvs(emitSession(t, ev))
			if got := Check(WriterRequest, rec); len(got) != 0 {
				t.Errorf("%s, verb %s: %v", ev.Outcome, verb, got)
			}
			if got := Check(WriterRequest, without(rec, KeyDryRun)); !slicesEqualViolations(got, []Violation{vio(KeyDryRun, ReasonMissing)}) {
				t.Errorf("%s, verb %s, no dry_run: %v", ev.Outcome, verb, got)
			}
			ev2 := ev
			ev2.DryRunUnknown = true
			got := emitSession(t, ev2)
			if _, ok := got[KeyDryRun]; ok || got[KeyIncomplete].AsString() != "dry_run" {
				t.Errorf("%s, verb %s, not known: written %v, marked %v", ev.Outcome, verb, ok, got[KeyIncomplete])
			}
			if v := Check(WriterRequest, kvs(got)); !slicesEqualViolations(v, []Violation{vio(KeyDryRun, ReasonIncomplete)}) {
				t.Errorf("%s, verb %s, marked: %v", ev.Outcome, verb, v)
			}
		}
	}
	// the control: a read of another action still carries none
	if got := Check(WriterRequest, with(without(baseRecord(WriterRequest), KeyVerb), attribute.String(KeyVerb, "get"))); !has(got, un(KeyDryRun)) {
		t.Errorf("a read with dry_run: %v", got)
	}
	passed := moveEvent(OutcomeSuccess)
	passed.DryRun = true
	rec := kvs(emitSession(t, passed))
	for _, k := range []string{KeyAffectedUser, KeyAffectedUserClaim, KeyMovedToClaim, KeyMoveReason} {
		if got := Check(WriterRequest, without(rec, k)); !slicesEqualViolations(got, []Violation{vio(k, ReasonMissing)}) {
			t.Errorf("a dry run that passed without %s: %v", k, got)
		}
	}
	for _, kv := range []attribute.KeyValue{attribute.Int64(KeySessionCredentialsRemoved, 0), attribute.Int64(KeySessionCredentialsRemaining, 1), attribute.Bool(KeyNoChange, true)} {
		if got := Check(WriterRequest, with(rec, kv)); !has(got, un(string(kv.Key))) {
			t.Errorf("a dry run with %s: %v", kv.Key, got)
		}
	}
	failed := moveEvent(OutcomeFailure)
	failed.DryRun = true
	for _, k := range []string{KeySessionCredentialsRemoved, KeySessionCredentialsRemaining} {
		if got := Check(WriterRequest, with(kvs(emitSession(t, failed)), attribute.Int64(k, 1))); !has(got, un(k)) {
			t.Errorf("a failed dry run with %s: %v", k, got)
		}
	}
	// the end of a sign-in is judged by its outcome alone, as before
	if got := Check(WriterRequest, with(kvs(emitSession(t, sessionEvent(ActionAuthnSessionEnd, OutcomeSuccess))), attribute.Bool(KeyDryRun, true))); has(got, un(KeySessionCredentialsRemoved)) {
		t.Errorf("an end marked as a dry run: %v", got)
	}
	if got := Check(WriterRequest, kvs(emitSession(t, moveRefused(DenialReasonDryRunNotExecuted)))); !has(got, un(KeyDenialReason)) {
		t.Errorf("dry_run_not_executed on a move: %v", got)
	}
	if got := Check(WriterRequest, with(deniedRecord(baseRecord(WriterRequest)), attribute.String(KeyDenialReason, DenialReasonDryRunNotExecuted))); has(got, un(KeyDenialReason)) {
		t.Errorf("dry_run_not_executed on a call: %v", got)
	}
}

// The caller's token was not accepted: the record needs no caller, and says
// nothing of what was asked for.
func TestV38Move_TheCallersTokenWasNotAccepted(t *testing.T) {
	values := map[string]string{KeyAffectedUser: "example-user", KeyAffectedUserClaim: sessionClaim, KeyMovedToClaim: movedToClaim,
		KeyMoveReason: MoveReasonOther, KeyAssertedReference: "INC-1234"}
	for _, r := range CallerOptionalReasons() {
		ev := moveRefused(r)
		ev.UserName, ev.ActorClass = "", ""
		rec := kvs(emitSession(t, ev))
		if _, ok := valOf(rec, KeyUserName); ok {
			t.Errorf("%s: a caller is named", r)
		}
		if got := Check(WriterRequest, rec); len(got) != 0 {
			t.Errorf("%s: %v", r, got)
		}
		for k, v := range values {
			if got := Check(WriterRequest, with(rec, attribute.String(k, v))); !slicesEqualViolations(got, []Violation{un(k)}) {
				t.Errorf("%s with %s: %v", r, k, got)
			}
		}
	}
	// with any other reason the caller is known
	ev := moveRefused(DenialReasonSessionEnded)
	rec := without(kvs(emitSession(t, ev)), KeyUserName, KeyLegacyEndUserID, KeyActorClass)
	if got := Check(WriterRequest, rec); !has(got, vio(KeyUserName, ReasonMissing)) || !has(got, vio(KeyActorClass, ReasonMissing)) {
		t.Errorf("session_ended with nobody named: %v", got)
	}
}

// Emit leaves out a value that is not of its form, and Check reports one.
func TestV38Move_WrongValues(t *testing.T) {
	for _, c := range []struct {
		k      string
		set    func(*Event, string)
		values []string
		want   Reason
	}{
		{KeyMovedToClaim, func(e *Event, v string) { e.MovedToClaim = v }, []string{"example-user", `["oidc","https://idp.example.com"]`, "\xff"}, ReasonBadFormat},
		{KeyAffectedUserClaim, func(e *Event, v string) { e.AffectedUserClaim = v }, []string{"example-user"}, ReasonBadFormat},
		{KeyMoveReason, func(e *Event, v string) { e.MoveReason = v }, []string{"because", "Other", "account recreated"}, ReasonBadEnum},
		{KeyAssertedReference, func(e *Event, v string) { e.AssertedReference = v }, []string{"a sentence", "a@example.com", strings.Repeat("a", 65), "INC-1\n"}, ReasonBadFormat},
	} {
		for _, v := range c.values {
			ev := moveEvent(OutcomeFailure)
			c.set(&ev, v)
			got := emitSession(t, ev)
			if _, ok := got[c.k]; ok {
				t.Errorf("Emit wrote %s = %q", c.k, v)
			}
			if vs := Check(WriterRequest, kvs(got)); len(vs) != 0 {
				t.Errorf("%s = %q left out: Check = %v", c.k, v, vs)
			}
			if v == "\xff" {
				continue
			}
			if vs := Check(WriterRequest, with(kvs(got), attribute.String(c.k, v))); !has(vs, vio(c.k, c.want)) {
				t.Errorf("%s = %q: Check = %v, want %s", c.k, v, vs, c.want)
			}
		}
	}
	// a name that is no printable text is left out as well
	ev := moveEvent(OutcomeFailure)
	ev.AffectedUser = "example\nuser"
	if got := emitSession(t, ev); got[KeyAffectedUser].AsString() != "" {
		t.Errorf("the name was written: %v", got[KeyAffectedUser])
	}
}

// The keys of a move are on no other action and on no other writer's record.
func TestV38Move_WrongPlace(t *testing.T) {
	newKeys := map[string]string{KeyMovedToClaim: movedToClaim, KeyMoveReason: MoveReasonOther, KeyAssertedReference: "INC-1234"}
	for k, v := range newKeys {
		kv := attribute.String(k, v)
		for name, rec := range map[string][]attribute.KeyValue{"a call": baseRecord(WriterRequest), "the end of a sign-in": kvs(emitSession(t, sessionEvent(ActionAuthnSessionEnd, OutcomeSuccess)))} {
			if got := Check(WriterRequest, with(rec, kv)); !slicesEqualViolations(got, []Violation{un(k)}) {
				t.Errorf("%s on %s: %v", k, name, got)
			}
		}
		for _, w := range []Writer{WriterGateway, WriterAction, WriterController, WriterPAM, WriterIdentityProvider} {
			if got := Check(w, with(baseRecord(w), kv)); !has(got, vio(k, ReasonNotForWriter)) {
				t.Errorf("%s of the %s writer: %v", k, w, got)
			}
		}
	}
	ev := sessionEvent(ActionAuthnSessionEnd, OutcomeSuccess)
	ev.MovedToClaim, ev.MoveReason, ev.AssertedReference = movedToClaim, MoveReasonOther, "INC-1234"
	for k := range newKeys {
		if _, ok := emitSession(t, ev)[k]; ok {
			t.Errorf("Emit wrote %s on another action", k)
		}
	}
	ok := kvs(emitSession(t, moveEvent(OutcomeSuccess)))
	for _, kv := range []attribute.KeyValue{attribute.Bool(KeySessionSigninBlocked, true), attribute.Int64(KeySessionIssuedBefore, 1700000000000000000),
		attribute.Int64(KeySessionCredentialsRemaining, 1), attribute.String(KeyAssertedCauseName, "example"), attribute.String(KeyReservedForClaim, sessionClaim)} {
		if got := Check(WriterRequest, with(ok, kv)); !has(got, un(string(kv.Key))) {
			t.Errorf("%s on a move: %v", kv.Key, got)
		}
	}
	denied := kvs(emitSession(t, moveRefused(DenialReasonMoveNotAllowed)))
	if got := Check(WriterRequest, with(denied, attribute.Int64(KeySessionCredentialsRemoved, 1))); !has(got, un(KeySessionCredentialsRemoved)) {
		t.Errorf("credentials removed on a refusal: %v", got)
	}
	if got := Check(WriterRequest, with(denied, attribute.Bool(KeyNoChange, true))); !has(got, un(KeyNoChange)) {
		t.Errorf("no change on a refusal: %v", got)
	}
}

func TestV38Move_ItsDenialReasonsAreItsOwn(t *testing.T) {
	want := []string{"move_not_allowed", "move_own_account", "move_user_blocked", "move_from_mismatch", "move_to_has_name", "move_to_not_configured",
		"move_lookup_incomplete", "move_not_a_person", "move_not_held"}
	if got := UsernameMoveReasons(); !slices.Equal(got, want) {
		t.Fatalf("UsernameMoveReasons() = %v", got)
	}
	for _, r := range want {
		if got := Check(WriterRequest, kvs(emitSession(t, moveRefused(r)))); len(got) != 0 {
			t.Errorf("a move refused with %s: %v", r, got)
		}
		if !slices.Contains(BoundReasons(), r) || !slices.Equal(ReasonActions(r), []string{ActionAuthnUsernameMove}) {
			t.Errorf("%s: bound %v, on %v", r, slices.Contains(BoundReasons(), r), ReasonActions(r))
		}
		for _, a := range []string{"call", ActionAuthnUsernameReserve, ActionAuthnSessionEnd, ActionAuthnLogout} {
			rec := with(deniedRecord(baseRecord(WriterRequest)), attribute.String(KeyAction, a), attribute.String(KeyDenialReason, r))
			if got := Check(WriterRequest, rec); !has(got, un(KeyDenialReason)) {
				t.Errorf("%s refused with %s: %v", a, r, got)
			}
		}
		if got := Check(WriterAction, with(deniedRecord(baseRecord(WriterAction)), attribute.String(KeyDenialReason, r))); !has(got, vio(KeyDenialReason, ReasonBadEnum)) {
			t.Errorf("the action writer with %s: %v", r, got)
		}
	}
	for _, r := range []string{DenialReasonInsufficientAssurance, DenialReasonStaleAuthentication, DenialReasonInvalidRequest, DenialReasonNameReserved,
		DenialReasonNameMissing, DenialReasonNameNotIssued, DenialReasonSessionEnded, DenialReasonAccountBlocked, DenialReasonSubjectTokenExpired, DenialReasonSubjectTokenInvalid} {
		if got := Check(WriterRequest, kvs(emitSession(t, moveRefused(r)))); len(got) != 0 {
			t.Errorf("a move refused with %s: %v", r, got)
		}
	}
	if got := Check(WriterRequest, kvs(emitSession(t, moveRefused(DenialReasonSessionEndNotAllowed)))); !has(got, un(KeyDenialReason)) {
		t.Errorf("a move refused with another action's reason: %v", got)
	}
	if got := MoveReasons(); !slices.Equal(got, []string{"account_recreated", "provider_changed", "other"}) {
		t.Errorf("MoveReasons() = %v", got)
	}
}

// The administrator is a person, and moves another person's username: only the
// refusal for asking for the own one names the same person twice.
func TestV38Move_TheActor(t *testing.T) {
	same := vio(KeyAffectedUser, ReasonAffectedUserIsActor)
	own := func(ev Event) Event { ev.AffectedUser = ev.UserName; return ev }
	if got := Check(WriterRequest, kvs(emitSession(t, own(moveRefused(DenialReasonMoveOwnAccount))))); len(got) != 0 {
		t.Errorf("refused, the own username: %v", got)
	}
	for _, ev := range []Event{moveEvent(OutcomeSuccess), moveEvent(OutcomeFailure), moveRefused(DenialReasonMoveNotAllowed)} {
		if got := Check(WriterRequest, kvs(emitSession(t, own(ev)))); !slicesEqualViolations(got, []Violation{same}) {
			t.Errorf("%s %s, the own username: %v", ev.Outcome, ev.DenialReason, got)
		}
	}
	wrong := with(kvs(emitSession(t, own(moveRefused(DenialReasonMoveOwnAccount)))), attribute.String(KeyOutcome, OutcomeFailure))
	if got := Check(WriterRequest, wrong); !has(got, same) {
		t.Errorf("a failure with move_own_account: %v", got)
	}
	for _, o := range []string{OutcomeSuccess, OutcomeFailure} {
		for _, c := range []string{"service", "agent", "controller"} {
			if got := Check(WriterRequest, with(kvs(emitSession(t, moveEvent(o))), attribute.String(KeyActorClass, c))); !has(got, un(KeyActorClass)) {
				t.Errorf("%s by a %s: %v", o, c, got)
			}
		}
	}
}

// ---------------------------------------------------------------------------
// v0.38.0: error.type signer_timeout.

func TestV38_SignerTimeout(t *testing.T) {
	want := []string{"authn.login.basic", "authn.login.ldap", "authn.login.oauth", "authn.login.oidc", "authn.login.serviceaccount", "authn.stepup.oidc",
		"authn.delegate.credential", "grant.exchange"}
	if got := SignerTimeoutActions(); !slices.Equal(got, want) {
		t.Fatalf("SignerTimeoutActions() = %v", got)
	}
	if ErrorTypeSignerTimeout != "signer_timeout" || slices.Contains(ErrorTypes(), ErrorTypeSignerTimeout) {
		t.Errorf("the value is %q, in the shared list: %v", ErrorTypeSignerTimeout, slices.Contains(ErrorTypes(), ErrorTypeSignerTimeout))
	}
	about := func(w Writer, action, outcome, v string) []Violation {
		var out []Violation
		for _, x := range Check(w, []attribute.KeyValue{attribute.String(KeyAction, action), attribute.String(KeyOutcome, outcome), attribute.String(KeyErrorType, v)}) {
			if x.Key == KeyErrorType {
				out = append(out, x)
			}
		}
		return out
	}
	for _, a := range want {
		ev := errorTypeEvent(OutcomeFailure, ErrorTypeSignerTimeout)
		ev.Action = a
		if got, bad := emitErrorType(t, WriterRequest, ev); got[KeyErrorType].AsString() != ErrorTypeSignerTimeout || len(bad) != 0 {
			t.Errorf("%s: written %v, Check %v", a, got[KeyErrorType], bad)
		}
		if got := about(WriterRequest, a, OutcomeFailure, ErrorTypeTransport); !slices.Contains(got, vio(KeyErrorType, ReasonBadEnum)) {
			t.Errorf("%s with transport: %v", a, got)
		}
		for _, o := range []string{OutcomeSuccess, OutcomeDenied, OutcomeUnknown} {
			ev.Outcome = o
			if got, bad := emitErrorType(t, WriterRequest, ev); got[KeyErrorType].AsString() != "" || len(bad) != 0 {
				t.Errorf("%s %s: written %v, Check %v", a, o, got[KeyErrorType], bad)
			}
			if got := about(WriterRequest, a, o, ErrorTypeSignerTimeout); !slices.Contains(got, un(KeyErrorType)) {
				t.Errorf("%s %s: %v", a, o, got)
			}
		}
	}
	for _, a := range []string{"call", ActionTokenExchange, "authn.delegate", ActionAuthnLogout, ActionAuthnUsernameMove} {
		ev := errorTypeEvent(OutcomeFailure, ErrorTypeSignerTimeout)
		ev.Action = a
		if got, bad := emitErrorType(t, WriterRequest, ev); got[KeyErrorType].AsString() != "" || len(bad) != 0 {
			t.Errorf("%s: written %v, Check %v", a, got[KeyErrorType], bad)
		}
		if got := about(WriterRequest, a, OutcomeFailure, ErrorTypeSignerTimeout); !slices.Contains(got, un(KeyErrorType)) {
			t.Errorf("%s: %v", a, got)
		}
	}
	for _, w := range []Writer{WriterAction, WriterController} {
		if got := about(w, "rest.write", OutcomeFailure, ErrorTypeSignerTimeout); !slices.Contains(got, vio(KeyErrorType, ReasonBadEnum)) {
			t.Errorf("the %s writer: %v", w, got)
		}
	}
}

// ---------------------------------------------------------------------------
// v0.38.0: an outcome or a reason that is no word of its list, on an intent.

func TestV38_AnIntentWithAWordOffItsListConforms(t *testing.T) {
	for _, a := range UserAccessActions() {
		for name, f := range map[string]func(*Event){
			"an outcome": func(e *Event) { e.Outcome = "Denied" }, "a reason": func(e *Event) { e.DenialReason = "no_such_reason" },
			"both": func(e *Event) { e.Outcome, e.DenialReason = "Denied", "no_such_reason" },
		} {
			ev := Event{Action: a, Verb: "put", UserName: "example-administrator", ActorClass: ClassHuman, ServerAddress: "idp.example.com",
				RecordPhase: RecordPhaseIntent, RequestID: exampleReqID, AffectedUser: "example-user", AffectedUserUID: v38UID}
			f(&ev)
			e, rec := newEmitter(t, WithWriter(WriterAction))
			e.Emit(spanCtx(t), ev)
			got := kvs(attrs(only(t, rec)))
			if m := valOfStrings(got, KeyIncomplete); !slices.Equal(m, []string{MarkerRefusedValue}) {
				t.Errorf("%s with %s off its list: marked %v", a, name, m)
			}
			if _, ok := valOf(got, KeyAffectedUser); ok {
				t.Errorf("%s with %s off its list: the name was written", a, name)
			}
			if v := Check(WriterAction, got); len(v) != 0 {
				t.Errorf("%s with %s off its list: Check = %v", a, name, v)
			}
		}
		// a plain intent is judged as before: the person is required, and named
		intent := accessRec(a, RecordPhaseIntent, "")
		if v := Check(WriterAction, intent); len(v) != 0 {
			t.Errorf("%s, an intent: %v", a, v)
		}
		if v := Check(WriterAction, without(intent, KeyAffectedUserUID)); !has(v, vio(KeyAffectedUserUID, ReasonMissing)) {
			t.Errorf("%s, an intent without the person: %v", a, v)
		}
		// the mark does not let a name through
		if v := Check(WriterAction, with(intent, attribute.String(KeyAffectedUser, "example-user"), accessMarks(MarkerRefusedValue))); !has(v, early(KeyAffectedUser)) {
			t.Errorf("%s, an intent marked and with a name: %v", a, v)
		}
	}
}

const v38UID = "0b7c1d2e-0000-4000-8000-000000000001"

// ---------------------------------------------------------------------------
// v0.38.0: the test record.

func TestV38_TheTestRecordConforms(t *testing.T) {
	e, rec := newEmitter(t, WithWriter(WriterAction), WithActor("system:serviceaccount:example-ns:example-sender", ClassController))
	e.Emit(spanCtx(t), AuditTestEvent("example-collector:4318"))
	got := attrs(only(t, rec))
	if v := Check(WriterAction, kvs(got)); len(v) != 0 {
		t.Errorf("Check = %v", v)
	}
	if m, ok := got[KeyIncomplete]; ok {
		t.Errorf("marked %v", m)
	}
	for k, want := range map[string]string{KeyAction: "audit.test", KeyOutcome: OutcomeSuccess, KeyServerAddress: "example-collector:4318", KeyActorClass: "controller"} {
		if got[k].AsString() != want {
			t.Errorf("%s = %v, want %s", k, got[k], want)
		}
	}
	for k := range got {
		for _, not := range []string{"krateo.audit.affected_user.", "krateo.audit.object_ref.", "krateo.request.", "k8s."} {
			if strings.HasPrefix(k, not) {
				t.Errorf("the record carries %s", k)
			}
		}
	}
	for _, p := range Populations() {
		if p.Scope == ScopeAuditTest && p.Writer == WriterAction {
			return
		}
	}
	t.Errorf("%s is no population of the action writer", ScopeAuditTest)
}

// The lists handed out are copies.
func TestV38_AListCannotBeChanged(t *testing.T) {
	for name, f := range map[string]func() []string{"UsernameMoveReasons": UsernameMoveReasons, "MoveReasons": MoveReasons, "SignerTimeoutActions": SignerTimeoutActions, "MethodsCallActions": MethodsCallActions} {
		f()[0] = "x"
		if f()[0] == "x" {
			t.Errorf("a caller can change %s", name)
		}
	}
}
