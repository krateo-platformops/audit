package audit

import (
	"reflect"
	"slices"
	"testing"
	"time"

	"go.opentelemetry.io/otel/attribute"
)

// v0.29.0: ending a sign-in (authn#260). authn.session.end and
// authn.session.unblock, the request writer's. Every record here goes through
// Emit and through Check.

const sessionClaim = `["oidc","https://idp.example.com/realms/krateo","00000000-0000-4000-8000-000000000001"]`

func ptrInt(n int64) *int64 { return &n }
func ptrBool(b bool) *bool  { return &b }

// sessionEvent is authn's record of a service ending a sign-in or lifting the
// block, with everything its outcome asks for.
func sessionEvent(action, outcome string) Event {
	path := "/sessions/end"
	if action == ActionAuthnSessionUnblock {
		path = "/sessions/unblock"
	}
	ev := Event{
		UserName: "example-service", ActorClass: ClassService,
		Action: action, Verb: "post", HTTPMethod: "POST", Outcome: outcome,
		AffectedUser: "example-user",
		URLPath:      path, RequestURI: path, SourceIPs: []string{"192.0.2.10"},
	}
	if outcome == OutcomeSuccess || outcome == OutcomeFailure {
		ev.StatusCode = 200
		if outcome == OutcomeFailure {
			ev.StatusCode = 500
		}
	}
	if action == ActionAuthnSessionEnd && outcome == OutcomeSuccess {
		ev.SessionSigninBlocked, ev.SessionCredentialsRemoved, ev.AffectedUserClaim = ptrBool(true), ptrInt(2), sessionClaim
	}
	return ev
}

func emitSession(t *testing.T, ev Event, opts ...Option) map[string]attribute.Value {
	t.Helper()
	got, err := emitSessionErr(t, ev, opts...)
	if err != nil {
		t.Errorf("EmitChecked: %v", err)
	}
	return got
}

func emitSessionErr(t *testing.T, ev Event, opts ...Option) (map[string]attribute.Value, error) {
	t.Helper()
	e, rec := newEmitter(t, append([]Option{WithWriter(WriterRequest)}, opts...)...)
	err := e.EmitChecked(WithSessionIDForTest(t, spanCtx(t), "sess-1"), ev)
	if len(rec.records) != 1 {
		t.Fatalf("records = %d, want 1", len(rec.records))
	}
	return attrs(rec.records[0]), err
}

func presence(got map[string]attribute.Value, keys ...string) map[string]bool {
	out := map[string]bool{}
	for _, k := range keys {
		_, out[k] = got[k]
	}
	return out
}

var sessionKeyList = []string{KeyAffectedUser, KeyAffectedUserClaim, KeySessionSigninBlocked, KeySessionCredentialsRemoved,
	KeySessionCredentialsRemaining, KeySessionIssuedBefore, KeyNoChange,
	KeyAssertedCauseAPIGroup, KeyAssertedCauseAPIVersion, KeyAssertedCauseResource, KeyAssertedCauseNamespace,
	KeyAssertedCauseName, KeyAssertedCauseUID, KeyAssertedCauseGeneration}

func TestV29_EmitWritesTheKeysOfEndingASignIn(t *testing.T) {
	issued := time.Unix(1700000000, 123)
	cause := CauseRef{Group: "example.krateo.io", Version: "v1alpha1", Resource: "examples", Namespace: "example-ns", Name: "example", UID: "uid-1", Generation: 4}
	all := []string{KeyAssertedCauseAPIGroup, KeyAssertedCauseAPIVersion, KeyAssertedCauseResource, KeyAssertedCauseNamespace, KeyAssertedCauseName, KeyAssertedCauseUID, KeyAssertedCauseGeneration}
	endOK := func(mod func(*Event)) Event {
		ev := sessionEvent(ActionAuthnSessionEnd, OutcomeSuccess)
		mod(&ev)
		return ev
	}
	for _, c := range []struct {
		name string
		ev   Event
		want []string // the keys of sessionKeyList that must be on the record, the rest must not
	}{
		{"ended and blocked", sessionEvent(ActionAuthnSessionEnd, OutcomeSuccess),
			[]string{KeyAffectedUser, KeyAffectedUserClaim, KeySessionSigninBlocked, KeySessionCredentialsRemoved}},
		{"ended, not blocked (false is written)", endOK(func(e *Event) { e.SessionSigninBlocked = ptrBool(false) }),
			[]string{KeyAffectedUser, KeyAffectedUserClaim, KeySessionSigninBlocked, KeySessionCredentialsRemoved}},
		{"a repeat: nothing left to remove, no claim", endOK(func(e *Event) { e.SessionCredentialsRemoved, e.AffectedUserClaim = ptrInt(0), "" }),
			[]string{KeyAffectedUser, KeySessionSigninBlocked, KeySessionCredentialsRemoved}},
		{"a repeat that still names the identity", endOK(func(e *Event) { e.SessionCredentialsRemoved = ptrInt(0) }),
			[]string{KeyAffectedUser, KeyAffectedUserClaim, KeySessionSigninBlocked, KeySessionCredentialsRemoved}},
		{"with the bound it set", endOK(func(e *Event) { e.SessionIssuedBefore = issued }),
			[]string{KeyAffectedUser, KeyAffectedUserClaim, KeySessionSigninBlocked, KeySessionCredentialsRemoved, KeySessionIssuedBefore}},
		{"with the caller's statement of the cause", endOK(func(e *Event) { e.AssertedCause = cause }),
			append([]string{KeyAffectedUser, KeyAffectedUserClaim, KeySessionSigninBlocked, KeySessionCredentialsRemoved}, all...)},
		{"partial removal: removed some, failed on the rest", func() Event {
			ev := sessionEvent(ActionAuthnSessionEnd, OutcomeFailure)
			ev.SessionCredentialsRemoved, ev.SessionCredentialsRemaining, ev.AffectedUserClaim = ptrInt(1), ptrInt(2), sessionClaim
			ev.SessionSigninBlocked = ptrBool(true) // not written on a failure
			return ev
		}(), []string{KeyAffectedUser, KeyAffectedUserClaim, KeySessionCredentialsRemoved, KeySessionCredentialsRemaining}},
		{"a failure that removed none", func() Event {
			ev := sessionEvent(ActionAuthnSessionEnd, OutcomeFailure)
			ev.SessionCredentialsRemoved = ptrInt(0)
			return ev
		}(), []string{KeyAffectedUser, KeySessionCredentialsRemoved}},
		{"a failure that says nothing of the count", sessionEvent(ActionAuthnSessionEnd, OutcomeFailure), []string{KeyAffectedUser}},
		{"refused: the caller may not", func() Event {
			ev := sessionEvent(ActionAuthnSessionEnd, OutcomeDenied)
			ev.DenialReason = DenialReasonSessionEndNotAllowed
			ev.SessionCredentialsRemoved, ev.SessionSigninBlocked = ptrInt(0), ptrBool(true) // not written when denied
			return ev
		}(), []string{KeyAffectedUser}},
		{"unblocked", sessionEvent(ActionAuthnSessionUnblock, OutcomeSuccess), []string{KeyAffectedUser}},
		{"unblocked, and the claim and the statement of the cause", func() Event {
			ev := sessionEvent(ActionAuthnSessionUnblock, OutcomeSuccess)
			ev.AffectedUserClaim, ev.AssertedCause = sessionClaim, cause
			return ev
		}(), append([]string{KeyAffectedUser, KeyAffectedUserClaim}, all...)},
		{"unblock with nothing blocked: no change, and no status code", func() Event {
			ev := sessionEvent(ActionAuthnSessionUnblock, OutcomeSuccess)
			ev.NoChange = true
			return ev
		}(), []string{KeyAffectedUser, KeyNoChange}},
		{"unblock refused", func() Event {
			ev := sessionEvent(ActionAuthnSessionUnblock, OutcomeDenied)
			ev.DenialReason, ev.NoChange = DenialReasonSessionEndNotAllowed, true // no change is for a success only
			return ev
		}(), []string{KeyAffectedUser}},
	} {
		got := emitSession(t, c.ev)
		for _, k := range sessionKeyList {
			if _, ok := got[k]; ok != slices.Contains(c.want, k) {
				t.Errorf("%s: %s present = %v, want %v", c.name, k, ok, slices.Contains(c.want, k))
			}
		}
		if v := Check(WriterRequest, kvs(got)); len(v) != 0 {
			t.Errorf("%s: Check reports %v", c.name, v)
		}
		if c.name == "unblock with nothing blocked: no change, and no status code" {
			for _, k := range []string{KeyHTTPStatusCode, KeyObjectUID} {
				if _, ok := got[k]; ok {
					t.Errorf("%s: %s written beside no_change", c.name, k)
				}
			}
		}
	}
	// the values, not only their presence
	got := emitSession(t, func() Event {
		ev := sessionEvent(ActionAuthnSessionEnd, OutcomeSuccess)
		ev.SessionIssuedBefore, ev.AssertedCause, ev.SessionCredentialsRemoved = issued, cause, ptrInt(0)
		return ev
	}())
	if got[KeySessionSigninBlocked].AsBool() != true || got[KeySessionCredentialsRemoved].AsInt64() != 0 ||
		got[KeySessionIssuedBefore].AsInt64() != issued.UnixNano() || got[KeyAssertedCauseGeneration].AsInt64() != 4 ||
		got[KeyAssertedCauseUID].AsString() != "uid-1" || got[KeyAffectedUser].AsString() != "example-user" {
		t.Errorf("values written wrong: %v", got)
	}
}

// What Emit leaves out is what Check would refuse there: nothing it writes
// fails its own Check, and the keys of one outcome do not bleed into another.
func TestV29_EmitLeavesOutWhatDoesNotBelong(t *testing.T) {
	cause := CauseRef{Name: "example", UID: "uid-1", Generation: 1}
	loaded := func(action, outcome string) Event {
		ev := sessionEvent(action, outcome)
		ev.AffectedUserClaim, ev.SessionSigninBlocked, ev.SessionCredentialsRemoved = sessionClaim, ptrBool(true), ptrInt(1)
		ev.SessionCredentialsRemaining, ev.SessionIssuedBefore, ev.AssertedCause = ptrInt(3), time.Unix(1700000000, 0), cause
		return ev
	}
	for _, c := range []struct {
		name string
		ev   Event
		want []string
	}{
		{"end, success: no remaining", loaded(ActionAuthnSessionEnd, OutcomeSuccess),
			[]string{KeyAffectedUser, KeyAffectedUserClaim, KeySessionSigninBlocked, KeySessionCredentialsRemoved, KeySessionIssuedBefore, KeyAssertedCauseName, KeyAssertedCauseUID, KeyAssertedCauseGeneration}},
		{"end, failure: no signin_blocked", loaded(ActionAuthnSessionEnd, OutcomeFailure),
			[]string{KeyAffectedUser, KeyAffectedUserClaim, KeySessionCredentialsRemoved, KeySessionCredentialsRemaining, KeySessionIssuedBefore, KeyAssertedCauseName, KeyAssertedCauseUID, KeyAssertedCauseGeneration}},
		{"end, denied: only what names the person", loaded(ActionAuthnSessionEnd, OutcomeDenied),
			[]string{KeyAffectedUser, KeyAffectedUserClaim, KeySessionIssuedBefore, KeyAssertedCauseName, KeyAssertedCauseUID, KeyAssertedCauseGeneration}},
		{"unblock: none of the end's keys", loaded(ActionAuthnSessionUnblock, OutcomeSuccess),
			[]string{KeyAffectedUser, KeyAffectedUserClaim, KeyAssertedCauseName, KeyAssertedCauseUID, KeyAssertedCauseGeneration}},
		{"another action: none of them", func() Event {
			ev := loaded("call", OutcomeSuccess)
			ev.AffectedUser = ""
			return ev
		}(), nil},
	} {
		got, _ := emitSessionErr(t, c.ev)
		for _, k := range sessionKeyList {
			if _, ok := got[k]; ok != slices.Contains(c.want, k) {
				t.Errorf("%s: %s present = %v, want %v", c.name, k, ok, slices.Contains(c.want, k))
			}
		}
		for _, v := range Check(WriterRequest, kvs(got)) {
			if v.Reason != ReasonMissing && v.Reason != ReasonIncomplete {
				t.Errorf("%s: Emit wrote what Check refuses: %v", c.name, v)
			}
		}
	}
	// a claim that is not one, a count below its floor, no time
	for name, mod := range map[string]func(*Event){
		"a claim of another form": func(e *Event) { e.AffectedUserClaim = "example-user" },
		"credentials_removed < 0": func(e *Event) { e.SessionCredentialsRemoved = ptrInt(-1) },
		"credentials_remaining 0": func(e *Event) { e.SessionCredentialsRemaining = ptrInt(0) },
		"remaining < 0":           func(e *Event) { e.SessionCredentialsRemaining = ptrInt(-2) },
		"the zero time":           func(e *Event) { e.SessionIssuedBefore = time.Time{} },
		"nil for each": func(e *Event) {
			e.SessionSigninBlocked, e.SessionCredentialsRemoved, e.SessionCredentialsRemaining = nil, nil, nil
		},
	} {
		ev := loaded(ActionAuthnSessionEnd, OutcomeFailure)
		mod(&ev)
		got, _ := emitSessionErr(t, ev)
		for _, k := range []string{KeyAffectedUserClaim, KeySessionCredentialsRemoved, KeySessionCredentialsRemaining, KeySessionIssuedBefore} {
			bad := (name == "a claim of another form" && k == KeyAffectedUserClaim) ||
				(name == "credentials_removed < 0" && k == KeySessionCredentialsRemoved) ||
				((name == "credentials_remaining 0" || name == "remaining < 0") && k == KeySessionCredentialsRemaining) ||
				(name == "the zero time" && k == KeySessionIssuedBefore) ||
				(name == "nil for each" && (k == KeySessionCredentialsRemoved || k == KeySessionCredentialsRemaining))
			if _, ok := got[k]; ok == bad {
				t.Errorf("%s: %s present = %v", name, k, ok)
			}
		}
	}
}

// The keys are the request writer's: an Emitter of another writer leaves them out.
func TestV29_OtherWritersHaveNoneOfThem(t *testing.T) {
	for _, w := range []Writer{WriterAction, WriterController, WriterGateway} {
		e, rec := newEmitter(t, WithWriter(w))
		e.Emit(spanCtx(t), sessionEvent(ActionAuthnSessionEnd, OutcomeSuccess))
		got := attrs(only(t, rec))
		for _, k := range []string{KeyAffectedUserClaim, KeySessionSigninBlocked, KeySessionCredentialsRemoved, KeySessionCredentialsRemaining, KeySessionIssuedBefore} {
			if _, ok := got[k]; ok {
				t.Errorf("%s: %s written", w, k)
			}
		}
	}
}

// goodSession is a record of each shape that conforms, made by Emit.
func goodSession(t *testing.T, action, outcome string, mod func(*Event)) []attribute.KeyValue {
	t.Helper()
	ev := sessionEvent(action, outcome)
	if mod != nil {
		mod(&ev)
	}
	return kvs(emitSession(t, ev))
}

func TestV29_EachRuleHasABadRecord(t *testing.T) {
	end := goodSession(t, ActionAuthnSessionEnd, OutcomeSuccess, nil)
	unblock := goodSession(t, ActionAuthnSessionUnblock, OutcomeSuccess, nil)
	partial := goodSession(t, ActionAuthnSessionEnd, OutcomeFailure, func(e *Event) {
		e.SessionCredentialsRemoved, e.SessionCredentialsRemaining = ptrInt(1), ptrInt(2)
	})
	repeat := goodSession(t, ActionAuthnSessionEnd, OutcomeSuccess, func(e *Event) { e.SessionCredentialsRemoved, e.AffectedUserClaim = ptrInt(0), "" })
	refused := goodSession(t, ActionAuthnSessionEnd, OutcomeDenied, func(e *Event) { e.DenialReason = DenialReasonSessionEndNotAllowed })
	v := func(k string, r Reason) Violation { return Violation{Key: k, Reason: r} }
	for _, c := range []struct {
		name string
		rec  []attribute.KeyValue
		want []Violation
	}{
		{"the good ones: end", end, nil},
		{"the good ones: unblock", unblock, nil},
		{"the good ones: partial removal", partial, nil},
		{"the good ones: a repeat", repeat, nil},
		{"the good ones: refused", refused, nil},
		{"end without the person", without(end, KeyAffectedUser), []Violation{v(KeyAffectedUser, ReasonMissing)}},
		{"unblock without the person", without(unblock, KeyAffectedUser), []Violation{v(KeyAffectedUser, ReasonMissing)}},
		{"refused without the person: written when known", without(refused, KeyAffectedUser), nil},
		{"end without signin_blocked", without(end, KeySessionSigninBlocked), []Violation{v(KeySessionSigninBlocked, ReasonMissing)}},
		{"end without credentials_removed", without(end, KeySessionCredentialsRemoved), []Violation{v(KeySessionCredentialsRemoved, ReasonMissing)}},
		{"removed some, without the claim", without(end, KeyAffectedUserClaim), []Violation{v(KeyAffectedUserClaim, ReasonMissing)}},
		{"removed none, without the claim", repeat, nil},
		{"a claim of another form", with(end, attribute.String(KeyAffectedUserClaim, "example-user")), []Violation{v(KeyAffectedUserClaim, ReasonBadFormat)}},
		{"a claim that is not a string", with(end, attribute.Int(KeyAffectedUserClaim, 1)), []Violation{v(KeyAffectedUserClaim, ReasonBadType)}},
		{"signin_blocked that is not a bool", with(end, attribute.String(KeySessionSigninBlocked, "true")), []Violation{v(KeySessionSigninBlocked, ReasonBadType)}},
		{"credentials_removed below 0", with(end, attribute.Int64(KeySessionCredentialsRemoved, -1)), []Violation{v(KeySessionCredentialsRemoved, ReasonOutOfRange)}},
		{"credentials_removed that is not an int", with(end, attribute.String(KeySessionCredentialsRemoved, "2")), []Violation{v(KeySessionCredentialsRemoved, ReasonBadType)}},
		{"credentials_remaining on a success", with(end, attribute.Int64(KeySessionCredentialsRemaining, 1)), []Violation{v(KeySessionCredentialsRemaining, ReasonUnexpected)}},
		{"credentials_remaining 0", with(partial, attribute.Int64(KeySessionCredentialsRemaining, 0)), []Violation{v(KeySessionCredentialsRemaining, ReasonOutOfRange)}},
		{"signin_blocked on a failure", with(partial, attribute.Bool(KeySessionSigninBlocked, true)), []Violation{v(KeySessionSigninBlocked, ReasonUnexpected)}},
		{"credentials_removed when denied", with(refused, attribute.Int64(KeySessionCredentialsRemoved, 0)), []Violation{v(KeySessionCredentialsRemoved, ReasonUnexpected)}},
		{"signin_blocked on an unblock", with(unblock, attribute.Bool(KeySessionSigninBlocked, true)), []Violation{v(KeySessionSigninBlocked, ReasonUnexpected)}},
		{"credentials_removed on an unblock", with(unblock, attribute.Int64(KeySessionCredentialsRemoved, 0)), []Violation{v(KeySessionCredentialsRemoved, ReasonUnexpected)}},
		{"credentials_remaining on an unblock", with(unblock, attribute.Int64(KeySessionCredentialsRemaining, 1)), []Violation{v(KeySessionCredentialsRemaining, ReasonUnexpected)}},
		{"issued_before on an unblock", with(unblock, attribute.Int64(KeySessionIssuedBefore, 1700000000000000000)), []Violation{v(KeySessionIssuedBefore, ReasonUnexpected)}},
		{"issued_before that is not an int", with(end, attribute.String(KeySessionIssuedBefore, "x")), []Violation{v(KeySessionIssuedBefore, ReasonBadType)}},
		{"issued_before on an end", with(end, attribute.Int64(KeySessionIssuedBefore, 1700000000000000000)), nil},
		{"no_change on an end", with(end, attribute.Bool(KeyNoChange, true)), []Violation{v(KeyNoChange, ReasonUnexpected), v(KeyHTTPStatusCode, ReasonUnexpected)}},
		{"no_change on a refused unblock", with(goodSession(t, ActionAuthnSessionUnblock, OutcomeDenied, func(e *Event) { e.DenialReason = DenialReasonSessionEndNotAllowed }), attribute.Bool(KeyNoChange, true)),
			[]Violation{v(KeyNoChange, ReasonUnexpected)}},
		{"no_change on an unblock with a status code", with(unblock, attribute.Bool(KeyNoChange, true)), []Violation{v(KeyHTTPStatusCode, ReasonUnexpected)}},
		{"no_change false", with(without(unblock, KeyHTTPStatusCode), attribute.Bool(KeyNoChange, false)), []Violation{v(KeyNoChange, ReasonBadEnum)}},
		{"a claim on a call", with(without(kvs(emitSession(t, Event{UserName: "alice", ActorClass: ClassHuman, Action: "call", Verb: "post", HTTPMethod: "POST", Outcome: OutcomeSuccess, StatusCode: 200, URLPath: "/call", RequestURI: "/call", SourceIPs: []string{"192.0.2.10"}})), KeyAffectedUser),
			attribute.String(KeyAffectedUserClaim, sessionClaim)), []Violation{v(KeyAffectedUserClaim, ReasonUnexpected)}},
		{"the cause on an end", with(end, attribute.String(KeyAssertedCauseName, "example")), nil},
		{"a cause generation that is not an int", with(end, attribute.String(KeyAssertedCauseGeneration, "1")), []Violation{v(KeyAssertedCauseGeneration, ReasonBadType)}},
	} {
		got := Check(WriterRequest, c.rec)
		slices.SortFunc(got, func(a, b Violation) int { return compareViolation(a, b) })
		want := slices.Clone(c.want)
		slices.SortFunc(want, func(a, b Violation) int { return compareViolation(a, b) })
		if !slices.Equal(got, want) {
			t.Errorf("%s: Check = %v, want %v", c.name, got, want)
		}
	}
	// the keys belong to no other writer
	for _, w := range []Writer{WriterAction, WriterController, WriterGateway, WriterPAM} {
		for _, kv := range []attribute.KeyValue{attribute.String(KeyAffectedUserClaim, sessionClaim), attribute.Bool(KeySessionSigninBlocked, true),
			attribute.Int64(KeySessionCredentialsRemoved, 1), attribute.Int64(KeySessionCredentialsRemaining, 1),
			attribute.Int64(KeySessionIssuedBefore, 1), attribute.String(KeyAssertedCauseName, "example")} {
			if got := Check(w, with(baseRecord(w), kv)); !has(got, v(string(kv.Key), ReasonNotForWriter)) {
				t.Errorf("%s: %s is not reported for the writer: %v", w, kv.Key, got)
			}
		}
	}
}

func compareViolation(a, b Violation) int {
	if a.Key != b.Key {
		if a.Key < b.Key {
			return -1
		}
		return 1
	}
	switch {
	case a.Reason < b.Reason:
		return -1
	case a.Reason > b.Reason:
		return 1
	}
	return 0
}

// The statement of the cause is the caller's, and never cause_ref: the key
// that sets the retention class and the join to the request is not written.
func TestV29_TheAssertedCauseIsNeverReadAsTheCause(t *testing.T) {
	ev := sessionEvent(ActionAuthnSessionEnd, OutcomeSuccess)
	ev.AssertedCause = CauseRef{Group: "g", Version: "v1", Resource: "rs", Namespace: "ns", Name: "n", UID: "u", Generation: 2}
	got := emitSession(t, ev)
	for k := range got {
		if len(k) >= len(causeRefPrefix) && k[:len(causeRefPrefix)] == causeRefPrefix {
			t.Errorf("%s written for an asserted cause", k)
		}
	}
	rec := kvs(got)
	if Holds(CondCaused, rec) {
		t.Error("the condition caused holds on an asserted cause")
	}
	for _, name := range []string{"api_group", "api_version", "resource", "namespace", "name", "uid", "generation"} {
		k, ok := LookupKey("krateo.audit.asserted.cause_ref." + name)
		if !ok || !k.Asserted || k.Identity {
			t.Errorf("asserted cause_ref.%s: %v asserted=%v identity=%v", name, ok, k.Asserted, k.Identity)
		}
	}
	// a controller's own cause_ref on the record of an end is not allowed
	if vs := Check(WriterRequest, with(kvs(got), attribute.String(KeyCauseName, "n"))); !has(vs, vio(KeyCauseName, ReasonNotForWriter)) {
		t.Errorf("cause_ref.name on a request record: %v", vs)
	}
}

// The three denial reasons of v0.29.0 and where each may be written.
func TestV29_DenialReasonsAreBoundToTheirActions(t *testing.T) {
	logins := []string{ActionAuthnLoginBasic, ActionAuthnLoginLDAP, ActionAuthnLoginOIDC, ActionAuthnLoginOAuth, ActionAuthnLoginServiceAccount}
	delegation := []string{ActionAuthnDelegate, ActionAuthnDelegateCredential}
	exchanges := []string{ActionTokenExchange, ActionGrantExchange}
	sessions := []string{ActionAuthnSessionEnd, ActionAuthnSessionUnblock}
	others := []string{"authn.username.check", ActionAuthnUsernameReserve, "authn.login", "authn.login.saml", ""}
	allowed := map[string][]string{
		DenialReasonSessionEndNotAllowed: sessions,
		DenialReasonSessionEnded:         slices.Concat(logins, []string{ActionAuthnStepupOIDC}, delegation, exchanges, []string{ActionAuthnLogout, "call", "call.dryRun", "export", "debug.shadowParity", "restaction", "restaction.dryRun", ActionAuthnUsernameMove}),
		DenialReasonAccountBlocked:       slices.Concat(logins, []string{ActionAuthnStepupOIDC}, delegation, []string{ActionAuthnUsernameMove}),
	}
	every := slices.Concat(logins, []string{ActionAuthnStepupOIDC}, delegation, exchanges, sessions, others, []string{ActionAuthnLogout, "call", "call.dryRun", "export", "debug.shadowParity", "restaction", "restaction.dryRun", ActionAuthnUsernameMove})
	for reason, ok := range allowed {
		got := ReasonActions(reason)
		slices.Sort(got)
		want := slices.Clone(ok)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("ReasonActions(%s) = %v, want %v", reason, got, want)
		}
		for _, a := range every {
			rec := with(pathRecord(), attribute.String(KeyOutcome, OutcomeDenied), attribute.String(KeyLegacyOutcome, OutcomeDenied),
				attribute.String(KeyDenialReason, reason))
			if a == "" {
				rec = without(rec, KeyAction)
			} else {
				rec = with(rec, attribute.String(KeyAction, a))
			}
			vs := Check(WriterRequest, without(rec, KeyHTTPStatusCode))
			off := has(vs, vio(KeyDenialReason, ReasonUnexpected))
			if off == slices.Contains(ok, a) {
				t.Errorf("%s on %q: unexpected = %v, want %v (%v)", reason, a, off, !slices.Contains(ok, a), vs)
			}
			if has(vs, vio(KeyDenialReason, ReasonBadEnum)) {
				t.Errorf("%s on %q: bad-enum", reason, a)
			}
		}
		if !slices.Contains(BoundReasons(), reason) || !slices.Contains(SessionReasons(), reason) {
			t.Errorf("%s is not among BoundReasons and SessionReasons", reason)
		}
	}
	// the eight of v0.26.0 are bound as before, and the old condition says the same on them
	for _, r := range SignInReasons() {
		if !slices.Contains(BoundReasons(), r) {
			t.Errorf("%s dropped from BoundReasons", r)
		}
		for _, a := range every {
			rec := kvs(map[string]attribute.Value{KeyDenialReason: attribute.StringValue(r), KeyAction: attribute.StringValue(a)})
			if got, was := Holds(CondBoundReasonOffAction, rec), Holds(CondSignInReasonOffAction, rec); got != was {
				t.Errorf("%s on %q: bound_reason_off_action %v, sign_in_reason_off_action %v", r, a, got, was)
			}
		}
	}
	// account_disabled and account_blocked are two things; neither is a caller-unknown reason
	for _, r := range SessionReasons() {
		if slices.Contains(CallerUnknownReasons(), r) {
			t.Errorf("%s says nobody was identified", r)
		}
	}
	// a refused call is written with its reason by Emit
	for _, c := range []struct{ action, reason string }{
		{ActionAuthnSessionEnd, DenialReasonSessionEndNotAllowed}, {ActionAuthnSessionUnblock, DenialReasonSessionEndNotAllowed},
		{ActionAuthnLoginBasic, DenialReasonAccountBlocked}, {ActionAuthnLoginOIDC, DenialReasonSessionEnded},
		{ActionTokenExchange, DenialReasonSessionEnded}, {ActionAuthnDelegate, DenialReasonAccountBlocked},
	} {
		ev := Event{UserName: "example-user", ActorClass: ClassHuman, Action: c.action, Verb: "post", HTTPMethod: "POST", Outcome: OutcomeDenied,
			DenialReason: c.reason, URLPath: "/x", RequestURI: "/x", SourceIPs: []string{"192.0.2.10"}}
		if slices.Contains(sessions, c.action) {
			ev.AffectedUser = "example-user2"
		}
		got, _ := emitSessionErr(t, ev)
		if got[KeyDenialReason].AsString() != c.reason {
			t.Errorf("%s: the reason was not written: %v", c.action, got[KeyDenialReason])
		}
		for _, v := range Check(WriterRequest, kvs(got)) {
			if v.Key == KeyDenialReason {
				t.Errorf("%s with %s: %v", c.action, c.reason, v)
			}
		}
	}
}

// endpoint_not_allowed is the controller writer's: the target host is not on the
// list of permitted endpoints, so nothing was sent.
func TestV29_EndpointNotAllowedIsTheControllersRefusal(t *testing.T) {
	ev := Event{Action: "rest.write", Verb: "post", HTTPMethod: "POST", Outcome: OutcomeDenied, DenialReason: DenialReasonEndpointNotAllowed,
		ServerAddress: "https://api.example.com/x", Cause: CauseRef{Group: "example.krateo.io", Version: "v1alpha1", Resource: "examples", Namespace: "example-ns", Name: "example", UID: "uid-1", Generation: 1}}
	e, rec := newEmitter(t, WithWriter(WriterController))
	e.Emit(spanCtx(t), ev)
	got := attrs(only(t, rec))
	if got[KeyDenialReason].AsString() != "endpoint_not_allowed" {
		t.Fatalf("the reason was not written: %v", got)
	}
	if v := Check(WriterController, kvs(got)); len(v) != 0 {
		t.Errorf("Check reports %v", v)
	}
	if _, ok := got[KeyErrorType]; ok {
		t.Error("a refusal of a rule of ours carries no error.type")
	}
	if v := Check(WriterRequest, with(baseRecord(WriterRequest), attribute.String(KeyOutcome, OutcomeDenied), attribute.String(KeyLegacyOutcome, OutcomeDenied), attribute.String(KeyDenialReason, "endpoint_not_allowed"))); !has(v, vio(KeyDenialReason, ReasonBadEnum)) {
		t.Errorf("endpoint_not_allowed on the request writer: %v", v)
	}
	if v := Check(WriterController, with(kvs(got), attribute.String(KeyOutcome, OutcomeFailure), attribute.String(KeyLegacyOutcome, OutcomeFailure))); !has(v, vio(KeyDenialReason, ReasonUnexpected)) {
		t.Errorf("a reason on a failure: %v", v)
	}
}

// Every field of Event stands in the table that says which keys it is written
// as, and every key it names is a key of the schema.
func TestV29_EveryEventFieldIsInTheKeyTable(t *testing.T) {
	paths := eventFieldPaths()
	for _, p := range paths {
		if _, ok := eventFieldKeys[p]; !ok {
			t.Errorf("Event.%s is not in eventFieldKeys: say which keys it is written as, or none and why", p)
		}
	}
	for p, keys := range eventFieldKeys {
		if !slices.Contains(paths, p) {
			t.Errorf("eventFieldKeys names Event.%s, which does not exist", p)
		}
		for _, k := range keys {
			if _, ok := LookupKey(k); !ok {
				t.Errorf("Event.%s -> %s, which is not a key of the schema", p, k)
			}
		}
	}
}

func TestV29_KeysAskedFor(t *testing.T) {
	if got := KeysAskedFor(Event{}); len(got) != 0 {
		t.Errorf("the zero Event asks for %v", got)
	}
	ev := Event{Message: "m", Time: time.Now(), ErrorType: ErrorTypeTransport, ReservedForClaim: reservedClaim,
		SessionSigninBlocked: ptrBool(false), SessionCredentialsRemoved: ptrInt(0),
		AssertedCause: CauseRef{UID: "u"}, Repeated: &Repeated{Count: 1}, Preview: PreviewFalse}
	want := []string{KeyAssertedCauseUID, KeyErrorType, KeyPreview, KeyRepeatedCount, KeyReservedForClaim, KeySessionCredentialsRemoved, KeySessionSigninBlocked}
	slices.Sort(want)
	if got := KeysAskedFor(ev); !reflect.DeepEqual(got, want) {
		t.Errorf("KeysAskedFor = %v, want %v", got, want)
	}
	// no_change asks for no status code and no object uid: Emit leaves both out beside it, as documented
	nc := Event{Action: ActionAuthnSessionUnblock, Outcome: OutcomeSuccess, NoChange: true, StatusCode: 200, ObjectUID: "u"}
	if got := KeysAskedFor(nc); slices.Contains(got, KeyHTTPStatusCode) || slices.Contains(got, KeyObjectUID) || !slices.Contains(got, KeyNoChange) {
		t.Errorf("an unblock with no change asks for %v", got)
	}
	nc.Outcome = OutcomeFailure // no change is for a success only: it is left out, and the status code is not
	if got := KeysAskedFor(nc); !slices.Contains(got, KeyHTTPStatusCode) {
		t.Errorf("a failure asks for %v", got)
	}
	// a pointer to false or to 0 asks for its key: both are written
	if got := KeysAskedFor(Event{SessionSigninBlocked: ptrBool(false)}); !slices.Equal(got, []string{KeySessionSigninBlocked}) {
		t.Errorf("a *bool false asks for %v", got)
	}
}

// The person's name is required only with outcome success (v0.29.0): a denied
// or failed record without it conforms and carries no mark; a success without
// it is reported; a denied record with it conforms.
func TestV29_PersonNameRequiredOnlyOnSuccess(t *testing.T) {
	for _, action := range SessionActions() {
		for _, c := range []struct {
			outcome string
			named   bool
			report  bool
		}{
			{OutcomeDenied, false, false}, {OutcomeFailure, false, false}, {OutcomeDenied, true, false},
			{OutcomeFailure, true, false}, {OutcomeSuccess, true, false}, {OutcomeSuccess, false, true},
		} {
			ev := sessionEvent(action, c.outcome)
			if c.outcome == OutcomeDenied {
				ev.DenialReason = DenialReasonSessionEndNotAllowed
			}
			if !c.named {
				ev.AffectedUser = ""
			}
			got, _ := emitSessionErr(t, ev)
			_, marked := got[KeyIncomplete]
			var bad []Violation
			for _, v := range Check(WriterRequest, kvs(got)) {
				if v.Key == KeyAffectedUser {
					bad = append(bad, v)
				}
			}
			if c.report != (len(bad) > 0) {
				t.Errorf("%s %s named=%v: violations on the name %v, want reported=%v", action, c.outcome, c.named, bad, c.report)
			}
			if !c.report && marked {
				t.Errorf("%s %s named=%v: the record is marked incomplete (%v)", action, c.outcome, c.named, got[KeyIncomplete])
			}
		}
	}
}

// Credentials older than the claim hold none: an end that removed them has no
// claim to write. The gap is named, never filled and never silent (authn#260).
func TestV29_AnEndWithoutAClaimIsMarked(t *testing.T) {
	end := func(mod func(*Event)) Event {
		ev := sessionEvent(ActionAuthnSessionEnd, OutcomeSuccess)
		mod(&ev)
		return ev
	}
	for _, c := range []struct {
		name   string
		ev     Event
		marked bool
	}{
		{"removed two, no claim", end(func(e *Event) { e.AffectedUserClaim = "" }), true},
		{"removed one, no claim", end(func(e *Event) { e.AffectedUserClaim, e.SessionCredentialsRemoved = "", ptrInt(1) }), true},
		{"removed two, a malformed claim", end(func(e *Event) { e.AffectedUserClaim = "example-user" }), true},
		{"removed two, a claim of two elements", end(func(e *Event) { e.AffectedUserClaim = `["oidc","https://idp.example.com"]` }), true},
		{"removed two, with the claim", end(func(*Event) {}), false},
		{"a repeat that removed none, no claim", end(func(e *Event) { e.AffectedUserClaim, e.SessionCredentialsRemoved = "", ptrInt(0) }), false},
		{"a partial removal, no claim (optional there)", func() Event {
			ev := sessionEvent(ActionAuthnSessionEnd, OutcomeFailure)
			ev.SessionCredentialsRemoved, ev.SessionCredentialsRemaining = ptrInt(1), ptrInt(1)
			return ev
		}(), false},
		{"an unblock, no claim (optional there)", sessionEvent(ActionAuthnSessionUnblock, OutcomeSuccess), false},
	} {
		got := emitSession(t, c.ev)
		var want []Violation
		if c.marked {
			want = []Violation{{Key: KeyAffectedUserClaim, Reason: ReasonIncomplete}}
			if _, ok := got[KeyAffectedUserClaim]; ok {
				t.Errorf("%s: a claim was written", c.name)
			}
		}
		if m := got[KeyIncomplete].AsString(); (m == MarkerAffectedUserClaim) != c.marked || (!c.marked && m != "") {
			t.Errorf("%s: %s = %q, marked want %v", c.name, KeyIncomplete, m, c.marked)
		}
		if v := Check(WriterRequest, kvs(got)); !slices.Equal(v, want) {
			t.Errorf("%s: Check = %v, want %v", c.name, v, want)
		}
	}

	// A record that lacks the claim and does not say so is missing it.
	silent := emitSession(t, end(func(e *Event) { e.AffectedUserClaim = "" }))
	delete(silent, KeyIncomplete)
	if v := Check(WriterRequest, kvs(silent)); !slices.Equal(v, []Violation{{Key: KeyAffectedUserClaim, Reason: ReasonMissing}}) {
		t.Errorf("no claim and no mark: Check = %v", v)
	}
	// A mark beside a claim contradicts it.
	both := emitSession(t, end(func(*Event) {}))
	both[KeyIncomplete] = attribute.StringValue(MarkerAffectedUserClaim)
	if v := Check(WriterRequest, kvs(both)); !slices.Contains(v, Violation{Key: KeyAffectedUserClaim, Reason: ReasonMarkedButPresent}) {
		t.Errorf("a claim and the mark: Check = %v", v)
	}
	if MarkerAllowed(MarkerAffectedUserClaim, WriterController) || !MarkerAllowed(MarkerAffectedUserClaim, WriterRequest) {
		t.Error("the marker is the request writer's only")
	}
}
