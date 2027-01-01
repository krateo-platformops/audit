package audit

import (
	"slices"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/otel/attribute"
)

// ---------------------------------------------------------------------------
// v0.38.0: authn can retire a username (authn.username.retire): only the name is
// kept, and nobody gets it.

// retireEvent names the Person as its target, so it has no URLPath: a record of
// the request writer has exactly one target.
func retireEvent(outcome string) Event {
	ev := Event{
		UserName: "system:serviceaccount:example-ns:example-service", ActorClass: ClassService,
		Action: ActionAuthnUsernameRetire, Verb: "update", HTTPMethod: "POST", Outcome: outcome,
		Group: "person.authn.krateo.io", Version: "v1alpha1", Resource: "people", ObjectName: "example-user", Preview: PreviewFalse,
		AffectedUser: "example-user", AffectedUserClaim: sessionClaim,
		AssertedCause: CauseRef{Group: "example.org", Version: "v1", Resource: "examples", Name: "example-request", UID: "00000000-0000-4000-8000-0000000000c1"},
		RequestURI:    "/usernames/retire", SourceIPs: []string{"192.0.2.10"},
	}
	switch outcome {
	case OutcomeSuccess:
		ev.StatusCode, ev.ObjectUID, ev.SessionCredentialsRemoved = 200, "00000000-0000-4000-8000-0000000000a1", ptrInt(2)
	case OutcomeFailure:
		ev.StatusCode = 503
	}
	return ev
}

func retireRefused(reason string) Event {
	ev := retireEvent(OutcomeDenied)
	ev.DenialReason = reason
	return ev
}

func TestV38Retire_TheRecordsConform(t *testing.T) {
	mod := func(ev Event, f func(*Event)) Event { f(&ev); return ev }
	cause := []string{KeyAssertedCauseAPIGroup, KeyAssertedCauseAPIVersion, KeyAssertedCauseResource, KeyAssertedCauseName, KeyAssertedCauseUID}
	short := append([]string{KeyAffectedUser}, cause...) // what every record says
	full := append(slices.Clone(short), KeyAffectedUserClaim)
	watched := append(slices.Clone(full), KeyAffectedUserNoClaim, KeySessionCredentialsRemoved, KeySessionCredentialsRemaining, KeyNoChange, KeySessionSigninBlocked, KeySessionIssuedBefore,
		KeyMovedToClaim, KeyMoveReason, KeyAssertedReference, KeyReservedForClaim)
	for _, c := range []struct {
		name string
		ev   Event
		want []string // the keys of watched that must be there; the others must not
	}{
		{"retired", retireEvent(OutcomeSuccess), append(slices.Clone(full), KeySessionCredentialsRemoved)},
		{"retired, there was no Secret", mod(retireEvent(OutcomeSuccess), func(e *Event) { e.SessionCredentialsRemoved = ptrInt(0) }), append(slices.Clone(full), KeySessionCredentialsRemoved)},
		{"retired, no cause given", mod(retireEvent(OutcomeSuccess), func(e *Event) { e.AssertedCause = CauseRef{} }),
			[]string{KeyAffectedUser, KeyAffectedUserClaim, KeySessionCredentialsRemoved}},
		{"retired, no account is known", mod(retireEvent(OutcomeSuccess), func(e *Event) {
			e.AffectedUserClaim, e.AffectedUserNoClaim, e.SessionCredentialsRemoved = "", true, ptrInt(0)
		}),
			append(slices.Clone(short), KeyAffectedUserNoClaim, KeySessionCredentialsRemoved)},
		{"retired, an account and none known: the account wins", mod(retireEvent(OutcomeSuccess), func(e *Event) { e.AffectedUserNoClaim, e.SessionCredentialsRemoved = true, ptrInt(0) }),
			append(slices.Clone(full), KeySessionCredentialsRemoved)},
		{"already retired: none known is left out too", mod(retireEvent(OutcomeSuccess), func(e *Event) {
			e.NoChange, e.AffectedUserClaim, e.AffectedUserNoClaim, e.SessionCredentialsRemoved = true, "", true, ptrInt(0)
		}), append(slices.Clone(short), KeySessionCredentialsRemoved, KeyNoChange)},
		{"refused, nobody is known, so nobody is blocked", mod(retireRefused(DenialReasonRetireNotBlocked), func(e *Event) { e.AffectedUserClaim, e.AffectedUserNoClaim = "", true }), short},
		{"refused, something issued may still be valid, no account known", mod(retireRefused(DenialReasonRetireNotEnded), func(e *Event) { e.AffectedUserClaim = "" }), short},
		{"refused, a stored sign-in does not say whose it is", retireRefused(DenialReasonRetireIdentityUnknown), short},
		{"failed with a 409, a setting is missing", mod(retireEvent(OutcomeFailure), func(e *Event) { e.StatusCode, e.AffectedUserClaim = 409, "" }), short},
		{"already retired: the account that was named is left out", mod(retireEvent(OutcomeSuccess), func(e *Event) { e.NoChange, e.SessionCredentialsRemoved = true, ptrInt(0) }),
			append(slices.Clone(short), KeySessionCredentialsRemoved, KeyNoChange)},
		{"a read failed, nothing known", mod(retireEvent(OutcomeFailure), func(e *Event) { e.AffectedUserClaim = "" }), short},
		{"the write of the Person failed", retireEvent(OutcomeFailure), full},
		{"done in part: a Secret is still there", mod(retireEvent(OutcomeFailure), func(e *Event) { e.SessionCredentialsRemoved, e.SessionCredentialsRemaining = ptrInt(1), ptrInt(1) }),
			append(slices.Clone(full), KeySessionCredentialsRemoved, KeySessionCredentialsRemaining)},
		{"done in part, how many are left is not known", mod(retireEvent(OutcomeFailure), func(e *Event) { e.SessionCredentialsRemoved = ptrInt(0) }),
			append(slices.Clone(full), KeySessionCredentialsRemoved)},
		{"refused, the right is missing", retireRefused(DenialReasonRetireNotAllowed), short},
		{"refused, not a person's name", retireRefused(DenialReasonRetireNotAPerson), short},
		{"refused, not blocked", retireRefused(DenialReasonRetireNotBlocked), full},
		{"refused, something issued may still be valid", retireRefused(DenialReasonRetireNotEnded), full},
		{"refused, another account holds the name", retireRefused(DenialReasonRetireClaimantMismatch), full},
		{"refused, another account holds the name, not said which", mod(retireRefused(DenialReasonRetireClaimantMismatch), func(e *Event) { e.AffectedUserClaim = "" }), short},
		{"refused, the request cannot be read", mod(retireRefused(DenialReasonInvalidRequest), func(e *Event) { e.AffectedUser, e.ObjectName = "", "" }), cause},
		{"refused with no reason", retireRefused(""), short},
		{"refused, counts and no change are left out", mod(retireRefused(DenialReasonRetireNotBlocked), func(e *Event) {
			e.NoChange, e.SessionCredentialsRemoved, e.SessionCredentialsRemaining = true, ptrInt(1), ptrInt(1)
		}), full},
		{"no change beside a credential that was removed: it is no repeat", mod(retireEvent(OutcomeSuccess), func(e *Event) { e.NoChange = true }), append(slices.Clone(full), KeySessionCredentialsRemoved)},
		{"keys of other actions are left out", mod(retireEvent(OutcomeSuccess), func(e *Event) {
			e.SessionSigninBlocked, e.SessionIssuedBefore, e.SessionCredentialsRemaining = ptrBool(true), time.Unix(1700000000, 0), ptrInt(1)
			e.MovedToClaim, e.MoveReason, e.AssertedReference, e.ReservedForClaim = movedToClaim, MoveReasonOther, "INC-1234", sessionClaim
		}), append(slices.Clone(full), KeySessionCredentialsRemoved)},
	} {
		got := emitSession(t, c.ev)
		for _, k := range watched {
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
		if v := got[KeyObjectResource].AsString(); v != "people" {
			t.Errorf("%s: the object is %q", c.name, v)
		}
		for k := range got {
			if strings.HasPrefix(k, causeRefPrefix) {
				t.Errorf("%s: the caller's statement was written as %s", c.name, k)
			}
		}
	}
}

// An account that authn has not read is nowhere on the record, whatever the
// writer sets: on a repeat, on a refusal before the read, and with an outcome or
// a reason off its list.
func TestV38Retire_AnAccountNobodyReadIsNotWritten(t *testing.T) {
	const named = "00000000-0000-4000-8000-0000000000ff"
	mod := func(ev Event, f func(*Event)) Event { f(&ev); return ev }
	evs := map[string]Event{
		"already retired":          mod(retireEvent(OutcomeSuccess), func(e *Event) { e.NoChange, e.SessionCredentialsRemoved = true, ptrInt(0) }),
		"an unknown outcome":       mod(retireEvent(OutcomeUnknown), func(e *Event) { e.SessionCredentialsRemoved, e.SessionCredentialsRemaining = ptrInt(1), ptrInt(1) }),
		"no outcome":               retireEvent(""),
		"an outcome off the list":  mod(retireEvent("Denied"), func(e *Event) { e.DenialReason = DenialReasonRetireNotBlocked }),
		"a reason off the list":    retireRefused("no_such_reason"),
		"no reason":                retireRefused(""),
		"another action's reason":  retireRefused(DenialReasonMoveFromMismatch),
		"the right is missing":     retireRefused(DenialReasonRetireNotAllowed),
		"not a person's name":      retireRefused(DenialReasonRetireNotAPerson),
		"the request is not valid": retireRefused(DenialReasonInvalidRequest),
		"no mapping":               retireRefused(DenialReasonNoMapping),
		"whose it is is not known": retireRefused(DenialReasonRetireIdentityUnknown),
	}
	for name, ev := range evs {
		ev.AffectedUserClaim = `["oidc","https://idp.example.org/realms/example","` + named + `"]`
		ev.IdentityClaim = ev.AffectedUserClaim
		e, rec := newEmitter(t, WithWriter(WriterRequest))
		e.Emit(spanCtx(t), ev)
		r := only(t, rec)
		for k, v := range attrs(r) {
			if strings.Contains(v.Emit(), named) || strings.Contains(v.Emit(), "idp.example.org") {
				t.Errorf("%s: %s holds the account that was named", name, k)
			}
		}
		if b := r.Body().String(); strings.Contains(b, named) {
			t.Errorf("%s: the body holds the account that was named", name)
		}
		if _, there := attrs(r)[KeySessionCredentialsRemoved]; there != (name == "already retired") {
			t.Errorf("%s: a count on the record = %v", name, there)
		}
		if _, there := attrs(r)[KeySessionCredentialsRemaining]; there {
			t.Errorf("%s: what is left is on the record", name)
		}
		if m := incompleteMarkers(kvs(attrs(r))); slices.Contains(m, MarkerAffectedUserClaim) {
			t.Errorf("%s: marked %v", name, m)
		}
		written := with(kvs(attrs(r)), attribute.String(KeyAffectedUserClaim, sessionClaim))
		if got := Check(WriterRequest, written); !has(got, un(KeyAffectedUserClaim)) {
			t.Errorf("%s, with an account: Check = %v", name, got)
		}
	}
	// the control: where authn has read the account it is written
	for _, ev := range []Event{retireEvent(OutcomeSuccess), retireEvent(OutcomeFailure), retireRefused(DenialReasonRetireClaimantMismatch)} {
		if got := emitSession(t, ev)[KeyAffectedUserClaim].AsString(); got != sessionClaim {
			t.Errorf("%s %s: the account is %q", ev.Outcome, ev.DenialReason, got)
		}
		// the account of a sign-in is another key, which a retirement never has
		ev.IdentityClaim = sessionClaim
		rec := emitSession(t, ev)
		if _, there := rec[KeyIdentityClaim]; there {
			t.Errorf("%s %s: %s is on the record", ev.Outcome, ev.DenialReason, KeyIdentityClaim)
		}
		if got := Check(WriterRequest, with(kvs(rec), attribute.String(KeyIdentityClaim, sessionClaim))); !slicesEqualViolations(got, []Violation{un(KeyIdentityClaim)}) {
			t.Errorf("%s %s with %s: Check = %v", ev.Outcome, ev.DenialReason, KeyIdentityClaim, got)
		}
	}
	// the control: a sign-in has it
	if got := Check(WriterRequest, with(baseRecord(WriterRequest), attribute.String(KeyAction, ActionAuthnLoginOIDC), attribute.String(KeyIdentityClaim, sessionClaim))); has(got, un(KeyIdentityClaim)) {
		t.Errorf("a sign-in with %s: %v", KeyIdentityClaim, got)
	}
}

// A forgotten account is never silent, also when the writer says "no change"
// beside a credential it removed.
func TestV38Retire_NoChangeBesideARemovedCredential(t *testing.T) {
	ev := retireEvent(OutcomeSuccess) // it removed two
	ev.NoChange, ev.AffectedUserClaim = true, ""
	got := emitSession(t, ev)
	if _, there := got[KeyNoChange]; there {
		t.Error("no change is on the record of a retirement that removed a credential")
	}
	if v := Check(WriterRequest, kvs(got)); !slicesEqualViolations(v, []Violation{vio(KeyAffectedUserClaim, ReasonIncomplete)}) {
		t.Errorf("the account was forgotten: Check = %v", v)
	}
	repeat := retireEvent(OutcomeSuccess)
	repeat.NoChange, repeat.SessionCredentialsRemoved = true, ptrInt(0)
	rec := kvs(emitSession(t, repeat))
	if v := Check(WriterRequest, rec); len(v) != 0 {
		t.Errorf("a repeat: Check = %v", v)
	}
	if v := Check(WriterRequest, with(rec, attribute.Int64(KeySessionCredentialsRemoved, 1))); !slicesEqualViolations(v, []Violation{un(KeyNoChange)}) {
		t.Errorf("no change beside a removed credential: Check = %v", v)
	}
	// a logout that removed a credential is judged as before
	if !Holds(CondNoChangeAllowed, rec) || !Holds(CondNoChangeAllowed, []attribute.KeyValue{attribute.String(KeyAction, ActionAuthnLogout), attribute.String(KeyOutcome, OutcomeSuccess), attribute.Int64(KeySessionCredentialsRemoved, 1)}) {
		t.Error("no_change_allowed changed for a repeat or for another action")
	}
}

func TestV38Retire_WhatASuccessNeeds(t *testing.T) {
	ok := kvs(emitSession(t, retireEvent(OutcomeSuccess)))
	for _, k := range []string{KeyAffectedUser, KeyAffectedUserClaim, KeySessionCredentialsRemoved} {
		if got := Check(WriterRequest, without(ok, k)); !slicesEqualViolations(got, []Violation{vio(k, ReasonMissing)}) {
			t.Errorf("a success without %s: %v", k, got)
		}
		for _, ev := range []Event{retireEvent(OutcomeFailure), retireRefused(DenialReasonRetireNotBlocked)} {
			if got := Check(WriterRequest, without(kvs(emitSession(t, ev)), k)); len(got) != 0 {
				t.Errorf("%s without %s: %v", ev.Outcome, k, got)
			}
		}
	}
	// already retired: the name and the count, and no account
	repeat := retireEvent(OutcomeSuccess)
	repeat.NoChange, repeat.SessionCredentialsRemoved = true, ptrInt(0)
	rec := emitSession(t, repeat)
	for _, k := range []string{KeyHTTPStatusCode, KeyObjectUID} {
		if _, there := rec[k]; there {
			t.Errorf("already retired: %s is on the record", k)
		}
	}
	for _, k := range []string{KeyAffectedUser, KeySessionCredentialsRemoved} {
		if got := Check(WriterRequest, without(kvs(rec), k)); !slicesEqualViolations(got, []Violation{vio(k, ReasonMissing)}) {
			t.Errorf("already retired, without %s: %v", k, got)
		}
	}
	// authn held no account, or a malformed one: Emit marks it, and the mark is the answer
	for _, claim := range []string{"", "example-user"} {
		ev := retireEvent(OutcomeSuccess)
		ev.AffectedUserClaim = claim
		got := emitSession(t, ev)
		if m := got[KeyIncomplete].AsString(); m != MarkerAffectedUserClaim {
			t.Errorf("account %q: marked %q", claim, m)
		}
		if v := Check(WriterRequest, kvs(got)); !slicesEqualViolations(v, []Violation{vio(KeyAffectedUserClaim, ReasonIncomplete)}) {
			t.Errorf("account %q, marked: %v", claim, v)
		}
	}
	// a name that is no printable text is not written
	ev := retireEvent(OutcomeFailure)
	ev.AffectedUser = "example\nuser"
	if _, there := emitSession(t, ev)[KeyAffectedUser]; there {
		t.Error("a name that is no printable text was written")
	}
}

// Keys where they may not be: Check reports each.
func TestV38Retire_WrongPlace(t *testing.T) {
	ok := kvs(emitSession(t, retireEvent(OutcomeSuccess)))
	for _, kv := range []attribute.KeyValue{attribute.Bool(KeySessionSigninBlocked, true), attribute.Int64(KeySessionIssuedBefore, 1700000000000000000),
		attribute.Int64(KeySessionCredentialsRemaining, 1), attribute.String(KeyMovedToClaim, movedToClaim), attribute.String(KeyMoveReason, MoveReasonOther),
		attribute.String(KeyAssertedReference, "INC-1234"), attribute.String(KeyReservedForClaim, sessionClaim)} {
		if got := Check(WriterRequest, with(ok, kv)); !has(got, un(string(kv.Key))) {
			t.Errorf("%s on a retirement: %v", kv.Key, got)
		}
	}
	denied := kvs(emitSession(t, retireRefused(DenialReasonRetireNotBlocked)))
	for _, kv := range []attribute.KeyValue{attribute.Int64(KeySessionCredentialsRemoved, 1), attribute.Int64(KeySessionCredentialsRemaining, 1), attribute.Bool(KeyNoChange, true)} {
		if got := Check(WriterRequest, with(denied, kv)); !has(got, un(string(kv.Key))) {
			t.Errorf("%s on a refusal: %v", kv.Key, got)
		}
	}
	failed := kvs(emitSession(t, retireEvent(OutcomeFailure)))
	if got := Check(WriterRequest, with(failed, attribute.Bool(KeyNoChange, true))); !has(got, un(KeyNoChange)) {
		t.Errorf("no change on a failure: %v", got)
	}
	// the caller's statement of the cause stays off every other action
	for _, a := range []string{"call", ActionAuthnUsernameReserve, ActionAuthnUsernameMove, ActionAuthnLogout} {
		rec := with(baseRecord(WriterRequest), attribute.String(KeyAction, a), attribute.String(KeyAssertedCauseName, "example"))
		if got := Check(WriterRequest, rec); !has(got, un(KeyAssertedCauseName)) {
			t.Errorf("a cause on %s: %v", a, got)
		}
	}
	for _, w := range []Writer{WriterRequest, WriterGateway, WriterAction, WriterController, WriterPAM, WriterIdentityProvider} {
		e, rec := newEmitter(t, WithWriter(w))
		e.Emit(spanCtx(t), withTimeFor(w, retireEvent(OutcomeSuccess)))
		got := attrs(only(t, rec))
		for _, k := range []string{KeyAffectedUserClaim, KeySessionCredentialsRemoved, KeyAssertedCauseName} {
			if _, there := got[k]; there != (w == WriterRequest) { // the request writer is the control
				t.Errorf("the %s writer: %s written = %v", w, k, there)
			}
		}
	}
}

func TestV38Retire_ItsDenialReasonsAreItsOwn(t *testing.T) {
	want := []string{"retire_not_allowed", "retire_not_a_person", "retire_not_blocked", "retire_not_ended", "retire_claimant_mismatch", "retire_identity_unknown"}
	if got := UsernameRetireReasons(); !slices.Equal(got, want) {
		t.Fatalf("UsernameRetireReasons() = %v", got)
	}
	UsernameRetireReasons()[0] = "x"
	if UsernameRetireReasons()[0] == "x" {
		t.Error("a caller can change UsernameRetireReasons")
	}
	for _, r := range want {
		if got := Check(WriterRequest, kvs(emitSession(t, retireRefused(r)))); len(got) != 0 {
			t.Errorf("a retirement refused with %s: %v", r, got)
		}
		if !slices.Contains(BoundReasons(), r) || !slices.Equal(ReasonActions(r), []string{ActionAuthnUsernameRetire}) {
			t.Errorf("%s: bound %v, on %v", r, slices.Contains(BoundReasons(), r), ReasonActions(r))
		}
		for _, a := range []string{"call", ActionAuthnUsernameReserve, ActionAuthnUsernameMove, ActionAuthnSessionEnd, ActionAuthnLogout} {
			rec := with(deniedRecord(baseRecord(WriterRequest)), attribute.String(KeyAction, a), attribute.String(KeyDenialReason, r))
			if got := Check(WriterRequest, rec); !has(got, un(KeyDenialReason)) {
				t.Errorf("%s refused with %s: %v", a, r, got)
			}
		}
	}
	for _, r := range []string{DenialReasonSessionEndNotAllowed, DenialReasonSessionEnded, DenialReasonAccountBlocked, DenialReasonMoveNotAllowed} {
		if got := Check(WriterRequest, kvs(emitSession(t, retireRefused(r)))); !has(got, un(KeyDenialReason)) {
			t.Errorf("a retirement refused with another action's %s: %v", r, got)
		}
	}
	if !slices.Contains(NoChangeActions(), ActionAuthnUsernameRetire) {
		t.Error("authn.username.retire is not one of NoChangeActions")
	}
	if slices.Contains(SessionActions(), ActionAuthnUsernameRetire) || slices.Contains(CallerOptionalActions(), ActionAuthnUsernameRetire) {
		t.Error("authn.username.retire is one of SessionActions or CallerOptionalActions")
	}
}

// A username that was retired now has exactly one of the account, the statement
// that none is known, and the mark: an account that was forgotten is never silent.
func TestV38Retire_NoAccountKnown(t *testing.T) {
	event := func(f func(*Event)) Event {
		ev := retireEvent(OutcomeSuccess)
		ev.AffectedUserClaim, ev.AffectedUserNoClaim, ev.SessionCredentialsRemoved = "", true, ptrInt(0)
		f(&ev)
		return ev
	}
	stated := emitSession(t, event(func(*Event) {}))
	if v, ok := stated[KeyAffectedUserNoClaim]; !ok || v.Type() != attribute.BOOL || !v.AsBool() {
		t.Errorf("none known is %v (there: %v)", v, ok)
	}
	// forgotten, or with a credential removed: the gap is marked
	for name, ev := range map[string]Event{
		"nothing said":            event(func(e *Event) { e.AffectedUserNoClaim = false }),
		"a credential removed":    event(func(e *Event) { e.SessionCredentialsRemoved = ptrInt(1) }),
		"an account that is none": event(func(e *Event) { e.AffectedUserClaim = "example-user" }),
	} {
		got := kvs(emitSession(t, ev))
		if _, ok := valOf(got, KeyAffectedUserNoClaim); ok {
			t.Errorf("%s: the record says that none is known", name)
		}
		if v := Check(WriterRequest, got); !slicesEqualViolations(v, []Violation{vio(KeyAffectedUserClaim, ReasonIncomplete)}) {
			t.Errorf("%s: Check = %v", name, v)
		}
	}
	none, mark, account := attribute.Bool(KeyAffectedUserNoClaim, true), attribute.String(KeyIncomplete, MarkerAffectedUserClaim), attribute.String(KeyAffectedUserClaim, sessionClaim)
	bare := without(kvs(stated), KeyAffectedUserNoClaim)
	for _, c := range []struct {
		name string
		rec  []attribute.KeyValue
		want []Violation
	}{
		{"none of the three", bare, []Violation{vio(KeyAffectedUserClaim, ReasonMissing)}},
		{"none known", with(bare, none), nil},
		{"the account", with(bare, account), nil},
		{"the mark", with(bare, mark), []Violation{vio(KeyAffectedUserClaim, ReasonIncomplete)}},
		{"the account and none known", with(bare, account, none), []Violation{un(KeyAffectedUserNoClaim)}},
		{"none known, false", with(bare, attribute.Bool(KeyAffectedUserNoClaim, false)), []Violation{vio(KeyAffectedUserNoClaim, ReasonBadEnum)}},
		{"none known, a credential removed", with(bare, none, attribute.Int64(KeySessionCredentialsRemoved, 1)), []Violation{un(KeyAffectedUserNoClaim)}},
	} {
		if got := Check(WriterRequest, c.rec); !slicesEqualViolations(got, c.want) {
			t.Errorf("%s: Check = %v, want %v", c.name, got, c.want)
		}
	}
	if got := Check(WriterRequest, with(bare, none, mark)); !has(got, un(KeyAffectedUserNoClaim)) {
		t.Errorf("none known and the mark: %v", got)
	}
	// nowhere else
	for name, rec := range map[string][]attribute.KeyValue{
		"a call": baseRecord(WriterRequest), "a failure": kvs(emitSession(t, retireEvent(OutcomeFailure))),
		"a refusal": kvs(emitSession(t, retireRefused(DenialReasonRetireNotBlocked))), "a move": kvs(emitSession(t, moveEvent(OutcomeSuccess))),
		"the end of a sign-in": kvs(emitSession(t, sessionEvent(ActionAuthnSessionEnd, OutcomeSuccess))),
	} {
		if got := Check(WriterRequest, with(rec, none)); !has(got, un(KeyAffectedUserNoClaim)) {
			t.Errorf("none known on %s: %v", name, got)
		}
	}
	for _, w := range []Writer{WriterRequest, WriterGateway, WriterAction, WriterController, WriterPAM, WriterIdentityProvider} {
		e, rec := newEmitter(t, WithWriter(w))
		e.Emit(spanCtx(t), withTimeFor(w, event(func(*Event) {})))
		if _, there := attrs(only(t, rec))[KeyAffectedUserNoClaim]; there != (w == WriterRequest) {
			t.Errorf("the %s writer: written = %v", w, there)
		}
		if w != WriterRequest {
			if got := Check(w, with(baseRecord(w), none)); !has(got, vio(KeyAffectedUserNoClaim, ReasonNotForWriter)) {
				t.Errorf("the %s writer: Check = %v", w, got)
			}
		}
	}
}

// A failure may carry any status code, a 409 for a setting that is missing too,
// and never a denial reason.
func TestV38Retire_AFailureWithA409(t *testing.T) {
	ev := retireEvent(OutcomeFailure)
	ev.StatusCode, ev.AffectedUserClaim = 409, ""
	got := emitSession(t, ev)
	if got[KeyHTTPStatusCode].AsInt64() != 409 {
		t.Errorf("the status code is %v", got[KeyHTTPStatusCode])
	}
	if v := Check(WriterRequest, kvs(got)); len(v) != 0 {
		t.Errorf("Check = %v", v)
	}
	if v := Check(WriterRequest, with(kvs(got), attribute.String(KeyDenialReason, DenialReasonRetireNotAllowed))); !has(v, un(KeyDenialReason)) {
		t.Errorf("with a denial reason: %v", v)
	}
}
