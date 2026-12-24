package audit

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/otel/attribute"
)

// v0.32.0: krateo.audit.time_source, where the time of a step of a grant's
// life comes from.

func grantEvent(action, source string, t time.Time) Event {
	return Event{UserName: "system:serviceaccount:example:example-controller", ActorClass: ClassController,
		Action: action, Verb: "update", Outcome: OutcomeSuccess, TimeSource: source, Time: t}
}

func TestTimeSource_Values(t *testing.T) {
	k, ok := LookupKey(KeyTimeSource)
	if !ok || !slices.Equal(k.Values, []string{TimeSourceStored, TimeSourceObserved, TimeSourceUnknown}) {
		t.Errorf("time_source: %+v", k)
	}
	for c, v := range map[string]string{TimeSourceStored: "stored", TimeSourceObserved: "observed", TimeSourceUnknown: "unknown"} {
		if c != v {
			t.Errorf("constant %q, want %q", c, v)
		}
	}
}

func TestTimeSource_CheckOnTheController(t *testing.T) {
	base := with(baseRecord(WriterController), attribute.String(KeyAction, "grant.approve"))
	for _, v := range []string{TimeSourceStored, TimeSourceObserved, TimeSourceUnknown} {
		if got := Check(WriterController, with(base, attribute.String(KeyTimeSource, v))); has(got, miss(KeyTimeSource)) || has(got, Violation{Key: KeyTimeSource, Reason: ReasonBadEnum}) {
			t.Errorf("%s: %v", v, got)
		}
	}
	// required on every grant step
	for _, a := range GrantStepActions {
		rec := with(baseRecord(WriterController), attribute.String(KeyAction, a))
		if got := Check(WriterController, rec); !has(got, miss(KeyTimeSource)) {
			t.Errorf("%s without a source: %v", a, got)
		}
		if got := Check(WriterController, with(rec, attribute.String(KeyTimeSource, TimeSourceStored))); has(got, miss(KeyTimeSource)) {
			t.Errorf("%s with a source: %v", a, got)
		}
	}
	// optional on another action
	other := with(baseRecord(WriterController), attribute.String(KeyAction, "access.mark.set"))
	if got := Check(WriterController, other); has(got, miss(KeyTimeSource)) {
		t.Errorf("another action without a source: %v", got)
	}
	if got := Check(WriterController, with(other, attribute.String(KeyTimeSource, TimeSourceObserved))); has(got, un(KeyTimeSource)) {
		t.Errorf("another action with a source: %v", got)
	}
	// a value outside the set
	if got := Check(WriterController, with(base, attribute.String(KeyTimeSource, "guessed"))); !has(got, Violation{Key: KeyTimeSource, Reason: ReasonBadEnum}) {
		t.Errorf("a source outside the set: %v", got)
	}
	// the controller's only
	for _, w := range []Writer{WriterRequest, WriterGateway, WriterAction, WriterPAM, WriterIdentityProvider} {
		if got := Check(w, with(baseRecord(w), attribute.String(KeyTimeSource, TimeSourceStored))); len(got) == 0 {
			t.Errorf("%s accepted time_source", w)
		}
	}
}

func TestTimeSource_Condition(t *testing.T) {
	for _, a := range GrantStepActions {
		if !Holds(CondGrantStep, []attribute.KeyValue{attribute.String(KeyAction, a)}) {
			t.Errorf("grant_step on %s", a)
		}
	}
	for _, a := range []string{"grant.exchange", "grant", "access.mark.set", "pam.request", ""} {
		if Holds(CondGrantStep, []attribute.KeyValue{attribute.String(KeyAction, a)}) {
			t.Errorf("grant_step on %q", a)
		}
	}
}

func TestTimeSource_Emit(t *testing.T) {
	withClock(t, idpNow)
	at := idpNow.Add(-time.Hour)
	for _, src := range []string{TimeSourceStored, TimeSourceObserved} {
		e, r := newEmitter(t, WithWriter(WriterController))
		if err := e.EmitChecked(context.Background(), grantEvent("grant.approve", src, at)); err != nil {
			t.Fatalf("%s: %v", src, err)
		}
		rec := only(t, r)
		if !rec.Timestamp().Equal(at) || !rec.ObservedTimestamp().Equal(idpNow) {
			t.Errorf("%s: timestamp %v observed %v, want %v and %v", src, rec.Timestamp(), rec.ObservedTimestamp(), at, idpNow)
		}
	}
	// unknown: no Timestamp, only the observed time; never the time of the call
	e, r := newEmitter(t, WithWriter(WriterController))
	if err := e.EmitChecked(context.Background(), grantEvent("grant.approve", TimeSourceUnknown, time.Time{})); err != nil {
		t.Fatal(err)
	}
	rec := only(t, r)
	if !rec.Timestamp().IsZero() {
		t.Errorf("an unknown source has a Timestamp: %v", rec.Timestamp())
	}
	if !rec.ObservedTimestamp().Equal(idpNow) {
		t.Errorf("observed %v, want %v", rec.ObservedTimestamp(), idpNow)
	}
	// a stored or observed source with a zero time is refused, and nothing is written
	for _, src := range []string{TimeSourceStored, TimeSourceObserved} {
		e, r := newEmitter(t, WithWriter(WriterController))
		if err := e.EmitChecked(context.Background(), grantEvent("grant.approve", src, time.Time{})); !errors.Is(err, ErrTimeSourceNeedsTime) {
			t.Errorf("%s with no time: %v", src, err)
		}
		if n := len(r.records); n != 0 {
			t.Errorf("%s with no time wrote %d records", src, n)
		}
	}
	// unknown with a time contradicts itself
	e, r = newEmitter(t, WithWriter(WriterController))
	if err := e.EmitChecked(context.Background(), grantEvent("grant.approve", TimeSourceUnknown, at)); !errors.Is(err, ErrTimeSourceUnknownHasTime) {
		t.Errorf("unknown with a time: %v", err)
	}
	if n := len(r.records); n != 0 {
		t.Errorf("unknown with a time wrote %d records", n)
	}
	// a stored time far in the future is refused too
	e, _ = newEmitter(t, WithWriter(WriterController))
	if err := e.EmitChecked(context.Background(), grantEvent("grant.approve", TimeSourceStored, idpNow.Add(time.Hour))); !errors.Is(err, ErrTimeInFuture) {
		t.Errorf("stored in the future: %v", err)
	}
	// no source: as before, the time of the call
	e, r = newEmitter(t, WithWriter(WriterController))
	_ = e.EmitChecked(context.Background(), grantEvent("access.mark.set", "", time.Time{}))
	if rec := only(t, r); !rec.Timestamp().Equal(idpNow) {
		t.Errorf("no source: %v", rec.Timestamp())
	}
	// the source is written as the key
	e, r = newEmitter(t, WithWriter(WriterController))
	_ = e.EmitChecked(context.Background(), grantEvent("grant.deny", TimeSourceObserved, at))
	v, found := attrs(only(t, r))[KeyTimeSource]
	found = found && v.AsString() == TimeSourceObserved
	if !found {
		t.Error("the time_source key is not on the record")
	}
}

// krateo.audit.grant.scope_name: the name of the released right.
func TestGrantScopeName(t *testing.T) {
	for _, a := range GrantStepActions {
		rec := with(baseRecord(WriterController), attribute.String(KeyAction, a), attribute.String(KeyTimeSource, TimeSourceStored))
		if got := Check(WriterController, rec); !has(got, miss(KeyGrantScopeName)) {
			t.Errorf("%s without a scope name: %v", a, got)
		}
		for _, ok := range []string{"view", "a", "break-glass-1", strings.Repeat("a", 63)} {
			if got := Check(WriterController, with(rec, attribute.String(KeyGrantScopeName, ok))); has(got, miss(KeyGrantScopeName)) || has(got, Violation{Key: KeyGrantScopeName, Reason: ReasonBadFormat}) {
				t.Errorf("%s with %q: %v", a, ok, got)
			}
		}
		for _, bad := range []string{"View", "a_b", "with space", strings.Repeat("a", 64), "-a", "a-", "a.b"} {
			if got := Check(WriterController, with(rec, attribute.String(KeyGrantScopeName, bad))); !has(got, Violation{Key: KeyGrantScopeName, Reason: ReasonBadFormat}) {
				t.Errorf("%s with %q: %v", a, bad, got)
			}
		}
		// marked instead: incomplete, not missing
		marked := with(rec, attribute.String(KeyIncomplete, "grant_scope_name"))
		if got := Check(WriterController, marked); has(got, miss(KeyGrantScopeName)) || !has(got, Violation{Key: KeyGrantScopeName, Reason: ReasonIncomplete}) {
			t.Errorf("%s marked: %v", a, got)
		}
	}
	// written nowhere else
	other := with(baseRecord(WriterController), attribute.String(KeyAction, "access.mark.set"), attribute.String(KeyGrantScopeName, "view"))
	if got := Check(WriterController, other); !has(got, un(KeyGrantScopeName)) {
		t.Errorf("a scope name on another action: %v", got)
	}
	for _, w := range []Writer{WriterRequest, WriterGateway, WriterAction, WriterPAM, WriterIdentityProvider} {
		if got := Check(w, with(baseRecord(w), attribute.String(KeyGrantScopeName, "view"))); len(got) == 0 {
			t.Errorf("%s accepted grant.scope_name", w)
		}
		if w != WriterController && MarkerAllowed("grant_scope_name", w) {
			t.Errorf("marker allowed for %s", w)
		}
	}
	if !MarkerAllowed("grant_scope_name", WriterController) {
		t.Error("marker not allowed for the controller")
	}
	// Emit: a good name is written, a bad one is left out, marked, and quoted nowhere
	withClock(t, idpNow)
	ev := grantEvent("grant.approve", TimeSourceStored, idpNow.Add(-time.Minute))
	ev.GrantScopeName = "view"
	e, r := newEmitter(t, WithWriter(WriterController))
	if err := e.EmitChecked(context.Background(), ev); err != nil {
		t.Fatal(err)
	}
	if v, ok := attrs(only(t, r))[KeyGrantScopeName]; !ok || v.AsString() != "view" {
		t.Errorf("scope name: %v %v", v, ok)
	}
	ev.GrantScopeName = "Bad Name; drop"
	e, r = newEmitter(t, WithWriter(WriterController))
	_ = e.EmitChecked(context.Background(), ev)
	got := attrs(only(t, r))
	if _, ok := got[KeyGrantScopeName]; ok {
		t.Error("a bad scope name was written")
	}
	if v := got[KeyIncomplete]; !strings.Contains(v.AsString(), "grant_scope_name") {
		t.Errorf("not marked: %q", v.AsString())
	}
	for k, v := range got {
		if strings.Contains(v.Emit(), "drop") {
			t.Errorf("the bad value is in %s", k)
		}
	}
}
