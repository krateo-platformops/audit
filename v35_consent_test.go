package audit

// v0.35.0: keys for a recorded consent, and the controller writer's actions consent.record and consent.withdraw.
// The three keys are all required on consent.record and no mark excuses them; on the controller's other actions
// they are optional, all three or none; no other writer has them.

import (
	"slices"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/otel/attribute"
)

func consentRecord(more ...attribute.KeyValue) []attribute.KeyValue {
	return with(baseRecord(WriterController),
		append([]attribute.KeyValue{
			attribute.String(KeyAction, ActionConsentRecord),
			attribute.String(KeyConsentKind, "newsletter"),
			attribute.String(KeyConsentTextVersion, "2026-12.v1"),
			attribute.String(KeyConsentGivenAt, "2026-12-25T10:00:00Z"),
		}, more...)...)
}

// consentViolations are the violations of the record on the three consent keys, as "key: reason".
func consentViolations(w Writer, attrs []attribute.KeyValue) []string {
	var out []string
	for _, v := range Check(w, attrs) {
		if slices.Contains(consentKeys, v.Key) {
			out = append(out, v.Key+": "+string(v.Reason))
		}
	}
	slices.Sort(out)
	return out
}

func consentReasons(reason Reason, keys ...string) []string {
	var out []string
	for _, k := range keys {
		out = append(out, k+": "+string(reason))
	}
	slices.Sort(out)
	return out
}

func TestConsent_CheckRules(t *testing.T) {
	good := consentRecord()
	for _, tc := range []struct {
		name  string
		attrs []attribute.KeyValue
		want  []string
	}{
		{"a complete record", good, nil},
		{"fractions of a second", with(good, attribute.String(KeyConsentGivenAt, "2026-12-25T10:00:00.123456789Z")), nil},
		{"no kind", without(good, KeyConsentKind), consentReasons(ReasonMissing, KeyConsentKind)},
		{"no text version", without(good, KeyConsentTextVersion), consentReasons(ReasonMissing, KeyConsentTextVersion)},
		{"no time", without(good, KeyConsentGivenAt), consentReasons(ReasonMissing, KeyConsentGivenAt)},
		{"only the kind", without(good, KeyConsentTextVersion, KeyConsentGivenAt), consentReasons(ReasonMissing, KeyConsentTextVersion, KeyConsentGivenAt)},
		{"none of the three", without(good, consentKeys...), consentReasons(ReasonMissing, consentKeys...)},
		{"a kind outside the list", with(good, attribute.String(KeyConsentKind, "marketing")), consentReasons(ReasonBadEnum, KeyConsentKind)},
		{"an empty text version", with(good, attribute.String(KeyConsentTextVersion, "")), consentReasons(ReasonEmpty, KeyConsentTextVersion)},
		{"a text version of 64", with(good, attribute.String(KeyConsentTextVersion, strings.Repeat("v", 64))), nil},
		{"a text version of 65", with(good, attribute.String(KeyConsentTextVersion, strings.Repeat("v", 65))), consentReasons(ReasonBadFormat, KeyConsentTextVersion)},
		{"an id with a language", with(good, attribute.String(KeyConsentTextVersion, "2026-12/it")), nil},
		{"64 before the slash", with(good, attribute.String(KeyConsentTextVersion, strings.Repeat("v", 64)+"/it")), nil},
		{"65 before the slash", with(good, attribute.String(KeyConsentTextVersion, strings.Repeat("v", 65)+"/it")), consentReasons(ReasonBadFormat, KeyConsentTextVersion)},
		{"31 after the slash", with(good, attribute.String(KeyConsentTextVersion, "v/"+strings.Repeat("i", 31))), nil},
		{"32 after the slash", with(good, attribute.String(KeyConsentTextVersion, "v/"+strings.Repeat("i", 32))), consentReasons(ReasonBadFormat, KeyConsentTextVersion)},
		{"the longest, 96", with(good, attribute.String(KeyConsentTextVersion, strings.Repeat("v", 64)+"/"+strings.Repeat("i", 31))), nil},
		{"two slashes", with(good, attribute.String(KeyConsentTextVersion, "v/it/de")), consentReasons(ReasonBadFormat, KeyConsentTextVersion)},
		{"a slash at the end", with(good, attribute.String(KeyConsentTextVersion, "v/")), consentReasons(ReasonBadFormat, KeyConsentTextVersion)},
		{"a slash at the start", with(good, attribute.String(KeyConsentTextVersion, "/it")), consentReasons(ReasonBadFormat, KeyConsentTextVersion)},
		{"a dot at the start", with(good, attribute.String(KeyConsentTextVersion, ".v1")), consentReasons(ReasonBadFormat, KeyConsentTextVersion)},
		{"a dot after the slash", with(good, attribute.String(KeyConsentTextVersion, "v/i.t")), consentReasons(ReasonBadFormat, KeyConsentTextVersion)},
		{"an underscore after the slash", with(good, attribute.String(KeyConsentTextVersion, "v/i_t")), consentReasons(ReasonBadFormat, KeyConsentTextVersion)},
		{"a space in the text version", with(good, attribute.String(KeyConsentTextVersion, "v 1")), consentReasons(ReasonBadFormat, KeyConsentTextVersion)},
		{"a non-ASCII text version", with(good, attribute.String(KeyConsentTextVersion, "v\u00e9")), consentReasons(ReasonBadFormat, KeyConsentTextVersion)},
		{"a time with an offset", with(good, attribute.String(KeyConsentGivenAt, "2026-12-25T11:00:00+01:00")), consentReasons(ReasonBadFormat, KeyConsentGivenAt)},
		{"a time with a zero offset", with(good, attribute.String(KeyConsentGivenAt, "2026-12-25T10:00:00+00:00")), consentReasons(ReasonBadFormat, KeyConsentGivenAt)},
		{"a time with no zone", with(good, attribute.String(KeyConsentGivenAt, "2026-12-25T10:00:00")), consentReasons(ReasonBadFormat, KeyConsentGivenAt)},
		{"a day only", with(good, attribute.String(KeyConsentGivenAt, "2026-12-25")), consentReasons(ReasonBadFormat, KeyConsentGivenAt)},
		{"a number for the kind", with(without(good, KeyConsentKind), attribute.Int(KeyConsentKind, 1)), consentReasons(ReasonBadType, KeyConsentKind)},
	} {
		if got := consentViolations(WriterController, tc.attrs); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

// No mark excuses a key of consent.record: the writer has the object in hand.
func TestConsent_NoMarkExcusesAKey(t *testing.T) {
	for _, k := range consentKeys {
		for _, m := range []string{MarkerValueLeftOut, MarkerValueLength, "membership_origin"} {
			attrs := with(without(consentRecord(), k), attribute.String(KeyIncomplete, m))
			var got []string
			for _, v := range Check(WriterController, attrs) {
				if v.Key == k {
					got = append(got, string(v.Reason))
				}
			}
			if !slices.Equal(got, []string{string(ReasonMissing)}) {
				t.Errorf("%s without %s, marked %s: %v, want missing", ActionConsentRecord, k, m, got)
			}
		}
	}
}

// All three or none. On the controller's other actions the keys are optional, as on a CRM record that also records
// the consent: none of them is fine, all three is fine, and one or two present means the others are missing. No
// other writer has them.
func TestConsent_AllOrNone(t *testing.T) {
	for _, action := range []string{"rest.write", ActionCRMNewsletterSubscribe, ActionConsentWithdraw} {
		ordinary := with(baseRecord(WriterController), attribute.String(KeyAction, action))
		keysOf := consentRecord()[len(consentRecord())-len(consentKeys):] // the last three are the keys
		if got := consentViolations(WriterController, ordinary); got != nil {
			t.Errorf("%s without the keys: %v", action, got)
		}
		if got := consentViolations(WriterController, with(ordinary, keysOf...)); got != nil {
			t.Errorf("%s with the three keys: %v", action, got)
		}
		for n := 1; n <= 2; n++ {
			for start := 0; start < len(keysOf); start++ {
				var subset []attribute.KeyValue
				var absent []string
				for i, kv := range keysOf {
					if (i-start+len(keysOf))%len(keysOf) < n {
						subset = append(subset, kv)
					} else {
						absent = append(absent, string(kv.Key))
					}
				}
				if got := consentViolations(WriterController, with(ordinary, subset...)); !slices.Equal(got, consentReasons(ReasonMissing, absent...)) {
					t.Errorf("%s with %d of the keys (from %d): %v, want missing for %v", action, n, start, got, absent)
				}
			}
		}
	}
	for _, w := range []Writer{WriterRequest, WriterGateway, WriterAction, WriterPAM, WriterIdentityProvider} {
		attrs := with(baseRecord(w), consentRecord()[len(consentRecord())-len(consentKeys):]...)
		vs := Check(w, attrs)
		for _, k := range consentKeys {
			if !hasViolation(vs, k, ReasonNotForWriter) {
				t.Errorf("writer %s: %s is not reported as not-for-writer: %v", w, k, vs)
			}
		}
	}
}

func TestConsent_TheListAndTheFormsAreTheSchemas(t *testing.T) {
	k, ok := LookupKey(KeyConsentKind)
	if !ok || !slices.Equal(k.Values, []string{"newsletter"}) || !slices.Equal(ConsentKinds(), k.Values) {
		t.Errorf("kind: %v %v, list %v", ok, k.Values, ConsentKinds())
	}
	for _, tc := range []struct {
		v  string
		ok bool
	}{{"a", true}, {"v1.2-rc_3", true}, {strings.Repeat("a", 64), true}, {"a/b", true}, {"2026-12/it", true}, {"", false}, {strings.Repeat("a", 65), false}, {"a b", false}, {"a/b/c", false}, {"a/", false}, {"a\n", false}, {"a/b\n", false}} {
		if got := ValidFormat(FormatConsentTextVersion, tc.v); got != tc.ok {
			t.Errorf("text version %q: %v, want %v", tc.v, got, tc.ok)
		}
	}
	for _, tc := range []struct {
		v  string
		ok bool
	}{{"2026-12-25T10:00:00Z", true}, {"2026-12-25T10:00:00.5Z", true}, {"2026-12-25T10:00:00+00:00", false}, {"2026-12-25T10:00:00-00:00", false},
		{"2026-12-25T11:00:00+01:00", false}, {"2026-12-25T10:00:00", false}, {"2026-12-25", false}, {"", false}, {"Z", false}, {"2026-13-25T10:00:00Z", false}} {
		if got := ValidFormat(FormatRFC3339UTC, tc.v); got != tc.ok {
			t.Errorf("time %q: %v, want %v", tc.v, got, tc.ok)
		}
	}
}

func consentEvent(more func(*Event)) Event {
	ev := Event{Action: ActionConsentRecord, Outcome: OutcomeSuccess, UserName: "system:serviceaccount:krateo-system:rdc", ActorClass: ClassController,
		Verb: "create", ServerAddress: "h", ConsentKind: "newsletter", ConsentTextVersion: "2026-12.v1"}
	if more != nil {
		more(&ev)
	}
	return ev
}

func consentWithClock(t *testing.T, now time.Time) {
	t.Helper()
	old := clock
	clock = func() time.Time { return now }
	t.Cleanup(func() { clock = old })
}

func TestConsent_EmitWritesTheThree(t *testing.T) {
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	consentWithClock(t, now)
	for name, given := range map[string]time.Time{
		"a minute before":   now.Add(-time.Minute),
		"at the time":       now,
		"in another offset": now.Add(-time.Hour).In(time.FixedZone("x", 3600)),
	} {
		got := emitAccess(t, WriterController, consentEvent(func(ev *Event) { ev.ConsentGivenAt = given }))
		if v, ok := valOf(got, KeyConsentKind); !ok || v.AsString() != "newsletter" {
			t.Errorf("%s: kind %v %v", name, v, ok)
		}
		if v, ok := valOf(got, KeyConsentTextVersion); !ok || v.AsString() != "2026-12.v1" {
			t.Errorf("%s: text version %v %v", name, v, ok)
		}
		v, ok := valOf(got, KeyConsentGivenAt)
		if !ok || v.AsString() != given.UTC().Format(time.RFC3339Nano) || !strings.HasSuffix(v.AsString(), "Z") {
			t.Errorf("%s: given_at %v %v, want the time in UTC", name, v, ok)
		}
		if bad := consentViolations(WriterController, got); bad != nil {
			t.Errorf("%s: Check says %v", name, bad)
		}
	}
}

// A value that does not fit is left out and never cut or corrected, and no mark names it: Check reports
// the key as missing, not as incomplete.
func TestConsent_EmitLeavesOutWhatDoesNotFitAndNothingNamesIt(t *testing.T) {
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	consentWithClock(t, now)
	ok := now.Add(-time.Minute)
	for _, tc := range []struct {
		name string
		set  func(*Event)
		gone string
	}{
		{"a kind outside the list", func(ev *Event) { ev.ConsentKind = "marketing" }, KeyConsentKind},
		{"an empty kind", func(ev *Event) { ev.ConsentKind = "" }, KeyConsentKind},
		{"a text version of 65", func(ev *Event) { ev.ConsentTextVersion = strings.Repeat("v", 65) }, KeyConsentTextVersion},
		{"a text version with a space", func(ev *Event) { ev.ConsentTextVersion = "v 1" }, KeyConsentTextVersion},
		{"no text version", func(ev *Event) { ev.ConsentTextVersion = "" }, KeyConsentTextVersion},
		{"no time", func(ev *Event) { ev.ConsentGivenAt = time.Time{} }, KeyConsentGivenAt},
		{"a time after the record", func(ev *Event) { ev.ConsentGivenAt = now.Add(time.Nanosecond) }, KeyConsentGivenAt},
		{"a time a day after", func(ev *Event) { ev.ConsentGivenAt = now.Add(24 * time.Hour) }, KeyConsentGivenAt},
	} {
		got := emitAccess(t, WriterController, consentEvent(func(ev *Event) { ev.ConsentGivenAt = ok; tc.set(ev) }))
		if _, here := valOf(got, tc.gone); here {
			t.Errorf("%s: %s is written", tc.name, tc.gone)
		}
		for _, k := range consentKeys {
			if k != tc.gone {
				if _, here := valOf(got, k); !here {
					t.Errorf("%s: %s is not written", tc.name, k)
				}
			}
		}
		if bad := consentViolations(WriterController, got); !slices.Equal(bad, consentReasons(ReasonMissing, tc.gone)) {
			t.Errorf("%s: Check says %v, want missing for %s only", tc.name, bad, tc.gone)
		}
		if v, here := valOf(got, KeyIncomplete); here {
			t.Errorf("%s: the record is marked %v", tc.name, v.AsString())
		}
	}
}

// The time of the record is the time of the step when the controller gives one.
func TestConsent_TheTimeOfTheRecordIsTheTimeOfTheStep(t *testing.T) {
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	consentWithClock(t, now)
	step := now.Add(-time.Hour)
	for _, tc := range []struct {
		name  string
		given time.Time
		want  bool
	}{{"before the step", step.Add(-time.Second), true}, {"at the step", step, true}, {"after the step, before now", step.Add(time.Second), false}} {
		got := emitAccess(t, WriterController, consentEvent(func(ev *Event) {
			ev.TimeSource, ev.Time, ev.ConsentGivenAt = TimeSourceStored, step, tc.given
		}))
		if _, here := valOf(got, KeyConsentGivenAt); here != tc.want {
			t.Errorf("%s: given_at written = %v, want %v", tc.name, here, tc.want)
		}
	}
}

// On any other action of the controller the keys that fit are written; no other writer has
// them, and an Event with none of them gives a record with none.
func TestConsent_OtherActionsAndWriters(t *testing.T) {
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	consentWithClock(t, now)
	other := consentEvent(func(ev *Event) { ev.Action, ev.ConsentGivenAt = "rest.write", now.Add(-time.Minute) })
	other.Verb = "post"
	got := emitAccess(t, WriterController, other)
	for _, k := range consentKeys {
		if _, here := valOf(got, k); !here {
			t.Errorf("rest.write: %s is not written", k)
		}
	}
	if bad := consentViolations(WriterController, got); bad != nil {
		t.Errorf("rest.write with the three keys: %v", bad)
	}
	// the CRM record of a write that also records the consent: the keys go on it, all or none
	crm := consentEvent(func(ev *Event) { ev.Action, ev.ConsentGivenAt = ActionCRMNewsletterSubscribe, time.Time{} })
	if bad := consentViolations(WriterController, emitAccess(t, WriterController, crm)); !slices.Equal(bad, consentReasons(ReasonMissing, KeyConsentGivenAt)) {
		t.Errorf("a CRM record with two of the keys: %v, want the time missing", bad)
	}
	for _, w := range []Writer{WriterRequest, WriterAction, WriterGateway} {
		for _, k := range consentKeys {
			if _, here := valOf(emitAccess(t, w, consentEvent(func(ev *Event) { ev.ConsentGivenAt = now.Add(-time.Minute) })), k); here {
				t.Errorf("writer %s writes %s", w, k)
			}
		}
	}
	none := emitAccess(t, WriterController, Event{Action: ActionConsentRecord, Outcome: OutcomeSuccess, UserName: "u", ActorClass: ClassController, ServerAddress: "h"})
	for _, k := range consentKeys {
		if _, here := valOf(none, k); here {
			t.Errorf("an Event with no consent field writes %s", k)
		}
	}
	plain := emitAccess(t, WriterController, Event{Action: "rest.write", Verb: "post", Outcome: OutcomeSuccess, UserName: "u", ActorClass: ClassController, ServerAddress: "h"})
	for _, kv := range plain {
		if strings.HasPrefix(string(kv.Key), "krateo.audit.consent.") {
			t.Errorf("an ordinary record carries %s", kv.Key)
		}
	}
}

func TestConsent_TheActionIsKnown(t *testing.T) {
	if ActionConsentRecord != "consent.record" {
		t.Errorf("the action is %q", ActionConsentRecord)
	}
	if ActionConsentWithdraw != "consent.withdraw" {
		t.Errorf("the action is %q", ActionConsentWithdraw)
	}
}

// consent.withdraw: the three keys are optional, but still all three or none (TestConsent_AllOrNone has the
// subsets). given_at is then the time of the consent that is withdrawn.
func TestConsent_Withdraw(t *testing.T) {
	all := consentRecord(attribute.String(KeyAction, ActionConsentWithdraw))
	if got := consentViolations(WriterController, all); got != nil {
		t.Errorf("all three on a withdrawal: %v", got)
	}
	if got := consentViolations(WriterController, without(all, consentKeys...)); got != nil {
		t.Errorf("none of the three on a withdrawal: %v", got)
	}
	for _, tc := range []struct {
		name string
		keep []string
	}{
		{"the kind and the text version", []string{KeyConsentKind, KeyConsentTextVersion}},
		{"the kind and the time", []string{KeyConsentKind, KeyConsentGivenAt}},
		{"the text version and the time", []string{KeyConsentTextVersion, KeyConsentGivenAt}},
	} {
		var drop []string
		for _, k := range consentKeys {
			if !slices.Contains(tc.keep, k) {
				drop = append(drop, k)
			}
		}
		if got, want := consentViolations(WriterController, without(all, drop...)), consentReasons(ReasonMissing, drop...); !slices.Equal(got, want) {
			t.Errorf("a withdrawal with only %s: %v, want %v", tc.name, got, want)
		}
	}
	if got := consentViolations(WriterController, with(all, attribute.String(KeyConsentKind, "marketing"))); !slices.Equal(got, consentReasons(ReasonBadEnum, KeyConsentKind)) {
		t.Errorf("a withdrawal with another kind: %v", got)
	}
}

func TestConsent_EmitWithdraw(t *testing.T) {
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	consentWithClock(t, now)
	given := now.Add(-48 * time.Hour) // the consent that is withdrawn is older than the withdrawal
	ev := func(more func(*Event)) Event {
		return consentEvent(func(e *Event) {
			e.Action, e.ConsentGivenAt = ActionConsentWithdraw, given
			if more != nil {
				more(e)
			}
		})
	}
	got := emitAccess(t, WriterController, ev(nil))
	for _, k := range consentKeys {
		if _, here := valOf(got, k); !here {
			t.Errorf("a withdrawal does not write %s", k)
		}
	}
	if v, _ := valOf(got, KeyConsentGivenAt); v.AsString() != given.Format(time.RFC3339Nano) {
		t.Errorf("given_at is %q, want the time of the consent", v.AsString())
	}
	if bad := consentViolations(WriterController, got); bad != nil {
		t.Errorf("Check says %v", bad)
	}
	// a key that does not fit is not written; the others are, and Check says the one is missing
	got = emitAccess(t, WriterController, ev(func(e *Event) { e.ConsentGivenAt = time.Time{} }))
	if bad := consentViolations(WriterController, got); !slices.Equal(bad, consentReasons(ReasonMissing, KeyConsentGivenAt)) {
		t.Errorf("a withdrawal with no time: %v, want the time missing", bad)
	}
	// none of the three: nothing to report
	got = emitAccess(t, WriterController, Event{Action: ActionConsentWithdraw, Outcome: OutcomeSuccess, UserName: "u", ActorClass: ClassController, ServerAddress: "h"})
	if bad := consentViolations(WriterController, got); bad != nil {
		t.Errorf("a withdrawal with no consent keys: %v", bad)
	}
}

// A key with an empty value is reported as empty and does not, on its own, make the other two required: the
// stored table reads an empty value as an absent key, so the condition means the same there.
func TestConsent_AnEmptyValueIsReportedAndStartsNothing(t *testing.T) {
	for i, k := range consentKeys {
		ordinary := with(baseRecord(WriterController), attribute.String(KeyAction, ActionConsentWithdraw), attribute.String(k, ""))
		if got := consentViolations(WriterController, ordinary); !slices.Equal(got, consentReasons(ReasonEmpty, k)) {
			t.Errorf("withdraw with %s empty: %v, want only empty for it", k, got)
		}
		if Holds(CondConsentExpected, ordinary) {
			t.Errorf("withdraw with only %s empty: consent_expected holds", k)
		}
		rec := consentRecord()
		rec = with(rec, attribute.String(k, ""))
		if got := consentViolations(WriterController, rec); !slices.Equal(got, consentReasons(ReasonEmpty, k)) {
			t.Errorf("consent.record with key %d empty: %v, want only empty for it", i, got)
		}
	}
}
