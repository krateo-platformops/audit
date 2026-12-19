package audit

import (
	"context"
	"slices"
	"strings"
	"testing"

	"go.opentelemetry.io/otel/attribute"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

// krateo.audit.membership.group (identity-lifecycle#100), the group a
// membership action added the affected user to or removed them from.

func TestCheck_MembershipGroup(t *testing.T) {
	v := func(k string, r Reason) Violation { return Violation{Key: k, Reason: r} }
	if KeyMembershipGroup != "krateo.audit.membership.group" {
		t.Fatalf("KeyMembershipGroup = %q", KeyMembershipGroup)
	}
	group := attribute.String(KeyMembershipGroup, "/org-a/dev")
	join := func(w Writer) []attribute.KeyValue {
		return with(baseRecord(w), attribute.String(KeyAction, ActionMembershipJoin))
	}
	for _, tc := range []struct {
		name  string
		w     Writer
		attrs []attribute.KeyValue
		want  []Violation
	}{
		// The only_when rule: the key is allowed only on the two actions...
		{"allowed on membership.join", WriterController, with(join(WriterController), group), nil},
		{"allowed on membership.leave", WriterController, with(baseRecord(WriterController), attribute.String(KeyAction, ActionMembershipLeave), group), nil},
		{"unexpected on any other action", WriterController, with(baseRecord(WriterController), group), []Violation{v(KeyMembershipGroup, ReasonUnexpected)}},
		{"unexpected with no action", WriterController, with(without(baseRecord(WriterController), KeyAction), group), []Violation{v(KeyMembershipGroup, ReasonUnexpected), v(KeyAction, ReasonMissing)}},
		// ...and required on them.
		{"required on membership.join", WriterController, join(WriterController), []Violation{v(KeyMembershipGroup, ReasonMissing)}},
		{"a marked gap is incomplete, not missing", WriterController, with(join(WriterController), attribute.String(KeyIncomplete, "membership_group")), []Violation{v(KeyMembershipGroup, ReasonIncomplete)}},
		// The key is not written by the other writers (widening later is additive).
		{"not on a request record", WriterRequest, with(join(WriterRequest), group), []Violation{v(KeyMembershipGroup, ReasonNotForWriter)}},
		{"not on an action record", WriterAction, with(join(WriterAction), group), []Violation{v(KeyMembershipGroup, ReasonNotForWriter)}},
		{"never on the gateway's hop record", WriterGateway, with(join(WriterGateway), group), []Violation{v(KeyMembershipGroup, ReasonNotForWriter)}},
		{"not on a pam record", WriterPAM, with(pamRequestRecord(), group), []Violation{v(KeyMembershipGroup, ReasonNotForWriter)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := Check(tc.w, tc.attrs)
			if tc.name != "not on a pam record" && !sameViolations(got, tc.want) {
				t.Errorf("Check(%s):\n got %v\nwant %v", tc.w, got, tc.want)
			}
			if tc.name == "not on a pam record" && !slices.Contains(got, tc.want[0]) {
				t.Errorf("Check(pam): %v, want %v among them", got, tc.want[0])
			}
		})
	}
	if k, ok := LookupKey(KeyMembershipGroup); !ok || k.Semconv != "none" || k.OnlyWhen != CondMembershipChange || k.Format != FormatGroupPath {
		t.Errorf("LookupKey: %+v %v", k, ok)
	}
}

func sameViolations(a, b []Violation) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	less := func(x, y Violation) int { return strings.Compare(x.Key+string(x.Reason), y.Key+string(y.Reason)) }
	slices.SortFunc(a, less)
	slices.SortFunc(b, less)
	return slices.Equal(a, b)
}

// The condition behind both rules: the two actions, and no other.
func TestMembershipChange_Condition(t *testing.T) {
	for action, want := range map[string]bool{
		ActionMembershipJoin: true, ActionMembershipLeave: true,
		"membership": false, "membership.joined": false, "call": false, "": false,
	} {
		if got := Holds(CondMembershipChange, []attribute.KeyValue{attribute.String(KeyAction, action)}); got != want {
			t.Errorf("membership_change on action %q = %v, want %v", action, got, want)
		}
	}
	if Holds(CondMembershipChange, nil) {
		t.Error("membership_change holds on a record with no action")
	}
}

// The format guard: a full group path, 1000 characters at most, no control
// character. Check reports a violation as bad-format; Emit (the controller
// writer is not strict) omits the value and marks the gap.
func TestCheck_MembershipGroupFormat(t *testing.T) {
	rec := func(g string) []attribute.KeyValue {
		return with(baseRecord(WriterController), attribute.String(KeyAction, ActionMembershipLeave), attribute.String(KeyMembershipGroup, g))
	}
	bad := Violation{Key: KeyMembershipGroup, Reason: ReasonBadFormat}
	for _, g := range []string{"/org-a/dev", "/dev", "/org a/dev team", "/" + strings.Repeat("a", 999)} {
		if got := Check(WriterController, rec(g)); len(got) != 0 {
			t.Errorf("valid group %q: %v", g, got)
		}
	}
	for name, g := range map[string]string{
		"empty": "", "a bare name": "dev", "no leading slash": "org-a/dev", "the root alone": "/",
		"too long": "/" + strings.Repeat("a", 1000), "a newline": "/org-a\n/dev", "a NUL": "/org\x00a",
		"a DEL": "/org\x7fa", "a C1 control": "/org\u0085a", "a zero-width space": "/org\u200ba", "a bidi override": "/org\u202ea",
	} {
		got := Check(WriterController, rec(g))
		if g == "" { // an empty value is reported as empty, whatever the key's format
			bad = Violation{Key: KeyMembershipGroup, Reason: ReasonEmpty}
		} else {
			bad = Violation{Key: KeyMembershipGroup, Reason: ReasonBadFormat}
		}
		if !slices.Contains(got, bad) {
			t.Errorf("%s (%q): %v, want %v", name, g, got, bad)
		}
	}
}

func TestEmit_MembershipGroupOmittedAndMarkedWhenMalformed(t *testing.T) {
	for _, g := range []string{"", "dev", "/", "/org\na"} {
		e, rec := newEmitter(t)
		e.Emit(spanCtx(t), Event{Action: ActionMembershipJoin, AffectedUser: "example-user", MembershipGroup: g})
		a := attrs(only(t, rec))
		if _, ok := a[KeyMembershipGroup]; ok {
			t.Errorf("group %q written", g)
		}
		if inc := a[KeyIncomplete].AsString(); !strings.Contains(inc, "membership_group") {
			t.Errorf("group %q: incomplete = %q, want the membership_group marker", g, inc)
		}
	}
	e, rec := newEmitter(t)
	e.Emit(spanCtx(t), Event{Action: ActionMembershipLeave, AffectedUser: "example-user", MembershipGroup: "/org-a/dev"})
	a := attrs(only(t, rec))
	if a[KeyMembershipGroup].AsString() != "/org-a/dev" || strings.Contains(a[KeyIncomplete].AsString(), "membership_group") {
		t.Errorf("a valid group: %v", a)
	}
}

// The key is identity: a group path with a member names a person's
// membership. The pinned identity list (TestSchema_IdentityAndAssertion) holds
// it; here it is never on the span, and so reaches no trace backend.
func TestMembershipGroup_IsIdentityAndNeverOnASpan(t *testing.T) {
	if k, ok := LookupKey(KeyMembershipGroup); !ok || !k.Identity || k.Asserted {
		t.Fatalf("membership.group must be identity, not asserted: %+v", k)
	}
	const group = "/org-leak-probe/dev"
	sr := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(sr))
	ctx, span := tp.Tracer("test").Start(context.Background(), "op")
	e, rec := newEmitter(t)
	e.Emit(ctx, Event{Action: ActionMembershipJoin, AffectedUser: "example-user", MembershipGroup: group})
	span.End()
	if got := attrs(only(t, rec))[KeyMembershipGroup].AsString(); got != group {
		t.Fatalf("the record does not carry the group: %q", got)
	}
	for _, s := range sr.Ended() {
		for _, kv := range s.Attributes() {
			if string(kv.Key) == KeyMembershipGroup || strings.Contains(kv.Value.Emit(), group) {
				t.Errorf("span attribute %s carries the group", kv.Key)
			}
		}
		for _, ev := range s.Events() {
			for _, kv := range ev.Attributes {
				if string(kv.Key) == KeyMembershipGroup || strings.Contains(kv.Value.Emit(), group) {
					t.Errorf("span event %s attribute %s carries the group", ev.Name, kv.Key)
				}
			}
		}
	}
}

// Additive: an Event without the group writes exactly the attributes it wrote
// before the key existed, and with it writes those and the one key, the path
// verbatim. (The repo's hash and golden tests, run beside this one, pin that no
// existing record or content hash changes.)
func TestEmit_MembershipGroupIsAdditive(t *testing.T) {
	ev := Event{Action: ActionMembershipJoin, AffectedUser: "example-user"}
	e, rec := newEmitter(t)
	e.Emit(spanCtx(t), ev)
	without := attrs(only(t, rec))
	if _, ok := without[KeyMembershipGroup]; ok {
		t.Fatalf("the key is written for an Event that names no group")
	}
	ev.MembershipGroup = "/org-a/dev"
	e2, rec2 := newEmitter(t)
	e2.Emit(spanCtx(t), ev)
	with := attrs(only(t, rec2))
	if with[KeyMembershipGroup].AsString() != "/org-a/dev" {
		t.Errorf("krateo.audit.membership.group = %q", with[KeyMembershipGroup].AsString())
	}
	for k, v := range without {
		if k == KeyIncomplete { // the gap marker goes away with the gap
			continue
		}
		if w, ok := with[k]; !ok || w.AsString() != v.AsString() {
			t.Errorf("attribute %s changed: %v -> %v", k, v, w)
		}
	}
	if !strings.Contains(without[KeyIncomplete].AsString(), "membership_group") || strings.Contains(with[KeyIncomplete].AsString(), "membership_group") {
		t.Errorf("incomplete: %q without the group, %q with it", without[KeyIncomplete].AsString(), with[KeyIncomplete].AsString())
	}
	if len(with) != len(without)+1 {
		t.Errorf("%d attributes with the group, %d without; want exactly one more", len(with), len(without))
	}
}
