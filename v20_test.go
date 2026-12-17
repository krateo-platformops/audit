package audit

import (
	"slices"
	"testing"

	"go.opentelemetry.io/otel/attribute"
)

// v0.20.0: krateo.audit.membership.group (identity-lifecycle#100), the group a
// membership action added the affected user to or removed them from.
// identity: true, and only_when the action is membership.join or
// membership.leave (snowplow's ruling on audit#58).

func TestCheck_MembershipGroup(t *testing.T) {
	v := func(k string, r Reason) Violation { return Violation{Key: k, Reason: r} }
	if KeyMembershipGroup != "krateo.audit.membership.group" {
		t.Fatalf("KeyMembershipGroup = %q", KeyMembershipGroup)
	}
	group := attribute.String(KeyMembershipGroup, "/org-a/dev")
	for _, action := range []string{ActionMembershipJoin, ActionMembershipLeave} {
		for _, tc := range []struct {
			name  string
			w     Writer
			attrs []attribute.KeyValue
			want  []Violation
		}{
			{"on a controller record", WriterController, with(baseRecord(WriterController), attribute.String(KeyAction, action), group), nil},
			{"on a request record", WriterRequest, with(baseRecord(WriterRequest), attribute.String(KeyAction, action), group), nil},
			{"on an action record", WriterAction, with(baseRecord(WriterAction), attribute.String(KeyAction, action), group), nil},
			{"never on the gateway's hop record", WriterGateway, with(baseRecord(WriterGateway), attribute.String(KeyAction, action), group), []Violation{v(KeyMembershipGroup, ReasonNotForWriter)}},
			// CONTROL: the same record without the key conforms, so the violations above are the key's.
			{"control: the record without the key", WriterController, with(baseRecord(WriterController), attribute.String(KeyAction, action)), nil},
		} {
			t.Run(action+": "+tc.name, func(t *testing.T) {
				if got := Check(tc.w, tc.attrs); !slices.Equal(got, tc.want) {
					t.Errorf("Check(%s):\n got %v\nwant %v", tc.w, got, tc.want)
				}
			})
		}
	}
	// Any other action carrying it is flagged, whatever the writer.
	for _, w := range []Writer{WriterController, WriterRequest, WriterAction} {
		got := Check(w, with(baseRecord(w), attribute.String(KeyAction, "deactivate.user"), group))
		if !slices.Equal(got, []Violation{v(KeyMembershipGroup, ReasonUnexpected)}) {
			t.Errorf("another action on %s: %v, want the key flagged unexpected", w, got)
		}
	}
	if !Holds(CondMembershipAction, with(baseRecord(WriterController), attribute.String(KeyAction, ActionMembershipLeave))) ||
		Holds(CondMembershipAction, with(baseRecord(WriterController), attribute.String(KeyAction, "membership.other"))) {
		t.Error("membership_action holds on membership.join and membership.leave, and on nothing else")
	}
	k, ok := LookupKey(KeyMembershipGroup)
	if !ok || k.Semconv != "none" || !k.Identity || k.OnlyWhen != CondMembershipAction {
		t.Errorf("LookupKey: %+v %v, want identity and only_when membership_action", k, ok)
	}
}

// Additive: an Event without the group writes exactly the attributes it wrote
// before the key existed, and with it writes those and the one key, the path
// verbatim. (The repo's hash and golden tests, run beside this one, pin that no
// existing record or content hash changes.)
func TestEmit_MembershipGroupIsAdditive(t *testing.T) {
	ev := Event{Action: "membership.join", AffectedUser: "example-user"}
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
	// CONTROL: another action never carries it (Emit never writes a value its own Check refuses).
	other := ev
	other.Action = "deactivate.user"
	e3, rec3 := newEmitter(t)
	e3.Emit(spanCtx(t), other)
	if _, ok := attrs(only(t, rec3))[KeyMembershipGroup]; ok {
		t.Errorf("the key is written on another action's record")
	}
	if with[KeyMembershipGroup].AsString() != "/org-a/dev" {
		t.Errorf("krateo.audit.membership.group = %q", with[KeyMembershipGroup].AsString())
	}
	for k, v := range without {
		if w, ok := with[k]; !ok || w.AsString() != v.AsString() {
			t.Errorf("attribute %s changed: %v -> %v", k, v, w)
		}
	}
	if len(with) != len(without)+1 {
		t.Errorf("%d attributes with the group, %d without; want exactly one more", len(with), len(without))
	}
}
