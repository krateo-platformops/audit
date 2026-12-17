package audit

import (
	"slices"
	"testing"

	"go.opentelemetry.io/otel/attribute"
)

// krateo.audit.membership.group (identity-lifecycle#100), the group a
// membership action added the affected user to or removed them from.

func TestCheck_MembershipGroup(t *testing.T) {
	v := func(k string, r Reason) Violation { return Violation{Key: k, Reason: r} }
	if KeyMembershipGroup != "krateo.audit.membership.group" {
		t.Fatalf("KeyMembershipGroup = %q", KeyMembershipGroup)
	}
	group := attribute.String(KeyMembershipGroup, "/org-a/dev")
	for _, tc := range []struct {
		name  string
		w     Writer
		attrs []attribute.KeyValue
		want  []Violation
	}{
		{"on a controller record", WriterController, with(baseRecord(WriterController), group), nil},
		{"not on a request record (widening later is additive)", WriterRequest, with(baseRecord(WriterRequest), group), []Violation{v(KeyMembershipGroup, ReasonNotForWriter)}},
		{"not on an action record", WriterAction, with(baseRecord(WriterAction), group), []Violation{v(KeyMembershipGroup, ReasonNotForWriter)}},
		{"never on the gateway's hop record", WriterGateway, with(baseRecord(WriterGateway), group), []Violation{v(KeyMembershipGroup, ReasonNotForWriter)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := Check(tc.w, tc.attrs); !slices.Equal(got, tc.want) {
				t.Errorf("Check(%s):\n got %v\nwant %v", tc.w, got, tc.want)
			}
		})
	}
	if k, ok := LookupKey(KeyMembershipGroup); !ok || k.Semconv != "none" {
		t.Errorf("LookupKey: %+v %v", k, ok)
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
