package audit

import (
	"slices"
	"testing"

	"go.opentelemetry.io/otel/attribute"
)

// v0.20.0: krateo.audit.target.group (identity-lifecycle#100), the group a
// membership action added the affected user to or removed them from.

func TestCheck_TargetGroup(t *testing.T) {
	v := func(k string, r Reason) Violation { return Violation{Key: k, Reason: r} }
	if KeyTargetGroup != "krateo.audit.target.group" {
		t.Fatalf("KeyTargetGroup = %q", KeyTargetGroup)
	}
	group := attribute.String(KeyTargetGroup, "/org-a/dev")
	for _, tc := range []struct {
		name  string
		w     Writer
		attrs []attribute.KeyValue
		want  []Violation
	}{
		{"on a controller record", WriterController, with(baseRecord(WriterController), group), nil},
		{"on a request record", WriterRequest, with(baseRecord(WriterRequest), group), nil},
		{"on an action record", WriterAction, with(baseRecord(WriterAction), group), nil},
		{"never on the gateway's hop record", WriterGateway, with(baseRecord(WriterGateway), group), []Violation{v(KeyTargetGroup, ReasonNotForWriter)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := Check(tc.w, tc.attrs); !slices.Equal(got, tc.want) {
				t.Errorf("Check(%s):\n got %v\nwant %v", tc.w, got, tc.want)
			}
		})
	}
	if k, ok := LookupKey(KeyTargetGroup); !ok || k.Semconv != "none" {
		t.Errorf("LookupKey: %+v %v", k, ok)
	}
}
