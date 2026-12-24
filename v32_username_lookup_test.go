package audit

import (
	"slices"
	"testing"

	"go.opentelemetry.io/otel/attribute"
)

// username_lookup_not_allowed (v0.32.0) belongs to authn.username.lookup and
// to no other action; username_check_not_allowed, the check's reason, is
// refused on the lookup.
func TestV32_UsernameLookupNotAllowed(t *testing.T) {
	if DenialReasonUsernameLookupNotAllowed != "username_lookup_not_allowed" {
		t.Errorf("the constant is %q", DenialReasonUsernameLookupNotAllowed)
	}
	if got := ReasonActions(DenialReasonUsernameLookupNotAllowed); !slices.Equal(got, []string{ActionAuthnUsernameLookup}) {
		t.Errorf("ReasonActions = %v, want only authn.username.lookup", got)
	}
	if !slices.Contains(BoundReasons(), DenialReasonUsernameLookupNotAllowed) {
		t.Error("the reason is not among BoundReasons")
	}
	if ReasonActions(DenialReasonUsernameCheckNotAllowed) != nil {
		t.Error("the check's reason stays bound to no action")
	}

	refused := func(reason string) []attribute.KeyValue {
		ev := lookupEvent(OutcomeDenied)
		ev.DenialReason = reason
		return kvs(emitSession(t, ev))
	}
	onAction := func(rec []attribute.KeyValue, action string) []attribute.KeyValue {
		return with(rec, attribute.String(KeyAction, action))
	}
	unexpected := vio(KeyDenialReason, ReasonUnexpected)

	// the right row: the new reason on the lookup is clean
	right := refused(DenialReasonUsernameLookupNotAllowed)
	if vs := Check(WriterRequest, right); len(vs) != 0 {
		t.Errorf("username_lookup_not_allowed on the lookup: %v", vs)
	}
	if Holds(CondBoundReasonOffAction, right) {
		t.Error("bound_reason_off_action holds on the lookup's own reason")
	}
	// the wrong rows: the new reason on any other action, or on none
	for _, a := range []string{"authn.username.check", ActionAuthnLogout, ActionAuthnUsernameReserve, "authn.login", ""} {
		rec := onAction(right, a)
		if a == "" {
			rec = without(right, KeyAction)
		}
		if vs := Check(WriterRequest, rec); !has(vs, unexpected) {
			t.Errorf("username_lookup_not_allowed on %q is not reported: %v", a, vs)
		}
		if !Holds(CondBoundReasonOffAction, rec) {
			t.Errorf("bound_reason_off_action does not hold for it on %q", a)
		}
	}
	// the check's reason: refused on the lookup, still valid on the check
	wrong := refused(DenialReasonUsernameCheckNotAllowed)
	if vs := Check(WriterRequest, wrong); !has(vs, unexpected) {
		t.Errorf("username_check_not_allowed on the lookup is not reported: %v", vs)
	}
	if !Holds(CondBoundReasonOffAction, wrong) {
		t.Error("bound_reason_off_action does not hold for the check's reason on the lookup")
	}
	onCheck := onAction(wrong, "authn.username.check")
	if has(Check(WriterRequest, onCheck), unexpected) {
		t.Error("username_check_not_allowed on the check is reported")
	}
	if Holds(CondBoundReasonOffAction, onCheck) {
		t.Error("bound_reason_off_action holds for the check's reason on the check")
	}
}
