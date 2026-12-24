package audit

// v0.33.0: the right a write to a role binding or a role gave. Emit makes the
// lists the same way for every writer: repeats removed, sorted, cut, counted;
// an entry that does not fit is left out and counted, and the record says so.

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"testing"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

func bindingWrite(verb string, code int, more func(*Event)) Event {
	ev := Event{Action: "call", Verb: verb, Group: "rbac.authorization.k8s.io", Resource: "rolebindings", Outcome: OutcomeSuccess, StatusCode: code,
		AccessRoleKind: "ClusterRole", AccessRoleName: "example-role", AccessBasis: "result", ServerAddress: "h"}
	if more != nil {
		more(&ev)
	}
	return ev
}

func emitAccess(t *testing.T, w Writer, ev Event) []attribute.KeyValue {
	t.Helper()
	e, rec, _ := newBareEmitter(t, WithWriter(w))
	e.Emit(spanCtx(t), ev)
	var out []attribute.KeyValue
	r := only(t, rec)
	r.WalkAttributes(func(kv attribute.KeyValue) bool { out = append(out, kv); return true })
	return out
}

func valOf(a []attribute.KeyValue, k string) (attribute.Value, bool) {
	for _, kv := range a {
		if string(kv.Key) == k {
			return kv.Value, true
		}
	}
	return attribute.Value{}, false
}

func listIn(t *testing.T, a []attribute.KeyValue, k string) []string {
	t.Helper()
	v, ok := valOf(a, k)
	if !ok {
		t.Fatalf("%s is not in the record: %v", k, a)
	}
	return v.AsStringSlice()
}

func intIn(t *testing.T, a []attribute.KeyValue, k string) int64 {
	t.Helper()
	v, ok := valOf(a, k)
	if !ok {
		t.Fatalf("%s is not in the record", k)
	}
	return v.AsInt64()
}

func incompleteMarkers(a []attribute.KeyValue) []string {
	v, ok := valOf(a, KeyIncomplete)
	if !ok {
		return nil
	}
	return strings.Split(v.AsString(), ",")
}

// accessViolations are the violations Check reports on the keys of this work.
func accessViolations(a []attribute.KeyValue) []string {
	var out []string
	for _, v := range Check(WriterRequest, a) {
		if strings.HasPrefix(v.Key, "krateo.audit.access.") || strings.HasPrefix(v.Key, "krateo.audit.approval.") || v.Key == KeyAffectedUser || v.Key == KeyIncomplete {
			out = append(out, fmt.Sprintf("%s: %s", v.Key, v.Reason))
		}
	}
	return out
}

// A binding with an ordinary person and one name that cannot be written: the
// person is in the list, the count says 2, and the record names the marker.
func TestV33Access_OneUnrecordableNameNeverRemovesTheList(t *testing.T) {
	a := emitAccess(t, WriterRequest, bindingWrite("create", 201, func(e *Event) {
		e.AccessRecipients = []string{"ServiceAccount/no-namespace", "User/example-person"}
	}))
	if got := listIn(t, a, KeyAccessRecipients); !slices.Equal(got, []string{"User/example-person"}) {
		t.Errorf("recipients = %v, want the person alone", got)
	}
	if n := intIn(t, a, KeyAccessRecipientsCount); n != 2 {
		t.Errorf("recipients_count = %d, want the real number, 2", n)
	}
	if !slices.Contains(incompleteMarkers(a), MarkerAccessListEntry) {
		t.Errorf("markers = %v, want %s", incompleteMarkers(a), MarkerAccessListEntry)
	}
	if v := accessViolations(a); len(v) != 0 {
		t.Errorf("Check refuses the record: %v", v)
	}
}

func TestV33Access_RepeatsSortCutAndCount(t *testing.T) {
	var in []string
	for i := 99; i >= 0; i-- {
		in = append(in, fmt.Sprintf("Group/g%03d", i))
	}
	in = append(in, in[:10]...) // repeats
	a := emitAccess(t, WriterRequest, bindingWrite("create", 201, func(e *Event) { e.AccessRecipients = in }))
	got := listIn(t, a, KeyAccessRecipients)
	if len(got) != 50 || got[0] != "Group/g000" || got[49] != "Group/g049" || !slices.IsSorted(got) {
		t.Errorf("cut list = %d entries, first %q", len(got), got[0])
	}
	if n := intIn(t, a, KeyAccessRecipientsCount); n != 100 {
		t.Errorf("count = %d, want 100 (repeats removed, nothing cut from the count)", n)
	}
	if slices.Contains(incompleteMarkers(a), MarkerAccessListEntry) {
		t.Errorf("a cut list names the marker for an entry that was never lost")
	}
	if v := accessViolations(a); len(v) != 0 {
		t.Errorf("Check refuses the record: %v", v)
	}
}

func TestV33Access_NoneIsEmptyAndUnknownIsMarked(t *testing.T) {
	a := emitAccess(t, WriterRequest, bindingWrite("create", 201, func(e *Event) { e.AccessRecipients = []string{} }))
	if got := listIn(t, a, KeyAccessRecipients); len(got) != 0 {
		t.Errorf("none = %v", got)
	}
	if n := intIn(t, a, KeyAccessRecipientsCount); n != 0 {
		t.Errorf("none counts %d", n)
	}
	if v := accessViolations(a); len(v) != 0 {
		t.Errorf("Check refuses none: %v", v)
	}
	b := emitAccess(t, WriterRequest, bindingWrite("create", 201, nil))
	if _, ok := valOf(b, KeyAccessRecipients); ok {
		t.Errorf("an unknown list was written")
	}
	if !slices.Contains(incompleteMarkers(b), "access_recipients") {
		t.Errorf("unknown recipients are not marked: %v", incompleteMarkers(b))
	}
}

func TestV33Access_RolePermissionsWildcardFirst(t *testing.T) {
	ev := Event{Action: "call", Verb: "update", Group: "rbac.authorization.k8s.io", Resource: "clusterroles", Outcome: OutcomeSuccess, StatusCode: 200,
		AccessBasis: "result", ServerAddress: "h", AccessRoleKind: "ClusterRole", AccessRoleName: "example-role",
		AccessRulesAdded: []string{"get /pods", "get /pods", "* */*", "list apps/deployments", "not a permission"}, AccessRulesRemoved: []string{}}
	a := emitAccess(t, WriterRequest, ev)
	got := listIn(t, a, KeyAccessRulesAdded)
	if len(got) == 0 || !strings.Contains(got[0], "*") {
		t.Errorf("rules_added = %v, want the wildcard first", got)
	}
}

func TestV33Access_UpdateThatCreatedHasNoBefore(t *testing.T) {
	a := emitAccess(t, WriterRequest, bindingWrite("update", 201, func(e *Event) {
		e.AccessRecipients = []string{"Group/a"}
		e.AccessRecipientsBefore = []string{"Group/b"}
	}))
	if _, ok := valOf(a, KeyAccessRecipientsBefore); ok {
		t.Errorf("a binding created by an update has no copy from before")
	}
	b := emitAccess(t, WriterRequest, bindingWrite("update", 200, func(e *Event) {
		e.AccessRecipients = []string{"Group/a"}
		e.AccessRecipientsBefore = []string{"Group/b"}
	}))
	if got := listIn(t, b, KeyAccessRecipientsBefore); !slices.Equal(got, []string{"Group/b"}) {
		t.Errorf("before = %v", got)
	}
	if v := accessViolations(b); len(v) != 0 {
		t.Errorf("Check refuses the update: %v", v)
	}
}

func TestV33Access_DeleteAnswered404KnowsNothing(t *testing.T) {
	a := emitAccess(t, WriterRequest, bindingWrite("delete", 404, func(e *Event) {
		e.Outcome = OutcomeFailure
		e.AccessRecipients = []string{"Group/a"}
	}))
	for _, k := range []string{KeyAccessRoleKind, KeyAccessRoleName, KeyAccessRecipients, KeyAccessBasis} {
		if _, ok := valOf(a, k); ok {
			t.Errorf("%s written on a delete the server said was not there", k)
		}
	}
}

func TestV33Access_OtherWritersNeverWriteTheseKeys(t *testing.T) {
	a := emitAccess(t, WriterGateway, bindingWrite("create", 201, func(e *Event) { e.AccessRecipients = []string{"Group/a"} }))
	for _, kv := range a {
		if accessKeys[string(kv.Key)] {
			t.Errorf("the gateway writer wrote %s", kv.Key)
		}
	}
}

func TestV33Access_APersonAloneIsNamedAsAffected(t *testing.T) {
	a := emitAccess(t, WriterRequest, bindingWrite("create", 201, func(e *Event) {
		e.AccessRecipients = []string{"User/example-person"}
		e.AffectedUser = "example-person"
	}))
	if v := accessViolations(a); len(v) != 0 {
		t.Errorf("Check refuses: %v", v)
	}
	b := emitAccess(t, WriterRequest, bindingWrite("create", 201, func(e *Event) { e.AccessRecipients = []string{"User/example-person"} }))
	found := false
	for _, v := range Check(WriterRequest, b) {
		found = found || (v.Key == KeyAffectedUser)
	}
	if !found {
		t.Errorf("a binding for one person without the person named passes Check")
	}
}

func TestV33Access_BasisContradictingTheOutcomeIsRefused(t *testing.T) {
	a := emitAccess(t, WriterRequest, bindingWrite("create", 403, func(e *Event) {
		e.Outcome = OutcomeDenied
		e.AccessRecipients = []string{"Group/a"}
	}))
	found := false
	for _, v := range Check(WriterRequest, a) {
		found = found || v.Key == KeyAccessBasis
	}
	if !found {
		t.Errorf("basis result on a refusal passes Check")
	}
}

func TestV33Authentication_DelegatedTokenHasNoSecondFactorKeys(t *testing.T) {
	ev := Event{Action: "call", Verb: "get", Outcome: OutcomeSuccess, ServerAddress: "h", AuthenticationMethods: []string{"password", "otp"}, AuthenticationStepUp: true,
		OnBehalfOf: "example-subject"}
	a := emitAccess(t, WriterRequest, ev)
	for _, k := range []string{KeyAuthenticationMethods, KeyAuthenticationTime, KeyAuthenticationStepUp} {
		if _, ok := valOf(a, k); ok {
			t.Errorf("%s written for a delegated token", k)
		}
	}
	ev.OnBehalfOf = ""
	b := emitAccess(t, WriterRequest, ev)
	if _, ok := valOf(b, KeyAuthenticationMethods); !ok {
		t.Errorf("a person's token on a call has no methods")
	}
	ev.AuthenticationMethods = []string{"password", "password"}
	c := emitAccess(t, WriterRequest, ev)
	if _, ok := valOf(c, KeyAuthenticationMethods); ok || !slices.Contains(incompleteMarkers(c), "authentication_methods") {
		t.Errorf("a repeated value: key %v, markers %v", ok, incompleteMarkers(c))
	}
}

// Every verb the schema names is either a write of a binding or a role, or not:
// nothing falls between, so a verb the library does not know cannot raise nothing
// silently. deletecollection removes many bindings at once and is a write.
func TestV33Access_EveryVerbIsAWriteOrARead(t *testing.T) {
	spec, ok := LookupKey(KeyVerb)
	if !ok {
		t.Fatal("no verb key")
	}
	reads := []string{"get", "list", "watch", "head", "options", "post", "put"}
	for _, v := range spec.Values {
		w := accessBindingWriteOf("call", "rbac.authorization.k8s.io", "rolebindings", v)
		if w == slices.Contains(reads, v) {
			t.Errorf("verb %q: write=%v but listed as a read=%v", v, w, slices.Contains(reads, v))
		}
	}
	a := emitAccess(t, WriterRequest, bindingWrite("deletecollection", 200, func(e *Event) { e.AccessRecipients = []string{"Group/a"} }))
	for _, k := range []string{KeyAccessRoleKind, KeyAccessRecipients, KeyAccessBasis} {
		if _, ok := valOf(a, k); ok {
			t.Errorf("%s written for a deletecollection", k)
		}
	}
	if !slices.Contains(incompleteMarkers(a), "access_recipients") {
		t.Errorf("deletecollection recipients not marked: %v", incompleteMarkers(a))
	}
}

// An entry that starts with "/" or with a space is never recordable, in all four lists: it is left
// out, counted (distinct texts one each), marked access_list_entry, and its text appears nowhere in
// the record, the metrics or the logger.
func TestV33Access_EntriesStartingWithSlashOrSpaceAreNeverRecordable(t *testing.T) {
	const word = "zqxjvmadeupword"
	bad := []string{"/" + word + "/ns/name", " " + word + " get /pods", "/" + word, " " + word}
	cases := []struct {
		name  string
		ev    func(items []string) Event
		list  string
		count string
		good  string
	}{
		{"recipients", func(i []string) Event {
			return bindingWrite("create", 201, func(e *Event) { e.AccessRecipients = i })
		}, KeyAccessRecipients, KeyAccessRecipientsCount, "Group/ok"},
		{"recipients_before", func(i []string) Event {
			return bindingWrite("update", 200, func(e *Event) { e.AccessRecipients = []string{"Group/ok"}; e.AccessRecipientsBefore = i })
		}, KeyAccessRecipientsBefore, KeyAccessRecipientsBeforeCount, "Group/ok"},
		{"rules_added", func(i []string) Event {
			return Event{Action: "call", Verb: "update", Group: "rbac.authorization.k8s.io", Resource: "clusterroles", Outcome: OutcomeSuccess, StatusCode: 200,
				AccessBasis: "result", ServerAddress: "h", AccessRulesAdded: i, AccessRulesRemoved: []string{}}
		}, KeyAccessRulesAdded, KeyAccessRulesAddedCount, "get /pods"},
		{"rules_removed", func(i []string) Event {
			return Event{Action: "call", Verb: "update", Group: "rbac.authorization.k8s.io", Resource: "clusterroles", Outcome: OutcomeSuccess, StatusCode: 200,
				AccessBasis: "result", ServerAddress: "h", AccessRulesAdded: []string{}, AccessRulesRemoved: i}
		}, KeyAccessRulesRemoved, KeyAccessRulesRemovedCount, "get /pods"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var logs strings.Builder
			old := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
			t.Cleanup(func() { slog.SetDefault(old) })
			e, rec, reader := newBareEmitter(t, WithWriter(WriterRequest))
			items := append([]string{c.good, c.good}, bad...)
			items = append(items, bad[0]) // the same text twice counts once
			e.Emit(spanCtx(t), c.ev(items))
			var a []attribute.KeyValue
			r := only(t, rec)
			r.WalkAttributes(func(kv attribute.KeyValue) bool { a = append(a, kv); return true })
			if got := listIn(t, a, c.list); !slices.Equal(got, []string{c.good}) {
				t.Errorf("%s = %v, want only the recordable entry", c.list, got)
			}
			if n := intIn(t, a, c.count); n != 5 {
				t.Errorf("%s = %d, want 5 (one recordable, four distinct unrecordable)", c.count, n)
			}
			if !slices.Contains(incompleteMarkers(a), MarkerAccessListEntry) {
				t.Errorf("markers = %v, want %s", incompleteMarkers(a), MarkerAccessListEntry)
			}
			var rm metricdata.ResourceMetrics
			if err := reader.Collect(context.Background(), &rm); err != nil {
				t.Fatal(err)
			}
			whole := fmt.Sprintf("%v|%+v|%+v|%s", a, only(t, rec), rm, logs.String())
			if strings.Contains(whole, word) {
				t.Errorf("the text of an unrecordable entry appears in the output: %s", word)
			}
		})
	}
}
