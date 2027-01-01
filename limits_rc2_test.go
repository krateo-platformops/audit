package audit

// The size limits of the groups of a person, of the chain of delegation, of a claim, and the
// guarantee of MaxRecordBytes (v0.33.0, second candidate).

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"go.opentelemetry.io/otel/attribute"
)

// threeByte is a character of three bytes in UTF-8.
const threeByte = "\u20ac"

func sumBytes(items []string) int {
	n := 0
	for _, s := range items {
		n += len(s) + listEntryOverhead
	}
	return n
}

func bindingWithPeople(more func(*Event)) Event {
	return bindingWrite("update", 200, func(e *Event) {
		e.UserName = "example-actor"
		if more != nil {
			more(e)
		}
	})
}

// A step of the chain above 512 bytes is cut, never left out: the person stays in the chain.
func TestRC2_DelegationEntryIsCutAndMarked(t *testing.T) {
	long := longValue(threeByte, 900)
	for _, w := range []Writer{WriterRequest, WriterController, ""} {
		a := emitAccess(t, w, bindingWithPeople(func(e *Event) {
			e.Delegation = []Link{{Class: ClassAgent, Subject: "example-agent"}, {Class: ClassHuman, Subject: long}, {Class: ClassHuman, Subject: "example-last"}}
			e.OnBehalfOf = long
		}))
		got := listIn(t, a, KeyDelegation)
		if len(got) != 3 {
			t.Fatalf("writer %q: %d steps, want 3 (none left out): %v", w, len(got), got)
		}
		if len(got[1]) > MaxAccessEntryBytes || len(got[1]) < MaxAccessEntryBytes-3 || !strings.HasPrefix(got[1], "human:") || !utf8.ValidString(got[1]) {
			t.Errorf("writer %q: the long step is %d bytes: %q", w, len(got[1]), got[1][:min(len(got[1]), 20)])
		}
		m := incompleteMarkers(a)
		if !slices.Contains(m, MarkerNameCut) || slices.Contains(m, MarkerValueLength) {
			t.Errorf("writer %q: markers %v, want name_cut and not value_length", w, m)
		}
		// on_behalf_of is a name of 4,096 bytes: a value of 900 bytes is kept whole
		if v, ok := valOf(a, KeyOnBehalfOf); !ok || v.AsString() != long {
			t.Errorf("writer %q: on_behalf_of is missing or was changed (%d bytes)", w, len(v.AsString()))
		}

	}
}

// 40 steps, each over the limit: the chain keeps its first steps and its last one (the subject), within its bytes.
func TestRC2_DelegationOfFortySteps(t *testing.T) {
	var steps []Link
	for i := 0; i < 40; i++ {
		steps = append(steps, Link{Class: ClassAgent, Subject: fmt.Sprintf("%02d%s", i, longValue("a", 5000))})
	}
	steps[39].Class = ClassHuman
	a := emitAccess(t, WriterRequest, bindingWithPeople(func(e *Event) { e.Delegation = steps }))
	got := listIn(t, a, KeyDelegation)
	if len(got) > MaxDelegationEntries || sumBytes(got) > MaxDelegationBytes {
		t.Errorf("%d steps, %d bytes", len(got), sumBytes(got))
	}
	if !strings.HasPrefix(got[0], "agent:00") || !strings.HasPrefix(got[len(got)-1], "human:39") {
		t.Errorf("the first and the last step must stay: %q ... %q", got[0][:10], got[len(got)-1][:10])
	}
	for i := 1; i < len(got)-1; i++ {
		if !strings.HasPrefix(got[i], fmt.Sprintf("agent:%02d", i)) {
			t.Fatalf("step %d is %q: the steps in the middle must be in order", i, got[i][:10])
		}
	}
	m := incompleteMarkers(a)
	if !slices.Contains(m, MarkerNameCut) || !slices.Contains(m, MarkerValueLeftOut) || slices.Contains(m, MarkerValueLength) {
		t.Errorf("markers %v, want name_cut and value_left_out, and not value_length", m)
	}
	if v, ok := valOf(a, KeyUserName); !ok || v.AsString() != "example-actor" {
		t.Errorf("user.name is missing")
	}
}

// 5,000 groups: the list keeps 32,768 bytes (more than 50 entries), the count says 5,000, and the
// groups the record names as the access basis come first even when they are the last groups.
func TestRC2_GroupsKeepTheAccessBasisAndAreCounted(t *testing.T) {
	var groups []string
	for i := 0; i < 5000; i++ {
		groups = append(groups, fmt.Sprintf("group-%05d", i))
	}
	for _, w := range []Writer{WriterRequest, WriterController, ""} {
		a := emitAccess(t, w, bindingWithPeople(func(e *Event) {
			e.UserRoles = groups
			e.AccessRecipients = []string{"Group/group-04999", "User/example-person", "Group/group-04998"}
			e.ImpersonatedUser = "example-impersonated"
			e.ImpersonatedRoles = groups
		}))
		for _, k := range []struct{ list, count string }{{KeyUserRoles, KeyUserRolesCount}, {KeyImpersonatedRoles, KeyImpersonatedRolesCount}} {
			got := listIn(t, a, k.list)
			if sumBytes(got) > MaxRolesBytes || len(got) <= MaxListEntries || sumBytes(got) < MaxRolesBytes-64 {
				t.Errorf("writer %q, %s: %d entries, %d bytes", w, k.list, len(got), sumBytes(got))
			}
			if n := intIn(t, a, k.count); n != 5000 {
				t.Errorf("writer %q, %s = %d, want 5000", w, k.count, n)
			}
			if k.list == KeyUserRoles && (got[0] != "group-04998" || got[1] != "group-04999") {
				t.Errorf("writer %q: the groups of the access basis are not first: %v", w, got[:3])
			}
		}
		if m := incompleteMarkers(a); !slices.Contains(m, MarkerRolesCut) || slices.Contains(m, MarkerValueLength) {
			t.Errorf("writer %q: markers %v, want roles_cut and not value_length", w, m)
		}
	}
}

// Groups that fit are untouched: no count key, no marker, in the order given.
func TestRC2_GroupsThatFitAreUntouched(t *testing.T) {
	var groups []string
	for i := 0; i < 300; i++ { // more than 50, within the bytes
		groups = append(groups, fmt.Sprintf("group-%05d", i))
	}
	a := emitAccess(t, WriterRequest, bindingWithPeople(func(e *Event) { e.UserRoles = groups }))
	if !slices.Equal(listIn(t, a, KeyUserRoles), groups) {
		t.Errorf("a list of groups that fits was changed")
	}
	if _, ok := valOf(a, KeyUserRolesCount); ok {
		t.Errorf("a count was written for a list that was not cut")
	}
	if m := incompleteMarkers(a); slices.Contains(m, MarkerValueLength) || slices.Contains(m, MarkerNameCut) {
		t.Errorf("markers %v for a record with nothing cut", m)
	}
}

// A group above 512 bytes is cut (a group that vanishes may be the one that gave the right).
func TestRC2_AGroupIsCutNotLeftOut(t *testing.T) {
	long := "long-" + longValue("a", 900)
	a := emitAccess(t, WriterRequest, bindingWithPeople(func(e *Event) { e.UserRoles = []string{"first", long, "last"} }))
	got := listIn(t, a, KeyUserRoles)
	if len(got) != 3 || len(got[1]) != MaxAccessEntryBytes || !strings.HasPrefix(got[1], "long-") {
		t.Errorf("groups: %d entries, the second %d bytes", len(got), len(got[1]))
	}
	if m := incompleteMarkers(a); !slices.Contains(m, MarkerNameCut) {
		t.Errorf("markers %v, want name_cut", m)
	}
	if _, ok := valOf(a, KeyUserRolesCount); ok {
		t.Errorf("a count was written for a list with every entry")
	}
}

// A claim is a JSON array of exactly three strings, whole or not at all: up to MaxClaimBytes it is kept
// as it is, above it it is not written, the record names value_left_out (never value_length) and
// krateo.audit.left_out_bytes has its length.
func TestRC2_AClaimIsWholeOrNotAtAll(t *testing.T) {
	claim := func(n int) string { return `["oidc","https://idp.example.com/` + longValue("a", n) + `","subject"]` }
	short, mid, over := claim(100), claim(5000), claim(10000)
	for _, c := range []string{short, mid, over} {
		if !ValidIdentityClaim(c) {
			t.Fatal("the test claims are not of the format")
		}
	}
	for _, w := range []Writer{WriterRequest, ""} {
		ev := Event{Action: "call", Verb: "get", Outcome: OutcomeSuccess, ServerAddress: "h", UserName: "example-actor", ActorClass: ClassHuman}
		for _, c := range []string{short, mid} {
			ev.IdentityClaim = c
			a := emitAccess(t, w, ev)
			if v, ok := valOf(a, KeyIdentityClaim); !ok || v.AsString() != c {
				t.Errorf("writer %q: a claim of %d bytes was changed or left out", w, len(c))
			}
			if m := incompleteMarkers(a); slices.Contains(m, MarkerValueLeftOut) || slices.Contains(m, MarkerValueLength) {
				t.Errorf("writer %q: markers %v for a claim that fits", w, m)
			}
		}
		ev.IdentityClaim = over
		b := emitAccess(t, w, ev)
		if _, ok := valOf(b, KeyIdentityClaim); ok {
			t.Errorf("writer %q: a claim above the limit was written", w)
		}
		if m := incompleteMarkers(b); !slices.Contains(m, MarkerValueLeftOut) || slices.Contains(m, MarkerValueLength) {
			t.Errorf("writer %q: markers %v, want value_left_out and not value_length", w, m)
		}
		if n := intIn(t, b, KeyLeftOutBytes); n != int64(len(over)) {
			t.Errorf("writer %q: left_out_bytes = %d, want %d", w, n, len(over))
		}
	}
}

// Every key of a format that is whole or not at all, over its limit: the key is gone, value_left_out is
// named and value_length is not. The test goes over the schema.
func TestRC2_EveryWholeKeyIsLeftOutNotCut(t *testing.T) {
	n := 0
	for _, k := range Keys() {
		lim, ok := wholeKey(k.Name)
		if !ok {
			continue
		}
		n++
		long := longValue("a", lim+10)
		out, longest := dropLongWhole([]attribute.KeyValue{attribute.String(k.Name, long), attribute.String(KeyAction, "call")})
		if len(out) != 1 || string(out[0].Key) != KeyAction || longest != len(long) {
			t.Errorf("%s (%s): %d attributes left, longest %d", k.Name, k.Format, len(out), longest)
		}
		short, _ := dropLongWhole([]attribute.KeyValue{attribute.String(k.Name, "a")})
		if len(short) != 1 {
			t.Errorf("%s: a short value was left out", k.Name)
		}
		// never cut afterwards
		attrs := []attribute.KeyValue{attribute.String(k.Name, long)}
		attrs, _ = dropLongWhole(attrs)
		if m := limitValues(attrs); len(m) != 0 || len(attrs) != 0 {
			t.Errorf("%s: limitValues acted on a value that was left out: %v", k.Name, m)
		}
	}
	if n < 20 {
		t.Errorf("only %d keys of a whole format found", n)
	}
}

// Every format of the schema says what a value that is too long becomes: cut, or whole or not at all.
func TestRC2_EveryFormatHasARule(t *testing.T) {
	for _, f := range Formats() {
		if _, ok := formatMayBeCut[f]; !ok {
			t.Errorf("format %s has no rule: may it be cut, or whole or not at all (formatMayBeCut)?", f)
		}
	}
	for f := range formatMayBeCut {
		if !slices.Contains(Formats(), f) {
			t.Errorf("formatMayBeCut names %s, which is no format", f)
		}
	}
}

// fitRecord marks what it cut by what it cut: a name as name_cut, a list of the source addresses
// as source_ips_cut, the rest as value_length.
func TestRC2_FitRecordNamesWhatItCut(t *testing.T) {
	var attrs []attribute.KeyValue
	for i := 0; i < 100; i++ {
		attrs = append(attrs, attribute.String(fmt.Sprintf("example.free.text.%03d", i), longValue("a", 2000)))
	}
	attrs = append(attrs, attribute.String(KeyReviewSubjectName, longValue("a", 2000)))
	var ips []string
	for i := 0; i < MaxSourceIPs; i++ {
		ips = append(ips, longValue("1", 400)+fmt.Sprintf("%02d", i))
	}
	attrs = append(attrs, attribute.StringSlice(KeySourceIPs, ips))
	if recordSize(attrs, 0) <= MaxRecordBytes {
		t.Fatalf("the test record is only %d bytes", recordSize(attrs, 0))
	}
	out, markers, _ := fitRecord(attrs, 100)
	for _, m := range []string{MarkerNameCut, MarkerValueLength, MarkerSourceIPsCut} {
		if !slices.Contains(markers, m) {
			t.Errorf("markers %v, want %s", markers, m)
		}
	}
	if n := recordSize(out, 100); n > MaxRecordBytes-recordReserve {
		t.Errorf("the record is %d bytes", n)
	}
	got, _ := valOf(out, KeySourceIPs)
	if g := got.AsStringSlice(); len(g) == 0 || g[len(g)-1] != ips[len(ips)-1] {
		t.Errorf("source_ips lost its last entry")
	}
}

// The protected values together are below MaxProtectedBytes, and with everything that is not protected
// left out the record is still below MaxRecordBytes. The test goes over the schema, so a protected key
// or a key of another type added later is counted.
func TestRC2_ProtectedValuesAreBelowTheirSum(t *testing.T) {
	sum, other := 0, 0
	for _, k := range Keys() {
		name := k.Name
		over := len(name) + attrOverhead
		switch {
		case name == KeyDelegation:
			sum += over + MaxDelegationBytes
		case protectedKey(name):
			c, ok := protectedCap(name)
			if !ok {
				t.Fatalf("%s is protected and has no cap", name)
			}
			if name == KeyIncomplete {
				c = 1024 // the markers: Emit adds them after the fit, within recordReserve
			}
			if k.Type == TypeString {
				sum += over + c
			} else {
				sum += over + 16 // an int or a bool
			}
		case k.Type == TypeString && StringLimit(name) > MaxValueBytes:
			sum += over + StringLimit(name) // a claim: whole, never touched by fitRecord
		case k.Type == TypeString || k.Type == TypeStringSlice:
			// not protected: fitRecord leaves it out when nothing else is enough
		default:
			other += over + 16
		}
	}
	// the legacy keys of the dual write that the schema does not list
	for _, name := range []string{KeyLegacyEndUserID, KeyLegacyOutcome} {
		if _, ok := LookupKey(name); !ok {
			c, _ := protectedCap(name)
			sum += len(name) + attrOverhead + c
		}
	}
	t.Logf("protected %d bytes (limit %d), other types %d", sum, MaxProtectedBytes, other)
	if sum > MaxProtectedBytes {
		t.Errorf("the protected values add up to %d bytes, above MaxProtectedBytes = %d", sum, MaxProtectedBytes)
	}
	if total := sum + other + MaxValueBytes + 64 + recordReserve; total > MaxRecordBytes {
		t.Errorf("protected %d + other %d + body %d + reserve %d = %d, above MaxRecordBytes %d", sum, other, MaxValueBytes, recordReserve, total, MaxRecordBytes)
	}
	// the constant itself leaves room for the rest, not only the sum of today
	if total := MaxProtectedBytes + other + MaxValueBytes + 64 + recordReserve; total > MaxRecordBytes {
		t.Errorf("MaxProtectedBytes %d + other %d + body %d + reserve %d = %d, above MaxRecordBytes %d", MaxProtectedBytes, other, MaxValueBytes, recordReserve, total, MaxRecordBytes)
	}
}

// Every text the caller can set at its longest (three-byte characters, then bytes that are no UTF-8), the
// lists full, 5,000 groups, 40 steps: the record is below MaxRecordBytes (measured after invalid bytes are
// made valid), every protected value is there, and a record with a cut value names a marker.
func TestRC2_TheRecordNeverPassesTheLimit(t *testing.T) {
	protected := []string{KeyUserName, KeyAction, KeyVerb, KeyOutcome, KeyAffectedUser, KeyOnBehalfOf, KeyObjectName, KeyServerAddress}
	for _, text := range []string{longValue(threeByte, 20000), strings.Repeat("\xff", 20000), longValue("a", 20000)} {
		var groups []string
		for i := 0; i < 5000; i++ {
			groups = append(groups, fmt.Sprintf("group-%05d", i))
		}
		var steps []Link
		for i := 0; i < 40; i++ {
			steps = append(steps, Link{Class: ClassAgent, Subject: text})
		}
		var ips, rec, before []string
		for i := 0; i < 100; i++ {
			ips = append(ips, longValue("1", 600))
			rec = append(rec, "User/"+longValue("a", 500))
			before = append(before, "Group/"+longValue("b", 500))
		}
		for _, w := range []Writer{WriterRequest, WriterController, ""} {
			ev := bindingWrite("update", 200, nil)
			rv := reflect.ValueOf(&ev).Elem()
			for i := 0; i < rv.NumField(); i++ {
				f := rv.Type().Field(i)
				switch f.Name {
				case "Action", "Verb", "Outcome", "Group", "Version", "Resource", "DenialReason", "HTTPMethod", "AccessBasis", "AccessRoleKind",
					"ActorClass", "RecordPhase", "ErrorType", "TimeSource", "ApprovalState", "ObjectScope", "AccessRoleName":
					continue
				}
				if f.Type.Kind() == reflect.String && f.IsExported() {
					rv.Field(i).SetString(text)
				}
			}
			ev.UserRoles, ev.ImpersonatedRoles, ev.Delegation, ev.SourceIPs = groups, groups, steps, ips
			ev.AccessRecipients, ev.AccessRecipientsBefore = rec, before
			e, recd, _ := newBareEmitter(t, WithWriter(w))
			e.Emit(spanCtx(t), ev)
			r := only(t, recd)
			var a []attribute.KeyValue
			r.WalkAttributes(func(kv attribute.KeyValue) bool { a = append(a, kv); return true })
			body := r.Body().AsString()
			if n := recordSize(a, len(body)); n > MaxRecordBytes {
				t.Errorf("writer %q: the record is %d bytes, above %d", w, n, MaxRecordBytes)
			}
			if len(body) > MaxValueBytes || !utf8.ValidString(body) {
				t.Errorf("writer %q: the body is %d bytes, valid %v", w, len(body), utf8.ValidString(body))
			}
			for _, kv := range a {
				if kv.Value.Type() == attribute.STRING && !utf8.ValidString(kv.Value.AsString()) {
					t.Errorf("writer %q: %s is not valid UTF-8", w, kv.Key)
				}
			}
			for _, k := range protected {
				if _, ok := valOf(a, k); !ok && !(w != WriterRequest && w != "" && k == KeyOnBehalfOf) {
					t.Errorf("writer %q: the protected key %s is missing", w, k)
				}
			}
			if m := incompleteMarkers(a); !slices.ContainsFunc(m, func(x string) bool {
				return x == MarkerValueLength || x == MarkerNameCut || x == MarkerValueLeftOut || x == MarkerRolesCut || x == MarkerSourceIPsCut || x == MarkerAccessListEntry
			}) {
				t.Errorf("writer %q: values were cut and the record names %v", w, m)
			}
		}
	}
}

// A key of the schema with a limit of its own is never above it: the roles, the delegation, every list.
func TestRC2_EveryListKeyHasItsRule(t *testing.T) {
	for _, k := range []string{KeyUserRoles, KeyImpersonatedRoles, KeyDelegation} {
		l := listLimitFor(k)
		if !l.cutEntry {
			t.Errorf("%s: an entry above %d bytes must be cut, not left out", k, MaxAccessEntryBytes)
		}
	}
	for _, k := range []string{KeyUserRoles, KeyImpersonatedRoles} {
		if l := listLimitFor(k); l.bytes != MaxRolesBytes || !l.priority {
			t.Errorf("%s: %+v", k, l)
		}
	}
	if l := listLimitFor(KeyDelegation); !l.keepEnds || l.bytes != MaxDelegationBytes || l.entries != MaxDelegationEntries {
		t.Errorf("delegation: %+v", l)
	}
	for _, k := range []string{KeyUserName, KeyOnBehalfOf, KeyDelegation, KeyServerAddress, KeyURLPath} {
		if !protectedKey(k) {
			t.Errorf("%s is not protected", k)
		}
	}
}

// Whatever is not in the record is value_left_out, and value_length is not named when nothing was only
// shortened: a list of the general rule, an access list above its total limit, the middle of a chain, the
// last resort of fitRecord.
func TestRC2_LeftOutIsNeverValueLength(t *testing.T) {
	var fields, recipients []string
	for i := 0; i < 80; i++ {
		fields = append(fields, fmt.Sprintf("field%03d", i))
		recipients = append(recipients, fmt.Sprintf("User/person%03d", i))
	}
	a := emitAccess(t, "", Event{Action: "call", Verb: "get", Outcome: OutcomeSuccess, ServerAddress: "h", UserName: "example-actor", ChangedFields: fields})
	if got := listIn(t, a, KeyChangedFields); len(got) != MaxListEntries {
		t.Errorf("changed_fields has %d entries", len(got))
	}
	b := emitAccess(t, WriterRequest, bindingWithPeople(func(e *Event) { e.AccessRecipients = recipients }))
	if n := intIn(t, b, KeyAccessRecipientsCount); n != 80 {
		t.Errorf("recipients_count = %d, want 80", n)
	}
	for name, rec := range map[string][]attribute.KeyValue{"changed_fields": a, "recipients": b} {
		if m := incompleteMarkers(rec); !slices.Contains(m, MarkerValueLeftOut) || slices.Contains(m, MarkerValueLength) {
			t.Errorf("%s: markers %v, want value_left_out and not value_length", name, m)
		}
	}
	// the last resort of fitRecord: more attributes than any cut can bring below the budget
	var attrs []attribute.KeyValue
	for i := 0; i < 2000; i++ {
		attrs = append(attrs, attribute.String(fmt.Sprintf("example.free.text.%04d", i), longValue("a", 1500)))
	}
	out, markers, _ := fitRecord(attrs, 100)
	if !slices.Contains(markers, MarkerValueLeftOut) || !slices.Contains(markers, MarkerValueLength) {
		t.Errorf("markers %v, want value_left_out (what was left out) and value_length (what was cut)", markers)
	}
	if n := recordSize(out, 100); n > MaxRecordBytes-recordReserve {
		t.Errorf("the record is %d bytes", n)
	}
}

// A protected value that is cut says who acted or on what: a shortened namespace, kind, group, resource,
// scope, verb or action is a wrong one, never "details shortened". Every Event field that is written as a
// protected string key (url.path apart), one byte above the limit of the key, through Emit: the record
// names name_cut, never value_length; a value of a format that is whole or not at all is not written, and
// the record names value_left_out.
func TestRC2_AProtectedValueThatIsCutIsNeverDetails(t *testing.T) {
	rt := reflect.TypeOf(Event{})
	tested := 0
	for field, keys := range eventFieldKeys {
		f, ok := rt.FieldByName(field)
		if strings.Contains(field, ".") || !ok || f.Type.Kind() != reflect.String {
			continue
		}
		pk := ""
		for _, k := range keys {
			if sp, found := LookupKey(k); found && sp.Type == TypeString && protectedKey(k) && k != KeyURLPath {
				pk = k
			}
		}
		if pk == "" {
			continue
		}
		c, _ := protectedCap(pk)
		sp, _ := LookupKey(pk)
		whole := sp.Format != "" && !formatMayBeCut[sp.Format]
		for _, w := range []Writer{"", WriterRequest} {
			ev := bindingWrite("update", 200, func(e *Event) { e.UserName = "example-actor" })
			reflect.ValueOf(&ev).Elem().FieldByName(field).SetString(longValue("a", c+1))
			a := emitAccess(t, w, ev)
			m := incompleteMarkers(a)
			if slices.Contains(m, MarkerValueLength) {
				t.Errorf("writer %q, %s (%s): a cut value of a protected key names value_length: %v", w, field, pk, m)
			}
			if whole {
				if _, present := valOf(a, pk); present {
					t.Errorf("writer %q, %s (%s): a value of a whole format above its limit was written", w, field, pk)
				}
				if !slices.Contains(m, MarkerValueLeftOut) {
					t.Errorf("writer %q, %s (%s): markers %v, want value_left_out", w, field, pk, m)
				}
				continue
			}
			if v, present := valOf(a, pk); present && len(v.AsString()) > c {
				t.Errorf("writer %q, %s (%s): %d bytes, above %d", w, field, pk, len(v.AsString()), c)
			}
			if slices.Contains(m, MarkerNameCut) {
				tested++
			}
		}
	}
	if tested < 20 {
		t.Errorf("only %d protected fields were cut and named name_cut", tested)
	}
}

// An access list cut at its total limit (entries or bytes) names value_left_out, written in ONE place
// (buildAccessList); an entry that could not be written names access_list_entry; both can apply. The
// length key is for one value left out and is not written for a list.
func TestRC2_AnAccessListAboveItsLimitNamesValueLeftOut(t *testing.T) {
	people := func(n int, pre string) []string {
		var out []string
		for i := 0; i < n; i++ {
			out = append(out, fmt.Sprintf("%s%04d", pre, i))
		}
		return out
	}
	perms := func(n int) []string {
		var out []string
		for i := 0; i < n; i++ {
			out = append(out, fmt.Sprintf("get example%d.example.org/resource%d", i, i))
		}
		return out
	}
	wide := func(n, size int) []string { // n distinct entries of exactly size bytes, "User/" included
		var out []string
		for i := 0; i < n; i++ {
			out = append(out, fmt.Sprintf("User/%s%04d", longValue("a", size-9), i))
		}
		return out
	}
	type tc struct {
		name        string
		ev          func() Event
		list, count string
		wantLen     int
		wantCount   int64
		wantLeft    bool
		wantEntry   bool
	}
	binding := func(set func(*Event)) func() Event {
		return func() Event { return bindingWrite("update", 200, set) }
	}
	role := func(set func(*Event)) func() Event {
		return func() Event {
			e := Event{Action: "call", Verb: "update", Group: "rbac.authorization.k8s.io", Resource: "clusterroles", Outcome: OutcomeSuccess, StatusCode: 200,
				AccessBasis: "result", ServerAddress: "h", AccessRulesAdded: []string{}, AccessRulesRemoved: []string{}}
			set(&e)
			return e
		}
	}
	bad := "not a recipient"
	cases := []tc{
		{"51 recipients", binding(func(e *Event) { e.AccessRecipients = people(51, "User/p") }), KeyAccessRecipients, KeyAccessRecipientsCount, 50, 51, true, false},
		{"50 recipients", binding(func(e *Event) { e.AccessRecipients = people(50, "User/p") }), KeyAccessRecipients, KeyAccessRecipientsCount, 50, 50, false, false},
		{"51 recipients before", binding(func(e *Event) { e.AccessRecipientsBefore = people(51, "Group/g") }), KeyAccessRecipientsBefore, KeyAccessRecipientsBeforeCount, 50, 51, true, false},
		{"50 recipients before", binding(func(e *Event) { e.AccessRecipientsBefore = people(50, "Group/g") }), KeyAccessRecipientsBefore, KeyAccessRecipientsBeforeCount, 50, 50, false, false},
		{"201 permissions added", role(func(e *Event) { e.AccessRulesAdded = perms(201) }), KeyAccessRulesAdded, KeyAccessRulesAddedCount, 200, 201, true, false},
		{"200 permissions added", role(func(e *Event) { e.AccessRulesAdded = perms(200) }), KeyAccessRulesAdded, KeyAccessRulesAddedCount, 200, 200, false, false},
		{"201 permissions removed", role(func(e *Event) { e.AccessRulesRemoved = perms(201) }), KeyAccessRulesRemoved, KeyAccessRulesRemovedCount, 200, 201, true, false},
		{"200 permissions removed", role(func(e *Event) { e.AccessRulesRemoved = perms(200) }), KeyAccessRulesRemoved, KeyAccessRulesRemovedCount, 200, 200, false, false},
		{"60 recipients, each too long", binding(func(e *Event) { e.AccessRecipients = wide(60, 600) }), KeyAccessRecipients, KeyAccessRecipientsCount, 0, 60, false, true},
		{"51 recipients, one not of the format", binding(func(e *Event) { e.AccessRecipients = append(people(50, "User/p"), bad) }), KeyAccessRecipients, KeyAccessRecipientsCount, 50, 51, false, true},
		{"52 recipients, one not of the format", binding(func(e *Event) { e.AccessRecipients = append(people(51, "User/p"), bad) }), KeyAccessRecipients, KeyAccessRecipientsCount, 50, 52, true, true},
	}
	for _, c := range cases {
		for _, w := range []Writer{WriterRequest, WriterController} {
			a := emitAccess(t, w, c.ev())
			m := incompleteMarkers(a)
			if got := listIn(t, a, c.list); len(got) != c.wantLen {
				t.Errorf("%s, writer %s: %d entries, want %d", c.name, w, len(got), c.wantLen)
			}
			if n := intIn(t, a, c.count); n != c.wantCount {
				t.Errorf("%s, writer %s: count %d, want %d", c.name, w, n, c.wantCount)
			}
			if slices.Contains(m, MarkerValueLeftOut) != c.wantLeft {
				t.Errorf("%s, writer %s: value_left_out %v, want %v (markers %v)", c.name, w, slices.Contains(m, MarkerValueLeftOut), c.wantLeft, m)
			}
			if slices.Contains(m, MarkerAccessListEntry) != c.wantEntry {
				t.Errorf("%s, writer %s: access_list_entry %v, want %v (markers %v)", c.name, w, slices.Contains(m, MarkerAccessListEntry), c.wantEntry, m)
			}
			if slices.Contains(m, MarkerValueLength) {
				t.Errorf("%s, writer %s: value_length is named: %v", c.name, w, m)
			}
			if _, ok := valOf(a, KeyLeftOutBytes); ok {
				t.Errorf("%s, writer %s: left_out_bytes is written for a list", c.name, w)
			}
		}
	}
	// the bytes limit, exactly: permissions of 250 bytes cost 256 each, 128 fill the 32,768 bytes
	fixed := func(n int) []string {
		var out []string
		for i := 0; i < n; i++ {
			out = append(out, fmt.Sprintf("get %s/bb%03d", longValue("a", 240), i))
		}
		return out
	}
	for _, c := range []struct {
		n, wantLen int
		wantLeft   bool
	}{{128, 128, false}, {129, 128, true}} {
		for _, w := range []Writer{WriterRequest, WriterController} {
			a := emitAccess(t, w, role(func(e *Event) { e.AccessRulesAdded = fixed(c.n) })())
			got := listIn(t, a, KeyAccessRulesAdded)
			m := incompleteMarkers(a)
			if len(got) != c.wantLen || slices.Contains(m, MarkerValueLeftOut) != c.wantLeft || slices.Contains(m, MarkerValueLength) || slices.Contains(m, MarkerAccessListEntry) {
				t.Errorf("%d permissions, writer %s: %d entries (want %d), markers %v (value_left_out wanted: %v)", c.n, w, len(got), c.wantLen, m, c.wantLeft)
			}
			if n := intIn(t, a, KeyAccessRulesAddedCount); n != int64(c.n) {
				t.Errorf("%d permissions, writer %s: count %d", c.n, w, n)
			}
			if _, ok := valOf(a, KeyLeftOutBytes); ok {
				t.Errorf("%d permissions, writer %s: left_out_bytes is written for a list", c.n, w)
			}
		}
	}
}

// A marker of a cut is written only for a key the record still has: the strict writers drop the groups of
// the impersonated person (their schema has no such key), so a list that the limits cut and the strict
// step then dropped names no roles_cut, no name_cut and no count.
func TestRC2_NoMarkerForAKeyTheRecordDoesNotHave(t *testing.T) {
	var groups []string
	for i := 0; i < 5000; i++ {
		groups = append(groups, fmt.Sprintf("group-%05d", i))
	}
	groups[10] = "long-" + longValue("a", 900) // an entry that is cut: name_cut for the list
	for _, w := range []Writer{WriterPAM, WriterIdentityProvider} {
		event := bindingWithPeople(func(e *Event) {
			e.ImpersonatedUser = "example-impersonated"
			e.ImpersonatedRoles = groups
		})
		event.Time = time.Now() // the identity provider refuses an event with no time
		a := emitAccess(t, w, event)
		// the control: a writer that writes the groups of the impersonated person names the marks, so
		// the filter is what keeps them out of the record above
		c := emitAccess(t, WriterRequest, event)
		if cm := incompleteMarkers(c); !slices.Contains(cm, MarkerRolesCut) || !slices.Contains(cm, MarkerNameCut) {
			t.Fatalf("the control (writer request) names %v: the marks to filter are not made", cm)
		}
		if _, ok := valOf(a, KeyImpersonatedRoles); ok {
			t.Fatalf("writer %q writes the groups of the impersonated person: this test has nothing to show", w)
		}
		m := incompleteMarkers(a)
		for _, bad := range []string{MarkerRolesCut, MarkerNameCut, MarkerValueLeftOut, MarkerValueLength} {
			if slices.Contains(m, bad) {
				t.Errorf("writer %q: marker %s for a list the record does not have (markers %v)", w, bad, m)
			}
		}
		for _, k := range []string{KeyImpersonatedRolesCount, KeyUserRolesCount} {
			if _, ok := valOf(a, k); ok {
				t.Errorf("writer %q: %s written for a list the record does not have", w, k)
			}
		}
	}
}

// An entry left out of a list sets the marker value_left_out and no number: left_out_bytes is for a
// value that is missing completely. A list of the general rule (here krateo.audit.changed_fields)
// keeps an entry of 512 bytes, leaves out one of 513 bytes (never cut), and leaves out the entries
// that do not fit in its 8,192 bytes: the marker each time, and never a number. Read from the
// finished record.
func TestRC2_EntriesLeftOutOfAListHaveNoNumber(t *testing.T) {
	short, edge, over := "short", strings.Repeat("a", MaxAccessEntryBytes), strings.Repeat("b", MaxAccessEntryBytes+1)
	var many []string
	for i := 0; i < 20; i++ {
		many = append(many, strings.Repeat("c", 500))
	}
	for _, c := range []struct {
		name   string
		in     []string
		want   []string
		marked bool
	}{
		{"512 bytes stays", []string{short, edge}, []string{short, edge}, false},
		{"513 bytes is left out", []string{short, over}, []string{short}, true},
		{"above the bytes of the list", many, many[:16], true},
	} {
		a := emitAccess(t, WriterRequest, bindingWithPeople(func(e *Event) { e.ChangedFields = c.in }))
		if got := listIn(t, a, KeyChangedFields); !slices.Equal(got, c.want) {
			t.Errorf("%s: %d entries kept, want %d", c.name, len(got), len(c.want))
		}
		m := incompleteMarkers(a)
		if slices.Contains(m, MarkerValueLeftOut) != c.marked {
			t.Errorf("%s: markers %v, want value_left_out %v", c.name, m, c.marked)
		}
		if slices.Contains(m, MarkerValueLength) {
			t.Errorf("%s: markers %v name value_length", c.name, m)
		}
		if _, ok := valOf(a, KeyLeftOutBytes); ok {
			t.Errorf("%s: %s was written for entries left out of a list", c.name, KeyLeftOutBytes)
		}
	}
}
