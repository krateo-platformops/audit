package audit

// v0.33.0: every value has a size limit. A string above MaxValueBytes is cut at a character
// boundary and the record names value_length; an entry of a list above MaxAccessEntryBytes is
// left out, never cut; a list stops at MaxAccessListBytes. Check reports a value above the limits
// only on a record that shows v0.33.0.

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

// fourByte is a character of four bytes in UTF-8.
const fourByte = "\U0001F600"

func TestCutBytes(t *testing.T) {
	for _, tc := range []struct {
		name, in string
		max      int
		want     string
	}{
		{"short", "abc", 4, "abc"},
		{"exact", "abcd", 4, "abcd"},
		{"ascii", "abcdef", 4, "abcd"},
		{"cut inside a four-byte character", fourByte + fourByte, 6, fourByte},
		{"cut after a whole character", fourByte + fourByte, 8, fourByte + fourByte},
		{"a percent sequence at the cut", "ab%2Fcd", 4, "ab"},
		{"a lone percent at the cut", "abc%2F", 4, "abc"},
		{"a whole percent sequence", "a%2Fcd", 4, "a%2F"},
	} {
		if got := cutBytes(tc.in, tc.max); got != tc.want {
			t.Errorf("%s: cutBytes(%q, %d) = %q, want %q", tc.name, tc.in, tc.max, got, tc.want)
		}
	}
	if MaxAccessEntryBytes != 512 || MaxAccessListBytes != 32768 || MaxValueBytes != 4096 {
		t.Errorf("the limits are %d, %d, %d: writers cut at 512, 32768 and 4096", MaxAccessEntryBytes, MaxAccessListBytes, MaxValueBytes)
	}
}

func TestLimits_AccessListEntries(t *testing.T) {
	fits := "User/" + strings.Repeat("a", MaxAccessEntryBytes-len("User/"))
	over := "User/" + strings.Repeat("b", MaxAccessEntryBytes-len("User/")+1)
	if len(fits) != MaxAccessEntryBytes || len(over) != MaxAccessEntryBytes+1 {
		t.Fatalf("test entries: %d and %d bytes", len(fits), len(over))
	}
	a := emitAccess(t, WriterRequest, bindingWrite("update", 200, func(e *Event) {
		e.AccessRecipients, e.AccessRecipientsBefore = []string{fits, over, "User/example-person"}, []string{}
	}))
	got := listIn(t, a, KeyAccessRecipients)
	if !slices.Equal(got, []string{fits, "User/example-person"}) {
		t.Errorf("recipients: %d entries, the long one must be left out and none cut", len(got))
	}
	if n := intIn(t, a, KeyAccessRecipientsCount); n != 3 {
		t.Errorf("recipients_count = %d, want 3 (the entry left out is counted)", n)
	}
	if !slices.Contains(incompleteMarkers(a), MarkerAccessListEntry) {
		t.Errorf("the marker %s is not written: %v", MarkerAccessListEntry, incompleteMarkers(a))
	}
	if slices.Contains(incompleteMarkers(a), MarkerValueLength) {
		t.Errorf("value_length is written for an entry the list already marks")
	}
	if v := accessViolations(a); len(v) != 0 {
		t.Errorf("Check: %v", v)
	}
	for _, s := range listIn(t, a, KeyAccessRecipients) {
		if strings.Contains(s, "bbbb") {
			t.Errorf("the text of the entry left out appears")
		}
	}

	// A list stops at 32,768 bytes, at the first entry that no longer fits; the count is the real one.
	var rules []string
	for i := 0; i < 200; i++ {
		rules = append(rules, fmt.Sprintf("get example%03d.example.org/%s", i, strings.Repeat("r", 350)))
	}
	c := emitAccess(t, WriterRequest, Event{Action: "call", Verb: "update", Group: "rbac.authorization.k8s.io", Resource: "clusterroles", Outcome: OutcomeSuccess,
		StatusCode: 200, AccessBasis: "result", ServerAddress: "h", AccessRulesAdded: rules, AccessRulesRemoved: []string{}})
	kept := listIn(t, c, KeyAccessRulesAdded)
	sum := 0
	for _, s := range kept {
		sum += len(s) + 6
	}
	if sum > MaxAccessListBytes || sum+len(rules[0])+6 <= MaxAccessListBytes {
		t.Errorf("rules_added: %d entries of %d bytes together, want the most that fit under %d", len(kept), sum, MaxAccessListBytes)
	}
	if n := intIn(t, c, KeyAccessRulesAddedCount); n != 200 {
		t.Errorf("rules_added_count = %d, want 200", n)
	}
	if !slices.Equal(kept, rules[:len(kept)]) {
		t.Errorf("rules_added is not the first entries of the sorted list")
	}
	if v := accessViolations(c); len(v) != 0 {
		t.Errorf("Check: %v", v)
	}
}

// A permission whose verb has 12,000 letters is too long, however many of them there are.
func TestLimits_LongVerbPermissions(t *testing.T) {
	var rules []string
	for i := 0; i < 200; i++ {
		rules = append(rules, fmt.Sprintf("%s example.org/resource%d", strings.Repeat("g", 12000), i))
	}
	c := emitAccess(t, WriterRequest, Event{Action: "call", Verb: "update", Group: "rbac.authorization.k8s.io", Resource: "clusterroles", Outcome: OutcomeSuccess,
		StatusCode: 200, AccessBasis: "result", ServerAddress: "h", AccessRulesAdded: rules, AccessRulesRemoved: []string{}})
	if kept := listIn(t, c, KeyAccessRulesAdded); len(kept) != 0 {
		t.Errorf("%d entries of 12,000 bytes were written", len(kept))
	}
	if n := intIn(t, c, KeyAccessRulesAddedCount); n != 200 {
		t.Errorf("rules_added_count = %d, want 200", n)
	}
	if !slices.Contains(incompleteMarkers(c), MarkerAccessListEntry) {
		t.Errorf("access_list_entry is not named: %v", incompleteMarkers(c))
	}
	if v := accessViolations(c); len(v) != 0 {
		t.Errorf("Check: %v", v)
	}
}

// longValue is n bytes of s repeated, cut to whole characters.
func longValue(char string, n int) string { return strings.Repeat(char, n/len(char)) }

func stringAttrsWithin(t *testing.T, a []attribute.KeyValue) {
	t.Helper()
	for _, kv := range a {
		switch kv.Value.Type() {
		case attribute.STRING:
			if s := kv.Value.AsString(); len(s) > MaxValueBytes || !utf8.ValidString(s) {
				t.Errorf("%s: %d bytes, valid %v", kv.Key, len(s), utf8.ValidString(s))
			}
		case attribute.STRINGSLICE:
			n := 0
			for _, s := range kv.Value.AsStringSlice() {
				n += len(s) + 6
				if len(s) > MaxAccessEntryBytes {
					t.Errorf("%s: an entry of %d bytes", kv.Key, len(s))
				}
			}
			if n > MaxAccessListBytes {
				t.Errorf("%s: %d bytes in all", kv.Key, n)
			}
		}
	}
}

func TestLimits_ALongValueIsCutAndMarked(t *testing.T) {
	for _, w := range []Writer{WriterRequest, WriterController, ""} {
		for _, char := range []string{"a", fourByte} {
			long := longValue(char, 5000)
			a := emitAccess(t, w, Event{Action: "call", Verb: "create", Outcome: OutcomeSuccess, StatusCode: 201, ServerAddress: "h",
				Group: "example.org", Version: "v1", Resource: "widgets", Namespace: "example-ns", ObjectName: long, RequestURI: "/apis/example.org/v1/" + long, URLPath: "/" + long})
			stringAttrsWithin(t, a)
			if !slices.Contains(incompleteMarkers(a), MarkerValueLength) {
				t.Errorf("writer %q, %q: value_length is not named: %v", w, char, incompleteMarkers(a))
			}
			if v, ok := valOf(a, KeyObjectName); !ok || len(v.AsString()) > MaxValueBytes || len(v.AsString()) < MaxValueBytes-3 {
				t.Errorf("writer %q, %q: the object name was cut to %d bytes", w, char, len(v.AsString()))
			}
			if w == "" {
				continue // Check judges a declared writer
			}
			for _, v := range Check(w, a) {
				if v.Reason == ReasonTooLong || v.Reason == ReasonInvalidUTF8 {
					t.Errorf("writer %q, %q: Check reports %v on a record Emit cut", w, char, v)
				}
			}
		}
	}
}

// A record with no long value carries no mark, and a value of exactly the limit is not cut.
func TestLimits_AValueAtTheLimitIsKept(t *testing.T) {
	at := longValue("a", MaxValueBytes)
	a := emitAccess(t, WriterRequest, Event{Action: "call", Verb: "create", Outcome: OutcomeSuccess, StatusCode: 201, ServerAddress: "h",
		Group: "example.org", Version: "v1", Resource: "widgets", ObjectName: at})
	if v, _ := valOf(a, KeyObjectName); v.AsString() != at {
		t.Errorf("a value of %d bytes was changed", MaxValueBytes)
	}
	if slices.Contains(incompleteMarkers(a), MarkerValueLength) {
		t.Errorf("value_length is named for a value that was kept")
	}
}

// The body of a record (Event.Message) has the same limit.
func TestLimits_TheBodyIsCut(t *testing.T) {
	e, rec, _ := newBareEmitter(t, WithWriter(""))
	e.Emit(spanCtx(t), Event{Action: "call", Verb: "get", Outcome: OutcomeSuccess, ServerAddress: "h", Message: longValue(fourByte, 20000)})
	r := only(t, rec)
	if n := len(r.Body().AsString()); n > MaxValueBytes || n < MaxValueBytes-3 {
		t.Errorf("the body is %d bytes", n)
	}
	var a []attribute.KeyValue
	r.WalkAttributes(func(kv attribute.KeyValue) bool { a = append(a, kv); return true })
	if !slices.Contains(incompleteMarkers(a), MarkerValueLength) {
		t.Errorf("value_length is not named for a body that was cut")
	}
}

// Every string field of the Event at 5,000 bytes, ASCII and four-byte characters: a value that was
// cut must not turn the record red in its own Check. A record may differ from the one with a short
// value only where the long value itself breaks its key's format or enum (as it did uncut).
func TestLimits_ACutValueDoesNotTurnTheRecordRed(t *testing.T) {
	// closed values: a long one is outside the set, as before, and decides what else is required.
	skip := map[string]bool{"Action": true, "Verb": true, "HTTPMethod": true, "Outcome": true, "DenialReason": true, "Group": true, "Resource": true,
		"RecordPhase": true, "TimeSource": true, "ErrorType": true, "AccessBasis": true, "ApprovalState": true, "AccessRoleKind": true, "ObjectScope": true,
		// its format (a name segment, 253) refuses it uncut as well, and then the role is not written
		"AccessRoleName": true}
	base := bindingWrite("update", 200, func(e *Event) { e.AccessRecipients = []string{"User/example-person"} })
	base.Version, base.Namespace, base.ObjectName = "v1", "example-ns", "example-binding"
	type target struct {
		name string
		set  func(*Event, string)
	}
	var targets []target
	rt := reflect.TypeOf(Event{})
	for i := 0; i < rt.NumField(); i++ {
		f := rt.Field(i)
		if f.Type.Kind() == reflect.String && f.IsExported() && !skip[f.Name] {
			idx := i
			targets = append(targets, target{f.Name, func(e *Event, v string) { reflect.ValueOf(e).Elem().Field(idx).SetString(v) }})
		}
		if f.Type == reflect.TypeOf(CauseRef{}) {
			for j := 0; j < f.Type.NumField(); j++ {
				if f.Type.Field(j).Type.Kind() == reflect.String {
					fi, fj := i, j
					targets = append(targets, target{f.Name + "." + f.Type.Field(j).Name, func(e *Event, v string) {
						reflect.ValueOf(e).Elem().Field(fi).Field(fj).SetString(v)
					}})
				}
			}
		}
	}
	if len(targets) < 40 {
		t.Fatalf("only %d string fields found", len(targets))
	}
	for _, w := range []Writer{WriterRequest, WriterController} {
		for _, tg := range targets {
			// what the same field says with a short value: a field that does not belong to the
			// writer, or that asks for others (a cause with a group and no version), says it
			// whatever its length.
			shortEv := base
			tg.set(&shortEv, "x")
			baseline := map[string]bool{}
			for _, v := range Check(w, emitAccess(t, w, shortEv)) {
				baseline[v.Key+"|"+string(v.Reason)] = true
			}
			for _, char := range []string{"a", fourByte} {
				ev := base
				tg.set(&ev, longValue(char, 5000))
				a := emitAccess(t, w, ev)
				stringAttrsWithin(t, a)
				for _, v := range Check(w, a) {
					if baseline[v.Key+"|"+string(v.Reason)] {
						continue
					}
					if v.Reason == ReasonBadFormat || v.Reason == ReasonBadEnum {
						continue
					}
					t.Errorf("writer %s, field %s at 5000 bytes of %q: new violation %v", w, tg.name, char, v)
				}
			}
		}
	}
}

func TestLimits_CheckJudgesOnlyARecordThatShowsV033(t *testing.T) {
	long := attribute.String(KeyObjectName, longValue("a", MaxValueBytes+1))
	plain := with(baseRecord(WriterRequest), long)
	has := func(vs []Violation, k string) bool {
		return slices.Contains(vs, Violation{Key: k, Reason: ReasonTooLong})
	}
	if has(Check(WriterRequest, plain), KeyObjectName) {
		t.Errorf("a record that shows no v0.33.0 is judged by the size limit")
	}
	if !has(CheckStrict(WriterRequest, plain), KeyObjectName) {
		t.Errorf("CheckStrict does not report a value above the limit")
	}
	signed := with(plain, attribute.Int64(KeyAccessRecipientsCount, 0))
	if !has(Check(WriterRequest, signed), KeyObjectName) {
		t.Errorf("a record that shows v0.33.0 is not judged by the size limit")
	}
	marked := with(plain, attribute.String(KeyIncomplete, MarkerValueLength))
	if !has(Check(WriterRequest, marked), KeyObjectName) {
		t.Errorf("a record that names value_length and still holds a long value is not reported")
	}
	atLimit := with(signed, attribute.String(KeyObjectName, longValue("a", MaxValueBytes)))
	if has(Check(WriterRequest, atLimit), KeyObjectName) {
		t.Errorf("a value at the limit is reported")
	}
	list := with(baseRecord(WriterRequest), attribute.StringSlice(KeyAccessRecipients, []string{"User/" + longValue("a", MaxAccessEntryBytes)}))
	if !has(CheckStrict(WriterRequest, list), KeyAccessRecipients) {
		t.Errorf("an entry of %d bytes is not reported", MaxAccessEntryBytes+5)
	}
	var many []string
	for i := 0; i < 70; i++ {
		many = append(many, fmt.Sprintf("User/%s%02d", longValue("a", 500), i))
	}
	big := with(baseRecord(WriterRequest), attribute.StringSlice(KeyAccessRecipients, many))
	if !has(CheckStrict(WriterRequest, big), KeyAccessRecipients) {
		t.Errorf("a list of %d entries is not reported", len(many))
	}
}

// The rule runs on every record: this is what it costs (compare with and without).
func BenchmarkEmit_Limits(b *testing.B) {
	ev := bindingWrite("update", 200, func(e *Event) { e.AccessRecipients = []string{"User/example-person"} })
	benchAccess(b, ev)
}

func TestLimits_SourceIPsKeepTheLastEntries(t *testing.T) {
	var ips []string
	for i := 0; i < 40; i++ {
		ips = append(ips, fmt.Sprintf("10.0.0.%d", i))
	}
	a := emitAccess(t, WriterRequest, Event{Action: "call", Verb: "get", Outcome: OutcomeSuccess, ServerAddress: "h", SourceIPs: ips})
	got := listIn(t, a, KeySourceIPs)
	if len(got) != MaxSourceIPs || !slices.Equal(got, ips[len(ips)-MaxSourceIPs:]) {
		t.Errorf("source_ips: %d entries, want the last %d in order", len(got), MaxSourceIPs)
	}
	if m := incompleteMarkers(a); !slices.Contains(m, MarkerSourceIPsCut) || slices.Contains(m, MarkerValueLength) {
		t.Errorf("markers %v, want source_ips_cut and not value_length", m)
	}
	// by bytes: 30 entries of 100 bytes are 3,000 bytes, above 2,048
	var wide []string
	for i := 0; i < 30; i++ {
		wide = append(wide, fmt.Sprintf("%s%02d", strings.Repeat("1", 98), i))
	}
	b := emitAccess(t, WriterRequest, Event{Action: "call", Verb: "get", Outcome: OutcomeSuccess, ServerAddress: "h", SourceIPs: wide})
	got = listIn(t, b, KeySourceIPs)
	n := 0
	for _, s := range got {
		n += len(s) + 6
	}
	if n > MaxSourceIPsBytes || len(got) == 0 || got[len(got)-1] != wide[len(wide)-1] || !slices.Equal(got, wide[len(wide)-len(got):]) {
		t.Errorf("source_ips by bytes: %d entries, %d bytes; the last entry must stay and the tail be contiguous", len(got), n)
	}
	// a list within the limits is not touched and not marked
	c := emitAccess(t, WriterRequest, Event{Action: "call", Verb: "get", Outcome: OutcomeSuccess, ServerAddress: "h", SourceIPs: ips[:3]})
	if !slices.Equal(listIn(t, c, KeySourceIPs), ips[:3]) || slices.Contains(incompleteMarkers(c), MarkerSourceIPsCut) {
		t.Errorf("a short source_ips was changed or marked")
	}
}

// Every list of strings in the schema has a limit in entries and bytes, so that a key added later
// cannot slip through: the test goes over the schema.
func TestLimits_EveryListKeyHasALimit(t *testing.T) {
	n := 0
	for _, k := range Keys() {
		if k.Type != TypeStringSlice {
			continue
		}
		n++
		var items []string
		for i := 0; i < 300; i++ {
			items = append(items, fmt.Sprintf("%s%03d", strings.Repeat("a", 300), i))
		}
		entries, bytes := ListLimit(k.Name)
		if entries <= 0 || bytes <= 0 || entries > MaxRolesEntries || bytes > MaxAccessListBytes {
			t.Errorf("%s: limit of %d entries and %d bytes", k.Name, entries, bytes)
		}
		if _, own := listLimits[k.Name]; !own && (entries != MaxListEntries || bytes != MaxListBytes) {
			t.Errorf("%s has no rule of its own and not the general limit", k.Name)
		}
		attrs := []attribute.KeyValue{attribute.StringSlice(k.Name, items)}
		markers := limitValues(attrs)
		got := attrs[0].Value.AsStringSlice()
		sum := 0
		for _, s := range got {
			sum += len(s) + 6
		}
		if len(got) > entries || sum > bytes || len(got) == 0 {
			t.Errorf("%s: %d entries and %d bytes after the limit (%d, %d)", k.Name, len(got), sum, entries, bytes)
		}
		if len(markers) != 1 || markers[0] != listLimitFor(k.Name).marker {
			t.Errorf("%s: markers %v, want %s", k.Name, markers, listLimitFor(k.Name).marker)
		}
		if listLimitFor(k.Name).keepLast {
			if got[len(got)-1] != items[len(items)-1] {
				t.Errorf("%s: the last entry is not kept", k.Name)
			}
		} else if got[0] != items[0] {
			t.Errorf("%s: the first entry is not kept", k.Name)
		}
		if !valueTooLong(k.Name, attribute.StringSliceValue(items)) {
			t.Errorf("%s: Check would not report the list uncut", k.Name)
		}
	}
	if n < 8 {
		t.Errorf("only %d list keys found", n)
	}
	for k := range listLimits {
		if s, ok := LookupKey(k); !ok || s.Type != TypeStringSlice {
			t.Errorf("listLimits names %s, which is no list key", k)
		}
	}
}

// The net: with every field long and every list full, the record is at most MaxRecordBytes, and
// what says who did what to which object is left as it was.
func TestLimits_TheRecordFitsAndTheProtectedKeysStay(t *testing.T) {
	skip := map[string]bool{"Action": true, "Verb": true, "HTTPMethod": true, "Outcome": true, "DenialReason": true, "Group": true, "Resource": true,
		"RecordPhase": true, "TimeSource": true, "ErrorType": true, "AccessBasis": true, "ApprovalState": true, "AccessRoleKind": true, "ObjectScope": true,
		"UserName": true, "AffectedUser": true, "ObjectName": true}
	ev := bindingWrite("update", 200, nil)
	ev.UserName, ev.AffectedUser, ev.ObjectName, ev.Version, ev.Namespace = "example-actor", "example-person", "example-binding", "v1", "example-ns"
	rv := reflect.ValueOf(&ev).Elem()
	for i := 0; i < rv.NumField(); i++ {
		f := rv.Type().Field(i)
		if f.Type.Kind() == reflect.String && f.IsExported() && !skip[f.Name] {
			rv.Field(i).SetString(longValue("a", 5000))
		}
	}
	var rec, before, ips []string
	for j := 0; j < 60; j++ {
		rec = append(rec, fmt.Sprintf("User/%s%04d", strings.Repeat("a", 500), j))
		before = append(before, fmt.Sprintf("Group/%s%04d", strings.Repeat("b", 500), j))
	}
	for j := 0; j < 100; j++ {
		ips = append(ips, fmt.Sprintf("%s%03d", strings.Repeat("1", 300), j))
	}
	ev.AccessRecipients, ev.AccessRecipientsBefore, ev.SourceIPs = rec, before, ips
	ev.AccessBasis = "result"
	for _, w := range []Writer{WriterRequest, WriterController} {
		a := emitAccess(t, w, ev)
		if n := recordSize(a, MaxValueBytes); n > MaxRecordBytes {
			t.Errorf("writer %s: the record is %d bytes, above %d", w, n, MaxRecordBytes)
		}
		stringAttrsWithin(t, a)
		for k, want := range map[string]string{KeyAction: "call", KeyVerb: "update", KeyOutcome: OutcomeSuccess, KeyObjectName: "example-binding"} {
			if v, ok := valOf(a, k); !ok || (k != KeyObjectName && v.AsString() != want) {
				t.Errorf("writer %s: %s = %v, want %s", w, k, v, want)
			}
		}
		if !slices.Contains(incompleteMarkers(a), MarkerValueLength) {
			t.Errorf("writer %s: value_length is not named: %v", w, incompleteMarkers(a))
		}
	}
}

// A name that was cut says so: the record names name_cut, and the name is never taken for the
// name of anybody.
func TestLimits_ACutNameIsMarked(t *testing.T) {
	long := longValue("a", 5000)
	a := emitAccess(t, WriterRequest, Event{Action: "call", Verb: "get", Outcome: OutcomeSuccess, ServerAddress: "h", Group: "example.org", Version: "v1", Resource: "widgets",
		ObjectName: long, AffectedUser: long})
	if m := incompleteMarkers(a); !slices.Contains(m, MarkerNameCut) {
		t.Errorf("a cut name does not name name_cut: %v", m)
	}
	// a free text is only value_length
	b := emitAccess(t, WriterRequest, Event{Action: "call", Verb: "get", Outcome: OutcomeSuccess, ServerAddress: "h", RequestURI: "/" + long})
	if m := incompleteMarkers(b); slices.Contains(m, MarkerNameCut) || !slices.Contains(m, MarkerValueLength) {
		t.Errorf("a cut URI: %v, want value_length and no name_cut", m)
	}
	for _, k := range []string{KeyUserName, KeyAffectedUser, KeyObjectName, KeyCauseName, KeyServerAddress, KeyNamespace, KeyReviewSubjectName, KeyMembershipGroup} {
		if !nameKey(k) {
			t.Errorf("%s is a name and is not treated as one", k)
		}
	}
	for _, k := range []string{KeyURLPath, KeyRequestURI, KeyVerb, KeyAction} {
		if nameKey(k) {
			t.Errorf("%s is no name", k)
		}
	}
}

// Every text the caller can set is limited: each string field of the Event and of the cause, none
// left out, at 5,000 bytes, ASCII and four-byte characters. A text with no rule makes this red.
func TestLimits_EveryTextTheCallerSetsIsLimited(t *testing.T) {
	var setters []struct {
		name string
		set  func(*Event, string)
	}
	rt := reflect.TypeOf(Event{})
	for i := 0; i < rt.NumField(); i++ {
		f := rt.Field(i)
		idx := i
		if f.Type.Kind() == reflect.String && f.IsExported() {
			setters = append(setters, struct {
				name string
				set  func(*Event, string)
			}{f.Name, func(e *Event, v string) { reflect.ValueOf(e).Elem().Field(idx).SetString(v) }})
		}
		if f.Type == reflect.TypeOf(CauseRef{}) {
			for j := 0; j < f.Type.NumField(); j++ {
				if f.Type.Field(j).Type.Kind() == reflect.String {
					fj := j
					setters = append(setters, struct {
						name string
						set  func(*Event, string)
					}{f.Name + "." + f.Type.Field(j).Name, func(e *Event, v string) { reflect.ValueOf(e).Elem().Field(idx).Field(fj).SetString(v) }})
				}
			}
		}
	}
	if len(setters) < 60 {
		t.Fatalf("only %d text fields found", len(setters))
	}
	for _, w := range []Writer{WriterRequest, WriterController, WriterAction, WriterGateway, WriterPAM, WriterIdentityProvider, ""} {
		for _, st := range setters {
			for _, char := range []string{"a", fourByte} {
				ev := bindingWrite("update", 200, nil)
				ev.UserName, ev.Version = "example-actor", "v1"
				if w == WriterIdentityProvider {
					ev.Time = time.Now() // that writer refuses an event with no time before any record is made
				}
				st.set(&ev, longValue(char, 5000))
				e, rec, _ := newBareEmitter(t, WithWriter(w))
				e.Emit(spanCtx(t), ev)
				if len(rec.records) != 1 {
					// every event gives exactly one record, whatever the length of its texts
					t.Errorf("writer %q, field %s at 5000 bytes: %d records, want 1", w, st.name, len(rec.records))
					continue
				}
				r := only(t, rec)
				var a []attribute.KeyValue
				r.WalkAttributes(func(kv attribute.KeyValue) bool { a = append(a, kv); return true })
				stringAttrsWithin(t, a)
				if n := len(r.Body().AsString()); n > MaxValueBytes {
					t.Errorf("writer %q, field %s: the body is %d bytes", w, st.name, n)
				}
			}
		}
	}
}

// A schema key of type string has the rule, whatever its name: limitValues cuts it.
func TestLimits_EverySchemaStringKeyIsLimited(t *testing.T) {
	n := 0
	for _, k := range Keys() {
		if k.Type != TypeString {
			continue
		}
		n++
		attrs := []attribute.KeyValue{attribute.String(k.Name, longValue("a", StringLimit(k.Name)+1000))}
		markers := limitValues(attrs)
		if len(attrs[0].Value.AsString()) > StringLimit(k.Name) || len(markers) != 1 {
			t.Errorf("%s: %d bytes after the limit, markers %v", k.Name, len(attrs[0].Value.AsString()), markers)
		}
		if want := MarkerValueLength; cutIsName(k.Name) {
			if markers[0] != MarkerNameCut {
				t.Errorf("%s is a name: markers %v", k.Name, markers)
			}
		} else if markers[0] != want {
			t.Errorf("%s: markers %v", k.Name, markers)
		}
	}
	if n < 100 {
		t.Errorf("only %d string keys found", n)
	}
}
