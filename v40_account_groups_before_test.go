package audit

import (
	"slices"
	"strings"
	"testing"

	"go.opentelemetry.io/otel/attribute"
)

// v0.40.0: the groups a local account had before an accepted update or patch are in the record, or the
// marker account_groups_before says that they are not known.

const markerGroupsBefore = "account_groups_before"

// withoutMarker is the record without one of its markers.
func withoutMarker(a []attribute.KeyValue, marker string) []attribute.KeyValue {
	left := slices.DeleteFunc(incompleteMarkers(a), func(m string) bool { return m == marker })
	out := without(a, KeyIncomplete)
	if len(left) > 0 {
		out = append(out, attribute.String(KeyIncomplete, strings.Join(left, ",")))
	}
	return out
}

// groupsBeforeReasons are the reasons Check or CheckStrict gives for the key.
func groupsBeforeReasons(vs []Violation) []Reason {
	var out []Reason
	for _, v := range vs {
		if v.Key == KeyAccountGroupsBefore {
			out = append(out, v.Reason)
		}
	}
	return out
}

func TestAccountGroupsBefore_KnownOrMarked(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*Event)
		marked bool
	}{
		{"an update, not known", func(e *Event) {}, true},
		{"a patch, not known", func(e *Event) { e.Verb = "patch" }, true},
		{"from the copy, not known", func(e *Event) { e.AccessBasis = "cached" }, true},
		{"an update, known", func(e *Event) { e.AccountGroupsBefore = []string{"b"} }, false},
		{"an update, known to be none", func(e *Event) { e.AccountGroupsBefore = []string{} }, false},
		{"a create", func(e *Event) { e.Verb, e.StatusCode = "create", 201 }, false},
		{"an update that created the account", func(e *Event) { e.StatusCode = 201 }, false},
		{"a subresource", func(e *Event) { e.Subresource = "status" }, false},
		{"a delete", func(e *Event) { e.Verb = "delete" }, false},
		{"many deleted at once", func(e *Event) { e.Verb = "deletecollection" }, false},
		{"a refusal", func(e *Event) {
			e.Outcome, e.StatusCode, e.AccessBasis = OutcomeDenied, 403, "requested"
		}, false},
		{"a failure", func(e *Event) { e.Outcome, e.StatusCode, e.AccessBasis = OutcomeFailure, 500, "requested" }, false},
		{"no basis", func(e *Event) { e.AccessBasis = "" }, true},
		{"nothing known at all", func(e *Event) { e.AccountGroups, e.AccessBasis = nil, "" }, true},
		{"no list handed over", func(e *Event) { e.AccountGroups = nil }, true},
		{"as asked for", func(e *Event) { e.AccessBasis, e.DryRun = "requested", true }, false},
		{"another resource", func(e *Event) { e.Resource = "groups" }, false},
	} {
		a := emitAccess(t, WriterRequest, accountWrite(func(e *Event) { e.AccountGroups = []string{"a"}; tc.change(e) }))
		if got := slices.Contains(incompleteMarkers(a), markerGroupsBefore); got != tc.marked {
			t.Errorf("%s: marked %v, want %v (%v)", tc.name, got, tc.marked, incompleteMarkers(a))
		}
		var want []Reason
		if tc.marked {
			want = []Reason{ReasonIncomplete} // a gap that is named
		}
		if got := groupsBeforeReasons(Check(WriterRequest, a)); !slices.Equal(got, want) {
			t.Errorf("%s: Check says %v, want %v", tc.name, got, want)
		}
		if got := groupsBeforeReasons(CheckStrict(WriterRequest, a)); !slices.Equal(got, want) {
			t.Errorf("%s: CheckStrict says %v, want %v", tc.name, got, want)
		}
		if has(Check(WriterRequest, a), vio(KeyIncomplete, ReasonBadFormat)) {
			t.Errorf("%s: the list of markers is refused: %v", tc.name, incompleteMarkers(a))
		}
	}
	// the controller writer has no such key, so no such gap
	if a := emitAccess(t, WriterController, accountWrite(func(e *Event) {})); slices.Contains(incompleteMarkers(a), markerGroupsBefore) {
		t.Errorf("the controller's record is marked: %v", incompleteMarkers(a))
	}
}

// A record written before v0.40.0 has neither the list nor the marker and stays valid; one that shows
// v0.40.0 must have one of them, and never both.
func TestAccountGroupsBefore_OldRecordsStayValid(t *testing.T) {
	a := emitAccess(t, WriterRequest, accountWrite(func(e *Event) { e.AccountGroups = []string{"a"} }))
	old := withoutMarker(a, markerGroupsBefore)
	if got := groupsBeforeReasons(Check(WriterRequest, old)); len(got) != 0 {
		t.Errorf("a record of before v0.40.0: %v", got)
	}
	missing := []Reason{ReasonMissing}
	if got := groupsBeforeReasons(CheckStrict(WriterRequest, old)); !slices.Equal(got, missing) {
		t.Errorf("CheckStrict: %v, want %v", got, missing)
	}
	newer := with(old, attribute.StringSlice(KeyClaimedAddresses, []string{"203.0.113.7"}))
	if got := groupsBeforeReasons(Check(WriterRequest, newer)); !slices.Equal(got, missing) {
		t.Errorf("a record with the claimed addresses: %v, want %v", got, missing)
	}
	cut := with(old, attribute.String(KeyIncomplete, MarkerClaimedAddressesCut))
	if got := groupsBeforeReasons(Check(WriterRequest, cut)); !slices.Equal(got, missing) {
		t.Errorf("a record with the mark of the claimed addresses: %v, want %v", got, missing)
	}
	both := with(a, attribute.StringSlice(KeyAccountGroupsBefore, []string{"b"}), attribute.Int64(KeyAccountGroupsBeforeCount, 1))
	if got := groupsBeforeReasons(Check(WriterRequest, both)); !slices.Equal(got, []Reason{ReasonMarkedButPresent}) {
		t.Errorf("the list and the marker: %v", got)
	}
}

// A writer that hands over no list of groups gets no basis, and both markers: the less is known, the
// more is marked.
func TestAccountGroupsBefore_NothingKnownAtAll(t *testing.T) {
	for _, basis := range []string{"", "result", "cached", "requested"} {
		a := emitAccess(t, WriterRequest, accountWrite(func(e *Event) { e.AccessBasis = basis }))
		if v, there := valOf(a, KeyAccessBasis); there {
			t.Errorf("basis %q: the record has the basis %s", basis, v.Emit())
		}
		for _, m := range []string{"account_groups", markerGroupsBefore} {
			if !slices.Contains(incompleteMarkers(a), m) {
				t.Errorf("basis %q: %s is not marked: %v", basis, m, incompleteMarkers(a))
			}
		}
	}
}

// With the code 201 the write created the account: there was no before, so a list that is handed over
// is not written, nor its count, its marker or a basis for it alone.
func TestAccountGroupsBefore_NoneWhenTheWriteCreatedTheAccount(t *testing.T) {
	before := func(e *Event) { e.AccountGroupsBefore = []string{"b"} }
	for _, verb := range []string{"create", "update", "patch"} {
		for _, groups := range [][]string{nil, {"a"}} {
			a := emitAccess(t, WriterRequest, accountWrite(func(e *Event) { before(e); e.Verb, e.StatusCode, e.AccountGroups = verb, 201, groups }))
			for _, k := range []string{KeyAccountGroupsBefore, KeyAccountGroupsBeforeCount} {
				if v, there := valOf(a, k); there {
					t.Errorf("%s, groups %q: %s is %s", verb, groups, k, v.Emit())
				}
			}
			if slices.Contains(incompleteMarkers(a), markerGroupsBefore) {
				t.Errorf("%s, groups %q: marked %v", verb, groups, incompleteMarkers(a))
			}
			if _, there := valOf(a, KeyAccessBasis); there != (groups != nil) {
				t.Errorf("%s, groups %q: the basis is there: %v", verb, groups, there)
			}
			if got := groupsBeforeReasons(CheckStrict(WriterRequest, a)); len(got) != 0 {
				t.Errorf("%s, groups %q: CheckStrict says %v", verb, groups, got)
			}
		}
	}
	// any other accepted write keeps what the writer knows
	for _, verb := range []string{"update", "patch", "delete"} {
		a := emitAccess(t, WriterRequest, accountWrite(func(e *Event) { before(e); e.Verb = verb }))
		if got := listIn(t, a, KeyAccountGroupsBefore); !slices.Equal(got, []string{"b"}) {
			t.Errorf("%s: the groups before are %q", verb, got)
		}
	}
}
