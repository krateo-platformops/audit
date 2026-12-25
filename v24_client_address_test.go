package audit

import (
	"os"
	"slices"
	"strings"
	"testing"

	"go.opentelemetry.io/otel/attribute"
)

// v0.24.0: krateo.request.client_address, the address of the client as a
// trusted edge established it.

var clientWriters = []Writer{WriterRequest, WriterGateway, WriterAction, WriterPAM}

// clientAddressCases: the value an Event names, what Emit writes (ok false: the
// key is omitted).
var clientAddressCases = []struct {
	name, in, want string
	ok             bool
}{
	{"ipv4", "203.0.113.7", "203.0.113.7", true},
	{"ipv4 mapped", "::ffff:203.0.113.7", "203.0.113.7", true},
	{"ipv4 mapped, hex form", "::ffff:cb00:7107", "203.0.113.7", true},
	{"ipv4 mapped, upper case", "::FFFF:203.0.113.7", "203.0.113.7", true},
	{"ipv6", "2001:db8::1", "2001:db8::1", true},
	{"ipv6 upper case", "2001:DB8::1", "2001:db8::1", true},
	{"ipv6 long form", "2001:0db8:0000:0000:0000:0000:0000:0001", "2001:db8::1", true},
	{"ipv6 loopback", "0:0:0:0:0:0:0:1", "::1", true},
	{"ipv6 with an embedded ipv4 that is not mapped", "::1.2.3.4", "::102:304", true},
	{"unspecified", "::", "::", true},
	{"port", "203.0.113.7:443", "", false},
	{"ipv6 and port", "[2001:db8::1]:443", "", false},
	{"brackets", "[2001:db8::1]", "", false},
	{"zone", "fe80::1%eth0", "", false},
	{"prefix length", "203.0.113.0/24", "", false},
	{"host name", "client.example", "", false},
	{"empty", "", "", false},
	{"two addresses", "203.0.113.7,198.51.100.1", "", false},
	{"two addresses, space", "203.0.113.7 198.51.100.1", "", false},
	{"leading space", " 203.0.113.7", "", false},
	{"trailing space", "203.0.113.7 ", "", false},
	{"trailing newline", "203.0.113.7\n", "", false},
	{"leading zeros", "203.000.113.007", "", false},
	{"one leading zero", "010.0.0.1", "", false},
	{"short ipv4", "203.0.113", "", false},
	{"out of range", "256.0.0.1", "", false},
}

func TestNormalizeClientAddress(t *testing.T) {
	for _, tc := range clientAddressCases {
		got, ok := NormalizeClientAddress(tc.in)
		if got != tc.want || ok != tc.ok {
			t.Errorf("%s: NormalizeClientAddress(%q) = %q, %v; want %q, %v", tc.name, tc.in, got, ok, tc.want, tc.ok)
		}
		// What it returns is always of the key's format.
		if ok && ValidValue(KeyClientAddress, got) != nil {
			t.Errorf("%s: %q normalises to %q, which Check refuses", tc.name, tc.in, got)
		}
	}
}

func TestKey_ClientAddress(t *testing.T) {
	if KeyClientAddress != "krateo.request.client_address" {
		t.Fatalf("KeyClientAddress = %q", KeyClientAddress)
	}
	k, ok := LookupKey(KeyClientAddress)
	if !ok || !k.Identity || k.Asserted || k.Format != FormatCanonicalIPAddress || k.Marker != "" || k.OnlyWhen != "" || k.Type != TypeString {
		t.Fatalf("LookupKey: %+v %v", k, ok)
	}
	for _, w := range Writers() {
		lvl := k.Writers[w].Level
		want := LevelOptional
		if w == WriterController {
			want = LevelNotApplicable
		}
		if lvl != want {
			t.Errorf("%s: level %v, want %v", w, lvl, want)
		}
		if k.Writers[w].Markable {
			t.Errorf("%s: the key is markable, absence is no gap", w)
		}
	}
	if !strings.Contains(k.Description, "never be filled from a header that a client can write") {
		t.Errorf("the description does not say where the value may not come from")
	}
}

func TestCheck_ClientAddress(t *testing.T) {
	rec := func(w Writer, v string) []attribute.KeyValue {
		return with(baseRecord(w), attribute.String(KeyClientAddress, v))
	}
	for _, w := range clientWriters {
		if got := Check(w, baseRecord(w)); len(got) != 0 {
			t.Errorf("%s: base record: %v", w, got)
		}
		if got := Check(w, rec(w, "203.0.113.7")); len(got) != 0 {
			t.Errorf("%s: allowed: %v", w, got)
		}
		for _, tc := range clientAddressCases {
			got := Check(w, rec(w, tc.in))
			switch {
			case tc.in == "":
				if !has(got, Violation{Key: KeyClientAddress, Reason: ReasonEmpty}) {
					t.Errorf("%s: empty: %v", w, got)
				}
			case tc.ok && tc.in == tc.want:
				if len(got) != 0 {
					t.Errorf("%s %s: %v", w, tc.name, got)
				}
			default: // invalid, or valid but not normalised
				if !has(got, Violation{Key: KeyClientAddress, Reason: ReasonBadFormat}) {
					t.Errorf("%s %s (%q): %v", w, tc.name, tc.in, got)
				}
			}
		}
		// absence is no gap: no missing, no incomplete
		if got := Check(w, baseRecord(w)); has(got, Violation{Key: KeyClientAddress, Reason: ReasonMissing}) || len(RequiredKeys(w, baseRecord(w))) > 0 && slices.Contains(RequiredKeys(w, baseRecord(w)), KeyClientAddress) {
			t.Errorf("%s: the key is required", w)
		}
		// a record carrying a number or a list is refused
		if got := Check(w, with(baseRecord(w), attribute.StringSlice(KeyClientAddress, []string{"203.0.113.7"}))); !has(got, Violation{Key: KeyClientAddress, Reason: ReasonBadType}) {
			t.Errorf("%s: a list: %v", w, got)
		}
	}
	// the controller never has it
	if got := Check(WriterController, rec(WriterController, "203.0.113.7")); !has(got, Violation{Key: KeyClientAddress, Reason: ReasonNotForWriter}) {
		t.Errorf("controller: %v", got)
	}
	// it is not source_ips: a plain address in source_ips stays as it was, and a
	// mapped one there is still valid (existing records stay valid).
	if got := Check(WriterRequest, with(baseRecord(WriterRequest), attribute.StringSlice(KeySourceIPs, []string{"::ffff:10.0.0.1", "2001:DB8::1"}))); len(got) != 0 {
		t.Errorf("source_ips: %v", got)
	}
}

func TestEmit_ClientAddress(t *testing.T) {
	for _, w := range []Writer{"", WriterRequest, WriterGateway, WriterAction, WriterPAM} {
		for _, tc := range clientAddressCases {
			var opts []Option
			if w != "" {
				opts = append(opts, WithWriter(w))
			}
			e, rec := newEmitter(t, opts...)
			ev := Event{Action: "call", Verb: "get", Outcome: OutcomeSuccess, UserName: "example-user", ActorClass: ClassHuman, ClientAddress: tc.in}
			e.Emit(spanCtx(t), ev)
			got := attrs(only(t, rec))
			v, present := got[KeyClientAddress]
			if present != tc.ok || (present && v.AsString() != tc.want) {
				t.Errorf("writer %q, %s (%q): written %v %q, want %v %q", w, tc.name, tc.in, present, v.AsString(), tc.ok, tc.want)
			}
			// never a marker: absence is no gap, and a refused value is not one
			if strings.Contains(got[KeyIncomplete].AsString(), "client") || strings.Contains(got[KeyIncomplete].AsString(), MarkerRefusedValue) && w != "" && w != WriterPAM {
				t.Errorf("writer %q, %s: incomplete = %q", w, tc.name, got[KeyIncomplete].AsString())
			}
		}
	}
}

// A record without the key is the record of v0.23.0: an empty ClientAddress
// writes nothing, marks nothing, and changes no other attribute.
func TestEmit_ClientAddressAbsentChangesNothing(t *testing.T) {
	for _, w := range []Writer{"", WriterRequest, WriterGateway, WriterAction, WriterPAM} {
		var opts []Option
		if w != "" {
			opts = append(opts, WithWriter(w))
		}
		ev := Event{Action: "call", Verb: "get", Outcome: OutcomeSuccess, UserName: "example-user", ActorClass: ClassHuman,
			RequestURI: "/call", SourceIPs: []string{"10.0.0.1"}}
		e1, r1 := newEmitter(t, opts...)
		e1.Emit(spanCtx(t), ev)
		without := attrs(only(t, r1))
		ev.ClientAddress = "203.0.113.7"
		e2, r2 := newEmitter(t, opts...)
		e2.Emit(spanCtx(t), ev)
		withIt := attrs(only(t, r2))
		if _, ok := without[KeyClientAddress]; ok {
			t.Errorf("%q: key written with no ClientAddress", w)
		}
		for k, v := range without {
			if k != KeyIncomplete && withIt[k].Emit() != v.Emit() {
				t.Errorf("%q: %s differs when the key is added", w, k)
			}
		}
		if len(withIt) != len(without)+1 {
			t.Errorf("%q: the key must be the only addition: %d vs %d", w, len(withIt), len(without))
		}
	}
}

// The strict writer's own rule for a value Check refuses: omit it. A record
// built by hand (not through Emit) goes through it too.
func TestStrictPAM_ClientAddress(t *testing.T) {
	for _, tc := range clientAddressCases {
		if tc.in == "" || (tc.ok && tc.in == tc.want) {
			continue
		}
		kept, refused := strictAttributes(WriterPAM, with(baseRecord(WriterPAM), attribute.String(KeyClientAddress, tc.in)))
		if slices.ContainsFunc(kept, func(kv attribute.KeyValue) bool { return string(kv.Key) == KeyClientAddress }) {
			t.Errorf("%s (%q): kept", tc.name, tc.in)
		}
		if !slices.Contains(refused, KeyClientAddress) {
			t.Errorf("%s (%q): not in refused: %v", tc.name, tc.in, refused)
		}
	}
	kept, refused := strictAttributes(WriterPAM, with(baseRecord(WriterPAM), attribute.String(KeyClientAddress, "203.0.113.7")))
	if !slices.ContainsFunc(kept, func(kv attribute.KeyValue) bool { return string(kv.Key) == KeyClientAddress }) || len(refused) != 0 {
		t.Errorf("a valid value: kept %v, refused %v", kept, refused)
	}
	// through the strict Emit: the Event's bad value is omitted and EmitChecked
	// has nothing to report.
	e, rec := newEmitter(t, WithWriter(WriterPAM))
	if err := e.EmitChecked(spanCtx(t), Event{Action: ActionPAMRequest, Verb: "get", Outcome: OutcomeSuccess, ClientAddress: "203.0.113.7:443"}); err != nil {
		var ee *EmitError
		if asEmitError(err, &ee) && slices.Contains(ee.Omitted, KeyClientAddress) {
			t.Errorf("a value Emit omits before the check is reported as refused: %v", err)
		}
	}
	if _, ok := attrs(only(t, rec))[KeyClientAddress]; ok {
		t.Error("strict pam wrote a port")
	}
}

func asEmitError(err error, target **EmitError) bool {
	e, ok := err.(*EmitError)
	if ok {
		*target = e
	}
	return ok
}

// The span and the ordinary log never carry it: it is identity data.
func TestClientAddress_IsIdentityData(t *testing.T) {
	var identity []string
	for _, k := range Keys() {
		if k.Identity {
			identity = append(identity, k.Name)
		}
	}
	if !slices.Contains(identity, KeyClientAddress) {
		t.Fatal("not an identity key")
	}
}

// source_ips keeps its rules; only its description changes.
func TestSourceIPs_RulesUnchanged(t *testing.T) {
	k, _ := LookupKey(KeySourceIPs)
	if k.Format != "" || k.Type != "string[]" || !k.Identity {
		t.Errorf("source_ips: %+v", k)
	}
	w := k.Writers[WriterPAM]
	if w.Level != LevelRequired || !w.Markable || w.Format != FormatIPAddress {
		t.Errorf("source_ips, pam: %+v", w)
	}
	for _, s := range []string{"TCP peer", "claims", KeyClientAddress} {
		if !strings.Contains(k.Description, s) {
			t.Errorf("the description does not mention %q", s)
		}
	}
}

// Version compatibility: the corpus of testdata/v0.23.0 (written by v0.23.0's
// own code, v20_diff_gen_test.go) is what the working tree says and writes,
// byte for byte, for a record without the key: Check, RequiredKeys, the gap
// markers and every Emit record (attributes, body, severity) of each writer.
// differentialAgainst compares the corpus with testdata/<tag>/differential.txt.
func differentialAgainst(t *testing.T, tag string) {
	b, err := os.ReadFile("testdata/" + tag + "/differential.txt")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{}
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		k, v, _ := strings.Cut(l, " ")
		want[k] = v
	}
	diffPathExcluded = nil
	got := diffCorpus(t, diffRecords, diffEvents, nil)
	if len(got) != 11 || len(want) != 11 {
		t.Fatalf("%d configurations here, %d in the file", len(got), len(want))
	}
	for k, w := range want {
		g := got[k]
		if len(g) == len(w) {
			// a record with an over-long list entry (v0.33.0, diffEventLongEntry) is outside the comparison
			var nb strings.Builder
			for i := 0; i+8 <= len(g); i += 8 {
				if g[i:i+8] == diffLongEntryMark {
					nb.WriteString(w[i : i+8])
				} else {
					nb.WriteString(g[i : i+8])
				}
			}
			g = nb.String()
		}
		if g != w {
			t.Errorf("%s differs from %s", k, tag)
			diffReport(t, k, w, g)
		}
		if strings.Count(w, "--------") > len(w)/8/4 {
			t.Errorf("%s: %d of %d records are outside the differential", k, strings.Count(w, "--------"), len(w)/8)
		}
	}
}

func TestDifferential_V0230(t *testing.T) { differentialAgainst(t, "v0.23.0") }

// For any value an Event names, Emit's record passes its own Check for every
// writer that may carry the key: the value is written normalised and valid, or
// omitted, and nothing is marked for it.
func FuzzEmit_ClientAddress(f *testing.F) {
	for _, tc := range clientAddressCases {
		f.Add(tc.in)
	}
	for _, v := range []string{"::ffff:0:0", "::ffff:0.0.0.0", "1::", "0::0", "::ffff:1.2.3.4%x", "\x00", "é", "1.2.3.4\u200b"} {
		f.Add(v)
	}
	f.Fuzz(func(t *testing.T, v string) {
		for _, w := range clientWriters {
			e, rec := newEmitter(t, WithWriter(w))
			e.Emit(spanCtx(t), Event{Action: "call", Verb: "get", Outcome: OutcomeSuccess, UserName: "example-user", ActorClass: ClassHuman, ClientAddress: v})
			got := attrs(only(t, rec))
			norm, ok := NormalizeClientAddress(v)
			g, here := got[KeyClientAddress]
			if here != ok || (here && g.AsString() != norm) {
				t.Fatalf("%s, %q: written %v %q, want %v %q", w, v, here, g.AsString(), ok, norm)
			}
			if here && !ValidCanonicalIPAddress(g.AsString()) {
				t.Fatalf("%s, %q: wrote %q, which Check refuses", w, v, g.AsString())
			}
		}
	})
}
