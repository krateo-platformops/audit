package audit

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"go.opentelemetry.io/otel/attribute"
)

// v0.40.0: krateo.request.claimed_addresses, the addresses named by a request's headers, apart from
// the address of the connection in krateo.request.source_ips.

func request(remote string, header http.Header) *http.Request {
	return &http.Request{RemoteAddr: remote, Header: header}
}

// addressList is n different addresses, 10.0.0.0 and the following ones.
func addressList(n int) []string {
	var out []string
	for i := 0; i < n; i++ {
		out = append(out, fmt.Sprintf("10.%d.%d.%d", i>>16, i>>8&255, i&255))
	}
	return out
}

func TestRequestAddresses(t *testing.T) {
	const ff, rip = "X-Forwarded-For", "X-Real-Ip"
	for _, tc := range []struct {
		name       string
		remote     string
		header     http.Header
		connection string
		claimed    []string
	}{
		{"no header", "192.0.2.10:4711", nil, "192.0.2.10", nil},
		{"empty header", "192.0.2.10:4711", http.Header{ff: {""}, rip: {""}}, "192.0.2.10", nil},
		{"only separators", "192.0.2.10:4711", http.Header{ff: {" , ,,"}}, "192.0.2.10", nil},
		{"one address", "192.0.2.10:4711", http.Header{ff: {"203.0.113.7"}}, "192.0.2.10", []string{"203.0.113.7"}},
		{"a chain keeps its order", "192.0.2.10:4711", http.Header{ff: {"203.0.113.7, 198.51.100.4,10.0.0.1"}}, "192.0.2.10", []string{"203.0.113.7", "198.51.100.4", "10.0.0.1"}},
		{"a repeated address is kept", "192.0.2.10:4711", http.Header{ff: {"203.0.113.7, 203.0.113.7"}}, "192.0.2.10", []string{"203.0.113.7", "203.0.113.7"}},
		{"every line is read", "192.0.2.10:4711", http.Header{ff: {"203.0.113.7, 198.51.100.4", "10.0.0.1", "", "10.0.0.2"}}, "192.0.2.10", []string{"203.0.113.7", "198.51.100.4", "10.0.0.1", "10.0.0.2"}},
		{"X-Real-Ip alone", "192.0.2.10:4711", http.Header{rip: {"203.0.113.7"}}, "192.0.2.10", []string{"203.0.113.7"}},
		{"X-Real-Ip comes last", "192.0.2.10:4711", http.Header{ff: {"203.0.113.7"}, rip: {"198.51.100.4"}}, "192.0.2.10", []string{"203.0.113.7", "198.51.100.4"}},
		{"X-Real-Ip already there", "192.0.2.10:4711", http.Header{ff: {"203.0.113.7, 198.51.100.4"}, rip: {"203.0.113.7"}}, "192.0.2.10", []string{"203.0.113.7", "198.51.100.4"}},
		{"X-Real-Ip there in another form", "192.0.2.10:4711", http.Header{ff: {"2001:db8::1"}, rip: {"2001:0DB8:0:0:0:0:0:1"}}, "192.0.2.10", []string{"2001:db8::1"}},
		{"two lines of X-Real-Ip: the first", "192.0.2.10:4711", http.Header{rip: {"203.0.113.7", "198.51.100.4"}}, "192.0.2.10", []string{"203.0.113.7"}},
		{"two addresses in X-Real-Ip: none", "192.0.2.10:4711", http.Header{ff: {"10.0.0.1"}, rip: {"203.0.113.7, 198.51.100.4"}}, "192.0.2.10", []string{"10.0.0.1"}},
		{"X-Real-Ip with a port, already there", "192.0.2.10:4711", http.Header{ff: {"203.0.113.7"}, rip: {" 203.0.113.7:443 "}}, "192.0.2.10", []string{"203.0.113.7"}},
		{"an entry equal to the connection stays", "192.0.2.10:4711", http.Header{ff: {"192.0.2.10"}}, "192.0.2.10", []string{"192.0.2.10"}},
		{"IPv6", "[2001:db8::10]:4711", http.Header{ff: {"2001:DB8:0:0::7, ::ffff:203.0.113.7"}}, "2001:db8::10", []string{"2001:db8::7", "203.0.113.7"}},
		{"the connection is an IPv4-mapped address", "[::ffff:192.0.2.10]:4711", nil, "192.0.2.10", nil},
		{"the connection has a zone", "[fe80::1%eth0]:4711", nil, "fe80::1", nil},
		{"the connection has no port", "192.0.2.10", nil, "192.0.2.10", nil},
		{"the connection has a zone and no port", "fe80::1%eth0", nil, "fe80::1", nil},
		{"no address in an entry", "192.0.2.10:4711", http.Header{ff: {"unknown, _hidden, client.example, client.example:443, fe80::1%eth0, [fe80::1%eth0], [fe80::1%eth0]:443, 010.0.0.1, 1.2.3, 203.0.113.0/24, 1.2.3.4 5.6.7.8, 203.0.113.7:x, 203.0.113.7:70000, [203.0.113.7], [2001:db8::7, [], 198.51.100.4"}}, "192.0.2.10", []string{"198.51.100.4"}},
		{"text without an address", "192.0.2.10:4711", http.Header{ff: {"unknown\x00\xff"}, rip: {"none; -"}}, "192.0.2.10", nil},
		{"another header is not read", "192.0.2.10:4711", http.Header{"Forwarded": {"for=203.0.113.7"}, "X-Client-Ip": {"203.0.113.7"}}, "192.0.2.10", nil},
		{"no address of the connection", "", http.Header{ff: {"203.0.113.7"}, rip: {"198.51.100.4"}}, "", []string{"203.0.113.7", "198.51.100.4"}},
		{"a connection that is no address", "@", http.Header{ff: {"203.0.113.7"}}, "", []string{"203.0.113.7"}},
		{"a connection that is a name", "client.example:443", http.Header{ff: {"203.0.113.7"}}, "", []string{"203.0.113.7"}},
	} {
		connection, claimed := RequestAddresses(request(tc.remote, tc.header))
		if connection != tc.connection || !slices.Equal(claimed, tc.claimed) {
			t.Errorf("%s: %q, %q; want %q, %q", tc.name, connection, claimed, tc.connection, tc.claimed)
		}
		for _, a := range claimed {
			if !ValidCanonicalIPAddress(a) {
				t.Errorf("%s: %q is not in canonical form", tc.name, a)
			}
		}
	}
	if connection, claimed := RequestAddresses(nil); connection != "" || claimed != nil {
		t.Errorf("no request: %q, %q", connection, claimed)
	}
}

// Of an entry with a port or brackets the address stays, in canonical form (not one row of the table
// above, so that a fault in it is seen by itself).
func TestRequestAddresses_APortIsDropped(t *testing.T) {
	r := request("192.0.2.10:4711", http.Header{
		"X-Forwarded-For": {"203.0.113.7:443, [2001:DB8::7]:443, [2001:db8::8]", "[::ffff:198.51.100.4]:80,10.0.0.1"},
		"X-Real-Ip":       {"203.0.113.9:1234"},
	})
	want := []string{"203.0.113.7", "2001:db8::7", "2001:db8::8", "198.51.100.4", "10.0.0.1", "203.0.113.9"}
	if connection, claimed := RequestAddresses(r); connection != "192.0.2.10" || !slices.Equal(claimed, want) {
		t.Errorf("%q, %q; want %q", connection, claimed, want)
	}
}

// X-Real-Ip costs one place at most: whatever it holds, the entries of X-Forwarded-For stay.
func TestRequestAddresses_XRealIPIsOneAddress(t *testing.T) {
	chain := []string{"203.0.113.7", "198.51.100.4", "192.0.2.77"}
	many := addressList(100)
	for _, tc := range []struct {
		name   string
		realIP []string
		want   []string
	}{
		{"100 lines", many, append(slices.Clone(chain), many[0])},
		{"100 entries in one line", []string{strings.Join(many, ", ")}, chain},
		{"100,000 entries in one line", []string{strings.Join(addressList(100000), ",")}, chain},
		{"one address", many[:1], append(slices.Clone(chain), many[0])},
	} {
		connection, claimed := RequestAddresses(request("192.0.2.10:4711", http.Header{"X-Forwarded-For": {strings.Join(chain, ", ")}, "X-Real-Ip": tc.realIP}))
		if !slices.Equal(claimed, tc.want) {
			t.Errorf("%s: %d entries, %q; want %q", tc.name, len(claimed), claimed[:min(len(claimed), 5)], tc.want)
		}
		a := emitAccess(t, WriterRequest, Event{Action: "call", Verb: "get", Outcome: OutcomeSuccess, ServerAddress: "h", SourceIPs: []string{connection}, ClaimedAddresses: claimed})
		if got := listIn(t, a, KeyClaimedAddresses); !slices.Equal(got, tc.want) || slices.Contains(incompleteMarkers(a), MarkerClaimedAddressesCut) {
			t.Errorf("%s: the record has %q, marked %v", tc.name, got, incompleteMarkers(a))
		}
	}
}

// A long header: the end is kept, the record is marked, and the connection is not touched. One entry
// more than the limit comes back, so that Emit sees that there were more.
func TestRequestAddresses_ALongListKeepsItsEnd(t *testing.T) {
	ev := func(r *http.Request) Event {
		connection, claimed := RequestAddresses(r)
		return Event{Action: "call", Verb: "get", Outcome: OutcomeSuccess, ServerAddress: "h", SourceIPs: []string{connection}, ClaimedAddresses: claimed}
	}
	all := addressList(100000)
	for _, tc := range []struct {
		name   string
		header http.Header
		want   []string
		cut    bool
	}{
		{"100,000 entries in one line", http.Header{"X-Forwarded-For": {strings.Join(all, ", ")}}, all[len(all)-MaxClaimedAddresses:], true},
		{"100,000 lines", http.Header{"X-Forwarded-For": all}, all[len(all)-MaxClaimedAddresses:], true},
		{"one more than the limit", http.Header{"X-Forwarded-For": all[:MaxClaimedAddresses+1]}, all[1 : MaxClaimedAddresses+1], true},
		{"as many as the limit", http.Header{"X-Forwarded-For": all[:MaxClaimedAddresses]}, all[:MaxClaimedAddresses], false},
		{"as many as the limit and X-Real-Ip", http.Header{"X-Forwarded-For": all[:MaxClaimedAddresses], "X-Real-Ip": {"203.0.113.7"}}, append(slices.Clone(all[1:MaxClaimedAddresses]), "203.0.113.7"), true},
		{"as many as the limit, X-Real-Ip among them", http.Header{"X-Forwarded-For": all[:MaxClaimedAddresses], "X-Real-Ip": {all[3]}}, all[:MaxClaimedAddresses], false},
		{"X-Real-Ip equal to an entry that is cut", http.Header{"X-Forwarded-For": all[:MaxClaimedAddresses+1], "X-Real-Ip": {all[0]}}, append(slices.Clone(all[2:MaxClaimedAddresses+1]), all[0]), true},
		{"no address is no entry", http.Header{"X-Forwarded-For": {strings.Repeat("x,", 100000) + "203.0.113.7"}}, []string{"203.0.113.7"}, false},
	} {
		r := request("192.0.2.10:4711", tc.header)
		if _, claimed := RequestAddresses(r); len(claimed) > MaxClaimedAddresses+1 {
			t.Errorf("%s: %d entries come back", tc.name, len(claimed))
		}
		a := emitAccess(t, WriterRequest, ev(r))
		if got := listIn(t, a, KeyClaimedAddresses); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
		if got := listIn(t, a, KeySourceIPs); !slices.Equal(got, []string{"192.0.2.10"}) {
			t.Errorf("%s: source_ips is %q", tc.name, got)
		}
		m := incompleteMarkers(a)
		if slices.Contains(m, MarkerClaimedAddressesCut) != tc.cut || slices.Contains(m, MarkerSourceIPsCut) || slices.Contains(m, MarkerValueLeftOut) {
			t.Errorf("%s: markers %v, want claimed_addresses_cut %v and no other of a list", tc.name, m, tc.cut)
		}
	}
	// the longest addresses there are stay under the limit in bytes
	if n := MaxClaimedAddresses * (len("2001:db80:1111:2222:3333:4444:5555:6666") + listEntryOverhead); n > MaxClaimedAddressesBytes {
		t.Errorf("%d bytes of the longest addresses, the limit is %d", n, MaxClaimedAddressesBytes)
	}
}

// Only the last maxAddressEntries entries of all lines together are looked at, an empty one and one
// without an address too.
func TestRequestAddresses_LooksAtABoundedNumberOfEntries(t *testing.T) {
	const first, last = "198.51.100.4", "203.0.113.7"
	empty := func(n int) []string { return make([]string, n) }
	for _, tc := range []struct {
		name  string
		lines []string
		want  []string
	}{
		{"as many entries as are looked at", []string{first + strings.Repeat(",", maxAddressEntries-1)}, []string{first}},
		{"one more", []string{first + strings.Repeat(",", maxAddressEntries)}, nil},
		{"as many lines as are looked at", append([]string{first}, empty(maxAddressEntries-1)...), []string{first}},
		{"one line more", append([]string{first}, empty(maxAddressEntries)...), nil},
		{"two lines together", []string{first + strings.Repeat(",", maxAddressEntries/2), strings.Repeat(",", maxAddressEntries/2-1)}, nil},
		{"entries that are no address", []string{first + strings.Repeat(",x", maxAddressEntries)}, nil},
		{"entries that are too long", []string{first + strings.Repeat(","+strings.Repeat("x", maxAddressEntryBytes+1), maxAddressEntries)}, nil},
		{"the last ones are taken", []string{first + strings.Repeat(",", maxAddressEntries) + last}, []string{last}},
		{"both ends are looked at", []string{first + strings.Repeat(",", maxAddressEntries-1) + last}, []string{first, last}},
	} {
		connection, claimed := RequestAddresses(request("192.0.2.10:4711", http.Header{"X-Forwarded-For": tc.lines}))
		if connection != "192.0.2.10" || !slices.Equal(claimed, tc.want) {
			t.Errorf("%s: %q, %q; want %q", tc.name, connection, claimed, tc.want)
		}
	}
}

// An entry above maxAddressEntryBytes is left out, and the others stay. The space around an entry
// does not count, and every form of an address fits.
func TestRequestAddresses_ALongEntryIsLeftOut(t *testing.T) {
	withPort := func(n int) string { // an address with a port, n bytes long
		const host, number = "203.0.113.7:", "443"
		return host + strings.Repeat("0", n-len(host)-len(number)) + number
	}
	for _, tc := range []struct {
		name, entry string
		want        []string
	}{
		{"as long as the limit", withPort(maxAddressEntryBytes), []string{"198.51.100.4", "203.0.113.7", "10.0.0.1"}},
		{"one byte more", withPort(maxAddressEntryBytes + 1), []string{"198.51.100.4", "10.0.0.1"}},
		{"space around it", strings.Repeat(" ", 100) + "203.0.113.7" + strings.Repeat("\t", 100), []string{"198.51.100.4", "203.0.113.7", "10.0.0.1"}},
		{"an IPv4 address in its longest form", "[0000:0000:0000:0000:0000:ffff:203.0.113.255]:65535", []string{"198.51.100.4", "203.0.113.255", "10.0.0.1"}},
		{"the longest IPv6 address", "[2001:0db8:1111:2222:3333:4444:5555:6666]:65535", []string{"198.51.100.4", "2001:db8:1111:2222:3333:4444:5555:6666", "10.0.0.1"}},
	} {
		_, claimed := RequestAddresses(request("192.0.2.10:4711", http.Header{"X-Forwarded-For": {"198.51.100.4," + tc.entry + ",10.0.0.1"}}))
		if !slices.Equal(claimed, tc.want) {
			t.Errorf("%s: %q, want %q", tc.name, claimed, tc.want)
		}
	}
}

func TestKey_ClaimedAddresses(t *testing.T) {
	if KeyClaimedAddresses != "krateo.request.claimed_addresses" || MarkerClaimedAddressesCut != "claimed_addresses_cut" {
		t.Fatalf("%q, %q", KeyClaimedAddresses, MarkerClaimedAddressesCut)
	}
	if MaxClaimedAddresses != 32 || MaxClaimedAddressesBytes != 2048 {
		t.Errorf("the limits are %d entries and %d bytes", MaxClaimedAddresses, MaxClaimedAddressesBytes)
	}
	k, ok := LookupKey(KeyClaimedAddresses)
	if !ok || k.Type != TypeStringSlice || !k.Identity || k.Format != FormatIPAddressOrNetwork || k.Marker != "" || k.EmptyList {
		t.Fatalf("LookupKey: %+v %v", k, ok)
	}
	for _, w := range Writers() {
		want := LevelNotApplicable
		if w == WriterRequest || w == WriterGateway || w == WriterAction {
			want = LevelOptional
		}
		if got := k.Writers[w].Level; got != want {
			t.Errorf("%s: level %v, want %v", w, got, want)
		}
	}
	for _, want := range []string{"only once the log collector treats it as it treats krateo.request.source_ips: shortened", "otel-collector-daemonset 0.1.77", "no header held an address that can be written", "the list can have gaps", "never writes a network", "one ::/0 for all the entries it leaves out"} {
		if !strings.Contains(k.Description, want) {
			t.Errorf("the description lacks %q", want)
		}
	}
	if s, _ := LookupKey(KeySourceIPs); !strings.Contains(s.Description, "address of the connection") || !strings.Contains(s.Description, KeyClaimedAddresses) {
		t.Error("the description of source_ips does not say what it holds beside the new key")
	}
}

// Always a list, also for one address; canonical; nothing that is no address, and no marker for it;
// no key when nothing is left. source_ips is as the Event has it.
func TestEmit_ClaimedAddresses(t *testing.T) {
	for _, tc := range []struct {
		name     string
		in, want []string
	}{
		{"none", nil, nil},
		{"one", []string{"203.0.113.7"}, []string{"203.0.113.7"}},
		{"canonical", []string{"2001:DB8::1", "::ffff:203.0.113.7"}, []string{"2001:db8::1", "203.0.113.7"}},
		{"text between addresses", []string{"bob", "203.0.113.7", "", "203.0.113.9:443", "fe80::1%bob", "198.51.100.4"}, []string{"203.0.113.7", "203.0.113.9", "198.51.100.4"}},
		{"text only", []string{"bob", ""}, nil},
	} {
		for _, w := range []Writer{"", WriterRequest, WriterGateway, WriterAction} {
			a := emitAccess(t, w, Event{Action: "call", Verb: "get", Outcome: OutcomeSuccess, UserName: "alice", ActorClass: ClassHuman, ServerAddress: "h",
				SourceIPs: []string{"192.0.2.10"}, ClaimedAddresses: tc.in})
			v, there := valOf(a, KeyClaimedAddresses)
			if there != (len(tc.want) > 0) {
				t.Errorf("writer %q, %s: the key is there: %v", w, tc.name, there)
			}
			if there && (v.Type() != attribute.STRINGSLICE || !slices.Equal(v.AsStringSlice(), tc.want)) {
				t.Errorf("writer %q, %s: %v %v, want the list %q", w, tc.name, v.Type(), v.Emit(), tc.want)
			}
			if got := listIn(t, a, KeySourceIPs); !slices.Equal(got, []string{"192.0.2.10"}) {
				t.Errorf("writer %q, %s: source_ips is %q", w, tc.name, got)
			}
			for _, m := range incompleteMarkers(a) {
				if m == MarkerClaimedAddressesCut || m == MarkerRefusedValue || m == MarkerValueLeftOut {
					t.Errorf("writer %q, %s: marked %s", w, tc.name, m)
				}
			}
			if w != "" {
				for _, x := range Check(w, a) {
					if x.Key == KeyClaimedAddresses || x.Key == KeySourceIPs {
						t.Errorf("%s, %s: %v", w, tc.name, x)
					}
				}
			}
		}
	}
}

func TestCheck_ClaimedAddresses(t *testing.T) {
	list := func(s ...string) attribute.KeyValue { return attribute.StringSlice(KeyClaimedAddresses, s) }
	for _, tc := range []struct {
		name string
		w    Writer
		kv   attribute.KeyValue
		want []Violation
	}{
		{"one address", WriterRequest, list("203.0.113.7"), nil},
		{"addresses and networks", WriterRequest, list("203.0.113.0/24", "2001:db8:1::/48", "2001:db8::1"), nil},
		{"the action writer", WriterAction, list("203.0.113.7"), nil},
		{"the gateway", WriterGateway, list("203.0.113.7"), nil},
		{"the mark", WriterRequest, attribute.String(KeyIncomplete, MarkerClaimedAddressesCut), nil},
		{"one text, no list", WriterRequest, attribute.String(KeyClaimedAddresses, "203.0.113.7"), []Violation{vio(KeyClaimedAddresses, ReasonBadType)}},
		{"an empty list", WriterRequest, list(), []Violation{vio(KeyClaimedAddresses, ReasonEmpty)}},
		{"a name", WriterRequest, list("203.0.113.7", "client.example"), []Violation{vio(KeyClaimedAddresses, ReasonBadFormat)}},
		{"a port", WriterRequest, list("203.0.113.7:443"), []Violation{vio(KeyClaimedAddresses, ReasonBadFormat)}},
		{"a zone", WriterRequest, list("fe80::1%eth0"), []Violation{vio(KeyClaimedAddresses, ReasonBadFormat)}},
		{"a controller", WriterController, list("203.0.113.7"), []Violation{vio(KeyClaimedAddresses, ReasonNotForWriter)}},
	} {
		if got := Check(tc.w, with(baseRecord(tc.w), tc.kv)); !slicesEqualViolations(got, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
	for _, w := range []Writer{WriterPAM, WriterIdentityProvider} {
		if got := Check(w, []attribute.KeyValue{list("203.0.113.7")}); !has(got, vio(KeyClaimedAddresses, ReasonNotForWriter)) {
			t.Errorf("%s: %v", w, got)
		}
	}
	// A record of a writer that does not know the key: the addresses stay mixed in source_ips.
	if got := Check(WriterRequest, with(baseRecord(WriterRequest), attribute.StringSlice(KeySourceIPs, []string{"203.0.113.7", "a name", "192.0.2.10"}))); len(got) != 0 {
		t.Errorf("a record without the new key: %v", got)
	}
	// The key and its mark show that the writer is newer than v0.33.0, so Check judges the sizes of the record.
	tooLong := []Violation{vio(KeyClaimedAddresses, ReasonTooLong)}
	for _, w := range []Writer{WriterRequest, WriterGateway, WriterAction} {
		if got := Check(w, with(baseRecord(w), list(addressList(MaxClaimedAddresses)...))); len(got) != 0 {
			t.Errorf("%s, a list as long as the limit: %v", w, got)
		}
		if got := Check(w, with(baseRecord(w), list(addressList(MaxClaimedAddresses+1)...))); !slicesEqualViolations(got, tooLong) {
			t.Errorf("%s, a list above the limit: %v, want %v", w, got, tooLong)
		}
	}
	longIPs := attribute.StringSlice(KeySourceIPs, addressList(MaxSourceIPs+1))
	if got := Check(WriterRequest, with(baseRecord(WriterRequest), longIPs)); len(got) != 0 {
		t.Errorf("no sign of a newer writer, a long source_ips: %v", got)
	}
	if got := Check(WriterRequest, with(baseRecord(WriterRequest), longIPs, attribute.String(KeyIncomplete, MarkerClaimedAddressesCut))); !has(got, vio(KeySourceIPs, ReasonTooLong)) {
		t.Errorf("the mark alone, a long source_ips: %v", got)
	}
	// A summary of repeated attempts has no request of its own.
	if got := Check(WriterRequest, with(summaryRec("authn.login.basic", DenialReasonBadCredentials), list("203.0.113.7"))); !has(got, vio(KeyClaimedAddresses, ReasonUnexpected)) {
		t.Errorf("a summary of repeated attempts: %v", got)
	}
	// The connection could not be read: source_ips is missing.
	if got := Check(WriterRequest, with(without(baseRecord(WriterRequest), KeySourceIPs), list("203.0.113.7"))); !slicesEqualViolations(got, []Violation{vio(KeySourceIPs, ReasonMissing)}) {
		t.Errorf("no address of the connection: %v", got)
	}
}

// A refusal made before the person was looked up carries the claimed addresses as it carries the
// source addresses: only addresses, and no mark.
func TestUserAccess_ClaimedAddressesOnAnEarlyRefusal(t *testing.T) {
	a := emitAccess(t, WriterAction, Event{Action: ActionUserRead, Verb: "get", UserName: "alice", ActorClass: ClassHuman, ServerAddress: "idp.example.com",
		RecordPhase: RecordPhaseResult, Outcome: OutcomeDenied, DenialReason: DenialReasonNotAdministrator, RequestID: exampleReqID,
		SourceIPs: []string{"192.0.2.10"}, ClaimedAddresses: []string{"bob", "203.0.113.7"}})
	if got := listIn(t, a, KeyClaimedAddresses); !slices.Equal(got, []string{"203.0.113.7"}) {
		t.Errorf("claimed_addresses is %q", got)
	}
	if m := incompleteMarkers(a); slices.Contains(m, MarkerRefusedValue) {
		t.Errorf("marked %v", m)
	}
	for _, v := range Check(WriterAction, a) {
		if v.Key == KeyClaimedAddresses || v.Key == KeySourceIPs || v.Key == KeyIncomplete {
			t.Errorf("Check: %v", v)
		}
	}
}
