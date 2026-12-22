package audit

import (
	"slices"
	"strings"
	"testing"

	"go.opentelemetry.io/otel/attribute"
)

// v0.27.0, part C: krateo.request.source_ips may hold a network. The format
// ip_address_or_network is attached to no writer's key, so a record of v0.26.0
// keeps its result; a network is valid in source_ips and refused in
// client_address, which stays one exact address.

func TestV27C_ANetworkIsValidInSourceIPsAndRefusedInClientAddress(t *testing.T) {
	for _, entry := range []string{"203.0.113.0/24", "2001:db8:1::/48", "203.0.113.7", "2001:db8::1"} {
		rec := with(baseRecord(WriterRequest), attribute.StringSlice(KeySourceIPs, []string{"10.0.0.1", entry}))
		if got := Check(WriterRequest, rec); len(got) != 0 {
			t.Errorf("source_ips holding %q: %v", entry, got)
		}
	}
	rec := with(baseRecord(WriterRequest), attribute.StringSlice(KeySourceIPs, []string{"203.0.113.0/24"}))
	for _, network := range []string{"203.0.113.0/24", "2001:db8:1::/48"} {
		got := Check(WriterRequest, with(rec, attribute.String(KeyClientAddress, network)))
		if !slices.Contains(got, Violation{Key: KeyClientAddress, Reason: ReasonBadFormat}) {
			t.Errorf("client_address %q is not refused: %v", network, got)
		}
	}
	if got := Check(WriterRequest, with(rec, attribute.String(KeyClientAddress, "203.0.113.7"))); len(got) != 0 {
		t.Errorf("an exact client address beside a network: %v", got)
	}
}

// Compatibility: the writers that already had the key take any text there, as
// in v0.26.0; the format is not attached to them. The pam writer keeps ip_address.
func TestV27C_TheFormatIsAttachedToNoWriter(t *testing.T) {
	var k KeySpec
	for _, s := range Keys() {
		if s.Name == KeySourceIPs {
			k = s
		}
	}
	if k.Format != "" {
		t.Errorf("source_ips has the key-level format %q", k.Format)
	}
	for _, w := range Writers() {
		want := ""
		if w == WriterPAM {
			want = FormatIPAddress
		}
		if got := k.Writers[w].Format; got != want {
			t.Errorf("source_ips on %s has format %q, want %q", w, got, want)
		}
	}
	// text that is no address stays valid for the request writer, as in v0.26.0
	if got := Check(WriterRequest, with(baseRecord(WriterRequest), attribute.StringSlice(KeySourceIPs, []string{"not an address"}))); len(got) != 0 {
		t.Errorf("a v0.26.0 record changed its result: %v", got)
	}
	for _, f := range Formats() {
		if f == FormatIPAddressOrNetwork {
			return
		}
	}
	t.Error("the format ip_address_or_network is not declared")
}

// The description says what an entry that is a network means.
func TestV27C_TheDescriptionSaysWhatANetworkMeans(t *testing.T) {
	for _, k := range Keys() {
		if k.Name == KeySourceIPs {
			for _, want := range []string{"NETWORK", "0.1.59", "never from which", FormatIPAddressOrNetwork} {
				if !strings.Contains(k.Description, want) {
					t.Errorf("the description of source_ips lacks %q", want)
				}
			}
		}
	}
}
