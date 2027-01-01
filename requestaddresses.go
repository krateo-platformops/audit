package audit

import (
	"net/http"
	"net/netip"
	"slices"
	"strings"
)

const (
	// maxAddressEntries is how many entries of a header are looked at, an empty one too.
	maxAddressEntries = 32 * MaxClaimedAddresses
	// maxAddressEntryBytes is the length of an entry, without the space around it, above which it is
	// left out: the longest address with brackets and a port has 53.
	maxAddressEntryBytes = 64
)

// RequestAddresses says where a request came from (v0.40.0): connection is the address of the
// connection, for Event.SourceIPs, and claimed are the addresses that its headers name, for
// Event.ClaimedAddresses. Every writer that serves requests uses it, so that none reads them another
// way:
//
//	connection, claimed := audit.RequestAddresses(req)
//	if connection != "" {
//		ev.SourceIPs = []string{connection}
//	}
//	ev.ClaimedAddresses = claimed
//
// connection is the TCP peer, from http.Request.RemoteAddr, without its port and its zone. It is the
// only address the writer itself knows, and it may be a proxy. It is empty when RemoteAddr holds no
// address. Call it with RemoteAddr as the server set it.
//
// claimed holds the entries of every X-Forwarded-For line, in order, then the address of X-Real-Ip
// when it is not among them. X-Real-Ip names one address: its first line counts, when that is one
// address and nothing else. The writer records what the headers say and does not establish it: it is
// not the address of the client and not a policy key. Of an entry with a port or brackets the address
// stays; an entry without an address that can be written (a name, an address with a zone) is left
// out. An entry equal to connection stays. Of a long list only the end is read, one address more than
// MaxClaimedAddresses, so that Emit sees that there were more, and marks the record. At most the last
// 1,024 entries of X-Forwarded-For are looked at, with or without an address, and one above 64 bytes
// is left out.
//
// It reads Header and RemoteAddr only, so a writer that keeps these two can call it later with a
// http.Request made of them. Both results are in canonical form (NormalizeClientAddress).
func RequestAddresses(r *http.Request) (connection string, claimed []string) {
	if r == nil {
		return "", nil
	}
	claimed = lastAddresses(r.Header.Values("X-Forwarded-For"))
	// compared with the entries the record keeps: one that is cut does not stand for it
	kept := claimed[max(0, len(claimed)-MaxClaimedAddresses):]
	if a, ok := claimedAddress(r.Header.Get("X-Real-Ip")); ok && !slices.Contains(kept, a) {
		claimed = append(claimed, a)
	}
	if more := len(claimed) - (MaxClaimedAddresses + 1); more > 0 {
		claimed = claimed[more:]
	}
	return connectionAddress(r.RemoteAddr), claimed
}

// connectionAddress is the address in remote, an address with or without a port; empty for
// anything else. A zone names an interface of this machine, not the peer: it is left out.
func connectionAddress(remote string) string {
	a, err := netip.ParseAddr(remote)
	if err != nil {
		p, err := netip.ParseAddrPort(remote)
		if err != nil {
			return ""
		}
		a = p.Addr()
	}
	return a.WithZone("").Unmap().String()
}

// claimedAddress is the address in an entry of a header, in canonical form: a bare one, one with a
// port (203.0.113.7:443, [2001:db8::7]:443) or an IPv6 one in brackets. Anything else has none, also
// an address with a zone.
func claimedAddress(entry string) (string, bool) {
	entry = strings.TrimSpace(entry)
	if entry == "" || len(entry) > maxAddressEntryBytes {
		return "", false
	}
	if p, err := netip.ParseAddrPort(entry); err == nil {
		return NormalizeClientAddress(p.Addr().String())
	}
	if in, ok := strings.CutPrefix(entry, "["); ok {
		if in, ok = strings.CutSuffix(in, "]"); ok && strings.Contains(in, ":") {
			return NormalizeClientAddress(in)
		}
	}
	return NormalizeClientAddress(entry)
}

// lastAddresses are the addresses at the end of the lines of a header, in their order: at most one
// more than MaxClaimedAddresses, from the last maxAddressEntries entries of all lines together.
func lastAddresses(lines []string) []string {
	var last []string
	looked := 0
	for i := len(lines) - 1; i >= 0; i-- {
		for line := lines[i]; looked < maxAddressEntries && len(last) <= MaxClaimedAddresses; {
			looked++
			comma := strings.LastIndexByte(line, ',')
			if a, ok := claimedAddress(line[comma+1:]); ok {
				last = append(last, a)
			}
			if comma < 0 {
				break
			}
			line = line[:comma]
		}
	}
	slices.Reverse(last)
	return last
}

// onlyAddresses are the addresses of the entries that have one (claimedAddress), in their order.
func onlyAddresses(entries []string) []string {
	var out []string
	for _, e := range entries {
		if a, ok := claimedAddress(e); ok {
			out = append(out, a)
		}
	}
	return out
}
