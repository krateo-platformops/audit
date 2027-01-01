package audit

import (
	"slices"
	"strings"
	"unicode/utf8"

	"go.opentelemetry.io/otel/attribute"
)

// The size limits of a record (v0.33.0). Every value has one, and a value that was cut or left out
// is marked (value_length when a text is still there but cut, access_list_entry for an entry of an access list that could not be written, value_left_out when a value or entries are not in the record). The writers cut at
// the same place by using these constants.
const (
	// MaxAccessEntryBytes is the longest entry of an access list, in bytes of UTF-8, the whole
	// entry with its prefix. A longer entry is left out, counted and marked access_list_entry;
	// it is never cut.
	MaxAccessEntryBytes = 512
	// MaxAccessListBytes is the longest an access list is, the sum of its entries in bytes. After
	// sorting, the list stops at the first entry that no longer fits; the count says how many
	// there really are.
	MaxAccessListBytes = 32768
	// MaxValueBytes is the longest any other string value of a record is, in bytes. A longer value
	// is cut at a character boundary and the record carries the marker value_length (name_cut for a
	// name or a protected value). A string list has MaxAccessEntryBytes per entry and the limits of
	// listLimits in all (the general ones are MaxListEntries and MaxListBytes): an entry that does
	// not fit is left out, or cut for a list of names.
	MaxValueBytes = 4096
	// MaxSourceIPs and MaxSourceIPsBytes limit krateo.request.source_ips: at most 32 entries and
	// 2,048 bytes together. A longer list keeps its LAST entries, in order (the writer establishes
	// only the last one), and the last one always (fewer than 32 when the bytes are reached first); an
	// entry above MaxAccessEntryBytes is cut and keeps its place; the record names the marker source_ips_cut.
	MaxSourceIPs      = 32
	MaxSourceIPsBytes = 2048
	// MaxClaimedAddresses and MaxClaimedAddressesBytes limit krateo.request.claimed_addresses
	// (v0.40.0): a longer list keeps its LAST entries, in order, and the record names the marker
	// claimed_addresses_cut.
	MaxClaimedAddresses      = 32
	MaxClaimedAddressesBytes = 2048
	// MaxListEntries and MaxListBytes are the general limit of a list of strings with no rule of
	// its own: 50 entries and 8,192 bytes together, the first entries kept, marked value_left_out. An
	// entry above MaxAccessEntryBytes is left out, never cut.
	MaxListEntries = 50
	MaxListBytes   = 8192
	// MaxRolesBytes and MaxRolesEntries limit user.roles and krateo.audit.impersonated_user.roles
	// (the groups of a person): 32,768 bytes in all and no practical limit of entries. An entry above
	// MaxAccessEntryBytes is cut and the record names name_cut. A list that does not fit keeps the
	// groups the record names as its access basis first (see priorityGroups); the key
	// krateo.audit.user.roles_count (impersonated_user.roles_count) then says how many there are.
	MaxRolesBytes   = 32768
	MaxRolesEntries = 8192
	// MaxDelegationEntries and MaxDelegationBytes limit krateo.audit.delegation. An entry above
	// MaxAccessEntryBytes is cut (name_cut); a chain that does not fit keeps its first entries and
	// its last one, the subject (value_left_out).
	MaxDelegationEntries = 64
	MaxDelegationBytes   = 16384
	// MaxProtectedValueBytes is the limit of a protected value that is not a name (see
	// protectedCap); a name of a person, an object or a target keeps MaxValueBytes. The protected
	// values together stay below MaxProtectedBytes (proved by a test over the schema), so that
	// MaxRecordBytes holds for every combination of values.
	MaxProtectedValueBytes = 256
	// MaxClaimBytes is the limit of a key of format identity_claim: the value is kept whole or not
	// written at all (value_left_out).
	MaxClaimBytes = 8192
	// MaxProtectedBytes is above the sum of every protected value and every claim at its own limit
	// (100,000 up to v0.37.0; v0.38.0 added a claim, krateo.audit.moved_to.claim). With everything a
	// record holds beside them it stays below MaxRecordBytes, proved by the same test.
	MaxProtectedBytes = 106000
	// MaxRecordBytes is the most a record holds (as protobuf, with its body). Emit checks it at the
	// end, for every combination of values; see fitRecord for what is cut first.
	MaxRecordBytes = 120000
	// MarkerSourceIPsCut says that krateo.request.source_ips was cut to its last entries (v0.33.0).
	// The marker source_ips keeps its meaning: the addresses are not known.
	MarkerSourceIPsCut = "source_ips_cut"
	// MarkerClaimedAddressesCut says that krateo.request.claimed_addresses was cut to its last
	// entries (v0.40.0).
	MarkerClaimedAddressesCut = "claimed_addresses_cut"
	// MarkerUserAgentCut says that the user agent was cut at maxUserAgentLength and ends with
	// userAgentTruncateSuffix (v0.34.0): the value is its first part, not the whole user agent.
	MarkerUserAgentCut = "user_agent_cut"
	// MarkerNameCut says that a NAME in the record (of a person, an object, a host: a key that is
	// identity data or whose key ends in name) was cut at MaxValueBytes: the name is not complete,
	// and must never be read as the name of anybody (v0.33.0).
	MarkerNameCut = "name_cut"
	// MarkerValueLength says that a text of the record is still there but was cut because of its
	// size (v0.33.0): details shortened, not a gap.
	MarkerValueLength = "value_length"
	// MarkerValueLeftOut says that a value was left out completely, or entries of a list left out,
	// because of its size: a key of a format that is compared as a whole is never cut (identity_claim
	// and the others), and the chain of delegation, the lists with no rule of their own and the
	// last resort of fitRecord leave entries or values out. krateo.audit.left_out_bytes has the
	// length of the longest value that was left out. A gap.
	MarkerValueLeftOut = "value_left_out"
	// MarkerRolesCut says that the groups of a person did not all fit: the count key has the
	// full number, and a group missing from the list says nothing about the person. A gap.
	MarkerRolesCut = "roles_cut"
)

// listEntryOverhead is what an entry of a list counts besides its text: the list limits are in
// bytes of entries each counted as its text plus 6, as the readers count them.
const listEntryOverhead = 6

// fitBytes keeps the entries of items, in order, while their bytes together do not pass max; it
// stops at the first entry that does not fit.
func fitBytes(items []string, max int) []string {
	n := 0
	for i, it := range items {
		if n+len(it)+listEntryOverhead > max {
			return items[:i]
		}
		n += len(it) + listEntryOverhead
	}
	return items
}

// cutBytes cuts s to at most max bytes, at a character boundary. A cut that ends inside a
// percent sequence (%, %4) is taken back to before it, so that the value does not end in a broken
// escape.
func cutBytes(s string, max int) string {
	if len(s) <= max {
		return s
	}
	i := max
	for i > 0 && !utf8.RuneStart(s[i]) {
		i--
	}
	s = s[:i]
	if j := strings.LastIndexByte(s, '%'); j >= 0 && len(s)-j < 3 {
		s = s[:j]
	}
	return s
}

// listLimit is the limit of one list of strings: entries and bytes in all, which end is kept, and
// the marker that names a cut. An entry is never above MaxAccessEntryBytes.
type listLimit struct {
	entries, bytes int
	keepLast       bool
	marker         string
	// cutEntry: an entry above MaxAccessEntryBytes is cut (name_cut), not left out: it names a
	// person or an object that must not vanish from the record.
	cutEntry bool
	// keepEnds: when the list does not fit, its first entries and its last one stay.
	keepEnds bool
	// priority: when the list does not fit, the entries priorityGroups names come first.
	priority bool
}

// listLimits are the lists with a rule of their own. Every other list has defaultListLimit.
var listLimits = map[string]listLimit{
	KeySourceIPs:              {entries: MaxSourceIPs, bytes: MaxSourceIPsBytes, keepLast: true, marker: MarkerSourceIPsCut},
	KeyClaimedAddresses:       {entries: MaxClaimedAddresses, bytes: MaxClaimedAddressesBytes, keepLast: true, marker: MarkerClaimedAddressesCut},
	KeyAccessRecipients:       {entries: maxAccessRecipients, bytes: MaxAccessListBytes, marker: MarkerValueLeftOut},
	KeyAccessRecipientsBefore: {entries: maxAccessRecipients, bytes: MaxAccessListBytes, marker: MarkerValueLeftOut},
	KeyAccessRulesAdded:       {entries: maxAccessRules, bytes: MaxAccessListBytes, marker: MarkerValueLeftOut},
	KeyAccessRulesRemoved:     {entries: maxAccessRules, bytes: MaxAccessListBytes, marker: MarkerValueLeftOut},
	KeyUserRoles:              {entries: MaxRolesEntries, bytes: MaxRolesBytes, marker: MarkerRolesCut, cutEntry: true, priority: true},
	KeyImpersonatedRoles:      {entries: MaxRolesEntries, bytes: MaxRolesBytes, marker: MarkerRolesCut, cutEntry: true, priority: true},
	KeyDelegation:             {entries: MaxDelegationEntries, bytes: MaxDelegationBytes, marker: MarkerValueLeftOut, cutEntry: true, keepEnds: true},
}

var defaultListLimit = listLimit{entries: MaxListEntries, bytes: MaxListBytes, marker: MarkerValueLeftOut}

// listLimitFor is the limit of the list at key: its own, or the general one.
func listLimitFor(key string) listLimit {
	if l, ok := listLimits[key]; ok {
		return l
	}
	return defaultListLimit
}

// listCut is what applyListLimit did to a list: entries left out or cut short of the list (dropped:
// the marker of the list's limit) and entries of a name cut at MaxAccessEntryBytes (nameCut).
type listCut struct{ dropped, nameCut bool }

// priorityFirst moves the entries of items that prio names to the front, each part in its order.
func priorityFirst(items []string, prio map[string]bool) []string {
	if len(prio) == 0 {
		return items
	}
	out := make([]string, 0, len(items))
	for _, it := range items {
		if prio[it] {
			out = append(out, it)
		}
	}
	for _, it := range items {
		if !prio[it] {
			out = append(out, it)
		}
	}
	return out
}

// listBytes is the bytes of items, each counted as its text plus listEntryOverhead.
func listBytes(items []string) int {
	n := 0
	for _, it := range items {
		n += len(it) + listEntryOverhead
	}
	return n
}

// applyListLimit makes items fit l: made valid UTF-8, an entry above MaxAccessEntryBytes left out (cut
// for a list that keeps its last entries, so that the last one stays, and for a list of names,
// l.cutEntry), then the entries that fit, from the front or from the back; a list with l.priority
// that does not fit puts the entries of prio first, and a list with l.keepEnds keeps its first
// entries and its last one.
func applyListLimit(l listLimit, items []string, prio map[string]bool) ([]string, listCut) {
	var c listCut
	kept := make([]string, 0, len(items))
	for _, it := range items {
		it = validUTF8(it)
		if len(it) > MaxAccessEntryBytes {
			switch {
			case l.cutEntry:
				c.nameCut = true
			case !l.keepLast:
				c.dropped = true
				continue
			default:
				c.dropped = true
			}
			it = cutBytes(it, MaxAccessEntryBytes)
		}
		kept = append(kept, it)
	}
	if l.priority && (len(kept) > l.entries || listBytes(kept) > l.bytes) {
		kept = priorityFirst(kept, prio)
	}
	if len(kept) > l.entries || listBytes(kept) > l.bytes {
		c.dropped = true
		switch {
		case l.keepEnds:
			last := kept[len(kept)-1]
			front, n := kept[:len(kept)-1], len(last)+listEntryOverhead
			i := 0
			for i < len(front) && i < l.entries-1 && n+len(front[i])+listEntryOverhead <= l.bytes {
				n += len(front[i]) + listEntryOverhead
				i++
			}
			kept = append(slices.Clone(front[:i]), last)
		case l.keepLast:
			if len(kept) > l.entries {
				kept = kept[len(kept)-l.entries:]
			}
			if listBytes(kept) > l.bytes {
				n, from := 0, len(kept)
				for from > 0 && n+len(kept[from-1])+listEntryOverhead <= l.bytes {
					from--
					n += len(kept[from]) + listEntryOverhead
				}
				if from == len(kept) { // the last entry always stays
					from = len(kept) - 1
				}
				kept = kept[from:]
			}
		default:
			if len(kept) > l.entries {
				kept = kept[:l.entries]
			}
			kept = fitBytes(kept, l.bytes)
		}
	}
	return kept, c
}

// priorityGroups are the groups the record names as the basis of an access (v0.33.0): the groups
// among the recipients of a role binding (before and after the change) and the group of a
// membership. When the groups of a person do not fit, these are kept first: the group that gave
// the right is never the one that is missing.
func priorityGroups(attrs []attribute.KeyValue) map[string]bool {
	var prio map[string]bool
	add := func(g string) {
		if g == "" {
			return
		}
		if prio == nil {
			prio = map[string]bool{}
		}
		prio[g] = true
	}
	for _, kv := range attrs {
		switch string(kv.Key) {
		case KeyAccessRecipients, KeyAccessRecipientsBefore:
			if kv.Value.Type() == attribute.STRINGSLICE {
				for _, e := range kv.Value.AsStringSlice() {
					if g, ok := strings.CutPrefix(e, "Group/"); ok {
						add(g)
					}
				}
			}
		case KeyMembershipGroup:
			if kv.Value.Type() == attribute.STRING {
				add(kv.Value.AsString())
			}
		}
	}
	return prio
}

// protectedCap is the limit of a protected value (see protectedKey): a name of a person, an object
// or a target keeps MaxValueBytes, every other protected value has MaxProtectedValueBytes. ok is
// false for a key that is not protected.
func protectedCap(k string) (limit int, ok bool) {
	if !protectedKey(k) {
		return 0, false
	}
	switch k {
	case KeyUserName, KeyOnBehalfOf, KeyAffectedUser, KeyLegacyEndUserID, KeyServerAddress, KeyURLPath,
		KeyObjectName, KeyCauseName, KeyLegacyResourceName:
		return MaxValueBytes, true
	}
	return MaxProtectedValueBytes, true
}

// formatMayBeCut says, for every format of the schema, what a value that is too long becomes: true,
// the value is cut and the record names value_length (name_cut for a name): free text and names, where
// the beginning still says something. false, the value is whole or not at all (a hash, an id, a time,
// a token, JSON of a claim): it is compared as a whole or checked by its form, a cut one is a wrong
// value, so it is left out and the record names value_left_out. A test requires every format to be here.
var formatMayBeCut = map[string]bool{
	FormatPrintableText: true, FormatURLPath: true, FormatResourcePath: true, FormatGroupPath: true, FormatK8sObjectName: true,
	FormatK8sNamespace: true, FormatK8sNameSegment: true, FormatDNSLabel: true, FormatEndpointRefName: true, FormatRealmName: true,
	FormatFieldName: true, FormatDelegationLink: true,
	FormatMarkerList: false, FormatSHA256Hex: false, FormatContentHash: false, FormatUUID: false, FormatOpaqueID: false, FormatSessionID: false,
	FormatUUIDRFC4122: false, FormatPAMObjectKey: false, FormatProviderToken: false, FormatISODay: false, FormatPolicyCode: false,
	FormatAuthenticationMethod: false, FormatIPAddress: false, FormatCanonicalIPAddress: false, FormatIPAddressOrNetwork: false,
	FormatUpperToken: false, FormatErrorCode: false, FormatRequiredAction: false, FormatRFC3339: false, FormatRFC3339UTC: false, FormatConsentTextVersion: false, FormatReferenceNumber: false, FormatAccessRecipient: false,
	FormatAccessPermission: false, FormatIdentityClaim: false, FormatTokenAudience: false,
}

// wholeLimit is the limit of a value of a format that is whole or not at all: MaxClaimBytes for a
// claim, MaxValueBytes for the others (a valid one is far shorter).
func wholeLimit(format string) int {
	if format == FormatIdentityClaim {
		return MaxClaimBytes
	}
	return MaxValueBytes
}

// wholeKey reports whether the string key is of a format that is whole or not at all, and its limit.
func wholeKey(k string) (limit int, ok bool) {
	s, found := LookupKey(k)
	if !found || s.Format == "" || s.Type != TypeString || formatMayBeCut[s.Format] {
		return 0, false
	}
	return wholeLimit(s.Format), true
}

// StringLimit is the longest a string value at key may be, in bytes: MaxClaimBytes for a key of
// format identity_claim, MaxValueBytes for every other key (a protected value has a lower limit of
// its own that Emit applies; Check measures against this one).
func StringLimit(key string) int {
	if l, ok := wholeKey(key); ok && l > MaxValueBytes {
		return l
	}
	return MaxValueBytes
}

// dropLongWhole leaves out every string of a format that is whole or not at all and longer than
// its limit (measured after invalid bytes are made valid). It returns the attributes, the length of
// the longest value left out (0 when none).
func dropLongWhole(attrs []attribute.KeyValue) ([]attribute.KeyValue, int) {
	longest := 0
	out := slices.DeleteFunc(attrs, func(kv attribute.KeyValue) bool {
		if kv.Value.Type() != attribute.STRING || len(kv.Value.AsString()) <= MaxProtectedValueBytes/3 { // never above the lowest limit once made valid
			return false
		}
		lim, ok := wholeKey(string(kv.Key))
		if !ok {
			return false
		}
		if c, prot := protectedCap(string(kv.Key)); prot && c < lim {
			lim = c // a protected value of such a format is left out, not cut, above its own limit
		}
		if n := len(validUTF8(kv.Value.AsString())); n > lim {
			longest = max(longest, n)
			return true
		}
		return false
	})
	return out, longest
}

// rolesKeys are the lists of the groups of a person and the key that counts each.
var rolesKeys = map[string]string{KeyUserRoles: KeyUserRolesCount, KeyImpersonatedRoles: KeyImpersonatedRolesCount}

// roleCounts is how many entries each list of groups of attrs has now, before any limit.
func roleCounts(attrs []attribute.KeyValue) map[string]int {
	var m map[string]int
	for _, kv := range attrs {
		if _, ok := rolesKeys[string(kv.Key)]; ok && kv.Value.Type() == attribute.STRINGSLICE {
			if m == nil {
				m = map[string]int{}
			}
			m[string(kv.Key)] = len(kv.Value.AsStringSlice())
		}
	}
	return m
}

// rolesStillThere keeps, of counts, the lists of groups that attrs still holds.
func rolesStillThere(counts map[string]int, attrs []attribute.KeyValue) map[string]int {
	for k := range counts {
		if !slices.ContainsFunc(attrs, func(kv attribute.KeyValue) bool { return string(kv.Key) == k }) {
			delete(counts, k)
		}
	}
	return counts
}

// withRoleCounts adds the count key of each list of groups that is shorter than it was, or gone
// (counts is roleCounts before the limits): always the full number, only where the list was cut. It
// returns the marker roles_cut for a list that fitRecord left out completely.
func withRoleCounts(attrs []attribute.KeyValue, counts map[string]int) ([]attribute.KeyValue, []string) {
	var add []attribute.KeyValue
	var markers []string
	for _, lk := range []string{KeyUserRoles, KeyImpersonatedRoles} { // a fixed order: a record is the same every time
		ck := rolesKeys[lk]
		n, had := counts[lk]
		if !had {
			continue
		}
		now := 0
		for _, kv := range attrs {
			if string(kv.Key) == lk && kv.Value.Type() == attribute.STRINGSLICE {
				now = len(kv.Value.AsStringSlice())
			}
		}
		if now < n {
			add = append(add, attribute.Int64(ck, int64(n)))
			if now == 0 {
				markers = append(markers, MarkerRolesCut)
			}
		}
	}
	for _, c := range add {
		attrs = slices.DeleteFunc(attrs, func(o attribute.KeyValue) bool { return o.Key == c.Key })
	}
	return append(attrs, add...), markers
}

// limitValues applies the size limits to every value of attrs, in place, and returns the markers
// that name what was cut or left out. It is ONE rule over all keys, not a list of keys: a key
// added later is limited as well. Only a string and a list of strings have a length.
//
// Nothing is exempt by name. A key with a format of its own (a hash, an id, an enumeration, a
// name segment) is never longer than the limit while it is valid, so the rule touches only a
// value that already breaks its format. A value of a format that is compared as a whole is left out,
// never cut (dropLongWhole), and a cut name is marked name_cut.
func limitValues(attrs []attribute.KeyValue) []string {
	var markers []string
	limitValuesBy(attrs, func(_, m string) {
		if !slices.Contains(markers, m) {
			markers = append(markers, m)
		}
	})
	return markers
}

// limitValuesBy is limitValues that says, for each marker, the key it is for: Emit keeps a marker
// only for a key the record still has after the strict step.
func limitValuesBy(attrs []attribute.KeyValue, emit func(key, marker string)) {
	cur := ""
	note := func(m string) { emit(cur, m) }
	var prio map[string]bool
	prioDone := false
	for i, kv := range attrs {
		cur = string(kv.Key)
		switch kv.Value.Type() {
		case attribute.STRING:
			limit := MaxValueBytes
			if c, ok := protectedCap(string(kv.Key)); ok {
				limit = c
			}
			// What is measured is what is sent: a byte that is not valid UTF-8 is replaced by
			// a three-byte character (Sanitize), so it is made valid first.
			if s := validUTF8(kv.Value.AsString()); len(s) > limit {
				if limit == MaxValueBytes {
					limit = StringLimit(string(kv.Key))
				}
				if len(s) > limit {
					attrs[i] = attribute.String(string(kv.Key), cutBytes(s, limit))
					if cutIsName(string(kv.Key)) {
						note(MarkerNameCut)
					} else {
						note(MarkerValueLength)
					}
				}
			}
		case attribute.STRINGSLICE:
			l := listLimitFor(string(kv.Key))
			if l.priority && !prioDone {
				prio, prioDone = priorityGroups(attrs), true
			}
			kept, c := applyListLimit(l, kv.Value.AsStringSlice(), prio)
			if c.dropped || c.nameCut {
				attrs[i] = attribute.StringSlice(string(kv.Key), kept)
			}
			if c.dropped {
				note(l.marker)
			}
			if c.nameCut {
				note(MarkerNameCut)
			}
		}
	}
}

// valueTooLong reports whether the value at key is longer than the limits allow: a string above
// MaxValueBytes, or a list above the limit of its key (entries, bytes, MaxAccessEntryBytes per
// entry).
func valueTooLong(key string, v attribute.Value) bool {
	switch v.Type() {
	case attribute.STRING:
		return len(v.AsString()) > MaxValueBytes && len(v.AsString()) > StringLimit(key)
	case attribute.STRINGSLICE, attribute.SLICE:
		l := listLimitFor(key)
		items := stringList(v)
		n := 0
		for _, it := range items {
			n += len(it) + listEntryOverhead
			if len(it) > MaxAccessEntryBytes {
				return true
			}
		}
		return len(items) > l.entries || n > l.bytes
	}
	return false
}

// protectedKey is a key fitRecord never cuts: who acted, for whom, what, on which object or target,
// with which result, and the record's own identity. Each has its own limit (protectedCap, and
// MaxDelegationBytes for the chain), and together they stay below MaxProtectedBytes.
func protectedKey(k string) bool {
	switch k {
	case KeyAction, KeyVerb, KeyOutcome, KeyLegacyOutcome, KeyUserName, KeyLegacyEndUserID, KeyActorClass,
		KeyRequestID, KeyRecordPhase, KeyIncomplete, KeyEventName, KeySchemaVersion, KeyAffectedUser,
		KeyOnBehalfOf, KeyDelegation, KeyServerAddress, KeyURLPath:
		return true
	}
	return strings.HasPrefix(k, "krateo.audit.object_ref.") || strings.HasPrefix(k, "krateo.audit.cause_ref.") ||
		strings.HasPrefix(k, "k8s.")
}

// attrOverhead is what an attribute weighs on the wire besides its key and its value: the tags and
// the lengths of the key-value, the key, the any-value and the string (measured against the
// encoded record by the export test, with room).
const attrOverhead = 24

// attrSize is the size of an attribute as protobuf, near enough: its key, its value and the tags.
func attrSize(kv attribute.KeyValue) int {
	n := len(kv.Key) + attrOverhead
	switch kv.Value.Type() {
	case attribute.STRING:
		n += len(kv.Value.AsString())
	case attribute.STRINGSLICE, attribute.SLICE:
		for _, it := range stringList(kv.Value) {
			n += len(it) + 6
		}
	}
	return n
}

// recordSize is the size of attrs plus a body of bodyBytes.
func recordSize(attrs []attribute.KeyValue, bodyBytes int) int {
	n := bodyBytes + 64
	for _, kv := range attrs {
		n += attrSize(kv)
	}
	return n
}

// recordReserve is what fitRecord leaves free in MaxRecordBytes: the markers and the counts that
// Emit adds after it.
const recordReserve = 2048

// setLeftOut sets krateo.audit.left_out_bytes to n, or keeps the larger value already there.
func setLeftOut(attrs []attribute.KeyValue, n int) []attribute.KeyValue {
	for i, kv := range attrs {
		if string(kv.Key) == KeyLeftOutBytes {
			if int64(n) > kv.Value.AsInt64() {
				attrs[i] = attribute.Int64(KeyLeftOutBytes, int64(n))
			}
			return attrs
		}
	}
	return append(attrs, attribute.Int64(KeyLeftOutBytes, int64(n)))
}

// fitRecord is the net under the limits of each value: it brings the record, with a body of
// bodyBytes, to at most MaxRecordBytes-recordReserve, in place, and returns the markers of what it
// cut or left out (nil when the record fitted), with the attributes (a value left out is gone). The order, free text first and what says who did
// what to which object last:
//
//  1. a string of a key that is not protected, the largest first, to 1,024 bytes;
//  2. a list that is not protected and not an access list, the largest first, halved (the first
//     entries stay, the groups of the access basis first; source_ips and claimed_addresses keep their last ones);
//  3. an access list, the largest first, halved, one entry stays;
//  4. a string that is not protected, the largest first, to 256 and then to 64 bytes;
//  5. what remains that is not protected, a string or a list, the largest first, left out.
//
// A protected value is never cut here: each has a limit of its own from limitValues, and together
// they are below MaxProtectedBytes, so step 5 always reaches the goal.
func fitRecord(attrs []attribute.KeyValue, bodyBytes int) ([]attribute.KeyValue, []string, int) {
	budget := MaxRecordBytes - recordReserve
	if recordSize(attrs, bodyBytes) <= budget {
		return attrs, nil, 0
	}
	var markers []string
	leftOut := 0 // the length of the longest value the last step leaves out
	note := func(m string) {
		if !slices.Contains(markers, m) {
			markers = append(markers, m)
		}
	}
	fits := func() bool { return recordSize(attrs, bodyBytes) <= budget }
	prio := priorityGroups(attrs)
	// largest first: indexes of attrs by size, taken one at a time
	order := func(match func(kv attribute.KeyValue) bool) []int {
		var idx []int
		for i, kv := range attrs {
			if match(kv) {
				idx = append(idx, i)
			}
		}
		slices.SortStableFunc(idx, func(a, b int) int { return attrSize(attrs[b]) - attrSize(attrs[a]) })
		return idx
	}
	isAccess := func(k string) bool {
		return k == KeyAccessRecipients || k == KeyAccessRecipientsBefore || k == KeyAccessRulesAdded || k == KeyAccessRulesRemoved
	}
	// kept says that fitRecord never touches the key: protected, or a claim (whole or not at all, kept
	// whole beside the protected values).
	kept := func(k string) bool {
		if protectedKey(k) {
			return true
		}
		l, ok := wholeKey(k)
		return ok && l > MaxValueBytes
	}
	// cutStrings cuts every string that may be cut (not protected, not of a format that is whole or
	// not at all) and longer than to, the largest first.
	cutStrings := func(to int) bool {
		for _, i := range order(func(kv attribute.KeyValue) bool {
			if kv.Value.Type() != attribute.STRING || kept(string(kv.Key)) || len(kv.Value.AsString()) <= to {
				return false
			}
			_, whole := wholeKey(string(kv.Key))
			return !whole
		}) {
			k := string(attrs[i].Key)
			attrs[i] = attribute.String(k, cutBytes(attrs[i].Value.AsString(), to))
			if cutIsName(k) {
				note(MarkerNameCut)
			} else {
				note(MarkerValueLength)
			}
			if fits() {
				return true
			}
		}
		return false
	}
	// halveLists halves, the largest first and again and again, the lists of the tier that are not
	// protected, down to one entry.
	halveLists := func(tier func(string) bool) bool {
		for {
			idx := order(func(kv attribute.KeyValue) bool {
				k := string(kv.Key)
				return kv.Value.Type() == attribute.STRINGSLICE && !kept(k) && tier(k) && len(kv.Value.AsStringSlice()) > 1
			})
			if len(idx) == 0 {
				return false
			}
			i := idx[0]
			l := listLimitFor(string(attrs[i].Key))
			items := stringsOf(attrs[i])
			if l.priority {
				items = priorityFirst(items, prio)
			}
			half := (len(items) + 1) / 2
			if l.keepLast {
				items = items[len(items)-half:]
			} else {
				items = items[:half]
			}
			attrs[i] = attribute.StringSlice(string(attrs[i].Key), items)
			note(l.marker)
			if fits() {
				return true
			}
		}
	}
	switch {
	case cutStrings(1024):
	case halveLists(func(k string) bool { return !isAccess(k) }):
	case halveLists(isAccess):
	case cutStrings(256):
	case cutStrings(64):
	default:
		// what is left that is not protected is left out, the largest first
		gone := map[string]bool{}
		for _, i := range order(func(kv attribute.KeyValue) bool {
			t := kv.Value.Type()
			return (t == attribute.STRING || t == attribute.STRINGSLICE) && !kept(string(kv.Key))
		}) {
			note(MarkerValueLeftOut)
			gone[string(attrs[i].Key)] = true
			if attrs[i].Value.Type() == attribute.STRING {
				leftOut = max(leftOut, len(attrs[i].Value.AsString()))
			} else {
				leftOut = max(leftOut, listBytes(attrs[i].Value.AsStringSlice()))
			}
			if recordSize(slices.DeleteFunc(slices.Clone(attrs), func(kv attribute.KeyValue) bool { return gone[string(kv.Key)] }), bodyBytes) <= budget {
				break
			}
		}
		attrs = slices.DeleteFunc(attrs, func(kv attribute.KeyValue) bool { return gone[string(kv.Key)] })
	}
	return attrs, markers, leftOut
}

// stringsOf is the strings of a list attribute, as a new slice.
func stringsOf(a attribute.KeyValue) []string { return slices.Clone(a.Value.AsStringSlice()) }

// ListLimit is the limit of the list of strings at key: how many entries and how many bytes in all
// (every entry is at most MaxAccessEntryBytes). A list with no rule of its own has MaxListEntries
// and MaxListBytes.
func ListLimit(key string) (entries, bytes int) {
	l := listLimitFor(key)
	return l.entries, l.bytes
}

// nameKey reports whether the key holds a name (of a person, an object, a host, a group): a key whose
// name ends in name, _name, .id, .uid, .group or .address, or is enduser.id, server.address. A cut
// name is a wrong name, so the record says the name is not complete (name_cut).
func nameKey(k string) bool {
	return strings.HasSuffix(k, "namespace") || strings.HasSuffix(k, "name") || strings.HasSuffix(k, ".id") || k == KeyLegacyEndUserID || k == KeyServerAddress ||
		strings.HasSuffix(k, "_name") || strings.HasSuffix(k, ".uid") || strings.HasSuffix(k, ".group") || strings.HasSuffix(k, ".address")
}

// cutIsName reports whether a cut of the value at key is a cut of a name, so that the record names
// name_cut and not value_length: a name (nameKey), and every protected key but url.path, since a
// shortened namespace, kind, group, resource, scope, verb or action is a wrong one, never details.
func cutIsName(k string) bool {
	return nameKey(k) || (protectedKey(k) && k != KeyURLPath)
}

// markersOfKeys are the markers of the keys that attrs still holds (each once, in the order of attrs),
// then extra: a marker for a value the record no longer has (a list the strict step dropped) is not written.
func markersOfKeys(byKey map[string][]string, attrs []attribute.KeyValue, extra []string) []string {
	var out []string
	add := func(m string) {
		if !slices.Contains(out, m) {
			out = append(out, m)
		}
	}
	for _, kv := range attrs {
		for _, m := range byKey[string(kv.Key)] {
			add(m)
		}
	}
	for _, m := range extra {
		add(m)
	}
	return out
}
