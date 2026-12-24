package audit

import (
	"slices"
	"strings"
	"unicode/utf8"

	"go.opentelemetry.io/otel/attribute"
)

// The size limits of a record (v0.33.0). Every value has one, and a value that was cut or left out
// is marked (MarkerValueLength, or access_list_entry for the four access lists). The writers cut at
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
	// is cut at a character boundary and the record carries the marker value_length. A string list
	// other than the four access lists has MaxAccessEntryBytes per entry and MaxAccessListBytes in
	// all: an entry that does not fit is left out, never cut.
	MaxValueBytes = 4096
	// MaxSourceIPs and MaxSourceIPsBytes limit krateo.request.source_ips: at most 32 entries and
	// 2,048 bytes together. A longer list keeps its LAST entries, in order (the writer establishes
	// only the last one), and the last one always; the record names the marker source_ips_cut.
	MaxSourceIPs      = 32
	MaxSourceIPsBytes = 2048
	// MaxListEntries and MaxListBytes are the general limit of a list of strings with no rule of
	// its own: 50 entries and 8,192 bytes together, the first entries kept, marked value_length.
	MaxListEntries = 50
	MaxListBytes   = 8192
	// MaxRecordBytes is the most a record holds (as protobuf, with its body). Emit checks it at the
	// end, for every combination of values; see fitRecord for what is cut first.
	MaxRecordBytes = 120000
	// MarkerSourceIPsCut says that krateo.request.source_ips was cut to its last entries (v0.33.0).
	// The marker source_ips keeps its meaning: the addresses are not known.
	MarkerSourceIPsCut = "source_ips_cut"
	// MarkerNameCut says that a NAME in the record (of a person, an object, a host: a key that is
	// identity data or whose key ends in name) was cut at MaxValueBytes: the name is not complete,
	// and must never be read as the name of anybody (v0.33.0).
	MarkerNameCut = "name_cut"
	// MarkerValueLength says that a value of the record was cut, or an entry of a list left out,
	// because of its size (v0.33.0).
	MarkerValueLength = "value_length"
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
}

// listLimits are the lists with a rule of their own. Every other list has defaultListLimit.
var listLimits = map[string]listLimit{
	KeySourceIPs:              {MaxSourceIPs, MaxSourceIPsBytes, true, MarkerSourceIPsCut},
	KeyAccessRecipients:       {maxAccessRecipients, MaxAccessListBytes, false, MarkerValueLength},
	KeyAccessRecipientsBefore: {maxAccessRecipients, MaxAccessListBytes, false, MarkerValueLength},
	KeyAccessRulesAdded:       {maxAccessRules, MaxAccessListBytes, false, MarkerValueLength},
	KeyAccessRulesRemoved:     {maxAccessRules, MaxAccessListBytes, false, MarkerValueLength},
}

var defaultListLimit = listLimit{MaxListEntries, MaxListBytes, false, MarkerValueLength}

// listLimitFor is the limit of the list at key: its own, or the general one.
func listLimitFor(key string) listLimit {
	if l, ok := listLimits[key]; ok {
		return l
	}
	return defaultListLimit
}

// applyListLimit makes items fit l: sanitised, an entry above MaxAccessEntryBytes left out (cut for
// a list that keeps its last entries, so that the last one stays), then the entries that fit, from
// the front or from the back. It reports whether anything changed.
func applyListLimit(l listLimit, items []string) ([]string, bool) {
	changed := false
	kept := make([]string, 0, len(items))
	for _, it := range items {
		it = validUTF8(it)
		if len(it) > MaxAccessEntryBytes {
			changed = true
			if !l.keepLast {
				continue
			}
			it = cutBytes(it, MaxAccessEntryBytes)
		}
		kept = append(kept, it)
	}
	if len(kept) > l.entries {
		changed = true
		if l.keepLast {
			kept = kept[len(kept)-l.entries:]
		} else {
			kept = kept[:l.entries]
		}
	}
	n := 0
	for _, it := range kept {
		n += len(it) + listEntryOverhead
	}
	if n > l.bytes {
		changed = true
		if l.keepLast {
			n, from := 0, len(kept)
			for from > 0 && n+len(kept[from-1])+listEntryOverhead <= l.bytes {
				from--
				n += len(kept[from]) + listEntryOverhead
			}
			if from == len(kept) { // the last entry always stays
				from = len(kept) - 1
			}
			kept = kept[from:]
		} else {
			kept = fitBytes(kept, l.bytes)
		}
	}
	return kept, changed
}

// limitValues applies the size limits to every value of attrs, in place, and returns the markers
// that name what was cut or left out. It is ONE rule over all keys, not a list of keys: a key
// added later is limited as well. Only a string and a list of strings have a length.
//
// Nothing is exempt by name. A key with a format of its own (a hash, an id, an enumeration, a
// name segment) is never longer than the limit while it is valid, so the rule touches only a
// value that already breaks its format; cutting that one changes nothing a reader could use.
func limitValues(attrs []attribute.KeyValue) []string {
	var markers []string
	note := func(m string) {
		if !slices.Contains(markers, m) {
			markers = append(markers, m)
		}
	}
	for i, kv := range attrs {
		switch kv.Value.Type() {
		case attribute.STRING:
			// What is measured is what is sent: a byte that is not valid UTF-8 is replaced by
			// a three-byte character (Sanitize), so it is made valid first.
			if s := validUTF8(kv.Value.AsString()); len(s) > MaxValueBytes {
				attrs[i] = attribute.String(string(kv.Key), cutBytes(s, MaxValueBytes))
				if nameKey(string(kv.Key)) {
					note(MarkerNameCut)
				} else {
					note(MarkerValueLength)
				}
			}
		case attribute.STRINGSLICE:
			l := listLimitFor(string(kv.Key))
			if kept, changed := applyListLimit(l, kv.Value.AsStringSlice()); changed {
				attrs[i] = attribute.StringSlice(string(kv.Key), kept)
				note(l.marker)
			}
		}
	}
	return markers
}

// valueTooLong reports whether the value at key is longer than the limits allow: a string above
// MaxValueBytes, or a list above the limit of its key (entries, bytes, MaxAccessEntryBytes per
// entry).
func valueTooLong(key string, v attribute.Value) bool {
	switch v.Type() {
	case attribute.STRING:
		return len(v.AsString()) > MaxValueBytes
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

// protectedKey is a key fitRecord never cuts: who acted, what, on which object, with which result,
// and the record's own identity.
func protectedKey(k string) bool {
	switch k {
	case KeyAction, KeyVerb, KeyOutcome, KeyLegacyOutcome, KeyUserName, KeyLegacyEndUserID, KeyActorClass,
		KeyRequestID, KeyRecordPhase, KeyIncomplete, KeyEventName, KeySchemaVersion, KeyAffectedUser:
		return true
	}
	return strings.HasPrefix(k, "krateo.audit.object_ref.") || strings.HasPrefix(k, "krateo.audit.cause_ref.") ||
		strings.HasPrefix(k, "k8s.")
}

// attrSize is the size of an attribute as protobuf, near enough: its key, its value and the tags.
func attrSize(kv attribute.KeyValue) int {
	n := len(kv.Key) + 16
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

// fitRecord is the net under the limits of each value: it brings the record, with a body of bodyBytes,
// to at most MaxRecordBytes, in place, and reports whether it cut anything. The order, free text
// first and what says who did what to which object last:
//
//  1. a string of a key that is not protected, the largest first, to 1,024 bytes;
//  2. a list of strings that is not one of the four access lists, the largest first, losing its
//     last entries (the first entries stay; source_ips keeps its last ones);
//  3. one of the four access lists, the largest first, losing its last entries, one entry stays;
//  4. nothing else: a protected value is never cut here (it is above 4,096 bytes never).
//
// The actor, the action, the verb, the object, the outcome and the person are never cut by it.
func fitRecord(attrs []attribute.KeyValue, bodyBytes int) bool {
	if recordSize(attrs, bodyBytes) <= MaxRecordBytes {
		return false
	}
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
	for _, i := range order(func(kv attribute.KeyValue) bool {
		return kv.Value.Type() == attribute.STRING && !protectedKey(string(kv.Key)) && len(kv.Value.AsString()) > 1024
	}) {
		attrs[i] = attribute.String(string(attrs[i].Key), cutBytes(attrs[i].Value.AsString(), 1024))
		if recordSize(attrs, bodyBytes) <= MaxRecordBytes {
			return true
		}
	}
	isAccess := func(k string) bool {
		return k == KeyAccessRecipients || k == KeyAccessRecipientsBefore || k == KeyAccessRulesAdded || k == KeyAccessRulesRemoved
	}
	for _, tier := range []func(string) bool{func(k string) bool { return !isAccess(k) }, isAccess} {
		for {
			idx := order(func(kv attribute.KeyValue) bool {
				return kv.Value.Type() == attribute.STRINGSLICE && tier(string(kv.Key)) && len(kv.Value.AsStringSlice()) > 1
			})
			if len(idx) == 0 {
				break
			}
			i := idx[0]
			items := stringsOf(attrs[i])
			half := (len(items) + 1) / 2
			if listLimitFor(string(attrs[i].Key)).keepLast {
				items = items[len(items)-half:]
			} else {
				items = items[:half]
			}
			attrs[i] = attribute.StringSlice(string(attrs[i].Key), items)
			if recordSize(attrs, bodyBytes) <= MaxRecordBytes {
				return true
			}
		}
	}
	return true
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
	return strings.HasSuffix(k, "name") || strings.HasSuffix(k, ".id") || k == KeyLegacyEndUserID || k == KeyServerAddress ||
		strings.HasSuffix(k, "_name") || strings.HasSuffix(k, ".uid") || strings.HasSuffix(k, ".group") || strings.HasSuffix(k, ".address")
}
