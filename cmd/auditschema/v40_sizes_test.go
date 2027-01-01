package main

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"go.opentelemetry.io/otel/attribute"

	"github.com/krateo-platformops/audit"
)

const storedList = `JSONExtract\(LogAttributes\['([^']+)'\], 'Array\(String\)'\)`

// The comparisons of the column value_too_long. evalSQL does not read length(), so evalSizes decides each of them from
// the numbers and the keys in the SQL, and evalSQL the rest (the sign of v0.33.0, AND and OR).
var (
	stringsAboveRe = regexp.MustCompile(`arrayExists\(\(k, v\) -> NOT has\(\[([^\]]*)\], k\) AND length\(v\) > (\d+), mapKeys\(LogAttributes\), mapValues\(LogAttributes\)\)`)
	stringAboveRe  = regexp.MustCompile(`length\(LogAttributes\['([^']+)'\]\) > (\d+)`)
	entryAboveRe   = regexp.MustCompile(`arrayExists\(e -> length\(e\) > (\d+), ` + storedList + `\)`)
	entriesAboveRe = regexp.MustCompile(`length\(` + storedList + `\) > (\d+)`)
	bytesAboveRe   = regexp.MustCompile(`arraySum\(arrayMap\(e -> length\(e\) \+ 6, ` + storedList + `\)\) > (\d+)`)
)

// evalSizes evaluates the predicate of value_too_long on a stored row. A comparison it does not know stays in the text,
// and evalSQL refuses it.
func evalSizes(t *testing.T, pred string, row map[string]string) bool {
	t.Helper()
	number := func(s string) int {
		n, err := strconv.Atoi(s)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	list := func(key string) []string { // as JSONExtract: no list in the text is an empty one
		var out []string
		if json.Unmarshal([]byte(row[key]), &out) != nil {
			return nil
		}
		return out
	}
	decide := func(re *regexp.Regexp, holds func(m []string) bool) {
		pred = re.ReplaceAllStringFunc(pred, func(s string) string {
			if holds(re.FindStringSubmatch(s)) {
				return "'1' = '1'"
			}
			return "'1' = '0'"
		})
	}
	decide(stringsAboveRe, func(m []string) bool {
		for k, v := range row {
			if !strings.Contains(m[1], "'"+k+"'") && len(v) > number(m[2]) {
				return true
			}
		}
		return false
	})
	decide(entryAboveRe, func(m []string) bool {
		return slices.ContainsFunc(list(m[2]), func(e string) bool { return len(e) > number(m[1]) })
	})
	decide(bytesAboveRe, func(m []string) bool {
		n := 0
		for _, e := range list(m[1]) {
			n += len(e) + 6
		}
		return n > number(m[2])
	})
	decide(entriesAboveRe, func(m []string) bool { return len(list(m[1])) > number(m[2]) })
	decide(stringAboveRe, func(m []string) bool { return len(row[m[1]]) > number(m[2]) })
	got, err := evalSQL(pred, row)
	if err != nil {
		t.Fatalf("%v\n%s", err, pred)
	}
	return got
}

// The column value_too_long counts a row exactly when Check reports too-long: a list of claimed addresses above its
// limit in entries or in bytes, and, once the record shows a newer writer by the key or its marker, any other value.
func TestSQL_ValueTooLongCountsTheClaimedAddresses(t *testing.T) {
	addresses := func(n int) []string {
		var out []string
		for i := range n {
			out = append(out, fmt.Sprintf("203.0.113.%d", i))
		}
		return out
	}
	claimed := func(items ...string) attribute.KeyValue {
		return attribute.StringSlice(audit.KeyClaimedAddresses, items)
	}
	sources := attribute.StringSlice(audit.KeySourceIPs, addresses(audit.MaxSourceIPs+1))
	mark := attribute.String(audit.KeyIncomplete, audit.MarkerClaimedAddressesCut)
	wide := slices.Repeat([]string{strings.Repeat("x", 60)}, audit.MaxClaimedAddresses) // 32 entries of 66 bytes each
	_, sql, _ := runIt(t, "", "sql")
	for _, w := range []audit.Writer{audit.WriterRequest, audit.WriterGateway, audit.WriterAction} {
		pred := countIfOf(t, rulesQuery(t, sql, w), "value_too_long")
		for _, tc := range []struct {
			name  string
			attrs []attribute.KeyValue
			want  bool
		}{
			{"as many as the limit", []attribute.KeyValue{claimed(addresses(audit.MaxClaimedAddresses)...)}, false},
			{"one more than the limit", []attribute.KeyValue{claimed(addresses(audit.MaxClaimedAddresses + 1)...)}, true},
			{"more bytes than the limit", []attribute.KeyValue{claimed(wide...)}, true},
			{"an entry above its limit", []attribute.KeyValue{claimed(strings.Repeat("x", audit.MaxAccessEntryBytes+1))}, true},
			{"a long source_ips beside the key", []attribute.KeyValue{claimed("203.0.113.7"), sources}, true},
			{"a long source_ips beside the marker", []attribute.KeyValue{mark, sources}, true},
			{"a long source_ips, no sign of a newer writer", []attribute.KeyValue{sources}, false},
			{"a long user agent beside the key", []attribute.KeyValue{claimed("203.0.113.7"), attribute.String(audit.KeyUserAgent, strings.Repeat("x", audit.MaxValueBytes+1))}, true},
		} {
			attrs := append([]attribute.KeyValue{attribute.String(audit.KeyAction, "call")}, tc.attrs...)
			counted := evalSizes(t, pred, rowOf(attrs))
			reported := slices.ContainsFunc(audit.Check(w, attrs), func(v audit.Violation) bool { return v.Reason == audit.ReasonTooLong })
			if counted != tc.want || reported != tc.want {
				t.Errorf("%s, %s: SQL counts %v, Check reports %v; want %v", w, tc.name, counted, reported, tc.want)
			}
		}
	}
}
