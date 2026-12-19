// Package record is the view of a record's attributes that the conditions of
// the schema (Check's named predicates) read through.
//
// The attribute map is unexported on purpose, and the type lives in its own
// package so that the compiler, not a convention, enforces it: a condition, and
// every helper a condition calls, can read the record only through Get, Has and
// HasPrefix. Every read a condition makes is then visible to strict emit's
// search for the omitted keys that could change a condition's answer: it
// varies only the keys the condition actually read (Trace), to a fixpoint,
// and never has to guess or to keep a hand-written table of what each
// condition reads.
package record

import (
	"slices"
	"strings"

	"go.opentelemetry.io/otel/attribute"
)

// Record is a record's attributes by key. A nil *Record is an empty record.
type Record struct {
	m        map[string]attribute.Value
	tracing  bool
	read     map[string]bool
	prefixes map[string]bool
}

// New wraps m (not copied: a later change to m shows through).
func New(m map[string]attribute.Value) *Record { return &Record{m: m} }

// Get is the value of key k and whether the record carries it.
func (r *Record) Get(k string) (attribute.Value, bool) {
	if r == nil {
		return attribute.Value{}, false
	}
	if r.tracing {
		r.read[k] = true
	}
	v, ok := r.m[k]
	return v, ok
}

// Has reports whether the record carries key k.
func (r *Record) Has(k string) bool { _, ok := r.Get(k); return ok }

// HasPrefix reports whether the record carries a key under prefix.
func (r *Record) HasPrefix(prefix string) bool {
	if r == nil {
		return false
	}
	if r.tracing {
		r.prefixes[prefix] = true
	}
	for k := range r.m {
		if strings.HasPrefix(k, prefix) {
			return true
		}
	}
	return false
}

// HasPrefixExcept reports whether the record carries a key under prefix other
// than the keys in except.
func (r *Record) HasPrefixExcept(prefix string, except ...string) bool {
	if r == nil {
		return false
	}
	if r.tracing {
		r.prefixes[prefix] = true
	}
	for k := range r.m {
		if strings.HasPrefix(k, prefix) && !slices.Contains(except, k) {
			return true
		}
	}
	return false
}

// Clone is a copy of r that shares nothing with it, and does not trace.
func (r *Record) Clone() *Record {
	m := make(map[string]attribute.Value, len(r.m))
	for k, v := range r.m {
		m[k] = v
	}
	return &Record{m: m}
}

// Set gives key k the value v. It is for the search, never for a condition.
func (r *Record) Set(k string, v attribute.Value) { r.m[k] = v }

// Delete removes key k. It is for the search, never for a condition.
func (r *Record) Delete(k string) { delete(r.m, k) }

// Trace starts recording the keys and the prefixes read, forgetting any
// recorded before.
func (r *Record) Trace() {
	r.tracing = true
	r.read = map[string]bool{}
	r.prefixes = map[string]bool{}
}

// Reads is the keys and the prefixes read since Trace.
func (r *Record) Reads() (keys, prefixes map[string]bool) { return r.read, r.prefixes }
