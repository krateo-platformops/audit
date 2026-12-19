package record

import (
	"testing"

	"go.opentelemetry.io/otel/attribute"
)

func TestRecord_TracesWhatIsRead(t *testing.T) {
	r := New(map[string]attribute.Value{"a": attribute.StringValue("x"), "p.b": attribute.StringValue("y")})
	r.Trace()
	if _, ok := r.Get("a"); !ok {
		t.Fatal("a is missing")
	}
	if r.Has("nope") {
		t.Fatal("nope is present")
	}
	if !r.HasPrefix("p.") || !r.HasPrefixExcept("p.", "q") || r.HasPrefixExcept("p.", "p.b") {
		t.Fatal("prefix reads are wrong")
	}
	keys, prefixes := r.Reads()
	if !keys["a"] || !keys["nope"] || keys["p.b"] || !prefixes["p."] {
		t.Fatalf("reads: %v %v", keys, prefixes)
	}
	var nilRec *Record
	if _, ok := nilRec.Get("a"); ok || nilRec.HasPrefix("p.") {
		t.Fatal("a nil Record is not empty")
	}
	c := r.Clone()
	c.Delete("a")
	if !r.Has("a") {
		t.Fatal("Clone shares its map")
	}
}
