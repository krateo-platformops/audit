package audit

import (
	"math/rand"
	"slices"
	"strings"
	"testing"

	"go.opentelemetry.io/otel/attribute"
)

// An Emitter that names no writer marks what v0.18.0 marked: the gaps every
// writer class that may have written the record finds, and for a record whose
// action is not one a scoped writer (pam) declares, that writer is not one of
// them (v0.19.0 third review, HIGH-1: the request writer was dropped from the
// set because it declares one per-action closed set, and a url.path-only record
// of a plain action was marked `target`).
//
// The expectation is computed here, not read from Emit's own choice: the
// marker set of the record without its marker, judged by every writer but pam
// (and by every writer when the action is a pam action), exactly as v0.18.0
// did with the four writers it had.
func TestEmit_WriterlessMarksWhatV0180Marked(t *testing.T) {
	var old []Writer
	for _, w := range schemaWriters {
		if w != WriterPAM && w != WriterIdentityProvider {
			old = append(old, w)
		}
	}
	rnd := rand.New(rand.NewSource(19))
	pick := func(xs ...string) string { return xs[rnd.Intn(len(xs))] }
	for i := 0; i < 600; i++ {
		ev := Event{UserName: pick("alice", ""), UserRoles: []string{"devs"}, ActorClass: Class(pick("human", "agent", "")),
			Action: pick("call", "gateway.mcp", "rest.write", "tool.call", "authn.username.check", ActionPAMRequest, ActionPAMStream, ""),
			Verb:   pick("get", "create", ""), HTTPMethod: pick("GET", "POST", ""), StatusCode: pick2(rnd, 0, 200, 403),
			Outcome: pick(OutcomeSuccess, OutcomeFailure, ""), URLPath: pick("/debug/x", "", "/api/v1/pods"),
			RequestURI: pick("/debug/x", ""), SourceIPs: []string{"10.0.0.1"}, ServerAddress: pick("", "https://api.example.com/x"),
			Namespace: pick("", "ns"), Version: pick("", "v1"), Resource: pick("", "pods"), ObjectName: pick("", "p")}
		// The five configurations of the review: each declared writer, and none.
		for _, cfg := range append([]Writer{""}, old...) {
			var opts []Option
			if cfg != "" {
				opts = append(opts, WithWriter(cfg))
			}
			checkMarkers(t, i, ev, cfg, opts, old)
		}
	}
	// The reviewer's reproduction, stated plainly: a record of a plain action
	// whose only target is url.path conforms for the request writer.
	e, rec := newEmitter(t)
	e.Emit(WithSessionIDForTest(t, spanCtx(t), "s-1"), Event{UserName: "alice", UserRoles: []string{"d"}, ActorClass: ClassHuman,
		Action: "call", Verb: "get", HTTPMethod: "GET", StatusCode: 200, URLPath: "/debug/x", RequestURI: "/debug/x",
		SourceIPs: []string{"10.0.0.1"}, Outcome: OutcomeSuccess})
	var kvs []attribute.KeyValue
	r2 := only(t, rec)
	r2.WalkAttributes(func(kv attribute.KeyValue) bool { kvs = append(kvs, kv); return true })
	if vs := Check(WriterRequest, kvs); len(vs) != 0 {
		t.Errorf("a url.path-only record of a plain action no longer conforms: %v", vs)
	}
}

func pick2(rnd *rand.Rand, xs ...int) int { return xs[rnd.Intn(len(xs))] }

// Only the pam writer is scoped to its own actions: no existing writer is, so
// no existing writer's gaps are ever left out of a writer-less Emitter's marks.
func TestActionScoped_OnlyPAM(t *testing.T) {
	for _, w := range Writers() {
		if got := ActionScoped(w); got != (w == WriterPAM || w == WriterIdentityProvider) {
			t.Errorf("ActionScoped(%s) = %v", w, got)
		}
	}
}

func checkMarkers(t *testing.T, i int, ev Event, cfg Writer, opts []Option, old []Writer) {
	t.Helper()
	e, rec := newEmitter(t, opts...)
	e.Emit(WithSessionIDForTest(t, spanCtx(t), "s-1"), ev)
	r := only(t, rec)
	var kvs, bare []attribute.KeyValue
	var got []string
	r.WalkAttributes(func(kv attribute.KeyValue) bool {
		kvs = append(kvs, kv)
		if string(kv.Key) == KeyIncomplete {
			got = strings.Split(kv.Value.AsString(), ",")
		} else {
			bare = append(bare, kv)
		}
		return true
	})
	ws := old
	if cfg != "" {
		ws = []Writer{cfg}
	}
	if cfg == "" && slices.Contains(declaredActions(WriterPAM), ev.Action) {
		ws = schemaWriters
	}
	want := missingMarkers(ws, bare)
	// The marker the writer-less Emitter adds for pam fields is not a gap.
	got = slices.DeleteFunc(got, func(m string) bool { return m == "" })
	if !slices.Equal(got, want) {
		t.Fatalf("event %d (%q), writer %q: Emit marked %v, v0.18.0 marked %v\nrecord: %v", i, ev.Action, cfg, got, want, kvs)
	}
}
