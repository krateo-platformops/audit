package audit

// v0.33.0: krateo.audit.object_ref.scope. Emit writes namespaced by itself
// when there is a namespace; only the writer says cluster; cluster with a
// namespace is a contradiction (except core namespaces).

import (
	"testing"

	"go.opentelemetry.io/otel/attribute"
)

func scopeEmit(t *testing.T, w Writer, ev Event) (string, bool) {
	t.Helper()
	v, ok := valOf(emitAccess(t, w, ev), KeyObjectScope)
	return v.AsString(), ok
}

func TestV33Scope_EmitWritesNamespacedItself(t *testing.T) {
	ev := Event{Action: "call", Verb: "get", Resource: "pods", Namespace: "example-ns", Outcome: OutcomeSuccess, ServerAddress: "h"}
	if got, ok := scopeEmit(t, WriterRequest, ev); !ok || got != "namespaced" {
		t.Fatalf("scope = %q, %v; want namespaced", got, ok)
	}
	ev.Namespace = ""
	if _, ok := scopeEmit(t, WriterRequest, ev); ok {
		t.Fatal("no namespace and no word from the writer: the scope must be absent (not known)")
	}
	ev = Event{Action: "call", Verb: "create", Resource: "namespaces", Namespace: "example-ns", Outcome: OutcomeSuccess, ServerAddress: "h"}
	if _, ok := scopeEmit(t, WriterRequest, ev); ok {
		t.Fatal("core namespaces: the namespace is the object's own name, Emit must not call it namespaced")
	}
}

func TestV33Scope_ClusterOnlyFromTheWriter(t *testing.T) {
	ev := Event{Action: "call", Verb: "create", Group: "rbac.authorization.k8s.io", Resource: "clusterrolebindings", ObjectScope: "cluster", Outcome: OutcomeSuccess, ServerAddress: "h"}
	if got, ok := scopeEmit(t, WriterRequest, ev); !ok || got != "cluster" {
		t.Fatalf("scope = %q, %v; want cluster", got, ok)
	}
	ev = Event{Action: "call", Verb: "create", Resource: "namespaces", Namespace: "example-ns", ObjectScope: "cluster", Outcome: OutcomeSuccess, ServerAddress: "h"}
	if got, ok := scopeEmit(t, WriterRequest, ev); !ok || got != "cluster" {
		t.Fatalf("core namespaces with cluster: scope = %q, %v; want cluster", got, ok)
	}
}

func TestV33Scope_ContradictionAndUnknownValueAreLeftOut(t *testing.T) {
	ev := Event{Action: "call", Verb: "get", Resource: "pods", Namespace: "example-ns", ObjectScope: "cluster", Outcome: OutcomeSuccess, ServerAddress: "h"}
	if _, ok := scopeEmit(t, WriterRequest, ev); ok {
		t.Fatal("cluster with a namespace: Emit must leave the scope out")
	}
	ev.ObjectScope = "everywhere"
	if _, ok := scopeEmit(t, WriterRequest, ev); ok {
		t.Fatal("an unknown value must be left out")
	}
}

func TestV33Scope_OtherWritersHaveNone(t *testing.T) {
	ev := Event{Action: "call", Verb: "get", Resource: "pods", Namespace: "example-ns", ObjectScope: "namespaced", Outcome: OutcomeSuccess, ServerAddress: "h"}
	for _, w := range []Writer{WriterGateway, WriterPAM} {
		if _, ok := scopeEmit(t, w, ev); ok {
			t.Fatalf("writer %s must not write the scope", w)
		}
	}
}

func TestV33Scope_AnEmitterWithoutAWriterWritesIt(t *testing.T) {
	ev := Event{Action: "call", Verb: "get", Resource: "pods", Namespace: "example-ns", Outcome: OutcomeSuccess, ServerAddress: "h"}
	for _, w := range []Writer{"", WriterController, WriterAction} {
		if got, ok := scopeEmit(t, w, ev); !ok || got != "namespaced" {
			t.Errorf("writer %q: scope = %q, %v; want namespaced", w, got, ok)
		}
	}
}

func TestV33Scope_CheckReportsContradictionAndStaysQuietWhenAbsent(t *testing.T) {
	ev := Event{Action: "call", Verb: "get", Resource: "pods", Namespace: "example-ns", Outcome: OutcomeSuccess, ServerAddress: "h"}
	attrs := emitAccess(t, WriterRequest, ev)
	for _, v := range Check(WriterRequest, attrs) {
		if v.Key == KeyObjectScope {
			t.Fatalf("a good scope was reported: %+v", v)
		}
	}
	bad := append([]attribute.KeyValue{}, attrs...)
	for i := range bad {
		if string(bad[i].Key) == KeyObjectScope {
			bad[i] = attribute.String(KeyObjectScope, "cluster")
		}
	}
	found := false
	for _, v := range Check(WriterRequest, bad) {
		if v.Key == KeyObjectScope {
			found = true
		}
	}
	if !found {
		t.Fatal("cluster with a namespace was not reported by Check")
	}
}
