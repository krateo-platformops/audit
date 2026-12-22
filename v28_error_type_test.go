package audit

import (
	"slices"
	"testing"

	"go.opentelemetry.io/otel/attribute"
)

// v0.28.0: error.type, why a change did not complete. Optional, the controller
// writer's only, only with an outcome of failure or unknown. Emit leaves out
// what Check would refuse, and Check says nothing about an absent key.

func errorTypeEvent(outcome, errorType string) Event {
	return Event{Action: "call", Verb: "create", HTTPMethod: "POST", UserName: "example-controller", ActorClass: ClassController,
		ServerAddress: "api.example.com", Outcome: outcome, ErrorType: errorType}
}

func emitErrorType(t *testing.T, w Writer, ev Event) (map[string]attribute.Value, []Violation) {
	t.Helper()
	e, rec := newEmitter(t, WithWriter(w))
	e.Emit(spanCtx(t), ev)
	got := attrs(only(t, rec))
	var kvs []attribute.KeyValue
	for k, v := range got {
		kvs = append(kvs, attribute.KeyValue{Key: attribute.Key(k), Value: v})
	}
	var about []Violation
	for _, v := range Check(w, kvs) {
		if v.Key == KeyErrorType {
			about = append(about, v)
		}
	}
	return got, about
}

// The list in the schema is the list in the code.
func TestV28_ErrorTypeListIsTheSchemasList(t *testing.T) {
	spec, ok := LookupKey(KeyErrorType)
	if !ok {
		t.Fatal("error.type is not in the schema")
	}
	if !slices.Equal(spec.Values, ErrorTypes()) {
		t.Errorf("schema values %v, ErrorTypes() %v", spec.Values, ErrorTypes())
	}
	if want := []string{"delegated_refused", "delegated_failed", "vendor_refused", "vendor_failed", "transport", "no_answer", "validation", "_OTHER"}; !slices.Equal(ErrorTypes(), want) {
		t.Errorf("ErrorTypes() = %v, want %v", ErrorTypes(), want)
	}
	for _, w := range Writers() {
		level := spec.Writers[w].Level
		if (w == WriterController) != (level == LevelOptional) || (w != WriterController && level != LevelNotApplicable) {
			t.Errorf("writer %s: level %v", w, level)
		}
	}
	if spec.Semconv != "stable" {
		t.Errorf("semconv %v, want stable", spec.Semconv)
	}
}

// Through Emit, then Check: every value of the list is written on a failure and
// on an unknown, and conforms.
func TestV28_EmitWritesEveryValueOnFailureAndUnknown(t *testing.T) {
	for _, outcome := range []string{OutcomeFailure, OutcomeUnknown} {
		for _, v := range ErrorTypes() {
			got, about := emitErrorType(t, WriterController, errorTypeEvent(outcome, v))
			if g, ok := got[KeyErrorType]; !ok || g.AsString() != v {
				t.Errorf("%s %s: written %v", outcome, v, g)
			}
			if len(about) != 0 {
				t.Errorf("%s %s: Check says %v", outcome, v, about)
			}
		}
	}
}

// Never with success or denied, never on another writer, never a value off the
// list: Emit leaves it out, and Check says nothing.
func TestV28_EmitLeavesErrorTypeOut(t *testing.T) {
	for name, c := range map[string]struct {
		w  Writer
		ev Event
	}{
		"success":            {WriterController, errorTypeEvent(OutcomeSuccess, ErrorTypeTransport)},
		"denied":             {WriterController, errorTypeEvent(OutcomeDenied, ErrorTypeTransport)},
		"no outcome":         {WriterController, errorTypeEvent("", ErrorTypeTransport)},
		"a value off list":   {WriterController, errorTypeEvent(OutcomeFailure, "timeout")},
		"another case":       {WriterController, errorTypeEvent(OutcomeFailure, "Transport")},
		"other with a space": {WriterController, errorTypeEvent(OutcomeFailure, "no answer")},
		"the action writer":  {WriterAction, errorTypeEvent(OutcomeFailure, ErrorTypeTransport)},
		"the request writer": {WriterRequest, errorTypeEvent(OutcomeFailure, ErrorTypeTransport)},
		"the gateway writer": {WriterGateway, errorTypeEvent(OutcomeFailure, ErrorTypeTransport)},
		"the pam writer":     {WriterPAM, errorTypeEvent(OutcomeFailure, ErrorTypeTransport)},
	} {
		t.Run(name, func(t *testing.T) {
			got, about := emitErrorType(t, c.w, c.ev)
			if _, ok := got[KeyErrorType]; ok {
				t.Errorf("error.type was written: %v", got[KeyErrorType])
			}
			if len(about) != 0 {
				t.Errorf("Check says %v about an absent optional key", about)
			}
		})
	}
	// an empty value is no value
	got, about := emitErrorType(t, WriterController, errorTypeEvent(OutcomeFailure, ""))
	if _, ok := got[KeyErrorType]; ok || len(about) != 0 {
		t.Errorf("empty: written %v, Check %v", ok, about)
	}
}

// Check on hand-built attributes: the rules the writer's Emit keeps.
func TestV28_CheckErrorType(t *testing.T) {
	base := func(outcome, v string) []attribute.KeyValue {
		return []attribute.KeyValue{attribute.String(KeyOutcome, outcome), attribute.String(KeyErrorType, v)}
	}
	about := func(w Writer, kvs []attribute.KeyValue) []Reason {
		var out []Reason
		for _, v := range Check(w, kvs) {
			if v.Key == KeyErrorType {
				out = append(out, v.Reason)
			}
		}
		return out
	}
	for _, c := range []struct {
		name string
		w    Writer
		kvs  []attribute.KeyValue
		want []Reason
	}{
		{"failure, on list", WriterController, base(OutcomeFailure, ErrorTypeVendorFailed), nil},
		{"unknown, on list", WriterController, base(OutcomeUnknown, ErrorTypeNoAnswer), nil},
		{"success", WriterController, base(OutcomeSuccess, ErrorTypeTransport), []Reason{ReasonUnexpected}},
		{"denied", WriterController, base(OutcomeDenied, ErrorTypeTransport), []Reason{ReasonUnexpected}},
		{"off the list", WriterController, base(OutcomeFailure, "timeout"), []Reason{ReasonBadEnum}},
		{"another writer", WriterAction, base(OutcomeFailure, ErrorTypeTransport), []Reason{ReasonNotForWriter}},
		{"absent", WriterController, []attribute.KeyValue{attribute.String(KeyOutcome, OutcomeFailure)}, nil},
	} {
		got := about(c.w, c.kvs)
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}
