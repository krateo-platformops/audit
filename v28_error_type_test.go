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

// The lists in the schema are the lists in the code.
func TestV28_ErrorTypeListIsTheSchemasList(t *testing.T) {
	spec, ok := LookupKey(KeyErrorType)
	if !ok {
		t.Fatal("error.type is not in the schema")
	}
	if want := []string{"delegated_refused", "delegated_failed", "vendor_refused", "vendor_failed", "rate_limited", "transport", "no_answer", "validation", "_OTHER"}; !slices.Equal(ErrorTypes(), want) {
		t.Errorf("ErrorTypes() = %v, want %v", ErrorTypes(), want)
	}
	for _, w := range Writers() {
		r := spec.Writers[w]
		if want := ErrorTypesFor(w); len(want) == 0 {
			if r.Level != LevelNotApplicable {
				t.Errorf("writer %s: level %v", w, r.Level)
			}
		} else if w == WriterController && r.Level == LevelConditional && r.Check == CondMembershipObjectFailed && slices.Equal(r.Values, want) {
			// v0.34.0: optional, and required on a membership.request or membership.withdraw that failed.
		} else if r.Level != LevelOptional || !slices.Equal(r.Values, want) {
			t.Errorf("writer %s: level %v, values %v, want optional %v", w, r.Level, r.Values, want)
		}
	}
	if !slices.Equal(ErrorTypesFor(WriterPAM), []string{"transport", "no_answer"}) {
		t.Errorf("pam: %v", ErrorTypesFor(WriterPAM))
	}
	if spec.Writers[WriterPAM].OnlyWhen != CondRequestRecordFailed {
		t.Errorf("pam only_when %v", spec.Writers[WriterPAM].OnlyWhen)
	}
	if spec.Semconv != "stable" {
		t.Errorf("semconv %v, want stable", spec.Semconv)
	}
}

// Through Emit, then Check: every value of the list is written on a failure and
// on an unknown, and conforms.
func TestV28_EmitWritesEveryValueOnFailureAndUnknown(t *testing.T) {
	for _, w := range []Writer{WriterController, WriterAction} {
		for _, outcome := range []string{OutcomeFailure, OutcomeUnknown} {
			for _, v := range ErrorTypes() {
				ev := errorTypeEvent(outcome, v)
				if w == WriterAction {
					ev.RecordPhase = RecordPhaseResult // unknown is a result's outcome only
				}
				got, about := emitErrorType(t, w, ev)
				if g, ok := got[KeyErrorType]; !ok || g.AsString() != v {
					t.Errorf("%s %s %s: written %v", w, outcome, v, g)
				}
				if len(about) != 0 {
					t.Errorf("%s %s %s: Check says %v", w, outcome, v, about)
				}
			}
		}
	}
}

func pamErrorTypeEvent(outcome, phase, errorType string) Event {
	return Event{Action: ActionPAMRequest, Verb: "get", Outcome: outcome, RecordPhase: phase, ErrorType: errorType}
}

// The pam writer: transport and no_answer only, failure only, the record of a request
// only. StrictEmit lets it through: nothing is refused.
func TestV28_PAMWritesErrorTypeOnARequestFailure(t *testing.T) {
	for _, v := range []string{ErrorTypeTransport, ErrorTypeNoAnswer} {
		e, rec := newEmitter(t, WithWriter(WriterPAM))
		err := e.EmitChecked(spanCtx(t), pamErrorTypeEvent(OutcomeFailure, RecordPhaseRequest, v))
		var ee *EmitError
		if asEmitError(err, &ee) && slices.Contains(ee.Omitted, KeyErrorType) {
			t.Errorf("%s: the strict writer refused it: %v", v, err)
		}
		if g, ok := attrs(only(t, rec))[KeyErrorType]; !ok || g.AsString() != v {
			t.Errorf("%s: written %v", v, g)
		}
	}
	for name, ev := range map[string]Event{
		"another value":    pamErrorTypeEvent(OutcomeFailure, RecordPhaseRequest, ErrorTypeVendorFailed),
		"unknown":          pamErrorTypeEvent(OutcomeUnknown, RecordPhaseRequest, ErrorTypeNoAnswer),
		"success":          pamErrorTypeEvent(OutcomeSuccess, RecordPhaseRequest, ErrorTypeTransport),
		"denied":           pamErrorTypeEvent(OutcomeDenied, RecordPhaseRequest, ErrorTypeTransport),
		"a stream's open":  {Action: ActionPAMStream, Verb: "get", Outcome: OutcomeFailure, RecordPhase: RecordPhaseOpen, ErrorType: ErrorTypeTransport},
		"a stream's close": {Action: ActionPAMStream, Verb: "get", Outcome: OutcomeFailure, RecordPhase: RecordPhaseClose, ErrorType: ErrorTypeNoAnswer},
	} {
		e, rec := newEmitter(t, WithWriter(WriterPAM))
		_ = e.EmitChecked(spanCtx(t), ev)
		if g, ok := attrs(only(t, rec))[KeyErrorType]; ok {
			t.Errorf("%s: written %v", name, g)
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
		"the request writer": {WriterRequest, errorTypeEvent(OutcomeFailure, ErrorTypeTransport)},
		"the gateway writer": {WriterGateway, errorTypeEvent(OutcomeFailure, ErrorTypeTransport)},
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
		{"another writer", WriterGateway, base(OutcomeFailure, ErrorTypeTransport), []Reason{ReasonNotForWriter}},
		// the request writer has a value of its own from v0.38.0, see v38_username_move_test.go
		{"the request writer, a value only the others have", WriterRequest, append(base(OutcomeFailure, ErrorTypeTransport), attribute.String(KeyAction, ActionAuthnLoginBasic)), []Reason{ReasonBadEnum}},
		{"the action writer", WriterAction, base(OutcomeFailure, ErrorTypeRateLimited), nil},
		{"the action writer, off the list", WriterAction, base(OutcomeFailure, "rate"), []Reason{ReasonBadEnum}},
		{"pam, a request failure", WriterPAM, append(base(OutcomeFailure, ErrorTypeTransport), attribute.String(KeyRecordPhase, RecordPhaseRequest)), nil},
		{"pam, a value only the others have", WriterPAM, append(base(OutcomeFailure, ErrorTypeRateLimited), attribute.String(KeyRecordPhase, RecordPhaseRequest)), []Reason{ReasonBadEnum}},
		{"pam, a stream's close", WriterPAM, append(base(OutcomeFailure, ErrorTypeTransport), attribute.String(KeyRecordPhase, RecordPhaseClose)), []Reason{ReasonUnexpected}},
		{"pam, unknown", WriterPAM, append(base(OutcomeUnknown, ErrorTypeNoAnswer), attribute.String(KeyRecordPhase, RecordPhaseRequest)), []Reason{ReasonUnexpected}},
		{"absent", WriterController, []attribute.KeyValue{attribute.String(KeyOutcome, OutcomeFailure)}, nil},
	} {
		got := about(c.w, c.kvs)
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}
