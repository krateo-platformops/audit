package audit_test

import (
	"bytes"
	"reflect"
	"strings"
	"testing"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/audit/audittest"
	"go.opentelemetry.io/otel/attribute"
)

const sentinel = "SENTINEL-must-not-leak"

func emitCheckedRecord(t *testing.T, w audit.Writer, ev audit.Event) (error, []attribute.KeyValue) {
	t.Helper()
	rec := audittest.NewRecorder(t)
	var opts []audit.Option
	if w != "" {
		opts = append(opts, audit.WithWriter(w))
	}
	err := audit.New(rec.Logger("test/audit"), opts...).EmitChecked(emitCtx(t), ev)
	return err, audittest.Attributes(rec.Only(t))
}

// (a) The error is non-nil exactly when something was omitted (or the record
// does not conform for a reason other than a gap).
func TestEmitChecked_ErrorIffSomethingWasRefused(t *testing.T) {
	err, attrs := emitCheckedRecord(t, audit.WriterPAM, closeEvent())
	if err != nil {
		t.Fatalf("a conforming record returned %v", err)
	}
	if v := audit.Check(audit.WriterPAM, attrs); len(v) != 0 {
		t.Fatalf("the control record does not conform: %v", v)
	}
	for name, mutate := range map[string]func(*audit.Event){
		"subresource":  func(e *audit.Event) { e.Subresource = "Exec" },
		"verb":         func(e *audit.Event) { e.Verb = "zzz" },
		"outcome":      func(e *audit.Event) { e.Outcome = "bogus" },
		"on_behalf_of": func(e *audit.Event) { e.OnBehalfOf = "bob" },
	} {
		ev := closeEvent()
		mutate(&ev)
		err, attrs := emitCheckedRecord(t, audit.WriterPAM, ev)
		if err == nil {
			t.Errorf("%s: something was omitted and the error is nil", name)
		}
		var ee *audit.EmitError
		if !asEmitError(err, &ee) || (len(ee.Omitted) == 0 && len(ee.Violations) == 0) {
			t.Errorf("%s: the error does not name what was refused: %v", name, err)
		}
		if len(ee.Omitted) > 0 {
			for _, k := range ee.Omitted {
				if hasKey(attrs, k) {
					t.Errorf("%s: %s is reported omitted and is on the record", name, k)
				}
			}
		}
	}
	// A gap alone (a missing key) is not a refusal.
	ev := closeEvent()
	ev.PAM.GrantID = ""
	if err, _ := emitCheckedRecord(t, audit.WriterPAM, ev); err != nil {
		t.Errorf("a missing key alone returned %v", err)
	}
}

func asEmitError(err error, target **audit.EmitError) bool {
	ee, ok := err.(*audit.EmitError)
	if ok {
		*target = ee
	}
	return ok
}

// (b) The error carries keys and reasons, never a value of the event.
func TestEmitChecked_ErrorCarriesNoValue(t *testing.T) {
	ev := closeEvent()
	ev.Subresource = "Exec" + sentinel
	ev.Verb = "v" + sentinel
	ev.Outcome = "o" + sentinel
	ev.Resource = "R" + sentinel
	ev.RecordPhase = "p" + sentinel
	ev.Content.Capture = "c" + sentinel
	ev.PAM.GrantID = "a b " + sentinel
	ev.OnBehalfOf = sentinel
	ev.HTTPMethod = "m " + sentinel
	ev.Action = "a" + sentinel
	err, attrs := emitCheckedRecord(t, audit.WriterPAM, ev)
	if err == nil {
		t.Fatal("nil error")
	}
	if strings.Contains(err.Error(), sentinel) {
		t.Errorf("the error carries a value: %v", err)
	}
	for _, kv := range attrs {
		if strings.Contains(string(kv.Key), sentinel) {
			t.Errorf("a key carries a value: %s", kv.Key)
		}
	}
}

// (c) Emit and EmitChecked write byte-identical records.
func TestEmitChecked_WritesWhatEmitWrites(t *testing.T) {
	for name, ev := range map[string]audit.Event{
		"conforming": closeEvent(),
		"refused": func() audit.Event {
			e := closeEvent()
			e.Subresource = "Exec"
			e.OnBehalfOf = "bob"
			return e
		}(),
	} {
		for _, w := range []audit.Writer{audit.WriterPAM, ""} {
			_, a := emitRecord(t, w, ev)
			_, b := emitCheckedRecord(t, w, ev)
			if !sameAttrs(a, b) {
				t.Errorf("%s/%q: Emit and EmitChecked wrote different records", name, w)
			}
		}
	}
}

func sameAttrs(a, b []attribute.KeyValue) bool {
	norm := func(x []attribute.KeyValue) map[string]string {
		m := map[string]string{}
		for _, kv := range x {
			m[string(kv.Key)] = kv.Value.Emit()
		}
		return m
	}
	// The request and span ids differ per Emit; compare the rest.
	ma, mb := norm(a), norm(b)
	for _, k := range []string{audit.KeyRequestID} {
		delete(ma, k)
		delete(mb, k)
	}
	return reflect.DeepEqual(ma, mb) && bytes.Equal([]byte(strings.Join(keysOf(a), ",")), []byte(strings.Join(keysOf(b), ",")))
}

func keysOf(x []attribute.KeyValue) []string {
	out := make([]string, len(x))
	for i, kv := range x {
		out[i] = string(kv.Key)
	}
	return out
}

// (d) A writer that is not strict always gets nil, even on a record Check refuses.
func TestEmitChecked_NonStrictWriterAlwaysNil(t *testing.T) {
	ev := closeEvent()
	ev.Subresource = "Exec"
	ev.Verb = "zzz"
	ev.Outcome = "bogus"
	for _, w := range []audit.Writer{"", audit.WriterRequest} {
		err, attrs := emitCheckedRecord(t, w, ev)
		if err != nil {
			t.Errorf("writer %q: got %v, want nil", w, err)
		}
		_ = attrs
	}
	var nilE *audit.Emitter
	if err := nilE.EmitChecked(emitCtx(t), ev); err != nil {
		t.Errorf("nil Emitter: %v", err)
	}
}
