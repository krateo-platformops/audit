package audit

import (
	"slices"
	"testing"

	"go.opentelemetry.io/otel/attribute"
)

// krateo.audit.content.output_behind_at_end: an optional boolean of the pam
// writer, on the close record of an exec or attach stream whose capture is
// complete.

func TestOutputBehind_Key(t *testing.T) {
	d, ok := LookupKey("krateo.audit.content.output_behind_at_end")
	if !ok || d.Name != KeyContentOutputBehindAtEnd || d.Type != TypeBool || len(d.Values) > 0 || d.Marker != "" || d.OnlyWhen != CondPAMOutputBehindAllowed {
		t.Errorf("the key: %v %+v", ok, d)
	}
	for _, w := range Writers() {
		want := LevelNotApplicable
		if w == WriterPAM {
			want = LevelOptional
		}
		if got := d.Writers[w].Level; got != want {
			t.Errorf("%s: level %v, want %v", w, got, want)
		}
	}
}

// Every action, phase, stream kind, outcome and capture, with the key absent,
// true and false: absent is never reported, and both values are reported,
// alone and as unexpected, everywhere but on the records that may carry them.
func TestOutputBehind_WhereItMayBe(t *testing.T) {
	d, _ := LookupKey(KeyContentCapture)
	captures := append([]string{"", "other"}, d.Values...)
	allowed, refused := 0, 0
	for _, action := range []string{"", ActionPAMStream, ActionPAMRequest, ActionPAMReplay, ActionPAMReplayList} {
		for _, phase := range []string{"", RecordPhaseRequest, RecordPhaseOpen, RecordPhaseClose} {
			for _, sub := range []string{"", "exec", "attach", "portforward", "log"} {
				for _, outcome := range []string{"", OutcomeSuccess, OutcomeFailure, OutcomeDenied} {
					for _, capture := range captures {
						rec := pamStreamClose()
						for _, kv := range []attribute.KeyValue{attribute.String(KeyAction, action), attribute.String(KeyRecordPhase, phase),
							attribute.String(KeyObjectSubresource, sub), attribute.String(KeyOutcome, outcome), attribute.String(KeyContentCapture, capture)} {
							if rec = without(rec, string(kv.Key)); kv.Value.AsString() != "" {
								rec = with(rec, kv)
							}
						}
						may := action == ActionPAMStream && phase == RecordPhaseClose && (sub == "exec" || sub == "attach") &&
							(outcome == OutcomeSuccess || outcome == OutcomeFailure) && capture == ContentCaptureComplete
						if may {
							allowed++
						} else {
							refused++
						}
						what := []string{action, phase, sub, outcome, capture}
						if got := Holds(CondPAMOutputBehindAllowed, rec); got != may {
							t.Errorf("%q: the condition holds %v, want %v", what, got, may)
						}
						absent := Check(WriterPAM, rec)
						for _, v := range absent {
							if v.Key == KeyContentOutputBehindAtEnd {
								t.Errorf("%q: absent is reported as %s", what, v.Reason)
							}
						}
						for _, behind := range []bool{true, false} {
							got := Check(WriterPAM, with(rec, attribute.Bool(KeyContentOutputBehindAtEnd, behind)))
							var own, rest []Violation
							for _, v := range got {
								if v.Key == KeyContentOutputBehindAtEnd {
									own = append(own, v)
								} else {
									rest = append(rest, v)
								}
							}
							if !slices.Equal(rest, absent) {
								t.Errorf("%q, %v: the other findings are %v, without the key %v", what, behind, rest, absent)
							}
							var want []Violation
							if !may {
								want = []Violation{un(KeyContentOutputBehindAtEnd)}
							}
							if !slices.Equal(own, want) {
								t.Errorf("%q, %v: %v, want %v", what, behind, own, want)
							}
						}
					}
				}
			}
		}
	}
	if allowed != 4 || refused == 0 {
		t.Errorf("%d shapes may carry the key and %d may not", allowed, refused)
	}
}

// Whole records: the ones that may carry the key conform with it absent, true
// and false; the others conform only without it.
func TestOutputBehind_WholeRecords(t *testing.T) {
	complete := attribute.String(KeyContentCapture, ContentCaptureComplete)
	attach := func(rec []attribute.KeyValue) []attribute.KeyValue {
		return with(rec, attribute.String(KeyObjectSubresource, "attach"), attribute.String(KeyURLPath, "/api/v1/namespaces/tenant-a/pods/web-0/attach"))
	}
	forward := with(without(piecesClose(), KeyContentBytesStdin, KeyContentBytesStdout, KeyContentBytesStderr, KeyObjectContainer), complete,
		attribute.String(KeyObjectSubresource, "portforward"), attribute.Int64(KeyContentBytesForward, 2048),
		attribute.String(KeyURLPath, "/api/v1/namespaces/tenant-a/pods/web-0/portforward"))
	for _, tc := range []struct {
		name string
		may  bool
		rec  []attribute.KeyValue
	}{
		{"an exec, whole", true, pamStreamClose()},
		{"an exec, in pieces", true, with(piecesClose(), complete)},
		{"an attach, whole", true, attach(pamStreamClose())},
		{"an attach, in pieces", true, attach(with(piecesClose(), complete))},
		{"a port-forward", false, forward},
		{"terminated at the cap", false, with(piecesClose(), attribute.String(KeyContentCapture, ContentCaptureTerminatedAtCap))},
		{"cut off", false, with(piecesClose(), attribute.String(KeyContentCapture, ContentCaptureStreamCut))},
		{"partial", false, partialClose()},
		{"failed", false, with(without(pamStreamClose(), KeyContentSHA256, KeyContentObjectKey), attribute.String(KeyContentCapture, ContentCaptureFailed))},
		{"an open record", false, pamStreamOpen()},
		{"a request", false, pamRequestRecord()},
		{"a refusal", false, pamDenied()},
		{"a replay", false, pamReplayRecord()},
		{"a replay of pieces", false, replayInPieces(ContentCheckOk, 3)},
		{"a failed replay", false, replayFailed(ContentCheckUnavailable, 503)},
		{"a listing", false, replayList()},
	} {
		if got := Check(WriterPAM, tc.rec); len(got) > 0 {
			t.Errorf("%s, absent: %v", tc.name, got)
		}
		for _, behind := range []bool{true, false} {
			var want []Violation
			if !tc.may {
				want = []Violation{un(KeyContentOutputBehindAtEnd)}
			}
			if got := Check(WriterPAM, with(tc.rec, attribute.Bool(KeyContentOutputBehindAtEnd, behind))); !slices.Equal(got, want) {
				t.Errorf("%s, %v: %v, want %v", tc.name, behind, got, want)
			}
		}
	}
}

// A real boolean only.
func TestOutputBehind_IsABoolean(t *testing.T) {
	want := []Violation{{Key: KeyContentOutputBehindAtEnd, Reason: ReasonBadType}}
	for _, kv := range []attribute.KeyValue{
		attribute.String(KeyContentOutputBehindAtEnd, "true"),
		attribute.String(KeyContentOutputBehindAtEnd, "false"),
		attribute.Int64(KeyContentOutputBehindAtEnd, 1),
		attribute.Int64(KeyContentOutputBehindAtEnd, 0),
	} {
		if got := Check(WriterPAM, with(pamStreamClose(), kv)); !slices.Equal(got, want) {
			t.Errorf("%v: %v, want %v", kv.Value, got, want)
		}
	}
}

// No other writer may write it, on any action; without it none reports it.
func TestOutputBehind_OtherWriters(t *testing.T) {
	for _, w := range Writers() {
		if w == WriterPAM {
			continue
		}
		for _, action := range []string{"call", ActionPAMStream, ActionPAMReplay} {
			rec := with(baseRecord(w), attribute.String(KeyAction, action))
			for _, v := range Check(w, rec) {
				if v.Key == KeyContentOutputBehindAtEnd {
					t.Errorf("%s, %s: absent is reported as %s", w, action, v.Reason)
				}
			}
			for _, behind := range []bool{true, false} {
				got := Check(w, with(rec, attribute.Bool(KeyContentOutputBehindAtEnd, behind)))
				if !has(got, Violation{Key: KeyContentOutputBehindAtEnd, Reason: ReasonNotForWriter}) {
					t.Errorf("%s, %s, %v: %v, want not-for-writer", w, action, behind, got)
				}
			}
		}
	}
}
