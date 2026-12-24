package audit

// v0.33.0: a writer that is not strict counts the records it wrote with a
// combination its rules do not allow. The record is never changed.

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"math/rand"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"go.opentelemetry.io/otel/attribute"
	sdklog "go.opentelemetry.io/otel/sdk/log"
)

func offActionEvent(action string) Event {
	return Event{Action: action, Verb: "create", Outcome: OutcomeDenied, DenialReason: DenialReasonSessionEndNotAllowed, ServerAddress: "h"}
}

func fingerprint(t *testing.T, r *recorder) string {
	t.Helper()
	return fmt.Sprint(attrs(only(t, r)))
}

func TestV33NotAllowed_CountedOnceAndTheRecordIsUnchanged(t *testing.T) {
	resetNotAllowedWarned()
	on, recOn, readerOn := newBareEmitter(t, WithWriter(WriterRequest))
	off, recOff, readerOff := newBareEmitter(t, WithWriter(WriterRequest), WithoutNotAllowedReport())
	ctx := spanCtx(t)
	on.Emit(ctx, offActionEvent(ActionAuthnLoginBasic))
	off.Emit(ctx, offActionEvent(ActionAuthnLoginBasic))
	if got := counted(t, readerOn, MetricNotAllowed, "kind", NotAllowedReasonOffAction); got != 1 {
		t.Errorf("%s{kind=reason_off_action} = %d, want 1", MetricNotAllowed, got)
	}
	if got := counted(t, readerOn, MetricNotAllowed, "action", ActionAuthnLoginBasic); got != 1 {
		t.Errorf("%s{action=%s} = %d, want 1", MetricNotAllowed, ActionAuthnLoginBasic, got)
	}
	if got := counted(t, readerOff, MetricNotAllowed, "kind", NotAllowedReasonOffAction); got != 0 {
		t.Errorf("the report is switched off and counted %d", got)
	}
	if a, b := fingerprint(t, recOn), fingerprint(t, recOff); a != b {
		t.Errorf("the record differs with the report on:\n on: %s\noff: %s", a, b)
	}
}

func TestV33NotAllowed_AnAllowedCombinationCountsNothing(t *testing.T) {
	resetNotAllowedWarned()
	e, _, reader := newBareEmitter(t, WithWriter(WriterRequest))
	e.Emit(spanCtx(t), offActionEvent(ActionAuthnSessionEnd))
	if got := counted(t, reader, MetricNotAllowed, "kind", NotAllowedReasonOffAction); got != 0 {
		t.Errorf("an allowed combination was counted %d times", got)
	}
}

// An action that is not in the lists is labelled other, never by its own text.
func TestV33NotAllowed_AMadeUpWordIsLabelledOther(t *testing.T) {
	resetNotAllowedWarned()
	e, _, reader := newBareEmitter(t, WithWriter(WriterRequest))
	e.Emit(spanCtx(t), offActionEvent("zzz-made-up-action"))
	if got := counted(t, reader, MetricNotAllowed, "action", notAllowedOther); got != 1 {
		t.Errorf("%s{action=other} = %d, want 1", MetricNotAllowed, got)
	}
	if got := counted(t, reader, MetricNotAllowed, "action", "zzz-made-up-action"); got != 0 {
		t.Errorf("the raw action became a label")
	}
	notAllowedLists.Do(loadNotAllowedLists)
	if got := notAllowedLabel(knownReasonSet, "zzz_made_up_reason"); got != notAllowedOther {
		t.Errorf("a made-up reason is labelled %q, want other", got)
	}
	if got := notAllowedLabel(knownReasonSet, DenialReasonSessionEnded); got != DenialReasonSessionEnded {
		t.Errorf("a known reason is labelled %q", got)
	}
}

// A strict writer is refused in EmitChecked and not counted here.
func TestV33NotAllowed_StrictWritersAreNotCounted(t *testing.T) {
	resetNotAllowedWarned()
	for _, w := range []Writer{WriterPAM, WriterIdentityProvider} {
		e, _, reader := newBareEmitter(t, WithWriter(w))
		_ = e.EmitChecked(spanCtx(t), offActionEvent("zzz-made-up-action"))
		if got := counted(t, reader, MetricNotAllowed, "kind", NotAllowedReasonOffAction); got != 0 {
			t.Errorf("%s: counted %d", w, got)
		}
	}
}

// One log line per combination, with a fixed bound on how many are kept.
func TestV33NotAllowed_TheWarningIsBounded(t *testing.T) {
	resetNotAllowedWarned()
	e, _, _ := newBareEmitter(t, WithWriter(WriterRequest))
	for i := 0; i < 3; i++ {
		e.Emit(spanCtx(t), offActionEvent(ActionAuthnLoginBasic))
	}
	if n := notAllowedWarnedN.Load(); n != 1 {
		t.Errorf("combinations warned = %d after three equal records, want 1", n)
	}
	for i := 0; i < notAllowedWarnLimit+10; i++ {
		e.countNotAllowed(spanCtx(t), NotAllowedUnexpectedKey, "x", "", fmt.Sprint("k", i))
	}
	if n := notAllowedWarnedN.Load(); n > notAllowedWarnLimit {
		t.Errorf("combinations warned = %d, want at most %d", n, notAllowedWarnLimit)
	}
	resetNotAllowedWarned()
}

func TestV33NotAllowed_Race(t *testing.T) {
	resetNotAllowedWarned()
	e, _, _ := newBareEmitter(t, WithWriter(WriterRequest))
	ctx := spanCtx(t)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				e.Emit(ctx, offActionEvent(fmt.Sprint("a", g%3)))
			}
		}(g)
	}
	wg.Wait()
	resetNotAllowedWarned()
}

// The report says what Check says: the keys it counts are exactly the keys
// Check reports as unexpected, over the valid base records and over the
// random valid and faulted records of the differential corpus, for every
// writer that is not strict.
func TestV33NotAllowed_SaysWhatCheckSays(t *testing.T) {
	var nCounted, nValid int
	for _, w := range []Writer{WriterRequest, WriterGateway, WriterAction, WriterController} {
		check := func(attrs []attribute.KeyValue, base bool) {
			var want, got []string
			for _, v := range Check(w, attrs) {
				if v.Reason == ReasonUnexpected {
					want = append(want, v.Key)
				}
			}
			for _, f := range notAllowedFindings(w, attrs) {
				got = append(got, f.key)
				if (f.key == KeyDenialReason) != (f.kind == NotAllowedReasonOffAction) {
					t.Errorf("%s: %s has kind %s", w, f.key, f.kind)
				}
			}
			slices.Sort(want)
			slices.Sort(got)
			if !slices.Equal(want, got) {
				t.Fatalf("%s: Check says unexpected %v, the report says %v on %v", w, want, got, attrs)
			}
			if base && len(got) != 0 {
				t.Errorf("%s: a valid base record is counted: %v", w, got)
			}
			if len(got) > 0 {
				nCounted++
			} else {
				nValid++
			}
		}
		check(baseRecord(w), true)
		rnd := rand.New(rand.NewSource(3303))
		for i := 0; i < diffRecords; i++ {
			check(diffRecord(rnd, w), false)
		}
	}
	t.Logf("records counted: %d, not counted: %d", nCounted, nValid)
	if nCounted == 0 {
		t.Error("no corpus record is counted: the equivalence proves nothing for the unexpected_key path")
	}
}

// Through Emit: a record carrying a key outside its condition is counted with
// that key, and its record is unchanged by the report.
func TestV33NotAllowed_SessionEndedOnTheDryRun(t *testing.T) {
	resetNotAllowedWarned()
	e, rec, reader := newBareEmitter(t, WithWriter(WriterRequest))
	e.Emit(spanCtx(t), Event{Action: "restaction.dryRun", Verb: "create", Outcome: OutcomeDenied, DenialReason: DenialReasonSessionEnded, ServerAddress: "h"})
	if got := counted(t, reader, MetricNotAllowed, "kind", NotAllowedReasonOffAction); got != 0 {
		t.Errorf("session_ended on restaction.dryRun is counted %d times, want 0 from v0.33.0", got)
	}
	e.Emit(spanCtx(t), Event{Action: "restaction.dryRun", Verb: "create", Outcome: OutcomeDenied, DenialReason: DenialReasonSessionEndNotAllowed, ServerAddress: "h"})
	if got := counted(t, reader, MetricNotAllowed, "action", "restaction.dryRun"); got != 1 {
		t.Errorf("the control (a reason that is still off this action) counted %d times, want 1", got)
	}
	if len(rec.records) != 2 {
		t.Errorf("records = %d, want 2", len(rec.records))
	}
}

// Every Action constant of the package, and every action the generator
// documents, labels itself: none of them becomes "other".
func TestV33NotAllowed_EveryKnownActionLabelsItself(t *testing.T) {
	notAllowedLists.Do(loadNotAllowedLists)
	fset := token.NewFileSet()
	f, err := parser.ParseDir(fset, ".", func(fi os.FileInfo) bool { return !strings.HasSuffix(fi.Name(), "_test.go") }, 0)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, pkg := range f {
		for _, file := range pkg.Files {
			for _, d := range file.Decls {
				g, ok := d.(*ast.GenDecl)
				if !ok || g.Tok != token.CONST {
					continue
				}
				for _, sp := range g.Specs {
					vs := sp.(*ast.ValueSpec)
					for i, name := range vs.Names {
						if !strings.HasPrefix(name.Name, "Action") || i >= len(vs.Values) {
							continue
						}
						lit, ok := vs.Values[i].(*ast.BasicLit)
						if !ok || lit.Kind != token.STRING {
							continue
						}
						v, _ := strconv.Unquote(lit.Value)
						n++
						if got := notAllowedLabel(knownActionSet, v); got != v {
							t.Errorf("%s = %q is labelled %q", name.Name, v, got)
						}
					}
				}
			}
		}
	}
	if n < 40 {
		t.Errorf("only %d Action constants found", n)
	}
	doc, err := os.ReadFile("internal/schemagen/doc.go")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^\s*\{"(?:request|gateway|action|controller)", "([^"]+)"`).FindAllStringSubmatch(string(doc), -1)
	if len(m) < 30 {
		t.Errorf("only %d documented actions found", len(m))
	}
	for _, x := range m {
		if got := notAllowedLabel(knownActionSet, x[1]); got != x[1] {
			t.Errorf("the documented action %q is labelled %q", x[1], got)
		}
	}
}

func benchEmit(b *testing.B, opts ...Option) {
	rec := &recorder{}
	lp := newBenchProvider(rec)
	e := New(lp.Logger("bench"), append([]Option{WithActor(testActor, ClassController), WithWriter(WriterRequest)}, opts...)...)
	ctx := b.Context()
	ev := Event{Action: "call", Verb: "get", Outcome: OutcomeSuccess, ServerAddress: "h"}
	b.ReportAllocs()
	for b.Loop() {
		e.Emit(ctx, ev)
		rec.records = rec.records[:0]
	}
}

// BenchmarkEmit compares the same Emit with the report on (the default) and
// off. No figure is claimed before it has run on a machine.
func BenchmarkEmit_ReportOn(b *testing.B)  { benchEmit(b) }
func BenchmarkEmit_ReportOff(b *testing.B) { benchEmit(b, WithoutNotAllowedReport()) }

var _ = attribute.String

func newBenchProvider(rec *recorder) *sdklog.LoggerProvider {
	return sdklog.NewLoggerProvider(sdklog.WithProcessor(sdklog.NewSimpleProcessor(rec)))
}
