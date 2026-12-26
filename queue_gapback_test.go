package audit

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"go.opentelemetry.io/otel/attribute"
	sdklog "go.opentelemetry.io/otel/sdk/log"
)

// holdExporter is a receiver that does not answer until release is closed, and gives up when the
// context of the call ends.
type holdExporter struct{ release chan struct{} }

func (h *holdExporter) Export(ctx context.Context, _ []sdklog.Record) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-h.release:
		return nil
	}
}
func (h *holdExporter) Shutdown(context.Context) error   { return nil }
func (h *holdExporter) ForceFlush(context.Context) error { return nil }

func shutdownLines(buf *bytes.Buffer) []string {
	var out []string
	for _, l := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		if l != "" {
			out = append(out, l)
		}
	}
	return out
}

// At shutdown there is one line for each reason that has something no Gap has reported, with the same
// message and keys: what was counted and not reported (a Gap is taken only when the queue is empty) and
// what the shutdown itself could not send.
func TestQueue_ShutdownNamesEveryReasonThatIsNotReported(t *testing.T) {
	var logged bytes.Buffer
	h := &holdExporter{release: make(chan struct{})}
	t.Cleanup(func() { close(h.release) })
	var reports int
	var mu sync.Mutex
	q := NewQueue(h, WithQueueLimits(3000, 1000), WithQueueWait(0), WithQueueWriter(WriterRequest),
		WithQueueStateLog(false), WithQueueLogger(slog.New(slog.NewTextHandler(&logged, nil))),
		WithQueueGapReporter(func(context.Context, Gap) { mu.Lock(); reports++; mu.Unlock() }))
	lp := sdklog.NewLoggerProvider(sdklog.WithProcessor(q))
	logger := lp.Logger("t")
	logger.Emit(context.Background(), qRecord(0, 10)) // taken by the run loop and held by the receiver
	time.Sleep(100 * time.Millisecond)
	logger.Emit(context.Background(), qRecord(1, 10)) // waits in the queue
	for n := 2; n < 5; n++ {
		big := qRecord(n, 10)
		big.SetBody(attribute.StringValue(strings.Repeat("b", 2000))) // does not fit: counted queue_full
		logger.Emit(context.Background(), big)
	}
	if got := q.NotSentBy(GapQueueFull); got != 3 {
		t.Fatalf("%d records counted queue_full, want 3", got)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	_ = lp.Shutdown(ctx)
	mu.Lock()
	r := reports
	mu.Unlock()
	if r != 0 {
		t.Errorf("%d Gaps reported: none is reported while the queue holds records", r)
	}
	lines := shutdownLines(&logged)
	if len(lines) != 2 {
		t.Fatalf("%d lines at shutdown, want 2 (one per reason): %q", len(lines), lines)
	}
	want := map[string]string{"queue_full": "count=3", "shutdown": "count=2"}
	for _, l := range lines {
		if !strings.Contains(l, QueueShutdownMessage) || !strings.Contains(l, "metric=krateo.audit.queue.not_sent") {
			t.Errorf("a line without the message or the metric: %q", l)
		}
		ok := false
		for reason, count := range want {
			if strings.Contains(l, "reason="+reason) && strings.Contains(l, count) {
				ok = true
				delete(want, reason)
			}
		}
		if !ok {
			t.Errorf("an unexpected line: %q (want %v)", l, want)
		}
	}
}

// A shutdown that ends in time still names what a Gap was not due to report yet.
func TestQueue_ShutdownNamesWhatAGapWasNotDueToReportYet(t *testing.T) {
	var logged bytes.Buffer
	exp := &qExporter{before: func(_ int, ns []int64) error {
		for _, n := range ns {
			if n >= 0 {
				return errors.New(httpFail + "400 Bad Request (body: x)")
			}
		}
		return nil
	}}
	s := newQSetup(t, exp, WithQueueGapInterval(time.Hour), WithQueueStateLog(false), WithQueueLogger(slog.New(slog.NewTextHandler(&logged, nil))))
	s.send(0, 1, 10) // refused: reported at once
	deadline := time.Now().Add(10 * time.Second)
	for s.reported() < 1 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	s.send(1, 3, 10) // refused twice: the next report is an hour away
	answerFlush(t, s)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := s.lp.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	lines := shutdownLines(&logged)
	if len(lines) != 1 || !strings.Contains(lines[0], "reason=refused") || !strings.Contains(lines[0], "count=2") {
		t.Errorf("the lines at shutdown are %q, want one with reason=refused and count=2", lines)
	}
}

// A Gap record that is not sent gives its numbers back: the records stay counted once, the record is not counted
// as not sent, the metric is not raised a second time, and the next report of the reason waits longer.
func TestQueue_ARefusedGapRecordGivesItsNumberBack(t *testing.T) {
	for _, c := range []struct {
		name string
		err  string
	}{
		{"refused", httpFail + "400 Bad Request (body: x)"},
		{"partly accepted, all of it rejected", "OTLP partial success: x (1 logs rejected)"},
	} {
		refusals := 0
		exp := &qExporter{before: func(_ int, ns []int64) error {
			for _, n := range ns {
				if n == 0 {
					return errors.New(httpFail + "400 Bad Request (body: x)") // the first record, for good
				}
				if n < 0 && refusals < 2 {
					refusals++
					return errors.New(c.err) // the record of the Gap, twice
				}
			}
			return nil
		}}
		s := newQSetup(t, exp, WithQueueGapInterval(40*time.Millisecond), WithQueueBackoff(time.Millisecond, 5*time.Millisecond))
		s.send(0, 1, 10)
		deadline := time.Now().Add(15 * time.Second)
		for time.Now().Before(deadline) {
			s.mu.Lock()
			n := len(s.gaps)
			s.mu.Unlock()
			if n >= 3 {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		answerFlush(t, s)
		s.mu.Lock()
		gaps := append([]Gap(nil), s.gaps...)
		times := append([]time.Time(nil), s.times...)
		s.mu.Unlock()
		if len(gaps) < 3 {
			t.Fatalf("%s: %d reports, want 3: the number must come back and be reported again", c.name, len(gaps))
		}
		for i, g := range gaps {
			if g.Count != 1 || g.Reason != GapRefused {
				t.Errorf("%s: report %d is %+v, want count 1 and reason refused", c.name, i, g)
			}
		}
		if got := s.q.NotSent(); got != 1 {
			t.Errorf("%s: %d records not sent, want 1: the record of a Gap is not counted", c.name, got)
		}
		if got := s.q.NotSentBy(GapRefused); got != 1 {
			t.Errorf("%s: %d counted for refused, want 1", c.name, got)
		}
		if d := times[1].Sub(times[0]); d < 30*time.Millisecond {
			t.Errorf("%s: the second report came %v after the first, want at least the interval", c.name, d)
		}
		if d := times[2].Sub(times[1]); d < 70*time.Millisecond {
			t.Errorf("%s: the third report came %v after the second, want about twice the interval", c.name, d)
		}
		if !exp.distinct()[-1] {
			t.Errorf("%s: the record of the Gap was never sent", c.name)
		}
	}
}

// With no function to report a Gap the numbers stay, and the lines at shutdown name everything since
// the start.
func TestQueue_WithoutAReporterTheNumbersStayForShutdown(t *testing.T) {
	var logged bytes.Buffer
	exp := &qExporter{before: func(int, []int64) error { return errors.New(httpFail + "400 Bad Request (body: x)") }}
	s := answerSetup(t, exp, WithQueueGapInterval(time.Millisecond), WithQueueStateLog(false), WithQueueLogger(slog.New(slog.NewTextHandler(&logged, nil))), WithQueueBackoff(time.Millisecond, 5*time.Millisecond))
	s.send(0, 1, 10)
	answerFlush(t, s)
	time.Sleep(50 * time.Millisecond) // time enough for a Gap to be taken, if one were
	s.send(1, 3, 10)
	answerFlush(t, s)
	time.Sleep(50 * time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := s.lp.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	lines := shutdownLines(&logged)
	if len(lines) != 1 || !strings.Contains(lines[0], "reason=refused") || !strings.Contains(lines[0], "count=3") {
		t.Errorf("the lines at shutdown are %q, want one with reason=refused and count=3", lines)
	}
}

// The wait after a Gap that was not sent doubles each time, but never goes past an hour, or past the
// interval of the queue when that is longer.
func TestQueue_TheWaitAfterANotSentGapStopsAtAnHour(t *testing.T) {
	for _, c := range []struct {
		name     string
		interval time.Duration
		want     time.Duration
	}{
		{"short interval", 10 * time.Millisecond, time.Hour},
		{"interval longer than an hour", 3 * time.Hour, 3 * time.Hour},
	} {
		exp := &qExporter{before: func(int, []int64) error { return nil }}
		s := answerSetup(t, exp, WithQueueGapInterval(c.interval))
		i := slices.Index(gapReasons, GapRefused)
		prev := time.Duration(0)
		for n := 0; n < 40; n++ {
			s.q.mu.Lock()
			s.q.giveBackLocked(Gap{Reason: GapRefused, Count: 1, First: time.Now(), Last: time.Now()})
			w := s.q.gapWait[i]
			s.q.mu.Unlock()
			if w < prev {
				t.Fatalf("%s: the wait went down from %v to %v after %d gives back", c.name, prev, w, n+1)
			}
			if w > c.want {
				t.Fatalf("%s: the wait is %v after %d gives back, want at most %v", c.name, w, n+1, c.want)
			}
			if first := min(2*c.interval, c.want); n == 0 && w != first {
				t.Fatalf("%s: the first wait is %v, want %v (twice the interval, at most the limit)", c.name, w, first)
			}
			prev = w
		}
		if prev != c.want {
			t.Errorf("%s: the wait ends at %v, want %v", c.name, prev, c.want)
		}
	}
}

func TestQueue_NotSentByReason(t *testing.T) {
	exp := &qExporter{before: func(int, []int64) error { return errors.New(httpFail + "400 Bad Request (body: x)") }}
	s := answerSetup(t, exp, WithQueueBackoff(time.Millisecond, 5*time.Millisecond))
	s.send(0, 2, 10)
	answerFlush(t, s)
	for reason, want := range map[string]int64{GapRefused: 2, GapQueueFull: 0, GapTooLarge: 0, GapShutdown: 0, "nonsense": 0, "": 0} {
		if got := s.q.NotSentBy(reason); got != want {
			t.Errorf("NotSentBy(%q) = %d, want %d", reason, got, want)
		}
	}
	if got := s.q.NotSent(); got != 2 {
		t.Errorf("NotSent() = %d, want 2", got)
	}
}

// The numbers of a Gap belong to the queue that made it. When the reporter emits the record into another
// queue, that queue treats it as an ordinary record: its limits and its wait apply, it is counted by
// that queue when it is not sent, and nothing comes back.
func TestQueue_AGapRecordOfAnotherQueueIsAnOrdinaryRecord(t *testing.T) {
	refuse := func(neg bool) func(int, []int64) error {
		return func(_ int, ns []int64) error {
			for _, n := range ns {
				if (n < 0) == neg {
					return errors.New(httpFail + "400 Bad Request (body: x)")
				}
			}
			return nil
		}
	}
	// B refuses the record that A's reporter emits into it
	var loggedB bytes.Buffer
	expB := &qExporter{before: refuse(true)}
	b := NewQueue(expB, WithQueueWriter(WriterRequest), WithQueueStateLog(false), WithQueueLogger(slog.New(slog.NewTextHandler(&loggedB, nil))),
		WithQueueBackoff(time.Millisecond, 5*time.Millisecond))
	lpB := sdklog.NewLoggerProvider(sdklog.WithProcessor(b))
	loggerB := lpB.Logger("b")
	a := NewQueue(&qExporter{before: refuse(false)}, WithQueueWriter(WriterRequest), WithQueueGapInterval(time.Hour),
		WithQueueBackoff(time.Millisecond, 5*time.Millisecond),
		WithQueueGapReporter(func(ctx context.Context, g Gap) { loggerB.Emit(ctx, qRecord(-1, 0)) }))
	lpA := sdklog.NewLoggerProvider(sdklog.WithProcessor(a))
	t.Cleanup(func() { _ = lpA.Shutdown(context.Background()); _ = lpB.Shutdown(context.Background()) })
	lpA.Logger("a").Emit(context.Background(), qRecord(0, 10)) // refused by A: its Gap goes to B
	deadline := time.Now().Add(10 * time.Second)
	for b.NotSent() < 1 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := b.NotSentBy(GapRefused); got != 1 {
		t.Errorf("B counted %d as refused, want 1: the record of A's Gap is an ordinary record there", got)
	}
	if got := b.NotSent(); got != 1 {
		t.Errorf("B: %d records not sent, want 1", got)
	}
	if got := a.NotSent(); got != 1 {
		t.Errorf("A: %d records not sent, want 1 (the record A first refused)", got)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = lpB.Shutdown(ctx)
	lines := shutdownLines(&loggedB)
	if len(lines) != 1 || !strings.Contains(lines[0], "reason=refused") || !strings.Contains(lines[0], "count=1") {
		t.Errorf("B's lines at shutdown are %q, want one with reason=refused and count=1 (not A's number)", lines)
	}

	// B is full and does not wait: the record of A's Gap does not bypass B's limits
	h := &holdExporter{release: make(chan struct{})}
	t.Cleanup(func() { close(h.release) })
	b2 := NewQueue(h, WithQueueWriter(WriterRequest), WithQueueLimits(1<<20, 1), WithQueueWait(0))
	lpB2 := sdklog.NewLoggerProvider(sdklog.WithProcessor(b2))
	loggerB2 := lpB2.Logger("b2")
	a2 := NewQueue(&qExporter{before: refuse(false)}, WithQueueWriter(WriterRequest), WithQueueGapInterval(time.Hour),
		WithQueueBackoff(time.Millisecond, 5*time.Millisecond),
		WithQueueGapReporter(func(ctx context.Context, g Gap) { loggerB2.Emit(ctx, qRecord(-1, 0)) }))
	lpA2 := sdklog.NewLoggerProvider(sdklog.WithProcessor(a2))
	t.Cleanup(func() {
		c, cn := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cn()
		_ = lpA2.Shutdown(context.Background())
		_ = lpB2.Shutdown(c)
	})
	loggerB2.Emit(context.Background(), qRecord(7, 10)) // held by the receiver: B is full (one record at most)
	time.Sleep(100 * time.Millisecond)
	lpA2.Logger("a2").Emit(context.Background(), qRecord(0, 10))
	deadline = time.Now().Add(10 * time.Second)
	for b2.NotSent() < 1 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := b2.NotSentBy(GapQueueFull); got != 1 {
		t.Errorf("B counted %d as queue_full, want 1: the record of A's Gap does not bypass B's limits", got)
	}
}
