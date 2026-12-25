package audit

// The queue says when the receiver cannot be reached and when it can again, and how many records wait
// (v0.35.0): two lines of the logger, Queue.Waiting and two gauges, and a 503 that is repeated whatever
// its body says.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"go.opentelemetry.io/otel/sdk/log"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type stateClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *stateClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *stateClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type stateLog struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *stateLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *stateLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func (l *stateLog) lines(msg string) []string {
	var out []string
	for _, ln := range strings.Split(l.String(), "\n") {
		if strings.Contains(ln, "msg=\""+msg+"\"") {
			out = append(out, ln)
		}
	}
	return out
}

func handlerOf(asJSON bool, w *stateLog) slog.Handler {
	if asJSON {
		return slog.NewJSONHandler(w, nil)
	}
	return slog.NewTextHandler(w, nil)
}

// jsonLines are the lines of the JSON form whose msg is msg, each as a map.
func (l *stateLog) jsonLines(t *testing.T, msg string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, ln := range strings.Split(l.String(), "\n") {
		if strings.TrimSpace(ln) == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(ln), &m); err != nil {
			t.Fatalf("a line is not JSON: %q", ln)
		}
		if m["msg"] == msg {
			out = append(out, m)
		}
	}
	return out
}

func stateWaitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("waited for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

func (f *qExporter) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

type stateSetup struct {
	q     *Queue
	lp    *log.LoggerProvider
	exp   *qExporter
	clock *stateClock
	lg    *stateLog
	down  atomic.Bool
	hold  atomic.Bool // set while emit is putting records in: the exporter waits, so the first try sees all of them
}

func newStateSetup(t *testing.T, down bool, errf func() error, opts ...QueueOption) *stateSetup {
	t.Helper()
	return newStateSetupFormat(t, false, down, errf, opts...)
}

// newStateSetupFormat is newStateSetup with the lines written in the JSON form of slog when asJSON is set.
func newStateSetupFormat(t *testing.T, asJSON, down bool, errf func() error, opts ...QueueOption) *stateSetup {
	t.Helper()
	s := &stateSetup{clock: &stateClock{t: time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)}, lg: &stateLog{}}
	s.down.Store(down)
	if errf == nil {
		errf = func() error { return &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED} }
	}
	s.exp = &qExporter{before: func(int, []int64) error {
		for s.hold.Load() {
			time.Sleep(50 * time.Microsecond)
		}
		if s.down.Load() {
			return errf()
		}
		return nil
	}}
	opts = append([]QueueOption{WithQueueBackoff(time.Microsecond, time.Microsecond), withQueueClock(s.clock.Now),
		WithQueueLogger(slog.New(handlerOf(asJSON, s.lg)))}, opts...)
	s.q = NewQueue(s.exp, opts...)
	s.lp = log.NewLoggerProvider(log.WithProcessor(s.q))
	t.Cleanup(func() {
		s.down.Store(false)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = s.lp.Shutdown(ctx)
	})
	return s
}

func (s *stateSetup) emit(n int) {
	s.hold.Store(true)
	defer s.hold.Store(false)
	for i := 0; i < n; i++ {
		s.lp.Logger("t").Emit(context.Background(), qRecord(i, 10))
	}
}

func (s *stateSetup) works(t *testing.T) {
	t.Helper()
	s.down.Store(false)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := s.q.ForceFlush(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestQueueState_OneFailureLineAnHourAndOneRecoveryLine(t *testing.T) {
	s := newStateSetup(t, true, nil)
	s.emit(3)
	stateWaitFor(t, "1000 failed tries", func() bool { return s.exp.callCount() >= 1000 })
	if got := len(s.lg.lines(QueueExportFailedMessage)); got != 1 {
		t.Fatalf("%d failure lines on 1000 failed tries within the hour, want 1:\n%s", got, s.lg.String())
	}
	s.clock.Advance(59 * time.Minute)
	n := s.exp.callCount()
	stateWaitFor(t, "more tries", func() bool { return s.exp.callCount() >= n+50 })
	if got := len(s.lg.lines(QueueExportFailedMessage)); got != 1 {
		t.Fatalf("%d failure lines after 59 minutes, want 1", got)
	}
	s.clock.Advance(2 * time.Minute)
	n = s.exp.callCount()
	stateWaitFor(t, "more tries", func() bool { return s.exp.callCount() >= n+50 })
	if got := len(s.lg.lines(QueueExportFailedMessage)); got != 2 {
		t.Fatalf("%d failure lines after an hour, want 2", got)
	}
	if got := len(s.lg.lines(QueueExportWorksMessage)); got != 0 {
		t.Fatalf("%d recovery lines while it fails", got)
	}
	s.works(t)
	stateWaitFor(t, "the recovery line", func() bool { return len(s.lg.lines(QueueExportWorksMessage)) > 0 })
	if got := len(s.lg.lines(QueueExportWorksMessage)); got != 1 {
		t.Errorf("%d recovery lines, want 1", got)
	}
	// more answers that work add no line
	s.emit(2)
	s.works(t)
	if got := len(s.lg.lines(QueueExportWorksMessage)); got != 1 {
		t.Errorf("%d recovery lines after more records, want 1", got)
	}
}

func TestQueueState_TheLinesHoldTheFixedFieldsAndNothingElse(t *testing.T) {
	s := newStateSetup(t, true, nil)
	s.emit(3)
	stateWaitFor(t, "a failure line", func() bool { return len(s.lg.lines(QueueExportFailedMessage)) > 0 })
	s.works(t)
	stateWaitFor(t, "the recovery line", func() bool { return len(s.lg.lines(QueueExportWorksMessage)) > 0 })
	fail := s.lg.lines(QueueExportFailedMessage)[0]
	for _, w := range []string{"signal=audit", "errorClass=refused_connection", "waiting=3", "since=2026-12-25"} {
		if !strings.Contains(fail, w) {
			t.Errorf("the failure line lacks %q: %s", w, fail)
		}
	}
	works := s.lg.lines(QueueExportWorksMessage)[0]
	for _, w := range []string{"signal=audit", "since=2026-12-25", "waiting="} {
		if !strings.Contains(works, w) {
			t.Errorf("the recovery line lacks %q: %s", w, works)
		}
	}
	for _, ln := range append(s.lg.lines(QueueExportFailedMessage), works) {
		for _, bad := range []string{"xxxx", "dial", "connection refused", "tcp", "127.0.0.1"} {
			if strings.Contains(ln, bad) {
				t.Errorf("a line holds %q (a record or the text of the error): %s", bad, ln)
			}
		}
	}
}

func TestQueueState_TheLinesInTheJSONFormOfTheLogger(t *testing.T) {
	s := newStateSetupFormat(t, true, true, nil)
	s.emit(3)
	stateWaitFor(t, "a failure line", func() bool { return strings.Contains(s.lg.String(), QueueExportFailedMessage) })
	s.works(t)
	stateWaitFor(t, "the recovery line", func() bool { return strings.Contains(s.lg.String(), QueueExportWorksMessage) })
	fail := s.lg.jsonLines(t, QueueExportFailedMessage)
	if len(fail) != 1 {
		t.Fatalf("%d failure lines, want 1: %s", len(fail), s.lg.String())
	}
	if f := fail[0]; f["level"] != "WARN" || f["signal"] != "audit" || f["errorClass"] != "refused_connection" || f["waiting"] != float64(3) {
		t.Errorf("the failure line is %v", f)
	}
	if since, _ := fail[0]["since"].(string); !strings.HasPrefix(since, "2026-12-25T10:00:00") {
		t.Errorf("since is %v, want the time the failure began", fail[0]["since"])
	}
	works := s.lg.jsonLines(t, QueueExportWorksMessage)
	if len(works) != 1 {
		t.Fatalf("%d recovery lines, want 1", len(works))
	}
	if w := works[0]; w["level"] != "WARN" || w["signal"] != "audit" || w["since"] != fail[0]["since"] {
		t.Errorf("the recovery line is %v", w)
	}
}

func TestQueueState_NoLineWhenTheFirstTrySucceeds(t *testing.T) {
	s := newStateSetup(t, false, nil)
	s.emit(5)
	s.works(t)
	if out := s.lg.String(); out != "" {
		t.Errorf("a line was written although the receiver worked: %s", out)
	}
}

func TestQueueState_AFinalRefusalIsNotAFailure(t *testing.T) {
	s := newStateSetup(t, true, func() error {
		return errors.New("failed to send logs to http://c:4318/v1/logs: 400 Bad Request (body: x)")
	})
	s.emit(3)
	s.works(t)
	if out := s.lg.String(); strings.Contains(out, QueueExportFailedMessage) || strings.Contains(out, QueueExportWorksMessage) {
		t.Errorf("a refusal of the receiver wrote a state line: %s", out)
	}
}

// A refusal that is not repeated, and a partly accepted request, write no line and do not start the time
// that the next fault is counted from: the exporter is called before the receiver is switched, and the next
// fault says when IT began.
func TestQueueState_ARefusalAndAPartialSuccessStartNothing(t *testing.T) {
	for name, answerErr := range map[string]string{
		"refusal":         "failed to send logs to http://c:4318/v1/logs: 400 Bad Request (body: x)",
		"partial success": "OTLP partial success: x (2 logs rejected)",
	} {
		t.Run(name, func(t *testing.T) {
			var refuse atomic.Bool
			refuse.Store(true)
			s := newStateSetup(t, true, func() error {
				if refuse.Load() {
					return errors.New(answerErr)
				}
				return &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
			})
			s.emit(3)
			stateWaitFor(t, "a try", func() bool { return s.exp.callCount() >= 1 })
			stateWaitFor(t, "the queue to be empty", func() bool { return s.q.Waiting().Records == 0 })
			if out := s.lg.String(); out != "" {
				t.Fatalf("the answer wrote a line: %s", out)
			}
			s.clock.Advance(10 * time.Minute)
			refuse.Store(false)
			s.emit(3)
			stateWaitFor(t, "the failure line", func() bool { return len(s.lg.lines(QueueExportFailedMessage)) >= 1 })
			first := s.lg.lines(QueueExportFailedMessage)[0]
			if !strings.Contains(first, "10:10:00") {
				t.Errorf("the fault counts from the answer, not from its own start: %s", first)
			}
		})
	}
}

func TestQueueState_TheOptionTurnsTheLinesOff(t *testing.T) {
	s := newStateSetup(t, true, nil, WithQueueStateLog(false))
	s.emit(3)
	stateWaitFor(t, "tries", func() bool { return s.exp.callCount() >= 50 })
	s.works(t)
	if out := s.lg.String(); out != "" {
		t.Errorf("WithQueueStateLog(false) still wrote: %s", out)
	}
}

func TestQueueState_TheClassIsFromAFixedList(t *testing.T) {
	for _, c := range []struct {
		err  error
		want string
	}{
		{&net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}, ErrorClassRefusedConnection},
		{errors.New("dial tcp 10.0.0.1:4318: connect: connection refused"), ErrorClassRefusedConnection},
		{&net.DNSError{Err: "no such host", Name: "example.invalid", IsNotFound: true}, ErrorClassNoSuchHost},
		{errors.New("dial tcp: lookup collector.example: no such host"), ErrorClassNoSuchHost},
		{context.DeadlineExceeded, ErrorClassTimeout},
		{errors.New("Post \"http://c/v1/logs\": net/http: request canceled (Client.Timeout exceeded) timeout"), ErrorClassTimeout},
		{status.Error(codes.DeadlineExceeded, "x"), ErrorClassTimeout},
		{status.Error(codes.Unavailable, "x"), ErrorClassUnavailable},
		{errors.New("retry-able request failure: body: x"), ErrorClassUnavailable},
		{errors.New("retry-able request failure"), ErrorClassUnavailable},
		{errors.New("something else"), ErrorClassOther},
	} {
		if got := errorClass(c.err); got != c.want {
			t.Errorf("errorClass(%v) = %q, want %q", c.err, got, c.want)
		}
	}
}

func TestQueueState_WaitingSaysHowManyAndSince(t *testing.T) {
	s := newStateSetup(t, true, nil, WithQueueStateLog(false))
	if w := s.q.Waiting(); w.Records != 0 || w.Bytes != 0 || !w.Since.IsZero() {
		t.Errorf("an empty queue: %+v", w)
	}
	first := s.clock.Now()
	s.emit(1)
	s.clock.Advance(10 * time.Second)
	s.emit(2)
	stateWaitFor(t, "tries", func() bool { return s.exp.callCount() >= 10 })
	w := s.q.Waiting()
	if w.Records != 3 || w.Bytes < 3*recordOverhead {
		t.Errorf("waiting %+v, want 3 records and at least their overhead in bytes", w)
	}
	if !w.Since.Equal(first) {
		t.Errorf("since %v, want the time of the oldest, %v", w.Since, first)
	}
	s.works(t)
	if w := s.q.Waiting(); w.Records != 0 || w.Bytes != 0 || !w.Since.IsZero() {
		t.Errorf("after everything was sent: %+v", w)
	}
}

func TestQueueState_TheTwoGauges(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	s := newStateSetup(t, true, nil, WithQueueStateLog(false), WithQueueMeterProvider(mp))
	read := func() (int64, float64, bool) {
		var rm metricdata.ResourceMetrics
		if err := reader.Collect(context.Background(), &rm); err != nil {
			t.Fatal(err)
		}
		var n int64
		var age float64
		found := 0
		for _, sm := range rm.ScopeMetrics {
			for _, m := range sm.Metrics {
				switch d := m.Data.(type) {
				case metricdata.Gauge[int64]:
					if m.Name == MetricQueueWaiting && len(d.DataPoints) == 1 && d.DataPoints[0].Attributes.Len() == 0 {
						n = d.DataPoints[0].Value
						found++
					}
				case metricdata.Gauge[float64]:
					if m.Name == MetricQueueWaitingOldestAge && len(d.DataPoints) == 1 && d.DataPoints[0].Attributes.Len() == 0 {
						age = d.DataPoints[0].Value
						found++
					}
				}
			}
		}
		return n, age, found == 2
	}
	if n, age, ok := read(); !ok || n != 0 || age != 0 {
		t.Errorf("empty: %d %v %v, want both gauges, 0 and 0", n, age, ok)
	}
	s.emit(4)
	s.clock.Advance(90 * time.Second)
	stateWaitFor(t, "tries", func() bool { return s.exp.callCount() >= 10 })
	if n, age, ok := read(); !ok || n != 4 || age != 90 {
		t.Errorf("waiting: %d %v %v, want 4 and 90", n, age, ok)
	}
	s.works(t)
	if n, age, ok := read(); !ok || n != 0 || age != 0 {
		t.Errorf("after: %d %v %v, want 0 and 0", n, age, ok)
	}
}

// Both lines are at the level Warn: a program that logs from Warn up gets the fault and the all-clear, once each.
func TestQueueState_BothLinesShowAtTheLevelWarn(t *testing.T) {
	lg := &stateLog{}
	s := newStateSetup(t, true, nil, WithQueueLogger(slog.New(slog.NewJSONHandler(lg, &slog.HandlerOptions{Level: slog.LevelWarn}))))
	s.emit(3)
	stateWaitFor(t, "a failure line", func() bool { return strings.Contains(lg.String(), QueueExportFailedMessage) })
	s.works(t)
	stateWaitFor(t, "the recovery line", func() bool { return strings.Contains(lg.String(), QueueExportWorksMessage) })
	for _, m := range []string{QueueExportFailedMessage, QueueExportWorksMessage} {
		if got := lg.jsonLines(t, m); len(got) != 1 {
			t.Errorf("%d lines %q for a logger at the level Warn, want 1: %s", len(got), m, lg.String())
		}
	}
}
