package audit

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"go.opentelemetry.io/otel/attribute"
	otellog "go.opentelemetry.io/otel/log"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

// qExporter is a receiver: it stores the number n of every record it accepts (a record sent twice is
// stored twice), with the faults a test asks for.
type qExporter struct {
	mu       sync.Mutex
	stored   []int64
	calls    int
	maxRecs  int
	maxBytes int
	delay    time.Duration
	// before returns an error for a call before anything is stored; after stores, then returns the error
	before func(call int, ns []int64) error
	after  func(call int) error
}

func qNumbers(recs []sdklog.Record) ([]int64, int) {
	var ns []int64
	bytes := 0
	for i := range recs {
		recs[i].WalkAttributes(func(kv attribute.KeyValue) bool {
			if kv.Key == "n" {
				ns = append(ns, kv.Value.AsInt64())
			}
			return true
		})
		bytes += recordBytes(&recs[i])
	}
	return ns, bytes
}

func (f *qExporter) Export(ctx context.Context, recs []sdklog.Record) error {
	if f.delay > 0 {
		time.Sleep(f.delay)
	}
	ns, bytes := qNumbers(recs)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.maxRecs = max(f.maxRecs, len(recs))
	f.maxBytes = max(f.maxBytes, bytes)
	if f.before != nil {
		if err := f.before(f.calls, ns); err != nil {
			return err
		}
	}
	f.stored = append(f.stored, ns...)
	if f.after != nil {
		return f.after(f.calls)
	}
	return nil
}
func (f *qExporter) Shutdown(context.Context) error   { return nil }
func (f *qExporter) ForceFlush(context.Context) error { return nil }

func (f *qExporter) distinct() map[int64]bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	m := map[int64]bool{}
	for _, n := range f.stored {
		m[n] = true
	}
	return m
}

func qRecord(n, pad int) otellog.Record {
	var r otellog.Record
	r.SetTimestamp(time.Unix(1700000000, int64(n)))
	r.AddAttributes(attribute.Int64("n", int64(n)), attribute.String("pad", strings.Repeat("x", pad)))
	return r
}

// qSetup is a logger whose records go to a Queue in front of exp. gaps collects what is reported.
type qSetup struct {
	q       *Queue
	lp      *sdklog.LoggerProvider
	logger  otellog.Logger
	mu      sync.Mutex
	gaps    []Gap
	times   []time.Time // when each Gap was reported
	gapRecs int
}

func newQSetup(t *testing.T, exp sdklog.Exporter, opts ...QueueOption) *qSetup {
	t.Helper()
	s := &qSetup{}
	opts = append([]QueueOption{WithQueueGapInterval(time.Millisecond)}, opts...)
	opts = append(opts, WithQueueWriter(WriterRequest), WithQueueGapReporter(func(ctx context.Context, g Gap) {
		s.mu.Lock()
		s.gaps = append(s.gaps, g)
		s.times = append(s.times, time.Now())
		s.mu.Unlock()
		// the report is a record of its own: it goes through the same logger, and the queue takes it when full
		s.logger.Emit(ctx, qRecord(-1, 0))
		_ = GapEvent(g)
	}))
	s.q = NewQueue(exp, opts...)
	s.lp = sdklog.NewLoggerProvider(sdklog.WithProcessor(s.q))
	s.logger = s.lp.Logger("queue-test")
	t.Cleanup(func() { _ = s.lp.Shutdown(context.Background()) })
	return s
}

func (s *qSetup) send(from, to, pad int) {
	for n := from; n < to; n++ {
		s.logger.Emit(context.Background(), qRecord(n, pad))
	}
}

// reported is the sum of the Gaps that were reported.
func (s *qSetup) reported() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	var n int64
	for _, g := range s.gaps {
		n += g.Count
	}
	return n
}

func qFlush(t *testing.T, s *qSetup) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	// a reported Gap is a record: flush until nothing is left to report and nothing waits
	for i := 0; i < 5; i++ {
		if err := s.q.ForceFlush(ctx); err != nil {
			t.Fatalf("ForceFlush: %v", err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// 20,000 records against a receiver that is slower than the writer and a queue that is too small: every
// record is stored or counted, exactly once, and the Gaps that were reported add up to what was counted.
func TestQueue_TwentyThousandRecordsAreStoredOrReported(t *testing.T) {
	const total = 20000
	exp := &qExporter{delay: 20 * time.Millisecond}
	s := newQSetup(t, exp, WithQueueLimits(3<<20, 2000), WithQueueWait(5*time.Millisecond), WithQueueRequest(256, 1<<20))
	s.send(0, total, 200)
	qFlush(t, s)
	stored := int64(len(exp.distinct()))
	notSent := s.q.NotSent()
	if notSent == 0 {
		t.Fatalf("nothing was left unsent: the queue was not small enough for the test (stored %d)", stored)
	}
	// the Gap records themselves (n = -1) are in the store too: they are not part of the 20,000
	gapRecords := int64(0)
	if exp.distinct()[-1] {
		gapRecords = 1
	}
	if stored-gapRecords+notSent != total {
		t.Errorf("stored %d + not sent %d = %d, want %d", stored-gapRecords, notSent, stored-gapRecords+notSent, total)
	}
	if got := s.reported(); got != notSent {
		t.Errorf("the Gaps that were reported add up to %d, the queue counted %d", got, notSent)
	}
	for _, g := range s.gaps {
		if g.Count <= 0 || g.First.IsZero() || g.Last.Before(g.First) || g.Writer != WriterRequest || g.Reason != GapQueueFull {
			t.Errorf("a Gap is not well formed: %+v", g)
		}
	}
	if exp.maxRecs > 256 || exp.maxBytes > 1<<20+recordOverhead+400 {
		t.Errorf("a request had %d records and %d bytes, over the limits of the test", exp.maxRecs, exp.maxBytes)
	}
}

// The receiver refuses connections for a while, then accepts: nothing is left unsent when the queue is large
// enough for what was written in that time, and nothing is left unsent either when the writer has to wait.
func TestQueue_ARefusedConnectionIsRepeated(t *testing.T) {
	var refuse atomic.Bool
	refuse.Store(true)
	exp := &qExporter{before: func(int, []int64) error {
		if refuse.Load() {
			return &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
		}
		return nil
	}}
	s := newQSetup(t, exp, WithQueueLimits(64<<20, 10000), WithQueueWait(time.Second), WithQueueBackoff(5*time.Millisecond, 20*time.Millisecond))
	s.send(0, 1000, 100)
	time.Sleep(300 * time.Millisecond) // the outage lasts
	refuse.Store(false)
	qFlush(t, s)
	if notSent := s.q.NotSent(); notSent != 0 {
		t.Errorf("%d records not sent during an outage shorter than the queue", notSent)
	}
	if got := len(exp.distinct()); got != 1000 {
		t.Errorf("stored %d of 1000", got)
	}
}

// An outage longer than the queue holds: what was stored plus what was reported is what was sent.
func TestQueue_AnOutageLongerThanTheQueue(t *testing.T) {
	var refuse atomic.Bool
	refuse.Store(true)
	exp := &qExporter{before: func(int, []int64) error {
		if refuse.Load() {
			return &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
		}
		return nil
	}}
	s := newQSetup(t, exp, WithQueueLimits(1<<20, 500), WithQueueWait(5*time.Millisecond), WithQueueBackoff(5*time.Millisecond, 20*time.Millisecond))
	s.send(0, 3000, 100)
	refuse.Store(false)
	qFlush(t, s)
	stored := int64(len(exp.distinct()))
	if exp.distinct()[-1] {
		stored--
	}
	if notSent := s.q.NotSent(); notSent == 0 || stored+notSent != 3000 {
		t.Errorf("stored %d + not sent %d, want 3000 and some not sent", stored, notSent)
	}
	if got := s.reported(); got != s.q.NotSent() {
		t.Errorf("reported %d, counted %d", got, s.q.NotSent())
	}
}

// The receiver stores the request and then resets the connection: the request is sent again, so records
// may be stored twice, and none is left unsent.
func TestQueue_AResetAfterTheRequestIsRepeated(t *testing.T) {
	exp := &qExporter{after: func(call int) error {
		if call%3 != 0 {
			return &net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET}
		}
		return nil
	}}
	s := newQSetup(t, exp, WithQueueLimits(64<<20, 10000), WithQueueWait(time.Second), WithQueueBackoff(time.Millisecond, 5*time.Millisecond))
	s.send(0, 2000, 100)
	qFlush(t, s)
	if notSent := s.q.NotSent(); notSent != 0 {
		t.Errorf("not sent %d", notSent)
	}
	if got := len(exp.distinct()); got != 2000 {
		t.Errorf("stored %d distinct of 2000", got)
	}
	if len(exp.stored) <= 2000 {
		t.Errorf("no record was stored twice: the test did not make a reset after the write (%d stored)", len(exp.stored))
	}
}

// The receiver refuses one record for good (400): the others in the request are stored, that one is
// counted and reported.
func TestQueue_AFinalRefusalTakesOnlyItsOwnRecord(t *testing.T) {
	const poison = 77
	exp := &qExporter{before: func(_ int, ns []int64) error {
		for _, n := range ns {
			if n == poison {
				return errors.New("failed to send logs to http://collector:4318/v1/logs: 400 Bad Request (body: schema)")
			}
		}
		return nil
	}}
	s := newQSetup(t, exp, WithQueueLimits(64<<20, 10000), WithQueueWait(time.Second), WithQueueRequest(512, 7<<20))
	s.send(0, 200, 50)
	qFlush(t, s)
	d := exp.distinct()
	for n := int64(0); n < 200; n++ {
		if n != poison && !d[n] {
			t.Fatalf("record %d was not stored: a refused record took others with it", n)
		}
	}
	if d[poison] {
		t.Errorf("the refused record was stored")
	}
	if s.q.NotSent() != 1 || s.reported() != 1 {
		t.Errorf("not sent %d, reported %d, want 1 and 1", s.q.NotSent(), s.reported())
	}
}

// A request is cut by bytes as well as by number, and no part of it passes either limit.
func TestQueue_RequestsAreSplitBySize(t *testing.T) {
	exp := &qExporter{}
	s := newQSetup(t, exp, WithQueueLimits(64<<20, 10000), WithQueueWait(time.Second), WithQueueRequest(512, 100<<10))
	s.send(0, 600, 20000) // about 20 kB each: five to a request
	qFlush(t, s)
	if got := len(exp.distinct()); got != 600 {
		t.Fatalf("stored %d of 600", got)
	}
	if exp.maxBytes > 100<<10 {
		t.Errorf("a request had %d bytes, limit %d", exp.maxBytes, 100<<10)
	}
	if exp.calls < 100 {
		t.Errorf("only %d requests for 12 MB: not cut by size", exp.calls)
	}
}

// With the queue full, the record of a Gap is still taken: the report is not itself left unsent.
func TestQueue_TheGapIsTakenWhenTheQueueIsFull(t *testing.T) {
	var refuse atomic.Bool
	refuse.Store(true)
	exp := &qExporter{before: func(int, []int64) error {
		if refuse.Load() {
			return &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
		}
		return nil
	}}
	s := newQSetup(t, exp, WithQueueLimits(1<<20, 100), WithQueueWait(time.Millisecond), WithQueueBackoff(time.Millisecond, 5*time.Millisecond))
	s.send(0, 500, 100)
	refuse.Store(false)
	qFlush(t, s)
	if !exp.distinct()[-1] {
		t.Errorf("the record of the Gap was not stored")
	}
}

// What cannot be sent when the writer stops is counted by the queue, by the metric with the reason
// shutdown, and by one line of the program's own log with the number and no record.
func TestQueue_ShutdownCountsWhatItCouldNotSend(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	var logged bytes.Buffer
	lg := slog.New(slog.NewTextHandler(&logged, nil))
	exp := &qExporter{before: func(int, []int64) error { return &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED} }}
	q := NewQueue(exp, WithQueueBackoff(time.Millisecond, 5*time.Millisecond), WithQueueWait(time.Millisecond),
		WithQueueMeterProvider(mp), WithQueueStateLog(false), WithQueueLogger(lg))
	lp := sdklog.NewLoggerProvider(sdklog.WithProcessor(q))
	logger := lp.Logger("t")
	for n := 0; n < 50; n++ {
		logger.Emit(context.Background(), qRecord(n, 10))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	_ = lp.Shutdown(ctx)
	if got := q.NotSent(); got != 50 {
		t.Errorf("not sent %d, want the 50 that were never sent", got)
	}
	var rm metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &rm); err != nil {
		t.Fatal(err)
	}
	var counted int64
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if sum, ok := m.Data.(metricdata.Sum[int64]); ok && m.Name == MetricQueueNotSent {
				for _, dp := range sum.DataPoints {
					if r, _ := dp.Attributes.Value("reason"); r.AsString() == GapShutdown {
						counted += dp.Value
					}
				}
			}
		}
	}
	if counted != 50 {
		t.Errorf("the metric has %d for the reason shutdown, want 50", counted)
	}
	line := logged.String()
	if strings.Count(line, "\n") != 1 || !strings.Contains(line, "count=50") || !strings.Contains(line, "reason=shutdown") {
		t.Errorf("the log has %q, want one line with count=50 and reason=shutdown", line)
	}
	if strings.Contains(line, "xxxx") {
		t.Errorf("the log line holds the content of a record: %q", line)
	}
}

func TestIsFinalRefusal(t *testing.T) {
	for _, c := range []struct {
		err   error
		final bool
	}{
		{&net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}, false},
		{&net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET}, false},
		{errors.New("dial tcp: lookup collector: no such host"), false},
		{context.DeadlineExceeded, false},
		{errors.New("failed to send logs to http://c:4318/v1/logs: 400 Bad Request (body: x)"), true},
		{errors.New("failed to send logs to http://c:4318/v1/logs: 404 Not Found (body: x)"), true},
		{errors.New("failed to send logs to http://c:4318/v1/logs: 413 Request Entity Too Large (body: x)"), true},
		{errors.New("failed to send logs to http://c:4318/v1/logs: 429 Too Many Requests (body: x)"), false},
		{errors.New("failed to send logs to http://c:4318/v1/logs: 408 Request Timeout (body: x)"), false},
		{errors.New("failed to send logs to http://c:4318/v1/logs: 503 Service Unavailable (body: x)"), false},
		{errors.New("request body too large: exceeded 8388608 bytes"), true},
		{nil, false},
		{fmt.Errorf("wrapped: %w", errors.New("failed to send logs to http://c/v1/logs: 400 Bad Request (body: x)")), true},
	} {
		if got := IsFinalRefusal(c.err); got != c.final {
			t.Errorf("IsFinalRefusal(%v) = %v, want %v", c.err, got, c.final)
		}
	}
}

// What is counted for one reason is added up: with an hour between two Gaps of a reason there is one
// Gap, and the count of the queue and the metric have all of it. The Gap names the reason, and the
// record it makes is a valid record.
func TestQueue_AGapIsReportedOncePerReasonAndInterval(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	exp := &qExporter{before: func(_ int, ns []int64) error {
		for _, n := range ns {
			if n >= 0 && n < 50 {
				return errors.New("failed to send logs to http://c/v1/logs: 400 Bad Request (body: x)")
			}
			if n >= 50 && n < 100 {
				return errors.New("failed to send logs to http://c/v1/logs: 413 Request Entity Too Large (body: x)")
			}
		}
		return nil
	}}
	s := newQSetup(t, exp, WithQueueGapInterval(time.Hour), WithQueueMeterProvider(mp), WithQueueWait(time.Second))
	s.send(0, 50, 10)
	qFlush(t, s)
	s.send(50, 100, 10) // too large: a reason of its own
	qFlush(t, s)
	s.send(100, 150, 10) // not refused, so nothing is added
	qFlush(t, s)
	s.mu.Lock()
	got := map[string]int64{}
	for _, g := range s.gaps {
		got[g.Reason] += g.Count
		if g.Count < 1 || g.Reason == "" {
			t.Errorf("a Gap is not well formed: %+v", g)
		}
	}
	n := len(s.gaps)
	s.mu.Unlock()
	if n > 2 {
		t.Errorf("%d Gaps with an hour between them: one per reason at most (%v)", n, got)
	}
	if notSent := s.q.NotSent(); notSent != 100 {
		t.Errorf("not sent %d, want 100", notSent)
	}
	var rm metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &rm); err != nil {
		t.Fatal(err)
	}
	counted := map[string]int64{}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name != MetricQueueNotSent {
				continue
			}
			sum, ok := m.Data.(metricdata.Sum[int64])
			if !ok {
				t.Fatalf("%s is a %T", m.Name, m.Data)
			}
			for _, dp := range sum.DataPoints {
				r, _ := dp.Attributes.Value("reason")
				counted[r.AsString()] += dp.Value
			}
		}
	}
	if want := map[string]int64{GapQueueFull: 0, GapRefused: 50, GapTooLarge: 50, GapShutdown: 0}; !maps.Equal(counted, want) {
		t.Errorf("the metric has %v, want %v", counted, want)
	}
}

// The record of a gap, made by GapEvent and written by Emit, is a valid record of every writer that
// can use a queue: it has the four keys, names no actor, and no mark.
func TestGapEvent_IsAValidRecord(t *testing.T) {
	g := Gap{Count: 1200, First: time.Unix(1766570400, 0), Last: time.Unix(1766570460, 0), Reason: GapQueueFull}
	for _, w := range []Writer{WriterRequest, WriterGateway, WriterAction, WriterController} {
		e, rec := newEmitter(t, WithWriter(w))
		e.Emit(spanCtx(t), GapEvent(g))
		got := attrs(rec.records[0])
		for k, want := range map[string]attribute.Value{
			KeyGapCount: attribute.Int64Value(1200), KeyGapFirst: attribute.Int64Value(g.First.UnixNano()),
			KeyGapLast: attribute.Int64Value(g.Last.UnixNano()), KeyGapReason: attribute.StringValue(GapQueueFull),
			KeyAction: attribute.StringValue(ActionAuditGap), KeyOutcome: attribute.StringValue(OutcomeFailure),
		} {
			if v, ok := got[k]; !ok || v != want {
				t.Errorf("writer %q: %s = %v (present %v), want %v", w, k, v, ok, want)
			}
		}
		if _, ok := got[KeyIncomplete]; ok {
			t.Errorf("writer %q: the record is marked incomplete: %v", w, got[KeyIncomplete])
		}
		if v := Check(w, kvs(got)); len(v) != 0 {
			t.Errorf("writer %q: Check says %v", w, v)
		}
	}
}

// A Gap with a reason the library does not know, or with no count, writes none of the four keys and
// Check says so.
func TestGapEvent_AnInvalidGapIsNotWritten(t *testing.T) {
	for name, g := range map[string]Gap{
		"unknown reason": {Count: 3, First: time.Unix(1, 0), Last: time.Unix(2, 0), Reason: "other"},
		"no count":       {Count: 0, First: time.Unix(1, 0), Last: time.Unix(2, 0), Reason: GapRefused},
		"no times":       {Count: 3, Reason: GapRefused},
	} {
		e, rec := newEmitter(t, WithWriter(WriterController))
		e.Emit(spanCtx(t), GapEvent(g))
		got := attrs(rec.records[0])
		for _, k := range []string{KeyGapCount, KeyGapFirst, KeyGapLast, KeyGapReason} {
			if _, ok := got[k]; ok {
				t.Errorf("%s: %s was written", name, k)
			}
		}
		if v := Check(WriterController, kvs(got)); !slices.Contains(v, vio(KeyGapCount, ReasonMissing)) {
			t.Errorf("%s: Check says %v", name, v)
		}
	}
}

// What Emit leaves out of the record of a gap it leaves in on every other action: the same event
// with another action keeps its user name and its other keys, and carries none of the gap keys, and
// a key that Check calls unexpected on such a record is still reported, not dropped.
func TestGapEvent_TheOmissionAppliesToTheGapOnly(t *testing.T) {
	for _, w := range []Writer{WriterGateway, WriterAction, WriterController} {
		ev := Event{Action: "call", Outcome: OutcomeSuccess, Verb: "get", ServerAddress: "h", HTTPMethod: "GET",
			GapCount: 3, GapFirst: time.Unix(1, 0), GapLast: time.Unix(2, 0), GapReason: GapRefused}
		got := emitAccess(t, w, ev)
		for _, k := range []string{KeyGapCount, KeyGapFirst, KeyGapLast, KeyGapReason} {
			if _, ok := valOf(got, k); ok {
				t.Errorf("writer %q: %s written on another action", w, k)
			}
		}
		// the same keys on a record of another action are a fault of the writer, as before
		bad := append(slices.Clone(got), attribute.Int64(KeyGapCount, 3))
		found := false
		for _, v := range Check(w, bad) {
			if v.Key == KeyGapCount && v.Reason == ReasonUnexpected {
				found = true
			}
		}
		if !found {
			t.Errorf("writer %q: a gap key on another action is not reported as unexpected: %v", w, Check(w, bad))
		}
	}
}

// A record that arrives after the queue was closed is not stored and not forgotten: it is counted as
// not sent, with the reason shutdown, in the total and in the metric.
func TestQueue_ARecordAfterShutdownIsCounted(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	exp := &qExporter{}
	q := NewQueue(exp, WithQueueMeterProvider(mp))
	if err := q.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	for n := 0; n < 3; n++ {
		var r sdklog.Record
		r.SetTimestamp(time.Unix(1700000000, int64(n)))
		if err := q.OnEmit(context.Background(), &r); err != nil {
			t.Fatalf("OnEmit after Shutdown: %v", err)
		}
	}
	if got := q.NotSent(); got != 3 {
		t.Errorf("not sent %d, want the 3 that came after the shutdown", got)
	}
	exp.mu.Lock()
	stored := len(exp.stored)
	exp.mu.Unlock()
	if stored != 0 {
		t.Errorf("%d records were sent after the shutdown", stored)
	}
	var rm metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &rm); err != nil {
		t.Fatal(err)
	}
	var counted int64
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if sum, ok := m.Data.(metricdata.Sum[int64]); ok && m.Name == MetricQueueNotSent {
				for _, dp := range sum.DataPoints {
					if r, _ := dp.Attributes.Value("reason"); r.AsString() == GapShutdown {
						counted += dp.Value
					}
				}
			}
		}
	}
	if counted != 3 {
		t.Errorf("the metric has %d for the reason shutdown, want 3", counted)
	}
}

// Two bursts of the same reason within the interval give one report, and the second burst is reported
// only after the interval, in one more record that adds up everything since the first.
func TestQueue_TwoBurstsWithinTheIntervalAreOneReport(t *testing.T) {
	const interval = 600 * time.Millisecond
	exp := &qExporter{before: func(_ int, ns []int64) error {
		for _, n := range ns {
			if n >= 0 {
				return errors.New("failed to send logs to http://c/v1/logs: 400 Bad Request (body: x)")
			}
		}
		return nil
	}}
	s := newQSetup(t, exp, WithQueueGapInterval(interval))
	count := func() int { s.mu.Lock(); defer s.mu.Unlock(); return len(s.gaps) }
	waitFor := func(want int, limit time.Duration) bool {
		for end := time.Now().Add(limit); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
			if count() >= want {
				return true
			}
		}
		return count() >= want
	}
	s.send(0, 20, 10)
	if !waitFor(1, 5*time.Second) {
		t.Fatalf("the first burst was not reported")
	}
	s.send(20, 40, 10)
	time.Sleep(interval / 4)
	n := count()
	s.mu.Lock()
	late := time.Since(s.times[0])
	s.mu.Unlock()
	if late >= interval-100*time.Millisecond {
		// the machine was too slow for this check: it says nothing about the queue
		t.Fatalf("TEST FAULT: the check came %v after the first report, too close to the interval of %v", late, interval)
	}
	if n != 1 {
		t.Errorf("%d reports %v after the first: want 1 (the second burst waits for the interval)", n, late)
	}
	if !waitFor(2, 5*time.Second) {
		t.Fatalf("the second burst was not reported")
	}
	s.mu.Lock()
	gap := s.times[1].Sub(s.times[0])
	for _, g := range s.gaps {
		if g.Writer != WriterRequest {
			t.Errorf("a Gap names the writer %q, want %q", g.Writer, WriterRequest)
		}
	}
	s.mu.Unlock()
	if gap < interval/2 {
		t.Errorf("the second report came %v after the first, with an interval of %v", gap, interval)
	}
	qFlush(t, s)
	if got := s.reported(); got != 40 {
		t.Errorf("the reports add up to %d, want 40", got)
	}
}

// The times of a Gap are the earliest and the latest of the records it counts, whatever the order in
// which they were counted. The counts are read while the lock is held, so that the queue's own
// report cannot take them first.
func TestQueue_AGapKeepsTheEarliestAndTheLatestTime(t *testing.T) {
	q := NewQueue(&qExporter{}, WithQueueGapInterval(time.Hour))
	t.Cleanup(func() { _ = q.Shutdown(context.Background()) })
	base := time.Unix(1700000000, 0)
	q.mu.Lock()
	for _, d := range []time.Duration{300, 100, 200} {
		q.notSentLocked(1, base.Add(d), GapRefused)
	}
	g := q.gaps[slices.Index(gapReasons, GapRefused)]
	q.mu.Unlock()
	if g.count != 3 || !g.first.Equal(base.Add(100)) || !g.last.Equal(base.Add(300)) {
		t.Errorf("the Gap is %d records from %v to %v, want 3 from %v to %v", g.count, g.first, g.last, base.Add(100), base.Add(300))
	}
}

// A single record above the limits of the queue still gets its turn when nothing else waits: it is
// sent, not counted.
func TestQueue_AloneARecordAboveTheLimitsIsSent(t *testing.T) {
	exp := &qExporter{}
	s := newQSetup(t, exp, WithQueueLimits(100, 10), WithQueueWait(20*time.Millisecond))
	s.send(0, 1, 5000)
	qFlush(t, s)
	if got := s.q.NotSent(); got != 0 {
		t.Errorf("%d records not sent: a record alone must get its turn", got)
	}
	if !exp.distinct()[0] {
		t.Errorf("the record above the limits was not sent")
	}
}

// The room a record takes in the queue counts its body: a record whose text is long does not fit in
// the room that a record with the same keys and no text takes. The receiver is held up, so the first
// record stays in the queue (sent but not released) while the second asks for room.
func TestQueue_TheBodyOfARecordCountsInTheLimit(t *testing.T) {
	release := make(chan struct{})
	var once sync.Once
	exp := &qExporter{before: func(int, []int64) error { <-release; return nil }}
	s := newQSetup(t, exp, WithQueueLimits(3000, 1000), WithQueueWait(20*time.Millisecond))
	t.Cleanup(func() { once.Do(func() { close(release) }) })
	s.send(0, 1, 10) // about 560 bytes, held in the queue
	withBody := qRecord(1, 10)
	withBody.SetBody(attribute.StringValue(strings.Repeat("b", 2000)))
	s.logger.Emit(context.Background(), withBody) // about 2,560 bytes: 3,120 together, above 3,000
	if got := s.q.NotSent(); got != 1 {
		t.Errorf("%d records not sent, want the one whose text did not fit", got)
	}
	s.logger.Emit(context.Background(), qRecord(2, 10)) // the same keys without the text fit (1,120 together)
	if got := s.q.NotSent(); got != 1 {
		t.Errorf("%d records not sent after a record with no text, want still 1", got)
	}
	once.Do(func() { close(release) })
}

// With WithQueueWait(0) a writer that finds the queue full does not wait at all: Emit returns at once,
// the record is counted once as queue_full, and the Gap is reported later, when there is room again.
func TestQueue_WaitZeroReturnsAtOnceAndCountsOnce(t *testing.T) {
	release := make(chan struct{})
	var once sync.Once
	t.Cleanup(func() { once.Do(func() { close(release) }) })
	exp := &qExporter{before: func(int, []int64) error { <-release; return nil }}
	s := newQSetup(t, exp, WithQueueLimits(3000, 1000), WithQueueWait(0))
	s.send(0, 1, 10) // held by the receiver, stays in the queue
	big := qRecord(1, 10)
	big.SetBody(attribute.StringValue(strings.Repeat("b", 2000))) // does not fit beside the first
	start := time.Now()
	s.logger.Emit(context.Background(), big)
	if d := time.Since(start); d > 500*time.Millisecond {
		t.Errorf("Emit took %v with a wait of 0: it must return at once", d)
	}
	if got := s.q.NotSent(); got != 1 {
		t.Errorf("%d records not sent, want 1", got)
	}
	s.q.mu.Lock()
	byReason := s.q.notSentBy[slices.Index(gapReasons, GapQueueFull)]
	s.q.mu.Unlock()
	if byReason != 1 {
		t.Errorf("%d counted as queue_full, want 1", byReason)
	}
	if s.reported() != 0 {
		t.Errorf("the Gap was reported while the receiver was held up")
	}
	once.Do(func() { close(release) })
	qFlush(t, s)
	s.mu.Lock()
	var gaps []Gap
	gaps = append(gaps, s.gaps...)
	s.mu.Unlock()
	if len(gaps) != 1 || gaps[0].Count != 1 || gaps[0].Reason != GapQueueFull {
		t.Errorf("the Gaps reported are %+v, want one with count 1 and reason queue_full", gaps)
	}
}

// A writer that finds the queue full waits for room, up to the wait of the queue, and does not count
// the record before. Here the receiver is held up for a moment: the record that came when the queue
// was full is stored when room is made, and until then it is not counted.
func TestQueue_AFullQueueWaitsForRoomBeforeCountingARecord(t *testing.T) {
	release := make(chan struct{})
	var once sync.Once
	t.Cleanup(func() { once.Do(func() { close(release) }) })
	exp := &qExporter{before: func(int, []int64) error { <-release; return nil }}
	s := newQSetup(t, exp, WithQueueLimits(1<<30, 2), WithQueueWait(10*time.Second))
	s.send(0, 2, 10) // one is in the request that waits for the receiver, one in the queue: it is full
	done := make(chan struct{})
	go func() { s.send(2, 3, 10); close(done) }()
	time.Sleep(300 * time.Millisecond)
	if got := s.q.NotSent(); got != 0 {
		t.Errorf("%d records not sent while the writer was still waiting for room", got)
	}
	select {
	case <-done:
		t.Errorf("the writer did not wait: the third record went through a full queue")
	default:
	}
	once.Do(func() { close(release) })
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatalf("the writer was not let through when room was made")
	}
	qFlush(t, s)
	if got := s.q.NotSent(); got != 0 {
		t.Errorf("%d records not sent: room was made within the wait", got)
	}
	for n := int64(0); n < 3; n++ {
		if !exp.distinct()[n] {
			t.Errorf("record %d was not stored", n)
		}
	}
}

// The record of a Gap is taken even when the queue is full at that moment: the report of missing
// records is not itself refused for room. The function that receives the Gap fills the queue first,
// then emits the record with the context it was given.
func TestQueue_TheRecordOfAGapIsTakenByAFullQueue(t *testing.T) {
	exp := &qExporter{before: func(_ int, ns []int64) error {
		for _, n := range ns {
			if n == 0 {
				return errors.New("failed to send logs to http://c/v1/logs: 400 Bad Request (body: x)")
			}
		}
		return nil
	}}
	var logger otellog.Logger
	var reported atomic.Int64
	q := NewQueue(exp, WithQueueLimits(1<<30, 2), WithQueueWait(20*time.Millisecond), WithQueueGapInterval(time.Hour),
		WithQueueWriter(WriterRequest), WithQueueGapReporter(func(ctx context.Context, g Gap) {
			reported.Add(g.Count)
			logger.Emit(context.Background(), qRecord(100, 0)) // the queue is empty: these two fill it
			logger.Emit(context.Background(), qRecord(101, 0))
			logger.Emit(ctx, qRecord(-1, 0)) // the record of the Gap, with the context the queue gave
		}))
	lp := sdklog.NewLoggerProvider(sdklog.WithProcessor(q))
	logger = lp.Logger("queue-test")
	t.Cleanup(func() { _ = lp.Shutdown(context.Background()) })
	logger.Emit(context.Background(), qRecord(0, 10)) // refused: counted, and reported at once
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) && !exp.distinct()[-1] {
		time.Sleep(10 * time.Millisecond)
	}
	if !exp.distinct()[-1] {
		t.Errorf("the record of the Gap was not stored: reported %d, not sent %d", reported.Load(), q.NotSent())
	}
	if got := q.NotSent(); got != 1 {
		t.Errorf("%d records not sent, want 1 (the refused one): the record of the Gap must not be counted", got)
	}
}
