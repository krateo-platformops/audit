package audit

import (
	"context"
	"errors"
	"log/slog"
	"maps"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/metric/noop"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

// notSentSeries collects once and returns the value of every series of the counter, by reason.
func notSentSeries(t *testing.T, reader sdkmetric.Reader) map[string]int64 {
	t.Helper()
	rm, err := collect(reader)
	if err != nil {
		t.Fatal(err)
	}
	return seriesOf(t, rm)
}

// collect collects once, and gives up after 10 seconds.
func collect(reader sdkmetric.Reader) (metricdata.ResourceMetrics, error) {
	var rm metricdata.ResourceMetrics
	done := make(chan error, 1)
	go func() { done <- reader.Collect(context.Background(), &rm) }()
	select {
	case err := <-done:
		return rm, err
	case <-time.After(10 * time.Second):
		return metricdata.ResourceMetrics{}, errors.New("the collection does not end")
	}
}

// seriesOf returns the value of every series of the counter in one collection, by reason.
func seriesOf(t *testing.T, rm metricdata.ResourceMetrics) map[string]int64 {
	t.Helper()
	got := map[string]int64{}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name != MetricQueueNotSent {
				continue
			}
			sum, ok := m.Data.(metricdata.Sum[int64])
			if !ok || !sum.IsMonotonic {
				t.Fatalf("%s is a %T, want a counter", m.Name, m.Data)
			}
			for _, dp := range sum.DataPoints {
				r, ok := dp.Attributes.Value("reason")
				if !ok || dp.Attributes.Len() != 1 {
					t.Errorf("a series has the attributes %v, want reason and nothing else", dp.Attributes.ToSlice())
				}
				if _, twice := got[r.AsString()]; twice {
					t.Errorf("two series for the reason %q", r.AsString())
				}
				got[r.AsString()] = dp.Value
			}
		}
	}
	return got
}

func wantSeries(t *testing.T, when string, got, want map[string]int64) {
	t.Helper()
	if !maps.Equal(got, want) {
		t.Errorf("%s the counter has %v, want %v", when, got, want)
	}
}

func counterQueue(t *testing.T, mp metric.MeterProvider) *Queue {
	t.Helper()
	opts := []QueueOption{WithQueueStateLog(false), WithQueueGapInterval(time.Hour)}
	if mp != nil {
		opts = append(opts, WithQueueMeterProvider(mp))
	}
	q := NewQueue(&qExporter{}, opts...)
	t.Cleanup(func() { _ = q.Shutdown(context.Background()) })
	return q
}

func countOne(q *Queue, reason string) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.notSentLocked(1, time.Unix(1700000000, 0), reason)
}

// The reasons are written out here, and compared with the schema's closed list: a reason that is added
// to the schema and not to the queue's list turns this red.
func TestQueueCounter_StartsAtZeroForEachReason(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	q := counterQueue(t, sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)))
	want := map[string]int64{"queue_full": 0, "refused": 0, "too_large": 0, "shutdown": 0}
	wantSeries(t, "after the first collection", notSentSeries(t, reader), want)
	wantSeries(t, "after the second collection", notSentSeries(t, reader), want)
	if n := q.NotSent(); n != 0 {
		t.Errorf("NotSent is %d, want 0", n)
	}
	i := slices.IndexFunc(schemaKeys, func(k KeySpec) bool { return k.Name == KeyGapReason })
	if i < 0 {
		t.Fatal("the schema has no krateo.audit.gap.reason")
	}
	if values := schemaKeys[i].Values; !slices.Equal(values, gapReasons) {
		t.Errorf("the schema has the reasons %v, the queue %v", values, gapReasons)
	}
}

// The zeros are there when the queue was made, not only after a collection has run its callback.
func TestQueueCounter_IsStartedWhenTheQueueIsMade(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	q := counterQueue(t, sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)))
	if err := q.reg.Unregister(); err != nil {
		t.Fatal(err)
	}
	wantSeries(t, "without the callback", notSentSeries(t, reader), map[string]int64{"queue_full": 0, "refused": 0, "too_large": 0, "shutdown": 0})
}

func TestQueueCounter_ACountRaisesItsOwnReasonOnly(t *testing.T) {
	for _, reason := range []string{"queue_full", "refused", "too_large", "shutdown"} {
		for _, collectFirst := range []bool{true, false} {
			reader := sdkmetric.NewManualReader()
			q := counterQueue(t, sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)))
			if collectFirst {
				_ = notSentSeries(t, reader)
			}
			countOne(q, reason)
			want := map[string]int64{"queue_full": 0, "refused": 0, "too_large": 0, "shutdown": 0}
			want[reason] = 1
			wantSeries(t, reason+":", notSentSeries(t, reader), want)
			wantSeries(t, reason+", collected again:", notSentSeries(t, reader), want)
		}
	}
}

// The same through the whole queue: a receiver that refuses.
func TestQueueCounter_ARefusalRaisesRefusedOnly(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	exp := &qExporter{before: func(int, []int64) error {
		return errors.New("failed to send logs to http://c/v1/logs: 400 Bad Request (body: x)")
	}}
	q := NewQueue(exp, WithQueueStateLog(false), WithQueueGapInterval(time.Hour), WithQueueMeterProvider(sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))))
	lp := sdklog.NewLoggerProvider(sdklog.WithProcessor(q))
	t.Cleanup(func() { _ = lp.Shutdown(context.Background()) })
	_ = notSentSeries(t, reader)
	lp.Logger("t").Emit(context.Background(), qRecord(1, 10))
	if err := q.ForceFlush(context.Background()); err != nil {
		t.Logf("flush: %v", err)
	}
	wantSeries(t, "after a refusal", notSentSeries(t, reader), map[string]int64{"queue_full": 0, "refused": 1, "too_large": 0, "shutdown": 0})
}

// Several queues of one process share the series: they add up, and a queue made later resets nothing.
func TestQueueCounter_SeveralQueuesShareTheSeries(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	a, b := counterQueue(t, mp), counterQueue(t, mp)
	wantSeries(t, "with two queues", notSentSeries(t, reader), map[string]int64{"queue_full": 0, "refused": 0, "too_large": 0, "shutdown": 0})
	countOne(a, GapRefused)
	countOne(b, GapRefused)
	countOne(b, GapQueueFull)
	want := map[string]int64{"queue_full": 1, "refused": 2, "too_large": 0, "shutdown": 0}
	wantSeries(t, "after three counts", notSentSeries(t, reader), want)
	counterQueue(t, mp)
	wantSeries(t, "after a third queue was made", notSentSeries(t, reader), want)
	if a.NotSent() != 1 || b.NotSent() != 2 {
		t.Errorf("the queues counted %d and %d, want 1 and 2", a.NotSent(), b.NotSent())
	}
}

// The first collections of two readers run at the same time, with counts and in every second round the
// Shutdown of the queue beside them: every collection ends, the first one of each reader has all four
// series, and in the end every count is there once.
func TestQueueCounter_FirstCollectionsAtTheSameTime(t *testing.T) {
	const rounds, perReason = 200, 5
	for round := range rounds {
		readers := []sdkmetric.Reader{sdkmetric.NewManualReader(), sdkmetric.NewManualReader()}
		q := NewQueue(&qExporter{}, WithQueueStateLog(false), WithQueueGapInterval(time.Hour), WithQueueLogger(slog.New(slog.DiscardHandler)),
			WithQueueMeterProvider(sdkmetric.NewMeterProvider(sdkmetric.WithReader(readers[0]), sdkmetric.WithReader(readers[1]))))
		start := make(chan struct{})
		var wg sync.WaitGroup
		first := make([]metricdata.ResourceMetrics, len(readers))
		errs := make([]error, len(readers))
		for i, r := range readers {
			wg.Go(func() { <-start; first[i], errs[i] = collect(r) })
		}
		for _, reason := range gapReasons {
			wg.Go(func() {
				<-start
				for range perReason {
					countOne(q, reason)
				}
			})
		}
		if round%2 == 1 {
			wg.Go(func() { <-start; _ = q.Shutdown(context.Background()) })
		}
		close(start)
		wg.Wait()
		for i := range readers {
			if errs[i] != nil {
				t.Fatalf("round %d, reader %d: %v", round, i, errs[i])
			}
			if n := len(seriesOf(t, first[i])); n != 4 {
				t.Errorf("round %d, reader %d: the first collection has %d series, want 4", round, i, n)
			}
			wantSeries(t, "in the end", notSentSeries(t, readers[i]), map[string]int64{"queue_full": perReason, "refused": perReason, "too_large": perReason, "shutdown": perReason})
		}
		_ = q.Shutdown(context.Background())
		if t.Failed() {
			return
		}
	}
}

// A queue that is closed before the first collection.
func TestQueueCounter_ClosedBeforeTheFirstCollection(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	q := counterQueue(t, sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)))
	countOne(q, GapRefused)
	if err := q.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	want := map[string]int64{"queue_full": 0, "refused": 1, "too_large": 0, "shutdown": 0}
	wantSeries(t, "after the Shutdown", notSentSeries(t, reader), want)
	wantSeries(t, "after the Shutdown, collected again,", notSentSeries(t, reader), want)
}

// Without a reader, and with a provider that does nothing, the queue is made and counts as ever.
func TestQueueCounter_WithoutExport(t *testing.T) {
	for name, mp := range map[string]metric.MeterProvider{"no reader": sdkmetric.NewMeterProvider(), "noop": noop.NewMeterProvider()} {
		q := counterQueue(t, mp)
		countOne(q, GapRefused)
		if q.NotSent() != 1 || q.NotSentBy(GapRefused) != 1 {
			t.Errorf("%s: NotSent %d, refused %d, want 1 and 1", name, q.NotSent(), q.NotSentBy(GapRefused))
		}
	}
}

// inItsOwnProcess runs the calling test in a process of its own, where the global provider was never set (it
// can be set for real only once in a process). It reports true in that process, false in the parent.
func inItsOwnProcess(t *testing.T) bool {
	t.Helper()
	const child = "AUDIT_TEST_GLOBAL_PROVIDER"
	if os.Getenv(child) != "" {
		return true
	}
	cmd := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v", "-test.timeout=60s")
	cmd.Env = append(os.Environ(), child+"=1")
	if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(out), "--- PASS: "+t.Name()) {
		t.Fatalf("%v\n%s", err, out)
	}
	return false
}

// A queue that uses the global provider and is made before the program sets it, with two readers: the four
// series are there from the first collection, and what is counted from the moment the provider is set is
// there once. What is counted before that moment is in NotSent and not in the metric.
func TestQueueCounter_TheGlobalProviderIsSetAfterTheQueueIsMade(t *testing.T) {
	if !inItsOwnProcess(t) {
		return
	}
	q := counterQueue(t, nil)
	countOne(q, GapQueueFull)
	readers := []sdkmetric.Reader{sdkmetric.NewManualReader(), sdkmetric.NewManualReader()}
	otel.SetMeterProvider(sdkmetric.NewMeterProvider(sdkmetric.WithReader(readers[0]), sdkmetric.WithReader(readers[1])))
	countOne(q, GapShutdown)
	first := make([]metricdata.ResourceMetrics, len(readers))
	errs := make([]error, len(readers))
	var wg sync.WaitGroup
	for i, r := range readers {
		wg.Go(func() { first[i], errs[i] = collect(r) })
	}
	wg.Wait()
	want := map[string]int64{"queue_full": 0, "refused": 0, "too_large": 0, "shutdown": 1}
	for i, r := range readers {
		if errs[i] != nil {
			t.Fatal(errs[i])
		}
		wantSeries(t, "in the first collection", seriesOf(t, first[i]), want)
		wantSeries(t, "in the second collection", notSentSeries(t, r), want)
	}
	if q.NotSentBy(GapQueueFull) != 1 || q.NotSentBy(GapShutdown) != 1 {
		t.Errorf("the queue counted %d queue_full and %d shutdown, want 1 and 1", q.NotSentBy(GapQueueFull), q.NotSentBy(GapShutdown))
	}
}

// A queue that uses the global provider and is closed before the program sets it: nothing is started for it
// any more, and what it still counts is in the metric.
func TestQueueCounter_ClosedBeforeTheGlobalProviderIsSet(t *testing.T) {
	if !inItsOwnProcess(t) {
		return
	}
	q := counterQueue(t, nil)
	if err := q.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	reader := sdkmetric.NewManualReader()
	otel.SetMeterProvider(sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)))
	wantSeries(t, "for a closed queue", notSentSeries(t, reader), map[string]int64{})
	countOne(q, GapShutdown)
	wantSeries(t, "for a closed queue that counted", notSentSeries(t, reader), map[string]int64{"shutdown": 1})
}
