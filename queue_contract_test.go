package audit

import (
	"bytes"
	"context"
	"log/slog"
	"maps"
	"net"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	sdklog "go.opentelemetry.io/otel/sdk/log"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

// The wording that other programs match: a program that watches the logs and the metrics matches the
// message of the line Shutdown writes (as a part of the whole line, in any log format), the metric name
// and the four reasons. They are written out here on purpose: a change turns this test red, and not
// that program silent. They do not change without telling whoever reads them.
func TestQueue_TheWordingOfTheAlertContractIsPinned(t *testing.T) {
	if QueueShutdownMessage != "audit queue: records could not be sent before shutdown" {
		t.Errorf("the message of the shutdown line is %q", QueueShutdownMessage)
	}
	if MetricQueueNotSent != "krateo.audit.queue.not_sent" {
		t.Errorf("the metric is %q", MetricQueueNotSent)
	}
	if want := []string{"queue_full", "refused", "too_large", "shutdown"}; !slices.Equal(gapReasons, want) {
		t.Errorf("the reasons are %v, want %v", gapReasons, want)
	}
	if GapQueueFull != "queue_full" || GapRefused != "refused" || GapTooLarge != "too_large" || GapShutdown != "shutdown" {
		t.Errorf("a reason constant changed: %q %q %q %q", GapQueueFull, GapRefused, GapTooLarge, GapShutdown)
	}

	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	var text, js bytes.Buffer
	for _, c := range []struct {
		buf *bytes.Buffer
		lg  *slog.Logger
	}{
		{&text, slog.New(slog.NewTextHandler(&text, nil))},
		{&js, slog.New(slog.NewJSONHandler(&js, nil))},
	} {
		exp := &qExporter{before: func(int, []int64) error { return &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED} }}
		q := NewQueue(exp, WithQueueBackoff(time.Millisecond, 5*time.Millisecond), WithQueueWait(time.Millisecond),
			WithQueueMeterProvider(mp), WithQueueStateLog(false), WithQueueLogger(c.lg))
		lp := sdklog.NewLoggerProvider(sdklog.WithProcessor(q))
		for n := 0; n < 5; n++ {
			lp.Logger("t").Emit(context.Background(), qRecord(n, 10))
		}
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		_ = lp.Shutdown(ctx)
		cancel()
	}
	const msg = "audit queue: records could not be sent before shutdown"
	for name, line := range map[string]string{"text": text.String(), "json": js.String()} {
		if !strings.Contains(line, msg) {
			t.Errorf("%s log line %q does not contain %q", name, line, msg)
		}
		if strings.Count(line, "\n") != 1 {
			t.Errorf("%s log: %q, want one line", name, line)
		}
	}
	if l := text.String(); !strings.Contains(l, "level=WARN") || !strings.Contains(l, "count=5") || !strings.Contains(l, "reason=shutdown") || !strings.Contains(l, "metric=krateo.audit.queue.not_sent") {
		t.Errorf("text log line %q: want level WARN and the fields count, reason and metric", l)
	}
	if l := js.String(); !strings.Contains(l, `"level":"WARN"`) || !strings.Contains(l, `"count":5`) || !strings.Contains(l, `"reason":"shutdown"`) || !strings.Contains(l, `"metric":"krateo.audit.queue.not_sent"`) {
		t.Errorf("json log line %q: want level WARN and the fields count, reason and metric", l)
	}

	var rm metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &rm); err != nil {
		t.Fatal(err)
	}
	counted := map[string]int64{}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name != "krateo.audit.queue.not_sent" {
				continue
			}
			sum, ok := m.Data.(metricdata.Sum[int64])
			if !ok {
				t.Fatalf("the metric is %T, want a sum of integers", m.Data)
			}
			for _, dp := range sum.DataPoints {
				if dp.Attributes.Len() != 1 {
					t.Errorf("the metric has %d attributes, want only reason", dp.Attributes.Len())
				}
				r, _ := dp.Attributes.Value("reason")
				counted[r.AsString()] += dp.Value
			}
		}
	}
	if want := map[string]int64{"queue_full": 0, "refused": 0, "too_large": 0, "shutdown": 10}; !maps.Equal(counted, want) {
		t.Errorf("krateo.audit.queue.not_sent has %v, want %v", counted, want)
	}
}
