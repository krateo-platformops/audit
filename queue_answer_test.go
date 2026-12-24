package audit

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploghttp"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	collogpb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	logspb "go.opentelemetry.io/proto/otlp/logs/v1"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

const httpFail = "failed to send logs to http://c:4318/v1/logs: "

func grpcErr(c codes.Code, msg string, withRetryInfo bool) error {
	st := status.New(c, msg)
	if withRetryInfo {
		st2, err := st.WithDetails(&errdetails.RetryInfo{})
		if err == nil {
			st = st2
		}
	}
	return st.Err()
}

// The classification of what the exporter returns: one row per case.
func TestAnswer_Classification(t *testing.T) {
	for _, c := range []struct {
		name     string
		err      error
		kind     answerKind
		size     bool
		rejected int64
	}{
		{"partial success, 3 rejected", errors.New("OTLP partial success: bad value (3 logs rejected)"), answerPartial, false, 3},
		{"partial success, 0 rejected, a message", errors.New("OTLP partial success: slow down (0 logs rejected)"), answerPartial, false, 0},
		{"partial success, empty message", errors.New("OTLP partial success: empty message (7 logs rejected)"), answerPartial, false, 7},
		{"partial success, message of several lines", errors.New("OTLP partial success: line one\nline two (2 logs rejected)"), answerPartial, false, 2},
		{"partial success, joined with a refusal", errors.Join(errors.New("OTLP partial success: x (2 logs rejected)"), errors.New(httpFail+"400 Bad Request (body: x)")), answerFinal, false, 0},
		{"partial success, joined with a repeatable answer", errors.Join(errors.New("OTLP partial success: x (2 logs rejected)"), errors.New(httpFail+"503 Service Unavailable (body: x)")), answerRepeat, false, 0},
		{"http 400", errors.New(httpFail + "400 Bad Request (body: x)"), answerFinal, false, 0},
		{"http 404", errors.New(httpFail + "404 Not Found (body: x)"), answerFinal, false, 0},
		{"http 413", errors.New(httpFail + "413 Request Entity Too Large (body: x)"), answerFinal, true, 0},
		{"http 500", errors.New(httpFail + "500 Internal Server Error (body: x)"), answerFinal, false, 0},
		{"http 501", errors.New(httpFail + "501 Not Implemented (body: x)"), answerFinal, false, 0},
		{"http 302", errors.New(httpFail + "302 Found (body: x)"), answerFinal, false, 0},
		{"http 408", errors.New(httpFail + "408 Request Timeout (body: x)"), answerRepeat, false, 0},
		{"http 429", errors.New(httpFail + "429 Too Many Requests (body: x)"), answerRepeat, false, 0},
		{"http 502", errors.New(httpFail + "502 Bad Gateway (body: x)"), answerRepeat, false, 0},
		{"http 503", errors.New(httpFail + "503 Service Unavailable (body: x)"), answerRepeat, false, 0},
		{"http 504", errors.New(httpFail + "504 Gateway Timeout (body: x)"), answerRepeat, false, 0},
		{"the exporter's own repeatable answer", errors.New("retry-able request failure: body: busy"), answerRepeat, false, 0},
		{"the exporter gave up repeating", fmt.Errorf("max retry time elapsed: %w", errors.New("retry-able request failure: body: busy")), answerRepeat, false, 0},
		{"2xx whose answer cannot be parsed", errors.New("proto: cannot parse invalid wire-format data"), answerTaken, false, 0},
		{"2xx whose answer is too large", errors.New("response body too large: exceeded 4194304 bytes"), answerTaken, false, 0},
		{"request above the limit of the exporter", errors.New("request body too large: exceeded 8388608 bytes"), answerFinal, true, 0},
		{"message above the limit of the gRPC exporter", errors.New("request message too large: exceeded 4194304 bytes"), answerFinal, true, 0},
		{"an error while encoding", errors.New("proto: string field contains invalid UTF-8"), answerFinal, false, 0},
		{"connection refused", &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}, answerRepeat, false, 0},
		{"connection reset", &net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET}, answerRepeat, false, 0},
		{"no endpoint", errors.New("dial tcp: lookup collector: no such host"), answerRepeat, false, 0},
		{"deadline", context.DeadlineExceeded, answerRepeat, false, 0},
		{"something nobody knows", errors.New("odd"), answerUnknown, false, 0},
		{"grpc InvalidArgument", grpcErr(codes.InvalidArgument, "bad", false), answerFinal, false, 0},
		{"grpc Unauthenticated", grpcErr(codes.Unauthenticated, "who", false), answerFinal, false, 0},
		{"grpc Unimplemented", grpcErr(codes.Unimplemented, "no", false), answerFinal, false, 0},
		{"grpc Internal", grpcErr(codes.Internal, "no", false), answerFinal, false, 0},
		{"grpc Unknown", grpcErr(codes.Unknown, "no", false), answerFinal, false, 0},
		{"grpc ResourceExhausted without RetryInfo", grpcErr(codes.ResourceExhausted, "quota", false), answerFinal, false, 0},
		{"grpc ResourceExhausted for the size", grpcErr(codes.ResourceExhausted, "grpc: received message larger than max (5000 vs. 2000)", false), answerFinal, true, 0},
		{"grpc ResourceExhausted with RetryInfo", grpcErr(codes.ResourceExhausted, "slow down", true), answerRepeat, false, 0},
		{"grpc Unavailable", grpcErr(codes.Unavailable, "down", false), answerRepeat, false, 0},
		{"grpc DeadlineExceeded", grpcErr(codes.DeadlineExceeded, "late", false), answerRepeat, false, 0},
		{"grpc Canceled", grpcErr(codes.Canceled, "c", false), answerRepeat, false, 0},
		{"grpc Aborted", grpcErr(codes.Aborted, "a", false), answerRepeat, false, 0},
		{"grpc OutOfRange", grpcErr(codes.OutOfRange, "o", false), answerRepeat, false, 0},
		{"grpc DataLoss", grpcErr(codes.DataLoss, "d", false), answerRepeat, false, 0},
		{"grpc status wrapped", fmt.Errorf("export: %w", grpcErr(codes.InvalidArgument, "bad", false)), answerFinal, false, 0},
	} {
		got := classifyAnswer(c.err)
		if got.kind != c.kind || got.size != c.size || got.rejected != c.rejected {
			t.Errorf("%s: kind %d size %v rejected %d, want kind %d size %v rejected %d (%v)", c.name, got.kind, got.size, got.rejected, c.kind, c.size, c.rejected, c.err)
		}
	}
	if IsFinalRefusal(errors.New("OTLP partial success: x (3 logs rejected)")) {
		t.Errorf("a partial success is not a final refusal")
	}
	if !IsFinalRefusal(errors.New(httpFail + "500 Internal Server Error (body: x)")) {
		t.Errorf("a 500 is final")
	}
}

// answerSetup is a logger whose records go to a Queue in front of exp, with no reporter of Gaps: what
// the tests count is the requests of the records, not those of the reports.
func answerSetup(t *testing.T, exp sdklog.Exporter, opts ...QueueOption) *qSetup {
	t.Helper()
	s := &qSetup{}
	s.q = NewQueue(exp, append(opts, WithQueueWriter(WriterRequest))...)
	s.lp = sdklog.NewLoggerProvider(sdklog.WithProcessor(s.q))
	s.logger = s.lp.Logger("answer-test")
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = s.lp.Shutdown(ctx)
	})
	return s
}

func answerFlush(t *testing.T, s *qSetup) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	for i := 0; i < 3; i++ {
		if err := s.q.ForceFlush(ctx); err != nil {
			t.Fatalf("the queue did not finish in 20 s: %v (the request is repeated for ever)", err)
		}
	}
}

// An answer that says "partly accepted" is never repeated and never cut: the records the receiver
// names are counted, at most the size of the request, and the request is released.
func TestAnswer_PartialSuccessIsNeverRepeated(t *testing.T) {
	for _, c := range []struct {
		name    string
		err     string
		notSent int64
	}{
		{"one rejected", "OTLP partial success: bad (1 logs rejected)", 1},
		{"more than the request", "OTLP partial success: bad (5 logs rejected)", 1},
		{"a message and none rejected", "OTLP partial success: slow down (0 logs rejected)", 0},
	} {
		exp := &qExporter{after: func(int) error { return errors.New(c.err) }}
		s := answerSetup(t, exp, WithQueueBackoff(time.Millisecond, 5*time.Millisecond))
		s.send(0, 1, 10)
		answerFlush(t, s)
		exp.mu.Lock()
		calls := exp.calls
		exp.mu.Unlock()
		if calls != 1 {
			t.Errorf("%s: %d requests, want 1 (the request must not be repeated)", c.name, calls)
		}
		if got := s.q.NotSent(); got != c.notSent {
			t.Errorf("%s: %d records not sent, want %d", c.name, got, c.notSent)
		}
	}
}

// Several records and a partial success: still one request, and what the receiver names is counted.
func TestAnswer_PartialSuccessOfSeveralRecordsIsNotCut(t *testing.T) {
	release := make(chan struct{})
	var once sync.Once
	t.Cleanup(func() { once.Do(func() { close(release) }) })
	exp := &qExporter{before: func(call int, _ []int64) error {
		if call == 1 {
			<-release
		}
		return nil
	}, after: func(call int) error {
		if call == 2 {
			return errors.New("OTLP partial success: bad (2 logs rejected)")
		}
		return nil
	}}
	s := answerSetup(t, exp, WithQueueBackoff(time.Millisecond, 5*time.Millisecond), WithQueueLimits(64<<20, 1000))
	s.send(0, 1, 10) // held by the receiver: the next ones wait behind it and go out together
	time.Sleep(50 * time.Millisecond)
	s.send(1, 6, 10)
	once.Do(func() { close(release) })
	answerFlush(t, s)
	exp.mu.Lock()
	calls := exp.calls
	exp.mu.Unlock()
	if calls != 2 {
		t.Errorf("%d requests, want 2: the five records are one request, answered once", calls)
	}
	if got := s.q.NotSent(); got != 2 {
		t.Errorf("%d records not sent, want the 2 the receiver names", got)
	}
}

// An answer that is final over HTTP (500) or gRPC (InvalidArgument) is not repeated for ever.
func TestAnswer_FinalAnswersEndTheRequest(t *testing.T) {
	for name, err := range map[string]error{
		"http 500":               errors.New(httpFail + "500 Internal Server Error (body: x)"),
		"grpc InvalidArgument":   grpcErr(codes.InvalidArgument, "bad", false),
		"grpc ResourceExhausted": grpcErr(codes.ResourceExhausted, "quota", false),
		"encoding":               errors.New("proto: string field contains invalid UTF-8"),
	} {
		e := err
		exp := &qExporter{before: func(int, []int64) error { return e }}
		s := answerSetup(t, exp, WithQueueBackoff(time.Millisecond, 5*time.Millisecond))
		s.send(0, 4, 10)
		answerFlush(t, s)
		if got := s.q.NotSent(); got != 4 {
			t.Errorf("%s: %d records not sent, want 4", name, got)
		}
		exp.mu.Lock()
		calls := exp.calls
		exp.mu.Unlock()
		if calls > 12 {
			t.Errorf("%s: %d requests for 4 records: the request is repeated", name, calls)
		}
	}
}

// A message above the limit of the receiver is cut in two until it fits, over gRPC too, and counted
// for no record when every record fits alone.
func TestAnswer_GRPCSizeCutsTheRequest(t *testing.T) {
	g := newGRPCReceiver(t, 6000, nil)
	s := answerSetup(t, g.exporter(1500), WithQueueBackoff(time.Millisecond, 5*time.Millisecond))
	s.send(0, 10, 10)
	answerFlush(t, s)
	if got := s.q.NotSent(); got != 0 {
		t.Errorf("%d records not sent: a request above the limit is cut in two until it fits", got)
	}
	if got := g.received.Load(); got < 10 {
		t.Errorf("the receiver took %d records, want at least 10", got)
	}
}

// An error that says nothing about the receiver is repeated, but not for ever.
func TestAnswer_UnknownErrorsAreLimited(t *testing.T) {
	exp := &qExporter{before: func(int, []int64) error { return errors.New("odd") }}
	s := answerSetup(t, exp, WithQueueBackoff(time.Millisecond, 5*time.Millisecond), WithQueueUnknownLimit(50*time.Millisecond))
	start := time.Now()
	s.send(0, 8, 10)
	answerFlush(t, s)
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("%v: the limit did not end the repeats", d)
	}
	if got := s.q.NotSent(); got != 8 {
		t.Errorf("%d records not sent, want 8", got)
	}
}

// Before the limit the request is repeated, and it is then sent.
func TestAnswer_UnknownErrorsAreRepeatedBeforeTheLimit(t *testing.T) {
	exp := &qExporter{before: func(call int, _ []int64) error {
		if call <= 3 {
			return errors.New("odd")
		}
		return nil
	}}
	s := answerSetup(t, exp, WithQueueBackoff(time.Millisecond, 5*time.Millisecond), WithQueueUnknownLimit(time.Hour))
	s.send(0, 1, 10)
	answerFlush(t, s)
	if got := s.q.NotSent(); got != 0 {
		t.Errorf("%d records not sent, want 0", got)
	}
	if !exp.distinct()[0] {
		t.Errorf("the record was not sent")
	}
}

// A network fault is repeated without a limit.
func TestAnswer_NetworkFaultsAreNotLimited(t *testing.T) {
	start := time.Now()
	exp := &qExporter{before: func(int, []int64) error {
		if time.Since(start) < 300*time.Millisecond {
			return &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
		}
		return nil
	}}
	s := answerSetup(t, exp, WithQueueBackoff(time.Millisecond, 5*time.Millisecond), WithQueueUnknownLimit(20*time.Millisecond))
	s.send(0, 1, 10)
	answerFlush(t, s)
	if got := s.q.NotSent(); got != 0 {
		t.Errorf("%d records not sent, want 0: a refused connection is repeated without a limit", got)
	}
	if !exp.distinct()[0] {
		t.Errorf("the record was not sent")
	}
}

// A writer that waits for room stops when its context ends, and the record is counted as not sent.
func TestQueue_ACancelledContextEndsTheWait(t *testing.T) {
	release := make(chan struct{})
	var once sync.Once
	t.Cleanup(func() { once.Do(func() { close(release) }) })
	exp := &qExporter{before: func(int, []int64) error { <-release; return nil }}
	s := newQSetup(t, exp, WithQueueLimits(3000, 1000), WithQueueWait(30*time.Second))
	s.send(0, 1, 10)
	big := qRecord(1, 10)
	big.SetBody(attribute.StringValue(strings.Repeat("b", 2000)))
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	s.logger.Emit(ctx, big)
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("Emit took %v: the wait must end with the context", d)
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
	once.Do(func() { close(release) })
}

// Once Shutdown has begun, no Gap is reported any more: what is counted after the last report stays in
// the metric and in Queue.NotSent (and in the one line of the log), and the record of a Gap is not made.
func TestQueue_NoGapIsReportedAfterShutdownBegins(t *testing.T) {
	exp := &qExporter{before: func(_ int, ns []int64) error {
		for _, n := range ns {
			if n >= 0 {
				return errors.New(httpFail + "400 Bad Request (body: x)")
			}
		}
		return nil
	}}
	s := newQSetup(t, exp, WithQueueGapInterval(time.Hour), WithQueueBackoff(time.Millisecond, 5*time.Millisecond))
	s.send(0, 1, 10) // refused: the first count of a reason is reported at once
	deadline := time.Now().Add(10 * time.Second)
	for s.reported() < 1 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := s.reported(); got != 1 {
		t.Fatalf("%d records reported before the second count, want 1", got)
	}
	s.send(1, 2, 10) // refused: the next report of this reason is an hour away
	answerFlush(t, s)
	if got := s.q.NotSent(); got != 2 {
		t.Fatalf("%d records not sent, want 2", got)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := s.lp.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if got := s.reported(); got != 1 {
		t.Errorf("%d records reported after Shutdown, want 1: no Gap is reported once Shutdown has begun", got)
	}
	if got := s.q.NotSent(); got != 2 {
		t.Errorf("%d records not sent after Shutdown, want 2: what is counted stays in Queue.NotSent", got)
	}
}

// ---- the real exporters against real servers ----

type capProc struct {
	mu   sync.Mutex
	recs []sdklog.Record
}

func (p *capProc) OnEmit(_ context.Context, r *sdklog.Record) error {
	p.mu.Lock()
	p.recs = append(p.recs, r.Clone())
	p.mu.Unlock()
	return nil
}
func (p *capProc) Enabled(context.Context, sdklog.EnabledParameters) bool { return true }
func (p *capProc) Shutdown(context.Context) error                         { return nil }
func (p *capProc) ForceFlush(context.Context) error                       { return nil }

func realRecords(n int) []sdklog.Record {
	p := &capProc{}
	lp := sdklog.NewLoggerProvider(sdklog.WithProcessor(p))
	l := lp.Logger("t")
	for i := 0; i < n; i++ {
		l.Emit(context.Background(), qRecord(i, 10))
	}
	return p.recs
}

func newHTTPExporter(t *testing.T, url string, retry bool) *otlploghttp.Exporter {
	t.Helper()
	rc := otlploghttp.RetryConfig{Enabled: false}
	if retry {
		rc = otlploghttp.RetryConfig{Enabled: true, InitialInterval: 5 * time.Millisecond, MaxInterval: 10 * time.Millisecond, MaxElapsedTime: 60 * time.Millisecond}
	}
	e, err := otlploghttp.New(context.Background(), otlploghttp.WithEndpointURL(url+"/v1/logs"), otlploghttp.WithRetry(rc), otlploghttp.WithTimeout(5*time.Second))
	if err != nil {
		t.Fatalf("otlploghttp.New: %v", err)
	}
	t.Cleanup(func() { _ = e.Shutdown(context.Background()) })
	return e
}

func httpReply(code int, partial *collogpb.ExportLogsPartialSuccess, garbage bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		if code != 200 {
			http.Error(w, "refused", code)
			return
		}
		w.Header().Set("Content-Type", "application/x-protobuf")
		if garbage {
			_, _ = w.Write([]byte{0xff, 0xff, 0xff, 0xff, 0xff})
			return
		}
		b, _ := proto.Marshal(&collogpb.ExportLogsServiceResponse{PartialSuccess: partial})
		_, _ = w.Write(b)
	}
}

// What the real HTTP exporter returns for each answer, with its own retries on and off (the text of
// the error differs), and what the queue makes of it. The first lines say whether the exporter returns
// an error for a partial success at all.
func TestAnswer_RealHTTPExporter(t *testing.T) {
	partial3 := &collogpb.ExportLogsPartialSuccess{RejectedLogRecords: 3, ErrorMessage: "bad"}
	for _, retry := range []bool{false, true} {
		for _, c := range []struct {
			name    string
			h       http.HandlerFunc
			kind    answerKind
			size    bool
			errNil  bool // the exporter may return no error at all for this answer
			rejects int64
		}{
			{"partial success 3", httpReply(200, partial3, false), answerPartial, false, false, 3},
			{"partial success 0 with a message", httpReply(200, &collogpb.ExportLogsPartialSuccess{ErrorMessage: "note"}, false), answerPartial, false, false, 0},
			{"2xx with an answer that cannot be read", httpReply(200, nil, true), answerTaken, false, false, 0},
			{"400", httpReply(400, nil, false), answerFinal, false, false, 0},
			{"413", httpReply(413, nil, false), answerFinal, true, false, 0},
			{"500", httpReply(500, nil, false), answerFinal, false, false, 0},
			{"429", httpReply(429, nil, false), answerRepeat, false, false, 0},
			{"503", httpReply(503, nil, false), answerRepeat, false, false, 0},
		} {
			srv := httptest.NewServer(c.h)
			e := newHTTPExporter(t, srv.URL, retry)
			err := e.Export(context.Background(), realRecords(3))
			srv.Close()
			t.Logf("retry %v, %s: exporter error = %v", retry, c.name, err)
			if err == nil {
				if strings.HasPrefix(c.name, "partial success") {
					t.Errorf("retry %v, %s: this exporter build doesn't pass on a partial success; the number of refused records can't be counted", retry, c.name)
				} else if !c.errNil {
					t.Errorf("retry %v, %s: the exporter returned no error", retry, c.name)
				}
				continue
			}
			got := classifyAnswer(err)
			if got.kind != c.kind || got.size != c.size || got.rejected != c.rejects {
				t.Errorf("retry %v, %s: kind %d size %v rejected %d, want kind %d size %v rejected %d (%v)", retry, c.name, got.kind, got.size, got.rejected, c.kind, c.size, c.rejects, err)
			}
		}
	}
}

// The texts the classification reads come from the exporter. This test goes red when a version of the
// exporter changes one of them: a real server (or none) through the real exporter, one row per text
// that has no row in TestAnswer_RealHTTPExporter.
func TestAnswer_RealHTTPExporterTexts(t *testing.T) {
	// a request above the limit of the exporter
	srv := httptest.NewServer(httpReply(200, nil, false))
	e, err := otlploghttp.New(context.Background(), otlploghttp.WithEndpointURL(srv.URL+"/v1/logs"),
		otlploghttp.WithRetry(otlploghttp.RetryConfig{Enabled: false}), otlploghttp.WithMaxRequestSize(10))
	if err != nil {
		t.Fatalf("otlploghttp.New: %v", err)
	}
	err = e.Export(context.Background(), realRecords(3))
	if got := classifyAnswer(err); got.kind != answerFinal || !got.size {
		t.Errorf("a request above the limit of the exporter: %+v (%v), want final for size", got, err)
	}
	_ = e.Shutdown(context.Background())
	srv.Close()

	// a 2xx whose answer is above the limit the exporter reads
	big := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/x-protobuf")
		_, _ = w.Write(make([]byte, 5<<20))
	}))
	err = newHTTPExporter(t, big.URL, false).Export(context.Background(), realRecords(3))
	big.Close()
	if err == nil {
		t.Errorf("a 2xx with an answer of 5 MiB: the exporter returned no error")
	} else if got := classifyAnswer(err); got.kind != answerTaken {
		t.Errorf("a 2xx with an answer of 5 MiB: %+v (%v), want taken", got, err)
	}

	// no receiver at all: a refused connection
	gone := httptest.NewServer(httpReply(200, nil, false))
	url := gone.URL
	gone.Close()
	err = newHTTPExporter(t, url, false).Export(context.Background(), realRecords(3))
	if err == nil {
		t.Errorf("no receiver: the exporter returned no error")
	} else if got := classifyAnswer(err); got.kind != answerRepeat {
		t.Errorf("no receiver: %+v (%v), want repeat", got, err)
	}
}

// A real HTTP receiver that answers 200 with a partial success: the queue sends once, counts what the
// receiver names (when the exporter returns it), and goes on.
func TestAnswer_RealHTTPPartialSuccessIsSentOnce(t *testing.T) {
	var requests atomic.Int64
	h := httpReply(200, &collogpb.ExportLogsPartialSuccess{RejectedLogRecords: 1, ErrorMessage: "bad"}, false)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { requests.Add(1); h(w, r) }))
	defer srv.Close()
	e := newHTTPExporter(t, srv.URL, false)
	probe := e.Export(context.Background(), realRecords(1))
	t.Logf("PARTIAL SUCCESS ERROR ARRIVES: %v (%v)", probe != nil, probe)
	if probe == nil {
		t.Fatalf("this exporter build doesn't pass on a partial success; the number of refused records can't be counted")
	}
	requests.Store(0)
	s := answerSetup(t, e, WithQueueBackoff(time.Millisecond, 5*time.Millisecond))
	s.send(0, 1, 10)
	answerFlush(t, s)
	if got := requests.Load(); got != 1 {
		t.Errorf("%d requests, want 1: a partial success is never repeated", got)
	}
	if got := s.q.NotSent(); got != 1 {
		t.Errorf("%d records not sent, want 1", got)
	}
}

// A real HTTP receiver that answers 500: not repeated for ever.
func TestAnswer_RealHTTP500IsNotRepeated(t *testing.T) {
	var requests atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		http.Error(w, "broken", 500)
	}))
	defer srv.Close()
	s := answerSetup(t, newHTTPExporter(t, srv.URL, false), WithQueueBackoff(time.Millisecond, 5*time.Millisecond))
	s.send(0, 1, 10)
	answerFlush(t, s)
	if got := requests.Load(); got != 1 {
		t.Errorf("%d requests, want 1", got)
	}
	if got := s.q.NotSent(); got != 1 {
		t.Errorf("%d records not sent, want 1", got)
	}
}

// A real HTTP receiver that answers 2xx with an answer nobody can read: it took the request.
func TestAnswer_RealHTTPUnreadableAnswerMeansTaken(t *testing.T) {
	var requests atomic.Int64
	h := httpReply(200, nil, true)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { requests.Add(1); h(w, r) }))
	defer srv.Close()
	s := answerSetup(t, newHTTPExporter(t, srv.URL, false), WithQueueBackoff(time.Millisecond, 5*time.Millisecond))
	s.send(0, 1, 10)
	answerFlush(t, s)
	if got := requests.Load(); got != 1 {
		t.Errorf("%d requests, want 1", got)
	}
	if got := s.q.NotSent(); got != 0 {
		t.Errorf("%d records not sent, want 0", got)
	}
}

// grpcReceiver is a real gRPC server of the OTLP logs service. reply decides the answer of a request
// (nil: accept); received counts the records it accepted.
type grpcReceiver struct {
	collogpb.UnimplementedLogsServiceServer
	reply    func(call int) error
	calls    atomic.Int64
	received atomic.Int64
	addr     string
}

func (g *grpcReceiver) Export(_ context.Context, req *collogpb.ExportLogsServiceRequest) (*collogpb.ExportLogsServiceResponse, error) {
	call := int(g.calls.Add(1))
	if g.reply != nil {
		if err := g.reply(call); err != nil {
			return nil, err
		}
	}
	for _, rl := range req.GetResourceLogs() {
		for _, sl := range rl.GetScopeLogs() {
			g.received.Add(int64(len(sl.GetLogRecords())))
		}
	}
	return &collogpb.ExportLogsServiceResponse{}, nil
}

func newGRPCReceiver(t *testing.T, maxRecv int, reply func(call int) error) *grpcReceiver {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	g := &grpcReceiver{reply: reply, addr: lis.Addr().String()}
	var opts []grpc.ServerOption
	if maxRecv > 0 {
		opts = append(opts, grpc.MaxRecvMsgSize(maxRecv))
	}
	srv := grpc.NewServer(opts...)
	collogpb.RegisterLogsServiceServer(srv, g)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	return g
}

// grpcExporter sends the records to a real gRPC receiver and returns the error of the call as it is.
type grpcExporter struct {
	c   collogpb.LogsServiceClient
	pad int
}

func (g *grpcReceiver) exporter(pad int) *grpcExporter {
	conn, err := grpc.NewClient(g.addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		panic(err)
	}
	return &grpcExporter{c: collogpb.NewLogsServiceClient(conn), pad: pad}
}

func (e *grpcExporter) Export(ctx context.Context, recs []sdklog.Record) error {
	lrs := make([]*logspb.LogRecord, len(recs))
	for i := range recs {
		lrs[i] = &logspb.LogRecord{Body: &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: strings.Repeat("x", e.pad)}}}
	}
	_, err := e.c.Export(ctx, &collogpb.ExportLogsServiceRequest{ResourceLogs: []*logspb.ResourceLogs{{ScopeLogs: []*logspb.ScopeLogs{{LogRecords: lrs}}}}})
	return err
}
func (e *grpcExporter) Shutdown(context.Context) error   { return nil }
func (e *grpcExporter) ForceFlush(context.Context) error { return nil }

// What a real gRPC server's answers become, one row per status.
func TestAnswer_RealGRPCStatuses(t *testing.T) {
	for _, c := range []struct {
		name string
		err  error
		kind answerKind
	}{
		{"InvalidArgument", grpcErr(codes.InvalidArgument, "bad", false), answerFinal},
		{"Unauthenticated", grpcErr(codes.Unauthenticated, "who", false), answerFinal},
		{"ResourceExhausted", grpcErr(codes.ResourceExhausted, "quota", false), answerFinal},
		{"ResourceExhausted with RetryInfo", grpcErr(codes.ResourceExhausted, "slow", true), answerRepeat},
		{"Unavailable", grpcErr(codes.Unavailable, "down", false), answerRepeat},
		{"DataLoss", grpcErr(codes.DataLoss, "d", false), answerRepeat},
	} {
		e := c.err
		g := newGRPCReceiver(t, 0, func(int) error { return e })
		err := g.exporter(10).Export(context.Background(), realRecords(1))
		if err == nil {
			t.Errorf("%s: no error from the real server", c.name)
			continue
		}
		if got := classifyAnswer(err); got.kind != c.kind {
			t.Errorf("%s: kind %d, want %d (%v)", c.name, got.kind, c.kind, err)
		}
	}
	// the size: a real server with a small limit
	g := newGRPCReceiver(t, 1000, nil)
	err := g.exporter(5000).Export(context.Background(), realRecords(1))
	if got := classifyAnswer(err); got.kind != answerFinal || !got.size {
		t.Errorf("a message above the limit of the server: %+v (%v), want final for size", got, err)
	}
}

// A real gRPC server that refuses with InvalidArgument: not repeated for ever.
func TestAnswer_RealGRPCInvalidArgumentIsNotRepeated(t *testing.T) {
	g := newGRPCReceiver(t, 0, func(int) error { return grpcErr(codes.InvalidArgument, "bad", false) })
	s := answerSetup(t, g.exporter(10), WithQueueBackoff(time.Millisecond, 5*time.Millisecond))
	s.send(0, 1, 10)
	answerFlush(t, s)
	if got := g.calls.Load(); got != 1 {
		t.Errorf("%d requests, want 1", got)
	}
	if got := s.q.NotSent(); got != 1 {
		t.Errorf("%d records not sent, want 1", got)
	}
}
