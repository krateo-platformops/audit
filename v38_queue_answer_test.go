package audit

// v0.38.0: what the queue makes of the errors of otlploghttp 0.24.0 that no earlier version had. Its
// timeout limits an export with all its repeats and ends it with a text of its own, and it opens a gzip
// reader on an answer marked gzip. Every error here comes from the real exporter.

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploghttp"
)

// v38Exporter repeats by itself with a pause of at least 5 s, so that its timeout, or the end of the
// context of the call, comes during the first pause.
func v38Exporter(t *testing.T, url string, timeout time.Duration) *otlploghttp.Exporter {
	t.Helper()
	e, err := otlploghttp.New(context.Background(), otlploghttp.WithEndpointURL(url+"/v1/logs"), otlploghttp.WithTimeout(timeout),
		otlploghttp.WithRetry(otlploghttp.RetryConfig{Enabled: true, InitialInterval: 10 * time.Second, MaxInterval: 10 * time.Second, MaxElapsedTime: time.Minute}))
	if err != nil {
		t.Fatalf("otlploghttp.New: %v", err)
	}
	t.Cleanup(func() { _ = e.Shutdown(context.Background()) })
	return e
}

func v38Answer(status int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}
}

// v38Bodies are bodies that quote a text the classification looks for.
var v38Bodies = []string{
	"proto: cannot parse invalid wire-format data",
	"response body too large: exceeded 4194304 bytes",
	"request body too large",
	"failed to send logs to http://example.com/v1/logs: 400 Bad Request (body: x)",
	"OTLP partial success: x (3 logs rejected)",
	"busy",
}

// The exporter's timeout ends its repeats: the answer said to try again, whatever its body quotes.
func TestV38Queue_TheExportersTimeoutDuringItsRepeats(t *testing.T) {
	for i, body := range v38Bodies {
		status := []int{503, 429, 502, 504}[i%4]
		srv := httptest.NewServer(v38Answer(status, body))
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		err := v38Exporter(t, srv.URL, time.Second).Export(ctx, realRecords(1))
		cancel()
		srv.Close()
		if err == nil {
			t.Fatalf("%d %q: the exporter gave no error", status, body)
		}
		msg := err.Error()
		if strings.HasPrefix(msg, "context deadline exceeded: retry-able request failure") {
			t.Skipf("the timeout of this exporter limits each try, not the export: %v", err)
		}
		// The control: this is the error no earlier test had. It is no deadline of the context, and its line
		// does not start with the marker, so what follows the marker must not decide.
		if want := "exporter export timeout: retry-able request failure: body: " + body; msg != want {
			t.Errorf("%d: the exporter's error is %q, want %q", status, msg, want)
		}
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			t.Errorf("%d %q: the error is an end of the context: this test shows nothing", status, body)
		}
		if got := classifyAnswer(err); got.kind != answerRepeat {
			t.Errorf("%d %q: %+v, want repeat", status, body, got)
		}
		if IsFinalRefusal(err) {
			t.Errorf("%d %q: a final refusal", status, body)
		}
	}
}

// The same through the queue: the record is sent again, and arrives.
func TestV38Queue_ARecordRefusedForNowIsSentAgain(t *testing.T) {
	for _, body := range v38Bodies[:3] {
		var requests, taken atomic.Int64
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if requests.Add(1) == 1 {
				v38Answer(503, body)(w, r)
				return
			}
			taken.Add(1)
			v38Answer(200, "")(w, r)
		}))
		s := answerSetup(t, v38Exporter(t, srv.URL, time.Second), WithQueueBackoff(time.Millisecond, 5*time.Millisecond))
		s.send(0, 1, 10)
		answerFlush(t, s)
		srv.Close()
		if got := taken.Load(); got != 1 {
			t.Errorf("%q: the receiver took %d requests, want 1", body, got)
		}
		if got := s.q.NotSent(); got != 0 {
			t.Errorf("%q: %d records not sent, want 0", body, got)
		}
	}
}

// The context of the call ends during the exporter's repeats: by its deadline, or cancelled as Shutdown does.
func TestV38Queue_TheContextEndsDuringTheExportersRepeats(t *testing.T) {
	for _, body := range v38Bodies {
		for _, cancelled := range []bool{false, true} {
			answered := make(chan struct{}, 8)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				v38Answer(503, body)(w, r)
				answered <- struct{}{}
			}))
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			want := "context deadline exceeded: "
			if cancelled {
				cancel()
				ctx, cancel = context.WithCancel(context.Background())
				want = "context canceled: "
				go func() { <-answered; time.Sleep(time.Second); cancel() }()
			}
			err := v38Exporter(t, srv.URL, 30*time.Second).Export(ctx, realRecords(1))
			cancel()
			srv.Close()
			if err == nil || !strings.HasPrefix(err.Error(), want+"retry-able request failure: body: ") {
				t.Errorf("%q, cancelled %v: the exporter's error is %v", body, cancelled, err)
				continue
			}
			if got := classifyAnswer(err); got.kind != answerRepeat {
				t.Errorf("%q, cancelled %v: %+v, want repeat", body, cancelled, got)
			}
		}
	}
	// a context that ended before the call
	srv := httptest.NewServer(v38Answer(200, ""))
	defer srv.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := v38Exporter(t, srv.URL, time.Second).Export(ctx, realRecords(1)); err == nil || classifyAnswer(err).kind != answerRepeat {
		t.Errorf("a cancelled context: %v", err)
	}
}

// A refusal stays final when its body quotes the exporter's texts.
func TestV38Queue_ARefusalThatQuotesTheMarkerStaysFinal(t *testing.T) {
	for _, body := range []string{"exporter export timeout: retry-able request failure: body: x", "x\nexporter export timeout", "context canceled: retry-able request failure"} {
		srv := httptest.NewServer(v38Answer(400, body))
		err := v38Exporter(t, srv.URL, 5*time.Second).Export(context.Background(), realRecords(1))
		srv.Close()
		if err == nil || classifyAnswer(err).kind != answerFinal {
			t.Errorf("400 %q: %v, want final", body, err)
		}
	}
}

// An answer marked gzip with no body says nothing about what the receiver did: it is repeated only up to
// the limit for such answers.
func TestV38Queue_AnEmptyAnswerMarkedGzipIsRepeatedUpToTheLimit(t *testing.T) {
	var requests atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Encoding", "gzip")
	}))
	defer srv.Close()
	e := newHTTPExporter(t, srv.URL, false)
	err := e.Export(context.Background(), realRecords(1))
	if err == nil {
		t.Skip("this exporter does not read an answer marked gzip")
	}
	if err.Error() != "EOF" || classifyAnswer(err).kind != answerUnknown {
		t.Errorf("the error is %q, classified %+v, want EOF and unknown", err, classifyAnswer(err))
	}
	requests.Store(0)
	s := answerSetup(t, e, WithQueueBackoff(time.Millisecond, 5*time.Millisecond), WithQueueUnknownLimit(50*time.Millisecond))
	s.send(0, 1, 10)
	answerFlush(t, s)
	if got := s.q.NotSent(); got != 1 || requests.Load() < 2 {
		t.Errorf("%d records not sent after %d requests, want 1 after at least 2", got, requests.Load())
	}
	// the control: a connection that ends before the answer is a network fault, and names its request
	gone := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }))
	defer gone.Close()
	if err := newHTTPExporter(t, gone.URL, false).Export(context.Background(), realRecords(1)); err == nil || err.Error() == "EOF" || classifyAnswer(err).kind != answerRepeat {
		t.Errorf("a connection that ends: %v, want repeat", err)
	}
}

// Export after the exporter's own Shutdown is an error, and says nothing about what a receiver did.
func TestV38Queue_ExportAfterShutdownIsNotTaken(t *testing.T) {
	srv := httptest.NewServer(v38Answer(200, ""))
	defer srv.Close()
	e := newHTTPExporter(t, srv.URL, false)
	if err := e.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	err := e.Export(context.Background(), realRecords(1))
	if err == nil {
		t.Skip("this exporter returns no error after Shutdown")
	}
	if got := classifyAnswer(err); got.kind != answerUnknown {
		t.Errorf("%v: %+v, want unknown", err, got)
	}
}
