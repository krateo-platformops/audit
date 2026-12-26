package audit

// An answer that says to try again is repeated whatever its body says (v0.35.0). The exporter writes
// such an answer (429, 502, 503, 504) as "retry-able request failure: body: <body>", with no status; the
// test uses the real exporter against a server.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploghttp"
	sdklog "go.opentelemetry.io/otel/sdk/log"
)

func TestQueueState_ARepeatableAnswerIsRepeatedWhateverItsBodySays(t *testing.T) {
	for _, c := range []struct {
		name   string
		status int
		body   string
		want   answerKind
	}{
		{"503 with a body that cannot be read", 503, "proto: cannot parse invalid wire-format data", answerRepeat},
		{"503 with no body", 503, "", answerRepeat},
		{"429 with a body", 429, "slow down", answerRepeat},
		{"400 whose body quotes the marker", 400, "retry-able request failure: body: x", answerFinal},
		{"200 that cannot be read", 200, "\xff\xff\xff", answerTaken},
	} {
		t.Run(c.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/x-protobuf")
				w.WriteHeader(c.status)
				_, _ = w.Write([]byte(c.body))
			}))
			defer srv.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			exp, err := otlploghttp.New(ctx, otlploghttp.WithEndpointURL(srv.URL+"/v1/logs"),
				otlploghttp.WithRetry(otlploghttp.RetryConfig{Enabled: false}), otlploghttp.WithCompression(otlploghttp.NoCompression))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = exp.Shutdown(context.Background()) }()
			var rec sdklog.Record
			rec.SetBody(attribute.StringValue("x"))
			err = exp.Export(ctx, []sdklog.Record{rec})
			if err == nil {
				t.Fatalf("the exporter gave no error for %d", c.status)
			}
			if got := classifyAnswer(err); got.kind != c.want {
				t.Errorf("%d %q: kind %v, want %v (error: %v)", c.status, c.body, got.kind, c.want, err)
			}
		})
	}
}
