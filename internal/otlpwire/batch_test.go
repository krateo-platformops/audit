package otlpwire

// v0.33.0: the size of a request. A collector takes at most 8 MiB per request,
// and a request above it is refused. The Go SDK's batch
// processor limits a request by the number of records only, so the writer sets
// audit.ExportMaxBatch; this test proves 64 records, each with every list full
// at its longest, fit under the limit in the real encoding (OTLP protobuf as
// the exporter sends it, and the OTLP/JSON of the same request). A list that
// grows later turns it red.

import (
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/krateo-platformops/audit"
	"go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploghttp"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	collogs "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

type sizeCollector struct {
	mu                   sync.Mutex
	requests, records    int
	maxRequest, maxJSON  int // bytes of the largest request, protobuf and OTLP/JSON
	maxRecord, maxRecJSN int // bytes of the largest record in each encoding
	maxCount             int // records in the largest request
}

func (c *sizeCollector) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var rd io.Reader = r.Body
	if r.Header.Get("Content-Encoding") == "gzip" {
		gz, err := gzip.NewReader(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		rd = gz
	}
	raw, _ := io.ReadAll(rd)
	var req collogs.ExportLogsServiceRequest
	if err := proto.Unmarshal(raw, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	asJSON, _ := protojson.Marshal(&req)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.requests++
	n := 0
	for _, rl := range req.GetResourceLogs() {
		for _, sl := range rl.GetScopeLogs() {
			for _, lr := range sl.GetLogRecords() {
				n++
				c.maxRecord = max(c.maxRecord, proto.Size(lr))
				j, _ := protojson.Marshal(lr)
				c.maxRecJSN = max(c.maxRecJSN, len(j))
			}
		}
	}
	c.records += n
	c.maxCount = max(c.maxCount, n)
	c.maxRequest = max(c.maxRequest, len(raw))
	c.maxJSON = max(c.maxJSON, len(asJSON))
	w.Header().Set("Content-Type", "application/x-protobuf")
	out, _ := proto.Marshal(&collogs.ExportLogsServiceResponse{})
	_, _ = w.Write(out)
}

// fullBinding and fullRole are the two writes with every list full, each entry
// at its longest (the same worst case as the audit package's own full-record test).
func fullBinding(i int) audit.Event {
	long := strings.Repeat("a", 990)
	var rec, before []string
	for j := 0; j < 60; j++ {
		rec = append(rec, fmt.Sprintf("User/%s%04d", long, j))
		before = append(before, fmt.Sprintf("Group/%s%04d", long, j))
	}
	return audit.Event{Action: "call", Verb: "update", Group: "rbac.authorization.k8s.io", Version: "v1", Resource: "rolebindings", Kind: "RoleBinding",
		Namespace: "example-ns", ObjectName: fmt.Sprintf("example-binding-%d", i), Outcome: audit.OutcomeSuccess, StatusCode: 200,
		AccessRoleKind: "ClusterRole", AccessRoleName: "example-role", AccessBasis: "result", AccessRecipients: rec, AccessRecipientsBefore: before,
		ServerAddress: "api.example.com"}
}

func fullRole(i int) audit.Event {
	var added, removed []string
	for j := 0; j < 230; j++ {
		added = append(added, fmt.Sprintf("get example%d.example.org/resource%d", j, j))
		removed = append(removed, fmt.Sprintf("list example%d.example.org/resource%d (3 named)", j, j))
	}
	return audit.Event{Action: "call", Verb: "update", Group: "rbac.authorization.k8s.io", Version: "v1", Resource: "clusterroles", Kind: "ClusterRole",
		ObjectName: fmt.Sprintf("example-role-%d", i), Outcome: audit.OutcomeSuccess, StatusCode: 200, AccessBasis: "result",
		AccessRulesAdded: added, AccessRulesRemoved: removed, AccessRuleNamesChanged: true, ServerAddress: "api.example.com"}
}

func TestExportMaxBatch_FullRecordsFitTheLimit(t *testing.T) {
	col := &sizeCollector{}
	srv := httptest.NewServer(col)
	t.Cleanup(srv.Close)
	exp, err := otlploghttp.New(context.Background(), otlploghttp.WithEndpointURL(srv.URL+"/v1/logs"), otlploghttp.WithCompression(otlploghttp.NoCompression))
	if err != nil {
		t.Fatal(err)
	}
	lp := sdklog.NewLoggerProvider(sdklog.WithProcessor(sdklog.NewBatchProcessor(exp, sdklog.WithExportMaxBatchSize(audit.ExportMaxBatch), sdklog.WithMaxQueueSize(4*audit.ExportMaxBatch))))
	e := audit.New(lp.Logger("test-batch"), audit.WithActor("example-admin", audit.ClassHuman), audit.WithWriter(audit.WriterRequest))
	for i := 0; i < audit.ExportMaxBatch; i++ {
		e.Emit(context.Background(), fullBinding(i))
		e.Emit(context.Background(), fullRole(i))
	}
	if err := lp.Shutdown(context.Background()); err != nil {
		t.Fatalf("shutdown (flush): %v", err)
	}
	col.mu.Lock()
	defer col.mu.Unlock()
	if col.records != 2*audit.ExportMaxBatch {
		t.Fatalf("the collector received %d of %d records", col.records, 2*audit.ExportMaxBatch)
	}
	if col.maxCount > audit.ExportMaxBatch {
		t.Errorf("a request held %d records, more than ExportMaxBatch = %d", col.maxCount, audit.ExportMaxBatch)
	}
	t.Logf("largest record: %d bytes as protobuf, %d as OTLP/JSON; largest request actually sent: %d bytes protobuf, %d JSON, %d records",
		col.maxRecord, col.maxRecJSN, col.maxRequest, col.maxJSON, col.maxCount)
	if col.maxRecord < 50_000 {
		t.Errorf("the largest record is only %d bytes: the test no longer sends full lists", col.maxRecord)
	}
	if got := col.maxRecord * audit.ExportMaxBatch; got > audit.ExportMaxRequestBytes {
		t.Errorf("ExportMaxBatch records of %d bytes (protobuf) make %d bytes, above the %d limit", col.maxRecord, got, audit.ExportMaxRequestBytes)
	}
	if got := col.maxRecJSN * audit.ExportMaxBatch; got > audit.ExportMaxRequestBytes {
		t.Errorf("ExportMaxBatch records of %d bytes (OTLP/JSON) make %d bytes, above the %d limit", col.maxRecJSN, got, audit.ExportMaxRequestBytes)
	}
	if col.maxRequest > audit.ExportMaxRequestBytes || col.maxJSON > audit.ExportMaxRequestBytes {
		t.Errorf("a request sent was %d bytes (protobuf) and %d (JSON), above the %d limit", col.maxRequest, col.maxJSON, audit.ExportMaxRequestBytes)
	}
}
