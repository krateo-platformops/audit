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
	"reflect"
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

// The worst records a person can make (v0.33.0): characters of four bytes, a megabyte in every
// name that Kubernetes does not bound (object name, namespace, kind, subresource, URI, path), and
// every list as long as the limits allow. The limits (audit.MaxValueBytes, MaxAccessEntryBytes,
// MaxAccessListBytes) must bring each below maxRecordBytes.
const maxRecordBytes = 120_000

var fourByte = "\U0001F600"

// megabyte is a megabyte of four-byte characters.
func megabyte() string { return strings.Repeat(fourByte, 1<<18) }

func hugeNames(e *audit.Event) {
	m := megabyte()
	e.ObjectName, e.Namespace, e.Kind, e.Subresource = m, m, m, m
	e.RequestURI, e.URLPath, e.AffectedUser, e.UserAgent = m, m, m, m
	e.Cause = audit.CauseRef{Group: m, Version: m, Resource: m, Namespace: m, Name: m, UID: m}
	e.Message = m
}

// fullBinding: 60 recipients before and after, each entry at its longest allowed (about 512
// bytes of four-byte characters), and the huge names.
func fullBinding(i int) audit.Event {
	long := strings.Repeat(fourByte, 125) // 500 bytes
	var rec, before []string
	for j := 0; j < 60; j++ {
		rec = append(rec, fmt.Sprintf("User/%s%04d", long, j))
		before = append(before, fmt.Sprintf("Group/%s%04d", long, j))
	}
	e := audit.Event{Action: "call", Verb: "update", Group: "rbac.authorization.k8s.io", Version: "v1", Resource: "rolebindings",
		Outcome: audit.OutcomeSuccess, StatusCode: 200, AccessRoleKind: "ClusterRole", AccessRoleName: "example-role", AccessBasis: "result",
		AccessRecipients: rec, AccessRecipientsBefore: before, ServerAddress: "api.example.com"}
	hugeNames(&e)
	return e
}

// fullRole: 230 permissions added and removed, each with the longest words that fit 512 bytes.
func fullRole(i int) audit.Event {
	a, b := strings.Repeat("a", 240), strings.Repeat("b", 240)
	var added, removed []string
	for j := 0; j < 230; j++ {
		added = append(added, fmt.Sprintf("get %s/%s%03d", a, b, j))
		removed = append(removed, fmt.Sprintf("list %s/%s%03d", a, b, j))
	}
	e := audit.Event{Action: "call", Verb: "update", Group: "rbac.authorization.k8s.io", Version: "v1", Resource: "clusterroles",
		Outcome: audit.OutcomeSuccess, StatusCode: 200, AccessBasis: "result",
		AccessRulesAdded: added, AccessRulesRemoved: removed, AccessRuleNamesChanged: true, ServerAddress: "api.example.com"}
	hugeNames(&e)
	return e
}

// longVerb: a verb of 12,000 letters with 200 permissions that carry it.
func longVerb(i int) audit.Event {
	var rules []string
	for j := 0; j < 200; j++ {
		rules = append(rules, fmt.Sprintf("%s example.org/resource%d", strings.Repeat("g", 12000), j))
	}
	e := audit.Event{Action: "call", Verb: strings.Repeat("g", 12000), Group: "rbac.authorization.k8s.io", Version: "v1", Resource: "clusterroles",
		Outcome: audit.OutcomeSuccess, StatusCode: 200, AccessBasis: "result", AccessRulesAdded: rules, ServerAddress: "api.example.com"}
	hugeNames(&e)
	return e
}

// worstPerson: every text of the Event a megabyte of three-byte characters (or bytes that are no
// UTF-8: one becomes three), 5,000 groups for the person and for the impersonated person, 40 steps
// of delegation with a long subject, a claim of 5,000 bytes, and full lists of recipients.
func worstPerson(i int) audit.Event {
	e := fullBinding(i)
	text := strings.Repeat("\u20ac", 1<<18)
	if i%2 == 1 {
		text = strings.Repeat("\xff", 1<<20)
	}
	rv := reflect.ValueOf(&e).Elem()
	for k := 0; k < rv.NumField(); k++ {
		f := rv.Type().Field(k)
		switch f.Name {
		case "Action", "Verb", "Outcome", "Group", "Version", "Resource", "DenialReason", "HTTPMethod", "AccessBasis", "AccessRoleKind", "ActorClass", "RecordPhase":
			continue
		}
		if f.Type.Kind() == reflect.String && f.IsExported() {
			rv.Field(k).SetString(text)
		}
	}
	var groups, steps = []string{}, []audit.Link{}
	for j := 0; j < 5000; j++ {
		groups = append(groups, fmt.Sprintf("group-%05d", j))
	}
	for j := 0; j < 40; j++ {
		steps = append(steps, audit.Link{Class: audit.ClassAgent, Subject: text[:5000]})
	}
	e.UserRoles, e.ImpersonatedRoles, e.Delegation = groups, groups, steps
	e.IdentityClaim = `["oidc","https://idp.example.com/` + strings.Repeat("a", 5000) + `","subject"]`
	return e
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
		e.Emit(context.Background(), longVerb(i))
		e.Emit(context.Background(), worstPerson(i))
	}
	if err := lp.Shutdown(context.Background()); err != nil {
		t.Fatalf("shutdown (flush): %v", err)
	}
	col.mu.Lock()
	defer col.mu.Unlock()
	if col.records != 4*audit.ExportMaxBatch {
		t.Fatalf("the collector received %d of %d records", col.records, 4*audit.ExportMaxBatch)
	}
	if col.maxCount > audit.ExportMaxBatch {
		t.Errorf("a request held %d records, more than ExportMaxBatch = %d", col.maxCount, audit.ExportMaxBatch)
	}
	t.Logf("largest record: %d bytes as protobuf, %d as OTLP/JSON; largest request actually sent: %d bytes protobuf, %d JSON, %d records",
		col.maxRecord, col.maxRecJSN, col.maxRequest, col.maxJSON, col.maxCount)
	if col.maxRecord > maxRecordBytes {
		t.Errorf("the largest record is %d bytes as protobuf, above %d: a person can make a record the limits do not bound", col.maxRecord, maxRecordBytes)
	}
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
