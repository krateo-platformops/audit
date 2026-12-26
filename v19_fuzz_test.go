package audit_test

import (
	"fmt"
	"math/rand"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/audit/audittest"
	"go.opentelemetry.io/otel/attribute"
)

var fuzzHostile = []string{"", "ZZSECRET", "a\nb ZZSECRET", "\x1b[31mZZSECRET", "/x/exec?command=ZZSECRET", "path_not_canonical", "/api/v1/namespaces/a//pods/p/exec", "/api/v1/namespaces/a/pods/../p", "/api/v1/pods/%2e%2E", "/api/v1/proxy/namespaces/a/pods/p/exec", "/api/v1/watch/namespaces/a/pods", "/api/v1/namespaces/a/pods/p/exec/", "Bearer ZZSECRET", strings.Repeat("a", 5000),
	"alice", "UPPER", "a b", "\u202e", "a\x00b", "-", "0", "pam.request", "pam.stream", "pam.replay", "request", "open", "close", "get", "create", "watch", "denied", "success", "failure",
	"exec", "attach", "portforward", "log", "status", "grant_not_active", "complete", "failed", "terminated_at_cap", "stream_cut", "too_large", "\xff\xfe", "ZZ\u2028SECRET"}

func pick(r *rand.Rand) string { return fuzzHostile[r.Intn(len(fuzzHostile))] }

func fuzzEvent(r *rand.Rand, base audit.Event) audit.Event {
	ev := base
	n := 1 + r.Intn(6)
	for i := 0; i < n; i++ {
		switch r.Intn(46) {
		case 0:
			ev.Message = "ZZSECRET msg"
		case 1:
			ev.UserName = pick(r)
		case 2:
			ev.UserRoles = []string{pick(r), pick(r)}
		case 3:
			ev.ActorClass = audit.Class(pick(r))
		case 4:
			ev.EndUserID = pick(r)
		case 5:
			ev.OnBehalfOf = pick(r)
		case 6:
			ev.Delegation = []audit.Link{{Class: audit.Class(pick(r)), Subject: pick(r)}}
		case 7:
			ev.ImpersonatedUser = pick(r)
		case 8:
			ev.ImpersonatedRoles = []string{pick(r)}
		case 9:
			ev.AffectedUser = pick(r)
		case 10:
			ev.Action = pick(r)
		case 11:
			ev.Verb = pick(r)
		case 12:
			ev.HTTPMethod = pick(r)
		case 13:
			ev.StatusCode = []int{0, 99, 100, 200, 599, 600, 700, -1}[r.Intn(8)]
		case 14:
			ev.Outcome = pick(r)
		case 15:
			ev.DenialReason = pick(r)
		case 16:
			ev.CheckResult = pick(r)
		case 17:
			ev.AuthorizationKey = pick(r)
		case 18:
			ev.IdentityClaim = pick(r)
		case 19:
			ev.TokenAudience = pick(r)
		case 20:
			ev.Preview = audit.Preview(r.Intn(3))
		case 21:
			ev.DryRun = r.Intn(2) == 0
		case 22:
			ev.Namespace = pick(r)
		case 23:
			ev.Group = pick(r)
		case 24:
			ev.Version = pick(r)
		case 25:
			ev.Resource = pick(r)
		case 26:
			ev.Subresource = pick(r)
		case 27:
			ev.Kind = pick(r)
		case 28:
			ev.ObjectName = pick(r)
		case 29:
			ev.ObjectUID = pick(r)
			ev.ObjectGeneration = int64(r.Intn(3))
			ev.ObjectResourceVersion = pick(r)
		case 30:
			ev.ContentSHA256 = pick(r)
		case 31:
			ev.Client = audit.ClientProvenance{Source: pick(r), AgentSessionID: pick(r), ConfirmationID: pick(r), RequestedAt: time.Unix(1, 0)}
		case 32:
			ev.Cause = audit.CauseRef{Resource: pick(r), Name: pick(r), UID: pick(r)}
		case 33:
			ev.ServerAddress = "http://" + pick(r) + "/x"
		case 34:
			ev.RequestURI = pick(r)
		case 35:
			ev.SourceIPs = []string{pick(r)}
		case 36:
			ev.UserAgent = pick(r)
		case 37:
			ev.RESTActionName = pick(r)
			ev.RESTActionStage = pick(r)
		case 38:
			ev.EndpointRefName = pick(r)
		case 39:
			ev.URLPath = pick(r)
		case 40:
			ev.RequestID = pick(r)
			ev.RecordPhase = pick(r)
		case 41:
			d := time.Duration(r.Intn(3)-1) * time.Second
			ev.Duration = &d
		case 42:
			ev.Container = pick(r)
		case 43:
			ev.PAM = audit.PAM{SessionID: pick(r), GrantID: pick(r)}
		case 44:
			ev.Content = audit.Content{ObjectKey: pick(r), SHA256: pick(r), Capture: pick(r), Bytes: audit.ContentBytes{Stdin: audit.Int64(int64(r.Intn(3) - 1)), Forward: audit.Int64(int64(r.Intn(3) - 1))}}
		case 45:
			ev.ClientAddress = []string{"203.0.113.7", "::ffff:203.0.113.7", "2001:DB8::1", "203.0.113.7:443", "fe80::1%eth0", pick(r)}[r.Intn(6)]
		}
	}
	return ev
}

// The reviewer's fuzz (second review of #57, HIGH-1), adopted: every Event
// field is hostile, a pam Emitter writes it, and CheckRecord must report
// nothing but a gap (missing or incomplete), or, on a record whose
// krateo.audit.incomplete names what was refused, a key kept unexpected because
// the key that governs it was refused. AUDIT_FUZZ_N sets the number of
// rounds (each is five events), default 400; the review ran 20000.
func TestEmitPAM_FuzzNeverWritesWhatCheckRefuses(t *testing.T) {
	r := rand.New(rand.NewSource(7))
	bases := map[string]audit.Event{"req": requestEvent(), "open": streamEvent(audit.RecordPhaseOpen), "close": closeEvent(), "replay": replayEvent(), "denied": deniedEvent()}
	seen := map[string]string{}
	N := 400
	if v, err := strconv.Atoi(os.Getenv("AUDIT_FUZZ_N")); err == nil && v > 0 {
		N = v
	}
	audit.ResetJointProbeStats()
	bodyLeak := 0
	for i := 0; i < N; i++ {
		for _, bn := range []string{"close", "denied", "open", "replay", "req"} {
			b := bases[bn]
			ev := fuzzEvent(r, b)
			rec := audittest.NewRecorder(t)
			audit.New(rec.Logger("test/audit"), audit.WithWriter(audit.WriterPAM)).Emit(emitCtx(t), ev)
			rr := rec.Only(t)
			attrs := audittest.Attributes(rr)
			for _, v := range audit.CheckRecord(audit.WriterPAM, rr.EventName(), attrs) {
				if v.Reason == audit.ReasonMissing || v.Reason == audit.ReasonIncomplete {
					continue
				}
				// A key whose own value is fine, kept because what governs it was
				// refused, is unexpected on a record that says so (third review,
				// M1): never a refused value, never unmarked.
				if (v.Reason == audit.ReasonUnexpected || v.Reason == audit.ReasonNotForAction) && slices.ContainsFunc(attrs, func(kv attribute.KeyValue) bool { return string(kv.Key) == audit.KeyIncomplete }) {
					continue
				}
				k := string(v.Key) + " " + string(v.Reason)
				if _, ok := seen[k]; !ok {
					seen[k] = fmt.Sprintf("base=%s ev=%+v", bn, ev)
				}
			}
			body := rr.Body().AsString()
			if strings.Contains(body, "ZZ") || strings.ContainsAny(body, "\n\x1b\x00") {
				bodyLeak++
				if bodyLeak < 3 {
					t.Logf("BODY %q", body)
				}
			}
		}
	}
	var ks []string
	for k := range seen {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	for _, k := range ks {
		s := seen[k]
		if len(s) > 700 {
			s = s[:700]
		}
		t.Errorf("LEAK %s\n   %s", k, s)
	}
	if largest, capped := audit.JointProbeStats(); true {
		t.Logf("JOINT SEARCH largest=%d bound=%d capped=%d", largest, audit.MaxJointProbes, capped)
		if capped > 0 {
			t.Errorf("%d searches went past the bound of %d combinations", capped, audit.MaxJointProbes)
		}
	}
	if bodyLeak > 0 {
		t.Errorf("%d bodies carry a hostile value", bodyLeak)
	}
}
