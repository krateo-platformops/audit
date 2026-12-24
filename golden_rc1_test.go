package audit

// A record with no long value comes out byte for byte as it did in v0.33.0-rc.1, so that the
// writers do not have to test again. The file is made by the run on the tree of rc.1
// (GOLDEN_RC1_OUT=<file>) and read by the run on this tree (GOLDEN_RC1_IN=<file>); with neither set the
// test is skipped.

import (
	"bufio"
	"context"
	"fmt"
	"math/rand"
	"os"
	"slices"
	"strings"
	"testing"

	"go.opentelemetry.io/otel/attribute"
)

// goldenLong reports whether the event has a value above the limit of its key, as the limits stand now: the
// one case where its record may differ from the one of rc.1 (the same definition as the named exceptions of
// the differential comparison, diffEventLongEntry), or a list with more than 50 entries (the groups and the
// chain have their own limits now). A text above 256 bytes in a key that is not protected, and a name of up to
// 4,096 bytes, are no exception: their records are the same as before.
func goldenLong(ev Event) bool {
	if diffEventLongEntry(ev) {
		return true
	}
	for _, r := range ev.ImpersonatedRoles {
		if len(r) > 512 {
			return true
		}
	}
	return len(ev.UserRoles) > 50 || len(ev.ImpersonatedRoles) > 50 || len(ev.Delegation) > 50
}

func goldenEvents() []Event {
	rnd := rand.New(rand.NewSource(33))
	var evs []Event
	for len(evs) < 600 {
		ev := diffEvent(rnd)
		if goldenLong(ev) {
			continue
		}
		evs = append(evs, ev)
	}
	groups := []string{"group-a", "group-b", "group-c"}
	evs = append(evs,
		bindingWrite("update", 200, func(e *Event) {
			e.UserName, e.UserRoles = "example-actor", groups
			e.AccessRecipients = []string{"Group/group-a", "User/example-person"}
			e.AccessRecipientsBefore = []string{"User/example-person"}
		}),
		bindingWrite("create", 201, func(e *Event) {
			e.UserName, e.UserRoles, e.ActorClass = "example-actor", groups, ClassAgent
			e.Delegation = []Link{{Class: ClassAgent, Subject: "example-agent"}, {Class: ClassHuman, Subject: "example-person"}}
			e.OnBehalfOf = "example-person"
			e.AccessRecipients, e.AccessRecipientsBefore = []string{"Group/group-b"}, nil
		}),
		Event{Action: "call", Verb: "get", Outcome: OutcomeSuccess, ServerAddress: "h", UserName: "example-actor", ActorClass: ClassHuman,
			UserRoles: groups, ImpersonatedUser: "example-impersonated", ImpersonatedRoles: groups, SourceIPs: []string{"10.0.0.1", "10.0.0.2"},
			IdentityClaim: `["oidc","https://idp.example.com/realms/example","00000000-0000-4000-8000-000000000001"]`},
	)
	return evs
}

func goldenLines(t *testing.T) []string {
	t.Helper()
	var out []string
	events := goldenEvents()
	for _, w := range []Writer{"", WriterRequest, WriterGateway, WriterAction, WriterController, WriterPAM} {
		var opts []Option
		if w != "" {
			opts = append(opts, WithWriter(w))
		}
		e, rec := newEmitter(t, opts...)
		for i, ev := range events {
			e.Emit(context.Background(), ev)
			r := rec.records[len(rec.records)-1]
			var lines []string
			r.WalkAttributes(func(kv attribute.KeyValue) bool {
				lines = append(lines, string(kv.Key)+"="+kv.Value.Emit())
				return true
			})
			lines = diffWithoutOwnScope(lines)
			if ev.RequestID == "" {
				// Emit makes a random request id when the Event has none: not a difference of the library
				for k, l := range lines {
					if strings.HasPrefix(l, "krateo.audit.request_id=") {
						lines[k] = "krateo.audit.request_id=<generated>"
					}
				}
			}
			slices.Sort(lines)
			out = append(out, fmt.Sprintf("%q %d %q %q %q", string(w), i, strings.Join(lines, "\x1f"), r.Body().String(), r.SeverityText()))
		}
	}
	return out
}

func TestGoldenRC1_RecordsWithoutAValueAboveItsLimitAreUnchanged(t *testing.T) {
	outPath, inPath := os.Getenv("GOLDEN_RC1_OUT"), os.Getenv("GOLDEN_RC1_IN")
	if outPath == "" && inPath == "" {
		t.Skip("GOLDEN_RC1_OUT or GOLDEN_RC1_IN not set")
	}
	got := goldenLines(t)
	if outPath != "" {
		if err := os.WriteFile(outPath, []byte(strings.Join(got, "\n")+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Logf("wrote %d records to %s", len(got), outPath)
		return
	}
	f, err := os.Open(inPath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var want []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<26)
	for sc.Scan() {
		want = append(want, sc.Text())
	}
	if len(want) != len(got) {
		t.Fatalf("the golden file has %d records, this tree makes %d", len(want), len(got))
	}
	bad := 0
	for i := range want {
		if want[i] != got[i] {
			bad++
			if bad <= 5 {
				t.Errorf("record %d differs from rc.1, only the parts that differ:\n%s", i, goldenDiff(want[i], got[i]))
			}
		}
	}
	if bad > 0 {
		t.Errorf("%d of %d records differ from rc.1", bad, len(want))
	}
}

// goldenDiff names the parts of two records that are not in both: the attributes (separated by 0x1f) and
// the rest of the line.
func goldenDiff(old, now string) string {
	a, b := strings.Split(old, "\x1f"), strings.Split(now, "\x1f")
	var out []string
	for _, x := range a {
		if !slices.Contains(b, x) {
			out = append(out, fmt.Sprintf("  rc.1 only: %.300q", x))
		}
	}
	for _, x := range b {
		if !slices.Contains(a, x) {
			out = append(out, fmt.Sprintf("  now only:  %.300q", x))
		}
	}
	return strings.Join(out, "\n")
}
