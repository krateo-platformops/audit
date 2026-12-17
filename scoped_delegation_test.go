package audit

import (
	"os"
	"slices"
	"strings"
	"testing"

	"go.opentelemetry.io/otel/attribute"
)

// authn's refusals of a namespace-scoped delegation (v0.18.0 or the next
// minor, authn#207): a trusted caller asks /delegate for a token scoped to one
// namespace under a delegation policy. authn owns each meaning; its answer to
// the caller does not tell namespace_not_allowed from namespace_unavailable,
// so only the audit record names the reason. Each is the request writer's
// value only, on a denied record, never beside a status code.
var scopedDelegationReasons = []string{
	DenialReasonNamespaceNotAllowed,  // the policy does not admit the namespace
	DenialReasonNamespaceUnavailable, // the namespace does not exist, or is terminating
	DenialReasonTtlExceedsPolicy,     // the requested ttl is over the policy's maximum
}

func TestCheck_ScopedDelegationReasons(t *testing.T) {
	for c, want := range map[string]string{
		DenialReasonNamespaceNotAllowed:  "namespace_not_allowed",
		DenialReasonNamespaceUnavailable: "namespace_unavailable",
		DenialReasonTtlExceedsPolicy:     "ttl_exceeds_policy",
	} {
		if c != want {
			t.Errorf("constant %q, want %q", c, want)
		}
	}
	d, _ := LookupKey(KeyDenialReason)
	for _, r := range scopedDelegationReasons {
		t.Run(r, func(t *testing.T) {
			failed := with(without(delegateRecord(), KeyOutcome, KeyLegacyOutcome),
				attribute.String(KeyOutcome, OutcomeFailure), attribute.String(KeyLegacyOutcome, OutcomeFailure))
			runV15(t, []v15Case{
				{"on /delegate, denied", WriterRequest, delegateRefusal(r), nil},
				{"with a status code", WriterRequest, with(delegateRefusal(r), attribute.Int(KeyHTTPStatusCode, 400)), []Violation{v15v(KeyHTTPStatusCode, ReasonUnexpected)}},
				{"on a success", WriterRequest, with(delegateRecord(), attribute.String(KeyDenialReason, r)), []Violation{v15v(KeyDenialReason, ReasonUnexpected)}},
				{"on a failure", WriterRequest, with(failed, attribute.String(KeyDenialReason, r)), []Violation{v15v(KeyDenialReason, ReasonUnexpected)}},
				{"on a controller", WriterController, with(deniedRecord(baseRecord(WriterController)), attribute.String(KeyDenialReason, r)), []Violation{v15v(KeyDenialReason, ReasonBadEnum)}},
				{"on the gateway", WriterGateway, with(deniedRecord(baseRecord(WriterGateway)), attribute.String(KeyDenialReason, r)), []Violation{v15v(KeyDenialReason, ReasonNotForWriter)}},
				{"on the action writer", WriterAction, with(deniedRecord(baseRecord(WriterAction)), attribute.String(KeyDenialReason, r)), []Violation{v15v(KeyDenialReason, ReasonNotForWriter)}},
			})
			if !slices.Contains(d.Writers[WriterRequest].Values, r) {
				t.Errorf("%s: not in the request writer's closed set", r)
			}
			if slices.Contains(d.Writers[WriterController].Values, r) {
				t.Errorf("%s: in the controller writer's closed set", r)
			}
		})
	}
}

// The set stays closed: a value next to the new ones, authn's own cause names
// included (NamespaceNotFound, PolicyNotAllowed), is still bad-enum.
func TestCheck_ScopedDelegationOffListIsBadEnum(t *testing.T) {
	for _, r := range []string{"namespace_not_found", "namespace_terminating", "policy_not_allowed", "ttl_exceeded", "Namespace_Not_Allowed", "namespace_not_allowed "} {
		runV15(t, []v15Case{
			{r, WriterRequest, delegateRefusal(r), []Violation{v15v(KeyDenialReason, ReasonBadEnum)}},
		})
	}
}

// The schema states each meaning, that authn owns it, and that authn's answer
// to the caller does not tell the two namespace refusals apart. It prescribes
// no HTTP answer: that, and the answer to ttl_exceeds_policy, is authn's call.
func TestSchema_ScopedDelegationReasonsDocumented(t *testing.T) {
	b, err := os.ReadFile("schema/v1.yaml")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, want := range []string{
		"(v0.18.0 or the next\n      # minor, authn#207)",
		"authn owns each meaning",
		"authn's answer to the caller does not\n      # distinguish namespace_not_allowed from namespace_unavailable (one\n      # undifferentiated refusal), so a caller cannot probe which namespaces\n      # exist; only the audit record names the reason. Denied, no status code.",
		"namespace_not_allowed: the delegation policy does not admit",
		"namespace_unavailable: the requested namespace does not exist, or is\n      #   terminating",
		"ttl_exceeds_policy: the requested token ttl is greater than the\n      #   policy's maximum",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("schema/v1.yaml does not say %q", want)
		}
	}
	start := strings.Index(s, "# authn's refusals of a namespace-scoped delegation")
	end := strings.Index(s, "# authn's refusals after the identity verified")
	if start < 0 || end < start {
		t.Fatalf("namespace-scoped delegation block not found (start %d, end %d)", start, end)
	}
	for _, banned := range []string{"invalid_request", "HTTP", "400", "403"} {
		if strings.Contains(s[start:end], banned) {
			t.Errorf("the namespace-scoped delegation block prescribes authn's answer: %q", banned)
		}
	}
}
