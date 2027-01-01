package audit

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"go.opentelemetry.io/otel/attribute"
)

// v0.11.0 (audit#32): the schema's value formats as exported validators,
// generated from schema/v1.yaml's formats, and Check uses exactly them.

// Every format schema/v1.yaml declares has its generated validator and a
// rule, and every key's format is declared.
func TestFormats_EveryDeclaredFormatHasItsValidator(t *testing.T) {
	formats := Formats()
	if len(formats) == 0 {
		t.Fatal("the schema declares no format: the check would test nothing")
	}
	for _, f := range formats {
		if _, ok := formatRule(f); !ok {
			t.Errorf("format %s has no rule: ValidFormat would refuse every value", f)
		}
		if formatValidators[f] == nil {
			t.Errorf("format %s has no generated Valid* function", f)
		}
	}
	if len(formatValidators) != len(formats) {
		t.Errorf("%d generated validators for %d formats", len(formatValidators), len(formats))
	}
	if ValidFormat("no_such_format", "x") {
		t.Error("ValidFormat accepts a value of a format the schema does not declare")
	}
	for _, k := range Keys() {
		if k.Format != "" && !slices.Contains(formats, k.Format) {
			t.Errorf("key %s declares format %q, which the schema does not list", k.Name, k.Format)
		}
	}
}

// formatCases is the shared table: per format, values each validator must
// accept or refuse. A format the schema declares without rows here fails
// TestFormats_CheckAndTheExportsAgree.
var formatCases = map[string][]struct {
	value string
	valid bool
}{
	FormatOpaqueID: {
		{"a", true}, {"A-z_09", true}, {strings.Repeat("a", 128), true},
		{strings.Repeat("a", 129), false}, {"", false},
		{"name@example.com", false},                             // an email
		{"abc\ndef", false}, {"abc\n", false}, {"\nabc", false}, // a newline, inside and at either end
		{"séance", false}, {"日本", false}, // unicode
		{" a", false}, {"a.b", false}, {"a/b", false},
	},
	// session_id (audit#32): snowplow's shape, the id's origin.
	FormatSessionID: {
		{"a", true}, {"example.session-1_x", true}, // dotted
		{"00000000-0000-4000-8000-0000000000aa", true}, // a UUID (an AccessRequest UID)
		{"0123456789abcdef", true},                     // 16 hex chars, as snowplow mints
		{"4bf92f3577b34da6a3ce929d0e0e4736", true},     // a trace id
		{strings.Repeat("a", 128), true}, {strings.Repeat("a", 129), false}, {"", false},
		{" ", false}, {"a b", false}, {"a\tb", false}, {"a\n", false}, // whitespace
		{"a;b", false}, {"a,b", false}, {"a=b", false}, // baggage's own separators
		{"séance", false}, {"日本", false}, // non-ASCII
		{"name@example.com", false},
	},
	// v0.12.0 (audit#22).
	// v0.30.0: the day of the nightly comparison.
	FormatISODay: {
		{"2026-12-23", true}, {"2026-01-01", true}, {"2026-12-31", true}, {"2024-02-29", true},
		{"2026-13-01", false}, {"2026-00-10", false}, {"2026-12-32", false}, {"2026-12-00", false},
		{"2026-1-1", false}, {"26-12-23", false}, {"2026/12/23", false}, {"2026-12-23T00:00:00Z", false},
		{"2026-12-23\n", false}, {" 2026-12-23", false}, {"", false},
	},
	// v0.19.0: the opaque key of a stored session recording.
	FormatPAMObjectKey: {
		{"sessions/2026/12/17/00000000-0000-4000-8000-0000000000bb.cast", true},
		{"sessions/2026/01/01/00000000-0000-4000-8000-0000000000bb.pfwd", true},
		{"sessions/2026/12/31/0a08bb91-090b-411f-95a0-45b6061bccc4.cast", true},
		{"sessions/2026/12/17/00000000-0000-4000-8000-0000000000bb.txt", false},  // another extension
		{"sessions/2026/12/17/00000000-0000-4000-8000-0000000000BB.cast", false}, // an uppercase UUID
		{"sessions/2026/13/17/00000000-0000-4000-8000-0000000000bb.cast", false}, // month 13
		{"sessions/2026/12/32/00000000-0000-4000-8000-0000000000bb.cast", false}, // day 32
		{"sessions/2026/02/30/00000000-0000-4000-8000-0000000000bb.cast", false}, // February 30
		{"sessions/2026/02/29/00000000-0000-4000-8000-0000000000bb.cast", false}, // not a leap year
		{"sessions/2024/02/29/00000000-0000-4000-8000-0000000000bb.cast", true},  // a leap year
		{"sessions/2100/02/29/00000000-0000-4000-8000-0000000000bb.cast", false}, // a century that is no leap year
		{"sessions/2000/02/29/00000000-0000-4000-8000-0000000000bb.pfwd", true},  // a century that is
		{"sessions/2026/04/31/00000000-0000-4000-8000-0000000000bb.cast", false}, // April has 30
		{"sessions/2026/04/30/00000000-0000-4000-8000-0000000000bb.cast", true},
		{"sessions/2026/00/10/00000000-0000-4000-8000-0000000000bb.cast", false},       // month 0
		{"sessions/2026/12/00/00000000-0000-4000-8000-0000000000bb.cast", false},       // day 0
		{"sessions/26/12/17/00000000-0000-4000-8000-0000000000bb.cast", false},         // a two-digit year
		{"sessions/2026/12/17/alice.cast", false},                                      // a name in the key
		{"sessions/2026/12/17/example-ns/example-pod.cast", false},                     // a namespace and a pod
		{"sessions/alice/2026/12/17/00000000-0000-4000-8000-0000000000bb.cast", false}, // a principal before the date
		{"/sessions/2026/12/17/00000000-0000-4000-8000-0000000000bb.cast", false},
		{"sessions/2026/12/17/00000000-0000-4000-8000-0000000000bb.cast\n", false},
		{"sessions/2026/12/17/00000000-0000-4000-8000-0000000000bb.cast/x", false},
		// v0.32.0: the prefix of a recording kept in pieces, with the trailing slash and no extension.
		{"sessions/2026/12/17/00000000-0000-4000-8000-0000000000bb/", true},
		{"sessions/2024/02/29/00000000-0000-4000-8000-0000000000bb/", true},
		{"sessions/2026/12/17/00000000-0000-4000-8000-0000000000bb", false},          // no slash, no extension
		{"sessions/2026/12/17/00000000-0000-4000-8000-0000000000bb//", false},        // two slashes
		{"sessions/2026/12/17/00000000-0000-4000-8000-0000000000bb/00000001", false}, // a piece is not a recording's name
		{"sessions/2026/02/30/00000000-0000-4000-8000-0000000000bb/", false},         // February 30
		{"sessions/2026/12/17/alice/", false},                                        // a name
		{"sessions/2026/12/17/00000000-0000-4000-8000-0000000000bb.cast/", false},    // an extension and a slash
		{"", false},
	},
	// v0.19.0: the name of a grant, a Kubernetes object name.
	FormatK8sObjectName: {
		{"example-grant", true}, {"a", true}, {"a.b-c", true}, {strings.Repeat("a", 253), true}, {strings.Repeat("a", 254), false},
		{"Example", false}, {"-a", false}, {"a-", false}, {"a b", false}, {"a_b", false}, {"", false}, {"a\n", false},
		{"eyJhbGciOiJSUzI1NiJ9.SECRETPAYLOAD.sig", false}, // a token, not a name
		{"alice@example.com", false},
	},
	// v0.19.0: free text with no control character, 1 to 1000 characters.
	FormatPrintableText: {
		{"kubectl/v1.31", true}, {"alice", true}, {"a b", true}, {"日本語", true}, {strings.Repeat("a", 1000), true}, {strings.Repeat("a", 1001), false},
		{"", false}, {"a\x00b", false}, {"a\x1bb", false}, {"a\x7fb", false}, {"a\nb", false}, {"a\tb", false},
		{"a\u0085b", false}, {"a\u009bb", false}, {"a\u2028b", false}, {"a\u2029b", false}, {"a\u202eb", false}, {"a\u2066b", false},
		{"a\u200bb", false}, {"a\u200db", false}, {"a\u2060b", false}, {"a\ufeffb", false}, {"é ü ñ", true}, {"a\u00a0b", true},
	},
	// v0.21.0 (identity-lifecycle#100): the full path of a group.
	// v0.23.0: a lowercase provider token.
	FormatProviderToken: {
		{"hubspot", true}, {"a", true}, {"salesforce-sandbox", true}, {"crm2", true}, {strings.Repeat("a", 63), true},
		{strings.Repeat("a", 64), false}, {"HubSpot", false}, {"hub spot", false}, {"", false}, {"2crm", false}, {"-crm", false},
		{"hub_spot", false}, {"hubspot\n", false}, {"hubspöt", false},
	},
	FormatGroupPath: {
		{"/org-a/dev", true}, {"/a", true}, {"/org a/dev team", true}, {"/日本語/é", true}, {"/" + strings.Repeat("a", 999), true}, {"/" + strings.Repeat("a", 1000), false},
		{"dev", false}, {"org-a/dev", false}, {"/", false}, {"", false}, {" /a", false},
		{"/a\x00b", false}, {"/a\nb", false}, {"/a\x7fb", false}, {"/a\u0085b", false}, {"/a\u200bb", false}, {"/a\u202eb", false}, {"/a\ufeffb", false},
	},
	// v0.19.0: a UUID of RFC 4122's variant, lowercase.
	FormatUUIDRFC4122: {
		{"00000000-0000-4000-8000-0000000000aa", true}, {"0a08bb91-090b-411f-95a0-45b6061bccc4", true}, {"0190f3c0-0000-7000-bfff-000000000000", true},
		{"00000000-0000-0000-0000-000000000000", false}, // the nil UUID
		{"00000000-0000-4000-0000-0000000000aa", false}, // variant 0
		{"00000000-0000-9000-8000-0000000000aa", false}, // version 9
		{"00000000-0000-4000-8000-0000000000AA", false}, {"alice", false}, {"", false}, {"00000000-0000-4000-8000-0000000000aa\n", false},
	},
	// v0.35.0: the id of the text a person agreed to, with an optional language after one slash.
	FormatConsentTextVersion: {
		{"a", true}, {"2026-12.v1", true}, {"v1.2-rc_3", true}, {"a/b", true}, {"2026-12/it", true}, {strings.Repeat("a", 64), true}, {strings.Repeat("a", 64) + "/" + strings.Repeat("b", 31), true},
		{"", false}, {strings.Repeat("a", 65), false}, {"a/" + strings.Repeat("b", 32), false}, {"a/b/c", false}, {"a/", false}, {"/b", false}, {".a", false}, {"a/b.c", false}, {"a/b_c", false},
		{"a b", false}, {"p\u00e9", false}, {"a\n", false}, {"a/b\n", false}, {"a\x00", false},
	},
	// v0.38.0: the number of a ticket, never a sentence.
	FormatReferenceNumber: {
		{"INC-1234", true}, {"a", true}, {"#42", true}, {"CHG/2026/12_7.1", true}, {strings.Repeat("a", 64), true},
		{"", false}, {strings.Repeat("a", 65), false}, {"INC 1234", false}, {"a@example.com", false}, {"p\u00e9", false}, {"a\n", false}, {"a\x00", false}, {"a:b", false},
	},
	// v0.35.0: an RFC 3339 time in UTC, written with Z.
	FormatRFC3339UTC: {
		{"2026-12-25T10:00:00Z", true}, {"2026-12-25T10:00:00.123456789Z", true}, {"1970-01-01T00:00:00Z", true},
		{"", false}, {"Z", false}, {"2026-12-25T11:00:00+01:00", false}, {"2026-12-25T10:00:00+00:00", false}, {"2026-12-25T10:00:00", false},
		{"2026-12-25", false}, {"2026-13-25T10:00:00Z", false}, {"2026-12-25T10:00:00Z\n", false}, {" 2026-12-25T10:00:00Z", false}, {"2026-12-25t10:00:00z", false},
	},
	// v0.19.0: the name of an object as one URL path segment.
	FormatK8sNameSegment: {
		{"web-0", true}, {"system:node", true}, {"a", true}, {"Web.v1", true}, {"user@example.com", true}, {strings.Repeat("a", 253), true}, {strings.Repeat("a", 254), false},
		{"", false}, {"-a", false}, {"a/b", false}, {"a b", false}, {"a?x=y", false}, {"a%2fb", false}, {"a;b", false}, {"a\n", false}, {"..", false}, {"a\x00", false},
	},
	// v0.26.0: a policy code, 1 to 63 of [a-z0-9-].
	FormatPolicyCode: {
		{"password-policy", true}, {"a", true}, {"0", true}, {"mfa-required-2", true}, {strings.Repeat("a", 63), true},
		{"", false}, {strings.Repeat("a", 64), false}, {"Password-Policy", false}, {"password_policy", false}, {"password policy", false},
		{"password.policy", false}, {"a/b", false}, {"p\u00e9", false}, {"a\n", false}, {"a\x00", false}, {" a", false}, {"a ", false},
	},
	// v0.26.0 (authn#255): one sign-in method.
	FormatAuthenticationMethod: {
		{"password", true}, {"otp", true}, {"security_key", true}, {"external_idp", true}, {"external_second_factor", true},
		{"", false}, {"Password", false}, {"passkey", false}, {"external", false}, {"password ", false}, {" otp", false}, {"otp\n", false},
		{"password,otp", false}, {"security-key", false}, {"external_idp_x", false},
	},
	// v0.19.0: an IP address.
	FormatIPAddress: {
		{"10.0.0.1", true}, {"203.0.113.7", true}, {"2001:db8::1", true}, {"::1", true}, {"::ffff:10.0.0.1", true},
		{"fe80::1%eth0", false}, {"10.0.0.1/8", false}, {"10.0.0", false}, {"256.0.0.1", false}, {"evil.example", false}, {"", false}, {" 10.0.0.1", false}, {"10.0.0.1\n", false},
	},
	// v0.24.0: one bare address in its canonical form.
	FormatCanonicalIPAddress: {
		{"10.0.0.1", true}, {"203.0.113.7", true}, {"0.0.0.0", true}, {"2001:db8::1", true}, {"::1", true}, {"::", true}, {"fe80::1", true},
		{"::ffff:10.0.0.1", false}, {"::ffff:a00:1", false}, {"2001:DB8::1", false}, {"2001:0db8::1", false}, {"2001:db8:0:0:0:0:0:1", false},
		{"::1.2.3.4", false}, {"fe80::1%eth0", false}, {"10.0.0.1/8", false}, {"10.0.0.1:443", false}, {"[::1]", false}, {"[::1]:443", false},
		{"10.0.0", false}, {"010.0.0.1", false}, {"10.0.0.01", false}, {"256.0.0.1", false}, {"evil.example", false}, {"", false},
		{" 10.0.0.1", false}, {"10.0.0.1 ", false}, {"10.0.0.1\n", false}, {"10.0.0.1,10.0.0.2", false}, {"10.0.0.1 10.0.0.2", false},
	},
	// v0.27.0: one canonical address, or a network in canonical form with no host bits set.
	FormatIPAddressOrNetwork: {
		{"10.0.0.1", true}, {"203.0.113.7", true}, {"2001:db8::1", true}, {"::", true},
		{"203.0.113.0/24", true}, {"2001:db8:1::/48", true}, {"10.0.0.0/8", true}, {"0.0.0.0/0", true}, {"::/0", true}, {"203.0.113.7/32", true}, {"2001:db8::1/128", true},
		{"203.0.113.7/24", false}, {"203.0.113.0/024", false}, {"203.0.113.0/33", false}, {"2001:db8::/129", false}, {"203.0.113.0/", false}, {"/24", false},
		{"203.0.113.0/-1", false}, {"203.0.113.0/24/24", false}, {"::ffff:10.0.0.0/104", false}, {"::ffff:10.0.0.1", false}, {"2001:DB8::/32", false},
		{"fe80::%eth0/64", false}, {"fe80::1%eth0", false}, {"010.0.0.0/8", false}, {"10.0.0.0/8 ", false}, {" 10.0.0.0/8", false}, {"10.0.0.0/8\n", false},
		{"10.0.0.0/8,10.0.1.0/24", false}, {"evil.example", false}, {"", false},
	},
	// v0.27.0: the identity_provider writer's formats.
	FormatUpperToken: {
		{"LOGIN_ERROR", true}, {"A", true}, {"USER", true}, {"L" + strings.Repeat("A", 63), true},
		{"", false}, {"login_error", false}, {"1A", false}, {"A-B", false}, {"A B", false}, {"_A", false}, {"L" + strings.Repeat("A", 64), false}, {"A\n", false},
	},
	FormatErrorCode: {
		{"invalid_user_credentials", true}, {"a", true}, {"user_not_found", true}, {"e" + strings.Repeat("a", 63), true},
		{"", false}, {"USER_NOT_FOUND", false}, {"1a", false}, {"a b", false}, {"a-b", false}, {"_a", false}, {"e" + strings.Repeat("a", 64), false}, {"a\n", false},
	},
	FormatRealmName: {
		{"master", true}, {"Example Realm", true}, {"example-realm", true}, {"日本語", true}, {strings.Repeat("r", 128), true},
		{"", false}, {strings.Repeat("r", 129), false}, {"a?b", false}, {"a\nb", false}, {"a\rb", false}, {"a\x00b", false}, {"a\u202eb", false},
	},
	// v0.33.0: one recipient and one permission of a right.
	FormatAccessRecipient: {
		{"User/example-person", true}, {"Group/example-team", true}, {"User/a@example.org: x/#y", true}, {"ServiceAccount/example-ns/example-sa", true},
		{"User/" + strings.Repeat("a", 1000), true},
		{"", false}, {"User", false}, {"User/", false}, {"Role/example", false}, {"ServiceAccount/example-ns", false}, {"ServiceAccount/Bad_NS/x", false},
		{"/User/x", false}, {" User/x", false}, {"User/a\nb", false}, {"User/" + strings.Repeat("a", 1001), false},
	},
	FormatAccessPermission: {
		{"get /pods", true}, {"list apps/deployments", true}, {"* */*", true}, {"get */pods", true}, {"get apps/deployments/status", true},
		{"get url:/healthz", true}, {"get /secrets (2 named)", true},
		{"", false}, {"get", false}, {"get pods", false}, {"Get /pods", false}, {"get /Pods", false}, {"get apps/deployments/status/x", false},
		{"get url:", false}, {"get /secrets (0 named)", false}, {"get /secrets (02 named)", false}, {"get url:/x (1 named)", false}, {" get /pods", false},
		{"get Apps/x", false},
	},
	FormatResourcePath: {
		{"users/0a08bb91", true}, {"roles/Team Lead (EU)", true}, {"roles/a%2Fb", true}, {"a", true}, {strings.Repeat("a", 1024), true},
		{"", false}, {strings.Repeat("a", 1025), false}, {"users?x=1", false}, {"users#x", false}, {"users\n/x", false}, {"users\r/x", false}, {"a\x00b", false}, {"a\u2028b", false},
	},
	FormatFieldName: {
		{"email", true}, {"firstName", true}, {"attr.foo-bar", true}, {"a_b", true}, {strings.Repeat("a", 128), true},
		{"", false}, {strings.Repeat("a", 129), false}, {"a=b", false}, {"a:b", false}, {"a@example.com", false}, {"first name", false}, {"a\n", false}, {"a\x00", false},
	},
	FormatRequiredAction: {
		{"UPDATE_PASSWORD", true}, {"webauthn-register", true}, {"a.b", true}, {"A", true}, {"A" + strings.Repeat("a", 63), true},
		{"", false}, {"1A", false}, {"A:B", false}, {"A B", false}, {"_A", false}, {"A" + strings.Repeat("a", 64), false}, {"A\n", false},
	},
	// v0.19.0: a container name.
	FormatDNSLabel: {
		{"app", true}, {"sidecar-1", true}, {"a", true}, {strings.Repeat("a", 63), true},
		{strings.Repeat("a", 64), false}, {"App", false}, {"a_b", false}, {"-a", false}, {"a-", false}, {"a.b", false}, {"", false}, {"a\n", false}, {"alice@example.com", false},
	},
	FormatK8sNamespace: {
		{"example-ns", true}, {"a", true}, {strings.Repeat("a", 63), true},
		{strings.Repeat("a", 64), false}, {"Example", false}, {"-ns", false}, {"ns-", false}, {"a.b", false}, {"", false}, {"ns\n", false},
	},
	FormatEndpointRefName: {
		{"example-endpoint", true}, {"example.endpoint-1", true}, {"a", true}, {strings.Repeat("a", 253), true},
		{strings.Repeat("a", 254), false}, {"", false}, {"Example", false}, {"-example", false}, {"example-", false}, {"a_b", false},
		{"example-user-clientconfig", false}, {"example-user-clientconfig-stepup", false}, // per-user credential Secrets
		{"clientconfig", true}, {"example-clientconfigs", true}, // not the per-user suffix
		{"example\n", false},
	},
	FormatURLPath: {
		{"/", true}, {"/debug/shadow-parity", true}, {"/" + strings.Repeat("a", 1000), true},
		{"/" + strings.Repeat("a", 1001), false}, {"", false}, {"debug", false}, {"/a?b=c", false}, {"/a#b", false}, {"/a b", false}, {"/a\n", false},
	},
	FormatUUID: {
		{"00000000-0000-4000-8000-0000000000aa", true},
		{"00000000-0000-4000-8000-0000000000AA", false}, {"000000000000400080000000000000aa", false},
		{"00000000-0000-4000-8000-0000000000aa\n", false}, {"00000000-0000-4000-8000-0000000000a", false}, {"", false},
	},
	FormatSHA256Hex: {
		{strings.Repeat("a", 64), true}, {strings.Repeat("0", 64), true},
		{strings.Repeat("a", 63), false}, {strings.Repeat("a", 65), false}, {strings.Repeat("A", 64), false},
		{strings.Repeat("a", 64) + "\n", false}, {"", false},
	},
	FormatContentHash: {
		{"c1:" + strings.Repeat("a", 64), true},
		{"c2:" + strings.Repeat("a", 64), false}, {"c1:" + strings.Repeat("a", 63), false},
		{strings.Repeat("a", 64), false}, {"c1:" + strings.Repeat("a", 64) + "\n", false}, {"", false},
	},
	FormatRFC3339: {
		{"2026-11-11T10:00:00Z", true}, {"2026-11-11T10:00:00.123Z", true}, {"2026-11-11T10:00:00+01:00", true},
		{"2026-11-11", false}, {"2026-11-11T10:00:00", false}, {"2026-11-11T10:00:00Z\n", false}, {"", false},
	},
	FormatMarkerList: {
		{"actor", true}, {"actor,verb", true},
		{"actor,actor", false}, {"not-a-marker", false}, {"actor,", false}, {"", false},
	},
	FormatDelegationLink: {
		{"agent:example-agent", true}, {":example-subject", true},
		{"agent:", false}, {"bogus:example-subject", false}, {"example-subject", false}, {"", false},
		{"public:example-subject", false}, // v0.15.0: no credential carries the public class
	},
	// v0.15.0 (audit#37): authn's storage.EncodeClaim, byte for byte.
	FormatIdentityClaim: {
		{`["basic","example-system","example-user"]`, true},
		{`["serviceaccount","example-system","example-mapping"]`, true},
		{`["oidc","https://idp.example.com/a\u0026b","sub"]`, true},
		{`["oidc","https://idp.example.com/a&b","sub"]`, false},
		{`["oidc", "iss", "sub"]`, false}, {`["oidc","iss"]`, false}, {`["self","iss","sub"]`, false},
		{`["oidc","iss",""]`, false}, {`oidc`, false}, {"", false},
	},
	// v0.15.0 (authn#155): a DNS-1123 subdomain or an https URI.
	FormatTokenAudience: {
		{"agentiko", true}, {"agentiko.example.com", true}, {"https://agentiko.example.com/mcp", true},
		{strings.Repeat("a", 253), true}, {strings.Repeat("a", 254), false},
		{"Agentiko", false}, {"https://agentiko.example.com/?a=b", false}, {"https://u@agentiko.example.com", false},
		{"https://agentiko.example.com/#f", false}, {"http://agentiko.example.com", false}, {"agentiko\n", false}, {"", false},
		// The ruling on #40's review: the URI form's edges.
		{"https://agentiko.example.com/a2a", true}, {"https://h/", true}, {"https://h:65535", true},
		{"https://x.example.com/alice@example.com", false}, {"https://x.example.com/john%20doe", false},
		{"https://x.example.com/;user=alice", false}, {"https://h:0", false}, {"https://h:080", false},
		{"https://h//x", false}, {"https://h/./x", false}, {"https://" + strings.Repeat("a", 64) + ".example.com", false},
		{"https://h/" + strings.Repeat("a", 2048), false},
	},
}

// Check and the exported validators agree on every row of the table, for
// every key that declares the format, on a writer that may write the key:
// Check reports the key as bad-format (or empty) exactly when ValidFormat,
// the format's Valid* function and ValidValue refuse the value.
func TestFormats_CheckAndTheExportsAgree(t *testing.T) {
	keysOf := map[string][]KeySpec{}
	for _, k := range Keys() {
		if k.Format != "" {
			keysOf[k.Format] = append(keysOf[k.Format], k)
		}
	}
	// A format a writer applies to a key beside the key's own (v0.19.0), by
	// writer; keys without a format of their own are checked against it here.
	writerFormat := map[string][]struct {
		k KeySpec
		w Writer
	}{}
	for _, k := range Keys() {
		for _, w := range Writers() {
			if f := k.Writers[w].Format; f != "" {
				writerFormat[f] = append(writerFormat[f], struct {
					k KeySpec
					w Writer
				}{k, w})
			}
		}
	}
	for _, f := range Formats() {
		rows := formatCases[f]
		if len(rows) == 0 {
			t.Errorf("format %s has no rows in formatCases", f)
			continue
		}
		valid, invalid := 0, 0
		for _, row := range rows {
			if row.valid {
				valid++
			} else {
				invalid++
			}
			if got := ValidFormat(f, row.value); got != row.valid {
				t.Errorf("ValidFormat(%s, %q) = %v, want %v", f, row.value, got, row.valid)
			}
			if got := formatValidators[f](row.value); got != row.valid {
				t.Errorf("Valid* for %s(%q) = %v, want %v", f, row.value, got, row.valid)
			}
			for _, k := range keysOf[f] {
				err := ValidValue(k.Name, row.value)
				var fe *FormatError
				if (err == nil) != row.valid || (err != nil && (!errors.As(err, &fe) || fe.Key != k.Name || fe.Format != f)) {
					t.Errorf("ValidValue(%s, %q) = %v; want valid %v", k.Name, row.value, err, row.valid)
				}
				// The error is exactly the key and the format: it carries no value.
				if err != nil && err.Error() != "audit: the value of "+k.Name+" is not of format "+f {
					t.Errorf("ValidValue's error is %q: it must name only the key and the format", err)
				}
				w, ok := writerOf(k)
				if !ok {
					t.Fatalf("no writer may write %s", k.Name)
				}
				v := attribute.StringValue(row.value)
				if k.Type == TypeStringSlice {
					v = attribute.StringSliceValue([]string{row.value})
				}
				reported := slices.ContainsFunc(Check(w, []attribute.KeyValue{{Key: attribute.Key(k.Name), Value: v}}), func(x Violation) bool {
					return x.Key == k.Name && (x.Reason == ReasonBadFormat || x.Reason == ReasonEmpty)
				})
				if reported == row.valid {
					t.Errorf("Check(%s) on %s = %q: reports it %v, but the validators say valid %v", w, k.Name, row.value, reported, row.valid)
				}
			}
		}
		if valid == 0 || invalid == 0 {
			t.Errorf("format %s: %d valid and %d invalid rows; the table needs both", f, valid, invalid)
		}
		for _, kw := range writerFormat[f] {
			if kw.k.Format != "" {
				continue // beside the key's own format: TestPAM_FreeTextIsBoundedAndHasNoControlCharacter
			}
			for _, row := range rows {
				val := attribute.String(kw.k.Name, row.value)
				if kw.k.Type == TypeStringSlice {
					val = attribute.StringSlice(kw.k.Name, []string{row.value})
				}
				reported := slices.ContainsFunc(Check(kw.w, []attribute.KeyValue{val}), func(x Violation) bool {
					return x.Key == kw.k.Name && (x.Reason == ReasonBadFormat || x.Reason == ReasonEmpty)
				})
				if reported == row.valid {
					t.Errorf("Check(%s) on %s = %q: reports it %v, but the validators say valid %v", kw.w, kw.k.Name, row.value, reported, row.valid)
				}
			}
		}
		// ip_address_or_network (v0.27.0) is attached to no writer on purpose: it is
		// exported for a reader that checks an entry of krateo.request.source_ips.
		if len(keysOf[f]) == 0 && len(writerFormat[f]) == 0 && f != FormatIPAddressOrNetwork {
			t.Errorf("format %s: no key declares it, so Check never applies it", f)
		}
	}
}

// A string-list key's format applies to every element: a list whose first
// element is valid and a later one isn't is reported, and a list of valid
// elements isn't.
func TestFormats_EveryElementOfAListIsChecked(t *testing.T) {
	for _, k := range Keys() {
		if k.Format == "" || k.Type != TypeStringSlice {
			continue
		}
		var good, bad string
		for _, row := range formatCases[k.Format] {
			if row.valid && good == "" {
				good = row.value
			}
			if !row.valid && row.value != "" && bad == "" {
				bad = row.value
			}
		}
		w, _ := writerOf(k)
		for _, tc := range []struct {
			list []string
			want bool
		}{{[]string{good, good}, false}, {[]string{good, bad}, true}, {[]string{bad, good}, true}} {
			got := slices.Contains(Check(w, []attribute.KeyValue{attribute.StringSlice(k.Name, tc.list)}), Violation{Key: k.Name, Reason: ReasonBadFormat})
			if got != tc.want {
				t.Errorf("%s = %q: bad-format %v, want %v", k.Name, tc.list, got, tc.want)
			}
		}
	}
}

// Tightening session.id (any value, then session_id in v0.11.0) breaks no
// record an earlier release wrote: every session.id in every compatibility
// fixture (testdata/<version>/*.json, written by that version's own Emit) is
// of format session_id. The replays (cmd/auditschema, Test*RecordsStayValid)
// show the same through Check.
func TestFormats_EveryFixtureSessionIDFits(t *testing.T) {
	files, err := filepath.Glob("testdata/*/*.json")
	if err != nil || len(files) == 0 {
		t.Fatalf("fixtures: %v, %v", files, err)
	}
	type attr struct {
		Key   string `json:"key"`
		Value struct {
			StringValue *string `json:"stringValue"`
		} `json:"value"`
	}
	type doc struct {
		ResourceLogs []struct {
			ScopeLogs []struct {
				LogRecords []struct {
					Attributes []attr `json:"attributes"`
				} `json:"logRecords"`
			} `json:"scopeLogs"`
		} `json:"resourceLogs"`
	}
	ids, versions := 0, map[string]bool{}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var d doc
		if err := json.Unmarshal(raw, &d); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		for _, rl := range d.ResourceLogs {
			for _, sl := range rl.ScopeLogs {
				for _, lr := range sl.LogRecords {
					for _, a := range lr.Attributes {
						if a.Key != KeySessionID {
							continue
						}
						ids++
						versions[filepath.Base(filepath.Dir(f))] = true
						if a.Value.StringValue == nil || !ValidSessionID(*a.Value.StringValue) {
							t.Errorf("%s: a session.id that is not of format session_id", f)
						}
					}
				}
			}
		}
	}
	for _, v := range []string{"v0.4.0", "v0.5.0", "v0.8.0", "v0.9.1", "v0.10.0"} {
		if !versions[v] {
			t.Errorf("no session.id read from the %s fixture: the check would not cover it", v)
		}
	}
	t.Logf("%d session.id values across %d fixture versions, all of format session_id", ids, len(versions))
}

// writerOf is a writer class that may write k.
func writerOf(k KeySpec) (Writer, bool) {
	for _, w := range Writers() {
		if k.Writers[w].Level > LevelNotEstablished {
			return w, true
		}
	}
	return "", false
}

// ValidValue on a key with no format accepts any value, and an unknown key
// is ErrUnknownKey.
func TestValidValue(t *testing.T) {
	if err := ValidValue(KeyAction, "anything at all\n"); err != nil {
		t.Errorf("a key with no format: %v", err)
	}
	err := ValidValue("no.such.key", "x")
	if !errors.Is(err, ErrUnknownKey) || !strings.Contains(err.Error(), "no.such.key") {
		t.Errorf("an unknown key: %v", err)
	}
	if err := ValidValue(KeyClientAgentSessionID, "name@example.com"); err == nil || strings.Contains(err.Error(), "name@example.com") {
		t.Errorf("an email as an agent session id: %v", err)
	}
	if !ValidOpaqueID("example-session") || ValidOpaqueID("name@example.com") {
		t.Error("ValidOpaqueID")
	}
	// session.id declares session_id (v0.11.0): ValidValue and Check refuse a
	// baggage separator in it, and accept a dotted id.
	if err := ValidValue(KeySessionID, "a;b"); err == nil {
		t.Error("session.id accepts a baggage separator")
	}
	if err := ValidValue(KeySessionID, "example.session"); err != nil {
		t.Errorf("session.id refuses a dotted id: %v", err)
	}
	if k, _ := LookupKey(KeySessionID); k.Format != FormatSessionID {
		t.Errorf("session.id declares format %q, want %s", k.Format, FormatSessionID)
	}
}

// No second copy of a format's pattern exists in the module: each lives in
// schema/v1.yaml and in the regexp schema_gen.go compiles from it, and
// nowhere else, so Check and the validators cannot drift apart.
func TestFormats_NoSecondCopyOfAPattern(t *testing.T) {
	var patterns []string
	for _, f := range Formats() {
		if re, ok := formatPatterns[f]; ok {
			patterns = append(patterns, re.String())
		}
	}
	if len(patterns) == 0 {
		t.Fatal("no format has a pattern: the check would test nothing")
	}
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == "testdata" || d.Name() == ".git") {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || path == "schema_gen.go" {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, p := range patterns {
			if strings.Contains(string(raw), p) {
				t.Errorf("%s holds a copy of the format pattern %s: use the generated validator", path, p)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
