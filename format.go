package audit

import (
	"encoding/json"
	"errors"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// resourcePathChars is the character rule of format resource_path: not a
// control or format character (as printable_text), and not ? or #.
var resourcePathChars = regexp.MustCompile(`^[^\x00-\x1f\x7f-\x9f\x{200b}-\x{200f}\x{2028}-\x{202e}\x{2060}-\x{2064}\x{2066}-\x{2069}\x{feff}?#]+$`)

// ValidFormat reports whether value is of format, as Check enforces it: one
// of the formats schema/v1.yaml declares (the Format* constants). It is false
// for a format the schema does not declare. For a string-list key's format
// (delegation_link), value is one element.
//
// A writer that takes a key's value from an untrusted source (an inbound
// header, baggage) validates it with this, or with the format's Valid*
// function or ValidValue, before writing it, so it never writes what Check
// would refuse.
func ValidFormat(format, value string) bool {
	rule, ok := formatRule(format)
	return ok && rule(value)
}

// formatRule is format's rule: its schema pattern, or the rule below for a
// format no regular expression states. ok is false for a format the schema
// does not declare, and for a declared format with no rule (a test keeps that
// set empty).
func formatRule(format string) (rule func(string) bool, ok bool) {
	if !slices.Contains(schemaFormats, format) {
		return nil, false
	}
	if re, ok := formatPatterns[format]; ok {
		return re.MatchString, true
	}
	switch format {
	case FormatDelegationLink:
		return func(v string) bool {
			c, sub, ok := strings.Cut(v, ":")
			return ok && sub != "" && (c == "" || Class(c).Known())
		}, true
	case FormatMarkerList:
		return func(v string) bool {
			seen := map[string]bool{}
			for _, m := range strings.Split(v, ",") {
				if seen[m] || !slices.Contains(schemaMarkers, m) {
					return false
				}
				seen[m] = true
			}
			return true
		}, true
	case FormatContentHash:
		// Only the forms this library defines: a form it does not know has no
		// rule to check a stored hash with.
		return func(v string) bool {
			form, sum, ok := strings.Cut(v, ":")
			return ok && form == ContentFormC1 && ValidSHA256Hex(sum)
		}, true
	case FormatEndpointRefName:
		return validEndpointRefName, true
	case FormatRFC3339:
		return func(v string) bool {
			_, err := time.Parse(time.RFC3339, v)
			return err == nil
		}, true
	case FormatRFC3339UTC:
		return ValidConsentTime, true
	case FormatGroupPath:
		return validGroupPath, true
	case FormatIdentityClaim:
		return validIdentityClaim, true
	case FormatIPAddress:
		return func(v string) bool {
			a, err := netip.ParseAddr(v)
			return err == nil && a.Zone() == ""
		}, true
	case FormatCanonicalIPAddress:
		return func(v string) bool {
			a, err := netip.ParseAddr(v)
			return err == nil && a.Zone() == "" && !a.Is4In6() && a.String() == v
		}, true
	case FormatIPAddressOrNetwork:
		return func(v string) bool {
			if strings.Contains(v, "/") {
				p, err := netip.ParsePrefix(v)
				return err == nil && p.Addr().Zone() == "" && !p.Addr().Is4In6() && p == p.Masked() && p.String() == v
			}
			a, err := netip.ParseAddr(v)
			return err == nil && a.Zone() == "" && !a.Is4In6() && a.String() == v
		}, true
	case FormatResourcePath:
		// At most 1024 characters, which a pattern cannot count (RE2 repeats
		// at most 1000).
		return func(v string) bool {
			return utf8.RuneCountInString(v) <= 1024 && resourcePathChars.MatchString(v)
		}, true
	case FormatTokenAudience:
		return func(v string) bool { return validDNSSubdomain(v) || validHTTPSAudience(v) }, true
	case FormatAccessRecipient:
		return validAccessRecipient, true
	case FormatAccessPermission:
		return validAccessPermission, true
	}
	return nil, false
}

// signInStrategies are authn's sign-in strategies, the first element of an
// identity claim (authn's storage.Strategy values a login, the ServiceAccount
// login or OIDC step-up verifies; not self or unknown, which no sign-in
// verifies).
var signInStrategies = []string{"basic", "ldap", "oauth", "oidc", "serviceaccount"}

// validIdentityClaim is format identity_claim: a JSON array of three
// strings, strategy, issuer and subject, exactly as authn's
// storage.EncodeClaim renders it (json.Marshal of a []string), the strategy
// a sign-in strategy and the subject not empty. Re-encoding the decoded
// array must give back v byte for byte, so the value is the one string an
// administrator writes to authn.krateo.io/claim.
func validIdentityClaim(v string) bool {
	var parts []string
	if err := json.Unmarshal([]byte(v), &parts); err != nil || len(parts) != 3 {
		return false
	}
	if !slices.Contains(signInStrategies, parts[0]) || parts[2] == "" {
		return false
	}
	canonical, err := json.Marshal(parts)
	return err == nil && string(canonical) == v
}

// maxHTTPSAudience bounds the URI form of format token_audience.
const maxHTTPSAudience = 2048

// validHTTPSAudience is the URI form of format token_audience (the ruling on
// audit#40): at most 2048 characters, `https://`, a host that is a strict
// DNS-1123 subdomain (validDNSHost), an optional port (validPort), and an
// optional path (validAudiencePath). Nothing else: no userinfo, query,
// fragment or percent-encoding can be spelled, since none of `@ ? # %` is
// allowed anywhere.
func validHTTPSAudience(v string) bool {
	const scheme = "https://"
	if len(v) > maxHTTPSAudience || !strings.HasPrefix(v, scheme) {
		return false
	}
	rest := v[len(scheme):]
	authority, path := rest, ""
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		authority, path = rest[:i], rest[i:]
	}
	host, port, hasPort := strings.Cut(authority, ":")
	if hasPort && !validPort(port) {
		return false
	}
	return validDNSHost(host) && validAudiencePath(path)
}

// validDNSHost is a strict DNS-1123 subdomain: a DNS-1123 subdomain whose
// labels are each at most 63 characters.
func validDNSHost(h string) bool {
	if !validDNSSubdomain(h) {
		return false
	}
	for _, label := range strings.Split(h, ".") {
		if len(label) > 63 {
			return false
		}
	}
	return true
}

// validPort is a decimal port from 1 to 65535 with no leading zero.
func validPort(p string) bool {
	if p == "" || len(p) > 5 || p[0] == '0' {
		return false
	}
	n := 0
	for i := 0; i < len(p); i++ {
		if p[i] < '0' || p[i] > '9' {
			return false
		}
		n = n*10 + int(p[i]-'0')
	}
	return n <= 65535
}

// validAudiencePath is the path of the URI form: empty, or `/`-separated
// segments of the unreserved characters [A-Za-z0-9._~-], none empty except a
// single trailing one (a trailing `/`), and none `.` or `..`.
func validAudiencePath(p string) bool {
	if p == "" {
		return true
	}
	if p[0] != '/' {
		return false
	}
	segments := strings.Split(p[1:], "/")
	for i, s := range segments {
		if s == "" {
			if i == len(segments)-1 {
				continue // a single trailing slash
			}
			return false
		}
		if s == "." || s == ".." {
			return false
		}
		for j := 0; j < len(s); j++ {
			c := s[j]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '~' || c == '-') {
				return false
			}
		}
	}
	return true
}

// perUserSecretSuffixes end the names of the per-user credential Secrets
// (plumbing endpoints.SecretName and its step-up form): such a name embeds a
// username, so no endpoint_ref.name is one.
var perUserSecretSuffixes = []string{"-clientconfig", "-clientconfig-stepup"}

// validEndpointRefName is format endpoint_ref_name: 1 to 253 of [a-z0-9.-],
// starting and ending with a letter or digit, and never a per-user
// clientconfig Secret's name.
func validEndpointRefName(v string) bool {
	if len(v) == 0 || len(v) > 253 {
		return false
	}
	alnum := func(c byte) bool { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') }
	for i := 0; i < len(v); i++ {
		if c := v[i]; !alnum(c) && c != '-' && c != '.' {
			return false
		}
	}
	if !alnum(v[0]) || !alnum(v[len(v)-1]) {
		return false
	}
	for _, sfx := range perUserSecretSuffixes {
		if strings.HasSuffix(v, sfx) {
			return false
		}
	}
	return true
}

// ErrUnknownKey is the error ValidValue returns for a key the schema does not
// declare.
var ErrUnknownKey = errors.New("audit: the key is not in the schema")

// FormatError is ValidValue's error for a value that is not of its key's
// format. It names the key and the format, never the value: audit values can
// carry identity.
type FormatError struct {
	Key, Format string
}

func (e *FormatError) Error() string {
	return "audit: the value of " + e.Key + " is not of format " + e.Format
}

// ValidValue applies key's declared format to value, as Check does: nil when
// the value is of the key's format or the key declares none, a *FormatError
// when it is not, and an error wrapping ErrUnknownKey for a key the schema
// does not declare. It checks the format only, not the key's type, enum or
// emptiness. For a string-list key (krateo.audit.delegation), value is one
// element.
func ValidValue(key, value string) error {
	i, ok := schemaIndex[key]
	if !ok {
		return &unknownKeyError{key: key}
	}
	spec := &schemaKeys[i]
	if spec.Format == "" || ValidFormat(spec.Format, value) {
		return nil
	}
	return &FormatError{Key: key, Format: spec.Format}
}

type unknownKeyError struct{ key string }

func (e *unknownKeyError) Error() string { return ErrUnknownKey.Error() + ": " + e.key }
func (e *unknownKeyError) Unwrap() error { return ErrUnknownKey }

// Formats returns every value format the schema declares, in schema order.
func Formats() []string { return slices.Clone(schemaFormats) }

// validGroupPath is the rule of format group_path: valid UTF-8 of at most
// 1000 characters, a leading "/" and one or more non-empty segments (no
// trailing "/", no "//"), and no control (Cc), format (Cf) or line and
// paragraph separator (Zl, Zp) character.
func validGroupPath(v string) bool {
	if !utf8.ValidString(v) || len(v) < 2 || v[0] != '/' || v[len(v)-1] == '/' ||
		strings.Contains(v, "//") || utf8.RuneCountInString(v) > 1000 {
		return false
	}
	for _, r := range v {
		if unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp) {
			return false
		}
	}
	return true
}

// NormalizeClientAddress is the form Emit writes krateo.request.client_address
// in (v0.24.0): s, which must be exactly one bare IPv4 or IPv6 address (no
// port, no zone, no brackets, no spaces, no leading zeros), as an IPv4-mapped
// IPv6 address's plain IPv4 form or an IPv6 address's canonical short form
// (netip.Addr.String). ok is false for anything else, including the empty
// string; the result is then empty.
func NormalizeClientAddress(s string) (norm string, ok bool) {
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return "", false
	}
	return a.Unmap().String(), true
}
