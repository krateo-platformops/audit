package audit

import (
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// kubePath is what the Kubernetes API server derives from a request's URL path
// (and nothing from its query or method): the namespace, resource, name and
// subresource of the object it addresses.
//
// It follows RequestInfoFactory.NewRequestInfo in
// staging/src/k8s.io/apiserver/pkg/endpoints/request/requestinfo.go of
// kubernetes/kubernetes at tag v1.31.0 (cases from requestinfo_test.go of the
// same tag are in requestinfo_test.go here), with these differences, each
// stated by the owner of the rule:
//   - the API prefix is the first `api` or `apis` segment, so a path prefix
//     (a gateway's, a cluster's) is tolerated;
//   - the path must be canonical (CanonicalPath) or it is not read at all: an
//     empty segment, a `.` or `..` segment and a percent-encoded `/` or `.`
//     make no claim, where the apiserver would collapse or resolve them (a
//     proxy that forwards such a path is refused by the record's own rule,
//     condition pam_path_contradicts_record); a canonical path is
//     percent-decoded once and one trailing slash trimmed, so `.../p/exec/`
//     is exec;
//   - a path that is not a resource path (too few segments, `watch` or
//     `proxy` with nothing after it) makes no claim: ok is false.
//
// It is written as a short sequence of regular expressions, the same ones the
// live SQL runs (docs/schema.md, condition pam_path_contradicts_record), so the
// Go and the SQL cannot mean different things.
type kubePath struct {
	Namespace, Resource, Name, Subresource string
	// Verb is the verb the path itself carries, `watch` or `proxy` (the
	// deprecated `/watch/` and `/proxy/` forms); empty otherwise. A name a
	// list or watch gets from a field selector is not in the path, and the
	// deprecated forms do not parse selectors.
	Verb string
}

// Regular expressions of the derivation, in order, over a normalised path
// (kubePathNormal): `/` and the path's segments joined by single slashes.
const (
	// kubeRestRE captures what follows the first `api/<version>` or
	// `apis/<group>/<version>`, which must be followed by at least one more
	// segment.
	kubeRestRE = `^(?:.*?/)?(?:api/[^/]+|apis/[^/]+/[^/]+)/(.+)$`
	// kubeVerbOnlyRE is `watch` or `proxy` with nothing after it: an error in
	// the apiserver, no claim here.
	kubeVerbOnlyRE = `^(?:watch|proxy)$`
	kubeVerbRE     = `^(watch|proxy)/`
	kubeProxyRE    = `^proxy/`
)

// kubeCase is one shape of what follows the optional verb; the first that
// matches decides. Template is namespace/resource/name/subresource, groups as
// \1..\4 (an unmatched group is empty).
var kubeCases = []struct{ Re, Template string }{
	// `namespaces/<ns>/status` and `/finalize` are subresources of the
	// namespace, not a resource of their own (namespaceSubresources).
	{`^namespaces/([^/]+)/(status|finalize)(?:/.*)?$`, `\1/namespaces/\1/\2`},
	// `namespaces/<ns>/<resource>[/<name>[/<subresource>]]`, then a tail
	// nobody interprets.
	{`^namespaces/([^/]+)/([^/]+)(?:/([^/]+)(?:/([^/]+))?)?(?:/.*)?$`, `\1/\2/\3/\4`},
	{`^namespaces/([^/]+)$`, `\1/namespaces/\1/`},
	{`^namespaces$`, `/namespaces//`},
	// `<resource>[/<name>[/<subresource>]]`, cluster-scoped or all namespaces.
	{`^([^/]+)(?:/([^/]+)(?:/([^/]+))?)?(?:/.*)?$`, `/\1/\2/\3`},
}

// kubeSubresourceOfProxyRE removes the last field of a derived tuple: with the
// deprecated `proxy` verb, whatever follows the name is a tail, not a
// subresource (specialVerbsNoSubresources).
const kubeSubresourceOfProxyRE = `[^/]*$`

var (
	kubeRestRegexp    = regexp.MustCompile(kubeRestRE)
	kubeVerbOnlyRegex = regexp.MustCompile(kubeVerbOnlyRE)
	kubeVerbRegexp    = regexp.MustCompile(kubeVerbRE)
	kubeCaseRegexps   = func() []*regexp.Regexp {
		out := make([]*regexp.Regexp, len(kubeCases))
		for i, c := range kubeCases {
			out[i] = regexp.MustCompile(c.Re)
		}
		return out
	}()
)

// kubePathNormal is the path as the derivation reads it, a canonical path
// percent-decoded once (a path that does not decode is read as it is), its
// leading and trailing slash trimmed, one leading slash put back. A canonical
// path has no empty segment, so there is nothing to collapse.
func kubePathNormal(p string) string {
	if u, err := url.PathUnescape(p); err == nil {
		p = u
	}
	return "/" + strings.TrimSuffix(strings.TrimPrefix(p, "/"), "/")
}

// nonCanonicalPathExpressions are the RE2 expressions that define what a
// canonical path is not; a path matching any of them is not canonical. This
// list is the one definition: CanonicalPath, the path reader and the live SQL
// all apply it (RE2 is what ClickHouse's match uses).
var nonCanonicalPathExpressions = []string{
	// An empty segment: `//` anywhere, a doubled leading or trailing slash
	// included. One leading or one trailing slash is canonical.
	`//`,
	// A `.` or `..` segment.
	`(^|/)\.\.?(/|$)`,
	// A percent-encoded `/` or `.`, in either case of the hex digit.
	`(?i)%2[ef]`,
}

var nonCanonicalPathRegexps = func() []*regexp.Regexp {
	out := make([]*regexp.Regexp, len(nonCanonicalPathExpressions))
	for i, e := range nonCanonicalPathExpressions {
		out[i] = regexp.MustCompile(e)
	}
	return out
}()

// NonCanonicalPathExpressions returns the RE2 expressions that define a path
// that is not canonical (v0.20.0): a path is canonical when it matches none.
// They are what CanonicalPath applies, for the live SQL to apply the same.
func NonCanonicalPathExpressions() []string { return slices.Clone(nonCanonicalPathExpressions) }

// CanonicalPath reports whether a request path is in canonical form
// (v0.20.0): the form in which every reader, the Kubernetes API server's and
// a proxy's alike, takes it to name one thing. It is not canonical when it has
//   - an empty segment (`//`, also doubled at the start or the end);
//   - a `.` or a `..` segment;
//   - a percent-encoded `/` or `.` (`%2f`, `%2e`, either case).
//
// One leading slash and one trailing slash are canonical: the reader gives
// `.../p/exec/` the same meaning as `.../p/exec`. A path that does not start
// with a slash, an invalid percent-escape and other percent-encoded characters
// are canonical too: the reader treats them as they stand. The path reader
// (parseKubePath) derives nothing from a path that is not canonical, so a path
// it derives from is canonical by definition. The empty path is canonical.
func CanonicalPath(path string) bool {
	for _, re := range nonCanonicalPathRegexps {
		if re.MatchString(path) {
			return false
		}
	}
	return true
}

// parseKubePath derives what the apiserver would from path; ok is false when
// the path is not a Kubernetes API resource path and so claims nothing.
func parseKubePath(path string) (kp kubePath, ok bool) {
	if !CanonicalPath(path) {
		return kubePath{}, false
	}
	m := kubeRestRegexp.FindStringSubmatch(kubePathNormal(path))
	if m == nil || kubeVerbOnlyRegex.MatchString(m[1]) {
		return kubePath{}, false
	}
	rest := m[1]
	if v := kubeVerbRegexp.FindString(rest); v != "" {
		kp.Verb = strings.TrimSuffix(v, "/")
		rest = rest[len(v):]
	}
	for i, re := range kubeCaseRegexps {
		if !re.MatchString(rest) {
			continue
		}
		f := strings.Split(re.ReplaceAllString(rest, kubeGoTemplate(kubeCases[i].Template)), "/")
		kp.Namespace, kp.Resource, kp.Name, kp.Subresource = f[0], f[1], f[2], f[3]
		break
	}
	if kp.Verb == "proxy" {
		kp.Subresource = ""
	}
	return kp, true
}

// kubeGoTemplate turns the \N group references of a template into Go's ${N}.
func kubeGoTemplate(t string) string {
	for n := '1'; n <= '4'; n++ {
		t = strings.ReplaceAll(t, `\`+string(n), "${"+string(n)+"}")
	}
	return t
}

// KubePathRegexps are the regular expressions parseKubePath applies, in order,
// to a normalised path (percent-decoded once, slashes collapsed and trimmed, one leading slash) (RE2, which is what
// ClickHouse's match and extract use), for the live SQL to run the same
// derivation: Rest captures what follows the API prefix; VerbOnly is a path
// that claims nothing; Verb is the deprecated `/watch/` or `/proxy/` prefix;
// Proxy is the one that has no subresource; Cases are tried in order, each
// with the template (\1 to \4: namespace, resource, name, subresource, joined
// by slashes) that turns what follows the verb into the derived fields.
type KubePathRegexps struct {
	Rest, VerbOnly, Verb, Proxy string
	Cases                       []KubePathCase
}

// KubePathCase is one shape of the derivation.
type KubePathCase struct{ Re, Template string }

// KubePathExpressions returns the expressions of the derivation.
func KubePathExpressions() KubePathRegexps {
	out := KubePathRegexps{Rest: kubeRestRE, VerbOnly: kubeVerbOnlyRE, Verb: kubeVerbRE, Proxy: kubeProxyRE}
	for _, c := range kubeCases {
		out.Cases = append(out.Cases, KubePathCase{c.Re, c.Template})
	}
	return out
}
