package audit

import (
	"net/url"
	"regexp"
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
//   - the path is percent-decoded once, slashes are collapsed and the
//     trailing ones trimmed, so `.../p//exec` and `.../p/exec/` are exec;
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
	kubeSlashesRE     = regexp.MustCompile(`/+`)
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

// kubePathNormal is the path as the derivation reads it: percent-decoded once
// (a path that does not decode is read as it is), slashes collapsed, leading
// and trailing slashes trimmed, one leading slash put back.
func kubePathNormal(p string) string {
	if u, err := url.PathUnescape(p); err == nil {
		p = u
	}
	return "/" + strings.Trim(kubeSlashesRE.ReplaceAllString(p, "/"), "/")
}

// parseKubePath derives what the apiserver would from path; ok is false when
// the path is not a Kubernetes API resource path and so claims nothing.
func parseKubePath(path string) (kp kubePath, ok bool) {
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
