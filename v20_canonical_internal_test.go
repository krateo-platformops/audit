package audit

import (
	"math/rand"
	"strings"
	"testing"
)

// canonicalByHand is an independent statement of what CanonicalPath says, in
// terms of segments and escapes rather than regular expressions: no empty
// segment (one leading and one trailing slash are no segment), no `.` or `..`
// segment, and no percent-encoded `/` or `.`.
func canonicalByHand(p string) bool {
	for i := 0; i+2 < len(p); i++ {
		if p[i] == '%' && p[i+1] == '2' && strings.ContainsRune("eEfF", rune(p[i+2])) {
			return false
		}
	}
	rest := strings.TrimSuffix(strings.TrimPrefix(p, "/"), "/")
	if rest == "" {
		return p == "" || p == "/"
	}
	for _, seg := range strings.Split(rest, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

// Every input class of the canonical form, as the docs list them.
func TestCanonicalPath_Table(t *testing.T) {
	for _, tc := range []struct {
		path string
		want bool
	}{
		// Canonical.
		{"", true}, {"/", true}, {"/api/v1/pods", true}, {"/api/v1/pods/", true}, {"api/v1/pods", true},
		{"/api/v1/pods/web.0", true}, {"/api/v1/pods/..web", true}, {"/api/v1/pods/web..", true}, {"/api/v1/pods/.web", true},
		{"/a/%41/c", true}, {"/a/%25/c", true}, {"/a/%252e/c", true}, {"/a/%2/c", true}, {"/a/%zz/c", true}, {"/a/%", true}, {"/a/%2", true},
		{"/a/%20/c", true}, {"/a/%2g/c", true}, {"/a/%3e/c", true},
		// An empty segment.
		{"//", false}, {"//api", false}, {"/api//v1", false}, {"/api/v1/pods//", false}, {"/api/v1/pods//x", false}, {"///", false},
		// A dot segment.
		{"/.", false}, {"/..", false}, {"/./", false}, {"/api/./v1", false}, {"/api/../v1", false}, {"/api/v1/..", false}, {"/api/v1/.", false}, {"./api", false}, {"../api", false}, {".", false}, {"..", false},
		// A percent-encoded slash or dot.
		{"/a%2fb", false}, {"/a%2Fb", false}, {"/a/%2e", false}, {"/a/%2E", false}, {"/a/%2e%2e/b", false}, {"/a/%2E%2e/b", false}, {"/a/b%2e", false}, {"/%2f", false}, {"%2e", false},
	} {
		if got := CanonicalPath(tc.path); got != tc.want {
			t.Errorf("CanonicalPath(%q) = %v, want %v", tc.path, got, tc.want)
		}
		if got := canonicalByHand(tc.path); got != tc.want {
			t.Errorf("the by-hand statement of %q = %v, want %v (the table is wrong)", tc.path, got, tc.want)
		}
	}
}

// agree is the property: the parser derives from a path only if the path is
// canonical (and so a path that is not canonical is never read), and the
// function agrees with the by-hand statement.
func agree(t *testing.T, p string) {
	t.Helper()
	c := CanonicalPath(p)
	if _, ok := parseKubePath(p); ok && !c {
		t.Fatalf("the parser reads %q, which is not canonical", p)
	}
	if h := canonicalByHand(p); h != c {
		t.Fatalf("CanonicalPath(%q) = %v, by hand %v", p, c, h)
	}
	// A path that is canonical and a resource path the reader derives from the same
	// object with and without one trailing slash.
	if c && !strings.HasSuffix(p, "/") && p != "" {
		a, aok := parseKubePath(p)
		b, bok := parseKubePath(p + "/")
		if aok != bok || a != b {
			t.Fatalf("a trailing slash changes the derivation of %q: %v %v / %v %v", p, a, aok, b, bok)
		}
	}
}

func FuzzCanonicalPathAgreesWithTheParser(f *testing.F) {
	for _, s := range []string{"", "/", "/api/v1/namespaces/a/pods/p/exec", "/api/v1/namespaces/a/pods/p//exec", "/api/v1/namespaces/a/pods/../p", "/api/v1/pods/%2e%2E", "/api/v1/pods/%2F", "/api/v1/proxy/namespaces/a/pods/p/x/", "//k8s//api/v1/pods"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, p string) { agree(t, p) })
}

// The same property over a generated corpus, so the plain test run covers it.
func TestCanonicalPath_AgreesWithTheParserOnGeneratedPaths(t *testing.T) {
	parts := []string{"api", "apis", "v1", "apps", "namespaces", "a", "pods", "p", "exec", "proxy", "watch", ".", "..", "", "%2e", "%2E", "%2f", "%2F", "%41", "%25", "%", "x%2", "..y", "s:80"}
	rng := rand.New(rand.NewSource(20))
	var canonical, derived int
	for i := 0; i < 200000; i++ {
		var b strings.Builder
		if rng.Intn(8) != 0 {
			b.WriteString("/")
		}
		for n := rng.Intn(9); n >= 0; n-- {
			b.WriteString(parts[rng.Intn(len(parts))])
			if n > 0 || rng.Intn(4) == 0 {
				b.WriteString("/")
			}
		}
		p := b.String()
		agree(t, p)
		if CanonicalPath(p) {
			canonical++
		}
		if _, ok := parseKubePath(p); ok {
			derived++
		}
	}
	if canonical < 1000 || derived < 1000 {
		t.Errorf("the corpus is too thin to prove anything: %d canonical, %d derived of 200000", canonical, derived)
	}
	t.Logf("%d canonical, %d derived of 200000", canonical, derived)
}

// The expressions the live SQL applies are the ones the function applies.
func TestCanonicalPath_ExpressionsAreTheDefinition(t *testing.T) {
	if len(NonCanonicalPathExpressions()) != len(nonCanonicalPathExpressions) {
		t.Fatal("the exported list is not the one in use")
	}
	e := NonCanonicalPathExpressions()
	e[0] = "x"
	if nonCanonicalPathExpressions[0] == "x" {
		t.Error("the exported list aliases the one in use")
	}
}
