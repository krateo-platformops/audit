package audit

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.opentelemetry.io/otel/attribute"
)

// v0.14.0: a username check's claimant results, the controller's
// kept_existing_value, and krateo.audit.authorization_key.

// The claimant's results (authn#146): on authn.username.check, a success,
// accepted like every other result; nowhere else.
func TestCheck_ClaimantResults(t *testing.T) {
	v := func(k string, r Reason) Violation { return Violation{Key: k, Reason: r} }
	if CheckResultNameClaimedByClaimant != "name_claimed_by_claimant" || CheckResultNameClaimedByAnother != "name_claimed_by_another" {
		t.Errorf("constants %q, %q", CheckResultNameClaimedByClaimant, CheckResultNameClaimedByAnother)
	}
	for _, r := range []string{CheckResultNameClaimedByClaimant, CheckResultNameClaimedByAnother} {
		rec := usernameCheckRecord(r)
		for _, tc := range []struct {
			name  string
			w     Writer
			attrs []attribute.KeyValue
			want  []Violation
		}{
			{"a completed check", WriterRequest, rec, nil},
			{"on a failure", WriterRequest, with(rec, attribute.String(KeyOutcome, OutcomeFailure), attribute.String(KeyLegacyOutcome, OutcomeFailure)),
				[]Violation{v(KeyCheckResult, ReasonUnexpected)}},
			{"on another action", WriterRequest, with(rec, attribute.String(KeyAction, "call")), []Violation{v(KeyCheckResult, ReasonNotForAction)}},
			{"as a denial reason", WriterRequest, with(deniedRecord(without(rec, KeyCheckResult)), attribute.String(KeyDenialReason, r)),
				[]Violation{v(KeyDenialReason, ReasonBadEnum)}},
			{"on a controller", WriterController, with(baseRecord(WriterController), attribute.String(KeyCheckResult, r)), []Violation{v(KeyCheckResult, ReasonNotForWriter)}},
		} {
			t.Run(r+": "+tc.name, func(t *testing.T) {
				if got := Check(tc.w, tc.attrs); !slices.Equal(got, tc.want) {
					t.Errorf("Check(%s):\n got %v\nwant %v", tc.w, got, tc.want)
				}
			})
		}
	}
	// The set, by hand, on authn.username.check only.
	k, _ := LookupKey(KeyCheckResult)
	set := k.Writers[WriterRequest].ActionValues[usernameCheck]
	for _, r := range []string{"name_claimed", "name_claimed_by_claimant", "name_claimed_by_another"} {
		if !slices.Contains(set, r) {
			t.Errorf("%s is not in %s's set %v", r, usernameCheck, set)
		}
	}
}

// keptRecord is a controller's record of an update it declined: a credential
// Secret already holds the authorization key with another value (authn#147's
// backfill), so nothing was sent.
func keptRecord(key string) []attribute.KeyValue {
	return with(deniedRecord(without(baseRecord(WriterController), KeyServerAddress)),
		attribute.String(KeyAction, "authn.identity.inconsistent"), attribute.String(KeyVerb, "update"),
		attribute.String(KeyNamespace, "krateo-system"),
		attribute.String(KeyObjectAPIVersion, "v1"), attribute.String(KeyLegacyResourceVersion, "v1"),
		attribute.String(KeyObjectResource, "secrets"), attribute.String(KeyLegacyResourceResource, "secrets"),
		attribute.String(KeyObjectName, "example-user-clientconfig"), attribute.String(KeyLegacyResourceName, "example-user-clientconfig"),
		attribute.Bool(KeyPreview, false),
		attribute.String(KeyDenialReason, DenialReasonKeptExistingValue),
		attribute.String(KeyAuthorizationKey, key))
}

// kept_existing_value and authorization_key, both ways: the key exactly when
// the reason, its value one of the declared <kind>:<key>, the controller's
// only, and never beside a status code.
func TestCheck_KeptExistingValue(t *testing.T) {
	v := func(k string, r Reason) Violation { return Violation{Key: k, Reason: r} }
	if DenialReasonKeptExistingValue != "kept_existing_value" {
		t.Errorf("DenialReasonKeptExistingValue = %q", DenialReasonKeptExistingValue)
	}
	rec := keptRecord("annotation:authn.krateo.io/username")
	for _, tc := range []struct {
		name  string
		w     Writer
		attrs []attribute.KeyValue
		want  []Violation
	}{
		{"a kept annotation", WriterController, rec, nil},
		{"a kept label", WriterController, keptRecord("label:authn.krateo.io/principal"), nil},
		{"the reason without the key", WriterController, without(rec, KeyAuthorizationKey), []Violation{v(KeyAuthorizationKey, ReasonMissing)}},
		{"the key without the reason", WriterController, without(rec, KeyDenialReason), []Violation{v(KeyAuthorizationKey, ReasonUnexpected)}},
		{"the key beside another reason", WriterController, with(rec, attribute.String(KeyDenialReason, DenialReasonKeptResourcePolicy)),
			[]Violation{v(KeyAuthorizationKey, ReasonUnexpected)}},
		{"a success naming a key", WriterController,
			with(without(rec, KeyDenialReason), attribute.String(KeyOutcome, OutcomeSuccess), attribute.String(KeyLegacyOutcome, OutcomeSuccess)),
			[]Violation{v(KeyAuthorizationKey, ReasonUnexpected)}},
		{"an undeclared key", WriterController, keptRecord("annotation:example.com/note"), []Violation{v(KeyAuthorizationKey, ReasonBadEnum)}},
		{"a declared annotation as a label", WriterController, keptRecord("label:authn.krateo.io/username"), []Violation{v(KeyAuthorizationKey, ReasonBadEnum)}},
		{"the bare key, no kind", WriterController, keptRecord("authn.krateo.io/username"), []Violation{v(KeyAuthorizationKey, ReasonBadEnum)}},
		{"a value, not a key", WriterController, keptRecord("example-user"), []Violation{v(KeyAuthorizationKey, ReasonBadEnum)}},
		{"with a status code", WriterController, with(rec, attribute.Int(KeyHTTPStatusCode, 409)), []Violation{v(KeyHTTPStatusCode, ReasonUnexpected)}},
		{"on a request record", WriterRequest, with(deniedRecord(baseRecord(WriterRequest)), attribute.String(KeyDenialReason, DenialReasonKeptExistingValue)),
			[]Violation{v(KeyDenialReason, ReasonBadEnum), v(KeyHTTPMethod, ReasonUnexpected)}},
		// Nothing was sent: Check refuses a method beside the reason (not_when kept_existing_value).
		{"with a method", WriterController, with(rec, attribute.String(KeyHTTPMethod, "PUT")), []Violation{v(KeyHTTPMethod, ReasonUnexpected)}},
		{"the key on a request record", WriterRequest, with(baseRecord(WriterRequest), attribute.String(KeyAuthorizationKey, "annotation:authn.krateo.io/username")),
			[]Violation{v(KeyAuthorizationKey, ReasonNotForWriter), v(KeyAuthorizationKey, ReasonUnexpected)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := Check(tc.w, tc.attrs); !slices.Equal(got, tc.want) {
				t.Errorf("Check(%s):\n got %v\nwant %v", tc.w, got, tc.want)
			}
		})
	}
	if !Holds(CondKeptExistingValue, rec) || Holds(CondKeptExistingValue, without(rec, KeyDenialReason)) ||
		Holds(CondKeptExistingValue, with(rec, attribute.String(KeyDenialReason, DenialReasonKeptResourcePolicy))) {
		t.Error("condition kept_existing_value does not hold exactly on the reason")
	}
}

// The authorization key's closed set is generated from
// authorization_metadata, <kind>:<key> in schema order: by hand, and as the
// two declared lists derive it.
func TestAuthorizationKey_SetIsTheDeclaredMetadata(t *testing.T) {
	want := []string{"annotation:authn.krateo.io/strategy", "annotation:authn.krateo.io/groups", "annotation:authn.krateo.io/username",
		"label:authn.krateo.io/principal", "label:authn.krateo.io/username-label"}
	k, ok := LookupKey(KeyAuthorizationKey)
	if !ok {
		t.Fatal("no krateo.audit.authorization_key")
	}
	if !slices.Equal(k.Values, want) {
		t.Errorf("values %v, want %v", k.Values, want)
	}
	var derived []string
	for _, a := range AuthorizationAnnotations() {
		derived = append(derived, "annotation:"+a)
	}
	for _, l := range AuthorizationLabels() {
		derived = append(derived, "label:"+l)
	}
	if !slices.Equal(k.Values, derived) {
		t.Errorf("values %v, the declared lists say %v", k.Values, derived)
	}
	if k.OnlyWhen != CondKeptExistingValue || k.Type != TypeString || k.Identity {
		t.Errorf("authorization_key: %+v", k)
	}
	for _, w := range Writers() {
		r := k.Writers[w]
		if w == WriterController {
			if r.Level != LevelConditional || r.Check != CondKeptExistingValue {
				t.Errorf("controller: %+v, want conditional, checked on kept_existing_value", r)
			}
		} else if r.Level != LevelNotApplicable {
			t.Errorf("%s: %v, want not applicable", w, r.Level)
		}
	}
	d, _ := LookupKey(KeyDenialReason)
	if !slices.Contains(d.Writers[WriterController].Values, "kept_existing_value") || slices.Contains(d.Writers[WriterRequest].Values, "kept_existing_value") {
		t.Error("kept_existing_value: the controller's value only")
	}
}

// AuthorizationKeyValue spells a declared key as the record writes it, and
// refuses an undeclared one or one of the other kind.
func TestAuthorizationKeyValue(t *testing.T) {
	for _, tc := range []struct {
		kind, key, want string
		ok              bool
	}{
		{MetadataKindAnnotation, "authn.krateo.io/username", "annotation:authn.krateo.io/username", true},
		{MetadataKindLabel, "authn.krateo.io/username-label", "label:authn.krateo.io/username-label", true},
		{MetadataKindLabel, "authn.krateo.io/username", "", false},
		{MetadataKindAnnotation, "authn.krateo.io/principal", "", false},
		{MetadataKindAnnotation, "example.com/note", "", false},
		{"tag", "authn.krateo.io/username", "", false},
	} {
		if got, ok := AuthorizationKeyValue(tc.kind, tc.key); got != tc.want || ok != tc.ok {
			t.Errorf("AuthorizationKeyValue(%q, %q) = %q, %v; want %q, %v", tc.kind, tc.key, got, ok, tc.want, tc.ok)
		}
	}
	k, _ := LookupKey(KeyAuthorizationKey)
	for _, want := range k.Values {
		kind, key, _ := strings.Cut(want, ":")
		if got, ok := AuthorizationKeyValue(kind, key); !ok || got != want {
			t.Errorf("AuthorizationKeyValue(%q, %q) = %q, %v; want %q", kind, key, got, ok, want)
		}
	}
}

// oasgen-provider's population (v0.14.0, oasgen-provider#543) is the
// controller's, and every scope is a module path plus /audit, bar
// rest-dynamic-controller's bare one, the documented historical exception.
func TestPopulations_OasgenProviderAndModulePathScopes(t *testing.T) {
	scopes := map[string]Population{}
	for _, p := range Populations() {
		scopes[p.Scope] = p
	}
	p, ok := scopes["github.com/krateo-platformops/oasgen-provider/audit"]
	if !ok || p.Writer != WriterController {
		t.Errorf("oasgen-provider: %+v, %v; want a controller population", p, ok)
	}
	for _, action := range []string{"rbac.apply", "rbac.delete", "admissionpolicy.apply"} {
		if !strings.Contains(p.Who, action) {
			t.Errorf("oasgen-provider's who does not name %s: %q", action, p.Who)
		}
	}
	const bare = "rest-dynamic-controller/audit"
	if _, ok := scopes[bare]; !ok {
		t.Errorf("no population %s", bare)
	}
	doc, err := os.ReadFile("docs/schema.md")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(doc), "rest-dynamic-controller's bare scope, with no module path, is a historical exception") {
		t.Errorf("docs/schema.md does not call %s a historical exception", bare)
	}
	// The rule is the schema's (scope_orgs): a scope is a module path under a
	// listed organisation, and only a population marked historical is outside
	// it, which today is the one bare scope.
	if len(ScopeOrgs()) == 0 {
		t.Error("the schema lists no scope organisation")
	}
	for scope, p := range scopes {
		inOrg := slices.ContainsFunc(ScopeOrgs(), func(o string) bool { return strings.HasPrefix(scope, o+"/") })
		if p.Historical != (scope == bare) {
			t.Errorf("%s: historical is %v; only %s is a historical scope", scope, p.Historical, bare)
		}
		if !p.Historical && !inOrg {
			t.Errorf("%s: a new scope is a module path under one of %v", scope, ScopeOrgs())
		}
		if p.Historical && inOrg {
			t.Errorf("%s: historical, yet inside the rule", scope)
		}
	}
}

// coverage.md's derived-name rule is scoped to refusals and username checks
// (v0.14.0): the section says a successful write names its real target, and
// cites the ownership proof authn makes before writing a legacy-named Secret.
func TestCoverage_DerivedNameRuleIsScopedToRefusalsAndChecks(t *testing.T) {
	raw, err := os.ReadFile("docs/coverage.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	start := strings.Index(doc, "## Naming a derived credential Secret\n")
	if start < 0 {
		t.Fatal("no section \"Naming a derived credential Secret\"")
	}
	section := doc[start:]
	if end := strings.Index(section[3:], "\n## "); end >= 0 {
		section = section[:end+3]
	}
	flat := strings.Join(strings.Fields(section), " ")
	for _, want := range []string{
		"a **refusal**",
		"a **username check**",
		"It is not for a successful write: a write names its real target",
		"`endpoints.OwnsSecret`",
		"On a refusal or a username check:",
		// The ownership proof is authn's default path (authn#148, 0.45.0),
		// at its two sites.
		"[authn#148]",
		"`dc732f89`",
		"`guard.go:158-166`",
		"`storage/storage.go:194-216`",
	} {
		if !strings.Contains(flat, want) {
			t.Errorf("the section does not say %q", want)
		}
	}
	if strings.Contains(flat, "Every writer that names a credential Secret derived from a username") {
		t.Error("the section still states the rule for every writer, writes included")
	}
	if strings.Contains(flat, "exact naming on") || strings.Contains(flat, "exactUsernames") {
		t.Error("the section still limits the ownership proof to exact naming")
	}
}

// core-provider's rows (v0.14.0, core-provider@b1f9b5f): every row that emits
// names the core-provider scope, cites b1f9b5f and says it is released in
// 2.13.87 (never "unreleased" again); the
// seven literals are covered; and no row is "audited": the composition RBAC
// set's envtest (audit_envtest_test.go:137) checks successes only, so every
// emitting row is "audited, conformance not yet proven".
func TestCoverage_CoreProviderRows(t *testing.T) {
	raw, err := os.ReadFile("docs/coverage.md")
	if err != nil {
		t.Fatal(err)
	}
	const scope = "github.com/krateo-platformops/core-provider/audit"
	actions := map[string]bool{}
	audited := 0
	for _, r := range coverageRows(t, string(raw)) {
		if r.component != "core-provider" || r.scope == "" {
			continue
		}
		if r.scope != scope {
			t.Errorf("docs/coverage.md:%d: scope %s, want %s", r.line, r.scope, scope)
		}
		if !strings.Contains(r.path, "b1f9b5f") || !strings.Contains(r.owner, "released in core-provider 2.13.87") ||
			strings.Contains(r.path+r.owner, "unreleased") {
			t.Errorf("docs/coverage.md:%d: the row does not cite b1f9b5f and its release, 2.13.87, or still says unreleased", r.line)
		}
		switch r.status {
		case "audited":
			audited++
			if !strings.Contains(r.path, "audit_envtest_test.go:137") {
				t.Errorf("docs/coverage.md:%d: audited without the test that proves it", r.line)
			}
		case coverageUnproven:
		default:
			t.Errorf("docs/coverage.md:%d: status %q", r.line, r.status)
		}
		for _, a := range strings.Split(r.action, ", ") {
			actions[strings.Trim(a, "`")] = true
		}
	}
	for _, a := range []string{"rbac.apply", "rbac.delete", "secret.apply", "authn.mapping.apply", "composition.mirror", "composition.hub.delete", "composition.migrate"} {
		if !actions[a] {
			t.Errorf("no core-provider row carries %s", a)
		}
	}
	if actions["secret.delete"] {
		t.Error("a core-provider row carries secret.delete, which has no emit site")
	}
	if audited != 0 {
		t.Errorf("%d core-provider rows are audited, want 0: the RBAC set's envtest checks successes only, so a failed write is not proven", audited)
	}
	// The status is a closed value: an unproven path names its scope like any
	// audited one, and a status that assumes conformance is refused.
	row := coverageRow{line: 1, table: WriterController, component: "core-provider", path: "a write", writer: string(WriterController),
		identity: "its own ServiceAccount", status: coverageUnproven, owner: "[core-provider#1]", action: "`rbac.apply`"}
	defined := map[string]bool{"core-provider#1": true}
	if p := coverageProblems([]coverageRow{row}, defined); len(p) != 1 || !strings.Contains(p[0], "an audited path names no scope") {
		t.Errorf("an unproven row with no scope: %v, want refused for its scope", p)
	}
	row.scope = "github.com/krateo-platformops/core-provider/audit"
	if p := coverageProblems([]coverageRow{row}, defined); len(p) != 0 {
		t.Errorf("an unproven row with its scope: %v", p)
	}
	row.status = "audited, conformance assumed"
	if p := coverageProblems([]coverageRow{row}, defined); len(p) != 1 || !strings.Contains(p[0], "is not audited") {
		t.Errorf("a status that assumes conformance: %v, want refused", p)
	}
}

// v0.14.1: the authn rows cite one commit, authn@3dd1695b (main after
// authn#146, #147 and #153 merged), for emit sites and evidence alike, and
// none of the superseded pins remain. The logins (every outcome, all four
// strategies), the ServiceAccount login, the username check and the
// kept-value backfill are audited; `Only` is cited at its exact range.
func TestCoverage_AuthnRowsCite3dd1695b(t *testing.T) {
	raw, err := os.ReadFile("docs/coverage.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	for _, stale := range []string{"authn@0fa999e0", "authn@1365bf03", "authn@a222a326", "authn@8e275506", "authn@b0c25cb5", "`d733a5ad`",
		"auditlogtest.go:36-42", "(authn#147) |"} {
		if strings.Contains(doc, stale) {
			t.Errorf("docs/coverage.md still cites %s", stale)
		}
	}
	want := map[string]string{
		"basic, LDAP, OAuth and OIDC login":                  "audited",
		"ServiceAccount login:":                              "audited",
		"`POST /usernames/check`":                            "audited",
		"identity backfill at startup, with exact naming on": "audited",
	}
	seen := map[string]bool{}
	for _, r := range coverageRows(t, doc) {
		if r.component != "authn" {
			continue
		}
		for prefix, status := range want {
			if !strings.HasPrefix(r.path, prefix) {
				continue
			}
			seen[prefix] = true
			if r.status != status {
				t.Errorf("docs/coverage.md:%d: %s: status %q, want %q", r.line, prefix, r.status, status)
			}
			if !strings.Contains(r.path, "authn@3dd1695b") {
				t.Errorf("docs/coverage.md:%d: %s does not cite authn@3dd1695b", r.line, prefix)
			}
		}
	}
	for prefix := range want {
		if !seen[prefix] {
			t.Errorf("no authn row %q", prefix)
		}
	}
	if !strings.Contains(doc, "auditlogtest/auditlogtest.go:37-43`") {
		t.Error("docs/coverage.md does not cite Only at auditlogtest.go:37-43")
	}
}

// The cdc's helm child-write row (core-provider#459): up to 2.13.86 it counted
// an authorization-metadata-only write as metadata_only and recorded nothing
// (core-provider#465); core-provider#467 (a644558) fixed it, released in
// 2.13.87. No test runs AssertConformant on a real authorization-metadata-only
// record, so the row is "audited, conformance not yet proven", and it never
// says "unreleased" again.
func TestCoverage_CdcHelmWriteRow(t *testing.T) {
	raw, err := os.ReadFile("docs/coverage.md")
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, r := range coverageRows(t, string(raw)) {
		if r.component != "cdc" || !strings.HasPrefix(r.path, "helm install or upgrade") {
			continue
		}
		found++
		if r.status != coverageUnproven {
			t.Errorf("docs/coverage.md:%d: status %q, want %q", r.line, r.status, coverageUnproven)
		}
		for _, want := range []string{"metadata_only", "[core-provider#465]", "Fixed in [core-provider#467] (`a644558`), released in core-provider 2.13.87",
			"no test produces a real authorization-metadata-only record"} {
			if !strings.Contains(r.path, want) {
				t.Errorf("docs/coverage.md:%d: the path does not say %q", r.line, want)
			}
		}
		if !strings.Contains(r.owner, "released in core-provider 2.13.87") {
			t.Errorf("docs/coverage.md:%d: the owner column does not name the release", r.line)
		}
		if row := r.path + r.status + r.owner; strings.Contains(row, "unreleased") || strings.Contains(row, "not yet merged") {
			t.Errorf("docs/coverage.md:%d: still says core-provider#467 is unreleased or not merged", r.line)
		}
		if r.scope != "github.com/krateo-platformops/composition-dynamic-controller/audit" {
			t.Errorf("docs/coverage.md:%d: scope %q", r.line, r.scope)
		}
	}
	if found != 1 {
		t.Errorf("%d cdc helm-write rows, want 1", found)
	}
}

// The cdc's other rows, re-derived at core-provider@b1f9b5f: each names the
// cdc scope and cites b1f9b5f; the uninstall (success checked by the
// integration suite, composition_test.go:1811, failure not), the prune and
// the kept deletion are "audited, conformance not yet proven". No
// row is left "not yet re-derived".
func TestCoverage_CdcRowsRederived(t *testing.T) {
	raw, err := os.ReadFile("docs/coverage.md")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(strings.Fields(string(raw)), " "), "not yet re-derived") {
		t.Error("docs/coverage.md still says a row is not yet re-derived")
	}
	want := map[string]string{
		"helm prune of a child":           coverageUnproven,
		"helm uninstall of a Composition": coverageUnproven, // success checked (composition_test.go:1811), failure not
		"a kept deletion":                 coverageUnproven,
	}
	seen := map[string]bool{}
	for _, r := range coverageRows(t, string(raw)) {
		if r.component != "cdc" {
			continue
		}
		if r.scope != "github.com/krateo-platformops/composition-dynamic-controller/audit" || !strings.Contains(r.path, "b1f9b5f") {
			t.Errorf("docs/coverage.md:%d: scope %q, or no b1f9b5f citation", r.line, r.scope)
		}
		for prefix, status := range want {
			if !strings.HasPrefix(r.path, prefix) {
				continue
			}
			seen[prefix] = true
			if r.status != status {
				t.Errorf("docs/coverage.md:%d: %s: status %q, want %q", r.line, prefix, r.status, status)
			}
			if status == "audited" && !strings.Contains(r.path, "composition_test.go:1811") {
				t.Errorf("docs/coverage.md:%d: audited without the test that proves it", r.line)
			}
		}
	}
	for prefix := range want {
		if !seen[prefix] {
			t.Errorf("no cdc row %q", prefix)
		}
	}
}

// The kept_existing_value text matches authn's emitter: authn#147 is merged
// and writes authn.identity.inconsistent (v0.14.1), the backfill compares
// those keys only with exact naming on, the usage example sends no method,
// and the authn controller population names the backfill.
func TestKeptExistingValue_TextMatchesTheEmitter(t *testing.T) {
	read := func(p string) string {
		t.Helper()
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(strings.Fields(string(b)), " ")
	}
	yaml := read("schema/v1.yaml")
	start := strings.Index(yaml, "# kept_existing_value (v0.14.0)")
	end := strings.Index(yaml, "controller: {level: optional, values: [kept_resource_policy, kept_existing_value, endpoint_not_allowed]}")
	if start < 0 || end < start {
		t.Fatal("no kept_existing_value comment in schema/v1.yaml")
	}
	comment := yaml[start:end]
	usage := read("docs/usage.md")
	ustart := strings.Index(usage, "**A kept value.**")
	uend := strings.Index(usage, "**Naming a derived credential Secret**")
	if ustart < 0 || uend < ustart {
		t.Fatal("no \"A kept value\" bullet in docs/usage.md")
	}
	bullet := usage[ustart:uend]
	// v0.14.1: authn#147 is merged and writes the record, so both texts say
	// so; neither cites the superseded fdd4b61f nor calls it pending.
	for name, text := range map[string]string{"schema/v1.yaml": comment, "docs/usage.md": bullet} {
		if !strings.Contains(text, "authn#147, merged") || strings.Contains(text, "fdd4b61f") || strings.Contains(text, "pending merge") {
			t.Errorf("%s: authn#147 is not cited as merged", name)
		}
		if !strings.Contains(text, "authn.identity.inconsistent") {
			t.Errorf("%s: does not name the literal authn writes", name)
		}
		if !strings.Contains(text, "exactUsernames.enabled") || !strings.Contains(text, "off by default") {
			t.Errorf("%s: does not say the backfill compares the keys only with exact naming on", name)
		}
	}
	// coverage.md's backfill row: authn#147 (since 98e4c9e) logs each
	// differing key and records nothing; the record it once wrote on audit
	// v0.11.0 is gone, and no doc may say otherwise.
	cov := read("docs/coverage.md")
	for _, stale := range []string{"records it today as", "one denied record per Secret"} {
		for _, p := range []string{"docs/coverage.md", "docs/usage.md", "docs/log.md", "schema/v1.yaml", "docs/schema.md"} {
			if strings.Contains(read(p), stale) {
				t.Errorf("%s still says %q: authn#147 no longer writes that record", p, stale)
			}
		}
	}
	if strings.Contains(cov, "records nothing until it adopts v0.14.0's kept_existing_value") {
		t.Error("docs/coverage.md: the backfill row still says authn#147 records nothing; merged, it writes the record")
	}
	// The backfill row's literal and the usage example's Action are one
	// literal: authn#147's ActionIdentityInconsistent, now emitted.
	exAction := regexp.MustCompile(`Action: "([^"]+)", Verb: "update",`).FindStringSubmatch(bullet)
	if exAction == nil {
		t.Fatal("docs/usage.md: no Action in the kept-value example")
	}
	rawCov, err := os.ReadFile("docs/coverage.md")
	if err != nil {
		t.Fatal(err)
	}
	var backfill []coverageRow
	for _, r := range coverageRows(t, string(rawCov)) {
		if r.component == "authn" && strings.HasPrefix(r.path, "identity backfill at startup, with exact naming on") {
			backfill = append(backfill, r)
		}
	}
	if len(backfill) != 1 {
		t.Fatalf("%d authn backfill kept-value rows, want 1", len(backfill))
	}
	if want := "`" + exAction[1] + "`"; backfill[0].action != want {
		t.Errorf("docs/coverage.md:%d: krateo.action %q, want %q (the usage example's literal)", backfill[0].line, backfill[0].action, want)
	}
	if strings.Contains(bullet, "HTTPMethod:") {
		t.Error("docs/usage.md: the kept-value example sends a method, but nothing was sent")
	}
	for _, p := range Populations() {
		if p.Scope == "github.com/krateo-platformops/authn/audit/controller" && !strings.Contains(p.Who, "the startup identity backfill") {
			t.Errorf("authn's controller population does not name the startup identity backfill: %q", p.Who)
		}
	}
}

// The krateo.action cell (v0.14.0): `literal`, or planned: `literal`
// (owner#n) on a "not audited" row only; and "audited" needs its evidence,
// a test after "Conformance:". Each case goes through coverageProblems.
func TestCoverage_PlannedLiteralAndAuditedEvidence(t *testing.T) {
	defined := map[string]bool{"authn#147": true}
	base := coverageRow{line: 1, table: WriterController, component: "authn", path: "a backfill", writer: string(WriterController),
		identity: "its own ServiceAccount", owner: "[authn#147]", scope: "github.com/krateo-platformops/authn/audit/controller"}
	for _, tc := range []struct {
		name, status, path, action, want string
	}{
		{"planned, not audited", "not audited", "a backfill", "planned: `authn.identity.inconsistent` (authn#147)", ""},
		{"planned on an audited row", "audited", "a backfill. Conformance: `internal/backfill_test.go:1`", "planned: `authn.identity.inconsistent` (authn#147)", "is planned, but the status"},
		{"planned on an unproven row", coverageUnproven, "a backfill", "planned: `authn.identity.inconsistent` (authn#147)", "is planned, but the status"},
		{"planned without an owner", "not audited", "a backfill", "planned: `authn.identity.inconsistent`", "is not spelled"},
		{"planned, bare literal", "not audited", "a backfill", "planned: authn.identity.inconsistent (authn#147)", "is not spelled"},
		{"a literal", "audited", "a backfill. Conformance: `internal/backfill_test.go:1`", "`authn.identity.backfilled`", ""},
		{"a literal, no backticks", "audited", "a backfill. Conformance: `internal/backfill_test.go:1`", "authn.identity.backfilled", "is not spelled"},
		{"audited without evidence", "audited", "a backfill", "`authn.identity.backfilled`", "names no test that checks its records"},
		{"audited, evidence without a line", "audited", "a backfill. Conformance: `internal/backfill_test.go`", "`authn.identity.backfilled`", "names no test that checks its records"},
		{"audited, a test script", "audited", "a projection. Conformance: `tests/projection.py:12`", "`authn.identity.backfilled`", ""},
		{"unproven needs no evidence", coverageUnproven, "a backfill", "`authn.identity.backfilled`", ""},
		{"audited with an outcome not proven", "audited", "a backfill. Conformance: `internal/backfill_test.go:1`. Not proven for failure", "`authn.identity.backfilled`", "an outcome is not proven"},
		{"unproven may name what is checked", coverageUnproven, "a backfill. Conformance, for success only: `internal/backfill_test.go:1`. Not proven for failure", "`authn.identity.backfilled`", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := base
			r.status, r.path, r.action = tc.status, tc.path, tc.action
			p := coverageProblems([]coverageRow{r}, defined)
			switch {
			case tc.want == "" && len(p) != 0:
				t.Errorf("reported: %v", p)
			case tc.want != "" && (len(p) != 1 || !strings.Contains(p[0], tc.want)):
				t.Errorf("problems %v, want one containing %q", p, tc.want)
			}
		})
	}
}

// Emit writes the kept key, one record per conflicting key, and each record
// passes Check; no value is written.
func TestEmit_KeptExistingValue(t *testing.T) {
	for _, conflict := range [][2]string{{MetadataKindAnnotation, "authn.krateo.io/username"}, {MetadataKindLabel, "authn.krateo.io/principal"}, {MetadataKindLabel, "authn.krateo.io/username-label"}} {
		key, ok := AuthorizationKeyValue(conflict[0], conflict[1])
		if !ok {
			t.Fatalf("%v is not declared", conflict)
		}
		e, rec := newEmitter(t, WithWriter(WriterController), WithActor("system:serviceaccount:krateo-system:authn", ClassController))
		e.Emit(spanCtx(t), Event{Action: "authn.identity.inconsistent", Verb: "update",
			Outcome: OutcomeDenied, DenialReason: DenialReasonKeptExistingValue, AuthorizationKey: key, Preview: PreviewFalse,
			Namespace: "krateo-system", Version: "v1", Resource: "secrets", Kind: "Secret", ObjectName: "example-user-clientconfig"})
		got := attrs(only(t, rec))
		if got[KeyAuthorizationKey] != attribute.StringValue(key) {
			t.Errorf("authorization_key = %v, want %s", got[KeyAuthorizationKey].Emit(), key)
		}
		if _, here := got[KeyHTTPStatusCode]; here {
			t.Error("a status code on a declined write")
		}
		if _, here := got[KeyHTTPMethod]; here {
			t.Error("a method on a declined write: nothing was sent")
		}
		if vs := Check(WriterController, kvs(got)); len(vs) > 0 {
			t.Errorf("%s: %v", key, vs)
		}
	}
}
