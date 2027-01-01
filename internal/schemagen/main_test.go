package main

import (
	"bytes"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The committed schema_gen.go and docs/schema.md are exactly what `go
// generate` produces from the committed schema/v1.yaml. Fails when either
// changed without the other: run `go generate ./...` in the module root.
func TestGeneratedFilesAreCurrent(t *testing.T) {
	src, md, err := generate("../../schema/v1.yaml", "../../contract_records_test.go")
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string][]byte{"../../schema_gen.go": src, "../../docs/schema.md": md} {
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s is stale: run `go generate ./...` in the module root", path)
		}
	}
}

// The staleness check can fail: a one-word change to the schema changes the
// generated file.
func TestGeneratedFileFollowsTheSchema(t *testing.T) {
	raw, err := os.ReadFile("../../schema/v1.yaml")
	if err != nil {
		t.Fatal(err)
	}
	s, err := parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	base, err := render(s)
	if err != nil {
		t.Fatal(err)
	}
	changed := bytes.Replace(raw, []byte("values: [success, failure, denied, unknown]"), []byte("values: [success, failure]"), 1)
	if bytes.Equal(changed, raw) {
		t.Fatal("precondition: the mutation did not apply")
	}
	s2, err := parse(changed)
	if err != nil {
		t.Fatal(err)
	}
	mutated, err := render(s2)
	if err != nil {
		t.Fatal(err)
	}
	ex := map[string]string{}
	for _, n := range exampleNames {
		ex[n] = "x\n"
	}
	if bytes.Equal(base, mutated) || bytes.Equal(renderDoc(s, ex), renderDoc(s2, ex)) {
		t.Fatal("a schema change left the generated file unchanged")
	}
}

// The generator refuses a schema that breaks its own rules.
func TestParse_RefusesABrokenSchema(t *testing.T) {
	raw, err := os.ReadFile("../../schema/v1.yaml")
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	// Each arm: the text replaced, its replacement, and the refusal it must
	// get, so an arm cannot pass on another rule's refusal.
	for name, m := range map[string][3]string{
		"unknown level":        {"request: required, gateway: required, action: required, controller: required, pam: required, identity_provider: required}", "request: mandatory, gateway: required, action: required, controller: required, pam: required, identity_provider: required}", `unknown level "mandatory"`},
		"unknown field":        {"    semconv: deprecated\n", "    semconv: deprecated\n    colour: red\n", "colour"},
		"unknown type":         {"type: bool\n", "type: boolean\n", `unknown type "boolean"`},
		"unknown condition":    {"check: k8s_target}", "check: k8s_targ}", "needs a conditional level and a declared condition"},
		"when without cond":    {"controller: optional\n      pam: {level: conditional, when: the token carries groups, format: printable_text}\n      identity_provider: not_applicable\n\n  - name: krateo.audit.actor_class", "controller: {level: optional, when: never}\n      pam: {level: conditional, when: the token carries groups, format: printable_text}\n      identity_provider: not_applicable\n\n  - name: krateo.audit.actor_class", "`when` goes with, and only with, conditional"},
		"markable, no marker":  {"action: {level: conditional, when: the token carries groups}", "action: {level: conditional, when: the token carries groups, markable: true}", "markable needs a marker"},
		"missing writer":       {"    writers: {request: {level: optional, not_when: repeated}, gateway: optional, action: optional, controller: not_applicable, pam: {level: required, markable: true, minimum: 1}, identity_provider: not_applicable}", "    writers: {request: {level: optional, not_when: repeated}, gateway: optional, action: optional, pam: {level: required, markable: true, minimum: 1}, identity_provider: not_applicable}", `no requirement for writer "controller"`},
		"asserted outside":     {"    asserted: true\n", "    asserted: false\n", "asserted keys, and only they"},
		"identity asserted":    {"    asserted: true\n", "    asserted: true\n    identity: true\n", "an asserted key is never identity"},
		"dangling replacement": {"replaced_by: krateo.audit.outcome", "replaced_by: krateo.audit.result", "is not a current key"},
		"duplicate key":        {"  - name: user.roles\n", "  - name: user.name\n", "(UserRoles): duplicate"},
		"no target mode":       {"    controller: at_least_one\n", "", `writer "controller" has no mode`},
		"unknown only_when":    {"    only_when: method_other\n", "    only_when: method_othr\n", `only_when "method_othr" is not a declared condition`},
		// A `when` with an unquoted comma splits into a second, unknown field.
		"unquoted comma in when":    {`when: "a successful, non-dry-run write"}`, `when: a successful, non-dry-run write}`, `requirement field "non-dry-run write" is not one of`},
		"unknown requirement field": {"controller: {level: optional, values: [kept_resource_policy, kept_existing_value, endpoint_not_allowed]}", "controller: {level: optional, values: [kept_resource_policy], colour: red}", `requirement field "colour" is not one of`},
		// v0.37.0: the condition a writer may name a key's marker under.
		"markable_when, not markable": {"markable: true, markable_when: user_access_person}", "markable_when: user_access_person}", "needs a markable key and a declared condition"},
		"unknown markable_when":       {"markable: true, markable_when: user_access_person}", "markable: true, markable_when: user_access_persn}", `markable_when "user_access_persn" needs a markable key and a declared condition`},
		// Per-action values (v0.9.0, audit#23): a closed set per krateo.action,
		// declared by every writer that may write the key, and by no other.
		"per-action and per-writer values":  {"request: {level: optional, actions: {authn.username.check:", "request: {level: optional, values: [x], actions: {authn.username.check:", "per-writer values and per-action values exclude each other"},
		"per-action and key-level values":   {"    go: CheckResult\n    type: string\n", "    go: CheckResult\n    type: string\n    values: [x]\n", "per-action values and key-level values exclude each other"},
		"per-action values on a non-string": {"    go: CheckResult\n    type: string\n", "    go: CheckResult\n    type: int\n", `key "krateo.audit.check_result": per-action values need a string key, not int`},
		"per-action values, a writer without": {"name_claimed_by_another]}}\n      gateway: not_applicable\n", "name_claimed_by_another]}}\n      gateway: optional\n",
			`key "krateo.audit.check_result", writer "gateway": every writer that may write a key with per-action values declares its own`},
		"per-action values on a writer that cannot write": {"name_claimed_by_another]}}\n      gateway: not_applicable\n", "name_claimed_by_another]}}\n      gateway: {level: not_applicable, actions: {gateway.mcp: [x]}}\n",
			`key "krateo.audit.check_result", writer "gateway": every writer that may write a key with per-action values declares its own`},
		"malformed action":            {"actions: {authn.username.check:", "actions: {Authn.UsernameCheck:", `action "Authn.UsernameCheck" is not a krateo.action literal`},
		"an action with an empty set": {"actions: {authn.username.check: [available, reserved, name_claimed, name_held_legacy, name_provisioned, name_bound, invalid, name_claimed_by_claimant, name_claimed_by_another]}", "actions: {authn.username.check: []}", `action "authn.username.check": an empty set`},
		"malformed per-action value":  {"authn.username.check: [available,", "authn.username.check: [Available,", `value "Available" is malformed`},
		"duplicate per-action value":  {"authn.username.check: [available,", "authn.username.check: [available, available,", `value "available" is malformed (lower_snake_case) or duplicate`},
		// Per-writer values: a closed set for every writer that may write the key, and for no other.
		"per-writer values, a writer without":             {"controller: {level: optional, values: [kept_resource_policy, kept_existing_value, endpoint_not_allowed]}", "controller: optional", `key "krateo.audit.denial_reason", writer "controller": every writer that may write`},
		"per-writer values on a writer that cannot write": {"      gateway: not_applicable\n      # The group service's refusals", "      gateway: {level: not_applicable, values: [x]}\n      # The group service's refusals", `writer "gateway": every writer that may write`},
		"per-writer and key-level values":                 {"    only_when: denied\n", "    only_when: denied\n    values: [x]\n", "per-writer values and key-level values exclude each other"},
		// Every other writer not_applicable: only the type rule can refuse it.
		"per-writer values on a non-string": {"replay_not_allowed]}}\n      identity_provider: not_applicable\n\n  - name: krateo.audit.check_result", "replay_not_allowed]}}\n      identity_provider: not_applicable\n\n  - name: x.int\n    go: XInt\n    type: int\n    semconv: none\n    description: d\n    writers: {request: not_applicable, gateway: not_applicable, action: not_applicable, controller: {level: optional, values: [one]}, pam: not_applicable, identity_provider: not_applicable}\n\n  - name: krateo.audit.check_result", `key "x.int": per-writer values need a string key, not int`},
		"malformed per-writer value":        {"values: [kept_resource_policy, kept_existing_value, endpoint_not_allowed]}", "values: [Kept-Resource-Policy]}", `value "Kept-Resource-Policy" is malformed`},
		"duplicate per-writer value":        {"values: [kept_resource_policy, kept_existing_value, endpoint_not_allowed]}", "values: [kept_resource_policy, kept_resource_policy, kept_existing_value]}", `value "kept_resource_policy" is malformed (lower_snake_case) or duplicate`},
		// a_b1 and a_b_1 are both well formed, and both make DenialReasonAB1.
		"two values, one constant":   {"values: [kept_resource_policy, kept_existing_value, endpoint_not_allowed]}", "values: [kept_resource_policy, a_b1, a_b_1]}", "both make the constant DenialReasonAB1"},
		"duplicate population scope": {"  - scope: github.com/krateo-platformops/authn/audit/controller\n", "  - scope: github.com/krateo-platformops/authn/audit\n", `population "github.com/krateo-platformops/authn/audit": duplicate scope`},
		// v0.6.0: not_when, credential_free, the int bounds, the new formats and the client prefix.
		"unknown not_when":            {"    not_when: denied\n", "    not_when: denid\n", `not_when "denid" is not a declared condition`},
		"not_when equal to only_when": {"    only_when: write\n    not_when: client_rejected\n", "    only_when: write\n    not_when: write\n", "only_when and not_when name the same condition"},
		"credential_free, no targets": {"credential_targets:\n  - {api_group: \"\", resource: secrets}\n  - {api_group: \"\", resource: serviceaccounts, subresource: token}\n  - {api_group: authentication.k8s.io, resource: tokenreviews}\n", "credential_targets: []\n", "credential_free with no credential_targets"},
		// v0.13.0: authorization_metadata, the authorization-bearing annotations and labels.
		"authorization annotation without a prefix": {"    key: authn.krateo.io/strategy\n", "    key: strategy\n", `authorization annotation "strategy": a qualified key (prefix/name), listed once`},
		"duplicate authorization annotation":        {"    key: authn.krateo.io/groups\n", "    key: authn.krateo.io/strategy\n", `authorization annotation "authn.krateo.io/strategy": a qualified key (prefix/name), listed once`},
		"authorization label without a prefix":      {"    key: authn.krateo.io/principal\n", "    key: principal\n", `authorization label "principal": a qualified key (prefix/name), listed once`},
		"duplicate authorization label":             {"    key: authn.krateo.io/username-label\n", "    key: authn.krateo.io/principal\n", `authorization label "authn.krateo.io/principal": a qualified key (prefix/name), listed once`},
		"authorization metadata of an unknown kind": {"  - kind: label\n    key: authn.krateo.io/principal\n", "  - kind: tag\n    key: authn.krateo.io/principal\n", `authorization metadata "authn.krateo.io/principal": kind "tag" is not annotation or label`},
		"authorization metadata without a reason":   {"    reason: the session's groups, which RBAC binds\n", "", `authorization annotation "authn.krateo.io/groups": a reason is required`},
		// v0.14.0: values_from, a closed set generated from authorization_metadata.
		"values_from an unknown list":              {"    values_from: authorization_metadata\n", "    values_from: populations\n", `key "krateo.audit.authorization_key": values_from "populations" is not authorization_metadata`},
		"values_from beside values":                {"    values_from: authorization_metadata\n", "    values_from: authorization_metadata\n    values: [x]\n", `key "krateo.audit.authorization_key": values_from needs a string key with no values of its own`},
		"values_from beside a writer's own values": {"check: kept_existing_value}\n", "check: kept_existing_value, values: [x]}\n", `key "krateo.audit.authorization_key": values_from needs a string key with no values of its own`},
		"values_from on a non-string":              {"    go: AuthorizationKey\n    type: string\n", "    go: AuthorizationKey\n    type: bool\n", `key "krateo.audit.authorization_key": values_from needs a string key with no values of its own`},
		"authorization metadata, a blank reason":   {"    reason: the session's groups, which RBAC binds\n", "    reason: \"  \\t \"\n", `authorization annotation "authn.krateo.io/groups": a reason is required`},
		"credential target, no resource":           {"  - {api_group: \"\", resource: secrets}\n", "  - {api_group: \"\"}\n", "a resource is required"},
		"duplicate credential target":              {"  - {api_group: \"\", resource: serviceaccounts, subresource: token}\n", "  - {api_group: \"\", resource: secrets}\n", "each target is listed once"},
		"unknown format":                           {"    format: sha256_hex\n", "    format: sha256\n", `unknown format "sha256"`},
		"format on an int":                         {"    minimum: 1\n", "    minimum: 1\n    format: uuid\n", "format uuid needs a string key or a list of strings, not int"},
		"format on a bool":                         {"    go: NoChange\n    type: bool\n", "    go: NoChange\n    type: bool\n    format: uuid\n", "format uuid needs a string key or a list of strings, not bool"},
		"minimum on a string":                      {"    format: opaque_id\n", "    format: opaque_id\n    minimum: 1\n", "minimum and less_than bound an int key, not string"},
		"less_than an unknown key":                 {"less_than: krateo.audit.client.confirmed_set.count", "less_than: krateo.audit.client.confirmed_set.size", `less_than "krateo.audit.client.confirmed_set.size" is not another int key`},
		"less_than a string key":                   {"less_than: krateo.audit.client.confirmed_set.count", "less_than: krateo.audit.client.confirmed_set.sha256", "is not another int key"},
		"less_than itself":                         {"less_than: krateo.audit.client.confirmed_set.count", "less_than: krateo.audit.client.confirmed_set.op", "is not another int key"},
		"client key not asserted":                  {"    asserted: true\n    values: [portal]\n", "    values: [portal]\n", "asserted keys, and only they, live under the prefixes"},
		"asserted key outside the prefixes":        {"  - name: krateo.audit.client.requested_at\n", "  - name: krateo.audit.requested_at\n", "asserted keys, and only they, live under the prefixes"},
		"an asserted key required":                 {"      request: {level: conditional, when: the record carries client provenance, check: client_provenance, not_when: repeated}\n", "      request: required\n", "an asserted key is never required"},
		"an asserted key marked":                   {"    values: [portal]\n", "    values: [portal]\n    marker: source\n", "an asserted key is never marked and never a target"},
		// v0.12.0: writer_keys, a writer's own target keys.
		"writer_keys repeats a shared target key":   {"  writer_keys:\n    request: [url.path]\n", "  writer_keys:\n    request: [server.address]\n", `target: writer "request"'s key "server.address" is unknown or already a target key of every writer`},
		"writer_keys names an unknown key":          {"  writer_keys:\n    request: [url.path]\n", "  writer_keys:\n    request: [url.paths]\n", `target: writer "request"'s key "url.paths" is unknown or already a target key of every writer`},
		"writer_keys, a key the writer can't write": {"  writer_keys:\n    request: [url.path]\n", "  writer_keys:\n    gateway: [url.path]\n", `target: writer "gateway"'s key "url.path" is one that writer cannot write`},
		"writer_keys names an unknown writer":       {"  writer_keys:\n    request: [url.path]\n", "  writer_keys:\n    requester: [url.path]\n", `target: writer_keys names unknown writer "requester"`},
	} {
		t.Run(name, func(t *testing.T) {
			bad := strings.Replace(src, m[0], m[1], 1)
			if bad == src {
				t.Fatalf("precondition: the mutation %q did not apply", m[0])
			}
			_, err := parse([]byte(bad))
			if err == nil {
				t.Fatalf("parse accepted the schema with %s", name)
			}
			if !strings.Contains(err.Error(), m[2]) {
				t.Errorf("parse refused it for another reason:\n got %v\nwant %q", err, m[2])
			}
		})
	}
}

// Every format schema/v1.yaml declares is documented in docs/schema.md, with
// its validator's name and, when it has one, its pattern; and the generator
// refuses a format that is unnamed, undescribed, repeated, unanchored or not
// a regular expression, and a key naming an undeclared format.
func TestFormatsAreDocumented(t *testing.T) {
	raw, err := os.ReadFile("../../schema/v1.yaml")
	if err != nil {
		t.Fatal(err)
	}
	s, err := parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Formats) == 0 {
		t.Fatal("schema/v1.yaml declares no format")
	}
	md, err := os.ReadFile("../../docs/schema.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := strings.Join(strings.Fields(string(md)), " ")
	for _, f := range s.Formats {
		if !strings.Contains(doc, "- `"+f.ID+"` (`audit.Valid"+f.Go+"`): "+strings.Join(strings.Fields(f.Description), " ")) {
			t.Errorf("docs/schema.md does not document format %s", f.ID)
		}
		if f.Pattern != "" && !strings.Contains(doc, "Pattern `"+f.Pattern+"`") {
			t.Errorf("docs/schema.md does not show format %s's pattern", f.ID)
		}
	}
	src := string(raw)
	// The mutations are built from the declared pattern, so no copy of it
	// lives here.
	var p string
	for _, f := range s.Formats {
		if f.ID == "opaque_id" {
			p = f.Pattern
		}
	}
	if p == "" {
		t.Fatal("precondition: opaque_id declares no pattern")
	}
	for name, m := range map[string][3]string{
		"undeclared format":  {"    format: opaque_id\n", "    format: opaque_idx\n", `unknown format "opaque_idx"`},
		"unanchored pattern": {"pattern: '" + p + "'", "pattern: '" + strings.TrimSuffix(strings.TrimPrefix(p, "^"), "$") + "'", "a pattern is anchored"},
		"bad pattern":        {"pattern: '" + p + "'", "pattern: '" + strings.Replace(p, "]", "", 1) + "'", `format "opaque_id": pattern:`},
		"repeated format":    {"  - id: rfc3339\n", "  - id: uuid\n", `format "uuid": id (lower_snake_case), go and description are required, and the id once`},
		"no description":     {"    description: an RFC 3339 timestamp, with or without fractional seconds.\n", "", `format "rfc3339": id (lower_snake_case), go and description are required`},
	} {
		t.Run(name, func(t *testing.T) {
			bad := strings.Replace(src, m[0], m[1], 1)
			if bad == src {
				t.Fatalf("precondition: the mutation %q did not apply", m[0])
			}
			if _, err := parse([]byte(bad)); err == nil || !strings.Contains(err.Error(), m[2]) {
				t.Errorf("parse: %v; want %q", err, m[2])
			}
		})
	}
}

// The doc shows the example regions of the examples file, and generate
// refuses a file whose regions are missing, unclosed, unknown or repeated.
func TestExampleRegions(t *testing.T) {
	src, err := os.ReadFile("../../contract_records_test.go")
	if err != nil {
		t.Fatal(err)
	}
	got, err := exampleRegions(src)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range exampleNames {
		if !strings.Contains(got[n], "audit.") || strings.HasPrefix(got[n], "\t") {
			t.Errorf("region %s is not dedented Go: %q", n, got[n])
		}
	}
	good := "x\n\t// schema.md: controller-emitter\n\t\ta\n\t// schema.md: end\n\t// schema.md: kept-deletion\n\tb\n\t// schema.md: end\n// schema.md: pruned-child\nc\n// schema.md: end\n"
	r, err := exampleRegions([]byte(good))
	if err != nil || r["controller-emitter"] != "a\n" || r["kept-deletion"] != "b\n" || r["pruned-child"] != "c\n" {
		t.Fatalf("regions of a good file: %q, %v", r, err)
	}
	for name, bad := range map[string]string{
		"missing":   strings.Replace(good, "// schema.md: pruned-child\nc\n// schema.md: end\n", "", 1),
		"unclosed":  strings.TrimSuffix(good, "// schema.md: end\n"),
		"unknown":   strings.Replace(good, "pruned-child", "pruned-kid", 1),
		"repeated":  good + "// schema.md: kept-deletion\nd\n// schema.md: end\n",
		"nested":    strings.Replace(good, "\t\ta\n", "\t\ta\n// schema.md: kept-deletion\n", 1),
		"stray end": "// schema.md: end\n" + good,
	} {
		if bad == good {
			t.Fatalf("%s: precondition: the mutation did not apply", name)
		}
		if _, err := exampleRegions([]byte(bad)); err == nil {
			t.Errorf("%s: exampleRegions accepted it", name)
		}
	}
}

// The generated file carries `#nosec G101` on exactly the string constants
// whose name gosec's G101 name pattern matches (DenialReasonPerUserCredentialRef
// among them), each with its reason on the line, and on no other line: no
// block-level directive suppresses a finding it was not written for.
func TestRender_NosecG101OnlyWhereTheNameMatches(t *testing.T) {
	raw, err := os.ReadFile("../../schema_gen.go")
	if err != nil {
		t.Fatal(err)
	}
	constLine := regexp.MustCompile(`^\t([A-Z][A-Za-z0-9]*)(?: [A-Z][A-Za-z]*)? = "`)
	var marked, consts int
	for i, line := range strings.Split(string(raw), "\n") {
		has := strings.Contains(line, "#nosec G101")
		m := constLine.FindStringSubmatch(line)
		if m == nil {
			if has {
				t.Errorf("schema_gen.go:%d: #nosec G101 off a constant's line: %s", i+1, line)
			}
			continue
		}
		consts++
		want := g101Name.MatchString(m[1])
		if has != want {
			t.Errorf("schema_gen.go:%d: %s: directive %v, want %v", i+1, m[1], has, want)
		}
		if has {
			marked++
			if !strings.HasSuffix(line, "// #nosec G101 -- a name schema/v1.yaml declares, never a credential") {
				t.Errorf("schema_gen.go:%d: the directive has no reason: %s", i+1, line)
			}
		}
	}
	if marked == 0 || marked == consts {
		t.Errorf("%d of %d constants marked: the arm needs both kinds", marked, consts)
	}
	if !strings.Contains(string(raw), `DenialReasonPerUserCredentialRef = "per_user_credential_ref" // #nosec G101`) {
		t.Error("DenialReasonPerUserCredentialRef, the constant gosec reports, has no directive")
	}
}

// A key may be declared once per kind: the same key as an annotation AND as a
// label is two entries, accepted, and each list carries it. Only the same key
// twice in one kind is refused (TestParse_Refuses).
func TestParse_AuthorizationMetadataSameKeyInBothKinds(t *testing.T) {
	raw, err := os.ReadFile("../../schema/v1.yaml")
	if err != nil {
		t.Fatal(err)
	}
	const anchor = "authorization_metadata:\n"
	const both = "  - kind: label\n    key: authn.krateo.io/groups\n    reason: the same key as a label\n"
	src := strings.Replace(string(raw), anchor, anchor+both, 1)
	if src == string(raw) {
		t.Fatal("precondition: no authorization_metadata list")
	}
	s, err := parse([]byte(src))
	if err != nil {
		t.Fatalf("parse refused a key declared once as an annotation and once as a label: %v", err)
	}
	for _, kind := range []string{"annotation", "label"} {
		if !slices.Contains(s.authorizationKeys(kind), "authn.krateo.io/groups") {
			t.Errorf("the %s list does not carry the key declared in both kinds: %v", kind, s.authorizationKeys(kind))
		}
	}
}

// values_from authorization_metadata is every entry as <kind>:<key>, in
// schema order, and follows the list: a label added to it joins the set, and
// one key declared as both kinds is two values.
func TestParse_ValuesFromFollowsTheMetadata(t *testing.T) {
	raw, err := os.ReadFile("../../schema/v1.yaml")
	if err != nil {
		t.Fatal(err)
	}
	values := func(src string) []string {
		t.Helper()
		s, err := parse([]byte(src))
		if err != nil {
			t.Fatal(err)
		}
		return s.key("krateo.audit.authorization_key").Values
	}
	want := []string{"annotation:authn.krateo.io/strategy", "annotation:authn.krateo.io/groups", "annotation:authn.krateo.io/username",
		"label:authn.krateo.io/principal", "label:authn.krateo.io/username-label"}
	if got := values(string(raw)); !slices.Equal(got, want) {
		t.Errorf("values %v, want %v", got, want)
	}
	const anchor = "authorization_metadata:\n"
	added := strings.Replace(string(raw), anchor, anchor+"  - kind: label\n    key: authn.krateo.io/groups\n    reason: the same key as a label\n", 1)
	if got := values(added); !slices.Equal(got, append([]string{"label:authn.krateo.io/groups"}, want...)) {
		t.Errorf("a label added: values %v", got)
	}
}

// A schema whose authorization metadata has no label, or no annotation, is
// refused: AuthorizationLabels and AuthorizationAnnotations are never empty.
func TestParse_AuthorizationMetadataDeclaresBothKinds(t *testing.T) {
	raw, err := os.ReadFile("../../schema/v1.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for kind, other := range map[string]string{"label": "annotation", "annotation": "label"} {
		bad := strings.ReplaceAll(string(raw), "  - kind: "+kind+"\n", "  - kind: "+other+"\n")
		if bad == string(raw) {
			t.Fatalf("precondition: no %s declared", kind)
		}
		_, err := parse([]byte(bad))
		if err == nil || !strings.Contains(err.Error(), "declares no annotation or no label") {
			t.Errorf("no %s: err = %v", kind, err)
		}
	}
}

// A replaced key may take a writer out, and only that: not_applicable or
// not_established for a declared writer (v0.19.0).
func TestParse_ReplacedKeyWriterOverrides(t *testing.T) {
	raw, err := os.ReadFile("../../schema/v1.yaml")
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	const old = "    replaced_by: krateo.audit.object_ref.resource\n    writers: {pam: not_applicable, identity_provider: not_applicable}\n"
	if !strings.Contains(src, old) {
		t.Fatal("precondition: k8s.resource.resource carries its pam override")
	}
	for name, m := range map[string]struct{ with, err string }{
		"not_established holds": {"    replaced_by: krateo.audit.object_ref.resource\n    writers: {pam: not_established, identity_provider: not_applicable}\n", ""},
		"two writers hold":      {"    replaced_by: krateo.audit.object_ref.resource\n    writers: {pam: not_applicable, gateway: not_applicable, identity_provider: not_applicable}\n", ""},
		"a required override":   {"    replaced_by: krateo.audit.object_ref.resource\n    writers: {pam: required, identity_provider: not_applicable}\n", "may only override a writer to not_applicable or not_established"},
		"an optional override":  {"    replaced_by: krateo.audit.object_ref.resource\n    writers: {pam: optional, identity_provider: not_applicable}\n", "may only override a writer to not_applicable or not_established"},
		"a markable override":   {"    replaced_by: krateo.audit.object_ref.resource\n    writers: {pam: {level: not_applicable, markable: true}, identity_provider: not_applicable}\n", "may only override a writer to not_applicable or not_established"},
		"an only_when override": {"    replaced_by: krateo.audit.object_ref.resource\n    writers: {pam: {level: not_applicable, only_when: denied}, identity_provider: not_applicable}\n", "may only override a writer to not_applicable or not_established"},
		"an unknown writer":     {"    replaced_by: krateo.audit.object_ref.resource\n    writers: {pamm: not_applicable}\n", `names unknown writer "pamm"`},
	} {
		t.Run(name, func(t *testing.T) {
			s, err := parse([]byte(strings.Replace(src, old, m.with, 1)))
			if m.err == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), m.err) {
				t.Fatalf("got %v, want %q", err, m.err)
			}
			_ = s
		})
	}
	// The override holds, and only for the named writer: the replaced key keeps
	// its replacement's levels for every other writer.
	s := parseSchema(t, src)
	for _, k := range s.Keys {
		if k.ReplacedBy == "" {
			continue
		}
		got := s.requirementsOf(k)
		for _, w := range s.Writers {
			repl := s.key(k.ReplacedBy).Writers[w.ID].Level
			want := "optional"
			if repl == "not_applicable" || repl == "not_established" || w.ID == "pam" || w.ID == "identity_provider" {
				want = repl
				if w.ID == "pam" || w.ID == "identity_provider" { // the override: a deprecated key is never written by them
					want = "not_applicable"
				}
			}
			if got[w.ID].Level != want {
				t.Errorf("%s, writer %s: level %q, want %q", k.Name, w.ID, got[w.ID].Level, want)
			}
		}
	}
}

// A writer's own only_when (v0.19.0) and the standalone markers.
func TestParse_WriterOnlyWhenAndStandaloneMarkers(t *testing.T) {
	raw, err := os.ReadFile("../../schema/v1.yaml")
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	const good = "check: pam_delegated, only_when: denied, format: printable_text}"
	if !strings.Contains(src, good) {
		t.Fatal("precondition: pam's on_behalf_of carries its own only_when")
	}
	for name, m := range map[string]struct{ from, to, err string }{
		"an unknown condition": {good, "check: pam_delegated, only_when: denid, format: printable_text}", `only_when "denid" is not a declared condition`},
		"a duplicate marker":   {"  - id: writer\n", "  - id: actor\n", "malformed, duplicate or undescribed"},
	} {
		t.Run(name, func(t *testing.T) {
			bad := strings.Replace(src, m.from, m.to, 1)
			if bad == src {
				t.Fatalf("precondition: mutation %q does not apply", name)
			}
			_, err := parse([]byte(bad))
			if err == nil {
				t.Fatal("parse accepted it")
			}
			if m.err != "" && !strings.Contains(err.Error(), m.err) {
				t.Errorf("got %v, want %q", err, m.err)
			}
		})
	}
}

// v0.19.0: the language that holds a strict writer, a writer's own format and
// bounds, a marker limited to some writers, and the scope rule.
func TestParse_StrictWriterFormatBoundsMarkersAndScopes(t *testing.T) {
	raw, err := os.ReadFile("../../schema/v1.yaml")
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	for name, m := range map[string]struct{ from, to, err string }{
		"a writer format that is not declared":         {"pam: {level: required, markable: true, format: printable_text}", "pam: {level: required, markable: true, format: printable_txt}", `format "printable_txt" is not a declared format`},
		"a writer format on an int key":                {"pam: {level: conditional, when: the record is a request or a close, check: pam_timed}", "pam: {level: conditional, when: the record is a request or a close, check: pam_timed, format: printable_text}", "is not a declared format of a string key"},
		"a writer bound on a string key":               {"pam: {level: conditional, when: the header was sent, format: printable_text}", "pam: {level: conditional, when: the header was sent, format: printable_text, minimum: 1}", "bound an int key"},
		"a minimum above the maximum":                  {"minimum: 100, maximum: 599", "minimum: 600, maximum: 599", "is above maximum"},
		"a marker_only writer that does not exist":     {"    marker_only: [pam]\n    description: >-\n      The addressed subresource", "    marker_only: [pamm]\n    description: >-\n      The addressed subresource", `marker_only names unknown writer "pamm"`},
		"a standalone only writer that is unknown":     {"    only: [pam]\n    description: >-\n      the record carries keys of a writer", "    only: [pamm]\n    description: >-\n      the record carries keys of a writer", `only names unknown writer "pamm"`},
		"a scope outside the organisations":            {"  - scope: github.com/krateo-platformops/snowplow/audit\n", "  - scope: github.com/someone-else/snowplow/audit\n", "a scope is a module path under one of"},
		"a historical scope inside the rule":           {"    historical: true\n", "", "a scope is a module path under one of"},
		"a replaced key override with a writer format": {"    replaced_by: krateo.audit.object_ref.resource\n    writers: {pam: not_applicable, identity_provider: not_applicable}\n", "    replaced_by: krateo.audit.object_ref.resource\n    writers: {pam: {level: not_applicable, format: dns_label}, identity_provider: not_applicable}\n", "may only override a writer to not_applicable or not_established"},
		"a replaced key override with a bound":         {"    replaced_by: krateo.audit.object_ref.resource\n    writers: {pam: not_applicable, identity_provider: not_applicable}\n", "    replaced_by: krateo.audit.object_ref.resource\n    writers: {pam: {level: not_applicable, minimum: 1}, identity_provider: not_applicable}\n", "may only override a writer to not_applicable or not_established"},
	} {
		t.Run(name, func(t *testing.T) {
			bad := strings.Replace(src, m.from, m.to, 1)
			if bad == src {
				t.Fatalf("precondition: mutation %q does not apply", name)
			}
			_, err := parse([]byte(bad))
			if err == nil {
				t.Fatal("parse accepted it")
			}
			if !strings.Contains(err.Error(), m.err) {
				t.Errorf("got %v, want %q", err, m.err)
			}
		})
	}
	// The control: the schema itself parses, with pam strict and the rule in force.
	s := parseSchema(t, src)
	strict := 0
	for _, w := range s.Writers {
		if w.StrictEmit {
			strict++
			if w.ID != "pam" && w.ID != "identity_provider" {
				t.Errorf("writer %s is strict", w.ID)
			}
		}
	}
	if strict != 2 || len(s.ScopeOrgs) == 0 {
		t.Errorf("strict writers %d, scope orgs %v", strict, s.ScopeOrgs)
	}
}
