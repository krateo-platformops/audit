// Command schemagen generates, from schema/v1.yaml, schema_gen.go (the key
// constants and the checker's rule table) and docs/schema.md (the record
// contract, key by key, with the example records it copies from the Go file
// named by -examples). It runs through `go generate` in the module root;
// TestGeneratedFilesAreCurrent fails when a committed file is not what this
// command produces.
//
// It is the only place the module parses YAML, so the audit package itself
// depends on the OpenTelemetry APIs alone.
package main

import (
	"bytes"
	"flag"
	"fmt"
	"go/format"
	"maps"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"text/template"

	"go.yaml.in/yaml/v3"
)

func main() {
	in := flag.String("in", "schema/v1.yaml", "schema file")
	out := flag.String("out", "schema_gen.go", "generated Go file")
	doc := flag.String("doc", "docs/schema.md", "generated record contract")
	examples := flag.String("examples", "contract_records_test.go", "Go file holding the example records docs/schema.md shows")
	flag.Parse()

	src, md, err := generate(*in, *examples)
	// Both outputs are committed, world-readable source files: they hold no
	// secret, so they get the mode every other source file has.
	if err == nil {
		err = os.WriteFile(*out, src, 0o644) // #nosec G306 -- generated source file, committed to git
	}
	if err == nil {
		err = os.WriteFile(*doc, md, 0o644) // #nosec G306 -- generated documentation, committed to git
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "schemagen:", err)
		os.Exit(1)
	}
}

// generate reads the schema at path and the example records at examples,
// validates them and returns the Go source and the Markdown contract.
func generate(path, examples string) (src, md []byte, err error) {
	raw, err := os.ReadFile(path) // #nosec G304,G703 -- the schema file go generate names with -in is this tool's input
	if err != nil {
		return nil, nil, err
	}
	s, err := parse(raw)
	if err != nil {
		return nil, nil, err
	}
	ex, err := os.ReadFile(examples) // #nosec G304,G703 -- the examples file go generate names with -examples is this tool's input
	if err != nil {
		return nil, nil, err
	}
	regions, err := exampleRegions(ex)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", examples, err)
	}
	if src, err = render(s); err != nil {
		return nil, nil, err
	}
	return src, renderDoc(s, regions), nil
}

type schema struct {
	Updated           string             `yaml:"updated"`
	SchemaVersion     string             `yaml:"schema_version"`
	EventName         string             `yaml:"event_name"`
	Writers           []writer           `yaml:"writers"`
	Conditions        []condition        `yaml:"conditions"`
	Formats           []valueFormat      `yaml:"formats"`
	Target            target             `yaml:"target"`
	CredentialTargets []credentialTarget `yaml:"credential_targets"`
	// AuthorizationMetadata are the authorization-bearing annotations and
	// labels: content, as the AUDIT-4 ruling counts it.
	AuthorizationMetadata []authorizationKey `yaml:"authorization_metadata"`
	// StandaloneMarkers are markers no key owns: a gap of the record as a
	// whole (v0.19.0: a pam record written without the pam writer).
	StandaloneMarkers []standaloneMarker `yaml:"standalone_markers"`
	// ScopeOrgs are the organisations whose module paths may declare a
	// population scope (v0.19.0): a scope is <org>/<module>/audit, and a
	// population that is not is marked historical.
	ScopeOrgs      []string     `yaml:"scope_orgs"`
	Populations    []population `yaml:"populations"`
	LegacyControls []population `yaml:"legacy_controls"`
	Keys           []key        `yaml:"keys"`
}

// standaloneMarker is a marker that belongs to no key.
type standaloneMarker struct {
	ID          string `yaml:"id"`
	Description string `yaml:"description"`
	// Only lists the writers whose records may carry the marker; none means
	// every writer's.
	Only []string `yaml:"only"`
}

// authorizationKey is one authorization-bearing annotation or label.
type authorizationKey struct {
	Kind   string `yaml:"kind"`
	Key    string `yaml:"key"`
	Reason string `yaml:"reason"`
}

// valuesFromAuthorizationMetadata is the one list a key's values_from may
// name.
const valuesFromAuthorizationMetadata = "authorization_metadata"

// authorizationValues is every authorization_metadata entry as
// <kind>:<key>, in schema order: the closed set of a key with values_from
// authorization_metadata.
func (s *schema) authorizationValues() []string {
	out := make([]string, 0, len(s.AuthorizationMetadata))
	for _, a := range s.AuthorizationMetadata {
		out = append(out, a.Kind+":"+a.Key)
	}
	return out
}

// authorizationKeys returns the keys of kind k, in schema order.
func (s *schema) authorizationKeys(k string) []string {
	var out []string
	for _, a := range s.AuthorizationMetadata {
		if a.Kind == k {
			out = append(out, a.Key)
		}
	}
	return out
}

// credentialTarget is a Kubernetes target that carries a credential: a key
// marked credential_free is never written on a record naming it.
type credentialTarget struct {
	APIGroup    string `yaml:"api_group"`
	Resource    string `yaml:"resource"`
	Subresource string `yaml:"subresource"`
}

type writer struct {
	ID          string `yaml:"id"`
	Code        string `yaml:"code"`
	Go          string `yaml:"go"`
	Description string `yaml:"description"`
	// StrictEmit makes Emit never write a value its own Check would refuse
	// for this writer (v0.19.0): it omits the value and marks the gap, and
	// builds the LogRecord body from the record instead of Event.Message.
	StrictEmit bool `yaml:"strict_emit"`
	// ActionScoped says the writer's records carry only the krateo.action
	// literals it declares in per-action closed sets (v0.19.0): an Emitter
	// that names no writer does not count it among the writers a record of
	// another action may belong to.
	ActionScoped bool `yaml:"action_scoped"`
	// Actions are the krateo.action literals the writer's records may carry
	// (v0.27.0), for a writer whose closed list is not held through a
	// per-action set of a key (as pam's is, through record_phase). Check
	// reports any other action as bad-enum on krateo.action.
	Actions []string `yaml:"actions"`
}

type condition struct {
	ID          string `yaml:"id"`
	Go          string `yaml:"go"`
	Description string `yaml:"description"`
}

// valueFormat is a value format a key may declare. Pattern, when set, is the
// whole rule (RE2, matched against the whole value); otherwise format.go has
// the rule.
type valueFormat struct {
	ID          string `yaml:"id"`
	Go          string `yaml:"go"`
	Pattern     string `yaml:"pattern"`
	Description string `yaml:"description"`
}

type target struct {
	Marker  string            `yaml:"marker"`
	Keys    []string          `yaml:"keys"`
	Writers map[string]string `yaml:"writers"`
	// WriterKeys are target keys of one writer only (url.path, the request
	// writer's non-resource path).
	WriterKeys map[string][]string `yaml:"writer_keys"`
}

type population struct {
	Scope  string `yaml:"scope"`
	Writer string `yaml:"writer"`
	Who    string `yaml:"who"`
	// Note is how a reader selects the population's rows, when that is not
	// obvious from the scope; docs/schema.md shows it under the table.
	Note string `yaml:"note"`
	// Historical marks a scope that is not <org>/<module>/audit and is kept
	// so its rows stay selectable.
	Historical bool `yaml:"historical"`
}

type key struct {
	Name    string   `yaml:"name"`
	Go      string   `yaml:"go"`
	Type    string   `yaml:"type"`
	Semconv string   `yaml:"semconv"`
	Values  []string `yaml:"values"`
	// ValuesFrom generates the key's closed set from a schema list instead of
	// listing it: "authorization_metadata" is each entry as <kind>:<key>
	// (v0.14.0, krateo.audit.authorization_key).
	ValuesFrom string `yaml:"values_from"`
	Format     string `yaml:"format"`
	Marker     string `yaml:"marker"`
	// MarkerOnly lists the writers whose records may carry the key's marker in
	// krateo.audit.incomplete (v0.19.0); none means every writer's.
	MarkerOnly []string `yaml:"marker_only"`
	Identity   bool     `yaml:"identity"`
	Asserted   bool     `yaml:"asserted"`
	ReplacedBy string   `yaml:"replaced_by"`
	DualWrite  *bool    `yaml:"dual_write"`
	OnlyWhen   string   `yaml:"only_when"`
	NotWhen    string   `yaml:"not_when"`
	// CredentialFree: never written on a record whose Kubernetes target is a
	// credential target.
	CredentialFree bool `yaml:"credential_free"`
	// Minimum and LessThan bound an int key: from below, and by another int
	// key of the same record.
	Minimum  *int64 `yaml:"minimum"`
	LessThan string `yaml:"less_than"`
	// MaxItems bounds a string list from above, and EmptyList lets it be
	// empty (v0.33.0): an empty list then says "none", never "not known".
	MaxItems    int                    `yaml:"max_items"`
	EmptyList   bool                   `yaml:"empty_list"`
	Description string                 `yaml:"description"`
	Writers     map[string]requirement `yaml:"writers"`
}

// DualWrites reports whether Emit writes k beside its replacement: a replaced
// key is, unless it says dual_write: false.
func (k key) DualWrites() bool { return k.ReplacedBy != "" && (k.DualWrite == nil || *k.DualWrite) }

// requirement is a scalar level ("required") or a mapping
// ({level: conditional, when: ..., check: ..., markable: true, values: [...]},
// or {level: optional, actions: {<krateo.action>: [...]}}).
type requirement struct {
	Level    string   `yaml:"level"`
	When     string   `yaml:"when"`
	Check    string   `yaml:"check"`
	Markable bool     `yaml:"markable"`
	Values   []string `yaml:"values"`
	// MarkableWhen is the condition this writer may name the key's marker
	// under, and only under (v0.37.0). None means wherever the key is markable.
	MarkableWhen string `yaml:"markable_when"`
	// OnlyWhen is a condition this writer may write the key under, and only
	// under (v0.19.0): the key's own only_when holds for every writer, this
	// one for this writer alone. Check reports the key anywhere else as
	// unexpected.
	OnlyWhen string `yaml:"only_when"`
	// NotWhen is a condition this writer never writes the key under
	// (v0.19.0), beside the key's own not_when.
	NotWhen string `yaml:"not_when"`
	// Format, Minimum and Maximum are this writer's own value rules for the
	// key, beside the key's (v0.19.0): a stricter format, a bound.
	Format  string `yaml:"format"`
	Minimum *int64 `yaml:"minimum"`
	Maximum *int64 `yaml:"maximum"`
	// Actions is the closed set per krateo.action: the values this writer
	// may write on a record of that action (krateo.audit.check_result).
	Actions map[string][]string `yaml:"actions"`
}

// requirementFields are the fields a requirement mapping may have. Decoding
// the mapping by hand loses the decoder's KnownFields, so UnmarshalYAML checks
// them itself: an unquoted comma in a flow mapping's `when` silently starts a
// new, unknown field ({when: a, b} is when "a" and a field "b").
var requirementFields = []string{"level", "when", "check", "markable", "markable_when", "values", "only_when", "not_when", "format", "minimum", "maximum", "actions"}

func (r *requirement) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		r.Level = n.Value
		return nil
	}
	if n.Kind == yaml.MappingNode {
		for i := 0; i < len(n.Content); i += 2 {
			if f := n.Content[i].Value; !slices.Contains(requirementFields, f) {
				return fmt.Errorf("line %d: requirement field %q is not one of %v (a `when` with a comma must be quoted)", n.Content[i].Line, f, requirementFields)
			}
		}
	}
	type plain requirement
	var p plain
	if err := n.Decode(&p); err != nil {
		return err
	}
	*r = requirement(p)
	return nil
}

var (
	levels   = map[string]string{"required": "LevelRequired", "conditional": "LevelConditional", "optional": "LevelOptional", "not_established": "LevelNotEstablished", "not_applicable": "LevelNotApplicable"}
	types    = map[string]string{"string": "TypeString", "string[]": "TypeStringSlice", "bool": "TypeBool", "int": "TypeInt"}
	semconvs = []string{"stable", "development", "deprecated", "none"}
	// qualifiedKey is a prefixed Kubernetes annotation or label key: a DNS
	// subdomain, a slash, a name. Only a prefixed key can be one a component
	// owns.
	qualifiedKey = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?/[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$`)
	// assertedPrefixes are where the asserted keys live, and only they: a
	// header the gateway saw, and the provenance a client sent the writer.
	assertedPrefixes = []string{"krateo.audit.asserted.", "krateo.audit.client."}
	modes            = map[string]string{"exactly_one": "TargetExactlyOne", "at_least_one": "TargetAtLeastOne", "none": "TargetNone"}
	goIdent          = regexp.MustCompile(`^[A-Z][A-Za-z0-9]*$`)
	markerName       = regexp.MustCompile(`^[a-z][a-z_]*$`)
	valueName        = regexp.MustCompile(`^([a-z][a-z0-9]*(_[a-z0-9]+)*|_OTHER)$`)
	// actionName is a krateo.action literal: dot-separated words, each
	// starting with a lowercase letter (authn.username.check, call.dryRun,
	// debug.shadowParity).
	actionName = regexp.MustCompile(`^[a-z][A-Za-z0-9_]*(\.[a-z][A-Za-z0-9_]*)*$`)
)

func parse(raw []byte) (*schema, error) {
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	var s schema
	if err := dec.Decode(&s); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	if err := s.validate(); err != nil {
		return nil, err
	}
	return &s, nil
}

func (s *schema) validate() error {
	if s.SchemaVersion == "" || s.EventName == "" || s.Updated == "" {
		return fmt.Errorf("updated, schema_version and event_name are required")
	}
	writerIDs := map[string]bool{}
	for _, w := range s.Writers {
		if w.ID == "" || !goIdent.MatchString(w.Go) || w.Description == "" {
			return fmt.Errorf("writer %q: id, go and description are required", w.ID)
		}
		if writerIDs[w.ID] {
			return fmt.Errorf("writer %q: duplicate", w.ID)
		}
		writerIDs[w.ID] = true
		seenActions := map[string]bool{}
		for _, a := range w.Actions {
			if !actionName.MatchString(a) || seenActions[a] {
				return fmt.Errorf("writer %q: action %q is not a krateo.action literal, or is listed twice", w.ID, a)
			}
			seenActions[a] = true
		}
	}
	formatIDs := map[string]bool{}
	for _, f := range s.Formats {
		if !valueName.MatchString(f.ID) || !goIdent.MatchString(f.Go) || f.Description == "" || formatIDs[f.ID] {
			return fmt.Errorf("format %q: id (lower_snake_case), go and description are required, and the id once", f.ID)
		}
		formatIDs[f.ID] = true
		if f.Pattern != "" {
			if !strings.HasPrefix(f.Pattern, "^") || !strings.HasSuffix(f.Pattern, "$") {
				return fmt.Errorf("format %q: a pattern is anchored, ^...$, so it matches the whole value", f.ID)
			}
			if _, err := regexp.Compile(f.Pattern); err != nil {
				return fmt.Errorf("format %q: pattern: %w", f.ID, err)
			}
		}
	}
	condIDs := map[string]bool{}
	for _, c := range s.Conditions {
		if c.ID == "" || !goIdent.MatchString(c.Go) || c.Description == "" {
			return fmt.Errorf("condition %q: id, go and description are required", c.ID)
		}
		condIDs[c.ID] = true
	}

	names := map[string]*key{}
	goNames := map[string]bool{}
	markers := map[string]bool{}
	for i := range s.Keys {
		k := &s.Keys[i]
		if k.Name == "" || !goIdent.MatchString(k.Go) || k.Description == "" {
			return fmt.Errorf("key %q: name, go and description are required", k.Name)
		}
		if names[k.Name] != nil || goNames[k.Go] {
			return fmt.Errorf("key %q (%s): duplicate", k.Name, k.Go)
		}
		names[k.Name], goNames[k.Go] = k, true
		if _, ok := types[k.Type]; !ok {
			return fmt.Errorf("key %q: unknown type %q", k.Name, k.Type)
		}
		if !slices.Contains(semconvs, k.Semconv) {
			return fmt.Errorf("key %q: semconv %q is not one of %v", k.Name, k.Semconv, semconvs)
		}
		if k.Format != "" && !slices.ContainsFunc(s.Formats, func(f valueFormat) bool { return f.ID == k.Format }) {
			return fmt.Errorf("key %q: unknown format %q", k.Name, k.Format)
		}
		if k.Identity && k.Asserted {
			return fmt.Errorf("key %q: an asserted key is never identity", k.Name)
		}
		if k.Asserted != slices.ContainsFunc(assertedPrefixes, func(p string) bool { return strings.HasPrefix(k.Name, p) }) {
			return fmt.Errorf("key %q: asserted keys, and only they, live under the prefixes %v", k.Name, assertedPrefixes)
		}
		if k.Asserted && (k.Marker != "" || slices.Contains(s.Target.Keys, k.Name)) {
			return fmt.Errorf("key %q: an asserted key is never marked and never a target", k.Name)
		}
		// Of a list, every entry has the format: Check applies it to each one.
		if k.Format != "" && k.Type != "string" && k.Type != "string[]" {
			return fmt.Errorf("key %q: format %s needs a string key or a list of strings, not %s", k.Name, k.Format, k.Type)
		}
		if (k.Minimum != nil || k.LessThan != "") && k.Type != "int" {
			return fmt.Errorf("key %q: minimum and less_than bound an int key, not %s", k.Name, k.Type)
		}
		if (k.MaxItems != 0 || k.EmptyList) && k.Type != "string[]" {
			return fmt.Errorf("key %q: max_items and empty_list belong to a string list, not %s", k.Name, k.Type)
		}
		if k.MaxItems < 0 {
			return fmt.Errorf("key %q: max_items is negative", k.Name)
		}
		if k.NotWhen != "" && !condIDs[k.NotWhen] {
			return fmt.Errorf("key %q: not_when %q is not a declared condition", k.Name, k.NotWhen)
		}
		if k.NotWhen != "" && k.NotWhen == k.OnlyWhen {
			return fmt.Errorf("key %q: only_when and not_when name the same condition, so the key is never allowed", k.Name)
		}
		if k.CredentialFree && len(s.CredentialTargets) == 0 {
			return fmt.Errorf("key %q: credential_free with no credential_targets", k.Name)
		}
		if len(k.Values) > 0 && k.Type != "string" && k.Type != "bool" {
			return fmt.Errorf("key %q: values need a string or bool key", k.Name)
		}
		if k.ValuesFrom != "" {
			if k.ValuesFrom != valuesFromAuthorizationMetadata {
				return fmt.Errorf("key %q: values_from %q is not %s", k.Name, k.ValuesFrom, valuesFromAuthorizationMetadata)
			}
			if k.Type != "string" || len(k.Values) > 0 || slices.ContainsFunc(slices.Collect(maps.Values(k.Writers)), func(r requirement) bool { return r.Values != nil || r.Actions != nil }) {
				return fmt.Errorf("key %q: values_from needs a string key with no values of its own", k.Name)
			}
		}
		if len(k.MarkerOnly) > 0 {
			if k.Marker == "" {
				return fmt.Errorf("key %q: marker_only needs a marker", k.Name)
			}
			for _, w := range k.MarkerOnly {
				if !writerIDs[w] {
					return fmt.Errorf("key %q: marker_only names unknown writer %q", k.Name, w)
				}
			}
		}
		if k.Marker != "" {
			if !markerName.MatchString(k.Marker) || markers[k.Marker] {
				return fmt.Errorf("key %q: marker %q is malformed or duplicate", k.Name, k.Marker)
			}
			markers[k.Marker] = true
		}
		if k.DualWrite != nil && k.ReplacedBy == "" {
			return fmt.Errorf("key %q: dual_write goes with, and only with, replaced_by", k.Name)
		}
		if k.OnlyWhen != "" && !condIDs[k.OnlyWhen] {
			return fmt.Errorf("key %q: only_when %q is not a declared condition", k.Name, k.OnlyWhen)
		}
		if k.ReplacedBy != "" {
			// A replaced key takes its replacement's writer levels. It may
			// only take a writer out: name the writer not_applicable or
			// not_established, which then holds for the replaced key alone.
			for _, w := range slices.Sorted(maps.Keys(k.Writers)) {
				r := k.Writers[w]
				if !writerIDs[w] {
					return fmt.Errorf("key %q: a replaced key's override names unknown writer %q", k.Name, w)
				}
				if (r.Level != "not_applicable" && r.Level != "not_established") || r.When != "" || r.Check != "" || r.Markable || r.MarkableWhen != "" || r.Values != nil || r.Actions != nil || r.OnlyWhen != "" || r.NotWhen != "" || r.Format != "" || r.Minimum != nil || r.Maximum != nil {
					return fmt.Errorf("key %q: a replaced key takes its replacement's writer levels; it may only override a writer to not_applicable or not_established", k.Name)
				}
			}
			continue
		}
		if err := k.validateWriterValues(s.Writers); err != nil {
			return err
		}
		for _, w := range s.Writers {
			r := k.Writers[w.ID]
			if r.Format != "" && ((k.Type != "string" && k.Type != "string[]") || !slices.ContainsFunc(s.Formats, func(f valueFormat) bool { return f.ID == r.Format })) {
				return fmt.Errorf("key %q, writer %q: format %q is not a declared format of a string key", k.Name, w.ID, r.Format)
			}
			if (r.Minimum != nil || r.Maximum != nil) && k.Type != "int" {
				return fmt.Errorf("key %q, writer %q: minimum and maximum bound an int key, not %s", k.Name, w.ID, k.Type)
			}
			if r.Minimum != nil && r.Maximum != nil && *r.Minimum > *r.Maximum {
				return fmt.Errorf("key %q, writer %q: minimum %d is above maximum %d", k.Name, w.ID, *r.Minimum, *r.Maximum)
			}
			if r.NotWhen != "" {
				if !condIDs[r.NotWhen] {
					return fmt.Errorf("key %q, writer %q: not_when %q is not a declared condition", k.Name, w.ID, r.NotWhen)
				}
				if r.Level == "not_applicable" || r.Level == "not_established" || r.NotWhen == k.OnlyWhen || r.NotWhen == k.NotWhen || r.NotWhen == r.OnlyWhen {
					return fmt.Errorf("key %q, writer %q: a writer's not_when needs a level that writes the key, and differs from its only_when and the key's own only_when and not_when", k.Name, w.ID)
				}
			}
			if r.OnlyWhen == "" {
				continue
			}
			if !condIDs[r.OnlyWhen] {
				return fmt.Errorf("key %q, writer %q: only_when %q is not a declared condition", k.Name, w.ID, r.OnlyWhen)
			}
			if r.Level == "not_applicable" || r.Level == "not_established" || r.OnlyWhen == k.OnlyWhen || r.OnlyWhen == k.NotWhen {
				return fmt.Errorf("key %q, writer %q: a writer's only_when needs a level that writes the key, and differs from the key's own only_when and not_when", k.Name, w.ID)
			}
		}
		for w := range k.Writers {
			if !writerIDs[w] {
				return fmt.Errorf("key %q: unknown writer %q", k.Name, w)
			}
		}
		for _, w := range s.Writers {
			r, ok := k.Writers[w.ID]
			if !ok {
				return fmt.Errorf("key %q: no requirement for writer %q", k.Name, w.ID)
			}
			if _, ok := levels[r.Level]; !ok {
				return fmt.Errorf("key %q, writer %q: unknown level %q", k.Name, w.ID, r.Level)
			}
			if (r.Level == "conditional") != (r.When != "") {
				return fmt.Errorf("key %q, writer %q: `when` goes with, and only with, conditional", k.Name, w.ID)
			}
			if r.Check != "" && (r.Level != "conditional" || !condIDs[r.Check]) {
				return fmt.Errorf("key %q, writer %q: check %q needs a conditional level and a declared condition", k.Name, w.ID, r.Check)
			}
			if r.Markable && k.Marker == "" {
				return fmt.Errorf("key %q, writer %q: markable needs a marker", k.Name, w.ID)
			}
			if r.Markable && r.Level != "required" && r.Level != "conditional" {
				return fmt.Errorf("key %q, writer %q: only a required or conditional key is markable", k.Name, w.ID)
			}
			if r.MarkableWhen != "" && (!r.Markable || !condIDs[r.MarkableWhen]) {
				return fmt.Errorf("key %q, writer %q: markable_when %q needs a markable key and a declared condition", k.Name, w.ID, r.MarkableWhen)
			}
			if k.Asserted && r.Level == "required" {
				return fmt.Errorf("key %q, writer %q: an asserted key is never required (a client may send nothing)", k.Name, w.ID)
			}
		}
	}
	for _, k := range s.Keys {
		if k.LessThan != "" {
			if o := names[k.LessThan]; o == nil || o.Type != "int" || o.Name == k.Name {
				return fmt.Errorf("key %q: less_than %q is not another int key", k.Name, k.LessThan)
			}
		}
		if k.ReplacedBy == "" {
			continue
		}
		r := names[k.ReplacedBy]
		if r == nil || r.ReplacedBy != "" {
			return fmt.Errorf("key %q: replaced_by %q is not a current key", k.Name, k.ReplacedBy)
		}
		if r.Type != k.Type {
			return fmt.Errorf("key %q: type %s differs from its replacement's %s", k.Name, k.Type, r.Type)
		}
	}

	for _, m := range s.StandaloneMarkers {
		if !markerName.MatchString(m.ID) || markers[m.ID] || m.ID == s.Target.Marker || m.Description == "" {
			return fmt.Errorf("standalone marker %q: malformed, duplicate or undescribed", m.ID)
		}
		for _, w := range m.Only {
			if !writerIDs[w] {
				return fmt.Errorf("standalone marker %q: only names unknown writer %q", m.ID, w)
			}
		}
		markers[m.ID] = true
	}
	if !markerName.MatchString(s.Target.Marker) || markers[s.Target.Marker] {
		return fmt.Errorf("target: marker %q is malformed or duplicate", s.Target.Marker)
	}
	if len(s.Target.Keys) != 2 {
		return fmt.Errorf("target: want exactly two keys, a Kubernetes object and an endpoint")
	}
	for _, k := range s.Target.Keys {
		if names[k] == nil {
			return fmt.Errorf("target: unknown key %q", k)
		}
	}
	for _, w := range s.Writers {
		if _, ok := modes[s.Target.Writers[w.ID]]; !ok {
			return fmt.Errorf("target: writer %q has no mode", w.ID)
		}
	}
	for w, keys := range s.Target.WriterKeys {
		if !writerIDs[w] {
			return fmt.Errorf("target: writer_keys names unknown writer %q", w)
		}
		for _, k := range keys {
			n := names[k]
			if n == nil || slices.Contains(s.Target.Keys, k) {
				return fmt.Errorf("target: writer %q's key %q is unknown or already a target key of every writer", w, k)
			}
			if lv := n.Writers[w].Level; lv == "not_applicable" || lv == "not_established" {
				return fmt.Errorf("target: writer %q's key %q is one that writer cannot write", w, k)
			}
		}
	}
	seenTargets := map[credentialTarget]bool{}
	for _, c := range s.CredentialTargets {
		if c.Resource == "" || seenTargets[c] {
			return fmt.Errorf("credential target %+v: a resource is required, and each target is listed once", c)
		}
		seenTargets[c] = true
	}
	seenMetadata := map[authorizationKey]bool{}
	for _, a := range s.AuthorizationMetadata {
		if a.Kind != "annotation" && a.Kind != "label" {
			return fmt.Errorf("authorization metadata %q: kind %q is not annotation or label", a.Key, a.Kind)
		}
		k := authorizationKey{Kind: a.Kind, Key: a.Key}
		if !qualifiedKey.MatchString(a.Key) || seenMetadata[k] {
			return fmt.Errorf("authorization %s %q: a qualified key (prefix/name), listed once", a.Kind, a.Key)
		}
		if strings.TrimSpace(a.Reason) == "" {
			return fmt.Errorf("authorization %s %q: a reason is required", a.Kind, a.Key)
		}
		seenMetadata[k] = true
	}
	if len(s.authorizationKeys("annotation")) == 0 || len(s.authorizationKeys("label")) == 0 {
		return fmt.Errorf("authorization metadata: declares no annotation or no label")
	}
	for i := range s.Keys {
		if s.Keys[i].ValuesFrom == valuesFromAuthorizationMetadata {
			s.Keys[i].Values = s.authorizationValues()
		}
	}
	scopes := map[string]bool{}
	for _, p := range append(slices.Clone(s.Populations), s.LegacyControls...) {
		if p.Scope == "" || !writerIDs[p.Writer] || p.Who == "" {
			return fmt.Errorf("population %q: scope, a known writer and who are required", p.Scope)
		}
		// A new scope is a module path under a listed organisation. A scope
		// outside the rule says so (historical) and is never a way to add one.
		inOrg := slices.ContainsFunc(s.ScopeOrgs, func(o string) bool { return strings.HasPrefix(p.Scope, o+"/") })
		if inOrg == p.Historical && !slices.Contains(s.LegacyControlScopes(), p.Scope) {
			return fmt.Errorf("population %q: a scope is a module path under one of %v; only a historical scope is outside them, and a historical one must be", p.Scope, s.ScopeOrgs)
		}
		// One writer per scope: the live queries select a writer's rows by
		// scope, so a shared scope would judge one writer's rows by another's
		// rules.
		if scopes[p.Scope] {
			return fmt.Errorf("population %q: duplicate scope", p.Scope)
		}
		scopes[p.Scope] = true
	}
	consts := map[string]string{}
	for _, c := range s.valueConsts() {
		if v, dup := consts[c.Name]; dup && v != c.Value {
			return fmt.Errorf("key %q: values %q and %q both make the constant %s", c.Key, v, c.Value, c.Name)
		}
		consts[c.Name] = c.Value
	}
	return nil
}

// validateWriterValues checks the per-writer and per-action closed sets of
// k: a string key with no key-level values, whose sets are declared by every
// writer that may write the key, and by no other. Each writer's sets are
// either per writer or per action, never both; different writers of one key
// may differ.
func (k *key) validateWriterValues(writers []writer) error {
	perWriter, perAction := false, false
	for _, r := range k.Writers {
		perWriter = perWriter || r.Values != nil
		perAction = perAction || r.Actions != nil
	}
	if !perWriter && !perAction {
		return nil
	}
	kind := "per-writer values"
	if !perWriter {
		kind = "per-action values"
	}
	for _, w := range writers {
		if r := k.Writers[w.ID]; r.Values != nil && r.Actions != nil {
			return fmt.Errorf("key %q, writer %q: per-writer values and per-action values exclude each other", k.Name, w.ID)
		}
	}
	if k.Type != "string" {
		return fmt.Errorf("key %q: %s need a string key, not %s", k.Name, kind, k.Type)
	}
	if len(k.Values) > 0 {
		return fmt.Errorf("key %q: %s and key-level values exclude each other", k.Name, kind)
	}
	for _, w := range writers {
		r := k.Writers[w.ID]
		writes := r.Level != "not_applicable" && r.Level != "not_established"
		if writes != (len(r.Values) > 0 || len(r.Actions) > 0) {
			return fmt.Errorf("key %q, writer %q: every writer that may write a key with %s declares its own, and no other writer does", k.Name, w.ID, kind)
		}
		if !writes {
			continue
		}
		sets, writerPerAction := map[string][]string{"": r.Values}, r.Actions != nil
		if writerPerAction {
			sets = r.Actions
		}
		for action, values := range sets {
			if writerPerAction && !actionName.MatchString(action) {
				return fmt.Errorf("key %q, writer %q: action %q is not a krateo.action literal (dot-separated lower_snake_case)", k.Name, w.ID, action)
			}
			if len(values) == 0 {
				return fmt.Errorf("key %q, writer %q, action %q: an empty set", k.Name, w.ID, action)
			}
			seen := map[string]bool{}
			for _, v := range values {
				if !valueName.MatchString(v) || seen[v] {
					return fmt.Errorf("key %q, writer %q: value %q is malformed (lower_snake_case) or duplicate", k.Name, w.ID, v)
				}
				seen[v] = true
			}
		}
	}
	return nil
}

// valueConst is one generated constant for a per-writer or per-action value.
type valueConst struct {
	Name, Value, Key string
	Writers          []string
	// Actions lists the krateo.action values whose set holds the value; empty
	// for a per-writer value.
	Actions []string
}

// valueConsts is a constant per value of every key with per-writer or
// per-action values, named after the key's Go name and the value
// (DenialReasonNameReserved, CheckResultAvailable), in schema order (actions
// sorted), each listing the writers, and the actions, that may write it.
func (s *schema) valueConsts() []valueConst {
	var out []valueConst
	for _, k := range s.Keys {
		at := map[string]int{}
		add := func(v, w, action string) {
			i, ok := at[v]
			if !ok {
				at[v], i = len(out), len(out)
				out = append(out, valueConst{Name: k.Go + camel(v), Value: v, Key: k.Name})
			}
			if !slices.Contains(out[i].Writers, w) {
				out[i].Writers = append(out[i].Writers, w)
			}
			if action != "" && !slices.Contains(out[i].Actions, action) {
				out[i].Actions = append(out[i].Actions, action)
			}
		}
		for _, w := range s.Writers {
			r := k.Writers[w.ID]
			for _, v := range r.Values {
				add(v, w.ID, "")
			}
			for _, action := range slices.Sorted(maps.Keys(r.Actions)) {
				for _, v := range r.Actions[action] {
					add(v, w.ID, action)
				}
			}
		}
	}
	return out
}

// actionSets renders a per-action closed set as a Go map literal, actions
// sorted so the generated file is stable.
func actionSets(m map[string][]string) string {
	var b strings.Builder
	b.WriteString("map[string][]string{")
	for i, a := range slices.Sorted(maps.Keys(m)) {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(strconv.Quote(a) + ": " + strings.TrimPrefix(strs(m[a]), "[]string"))
	}
	b.WriteString("}")
	return b.String()
}

// camel is a lower_snake_case value in CamelCase: name_reserved is
// NameReserved.
func camel(v string) string {
	if v == "_OTHER" { // semconv's own value for "any other"
		return "Other"
	}
	var b strings.Builder
	for _, part := range strings.Split(v, "_") {
		if part != "" {
			b.WriteString(strings.ToUpper(part[:1]) + part[1:])
		}
	}
	return b.String()
}

// markers is every marker, keys first in schema order, then the target rule.
func (s *schema) markers() []string {
	var out []string
	for _, k := range s.Keys {
		if k.Marker != "" {
			out = append(out, k.Marker)
		}
	}
	for _, m := range s.StandaloneMarkers {
		out = append(out, m.ID)
	}
	return append(out, s.Target.Marker)
}

// LegacyControlScopes is the scope of each legacy control: rows written
// before this schema, outside the module-path rule.
func (s *schema) LegacyControlScopes() []string {
	var out []string
	for _, p := range s.LegacyControls {
		out = append(out, p.Scope)
	}
	return out
}

func (s *schema) key(name string) key {
	for _, k := range s.Keys {
		if k.Name == name {
			return k
		}
	}
	return key{}
}

// requirementsOf returns k's requirement per writer. A replaced key takes its
// replacement's, as optional where the replacement may be written.
func (s *schema) requirementsOf(k key) map[string]requirement {
	if k.ReplacedBy == "" {
		return k.Writers
	}
	out := map[string]requirement{}
	for w, r := range s.key(k.ReplacedBy).Writers {
		if o, ok := k.Writers[w]; ok {
			out[w] = requirement{Level: o.Level}
			continue
		}
		switch r.Level {
		case "not_established", "not_applicable":
			out[w] = requirement{Level: r.Level}
		default:
			out[w] = requirement{Level: "optional", Values: r.Values, Actions: r.Actions}
		}
	}
	return out
}

// g101Name is gosec's G101 (hardcoded credentials) name pattern, as of
// gosec v2.30.0 (rules/hardcoded_credentials.go:401). G101 reports a string
// constant whose name matches it and whose value its entropy test passes.
var g101Name = regexp.MustCompile(`(?i)passwd|pass|password|pwd|secret|token|pw|apiKey|bearer|cred`)

// nosecG101 is the trailing directive of a generated string constant whose
// name G101 matches (DenialReasonPerUserCredentialRef): such a constant is a
// name schema/v1.yaml declares, never a credential. Every other constant gets
// none, so no other finding is suppressed. Whether G101 then reports it rests
// on its value's entropy, so every constant the name test reaches carries it.
func nosecG101(name string) string {
	if !g101Name.MatchString(name) {
		return ""
	}
	return " // #nosec G101 -- a name schema/v1.yaml declares, never a credential"
}

func render(s *schema) ([]byte, error) {
	funcs := template.FuncMap{
		"q":        strconv.Quote,
		"doc":      doc,
		"level":    func(l string) string { return levels[l] },
		"type":     func(t string) string { return types[t] },
		"mode":     func(m string) string { return modes[m] },
		"writerGo": func(id string) string { return s.writerGo(id) },
		"condGo":   func(id string) string { return s.condGo(id) },
		"reqs":     s.requirementsOf,
		"markers":  s.markers,
		"excluded": func(k key) []string {
			if k.ReplacedBy == "" {
				return nil
			}
			return slices.Sorted(maps.Keys(k.Writers))
		},
		"strs":    strs,
		"consts":  s.valueConsts,
		"actions": actionSets,
		"join":    strings.Join,
		"deref":   func(p *int64) int64 { return *p },
		"nosec":   nosecG101,
		"authz":   s.authorizationKeys,
	}
	t, err := template.New("gen").Funcs(funcs).Parse(tmpl)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := t.Execute(&buf, s); err != nil {
		return nil, err
	}
	out, err := format.Source(buf.Bytes())
	if err != nil {
		return nil, fmt.Errorf("gofmt the generated source: %w\n%s", err, buf.Bytes())
	}
	return out, nil
}

func (s *schema) writerGo(id string) string {
	for _, w := range s.Writers {
		if w.ID == id {
			return w.Go
		}
	}
	return ""
}

func (s *schema) condGo(id string) string {
	for _, c := range s.Conditions {
		if c.ID == id {
			return c.Go
		}
	}
	return ""
}

// doc renders text as a // comment block wrapped at 76 columns.
func doc(prefix, text string) string {
	words := strings.Fields(text)
	var lines []string
	line := "// " + prefix
	for _, w := range words {
		if len(line)+1+len(w) > 79 && line != "//" {
			lines = append(lines, line)
			line = "//"
		}
		line += " " + w
	}
	return strings.Join(append(lines, line), "\n")
}

func strs(v []string) string {
	if len(v) == 0 {
		return "nil"
	}
	q := make([]string, len(v))
	for i, s := range v {
		q[i] = strconv.Quote(s)
	}
	return "[]string{" + strings.Join(q, ", ") + "}"
}

const tmpl = `// Code generated by internal/schemagen from schema/v1.yaml. DO NOT EDIT.

package audit

import "regexp"

// SchemaVersion is the schema version this package writes
// (krateo.audit.schema_version).
const SchemaVersion = {{q .SchemaVersion}}

// The schema's keys. Spell a key through these constants, never by hand.
const (
{{- range .Keys}}
	{{doc (printf "Key%s is %q." .Go .Name) .Description}}
{{- if .ReplacedBy}}
	//
	// Deprecated: the v0.3 name of {{.ReplacedBy}}, removed when
	// migration window W1 closes. Read {{.ReplacedBy}}.
{{- end}}
	Key{{.Go}} = {{q .Name}}{{nosec (printf "Key%s" .Go)}}
{{- end}}
)

{{- with consts}}

// The closed values of the keys whose values depend on the writer, or on the
// record's krateo.action. Check reports any other value, a value written by a
// writer it does not list, and a per-action value on an action it does not
// list.
const (
{{- range .}}
{{- if .Actions}}
	{{doc (printf "%s is %q," .Name .Value) (printf "a %s value of action %s (writer %s)." .Key (join .Actions ", ") (join .Writers ", "))}}
{{- else}}
	{{doc (printf "%s is %q," .Name .Value) (printf "a %s value of writer %s." .Key (join .Writers ", "))}}
{{- end}}
	{{.Name}} = {{q .Value}}{{nosec .Name}}
{{- end}}
)
{{- end}}

// The value formats a key may declare. Each has its exported validator below.
const (
{{- range .Formats}}
	{{doc (printf "Format%s is the format %q:" .Go .ID) .Description}}
	Format{{.Go}} = {{q .ID}}{{nosec (printf "Format%s" .Go)}}
{{- end}}
)

var schemaFormats = []string{ {{- range .Formats}}Format{{.Go}}, {{end -}} }

// formatPatterns holds the formats whose whole rule is a regular expression,
// compiled once from schema/v1.yaml's patterns.
var formatPatterns = map[string]*regexp.Regexp{
{{- range .Formats}}{{if .Pattern}}
	Format{{.Go}}: regexp.MustCompile({{q .Pattern}}),
{{- end}}{{end}}
}
{{range .Formats}}
{{doc (printf "Valid%s reports whether s is of format %s, as Check enforces it:" .Go .ID) .Description}}
func Valid{{.Go}}(s string) bool { return ValidFormat(Format{{.Go}}, s) }
{{end}}
// formatValidators is each format's generated validator.
var formatValidators = map[string]func(string) bool{
{{- range .Formats}}
	Format{{.Go}}: Valid{{.Go}},
{{- end}}
}

// The writer classes.
const (
{{- range .Writers}}
	{{doc (printf "%s (%s):" .Go .Code) .Description}}
	{{.Go}} Writer = {{q .ID}}
{{- end}}
)

// The conditions the checker evaluates on a record.
const (
{{- range .Conditions}}
	{{doc (printf "%s:" .Go) .Description}}
	{{.Go}} Condition = {{q .ID}}{{nosec .Go}}
{{- end}}
)

var schemaWriters = []Writer{ {{- range .Writers}}{{.Go}}, {{end -}} }

var schemaConditions = []Condition{ {{- range .Conditions}}{{.Go}}, {{end -}} }

var schemaMarkers = {{strs markers}}

var schemaTarget = TargetRule{
	Marker: {{q .Target.Marker}},
	Keys:   {{strs .Target.Keys}},
	WriterKeys: map[Writer][]string{
{{- range $.Writers}}{{if index $.Target.WriterKeys .ID}}
		{{.Go}}: {{strs (index $.Target.WriterKeys .ID)}},
{{- end}}{{end}}
	},
	Writers: map[Writer]TargetMode{
{{- range $.Writers}}
		{{.Go}}: {{mode (index $.Target.Writers .ID)}},
{{- end}}
	},
}

var schemaCredentialTargets = []CredentialTarget{
{{- range .CredentialTargets}}
	{Group: {{q .APIGroup}}, Resource: {{q .Resource}}, Subresource: {{q .Subresource}}},
{{- end}}
}

var schemaContentAnnotations = {{strs (authz "annotation")}}

var schemaContentLabels = {{strs (authz "label")}}

var schemaPopulations = []Population{
{{- range .Populations}}
	{Scope: {{q .Scope}}, Writer: {{writerGo .Writer}}, Who: {{q .Who}}, Historical: {{.Historical}}},
{{- end}}
}

var schemaScopeOrgs = {{strs .ScopeOrgs}}

// schemaStrictEmit holds the writers whose Emit never writes a value its own
// Check refuses.
var schemaStrictEmit = map[Writer]bool{
{{- range .Writers}}{{if .StrictEmit}}
	{{.Go}}: true,
{{- end}}{{end}}
}

// schemaActionScoped holds the writers whose records carry only the actions
// they declare.
var schemaActionScoped = map[Writer]bool{
{{- range .Writers}}{{if .ActionScoped}}
	{{.Go}}: true,
{{- end}}{{end}}
}

// schemaWriterActions holds the krateo.action literals a writer declares in
// its own list (v0.27.0), beside the actions of its per-action sets.
var schemaWriterActions = map[Writer][]string{
{{- range .Writers}}{{if .Actions}}
	{{.Go}}: {{strs .Actions}},
{{- end}}{{end}}
}

// schemaMarkerWriters holds, for each marker only some writers may raise, the
// writers that may.
var schemaMarkerWriters = map[string][]Writer{
{{- range .Keys}}{{if .MarkerOnly}}
	{{q .Marker}}: { {{- range .MarkerOnly}}{{writerGo .}}, {{end -}} },
{{- end}}{{end}}
{{- range .StandaloneMarkers}}{{if .Only}}
	{{q .ID}}: { {{- range .Only}}{{writerGo .}}, {{end -}} },
{{- end}}{{end}}
}

var schemaLegacyControls = []Population{
{{- range .LegacyControls}}
	{Scope: {{q .Scope}}, Writer: {{writerGo .Writer}}, Who: {{q .Who}}},
{{- end}}
}

var schemaKeys = []KeySpec{
{{- range $k := .Keys}}
	{
		Name:     Key{{.Go}},
		Type:     {{type .Type}},
		Semconv:  {{q .Semconv}},
		Values:   {{strs .Values}},
		Format:   {{q .Format}},
		Marker:   {{q .Marker}},
		Identity: {{.Identity}},
		Asserted: {{.Asserted}},
		ReplacedBy: {{q .ReplacedBy}},
		DualWrite: {{.DualWrites}},
		NoDualWrite: {{if excluded $k}}[]Writer{ {{- range excluded $k}}{{writerGo .}}, {{end -}} }{{else}}nil{{end}},
		OnlyWhen: {{if .OnlyWhen}}{{condGo .OnlyWhen}}{{else}}""{{end}},
		NotWhen: {{if .NotWhen}}{{condGo .NotWhen}}{{else}}""{{end}},
		CredentialFree: {{.CredentialFree}},
		Min: {{if .Minimum}}minOf({{deref .Minimum}}){{else}}nil{{end}},
		LessThan: {{q .LessThan}},
		MaxItems: {{.MaxItems}},
		EmptyList: {{.EmptyList}},
		Description: {{q .Description}},
		Writers: map[Writer]Requirement{
{{- $r := reqs $k}}
{{- range $.Writers}}
{{- $w := index $r .ID}}
			{{.Go}}: {Level: {{level $w.Level}}
				{{- if $w.When}}, When: {{q $w.When}}{{end}}
				{{- if $w.Check}}, Check: {{condGo $w.Check}}{{end}}
				{{- if $w.Markable}}, Markable: true{{end}}
				{{- if $w.MarkableWhen}}, MarkableWhen: {{condGo $w.MarkableWhen}}{{end}}
				{{- if $w.OnlyWhen}}, OnlyWhen: {{condGo $w.OnlyWhen}}{{end}}
				{{- if $w.NotWhen}}, NotWhen: {{condGo $w.NotWhen}}{{end}}
				{{- if $w.Format}}, Format: {{q $w.Format}}{{end}}
				{{- if $w.Minimum}}, Min: minOf({{deref $w.Minimum}}){{end}}
				{{- if $w.Maximum}}, Max: minOf({{deref $w.Maximum}}){{end}}
				{{- if $w.Values}}, Values: {{strs $w.Values}}{{end}}
				{{- if $w.Actions}}, ActionValues: {{actions $w.Actions}}{{end}}},
{{- end}}
		},
	},
{{- end}}
}
`
