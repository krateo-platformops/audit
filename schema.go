package audit

import (
	_ "embed"
	"maps"
	"slices"
)

//go:generate go run ./internal/schemagen -in schema/v1.yaml -out schema_gen.go -doc docs/schema.md

// schemaV1 is THE schema, schema/v1.yaml. The key constants and the checker's
// rules in schema_gen.go are generated from it; a test fails when they are
// stale.
//
//go:embed schema/v1.yaml
var schemaV1 []byte

// SchemaYAML returns a copy of schema/v1.yaml, the schema this package writes
// and checks, for tools that are not written in Go.
func SchemaYAML() []byte { return slices.Clone(schemaV1) }

// Writer is the class of component that records an audit event. The schema
// states, per writer, which keys it must, may or cannot write.
type Writer string

// Class is the class of the principal named in user.name, as its credential
// proves it (krateo.audit.actor_class).
type Class string

// The actor classes a credential proves. They are authn's `principal` claim
// values, one to one.
const (
	ClassHuman      Class = "human"
	ClassAgent      Class = "agent"
	ClassController Class = "controller"
	ClassService    Class = "service"
)

// ClassPublic (v0.15.0, audit#38) is an unauthenticated visitor: a request
// that carried no credential at all, which the writer served as its
// configured public identity (snowplow's opt-in krateo:public). It is the
// request writer's only, and no credential carries it: it is not Known, so
// ParseClaim never returns it and no delegation link is of it. A writer sets
// it itself, as Event.ActorClass, on exactly those requests; Check refuses it
// beside a key that names a person (krateo.audit.identity.claim,
// on_behalf_of, delegation).
const ClassPublic Class = "public"

// Known reports whether c is one of the four classes a credential proves.
// ClassPublic is not one.
func (c Class) Known() bool {
	switch c {
	case ClassHuman, ClassAgent, ClassController, ClassService:
		return true
	}
	return false
}

// recorded reports whether Emit writes c as krateo.audit.actor_class: a
// class a credential proves, or the public identity's.
func (c Class) recorded() bool { return c.Known() || c == ClassPublic }

// Level is how strongly a writer must write a key.
type Level uint8

// The requirement levels, weakest first. See schema/v1.yaml.
const (
	LevelNotApplicable  Level = iota // the fact does not exist for this writer
	LevelNotEstablished              // this writer cannot know it; never written
	LevelOptional                    // may be written
	LevelConditional                 // required when Requirement.When holds
	LevelRequired                    // on every record
)

var levelNames = [...]string{"not_applicable", "not_established", "optional", "conditional", "required"}

func (l Level) String() string {
	if int(l) < len(levelNames) {
		return levelNames[l]
	}
	return "Level(?)"
}

// ValueType is the attribute value type of a key.
type ValueType string

// The value types the schema uses.
const (
	TypeString      ValueType = "string"
	TypeStringSlice ValueType = "string[]"
	TypeBool        ValueType = "bool"
	TypeInt         ValueType = "int"
)

// Condition is a condition the checker evaluates on the record itself.
type Condition string

// Requirement is one writer's requirement for one key.
type Requirement struct {
	Level Level
	// When says, for LevelConditional, when the key is required.
	When string
	// Check is the condition the checker evaluates for When, or "" when the
	// condition is not visible on the record.
	Check Condition
	// Markable means a writer that cannot establish the key omits it and names
	// the key's marker in krateo.audit.incomplete.
	Markable bool
	// MarkableWhen, when set, is the condition this writer may name the key's
	// marker under, and only under (v0.37.0). Anywhere else the marker makes
	// krateo.audit.incomplete bad-format and excuses nothing, and Emit never
	// writes it.
	MarkableWhen Condition
	// Values is the closed set of values this writer may write, for a key
	// whose values depend on the writer (krateo.audit.denial_reason). Such a
	// key has no KeySpec.Values; Check reports any other value as bad-enum.
	Values []string
	// OnlyWhen, when set, is the condition this writer may write the key
	// under, and only under: Check reports the key anywhere else on this
	// writer's record (ReasonUnexpected). The key's own OnlyWhen holds for
	// every writer.
	OnlyWhen Condition
	// NotWhen, when set, is the condition this writer never writes the key
	// under (v0.19.0: a contradiction of the record's own keys): Check reports
	// the key on this writer's record where it holds (ReasonUnexpected). The
	// key's own NotWhen holds for every writer.
	NotWhen Condition
	// Format, when set, is a format this writer's value must also be of,
	// beside the key's own (v0.19.0: pam's free text has no control
	// character). Min and Max bound an int key for this writer alone; Check
	// reports a value outside them (ReasonOutOfRange).
	Format string
	Min    *int64
	Max    *int64
	// ActionValues is the closed set per krateo.action, for a key whose
	// values depend on the record's action (krateo.audit.check_result): the
	// values this writer may write on a record of that action. Such a key has
	// no KeySpec.Values and no Values. Check reports a value outside the
	// record's action's set as bad-enum, and the key on a record whose action
	// has no set (krateo.action absent included) as not-for-action.
	ActionValues map[string][]string
}

// KeySpec is one attribute of the schema.
type KeySpec struct {
	Name    string
	Type    ValueType
	Semconv string // stable | development | deprecated | none
	// Values is the closed set of values, when the key is an enum whatever
	// the writer. A key whose values depend on the writer lists them in each
	// Requirement.Values instead.
	Values []string
	// Format names the key's value format, one of Formats() (the Format*
	// constants), or "" for none. ValidFormat applies it; Check uses exactly
	// that, element by element for a string list.
	Format string
	// Marker is the name the key has in krateo.audit.incomplete.
	Marker string
	// Identity keys carry who someone is, on purpose. They never reach a span
	// or an ordinary log line.
	Identity bool
	// Asserted keys hold a value a client chose: never identity.
	Asserted bool
	// ReplacedBy names the replacement of a v0.3 key written side by side
	// with it during migration window W1 (v0.4.x and v0.5.x). The v0.3 keys
	// are removed by the release that closes W1.
	ReplacedBy string
	// DualWrite says Emit adds this v0.3 key beside its replacement. False
	// for a v0.3 key written only where it is written today (enduser.id).
	DualWrite bool
	// NoDualWrite lists the writers a replaced key is not written for, as the
	// schema declares (a replaced key's override, v0.19.0: pam). Emit adds it
	// beside its replacement for every other writer.
	NoDualWrite []Writer
	// OnlyWhen, when set, is the condition the key may be written under, and
	// only under: Check reports the key anywhere else (ReasonUnexpected).
	OnlyWhen Condition
	// NotWhen, when set, is the condition the key is never written under:
	// Check reports the key there (ReasonUnexpected), e.g.
	// http.response.status_code on a denied record.
	NotWhen Condition
	// CredentialFree keys are never written on a record whose Kubernetes
	// target is a credential target (CredentialTargets): Check reports the key
	// there (ReasonNotForTarget).
	CredentialFree bool
	// Min, when set, is the least value of an int key; LessThan names the int
	// key whose value on the same record this key's value stays below. Check
	// reports a value outside either bound (ReasonOutOfRange).
	Min      *int64
	LessThan string
	// MaxItems, when above 0, is the most entries of a string list; a longer
	// list is out of range. EmptyList lets a string list be empty (v0.33.0).
	MaxItems    int
	EmptyList   bool
	Description string
	// Writers holds every writer's requirement.
	Writers map[Writer]Requirement
}

// TargetMode is how many of the target keys a writer's record carries.
type TargetMode string

// The target modes.
const (
	TargetExactlyOne TargetMode = "exactly_one"
	TargetAtLeastOne TargetMode = "at_least_one"
	// TargetNone: the writer's records name no object and no endpoint
	// (v0.27.0, the identity_provider writer): none of the rule's keys is
	// required of them, and a record with none is no gap.
	TargetNone TargetMode = "none"
)

// TargetRule is the record-level rule that every record names its target: a
// Kubernetes object (krateo.audit.object_ref.resource) or an external endpoint
// (server.address).
type TargetRule struct {
	Marker  string
	Keys    []string
	Writers map[Writer]TargetMode
	// WriterKeys are target keys of one writer only: the request writer's
	// url.path (v0.12.0), a non-resource path.
	WriterKeys map[Writer][]string
}

// KeysFor returns writer w's target keys: Keys, then w's own WriterKeys.
func (t TargetRule) KeysFor(w Writer) []string {
	return append(slices.Clone(t.Keys), t.WriterKeys[w]...)
}

// Population is where one writer's records land in krateo_audit: the
// instrumentation scope name of the logger it emits on.
type Population struct {
	Scope  string
	Writer Writer
	Who    string
	// Historical marks a scope outside the module-path rule (ScopeOrgs),
	// kept so its rows stay selectable.
	Historical bool
}

// CredentialTarget is a Kubernetes target that carries a credential, as a
// record's object_ref names it: Group "" is the core group. Subresource ""
// matches the resource and every subresource of it; a set Subresource matches
// that subresource only.
type CredentialTarget struct {
	Group, Resource, Subresource string
}

// matches reports whether the object (group, resource, subresource) is t.
func (t CredentialTarget) matches(group, resource, subresource string) bool {
	return t.Group == group && t.Resource == resource && (t.Subresource == "" || t.Subresource == subresource)
}

// RuleTarget is the Violation.Key of a breach of the target rule.
const RuleTarget = "target"

// Keys returns every key of the schema, in schema order.
func Keys() []KeySpec {
	out := make([]KeySpec, len(schemaKeys))
	for i, k := range schemaKeys {
		out[i] = k.clone()
	}
	return out
}

// LookupKey returns the schema entry of name.
func LookupKey(name string) (KeySpec, bool) {
	i, ok := schemaIndex[name]
	if !ok {
		return KeySpec{}, false
	}
	return schemaKeys[i].clone(), true
}

// Writers returns every writer class, in schema order.
func Writers() []Writer { return slices.Clone(schemaWriters) }

// Markers returns every name krateo.audit.incomplete may list, in the order a
// record lists them.
func Markers() []string { return slices.Clone(schemaMarkers) }

// MarkerAllowed reports whether a record of writer w may list marker m in
// krateo.audit.incomplete: every marker may be listed, except one the schema
// restricts to some writers (v0.19.0: the markers of pam's own keys).
// MarkerRefusedValue is allowed to every writer (v0.37.0), but outside a strict
// writer only on some records: Check reports it on any other (person_from_request).
func MarkerAllowed(m string, w Writer) bool {
	ws, restricted := schemaMarkerWriters[m]
	return !restricted || slices.Contains(ws, w)
}

// StrictEmit reports whether writer w is a strict writer: Emit never writes
// a value its own Check refuses for w, omits it and marks the gap instead,
// and builds the LogRecord body from the record, never from Event.Message.
func StrictEmit(w Writer) bool { return schemaStrictEmit[w] }

// ActionScoped reports whether writer w writes only the krateo.action literals
// it declares (v0.19.0): an Emitter without a writer marks the gaps of w on a
// record whose action w declares, and never on another.
func ActionScoped(w Writer) bool { return schemaActionScoped[w] }

// ScopeOrgs returns the organisations whose module paths may declare a
// population scope: a scope is <org>/<module>/audit, except a Historical one.
func ScopeOrgs() []string { return slices.Clone(schemaScopeOrgs) }

// Target returns the target rule.
func Target() TargetRule {
	t := schemaTarget
	t.Keys = slices.Clone(t.Keys)
	t.Writers = maps.Clone(t.Writers)
	t.WriterKeys = maps.Clone(t.WriterKeys)
	for w, ks := range t.WriterKeys {
		t.WriterKeys[w] = slices.Clone(ks)
	}
	return t
}

// CredentialTargets returns the Kubernetes targets that carry a credential,
// on whose records a CredentialFree key is never written.
func CredentialTargets() []CredentialTarget { return slices.Clone(schemaCredentialTargets) }

// IsCredentialTarget reports whether the Kubernetes object (group, resource,
// subresource), as object_ref names it (group "" for the core group), is a
// credential target.
func IsCredentialTarget(group, resource, subresource string) bool {
	return slices.ContainsFunc(schemaCredentialTargets, func(t CredentialTarget) bool {
		return t.matches(group, resource, subresource)
	})
}

// AuthorizationAnnotations returns the authorization-bearing annotation keys
// (schema/v1.yaml authorization_metadata, kind annotation): authorization
// reads them, so a write that changes one, adds it or removes it changes what
// an identity may do, and is a content change (AUDIT-4). Content is the
// desired state plus these and AuthorizationLabels, compared by key and
// value. They are authn's storage.AuthorizationAnnotations (authn@26c4456d)
// and, from v0.13.0, plumbing's endpoints.UsernameAnnotation
// (authn.krateo.io/username), by which a reader proves a session Secret is
// the requester's. The content hash, form c1, does not read this list: its
// key set is frozen (ContentFormC1Annotations).
func AuthorizationAnnotations() []string { return slices.Clone(schemaContentAnnotations) }

// AuthorizationLabels returns the authorization-bearing label keys
// (schema/v1.yaml authorization_metadata, kind label, v0.13.0): authn will
// stamp them on every session Secret (planned, per authn#144, behind
// exactUsernames.enabled, off by default), and authorization reads them
// (acmp's tenant onboarding selects humans by authn.krateo.io/principal and
// names a tenant's namespaces from authn.krateo.io/username-label). A write that
// changes one, adds it or removes it is a content change, as for
// AuthorizationAnnotations; a label is compared only as a label. Form c1 of
// the content hash counts no label: a form is fixed, and the labels' carrier
// is a credential target, which has no hash.
func AuthorizationLabels() []string { return slices.Clone(schemaContentLabels) }

// The kinds of authorization-bearing metadata, as krateo.audit.authorization_key
// spells them (v0.14.0).
const (
	MetadataKindAnnotation = "annotation"
	MetadataKindLabel      = "label"
)

// AuthorizationKeyValue returns the krateo.audit.authorization_key value of
// the declared authorization-bearing annotation or label key (kind
// MetadataKindAnnotation or MetadataKindLabel), "<kind>:<key>", and whether it
// is declared: an undeclared key, or a declared key of the other kind, is
// ("", false), and a record must not name it.
func AuthorizationKeyValue(kind, key string) (string, bool) {
	var declared []string
	switch kind {
	case MetadataKindAnnotation:
		declared = schemaContentAnnotations
	case MetadataKindLabel:
		declared = schemaContentLabels
	}
	if !slices.Contains(declared, key) {
		return "", false
	}
	return kind + ":" + key, true
}

// Populations returns where each writer's records land, by scope name.
func Populations() []Population { return slices.Clone(schemaPopulations) }

// LegacyControls returns the scopes of rows written before this schema, the
// positive control of the live conformance query.
func LegacyControls() []Population { return slices.Clone(schemaLegacyControls) }

// LegacyKey returns the v0.3 key Emit writes side by side with key during W1,
// or "" when it writes none (a key with no v0.3 name, or user.name, whose
// v0.3 copy enduser.id is never added).
func LegacyKey(key string) string { return legacyOf[key] }

// Conditions returns every condition the checker evaluates.
func Conditions() []Condition { return slices.Clone(schemaConditions) }

func (k KeySpec) clone() KeySpec {
	k.Values = slices.Clone(k.Values)
	if k.Min != nil {
		k.Min = minOf(*k.Min)
	}
	k.Writers = maps.Clone(k.Writers)
	for w, r := range k.Writers {
		r.Values = slices.Clone(r.Values)
		if r.ActionValues != nil {
			sets := make(map[string][]string, len(r.ActionValues))
			for a, vs := range r.ActionValues {
				sets[a] = slices.Clone(vs)
			}
			r.ActionValues = sets
		}
		k.Writers[w] = r
	}
	return k
}

// minOf is a KeySpec.Min of v.
func minOf(v int64) *int64 { return &v }

var (
	schemaIndex = map[string]int{}
	legacyOf    = map[string]string{}
)

func init() {
	for i, k := range schemaKeys {
		schemaIndex[k.Name] = i
		if k.ReplacedBy != "" && k.DualWrite {
			legacyOf[k.ReplacedBy] = k.Name
		}
	}
}
