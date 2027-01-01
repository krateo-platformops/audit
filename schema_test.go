package audit

import (
	"bytes"
	"os"
	"slices"
	"strings"
	"testing"
)

// The required keys per writer, written out by hand from the proposal's field
// table (installer#716 §1.2), so a wrong level in schema/v1.yaml or in the
// generator cannot pass unseen: the checker and the falsifier both read the
// generated table, and this list does not.
func TestSchema_RequiredKeysPerWriter(t *testing.T) {
	want := map[Writer][]string{
		// From v0.26.0 the keys that name a caller (user.name) or one attempt's
		// request (the method, the URI, the source addresses, the session) are
		// conditional for the request writer, not required outright: a refusal
		// before any account was identified has no caller, and a summary of
		// repeated attempts has no request of its own. Check still demands
		// each of them on a record that is one attempt of a known caller
		// (TestSignIn_*).
		WriterRequest: {"event.name", "krateo.audit.schema_version", "krateo.action",
			"krateo.audit.verb", "krateo.audit.outcome"},
		WriterGateway: {"event.name", "krateo.audit.schema_version", "user.name", "krateo.action",
			"krateo.audit.verb", "http.request.method", "krateo.audit.outcome",
			"server.address", "krateo.request.source_ips", "krateo.audit.gateway.route"},
		WriterAction: {"event.name", "krateo.audit.schema_version", "user.name", "krateo.audit.actor_class",
			"krateo.action", "krateo.audit.verb", "krateo.audit.outcome"},
		WriterController: {"event.name", "krateo.audit.schema_version", "user.name", "krateo.audit.actor_class",
			"krateo.action", "krateo.audit.verb", "krateo.audit.outcome"},
		WriterPAM: {"event.name", "krateo.audit.schema_version", "user.name",
			"krateo.action", "krateo.audit.verb", "http.request.method", "krateo.audit.outcome", "url.path",
			"krateo.request.source_ips", "krateo.request.received_time_unix_nano", "krateo.audit.request_id",
			"krateo.audit.record_phase"},
		// v0.27.0: an event an identity provider recorded: the id, the type and
		// the realm of the event, and no verb, method or target.
		WriterIdentityProvider: {"event.name", "krateo.audit.schema_version", "krateo.action", "krateo.audit.outcome",
			"krateo.audit.source_event.id", "krateo.audit.source_event.type", "krateo.audit.identity_provider.realm"},
	}
	for _, w := range Writers() {
		var got []string
		for _, k := range Keys() {
			if k.Writers[w].Level == LevelRequired {
				got = append(got, k.Name)
			}
		}
		slices.Sort(got)
		exp := slices.Clone(want[w])
		slices.Sort(exp)
		if !slices.Equal(got, exp) {
			t.Errorf("%s required keys:\n got %v\nwant %v", w, got, exp)
		}
	}
}

// Rulings D1, D2 and the gaps, as the schema states them.
func TestSchema_Rulings(t *testing.T) {
	get := func(k string) KeySpec {
		s, ok := LookupKey(k)
		if !ok {
			t.Fatalf("%s is not in the schema", k)
		}
		return s
	}
	// D1: a preview marker, a bool, that the gateway cannot establish.
	if p := get(KeyPreview); p.Type != TypeBool || p.Writers[WriterGateway].Level != LevelNotEstablished {
		t.Errorf("preview: %+v", p)
	}
	// D2: the actor class is the claim's four values, for every writer; human
	// and gateway writers omit and mark it, controllers and tool executors
	// always write it. v0.15.0: the request writer's set adds public, no
	// credential's class (audit#38).
	ac := get(KeyActorClass)
	for _, w := range Writers() {
		want := []string{"human", "agent", "controller", "service"}
		if w == WriterRequest {
			want = append(want, "public")
		}
		if !slices.Equal(ac.Writers[w].Values, want) {
			t.Errorf("actor_class values for %s = %v, want %v", w, ac.Writers[w].Values, want)
		}
	}
	for _, w := range []Writer{WriterRequest, WriterGateway} {
		// From v0.26.0 the request writer's is checked when the caller is
		// required: known, and not optional (a refusal before any account was
		// identified has no class, nor an exchange refused for its subject token
		// that did not name its caller).
		wantCheck := map[Writer]Condition{WriterRequest: CondCallerRequired}[w]
		if r := ac.Writers[w]; r.Level != LevelConditional || !r.Markable || r.Check != wantCheck {
			t.Errorf("actor_class for %s = %+v, want conditional on the claim, markable, checked %q", w, r, wantCheck)
		}
	}
	// The renames, side by side.
	for old, cur := range map[string]string{
		"outcome": KeyOutcome, "k8s.resource.group": KeyObjectAPIGroup, "k8s.resource.version": KeyObjectAPIVersion,
		"k8s.resource.resource": KeyObjectResource, "k8s.resource.subresource": KeyObjectSubresource,
		"k8s.resource.kind": KeyObjectKind, "k8s.resource.name": KeyObjectName, "k8s.object.uid": KeyObjectUID,
		"k8s.object.generation": KeyObjectGeneration, "k8s.object.resource_version": KeyObjectResourceVersion,
		"enduser.id": KeyUserName,
	} {
		if got := get(old).ReplacedBy; got != cur {
			t.Errorf("%s replaced by %q, want %q", old, got, cur)
		}
		// enduser.id is written only where it is written today (snowplow, a
		// caller that sets EndUserID): Emit never adds it beside user.name.
		dual := old != "enduser.id"
		if get(old).DualWrite != dual {
			t.Errorf("%s: DualWrite = %v, want %v", old, get(old).DualWrite, dual)
		}
		if want := map[bool]string{true: old, false: ""}[dual]; LegacyKey(cur) != want {
			t.Errorf("LegacyKey(%s) = %q, want %q", cur, LegacyKey(cur), want)
		}
	}
	// Gap a, as ruled: a record is never dropped. user.name is required of
	// every writer, and markable: a record with no actor is emitted marked.
	// From v0.26.0 the request writer's is required whenever the caller is known
	// (a sign-in refused before any account was identified has none).
	for _, w := range Writers() {
		r := get(KeyUserName).Writers[w]
		if w == WriterIdentityProvider {
			// v0.27.0: the reader's lookup of user.id, optional, no marker of its own.
			if r.Level != LevelOptional || r.Markable || r.NotWhen != CondIDPNoActor { // (user.name, not user.id)
				t.Errorf("user.name for %s = %+v, want optional, not markable, not on a record with no actor", w, r)
			}
			continue
		}
		if w == WriterRequest {
			if r.Level != LevelConditional || r.Check != CondCallerRequired || !r.Markable || get(KeyUserName).Marker != "actor" {
				t.Errorf("user.name for %s = %+v, want required when the caller is required (known, not optional), and markable as actor", w, r)
			}
			continue
		}
		if r.Level != LevelRequired || !r.Markable || get(KeyUserName).Marker != "actor" {
			t.Errorf("user.name for %s = %+v, want required and markable as actor", w, r)
		}
	}
	// k8s.namespace.name is kept, and event.name stays as an attribute.
	get(KeyNamespace)
	if get(KeyEventName).Writers[WriterController].Level != LevelRequired {
		t.Errorf("event.name must stay required")
	}
	// method_original exists only beside _OTHER: required there, unexpected anywhere else.
	if mo := get(KeyHTTPMethodOriginal); mo.OnlyWhen != CondMethodOther || mo.Writers[WriterRequest].Check != CondMethodOther {
		t.Errorf("http.request.method_original: OnlyWhen %q, request check %q; want both %q", mo.OnlyWhen, mo.Writers[WriterRequest].Check, CondMethodOther)
	}
	// Gap d: a Kubernetes target always names its resource.
	if r := get(KeyObjectResource).Writers[WriterController]; r.Check != CondK8sTarget {
		t.Errorf("object_ref.resource for a controller = %+v, want it conditional on a Kubernetes target", r)
	}
}

func TestSchema_ClassesAndOutcomesMatchTheEnums(t *testing.T) {
	// The credential classes are every writer's set (the controller's, here),
	// and Known is exactly them; the request writer's set adds ClassPublic,
	// which is not Known (v0.15.0).
	ac, _ := LookupKey(KeyActorClass)
	credential := ac.Writers[WriterController].Values
	if got := []string{string(ClassHuman), string(ClassAgent), string(ClassController), string(ClassService)}; !slices.Equal(got, credential) {
		t.Errorf("Class constants %v differ from the schema's %v", got, credential)
	}
	for _, c := range ac.Writers[WriterRequest].Values {
		if Class(c).Known() != slices.Contains(credential, c) {
			t.Errorf("Class(%q).Known() = %v", c, Class(c).Known())
		}
	}
	if got := ac.Writers[WriterRequest].Values; !slices.Equal(got, append(slices.Clone(credential), string(ClassPublic))) {
		t.Errorf("the request writer's classes %v, want the credential classes and %s", got, ClassPublic)
	}
	oc, _ := LookupKey(KeyOutcome)
	if got := []string{OutcomeSuccess, OutcomeFailure, OutcomeDenied, OutcomeUnknown}; !slices.Equal(got, oc.Values) {
		t.Errorf("Outcome constants %v differ from the schema's %v", got, oc.Values)
	}
}

func TestSchema_EveryConditionHasARule(t *testing.T) {
	if len(Conditions()) == 0 {
		t.Fatal("no condition: the arm tests nothing")
	}
	for _, c := range Conditions() {
		if _, known := evalCondition(c, nil); !known {
			t.Errorf("condition %s has no rule in evalCondition", c)
		}
	}
	if _, known := evalCondition("no-such-condition", nil); known {
		t.Errorf("evalCondition knows a condition the schema does not declare")
	}
}

func TestSchema_IdentityAndAssertion(t *testing.T) {
	var identity []string
	for _, k := range Keys() {
		if k.Identity && k.Asserted {
			t.Errorf("%s is both identity and asserted", k.Name)
		}
		if k.Asserted != (strings.HasPrefix(k.Name, "krateo.audit.asserted.") || strings.HasPrefix(k.Name, clientPrefix)) {
			t.Errorf("%s: asserted keys, and only they, live under krateo.audit.asserted. or %s", k.Name, clientPrefix)
		}
		if k.Identity {
			identity = append(identity, k.Name)
		}
	}
	// installer#716 §4.1, plus enduser.id.
	want := []string{"user.name", "user.roles", "krateo.audit.on_behalf_of.user.name", "krateo.audit.delegation",
		"krateo.audit.impersonated_user.name", "krateo.audit.impersonated_user.roles", "krateo.audit.lookup.identity_claim",
		"krateo.audit.affected_user.name", "krateo.request.uri", "krateo.request.source_ips", "enduser.id",
		"krateo.audit.identity.claim",     // v0.15.0, audit#37
		"krateo.audit.pam.grant_id",       // v0.19.0: a grant's name can carry a person's
		"krateo.audit.approver.user.name", // the grant exchange: who approved a grant
		"krateo.audit.membership.group",   // identity-lifecycle#100
		"krateo.request.client_address", "krateo.request.claimed_addresses",
		"krateo.audit.affected_user.uid",                                                                      // v0.24.0: an address can be personal data
		"krateo.audit.reserved_for.claim",                                                                     // v0.27.0: the account a name is reserved for
		"krateo.audit.moved_to.claim",                                                                         // v0.38.0: the account a username is moved to
		"krateo.audit.affected_user.claim",                                                                    // v0.29.0: the identity whose sign-in was ended
		"krateo.audit.review.subject_name",                                                                    // v0.30.0: the name of a decision's subject, a person's for a User
		"krateo.audit.access.recipients",                                                                      // v0.33.0: who got a right, by name
		"krateo.audit.access.recipients_before",                                                               // v0.33.0: who had it before
		"krateo.audit.membership.origin_ref.name",                                                             // v0.34.0: an invitation's name can carry a person's
		"krateo.audit.account.groups", "krateo.audit.account.groups_before", "krateo.audit.invitation.groups", // v0.34.0: the groups of a person's account or invitation
		"krateo.audit.identity_provider.groups_at_reading",                                                   // v0.39.0: the groups of a created account
		"krateo.audit.identity_provider.group_id",                                                            // v0.39.0: the group an administrator's action was about, a membership beside the person
		"krateo.audit.identity_provider.impersonator.id", "krateo.audit.identity_provider.impersonator.name", // v0.39.0: the administrator in whose hands a session was
		"user.id"} // v0.27.0: the identity provider's id of the actor
	slices.Sort(identity)
	slices.Sort(want)
	if !slices.Equal(identity, want) {
		t.Errorf("identity keys:\n got %v\nwant %v", identity, want)
	}
}

func TestSchema_EmbeddedYAMLIsTheFile(t *testing.T) {
	raw, err := os.ReadFile("schema/v1.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(SchemaYAML(), raw) {
		t.Errorf("SchemaYAML() is not schema/v1.yaml")
	}
}

func TestSchema_AccessorsReturnCopies(t *testing.T) {
	k, _ := LookupKey(KeyVerb)
	k.Values[0] = "mutated"
	k.Writers[WriterRequest] = Requirement{}
	again, _ := LookupKey(KeyVerb)
	if again.Values[0] == "mutated" || again.Writers[WriterRequest].Level != LevelRequired {
		t.Errorf("LookupKey shares the schema table with its caller")
	}
	tr := Target()
	tr.Keys[0] = "mutated"
	if Target().Keys[0] == "mutated" {
		t.Errorf("Target shares the schema table with its caller")
	}
}
