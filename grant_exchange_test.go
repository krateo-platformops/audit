package audit

import (
	"context"
	"os"
	"slices"
	"strings"
	"testing"

	"go.opentelemetry.io/otel/attribute"
)

// The grant exchange and the token exchange (the release after v0.19.0,
// authn#226). The request writer gains seven denial reasons, two action
// literals and the approver key; nothing else changes.

// grantExchangeReasons are the seven denial reasons of a grant exchange. Four
// of them are pam's too (same name, same meaning).
var grantExchangeReasons = []string{
	DenialReasonGrantNotFound, DenialReasonGrantExpired, DenialReasonGrantRevoked, DenialReasonGrantNotActive,
	DenialReasonGrantNotApproved, DenialReasonRequesterMismatch, DenialReasonCredentialGrantMismatch,
}

const grantUID = "00000000-0000-4000-8000-0000000000a1"

// authn's grant exchange, as authn printed its keys from its own emitter and
// ran each through Check(WriterRequest): the success set (31 keys), to which
// every other set is a change.
func grantExchangeSuccess() []attribute.KeyValue {
	return []attribute.KeyValue{
		attribute.String(KeyEventName, "audit"),
		attribute.String(KeyHTTPMethod, "POST"),
		attribute.String(KeyLegacyObjectUID, grantUID),
		attribute.String(KeyLegacyResourceGroup, "breakglass.krateo.io"),
		attribute.String(KeyLegacyResourceKind, "Grant"),
		attribute.String(KeyLegacyResourceName, "example-grant"),
		attribute.String(KeyLegacyResourceResource, "grants"),
		attribute.String(KeyLegacyResourceSubresource, "credential"),
		attribute.String(KeyLegacyResourceVersion, "v1alpha1"),
		attribute.String(KeyAction, ActionGrantExchange),
		attribute.String(KeyActorClass, "human"),
		attribute.Bool(KeyDryRun, false),
		attribute.Bool(KeyNoTraceContext, true),
		attribute.String(KeyObjectAPIGroup, "breakglass.krateo.io"),
		attribute.String(KeyObjectAPIVersion, "v1alpha1"),
		attribute.String(KeyObjectKind, "Grant"),
		attribute.String(KeyObjectName, "example-grant"),
		attribute.String(KeyObjectResource, "grants"),
		attribute.String(KeyObjectSubresource, "credential"),
		attribute.String(KeyObjectUID, grantUID),
		attribute.String(KeyOutcome, OutcomeSuccess),
		attribute.Bool(KeyPreview, false),
		attribute.String(KeySchemaVersion, "1"),
		attribute.String(KeyVerb, "create"),
		attribute.Int64(KeyRequestReceivedTime, 1766000000000000000),
		attribute.StringSlice(KeySourceIPs, []string{"10.0.0.1"}),
		attribute.String(KeyRequestURI, "/grant/exchange"),
		attribute.String(KeyLegacyOutcome, OutcomeSuccess),
		attribute.String(KeySessionID, "s1"),
		attribute.String(KeyUserName, "requester"),
		attribute.StringSlice(KeyUserRoles, []string{"devs"}),
	}
}

// grantSuccessApproved is the success set with the approver, as authn writes
// it once it adopts this release.
func grantSuccessApproved() []attribute.KeyValue {
	return with(grantExchangeSuccess(), attribute.String(KeyApproverUserName, "approver"))
}

func keyNames(attrs []attribute.KeyValue) []string {
	var out []string
	for _, kv := range attrs {
		out = append(out, string(kv.Key))
	}
	return out
}

func asOutcome(attrs []attribute.KeyValue, o string) []attribute.KeyValue {
	return with(attrs, attribute.String(KeyOutcome, o), attribute.String(KeyLegacyOutcome, o))
}

// authn's four printed shapes, plus the denied one with a reason.
func grantDeniedAfterRead(reason string) []attribute.KeyValue { // 32 keys
	return with(asOutcome(grantExchangeSuccess(), OutcomeDenied), attribute.String(KeyDenialReason, reason))
}

func grantDeniedBeforeRead(reason string) []attribute.KeyValue { // 30 keys
	return without(grantDeniedAfterRead(reason), KeyLegacyObjectUID, KeyObjectUID)
}

func grantFailedReadFailed() []attribute.KeyValue { // 29 keys
	return without(asOutcome(grantExchangeSuccess(), OutcomeFailure), KeyLegacyObjectUID, KeyObjectUID)
}

func grantFailedAfterRead() []attribute.KeyValue { // 31 keys
	return asOutcome(grantExchangeSuccess(), OutcomeFailure)
}

func tokenExchangeSuccess() []attribute.KeyValue {
	return with(without(grantExchangeSuccess(), KeyLegacyObjectUID, KeyObjectUID,
		KeyLegacyResourceGroup, KeyLegacyResourceKind, KeyLegacyResourceName, KeyLegacyResourceResource, KeyLegacyResourceSubresource, KeyLegacyResourceVersion,
		KeyObjectAPIGroup, KeyObjectAPIVersion, KeyObjectKind, KeyObjectName, KeyObjectResource, KeyObjectSubresource),
		attribute.String(KeyAction, ActionTokenExchange),
		attribute.String(KeyRequestURI, "/token/exchange"),
		attribute.String(KeyTokenAudience, "agentiko"),
		attribute.String(KeyObjectAPIVersion, "v1"), attribute.String(KeyLegacyResourceVersion, "v1"),
		attribute.String(KeyObjectResource, "secrets"), attribute.String(KeyLegacyResourceResource, "secrets"),
		attribute.String(KeyObjectName, "requester-clientconfig"), attribute.String(KeyLegacyResourceName, "requester-clientconfig"))
}

// authn's printed key sets are what the spec lists: 31, 32, 30, 30, 29 and 31 keys, and
// every one conforms for the request writer (the compatibility with what
// authn ships today, which records these reasons as invalid_request).
func TestGrantExchange_AuthnPrintedKeySetsConform(t *testing.T) {
	for _, tc := range []struct {
		name  string
		attrs []attribute.KeyValue
		keys  int
	}{
		{"success once it writes the approver", grantSuccessApproved(), 32},
		{"the earlier literal authn.pam.exchange, success", with(grantExchangeSuccess(), attribute.String(KeyAction, "authn.pam.exchange")), 31},
		{"the earlier literal authn.pam.exchange, denied", with(grantDeniedAfterRead(DenialReasonInvalidRequest), attribute.String(KeyAction, "authn.pam.exchange")), 32},
		{"denied after the grant was read (today invalid_request)", grantDeniedAfterRead(DenialReasonInvalidRequest), 32},
		{"denied after the grant was read, grant_not_approved", grantDeniedAfterRead(DenialReasonGrantNotApproved), 32},
		{"denied before the grant was read (step-up missing)", grantDeniedBeforeRead(DenialReasonStepUpRequired), 30},
		{"grant not found (today invalid_request)", grantDeniedBeforeRead(DenialReasonInvalidRequest), 30},
		{"grant not found", grantDeniedBeforeRead(DenialReasonGrantNotFound), 30},
		{"failed, the grant read failed", grantFailedReadFailed(), 29},
		{"failed after the grant read", grantFailedAfterRead(), 31},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if n := len(tc.attrs); n != tc.keys {
				t.Fatalf("the record has %d keys, authn printed %d", n, tc.keys)
			}
			if vs := Check(WriterRequest, tc.attrs); len(vs) != 0 {
				t.Errorf("Check(request) = %v", vs)
			}
		})
	}
	// The printed success set has no approver key: it stops conforming on
	// that one point, and conforms once authn writes the approver or marks it.
	printed := grantExchangeSuccess()
	if len(printed) != 31 {
		t.Fatalf("the printed success set has %d keys", len(printed))
	}
	if vs := Check(WriterRequest, printed); !slices.Equal(vs, []Violation{v15v(KeyApproverUserName, ReasonMissing)}) {
		t.Errorf("authn's printed success set: %v, want only the approver missing", vs)
	}
	// Control: the set is not accepted by accident. A status code beside the
	// denial, or the success set with a key missing, is refused.
	if vs := Check(WriterRequest, with(grantDeniedAfterRead(DenialReasonInvalidRequest), attribute.Int(KeyHTTPStatusCode, 403))); !slices.Contains(vs, v15v(KeyHTTPStatusCode, ReasonUnexpected)) {
		t.Errorf("a status code on a denied grant exchange: %v", vs)
	}
	if vs := Check(WriterRequest, without(grantExchangeSuccess(), KeyUserName)); len(vs) == 0 {
		t.Error("a grant exchange without its actor conforms")
	}
	// The token exchange's printed shape (a person's own credential).
	if vs := Check(WriterRequest, tokenExchangeSuccess()); len(vs) != 0 {
		t.Errorf("token.exchange success: %v", vs)
	}
}

// Each of the seven values: a denied request record with no status code. A
// status code is refused, as is the value on a success, a failure and on every
// other writer, and an off-list neighbour is bad-enum.
func TestGrantExchange_DenialReasons(t *testing.T) {
	for c, want := range map[string]string{
		DenialReasonGrantNotFound:           "grant_not_found",
		DenialReasonGrantExpired:            "grant_expired",
		DenialReasonGrantRevoked:            "grant_revoked",
		DenialReasonGrantNotActive:          "grant_not_active",
		DenialReasonGrantNotApproved:        "grant_not_approved",
		DenialReasonRequesterMismatch:       "requester_mismatch",
		DenialReasonCredentialGrantMismatch: "credential_grant_mismatch",
	} {
		if c != want {
			t.Errorf("constant %q, want %q", c, want)
		}
	}
	d, _ := LookupKey(KeyDenialReason)
	for _, r := range grantExchangeReasons {
		t.Run(r, func(t *testing.T) {
			denied := grantDeniedAfterRead(r)
			runV15(t, []v15Case{
				{"denied request record", WriterRequest, denied, nil},
				{"before the grant was read", WriterRequest, grantDeniedBeforeRead(r), nil},
				{"with a status code", WriterRequest, with(denied, attribute.Int(KeyHTTPStatusCode, 403)), []Violation{v15v(KeyHTTPStatusCode, ReasonUnexpected)}},
				{"on a success", WriterRequest, with(grantSuccessApproved(), attribute.String(KeyDenialReason, r)), []Violation{v15v(KeyDenialReason, ReasonUnexpected)}},
				{"on a failure", WriterRequest, with(grantFailedAfterRead(), attribute.String(KeyDenialReason, r)), []Violation{v15v(KeyDenialReason, ReasonUnexpected)}},
				{"on a controller", WriterController, with(deniedRecord(baseRecord(WriterController)), attribute.String(KeyDenialReason, r)), []Violation{v15v(KeyDenialReason, ReasonBadEnum)}},
				{"on the gateway", WriterGateway, with(deniedRecord(baseRecord(WriterGateway)), attribute.String(KeyDenialReason, r)), []Violation{v15v(KeyDenialReason, ReasonNotForWriter)}},
				{"on the action writer", WriterAction, with(deniedRecord(baseRecord(WriterAction)), attribute.String(KeyDenialReason, r)), []Violation{v15v(KeyDenialReason, ReasonBadEnum)}},
			})
			if !slices.Contains(d.Writers[WriterRequest].Values, r) {
				t.Errorf("%s: not in the request writer's closed set", r)
			}
			if slices.Contains(d.Writers[WriterController].Values, r) {
				t.Errorf("%s: in the controller writer's closed set", r)
			}
		})
	}
	// The set stays closed (a neighbour is bad-enum), and pam's own set is as
	// it was: grant_not_found, grant_expired and grant_revoked are not pam's.
	for _, r := range []string{"grant_missing", "grant_expired ", "Grant_Not_Found", "grant_not_exists", "approver_mismatch"} {
		runV15(t, []v15Case{{r, WriterRequest, grantDeniedAfterRead(r), []Violation{v15v(KeyDenialReason, ReasonBadEnum)}}})
	}
	for _, r := range []string{DenialReasonGrantNotFound, DenialReasonGrantExpired, DenialReasonGrantRevoked} {
		for a, vs := range d.Writers[WriterPAM].ActionValues {
			if slices.Contains(vs, r) {
				t.Errorf("%s is pam's value on %s", r, a)
			}
		}
	}
	// A request record of the same names as a deliberately skewed copy: a
	// control that the table can fail, a value missing from the set is found.
	set := slices.DeleteFunc(slices.Clone(d.Writers[WriterRequest].Values), func(v string) bool { return v == DenialReasonGrantExpired })
	if slices.Equal(set, d.Writers[WriterRequest].Values) {
		t.Error("control: removing a value changed nothing")
	}
}

// The meaning sentence is in the schema text word for word, as authn supplied
// it, and the grant block names no implementation.
func TestGrantExchange_MeaningSentenceVerbatim(t *testing.T) {
	const sentence = "At a grant exchange the four reasons do not overlap. grant_not_found: no grant of that name exists. grant_revoked: the grant was revoked (by its revocation mark, or by its state). grant_expired: the grant's state is expired, or its expiry time has passed, or too little time remains to issue a credential that ends no later than the grant. grant_not_active: the grant exists, is neither revoked nor expired, and is not in its active state (still requested, approved but not yet activated, or denied), or it is being deleted, or it has no expiry time. Checks run in the order requester, revocation, expiry, state, approval, so a grant that fails several reports the first."
	b, err := os.ReadFile("schema/v1.yaml")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if !strings.Contains(s, sentence) {
		t.Fatal("schema/v1.yaml does not carry authn's meaning sentence verbatim")
	}
	// Control: the check is word for word: one changed word is not found.
	if strings.Contains(s, strings.Replace(sentence, "no later than", "no earlier than", 1)) {
		t.Error("control: an altered sentence is found")
	}
	// The generic text: a grant is an approval object that authorises
	// privileged access; no implementation names in the block.
	start := strings.Index(s, "# The grant exchange's refusals")
	end := strings.Index(s, "# pam's refusals (v0.19.0)")
	if start < 0 || end < start {
		t.Fatalf("the grant exchange's block was not found (%d, %d)", start, end)
	}
	block := s[start:end]
	if !strings.Contains(strings.Join(strings.Fields(strings.ReplaceAll(block, "#", " ")), " "), "an approval object that authorises privileged access") {
		t.Error("the block does not say what a grant is")
	}
	for _, banned := range []string{"annotation", "Secret", "phase", "metadata", "spec.", "status.", "kubectl", "CRD", "label"} {
		if strings.Contains(block, banned) {
			t.Errorf("the grant exchange's block names an implementation: %q", banned)
		}
	}
	// Control: the ban list can fire.
	if !strings.Contains(s[end:end+4000], "annotation") {
		t.Error("control: the neighbouring pam block no longer names an annotation, so the ban list proves nothing")
	}
}

// Both literals are declared, in the schema text and in the registry the
// generated docs/schema.md prints, and they are no /delegate literal.
func TestGrantExchange_LiteralsDeclared(t *testing.T) {
	if ActionGrantExchange != "grant.exchange" || ActionTokenExchange != "token.exchange" {
		t.Errorf("constants %q, %q", ActionGrantExchange, ActionTokenExchange)
	}
	d, _ := LookupKey(KeyAction)
	for lit, meaning := range map[string]string{
		"grant.exchange": "a credential is exchanged for one bound to an approved grant",
		"token.exchange": "a person's own fresh credential is exchanged for a short token bound to one configured audience, with no delegation and no mapping object",
	} {
		if !strings.Contains(d.Description, lit+" ("+meaning+")") {
			t.Errorf("krateo.action's description does not declare %s as %q", lit, meaning)
		}
		doc, err := os.ReadFile("docs/schema.md")
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(doc), "| `request` | `"+lit+"` | ") {
			t.Errorf("docs/schema.md does not register %s under the request writer", lit)
		}
	}
	// A reader tells them apart from /delegate by the literal.
	for _, a := range []string{ActionGrantExchange, ActionTokenExchange} {
		if a == "authn.delegate" || strings.HasSuffix(a, ".delegate") {
			t.Errorf("%s reads as a delegate record", a)
		}
	}
	if ActionGrantExchange == ActionTokenExchange {
		t.Error("the two literals are one")
	}
	if got := with(delegateRecord(), attribute.String(KeyAction, "authn.delegate")); Check(WriterRequest, got) != nil {
		t.Errorf("the /delegate record changed: %v", Check(WriterRequest, got))
	}
	// Control: the description check can fail.
	if strings.Contains(d.Description, "grant.exchange (a credential is exchanged for one bound to an unapproved grant)") {
		t.Error("control: a wrong meaning is found")
	}
}

// token.audience on a token.exchange record: the one audience issued. The
// schema already holds it (v0.15.0): the request writer may write the key on a
// success, of format token_audience, as one string; this release only says so.
func TestTokenExchange_AudienceIsTheOneIssued(t *testing.T) {
	ok := tokenExchangeSuccess()
	if vs := Check(WriterRequest, ok); len(vs) != 0 {
		t.Fatalf("token.exchange success: %v", vs)
	}
	d, _ := LookupKey(KeyTokenAudience)
	if d.Type != TypeString || d.Format != FormatTokenAudience || d.OnlyWhen != CondIssuedOrAudienceRefused {
		t.Errorf("token.audience: %+v", d)
	}
	if !strings.Contains(d.Description, "On a token.exchange record that issued its token") {
		t.Error("the description does not say what token.exchange records carry")
	}
	runV15(t, []v15Case{
		{"success without the audience", WriterRequest, without(ok, KeyTokenAudience), []Violation{v15v(KeyTokenAudience, ReasonMissing)}},
		{"success, audience marked", WriterRequest, with(without(ok, KeyTokenAudience), attribute.String(KeyIncomplete, MarkerAudience)), []Violation{v15v(KeyTokenAudience, ReasonIncomplete)}},
		{"success with the audience", WriterRequest, ok, nil},
		{"another action's success, no audience", WriterRequest, with(without(ok, KeyTokenAudience), attribute.String(KeyAction, "authn.delegate")), nil},
		{"a /delegate success, no audience", WriterRequest, delegateRecord(), nil},
		{"a list of audiences", WriterRequest, with(ok, attribute.StringSlice(KeyTokenAudience, []string{"agentiko", "other"})), []Violation{v15v(KeyTokenAudience, ReasonBadType)}},
		{"a malformed audience", WriterRequest, with(ok, attribute.String(KeyTokenAudience, "Not An Audience")), []Violation{v15v(KeyTokenAudience, ReasonBadFormat)}},
		{"on a failure", WriterRequest, with(asOutcome(ok, OutcomeFailure), attribute.String(KeyTokenAudience, "agentiko")), []Violation{v15v(KeyTokenAudience, ReasonUnexpected)}},
		{"a denial that is no audience refusal", WriterRequest, with(asOutcome(ok, OutcomeDenied), attribute.String(KeyDenialReason, DenialReasonStepUpRequired)), []Violation{v15v(KeyTokenAudience, ReasonUnexpected)}},
	})
}

// krateo.audit.approver.user.name: the request writer's conditional key.
func TestApprover_Conditions(t *testing.T) {
	appr := attribute.String(KeyApproverUserName, "approver")
	d, ok := LookupKey(KeyApproverUserName)
	if !ok {
		t.Fatal("no approver key")
	}
	if KeyApproverUserName != "krateo.audit.approver.user.name" || d.Type != TypeString || d.Format != "" || d.Asserted || d.Marker != MarkerApprover {
		t.Errorf("key: %+v", d)
	}
	r := d.Writers[WriterRequest]
	if r.Level != LevelConditional || r.Format != FormatPrintableText || r.OnlyWhen != CondGrantExchangeApprover || !r.Markable || r.Check != CondGrantExchangeApproved {
		t.Errorf("request requirement: %+v", r)
	}
	for _, w := range []Writer{WriterGateway, WriterAction, WriterController, WriterPAM} {
		if d.Writers[w].Level != LevelNotApplicable {
			t.Errorf("%s: %+v, want not applicable", w, d.Writers[w])
		}
	}
	runV15(t, []v15Case{
		{"success", WriterRequest, with(grantExchangeSuccess(), appr), nil},
		{"success, approver marked", WriterRequest, with(grantExchangeSuccess(), attribute.String(KeyIncomplete, MarkerApprover)), []Violation{v15v(KeyApproverUserName, ReasonIncomplete)}},
		{"grant_not_approved, a self-approval", WriterRequest, with(grantDeniedAfterRead(DenialReasonGrantNotApproved), appr), nil},
		{"grant_not_approved, nobody approved", WriterRequest, grantDeniedAfterRead(DenialReasonGrantNotApproved), nil},
		{"success, no approver", WriterRequest, grantExchangeSuccess(), []Violation{v15v(KeyApproverUserName, ReasonMissing)}},
		{"another denial reason", WriterRequest, with(grantDeniedAfterRead(DenialReasonGrantNotActive), appr), []Violation{v15v(KeyApproverUserName, ReasonUnexpected)}},
		{"requester_mismatch", WriterRequest, with(grantDeniedAfterRead(DenialReasonRequesterMismatch), appr), []Violation{v15v(KeyApproverUserName, ReasonUnexpected)}},
		{"a failure", WriterRequest, with(grantFailedAfterRead(), appr), []Violation{v15v(KeyApproverUserName, ReasonUnexpected)}},
		{"a denial with no reason", WriterRequest, with(asOutcome(grantExchangeSuccess(), OutcomeDenied), appr), []Violation{v15v(KeyApproverUserName, ReasonUnexpected)}},
		{"another action, a success", WriterRequest, with(tokenExchangeSuccess(), appr), []Violation{v15v(KeyApproverUserName, ReasonUnexpected)}},
		{"a delegate success", WriterRequest, with(delegateRecord(), appr), []Violation{v15v(KeyApproverUserName, ReasonUnexpected)}},
		{"another action, grant_not_approved", WriterRequest, with(delegateRefusal(DenialReasonGrantNotApproved), appr), []Violation{v15v(KeyApproverUserName, ReasonUnexpected)}},
		{"no action", WriterRequest, with(without(grantExchangeSuccess(), KeyAction), appr), []Violation{v15v(KeyApproverUserName, ReasonUnexpected), v15v(KeyAction, ReasonMissing)}},
		{"on the controller", WriterController, with(baseRecord(WriterController), appr), []Violation{v15v(KeyApproverUserName, ReasonNotForWriter)}},
		{"on the gateway", WriterGateway, with(baseRecord(WriterGateway), appr), []Violation{v15v(KeyApproverUserName, ReasonNotForWriter)}},
		{"on the action writer", WriterAction, with(baseRecord(WriterAction), appr), []Violation{v15v(KeyApproverUserName, ReasonNotForWriter)}},
		{"on pam", WriterPAM, with(pamRequestRecord(), appr), []Violation{v15v(KeyApproverUserName, ReasonNotForWriter)}},
	})
	// The format: printable text, 1 to 1000 characters, no control or format
	// character, and never a list.
	runV15(t, []v15Case{{"empty", WriterRequest, with(grantExchangeSuccess(), attribute.String(KeyApproverUserName, "")), []Violation{v15v(KeyApproverUserName, ReasonEmpty)}}})
	for _, bad := range []string{"app\x00rover", "app\nrover", "app\u202erover", "app\u200brover", strings.Repeat("a", 1001), "app\x7frover"} {
		runV15(t, []v15Case{{"malformed " + bad[:min(len(bad), 6)], WriterRequest, with(grantExchangeSuccess(), attribute.String(KeyApproverUserName, bad)), []Violation{v15v(KeyApproverUserName, ReasonBadFormat)}}})
	}
	for _, good := range []string{"approver", "approver@example.com", "system:serviceaccount:a:b", strings.Repeat("a", 1000), "Appröver"} {
		runV15(t, []v15Case{{"well formed " + good[:min(len(good), 6)], WriterRequest, with(grantExchangeSuccess(), attribute.String(KeyApproverUserName, good)), nil}})
	}
	runV15(t, []v15Case{{"a list", WriterRequest, with(grantExchangeSuccess(), attribute.StringSlice(KeyApproverUserName, []string{"a", "b"})), []Violation{v15v(KeyApproverUserName, ReasonBadType)}}})
	// It is the format pam's user.name has.
	pamName, _ := LookupKey(KeyUserName)
	if pamName.Writers[WriterPAM].Format != r.Format {
		t.Errorf("pam's user.name is %q, the approver %q", pamName.Writers[WriterPAM].Format, r.Format)
	}
}

// The approver is identity: it is among the identity keys, so it is out of a
// span and an ordinary log line, and the leak detector names it.
func TestApprover_IsIdentity(t *testing.T) {
	d, _ := LookupKey(KeyApproverUserName)
	if !d.Identity || d.Asserted {
		t.Errorf("identity %v, asserted %v", d.Identity, d.Asserted)
	}
	// Control: a key that is no identity says so.
	if tok, _ := LookupKey(KeyTokenAudience); tok.Identity {
		t.Error("control: token.audience is identity")
	}
	// Its value is never in the Emit output of a record that does not carry it.
	e, rec := newEmitter(t, WithWriter(WriterRequest))
	e.Emit(context.Background(), Event{Action: ActionGrantExchange, Outcome: OutcomeSuccess})
	if _, there := attrs(only(t, rec))[KeyApproverUserName]; there {
		t.Error("Emit wrote an approver nobody gave it")
	}
}

// Emit: the Event field is written when it is of its format, and omitted and
// marked when it is not. The request writer is not strict, so nothing else
// changes and the record is still written.
func TestApprover_Emit(t *testing.T) {
	good := Event{UserName: "requester", UserRoles: []string{"devs"}, ActorClass: ClassHuman, Action: ActionGrantExchange, Verb: "create",
		Outcome: OutcomeSuccess, ApproverUserName: "approver"}
	for _, cfg := range []Writer{WriterRequest, ""} {
		var opts []Option
		if cfg != "" {
			opts = append(opts, WithWriter(cfg))
		}
		e, rec := newEmitter(t, opts...)
		e.Emit(context.Background(), good)
		a := attrs(only(t, rec))
		if v, ok := a[KeyApproverUserName]; !ok || v.AsString() != "approver" {
			t.Errorf("writer %q: approver = %v, %v", cfg, v, ok)
		}
		if inc, ok := a[KeyIncomplete]; ok && strings.Contains(inc.AsString(), MarkerApprover) {
			t.Errorf("writer %q: a good approver is marked: %s", cfg, inc.AsString())
		}
		for _, bad := range []string{"app\x00rover", "app\nrover", "app\u202erover", strings.Repeat("a", 1001)} {
			ev := good
			ev.ApproverUserName = bad
			e, rec := newEmitter(t, opts...)
			e.Emit(context.Background(), ev)
			a := attrs(only(t, rec))
			if _, ok := a[KeyApproverUserName]; ok {
				t.Errorf("writer %q: Emit wrote a malformed approver", cfg)
			}
			inc, ok := a[KeyIncomplete]
			if !ok || !slices.Contains(strings.Split(inc.AsString(), ","), MarkerApprover) {
				t.Errorf("writer %q: the omitted approver is not marked: %v", cfg, inc)
			}
			if _, ok := a[KeyUserName]; !ok {
				t.Errorf("writer %q: the record lost its actor", cfg)
			}
		}
	}
	// A success with no approver is marked approver (the key is required
	// there); a grant_not_approved refusal with none is not (it is optional).
	e, rec := newEmitter(t, WithWriter(WriterRequest))
	ev := good
	ev.ApproverUserName = ""
	e.Emit(context.Background(), ev)
	if inc, ok := attrs(only(t, rec))[KeyIncomplete]; !ok || !slices.Contains(strings.Split(inc.AsString(), ","), MarkerApprover) {
		t.Errorf("a success with no approver is not marked: %v", inc)
	}
	e, rec = newEmitter(t, WithWriter(WriterRequest))
	ev.Outcome, ev.DenialReason = OutcomeDenied, DenialReasonGrantNotApproved
	e.Emit(context.Background(), ev)
	if inc, ok := attrs(only(t, rec))[KeyIncomplete]; ok && strings.Contains(inc.AsString(), MarkerApprover) {
		t.Errorf("a grant_not_approved refusal with no approver is marked: %s", inc.AsString())
	}
	// token.exchange: the audience is required on a success, marked when absent.
	e, rec = newEmitter(t, WithWriter(WriterRequest))
	e.Emit(context.Background(), Event{UserName: "requester", Action: ActionTokenExchange, Outcome: OutcomeSuccess})
	if inc, ok := attrs(only(t, rec))[KeyIncomplete]; !ok || !slices.Contains(strings.Split(inc.AsString(), ","), MarkerAudience) {
		t.Errorf("a token.exchange success with no audience is not marked: %v", inc)
	}
	e, rec = newEmitter(t, WithWriter(WriterRequest))
	e.Emit(context.Background(), Event{UserName: "requester", Action: ActionTokenExchange, Outcome: OutcomeSuccess, TokenAudience: "agentiko"})
	if a := attrs(only(t, rec)); a[KeyTokenAudience].AsString() != "agentiko" || strings.Contains(a[KeyIncomplete].AsString(), MarkerAudience) {
		t.Errorf("a token.exchange success with its audience: %v", a)
	}
	e, rec = newEmitter(t, WithWriter(WriterRequest))
	e.Emit(context.Background(), Event{UserName: "requester", Action: "authn.delegate", Outcome: OutcomeSuccess})
	if inc := attrs(only(t, rec))[KeyIncomplete]; strings.Contains(inc.AsString(), MarkerAudience) {
		t.Errorf("a /delegate success is marked audience: %s", inc.AsString())
	}
	for _, w := range Writers() {
		if got := MarkerAllowed(MarkerApprover, w) && MarkerAllowed(MarkerAudience, w); got != (w == WriterRequest) {
			t.Errorf("MarkerAllowed(approver and audience, %s) = %v", w, got)
		}
	}
	// A marked, omitted approver is reported as incomplete: the gap is named.
	withMarker := with(grantExchangeSuccess(), attribute.String(KeyIncomplete, MarkerApprover))
	if vs := Check(WriterRequest, withMarker); !slices.Equal(vs, []Violation{v15v(KeyApproverUserName, ReasonIncomplete)}) {
		t.Errorf("a record that names the approver gap: %v", vs)
	}
	// The marker beside the value it says is missing is refused.
	both := with(withMarker, attribute.String(KeyApproverUserName, "approver"))
	if vs := Check(WriterRequest, both); !slices.Contains(vs, v15v(KeyApproverUserName, ReasonMarkedButPresent)) {
		t.Errorf("the marker beside the value: %v", vs)
	}
	// pam is strict and the key is not its own: its record loses it.
	pe, prec := newEmitter(t, WithWriter(WriterPAM))
	pev := good
	pev.Action = ActionPAMRequest
	pe.Emit(context.Background(), pev)
	if _, ok := attrs(only(t, prec))[KeyApproverUserName]; ok {
		t.Error("pam wrote the approver")
	}
}

// The differential against v0.19.0: for a generated corpus, what Check,
// RequiredKeys and the gap markers say about each record for each of the five
// writers, and what Emit writes for each Event under each writer and none, are
// byte for byte what v0.19.0 said and wrote. Records that use a new denial
// reason on the request writer are outside it. The expectation is
// testdata/v0.19.0/differential.txt, written by v0.19.0's own code
// (AUDIT_WRITE_GOLDEN, v20_diff_gen_test.go).
func TestDifferential_V0190(t *testing.T) {
	b, err := os.ReadFile("testdata/v0.19.0/differential.txt")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{}
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		k, v, _ := strings.Cut(l, " ")
		want[k] = v
	}
	diffPathExcluded = nil
	got := diffCorpus(t, diffRecords, diffEvents, nil)
	// The one declared tightening of the corpus: a pam record whose url.path is
	// not canonical is judged differently, so it is left out. Exactly one record
	// falls in it, and it is the one with this path; any other record that the
	// predicate takes turns this red.
	if !slices.Equal(diffPathExcluded, []string{"https://example.com/a"}) {
		t.Errorf("the records left out for a non-canonical pam url.path are %q, want exactly the one with https://example.com/a", diffPathExcluded)
	}
	if len(got) != 11 || len(want) != 11 {
		t.Fatalf("%d configurations here, %d in the file", len(got), len(want))
	}
	for k, w := range want {
		g := got[k]
		if len(g) != len(w) {
			t.Errorf("%s: %d records here, %d in the file", k, len(g)/8, len(w)/8)
			continue
		}
		n, compared, longMarks := 0, 0, 0
		for i := 0; i+8 <= len(w); i += 8 {
			if g[i:i+8] == diffLongEntryMark {
				longMarks++ // a value above its key's limit (v0.33.0): counted apart, below
				continue
			}
			if g[i:i+8] == "--------" {
				continue // a record that uses a new value or action: outside the differential
			}
			compared++
			if w[i:i+8] != g[i:i+8] {
				n++
			}
		}
		if n > 0 {
			t.Errorf("%s: %d of %d records differ from v0.19.0", k, n, compared)
			diffReport(t, k, w, g)
		}
		// The records with a value above its key's limit are a separate count: they are outside the
		// comparison by the limits of v0.33.0, so 3/4 is asked of the rest (the old minimum, for the
		// new values and actions), and an absolute half of the corpus, so a growing exception cannot empty it.
		if rest := len(w)/8 - longMarks; compared < rest*3/4 || compared < len(w)/8/2 {
			t.Errorf("%s: only %d of %d records compared (%d outside by a value above its limit)", k, compared, len(w)/8, longMarks)
		}
	}
}

// The control: the differential sees a change. Every denied request record
// of the corpus given a new reason is judged differently from v0.19.0, so the
// comparison fails on it; and the corpus is not trivial.
func TestDifferential_DetectsAChange(t *testing.T) {
	b, err := os.ReadFile("testdata/v0.19.0/differential.txt")
	if err != nil {
		t.Fatal(err)
	}
	var wantReq string
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if k, v, _ := strings.Cut(l, " "); k == "check/request" {
			wantReq = v
		}
	}
	got := diffCorpus(t, diffRecords, 0, func(attrs []attribute.KeyValue) []attribute.KeyValue {
		return with(attrs, attribute.String(KeyDenialReason, DenialReasonGrantNotFound), attribute.String(KeyOutcome, OutcomeDenied))
	})["check/request"]
	if got == wantReq {
		t.Fatal("a corpus whose records all carry a new reason matches v0.19.0: the differential cannot see a change")
	}
	// The corpus is not trivial: most of its digests are distinct, and the
	// writers do not agree with one another.
	uniq := map[string]bool{}
	skipped := 0
	for i := 0; i+8 <= len(wantReq); i += 8 {
		uniq[wantReq[i:i+8]] = true
		if wantReq[i:i+8] == "--------" {
			skipped++
		}
	}
	if len(uniq) < 100 {
		t.Errorf("only %d distinct judgements in %d records", len(uniq), len(wantReq)/8)
	}
	if skipped > len(wantReq)/8/4 {
		t.Errorf("%d of %d request records are outside the differential", skipped, len(wantReq)/8)
	}
}

// The markers approver and audience are the request writer's: a record of any
// other writer that lists one is refused (bad-format on the list). Control: the
// request writer's record lists them and conforms on the list.
func TestGrantExchange_MarkersAreTheRequestWriters(t *testing.T) {
	for _, m := range []string{MarkerApprover, MarkerAudience} {
		for _, w := range []Writer{WriterGateway, WriterAction, WriterController, WriterPAM} {
			rec := with(baseRecord(w), attribute.String(KeyIncomplete, m))
			if vs := Check(w, rec); !slices.Contains(vs, v15v(KeyIncomplete, ReasonBadFormat)) {
				t.Errorf("marker %s on %s: %v", m, w, vs)
			}
		}
		rec := with(baseRecord(WriterRequest), attribute.String(KeyIncomplete, m))
		if vs := Check(WriterRequest, rec); slices.Contains(vs, v15v(KeyIncomplete, ReasonBadFormat)) {
			t.Errorf("control: marker %s on the request writer is refused: %v", m, vs)
		}
	}
}

// A malformed approver is marked only on a grant.exchange record; on another
// action the value is just not written. Control: on grant.exchange it is marked.
func TestApprover_MarkedOnlyOnAGrantExchange(t *testing.T) {
	for _, tc := range []struct {
		action string
		marked bool
	}{{ActionGrantExchange, true}, {ActionTokenExchange, false}, {"authn.delegate", false}, {"call", false}} {
		e, rec := newEmitter(t, WithWriter(WriterRequest))
		e.Emit(context.Background(), Event{UserName: "requester", Action: tc.action, Outcome: OutcomeSuccess, ApproverUserName: "app\x00rover"})
		a := attrs(only(t, rec))
		if _, ok := a[KeyApproverUserName]; ok {
			t.Errorf("%s: a malformed approver was written", tc.action)
		}
		if got := strings.Contains(a[KeyIncomplete].AsString(), MarkerApprover); got != tc.marked {
			t.Errorf("%s: approver marked = %v, want %v", tc.action, got, tc.marked)
		}
	}
}
