package audit

import (
	"context"
	"slices"
	"strings"
	"testing"

	"go.opentelemetry.io/otel/attribute"
)

// v0.32.0: the link between the identity provider's record of a sign-in and
// authn's record of the same one: session_sha256 on both, client_id on authn's.
// All optional, never marked.

const (
	linkVectorID   = "example-session-id"
	linkVectorHash = "647036fec4233804e508628db8108f47e818508b2de6b459f56114dccc262c9a"
	linkEmptyHash  = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
)

func linkHash() attribute.KeyValue {
	return attribute.String(KeyIdentityProviderSessionSHA256, linkVectorHash)
}

// linkLogin is a refused sign-in of a known account on action: a record of the
// request writer that conforms on every sign-in action.
func linkLogin(action string) []attribute.KeyValue {
	return signInRec(action, DenialReasonAccountDisabled)
}

func TestV32Link_TheHelperFormsTheHash(t *testing.T) {
	if got := IdentityProviderSessionHash(linkVectorID); got != linkVectorHash {
		t.Errorf("IdentityProviderSessionHash(%q) = %q, want the vector %q", linkVectorID, got, linkVectorHash)
	}
	if got := IdentityProviderSessionHash(""); got != "" {
		t.Errorf("no session id: %q, want no hash", got)
	}
	// no trimming, no prefix: a space is a different id
	if IdentityProviderSessionHash(linkVectorID+" ") == linkVectorHash || IdentityProviderSessionHash(linkVectorID) == IdentityProviderSessionHash("Example-Session-Id") {
		t.Error("the hash is not over the id exactly as given")
	}
	if !ValidSHA256Hex(IdentityProviderSessionHash("x")) {
		t.Error("the hash is not lowercase hex")
	}
	if !slices.Equal(SignInLinkActions(), []string{"authn.login.oidc", "authn.login.oauth", "authn.stepup.oidc"}) {
		t.Errorf("SignInLinkActions() = %v", SignInLinkActions())
	}
	if !slices.Equal(SignInSessionActions(), []string{"authn.login.oidc", "authn.stepup.oidc"}) {
		t.Errorf("SignInSessionActions() = %v", SignInSessionActions())
	}
	SignInLinkActions()[0] = "x"
	if SignInLinkActions()[0] != "authn.login.oidc" {
		t.Error("the helper's result is shared with the next call")
	}
	for _, a := range []string{ActionIDPSignin, ActionIDPSignout, ActionIDPCredentialSet, ActionIDPSetupLinkUsed} {
		if !slices.Contains(IdentityProviderSessionActions(), a) {
			t.Errorf("%s is not an action that may name a session", a)
		}
	}
	for _, a := range []string{ActionIDPAdminCreate, ActionIDPAdminAction} {
		if slices.Contains(IdentityProviderSessionActions(), a) {
			t.Errorf("%s may name a session", a)
		}
	}
}

func TestV32Link_BothWritersAreValidWithAndWithoutIt(t *testing.T) {
	// the identity provider's record
	for _, a := range []string{ActionIDPSignin, ActionIDPSignout, ActionIDPCredentialSet, ActionIDPEmailChanged, ActionIDPResetRequested} {
		base := idpRecord(a, OutcomeSuccess)
		for name, rec := range map[string][]attribute.KeyValue{
			a + " without":       base,
			a + " with the hash": with(base, linkHash()),
		} {
			if got := Check(WriterIdentityProvider, rec); len(got) != 0 {
				t.Errorf("%s: %v", name, got)
			}
		}
	}
	// authn's record: a refused login, and a logout that succeeded
	for _, a := range []string{ActionAuthnLoginOIDC, ActionAuthnLoginOAuth, ActionAuthnStepupOIDC} {
		base := linkLogin(a)
		cases := map[string][]attribute.KeyValue{
			a + " without":       base,
			a + " with a client": with(base, attribute.String(KeyIdentityProviderClientID, "example-portal")),
		}
		if a != ActionAuthnLoginOAuth { // oauth has no ID token, so never a hash
			cases[a+" with the hash"] = with(base, linkHash())
			cases[a+" with both"] = with(base, linkHash(), attribute.String(KeyIdentityProviderClientID, "example-portal"))
		}
		for name, rec := range cases {
			if got := Check(WriterRequest, rec); len(got) != 0 {
				t.Errorf("%s: %v", name, got)
			}
		}
	}
	logout := kvs(emitSession(t, logoutEvent(OutcomeSuccess)))
	if got := Check(WriterRequest, logout); len(got) != 0 {
		t.Errorf("a logout without the link: %v", got)
	}
}

func TestV32Link_RefusedWhereTheLinkHasNoPlace(t *testing.T) {
	un := func(k string) Violation { return vio(k, ReasonUnexpected) }
	// no provider session in a password, directory or service-account login
	for _, a := range []string{ActionAuthnLoginBasic, ActionAuthnLoginLDAP, ActionAuthnLoginServiceAccount} {
		base := linkLogin(a)
		if got := Check(WriterRequest, with(base, linkHash())); !slices.Contains(got, un(KeyIdentityProviderSessionSHA256)) {
			t.Errorf("a session hash on %s: %v", a, got)
		}
		if got := Check(WriterRequest, with(base, attribute.String(KeyIdentityProviderClientID, "example-portal"))); !slices.Contains(got, un(KeyIdentityProviderClientID)) {
			t.Errorf("a client id on %s: %v", a, got)
		}
	}
	// oauth has no ID token: a client, never a hash
	if got := Check(WriterRequest, with(linkLogin(ActionAuthnLoginOAuth), linkHash())); !slices.Contains(got, un(KeyIdentityProviderSessionSHA256)) {
		t.Errorf("a session hash on authn.login.oauth: %v", got)
	}
	// a logout has neither value
	logoutRec := kvs(emitSession(t, logoutEvent(OutcomeSuccess)))
	if got := Check(WriterRequest, with(logoutRec, linkHash())); !slices.Contains(got, un(KeyIdentityProviderSessionSHA256)) {
		t.Errorf("a session hash on authn.logout: %v", got)
	}
	if got := Check(WriterRequest, with(logoutRec, attribute.String(KeyIdentityProviderClientID, "example-portal"))); !slices.Contains(got, un(KeyIdentityProviderClientID)) {
		t.Errorf("a client id on authn.logout: %v", got)
	}
	// a request writer's record that is no sign-in
	logoutEnded := logoutRec
	other := with(logoutEnded, attribute.String(KeyAction, ActionAuthnSessionEnd))
	if got := Check(WriterRequest, with(other, linkHash())); !slices.Contains(got, un(KeyIdentityProviderSessionSHA256)) {
		t.Errorf("a session hash on authn.session.end: %v", got)
	}
	// an administrator's action of the provider names no session
	admin := idpRecord(ActionIDPAdminCreate, OutcomeSuccess)
	if got := Check(WriterIdentityProvider, with(admin, linkHash())); !slices.Contains(got, un(KeyIdentityProviderSessionSHA256)) {
		t.Errorf("a session hash on idp.admin.create: %v", got)
	}
	// the hash and the client are no key of the other writers
	for _, w := range []Writer{WriterGateway, WriterAction, WriterController, WriterPAM} {
		for _, k := range []string{KeyIdentityProviderSessionSHA256, KeyIdentityProviderClientID} {
			got := Check(w, with(baseRecord(w), attribute.String(k, linkVectorHash)))
			if !slices.Contains(got, vio(k, ReasonNotForWriter)) {
				t.Errorf("%s on %s: %v", k, w, got)
			}
		}
	}
}

func TestV32Link_TheValueRules(t *testing.T) {
	idp := idpRecord(ActionIDPSignin, OutcomeSuccess)
	login := linkLogin(ActionAuthnLoginOIDC)
	for _, c := range []struct {
		name string
		w    Writer
		rec  []attribute.KeyValue
		want Violation
	}{
		{"the hash of no input, provider", WriterIdentityProvider, with(idp, attribute.String(KeyIdentityProviderSessionSHA256, linkEmptyHash)), vio(KeyIdentityProviderSessionSHA256, ReasonUnexpected)},
		{"the hash of no input, authn", WriterRequest, with(login, attribute.String(KeyIdentityProviderSessionSHA256, linkEmptyHash)), vio(KeyIdentityProviderSessionSHA256, ReasonUnexpected)},
		{"a hash in capitals", WriterRequest, with(login, attribute.String(KeyIdentityProviderSessionSHA256, strings.ToUpper(linkVectorHash))), vio(KeyIdentityProviderSessionSHA256, ReasonBadFormat)},
		{"a hash that is the id", WriterRequest, with(login, attribute.String(KeyIdentityProviderSessionSHA256, linkVectorID)), vio(KeyIdentityProviderSessionSHA256, ReasonBadFormat)},
	} {
		if got := Check(c.w, c.rec); !slices.Contains(got, c.want) {
			t.Errorf("%s: want %v in %v", c.name, c.want, got)
		}
	}
}

func TestV32Link_EmitKeepsItWhereItBelongs(t *testing.T) {
	withClock(t, idpNow)
	// the provider's record
	ev := idpEvent(ActionIDPSignin, OutcomeSuccess)
	ev.IdentityProvider.SessionSHA256 = IdentityProviderSessionHash(linkVectorID)
	e, r := newEmitter(t, WithWriter(WriterIdentityProvider))
	if err := e.EmitChecked(context.Background(), ev); err != nil {
		t.Fatalf("EmitChecked: %v", err)
	}
	got := attrs(only(t, r))
	if v, ok := got[KeyIdentityProviderSessionSHA256]; !ok || v.AsString() != linkVectorHash {
		t.Errorf("the hash on idp.signin: %v", got[KeyIdentityProviderSessionSHA256])
	}
	if _, ok := got[KeyIncomplete]; ok {
		t.Errorf("a marker on a record with the link: %v", got[KeyIncomplete])
	}
	// the same Event as an administrator's action: both left out
	adm := idpEvent(ActionIDPAdminCreate, OutcomeSuccess)
	adm.IdentityProvider.SessionSHA256 = IdentityProviderSessionHash(linkVectorID)
	adm.IdentityProvider.ResourceType, adm.IdentityProvider.ResourcePath = "clients", "clients/example"
	e, r = newEmitter(t, WithWriter(WriterIdentityProvider))
	_ = e.EmitChecked(context.Background(), adm)
	if _, ok := attrs(only(t, r))[KeyIdentityProviderSessionSHA256]; ok {
		t.Error("Emit wrote a session hash on idp.admin.create")
	}
	// the hash of no input is left out, without a marker
	bad := idpEvent(ActionIDPSignin, OutcomeSuccess)
	bad.IdentityProvider.SessionSHA256 = linkEmptyHash
	e, r = newEmitter(t, WithWriter(WriterIdentityProvider))
	_ = e.EmitChecked(context.Background(), bad)
	got = attrs(only(t, r))
	if _, ok := got[KeyIdentityProviderSessionSHA256]; ok {
		t.Error("Emit wrote the hash of no input")
	}
	if _, ok := got[KeyIncomplete]; ok {
		t.Errorf("a marker for a key that is no gap: %v", got[KeyIncomplete])
	}

	// authn's record
	login := func(action string) Event {
		ev := logoutEvent(OutcomeDenied)
		ev.Action, ev.DenialReason = action, DenialReasonAccountDisabled
		ev.URLPath, ev.RequestURI = "/login", "/login"
		ev.IdentityProvider.SessionSHA256 = IdentityProviderSessionHash(linkVectorID)
		ev.IdentityProvider.ClientID = "example-portal"
		return ev
	}
	for _, a := range []string{ActionAuthnLoginOIDC, ActionAuthnStepupOIDC} {
		rec := emitSession(t, login(a))
		if v, ok := rec[KeyIdentityProviderSessionSHA256]; !ok || v.AsString() != linkVectorHash {
			t.Errorf("the hash on %s: %v", a, rec[KeyIdentityProviderSessionSHA256])
		}
		if v, ok := rec[KeyIdentityProviderClientID]; !ok || v.AsString() != "example-portal" {
			t.Errorf("the client on %s: %v", a, rec[KeyIdentityProviderClientID])
		}
		if got := Check(WriterRequest, kvs(rec)); len(got) != 0 {
			t.Errorf("%s: the record does not conform: %v", a, got)
		}
	}
	// oauth: the client, never the hash
	rec := emitSession(t, login(ActionAuthnLoginOAuth))
	if _, ok := rec[KeyIdentityProviderSessionSHA256]; ok {
		t.Error("Emit wrote a session hash on authn.login.oauth")
	}
	if _, ok := rec[KeyIdentityProviderClientID]; !ok {
		t.Error("Emit left out the client on authn.login.oauth")
	}
	// a logout: neither
	lo := logoutEvent(OutcomeSuccess)
	lo.IdentityProvider.SessionSHA256 = IdentityProviderSessionHash(linkVectorID)
	lo.IdentityProvider.ClientID = "example-portal"
	rec = emitSession(t, lo)
	for _, k := range []string{KeyIdentityProviderSessionSHA256, KeyIdentityProviderClientID} {
		if _, ok := rec[k]; ok {
			t.Errorf("Emit wrote %s on authn.logout", k)
		}
	}
	// on an action that stands beside no provider record: left out
	ex := logoutEvent(OutcomeSuccess)
	ex.Action = ActionAuthnSessionEnd
	ex.IdentityProvider.SessionSHA256 = IdentityProviderSessionHash(linkVectorID)
	ex.IdentityProvider.ClientID = "example-portal"
	rec, _ = emitSessionErr(t, ex)
	for _, k := range []string{KeyIdentityProviderSessionSHA256, KeyIdentityProviderClientID} {
		if _, ok := rec[k]; ok {
			t.Errorf("Emit wrote %s on authn.session.end", k)
		}
	}
}

func TestV32Link_ARecordOfV029StaysValid(t *testing.T) {
	// the records of v0.29.0's sign-in and session actions have none of the keys
	for _, a := range []string{ActionAuthnLoginBasic, ActionAuthnLoginLDAP, ActionAuthnLoginOIDC, ActionAuthnLoginOAuth, ActionAuthnLoginServiceAccount, ActionAuthnStepupOIDC} {
		if got := Check(WriterRequest, linkLogin(a)); len(got) != 0 {
			t.Errorf("%s: %v", a, got)
		}
	}
	if got := Check(WriterRequest, kvs(emitSession(t, logoutEvent(OutcomeSuccess)))); len(got) != 0 {
		t.Errorf("a logout: %v", got)
	}
}

// v0.32.0: nothing of the person at an outside identity provider (a name, an
// id) can get into a record of a sign-in or of a provider link: the Event has no
// field for it, and the schema has no key for it. A record that carries one
// under a key a reader might invent is refused.
func TestV32Link_NoNameOrIdFromTheOutsideProviderGetsIn(t *testing.T) {
	for _, path := range eventFieldPaths() {
		l := strings.ToLower(path)
		for _, w := range []string{"federat", "external", "outside", "brokeruser", "brokeruid", "brokerid", "linkeduser", "remoteuser"} {
			if strings.Contains(l, w) {
				t.Errorf("Event.%s looks like a place for the person at the outside provider", path)
			}
		}
	}
	for _, k := range Keys() {
		l := strings.ToLower(k.Name)
		for _, w := range []string{"federat", "external_user", "outside", "broker_user", "broker_uid", "broker_id", "linked_user", "remote_user"} {
			if strings.Contains(l, w) {
				t.Errorf("key %s looks like a place for the person at the outside provider", k.Name)
			}
		}
	}
	for _, a := range []string{ActionIDPProviderLinked, ActionIDPProviderUnlinked, ActionIDPSignin} {
		rec := idpRecord(a, OutcomeSuccess)
		for _, k := range []string{"krateo.audit.identity_provider.broker_user", "krateo.audit.identity_provider.broker_user_id",
			"krateo.audit.identity_provider.federated_identity", "krateo.audit.identity_provider.external_id"} {
			if got := Check(WriterIdentityProvider, with(rec, attribute.String(k, "outside-person-1"))); !slices.Contains(got, vio(k, ReasonNotInSchema)) {
				t.Errorf("%s with %s: %v", a, k, got)
			}
		}
	}
}
