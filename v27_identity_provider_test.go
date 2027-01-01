package audit

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/otel/attribute"

	"github.com/krateo-platformops/audit/internal/record"
)

// v0.27.0, part A: the identity_provider writer. A good record per action and
// outcome, each "required" missing, each "refused" present, the value rules,
// and the time rules with a fixed clock.

const (
	idpEventID   = "0a08bb91-090b-411f-95a0-45b6061bccc4"
	idpActorID   = "9b2f7c0e-1d3a-4c55-8e0f-6a1b2c3d4e5f"
	idpAccountID = "5d4c3b2a-1f0e-4d9c-8b7a-6f5e4d3c2b1a"
)

// idpRecord is a conforming record of the identity_provider writer for action
// and outcome, with planted data.
func idpRecord(action, outcome string) []attribute.KeyValue {
	rec := []attribute.KeyValue{
		attribute.String(KeyEventName, "audit"),
		attribute.String(KeySchemaVersion, "1"),
		attribute.String(KeyAction, action),
		attribute.String(KeyOutcome, outcome),
		attribute.String(KeySourceEventID, idpEventID),
		attribute.String(KeySourceEventType, "EXAMPLE_EVENT"),
		attribute.String(KeyIdentityProviderRealm, "example-realm"),
		attribute.String(KeyIdentityProviderClientID, "example-portal"),
		attribute.String(KeyClientAddress, "203.0.113.7"),
	}
	if action != ActionIDPResetRequested {
		rec = append(rec,
			attribute.String(KeyUserID, idpActorID),
			attribute.String(KeyUserName, "alice"),
			attribute.String(KeyActorClass, string(ClassHuman)))
	}
	if outcome != OutcomeSuccess {
		rec = append(rec, attribute.String(KeyIdentityProviderErrorCode, "example_error"))
	}
	account := slices.Contains(idpAccountActions, action)
	if account && outcome == OutcomeSuccess {
		name := "alice"
		if action == ActionIDPAccountImpersonated {
			name = "bob" // the account is another person's: with the administrator's name and no id it would read as the account itself
		}
		rec = append(rec, attribute.String(KeyAffectedUserUID, idpAccountID), attribute.String(KeyAffectedUser, name))
	}
	switch action {
	case ActionIDPSignin:
		rec = append(rec, attribute.StringSlice(KeyAuthenticationMethods, []string{"password"}))
	case ActionIDPCredentialSet, ActionIDPCredentialRemoved:
		if outcome == OutcomeSuccess {
			rec = append(rec, attribute.String(KeyCredentialType, CredentialTypeOTP))
		}
	case ActionIDPProfileChanged:
		rec = append(rec, attribute.StringSlice(KeyChangedFields, []string{"email", "firstName"}))
	case ActionIDPSetupLinkUsed:
		rec = append(rec, attribute.StringSlice(KeyRequiredActions, []string{"UPDATE_PASSWORD", "VERIFY_EMAIL"}))
	case ActionIDPProviderLinked, ActionIDPProviderUnlinked:
		if outcome == OutcomeSuccess {
			rec = append(rec, attribute.String(KeyIdentityProviderBroker, "example-broker"))
		}
	}
	if slices.Contains(idpAdminActions, action) {
		rec = append(rec,
			attribute.String(KeyIdentityProviderActorRealm, "management"),
			attribute.String(KeyIdentityProviderResourceType, "USER"),
			attribute.String(KeyIdentityProviderResourcePath, "users/"+idpAccountID))
	}
	return rec
}

var idpOutcomes = []string{OutcomeSuccess, OutcomeDenied, OutcomeFailure}

func idpEachRecord(t *testing.T, fn func(t *testing.T, action, outcome string, rec []attribute.KeyValue)) {
	t.Helper()
	for _, a := range IdentityProviderActions() {
		for _, o := range idpOutcomes {
			t.Run(a+"/"+o, func(t *testing.T) { fn(t, a, o, idpRecord(a, o)) })
		}
	}
}

func TestV27A_GoodRecordsConform(t *testing.T) {
	idpEachRecord(t, func(t *testing.T, a, o string, rec []attribute.KeyValue) {
		if got := Check(WriterIdentityProvider, rec); len(got) != 0 {
			t.Errorf("%v", got)
		}
		if got := CheckRecord(WriterIdentityProvider, EventName, rec); len(got) != 0 {
			t.Errorf("CheckRecord: %v", got)
		}
	})
	// A record without a person: a reset asked for with a name nobody has is a
	// failure with no account and no actor.
	rec := without(idpRecord(ActionIDPResetRequested, OutcomeFailure), KeyAffectedUserUID)
	rec = with(rec, attribute.String(KeyIdentityProviderErrorCode, "user_not_found"))
	if got := Check(WriterIdentityProvider, rec); len(got) != 0 {
		t.Errorf("reset for an unknown name: %v", got)
	}
}

func TestV27A_TheActionsAreAClosedList(t *testing.T) {
	want := []string{"idp.signin", "idp.signout", "idp.account.credential_set", "idp.account.credential_removed",
		"idp.account.reset_requested", "idp.account.email_changed", "idp.account.email_verified", "idp.account.profile_changed",
		"idp.account.setup_link_used", "idp.account.provider_linked", "idp.account.provider_unlinked", "idp.account.created", "idp.account.impersonated", "idp.admin.create", "idp.admin.update", "idp.admin.delete", "idp.admin.action"}
	if got := IdentityProviderActions(); !slices.Equal(got, want) {
		t.Errorf("IdentityProviderActions = %v", got)
	}
	if got, w := slices.Sorted(slices.Values(declaredActions(WriterIdentityProvider))), slices.Sorted(slices.Values(want)); !slices.Equal(got, w) {
		t.Errorf("the schema declares %v", got)
	}
	if !ActionScoped(WriterIdentityProvider) || !StrictEmit(WriterIdentityProvider) {
		t.Error("the writer is strict and action scoped")
	}
	for _, a := range []string{"call", "idp.account", "idp.signin ", "IDP.SIGNIN", "authn.login.basic", "idp.admin.read"} {
		got := Check(WriterIdentityProvider, with(idpRecord(ActionIDPSignin, OutcomeSuccess), attribute.String(KeyAction, a)))
		if !slices.Contains(got, vio(KeyAction, ReasonBadEnum)) {
			t.Errorf("action %q: %v", a, got)
		}
	}
	// the list copies are copies
	l := IdentityProviderAccountActions()
	l[0] = "x"
	if IdentityProviderAccountActions()[0] == "x" || IdentityProviderAdminActions()[0] == "x" || IdentityProviderActions()[0] == "x" {
		t.Error("a list is shared")
	}
}

// Each key a record must carry is detected when it is removed, and only it (and
// what its absence makes other keys read differently).
func TestV27A_EachRequiredKeyIsDetected(t *testing.T) {
	idpEachRecord(t, func(t *testing.T, a, o string, rec []attribute.KeyValue) {
		keys := RequiredKeys(WriterIdentityProvider, rec)
		if len(keys) == 0 {
			t.Fatal("no required key")
		}
		for _, k := range keys {
			if !slices.ContainsFunc(rec, func(kv attribute.KeyValue) bool { return string(kv.Key) == k }) {
				t.Errorf("%s is required and the good record lacks it", k)
				continue
			}
			if got := Check(WriterIdentityProvider, without(rec, k)); !slices.Contains(got, vio(k, ReasonMissing)) {
				t.Errorf("without %s: %v", k, got)
			}
		}
	})
}

func TestV27A_WhatEachActionRequires(t *testing.T) {
	required := func(a, o string) []string {
		rec := idpRecord(a, o)
		return RequiredKeys(WriterIdentityProvider, rec)
	}
	always := []string{KeyEventName, KeySchemaVersion, KeyAction, KeyOutcome, KeySourceEventID, KeySourceEventType, KeyIdentityProviderRealm}
	for _, a := range IdentityProviderActions() {
		for _, o := range idpOutcomes {
			got := required(a, o)
			for _, k := range always {
				if !slices.Contains(got, k) {
					t.Errorf("%s %s: %s is not required", a, o, k)
				}
			}
			for k, want := range map[string]bool{
				KeyIdentityProviderErrorCode:    o != OutcomeSuccess,
				KeyAffectedUserUID:              o == OutcomeSuccess && slices.Contains(idpAccountActions, a),
				KeyCredentialType:               o == OutcomeSuccess && (a == ActionIDPCredentialSet || a == ActionIDPCredentialRemoved),
				KeyChangedFields:                a == ActionIDPProfileChanged,
				KeyIdentityProviderBroker:       o == OutcomeSuccess && (a == ActionIDPProviderLinked || a == ActionIDPProviderUnlinked),
				KeyIdentityProviderResourceType: slices.Contains(idpAdminActions, a),
				KeyIdentityProviderResourcePath: slices.Contains(idpAdminActions, a),
				KeyUserID:                       o == OutcomeSuccess && a != ActionIDPResetRequested || a == ActionIDPAccountImpersonated,
				// an actor of known id has a class, which is required or marked
				KeyActorClass: a != ActionIDPResetRequested,
			} {
				if slices.Contains(got, k) != want {
					t.Errorf("%s %s: %s required = %v, want %v", a, o, k, !want, want)
				}
			}
			for _, k := range []string{KeyVerb, KeyHTTPMethod, KeyHTTPStatusCode, KeyObjectResource, KeyServerAddress, KeyUserName, KeyRequestURI, KeySessionID} {
				if slices.Contains(got, k) {
					t.Errorf("%s %s: %s is required", a, o, k)
				}
			}
		}
	}
}

// The class and the application: when the reader cannot establish the class it
// omits the key and marks it, and the application then says who it was.
func TestV27A_AnActorWhoseClassIsNotKnown(t *testing.T) {
	rec := idpRecord(ActionIDPSignin, OutcomeSuccess)
	marked := with(without(rec, KeyActorClass), attribute.String(KeyIncomplete, "actor_class"))
	// a marked gap is reported as incomplete, as on every writer, and nothing else
	if got := Check(WriterIdentityProvider, marked); !slices.Equal(got, []Violation{vio(KeyActorClass, ReasonIncomplete)}) {
		t.Errorf("a marked class with the application: %v", got)
	}
	if got := Check(WriterIdentityProvider, without(marked, KeyIdentityProviderClientID)); !slices.Contains(got, vio(KeyIdentityProviderClientID, ReasonMissing)) {
		t.Errorf("a marked class without the application: %v", got)
	}
	if got := Check(WriterIdentityProvider, without(rec, KeyActorClass)); !slices.Contains(got, vio(KeyActorClass, ReasonMissing)) {
		t.Errorf("an unmarked missing class: %v", got)
	}
	// with the class, the application is optional
	if got := Check(WriterIdentityProvider, without(rec, KeyIdentityProviderClientID)); len(got) != 0 {
		t.Errorf("no application, a known class: %v", got)
	}
	// no actor at all (a sign-in of an unknown account): no id, no class, no gap
	none := without(rec, KeyUserID, KeyUserName, KeyActorClass)
	none = with(none, attribute.String(KeyOutcome, OutcomeDenied), attribute.String(KeyIdentityProviderErrorCode, "user_not_found"))
	if got := Check(WriterIdentityProvider, none); len(got) != 0 {
		t.Errorf("a sign-in with no actor: %v", got)
	}
	// there is no class unknown or public
	for _, c := range []string{"unknown", "public", "robot"} {
		if got := Check(WriterIdentityProvider, with(rec, attribute.String(KeyActorClass, c))); !slices.Contains(got, vio(KeyActorClass, ReasonBadEnum)) {
			t.Errorf("class %q: %v", c, got)
		}
	}
	// Emit marks it
	e, r := newEmitter(t, WithWriter(WriterIdentityProvider))
	ev := idpEvent(ActionIDPSignin, OutcomeSuccess)
	ev.ActorClass = ""
	if err := e.EmitChecked(context.Background(), ev); err != nil {
		t.Fatalf("EmitChecked: %v", err)
	}
	got := attrs(only(t, r))
	if _, ok := got[KeyActorClass]; ok || got[KeyIncomplete].AsString() != "actor_class" {
		t.Errorf("a record with no class: %v", got)
	}
}

// Each key refused: the key is written where the schema forbids it.
func TestV27A_RefusedKeys(t *testing.T) {
	signin := idpRecord(ActionIDPSignin, OutcomeSuccess)
	signout := idpRecord(ActionIDPSignout, OutcomeSuccess)
	admin := idpRecord(ActionIDPAdminUpdate, OutcomeSuccess)
	reset := idpRecord(ActionIDPResetRequested, OutcomeSuccess)
	cred := idpRecord(ActionIDPCredentialSet, OutcomeSuccess)
	credFail := idpRecord(ActionIDPCredentialSet, OutcomeFailure)
	profile := idpRecord(ActionIDPProfileChanged, OutcomeSuccess)
	for _, tc := range []struct {
		name string
		rec  []attribute.KeyValue
		kv   attribute.KeyValue
		want Violation
	}{
		{"error_code on a success", signin, attribute.String(KeyIdentityProviderErrorCode, "x_y"), vio(KeyIdentityProviderErrorCode, ReasonUnexpected)},
		{"credential.type on a sign-in", signin, attribute.String(KeyCredentialType, "password"), vio(KeyCredentialType, ReasonUnexpected)},
		{"credential.type on a profile change", profile, attribute.String(KeyCredentialType, "password"), vio(KeyCredentialType, ReasonUnexpected)},
		{"changed_fields on a sign-in", signin, attribute.StringSlice(KeyChangedFields, []string{"email"}), vio(KeyChangedFields, ReasonUnexpected)},
		{"required_actions on a profile change", profile, attribute.StringSlice(KeyRequiredActions, []string{"VERIFY_EMAIL"}), vio(KeyRequiredActions, ReasonUnexpected)},
		{"resource_type on a sign-in", signin, attribute.String(KeyIdentityProviderResourceType, "USER"), vio(KeyIdentityProviderResourceType, ReasonUnexpected)},
		{"resource_path on a sign-out", signout, attribute.String(KeyIdentityProviderResourcePath, "users/x"), vio(KeyIdentityProviderResourcePath, ReasonUnexpected)},
		{"affected_user.uid on a sign-in", signin, attribute.String(KeyAffectedUserUID, idpAccountID), vio(KeyAffectedUserUID, ReasonUnexpected)},
		{"affected_user.uid on a sign-out", signout, attribute.String(KeyAffectedUserUID, idpAccountID), vio(KeyAffectedUserUID, ReasonUnexpected)},
		{"session_sha256 on an administrator action", admin, attribute.String(KeyIdentityProviderSessionSHA256, linkVectorHash), vio(KeyIdentityProviderSessionSHA256, ReasonUnexpected)},
		{"affected_user.name on a sign-in", signin, attribute.String(KeyAffectedUser, "bob"), vio(KeyAffectedUser, ReasonUnexpected)},
		{"authentication.methods on a sign-out", signout, attribute.StringSlice(KeyAuthenticationMethods, []string{"password"}), vio(KeyAuthenticationMethods, ReasonUnexpected)},
		{"user.name with no actor", reset, attribute.String(KeyUserName, "alice"), vio(KeyUserName, ReasonUnexpected)},
		{"user.id with no actor", reset, attribute.String(KeyUserID, idpActorID), vio(KeyUserID, ReasonUnexpected)},
		{"actor_class with no actor", reset, attribute.String(KeyActorClass, "human"), vio(KeyActorClass, ReasonUnexpected)},
		{"outcome unknown", signin, attribute.String(KeyOutcome, OutcomeUnknown), vio(KeyOutcome, ReasonUnexpected)},
		// keys that do not exist for this writer: not applicable, never marked
		{"verb", signin, attribute.String(KeyVerb, "post"), vio(KeyVerb, ReasonNotForWriter)},
		{"http.request.method", signin, attribute.String(KeyHTTPMethod, "POST"), vio(KeyHTTPMethod, ReasonNotForWriter)},
		{"status code", signin, attribute.Int(KeyHTTPStatusCode, 200), vio(KeyHTTPStatusCode, ReasonNotForWriter)},
		{"no_trace_context", signin, attribute.Bool(KeyNoTraceContext, true), vio(KeyNoTraceContext, ReasonNotForWriter)},
		{"delegation", signin, attribute.StringSlice(KeyDelegation, []string{"agent:x"}), vio(KeyDelegation, ReasonNotForWriter)},
		{"on_behalf_of", signin, attribute.String(KeyOnBehalfOf, "alice"), vio(KeyOnBehalfOf, ReasonNotForWriter)},
		{"object_ref.resource", signin, attribute.String(KeyObjectResource, "pods"), vio(KeyObjectResource, ReasonNotForWriter)},
		{"server.address", signin, attribute.String(KeyServerAddress, "idp.example.com"), vio(KeyServerAddress, ReasonNotForWriter)},
		{"session.id", signin, attribute.String(KeySessionID, "s1"), vio(KeySessionID, ReasonNotForWriter)},
		{"denial_reason", with(signin, attribute.String(KeyOutcome, OutcomeDenied), attribute.String(KeyIdentityProviderErrorCode, "x_y")), attribute.String(KeyDenialReason, "bad_credentials"), vio(KeyDenialReason, ReasonNotForWriter)},
		{"a v0.3 key", signin, attribute.String(KeyLegacyOutcome, "success"), vio(KeyLegacyOutcome, ReasonNotForWriter)},
		{"an unknown key", signin, attribute.String("krateo.audit.idp.password", "x"), vio("krateo.audit.idp.password", ReasonNotInSchema)},
		{"the pam writer's key", signin, attribute.String(KeyRequestID, "x"), vio(KeyRequestID, ReasonNotForWriter)},
		{"user_agent", signin, attribute.String(KeyUserAgent, "x"), vio(KeyUserAgent, ReasonNotForWriter)},
		{"source_ips", signin, attribute.StringSlice(KeySourceIPs, []string{"10.0.0.1"}), vio(KeySourceIPs, ReasonNotForWriter)},
	} {
		if got := Check(WriterIdentityProvider, with(tc.rec, tc.kv)); !slices.Contains(got, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
	// credential.type is optional on a failure, and allowed there
	if got := Check(WriterIdentityProvider, with(credFail, attribute.String(KeyCredentialType, "password"))); len(got) != 0 {
		t.Errorf("credential.type on a failed credential action: %v", got)
	}
	// and required on a success
	if got := Check(WriterIdentityProvider, without(cred, KeyCredentialType)); !slices.Contains(got, vio(KeyCredentialType, ReasonMissing)) {
		t.Errorf("a credential success without its type: %v", got)
	}
	// the keys of the writer are not for any other writer
	for _, w := range []Writer{WriterRequest, WriterGateway, WriterAction, WriterController, WriterPAM} {
		for _, k := range []string{KeySourceEventID, KeySourceEventType, KeyIdentityProviderRealm, KeyIdentityProviderActorRealm, KeyIdentityProviderClientID,
			KeyIdentityProviderBroker, KeyIdentityProviderErrorCode, KeyIdentityProviderResourceType, KeyIdentityProviderResourcePath,
			KeyUserID, KeyCredentialType, KeyChangedFields, KeyRequiredActions} {
			if k == KeyIdentityProviderRealm && (w == WriterAction || w == WriterController) {
				continue // v0.30.0: the action writer names the realm on audit.compare (TestV30_CompareRecord); v0.38.0: both on AccountRealmActions
			}
			if k == KeyIdentityProviderClientID && w == WriterRequest {
				continue // v0.32.0: authn names the client on the sign-in actions that stand beside the provider's record
			}
			spec, _ := LookupKey(k)
			var kv attribute.KeyValue
			if spec.Type == TypeStringSlice {
				kv = attribute.StringSlice(k, []string{"a"})
			} else {
				kv = attribute.String(k, "a")
			}
			if got := Check(w, with(baseRecord(w), kv)); !slices.Contains(got, vio(k, ReasonNotForWriter)) {
				t.Errorf("%s on %s: %v", k, w, got)
			}
		}
	}
}

func TestV27A_ValueRules(t *testing.T) {
	long := strings.Repeat("a", 1024)
	for _, tc := range []struct {
		name   string
		action string
		outc   string
		kv     attribute.KeyValue
		bad    bool
		reason Reason
	}{
		{"type lowercase", ActionIDPSignin, OutcomeSuccess, attribute.String(KeySourceEventType, "login_error"), true, ReasonBadFormat},
		{"type starts with a digit", ActionIDPSignin, OutcomeSuccess, attribute.String(KeySourceEventType, "1LOGIN"), true, ReasonBadFormat},
		{"type 64", ActionIDPSignin, OutcomeSuccess, attribute.String(KeySourceEventType, "L"+strings.Repeat("A", 63)), false, ""},
		{"type 65", ActionIDPSignin, OutcomeSuccess, attribute.String(KeySourceEventType, "L"+strings.Repeat("A", 64)), true, ReasonBadFormat},
		{"id with an at sign", ActionIDPSignin, OutcomeSuccess, attribute.String(KeySourceEventID, "a@b"), true, ReasonBadFormat},
		{"id of 128", ActionIDPSignin, OutcomeSuccess, attribute.String(KeySourceEventID, strings.Repeat("a", 128)), false, ""},
		{"id of 129", ActionIDPSignin, OutcomeSuccess, attribute.String(KeySourceEventID, strings.Repeat("a", 129)), true, ReasonBadFormat},
		{"realm with a query", ActionIDPSignin, OutcomeSuccess, attribute.String(KeyIdentityProviderRealm, "a?b"), true, ReasonBadFormat},
		{"realm with a line break", ActionIDPSignin, OutcomeSuccess, attribute.String(KeyIdentityProviderRealm, "a\nb"), true, ReasonBadFormat},
		{"realm of 128", ActionIDPSignin, OutcomeSuccess, attribute.String(KeyIdentityProviderRealm, strings.Repeat("r", 128)), false, ""},
		{"realm of 129", ActionIDPSignin, OutcomeSuccess, attribute.String(KeyIdentityProviderRealm, strings.Repeat("r", 129)), true, ReasonBadFormat},
		{"actor realm with a query", ActionIDPSignin, OutcomeSuccess, attribute.String(KeyIdentityProviderActorRealm, "a?b"), true, ReasonBadFormat},
		{"error code uppercase", ActionIDPSignin, OutcomeDenied, attribute.String(KeyIdentityProviderErrorCode, "USER_NOT_FOUND"), true, ReasonBadFormat},
		{"error code with a space", ActionIDPSignin, OutcomeDenied, attribute.String(KeyIdentityProviderErrorCode, "user not found"), true, ReasonBadFormat},
		{"error code of 64", ActionIDPSignin, OutcomeDenied, attribute.String(KeyIdentityProviderErrorCode, "e"+strings.Repeat("a", 63)), false, ""},
		{"error code of 65", ActionIDPSignin, OutcomeDenied, attribute.String(KeyIdentityProviderErrorCode, "e"+strings.Repeat("a", 64)), true, ReasonBadFormat},
		{"resource type lowercase", ActionIDPAdminCreate, OutcomeSuccess, attribute.String(KeyIdentityProviderResourceType, "user"), true, ReasonBadFormat},
		{"path with a query", ActionIDPAdminCreate, OutcomeSuccess, attribute.String(KeyIdentityProviderResourcePath, "users?x=1"), true, ReasonBadFormat},
		{"path with a fragment", ActionIDPAdminCreate, OutcomeSuccess, attribute.String(KeyIdentityProviderResourcePath, "users#x"), true, ReasonBadFormat},
		{"path with a line break", ActionIDPAdminCreate, OutcomeSuccess, attribute.String(KeyIdentityProviderResourcePath, "users\n/x"), true, ReasonBadFormat},
		{"path with a carriage return", ActionIDPAdminCreate, OutcomeSuccess, attribute.String(KeyIdentityProviderResourcePath, "users\r/x"), true, ReasonBadFormat},
		{"path of 1024", ActionIDPAdminCreate, OutcomeSuccess, attribute.String(KeyIdentityProviderResourcePath, long), false, ""},
		{"path of 1025", ActionIDPAdminCreate, OutcomeSuccess, attribute.String(KeyIdentityProviderResourcePath, long+"a"), true, ReasonBadFormat},
		{"path with a role name", ActionIDPAdminCreate, OutcomeSuccess, attribute.String(KeyIdentityProviderResourcePath, "roles/Team Lead (EU)"), false, ""},
		{"path with the name of a role with a slash encoded", ActionIDPAdminCreate, OutcomeSuccess, attribute.String(KeyIdentityProviderResourcePath, "roles/a%2Fb"), false, ""},
		{"changed field with an equals sign", ActionIDPProfileChanged, OutcomeSuccess, attribute.StringSlice(KeyChangedFields, []string{"email=a"}), true, ReasonBadFormat},
		{"changed field with a colon", ActionIDPProfileChanged, OutcomeSuccess, attribute.StringSlice(KeyChangedFields, []string{"email:a"}), true, ReasonBadFormat},
		{"changed field that is an address", ActionIDPProfileChanged, OutcomeSuccess, attribute.StringSlice(KeyChangedFields, []string{"a@example.com"}), true, ReasonBadFormat},
		{"changed field with a space", ActionIDPProfileChanged, OutcomeSuccess, attribute.StringSlice(KeyChangedFields, []string{"first name"}), true, ReasonBadFormat},
		{"changed fields unsorted", ActionIDPProfileChanged, OutcomeSuccess, attribute.StringSlice(KeyChangedFields, []string{"lastName", "email"}), true, ReasonBadFormat},
		{"changed fields twice", ActionIDPProfileChanged, OutcomeSuccess, attribute.StringSlice(KeyChangedFields, []string{"email", "email"}), true, ReasonDuplicate},
		{"changed fields empty", ActionIDPProfileChanged, OutcomeSuccess, attribute.StringSlice(KeyChangedFields, []string{}), true, ReasonEmpty},
		{"one changed field", ActionIDPProfileChanged, OutcomeSuccess, attribute.StringSlice(KeyChangedFields, []string{"email"}), false, ""},
		{"required action with a colon", ActionIDPSetupLinkUsed, OutcomeSuccess, attribute.StringSlice(KeyRequiredActions, []string{"A:B"}), true, ReasonBadFormat},
		{"required actions unsorted", ActionIDPSetupLinkUsed, OutcomeSuccess, attribute.StringSlice(KeyRequiredActions, []string{"VERIFY_EMAIL", "UPDATE_PASSWORD"}), true, ReasonBadFormat},
		{"credential type unknown", ActionIDPCredentialSet, OutcomeSuccess, attribute.String(KeyCredentialType, "passkey"), true, ReasonBadEnum},
		{"credential type recovery codes", ActionIDPCredentialSet, OutcomeSuccess, attribute.String(KeyCredentialType, CredentialTypeRecoveryAuthnCodes), false, ""},
		{"credential type passwordless", ActionIDPCredentialRemoved, OutcomeSuccess, attribute.String(KeyCredentialType, CredentialTypeWebAuthnPasswordless), false, ""},
		{"credential type other", ActionIDPCredentialRemoved, OutcomeSuccess, attribute.String(KeyCredentialType, CredentialTypeOther), false, ""},
		{"address a network", ActionIDPSignin, OutcomeSuccess, attribute.String(KeyClientAddress, "203.0.113.0/24"), true, ReasonBadFormat},
		{"address an IPv6 address", ActionIDPSignin, OutcomeSuccess, attribute.String(KeyClientAddress, "2001:db8::1"), false, ""},
		{"address with a port", ActionIDPSignin, OutcomeSuccess, attribute.String(KeyClientAddress, "203.0.113.7:443"), true, ReasonBadFormat},
		{"method not a known one", ActionIDPSignin, OutcomeSuccess, attribute.StringSlice(KeyAuthenticationMethods, []string{"passkey"}), true, ReasonBadFormat},
		{"user id with a line break", ActionIDPSignin, OutcomeSuccess, attribute.String(KeyUserID, "a\nb"), true, ReasonBadFormat},
	} {
		rec := with(idpRecord(tc.action, tc.outc), tc.kv)
		got := Check(WriterIdentityProvider, rec)
		if !tc.bad {
			if len(got) != 0 {
				t.Errorf("%s: %v", tc.name, got)
			}
			continue
		}
		if !slices.Contains(got, vio(string(tc.kv.Key), tc.reason)) {
			t.Errorf("%s: %v, want %v", tc.name, got, vio(string(tc.kv.Key), tc.reason))
		}
	}
	// more than 32 names
	var many []string
	for i := 0; i < 33; i++ {
		many = append(many, "f"+string(rune('a'+i/26))+string(rune('a'+i%26)))
	}
	slices.Sort(many)
	for _, n := range []int{32, 33} {
		got := Check(WriterIdentityProvider, with(idpRecord(ActionIDPProfileChanged, OutcomeSuccess), attribute.StringSlice(KeyChangedFields, many[:n])))
		if bad := slices.Contains(got, vio(KeyChangedFields, ReasonOutOfRange)); bad != (n > 32) || (n <= 32 && len(got) != 0) {
			t.Errorf("%d changed fields: %v", n, got)
		}
	}
}

// The account's name is the same as the actor's when the person acted on their
// own account; the rule that an affected user is never the actor does not
// apply to an account action of this writer, and it still does elsewhere.
func TestV27A_AnAccountMayBeTheActorsOwn(t *testing.T) {
	rec := idpRecord(ActionIDPCredentialSet, OutcomeSuccess)
	if got := Check(WriterIdentityProvider, rec); len(got) != 0 {
		t.Errorf("own account: %v (user.name %v, affected %v)", got, attrsOf(rec)[KeyUserName], attrsOf(rec)[KeyAffectedUser])
	}
	if attrsOf(rec)[KeyUserName].AsString() != attrsOf(rec)[KeyAffectedUser].AsString() {
		t.Fatal("precondition: the good record names the actor's own account")
	}
	same := with(baseRecord(WriterController), attribute.String(KeyAffectedUser, "system:serviceaccount:krateo-system:rdc"))
	if got := Check(WriterController, same); !slices.Contains(got, vio(KeyAffectedUser, ReasonAffectedUserIsActor)) {
		t.Errorf("a controller record of its own principal: %v", got)
	}
}

func idpView(rec []attribute.KeyValue) *record.Record {
	m := map[string]attribute.Value{}
	for _, kv := range rec {
		m[string(kv.Key)] = kv.Value
	}
	return record.New(m)
}

func attrsOf(rec []attribute.KeyValue) map[string]attribute.Value {
	out := map[string]attribute.Value{}
	for _, kv := range rec {
		out[string(kv.Key)] = kv.Value
	}
	return out
}

// The record has no target, and that is no gap and no marker.
func TestV27A_NoTarget(t *testing.T) {
	if Target().Writers[WriterIdentityProvider] != TargetNone {
		t.Fatalf("target mode %q", Target().Writers[WriterIdentityProvider])
	}
	rec := idpRecord(ActionIDPSignin, OutcomeSuccess)
	if got := Check(WriterIdentityProvider, rec); slices.ContainsFunc(got, func(v Violation) bool { return v.Key == RuleTarget }) {
		t.Errorf("a target finding: %v", got)
	}
	if got := missingMarkers([]Writer{WriterIdentityProvider}, rec); slices.Contains(got, Target().Marker) {
		t.Errorf("the target marker: %v", got)
	}
	// the other writers keep the rule
	if got := Check(WriterRequest, without(baseRecord(WriterRequest), KeyNamespace, KeyObjectAPIVersion, KeyObjectResource, KeyLegacyResourceVersion, KeyLegacyResourceResource, KeyObjectName, KeyLegacyResourceName, KeyPreview)); !slices.Contains(got, vio(RuleTarget, ReasonMissing)) {
		t.Errorf("a request record with no target: %v", got)
	}
	// a target key is not for this writer
	if got := Check(WriterIdentityProvider, with(rec, attribute.String(KeyObjectResource, "pods"))); !slices.Contains(got, vio(KeyObjectResource, ReasonNotForWriter)) {
		t.Errorf("a target key: %v", got)
	}
}

func TestV27A_TheDescriptionsSayWhereTheNamesComeFrom(t *testing.T) {
	for _, k := range []string{KeyUserName, KeyAffectedUser} {
		spec, _ := LookupKey(k)
		for _, want := range []string{"LOOKUP", "never taken from the event", "only user.id remains"} {
			if k == KeyAffectedUser {
				want = strings.Replace(want, "only user.id remains", "only the id remains", 1)
			}
			if !strings.Contains(spec.Description, want) {
				t.Errorf("the description of %s lacks %q", k, want)
			}
		}
	}
	// no description names a provider
	for _, k := range Keys() {
		if strings.Contains(strings.ToLower(k.Description), "keycloak") {
			t.Errorf("the description of %s names a provider", k.Name)
		}
	}
}

// ---------------------------------------------------------------------------
// Emit: the time, and the record Emit writes.

func idpEvent(action, outcome string) Event {
	ev := Event{
		Time:        time.Date(2026, 12, 20, 8, 30, 0, 0, time.UTC),
		Action:      action,
		Outcome:     outcome,
		SourceEvent: SourceEvent{ID: idpEventID, Type: "EXAMPLE_EVENT"},
		IdentityProvider: IdentityProvider{
			Realm: "example-realm", ClientID: "example-portal",
		},
		ClientAddress: "203.0.113.7",
	}
	if action != ActionIDPResetRequested {
		ev.UserID, ev.UserName, ev.ActorClass = idpActorID, "alice", ClassHuman
	}
	if outcome != OutcomeSuccess {
		ev.IdentityProvider.ErrorCode = "example_error"
	}
	if slices.Contains(idpAccountActions, action) && outcome == OutcomeSuccess {
		ev.AffectedUserUID, ev.AffectedUser = idpAccountID, "alice"
	}
	switch action {
	case ActionIDPSignin:
		ev.AuthenticationMethods = []string{AuthenticationMethodPassword}
	case ActionIDPCredentialSet, ActionIDPCredentialRemoved:
		if outcome == OutcomeSuccess {
			ev.CredentialType = CredentialTypeOTP
		}
	case ActionIDPProfileChanged:
		ev.ChangedFields = []string{"email", "firstName"}
	case ActionIDPSetupLinkUsed:
		ev.RequiredActions = []string{"UPDATE_PASSWORD"}
	case ActionIDPProviderLinked, ActionIDPProviderUnlinked:
		if outcome == OutcomeSuccess {
			ev.IdentityProvider.Broker = "example-broker"
		}
	}
	if slices.Contains(idpAdminActions, action) {
		ev.IdentityProvider.ActorRealm = "management"
		ev.IdentityProvider.ResourceType, ev.IdentityProvider.ResourcePath = "USER", "users/"+idpAccountID
	}
	return ev
}

func withClock(t *testing.T, now time.Time) {
	t.Helper()
	old := clock
	clock = func() time.Time { return now }
	t.Cleanup(func() { clock = old })
}

var idpNow = time.Date(2026, 12, 23, 9, 0, 0, 0, time.UTC)

func TestV27A_EmitWritesAConformingRecordForEachAction(t *testing.T) {
	withClock(t, idpNow)
	for _, a := range IdentityProviderActions() {
		for _, o := range idpOutcomes {
			e, r := newEmitter(t, WithWriter(WriterIdentityProvider))
			if err := e.EmitChecked(context.Background(), idpEvent(a, o)); err != nil {
				t.Errorf("%s %s: EmitChecked: %v", a, o, err)
				continue
			}
			rec := only(t, r)
			var kvs []attribute.KeyValue
			rec.WalkAttributes(func(kv attribute.KeyValue) bool { kvs = append(kvs, kv); return true })
			if got := CheckRecord(WriterIdentityProvider, rec.EventName(), kvs); len(got) != 0 {
				t.Errorf("%s %s: %v", a, o, got)
			}
			if _, ok := attrs(rec)[KeyIncomplete]; ok {
				t.Errorf("%s %s: marked incomplete: %v", a, o, attrs(rec)[KeyIncomplete])
			}
			for _, k := range []string{KeyNoTraceContext, KeySessionID, KeyVerb, KeyHTTPMethod, KeyLegacyOutcome, KeyLegacyEndUserID} {
				if _, ok := attrs(rec)[k]; ok {
					t.Errorf("%s %s: Emit wrote %s", a, o, k)
				}
			}
			if want := a + " " + o; rec.Body().AsString() != want {
				t.Errorf("%s %s: body %q", a, o, rec.Body().AsString())
			}
		}
	}
}

func TestV27A_TheRecordIsAtTheTimeOfTheEvent(t *testing.T) {
	withClock(t, idpNow)
	ev := idpEvent(ActionIDPSignin, OutcomeSuccess)
	for _, tc := range []struct {
		name string
		at   time.Time
		err  error
	}{
		{"a minute ago", idpNow.Add(-time.Minute), nil},
		{"a year ago", idpNow.AddDate(-1, 0, 0), nil},
		{"the year 2000", time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC), nil},
		{"now", idpNow, nil},
		{"4 minutes ahead", idpNow.Add(4 * time.Minute), nil},
		{"exactly 5 minutes ahead", idpNow.Add(MaxTimeSkew), nil},
		{"5 minutes and a nanosecond ahead", idpNow.Add(MaxTimeSkew + time.Nanosecond), ErrTimeInFuture},
		{"a day ahead", idpNow.Add(24 * time.Hour), ErrTimeInFuture},
		{"no time", time.Time{}, ErrTimeRequired},
	} {
		e, r := newEmitter(t, WithWriter(WriterIdentityProvider))
		ev.Time = tc.at
		err := e.EmitChecked(context.Background(), ev)
		if !errors.Is(err, tc.err) || (tc.err == nil) != (err == nil) {
			t.Errorf("%s: error %v, want %v", tc.name, err, tc.err)
		}
		if tc.err != nil {
			if len(r.records) != 0 {
				t.Errorf("%s: a record was written", tc.name)
			}
			e.Emit(context.Background(), ev) // Emit gives the same result and does not panic
			if len(r.records) != 0 {
				t.Errorf("%s: Emit wrote a record", tc.name)
			}
			continue
		}
		rec := only(t, r)
		if !rec.Timestamp().Equal(tc.at) {
			t.Errorf("%s: timestamp %v, want %v", tc.name, rec.Timestamp(), tc.at)
		}
		if !rec.ObservedTimestamp().Equal(idpNow) {
			t.Errorf("%s: observed %v, want %v", tc.name, rec.ObservedTimestamp(), idpNow)
		}
	}
}

func TestV27A_ATimeOnAnyOtherWriterIsRefused(t *testing.T) {
	withClock(t, idpNow)
	for _, w := range []Writer{WriterRequest, WriterGateway, WriterAction, WriterController, WriterPAM, ""} {
		var opts []Option
		if w != "" {
			opts = append(opts, WithWriter(w))
		}
		e, r := newEmitter(t, opts...)
		ev := Event{UserName: "alice", ActorClass: ClassHuman, Action: "call", Verb: "get", Outcome: OutcomeSuccess,
			ServerAddress: "idp.example.com", Time: idpNow.Add(-time.Hour)}
		if w == WriterPAM {
			ev = Event{Action: ActionPAMRequest, Time: idpNow.Add(-time.Hour)}
		}
		err := e.EmitChecked(context.Background(), ev)
		if !errors.Is(err, ErrTimeNotForWriter) && !(w == WriterPAM && err != nil) {
			t.Errorf("%q: error %v, want ErrTimeNotForWriter", w, err)
		}
		// the record is written, as ever, with the time of the call
		rec := only(t, r)
		if !rec.Timestamp().Equal(idpNow) {
			t.Errorf("%q: timestamp %v, want the time of the call %v", w, rec.Timestamp(), idpNow)
		}
		// and without a time, the result is as before
		ev.Time = time.Time{}
		e2, r2 := newEmitter(t, opts...)
		if err := e2.EmitChecked(context.Background(), ev); errors.Is(err, ErrTimeNotForWriter) {
			t.Errorf("%q: no time, error %v", w, err)
		}
		rec2 := only(t, r2)
		if !rec2.Timestamp().Equal(idpNow) {
			t.Errorf("%q: the time of the call", w)
		}
	}
}

// A duplicate is not refused: the library has no memory, and readers count
// distinct ids.
func TestV27A_ADuplicateIsNotRefused(t *testing.T) {
	withClock(t, idpNow)
	e, r := newEmitter(t, WithWriter(WriterIdentityProvider))
	ev := idpEvent(ActionIDPSignin, OutcomeSuccess)
	for i := 0; i < 2; i++ {
		if err := e.EmitChecked(context.Background(), ev); err != nil {
			t.Fatalf("emit %d: %v", i, err)
		}
	}
	if len(r.records) != 2 {
		t.Fatalf("%d records, want 2", len(r.records))
	}
	if a, b := attrs(r.records[0])[KeySourceEventID], attrs(r.records[1])[KeySourceEventID]; a != b {
		t.Errorf("ids %v and %v", a, b)
	}
}

// Emit omits a value the schema refuses and says so; it never changes one.
func TestV27A_EmitOmitsWhatTheSchemaRefuses(t *testing.T) {
	withClock(t, idpNow)
	for _, tc := range []struct {
		name   string
		mutate func(*Event)
		key    string
	}{
		{"unsorted fields", func(ev *Event) { ev.ChangedFields = []string{"lastName", "email"} }, KeyChangedFields},
		{"a pair", func(ev *Event) { ev.ChangedFields = []string{"email=a@example.com"} }, KeyChangedFields},
		{"a path with a query", func(ev *Event) { ev.IdentityProvider.ResourcePath = "users?x=1" }, KeyIdentityProviderResourcePath},
	} {
		e, r := newEmitter(t, WithWriter(WriterIdentityProvider))
		ev := idpEvent(ActionIDPProfileChanged, OutcomeSuccess)
		if tc.key == KeyIdentityProviderResourcePath {
			ev = idpEvent(ActionIDPAdminUpdate, OutcomeSuccess)
		}
		tc.mutate(&ev)
		err := e.EmitChecked(context.Background(), ev)
		var ee *EmitError
		if !errors.As(err, &ee) || !slices.Contains(ee.Omitted, tc.key) {
			t.Errorf("%s: error %v", tc.name, err)
		}
		got := attrs(only(t, r))
		if _, ok := got[tc.key]; ok {
			t.Errorf("%s: %s was written", tc.name, tc.key)
		}
		if strings.Contains(err.Error(), "example.com") {
			t.Errorf("%s: the error carries a value: %v", tc.name, err)
		}
	}
	// a name on a record that has no actor is omitted
	e, r := newEmitter(t, WithWriter(WriterIdentityProvider))
	ev := idpEvent(ActionIDPResetRequested, OutcomeSuccess)
	ev.UserName = "alice"
	if err := e.EmitChecked(context.Background(), ev); err == nil {
		t.Error("a name on idp.account.reset_requested: no error")
	}
	if _, ok := attrs(only(t, r))[KeyUserName]; ok {
		t.Error("user.name was written on idp.account.reset_requested")
	}
}

// With a session in the baggage, or no trace, nothing is added.
func TestV27A_EmitAddsNoSessionAndNoTraceMarker(t *testing.T) {
	withClock(t, idpNow)
	e, r := newEmitter(t, WithWriter(WriterIdentityProvider))
	e.Emit(WithSessionIDForTest(t, spanCtx(t), "s-1"), idpEvent(ActionIDPSignin, OutcomeSuccess))
	e.Emit(context.Background(), idpEvent(ActionIDPSignin, OutcomeSuccess))
	for i, rec := range r.records {
		for _, k := range []string{KeySessionID, KeyNoTraceContext} {
			if _, ok := attrs(rec)[k]; ok {
				t.Errorf("record %d carries %s", i, k)
			}
		}
	}
}

// A writer-less Emitter judges an idp action as this writer's, and no other
// writer's gap is marked on it.
func TestV27A_AWriterlessEmitterTreatsTheActionsAsThisWritersOnly(t *testing.T) {
	ws := (&Emitter{}).markingWriters([]attribute.KeyValue{attribute.String(KeyAction, ActionIDPSignin)})
	if !slices.Contains(ws, WriterIdentityProvider) {
		t.Errorf("the writer is not among %v for its own action", ws)
	}
	ws = (&Emitter{}).markingWriters([]attribute.KeyValue{attribute.String(KeyAction, "call")})
	if slices.Contains(ws, WriterIdentityProvider) {
		t.Errorf("the writer is among %v for another action", ws)
	}
}

func TestV27A_TheConditionsAreOnTheActionsAndTheOutcome(t *testing.T) {
	for _, a := range IdentityProviderActions() {
		for _, o := range append(slices.Clone(idpOutcomes), "") {
			rec := with(idpRecord(a, OutcomeSuccess), attribute.String(KeyOutcome, o))
			if o == "" {
				rec = without(rec, KeyOutcome)
			}
			view := idpView(rec)
			for c, want := range map[Condition]bool{
				CondIDPSignin:                a == ActionIDPSignin,
				CondIDPAccount:               slices.Contains(idpAccountActions, a),
				CondIDPCredential:            a == ActionIDPCredentialSet || a == ActionIDPCredentialRemoved,
				CondIDPCredentialSucceeded:   (a == ActionIDPCredentialSet || a == ActionIDPCredentialRemoved) && o == OutcomeSuccess,
				CondIDPAccountSucceeded:      slices.Contains(idpAccountActions, a) && o == OutcomeSuccess,
				CondIDPProviderLinkSucceeded: (a == ActionIDPProviderLinked || a == ActionIDPProviderUnlinked) && o == OutcomeSuccess,
				CondIDPProfileChanged:        a == ActionIDPProfileChanged,
				CondIDPSetupLink:             a == ActionIDPSetupLinkUsed,
				CondIDPAdmin:                 slices.Contains(idpAdminActions, a),
				CondIDPNoActor:               a == ActionIDPResetRequested,
				CondNotSucceeded:             o != "" && o != OutcomeSuccess,
				CondIDPActorRequired:         a != ActionIDPResetRequested && o == OutcomeSuccess || a == ActionIDPAccountImpersonated,
				CondIDPActorKnown:            a != ActionIDPResetRequested,
				CondIDPActorUnclassified:     false,
			} {
				if got, known := evalCondition(c, view); !known || got != want {
					t.Errorf("%s on %s %q: %v (known %v), want %v", c, a, o, got, known, want)
				}
			}
		}
	}
}

// v0.32.0: an outside provider linked to or unlinked from an account. The
// broker alias is required on a success and nothing else is asked about the
// person at the outside provider (there is no key for it).
func TestV32_ProviderLinkNeedsTheBrokerOnSuccess(t *testing.T) {
	for _, a := range []string{ActionIDPProviderLinked, ActionIDPProviderUnlinked} {
		rec := idpRecord(a, OutcomeSuccess)
		if got := Check(WriterIdentityProvider, rec); len(got) != 0 {
			t.Errorf("%s: %v", a, got)
		}
		if got := Check(WriterIdentityProvider, without(rec, KeyIdentityProviderBroker)); !slices.Contains(got, vio(KeyIdentityProviderBroker, ReasonMissing)) {
			t.Errorf("%s without the broker: %v", a, got)
		}
		fail := idpRecord(a, OutcomeFailure)
		if got := Check(WriterIdentityProvider, fail); len(got) != 0 {
			t.Errorf("%s failure: %v", a, got)
		}
		if got := Check(WriterIdentityProvider, with(fail, attribute.String(KeyIdentityProviderBroker, "example-broker"))); len(got) != 0 {
			t.Errorf("%s failure with the broker: %v", a, got)
		}
	}
	// a sign-in still may carry it, and needs none
	if got := Check(WriterIdentityProvider, with(idpRecord(ActionIDPSignin, OutcomeSuccess), attribute.String(KeyIdentityProviderBroker, "example-broker"))); len(got) != 0 {
		t.Errorf("brokered sign-in: %v", got)
	}
}

// v0.32.0: an account that came into being through a sign-in or by
// self-registration. The broker is optional on it.
func TestV32_AccountCreatedTakesTheBrokerOnlyWhenThereWasOne(t *testing.T) {
	rec := idpRecord(ActionIDPAccountCreated, OutcomeSuccess)
	if got := Check(WriterIdentityProvider, rec); len(got) != 0 {
		t.Errorf("created without a broker: %v", got)
	}
	if got := Check(WriterIdentityProvider, with(rec, attribute.String(KeyIdentityProviderBroker, "example-broker"))); len(got) != 0 {
		t.Errorf("created through an outside provider: %v", got)
	}
	if got := Check(WriterIdentityProvider, without(rec, KeyAffectedUserUID)); !slices.Contains(got, vio(KeyAffectedUserUID, ReasonMissing)) {
		t.Errorf("created without the affected user: %v", got)
	}
	if slices.Contains(RequiredKeys(WriterIdentityProvider, rec), KeyIdentityProviderBroker) {
		t.Error("the broker is required on idp.account.created")
	}
	if slices.Contains(idpAdminActions, ActionIDPAccountCreated) || !slices.Contains(idpAccountActions, ActionIDPAccountCreated) {
		t.Error("idp.account.created is an account action, not an administrator's")
	}
}
