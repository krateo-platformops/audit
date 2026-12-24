package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"

	"github.com/krateo-platformops/audit/internal/record"
)

// The link between one sign-in's two records (v0.32.0): the identity provider's
// record of it and authn's. Both carry the same hash of the provider's session
// id and the same client, so that a reader can tell they are one sign-in. All
// of it is optional and never marked: absent is no error (an old record, a
// token without a session id).

// signInLinkActions are the request writer's actions that stand beside a
// record of the identity provider and may name the client (condition
// idp_link_actions); signInSessionActions are those of them that hold a
// verified ID token and so may carry the hash of the session id (condition
// idp_session_link_actions). authn.logout has neither value.
var (
	signInLinkActions    = []string{ActionAuthnLoginOIDC, ActionAuthnLoginOAuth, ActionAuthnStepupOIDC}
	signInSessionActions = []string{ActionAuthnLoginOIDC, ActionAuthnStepupOIDC}
)

// SignInLinkActions returns the actions of the request writer that may carry
// krateo.audit.identity_provider.client_id: authn.login.oidc,
// authn.login.oauth and authn.stepup.oidc.
func SignInLinkActions() []string { return slices.Clone(signInLinkActions) }

// SignInSessionActions returns the actions of the request writer that may carry
// krateo.audit.identity_provider.session_sha256: authn.login.oidc and
// authn.stepup.oidc (a verified ID token; oauth has none).
func SignInSessionActions() []string { return slices.Clone(signInSessionActions) }

// IdentityProviderSessionActions returns the actions of the identity_provider
// writer whose event may name a session: idp.signin, idp.signout and the
// account actions (idp.account.*).
func IdentityProviderSessionActions() []string {
	return slices.Concat([]string{ActionIDPSignin, ActionIDPSignout}, idpAccountActions)
}

// emptyInputSHA256 is the SHA-256 of no input: the hash of no session id.
const emptyInputSHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

// IdentityProviderSessionHash forms the value of
// krateo.audit.identity_provider.session_sha256 from the identity provider's
// session id: the lowercase hex SHA-256 over the UTF-8 bytes of the id exactly
// as the provider gives it, with no trimming and no prefix. It returns "" for
// an empty id (no session: no key). Both writers use it, so that the two
// records of one sign-in carry the same value. The id itself is never written.
//
// Test vector: IdentityProviderSessionHash("example-session-id") is
// 647036fec4233804e508628db8108f47e818508b2de6b459f56114dccc262c9a.
func IdentityProviderSessionHash(sessionID string) string {
	if sessionID == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(sessionID))
	return hex.EncodeToString(sum[:])
}

// validSessionHash reports whether h may be written as session_sha256: a
// lowercase hex SHA-256, and not the hash of no input.
func validSessionHash(h string) bool { return ValidSHA256Hex(h) && h != emptyInputSHA256 }

// signInLinkKeyAllowed reports whether Emit keeps the key k of the link on the
// action of a record written under writer w (the declared writer, or "" for an
// Emitter with none). A key that is not of the link is always kept.
func signInLinkKeyAllowed(w Writer, action, k string) bool {
	idp := slices.Contains(IdentityProviderSessionActions(), action)
	idpAny := slices.Contains(idpActions, action)
	link := slices.Contains(signInLinkActions, action)
	session := slices.Contains(signInSessionActions, action)
	switch k {
	case KeyIdentityProviderSessionSHA256:
		switch w {
		case WriterIdentityProvider:
			return idp
		case WriterRequest:
			return session
		}
		return idp || session
	case KeyIdentityProviderClientID:
		switch w {
		case WriterIdentityProvider:
			return true // v0.27.0: unchanged
		case WriterRequest:
			return link
		}
		return idpAny || link
	}
	return true
}

// evalSignInLinkCondition evaluates the conditions of the link; known is false
// for any other condition.
func evalSignInLinkCondition(c Condition, present *record.Record) (holds, known bool) {
	switch c {
	case CondIDPLinkActions:
		return actionIs(present, signInLinkActions...), true
	case CondIDPSessionLinkActions:
		return actionIs(present, signInSessionActions...), true
	case CondIDPSessionActions:
		return actionIs(present, IdentityProviderSessionActions()...), true
	case CondIDPSessionHashNull:
		return strOf(present, KeyIdentityProviderSessionSHA256) == emptyInputSHA256, true
	}
	return false, false
}
