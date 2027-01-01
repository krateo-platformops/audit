package main

import (
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/krateo-platformops/audit"
	"go.opentelemetry.io/otel/attribute"
)

// fixtureValue is a valid value for every current schema key, written by
// hand. A key the schema gains without a value here fails the column test,
// so no new rule is left out of it. The denial reason is per writer
// (fixtureDenialReason); krateo.audit.incomplete is set per row.
var fixtureValue = map[string]attribute.Value{
	audit.KeyEventName:                    attribute.StringValue("audit"),
	audit.KeySchemaVersion:                attribute.StringValue("1"),
	audit.KeyUserName:                     attribute.StringValue("example-user"),
	audit.KeyUserRoles:                    attribute.StringSliceValue([]string{"example-group"}),
	audit.KeyUserRolesCount:               attribute.Int64Value(2),
	audit.KeyImpersonatedRolesCount:       attribute.Int64Value(2),
	audit.KeyLeftOutBytes:                 attribute.Int64Value(9000),
	audit.KeyItems:                        attribute.Int64Value(3),
	audit.KeyConsentKind:                  attribute.StringValue("newsletter"),
	audit.KeyConsentTextVersion:           attribute.StringValue("2026-12.v1"),
	audit.KeyDecision:                     attribute.StringValue("rejected"),
	audit.KeyDecisionReason:               attribute.StringValue("not_eligible"),
	audit.KeyDecisionTextGiven:            attribute.BoolValue(true),
	audit.KeyConsentGivenAt:               attribute.StringValue("2026-12-25T10:00:00Z"),
	audit.KeyGapCount:                     attribute.Int64Value(2),
	audit.KeyGapFirst:                     attribute.Int64Value(1),
	audit.KeyGapLast:                      attribute.Int64Value(2),
	audit.KeyGapReason:                    attribute.StringValue("refused"),
	audit.KeyActorClass:                   attribute.StringValue("human"),
	audit.KeyOnBehalfOf:                   attribute.StringValue("example-subject"),
	audit.KeyApproverUserName:             attribute.StringValue("example-approver"),
	audit.KeyMembershipOrigin:             attribute.StringValue("direct"),
	audit.KeyMembershipOriginRefAPIGroup:  attribute.StringValue("example.krateo.io"),
	audit.KeyMembershipOriginRefResource:  attribute.StringValue("examples"),
	audit.KeyMembershipOriginRefUID:       attribute.StringValue("example-uid"),
	audit.KeyMembershipOriginRefNamespace: attribute.StringValue("example-ns"),
	audit.KeyMembershipOriginRefName:      attribute.StringValue("example-invitation"),
	audit.KeyBaselineGroups:               attribute.Int64Value(3),
	audit.KeyHelmHook:                     attribute.BoolValue(true),
	audit.KeyAccountGroups:                attribute.StringSliceValue([]string{"example-group"}),
	audit.KeyAccountGroupsCount:           attribute.Int64Value(1),
	audit.KeyAccountGroupsBefore:          attribute.StringSliceValue([]string{"example-group"}),
	audit.KeyAccountGroupsBeforeCount:     attribute.Int64Value(1),
	audit.KeyInvitationGroups:             attribute.StringSliceValue([]string{"/org-a/dev"}),
	audit.KeyInvitationGroupsCount:        attribute.Int64Value(1),
	audit.KeyAccessRecipients:             attribute.StringSliceValue([]string{"User/example-person"}),
	audit.KeyAccessRecipientsCount:        attribute.Int64Value(1),
	audit.KeyAccessRecipientsBefore:       attribute.StringSliceValue([]string{"Group/example-group"}),
	audit.KeyAccessRecipientsBeforeCount:  attribute.Int64Value(1),
	audit.KeyAccessBasis:                  attribute.StringValue("result"),
	audit.KeyAccessRulesAdded:             attribute.StringSliceValue([]string{"get /pods"}),
	audit.KeyAccessRulesRemoved:           attribute.StringSliceValue([]string{"list /pods"}),
	audit.KeyAccessRulesAddedCount:        attribute.Int64Value(1),
	audit.KeyAccessRulesRemovedCount:      attribute.Int64Value(1),
	audit.KeyAccessRuleNamesChanged:       attribute.BoolValue(true),
	audit.KeyAuthenticationTime:           attribute.StringValue("2026-12-24T10:00:00Z"),
	audit.KeyAuthenticationStepUp:         attribute.BoolValue(true),
	audit.KeyApprovalState:                attribute.StringValue("no_approval_step"),
	audit.KeyDelegation:                   attribute.StringSliceValue([]string{"agent:example-user", "human:example-subject"}),
	audit.KeyImpersonatedUser:             attribute.StringValue("example-impersonated"),
	audit.KeyImpersonatedRoles:            attribute.StringSliceValue([]string{"example-group"}),
	audit.KeyAffectedUser:                 attribute.StringValue("example-affected"),
	audit.KeyAction:                       attribute.StringValue("example.action"),
	audit.KeyVerb:                         attribute.StringValue("create"), // a write
	audit.KeyHTTPMethod:                   attribute.StringValue("_OTHER"), // method_other holds
	audit.KeyHTTPMethodOriginal:           attribute.StringValue("purge"),
	audit.KeyDryRun:                       attribute.BoolValue(false),
	audit.KeyOutcome:                      attribute.StringValue("denied"), // denied holds
	audit.KeyHTTPStatusCode:               attribute.Int64Value(403),
	audit.KeyErrorType:                    attribute.StringValue("transport"), // only with failure or unknown: the rich row has none
	audit.KeyPreview:                      attribute.BoolValue(false),
	audit.KeyObjectAPIGroup:               attribute.StringValue("apps"),
	audit.KeyObjectAPIVersion:             attribute.StringValue("v1"),
	audit.KeyObjectResource:               attribute.StringValue("deployments"),
	audit.KeyObjectSubresource:            attribute.StringValue("status"),
	audit.KeyObjectName:                   attribute.StringValue("example-worker"),
	audit.KeyNamespace:                    attribute.StringValue("example-ns"),
	audit.KeyObjectKind:                   attribute.StringValue("Deployment"),
	audit.KeyObjectUID:                    attribute.StringValue("uid-o"),
	audit.KeyObjectResourceVersion:        attribute.StringValue("42"),
	audit.KeyObjectScope:                  attribute.StringValue("namespaced"),
	audit.KeyObjectGeneration:             attribute.Int64Value(2),
	audit.KeyCauseAPIGroup:                attribute.StringValue("composition.krateo.io"),
	audit.KeyCauseAPIVersion:              attribute.StringValue("v1-2-0"),
	audit.KeyCauseResource:                attribute.StringValue("exampleapps"),
	audit.KeyCauseNamespace:               attribute.StringValue("example-ns"),
	audit.KeyCauseName:                    attribute.StringValue("example-composition"),
	audit.KeyCauseUID:                     attribute.StringValue("uid-c"),
	audit.KeyCauseGeneration:              attribute.Int64Value(4),
	audit.KeyServerAddress:                attribute.StringValue("api.example.com"),
	audit.KeyRequestURI:                   attribute.StringValue("/call"),
	audit.KeySourceIPs:                    attribute.StringSliceValue([]string{"192.0.2.10"}),
	audit.KeyUserAgent:                    attribute.StringValue("example-portal/1.0"),
	audit.KeyRequestReceivedTime:          attribute.Int64Value(1),
	audit.KeySessionID:                    attribute.StringValue("example-session"),
	audit.KeyRESTActionNamespace:          attribute.StringValue("example-ns"),
	audit.KeyRESTActionName:               attribute.StringValue("example-restaction"),
	audit.KeyRESTActionStage:              attribute.StringValue("example-stage"),
	audit.KeyNoTraceContext:               attribute.BoolValue(true),
	audit.KeyGatewayRoute:                 attribute.StringValue("example/route"),
	audit.KeyGatewayMCPTool:               attribute.StringValue("example_tool"),
	audit.KeyAssertedAgentHost:            attribute.StringValue("example-agent-host"),
	// v0.6.0: the content hash, and the client-asserted provenance (with its
	// rejection: the rich row breaks the "rejected alone" rule on purpose,
	// so every unexpected_ client column fires on it).
	audit.KeyObjectContentSHA256:            attribute.StringValue("c1:2bbf0a0f3ccc266c6ee429376afbd9a20714a80d5b03a753bbb29ec8c1fee232"),
	audit.KeyClientSource:                   attribute.StringValue("portal"),
	audit.KeyClientAgentSessionID:           attribute.StringValue("example-agent-session"),
	audit.KeyClientConfirmationID:           attribute.StringValue("00000000-0000-4000-8000-0000000000aa"),
	audit.KeyClientConfirmedSetCount:        attribute.Int64Value(3),
	audit.KeyClientConfirmedSetIrreversible: attribute.BoolValue(true),
	audit.KeyClientConfirmedSetSHA256:       attribute.StringValue("0a08bb91090b111f15a045b6061bccc4d0b8488d85f99ba57d8632e17061c277"),
	audit.KeyClientConfirmedSetOp:           attribute.Int64Value(1),
	audit.KeyClientRequestedAt:              attribute.StringValue("2026-11-11T10:00:00.000Z"),
	audit.KeyClientRejected:                 attribute.StringValue("schema"),
	// v0.9.0: the check result is per action; richRow takes the first value
	// of the first action that declares a set, and sets krateo.action to it.
	audit.KeyCheckResult: attribute.StringValue("per-action"),
	// v0.12.0: the non-resource path target and the endpointRef.
	audit.KeyURLPath:              attribute.StringValue("/debug/shadow-parity"),
	audit.KeyEndpointRefNamespace: attribute.StringValue("example-ns"),
	audit.KeyEndpointRefName:      attribute.StringValue("example-endpoint"),
	// v0.14.0: the authorization key a controller kept, beside
	// kept_existing_value (fixtureDenialReason).
	audit.KeyAuthorizationKey: attribute.StringValue("annotation:authn.krateo.io/username"),
	// v0.15.0: the verified identity's claim, and a /delegate token's
	// audience (unexpected on the rich row, whose outcome is denied for
	// another reason).
	audit.KeyIdentityClaim: attribute.StringValue(`["oidc","https://idp.example.com/realms/krateo","00000000-0000-4000-8000-000000000001"]`),
	audit.KeyTokenAudience: attribute.StringValue("agentiko"),
	// the group a membership action targeted.
	audit.KeyMembershipGroup: attribute.StringValue("/org-a/dev"),
	// the CRM system a CRM action talked to (v0.23.0).
	audit.KeyCRMProvider: attribute.StringValue("hubspot"),
	// the person a membership action was done to, and a deleted group's size (v0.25.0).
	audit.KeyAffectedUserUID:       attribute.StringValue("00000000-0000-4000-8000-0000000000cc"),
	audit.KeyGroupMemberCount:      attribute.Int64Value(3),
	audit.KeyPolicyCode:            attribute.StringValue("password-policy"),
	audit.KeyAuthenticationMethods: attribute.StringSliceValue([]string{"password", "otp"}),
	audit.KeyRepeatedCount:         attribute.Int64Value(4),
	audit.KeyRepeatedFirstTime:     attribute.Int64Value(1700000000000000000),
	audit.KeyRepeatedLastTime:      attribute.Int64Value(1700000060000000000),
	// authn's reserved names (v0.27.0): the account a name is for, and that nothing was written.
	audit.KeyReservedForClaim: attribute.StringValue(`["oidc","https://idp.example.com/realms/krateo","00000000-0000-4000-8000-000000000001"]`),
	audit.KeyNoChange:         attribute.BoolValue(true),
	// ending a sign-in (v0.29.0), and the caller's unverified statement of the cause.
	audit.KeyAffectedUserClaim:           attribute.StringValue(`["oidc","https://idp.example.com/realms/krateo","00000000-0000-4000-8000-000000000001"]`),
	audit.KeySessionSigninBlocked:        attribute.BoolValue(true),
	audit.KeySessionCredentialsRemoved:   attribute.Int64Value(2),
	audit.KeySessionCredentialsRemaining: attribute.Int64Value(1),
	audit.KeySessionIssuedBefore:         attribute.Int64Value(1700000000000000000),
	// a username moved to the same person's new account (v0.38.0)
	audit.KeyMovedToClaim:      attribute.StringValue(`["oidc","https://idp.example.com/realms/krateo","00000000-0000-4000-8000-000000000002"]`),
	audit.KeyMoveReason:        attribute.StringValue("account_recreated"),
	audit.KeyAssertedReference: attribute.StringValue("INC-1234"),
	// no account is known for a username that is retired (v0.38.0)
	audit.KeyAffectedUserNoClaim: attribute.BoolValue(true),
	// which platform names belong to an identity (v0.31.0)
	audit.KeyLookupIdentityClaim: attribute.StringValue(`["oidc","https://idp.example.com/realms/krateo","00000000-0000-4000-8000-000000000001"]`),
	audit.KeyLookupNamesFound:    attribute.Int64Value(2),
	// the nightly comparison (v0.30.0)
	audit.KeyCompareDay:                 attribute.StringValue("2026-12-22"),
	audit.KeyCompareFinal:               attribute.BoolValue(false),
	audit.KeyCompareSource:              attribute.StringValue("user_events"),
	audit.KeyCompareNotComparableReason: attribute.StringValue("events_off"),
	audit.KeyCompareAtSource:            attribute.Int64Value(12),
	audit.KeyCompareInTrail:             attribute.Int64Value(11),
	audit.KeyCompareFetchedAgain:        attribute.Int64Value(1),
	audit.KeyCompareStillMissing:        attribute.Int64Value(0),
	audit.KeyCompareOnlyInTrail:         attribute.Int64Value(0),
	audit.KeyCompareRefused:             attribute.Int64Value(0),
	audit.KeyCompareUnknownType:         attribute.Int64Value(0),
	// the decision of an access review (v0.30.0)
	audit.KeyReviewDecision:          attribute.StringValue("keep"),
	audit.KeyReviewDecidedBy:         attribute.StringValue("person"),
	audit.KeyReviewSubjectKind:       attribute.StringValue("User"),
	audit.KeyReviewSubjectName:       attribute.StringValue("example-affected"),
	audit.KeyReviewSubjectNamespace:  attribute.StringValue("example-ns"),
	audit.KeyAccessRoleKind:          attribute.StringValue("ClusterRole"),
	audit.KeyAccessRoleName:          attribute.StringValue("example:viewer"),
	audit.KeyReviewCampaign:          attribute.StringValue("example-campaign"),
	audit.KeyReviewDecidedAt:         attribute.StringValue("2026-12-23T10:00:00Z"),
	audit.KeyAssertedCauseAPIGroup:   attribute.StringValue("example.krateo.io"),
	audit.KeyAssertedCauseAPIVersion: attribute.StringValue("v1alpha1"),
	audit.KeyAssertedCauseResource:   attribute.StringValue("examples"),
	audit.KeyAssertedCauseNamespace:  attribute.StringValue("example-ns"),
	audit.KeyAssertedCauseName:       attribute.StringValue("example"),
	audit.KeyAssertedCauseUID:        attribute.StringValue("00000000-0000-4000-8000-0000000000dd"),
	audit.KeyAssertedCauseGeneration: attribute.Int64Value(3),
	// the identity provider's events (v0.27.0).
	audit.KeySourceEventID:                 attribute.StringValue("0a08bb91-090b-411f-95a0-45b6061bccc4"),
	audit.KeySourceEventType:               attribute.StringValue("EXAMPLE_EVENT"),
	audit.KeyIdentityProviderRealm:         attribute.StringValue("example-realm"),
	audit.KeyIdentityProviderActorRealm:    attribute.StringValue("management"),
	audit.KeyIdentityProviderClientID:      attribute.StringValue("example-portal"),
	audit.KeyIdentityProviderBroker:        attribute.StringValue("example-broker"),
	audit.KeyIdentityProviderSessionSHA256: attribute.StringValue("647036fec4233804e508628db8108f47e818508b2de6b459f56114dccc262c9a"),
	audit.KeyIdentityProviderErrorCode:     attribute.StringValue("example_error"),
	audit.KeyIdentityProviderResourceType:  attribute.StringValue("USER"),
	audit.KeyIdentityProviderResourcePath:  attribute.StringValue("users/5d4c3b2a-1f0e-4d9c-8b7a-6f5e4d3c2b1a"),
	audit.KeyUserID:                        attribute.StringValue("9b2f7c0e-1d3a-4c55-8e0f-6a1b2c3d4e5f"),
	audit.KeyCredentialType:                attribute.StringValue("otp"),
	audit.KeyChangedFields:                 attribute.StringSliceValue([]string{"email", "firstName"}),
	audit.KeyRequiredActions:               attribute.StringSliceValue([]string{"UPDATE_PASSWORD", "VERIFY_EMAIL"}),
	// what an administrator's action was about, and the administrator in a session (v0.39.0).
	audit.KeyIdentityProviderGroupID:              attribute.StringValue("7c1d2e3f-4a5b-4c6d-8e7f-0a1b2c3d4e5f"),
	audit.KeyIdentityProviderGroupsAtReading:      attribute.StringSliceValue([]string{"/org-a/dev", "/org-a/ops"}),
	audit.KeyIdentityProviderGroupsAtReadingCount: attribute.Int64Value(2),
	audit.KeyIdentityProviderImpersonatorID:       attribute.StringValue("1f2e3d4c-5b6a-4978-8695-a4b3c2d1e0f9"),
	audit.KeyIdentityProviderImpersonatorName:     attribute.StringValue("example-administrator"),
	audit.KeyIdentityProviderImpersonatorRealm:    attribute.StringValue("management"),
	// the client's address, as a trusted edge established it (v0.24.0).
	audit.KeyClientAddress: attribute.StringValue("203.0.113.7"),
	// the addresses named by the request's headers (v0.40.0).
	audit.KeyClaimedAddresses: attribute.StringSliceValue([]string{"203.0.113.7", "198.51.100.4"}),
	// v0.19.0: the pam writer's keys. The phase is per action (richRow sets
	// it and krateo.action, for pam, to a stream's close).
	audit.KeyRequestID:           attribute.StringValue("example-request"),
	audit.KeyRecordPhase:         attribute.StringValue("per-action"),
	audit.KeyDurationMS:          attribute.Int64Value(12),
	audit.KeyPAMSessionID:        attribute.StringValue("00000000-0000-4000-8000-0000000000aa"),
	audit.KeyPAMGrantID:          attribute.StringValue("example-grant"),
	audit.KeyObjectContainer:     attribute.StringValue("example-container"),
	audit.KeyContentObjectKey:    attribute.StringValue("sessions/2026/12/17/00000000-0000-4000-8000-0000000000bb.cast"),
	audit.KeyContentSHA256:       attribute.StringValue("0a08bb91090b111f15a045b6061bccc4d0b8488d85f99ba57d8632e17061c277"),
	audit.KeyContentBytesStdin:   attribute.Int64Value(10),
	audit.KeyContentBytesStdout:  attribute.Int64Value(20),
	audit.KeyContentBytesStderr:  attribute.Int64Value(30),
	audit.KeyContentBytesForward: attribute.Int64Value(40),
	audit.KeyContentCapture:      attribute.StringValue("complete"),
	// v0.32.0: the recording kept in pieces, the replay's check, the time source
	// and the five steps of a grant.
	audit.KeyContentPieces:           attribute.Int64Value(3),
	audit.KeyContentHeadSHA256:       attribute.StringValue("7f83b1657ff1fc53b92dc18148a1d65dfc2d4b1fa3d677284addd200126d9069"),
	audit.KeyContentCaptureReason:    attribute.StringValue("recording_failed"),
	audit.KeyContentCheck:            attribute.StringValue("ok"),
	audit.KeyContentGivenHeadSHA256:  attribute.StringValue("7f83b1657ff1fc53b92dc18148a1d65dfc2d4b1fa3d677284addd200126d9069"),
	audit.KeyTimeSource:              attribute.StringValue("stored"),
	audit.KeyGrantScopeName:          attribute.StringValue("example-right"),
	audit.KeyActedByName:             attribute.StringValue("example-person"),
	audit.KeyActedBySource:           attribute.StringValue("admission"),
	audit.KeyActedByProgram:          attribute.BoolValue(true),
	audit.KeyGrantScope:              attribute.StringValue("view"),
	audit.KeyGrantTargetNamespace:    attribute.StringValue("example-ns"),
	audit.KeyGrantNotBefore:          attribute.StringValue("2026-12-24T10:00:00Z"),
	audit.KeyGrantExpiresAt:          attribute.StringValue("2026-12-24T11:00:00Z"),
	audit.KeyGrantJustificationGiven: attribute.BoolValue(true),
}

// firstActionValue is the first action, in sorted order, that declares a set
// for key on writer w, and that set's first value; ok is false when the key's
// values do not depend on the action.
func firstActionValue(key string, w audit.Writer) (action, value string, ok bool) {
	spec, _ := audit.LookupKey(key)
	sets := spec.Writers[w].ActionValues
	if len(sets) == 0 {
		return "", "", false
	}
	action = slices.Sorted(maps.Keys(sets))[0]
	return action, sets[action][0], true
}

// fixtureDenialReason is one value of each writer's own closed set. The
// controller's is kept_existing_value (v0.14.0), so the rich row holds its
// condition and may carry krateo.audit.authorization_key.
var fixtureDenialReason = map[audit.Writer]string{
	audit.WriterRequest:    audit.DenialReasonGroupNotAllowed,
	audit.WriterController: audit.DenialReasonKeptExistingValue,
	audit.WriterAction:     audit.DenialReasonGroupProtected,
	audit.WriterPAM:        audit.DenialReasonGrantNotApproved,
}

type fixtureRow struct {
	name  string
	attrs []attribute.KeyValue
}

// richRow is a row of writer w carrying every key w may write (bar the
// marker list), with every checked condition holding: a write, an _OTHER
// method, a delegation, an impersonation, a Kubernetes target, a cause (for
// a controller) and a denied outcome. v0.3 keys carry their replacement's
// value.
func richRow(t *testing.T, w audit.Writer) []attribute.KeyValue {
	t.Helper()
	cur := map[string]attribute.Value{}
	for _, k := range audit.Keys() {
		if k.ReplacedBy != "" || k.Name == audit.KeyIncomplete || k.Writers[w].Level <= audit.LevelNotEstablished {
			continue
		}
		v, ok := fixtureValue[k.Name]
		if k.Name == audit.KeyDenialReason {
			var r string
			r, ok = fixtureDenialReason[w]
			v = attribute.StringValue(r)
		}
		if !ok {
			t.Fatalf("no fixture value for %s (writer %s): add one to fixtureValue", k.Name, w)
		}
		cur[k.Name] = v
	}
	for _, k := range audit.Keys() { // a per-action key: a value of an action that declares it, on that action
		if a, v, ok := firstActionValue(k.Name, w); ok {
			cur[k.Name], cur[audit.KeyAction] = attribute.StringValue(v), attribute.StringValue(a)
		}
	}
	if w == audit.WriterPAM { // the close record of a stream: every pam condition that reads the phase holds
		cur[audit.KeyAction], cur[audit.KeyRecordPhase] = attribute.StringValue(audit.ActionPAMStream), attribute.StringValue(audit.RecordPhaseClose)
		// A success, so the audience's condition (a token issued) holds too.
		cur[audit.KeyOutcome] = attribute.StringValue(audit.OutcomeSuccess)
		cur[audit.KeyObjectSubresource] = attribute.StringValue("exec") // a recorded stream
	}
	if w == audit.WriterIdentityProvider { // a credential set: an account action with the actor's id required
		cur[audit.KeyAction] = attribute.StringValue(audit.ActionIDPCredentialSet)
		cur[audit.KeyOutcome] = attribute.StringValue(audit.OutcomeSuccess)
	}
	if w == audit.WriterController { // a membership change: its condition holds, so the group is allowed and required
		cur[audit.KeyAction] = attribute.StringValue(audit.ActionMembershipJoin)
		delete(cur, audit.KeyCRMProvider) // allowed on a CRM action only
	}
	delete(cur, audit.KeyErrorType) // allowed with a failure or an unknown outcome only (v0.28.0): the rows below add it
	var out []attribute.KeyValue
	for _, k := range audit.Keys() { // schema order, v0.3 keys after their replacements' values are known
		if v, ok := cur[k.Name]; ok {
			out = append(out, attribute.KeyValue{Key: attribute.Key(k.Name), Value: v})
		} else if v, ok := cur[k.ReplacedBy]; ok && k.ReplacedBy != "" && k.Writers[w].Level > audit.LevelNotEstablished {
			out = append(out, attribute.KeyValue{Key: attribute.Key(k.Name), Value: v})
		}
	}
	return out
}

func dropKeys(attrs []attribute.KeyValue, drop func(string) bool) []attribute.KeyValue {
	return slices.DeleteFunc(slices.Clone(attrs), func(kv attribute.KeyValue) bool { return drop(string(kv.Key)) })
}

func setKey(attrs []attribute.KeyValue, kvs ...attribute.KeyValue) []attribute.KeyValue {
	out := slices.Clone(attrs)
	for _, kv := range kvs {
		out = dropKeys(out, func(k string) bool { return k == string(kv.Key) })
		out = append(out, kv)
	}
	return out
}

// closedSet is the values writer w may write for key: the key's enum, or w's
// own set. A bool enum's values are spelled "true" / "false".
func closedSet(key string, w audit.Writer) []string {
	spec, _ := audit.LookupKey(key)
	return append(slices.Clone(spec.Values), spec.Writers[w].Values...)
}

// withValue sets key to the closed-set value v, typed as the key is, and its
// v0.3 twin, if the row carries one, to the same value.
func withValue(attrs []attribute.KeyValue, key, v string) []attribute.KeyValue {
	spec, _ := audit.LookupKey(key)
	val := attribute.StringValue(v)
	if spec.Type == audit.TypeBool {
		val = attribute.BoolValue(v == "true")
	}
	out := setKey(attrs, attribute.KeyValue{Key: attribute.Key(key), Value: val})
	if old := audit.LegacyKey(key); old != "" && slices.ContainsFunc(attrs, func(kv attribute.KeyValue) bool { return string(kv.Key) == old }) {
		out = setKey(out, attribute.KeyValue{Key: attribute.Key(old), Value: val})
	}
	return out
}

// withoutKeys drops keys and the v0.3 twins of every dropped key.
func withoutKeys(attrs []attribute.KeyValue, keys map[string]bool) []attribute.KeyValue {
	return dropKeys(attrs, func(k string) bool {
		spec, _ := audit.LookupKey(k)
		return keys[k] || keys[spec.ReplacedBy]
	})
}

// falsified returns rich with condition c made false, derived from the
// schema and audit.Holds rather than written per condition: the keys c reads
// are those a one-key row makes it hold on. Each such key with a closed set
// takes the first value of its set that leaves c false (verb get, method
// CONNECT, outcome success); every other one is dropped (a delegation, a
// cause, an object). ok is false when no such row exists.
func falsified(w audit.Writer, rich []attribute.KeyValue, c audit.Condition) (row []attribute.KeyValue, ok bool) {
	row = slices.Clone(rich)
	for _, kv := range rich {
		k := string(kv.Key)
		if !audit.Holds(c, []attribute.KeyValue{kv}) {
			continue
		}
		replaced := false
		for _, v := range closedSet(k, w) {
			one := withValue([]attribute.KeyValue{kv}, k, v) // the key alone, with v
			if !audit.Holds(c, one) {
				row, replaced = withValue(row, k, v), true
				break
			}
		}
		if !replaced {
			row = withoutKeys(row, map[string]bool{k: true})
		}
	}
	// A condition that reads two keys (pam's: a phase and a subresource) holds
	// on no one-key row: drop the rich row's keys until it stops holding.
	for _, kv := range rich {
		if !audit.Holds(c, row) {
			break
		}
		if k := string(kv.Key); !slices.ContainsFunc(row, func(x attribute.KeyValue) bool { return string(x.Key) == k }) {
			continue
		} else if dropped := withoutKeys(row, map[string]bool{k: true}); !audit.Holds(c, dropped) {
			row = dropped
		}
	}
	return row, !audit.Holds(c, row)
}

// fixtureRows is the rich row and its variations, every one derived from the
// schema:
//   - each key removed, and a markable key removed and marked;
//   - each closed-set key once per value of its set (every verb, every
//     outcome, each of the writer's denial reasons, ...), and once outside it;
//   - each checked condition made false, once with the keys that depend on it
//     kept (an only_when key is then unexpected) and once correct: without
//     every key conditional on it and every key written only under it (a read
//     without dry_run);
//   - the rich row's object replaced by each credential target.
func fixtureRows(t *testing.T, w audit.Writer) []fixtureRow {
	rich := richRow(t, w)
	rows := []fixtureRow{{"rich", rich}}
	for _, c := range audit.CredentialTargets() {
		row := withoutKeys(rich, map[string]bool{audit.KeyObjectAPIGroup: true, audit.KeyObjectSubresource: true})
		row = withValue(row, audit.KeyObjectResource, c.Resource)
		if c.Group != "" {
			row = withValue(row, audit.KeyObjectAPIGroup, c.Group)
		}
		if c.Subresource != "" {
			row = withValue(row, audit.KeyObjectSubresource, c.Subresource)
		}
		rows = append(rows, fixtureRow{"object " + c.Group + "/" + c.Resource + "/" + c.Subresource, row})
	}
	for _, kv := range rich {
		k := string(kv.Key)
		spec, _ := audit.LookupKey(k)
		rows = append(rows, fixtureRow{"without " + k, dropKeys(rich, func(x string) bool { return x == k })})
		if spec.Marker != "" {
			rows = append(rows, fixtureRow{"without " + k + ", marked", setKey(dropKeys(rich, func(x string) bool { return x == k }),
				attribute.String(audit.KeyIncomplete, spec.Marker))})
		}
		set := closedSet(k, w)
		if spec.ReplacedBy == "" { // a v0.3 twin gets each value beside its replacement (withValue)
			for _, v := range set {
				rows = append(rows, fixtureRow{k + " = " + v, withValue(rich, k, v)})
			}
		}
		if sets := spec.Writers[w].ActionValues; len(sets) > 0 {
			for _, a := range slices.Sorted(maps.Keys(sets)) {
				on := setKey(rich, attribute.String(audit.KeyAction, a))
				for _, v := range sets[a] {
					rows = append(rows, fixtureRow{k + " = " + v + " on " + a, withValue(on, k, v)})
				}
				rows = append(rows, fixtureRow{k + " outside the set of " + a, withValue(on, k, "outside-the-closed-set")})
			}
			rows = append(rows,
				fixtureRow{k + " on an action that declares no set", setKey(rich, attribute.String(audit.KeyAction, "example.action"))},
				fixtureRow{k + " on a record with no action", dropKeys(rich, func(x string) bool { return x == audit.KeyAction })})
		}
		if len(set) > 0 {
			bad := attribute.StringValue("outside-the-closed-set")
			if kv.Value.Type() == attribute.BOOL {
				bad = attribute.BoolValue(!kv.Value.AsBool())
			}
			rows = append(rows, fixtureRow{k + " outside its set", setKey(rich, attribute.KeyValue{Key: kv.Key, Value: bad})})
		}
	}
	// The GroupMembership object (v0.34.0): a row for each key the controller must give on
	// membership.request and membership.withdraw, whole and with that key missing, so that each
	// unmet_ column of these actions is counted on some row and not on another.
	if w == audit.WriterController {
		for _, a := range audit.MembershipObjectActions() {
			base := setKey(rich, attribute.String(audit.KeyAction, a))
			base = setKey(base, attribute.String(audit.KeyOutcome, audit.OutcomeFailure))
			base = setKey(base, attribute.String(audit.KeyMembershipOrigin, "invitation"))
			base = setKey(base, attribute.String(audit.KeyMembershipGroup, "/org-a/dev"))
			base = setKey(base, attribute.String(audit.KeyErrorType, "transport"))
			base = setKey(base, attribute.Int64(audit.KeyCauseGeneration, 1))
			rows = append(rows, fixtureRow{a + " with its keys", base})
			for _, k := range []string{audit.KeyMembershipGroup, audit.KeyErrorType, audit.KeyCauseGeneration} {
				rows = append(rows, fixtureRow{a + " without " + k, dropKeys(base, func(x string) bool { return x == k })})
			}
		}
	}
	// krateo.audit.items (v0.34.0) is allowed when nothing was executed and refused otherwise: a row
	// that is denied, one that is a dry run not executed, both with the key, and one executed without it.
	rows = append(rows,
		fixtureRow{"items on a denied record", setKey(rich, attribute.String(audit.KeyOutcome, audit.OutcomeDenied), attribute.Int64(audit.KeyItems, 3))},
		fixtureRow{"items on a dry run not executed", setKey(rich, attribute.String(audit.KeyDenialReason, audit.DenialReasonDryRunNotExecuted), attribute.Int64(audit.KeyItems, 2))},
		fixtureRow{"items on a success", setKey(rich, attribute.String(audit.KeyOutcome, audit.OutcomeSuccess), attribute.Int64(audit.KeyItems, 3))},
		fixtureRow{"a success without items", dropKeys(setKey(rich, attribute.String(audit.KeyOutcome, audit.OutcomeSuccess)), func(x string) bool { return x == audit.KeyItems })},
	)
	// The record of what could not be sent (v0.34.0), whole and with each key of it missing, for the
	// writers that may write it: the keys it excuses are present on it, so the unexpected_ columns are
	// counted, and the four keys of its own are missing, so their unmet_ columns are.
	if slices.Contains([]audit.Writer{audit.WriterRequest, audit.WriterGateway, audit.WriterAction, audit.WriterController}, w) {
		base := setKey(rich, attribute.String(audit.KeyAction, audit.ActionAuditGap), attribute.String(audit.KeyOutcome, audit.OutcomeFailure))
		rows = append(rows, fixtureRow{"a gap record", base})
		for _, k := range []string{audit.KeyGapCount, audit.KeyGapFirst, audit.KeyGapLast, audit.KeyGapReason} {
			rows = append(rows, fixtureRow{"a gap record without " + k, dropKeys(base, func(x string) bool { return x == k })})
		}
	}
	// A condition this writer's own values never meet can still hold on its
	// rows through another writer's value (v0.14.0: kept_existing_value, a
	// controller reason, on a request row). Its not_when keys are then
	// unexpected, so each such condition is made true once, from the first
	// closed-set value of any writer that makes it hold alone.
	for _, c := range audit.Conditions() {
		if audit.Holds(c, rich) {
			continue
		}
	made:
		for _, spec := range audit.Keys() { // a key the writer may not write at all included (the gateway's denial reason)
			k := spec.Name
			if spec.Type != audit.TypeString {
				continue
			}
			values := slices.Clone(spec.Values)
			for _, other := range audit.Writers() {
				values = append(values, spec.Writers[other].Values...)
			}
			for _, v := range values {
				if audit.Holds(c, []attribute.KeyValue{attribute.String(k, v)}) {
					made := withValue(rich, k, v)
					rows = append(rows, fixtureRow{"made " + string(c) + " by " + k + " = " + v, made})
					// And each key that condition requires, missing: the unmet_ column.
					for _, d := range audit.Keys() {
						if d.Writers[w].Check == c && slices.ContainsFunc(made, func(kv attribute.KeyValue) bool { return string(kv.Key) == d.Name }) {
							rows = append(rows, fixtureRow{"made " + string(c) + ", without " + d.Name, dropKeys(made, func(x string) bool { return x == d.Name })})
						}
					}
					break made
				}
			}
		}
	}
	// A checked key with an only_when its row does not meet: made inside the
	// only_when, with the key missing (the unmet_ column counts it there; Check
	// does not report a key missing outside the only_when).
	for _, d := range audit.Keys() {
		r := d.Writers[w]
		if r.Check == "" || !slices.ContainsFunc(rich, func(kv attribute.KeyValue) bool { return string(kv.Key) == d.Name }) {
			continue
		}
		for _, o := range []audit.Condition{d.OnlyWhen, r.OnlyWhen} {
			if o == "" || audit.Holds(o, rich) {
				continue
			}
		again:
			for _, spec := range audit.Keys() {
				if spec.Type != audit.TypeString {
					continue
				}
				values := slices.Clone(spec.Values)
				for _, other := range audit.Writers() {
					values = append(values, spec.Writers[other].Values...)
				}
				for _, v := range values {
					if audit.Holds(o, []attribute.KeyValue{attribute.String(spec.Name, v)}) {
						made := withValue(rich, spec.Name, v)
						rows = append(rows, fixtureRow{"made " + string(o) + ", " + d.Name + " kept", made},
							fixtureRow{"made " + string(o) + ", without " + d.Name, dropKeys(made, func(x string) bool { return x == d.Name })})
						break again
					}
				}
			}
		}
	}
	for _, c := range audit.Conditions() {
		if !audit.Holds(c, rich) {
			continue // a condition this writer's rows never meet (caused, off the controller)
		}
		if !conditionMatters(w, c) {
			continue // a condition no key of this writer reads
		}
		f, ok := falsified(w, rich, c)
		if !ok && w == audit.WriterPAM {
			// A pam condition that holds on a stream's close and needs the
			// action to fail (pam_subresource_fits): a plain request that
			// addresses the stream's subresource.
			f = setKey(setKey(rich, attribute.String(audit.KeyAction, audit.ActionPAMRequest)), attribute.String(audit.KeyRecordPhase, audit.RecordPhaseRequest))
			ok = !audit.Holds(c, f)
		}
		if !ok {
			t.Fatalf("%s: no row derived from the schema makes condition %s false", w, c)
		}
		rows = append(rows, fixtureRow{"not " + string(c) + ", dependent keys kept", f})
		dependent := map[string]bool{}
		for _, k := range audit.Keys() {
			if k.Writers[w].Check == c || k.OnlyWhen == c || k.Writers[w].OnlyWhen == c {
				dependent[k.Name] = true
			}
		}
		rows = append(rows, fixtureRow{"not " + string(c) + ", correct", withoutKeys(f, dependent)})
	}
	if w == audit.WriterPAM {
		rows = append(rows, pamRows(rich)...)
	}
	s := attribute.String
	if w == audit.WriterRequest {
		// v0.32.0: the link to the provider's record of a sign-in. The hash and the
		// client on an action that stands beside it and on one that does not, and
		// the hash of no input.
		linkAction := func(a string) []attribute.KeyValue { return setKey(rich, s(audit.KeyAction, a)) }
		rows = append(rows,
			fixtureRow{"a link on an oidc login", linkAction(audit.ActionAuthnLoginOIDC)},
			fixtureRow{"a link on an oauth login", linkAction(audit.ActionAuthnLoginOAuth)},
			fixtureRow{"a link on a logout", linkAction(audit.ActionAuthnLogout)},
			fixtureRow{"a link on a basic login", linkAction(audit.ActionAuthnLoginBasic)},
			fixtureRow{"a link on a session end", linkAction(audit.ActionAuthnSessionEnd)},
			fixtureRow{"the hash of no input on a login", setKey(linkAction(audit.ActionAuthnLoginOIDC), s(audit.KeyIdentityProviderSessionSHA256, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"))},
			fixtureRow{"a login without the link", dropKeys(linkAction(audit.ActionAuthnLoginOIDC), func(k string) bool {
				return k == audit.KeyIdentityProviderSessionSHA256 || k == audit.KeyIdentityProviderClientID
			})},
		)
		// v0.27.0: authn's reserved names. The rich row is a refusal of another
		// action, so no condition of the reservation holds on it: these rows make
		// each hold, with the claim and the statement that nothing changed present
		// and missing, and the claim and the statement on an action that is not
		// a reservation's.
		reserve := dropKeys(setKey(rich, s(audit.KeyAction, audit.ActionAuthnUsernameReserve), s(audit.KeyOutcome, audit.OutcomeSuccess)),
			func(k string) bool { return k == audit.KeyDenialReason })
		release := setKey(reserve, s(audit.KeyAction, audit.ActionAuthnUsernameRelease))
		refused := setKey(release, s(audit.KeyOutcome, audit.OutcomeDenied), s(audit.KeyDenialReason, audit.DenialReasonNameInUse))
		noClaim := func(attrs []attribute.KeyValue) []attribute.KeyValue {
			return dropKeys(attrs, func(k string) bool { return k == audit.KeyReservedForClaim })
		}
		noChange := func(attrs []attribute.KeyValue) []attribute.KeyValue {
			return dropKeys(attrs, func(k string) bool { return k == audit.KeyNoChange })
		}
		rows = append(rows,
			fixtureRow{"a reserve that succeeded", reserve},
			fixtureRow{"a reserve that succeeded, no claim", noClaim(reserve)},
			fixtureRow{"a reserve that succeeded, no change stated", noChange(reserve)},
			fixtureRow{"a release that succeeded, no claim", noClaim(release)},
			fixtureRow{"a release refused, name in use", refused},
			fixtureRow{"a release refused, name in use, no claim", noClaim(refused)},
			fixtureRow{"a refusal that is not about the name, no claim", noClaim(setKey(refused, s(audit.KeyDenialReason, audit.DenialReasonUsernameReserveNotAllowed)))},
			fixtureRow{"a claim and no change on another action", setKey(rich, s(audit.KeyAction, "example.action"), s(audit.KeyOutcome, audit.OutcomeSuccess))},
		)
		// v0.29.0: ending a sign-in. The rich row is a refusal of another action;
		// these rows make each condition of the two session actions hold, with
		// each key they require present and missing, and the session reasons on
		// the actions that may and may not carry them.
		drop := func(attrs []attribute.KeyValue, key string) []attribute.KeyValue {
			return dropKeys(attrs, func(k string) bool { return k == key })
		}
		end := drop(setKey(rich, s(audit.KeyAction, audit.ActionAuthnSessionEnd), s(audit.KeyOutcome, audit.OutcomeSuccess)), audit.KeyDenialReason)
		unblock := setKey(end, s(audit.KeyAction, audit.ActionAuthnSessionUnblock))
		lookup := setKey(end, s(audit.KeyAction, audit.ActionAuthnUsernameLookup))
		logout := setKey(end, s(audit.KeyAction, audit.ActionAuthnLogout), s(audit.KeyActorClass, "human"))
		failed := setKey(end, s(audit.KeyOutcome, audit.OutcomeFailure))
		endRefused := setKey(end, s(audit.KeyOutcome, audit.OutcomeDenied), s(audit.KeyDenialReason, audit.DenialReasonSessionEndNotAllowed))
		rows = append(rows,
			fixtureRow{"an end that succeeded", end},
			fixtureRow{"an end, no person", drop(end, audit.KeyAffectedUser)},
			fixtureRow{"an end, no claim", drop(end, audit.KeyAffectedUserClaim)},
			fixtureRow{"an end, no signin_blocked", drop(end, audit.KeySessionSigninBlocked)},
			fixtureRow{"an end, no credentials_removed", drop(end, audit.KeySessionCredentialsRemoved)},
			fixtureRow{"an end that removed none, no claim", drop(setKey(end, attribute.Int64(audit.KeySessionCredentialsRemoved, 0)), audit.KeyAffectedUserClaim)},
			fixtureRow{"an end that failed", failed},
			fixtureRow{"an end that failed, no person", drop(failed, audit.KeyAffectedUser)},
			fixtureRow{"an unblock that succeeded", unblock},
			fixtureRow{"an unblock, no person", drop(unblock, audit.KeyAffectedUser)},
			fixtureRow{"an end refused", endRefused},
			fixtureRow{"an unblock refused", setKey(endRefused, s(audit.KeyAction, audit.ActionAuthnSessionUnblock))},
			fixtureRow{"an end refused, no person", drop(endRefused, audit.KeyAffectedUser)},
			fixtureRow{"session_ended on a login", setKey(endRefused, s(audit.KeyAction, audit.ActionAuthnLoginBasic), s(audit.KeyDenialReason, audit.DenialReasonSessionEnded))},
			fixtureRow{"session_ended on a token exchange", setKey(endRefused, s(audit.KeyAction, audit.ActionTokenExchange), s(audit.KeyDenialReason, audit.DenialReasonSessionEnded))},
			fixtureRow{"account_blocked on a login", setKey(endRefused, s(audit.KeyAction, audit.ActionAuthnLoginOIDC), s(audit.KeyDenialReason, audit.DenialReasonAccountBlocked))},
			fixtureRow{"account_blocked on a token exchange", setKey(endRefused, s(audit.KeyAction, audit.ActionTokenExchange), s(audit.KeyDenialReason, audit.DenialReasonAccountBlocked))},
			fixtureRow{"account_blocked on an end", setKey(endRefused, s(audit.KeyDenialReason, audit.DenialReasonAccountBlocked))},
			fixtureRow{"session_end_not_allowed on a call", setKey(endRefused, s(audit.KeyAction, "example.action"))},
			// v0.31.0: which names belong to an identity.
			fixtureRow{"a lookup that found names", lookup},
			fixtureRow{"a lookup, nothing found, a claim", setKey(lookup, attribute.Int64(audit.KeyLookupNamesFound, 0))},
			fixtureRow{"a lookup, no claim asked", drop(lookup, audit.KeyLookupIdentityClaim)},
			fixtureRow{"a lookup, no count", drop(lookup, audit.KeyLookupNamesFound)},
			fixtureRow{"a lookup refused", setKey(lookup, s(audit.KeyOutcome, audit.OutcomeDenied))},
			// v0.31.0: a person ends their own access.
			fixtureRow{"a logout that succeeded", logout},
			fixtureRow{"a logout, no count", drop(logout, audit.KeySessionCredentialsRemoved)},
			fixtureRow{"a logout, no issued before", drop(logout, audit.KeySessionIssuedBefore)},
			fixtureRow{"a logout of a service", setKey(logout, s(audit.KeyActorClass, "service"))},
			fixtureRow{"a logout that failed", setKey(logout, s(audit.KeyOutcome, audit.OutcomeFailure))},
			fixtureRow{"a logout that failed, of an agent", setKey(logout, s(audit.KeyOutcome, audit.OutcomeFailure), s(audit.KeyActorClass, "agent"))},
			fixtureRow{"a logout with nothing left, no change", setKey(logout, attribute.Bool(audit.KeyNoChange, true))},
			fixtureRow{"a logout refused, not a person", setKey(logout, s(audit.KeyOutcome, audit.OutcomeDenied), s(audit.KeyActorClass, "service"), s(audit.KeyDenialReason, audit.DenialReasonSubjectNotAPerson))},
			fixtureRow{"a logout refused, session ended", setKey(logout, s(audit.KeyOutcome, audit.OutcomeDenied), s(audit.KeyDenialReason, audit.DenialReasonSessionEnded))},
			fixtureRow{"a logout refused, session_end_not_allowed", setKey(logout, s(audit.KeyOutcome, audit.OutcomeDenied), s(audit.KeyDenialReason, audit.DenialReasonSessionEndNotAllowed))},
		)
	}
	if w == audit.WriterAction {
		// v0.30.0: the nightly comparison, each required key present and missing, and a refused read.
		dropOne := func(attrs []attribute.KeyValue, key string) []attribute.KeyValue {
			return dropKeys(attrs, func(k string) bool { return k == key })
		}
		numbers := []string{audit.KeyCompareAtSource, audit.KeyCompareInTrail, audit.KeyCompareFetchedAgain, audit.KeyCompareStillMissing,
			audit.KeyCompareOnlyInTrail, audit.KeyCompareRefused, audit.KeyCompareUnknownType}
		cmp := dropOne(setKey(rich, s(audit.KeyAction, audit.ActionAuditCompare), s(audit.KeyOutcome, audit.OutcomeSuccess)), audit.KeyCompareNotComparableReason)
		notComparable := setKey(dropKeys(cmp, func(k string) bool { return slices.Contains(numbers, k) }),
			s(audit.KeyOutcome, audit.OutcomeFailure), s(audit.KeyCompareNotComparableReason, "events_off"))
		rows = append(rows, fixtureRow{"a comparison", cmp}, fixtureRow{"a stream that could not be compared", notComparable},
			fixtureRow{"a stream that could not be compared, with a number", setKey(notComparable, attribute.Int64(audit.KeyCompareAtSource, 0))},
			fixtureRow{"a stream that could not be compared, outcome success", setKey(notComparable, s(audit.KeyOutcome, audit.OutcomeSuccess))},
			fixtureRow{"a comparison, outcome failure", setKey(cmp, s(audit.KeyOutcome, audit.OutcomeFailure))})
		for _, k := range append([]string{audit.KeyCompareDay, audit.KeyCompareFinal, audit.KeyCompareSource, audit.KeyIdentityProviderRealm}, numbers...) {
			rows = append(rows, fixtureRow{"a comparison without " + k, dropOne(cmp, k)})
		}
		read := setKey(rich, s(audit.KeyAction, audit.ActionGroupRead), s(audit.KeyRecordPhase, audit.RecordPhaseResult))
		rows = append(rows,
			fixtureRow{"a group read refused", setKey(read, s(audit.KeyOutcome, audit.OutcomeDenied))},
			fixtureRow{"a group read, success", setKey(read, s(audit.KeyOutcome, audit.OutcomeSuccess))},
			fixtureRow{"a group read refused, no group", dropOne(setKey(read, s(audit.KeyOutcome, audit.OutcomeDenied)), audit.KeyMembershipGroup)})
	}
	if w == audit.WriterAction {
		// v0.28.0: error.type, as for the controller writer.
		failed := dropKeys(setKey(rich, s(audit.KeyOutcome, audit.OutcomeFailure)), func(k string) bool { return k == audit.KeyDenialReason })
		rows = append(rows,
			fixtureRow{"a failure, no error.type", failed},
			fixtureRow{"a failure with error.type", setKey(failed, s(audit.KeyErrorType, audit.ErrorTypeRateLimited))},
			fixtureRow{"a failure, error.type off the list", setKey(failed, s(audit.KeyErrorType, "timeout"))},
			fixtureRow{"a denial with error.type", setKey(rich, s(audit.KeyErrorType, audit.ErrorTypeTransport))},
		)
	}
	if w == audit.WriterPAM {
		// v0.28.0: error.type on the record of a request that failed: transport or no_answer.
		req := dropKeys(setKey(rich, s(audit.KeyAction, audit.ActionPAMRequest), s(audit.KeyRecordPhase, audit.RecordPhaseRequest), s(audit.KeyOutcome, audit.OutcomeFailure)),
			func(k string) bool { return k == audit.KeyDenialReason })
		rows = append(rows,
			fixtureRow{"a request failure, no error.type", req},
			fixtureRow{"a request failure with error.type", setKey(req, s(audit.KeyErrorType, audit.ErrorTypeTransport))},
			fixtureRow{"a request failure, error.type of the others' list", setKey(req, s(audit.KeyErrorType, audit.ErrorTypeRateLimited))},
			fixtureRow{"a stream's close with error.type", setKey(req, s(audit.KeyRecordPhase, audit.RecordPhaseClose), s(audit.KeyErrorType, audit.ErrorTypeNoAnswer))},
			fixtureRow{"a request success with error.type", setKey(req, s(audit.KeyOutcome, audit.OutcomeSuccess), s(audit.KeyErrorType, audit.ErrorTypeTransport))},
		)
	}
	if w == audit.WriterController {
		// v0.30.0: a write delegated to a RESTAction names it, and then needs no verb. The rich row names one, so
		// the verb is excused there; these rows drop the verb with and without the name.
		noVerb := dropKeys(rich, func(k string) bool { return k == audit.KeyVerb })
		rows = append(rows,
			fixtureRow{"a delegated write, no verb", noVerb},
			fixtureRow{"a write, no RESTAction, no verb", dropKeys(noVerb, func(k string) bool { return k == audit.KeyRESTActionName || k == audit.KeyRESTActionNamespace })})
		// v0.30.0: the decision of an access review, each decided_by with each class, and the keys missing.
		decide := func(by, class string) []attribute.KeyValue {
			return setKey(rich, s(audit.KeyAction, audit.ActionCampaignDecide), s(audit.KeyReviewDecision, "keep"), s(audit.KeyReviewDecidedBy, by), s(audit.KeyActorClass, class))
		}
		for _, by := range []string{"person", "deadline", "person_unattested"} {
			for _, class := range []string{"human", "controller", "service"} {
				rows = append(rows, fixtureRow{"a decision " + by + " by " + class, decide(by, class)})
			}
		}
		rows = append(rows,
			fixtureRow{"a decision without a decision", dropKeys(decide("person", "human"), func(k string) bool { return k == audit.KeyReviewDecision })},
			fixtureRow{"a decision without decided_by", dropKeys(decide("person", "human"), func(k string) bool { return k == audit.KeyReviewDecidedBy })},
			fixtureRow{"a decision without a class", dropKeys(decide("person", "human"), func(k string) bool { return k == audit.KeyActorClass })},
			fixtureRow{"a decision of another kind", setKey(decide("person", "human"), s(audit.KeyReviewDecidedBy, "someone"))},
			fixtureRow{"a decision without a role kind", dropKeys(decide("person", "human"), func(k string) bool { return k == audit.KeyAccessRoleKind })},
			fixtureRow{"a decision of another role kind", setKey(decide("person", "human"), s(audit.KeyAccessRoleKind, "Binding"))},
			fixtureRow{"a decision without a role name", dropKeys(decide("person", "human"), func(k string) bool { return k == audit.KeyAccessRoleName })},
			fixtureRow{"a decision with a role name that is a path", setKey(decide("person", "human"), s(audit.KeyAccessRoleName, "a/b"))},
			fixtureRow{"a decision without a campaign", dropKeys(decide("deadline", "controller"), func(k string) bool { return k == audit.KeyReviewCampaign || k == audit.KeyReviewDecidedAt })},
			fixtureRow{"a decision with a campaign that is not a name", setKey(decide("person", "human"), s(audit.KeyReviewCampaign, "Example Campaign"))},
			fixtureRow{"a person's decision without a time", dropKeys(decide("person", "human"), func(k string) bool { return k == audit.KeyReviewDecidedAt })},
			fixtureRow{"a person's decision with a time that is not a time", setKey(decide("person", "human"), s(audit.KeyReviewDecidedAt, "yesterday"))},
			fixtureRow{"a deadline decision with a time", decide("deadline", "controller")},
			fixtureRow{"a deadline decision, clean", dropKeys(decide("deadline", "controller"), func(k string) bool { return k == audit.KeyReviewDecidedAt })},
			fixtureRow{"an unattested decision with a time", decide("person_unattested", "controller")},
			fixtureRow{"an unattested decision without a time", dropKeys(decide("person_unattested", "controller"), func(k string) bool { return k == audit.KeyReviewDecidedAt })},
			fixtureRow{"a decision without a subject kind", dropKeys(decide("person", "human"), func(k string) bool { return k == audit.KeyReviewSubjectKind })},
			fixtureRow{"a decision without a subject name", dropKeys(decide("person", "human"), func(k string) bool { return k == audit.KeyReviewSubjectName })},
			fixtureRow{"a decision without a person for a user", dropKeys(decide("person", "human"), func(k string) bool { return k == audit.KeyAffectedUser })},
			fixtureRow{"a decision for a user, another person", setKey(decide("person", "human"), s(audit.KeyAffectedUser, "example-other"))},
			fixtureRow{"a decision for a group, with a person", setKey(decide("person", "human"), s(audit.KeyReviewSubjectKind, "Group"))},
			fixtureRow{"a decision for a group, no person, with a namespace", dropKeys(setKey(decide("person", "human"), s(audit.KeyReviewSubjectKind, "Group")), func(k string) bool { return k == audit.KeyAffectedUser })},
			fixtureRow{"a decision for a group, clean", dropKeys(setKey(decide("person", "human"), s(audit.KeyReviewSubjectKind, "Group")), func(k string) bool { return k == audit.KeyAffectedUser || k == audit.KeyReviewSubjectNamespace })},
			fixtureRow{"a decision for a service account", dropKeys(setKey(decide("person", "human"), s(audit.KeyReviewSubjectKind, "ServiceAccount")), func(k string) bool { return k == audit.KeyAffectedUser })},
			fixtureRow{"a decision for a service account, no namespace", dropKeys(setKey(decide("person", "human"), s(audit.KeyReviewSubjectKind, "ServiceAccount")), func(k string) bool { return k == audit.KeyAffectedUser || k == audit.KeyReviewSubjectNamespace })},
			fixtureRow{"a decision for a service account, with a person", setKey(decide("person", "human"), s(audit.KeyReviewSubjectKind, "ServiceAccount"))},
			fixtureRow{"a decision for a kind of another sort", setKey(decide("person", "human"), s(audit.KeyReviewSubjectKind, "Robot"))},
			fixtureRow{"an access mark set", setKey(rich, s(audit.KeyAction, audit.ActionAccessMarkSet))},
			fixtureRow{"an access mark removed", setKey(rich, s(audit.KeyAction, audit.ActionAccessMarkRemove))},
			fixtureRow{"an access mark set, no person", dropKeys(setKey(rich, s(audit.KeyAction, audit.ActionAccessMarkSet)), func(k string) bool { return k == audit.KeyAffectedUser })},
			fixtureRow{"an access mark removed, no person", dropKeys(setKey(rich, s(audit.KeyAction, audit.ActionAccessMarkRemove)), func(k string) bool { return k == audit.KeyAffectedUser })},
			fixtureRow{"a write on another action, no person", dropKeys(rich, func(k string) bool { return k == audit.KeyAffectedUser })})
	}
	if w == audit.WriterController {
		// v0.23.0: the CRM provider is allowed on the CRM actions only. The rich
		// row is a membership change, so the key is dropped from it above.
		crm := setKey(rich, s(audit.KeyAction, audit.ActionCRMRequestCopy), s(audit.KeyCRMProvider, "hubspot"))
		crm = dropKeys(crm, func(k string) bool { return k == audit.KeyMembershipGroup })
		rows = append(rows,
			fixtureRow{"a CRM action with its provider", crm},
			fixtureRow{"a CRM action, no provider", dropKeys(crm, func(k string) bool { return k == audit.KeyCRMProvider })},
			fixtureRow{"a provider on another action", setKey(rich, s(audit.KeyCRMProvider, "hubspot"))},
		)
		// v0.28.0: error.type goes with a failure or an unknown outcome only, from the list.
		failed := dropKeys(setKey(rich, s(audit.KeyOutcome, audit.OutcomeFailure)), func(k string) bool { return k == audit.KeyDenialReason })
		rows = append(rows,
			fixtureRow{"a failure, no error.type", failed},
			fixtureRow{"a failure with error.type", setKey(failed, s(audit.KeyErrorType, audit.ErrorTypeNoAnswer))},
			fixtureRow{"an unknown outcome with error.type", setKey(failed, s(audit.KeyOutcome, audit.OutcomeUnknown), s(audit.KeyErrorType, audit.ErrorTypeOther))},
			fixtureRow{"a failure, error.type off the list", setKey(failed, s(audit.KeyErrorType, "timeout"))},
			fixtureRow{"a denial with error.type", setKey(rich, s(audit.KeyErrorType, audit.ErrorTypeTransport))},
			fixtureRow{"a success with error.type", setKey(failed, s(audit.KeyOutcome, audit.OutcomeSuccess), s(audit.KeyErrorType, audit.ErrorTypeTransport))},
		)
	}
	if w == audit.WriterController {
		// v0.32.0: the five steps of a grant, each required key present and
		// missing, each rule broken once.
		uid := "00000000-0000-4000-8000-0000000000c1"
		step := func(action string) []attribute.KeyValue {
			row := dropKeys(rich, func(k string) bool {
				return k == audit.KeyMembershipGroup || k == audit.KeyCRMProvider || k == audit.KeyDenialReason || k == audit.KeyRESTActionName || k == audit.KeyRESTActionNamespace || k == audit.KeyActedByProgram
			})
			return setKey(row, s(audit.KeyAction, action), s(audit.KeyOutcome, audit.OutcomeSuccess), s(audit.KeyVerb, "update"), s(audit.KeyRecordPhase, audit.RecordPhaseResult),
				s(audit.KeyObjectAPIGroup, audit.GrantAPIGroup), s(audit.KeyObjectResource, audit.GrantResource), s(audit.KeyObjectUID, uid),
				s(audit.KeyRequestID, audit.GrantRequestID(uid)), s(audit.KeyTimeSource, audit.TimeSourceStored), s(audit.KeyActorClass, "controller"))
		}
		without := func(attrs []attribute.KeyValue, keys ...string) []attribute.KeyValue {
			return dropKeys(attrs, func(k string) bool { return slices.Contains(keys, k) })
		}
		for _, a := range audit.GrantActions() {
			rows = append(rows, fixtureRow{"a grant step " + a, step(a)})
		}
		approve := step(audit.ActionGrantApprove)
		for _, k := range []string{audit.KeyObjectAPIGroup, audit.KeyObjectResource, audit.KeyObjectName, audit.KeyObjectUID, audit.KeyRequestID, audit.KeyRecordPhase,
			audit.KeyActedByName, audit.KeyActedBySource, audit.KeyGrantNotBefore, audit.KeyGrantExpiresAt, audit.KeyTimeSource, audit.KeyGrantScopeName, audit.KeyAffectedUser} {
			rows = append(rows, fixtureRow{"an approval without " + k, without(approve, k)})
		}
		rows = append(rows,
			fixtureRow{"an approval, another group", setKey(approve, s(audit.KeyObjectAPIGroup, "apps"))},
			fixtureRow{"an approval, another resource", setKey(approve, s(audit.KeyObjectResource, "secrets"))},
			fixtureRow{"an approval, another request id", setKey(approve, s(audit.KeyRequestID, "wrong"))},
			fixtureRow{"an approval, phase intent", setKey(approve, s(audit.KeyRecordPhase, audit.RecordPhaseIntent))},
			fixtureRow{"an approval, observed, no times", without(setKey(approve, s(audit.KeyTimeSource, audit.TimeSourceObserved)), audit.KeyGrantNotBefore, audit.KeyGrantExpiresAt)},
			fixtureRow{"an approval, unknown time", setKey(approve, s(audit.KeyTimeSource, audit.TimeSourceUnknown))},
			fixtureRow{"an approval, only a start", without(approve, audit.KeyGrantExpiresAt)},
			fixtureRow{"an approval, only an end", without(approve, audit.KeyGrantNotBefore)},
			fixtureRow{"an approval, no source for the name", without(approve, audit.KeyActedBySource)},
			fixtureRow{"an approval, a source without the name", without(approve, audit.KeyActedByName)},
			fixtureRow{"an approval, a target without a scope", without(approve, audit.KeyGrantScope)},
			fixtureRow{"an approval, a scope without a target", without(approve, audit.KeyGrantTargetNamespace)},
		)
		request := step(audit.ActionGrantRequest)
		expire := step(audit.ActionGrantExpire)
		revoke := step(audit.ActionGrantRevoke)
		rows = append(rows,
			fixtureRow{"a request with times", request},
			fixtureRow{"a request without times", without(request, audit.KeyGrantNotBefore, audit.KeyGrantExpiresAt)},
			fixtureRow{"an expiry with a person", expire},
			fixtureRow{"an expiry without a person", without(expire, audit.KeyActedByName, audit.KeyActedBySource)},
			// v0.35.0: the mark acted_by_name excuses the name of the three steps a person did, and nothing else
			fixtureRow{"a request without a person, marked", setKey(without(request, audit.KeyActedByName, audit.KeyActedBySource), s(audit.KeyIncomplete, "acted_by_name"))},
			fixtureRow{"an approval without a person, marked", setKey(without(approve, audit.KeyActedByName, audit.KeyActedBySource), s(audit.KeyIncomplete, "acted_by_name"))},
			fixtureRow{"an approval with a person, marked", setKey(approve, s(audit.KeyIncomplete, "acted_by_name"))},
			fixtureRow{"an approval without a person or the affected user, marked", setKey(without(approve, audit.KeyActedByName, audit.KeyActedBySource, audit.KeyAffectedUser), s(audit.KeyIncomplete, "acted_by_name"))},
			fixtureRow{"an approval without a person, marked for something else", setKey(without(approve, audit.KeyActedByName, audit.KeyActedBySource), s(audit.KeyIncomplete, "membership_origin"))},
			fixtureRow{"an expiry, marked", setKey(without(expire, audit.KeyActedByName, audit.KeyActedBySource), s(audit.KeyIncomplete, "acted_by_name"))},
			// v0.35.0: the keys of a recorded consent, all three or none, on both of its actions and on another one
			fixtureRow{"a consent record", setKey(rich, s(audit.KeyAction, audit.ActionConsentRecord), s(audit.KeyOutcome, audit.OutcomeSuccess), s(audit.KeyVerb, "create"))},
			fixtureRow{"a consent record without its keys", dropKeys(setKey(rich, s(audit.KeyAction, audit.ActionConsentRecord), s(audit.KeyOutcome, audit.OutcomeSuccess), s(audit.KeyVerb, "create")), func(k string) bool {
				return k == audit.KeyConsentKind || k == audit.KeyConsentTextVersion || k == audit.KeyConsentGivenAt
			})},
			fixtureRow{"a consent record without the kind", without(setKey(rich, s(audit.KeyAction, audit.ActionConsentRecord), s(audit.KeyOutcome, audit.OutcomeSuccess), s(audit.KeyVerb, "create")), audit.KeyConsentKind)},
			fixtureRow{"a consent record without the text version", without(setKey(rich, s(audit.KeyAction, audit.ActionConsentRecord), s(audit.KeyOutcome, audit.OutcomeSuccess), s(audit.KeyVerb, "create")), audit.KeyConsentTextVersion)},
			fixtureRow{"a consent record without the time", without(setKey(rich, s(audit.KeyAction, audit.ActionConsentRecord), s(audit.KeyOutcome, audit.OutcomeSuccess), s(audit.KeyVerb, "create")), audit.KeyConsentGivenAt)},
			fixtureRow{"a consent record with a kind out of the list", setKey(rich, s(audit.KeyAction, audit.ActionConsentRecord), s(audit.KeyOutcome, audit.OutcomeSuccess), s(audit.KeyVerb, "create"), s(audit.KeyConsentKind, "marketing"))},
			fixtureRow{"a consent record marked incomplete without its keys", setKey(without(setKey(rich, s(audit.KeyAction, audit.ActionConsentRecord), s(audit.KeyOutcome, audit.OutcomeSuccess), s(audit.KeyVerb, "create")), audit.KeyConsentKind, audit.KeyConsentTextVersion, audit.KeyConsentGivenAt), s(audit.KeyIncomplete, "value_left_out"))},
			fixtureRow{"a withdrawal with its keys", setKey(rich, s(audit.KeyAction, audit.ActionConsentWithdraw), s(audit.KeyOutcome, audit.OutcomeSuccess), s(audit.KeyVerb, "delete"))},
			fixtureRow{"a withdrawal without its keys", without(setKey(rich, s(audit.KeyAction, audit.ActionConsentWithdraw), s(audit.KeyOutcome, audit.OutcomeSuccess), s(audit.KeyVerb, "delete")), audit.KeyConsentKind, audit.KeyConsentTextVersion, audit.KeyConsentGivenAt)},
			fixtureRow{"a withdrawal with the kind only", without(setKey(rich, s(audit.KeyAction, audit.ActionConsentWithdraw), s(audit.KeyOutcome, audit.OutcomeSuccess), s(audit.KeyVerb, "delete")), audit.KeyConsentTextVersion, audit.KeyConsentGivenAt)},
			fixtureRow{"another write with the three keys", setKey(rich, s(audit.KeyAction, "crm.newsletter_subscribe"))},
			fixtureRow{"another write with the kind only", without(rich, audit.KeyConsentTextVersion, audit.KeyConsentGivenAt)},
			fixtureRow{"another write with two keys", without(rich, audit.KeyConsentGivenAt)},
			fixtureRow{"another write with none", without(rich, audit.KeyConsentKind, audit.KeyConsentTextVersion, audit.KeyConsentGivenAt)},
			// v0.35.0: a revoke has exactly one of a name, the mark and the key that says the program itself ended the grant
			fixtureRow{"a revoke with a person", revoke},
			fixtureRow{"a revoke without a person, marked", setKey(without(revoke, audit.KeyActedByName, audit.KeyActedBySource), s(audit.KeyIncomplete, "acted_by_name"))},
			fixtureRow{"a revoke without a person, not marked", without(revoke, audit.KeyActedByName, audit.KeyActedBySource)},
			fixtureRow{"a revoke with a person, marked", setKey(revoke, s(audit.KeyIncomplete, "acted_by_name"))},
			fixtureRow{"a revoke without a person, marked for something else", setKey(without(revoke, audit.KeyActedByName, audit.KeyActedBySource), s(audit.KeyIncomplete, "membership_origin"))},
			fixtureRow{"a revoke by the program", setKey(without(revoke, audit.KeyActedByName, audit.KeyActedBySource), attribute.Bool(audit.KeyActedByProgram, true))},
			fixtureRow{"a revoke by the program, false", setKey(without(revoke, audit.KeyActedByName, audit.KeyActedBySource), attribute.Bool(audit.KeyActedByProgram, false))},
			fixtureRow{"a revoke by the program, with a person", setKey(revoke, attribute.Bool(audit.KeyActedByProgram, true))},
			fixtureRow{"a revoke by the program, marked", setKey(without(revoke, audit.KeyActedByName, audit.KeyActedBySource), attribute.Bool(audit.KeyActedByProgram, true), s(audit.KeyIncomplete, "acted_by_name"))},
			fixtureRow{"a revoke by the program, marked for something else", setKey(without(revoke, audit.KeyActedByName, audit.KeyActedBySource), attribute.Bool(audit.KeyActedByProgram, true), s(audit.KeyIncomplete, "membership_origin"))},
			fixtureRow{"an approval by the program", setKey(without(approve, audit.KeyActedByName, audit.KeyActedBySource), attribute.Bool(audit.KeyActedByProgram, true))},
			fixtureRow{"an expiry by the program", setKey(without(expire, audit.KeyActedByName, audit.KeyActedBySource), attribute.Bool(audit.KeyActedByProgram, true))},
			fixtureRow{"a request, no time source", without(request, audit.KeyTimeSource)},
			fixtureRow{"a time source off a grant step", setKey(rich, s(audit.KeyTimeSource, audit.TimeSourceStored))},
		)
	}
	if w == audit.WriterIdentityProvider {
		// v0.32.0: the link to authn's record: the hash on an action that may name a
		// session and on one that may not, the hash of no input, and a placeholder.
		rows = append(rows,
			fixtureRow{"a sign-in with the link", setKey(rich, s(audit.KeyAction, audit.ActionIDPSignin))},
			fixtureRow{"an admin action with the link", setKey(rich, s(audit.KeyAction, audit.ActionIDPAdminCreate))},
			fixtureRow{"the hash of no input", setKey(rich, s(audit.KeyIdentityProviderSessionSHA256, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"))},
		)
		// v0.27.0: the actor's id is required on a success and absent on a reset
		// request; the class and the application follow the id; an admin action
		// names its resource; a profile change names its fields; a credential change
		// names the type. Each, present and absent, so every column counts both ways.
		drop := func(attrs []attribute.KeyValue, ks ...string) []attribute.KeyValue {
			return dropKeys(attrs, func(k string) bool { return slices.Contains(ks, k) })
		}
		onAction := func(a string) []attribute.KeyValue { return setKey(rich, s(audit.KeyAction, a)) }
		reset := onAction(audit.ActionIDPResetRequested)
		noActor := drop(reset, audit.KeyUserID, audit.KeyUserName, audit.KeyActorClass, audit.KeyIdentityProviderClientID)
		admin := drop(onAction(audit.ActionIDPAdminCreate), audit.KeyAffectedUserUID, audit.KeyCredentialType)
		profile := onAction(audit.ActionIDPProfileChanged)
		rows = append(rows,
			fixtureRow{"a success with the actor's id", rich},
			fixtureRow{"a success without the actor's id", drop(rich, audit.KeyUserID)},
			fixtureRow{"a denial without the actor's id", drop(setKey(rich, s(audit.KeyOutcome, audit.OutcomeDenied)), audit.KeyUserID, audit.KeyUserName, audit.KeyActorClass, audit.KeyAffectedUserUID, audit.KeyCredentialType)},
			fixtureRow{"a reset request with no actor", noActor},
			fixtureRow{"a reset request with the actor's id", setKey(noActor, attribute.KeyValue{Key: attribute.Key(audit.KeyUserID), Value: fixtureValue[audit.KeyUserID]})},
			fixtureRow{"a reset request with a name", setKey(noActor, s(audit.KeyUserName, "example-user"))},
			fixtureRow{"a reset request with a class", setKey(noActor, s(audit.KeyActorClass, "human"))},
			fixtureRow{"an actor with no class and no application", drop(rich, audit.KeyActorClass, audit.KeyIdentityProviderClientID)},
			fixtureRow{"an actor with no class, an application", drop(rich, audit.KeyActorClass)},
			fixtureRow{"a credential change without its type", drop(rich, audit.KeyCredentialType)},
			fixtureRow{"a credential change without the account", drop(rich, audit.KeyAffectedUserUID)},
			fixtureRow{"an admin action with its resource", admin},
			fixtureRow{"an admin action without the type", drop(admin, audit.KeyIdentityProviderResourceType)},
			fixtureRow{"an admin action without the path", drop(admin, audit.KeyIdentityProviderResourcePath)},
			fixtureRow{"a profile change with its fields", profile},
			fixtureRow{"a profile change without its fields", drop(profile, audit.KeyChangedFields)},
			fixtureRow{"a provider linked, naming it", onAction(audit.ActionIDPProviderLinked)},
			fixtureRow{"a provider linked, not naming it", drop(onAction(audit.ActionIDPProviderLinked), audit.KeyIdentityProviderBroker)},
			fixtureRow{"a provider unlinked, not naming it", drop(onAction(audit.ActionIDPProviderUnlinked), audit.KeyIdentityProviderBroker)},
			fixtureRow{"an account created, no outside provider", drop(onAction(audit.ActionIDPAccountCreated), audit.KeyIdentityProviderBroker)},
			fixtureRow{"a profile change, no fields, a failure", drop(setKey(profile, s(audit.KeyOutcome, audit.OutcomeFailure)), audit.KeyChangedFields, audit.KeyAffectedUserUID)},
		)
		rows = append(rows, v39FixtureRows(rich)...)
	}
	if w == audit.WriterController {
		rows = append(rows, v39DecisionRows(rich)...)
	}
	if w == audit.WriterAction {
		// v0.25.0: the group actions. The rich row takes the first action that
		// declares a phase (group.create); these rows make the person's id and
		// the member count each required and absent, and absent where a refusal
		// before the group is known excuses them.
		leave := setKey(rich, s(audit.KeyAction, audit.ActionMembershipLeave), s(audit.KeyRecordPhase, audit.RecordPhaseResult))
		del := setKey(rich, s(audit.KeyAction, audit.ActionGroupDelete), s(audit.KeyRecordPhase, audit.RecordPhaseResult))
		drop := func(attrs []attribute.KeyValue, k string) []attribute.KeyValue {
			return dropKeys(attrs, func(n string) bool { return n == k })
		}
		denied := func(attrs []attribute.KeyValue, r string) []attribute.KeyValue {
			return setKey(attrs, s(audit.KeyOutcome, audit.OutcomeDenied), s(audit.KeyDenialReason, r))
		}
		rows = append(rows,
			fixtureRow{"a leave with its person's id", leave},
			fixtureRow{"a leave without the person's id", drop(leave, audit.KeyAffectedUserUID)},
			fixtureRow{"a refused leave without the id", drop(denied(leave, audit.DenialReasonNotAdministrator), audit.KeyAffectedUserUID)},
			fixtureRow{"a leave refused as protected without the id", drop(denied(leave, audit.DenialReasonGroupProtected), audit.KeyAffectedUserUID)},
			fixtureRow{"a leave refused as in use without the id", drop(denied(leave, audit.DenialReasonGroupInUse), audit.KeyAffectedUserUID)},
			fixtureRow{"a group.delete with its count", del},
			fixtureRow{"a group.delete without the count", drop(del, audit.KeyGroupMemberCount)},
			fixtureRow{"a successful group.delete without the count", drop(dropKeys(setKey(del, s(audit.KeyOutcome, audit.OutcomeSuccess)), func(k string) bool { return k == audit.KeyDenialReason }), audit.KeyGroupMemberCount)},
			fixtureRow{"a refused group.delete without the count", drop(denied(del, audit.DenialReasonHumanRequired), audit.KeyGroupMemberCount)},
			fixtureRow{"a refused group.delete naming the group, without the count", drop(denied(del, audit.DenialReasonGroupInUse), audit.KeyGroupMemberCount)},
			fixtureRow{"a group.delete too large, with the count", denied(del, audit.DenialReasonGroupTooLarge)},
		)
		rows = append(rows, v37FixtureRows(rich)...)
	}
	if w == audit.WriterRequest {
		rows = append(rows, v38FixtureRows(rich)...)
	}
	if w == audit.WriterRequest {
		// The two exchanges: the audience and the approver are required on a success.
		ok := setKey(rich, s(audit.KeyAction, audit.ActionGrantExchange), s(audit.KeyOutcome, audit.OutcomeSuccess))
		tok := setKey(rich, s(audit.KeyAction, audit.ActionTokenExchange), s(audit.KeyOutcome, audit.OutcomeSuccess))
		rows = append(rows,
			fixtureRow{"grant exchange success with its approver", ok},
			fixtureRow{"grant exchange success, no approver", dropKeys(ok, func(k string) bool { return k == audit.KeyApproverUserName })},
			fixtureRow{"grant exchange success, approver marked", setKey(dropKeys(ok, func(k string) bool { return k == audit.KeyApproverUserName }), s(audit.KeyIncomplete, audit.MarkerApprover))},
			fixtureRow{"token exchange success with its audience", tok},
			fixtureRow{"token exchange success, no audience", dropKeys(tok, func(k string) bool { return k == audit.KeyTokenAudience })},
			fixtureRow{"another action's success, no audience", dropKeys(rich, func(k string) bool { return k == audit.KeyTokenAudience })},
		)

		// v0.26.0: one attempt (none of the three repeated keys) carries the keys
		// of its request, each required and absent, and absent and marked; the
		// rich row is a summary of repeated attempts, which carries none.
		one := dropKeys(rich, func(k string) bool { return strings.HasPrefix(k, "krateo.audit.repeated.") })
		rows = append(rows, fixtureRow{"one attempt", one})
		for _, k := range []string{audit.KeyHTTPMethod, audit.KeyRequestURI, audit.KeySourceIPs, audit.KeySessionID} {
			gone := dropKeys(one, func(x string) bool { return x == k })
			rows = append(rows, fixtureRow{"one attempt without " + k, gone})
			if spec, _ := audit.LookupKey(k); spec.Writers[w].Markable && spec.Marker != "" {
				rows = append(rows, fixtureRow{"one attempt without " + k + ", marked", setKey(gone, s(audit.KeyIncomplete, spec.Marker))})
			}
		}
		rows = append(rows,
			fixtureRow{"one attempt of an unknown caller", setKey(one, s(audit.KeyDenialReason, audit.DenialReasonUnknownAccount))},
			fixtureRow{"a refusal that names the account", setKey(one, s(audit.KeyDenialReason, audit.DenialReasonBadCredentials))},
			fixtureRow{"a policy refusal with its code", setKey(one, s(audit.KeyDenialReason, audit.DenialReasonPolicyRefused))},
			fixtureRow{"a policy refusal without its code", dropKeys(setKey(one, s(audit.KeyDenialReason, audit.DenialReasonPolicyRefused)), func(k string) bool { return k == audit.KeyPolicyCode })},
			fixtureRow{"a sign-in reason on a sign-in", setKey(one, s(audit.KeyDenialReason, audit.DenialReasonAccountDisabled), s(audit.KeyAction, audit.ActionAuthnLoginBasic))},
		)
		for _, k := range []string{audit.KeyRepeatedCount, audit.KeyRepeatedFirstTime, audit.KeyRepeatedLastTime} {
			rows = append(rows,
				fixtureRow{"a summary without " + k, dropKeys(rich, func(x string) bool { return x == k })},
				fixtureRow{"only " + k, append(slices.Clone(one), attribute.KeyValue{Key: attribute.Key(k), Value: fixtureValue[k]})})
		}
		rows = append(rows, fixtureRow{"a summary that is not denied", setKey(rich, s(audit.KeyOutcome, audit.OutcomeSuccess))})
		// A key a summary may not carry, and that one attempt needs when its
		// condition holds, absent: the unmet_ column counts it only on one attempt.
		for _, d := range audit.Keys() {
			if r := d.Writers[w]; r.Check != "" && r.NotWhen == audit.CondRepeated && slices.ContainsFunc(one, func(kv attribute.KeyValue) bool { return string(kv.Key) == d.Name }) {
				rows = append(rows, fixtureRow{"one attempt without " + d.Name, dropKeys(one, func(x string) bool { return x == d.Name })})
			}
		}
	}
	if w == audit.WriterRequest || w == audit.WriterController {
		// v0.33.0: a write to a role binding or a role. Each key of the right missing from a write that shows the
		// signal is counted (unless marked); a record with no sign of v0.33.0 is never counted.
		gate := func(attrs []attribute.KeyValue, resource, verb string) []attribute.KeyValue {
			return setKey(attrs, attribute.String(audit.KeyObjectAPIGroup, "rbac.authorization.k8s.io"), attribute.String(audit.KeyObjectResource, resource),
				attribute.String(audit.KeyVerb, verb), attribute.String(audit.KeyOutcome, audit.OutcomeSuccess), attribute.Int(audit.KeyHTTPStatusCode, 200),
				attribute.String(audit.KeyAccessBasis, "result"))
		}
		noAccess := func(attrs []attribute.KeyValue) []attribute.KeyValue {
			return dropKeys(attrs, func(k string) bool {
				return strings.HasPrefix(k, "krateo.audit.access.") || k == audit.KeyApprovalState || k == audit.KeyAuthenticationTime || k == audit.KeyAuthenticationStepUp || k == audit.KeyClaimedAddresses
			})
		}
		binding := gate(rich, "rolebindings", "update")
		roleW := gate(rich, "roles", "update")
		rows = append(rows, fixtureRow{"a binding write, complete", binding}, fixtureRow{"a role write, complete", roleW})
		for _, k := range []string{audit.KeyAccessRoleKind, audit.KeyAccessRecipients, audit.KeyAccessRecipientsBefore, audit.KeyAccessBasis} {
			rows = append(rows, fixtureRow{"a binding write without " + k, dropKeys(binding, func(x string) bool { return x == k })})
		}
		for _, k := range []string{audit.KeyAccessRulesAdded, audit.KeyAccessRulesRemoved} {
			rows = append(rows, fixtureRow{"a role write without " + k, dropKeys(roleW, func(x string) bool { return x == k })})
		}
		// the only keys left are old ones: the record shows nothing of v0.33.0 and is not judged by it
		rows = append(rows,
			fixtureRow{"an old binding write", noAccess(binding)},
			fixtureRow{"an old role write", noAccess(roleW)},
			fixtureRow{"a binding write with only the marker", setKey(noAccess(binding), attribute.String(audit.KeyIncomplete, "access_role,access_recipients"))},
			fixtureRow{"a binding write with a role kind and no basis", setKey(noAccess(binding), attribute.String(audit.KeyAccessRoleKind, "Role"), attribute.StringSlice(audit.KeyAccessRecipients, []string{"Group/a"}), attribute.Int(audit.KeyAccessRecipientsCount, 1))},
			fixtureRow{"a binding created by an update", setKey(binding, attribute.Int(audit.KeyHTTPStatusCode, 201))})
	}
	if w == audit.WriterController {
		// a membership with and without its origin, and the baseline.
		noOrigin := func(attrs []attribute.KeyValue) []attribute.KeyValue {
			return dropKeys(attrs, func(k string) bool { return strings.HasPrefix(k, "krateo.audit.membership.origin") })
		}
		oldOnly := func(attrs []attribute.KeyValue) []attribute.KeyValue {
			return dropKeys(attrs, func(k string) bool {
				return strings.HasPrefix(k, "krateo.audit.access.") || k == audit.KeyApprovalState || k == audit.KeyAuthenticationTime || k == audit.KeyAuthenticationStepUp ||
					strings.HasPrefix(k, "krateo.audit.membership.origin") || k == audit.KeyBaselineGroups || k == audit.KeyHelmHook || k == audit.KeyIncomplete
			})
		}
		// v0.35.0: the id of the person on user.delete, optional, and on an action that may not have it.
		userDelete := setKey(rich, attribute.String(audit.KeyAction, audit.ActionUserDelete), attribute.String(audit.KeyOutcome, audit.OutcomeSuccess))
		rows = append(rows,
			fixtureRow{"a user.delete with the person's id", userDelete},
			fixtureRow{"a user.delete without the person's id", dropKeys(userDelete, func(k string) bool { return k == audit.KeyAffectedUserUID })},
			fixtureRow{"a user.delete without the account's realm", dropKeys(userDelete, func(k string) bool { return k == audit.KeyIdentityProviderRealm })},
			fixtureRow{"an accessrequest.expire with the person's id", setKey(userDelete, attribute.String(audit.KeyAction, audit.ActionAccessRequestExpire))})
		join := setKey(rich, attribute.String(audit.KeyAction, audit.ActionMembershipJoin), attribute.String(audit.KeyOutcome, audit.OutcomeSuccess))
		rows = append(rows,
			fixtureRow{"a join with a signal and no origin", setKey(noOrigin(oldOnly(join)), attribute.String(audit.KeyIncomplete, "acted_by_name"))},
			fixtureRow{"an old join", oldOnly(join)},
			fixtureRow{"a join, an invitation without its uid", dropKeys(setKey(join, attribute.String(audit.KeyMembershipOrigin, "invitation")), func(k string) bool { return k == audit.KeyMembershipOriginRefUID })},
			fixtureRow{"a join, an invitation without its api group", dropKeys(setKey(join, attribute.String(audit.KeyMembershipOrigin, "invitation")), func(k string) bool { return k == audit.KeyMembershipOriginRefAPIGroup })},
			fixtureRow{"a join, an invitation without its resource", dropKeys(setKey(join, attribute.String(audit.KeyMembershipOrigin, "invitation")), func(k string) bool { return k == audit.KeyMembershipOriginRefResource })},
			fixtureRow{"a join, an invitation, complete", setKey(join, attribute.String(audit.KeyMembershipOrigin, "invitation"))},
			fixtureRow{"a join, an access request with a name", setKey(join, attribute.String(audit.KeyMembershipOrigin, "access_request"))})
		base := dropKeys(setKey(join, attribute.String(audit.KeyAction, audit.ActionMembershipBaseline)), func(k string) bool { return strings.HasPrefix(k, "krateo.audit.membership.origin") })
		rows = append(rows,
			fixtureRow{"a baseline closing record without its count", dropKeys(base, func(k string) bool {
				return k == audit.KeyMembershipGroup || k == audit.KeyBaselineGroups || k == audit.KeyGroupMemberCount
			})},
			fixtureRow{"a baseline closing record", setKey(dropKeys(base, func(k string) bool { return k == audit.KeyMembershipGroup || k == audit.KeyGroupMemberCount }), attribute.Int(audit.KeyBaselineGroups, 2))},
			fixtureRow{"a baseline group record without its count", dropKeys(base, func(k string) bool { return k == audit.KeyGroupMemberCount || k == audit.KeyBaselineGroups })},
			fixtureRow{"a baseline group record", dropKeys(base, func(k string) bool { return k == audit.KeyBaselineGroups })})
	}
	if w == audit.WriterRequest {
		acct := setKey(rich, attribute.String(audit.KeyObjectAPIGroup, "basic.authn.krateo.io"), attribute.String(audit.KeyObjectResource, "users"), attribute.String(audit.KeyVerb, "update"))
		inv := setKey(rich, attribute.String(audit.KeyObjectAPIGroup, "identity.krateo.io"), attribute.String(audit.KeyObjectResource, "accountinvitations"), attribute.String(audit.KeyVerb, "create"))
		rows = append(rows,
			fixtureRow{"an account write, complete", acct},
			fixtureRow{"an account write without groups", dropKeys(acct, func(k string) bool { return k == audit.KeyAccountGroups })},
			fixtureRow{"an invitation, complete", inv},
			fixtureRow{"an invitation without groups", dropKeys(inv, func(k string) bool { return k == audit.KeyInvitationGroups })})
		// v0.40.0: the groups an account had before an accepted change are there or marked, on a record that shows v0.40.0.
		changed := dropKeys(setKey(acct, attribute.String(audit.KeyOutcome, audit.OutcomeSuccess), attribute.Int(audit.KeyHTTPStatusCode, 200), attribute.String(audit.KeyAccessBasis, "result")),
			func(k string) bool { return k == audit.KeyObjectSubresource || k == audit.KeyIncomplete })
		noBefore := dropKeys(changed, func(k string) bool {
			return k == audit.KeyAccountGroupsBefore || k == audit.KeyAccountGroupsBeforeCount
		})
		rows = append(rows,
			fixtureRow{"an account changed, the groups before known", changed},
			fixtureRow{"an account changed, the groups before neither known nor marked", noBefore},
			fixtureRow{"an account changed, no basis, the groups before neither known nor marked", dropKeys(noBefore, func(k string) bool { return k == audit.KeyAccessBasis })},
			fixtureRow{"an account changed, the groups before marked", setKey(noBefore, attribute.String(audit.KeyIncomplete, "account_groups_before"))},
			fixtureRow{"an account changed, a record of before v0.40.0", dropKeys(noBefore, func(k string) bool { return k == audit.KeyClaimedAddresses })},
			fixtureRow{"an account created by an update", setKey(noBefore, attribute.Int(audit.KeyHTTPStatusCode, 201))})
	}

	return rows
}

// pamRows are the rows of pam's rules that no one-key variation of the rich row
// reaches (v0.19.0): a path that agrees or contradicts the object and the
// subresource, a status that contradicts the outcome, a verb its method
// cannot mean, a port-forward stream, a null digest, a denied close, a
// refused delegation.
func pamRows(rich []attribute.KeyValue) []fixtureRow {
	str := func(k string) string {
		for _, kv := range rich {
			if string(kv.Key) == k {
				return kv.Value.AsString()
			}
		}
		return ""
	}
	s := attribute.String
	ns, res, name := str(audit.KeyNamespace), str(audit.KeyObjectResource), str(audit.KeyObjectName)
	path := "/api/v1/namespaces/" + ns + "/" + res + "/" + name + "/exec"
	agree := setKey(rich, s(audit.KeyURLPath, path))
	forward := setKey(agree, s(audit.KeyObjectSubresource, "portforward"), s(audit.KeyURLPath, strings.TrimSuffix(path, "exec")+"portforward"),
		s(audit.KeyContentObjectKey, "sessions/2026/12/17/00000000-0000-4000-8000-0000000000bb.pfwd"))
	forward = dropKeys(forward, func(k string) bool { return k == audit.KeyObjectContainer })
	rows := []fixtureRow{
		{"path agrees", agree},
		{"path of another namespace", setKey(agree, s(audit.KeyNamespace, "other-ns"))},
		{"path of another name", setKey(agree, s(audit.KeyObjectName, "other-name"))},
		{"path without the subresource", setKey(agree, s(audit.KeyURLPath, strings.TrimSuffix(path, "/exec")))},
		{"path of a log, subresource exec", setKey(agree, s(audit.KeyURLPath, strings.TrimSuffix(path, "exec")+"log"))},
		{"watch on an exec path", setKey(agree, s(audit.KeyVerb, "watch"), s(audit.KeyHTTPMethod, "GET"))},
		{"path of a namespace object", setKey(dropKeys(agree, func(k string) bool { return k == audit.KeyObjectName || k == audit.KeyObjectSubresource }),
			s(audit.KeyObjectResource, "namespaces"), s(audit.KeyURLPath, "/api/v1/namespaces/"+ns))},
		{"resource, no name, a subresource", dropKeys(agree, func(k string) bool { return k == audit.KeyObjectName })},
		{"resource, no name, no subresource", dropKeys(agree, func(k string) bool { return k == audit.KeyObjectName || k == audit.KeyObjectSubresource })},
		{"resource and name, no subresource", dropKeys(setKey(agree, s(audit.KeyURLPath, strings.TrimSuffix(path, "/exec"))), func(k string) bool { return k == audit.KeyObjectSubresource })},
		{"port-forward stream", forward},
		{"port-forward stream, no forward count", dropKeys(forward, func(k string) bool { return k == audit.KeyContentBytesForward })},
		{"success 404", setKey(rich, attribute.Int(audit.KeyHTTPStatusCode, 404))},
		{"failure 200", setKey(rich, s(audit.KeyOutcome, audit.OutcomeFailure), attribute.Int(audit.KeyHTTPStatusCode, 200))},
		{"failure 503", setKey(rich, s(audit.KeyOutcome, audit.OutcomeFailure), attribute.Int(audit.KeyHTTPStatusCode, 503))},
		{"success 101 on a request", setKey(rich, s(audit.KeyAction, audit.ActionPAMRequest), s(audit.KeyRecordPhase, audit.RecordPhaseRequest), attribute.Int(audit.KeyHTTPStatusCode, 101))},
		{"success 101 on a stream", setKey(rich, attribute.Int(audit.KeyHTTPStatusCode, 101))},
		{"get with POST", setKey(rich, s(audit.KeyVerb, "get"), s(audit.KeyHTTPMethod, "POST"))},
		{"create with POST", setKey(rich, s(audit.KeyVerb, "create"), s(audit.KeyHTTPMethod, "POST"))},
		{"delete with GET", setKey(rich, s(audit.KeyVerb, "delete"), s(audit.KeyHTTPMethod, "GET"))},
		{"a verb outside the set", setKey(rich, s(audit.KeyVerb, "exec"), s(audit.KeyHTTPMethod, "GET"))},
		{"deletecollection with DELETE", setKey(rich, s(audit.KeyVerb, "deletecollection"), s(audit.KeyHTTPMethod, "DELETE"))},
		{"null digest, bytes", setKey(rich, s(audit.KeyContentSHA256, strings.Repeat("0", 64)))},
		{"empty-input digest, bytes", setKey(rich, s(audit.KeyContentSHA256, audit.NullSHA256()[1]))},
		{"null digest, no bytes", setKey(rich, s(audit.KeyContentSHA256, strings.Repeat("0", 64)), attribute.Int64(audit.KeyContentBytesStdin, 0),
			attribute.Int64(audit.KeyContentBytesStdout, 0), attribute.Int64(audit.KeyContentBytesStderr, 0), attribute.Int64(audit.KeyContentBytesForward, 0))},
		{"denied close", setKey(dropKeys(rich, func(k string) bool { return k == audit.KeyHTTPStatusCode || k == audit.KeyTokenAudience }), s(audit.KeyOutcome, audit.OutcomeDenied))},
		{"delegation_refused, no chain", setKey(dropKeys(rich, func(k string) bool { return k == audit.KeyDelegation || k == audit.KeyOnBehalfOf }), s(audit.KeyOutcome, audit.OutcomeDenied), s(audit.KeyDenialReason, audit.DenialReasonDelegationRefused))},
		{"another denial, no chain", setKey(dropKeys(rich, func(k string) bool { return k == audit.KeyDelegation || k == audit.KeyOnBehalfOf }), s(audit.KeyOutcome, audit.OutcomeDenied), s(audit.KeyDenialReason, audit.DenialReasonGrantNotActive))},
		{"a refusal before the token named a grant, with a grant", setKey(dropKeys(rich, func(k string) bool { return k == audit.KeyDelegation || k == audit.KeyOnBehalfOf }), s(audit.KeyOutcome, audit.OutcomeDenied), s(audit.KeyDenialReason, audit.DenialReasonGrantClaimInvalid))},
		{"a refusal before the token named a grant, no grant", dropKeys(setKey(dropKeys(rich, func(k string) bool { return k == audit.KeyDelegation || k == audit.KeyOnBehalfOf }), s(audit.KeyOutcome, audit.OutcomeDenied), s(audit.KeyDenialReason, audit.DenialReasonAudienceMissing)), func(k string) bool { return k == audit.KeyPAMGrantID })},
		{"a stream of an unknown subresource", setKey(rich, s(audit.KeyObjectSubresource, "proxy"))},
		{"a log stream", setKey(rich, s(audit.KeyObjectSubresource, "log"))},
	}
	// v0.32.0: a recording kept whole or in pieces, and the replay with its check.
	drop := func(attrs []attribute.KeyValue, keys ...string) []attribute.KeyValue {
		return dropKeys(attrs, func(k string) bool { return slices.Contains(keys, k) })
	}
	whole := drop(rich, audit.KeyContentPieces, audit.KeyContentHeadSHA256, audit.KeyContentCaptureReason)
	partial := setKey(drop(rich, audit.KeyContentSHA256, audit.KeyContentCaptureReason), s(audit.KeyContentCapture, audit.ContentCapturePartial),
		s(audit.KeyContentObjectKey, "sessions/2026/12/17/00000000-0000-4000-8000-0000000000bb/"))
	replay := drop(setKey(rich, s(audit.KeyAction, audit.ActionPAMReplay), s(audit.KeyRecordPhase, audit.RecordPhaseRequest), s(audit.KeyVerb, "get"),
		s(audit.KeyHTTPMethod, "GET"), s(audit.KeyOutcome, audit.OutcomeSuccess), s(audit.KeyContentCheck, audit.ContentCheckOk)), audit.KeyContentCapture,
		audit.KeyContentSHA256, audit.KeyContentPieces, audit.KeyContentHeadSHA256, audit.KeyContentCaptureReason)
	failedReplay := drop(setKey(replay, s(audit.KeyOutcome, audit.OutcomeFailure), s(audit.KeyContentCheck, audit.ContentCheckMismatch)), audit.KeyContentObjectKey)
	rows = append(rows,
		fixtureRow{"a whole recording", whole},
		fixtureRow{"a whole recording, no hash", drop(whole, audit.KeyContentSHA256)},
		fixtureRow{"a recording in pieces", partial},
		fixtureRow{"a recording in pieces, no pieces", drop(partial, audit.KeyContentPieces)},
		fixtureRow{"a recording in pieces, no head hash", drop(partial, audit.KeyContentHeadSHA256)},
		fixtureRow{"a partial recording, no reason", partial},
		fixtureRow{"a failed capture, no reason", setKey(drop(whole, audit.KeyContentObjectKey, audit.KeyContentSHA256), s(audit.KeyContentCapture, audit.ContentCaptureFailed))},
		fixtureRow{"a reason on a complete capture", setKey(whole, s(audit.KeyContentCaptureReason, audit.ContentCaptureReasonProtocol))},
		fixtureRow{"a replay, ok", replay},
		fixtureRow{"a replay, no grant", drop(replay, audit.KeyPAMGrantID)},
		fixtureRow{"a replay that failed, no grant", drop(failedReplay, audit.KeyPAMGrantID)},
		fixtureRow{"a listing, no grant", drop(setKey(replay, s(audit.KeyAction, audit.ActionPAMReplayList), s(audit.KeyVerb, "list")), audit.KeyPAMGrantID, audit.KeyContentCheck, audit.KeyContentObjectKey, audit.KeyContentGivenHeadSHA256)},
		fixtureRow{"a listing, with a grant", drop(setKey(replay, s(audit.KeyAction, audit.ActionPAMReplayList), s(audit.KeyVerb, "list")), audit.KeyContentCheck, audit.KeyContentObjectKey, audit.KeyContentGivenHeadSHA256)},
		fixtureRow{"a stream close, no grant", drop(rich, audit.KeyPAMGrantID)},
		fixtureRow{"a request, no grant", drop(setKey(rich, s(audit.KeyAction, audit.ActionPAMRequest), s(audit.KeyRecordPhase, audit.RecordPhaseRequest)), audit.KeyPAMGrantID)},
		fixtureRow{"a replay, no check", drop(replay, audit.KeyContentCheck)},
		fixtureRow{"a replay, no person", drop(replay, audit.KeyAffectedUser)},
		fixtureRow{"a replay, ok, no given hash", drop(replay, audit.KeyContentGivenHeadSHA256)},
		fixtureRow{"a replay, unconfirmed, with a given hash", setKey(replay, s(audit.KeyContentCheck, audit.ContentCheckUnconfirmed))},
		fixtureRow{"a replay, unconfirmed", drop(setKey(replay, s(audit.KeyContentCheck, audit.ContentCheckUnconfirmed)), audit.KeyContentGivenHeadSHA256)},
		fixtureRow{"a replay, incomplete", drop(setKey(replay, s(audit.KeyContentCheck, audit.ContentCheckIncomplete)), audit.KeyContentGivenHeadSHA256)},
		fixtureRow{"a replay that failed, mismatch", failedReplay},
		fixtureRow{"a replay that failed, mismatch, no given hash", drop(failedReplay, audit.KeyContentGivenHeadSHA256)},
		fixtureRow{"a replay that failed, ok", setKey(failedReplay, s(audit.KeyContentCheck, audit.ContentCheckOk))},
		fixtureRow{"a replay that failed, broken, with a given hash", setKey(failedReplay, s(audit.KeyContentCheck, audit.ContentCheckBroken))},
		fixtureRow{"a replay, a null given hash", setKey(replay, s(audit.KeyContentGivenHeadSHA256, strings.Repeat("0", 64)))},
		fixtureRow{"a replay in pieces", setKey(replay, s(audit.KeyContentObjectKey, "sessions/2026/12/17/00000000-0000-4000-8000-0000000000bb/"), attribute.Int64(audit.KeyContentPieces, 18))},
		fixtureRow{"a replay in pieces, no pieces", setKey(replay, s(audit.KeyContentObjectKey, "sessions/2026/12/17/00000000-0000-4000-8000-0000000000bb/"))},
		fixtureRow{"a replay of one object, with pieces", setKey(replay, attribute.Int64(audit.KeyContentPieces, 18))},
		fixtureRow{"a failed replay with pieces", setKey(failedReplay, attribute.Int64(audit.KeyContentPieces, 18))},
		// v0.36.0: the capture stream_cut and the check too_large.
		fixtureRow{"a recording in pieces, stream_cut", setKey(partial, s(audit.KeyContentCapture, audit.ContentCaptureStreamCut))},
		fixtureRow{"a recording in pieces, stream_cut, no head hash", drop(setKey(partial, s(audit.KeyContentCapture, audit.ContentCaptureStreamCut)), audit.KeyContentHeadSHA256)},
		fixtureRow{"a recording in pieces, stream_cut, no key", drop(setKey(partial, s(audit.KeyContentCapture, audit.ContentCaptureStreamCut)), audit.KeyContentObjectKey)},
		fixtureRow{"a recording in pieces, stream_cut, no counts", drop(setKey(partial, s(audit.KeyContentCapture, audit.ContentCaptureStreamCut)), audit.KeyContentBytesStdin, audit.KeyContentBytesStdout, audit.KeyContentBytesStderr)},
		fixtureRow{"a recording in pieces, stream_cut, a reason", setKey(partial, s(audit.KeyContentCapture, audit.ContentCaptureStreamCut), s(audit.KeyContentCaptureReason, audit.ContentCaptureReasonProtocol))},
		fixtureRow{"a whole recording, stream_cut, no hash", drop(setKey(whole, s(audit.KeyContentCapture, audit.ContentCaptureStreamCut)), audit.KeyContentSHA256)},
		fixtureRow{"a replay, too_large", setKey(replay, s(audit.KeyContentCheck, audit.ContentCheckTooLarge))},
		fixtureRow{"a replay that failed, too_large", drop(setKey(failedReplay, s(audit.KeyContentCheck, audit.ContentCheckTooLarge)), audit.KeyContentGivenHeadSHA256)},
		fixtureRow{"a replay that failed, too_large, with a given hash", setKey(failedReplay, s(audit.KeyContentCheck, audit.ContentCheckTooLarge))},
		fixtureRow{"a given hash on a stream close", setKey(rich, s(audit.KeyContentGivenHeadSHA256, "7f83b1657ff1fc53b92dc18148a1d65dfc2d4b1fa3d677284addd200126d9069"))},
	)
	return rows
}

// columnRe finds a rules query's per-key columns.
var columnRe = regexp.MustCompile(`\) AS ((unmet|unexpected|bad|not_for_target|not_for_action)_[a-z0-9_]+)\b`)

// rulesQuery returns writer w's rules query.
func rulesQuery(t *testing.T, sql string, w audit.Writer) string {
	t.Helper()
	head := "-- Conditional keys, enums, closed set, target rule and W1 pairs, writer " + string(w) + "."
	i := strings.Index(sql, head)
	if i < 0 {
		t.Fatalf("no rules query for %s", w)
	}
	q := sql[i:]
	return q[:strings.Index(q, ";")]
}

// columnKey maps a column alias to its key and the violation Check reports
// for the same fact.
func columnKey(t *testing.T, col string) (string, audit.Reason) {
	t.Helper()
	for prefix, reason := range map[string]audit.Reason{"unmet": audit.ReasonMissing, "unexpected": audit.ReasonUnexpected, "bad": audit.ReasonBadEnum, "not_for_target": audit.ReasonNotForTarget, "not_for_action": audit.ReasonNotForAction} {
		for _, k := range audit.Keys() {
			if alias(prefix, k.Name) == col {
				return k.Name, reason
			}
		}
	}
	t.Fatalf("column %s names no key", col)
	return "", ""
}

// Every per-key column of every writer's live rules query, executed on the
// fixture rows, counts a row exactly when Check reports the same fact on it:
// unmet_ = missing (a marked gap is not counted), unexpected_ = unexpected,
// bad_ = bad-enum. Each column is counted on some row and not on another,
// so no column passes by never firing.
func TestSQL_EveryColumnCountsWhatCheckReports(t *testing.T) {
	_, sql, _ := runIt(t, "", "sql")
	columns := 0
	for _, w := range audit.Writers() {
		if len(scopesOf(w, false)) == 0 {
			continue
		}
		q := rulesQuery(t, sql, w)
		rows := fixtureRows(t, w)
		for _, m := range columnRe.FindAllStringSubmatch(q, -1) {
			col := m[1]
			key, reason := columnKey(t, col)
			pred := countIfOf(t, q, col)
			columns++
			counted, notCounted := 0, 0
			for _, r := range rows {
				got, err := evalSQL(pred, rowOf(r.attrs))
				if err != nil {
					t.Fatalf("%s %s: %v\n%s", w, col, err, pred)
				}
				want := slices.Contains(audit.Check(w, r.attrs), audit.Violation{Key: key, Reason: reason})
				if got != want {
					t.Errorf("%s %s on row %q: SQL counts %v, Check reports %s %v", w, col, r.name, got, reason, want)
				}
				if got {
					counted++
				} else {
					notCounted++
				}
			}
			if counted == 0 || notCounted == 0 {
				t.Errorf("%s %s: counted on %d rows, not counted on %d; the arm needs both", w, col, counted, notCounted)
			}
		}
	}
	if columns < 20 {
		t.Errorf("only %d per-key columns found: the column pattern no longer matches the queries", columns)
	}
}

// The cause_ref detector, by hand: what the controller's live query counts
// for no cause, a full cause, a cause with only its name, and a full cause
// without its uid.
func TestSQL_CauseRefColumnsByHand(t *testing.T) {
	_, sql, _ := runIt(t, "", "sql")
	q := rulesQuery(t, sql, audit.WriterController)
	rich := richRow(t, audit.WriterController)
	isCause := func(k string) bool { return strings.HasPrefix(k, "krateo.audit.cause_ref.") }
	noCause := dropKeys(rich, isCause)
	required := []string{audit.KeyCauseAPIVersion, audit.KeyCauseResource, audit.KeyCauseName, audit.KeyCauseUID}
	for _, tc := range []struct {
		name  string
		attrs []attribute.KeyValue
		unmet []string // the unmet_ cause_ref columns that count the row
	}{
		{"no cause", noCause, nil},
		{"a full cause", rich, nil},
		{"a cause with only its name", setKey(noCause, attribute.String(audit.KeyCauseName, "example-composition")),
			[]string{audit.KeyCauseAPIVersion, audit.KeyCauseResource, audit.KeyCauseUID}},
		{"a full cause without its uid", dropKeys(rich, func(k string) bool { return k == audit.KeyCauseUID }), []string{audit.KeyCauseUID}},
	} {
		for _, k := range required {
			got, err := evalSQL(countIfOf(t, q, alias("unmet", k)), rowOf(tc.attrs))
			if err != nil {
				t.Fatal(err)
			}
			if want := slices.Contains(tc.unmet, k); got != want {
				t.Errorf("%s: unmet_%s counts %v, want %v", tc.name, k, got, want)
			}
		}
	}
}

// conditionMatters reports whether any key reads condition c for writer w: its
// check, its only_when or not_when, or the writer's own only_when.
func conditionMatters(w audit.Writer, c audit.Condition) bool {
	for _, k := range audit.Keys() {
		if k.Writers[w].Level <= audit.LevelNotEstablished {
			continue
		}
		if k.Writers[w].Check == c || k.Writers[w].OnlyWhen == c || k.OnlyWhen == c || k.NotWhen == c {
			return true
		}
	}
	return false
}
