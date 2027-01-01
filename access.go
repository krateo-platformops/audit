package audit

import (
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"go.opentelemetry.io/otel/attribute"

	"github.com/krateo-platformops/audit/internal/record"
)

// The right a change to a role binding or a role gave (v0.33.0): who got it,
// what the role allows, with which second factor, after which approval step.
// The request writer (snowplow's calls) and the controller writer write these
// keys; Emit decides how a list is written, so that every writer writes it
// the same way: repeats removed, sorted, cut and counted.

// MarkerAccessListEntry is the marker that says at least one entry of a list
// of the record could not be written (it did not fit the list's format). The
// list holds the entries that could, and the count is the real number.
const MarkerAccessListEntry = "access_list_entry"

// Limits of the lists (v0.33.0).
const (
	maxAccessRecipients = 50
	maxAccessRules      = 200
)

// rbacAPIGroup is the API group of roles and bindings.
const rbacAPIGroup = "rbac.authorization.k8s.io"

// accessWriteVerbs are the verbs that change a binding or a role. deletecollection
// removes many at once (snowplow's verb comes from the API server's own
// derivation): the role and the recipients of each are not known to the record, so
// they are marked. Every other verb the schema names is a read (get, list, watch,
// head, options) or a non-resource verb (post, put); a test lists them all.
var accessWriteVerbs = []string{"create", "update", "patch", "delete", "deletecollection"}

// accessKeys are the keys only the request writer and the controller writer
// have (and approval.state): Emit drops them for any other declared writer.
var accessKeys = map[string]bool{
	KeyAccessRecipients: true, KeyAccessRecipientsCount: true, KeyAccessRecipientsBefore: true, KeyAccessRecipientsBeforeCount: true,
	KeyAccessBasis: true, KeyAccessRulesAdded: true, KeyAccessRulesRemoved: true, KeyAccessRulesAddedCount: true,
	KeyAccessRulesRemovedCount: true, KeyAccessRuleNamesChanged: true, KeyAccessRoleKind: true, KeyAccessRoleName: true,
	KeyApprovalState: true, KeyAccountGroups: true, KeyAccountGroupsCount: true, KeyAccountGroupsBefore: true,
	KeyAccountGroupsBeforeCount: true, KeyInvitationGroups: true, KeyInvitationGroupsCount: true,
}

// controllerOnlyKeys are written by the controller writer only (v0.34.0).
var controllerOnlyKeys = map[string]bool{
	KeyMembershipOrigin: true, KeyMembershipOriginRefAPIGroup: true, KeyMembershipOriginRefResource: true, KeyMembershipOriginRefUID: true,
	KeyMembershipOriginRefNamespace: true, KeyMembershipOriginRefName: true, KeyBaselineGroups: true, KeyHelmHook: true,
	KeyDecision: true, KeyDecisionReason: true, KeyDecisionTextGiven: true, // v0.39.0
	KeyConsentKind: true, KeyConsentTextVersion: true, KeyConsentGivenAt: true, // v0.35.0
	KeyActedByProgram: true, // v0.35.0
}

// accountKeys are the request writer's lists of local accounts and invitations.
var accountKeys = map[string]bool{
	KeyAccountGroups: true, KeyAccountGroupsCount: true, KeyAccountGroupsBefore: true, KeyAccountGroupsBeforeCount: true,
	KeyInvitationGroups: true, KeyInvitationGroupsCount: true,
}

// accessBasisValues are the values of krateo.audit.access.basis.
var accessBasisValues = []string{"result", "requested", "cached"}

// approvalStates are the values of krateo.audit.approval.state.
var approvalStates = []string{"no_approval_step", "approved", "not_approved"}

func accessBindingResource(r string) bool { return r == "rolebindings" || r == "clusterrolebindings" }
func accessRoleResource(r string) bool    { return r == "roles" || r == "clusterroles" }

// accessBindingWriteOf reports whether a write of verb to group/resource is a
// write to a role binding or a cluster role binding. A decision of an access
// review (campaign.decide) has the binding as its object, and is no write of
// it: it carries the role and none of the recipients.
func accessBindingWriteOf(action, group, resource, verb string) bool {
	return action != ActionCampaignDecide && group == rbacAPIGroup && accessBindingResource(resource) && slices.Contains(accessWriteVerbs, verb)
}

// accessRoleWriteOf reports whether it is a write to a role or a cluster role.
func accessRoleWriteOf(group, resource, verb string) bool {
	return group == rbacAPIGroup && accessRoleResource(resource) && slices.Contains(accessWriteVerbs, verb)
}

func accessBindingWriteRec(p *record.Record) bool {
	return accessBindingWriteOf(strOf(p, KeyAction), strOf(p, KeyObjectAPIGroup), strOf(p, KeyObjectResource), strOf(p, KeyVerb))
}

// accessWriteRec is the condition access_write.
func accessWriteRec(p *record.Record) bool {
	return accessBindingWriteRec(p) || accessRoleWriteRec(p) || accountWriteRec(p) || invitationWriteRec(p)
}

func accessRoleWriteRec(p *record.Record) bool {
	return accessRoleWriteOf(strOf(p, KeyObjectAPIGroup), strOf(p, KeyObjectResource), strOf(p, KeyVerb))
}

// listOf returns the string list at k and whether the key holds one.
func listOf(p *record.Record, k string) ([]string, bool) {
	v, ok := p.Get(k)
	if !ok || !hasType(TypeStringSlice, v) {
		return nil, false
	}
	return stringList(v), true
}

// hasMarkerRec reports whether krateo.audit.incomplete lists marker m.
func hasMarkerRec(p *record.Record, m string) bool {
	return slices.Contains(strings.Split(strOf(p, KeyIncomplete), ","), m)
}

// v33SignalKeys and v33SignalMarkers are what a record carries that only v0.33.0 and later write (condition v33_signal).
var v33SignalKeys = []string{
	KeyAccessRecipients, KeyAccessRecipientsCount, KeyAccessRecipientsBefore, KeyAccessRecipientsBeforeCount, KeyAccessBasis,
	KeyAccessRulesAdded, KeyAccessRulesRemoved, KeyAccessRulesAddedCount, KeyAccessRulesRemovedCount, KeyAccessRuleNamesChanged,
	KeyApprovalState, KeyAuthenticationTime, KeyAuthenticationStepUp,
	KeyClaimedAddresses, // v0.40.0
}
var v33SignalMarkers = []string{"access_role", "access_recipients", "access_recipients_before", "access_rules_added", "access_rules_removed", MarkerAccessListEntry, "authentication_methods", MarkerValueLength, MarkerSourceIPsCut, MarkerNameCut, MarkerValueLeftOut, MarkerRolesCut, MarkerClaimedAddressesCut}

// v34SignalKeys and v34SignalMarkers are what a record carries that only v0.34.0 and later write (condition v34_signal). The
// scope of the object (krateo.audit.object_ref.scope) is in neither list: a v0.34.0 writer writes it on any record.
var v34SignalKeys = []string{
	KeyAccountGroups, KeyAccountGroupsCount, KeyAccountGroupsBefore, KeyAccountGroupsBeforeCount, KeyInvitationGroups, KeyInvitationGroupsCount,
	KeyMembershipOrigin, KeyMembershipOriginRefAPIGroup, KeyMembershipOriginRefResource, KeyMembershipOriginRefUID, KeyMembershipOriginRefNamespace,
	KeyMembershipOriginRefName, KeyBaselineGroups, KeyHelmHook,
}
var v34SignalMarkers = []string{"account_groups", "account_groups_before", "invitation_groups", "membership_origin", "acted_by_name", MarkerUserAgentCut}

// v40SignalKeys and v40SignalMarkers are what a record carries that only v0.40.0 and later write (condition
// account_before_expected).
var (
	v40SignalKeys    = []string{KeyClaimedAddresses}
	v40SignalMarkers = []string{MarkerClaimedAddressesCut, "account_groups_before"}
)

// signalOf reports whether the record carries one of the keys or markers (or Check is strict).
func signalOf(p *record.Record, keys, markers []string) bool {
	if p.Has(strictSentinel) {
		return true
	}
	for _, k := range keys {
		if p.Has(k) {
			return true
		}
	}
	for _, m := range markers {
		if hasMarkerRec(p, m) {
			return true
		}
	}
	return false
}

// v33Signal is the condition v33_signal: the record shows that its writer knows v0.33.0 (or Check is strict).
func v33Signal(p *record.Record) bool { return signalOf(p, v33SignalKeys, v33SignalMarkers) }

// v34Signal is the condition v34_signal: the record shows that its writer knows v0.34.0 (or Check is strict).
func v34Signal(p *record.Record) bool { return signalOf(p, v34SignalKeys, v34SignalMarkers) }

// accessCreatedByUpdate is the condition access_created_by_update.
func accessCreatedByUpdate(p *record.Record) bool {
	code, ok := intOf(p, KeyHTTPStatusCode)
	return accessBindingWriteRec(p) && slices.Contains([]string{"update", "patch"}, strOf(p, KeyVerb)) && ok && code == 201
}

// accessBeforeExpected is the condition access_before_expected.
func accessBeforeExpected(p *record.Record) bool {
	return accessBindingWriteRec(p) && slices.Contains([]string{"update", "patch"}, strOf(p, KeyVerb)) &&
		strOf(p, KeyOutcome) == OutcomeSuccess && slices.Contains([]string{"result", "cached"}, strOf(p, KeyAccessBasis)) &&
		!accessCreatedByUpdate(p)
}

// accountBeforeExpected is the condition account_before_expected: an accepted update or patch of a local
// account, on a record that shows v0.40.0 (or Check is strict). A record without a basis counts: a writer
// that knows no groups at all has none.
func accountBeforeExpected(p *record.Record) bool {
	code, ok := intOf(p, KeyHTTPStatusCode)
	return accountWriteRec(p) && slices.Contains([]string{"update", "patch"}, strOf(p, KeyVerb)) && strOf(p, KeyObjectSubresource) == "" &&
		strOf(p, KeyOutcome) == OutcomeSuccess && strOf(p, KeyAccessBasis) != "requested" &&
		!(ok && code == 201) && signalOf(p, v40SignalKeys, v40SignalMarkers)
}

// accessBasisNeeded is the condition access_basis_needed.
func accessBasisNeeded(p *record.Record) bool {
	if !accessWriteRec(p) {
		return false
	}
	for _, k := range []string{KeyAccessRoleKind, KeyAccessRoleName, KeyAccessRecipients, KeyAccessRecipientsBefore, KeyAccessRulesAdded, KeyAccessRulesRemoved,
		KeyAccountGroups, KeyAccountGroupsBefore, KeyInvitationGroups} {
		if p.Has(k) {
			return true
		}
	}
	return false
}

// accessBasisContradicts is the condition access_basis_contradicts_outcome.
func accessBasisContradicts(p *record.Record) bool {
	basis, outcome := strOf(p, KeyAccessBasis), strOf(p, KeyOutcome)
	switch basis {
	case "result":
		return slices.Contains([]string{OutcomeFailure, OutcomeDenied, OutcomeUnknown}, outcome)
	case "requested":
		dry := false
		if v, ok := p.Get(KeyDryRun); ok {
			dry = v.Emit() == "true" // a bool in a record, its text in a stored row: the same answer
		}
		if hasMarkerRec(p, "dry_run") {
			dry = true // not known whether it was a dry run: a success is no contradiction
		}
		return outcome == OutcomeSuccess && !dry
	}
	return false
}

// accessPersonRecipient is the condition access_person_recipient.
func accessPersonRecipient(p *record.Record) bool {
	n, ok := intOf(p, KeyAccessRecipientsCount)
	l, okl := listOf(p, KeyAccessRecipients)
	if !ok || !okl || n != 1 || len(l) != 1 {
		return false
	}
	return strings.HasPrefix(l[0], "User/") && !strings.HasPrefix(l[0], "User/system:")
}

// accessRecipientsCountMismatch is the condition access_recipients_count_mismatch.
func accessRecipientsCountMismatch(p *record.Record) bool {
	n, ok := intOf(p, KeyAccessRecipientsCount)
	l, okl := listOf(p, KeyAccessRecipients)
	if !ok || !okl {
		return false
	}
	return (len(l) == 0 && n > 0 && !hasMarkerRec(p, MarkerAccessListEntry)) || (n == 0 && len(l) > 0)
}

// neverRecordable is the rule written for snowplow: an entry that starts with "/"
// (a subject of a kind it does not know, handed over as "/Kind/namespace/name") or with a
// space (an ambiguous permission) is never recordable, whatever follows. It is left out,
// counted, and the record names access_list_entry; its text appears nowhere.
func neverRecordable(v string) bool { return v == "" || v[0] == '/' || v[0] == ' ' }

// validAccessRecipient is format access_recipient.
func validAccessRecipient(v string) bool {
	if neverRecordable(v) {
		return false
	}
	kind, rest, ok := strings.Cut(v, "/")
	if !ok {
		return false
	}
	switch kind {
	case "User", "Group":
		return ValidPrintableText(rest)
	case "ServiceAccount":
		ns, name, ok := strings.Cut(rest, "/")
		return ok && ValidFormat(FormatK8sNamespace, ns) && ValidFormat(FormatK8sNameSegment, name)
	}
	return false
}

func accessWord(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '*' || r == '-') {
			return false
		}
	}
	return true
}

// validAccessPermission is format access_permission.
func validAccessPermission(v string) bool {
	if neverRecordable(v) {
		return false
	}
	verb, rest, ok := strings.Cut(v, " ")
	if !ok || verb == "" || strings.Trim(verb, "abcdefghijklmnopqrstuvwxyz*") != "" || rest == "" {
		return false
	}
	body := rest
	if strings.HasSuffix(rest, " named)") {
		i := strings.LastIndex(rest, " (")
		if i < 0 {
			return false
		}
		n, err := strconv.Atoi(strings.TrimSuffix(rest[i+2:], " named)"))
		if err != nil || n < 1 || strconv.Itoa(n) != strings.TrimSuffix(rest[i+2:], " named)") {
			return false
		}
		body = rest[:i]
	}
	if p, ok := strings.CutPrefix(body, "url:"); ok {
		return p != "" && !strings.ContainsAny(p, " ") && ValidPrintableText(p) && !strings.HasSuffix(rest, " named)")
	}
	parts := strings.Split(body, "/")
	if len(parts) < 2 || len(parts) > 3 {
		return false
	}
	if parts[0] != "" && parts[0] != "*" && !validDNSSubdomain(parts[0]) {
		return false
	}
	for _, w := range parts[1:] {
		if !accessWord(w) {
			return false
		}
	}
	return true
}

// listResult is what Emit made of a list the writer handed over.
type listResult struct {
	kept    []string
	count   int64
	leftOut bool // an entry did not fit the format (or was above MaxAccessEntryBytes) and was left out
	cut     bool // an entry that could be written was not, because of the list's entries or bytes (value_left_out)
}

// buildAccessList removes the repeats of items, counts them (the real
// number), leaves out the entries valid refuses, sorts the rest (the entries
// with a `*` first when wildcardFirst) and cuts the list at max.
func buildAccessList(items []string, valid func(string) bool, max int, wildcardFirst bool) listResult {
	seen := make(map[string]bool, len(items))
	r := listResult{kept: []string{}}
	for _, it := range items {
		if seen[it] {
			continue
		}
		seen[it] = true
		r.count++
		if len(it) > MaxAccessEntryBytes || !valid(it) {
			// An entry too long is left out like one that does not fit the format: never cut,
			// counted, and the marker access_list_entry says so.
			r.leftOut = true
			continue
		}
		r.kept = append(r.kept, it)
	}
	sort.Strings(r.kept)
	if wildcardFirst {
		sort.SliceStable(r.kept, func(i, j int) bool {
			return strings.Contains(r.kept[i], "*") && !strings.Contains(r.kept[j], "*")
		})
	}
	// The one place that cuts an access list at its total limit (entries, then bytes): limitValues
	// finds a list that fits, so the marker value_left_out comes from here.
	before := len(r.kept)
	if len(r.kept) > max {
		r.kept = r.kept[:max]
	}
	r.kept = fitBytes(r.kept, MaxAccessListBytes)
	r.cut = len(r.kept) < before
	return r
}

// accessAttributes are the keys of the right a write gave (v0.33.0), from the
// Event, whether an entry of a list was left out (the marker access_list_entry) and whether a list
// was cut at its total limit (the marker value_left_out). It writes nothing for a record that is no write to a
// role binding or a role. A list the Event leaves nil is not known: no key,
// and Emit marks it; an empty one is none.
func accessAttributes(ev Event) (attrs []attribute.KeyValue, entryLeftOut, listCut bool) {
	binding := accessBindingWriteOf(ev.Action, ev.Group, ev.Resource, ev.Verb)
	role := accessRoleWriteOf(ev.Group, ev.Resource, ev.Verb)
	account := accountWriteOf(ev.Group, ev.Resource, ev.Verb) || invitationWriteOf(ev.Group, ev.Resource, ev.Verb)
	if !binding && !role && !account {
		return nil, false, false
	}
	str := func(k, v string) { attrs = append(attrs, attribute.String(k, v)) }
	list := func(k, kc string, items []string, valid func(string) bool, max int, wild bool) {
		if items == nil {
			return
		}
		r := buildAccessList(items, valid, max, wild)
		attrs = append(attrs, attribute.StringSlice(k, r.kept), attribute.Int64(kc, r.count))
		entryLeftOut = entryLeftOut || r.leftOut
		listCut = listCut || r.cut
	}
	anyAccess := false
	if binding {
		if ev.Verb == "deletecollection" || (ev.Verb == "delete" && ev.StatusCode == 404) {
			// The answer to a delete of an object that is gone says nothing about
			// what it held, and the copy would claim this call removed it: role and
			// recipients are not known, whatever the writer handed over.
		} else {
			if slices.Contains(reviewRoleKinds, ev.AccessRoleKind) && ValidFormat(FormatK8sNameSegment, ev.AccessRoleName) {
				str(KeyAccessRoleKind, ev.AccessRoleKind)
				str(KeyAccessRoleName, ev.AccessRoleName)
				anyAccess = true
			}
			if ev.AccessRecipients != nil {
				list(KeyAccessRecipients, KeyAccessRecipientsCount, ev.AccessRecipients, validAccessRecipient, maxAccessRecipients, false)
				anyAccess = true
			}
			created := slices.Contains([]string{"update", "patch"}, ev.Verb) && ev.StatusCode == 201
			if ev.AccessRecipientsBefore != nil && !created {
				list(KeyAccessRecipientsBefore, KeyAccessRecipientsBeforeCount, ev.AccessRecipientsBefore, validAccessRecipient, maxAccessRecipients, false)
				anyAccess = true
			}
		}
		if slices.Contains(approvalStates, ev.ApprovalState) {
			str(KeyApprovalState, ev.ApprovalState)
		}
	}
	if role {
		if ev.AccessRulesAdded != nil {
			list(KeyAccessRulesAdded, KeyAccessRulesAddedCount, ev.AccessRulesAdded, validAccessPermission, maxAccessRules, true)
			anyAccess = true
		}
		if ev.AccessRulesRemoved != nil {
			list(KeyAccessRulesRemoved, KeyAccessRulesRemovedCount, ev.AccessRulesRemoved, validAccessPermission, maxAccessRules, true)
			anyAccess = true
		}
		if ev.AccessRuleNamesChanged {
			attrs = append(attrs, attribute.Bool(KeyAccessRuleNamesChanged, true))
		}
	}
	if account && (ev.AccountGroups != nil || accountGroupsBeforeOf(ev) != nil || ev.InvitationGroups != nil) {
		anyAccess = true
	}
	if anyAccess && slices.Contains(accessBasisValues, ev.AccessBasis) {
		str(KeyAccessBasis, ev.AccessBasis)
	}
	return attrs, entryLeftOut, listCut
}

// authenticationAttributes are the second-factor keys of v0.33.0 that are not
// the methods: the time of the person's last authentication and the step-up.
// A delegated token has none of them.
func authenticationAttributes(ev Event) []attribute.KeyValue {
	if len(ev.Delegation) > 0 || ev.OnBehalfOf != "" {
		return nil
	}
	var out []attribute.KeyValue
	if !ev.AuthenticationTime.IsZero() {
		out = append(out, attribute.String(KeyAuthenticationTime, ev.AuthenticationTime.UTC().Format(time.RFC3339Nano)))
	}
	if ev.AuthenticationStepUp {
		out = append(out, attribute.Bool(KeyAuthenticationStepUp, true))
	}
	return out
}

// methodsMarkerActions are the actions whose record may carry the marker
// authentication_methods.
func methodsMarkerAction(action string) bool {
	return slices.Contains(methodsActions, action) || slices.Contains(methodsCallActions, action)
}

// methodsUnreadable reports whether the record says its claim of methods was
// unreadable: the writer said so, or the list it handed over has a value that
// is not of the format or repeats one.
func methodsUnreadable(ev Event) bool {
	if len(ev.Delegation) > 0 || ev.OnBehalfOf != "" || !methodsMarkerAction(ev.Action) {
		return false
	}
	return ev.AuthenticationMethodsUnreadable || (len(ev.AuthenticationMethods) > 0 && !validMethods(ev.AuthenticationMethods))
}

// strVal is the string of v, or "" when v is not a string.
func strVal(v attribute.Value) string {
	if v.Type() == attribute.STRING {
		return v.AsString()
	}
	return ""
}

// membershipOriginAttributes are krateo.audit.membership.origin and its reference (v0.34.0). Only on
// membership.join, membership.leave, membership.request and membership.withdraw. An origin the writer cannot back with a reference (an invitation or an
// access request with no group, resource or uid) is not known: nothing is written and the key's own marker names it,
// never "direct". The name and the namespace go only with an invitation.
func membershipOriginAttributes(ev Event) []attribute.KeyValue {
	object := ev.Action == ActionMembershipRequest || ev.Action == ActionMembershipWithdraw
	if ev.Action != ActionMembershipJoin && ev.Action != ActionMembershipLeave && !object {
		return nil
	}
	switch ev.MembershipOrigin {
	case "direct":
		if object {
			// membership.request and membership.withdraw always stand behind an invitation or an
			// access request: direct is not a value of theirs.
			return nil
		}
		return []attribute.KeyValue{attribute.String(KeyMembershipOrigin, "direct")}
	case "invitation", "access_request":
		if ev.OriginRefAPIGroup == "" || ev.OriginRefResource == "" || ev.OriginRefUID == "" {
			return nil
		}
		out := []attribute.KeyValue{attribute.String(KeyMembershipOrigin, ev.MembershipOrigin),
			attribute.String(KeyMembershipOriginRefAPIGroup, ev.OriginRefAPIGroup),
			attribute.String(KeyMembershipOriginRefResource, ev.OriginRefResource),
			attribute.String(KeyMembershipOriginRefUID, ev.OriginRefUID)}
		if ev.MembershipOrigin == "invitation" {
			if ev.OriginRefNamespace != "" {
				out = append(out, attribute.String(KeyMembershipOriginRefNamespace, ev.OriginRefNamespace))
			}
			if ev.OriginRefName != "" && ValidPrintableText(ev.OriginRefName) {
				out = append(out, attribute.String(KeyMembershipOriginRefName, ev.OriginRefName))
			}
		}
		return out
	}
	return nil
}

// accountWriteOf and invitationWriteOf are the conditions account_group_write and invitation_write.
func accountWriteOf(group, resource, verb string) bool {
	return group == "basic.authn.krateo.io" && resource == "users" && slices.Contains(accessWriteVerbs, verb)
}

func invitationWriteOf(group, resource, verb string) bool {
	return group == "identity.krateo.io" && resource == "accountinvitations" && verb == "create"
}

func accountWriteRec(p *record.Record) bool {
	return accountWriteOf(strOf(p, KeyObjectAPIGroup), strOf(p, KeyObjectResource), strOf(p, KeyVerb))
}

func invitationWriteRec(p *record.Record) bool {
	return invitationWriteOf(strOf(p, KeyObjectAPIGroup), strOf(p, KeyObjectResource), strOf(p, KeyVerb))
}

// accountGroupsBeforeOf are the groups the account had before the write, as the Event has them; nil when the write
// created the account (the code 201): there was no before.
func accountGroupsBeforeOf(ev Event) []string {
	if ev.StatusCode == 201 {
		return nil
	}
	return ev.AccountGroupsBefore
}

// groupListAttributes are the lists of local accounts and invitations (v0.34.0), made like the lists of the
// right: repeats removed, counted, entries that do not fit left out (and reported), sorted, cut.
func groupListAttributes(ev Event) (attrs []attribute.KeyValue, entryLeftOut, listCut bool) {
	list := func(k, kc string, items []string, valid func(string) bool) {
		if items == nil {
			return
		}
		r := buildAccessList(items, valid, maxAccessRecipients, false)
		attrs = append(attrs, attribute.StringSlice(k, r.kept), attribute.Int64(kc, r.count))
		entryLeftOut = entryLeftOut || r.leftOut
		listCut = listCut || r.cut
	}
	if accountWriteOf(ev.Group, ev.Resource, ev.Verb) && ev.Verb != "deletecollection" {
		list(KeyAccountGroups, KeyAccountGroupsCount, ev.AccountGroups, ValidPrintableText)
		list(KeyAccountGroupsBefore, KeyAccountGroupsBeforeCount, accountGroupsBeforeOf(ev), ValidPrintableText)
	}
	if invitationWriteOf(ev.Group, ev.Resource, ev.Verb) {
		list(KeyInvitationGroups, KeyInvitationGroupsCount, ev.InvitationGroups, ValidGroupPath)
	}
	return attrs, entryLeftOut, listCut
}

// Values of krateo.audit.object_ref.scope.
const (
	ObjectScopeCluster    = "cluster"
	ObjectScopeNamespaced = "namespaced"
)

// isCoreNamespaces reports the resource namespaces of the core group, where
// the API server gives the object's own name as its namespace.
func isCoreNamespaces(group, resource string) bool { return group == "" && resource == "namespaces" }

// objectScopeOf is the scope Emit writes: the writer's cluster or namespaced,
// kept only if it is a known value and does not contradict the namespace; with
// no word from the writer, namespaced when there is a namespace on a
// Kubernetes target (never cluster: only the writer knows that).
func objectScopeOf(ev Event) string {
	switch ev.ObjectScope {
	case ObjectScopeCluster:
		if ev.Namespace != "" && !isCoreNamespaces(ev.Group, ev.Resource) {
			return "" // a contradiction: left out, Check reports a record that carries it
		}
		return ObjectScopeCluster
	case ObjectScopeNamespaced:
		return ObjectScopeNamespaced
	case "":
		if ev.Namespace != "" && ev.Resource != "" && !isCoreNamespaces(ev.Group, ev.Resource) {
			return ObjectScopeNamespaced
		}
	}
	return ""
}

// objectScopeContradicts is the condition object_scope_contradicts.
func objectScopeContradicts(p *record.Record) bool {
	return strOf(p, KeyObjectScope) == ObjectScopeCluster && strOf(p, KeyNamespace) != "" &&
		!isCoreNamespaces(strOf(p, KeyObjectAPIGroup), strOf(p, KeyObjectResource))
}
