package audit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/rand"
	"os"
	"slices"
	"strings"
	"testing"

	"go.opentelemetry.io/otel/attribute"
)

// The compatibility corpus. It is generated, not stored: a seeded generator
// that uses only what v0.19.0 already had (the attribute and Event shapes, Check,
// RequiredKeys, the gap markers, Emit), so the same file runs against v0.19.0
// to write testdata/v0.19.0/differential.json and against the working tree to
// compare with it. Nothing here draws on a list the release changes (a writer's
// denial reasons, the key list's length): the draws are the same on both sides.

// diffPool is every string the corpus draws a value from: enum words of all
// writers (the denial reasons of v0.19.0 only), well formed and malformed text.
var diffPool = []string{"", "alice", "a b", "a\x00b", "\u202e", strings.Repeat("a", 1001),
	"success", "failure", "denied", "get", "create", "update", "delete", "watch", "post", "POST", "_OTHER",
	"human", "agent", "service", "controller", "public", "unknown",
	"call", "authn.delegate", "authn.login", "grant.exchange", "token.exchange", "pam.request", "pam.stream", "pam.replay", "rest.write", "gateway.mcp",
	"open", "close", "request", "agentiko", "example.com", "https://example.com/a", "s1", "00000000-0000-4000-8000-000000000001",
	"grants", "credential", "Grant", "breakglass.krateo.io", "v1alpha1", "exec", "log", "actor,target", "actor", "session",
	// every denial reason v0.19.0 knows, for any writer
	"name_reserved", "name_claimed", "group_not_allowed", "delegation_not_allowed", "invalid_request", "audience_not_allowed",
	"audience_mismatch", "audience_missing", "subject_invalid", "grant_claim_invalid", "grant_not_active", "grant_not_approved",
	"requester_mismatch", "credential_invalid", "credential_mismatch", "credential_grant_mismatch", "delegation_refused",
	"protocol_not_allowed", "subresource_not_allowed", "upgrade_not_allowed", "kept_existing_value", "kept_resource_policy",
	"namespace_not_allowed", "ttl_exceeds_policy", "rbac_not_allowed", "step_up_required", "subject_not_a_person",
	// not values of v0.19.0 for any writer
	"grant_not_found", "grant_expired", "grant_revoked", "grant_missing", "Grant_Not_Found"}

// diffNew is what the release adds: a record that uses it is outside the
// differential for the writers whose rules it changes.
var diffNewReasons = []string{"grant_not_found", "grant_expired", "grant_revoked", "grant_not_active", "grant_not_approved", "requester_mismatch", "credential_grant_mismatch"}

const diffApproverKey = "krateo.audit.approver.user.name"

// diffMembershipKey is the key of v0.21.0 (identity-lifecycle#100), left out
// of the draws as the approver key is: the draws index the key list, so a key
// the release adds would shift every one of them.
const diffMembershipKey = "krateo.audit.membership.group"

// diffCRMKey is the key of v0.23.0, left out of the draws for the same reason.
const diffCRMKey = "krateo.audit.crm.provider"

// diffClientKey is the key of v0.24.0, left out of the draws for the same
// reason; its name is written out so this file compiles against v0.23.0.
const diffClientKey = "krateo.request.client_address"

// For maintainers: a key added to schema/v1.yaml is added to diffGroupKeys in the same change, or the
// draws shift and every comparison with an older release reads other records
// (TestDifferential_EveryKeyIsInTheDrawListOrInDiffGroupKeys says so).
// diffGroupKeys are the keys of v0.25.0, left out of the draws for the same
// reason; their names are written out so this file compiles against v0.24.0.
var diffGroupKeys = []string{"krateo.audit.affected_user.uid", "krateo.audit.group.member_count",
	// v0.26.0: the refused sign-ins' keys.
	"krateo.audit.authentication.methods", "krateo.audit.policy_code", "krateo.audit.repeated.count", "krateo.audit.repeated.first_time_unix_nano", "krateo.audit.repeated.last_time_unix_nano",
	// v0.27.0: authn's reserved names.
	"krateo.audit.reserved_for.claim", "krateo.audit.no_change",
	// v0.27.0: the identity_provider writer's keys.
	"krateo.audit.source_event.id", "krateo.audit.source_event.type", "krateo.audit.identity_provider.realm",
	"krateo.audit.identity_provider.actor_realm", "krateo.audit.identity_provider.client_id", "krateo.audit.identity_provider.broker",
	"krateo.audit.identity_provider.error_code", "krateo.audit.identity_provider.resource_type", "krateo.audit.identity_provider.resource_path",
	"user.id", "krateo.audit.credential.type", "krateo.audit.changed_fields", "krateo.audit.required_actions",
	// v0.28.0: the controller writer's why a change did not complete.
	"error.type",
	// v0.29.0: ending a sign-in.
	"krateo.audit.affected_user.claim", "krateo.audit.session.signin_blocked", "krateo.audit.session.credentials_removed",
	"krateo.audit.session.credentials_remaining", "krateo.audit.session.issued_before_time_unix_nano",
	"krateo.audit.asserted.cause_ref.api_group", "krateo.audit.asserted.cause_ref.api_version", "krateo.audit.asserted.cause_ref.resource",
	"krateo.audit.asserted.cause_ref.namespace", "krateo.audit.asserted.cause_ref.name", "krateo.audit.asserted.cause_ref.uid",
	"krateo.audit.asserted.cause_ref.generation",
	// v0.30.0: the nightly comparison.
	"krateo.audit.compare.day", "krateo.audit.compare.final", "krateo.audit.compare.source", "krateo.audit.compare.not_comparable_reason",
	"krateo.audit.compare.at_source", "krateo.audit.compare.in_trail", "krateo.audit.compare.fetched_again", "krateo.audit.compare.still_missing",
	"krateo.audit.compare.only_in_trail", "krateo.audit.compare.refused", "krateo.audit.compare.unknown_type",
	// v0.30.0: the decision of an access review.
	"krateo.audit.review.decision", "krateo.audit.review.decided_by", "krateo.audit.review.subject_kind", "krateo.audit.review.subject_name", "krateo.audit.review.subject_namespace",
	// v0.31.0: which platform names belong to an identity.
	"krateo.audit.lookup.identity_claim", "krateo.audit.lookup.names_found",
	// v0.32.0: the link between the two records of one sign-in.
	"krateo.audit.identity_provider.session_sha256",
	// v0.32.0: the right, the campaign and the time of a campaign.decide record.
	"krateo.audit.access.role_kind", "krateo.audit.access.role_name", "krateo.audit.review.campaign", "krateo.audit.review.decided_at",
	// v0.33.0: the right a write gave, the scope of the object, the second factor and the approval step.
	"krateo.audit.object_ref.scope", "krateo.audit.access.recipients", "krateo.audit.access.recipients_count", "krateo.audit.access.recipients_before",
	"krateo.audit.access.recipients_before_count", "krateo.audit.access.basis", "krateo.audit.access.rules_added", "krateo.audit.access.rules_removed",
	"krateo.audit.access.rules_added_count", "krateo.audit.access.rules_removed_count", "krateo.audit.access.rule_names_changed",
	"krateo.audit.authentication.time", "krateo.audit.authentication.step_up", "krateo.audit.approval.state",
	// v0.34.0: where a membership came from, the baseline, local accounts' groups, an invitation's groups, the helm hook.
	"krateo.audit.membership.origin", "krateo.audit.membership.origin_ref.api_group", "krateo.audit.membership.origin_ref.resource",
	"krateo.audit.membership.origin_ref.uid", "krateo.audit.membership.origin_ref.namespace", "krateo.audit.membership.origin_ref.name",
	"krateo.audit.baseline.groups", "krateo.audit.helm_hook", "krateo.audit.account.groups", "krateo.audit.account.groups_count",
	"krateo.audit.account.groups_before", "krateo.audit.account.groups_before_count", "krateo.audit.invitation.groups", "krateo.audit.invitation.groups_count",
	// v0.34.0: the record of what could not be sent.
	"krateo.audit.items", "krateo.audit.gap.count", "krateo.audit.gap.first_unix_nano", "krateo.audit.gap.last_unix_nano", "krateo.audit.gap.reason",
	// v0.35.0: the keys of a recorded consent.
	"krateo.audit.consent.kind", "krateo.audit.consent.text_version", "krateo.audit.consent.given_at",
	// v0.35.0: the program itself ended the grant.
	"krateo.audit.acted_by.program",
	// v0.38.0: a username moved to the same person's new account.
	"krateo.audit.moved_to.claim", "krateo.audit.move.reason", "krateo.audit.asserted.reference",
	// v0.38.0: no account is known for a username that is retired.
	"krateo.audit.affected_user.no_claim",
	// v0.39.0: the group and the groups an administrator's action was about, and the administrator in a session.
	"krateo.audit.identity_provider.group_id", "krateo.audit.identity_provider.groups_at_reading", "krateo.audit.identity_provider.groups_at_reading_count",
	"krateo.audit.identity_provider.impersonator.id", "krateo.audit.identity_provider.impersonator.name", "krateo.audit.identity_provider.impersonator.realm",
	// v0.39.0: the decision on an access request.
	"krateo.audit.decision", "krateo.audit.decision_reason", "krateo.audit.decision_text_given",
	// v0.40.0: the addresses named by a request's headers.
	"krateo.request.claimed_addresses",
	// v0.33.0-rc.2: how many groups a person has, written only where the list was cut.
	"krateo.audit.user.roles_count", "krateo.audit.impersonated_user.roles_count", "krateo.audit.left_out_bytes",
	// v0.32.0: a recording kept in pieces, the replay's check, the source of a step's time and the steps of a grant.
	"krateo.audit.content.pieces", "krateo.audit.content.head_sha256", "krateo.audit.content.capture_reason", "krateo.audit.content.check",
	"krateo.audit.content.given_head_sha256", "krateo.audit.time_source", "krateo.audit.grant.scope_name", "krateo.audit.acted_by.name",
	"krateo.audit.acted_by.source", "krateo.audit.grant.scope", "krateo.audit.grant.target_namespace", "krateo.audit.grant.not_before",
	"krateo.audit.grant.expires_at", "krateo.audit.grant.justification_given"}

// diffUsesNewAction reports whether the record is one of the two exchanges,
// whose success the release makes stricter (the audience, the approver).
func diffUsesNewAction(action string) bool {
	return action == "grant.exchange" || action == "token.exchange" ||
		action == "idp.account.provider_linked" || action == "idp.account.provider_unlinked" || action == "idp.account.created" || action == "idp.account.impersonated" || action == "authn.logout" || action == "authn.username.lookup" || // v0.31.0: new actions, written out so the file compiles against older tags
		action == "pam.replay.list" || action == "grant.request" || action == "grant.approve" || action == "grant.deny" || action == "grant.revoke" || action == "grant.expire" || // v0.32.0
		action == "membership.baseline" || action == "crm.newsletter_subscribe" || action == "accessrequest.expire" || action == "user.delete" || action == "membership.request" || action == "membership.withdraw" || action == "consent.record" || action == "consent.withdraw" || // v0.34.0, v0.35.0
		action == "accessrequest.decision" || // v0.39.0
		action == "authn.username.move" || action == "authn.username.retire" || // v0.38.0
		action == "user.deletion_request" || action == "user.deletion_withdraw" || action == "accountinvitation.retention_delete" || action == "userlifecycle.retention_delete" // v0.38.0
}

// diffNonCanonicalPath reports whether a path has an empty segment, a `.` or
// `..` segment, or a percent-encoded `/` or `.` (v0.22.0 refuses such a path on
// a pam record that was answered). It is written here, by hand, and not with
// the library's CanonicalPath, so that this file also compiles against v0.19.0.
func diffNonCanonicalPath(p string) bool {
	l := strings.ToLower(p)
	if strings.Contains(l, "%2f") || strings.Contains(l, "%2e") || strings.Contains(p, "//") {
		return true
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

// diffPathExcluded collects the url.path of each record the corpus leaves out
// for its non-canonical path (TestDifferential_V0190 asserts exactly which).
var diffPathExcluded []string

// diffUsesNewReason reports whether the record uses what the release adds:
// the exchanges and their reasons, and, for the pam writer only, a url.path
// that is not canonical (v0.22.0 judges it differently on an answered record).
// The new denial reason of v0.22.0, path_not_canonical, is a value, not a key,
// and is not in diffPool: the draws index the pool, so adding it would shift
// every one of them; the corpus never draws it. (v0.23.0 also leaves out a pam
// denial that names a grant it cannot have named.)
func diffUsesNewReason(w Writer, attrs []attribute.KeyValue) bool {
	// v0.23.0: a pam denial that names a grant before the token named one is
	// refused (grant_id, not_when grant_unread); written by hand so this file
	// compiles against v0.19.0.
	var grant, unread bool
	for _, kv := range attrs {
		grant = grant || string(kv.Key) == "krateo.audit.pam.grant_id"
		unread = unread || string(kv.Key) == "krateo.audit.denial_reason" &&
			slices.Contains([]string{"grant_claim_invalid", "audience_missing", "audience_mismatch"}, kv.Value.Emit())
	}
	if w == WriterPAM && grant && unread {
		return true
	}
	for _, kv := range attrs {
		if w == WriterPAM && string(kv.Key) == "url.path" && diffNonCanonicalPath(kv.Value.Emit()) {
			diffPathExcluded = append(diffPathExcluded, kv.Value.Emit())
			return true
		}
		if string(kv.Key) == "krateo.action" && diffUsesNewAction(kv.Value.Emit()) {
			return true
		}
		if string(kv.Key) == "krateo.audit.denial_reason" && slices.Contains(diffNewReasons, kv.Value.Emit()) {
			return true
		}
	}
	return false
}

func diffRecord(rnd *rand.Rand, w Writer) []attribute.KeyValue {
	attrs := baseRecord(w)
	n := rnd.Intn(8)
	keys := slices.DeleteFunc(Keys(), func(k KeySpec) bool {
		return k.Name == diffApproverKey || k.Name == diffMembershipKey || k.Name == diffCRMKey || k.Name == diffClientKey || slices.Contains(diffGroupKeys, k.Name)
	})
	for i := 0; i < n; i++ {
		switch rnd.Intn(3) {
		case 0: // drop a key
			if len(attrs) > 0 {
				j := rnd.Intn(len(attrs))
				attrs = slices.Delete(slices.Clone(attrs), j, j+1)
			}
		default: // set a key of the schema, well formed or not
			k := keys[rnd.Intn(len(keys))]
			s := diffPool[rnd.Intn(len(diffPool))]
			s2 := diffPool[rnd.Intn(len(diffPool))]
			i64 := []int64{0, 99, 100, 200, 201, 404, 599, 600}[rnd.Intn(8)]
			b := rnd.Intn(2) == 0
			var kv attribute.KeyValue
			switch k.Type {
			case TypeBool:
				kv = attribute.Bool(k.Name, b)
			case TypeInt:
				kv = attribute.Int64(k.Name, i64)
			case "string[]":
				kv = attribute.StringSlice(k.Name, []string{s, s2})
			default:
				// v0.25.0 added a fourth outcome at key level; the draws keep the
				// three values every release before it had.
				vals := k.Values
				if k.Name == "krateo.audit.outcome" || k.Name == "outcome" {
					vals = []string{"success", "failure", "denied"}
				}
				if len(vals) > 0 && rnd.Intn(2) == 0 {
					s = vals[rnd.Intn(len(vals))]
				}
				kv = attribute.String(k.Name, s)
			}
			attrs = with(attrs, kv)
		}
	}
	return attrs
}

func diffEvent(rnd *rand.Rand) Event {
	p := func() string { return diffPool[rnd.Intn(len(diffPool))] }
	ev := Event{Action: p(), Verb: p(), HTTPMethod: p(), Outcome: p(), UserName: p(), UserRoles: []string{p()}, ActorClass: Class(p()),
		StatusCode: []int{0, 100, 200, 403, 600}[rnd.Intn(5)], URLPath: p(), RequestURI: p(), SourceIPs: []string{"10.0.0.1"}}
	for i, n := 0, rnd.Intn(8); i < n; i++ {
		switch rnd.Intn(14) {
		case 0:
			ev.DenialReason = p()
		case 1:
			ev.TokenAudience = p()
		case 2:
			ev.OnBehalfOf = p()
		case 3:
			ev.Delegation = []Link{{Class: Class(p()), Subject: p()}}
		case 4:
			ev.Namespace = p()
		case 5:
			ev.Group, ev.Version, ev.Resource, ev.Subresource, ev.Kind, ev.ObjectName = p(), p(), p(), p(), p(), p()
		case 6:
			ev.ObjectUID = p()
		case 7:
			ev.ServerAddress = p()
		case 8:
			ev.CheckResult = p()
		case 9:
			ev.IdentityClaim = p()
		case 10:
			ev.RequestID, ev.RecordPhase = p(), p()
		case 11:
			ev.Container = p()
		case 12:
			ev.Preview = Preview(rnd.Intn(3))
		case 13:
			ev.AffectedUser = p()
		}
	}
	return ev
}

func shortDigest(parts ...string) string {
	h := sha256.Sum256([]byte(strings.Join(parts, "\x1f")))
	return hex.EncodeToString(h[:4])
}

// diffCorpus returns, per configuration, the concatenated digests (8 hex
// characters each) of what the library says about each corpus record: for the
// five writers, Check, RequiredKeys and the gap markers of a record, "--------"
// where the release changes what the writer says (a new denial reason on the
// request writer); for the five writers and a writer-less Emitter, what Emit
// writes for an Event. mutate, when set, rewrites each attribute record
// before it is judged (the control of TestDifferential_DetectsAChange).
// diffLast is, per check configuration, what the library says about each record of the last corpus
// (the record's index, its action, Check's answer and the markers), so that a failing comparison
// can say which records differ: the old answer exists only as a hash.
var diffLast = map[string][]string{}

// diffReport says, for the first five records where got differs from want (digests of 8 characters
// each), what the library says now.
func diffReport(t *testing.T, k, want, got string) {
	t.Helper()
	shown := 0
	for i := 0; i+8 <= len(want) && i+8 <= len(got) && shown < 5; i += 8 {
		if want[i:i+8] == got[i:i+8] || got[i:i+8] == diffLongEntryMark {
			continue
		}
		shown++
		if lines := diffLast[k]; i/8 < len(lines) {
			t.Logf("%s differs at %s", k, lines[i/8])
		} else {
			t.Logf("%s differs at record %d", k, i/8)
		}
	}
}

func diffCorpus(t *testing.T, records, events int, mutate func([]attribute.KeyValue) []attribute.KeyValue) map[string]string {
	t.Helper()
	out := map[string]string{}
	clear(diffLast)
	rnd := rand.New(rand.NewSource(2020))
	writers := []Writer{WriterRequest, WriterGateway, WriterAction, WriterController, WriterPAM}
	for _, w := range writers {
		var b strings.Builder
		for i := 0; i < records; i++ {
			attrs := diffRecord(rnd, w)
			if diffUsesNewReason(w, attrs) || diffUsesV25(w, attrs) {
				b.WriteString("--------")
				continue
			}
			if mutate != nil {
				attrs = mutate(attrs)
			}
			var vs []string
			for _, v := range Check(w, attrs) {
				vs = append(vs, v.Key+":"+string(v.Reason))
			}
			markers := missingMarkers([]Writer{w}, attrs)
			b.WriteString(shortDigest(strings.Join(vs, ","), strings.Join(RequiredKeys(w, attrs), ","), strings.Join(markers, ",")))
			action := ""
			for _, kv := range attrs {
				if string(kv.Key) == KeyAction {
					action = kv.Value.Emit()
				}
			}
			diffLast["check/"+string(w)] = append(diffLast["check/"+string(w)],
				fmt.Sprintf("record %d, action %q: Check %v, markers %v", i, action, vs, markers))
		}
		out["check/"+string(w)] = b.String()
	}
	for _, w := range append([]Writer{""}, writers...) {
		var opts []Option
		if w != "" {
			opts = append(opts, WithWriter(w))
		}
		e, rec := newEmitter(t, opts...)
		er := rand.New(rand.NewSource(2021))
		var b strings.Builder
		for i := 0; i < events; i++ {
			ev := diffEvent(er)
			if diffEventLongEntry(ev) {
				// v0.33.0: the one named exception of the size limits. Not "--------": a file of an
				// older tag has the record, and the comparison treats this mark as equal to it.
				b.WriteString(diffLongEntryMark)
				continue
			}
			if diffUsesNewAction(ev.Action) || diffEventUsesV25(w, ev) {
				b.WriteString("--------")
				continue
			}
			e.Emit(context.Background(), ev)
			r := rec.records[len(rec.records)-1]
			var lines []string
			r.WalkAttributes(func(kv attribute.KeyValue) bool {
				lines = append(lines, string(kv.Key)+"="+kv.Value.Emit())
				return true
			})
			lines = diffWithoutOwnScope(lines)
			slices.Sort(lines)
			b.WriteString(shortDigest(strings.Join(lines, "\n"), r.Body().String(), r.SeverityText()))
		}
		name := string(w)
		if name == "" {
			name = "writerless"
		}
		out["emit/"+name] = b.String()
	}
	return out
}

// Sized for the shared machine: 1000 attribute records per writer, 800 events
// per Emitter configuration.
const (
	diffRecords = 1000
	diffEvents  = 800
)

// AUDIT_WRITE_GOLDEN=<file> writes the golden file; run it against v0.19.0.
func TestDifferential_WriteGolden(t *testing.T) {
	path := os.Getenv("AUDIT_WRITE_GOLDEN")
	if path == "" {
		t.Skip("AUDIT_WRITE_GOLDEN is not set")
	}
	c := diffCorpus(t, diffRecords, diffEvents, nil)
	var b strings.Builder
	for _, k := range slices.Sorted(mapKeys(c)) {
		fmt.Fprintf(&b, "%s %s\n", k, c[k])
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
}

func mapKeys(m map[string]string) func(func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

// diffUsesV25 reports whether an attribute record uses what v0.25.0 gave the
// action and controller writers: a phase, a request id, a denial reason (the
// action writer's), or the outcome unknown. Such a record is outside the
// differential for those two writers. Written with names, so this file
// compiles against v0.24.0.
func diffUsesV25(w Writer, attrs []attribute.KeyValue) bool {
	for _, kv := range attrs {
		switch string(kv.Key) {
		case "krateo.audit.record_phase", "krateo.audit.request_id":
			if w == WriterAction || w == WriterController {
				return true
			}
		case "krateo.audit.denial_reason":
			if w == WriterAction {
				return true
			}
		case "krateo.audit.affected_user.name":
			if w == WriterRequest || w == WriterPAM {
				return true // v0.26.0 opens it to the request writer, v0.32.0 to pam: not-for-writer before, unexpected or valid now
			}
		case "krateo.audit.identity_provider.client_id":
			if w == WriterRequest {
				return true // v0.32.0 opens it to the request writer on the sign-in link actions: not-for-writer before, unexpected or valid now
			}
		case "krateo.restaction.name", "krateo.restaction.namespace":
			if w == WriterController {
				return true // v0.30.0 opens them to the controller writer: not-for-writer before, valid now
			}
		case "krateo.audit.outcome", "outcome":
			if kv.Value.Emit() == "unknown" {
				return true // a value of v0.25.0: bad-enum before, unexpected now
			}
		}
	}
	return false
}

// diffEventUsesV25 is the same for an Event, under the Emitter configuration
// w ("" is a writer-less Emitter, which v0.25.0 does not change).
func diffEventUsesV25(w Writer, ev Event) bool {
	if ev.Outcome == "unknown" {
		return true
	}
	if ev.IdentityProvider.ClientID != "" && w == WriterRequest {
		return true // v0.32.0: kept on the sign-in link actions, dropped before
	}
	if ev.AffectedUser != "" && w == WriterPAM {
		return true // v0.32.0 opens affected_user.name to pam: Emit dropped it before
	}
	if w != WriterAction && w != WriterController {
		return false
	}
	return ev.RequestID != "" || ev.RecordPhase != ""
}

// diffLongEntryMark stands, in a corpus, for a record with an over-long list entry (diffEventLongEntry).
const diffLongEntryMark = "~~~~~~~~"

// diffEventLongEntry names the one exception of the size limits (v0.33.0): an entry of a list of
// strings above 512 bytes is left out now (the fields UserRoles, and Delegation as class:subject);
// and a value above 256 bytes in a protected key that is no name.
// The pool's 1,001-character text is such an entry. No other field is excepted: every other text of the pool
// is under every limit, and a record that differs for another reason still fails the comparison.
func diffEventLongEntry(ev Event) bool {
	for _, r := range ev.UserRoles {
		if len(r) > 512 {
			return true
		}
	}
	for _, l := range ev.Delegation {
		if len(string(l.Class))+1+len(l.Subject) > 512 {
			return true
		}
	}
	// the second named exception (v0.33.0): a value above 256 bytes in a protected key that is no
	// name (the action, the verb, the outcome, the actor class, the record's own ids and the parts
	// of the object's reference) is cut now, and a protected value of a format that is compared as a
	// whole is left out. Written with field names, so this file compiles against older tags.
	for _, v := range []string{ev.Action, ev.Verb, ev.Outcome, string(ev.ActorClass), ev.RequestID, ev.RecordPhase, ev.Group, ev.Version,
		ev.Resource, ev.Subresource, ev.Kind, ev.Namespace, ev.ObjectUID, ev.Container} {
		if len(v) > 256 {
			return true
		}
	}
	return false
}

// diffWithoutOwnScope takes out of an Emit record exactly the one line v0.33.0
// adds on its own: krateo.audit.object_ref.scope=namespaced, written where the
// record has a namespace. Any other line, and the key with any other value or
// on a record without a namespace, stays and is compared. Written with names,
// so this file compiles against older tags.
func diffWithoutOwnScope(lines []string) []string {
	hasNamespace := slices.ContainsFunc(lines, func(l string) bool { return strings.HasPrefix(l, "k8s.namespace.name=") })
	if !hasNamespace {
		return lines
	}
	return slices.DeleteFunc(slices.Clone(lines), func(l string) bool { return l == "krateo.audit.object_ref.scope=namespaced" })
}
