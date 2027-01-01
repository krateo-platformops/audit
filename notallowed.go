package audit

import (
	"context"
	"log/slog"
	"slices"
	"sync"
	"sync/atomic"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/krateo-platformops/audit/internal/record"
)

// MetricNotAllowed counts the records a writer that is not strict wrote with a
// combination its rules do not allow (v0.33.0): a denial reason on an action
// that may not carry it, or a key outside the condition it may be written
// under. Until then only Check said so, and only where somebody ran it. The
// record is unchanged and always written; nothing is added to it.
//
// Attributes, all from fixed lists and never a value of the record:
//
//	kind:   reason_off_action | unexpected_key
//	action: a known action, else "other"
//	reason: a known denial reason, else "other" (empty when the record has none)
//	key:    only on unexpected_key, and only a key of the schema
//
// The strict writers (pam, identity_provider) refuse such a record in
// EmitChecked and are not counted here.
const MetricNotAllowed = "krateo.audit.records.not_allowed"

// The kinds of MetricNotAllowed.
const (
	NotAllowedReasonOffAction = "reason_off_action"
	NotAllowedUnexpectedKey   = "unexpected_key"
)

// notAllowedActions are the actions the library knows by name and that no
// closed list of a writer holds: the request writer's (snowplow's calls and
// authn's), the action writer's and the controller writer's. A test reads
// every Action constant and every action the generator documents and fails when
// one is missing here, so a new action cannot become "other" unseen.
var notAllowedActions = []string{
	"call", "call.dryRun", "export", "debug.shadowParity", "restaction", "restaction.dryRun", "restaction.evaluate",
	"helm.install", "helm.upgrade", "helm.reconcile", "helm.rollback", "helm.uninstall",
	"campaign.decide", "access.mark.set", "access.mark.remove",
	"rbac.apply", "rbac.delete", "secret.apply", "authn.mapping.apply", "composition.mirror", "composition.hub.delete", "composition.migrate",
	"authn.username.check", "authn.username.lookup", "authn.logout", "authn.username.move", "authn.username.retire", "audit.compare", "audit.gap", "audit.test",
	"deactivate.user", "reactivate.user", "session.logout", "revoke.client_grant",
}

// notAllowedConstants are the Action constants of the package.
var notAllowedConstants = []string{
	ActionCRMRequestCopy,
	ActionMembershipBaseline,
	ActionAccessRequestExpire,
	ActionAccessRequestDecision,
	ActionUserDelete,
	ActionUserDeactivate,
	ActionUserReactivate,
	ActionUserDeletionRequest,
	ActionUserDeletionWithdraw,
	ActionAccountInvitationRetentionDelete,
	ActionUserLifecycleRetentionDelete,
	ActionUserRead,
	ActionMembershipRequest,
	ActionMembershipWithdraw,
	ActionConsentRecord,
	ActionConsentWithdraw,
	ActionCRMOutcomeUpdate,
	ActionCRMNewsletterSubscribe,
	ActionAccessRequestCRMCleanup,
	ActionGrantRequest,
	ActionGrantApprove,
	ActionGrantDeny,
	ActionGrantRevoke,
	ActionGrantExpire,
	ActionGrantExchange,
	ActionTokenExchange,
	ActionGroupCreate,
	ActionGroupDescribe,
	ActionGroupRead,
	ActionGroupDelete,
	ActionIDPSignin,
	ActionIDPSignout,
	ActionIDPCredentialSet,
	ActionIDPCredentialRemoved,
	ActionIDPResetRequested,
	ActionIDPEmailChanged,
	ActionIDPEmailVerified,
	ActionIDPProfileChanged,
	ActionIDPSetupLinkUsed,
	ActionIDPProviderLinked,
	ActionIDPProviderUnlinked,
	ActionIDPAccountCreated,
	ActionIDPAccountImpersonated,
	ActionIDPAdminCreate,
	ActionIDPAdminUpdate,
	ActionIDPAdminDelete,
	ActionIDPAdminAction,
	ActionMembershipJoin,
	ActionMembershipLeave,
	ActionPAMRequest,
	ActionPAMStream,
	ActionPAMReplay,
	ActionPAMReplayList,
	ActionAccessMarkSet,
	ActionAccessMarkRemove,
	ActionAuthnSessionEnd,
	ActionAuthnSessionUnblock,
	ActionAuthnLoginBasic,
	ActionAuthnLoginLDAP,
	ActionAuthnLoginOIDC,
	ActionAuthnLoginOAuth,
	ActionAuthnLoginServiceAccount,
	ActionAuthnStepupOIDC,
	ActionAuthnUsernameReserve,
	ActionAuthnUsernameRelease,
}

// notAllowedOther is the label of an action or a reason that is not in the
// fixed lists: the raw value is never used as a label.
const notAllowedOther = "other"

// notAllowedWarnLimit bounds the combinations that get a log line: after it
// only the counter counts.
const notAllowedWarnLimit = 256

// WithoutNotAllowedReport switches off the counter MetricNotAllowed and its
// log lines. The report is on by default. It changes nothing on the record.
func WithoutNotAllowedReport() Option {
	return func(o *options) { o.noNotAllowed = true }
}

var (
	notAllowedLists   sync.Once
	knownActionSet    map[string]bool
	knownReasonSet    map[string]bool
	notAllowedWarned  sync.Map
	notAllowedWarnedN atomic.Int32
)

func loadNotAllowedLists() {
	knownActionSet = map[string]bool{}
	knownReasonSet = map[string]bool{}
	for _, acts := range schemaWriterActions {
		for _, a := range acts {
			knownActionSet[a] = true
		}
	}
	for _, a := range slices.Concat(notAllowedActions, notAllowedConstants) {
		knownActionSet[a] = true
	}
	for i := range schemaKeys {
		for _, w := range schemaWriters {
			for a := range schemaKeys[i].Writers[w].ActionValues {
				knownActionSet[a] = true
			}
		}
	}
	for _, r := range boundReasons {
		for _, a := range ReasonActions(r) {
			knownActionSet[a] = true
		}
		knownReasonSet[r] = true
	}
	if i, ok := schemaIndex[KeyDenialReason]; ok {
		spec := &schemaKeys[i]
		for _, v := range spec.Values {
			knownReasonSet[v] = true
		}
		for _, w := range schemaWriters {
			for _, v := range spec.Writers[w].Values {
				knownReasonSet[v] = true
			}
		}
	}
}

func notAllowedLabel(set map[string]bool, v string) string {
	if v == "" || set[v] {
		return v
	}
	return notAllowedOther
}

// notAllowedFinding is one key a record carries outside the condition its
// writer may write it under: what Check reports as ReasonUnexpected, and the
// same key. kind is reason_off_action for the denial reason, unexpected_key
// for any other.
type notAllowedFinding struct{ kind, key string }

// notAllowedFindings is the rule of the report, and it is Check's own rule for
// ReasonUnexpected (the key's only_when and not_when, and its writer's), read
// over the keys the record has. It allocates only when a key has a rule to
// evaluate, and it reads attrs without changing them.
func notAllowedFindings(w Writer, attrs []attribute.KeyValue) []notAllowedFinding {
	var view *record.Record
	var out []notAllowedFinding
	for i, kv := range attrs {
		k := string(kv.Key)
		si, ok := schemaIndex[k]
		if !ok {
			continue
		}
		spec := &schemaKeys[si]
		r := spec.Writers[w]
		if spec.OnlyWhen == "" && spec.NotWhen == "" && r.OnlyWhen == "" && r.NotWhen == "" {
			continue
		}
		if slices.ContainsFunc(attrs[:i], func(o attribute.KeyValue) bool { return o.Key == kv.Key }) {
			continue // a repeated key: the first one counts, as in Check
		}
		if view == nil {
			m := make(map[string]attribute.Value, len(attrs))
			for _, o := range attrs {
				if _, dup := m[string(o.Key)]; !dup {
					m[string(o.Key)] = o.Value
				}
			}
			view = record.New(m)
		}
		if unexpected(spec, view) || unexpectedFor(r, view) {
			kind := NotAllowedUnexpectedKey
			if k == KeyDenialReason {
				kind = NotAllowedReasonOffAction
			}
			out = append(out, notAllowedFinding{kind, k})
		}
	}
	return out
}

// reportNotAllowed counts, and logs once per combination, what a non-strict
// declared writer wrote that its rules do not allow. It changes nothing.
func (e *Emitter) reportNotAllowed(ctx context.Context, attrs []attribute.KeyValue) {
	if e.notAllowed == nil || e.writer == "" || StrictEmit(e.writer) {
		return
	}
	found := notAllowedFindings(e.writer, attrs)
	if len(found) == 0 {
		return
	}
	var action, reason string
	for _, kv := range attrs {
		switch string(kv.Key) {
		case KeyAction:
			action = kv.Value.AsString()
		case KeyDenialReason:
			reason = kv.Value.AsString()
		}
	}
	notAllowedLists.Do(loadNotAllowedLists)
	a, r := notAllowedLabel(knownActionSet, action), notAllowedLabel(knownReasonSet, reason)
	for _, f := range found {
		key := f.key
		if f.kind == NotAllowedReasonOffAction {
			key = ""
		}
		e.countNotAllowed(ctx, f.kind, a, r, key)
	}
}

func (e *Emitter) countNotAllowed(ctx context.Context, kind, action, reason, key string) {
	as := []attribute.KeyValue{attribute.String("kind", kind), attribute.String("action", action), attribute.String("reason", reason)}
	if key != "" {
		as = append(as, attribute.String("key", key))
	}
	e.notAllowed.Add(ctx, 1, metric.WithAttributes(as...))
	id := kind + "|" + action + "|" + reason + "|" + key
	if _, seen := notAllowedWarned.Load(id); seen || notAllowedWarnedN.Load() >= notAllowedWarnLimit {
		return
	}
	if _, loaded := notAllowedWarned.LoadOrStore(id, struct{}{}); loaded {
		return
	}
	notAllowedWarnedN.Add(1)
	slog.Warn("audit: a record was written with a combination its writer's rules do not allow; the record is unchanged and was written; every one is counted under "+MetricNotAllowed,
		"writer", string(e.writer), "kind", kind, "action", action, "reason", reason, "key", key)
}

// resetNotAllowedWarned is for tests: the log lines are once per process.
func resetNotAllowedWarned() {
	notAllowedWarned.Range(func(k, _ any) bool { notAllowedWarned.Delete(k); return true })
	notAllowedWarnedN.Store(0)
}
