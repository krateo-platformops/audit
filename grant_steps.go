package audit

import (
	"crypto/sha256"
	"encoding/base64"
	"slices"
	"strings"
	"time"

	"github.com/krateo-platformops/audit/internal/record"
)

// The steps of an emergency-access grant (v0.32.0), the controller writer's:
// one record per step, phase result, outcome success when the step took effect
// (a step that failed is a failure record of the same action). The actor is
// the controller's own service account (class controller), the person the
// grant is for is krateo.audit.affected_user.name, the person who did the step
// is krateo.audit.acted_by.name with its source. The object is the Grant
// (krateo.audit.object_ref: api group breakglass.krateo.io, resource grants,
// name and uid). The retention class of the five actions is class A, decided
// where records are stored, by the action name.
const (
	ActionGrantRequest = "grant.request"
	ActionGrantApprove = "grant.approve"
	ActionGrantDeny    = "grant.deny"
	ActionGrantRevoke  = "grant.revoke"
	ActionGrantExpire  = "grant.expire"

	// GrantAPIGroup and GrantResource are the object of every grant step.
	GrantAPIGroup = "breakglass.krateo.io"
	GrantResource = "grants"

	// ActedBySourceAdmission: an admission policy guarantees that the name is
	// the signed-in user who wrote it. ActedBySourceObjectStatus: the program
	// read it from the object; nobody verified it.
	ActedBySourceAdmission    = "admission"
	ActedBySourceObjectStatus = "object_status"

	// GrantScopeView and GrantScopeChange are the values of krateo.audit.grant.scope.
	GrantScopeView   = "view"
	GrantScopeChange = "change"
)

// GrantActions returns the five actions of a grant's life, in the order of a
// grant's life (v0.32.0).
func GrantActions() []string { return slices.Clone(GrantStepActions) }

// grantTimesActions are the steps that may carry krateo.audit.grant.not_before
// and expires_at: the others (request, deny) never grant a period.
var grantTimesActions = []string{ActionGrantApprove, ActionGrantRevoke, ActionGrantExpire}

// GrantTimesActions returns the actions that may carry the period of a grant.
func GrantTimesActions() []string { return slices.Clone(grantTimesActions) }

var (
	actedBySources = []string{ActedBySourceAdmission, ActedBySourceObjectStatus}
	grantScopes    = []string{GrantScopeView, GrantScopeChange}
)

// GrantRequestID is the krateo.audit.request_id of every record of the grant
// whose uid is uid: the base64url encoding, without padding, of the first 16
// bytes of SHA-256("grant:" + uid). All steps of one grant share it, which
// joins the chain; with record_phase result the RecordKey (request_id, phase,
// action, the person's uid) is equal for a repeat of a step and different for
// each step. Emit sets it from ObjectUID on a grant step, so a writer does not
// build it by hand.
func GrantRequestID(uid string) string {
	sum := sha256.Sum256([]byte("grant:" + uid))
	return base64.RawURLEncoding.EncodeToString(sum[:16])
}

// FormatGrantTime renders a time as krateo.audit.grant.not_before and
// expires_at are written: RFC 3339 with fractional seconds, in UTC.
func FormatGrantTime(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

func grantStep(present *record.Record) bool { return actionIs(present, GrantStepActions...) }

// grantPersonStep is condition grant_person_step: grant.request, grant.approve or grant.deny, the steps a
// person did (a name is required, or marked acted_by_name when it is not known).
func grantPersonStep(present *record.Record) bool {
	return actionIs(present, ActionGrantRequest, ActionGrantApprove, ActionGrantDeny)
}

// actedByMarked reports whether krateo.audit.incomplete names acted_by_name.
func actedByMarked(present *record.Record) bool {
	return slices.Contains(strings.Split(strOf(present, KeyIncomplete), ","), MarkerActedByName)
}

// MarkerActedByName is the marker that says the person who did a step is not known (krateo.audit.incomplete).
const MarkerActedByName = "acted_by_name"

// grantTimesUnpaired is condition grant_times_unpaired: exactly one of
// not_before and expires_at is present.
func grantTimesUnpaired(present *record.Record) bool {
	_, a := present.Get(KeyGrantNotBefore)
	_, b := present.Get(KeyGrantExpiresAt)
	return a != b
}

// grantObjectMismatch is condition grant_object_mismatch: a grant step whose
// object names another api group or another resource than the Grant's.
func grantObjectMismatch(present *record.Record) bool {
	if !grantStep(present) {
		return false
	}
	g, r := strOf(present, KeyObjectAPIGroup), strOf(present, KeyObjectResource)
	return g != "" && g != GrantAPIGroup || r != "" && r != GrantResource
}

// grantRequestIDMismatch is condition grant_request_id_mismatch: a grant step
// that names the Grant's uid and a request id other than the one of that uid.
func grantRequestIDMismatch(present *record.Record) bool {
	uid, id := strOf(present, KeyObjectUID), strOf(present, KeyRequestID)
	return grantStep(present) && uid != "" && id != "" && id != GrantRequestID(uid)
}

// grantPhaseMismatch is condition grant_phase_mismatch: a grant step whose
// phase is not result.
func grantPhaseMismatch(present *record.Record) bool {
	p := strOf(present, KeyRecordPhase)
	return grantStep(present) && p != "" && p != RecordPhaseResult
}
