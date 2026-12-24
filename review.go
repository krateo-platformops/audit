package audit

import (
	"go.opentelemetry.io/otel/attribute"

	"github.com/krateo-platformops/audit/internal/record"
)

// The decision of an access review and the marking of a person's namespace
// (v0.30.0), both the controller writer's.

// ActionCampaignDecide is the krateo.action of one decision of an access
// review: the binding is the object (krateo.audit.object_ref), the person whose
// access is concerned is krateo.audit.affected_user.name, and
// krateo.audit.review.decision (keep or revoke) with
// krateo.audit.review.decided_by (person, deadline or person_unattested) say
// what was decided and by whom. The actor and the cause follow decided_by:
//
//   - person: attested at admission; the actor is that person (class human);
//     krateo.audit.asserted.cause_ref names the AccessReviewDecision.
//   - deadline: the program decided at the end of the campaign; the actor is
//     the program's service account (class controller); the cause names the
//     AccessReviewCampaign.
//   - person_unattested: the decision was written into the campaign itself;
//     the actor is the program's service account (class controller); the cause
//     is the campaign; the name someone claimed is not written anywhere in the
//     record.
//
// Check requires the class human for person and controller for the other two.
// That the cause names the right kind of object is not something the library
// can check: the writer sets it, and its tests say it.
const ActionCampaignDecide = "campaign.decide"

// ActionAccessMarkSet and ActionAccessMarkRemove: the namespace of a person
// was marked as without access, or the mark was removed. The object is the
// namespace, krateo.audit.affected_user.name the person (required), and the
// cause the UserLifecycle object. One record per real change, not per pass of
// the controller.
const (
	ActionAccessMarkSet    = "access.mark.set"
	ActionAccessMarkRemove = "access.mark.remove"
)

// ReviewActions returns campaign.decide (v0.30.0).
func ReviewActions() []string { return []string{ActionCampaignDecide} }

// AccessMarkActions returns access.mark.set and access.mark.remove (v0.30.0).
func AccessMarkActions() []string {
	return []string{ActionAccessMarkSet, ActionAccessMarkRemove}
}

// reviewKeys are the keys of ActionCampaignDecide: only the controller writer
// has them, and Emit drops them for any other declared writer.
var reviewKeys = map[string]bool{KeyReviewDecision: true, KeyReviewDecidedBy: true, KeyReviewSubjectKind: true, KeyReviewSubjectName: true, KeyReviewSubjectNamespace: true, KeyReviewCampaign: true, KeyReviewDecidedAt: true}

var (
	reviewDecisions    = []string{"keep", "revoke"}
	reviewDecidedBys   = []string{"person", "deadline", "person_unattested"}
	reviewSubjectKinds = []string{"User", "Group", "ServiceAccount"}
	reviewRoleKinds    = []string{"ClusterRole", "Role"}
)

// reviewActorMismatch is the condition review_actor_mismatch: on a decision,
// decided_by person with an actor class other than human, or deadline or
// person_unattested with one other than controller. False while decided_by or
// the class is absent or not a string: the absent key is reported as missing.
func reviewActorMismatch(present *record.Record) bool {
	if actionIs(present, ActionAuditGap) {
		return true // the record of a gap names no actor: the class is not required (v0.34.0)
	}
	if grantStep(present) {
		// v0.32.0: the actor of a grant step is the program's service account.
		c := strOf(present, KeyActorClass)
		return c != "" && c != string(ClassController)
	}
	if !actionIs(present, ActionCampaignDecide) {
		return false
	}
	by, ok := present.Get(KeyReviewDecidedBy)
	class, ok2 := present.Get(KeyActorClass)
	if !ok || !ok2 || by.Type() != attribute.STRING || class.Type() != attribute.STRING {
		return false
	}
	switch by.AsString() {
	case "person":
		return class.AsString() != string(ClassHuman)
	case "deadline", "person_unattested":
		return class.AsString() != string(ClassController)
	}
	return false
}

// reviewSubjectKind returns the value of krateo.audit.review.subject_kind when
// the record is a decision and the key is a string ("" otherwise).
func reviewSubjectKind(present *record.Record) string {
	if !actionIs(present, ActionCampaignDecide) {
		return ""
	}
	v, ok := present.Get(KeyReviewSubjectKind)
	if !ok || v.Type() != attribute.STRING {
		return ""
	}
	return v.AsString()
}

// reviewPersonUnexpected is the condition review_person_unexpected: on a
// decision, a person named for a subject that is not a User, or a person whose
// name differs from the subject's. False while the kind is absent.
func reviewPersonUnexpected(present *record.Record) bool {
	kind := reviewSubjectKind(present)
	switch kind {
	case "":
		return false
	case "User":
		p, ok := present.Get(KeyAffectedUser)
		n, ok2 := present.Get(KeyReviewSubjectName)
		return ok && ok2 && p.Type() == attribute.STRING && n.Type() == attribute.STRING && p.AsString() != n.AsString()
	}
	return true
}

// reviewDecidedBy returns the value of krateo.audit.review.decided_by when the
// record is a decision and the key is a string ("" otherwise).
func reviewDecidedBy(present *record.Record) string {
	if !actionIs(present, ActionCampaignDecide) {
		return ""
	}
	return strOf(present, KeyReviewDecidedBy)
}

// personNamed is the condition person_named.
func personNamed(present *record.Record) bool {
	return actionIs(present, ActionAccessMarkSet, ActionAccessMarkRemove, ActionAccessRequestExpire, ActionUserDelete) || membershipObjectStep(present) || reviewSubjectKind(present) == "User" || grantStep(present) || accessPersonRecipient(present)
}
