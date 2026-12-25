package audit

import "github.com/krateo-platformops/audit/internal/record"

// The krateo.action literals of a membership change (v0.21.0,
// identity-lifecycle#100). They are generic: any writer that adds a user to
// a group or removes one from it may use them, whatever the system that
// holds the group. The schema holds them through the condition
// membership_change, which governs krateo.audit.membership.group: the key is
// allowed only on these two actions, and optional on them.
const (
	// ActionMembershipJoin: a user was added to a group.
	ActionMembershipJoin = "membership.join"
	// ActionMembershipLeave: a user was removed from a group.
	ActionMembershipLeave = "membership.leave"
	// ActionMembershipBaseline (v0.34.0, the controller writer's): the members of a group at a
	// point in time, never a membership.join. One record per person and group
	// (krateo.audit.membership.group, affected_user, krateo.audit.group.member_count), one
	// record for an empty group (member_count 0, no person), one shared krateo.audit.request_id
	// for the whole list, and a closing record with no group and no person that carries
	// krateo.audit.baseline.groups. That a list is complete is a rule of the query.
	ActionMembershipBaseline = "membership.baseline"
	// ActionMembershipRequest (v0.34.0, the controller writer's): the controller created the
	// GroupMembership object, after an invitation or an approved access request. The object is
	// not yet a membership: membership.join stays the record that it took effect. A result
	// only, written after the create call answered. The record names the object
	// (krateo.audit.object_ref.*, its uid on a success), the group and the person, the origin
	// (invitation or access_request, with its reference) and the object the controller
	// reconciled (krateo.audit.cause_ref.*, with its generation). krateo.audit.verb is create.
	ActionMembershipRequest = "membership.request"
	// ActionMembershipWithdraw (v0.34.0, the controller writer's): the controller deleted the
	// GroupMembership object. Same keys as membership.request; krateo.audit.verb is delete.
	ActionMembershipWithdraw = "membership.withdraw"
	// ActionAccessRequestExpire (v0.34.0, the controller writer's): an access request ran out
	// of time and was closed by the controller. The person it was for is the affected user
	// (krateo.audit.affected_user.name), required.
	ActionAccessRequestExpire = "accessrequest.expire"
	// ActionUserDelete (v0.34.0, the controller writer's): a user was deleted. The person is
	// the affected user, required, and the record names the object the controller reconciled
	// (krateo.audit.cause_ref.*), required.
	ActionUserDelete = "user.delete"
)

// membershipObjectActions are the two actions of the GroupMembership object itself (v0.34.0).
var membershipObjectActions = []string{ActionMembershipRequest, ActionMembershipWithdraw}

// MembershipObjectActions returns the actions of the GroupMembership object, membership.request
// and membership.withdraw.
func MembershipObjectActions() []string { return append([]string(nil), membershipObjectActions...) }

// membershipObjectStep reports whether the record is of the GroupMembership object.
func membershipObjectStep(present *record.Record) bool {
	return actionIs(present, membershipObjectActions...)
}

// membershipObjectVerbWrong reports whether the verb of a membership.request is not create, or
// the verb of a membership.withdraw is not delete. An absent verb is no contradiction.
func membershipObjectVerbWrong(present *record.Record) bool {
	v := strOf(present, KeyVerb)
	if v == "" {
		return false
	}
	return actionIs(present, ActionMembershipRequest) && v != "create" || actionIs(present, ActionMembershipWithdraw) && v != "delete"
}
