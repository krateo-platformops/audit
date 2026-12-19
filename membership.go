package audit

// The krateo.action literals of a membership change (unreleased,
// identity-lifecycle#100). They are generic: any writer that adds a user to
// a group or removes one from it may use them, whatever the system that
// holds the group. The schema holds them through the condition
// membership_change, which governs krateo.audit.membership.group: the key is
// written only on these two actions and required on them.
const (
	// ActionMembershipJoin: a user was added to a group.
	ActionMembershipJoin = "membership.join"
	// ActionMembershipLeave: a user was removed from a group.
	ActionMembershipLeave = "membership.leave"
)
