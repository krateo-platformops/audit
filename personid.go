package audit

import (
	"slices"

	"github.com/krateo-platformops/audit/internal/record"
)

// The krateo.action literals of a controller's deletion of records after a period
// (v0.38.0). Each is an intent and a result that share Event.RequestID; the
// object is the Kubernetes object that is deleted, by its uid
// (Event.ObjectUID). Event.AffectedUserUID is optional, as PersonIDActions says.
const (
	// ActionAccountInvitationRetentionDelete: the AccountInvitation object.
	ActionAccountInvitationRetentionDelete = "accountinvitation.retention_delete"
	// ActionUserLifecycleRetentionDelete: the UserLifecycle object.
	ActionUserLifecycleRetentionDelete = "userlifecycle.retention_delete"
)

// personIDActions are the controller writer's actions on which
// krateo.audit.affected_user.uid is optional and only ever a UUID.
var personIDActions = []string{"deactivate.user", "reactivate.user", "session.logout", "revoke.client_grant",
	ActionAccountInvitationRetentionDelete, ActionUserLifecycleRetentionDelete}

// PersonIDActions returns the controller writer's actions on which
// Event.AffectedUserUID is optional and only ever a UUID (v0.38.0): the id the
// writer noted from its own lookup of the person. It is left empty while none is
// noted, so on a refusal made before the lookup too, and nothing marks that. Emit
// leaves any other text out, with no mark, and Check reports it as unexpected: a
// name or an address is never an id.
func PersonIDActions() []string { return slices.Clone(personIDActions) }

// personIDAllowed is the part of the condition affected_uid_allowed on these
// actions: the record's id is a UUID.
func personIDAllowed(present *record.Record) bool {
	return actionIs(present, personIDActions...) && ValidUUID(strOf(present, KeyAffectedUserUID))
}

// personIDLeftOut reports whether Emit leaves Event.AffectedUserUID out because
// of its form, on one of these actions.
func personIDLeftOut(ev Event) bool {
	return slices.Contains(personIDActions, ev.Action) && !ValidUUID(ev.AffectedUserUID)
}
