package audit

import (
	"github.com/krateo-platformops/audit/internal/record"
)

// The krateo.action literals of ending and restoring a person's access, and of
// a refused read of a person or of the list of people (v0.37.0), the action
// writer's. Each change is an intent and a result, or one
// denied result, sharing krateo.audit.request_id, as the group actions are. The
// person is krateo.audit.affected_user.uid and krateo.audit.affected_user.name.
const (
	// ActionUserDeactivate: a person's access was ended.
	ActionUserDeactivate = "user.deactivate"
	// ActionUserReactivate: a person's access was restored.
	ActionUserReactivate = "user.reactivate"
	// ActionUserRead: a read of a person, or of the list of people, was refused.
	// Only a refusal is recorded: a successful read is not, on purpose, so the
	// record is outcome denied and phase result. For one person it carries
	// krateo.audit.affected_user.uid when it is known, never a name; a listing
	// names nobody, and nothing marks that. The id can come from the request, so
	// it is written only when it is a UUID (ValidUUID): Emit leaves any other
	// value out.
	ActionUserRead = "user.read"
)

// MarkerAffectedUserName is the marker of a user.deactivate or a
// user.reactivate that names no platform name (v0.37.0): none exists yet, or it
// could not be found out. Emit writes it when Event.AffectedUser is empty and
// the refusal, if any, did not come before the person was looked up.
const MarkerAffectedUserName = "affected_user_name"

// MarkerAffectedUserUID is the marker of a record whose person's id is not
// there: a controller's membership.leave, and (v0.37.0) an action writer's
// user.deactivate or user.reactivate refused with state_conflict or
// protection_unknown: the account is gone, or could not be read.
const MarkerAffectedUserUID = "affected_user_uid"

var userAccessActions = []string{ActionUserDeactivate, ActionUserReactivate}

// UserAccessActions returns the actions of ending and restoring a person's
// access, user.deactivate and user.reactivate (v0.37.0).
func UserAccessActions() []string { return append([]string(nil), userAccessActions...) }

// userAccessReasons are the denial reasons of the two actions alone.
var userAccessReasons = []string{DenialReasonOwnAccess, DenialReasonLastAdministrator, DenialReasonAccountProtected,
	DenialReasonProtectionUnknown, DenialReasonStateConflict}

// UserAccessReasons returns the five denial reasons that belong to
// user.deactivate and user.reactivate alone (v0.37.0): Check reports them as
// unexpected on any other action. The two actions also take the six reasons
// of ReasonsBeforePersonLookup.
func UserAccessReasons() []string { return append([]string(nil), userAccessReasons...) }

// uidUnknownReasons are the denial reasons on which the id may be absent and
// marked: the account may be gone, or could not be read.
var uidUnknownReasons = []string{DenialReasonStateConflict, DenialReasonProtectionUnknown}

// reasonsBeforePersonLookup are the five of reasonsExcusingGroup, and
// subject_not_a_person.
var reasonsBeforePersonLookup = append(append([]string(nil), reasonsExcusingGroup...), DenialReasonSubjectNotAPerson)

// ReasonsBeforePersonLookup returns the six denial reasons of a refusal made
// before the person was looked up (v0.37.0). On user.deactivate and
// user.reactivate krateo.audit.affected_user.uid and .name are then optional,
// and nothing marks their absence. They are also the reasons of user.read.
// subject_not_a_person is not one of a group action's.
func ReasonsBeforePersonLookup() []string {
	return append([]string(nil), reasonsBeforePersonLookup...)
}

// groupOnlyReasons are the denial reasons about a group, which say nothing about
// a person's access.
var groupOnlyReasons = []string{DenialReasonGroupProtected, DenialReasonGroupDeclared, DenialReasonGroupInUse,
	DenialReasonGroupTooLarge, DenialReasonGroupChanged}

// GroupOnlyReasons returns the denial reasons that Check reports as unexpected
// on user.deactivate, user.reactivate and user.read (v0.37.0): they are about a
// group.
func GroupOnlyReasons() []string { return append([]string(nil), groupOnlyReasons...) }

func userAccessAction(present *record.Record) bool { return actionIs(present, userAccessActions...) }

// userAccessPerson is the condition user_access_person: the record is of one of
// the two actions, and not of a refusal made before the person was looked up.
func userAccessPerson(present *record.Record) bool {
	return userAccessAction(present) && !containsStr(reasonsBeforePersonLookup, strOf(present, KeyDenialReason))
}

// userAccessReasonMismatch is the condition user_access_reason_mismatch.
func userAccessReasonMismatch(present *record.Record) bool {
	reason := strOf(present, KeyDenialReason)
	read, change := actionIs(present, ActionUserRead), userAccessAction(present)
	switch {
	case containsStr(userAccessReasons, reason):
		return !change
	case reason == DenialReasonSubjectNotAPerson:
		return !read && !change
	}
	return (read || change) && containsStr(groupOnlyReasons, reason)
}

// userReadUIDMalformed is the condition user_read_uid_malformed.
func userReadUIDMalformed(present *record.Record) bool {
	uid := strOf(present, KeyAffectedUserUID)
	return actionIs(present, ActionUserRead) && uid != "" && !ValidUUID(uid)
}

// ownAccessRefused reports whether the record is of a change of the actor's own
// access that was refused for that reason: the one record of the two actions on
// which the affected user may be the actor. The exception is the action writer's
// alone: the caller asks for the writer.
func ownAccessRefused(present *record.Record) bool {
	return userAccessAction(present) && strOf(present, KeyOutcome) == OutcomeDenied && strOf(present, KeyDenialReason) == DenialReasonOwnAccess
}

// markableHere reports whether requirement r lets its writer name the key's
// marker on this record (Requirement.MarkableWhen).
func markableHere(r Requirement, present *record.Record) bool {
	if r.MarkableWhen == "" {
		return true
	}
	holds, _ := evalCondition(r.MarkableWhen, present)
	return holds
}

// dropMarkersOutOfPlace takes out of marked every marker writer w may not name
// on this record, so that it excuses nothing, and reports whether there was one.
func dropMarkersOutOfPlace(marked map[string]bool, w Writer, present *record.Record) bool {
	found := false
	for m := range marked {
		k, ok := markerKey[m]
		if !ok || markableHere(schemaKeys[schemaIndex[k]].Writers[w], present) {
			continue
		}
		delete(marked, m)
		found = true
	}
	return found
}
