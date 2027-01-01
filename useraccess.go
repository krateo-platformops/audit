package audit

import (
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"go.opentelemetry.io/otel/attribute"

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
	// ActionUserDeletionRequest: the records of a person were put down for
	// deletion after a period (v0.38.0). Written as user.deactivate is.
	ActionUserDeletionRequest = "user.deletion_request"
	// ActionUserDeletionWithdraw: that request was taken back (v0.38.0); it
	// restores no access, user.reactivate does. Written as user.deactivate is.
	ActionUserDeletionWithdraw = "user.deletion_withdraw"
	// ActionUserRead: a read of a person, or of the list of people, was refused.
	// Only a refusal is recorded: a successful read is not, on purpose, so the
	// record is outcome denied and phase result. For one person it carries
	// krateo.audit.affected_user.uid when it is known, never a name; a listing
	// names nobody, and nothing marks that. The id can come from the request, so
	// it is written only when it is a UUID (ValidUUID). The record
	// carries the keys of EarlyRefusalKeys and no other. Emit leaves any other
	// key or value out, marks the record MarkerRefusedValue when it could name a
	// person, and builds the
	// LogRecord body from the record: Event.Message is not used.
	ActionUserRead = "user.read"
)

// MarkerAffectedUserName is the marker of a user.deactivate or a
// user.reactivate that names no platform name (v0.37.0): none exists yet, or it
// could not be found out. Emit writes it when Event.AffectedUser is empty and
// the record shows that the person was looked up (the condition
// user_access_person). On an account or administrator action of the
// identity_provider writer (v0.39.0) it says that the name of the person in
// krateo.audit.affected_user.uid was looked up and not found
// (Event.IdentityProvider.AffectedUserNameUnknown).
const MarkerAffectedUserName = "affected_user_name"

// MarkerAffectedUserUID is the marker of a record whose person's id is not
// there: a controller's membership.leave, and (v0.37.0) an action writer's
// user.deactivate or user.reactivate refused with state_conflict or
// protection_unknown: the account is gone, or could not be read.
const MarkerAffectedUserUID = "affected_user_uid"

var userAccessActions = []string{ActionUserDeactivate, ActionUserReactivate, ActionUserDeletionRequest, ActionUserDeletionWithdraw}

// UserAccessActions returns the actions of ending and restoring a person's
// access, user.deactivate and user.reactivate (v0.37.0), and, under the same
// rules, user.deletion_request and user.deletion_withdraw (v0.38.0): what this
// package says of user.deactivate holds for all four.
func UserAccessActions() []string { return append([]string(nil), userAccessActions...) }

// userAccessReasons are the denial reasons of these actions alone.
var userAccessReasons = []string{DenialReasonOwnAccess, DenialReasonLastAdministrator, DenialReasonAccountProtected,
	DenialReasonProtectionUnknown, DenialReasonStateConflict}

// UserAccessReasons returns the five denial reasons that belong to the actions
// of UserAccessActions alone (v0.37.0): Check reports them as
// unexpected on any other action. These actions also take the six reasons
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
// user.reactivate krateo.audit.affected_user.uid is then optional and always a
// UUID, krateo.audit.affected_user.name is never written, and nothing marks
// their absence; the record carries the keys of EarlyRefusalKeys and no other,
// as on user.read. They are also the reasons of user.read.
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
// these actions, and not of a refusal made before the person was looked up
// (person_from_request).
func userAccessPerson(present *record.Record) bool {
	return userAccessAction(present) && !personFromRequest(present)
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

// fromRequest reports whether a record of this action, phase, outcome and denial
// reason is written in the short form (EarlyRefusalKeys), because what it says of
// the person can only come from the request: every user.read, and a
// user.deactivate or user.reactivate unless the record shows that the person was
// looked up.
func fromRequest(action, phase, outcome, reason string) bool {
	if action == ActionUserRead {
		return true
	}
	return containsStr(userAccessActions, action) &&
		!lookedUp(phase, outcome, reason)
}

// lookedUp names the only records of user.deactivate and user.reactivate that
// are written in full: a change that was tried (no reason, or one of
// UserAccessReasons), a refusal with one of UserAccessReasons, and an intent,
// which has no outcome and no reason. Anything else, an outcome in another
// spelling included, is taken as made before anybody was looked up.
func lookedUp(phase, outcome, reason string) bool {
	switch outcome {
	case OutcomeSuccess, OutcomeFailure, OutcomeUnknown:
		return reason == "" || containsStr(userAccessReasons, reason)
	case OutcomeDenied:
		return containsStr(userAccessReasons, reason)
	case "":
		return reason == "" && phase == RecordPhaseIntent
	}
	return false
}

// personFromRequest is the condition person_from_request.
func personFromRequest(present *record.Record) bool {
	action, phase, outcome, reason := strOf(present, KeyAction), strOf(present, KeyRecordPhase), strOf(present, KeyOutcome), strOf(present, KeyDenialReason)
	if fromRequest(action, phase, outcome, reason) {
		return true
	}
	// A record that reads as a plain intent and is marked refused_value (v0.38.0):
	// Emit left an outcome or a reason out of it that is no word of its list, so it
	// was no plain intent.
	return containsStr(userAccessActions, action) && outcome == "" && refusedValueMarked(present)
}

// refusedValueMarked reports whether krateo.audit.incomplete lists refused_value.
func refusedValueMarked(present *record.Record) bool {
	return containsStr(strings.Split(strOf(present, KeyIncomplete), ","), MarkerRefusedValue)
}

// earlyRefusalKeys are the only keys of a record on which person_from_request
// holds, whatever its writer: set by the program itself, established about the
// person who asks, or of a form that no name, address or search text has
// (earlyRefusalForms). A key that is not here is left out by Emit and reported
// by Check, a key added to the schema later included.
var earlyRefusalKeys = []string{
	KeyEventName, KeySchemaVersion, KeyAction, KeyVerb, KeyRecordPhase, KeyOutcome, KeyDenialReason, KeyRequestID, KeyDryRun,
	KeyUserName, KeyUserRoles, KeyUserRolesCount, KeyActorClass, KeyOnBehalfOf, KeyDelegation,
	KeyImpersonatedUser, KeyImpersonatedRoles, KeyImpersonatedRolesCount,
	KeySourceIPs, KeyClaimedAddresses, KeyClientAddress, KeyRequestReceivedTime, KeyNoTraceContext,
	KeyServerAddress, KeyObjectAPIGroup, KeyObjectAPIVersion, KeyObjectResource, KeyObjectScope, KeyPreview, KeyObjectName, KeyObjectUID,
	KeyAffectedUserUID, KeyIncomplete, KeyLeftOutBytes,
	KeyLegacyOutcome, KeyLegacyEndUserID, KeyLegacyResourceGroup, KeyLegacyResourceVersion, KeyLegacyResourceResource, KeyLegacyResourceName, KeyLegacyObjectUID,
}

// EarlyRefusalKeys returns the only keys of a record of user.read, and of
// user.deactivate and user.reactivate unless the record shows that the person
// was looked up (v0.37.0, the condition person_from_request). Emit leaves every
// other key out, whichever writer is declared, or none, and marks the record MarkerRefusedValue
// when the value could name a person: the User-Agent, the HTTP method, session.id, a number,
// a yes or no, a time and a value of a list go without a mark. Check reports any of them
// as ReasonNotOnEarlyRefusal.
func EarlyRefusalKeys() []string { return append([]string(nil), earlyRefusalKeys...) }

// The forms of the object's type on such a record, as Kubernetes has them. A
// group has a dot; the core group is written by no key at all.
const (
	EarlyRefusalGroupPattern    = `[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?([.][a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?){1,8}`
	EarlyRefusalVersionPattern  = `v[0-9]{1,4}((alpha|beta)[0-9]{1,4})?`
	EarlyRefusalResourcePattern = `[a-z][a-z0-9-]{0,62}`
)

var (
	earlyGroupRe    = regexp.MustCompile("^" + EarlyRefusalGroupPattern + "$")
	earlyVersionRe  = regexp.MustCompile("^" + EarlyRefusalVersionPattern + "$")
	earlyResourceRe = regexp.MustCompile("^" + EarlyRefusalResourcePattern + "$")
)

// earlyRefusalForms are the keys of earlyRefusalKeys whose value has to have a
// form: read says whether the action is user.read, which names no object.
var earlyRefusalForms = map[string]func(value string, read bool) bool{
	KeyAffectedUserUID:        func(v string, _ bool) bool { return ValidUUID(v) },
	KeyObjectUID:              func(v string, _ bool) bool { return ValidUUID(v) },
	KeyLegacyObjectUID:        func(v string, _ bool) bool { return ValidUUID(v) },
	KeyObjectName:             func(v string, read bool) bool { return !read && ValidUUID(v) },
	KeyLegacyResourceName:     func(v string, read bool) bool { return !read && ValidUUID(v) },
	KeyObjectAPIGroup:         func(v string, _ bool) bool { return earlyGroupRe.MatchString(v) },
	KeyLegacyResourceGroup:    func(v string, _ bool) bool { return earlyGroupRe.MatchString(v) },
	KeyObjectAPIVersion:       func(v string, _ bool) bool { return earlyVersionRe.MatchString(v) },
	KeyLegacyResourceVersion:  func(v string, _ bool) bool { return earlyVersionRe.MatchString(v) },
	KeyObjectResource:         func(v string, _ bool) bool { return earlyResourceRe.MatchString(v) },
	KeyLegacyResourceResource: func(v string, _ bool) bool { return earlyResourceRe.MatchString(v) },
}

// isAddress reports whether s is an IP address, with or without a port, and
// nothing else (no zone, which can be any text).
func isAddress(s string) bool {
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Zone() == ""
	}
	a, err := netip.ParseAddrPort(s)
	return err == nil && a.Addr().Zone() == ""
}

// onEarlyRefusal reports whether a record on which person_from_request holds
// may carry the key with this value.
func onEarlyRefusal(k string, v attribute.Value, read bool) bool {
	if !containsStr(earlyRefusalKeys, k) {
		return false
	}
	if k == KeySourceIPs {
		return hasType(TypeStringSlice, v) && !slices.ContainsFunc(stringList(v), func(s string) bool { return !isAddress(s) })
	}
	form := earlyRefusalForms[k]
	return form == nil || v.Type() == attribute.STRING && form(v.AsString(), read)
}

// actorKeys are the keys of earlyRefusalKeys about the person who asks: written
// as on any other record.
var actorKeys = []string{KeyUserName, KeyUserRoles, KeyUserRolesCount, KeyActorClass, KeyOnBehalfOf, KeyDelegation,
	KeyImpersonatedUser, KeyImpersonatedRoles, KeyImpersonatedRolesCount, KeyLegacyEndUserID}

// ofItsList reports whether the value is one of the key's own list or of its
// format: the verb, the phase, the outcome, the reason (one of the action
// writer's) and the request id of such a record are no free text. Emit alone
// asks: Check reports such a value as bad-enum or bad-format on any record.
func ofItsList(k string, v attribute.Value) bool {
	switch k {
	case KeyRecordPhase:
		return v.AsString() == RecordPhaseIntent || v.AsString() == RecordPhaseResult
	case KeyDenialReason:
		return containsStr(schemaKeys[schemaIndex[KeyDenialReason]].Writers[WriterAction].Values, v.AsString())
	}
	if containsStr(actorKeys, k) {
		return true
	}
	_, bad := checkValue(&schemaKeys[schemaIndex[k]], Requirement{}, v)
	return !bad
}

// leftOutSilently reports whether a key that is not one of earlyRefusalKeys is
// left out with no mark: what a program sets on every record (the User-Agent,
// the HTTP method and session.id, which a client can set to a text), and a key whose values cannot name a person (a number, a yes
// or no, a time, a value of a list). Everything else is marked.
func leftOutSilently(k string) bool {
	i, ok := schemaIndex[k]
	if !ok || containsStr(earlyRefusalKeys, k) {
		return false
	}
	spec := &schemaKeys[i]
	return k == KeyUserAgent || k == KeySessionID || k == KeyHTTPMethodOriginal || spec.Type == TypeInt || spec.Type == TypeBool || len(spec.Values) > 0 ||
		spec.Format == FormatRFC3339 || spec.Format == FormatRFC3339UTC
}

// earlyRefusalAttributes is attrs with only what such a record carries, and
// whether something that is to be marked was left out. Of the source addresses only the entries that
// are no address go.
func earlyRefusalAttributes(action string, attrs []attribute.KeyValue) ([]attribute.KeyValue, bool) {
	var kept []attribute.KeyValue
	leftOut := false
	for _, kv := range attrs {
		if onEarlyRefusal(string(kv.Key), kv.Value, action == ActionUserRead) && ofItsList(string(kv.Key), kv.Value) {
			kept = append(kept, kv)
			continue
		}
		leftOut = leftOut || !leftOutSilently(string(kv.Key))
		if kv.Key == KeySourceIPs && hasType(TypeStringSlice, kv.Value) {
			if l := slices.DeleteFunc(slices.Clone(stringList(kv.Value)), func(s string) bool { return !isAddress(s) }); len(l) > 0 {
				kept = append(kept, attribute.StringSlice(KeySourceIPs, l))
			}
		}
	}
	return kept, leftOut
}

// refusedValueOutOfPlace reports whether the krateo.audit.incomplete value v
// lists MarkerRefusedValue on a record that is neither a strict writer's nor
// one on which person_from_request holds.
func refusedValueOutOfPlace(w Writer, v attribute.Value, attrs []attribute.KeyValue) bool {
	return !StrictEmit(w) && v.Type() == attribute.STRING && containsStr(strings.Split(v.AsString(), ","), MarkerRefusedValue) && !Holds(CondPersonFromRequest, attrs)
}

// accessRefusal is the condition access_refused: a refusal of one of the three
// actions, which says why.
func accessRefusal(present *record.Record) bool {
	return (userAccessAction(present) || actionIs(present, ActionUserRead)) && strOf(present, KeyOutcome) == OutcomeDenied
}

// ownAccessRefused reports whether the record is of a change of the actor's own
// access that was refused for that reason: the one record of these actions on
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
// MarkerRefusedValue excuses nothing anywhere: refusedValueOutOfPlace has its rule.
func dropMarkersOutOfPlace(marked map[string]bool, w Writer, present *record.Record) bool {
	found := false
	for m := range marked {
		k, ok := markerKey[m]
		if (!ok || markableHere(schemaKeys[schemaIndex[k]].Writers[w], present)) && !(w == WriterIdentityProvider && idpMarkerOutOfPlace(m, present)) {
			continue
		}
		delete(marked, m)
		found = true
	}
	return found
}
