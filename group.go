package audit

import (
	"crypto/rand"
	"encoding/base64"
	"strconv"
	"strings"

	"go.opentelemetry.io/otel/attribute"

	"github.com/krateo-platformops/audit/internal/record"
)

// The krateo.action literals of group management (v0.25.0). They are generic:
// any writer that creates, describes anew, deletes or (a refused read) reads a group in an identity provider,
// or adds a person to one or removes them, may use them, whatever the
// provider. The action writer writes all five; the controller writer keeps
// ActionMembershipJoin and ActionMembershipLeave. The schema holds them
// through the conditions group_action, group_known, person_known and
// group_delete_counted.
const (
	// ActionGroupCreate: a group was created.
	ActionGroupCreate = "group.create"
	// ActionGroupDescribe: the description of a group was changed (an intent and
	// a result, or one denied result). It is not a read.
	ActionGroupDescribe = "group.describe"
	// ActionGroupRead: a read of a group, or of the list of groups, was refused
	// (v0.30.0). Only a refusal is recorded: a successful read is not, on
	// purpose, so the record is outcome denied and phase result, with one of the
	// denial reasons of the group changes. The group is named when it is known
	// and absent on a listing.
	ActionGroupRead = "group.read"
	// ActionGroupDelete: a group was deleted.
	ActionGroupDelete = "group.delete"
)

// The krateo.audit.record_phase values RecordPhaseIntent and RecordPhaseResult
// (v0.25.0) are generated: the two records of a change that is recorded twice,
// the intent before it with no outcome, the result after it with one. They are
// the action writer's for the group actions, and the controller writer's for
// any action.

var groupActions = []string{ActionGroupCreate, ActionGroupDescribe, ActionGroupDelete, ActionGroupRead, ActionMembershipJoin, ActionMembershipLeave}

// reasonsExcusingGroup are the denial reasons of a refusal made before the
// group, and the person, could be known: the caller was refused first.
var reasonsExcusingGroup = []string{DenialReasonNotAdministrator, DenialReasonHumanRequired, DenialReasonGroupNamesNotFull,
	DenialReasonStepUpRequired, DenialReasonOriginNotAllowed}

// GroupActions returns the actions of group management: the five of v0.25.0
// and group.read (v0.30.0).
func GroupActions() []string { return append([]string(nil), groupActions...) }

// ReasonsExcusingGroup returns the denial reasons of a group action's refusal
// that came before the group could be named (v0.25.0): such a record need not
// carry krateo.audit.membership.group, and the member count is optional on any
// refusal. It may carry them when they are known: the rules excuse them, they
// do not forbid them. Not the list that excuses the person's id
// (ReasonsExcusingPerson), which is longer.
func ReasonsExcusingGroup() []string { return append([]string(nil), reasonsExcusingGroup...) }

// reasonsExcusingPerson are the denial reasons on which the person's id is
// optional (written when known): the refusals before the group could be named,
// and group_protected, which names the group but may come before the person is
// looked up.
var reasonsExcusingPerson = append(append([]string(nil), reasonsExcusingGroup...), DenialReasonGroupProtected)

// ReasonsExcusingPerson returns the denial reasons of a membership action's
// refusal on which krateo.audit.affected_user.uid is optional (v0.25.0): the
// five of ReasonsExcusingGroup, and group_protected. The group stays required
// on group_protected. Not the group's list.
func ReasonsExcusingPerson() []string { return append([]string(nil), reasonsExcusingPerson...) }

func excusesPerson(present *record.Record) bool {
	r, ok := present.Get(KeyDenialReason)
	return ok && r.Type() == attribute.STRING && containsStr(reasonsExcusingPerson, r.AsString())
}

func refusedBeforeKnown(present *record.Record) bool {
	r, ok := present.Get(KeyDenialReason)
	return ok && r.Type() == attribute.STRING && containsStr(reasonsExcusingGroup, r.AsString())
}

func containsStr(set []string, s string) bool {
	for _, x := range set {
		if x == s {
			return true
		}
	}
	return false
}

// NewRequestID returns a new krateo.audit.request_id: 128 bits from the
// system's random source, base64url without padding (22 characters, of format
// opaque_id). A writer calls it once per change and sets the id on every
// record of the change (the intent, each person's intent, the result). It is
// never taken from the client: a client-settable id could collide and make a
// reader drop a real record.
func NewRequestID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("audit: no randomness: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(b[:])
}

// RecordKey is the key of one record of a change (v0.25.0): what an exporter's
// acknowledgement is matched by, and what a reader uses to recognise a record
// delivered twice. It is the request id, the phase, the action and the id of
// the person the record is about (empty when it is about no person), each
// length-prefixed, so no two records of a change have equal keys whatever the
// characters of the values: the records of a group's deletion are the group's
// intent and result and one membership.leave intent per person, which differ
// in phase, action or person. The key carries the person's id: it is identity
// data, handled as the record is.
func RecordKey(requestID, phase, action, affectedUserUID string) string {
	var b strings.Builder
	for _, p := range []string{requestID, phase, action, affectedUserUID} {
		b.WriteString(strconv.Itoa(len(p)))
		b.WriteByte(':')
		b.WriteString(p)
	}
	return b.String()
}

// RecordKey is the key of the record this Event writes (the package function),
// with the id Emit will use: set RequestID (NewRequestID) before asking.
func (ev Event) RecordKey() string {
	uid := ev.AffectedUserUID
	if personIDLeftOut(ev) || fromRequest(ev.Action, ev.RecordPhase, ev.Outcome, ev.DenialReason) && !ValidUUID(uid) {
		uid = "" // Emit leaves it out (v0.37.0, v0.38.0)
	}
	return RecordKey(ev.RequestID, ev.RecordPhase, ev.Action, uid)
}

// RecordKeyOf is the key of a record read back from its attributes. ok is false
// when the record carries no request id or no phase, so it has no key.
func RecordKeyOf(attrs []attribute.KeyValue) (key string, ok bool) {
	var id, phase, action, uid string
	for _, kv := range attrs {
		if kv.Value.Type() != attribute.STRING {
			continue
		}
		switch string(kv.Key) {
		case KeyRequestID:
			id = kv.Value.AsString()
		case KeyRecordPhase:
			phase = kv.Value.AsString()
		case KeyAction:
			action = kv.Value.AsString()
		case KeyAffectedUserUID:
			uid = kv.Value.AsString()
		}
	}
	if id == "" || phase == "" {
		return "", false
	}
	return RecordKey(id, phase, action, uid), true
}

// outcomePhaseConflict is the condition outcome_phase_conflict (also a
// group.read, v0.30.0, or a user.read, v0.37.0, that was not refused): the record is
// an intent (written before the change, so it has no outcome), or its outcome
// is unknown and it is not a result.
func outcomePhaseConflict(present *record.Record) bool {
	if phaseIs(present, RecordPhaseIntent) {
		return true
	}
	o, ok := present.Get(KeyOutcome)
	if ok && actionIs(present, ActionGroupRead, ActionUserRead) && (o.Type() != attribute.STRING || o.AsString() != OutcomeDenied) {
		return true // only a refused read is recorded (v0.30.0; user.read, v0.37.0)
	}
	if ok && actionIs(present, ActionAuditCompare) {
		// A comparison that could not be made is a failure, one that was made a success (v0.30.0).
		_, notComparable := present.Get(KeyCompareNotComparableReason)
		want := OutcomeSuccess
		if notComparable {
			want = OutcomeFailure
		}
		if o.Type() != attribute.STRING || o.AsString() != want {
			return true
		}
	}
	return ok && o.Type() == attribute.STRING && o.AsString() == OutcomeUnknown && !phaseIs(present, RecordPhaseResult)
}
