package audit

import (
	"github.com/krateo-platformops/audit/internal/record"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"go.opentelemetry.io/otel/attribute"
)

// Reason says why a record breaks the schema.
type Reason string

// The violation reasons.
const (
	// ReasonMissing: a key the writer must write here is absent and not
	// marked in krateo.audit.incomplete. On krateo.audit.incomplete itself
	// (v0.39.0): the list of groups of a created account is shorter than its count
	// and no mark says so.
	ReasonMissing Reason = "missing"
	// ReasonIncomplete: a key the writer must write here is absent and the
	// record marks it in krateo.audit.incomplete, or (the gateway writer's
	// source_ips only) the key holds what the writer kept and the mark says the
	// rest is missing. The record is honest about the gap, and still incomplete.
	ReasonIncomplete Reason = "incomplete"
	// ReasonNotInSchema: the key is not in the schema (the closed set).
	ReasonNotInSchema Reason = "not-in-schema"
	// ReasonNotForWriter: the schema says this writer cannot establish the
	// key (not_established) or that it does not apply (not_applicable).
	ReasonNotForWriter Reason = "not-for-writer"
	// ReasonBadType: the value has the wrong type.
	ReasonBadType Reason = "bad-type"
	// ReasonBadEnum: the value is not one of the key's values.
	ReasonBadEnum Reason = "bad-enum"
	// ReasonBadFormat: the value breaks the key's format (a delegation link,
	// a marker list).
	ReasonBadFormat Reason = "bad-format"
	// ReasonEmpty: the key is written with an empty value. An unset field is
	// omitted, never written empty.
	ReasonEmpty Reason = "empty"
	// ReasonInvalidUTF8: a string is not valid UTF-8; the OTLP exporter drops
	// the whole batch it is in (up to v0.21.0) or sends it as bytes, no longer
	// as a text (v0.24.0).
	ReasonInvalidUTF8 Reason = "invalid-utf8"
	// ReasonDuplicate: the key appears more than once.
	ReasonDuplicate Reason = "duplicate"
	// ReasonMarkedButPresent: krateo.audit.incomplete marks a key the record
	// carries.
	ReasonMarkedButPresent Reason = "marked-but-present"
	// ReasonUnexpected: the key is written while the condition it may only
	// be written under (KeySpec.OnlyWhen) does not hold, e.g.
	// http.request.method_original beside a method semconv names, or while
	// the condition it is never written under (KeySpec.NotWhen) holds, e.g.
	// http.response.status_code on a denied record.
	ReasonUnexpected Reason = "unexpected"
	// ReasonNotOnEarlyRefusal: a key, or a value of a form, that a record of
	// user.read, or of a user.deactivate or user.reactivate refused before the
	// person was looked up, does not carry (v0.37.0, EarlyRefusalKeys).
	ReasonNotOnEarlyRefusal Reason = "not-on-early-refusal"
	// ReasonNotForAction: a key whose values depend on the record's
	// krateo.action (Requirement.ActionValues) is written on a record whose
	// action declares no set for it, or that carries no krateo.action.
	ReasonNotForAction Reason = "not-for-action"
	// ReasonTooLong (v0.33.0): a value is longer than the limits allow (MaxValueBytes for a
	// string, MaxAccessEntryBytes per entry and MaxAccessListBytes in all for a list). Reported
	// only for a record that shows v0.33.0 (condition v33_signal); an older stored record is
	// never judged by it. Emit cuts and marks (MarkerValueLength), so a record it wrote is never
	// reported. The list krateo.audit.identity_provider.groups_at_reading (v0.39.0) is judged by it on
	// every record.
	ReasonTooLong Reason = "too-long"
	// ReasonNotForTarget: a credential-free key (KeySpec.CredentialFree) is
	// written on a record whose Kubernetes target carries a credential
	// (CredentialTargets), e.g. a content hash of a Secret.
	ReasonNotForTarget Reason = "not-for-target"
	// ReasonOutOfRange: an int key's value is below its KeySpec.Min, or not
	// below the key its KeySpec.LessThan names.
	ReasonOutOfRange Reason = "out-of-range"
	// ReasonTwoTargets: the record names a Kubernetes object and an external
	// endpoint, for a writer whose record has exactly one target.
	ReasonTwoTargets Reason = "two-targets"
	// ReasonLegacyWithoutReplacement: a v0.3 key is written without the key
	// that replaces it.
	ReasonLegacyWithoutReplacement Reason = "legacy-without-replacement"
	// ReasonLegacyDisagrees: a v0.3 key and its replacement hold different
	// values.
	ReasonLegacyDisagrees Reason = "legacy-disagrees"
	// ReasonAffectedUserIsActor: krateo.audit.affected_user.name equals
	// user.name. The affected user is someone the actor acted on; when the
	// actor acted on themselves, user.name already says so. A refused change of
	// the actor's own access (own_access, v0.37.0) is no such violation on the
	// action writer, nor is a refused move of the actor's own username
	// (move_own_account, v0.38.0) on the request writer.
	ReasonAffectedUserIsActor Reason = "affected-user-is-actor"
	// ReasonUnknownWriter: the writer class is not in the schema.
	ReasonUnknownWriter Reason = "unknown-writer"
	// ReasonBadEventName: the LogRecord EventName is not "audit".
	ReasonBadEventName Reason = "bad-event-name"
)

// Violation is one way a record breaks the schema. Key is an attribute key,
// RuleTarget for the target rule, KeyLogRecordEventName for the LogRecord
// EventName, or "" for the writer itself. It never holds a value: audit
// values are identity-bearing.
type Violation struct {
	Key    string
	Reason Reason
}

// KeyLogRecordEventName is the Violation.Key of the LogRecord EventName field.
const KeyLogRecordEventName = "LogRecord.EventName"

func (v Violation) String() string { return v.Key + ": " + string(v.Reason) }

// Check validates one record's attributes against the schema for writer w. It
// reports, in a fixed order: per attribute, keys outside the closed set, keys
// this writer cannot write, type, enum, format, minimum and UTF-8 errors,
// duplicates; then, for a key whose values depend on the record's
// krateo.action, the key on an action with no set (not-for-action) or a
// value outside the action's set (bad-enum); then marks of keys the record
// carries; then keys written outside their only_when condition or under
// their not_when condition; then
// credential-free keys on a credential target; then every key the writer must
// write here that is absent (missing, or incomplete when marked); then the
// target rule; then the W1 pairs; then an affected user equal to the actor;
// then int keys not below their less_than key. An empty result means the
// record conforms.
//
// Check sees attributes only. CheckRecord also checks the LogRecord EventName.
func Check(w Writer, attrs []attribute.KeyValue) []Violation { return checkWith(w, attrs, false) }

// CheckStrict is Check for a record written by the current library (v0.33.0): the keys that
// v0.33.0 added to a conditional rule are required of every record, as Emit writes them (or
// marks them), not only of a record that shows it knows v0.33.0 (see the condition v33_signal).
// It is for the tests of the writers (audittest), which test today's library; stored records
// are judged by Check.
func CheckStrict(w Writer, attrs []attribute.KeyValue) []Violation { return checkWith(w, attrs, true) }

// strictSentinel is a key no record carries: Check sets it in its own view to make the condition
// v33_signal hold on every record.
const strictSentinel = "\x00strict"

func checkWith(w Writer, attrs []attribute.KeyValue, strict bool) []Violation {
	if !slices.Contains(schemaWriters, w) {
		return []Violation{{Reason: ReasonUnknownWriter}}
	}
	var out []Violation
	present := map[string]attribute.Value{}
	if strict {
		present[strictSentinel] = attribute.BoolValue(true)
	}
	view := record.New(present) // what the conditions read; the map is Check's own
	var perAction []string      // keys whose values depend on the action, with a value that passed checkValue
	for _, kv := range attrs {
		k := string(kv.Key)
		if !utf8.ValidString(k) {
			out = append(out, Violation{Key: validUTF8(k), Reason: ReasonInvalidUTF8})
			continue
		}
		if _, dup := present[k]; dup {
			out = append(out, Violation{Key: k, Reason: ReasonDuplicate})
			continue
		}
		present[k] = kv.Value
		i, ok := schemaIndex[k]
		if !ok {
			out = append(out, Violation{Key: k, Reason: ReasonNotInSchema})
			continue
		}
		spec := &schemaKeys[i]
		if spec.Writers[w].Level <= LevelNotEstablished {
			out = append(out, Violation{Key: k, Reason: ReasonNotForWriter})
			continue
		}
		if r, bad := checkValue(spec, spec.Writers[w], kv.Value); bad {
			out = append(out, Violation{Key: k, Reason: r})
		} else if k == KeyIncomplete && (markerNotAllowed(w, kv.Value) || refusedValueOutOfPlace(w, kv.Value, attrs)) {
			// A marker this writer cannot raise makes the list itself bad
			// (v0.19.0: the markers of pam's own keys on any other writer's
			// record), reported where the list's own format is.
			out = append(out, Violation{Key: k, Reason: ReasonBadFormat})
		} else if spec.Writers[w].ActionValues != nil {
			perAction = append(perAction, k)
		}
	}
	// A writer with its own closed list of actions (v0.27.0): any other action
	// is outside the set.
	if acts := schemaWriterActions[w]; len(acts) > 0 {
		if a, ok := present[KeyAction]; ok && a.Type() == attribute.STRING && !slices.Contains(acts, a.AsString()) {
			out = append(out, Violation{Key: KeyAction, Reason: ReasonBadEnum})
		}
	}
	if v33Signal(view) {
		for _, kv := range attrs {
			if k := string(kv.Key); valueTooLong(k, kv.Value) {
				out = append(out, Violation{Key: k, Reason: ReasonTooLong})
			}
		}
	}
	for _, k := range perAction {
		if r, bad := checkActionValue(schemaKeys[schemaIndex[k]].Writers[w].ActionValues, present[k], present[KeyAction]); bad {
			out = append(out, Violation{Key: k, Reason: r})
		}
	}

	marked := markersOf(present)
	for m := range marked {
		if !MarkerAllowed(m, w) {
			// Listed, and refused above as a bad list: it marks nothing.
			delete(marked, m)
		}
	}
	if dropMarkersOutOfPlace(marked, w, view) && !slices.Contains(out, Violation{Key: KeyIncomplete, Reason: ReasonBadFormat}) {
		out = append(out, Violation{Key: KeyIncomplete, Reason: ReasonBadFormat})
	}
	if marked["membership_origin"] && membershipObjectStep(view) {
		// The controller has the GroupMembership object in hand: its origin is known, so the mark
		// excuses nothing on membership.request and membership.withdraw (v0.34.0).
		out = append(out, Violation{Key: KeyMembershipOrigin, Reason: ReasonMissing})
	}
	if marked[MarkerActedByName] && actionIs(view, ActionGrantExpire) {
		// Nobody does the step of an expiry, so there is no name to be unknown (v0.35.0): the mark is
		// refused, reported where the list is.
		out = append(out, Violation{Key: KeyIncomplete, Reason: ReasonBadFormat})
	}
	for _, m := range schemaMarkers {
		if !marked[m] {
			continue
		}
		if k, ok := markerKey[m]; ok {
			if _, here := present[k]; here && markerExcludesKey(m, view) {
				if markWithKeyAllowed[explicitKey{w, m}] {
					// the key holds what the writer kept, the mark says the rest is missing: the same
					// answer as for the mark without the key
					out = append(out, Violation{Key: k, Reason: ReasonIncomplete})
				} else {
					out = append(out, Violation{Key: k, Reason: ReasonMarkedButPresent})
				}
			}
		} else if m == schemaTarget.Marker && targets(w, present) > 0 {
			out = append(out, Violation{Key: RuleTarget, Reason: ReasonMarkedButPresent})
		}
	}
	for i := range schemaKeys {
		spec := &schemaKeys[i]
		if _, here := present[spec.Name]; here && (unexpected(spec, view) || unexpectedFor(spec.Writers[w], view)) {
			out = append(out, Violation{Key: spec.Name, Reason: ReasonUnexpected})
		}
	}
	if personFromRequest(view) {
		// Only the keys and forms of an early refusal (v0.37.0), on any writer.
		read := actionIs(view, ActionUserRead)
		for i := range schemaKeys {
			k := schemaKeys[i].Name
			if v, here := present[k]; here && !onEarlyRefusal(k, v, read) && !slices.ContainsFunc(out, func(o Violation) bool { return o.Key == k }) {
				out = append(out, Violation{Key: k, Reason: ReasonNotOnEarlyRefusal})
			}
		}
	}
	if credentialTarget(present) {
		for i := range schemaKeys {
			spec := &schemaKeys[i]
			if _, here := present[spec.Name]; here && spec.CredentialFree {
				out = append(out, Violation{Key: spec.Name, Reason: ReasonNotForTarget})
			}
		}
	}
	for i := range schemaKeys {
		spec := &schemaKeys[i]
		if _, here := present[spec.Name]; here || !mustWriteKey(spec, w, view) {
			continue
		}
		if spec.Writers[w].Markable && marked[spec.Marker] {
			out = append(out, Violation{Key: spec.Name, Reason: ReasonIncomplete})
		} else {
			out = append(out, Violation{Key: spec.Name, Reason: ReasonMissing})
		}
	}

	switch n := targets(w, present); {
	case n == 0 && actionIs(view, ActionAuditGap):
		// The record of what could not be sent names no object and no endpoint (v0.34.0): no
		// target is no gap, and no marker for it is accepted either.
	case n == 0 && schemaTarget.Writers[w] == TargetNone:
		// A writer whose records name no object and no endpoint (v0.27.0): no
		// target is no gap, and no marker for it is accepted either.
	case n == 0 && marked[schemaTarget.Marker]:
		out = append(out, Violation{Key: RuleTarget, Reason: ReasonIncomplete})
	case n == 0 && w == WriterRequest && isRepeated(present):
		// A summary of repeated attempts (v0.26.0) stands for attempts that
		// each had a target of their own, and names none.
	case n == 0:
		out = append(out, Violation{Key: RuleTarget, Reason: ReasonMissing})
	case n > 1 && schemaTarget.Writers[w] == TargetExactlyOne:
		out = append(out, Violation{Key: RuleTarget, Reason: ReasonTwoTargets})
	}

	for i := range schemaKeys {
		spec := &schemaKeys[i]
		old, here := present[spec.Name]
		if spec.ReplacedBy == "" || !here {
			continue
		}
		switch cur, ok := present[spec.ReplacedBy]; {
		case !ok:
			out = append(out, Violation{Key: spec.Name, Reason: ReasonLegacyWithoutReplacement})
		case old.Type() != cur.Type() || old.String() != cur.String():
			out = append(out, Violation{Key: spec.Name, Reason: ReasonLegacyDisagrees})
		}
	}

	if a, ok := present[KeyAffectedUser]; ok {
		// A person may add themselves to a group, or remove themselves from
		// one (v0.25.0): the exception is those two actions'.
		selfChange := false
		if act, ok := present[KeyAction]; ok && act.Type() == attribute.STRING {
			selfChange = act.AsString() == ActionMembershipJoin || act.AsString() == ActionMembershipLeave ||
				// An identity provider's account action is about an account, also
				// the actor's own (v0.27.0).
				w == WriterIdentityProvider && slices.Contains(idpAccountActions, act.AsString()) ||
				// An administrator may act on their own account (v0.39.0), and a
				// name may be the same in two realms.
				w == WriterIdentityProvider && slices.Contains(idpAdminActions, act.AsString()) ||
				// A person who gives themselves a right is the case an inspector
				// looks for first (v0.33.0): the writes of role bindings.
				accessBindingWriteOf(act.AsString(), strVal(present[KeyObjectAPIGroup]), strVal(present[KeyObjectResource]), strVal(present[KeyVerb]))
		}
		// A person who asked for a change of their own access was refused for
		// exactly that (v0.37.0): with any other outcome or reason, and on any
		// writer but the action writer, the rule holds.
		selfChange = selfChange || w == WriterAction && ownAccessRefused(view)
		// An administrator who asked to move their own username was refused for
		// exactly that (v0.38.0), on the request writer.
		selfChange = selfChange || w == WriterRequest && ownMoveRefused(view)
		if u, ok := present[KeyUserName]; ok && !selfChange && a.Type() == attribute.STRING && a.AsString() == u.AsString() {
			out = append(out, Violation{Key: KeyAffectedUser, Reason: ReasonAffectedUserIsActor})
		}
	}

	for i := range schemaKeys {
		spec := &schemaKeys[i]
		v, here := present[spec.Name]
		if !here || spec.LessThan == "" || v.Type() != attribute.INT64 {
			continue
		}
		if bound, ok := present[spec.LessThan]; ok && bound.Type() == attribute.INT64 && v.AsInt64() >= bound.AsInt64() {
			out = append(out, Violation{Key: spec.Name, Reason: ReasonOutOfRange})
		}
	}
	// The lists of the identity_provider writer (v0.27.0).
	out = append(out, listProblems(present)...)
	out = append(out, groupsAtReadingProblems(present, view)...)
	// The sign-in methods are a list without repetition (v0.26.0): a value
	// twice is reported duplicate.
	if m, ok := present[KeyAuthenticationMethods]; ok && hasType(TypeStringSlice, m) {
		if l := stringList(m); len(slices.Compact(slices.Sorted(slices.Values(l)))) != len(l) {
			out = append(out, Violation{Key: KeyAuthenticationMethods, Reason: ReasonDuplicate})
		}
	}
	// A summary of repeated attempts ends no earlier than it begins (v0.26.0):
	// the last attempt is not before the first. Not below, so equal is valid (a
	// summary of one attempt); less_than is strict, so this is its own rule.
	if first, ok := present[KeyRepeatedFirstTime]; ok && first.Type() == attribute.INT64 {
		if last, ok := present[KeyRepeatedLastTime]; ok && last.Type() == attribute.INT64 && last.AsInt64() < first.AsInt64() {
			out = append(out, Violation{Key: KeyRepeatedLastTime, Reason: ReasonOutOfRange})
		}
	}
	return out
}

// checkActionValue checks a per-action key's value v against sets, the
// closed set of each action, for the record's krateo.action (zero when the
// record carries none): not-for-action when that action has no set,
// bad-enum when v is outside it.
func checkActionValue(sets map[string][]string, v, action attribute.Value) (Reason, bool) {
	a := ""
	if action.Type() == attribute.STRING {
		a = action.AsString()
	}
	set, ok := sets[a]
	switch {
	case !ok:
		return ReasonNotForAction, true
	case !slices.Contains(set, v.AsString()):
		return ReasonBadEnum, true
	}
	return "", false
}

// unexpected reports whether a key spec, present on the record, is written
// outside its only_when condition or under its not_when condition.
func unexpected(spec *KeySpec, present *record.Record) bool {
	if spec.OnlyWhen != "" {
		if holds, _ := evalCondition(spec.OnlyWhen, present); !holds {
			return true
		}
	}
	if spec.NotWhen != "" {
		if holds, _ := evalCondition(spec.NotWhen, present); holds {
			return true
		}
	}
	return false
}

// unexpectedFor reports whether the key is written outside the condition its
// writer may write it under (Requirement.OnlyWhen) or writes it under
// (Requirement.NotWhen).
func unexpectedFor(r Requirement, present *record.Record) bool {
	if r.OnlyWhen != "" {
		if holds, _ := evalCondition(r.OnlyWhen, present); !holds {
			return true
		}
	}
	if r.NotWhen != "" {
		if holds, _ := evalCondition(r.NotWhen, present); holds {
			return true
		}
	}
	return false
}

// credentialTarget reports whether the record's Kubernetes target, as its
// object_ref names it, is a credential target.
func credentialTarget(present map[string]attribute.Value) bool {
	str := func(k string) string {
		if v, ok := present[k]; ok && v.Type() == attribute.STRING {
			return v.AsString()
		}
		return ""
	}
	resource := str(KeyObjectResource)
	return resource != "" && IsCredentialTarget(str(KeyObjectAPIGroup), resource, str(KeyObjectSubresource))
}

// CheckRecord is Check plus the LogRecord EventName, which is a record field
// rather than an attribute.
func CheckRecord(w Writer, eventName string, attrs []attribute.KeyValue) []Violation {
	return checkRecordWith(w, eventName, attrs, false)
}

// CheckRecordStrict is CheckRecord for a record written by the current library: as CheckStrict,
// plus the LogRecord EventName. audittest's Assert functions use it.
func CheckRecordStrict(w Writer, eventName string, attrs []attribute.KeyValue) []Violation {
	return checkRecordWith(w, eventName, attrs, true)
}

func checkRecordWith(w Writer, eventName string, attrs []attribute.KeyValue, strict bool) []Violation {
	out := checkWith(w, attrs, strict)
	if eventName != EventName {
		out = append(out, Violation{Key: KeyLogRecordEventName, Reason: ReasonBadEventName})
	}
	return out
}

// RequiredKeys returns the keys writer w must write on this record, as Check
// decides it: the required keys, and the conditional keys whose condition
// holds on attrs. It is what a falsifier removes, one at a time.
func RequiredKeys(w Writer, attrs []attribute.KeyValue) []string {
	present := map[string]attribute.Value{}
	for _, kv := range attrs {
		present[string(kv.Key)] = kv.Value
	}
	var out []string
	for i := range schemaKeys {
		if mustWriteKey(&schemaKeys[i], w, record.New(present)) {
			out = append(out, schemaKeys[i].Name)
		}
	}
	return out
}

// mustWriteKey is mustWrite for writer w's requirement of spec, except that a
// key outside the writer's own only_when (Requirement.OnlyWhen, v0.19.0) is not
// reported as missing: Check names it unexpected when it is present, and a key
// cannot be both required and forbidden here. A key's own only_when does not
// take part: that is the check every writer had before v0.19.0, unchanged.
func mustWriteKey(spec *KeySpec, w Writer, present *record.Record) bool {
	r := spec.Writers[w]
	if !mustWrite(r, present) {
		return false
	}
	return !unexpectedFor(r, present)
}

// mustWrite reports whether a key with requirement r must be on a record that
// carries present: it is required, or conditional and its condition holds,
// or conditional on what the record cannot show and markable (so present or
// marked).
func mustWrite(r Requirement, present *record.Record) bool {
	switch {
	case r.Level == LevelRequired:
		return true
	case r.Level != LevelConditional:
		return false
	case r.Check != "":
		holds, _ := evalCondition(r.Check, present)
		return holds
	default:
		return r.Markable
	}
}

// Holds reports whether condition c holds on a record's attributes, as Check
// evaluates it. False for a condition the schema does not declare.
func Holds(c Condition, attrs []attribute.KeyValue) bool {
	present := make(map[string]attribute.Value, len(attrs))
	for _, kv := range attrs {
		present[string(kv.Key)] = kv.Value
	}
	holds, _ := evalCondition(c, record.New(present))
	return holds
}

// evalCondition evaluates c on the record's attributes. known is false for a
// condition this checker has no rule for; a test keeps that set empty.
func evalCondition(c Condition, present *record.Record) (holds, known bool) {
	has := func(k string) bool { _, ok := present.Get(k); return ok }
	switch c {
	case CondK8sTarget:
		return k8sTarget(present), true
	case CondMethodOther:
		m, ok := present.Get(KeyHTTPMethod)
		return ok && m.Type() == attribute.STRING && m.AsString() == "_OTHER", true
	case CondWrite:
		v, ok := present.Get(KeyVerb)
		return ok && v.Type() == attribute.STRING && slices.Contains(writeVerbs, v.AsString()), true
	case CondDelegated:
		return has(KeyDelegation) || has(KeyOnBehalfOf), true
	case CondImpersonated:
		return has(KeyImpersonatedUser) || has(KeyImpersonatedRoles), true
	case CondCaused:
		return present.HasPrefix(causeRefPrefix) || actionIs(present, ActionUserDelete) || membershipObjectStep(present), true
	case CondDenied:
		o, ok := present.Get(KeyOutcome)
		return ok && o.Type() == attribute.STRING && o.AsString() == OutcomeDenied, true
	case CondContentWrite:
		v, ok := present.Get(KeyVerb)
		return ok && v.Type() == attribute.STRING && slices.Contains(contentWriteVerbs, v.AsString()), true
	case CondClientRejected:
		return has(KeyClientRejected), true
	case CondClientProvenance:
		return present.HasPrefixExcept(clientPrefix, KeyClientSource, KeyClientRejected), true
	case CondConfirmedSet:
		return present.HasPrefix(confirmedSetPrefix), true
	case CondEndpointTarget:
		return has(KeyServerAddress), true
	case CondRequestRecordFailed:
		return strOf(present, KeyOutcome) == OutcomeFailure && strOf(present, KeyRecordPhase) == RecordPhaseRequest, true
	case CondFailedOrUnknown:
		o, ok := present.Get(KeyOutcome)
		return ok && o.Type() == attribute.STRING && (o.AsString() == OutcomeFailure || o.AsString() == OutcomeUnknown), true
	case CondSucceeded:
		o, ok := present.Get(KeyOutcome)
		return ok && o.Type() == attribute.STRING && o.AsString() == OutcomeSuccess, true
	case CondKeptExistingValue:
		r, ok := present.Get(KeyDenialReason)
		return ok && r.Type() == attribute.STRING && r.AsString() == DenialReasonKeptExistingValue, true
	case CondMembershipChange:
		return actionIs(present, ActionMembershipJoin, ActionMembershipLeave), true
	case CondGroupAction:
		return actionIs(present, groupActions...), true
	case CondGroupDelete:
		return actionIs(present, ActionGroupDelete), true
	case CondGroupKnown:
		return actionIs(present, groupActions...) && !actionIs(present, ActionGroupRead) && !refusedBeforeKnown(present), true
	case CondCompareAction:
		return actionIs(present, ActionAuditCompare), true
	case CondAuditGap:
		return actionIs(present, ActionAuditGap), true
	case CondItemsNothingExecuted:
		o, ok := present.Get(KeyOutcome)
		return (ok && o.Type() == attribute.STRING && o.AsString() == OutcomeDenied) || strOf(present, KeyDenialReason) == DenialReasonDryRunNotExecuted, true
	case CondCampaignDecide:
		return actionIs(present, ActionCampaignDecide), true
	case CondReviewActorMismatch:
		return reviewActorMismatch(present), true
	case CondReviewDecidedByPerson:
		return reviewDecidedBy(present) == "person", true
	case CondReviewDecidedByNoPerson:
		return reviewDecidedBy(present) == "deadline" || reviewDecidedBy(present) == "person_unattested", true
	case CondReviewSubjectServiceAccount:
		return reviewSubjectKind(present) == "ServiceAccount", true
	case CondPersonNamed:
		return personNamed(present), true
	case CondReviewPersonUnexpected:
		return reviewPersonUnexpected(present), true
	case CondCompareComparable:
		_, reason := present.Get(KeyCompareNotComparableReason)
		return actionIs(present, ActionAuditCompare) && !reason, true
	case CondRESTActionCalled:
		_, ok := present.Get(KeyRESTActionName)
		return ok, true
	case CondPersonKnown:
		return actionIs(present, ActionMembershipJoin, ActionMembershipLeave) && !excusesPerson(present), true
	case CondUserAccessPerson:
		return userAccessPerson(present), true
	case CondUserAccessUIDUnknown:
		return userAccessAction(present) && containsStr(uidUnknownReasons, strOf(present, KeyDenialReason)), true
	case CondUserAccessReasonMismatch:
		return userAccessReasonMismatch(present), true
	case CondPhaseAction:
		return actionIs(present, groupActions...) || userAccessAction(present) || actionIs(present, ActionUserRead), true
	case CondPersonFromRequest:
		return personFromRequest(present), true
	case CondAccessRefused:
		return accessRefusal(present), true
	case CondAffectedUIDAction:
		return actionIs(present, ActionMembershipJoin, ActionMembershipLeave, ActionUserRead) || userAccessAction(present), true
	case CondAffectedUIDExpected:
		return actionIs(present, ActionMembershipJoin, ActionMembershipLeave) && !excusesPerson(present) || userAccessPerson(present), true
	case CondGroupDeleteCounted:
		return actionIs(present, ActionGroupDelete) && strOf(present, KeyOutcome) != OutcomeDenied, true
	case CondPhasePresent:
		_, ok := present.Get(KeyRecordPhase)
		return ok, true
	case CondOutcomePhaseConflict:
		return outcomePhaseConflict(present), true
	case CondCRMAction:
		return actionIs(present, crmActions...), true
	case CondGrantUnread:
		r, ok := present.Get(KeyDenialReason)
		return ok && r.Type() == attribute.STRING && slices.Contains(grantUnreadReasons, r.AsString()), true
	case CondCallerKnown:
		return !callerUnknown(present), true
	case CondCallerOptional:
		return callerOptional(present), true
	case CondCallerRequired:
		return !callerUnknown(present) && !callerOptional(present) && !actionIs(present, ActionAuditGap), true
	case CondIndividual:
		return !present.HasPrefix(repeatedPrefix) && !actionIs(present, ActionAuditGap), true
	case CondRepeated:
		return present.HasPrefix(repeatedPrefix), true
	case CondAccountNamed:
		return strOf(present, KeyDenialReason) == DenialReasonBadCredentials, true
	case CondPolicyRefused:
		return strOf(present, KeyDenialReason) == DenialReasonPolicyRefused, true
	case CondSignInReasonOffAction:
		return signInOffAction(present), true
	case CondMethodsAllowed:
		return (actionIs(present, methodsActions...) || actionIs(present, methodsCallActions...)) && !callerUnknown(present) && !present.HasPrefix(repeatedPrefix), true
	case CondPublicActor:
		c, ok := present.Get(KeyActorClass)
		return ok && c.Type() == attribute.STRING && c.AsString() == string(ClassPublic), true
	case CondPAMTimed:
		return phaseIs(present, RecordPhaseRequest, RecordPhaseClose) && !refusedBeforeStream(present), true
	case CondPAMRefusedBeforeStream:
		return refusedBeforeStream(present), true
	case CondPAMAnswered:
		return answered(present), true
	case CondPAMAuthorisedByGrant:
		return answered(present) && !actionIs(present, ActionPAMReplay, ActionPAMReplayList), true
	case CondPAMReplayListing:
		return actionIs(present, ActionPAMReplayList), true
	case CondPAMRecordedStream:
		return recordedStream(present), true
	case CondPAMServedReplay:
		return servedReplay(present), true
	case CondGrantStep:
		return grantStep(present), true
	case CondGrantExpire:
		return actionIs(present, ActionGrantExpire), true
	case CondGrantPersonStep:
		return grantPersonStep(present), true
	case CondActedByExpected:
		return grantPersonStep(present) || actionIs(present, ActionGrantRevoke) && !has(KeyActedByProgram), true
	case CondActedByNamed:
		_, ok := present.Get(KeyActedByName)
		return ok, true
	case CondActedByProgramAllowed:
		return actionIs(present, ActionGrantRevoke) && !has(KeyActedByName) && !actedByMarked(present), true
	case CondGrantTimesAllowed:
		return actionIs(present, grantTimesActions...), true
	case CondGrantTimesRequired:
		return actionIs(present, ActionGrantApprove) && strOf(present, KeyTimeSource) == TimeSourceStored, true
	case CondGrantTimesUnpaired:
		return grantTimesUnpaired(present), true
	case CondGrantTargetWithoutScope:
		_, t := present.Get(KeyGrantTargetNamespace)
		_, s := present.Get(KeyGrantScope)
		return t && !s, true
	case CondGrantObjectMismatch:
		return grantObjectMismatch(present), true
	case CondGrantRequestIDMismatch:
		return grantRequestIDMismatch(present), true
	case CondGrantPhaseMismatch:
		return grantPhaseMismatch(present), true
	case CondPAMReplayAnswered:
		return replayAnswered(present), true
	case CondPAMReplayPerson:
		return servedReplay(present), true
	case CondPAMReplayOwnSession:
		return actionIs(present, ActionPAMReplay) && strOf(present, KeyDenialReason) == DenialReasonReplayOwnSession, true
	case CondPAMCheckContradictsOutcome:
		return checkContradictsOutcome(present), true
	case CondPAMStatusExpected:
		return answered(present) && !actionIs(present, ActionPAMReplay), true
	case CondPAMSession:
		return actionIs(present, ActionPAMReplay) || actionIs(present, ActionPAMStream) && subresourceIs(present, recordedSubresources...) && !refusedBeforeStream(present), true
	case CondPAMSessionRequired:
		return actionIs(present, ActionPAMStream) && subresourceIs(present, recordedSubresources...) && !refusedBeforeStream(present) || replayAnswered(present) || actionIs(present, ActionPAMReplay) && strOf(present, KeyDenialReason) == DenialReasonReplayOwnSession, true
	case CondPAMPathNotRead:
		return strOf(present, KeyDenialReason) == DenialReasonPathNotCanonical, true
	case CondPAMReasonContradictsPath:
		return reasonContradictsPath(present), true
	case CondPAMStreamTarget:
		reason := strOf(present, KeyDenialReason)
		return streamTarget(present) && reason != DenialReasonPathNotCanonical || reason == DenialReasonSubresourceNotAllowed, true
	case CondPAMCaptureStored:
		return recordedStream(present) && captureStored(present), true
	case CondPAMCapturePartial:
		return recordedStream(present) && captureIs(present, ContentCapturePartial), true
	case CondPAMCaptureReasoned:
		return recordedStream(present) && captureIs(present, ContentCapturePartial, ContentCaptureFailed), true
	case CondPAMNotStartedPartial:
		return capturePartialNotStarted(present), true
	case CondPAMNullHead:
		return nullHead(present), true
	case CondPAMCheckGiven:
		return checkGiven(present), true
	case CondPAMNullGivenHead:
		return nullGivenHead(present), true
	case CondPAMKeyContradictsPieces:
		return keyContradictsPieces(present), true
	case CondPAMInPieces:
		return recordedStream(present) && captureStored(present) && keptInPieces(present), true
	case CondPAMWholeStored:
		return recordedStream(present) && captureStored(present) && !keptInPieces(present), true
	case CondPAMPiecesAllowed:
		return recordedStream(present) && captureStored(present) || replayAnswered(present), true
	case CondPAMObjectStored:
		return recordedStream(present) && captureStored(present) || servedReplay(present), true
	case CondPAMStdioStream:
		return recordedStream(present) && subresourceIs(present, "exec", "attach"), true
	case CondPAMForwardStream:
		return recordedStream(present) && subresourceIs(present, "portforward"), true
	case CondPAMSubresourceFits:
		return subresourceFits(present), true
	case CondPAMPathContradicts:
		return pathContradicts(present), true
	case CondPAMStatusContradicts:
		return statusContradicts(present), true
	case CondPAMVerbContradicts:
		return verbContradicts(present), true
	case CondPAMMethodContradicts:
		return methodContradicts(present), true
	case CondPAMDeniedClose:
		return deniedClose(present), true
	case CondPAMDelegated:
		return delegationRefused(present), true
	case CondPAMStdioStored:
		return recordedStream(present) && subresourceIs(present, "exec", "attach") && captureStored(present), true
	case CondPAMForwardStored:
		return recordedStream(present) && subresourceIs(present, "portforward") && captureStored(present), true
	case CondPAMNullDigest:
		return nullDigest(present), true
	case CondPAMKeyExtensionMismatch:
		v, ok := present.Get(KeyContentObjectKey)
		if !ok || v.Type() != attribute.STRING {
			return false, true
		}
		k := v.AsString()
		return subresourceIs(present, "exec", "attach") && strings.HasSuffix(k, ".pfwd") || subresourceIs(present, "portforward") && strings.HasSuffix(k, ".cast"), true
	case CondPAMContainerTarget:
		return subresourceIs(present, "exec", "attach", "log"), true
	case CondUsernameReservation:
		return actionIs(present, usernameReservationActions...), true
	case CondReservedForRequired:
		return actionIs(present, usernameReservationActions...) &&
			(strOf(present, KeyOutcome) == OutcomeSuccess || strings.HasPrefix(strOf(present, KeyDenialReason), "name_")), true
	case CondNoChangeAllowed:
		return actionIs(present, noChangeActions...) && !moveDryRun(present) && retireNothingRemoved(present) && strOf(present, KeyOutcome) == OutcomeSuccess, true
	case CondSessionAction:
		return actionIs(present, sessionActions...), true
	case CondAssertedCauseAllowed:
		return actionIs(present, assertedCauseActions...), true
	case CondSessionSucceeded:
		return actionIs(present, sessionActions...) && strOf(present, KeyOutcome) == OutcomeSuccess, true
	case CondSessionEnd:
		return actionIs(present, removalActions...), true
	case CondSessionEndSucceeded:
		return actionIs(present, ActionAuthnSessionEnd) && strOf(present, KeyOutcome) == OutcomeSuccess, true
	case CondSessionEndCounted:
		o := strOf(present, KeyOutcome)
		return actionIs(present, countedActions...) && !moveDryRun(present) && (o == OutcomeSuccess || o == OutcomeFailure), true
	case CondSessionEndFailed:
		return actionIs(present, countedActions...) && !moveDryRun(present) && strOf(present, KeyOutcome) == OutcomeFailure, true
	case CondLookupSucceeded:
		return actionIs(present, ActionAuthnUsernameLookup) && strOf(present, KeyOutcome) == OutcomeSuccess, true
	case CondAffectedClaimAllowed:
		n, ok := intOf(present, KeyLookupNamesFound)
		return actionIs(present, sessionActions...) || usernameMove(present) || retireClaimAllowed(present) ||
			(actionIs(present, ActionAuthnUsernameLookup) && strOf(present, KeyOutcome) == OutcomeSuccess && ok && n >= 1), true
	case CondSessionRemovalSucceeded:
		return actionIs(present, countedActions...) && !moveDryRun(present) && strOf(present, KeyOutcome) == OutcomeSuccess, true
	case CondLogoutSucceeded:
		return actionIs(present, ActionAuthnLogout) && strOf(present, KeyOutcome) == OutcomeSuccess, true
	case CondLogoutActorNotHuman:
		return actorNotHuman(present, ActionAuthnLogout), true
	case CondPersonActorNotHuman:
		return actorNotHuman(present, ActionAuthnLogout, ActionAuthnUsernameMove), true
	case CondUsernameMove:
		return usernameMove(present), true
	case CondDryRunStated:
		w, _ := evalCondition(CondWrite, present)
		return w || actionIs(present, ActionAuthnUsernameMove), true
	case CondUsernameMoveSucceeded:
		return moveSucceeded(present), true
	case CondSignerTimeoutAllowed:
		return actionIs(present, signerTimeoutActions...) && strOf(present, KeyOutcome) == OutcomeFailure, true
	case CondSessionClaimRequired:
		return sessionClaimRequired(present), true
	case CondAffectedClaimRequired:
		return sessionClaimRequired(present) || moveSucceeded(present) || retireClaimRequired(present), true
	case CondAccountRealmAction:
		return accountRealmAction(present), true
	case CondRealmAllowed:
		return accountRealmAction(present) || actionIs(present, ActionAuditCompare), true
	case CondUsernameRetire:
		return actionIs(present, ActionAuthnUsernameRetire), true
	case CondNoClaimAllowed:
		return noClaimAllowed(present), true
	case CondAffectedUserNamed:
		return strOf(present, KeyDenialReason) == DenialReasonBadCredentials || actionIs(present, sessionActions...) || usernameMove(present) || actionIs(present, ActionAuthnUsernameRetire) || accessBindingWriteRec(present), true
	case CondBoundReasonOffAction:
		return boundReasonOffAction(present), true
	case CondV33Signal:
		return v33Signal(present), true
	case CondV34Signal:
		return v34Signal(present), true
	case CondAccessBindingExpected:
		return accessBindingWriteRec(present) && v33Signal(present), true
	case CondAccessRoleExpected:
		return actionIs(present, ActionCampaignDecide) || (accessBindingWriteRec(present) && v33Signal(present)), true
	case CondAccessRulesExpected:
		return accessRoleWriteRec(present) && v33Signal(present), true
	case CondAccountGroupExpected:
		return accountWriteRec(present) && v34Signal(present), true
	case CondInvitationExpected:
		return invitationWriteRec(present) && v34Signal(present), true
	case CondMembershipOriginExpected:
		return actionIs(present, ActionMembershipJoin, ActionMembershipLeave) && v34Signal(present) || membershipObjectStep(present), true
	case CondAccessRequestDecision:
		return actionIs(present, ActionAccessRequestDecision), true
	case CondAccessRequestRejected:
		return accessRequestRejected(present), true
	case CondConsentExpected:
		return consentExpected(present), true
	case CondMembershipObjectStep:
		return membershipObjectStep(present), true
	case CondControllerVerbRefused:
		_, ok := present.Get(KeyRESTActionName)
		return ok || membershipObjectVerbWrong(present) || actionIs(present, ActionAuditGap), true
	case CondMembershipObjectDirect:
		return membershipObjectStep(present) && strOf(present, KeyMembershipOrigin) == "direct", true
	case CondMembershipObjectUIDExpected:
		return grantStep(present) || membershipObjectStep(present) && strOf(present, KeyOutcome) == OutcomeSuccess, true
	case CondMembershipObjectNamed:
		return grantStep(present) || membershipObjectStep(present), true
	case CondMembershipObjectFailed:
		return membershipObjectStep(present) && slices.Contains([]string{OutcomeFailure, OutcomeUnknown}, strOf(present, KeyOutcome)), true
	case CondMembershipOriginAllowed:
		return actionIs(present, ActionMembershipJoin, ActionMembershipLeave) || membershipObjectStep(present), true
	case CondAccessBindingWrite:
		return accessBindingWriteRec(present), true
	case CondAccessRoleWrite:
		return accessRoleWriteRec(present), true
	case CondAccessWrite:
		return accessWriteRec(present), true
	case CondAccountGroupWrite:
		return accountWriteRec(present), true
	case CondInvitationWrite:
		return invitationWriteRec(present), true
	case CondMembershipOrBaseline:
		return actionIs(present, ActionMembershipJoin, ActionMembershipLeave, ActionMembershipBaseline) || membershipObjectStep(present), true
	case CondAffectedUIDAllowed:
		return actionIs(present, ActionMembershipJoin, ActionMembershipLeave, ActionMembershipBaseline, ActionUserDelete) || membershipObjectStep(present) || personIDAllowed(present), true
	case CondMembershipOriginReferenced:
		return (actionIs(present, ActionMembershipJoin, ActionMembershipLeave) || membershipObjectStep(present)) && slices.Contains([]string{"invitation", "access_request"}, strOf(present, KeyMembershipOrigin)), true
	case CondOriginRefNameAllowed:
		return (actionIs(present, ActionMembershipJoin, ActionMembershipLeave) || membershipObjectStep(present)) && strOf(present, KeyMembershipOrigin) == "invitation", true
	case CondBaselineWithGroup:
		return actionIs(present, ActionMembershipBaseline) && present.Has(KeyMembershipGroup), true
	case CondBaselineWithoutGroup:
		return actionIs(present, ActionMembershipBaseline) && !present.Has(KeyMembershipGroup), true
	case CondGroupNamedAllowed:
		return actionIs(present, groupActions...) || actionIs(present, ActionMembershipBaseline) || membershipObjectStep(present) || idpActionIs(present, idpAdminActions), true
	case CondGroupCountAllowed:
		return actionIs(present, ActionGroupDelete) || (actionIs(present, ActionMembershipBaseline) && present.Has(KeyMembershipGroup)), true
	case CondAccessRoleAllowed:
		return actionIs(present, ActionCampaignDecide) || accessBindingWriteRec(present), true
	case CondAccessBasisNeeded:
		return accessBasisNeeded(present), true
	case CondAccessBasisContradictsOutcome:
		return accessBasisContradicts(present), true
	case CondObjectScopeContradicts:
		return objectScopeContradicts(present), true
	case CondAccessCreatedByUpdate:
		return accessCreatedByUpdate(present), true
	case CondAccessBeforeExpected:
		return accessBeforeExpected(present), true
	case CondAccountBeforeExpected:
		return accountBeforeExpected(present), true
	case CondAccessPersonRecipient:
		return accessPersonRecipient(present), true
	case CondAccessRecipientsCountMismatch:
		return accessRecipientsCountMismatch(present), true
	case CondApprovalStepNoneAllowed:
		return accessBindingWriteRec(present), true
	case CondAffectedUserRequired:
		return (actionIs(present, sessionActions...) && strOf(present, KeyOutcome) == OutcomeSuccess) || moveSucceeded(present) || retireSucceeded(present) || accessPersonRecipient(present), true
	case CondNoChange:
		return has(KeyNoChange), true
	case CondGrantExchangeApproved:
		return actionIs(present, ActionGrantExchange) && strOf(present, KeyOutcome) == OutcomeSuccess, true
	case CondAudienceExchangeIssued:
		return actionIs(present, ActionTokenExchange) && strOf(present, KeyOutcome) == OutcomeSuccess, true
	case CondGrantExchangeApprover:
		if !actionIs(present, ActionGrantExchange) {
			return false, true
		}
		o, ok := present.Get(KeyOutcome)
		if ok && o.Type() == attribute.STRING && o.AsString() == OutcomeSuccess {
			return true, true
		}
		return strOf(present, KeyDenialReason) == DenialReasonGrantNotApproved, true
	case CondIssuedOrAudienceRefused:
		o, ok := present.Get(KeyOutcome)
		if ok && o.Type() == attribute.STRING && o.AsString() == OutcomeSuccess {
			return true, true
		}
		r, ok := present.Get(KeyDenialReason)
		return ok && r.Type() == attribute.STRING && r.AsString() == DenialReasonAudienceNotAllowed, true
	}
	if holds, known := evalSignInLinkCondition(c, present); known {
		return holds, true
	}
	return evalIdentityProviderCondition(c, present)
}

const (
	objectRefPrefix    = "krateo.audit.object_ref."
	causeRefPrefix     = "krateo.audit.cause_ref."
	clientPrefix       = "krateo.audit.client."
	confirmedSetPrefix = "krateo.audit.client.confirmed_set."
)

// contentWriteVerbs are the krateo.audit.verb values of a write that creates
// or replaces an object's content (condition content_write).
var contentWriteVerbs = []string{"create", "update"}

// ContentWriteVerbs returns the krateo.audit.verb values of a write that
// creates or replaces an object's content: the only records a content hash
// (krateo.audit.object_ref.content_sha256) may be written on.
func ContentWriteVerbs() []string { return slices.Clone(contentWriteVerbs) }

// writeVerbs are the krateo.audit.verb values of a write (condition write):
// the apiserver's mutating verbs, and the non-resource POST and PUT (a PATCH
// or DELETE is spelled the same in both rules).
var writeVerbs = []string{"create", "update", "patch", "delete", "deletecollection", "post", "put"}

// WriteVerbs returns the krateo.audit.verb values that make a record a write.
func WriteVerbs() []string { return slices.Clone(writeVerbs) }

// k8sTarget reports whether the record names a Kubernetes object.
func k8sTarget(present *record.Record) bool {
	if _, ok := present.Get(KeyNamespace); ok {
		return true
	}
	return present.HasPrefix(objectRefPrefix)
}

// targets counts the target keys of writer w the record carries.
func targets(w Writer, present map[string]attribute.Value) int {
	n := 0
	for _, k := range schemaTarget.KeysFor(w) {
		if _, ok := present[k]; ok {
			n++
		}
	}
	return n
}

// markerExcludesKey reports whether the marker m and its key together on one record are a finding. They
// are for every marker but acted_by_name, whose key is also written beside the marker on a
// membership.leave (v0.34.0): there the name and the marker stay valid, and only the three steps a
// person did and a revoke (v0.35.0) take the pair as a finding.
func markerExcludesKey(m string, present *record.Record) bool {
	return m != MarkerActedByName || grantPersonStep(present) || actionIs(present, ActionGrantRevoke)
}

// markerKey maps each key marker to its key.
var markerKey = func() map[string]string {
	m := map[string]string{}
	for _, k := range schemaKeys {
		if k.Marker != "" {
			m[k.Marker] = k.Name
		}
	}
	return m
}()

// markersOf returns the markers krateo.audit.incomplete lists.
func markersOf(present map[string]attribute.Value) map[string]bool {
	v, ok := present[KeyIncomplete]
	if !ok || v.Type() != attribute.STRING || v.AsString() == "" {
		return nil
	}
	out := map[string]bool{}
	for _, m := range strings.Split(v.AsString(), ",") {
		out[m] = true
	}
	return out
}

// explicitOnlyMarkers are the markers that Emit raises only when the Event says so (v0.34.0):
// Event.SourceIPsOmitted on the gateway writer and Event.DryRunUnknown on the request writer.
type explicitKey struct {
	w      Writer
	marker string
}

// markWithKeyAllowed are the pairs of writer and marker for which the key and the marker may be on one
// record (v0.34.0): the gateway keeps the last hop of a chain it left out, and says that the rest is missing.
var markWithKeyAllowed = map[explicitKey]bool{{WriterGateway, "source_ips"}: true}

var explicitOnlyMarkers = map[explicitKey]bool{{WriterGateway, "source_ips"}: true, {WriterRequest, "dry_run"}: true}

// missingMarkers returns, in schema order, the markers of the gaps attrs has
// for every writer in ws that can write the key: a key is marked when each of
// them would have to write it here. The target marker is listed when the
// record names no target.
//
// A marker that is explicit only (explicitOnlyMarkers) is listed only when the caller names it in
// explicit: a writer that simply did not write the key is a fault of the writer, not a gap it
// declared (v0.34.0: the gateway's source_ips and the request writer's dry_run).
func missingMarkers(ws []Writer, attrs []attribute.KeyValue, explicit ...string) []string {
	present := map[string]attribute.Value{strictSentinel: attribute.BoolValue(true)} // Emit always marks (v33_signal and v34_signal)
	for _, kv := range attrs {
		present[string(kv.Key)] = kv.Value
	}
	var out []string
	for i := range schemaKeys {
		spec := &schemaKeys[i]
		if spec.Marker == "" {
			continue
		}
		if _, here := present[spec.Name]; here {
			continue
		}
		if !slices.Contains(explicit, spec.Marker) && slices.ContainsFunc(ws, func(w Writer) bool { return explicitOnlyMarkers[explicitKey{w, spec.Marker}] }) {
			continue
		}
		gap, writable := true, false
		for _, w := range ws {
			r := spec.Writers[w]
			if r.Level <= LevelNotEstablished {
				continue
			}
			writable = true
			if !MarkerAllowed(spec.Marker, w) {
				// A writer that cannot raise the marker leaves the gap
				// unmarked, so a record that any such writer might have
				// written is never marked for it (a pam-only marker).
				gap = false
				break
			}
			if !mustWriteKey(spec, w, record.New(present)) || !markableHere(r, record.New(present)) {
				gap = false
				break
			}
		}
		if gap && writable {
			out = append(out, spec.Marker)
		}
	}
	// The target is a gap when no writer in ws finds one of its target keys.
	// A summary of repeated attempts names no target and is no gap (v0.26.0).
	if !slices.ContainsFunc(ws, func(w Writer) bool { return targets(w, present) > 0 || schemaTarget.Writers[w] == TargetNone }) && !isRepeated(present) && !actionIs(record.New(present), ActionAuditGap) {
		// the record of a gap names no object and no endpoint (v0.34.0): no gap to mark
		out = append(out, schemaTarget.Marker)
	}
	return out
}

// checkValue checks one value against its key's type, enum (the key's, or
// the writer's own closed set r.Values) and format.
func checkValue(spec *KeySpec, r Requirement, v attribute.Value) (Reason, bool) {
	if !hasType(spec.Type, v) {
		return ReasonBadType, true
	}
	if !allValidUTF8(v) {
		return ReasonInvalidUTF8, true
	}
	switch spec.Type {
	case TypeString:
		s := v.AsString()
		if s == "" {
			return ReasonEmpty, true
		}
		if len(spec.Values) > 0 && !slices.Contains(spec.Values, s) {
			return ReasonBadEnum, true
		}
		if len(r.Values) > 0 && !slices.Contains(r.Values, s) {
			return ReasonBadEnum, true
		}
	case TypeBool:
		if len(spec.Values) > 0 && !slices.Contains(spec.Values, strconv.FormatBool(v.AsBool())) {
			return ReasonBadEnum, true
		}
	case TypeStringSlice:
		if n := len(stringList(v)); n == 0 && !spec.EmptyList {
			return ReasonEmpty, true
		} else if spec.MaxItems > 0 && n > spec.MaxItems {
			return ReasonOutOfRange, true
		}
	case TypeInt:
		if spec.Min != nil && v.AsInt64() < *spec.Min {
			return ReasonOutOfRange, true
		}
		if r.Min != nil && v.AsInt64() < *r.Min || r.Max != nil && v.AsInt64() > *r.Max {
			return ReasonOutOfRange, true
		}
	}
	if r.Format != "" {
		// This writer's own format, beside the key's; for a string list, each
		// element.
		switch spec.Type {
		case TypeString:
			if !ValidFormat(r.Format, v.AsString()) {
				return ReasonBadFormat, true
			}
		case TypeStringSlice:
			for _, e := range stringList(v) {
				if !ValidFormat(r.Format, e) {
					return ReasonBadFormat, true
				}
			}
		}
	}
	if spec.Format != "" {
		// The format's exported validator (ValidFormat), the one rule writers
		// use too; a string list's format applies to each element.
		values := []string{v.AsString()}
		if spec.Type == TypeStringSlice {
			values = stringList(v)
		}
		for _, e := range values {
			if !ValidFormat(spec.Format, e) {
				return ReasonBadFormat, true
			}
		}
	}
	return "", false
}

// hasType reports whether v is of type t. A string list is a STRINGSLICE or a
// SLICE of strings: both are an OTLP array of strings on the wire.
func hasType(t ValueType, v attribute.Value) bool {
	switch t {
	case TypeString:
		return v.Type() == attribute.STRING
	case TypeBool:
		return v.Type() == attribute.BOOL
	case TypeInt:
		return v.Type() == attribute.INT64
	case TypeStringSlice:
		if v.Type() == attribute.STRINGSLICE {
			return true
		}
		if v.Type() != attribute.SLICE {
			return false
		}
		for _, e := range v.AsSlice() {
			if e.Type() != attribute.STRING {
				return false
			}
		}
		return true
	}
	return false
}

// stringList returns the strings of a string-list value.
func stringList(v attribute.Value) []string {
	if v.Type() == attribute.STRINGSLICE {
		return v.AsStringSlice()
	}
	var out []string
	for _, e := range v.AsSlice() {
		out = append(out, e.AsString())
	}
	return out
}

// markerNotAllowed reports whether the krateo.audit.incomplete value v lists a
// marker writer w cannot raise (MarkerAllowed).
func markerNotAllowed(w Writer, v attribute.Value) bool {
	if v.Type() != attribute.STRING {
		return false
	}
	for _, m := range strings.Split(v.AsString(), ",") {
		if !MarkerAllowed(m, w) {
			return true
		}
	}
	return false
}
