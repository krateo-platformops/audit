package audit

import (
	"regexp"
	"slices"

	"go.opentelemetry.io/otel/attribute"

	"github.com/krateo-platformops/audit/internal/record"
)

// v0.39.0: the person, the group and the groups an administrator's action of an
// identity provider is about, and the administrator who uses the session of an
// account. All of it is the identity_provider writer's.

// IdentityProviderResourceTypeUser is the
// krateo.audit.identity_provider.resource_type of an account. On an
// ActionIDPAdminCreate of this type that succeeded the record may say which
// groups the account had when the event was read
// (Event.IdentityProvider.GroupsAtReading).
const IdentityProviderResourceTypeUser = "USER"

// IdentityProviderResourceTypeRealm is the
// krateo.audit.identity_provider.resource_type of a realm. A provider may give
// it to the creation of an account, and only the path then says what was
// created: with a path of IdentityProviderUserPathPattern the record may carry
// the groups of the account, as with IdentityProviderResourceTypeUser.
const IdentityProviderResourceTypeRealm = "REALM"

// IdentityProviderUserPathPattern is the RE2 pattern of a
// krateo.audit.identity_provider.resource_path that names one account and
// nothing else: users/ and one id, with the characters of format resource_path.
// Nothing stands before it and no slash follows.
const IdentityProviderUserPathPattern = `^users/[^\x00-\x1f\x7f-\x9f\x{200b}-\x{200f}\x{2028}-\x{202e}\x{2060}-\x{2064}\x{2066}-\x{2069}\x{feff}/?#]+$`

var idpUserPathRE = regexp.MustCompile(IdentityProviderUserPathPattern)

// The markers of the identity_provider writer alone (v0.39.0), in
// krateo.audit.incomplete.
const (
	// MarkerActorID: the id of the administrator of an
	// idp.account.impersonated is not known. Emit writes it when Event.UserID is
	// empty, or is the id of the account itself. Valid on that action only.
	MarkerActorID = "actor_id"
	// MarkerImpersonatorID: the session of the account was in an
	// administrator's hands, and the id of the administrator is not known. Emit
	// writes it when Event.IdentityProvider.Impersonator says anything and gives
	// no id that can be written. Valid on the actions of ImpersonatorActions.
	MarkerImpersonatorID = "impersonator_id"
	// MarkerResourcePath: the provider gave no path of the resource, or one that
	// is not of format resource_path. Emit writes it on an idp.admin.* without a
	// path.
	MarkerResourcePath = "resource_path"
	// MarkerGroupsAtReading: the groups of an account an administrator created
	// were asked for and could not be read. Emit writes it only when
	// Event.IdentityProvider.GroupsAtReadingUnknown says so.
	MarkerGroupsAtReading = "groups_at_reading"
)

// Impersonator is the administrator in whose hands the session of an account
// was (v0.39.0). Its zero value says nothing. It is for the actions of
// ImpersonatorActions: on ActionIDPAccountImpersonated the administrator is the
// actor (Event.UserID, Event.UserName, Event.IdentityProvider.ActorRealm).
type Impersonator struct {
	// ID is the provider's id of the administrator ->
	// krateo.audit.identity_provider.impersonator.id. When it is empty and any
	// other field is set, the record is marked MarkerImpersonatorID.
	ID string
	// Name is the administrator's name, when known ->
	// krateo.audit.identity_provider.impersonator.name.
	Name string
	// Realm is the administrator's realm, when it is not the event's ->
	// krateo.audit.identity_provider.impersonator.realm.
	Realm string
	// Unknown says that the session was in an administrator's hands and that
	// nothing else is known: the record is marked MarkerImpersonatorID. It
	// changes nothing when ID is set.
	Unknown bool
}

func (i Impersonator) said() bool { return i != (Impersonator{}) }

// impersonatorActions are the actions on which the record may name an
// impersonator (condition idp_impersonator_actions).
var impersonatorActions = slices.DeleteFunc(IdentityProviderSessionActions(), func(a string) bool { return a == ActionIDPAccountImpersonated })

// ImpersonatorActions returns the actions of the identity_provider writer that
// may carry krateo.audit.identity_provider.impersonator.* (v0.39.0): idp.signin,
// idp.signout and idp.account.* other than idp.account.impersonated.
func ImpersonatorActions() []string { return slices.Clone(impersonatorActions) }

// ImpersonatedSession reports whether a record of the identity_provider writer
// is of a session an administrator opened in the place of the account's owner
// (v0.39.0): the action is idp.account.impersonated, or the record carries a
// krateo.audit.identity_provider.impersonator.* key or the marker
// impersonator_id. Such a record is not the account owner's own action. On
// idp.account.impersonated the actor (user.id) is the administrator and the
// account is krateo.audit.affected_user.*; on every other one user.id is the
// account and the administrator is the impersonator.
func ImpersonatedSession(attrs []attribute.KeyValue) bool {
	present := make(map[string]attribute.Value, len(attrs))
	for _, kv := range attrs {
		present[string(kv.Key)] = kv.Value
	}
	r := record.New(present)
	return actionIs(r, ActionIDPAccountImpersonated) || r.HasPrefix(impersonatorPrefix) || hasMarkerRec(r, MarkerImpersonatorID)
}

const impersonatorPrefix = "krateo.audit.identity_provider.impersonator."

// idpActorIsAccount reports whether what stands as the actor of an
// idp.account.impersonated is the account itself: the same id, or, with no id
// and no realm of the actor's other than the event's, the same name.
func idpActorIsAccount(action, id, name, actorRealm, realm, accountID, accountName string) bool {
	if action != ActionIDPAccountImpersonated {
		return false
	}
	if id != "" {
		return id == accountID
	}
	return (actorRealm == "" || actorRealm == realm) && name != "" && name == accountName
}

// ownActorLeftOut reports whether Emit leaves the actor of ev out because it is
// the account itself (idpActorIsAccount). An id and a realm the strict step
// refuses do not reach the record, so the name is compared as if they were not
// given: they are no sign of another person.
func ownActorLeftOut(ev Event) bool {
	same := func(id, actorRealm string) bool {
		return idpActorIsAccount(ev.Action, id, ev.UserName, actorRealm, ev.IdentityProvider.Realm, ev.AffectedUserUID, ev.AffectedUser)
	}
	id, actorRealm := ev.UserID, ev.IdentityProvider.ActorRealm
	if same(id, actorRealm) {
		return true
	}
	if !ValidPrintableText(id) {
		id = ""
	}
	if !ValidRealmName(actorRealm) {
		actorRealm = ""
	}
	return same(id, actorRealm)
}

// idpPersonRefused reports whether ev, an administrator's action or the opening
// of a session, names the person by an id that cannot be written.
func idpPersonRefused(ev Event) bool {
	return (slices.Contains(idpAdminActions, ev.Action) || ev.Action == ActionIDPAccountImpersonated) &&
		ev.AffectedUserUID != "" && !ValidPrintableText(ev.AffectedUserUID)
}

func idpUserCreated(present *record.Record) bool {
	return actionIs(present, ActionIDPAdminCreate) && idpResourceIsAccount(present) && outcomeIs(present, OutcomeSuccess)
}

// idpResourceIsAccount reports whether the resource of an administrator's action
// is an account: by its type, or, where the type is the realm, by its path.
func idpResourceIsAccount(present *record.Record) bool {
	switch strOf(present, KeyIdentityProviderResourceType) {
	case IdentityProviderResourceTypeUser:
		return true
	case IdentityProviderResourceTypeRealm:
		p := strOf(present, KeyIdentityProviderResourcePath)
		return ValidResourcePath(p) && idpUserPathRE.MatchString(p)
	}
	return false
}

// evalIDPAdminCondition evaluates the conditions of v0.39.0; known is false for
// any other condition.
func evalIDPAdminCondition(c Condition, present *record.Record) (holds, known bool) {
	switch c {
	case CondIDPAccountOrAdmin:
		return idpActionIs(present, idpAccountActions) || idpActionIs(present, idpAdminActions), true
	case CondIDPUserCreated:
		return idpUserCreated(present), true
	case CondIDPGroupsListed:
		return present.Has(KeyIdentityProviderGroupsAtReading), true
	case CondIDPGroupsCounted:
		return present.Has(KeyIdentityProviderGroupsAtReadingCount), true
	case CondIDPImpersonated:
		return actionIs(present, ActionIDPAccountImpersonated), true
	case CondIDPImpersonatorActions:
		return actionIs(present, impersonatorActions...), true
	case CondIDPImpersonatorNamed:
		return present.Has(KeyIdentityProviderImpersonatorName) || present.Has(KeyIdentityProviderImpersonatorRealm), true
	}
	return false, false
}

// idpMarkerOutOfPlace reports whether the identity_provider writer may not name
// marker m on this record: each of these markers speaks of a fact only some of
// its records have.
func idpMarkerOutOfPlace(m string, present *record.Record) bool {
	switch m {
	case MarkerAffectedUserName:
		return !present.Has(KeyAffectedUserUID)
	case markerMembershipGroup:
		return !idpActionIs(present, idpAdminActions) || !present.Has(KeyIdentityProviderGroupID)
	case MarkerResourcePath:
		return !idpActionIs(present, idpAdminActions)
	case MarkerGroupsAtReading:
		return !idpUserCreated(present)
	case MarkerAccessListEntry:
		return !present.Has(KeyIdentityProviderGroupsAtReading)
	}
	return false
}

const markerMembershipGroup = "membership_group"

// idpAdminAttributes are the keys of v0.39.0 from the Event, and whether an
// entry of the list of groups was left out (the marker access_list_entry) or the
// list was cut (value_left_out). Groups the Event leaves nil are not known: no
// key. An empty list is none: an empty list and the count 0.
func idpAdminAttributes(ev Event) (attrs []attribute.KeyValue, entryLeftOut, listCut bool) {
	add := func(k, v string) {
		if v != "" {
			attrs = append(attrs, attribute.String(k, v))
		}
	}
	p := ev.IdentityProvider
	add(KeyIdentityProviderGroupID, p.GroupID)
	if p.GroupsAtReading != nil {
		r := buildAccessList(p.GroupsAtReading, ValidGroupPath, MaxListEntries, false)
		attrs = append(attrs, attribute.StringSlice(KeyIdentityProviderGroupsAtReading, r.kept),
			attribute.Int64(KeyIdentityProviderGroupsAtReadingCount, r.count))
		entryLeftOut, listCut = r.leftOut, r.cut
	}
	add(KeyIdentityProviderImpersonatorID, p.Impersonator.ID)
	add(KeyIdentityProviderImpersonatorName, p.Impersonator.Name)
	add(KeyIdentityProviderImpersonatorRealm, p.Impersonator.Realm)
	return attrs, entryLeftOut, listCut
}

// idpAdminMarkers are the markers of v0.39.0 that attrs, the record as it will
// be written, needs and that no key's absence shows by itself: the Event says
// that a fact was asked for and not found, or gives one that cannot be written.
func idpAdminMarkers(ev Event, attrs []attribute.KeyValue, entryLeftOut bool) []string {
	present := make(map[string]attribute.Value, len(attrs))
	for _, kv := range attrs {
		present[string(kv.Key)] = kv.Value
	}
	r := record.New(present)
	if !idpActionIs(r, idpActions) {
		return nil
	}
	p := ev.IdentityProvider
	var out []string
	mark := func(needed bool, m, key string) {
		if needed && !r.Has(key) && !idpMarkerOutOfPlace(m, r) {
			out = append(out, m)
		}
	}
	mark(p.AffectedUserNameUnknown, MarkerAffectedUserName, KeyAffectedUser)
	mark(p.MembershipGroupUnknown || ev.MembershipGroup != "", markerMembershipGroup, KeyMembershipGroup)
	mark(p.GroupsAtReadingUnknown, MarkerGroupsAtReading, KeyIdentityProviderGroupsAtReading)
	mark(p.Impersonator.said() && actionIs(r, impersonatorActions...), MarkerImpersonatorID, KeyIdentityProviderImpersonatorID)
	if entryLeftOut && !idpMarkerOutOfPlace(MarkerAccessListEntry, r) {
		out = append(out, MarkerAccessListEntry)
	}
	return out
}

// groupsAtReadingProblems are the findings about the list of groups of a created
// account: sorted, none twice, within its limits, never longer than its count,
// and shorter only with the mark that says so (value_left_out or
// access_list_entry). The mark that is not there is reported as
// krateo.audit.incomplete, missing. The list is of v0.39.0, so its limits hold on
// every record and not only on one with the signal of v0.33.0.
func groupsAtReadingProblems(present map[string]attribute.Value, view *record.Record) []Violation {
	v, ok := present[KeyIdentityProviderGroupsAtReading]
	if !ok || !hasType(TypeStringSlice, v) {
		return nil
	}
	l := stringList(v)
	var out []Violation
	switch {
	case !slices.IsSorted(l):
		out = append(out, Violation{Key: KeyIdentityProviderGroupsAtReading, Reason: ReasonBadFormat})
	case len(slices.Compact(slices.Clone(l))) != len(l):
		out = append(out, Violation{Key: KeyIdentityProviderGroupsAtReading, Reason: ReasonDuplicate})
	}
	if !v33Signal(view) && valueTooLong(KeyIdentityProviderGroupsAtReading, v) {
		out = append(out, Violation{Key: KeyIdentityProviderGroupsAtReading, Reason: ReasonTooLong})
	}
	if n, ok := present[KeyIdentityProviderGroupsAtReadingCount]; ok && n.Type() == attribute.INT64 && n.AsInt64() >= 0 {
		switch {
		case n.AsInt64() < int64(len(l)):
			out = append(out, Violation{Key: KeyIdentityProviderGroupsAtReadingCount, Reason: ReasonOutOfRange})
		case n.AsInt64() > int64(len(l)) && !hasMarkerRec(view, MarkerValueLeftOut) && !hasMarkerRec(view, MarkerAccessListEntry):
			out = append(out, Violation{Key: KeyIncomplete, Reason: ReasonMissing})
		}
	}
	return out
}
