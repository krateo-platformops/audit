package audit

// The nightly comparison of two sources of the same events (v0.30.0): the
// identity provider's events against the records of the audit table, by the
// event id each record carries. The result is one record a day, written also
// when nothing is missing, so that a missing daily result is itself visible.
// It holds numbers, the day and closed words only: no name, no address and no
// id. There is one record per realm (krateo.audit.identity_provider.realm) and
// per source (krateo.audit.compare.source), every night.

// ActionAuditCompare is the krateo.action of that record, written by the
// action writer. Its krateo.audit.verb is get (the comparison reads two
// sources). Its outcome is success when the comparison ran, whatever it found:
// a count of events still missing above 0 is the alert's business, not a
// failure of the comparison. It is failure, with error.type, when it could not
// run. The retention class of the record is decided where records are stored.
const ActionAuditCompare = "audit.compare"

// compareKeys are the keys of ActionAuditCompare. Only the action writer has
// them: Emit drops them for any other declared writer.
var compareKeys = map[string]bool{
	KeyCompareDay: true, KeyCompareFinal: true, KeyCompareSource: true, KeyCompareNotComparableReason: true,
	KeyCompareAtSource: true, KeyCompareInTrail: true, KeyCompareFetchedAgain: true, KeyCompareStillMissing: true,
	KeyCompareOnlyInTrail: true, KeyCompareRefused: true, KeyCompareUnknownType: true,
}

// CompareActions returns audit.compare (v0.30.0).
func CompareActions() []string { return []string{ActionAuditCompare} }

// compareSources and compareReasons are the closed sets of
// krateo.audit.compare.source and krateo.audit.compare.not_comparable_reason.
var (
	compareSources = []string{"user_events", "admin_events"}
	compareReasons = []string{"events_off", "type_not_enabled", "retention_too_short", "source_unreachable"}
)
