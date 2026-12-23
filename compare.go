package audit

// The nightly comparison of two sources of the same events (v0.30.0): the
// identity provider's events against the records of the audit table, by the
// event id each record carries. The result is one record a day, written also
// when nothing is missing, so that a missing daily result is itself visible.
// It holds numbers and the day only: no name, no address and no id.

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
	KeyCompareDay: true, KeyCompareCountA: true, KeyCompareCountB: true, KeyCompareFetchedAgain: true,
	KeyCompareStillMissing: true, KeyCompareReportedExtra: true,
}

// CompareActions returns audit.compare (v0.30.0).
func CompareActions() []string { return []string{ActionAuditCompare} }
