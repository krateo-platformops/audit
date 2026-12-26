package audit

import (
	"slices"
	"strings"
	"time"

	"go.opentelemetry.io/otel/attribute"

	"github.com/krateo-platformops/audit/internal/record"
)

// ActionConsentRecord (v0.35.0, the controller writer's): a consent a person gave was recorded.
// It says that a consent was recorded, not that anything was written elsewhere. Outcome success; the
// three keys krateo.audit.consent.kind, text_version and given_at are required on it, and no mark
// excuses them. The object is named as on the writer's other records (krateo.audit.object_ref.*).
const ActionConsentRecord = "consent.record"

// ActionConsentWithdraw (v0.35.0, the controller writer's): a consent was withdrawn. Outcome success. The
// three keys krateo.audit.consent.* are optional on it but still all three or none; given_at is then the
// time of the consent that is withdrawn, and the time of the record is the time of the withdrawal.
const ActionConsentWithdraw = "consent.withdraw"

// ConsentKindNewsletter is the one value of krateo.audit.consent.kind.
const ConsentKindNewsletter = "newsletter"

// consentKinds is the closed list of krateo.audit.consent.kind.
var consentKinds = []string{ConsentKindNewsletter}

// ConsentKinds returns the values of krateo.audit.consent.kind.
func ConsentKinds() []string { return slices.Clone(consentKinds) }

// consentKeys are the keys of a recorded consent, all three or none: required on consent.record, optional on the
// controller's other actions (consent.withdraw, or the record of a write to a CRM that also records the consent).
var consentKeys = []string{KeyConsentKind, KeyConsentTextVersion, KeyConsentGivenAt}

// consentExpected is the condition consent_expected: the keys krateo.audit.consent.* are required, because the
// action is consent.record, or because one of them is on the record with a value (they are all written or none).
// A key with an empty value does not count as on the record, as in the stored table, where an absent key and an
// empty one read the same; the empty value is reported on its own, as empty. On any other action of the
// controller they are optional, so a record with one or two of them is missing the others.
func consentExpected(present *record.Record) bool {
	if actionIs(present, ActionConsentRecord) {
		return true
	}
	for _, k := range consentKeys {
		if strOf(present, k) != "" {
			return true
		}
	}
	return false
}

// ValidConsentTime reports whether v is the form of krateo.audit.consent.given_at: RFC 3339 in UTC,
// written with the offset Z.
func ValidConsentTime(v string) bool {
	if !strings.HasSuffix(v, "Z") {
		return false
	}
	_, err := time.Parse(time.RFC3339, v)
	return err == nil
}

// FormatConsentTime is the form Emit writes krateo.audit.consent.given_at in.
func FormatConsentTime(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

// consentAttributes are the consent keys of an Event, written on any action. Each is written
// only when its value is one the schema accepts: a value that is not, or a time later than recordAt (the time of the record itself), is
// left out and never cut or corrected, and Check then reports the key as missing. No mark names it:
// the writer has the object in hand, so no mark excuses a key of consent.record.
func consentAttributes(ev Event, recordAt time.Time) []attribute.KeyValue {
	var out []attribute.KeyValue
	if slices.Contains(consentKinds, ev.ConsentKind) {
		out = append(out, attribute.String(KeyConsentKind, ev.ConsentKind))
	}
	if ValidFormat(FormatConsentTextVersion, ev.ConsentTextVersion) {
		out = append(out, attribute.String(KeyConsentTextVersion, ev.ConsentTextVersion))
	}
	if !ev.ConsentGivenAt.IsZero() && !ev.ConsentGivenAt.After(recordAt) {
		out = append(out, attribute.String(KeyConsentGivenAt, FormatConsentTime(ev.ConsentGivenAt)))
	}
	return out
}
