package audit

import (
	"testing"

	"go.opentelemetry.io/otel/attribute"
)

// v0.23.0: krateo.audit.pam.grant_id on a denied record. It names the grant the
// verified token named; it is never written when the refusal came before the
// token named one.

func TestGrantID_DeniedRecordByReason(t *testing.T) {
	unexpected := Violation{Key: KeyPAMGrantID, Reason: ReasonUnexpected}
	for reason, forbidden := range map[string]bool{
		DenialReasonGrantClaimInvalid: true,
		DenialReasonAudienceMissing:   true,
		DenialReasonAudienceMismatch:  true,
		DenialReasonDelegationRefused: false,
		DenialReasonSubjectInvalid:    false,
		// The other refusals follow a token that named a grant: allowed.
		DenialReasonGrantNotActive: false,
	} {
		t.Run(reason, func(t *testing.T) {
			denied := with(pamDenied(), attribute.String(KeyDenialReason, reason))
			if reason == DenialReasonDelegationRefused {
				denied = with(denied, attribute.String(KeyActorClass, "agent"), attribute.String(KeyOnBehalfOf, "bob"),
					attribute.StringSlice(KeyDelegation, []string{"agent:alice", "human:bob"}))
			}
			withGrant := Check(WriterPAM, with(denied, attribute.String(KeyPAMGrantID, "grant-0001")))
			noGrant := Check(WriterPAM, without(denied, KeyPAMGrantID))
			if got := has(withGrant, unexpected); got != forbidden {
				t.Errorf("grant_id on a %s denial: unexpected = %v, want %v (%v)", reason, got, forbidden, withGrant)
			}
			if has(noGrant, unexpected) || has(noGrant, Violation{Key: KeyPAMGrantID, Reason: ReasonMissing}) {
				t.Errorf("no grant_id on a %s denial: %v", reason, noGrant)
			}
			// The rule is the only difference the key makes.
			if forbidden {
				if len(withGrant) != len(noGrant)+1 {
					t.Errorf("with %v, without %v", withGrant, noGrant)
				}
			} else if len(withGrant) != len(noGrant) {
				t.Errorf("with %v, without %v", withGrant, noGrant)
			}
		})
	}
}

// An answered record keeps its grant, whatever the reason set says.
func TestGrantID_AnsweredRecordStillNamesTheGrant(t *testing.T) {
	if got := Check(WriterPAM, pamRequestRecord()); len(got) != 0 {
		t.Errorf("answered record: %v", got)
	}
	if got := Check(WriterPAM, without(pamRequestRecord(), KeyPAMGrantID)); !has(got, Violation{Key: KeyPAMGrantID, Reason: ReasonMissing}) {
		t.Errorf("answered record without a grant: %v", got)
	}
}

func TestGrantUnread_Condition(t *testing.T) {
	for reason, want := range map[string]bool{
		"grant_claim_invalid": true, "audience_missing": true, "audience_mismatch": true,
		"delegation_refused": false, "subject_invalid": false, "grant_not_active": false, "": false,
	} {
		if got := Holds(CondGrantUnread, []attribute.KeyValue{attribute.String(KeyDenialReason, reason)}); got != want {
			t.Errorf("grant_unread on reason %q = %v, want %v", reason, got, want)
		}
	}
	if Holds(CondGrantUnread, nil) {
		t.Error("grant_unread holds on a record with no reason")
	}
	if k, ok := LookupKey(KeyPAMGrantID); !ok || k.NotWhen != CondGrantUnread {
		t.Errorf("LookupKey: %+v %v", k, ok)
	}
}
