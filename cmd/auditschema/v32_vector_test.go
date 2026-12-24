package main

import (
	"strings"
	"testing"

	"github.com/krateo-platformops/audit"
)

// The request id of a fixed uid, written out: the SQL (base64URLEncode of the
// first 16 bytes of SHA256) and Go (audit.GrantRequestID) must give this value.
// No test here runs ClickHouse's own base64URLEncode; its one-line proof on a
// throwaway ClickHouse is: SELECT base64URLEncode(substring(SHA256('grant:' ||
// '00000000-0000-4000-8000-0000000000c1'), 1, 16)) = 'CfzyAc3_CaxsQuK0Pt0RLg'.
func TestGrantRequestIDVector(t *testing.T) {
	const uid, want = "00000000-0000-4000-8000-0000000000c1", "CfzyAc3_CaxsQuK0Pt0RLg"
	if got := audit.GrantRequestID(uid); got != want {
		t.Errorf("GrantRequestID = %q, want %q", got, want)
	}
	pred := conditionSQL[audit.CondGrantRequestIDMismatch]
	row := map[string]string{audit.KeyAction: audit.ActionGrantApprove, audit.KeyObjectUID: uid, audit.KeyRequestID: want}
	if got, err := evalSQL(pred, row); err != nil || got {
		t.Errorf("the right id is a mismatch: %v %v", got, err)
	}
	row[audit.KeyRequestID] = strings.ToLower(want[:21]) + "x"
	if got, err := evalSQL(pred, row); err != nil || !got {
		t.Errorf("another id is no mismatch: %v %v", got, err)
	}
}
