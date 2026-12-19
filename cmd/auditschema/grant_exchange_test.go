package main

import (
	"strings"
	"testing"

	"github.com/krateo-platformops/audit"
)

// The approver is an identity key: the live detector for an identity key
// outside the audit table names it (the grant exchange).
func TestSQL_LeakDetectorNamesTheApprover(t *testing.T) {
	_, sql, _ := runIt(t, "", "sql")
	if !strings.Contains(sql, "'"+audit.KeyApproverUserName+"'") {
		t.Error("the identity-leak detector does not name krateo.audit.approver.user.name")
	}
	// Control: the check can fail. An identity key every release has is named.
	if !strings.Contains(sql, "'user.name'") {
		t.Error("control: the detector does not name user.name")
	}
}
