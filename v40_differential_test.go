package audit

import "testing"

// A record that uses nothing of v0.40.0 is judged and written as v0.39.0 did.
func TestDifferential_V0390(t *testing.T) { differentialAgainst(t, "v0.39.0") }
