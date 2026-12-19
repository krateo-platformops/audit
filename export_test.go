package audit

// JointProbeStats reports the largest number of combinations a conditionReads
// search needed and the number of searches that went past the bound, since the
// last ResetJointProbeStats (for the tests of strict emit).
func JointProbeStats() (largest, capped int64) {
	return jointProbesLargest.Load(), jointProbesCapped.Load()
}

// ResetJointProbeStats zeroes the counters of JointProbeStats.
func ResetJointProbeStats() { jointProbesLargest.Store(0); jointProbesCapped.Store(0) }

// SetJointProbeCap lowers (or restores) the bound and returns the previous one.
func SetJointProbeCap(n int) int { old := jointProbeCap; jointProbeCap = n; return old }

// MaxJointProbes is the bound the library ships.
const MaxJointProbes = maxJointProbes
