package audit

import (
	"context"

	"go.opentelemetry.io/otel/attribute"
	lognoop "go.opentelemetry.io/otel/log/noop"
)

// FixedPointCycles is the number of strict-emit rounds that omitted every
// reported key because no finer rule chose (a pure cycle), since the last
// ResetFixedPointCycles.
func FixedPointCycles() int64 { return fixedPointCycles.Load() }

// ResetFixedPointCycles zeroes the counter of FixedPointCycles.
func ResetFixedPointCycles() { fixedPointCycles.Store(0) }

// StrictInOrder builds the attributes Emit would build for ev, lets order
// rearrange them, and runs the strict omit rule on the rearranged list (for
// the test that its result does not depend on the order).
func StrictInOrder(ctx context.Context, w Writer, ev Event, order func([]attribute.KeyValue)) (kept []attribute.KeyValue, refused []string) {
	e := New(lognoop.NewLoggerProvider().Logger("test"), WithWriter(w))
	attrs := attributes(ctx, ev, e.actorOf(ev))
	if dry, ok := e.dryRun(ev, attrs); ok {
		attrs = append(attrs, attribute.Bool(KeyDryRun, dry))
	}
	attrs = withLegacyKeysFor(w, attrs)
	order(attrs)
	return strictAttributes(w, attrs)
}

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
