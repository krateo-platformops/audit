package audit

import (
	"slices"
)

// The record of what could not be sent (v0.34.0). A record says how many records could not be sent,
// since when and why. It holds numbers, times and one closed word, and nothing of the records it
// counts. The export Queue hands a Gap to the writer's own Emitter, which writes it with GapEvent.

// ActionAuditGap is the krateo.action of that record. Its outcome is failure. It names no person and
// no request: the actor, the verb and the request keys are not required of it (and are not written
// by GapEvent).
const ActionAuditGap = "audit.gap"

// The values of krateo.audit.gap.reason (and of Gap.Reason).
const (
	// GapQueueFull: the queue had no room for the records.
	GapQueueFull = "queue_full"
	// GapRefused: the receiver looked at the records and refused them.
	GapRefused = "refused"
	// GapTooLarge: the receiver's size limit.
	GapTooLarge = "too_large"
	// GapShutdown: the writer stopped before they were sent.
	GapShutdown = "shutdown"
)

// gapReasons is the closed list of krateo.audit.gap.reason, in the order it is reported.
var gapReasons = []string{GapQueueFull, GapRefused, GapTooLarge, GapShutdown}

// GapActions returns audit.gap (v0.34.0).
func GapActions() []string { return []string{ActionAuditGap} }

// GapEvent is the Event that records a Gap: pass it to Emit of the writer that uses the queue. The
// time of the record is the time of the last record that was not sent.
func GapEvent(g Gap) Event {
	return Event{
		Action: ActionAuditGap, Outcome: OutcomeFailure, Time: g.Last,
		GapCount: g.Count, GapFirst: g.First, GapLast: g.Last, GapReason: g.Reason,
	}
}

// validGap reports whether the fields of ev make a record of audit.gap: a count of at least 1, two
// times and a reason of the closed list. Emit writes none of the four keys otherwise, and Check
// reports them missing.
func validGap(ev Event) bool {
	return ev.GapCount >= 1 && !ev.GapFirst.IsZero() && !ev.GapLast.IsZero() && slices.Contains(gapReasons, ev.GapReason)
}
