package audit

import (
	"slices"

	"go.opentelemetry.io/otel/attribute"
)

// The krateo.action literals of the pam writer (v0.18.0). Check enforces them
// through krateo.audit.record_phase, which the schema declares per action and
// which a pam record must carry: a pam record with any other action is
// reported there as not-for-action.
const (
	// ActionPAMRequest is a request the proxy served: one record, phase request.
	ActionPAMRequest = "pam.request"
	// ActionPAMStream is a watch or an exec, attach or port-forward stream:
	// an open record and a close record, which share krateo.audit.request_id.
	ActionPAMStream = "pam.stream"
	// ActionPAMReplay is a fetch of a stored session recording: one record,
	// phase request.
	ActionPAMReplay = "pam.replay"
)

// The values of krateo.audit.content.capture (v0.18.0): how the capture of a
// stream's recording ended.
const (
	// ContentCaptureComplete: the whole session was recorded.
	ContentCaptureComplete = "complete"
	// ContentCaptureTerminatedAtCap: the proxy TERMINATED the session when it
	// reached the recording's size cap.
	ContentCaptureTerminatedAtCap = "terminated_at_cap"
	// ContentCaptureFailed: the recording could not be stored.
	ContentCaptureFailed = "failed"
)

// actionIs reports whether krateo.action is one of actions.
func actionIs(present map[string]attribute.Value, actions ...string) bool {
	v, ok := present[KeyAction]
	return ok && v.Type() == attribute.STRING && slices.Contains(actions, v.AsString())
}

// phaseIs reports whether krateo.audit.record_phase is one of phases.
func phaseIs(present map[string]attribute.Value, phases ...string) bool {
	v, ok := present[KeyRecordPhase]
	return ok && v.Type() == attribute.STRING && slices.Contains(phases, v.AsString())
}
