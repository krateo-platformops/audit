package audit

import (
	"slices"

	"go.opentelemetry.io/otel/attribute"
)

// The krateo.action literals of the pam writer (v0.19.0). Check enforces them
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

// The values of krateo.audit.content.capture (v0.19.0): how the capture of a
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

// recordedSubresources are the subresources the proxy records a session of:
// exec and attach (a .cast recording) and port-forward (a .pfwd one). A watch
// is a pam.stream too, and has no session and no recording.
var recordedSubresources = []string{"exec", "attach", "portforward"}

// subresourceIs reports whether krateo.audit.object_ref.subresource is one of subs.
func subresourceIs(present map[string]attribute.Value, subs ...string) bool {
	v, ok := present[KeyObjectSubresource]
	return ok && v.Type() == attribute.STRING && slices.Contains(subs, v.AsString())
}

// captureStored reports whether krateo.audit.content.capture says a recording
// was stored: complete, or terminated at the cap.
func captureStored(present map[string]attribute.Value) bool {
	v, ok := present[KeyContentCapture]
	return ok && v.Type() == attribute.STRING && (v.AsString() == ContentCaptureComplete || v.AsString() == ContentCaptureTerminatedAtCap)
}

// answered reports whether krateo.audit.outcome is success or failure: the
// proxy forwarded the request, or failed in it, and answered with a status.
func answered(present map[string]attribute.Value) bool {
	v, ok := present[KeyOutcome]
	return ok && v.Type() == attribute.STRING && (v.AsString() == OutcomeSuccess || v.AsString() == OutcomeFailure)
}

// recordedStream reports whether the record is the answered close record of a
// stream the proxy recorded (condition pam_recorded_stream).
func recordedStream(present map[string]attribute.Value) bool {
	return phaseIs(present, RecordPhaseClose) && subresourceIs(present, recordedSubresources...) && answered(present)
}

// servedReplay reports whether the record is a replay that fetched a
// recording (condition pam_served_replay).
func servedReplay(present map[string]attribute.Value) bool {
	v, ok := present[KeyOutcome]
	return actionIs(present, ActionPAMReplay) && ok && v.Type() == attribute.STRING && v.AsString() == OutcomeSuccess
}
