package audit

import (
	"slices"
	"strings"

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

// streamSubresources are the subresources a pam.stream that is not a watch
// names. The set is Kubernetes's, not any proxy's: the Kubernetes API's
// session-carrying stream subresources (exec, attach, portforward) plus log.
// exec, attach and portforward are recorded; log is streamed when the caller
// follows it, and is not. Which of them a proxy serves is that proxy's
// coverage (docs/coverage.md), never the library's.
var streamSubresources = []string{"exec", "attach", "portforward", "log"}

// StreamSubresources returns the subresources of a pam.stream that is not a
// watch (v0.19.0): exec, attach, portforward and log.
func StreamSubresources() []string { return slices.Clone(streamSubresources) }

func strOf(present map[string]attribute.Value, k string) string {
	if v, ok := present[k]; ok && v.Type() == attribute.STRING {
		return v.AsString()
	}
	return ""
}

func intOf(present map[string]attribute.Value, k string) (int64, bool) {
	v, ok := present[k]
	if !ok || v.Type() != attribute.INT64 {
		return 0, false
	}
	return v.AsInt64(), true
}

// streamTarget reports whether the record is a pam.stream that is not a watch
// (condition pam_stream_target).
func streamTarget(present map[string]attribute.Value) bool {
	v := strOf(present, KeyVerb)
	return actionIs(present, ActionPAMStream) && v != "" && v != "watch"
}

// subresourceFits is condition pam_subresource_fits: a pam.request never
// addresses a stream's subresource, and a pam.stream that is not a watch names
// one of exec, attach, portforward or log.
func subresourceFits(present map[string]attribute.Value) bool {
	if actionIs(present, ActionPAMRequest) && subresourceIs(present, recordedSubresources...) {
		return false
	}
	sub := strOf(present, KeyObjectSubresource)
	return !(streamTarget(present) && sub != "" && !slices.Contains(streamSubresources, sub))
}

// pathContradicts is condition pam_path_contradicts_record: url.path against
// the record, judged on what the Kubernetes API server derives from the path
// (parseKubePath), never on how the path ends. A path that is no Kubernetes
// API resource path claims nothing.
//
//  1. When the derived subresource is one of the stream subresources, the
//     record is a stream record that names it: a pam.stream that is not a
//     watch whose subresource is that one (or marked missing), or, for log
//     only, a pam.request naming log. Whether or not it names any object.
//  2. When the record names an object key (namespace, resource, name or
//     subresource), they equal what the path derives, with two exceptions:
//     the namespace of a namespace object, and a name a list or watch took
//     from a field selector. RequestInfo sets such a name only when the verb
//     came from the method and the query (a GET or HEAD with no name, which
//     is a list, or a watch with `?watch=true`), so the path ends at the
//     collection, the record's verb is list or watch, and the path does not
//     carry the deprecated `/watch/` or `/proxy/` form.
func pathContradicts(present map[string]attribute.Value) bool {
	kp, ok := parseKubePath(strOf(present, KeyURLPath))
	if !ok {
		return false
	}
	rns, rres, rname, rsub := strOf(present, KeyNamespace), strOf(present, KeyObjectResource), strOf(present, KeyObjectName), strOf(present, KeyObjectSubresource)
	action, verb := strOf(present, KeyAction), strOf(present, KeyVerb)
	if slices.Contains(streamSubresources, kp.Subresource) {
		stream := action == ActionPAMStream && (rsub == kp.Subresource || rsub == "")
		logRequest := action == ActionPAMRequest && kp.Subresource == "log" && rsub == "log"
		if verb == "watch" || !(stream || logRequest) {
			return true
		}
	}
	if rns == "" && rres == "" && rname == "" && rsub == "" {
		return false
	}
	if rres == kp.Resource && rname == kp.Name && rsub == kp.Subresource && (rns == kp.Namespace || kp.Resource == "namespaces") {
		return false
	}
	selector := kp.Verb == "" && kp.Name == "" && kp.Subresource == "" && rname != "" && rsub == "" && rres == kp.Resource && rns == kp.Namespace
	return !(selector && (verb == "list" || verb == "watch"))
}

// statusContradicts is condition pam_status_contradicts_outcome.
func statusContradicts(present map[string]attribute.Value) bool {
	st, ok := intOf(present, KeyHTTPStatusCode)
	if !ok {
		return false
	}
	switch strOf(present, KeyOutcome) {
	case OutcomeSuccess:
		return st < 100 || st > 399 || st == 101 && !actionIs(present, ActionPAMStream)
	case OutcomeFailure:
		return st < 400 || st > 599
	}
	return false
}

// verbsOfMethod is the table of condition pam_verb_contradicts_method: the
// verbs an HTTP method can mean (the apiserver's RequestInfo verb for a
// Kubernetes target, the lowercase method for any other path).
var verbsOfMethod = map[string][]string{
	"GET": {"get", "list", "watch"}, "HEAD": {"get", "head"}, "POST": {"create", "post"}, "PUT": {"update", "put"},
	"PATCH": {"patch"}, "DELETE": {"delete", "deletecollection"}, "OPTIONS": {"options"},
}

// VerbsOfMethod returns, per HTTP method, the krateo.audit.verb values it can
// mean on a pam record (v0.19.0). A method not in the table constrains none.
func VerbsOfMethod() map[string][]string {
	out := make(map[string][]string, len(verbsOfMethod))
	for m, vs := range verbsOfMethod {
		out[m] = slices.Clone(vs)
	}
	return out
}

func verbContradicts(present map[string]attribute.Value) bool {
	verb, method := strOf(present, KeyVerb), strOf(present, KeyHTTPMethod)
	vs, ok := verbsOfMethod[method]
	// A verb outside the closed set is bad-enum already; it is not also a
	// contradiction.
	return ok && slices.Contains(schemaKeys[schemaIndex[KeyVerb]].Values, verb) && !slices.Contains(vs, verb)
}

func deniedClose(present map[string]attribute.Value) bool {
	return phaseIs(present, RecordPhaseClose) && strOf(present, KeyOutcome) == OutcomeDenied
}

func delegationRefused(present map[string]attribute.Value) bool {
	_, d := present[KeyDelegation]
	_, o := present[KeyOnBehalfOf]
	return d || o || strOf(present, KeyDenialReason) == DenialReasonDelegationRefused
}

// nullSHA256 are the digests that stand for no recording: 64 zeros, and the
// SHA-256 of no input.
var nullSHA256 = []string{strings.Repeat("0", 64), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}

// NullSHA256 returns the digests condition pam_null_digest refuses beside a
// recording that had bytes.
func NullSHA256() []string { return slices.Clone(nullSHA256) }

func nullDigest(present map[string]attribute.Value) bool {
	if !slices.Contains(nullSHA256, strOf(present, KeyContentSHA256)) {
		return false
	}
	for _, k := range []string{KeyContentBytesStdin, KeyContentBytesStdout, KeyContentBytesStderr, KeyContentBytesForward} {
		if n, ok := intOf(present, k); ok && n > 0 {
			return true
		}
	}
	return false
}
