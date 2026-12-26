package audit

import (
	"github.com/krateo-platformops/audit/internal/record"
	"maps"
	"regexp"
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
	// ActionPAMReplayList is a listing of the recordings: one record, phase
	// request, verb list (v0.32.0). It names no session and no recording.
	ActionPAMReplayList = "pam.replay.list"
)

// The values of krateo.audit.content.capture (v0.19.0): how the capture of a
// stream's recording ended.
const (
	// ContentCaptureComplete: everything the proxy received until the session's
	// end is stored, the end piece included; it does not say that the proxy
	// received everything the command wrote.
	ContentCaptureComplete = "complete"
	// ContentCaptureTerminatedAtCap: the proxy TERMINATED the session when it
	// reached the recording's size cap.
	ContentCaptureTerminatedAtCap = "terminated_at_cap"
	// ContentCaptureFailed: the recording could not be stored.
	ContentCaptureFailed = "failed"
	// ContentCapturePartial (v0.32.0): pieces of the recording were stored and
	// the end piece was not. Complete, terminated_at_cap and stream_cut mean the
	// end piece is stored.
	ContentCapturePartial = "partial"
	// ContentCaptureStreamCut (v0.36.0): everything the proxy received was
	// stored, the end piece included, but the stream from the API server ended
	// without its status message or a close frame, so the end of the session's
	// output may be missing.
	ContentCaptureStreamCut = "stream_cut"
)

// The values of krateo.audit.content.capture_reason (v0.32.0): why the end
// piece was not stored, or nothing was.
const (
	// ContentCaptureReasonRecordingFailed: the store failed while recording.
	ContentCaptureReasonRecordingFailed = "recording_failed"
	// ContentCaptureReasonProtocol: the stream's protocol could not be recorded.
	ContentCaptureReasonProtocol = "protocol"
	// ContentCheckOk, ContentCheckIncomplete (a success's) and
	// ContentCheckBroken, ContentCheckNotFound, ContentCheckUnavailable (a
	// failure's): what a pam.replay found when it checked the recording it
	// opened (v0.32.0), the values of krateo.audit.content.check.
	ContentCheckOk         = "ok"
	ContentCheckIncomplete = "incomplete"
	// ContentCheckUnconfirmed (a success's): the chain holds, the caller did not
	// give all three values of the closing record. ContentCheckMismatch (a
	// failure's): the chain holds, the values given do not match.
	ContentCheckUnconfirmed = "unconfirmed"
	ContentCheckMismatch    = "mismatch"
	ContentCheckBroken      = "broken"
	ContentCheckNotFound    = "not_found"
	ContentCheckUnavailable = "unavailable"
	// ContentCheckTooLarge (a failure's, v0.36.0): the recording is larger than
	// the service is set to open, so it was not served. It says nothing about
	// whether the recording is intact.
	ContentCheckTooLarge = "too_large"
	// ContentCaptureReasonNotStarted: the recording never started.
	ContentCaptureReasonNotStarted = "not_started"
)

// actionIs reports whether krateo.action is one of actions.
func actionIs(present *record.Record, actions ...string) bool {
	v, ok := present.Get(KeyAction)
	return ok && v.Type() == attribute.STRING && slices.Contains(actions, v.AsString())
}

// phaseIs reports whether krateo.audit.record_phase is one of phases.
func phaseIs(present *record.Record, phases ...string) bool {
	v, ok := present.Get(KeyRecordPhase)
	return ok && v.Type() == attribute.STRING && slices.Contains(phases, v.AsString())
}

// recordedSubresources are the subresources the proxy records a session of:
// exec and attach (a .cast recording) and port-forward (a .pfwd one). A watch
// is a pam.stream too, and has no session and no recording.
var recordedSubresources = []string{"exec", "attach", "portforward"}

// subresourceIs reports whether krateo.audit.object_ref.subresource is one of subs.
func subresourceIs(present *record.Record, subs ...string) bool {
	v, ok := present.Get(KeyObjectSubresource)
	return ok && v.Type() == attribute.STRING && slices.Contains(subs, v.AsString())
}

// captureStored reports whether krateo.audit.content.capture says a recording,
// or the pieces of one, were stored: complete, terminated at the cap, partial
// (v0.32.0) or cut off by the stream (v0.36.0).
func captureStored(present *record.Record) bool {
	return captureIs(present, ContentCaptureComplete, ContentCaptureTerminatedAtCap, ContentCapturePartial, ContentCaptureStreamCut)
}

// captureIs reports whether krateo.audit.content.capture is one of values.
func captureIs(present *record.Record, values ...string) bool {
	v, ok := present.Get(KeyContentCapture)
	return ok && v.Type() == attribute.STRING && slices.Contains(values, v.AsString())
}

// capturePartialNotStarted is condition pam_not_started_partial.
func capturePartialNotStarted(present *record.Record) bool {
	return captureIs(present, ContentCapturePartial) && strOf(present, KeyContentCaptureReason) == ContentCaptureReasonNotStarted
}

// nullHead is condition pam_null_head: the head hash is 64 zeros or the hash
// of no input, whatever the byte counts.
func nullHead(present *record.Record) bool {
	return slices.Contains(nullSHA256, strOf(present, KeyContentHeadSHA256))
}

// keyContradictsPieces is condition pam_key_contradicts_pieces: on the close
// record of a recorded stream, and on a served replay (v0.32.0), the object key
// is the prefix form exactly when content.pieces is present. A key of neither form is bad-format on its own.
func keyContradictsPieces(present *record.Record) bool {
	k := strOf(present, KeyContentObjectKey)
	return (recordedStream(present) || servedReplay(present)) && k != "" && strings.HasSuffix(k, "/") != keptInPieces(present)
}

// outputBehindAllowed is condition pam_output_behind_allowed: the close record
// of a recorded exec or attach stream whose capture is complete. Nothing reports
// an absent krateo.audit.content.output_behind_at_end: it says "not stated".
func outputBehindAllowed(present *record.Record) bool {
	return actionIs(present, ActionPAMStream) && recordedStream(present) &&
		subresourceIs(present, "exec", "attach") && captureIs(present, ContentCaptureComplete)
}

// replayAnswered is condition pam_replay_answered: a pam.replay that succeeded
// or failed.
func replayAnswered(present *record.Record) bool {
	return actionIs(present, ActionPAMReplay) && answered(present)
}

// checkContradictsOutcome is condition pam_check_contradicts_outcome (v0.32.0):
// ok, unconfirmed and incomplete are a success's, mismatch, broken, not_found,
// unavailable and too_large a failure's. A value outside the set is bad-enum on its own.
func checkContradictsOutcome(present *record.Record) bool {
	c := strOf(present, KeyContentCheck)
	switch strOf(present, KeyOutcome) {
	case OutcomeSuccess:
		return slices.Contains([]string{ContentCheckMismatch, ContentCheckBroken, ContentCheckNotFound, ContentCheckUnavailable, ContentCheckTooLarge}, c)
	case OutcomeFailure:
		return slices.Contains([]string{ContentCheckOk, ContentCheckUnconfirmed, ContentCheckIncomplete}, c)
	}
	return false
}

// checkGiven is condition pam_check_given: a pam.replay whose check is ok or
// mismatch, which both rest on the values the caller gave.
func checkGiven(present *record.Record) bool {
	return actionIs(present, ActionPAMReplay) && slices.Contains([]string{ContentCheckOk, ContentCheckMismatch}, strOf(present, KeyContentCheck))
}

// nullGivenHead is condition pam_null_given_head, as nullHead for the hash the
// caller gave.
func nullGivenHead(present *record.Record) bool {
	return slices.Contains(nullSHA256, strOf(present, KeyContentGivenHeadSHA256))
}

// keptInPieces reports whether krateo.audit.content.pieces is present: its
// presence says the recording is kept in pieces (v0.32.0). Judged on the key
// alone, whatever its value: a value out of range is reported by its own rule.
func keptInPieces(present *record.Record) bool {
	_, ok := present.Get(KeyContentPieces)
	return ok
}

// answered reports whether krateo.audit.outcome is success or failure: the
// proxy forwarded the request, or failed in it, and answered with a status.
func answered(present *record.Record) bool {
	v, ok := present.Get(KeyOutcome)
	return ok && v.Type() == attribute.STRING && (v.AsString() == OutcomeSuccess || v.AsString() == OutcomeFailure)
}

// recordedStream reports whether the record is the answered close record of a
// stream the proxy recorded (condition pam_recorded_stream).
func recordedStream(present *record.Record) bool {
	return phaseIs(present, RecordPhaseClose) && subresourceIs(present, recordedSubresources...) && answered(present)
}

// servedReplay reports whether the record is a replay that fetched a
// recording (condition pam_served_replay).
func servedReplay(present *record.Record) bool {
	v, ok := present.Get(KeyOutcome)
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

func strOf(present *record.Record, k string) string {
	if v, ok := present.Get(k); ok && v.Type() == attribute.STRING {
		return v.AsString()
	}
	return ""
}

func intOf(present *record.Record, k string) (int64, bool) {
	v, ok := present.Get(k)
	if !ok || v.Type() != attribute.INT64 {
		return 0, false
	}
	return v.AsInt64(), true
}

// refusalsBeforeAStream are the denial reasons of a refusal made before any
// stream existed: the record has no stream id, no content, no duration and no
// status (condition pam_refused_before_stream).
var refusalsBeforeAStream = []string{DenialReasonSubresourceNotAllowed, DenialReasonUpgradeNotAllowed, DenialReasonProtocolNotAllowed, DenialReasonPathNotCanonical}

// RefusalsBeforeAStream returns the pam denial reasons of a refusal made
// before any stream existed (v0.19.0).
func RefusalsBeforeAStream() []string { return slices.Clone(refusalsBeforeAStream) }

func refusedBeforeStream(present *record.Record) bool {
	return slices.Contains(refusalsBeforeAStream, strOf(present, KeyDenialReason))
}

// streamTarget reports whether the record is a pam.stream that is not a watch
// (condition pam_stream_target).
func streamTarget(present *record.Record) bool {
	v := strOf(present, KeyVerb)
	return actionIs(present, ActionPAMStream) && v != "" && v != "watch"
}

// subresourceFits is condition pam_subresource_fits: a pam.request never
// addresses a stream's subresource, and a pam.stream that is not a watch names
// one of exec, attach, portforward or log.
func subresourceFits(present *record.Record) bool {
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
//  0. A path that is not canonical (CanonicalPath) is not read, and
//     contradicts an answered record (the proxy forwarded a path it refuses).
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
//     carry the deprecated `/watch/` or `/proxy/` form. Source:
//     requestinfo.go of kubernetes/kubernetes at tag v1.31.0, where the name
//     is taken from a metadata.name field selector only for a GET or HEAD
//     that becomes list or watch.
//     A third, one equivalence, on a denied record only: when the path carries the
//     deprecated `/proxy/` form (which has no subresource) the record may name
//     the subresource `proxy`, as the refusal of the same request in the
//     subresource form does; both reach the API server's proxy handler. On a
//     record that was not denied, the subresource is what the path derives.
func pathContradicts(present *record.Record) bool {
	if replayNamesOtherSession(present) {
		return true
	}
	path := strOf(present, KeyURLPath)
	if path != "" {
		// A path the reader does not take (not canonical) is one the proxy
		// refuses: an answered record that carries one forwarded it.
		if !CanonicalPath(path) && answered(present) {
			return true
		}
	}
	kp, ok := parseKubePath(path)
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
	// The one equivalence: a refusal of the legacy proxy form (verb proxy, no
	// subresource in the path) names the subresource proxy, as a refusal of
	// the subresource form does: both reach the API server's proxy handler. It
	// holds on a denied record only.
	ksub := kp.Subresource
	if kp.Verb == "proxy" && rsub == "proxy" && strOf(present, KeyOutcome) == OutcomeDenied {
		ksub = "proxy"
	}
	if rres == kp.Resource && rname == kp.Name && rsub == ksub && (rns == kp.Namespace || kp.Resource == "namespaces") {
		return false
	}
	selector := kp.Verb == "" && kp.Name == "" && kp.Subresource == "" && rname != "" && rsub == "" && rres == kp.Resource && rns == kp.Namespace
	return !(selector && (verb == "list" || verb == "watch"))
}

// UUIDPattern is the RE2 pattern of a UUID as it may stand in a path, lowercase
// (the path is lowercased before it is looked at).
const UUIDPattern = `[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`

var uuidRE = regexp.MustCompile(UUIDPattern)

// replayNamesOtherSession is the third rule of condition
// pam_path_contradicts_record: a pam.replay's path, wherever it carries a UUID
// (the form of a session id), carries the record's own session id and no
// other. A path with no UUID, or a record whose session id is no UUID,
// claims nothing here.
func replayNamesOtherSession(present *record.Record) bool {
	// A listing names no session: a path that carries a UUID names one.
	if actionIs(present, ActionPAMReplayList) {
		return uuidRE.MatchString(strings.ToLower(strOf(present, KeyURLPath)))
	}
	sid := strings.ToLower(strOf(present, KeyPAMSessionID))
	if !actionIs(present, ActionPAMReplay) || !regexp.MustCompile("^"+UUIDPattern+"$").MatchString(sid) {
		return false
	}
	return slices.ContainsFunc(uuidRE.FindAllString(strings.ToLower(strOf(present, KeyURLPath)), -1), func(u string) bool { return u != sid })
}

// reasonContradictsPath is condition pam_reason_contradicts_path: the denial
// reason says the path is not canonical and the record's own url.path, when
// it has one, is. A record without one (omitted and marked) says nothing.
func reasonContradictsPath(present *record.Record) bool {
	path := strOf(present, KeyURLPath)
	return strOf(present, KeyDenialReason) == DenialReasonPathNotCanonical && path != "" && CanonicalPath(path)
}

// statusRanges is the table of condition pam_status_contradicts_outcome: the
// status codes an answered record's outcome allows, inclusive. 101 (switching
// protocols) is a success only on a pam.stream.
var statusRanges = map[string][2]int{OutcomeSuccess: {100, 399}, OutcomeFailure: {400, 599}}

// StatusRanges returns, per answered outcome, the first and last status code
// the outcome allows on a pam record (v0.19.0); 101 only on a pam.stream.
func StatusRanges() map[string][2]int { return maps.Clone(statusRanges) }

// statusUpgrade is the status of a protocol switch: a stream's.
const statusUpgrade = 101

// statusContradicts is condition pam_status_contradicts_outcome.
func statusContradicts(present *record.Record) bool {
	st, ok := intOf(present, KeyHTTPStatusCode)
	if !ok {
		return false
	}
	outcome := strOf(present, KeyOutcome)
	r, answered := statusRanges[outcome]
	if !answered {
		return false
	}
	// A stream that was recorded was opened by a protocol switch.
	opened := outcome == OutcomeSuccess && actionIs(present, ActionPAMStream) && phaseIs(present, RecordPhaseOpen) && subresourceIs(present, recordedSubresources...)
	return int(st) < r[0] || int(st) > r[1] || st == statusUpgrade && !actionIs(present, ActionPAMStream) || opened && st != statusUpgrade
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

// What an action may be, beside its method's table (condition
// pam_verb_contradicts_record and pam_method_contradicts_record): a watch is a
// stream, never a request; a replay is a read.
const (
	// PAMRequestRefusedVerb is the verb a pam.request never has.
	PAMRequestRefusedVerb = "watch"
	// PAMReplayVerb and PAMReplayMethod are the verb and method of a pam.replay.
	PAMReplayVerb = "get"
	// PAMReplayListVerb is the verb of a pam.replay.list (v0.32.0).
	PAMReplayListVerb = "list"
	PAMReplayMethod   = "GET"
)

func verbContradicts(present *record.Record) bool {
	verb, method := strOf(present, KeyVerb), strOf(present, KeyHTTPMethod)
	// A verb outside the closed set is bad-enum already; it is not also a
	// contradiction.
	if !slices.Contains(schemaKeys[schemaIndex[KeyVerb]].Values, verb) {
		return false
	}
	if actionIs(present, ActionPAMRequest) && verb == PAMRequestRefusedVerb || actionIs(present, ActionPAMReplay) && verb != PAMReplayVerb ||
		actionIs(present, ActionPAMReplayList) && verb != PAMReplayListVerb {
		return true
	}
	vs, ok := verbsOfMethod[method]
	return ok && !slices.Contains(vs, verb)
}

// methodContradicts is condition pam_method_contradicts_record.
func methodContradicts(present *record.Record) bool {
	m := strOf(present, KeyHTTPMethod)
	return actionIs(present, ActionPAMReplay, ActionPAMReplayList) && m != "" && m != PAMReplayMethod
}

// RecordedSubresources returns the stream subresources the proxy records a
// session of (v0.19.0): exec, attach and portforward.
func RecordedSubresources() []string { return slices.Clone(recordedSubresources) }

func deniedClose(present *record.Record) bool {
	return phaseIs(present, RecordPhaseClose) && strOf(present, KeyOutcome) == OutcomeDenied
}

func delegationRefused(present *record.Record) bool {
	_, d := present.Get(KeyDelegation)
	_, o := present.Get(KeyOnBehalfOf)
	return d || o || strOf(present, KeyDenialReason) == DenialReasonDelegationRefused
}

// nullSHA256 are the digests that stand for no recording: 64 zeros, and the
// SHA-256 of no input.
var nullSHA256 = []string{strings.Repeat("0", 64), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}

// NullSHA256 returns the digests condition pam_null_digest refuses beside a
// recording that had bytes.
func NullSHA256() []string { return slices.Clone(nullSHA256) }

func nullDigest(present *record.Record) bool {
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
