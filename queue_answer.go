package audit

// What the queue does with the answer of the receiver (v0.34.0). The exporter turns the answer into an
// error; classifyAnswer reads the error and says what is to be done with the request:
//
//	answerTaken    the receiver took the request (a 2xx whose answer could not be read): sent, not repeated
//	answerPartial  the receiver took the request and refused some records: those are counted, never repeated
//	answerFinal    the receiver looked at the request and refused it: cut in two until one record is left
//	answerRepeat   a network fault, or an answer that says to try again: repeated without a limit
//	answerUnknown  an error that says nothing about what the receiver did: repeated up to a time limit
//
// The rules are those of the OTLP specification: over HTTP only 429, 502, 503 and 504 are repeated
// (408 is repeated here too); over gRPC Canceled, DeadlineExceeded, Aborted, OutOfRange, Unavailable and
// DataLoss are repeated, and ResourceExhausted only when the answer carries RetryInfo; every other
// answer is final.

import (
	"context"
	"errors"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"syscall"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type answerKind int

const (
	answerUnknown answerKind = iota
	answerTaken
	answerPartial
	answerFinal
	answerRepeat
)

type answer struct {
	kind     answerKind
	size     bool  // final: the request was refused for its size
	rejected int64 // partial: how many records the receiver refused
	// unknownLimit is set by the queue when the time limit for unknown errors made the answer final
	unknownLimit bool
}

var (
	// finalStatus is the line the HTTP exporter writes for an answer with a status of its own.
	finalStatus = regexp.MustCompile(`failed to send logs to \S+: (\d{3}) `)
	// partialSuccess is the error the exporters make of an answer that says "partly accepted".
	partialSuccess = regexp.MustCompile(`OTLP partial success: (?s:.*?)\((\d+) logs? rejected\)`)
	// repeatMarker is how the HTTP exporter begins the error of an answer that says to try again (429, 502,
	// 503, 504): with the marker itself, or with what ended the repeats of its own: the most time it
	// repeats, its timeout (from otlploghttp 0.24.0 on it limits the export with all its repeats, and comes
	// with a text of its own that is no context.DeadlineExceeded), or the end of the context of the call.
	repeatMarker = regexp.MustCompile(`^(?:max retry time|exporter export timeout|(?:context deadline exceeded: |context canceled: )?retry-able request failure)`)
)

// refusedForSize reports whether a final refusal was for the size of the request.
func refusedForSize(err error) bool {
	return classifyAnswer(err).size
}

// IsFinalRefusal reports whether err says that the receiver looked at the request and refused it, so
// that sending it again would be refused again: over HTTP any status the OTLP specification does not
// list as repeatable (429, 502, 503, 504; 408 is also repeated here), a body above the size the
// exporter takes; over gRPC any status that is not repeatable. A refused connection, a reset, a
// missing endpoint, a timeout, an answer that says to try again, an answer that says "partly accepted"
// and an error that says nothing about what the receiver did are not final.
func IsFinalRefusal(err error) bool {
	return classifyAnswer(err).kind == answerFinal
}

func classifyAnswer(err error) answer {
	if err == nil {
		return answer{kind: answerTaken}
	}
	// gRPC: the status code
	if s, ok := status.FromError(err); ok && s.Code() != codes.OK {
		return classifyGRPC(s)
	}
	msg := err.Error()
	// The exporter's own marker first: what follows it is the text of the receiver, which may quote any of
	// the texts looked for below.
	if first, _, _ := strings.Cut(strings.TrimSpace(msg), "\n"); repeatMarker.MatchString(first) {
		return answer{kind: answerRepeat}
	}
	// the size of the request, before the exporter sent it
	if strings.Contains(msg, "request body too large") || strings.Contains(msg, "request message too large") {
		return answer{kind: answerFinal, size: true}
	}
	// "partly accepted": the errors can be joined, so every one is looked at, and what remains is judged
	var rejected int64
	partials := partialSuccess.FindAllStringSubmatch(msg, -1)
	for _, m := range partials {
		n, _ := strconv.ParseInt(m[1], 10, 64)
		rejected += n
	}
	rest := strings.Split(partialSuccess.ReplaceAllString(msg, ""), "\n")
	if len(partials) > 0 && strings.TrimSpace(strings.Join(rest, "")) == "" {
		return answer{kind: answerPartial, rejected: rejected}
	}
	var final, repeat bool
	var size bool
	for _, line := range rest {
		if m := finalStatus.FindStringSubmatch(line); m != nil {
			code, _ := strconv.Atoi(m[1])
			switch {
			case code == 413:
				final, size = true, true
			case code == 408 || code == 429 || code == 502 || code == 503 || code == 504:
				repeat = true
			default:
				// any other status the receiver answered with: not repeatable per the specification
				final = true
			}
		}
	}
	if repeat {
		// one repeatable answer makes the request repeatable, as before
		return answer{kind: answerRepeat}
	}
	if final {
		return answer{kind: answerFinal, size: size}
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return answer{kind: answerRepeat}
	}
	// The marker on a later line, when the exporter joined another error before it: before the text of a
	// body that cannot be read. By the start of a line, so that a refusal whose body quotes it stays final.
	// A non-2xx answer whose body is above the limit of the exporter comes only as "response body too
	// large", with no status: it cannot be told from a 2xx, and is judged as one.
	for _, line := range strings.Split(msg, "\n") {
		if repeatMarker.MatchString(strings.TrimSpace(line)) {
			return answer{kind: answerRepeat}
		}
	}
	// the receiver answered 2xx and the answer could not be read: it took the request
	if strings.Contains(msg, "cannot parse invalid wire-format data") || strings.Contains(msg, "response body too large") {
		return answer{kind: answerTaken}
	}
	// the exporter marks the answers that say to try again, and what it gave up repeating
	if strings.Contains(msg, "retry-able request failure") || strings.Contains(msg, "max retry time") {
		return answer{kind: answerRepeat}
	}
	// An answer marked gzip that has no body: the exporter (otlploghttp 0.24.0) returns the bare "EOF" of the
	// gzip reader, whatever the status was. A connection that ended has the request before its "EOF".
	if msg == "EOF" {
		return answer{kind: answerUnknown}
	}
	if networkFault(err, msg) {
		return answer{kind: answerRepeat}
	}
	// an error while encoding the request: the same request fails the same way
	if strings.Contains(msg, "proto: ") {
		return answer{kind: answerFinal}
	}
	return answer{kind: answerUnknown}
}

func classifyGRPC(s *status.Status) answer {
	switch s.Code() {
	case codes.Canceled, codes.DeadlineExceeded, codes.Aborted, codes.OutOfRange, codes.Unavailable, codes.DataLoss:
		return answer{kind: answerRepeat}
	case codes.ResourceExhausted:
		for _, d := range s.Details() {
			if _, ok := d.(*errdetails.RetryInfo); ok {
				return answer{kind: answerRepeat}
			}
		}
		return answer{kind: answerFinal, size: strings.Contains(s.Message(), "larger than max")}
	}
	return answer{kind: answerFinal}
}

// networkFault reports whether err is a fault of the connection: the receiver did not see the request.
func networkFault(err error, msg string) bool {
	var ne net.Error
	var ue *url.Error
	if errors.As(err, &ne) || errors.As(err, &ue) || errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ECONNRESET) {
		return true
	}
	for _, s := range []string{"connection refused", "connection reset", "no such host", "no endpoint", "timeout", "EOF", "broken pipe", "network is unreachable", "no route to host", "TLS handshake"} {
		if strings.Contains(msg, s) {
			return true
		}
	}
	return false
}

// errorClass is the class of the fault of a try that was not answered, from a fixed list: the text of
// the error never reaches a log line.
func errorClass(err error) string {
	msg := err.Error()
	var dns *net.DNSError
	var ne net.Error
	if s, ok := status.FromError(err); ok && s.Code() != codes.OK {
		switch s.Code() {
		case codes.Unavailable:
			return ErrorClassUnavailable
		case codes.DeadlineExceeded:
			return ErrorClassTimeout
		}
	}
	switch {
	case errors.As(err, &dns) || strings.Contains(msg, "no such host"):
		return ErrorClassNoSuchHost
	case errors.Is(err, syscall.ECONNREFUSED) || strings.Contains(msg, "connection refused"):
		return ErrorClassRefusedConnection
	case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) || strings.Contains(msg, "timeout") || strings.Contains(msg, "deadline exceeded"):
		return ErrorClassTimeout
	case strings.Contains(msg, "retry-able request failure") || strings.Contains(msg, "no endpoint"):
		return ErrorClassUnavailable
	}
	return ErrorClassOther
}
