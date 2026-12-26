package main

import (
	"go.opentelemetry.io/otel/attribute"

	"github.com/krateo-platformops/audit"
)

// v32Rows are the rows the conditions of v0.32.0 decide on: for each, rows that
// make it true and near misses that make it false (the replay and its listing,
// a recording kept in pieces, and the five steps of a grant).
func v32Rows() [][]attribute.KeyValue {
	s := attribute.String
	var rows [][]attribute.KeyValue
	add := func(kv ...attribute.KeyValue) { rows = append(rows, kv) }

	// A recording kept in pieces: a close record of each capture, with and
	// without pieces, with each form of the key, each reason, each head hash.
	closeRow := func(capture string, more ...attribute.KeyValue) []attribute.KeyValue {
		row := []attribute.KeyValue{s(audit.KeyAction, audit.ActionPAMStream), s(audit.KeyRecordPhase, audit.RecordPhaseClose),
			s(audit.KeyOutcome, audit.OutcomeSuccess), s(audit.KeyObjectSubresource, "exec")}
		if capture != "" {
			row = append(row, s(audit.KeyContentCapture, capture))
		}
		return append(row, more...)
	}
	for _, capture := range []string{"", audit.ContentCaptureComplete, audit.ContentCapturePartial, audit.ContentCaptureFailed} {
		rows = append(rows, closeRow(capture),
			closeRow(capture, attribute.Int64(audit.KeyContentPieces, 3)),
			closeRow(capture, s(audit.KeyContentObjectKey, "sessions/2026/12/17/u/")),
			closeRow(capture, s(audit.KeyContentObjectKey, "sessions/2026/12/17/u/"), attribute.Int64(audit.KeyContentPieces, 3)),
			closeRow(capture, s(audit.KeyContentObjectKey, "sessions/2026/12/17/u.cast")),
			closeRow(capture, s(audit.KeyContentObjectKey, "sessions/2026/12/17/u.cast"), attribute.Int64(audit.KeyContentPieces, 3)))
		for _, r := range []string{audit.ContentCaptureReasonRecordingFailed, audit.ContentCaptureReasonNotStarted} {
			rows = append(rows, closeRow(capture, s(audit.KeyContentCaptureReason, r)))
		}
	}
	for _, h := range []string{"", "7f83b1657ff1fc53b92dc18148a1d65dfc2d4b1fa3d677284addd200126d9069", "0000000000000000000000000000000000000000000000000000000000000000", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"} {
		add(s(audit.KeyContentHeadSHA256, h))
	}

	// username_lookup_not_allowed, and username_check_not_allowed, each on the
	// lookup, on the check and on a call that is neither.
	for _, r := range []string{audit.DenialReasonUsernameLookupNotAllowed, audit.DenialReasonUsernameCheckNotAllowed} {
		for _, a := range []string{audit.ActionAuthnUsernameLookup, "authn.username.check", audit.ActionAuthnLogout} {
			add(s(audit.KeyAction, a), s(audit.KeyOutcome, audit.OutcomeDenied), s(audit.KeyDenialReason, r))
		}
	}

	// The replay and its listing: each outcome, the check, the reasons, the
	// verb, the method and the path.
	for _, a := range []string{audit.ActionPAMReplay, audit.ActionPAMReplayList, audit.ActionPAMRequest} {
		for _, o := range []string{audit.OutcomeSuccess, audit.OutcomeFailure, audit.OutcomeDenied} {
			add(s(audit.KeyAction, a), s(audit.KeyOutcome, o))
			for _, c := range []string{audit.ContentCheckOk, audit.ContentCheckUnconfirmed, audit.ContentCheckIncomplete, audit.ContentCheckMismatch, audit.ContentCheckBroken, audit.ContentCheckNotFound, audit.ContentCheckUnavailable, audit.ContentCheckTooLarge} {
				add(s(audit.KeyAction, a), s(audit.KeyOutcome, o), s(audit.KeyContentCheck, c))
			}
			for _, r := range []string{audit.DenialReasonReplayOwnSession, audit.DenialReasonReplayNotAllowed} {
				add(s(audit.KeyAction, a), s(audit.KeyOutcome, o), s(audit.KeyDenialReason, r))
			}
		}
	}
	// The pieces of a replay: with each key form, with and without pieces, on a
	// success, a failure and a refusal.
	for _, o := range []string{audit.OutcomeSuccess, audit.OutcomeFailure, audit.OutcomeDenied} {
		for _, k := range []string{"", "sessions/2026/12/17/u/", "sessions/2026/12/17/u.cast"} {
			for _, withPieces := range []bool{false, true} {
				row := []attribute.KeyValue{s(audit.KeyAction, audit.ActionPAMReplay), s(audit.KeyOutcome, o)}
				if k != "" {
					row = append(row, s(audit.KeyContentObjectKey, k))
				}
				if withPieces {
					row = append(row, attribute.Int64(audit.KeyContentPieces, 18))
				}
				rows = append(rows, row)
			}
		}
	}

	// The link between a sign-in's two records: each action of both writers, with
	// and without the hash (right, the hash of no input).
	for _, a := range append(append(audit.SignInLinkActions(), audit.IdentityProviderActions()...), audit.ActionAuthnLoginBasic, audit.ActionAuthnLogout, audit.ActionAuthnSessionEnd) {
		for _, h := range []string{"", "647036fec4233804e508628db8108f47e818508b2de6b459f56114dccc262c9a", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"} {
			row := []attribute.KeyValue{s(audit.KeyAction, a)}
			if h != "" {
				row = append(row, s(audit.KeyIdentityProviderSessionSHA256, h))
			}
			rows = append(rows, row)
		}
	}

	// An outside provider linked or unlinked: right on a success, near misses on
	// a failure, with no outcome, and on another account action.
	for _, a := range []string{audit.ActionIDPProviderLinked, audit.ActionIDPProviderUnlinked, audit.ActionIDPEmailVerified, audit.ActionIDPSignin} {
		for _, o := range []string{"", audit.OutcomeSuccess, audit.OutcomeFailure} {
			row := []attribute.KeyValue{s(audit.KeyAction, a)}
			if o != "" {
				row = append(row, s(audit.KeyOutcome, o))
			}
			rows = append(rows, row, append(append([]attribute.KeyValue{}, row...), s(audit.KeyIdentityProviderBroker, "example-broker")))
		}
	}

	// The last hash the caller gave: with each check value (right for ok and
	// mismatch, wrong for the others), on each action, and as a null digest.
	for _, a := range []string{audit.ActionPAMReplay, audit.ActionPAMReplayList, audit.ActionPAMStream} {
		for _, c := range []string{audit.ContentCheckOk, audit.ContentCheckUnconfirmed, audit.ContentCheckIncomplete, audit.ContentCheckMismatch, audit.ContentCheckBroken, ""} {
			for _, h := range []string{"", "7f83b1657ff1fc53b92dc18148a1d65dfc2d4b1fa3d677284addd200126d9069", "0000000000000000000000000000000000000000000000000000000000000000", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"} {
				row := []attribute.KeyValue{s(audit.KeyAction, a), s(audit.KeyOutcome, audit.OutcomeSuccess)}
				if c != "" {
					row = append(row, s(audit.KeyContentCheck, c))
				}
				if h != "" {
					row = append(row, s(audit.KeyContentGivenHeadSHA256, h))
				}
				rows = append(rows, row)
			}
		}
	}
	for _, v := range []string{"get", "list"} {
		for _, m := range []string{"GET", "POST"} {
			add(s(audit.KeyAction, audit.ActionPAMReplayList), s(audit.KeyVerb, v), s(audit.KeyHTTPMethod, m))
			add(s(audit.KeyAction, audit.ActionPAMReplay), s(audit.KeyVerb, v), s(audit.KeyHTTPMethod, m))
		}
	}
	for _, p := range []string{"/sessions/replay", "/sessions/00000000-0000-4000-8000-0000000000aa", "/sessions/00000000-0000-4000-8000-0000000000aa/replay"} {
		add(s(audit.KeyAction, audit.ActionPAMReplayList), s(audit.KeyURLPath, p))
		add(s(audit.KeyAction, audit.ActionPAMReplay), s(audit.KeyURLPath, p), s(audit.KeyPAMSessionID, "00000000-0000-4000-8000-0000000000aa"))
	}

	// The five steps of a grant, and an action that is none of them.
	const uid = "00000000-0000-4000-8000-0000000000c1"
	for _, a := range append(audit.GrantActions(), "access.mark.set", audit.ActionGrantExchange) {
		act := s(audit.KeyAction, a)
		add(act)
		add(act, s(audit.KeyActedByName, "example-person"))
		add(act, s(audit.KeyRecordPhase, audit.RecordPhaseResult))
		add(act, s(audit.KeyRecordPhase, audit.RecordPhaseIntent))
		add(act, s(audit.KeyActorClass, string(audit.ClassController)))
		add(act, s(audit.KeyActorClass, string(audit.ClassHuman)))
		add(act, s(audit.KeyObjectAPIGroup, audit.GrantAPIGroup), s(audit.KeyObjectResource, audit.GrantResource))
		add(act, s(audit.KeyObjectAPIGroup, "example.io"))
		add(act, s(audit.KeyObjectResource, "pods"))
		add(act, s(audit.KeyObjectUID, uid), s(audit.KeyRequestID, audit.GrantRequestID(uid)))
		add(act, s(audit.KeyObjectUID, uid), s(audit.KeyRequestID, audit.GrantRequestID("another")))
		add(act, s(audit.KeyObjectUID, uid))
		add(act, s(audit.KeyRequestID, "req-1"))
		for _, src := range []string{audit.TimeSourceStored, audit.TimeSourceObserved, audit.TimeSourceUnknown} {
			add(act, s(audit.KeyTimeSource, src))
		}
		add(act, s(audit.KeyGrantNotBefore, "2026-12-24T10:00:00Z"))
		add(act, s(audit.KeyGrantExpiresAt, "2026-12-24T11:00:00Z"))
		add(act, s(audit.KeyGrantNotBefore, "2026-12-24T10:00:00Z"), s(audit.KeyGrantExpiresAt, "2026-12-24T11:00:00Z"))
		add(act, s(audit.KeyTimeSource, audit.TimeSourceStored), s(audit.KeyGrantNotBefore, "2026-12-24T10:00:00Z"), s(audit.KeyGrantExpiresAt, "2026-12-24T11:00:00Z"))
		add(act, s(audit.KeyGrantTargetNamespace, "example-ns"))
		add(act, s(audit.KeyGrantScope, audit.GrantScopeView))
		add(act, s(audit.KeyGrantTargetNamespace, "example-ns"), s(audit.KeyGrantScope, audit.GrantScopeView))
	}
	return rows
}
