package audit

import (
	"slices"
	"strings"
	"testing"

	"go.opentelemetry.io/otel/attribute"
)

// v0.32.0: the replay of a recording: pam.replay.list, the refusals
// replay_not_allowed and replay_own_session, content.check, and the person who
// was recorded (affected_user.name).

const replaySession = "00000000-0000-4000-8000-0000000000aa"

// replayList is a listing of the recordings: one record, no session, no key.
func replayList() []attribute.KeyValue {
	return append(pamBase(ActionPAMReplayList, RecordPhaseRequest, "list", "GET"),
		attribute.String(KeyURLPath, "/sessions/replay"),
		attribute.Int64(KeyDurationMS, 5),
	)
}

// replayGivenHead is the last hash a caller gave, as a valid sha256_hex.
const replayGivenHead = "7f83b1657ff1fc53b92dc18148a1d65dfc2d4b1fa3d677284addd200126d9069"

// replayWithCheck is a served replay with the given check: the last hash the
// caller gave goes with ok and mismatch only.
func replayWithCheck(check string) []attribute.KeyValue {
	rec := with(without(pamReplayRecord(), KeyContentCheck, KeyContentGivenHeadSHA256), attribute.String(KeyContentCheck, check))
	if check == ContentCheckOk || check == ContentCheckMismatch {
		rec = with(rec, attribute.String(KeyContentGivenHeadSHA256, replayGivenHead))
	}
	return rec
}

// replayInPieces is a served replay of a recording kept in pieces: the prefix
// form of the key and the number of pieces that are there.
func replayInPieces(check string, pieces int64) []attribute.KeyValue {
	return with(without(replayWithCheck(check), KeyContentObjectKey), attribute.String(KeyContentObjectKey, pamPrefix), attribute.Int64(KeyContentPieces, pieces))
}

// replayFailed is a replay that failed: it names the session, never a key.
func replayFailed(check string, status int) []attribute.KeyValue {
	return with(without(replayWithCheck(check), KeyContentObjectKey, KeyHTTPStatusCode, KeyTokenAudience),
		attribute.String(KeyOutcome, OutcomeFailure), attribute.Int(KeyHTTPStatusCode, status))
}

// replayRefused is a replay refused for reason: no check, no person, no key.
func replayRefused(reason string) []attribute.KeyValue {
	return with(without(deniedReplay(), KeyDenialReason), attribute.String(KeyDenialReason, reason))
}

func TestReplay_RecordsThatConform(t *testing.T) {
	for name, rec := range map[string][]attribute.KeyValue{
		"a listing":                             replayList(),
		"a listing refused as not allowed":      with(without(deniedReplay(), KeyDenialReason), attribute.String(KeyAction, ActionPAMReplayList), attribute.String(KeyVerb, "list"), attribute.String(KeyURLPath, "/sessions/replay"), attribute.String(KeyDenialReason, DenialReasonReplayNotAllowed)),
		"a replay, ok":                          pamReplayRecord(),
		"a replay, incomplete":                  replayWithCheck(ContentCheckIncomplete),
		"a replay, unconfirmed":                 replayWithCheck(ContentCheckUnconfirmed),
		"a replay that failed: mismatch":        replayFailed(ContentCheckMismatch, 409),
		"a replay with no status code":          without(pamReplayRecord(), KeyHTTPStatusCode),
		"a replay that failed: broken":          replayFailed(ContentCheckBroken, 500),
		"a replay that failed: not_found":       replayFailed(ContentCheckNotFound, 404),
		"a replay that failed: unavailable":     replayFailed(ContentCheckUnavailable, 503),
		"a failure, the person not known":       without(replayFailed(ContentCheckNotFound, 404), KeyAffectedUser),
		"a failure, the person known":           replayFailed(ContentCheckBroken, 500),
		"a replay of a recording in pieces":     replayInPieces(ContentCheckOk, 3),
		"incomplete: 18 pieces are there":       replayInPieces(ContentCheckIncomplete, 18),
		"unconfirmed, in pieces":                replayInPieces(ContentCheckUnconfirmed, 20),
		"mismatch: 20 named, 18 there":          replayFailed(ContentCheckMismatch, 409),
		"refused: not allowed":                  replayRefused(DenialReasonReplayNotAllowed),
		"refused: the viewer was recorded":      with(replayRefused(DenialReasonReplayOwnSession), attribute.String(KeyPAMSessionID, replaySession)),
		"refused: an older reason":              replayRefused(DenialReasonGrantNotActive),
		"refused with the session, not_allowed": with(replayRefused(DenialReasonReplayNotAllowed), attribute.String(KeyPAMSessionID, replaySession)),
	} {
		if got := Check(WriterPAM, rec); len(got) > 0 {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// Every pairing of the check and the outcome: ok, unconfirmed and incomplete
// are a success's, mismatch, broken, not_found, unavailable and too_large a
// failure's.
func TestReplay_EveryPairingOfCheckAndOutcome(t *testing.T) {
	for _, check := range []string{ContentCheckOk, ContentCheckUnconfirmed, ContentCheckIncomplete, ContentCheckMismatch, ContentCheckBroken, ContentCheckNotFound, ContentCheckUnavailable, ContentCheckTooLarge} {
		okOnSuccess := check == ContentCheckOk || check == ContentCheckUnconfirmed || check == ContentCheckIncomplete
		success := replayWithCheck(check)
		failure := replayFailed(check, 500)
		bad := Violation{Key: KeyContentCheck, Reason: ReasonUnexpected}
		if got := Check(WriterPAM, success); okOnSuccess == has(got, bad) || okOnSuccess && len(got) > 0 {
			t.Errorf("%s on a success: %v", check, got)
		}
		if got := Check(WriterPAM, failure); !okOnSuccess == has(got, bad) || !okOnSuccess && len(got) > 0 {
			t.Errorf("%s on a failure: %v", check, got)
		}
	}
}

func TestReplay_Refusals(t *testing.T) {
	bad := func(k string) Violation { return Violation{Key: k, Reason: ReasonBadEnum} }
	denied := func(action, reason string) []attribute.KeyValue {
		return with(pamDenied(), attribute.String(KeyAction, action), attribute.String(KeyDenialReason, reason))
	}
	for name, tc := range map[string]struct {
		rec  []attribute.KeyValue
		want Violation
	}{
		// the listing names no session, no key, no filter
		"a listing that names a session":       {with(replayList(), attribute.String(KeyPAMSessionID, replaySession)), un(KeyPAMSessionID)},
		"a listing that names a key":           {with(replayList(), attribute.String(KeyContentObjectKey, pamKey)), un(KeyContentObjectKey)},
		"a listing that names a prefix":        {with(replayList(), attribute.String(KeyContentObjectKey, pamPrefix)), un(KeyContentObjectKey)},
		"a listing whose path names a session": {with(without(replayList(), KeyURLPath), attribute.String(KeyURLPath, "/sessions/"+replaySession)), un(KeyURLPath)},
		"a listing with the verb get":          {with(without(replayList(), KeyVerb), attribute.String(KeyVerb, "get")), un(KeyVerb)},
		"a replay with the verb list":          {with(without(pamReplayRecord(), KeyVerb), attribute.String(KeyVerb, "list")), un(KeyVerb)},
		"a listing with the method POST":       {with(without(replayList(), KeyHTTPMethod), attribute.String(KeyHTTPMethod, "POST")), un(KeyHTTPMethod)},
		"a listing with a check":               {with(replayList(), attribute.String(KeyContentCheck, ContentCheckOk)), un(KeyContentCheck)},
		"a listing with a person":              {with(replayList(), attribute.String(KeyAffectedUser, "bob")), un(KeyAffectedUser)},
		"a listing with a stream phase":        {with(without(replayList(), KeyRecordPhase), attribute.String(KeyRecordPhase, RecordPhaseClose)), bad(KeyRecordPhase)},
		// replay_own_session: pam.replay only
		"own session on a listing":        {denied(ActionPAMReplayList, DenialReasonReplayOwnSession), bad(KeyDenialReason)},
		"own session on a stream":         {denied(ActionPAMStream, DenialReasonReplayOwnSession), bad(KeyDenialReason)},
		"own session on a request":        {denied(ActionPAMRequest, DenialReasonReplayOwnSession), bad(KeyDenialReason)},
		"not allowed on a stream":         {denied(ActionPAMStream, DenialReasonReplayNotAllowed), bad(KeyDenialReason)},
		"not allowed on a request":        {denied(ActionPAMRequest, DenialReasonReplayNotAllowed), bad(KeyDenialReason)},
		"own session without the session": {replayRefused(DenialReasonReplayOwnSession), miss(KeyPAMSessionID)},
		"own session with a key":          {with(replayRefused(DenialReasonReplayOwnSession), attribute.String(KeyPAMSessionID, replaySession), attribute.String(KeyContentObjectKey, pamKey)), un(KeyContentObjectKey)},
		// the person, the check and the refusals
		"own session with a person":     {with(replayRefused(DenialReasonReplayOwnSession), attribute.String(KeyPAMSessionID, replaySession), attribute.String(KeyAffectedUser, "bob")), un(KeyAffectedUser)},
		"not allowed with a person":     {with(replayRefused(DenialReasonReplayNotAllowed), attribute.String(KeyAffectedUser, "bob")), un(KeyAffectedUser)},
		"own session with a check":      {with(replayRefused(DenialReasonReplayOwnSession), attribute.String(KeyPAMSessionID, replaySession), attribute.String(KeyContentCheck, ContentCheckOk)), un(KeyContentCheck)},
		"not allowed with a check":      {with(replayRefused(DenialReasonReplayNotAllowed), attribute.String(KeyContentCheck, ContentCheckOk)), un(KeyContentCheck)},
		"a success without a check":     {without(pamReplayRecord(), KeyContentCheck), miss(KeyContentCheck)},
		"a failure without a check":     {without(replayFailed(ContentCheckBroken, 500), KeyContentCheck), miss(KeyContentCheck)},
		"a check outside the set":       {with(without(pamReplayRecord(), KeyContentCheck), attribute.String(KeyContentCheck, "fine")), bad(KeyContentCheck)},
		"a success without the person":  {without(pamReplayRecord(), KeyAffectedUser), miss(KeyAffectedUser)},
		"the person is the viewer":      {with(without(pamReplayRecord(), KeyAffectedUser), attribute.String(KeyAffectedUser, "alice")), Violation{Key: KeyAffectedUser, Reason: ReasonAffectedUserIsActor}},
		"a failure that names a key":    {with(replayFailed(ContentCheckBroken, 500), attribute.String(KeyContentObjectKey, pamKey)), un(KeyContentObjectKey)},
		"a failure without the session": {without(replayFailed(ContentCheckNotFound, 404), KeyPAMSessionID), miss(KeyPAMSessionID)},
		"a success without the session": {without(pamReplayRecord(), KeyPAMSessionID), miss(KeyPAMSessionID)},
		// the person and the check belong to pam.replay
		"a person on a pam.request":  {with(pamRequestRecord(), attribute.String(KeyAffectedUser, "bob")), un(KeyAffectedUser)},
		"a person on a stream close": {with(pamStreamClose(), attribute.String(KeyAffectedUser, "bob")), un(KeyAffectedUser)},
		"a check on a stream close":  {with(pamStreamClose(), attribute.String(KeyContentCheck, ContentCheckOk)), un(KeyContentCheck)},
		"a check on a pam.request":   {with(pamRequestRecord(), attribute.String(KeyContentCheck, ContentCheckOk)), un(KeyContentCheck)},
	} {
		if got := Check(WriterPAM, tc.rec); !has(got, tc.want) {
			t.Errorf("%s: want %v in %v", name, tc.want, got)
		}
	}
	// A listing with no status is a listing whose status was left out (its
	// rule stays; only pam.replay is excused).
	if got := Check(WriterPAM, without(replayList(), KeyHTTPStatusCode)); !has(got, miss(KeyHTTPStatusCode)) {
		t.Errorf("a listing without a status: %v", got)
	}
	// Only the pam writer writes the new key.
	for _, w := range []Writer{WriterRequest, WriterGateway, WriterAction, WriterController} {
		if got := Check(w, with(baseRecord(w), attribute.String(KeyContentCheck, ContentCheckOk))); len(got) == 0 {
			t.Errorf("%s accepted content.check", w)
		}
	}
}

func TestReplay_Conditions(t *testing.T) {
	list := replayList()
	for _, tc := range []struct {
		c     Condition
		attrs []attribute.KeyValue
		want  bool
	}{
		{CondPAMReplayAnswered, pamReplayRecord(), true},
		{CondPAMReplayAnswered, replayFailed(ContentCheckBroken, 500), true},
		{CondPAMReplayAnswered, replayRefused(DenialReasonReplayNotAllowed), false},
		{CondPAMReplayAnswered, list, false},
		{CondPAMReplayAnswered, pamRequestRecord(), false},
		{CondPAMReplayPerson, pamReplayRecord(), true},
		{CondPAMReplayPerson, replayFailed(ContentCheckBroken, 500), false},
		{CondPAMReplayPerson, list, false},
		{CondPAMReplayOwnSession, replayRefused(DenialReasonReplayOwnSession), true},
		{CondPAMReplayOwnSession, replayRefused(DenialReasonReplayNotAllowed), false},
		{CondPAMReplayOwnSession, pamReplayRecord(), false},
		{CondPAMCheckContradictsOutcome, replayWithCheck(ContentCheckBroken), true},
		{CondPAMCheckContradictsOutcome, replayWithCheck(ContentCheckMismatch), true},
		{CondPAMCheckContradictsOutcome, replayWithCheck(ContentCheckUnconfirmed), false},
		{CondPAMCheckContradictsOutcome, replayFailed(ContentCheckUnconfirmed, 500), true},
		{CondPAMCheckContradictsOutcome, replayFailed(ContentCheckMismatch, 409), false},
		{CondPAMCheckGiven, pamReplayRecord(), true},
		{CondPAMCheckGiven, replayFailed(ContentCheckMismatch, 409), true},
		{CondPAMCheckGiven, replayWithCheck(ContentCheckUnconfirmed), false},
		{CondPAMCheckGiven, replayWithCheck(ContentCheckIncomplete), false},
		{CondPAMCheckGiven, replayFailed(ContentCheckBroken, 500), false},
		{CondPAMCheckGiven, with(pamStreamClose(), attribute.String(KeyContentCheck, ContentCheckOk)), false},
		{CondPAMNullGivenHead, with(pamReplayRecord(), attribute.String(KeyContentGivenHeadSHA256, strings.Repeat("0", 64))), true},
		{CondPAMNullGivenHead, with(pamReplayRecord(), attribute.String(KeyContentGivenHeadSHA256, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")), true},
		{CondPAMNullGivenHead, pamReplayRecord(), false},
		{CondPAMNullGivenHead, replayWithCheck(ContentCheckUnconfirmed), false},
		{CondPAMCheckContradictsOutcome, pamReplayRecord(), false},
		{CondPAMCheckContradictsOutcome, replayFailed(ContentCheckOk, 500), true},
		{CondPAMCheckContradictsOutcome, replayFailed(ContentCheckUnavailable, 500), false},
		{CondPAMStatusExpected, pamRequestRecord(), true},
		{CondPAMStatusExpected, list, true},
		{CondPAMStatusExpected, pamReplayRecord(), false},
		{CondPAMStatusExpected, pamDenied(), false},
		{CondPAMSessionRequired, pamReplayRecord(), true},
		{CondPAMSessionRequired, replayFailed(ContentCheckBroken, 500), true},
		{CondPAMSessionRequired, replayRefused(DenialReasonReplayOwnSession), true},
		{CondPAMSessionRequired, replayRefused(DenialReasonReplayNotAllowed), false},
		{CondPAMSessionRequired, list, false},
		{CondPAMSession, list, false},
	} {
		if got := Holds(tc.c, tc.attrs); got != tc.want {
			t.Errorf("%s on %v = %v, want %v", tc.c, tc.attrs, got, tc.want)
		}
	}
}

// The last hash the caller gave (v0.32.0): required with ok and mismatch,
// refused with every other value and on every other action, in the same format
// as content.head_sha256, with the same refusal of 64 zeros and the hash of no
// input. It is not markable.
func TestReplay_GivenHeadHash(t *testing.T) {
	given := func(rec []attribute.KeyValue) []attribute.KeyValue {
		return with(rec, attribute.String(KeyContentGivenHeadSHA256, replayGivenHead))
	}
	// the right rows: each value with or without the hash as the rule says
	for _, check := range []string{ContentCheckOk, ContentCheckUnconfirmed, ContentCheckIncomplete, ContentCheckMismatch, ContentCheckBroken, ContentCheckNotFound, ContentCheckUnavailable, ContentCheckTooLarge} {
		rec := replayWithCheck(check)
		if check == ContentCheckMismatch || check == ContentCheckBroken || check == ContentCheckNotFound || check == ContentCheckUnavailable || check == ContentCheckTooLarge {
			rec = replayFailed(check, 500)
		}
		want := check == ContentCheckOk || check == ContentCheckMismatch
		if got := Check(WriterPAM, rec); len(got) != 0 {
			t.Errorf("%s as it should be written: %v", check, got)
		}
		there := false
		for _, kv := range rec {
			there = there || string(kv.Key) == KeyContentGivenHeadSHA256
		}
		if there != want {
			t.Errorf("%s: the given hash is there = %v, want %v", check, there, want)
		}
		if want {
			// the wrong row: missing, and no marker excuses it
			if got := Check(WriterPAM, without(rec, KeyContentGivenHeadSHA256)); !has(got, miss(KeyContentGivenHeadSHA256)) {
				t.Errorf("%s without the given hash: %v", check, got)
			}
			marked := with(without(rec, KeyContentGivenHeadSHA256), attribute.StringSlice(KeyIncomplete, []string{"content_given_head_hash"}))
			if got := Check(WriterPAM, marked); !has(got, miss(KeyContentGivenHeadSHA256)) {
				t.Errorf("%s: a marker excuses the given hash: %v", check, got)
			}
		} else if got := Check(WriterPAM, given(rec)); !has(got, un(KeyContentGivenHeadSHA256)) {
			t.Errorf("%s with a given hash: %v", check, got)
		}
	}
	// the value: the format, 64 zeros, the hash of no input
	for name, v := range map[string]string{
		"64 zeros":       strings.Repeat("0", 64),
		"the empty hash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		"upper case":     strings.ToUpper(replayGivenHead),
		"too short":      replayGivenHead[:63],
		"not hex":        strings.Repeat("g", 64),
	} {
		if got := Check(WriterPAM, with(pamReplayRecord(), attribute.String(KeyContentGivenHeadSHA256, v))); len(got) == 0 {
			t.Errorf("%s accepted as the given hash", name)
		}
	}
	// every other action
	for name, rec := range map[string][]attribute.KeyValue{
		"a stream close": pamStreamClose(), "a pam.request": pamRequestRecord(), "a listing": replayList(),
		"a refusal": replayRefused(DenialReasonReplayNotAllowed),
	} {
		if got := Check(WriterPAM, given(rec)); !has(got, un(KeyContentGivenHeadSHA256)) {
			t.Errorf("the given hash on %s: %v", name, got)
		}
	}
	// only the pam writer writes it
	for _, w := range []Writer{WriterRequest, WriterGateway, WriterAction, WriterController} {
		if got := Check(w, with(baseRecord(w), attribute.String(KeyContentGivenHeadSHA256, replayGivenHead))); len(got) == 0 {
			t.Errorf("%s accepted the given hash", w)
		}
	}
}

// The pieces of a replay (v0.32.0): present exactly when the object key has the
// prefix form, never on a failure or a refusal; with incomplete, the number
// that are there. The hash the caller gave goes with ok and mismatch only.
func TestReplay_PiecesAndTheKeyForm(t *testing.T) {
	// the right rows
	for name, rec := range map[string][]attribute.KeyValue{
		"ok, in pieces":          replayInPieces(ContentCheckOk, 20),
		"unconfirmed, in pieces": replayInPieces(ContentCheckUnconfirmed, 20),
		"incomplete, 18 there":   replayInPieces(ContentCheckIncomplete, 18),
		"ok, one object":         pamReplayRecord(),
		"incomplete, one object": replayWithCheck(ContentCheckIncomplete),
		"mismatch with pieces":   with(replayFailed(ContentCheckMismatch, 409), attribute.Int64(KeyContentPieces, 18)),
		"broken with pieces":     with(replayFailed(ContentCheckBroken, 500), attribute.Int64(KeyContentPieces, 18)),
		"mismatch without them":  replayFailed(ContentCheckMismatch, 409),
	} {
		if got := Check(WriterPAM, rec); len(got) != 0 {
			t.Errorf("%s: %v", name, got)
		}
	}
	// the wrong rows
	pcs := attribute.Int64(KeyContentPieces, 18)
	for name, tc := range map[string]struct {
		rec  []attribute.KeyValue
		want Violation
	}{
		"the prefix without pieces":    {with(without(pamReplayRecord(), KeyContentObjectKey), attribute.String(KeyContentObjectKey, pamPrefix)), un(KeyContentObjectKey)},
		"pieces with the object key":   {with(pamReplayRecord(), pcs), un(KeyContentObjectKey)},
		"pieces on a refusal":          {with(replayRefused(DenialReasonReplayNotAllowed), pcs), un(KeyContentPieces)},
		"pieces on a listing":          {with(replayList(), pcs), un(KeyContentPieces)},
		"no piece at all":              {with(replayInPieces(ContentCheckOk, 1), attribute.Int64(KeyContentPieces, 0)), Violation{Key: KeyContentPieces, Reason: ReasonOutOfRange}},
		"incomplete with a given hash": {with(replayInPieces(ContentCheckIncomplete, 18), attribute.String(KeyContentGivenHeadSHA256, replayGivenHead)), un(KeyContentGivenHeadSHA256)},
	} {
		if got := Check(WriterPAM, tc.rec); !has(got, tc.want) {
			t.Errorf("%s: want %v in %v", name, tc.want, got)
		}
	}
	// pieces is no key of the other writers
	for _, w := range []Writer{WriterRequest, WriterGateway, WriterAction, WriterController} {
		if got := Check(w, with(baseRecord(w), pcs)); len(got) == 0 {
			t.Errorf("%s accepted content.pieces", w)
		}
	}
}

// v0.32.0: whoever replays comes with a token of its own audience and a group,
// never with a grant, so an answered replay or listing is not marked incomplete
// for the grant. A replay may still carry one (every version allowed it); a
// listing never does. A stream and a request still need it.
func TestReplay_NoGrantIsNotAGap(t *testing.T) {
	missing := Violation{Key: KeyPAMGrantID, Reason: ReasonMissing}
	unexpected := Violation{Key: KeyPAMGrantID, Reason: ReasonUnexpected}
	grant := attribute.String(KeyPAMGrantID, "grant-0001")
	for name, rec := range map[string][]attribute.KeyValue{
		"a replay":             pamReplayRecord(),
		"a replay that failed": replayFailed(ContentCheckBroken, 502),
		"a listing":            replayList(),
	} {
		got := Check(WriterPAM, rec)
		if len(got) != 0 || slices.Contains(got, missing) {
			t.Errorf("%s without a grant: %v", name, got)
		}
		if slices.Contains(RequiredKeys(WriterPAM, rec), KeyPAMGrantID) {
			t.Errorf("%s: the grant is required", name)
		}
	}
	// a replay may carry one; a listing may not
	if got := Check(WriterPAM, with(pamReplayRecord(), grant)); len(got) != 0 {
		t.Errorf("a replay with a grant: %v", got)
	}
	if got := Check(WriterPAM, with(replayList(), grant)); !slices.Contains(got, unexpected) {
		t.Errorf("a listing with a grant: %v", got)
	}
	// the other pam records still need it
	for name, rec := range map[string][]attribute.KeyValue{"a request": pamRequestRecord(), "a stream": pamStreamClose()} {
		if got := Check(WriterPAM, without(rec, KeyPAMGrantID)); !slices.Contains(got, missing) {
			t.Errorf("%s without a grant: %v", name, got)
		}
	}
}
