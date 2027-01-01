package main

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/krateo-platformops/audit"
)

// impossibleKey is a key no writer writes: its missing count must equal rows
// in every group, or the query is not reading what it claims to.
const impossibleKey = "claude.no.such.key"

const table = "default.krateo_audit"

const window = "Timestamp >= {start:DateTime64(9)} AND Timestamp < {end:DateTime64(9)}"

// userAccessActionSQL is a row of one of audit.UserAccessActions, userReadSQL a row of user.read,
// personFromRequestSQL the condition person_from_request, userAccessPersonSQL the condition user_access_person, and ownAccessRefusedSQL the one record on
// which the affected user may be the actor for these actions, on the action writer only (v0.37.0).
var (
	userAccessActionSQL  = "(" + attr(audit.KeyAction) + " IN " + inList(audit.UserAccessActions()) + ")"
	userReadSQL          = "(" + attr(audit.KeyAction) + " = " + lit(audit.ActionUserRead) + ")"
	userAccessPersonSQL  = "(" + userAccessActionSQL + " AND NOT " + personFromRequestSQL + ")"
	personFromRequestSQL = "(" + userReadSQL + " OR (" + userAccessActionSQL + " AND NOT " + lookedUpSQL + "))"
	lookedUpSQL          = "((" + attr(audit.KeyOutcome) + " IN " + inList([]string{audit.OutcomeSuccess, audit.OutcomeFailure, audit.OutcomeUnknown}) + " AND " + attr(audit.KeyDenialReason) + " IN " + inList(append([]string{""}, audit.UserAccessReasons()...)) + ") OR (" +
		attr(audit.KeyOutcome) + " = " + lit(audit.OutcomeDenied) + " AND " + attr(audit.KeyDenialReason) + " IN " + inList(audit.UserAccessReasons()) + ") OR (" +
		attr(audit.KeyOutcome) + " = '' AND " + attr(audit.KeyDenialReason) + " = '' AND " + attr(audit.KeyRecordPhase) + " = " + lit(audit.RecordPhaseIntent) + " AND NOT " + marked(audit.MarkerRefusedValue) + "))"
	// moveSucceededSQL is the condition username_move_succeeded; ownMoveRefusedSQL the one record of a move
	// on which the affected user may be the actor, on the request writer only (v0.38.0).
	usernameMoveSQL   = "(" + attr(audit.KeyAction) + " = " + lit(audit.ActionAuthnUsernameMove) + " AND NOT " + callerOptionalSQL + ")"
	notMoveDryRunSQL  = "NOT (" + attr(audit.KeyAction) + " = " + lit(audit.ActionAuthnUsernameMove) + " AND " + attr(audit.KeyDryRun) + " = 'true')"
	moveSucceededSQL  = "(" + usernameMoveSQL + " AND " + attr(audit.KeyOutcome) + " = " + lit(audit.OutcomeSuccess) + ")"
	ownMoveRefusedSQL = "(" + attr(audit.KeyAction) + " = " + lit(audit.ActionAuthnUsernameMove) + " AND " + attr(audit.KeyOutcome) + " = " + lit(audit.OutcomeDenied) + " AND " + attr(audit.KeyDenialReason) + " = " + lit(audit.DenialReasonMoveOwnAccount) + ")"
	// retireSucceededSQL is a username that is retired, now or already; retiredNowSQL the retirement that changed
	// something; retireClaimAllowedSQL the records of one on which authn has read whose the username is (v0.38.0).
	usernameRetireSQL     = "(" + attr(audit.KeyAction) + " = " + lit(audit.ActionAuthnUsernameRetire) + ")"
	retireSucceededSQL    = "(" + usernameRetireSQL + " AND " + attr(audit.KeyOutcome) + " = " + lit(audit.OutcomeSuccess) + ")"
	retiredNowSQL         = "(" + retireSucceededSQL + " AND " + attr(audit.KeyNoChange) + " = '')"
	retireClaimAllowedSQL = "(" + retiredNowSQL + " OR (" + usernameRetireSQL + " AND " + attr(audit.KeyOutcome) + " = " + lit(audit.OutcomeFailure) + ") OR (" +
		usernameRetireSQL + " AND " + attr(audit.KeyOutcome) + " = " + lit(audit.OutcomeDenied) + " AND " + attr(audit.KeyDenialReason) + " IN " +
		inList([]string{audit.DenialReasonRetireNotBlocked, audit.DenialReasonRetireNotEnded, audit.DenialReasonRetireClaimantMismatch}) + "))"
	// retireClaimRequiredSQL asks for the account unless the record says that none is known; noClaimAllowedSQL is the
	// condition no_claim_allowed (v0.38.0).
	retireClaimRequiredSQL = "(" + retiredNowSQL + " AND " + attr(audit.KeyAffectedUserNoClaim) + " = '')"
	noClaimAllowedSQL      = "(" + retiredNowSQL + " AND " + attr(audit.KeyAffectedUserClaim) + " = '' AND NOT match(" + attr(audit.KeySessionCredentialsRemoved) + ", '^[1-9][0-9]*$') AND NOT " + marked(audit.MarkerAffectedUserClaim) + ")"
	// sessionClaimRequiredSQL is the condition session_claim_required.
	sessionClaimRequiredSQL = "(" + attr(audit.KeyAction) + " = " + lit(audit.ActionAuthnSessionEnd) + " AND " + attr(audit.KeyOutcome) + " = " + lit(audit.OutcomeSuccess) + " AND match(" + attr(audit.KeySessionCredentialsRemoved) + ", '^[1-9][0-9]*$'))"
	ownAccessRefusedSQL     = "(" + attr(audit.KeyAction) + " IN " + inList(audit.UserAccessActions()) + " AND " + attr(audit.KeyOutcome) + " = " + lit(audit.OutcomeDenied) + " AND " + attr(audit.KeyDenialReason) + " = " + lit(audit.DenialReasonOwnAccess) + ")"
)

// conditionSQL is each checker condition as a ClickHouse predicate on one
// row. TestConditionSQLIsTotal fails when the schema gains a condition this
// map does not name.
var conditionSQL = map[audit.Condition]string{
	audit.CondK8sTarget:                   k8sTargetSQL,
	audit.CondMethodOther:                 "(" + attr(audit.KeyHTTPMethod) + " = '_OTHER')",
	audit.CondWrite:                       attr(audit.KeyVerb) + " IN " + inList(audit.WriteVerbs()),
	audit.CondDelegated:                   "(" + attr(audit.KeyDelegation) + " != '' OR " + attr(audit.KeyOnBehalfOf) + " != '')",
	audit.CondImpersonated:                "(" + attr(audit.KeyImpersonatedUser) + " != '' OR " + attr(audit.KeyImpersonatedRoles) + " != '')",
	audit.CondCaused:                      "(arrayExists(k -> startsWith(k, 'krateo.audit.cause_ref.'), mapKeys(LogAttributes)) OR " + attr(audit.KeyAction) + " = " + lit(audit.ActionUserDelete) + " OR " + attr(audit.KeyAction) + " IN " + inList(audit.MembershipObjectActions()) + ")",
	audit.CondDenied:                      "(" + attr(audit.KeyOutcome) + " = " + lit(audit.OutcomeDenied) + ")",
	audit.CondContentWrite:                attr(audit.KeyVerb) + " IN " + inList(audit.ContentWriteVerbs()),
	audit.CondClientRejected:              "(" + attr(audit.KeyClientRejected) + " != '')",
	audit.CondClientProvenance:            clientProvenanceSQL(),
	audit.CondConfirmedSet:                "arrayExists(k -> startsWith(k, 'krateo.audit.client.confirmed_set.'), mapKeys(LogAttributes))",
	audit.CondEndpointTarget:              "(" + attr(audit.KeyServerAddress) + " != '')",
	audit.CondSucceeded:                   "(" + attr(audit.KeyOutcome) + " = " + lit(audit.OutcomeSuccess) + ")",
	audit.CondKeptExistingValue:           "(" + attr(audit.KeyDenialReason) + " = " + lit(audit.DenialReasonKeptExistingValue) + ")",
	audit.CondPublicActor:                 "(" + attr(audit.KeyActorClass) + " = " + lit(string(audit.ClassPublic)) + ")",
	audit.CondCallerKnown:                 "(" + attr(audit.KeyDenialReason) + " NOT IN " + inList(audit.CallerUnknownReasons()) + ")",
	audit.CondCallerOptional:              callerOptionalSQL,
	audit.CondCallerRequired:              "(" + "(" + attr(audit.KeyDenialReason) + " NOT IN " + inList(audit.CallerUnknownReasons()) + " AND NOT " + callerOptionalSQL + ")" + " AND " + attr(audit.KeyAction) + " != " + lit(audit.ActionAuditGap) + ")",
	audit.CondIndividual:                  "(NOT " + repeatedSQL + " AND " + attr(audit.KeyAction) + " != " + lit(audit.ActionAuditGap) + ")",
	audit.CondRepeated:                    repeatedSQL,
	audit.CondAccountNamed:                "(" + attr(audit.KeyDenialReason) + " = " + lit(audit.DenialReasonBadCredentials) + ")",
	audit.CondPolicyRefused:               "(" + attr(audit.KeyDenialReason) + " = " + lit(audit.DenialReasonPolicyRefused) + ")",
	audit.CondMethodsAllowed:              "(" + attr(audit.KeyAction) + " IN " + inList(slices.Concat(audit.MethodsActions(), audit.MethodsCallActions())) + " AND " + attr(audit.KeyDenialReason) + " NOT IN " + inList(audit.CallerUnknownReasons()) + " AND NOT " + repeatedSQL + ")",
	audit.CondSignInReasonOffAction:       "(" + attr(audit.KeyDenialReason) + " IN " + inList(audit.SignInReasons()) + " AND " + attr(audit.KeyAction) + " NOT IN " + inList(audit.SignInActions()) + " AND NOT (" + attr(audit.KeyDenialReason) + " = " + lit(audit.DenialReasonPolicyRefused) + " AND " + attr(audit.KeyAction) + " = " + lit(audit.ActionAuthnDelegateCredential) + "))",
	audit.CondPAMTimed:                    "(" + attr(audit.KeyRecordPhase) + " IN " + inList([]string{audit.RecordPhaseRequest, audit.RecordPhaseClose}) + " AND " + pamNotRefusedBeforeStreamSQL + ")",
	audit.CondPAMRefusedBeforeStream:      "(" + attr(audit.KeyDenialReason) + " IN " + inList(audit.RefusalsBeforeAStream()) + ")",
	audit.CondPAMAnswered:                 pamAnsweredSQL,
	audit.CondPAMRecordedStream:           pamRecordedStreamSQL,
	audit.CondPAMAuthorisedByGrant:        "(" + pamAnsweredSQL + " AND " + attr(audit.KeyAction) + " NOT IN " + inList([]string{audit.ActionPAMReplay, audit.ActionPAMReplayList}) + ")",
	audit.CondPAMReplayListing:            "(" + attr(audit.KeyAction) + " = " + lit(audit.ActionPAMReplayList) + ")",
	audit.CondMembershipChange:            "(" + attr(audit.KeyAction) + " IN " + inList([]string{audit.ActionMembershipJoin, audit.ActionMembershipLeave}) + ")",
	audit.CondGroupAction:                 "(" + attr(audit.KeyAction) + " IN " + inList(audit.GroupActions()) + ")",
	audit.CondGroupDelete:                 "(" + attr(audit.KeyAction) + " = " + lit(audit.ActionGroupDelete) + ")",
	audit.CondGroupKnown:                  "(" + attr(audit.KeyAction) + " IN " + inList(audit.GroupActions()) + " AND " + attr(audit.KeyAction) + " != " + lit(audit.ActionGroupRead) + " AND " + attr(audit.KeyDenialReason) + " NOT IN " + inList(audit.ReasonsExcusingGroup()) + ")",
	audit.CondPersonKnown:                 "(" + attr(audit.KeyAction) + " IN " + inList([]string{audit.ActionMembershipJoin, audit.ActionMembershipLeave}) + " AND " + attr(audit.KeyDenialReason) + " NOT IN " + inList(audit.ReasonsExcusingPerson()) + ")",
	audit.CondUserAccessPerson:            userAccessPersonSQL,
	audit.CondUserAccessUIDUnknown:        "(" + userAccessActionSQL + " AND " + attr(audit.KeyDenialReason) + " IN " + inList([]string{audit.DenialReasonStateConflict, audit.DenialReasonProtectionUnknown}) + ")",
	audit.CondUserAccessReasonMismatch:    "((" + attr(audit.KeyDenialReason) + " IN " + inList(audit.UserAccessReasons()) + " AND NOT " + userAccessActionSQL + ") OR (" + attr(audit.KeyDenialReason) + " = " + lit(audit.DenialReasonSubjectNotAPerson) + " AND NOT (" + userAccessActionSQL + " OR " + userReadSQL + ")) OR (" + attr(audit.KeyDenialReason) + " IN " + inList(audit.GroupOnlyReasons()) + " AND (" + userAccessActionSQL + " OR " + userReadSQL + ")))",
	audit.CondPersonFromRequest:           personFromRequestSQL,
	audit.CondAccessRefused:               "((" + userAccessActionSQL + " OR " + userReadSQL + ") AND " + attr(audit.KeyOutcome) + " = " + lit(audit.OutcomeDenied) + ")",
	audit.CondPhaseAction:                 "(" + attr(audit.KeyAction) + " IN " + inList(audit.GroupActions()) + " OR " + userAccessActionSQL + " OR " + userReadSQL + ")",
	audit.CondAffectedUIDAction:           "(" + attr(audit.KeyAction) + " IN " + inList([]string{audit.ActionMembershipJoin, audit.ActionMembershipLeave, audit.ActionUserRead}) + " OR " + userAccessActionSQL + ")",
	audit.CondAffectedUIDExpected:         "((" + attr(audit.KeyAction) + " IN " + inList([]string{audit.ActionMembershipJoin, audit.ActionMembershipLeave}) + " AND " + attr(audit.KeyDenialReason) + " NOT IN " + inList(audit.ReasonsExcusingPerson()) + ") OR " + userAccessPersonSQL + ")",
	audit.CondGroupDeleteCounted:          "(" + attr(audit.KeyAction) + " = " + lit(audit.ActionGroupDelete) + " AND " + attr(audit.KeyOutcome) + " != " + lit(audit.OutcomeDenied) + ")",
	audit.CondPhasePresent:                "(" + attr(audit.KeyRecordPhase) + " != '')",
	audit.CondCompareAction:               "(" + attr(audit.KeyAction) + " = " + lit(audit.ActionAuditCompare) + ")",
	audit.CondItemsNothingExecuted:        "(" + attr(audit.KeyOutcome) + " = " + lit(audit.OutcomeDenied) + " OR " + attr(audit.KeyDenialReason) + " = " + lit(audit.DenialReasonDryRunNotExecuted) + ")",
	audit.CondAuditGap:                    "(" + attr(audit.KeyAction) + " = " + lit(audit.ActionAuditGap) + ")",
	audit.CondCampaignDecide:              "(" + attr(audit.KeyAction) + " = " + lit(audit.ActionCampaignDecide) + ")",
	audit.CondReviewActorMismatch:         "(" + "((" + attr(audit.KeyAction) + " IN " + inList(audit.GrantActions()) + " AND " + attr(audit.KeyActorClass) + " != '' AND " + attr(audit.KeyActorClass) + " != " + lit(string(audit.ClassController)) + ") OR " + "(" + attr(audit.KeyAction) + " = " + lit(audit.ActionCampaignDecide) + " AND " + attr(audit.KeyReviewDecidedBy) + " != '' AND " + attr(audit.KeyActorClass) + " != '' AND ((" + attr(audit.KeyReviewDecidedBy) + " = 'person' AND " + attr(audit.KeyActorClass) + " != " + lit(string(audit.ClassHuman)) + ") OR (" + attr(audit.KeyReviewDecidedBy) + " IN ('deadline', 'person_unattested') AND " + attr(audit.KeyActorClass) + " != " + lit(string(audit.ClassController)) + "))))" + " OR " + attr(audit.KeyAction) + " = " + lit(audit.ActionAuditGap) + ")",
	audit.CondReviewDecidedByPerson:       "(" + attr(audit.KeyAction) + " = " + lit(audit.ActionCampaignDecide) + " AND " + attr(audit.KeyReviewDecidedBy) + " = 'person')",
	audit.CondReviewDecidedByNoPerson:     "(" + attr(audit.KeyAction) + " = " + lit(audit.ActionCampaignDecide) + " AND " + attr(audit.KeyReviewDecidedBy) + " IN ('deadline', 'person_unattested'))",
	audit.CondReviewSubjectServiceAccount: "(" + attr(audit.KeyAction) + " = " + lit(audit.ActionCampaignDecide) + " AND " + attr(audit.KeyReviewSubjectKind) + " = 'ServiceAccount')",
	audit.CondPersonNamed:                 "(" + accessPersonRecipientSQL + " OR " + attr(audit.KeyAction) + " IN " + inList(audit.AccessMarkActions()) + " OR " + attr(audit.KeyAction) + " IN " + inList([]string{audit.ActionAccessRequestExpire, audit.ActionUserDelete}) + " OR " + attr(audit.KeyAction) + " IN " + inList(audit.MembershipObjectActions()) + " OR " + attr(audit.KeyAction) + " IN " + inList(audit.GrantActions()) + " OR (" + attr(audit.KeyAction) + " = " + lit(audit.ActionCampaignDecide) + " AND " + attr(audit.KeyReviewSubjectKind) + " = 'User'))",
	audit.CondReviewPersonUnexpected:      "(" + attr(audit.KeyAction) + " = " + lit(audit.ActionCampaignDecide) + " AND " + attr(audit.KeyReviewSubjectKind) + " != '' AND ((" + attr(audit.KeyReviewSubjectKind) + " != 'User') OR (" + attr(audit.KeyReviewSubjectKind) + " = 'User' AND " + attr(audit.KeyAffectedUser) + " != '' AND " + attr(audit.KeyReviewSubjectName) + " != '' AND " + attr(audit.KeyAffectedUser) + " != " + attr(audit.KeyReviewSubjectName) + ")))",
	audit.CondCompareComparable:           "(" + attr(audit.KeyAction) + " = " + lit(audit.ActionAuditCompare) + " AND " + attr(audit.KeyCompareNotComparableReason) + " = '')",
	audit.CondRESTActionCalled:            "(" + attr(audit.KeyRESTActionName) + " != '')",
	audit.CondOutcomePhaseConflict:        "(" + attr(audit.KeyRecordPhase) + " = " + lit(audit.RecordPhaseIntent) + " OR (" + attr(audit.KeyOutcome) + " = " + lit(audit.OutcomeUnknown) + " AND " + attr(audit.KeyRecordPhase) + " != " + lit(audit.RecordPhaseResult) + ") OR (" + attr(audit.KeyAction) + " IN " + inList([]string{audit.ActionGroupRead, audit.ActionUserRead}) + " AND " + attr(audit.KeyOutcome) + " NOT IN ('', " + lit(audit.OutcomeDenied) + ")) OR (" + attr(audit.KeyAction) + " = " + lit(audit.ActionAuditCompare) + " AND " + attr(audit.KeyOutcome) + " != '' AND " + "((" + attr(audit.KeyCompareNotComparableReason) + " = '' AND " + attr(audit.KeyOutcome) + " != " + lit(audit.OutcomeSuccess) + ") OR (" + attr(audit.KeyCompareNotComparableReason) + " != '' AND " + attr(audit.KeyOutcome) + " != " + lit(audit.OutcomeFailure) + "))))",
	audit.CondCRMAction:                   "(" + attr(audit.KeyAction) + " IN " + inList(audit.CRMActions()) + ")",
	audit.CondGrantUnread:                 "(" + attr(audit.KeyDenialReason) + " IN " + inList(audit.GrantUnreadReasons()) + ")",
	audit.CondPAMServedReplay:             pamServedReplaySQL,
	audit.CondPAMSession:                  "(" + attr(audit.KeyAction) + " = " + lit(audit.ActionPAMReplay) + " OR (" + attr(audit.KeyAction) + " = " + lit(audit.ActionPAMStream) + " AND " + pamSubresourceSQL + " AND " + pamNotRefusedBeforeStreamSQL + "))",
	audit.CondPAMSessionRequired:          "((" + attr(audit.KeyAction) + " = " + lit(audit.ActionPAMStream) + " AND " + pamSubresourceSQL + " AND " + pamNotRefusedBeforeStreamSQL + ") OR " + pamReplayAnsweredSQL + " OR (" + attr(audit.KeyAction) + " = " + lit(audit.ActionPAMReplay) + " AND " + attr(audit.KeyDenialReason) + " = " + lit(audit.DenialReasonReplayOwnSession) + "))",
	audit.CondPAMReplayAnswered:           pamReplayAnsweredSQL,
	audit.CondPAMReplayPerson:             pamServedReplaySQL,
	audit.CondPAMReplayOwnSession:         "(" + attr(audit.KeyAction) + " = " + lit(audit.ActionPAMReplay) + " AND " + attr(audit.KeyDenialReason) + " = " + lit(audit.DenialReasonReplayOwnSession) + ")",
	audit.CondPAMCheckContradictsOutcome: "((" + attr(audit.KeyOutcome) + " = " + lit(audit.OutcomeSuccess) + " AND " + attr(audit.KeyContentCheck) + " IN " + inList([]string{audit.ContentCheckMismatch, audit.ContentCheckBroken, audit.ContentCheckNotFound, audit.ContentCheckUnavailable, audit.ContentCheckTooLarge}) + ") OR (" +
		attr(audit.KeyOutcome) + " = " + lit(audit.OutcomeFailure) + " AND " + attr(audit.KeyContentCheck) + " IN " + inList([]string{audit.ContentCheckOk, audit.ContentCheckUnconfirmed, audit.ContentCheckIncomplete}) + "))",
	audit.CondPAMStatusExpected:       "(" + pamAnsweredSQL + " AND " + attr(audit.KeyAction) + " != " + lit(audit.ActionPAMReplay) + ")",
	audit.CondPAMCapturePartial:       "(" + pamRecordedStreamSQL + " AND " + attr(audit.KeyContentCapture) + " = " + lit(audit.ContentCapturePartial) + ")",
	audit.CondPAMCaptureReasoned:      "(" + pamRecordedStreamSQL + " AND " + attr(audit.KeyContentCapture) + " IN (" + lit(audit.ContentCapturePartial) + ", " + lit(audit.ContentCaptureFailed) + "))",
	audit.CondPAMNotStartedPartial:    "(" + attr(audit.KeyContentCapture) + " = " + lit(audit.ContentCapturePartial) + " AND " + attr(audit.KeyContentCaptureReason) + " = " + lit(audit.ContentCaptureReasonNotStarted) + ")",
	audit.CondPAMNullHead:             "(" + attr(audit.KeyContentHeadSHA256) + " IN " + inList(audit.NullSHA256()) + ")",
	audit.CondPAMNullGivenHead:        "(" + attr(audit.KeyContentGivenHeadSHA256) + " IN " + inList(audit.NullSHA256()) + ")",
	audit.CondPAMCheckGiven:           "(" + attr(audit.KeyAction) + " = " + lit(audit.ActionPAMReplay) + " AND " + attr(audit.KeyContentCheck) + " IN " + inList([]string{audit.ContentCheckOk, audit.ContentCheckMismatch}) + ")",
	audit.CondPAMKeyContradictsPieces: "((" + pamRecordedStreamSQL + " OR " + pamServedReplaySQL + ") AND " + attr(audit.KeyContentObjectKey) + " != '' AND ((endsWith(" + attr(audit.KeyContentObjectKey) + ", '/') AND " + attr(audit.KeyContentPieces) + " = '') OR (NOT endsWith(" + attr(audit.KeyContentObjectKey) + ", '/') AND " + attr(audit.KeyContentPieces) + " != '')))",
	audit.CondPAMInPieces:             "(" + pamRecordedStreamSQL + " AND " + pamCaptureStoredSQL + " AND " + attr(audit.KeyContentPieces) + " != '')",
	audit.CondPAMWholeStored:          "(" + pamRecordedStreamSQL + " AND " + pamCaptureStoredSQL + " AND " + attr(audit.KeyContentPieces) + " = '')",
	// The steps of a grant (v0.32.0).
	audit.CondGrantStep:               "(" + attr(audit.KeyAction) + " IN " + inList(audit.GrantActions()) + ")",
	audit.CondGrantExpire:             "(" + attr(audit.KeyAction) + " = " + lit(audit.ActionGrantExpire) + ")",
	audit.CondActedByExpected:         "(" + attr(audit.KeyAction) + " IN " + inList([]string{audit.ActionGrantRequest, audit.ActionGrantApprove, audit.ActionGrantDeny}) + " OR (" + attr(audit.KeyAction) + " = " + lit(audit.ActionGrantRevoke) + " AND " + attr(audit.KeyActedByProgram) + " = ''))",
	audit.CondGrantPersonStep:         "(" + attr(audit.KeyAction) + " IN " + inList([]string{audit.ActionGrantRequest, audit.ActionGrantApprove, audit.ActionGrantDeny}) + ")",
	audit.CondActedByNamed:            "(" + attr(audit.KeyActedByName) + " != '')",
	audit.CondActedByProgramAllowed:   "(" + attr(audit.KeyAction) + " = " + lit(audit.ActionGrantRevoke) + " AND " + attr(audit.KeyActedByName) + " = '' AND NOT " + marked(audit.MarkerActedByName) + ")",
	audit.CondGrantTimesAllowed:       "(" + attr(audit.KeyAction) + " IN " + inList(audit.GrantTimesActions()) + ")",
	audit.CondGrantTimesRequired:      "(" + attr(audit.KeyAction) + " = " + lit(audit.ActionGrantApprove) + " AND " + attr(audit.KeyTimeSource) + " = " + lit(audit.TimeSourceStored) + ")",
	audit.CondGrantTimesUnpaired:      "((" + attr(audit.KeyGrantNotBefore) + " != '' AND " + attr(audit.KeyGrantExpiresAt) + " = '') OR (" + attr(audit.KeyGrantNotBefore) + " = '' AND " + attr(audit.KeyGrantExpiresAt) + " != ''))",
	audit.CondGrantTargetWithoutScope: "(" + attr(audit.KeyGrantTargetNamespace) + " != '' AND " + attr(audit.KeyGrantScope) + " = '')",
	audit.CondGrantObjectMismatch: "(" + attr(audit.KeyAction) + " IN " + inList(audit.GrantActions()) + " AND ((" + attr(audit.KeyObjectAPIGroup) + " != '' AND " + attr(audit.KeyObjectAPIGroup) + " != " + lit(audit.GrantAPIGroup) + ") OR (" +
		attr(audit.KeyObjectResource) + " != '' AND " + attr(audit.KeyObjectResource) + " != " + lit(audit.GrantResource) + ")))",
	audit.CondGrantRequestIDMismatch: "(" + attr(audit.KeyAction) + " IN " + inList(audit.GrantActions()) + " AND " + attr(audit.KeyObjectUID) + " != '' AND " + attr(audit.KeyRequestID) + " != '' AND " +
		attr(audit.KeyRequestID) + " != replaceRegexpAll(base64URLEncode(substring(SHA256(concat('grant:', " + attr(audit.KeyObjectUID) + ")), 1, 16)), '=+$', ''))",
	audit.CondGrantPhaseMismatch: "(" + attr(audit.KeyAction) + " IN " + inList(audit.GrantActions()) + " AND " + attr(audit.KeyRecordPhase) + " != '' AND " + attr(audit.KeyRecordPhase) + " != " + lit(audit.RecordPhaseResult) + ")",
	audit.CondPAMStreamTarget:    "((" + attr(audit.KeyAction) + " = " + lit(audit.ActionPAMStream) + " AND " + attr(audit.KeyVerb) + " NOT IN ('', 'watch') AND " + attr(audit.KeyDenialReason) + " != " + lit(audit.DenialReasonPathNotCanonical) + ") OR " + attr(audit.KeyDenialReason) + " = " + lit(audit.DenialReasonSubresourceNotAllowed) + ")",
	audit.CondPAMCaptureStored:   "(" + pamRecordedStreamSQL + " AND " + pamCaptureStoredSQL + ")",
	audit.CondPAMPiecesAllowed:   "((" + pamRecordedStreamSQL + " AND " + pamCaptureStoredSQL + ") OR " + pamReplayAnsweredSQL + ")",
	audit.CondPAMObjectStored:    "((" + pamRecordedStreamSQL + " AND " + pamCaptureStoredSQL + ") OR " + pamServedReplaySQL + ")",
	audit.CondPAMStdioStream:     "(" + pamRecordedStreamSQL + " AND " + attr(audit.KeyObjectSubresource) + " IN ('exec', 'attach'))",
	audit.CondPAMForwardStream:   "(" + pamRecordedStreamSQL + " AND " + attr(audit.KeyObjectSubresource) + " = 'portforward')",
	audit.CondPAMSubresourceFits: "NOT ((" + attr(audit.KeyAction) + " = " + lit(audit.ActionPAMRequest) + " AND " + pamSubresourceSQL + ") OR (" +
		"(" + attr(audit.KeyAction) + " = " + lit(audit.ActionPAMStream) + " AND " + attr(audit.KeyVerb) + " NOT IN ('', 'watch')) AND " +
		attr(audit.KeyObjectSubresource) + " != '' AND " + attr(audit.KeyObjectSubresource) + " NOT IN " + inList(audit.StreamSubresources()) + "))",
	audit.CondPAMPathContradicts:       pamPathContradictsSQL(),
	audit.CondPAMPathNotRead:           "(" + attr(audit.KeyDenialReason) + " = " + lit(audit.DenialReasonPathNotCanonical) + ")",
	audit.CondPAMReasonContradictsPath: "(" + attr(audit.KeyDenialReason) + " = " + lit(audit.DenialReasonPathNotCanonical) + " AND " + attr(audit.KeyURLPath) + " != '' AND NOT " + notCanonicalSQL() + ")",
	audit.CondPAMStatusContradicts: "(" + attr(audit.KeyHTTPStatusCode) + " != '' AND ((" + attr(audit.KeyOutcome) + " = " + lit(audit.OutcomeSuccess) + " AND NOT match(" + attr(audit.KeyHTTPStatusCode) + ", '^[1-3][0-9]{2}$')) OR (" +
		attr(audit.KeyOutcome) + " = " + lit(audit.OutcomeFailure) + " AND NOT match(" + attr(audit.KeyHTTPStatusCode) + ", '^[45][0-9]{2}$')) OR (" +
		attr(audit.KeyOutcome) + " = " + lit(audit.OutcomeSuccess) + " AND " + attr(audit.KeyHTTPStatusCode) + " = '101' AND " + attr(audit.KeyAction) + " != " + lit(audit.ActionPAMStream) + ") OR (" +
		attr(audit.KeyOutcome) + " = " + lit(audit.OutcomeSuccess) + " AND " + attr(audit.KeyAction) + " = " + lit(audit.ActionPAMStream) + " AND " + attr(audit.KeyRecordPhase) + " = " + lit(audit.RecordPhaseOpen) +
		" AND " + attr(audit.KeyObjectSubresource) + " IN " + inList(audit.RecordedSubresources()) + " AND " + attr(audit.KeyHTTPStatusCode) + " != '101')))",
	audit.CondPAMVerbContradicts: pamVerbContradictsSQL(),
	audit.CondPAMMethodContradicts: "(" + attr(audit.KeyAction) + " IN " + inList([]string{audit.ActionPAMReplay, audit.ActionPAMReplayList}) + " AND " + attr(audit.KeyHTTPMethod) + " != '' AND " +
		attr(audit.KeyHTTPMethod) + " != " + lit(audit.PAMReplayMethod) + ")",
	audit.CondPAMDeniedClose: "(" + attr(audit.KeyRecordPhase) + " = " + lit(audit.RecordPhaseClose) + " AND " + attr(audit.KeyOutcome) + " = " + lit(audit.OutcomeDenied) + ")",
	audit.CondPAMDelegated: "(" + attr(audit.KeyDelegation) + " != '' OR " + attr(audit.KeyOnBehalfOf) + " != '' OR " +
		attr(audit.KeyDenialReason) + " = " + lit(audit.DenialReasonDelegationRefused) + ")",
	audit.CondPAMStdioStored:   "(" + pamRecordedStreamSQL + " AND " + attr(audit.KeyObjectSubresource) + " IN ('exec', 'attach') AND " + pamCaptureStoredSQL + ")",
	audit.CondPAMForwardStored: "(" + pamRecordedStreamSQL + " AND " + attr(audit.KeyObjectSubresource) + " = 'portforward' AND " + pamCaptureStoredSQL + ")",
	audit.CondPAMNullDigest:    pamNullDigestSQL(),
	audit.CondPAMKeyExtensionMismatch: "((" + attr(audit.KeyObjectSubresource) + " IN ('exec', 'attach') AND endsWith(" + attr(audit.KeyContentObjectKey) + ", '.pfwd')) OR (" +
		attr(audit.KeyObjectSubresource) + " = 'portforward' AND endsWith(" + attr(audit.KeyContentObjectKey) + ", '.cast')))",
	audit.CondPAMContainerTarget: "(" + attr(audit.KeyObjectSubresource) + " IN ('exec', 'attach', 'log'))",
	audit.CondIssuedOrAudienceRefused: "(" + attr(audit.KeyOutcome) + " = " + lit(audit.OutcomeSuccess) +
		" OR " + attr(audit.KeyDenialReason) + " = " + lit(audit.DenialReasonAudienceNotAllowed) + ")",
	audit.CondGrantExchangeApproved:  "(" + attr(audit.KeyAction) + " = " + lit(audit.ActionGrantExchange) + " AND " + attr(audit.KeyOutcome) + " = " + lit(audit.OutcomeSuccess) + ")",
	audit.CondAudienceExchangeIssued: "(" + attr(audit.KeyAction) + " = " + lit(audit.ActionTokenExchange) + " AND " + attr(audit.KeyOutcome) + " = " + lit(audit.OutcomeSuccess) + ")",
	audit.CondUsernameReservation:    "(" + attr(audit.KeyAction) + " IN " + inList(audit.UsernameReservationActions()) + ")",
	audit.CondReservedForRequired: "(" + attr(audit.KeyAction) + " IN " + inList(audit.UsernameReservationActions()) + " AND (" + attr(audit.KeyOutcome) + " = " + lit(audit.OutcomeSuccess) +
		" OR " + attr(audit.KeyDenialReason) + " IN " + inList(nameReasons()) + "))",
	audit.CondNoChangeAllowed:         "(" + attr(audit.KeyAction) + " IN " + inList(audit.NoChangeActions()) + " AND " + notMoveDryRunSQL + " AND NOT (" + usernameRetireSQL + " AND match(" + attr(audit.KeySessionCredentialsRemoved) + ", '^[1-9][0-9]*$')) AND " + attr(audit.KeyOutcome) + " = " + lit(audit.OutcomeSuccess) + ")",
	audit.CondSessionAction:           "(" + attr(audit.KeyAction) + " IN " + inList(audit.SessionActions()) + ")",
	audit.CondAssertedCauseAllowed:    "(" + attr(audit.KeyAction) + " IN " + inList(append(audit.SessionActions(), audit.ActionAuthnUsernameRetire)) + ")",
	audit.CondSessionSucceeded:        "(" + attr(audit.KeyAction) + " IN " + inList(audit.SessionActions()) + " AND " + attr(audit.KeyOutcome) + " = " + lit(audit.OutcomeSuccess) + ")",
	audit.CondSessionEnd:              "(" + attr(audit.KeyAction) + " IN " + inList(removalActionsSQL) + ")",
	audit.CondSessionEndSucceeded:     "(" + attr(audit.KeyAction) + " = " + lit(audit.ActionAuthnSessionEnd) + " AND " + attr(audit.KeyOutcome) + " = " + lit(audit.OutcomeSuccess) + ")",
	audit.CondSessionEndCounted:       "(" + attr(audit.KeyAction) + " IN " + inList(countedActionsSQL) + " AND " + notMoveDryRunSQL + " AND " + attr(audit.KeyOutcome) + " IN (" + lit(audit.OutcomeSuccess) + ", " + lit(audit.OutcomeFailure) + "))",
	audit.CondSessionEndFailed:        "(" + attr(audit.KeyAction) + " IN " + inList(countedActionsSQL) + " AND " + notMoveDryRunSQL + " AND " + attr(audit.KeyOutcome) + " = " + lit(audit.OutcomeFailure) + ")",
	audit.CondSessionRemovalSucceeded: "(" + attr(audit.KeyAction) + " IN " + inList(countedActionsSQL) + " AND " + notMoveDryRunSQL + " AND " + attr(audit.KeyOutcome) + " = " + lit(audit.OutcomeSuccess) + ")",
	audit.CondLookupSucceeded:         "(" + attr(audit.KeyAction) + " = " + lit(audit.ActionAuthnUsernameLookup) + " AND " + attr(audit.KeyOutcome) + " = " + lit(audit.OutcomeSuccess) + ")",
	audit.CondAffectedClaimAllowed:    "(" + attr(audit.KeyAction) + " IN " + inList(audit.SessionActions()) + " OR " + usernameMoveSQL + " OR " + retireClaimAllowedSQL + " OR (" + attr(audit.KeyAction) + " = " + lit(audit.ActionAuthnUsernameLookup) + " AND " + attr(audit.KeyOutcome) + " = " + lit(audit.OutcomeSuccess) + " AND match(" + attr(audit.KeyLookupNamesFound) + ", '^[1-9][0-9]*$')))",
	audit.CondLogoutSucceeded:         "(" + attr(audit.KeyAction) + " = " + lit(audit.ActionAuthnLogout) + " AND " + attr(audit.KeyOutcome) + " = " + lit(audit.OutcomeSuccess) + ")",
	audit.CondLogoutActorNotHuman:     "(" + attr(audit.KeyAction) + " = " + lit(audit.ActionAuthnLogout) + " AND " + attr(audit.KeyOutcome) + " != " + lit(audit.OutcomeDenied) + " AND " + attr(audit.KeyActorClass) + " != '' AND " + attr(audit.KeyActorClass) + " != " + lit(string(audit.ClassHuman)) + ")",
	audit.CondPersonActorNotHuman:     "(" + attr(audit.KeyAction) + " IN " + inList([]string{audit.ActionAuthnLogout, audit.ActionAuthnUsernameMove}) + " AND " + attr(audit.KeyOutcome) + " != " + lit(audit.OutcomeDenied) + " AND " + attr(audit.KeyActorClass) + " != '' AND " + attr(audit.KeyActorClass) + " != " + lit(string(audit.ClassHuman)) + ")",
	audit.CondUsernameMove:            usernameMoveSQL,
	audit.CondDryRunStated:            "(" + attr(audit.KeyVerb) + " IN " + inList(audit.WriteVerbs()) + " OR " + attr(audit.KeyAction) + " = " + lit(audit.ActionAuthnUsernameMove) + ")",
	audit.CondUsernameMoveSucceeded:   moveSucceededSQL,
	audit.CondSignerTimeoutAllowed:    "(" + attr(audit.KeyAction) + " IN " + inList(audit.SignerTimeoutActions()) + " AND " + attr(audit.KeyOutcome) + " = " + lit(audit.OutcomeFailure) + ")",
	// credentials_removed at least 1: a whole number written without a leading zero, 1 or more (ints are stored as text).
	audit.CondSessionClaimRequired:  sessionClaimRequiredSQL,
	audit.CondAffectedClaimRequired: "(" + sessionClaimRequiredSQL + " OR " + moveSucceededSQL + " OR " + retireClaimRequiredSQL + ")",
	audit.CondUsernameRetire:        usernameRetireSQL,
	audit.CondAccountRealmAction:    "(" + attr(audit.KeyAction) + " IN " + inList(audit.AccountRealmActions()) + ")",
	audit.CondRealmAllowed:          "(" + attr(audit.KeyAction) + " IN " + inList(append(audit.AccountRealmActions(), audit.ActionAuditCompare)) + ")",
	audit.CondNoClaimAllowed:        noClaimAllowedSQL,
	audit.CondAffectedUserNamed:     "(" + attr(audit.KeyDenialReason) + " = " + lit(audit.DenialReasonBadCredentials) + " OR " + attr(audit.KeyAction) + " IN " + inList(audit.SessionActions()) + " OR " + usernameMoveSQL + " OR " + usernameRetireSQL + " OR " + accessBindingWriteSQL + ")",
	audit.CondBoundReasonOffAction:  boundReasonOffActionSQL(),
	// v0.33.0: the right a write to a role binding or a role gave.
	audit.CondAccessBindingWrite:   accessBindingWriteSQL,
	audit.CondAccessRoleWrite:      accessRoleWriteSQL,
	audit.CondAccessWrite:          "(" + accessBindingWriteSQL + " OR " + accessRoleWriteSQL + " OR " + accountWriteSQL + " OR " + invitationWriteSQL + ")",
	audit.CondAccountGroupWrite:    accountWriteSQL,
	audit.CondInvitationWrite:      invitationWriteSQL,
	audit.CondMembershipOrBaseline: "(" + attr(audit.KeyAction) + " IN ('membership.join', 'membership.leave', 'membership.baseline', 'membership.request', 'membership.withdraw'))",
	audit.CondAffectedUIDAllowed: "(" + attr(audit.KeyAction) + " IN ('membership.join', 'membership.leave', 'membership.baseline', 'membership.request', 'membership.withdraw', 'user.delete') OR (" +
		attr(audit.KeyAction) + " IN " + inList(audit.PersonIDActions()) + " AND match(" + attr(audit.KeyAffectedUserUID) + ", " + reLit("^"+audit.UUIDPattern+"$") + ")))",
	audit.CondMembershipOriginReferenced:    "(" + attr(audit.KeyAction) + " IN ('membership.join', 'membership.leave', 'membership.request', 'membership.withdraw') AND " + attr(audit.KeyMembershipOrigin) + " IN ('invitation', 'access_request'))",
	audit.CondOriginRefNameAllowed:          "(" + attr(audit.KeyAction) + " IN ('membership.join', 'membership.leave', 'membership.request', 'membership.withdraw') AND " + attr(audit.KeyMembershipOrigin) + " = 'invitation')",
	audit.CondBaselineWithGroup:             "(" + attr(audit.KeyAction) + " = 'membership.baseline' AND " + attr(audit.KeyMembershipGroup) + " != '')",
	audit.CondBaselineWithoutGroup:          "(" + attr(audit.KeyAction) + " = 'membership.baseline' AND " + attr(audit.KeyMembershipGroup) + " = '')",
	audit.CondGroupNamedAllowed:             "(" + attr(audit.KeyAction) + " IN " + inList(audit.GroupActions()) + " OR " + attr(audit.KeyAction) + " IN ('membership.baseline', 'membership.request', 'membership.withdraw') OR " + attr(audit.KeyAction) + " IN " + inList(audit.IdentityProviderAdminActions()) + ")",
	audit.CondGroupCountAllowed:             "(" + attr(audit.KeyAction) + " = " + lit(audit.ActionGroupDelete) + " OR (" + attr(audit.KeyAction) + " = 'membership.baseline' AND " + attr(audit.KeyMembershipGroup) + " != ''))",
	audit.CondV33Signal:                     v33SignalSQL,
	audit.CondV34Signal:                     v34SignalSQL,
	audit.CondAccountGroupExpected:          "(" + accountWriteSQL + " AND " + v34SignalSQL + ")",
	audit.CondInvitationExpected:            "(" + invitationWriteSQL + " AND " + v34SignalSQL + ")",
	audit.CondMembershipOriginExpected:      "((" + attr(audit.KeyAction) + " IN ('membership.join', 'membership.leave') AND " + v34SignalSQL + ") OR " + attr(audit.KeyAction) + " IN " + inList(audit.MembershipObjectActions()) + ")",
	audit.CondAccessRequestDecision:         "(" + attr(audit.KeyAction) + " = " + lit(audit.ActionAccessRequestDecision) + ")",
	audit.CondAccessRequestRejected:         "(" + attr(audit.KeyAction) + " = " + lit(audit.ActionAccessRequestDecision) + " AND " + attr(audit.KeyDecision) + " = " + lit(audit.DecisionRejected) + ")",
	audit.CondConsentExpected:               "(" + attr(audit.KeyAction) + " = " + lit(audit.ActionConsentRecord) + " OR " + attr(audit.KeyConsentKind) + " != '' OR " + attr(audit.KeyConsentTextVersion) + " != '' OR " + attr(audit.KeyConsentGivenAt) + " != '')",
	audit.CondMembershipObjectStep:          "(" + attr(audit.KeyAction) + " IN " + inList(audit.MembershipObjectActions()) + ")",
	audit.CondMembershipOriginAllowed:       "(" + attr(audit.KeyAction) + " IN ('membership.join', 'membership.leave', 'membership.request', 'membership.withdraw'))",
	audit.CondMembershipObjectDirect:        "(" + attr(audit.KeyAction) + " IN " + inList(audit.MembershipObjectActions()) + " AND " + attr(audit.KeyMembershipOrigin) + " = 'direct')",
	audit.CondControllerVerbRefused:         "(" + "(" + attr(audit.KeyRESTActionName) + " != '' OR (" + attr(audit.KeyAction) + " = 'membership.request' AND " + attr(audit.KeyVerb) + " != '' AND " + attr(audit.KeyVerb) + " != 'create') OR (" + attr(audit.KeyAction) + " = 'membership.withdraw' AND " + attr(audit.KeyVerb) + " != '' AND " + attr(audit.KeyVerb) + " != 'delete'))" + " OR " + attr(audit.KeyAction) + " = " + lit(audit.ActionAuditGap) + ")",
	audit.CondMembershipObjectNamed:         "(" + attr(audit.KeyAction) + " IN " + inList(audit.GrantActions()) + " OR " + attr(audit.KeyAction) + " IN " + inList(audit.MembershipObjectActions()) + ")",
	audit.CondMembershipObjectUIDExpected:   "(" + attr(audit.KeyAction) + " IN " + inList(audit.GrantActions()) + " OR (" + attr(audit.KeyAction) + " IN " + inList(audit.MembershipObjectActions()) + " AND " + attr(audit.KeyOutcome) + " = " + lit(audit.OutcomeSuccess) + "))",
	audit.CondMembershipObjectFailed:        "(" + attr(audit.KeyAction) + " IN " + inList(audit.MembershipObjectActions()) + " AND " + attr(audit.KeyOutcome) + " IN (" + lit(audit.OutcomeFailure) + ", " + lit(audit.OutcomeUnknown) + "))",
	audit.CondAccessBindingExpected:         "(" + accessBindingWriteSQL + " AND " + v33SignalSQL + ")",
	audit.CondAccessRoleExpected:            "(" + attr(audit.KeyAction) + " = " + lit(audit.ActionCampaignDecide) + " OR (" + accessBindingWriteSQL + " AND " + v33SignalSQL + "))",
	audit.CondAccessRulesExpected:           "(" + accessRoleWriteSQL + " AND " + v33SignalSQL + ")",
	audit.CondAccessRoleAllowed:             "(" + attr(audit.KeyAction) + " = " + lit(audit.ActionCampaignDecide) + " OR " + accessBindingWriteSQL + ")",
	audit.CondApprovalStepNoneAllowed:       accessBindingWriteSQL,
	audit.CondAccessBasisNeeded:             "((" + accessBindingWriteSQL + " OR " + accessRoleWriteSQL + " OR " + accountWriteSQL + " OR " + invitationWriteSQL + ") AND (" + accessAnyKeySQL + "))",
	audit.CondAccessBasisContradictsOutcome: "((" + attr(audit.KeyAccessBasis) + " = 'result' AND " + attr(audit.KeyOutcome) + " IN " + inList([]string{audit.OutcomeFailure, audit.OutcomeDenied, audit.OutcomeUnknown}) + ") OR (" + attr(audit.KeyAccessBasis) + " = 'requested' AND " + attr(audit.KeyOutcome) + " = " + lit(audit.OutcomeSuccess) + " AND " + attr(audit.KeyDryRun) + " != 'true' AND NOT " + marked("dry_run") + "))",
	audit.CondAccessCreatedByUpdate:         accessCreatedByUpdateSQL,
	audit.CondObjectScopeContradicts:        "(" + attr(audit.KeyObjectScope) + " = 'cluster' AND " + attr(audit.KeyNamespace) + " != '' AND NOT (" + attr(audit.KeyObjectAPIGroup) + " = '' AND " + attr(audit.KeyObjectResource) + " = 'namespaces'))",
	audit.CondAccessBeforeExpected:          "(" + accessBindingWriteSQL + " AND " + attr(audit.KeyVerb) + " IN ('update', 'patch') AND " + attr(audit.KeyOutcome) + " = " + lit(audit.OutcomeSuccess) + " AND " + attr(audit.KeyAccessBasis) + " IN ('result', 'cached') AND NOT " + accessCreatedByUpdateSQL + ")",
	audit.CondAccountBeforeExpected:         "(" + accountWriteSQL + " AND " + attr(audit.KeyVerb) + " IN ('update', 'patch') AND " + attr(audit.KeyObjectSubresource) + " = '' AND " + attr(audit.KeyOutcome) + " = " + lit(audit.OutcomeSuccess) + " AND " + attr(audit.KeyAccessBasis) + " != 'requested' AND " + attr(audit.KeyHTTPStatusCode) + " != '201' AND " + v40SignalSQL + ")",
	audit.CondAccessPersonRecipient:         accessPersonRecipientSQL,
	audit.CondAccessRecipientsCountMismatch: "((" + attr(audit.KeyAccessRecipients) + " = '[]' AND match(" + attr(audit.KeyAccessRecipientsCount) + ", '^[1-9][0-9]*$') AND NOT " + marked("access_list_entry") + ") OR (" + attr(audit.KeyAccessRecipientsCount) + " = '0' AND " + attr(audit.KeyAccessRecipients) + " != '' AND " + attr(audit.KeyAccessRecipients) + " != '[]'))",
	audit.CondAffectedUserRequired:          "((" + attr(audit.KeyAction) + " IN " + inList(audit.SessionActions()) + " AND " + attr(audit.KeyOutcome) + " = " + lit(audit.OutcomeSuccess) + ") OR " + moveSucceededSQL + " OR " + retireSucceededSQL + " OR " + accessPersonRecipientSQL + ")",
	audit.CondNoChange:                      "(" + attr(audit.KeyNoChange) + " != '')",
	// The identity_provider writer (v0.27.0).
	audit.CondIDPLinkActions:           "(" + attr(audit.KeyAction) + " IN " + inList(audit.SignInLinkActions()) + ")",
	audit.CondIDPSessionLinkActions:    "(" + attr(audit.KeyAction) + " IN " + inList(audit.SignInSessionActions()) + ")",
	audit.CondIDPSessionActions:        "(" + attr(audit.KeyAction) + " IN " + inList(audit.IdentityProviderSessionActions()) + ")",
	audit.CondIDPSessionHashNull:       "(" + attr(audit.KeyIdentityProviderSessionSHA256) + " = " + lit("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") + ")",
	audit.CondIDPSignin:                "(" + attr(audit.KeyAction) + " = " + lit(audit.ActionIDPSignin) + ")",
	audit.CondIDPAccount:               "(" + attr(audit.KeyAction) + " IN " + inList(audit.IdentityProviderAccountActions()) + ")",
	audit.CondIDPCredential:            "(" + attr(audit.KeyAction) + " IN " + inList([]string{audit.ActionIDPCredentialSet, audit.ActionIDPCredentialRemoved}) + ")",
	audit.CondIDPCredentialSucceeded:   "(" + attr(audit.KeyAction) + " IN " + inList([]string{audit.ActionIDPCredentialSet, audit.ActionIDPCredentialRemoved}) + " AND " + attr(audit.KeyOutcome) + " = " + lit(audit.OutcomeSuccess) + ")",
	audit.CondIDPAccountSucceeded:      "(" + attr(audit.KeyAction) + " IN " + inList(audit.IdentityProviderAccountActions()) + " AND " + attr(audit.KeyOutcome) + " = " + lit(audit.OutcomeSuccess) + ")",
	audit.CondIDPProviderLinkSucceeded: "(" + attr(audit.KeyAction) + " IN " + inList([]string{audit.ActionIDPProviderLinked, audit.ActionIDPProviderUnlinked}) + " AND " + attr(audit.KeyOutcome) + " = " + lit(audit.OutcomeSuccess) + ")",
	audit.CondIDPProfileChanged:        "(" + attr(audit.KeyAction) + " = " + lit(audit.ActionIDPProfileChanged) + ")",
	audit.CondIDPSetupLink:             "(" + attr(audit.KeyAction) + " = " + lit(audit.ActionIDPSetupLinkUsed) + ")",
	audit.CondIDPAdmin:                 "(" + attr(audit.KeyAction) + " IN " + inList(audit.IdentityProviderAdminActions()) + ")",
	audit.CondIDPNoActor:               "(" + attr(audit.KeyAction) + " = " + lit(audit.ActionIDPResetRequested) + " OR " + accountIsActorSQL + ")",
	audit.CondIDPAccountOrAdmin:        "(" + attr(audit.KeyAction) + " IN " + inList(append(audit.IdentityProviderAccountActions(), audit.IdentityProviderAdminActions()...)) + ")",
	audit.CondIDPUserCreated:           "(" + attr(audit.KeyAction) + " = " + lit(audit.ActionIDPAdminCreate) + " AND " + resourceIsAccountSQL + " AND " + attr(audit.KeyOutcome) + " = " + lit(audit.OutcomeSuccess) + ")",
	audit.CondIDPGroupsListed:          "(" + attr(audit.KeyIdentityProviderGroupsAtReading) + " != '')",
	audit.CondIDPGroupsCounted:         "(" + attr(audit.KeyIdentityProviderGroupsAtReadingCount) + " != '')",
	audit.CondIDPImpersonated:          "(" + attr(audit.KeyAction) + " = " + lit(audit.ActionIDPAccountImpersonated) + ")",
	audit.CondIDPImpersonatorActions:   "(" + attr(audit.KeyAction) + " IN " + inList(audit.ImpersonatorActions()) + ")",
	audit.CondIDPImpersonatorNamed:     "(" + attr(audit.KeyIdentityProviderImpersonatorName) + " != '' OR " + attr(audit.KeyIdentityProviderImpersonatorRealm) + " != '')",
	audit.CondRequestRecordFailed:      "(" + attr(audit.KeyOutcome) + " = " + lit(audit.OutcomeFailure) + " AND " + attr(audit.KeyRecordPhase) + " = " + lit(audit.RecordPhaseRequest) + ")",
	audit.CondFailedOrUnknown:          "(" + attr(audit.KeyOutcome) + " IN (" + lit(audit.OutcomeFailure) + ", " + lit(audit.OutcomeUnknown) + "))",
	audit.CondNotSucceeded:             "(" + attr(audit.KeyOutcome) + " != '' AND " + attr(audit.KeyOutcome) + " != " + lit(audit.OutcomeSuccess) + ")",
	audit.CondIDPActorRequired:         "(" + attr(audit.KeyAction) + " IN " + inList(audit.IdentityProviderActions()) + " AND " + attr(audit.KeyAction) + " != " + lit(audit.ActionIDPResetRequested) + " AND (" + attr(audit.KeyOutcome) + " = " + lit(audit.OutcomeSuccess) + " OR " + attr(audit.KeyAction) + " = " + lit(audit.ActionIDPAccountImpersonated) + "))",
	audit.CondIDPActorKnown:            "(" + attr(audit.KeyUserID) + " != '')",
	audit.CondIDPActorUnclassified:     "(" + attr(audit.KeyUserID) + " != '' AND " + attr(audit.KeyActorClass) + " = '' AND " + attr(audit.KeyAction) + " != " + lit(audit.ActionIDPAccountImpersonated) + ")",
	audit.CondGrantExchangeApprover: "(" + attr(audit.KeyAction) + " = " + lit(audit.ActionGrantExchange) + " AND (" + attr(audit.KeyOutcome) + " = " + lit(audit.OutcomeSuccess) +
		" OR " + attr(audit.KeyDenialReason) + " = " + lit(audit.DenialReasonGrantNotApproved) + "))",
}

// resourceIsAccountSQL is a resource that is an account (v0.39.0): by its type, or, where the type is the realm, by
// its path. A path above the length of its format is that key's own finding and is not measured here.
var resourceIsAccountSQL = "(" + attr(audit.KeyIdentityProviderResourceType) + " = " + lit(audit.IdentityProviderResourceTypeUser) + " OR (" + attr(audit.KeyIdentityProviderResourceType) + " = " + lit(audit.IdentityProviderResourceTypeRealm) +
	" AND match(" + attr(audit.KeyIdentityProviderResourcePath) + ", " + reLit(audit.IdentityProviderUserPathPattern) + ")))"

// accountIsActorSQL is an idp.account.impersonated whose actor is the account itself (v0.39.0): the same id, or,
// with no id and no realm of the actor's other than the event's, the same name.
var accountIsActorSQL = "(" + attr(audit.KeyAction) + " = " + lit(audit.ActionIDPAccountImpersonated) + " AND ((" + attr(audit.KeyUserID) + " != '' AND " + attr(audit.KeyUserID) + " = " + attr(audit.KeyAffectedUserUID) + ") OR (" +
	attr(audit.KeyUserID) + " = '' AND (" + attr(audit.KeyIdentityProviderActorRealm) + " = '' OR " + attr(audit.KeyIdentityProviderActorRealm) + " = " + attr(audit.KeyIdentityProviderRealm) + ") AND " + attr(audit.KeyUserName) + " != '' AND " + attr(audit.KeyUserName) + " = " + attr(audit.KeyAffectedUser) + ")))"

// The pam conditions' pieces.
var (
	pamSubresourceSQL            = attr(audit.KeyObjectSubresource) + " IN ('exec', 'attach', 'portforward')"
	pamNotRefusedBeforeStreamSQL = "(" + attr(audit.KeyDenialReason) + " NOT IN " + inList(audit.RefusalsBeforeAStream()) + ")"
	pamAnsweredSQL               = "(" + attr(audit.KeyOutcome) + " IN (" + lit(audit.OutcomeSuccess) + ", " + lit(audit.OutcomeFailure) + "))"
	pamRecordedStreamSQL         = "(" + attr(audit.KeyRecordPhase) + " = " + lit(audit.RecordPhaseClose) + " AND " + pamSubresourceSQL + " AND " + pamAnsweredSQL + ")"
	pamReplayAnsweredSQL         = "(" + attr(audit.KeyAction) + " = " + lit(audit.ActionPAMReplay) + " AND " + pamAnsweredSQL + ")"
	pamServedReplaySQL           = "(" + attr(audit.KeyAction) + " = " + lit(audit.ActionPAMReplay) + " AND " + attr(audit.KeyOutcome) + " = " + lit(audit.OutcomeSuccess) + ")"
	pamCaptureStoredSQL          = attr(audit.KeyContentCapture) + " IN (" + lit(audit.ContentCaptureComplete) + ", " + lit(audit.ContentCaptureTerminatedAtCap) + ", " + lit(audit.ContentCapturePartial) + ", " + lit(audit.ContentCaptureStreamCut) + ")"
)

var k8sTargetSQL = "(" + attr(audit.KeyNamespace) + " != '' OR arrayExists(k -> startsWith(k, 'krateo.audit.object_ref.'), mapKeys(LogAttributes)))"

// clientProvenanceSQL is condition client_provenance: any client key other
// than source and rejected, each named, as the schema lists them.
func clientProvenanceSQL() string {
	var ors []string
	for _, k := range audit.Keys() {
		if strings.HasPrefix(k.Name, "krateo.audit.client.") && k.Name != audit.KeyClientSource && k.Name != audit.KeyClientRejected {
			ors = append(ors, attr(k.Name)+" != ''")
		}
	}
	return "(" + strings.Join(ors, " OR ") + ")"
}

// credentialTargetSQL is the record's object_ref naming a credential target.
func credentialTargetSQL() string {
	var ors []string
	for _, c := range audit.CredentialTargets() {
		p := attr(audit.KeyObjectAPIGroup) + " = " + lit(c.Group) + " AND " + attr(audit.KeyObjectResource) + " = " + lit(c.Resource)
		if c.Subresource != "" {
			p += " AND " + attr(audit.KeyObjectSubresource) + " = " + lit(c.Subresource)
		}
		ors = append(ors, "("+p+")")
	}
	return "(" + strings.Join(ors, " OR ") + ")"
}

// repeatedSQL is condition repeated: any of the three keys of a summary of
// repeated attempts.
const repeatedSQL = "arrayExists(k -> startsWith(k, 'krateo.audit.repeated.'), mapKeys(LogAttributes))"

// boundReasonOffActionSQL is condition bound_reason_off_action: a bound reason
// (audit.BoundReasons) on an action that may not carry it (audit.ReasonActions),
// each reason with its own list.
func boundReasonOffActionSQL() string {
	var ors []string
	for _, r := range audit.BoundReasons() {
		ors = append(ors, "("+attr(audit.KeyDenialReason)+" = "+lit(r)+" AND "+attr(audit.KeyAction)+" NOT IN "+inList(audit.ReasonActions(r))+")")
	}
	// v0.32.0: the check's reason is refused on the lookup
	ors = append(ors, "("+attr(audit.KeyDenialReason)+" = "+lit(audit.DenialReasonUsernameCheckNotAllowed)+" AND "+attr(audit.KeyAction)+" = "+lit(audit.ActionAuthnUsernameLookup)+")")
	// v0.38.0: a move says that it was a dry run with krateo.audit.dry_run
	ors = append(ors, "("+attr(audit.KeyDenialReason)+" = "+lit(audit.DenialReasonDryRunNotExecuted)+" AND "+attr(audit.KeyAction)+" = "+lit(audit.ActionAuthnUsernameMove)+")")
	return "(" + strings.Join(ors, " OR ") + ")"
}

// callerOptionalSQL is condition caller_optional: a refused exchange whose
// subject token was not accepted.
var callerOptionalSQL = "(" + attr(audit.KeyDenialReason) + " IN " + inList(audit.CallerOptionalReasons()) + " AND " + attr(audit.KeyAction) + " IN " + inList(audit.CallerOptionalActions()) + ")"

// nameReasons are the request writer's denial reasons that start with name_:
// the ones condition reserved_for_required reads as "the name is the point"
// (Holds tests the prefix, and any other value of the key is bad-enum anyway).
func nameReasons() []string {
	spec, _ := audit.LookupKey(audit.KeyDenialReason)
	var out []string
	for _, v := range spec.Writers[audit.WriterRequest].Values {
		if strings.HasPrefix(v, "name_") {
			out = append(out, v)
		}
	}
	return out
}

// removalActionsSQL are the actions that remove the credentials of a sign-in and count them.
var removalActionsSQL = []string{audit.ActionAuthnSessionEnd, audit.ActionAuthnLogout}

// countedActionsSQL are the actions that say how many credentials they removed: those, and the move and the retirement of a username (v0.38.0).
var countedActionsSQL = append(slices.Clone(removalActionsSQL), audit.ActionAuthnUsernameMove, audit.ActionAuthnUsernameRetire)

func attr(k string) string { return "LogAttributes[" + lit(k) + "]" }

func lit(s string) string { return "'" + strings.ReplaceAll(s, "'", `\'`) + "'" }

func lits(ss []string) string {
	q := make([]string, len(ss))
	for i, s := range ss {
		q[i] = lit(s)
	}
	return "[" + strings.Join(q, ", ") + "]"
}

var nonAlnum = regexp.MustCompile(`[^a-z0-9]+`)

func alias(prefix, key string) string { return prefix + "_" + nonAlnum.ReplaceAllString(key, "_") }

func marked(marker string) string {
	return "has(splitByChar(',', " + attr(audit.KeyIncomplete) + "), " + lit(marker) + ")"
}

// conformanceSQL is every query, in order: required keys per writer, rules
// per writer, leak detector.
func conformanceSQL() string {
	var b strings.Builder
	fmt.Fprintf(&b, "-- Live conformance of %s against audit schema %s, generated by\n", table, audit.SchemaVersion)
	b.WriteString("-- `auditschema sql` from schema/v1.yaml. Run each with --param_start and\n")
	b.WriteString("-- --param_end. Read-only.\n")
	b.WriteString("--\n-- Denominator: rows > 0 for every population expected in the window. Zero\n")
	b.WriteString("-- rows is not conformance.\n\n")
	for _, w := range audit.Writers() {
		if scopes := scopesOf(w, false); len(scopes) > 0 {
			b.WriteString(requiredSQL(w))
			b.WriteString(rulesSQL(w))
		}
	}
	b.WriteString(leakSQL())
	return b.String()
}

// scopesOf returns writer w's scope names, with its legacy controls when
// legacy is true.
func scopesOf(w audit.Writer, legacy bool) []string {
	var out []string
	for _, p := range audit.Populations() {
		if p.Writer == w {
			out = append(out, p.Scope)
		}
	}
	if legacy {
		for _, p := range audit.LegacyControls() {
			if p.Writer == w {
				out = append(out, p.Scope)
			}
		}
	}
	return out
}

// requiredSQL counts, per population x schema x class x key, the rows that
// lack each key writer w must always write.
func requiredSQL(w audit.Writer) string {
	var keys, markers []string
	for _, k := range audit.Keys() {
		r := k.Writers[w]
		if r.Level == audit.LevelRequired || r.Level == audit.LevelConditional && r.Check == "" && r.Markable {
			keys = append(keys, k.Name)
			m := ""
			if r.Markable {
				m = k.Marker
			}
			markers = append(markers, m)
		}
	}
	keys, markers = append(keys, impossibleKey), append(markers, "")

	var b strings.Builder
	fmt.Fprintf(&b, "-- Required keys, writer %s.\n", w)
	b.WriteString("-- Pass, in every group with schema = '1': missing_unmarked = 0 for every real\n")
	b.WriteString("-- key (missing counts the rows marked incomplete for it too).\n")
	fmt.Fprintf(&b, "-- Impossible-key control: %s has missing = rows in every group.\n", impossibleKey)
	if legacy := scopesOf(w, true)[len(scopesOf(w, false)):]; len(legacy) > 0 {
		fmt.Fprintf(&b, "-- Positive control: the legacy scope(s) %s (schema = '') have\n", strings.Join(legacy, ", "))
		fmt.Fprintf(&b, "-- %s missing = rows. It lapses when those rows expire.\n", audit.KeyEventName)
	}
	fmt.Fprintf(&b, "WITH %s AS required_keys,\n     %s AS required_markers\n", lits(keys), lits(markers))
	b.WriteString("SELECT ScopeName, ServiceName,\n")
	fmt.Fprintf(&b, "       %s AS schema,\n", attr(audit.KeySchemaVersion))
	fmt.Fprintf(&b, "       %s AS actor_class,\n", attr(audit.KeyActorClass))
	b.WriteString("       key,\n       count() AS rows,\n")
	b.WriteString("       countIf(LogAttributes[key] = '') AS missing,\n")
	fmt.Fprintf(&b, "       countIf(LogAttributes[key] = '' AND (marker = '' OR NOT has(splitByChar(',', %s), marker))) AS missing_unmarked\n", attr(audit.KeyIncomplete))
	fmt.Fprintf(&b, "FROM %s\n", table)
	b.WriteString("ARRAY JOIN required_keys AS key, required_markers AS marker\n")
	fmt.Fprintf(&b, "WHERE %s\n  AND ScopeName IN %s\n", window, inList(scopesOf(w, true)))
	b.WriteString("GROUP BY ScopeName, ServiceName, schema, actor_class, key\n")
	b.WriteString("ORDER BY ScopeName, ServiceName, schema, actor_class, key;\n\n")
	return b.String()
}

// rulesSQL counts, per population, the schema-1 rows of writer w that break
// a conditional key, an enum, the closed set, the target rule or a W1 pair.
func rulesSQL(w audit.Writer) string {
	var cols []string
	add := func(name, pred string) { cols = append(cols, fmt.Sprintf("  countIf(%s) AS %s", pred, name)) }

	target := audit.Target()
	keys := target.KeysFor(w)
	var none, pairs []string
	for i, k := range keys {
		none = append(none, attr(k)+" = ''")
		for _, k2 := range keys[i+1:] {
			pairs = append(pairs, "("+attr(k)+" != '' AND "+attr(k2)+" != '')")
		}
	}
	noTarget := strings.Join(none, " AND ") + " AND NOT " + marked(target.Marker)
	if w == audit.WriterRequest {
		// A summary of repeated attempts names no target (v0.26.0).
		noTarget += " AND NOT " + repeatedSQL
	}
	notGap := " AND " + attr(audit.KeyAction) + " != " + lit(audit.ActionAuditGap) // the record of a gap names no target (v0.34.0)
	if target.Writers[w] != audit.TargetNone {
		// A writer whose records name no target (v0.27.0) has no target rule.
		add("no_target", noTarget+notGap)
		add("target_marked_incomplete", strings.Join(none, " AND ")+" AND "+marked(target.Marker)+notGap)
	}
	if target.Writers[w] == audit.TargetExactlyOne {
		add("two_targets", strings.Join(pairs, " OR "))
	}

	var allKeys, notForWriter []string
	for _, k := range audit.Keys() {
		allKeys = append(allKeys, k.Name)
		r := k.Writers[w]
		if r.Level <= audit.LevelNotEstablished {
			notForWriter = append(notForWriter, k.Name)
			continue
		}
		if r.Level == audit.LevelConditional && r.Check != "" {
			pred := conditionSQL[r.Check] + " AND " + attr(k.Name) + " = ''"
			// Check does not report a key missing where this writer forbids it.
			if r.OnlyWhen != "" {
				pred += " AND " + conditionSQL[r.OnlyWhen]
			}
			if r.NotWhen != "" {
				pred += " AND NOT " + conditionSQL[r.NotWhen]
			}
			if r.Markable {
				m := marked(k.Marker)
				if r.MarkableWhen != "" {
					// The marker excuses the key only where this writer may name it (v0.37.0).
					m = "(" + m + " AND " + conditionSQL[r.MarkableWhen] + ")"
				}
				pred += " AND NOT " + m
			}
			add(alias("unmet", k.Name), pred)
		}
		// Outside the key's only_when, the writer's own only_when, or inside the not_when.
		var outside []string
		if k.OnlyWhen != "" {
			outside = append(outside, "NOT "+conditionSQL[k.OnlyWhen])
		}
		if r.OnlyWhen != "" {
			outside = append(outside, "NOT "+conditionSQL[r.OnlyWhen])
		}
		if r.NotWhen != "" {
			outside = append(outside, conditionSQL[r.NotWhen])
		}
		if k.NotWhen != "" {
			outside = append(outside, conditionSQL[k.NotWhen])
		}
		switch len(outside) {
		case 0:
		case 1: // as before v0.19.0: a lone arm is not wrapped
			add(alias("unexpected", k.Name), attr(k.Name)+" != '' AND "+outside[0])
		default:
			add(alias("unexpected", k.Name), attr(k.Name)+" != '' AND ("+strings.Join(outside, " OR ")+")")
		}
		if k.CredentialFree {
			add(alias("not_for_target", k.Name), attr(k.Name)+" != '' AND "+credentialTargetSQL())
		}
		// The key's enum, or this writer's own closed set: one of them, never
		// both (schemagen refuses a key with both).
		if vs := append(slices.Clone(k.Values), r.Values...); len(vs) > 0 {
			add(alias("bad", k.Name), attr(k.Name)+" NOT IN ("+strings.Join(append([]string{"''"}, quoted(vs)...), ", ")+")")
		}
		// A per-action closed set (krateo.audit.check_result): a value
		// outside the set of the row's action, and the key on an action that
		// declares none (krateo.action absent included). Never both on one
		// row, as Check reports one of them.
		if len(r.ActionValues) > 0 {
			actions := slices.Sorted(maps.Keys(r.ActionValues))
			var outside []string
			for _, a := range actions {
				outside = append(outside, "("+attr(audit.KeyAction)+" = "+lit(a)+" AND "+attr(k.Name)+" NOT IN "+inList(r.ActionValues[a])+")")
			}
			add(alias("bad", k.Name), attr(k.Name)+" != '' AND ("+strings.Join(outside, " OR ")+")")
			add(alias("not_for_action", k.Name), attr(k.Name)+" != '' AND "+attr(audit.KeyAction)+" NOT IN "+inList(actions))
		}
	}
	add("not_in_schema", "arrayExists(k -> NOT has("+lits(allKeys)+", k), mapKeys(LogAttributes))")
	if w == audit.WriterController {
		// The origin of membership.request and membership.withdraw is never excused by a mark.
		add("membership_object_origin_marked", attr(audit.KeyAction)+" IN "+inList(audit.MembershipObjectActions())+" AND "+marked("membership_origin"))
		// The name and the mark that says it is not known, together on a step a person did or on a revoke (v0.35.0).
		add("acted_by_name_and_mark", attr(audit.KeyAction)+" IN "+inList([]string{audit.ActionGrantRequest, audit.ActionGrantApprove, audit.ActionGrantDeny, audit.ActionGrantRevoke})+
			" AND "+attr(audit.KeyActedByName)+" != '' AND "+marked(audit.MarkerActedByName))
	}
	add("not_on_early_refusal", notOnEarlyRefusalSQL())
	add("value_too_long", valueTooLongSQL())
	if len(notForWriter) > 0 {
		add("not_for_writer", "arrayExists(k -> has("+lits(notForWriter)+", k), mapKeys(LogAttributes))")
	}

	var disagree, orphan []string
	for _, k := range audit.Keys() {
		if k.ReplacedBy == "" {
			continue
		}
		disagree = append(disagree, "("+attr(k.Name)+" != '' AND "+attr(k.Name)+" != "+attr(k.ReplacedBy)+")")
		orphan = append(orphan, "("+attr(k.Name)+" != '' AND "+attr(k.ReplacedBy)+" = '')")
	}
	add("w1_legacy_disagrees", strings.Join(disagree, " OR "))
	add("w1_legacy_without_replacement", strings.Join(orphan, " OR "))
	isActor := attr(audit.KeyAffectedUser) + " != '' AND " + attr(audit.KeyAffectedUser) + " = " + attr(audit.KeyUserName) + " AND " + attr(audit.KeyAction) + " NOT IN " + inList([]string{audit.ActionMembershipJoin, audit.ActionMembershipLeave})
	if w == audit.WriterAction {
		isActor += " AND NOT " + ownAccessRefusedSQL
	}
	if w == audit.WriterRequest {
		isActor += " AND NOT " + ownMoveRefusedSQL
	}
	if w == audit.WriterIdentityProvider {
		// An account action is about an account, also the actor's own, and an administrator may act on their own.
		isActor += " AND NOT " + conditionSQL[audit.CondIDPAccountOrAdmin]
		// Of the groups of a created account these are Check's alone: their order, a count that is not their number, and
		// their size on a row without the signal of v0.33.0 (the column value_too_long asks for it).
	}
	add("affected_user_is_actor", isActor)

	var b strings.Builder
	fmt.Fprintf(&b, "-- Conditional keys, enums, closed set, target rule and W1 pairs, writer %s.\n", w)
	b.WriteString("-- Pass: every column after rows is 0 (target_marked_incomplete counts honest\n")
	b.WriteString("-- gaps, reported apart).\n")
	b.WriteString("SELECT ScopeName, ServiceName, count() AS rows,\n")
	b.WriteString(strings.Join(cols, ",\n"))
	fmt.Fprintf(&b, "\nFROM %s\n", table)
	fmt.Fprintf(&b, "WHERE %s\n", window)
	fmt.Fprintf(&b, "  AND %s = %s AND %s = %s\n", attr(audit.KeyEventName), lit(audit.EventName), attr(audit.KeySchemaVersion), lit(audit.SchemaVersion))
	fmt.Fprintf(&b, "  AND ScopeName IN %s\n", inList(scopesOf(w, false)))
	b.WriteString("GROUP BY ScopeName, ServiceName\nORDER BY ScopeName, ServiceName;\n\n")
	return b.String()
}

// notOnEarlyRefusalSQL is a row of a refusal made before the person was looked up (v0.37.0) with a key that is not
// one of audit.EarlyRefusalKeys, or a value of another form. The entries of the source addresses are Check's alone.
func notOnEarlyRefusalSQL() string {
	other := []string{"arrayExists(k -> NOT has(" + lits(audit.EarlyRefusalKeys()) + ", k), mapKeys(LogAttributes))"}
	form := func(pattern string, keys ...string) {
		for _, k := range keys {
			other = append(other, "("+attr(k)+" != '' AND NOT match("+attr(k)+", "+reLit("^"+pattern+"$")+"))")
		}
	}
	form(audit.UUIDPattern, audit.KeyAffectedUserUID, audit.KeyObjectUID, audit.KeyLegacyObjectUID, audit.KeyObjectName, audit.KeyLegacyResourceName)
	form(audit.EarlyRefusalGroupPattern, audit.KeyObjectAPIGroup, audit.KeyLegacyResourceGroup)
	form(audit.EarlyRefusalVersionPattern, audit.KeyObjectAPIVersion, audit.KeyLegacyResourceVersion)
	form(audit.EarlyRefusalResourcePattern, audit.KeyObjectResource, audit.KeyLegacyResourceResource)
	for _, k := range []string{audit.KeyObjectName, audit.KeyLegacyResourceName} {
		other = append(other, "("+userReadSQL+" AND "+attr(k)+" != '')")
	}
	return personFromRequestSQL + " AND (" + strings.Join(other, " OR ") + ")"
}

// valueTooLongSQL is the size rule (v0.33.0), for a record that shows v0.33.0 (v33_signal): a
// string longer than audit.MaxValueBytes bytes, or a list (stored as JSON text) with an entry above
// audit.MaxAccessEntryBytes, more entries than audit.ListLimit says or more bytes in all. length() counts bytes.
func valueTooLongSQL() string {
	var lists []string
	for _, k := range audit.Keys() {
		if k.Type == audit.TypeStringSlice {
			lists = append(lists, k.Name)
		}
	}
	arr := func(k string) string { return "JSONExtract(" + attr(k) + ", 'Array(String)')" }
	var parts []string
	// a key whose limit is above audit.MaxValueBytes (the claims) has its own comparison
	var wide []string
	for _, k := range audit.Keys() {
		if k.Type == audit.TypeString && audit.StringLimit(k.Name) > audit.MaxValueBytes {
			wide = append(wide, k.Name)
		}
	}
	parts = append(parts, fmt.Sprintf("arrayExists((k, v) -> NOT has(%s, k) AND length(v) > %d, mapKeys(LogAttributes), mapValues(LogAttributes))", lits(append(slices.Clone(lists), wide...)), audit.MaxValueBytes))
	for _, k := range wide {
		parts = append(parts, fmt.Sprintf("length(%s) > %d", attr(k), audit.StringLimit(k)))
	}
	for _, k := range lists {
		n, b := audit.ListLimit(k)
		parts = append(parts, fmt.Sprintf("arrayExists(e -> length(e) > %d, %s)", audit.MaxAccessEntryBytes, arr(k)),
			fmt.Sprintf("length(%s) > %d", arr(k), n),
			fmt.Sprintf("arraySum(arrayMap(e -> length(e) + 6, %s)) > %d", arr(k), b))
	}
	return v33SignalSQL + " AND (" + strings.Join(parts, " OR ") + ")"
}

// leakSQL is the detector for an identity key outside the audit table, with
// its positive control (the audit table itself) and its impossible-key
// control.
func leakSQL() string {
	var identity []string
	for _, k := range audit.Keys() {
		if k.Identity {
			identity = append(identity, k.Name)
		}
	}
	q := func(keys []string) string {
		k := lits(keys)
		return "SELECT 'otel_traces' AS tbl, count() AS rows FROM default.otel_traces\n" +
			" WHERE Timestamp > now() - INTERVAL 7 DAY AND hasAny(mapKeys(SpanAttributes), " + k + ")\n" +
			"UNION ALL\n" +
			"SELECT 'otel_logs', count() FROM default.otel_logs\n" +
			" WHERE Timestamp > now() - INTERVAL 7 DAY AND hasAny(mapKeys(LogAttributes), " + k + ")\n" +
			"UNION ALL\n" +
			"SELECT 'krateo_audit (positive control)', count() FROM " + table + "\n" +
			" WHERE Timestamp > now() - INTERVAL 30 DAY AND hasAny(mapKeys(LogAttributes), " + k + ");\n"
	}
	var b strings.Builder
	b.WriteString("-- Leak detector: no identity-bearing audit key on a span or an ordinary log.\n")
	b.WriteString("-- Pass: otel_traces = 0, otel_logs = 0, krateo_audit > 0.\n")
	b.WriteString(q(identity))
	fmt.Fprintf(&b, "\n-- Its control, with only %s: all three are 0.\n", impossibleKey)
	b.WriteString(q([]string{impossibleKey}))
	return b.String()
}

func quoted(ss []string) []string {
	out := make([]string, len(ss))
	for i, s := range ss {
		out[i] = lit(s)
	}
	return out
}

func inList(ss []string) string { return "(" + strings.Join(quoted(ss), ", ") + ")" }

// reLit is a SQL string literal of a regular expression or a replacement
// template: backslashes doubled, as ClickHouse reads them.
func reLit(s string) string {
	return "'" + strings.ReplaceAll(strings.ReplaceAll(s, `\`, `\\`), "'", `\'`) + "'"
}

// pamPathContradictsSQL is condition pam_path_contradicts_record: the same
// derivation of an object from url.path as audit's Go one (parseKubePath, from
// the same regular expressions), bound once to names with arrayMap over a
// one-element array: n is the normalised path, r what follows the API prefix,
// q what follows the deprecated verb, t the derived namespace, resource, name
// and subresource joined by slashes.
func pamPathContradictsSQL() string {
	x := audit.KubePathExpressions()
	path := attr(audit.KeyURLPath)
	sub, res, name, ns, verb, action := attr(audit.KeyObjectSubresource), attr(audit.KeyObjectResource), attr(audit.KeyObjectName), attr(audit.KeyNamespace), attr(audit.KeyVerb), attr(audit.KeyAction)

	// A canonical path has no empty segment to collapse (notCanonicalSQL).
	notCanonical := notCanonicalSQL()
	normal := "concat('/', replaceRegexpAll(decodeURLComponent(" + path + "), '^/|/$', ''))"
	var tuple strings.Builder
	tuple.WriteString("multiIf(")
	for _, c := range x.Cases {
		fmt.Fprintf(&tuple, "match(q, %s), replaceRegexpOne(q, %s, %s), ", reLit(c.Re), reLit(c.Re), reLit(c.Template))
	}
	tuple.WriteString("'///')")
	// With the deprecated proxy verb the last field is a tail, not a subresource.
	// The one equivalence (pam.go pathContradicts): a denied record naming the
	// subresource proxy on the deprecated proxy form.
	proxySub := "if(" + attr(audit.KeyOutcome) + " = " + lit(audit.OutcomeDenied) + " AND " + sub + " = 'proxy', 'proxy', '')"
	derived := "if(match(r, " + reLit(x.Proxy) + "), concat(replaceRegexpOne(" + tuple.String() + ", '[^/]*$', ''), " + proxySub + "), " + tuple.String() + ")"

	dns, dres, dname, dsub := "extract(t, '^([^/]*)/')", "extract(t, '^[^/]*/([^/]*)/')", "extract(t, '^[^/]*/[^/]*/([^/]*)/')", "extract(t, '^[^/]*/[^/]*/[^/]*/([^/]*)$')"
	record := "concat(" + ns + ", '/', " + res + ", '/', " + name + ", '/', " + sub + ")"
	stream := "(" + dsub + " IN " + inList(audit.StreamSubresources()) + " AND NOT (" + verb + " != 'watch' AND ((" +
		action + " = " + lit(audit.ActionPAMStream) + " AND (" + sub + " = " + dsub + " OR " + sub + " = '')) OR (" +
		action + " = " + lit(audit.ActionPAMRequest) + " AND " + dsub + " = 'log' AND " + sub + " = 'log'))))"
	named := "(" + ns + " != '' OR " + res + " != '' OR " + name + " != '' OR " + sub + " != '')"
	namespaceObject := "(" + dres + " = 'namespaces' AND extract(t, '^[^/]*/(.*)$') = extract(" + record + ", '^[^/]*/(.*)$'))"
	selector := "(NOT match(r, " + reLit(x.Verb) + ") AND " + name + " != '' AND " + dname + " = '' AND " + dsub + " = '' AND " + sub + " = '' AND " +
		res + " = " + dres + " AND " + ns + " = " + dns + " AND " + verb + " IN ('list', 'watch'))"
	body := "(" + stream + " OR (" + named + " AND t != " + record + " AND NOT " + namespaceObject + " AND NOT " + selector + "))"
	bind := func(v, expr, inner string) string { return "arrayMap(" + v + " -> " + inner + ", [" + expr + "])[1]" }
	claim := "(r != '' AND NOT match(r, " + reLit(x.VerbOnly) + ") AND " + bind("q", "replaceRegexpOne(r, "+reLit(x.Verb)+", '')", bind("t", derived, body)) + ")"
	// A replay's path carries its own session id and no other UUID.
	sid := "lower(" + attr(audit.KeyPAMSessionID) + ")"
	replay := "(" + action + " = " + lit(audit.ActionPAMReplay) + " AND match(" + sid + ", " + reLit("^"+audit.UUIDPattern+"$") + ") AND match(replaceAll(lower(" + path + "), " + sid + ", '/'), " + reLit(audit.UUIDPattern) + "))"
	// A path that is not canonical is not read: it contradicts an answered record.
	// A listing names no session: a path with a UUID names one.
	list := "(" + action + " = " + lit(audit.ActionPAMReplayList) + " AND match(lower(" + path + "), " + reLit(audit.UUIDPattern) + "))"
	return "(" + path + " != '' AND (" + replay + " OR " + list + " OR (" + notCanonical + " AND " + pamAnsweredSQL + ") OR (NOT " + notCanonical + " AND " + bind("n", normal, bind("r", "extract(n, "+reLit(x.Rest)+")", claim)) + ")))"
}

// notCanonicalSQL is true when url.path is not canonical: any of
// audit.NonCanonicalPathExpressions matches, the one definition. An absent
// path (the empty string) is canonical.
func notCanonicalSQL() string {
	var ors []string
	for _, e := range audit.NonCanonicalPathExpressions() {
		ors = append(ors, "match("+attr(audit.KeyURLPath)+", "+reLit(e)+")")
	}
	return "(" + strings.Join(ors, " OR ") + ")"
}

// pamVerbContradictsSQL is condition pam_verb_contradicts_method: the verbs
// the table of audit.VerbsOfMethod lists for the method.
func pamVerbContradictsSQL() string {
	table := audit.VerbsOfMethod()
	var arms []string
	for _, m := range slices.Sorted(maps.Keys(table)) {
		arms = append(arms, "("+attr(audit.KeyHTTPMethod)+" = "+lit(m)+" AND "+attr(audit.KeyVerb)+" NOT IN "+inList(table[m])+")")
	}
	known, _ := audit.LookupKey(audit.KeyVerb)
	arms = append(arms,
		"("+attr(audit.KeyAction)+" = "+lit(audit.ActionPAMRequest)+" AND "+attr(audit.KeyVerb)+" = "+lit(audit.PAMRequestRefusedVerb)+")",
		"("+attr(audit.KeyAction)+" = "+lit(audit.ActionPAMReplay)+" AND "+attr(audit.KeyVerb)+" != "+lit(audit.PAMReplayVerb)+")",
		"("+attr(audit.KeyAction)+" = "+lit(audit.ActionPAMReplayList)+" AND "+attr(audit.KeyVerb)+" != "+lit(audit.PAMReplayListVerb)+")")
	return "(" + attr(audit.KeyVerb) + " IN " + inList(known.Values) + " AND (" + strings.Join(arms, " OR ") + "))"
}

// pamNullDigestSQL is condition pam_null_digest.
func pamNullDigestSQL() string {
	var counts []string
	for _, k := range []string{audit.KeyContentBytesStdin, audit.KeyContentBytesStdout, audit.KeyContentBytesStderr, audit.KeyContentBytesForward} {
		counts = append(counts, "match("+attr(k)+", '^[1-9][0-9]*$')")
	}
	return "(" + attr(audit.KeyContentSHA256) + " IN " + inList(audit.NullSHA256()) + " AND (" + strings.Join(counts, " OR ") + "))"
}

// signalSQL is a signal condition: one of the keys is stored, or one of the markers is named.
func signalSQL(keys, markers []string) string {
	var parts []string
	for _, k := range keys {
		parts = append(parts, attr(k)+" != ''")
	}
	for _, m := range markers {
		parts = append(parts, marked(m))
	}
	return "(" + strings.Join(parts, " OR ") + ")"
}

// v0.33.0: pieces of the conditions of role bindings and roles. Lists are
// stored as their JSON text and ints as text.
var (
	accessBindingWriteSQL = "(" + attr(audit.KeyAction) + " != " + lit(audit.ActionCampaignDecide) + " AND " + attr(audit.KeyObjectAPIGroup) + " = 'rbac.authorization.k8s.io' AND " +
		attr(audit.KeyObjectResource) + " IN ('rolebindings', 'clusterrolebindings') AND " + attr(audit.KeyVerb) + " IN ('create', 'update', 'patch', 'delete', 'deletecollection'))"
	accessRoleWriteSQL = "(" + attr(audit.KeyObjectAPIGroup) + " = 'rbac.authorization.k8s.io' AND " +
		attr(audit.KeyObjectResource) + " IN ('roles', 'clusterroles') AND " + attr(audit.KeyVerb) + " IN ('create', 'update', 'patch', 'delete', 'deletecollection'))"
	accountWriteSQL    = "(" + attr(audit.KeyObjectAPIGroup) + " = 'basic.authn.krateo.io' AND " + attr(audit.KeyObjectResource) + " = 'users' AND " + attr(audit.KeyVerb) + " IN ('create', 'update', 'patch', 'delete', 'deletecollection'))"
	invitationWriteSQL = "(" + attr(audit.KeyObjectAPIGroup) + " = 'identity.krateo.io' AND " + attr(audit.KeyObjectResource) + " = 'accountinvitations' AND " + attr(audit.KeyVerb) + " = 'create')"
	v33SignalSQL       = "(" + attr(audit.KeyAccessRecipients) + " != '' OR " + attr(audit.KeyAccessRecipientsCount) + " != '' OR " + attr(audit.KeyAccessRecipientsBefore) + " != '' OR " +
		attr(audit.KeyAccessRecipientsBeforeCount) + " != '' OR " + attr(audit.KeyAccessBasis) + " != '' OR " + attr(audit.KeyAccessRulesAdded) + " != '' OR " + attr(audit.KeyAccessRulesRemoved) + " != '' OR " +
		attr(audit.KeyAccessRulesAddedCount) + " != '' OR " + attr(audit.KeyAccessRulesRemovedCount) + " != '' OR " + attr(audit.KeyAccessRuleNamesChanged) + " != '' OR " + attr(audit.KeyApprovalState) + " != '' OR " +
		attr(audit.KeyAuthenticationTime) + " != '' OR " + attr(audit.KeyAuthenticationStepUp) + " != '' OR " + marked("access_role") + " OR " + marked("access_recipients") + " OR " + marked("access_recipients_before") +
		" OR " + marked("access_rules_added") + " OR " + marked("access_rules_removed") + " OR " + marked("access_list_entry") + " OR " + marked("authentication_methods") + " OR " + marked(audit.MarkerValueLength) + " OR " + marked(audit.MarkerSourceIPsCut) + " OR " + marked(audit.MarkerValueLeftOut) + " OR " + marked(audit.MarkerRolesCut) + " OR " + marked(audit.MarkerNameCut) +
		" OR " + attr(audit.KeyClaimedAddresses) + " != '' OR " + marked(audit.MarkerClaimedAddressesCut) + ")"
	v34SignalSQL = signalSQL([]string{audit.KeyAccountGroups, audit.KeyAccountGroupsCount, audit.KeyAccountGroupsBefore, audit.KeyAccountGroupsBeforeCount,
		audit.KeyInvitationGroups, audit.KeyInvitationGroupsCount, audit.KeyMembershipOrigin, audit.KeyMembershipOriginRefAPIGroup, audit.KeyMembershipOriginRefResource,
		audit.KeyMembershipOriginRefUID, audit.KeyMembershipOriginRefNamespace, audit.KeyMembershipOriginRefName, audit.KeyBaselineGroups, audit.KeyHelmHook},
		[]string{"account_groups", "account_groups_before", "invitation_groups", "membership_origin", "acted_by_name", audit.MarkerUserAgentCut})
	v40SignalSQL             = signalSQL([]string{audit.KeyClaimedAddresses}, []string{audit.MarkerClaimedAddressesCut, "account_groups_before"})
	accessCreatedByUpdateSQL = "(" + accessBindingWriteSQL + " AND " + attr(audit.KeyVerb) + " IN ('update', 'patch') AND " + attr(audit.KeyHTTPStatusCode) + " = '201')"
	accessAnyKeySQL          = attr(audit.KeyAccessRoleKind) + " != '' OR " + attr(audit.KeyAccessRoleName) + " != '' OR " + attr(audit.KeyAccessRecipients) + " != '' OR " +
		attr(audit.KeyAccessRecipientsBefore) + " != '' OR " + attr(audit.KeyAccessRulesAdded) + " != '' OR " + attr(audit.KeyAccessRulesRemoved) + " != ''" + " OR " + attr(audit.KeyAccountGroups) + " != '' OR " + attr(audit.KeyAccountGroupsBefore) + " != '' OR " + attr(audit.KeyInvitationGroups) + " != ''"
	// One recipient, and it is `User/<name>` with a name that does not start with system:.
	accessPersonRecipientSQL = "(" + attr(audit.KeyAccessRecipientsCount) + " = '1' AND match(" + attr(audit.KeyAccessRecipients) + ", " + reLit(`^\["User/`) + ") AND NOT match(" +
		attr(audit.KeyAccessRecipients) + ", " + reLit(`^\["User/system:`) + ") AND NOT match(" + attr(audit.KeyAccessRecipients) + ", " + reLit(`","`) + "))"
)
