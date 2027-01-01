package audit

import (
	"reflect"
	"slices"
	"time"
)

// eventFieldKeys says, for each field of Event, which keys it is written as
// (v0.29.0). A field of a nested struct is named Struct.Field. A field that is
// not written as a key of its own stands with no keys and says why. A test fails
// when Event gains a field this table does not know, so the table cannot fall
// behind: audittest.AssertNothingLeftOut reads it.
var eventFieldKeys = map[string][]string{
	"Message":                          nil, // the body of the record, not an attribute
	"UserName":                         {KeyUserName},
	"UserRoles":                        {KeyUserRoles},
	"ActorClass":                       {KeyActorClass},
	"EndUserID":                        nil, // the v0.3 key enduser.id: written by the dual write of a writer that still has it, not by every one
	"OnBehalfOf":                       {KeyOnBehalfOf},
	"Delegation":                       {KeyDelegation},
	"ApproverUserName":                 {KeyApproverUserName},
	"ImpersonatedUser":                 {KeyImpersonatedUser},
	"ImpersonatedRoles":                {KeyImpersonatedRoles},
	"AffectedUser":                     {KeyAffectedUser},
	"AffectedUserUID":                  {KeyAffectedUserUID},
	"AffectedUserClaim":                {KeyAffectedUserClaim},
	"GroupMemberCount":                 {KeyGroupMemberCount},
	"PolicyCode":                       {KeyPolicyCode},
	"ErrorType":                        {KeyErrorType},
	"AuthenticationMethods":            {KeyAuthenticationMethods},
	"Repeated.Count":                   {KeyRepeatedCount},
	"Repeated.First":                   {KeyRepeatedFirstTime},
	"Repeated.Last":                    {KeyRepeatedLastTime},
	"Action":                           {KeyAction},
	"Verb":                             {KeyVerb},
	"HTTPMethod":                       {KeyHTTPMethod},
	"StatusCode":                       {KeyHTTPStatusCode},
	"Outcome":                          {KeyOutcome},
	"DenialReason":                     {KeyDenialReason},
	"CheckResult":                      {KeyCheckResult},
	"AuthorizationKey":                 {KeyAuthorizationKey},
	"MembershipGroup":                  {KeyMembershipGroup},
	"CRMProvider":                      {KeyCRMProvider},
	"IdentityClaim":                    {KeyIdentityClaim},
	"ReservedForClaim":                 {KeyReservedForClaim},
	"AffectedUserNoClaim":              {KeyAffectedUserNoClaim},
	"MovedToClaim":                     {KeyMovedToClaim},
	"MoveReason":                       {KeyMoveReason},
	"AssertedReference":                {KeyAssertedReference},
	"NoChange":                         {KeyNoChange},
	"SessionSigninBlocked":             {KeySessionSigninBlocked},
	"SessionCredentialsRemoved":        {KeySessionCredentialsRemoved},
	"SessionCredentialsRemaining":      {KeySessionCredentialsRemaining},
	"SessionIssuedBefore":              {KeySessionIssuedBefore},
	"CompareDay":                       {KeyCompareDay},
	"SourceIPsOmitted":                 nil, // not a key: the marker source_ips
	"DryRunUnknown":                    nil, // not a key: the marker dry_run
	"Items":                            {KeyItems},
	"ConsentKind":                      {KeyConsentKind},
	"ConsentTextVersion":               {KeyConsentTextVersion},
	"ConsentGivenAt":                   {KeyConsentGivenAt},
	"Decision":                         {KeyDecision},
	"DecisionReason":                   {KeyDecisionReason},
	"DecisionTextGiven":                {KeyDecisionTextGiven},
	"GapCount":                         {KeyGapCount},
	"GapFirst":                         {KeyGapFirst},
	"GapLast":                          {KeyGapLast},
	"GapReason":                        {KeyGapReason},
	"CompareSource":                    {KeyCompareSource},
	"CompareFinal":                     {KeyCompareFinal},
	"CompareNotComparableReason":       {KeyCompareNotComparableReason},
	"CompareAtSource":                  {KeyCompareAtSource},
	"CompareInTrail":                   {KeyCompareInTrail},
	"CompareFetchedAgain":              {KeyCompareFetchedAgain},
	"CompareStillMissing":              {KeyCompareStillMissing},
	"CompareOnlyInTrail":               {KeyCompareOnlyInTrail},
	"CompareRefused":                   {KeyCompareRefused},
	"CompareUnknownType":               {KeyCompareUnknownType},
	"LookupIdentityClaim":              {KeyLookupIdentityClaim},
	"LookupNamesFound":                 {KeyLookupNamesFound},
	"ReviewDecision":                   {KeyReviewDecision},
	"ReviewDecidedBy":                  {KeyReviewDecidedBy},
	"ReviewSubjectKind":                {KeyReviewSubjectKind},
	"ReviewSubjectName":                {KeyReviewSubjectName},
	"ReviewSubjectNamespace":           {KeyReviewSubjectNamespace},
	"AccessRoleKind":                   {KeyAccessRoleKind},
	"MembershipOrigin":                 {KeyMembershipOrigin},
	"OriginRefAPIGroup":                {KeyMembershipOriginRefAPIGroup},
	"OriginRefResource":                {KeyMembershipOriginRefResource},
	"OriginRefUID":                     {KeyMembershipOriginRefUID},
	"OriginRefNamespace":               {KeyMembershipOriginRefNamespace},
	"OriginRefName":                    {KeyMembershipOriginRefName},
	"BaselineGroups":                   {KeyBaselineGroups},
	"HelmHook":                         {KeyHelmHook},
	"AccountGroups":                    {KeyAccountGroups, KeyAccountGroupsCount},
	"AccountGroupsBefore":              {KeyAccountGroupsBefore, KeyAccountGroupsBeforeCount},
	"InvitationGroups":                 {KeyInvitationGroups, KeyInvitationGroupsCount},
	"AuthenticationMethodsUnreadable":  nil, // not a key: the marker authentication_methods
	"AuthenticationTime":               {KeyAuthenticationTime},
	"AuthenticationStepUp":             {KeyAuthenticationStepUp},
	"AccessRecipients":                 {KeyAccessRecipients, KeyAccessRecipientsCount},
	"AccessRecipientsBefore":           {KeyAccessRecipientsBefore, KeyAccessRecipientsBeforeCount},
	"AccessBasis":                      {KeyAccessBasis},
	"AccessRulesAdded":                 {KeyAccessRulesAdded, KeyAccessRulesAddedCount},
	"AccessRulesRemoved":               {KeyAccessRulesRemoved, KeyAccessRulesRemovedCount},
	"AccessRuleNamesChanged":           {KeyAccessRuleNamesChanged},
	"ApprovalState":                    {KeyApprovalState},
	"AccessRoleName":                   {KeyAccessRoleName},
	"ReviewCampaign":                   {KeyReviewCampaign},
	"ReviewDecidedAt":                  {KeyReviewDecidedAt},
	"AssertedCause.Group":              {KeyAssertedCauseAPIGroup},
	"AssertedCause.Version":            {KeyAssertedCauseAPIVersion},
	"AssertedCause.Resource":           {KeyAssertedCauseResource},
	"AssertedCause.Namespace":          {KeyAssertedCauseNamespace},
	"AssertedCause.Name":               {KeyAssertedCauseName},
	"AssertedCause.UID":                {KeyAssertedCauseUID},
	"AssertedCause.Generation":         {KeyAssertedCauseGeneration},
	"TokenAudience":                    {KeyTokenAudience},
	"Preview":                          {KeyPreview},
	"DryRun":                           {KeyDryRun},
	"Namespace":                        {KeyNamespace},
	"Group":                            {KeyObjectAPIGroup},
	"Version":                          {KeyObjectAPIVersion},
	"Resource":                         {KeyObjectResource},
	"Subresource":                      {KeyObjectSubresource},
	"Kind":                             {KeyObjectKind},
	"ObjectName":                       {KeyObjectName},
	"ObjectUID":                        {KeyObjectUID},
	"ObjectGeneration":                 {KeyObjectGeneration},
	"ObjectResourceVersion":            {KeyObjectResourceVersion},
	"ObjectScope":                      {KeyObjectScope},
	"ContentSHA256":                    {KeyObjectContentSHA256},
	"Client.Rejected":                  {KeyClientRejected},
	"Client.Source":                    {KeyClientSource},
	"Client.AgentSessionID":            {KeyClientAgentSessionID},
	"Client.ConfirmationID":            {KeyClientConfirmationID},
	"Client.ConfirmedSet.Count":        {KeyClientConfirmedSetCount},
	"Client.ConfirmedSet.Irreversible": {KeyClientConfirmedSetIrreversible},
	"Client.ConfirmedSet.SHA256":       {KeyClientConfirmedSetSHA256},
	"Client.ConfirmedSet.Op":           {KeyClientConfirmedSetOp},
	"Client.RequestedAt":               {KeyClientRequestedAt},
	"Cause.Group":                      {KeyCauseAPIGroup},
	"Cause.Version":                    {KeyCauseAPIVersion},
	"Cause.Resource":                   {KeyCauseResource},
	"Cause.Namespace":                  {KeyCauseNamespace},
	"Cause.Name":                       {KeyCauseName},
	"Cause.UID":                        {KeyCauseUID},
	"Cause.Generation":                 {KeyCauseGeneration},
	"ServerAddress":                    {KeyServerAddress},
	"RequestURI":                       {KeyRequestURI},
	"SourceIPs":                        {KeySourceIPs},
	"ClaimedAddresses":                 {KeyClaimedAddresses},
	"ClientAddress":                    {KeyClientAddress},
	"UserAgent":                        {KeyUserAgent},
	"ReceivedTime":                     {KeyRequestReceivedTime},
	"RESTActionNamespace":              {KeyRESTActionNamespace},
	"RESTActionName":                   {KeyRESTActionName},
	"RESTActionStage":                  {KeyRESTActionStage},
	"EndpointRefNamespace":             {KeyEndpointRefNamespace},
	"EndpointRefName":                  {KeyEndpointRefName},
	"URLPath":                          {KeyURLPath},
	"RequestID":                        {KeyRequestID},
	"RecordPhase":                      {KeyRecordPhase},
	"Duration":                         {KeyDurationMS},
	"Container":                        {KeyObjectContainer},
	"PAM.SessionID":                    {KeyPAMSessionID},
	"PAM.GrantID":                      {KeyPAMGrantID},
	"Content.ObjectKey":                {KeyContentObjectKey},
	"Content.SHA256":                   {KeyContentSHA256},
	"Content.Capture":                  {KeyContentCapture},
	"Content.CaptureReason":            {KeyContentCaptureReason},
	"Content.Check":                    {KeyContentCheck},
	"Content.Pieces":                   {KeyContentPieces},
	"Content.HeadSHA256":               {KeyContentHeadSHA256},
	"Content.GivenHeadSHA256":          {KeyContentGivenHeadSHA256},
	"Content.Bytes.Stdin":              {KeyContentBytesStdin},
	"Content.Bytes.Stdout":             {KeyContentBytesStdout},
	"Content.Bytes.Stderr":             {KeyContentBytesStderr},
	"Content.Bytes.Forward":            {KeyContentBytesForward},
	"TimeSource":                       {KeyTimeSource},
	"GrantScopeName":                   {KeyGrantScopeName},
	"ActedByName":                      {KeyActedByName},
	"ActedByProgram":                   {KeyActedByProgram},
	"ActedBySource":                    {KeyActedBySource},
	"GrantScope":                       {KeyGrantScope},
	"GrantTargetNamespace":             {KeyGrantTargetNamespace},
	"GrantNotBefore":                   {KeyGrantNotBefore},
	"GrantExpiresAt":                   {KeyGrantExpiresAt},
	"GrantJustificationGiven":          {KeyGrantJustificationGiven},
	"Time":                             nil, // the time of the record (identity provider writer), not an attribute
	"UserID":                           {KeyUserID},
	"SourceEvent.ID":                   {KeySourceEventID},
	"SourceEvent.Type":                 {KeySourceEventType},
	"IdentityProvider.Realm":           {KeyIdentityProviderRealm},
	"IdentityProvider.ActorRealm":      {KeyIdentityProviderActorRealm},
	"IdentityProvider.ClientID":        {KeyIdentityProviderClientID},
	"IdentityProvider.Broker":          {KeyIdentityProviderBroker},
	"IdentityProvider.SessionSHA256":   {KeyIdentityProviderSessionSHA256},
	"IdentityProvider.ErrorCode":       {KeyIdentityProviderErrorCode},
	"IdentityProvider.ResourceType":    {KeyIdentityProviderResourceType},
	"IdentityProvider.ResourcePath":    {KeyIdentityProviderResourcePath},
	"IdentityProvider.GroupID":         {KeyIdentityProviderGroupID},
	"IdentityProvider.GroupsAtReading": {KeyIdentityProviderGroupsAtReading, KeyIdentityProviderGroupsAtReadingCount},
	"CredentialType":                   {KeyCredentialType},
	"ChangedFields":                    {KeyChangedFields},
	"RequiredActions":                  {KeyRequiredActions},

	"IdentityProvider.GroupsAtReadingUnknown":  nil, // not a key: the marker groups_at_reading
	"IdentityProvider.AffectedUserNameUnknown": nil, // not a key: the marker affected_user_name
	"IdentityProvider.MembershipGroupUnknown":  nil, // not a key: the marker membership_group

	"IdentityProvider.Impersonator.ID":      {KeyIdentityProviderImpersonatorID},
	"IdentityProvider.Impersonator.Name":    {KeyIdentityProviderImpersonatorName},
	"IdentityProvider.Impersonator.Realm":   {KeyIdentityProviderImpersonatorRealm},
	"IdentityProvider.Impersonator.Unknown": nil, // not a key: the marker impersonator_id
}

var timeType = reflect.TypeOf(time.Time{})

// KeysAskedFor returns the keys that the fields set on ev ask Emit to write
// (v0.29.0), sorted and without repeats: a field is set when it is not its zero
// value (a pointer that is not nil, a slice that is not empty). Emit leaves a key
// out when its value is not valid, or when the writer, the action or the outcome
// of the record does not fit it, and a record without the key then still
// conforms; audittest.AssertNothingLeftOut compares this list with the record.
// A field that is not written as a key of its own (Message, Time) asks for none.
func KeysAskedFor(ev Event) []string {
	var out []string
	walkEvent(reflect.ValueOf(ev), "", func(path string, set bool) {
		if set {
			out = append(out, eventFieldKeys[path]...)
		}
	})
	if noChangeOf(ev) {
		// documented: beside no_change Emit leaves out the status code and the object uid
		out = slices.DeleteFunc(out, func(k string) bool { return k == KeyHTTPStatusCode || k == KeyObjectUID })
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// eventFieldPaths returns the path of every field of Event that holds a value
// (the leaves, a nested struct by its fields): what eventFieldKeys must name.
func eventFieldPaths() []string {
	var out []string
	walkEvent(reflect.ValueOf(Event{}), "", func(path string, _ bool) { out = append(out, path) })
	return out
}

// walkEvent calls fn for every leaf of v with its path and whether it is set. A
// nil pointer to a struct is walked as the zero struct, so its leaves are named.
func walkEvent(v reflect.Value, prefix string, fn func(path string, set bool)) {
	t := v.Type()
	for i := 0; i < t.NumField(); i++ {
		f, ft := v.Field(i), t.Field(i)
		path := prefix + ft.Name
		typ := ft.Type
		if typ.Kind() == reflect.Pointer && typ.Elem().Kind() == reflect.Struct && typ.Elem() != timeType {
			if f.IsNil() {
				walkEvent(reflect.New(typ.Elem()).Elem(), path+".", fn)
				continue
			}
			walkEvent(f.Elem(), path+".", fn)
			continue
		}
		if typ.Kind() == reflect.Struct && typ != timeType {
			walkEvent(f, path+".", fn)
			continue
		}
		fn(path, !f.IsZero() && !(f.Kind() == reflect.Slice && f.Len() == 0))
	}
}
