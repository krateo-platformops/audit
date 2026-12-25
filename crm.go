package audit

// The krateo.action literals of a call to a CRM system (v0.23.0). They are
// generic: any writer that copies a request to a CRM, updates its outcome
// there or cleans it up may use them, whatever the CRM. The schema holds them
// through the condition crm_action, which governs krateo.audit.crm.provider:
// the key is allowed only on these actions, and optional on them.
const (
	// ActionCRMRequestCopy: a request was copied to a CRM system.
	ActionCRMRequestCopy = "crm.request_copy"
	// ActionCRMOutcomeUpdate: a request's outcome was updated in a CRM system.
	ActionCRMOutcomeUpdate = "crm.outcome_update"
	// ActionCRMNewsletterSubscribe (v0.34.0): a person was subscribed to a newsletter in a CRM
	// system. One record per write really sent (success, failure or unknown), with the same
	// fields as ActionCRMOutcomeUpdate. No address and no text of the subscription is ever in
	// the record. There is no counterpart for unsubscribing: it never goes from us to the CRM.
	ActionCRMNewsletterSubscribe = "crm.newsletter_subscribe"
	// ActionAccessRequestCRMCleanup: a request's CRM object was cleaned up.
	ActionAccessRequestCRMCleanup = "accessrequest.crm_cleanup"
)

// crmActions are the actions of condition crm_action.
var crmActions = []string{ActionCRMRequestCopy, ActionCRMOutcomeUpdate, ActionCRMNewsletterSubscribe, ActionAccessRequestCRMCleanup}

// grantUnreadReasons are the denial reasons of condition grant_unread: the
// refusal came before the verified token named a grant.
var grantUnreadReasons = []string{DenialReasonGrantClaimInvalid, DenialReasonAudienceMissing, DenialReasonAudienceMismatch}

// CRMActions returns the actions on which krateo.audit.crm.provider may be
// written (v0.23.0).
func CRMActions() []string { return append([]string(nil), crmActions...) }

// GrantUnreadReasons returns the denial reasons on which
// krateo.audit.pam.grant_id is never written (v0.23.0): the refusal came
// before the token named a grant.
func GrantUnreadReasons() []string { return append([]string(nil), grantUnreadReasons...) }
