package audit

const (
	// ActionGrantExchange is the request writer's exchange of a credential for
	// one bound to an approved grant (a grant is an approval object that
	// authorises privileged access). Its own literal: it is no delegated-token
	// exchange, whose records keep theirs.
	ActionGrantExchange = "grant.exchange"
	// ActionTokenExchange is the request writer's exchange of a person's own
	// fresh credential for a short token bound to one configured audience, with
	// no delegation and no mapping object. The one audience issued is
	// krateo.audit.token.audience.
	ActionTokenExchange = "token.exchange"
	// MarkerApprover is the marker a record names in krateo.audit.incomplete
	// when its writer left krateo.audit.approver.user.name out because the
	// value was not of its format.
	MarkerApprover = "approver"
	// MarkerAudience is the marker of a token.exchange success whose record
	// lacks krateo.audit.token.audience.
	MarkerAudience = "audience"
)
