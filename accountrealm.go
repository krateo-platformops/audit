package audit

import (
	"slices"

	"github.com/krateo-platformops/audit/internal/record"
)

// accountRealmActions are the actions on which
// krateo.audit.identity_provider.realm is optional.
var accountRealmActions = append([]string{"deactivate.user", "reactivate.user", "session.logout", "revoke.client_grant", ActionUserDelete}, userAccessActions...)

// AccountRealmActions returns the actions on which the controller writer and
// the action writer may say, in Event.IdentityProvider.Realm, the realm the
// account id belongs to, as configured (v0.38.0). It is never demanded and
// nothing marks its absence. Emit leaves a value out that is no realm_name
// (ValidRealmName), with no mark, and Check reports one as bad-format.
func AccountRealmActions() []string { return slices.Clone(accountRealmActions) }

// accountRealmAction is the condition account_realm_action.
func accountRealmAction(present *record.Record) bool {
	return actionIs(present, accountRealmActions...)
}

// accountRealmLeftOut reports whether Emit leaves Event.IdentityProvider.Realm
// out because of its form, on one of these actions.
func accountRealmLeftOut(ev Event) bool {
	return slices.Contains(accountRealmActions, ev.Action) && !ValidRealmName(ev.IdentityProvider.Realm)
}
