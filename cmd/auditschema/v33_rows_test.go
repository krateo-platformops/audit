package main

import (
	"slices"

	"go.opentelemetry.io/otel/attribute"

	"github.com/krateo-platformops/audit"
)

// v33Rows are the rows the conditions of v0.33.0 decide on (writes to role
// bindings and roles, the basis, the recipients): for each, rows that make it
// true and near misses that make it false.
func v33Rows() [][]attribute.KeyValue {
	s := attribute.String
	var rows [][]attribute.KeyValue
	add := func(kv ...attribute.KeyValue) { rows = append(rows, kv) }
	list := func(k string, v ...string) attribute.KeyValue { return attribute.StringSlice(k, v) }

	// v0.40.0: the addresses named by a request's headers, or their mark, are a sign of a newer writer by themselves.
	for _, r := range []string{"rolebindings", "roles"} {
		old := []attribute.KeyValue{s(audit.KeyAction, "call"), s(audit.KeyObjectAPIGroup, "rbac.authorization.k8s.io"), s(audit.KeyObjectResource, r), s(audit.KeyVerb, "update")}
		rows = append(rows, old, append(slices.Clone(old), list(audit.KeyClaimedAddresses, "203.0.113.7")),
			append(slices.Clone(old), s(audit.KeyIncomplete, audit.MarkerClaimedAddressesCut)))
	}

	for _, g := range []string{"", "rbac.authorization.k8s.io", "apps"} {
		for _, r := range []string{"", "rolebindings", "clusterrolebindings", "roles", "clusterroles", "pods"} {
			for _, v := range []string{"", "create", "update", "patch", "delete", "deletecollection", "get", "list"} {
				for _, act := range []string{"", audit.ActionCampaignDecide, "call"} {
					row := []attribute.KeyValue{}
					if g != "" {
						row = append(row, s(audit.KeyObjectAPIGroup, g))
					}
					if r != "" {
						row = append(row, s(audit.KeyObjectResource, r))
					}
					if v != "" {
						row = append(row, s(audit.KeyVerb, v))
					}
					if act != "" {
						row = append(row, s(audit.KeyAction, act))
					}
					rows = append(rows, row)
				}
			}
		}
	}
	bind := func(v string, more ...attribute.KeyValue) []attribute.KeyValue {
		return append([]attribute.KeyValue{s(audit.KeyAction, "call"), s(audit.KeyObjectAPIGroup, "rbac.authorization.k8s.io"),
			s(audit.KeyObjectResource, "rolebindings"), s(audit.KeyVerb, v)}, more...)
	}
	// The outcome, the basis, the code and the dry run.
	for _, v := range []string{"create", "update", "patch", "delete"} {
		for _, o := range []string{"", audit.OutcomeSuccess, audit.OutcomeFailure, audit.OutcomeDenied, audit.OutcomeUnknown} {
			for _, b := range []string{"", "result", "requested", "cached", "other"} {
				for _, code := range []int64{0, 200, 201, 404} {
					for _, dry := range []string{"", "true", "false"} {
						row := bind(v)
						if o != "" {
							row = append(row, s(audit.KeyOutcome, o))
						}
						if b != "" {
							row = append(row, s(audit.KeyAccessBasis, b))
						}
						if code != 0 {
							row = append(row, attribute.Int64(audit.KeyHTTPStatusCode, code))
						}
						if dry != "" {
							row = append(row, s(audit.KeyDryRun, dry))
						}
						rows = append(rows, row)
					}
				}
			}
		}
	}
	// Which access key is there (the basis is needed when any is).
	for _, g := range []string{"rolebindings", "roles"} {
		for _, kv := range [][]attribute.KeyValue{
			nil,
			{s(audit.KeyAccessRoleKind, "Role")},
			{s(audit.KeyAccessRoleName, "example-role")},
			{list(audit.KeyAccessRecipients, "User/example-person")},
			{list(audit.KeyAccessRecipientsBefore)},
			{list(audit.KeyAccessRulesAdded, "get /pods")},
			{list(audit.KeyAccessRulesRemoved)},
			{s(audit.KeyAccessBasis, "result")},
		} {
			add(append([]attribute.KeyValue{s(audit.KeyAction, "call"), s(audit.KeyObjectAPIGroup, "rbac.authorization.k8s.io"),
				s(audit.KeyObjectResource, g), s(audit.KeyVerb, "create")}, kv...)...)
		}
	}
	// Recipients and their count: one person, a component, a group, several,
	// none, the entries that could not be written, with and without the marker.
	for _, l := range [][]string{nil, {}, {"User/example-person"}, {"User/system:example"}, {"Group/example-group"}, {"ServiceAccount/ns/sa"},
		{"User/example-person", "Group/example-group"}, {"User/example-person-with-a-\"quote"}} {
		for _, n := range []int64{-1, 0, 1, 2} {
			for _, mk := range []string{"", "access_list_entry", "access_role,access_list_entry", "access_role"} {
				row := bind("create")
				if l != nil {
					row = append(row, list(audit.KeyAccessRecipients, l...))
				}
				if n >= 0 {
					row = append(row, attribute.Int64(audit.KeyAccessRecipientsCount, n))
				}
				if mk != "" {
					row = append(row, s(audit.KeyIncomplete, mk))
				}
				rows = append(rows, row)
			}
		}
	}
	// membership origin, the baseline, local accounts and invitations.
	for _, act := range []string{"", audit.ActionMembershipJoin, audit.ActionMembershipLeave, audit.ActionMembershipBaseline, audit.ActionMembershipRequest, audit.ActionMembershipWithdraw, audit.ActionGroupDelete, "call"} {
		for _, org := range []string{"", "invitation", "access_request", "direct", "other"} {
			for _, grp := range []string{"", "/org-a/dev"} {
				row := []attribute.KeyValue{}
				if act != "" {
					row = append(row, s(audit.KeyAction, act))
				}
				if org != "" {
					row = append(row, s(audit.KeyMembershipOrigin, org))
				}
				if grp != "" {
					row = append(row, s(audit.KeyMembershipGroup, grp))
				}
				rows = append(rows, row)
			}
		}
	}
	// The GroupMembership object (v0.34.0): the action, the outcome, the verb and the origin.
	for _, act := range []string{"", audit.ActionMembershipRequest, audit.ActionMembershipWithdraw, audit.ActionMembershipJoin, audit.ActionGrantRequest, "call"} {
		for _, o := range []string{"", audit.OutcomeSuccess, audit.OutcomeFailure, audit.OutcomeUnknown, audit.OutcomeDenied} {
			for _, v := range []string{"", "create", "delete", "update"} {
				for _, org := range []string{"", "invitation", "direct"} {
					for _, rest := range []string{"", "example"} {
						row := []attribute.KeyValue{}
						if act != "" {
							row = append(row, s(audit.KeyAction, act))
						}
						if o != "" {
							row = append(row, s(audit.KeyOutcome, o))
						}
						if v != "" {
							row = append(row, s(audit.KeyVerb, v))
						}
						if org != "" {
							row = append(row, s(audit.KeyMembershipOrigin, org))
						}
						if rest != "" {
							row = append(row, s(audit.KeyRESTActionName, rest))
						}
						rows = append(rows, row)
					}
				}
			}
		}
	}
	for _, g := range []string{"", "basic.authn.krateo.io", "identity.krateo.io", "apps"} {
		for _, r := range []string{"", "users", "accountinvitations", "pods"} {
			for _, v := range []string{"", "create", "update", "delete", "deletecollection", "get"} {
				row := []attribute.KeyValue{}
				if g != "" {
					row = append(row, s(audit.KeyObjectAPIGroup, g))
				}
				if r != "" {
					row = append(row, s(audit.KeyObjectResource, r))
				}
				if v != "" {
					row = append(row, s(audit.KeyVerb, v))
				}
				rows = append(rows, row)
				rows = append(rows, append(append([]attribute.KeyValue{}, row...), list(audit.KeyAccountGroups, "g1")))
				rows = append(rows, append(append([]attribute.KeyValue{}, row...), list(audit.KeyInvitationGroups, "/org-a/dev")))
			}
		}
	}
	// object_scope_contradicts: cluster with and without a namespace, core namespaces and not.
	for _, sc := range []string{"", "cluster", "namespaced", "other"} {
		for _, ns := range []string{"", "example-ns"} {
			for _, g := range []string{"", "rbac.authorization.k8s.io"} {
				for _, r := range []string{"namespaces", "clusterroles", "pods"} {
					row := []attribute.KeyValue{s(audit.KeyObjectResource, r)}
					if sc != "" {
						row = append(row, s(audit.KeyObjectScope, sc))
					}
					if ns != "" {
						row = append(row, s(audit.KeyNamespace, ns))
					}
					if g != "" {
						row = append(row, s(audit.KeyObjectAPIGroup, g))
					}
					rows = append(rows, row)
				}
			}
		}
	}
	// v34_signal: each key and marker alone, the scope alone (no signal), and nothing.
	add()
	add(s(audit.KeyObjectScope, "namespaced"))
	for _, k := range []string{audit.KeyAccountGroups, audit.KeyAccountGroupsBefore, audit.KeyInvitationGroups, audit.KeyMembershipOrigin, audit.KeyMembershipOriginRefUID, audit.KeyBaselineGroups, audit.KeyHelmHook} {
		add(s(k, "x"))
	}
	for _, m := range []string{"account_groups", "account_groups_before", "invitation_groups", "membership_origin", "acted_by_name", "access_role", "subresource"} {
		add(s(audit.KeyIncomplete, m))
	}
	// audit_gap (v0.34.0): the action alone, and with the outcome.
	add(s(audit.KeyAction, audit.ActionAuditGap))
	add(s(audit.KeyAction, audit.ActionAuditGap), s(audit.KeyOutcome, audit.OutcomeFailure))
	return rows
}
