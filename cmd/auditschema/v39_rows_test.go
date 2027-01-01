package main

import (
	"slices"
	"testing"

	"go.opentelemetry.io/otel/attribute"

	"github.com/krateo-platformops/audit"
)

// v39Rows are the rows the conditions of v0.39.0 decide on: every action of an
// identity provider and two others, by outcome and resource type, and who stands
// as the actor of a session an administrator opened.
func v39Rows() [][]attribute.KeyValue {
	s := attribute.String
	var rows [][]attribute.KeyValue
	for _, a := range append(audit.IdentityProviderActions(), "", "call") {
		for _, o := range []string{"", audit.OutcomeSuccess, audit.OutcomeDenied, audit.OutcomeFailure} {
			for _, rt := range []string{"", audit.IdentityProviderResourceTypeUser, "GROUP"} {
				var row []attribute.KeyValue
				for _, kv := range [][2]string{{audit.KeyAction, a}, {audit.KeyOutcome, o}, {audit.KeyIdentityProviderResourceType, rt}} {
					if kv[1] != "" {
						row = append(row, s(kv[0], kv[1]))
					}
				}
				rows = append(rows, row)
			}
		}
		if a != "" {
			// the type of the realm, with each path
			for _, rt := range []string{audit.IdentityProviderResourceTypeRealm, audit.IdentityProviderResourceTypeUser, "GROUP"} {
				for _, p := range []string{"users/id-1", "users/f:example:alice", "users/id-1/x", "users/id-1/", "users/", "users", "users//id-1", "/users/id-1", "a/users/id-1", "xusers/id-1", "Users/id-1", "users/a?b", "users/a#b", "users/a\n", "groups/id-1"} {
					rows = append(rows, []attribute.KeyValue{s(audit.KeyAction, a), s(audit.KeyOutcome, audit.OutcomeSuccess), s(audit.KeyIdentityProviderResourceType, rt), s(audit.KeyIdentityProviderResourcePath, p)})
				}
			}
			// an actor without a class
			rows = append(rows, []attribute.KeyValue{s(audit.KeyAction, a), s(audit.KeyUserID, "id-1")}, []attribute.KeyValue{s(audit.KeyAction, a), s(audit.KeyUserID, "id-1"), s(audit.KeyActorClass, string(audit.ClassHuman))})
		}
		// the actor and the account, by id and by name, in the same realm and in another
		for _, id := range []string{"", "id-1", "id-2"} {
			for _, name := range []string{"", "alice", "bob"} {
				for _, realm := range []string{"", "management", "example-realm"} {
					for _, account := range []string{"", "id-1"} {
						for _, accountName := range []string{"", "alice"} {
							var row []attribute.KeyValue
							for _, kv := range [][2]string{{audit.KeyAction, a}, {audit.KeyUserID, id}, {audit.KeyUserName, name}, {audit.KeyIdentityProviderActorRealm, realm}, {audit.KeyIdentityProviderRealm, "example-realm"},
								{audit.KeyAffectedUserUID, account}, {audit.KeyAffectedUser, accountName}} {
								if kv[1] != "" {
									row = append(row, s(kv[0], kv[1]))
								}
							}
							rows = append(rows, row)
						}
					}
				}
			}
		}
	}
	for _, a := range []string{audit.ActionAccessRequestDecision, audit.ActionAccessRequestExpire} {
		for _, d := range append(audit.Decisions(), "", "other") {
			rows = append(rows, []attribute.KeyValue{s(audit.KeyAction, a), s(audit.KeyDecision, d)})
		}
	}
	for _, kvs := range [][]attribute.KeyValue{
		{attribute.StringSlice(audit.KeyIdentityProviderGroupsAtReading, []string{})},
		{attribute.StringSlice(audit.KeyIdentityProviderGroupsAtReading, []string{"/org-a/dev"})},
		{attribute.Int64(audit.KeyIdentityProviderGroupsAtReadingCount, 0)},
		{attribute.Int64(audit.KeyIdentityProviderGroupsAtReadingCount, 3)},
		{s(audit.KeyIdentityProviderImpersonatorID, "id-3")},
		{s(audit.KeyIdentityProviderImpersonatorName, "carol")},
		{s(audit.KeyIdentityProviderImpersonatorRealm, "management")},
	} {
		rows = append(rows, kvs)
	}
	return rows
}

// v39FixtureRows are the identity_provider writer's rows of v0.39.0: each new key
// there and absent, on the actions that may carry it and on one that may not.
func v39FixtureRows(rich []attribute.KeyValue) []fixtureRow {
	s := attribute.String
	drop := func(attrs []attribute.KeyValue, keys ...string) []attribute.KeyValue {
		return dropKeys(attrs, func(k string) bool { return slices.Contains(keys, k) })
	}
	on := func(a string) []attribute.KeyValue { return setKey(rich, s(audit.KeyAction, a)) }
	created := on(audit.ActionIDPAdminCreate)
	taken := on(audit.ActionIDPAccountImpersonated)
	realm := func(path string) []attribute.KeyValue {
		return setKey(created, s(audit.KeyIdentityProviderResourceType, audit.IdentityProviderResourceTypeRealm), s(audit.KeyIdentityProviderResourcePath, path))
	}
	rows := []fixtureRow{
		{"a person created, the realm's type, with the groups", realm("users/id-1")},
		{"a person created, the realm's type, no count", drop(realm("users/id-1"), audit.KeyIdentityProviderGroupsAtReadingCount)},
		{"the realm's type, more than one id", realm("users/id-1/x")},
		{"the realm's type, no id", realm("users/")},
		{"the realm's type, a group", realm("groups/id-1")},
		{"the realm's type, the path marked", setKey(drop(realm("x"), audit.KeyIdentityProviderResourcePath), s(audit.KeyIncomplete, audit.MarkerResourcePath))},
		{"impersonated, no class and no application", setKey(drop(taken, audit.KeyActorClass, audit.KeyIdentityProviderClientID), s(audit.KeyIncomplete, "actor_class"))},
		{"another action, no class and no application", setKey(drop(created, audit.KeyActorClass, audit.KeyIdentityProviderClientID), s(audit.KeyIncomplete, "actor_class"))},
		{"a person created, with the groups", created},
		{"a person created, no list", drop(created, audit.KeyIdentityProviderGroupsAtReading)},
		{"a person created, no count", drop(created, audit.KeyIdentityProviderGroupsAtReadingCount)},
		{"a person created, neither", drop(created, audit.KeyIdentityProviderGroupsAtReading, audit.KeyIdentityProviderGroupsAtReadingCount)},
		{"a person created, no groups", setKey(created, attribute.StringSlice(audit.KeyIdentityProviderGroupsAtReading, []string{}), attribute.Int64(audit.KeyIdentityProviderGroupsAtReadingCount, 0))},
		{"a person not created, with the groups", setKey(created, s(audit.KeyOutcome, audit.OutcomeDenied))},
		{"a group created, with the groups", setKey(created, s(audit.KeyIdentityProviderResourceType, "GROUP"))},
		{"an admin action, the path marked", setKey(drop(created, audit.KeyIdentityProviderResourcePath), s(audit.KeyIncomplete, audit.MarkerResourcePath))},
		{"an admin action, another gap marked", setKey(drop(created, audit.KeyIdentityProviderResourcePath), s(audit.KeyIncomplete, audit.MarkerRefusedValue))},
		{"an admin action about the actor's own account", setKey(created, s(audit.KeyAffectedUser, attrText(rich, audit.KeyUserName)))},
		{"a session of an impersonator", rich},
		{"a session of an impersonator, no id", drop(rich, audit.KeyIdentityProviderImpersonatorID)},
		{"a session of an impersonator, no id, marked", setKey(drop(rich, audit.KeyIdentityProviderImpersonatorID), s(audit.KeyIncomplete, audit.MarkerImpersonatorID))},
		{"a session of an impersonator, the id only", drop(rich, audit.KeyIdentityProviderImpersonatorName, audit.KeyIdentityProviderImpersonatorRealm)},
		{"a session of no impersonator", drop(rich, audit.KeyIdentityProviderImpersonatorID, audit.KeyIdentityProviderImpersonatorName, audit.KeyIdentityProviderImpersonatorRealm)},
		{"impersonated, the administrator's id", taken},
		{"impersonated, no id", drop(taken, audit.KeyUserID)},
		{"impersonated, no id, marked", setKey(drop(taken, audit.KeyUserID), s(audit.KeyIncomplete, audit.MarkerActorID))},
		{"impersonated, denied, no id", drop(setKey(taken, s(audit.KeyOutcome, audit.OutcomeDenied)), audit.KeyUserID)},
		{"impersonated, the account's id as the actor", setKey(taken, s(audit.KeyUserID, attrText(rich, audit.KeyAffectedUserUID)))},
		{"impersonated, the account's name as the actor", setKey(drop(taken, audit.KeyUserID, audit.KeyIdentityProviderActorRealm), s(audit.KeyAffectedUser, attrText(rich, audit.KeyUserName)))},
		{"impersonated, the account's name in the event's own realm", setKey(drop(taken, audit.KeyUserID), s(audit.KeyAffectedUser, attrText(rich, audit.KeyUserName)), s(audit.KeyIdentityProviderActorRealm, attrText(rich, audit.KeyIdentityProviderRealm)))},
		{"another action, no id, marked", setKey(drop(rich, audit.KeyUserID), s(audit.KeyIncomplete, audit.MarkerActorID))},
	}
	for _, a := range audit.IdentityProviderActions() {
		rows = append(rows, fixtureRow{"every key on " + a, on(a)})
	}
	return rows
}

func attrText(attrs []attribute.KeyValue, k string) string {
	for _, kv := range attrs {
		if string(kv.Key) == k {
			return kv.Value.AsString()
		}
	}
	return ""
}

// The column affected_user_is_actor of the identity_provider writer counts what
// Check reports: never an account or an administrator action.
func TestSQL_AffectedUserIsActorOnAnIdentityProviderAction(t *testing.T) {
	_, sql, _ := runIt(t, "", "sql")
	pred := countIfOf(t, rulesQuery(t, sql, audit.WriterIdentityProvider), "affected_user_is_actor")
	rich := richRow(t, audit.WriterIdentityProvider)
	own := setKey(rich, attribute.String(audit.KeyAffectedUser, attrText(rich, audit.KeyUserName)))
	counted := 0
	for _, a := range append(audit.IdentityProviderActions(), "example.action") {
		row := setKey(own, attribute.String(audit.KeyAction, a))
		got, err := evalSQL(pred, rowOf(row))
		if err != nil {
			t.Fatalf("%v\n%s", err, pred)
		}
		if want := slices.Contains(audit.Check(audit.WriterIdentityProvider, row), audit.Violation{Key: audit.KeyAffectedUser, Reason: audit.ReasonAffectedUserIsActor}); got != want {
			t.Errorf("%s: SQL counts %v, Check reports %v", a, got, want)
		}
		if got {
			counted++
		}
		if got && (slices.Contains(audit.IdentityProviderAccountActions(), a) || slices.Contains(audit.IdentityProviderAdminActions(), a)) {
			t.Errorf("%s is counted", a)
		}
	}
	if counted == 0 {
		t.Error("no row is counted: the arm tests nothing")
	}
}

// v39DecisionRows are the controller writer's rows of a decision on an access
// request: each key there and absent, by decision and on another action.
func v39DecisionRows(rich []attribute.KeyValue) []fixtureRow {
	s := attribute.String
	drop := func(attrs []attribute.KeyValue, keys ...string) []attribute.KeyValue {
		return dropKeys(attrs, func(k string) bool { return slices.Contains(keys, k) })
	}
	rejected := setKey(rich, s(audit.KeyAction, audit.ActionAccessRequestDecision))
	approved := setKey(rejected, s(audit.KeyDecision, audit.DecisionApproved))
	return []fixtureRow{
		{"a request rejected", rejected},
		{"a request rejected, no reason", drop(rejected, audit.KeyDecisionReason)},
		{"a request rejected, no reason, marked", setKey(drop(rejected, audit.KeyDecisionReason), s(audit.KeyIncomplete, "value_left_out"))},
		{"a request rejected, nothing said of a text", drop(rejected, audit.KeyDecisionTextGiven)},
		{"a request approved, with a reason and a text", approved},
		{"a request approved", drop(approved, audit.KeyDecisionReason, audit.KeyDecisionTextGiven)},
		{"a request decided, no decision", drop(rejected, audit.KeyDecision)},
		{"a request decided, another word", setKey(rejected, s(audit.KeyDecision, "accepted"))},
		{"a request expired", setKey(rich, s(audit.KeyAction, audit.ActionAccessRequestExpire))},
	}
}
