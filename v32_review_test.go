package audit

import (
	"slices"
	"testing"
	"time"

	"go.opentelemetry.io/otel/attribute"
)

// ---------------------------------------------------------------------------
// v0.32.0: what a campaign.decide record says about the right that was
// removed (role_kind, role_name), the campaign, and the time a person decided.

func reviewEvent(by string, mod func(*Event)) Event {
	class := ClassController
	if by == "person" {
		class = ClassHuman
	}
	ev := Event{
		UserName: "example-actor", ActorClass: class, Action: ActionCampaignDecide, Verb: "update", Outcome: OutcomeSuccess,
		AffectedUser: "example-person", ReviewDecision: "revoke", ReviewDecidedBy: by,
		ReviewSubjectKind: "User", ReviewSubjectName: "example-person",
		AccessRoleKind: "ClusterRole", AccessRoleName: "example:viewer", ReviewCampaign: "example-campaign",
	}
	if by == "person" {
		ev.ReviewDecidedAt = time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	}
	if mod != nil {
		mod(&ev)
	}
	return ev
}

func emitReview(t *testing.T, ev Event) []attribute.KeyValue {
	t.Helper()
	e, rec := newEmitter(t, WithWriter(WriterController))
	e.Emit(spanCtx(t), ev)
	return kvs(attrs(rec.records[0]))
}

func reviewKeyViolations(v []Violation) []Violation {
	var out []Violation
	for _, x := range v {
		switch x.Key {
		case KeyAccessRoleKind, KeyAccessRoleName, KeyReviewCampaign, KeyReviewDecidedAt:
			out = append(out, x)
		}
	}
	return out
}

func TestV32Review_ARightRecordConforms(t *testing.T) {
	for _, by := range []string{"person", "deadline", "person_unattested"} {
		rec := emitReview(t, reviewEvent(by, nil))
		if v := reviewKeyViolations(Check(WriterController, rec)); len(v) != 0 {
			t.Errorf("decided_by %s: %v", by, v)
		}
		got := attrsOf(rec)
		for k, want := range map[string]string{KeyAccessRoleKind: "ClusterRole", KeyAccessRoleName: "example:viewer", KeyReviewCampaign: "example-campaign"} {
			if got[k].AsString() != want {
				t.Errorf("decided_by %s: %s = %q, want %q", by, k, got[k].AsString(), want)
			}
		}
	}
	// a Role is a role too
	rec := emitReview(t, reviewEvent("person", func(e *Event) { e.AccessRoleKind, e.AccessRoleName = "Role", "example-reader" }))
	if v := reviewKeyViolations(Check(WriterController, rec)); len(v) != 0 {
		t.Errorf("a Role: %v", v)
	}
}

func TestV32Review_RoleAndCampaignAreRequired(t *testing.T) {
	for _, by := range []string{"person", "deadline", "person_unattested"} {
		rec := emitReview(t, reviewEvent(by, nil))
		for _, k := range []string{KeyAccessRoleKind, KeyAccessRoleName, KeyReviewCampaign} {
			if v := Check(WriterController, without(rec, k)); !slices.Contains(v, vio(k, ReasonMissing)) {
				t.Errorf("decided_by %s, without %s: %v", by, k, v)
			}
			// refused on any other action
			other := with(without(rec, KeyAction), attribute.String(KeyAction, "example.action"))
			if v := Check(WriterController, other); !slices.Contains(v, vio(k, ReasonUnexpected)) {
				t.Errorf("decided_by %s, %s on another action: %v", by, k, v)
			}
		}
	}
}

func TestV32Review_Values(t *testing.T) {
	rec := emitReview(t, reviewEvent("person", nil))
	if v := Check(WriterController, with(rec, attribute.String(KeyAccessRoleKind, "Binding"))); !slices.Contains(v, vio(KeyAccessRoleKind, ReasonBadEnum)) {
		t.Errorf("another role kind: %v", v)
	}
	if v := Check(WriterController, with(rec, attribute.String(KeyAccessRoleKind, "clusterrole"))); !slices.Contains(v, vio(KeyAccessRoleKind, ReasonBadEnum)) {
		t.Errorf("a role kind in lower case: %v", v)
	}
	for _, name := range []string{"a/b", "a b", "a?b", "a%2fb", "-a"} {
		if v := Check(WriterController, with(rec, attribute.String(KeyAccessRoleName, name))); !slices.Contains(v, vio(KeyAccessRoleName, ReasonBadFormat)) {
			t.Errorf("role name %q: %v", name, v)
		}
	}
	for _, name := range []string{"system:controller:example", "Example-Role", "a.b", "a"} {
		if v := Check(WriterController, with(rec, attribute.String(KeyAccessRoleName, name))); slices.Contains(v, vio(KeyAccessRoleName, ReasonBadFormat)) {
			t.Errorf("role name %q refused: %v", name, v)
		}
	}
	for _, name := range []string{"Example", "a:b", "a b", "a_b", "-a"} {
		if v := Check(WriterController, with(rec, attribute.String(KeyReviewCampaign, name))); !slices.Contains(v, vio(KeyReviewCampaign, ReasonBadFormat)) {
			t.Errorf("campaign %q: %v", name, v)
		}
	}
	// An empty value is refused as empty, not as a bad format.
	for _, k := range []string{KeyAccessRoleName, KeyReviewCampaign, KeyReviewDecidedAt} {
		if v := Check(WriterController, with(rec, attribute.String(k, ""))); !slices.ContainsFunc(v, func(x Violation) bool { return x.Key == k && x.Reason == ReasonEmpty }) {
			t.Errorf("empty %s: %v", k, v)
		}
	}
	// Emit leaves out what is not of the set or the format, so Check says missing
	for name, mod := range map[string]func(*Event){
		"a role kind": func(e *Event) { e.AccessRoleKind = "Binding" },
		"a role name": func(e *Event) { e.AccessRoleName = "a/b" },
		"a campaign":  func(e *Event) { e.ReviewCampaign = "Example Campaign" },
	} {
		r := emitReview(t, reviewEvent("deadline", mod))
		if len(reviewKeyViolations(Check(WriterController, r))) != 1 {
			t.Errorf("%s: %v", name, Check(WriterController, r))
		}
	}
}

func TestV32Review_DecidedAt(t *testing.T) {
	person := emitReview(t, reviewEvent("person", nil))
	if got := attrsOf(person)[KeyReviewDecidedAt].AsString(); got != "2026-12-23T10:00:00Z" {
		t.Errorf("the time is written as %q", got)
	}
	// a time in another zone is written in UTC
	zone := time.FixedZone("x", 3600)
	local := emitReview(t, reviewEvent("person", func(e *Event) { e.ReviewDecidedAt = time.Date(2026, 12, 23, 11, 0, 0, 500, zone) }))
	if got := attrsOf(local)[KeyReviewDecidedAt].AsString(); got != "2026-12-23T10:00:00.0000005Z" {
		t.Errorf("a time in another zone is written as %q", got)
	}
	// required with person
	if v := Check(WriterController, without(person, KeyReviewDecidedAt)); !slices.Contains(v, vio(KeyReviewDecidedAt, ReasonMissing)) {
		t.Errorf("a person's decision without a time: %v", v)
	}
	noTime := emitReview(t, reviewEvent("person", func(e *Event) { e.ReviewDecidedAt = time.Time{} }))
	if v := Check(WriterController, noTime); !slices.Contains(v, vio(KeyReviewDecidedAt, ReasonMissing)) {
		t.Errorf("a person's decision, time not stated: %v", v)
	}
	// refused with deadline, and Emit leaves it out there
	deadline := emitReview(t, reviewEvent("deadline", func(e *Event) { e.ReviewDecidedAt = time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC) }))
	if _, ok := attrsOf(deadline)[KeyReviewDecidedAt]; ok {
		t.Error("Emit wrote a time with decided_by deadline")
	}
	by := with(deadline, attribute.String(KeyReviewDecidedAt, "2026-12-23T10:00:00Z"))
	if v := Check(WriterController, by); !slices.Contains(v, vio(KeyReviewDecidedAt, ReasonUnexpected)) {
		t.Errorf("deadline with a time: %v", v)
	}
	if v := reviewKeyViolations(Check(WriterController, deadline)); len(v) != 0 {
		t.Errorf("deadline without a time: %v", v)
	}
	// refused with person_unattested (the client's own claimed time), left out by Emit
	for _, with3 := range []bool{false, true} {
		rec := emitReview(t, reviewEvent("person_unattested", func(e *Event) {
			if with3 {
				e.ReviewDecidedAt = time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
			}
		}))
		if v := reviewKeyViolations(Check(WriterController, rec)); len(v) != 0 {
			t.Errorf("person_unattested, time stated %v: %v", with3, v)
		}
		if _, ok := attrsOf(rec)[KeyReviewDecidedAt]; ok {
			t.Errorf("Emit wrote a time with decided_by person_unattested (stated %v)", with3)
		}
		by := with(rec, attribute.String(KeyReviewDecidedAt, "2026-12-23T10:00:00Z"))
		if v := Check(WriterController, by); !slices.Contains(v, vio(KeyReviewDecidedAt, ReasonUnexpected)) {
			t.Errorf("person_unattested with a time: %v", v)
		}
	}
	// the format
	for _, bad := range []string{"yesterday", "2026-12-23", "2026-12-23 10:00:00"} {
		if v := Check(WriterController, with(person, attribute.String(KeyReviewDecidedAt, bad))); !slices.Contains(v, vio(KeyReviewDecidedAt, ReasonBadFormat)) {
			t.Errorf("time %q: %v", bad, v)
		}
	}
	// refused on another action
	other := with(without(person, KeyAction), attribute.String(KeyAction, "example.action"))
	if v := Check(WriterController, other); !slices.Contains(v, vio(KeyReviewDecidedAt, ReasonUnexpected)) {
		t.Errorf("a time on another action: %v", v)
	}
}

func TestV32Review_OtherWritersHaveNoneOfThem(t *testing.T) {
	for _, k := range []string{KeyAccessRoleKind, KeyAccessRoleName, KeyReviewCampaign, KeyReviewDecidedAt} {
		v := Check(WriterAction, with(baseRecord(WriterAction), attribute.String(k, "example")))
		if !slices.Contains(v, vio(k, ReasonNotForWriter)) {
			t.Errorf("%s for the action writer: %v", k, v)
		}
	}
	e, r := newEmitter(t, WithWriter(WriterAction))
	e.Emit(spanCtx(t), reviewEvent("person", nil))
	got := presence(attrs(r.records[0]), KeyAccessRoleKind, KeyAccessRoleName, KeyReviewCampaign, KeyReviewDecidedAt)
	for k, ok := range got {
		if ok {
			t.Errorf("Emit wrote %s for the action writer", k)
		}
	}
}

func TestV32Review_Conditions(t *testing.T) {
	rec := func(action, by string) []attribute.KeyValue {
		r := baseRecord(WriterController)
		r = with(r, attribute.String(KeyAction, action))
		if by != "" {
			r = with(r, attribute.String(KeyReviewDecidedBy, by))
		}
		return r
	}
	for _, c := range []struct {
		cond   Condition
		action string
		by     string
		want   bool
	}{
		{CondReviewDecidedByPerson, ActionCampaignDecide, "person", true},
		{CondReviewDecidedByPerson, ActionCampaignDecide, "deadline", false},
		{CondReviewDecidedByPerson, ActionCampaignDecide, "person_unattested", false},
		{CondReviewDecidedByPerson, ActionCampaignDecide, "", false},
		{CondReviewDecidedByPerson, "example.action", "person", false},
		{CondReviewDecidedByNoPerson, ActionCampaignDecide, "deadline", true},
		{CondReviewDecidedByNoPerson, ActionCampaignDecide, "person", false},
		{CondReviewDecidedByNoPerson, ActionCampaignDecide, "person_unattested", true},
		{CondReviewDecidedByNoPerson, ActionCampaignDecide, "", false},
		{CondReviewDecidedByNoPerson, "example.action", "deadline", false},
		{CondReviewDecidedByNoPerson, "example.action", "person_unattested", false},
	} {
		if got := Holds(c.cond, rec(c.action, c.by)); got != c.want {
			t.Errorf("%s on %s/%q = %v, want %v", c.cond, c.action, c.by, got, c.want)
		}
	}
}
