package main

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/krateo-platformops/audit"
	"go.opentelemetry.io/otel/attribute"
)

// A tiny evaluator for the SQL the live queries put in a condition or a
// countIf: comparisons of LogAttributes['k'] with literals (=, !=, IN),
// arrayExists(k -> startsWith(k, '<prefix>'), mapKeys(LogAttributes)),
// endsWith, match (RE2), concat and position, AND,
// OR, NOT and parentheses, on one row (LogAttributes as a string map, a
// missing key reading ''). It is written apart from sql.go, so a test can
// execute the generated predicates on fixture rows and compare them with
// what audit.Holds and audit.Check decide, instead of matching their text.

type sqlEval struct {
	toks []string
	pos  int
	env  map[string]string // names bound by arrayMap(name -> body, [value])[1]
}

func tokenizeSQL(s string) ([]string, error) {
	var out []string
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == ' ' || c == '\n' || c == '\t':
			i++
		case strings.HasPrefix(s[i:], "!=") || strings.HasPrefix(s[i:], "->"):
			out = append(out, s[i:i+2])
			i += 2
		case strings.ContainsRune("()[],=", rune(c)):
			out = append(out, string(c))
			i++
		case c == '\'':
			var b strings.Builder
			j := i + 1
			for ; j < len(s) && s[j] != '\''; j++ {
				if s[j] == '\\' && j+1 < len(s) {
					j++
				}
				b.WriteByte(s[j])
			}
			if j >= len(s) {
				return nil, fmt.Errorf("unterminated literal at %d", i)
			}
			out = append(out, "'"+b.String()) // a leading quote marks a literal
			i = j + 1
		default:
			j := i
			for j < len(s) && (s[j] == '_' || s[j] == '.' || s[j] >= 'a' && s[j] <= 'z' || s[j] >= 'A' && s[j] <= 'Z' || s[j] >= '0' && s[j] <= '9') {
				j++
			}
			if j == i {
				return nil, fmt.Errorf("unexpected %q at %d", c, i)
			}
			out = append(out, s[i:j])
			i = j
		}
	}
	return out, nil
}

// evalSQL evaluates the boolean predicate pred on row.
func evalSQL(pred string, row map[string]string) (bool, error) {
	toks, err := tokenizeSQL(pred)
	if err != nil {
		return false, err
	}
	e := &sqlEval{toks: toks}
	v, err := e.or(row)
	if err == nil && e.pos != len(toks) {
		err = fmt.Errorf("trailing %v", toks[e.pos:])
	}
	return v, err
}

func (e *sqlEval) peek() string {
	if e.pos < len(e.toks) {
		return e.toks[e.pos]
	}
	return ""
}

func (e *sqlEval) eat(want string) error {
	if e.peek() != want {
		return fmt.Errorf("want %q, got %q at token %d", want, e.peek(), e.pos)
	}
	e.pos++
	return nil
}

func (e *sqlEval) or(row map[string]string) (bool, error) {
	v, err := e.and(row)
	for err == nil && e.peek() == "OR" {
		e.pos++
		var r bool
		r, err = e.and(row)
		v = v || r
	}
	return v, err
}

func (e *sqlEval) and(row map[string]string) (bool, error) {
	v, err := e.unary(row)
	for err == nil && e.peek() == "AND" {
		e.pos++
		var r bool
		r, err = e.unary(row)
		v = v && r
	}
	return v, err
}

// keyNotIn reads the rest of arrayExists(k -> NOT has([...], k), mapKeys(LogAttributes)):
// whether the row has a key that is not in the list.
func (e *sqlEval) keyNotIn(row map[string]string) (bool, error) {
	for _, t := range []string{"NOT", "has", "(", "["} {
		if err := e.eat(t); err != nil {
			return false, err
		}
	}
	var list []string
	for strings.HasPrefix(e.peek(), "'") {
		list = append(list, e.peek()[1:])
		e.pos++
		if e.peek() == "," {
			e.pos++
		}
	}
	for _, t := range []string{"]", ",", "k", ")", ",", "mapKeys", "(", "LogAttributes", ")", ")"} {
		if err := e.eat(t); err != nil {
			return false, err
		}
	}
	for k := range row {
		if !slices.Contains(list, k) {
			return true, nil
		}
	}
	return false, nil
}

func (e *sqlEval) unary(row map[string]string) (bool, error) {
	switch e.peek() {
	case "NOT":
		e.pos++
		v, err := e.unary(row)
		return !v, err
	case "(":
		e.pos++
		v, err := e.or(row)
		if err == nil {
			err = e.eat(")")
		}
		return v, err
	case "arrayMap":
		// arrayMap(v -> <predicate>, [<term>])[1]: v is bound to the term in the
		// predicate, as a name for a value computed once.
		return e.arrayMap(row)
	case "arrayExists":
		// arrayExists(k -> startsWith(k, '<prefix>'), mapKeys(LogAttributes)), or
		// arrayExists(k -> NOT has(['<key>', ...], k), mapKeys(LogAttributes))
		for _, t := range []string{"arrayExists", "(", "k", "->"} {
			if err := e.eat(t); err != nil {
				return false, err
			}
		}
		if e.peek() == "NOT" {
			return e.keyNotIn(row)
		}
		for _, t := range []string{"startsWith", "(", "k", ","} {
			if err := e.eat(t); err != nil {
				return false, err
			}
		}
		prefix := e.peek()
		if !strings.HasPrefix(prefix, "'") {
			return false, fmt.Errorf("want a prefix literal, got %q", prefix)
		}
		e.pos++
		for _, t := range []string{")", ",", "mapKeys", "(", "LogAttributes", ")", ")"} {
			if err := e.eat(t); err != nil {
				return false, err
			}
		}
		for k := range row {
			if strings.HasPrefix(k, prefix[1:]) {
				return true, nil
			}
		}
		return false, nil
	case "endsWith":
		// endsWith(<term>, '<suffix>')
		for _, t := range []string{"endsWith", "("} {
			if err := e.eat(t); err != nil {
				return false, err
			}
		}
		v, err := e.term(row)
		if err == nil {
			err = e.eat(",")
		}
		var suffix string
		if err == nil {
			suffix, err = e.term(row)
		}
		if err == nil {
			err = e.eat(")")
		}
		return err == nil && strings.HasSuffix(v, suffix), err
	case "match":
		// match(<term>, '<re2 pattern>'): ClickHouse's match is RE2, as Go's regexp.
		for _, t := range []string{"match", "("} {
			if err := e.eat(t); err != nil {
				return false, err
			}
		}
		v, err := e.term(row)
		if err == nil {
			err = e.eat(",")
		}
		pat := e.peek()
		if err == nil && !strings.HasPrefix(pat, "'") {
			err = fmt.Errorf("want a pattern literal, got %q", pat)
		}
		if err != nil {
			return false, err
		}
		e.pos++
		re, rerr := regexp.Compile(pat[1:])
		if rerr != nil {
			return false, rerr
		}
		return re.MatchString(v), e.eat(")")
	case "has":
		// has(splitByChar('<sep>', <term>), '<element>'): the marker test.
		for _, t := range []string{"has", "(", "splitByChar", "("} {
			if err := e.eat(t); err != nil {
				return false, err
			}
		}
		sep, err := e.term(row)
		if err == nil {
			err = e.eat(",")
		}
		var list, elem string
		if err == nil {
			list, err = e.term(row)
		}
		for _, t := range []string{")", ","} {
			if err == nil {
				err = e.eat(t)
			}
		}
		if err == nil {
			elem, err = e.term(row)
		}
		if err == nil {
			err = e.eat(")")
		}
		if err != nil || len(sep) != 1 {
			return false, fmt.Errorf("has(splitByChar(...)): %v (separator %q)", err, sep)
		}
		return slices.Contains(strings.Split(list, sep), elem), nil
	}
	left, err := e.term(row)
	if err != nil {
		return false, err
	}
	negate := false
	if e.peek() == "NOT" && e.pos+1 < len(e.toks) && e.toks[e.pos+1] == "IN" {
		negate = true
		e.pos++
	}
	switch op := e.peek(); {
	case !negate && (op == "=" || op == "!="):
		e.pos++
		right, err := e.term(row)
		return (left == right) == (op == "="), err
	case op == "IN":
		e.pos++
		if err := e.eat("("); err != nil {
			return false, err
		}
		var set []string
		for {
			v, err := e.term(row)
			if err != nil {
				return false, err
			}
			set = append(set, v)
			if e.peek() != "," {
				break
			}
			e.pos++
		}
		return slices.Contains(set, left) != negate, e.eat(")")
	}
	return false, fmt.Errorf("want a comparison, got %q at token %d", e.peek(), e.pos)
}

// term is a string: a literal, or LogAttributes['k'] (the empty string when
// the key is absent).
func (e *sqlEval) term(row map[string]string) (string, error) {
	t := e.peek()
	if strings.HasPrefix(t, "'") {
		e.pos++
		return t[1:], nil
	}
	if t != "" && t[0] >= '0' && t[0] <= '9' { // a number, as the text it compares to
		e.pos++
		return t, nil
	}
	if v, ok := e.env[t]; ok {
		e.pos++
		return v, nil
	}
	switch t {
	case "if", "multiIf":
		return e.conditional(row)
	case "extract", "replaceRegexpOne", "replaceRegexpAll", "decodeURLComponent", "lower", "replaceAll", "SHA256", "substring", "base64URLEncode":
		return e.function(row)
	}
	if t == "concat" || t == "position" {
		e.pos++
		if err := e.eat("("); err != nil {
			return "", err
		}
		var args []string
		for {
			a, err := e.term(row)
			if err != nil {
				return "", err
			}
			args = append(args, a)
			if e.peek() != "," {
				break
			}
			e.pos++
		}
		if err := e.eat(")"); err != nil {
			return "", err
		}
		if t == "concat" {
			return strings.Join(args, ""), nil
		}
		if len(args) != 2 {
			return "", fmt.Errorf("position takes a haystack and a needle")
		}
		return strconv.Itoa(strings.Index(args[0], args[1]) + 1), nil // 0 when absent, as ClickHouse
	}
	for _, w := range []string{"LogAttributes", "["} {
		if err := e.eat(w); err != nil {
			return "", err
		}
	}
	k := e.peek()
	if !strings.HasPrefix(k, "'") {
		return "", fmt.Errorf("want a key literal, got %q", k)
	}
	e.pos++
	return row[k[1:]], e.eat("]")
}

// countIfOf returns the predicate of the countIf column named alias in query.
func countIfOf(t *testing.T, query, alias string) string {
	t.Helper()
	end := strings.Index(query, ") AS "+alias+",")
	if end < 0 {
		end = strings.Index(query, ") AS "+alias+"\n")
	}
	if end < 0 {
		t.Fatalf("no column %s", alias)
	}
	start := strings.LastIndex(query[:end], "countIf(")
	if start < 0 {
		t.Fatalf("column %s is not a countIf", alias)
	}
	return query[start+len("countIf(") : end]
}

// rowOf is a record's attributes as krateo_audit stores them: a string map.
func rowOf(attrs []attribute.KeyValue) map[string]string {
	row := map[string]string{}
	for _, kv := range attrs {
		row[string(kv.Key)] = kv.Value.Emit()
	}
	return row
}

// The evaluator itself reads the operators it claims to (positive and
// negative controls), so a green arm below is not an evaluator that says yes.
func TestSQLEval_Controls(t *testing.T) {
	row := map[string]string{"a": "x", "p.q": "1", "m": "verb,preview"}
	for pred, want := range map[string]bool{
		"LogAttributes['a'] NOT IN ('', 'x')":                                     false,
		"arrayExists(k -> NOT has(['a', 'p.q', 'm'], k), mapKeys(LogAttributes))": false,
		"arrayExists(k -> NOT has(['a', 'm'], k), mapKeys(LogAttributes))":        true,
		"LogAttributes['a'] NOT IN ('', 'y')":                                     true,
		"LogAttributes['b'] NOT IN ('', 'y')":                                     false,
		"has(splitByChar(',', LogAttributes['m']), 'preview')":                    true,
		"has(splitByChar(',', LogAttributes['m']), 'actor')":                      false,
		"has(splitByChar(',', LogAttributes['b']), 'actor')":                      false,
		"NOT has(splitByChar(',', LogAttributes['m']), 'verb')":                   false,
		"LogAttributes['a'] = 'x'":                                                true,
		"LogAttributes['a'] = 'y'":                                                false,
		"LogAttributes['a'] != 'x'":                                               false,
		"LogAttributes['b'] = ''":                                                 true,
		"LogAttributes['a'] IN ('y', 'x')":                                        true,
		"LogAttributes['a'] IN ('y', 'z')":                                        false,
		"NOT (LogAttributes['a'] = 'x')":                                          false,
		"LogAttributes['a'] = 'x' AND LogAttributes['b'] != ''":                   false,
		"LogAttributes['a'] = 'y' OR LogAttributes['b'] = ''":                     true,
		"arrayExists(k -> startsWith(k, 'p.'), mapKeys(LogAttributes))":           true,
		"arrayExists(k -> startsWith(k, 'z.'), mapKeys(LogAttributes))":           false,
		`LogAttributes['a'] = 'it\'s'`:                                            false,
	} {
		got, err := evalSQL(pred, row)
		if err != nil || got != want {
			t.Errorf("%s = %v, %v; want %v", pred, got, err, want)
		}
	}
	for _, unimplemented := range []string{"length(LogAttributes['a']) = 1", "LogAttributes['a'] NOT = 'x'", "has(splitByChar(', ', LogAttributes['m']), 'verb')"} {
		if _, err := evalSQL(unimplemented, row); err == nil {
			t.Errorf("the evaluator accepted SQL it does not implement: %s", unimplemented)
		}
	}
}

// Every condition's SQL means what audit.Holds means: executed on fixture
// rows that make each condition true and false, it decides as Holds does.
func TestConditionSQL_MeansWhatHoldsMeans(t *testing.T) {
	s := attribute.String
	rows := [][]attribute.KeyValue{
		{s(audit.KeyOutcome, audit.OutcomeDenied)},
		{s(audit.KeyOutcome, audit.OutcomeSuccess)},
		{s(audit.KeyOutcome, audit.OutcomeFailure)},
		{s(audit.KeyLegacyOutcome, audit.OutcomeDenied)}, // the v0.3 key alone is not krateo.audit.outcome
		// v0.14.0: kept_existing_value, and another reason beside a denied outcome.
		{s(audit.KeyOutcome, audit.OutcomeDenied), s(audit.KeyDenialReason, audit.DenialReasonKeptExistingValue)},
		{s(audit.KeyOutcome, audit.OutcomeDenied), s(audit.KeyDenialReason, audit.DenialReasonKeptResourcePolicy)},
		// v0.15.0: the public class and another, and audience_not_allowed.
		{s(audit.KeyActorClass, string(audit.ClassPublic))},
		{s(audit.KeyActorClass, string(audit.ClassHuman))},
		{s(audit.KeyOutcome, audit.OutcomeDenied), s(audit.KeyDenialReason, audit.DenialReasonAudienceNotAllowed)},
		{s(audit.KeyDenialReason, audit.DenialReasonAudienceNotAllowed)},
		{s(audit.KeyVerb, "delete")},
		{s(audit.KeyVerb, "get")},
		{s(audit.KeyVerb, "post")},
		{s(audit.KeyHTTPMethod, "_OTHER")},
		{s(audit.KeyHTTPMethod, "POST")},
		{s(audit.KeyNamespace, "example-ns")},
		{s(audit.KeyObjectResource, "pods")},
		{s(audit.KeyServerAddress, "api.example.com")},
		{s(audit.KeyCauseUID, "uid-c")},
		{s(audit.KeyCauseName, "example-composition"), s(audit.KeyOutcome, audit.OutcomeDenied)},
		{s(audit.KeyOnBehalfOf, "example-user")},
		{attribute.StringSlice(audit.KeyDelegation, []string{"agent:example-agent"})},
		{s(audit.KeyImpersonatedUser, "example-user")},
		{attribute.StringSlice(audit.KeyImpersonatedRoles, []string{"example-group"})},
		{},
	}
	// Every verb the schema names, and every method: the write and
	// method_other conditions decide on each value.
	for _, k := range []string{audit.KeyVerb, audit.KeyHTTPMethod, audit.KeyOutcome} {
		spec, _ := audit.LookupKey(k)
		for _, v := range spec.Values {
			rows = append(rows, []attribute.KeyValue{s(k, v)})
		}
	}
	// v0.25.0: every group action, every phase of a change, every outcome (the
	// outcome_phase_conflict condition decides on the outcome and the phase),
	// and every refusal before the group is known.
	for _, v := range audit.GroupActions() {
		rows = append(rows, []attribute.KeyValue{s(audit.KeyAction, v)})
	}
	// v0.30.0: the comparison, a refused and a successful group read, and a RESTAction named.
	rows = append(rows,
		[]attribute.KeyValue{s(audit.KeyAction, audit.ActionAuditCompare)},
		[]attribute.KeyValue{s(audit.KeyAction, audit.ActionAuditCompare), s(audit.KeyOutcome, audit.OutcomeSuccess)},
		[]attribute.KeyValue{s(audit.KeyAction, audit.ActionAuditCompare), s(audit.KeyOutcome, audit.OutcomeFailure)},
		[]attribute.KeyValue{s(audit.KeyAction, audit.ActionAuditCompare), s(audit.KeyOutcome, audit.OutcomeSuccess), s(audit.KeyCompareNotComparableReason, "events_off")},
		[]attribute.KeyValue{s(audit.KeyAction, audit.ActionAuditCompare), s(audit.KeyOutcome, audit.OutcomeFailure), s(audit.KeyCompareNotComparableReason, "events_off")},
		[]attribute.KeyValue{s(audit.KeyOutcome, audit.OutcomeSuccess), s(audit.KeyCompareNotComparableReason, "events_off")},
		[]attribute.KeyValue{s(audit.KeyAction, audit.ActionCampaignDecide)},
		[]attribute.KeyValue{s(audit.KeyAction, audit.ActionAuthnUsernameLookup)},
		[]attribute.KeyValue{s(audit.KeyAction, audit.ActionAuthnUsernameLookup), s(audit.KeyOutcome, audit.OutcomeSuccess)},
		[]attribute.KeyValue{s(audit.KeyAction, audit.ActionAuthnUsernameLookup), s(audit.KeyOutcome, audit.OutcomeDenied)},
		[]attribute.KeyValue{s(audit.KeyAction, audit.ActionAuthnUsernameLookup), s(audit.KeyOutcome, audit.OutcomeSuccess), attribute.Int64(audit.KeyLookupNamesFound, 2)},
		[]attribute.KeyValue{s(audit.KeyAction, audit.ActionAuthnUsernameLookup), s(audit.KeyOutcome, audit.OutcomeSuccess), attribute.Int64(audit.KeyLookupNamesFound, 0)},
		[]attribute.KeyValue{s(audit.KeyAction, audit.ActionAuthnUsernameLookup), s(audit.KeyOutcome, audit.OutcomeDenied), attribute.Int64(audit.KeyLookupNamesFound, 2)},
		[]attribute.KeyValue{s(audit.KeyAction, audit.ActionAuthnLogout)},
		[]attribute.KeyValue{s(audit.KeyAction, audit.ActionAuthnLogout), s(audit.KeyOutcome, audit.OutcomeSuccess)},
		[]attribute.KeyValue{s(audit.KeyAction, audit.ActionAuthnLogout), s(audit.KeyOutcome, audit.OutcomeFailure)},
		[]attribute.KeyValue{s(audit.KeyAction, audit.ActionAuthnLogout), s(audit.KeyOutcome, audit.OutcomeDenied)},
		[]attribute.KeyValue{s(audit.KeyAction, audit.ActionAuthnLogout), s(audit.KeyOutcome, audit.OutcomeSuccess), s(audit.KeyActorClass, "human")},
		[]attribute.KeyValue{s(audit.KeyAction, audit.ActionAuthnLogout), s(audit.KeyOutcome, audit.OutcomeSuccess), s(audit.KeyActorClass, "service")},
		[]attribute.KeyValue{s(audit.KeyAction, audit.ActionAuthnLogout), s(audit.KeyOutcome, audit.OutcomeDenied), s(audit.KeyActorClass, "service")},
		[]attribute.KeyValue{s(audit.KeyAction, audit.ActionAuthnSessionEnd), s(audit.KeyOutcome, audit.OutcomeSuccess)},
		[]attribute.KeyValue{s(audit.KeyAction, audit.ActionAuthnSessionEnd), s(audit.KeyOutcome, audit.OutcomeFailure)},
		[]attribute.KeyValue{s(audit.KeyAction, audit.ActionAuthnSessionUnblock), s(audit.KeyOutcome, audit.OutcomeSuccess)},
		[]attribute.KeyValue{s(audit.KeyAction, audit.ActionAccessMarkSet)},
		[]attribute.KeyValue{s(audit.KeyAction, audit.ActionAccessMarkRemove)},
		[]attribute.KeyValue{s(audit.KeyAction, audit.ActionCampaignDecide), s(audit.KeyReviewDecidedBy, "person"), s(audit.KeyActorClass, "human")},
		[]attribute.KeyValue{s(audit.KeyAction, audit.ActionCampaignDecide), s(audit.KeyReviewDecidedBy, "person"), s(audit.KeyActorClass, "controller")},
		[]attribute.KeyValue{s(audit.KeyAction, audit.ActionCampaignDecide), s(audit.KeyReviewDecidedBy, "deadline"), s(audit.KeyActorClass, "controller")},
		[]attribute.KeyValue{s(audit.KeyAction, audit.ActionCampaignDecide), s(audit.KeyReviewDecidedBy, "deadline"), s(audit.KeyActorClass, "human")},
		[]attribute.KeyValue{s(audit.KeyAction, audit.ActionCampaignDecide), s(audit.KeyReviewDecidedBy, "person_unattested"), s(audit.KeyActorClass, "human")},
		[]attribute.KeyValue{s(audit.KeyAction, audit.ActionCampaignDecide), s(audit.KeyReviewDecidedBy, "person_unattested"), s(audit.KeyActorClass, "controller")},
		[]attribute.KeyValue{s(audit.KeyAction, audit.ActionCampaignDecide), s(audit.KeyReviewDecidedBy, "person")},
		[]attribute.KeyValue{s(audit.KeyAction, audit.ActionCampaignDecide), s(audit.KeyActorClass, "human")},
		[]attribute.KeyValue{s(audit.KeyReviewDecidedBy, "person"), s(audit.KeyActorClass, "controller")},
		[]attribute.KeyValue{s(audit.KeyAction, audit.ActionCampaignDecide), s(audit.KeyReviewDecidedBy, "person")},
		[]attribute.KeyValue{s(audit.KeyAction, audit.ActionCampaignDecide), s(audit.KeyReviewDecidedBy, "deadline")},
		[]attribute.KeyValue{s(audit.KeyAction, audit.ActionCampaignDecide), s(audit.KeyReviewDecidedBy, "person_unattested")},
		[]attribute.KeyValue{s(audit.KeyReviewDecidedBy, "person")},
		[]attribute.KeyValue{s(audit.KeyReviewDecidedBy, "deadline")},
		[]attribute.KeyValue{s(audit.KeyAction, audit.ActionCampaignDecide), s(audit.KeyReviewSubjectKind, "User")},
		[]attribute.KeyValue{s(audit.KeyAction, audit.ActionCampaignDecide), s(audit.KeyReviewSubjectKind, "User"), s(audit.KeyAffectedUser, "a"), s(audit.KeyReviewSubjectName, "a")},
		[]attribute.KeyValue{s(audit.KeyAction, audit.ActionCampaignDecide), s(audit.KeyReviewSubjectKind, "User"), s(audit.KeyAffectedUser, "a"), s(audit.KeyReviewSubjectName, "b")},
		[]attribute.KeyValue{s(audit.KeyAction, audit.ActionCampaignDecide), s(audit.KeyReviewSubjectKind, "User"), s(audit.KeyAffectedUser, "a")},
		[]attribute.KeyValue{s(audit.KeyAction, audit.ActionCampaignDecide), s(audit.KeyReviewSubjectKind, "Group")},
		[]attribute.KeyValue{s(audit.KeyAction, audit.ActionCampaignDecide), s(audit.KeyReviewSubjectKind, "Group"), s(audit.KeyAffectedUser, "a")},
		[]attribute.KeyValue{s(audit.KeyAction, audit.ActionCampaignDecide), s(audit.KeyReviewSubjectKind, "ServiceAccount")},
		[]attribute.KeyValue{s(audit.KeyAction, audit.ActionCampaignDecide), s(audit.KeyReviewSubjectKind, "Robot")},
		[]attribute.KeyValue{s(audit.KeyAction, audit.ActionCampaignDecide)},
		[]attribute.KeyValue{s(audit.KeyReviewSubjectKind, "Group"), s(audit.KeyAffectedUser, "a")},
		[]attribute.KeyValue{s(audit.KeyAction, audit.ActionGroupRead), s(audit.KeyOutcome, audit.OutcomeDenied)},
		[]attribute.KeyValue{s(audit.KeyAction, audit.ActionGroupRead), s(audit.KeyOutcome, audit.OutcomeSuccess)},
		[]attribute.KeyValue{s(audit.KeyAction, audit.ActionGroupRead)},
		[]attribute.KeyValue{s(audit.KeyRESTActionName, "example-restaction")},
		[]attribute.KeyValue{s(audit.KeyRESTActionName, "example-restaction"), s(audit.KeyRESTActionNamespace, "example-ns")})
	for _, v := range audit.ReasonsExcusingPerson() {
		rows = append(rows, []attribute.KeyValue{s(audit.KeyDenialReason, v)},
			[]attribute.KeyValue{s(audit.KeyAction, audit.ActionGroupDelete), s(audit.KeyDenialReason, v)},
			[]attribute.KeyValue{s(audit.KeyAction, audit.ActionMembershipJoin), s(audit.KeyDenialReason, v)})
	}
	for _, ph := range []string{"", audit.RecordPhaseIntent, audit.RecordPhaseResult, audit.RecordPhaseRequest} {
		for _, o := range []string{"", audit.OutcomeSuccess, audit.OutcomeUnknown, audit.OutcomeDenied} {
			var row []attribute.KeyValue
			if ph != "" {
				row = append(row, s(audit.KeyRecordPhase, ph))
			}
			if o != "" {
				row = append(row, s(audit.KeyOutcome, o))
			}
			rows = append(rows, row, append(slices.Clone(row), s(audit.KeyAction, audit.ActionGroupDelete)))
		}
	}
	// v0.26.0: each sign-in reason alone, on each of the eight actions and on
	// others (caller_known, bad_credentials, policy_refused and
	// sign_in_reason_off_action decide on the reason and the action), and the
	// keys of a summary of repeated attempts alone and together (individual
	// and repeated decide on the presence of any of them).
	for _, v := range append(audit.SignInReasons(), audit.DenialReasonSubjectTokenInvalid, audit.DenialReasonSubjectTokenExpired, audit.DenialReasonGroupNotAllowed, "") {
		rows = append(rows, []attribute.KeyValue{s(audit.KeyDenialReason, v)})
		for _, a := range append(audit.SignInActions(), "call", "authn.delegate", "authn.login", "") {
			rows = append(rows, []attribute.KeyValue{s(audit.KeyAction, a), s(audit.KeyDenialReason, v)})
		}
	}
	for _, a := range audit.SignInActions() {
		rows = append(rows, []attribute.KeyValue{s(audit.KeyAction, a)})
	}
	repeated := []attribute.KeyValue{attribute.Int64(audit.KeyRepeatedCount, 3), attribute.Int64(audit.KeyRepeatedFirstTime, 100), attribute.Int64(audit.KeyRepeatedLastTime, 200)}
	for i, kv := range repeated {
		rows = append(rows, []attribute.KeyValue{kv}, []attribute.KeyValue{kv, s(audit.KeyDenialReason, audit.DenialReasonBadCredentials)},
			[]attribute.KeyValue{repeated[i], repeated[(i+1)%3]})
	}
	// methods_allowed also decides on the repeated keys, beside a login action.
	for _, a := range audit.MethodsActions() {
		rows = append(rows, []attribute.KeyValue{s(audit.KeyAction, a), repeated[0]},
			[]attribute.KeyValue{s(audit.KeyAction, a), s(audit.KeyDenialReason, audit.DenialReasonSignInMethodNotAllowed)})
	}
	rows = append(rows, repeated, append(slices.Clone(repeated), s(audit.KeyOutcome, audit.OutcomeDenied)),
		[]attribute.KeyValue{s("krateo.audit.repeated", "x")}) // a key that only shares a part of the prefix is no repeated key
	for _, v := range append([]string{audit.ActionMembershipJoin, audit.ActionMembershipLeave, "call"}, audit.CRMActions()...) {
		rows = append(rows, []attribute.KeyValue{s(audit.KeyAction, v)})
	}
	// Every denial reason of grant_unread, and ones that are not.
	for _, v := range append([]string{audit.DenialReasonDelegationRefused, audit.DenialReasonSubjectInvalid, audit.DenialReasonGrantNotActive}, audit.GrantUnreadReasons()...) {
		rows = append(rows, []attribute.KeyValue{s(audit.KeyDenialReason, v)})
	}
	// Every action and phase pam declares, alone and together: the pam
	// conditions decide on the phase and the action.
	for _, v := range []string{audit.ActionPAMRequest, audit.ActionPAMStream, audit.ActionPAMReplay} {
		rows = append(rows, []attribute.KeyValue{s(audit.KeyAction, v)})
	}
	for _, v := range []string{audit.RecordPhaseRequest, audit.RecordPhaseOpen, audit.RecordPhaseClose} {
		rows = append(rows, []attribute.KeyValue{s(audit.KeyRecordPhase, v)})
	}
	rows = append(rows, []attribute.KeyValue{s(audit.KeyAction, audit.ActionPAMStream), s(audit.KeyRecordPhase, audit.RecordPhaseOpen)})
	// pam's conditions on a close, a replay and a request, each outcome, and
	// the recording's key: the answered, served, stored and extension rules.
	for _, o := range []string{audit.OutcomeSuccess, audit.OutcomeFailure, audit.OutcomeDenied} {
		for _, sr := range []string{"exec", "attach", "portforward", "log"} {
			for _, capture := range []string{"", "complete", "failed"} {
				row := []attribute.KeyValue{s(audit.KeyAction, audit.ActionPAMStream), s(audit.KeyRecordPhase, audit.RecordPhaseClose), s(audit.KeyOutcome, o), s(audit.KeyObjectSubresource, sr)}
				if capture != "" {
					row = append(row, s(audit.KeyContentCapture, capture))
				}
				rows = append(rows, row)
			}
			for _, key := range []string{"a.cast", "a.pfwd"} {
				rows = append(rows, []attribute.KeyValue{s(audit.KeyObjectSubresource, sr), s(audit.KeyContentObjectKey, key)})
			}
			rows = append(rows, []attribute.KeyValue{s(audit.KeyAction, audit.ActionPAMRequest), s(audit.KeyObjectSubresource, sr), s(audit.KeyOutcome, o)})
		}
		rows = append(rows, []attribute.KeyValue{s(audit.KeyAction, audit.ActionPAMReplay), s(audit.KeyOutcome, o)})
	}
	// pam_stream_target decides on the verb of a pam.stream.
	for _, v := range []string{"watch", "create", "get"} {
		rows = append(rows, []attribute.KeyValue{s(audit.KeyAction, audit.ActionPAMStream), s(audit.KeyVerb, v)})
	}
	for _, sr := range []string{"exec", "attach", "portforward", "log", "status"} {
		rows = append(rows, []attribute.KeyValue{s(audit.KeyObjectSubresource, sr)},
			[]attribute.KeyValue{s(audit.KeyObjectSubresource, sr), s(audit.KeyRecordPhase, audit.RecordPhaseClose)},
			[]attribute.KeyValue{s(audit.KeyObjectSubresource, sr), s(audit.KeyAction, audit.ActionPAMStream)})
	}
	for _, c := range []string{"complete", "terminated_at_cap", "failed"} {
		rows = append(rows, []attribute.KeyValue{s(audit.KeyContentCapture, c)})
	}
	// pam's path, status, verb, digest and delegation conditions (v0.19.0).
	const base = "/api/v1/namespaces/ns/pods/p"
	obj := []attribute.KeyValue{s(audit.KeyNamespace, "ns"), s(audit.KeyObjectResource, "pods"), s(audit.KeyObjectName, "p")}
	for _, sub := range []string{"exec", "attach", "portforward", "log", "status", ""} {
		for _, path := range []string{base, base + "/exec", base + "/log", "/apis/g/v1/namespaces/ns/pods/p/attach", "/api/v1/pods/p/portforward", "/api/v1/namespaces/ns/configmaps/exec", "/", ""} {
			row := append([]attribute.KeyValue{}, obj...)
			if sub != "" {
				row = append(row, s(audit.KeyObjectSubresource, sub))
			}
			if path != "" {
				row = append(row, s(audit.KeyURLPath, path))
			}
			rows = append(rows, row, append(append([]attribute.KeyValue{}, row...), s(audit.KeyVerb, "watch")))
		}
	}
	rows = append(rows,
		[]attribute.KeyValue{s(audit.KeyURLPath, base), s(audit.KeyObjectResource, "pods"), s(audit.KeyObjectSubresource, "status")},
		[]attribute.KeyValue{s(audit.KeyURLPath, base), s(audit.KeyObjectResource, "pods"), s(audit.KeyNamespace, "other")},
		[]attribute.KeyValue{s(audit.KeyURLPath, "/api/v1/namespaces/ns"), s(audit.KeyObjectResource, "namespaces"), s(audit.KeyObjectName, "ns"), s(audit.KeyNamespace, "ns")},
		[]attribute.KeyValue{s(audit.KeyURLPath, base), s(audit.KeyObjectResource, "pods"), s(audit.KeyObjectName, "p")},
		[]attribute.KeyValue{s(audit.KeyURLPath, base), s(audit.KeyObjectResource, "pods"), s(audit.KeyObjectName, "x")},
		[]attribute.KeyValue{s(audit.KeyURLPath, base+"/status"), s(audit.KeyObjectResource, "pods"), s(audit.KeyObjectName, "p"), s(audit.KeyObjectSubresource, "status")},
	)
	// The derivation of an object from url.path (third review): spellings of a
	// path against the objects a record may name, by action and verb.
	pods := []attribute.KeyValue{s(audit.KeyNamespace, "ns"), s(audit.KeyObjectResource, "pods"), s(audit.KeyObjectName, "p")}
	objects := [][]attribute.KeyValue{nil, pods, append(append([]attribute.KeyValue{}, pods...), s(audit.KeyObjectSubresource, "exec")),
		append(append([]attribute.KeyValue{}, pods...), s(audit.KeyObjectSubresource, "log")),
		append(append([]attribute.KeyValue{}, pods...), s(audit.KeyObjectSubresource, "proxy")),
		{s(audit.KeyNamespace, "ns"), s(audit.KeyObjectResource, "pods")},
		{s(audit.KeyNamespace, "ns"), s(audit.KeyObjectResource, "pods"), s(audit.KeyObjectName, "x")},
		{s(audit.KeyObjectResource, "namespaces"), s(audit.KeyObjectName, "ns")},
		{s(audit.KeyNamespace, "ns"), s(audit.KeyObjectResource, "namespaces"), s(audit.KeyObjectName, "ns"), s(audit.KeyObjectSubresource, "status")},
		{s(audit.KeyObjectResource, "nodes"), s(audit.KeyObjectName, "n1"), s(audit.KeyObjectSubresource, "proxy")}}
	for _, path := range []string{
		"/api/v1/namespaces/ns/pods/p", "/api/v1/namespaces/ns/pods/p/", "/api/v1/namespaces/ns/pods/p//exec", "/api/v1/namespaces/ns/pods/p/exec/",
		"/k8s/c1/api/v1/namespaces/ns/pods/p/exec", "/api/v1/namespaces/ns/pods/p/%65xec", "/api/v1/namespaces/ns/pods/p/log", "/api/v1/namespaces/ns/pods/p/proxy/x/y",
		"/api/v1/namespaces/ns/pods", "/api/v1/watch/namespaces/ns/pods", "/api/v1/proxy/namespaces/ns/pods/p/exec", "/api/v1/watch", "/apis/apps/v1/namespaces/ns/deployments/d/scale",
		"/api/v1/namespaces/ns", "/api/v1/namespaces/ns/status", "/api/v1/namespaces/ns/finalize/x", "/api/v1/namespaces", "/api/v1/nodes/n1/proxy/stats", "/api/v1/nodes/n1",
		"/api/v1/namespaces/ns/pods/p/EXEC", "/api/v1/namespaces/ns/pods/exec", "/sessions/x/replay", "/", "/api", "/api/api/v1/namespaces/ns/pods", "/api/v1/namespaces/ns/exec",
	} {
		for _, obj := range objects {
			for _, av := range [][]attribute.KeyValue{nil, {s(audit.KeyAction, audit.ActionPAMRequest), s(audit.KeyVerb, "get")}, {s(audit.KeyAction, audit.ActionPAMStream), s(audit.KeyVerb, "get")},
				{s(audit.KeyAction, audit.ActionPAMStream), s(audit.KeyVerb, "watch")}, {s(audit.KeyAction, audit.ActionPAMRequest), s(audit.KeyVerb, "list")}, {s(audit.KeyAction, audit.ActionPAMReplay)}} {
				row := append(append([]attribute.KeyValue{s(audit.KeyURLPath, path)}, obj...), av...)
				rows = append(rows, row)
			}
		}
	}
	// What an action may be: a request is never a watch, a replay is a read, and
	// a replay's path carries its own session id (third review, L1).
	const sidA, sidB = "00000000-0000-4000-8000-0000000000aa", "00000000-0000-4000-8000-0000000000BB"
	for _, a := range []string{audit.ActionPAMRequest, audit.ActionPAMStream, audit.ActionPAMReplay} {
		for _, m := range []string{"GET", "POST", "HEAD"} {
			for _, v := range []string{"get", "watch", "create", "list"} {
				rows = append(rows, []attribute.KeyValue{s(audit.KeyAction, a), s(audit.KeyHTTPMethod, m), s(audit.KeyVerb, v)})
			}
		}
		for _, sid := range []string{"", sidA, "(not a uuid"} {
			for _, path := range []string{"", "/sessions/" + sidA + "/replay", "/sessions/" + strings.ToUpper(sidA) + "/replay", "/sessions/" + sidB + "/replay",
				"/sessions/" + sidA + "/x/" + sidB, "/sessions/x/replay", "/api/v1/namespaces/ns/pods/p"} {
				row := []attribute.KeyValue{s(audit.KeyAction, a)}
				if sid != "" {
					row = append(row, s(audit.KeyPAMSessionID, sid))
				}
				if path != "" {
					row = append(row, s(audit.KeyURLPath, path))
				}
				rows = append(rows, row)
			}
		}
	}
	// A stream's open record is opened by a protocol switch, or it was not.
	for _, sr := range []string{"exec", "portforward", "log", ""} {
		for _, ph := range []string{audit.RecordPhaseOpen, audit.RecordPhaseClose} {
			for _, st := range []int64{101, 200} {
				row := []attribute.KeyValue{s(audit.KeyAction, audit.ActionPAMStream), s(audit.KeyRecordPhase, ph), s(audit.KeyOutcome, audit.OutcomeSuccess), attribute.Int64(audit.KeyHTTPStatusCode, st)}
				if sr != "" {
					row = append(row, s(audit.KeyObjectSubresource, sr))
				}
				rows = append(rows, row)
			}
		}
	}
	for _, o := range []string{audit.OutcomeSuccess, audit.OutcomeFailure, audit.OutcomeDenied} {
		for _, st := range []int64{100, 101, 200, 399, 400, 404, 599, 600, 99, 0} {
			for _, a := range []string{"", audit.ActionPAMRequest, audit.ActionPAMStream} {
				row := []attribute.KeyValue{s(audit.KeyOutcome, o), attribute.Int64(audit.KeyHTTPStatusCode, st)}
				if a != "" {
					row = append(row, s(audit.KeyAction, a))
				}
				rows = append(rows, row)
			}
		}
	}
	rows = append(rows, []attribute.KeyValue{s(audit.KeyOutcome, audit.OutcomeSuccess)}, []attribute.KeyValue{attribute.Int64(audit.KeyHTTPStatusCode, 200)})
	for m := range audit.VerbsOfMethod() {
		for _, v := range []string{"get", "list", "watch", "create", "update", "patch", "delete", "deletecollection", "head", "post", "put", "options", "exec", "bogus"} {
			rows = append(rows, []attribute.KeyValue{s(audit.KeyHTTPMethod, m), s(audit.KeyVerb, v)})
		}
	}
	rows = append(rows, []attribute.KeyValue{s(audit.KeyHTTPMethod, "TRACE"), s(audit.KeyVerb, "get")}, []attribute.KeyValue{s(audit.KeyHTTPMethod, "GET")}, []attribute.KeyValue{s(audit.KeyVerb, "get")})
	for _, h := range append(audit.NullSHA256(), "0a08bb91090b111f15a045b6061bccc4d0b8488d85f99ba57d8632e17061c277") {
		for _, n := range []int64{0, 1, 4096} {
			rows = append(rows, []attribute.KeyValue{s(audit.KeyContentSHA256, h), attribute.Int64(audit.KeyContentBytesStdout, n)},
				[]attribute.KeyValue{s(audit.KeyContentSHA256, h), attribute.Int64(audit.KeyContentBytesForward, n), attribute.Int64(audit.KeyContentBytesStdin, 0)})
		}
		rows = append(rows, []attribute.KeyValue{s(audit.KeyContentSHA256, h)})
	}
	for _, r := range []string{audit.DenialReasonDelegationRefused, audit.DenialReasonGrantNotActive} {
		rows = append(rows, []attribute.KeyValue{s(audit.KeyDenialReason, r)}, []attribute.KeyValue{s(audit.KeyDenialReason, r), s(audit.KeyOnBehalfOf, "example-user")},
			[]attribute.KeyValue{s(audit.KeyDenialReason, r), attribute.StringSlice(audit.KeyDelegation, []string{"agent:a"})})
	}
	for _, o := range []string{audit.OutcomeDenied, audit.OutcomeSuccess} {
		rows = append(rows, []attribute.KeyValue{s(audit.KeyOutcome, o), s(audit.KeyRecordPhase, audit.RecordPhaseClose)}, []attribute.KeyValue{s(audit.KeyOutcome, o), s(audit.KeyRecordPhase, audit.RecordPhaseOpen)})
	}
	for _, sr := range []string{"exec", "attach", "portforward", "log", "status", "proxy"} {
		for _, v := range []string{"watch", "get", ""} {
			row := []attribute.KeyValue{s(audit.KeyAction, audit.ActionPAMStream), s(audit.KeyObjectSubresource, sr)}
			if v != "" {
				row = append(row, s(audit.KeyVerb, v))
			}
			rows = append(rows, row)
		}
	}
	rows = append(rows,
		[]attribute.KeyValue{s(audit.KeyRecordPhase, audit.RecordPhaseClose), s(audit.KeyObjectSubresource, "exec"), s(audit.KeyOutcome, audit.OutcomeSuccess), s(audit.KeyContentCapture, "complete")},
		[]attribute.KeyValue{s(audit.KeyRecordPhase, audit.RecordPhaseClose), s(audit.KeyObjectSubresource, "portforward"), s(audit.KeyOutcome, audit.OutcomeFailure), s(audit.KeyContentCapture, "terminated_at_cap")},
		[]attribute.KeyValue{s(audit.KeyRecordPhase, audit.RecordPhaseClose), s(audit.KeyObjectSubresource, "exec"), s(audit.KeyOutcome, audit.OutcomeSuccess), s(audit.KeyContentCapture, "failed")},
	)
	// A refusal before any stream existed, and another denial, on each shape that
	// the conditions governed by it read.
	for _, r := range []string{audit.DenialReasonSubresourceNotAllowed, audit.DenialReasonGrantNotActive, audit.DenialReasonPathNotCanonical} {
		for _, ph := range []string{audit.RecordPhaseRequest, audit.RecordPhaseOpen, audit.RecordPhaseClose} {
			for _, act := range []string{audit.ActionPAMStream, audit.ActionPAMRequest} {
				for _, sub := range []string{"exec", "proxy"} {
					rows = append(rows, []attribute.KeyValue{s(audit.KeyDenialReason, r), s(audit.KeyRecordPhase, ph), s(audit.KeyAction, act),
						s(audit.KeyObjectSubresource, sub), s(audit.KeyVerb, "create"), s(audit.KeyOutcome, audit.OutcomeDenied)})
				}
			}
		}
	}
	// A path that is canonical and one that is not (v0.22.0), on a record that
	// was answered, one that was denied for the reason, for another, and one
	// with no outcome, beside the object the path would derive.
	for _, path := range []string{"/api/v1/namespaces/ns/pods/p", "/api/v1/namespaces/ns/pods/p/", "/api/v1/namespaces/ns/pods/p//exec", "//api/v1/pods", "/api/v1/namespaces/ns/pods/./p",
		"/api/v1/namespaces/ns/pods/../p", "/api/v1/namespaces/ns/pods/p%2fexec", "/api/v1/namespaces/ns/pods/p%2Fexec", "/api/v1/namespaces/ns/pods/%2e%2E/p", "/api/v1/namespaces/ns/pods/%65xec",
		"/api/v1/namespaces/ns/pods/..p", "/api/v1/namespaces/ns/pods/p%252e", "/api/v1/proxy/namespaces/ns/pods/p/../x", "/api/v1/proxy/namespaces/ns/pods/p/x", "/apis/apps/v1/proxy/namespaces/ns/pods/p", "/api/v1/namespaces/ns/pods/p/proxy/x", "/healthz//x", "/", ""} {
		for _, o := range []string{"", audit.OutcomeSuccess, audit.OutcomeFailure, audit.OutcomeDenied} {
			for _, r := range []string{"", audit.DenialReasonPathNotCanonical, audit.DenialReasonGrantNotActive} {
				for _, obj := range [][]attribute.KeyValue{nil, pods, append(append([]attribute.KeyValue{}, pods...), s(audit.KeyObjectSubresource, "proxy")), append(append([]attribute.KeyValue{}, pods...), s(audit.KeyObjectSubresource, "status"))} {
					row := append(append([]attribute.KeyValue{s(audit.KeyURLPath, path)}, obj...), s(audit.KeyAction, audit.ActionPAMRequest), s(audit.KeyVerb, "get"))
					if o != "" {
						row = append(row, s(audit.KeyOutcome, o))
					}
					if r != "" {
						row = append(row, s(audit.KeyDenialReason, r))
					}
					rows = append(rows, row)
				}
			}
		}
	}
	// The grant exchange's approver: the action, then the outcome or the reason.
	for _, act := range []string{"", audit.ActionGrantExchange, audit.ActionTokenExchange, audit.ActionPAMRequest} {
		for _, o := range []string{"", audit.OutcomeSuccess, audit.OutcomeFailure, audit.OutcomeDenied} {
			for _, r := range []string{"", audit.DenialReasonGrantNotApproved, audit.DenialReasonGrantNotActive} {
				row := []attribute.KeyValue{}
				if act != "" {
					row = append(row, s(audit.KeyAction, act))
				}
				if o != "" {
					row = append(row, s(audit.KeyOutcome, o))
				}
				if r != "" {
					row = append(row, s(audit.KeyDenialReason, r))
				}
				rows = append(rows, row)
			}
		}
	}
	// v0.27.0: authn's reserved names and the identity provider's events: each
	// action, outcome and reason, with and without the actor's id and class and
	// the statement that nothing changed.
	for _, act := range append(append([]string{""}, audit.UsernameReservationActions()...), audit.IdentityProviderActions()...) {
		for _, o := range []string{"", audit.OutcomeSuccess, audit.OutcomeDenied, audit.OutcomeFailure} {
			for _, r := range []string{"", audit.DenialReasonNameInUse, audit.DenialReasonBadCredentials} {
				for _, extra := range [][]attribute.KeyValue{nil, {s(audit.KeyUserID, "example-id")}, {s(audit.KeyUserID, "example-id"), s(audit.KeyActorClass, "human")}, {attribute.Bool(audit.KeyNoChange, true)}} {
					row := slices.Clone(extra)
					if act != "" {
						row = append(row, s(audit.KeyAction, act))
					}
					if o != "" {
						row = append(row, s(audit.KeyOutcome, o))
					}
					if r != "" {
						row = append(row, s(audit.KeyDenialReason, r))
					}
					rows = append(rows, row)
				}
			}
		}
	}
	// v0.28.0: the outcome and the record phase of a request, a stream's open and close.
	for _, o := range []string{"", audit.OutcomeSuccess, audit.OutcomeFailure, audit.OutcomeUnknown, audit.OutcomeDenied} {
		for _, ph := range []string{"", audit.RecordPhaseRequest, audit.RecordPhaseOpen, audit.RecordPhaseClose} {
			row := []attribute.KeyValue{}
			if o != "" {
				row = append(row, s(audit.KeyOutcome, o))
			}
			if ph != "" {
				row = append(row, s(audit.KeyRecordPhase, ph))
			}
			rows = append(rows, row)
		}
	}
	// v0.29.0: ending a sign-in. Each action that may carry a bound reason, each
	// outcome, each of the reasons and each count of credentials removed (none,
	// 0, 1, more, and the key absent), with and without the person named.
	for _, act := range append([]string{"", audit.ActionAuthnLoginBasic, audit.ActionAuthnStepupOIDC, audit.ActionTokenExchange, audit.ActionAuthnDelegate,
		audit.ActionAuthnDelegateCredential, "call"}, audit.SessionActions()...) {
		for _, o := range []string{"", audit.OutcomeSuccess, audit.OutcomeFailure, audit.OutcomeDenied, audit.OutcomeUnknown} {
			for _, r := range append([]string{"", audit.DenialReasonBadCredentials, audit.DenialReasonPolicyRefused}, audit.SessionReasons()...) {
				for _, n := range []int64{-1, 0, 1, 7, 10} {
					row := []attribute.KeyValue{}
					if act != "" {
						row = append(row, s(audit.KeyAction, act))
					}
					if o != "" {
						row = append(row, s(audit.KeyOutcome, o))
					}
					if r != "" {
						row = append(row, s(audit.KeyDenialReason, r))
					}
					if n >= 0 {
						row = append(row, attribute.Int64(audit.KeySessionCredentialsRemoved, n))
					}
					rows = append(rows, row)
				}
			}
		}
	}
	// Every client key alone, and source beside one other: the client
	// conditions decide on which key is present.
	for _, k := range audit.Keys() {
		if strings.HasPrefix(k.Name, "krateo.audit.client.") {
			rows = append(rows, []attribute.KeyValue{{Key: attribute.Key(k.Name), Value: fixtureValue[k.Name]}})
		}
	}
	rows = append(rows, []attribute.KeyValue{s(audit.KeyClientSource, "portal"), s(audit.KeyClientConfirmationID, "00000000-0000-4000-8000-0000000000aa")})
	rows = append(rows, v32Rows()...)
	rows = append(rows, v33Rows()...)
	rows = append(rows, v35Rows()...)
	rows = append(rows, v35ActedByRows()...)
	rows = append(rows, v35AffectedUIDRows()...)
	rows = append(rows, v36Rows()...)
	rows = append(rows, v37Rows()...)
	rows = append(rows, v38Rows()...)
	rows = append(rows, v39Rows()...)
	rows = append(rows, v40Rows()...)
	for _, c := range audit.Conditions() {
		pred := conditionSQL[c]
		trues, falses := 0, 0
		for _, attrs := range rows {
			got, err := evalSQL(pred, rowOf(attrs))
			if err != nil {
				t.Fatalf("condition %s: %v\n%s", c, err, pred)
			}
			if want := audit.Holds(c, attrs); got != want {
				t.Errorf("condition %s on %v: SQL says %v, Holds says %v\n%s", c, rowOf(attrs), got, want, pred)
			}
			if got {
				trues++
			} else {
				falses++
			}
		}
		if trues == 0 || falses == 0 {
			t.Errorf("condition %s: the rows make it %d times true and %d times false; the arm needs both", c, trues, falses)
		}
	}
}

// The live detector for a denial reason outside a denied record, executed:
// a kept deletion and an authn refusal are not counted; a reason on a
// success or a failure is, as Check reports it.
func TestSQL_UnexpectedDenialReasonCountsWhatCheckReports(t *testing.T) {
	_, sql, _ := runIt(t, "", "sql")
	s := attribute.String
	for _, tc := range []struct {
		w      audit.Writer
		reason string
	}{
		{audit.WriterController, audit.DenialReasonKeptResourcePolicy},
		{audit.WriterRequest, audit.DenialReasonNameClaimed},
	} {
		head := "-- Conditional keys, enums, closed set, target rule and W1 pairs, writer " + string(tc.w) + "."
		q := sql[strings.Index(sql, head):]
		q = q[:strings.Index(q, ";")]
		pred := countIfOf(t, q, alias("unexpected", audit.KeyDenialReason))
		for _, outcome := range []string{audit.OutcomeDenied, audit.OutcomeSuccess, audit.OutcomeFailure, ""} {
			for _, withReason := range []bool{true, false} {
				var attrs []attribute.KeyValue
				if outcome != "" {
					attrs = append(attrs, s(audit.KeyOutcome, outcome))
				}
				if withReason {
					attrs = append(attrs, s(audit.KeyDenialReason, tc.reason))
				}
				counted, err := evalSQL(pred, rowOf(attrs))
				if err != nil {
					t.Fatalf("%s: %v\n%s", tc.w, err, pred)
				}
				reported := slices.Contains(audit.Check(tc.w, attrs), audit.Violation{Key: audit.KeyDenialReason, Reason: audit.ReasonUnexpected})
				if want := withReason && outcome != audit.OutcomeDenied; counted != want || reported != want {
					t.Errorf("%s, outcome %q, reason %v: SQL counts %v, Check reports %v; want %v", tc.w, outcome, withReason, counted, reported, want)
				}
			}
		}
	}
}

// arrayMap evaluates arrayMap(v -> body, [term])[1] with v bound to the term.
// The body is a predicate; it is read where it stands, after the term (the
// array argument, which comes after it in the text) has been evaluated.
func (e *sqlEval) arrayMap(row map[string]string) (bool, error) {
	for _, t := range []string{"arrayMap", "("} {
		if err := e.eat(t); err != nil {
			return false, err
		}
	}
	v := e.peek()
	e.pos++
	if err := e.eat("->"); err != nil {
		return false, err
	}
	body := e.pos
	for depth := 0; ; e.pos++ { // skip the body to its closing comma
		switch tok := e.peek(); {
		case tok == "":
			return false, fmt.Errorf("arrayMap: no comma after the body")
		case tok == "(" || tok == "[":
			depth++
		case tok == ")" || tok == "]":
			depth--
		case tok == "," && depth == 0:
			goto bound
		}
	}
bound:
	for _, t := range []string{",", "["} {
		if err := e.eat(t); err != nil {
			return false, err
		}
	}
	val, err := e.term(row)
	if err == nil {
		for _, t := range []string{"]", ")", "[", "1", "]"} {
			if err = e.eat(t); err != nil {
				break
			}
		}
	}
	if err != nil {
		return false, err
	}
	after := e.pos
	saved, had := e.env[v]
	if e.env == nil {
		e.env = map[string]string{}
	}
	e.env[v] = val
	e.pos = body
	res, err := e.or(row)
	if err == nil && e.peek() != "," {
		err = fmt.Errorf("arrayMap: body ends at %q", e.peek())
	}
	if had {
		e.env[v] = saved
	} else {
		delete(e.env, v)
	}
	e.pos = after
	return res, err
}

// conditional evaluates if(c, a, b) and multiIf(c1, a1, ..., default) over
// strings.
func (e *sqlEval) conditional(row map[string]string) (string, error) {
	name := e.peek()
	e.pos++
	if err := e.eat("("); err != nil {
		return "", err
	}
	for {
		start := e.pos
		c, err := e.or(row)
		if err != nil || e.peek() != "," { // not a condition: the default
			e.pos = start
			v, terr := e.term(row)
			if terr == nil {
				terr = e.eat(")")
			}
			return v, terr
		}
		e.pos++
		a, err := e.term(row)
		if err != nil {
			return "", err
		}
		if name == "if" {
			if err := e.eat(","); err != nil {
				return "", err
			}
			b, err := e.term(row)
			if err == nil {
				err = e.eat(")")
			}
			if c {
				return a, err
			}
			return b, err
		}
		if err := e.eat(","); err != nil {
			return "", err
		}
		if c {
			// the rest is read and thrown away
			for depth := 0; ; e.pos++ {
				tok := e.peek()
				if tok == "" {
					return "", fmt.Errorf("multiIf: unterminated")
				}
				if tok == "(" || tok == "[" {
					depth++
				}
				if tok == ")" || tok == "]" {
					if depth == 0 {
						e.pos++
						return a, nil
					}
					depth--
				}
			}
		}
	}
}

// function evaluates extract(s, re) (the first group, or the whole match
// without one; empty when nothing matches), replaceRegexpOne(s, re, template),
// replaceRegexpAll and decodeURLComponent(s), with RE2 as ClickHouse has it and
// \N in a template for group N.
func (e *sqlEval) function(row map[string]string) (string, error) {
	name := e.peek()
	e.pos++
	if err := e.eat("("); err != nil {
		return "", err
	}
	var args []string
	for {
		a, err := e.term(row)
		if err != nil {
			return "", err
		}
		args = append(args, a)
		if e.peek() != "," {
			break
		}
		e.pos++
	}
	if err := e.eat(")"); err != nil {
		return "", err
	}
	if name == "replaceAll" { // literal, as ClickHouse's
		if len(args) != 3 {
			return "", fmt.Errorf("replaceAll takes three arguments")
		}
		return strings.ReplaceAll(args[0], args[1], args[2]), nil
	}
	// The bytes functions of a grant's request id (v0.32.0): a Go string is a
	// byte string, as ClickHouse's.
	switch name {
	case "SHA256":
		if len(args) != 1 {
			return "", fmt.Errorf("SHA256 takes one argument")
		}
		sum := sha256.Sum256([]byte(args[0]))
		return string(sum[:]), nil
	case "substring": // 1-based, as ClickHouse
		if len(args) != 3 {
			return "", fmt.Errorf("substring takes three arguments")
		}
		from, err1 := strconv.Atoi(args[1])
		n, err2 := strconv.Atoi(args[2])
		if err1 != nil || err2 != nil || from < 1 || n < 0 || from-1 > len(args[0]) {
			return "", fmt.Errorf("substring: bad arguments %q", args[1:])
		}
		return args[0][from-1 : min(len(args[0]), from-1+n)], nil
	case "base64URLEncode":
		if len(args) != 1 {
			return "", fmt.Errorf("base64URLEncode takes one argument")
		}
		return base64.RawURLEncoding.EncodeToString([]byte(args[0])), nil
	}
	if name == "lower" {
		if len(args) != 1 {
			return "", fmt.Errorf("lower takes one argument")
		}
		return strings.ToLower(args[0]), nil
	}
	if name == "decodeURLComponent" {
		if len(args) != 1 {
			return "", fmt.Errorf("decodeURLComponent takes one argument")
		}
		if u, err := url.PathUnescape(args[0]); err == nil {
			return u, nil
		}
		return args[0], nil
	}
	if len(args) < 2 {
		return "", fmt.Errorf("%s takes a pattern", name)
	}
	re, err := regexp.Compile(args[1])
	if err != nil {
		return "", err
	}
	switch name {
	case "extract":
		m := re.FindStringSubmatch(args[0])
		switch {
		case m == nil:
			return "", nil
		case len(m) > 1:
			return m[1], nil
		}
		return m[0], nil
	case "replaceRegexpOne", "replaceRegexpAll":
		if len(args) != 3 {
			return "", fmt.Errorf("%s takes a template", name)
		}
		tmpl := args[2]
		for n := 1; n <= 9; n++ {
			tmpl = strings.ReplaceAll(tmpl, fmt.Sprintf(`\%d`, n), fmt.Sprintf("${%d}", n))
		}
		if name == "replaceRegexpAll" {
			return re.ReplaceAllString(args[0], tmpl), nil
		}
		loc := re.FindStringSubmatchIndex(args[0])
		if loc == nil {
			return args[0], nil
		}
		return args[0][:loc[0]] + string(re.ExpandString(nil, tmpl, args[0], loc)) + args[0][loc[1]:], nil
	}
	return "", fmt.Errorf("unknown function %s", name)
}
