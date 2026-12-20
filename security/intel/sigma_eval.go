package intel

// Sigma evaluation against one log event: the subset needed to validate a
// detection rule with real test cases. Supported:
//   - field selections with |contains, |startswith, |endswith, |re, |all and
//     |case_sensitive modifiers; list values are OR by default;
//   - keyword selections (a list of strings matched anywhere in the event);
//   - conditions with and/or/not, parentheses, "N of them"/"all of them"/
//     "any of them" and wildcard patterns like "1 of selection*".
// Anything else is reported as an error instead of silently matching.

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// MatchSigma evaluates a parsed Sigma detection block against one event.
func MatchSigma(detection map[string]any, event map[string]any) (bool, error) {
	rawCond, ok := detection["condition"]
	if !ok {
		return false, fmt.Errorf("sigma: detection has no condition")
	}
	cond, ok := rawCond.(string)
	if !ok || strings.TrimSpace(cond) == "" {
		return false, fmt.Errorf("sigma: condition must be a non-empty string")
	}
	if event == nil {
		event = map[string]any{}
	}
	env := &condEnv{event: event, selections: map[string]any{}, cache: map[string]bool{}}
	for k, v := range detection {
		switch k {
		case "condition", "timeframe":
		default:
			env.selections[k] = v
		}
	}
	if err := checkModifiers(env.selections); err != nil {
		return false, err
	}
	p := &condParser{tokens: tokenizeCondition(cond), env: env}
	got, err := p.parseOr()
	if err != nil {
		return false, err
	}
	if p.pos != len(p.tokens) {
		return false, fmt.Errorf("sigma: unexpected token %q in condition", p.tokens[p.pos])
	}
	return got, nil
}

// supportedModifiers is the evaluator's documented subset. Anything else is an
// error: silently ignoring a modifier (base64, windash, ...) would report a
// rule as validated when it was never really evaluated.
var supportedModifiers = map[string]bool{
	"contains": true, "startswith": true, "endswith": true,
	"re": true, "all": true, "case_sensitive": true,
}

func checkModifiers(selections map[string]any) error {
	for name, raw := range selections {
		m, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		for field := range m {
			for _, mod := range strings.Split(field, "|")[1:] {
				if !supportedModifiers[strings.ToLower(strings.TrimSpace(mod))] {
					return fmt.Errorf("sigma: selection %q uses an unsupported modifier %q", name, mod)
				}
			}
		}
	}
	return nil
}

func tokenizeCondition(s string) []string {
	out := []string{}
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			out = append(out, cur.String())
			cur.Reset()
		}
	}
	for _, r := range s {
		switch r {
		case '(', ')':
			flush()
			out = append(out, string(r))
		case ' ', '\t', '\n', '\r':
			flush()
		default:
			cur.WriteRune(r)
		}
	}
	flush()
	return out
}

type condEnv struct {
	event      map[string]any
	selections map[string]any
	cache      map[string]bool
}

func (e *condEnv) match(name string) bool {
	if v, ok := e.cache[name]; ok {
		return v
	}
	raw, exists := e.selections[name]
	v := exists && matchSelection(raw, e.event)
	e.cache[name] = v
	return v
}

func (e *condEnv) names(prefix string) []string {
	out := []string{}
	for name := range e.selections {
		if prefix == "" || strings.HasPrefix(name, prefix) {
			out = append(out, name)
		}
	}
	return out
}

type condParser struct {
	tokens []string
	pos    int
	env    *condEnv
}

func (p *condParser) peek() string {
	if p.pos < len(p.tokens) {
		return p.tokens[p.pos]
	}
	return ""
}

func (p *condParser) next() string {
	tok := p.peek()
	if p.pos < len(p.tokens) {
		p.pos++
	}
	return tok
}

func (p *condParser) parseOr() (bool, error) {
	left, err := p.parseAnd()
	if err != nil {
		return false, err
	}
	for strings.EqualFold(p.peek(), "or") {
		p.next()
		right, err := p.parseAnd()
		if err != nil {
			return false, err
		}
		left = left || right
	}
	return left, nil
}

func (p *condParser) parseAnd() (bool, error) {
	left, err := p.parseUnary()
	if err != nil {
		return false, err
	}
	for strings.EqualFold(p.peek(), "and") {
		p.next()
		right, err := p.parseUnary()
		if err != nil {
			return false, err
		}
		left = left && right
	}
	return left, nil
}

func (p *condParser) parseUnary() (bool, error) {
	if strings.EqualFold(p.peek(), "not") {
		p.next()
		v, err := p.parseUnary()
		return !v, err
	}
	return p.parsePrimary()
}

func (p *condParser) parsePrimary() (bool, error) {
	tok := p.peek()
	switch tok {
	case "":
		return false, fmt.Errorf("sigma: condition ended unexpectedly")
	case "(":
		p.next()
		v, err := p.parseOr()
		if err != nil {
			return false, err
		}
		if p.next() != ")" {
			return false, fmt.Errorf("sigma: missing closing parenthesis")
		}
		return v, nil
	case ")":
		return false, fmt.Errorf("sigma: unexpected ')'")
	}

	lower := strings.ToLower(tok)
	quantifier := lower == "all" || lower == "any" || isDigits(tok)
	if quantifier && p.pos+1 < len(p.tokens) && strings.EqualFold(p.tokens[p.pos+1], "of") {
		p.next() // quantifier
		p.next() // of
		pattern := p.next()
		if pattern == "" {
			return false, fmt.Errorf("sigma: missing selection after 'of'")
		}
		names := p.env.names("")
		if !strings.EqualFold(pattern, "them") {
			if strings.HasSuffix(pattern, "*") {
				names = p.env.names(strings.TrimSuffix(pattern, "*"))
			} else {
				names = []string{pattern}
			}
		}
		matched := 0
		for _, name := range names {
			if p.env.match(name) {
				matched++
			}
		}
		switch lower {
		case "all":
			return len(names) > 0 && matched == len(names), nil
		case "any":
			return matched > 0, nil
		default:
			want, _ := strconv.Atoi(tok)
			return matched >= want, nil
		}
	}

	p.next()
	if _, ok := p.env.selections[tok]; !ok {
		return false, fmt.Errorf("sigma: condition names an unknown selection %q", tok)
	}
	return p.env.match(tok), nil
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func matchSelection(sel any, event map[string]any) bool {
	switch v := sel.(type) {
	case map[string]any:
		if len(v) == 0 {
			return false
		}
		for field, want := range v {
			if !matchField(field, want, event) {
				return false
			}
		}
		return true
	case []any:
		for _, item := range v {
			if kw, ok := item.(string); ok && eventContains(event, kw) {
				return true
			}
		}
		return false
	case string:
		return eventContains(event, v)
	}
	return false
}

func matchField(field string, want any, event map[string]any) bool {
	parts := strings.Split(field, "|")
	mods := map[string]bool{}
	for _, m := range parts[1:] {
		mods[strings.ToLower(strings.TrimSpace(m))] = true
	}
	actual, present := lookupField(event, parts[0])
	wants := []any{want}
	if list, ok := want.([]any); ok {
		wants = list
	}
	matchAll := mods["all"]
	matched := 0
	for _, w := range wants {
		if matchValue(actual, present, w, mods) {
			matched++
		}
	}
	if matchAll {
		return len(wants) > 0 && matched == len(wants)
	}
	return matched > 0
}

func matchValue(actual any, present bool, want any, mods map[string]bool) bool {
	if want == nil {
		// Sigma: a null value matches a field that is absent or null.
		return !present || actual == nil
	}
	if !present {
		return false
	}
	if mods["re"] {
		re, err := regexp.Compile(fmt.Sprint(want))
		if err != nil {
			return false
		}
		return re.MatchString(fmt.Sprint(actual))
	}
	a, w := fmt.Sprint(actual), fmt.Sprint(want)
	if !mods["case_sensitive"] {
		a, w = strings.ToLower(a), strings.ToLower(w)
	}
	switch {
	case mods["contains"]:
		return strings.Contains(a, w)
	case mods["startswith"]:
		return strings.HasPrefix(a, w)
	case mods["endswith"]:
		return strings.HasSuffix(a, w)
	default:
		return a == w
	}
}

func lookupField(event map[string]any, field string) (any, bool) {
	if v, ok := event[field]; ok {
		return v, true
	}
	var cur any = event
	for _, seg := range strings.Split(field, ".") {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		cur, ok = m[seg]
		if !ok {
			return nil, false
		}
	}
	return cur, true
}

func eventContains(event map[string]any, keyword string) bool {
	kw := strings.ToLower(keyword)
	var walk func(v any) bool
	walk = func(v any) bool {
		switch x := v.(type) {
		case string:
			return strings.Contains(strings.ToLower(x), kw)
		case []any:
			for _, item := range x {
				if walk(item) {
					return true
				}
			}
		case map[string]any:
			for _, item := range x {
				if walk(item) {
					return true
				}
			}
		}
		return false
	}
	for _, v := range event {
		if walk(v) {
			return true
		}
	}
	return false
}
