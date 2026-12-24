package checks

import (
	"regexp"
	"strings"

	"github.com/Aycan214/vulngo/internal/codebase"
)

// A query or a piece of HTML that is put together from several strings is not
// a problem by itself: `... ${ids.length ? 'AND id = ANY($2)' : ''}` can only
// ever yield text the programmer wrote. This file decides that for JavaScript
// expressions. It answers yes only for what it understands: fixed text,
// numbers, a choice between the two, and variables, lists and functions of the
// same file that are made of nothing else.

// jsSkip returns the offset after the string or template literal that starts
// at i. Templates may contain expressions with further literals.
func jsSkip(s string, i int) int {
	quote := s[i]
	for j := i + 1; j < len(s); j++ {
		switch {
		case s[j] == '\\':
			j++
		case s[j] == quote:
			return j + 1
		case quote == '`' && s[j] == '$' && j+1 < len(s) && s[j+1] == '{':
			j = jsClose(s, j+1) - 1
		case quote != '`' && s[j] == '\n':
			return j // an apostrophe in JSX text, not a string
		}
	}
	return len(s)
}

// jsClose returns the offset after the bracket that closes the one at i.
func jsClose(s string, i int) int {
	depth := 0
	for j := i; j < len(s); j++ {
		switch s[j] {
		case '\'', '"', '`':
			j = jsSkip(s, j) - 1
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth--; depth == 0 {
				return j + 1
			}
		}
	}
	return len(s)
}

// jsExprEnd returns where the expression starting at i ends: at a comma,
// semicolon or closing bracket of the code around it.
func jsExprEnd(s string, i int) int {
	for j := i; j < len(s); j++ {
		switch s[j] {
		case '\'', '"', '`':
			j = jsSkip(s, j) - 1
		case '(', '[', '{':
			j = jsClose(s, j) - 1
		case ')', ']', '}', ',', ';':
			return j
		case '\n':
			// The statement goes on when the next line starts with an operator.
			rest := strings.TrimLeft(s[j:], " \t\r\n")
			before := strings.TrimRight(s[i:j], " \t\r")
			if before == "" || strings.HasSuffix(before, "=>") || strings.ContainsAny(before[len(before)-1:], "+-*/%?:|&=.") {
				continue
			}
			if rest == "" || !strings.ContainsAny(rest[:1], "+-*/%?:|&.") {
				return j
			}
		}
	}
	return len(s)
}

// jsCut splits s at the first top-level occurrence of op.
func jsCut(s, op string) (string, string, bool) {
	for j := 0; j < len(s); j++ {
		switch s[j] {
		case '\'', '"', '`':
			j = jsSkip(s, j) - 1
			continue
		case '(', '[', '{':
			j = jsClose(s, j) - 1
			continue
		}
		if !strings.HasPrefix(s[j:], op) {
			continue
		}
		switch op {
		case "?":
			// not ?. and ??
			if next := s[j+1:]; strings.HasPrefix(next, ".") || strings.HasPrefix(next, "?") {
				j++
				continue
			}
		case "+":
			// not ++
			if strings.HasPrefix(s[j+1:], "+") {
				j++
				continue
			}
		}
		return s[:j], s[j+len(op):], true
	}
	return s, "", false
}

// templateParts returns the expressions inside the template literal t.
func templateParts(t string) []string {
	var out []string
	for j := 1; j < len(t)-1; j++ {
		if t[j] == '\\' {
			j++
			continue
		}
		if t[j] == '$' && t[j+1] == '{' {
			end := jsClose(t, j+1)
			out = append(out, t[j+2:max(j+2, end-1)])
			j = end - 1
		}
	}
	return out
}

var (
	jsNumber    = regexp.MustCompile(`^-?[\d_]+(?:\.\d+)?$|^(?:true|false|null|undefined|NaN|Infinity)$`)
	jsName      = regexp.MustCompile(`^[A-Za-z_$][\w$]*$`)
	jsNumeric   = regexp.MustCompile(`^(?:Number|parseInt|parseFloat|BigInt|Boolean|Number\.\w+|Math\.\w+|Date\.now)\(`)
	jsTailCall  = regexp.MustCompile(`\.(?:toFixed|getTime|getFullYear)\([^()]*\)$|\.length$`)
	jsCallHead  = regexp.MustCompile(`^([A-Za-z_$][\w$]*)\(`)
	jsArrowHead = regexp.MustCompile(`^(?:async\s+)?(?:\(([^()]*(?:\([^()]*\)[^()]*)*)\)|([A-Za-z_$][\w$]*))\s*=>\s*`)
	jsReturn    = regexp.MustCompile(`\breturn\b[ \t]*`)
	jsArith     = []string{"*", "/", "%", " - "}
	jsPlusPlus  = regexp.MustCompile(`\+\+$|--$`)
)

// fixedText evaluates expressions of one file.
type fixedText struct {
	code  string
	steps int
}

// fixedExpr reports whether the JavaScript expression at offset pos of f can
// only yield text from the source code or a number.
func fixedExpr(f *codebase.File, pos int, expr string) bool {
	if f.Lang != "js" && f.Lang != "ts" {
		return false
	}
	e := &fixedText{code: f.Code()}
	return e.fixed(expr, pos, nil)
}

// fixed evaluates expr at offset pos. bound holds the parameters around it:
// true for one that can be anything, false for a number.
func (e *fixedText) fixed(expr string, pos int, bound map[string]bool) bool {
	if e.steps++; e.steps > 400 {
		return false
	}
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return false
	}
	switch expr[0] {
	case '\'', '"':
		if jsSkip(expr, 0) == len(expr) {
			return true
		}
	case '`':
		if jsSkip(expr, 0) == len(expr) {
			for _, p := range templateParts(expr) {
				if !e.fixed(p, pos, bound) {
					return false
				}
			}
			return true
		}
	case '(':
		if jsClose(expr, 0) == len(expr) {
			return e.fixed(expr[1:len(expr)-1], pos, bound)
		}
	case '[':
		if jsClose(expr, 0) == len(expr) {
			for _, p := range splitTopLevel(expr[1 : len(expr)-1]) {
				if p != "" && !e.fixed(p, pos, bound) {
					return false
				}
			}
			return true
		}
	}
	if jsNumber.MatchString(expr) {
		return true
	}
	if _, rest, ok := jsCut(expr, "?"); ok {
		yes, no, ok := jsCut(rest, ":")
		return ok && e.fixed(yes, pos, bound) && e.fixed(no, pos, bound)
	}
	for _, op := range []string{"||", "??"} {
		if a, b, ok := jsCut(expr, op); ok {
			return e.fixed(a, pos, bound) && e.fixed(b, pos, bound)
		}
	}
	if _, b, ok := jsCut(expr, "&&"); ok {
		return e.fixed(b, pos, bound) // the left side is only shown when it is empty, 0 or false
	}
	if a, b, ok := jsCut(expr, "+"); ok {
		return e.fixed(a, pos, bound) && e.fixed(b, pos, bound)
	}
	for _, op := range jsArith {
		if a, _, ok := jsCut(expr, op); ok && strings.TrimSpace(a) != "" {
			return true // arithmetic yields a number
		}
	}
	if jsNumeric.MatchString(expr) && jsClose(expr, strings.IndexByte(expr, '(')) == len(expr) {
		return true
	}
	if jsTailCall.MatchString(expr) {
		return true
	}
	expr = jsPlusPlus.ReplaceAllString(expr, "")
	if jsName.MatchString(expr) {
		if unknown, param := bound[expr]; param {
			return !unknown
		}
		return e.name(expr, pos)
	}
	if inner, ok := strings.CutSuffix(expr, "]"); ok && inner != "" {
		// an element of a fixed list
		for i := 0; i < len(expr); i++ {
			if expr[i] == '[' {
				return jsName.MatchString(expr[:i]) && jsClose(expr, i) <= len(expr) && e.fixed(expr[:i], pos, bound)
			}
			if !isIdentByte(expr[i]) {
				return false
			}
		}
	}
	if list, ok := joined(expr); ok {
		return e.list(list, pos, bound)
	}
	if m := jsCallHead.FindStringSubmatch(expr); m != nil && jsClose(expr, len(m[1])) == len(expr) && !bound[m[1]] {
		return e.function(m[1])
	}
	return false
}

// joined returns the list of `list.join('text')`.
func joined(expr string) (string, bool) {
	i := strings.LastIndex(expr, ".join(")
	if i <= 0 || jsClose(expr, i+5) != len(expr) {
		return "", false
	}
	sep := strings.TrimSpace(expr[i+6 : len(expr)-1])
	if sep != "" && (sep[0] != '\'' && sep[0] != '"' && sep[0] != '`' || strings.Contains(sep, "${")) {
		return "", false
	}
	return strings.TrimSpace(expr[:i]), true
}

// list reports whether every element of a list is fixed: a literal, a variable
// that only gets fixed elements, or the result of a map().
func (e *fixedText) list(expr string, pos int, bound map[string]bool) bool {
	if i := strings.LastIndex(expr, ".map("); i > 0 && jsClose(expr, i+4) == len(expr) {
		fn := strings.TrimSpace(expr[i+5 : len(expr)-1])
		m := jsArrowHead.FindStringSubmatchIndex(fn)
		if m == nil {
			return false
		}
		inner := map[string]bool{}
		for n := range bound {
			inner[n] = true
		}
		for _, n := range identRe.FindAllString(fn[:m[1]], -1) {
			inner[n] = true
		}
		if m[2] >= 0 { // map((value, index) => ...): the index is a number
			if ps := splitTopLevel(fn[m[2]:m[3]]); len(ps) > 1 && jsName.MatchString(ps[1]) {
				inner[ps[1]] = false
			}
		}
		body := strings.TrimSpace(fn[m[1]:])
		if strings.HasPrefix(body, "{") {
			return false
		}
		return e.fixed(body, pos, inner)
	}
	if strings.HasSuffix(expr, ".filter(Boolean)") {
		return e.list(strings.TrimSuffix(expr, ".filter(Boolean)"), pos, bound)
	}
	return e.fixed(expr, pos, bound)
}

// name reports whether the variable name, used at offset pos, only ever gets
// fixed values.
func (e *fixedText) name(name string, pos int) bool {
	// From the start of the function around pos to pos.
	from := 0
	for at := min(pos, len(e.code)); at > 0; {
		start := strings.LastIndexByte(e.code[:at], '\n') + 1
		if start < pos && startsFunction("js", e.code[start:at]) {
			from = start
			break
		}
		at = max(0, start-1)
	}
	if ok, found := e.assigned(name, e.code[from:min(pos, len(e.code))], from); found {
		return ok
	}
	// A constant at the top of the file.
	top := regexp.MustCompile(`(?m)^(?:export\s+)?const\s+` + regexp.QuoteMeta(name) + `\b[^=\n]*=\s*`)
	loc := top.FindStringIndex(e.code)
	if loc == nil {
		return false
	}
	return e.fixed(e.code[loc[1]:jsExprEnd(e.code, loc[1])], loc[0], nil)
}

// assigned looks at every place in part (which starts at offset from) that
// gives name a value. found is false when part never declares it.
func (e *fixedText) assigned(name, part string, from int) (ok, found bool) {
	q := regexp.QuoteMeta(name)
	uses := regexp.MustCompile(`(^|[^\w$.])` + q + `(\s*(?::\s*[\w<>\[\]|. ]+)?\s*(?:\+=|=)\s*|\.(?:push|unshift)\(|[^\w$])`)
	declared := regexp.MustCompile(`\b(?:const|let|var)\s+$`)
	ok = true
	for _, m := range uses.FindAllStringSubmatchIndex(part, 200) {
		tail := part[m[4]:m[5]]
		end := m[5]
		switch {
		case strings.HasSuffix(tail, "("): // a list that grows
			for _, a := range splitTopLevel(part[end:min(len(part), max(end, jsClose(part, end-1)-1))]) {
				ok = ok && e.fixed(a, from+m[0], nil)
			}
		case strings.Contains(tail, "=") && (end >= len(part) || part[end] != '=' && part[end] != '>'):
			if declared.MatchString(part[:m[3]]) {
				found = true
			}
			ok = ok && e.fixed(part[end:jsExprEnd(part, end)], from+m[0], nil)
		case !found:
			// A parameter, or part of a destructured value: unknown.
			return false, true
		}
	}
	return ok, found
}

// function reports whether a function of this file only returns fixed text.
func (e *fixedText) function(name string) bool {
	q := regexp.QuoteMeta(name)
	def := regexp.MustCompile(`(?m)^(?:export\s+)?(?:default\s+)?(?:function\s+` + q + `\s*\(|const\s+` + q + `\s*=\s*)`)
	loc := def.FindStringIndex(e.code)
	if loc == nil {
		return false
	}
	bound := map[string]bool{}
	body := loc[1]
	if e.code[loc[1]-1] == '(' {
		end := jsClose(e.code, loc[1]-1)
		for _, n := range identRe.FindAllString(e.code[loc[1]:end], -1) {
			bound[n] = true
		}
		open := strings.IndexByte(e.code[end:], '{')
		if open < 0 {
			return false
		}
		body = end + open
	} else {
		m := jsArrowHead.FindStringIndex(e.code[body:])
		if m == nil {
			return false
		}
		for _, n := range identRe.FindAllString(e.code[body:body+m[1]], -1) {
			bound[n] = true
		}
		body += m[1]
		if e.code[body] != '{' {
			return e.fixed(e.code[body:jsExprEnd(e.code, body)], body, bound)
		}
	}
	end := jsClose(e.code, body)
	returns := jsReturn.FindAllStringIndex(e.code[body:end], 50)
	for _, m := range returns {
		at := body + m[1]
		value := strings.TrimSpace(e.code[at:min(end, jsExprEnd(e.code, at))])
		if value != "" && !e.fixed(value, at, bound) {
			return false
		}
	}
	return len(returns) > 0
}

// firstArg returns the first argument of the call whose parenthesis is at open.
func firstArg(code string, open int) string {
	return code[open+1 : max(open+1, jsExprEnd(code, open+1))]
}
