package checks

import (
	"path"
	"regexp"
	"strings"

	"github.com/Aycan214/vulngo/internal/codebase"
)

// An Express-style application spreads one route over several files: the
// server mounts a router (app.use('/api/admin', adminRoutes)), and the router
// is protected either there or by a router.use(auth) in its own file. This
// file follows that, and it tells a route from a request: axios has the same
// api.get('/admin/users') as a server.

// expressCall is one router.get('/path', ...) or app.use(...) call.
type expressCall struct {
	pos      int // offset of the receiver
	receiver string
	method   string
	path     string // "" for app.use(middleware)
	args     []string
	chain    string // for router.route('/x'): the .get(...).post(...) after it
}

var (
	expressCallRe = regexp.MustCompile(`\b([A-Za-z_$][\w$]*)\.(get|post|put|patch|delete|all|use|route)\(`)
	// usedResult: the code before a call when something is done with its result.
	usedResult = regexp.MustCompile(`(?:\b(?:await|return|yield|void)|=>|[=(,?:\[]|\|\||&&)\s*$`)
	// promiseChain: what follows a request.
	promiseChain = regexp.MustCompile(`^\s*\.\s*(?:then|catch|finally)\s*\(`)
	inlineFunc   = regexp.MustCompile(`=>|^\s*(?:async\s+)?function\b|\bhandler\b\s*[:(]`)
	// httpClient: a module that sends requests.
	httpClient = regexp.MustCompile(`\baxios\b|\bky\.(?:create|extend)\b|\bofetch\b|\bgot\.extend\b|\bfetch\(|\bsuperagent\b`)
	// serverApp: what a router or application is made of.
	serverApp = regexp.MustCompile(`\bexpress\(\)|\bRouter\(|\bnew\s+(?:Koa|Hono|Elysia|OpenAPIHono)\b|\b[Ff]astify\(|\brestify\.createServer\(`)
	// useGuard: a middleware for everything below it. passport.initialize()
	// and session() alone let everybody through.
	useGuard = regexp.MustCompile(`^\[?\s*(?:\w+\.)*\w*(?i:auth|jwt|protect|guard|requirelogin|ensureloggedin|verifytoken|requireuser|isadmin|requireadmin|adminonly|adminmiddleware|require\w*role|checkrole)\w*`)
	// openByNature: the pages somebody without a session needs.
	openByNature = regexp.MustCompile(`(?i)/(?:log-?in|sign-?in|log-?out|sign-?out|giris|cikis|forgot(?:-?password)?|reset-?password|password-?reset|captcha|csrf(?:-?token)?|health(?:z|check)?|ping)/?$`)
)

// expressCalls returns the route and middleware registrations of a file, in
// order.
func expressCalls(f *codebase.File) []expressCall {
	code := f.Code()
	var out []expressCall
	for _, m := range expressCallRe.FindAllStringSubmatchIndex(code, 2000) {
		if f.InString(m[0]) || m[0] > 0 && (code[m[0]-1] == '.' || isIdentByte(code[m[0]-1])) {
			continue
		}
		open := m[1] - 1
		end := jsClose(code[open:min(len(code), open+20000)], 0) + open
		c := expressCall{pos: m[0], receiver: code[m[2]:m[3]], method: code[m[4]:m[5]], args: splitTopLevel(code[open+1 : max(open+1, end-1)])}
		if len(c.args) == 0 {
			continue
		}
		if a := c.args[0]; len(a) > 1 && (a[0] == '\'' || a[0] == '"' || a[0] == '`') {
			c.path = a[1 : len(a)-1]
			if c.path == "" {
				c.path = "/"
			}
		} else if c.method != "use" {
			continue // map.get(key)
		}
		if c.method == "route" && len(c.args) == 1 {
			c.chain = callChain(code, end)
		}
		if isRequest(f, c, code, end) {
			continue
		}
		out = append(out, c)
	}
	return out
}

// callChain returns the .get(...).post(...) that follows offset i.
func callChain(code string, i int) string {
	start := i
	for {
		rest := strings.TrimLeft(code[i:], " \t\r\n")
		if !strings.HasPrefix(rest, ".") {
			return code[start:i]
		}
		open := strings.IndexByte(rest, '(')
		if open < 0 || !jsName.MatchString(strings.TrimSpace(rest[1:open])) {
			return code[start:i]
		}
		i = len(code) - len(rest) + jsClose(rest, open)
	}
}

// isRequest reports whether a call sends a request (axios, ky, an API helper)
// or reads a setting instead of defining a route. A route has a handler and
// its result is not used.
func isRequest(f *codebase.File, c expressCall, code string, end int) bool {
	if c.method == "use" || c.method == "route" {
		return false
	}
	if len(c.args) == 1 {
		return true // app.get('setting'), api.get('/admin/users')
	}
	last := c.args[len(c.args)-1]
	if inlineFunc.MatchString(last) {
		return false
	}
	if strings.HasPrefix(last, "{") || strings.HasPrefix(last, "'") || strings.HasPrefix(last, `"`) || strings.HasPrefix(last, "`") || jsNumber.MatchString(last) {
		return true // a request body or options
	}
	if usedResult.MatchString(code[max(0, c.pos-20):c.pos]) || promiseChain.MatchString(code[end:min(len(code), end+40)]) {
		return true
	}
	return clientVariable(f, c.receiver) || browserCode(f)
}

// clientVariable reports whether name is an HTTP client in f: made from one,
// or imported from a project file that only sends requests.
func clientVariable(f *codebase.File, name string) bool {
	def := regexp.MustCompile(`(?m)\b(?:const|let|var)\s+` + regexp.QuoteMeta(name) + `\s*=\s*([^\n]*)`)
	if m := def.FindStringSubmatch(f.Code()); m != nil {
		return httpClient.MatchString(m[1]) && !serverApp.MatchString(m[1])
	}
	return false
}

// routeGraph knows which router files are mounted behind an authentication
// check.
type routeGraph struct {
	repo   *codebase.Repo
	custom map[string]bool
	calls  map[string][]expressCall
	mounts map[string][]routeMount // by the path of the mounted file
	busy   map[string]bool
}

// routeMount is one app.use('/prefix', router).
type routeMount struct {
	from *codebase.File
	call expressCall
}

func newRouteGraph(r *codebase.Repo, custom map[string]bool) *routeGraph {
	g := &routeGraph{repo: r, custom: custom, calls: map[string][]expressCall{}, mounts: map[string][]routeMount{}, busy: map[string]bool{}}
	for _, f := range r.Source(jsLangs...) {
		if isBundled(f.Path) || !expressCallRe.MatchString(f.Code()) {
			continue
		}
		g.calls[f.Path] = expressCalls(f)
	}
	for _, f := range r.Source(jsLangs...) {
		for _, c := range g.calls[f.Path] {
			if c.method != "use" && c.method != "route" {
				continue
			}
			if mod := g.module(f, c.args[len(c.args)-1]); mod != nil && mod != f && len(g.calls[mod.Path]) > 0 {
				g.mounts[mod.Path] = append(g.mounts[mod.Path], routeMount{from: f, call: c})
			}
		}
	}
	return g
}

var requireCall = regexp.MustCompile(`\brequire\(\s*['"]([^'"]+)['"]\s*\)`)

// module returns the project file that the expression expr of f comes from:
// require('./routes/admin'), or a name imported from there.
func (g *routeGraph) module(f *codebase.File, expr string) *codebase.File {
	if m := requireCall.FindStringSubmatch(expr); m != nil {
		return g.resolve(f, m[1])
	}
	name := identRe.FindString(expr)
	if name == "" || !strings.HasPrefix(expr, name) || strings.Contains(expr, "(") && !strings.HasSuffix(expr, ")") {
		return nil
	}
	spec := importedFrom(f, name)
	if spec == "" {
		return nil
	}
	return g.resolve(f, spec)
}

// importedFrom returns what a JavaScript file imports name from, or "".
func importedFrom(f *codebase.File, name string) string {
	q := regexp.QuoteMeta(name)
	from := regexp.MustCompile(`(?m)\b(?:const|let|var)\s+(?:` + q + `|\{[^}]*\b` + q + `\b[^}]*\})\s*(?::[^=\n]+)?=\s*(?:\w+\()?require\(\s*['"]([^'"]+)['"]|^\s*import\s+(?:[^'";]*[\s{,*])?` + q + `\b[^'";]*\sfrom\s+['"]([^'"]+)['"]`)
	m := from.FindStringSubmatch(f.Code())
	if m == nil {
		return ""
	}
	return m[1] + m[2]
}

func (g *routeGraph) resolve(f *codebase.File, spec string) *codebase.File {
	if mod := resolveImport(g.repo, f.Path, spec); mod != nil {
		return mod
	}
	// TypeScript with ES modules imports ./admin.js for admin.ts.
	if ext := path.Ext(spec); ext == ".js" || ext == ".mjs" || ext == ".cjs" {
		return resolveImport(g.repo, f.Path, strings.TrimSuffix(spec, ext))
	}
	return nil
}

// checks reports whether an argument is an authentication check. A router
// called authRoutes is not one.
func (g *routeGraph) checks(f *codebase.File, arg string) bool {
	if mod := g.module(f, arg); mod != nil && len(g.calls[mod.Path]) > 0 && !strings.Contains(arg, "(") {
		return false
	}
	return authWord.MatchString(arg) || mentionsAny(arg, g.custom)
}

// guarded reports whether an earlier use() in the same file already checked
// the user for path p.
func (g *routeGraph) guarded(f *codebase.File, c expressCall, p string) bool {
	for _, u := range g.calls[f.Path] {
		if u.pos >= c.pos {
			break
		}
		if u.method != "use" || u.path != "" && !strings.HasPrefix(p+"/", strings.TrimRight(strings.TrimSuffix(u.path, "*"), "/")+"/") {
			continue
		}
		if u.path == "" && u.receiver != c.receiver && g.sameFileRouter(f, c.receiver) {
			continue // a check on another router of this file
		}
		for _, a := range u.args {
			if a != "" && (useGuard.MatchString(a) || mentionsAny(a, g.custom)) && g.checks(f, a) {
				return true
			}
		}
	}
	return g.behindAuth(f)
}

// sameFileRouter reports whether name is a router created in f.
func (g *routeGraph) sameFileRouter(f *codebase.File, name string) bool {
	def := regexp.MustCompile(`\b(?:const|let|var)\s+` + regexp.QuoteMeta(name) + `\s*(?::[^=\n]+)?=\s*([^\n]*)`)
	m := def.FindStringSubmatch(f.Code())
	return m != nil && serverApp.MatchString(m[1])
}

// behindAuth reports whether every place that mounts f checks the user first.
func (g *routeGraph) behindAuth(f *codebase.File) bool {
	mounts := g.mounts[f.Path]
	if len(mounts) == 0 || g.busy[f.Path] {
		return false
	}
	g.busy[f.Path] = true
	defer delete(g.busy, f.Path)
	for _, m := range mounts {
		if !g.protected(m.from, m.call) {
			return false
		}
	}
	return true
}

// protected reports whether the route or mount itself, or something before it,
// checks the user.
func (g *routeGraph) protected(f *codebase.File, c expressCall) bool {
	first := 1
	if c.path == "" {
		first = 0
	}
	for i := first; i < len(c.args)-1; i++ {
		if g.checks(f, c.args[i]) {
			return true
		}
	}
	return g.guarded(f, c, c.path)
}

// routeState is what vulngo knows about one route.
type routeState int

const (
	routeOpen routeState = iota
	routeUnknown
	routeSafe
)

// openRoute is a route without a check behind a mounted path.
type openRoute struct {
	file  *codebase.File
	line  int
	path  string
	state routeState
}

// state classifies the route definition c of f. For a mounted router it
// returns the routes inside it that nothing protects.
func (g *routeGraph) state(f *codebase.File, c expressCall, depth int) (routeState, []openRoute) {
	if openByNature.MatchString(c.path) || g.protected(f, c) {
		return routeSafe, nil
	}
	last := c.args[len(c.args)-1]
	if c.method == "route" && len(c.args) == 1 {
		return g.chainState(f, c.chain), nil
	}
	if c.method == "use" || c.method == "route" {
		if g.checksOnly(f, last) {
			return routeSafe, nil // app.use('/admin', requireAdmin)
		}
		if mod := g.module(f, last); mod != nil && mod != f {
			if len(g.calls[mod.Path]) == 0 || depth == 0 {
				return routeUnknown, nil
			}
			return g.mounted(mod, strings.TrimRight(c.path, "/"), depth-1)
		}
	}
	ok, unknown := expressRouteAuth(strings.Join(c.args, ", "), g.custom)
	switch {
	case ok:
		return routeSafe, nil
	case unknown:
		return routeUnknown, nil
	}
	return routeOpen, nil
}

// checksOnly reports whether arg is an authentication middleware and not a
// router.
func (g *routeGraph) checksOnly(f *codebase.File, arg string) bool {
	if inlineFunc.MatchString(arg) {
		return customAuthBody.MatchString(arg) || nextAuthHint.MatchString(arg)
	}
	if name := identRe.FindString(arg); name != "" && g.sameFileRouter(f, name) || regexp.MustCompile(`(?i)rout(?:e|er|es)\b`).MatchString(arg) {
		return false
	}
	return g.checks(f, arg)
}

// chainState classifies router.route('/x').get(auth, handler).
func (g *routeGraph) chainState(f *codebase.File, chain string) routeState {
	state := routeSafe
	seen := false
	for i := strings.IndexByte(chain, '('); i >= 0; {
		end := jsClose(chain, i)
		args := splitTopLevel(chain[i+1 : max(i+1, end-1)])
		seen = true
		ok, unknown := expressRouteAuth("''"+", "+strings.Join(args, ", "), g.custom)
		switch {
		case ok:
		case unknown:
			state = min(state, routeUnknown)
		default:
			state = routeOpen
		}
		next := strings.IndexByte(chain[end:], '(')
		if next < 0 {
			break
		}
		i = end + next
	}
	if !seen {
		return routeUnknown
	}
	return state
}

// mounted looks at the routes of a router file that is mounted at prefix.
func (g *routeGraph) mounted(mod *codebase.File, prefix string, depth int) (routeState, []openRoute) {
	var open []openRoute
	routes, safe := 0, 0
	for _, c := range g.calls[mod.Path] {
		if c.path == "" {
			// router.use(usersRoutes) without a path
			sub := g.module(mod, c.args[len(c.args)-1])
			if c.method != "use" || sub == nil || sub == mod || len(g.calls[sub.Path]) == 0 || g.guarded(mod, c, "") {
				continue
			}
		}
		routes++
		st, inner := g.state(mod, c, depth)
		switch {
		case st == routeSafe:
			safe++
		case len(inner) > 0:
			for _, r := range inner {
				r.path = prefix + r.path
				open = append(open, r)
			}
		default:
			open = append(open, openRoute{file: mod, line: mod.Line(c.pos), path: prefix + c.path, state: st})
		}
	}
	switch {
	case routes == 0:
		return routeUnknown, nil
	case len(open) == 0:
		return routeSafe, nil
	case safe == 0:
		// Nothing is protected: one finding where the router is mounted.
		st := routeUnknown
		for _, r := range open {
			st = min(st, r.state)
		}
		return st, nil
	}
	return routeOpen, open
}
