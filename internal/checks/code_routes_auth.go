package checks

import (
	"path"
	"regexp"
	"strings"

	"github.com/Aycan214/vulngo/internal/codebase"
)

// This file follows the authentication chain a little further than one line:
// the whole argument list of an Express route (middleware often sits on the
// lines below the path), the project's own middleware (requirePlatformRole,
// tenantGuard: whatever it is called, it checks a token or answers 401/403),
// and for Next.js the middleware.ts of each app in a monorepo and the
// components a layout wraps its pages in.

var (
	// customAuthBody: what an authentication or authorization middleware
	// does: verify a token, or turn the request away with 401/403.
	customAuthBody = regexp.MustCompile(`jwt\.verify|jwtVerify\(|verifyToken|verifyJwt|verifyIdToken|passport\.authenticate|status\(\s*40[13]\s*\)|sendStatus\(\s*40[13]\s*\)|\bstatus:\s*40[13]\b|\b(?:Unauthorized|Forbidden)(?:Error|Exception)?\b|\bunauthorized\(|\bforbidden\(`)
	// notAuthNames: route handler names; a GET that checks the session is a
	// handler, not middleware other code can lean on.
	notAuthNames = map[string]bool{"GET": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true, "HEAD": true, "OPTIONS": true, "handler": true, "default": true, "loader": true, "action": true}
	// jsFuncDef finds named functions: function x(, const x = (..) =>,
	// const x = async function, export const x = (role) => (req, res, next).
	jsFuncDef = regexp.MustCompile(`(?m)(?:^|\s)(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+(\w+)\s*\(|(?:^|\s)(?:export\s+)?(?:const|let|var)\s+(\w+)\s*(?::[^=\n]+)?=\s*(?:async\s+)?(?:function\b|\([^)]*\)\s*(?::[^=\n]+)?=>|\w+\s*=>)`)
	// layoutAuth: a layout or the component it wraps pages in checks the user
	// (server session, client hooks, auth wrappers, a redirect to login).
	layoutAuth = regexp.MustCompile(`\buse(?:Session|Auth|User|CurrentUser|Me|Clerk)\(|<\w*(?:Auth|Protected|Guard|RequireUser|SignedIn|Session)\w*[\s>/]|\b(?:redirect|push|replace)\([^;\n]{0,60}?(?i:login|signin|sign-in|/auth)|\bcookies\.get\(\s*['"][^'"]*(?i:session|token|auth)`)
	jsImport   = regexp.MustCompile(`(?m)^\s*import\s+[\w{},\s*]+\s+from\s+['"]([^'"]+)['"]`)
	nextRoot   = regexp.MustCompile(`^(.*?)(?:src/)?(?:app|pages)/`)
	jsIdent    = regexp.MustCompile(`^[A-Za-z_$][\w$.]*(?:\([^)]*\))?$`)
)

// customAuthNames returns the names of functions in the project whose body
// checks a token or session or answers 401/403: the project's own auth
// middleware, whatever it is called.
func customAuthNames(r *codebase.Repo) map[string]bool {
	names := map[string]bool{}
	for _, f := range r.Source(jsLangs...) {
		if isBundled(f.Path) {
			continue
		}
		code := f.Code()
		for _, m := range jsFuncDef.FindAllStringSubmatchIndex(code, 400) {
			name := ""
			switch {
			case m[2] >= 0:
				name = code[m[2]:m[3]]
			case m[4] >= 0:
				name = code[m[4]:m[5]]
			}
			if name == "" || names[name] || notAuthNames[name] {
				continue
			}
			body := code[m[1]:min(len(code), m[1]+2500)]
			// stop at the next top-level definition
			if loc := jsFuncDef.FindStringIndex(body); loc != nil && loc[0] > 0 {
				body = body[:loc[0]]
			}
			if customAuthBody.MatchString(body) {
				names[name] = true
			}
		}
	}
	return names
}

// isBundled reports whether p is built or vendored output, not source. A
// JavaScript file under public/ or static/ is a served bundle; PHP apps keep
// their entry point in public/, so only scripts there count.
func isBundled(p string) bool {
	for _, d := range []string{"dist/", "build/", ".next/", "out/", "vendor/", "node_modules/"} {
		if strings.HasPrefix(p, d) || strings.Contains(p, "/"+d) {
			return true
		}
	}
	if strings.HasSuffix(p, ".js") || strings.HasSuffix(p, ".mjs") || strings.HasSuffix(p, ".cjs") {
		for _, d := range []string{"public/", "static/"} {
			if strings.HasPrefix(p, d) || strings.Contains(p, "/"+d) {
				return true
			}
		}
	}
	return strings.HasSuffix(p, ".min.js")
}

// balancedArgs returns the text between the parenthesis at open and its match
// (strings and template literals are skipped), at most 3000 bytes.
func balancedArgs(code string, open int) string {
	depth := 0
	var quote byte
	end := min(len(code), open+3000)
	for i := open; i < end; i++ {
		c := code[i]
		if quote != 0 {
			if c == '\\' {
				i++
			} else if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"', '`':
			quote = c
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
			if depth == 0 {
				return code[open+1 : i]
			}
		}
	}
	return code[open+1 : end]
}

// splitTopLevel splits an argument list at commas outside brackets and
// strings.
func splitTopLevel(s string) []string {
	var out []string
	depth, start := 0, 0
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == '\\' {
				i++
			} else if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"', '`':
			quote = c
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case ',':
			if depth == 0 {
				out = append(out, strings.TrimSpace(s[start:i]))
				start = i + 1
			}
		}
	}
	if rest := strings.TrimSpace(s[start:]); rest != "" {
		out = append(out, rest)
	}
	return out
}

// expressRouteAuth classifies the middleware of one Express-style route call
// whose argument list is args (path first, handler last): protected when a
// middleware is an auth check, unknown when there is middleware vulngo could
// not identify.
func expressRouteAuth(args string, custom map[string]bool) (protected, unknown bool) {
	parts := splitTopLevel(args)
	if len(parts) <= 2 {
		// path and handler only: look inside an inline handler for a check
		return len(parts) == 2 && (nextAuthHint.MatchString(parts[1]) || customAuthBody.MatchString(parts[1])), false
	}
	for _, mw := range parts[1 : len(parts)-1] {
		if authWord.MatchString(mw) || mentionsAny(mw, custom) {
			return true, false
		}
		if jsIdent.MatchString(mw) || strings.HasPrefix(mw, "[") {
			unknown = true
		}
	}
	return false, unknown
}

var identRe = regexp.MustCompile(`[A-Za-z_$][\w$]*`)

func mentionsAny(s string, names map[string]bool) bool {
	if len(names) == 0 {
		return false
	}
	for _, id := range identRe.FindAllString(s, -1) {
		if names[id] {
			return true
		}
	}
	return false
}

// fileUsesAuth reports whether a file registers an auth middleware for the
// whole router: app.use(auth), router.use(requireRole("admin")).
func fileUsesAuth(code string, custom map[string]bool) bool {
	for _, loc := range useCall.FindAllStringIndex(code, 100) {
		args := splitTopLevel(balancedArgs(code, loc[1]-1))
		if len(args) == 0 {
			continue
		}
		if strings.HasPrefix(args[0], "'") || strings.HasPrefix(args[0], `"`) || strings.HasPrefix(args[0], "`") {
			continue // path-scoped: handled as a route
		}
		for _, a := range args {
			if mentionsAny(a, custom) {
				return true
			}
		}
	}
	return false
}

var useCall = regexp.MustCompile(`\b(?:app|router|r|e|server|api|\w+Router)\.use\(`)

// nextAppRoot returns the folder of the Next.js app a file belongs to ("" at
// the repository root, "apps/web/" in a monorepo).
func nextAppRoot(p string) string {
	if m := nextRoot.FindStringSubmatch(p); m != nil {
		return m[1]
	}
	return ""
}

// nextMiddlewareFor reports whether the middleware.ts (proxy.ts in Next.js
// 16) of the app that p belongs to checks authentication.
func nextMiddlewareFor(r *codebase.Repo, p string, custom map[string]bool) bool {
	root := nextAppRoot(p)
	for _, name := range []string{"middleware", "proxy"} {
		for _, sub := range []string{"", "src/"} {
			for _, ext := range []string{"ts", "js"} {
				f := r.File(root + sub + name + "." + ext)
				if f == nil {
					continue
				}
				code := f.Code()
				if nextAuthCall.MatchString(code) || customAuthBody.MatchString(code) || layoutAuth.MatchString(code) || callsAny(code, custom) ||
					((strings.Contains(strings.ToLower(code), "admin") || strings.Contains(code, "matcher")) && authWord.MatchString(code)) {
					return true
				}
			}
		}
	}
	return false
}

// guardsPage reports whether a layout file, or a component it imports from
// the project, checks the user.
func guardsPage(r *codebase.Repo, f *codebase.File, custom map[string]bool) bool {
	code := f.Code()
	if pageAuth(code, custom) {
		return true
	}
	imports := jsImport.FindAllStringSubmatch(code, 30)
	for _, m := range imports {
		if g := resolveImport(r, f.Path, m[1]); g != nil && pageAuth(g.Code(), custom) {
			return true
		}
	}
	return false
}

func pageAuth(code string, custom map[string]bool) bool {
	return nextAuthCall.MatchString(code) || nextAuthHint.MatchString(code) || layoutAuth.MatchString(code) || callsAny(code, custom)
}

var callSite = regexp.MustCompile(`<([A-Za-z_$][\w$]*)|([A-Za-z_$][\w$]*)\s*\(`)

// callsAny reports whether code calls (or renders, for components) one of
// names.
func callsAny(code string, names map[string]bool) bool {
	if len(names) == 0 {
		return false
	}
	for _, m := range callSite.FindAllStringSubmatch(code, -1) {
		if names[m[1]] || names[m[2]] {
			return true
		}
	}
	return false
}

// resolveImport finds the project file an import specifier points to:
// relative paths and the @/ and ~/ aliases of create-next-app.
func resolveImport(r *codebase.Repo, from, spec string) *codebase.File {
	var bases []string
	switch {
	case strings.HasPrefix(spec, "."):
		bases = []string{path.Join(path.Dir(from), spec)}
	case strings.HasPrefix(spec, "@/"), strings.HasPrefix(spec, "~/"):
		root := nextAppRoot(from)
		bases = []string{root + "src/" + spec[2:], root + spec[2:]}
	default:
		return nil
	}
	for _, b := range bases {
		for _, suf := range []string{"", ".tsx", ".ts", ".jsx", ".js", "/index.tsx", "/index.ts", "/index.jsx", "/index.js"} {
			if f := r.File(b + suf); f != nil {
				return f
			}
		}
	}
	return nil
}
