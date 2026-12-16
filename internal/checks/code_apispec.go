package checks

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/Aycan214/vulngo/internal/codebase"
	"github.com/Aycan214/vulngo/internal/scanner"
)

// The apispec check compares the repository's OpenAPI / Swagger file with the
// routes its code defines. It only reads files: nothing is requested.

var (
	ruleAPIUndocumented = scanner.Rule{
		ID: "apispec.undocumented-route", Title: "API route missing from the OpenAPI spec", Severity: scanner.SeverityLow, CWE: "CWE-1059",
		Description: "The code defines this route, but the API specification doesn't list it. Undocumented endpoints are the ones nobody reviews, tests or remembers to protect (OWASP API Security: improper inventory management), and clients generated from the spec can't call them.",
		Remediation: "Add the route to the spec, or generate the spec from the code so they can't drift (NestJS Swagger, tsoa, FastAPI's built-in OpenAPI, springdoc, swaggo, l5-swagger, drf-spectacular). If the route is a leftover, remove it.",
	}
	ruleAPIStale = scanner.Rule{
		ID: "apispec.stale-path", Title: "OpenAPI paths with no route in the code", Severity: scanner.SeverityInfo,
		Description: "The specification lists paths vulngo could not find among the routes in the code. Either they were removed or renamed (and the documentation is out of date), or they are registered in a way vulngo doesn't read.",
		Remediation: "Remove or update the stale paths so the spec matches what the API really serves; generating the spec from the code keeps them in step.",
	}
	ruleAPIUnauthWrite = scanner.Rule{
		ID: "apispec.unauthenticated-write", Title: "Spec lets a data-changing operation run without authentication", Severity: scanner.SeverityLow, CWE: "CWE-306", OWASP: "A01:2021",
		Description: "The specification declares authentication schemes, but this operation creates, changes or deletes data (POST, PUT, PATCH or DELETE) and has no security requirement, neither its own nor a global one. Either the documentation is wrong, or the endpoint accepts anonymous writes.",
		Remediation: "If the endpoint needs a login, add `security:` to the operation (or once for the whole API) and make sure the code enforces it. If it is public on purpose (sign-up, contact form), write `security: []` on it so the decision is visible.",
	}
)

type apiSpecCheck struct{ codeMarker }

// APISpec compares the OpenAPI/Swagger file with the routes in the code.
func APISpec() scanner.Check { return apiSpecCheck{} }

func (apiSpecCheck) ID() string   { return "apispec" }
func (apiSpecCheck) Name() string { return "API spec vs code" }
func (apiSpecCheck) Description() string {
	return "Compares the OpenAPI / Swagger file with the routes in the code: undocumented routes, stale spec paths, and data-changing operations the spec leaves without authentication"
}
func (apiSpecCheck) Rules() []scanner.Rule {
	return []scanner.Rule{ruleAPIUndocumented, ruleAPIStale, ruleAPIUnauthWrite}
}

func (apiSpecCheck) Run(ctx context.Context, t *scanner.Target) ([]scanner.Finding, error) {
	r, err := repoOf(ctx, t)
	if err != nil {
		return nil, err
	}
	var specs []*apiSpec
	for _, f := range r.Files {
		if f.Test || f.Generated || !specFileName.MatchString(f.Path) {
			continue
		}
		if s := parseAPISpec(f); s != nil && len(s.paths) > 0 {
			specs = append(specs, s)
		}
	}
	if len(specs) == 0 {
		if gen := specGenerator(r); gen != "" {
			return nil, scanner.NotApplicable("the OpenAPI spec is generated from the code (" + gen + "), so there is no file to compare; scan the running API's URL to check it (vulngo reads /openapi.json and API reference pages)")
		}
		return nil, scanner.NotApplicable("no OpenAPI or Swagger file in the repository")
	}

	var findings []scanner.Finding
	var documented []specPath
	for _, s := range specs {
		findings = append(findings, s.authFindings()...)
		for _, p := range s.paths {
			p.full = normRoute(s.base + "/" + p.path)
			documented = append(documented, p)
		}
	}

	routes := codeRoutes(r)
	if len(routes) == 0 {
		return findings, ctx.Err()
	}
	// When the whole spec lives under one first segment (/api, /v1), only
	// routes under it are API routes; pages like /about are not compared.
	// If no route in the code starts with it, the routers are mounted under
	// it (app.use('/api', router)) and every route is compared.
	prefix := commonFirstSegment(documented)
	if !slices.ContainsFunc(routes, func(cr codeRoute) bool { return firstSegment(cr.path) == prefix }) {
		prefix = ""
	}
	var undocumented []codeHit
	reason := map[string]string{}
	for _, cr := range routes {
		if skipRoute(cr.path) || (prefix != "" && firstSegment(cr.path) != prefix) {
			continue
		}
		if !slices.ContainsFunc(documented, func(p specPath) bool { return routesMatch(cr.path, p.full) }) {
			h := codeHit{file: cr.file, line: cr.line}
			undocumented = append(undocumented, h)
			reason[fmt.Sprintf("%s:%d", cr.file.Path, cr.line)] = cr.label()
		}
	}
	findings = append(findings, hitFindings(ruleAPIUndocumented, undocumented, func(h codeHit) string {
		return reason[fmt.Sprintf("%s:%d", h.file.Path, h.line)] + " is not in " + specs[0].file.Path
	})...)

	// Stale paths only mean something when the code's routes were readable.
	if len(routes) >= 3 {
		var stale []specPath
		for _, p := range documented {
			if !slices.ContainsFunc(routes, func(cr codeRoute) bool { return routesMatch(cr.path, p.full) }) {
				stale = append(stale, p)
			}
		}
		if len(stale) > 0 {
			names := make([]string, len(stale))
			for i, p := range stale {
				names[i] = p.path
			}
			f := scanner.NewCodeFinding(ruleAPIStale, stale[0].file.Path, stale[0].line,
				fmt.Sprintf("%d of %d spec path(s) not found in the code: %s", len(stale), len(documented), joinLimited(names, 5)), "stale")
			findings = append(findings, f)
		}
	}
	return findings, ctx.Err()
}

var yamlSpecHead = regexp.MustCompile(`(?m)^(?:openapi|swagger)\s*:`)

var specFileName = regexp.MustCompile(`(?i)(?:^|/)(?:[\w.-]*openapi[\w.-]*|[\w.-]*swagger[\w.-]*|api-?spec|api)\.(?:ya?ml|json)$`)

type apiSpec struct {
	file    *codebase.File
	base    string // base path from servers[0].url or basePath
	paths   []specPath
	schemes bool // securitySchemes / securityDefinitions declared
	global  bool // a non-empty top-level security requirement
}

type specPath struct {
	file *codebase.File
	path string
	full string // base + path, normalized
	line int
	ops  []specOp
}

type specOp struct {
	method string
	line   int
	// security: "" none, "[]" explicitly public, "set" has a requirement
	security string
}

var httpMethods = []string{"get", "put", "post", "delete", "options", "head", "patch", "trace"}

// parseAPISpec reads an OpenAPI 3 / Swagger 2 file; nil if it isn't one.
func parseAPISpec(f *codebase.File) *apiSpec {
	text := f.Text()
	head := text[:min(len(text), 4096)]
	if strings.HasSuffix(strings.ToLower(f.Path), ".json") {
		if !strings.Contains(head, `"openapi"`) && !strings.Contains(head, `"swagger"`) {
			return nil
		}
		return parseJSONSpec(f, text)
	}
	if !yamlSpecHead.MatchString(head) {
		return nil
	}
	return parseYAMLSpec(f, text)
}

func parseJSONSpec(f *codebase.File, text string) *apiSpec {
	var doc struct {
		Paths               map[string]map[string]json.RawMessage `json:"paths"`
		Security            []json.RawMessage                     `json:"security"`
		Servers             []struct{ URL string }                `json:"servers"`
		BasePath            string                                `json:"basePath"`
		SecurityDefinitions map[string]json.RawMessage            `json:"securityDefinitions"`
		Components          struct {
			SecuritySchemes map[string]json.RawMessage `json:"securitySchemes"`
		} `json:"components"`
	}
	if json.Unmarshal([]byte(text), &doc) != nil {
		return nil
	}
	s := &apiSpec{file: f, base: doc.BasePath, global: len(doc.Security) > 0,
		schemes: len(doc.SecurityDefinitions) > 0 || len(doc.Components.SecuritySchemes) > 0}
	if len(doc.Servers) > 0 {
		s.base = urlPathOf(doc.Servers[0].URL)
	}
	for p, ops := range doc.Paths {
		sp := specPath{file: f, path: p, line: lineOf(f, `"`+p+`"`)}
		for m, raw := range ops {
			if !slices.Contains(httpMethods, strings.ToLower(m)) {
				continue
			}
			var op struct {
				Security *[]json.RawMessage `json:"security"`
			}
			_ = json.Unmarshal(raw, &op)
			sec := ""
			if op.Security != nil {
				sec = "[]"
				if len(*op.Security) > 0 {
					sec = "set"
				}
			}
			sp.ops = append(sp.ops, specOp{method: strings.ToUpper(m), line: sp.line, security: sec})
		}
		s.paths = append(s.paths, sp)
	}
	slices.SortFunc(s.paths, func(a, b specPath) int { return a.line - b.line })
	return s
}

// parseYAMLSpec reads the parts of a YAML spec vulngo needs (paths, their
// operations and security, servers, security schemes) from the indentation,
// without a YAML library. Generated and hand-written specs use one key per
// line, which is what this reads.
func parseYAMLSpec(f *codebase.File, text string) *apiSpec {
	s := &apiSpec{file: f}
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	section := ""
	pathIndent, opIndent, opChild := -1, -1, -1
	var cur *specPath
	var op *specOp
	flush := func() {
		if cur != nil {
			s.paths = append(s.paths, *cur)
			cur = nil
		}
	}
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		key, value := yamlKeyValue(trimmed)
		if indent == 0 {
			if op != nil && cur != nil {
				cur.ops = append(cur.ops, *op)
				op = nil
			}
			flush()
			section = key
			switch key {
			case "security":
				s.global = value != "[]" && (value != "" || nextIsListItem(lines, i))
			case "basePath":
				s.base = value
			case "securityDefinitions":
				s.schemes = true
			}
			continue
		}
		switch section {
		case "components":
			if key == "securitySchemes" {
				s.schemes = true
			}
		case "servers":
			if s.base == "" && (key == "- url" || key == "url") {
				s.base = urlPathOf(value)
			}
		case "paths":
			if pathIndent < 0 && strings.HasPrefix(key, "/") {
				pathIndent = indent
			}
			switch {
			case indent == pathIndent && strings.HasPrefix(key, "/"):
				if op != nil && cur != nil {
					cur.ops = append(cur.ops, *op)
					op = nil
				}
				flush()
				cur = &specPath{file: f, path: key, line: i + 1}
				opIndent, opChild = -1, -1
			case cur != nil && indent > pathIndent && (opIndent < 0 || indent == opIndent) && slices.Contains(httpMethods, key):
				if op != nil {
					cur.ops = append(cur.ops, *op)
				}
				opIndent, opChild = indent, -1
				op = &specOp{method: strings.ToUpper(key), line: i + 1}
			case op != nil && indent > opIndent:
				if opChild < 0 {
					opChild = indent
				}
				if indent == opChild && key == "security" {
					op.security = "set"
					if value == "[]" || (value == "" && !nextIsListItem(lines, i)) {
						op.security = "[]"
					}
				}
			}
		}
	}
	if op != nil && cur != nil {
		cur.ops = append(cur.ops, *op)
	}
	flush()
	return s
}

// yamlKeyValue splits "key: value" (quotes removed) of one YAML line.
func yamlKeyValue(line string) (string, string) {
	k, v, _ := strings.Cut(line, ":")
	if strings.HasPrefix(line, `"`) || strings.HasPrefix(line, `'`) {
		q := line[:1]
		if end := strings.Index(line[1:], q); end >= 0 {
			k = line[1 : end+1]
			_, v, _ = strings.Cut(line[end+2:], ":")
		}
	}
	v = strings.Trim(strings.TrimSpace(v), `"'`)
	return strings.TrimSpace(k), v
}

func nextIsListItem(lines []string, i int) bool {
	for _, l := range lines[i+1:] {
		if t := strings.TrimSpace(l); t != "" && !strings.HasPrefix(t, "#") {
			return strings.HasPrefix(t, "- ")
		}
	}
	return false
}

func urlPathOf(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	return strings.TrimSuffix(u.Path, "/")
}

func lineOf(f *codebase.File, needle string) int {
	if i := strings.Index(f.Text(), needle); i >= 0 {
		return strings.Count(f.Text()[:i], "\n") + 1
	}
	return 1
}

// publicWrite matches operations that are anonymous by nature.
var publicWrite = regexp.MustCompile(`(?i)log-?in|sign-?(?:in|up)|register|token|oauth|password|forgot|reset|verify|confirm|contact|webhook|callback|subscribe|newsletter|health`)

// authFindings reports data-changing operations without a security
// requirement, when the spec declares authentication at all.
func (s *apiSpec) authFindings() []scanner.Finding {
	if !s.schemes || s.global {
		return nil
	}
	var hits []codeHit
	label := map[int]string{}
	for _, p := range s.paths {
		if publicWrite.MatchString(p.path) {
			continue
		}
		for _, op := range p.ops {
			if op.security == "" && slices.Contains([]string{"POST", "PUT", "PATCH", "DELETE"}, op.method) {
				hits = append(hits, codeHit{file: s.file, line: op.line})
				label[op.line] = op.method + " " + p.path
			}
		}
	}
	return hitFindings(ruleAPIUnauthWrite, hits, func(h codeHit) string {
		return label[h.line] + " has no security requirement"
	})
}

type codeRoute struct {
	method string
	path   string // normalized
	raw    string
	file   *codebase.File
	line   int
}

func (c codeRoute) label() string {
	if c.method != "" {
		return c.method + " " + c.raw
	}
	return "route " + c.raw
}

var (
	jsRoute     = regexp.MustCompile(`\b(?:app|router|server|api|r|route|routes|fastify|hono|\w+Router|\w+Routes)\.(get|post|put|patch|delete|all)\(\s*['"` + "`" + `](/[^'"` + "`" + `\s]*)['"` + "`" + `]`)
	nestCtrl    = regexp.MustCompile(`@Controller\(\s*(?:\{[^}]*path:\s*)?['"]([^'"]*)['"]`)
	nestRoute   = regexp.MustCompile(`@(Get|Post|Put|Patch|Delete|All)\(\s*(?:['"]([^'"]*)['"])?\s*\)`)
	goRoute     = regexp.MustCompile(`\.(GET|POST|PUT|PATCH|DELETE|Get|Post|Put|Patch|Delete|Any|Handle|HandleFunc)\(\s*"(?:([A-Z]+)\s+)?(/[^"]*)"`)
	pyRoute     = regexp.MustCompile(`@\w+\.(get|post|put|patch|delete|route|api_route)\(\s*['"](/[^'"]*)['"]`)
	djangoRoute = regexp.MustCompile(`\b(?:re_)?path\(\s*r?['"]\^?([^'"]*?)\$?['"]`)
	laravelAny  = regexp.MustCompile(`Route::(get|post|put|patch|delete|any)\(\s*['"]/?([^'"]*)['"]`)
	springClass = regexp.MustCompile(`@RequestMapping\(\s*(?:value\s*=\s*|path\s*=\s*)?"([^"]*)"\s*\)\s*(?:@\w+(?:\([^)]*\))?\s*)*(?:public\s+|open\s+)?(?:class|interface)`)
	springRoute = regexp.MustCompile(`@(Get|Post|Put|Delete|Patch|Request)Mapping\(\s*(?:value\s*=\s*|path\s*=\s*)?"([^"]*)"`)
	railsRoute  = regexp.MustCompile(`(?m)^\s*(get|post|put|patch|delete)\s+['"](/?[^'"]+)['"]`)
	railsRes    = regexp.MustCompile(`(?m)^\s*resources?\s+:(\w+)`)
	nextAppAPI  = regexp.MustCompile(`(?:^|/)(?:src/)?app/(.*?)/?route\.(?:ts|js|mjs)$`)
	nextPageAPI = regexp.MustCompile(`(?:^|/)(?:src/)?pages/(api/.*?)(?:/index)?\.(?:ts|js|mjs)$`)
)

// codeRoutes lists the routes defined in the code, for the frameworks vulngo
// reads: Express/Koa/Fastify/Hono, NestJS, Next.js, Go routers and net/http,
// FastAPI/Flask, Django, Laravel, Spring and Rails.
func codeRoutes(r *codebase.Repo) []codeRoute {
	var out []codeRoute
	add := func(f *codebase.File, offset int, method, p string) {
		if n := normRoute(p); n != "" {
			out = append(out, codeRoute{method: strings.ToUpper(method), path: n, raw: p, file: f, line: f.Line(offset)})
		}
	}
	for _, f := range r.Source(jsLangs...) {
		if f.Test || f.Generated {
			continue
		}
		code := f.Code()
		for _, m := range jsRoute.FindAllStringSubmatchIndex(code, 200) {
			add(f, m[0], code[m[2]:m[3]], code[m[4]:m[5]])
		}
		if c := nestCtrl.FindStringSubmatch(code); c != nil {
			for _, m := range nestRoute.FindAllStringSubmatchIndex(code, 200) {
				sub := ""
				if m[4] >= 0 {
					sub = code[m[4]:m[5]]
				}
				add(f, m[0], code[m[2]:m[3]], "/"+c[1]+"/"+sub)
			}
		}
		if m := nextAppAPI.FindStringSubmatch(f.Path); m != nil && !strings.Contains(f.Path, "node_modules") {
			add(f, 0, "", "/"+m[1])
		} else if m := nextPageAPI.FindStringSubmatch(f.Path); m != nil {
			add(f, 0, "", "/"+m[1])
		}
	}
	for _, f := range r.Source("go") {
		if f.Test {
			continue
		}
		code := f.Code()
		for _, m := range goRoute.FindAllStringSubmatchIndex(code, 200) {
			method := code[m[2]:m[3]]
			if m[4] >= 0 {
				method = code[m[4]:m[5]]
			} else if strings.HasPrefix(method, "Handle") || method == "Any" {
				method = ""
			}
			add(f, m[0], method, code[m[6]:m[7]])
		}
	}
	for _, f := range r.Source("py") {
		if f.Test {
			continue
		}
		code := f.Code()
		for _, m := range pyRoute.FindAllStringSubmatchIndex(code, 200) {
			method := code[m[2]:m[3]]
			if method == "route" || method == "api_route" {
				method = ""
			}
			add(f, m[0], method, code[m[4]:m[5]])
		}
		if strings.HasSuffix(f.Path, "urls.py") {
			for _, m := range djangoRoute.FindAllStringSubmatchIndex(code, 200) {
				add(f, m[0], "", "/"+code[m[2]:m[3]])
			}
		}
	}
	for _, f := range r.Source("php") {
		if !strings.Contains(f.Path, "routes/") {
			continue
		}
		prefix := ""
		if path.Base(f.Path) == "api.php" {
			prefix = "/api"
		}
		code := f.Code()
		for _, m := range laravelAny.FindAllStringSubmatchIndex(code, 200) {
			method := code[m[2]:m[3]]
			if method == "any" {
				method = ""
			}
			add(f, m[0], method, prefix+"/"+code[m[4]:m[5]])
		}
	}
	for _, f := range r.Source("java", "kotlin") {
		if f.Test {
			continue
		}
		code := f.Code()
		prefix := ""
		if c := springClass.FindStringSubmatch(code); c != nil {
			prefix = c[1]
		}
		for _, m := range springRoute.FindAllStringSubmatchIndex(code, 200) {
			if springClass.MatchString(code[m[0]:min(len(code), m[1]+200)]) {
				continue // the class-level mapping itself
			}
			method := code[m[2]:m[3]]
			if method == "Request" {
				method = ""
			}
			add(f, m[0], method, prefix+"/"+code[m[4]:m[5]])
		}
	}
	for _, f := range r.Files {
		if !strings.HasSuffix(f.Path, "config/routes.rb") {
			continue
		}
		code := f.Code()
		for _, m := range railsRoute.FindAllStringSubmatchIndex(code, 200) {
			add(f, m[0], code[m[2]:m[3]], "/"+strings.TrimPrefix(code[m[4]:m[5]], "/"))
		}
		for _, m := range railsRes.FindAllStringSubmatchIndex(code, 200) {
			name := code[m[2]:m[3]]
			add(f, m[0], "", "/"+name)
			add(f, m[0], "", "/"+name+"/{id}")
		}
	}
	return out
}

var (
	routeParam  = regexp.MustCompile(`\{[^}/]+\}|:[A-Za-z_]\w*\??|<[^>/]+>|\[\[?\.{0,3}[^\]/]+\]?\]|\(\?P<\w+>[^)]*\)`)
	routeGroups = regexp.MustCompile(`/\([^)/]+\)`)
)

// normRoute makes route paths comparable: parameters in any syntax become
// {}, Next.js route groups and trailing slashes go, case is ignored.
func normRoute(p string) string {
	p = routeGroups.ReplaceAllString("/"+strings.TrimSpace(p), "")
	if strings.ContainsAny(p, "*") {
		return "" // catch-alls are middleware, not endpoints
	}
	p = routeParam.ReplaceAllString(p, "{}")
	for strings.Contains(p, "//") {
		p = strings.ReplaceAll(p, "//", "/")
	}
	if len(p) > 1 {
		p = strings.TrimSuffix(p, "/")
	}
	return strings.ToLower(p)
}

// routesMatch compares normalized paths, allowing one side to carry a prefix
// the other doesn't know (a router mounted under /api, a server base path).
func routesMatch(code, spec string) bool {
	if code == spec {
		return true
	}
	c, s := strings.Split(code, "/")[1:], strings.Split(spec, "/")[1:]
	short, long := c, s
	if len(c) > len(s) {
		short, long = s, c
	}
	if !slices.ContainsFunc(short, func(seg string) bool { return seg != "{}" && seg != "" }) {
		return false // a suffix of only parameters would match anything
	}
	return slices.Equal(short, long[len(long)-len(short):])
}

func firstSegment(p string) string {
	seg, _, _ := strings.Cut(strings.TrimPrefix(p, "/"), "/")
	return seg
}

// commonFirstSegment returns the first segment shared by at least 80% of the
// documented paths ("api", "v1"), or "".
func commonFirstSegment(paths []specPath) string {
	count := map[string]int{}
	for _, p := range paths {
		if seg := firstSegment(p.full); seg != "" && seg != "{}" {
			count[seg]++
		}
	}
	for seg, n := range count {
		if n*5 >= len(paths)*4 && len(paths) >= 3 {
			return seg
		}
	}
	return ""
}

// skipRoute leaves out routes that specs don't document: health checks,
// metrics, the docs themselves, static files and the root.
func skipRoute(p string) bool {
	return p == "/" || undocumentedByNature.MatchString(p) || strings.Contains(p, ".")
}

var undocumentedByNature = regexp.MustCompile(`^/(?:health|healthz|ready|readyz|live|livez|ping|metrics|status|favicon\.ico|robots\.txt|sitemap\.xml|docs|swagger|openapi|api-docs|redoc)\b`)

// specGenerators build the OpenAPI document from the code at run time.
var specGenerators = []struct{ eco, pkg string }{
	{"npm", "@scalar/express-api-reference"}, {"npm", "@scalar/api-reference"}, {"npm", "@scalar/hono-api-reference"},
	{"npm", "@scalar/nestjs-api-reference"}, {"npm", "@scalar/fastify-api-reference"}, {"npm", "@scalar/nextjs-api-reference"},
	{"npm", "swagger-jsdoc"}, {"npm", "swagger-ui-express"}, {"npm", "@asteasolutions/zod-to-openapi"}, {"npm", "zod-openapi"},
	{"npm", "@hono/zod-openapi"}, {"npm", "tsoa"}, {"npm", "@nestjs/swagger"}, {"npm", "@fastify/swagger"}, {"npm", "fastify-swagger"},
	{"npm", "express-openapi"}, {"npm", "next-swagger-doc"}, {"npm", "trpc-openapi"},
	{"pypi", "fastapi"}, {"pypi", "drf-spectacular"}, {"pypi", "drf-yasg"}, {"pypi", "flasgger"}, {"pypi", "apiflask"},
	{"go", "github.com/swaggo/swag"}, {"maven", "springdoc-openapi-starter-webmvc-ui"}, {"composer", "darkaonline/l5-swagger"},
}

// specGenerator names the library that generates the project's spec, if any.
func specGenerator(r *codebase.Repo) string {
	for _, g := range specGenerators {
		if r.HasDep(g.eco, g.pkg) {
			return g.pkg
		}
	}
	return ""
}
