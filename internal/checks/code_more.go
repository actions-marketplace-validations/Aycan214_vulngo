package checks

import (
	"fmt"
	"path"
	"regexp"
	"strings"

	"github.com/Aycan214/vulngo/internal/codebase"
	"github.com/Aycan214/vulngo/internal/scanner"
)

// More code rules: NoSQL operator injection, substring URL allow-lists,
// directory listing turned on in code, rate limits keyed on a spoofable
// header, public metrics endpoints, and password hashing through a helper
// that uses a fast hash.

var (
	ruleInjNoSQL = scanner.Rule{
		ID: "injection.nosql", Title: "Request data used as a database query filter", Severity: scanner.SeverityHigh, CWE: "CWE-943", OWASP: "A03:2021",
		Description: "A value from the request body or query string goes straight into a MongoDB-style query filter. A client can send an object instead of a string ({\"$ne\": null}, {\"$gt\": \"\"}) and so match, change or delete every document, or log in without a password.",
		Remediation: "Turn each value into the type you expect before it reaches the query (String(req.body.id), a validated ObjectId, a schema with zod/joi/class-validator), or use mongo-sanitize / express-mongo-sanitize to strip $ operators. Never pass req.body or req.query objects into a filter.",
	}
	ruleInjWeakURLCheck = scanner.Rule{
		ID: "injection.weak-url-check", Title: "URL allow-list checked with a substring match", Severity: scanner.SeverityMedium, CWE: "CWE-601", OWASP: "A01:2021",
		Description: "A redirect or callback URL is accepted when it merely contains, starts with or ends with an allowed address (url.includes(allowed), indexOf, startsWith). https://evil.example/?https://your-site.com passes such a check, so the allow-list doesn't stop open redirects or token theft.",
		Remediation: "Parse the URL (new URL(value), urllib.parse.urlparse) and compare its exact origin or host with the allow-list; for redirects inside your site, accept only paths that start with a single /.",
	}
	ruleConfigDirListing = scanner.Rule{
		ID: "config.directory-listing", Title: "Directory listing turned on in code", Severity: scanner.SeverityMedium, CWE: "CWE-548", OWASP: "A05:2021",
		Description: "The code or server configuration lists the contents of a folder for anyone (Express serve-index, nginx autoindex on, Apache Options Indexes). Uploads, logs, backups and files nobody linked become browsable and downloadable.",
		Remediation: "Remove the listing (serveIndex middleware, autoindex on, Options +Indexes); serve only the files you mean to publish, and keep logs and uploads out of public folders or behind authentication.",
	}
	ruleSessionsSpoofableLimit = scanner.Rule{
		ID: "sessions.spoofable-rate-limit", Title: "Rate limit keyed on a header clients can forge", Severity: scanner.SeverityMedium, CWE: "CWE-290", OWASP: "A07:2021",
		Description: "The rate limiter counts requests per X-Forwarded-For value. Any client can put a new value in that header on every request, so the limit on logins, password resets or codes never triggers.",
		Remediation: "Key the limiter on the client address your server sees (req.ip with Express' trust proxy set to the exact number of proxies in front of it), or on the account, never on a raw X-Forwarded-For header.",
	}
	ruleRoutesMetrics = scanner.Rule{
		ID: "routes.metrics-public", Title: "Metrics endpoint without authentication", Severity: scanner.SeverityMedium, CWE: "CWE-200", OWASP: "A05:2021",
		Description: "A /metrics (Prometheus) route is registered on the public application without authentication. It reveals versions, internal hostnames, memory, request counts per route and often business numbers, and tells attackers when the service struggles.",
		Remediation: "Serve metrics on a separate internal port or path the load balancer doesn't route, or protect the route (basic auth, a token, an IP allow-list for the scraper).",
	}
)

var (
	nosqlCall      = regexp.MustCompile(`\.(?:find|findOne|findOneAndUpdate|findOneAndDelete|findOneAndReplace|update|updateOne|updateMany|replaceOne|deleteOne|deleteMany|remove|count|countDocuments|distinct)\(\s*\{`)
	nosqlReqField  = regexp.MustCompile(`[:,{]\s*req\.(?:body|query)(?:\.[\w$]+|\[\s*['"][\w$-]+['"]\s*\])\s*[,}\n]`)
	nosqlPyCall    = regexp.MustCompile(`\.(?:find|find_one|update_one|update_many|delete_one|delete_many|count_documents|find_one_and_update)\(\s*\{[^}]{0,300}?request\.(?:json|get_json\(\))`)
	weakURLCheck   = regexp.MustCompile(`(?i)\b(?:url|uri|href|redirect\w*|target\w*|next\w*|return_?to\w*|return_?url\w*|callback\w*|dest\w*|location)\s*\.\s*(?:includes|indexOf|startsWith|endsWith|contains)\s*\(`)
	pathLiteralArg = regexp.MustCompile(`^\s*['"` + "`" + `](?:/|//|:|\.|\?|#|\*|https?:?/*|/[\w-][^'"` + "`" + `]*|[a-z][a-z-]*://)?['"` + "`" + `]\s*\)`)
	allowWord      = regexp.MustCompile(`(?i)allow|trust|white|safe|valid|permit`)
	serveIndexCall = regexp.MustCompile(`\bserveIndex\s*\(`)
	nginxAutoindex = regexp.MustCompile(`(?m)^\s*autoindex\s+on\s*;`)
	apacheIndexes  = regexp.MustCompile(`(?mi)^\s*Options\s+(?:[^#\n]*\s)?\+?Indexes\b`)
	limiterKey     = regexp.MustCompile(`\b(?:keyGenerator|key_func|keyFunc)\b`)
	forwardedFor   = regexp.MustCompile(`(?i)x-forwarded-for|x_forwarded_for`)
	metricsRouteJS = regexp.MustCompile(`\.(?:get|use|all)\(\s*['"` + "`" + `]/(?:metrics|prometheus)['"` + "`" + `]`)
	metricsRouteGo = regexp.MustCompile(`\.(?:Handle|HandleFunc|GET|Get|Any)\(\s*"/(?:metrics|prometheus)"`)
	metricsRoutePy = regexp.MustCompile(`@\w+\.(?:get|route|api_route)\(\s*['"]/(?:metrics|prometheus)['"]`)
	hashFuncJS     = regexp.MustCompile(`(?m)^\s*(?:export\s+)?(?:(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*(?::\s*[\w<>\[\]]+\s*)?=>|(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\()`)
	hashFuncPy     = regexp.MustCompile(`(?m)^\s*def\s+([A-Za-z_]\w*)\s*\(`)
	fastHashJS     = regexp.MustCompile(`createHash\(\s*['"](?:md5|sha1|sha256|sha512)['"]`)
	fastHashPy     = regexp.MustCompile(`hashlib\.(?:md5|sha1|sha256|sha512)\(`)
	passwordArg    = regexp.MustCompile(`(?i)passw(?:or)?d|\bpwd\b`)
)

// eqOperator: { $eq: req.body.email } compares with the value even if it is
// an object, which is the way out that the rule recommends.
var eqOperator = regexp.MustCompile(`\$eq\s*:\s*req\.[\w$.]+`)

// nosqlHits finds request fields used directly as query filter values.
func nosqlHits(r *codebase.Repo) []codeHit {
	var hits []codeHit
	for _, f := range r.Source(jsLangs...) {
		if f.Test || f.Generated {
			continue
		}
		code := f.Code()
		for _, loc := range nosqlCall.FindAllStringIndex(code, 100) {
			open := loc[1] - 1
			end := matchingBrace(code, open, 600)
			if end < 0 {
				continue
			}
			if m := nosqlReqField.FindStringIndex(eqOperator.ReplaceAllStringFunc(code[open:end+1], func(s string) string { return strings.Repeat(" ", len(s)) })); m != nil {
				hits = append(hits, codeHit{file: f, line: f.Line(open + m[0] + 1), match: code[open+m[0] : open+m[1]]})
			}
		}
	}
	for _, f := range r.Source("py") {
		if f.Test || f.Generated {
			continue
		}
		hits = append(hits, findIn([]*codebase.File{f}, nosqlPyCall, 50)...)
	}
	return hits
}

// matchingBrace returns the index of the brace closing code[open], looking
// at most limit bytes ahead, or -1.
func matchingBrace(code string, open, limit int) int {
	depth := 0
	for i := open; i < len(code) && i < open+limit; i++ {
		switch code[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// weakURLHits finds URL allow-lists checked with substring functions.
func weakURLHits(r *codebase.Repo) []codeHit {
	var hits []codeHit
	for _, h := range findIn(r.Source(append([]string{"java", "kotlin", "cs"}, jsLangs...)...), weakURLCheck, 20) {
		if h.file.Test || h.file.Generated {
			continue
		}
		if !weakURLArgOnLine(h.file, h.line) {
			continue
		}
		if allowWord.MatchString(window(h.file, h.line, 3)) {
			hits = append(hits, h)
		}
	}
	return hits
}

// dirListingHits finds directory listings turned on in code or server
// configuration.
func dirListingHits(r *codebase.Repo) []codeHit {
	var hits []codeHit
	for _, h := range findIn(r.Source(jsLangs...), serveIndexCall, 20) {
		if !h.file.Test && !h.file.Generated {
			hits = append(hits, h)
		}
	}
	for _, f := range r.Files {
		base := strings.ToLower(path.Base(f.Path))
		if f.Test || f.Size > codebase.MaxFileSize {
			continue
		}
		switch {
		case strings.HasSuffix(base, ".conf") || base == "nginx.conf" || strings.Contains(f.Path, "nginx"):
			hits = append(hits, findInText(f, nginxAutoindex)...)
			if strings.Contains(f.Path, "apache") || strings.Contains(f.Path, "httpd") {
				hits = append(hits, findInText(f, apacheIndexes)...)
			}
		case base == ".htaccess":
			hits = append(hits, findInText(f, apacheIndexes)...)
		}
	}
	return hits
}

// findInText matches against the file's full text (configuration files the
// code reader doesn't strip comments from).
func findInText(f *codebase.File, re *regexp.Regexp) []codeHit {
	var out []codeHit
	text := f.Text()
	for _, loc := range re.FindAllStringIndex(text, 20) {
		start := loc[0]
		if start < len(text) && text[start] == '\n' {
			start++
		}
		line := f.Line(start)
		if t := strings.TrimSpace(f.LineText(line)); strings.HasPrefix(t, "#") {
			continue
		}
		out = append(out, codeHit{file: f, line: line, match: strings.TrimSpace(text[start:loc[1]])})
	}
	return out
}

// spoofableLimitHits finds rate limiters keyed on X-Forwarded-For.
func spoofableLimitHits(r *codebase.Repo) []codeHit {
	var hits []codeHit
	for _, h := range findIn(r.Source(append([]string{"py"}, jsLangs...)...), limiterKey, 20) {
		if h.file.Test || h.file.Generated {
			continue
		}
		// Read the key function itself: from the keyGenerator up to the
		// next one, at most 300 bytes.
		code := h.file.Code()
		start := lineOffset(h.file, h.line)
		if loc := limiterKey.FindStringIndex(code[start:]); loc != nil {
			start += loc[0]
		}
		end := min(start+300, len(code))
		if next := limiterKey.FindStringIndex(code[start+1 : end]); next != nil {
			end = start + 1 + next[0]
		}
		if forwardedFor.MatchString(code[start:end]) {
			hits = append(hits, h)
		}
	}
	return hits
}

// metricsHits finds /metrics routes registered without authentication.
func metricsHits(r *codebase.Repo) []codeHit {
	var hits []codeHit
	add := func(files []*codebase.File, re *regexp.Regexp) {
		for _, h := range findIn(files, re, 10) {
			if h.file.Test || h.file.Generated {
				continue
			}
			if !authWord.MatchString(h.file.LineText(h.line)) {
				hits = append(hits, h)
			}
		}
	}
	add(r.Source(jsLangs...), metricsRouteJS)
	add(r.Source("go"), metricsRouteGo)
	add(r.Source("py"), metricsRoutePy)
	return hits
}

// wrappedWeakHashHits finds passwords hashed through a helper whose body uses
// a fast hash, e.g. security.hash(password) with hash = createHash('md5').
func wrappedWeakHashHits(r *codebase.Repo) []codeHit {
	type helper struct {
		file *codebase.File
		line int
	}
	collect := func(langs []string, def, fast *regexp.Regexp) map[string]helper {
		out := map[string]helper{}
		for _, f := range r.Source(langs...) {
			if f.Test || f.Generated {
				continue
			}
			code := f.Code()
			for _, m := range def.FindAllStringSubmatchIndex(code, 200) {
				name := ""
				for g := 2; g+1 < len(m); g += 2 {
					if m[g] >= 0 {
						name = code[m[g]:m[g+1]]
						break
					}
				}
				line := f.Line(m[0])
				if name == "" || strings.Contains(strings.ToLower(name), "hmac") {
					continue
				}
				if fast.MatchString(window(f, line+2, 2)) {
					out[name] = helper{file: f, line: line}
				}
			}
		}
		return out
	}
	var hits []codeHit
	find := func(langs []string, helpers map[string]helper) {
		for name, def := range helpers {
			call := regexp.MustCompile(`\b(?:[\w$]+\.)?` + regexp.QuoteMeta(name) + `\(\s*([^)\n]{0,120})\)`)
			for _, f := range r.Source(langs...) {
				if f.Test || f.Generated {
					continue
				}
				code := f.Code()
				for _, m := range call.FindAllStringSubmatchIndex(code, 20) {
					if !passwordArg.MatchString(code[m[2]:m[3]]) {
						continue
					}
					calls, sure := callsHelper(r, f, code[m[0]:m[2]], name, def.file)
					if !calls {
						continue
					}
					hits = append(hits, codeHit{file: f, line: f.Line(m[0]), review: !sure,
						match: fmt.Sprintf("%s() hashes with a fast hash (%s:%d)", name, def.file.Path, def.line)})
				}
			}
		}
	}
	find(jsLangs, collect(jsLangs, hashFuncJS, fastHashJS))
	find([]string{"py"}, collect([]string{"py"}, hashFuncPy, fastHashPy))
	return hits
}

// callsHelper reports whether a call goes to the helper of that name in def,
// and whether that is sure: a value handed in as a parameter could be anything.
// bcrypt.hash() and a hash() of another part of the project are others.
func callsHelper(r *codebase.Repo, f *codebase.File, call, name string, def *codebase.File) (calls, sure bool) {
	receiver, _, member := strings.Cut(strings.TrimRight(call, "( "), "."+name)
	if member && regexp.MustCompile(`(?i)crypt|argon|hasher$`).MatchString(receiver) {
		return false, false
	}
	if f == def || f.Lang == "py" {
		return true, true
	}
	from := name
	if member {
		from = receiver
	}
	spec := importedFrom(f, from)
	if spec == "" {
		return member, false
	}
	return (&routeGraph{repo: r}).resolve(f, spec) == def, true
}

// matchEvidence shows the line and, when the hit carries one, its note.
func matchEvidence(h codeHit) string {
	line := h.file.LineText(h.line)
	if strings.Contains(h.match, "(") && strings.Contains(h.match, "hashes with") {
		return line + " (" + h.match + ")"
	}
	return line
}

// lineOffset is the byte offset of a 1-based line in the file's code.
func lineOffset(f *codebase.File, line int) int {
	code := f.Code()
	off := 0
	for n := 1; n < line; n++ {
		i := strings.IndexByte(code[off:], '\n')
		if i < 0 {
			return len(code)
		}
		off += i + 1
	}
	return off
}

// weakURLArgOnLine reports whether a URL substring call on the line compares
// with something other than a path literal. url.startsWith('/') and
// url.includes(':') check for a relative path, the safe pattern; only
// comparisons with an allowed address count.
func weakURLArgOnLine(f *codebase.File, line int) bool {
	text := f.LineText(line)
	for _, loc := range weakURLCheck.FindAllStringIndex(text, -1) {
		if !pathLiteralArg.MatchString(text[loc[1]:]) {
			return true
		}
	}
	return false
}
