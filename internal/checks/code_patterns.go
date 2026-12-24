package checks

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/Aycan214/vulngo/internal/codebase"
	"github.com/Aycan214/vulngo/internal/scanner"
)

// Source languages read by the pattern checks.
var codeLangs = []string{"js", "ts", "py", "php", "go", "rb", "java", "kotlin", "scala", "cs"}

// langPattern is a regular expression for some languages.
type langPattern struct {
	langs []string
	re    *regexp.Regexp
	// near, if set, must match within nearLines lines of the hit.
	near *regexp.Regexp
}

const nearLines = 3

// findPatterns runs language-specific patterns over the project's source.
func findPatterns(r *codebase.Repo, patterns []langPattern) []codeHit {
	var hits []codeHit
	for _, p := range patterns {
		for _, h := range findIn(r.Source(p.langs...), p.re, 20) {
			if p.near != nil && !p.near.MatchString(window(h.file, h.line, nearLines)) {
				continue
			}
			hits = append(hits, h)
		}
	}
	return hits
}

// window returns the comment-free code of lines line-n .. line+n.
func window(f *codebase.File, line, n int) string {
	code := f.Code()
	lines := strings.Split(code, "\n")
	from, to := max(line-1-n, 0), min(line+n, len(lines))
	if from >= to {
		return ""
	}
	return strings.Join(lines[from:to], "\n")
}

var jsLangs = []string{"js", "ts"}

// ---- passwords (2.1) --------------------------------------------------------

var (
	rulePasswordWeakHash = scanner.Rule{
		ID: "passwords.weak-hash", Title: "Passwords hashed with a fast hash (MD5/SHA)", Severity: scanner.SeverityHigh, CWE: "CWE-916", OWASP: "A02:2021",
		Description: "Passwords are hashed with MD5, SHA-1 or SHA-256/512. These are built to be fast: after a database leak, a single GPU tests billions of guesses per second, so most passwords are recovered within hours.",
		Remediation: "Use a password hashing function: Argon2id, bcrypt (cost 10 or more) or scrypt (password_hash() in PHP, Hash::make in Laravel, Django's default hasher, bcrypt/argon2 packages in Node, golang.org/x/crypto/bcrypt in Go). Re-hash existing passwords on the next login.",
		References:  []string{"https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html"},
	}
	rulePasswordLegacyHash = scanner.Rule{
		ID: "passwords.legacy-hash", Title: "Old passwords still have a fast hash", Severity: scanner.SeverityLow, CWE: "CWE-916", OWASP: "A02:2021",
		Description: "New passwords are hashed the right way; the fast hash (MD5/SHA) is only compared with the hashes of old accounts. The hashes of people who don't sign in again stay as they are: after a database leak, those passwords are recovered within hours.",
		Remediation: "Save the new hash when somebody signs in with an old one. After a few months, reset the passwords that are still old, then remove the comparison. To not wait, hash the old hash itself with bcrypt or Argon2id.",
		References:  []string{"https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html#upgrading-legacy-hashes"},
	}
	rulePasswordPlaintext = scanner.Rule{
		ID: "passwords.plaintext", Title: "Password stored or compared in plain text", Severity: scanner.SeverityHigh, CWE: "CWE-256", OWASP: "A02:2021",
		Description: "A password from the request is written to the database or compared without hashing. Anyone who sees the database (a backup, a leak, an employee) reads every user's password, and users reuse passwords elsewhere.",
		Remediation: "Hash the password before saving (create_user / set_password in Django, Hash::make or the 'hashed' cast in Laravel, bcrypt.hash in Node) and compare with the library's verify function, never with ==.",
		References:  []string{"https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html"},
	}
	rulePasswordLowCost = scanner.Rule{
		ID: "passwords.low-cost", Title: "bcrypt cost factor below 10", Severity: scanner.SeverityLow, CWE: "CWE-916", OWASP: "A02:2021",
		Description: "Passwords are hashed with bcrypt at a cost below 10, which makes guessing leaked hashes many times cheaper than intended.",
		Remediation: "Use a cost of 10 to 12 (the library default is usually fine).",
	}
)

var passwordWord = regexp.MustCompile(`(?i)pass(?:word|wd)?\b|pwd|parola|sifre|şifre`)

var weakHashPatterns = []langPattern{
	{jsLangs, regexp.MustCompile(`createHash\(\s*['"](?:md5|sha1|sha256|sha512)['"]\s*\)\s*\.update\(\s*[^)]*(?i:pass|pwd)`), nil},
	{jsLangs, regexp.MustCompile(`(?i)\b(?:md5|sha1|sha256|sha512)\(\s*[\w.]*(?:pass(?:word)?|pwd)\w*\s*[),]`), nil},
	{jsLangs, regexp.MustCompile(`CryptoJS\.(?:MD5|SHA1|SHA256|SHA512)\(\s*[^)]*(?i:pass|pwd)`), nil},
	{[]string{"py"}, regexp.MustCompile(`hashlib\.(?:md5|sha1|sha224|sha256|sha384|sha512)\(\s*[^)]*(?i:pass|pwd)`), nil},
	{[]string{"py"}, regexp.MustCompile(`hashlib\.new\(\s*['"](?:md5|sha1|sha256|sha512)['"]\s*,\s*[^)]*(?i:pass|pwd)`), nil},
	{[]string{"php"}, regexp.MustCompile(`\b(?:md5|sha1)\(\s*[^;]*\$[\w>-]*(?i:pass|pwd)`), nil},
	{[]string{"php"}, regexp.MustCompile(`\bhash\(\s*['"](?:md5|sha1|sha256|sha512)['"]\s*,\s*[^;]*\$[\w>-]*(?i:pass|pwd)`), nil},
	{[]string{"go"}, regexp.MustCompile(`\b(?:md5|sha1|sha256|sha512)\.Sum(?:256|512)?\(\s*\[\]byte\(\s*[\w.]*(?i:pass|pwd)`), nil},
	{[]string{"java", "kotlin", "scala"}, regexp.MustCompile(`MessageDigest\.getInstance\(\s*"(?:MD5|SHA-?1|SHA-?256|SHA-?512)"`), passwordWord},
	{[]string{"cs"}, regexp.MustCompile(`\b(?:MD5|SHA1|SHA256|SHA512)(?:\.Create\(\)|Managed\(\)|\.HashData\()`), passwordWord},
	{[]string{"rb"}, regexp.MustCompile(`Digest::(?:MD5|SHA1|SHA256|SHA512)\.(?:hex)?digest\(\s*[^)]*(?i:pass|pwd)`), nil},
}

var (
	strongHash  = regexp.MustCompile(`(?i)\bbcrypt\w*\.(?:hash(?:Sync|pw)?|GenerateFromPassword)\(|\bargon2\w*\.(?:hash\w*|IDKey|generate_password_hash)\(|\bscrypt(?:Sync)?\(|\bpassword_hash\(|\bHash::make\(|\bPasswordHasher\(|\bgenerate_password_hash\(|\bBCrypt::Password\.create\b|\bBCryptPasswordEncoder\b`)
	namedHasher = regexp.MustCompile(`(?:\bfunction\s+|\b(?:const|let|var|def|func)\s+)([A-Za-z_]\w*)\s*(?:=|\()`)
	compared    = regexp.MustCompile(`[=!]==?|\btimingSafeEqual\(|\bhash_equals\(|\bcompare_digest\(|\bConstantTimeCompare\(|\bsecure_compare\(`)
)

// typedTwice: the two fields of a form in which a password is chosen.
var typedTwice = regexp.MustCompile(`(?i)confirm|repeat|again|retype|verify|tekrar|password_?2`)

// beforeStrongHash reports whether a fast hash only shortens a password for
// bcrypt, which reads no more than 72 bytes: password = sha512(password) and
// bcrypt after it.
func beforeStrongHash(h codeHit) bool {
	if h.file.Lang != "js" && h.file.Lang != "ts" {
		return false
	}
	names, _ := assignment(h.file.Lang, h.file.LineText(h.line))
	return len(names) == 1 && passwordArg.MatchString(names[0]) && regexp.MustCompile(`(?i)\b(?:bcrypt|argon2|scrypt)`).MatchString(h.file.Code()) &&
		regexp.MustCompile(`(?i)\b(?:hash|compare|exec|verify)\w*\([^;\n]*\b`+regexp.QuoteMeta(names[0])+`\b`).MatchString(below(h.file, h.line, 6))
}

// below returns the n lines after a line.
func below(f *codebase.File, line, n int) string {
	var b strings.Builder
	for i := line + 1; i <= line+n; i++ {
		b.WriteString(f.LineText(i) + "\n")
	}
	return b.String()
}

// onlyChecksOldHashes reports whether a fast password hash is there for the
// accounts from before a better one: the file hashes new passwords with
// bcrypt, Argon2 or scrypt, and the fast hash is only ever compared.
func onlyChecksOldHashes(h codeHit) bool {
	code := h.file.Code()
	if !strongHash.MatchString(code) {
		return false
	}
	text := h.file.LineText(h.line)
	m := namedHasher.FindStringSubmatch(text)
	if m == nil {
		return compared.MatchString(text)
	}
	uses := regexp.MustCompile(`(?m)^.*\b` + regexp.QuoteMeta(m[1]) + `\s*\(.*$|^.*[,({]\s*` + regexp.QuoteMeta(m[1]) + `\s*[,)}].*$`)
	lines := uses.FindAllString(code, -1)
	n := 0
	for _, l := range lines {
		if namedHasher.MatchString(l) && strings.Contains(namedHasher.FindString(l), m[1]) {
			continue
		}
		if !compared.MatchString(l) {
			return false
		}
		n++
	}
	return n > 0
}

var plaintextPatterns = []langPattern{
	// Django: objects.create(password=...) stores the raw value.
	{[]string{"py"}, regexp.MustCompile(`\bobjects\.create\([^)]*\bpassword\s*=`), nil},
	// Comparing a stored password with the submitted one.
	{jsLangs, regexp.MustCompile(`\.password\s*[!=]==?\s*(?:req\.body|body|input|data|dto|credentials|request\.body)\b[\w.]*`), nil},
	{jsLangs, regexp.MustCompile(`(?:req\.body|body|input|data|dto|credentials)\.password\s*[!=]==?\s*\w+\.password\b`), nil},
	{[]string{"py"}, regexp.MustCompile(`\.password\s*[!=]=\s*(?:request\.(?:form|POST|json|data|args)|data|form|payload)\b`), nil},
	{[]string{"php"}, regexp.MustCompile(`->password\s*[!=]==?\s*\$(?:request|_POST|input|data)\b`), nil},
	{[]string{"rb"}, regexp.MustCompile(`\.password\s*==\s*params\[`), nil},
	// Saving the request password as is.
	{jsLangs, regexp.MustCompile(`\bpassword\s*:\s*(?:req\.body|request\.body|body|input|dto|data)\.password\s*[,}\n]`), nil},
	{[]string{"php"}, regexp.MustCompile(`['"]password['"]\s*=>\s*\$request->(?:input\(\s*['"]password['"]\s*\)|password|get\(\s*['"]password['"]\s*\))\s*[,\]]`), nil},
}

var lowCostPatterns = []langPattern{
	{jsLangs, regexp.MustCompile(`bcrypt\w*\.(?:hash|hashSync|genSalt|genSaltSync)\(\s*(?:[\w.]+\s*,\s*)?[1-9]\s*[,)]`), nil},
	{[]string{"go"}, regexp.MustCompile(`bcrypt\.GenerateFromPassword\([^,]+,\s*(?:bcrypt\.MinCost|[1-9])\s*\)`), nil},
	{[]string{"php"}, regexp.MustCompile(`['"]cost['"]\s*=>\s*[1-9]\b`), nil},
	{[]string{"py"}, regexp.MustCompile(`bcrypt\.gensalt\(\s*(?:rounds\s*=\s*)?[1-9]\s*\)`), nil},
	{[]string{"rb"}, regexp.MustCompile(`BCrypt::Engine\.cost\s*=\s*[1-9]\b`), nil},
}

// hashedPasswordCast is Laravel's 'password' => 'hashed' model cast, which
// hashes on assignment.
var hashedPasswordCast = regexp.MustCompile(`['"]password['"]\s*=>\s*['"]hashed['"]`)

type passwordsCheck struct{ codeMarker }

// Passwords looks for weak or missing password hashing.
func Passwords() scanner.Check { return passwordsCheck{} }

func (passwordsCheck) ID() string   { return "passwords" }
func (passwordsCheck) Name() string { return "Password storage" }
func (passwordsCheck) Description() string {
	return "Passwords hashed with MD5/SHA instead of bcrypt/Argon2/scrypt, passwords saved or compared in plain text (incl. Django objects.create(password=...)), bcrypt cost below 10"
}
func (passwordsCheck) Rules() []scanner.Rule {
	return []scanner.Rule{rulePasswordWeakHash, rulePasswordLegacyHash, rulePasswordPlaintext, rulePasswordLowCost}
}

func (passwordsCheck) Run(ctx context.Context, t *scanner.Target) ([]scanner.Finding, error) {
	r, err := repoOf(ctx, t)
	if err != nil {
		return nil, err
	}
	var findings []scanner.Finding
	weak := append(findPatterns(r, weakHashPatterns), wrappedWeakHashHits(r)...)
	weak = slices.DeleteFunc(weak, beforeStrongHash)
	var legacy []codeHit
	weak = slices.DeleteFunc(weak, func(h codeHit) bool {
		old := onlyChecksOldHashes(h)
		if old {
			legacy = append(legacy, h)
		}
		return old
	})
	findings = append(findings, hitFindings(rulePasswordWeakHash, weak, matchEvidence)...)
	findings = append(findings, hitFindings(rulePasswordLegacyHash, legacy, matchEvidence)...)
	plain := findPatterns(r, plaintextPatterns)
	if repoContains(r, []string{"php"}, hashedPasswordCast) {
		plain = dropLang(plain, "php") // the model hashes on assignment
	}
	plain = slices.DeleteFunc(plain, func(h codeHit) bool { return browserCode(h.file) || typedTwice.MatchString(h.match) })
	findings = append(findings, hitFindings(rulePasswordPlaintext, plain, lineEvidence)...)
	findings = append(findings, hitFindings(rulePasswordLowCost, findPatterns(r, lowCostPatterns), lineEvidence)...)
	return findings, ctx.Err()
}

// browserCode reports whether a JavaScript file runs in the browser: a React
// component using hooks or a 'use client' module. A form there sends the
// password to the API; it doesn't store or compare it.
func browserCode(f *codebase.File) bool {
	if f.Lang != "js" && f.Lang != "ts" {
		return false
	}
	code := f.Text()
	return useClient.MatchString(code) || (reactFile.MatchString(f.Path) && reactHook.MatchString(code))
}

var (
	useClient = regexp.MustCompile(`(?m)^\s*['"]use client['"]`)
	reactFile = regexp.MustCompile(`\.(?:jsx|tsx)$`)
	reactHook = regexp.MustCompile(`\buse(?:State|Effect|Form|Mutation|Query|UpdateQuery|Messages|Router|Callback|Memo|Ref|Context)\b|\bmutateAsync\b`)
)

func repoContains(r *codebase.Repo, langs []string, re *regexp.Regexp) bool {
	for _, f := range r.Source(langs...) {
		if re.MatchString(f.Code()) {
			return true
		}
	}
	return false
}

func dropLang(hits []codeHit, lang string) []codeHit {
	var out []codeHit
	for _, h := range hits {
		if h.file.Lang != lang {
			out = append(out, h)
		}
	}
	return out
}

// ---- sql (2.4) ----------------------------------------------------------------

var ruleSQLBuilt = scanner.Rule{
	ID: "sql.string-built", Title: "SQL query built from strings", Severity: scanner.SeverityHigh, CWE: "CWE-89", OWASP: "A03:2021",
	Description: "A SQL query is assembled by concatenating or interpolating values into the query text and passed to a raw query function. If any of those values comes from the user, an attacker can read or change the whole database (SQL injection).",
	Remediation: "Pass values as parameters (placeholders such as ? or $1, named bindings, the ORM's query builder, Prisma's tagged $queryRaw, SQLAlchemy text() with bind parameters); never put them into the query string. Column names must come from an allow-list.",
	References:  []string{"https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html"},
}

const sqlWords = `(?i:\bSELECT\b[^"'` + "`" + `]*\bFROM\b|\bINSERT\s+INTO\b|\bUPDATE\s+\S+\s+SET\b|\bDELETE\s+FROM\b|\bWHERE\b|\bORDER\s+BY\b)`

var sqlPatterns = []langPattern{
	// JS/TS: a raw query function called with a template literal that interpolates.
	{jsLangs, regexp.MustCompile(`\.(?:query|execute|raw|\$queryRawUnsafe|\$executeRawUnsafe|unsafe|whereRaw|orderByRaw|havingRaw|selectRaw|joinRaw)\(\s*` + "`" + `[^` + "`" + `]*` + sqlWords + `[^` + "`" + `]*\$\{`), nil},
	// JS/TS: string concatenation.
	{jsLangs, regexp.MustCompile(`\.(?:query|execute|raw|whereRaw|orderByRaw|\$queryRawUnsafe|\$executeRawUnsafe)\(\s*(?:"[^"\n]*` + sqlWords + `[^"\n]*"|'[^'\n]*` + sqlWords + `[^'\n]*')\s*\+\s*[\w$]`), nil},
	// Python: f-strings, % formatting, + and .format() passed to execute/raw.
	{[]string{"py"}, regexp.MustCompile(`\.(?:execute|executemany|executescript|raw|extra)\(\s*f(?:"[^"\n]*` + sqlWords + `[^"\n]*\{|'[^'\n]*` + sqlWords + `[^'\n]*\{)`), nil},
	{[]string{"py"}, regexp.MustCompile(`\.(?:execute|executemany|raw)\(\s*(?:"[^"\n]*` + sqlWords + `[^"\n]*"|'[^'\n]*` + sqlWords + `[^'\n]*')\s*(?:%\s*[\w(]|\+\s*\w|\.format\()`), nil},
	{[]string{"py"}, regexp.MustCompile(`\btext\(\s*f(?:"[^"\n]*` + sqlWords + `[^"\n]*\{|'[^'\n]*` + sqlWords + `[^'\n]*\{)`), nil},
	// PHP: variables interpolated or concatenated into a query.
	{[]string{"php"}, regexp.MustCompile(`(?:mysqli_query\(\s*[^,\n]+,|->query\(|->exec\(|DB::(?:select|statement|unprepared|raw)\(|->(?:whereRaw|selectRaw|orderByRaw|havingRaw)\()\s*"[^"\n]*` + sqlWords + `[^"\n]*\$\w`), nil},
	{[]string{"php"}, regexp.MustCompile(`(?:mysqli_query\(\s*[^,\n]+,|->query\(|->exec\(|DB::(?:select|statement|unprepared|raw)\(|->(?:whereRaw|selectRaw|orderByRaw|havingRaw)\()\s*(?:"[^"\n]*` + sqlWords + `[^"\n]*"|'[^'\n]*` + sqlWords + `[^'\n]*')\s*\.\s*\$`), nil},
	// Go: fmt.Sprintf or + into Query/Exec.
	{[]string{"go"}, regexp.MustCompile(`\.(?:Query|QueryRow|Exec|QueryContext|QueryRowContext|ExecContext|Raw|Select|Get)\(\s*(?:ctx\s*,\s*|&\w+\s*,\s*)?fmt\.Sprintf\(\s*"[^"\n]*` + sqlWords), nil},
	{[]string{"go"}, regexp.MustCompile(`\.(?:Query|QueryRow|Exec|QueryContext|QueryRowContext|ExecContext|Raw)\(\s*(?:ctx\s*,\s*)?"[^"\n]*` + sqlWords + `[^"\n]*"\s*\+\s*\w`), nil},
	// Java, Kotlin: concatenation into JDBC/JPA.
	{[]string{"java", "kotlin", "scala"}, regexp.MustCompile(`\.(?:createQuery|createNativeQuery|executeQuery|executeUpdate|prepareStatement|execute|queryForList|queryForObject|update)\(\s*"[^"\n]*` + sqlWords + `[^"\n]*"\s*\+\s*\w`), nil},
	// C#: interpolated or concatenated raw SQL.
	{[]string{"cs"}, regexp.MustCompile(`(?:new\s+SqlCommand|FromSqlRaw|ExecuteSqlRaw|ExecuteSqlRawAsync|ExecuteSqlCommand|SqlQueryRaw)\(\s*(?:\$"[^"\n]*` + sqlWords + `[^"\n]*\{|"[^"\n]*` + sqlWords + `[^"\n]*"\s*\+)`), nil},
	// Ruby: string interpolation in where / find_by_sql.
	{[]string{"rb"}, regexp.MustCompile(`\.(?:where|find_by_sql|execute|order|select|having|joins)\(\s*"[^"\n]*` + sqlWords + `?[^"\n]*#\{`), nil},
}

// sqlVarCalls matches raw SQL calls that receive a query variable (e.g.
// $query = "SELECT ... $id"; mysqli_query($db, $query);) so 2-line SQL
// assembly is caught alongside inline calls. Capture group 1 is the variable.
var sqlVarCalls = []langPattern{
	{jsLangs, regexp.MustCompile(`\.(?:query|execute|raw|\$queryRawUnsafe|\$executeRawUnsafe|unsafe|whereRaw|orderByRaw|havingRaw|selectRaw|joinRaw)\(\s*([A-Za-z_$][\w$]*)\s*[,)]`), nil},
	{[]string{"py"}, regexp.MustCompile(`\.(?:execute|executemany|executescript|raw|extra)\(\s*([A-Za-z_]\w*)\s*[,)]`), nil},
	{[]string{"php"}, regexp.MustCompile(`(?:mysqli_query\(\s*[^,\n]+,\s*|->query\(\s*|->exec\(\s*|DB::(?:select|statement|unprepared|raw)\(\s*|->(?:whereRaw|selectRaw|orderByRaw|havingRaw)\(\s*)(\$[A-Za-z_]\w*)\s*[,)]`), nil},
	{[]string{"go"}, regexp.MustCompile(`\.(?:Query|QueryRow|Exec|QueryContext|QueryRowContext|ExecContext|Raw|Select|Get)\(\s*(?:ctx\s*,\s*|&\w+\s*,\s*)?([A-Za-z_]\w*)\s*[,)]`), nil},
	{[]string{"java", "kotlin", "scala"}, regexp.MustCompile(`\.(?:createQuery|createNativeQuery|executeQuery|executeUpdate|prepareStatement|execute|queryForList|queryForObject|update)\(\s*([A-Za-z_]\w*)\s*[,)]`), nil},
	{[]string{"cs"}, regexp.MustCompile(`(?:new\s+SqlCommand|FromSqlRaw|ExecuteSqlRaw|ExecuteSqlRawAsync|ExecuteSqlCommand|SqlQueryRaw)\(\s*([A-Za-z_]\w*)\s*[,)]`), nil},
	{[]string{"rb"}, regexp.MustCompile(`\.(?:where|find_by_sql|execute|order|select|having|joins)\(\s*([A-Za-z_]\w*)\s*[,)]`), nil},
}

// dynamicSQLByLang matches an assignment RHS that builds a SQL string with
// interpolation, concatenation or string formatting (never a static query).
var dynamicSQLByLang = map[string]*regexp.Regexp{
	"js":   regexp.MustCompile("(?:`[^`]*" + sqlWords + "[^`]*\\$\\{|(?:\"[^\"\\n]*" + sqlWords + "[^\"\\n]*\"|'[^'\\n]*" + sqlWords + "[^'\\n]*')\\s*\\+\\s*[\\w$])"),
	"py":   regexp.MustCompile(`(?:f(?:"[^"\n]*` + sqlWords + `[^"\n]*\{|'[^'\n]*` + sqlWords + `[^'\n]*\{)|(?:"[^"\n]*` + sqlWords + `[^"\n]*"|'[^'\n]*` + sqlWords + `[^'\n]*')\s*(?:%\s*[\w(]|\+\s*\w|\.format\())`),
	"php":  regexp.MustCompile(`(?:"[^"\n]*` + sqlWords + `[^"\n]*\$\w|(?:"[^"\n]*` + sqlWords + `[^"\n]*"|'[^'\n]*` + sqlWords + `[^'\n]*')\s*\.\s*\$)`),
	"go":   regexp.MustCompile(`(?:fmt\.Sprintf\(\s*"[^"\n]*` + sqlWords + `|"[^"\n]*` + sqlWords + `[^"\n]*"\s*\+\s*\w)`),
	"java": regexp.MustCompile(`(?:"[^"\n]*` + sqlWords + `[^"\n]*"\s*\+\s*\w|\$"[^"\n]*` + sqlWords + `[^"\n]*\{)`),
	"rb":   regexp.MustCompile(`"[^"\n]*` + sqlWords + `[^"\n]*#\{`),
}

// varBuiltDynamicSQL reports whether varName was assigned a dynamically
// assembled SQL string within the enclosing function before callLine.
func varBuiltDynamicSQL(lang string, lines []string, callLine int, varName string) bool {
	fl := flowLang(lang)
	dyn := dynamicSQLByLang[fl]
	if dyn == nil || varName == "" {
		return false
	}
	from := max(0, callLine-40)
	for i := callLine - 2; i >= from; i-- {
		if i < 0 || i >= len(lines) {
			continue
		}
		if names, rhs := assignment(lang, lines[i]); len(names) > 0 && slices.Contains(names, varName) {
			return dyn.MatchString(rhs)
		}
		if startsFunction(fl, lines[i]) {
			break
		}
	}
	return false
}

var (
	migrationFile = regexp.MustCompile(`(?i)(?:^|/)(?:migrations?|migrate|seeds?|seeders?)/`)
	sqlNames      = regexp.MustCompile(`(?i)^(?:this\.|self\.|options\.|config\.)|table|schema|column|collection|database|dialect|quote|escape|identifier`)
)

// onlyNames reports whether everything in a JavaScript query that can change
// is the name of a table or a column, or a setting of the object itself. Such
// a query can't use placeholders there; it deserves a look, not an alarm.
func onlyNames(f *codebase.File, line int, args string) bool {
	if f.Lang != "js" && f.Lang != "ts" {
		return false
	}
	parts := splitTopLevel(args)
	if len(parts) == 0 {
		return false
	}
	expr := parts[0]
	if jsName.MatchString(expr) {
		expr = lastValue(f, line, expr)
	}
	open := 0
	pos := lineOffset(f, line)
	for _, p := range pieces(expr) {
		if p.expr == "" || fixedExpr(f, pos, p.expr) {
			continue
		}
		if !sqlNames.MatchString(p.expr) {
			return false
		}
		open++
	}
	return open > 0
}

type sqlCheck struct{ codeMarker }

// SQL finds queries assembled from strings.
func SQL() scanner.Check { return sqlCheck{} }

func (sqlCheck) ID() string   { return "sql" }
func (sqlCheck) Name() string { return "SQL injection risk" }
func (sqlCheck) Description() string {
	return "SQL built with string concatenation, template literals, f-strings, sprintf or interpolation and passed to raw query functions (Node, Python, PHP, Go, Java, C#, Ruby)"
}
func (sqlCheck) Rules() []scanner.Rule { return []scanner.Rule{ruleSQLBuilt} }

func (sqlCheck) Run(ctx context.Context, t *scanner.Target) ([]scanner.Finding, error) {
	r, err := repoOf(ctx, t)
	if err != nil {
		return nil, err
	}
	// With the flow analysis, a query that request data reaches is high; one
	// built from other variables (column names, constants) is medium.
	var hits []sinkHit
	seen := map[string]bool{}
	addHit := func(f *codebase.File, line int, args string) {
		key := fmt.Sprintf("%s:%d", f.Path, line)
		if seen[key] {
			return
		}
		seen[key] = true
		src, tainted := flowFrom(f, line, args)
		h := sinkHit{codeHit: codeHit{file: f, line: line}, sev: scanner.SeverityMedium, fromSrc: src, what: "SQL"}
		if tainted {
			h.sev = scanner.SeverityHigh
		} else {
			h.note = "built from variables: make sure none of them comes from the request"
			if migrationFile.MatchString(f.Path) {
				h.sev, h.note = scanner.SeverityLow, "built from variables, in a migration that no request reaches"
			}
			h.review = onlyNames(f, line, args)
		}
		hits = append(hits, h)
	}
	for _, p := range sqlPatterns {
		for _, f := range r.Source(p.langs...) {
			code := f.Code()
			for _, loc := range p.re.FindAllStringIndex(code, 20) {
				start := loc[0]
				if code[start] == '\n' {
					start++
				}
				line := f.Line(start)
				args := code[start:loc[1]]
				if open := strings.IndexByte(code[start:loc[1]], '('); open >= 0 {
					if fixedExpr(f, start, firstArg(code, start+open)) {
						continue // only the source code's own text and numbers
					}
					args = callArgs(code, start+open)
				}
				addHit(f, line, args)
			}
		}
	}
	for _, p := range sqlVarCalls {
		for _, f := range r.Source(p.langs...) {
			code := f.Code()
			var lines []string
			// Every call is examined: the pattern matches safe calls too
			// (db.query(sql, params)), so a cap would let a file's first safe
			// queries hide a later injection.
			for _, m := range p.re.FindAllStringSubmatchIndex(code, -1) {
				start := m[0]
				if code[start] == '\n' {
					start++
				}
				line := f.Line(start)
				varName := code[m[2]:m[3]]
				if lines == nil {
					lines = strings.Split(code, "\n")
				}
				if !varBuiltDynamicSQL(f.Lang, lines, line, varName) || fixedExpr(f, start, varName) {
					continue
				}
				args := varName
				if open := strings.IndexByte(code[start:m[1]], '('); open >= 0 {
					args = callArgs(code, start+open)
				}
				addHit(f, line, args)
			}
		}
	}
	return sinkFindings(ruleSQLBuilt, hits), ctx.Err()
}

// ---- logging (2.12) -----------------------------------------------------------

var ruleLoggingSensitive = scanner.Rule{
	ID: "logging.sensitive", Title: "Passwords or tokens written to logs", Severity: scanner.SeverityMedium, CWE: "CWE-532", OWASP: "A09:2021",
	Description: "A log statement prints a password, token, secret or a whole request body that contains them. Logs are kept for months, copied to monitoring services and read by many people.",
	Remediation: "Log only what you need (user ID, outcome), never credentials or full request bodies; add redaction to the logger for fields such as password, token and authorization.",
}

var (
	logCall      = regexp.MustCompile(`(?:\bconsole\.(?:log|info|debug|warn|error|trace)|\blogger\.\w+|\blogging\.\w+|\blog\.(?:Print\w*|Fatal\w*|info|debug|warn|error|Info|Debug|Warn|Error)|\bwinston\.\w+|\bpino\.\w+|\bprint|\bLog::\w+|\berror_log|\bvar_dump|\bfmt\.Print\w*|\bSystem\.out\.print\w*|\bRails\.logger\.\w+|\bputs|\bslog\.\w+|\bzap\.\w+|\bp\b)\s*\(`)
	sensitiveVar = regexp.MustCompile(`(?i)\b\w*(?:password|passwd|pwd|secret|token|authorization|apikey|api_key|cardnumber|card_number|cvv|tckn)\w*\b`)
	bodyDump     = regexp.MustCompile(`(?:\breq\.body\b|\brequest\.body\b|\brequest\.(?:form|POST|json|data|get_json\(\))|\$request->all\(\)|\$_POST\b|\$_REQUEST\b|\bparams\b|\breq\.headers\b|\brequest\.headers\b)`)
	authFile     = regexp.MustCompile(`(?i)auth|login|signin|sign-in|register|signup|password|session|account|payment|checkout|token`)
	stringLit    = regexp.MustCompile(`"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'`)
	interpolated = regexp.MustCompile(`\$\{([^}]*)\}|#\{([^}]*)\}|\{([^}"']*)\}`)
	templateLit  = regexp.MustCompile("`[^`]*`")
	flaskMaxSize = regexp.MustCompile(`MAX_CONTENT_LENGTH`)
)

// onlyAsked: parts of a log line that say something about a value but not the
// value: tokens.length, or password ? 'changed' : 'the same'.
var onlyAsked = regexp.MustCompile(`!{0,2}[\w$.]+\s*\?\s*(?:[^.:?]|$)|[\w$.]+\.length\b|!!?[\w$.]+|\btypeof\s+[\w$.]+`)

// modelTokens: tokens that are counted, those of a language model or of a
// rate limit, and flags about a value (Boolean(tokens?.id), hasToken).
var modelTokens = regexp.MustCompile(`(?i)\b[\w$.]*(?:prompt|completion|input|output|max|min|total|cached?|context|reasoning|remaining|estimated|used|budget|num|count)_?tokens?\b[\w$]*|\b[\w$.]*tokens?_?(?:usage|count|cost|limit|budget|credits|per|total|value|config|balance|spent|window|multiplier|type)\w*|\bBoolean\([^()]*\)|\b(?-i:has|is|needs|should|no)(?-i:_|[A-Z])\w*`)

// callArgs returns the text of a call's arguments starting at the opening
// parenthesis, on the same line or a few after it.
func callArgs(code string, open int) string {
	depth := 0
	for i := open; i < len(code) && i < open+400; i++ {
		switch code[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return code[open+1 : i]
			}
		}
	}
	return ""
}

type loggingCheck struct{ codeMarker }

// Logging finds log statements that print credentials.
func Logging() scanner.Check { return loggingCheck{} }

func (loggingCheck) ID() string   { return "logging" }
func (loggingCheck) Name() string { return "Sensitive data in logs" }
func (loggingCheck) Description() string {
	return "Log statements that print passwords, tokens, secrets, card numbers or whole request bodies in authentication and payment code"
}
func (loggingCheck) Rules() []scanner.Rule { return []scanner.Rule{ruleLoggingSensitive} }

func (loggingCheck) Run(ctx context.Context, t *scanner.Target) ([]scanner.Finding, error) {
	r, err := repoOf(ctx, t)
	if err != nil {
		return nil, err
	}
	var hits []codeHit
	for _, f := range r.Source(codeLangs...) {
		code := f.Code()
		if code == "" {
			continue
		}
		for _, loc := range logCall.FindAllStringIndex(code, 200) {
			args := callArgs(code, loc[1]-1)
			if args == "" {
				continue
			}
			// Values inside template strings and f-strings count; plain
			// message text doesn't ("Invalid password" is fine).
			var exprs []string
			for _, m := range interpolated.FindAllStringSubmatch(args, -1) {
				exprs = append(exprs, m[1]+m[2]+m[3])
			}
			outside := stringLit.ReplaceAllString(args, `""`)
			outside = templateLit.ReplaceAllString(outside, "``")
			candidate := onlyAsked.ReplaceAllString(modelTokens.ReplaceAllString(outside+" "+strings.Join(exprs, " "), " "), " ")
			sensitive := sensitiveVar.MatchString(candidate) && !onlyMeta(candidate)
			if !sensitive && bodyDump.MatchString(candidate) && authFile.MatchString(f.Path) {
				sensitive = true
			}
			if sensitive {
				hits = append(hits, codeHit{file: f, line: f.Line(loc[0])})
			}
		}
	}
	return hitFindings(ruleLoggingSensitive, hits, lineEvidence), ctx.Err()
}

// onlyMeta recognises log arguments that mention a sensitive word only as
// metadata (token expiry, password length, a "has token" flag).
func onlyMeta(s string) bool {
	matches := sensitiveVar.FindAllString(s, -1)
	for _, m := range matches {
		l := strings.ToLower(m)
		if !(strings.Contains(l, "expir") || strings.Contains(l, "length") || strings.Contains(l, "count") || strings.HasPrefix(l, "has") ||
			strings.HasPrefix(l, "is") || strings.Contains(l, "reset") || strings.Contains(l, "type") || strings.Contains(l, "valid") ||
			strings.Contains(l, "policy") || strings.Contains(l, "strength") || strings.Contains(l, "name") || strings.HasSuffix(l, "id")) {
			return false
		}
	}
	return len(matches) > 0
}

// ---- pii (2.13) -----------------------------------------------------------------

var (
	rulePIICVV = scanner.Rule{
		ID: "pii.cvv-stored", Title: "Card security code (CVV) is stored", Severity: scanner.SeverityHigh, CWE: "CWE-312", OWASP: "A02:2021",
		Description: "A database field holds the card security code (CVV/CVC). PCI DSS forbids storing it after authorisation, even encrypted; doing so ends card acceptance and invites fines.",
		Remediation: "Remove the field and let the payment provider (iyzico, PayTR, Stripe, ...) handle card data through its hosted form or tokens.",
		References:  []string{"https://www.pcisecuritystandards.org/"},
	}
	rulePIICard = scanner.Rule{
		ID: "pii.card-unencrypted", Title: "Card number stored without encryption", Severity: scanner.SeverityHigh, CWE: "CWE-312", OWASP: "A02:2021",
		Description: "A database field holds full card numbers with no sign of encryption. PCI DSS requires card numbers to be unreadable wherever they are stored; a database leak exposes every customer's card.",
		Remediation: "Don't store card numbers: use the payment provider's tokens (card_token, customer IDs). If you must, encrypt the field and keep only the last four digits readable.",
	}
	rulePIIID = scanner.Rule{
		ID: "pii.id-unencrypted", Title: "National ID numbers stored without encryption", Severity: scanner.SeverityMedium, CWE: "CWE-312", OWASP: "A02:2021",
		Description: "A database field holds T.C. kimlik numbers (TCKN) or other national identity numbers in plain text. KVKK article 12 requires appropriate technical measures; identity numbers are a common target and enable fraud.",
		Remediation: "Store identity numbers only if the law requires it, encrypt the column (application-level or database encryption), and show them masked.",
		References:  []string{"https://www.kvkk.gov.tr/"},
	}
	rulePIISpecial = scanner.Rule{
		ID: "pii.special-category", Title: "Special category personal data stored", Severity: scanner.SeverityLow, CWE: "CWE-359", OWASP: "A04:2021",
		Description: "The data model stores health, biometric, religious or similar special category data (KVKK article 6, GDPR article 9). Processing it needs explicit consent or a legal basis and additional security measures defined by the KVKK Board.",
		Remediation: "Confirm the legal basis, collect explicit consent where required, encrypt and restrict access to these fields, and log who reads them.",
	}
)

var (
	cvvField     = `(?i:cvv2?|cvc2?|card_?verification(?:_?code)?|card_?security_?code|security_?code)`
	cardField    = `(?i:card_?number|cc_?number|credit_?card(?:_?number|_?no)?|card_?no|kart_?no|kart_?numarasi|pan_?number)`
	idField      = `(?i:tc_?kimlik(?:_?no)?|tckn|tc_?no|kimlik_?no|identity_?number|national_?id(?:_?number)?|ssn|social_?security(?:_?number)?)`
	specialField = `(?i:blood_?type|kan_?grubu|diagnos[ie]s|tani|medical_?(?:history|record|condition)s?|health_?(?:status|record|condition)s?|disability|engel_?durumu|religion|din|ethnicity|biometric\w*|fingerprint_?(?:image|template|data|scan)|criminal_?record|sabika\w*)`
)

// schemaPattern finds a field definition in common ORMs and migrations.
func schemaPattern(field string) []langPattern {
	f := `\b` + field + `\b`
	return []langPattern{
		{jsLangs, regexp.MustCompile(`(?m)^[ \t]*['"]?` + field + `['"]?\s*[?!]?\s*:\s*(?:\{\s*type\s*:\s*)?(?:String|Number|DataTypes\.\w+|Sequelize\.\w+|string|number|varchar|text|"string"|'string')\b`), nil},
		{[]string{"py"}, regexp.MustCompile(`(?m)^[ \t]*` + f + `\s*[:=]\s*(?:models\.\w+Field|Column\(|db\.Column\(|mapped_column\(|Mapped\[|fields\.\w+|CharField|IntegerField)`), nil},
		{[]string{"php"}, regexp.MustCompile(`\$table->\w+\(\s*['"]` + field + `['"]`), nil},
		{[]string{"rb"}, regexp.MustCompile(`\bt\.\w+\s+:` + field + `\b`), nil},
		{[]string{"go"}, regexp.MustCompile(`(?m)^[ \t]*` + field + `[ \t]+(?:string|int64|sql\.NullString)[ \t]+` + "`"), nil},
		{[]string{"java", "kotlin", "cs"}, regexp.MustCompile(`(?:private|public|protected|val|var)\s+(?:String|string|Long|long)?\s*` + f), nil},
	}
}

// encryptionHint marks a field definition that is encrypted.
var encryptionHint = regexp.MustCompile(`(?i)encrypt|cipher|crypt|fernet|vault|kms|@Convert|EncryptedType|sealed`)

var (
	// ambiguousHealth: fields that trees, servers and machines have as well.
	ambiguousHealth = regexp.MustCompile(`(?i)health|diagnos|\btani\b|\bdin\b`)
	modelStart      = regexp.MustCompile(`(?im)\bcreate\s+table\s+(?:if\s+not\s+exists\s+)?["` + "`" + `\[]?(?:\w+["` + "`" + `\]]?\.["` + "`" + `\[]?)?(\w+)|^\s*model\s+(\w+)\s*\{|\bSchema::(?:create|table)\(\s*['"](\w+)|\bcreate_table\s*\(?\s*[:"'](\w+)|\b(?:const|let|var)\s+(\w+)\s*=\s*(?:new\s+)?(?:\w+\.)*(?:Schema|define|pgTable|mysqlTable|sqliteTable)\(|\b(?:class|interface|type)\s+(\w+)|\bdefine\(\s*['"](\w+)`)
	personModel     = regexp.MustCompile(`(?i)user|person|people|patient|member|employee|staff|customer|client|student|profile|account|child|athlete|donor|applicant|candidate|resident|passenger|guest|medical|clinic|appointment|health_?(?:record|data)|examination|hasta|kisi|uye|kullanici|personel|calisan|ogrenci|musteri|sporcu|aday|cocuk|randevu|muayene`)
	personField     = regexp.MustCompile(`(?i)\b(?:first_?name|last_?name|full_?name|surname|birth_?(?:date|day)|date_?of_?birth|dob|gender|patient_?id|blood_?type|dogum_?tarihi|cinsiyet|soyad\w*|hasta_?id|tckn|kan_?grubu)\b`)
)

// aboutPeople reports whether the table or model around a field describes
// people. A field outside any model that vulngo recognises counts.
func aboutPeople(h codeHit) bool {
	code := h.file.Code()
	lines := strings.SplitAfterN(code, "\n", h.line+1)
	at := 0
	for _, l := range lines[:min(h.line, len(lines))] {
		at += len(l)
	}
	name, from := "", 0
	for _, m := range modelStart.FindAllStringSubmatchIndex(code[:at], -1) {
		for g := 2; g+1 < len(m); g += 2 {
			if m[g] >= 0 {
				name, from = code[m[g]:m[g+1]], m[0]
			}
		}
	}
	if name == "" || personModel.MatchString(name) {
		return true
	}
	end := len(code)
	if next := modelStart.FindStringIndex(code[at:]); next != nil {
		end = at + next[0]
	}
	return personField.MatchString(code[from:end])
}

type piiCheck struct{ codeMarker }

// PII finds sensitive personal and card data fields stored in plain text.
func PII() scanner.Check { return piiCheck{} }

func (piiCheck) ID() string   { return "pii" }
func (piiCheck) Name() string { return "Personal & card data storage" }
func (piiCheck) Description() string {
	return "Data model fields for CVV, card numbers and TCKN / national IDs without encryption, and KVKK special category data (health, biometrics, religion, ...) in Prisma, Mongoose, Sequelize, TypeORM, Django, SQLAlchemy, Laravel, Rails, GORM, JPA and SQL schemas"
}
func (piiCheck) Rules() []scanner.Rule {
	return []scanner.Rule{rulePIICVV, rulePIICard, rulePIIID, rulePIISpecial}
}

func (piiCheck) Run(ctx context.Context, t *scanner.Target) ([]scanner.Finding, error) {
	r, err := repoOf(ctx, t)
	if err != nil {
		return nil, err
	}
	schemaFiles := r.Select(func(f *codebase.File) bool {
		return !f.Test && !f.Generated && (strings.HasSuffix(f.Path, ".prisma") || f.Lang == "sql")
	})
	find := func(field string, encryptedOK bool) []codeHit {
		hits := findPatterns(r, schemaPattern(field))
		prisma := regexp.MustCompile(`(?m)^[ \t]*` + field + `\s+String\b`)
		sqlCol := regexp.MustCompile(`(?im)^[ \t]*["` + "`" + `]?` + field + `["` + "`" + `]?\s+(?:(?:var)?char|text)\b`)
		for _, f := range schemaFiles {
			re := sqlCol
			if strings.HasSuffix(f.Path, ".prisma") {
				re = prisma
			}
			for _, loc := range re.FindAllStringIndex(f.Code(), 10) {
				hits = append(hits, codeHit{file: f, line: f.Line(loc[0])})
			}
		}
		if !encryptedOK {
			return hits
		}
		var out []codeHit
		for _, h := range hits {
			// Only the field's own line and the one above it (a decorator)
			// count: a neighbouring encrypted field says nothing.
			own := h.file.LineText(h.line-1) + "\n" + h.file.LineText(h.line)
			if !encryptionHint.MatchString(own) && !encryptedCast(r, h.file.LineText(h.line)) {
				out = append(out, h)
			}
		}
		return out
	}
	var findings []scanner.Finding
	findings = append(findings, hitFindings(rulePIICVV, find(cvvField, false), lineEvidence)...)
	findings = append(findings, hitFindings(rulePIICard, find(cardField, true), lineEvidence)...)
	findings = append(findings, hitFindings(rulePIIID, find(idField, true), lineEvidence)...)
	special := slices.DeleteFunc(find(specialField, false), func(h codeHit) bool {
		return ambiguousHealth.MatchString(h.file.LineText(h.line)) && !aboutPeople(h)
	})
	findings = append(findings, hitFindings(rulePIISpecial, special, lineEvidence)...)
	return findings, ctx.Err()
}

var castEncrypted = regexp.MustCompile(`['"](\w+)['"]\s*=>\s*['"]encrypted`)

// encryptedCast reports whether a Laravel model casts the field on this
// migration line to 'encrypted'.
func encryptedCast(r *codebase.Repo, line string) bool {
	casts := map[string]bool{}
	for _, f := range r.Source("php") {
		for _, m := range castEncrypted.FindAllStringSubmatch(f.Code(), -1) {
			casts[strings.ToLower(m[1])] = true
		}
	}
	for name := range casts {
		if strings.Contains(strings.ToLower(line), "'"+name+"'") || strings.Contains(strings.ToLower(line), `"`+name+`"`) {
			return true
		}
	}
	return false
}

// ---- input: validation and uploads (2.10, 2.11) ------------------------------

var (
	ruleInputNoValidation = scanner.Rule{
		ID: "input.no-validation", Title: "No input validation library", Severity: scanner.SeverityLow, CWE: "CWE-20", OWASP: "A03:2021",
		Description: "The code reads request bodies, but the project uses no validation library or framework validation. Unchecked input causes crashes, wrong data in the database and is the entry point for injection attacks.",
		Remediation: "Validate every request body against a schema: zod, joi, yup or class-validator in Node, pydantic or Django forms/serializers in Python, $request->validate / FormRequest in Laravel, go-playground/validator or binding tags in Go.",
	}
	ruleUploadNoLimit = scanner.Rule{
		ID: "input.upload-no-limit", Title: "File upload without a size limit", Severity: scanner.SeverityMedium, CWE: "CWE-400", OWASP: "A04:2021",
		Description: "File uploads are accepted without a maximum size. A few large uploads fill the disk or memory and take the site down.",
		Remediation: "Set a size limit in the upload middleware (multer limits.fileSize, express-fileupload limits, formidable maxFileSize, MAX_CONTENT_LENGTH in Flask, 'max:' in Laravel rules, http.MaxBytesReader in Go) and at the reverse proxy (client_max_body_size).",
	}
	ruleUploadNoType = scanner.Rule{
		ID: "input.upload-no-type-check", Title: "File upload without a type check", Severity: scanner.SeverityMedium, CWE: "CWE-434", OWASP: "A04:2021",
		Description: "Uploaded files are stored without checking their type. An attacker can upload an HTML or SVG file with scripts, or a .php file that runs on the server.",
		Remediation: "Allow only the types you need (multer fileFilter, 'mimes:' / 'image' rules in Laravel, an extension allow-list with secure_filename in Flask), check the content, store uploads outside the web root or in object storage, and serve them with Content-Disposition: attachment.",
		References:  []string{"https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html"},
	}
)

var (
	bodyRead = map[string]*regexp.Regexp{
		"js":  regexp.MustCompile(`\breq\.body\b|\brequest\.json\(\)|\bawait\s+\w+\.formData\(\)|\bctx\.request\.body\b|@Body\(`),
		"py":  regexp.MustCompile(`\brequest\.(?:json|form|POST|data|get_json)\b`),
		"php": regexp.MustCompile(`\$request->(?:input|all|get|post|only)\(|\$_POST\b`),
		"go":  regexp.MustCompile(`\.(?:ShouldBind\w*|Bind\w*|BodyParser)\(|json\.NewDecoder\(\s*r\.Body\)`),
		"rb":  regexp.MustCompile(`\bparams\.(?:require|permit)|\bparams\[`),
	}
	validationUse = map[string]*regexp.Regexp{
		"js":  regexp.MustCompile(`\.safeParse\(|[Ss]chema\.parse\(|Joi\.|yup\.|z\.object|celebrate\(|checkSchema|\bbody\(\s*['"]|schema\s*:\s*\{|ValidationPipe|@Is[A-Z]\w*\(|validate\(`),
		"py":  regexp.MustCompile(`forms\.\w*Form|serializers\.\w*Serializer|BaseModel\)|Schema\)|validate\(`),
		"php": regexp.MustCompile(`->validate\(|extends\s+FormRequest|Validator::make|->validateWith\(`),
		"go":  regexp.MustCompile(`validator\.New\(|binding:"[^"]*required|validate:"|\.Validate\(`),
		"rb":  regexp.MustCompile(`\bvalidates\b|validates_\w+|\.permit\(`),
	}
	langEcosystem = map[string]string{"js": "npm", "py": "pypi", "php": "composer", "go": "go", "rb": "gem"}
)

var validationDeps = map[string][]string{
	"npm":      {"zod", "joi", "@hapi/joi", "yup", "express-validator", "class-validator", "valibot", "ajv", "@sinclair/typebox", "superstruct", "celebrate", "@vinejs/vine", "fastest-validator", "io-ts", "arktype"},
	"pypi":     {"pydantic", "marshmallow", "cerberus", "wtforms", "voluptuous", "fastapi", "django", "djangorestframework", "schema", "attrs"},
	"composer": {"laravel/framework", "symfony/validator", "respect/validation", "rakit/validation"},
	"go":       {"github.com/go-playground/validator/v10", "github.com/go-ozzo/ozzo-validation/v4", "github.com/go-ozzo/ozzo-validation"},
	"gem":      {"rails", "dry-validation", "activemodel"},
}

type uploadRule struct {
	langs   []string
	use     *regexp.Regexp // the upload API
	limit   *regexp.Regexp // a size limit in the same file (or repo when repoWide)
	typeChk *regexp.Regexp // a type check in the same file
}

var uploadRules = []uploadRule{
	{jsLangs, regexp.MustCompile(`\bmulter\(\s*(?:\{[^)]*\})?\s*\)`), regexp.MustCompile(`limits\s*:|fileSize`), regexp.MustCompile(`fileFilter|mimetype|mimeType`)},
	{jsLangs, regexp.MustCompile(`\bfileUpload\(\s*(?:\{[^)]*\})?\s*\)`), regexp.MustCompile(`limits\s*:|fileSize`), regexp.MustCompile(`mimetype|mimeType|\.mimetype`)},
	{jsLangs, regexp.MustCompile(`\b(?:formidable|IncomingForm)\(\s*(?:\{[^)]*\})?\s*\)`), regexp.MustCompile(`maxFileSize|maxTotalFileSize`), regexp.MustCompile(`filter\s*:|mimetype`)},
	{[]string{"py"}, regexp.MustCompile(`\brequest\.files\b`), regexp.MustCompile(`MAX_CONTENT_LENGTH|content_length|max_size|MAX_FILE`), regexp.MustCompile(`allowed_file|ALLOWED_EXTENSIONS|mimetype|content_type|secure_filename|\.endswith\(|imghdr|filetype|magic`)},
	{[]string{"py"}, regexp.MustCompile(`\bUploadFile\b`), regexp.MustCompile(`\.size\b|content_length|max_size|MAX_|len\(\s*\w+\s*\)\s*>`), regexp.MustCompile(`content_type|\.filename\.endswith|ALLOWED|filetype|magic|mimetype`)},
	{[]string{"php"}, regexp.MustCompile(`\bmove_uploaded_file\(`), regexp.MustCompile(`\['size'\]|\["size"\]|filesize\(`), regexp.MustCompile(`\['type'\]|mime_content_type|finfo_|pathinfo\(|getimagesize|exif_imagetype`)},
	{[]string{"go"}, regexp.MustCompile(`\.FormFile\(|\.ParseMultipartForm\(|\.MultipartForm\(`), regexp.MustCompile(`MaxBytesReader|\.Size\s*>|MaxMultipartMemory|BodyLimit`), regexp.MustCompile(`DetectContentType|filepath\.Ext|Header\.Get\("Content-Type"\)|mimetype`)},
}

// laravelFileRule finds validation rules for files: 'file', 'image' or
// mimes without a max: limit.
var laravelFileRule = regexp.MustCompile(`['"]\w+(?:\.\*)?['"]\s*=>\s*(?:['"]([^'"]*\b(?:file|image|mimes:)[^'"]*)['"]|\[([^\]]*\b(?:file|image)\b[^\]]*)\])`)

type inputCheck struct{ codeMarker }

// Input looks for missing input validation and unchecked file uploads.
func Input() scanner.Check { return inputCheck{} }

func (inputCheck) ID() string   { return "input" }
func (inputCheck) Name() string { return "Input & file uploads" }
func (inputCheck) Description() string {
	return "Request bodies read without any validation library, file uploads without size limits or type checks (multer, express-fileupload, formidable, Flask, FastAPI, PHP, Laravel rules, Go)"
}
func (inputCheck) Rules() []scanner.Rule {
	return []scanner.Rule{ruleInputNoValidation, ruleUploadNoLimit, ruleUploadNoType}
}

func (inputCheck) Run(ctx context.Context, t *scanner.Target) ([]scanner.Finding, error) {
	r, err := repoOf(ctx, t)
	if err != nil {
		return nil, err
	}
	var findings []scanner.Finding

	// Uploads.
	var noLimit, noType []codeHit
	flaskLimit := repoContains(r, []string{"py"}, flaskMaxSize)
	for _, u := range uploadRules {
		for _, f := range r.Source(u.langs...) {
			code := f.Code()
			loc := u.use.FindStringIndex(code)
			if loc == nil {
				continue
			}
			h := codeHit{file: f, line: f.Line(loc[0])}
			if !u.limit.MatchString(code) && !(f.Lang == "py" && flaskLimit) {
				noLimit = append(noLimit, h)
			}
			if !u.typeChk.MatchString(code) {
				noType = append(noType, h)
			}
		}
	}
	for _, f := range r.Source("php") {
		code := f.Code()
		for _, m := range laravelFileRule.FindAllStringSubmatchIndex(code, 20) {
			rule := code[m[0]:m[1]]
			h := codeHit{file: f, line: f.Line(m[0])}
			if !strings.Contains(rule, "max:") {
				noLimit = append(noLimit, h)
			}
			if !strings.Contains(rule, "mimes") && !strings.Contains(rule, "mimetypes") && !strings.Contains(rule, "image") && !strings.Contains(rule, "extensions") {
				noType = append(noType, h)
			}
		}
	}
	findings = append(findings, hitFindings(ruleUploadNoLimit, noLimit, lineEvidence)...)
	findings = append(findings, hitFindings(ruleUploadNoType, noType, lineEvidence)...)

	// Validation, per language: a Laravel admin doesn't validate an
	// Express API in the same repository.
	for _, lang := range []string{"js", "py", "php", "go", "rb"} {
		langs := []string{lang}
		if lang == "js" {
			langs = jsLangs
		}
		readers, example := 0, ""
		for _, f := range r.Source(langs...) {
			if bodyRead[lang].MatchString(f.Code()) {
				readers++
				if example == "" || f.Path < example {
					example = f.Path
				}
			}
		}
		if readers > 0 && !r.HasAnyDep(langEcosystem[lang], validationDeps[langEcosystem[lang]]...) && !repoContains(r, langs, validationUse[lang]) {
			findings = append(findings, scanner.NewCodeFinding(ruleInputNoValidation, example, 0,
				fmt.Sprintf("%d %s file(s) read request bodies (e.g. %s); no validation library or validation calls found", readers, lang, example), lang))
		}
	}
	return findings, ctx.Err()
}
