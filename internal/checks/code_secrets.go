package checks

import (
	"context"
	"fmt"
	"math"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Aycan214/vulngo/internal/codebase"
	"github.com/Aycan214/vulngo/internal/i18n"
	"github.com/Aycan214/vulngo/internal/scanner"
)

var (
	ruleSecretHardcoded = scanner.Rule{
		ID: "secrets.hardcoded", Title: "Secret key in the source code", Severity: scanner.SeverityHigh, CWE: "CWE-798", OWASP: "A07:2021",
		Description: "A credential with the format of a real provider key (Stripe, AWS, GitHub, OpenAI, a database URL with password, a private key, ...) is written in the repository. Everyone with access to the code (colleagues, contractors, a leaked laptop, a public fork, the CI provider) can use it, and it stays in the git history even after it is deleted.",
		Remediation: "Revoke the key at the provider and create a new one, then load it from an environment variable or a secret manager (never commit it). Deleting the line is not enough: the old commit still holds the key.",
		References:  []string{"https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html"},
	}
	ruleSecretGeneric = scanner.Rule{
		ID: "secrets.generic-credential", Title: "Hard-coded password or token", Severity: scanner.SeverityMedium, CWE: "CWE-798", OWASP: "A07:2021",
		Description: "A variable named like a password, secret, API key or token is set to a literal value in the code instead of being read from the environment.",
		Remediation: "Move the value to an environment variable or secret manager, rotate it if it is real, and keep only placeholders in committed files.",
	}
	ruleSecretEnvCommitted = scanner.Rule{
		ID: "secrets.env-committed", Title: ".env file with secrets is committed", Severity: scanner.SeverityHigh, CWE: "CWE-538", OWASP: "A05:2021",
		Description: "A .env file containing passwords, keys or connection strings is committed to git, so every clone and fork has the production secrets.",
		Remediation: "Remove the file from git (git rm --cached), add it to .gitignore, rotate every secret it held, and commit a .env.example with empty values instead.",
	}
	ruleSecretEnvNotIgnored = scanner.Rule{
		ID: "secrets.env-not-ignored", Title: ".env file is not ignored by git", Severity: scanner.SeverityMedium, CWE: "CWE-538", OWASP: "A05:2021",
		Description: "A .env file with secrets is not covered by .gitignore. The next `git add .` commits it.",
		Remediation: "Add `.env` and `.env*.local` to .gitignore.",
	}
	ruleSecretKeyFile = scanner.Rule{
		ID: "secrets.key-file", Title: "Private key store is committed", Severity: scanner.SeverityHigh, CWE: "CWE-321", OWASP: "A02:2021",
		Description: "A private key container (.p12, .pfx, .jks, .keystore) is committed to the repository. Its password is often weak or stored nearby.",
		Remediation: "Remove the file from git, rotate the certificate or signing key, and load it from a secret manager or the CI's encrypted secrets.",
	}
)

var (
	ruleHistorySecret = scanner.Rule{
		ID: "history.secret", Title: "Secret in the git history", Severity: scanner.SeverityHigh, CWE: "CWE-798", OWASP: "A07:2021",
		Description: "A credential was committed in the past. It is no longer in the code, but every clone still contains the old commit, so the key works for anyone who reads the history until it is revoked.",
		Remediation: "Revoke the key at the provider and create a new one: removing it from the code doesn't help. To also clean the history, rewrite it with git filter-repo or BFG, force-push, and have everyone re-clone.",
		References:  []string{"https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository"},
	}
	ruleHistoryEnv = scanner.Rule{
		ID: "history.env-file", Title: ".env file in the git history", Severity: scanner.SeverityHigh, CWE: "CWE-538", OWASP: "A05:2021",
		Description: "A .env file was committed in the past and later removed. Its values (usually every production secret) are still in the history.",
		Remediation: "Rotate every secret that file held; optionally rewrite the history with git filter-repo or BFG.",
	}
	ruleHistorySummary = scanner.Rule{
		ID: "history.summary", Title: "Git history scanned", Severity: scanner.SeverityInfo,
		Description: "How much of the git history was searched for secrets.",
		Remediation: "No action needed.",
	}
)

// codeSecretPatterns extend the frontend patterns with formats that appear in
// configuration files rather than in bundles.
var codeSecretPatterns = []secretPattern{
	{"AWS secret access key", regexp.MustCompile(`(?i)aws_?secret_?access_?key["']?\s*[:=]\s*["']?([A-Za-z0-9/+]{40})\b`), scanner.SeverityCritical},
	{"npm registry token", regexp.MustCompile(`:_authToken=([A-Za-z0-9_-]{20,})`), scanner.SeverityHigh},
	{"Google service account key", regexp.MustCompile(`"private_key_id"\s*:\s*"[0-9a-f]{40}"`), scanner.SeverityCritical},
	{"iyzico / PayTR secret", regexp.MustCompile(`(?i)(?:iyzi(?:co|pay)_?secret(?:_?key)?|paytr_?merchant_?(?:key|salt))["']?\s*[:=]\s*["']([A-Za-z0-9+/=]{16,})["']`), scanner.SeverityCritical},
	{"Azure storage account key", regexp.MustCompile(`AccountKey=[A-Za-z0-9+/]{86}==`), scanner.SeverityCritical},
	{"Twilio API key", regexp.MustCompile(`\bSK[0-9a-f]{32}\b`), scanner.SeverityHigh},
	// Browser keys for Maps or Firebase are public by design, so a Google key
	// in the code is only low: it must be restricted, not necessarily revoked.
	{"Google API key", regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`), scanner.SeverityLow},
	{"PuTTY private key", regexp.MustCompile(`PuTTY-User-Key-File-\d+:[^\n]*\r?\nEncryption:\s*none`), scanner.SeverityCritical},
	{"Rails secret_key_base", regexp.MustCompile(`secret_key_base["']?\s*[:=]\s*["']?([0-9a-f]{64,})`), scanner.SeverityHigh},
}

// secretHints are literal substrings a pattern can't match without; files
// and history lines without them skip that pattern's regular expression.
var secretHints = map[string][]string{
	"Stripe live secret key": {"_live_"}, "GitHub token": {"gh"}, "GitHub fine-grained token": {"github_pat_"},
	"Private key": {"PRIVATE KEY"}, "AWS access key ID": {"AKIA", "ASIA"}, "Slack token": {"xox"}, "SendGrid API key": {"SG."},
	"OpenAI API key": {"sk-"}, "Anthropic API key": {"sk-ant-"}, "Supabase service_role key": {"eyJ"}, "Supabase secret key": {"sb_secret_"},
	"Database URL with password": {"://"}, "GitLab token": {"glpat-"}, "npm token": {"npm_"}, "Shopify access token": {"shp"},
	"DigitalOcean token": {"_v1_"}, "PayPal / Braintree access token": {"access_token$"}, "Square access token": {"sq0"},
	"Mailgun API key": {"key-"}, "Mailchimp API key": {"-us"}, "Telegram bot token": {":AA"}, "Slack webhook URL": {"hooks.slack.com"},
	"Discord webhook URL": {"discord"}, "Mapbox secret token": {"sk.eyJ"}, "Hugging Face token": {"hf_"}, "Replicate API token": {"r8_"},
	"Groq API key": {"gsk_"}, "xAI API key": {"xai-"}, "AWS secret access key": {"ecret"}, "npm registry token": {"_authToken="},
	"Google service account key": {"private_key_id"}, "iyzico / PayTR secret": {"iyzi", "paytr", "IYZI", "PAYTR"},
	"Azure storage account key": {"AccountKey="}, "Twilio API key": {"SK"}, "Google API key": {"AIza"},
	"PuTTY private key": {"PuTTY-User-Key-File"}, "Rails secret_key_base": {"secret_key_base"},
}

var allSecretPatterns = append(slices.Clone(secretPatterns), codeSecretPatterns...)

// fakeSecret recognises documentation and test values.
var fakeSecret = regexp.MustCompile(`(?i)example|xxxx|0{8}|12345678|abcdefgh|dummy|fake|sample|placeholder|your[_-]|redacted|_masked|sk-my-|\*{4}|changeme|<[a-z_]+>|\$\{|\{\{|^test[_-]|not[_-]for[_-]prod`)

// codeSecret is one secret found in a text.
type codeSecret struct {
	name     string
	masked   string
	severity scanner.Severity
	offset   int
}

var (
	keyBody  = regexp.MustCompile(`^[A-Za-z0-9+/=]{24}`)
	keyGlue  = regexp.MustCompile(`\\[nr]|[\s"'` + "`" + `+,\\|>-]`)
	keyExtra = regexp.MustCompile(`(?:Proc-Type|DEK-Info|Version|Comment):[^\n\\]*`)
)

// hasKeyBody reports whether key material follows a "BEGIN PRIVATE KEY" line,
// also when it is written as "...\n" or as several strings.
func hasKeyBody(rest string) bool {
	rest = keyExtra.ReplaceAllString(rest[:min(len(rest), 400)], "")
	body := keyGlue.ReplaceAllString(rest, "")
	return keyBody.MatchString(body) && entropy(body[:24]) > 2.5
}

// findSecrets returns the provider-format secrets in text.
func findSecrets(text string, devDB bool) []codeSecret {
	var out []codeSecret
	for _, p := range allSecretPatterns {
		if hints, ok := secretHints[p.name]; ok && !containsAny(text, hints) {
			continue
		}
		for _, loc := range p.re.FindAllStringSubmatchIndex(text, 20) {
			m := text[loc[0]:loc[1]]
			if len(loc) >= 4 && loc[2] >= 0 {
				m = text[loc[2]:loc[3]] // the captured value, without the key name
			}
			if p.name == "Private key" && !hasKeyBody(text[loc[1]:]) {
				continue // the form of a key: a placeholder, or code that builds one
			}
			if valid := secretValidators[p.name]; valid != nil && !valid(m) {
				continue
			}
			if p.name == "Database URL with password" && devDB && isDevDatabaseURL(m) {
				continue
			}
			if p.name != "Private key" && fakeSecret.MatchString(m) {
				continue
			}
			masked := maskSecret(m)
			if p.name == "Private key" {
				masked = m
			}
			out = append(out, codeSecret{name: p.name, masked: masked, severity: p.severity, offset: loc[0]})
		}
	}
	return out
}

func containsAny(s string, subs []string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

// isDevDatabaseURL recognises local development databases (docker-compose
// service names, localhost) whose credentials are not secrets.
func isDevDatabaseURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	switch host {
	case "localhost", "127.0.0.1", "::1", "0.0.0.0", "db", "database", "postgres", "postgresql", "mysql", "mariadb", "mongo", "mongodb",
		"redis", "rabbitmq", "host.docker.internal", "pg", "sql", "cache", "queue":
		return true
	}
	if pass, _ := u.User.Password(); !strings.Contains(host, ".") && pass == u.User.Username() {
		return true // the name of a container, with the password that its image starts with
	}
	return strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".test")
}

var (
	envFile    = regexp.MustCompile(`(?i)(?:^|/)(?:\.env(?:\.[a-z0-9_-]+)*|[a-z0-9_-]+\.env)$`)
	envExample = regexp.MustCompile(`(?i)example|sample|template|dist|default|schema|tpl|test|ci\b|\.local\.example`)
	envLine    = regexp.MustCompile(`(?m)^[ \t]*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$`)
	secretName = regexp.MustCompile(`(?i)secret|password|passwd|pwd|token|private|api_?key|access_?key|_key$|^key$|database_url|db_url|dsn|credentials|auth|salt|app_key`)
	publicName = regexp.MustCompile(`(?i)public|publishable|^next_public_|^vite_|^nuxt_public_|^react_app_|^expo_public_|_url$|_host$|_port$|_user(?:name)?$|_name$|_region$|_id$`)
)

// envSecrets lists the variables of an env file that hold secret-looking
// non-empty values (names only: values are never shown).
func envSecrets(text string) []string {
	var names []string
	for _, m := range envLine.FindAllStringSubmatch(text, -1) {
		name, value := m[1], strings.Trim(strings.TrimSpace(m[2]), `"'`)
		if strings.HasPrefix(value, "#") {
			value = ""
		}
		if value == "" || fakeSecret.MatchString(value) || len(value) < 6 || strings.HasPrefix(value, "$") {
			continue
		}
		if (secretName.MatchString(name) && !publicName.MatchString(name)) || strings.Contains(strings.ToLower(name), "database_url") {
			names = append(names, name)
		}
	}
	return names
}

// configCredential is genericCredential's unquoted form, for YAML, TOML,
// INI and dotfiles: api_key: 3b63..., secret_key = yLry... (YAML anchors,
// tags, blocks and ${VARIABLES} are not values).
var configCredential = regexp.MustCompile(`(?im)^[ \t]*(?:export[ \t]+)?["']?([a-z0-9_.-]*(?:password|passwd|pwd|secret|api[_-]?key|apikey|access[_-]?key|private[_-]?key|auth[_-]?token|access[_-]?token|client[_-]?secret|bearer[_-]?token|secret[_-]?key|jwt[_-]?key)[a-z0-9_.-]*)["']?[ \t]*[:=][ \t]*([^\s"'#&*!|>{\[$%][^\s#]{7,200})[ \t\r]*(?:#[^\n]*)?$`)

// credentialCompare is a password checked against a literal in code, a
// hard-coded login or backdoor: req.body.password === 'bW9j...'.
var credentialCompare = regexp.MustCompile(`(?i)\b([\w$.]*(?:password|passwd|pwd|secret|api_?key|apikey|access_?token|auth_?token))\s*(?:===?|!==?)\s*["'` + "`" + `]([^"'` + "`" + `\s]{6,200})["'` + "`" + `]`)

var genericCredential = regexp.MustCompile(`(?i)\b([a-z0-9_.-]*(?:password|passwd|pwd|secret|api[_-]?key|apikey|access[_-]?key|private[_-]?key|auth[_-]?token|access[_-]?token|client[_-]?secret|bearer[_-]?token|secret[_-]?key|jwt[_-]?key)[a-z0-9_]*)["']?\s*(?:=|:|=>|:=)\s*["'` + "`" + `]([^"'` + "`" + `\s]{8,200})["'` + "`" + `]`)

// codeIdentifier matches camelCase, PascalCase and snake_case names.
var codeIdentifier = regexp.MustCompile(`^(?:[a-z]+(?:[A-Z][a-z]+)+|(?:[A-Z][a-z]+){2,}|[a-z]+(?:_[a-z]+)+)$`)

// nameOnly: the name of a variable (OPENAI_API_KEY) or of a permission
// (apikeys:import), not a value.
var nameOnly = regexp.MustCompile(`^(?:[A-Z]+(?:_[A-Z]+)+|[a-z][a-zA-Z-]*(?::[a-z][a-zA-Z-]*)+)$`)

// weakChoice: how a made-up password starts: my_super_secret_key.
var weakChoice = regexp.MustCompile(`^(?:my|our|the|super|very|top|some|this|dev|local|admin|default|change)_`)

var nonSecretValue = regexp.MustCompile(`(?i)^(?:https?://|/|\./|\$2[aby]?\$|\$argon2|\{|%|#|pk_(?:live|test)_|process\.env|env\(|os\.|getenv)`)

// genericSecret decides whether a name = "value" assignment looks like a
// real credential rather than a label, a field name or a placeholder.
var (
	// markupAttr: the "name" is itself the value of a form attribute, as in
	// autoComplete="current-password" or id="new-password".
	markupAttr = regexp.MustCompile(`(?i)\b(?:autoComplete|autocomplete|name|id|htmlFor|for|placeholder|type|className|class|key|testid|data-[\w-]+|aria-[\w-]+)\s*=\s*\{?\s*["'` + "`" + `]$`)
	// shellRef: the value is another variable ("$SPACES_KEY", "${KEY}",
	// "$(vault read ...)"), a template placeholder or a Windows %VAR%.
	shellRef = regexp.MustCompile(`^(?:\$[A-Za-z_{(]|%[A-Za-z_]\w*%$|\{\{|<%)`)
)

var ciFile = regexp.MustCompile(`(?:^|/)\.github/workflows/|(?:^|/)\.gitlab-ci|(?:^|/)\.circleci/`)

// notACredential reports whether a name = "value" match is something else:
// a form attribute or a reference to another variable.
func notACredential(code string, nameStart int, value string) bool {
	if shellRef.MatchString(value) {
		return true
	}
	lineStart := strings.LastIndexByte(code[:nameStart], '\n') + 1
	return markupAttr.MatchString(code[lineStart:nameStart])
}

func genericSecret(name, value string) bool {
	lname := strings.ToLower(name)
	if strings.Contains(lname, "public") || strings.Contains(lname, "publishable") || strings.Contains(lname, "csrf") ||
		strings.HasSuffix(lname, "_url") || strings.HasSuffix(lname, "url") || strings.HasSuffix(lname, "field") ||
		strings.HasSuffix(lname, "label") || strings.HasSuffix(lname, "placeholder") || strings.HasSuffix(lname, "_name") ||
		strings.HasSuffix(lname, "message") || strings.HasSuffix(lname, "_path") || strings.HasSuffix(lname, "header") ||
		strings.HasSuffix(lname, "_type") || strings.HasSuffix(lname, "_route") || strings.HasSuffix(lname, "_regex") ||
		strings.HasSuffix(lname, "suffix") || strings.HasSuffix(lname, "prefix") || strings.HasSuffix(lname, "policy") || strings.HasSuffix(lname, "_length") || strings.HasSuffix(lname, "_min") || strings.HasSuffix(lname, "_max") {
		return false
	}
	if nonSecretValue.MatchString(value) || fakeSecret.MatchString(value) || nameOnly.MatchString(value) {
		return false
	}
	for _, r := range value {
		if r > 127 {
			return false // translated text, not a key
		}
	}
	lower, upper, digit, other := 0, 0, 0, 0
	for _, r := range value {
		switch {
		case r >= 'a' && r <= 'z':
			lower++
		case r >= 'A' && r <= 'Z':
			upper++
		case r >= '0' && r <= '9':
			digit++
		default:
			other++
		}
	}
	classes := 0
	for _, n := range []int{lower, upper, digit, other} {
		if n > 0 {
			classes++
		}
	}
	if digit == 0 && other == 0 && (len(value) < 16 || codeIdentifier.MatchString(value)) {
		return false // a word or identifier ("Password", "userSecret", "updateMyPassword")
	}
	if digit == 0 && upper == 0 && strings.Count(value, "_") >= 2 && strings.Trim(value, "abcdefghijklmnopqrstuvwxyz_") == "" &&
		secretName.MatchString(value) && !weakChoice.MatchString(value) {
		return false // the key of a text or an error code: com_ui_api_key_expired
	}
	if strings.ContainsAny(value, ".") && digit == 0 && upper == 0 {
		return false // a dotted identifier such as auth.password.reset
	}
	return classes >= 2 && entropy(value) >= 3.0
}

// entropy is the Shannon entropy of s in bits per character.
func entropy(s string) float64 {
	counts := map[rune]float64{}
	n := 0.0
	for _, r := range s {
		counts[r]++
		n++
	}
	var h float64
	for _, c := range counts {
		p := c / n
		h -= p * math.Log2(p)
	}
	return h
}

// treeSecret is a secret found in the current files.
type treeSecret struct {
	file *codebase.File
	line int
	hit  codeSecret
}

// treeSecrets scans the current files once; the secrets and history checks
// share the result.
func treeSecrets(ctx context.Context, t *scanner.Target, r *codebase.Repo) []treeSecret {
	v, _ := t.Memo("code:tree-secrets", func() (any, error) {
		var out []treeSecret
		for _, f := range r.Files {
			if ctx.Err() != nil {
				break
			}
			if f.Size > codebase.MaxFileSize || f.Lang == "" && !envFile.MatchString(f.Path) && !credentialFile(f.Path) {
				continue
			}
			text := f.Text()
			if text == "" {
				continue
			}
			for _, h := range findSecrets(text, true) {
				out = append(out, treeSecret{file: f, line: f.Line(h.offset), hit: h})
			}
		}
		return out, nil
	})
	list, _ := v.([]treeSecret)
	return list
}

type secretsCheck struct{ codeMarker }

// Secrets finds credentials in the repository's current files.
func Secrets() scanner.Check { return secretsCheck{} }

func (secretsCheck) ID() string   { return "secrets" }
func (secretsCheck) Name() string { return "Secrets in code" }
func (secretsCheck) Description() string {
	return "Provider keys (Stripe, AWS, GitHub, OpenAI, iyzico, database URLs, private keys, ...) and hard-coded passwords in the code, committed .env files with secrets, .env files git doesn't ignore, committed key stores, credentials files of tools (.git-credentials, .pgpass, sftp-config.json, Docker, FileZilla, wp-config.php), database dumps"
}
func (secretsCheck) Rules() []scanner.Rule {
	return []scanner.Rule{ruleSecretHardcoded, ruleSecretGeneric, ruleSecretEnvCommitted, ruleSecretEnvNotIgnored, ruleSecretKeyFile, ruleSecretCredentialFile, ruleSecretDatabaseDump}
}

func (secretsCheck) Run(ctx context.Context, t *scanner.Target) ([]scanner.Finding, error) {
	r, err := repoOf(ctx, t)
	if err != nil {
		return nil, err
	}
	var findings []scanner.Finding
	seen := map[string]bool{}
	for _, s := range treeSecrets(ctx, t, r) {
		key := s.hit.name + "|" + s.hit.masked + "|" + s.file.Path
		if seen[key] {
			continue
		}
		seen[key] = true
		f := scanner.NewCodeFinding(ruleSecretHardcoded, s.file.Path, s.line, s.hit.name+": "+s.hit.masked+fileNote(r, s.file), s.hit.name+"|"+s.hit.masked)
		f.Severity = s.hit.severity
		f.Title = i18n.Tf("%s in the source code", s.hit.name)
		if s.file.Test && f.Severity > scanner.SeverityLow {
			f.Severity = scanner.SeverityLow
		}
		findings = append(findings, f)
	}

	// Credentials files of tools and database dumps.
	credFindings, covered := credentialFileFindings(r)
	findings = append(findings, credFindings...)
	findings = append(findings, databaseDumpFindings(r)...)

	// Hard-coded passwords and tokens in code and config.
	var hits []codeHit
	values := map[string]string{}
	for _, f := range r.Files {
		if f.Test || f.Generated || f.Size > codebase.MaxFileSize || envFile.MatchString(f.Path) || strings.Contains(f.Path, "lock") || covered[f.Path] {
			continue
		}
		config := false // key: value without quotes is the norm here
		switch f.Lang {
		case "js", "ts", "py", "php", "go", "rb", "java", "kotlin", "scala", "cs", "rust", "swift", "xml", "docker", "sh", "terraform":
		case "yaml", "toml", "ini":
			config = true
		case "json":
			if isTranslationFile(f.Path) {
				continue
			}
		case "":
			// Dotfiles and extensionless config (.s3cfg, hub, deploy/creds);
			// notes and docs are full of example assignments.
			ext := strings.ToLower(path.Ext(f.Path))
			if !credentialFile(f.Path) || ext == ".md" || ext == ".txt" || ext == ".pem" || ext == ".key" {
				continue
			}
			config = true
		default:
			continue
		}
		if isTranslationFile(f.Path) {
			continue
		}
		code := f.Code()
		if f.Lang == "" {
			code = f.Text()
		}
		add := func(re *regexp.Regexp) {
			for _, m := range re.FindAllStringSubmatchIndex(code, 20) {
				name, value := code[m[2]:m[3]], code[m[4]:m[5]]
				// once per file: every file holding the value needs cleaning
				key := "generic|" + f.Path + "|" + maskSecret(value)
				if ciFile.MatchString(f.Path) && !strings.ContainsAny(value, "0123456789") {
					continue // the password of a database that lives for one test run
				}
				if !genericSecret(name, value) || seen[key] || notACredential(code, m[2], value) {
					continue
				}
				seen[key] = true
				h := codeHit{file: f, line: f.Line(m[0])}
				values[fmt.Sprintf("%s:%d", f.Path, h.line)] = name + " = " + maskSecret(value)
				hits = append(hits, h)
			}
		}
		add(genericCredential)
		if config {
			add(configCredential)
		} else {
			add(credentialCompare)
		}
	}
	findings = append(findings, hitFindings(ruleSecretGeneric, hits, func(h codeHit) string {
		return values[fmt.Sprintf("%s:%d", h.file.Path, h.line)]
	})...)

	// .env files.
	hasEnvRule := gitignoreCoversEnv(r)
	for _, f := range r.Files {
		if !envFile.MatchString(f.Path) || envExample.MatchString(path.Base(f.Path)) {
			continue
		}
		names := envSecrets(f.Text())
		if len(names) == 0 {
			continue
		}
		evidence := fmt.Sprintf("%s sets %s", f.Path, joinLimited(names, 6))
		switch {
		case f.Tracked:
			findings = append(findings, scanner.NewCodeFinding(ruleSecretEnvCommitted, f.Path, 0, evidence+" (committed to git)", ""))
		case r.UsesGit:
			// git lists only untracked files it doesn't ignore
			findings = append(findings, scanner.NewCodeFinding(ruleSecretEnvNotIgnored, f.Path, 0, evidence+"; git would commit it with git add", ""))
		case !hasEnvRule:
			findings = append(findings, scanner.NewCodeFinding(ruleSecretEnvNotIgnored, f.Path, 0, evidence+"; .gitignore has no .env rule", ""))
		}
	}

	// Binary key stores.
	for _, f := range r.Files {
		ext := strings.ToLower(path.Ext(f.Path))
		if (ext == ".p12" || ext == ".pfx" || ext == ".jks" || ext == ".keystore") && (f.Tracked || !r.UsesGit) && !f.Test {
			findings = append(findings, scanner.NewCodeFinding(ruleSecretKeyFile, f.Path, 0, f.Path+" ("+strconv.FormatInt(f.Size, 10)+" bytes)", ""))
		}
	}
	return findings, ctx.Err()
}

func fileNote(r *codebase.Repo, f *codebase.File) string {
	switch {
	case f.Test:
		return " (test file)"
	case r.UsesGit && !f.Tracked:
		return " (not committed yet)"
	}
	return ""
}

func isTranslationFile(p string) bool {
	low := strings.ToLower(p)
	for _, d := range []string{"/locales/", "/locale/", "/lang/", "/i18n/", "/translations/", "/messages/", "/language/", "/languages/"} {
		if strings.Contains("/"+low, d) {
			return true
		}
	}
	return false
}

// gitignoreCoversEnv reports whether the root .gitignore has a rule for .env.
func gitignoreCoversEnv(r *codebase.Repo) bool {
	f := r.File(".gitignore")
	if f == nil {
		return false
	}
	for _, line := range strings.Split(f.Text(), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "#") || strings.HasPrefix(line, "!") {
			continue
		}
		if strings.Contains(line, ".env") || line == "*.env" {
			return true
		}
	}
	return false
}

// ---- history: secrets in past commits (2.6) --------------------------------

const (
	maxHistoryCommits = 5000
	historyTimeLimit  = 90 * time.Second
	maxHistoryLine    = 4000
)

type historyCheck struct{ codeMarker }

// History searches the git history for secrets that were removed from the
// code but are still in old commits, and for .env files committed in the past.
func History() scanner.Check { return historyCheck{} }

func (historyCheck) ID() string   { return "history" }
func (historyCheck) Name() string { return "Git history" }
func (historyCheck) Description() string {
	return "Secrets and .env files that were committed in the past and are still in the git history (up to 5000 commits, all branches)"
}
func (historyCheck) Rules() []scanner.Rule {
	return []scanner.Rule{ruleHistorySecret, ruleHistoryEnv, ruleHistorySummary}
}

func (historyCheck) Run(ctx context.Context, t *scanner.Target) ([]scanner.Finding, error) {
	r, err := repoOf(ctx, t)
	if err != nil {
		return nil, err
	}
	if !r.UsesGit {
		if r.GitNote == codebase.ErrNoGit.Error() {
			return nil, scanner.NotApplicable("the directory is not a git repository, so there is no history to search")
		}
		return nil, scanner.Unavailable("the git history can't be read: " + r.GitNote)
	}
	current := map[string]bool{}
	for _, s := range treeSecrets(ctx, t, r) {
		current[s.hit.name+"|"+s.hit.masked] = true
	}

	type hist struct {
		file, commit, date string
		hit                codeSecret
	}
	var (
		found     []hist
		envs      = map[string]hist{}
		commit    string
		date      string
		file      string
		commits   int
		reported  = map[string]bool{}
		skipFile  bool
		envInFile bool
	)
	complete, err := r.GitStream(ctx, historyTimeLimit, func(line string) bool {
		switch {
		case strings.HasPrefix(line, "\x01"):
			fields := strings.Fields(line[1:])
			if len(fields) >= 2 {
				commit, date = fields[0], fields[1]
			}
			commits++
		case strings.HasPrefix(line, "+++ "):
			file = strings.TrimPrefix(strings.TrimPrefix(line, "+++ "), "b/")
			skipFile = file == "/dev/null" || codebase.IsThirdParty(file)
			envInFile = !skipFile && envFile.MatchString(file) && !envExample.MatchString(path.Base(file))
			if envInFile {
				if f := r.File(file); f == nil || !f.Tracked {
					if _, ok := envs[file]; !ok {
						envs[file] = hist{file: file, commit: commit, date: date}
					}
				}
			}
		case strings.HasPrefix(line, "+") && !skipFile && len(line) < maxHistoryLine:
			for _, h := range findSecrets(line[1:], true) {
				key := h.name + "|" + h.masked
				if current[key] || reported[key] {
					continue
				}
				reported[key] = true
				found = append(found, hist{file: file, commit: commit, date: date, hit: h})
			}
		}
		return true
	}, "log", "--all", "-p", "--relative", "--no-ext-diff", "--no-textconv", "--no-color", "--no-renames", "-U0",
		"--max-count="+strconv.Itoa(maxHistoryCommits), "--format=%x01%h %as")
	if err != nil {
		return nil, err
	}

	var findings []scanner.Finding
	for _, h := range found {
		f := scanner.NewCodeFinding(ruleHistorySecret, h.file, 0, fmt.Sprintf("%s: %s, added in commit %s (%s)", h.hit.name, h.hit.masked, h.commit, h.date), h.hit.name+"|"+h.hit.masked)
		f.Title = i18n.Tf("%s in the git history", h.hit.name)
		f.Severity = min(h.hit.severity, scanner.SeverityHigh)
		if codebase.IsTestPath(h.file) {
			f.Severity = scanner.SeverityLow
		}
		findings = append(findings, f)
	}
	for _, e := range envs {
		findings = append(findings, scanner.NewCodeFinding(ruleHistoryEnv, e.file, 0, fmt.Sprintf("%s was committed in %s (%s) and is no longer tracked", e.file, e.commit, e.date), ""))
	}
	summary := fmt.Sprintf("%d commit(s) searched on all branches", commits)
	if !complete {
		summary += fmt.Sprintf(" (stopped at the limit of %d commits or %s; older commits were not searched)", maxHistoryCommits, historyTimeLimit)
	}
	findings = append(findings, scanner.NewFinding(ruleHistorySummary, ".", summary, ""))
	return findings, ctx.Err()
}

// credentialFile reports whether a file the code checks don't read as code
// can still hold credentials: notes and text, and files without an extension
// or with a configuration one (deploy/aws-credentials, .netrc, app.conf).
func credentialFile(p string) bool {
	base := path.Base(p)
	ext := strings.ToLower(path.Ext(base))
	if ext == "" || strings.HasPrefix(base, ".") && strings.Count(base, ".") == 1 {
		return true
	}
	switch ext {
	case ".md", ".txt", ".cfg", ".conf", ".config", ".properties", ".pem", ".key", ".p8", ".ppk", ".credentials", ".pgpass", ".htpasswd":
		return true
	}
	return false
}
