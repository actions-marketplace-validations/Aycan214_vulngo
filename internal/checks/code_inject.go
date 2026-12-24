package checks

import (
	"cmp"
	"context"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/Aycan214/vulngo/internal/codebase"
	"github.com/Aycan214/vulngo/internal/scanner"
)

var (
	ruleInjCommand = scanner.Rule{
		ID: "injection.command", Title: "Request data reaches a shell command", Severity: scanner.SeverityHigh, CWE: "CWE-78", OWASP: "A03:2021",
		Description: "Data from the request is put into a command that runs in a shell. An attacker adds ; or && and runs any program on the server with its permissions: reading secrets, installing malware, wiping data.",
		Remediation: "Don't build shell commands from input: call the program directly with an argument list (execFile/spawn without shell, subprocess.run([...]), exec.Command with separate args), allow-list the accepted values, and quote what remains (shlex.quote, escapeshellarg).",
		References:  []string{"https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html"},
	}
	ruleInjPath = scanner.Rule{
		ID: "injection.path-traversal", Title: "Request data chooses a file path", Severity: scanner.SeverityHigh, CWE: "CWE-22", OWASP: "A01:2021",
		Description: "A file is read, sent, written or deleted using a name from the request. With ../ an attacker reaches any file the server can read (.env, keys, source code) or overwrites one; a PHP include of such a path runs the attacker's code.",
		Remediation: "Map input to files through an allow-list or an ID lookup; otherwise keep only the base name (path.basename, secure_filename, filepath.Base), resolve the full path and check it stays inside the intended folder.",
		References:  []string{"https://owasp.org/www-community/attacks/Path_Traversal"},
	}
	ruleInjSSRF = scanner.Rule{
		ID: "injection.ssrf", Title: "Server fetches a URL from the request", Severity: scanner.SeverityHigh, CWE: "CWE-918", OWASP: "A10:2021",
		Description: "The server requests a URL that comes from the request (server-side request forgery). An attacker points it at internal services and cloud metadata (169.254.169.254) to read credentials or reach systems that are not public.",
		Remediation: "Fetch only allow-listed hosts; resolve the host and refuse private, loopback and link-local addresses; disable redirects or re-check them; never return the raw response to the user.",
		References:  []string{"https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html"},
	}
	ruleInjRedirect = scanner.Rule{
		ID: "injection.open-redirect", Title: "Redirect target comes from the request", Severity: scanner.SeverityMedium, CWE: "CWE-601", OWASP: "A01:2021",
		Description: "The site redirects to an address taken from the request (?next=, ?returnUrl=). Phishing links then start on your trusted domain and end on the attacker's look-alike login page; in OAuth flows it can leak tokens.",
		Remediation: "Redirect only to relative paths that start with a single / (not //), or to an allow-list of hosts; Django's url_has_allowed_host_and_scheme and similar helpers do this.",
	}
	ruleInjDeserialize = scanner.Rule{
		ID: "injection.unsafe-deserialization", Title: "Unsafe deserialization", Severity: scanner.SeverityMedium, CWE: "CWE-502", OWASP: "A08:2021",
		Description: "Data is turned back into objects with a format that can run code while loading (pickle, PHP unserialize, Java ObjectInputStream, .NET BinaryFormatter, YAML without a safe loader, Ruby Marshal). If an attacker can supply the data, they run code on the server.",
		Remediation: "Use a data-only format (JSON) for anything that crosses a trust boundary; otherwise use the safe loader (yaml.safe_load, unserialize with allowed_classes => false) and sign the data.",
	}
	ruleInjEval = scanner.Rule{
		ID: "injection.code-eval", Title: "Request data is executed as code", Severity: scanner.SeverityHigh, CWE: "CWE-95", OWASP: "A03:2021",
		Description: "Data from the request reaches eval, new Function, exec, a template compiled at run time (render_template_string) or a dynamic method call. Whoever controls the input runs code on the server.",
		Remediation: "Never evaluate input. Parse it (JSON.parse, ast.literal_eval), map it to a fixed set of operations, and render templates from files with the input passed as data.",
	}
	ruleXSSRaw = scanner.Rule{
		ID: "xss.raw-html", Title: "HTML inserted without escaping", Severity: scanner.SeverityMedium, CWE: "CWE-79", OWASP: "A03:2021",
		Description: "The framework's automatic escaping is turned off for a value (dangerouslySetInnerHTML, v-html, {@html}, {!! !!}, |safe, |raw, html_safe, template.HTML, bypassSecurityTrust...). If the value ever contains user-written text, a script in it runs in every visitor's browser and can take over their session.",
		Remediation: "Render the value as text; if HTML is really needed, sanitize it first with an allow-list sanitizer (DOMPurify, sanitize-html, bleach, HTMLPurifier).",
		References:  []string{"https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html"},
	}
	ruleXSSDOM = scanner.Rule{
		ID: "xss.dom", Title: "Request or URL data written into the page", Severity: scanner.SeverityHigh, CWE: "CWE-79", OWASP: "A03:2021",
		Description: "Data from the URL, a message or the request is written into the page as HTML (innerHTML, document.write, insertAdjacentHTML, jQuery .html(), echo, res.send). A crafted link runs the attacker's script in the victim's browser (reflected or DOM-based XSS).",
		Remediation: "Insert text with textContent / innerText or the template engine's escaping (htmlspecialchars, escape), or sanitize HTML with DOMPurify before inserting it.",
		References:  []string{"https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html"},
	}
	ruleWeakRandom = scanner.Rule{
		ID: "sessions.weak-random", Title: "Security token made with a predictable random function", Severity: scanner.SeverityMedium, CWE: "CWE-338", OWASP: "A02:2021",
		Description: "A token, password, reset code, OTP or nonce is generated with Math.random, random.*, rand(), mt_rand, uniqid, math/rand or java.util.Random. These are predictable: an attacker who sees a few values can guess the next ones and take over accounts.",
		Remediation: "Use the cryptographic generator: crypto.randomBytes / crypto.randomUUID (Node), secrets.token_urlsafe (Python), random_bytes / random_int (PHP), crypto/rand (Go), SecureRandom (Java, Ruby), RandomNumberGenerator (.NET).",
	}
)

// sink is a dangerous call (or assignment) and what makes it a finding.
type sink struct {
	langs     []string
	re        *regexp.Regexp // ends right before the call's "(" or after an assignment's "="
	fileNeeds *regexp.Regexp // the file must match (e.g. imports child_process)
	argsNeed  *regexp.Regexp // the arguments must match (e.g. shell=True)
	safe      *regexp.Regexp // sanitizers in the arguments or on the line
	source    *regexp.Regexp // narrower request sources (server-only for SSRF)
	needsFlow bool           // report only when request data reaches the sink
	// markup marks template syntax (v-html, {!! !!}, |safe), which is real
	// inside a string too (a Vue template in a backtick literal, Flask's
	// render_template_string). Other sinks are calls: inside a string they
	// are text (a rule description, a regular expression), not code.
	markup bool
	// call requires a "(" after the match: Go's template.HTML is a sink
	// only as a conversion, template.HTML(s); as a field or return type it
	// is a declaration.
	call bool
	rule scanner.Rule
	base scanner.Severity // severity without request data
	what string
}

var (
	jsTS           = []string{"js", "ts"}
	serverJS       = regexp.MustCompile(`\breq\b|\brequest\b|NextRequest|NextApiRequest|express|fastify|koa|hono|@nestjs|export\s+(?:async\s+)?function\s+(?:GET|POST|PUT|PATCH|DELETE)\b|getServerSideProps|"use server"|'use server'`)
	serverJSIn     = regexp.MustCompile(`\breq\.(?:query|body|params|headers|url)\b|\brequest\.(?:query|body|params|url)\b|\bctx\.(?:query|params|request\.body)\b|\bawait\s+(?:req|request)\.(?:json|formData|text)\(\)|\bformData\.get\(|\bsearchParams\.get\(`)
	childProc      = regexp.MustCompile(`child_process`)
	cmdSafe        = regexp.MustCompile(`shlex\.quote|escapeshellarg|escapeshellcmd|shellescape|Shellwords\.escape|shell-quote|quote\(`)
	pathSafe       = regexp.MustCompile(`basename|secure_filename|filepath\.Base|realpath|safe_join|GetFileName|FilenameUtils\.getName|sanitize\w*\(|\.startsWith\(|path\.normalize|str_starts_with|filepath\.Rel`)
	ssrfSafe       = regexp.MustCompile(`(?i)allow(?:ed)?_?(?:list|hosts|domains|urls)|whitelist|is_?safe_?url|validate_?url|is_?allowed`)
	redirSafe      = regexp.MustCompile(`(?i)startsWith\(\s*['"]/['"]|is_safe_url|url_has_allowed_host_and_scheme|isRelative|safe_?redirect|validate_?redirect|is_?safe|allowed_?(?:hosts|redirects)|str_starts_with\(\s*\$\w+\s*,\s*['"]/['"]|HasPrefix\(\s*\w+\s*,\s*"/"`)
	xssSafe        = regexp.MustCompile(`(?i)DOMPurify|sanitize|purify|escape|htmlspecialchars|htmlentities|strip_tags|\bbleach\b|xss\(|\be\(\s*\$|textContent|encodeURIComponent|marked\.parse\([^)]*sanitize`)
	bypassReceiver = regexp.MustCompile(`[\w$.]*[sS]anitizer\s*\.\s*bypassSecurityTrust`)
	literalArg     = regexp.MustCompile("^\\s*(?:'[^'$\\\\]*'|\"[^\"$\\\\]*\"|`[^`$\\\\]*`)\\s*$")
)

var injectionSinks = []sink{
	// Command injection.
	{langs: jsTS, re: regexp.MustCompile(`(?:^|[^.\w$])(?:exec|execSync)\b|\b(?:child_process|cp|childProcess)\.(?:exec|execSync)\b`), fileNeeds: childProc, safe: cmdSafe, needsFlow: true, rule: ruleInjCommand, what: "shell command"},
	{langs: jsTS, re: regexp.MustCompile(`\b(?:spawn|spawnSync|execFile)\b`), fileNeeds: childProc, argsNeed: regexp.MustCompile(`shell\s*:\s*true`), safe: cmdSafe, needsFlow: true, rule: ruleInjCommand, what: "shell command"},
	{langs: []string{"py"}, re: regexp.MustCompile(`\bos\.(?:system|popen)\b|\bsubprocess\.(?:getoutput|getstatusoutput)\b|\bcommands\.getoutput\b`), safe: cmdSafe, needsFlow: true, rule: ruleInjCommand, what: "shell command"},
	{langs: []string{"py"}, re: regexp.MustCompile(`\bsubprocess\.(?:call|run|Popen|check_output|check_call)\b`), argsNeed: regexp.MustCompile(`shell\s*=\s*True`), safe: cmdSafe, needsFlow: true, rule: ruleInjCommand, what: "shell command"},
	{langs: []string{"php"}, re: regexp.MustCompile(`(?:^|[^>:\w$])(?:exec|shell_exec|system|passthru|popen|proc_open|pcntl_exec)\b`), safe: cmdSafe, needsFlow: true, rule: ruleInjCommand, what: "shell command"},
	{langs: []string{"go"}, re: regexp.MustCompile(`\bexec\.Command(?:Context)?\b`), argsNeed: regexp.MustCompile(`"(?:sh|bash|/bin/sh|/bin/bash|cmd|cmd\.exe|powershell|pwsh)"`), safe: cmdSafe, needsFlow: true, rule: ruleInjCommand, what: "shell command"},
	{langs: []string{"rb"}, re: regexp.MustCompile(`(?:^|[^.\w])(?:system|exec|spawn)\b|\bIO\.popen\b|\bOpen3\.\w+\b|%x\(`), safe: cmdSafe, needsFlow: true, rule: ruleInjCommand, what: "shell command"},
	{langs: []string{"java", "kotlin", "scala"}, re: regexp.MustCompile(`\bRuntime\.getRuntime\(\)\.exec\b|\bnew\s+ProcessBuilder\b`), safe: cmdSafe, needsFlow: true, rule: ruleInjCommand, what: "process"},
	{langs: []string{"cs"}, re: regexp.MustCompile(`\bProcess\.Start\b|\bnew\s+ProcessStartInfo\b`), safe: cmdSafe, needsFlow: true, rule: ruleInjCommand, what: "process"},

	// Path traversal.
	{langs: jsTS, re: regexp.MustCompile(`(?:\bfs\.|\bfsp\.|(?:^|[^.\w$]))(?:readFile|readFileSync|createReadStream|writeFile|writeFileSync|appendFile|unlink|unlinkSync|rm|rmSync|copyFile)\b|\bres\.(?:sendFile|download)\b`), fileNeeds: regexp.MustCompile(`['"](?:node:)?fs(?:/promises)?['"]|\bres\.(?:sendFile|download)\b`), safe: pathSafe, needsFlow: true, rule: ruleInjPath, what: "file path"},
	{langs: []string{"py"}, re: regexp.MustCompile(`(?:^|[^.\w])open\b|\bsend_file\b|\bFileResponse\b|\bos\.(?:remove|unlink|rmdir)\b|\bshutil\.(?:rmtree|copy\w*|move)\b`), safe: pathSafe, needsFlow: true, rule: ruleInjPath, what: "file path"},
	{langs: []string{"php"}, re: regexp.MustCompile(`(?:^|[^>:\w$])(?:include|require|include_once|require_once)\b`), safe: pathSafe, needsFlow: true, rule: ruleInjPath, what: "PHP include", base: scanner.SeverityCritical},
	{langs: []string{"php"}, re: regexp.MustCompile(`(?:^|[^>:\w$])(?:file_get_contents|fopen|readfile|file|unlink|file_put_contents|copy|rename)\b|\bStorage::(?:get|download|delete)\b|->download\b`), safe: pathSafe, needsFlow: true, rule: ruleInjPath, what: "file path"},
	{langs: []string{"go"}, re: regexp.MustCompile(`\bos\.(?:Open|OpenFile|ReadFile|WriteFile|Remove|RemoveAll|Create)\b|\bioutil\.ReadFile\b|\bhttp\.ServeFile\b|\bc\.(?:File|FileAttachment|Attachment|SendFile)\b`), safe: pathSafe, needsFlow: true, rule: ruleInjPath, what: "file path"},
	{langs: []string{"rb"}, re: regexp.MustCompile(`\bFile\.(?:read|open|delete|write|binread)\b|\bsend_file\b`), safe: pathSafe, needsFlow: true, rule: ruleInjPath, what: "file path"},
	{langs: []string{"java", "kotlin", "scala"}, re: regexp.MustCompile(`\bnew\s+File(?:InputStream|OutputStream|Reader|Writer)?\b|\bPaths\.get\b|\bFiles\.(?:readAllBytes|readString|write|delete|newInputStream)\b`), safe: pathSafe, needsFlow: true, rule: ruleInjPath, what: "file path"},
	{langs: []string{"cs"}, re: regexp.MustCompile(`\bFile\.(?:ReadAllText|ReadAllBytes|OpenRead|Open|Delete|WriteAllText)\b|\bPhysicalFile\b`), safe: pathSafe, needsFlow: true, rule: ruleInjPath, what: "file path"},

	// SSRF (server code only).
	{langs: jsTS, re: regexp.MustCompile(`(?:^|[^.\w$])fetch\b|\baxios(?:\.(?:get|post|put|patch|delete|request|head))?\b|\bgot(?:\.(?:get|post))?\b|\bhttps?\.(?:get|request)\b|\bsuperagent\.(?:get|post)\b|\bundici\.request\b`), fileNeeds: serverJS, source: serverJSIn, safe: ssrfSafe, needsFlow: true, rule: ruleInjSSRF, what: "outgoing request"},
	{langs: []string{"py"}, re: regexp.MustCompile(`\brequests\.(?:get|post|put|patch|delete|head|request)\b|\burllib\.request\.urlopen\b|(?:^|[^.\w])urlopen\b|\bhttpx\.(?:get|post|request|stream)\b`), safe: ssrfSafe, needsFlow: true, rule: ruleInjSSRF, what: "outgoing request"},
	{langs: []string{"php"}, re: regexp.MustCompile(`(?:^|[^>:\w$])(?:file_get_contents|curl_init|get_headers|simplexml_load_file)\b|\bHttp::(?:get|post)\b`), safe: ssrfSafe, needsFlow: true, rule: ruleInjSSRF, what: "outgoing request"},
	{langs: []string{"php"}, re: regexp.MustCompile(`\bcurl_setopt\b`), argsNeed: regexp.MustCompile(`CURLOPT_URL`), safe: ssrfSafe, needsFlow: true, rule: ruleInjSSRF, what: "outgoing request"},
	{langs: []string{"go"}, re: regexp.MustCompile(`\bhttp\.(?:Get|Post|Head|NewRequest|NewRequestWithContext)\b`), safe: ssrfSafe, needsFlow: true, rule: ruleInjSSRF, what: "outgoing request"},
	{langs: []string{"rb"}, re: regexp.MustCompile(`\bNet::HTTP\.(?:get|get_response|start)\b|\bURI\.open\b|\bHTTParty\.(?:get|post)\b|\bFaraday\.(?:get|new)\b|\bRestClient\.(?:get|post)\b`), safe: ssrfSafe, needsFlow: true, rule: ruleInjSSRF, what: "outgoing request"},
	{langs: []string{"java", "kotlin", "scala"}, re: regexp.MustCompile(`\bnew\s+URL\b|\.getForObject\b|\.getForEntity\b|\bURI\.create\b`), safe: ssrfSafe, needsFlow: true, rule: ruleInjSSRF, what: "outgoing request"},
	{langs: []string{"cs"}, re: regexp.MustCompile(`\.(?:GetAsync|GetStringAsync|PostAsync|SendAsync)\b|\bWebRequest\.Create\b`), safe: ssrfSafe, needsFlow: true, rule: ruleInjSSRF, what: "outgoing request"},

	// Open redirect.
	{langs: jsTS, re: regexp.MustCompile(`\b(?:res|reply|ctx|response)\.redirect\b|\bNextResponse\.redirect\b|(?:^|[^.\w$])redirect\b|\b(?:window\.)?location(?:\.href)?\s*=|\blocation\.(?:assign|replace)\b`), safe: redirSafe, needsFlow: true, rule: ruleInjRedirect, what: "redirect"},
	{langs: []string{"py"}, re: regexp.MustCompile(`(?:^|[^.\w])redirect\b|\bHttpResponseRedirect\b|\bRedirectResponse\b`), safe: redirSafe, needsFlow: true, rule: ruleInjRedirect, what: "redirect"},
	{langs: []string{"php"}, re: regexp.MustCompile(`(?:^|[^>:\w$])header\b`), argsNeed: regexp.MustCompile(`(?i)location\s*:`), safe: redirSafe, needsFlow: true, rule: ruleInjRedirect, what: "redirect"},
	{langs: []string{"php"}, re: regexp.MustCompile(`(?:^|[^>:\w$])redirect\b|redirect\(\)->(?:to|away)\b|\bRedirect::(?:to|away)\b`), safe: redirSafe, needsFlow: true, rule: ruleInjRedirect, what: "redirect"},
	{langs: []string{"go"}, re: regexp.MustCompile(`\bhttp\.Redirect\b|\bc\.Redirect\b`), safe: redirSafe, needsFlow: true, rule: ruleInjRedirect, what: "redirect"},
	{langs: []string{"rb"}, re: regexp.MustCompile(`\bredirect_to\b`), safe: redirSafe, needsFlow: true, rule: ruleInjRedirect, what: "redirect"},
	{langs: []string{"java", "kotlin", "scala"}, re: regexp.MustCompile(`\bsendRedirect\b`), safe: redirSafe, needsFlow: true, rule: ruleInjRedirect, what: "redirect"},
	{langs: []string{"cs"}, re: regexp.MustCompile(`(?:^|[^.\w])Redirect\b`), safe: redirSafe, needsFlow: true, rule: ruleInjRedirect, what: "redirect"},

	// Deserialization: dangerous formats are reported even without request data.
	{langs: []string{"py"}, re: regexp.MustCompile(`\b(?:pickle|cPickle|dill|marshal)\.loads?\b|\bjsonpickle\.decode\b|\bshelve\.open\b`), rule: ruleInjDeserialize, base: scanner.SeverityMedium, what: "deserialization"},
	{langs: []string{"py"}, re: regexp.MustCompile(`\byaml\.load\b`), safe: regexp.MustCompile(`SafeLoader|CSafeLoader|safe_load|BaseLoader`), rule: ruleInjDeserialize, base: scanner.SeverityMedium, what: "YAML load"},
	{langs: []string{"php"}, re: regexp.MustCompile(`(?:^|[^>:\w$])unserialize\b`), safe: regexp.MustCompile(`allowed_classes['"]?\s*=>\s*false`), rule: ruleInjDeserialize, base: scanner.SeverityMedium, what: "unserialize"},
	{langs: []string{"java", "kotlin", "scala"}, re: regexp.MustCompile(`\.readObject\b|\bnew\s+XMLDecoder\b|\bXStream\b.*\.fromXML\b`), fileNeeds: regexp.MustCompile(`ObjectInputStream|XMLDecoder|XStream`), rule: ruleInjDeserialize, base: scanner.SeverityMedium, what: "deserialization"},
	{langs: []string{"cs"}, re: regexp.MustCompile(`\bBinaryFormatter\b|\bNetDataContractSerializer\b|\bLosFormatter\b|TypeNameHandling\.(?:All|Auto|Objects)`), rule: ruleInjDeserialize, base: scanner.SeverityMedium, what: "deserialization"},
	{langs: []string{"rb"}, re: regexp.MustCompile(`\bMarshal\.load\b|\bYAML\.(?:load|unsafe_load)\b`), safe: regexp.MustCompile(`safe_load|permitted_classes`), rule: ruleInjDeserialize, base: scanner.SeverityMedium, what: "deserialization"},
	{langs: jsTS, re: regexp.MustCompile(`\bunserialize\b`), fileNeeds: regexp.MustCompile(`node-serialize|serialize-to-js`), rule: ruleInjDeserialize, base: scanner.SeverityHigh, what: "node-serialize"},

	// Code evaluation and server-side template injection.
	{langs: jsTS, re: regexp.MustCompile(`(?:^|[^.\w$])eval\b|\bnew\s+Function\b|\bvm\.(?:runInNewContext|runInThisContext|runInContext|compileFunction)\b`), needsFlow: true, rule: ruleInjEval, what: "eval"},
	{langs: []string{"py"}, re: regexp.MustCompile(`(?:^|[^.\w])(?:eval|exec)\b|\brender_template_string\b|\bjinja2\.Template\b|\bTemplate\b`), needsFlow: true, rule: ruleInjEval, what: "eval/template"},
	{langs: []string{"php"}, re: regexp.MustCompile(`(?:^|[^>:\w$])(?:eval|assert|create_function)\b|->createTemplate\b`), needsFlow: true, rule: ruleInjEval, what: "eval"},
	{langs: []string{"rb"}, re: regexp.MustCompile(`(?:^|[^.\w])(?:eval|instance_eval|class_eval|send|public_send|constantize)\b`), needsFlow: true, rule: ruleInjEval, what: "eval/dynamic call"},
}

var xssSinks = []sink{
	// Escaping turned off in frameworks and templates.
	{langs: []string{"js", "ts"}, re: regexp.MustCompile(`dangerouslySetInnerHTML\s*=\s*\{\{\s*__html\s*:`), safe: xssSafe, rule: ruleXSSRaw, base: scanner.SeverityMedium, what: "dangerouslySetInnerHTML"},
	{langs: []string{"js", "ts", "html"}, re: regexp.MustCompile(`\bv-html\s*=`), safe: xssSafe, rule: ruleXSSRaw, base: scanner.SeverityMedium, what: "v-html", markup: true},
	{langs: []string{"js", "ts", "html"}, re: regexp.MustCompile(`\{@html\b`), safe: xssSafe, rule: ruleXSSRaw, base: scanner.SeverityMedium, what: "{@html}", markup: true},
	{langs: []string{"js", "ts"}, re: regexp.MustCompile(`\bbypassSecurityTrust(?:Html|Script|Style|Url|ResourceUrl)\b`), safe: xssSafe, rule: ruleXSSRaw, base: scanner.SeverityMedium, what: "bypassSecurityTrust"},
	{langs: []string{"php", "html"}, re: regexp.MustCompile(`\{!!`), safe: regexp.MustCompile(`csrf_field|method_field|json_encode|@json|Js::from|\bQrCode\b|svg\(|__\(|trans\(`), rule: ruleXSSRaw, base: scanner.SeverityMedium, what: "Blade {!! !!}", markup: true},
	{langs: []string{"html", "py"}, re: regexp.MustCompile(`\|\s*safe\b|\bmark_safe\b|\{%\s*autoescape\s+(?:off|false)|\bMarkup\b`), safe: xssSafe, rule: ruleXSSRaw, base: scanner.SeverityMedium, what: "|safe / mark_safe", markup: true},
	{langs: []string{"html"}, re: regexp.MustCompile(`\|\s*raw\b`), safe: xssSafe, rule: ruleXSSRaw, base: scanner.SeverityMedium, what: "Twig |raw", markup: true},
	{langs: []string{"rb"}, re: regexp.MustCompile(`<%==|\.html_safe\b|(?:^|[^.\w])raw\b`), safe: xssSafe, rule: ruleXSSRaw, base: scanner.SeverityMedium, what: "html_safe / raw", markup: true},
	{langs: []string{"go"}, re: regexp.MustCompile(`\btemplate\.(?:HTML|JS|URL|HTMLAttr)\b`), call: true, safe: xssSafe, rule: ruleXSSRaw, base: scanner.SeverityMedium, what: "template.HTML"},

	// Request or URL data written into the page.
	{langs: jsTS, re: regexp.MustCompile(`\.(?:innerHTML|outerHTML)\s*\+?=|\bdocument\.(?:write|writeln)\b|\.insertAdjacentHTML\b|\$\([^)]*\)\.(?:html|append|prepend|after|before|replaceWith)\b`), safe: xssSafe, needsFlow: true, rule: ruleXSSDOM, what: "HTML sink"},
	{langs: jsTS, re: regexp.MustCompile(`\bres\.(?:send|write|end)\b`), fileNeeds: serverJS, source: serverJSIn, safe: regexp.MustCompile(`(?i)escape|sanitize|json\(|JSON\.stringify|encodeURIComponent`), needsFlow: true, rule: ruleXSSDOM, what: "response body"},
	{langs: []string{"php"}, re: regexp.MustCompile(`(?:^|[^>:\w$])(?:echo|print)\b|<\?=`), safe: xssSafe, needsFlow: true, rule: ruleXSSDOM, what: "echo"},
}

// sinkHit is one sink reached, with the line request data came from.
type sinkHit struct {
	codeHit
	sev     scanner.Severity
	fromSrc int
	what    string
	note    string // added to the evidence when no request data was traced
}

// findSinks evaluates sinks over the project's source.
var jsonLDName = regexp.MustCompile(`(?i)ld\+json|json_?ld|structured_?data|schema\.org`)

// jsonLD reports whether a raw HTML sink writes JSON-LD: JSON.stringify of
// a value named like structured data, or inside <script type="application/ld+json">.
func jsonLD(f *codebase.File, line int, args string) bool {
	return strings.Contains(args, "JSON.stringify(") && (jsonLDName.MatchString(args) || jsonLDName.MatchString(above(f, line, 3)))
}

func findSinks(r *codebase.Repo, sinks []sink) map[string][]sinkHit {
	out := map[string][]sinkHit{}
	for _, s := range sinks {
		for _, f := range r.Source(s.langs...) {
			code := f.Code()
			if code == "" || (s.fileNeeds != nil && !s.fileNeeds.MatchString(code)) {
				continue
			}
			for _, loc := range s.re.FindAllStringIndex(code, 60) {
				start := loc[0]
				if code[start] == '\n' {
					start++ // the pattern's boundary character ended the previous line
				}
				if !s.markup && f.InString(start) {
					continue // the call's name inside a string is text, not a call
				}
				if s.call && !strings.HasPrefix(strings.TrimLeft(code[loc[1]:min(len(code), loc[1]+8)], " \t"), "(") {
					continue // a type in a declaration, not a conversion
				}
				if s.what == "redirect" && notThePage(code[:start], code[start:loc[1]]) {
					continue // a variable or a field that is called location
				}
				line := f.Line(start)
				args := decisive(s.rule.ID, code[loc[0]:loc[1]], sinkArgs(code, loc[1]))
				lineText := f.LineText(line)
				if s.argsNeed != nil && !s.argsNeed.MatchString(args) {
					continue
				}
				// Angular calls bypassSecurityTrust* on its DomSanitizer, so the
				// receiver's name ("sanitizer") must not count as sanitizing.
				if s.safe != nil && (s.safe.MatchString(args) || s.safe.MatchString(bypassReceiver.ReplaceAllString(lineText, "bypassSecurityTrust"))) {
					continue
				}
				base := s.base
				if s.what == "v-html" {
					switch {
					case ownText.MatchString(args), onlyOwnTexts(f, loc[0], args):
						continue // a text of the app's own translations
					case ownTextWith.MatchString(args) || iconName.MatchString(args):
						base = scanner.SeverityLow
					}
				}
				if literalArg.MatchString(args) && s.base < scanner.SeverityHigh {
					continue // a fixed string can't carry an attack
				}
				if s.rule.ID == ruleXSSRaw.ID && s.what == "dangerouslySetInnerHTML" && fixedExpr(f, start, code[loc[1]:jsExprEnd(code, loc[1])]) {
					continue // built from the source code's own text and numbers
				}
				src, tainted := 0, false
				if s.source != nil {
					src, tainted = flowFromWith(f, line, args, s.source, false)
				} else if s.rule.ID == ruleInjEval.ID || s.rule.ID == ruleInjCommand.ID {
					src, tainted = flowFromWith(f, line, args, inputPattern(f.Lang), true)
				} else {
					src, tainted = flowFrom(f, line, args)
				}
				if s.needsFlow && !tainted {
					continue
				}
				if (s.rule.ID == ruleInjRedirect.ID || s.rule.ID == ruleInjSSRF.ID) && hostDecided(f, start, args) {
					continue // the request fills in a part of a fixed address
				}
				sev := base
				switch {
				case tainted && s.needsFlow:
					sev = max(s.rule.Severity, s.base)
				case tainted:
					// a sink reported anyway (deserialization, raw HTML) is
					// worse when request data reaches it
					sev = max(s.base, scanner.SeverityHigh)
				}
				if !tainted && s.rule.ID == ruleXSSRaw.ID && jsonLD(f, line, args) {
					// structured data for search engines, serialized by
					// JSON.stringify: only unsafe if user text with
					// </script> gets into it
					sev = scanner.SeverityInfo
				}
				out[s.rule.ID] = append(out[s.rule.ID], sinkHit{codeHit: codeHit{file: f, line: line}, sev: sev, fromSrc: src, what: s.what})
			}
		}
	}
	return out
}

var (
	bothPaths = regexp.MustCompile(`(?i)copy|move|rename`)
	urlField  = regexp.MustCompile(`(?:^|[{,\s])(?:url|uri|baseURL|host|hostname|path)\s*(?::|,|\})`)
)

// decisive leaves the arguments of a call that decide where it goes: the file
// name but not the contents, the address but not the body that is sent.
func decisive(rule, call, args string) string {
	if rule != ruleInjPath.ID && rule != ruleInjSSRF.ID {
		return args
	}
	parts := splitTopLevel(args)
	if len(parts) < 2 {
		return args
	}
	if rule == ruleInjPath.ID {
		if bothPaths.MatchString(call) {
			return args
		}
		return parts[0]
	}
	switch {
	case strings.Contains(call, "NewRequest"): // Go: the body comes last
		return strings.Join(parts[:len(parts)-1], ", ")
	case strings.Contains(call, "setopt") || strings.HasSuffix(call, ".request") || strings.HasSuffix(call, ".stream"):
		if len(parts) > 2 {
			return strings.Join(parts[:3], ", ")
		}
		return args
	case strings.HasPrefix(parts[0], "{") && urlField.MatchString(parts[0]):
		return args
	}
	return parts[0]
}

var (
	ownText     = regexp.MustCompile(`^\s*["']?\s*(?:\$?t|\$?tc|\$?te|i18n\.t|\$i18n\.t)\(\s*(?:'[^']*'|"[^"]*"|` + "`[^`$]*`" + `)\s*\)`)
	ownTextWith = regexp.MustCompile(`^\s*["']?\s*(?:\$?t|\$?tc|\$?te|i18n\.t|\$i18n\.t)\(`)
	iconName    = regexp.MustCompile(`(?i)^\s*["']?\s*(?:[\w$]+\.)*(?:icons?|svgs?)(?:\.[\w$]+)*\s*["'>)]|^\s*["']?\s*[\w$.]*(?:icon|svg)\s*["'>)]`)
)

// onlyOwnTexts reports whether a v-html value picks one of the app's own
// texts: user.party ? $t('invite') : $t('start').
func onlyOwnTexts(f *codebase.File, pos int, args string) bool {
	expr := strings.TrimSpace(args)
	if len(expr) < 2 || expr[0] != '"' {
		return false
	}
	expr, _, _ = strings.Cut(expr[1:], `"`)
	fixed := anyOwnText.ReplaceAllString(expr, "''")
	return fixed != expr && fixedExpr(f, pos, fixed)
}

var anyOwnText = regexp.MustCompile(`\$tc?\(\s*'[^']*'\s*\)`)

var beforeLocation = regexp.MustCompile(`(?:\b(?:const|let|var)\s+|([\w$)\]]+)\??\.)$`)

// notThePage reports whether an assignment to "location" is to a variable or
// to a field of something else than the window.
func notThePage(before, match string) bool {
	if !strings.HasPrefix(match, "location") {
		return false
	}
	m := beforeLocation.FindStringSubmatch(before[max(0, len(before)-60):])
	if m == nil {
		return false
	}
	switch m[1] {
	case "window", "document", "self", "top", "parent", "globalThis":
		return false
	}
	return true
}

// fixedHost: an address up to the first part that can change, where "\x00"
// stands for a value that doesn't come from the request.
var fixedHost = regexp.MustCompile(`^(?:https?://[^/?#]+[/?#]|\.\.?/|/[^/\\]|\x00[^/?#]*[/?#])`)

// ownPath: the path of the request itself.
var ownPath = regexp.MustCompile(`^(?:req|request)\.(?:url|path|originalUrl)\b`)

// hostDecided reports whether an address in a JavaScript call has its host,
// or the start of its path, before any request data: redirect(`/groups/${x}`).
func hostDecided(f *codebase.File, pos int, args string) bool {
	if f.Lang != "js" && f.Lang != "ts" {
		return false
	}
	parts := splitTopLevel(args)
	if len(parts) == 0 {
		return false
	}
	expr := parts[0]
	if jsNumber.MatchString(expr) && len(parts) > 1 { // redirect(302, url)
		expr = parts[1]
	}
	line := f.Line(pos)
	for range 3 {
		if !jsName.MatchString(expr) {
			break
		}
		value := lastValue(f, line, expr)
		if value == "" {
			return false
		}
		expr = value
	}
	names := taintedNames(f, line)
	src := inputPattern(f.Lang)
	var lead strings.Builder
	for _, piece := range pieces(expr) {
		if piece.text != "" {
			lead.WriteString(piece.text)
			continue
		}
		_, own := mentions(piece.expr, names)
		if own || src.MatchString(piece.expr) {
			if lead.Len() > 0 && ownPath.MatchString(cmp.Or(lastValue(f, line, piece.expr), piece.expr)) {
				return true // base + req.url: a path always starts with /
			}
			return fixedHost.MatchString(lead.String())
		}
		lead.WriteString("\x00")
	}
	return false
}

// lastValue returns what the lines above a line of the same function assign
// to name last.
func lastValue(f *codebase.File, line int, name string) string {
	lines := strings.Split(f.Code(), "\n")
	for i := min(line-2, len(lines)-1); i >= 0 && i >= line-60; i-- {
		if names, value := assignment(f.Lang, lines[i]); len(names) == 1 && names[0] == name {
			return strings.TrimRight(strings.TrimSpace(value), "; \t\r")
		}
		if startsFunction("js", lines[i]) {
			break
		}
	}
	return ""
}

// piece is a part of a text: fixed, or an expression.
type piece struct{ text, expr string }

// pieces splits a template literal or a concatenation.
func pieces(expr string) []piece {
	var out []piece
	for expr != "" {
		one, rest, more := jsCut(expr, "+")
		one = strings.TrimSpace(one)
		if strings.HasPrefix(one, "encodeURI(") && jsClose(one, 9) == len(one) {
			one = strings.TrimSpace(one[10 : len(one)-1])
		}
		switch {
		case one == "":
		case (one[0] == '\'' || one[0] == '"') && jsSkip(one, 0) == len(one):
			out = append(out, piece{text: one[1 : len(one)-1]})
		case one[0] == '`' && jsSkip(one, 0) == len(one):
			start := 1
			for j := 1; j < len(one)-1; j++ {
				if one[j] == '$' && one[j+1] == '{' {
					end := jsClose(one, j+1)
					out = append(out, piece{text: one[start:j]}, piece{expr: one[j+2 : max(j+2, end-1)]})
					start, j = end, end-1
				}
			}
			out = append(out, piece{text: one[start:max(start, len(one)-1)]})
		default:
			out = append(out, piece{expr: one})
		}
		if !more {
			break
		}
		expr = rest
	}
	return slices.DeleteFunc(out, func(p piece) bool { return p == piece{} })
}

// flowFromWith is flowFrom with a narrower set of request sources.
func flowFromWith(f *codebase.File, line int, expr string, src *regexp.Regexp, stored bool) (int, bool) {
	if src == nil {
		return 0, false
	}
	if src.MatchString(expr) {
		return line, true
	}
	names := taintedNamesWith(f, line, src, stored)
	if name, ok := mentions(expr, names); ok {
		return names[name], true
	}
	return 0, false
}

// sinkFindings turns hits into findings (at most maxHitsPerRule per rule).
func sinkFindings(rule scanner.Rule, hits []sinkHit) []scanner.Finding {
	slices.SortStableFunc(hits, func(a, b sinkHit) int {
		if a.sev != b.sev {
			return int(b.sev - a.sev)
		}
		if ra, rb := sampleRank(a.file.Path), sampleRank(b.file.Path); ra != rb {
			return ra - rb
		}
		if a.file.Path != b.file.Path {
			return strings.Compare(a.file.Path, b.file.Path)
		}
		return a.line - b.line
	})
	// Spread each severity's hits across folders, keeping severity order.
	var spread []sinkHit
	for start := 0; start < len(hits); {
		end := start
		for end < len(hits) && hits[end].sev == hits[start].sev {
			end++
		}
		spread = append(spread, spreadByFolder(hits[start:end], func(h sinkHit) string { return path.Dir(h.file.Path) })...)
		start = end
	}
	hits = spread
	var out []scanner.Finding
	seen := map[string]bool{}
	for _, h := range hits {
		key := fmt.Sprintf("%s:%d", h.file.Path, h.line)
		if seen[key] {
			continue
		}
		seen[key] = true
		if len(out) >= hitCap(h.sev) {
			out[len(out)-1].Evidence += fmt.Sprintf(" (+%d more location(s))", len(hits)-len(out))
			break
		}
		ev := h.file.LineText(h.line)
		if h.fromSrc > 0 && h.fromSrc != h.line {
			ev += fmt.Sprintf(" (request data from line %d: %s)", h.fromSrc, h.file.LineText(h.fromSrc))
		} else if h.fromSrc == h.line {
			ev += " (request data used directly)"
		} else if h.note != "" {
			ev += " (" + h.note + ")"
		}
		f := scanner.NewCodeFinding(rule, h.file.Path, h.line, ev, lineKey(h.codeHit))
		f.Severity = h.sev
		if h.review {
			f = f.Review()
		}
		out = append(out, f)
	}
	return out
}

type injectionCheck struct{ codeMarker }

// Injection finds request data reaching shells, files, outgoing requests,
// redirects, deserializers and eval.
func Injection() scanner.Check { return injectionCheck{} }

func (injectionCheck) ID() string   { return "injection" }
func (injectionCheck) Name() string { return "Injection & unsafe input" }
func (injectionCheck) Description() string {
	return "Request data reaching shell commands, file paths, outgoing requests (SSRF), redirects, eval and run-time templates, followed through local variables; unsafe deserialization (pickle, unserialize, ObjectInputStream, BinaryFormatter, YAML)"
}
func (injectionCheck) Rules() []scanner.Rule {
	return []scanner.Rule{ruleInjCommand, ruleInjPath, ruleInjSSRF, ruleInjRedirect, ruleInjDeserialize, ruleInjEval, ruleInjNoSQL, ruleInjWeakURLCheck}
}

func (injectionCheck) Run(ctx context.Context, t *scanner.Target) ([]scanner.Finding, error) {
	r, err := repoOf(ctx, t)
	if err != nil {
		return nil, err
	}
	hits := findSinks(r, injectionSinks)
	var findings []scanner.Finding
	for _, rule := range []scanner.Rule{ruleInjCommand, ruleInjPath, ruleInjSSRF, ruleInjRedirect, ruleInjDeserialize, ruleInjEval} {
		findings = append(findings, sinkFindings(rule, hits[rule.ID])...)
	}
	findings = append(findings, hitFindings(ruleInjNoSQL, nosqlHits(r), lineEvidence)...)
	findings = append(findings, hitFindings(ruleInjWeakURLCheck, weakURLHits(r), lineEvidence)...)
	return findings, ctx.Err()
}

type xssCheck struct{ codeMarker }

// XSS finds output that bypasses escaping and request data written as HTML.
func XSS() scanner.Check { return xssCheck{} }

func (xssCheck) ID() string   { return "xss" }
func (xssCheck) Name() string { return "Cross-site scripting" }
func (xssCheck) Description() string {
	return "Escaping turned off (dangerouslySetInnerHTML, v-html, {@html}, Blade {!! !!}, |safe, |raw, html_safe, template.HTML, bypassSecurityTrust) and request or URL data written into the page (innerHTML, document.write, jQuery .html(), echo, res.send)"
}
func (xssCheck) Rules() []scanner.Rule { return []scanner.Rule{ruleXSSRaw, ruleXSSDOM} }

func (xssCheck) Run(ctx context.Context, t *scanner.Target) ([]scanner.Finding, error) {
	r, err := repoOf(ctx, t)
	if err != nil {
		return nil, err
	}
	hits := findSinks(r, xssSinks)
	var findings []scanner.Finding
	findings = append(findings, sinkFindings(ruleXSSDOM, hits[ruleXSSDOM.ID])...)
	findings = append(findings, sinkFindings(ruleXSSRaw, hits[ruleXSSRaw.ID])...)
	return findings, ctx.Err()
}

// ---- weak randomness for tokens (sessions check) --------------------------

var (
	tokenWords  = regexp.MustCompile(`(?i)token|secret|passw|otp\b|nonce|salt|session|reset|verif|invite|api_?key|csrf|(?:auth|login|promo|confirm|activation)_?code|one_?time`)
	weakRandoms = []langPattern{
		{jsTS, regexp.MustCompile(`\bMath\.random\(\)`), nil},
		{[]string{"py"}, regexp.MustCompile(`\brandom\.(?:random|randint|choice|choices|randrange|getrandbits|sample|uniform)\(`), nil},
		{[]string{"php"}, regexp.MustCompile(`(?:^|[^>:\w$])(?:rand|mt_rand|uniqid|lcg_value|str_shuffle)\(`), nil},
		{[]string{"go"}, regexp.MustCompile(`\brand\.(?:Int\w*|Intn|Float64|Perm|Shuffle|Read)\(`), nil},
		{[]string{"java", "kotlin", "scala", "cs"}, regexp.MustCompile(`\bnew\s+Random\(|\bMath\.random\(\)`), nil},
		{[]string{"rb"}, regexp.MustCompile(`(?:^|[^.\w])rand\(|\bRandom\.rand\(`), nil},
	}
	goMathRand = regexp.MustCompile(`"math/rand(?:/v2)?"`)
)

var funcHeader = regexp.MustCompile(`\bfunction\b|\bdef\s|\bfunc\s|=>|\)\s*\{\s*$|\bfn\s`)

var (
	assignedVar = regexp.MustCompile(`(?:\b(?:const|let|var)\s+|^\s*|\$)([A-Za-z_]\w*)\s*(?::[^=]+)?:?=[^=]`)
	// securityUse: where a token's value matters: cookies, headers, the
	// database, hashing and signing, links and e-mails, the session.
	securityUse = regexp.MustCompile(`(?i)cookie|setHeader|\.header\(|headers\b|res\.(?:json|send)|redirect|prisma\.|\bdb\.|\.create\(|\.insert|\.save\(|\.update\(|\bsign\(|hash|sendMail|mail|https?://|[?&]\w*token=|localStorage|sessionStorage|session|password|reset|verify|INSERT|UPDATE`)
	// uiUse: values that only feed the interface.
	uiUse       = regexp.MustCompile(`(?i)seed|avatar|dicebear|gravatar|\bkey=|className|style|color|preview|animation`)
	reactSetter = regexp.MustCompile(`\bset[A-Z]\w*\(`)
)

func weakRandomHits(r *codebase.Repo) []codeHit {
	var out, review []codeHit
	for _, h := range findPatterns(r, weakRandoms) {
		if isBundled(h.file.Path) || len(h.file.LineText(h.line)) > 400 {
			continue // built or minified output, not the project's code
		}
		if h.file.Lang == "go" && !goMathRand.MatchString(h.file.Code()) {
			continue // crypto/rand
		}
		own, prev := h.file.LineText(h.line), h.file.LineText(h.line-1)
		// The value is named like a token on its own line, or it is
		// returned by a function named like one.
		if !tokenWords.MatchString(own) && !(funcHeader.MatchString(prev) && tokenWords.MatchString(prev)) {
			continue
		}
		switch weakRandomUse(h.file, h.line, own) {
		case useSecurity:
			out = append(out, h)
		case useUnknown:
			review = append(review, h)
		}
	}
	for i := range review {
		review[i].review = true
	}
	return append(out, review...)
}

type randomUse int

const (
	useSecurity randomUse = iota
	useUnknown
	useUI
)

// weakRandomUse follows the value a little: a "token" that only seeds an
// avatar or refreshes a preview is not a security token.
func weakRandomUse(f *codebase.File, line int, own string) randomUse {
	m := assignedVar.FindStringSubmatch(own)
	if m == nil {
		// a property or argument: nonce: Date.now() + Math.random() in a
		// React state update only re-renders
		if reactSetter.MatchString(own) && !securityUse.MatchString(own) {
			return useUI
		}
		return useSecurity
	}
	use := regexp.MustCompile(`\b` + regexp.QuoteMeta(m[1]) + `\b`)
	lines := strings.Split(f.Code(), "\n")
	used, ui := false, false
	for i := line; i < len(lines) && i < line+80; i++ { // lines after the assignment
		if !use.MatchString(lines[i]) {
			continue
		}
		used = true
		if uiUse.MatchString(lines[i]) {
			ui = true // an avatar URL is still only an avatar
			continue
		}
		if securityUse.MatchString(lines[i]) {
			return useSecurity
		}
	}
	switch {
	case !used:
		return useSecurity // returned or passed on in a way vulngo can't see: keep it
	case ui:
		return useUI
	}
	return useUnknown
}
