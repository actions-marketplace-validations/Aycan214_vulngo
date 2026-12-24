# Changelog

All notable changes to vulngo are listed here. Versions follow
[Semantic Versioning](https://semver.org/); until 1.0, minor versions may
change flags or report fields.

## [v0.3.3] — 2026-12-24

### Security
- `browser-path` in `.vulngo.yml` could start a program that came with the project.
  Running vulngo in a downloaded folder was enough. The setting is no longer
  allowed in the file: use `--browser-path` or `VULNGO_BROWSER`.
- `sbom` in `.vulngo.yml` could overwrite files outside of the project's folder.
  It now has to stay inside; `--sbom` can still write anywhere.
- `--diff-base` could start a program named in the git settings of the folder
  that is scanned (a `filter`). Somebody could have sent you a folder with its
  `.git` prepared that way; a cloned repository has no such settings. vulngo now
  switches these filters off, and git fetches nothing while a folder is scanned.

### Fixes
Every finding in a real Express and React project was compared with its code, and
the rules that were wrong were then checked on eight other open-source projects.

- `routes.unauthenticated` took the axios calls of an admin panel for routes of a
  server, and reported a router that protects itself in its own file. It now
  follows `app.use('/admin', router)` into that file, and respects the order in
  which `router.use(guard)` is called.
- Code inside an `if` block was cut off from the lines above it, so request data
  that was read before the `if` was lost. SQL injection, SSRF, `eval` and path
  traversal were missed there.
- SQL, HTML and addresses that can only be made of fixed text and numbers are no
  longer reported: a table of column names, a chosen `ORDER BY`, a path after
  a fixed host, `encodeURIComponent(...)`.
- `secrets.hardcoded` needs key material after `BEGIN PRIVATE KEY`; the
  placeholder of a form has none. Names (`OPENAI_API_KEY`), keys of texts
  (`com_ui_api_key_expired`) and passwords of test databases in CI are no secrets.
- `passwords.weak-hash` knows whose `hash()` is called, and that a SHA-512 before
  bcrypt only shortens the password. New: `passwords.legacy-hash` (low) for a
  fast hash that only still recognises old passwords.
- `injection.nosql` accepts `{ $eq: ... }`, the form that it recommends.
- `logging.sensitive` no longer takes counted language-model tokens for secrets.
- `pii.special-category` needs a person: the health of a tree or of a server
  is not health data.
- Findings of lower severity could go past the limit of rows per rule.

## [v0.3.2] — 2026-12-19

### Fixes
- A site behind a bot-protection wall no longer gets a "ready" verdict.
  The page checks were skipped and the verdict counted only failed checks,
  so vulngo said "no blocking issues found" for a site it never saw. Those
  checks now report that the site blocked them, and the verdict is
  "incomplete" with the wall as the reason.
- A home page that redirects with a meta refresh to another path (a
  language home such as `/tr/`, often with `noindex`) is no longer taken for
  a bot-protection wall, which skipped most checks. A wall reloads the same
  page; a refresh to another page is an ordinary redirect.
- `sql.string-built` examines every call in a file for queries assembled on
  an earlier line. The cap of 20 matches also counted safe calls, so in a
  data-access file the first twenty safe queries hid an injection further
  down.
- The hint to save an HTML report with `--html` is no longer shown when
  `--output-format html` already writes one.
- `.gitignore` covers reports saved under other names in the project root.

### Known limits
- Behind a wall, the checks that read the response itself (headers,
  cookies, exposure) still describe the challenge page, not the site; the
  verdict stays "incomplete". Scan a staging URL or allowlist the scanner.

## [v0.3.1] — 2026-12-18

### Accuracy, resilience, and interactive HTML report
- **Interactive HTML report:** clickable category & severity filters, live search, *"Hide info"* toggle, *"Expand / Collapse all"*, *"Start here — top priorities"* executive summary box with 1-click jump, and a CLI hint suggesting `--html report.html`.
- **Impact-first finding order:** within the same severity, findings now sort by practical launch impact (Security & Code → Runtime/Quality → Privacy → SEO → Performance → Domain → Mobile → Accessibility) instead of alphabetically by rule ID.
- **Better SQL injection detection:** `sql.string-built` now catches 2-line variable-assigned SQL queries across JS/TS, Python, PHP, Go, Java, C#, and Ruby, and handles single quotes inside double-quoted SQL strings.
- **Fewer false alarms:** `keyboard.trap` identifies DOM elements by `WeakMap` reference (fixing false traps on repeated pricing/product cards); Cloudflare/WAF bot-challenge pages are detected cleanly instead of reporting false `seo.noindex` / `wcag` findings; `/cdn-cgi/` assets, anonymous chat widget storage keys, and non-security preference/analytics cookies are excluded.
- **Reliability:** `browser.Start` cancels immediately on `Ctrl+C`, and `Preflight` lets legacy TLS 1.0/1.1-only servers through so `tls.legacy-protocol` can report them.

### Fewer false alarms on large sites (tested on YouTube and a React site)
- The phone profile now looks like a phone to the server: an Android Chrome
  user agent, mobile client hints and touch, as Lighthouse uses. Sites that
  pick their mobile version from the user agent (YouTube, many news and shop
  sites) were measured as their desktop site squeezed onto a 412 px screen,
  which produced "scrolls sideways", "no viewport" and "tap targets" findings
  phone visitors never see. `seo.viewport-missing` also accepts a viewport
  tag in the phone render (served by user agent or added by JavaScript).
- Where axe-core ran in the browser, it now decides image alt text, form
  labels, button and link names, frame titles and text contrast. vulngo's
  HTML-only audit, kept for scans without a browser, could not see CSS: it
  counted fields hidden by a stylesheet, and judged contrast against the
  page colour when the text sat on an image or a sliding indicator painted
  by a sibling element.
- `cookies.token-in-storage` needs a value that looks like a token (a JWT,
  or a random string of 20+ characters, also inside a JSON wrapper), not just
  a key named "session" or "auth": YouTube's Chromecast device name was
  reported as a session token. The title now says browser storage, as the
  rule covers sessionStorage too.
- Google's front ends (`Server: ESF`, `gws`, `GSE`, `sffe`, `GFE`) and
  Edgecast count as a CDN, and a site's own analytics endpoints
  (`/log_event`, `/api/stats/`, `/collect`, ...) count as analytics.
- Code checks skip a call's name inside a string (rule text, help text, the
  source of a regular expression); template syntax such as `v-html` in a
  string is still reported. Go's `template.HTML` is reported as a
  conversion, not as a field or return type.

### Reports
- Pages that differ only by their query keep it in the evidence
  (`/watch?v=ZREiTVKUSio`, not "/watch, /watch, /watch").
- Third-party resources show their host (`img.youtube.com/vi/.../hqdefault.jpg`),
  so they are not mistaken for the site's own files.
- The release workflow pins goreleaser-action to a commit.

## [v0.3.0] — 2026-12-15

### Windows: download and run
- Releases carry the bare executables (`vulngo_windows_amd64.exe`, ...)
  next to the archives, under names without the version, so
  `releases/latest/download/vulngo_windows_amd64.exe` always fetches the
  newest one.
- `vulngo install` copies vulngo to `%LOCALAPPDATA%\Programs\vulngo` and
  adds that folder to the user PATH (no administrator rights); a
  double-clicked vulngo offers it once. On macOS and Linux it copies to
  `~/.local/bin`.

### Confidence
- Every finding now carries a `confidence`: `confirmed` (observed directly),
  `likely` (a strong code pattern) or `review` (vulngo could not see the
  whole picture). Findings to review are marked VERIFY in every report, don't
  fail `--fail-on`, take half the score penalty and don't cap the score, so
  an agent told to fix the report doesn't rewrite working auth because of a
  guess. JSON schema 1.2.0 adds `confidence`, `summary.to_verify` and
  `gate.review`.

### Route protection (field feedback on a Next.js + Express monorepo)
- Express routes are read as a whole call, so middleware on the lines below
  the path counts; the project's own middleware (any function that verifies
  a token or answers 401/403, whatever it is called) is recognised in route
  arguments and in `router.use(...)`.
- Next.js: the `middleware.ts` / `proxy.ts` of each app in a monorepo
  (`apps/web/src/middleware.ts`) is found; a layout guards its pages also
  through the component it wraps them in (`useAuth`, an auth wrapper, a
  redirect to the login page); `"use client"` pages are UI and no longer
  reported.
- A route with middleware vulngo can't identify, and a server page without
  a visible guard, are reported for review instead of as certain.
- Built output (`public/`, `dist/`, `.next/`, `*.min.js`) is not read as
  route source.

### Monorepos
- In a pnpm, npm, Yarn or Turborepo workspace each app is checked on its
  own: the Express error handler and the Next.js `error.tsx` are looked for
  inside `apps/api` and `apps/web`, findings point at that app's
  `package.json`, and a shared package that merely depends on `next` is not
  taken for an app. Hosting config and `next.config.*` are read per app too.
- Typed Express error handlers (`(err: AppError, req: Request, res:
  Response, _next: NextFunction)`, `ErrorRequestHandler`) are recognised.
- A Next.js app with `error.tsx` only in nested segments is reported for
  review; one under a route group or `[locale]` counts as global.

### Fewer false alarms
- Secrets: a form attribute (`autoComplete="current-password"`,
  `id="new-password"`) and a value that refers to another variable
  (`"$SPACES_KEY"`, `"${KEY}"`, `"$(vault read ...)"`) are not reported.
- `sessions.jwt-no-expiry` resolves an options variable with a type
  (`const options: SignOptions = { expiresIn }`) up to 40 lines above, and
  `options.expiresIn = ...`.
- `sessions.weak-random` follows the value: a "token" that only seeds an
  avatar or refreshes a React preview is not reported; one stored, hashed,
  set as a cookie or sent is; other uses are marked for review. Served
  bundles (`public/*.js`, `static/*.js`) and minified lines are skipped.
- JSON-LD (`dangerouslySetInnerHTML` with `JSON.stringify` of structured
  data) is info, not medium, unless request data reaches it.
- `errors.stack-exposed` skips stack traces that only reach the client in
  development (`NODE_ENV === "development"`, `isDev`, `DEBUG`).
- `leaks.password-get-form`: in browser mode a password form whose submit
  JavaScript handles (React `onSubmit`, Vue, Angular, an `onsubmit`
  handler) is not reported; without a browser, a form with no method on a
  framework page is marked for review. Nothing is submitted.
- `assets.font-display` skips faces that only point at an installed font
  (`next/font`'s "Geist Fallback": `src: local(...)`), which download
  nothing.

### Language support tiers
- The repository summary prints each language's tier: verified
  (TypeScript, JavaScript), strong (Python, PHP, Go), best effort (Java,
  Kotlin, Ruby, C#, Scala; their code-pattern findings are marked for
  review) or not analysed (Rust, Swift: secrets, dependencies and IaC
  only). The README lists them.

### Profiles
- `--profile security|seo|performance|accessibility|privacy|code` focuses a
  scan and spends the saved time on that area: SEO crawls 100 pages,
  security, accessibility and privacy 50, performance measures Core Web
  Vitals three times per page (median load, like Lighthouse) on five page
  templates. `--max-pages` still wins; `--list-checks` lists the profiles.

### Blind spots
- Code-first OpenAPI: the live scan finds the spec through API reference
  pages (Scalar, Swagger UI, Redoc at `/docs`, `/reference`, ...) and more
  well-known paths; `apispec` says the spec is generated from the code
  (`@scalar/*`, `swagger-jsdoc`, `tsoa`, `@nestjs/swagger`, FastAPI, ...)
  instead of "no file".
- `indexing.analytics-missing`: analytics loaded late (`next/script`
  `lazyOnload`, GTM on first interaction) counts when its loader or
  measurement ID is in the page data or the site's own scripts.
- `legal.server-country`: the country comes from the registrant's address
  when the registry (ARIN) leaves it out, and cloud networks (DigitalOcean,
  AWS, Hetzner, ...) get a note that the server can be in any region.

### Benchmarks
- `benchmarks/` compares vulngo with gitleaks, osv-scanner, Trivy, Semgrep,
  Lighthouse and OWASP ZAP on OWASP Juice Shop, Umami, Leaky Repo and a
  planted-secrets test set; `benchmarks/run.sh` reproduces every number and
  `scorecard.py` draws the README's scorecard. The fixes below came
  from the first run.

### Code checks
- A rule kept at most 10 hits, chosen by file name, so example and docs
  folders could hide real ones. Medium, high and critical rules now keep 25
  or 50, spread across folders, with sample folders last.
- New rules: `injection.nosql` (request data used as a MongoDB filter),
  `injection.weak-url-check` (redirect allow-lists checked with `includes`,
  `indexOf` or `startsWith`), `config.directory-listing` (serve-index, nginx
  `autoindex on`, Apache `Options Indexes`), `sessions.spoofable-rate-limit`
  (limiters keyed on X-Forwarded-For) and `routes.metrics-public`.
  `passwords.weak-hash` follows a helper that hashes with MD5 or SHA.
- Angular's `this.sanitizer.bypassSecurityTrustHtml(...)` is no longer taken
  as sanitized because of the receiver's name.
- Secrets: extensionless and config files (`deploy/aws-credentials`) are
  scanned; Twilio, Azure Storage and Google API keys are recognised; code
  identifiers such as `updateMyPassword` are no longer reported as passwords.
- New `secrets.credential-file`: credentials files of tools are reported
  even when the password in them is weak: `.git-credentials`, `.netrc`,
  `.pgpass`, `.htpasswd` and shadow files, Docker registry logins,
  `sftp-config.json` and other FTP/SFTP deploy plugins, JetBrains deployment
  servers, FileZilla, DBeaver, `.s3cfg`, `.pypirc`, `wp-config.php` and the
  Rails master key. New `secrets.database-dump` for SQL dumps with rows of a
  table holding passwords or e-mail addresses.
- Secrets: a password compared with a literal in code
  (`req.body.password === '...'`) is reported.
- Secrets: unquoted `key: value` settings in YAML, INI and dotfiles are read;
  a value copied into several files is reported in each; unencrypted PuTTY
  keys and Rails `secret_key_base` are recognised.
- Next.js admin routes count a project's own auth helpers (`unauthorized()`,
  `canViewUsers(auth)`); admin pages that load no data are not reported.
- Terraform: `infra.tf-open-port` reads only inbound rules and understands
  port ranges and "all ports" (an SSH rule limited to a private network plus
  open egress was reported before); `infra.tf-unencrypted` also reports EFS,
  EBS and RDS without an encryption setting and variables that resolve to
  false; new `infra.tf-http-listener` for HTTP load balancer listeners that
  don't redirect to HTTPS.

### Site checks
- Phone vitals use Lighthouse's mobile network profile as DevTools applies
  it (562.5 ms latency, 1.47 Mbps down, 675 kbps up), so LCP matches
  Lighthouse instead of looking better.
- New `seo.uncrawlable-links`: links without an address search engines can
  follow, with Lighthouse's exceptions.
- Express directory listings and `/ftp/`, `/logs/`, `/downloads/`, `/tmp/`
  are checked; Swagger UI and Redoc pages count as public API docs.
- A login form that exists only on a hash route (`/#/login`) makes missing
  headers medium, as a login form on a normal page does.
- `vitals.lcp-slow` names the LCP element and splits LCP into server
  response, the wait before its image loads, the download and the render
  after it, like Lighthouse's LCP breakdown, with the fix for the largest
  part (preload a CSS background, drop `loading="lazy"`, `fetchpriority`,
  a lighter image, server rendering).
- Unused CSS was always reported as 0 B: Chrome lists only the rules that
  matched, so the rest of each sheet now counts as unused (as in DevTools).
  Inline scripts and styles on hash-router pages no longer count as files.
- New `cors.any-origin` (info): responses any website may read
  (`Access-Control-Allow-Origin: *`).

## [v0.2.0] — 2026-12-12

### Security
- Login headers (`-H`, typically a session cookie) now reach only the target's
  own origin: before, a third-party link or a redirect to another site could
  receive them. The browser no longer sends them over plain HTTP to an HTTPS
  site.

### Scanning behind a login
- `-H @file` reads headers from a file and `VULNGO_HEADERS` from the
  environment, so session cookies stay out of the command line and shell
  history; vulngo warns when a credential is typed on the command line.
- `--auth-state` reads the storage state file Playwright saves after a login:
  the target's unexpired cookies join the requests, its localStorage (where
  many single-page apps keep their token) is set in the browser before the
  page's scripts run. Nothing goes to other sites.
- A logged-in scan leaves page screenshots out of the report (they can show
  account data; `--auth-screenshots` keeps them) and marks the HTML, Markdown
  and JSON reports confidential (`"authenticated": true`, JSON schema 1.1.0).
- README: a "Scan behind a login" section.

### Scanning
- Hash-router single-page apps (`/#/pricing`): their routes are rendered in
  the browser and checked for accessibility, contrast, WCAG and JavaScript
  errors like any other page; `seo.hash-routing` reports that search engines
  don't index them, with the router setting to change.
- Repo mode: the new `apispec` check compares the OpenAPI / Swagger file with
  the routes in the code (undocumented routes, stale spec paths, writes the
  spec leaves without authentication). It only reads files.
- Fixes for your stack: the framework, hosting and web server are detected
  from the code and the site, and fixes for security headers, debug mode,
  cookie flags, CORS, CSRF, HTTPS redirects, compression, caching and exposed
  files show that stack's exact setting. JSON reports list it as `stack`.
- Turkish reports: `--lang tr` (or `VULNGO_LANG=tr`, or `lang: tr` in the
  config file) translates all 294 rules, every check, the stack-specific fixes,
  the terminal, HTML and Markdown reports and the interactive mode. English
  stays the default; tests fail if a rule or text lacks a translation.

### Distribution
- GitHub Action `Aycan214/vulngo`: downloads the checked release for the
  runner, scans the site and the checkout, keeps one pull request comment up
  to date, uploads SARIF to code scanning, and fails at `fail-on` last. CI
  tests it with `uses: ./`.

### Fixed
- Repo mode reads the git history of a repository owned by another user
  (a folder mounted into a container, a WSL or network path) instead of
  reporting that git refused it; vulngo's git commands already disable
  everything a repository's config could run.

### Changed
- The module path is `github.com/Aycan214/vulngo`.
- golang.org/x/text upgraded to v0.45.0.

## [v0.1.0] — first public release

One command checks a site **and its source code** before launch and gives a
Launch Readiness Score (0–100) with a fix for every finding.

### Site scan
- **Security**: TLS and certificate chain, security headers and HSTS
  preload, cookies, CORS, exposed `.env` / `.git` / backups / logs / admin
  panels, secrets and source maps in frontend JavaScript, vulnerable
  JavaScript libraries (OSV), subdomain takeovers, storage buckets, debug
  and metrics endpoints, weak cipher suites.
- **Real browser** (Chrome, Edge, Chromium or Brave, or `vulngo
  install-browser`): Core Web Vitals on phone and desktop, contrast, axe-core
  WCAG audit, keyboard access, mobile layout, JavaScript errors, unused code,
  third-party CPU cost, tokens in localStorage, screenshots.
- **Privacy & legal**: trackers without consent, Reject button test
  (`--consent-test`), KVKK / GDPR notices, Turkish e-commerce duties,
  Impressum, cookie policy against real cookies.
- **SEO, content & launch**: noindex leftovers, canonicals, sitemaps,
  structured data, broken links, test content, payments still in test mode,
  development builds, forms without spam protection, site migration
  (`--old-urls`), staging vs production (`vulngo diff`), launch-day checklist.
- **Email & domain**: SPF, DMARC, DKIM, MTA-STS, CAA, DNSSEC, expiry.

### Repo mode (`vulngo repo <folder or GitHub link>`)
- Secrets in the code and the git history, vulnerable and malicious
  dependencies (OSV), licenses, CycloneDX SBOM (`--sbom`).
- Injection (SQL, command, path traversal, SSRF, open redirect, eval,
  deserialization) and XSS with light flow analysis inside functions.
- Password storage, logging, personal and card data, uploads, error
  handling, route protection, sessions, configuration.
- Firebase / Supabase rules, Docker, GitHub Actions, Kubernetes, Terraform.
- Pull request mode (`--diff-base`), SARIF import from CodeQL / Semgrep.

### Reports and CI
- Terminal, interactive TUI, HTML, JSON, SARIF (with code line annotations),
  Markdown, JUnit, readiness badge; quality gate (`--fail-on`), baselines,
  `.vulngo.yml` with accepted findings, GitHub step summary.

[v0.3.3]: https://github.com/Aycan214/vulngo/releases/tag/v0.3.3
[v0.3.2]: https://github.com/Aycan214/vulngo/releases/tag/v0.3.2
[v0.3.1]: https://github.com/Aycan214/vulngo/releases/tag/v0.3.1
[v0.3.0]: https://github.com/Aycan214/vulngo/releases/tag/v0.3.0
[v0.2.0]: https://github.com/Aycan214/vulngo/releases/tag/v0.2.0
[v0.1.0]: https://github.com/Aycan214/vulngo/releases/tag/v0.1.0
