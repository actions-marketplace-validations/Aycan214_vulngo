package checks

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Aycan214/vulngo/internal/codebase"

	"github.com/Aycan214/vulngo/internal/scanner"
)

// where lists the findings of one rule as "file:line", with (review) for the
// ones that need a look.
func where(got map[string][]scanner.Finding, rule string) string {
	var out []string
	for _, f := range got[rule] {
		loc := f.Location()
		if f.NeedsReview() {
			loc += "(review)"
		}
		out = append(out, loc)
	}
	slices.Sort(out)
	return strings.Join(out, " ")
}

// A real project (Express API, React panel) got 34 of these, all wrong: the
// panel's requests were taken for routes, and the router's own guard sits in
// another file.
func TestRoutesInAnotherFile(t *testing.T) {
	dir := writeRepo(t, map[string]string{
		"backend/server.js": strings.Join([]string{
			"const express = require('express')",
			"const adminRoutes = require('./routes/admin')",
			"const app = express()",
			"app.use(express.json())",
			"app.use('/api/admin', adminRoutes)",
			"app.use('/api/internal', require('./routes/internal'))", // 6 nothing is protected
			"app.use('/api/panel', panelRoutes)",                     // 7 mixed: see its file
			"app.use('/api/staff', requireLogin, require('./routes/staff'))",
			"app.use('/api/export', needsKey)",
			"app.use('/api/export', require('./routes/exports'))",
			"const panelRoutes = require('./routes/panel')",
		}, "\n"),
		"backend/middleware.js": "function needsKey(req, res, next) { if (req.get('x-key') !== KEY) return res.status(401).end(); next() }\n",
		"backend/routes/admin.js": strings.Join([]string{
			"const router = require('express').Router()",
			"router.use(authMiddleware, adminMiddleware)",
			"router.get('/dashboard', async (req, res) => res.json(await stats()))",
			"router.get('/export', async (req, res) => res.json(await all()))",
		}, "\n"),
		"backend/routes/internal.js": "const router = require('express').Router()\nrouter.get('/stats', async (req, res) => res.json(await stats()))\n",
		"backend/routes/panel.js": strings.Join([]string{
			"const router = require('express').Router()",
			"router.post('/login', async (req, res) => res.json(await login(req.body)))",
			"router.get('/orders', async (req, res) => res.json(await orders()))", // 3 before the guard
			"router.use(requireAdmin)",
			"router.get('/users', async (req, res) => res.json(await users()))",
			"router.route('/items').get(list).post(create)",
		}, "\n"),
		"backend/routes/staff.js":   "const router = require('express').Router()\nrouter.get('/dashboard', async (req, res) => res.json(await stats()))\n",
		"backend/routes/exports.js": "const router = require('express').Router()\nrouter.get('/all', async (req, res) => res.json(await all()))\n",
		"backend/routes/items.js": strings.Join([]string{
			"router.route('/admin/items').get(requireAdmin, list).delete(requireAdmin, remove)",
			"router.route('/admin/open').get(list)", // 2
		}, "\n"),
		// requests of a web page, not routes
		"panel/src/api.js": "import axios from 'axios'\nconst api = axios.create({ baseURL: '/api' })\nexport default api\n",
		"panel/src/Users.jsx": strings.Join([]string{
			"import api from './api'",
			"import { useState } from 'react'",
			"export default function Users() {",
			"  const [rows, setRows] = useState([])",
			"  const load = async () => setRows((await api.get('/admin/users')).data)",
			"  const ban = (id) => api.post(`/admin/users/${id}/ban`)",
			"  const save = async (u) => { await api.put('/admin/users/1', u); load() }",
			"  api.get('/admin/stats', { params: { days: 7 } }).then(setRows)",
			"  return null",
			"}",
		}, "\n"),
		"scripts/report.js": "const rows = await api.get('/admin/report', options)\n",
	})
	want := "backend/routes/items.js:2 backend/routes/panel.js:3 backend/server.js:6"
	if s := where(byRule(runCode(t, dir, Routes())), "routes.unauthenticated"); s != want {
		t.Errorf("got  %s\nwant %s", s, want)
	}
}

// Queries put together from the source code's own text are safe; the same
// shapes with a value in them are not.
func TestSQLFromFixedText(t *testing.T) {
	dir := writeRepo(t, map[string]string{
		"a.js": strings.Join([]string{
			"async function purge(ids, id) {",
			"  await client.query(`SELECT id FROM orders WHERE buyer = $1 ${ids.length ? 'OR listing = ANY($2)' : ''}`, [id, ids])",
			"  await client.query(`SELECT id FROM orders WHERE buyer = $1 ${ids.length ? `OR listing = ${id}` : ''}`)", // 3
			"  const marks = ids.map((_, i) => `$${i + 1}`).join(', ')",
			"  await client.query(`DELETE FROM orders WHERE id IN (${marks})`, ids)",
			"  const raw = ids.map((x) => `'${x}'`).join(', ')",
			"  await client.query(`DELETE FROM orders WHERE id IN (${raw})`)", // 7
			"}",
			"async function list(req) {",
			"  const where = []",
			"  const params = []",
			"  if (req.query.city) {",
			"    params.push(req.query.city)",
			"    where.push(`city = $${params.length}`)",
			"  }",
			"  const sql = `SELECT * FROM shops WHERE ${where.join(' AND ')} LIMIT ${Number(req.query.n) || 20}`",
			"  return db.query(sql, params)",
			"}",
			"async function find(req) {",
			"  const where = []",
			"  if (req.query.city) {",
			"    where.push(`city = '${req.query.city}'`)",
			"  }",
			"  const sql = `SELECT * FROM shops WHERE ${where.join(' AND ')}`",
			"  return db.query(sql)", // 25
			"}",
		}, "\n"),
	})
	if s, want := where(byRule(runCode(t, dir, SQL())), "sql.string-built"), "a.js:25 a.js:3 a.js:7"; s != want {
		t.Errorf("got %s, want %s", s, want)
	}
}

func TestRawHTMLFromNumbers(t *testing.T) {
	dir := writeRepo(t, map[string]string{
		"src/Grid.jsx": strings.Join([]string{
			"const CELL = 8;",
			"function colour(v) {",
			"  const steps = [[0.1, [150, 110, 70]], [0.5, [30, 110, 40]]];",
			"  if (v <= steps[0][0]) return `rgb(${steps[0][1]})`;",
			"  for (let i = 1; i < steps.length; i++) {",
			"    const [v1, r1] = steps[i - 1], [v2, r2] = steps[i];",
			"    if (v <= v2) {",
			"      const t = (v - v1) / (v2 - v1);",
			"      return `rgb(${r1.map((c, k) => Math.round(c + (r2[k] - c) * t)).join(',')})`;",
			"    }",
			"  }",
			"  return `rgb(${steps[steps.length - 1][1]})`;",
			"}",
			"function grid(cells, w, h) {",
			"  if (!cells) return '';",
			"  const boxes = cells.map(([c, r, v]) => `<rect x=\"${c * CELL}\" y=\"${r * CELL}\" fill=\"${colour(v)}\"/>`).join('');",
			"  return `<svg viewBox=\"0 0 ${w * CELL} ${h * CELL}\">${boxes}</svg>`;",
			"}",
			"function label(name) {",
			"  return `<b>${name}</b>`;",
			"}",
			"export const A = ({ d }) => <div dangerouslySetInnerHTML={{ __html: grid(d.cells, d.w, d.h) }} />;",
			"export const B = ({ d }) => <div dangerouslySetInnerHTML={{ __html: label(d.name) }} />;", // 23
			"export const C = ({ d }) => <div dangerouslySetInnerHTML={{ __html: d.html }} />;",        // 24
		}, "\n"),
	})
	if s, want := where(byRule(runCode(t, dir, XSS())), "xss.raw-html"), "src/Grid.jsx:23 src/Grid.jsx:24"; s != want {
		t.Errorf("got %s, want %s", s, want)
	}
}

func TestRequestDataThatDecidesNothing(t *testing.T) {
	dir := writeRepo(t, map[string]string{
		// an address the program itself was given, and the page's own
		"web/open.js": strings.Join([]string{
			"function open(url) {",
			"  const m = url.match(/^whatsapp:(.*)$/)",
			"  const p = new URLSearchParams(m[1])",
			"  const to = `https://wa.me/${p.get('phone')}`",
			"  window.location.href = to",
			"}",
			"function back() {",
			"  const p = new URLSearchParams(window.location.search)",
			"  const next = p.get('next')",
			"  window.location.href = next", // 10
			"}",
		}, "\n"),
		"api/files.js": strings.Join([]string{
			"const fs = require('fs')",
			"app.get('/video', (req, res) => {",
			"  const range = req.headers.range",
			"  const start = parseInt(range.split('-')[0], 10)",
			"  if (range) {",
			"    fs.createReadStream(VIDEO, { start }).pipe(res)",
			"  }",
			"})",
			"app.post('/note', async (req, res) => {",
			"  const user = await users.findById(req.params.id)",
			"  const name = req.body.name",
			"  fs.writeFileSync(`data/${user.id}.txt`, name)",
			"  if (name) {",
			"    fs.writeFileSync(`data/${name}.txt`, 'x')", // 14: also inside an if
			"  }",
			"  await fetch(HOOK, { method: 'POST', body: JSON.stringify(req.body) })",
			"  await fetch(req.body.hook, { method: 'POST' })", // 17
			"})",
		}, "\n"),
	})
	got := byRule(runCode(t, dir, Injection()))
	for rule, want := range map[string]string{
		"injection.open-redirect":  "web/open.js:10",
		"injection.path-traversal": "api/files.js:14",
		"injection.ssrf":           "api/files.js:17",
	} {
		if s := where(got, rule); s != want {
			t.Errorf("%s: got %s, want %s", rule, s, want)
		}
	}
}

func TestOldPasswordHashes(t *testing.T) {
	upgrade := strings.Join([]string{
		"const hashPassword = (password) => bcrypt.hashSync(password, 12)",
		"const sha256 = (password) => crypto.createHash('sha256').update(password).digest('hex')",
		"function check(given, saved) {",
		"  if (saved.startsWith('$2')) return bcrypt.compareSync(given, saved)",
		"  return sha256(given) === saved",
		"}",
	}, "\n")
	dir := writeRepo(t, map[string]string{
		"old/auth.js":  upgrade,
		"both/auth.js": upgrade + "\nconst create = (u) => db.users.insert({ name: u.name, hash: sha256(u.password) })\n",
		"weak/auth.js": "const sha256 = (password) => crypto.createHash('sha256').update(password).digest('hex')\nconst ok = sha256(given) === saved\n",
	})
	got := byRule(runCode(t, dir, Passwords()))
	if s := where(got, "passwords.legacy-hash"); s != "old/auth.js:2" {
		t.Errorf("legacy: got %s", s)
	}
	if s := where(got, "passwords.weak-hash"); !strings.Contains(s, "both/auth.js") || !strings.Contains(s, "weak/auth.js") || strings.Contains(s, "old/auth.js") {
		t.Errorf("weak: got %s", s)
	}
}

func TestHealthOfThings(t *testing.T) {
	dir := writeRepo(t, map[string]string{
		"schema.sql": strings.Join([]string{
			"CREATE TABLE IF NOT EXISTS orchards (",
			"  id SERIAL PRIMARY KEY,",
			"  user_id INTEGER REFERENCES users(id),",
			"  health_status TEXT DEFAULT 'unknown'",
			");",
			"CREATE TABLE patients (",
			"  id SERIAL PRIMARY KEY,",
			"  health_status TEXT", // 8
			");",
			"CREATE TABLE cards (",
			"  birth_date DATE,",
			"  diagnosis TEXT", // 12
			");",
			"CREATE TABLE vehicles (",
			"  blood_type TEXT", // 15 only people have one
			");",
		}, "\n"),
	})
	if s, want := where(byRule(runCode(t, dir, PII())), "pii.special-category"), "schema.sql:12 schema.sql:15 schema.sql:8"; s != want {
		t.Errorf("got %s, want %s", s, want)
	}
}

// The form of a key is not a key, a name is not a password.
func TestPlaceholdersAreNoSecrets(t *testing.T) {
	head, foot := "-----BEGIN OPENSSH "+"PRIVATE KEY-----", "-----END OPENSSH "+"PRIVATE KEY-----"
	body := "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW"
	dir := writeRepo(t, map[string]string{
		"src/lang/en.json":        `{"sshPrivateKeyPlaceholder": "` + head + `\\n...\\n` + foot + `"}` + "\n",
		"src/smtp.vue":            "<textarea placeholder=\"" + head + "\"></textarea>\n",
		"src/pem.js":              "const pem = `" + head + "\\n${body}\\n" + foot + "`\n",
		"src/real.js":             "const pem = '" + head + "\\n" + body + "\\n" + foot + "'\n",
		"src/lines.js":            "const pem = '" + head + "\\n' +\n  '" + body + "\\n' +\n  '" + foot + "'\n",
		"deploy/id_rsa":           head + "\n" + body + "\n" + foot + "\n",
		"src/names.js":            "const apiKey = 'com_ui_api_key_expired_on'\nconst secret = 'my_very_secret_key'\nconst openaiApiKey = 'OPENAI_API_KEY'\n",
		".github/workflows/t.yml": "env:\n  password: dbpassword!\n",
	})
	got := byRule(runCode(t, dir, Secrets()))
	if loc := locations(got["secrets.hardcoded"]); loc != "deploy/id_rsa:1 src/lines.js:1 src/real.js:1" {
		t.Errorf("private keys: %q", loc)
	}
	if loc := locations(got["secrets.generic-credential"]); loc != "src/names.js:2" {
		t.Errorf("passwords: %q", loc)
	}
}

// bcrypt.hash() is bcrypt, whatever a script calls its own helper.
func TestWhoseHash(t *testing.T) {
	dir := writeRepo(t, map[string]string{
		"scripts/lib.mjs": "import { createHash } from 'node:crypto'\nexport const hash = (s) => createHash('sha256').update(s).digest('hex')\n",
		"src/user.js":     "const bcrypt = require('bcrypt')\nasync function save(password) {\n  return bcrypt.hash(password, 10)\n}\n",
		"src/other.js":    "import { hash } from './strong.js'\nexport const save = (password) => hash(password)\n",
		"src/strong.js":   "import argon2 from 'argon2'\nexport function hash(p) { return argon2.hash(p) }\n",
		"src/bad.js":      "import { hash } from '../scripts/lib.mjs'\nexport const save = (password) => hash(password)\n",
		"src/long.js":     "const bcrypt = require('bcrypt')\nexports.hash = async (rounds, password) => {\n  password = crypto.createHash('sha512').update(password).digest('hex')\n  return bcrypt.hash(password, rounds)\n}\n",
		"src/form.js":     "if (data.password === data.confirmPassword) send(data)\n",
	})
	got := byRule(runCode(t, dir, Passwords()))
	if loc := locations(got["passwords.weak-hash"]); loc != "src/bad.js:2" {
		t.Errorf("weak hashes: %q", loc)
	}
	if loc := locations(got["passwords.plaintext"]); loc != "" {
		t.Errorf("the two fields of a form: %q", loc)
	}
}

func TestSafeFormsStaySilent(t *testing.T) {
	dir := writeRepo(t, map[string]string{
		"server.js": "const app = express()\n" +
			"app.post('/a', (req, res) => User.findOne({ email: { $eq: req.body.email } }))\n" +
			"app.post('/b', (req, res) => User.findOne({ email: req.body.email, token: req.body.token }))\n",
		"log.js": "logger.debug('usage', { promptTokens, completionTokens })\n" +
			"logger.info(`token ${token}`)\n" +
			"logger.warn('mismatch', { has_session: Boolean(tokens?.id) })\n",
		"go.js": "app.get('/x', (req, res) => {\n" +
			"  const { name } = req.params;\n" +
			"  const to = `${base}/done?name=${encodeURIComponent(name)}`;\n" +
			"  res.redirect(to);\n" +
			"})\n" +
			"app.get('/y', (req, res) => {\n" +
			"  const to = req.query.to;\n" +
			"  res.redirect(to);\n" +
			"})\n",
		"Party.vue": "<template>\n<p v-html=\"user.party ? $t('invite') : $t('start')\"></p>\n<p v-html=\"user.bio\"></p>\n</template>\n",
	})
	got := byRule(runCode(t, dir, Injection(), Logging(), XSS()))
	for rule, want := range map[string]string{
		"injection.nosql": "server.js:3", "logging.sensitive": "log.js:2",
		"injection.open-redirect": "go.js:8", "xss.raw-html": "Party.vue:3",
	} {
		if loc := locations(got[rule]); loc != want {
			t.Errorf("%s: %q, want %q", rule, loc, want)
		}
	}
}

// Lower levels have a lower limit; it also holds when more serious rows came
// before them.
func TestLimitAcrossLevels(t *testing.T) {
	var hits []sinkHit
	for i := range 60 {
		f := &codebase.File{Path: fmt.Sprintf("d%02d/a.js", i)}
		sev := scanner.SeverityLow
		if i < 20 {
			sev = scanner.SeverityMedium
		}
		hits = append(hits, sinkHit{codeHit: codeHit{file: f, line: 1}, sev: sev})
	}
	got := sinkFindings(ruleXSSRaw, hits)
	if want := max(20, hitCap(scanner.SeverityLow)); len(got) != want || !strings.Contains(got[len(got)-1].Evidence, "more location") {
		t.Errorf("%d rows, want %d", len(got), want)
	}
}
