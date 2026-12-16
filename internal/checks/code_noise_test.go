package checks

import (
	"strings"
	"testing"

	"github.com/Aycan214/vulngo/internal/scanner"
)

// False positives from field feedback on a Next.js + Express monorepo, each
// next to the real issue the same rule must still catch.
func TestFieldFeedbackNoise(t *testing.T) {
	dir := writeRepo(t, map[string]string{
		"package.json": `{"dependencies":{"express":"^4","jsonwebtoken":"^9","next":"15"}}`,
		// secrets: a form attribute and a shell variable reference are not keys
		"web/vault.tsx": strings.Join([]string{
			`<input id="current-password" type="password" autoComplete="current-password" />`,
			`<input name="new-password" autoComplete="new-password" placeholder="New password" />`,
			`const real = { api_key: "Zq8vR2mX9kLp4TnY7wBc" }`, // 3 real
		}, "\n"),
		"scripts/backup.sh": strings.Join([]string{
			`export AWS_ACCESS_KEY_ID="$SPACES_KEY"`,
			`export AWS_SECRET_ACCESS_KEY="${SPACES_SECRET}"`,
			`export DB_PASSWORD="$(vault read -field=pw db)"`,
		}, "\n"),
		// JWT options in a typed variable
		"api/auth.service.ts": strings.Join([]string{
			`import jwt, { SignOptions } from "jsonwebtoken"`,
			`export function issue(payload: object) {`,
			`  const options: SignOptions = {`,
			`    expiresIn: env.JWT_EXPIRES_IN as SignOptions["expiresIn"],`,
			`  }`,
			`  return jwt.sign(payload, env.JWT_SECRET, options);`,
			`}`,
			`export const forever = (p: object) => jwt.sign(p, env.JWT_SECRET)`, // 8 real
		}, "\n"),
		// weak randomness: UI seeds and bundles are not tokens
		"web/settings.tsx": strings.Join([]string{
			`const randomToken = Math.random().toString(36).slice(2, 10);`,
			"setAvatarUrl(`https://api.dicebear.com/7.x/shapes/svg?seed=${randomToken}`)",
			`setPreviewModeRequest({ mode, nonce: Date.now() + Math.random() });`,
			`const resetToken = Math.random().toString(36)`, // 4 real
			`await prisma.user.update({ where: { id }, data: { resetToken } })`,
			`const inviteToken = Math.random().toString(36)`, // 6 unknown use: review
			`queue.push(inviteToken)`,
			`const sessionId = Math.random().toString(36)`, // 8 real: a cookie
			`setCookie("sid", sessionId)`,
		}, "\n"),
		"web/public/widget.js": `function Ca(o){const token=Math.random();return token}`,
		// JSON-LD is structured data, not user HTML
		"web/app/about/page.tsx": strings.Join([]string{
			`<script type="application/ld+json"`,
			`  dangerouslySetInnerHTML={{ __html: JSON.stringify(JSON_LD) }} />`,
			`<div dangerouslySetInnerHTML={{ __html: post.body }} />`, // 3 real
		}, "\n"),
		// stack traces only in development
		"api/error-handler.ts": strings.Join([]string{
			`export const errorHandler = (err: Error, req: Request, res: Response, _next: NextFunction) => {`,
			`  res.status(500).json({`,
			`    error: "internal",`,
			`    ...(process.env.NODE_ENV === "development" && { stack: err.stack }),`,
			`  })`,
			`}`,
			`export const leak = (err, req, res, next) => res.status(500).json({ stack: err.stack })`, // 7 real
		}, "\n"),
	})
	got := byRule(runCode(t, dir, Secrets(), Sessions(), XSS(), Errors()))
	where := func(rule string) string {
		var out []string
		for _, f := range got[rule] {
			loc := f.Location()
			if f.NeedsReview() {
				loc += "(review)"
			}
			if f.Severity == scanner.SeverityInfo {
				loc += "(info)"
			}
			out = append(out, loc)
		}
		return strings.Join(out, " ")
	}
	for rule, want := range map[string]string{
		"secrets.generic-credential": "web/vault.tsx:3",
		"sessions.jwt-no-expiry":     "api/auth.service.ts:8",
		"sessions.weak-random":       "web/settings.tsx:4 web/settings.tsx:6(review) web/settings.tsx:8",
		"errors.stack-exposed":       "api/error-handler.ts:7",
	} {
		if s := where(rule); s != want {
			t.Errorf("%s: got %q, want %q", rule, s, want)
		}
	}
	raw := where("xss.raw-html")
	if !strings.Contains(raw, "web/app/about/page.tsx:2(info)") || !strings.Contains(raw, "web/app/about/page.tsx:3") || strings.Contains(raw, "page.tsx:3(info)") {
		t.Errorf("xss.raw-html: got %q; JSON-LD is info, post.body is not", raw)
	}
}
