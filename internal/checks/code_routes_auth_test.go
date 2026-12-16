package checks

import (
	"slices"
	"strings"
	"testing"

	"github.com/Aycan214/vulngo/internal/scanner"
)

// The shapes from field feedback on a Turborepo/pnpm monorepo (Next.js App
// Router + Express): every one of these was a false HIGH.
func TestRoutesFollowAuthChain(t *testing.T) {
	dir := writeRepo(t, map[string]string{
		"pnpm-workspace.yaml":   "packages:\n  - apps/*\n",
		"package.json":          `{"private":true}`,
		"apps/api/package.json": `{"dependencies":{"express":"^4","jsonwebtoken":"^9"}}`,
		// the project's own middleware, under names vulngo can't guess
		"apps/api/src/middleware/platform.ts": `export const requirePlatformRole = (...roles: string[]) => (req, res, next) => {
  if (!req.user || !roles.includes(req.user.role)) return res.status(403).json({ error: "forbidden" })
  next()
}
export function tenantIsolationMiddleware(req, res, next) {
  const token = req.headers.authorization?.split(" ")[1]
  req.tenant = jwt.verify(token, process.env.JWT_SECRET)
  next()
}
`,
		// middleware on the lines below the path
		"apps/api/src/routes/admin.ts": `app.get(
  "/api/v1/admin/system/backups",
  tenantIsolationMiddleware,
  requirePlatformRole("platform_admin"),
  async (req, res) => res.json(await listBackups()),
)
app.get("/api/v1/admin/open", async (req, res) => res.json(await listAll()))
app.get("/api/v1/admin/mystery", tenantScope, async (req, res) => res.json(await listAll()))
`,
		// a router-wide guard
		"apps/api/src/routes/internal.ts": "router.use(tenantIsolationMiddleware)\nrouter.get('/internal/stats', async (req, res) => res.json(await stats()))\n",
		// Next.js in a workspace package: the layout wraps pages in a guard
		"apps/web/package.json":                         `{"dependencies":{"next":"15"}}`,
		"apps/web/src/app/dashboard/layout.tsx":         "import { DashboardShell } from '@/components/dashboard-shell'\nexport default function L({ children }) { return <DashboardShell>{children}</DashboardShell> }\n",
		"apps/web/src/components/dashboard-shell.tsx":   "'use client'\nexport function DashboardShell({ children }) {\n  const { user } = useAuth()\n  if (!user) router.replace('/login')\n  return children\n}\n",
		"apps/web/src/app/dashboard/billing/page.tsx":   "import type { Metadata } from 'next'\nexport default async function P() { const b = await prisma.invoice.findMany(); return <B b={b} /> }\n",
		"apps/web/src/app/dashboard/analytics/page.tsx": "\"use client\";\nexport default function P() { useEffect(() => { (async () => { await fetch('/api/x') })() }, []) }\n",
		// a second app whose middleware.ts checks the session
		"apps/admin/src/middleware.ts":            "export function middleware(req) { if (!req.cookies.get('session')) return NextResponse.redirect(new URL('/login', req.url)) }\n",
		"apps/admin/src/app/admin/users/page.tsx": "export default async function P() { return <U u={await db.user.findMany()} /> }\n",
		// built output is not source
		"apps/web/public/widget.js": "app.get('/admin/x', h)\n",
		// an unguarded server page with data: maybe guarded somewhere vulngo can't see
		"apps/shop/src/app/admin/orders/page.tsx": "export default async function P() { return <O o={await prisma.order.findMany()} /> }\n",
	})
	got := byRule(runCode(t, dir, Routes()))["routes.unauthenticated"]
	var sure, review []string
	for _, f := range got {
		if f.NeedsReview() {
			review = append(review, f.Location())
		} else {
			sure = append(sure, f.Location())
		}
	}
	slices.Sort(review)
	if s := strings.Join(sure, " "); s != "apps/api/src/routes/admin.ts:7" {
		t.Errorf("certain findings: got %q, want only the route with no middleware at all", s)
	}
	if s := strings.Join(review, " "); s != "apps/api/src/routes/admin.ts:8 apps/shop/src/app/admin/orders/page.tsx:1" {
		t.Errorf("findings to verify: got %q (unknown middleware, server page without a visible guard)", s)
	}
}

func TestReviewFindingsDontFailTheGate(t *testing.T) {
	rule := scanner.Rule{ID: "x.y", Severity: scanner.SeverityHigh}
	rep := &scanner.Report{Findings: []scanner.Finding{scanner.NewCodeFinding(rule, "a.ts", 1, "", "").Review()}}
	g := scanner.EvaluateGate(rep, true, scanner.SeverityHigh)
	if !g.Passed || g.Blocking != 0 || g.Review != 1 {
		t.Errorf("gate = %+v; a finding to verify must not fail it", g)
	}
	if s := scanner.ComputeReadiness(rep).Score; s <= 69 {
		t.Errorf("score %d: an unverified high must not cap the score", s)
	}
}

// Each app of a pnpm/Turborepo workspace is its own root: the error pages and
// handlers vulngo looks for live inside apps/web and apps/api.
func TestErrorHandlersPerWorkspaceApp(t *testing.T) {
	dir := writeRepo(t, map[string]string{
		"pnpm-workspace.yaml":                       "packages:\n  - apps/*\n  - packages/*\n",
		"package.json":                              `{"private":true,"devDependencies":{"turbo":"^2"}}`,
		"apps/api/package.json":                     `{"dependencies":{"express":"^4"}}`,
		"apps/api/src/app.ts":                       "const app = express()\napp.use(errorHandler)\n",
		"apps/api/src/middlewares/error-handler.ts": "export const errorHandler = (err: AppError | Error, req: Request, res: Response, _next: NextFunction) => {\n  res.status(500).json({ error: 'internal' })\n}\n",
		"apps/web/package.json":                     `{"dependencies":{"next":"15"}}`,
		"apps/web/src/app/[locale]/error.tsx":       "'use client'\nexport default function E() { return null }\n",
		"apps/web/src/app/[locale]/page.tsx":        "export default function P() { return null }\n",
		// a shared UI package with next as a dependency is not an app
		"packages/ui/package.json":   `{"dependencies":{"next":"15"}}`,
		"packages/ui/src/button.tsx": "export const B = () => null\n",
		// a second Next app without any error page
		"apps/docs/package.json":            `{"dependencies":{"next":"15"}}`,
		"apps/docs/app/page.tsx":            "export default function P() { return null }\n",
		"apps/admin/package.json":           `{"dependencies":{"next":"15"}}`,
		"apps/admin/app/settings/error.tsx": "'use client'\nexport default function E() { return null }\n",
		"apps/admin/app/page.tsx":           "export default function P() { return null }\n",
	})
	var got []string
	for _, f := range byRule(runCode(t, dir, Errors()))["errors.no-handler"] {
		loc := f.URL
		if f.NeedsReview() {
			loc += " (review)"
		}
		got = append(got, loc)
	}
	slices.Sort(got)
	if s := strings.Join(got, ", "); s != "apps/admin/package.json (review), apps/docs/package.json" {
		t.Errorf("missing error handlers: got %q", s)
	}
}
