package reporter

import (
	"fmt"
	"github.com/Aycan214/vulngo/internal/i18n"
	"strings"

	"github.com/Aycan214/vulngo/internal/scanner"
)

var severityEmoji = map[scanner.Severity]string{
	scanner.SeverityCritical: "🟥",
	scanner.SeverityHigh:     "🟧",
	scanner.SeverityMedium:   "🟨",
	scanner.SeverityLow:      "🟦",
	scanner.SeverityInfo:     "⬜",
}

var verdictEmoji = map[scanner.Verdict]string{
	scanner.VerdictReady:      "🟢",
	scanner.VerdictNeedsWork:  "🟠",
	scanner.VerdictNotReady:   "🔴",
	scanner.VerdictIncomplete: "⚪",
}

// RenderMarkdown produces a summary suited to PR comments and GitHub step summaries.
func RenderMarkdown(rep *scanner.Report, gate scanner.GateResult) string {
	var b strings.Builder

	status := "✅ " + i18n.T("PASS")
	switch {
	case !gate.Passed:
		status = "❌ " + i18n.T("FAIL")
	case !gate.Enabled:
		status = "ℹ️ " + i18n.T("REPORT")
	}
	fmt.Fprintf(&b, "## %s — %s\n\n", status, i18n.T("vulngo Launch Preflight"))
	if rep.Authenticated {
		b.WriteString(i18n.T("> 🔒 **Confidential:** this scan ran logged in, so findings and evidence can contain data from logged-in pages. Share it only with people allowed to see that data.") + "\n\n")
	}
	fmt.Fprintf(&b, i18n.T("**Target:** `%s` | **Duration:** `%s` | **Checks:** `%d`"), mdCode(rep.Target), FormatDuration(rep.Duration()), len(rep.Checks))
	if len(rep.Pages) > 0 || rep.Files == 0 {
		fmt.Fprintf(&b, i18n.T(" | **Pages:** `%d`"), len(rep.Pages))
	}
	if rep.Files > 0 {
		fmt.Fprintf(&b, i18n.T(" | **Files:** `%d`"), rep.Files)
	}
	if gate.Enabled {
		fmt.Fprintf(&b, i18n.T(" | **Gate:** `--fail-on %s`"), gate.Threshold)
	}
	b.WriteString("\n\n")
	if gate.Reason != "" {
		fmt.Fprintf(&b, "> %s\n\n", mdText(gate.Reason))
	}

	rd := scanner.ComputeReadiness(rep)
	fmt.Fprintf(&b, i18n.T("### Launch readiness: **%d/100** · %s %s")+"\n\n> %s\n\n", rd.Score, verdictEmoji[rd.Verdict], rd.Verdict.Label(), mdText(rd.Reason))
	b.WriteString(i18n.T("| Category | Score | Findings |") + "\n| :--- | ---: | ---: |\n")
	for _, c := range rd.Categories {
		fmt.Fprintf(&b, "| %s | %d | %d |\n", c.Label, c.Score, c.Findings)
	}
	b.WriteString("\n")

	counts := rep.Counts()
	b.WriteString(i18n.T("| Critical | High | Medium | Low | Info |") + "\n| ---: | ---: | ---: | ---: | ---: |\n")
	fmt.Fprintf(&b, "| %d | %d | %d | %d | %d |\n\n",
		counts[scanner.SeverityCritical], counts[scanner.SeverityHigh], counts[scanner.SeverityMedium],
		counts[scanner.SeverityLow], counts[scanner.SeverityInfo])

	if len(rep.Findings) == 0 {
		b.WriteString(i18n.T("No issues found by the selected checks.") + "\n\n")
	} else {
		b.WriteString(i18n.T("### Findings") + "\n\n" + i18n.T("| Severity | Finding | Category | Location | Rule |") + "\n| :--- | :--- | :--- | :--- | :--- |\n")
		reviews := 0
		for _, f := range rep.Findings {
			title := mdText(f.Title)
			if rep.BaselineApplied && f.New {
				title += i18n.T(" **(new)**")
			}
			if f.NeedsReview() {
				title += i18n.T(" ⚠️ *verify before changing code*")
				reviews++
			}
			fmt.Fprintf(&b, "| %s %s | %s | %s | `%s` | `%s` |\n", severityEmoji[f.Severity], f.Severity.Label(), title, f.Category.Label(), mdCode(f.Location()), f.RuleID)
		}
		if reviews > 0 {
			b.WriteString("\n> " + i18n.Tf("⚠️ %d finding(s) are marked *verify before changing code*: ", reviews) + i18n.T(reviewNote) + "\n")
		}
		b.WriteString("\n<details><summary>" + i18n.T("How to fix") + "</summary>\n\n")
		seen := make(map[string]bool)
		for _, f := range rep.Findings {
			if seen[f.RuleID] {
				continue
			}
			seen[f.RuleID] = true
			fmt.Fprintf(&b, "- **%s** (`%s`): %s\n", mdText(f.Title), f.RuleID, mdText(f.Remediation))
		}
		b.WriteString("\n</details>\n\n")
	}

	if groups := UnavailableGroups(rep); len(groups) > 0 {
		b.WriteString(i18n.T("### Checks that could not run") + "\n\n")
		for _, g := range groups {
			fmt.Fprintf(&b, "- `%s`: %s\n", strings.Join(g.IDs, "`, `"), mdText(i18n.T(g.Reason)))
		}
		b.WriteString("\n")
	}
	if failed := rep.FailedChecks(); len(failed) > 0 {
		b.WriteString(i18n.T("### Checks that failed to run") + "\n\n")
		for _, c := range failed {
			fmt.Fprintf(&b, "- `%s`: %s\n", c.ID, mdText(scanner.SanitizeEvidence(c.Error)))
		}
		b.WriteString("\n")
	}
	if steps := LaunchChecklist(rep); len(steps) > 0 {
		b.WriteString("<details><summary>" + i18n.T("Launch day checklist") + "</summary>\n\n")
		for _, s := range steps {
			b.WriteString("- [ ] " + mdText(s) + "\n")
		}
		b.WriteString("\n</details>\n\n")
	}
	b.WriteString("<sub>" + i18n.T(Disclaimer) + "</sub>\n")
	return b.String()
}

// mdText escapes characters that would break a Markdown table or inject HTML.
func mdText(s string) string {
	r := strings.NewReplacer("|", `\|`, "<", "&lt;", ">", "&gt;", "\n", " ")
	return r.Replace(s)
}

// mdCode makes s safe inside a single-backtick code span within a table.
func mdCode(s string) string {
	return strings.NewReplacer("`", "'", "|", `\|`, "\n", " ").Replace(s)
}
