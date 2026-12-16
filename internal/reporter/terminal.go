package reporter

import (
	"fmt"
	"github.com/Aycan214/vulngo/internal/i18n"
	"io"
	"strings"

	"github.com/charmbracelet/lipgloss"

	"github.com/Aycan214/vulngo/internal/scanner"
	"github.com/Aycan214/vulngo/internal/theme"
)

// TerminalOptions controls the human-readable report.
type TerminalOptions struct {
	Width int
	// MinSeverity hides less severe findings from the terminal (reports keep all).
	MinSeverity scanner.Severity
}

// Disclaimer is printed under every report.
const Disclaimer = "vulngo runs safe, non-destructive checks; a clean result is not a full penetration test. Only scan systems you own or are authorized to test."

// RenderTerminal writes the styled report to w.
func RenderTerminal(w io.Writer, st theme.Styles, rep *scanner.Report, gate scanner.GateResult, opts TerminalOptions) {
	width := opts.Width
	if width <= 0 {
		width = defaultTermWidth
	}
	boxW := ClampWidth(width, 96, 40)

	// Header
	counts := rep.Counts()
	findingsText := i18n.Tf("%d findings", counts.Total())
	if rep.Suppressed > 0 {
		findingsText += i18n.Tf(" (+%d ignored)", rep.Suppressed)
	}
	meta := []string{i18n.Tf("%d checks", len(rep.Checks)), ScopeText(rep), findingsText,
		FormatDuration(rep.Duration()), rep.StartedAt.UTC().Format("2006-01-02 15:04 UTC")}
	// Keep the line inside the box (border and padding take 8 columns).
	metaLine := strings.Join(meta, "  •  ")
	if len([]rune(metaLine)) > boxW-8 {
		metaLine = strings.Join(meta, " • ")
	}
	if len([]rune(metaLine)) > boxW-8 {
		meta[len(meta)-1] = rep.StartedAt.UTC().Format("2006-01-02")
		metaLine = strings.Join(meta, " • ")
	}
	header := fmt.Sprintf("%s  %s\n%s",
		st.Brand.Render("VULNGO"),
		st.Title.Render(Truncate(rep.Target, boxW-16)),
		st.Muted.Render(metaLine),
	)
	fmt.Fprintln(w)
	fmt.Fprintln(w, st.Box.Width(boxW).Render(header))
	if len(rep.Stack) > 0 {
		fmt.Fprintln(w, " "+st.Muted.Render(i18n.Tf("Detected stack: %s (fixes are tailored to it)", strings.Join(rep.Stack, ", "))))
	}
	if rep.Authenticated {
		fmt.Fprintln(w, " "+st.Muted.Render(i18n.T("Logged-in scan: exported reports are marked confidential and leave out page screenshots (--auth-screenshots keeps them).")))
	}

	// Severity summary
	var parts []string
	for _, sev := range scanner.AllSeverities {
		label := fmt.Sprintf("%s %d", sev.Label(), counts[sev])
		if counts[sev] == 0 {
			parts = append(parts, st.Muted.Render(label))
		} else {
			parts = append(parts, st.SeverityText(sev, label))
		}
	}
	fmt.Fprintln(w, " "+strings.Join(parts, st.Muted.Render("  •  ")))
	fmt.Fprintln(w)
	renderReadiness(w, st, scanner.ComputeReadiness(rep), boxW)
	fmt.Fprintln(w)

	// Findings
	shown, hidden := 0, 0
	indent := 4
	bodyStyle := st.NewStyle().PaddingLeft(indent).Width(boxW)
	for _, f := range rep.Findings {
		if f.Severity < opts.MinSeverity {
			hidden++
			continue
		}
		shown++
		title := st.Title.Render(f.Title)
		meta := st.Muted.Render(f.RuleID + " · " + f.Category.Label())
		if rep.BaselineApplied && f.New {
			meta += " " + st.Selected.Render(i18n.T("NEW"))
		}
		if f.NeedsReview() {
			meta += " " + st.Warning.Render(i18n.T("VERIFY"))
		}
		fmt.Fprintf(w, " %s %s  %s\n", st.SeverityBadge(f.Severity), title, meta)

		lines := []string{st.Muted.Render(f.Location())}
		if f.Evidence != "" {
			lines = append(lines, st.Text.Render(i18n.T("Evidence: "))+st.Muted.Render(f.Evidence))
		}
		if f.NeedsReview() {
			lines = append(lines, st.Warning.Render(i18n.T("Verify first: "))+st.Text.Render(i18n.T(reviewNote)))
		}
		lines = append(lines, st.Success.Render(i18n.T("Fix: "))+st.Text.Render(f.Remediation))
		fmt.Fprintln(w, bodyStyle.Render(strings.Join(lines, "\n")))
		fmt.Fprintln(w)
	}
	if shown == 0 {
		msg := i18n.T("No issues found.")
		if hidden > 0 {
			msg = i18n.T("No issues at or above the selected severity.")
		}
		fmt.Fprintln(w, " "+st.Success.Render("✓ "+msg))
		fmt.Fprintln(w)
	}
	if hidden > 0 {
		fmt.Fprintln(w, " "+st.Muted.Render(i18n.Tf("%d lower-severity finding(s) hidden (--min-severity %s); they are still in exported reports.", hidden, opts.MinSeverity)))
		fmt.Fprintln(w)
	}

	// Checks
	var checkParts []string
	for _, c := range rep.Checks {
		switch c.Status {
		case scanner.StatusOK:
			checkParts = append(checkParts, st.Success.Render("✓")+" "+st.Text.Render(c.ID))
		case scanner.StatusError:
			checkParts = append(checkParts, st.Error.Render("✗")+" "+st.Text.Render(c.ID))
		case scanner.StatusNotApplicable:
			// It ran and found nothing to check here: complete, not missing.
			checkParts = append(checkParts, st.Success.Render("✓")+" "+st.Text.Render(c.ID)+st.Muted.Render(i18n.T(" (not applicable)")))
		case scanner.StatusSkipped:
			checkParts = append(checkParts, st.Warning.Render("–")+" "+st.Text.Render(c.ID)+st.Warning.Render(i18n.T(" (could not run)")))
		default:
			checkParts = append(checkParts, st.Muted.Render("○ "+c.ID))
		}
	}
	fmt.Fprintln(w, st.NewStyle().PaddingLeft(1).Width(boxW).Render(st.Muted.Render(i18n.T("Checks: "))+strings.Join(checkParts, "  ")))
	for _, c := range rep.FailedChecks() {
		fmt.Fprintln(w, st.NewStyle().PaddingLeft(3).Width(boxW).Render(st.Error.Render(c.ID+": ")+st.Muted.Render(scanner.SanitizeEvidence(c.Error))))
	}
	for _, g := range UnavailableGroups(rep) {
		fmt.Fprintln(w, st.NewStyle().PaddingLeft(3).Width(boxW).Render(st.Warning.Render(strings.Join(g.IDs, ", ")+i18n.T(" could not run: "))+st.Text.Render(i18n.T(g.Reason))))
	}

	// Gate
	if gate.Enabled || rep.Interrupted {
		badge := st.NewStyle().Bold(true).Foreground(theme.ColorBg).Background(theme.ColorSuccess).Padding(0, 1).Render("PASS")
		border := theme.ColorSuccess
		if !gate.Passed {
			badge = st.NewStyle().Bold(true).Foreground(theme.ColorWhite).Background(theme.ColorDanger).Padding(0, 1).Render("FAIL")
			border = theme.ColorDanger
		}
		label := i18n.T("Quality gate")
		if gate.Enabled {
			label = i18n.Tf("Quality gate (--fail-on %s)", gate.Threshold)
		}
		box := st.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(border).Padding(0, 2).Width(boxW).
			Render(fmt.Sprintf("%s  %s: %s", badge, st.Title.Render(label), st.Text.Render(gate.Reason)))
		fmt.Fprintln(w)
		fmt.Fprintln(w, box)
	}

	fmt.Fprintln(w, st.NewStyle().PaddingLeft(1).Width(boxW).Render(st.Hint.Render(i18n.T(Disclaimer))))
	fmt.Fprintln(w)
}

// ProgressLine formats a check-finished event for plain (non-TUI) output.
func ProgressLine(st theme.Styles, e scanner.Event) string {
	dur := FormatDuration(e.Duration)
	switch e.Status {
	case scanner.StatusError:
		return fmt.Sprintf("  %s %-13s %s", st.Error.Render("✗"), e.CheckID, st.Muted.Render(i18n.Tf("error after %s: %s", dur, scanner.SanitizeEvidence(errString(e.Err)))))
	case scanner.StatusCancelled:
		return fmt.Sprintf("  %s %-13s %s", st.Muted.Render("○"), e.CheckID, st.Muted.Render(i18n.T("cancelled")))
	case scanner.StatusNotApplicable:
		return fmt.Sprintf("  %s %-13s %s", st.Success.Render("✓"), e.CheckID, st.Muted.Render(i18n.T("not applicable: ")+i18n.T(e.Note)))
	case scanner.StatusSkipped:
		return fmt.Sprintf("  %s %-13s %s", st.Warning.Render("–"), e.CheckID, st.Warning.Render(i18n.T("could not run: ")+i18n.T(e.Note)))
	}
	summary := st.Muted.Render(i18n.Tf("%s, no findings", dur))
	if e.Findings > 0 {
		summary = st.SeverityText(e.Worst, i18n.Tf("%d finding(s)", e.Findings)) + st.Muted.Render(i18n.Tf(" (worst: %s, %s)", i18n.T(e.Worst.String()), dur))
	}
	return fmt.Sprintf("  %s %-13s %s", st.Success.Render("✓"), e.CheckID, summary)
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
