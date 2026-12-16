package reporter

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/Aycan214/vulngo/internal/scanner"
	"github.com/Aycan214/vulngo/internal/version"
)

// SchemaVersion versions the JSON report format.
const SchemaVersion = "1.2.0"

type jsonTool struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type jsonSummary struct {
	Total      int            `json:"total"`
	New        int            `json:"new"`
	Pages      int            `json:"pages"`
	Files      int            `json:"files,omitempty"`
	Suppressed int            `json:"suppressed"`
	BySeverity map[string]int `json:"by_severity"`
	// ToVerify counts findings a person should check before changing code.
	ToVerify int `json:"to_verify"`
}

type jsonReport struct {
	SchemaVersion string                `json:"schema_version"`
	Tool          jsonTool              `json:"tool"`
	Target        string                `json:"target"`
	Repo          string                `json:"repo,omitempty"`
	Stack         []string              `json:"stack,omitempty"`
	StartedAt     string                `json:"started_at"`
	FinishedAt    string                `json:"finished_at"`
	DurationMs    int64                 `json:"duration_ms"`
	Interrupted   bool                  `json:"interrupted"`
	Authenticated bool                  `json:"authenticated"`
	Baseline      bool                  `json:"baseline_applied"`
	Summary       jsonSummary           `json:"summary"`
	Readiness     scanner.Readiness     `json:"readiness"`
	Gate          scanner.GateResult    `json:"gate"`
	Checks        []scanner.CheckResult `json:"checks"`
	Pages         []string              `json:"pages"`
	Findings      []scanner.Finding     `json:"findings"`
}

// RenderJSON serializes the report as indented JSON.
func RenderJSON(rep *scanner.Report, gate scanner.GateResult) ([]byte, error) {
	counts := rep.Counts()
	bySev := make(map[string]int, len(scanner.AllSeverities))
	for _, s := range scanner.AllSeverities {
		bySev[s.String()] = counts[s]
	}
	pages := rep.Pages
	if pages == nil {
		pages = []string{}
	}
	findings := rep.Findings
	if findings == nil {
		findings = []scanner.Finding{}
	}
	doc := jsonReport{
		SchemaVersion: SchemaVersion,
		Tool:          jsonTool{Name: "vulngo", Version: version.String()},
		Target:        rep.Target,
		Repo:          rep.Repo,
		Stack:         rep.Stack,
		StartedAt:     rep.StartedAt.UTC().Format(time.RFC3339),
		FinishedAt:    rep.FinishedAt.UTC().Format(time.RFC3339),
		DurationMs:    rep.Duration().Milliseconds(),
		Interrupted:   rep.Interrupted,
		Authenticated: rep.Authenticated,
		Baseline:      rep.BaselineApplied,
		Summary:       jsonSummary{Total: counts.Total(), New: rep.NewCount(), Pages: len(rep.Pages), Files: rep.Files, Suppressed: rep.Suppressed, BySeverity: bySev, ToVerify: toVerify(rep)},
		Pages:         pages,
		Readiness:     scanner.ComputeReadiness(rep),
		Gate:          gate,
		Checks:        rep.Checks,
		Findings:      findings,
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(doc); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// LoadBaseline reads the finding fingerprints of a previous JSON report.
func LoadBaseline(path string) (map[string]bool, error) {
	path = strings.TrimSpace(path)
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read baseline %q: %w", path, err)
	}
	var doc struct {
		SchemaVersion string `json:"schema_version"`
		Tool          struct {
			Name string `json:"name"`
		} `json:"tool"`
		Findings []struct {
			Fingerprint string `json:"fingerprint"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse baseline %q: %w", path, err)
	}
	if doc.Tool.Name != "vulngo" || doc.SchemaVersion == "" {
		return nil, fmt.Errorf("baseline %q is not a vulngo JSON report (generate one with --output-format json)", path)
	}
	known := make(map[string]bool, len(doc.Findings))
	for _, f := range doc.Findings {
		if f.Fingerprint != "" {
			known[f.Fingerprint] = true
		}
	}
	return known, nil
}

func toVerify(rep *scanner.Report) int {
	n := 0
	for _, f := range rep.Findings {
		if f.NeedsReview() {
			n++
		}
	}
	return n
}
