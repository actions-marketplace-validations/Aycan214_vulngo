package checks

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Aycan214/vulngo/internal/scanner"
)

// A site behind a bot-protection wall: vulngo sees the challenge page, not
// the site. v0.3.1 skipped the page checks and still said "ready". The checks
// must say the site blocked them, and the verdict must be "incomplete".
func TestBotWallMakesTheVerdictIncomplete(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Cf-Mitigated", "challenge")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`<html><head><title>Just a moment...</title><meta name="robots" content="noindex,nofollow"></head><body></body></html>`))
	}))
	defer srv.Close()

	target, err := scanner.NewTarget(srv.URL, scanner.Options{Timeout: 10 * time.Second, MaxPages: 1, Browser: "off"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	rep := scanner.Run(ctx, target, []scanner.Check{SEO(), Headers(), Accessibility()}, scanner.RunOptions{})

	for _, c := range rep.Checks {
		if c.ID == "headers" {
			continue // headers are read from the response, wall or not
		}
		if c.Status != scanner.StatusError || !strings.Contains(c.Error, "Cloudflare") {
			t.Errorf("%s: status %s (%q), want an error naming the Cloudflare wall", c.ID, c.Status, c.Error+c.Note)
		}
	}
	for _, f := range rep.Findings {
		if f.RuleID == "seo.noindex" {
			t.Errorf("the challenge page's noindex was reported as the site's: %s", f.Evidence)
		}
	}
	r := scanner.ComputeReadiness(rep)
	if r.Verdict != scanner.VerdictIncomplete || !strings.Contains(r.Reason, "blocked") || !strings.Contains(r.Reason, "Cloudflare") {
		t.Errorf("verdict %s %q, want incomplete with the wall as the reason", r.Verdict, r.Reason)
	}
}
