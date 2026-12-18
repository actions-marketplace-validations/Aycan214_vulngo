package checks

import (
	"net/http"
	"testing"

	"github.com/Aycan214/vulngo/internal/browser"
	"github.com/Aycan214/vulngo/internal/scanner"
)

// Google's front ends answer "Server: ESF" or "gws": that is a global edge
// network, not a bare origin (YouTube was reported as having no CDN).
func TestGoogleEdgeServerIsACDN(t *testing.T) {
	for _, server := range []string{"ESF", "gws", "GSE", "sffe", "GFE/2.0", "ECAcc (frc/4CB4)", "ECS (dab/4B85)"} {
		if !edgeServer.MatchString(server) {
			t.Errorf("Server: %s should be recognised as an edge network", server)
		}
	}
	for _, server := range []string{"nginx", "Apache/2.4.58", "gunicorn", "esf-backend", "Microsoft-IIS/10.0"} {
		if edgeServer.MatchString(server) {
			t.Errorf("Server: %s is an origin server, not an edge network", server)
		}
	}
	target, _ := scanner.NewTarget("https://www.youtube.com/", scanner.Options{})
	resp := &scanner.Response{Header: http.Header{"Server": {"ESF"}}}
	for _, f := range deliveryHints(t.Context(), target, resp) {
		if f.RuleID == ruleNoCDN.ID {
			t.Errorf("Server: ESF was reported as no CDN: %s", f.Evidence)
		}
	}
}

func TestFirstPartyTelemetryCountsAsAnalytics(t *testing.T) {
	target, _ := scanner.NewTarget("https://www.youtube.com/live/x", scanner.Options{})
	page := func(reqs ...browser.Request) *site {
		return &site{pages: []sitePage{{rendered: &browser.Page{Requests: reqs}}}}
	}
	if !firstPartyTelemetry(target, page(browser.Request{URL: "https://www.youtube.com/youtubei/v1/log_event?alt=json", Type: "Fetch"})) {
		t.Error("YouTube's log_event beacon is the site's own analytics")
	}
	if !firstPartyTelemetry(target, page(browser.Request{URL: "https://www.youtube.com/api/stats/qoe?cpn=x", Type: "XHR"})) {
		t.Error("/api/stats/ is the site's own analytics")
	}
	for _, r := range []browser.Request{
		{URL: "https://www.youtube.com/track/12345", Type: "Document"},   // a page, not a beacon
		{URL: "https://www.youtube.com/api/events", Type: "Fetch"},       // a generic API name
		{URL: "https://tracker.example.net/log_event", Type: "Fetch"},    // another site
		{URL: "https://www.youtube.com/youtubei/v1/next", Type: "Fetch"}, // an ordinary API call
	} {
		if firstPartyTelemetry(target, page(r)) {
			t.Errorf("%s (%s) must not count as first-party analytics", r.URL, r.Type)
		}
	}
}
