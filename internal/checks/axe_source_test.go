package checks

import (
	"testing"

	"github.com/Aycan214/vulngo/internal/browser"
)

// Where axe-core ran, it decides the name and alt rules: the HTML-only audit
// can't see CSS, so it counted a field hidden by a stylesheet (YouTube's file
// upload input) and buttons named on their custom-element host.
func TestAuditPagePrefersAxeWhereItRan(t *testing.T) {
	p := parsePage("https://example.com/", []byte(`<html><body>
<input type="file" class="visually-hidden-by-css">
<button id="button"><svg></svg></button>
<img src="/no-alt.jpg">
<a href="/icon"><i class="icon"></i></a>
<iframe src="/v"></iframe>
<meta name="viewport" content="width=device-width, user-scalable=no">
</body></html>`))

	// Without a browser the HTML audit reports all of them.
	var img, label, button, link, zoom, iframe, tabindex a11yIssue
	auditPage(p, "https://example.com/", nil, &img, &label, &button, &link, &zoom, &iframe, &tabindex)
	if img.count != 1 || label.count != 1 || button.count != 1 || link.count != 1 || iframe.count != 1 {
		t.Fatalf("HTML audit: img %d label %d button %d link %d iframe %d, want 1 each",
			img.count, label.count, button.count, link.count, iframe.count)
	}

	// axe-core found only the image (the field is hidden, the button is named
	// on its host): its verdict replaces the HTML audit's.
	ax := &browser.Page{AxeRan: true, Axe: []browser.AxeViolation{
		{ID: "image-alt", Count: 2, Targets: []string{"img.thumb"}},
	}}
	img, label, button, link, zoom, iframe, tabindex = a11yIssue{}, a11yIssue{}, a11yIssue{}, a11yIssue{}, a11yIssue{}, a11yIssue{}, a11yIssue{}
	auditPage(p, "https://example.com/", ax, &img, &label, &button, &link, &zoom, &iframe, &tabindex)
	if img.count != 2 || len(img.examples) != 1 || img.examples[0] != "img.thumb" {
		t.Errorf("image-alt from axe: count %d examples %v, want 2 and [img.thumb]", img.count, img.examples)
	}
	if label.count+button.count+link.count+iframe.count != 0 {
		t.Errorf("rules axe passed must not be reported from the HTML: label %d button %d link %d iframe %d",
			label.count, button.count, link.count, iframe.count)
	}
	// The zoom rule is an exact attribute check and stays.
	if zoom.count != 1 {
		t.Errorf("zoom: %d, want 1 (still checked from the HTML)", zoom.count)
	}
}

func TestAxeResultSumsRulesAndSamples(t *testing.T) {
	p := &browser.Page{AxeRan: true, Axe: []browser.AxeViolation{
		{ID: "button-name", Count: 3, Targets: []string{"#a"}},
		{ID: "input-button-name", Count: 1, Targets: []string{"#b"}},
		{ID: "color-contrast", Count: 2, Samples: []browser.ContrastIssue{{Text: "Faint", Ratio: 2.1, FG: "#999999", BG: "#ffffff", Need: 4.5}}},
		{ID: "link-name", Count: 5},
	}}
	if n, targets, _ := axeResult(p, "button-name", "input-button-name"); n != 4 || len(targets) != 2 {
		t.Errorf("button rules: %d %v, want 4 and two targets", n, targets)
	}
	if n, _, samples := axeResult(p, "color-contrast"); n != 2 || len(samples) != 1 || samples[0].Text != "Faint" {
		t.Errorf("color-contrast: %d %+v", n, samples)
	}
	if n, _, _ := axeResult(p, "frame-title"); n != 0 {
		t.Errorf("a rule axe did not report: %d, want 0", n)
	}
}
