package checks

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Aycan214/vulngo/internal/browser"
	"github.com/Aycan214/vulngo/internal/scanner"
)

// YouTube serves phones its mobile site by user agent. vulngo's phone
// profile used a desktop user agent on a 412 px screen and measured the
// desktop site squeezed small: "scrolls sideways", "no viewport". The site
// here does the same as YouTube.
func TestPhoneProfileGetsTheMobileSite(t *testing.T) {
	if testing.Short() {
		t.Skip("browser tests are skipped with -short")
	}
	if _, err := browser.Find(""); err != nil {
		t.Skipf("no browser installed: %v", err)
	}
	var sawAndroid atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if strings.Contains(r.UserAgent(), "Android") {
			sawAndroid.Store(true)
			fmt.Fprint(w, `<!doctype html><html lang="en"><head><title>Videos for everyone</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="description" content="Watch videos from creators around the world, on any device you have."></head>
<body><h1>Videos</h1><p>Mobile site.</p></body></html>`)
			return
		}
		fmt.Fprint(w, `<!doctype html><html lang="en"><head><title>Videos for everyone</title>
<meta name="description" content="Watch videos from creators around the world, on any device you have."></head>
<body><h1>Videos</h1><div style="width:1400px">Desktop site, fixed width.</div></body></html>`)
	}))
	defer srv.Close()

	target, _ := scanner.NewTarget(srv.URL, scanner.Options{Timeout: 15 * time.Second, MaxPages: 1, Browser: "on"})
	got := ruleIDs(runChecks(t, target, SEO(), Mobile()))
	if !sawAndroid.Load() {
		t.Fatal("the phone profile never sent an Android user agent")
	}
	for _, id := range []string{"seo.viewport-missing", "mobile.horizontal-scroll"} {
		if f, ok := got[id]; ok {
			t.Errorf("%s reported for the desktop version a phone never gets: %s", id, f.Evidence)
		}
	}
}
