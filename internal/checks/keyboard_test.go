package checks

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Aycan214/vulngo/internal/browser"
	"github.com/Aycan214/vulngo/internal/scanner"
)

func TestKeyboardAccess(t *testing.T) {
	if testing.Short() {
		t.Skip("browser tests are skipped with -short")
	}
	if _, err := browser.Find(""); err != nil {
		t.Skipf("no browser installed: %v", err)
	}
	var nav strings.Builder
	for i := 1; i <= 10; i++ {
		fmt.Fprintf(&nav, `<a href="/p%d">Item %d</a> `, i, i)
	}
	pages := map[string]string{
		// No outlines anywhere, no skip link, and a widget that swallows Tab.
		"/": `<html><head><title>Bad</title><style>*:focus{outline:none} a{color:#00e;text-decoration:none}</style></head><body>
<header><nav>` + nav.String() + `</nav></header><main><h1>Shop</h1><button id="chat">Chat</button><a href="/good">Good page</a></main>
<script>document.getElementById('chat').addEventListener('keydown', e => { if (e.key === 'Tab') e.preventDefault(); });</script></body></html>`,
		// Visible focus styles and a skip link.
		"/good": `<html><head><title>Good</title><style>a:focus-visible,button:focus-visible{outline:3px solid #000}</style></head><body>
<a href="#main" class="skip">Skip to content</a><header><nav>` + nav.String() + `</nav></header><main id="main"><button>Buy</button></main></body></html>`,
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := pages[r.URL.Path]
		if !ok {
			body = `<html><head><title>P</title></head><body><a href="/">Home</a></body></html>`
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, body)
	}))
	defer srv.Close()

	target, err := scanner.NewTarget(srv.URL, scanner.Options{Timeout: 10 * time.Second, MaxPages: 3, Browser: "on"})
	if err != nil {
		t.Fatal(err)
	}
	got := ruleIDs(runChecks(t, target, Keyboard()))
	if f, ok := got["keyboard.focus-invisible"]; !ok || !strings.Contains(f.Evidence, `"Item 1"`) || strings.Contains(f.Evidence, `"Buy"`) {
		t.Errorf("focus indicator: %v %q", ok, f.Evidence)
	}
	if f, ok := got["keyboard.trap"]; !ok || !strings.Contains(f.Evidence, "Chat") {
		t.Errorf("keyboard trap: %v %q", ok, f.Evidence)
	}
	if f, ok := got["keyboard.skip-link"]; !ok || strings.Contains(f.Evidence, "/good") {
		t.Errorf("skip link (only the first page lacks it): %v %q", ok, f.Evidence)
	}
}

func TestTokenInLocalStorage(t *testing.T) {
	if testing.Short() {
		t.Skip("browser tests are skipped with -short")
	}
	if _, err := browser.Find(""); err != nil {
		t.Skipf("no browser installed: %v", err)
	}
	jwt := "eyJhbGciOiJIUzI1NiJ9" + "." + "eyJzdWIiOiIxMjM0NTY3ODkwIn0" + "." + "c2lnbmF0dXJlLXZhbHVlLXg"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<html><head><title>App</title></head><body><h1>App</h1><script>
localStorage.setItem('access_token', %q); localStorage.setItem('theme', 'dark'); sessionStorage.setItem('cart', '[]');
localStorage.setItem('session_id', 'k3J9xQ2mP7vR8wT1zY5bN4cL6');
localStorage.setItem('ai_chat_session_id', 'a9B8c7D6e5F4g3H2i1J0kLmN');
sessionStorage.setItem('yt-remote-session-name', JSON.stringify({data: 'Living Room TV', expiration: 1702845231000, creation: 1702845231000}));
localStorage.setItem('auth_redirect', '/account/settings/profile');
</script></body></html>`, jwt)
	}))
	defer srv.Close()
	target, _ := scanner.NewTarget(srv.URL, scanner.Options{Timeout: 10 * time.Second, MaxPages: 1, Browser: "on"})
	got := ruleIDs(runChecks(t, target, Cookies()))
	f, ok := got["cookies.token-in-storage"]
	if !ok || f.Severity != scanner.SeverityMedium || !strings.Contains(f.Evidence, "localStorage.access_token (JWT)") || strings.Contains(f.Evidence, "theme") || strings.Contains(f.Evidence, "eyJ") {
		t.Errorf("token in storage: %v %s %q", ok, f.Severity, f.Evidence)
	}
	// A random session id is a token; a device name, a path, or an anonymous
	// chat widget session id is not.
	if !strings.Contains(f.Evidence, "localStorage.session_id") {
		t.Errorf("a random session id under session_id must be reported: %q", f.Evidence)
	}
	for _, notToken := range []string{"yt-remote-session-name", "auth_redirect", "ai_chat_session_id"} {
		if strings.Contains(f.Evidence, notToken) {
			t.Errorf("%s holds no token and must not be reported: %q", notToken, f.Evidence)
		}
	}
}

func TestKeyboardRepeatedDeepCardsNotATrap(t *testing.T) {
	if testing.Short() {
		t.Skip("browser tests are skipped with -short")
	}
	if _, err := browser.Find(""); err != nil {
		t.Skipf("no browser installed: %v", err)
	}
	card := `<section><div><div><div><div><div><a href="/details">See pricing details</a><a href="/start">Start now</a></div></div></div></div></div></section>`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<html><head><title>Pricing</title><style>a:focus{outline:2px solid #000}</style></head><body><main>%s%s%s</main></body></html>`, card, card, card)
	}))
	defer srv.Close()
	target, _ := scanner.NewTarget(srv.URL, scanner.Options{Timeout: 10 * time.Second, MaxPages: 1, Browser: "on"})
	got := ruleIDs(runChecks(t, target, Keyboard()))
	if f, ok := got["keyboard.trap"]; ok {
		t.Errorf("deeply nested repeated cards must not trigger keyboard.trap: %q", f.Evidence)
	}
}

func TestBotChallengeDetection(t *testing.T) {
	cases := []struct {
		name string
		resp *scanner.Response
		want bool
	}{
		{
			name: "cloudflare header",
			resp: &scanner.Response{StatusCode: 403, Header: http.Header{"Cf-Mitigated": {"challenge"}}, Body: []byte("<html><body>Just a moment...</body></html>")},
			want: true,
		},
		{
			name: "cloudflare body on 403",
			resp: &scanner.Response{StatusCode: 403, Header: http.Header{}, Body: []byte(`<html><body><script src="/cdn-cgi/challenge-platform/h/b/orchestrate"></script></body></html>`)},
			want: true,
		},
		{
			name: "tiny linkless meta-refresh noindex interstitial",
			resp: &scanner.Response{StatusCode: 200, Header: http.Header{}, Body: []byte(`<html><head><meta name="robots" content="noindex, nofollow"><meta http-equiv="refresh" content="5"></head><body><div id="_abc"></div></body></html>`)},
			want: true,
		},
		{
			// A language home: noindex on the redirect page itself, refresh to
			// another path. v0.3.1 took it for a wall and skipped the scan.
			name: "language redirect home is not a wall",
			resp: &scanner.Response{URL: "https://shop.example/", StatusCode: 200, Header: http.Header{}, Body: []byte(`<!doctype html><html lang="tr"><head><title>Mağaza</title><meta name="robots" content="noindex, follow"><meta http-equiv="refresh" content="0; url=/tr/"></head><body>Yönlendiriliyorsunuz…</body></html>`)},
			want: false,
		},
		{
			name: "refresh to another site is not a wall",
			resp: &scanner.Response{URL: "https://old.example/", StatusCode: 200, Header: http.Header{}, Body: []byte(`<html><head><meta name="robots" content="noindex"><meta http-equiv="refresh" content="0;URL='https://new.example/'"></head><body></body></html>`)},
			want: false,
		},
		{
			name: "wall reloading the same page with a token",
			resp: &scanner.Response{URL: "https://shop.example/Products", StatusCode: 200, Header: http.Header{}, Body: []byte(`<html><head><meta name="robots" content="noindex"><meta content="1;url=/Products?__chl_tk=9f8e7d" http-equiv='refresh'></head><body><noscript>Enable JavaScript</noscript></body></html>`)},
			want: true,
		},
		{
			name: "real staging page with noindex and links",
			resp: &scanner.Response{StatusCode: 200, Header: http.Header{}, Body: []byte(`<html><head><title>Staging</title><meta name="robots" content="noindex"></head><body><nav><a href="/about">About</a></nav><h1>Hello</h1></body></html>`)},
			want: false,
		},
	}
	for _, tc := range cases {
		got := botChallengeReason(tc.resp) != ""
		if got != tc.want {
			t.Errorf("%s: botChallengeReason matched=%v, want %v (reason=%q)", tc.name, got, tc.want, botChallengeReason(tc.resp))
		}
	}
}

func TestRobotsBlocksAssetsIgnoresCloudflareCdnCgi(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/robots.txt":
			w.Header().Set("Content-Type", "text/plain")
			fmt.Fprint(w, "User-agent: *\nDisallow: /cdn-cgi/\nDisallow: /private-js/\n")
		default:
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<html><head><title>Home</title><script src="/cdn-cgi/scripts/email-decode.min.js"></script><script src="/private-js/app.js"></script></head><body><h1>Hi</h1></body></html>`)
		}
	}))
	defer srv.Close()
	target, _ := scanner.NewTarget(srv.URL, scanner.Options{Timeout: 5 * time.Second, MaxPages: 1, Browser: "off"})
	got := ruleIDs(runChecks(t, target, Indexing()))
	f, ok := got["indexing.robots-blocks-assets"]
	if !ok {
		t.Fatalf("expected /private-js/app.js to be flagged")
	}
	if strings.Contains(f.Evidence, "/cdn-cgi/") {
		t.Errorf("/cdn-cgi/ must be ignored: %q", f.Evidence)
	}
	if !strings.Contains(f.Evidence, "/private-js/app.js") {
		t.Errorf("real blocked asset must still be reported: %q", f.Evidence)
	}
}

func TestPreferenceAndAnalyticsCookiesIgnored(t *testing.T) {
	if isSensitiveCookie("kndctr_F75C3025512D2C1D0A490D44_AdobeOrg_identity") {
		t.Error("Adobe Experience Cloud marketing cookie must not be classified as a sensitive session cookie")
	}
	if !isSensitiveCookie("PHPSESSID") || !isSensitiveCookie("auth_token") || !isSensitiveCookie("user_identity") {
		t.Error("real session/auth cookies must remain sensitive")
	}
	for _, pref := range []string{"APP_LANGUAGE", "geoip_location_code", "locale", "currency", "OptanonConsent"} {
		if !isPreferenceCookie(pref) {
			t.Errorf("expected %s to be recognized as a preference cookie", pref)
		}
	}
	for _, real := range []string{"PHPSESSID", "connect.sid", "access_token", "session_id"} {
		if isPreferenceCookie(real) {
			t.Errorf("real session cookie %s must not be treated as a preference cookie", real)
		}
	}
}
