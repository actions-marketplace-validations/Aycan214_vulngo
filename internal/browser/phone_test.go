package browser

import (
	"strings"
	"testing"
)

func TestPhoneUserAgentLooksLikeAPhone(t *testing.T) {
	desktop := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/143.0.7499.40 Safari/537.36"
	major := chromeMajor(desktop)
	if major != "143" {
		t.Fatalf("chromeMajor = %q, want 143", major)
	}
	ua := phoneUserAgent(major)
	for _, want := range []string{"Android", "Mobile Safari", "Chrome/143.0.0.0", phoneModel} {
		if !strings.Contains(ua, want) {
			t.Errorf("phone user agent %q lacks %q", ua, want)
		}
	}
	for _, bad := range []string{"Windows", "Headless"} {
		if strings.Contains(ua, bad) {
			t.Errorf("phone user agent %q still says %q", ua, bad)
		}
	}
	hints := phoneClientHints(major)
	if !hints.Mobile || hints.Platform != "Android" {
		t.Errorf("client hints = %+v, want a mobile Android device", hints)
	}
	if chromeMajor("curl/8.0") != "131" {
		t.Error("chromeMajor without a Chrome version should fall back to a default")
	}
}
