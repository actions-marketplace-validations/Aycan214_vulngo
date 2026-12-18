package checks

import "testing"

// YouTube's report listed "/watch, /watch, /watch" and showed its thumbnails
// as /vi/…/hqdefault.jpg, as if they were the site's own files.
func TestEvidenceLabels(t *testing.T) {
	for in, want := range map[string]string{
		"https://www.youtube.com/watch?v=ZREiTVKUSio":                              "/watch?v=ZREiTVKUSio",
		"https://www.youtube.com/watch?v=ZREiTVKUSio&list=PL1&t=30s":               "/watch?v=ZREiTVKUSio&…",
		"https://shop.example/search?q=" + "a-very-long-search-query-that-goes-on": "/search?q=a-very-long-search-query-that-…",
		"https://example.com/about":                                                "/about",
		"https://example.com/img/hero.jpg?w=1200&q=80":                             "/img/hero.jpg", // a file: query is resizing noise
		"https://example.com/static/app.js?v=3":                                    "/static/app.js",
		"https://example.com/#/pricing":                                            "/#/pricing",
	} {
		if got := shortURL(in); got != want {
			t.Errorf("shortURL(%q) = %q, want %q", in, got, want)
		}
	}

	page := "https://www.endzonecyprusmagazine.com/maclar/5"
	for ref, want := range map[string]string{
		"https://img.youtube.com/vi/ZREiTVKUSio/hqdefault.jpg": "img.youtube.com/vi/ZREiTVKUSio/hqdefault.jpg",
		"/uploads/photo.jpg": "/uploads/photo.jpg",
		"https://cdn.endzonecyprusmagazine.com/uploads/a.png": "/uploads/a.png", // own subdomain
	} {
		if got := pageAssetLabel(page, ref); got != want {
			t.Errorf("pageAssetLabel(%q) = %q, want %q", ref, got, want)
		}
	}
}
