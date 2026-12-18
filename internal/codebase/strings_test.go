package codebase

import (
	"strings"
	"testing"
)

func TestStringSpans(t *testing.T) {
	inString := func(lang, code, needle string) bool {
		spans := StringSpans(lang, code)
		at := strings.Index(code, needle)
		if at < 0 {
			t.Fatalf("%q not in %q", needle, code)
		}
		for _, s := range spans {
			if s[0] <= at && at < s[1] {
				return true
			}
		}
		return false
	}
	cases := []struct {
		lang, code, needle string
		want               bool
	}{
		// vulngo's own rule text: the call's name is in a string.
		{"go", `var d = "escaping is turned off (template.HTML, v-html)"`, "template.HTML", true},
		{"go", "re := regexp.MustCompile(`\\btemplate\\.HTML\\b`)", `template\.HTML`, true},
		{"go", `out := template.HTML(userInput)`, "template.HTML", false},
		{"js", `const s = 'el.innerHTML = x'; el.innerHTML = y`, "el.innerHTML = y", false},
		{"js", `const s = 'el.innerHTML = x'; el.innerHTML = y`, "el.innerHTML = x", true},
		// ${...} in a template literal is code.
		{"js", "const h = `<p>${document.write(q)}</p>`", "document.write", false},
		{"js", "const h = `<p>${a}</p> document.write`", "document.write", true},
		// An unterminated quote (a regular expression literal) hides nothing.
		{"js", "const re = /`/; document.write(location.hash)", "document.write", false},
		{"js", "const re = /\"/; document.write(location.hash)", "document.write", false},
		{"py", `"""Docs mention os.system here."""` + "\nos.system(cmd)", "os.system(cmd)", false},
		{"py", `"""Docs mention os.system here."""`, "os.system here", true},
		{"html", `<div v-html="x"></div>`, "v-html", false}, // no lexer for markup files
	}
	for _, c := range cases {
		if got := inString(c.lang, c.code, c.needle); got != c.want {
			t.Errorf("%s %q: %q in string = %v, want %v (spans %v)", c.lang, c.code, c.needle, got, c.want, StringSpans(c.lang, c.code))
		}
	}
}
