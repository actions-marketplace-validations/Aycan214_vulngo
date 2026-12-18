package checks

import (
	"os/exec"
	"slices"
	"strings"
	"testing"
)

// vulngo's own repository reported four raw-HTML findings: three were its
// rule text and the regular expression that finds template.HTML. A call's
// name inside a string is text. Template syntax is different: a Vue template
// in a backtick literal is real and stays reported.
func TestCallsInsideStringsAreNotSinks(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := writeRepo(t, map[string]string{
		"go.mod": "module example.com/app\n\ngo 1.22\n",
		"rules.go": "package app\n\n" +
			"var help = \"Escaping is off (dangerouslySetInnerHTML, template.HTML, bypassSecurityTrust).\"\n" +
			"var pattern = `\\btemplate\\.(?:HTML|JS)\\b`\n",
		"render.go": "package app\n\nimport \"html/template\"\n\n" +
			"func Render(s string) template.HTML {\n\treturn template.HTML(s)\n}\n",
		// A field or return type is a declaration, not a conversion.
		"types.go": "package app\n\nimport \"html/template\"\n\n" +
			"type Shot struct {\n\tSrc template.URL\n}\n\nfunc Empty() template.HTML { return \"\" }\n",
		"web/widget.js": "export const Widget = {\n" +
			"  template: `<div class=\"post\" v-html=\"post.body\"></div>`,\n" +
			"  note: 'never use v-html or dangerouslySetInnerHTML with user text',\n" +
			"}\n",
	})
	raw := byRule(runCode(t, dir, XSS()))["xss.raw-html"]
	var where []string
	for _, f := range raw {
		where = append(where, f.Location())
	}
	if !slices.Contains(where, "render.go:6") {
		t.Errorf("the real template.HTML(s) call must be reported: %v", where)
	}
	if !slices.Contains(where, "web/widget.js:2") {
		t.Errorf("v-html in a Vue template string is real template syntax and must be reported: %v", where)
	}
	for _, w := range where {
		if strings.HasPrefix(w, "rules.go") {
			t.Errorf("rule text and a regular expression are not calls: %v", where)
		}
		if strings.HasPrefix(w, "types.go") || w == "render.go:5" {
			t.Errorf("a template.HTML type in a declaration is not a conversion: %v", where)
		}
	}
}
