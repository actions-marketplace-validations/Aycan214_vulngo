package checks

import (
	"slices"
	"testing"
)

func TestProfilesSelectTheirArea(t *testing.T) {
	ids := func(names string) []string {
		ps, err := ParseProfiles(names)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, c := range ForProfiles(All(), ps) {
			out = append(out, c.ID())
		}
		return out
	}
	seo := ids("seo")
	if !slices.Contains(seo, "seo") || !slices.Contains(seo, "indexing") || slices.Contains(seo, "headers") || slices.Contains(seo, "vitals") {
		t.Errorf("seo profile: %v", seo)
	}
	sec := ids("security")
	if !slices.Contains(sec, "endpoints") || slices.Contains(sec, "seo") || slices.Contains(sec, "secrets") {
		t.Errorf("security profile: %v", sec)
	}
	code := ids("code")
	if !slices.Contains(code, "secrets") || slices.Contains(code, "vitals") {
		t.Errorf("code profile: %v", code)
	}
	if both := ids("seo,performance"); !slices.Contains(both, "vitals") || !slices.Contains(both, "seo") {
		t.Errorf("profiles combine: %v", both)
	}
	if _, err := ParseProfiles("speed"); err == nil {
		t.Error("an unknown profile must be an error")
	}
}
