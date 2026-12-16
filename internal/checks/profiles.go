package checks

import (
	"fmt"
	"slices"
	"strings"

	"github.com/Aycan214/vulngo/internal/scanner"
)

// A profile focuses a scan on one area. Running fewer checks alone doesn't
// change their results (each check is independent), so a profile also
// spends the time it saves on its own area: more pages for SEO, repeated
// measurements for performance.
type Profile struct {
	Name        string
	Description string
	// keep reports whether a check belongs to the profile.
	keep func(c scanner.Check) bool
	// MaxPages is the crawl budget the profile uses unless --max-pages is
	// given (0 keeps the default).
	MaxPages int
	// VitalsRuns and VitalsPages deepen the Core Web Vitals measurement.
	VitalsRuns, VitalsPages int
}

func inCategories(cats ...scanner.Category) func(scanner.Check) bool {
	return func(c scanner.Check) bool {
		return !IsCode(c) && slices.Contains(cats, scanner.CategoryOf(c))
	}
}

// Profiles lists the profiles in display order.
var Profiles = []Profile{
	{Name: "security", Description: "headers, TLS, exposed files, cookies, DNS and the API surface; crawls 50 pages",
		keep: func(c scanner.Check) bool {
			return !IsCode(c) && (scanner.CategoryOf(c) == scanner.CategorySecurity || scanner.CategoryOf(c) == scanner.CategoryDomain || c.ID() == "endpoints" || c.ID() == "runtime")
		}, MaxPages: 50},
	{Name: "seo", Description: "indexing, metadata, structured data, links, content and mobile; crawls 100 pages",
		keep: inCategories(scanner.CategorySEO, scanner.CategoryMobile, scanner.CategoryQuality), MaxPages: 100},
	{Name: "performance", Description: "Core Web Vitals measured 3 times per page (median) on 5 page templates, assets, caching",
		keep: inCategories(scanner.CategoryPerformance), VitalsRuns: 3, VitalsPages: 5},
	{Name: "accessibility", Description: "WCAG checks, contrast and keyboard use; crawls 50 pages",
		keep: inCategories(scanner.CategoryAccessibility), MaxPages: 50},
	{Name: "privacy", Description: "consent, trackers, cookies and legal pages (GDPR/KVKK); crawls 50 pages",
		keep: inCategories(scanner.CategoryPrivacy), MaxPages: 50},
	{Name: "code", Description: "only the repository checks (needs --repo or vulngo repo)",
		keep: IsCode},
}

// ParseProfiles resolves a comma-separated list of profile names.
func ParseProfiles(list string) ([]Profile, error) {
	var out []Profile
	for _, name := range splitList(list) {
		i := slices.IndexFunc(Profiles, func(p Profile) bool { return strings.EqualFold(p.Name, name) })
		if i < 0 {
			var names []string
			for _, p := range Profiles {
				names = append(names, p.Name)
			}
			return nil, fmt.Errorf("unknown profile %q (available: %s)", name, strings.Join(names, ", "))
		}
		out = append(out, Profiles[i])
	}
	return out, nil
}

// ForProfiles keeps the checks of any of the profiles (all checks when
// there are none).
func ForProfiles(list []scanner.Check, profiles []Profile) []scanner.Check {
	if len(profiles) == 0 {
		return list
	}
	var out []scanner.Check
	for _, c := range list {
		if slices.ContainsFunc(profiles, func(p Profile) bool { return p.keep(c) }) {
			out = append(out, c)
		}
	}
	return out
}
