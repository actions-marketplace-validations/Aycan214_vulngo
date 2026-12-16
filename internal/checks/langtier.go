package checks

import "strings"

// Language support tiers. vulngo's code rules are patterns with light flow
// analysis; how far they can be trusted depends on how much each language
// was measured. The tiers are printed in the repository summary and the
// README, and decide the confidence of code findings.
type langTier int

const (
	tierNone     langTier = iota // secrets, dependencies and IaC only
	tierBest                     // basic patterns: helpful signals
	tierStrong                   // rules and tests; partial framework awareness
	tierVerified                 // framework-aware, benchmarked on real projects
)

var langTiers = map[string]langTier{
	"js": tierVerified, "ts": tierVerified,
	"py": tierStrong, "php": tierStrong, "go": tierStrong,
	"java": tierBest, "kotlin": tierBest, "rb": tierBest, "cs": tierBest, "scala": tierBest,
}

func tierOf(lang string) langTier { return langTiers[lang] }

func (t langTier) label() string {
	switch t {
	case tierVerified:
		return "verified"
	case tierStrong:
		return "strong"
	case tierBest:
		return "best effort"
	}
	return "secrets and dependencies only"
}

// patternRule reports whether a rule's findings come from code patterns (as
// opposed to provider key formats, lockfiles or config files), so a less
// measured language makes them less certain.
func patternRule(id string) bool {
	for _, p := range []string{"secrets.", "history.", "deps.", "licenses.", "project.", "docker.", "infra.", "dbrules."} {
		if strings.HasPrefix(id, p) {
			return false
		}
	}
	return true
}
