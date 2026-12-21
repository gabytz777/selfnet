package trust

import (
	"regexp"
	"strings"
)

// endingRE is what a Selfnet ending may look like: one DNS label of
// lowercase letters, digits and inner hyphens, starting with a letter.
var endingRE = regexp.MustCompile(`^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$`)

// ValidEnding normalizes n and reports whether it may be routed as a
// Selfnet ending: a single well-formed label that isn't a real internet
// ending. Anything else (dots, quotes, spaces, newlines, "com") is refused,
// so an ending can be written safely into DNS configuration.
func ValidEnding(n string) (string, bool) {
	n = strings.ToLower(strings.Trim(strings.TrimSpace(n), "."))
	if !endingRE.MatchString(n) || IsReal(n) {
		return "", false
	}
	return n, true
}

// CleanEndings keeps the valid endings of list, normalized and without
// duplicates, in their original order.
func CleanEndings(list []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, n := range list {
		if n, ok := ValidEnding(n); ok && !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	return out
}
