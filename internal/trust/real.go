package trust

import (
	_ "embed"
	"strings"
	"sync"
)

//go:embed icann.txt
var icann string

var (
	realMu  sync.RWMutex
	realSet = parseReal(icann)
)

func parseReal(s string) map[string]bool {
	m := map[string]bool{}
	for _, l := range strings.Split(s, "\n") {
		l = strings.ToLower(strings.TrimSpace(l))
		if l != "" && !strings.HasPrefix(l, "#") {
			m[l] = true
		}
	}
	return m
}

// RealEndings lists the real internet's endings (IANA root zone) plus
// special-use names, as shipped. The root certificate excludes all of them.
func RealEndings() []string {
	realMu.RLock()
	defer realMu.RUnlock()
	out := make([]string, 0, len(realSet))
	for k := range realSet {
		out = append(out, k)
	}
	return out
}

// IsReal reports whether ending (e.g. "com") exists on the real internet.
func IsReal(ending string) bool {
	ending = strings.ToLower(strings.Trim(ending, "."))
	realMu.RLock()
	defer realMu.RUnlock()
	return realSet[ending]
}

// AddReal merges a newer IANA list (tlds-alpha-by-domain.txt format).
// Endings are only ever added, never removed.
func AddReal(list string) int {
	n := 0
	realMu.Lock()
	defer realMu.Unlock()
	for k := range parseReal(list) {
		if !realSet[k] {
			realSet[k] = true
			n++
		}
	}
	return n
}
