package trust

import (
	"slices"
	"testing"
)

func TestValidEnding(t *testing.T) {
	for _, n := range []string{"selfnet", "lige", "Lige.", "a", "my-thing", "x1"} {
		if _, ok := ValidEnding(n); !ok {
			t.Errorf("%q refused", n)
		}
	}
	for _, n := range []string{"", ".", "com", "localhost", "onion", "a.b", "-x", "x-", "1abc",
		"x\nDNS=6.6.6.6", "x';calc;'", "x y", "x\x00", "~x", "ünï"} {
		if got, ok := ValidEnding(n); ok {
			t.Errorf("%q accepted as %q", n, got)
		}
	}
}

func TestCleanEndings(t *testing.T) {
	got := CleanEndings([]string{"selfnet", "COM", "lige", "selfnet.", "bad\nline", "x'y"})
	if want := []string{"selfnet", "lige"}; !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}
