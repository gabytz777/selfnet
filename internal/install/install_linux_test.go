//go:build linux

package install

import (
	"strings"
	"testing"
)

func TestDropInRefusesHostileEndings(t *testing.T) {
	got, err := dropIn([]string{"selfnet", "x\nDNS=6.6.6.6", ".", "com", "lige", "a b"})
	if err != nil {
		t.Fatal(err)
	}
	want := "[Resolve]\nDNS=127.0.0.1:5354\nDomains= ~selfnet ~lige\n"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	if _, err := dropIn([]string{".", "com", "x\ny"}); err == nil {
		t.Fatal("a list with no valid ending was accepted")
	}
	if strings.Count(got, "\n") != 3 {
		t.Fatal("extra lines in drop-in")
	}
}
