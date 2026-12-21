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

// A reinstall run from a root shell (no SUDO_USER) must not forget the
// browser stores an earlier install added the root to.
func TestStateKeepsEarlierBrowserStores(t *testing.T) {
	st := State{Owner: "ana", NSSDBs: []string{"sql:/home/ana/.pki/nssdb"}} // older format
	if got := st.stores()["ana"]; len(got) != 1 {
		t.Fatalf("old record lost: %v", got)
	}
	st.add("ana", []string{"sql:/home/ana/.mozilla/firefox/x", "sql:/home/ana/.pki/nssdb"})
	st.add("bo", []string{"sql:/home/bo/.pki/nssdb"})
	got := st.stores()
	if len(got["ana"]) != 2 || len(got["bo"]) != 1 {
		t.Fatalf("got %v", got)
	}
}
