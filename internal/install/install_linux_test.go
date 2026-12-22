//go:build linux

package install

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"selfnet/internal/trust"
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

// systemd 258 and later get a delegate, so systemd-resolved asks the
// resolver about Selfnet names only; older ones get a global drop-in. Never
// both: the drop-in would send every other name to the resolver again.
func TestRoutesUseWhatSystemdSupports(t *testing.T) {
	dir := t.TempDir()
	oldDelegate, oldDropIn, oldHas := delegatePath, dropInPath, hasDelegates
	t.Cleanup(func() { delegatePath, dropInPath, hasDelegates = oldDelegate, oldDropIn, oldHas })
	delegatePath, dropInPath = filepath.Join(dir, "a", "selfnet.dns-delegate"), filepath.Join(dir, "b", "selfnet.conf")
	modern := false
	hasDelegates = func() bool { return modern }
	read := func(p string) string {
		b, _ := os.ReadFile(p)
		return string(b)
	}
	write := func(prune bool, endings ...string) bool {
		t.Helper()
		changed, err := writeRoutes(endings, prune)
		if err != nil {
			t.Fatal(err)
		}
		if !routesOK() {
			t.Fatal("the health check doesn't accept what was just written")
		}
		return changed
	}

	if routesOK() {
		t.Fatal("healthy with nothing installed")
	}
	if !write(false, "selfnet", "lige") || read(dropInPath) != "[Resolve]\nDNS=127.0.0.1:5354\nDomains= ~lige ~selfnet\n" {
		t.Fatalf("drop-in: %q", read(dropInPath))
	}
	write(true, "selfnet", "lige", "hp") // approved later
	modern = true
	if routesOK() {
		t.Fatal("the old drop-in counts as healthy on a systemd that has delegates")
	}
	if !write(false, "selfnet", "lige") { // an update knows only the built-in ones
		t.Fatal("moving to a delegate isn't reported as a change")
	}
	if got := read(delegatePath); got != "[Delegate]\nDNS=127.0.0.1:5354\nDomains= ~hp ~lige ~selfnet\n" {
		t.Fatalf("delegate: %q", got)
	}
	if read(dropInPath) != "" {
		t.Fatal("the old drop-in is still there")
	}
	if write(true, "lige", "selfnet", "hp") {
		t.Fatal("the same endings in another order count as a change")
	}
	if !write(true, "selfnet", "lige") || strings.Contains(read(delegatePath), "hp") {
		t.Fatalf("a dropped ending is still routed: %q", read(delegatePath))
	}
	if _, err := writeRoutes([]string{"com", "x\nDNS=6.6.6.6"}, true); err == nil {
		t.Fatal("a list with no valid ending was accepted")
	}
	if got := routed(); len(got) != 2 {
		t.Fatalf("a refused list changed the routes: %v", got)
	}
}

func TestSystemdVersion(t *testing.T) {
	for out, want := range map[string]int{
		"systemd 261 (261.1-1ubuntu1)\n+PAM +AUDIT\n": 261,
		"systemd 249 (249.11-0ubuntu3.12)\n":          249,
		"systemd 258~rc3 (258~rc3)\n":                 258,
		"":                                            0,
	} {
		if got := systemdVersion(out); got != want {
			t.Errorf("%q: got %d, want %d", out, got, want)
		}
	}
}

// "Certificate trusted" is only true once the root is in the bundle that
// programs read; writing it to a folder nothing reads isn't enough.
func TestSystemTrustsReadsTheBundle(t *testing.T) {
	old := caBundles
	t.Cleanup(func() { caBundles = old })
	bundle := filepath.Join(t.TempDir(), "bundle.crt")
	caBundles = []string{filepath.Join(t.TempDir(), "missing"), bundle}
	other := "# some other CA\n-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
	for body, want := range map[string]bool{other: false, other + string(trust.RootPEM): true} {
		if err := os.WriteFile(bundle, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := systemTrusts(trust.RootPEM); got != want {
			t.Errorf("got %v, want %v for a bundle of %d bytes", got, want, len(body))
		}
	}
}
