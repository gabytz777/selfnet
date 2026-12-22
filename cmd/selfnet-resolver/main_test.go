package main

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"selfnet/internal/resolver"
)

func TestOtherDNSIgnoresOurOwnAddress(t *testing.T) {
	file := filepath.Join(t.TempDir(), "resolv.conf")
	if otherDNS(file, "127.0.0.1") {
		t.Fatal("found a DNS server in a missing file")
	}
	for body, want := range map[string]bool{
		"# No DNS servers known.\nsearch .\n":            false,
		"nameserver 127.0.0.1\n":                         false, // systemd 249 lists us, without the port
		"nameserver 127.0.0.1\nnameserver 192.168.1.1\n": true,
		"nameserver fe80::1%wlan0\n":                     true,
	} {
		if err := os.WriteFile(file, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := otherDNS(file, "127.0.0.1"); got != want {
			t.Errorf("%q: got %v, want %v", body, got, want)
		}
	}
}

// A restarted resolver knows the approved endings before the registry
// answers, so none of their names goes to the normal DNS provider.
func TestEndingsSurviveARestart(t *testing.T) {
	file := filepath.Join(t.TempDir(), "endings.json")
	if got := loadEndings(file); got != nil {
		t.Fatalf("got %v from a missing file", got)
	}
	if err := saveEndings(file, []string{"hp", "com"}); err != nil { // .com can't be routed, even from here
		t.Fatal(err)
	}
	r := resolver.New(append(loadEndings(file), "selfnet"), nil, nil)
	if got := r.Namespaces(); !slices.Equal(got, []string{"hp", "selfnet"}) {
		t.Fatalf("got %v", got)
	}
	if err := os.WriteFile(file, []byte(`["hp"`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := loadEndings(file); got != nil {
		t.Fatalf("got %v from a damaged file", got)
	}
	if err := saveEndings("", []string{"hp"}); err != nil {
		t.Fatal(err)
	}
}

func TestCommand(t *testing.T) {
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"SelfnetSetup.exe"}, "setup"},
		{[]string{"/usr/local/bin/selfnet"}, "help"},
		{[]string{"selfnet", "--help"}, "help"},
		{[]string{"selfnet", "-h"}, "help"},
		{[]string{"selfnet", "--version"}, "version"},
		{[]string{"selfnet", "version"}, "version"},
		{[]string{"selfnet-resolver", "-listen", "127.0.0.1:53"}, "run"},
		{[]string{"selfnet-resolver", "run", "-h"}, "run"},
		{[]string{"selfnet", "claim", "--help"}, "claim"},
	} {
		if got := command(c.args); got != c.want {
			t.Errorf("%v: got %q, want %q", c.args, got, c.want)
		}
	}
}
