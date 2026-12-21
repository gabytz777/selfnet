package ca

import (
	"crypto/x509"
	"strings"
	"testing"
	"time"
)

func newRoot(t *testing.T) *Authority {
	t.Helper()
	r, err := NewRoot([]string{"selfnet"}, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func verify(root *Authority, leaf *x509.Certificate, name string) error {
	pool := x509.NewCertPool()
	pool.AddCert(root.Cert)
	_, err := leaf.Verify(x509.VerifyOptions{DNSName: name, Roots: pool})
	return err
}

func TestIssueSelfnetVerifies(t *testing.T) {
	root := newRoot(t)
	leaf, err := root.Issue([]string{"hello.selfnet", "www.hello.selfnet"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := verify(root, leaf.Cert, "hello.selfnet"); err != nil {
		t.Fatalf("valid selfnet cert rejected: %v", err)
	}
}

func TestIssueRefusesOutsideNamespace(t *testing.T) {
	root := newRoot(t)
	for _, n := range []string{"google.com", "evilselfnet", "selfnet.com"} {
		if _, err := root.Issue([]string{n}, time.Hour); err == nil {
			t.Errorf("CA issued certificate for %q", n)
		}
	}
}

// Even if the CA key is stolen and used directly (bypassing Issue's check),
// clients must reject a google.com cert because of Name Constraints.
func TestStolenKeyCannotForgeGoogle(t *testing.T) {
	root := newRoot(t)
	forged, err := forge(root, "google.com")
	if err != nil {
		t.Fatal(err)
	}
	err = verify(root, forged, "google.com")
	if err == nil {
		t.Fatal("forged google.com certificate was accepted")
	}
	if !strings.Contains(err.Error(), "constraint") {
		t.Fatalf("rejected for the wrong reason: %v", err)
	}
}

func TestRootIsConstrained(t *testing.T) {
	root := newRoot(t)
	if !root.Cert.PermittedDNSDomainsCritical || len(root.Cert.PermittedDNSDomains) != 1 {
		t.Fatalf("root constraints missing: %+v", root.Cert.PermittedDNSDomains)
	}
}

func TestIntermediateChain(t *testing.T) {
	root, _ := NewRoot([]string{"selfnet", "lige"}, time.Hour)
	im, err := root.NewIntermediate(time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := im.Issue([]string{"samu.lige", "play.samu.lige"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	roots, inter := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(root.Cert)
	inter.AddCert(im.Cert)
	if _, err := leaf.Cert.Verify(x509.VerifyOptions{DNSName: "play.samu.lige", Roots: roots, Intermediates: inter}); err != nil {
		t.Fatalf("chain rejected: %v", err)
	}
	if _, err := im.Issue([]string{"google.com"}, time.Hour); err == nil {
		t.Fatal("intermediate issued outside namespaces")
	}
	forged, _ := forge(im, "google.com")
	if _, err := forged.Verify(x509.VerifyOptions{DNSName: "google.com", Roots: roots, Intermediates: inter}); err == nil {
		t.Fatal("forged cert from stolen intermediate accepted")
	}
}
