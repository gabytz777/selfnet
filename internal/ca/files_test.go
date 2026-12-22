package ca

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

const day = 24 * time.Hour

// writePair issues a certificate the way "selfnet-ca issue" does.
func writePair(t *testing.T, a *Authority, base string, validity time.Duration, names ...string) *Leaf {
	t.Helper()
	leaf, err := a.Issue(names, validity)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(base+".crt", a.ChainPEM(leaf.Cert), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := WriteKey(base+".key", leaf.Key); err != nil {
		t.Fatal(err)
	}
	return leaf
}

// The relay, root DNS and registry certificates used to run out after 90
// days with nothing renewing them, which takes the whole network down.
func TestRenewFiles(t *testing.T) {
	root, _ := NewRoot([]string{"selfnet"}, 3650*day)
	im, err := root.NewIntermediate(1000 * day)
	if err != nil {
		t.Fatal(err)
	}
	other, _ := NewRoot([]string{"selfnet"}, 3650*day) // not from an issuing CA
	dir := t.TempDir()
	at := func(n string) string { return filepath.Join(dir, n) }
	old := writePair(t, im, at("registry"), 29*day, "registry.selfnet", "admin.registry.selfnet")
	writePair(t, im, at("relay"), 31*day, "relay.selfnet")
	writePair(t, other, at("other"), day, "other.selfnet")
	if err := WriteCert(at("root.crt"), root.Cert); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(at("notes.crt"), []byte("not a certificate"), 0o644); err != nil {
		t.Fatal(err)
	}
	before := map[string][]byte{}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		before[e.Name()], _ = os.ReadFile(at(e.Name()))
	}

	renewed, err := im.RenewFiles(dir, 90*day)
	if err != nil || !slices.Equal(renewed, []string{at("registry.crt")}) {
		t.Fatalf("renewed %v, %v", renewed, err)
	}
	kp, err := tls.LoadX509KeyPair(at("registry.crt"), at("registry.key")) // the key didn't change
	if err != nil {
		t.Fatal(err)
	}
	if left := time.Until(kp.Leaf.NotAfter); left < 89*day || !slices.Equal(kp.Leaf.DNSNames, old.Cert.DNSNames) {
		t.Fatalf("%v left, names %v", left, kp.Leaf.DNSNames)
	}
	roots, inter := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(root.Cert)
	sent, _ := x509.ParseCertificate(kp.Certificate[1])
	inter.AddCert(sent)
	if _, err := kp.Leaf.Verify(x509.VerifyOptions{DNSName: "admin.registry.selfnet", Roots: roots, Intermediates: inter}); err != nil {
		t.Fatal(err)
	}
	entries, _ = os.ReadDir(dir)
	if len(entries) != len(before) {
		t.Fatalf("files left behind: %v", entries)
	}
	for _, e := range entries {
		if b, _ := os.ReadFile(at(e.Name())); e.Name() != "registry.crt" && !bytes.Equal(b, before[e.Name()]) {
			t.Errorf("%s was changed", e.Name())
		}
	}
	if again, err := im.RenewFiles(dir, 90*day); err != nil || len(again) != 0 {
		t.Fatalf("renewed again: %v, %v", again, err)
	}
}

// A certificate can't outlive its issuer. Near the end of the issuing CA,
// renewing stops instead of going round in circles, and starts again with
// the next issuing CA.
func TestRenewNearTheEndOfTheIssuingCA(t *testing.T) {
	root, _ := NewRoot([]string{"selfnet"}, 3650*day)
	ending, _ := root.NewIntermediate(10 * day)
	base := filepath.Join(t.TempDir(), "relay")
	leaf := writePair(t, ending, base, 90*day, "relay.selfnet")
	if leaf.Cert.NotAfter.After(ending.Cert.NotAfter) {
		t.Fatalf("the certificate runs until %s, its CA until %s", leaf.Cert.NotAfter, ending.Cert.NotAfter)
	}
	if got, err := ending.RenewFiles(filepath.Dir(base), 90*day); err != nil || len(got) != 0 {
		t.Fatalf("renewed for nothing: %v, %v", got, err)
	}
	next, _ := root.NewIntermediate(1000 * day)
	if got, err := next.RenewFiles(filepath.Dir(base), 90*day); err != nil || len(got) != 1 {
		t.Fatalf("the new issuing CA renewed %v, %v", got, err)
	}
}

func TestServeFilesPicksUpRenewedCertificates(t *testing.T) {
	old := rereadEvery
	t.Cleanup(func() { rereadEvery = old })
	rereadEvery = 0
	root, _ := NewRoot([]string{"selfnet"}, 3650*day)
	base := filepath.Join(t.TempDir(), "relay")
	if _, err := ServeFiles(base+".crt", base+".key"); err == nil {
		t.Fatal("started without a certificate")
	}
	first := writePair(t, root, base, 90*day, "relay.selfnet")
	get, err := ServeFiles(base+".crt", base+".key")
	if err != nil {
		t.Fatal(err)
	}
	serves := func(want *Leaf, when string) {
		t.Helper()
		if kp, err := get(nil); err != nil || !kp.Leaf.Equal(want.Cert) {
			t.Fatalf("%s: wrong certificate (%v)", when, err)
		}
	}
	serves(first, "at the start")
	// Someone copies a new pair over: first one file, then the other.
	second := writePair(t, root, base+"-new", 90*day, "relay.selfnet")
	if err := os.Rename(base+"-new.crt", base+".crt"); err != nil {
		t.Fatal(err)
	}
	serves(first, "with half of the new pair")
	if err := os.Rename(base+"-new.key", base+".key"); err != nil {
		t.Fatal(err)
	}
	serves(second, "with the new pair")
	if err := os.Remove(base + ".crt"); err != nil {
		t.Fatal(err)
	}
	serves(second, "with the file gone")
}
