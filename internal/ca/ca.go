// Package ca implements the Selfnet certificate authority.
//
// The root certificate carries a critical X.509 Name Constraints extension.
// An open root (NewOpenRoot) excludes every real internet ending, so even a
// stolen Selfnet key cannot mint a certificate that compliant clients accept
// for google.com, while any new Selfnet ending works without a new root.
package ca

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"sort"
	"strings"
	"time"
)

// Authority is a CA certificate with its private key. Chain holds the
// certificates between it and the root (empty for the root itself).
type Authority struct {
	Cert  *x509.Certificate
	Key   crypto.Signer
	Chain []*x509.Certificate
}

// NewIntermediate creates an online issuing CA under the root, with the
// same name constraints. The root key can then stay offline.
func (a *Authority) NewIntermediate(validity time.Duration) (*Authority, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	sn, err := serial()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:                sn,
		Subject:                     pkix.Name{CommonName: "Selfnet Issuing CA", Organization: []string{"Selfnet"}},
		NotBefore:                   now.Add(-time.Hour),
		NotAfter:                    now.Add(validity),
		KeyUsage:                    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid:       true,
		IsCA:                        true,
		MaxPathLen:                  0,
		MaxPathLenZero:              true,
		PermittedDNSDomainsCritical: true,
		PermittedDNSDomains:         a.Cert.PermittedDNSDomains,
		ExcludedDNSDomains:          a.Cert.ExcludedDNSDomains,
		ExcludedIPRanges:            a.Cert.ExcludedIPRanges,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, a.Cert, &key.PublicKey, a.Key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &Authority{Cert: cert, Key: key, Chain: append([]*x509.Certificate{cert}, a.Chain...)}, nil
}

func serial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
}

// NewRoot creates a self-signed root limited to the given namespaces
// (e.g. "selfnet"). Each constraint covers the namespace and all subdomains.
func NewRoot(namespaces []string, validity time.Duration) (*Authority, error) {
	if len(namespaces) == 0 {
		return nil, errors.New("root needs at least one namespace constraint")
	}
	return makeRoot(namespaces, nil, validity)
}

func makeRoot(permitted, excluded []string, validity time.Duration) (*Authority, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	sn, err := serial()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:                sn,
		Subject:                     pkix.Name{CommonName: "Selfnet Root CA", Organization: []string{"Selfnet"}},
		NotBefore:                   now.Add(-time.Hour),
		NotAfter:                    now.Add(validity),
		KeyUsage:                    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid:       true,
		IsCA:                        true,
		MaxPathLen:                  1,
		PermittedDNSDomainsCritical: true,
		PermittedDNSDomains:         permitted,
		ExcludedDNSDomains:          excluded,
		// Forbid IP SANs entirely: Selfnet certs are for names only.
		ExcludedIPRanges: []*net.IPNet{
			{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)},
			{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)},
		},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &Authority{Cert: cert, Key: key}, nil
}

// NewOpenRoot creates a root that may sign any name except those under the
// excluded endings (the real internet's TLDs). IP addresses are excluded too.
func NewOpenRoot(excluded []string, validity time.Duration) (*Authority, error) {
	if len(excluded) < 100 {
		return nil, errors.New("refusing an open root without the real-internet exclusion list")
	}
	sort.Strings(excluded)
	return makeRoot(nil, excluded, validity)
}

// Leaf is an issued server certificate.
type Leaf struct {
	Cert *x509.Certificate
	Key  crypto.Signer
}

// IssueKey signs a server certificate for a public key the requester
// generated (they keep the private key).
func (a *Authority) IssueKey(names []string, pub crypto.PublicKey, validity time.Duration) (*x509.Certificate, error) {
	for _, n := range names {
		if !a.permits(n) {
			return nil, fmt.Errorf("this CA can't sign %q (real internet ending, or outside its namespaces)", n)
		}
	}
	sn, err := serial()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: sn,
		Subject:      pkix.Name{CommonName: names[0]},
		DNSNames:     names,
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(validity),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, a.Cert, pub, a.Key)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// ChainPEM is leaf + intermediates, as a TLS server should send them.
func (a *Authority) ChainPEM(leaf *x509.Certificate) []byte {
	out := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})
	for _, c := range a.Chain {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	return out
}

// Issue signs a server certificate. It refuses names outside the CA's
// constraints itself rather than relying only on clients to reject them.
func (a *Authority) Issue(names []string, validity time.Duration) (*Leaf, error) {
	if len(names) == 0 {
		return nil, errors.New("no names given")
	}
	for _, n := range names {
		if !a.permits(n) {
			return nil, fmt.Errorf("this CA can't sign %q (real internet ending, or outside its namespaces)", n)
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	sn, err := serial()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: sn,
		Subject:      pkix.Name{CommonName: names[0]},
		DNSNames:     names,
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(validity),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, a.Cert, &key.PublicKey, a.Key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &Leaf{Cert: cert, Key: key}, nil
}

func (a *Authority) permits(name string) bool {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	name = strings.TrimPrefix(name, "*.")
	if !strings.Contains(name, ".") {
		return false // never a bare ending
	}
	for _, d := range a.Cert.ExcludedDNSDomains {
		d = strings.ToLower(strings.TrimPrefix(d, "."))
		if name == d || strings.HasSuffix(name, "."+d) {
			return false
		}
	}
	if len(a.Cert.PermittedDNSDomains) == 0 {
		return len(a.Cert.ExcludedDNSDomains) > 0 // open root
	}
	for _, d := range a.Cert.PermittedDNSDomains {
		d = strings.ToLower(strings.TrimPrefix(d, "."))
		if name == d || strings.HasSuffix(name, "."+d) {
			return true
		}
	}
	return false
}

// --- PEM helpers ---

func WriteCert(path string, c *x509.Certificate) error {
	return os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}), 0o644)
}

func WriteKey(path string, k crypto.Signer) error {
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return err
	}
	return os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600)
}

func Load(certPath, keyPath string) (*Authority, error) {
	cb, err := os.ReadFile(certPath)
	if err != nil {
		return nil, err
	}
	kb, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, err
	}
	var certs []*x509.Certificate
	for rest := cb; ; {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, err
		}
		certs = append(certs, c)
	}
	kblk, _ := pem.Decode(kb)
	if len(certs) == 0 || kblk == nil {
		return nil, errors.New("invalid PEM in CA files")
	}
	cert := certs[0]
	var chain []*x509.Certificate
	if !bytesEqual(cert.RawIssuer, cert.RawSubject) {
		chain = certs // an intermediate: send itself (and parents) with leaves
	}
	key, err := x509.ParsePKCS8PrivateKey(kblk.Bytes)
	if err != nil {
		return nil, err
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, errors.New("CA key cannot sign")
	}
	return &Authority{Cert: cert, Key: signer, Chain: chain}, nil
}

func bytesEqual(a, b []byte) bool { return string(a) == string(b) }
