package ca

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// The certificates of the network's own services: relay, root DNS and
// registry. Site owners' certificates are renewed by their own computers.

const (
	renewBefore = 30 * 24 * time.Hour
	// The warning comes well after a renewal should have happened.
	warnBefore = 20 * 24 * time.Hour
)

var rereadEvery = time.Minute // a variable for the tests

// RenewFiles renews the server certificates in dir (*.crt) that this
// issuing CA, or an earlier one of the same network, made and that end
// within 30 days. Names and key stay the same, so only that file changes.
func (a *Authority) RenewFiles(dir string, validity time.Duration) (renewed []string, err error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var errs []error
	for _, e := range entries {
		file := filepath.Join(dir, e.Name())
		if e.IsDir() || !strings.HasSuffix(file, ".crt") {
			continue
		}
		b, err := os.ReadFile(file)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		blk, _ := pem.Decode(b)
		if blk == nil {
			continue
		}
		old, err := x509.ParseCertificate(blk.Bytes)
		if err != nil || old.IsCA || !bytes.Equal(old.RawIssuer, a.Cert.RawSubject) {
			continue
		}
		// A certificate that lasts as long as the CA can't get any longer.
		if time.Until(old.NotAfter) > renewBefore || !a.Cert.NotAfter.After(old.NotAfter) {
			continue
		}
		leaf, err := a.IssueKey(old.DNSNames, old.PublicKey, validity)
		if err == nil {
			err = replaceFile(file, a.ChainPEM(leaf))
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", file, err))
			continue
		}
		renewed = append(renewed, file)
	}
	return renewed, errors.Join(errs...)
}

// replaceFile swaps the content in one step: readers see the old or the new
// certificate, never half of one.
func replaceFile(file string, b []byte) error {
	if err := os.WriteFile(file+".tmp", b, 0o644); err != nil {
		return err
	}
	return os.Rename(file+".tmp", file)
}

// ServeFiles returns a tls.Config.GetCertificate for a certificate and its
// key. It reads the files again once a minute, so a renewed certificate
// needs no restart, and warns in the log when one is about to end.
func ServeFiles(certFile, keyFile string) (func(*tls.ClientHelloInfo) (*tls.Certificate, error), error) {
	cur, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	var mu sync.Mutex
	var said time.Time // last time a problem was logged
	problem := func(f string, args ...any) {
		if time.Since(said) > 24*time.Hour {
			said = time.Now()
			log.Printf(f, args...)
		}
	}
	read := time.Now()
	return func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		mu.Lock()
		defer mu.Unlock()
		if time.Since(read) >= rereadEvery {
			read = time.Now()
			kp, err := tls.LoadX509KeyPair(certFile, keyFile)
			switch {
			case err != nil: // for example only one of the two files was replaced yet
				problem("%s can't be read again, still using the one from before: %v", certFile, err)
			case !kp.Leaf.Equal(cur.Leaf):
				log.Printf("%s was renewed and runs until %s", certFile, kp.Leaf.NotAfter.Format("2006-01-02"))
				cur, said = kp, time.Time{}
			}
			if time.Until(cur.Leaf.NotAfter) < warnBefore {
				problem("%s ends on %s and nothing has renewed it", certFile, cur.Leaf.NotAfter.Format("2006-01-02"))
			}
		}
		kp := cur
		return &kp, nil
	}, nil
}
