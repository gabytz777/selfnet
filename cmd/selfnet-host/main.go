// selfnet-host is everything a site owner needs:
//
//	selfnet-host claim mysite.selfnet          # ask the registry for a name
//	selfnet-host status mysite.selfnet         # pending / active / rejected
//	selfnet-host serve mysite.selfnet ./site   # publish a folder (after approval)
//	    -sub play=./other                      #   + play.mysite.selfnet
//	selfnet-host claim myending                # ask for a whole new ending
//
// Your owner key lives in ~/.config/selfnet/owner.key. Back it up: it IS
// your ownership of the name. Only outgoing UDP is needed, so it works
// behind CGNAT, on a home connection, even on a phone hotspot.
package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"selfnet/internal/registry"
	"selfnet/internal/relay"
	"selfnet/internal/trust"
)

type subFlag map[string]string

func (s subFlag) String() string { return "" }
func (s subFlag) Set(v string) error {
	k, d, ok := strings.Cut(v, "=")
	if !ok || k == "" || d == "" {
		return errors.New("use -sub label=./folder")
	}
	s[strings.ToLower(k)] = d
	return nil
}

func main() {
	if len(os.Args) < 3 {
		usage()
	}
	cmd, name := os.Args[1], strings.ToLower(strings.TrimSuffix(os.Args[2], "."))
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	cfgDir := fs.String("config", defaultConfig(), "where your owner key and site certificates live")
	relayURL := fs.String("relay", trust.Relay(), "relay (quic://host:port#name)")
	subs := subFlag{}
	fs.Var(subs, "sub", "extra subdomain: label=./folder (repeatable)")
	// Accept flags before or after the folder argument.
	var pos []string
	for args := os.Args[3:]; ; {
		_ = fs.Parse(args)
		if fs.NArg() == 0 {
			break
		}
		pos, args = append(pos, fs.Arg(0)), fs.Args()[1:]
	}

	h := &host{cfg: *cfgDir, name: name}
	h.init(*relayURL)
	switch cmd {
	case "claim":
		r := h.call("claim", "")
		fmt.Println(r.Message)
		fmt.Printf("\nYour owner key: %s\nBack it up — whoever has it owns %s.\n", filepath.Join(h.cfg, "owner.key"), name)
	case "status":
		r := h.call("status", "")
		fmt.Printf("%s: %s", name, r.Status)
		if !r.Expires.IsZero() && strings.Contains(name, ".") {
			fmt.Printf(" (until %s)", r.Expires.Format("2006-01-02"))
		}
		if r.Message != "" {
			fmt.Printf(" — %s", r.Message)
		}
		fmt.Println()
	case "serve":
		if !strings.Contains(name, ".") {
			fail("%s is an ending, not a site: claim a name under it, e.g. mysite.%s", name, name)
		}
		if len(pos) < 1 {
			fail("give the folder to publish: selfnet-host serve %s ./site", name)
		}
		h.serve(pos[0], subs)
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: selfnet-host claim|status NAME (or ENDING)  |  selfnet-host serve NAME ./folder [-sub label=./folder]")
	os.Exit(2)
}

func fail(f string, a ...any) {
	fmt.Fprintf(os.Stderr, "selfnet-host: "+f+"\n", a...)
	os.Exit(1)
}

func defaultConfig() string {
	d, err := os.UserConfigDir()
	if err != nil {
		d = "."
	}
	return filepath.Join(d, "selfnet")
}

type host struct {
	cfg, name string
	key       ed25519.PrivateKey
	pool      *x509.CertPool
	fwd       *relay.Forwarder
	relayAddr string
	client    *http.Client
}

func (h *host) init(relayURL string) {
	if err := os.MkdirAll(h.cfg, 0o700); err != nil {
		fail("%v", err)
	}
	kp := filepath.Join(h.cfg, "owner.key")
	if b, err := os.ReadFile(kp); err == nil {
		seed, err := hex.DecodeString(strings.TrimSpace(string(b)))
		if err != nil || len(seed) != ed25519.SeedSize {
			fail("%s is damaged", kp)
		}
		h.key = ed25519.NewKeyFromSeed(seed)
	} else {
		_, h.key, _ = ed25519.GenerateKey(rand.Reader)
		if err := os.WriteFile(kp, []byte(hex.EncodeToString(h.key.Seed())+"\n"), 0o600); err != nil {
			fail("%v", err)
		}
		fmt.Println("Created your owner key:", kp)
	}
	h.pool = x509.NewCertPool()
	h.pool.AppendCertsFromPEM(trust.RootPEM)
	rest, _ := strings.CutPrefix(relayURL, "quic://")
	addr, rname, _ := strings.Cut(rest, "#")
	if rname == "" {
		rname = "relay.selfnet"
	}
	h.relayAddr = addr
	h.fwd = &relay.Forwarder{Addr: addr, TLS: &tls.Config{RootCAs: h.pool, ServerName: rname, MinVersion: tls.VersionTLS13}}
	h.client = &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: h.pool, ServerName: "registry.selfnet"},
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			return h.fwd.DialName("registry.selfnet")
		},
	}}
}

// call sends a signed request to registry.selfnet through the relay.
func (h *host) call(kind, csr string) registry.Response {
	r, err := h.try(kind, csr)
	if err != nil {
		fail("%v", err)
	}
	return r
}

func (h *host) try(kind, csr string) (registry.Response, error) {
	req := registry.Request{Kind: kind, Name: h.name, CSR: csr}
	req.Sign(h.key)
	body, _ := json.Marshal(req)
	resp, err := h.client.Post("https://registry.selfnet/v1/request", "application/json", bytes.NewReader(body))
	if err != nil {
		return registry.Response{}, fmt.Errorf("cannot reach the registry: %w", err)
	}
	defer resp.Body.Close()
	var r registry.Response
	if err := json.NewDecoder(resp.Body).Decode(&r); err != nil {
		return r, fmt.Errorf("registry sent a bad reply (HTTP %d)", resp.StatusCode)
	}
	if r.Error != "" {
		return r, errors.New(r.Error)
	}
	return r, nil
}

// --- serving ---

type certStore struct {
	mu   sync.RWMutex
	cert *tls.Certificate
}

func (c *certStore) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cert, nil
}

func (h *host) serve(dir string, subs subFlag) {
	for _, d := range append([]string{dir}, values(subs)...) {
		if st, err := os.Stat(d); err != nil || !st.IsDir() {
			fail("%s is not a folder", d)
		}
	}
	st := h.call("status", "")
	if st.Status != registry.Active {
		fail("%s is %s — it must be approved first (selfnet-host status %s)", h.name, st.Status, h.name)
	}
	cs := &certStore{}
	if err := h.renew(cs, true); err != nil {
		fail("%v", err)
	}
	go func() {
		for range time.Tick(12 * time.Hour) {
			if err := h.renew(cs, false); err != nil {
				log.Printf("renew: %v (will retry)", err)
			}
		}
	}()

	root := http.FileServer(http.Dir(dir))
	subH := map[string]http.Handler{}
	for label, d := range subs {
		subH[label+"."+h.name] = http.FileServer(http.Dir(d))
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		host := strings.ToLower(strings.Split(r.Host, ":")[0])
		if s, ok := subH[host]; ok {
			s.ServeHTTP(w, r)
			return
		}
		if host != h.name {
			http.NotFound(w, r)
			return
		}
		root.ServeHTTP(w, r)
	})
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{GetCertificate: cs.get, MinVersion: tls.VersionTLS12})
	if err != nil {
		fail("%v", err)
	}
	go (&http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second}).Serve(ln)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	agent := &relay.Agent{RelayAddr: h.relayAddr, TLS: h.fwd.TLS, Token: st.Token,
		Names: []string{h.name}, Backend: ln.Addr().String(), QUIC: true}
	fmt.Printf("Serving %s from %s", h.name, dir)
	for l, d := range subs {
		fmt.Printf(", %s.%s from %s", l, h.name, d)
	}
	fmt.Println("\nOpen https://" + h.name + " on any device with Selfnet. Ctrl-C to stop.")
	_ = agent.Run(ctx)
}

func values(m map[string]string) []string {
	var v []string
	for _, x := range m {
		v = append(v, x)
	}
	return v
}

// trusted reports whether a certificate chains to the current Selfnet
// root (it may not after the network rotates its root).
func (h *host) trusted(kp tls.Certificate) bool {
	leaf, err := x509.ParseCertificate(kp.Certificate[0])
	if err != nil {
		return false
	}
	inter := x509.NewCertPool()
	for _, c := range kp.Certificate[1:] {
		if ic, err := x509.ParseCertificate(c); err == nil {
			inter.AddCert(ic)
		}
	}
	_, err = leaf.Verify(x509.VerifyOptions{DNSName: h.name, Roots: h.pool, Intermediates: inter})
	return err == nil
}

// renew gets a new certificate when there is none, it expires within 30
// days, or it no longer chains to the current root. Each renewal also extends the name's registration.
func (h *host) renew(cs *certStore, first bool) error {
	sdir := filepath.Join(h.cfg, "sites", h.name)
	os.MkdirAll(sdir, 0o700)
	crtP, keyP := filepath.Join(sdir, "tls.crt"), filepath.Join(sdir, "tls.key")
	if kp, err := tls.LoadX509KeyPair(crtP, keyP); err == nil {
		if leaf, err := x509.ParseCertificate(kp.Certificate[0]); err == nil && time.Until(leaf.NotAfter) > 30*24*time.Hour && h.trusted(kp) {
			if first {
				cs.mu.Lock()
				cs.cert = &kp
				cs.mu.Unlock()
			}
			return nil
		}
	}
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	names := []string{h.name, "*." + h.name}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: h.name}, DNSNames: names}, k)
	if err != nil {
		return err
	}
	r, err := h.try("cert", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})))
	if err != nil {
		return fmt.Errorf("certificate: %w", err)
	}
	kder, _ := x509.MarshalPKCS8PrivateKey(k)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder})
	if err := os.WriteFile(keyP, keyPEM, 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(crtP, []byte(r.Cert), 0o644); err != nil {
		return err
	}
	kp, err := tls.X509KeyPair([]byte(r.Cert), keyPEM)
	if err != nil {
		return err
	}
	cs.mu.Lock()
	cs.cert = &kp
	cs.mu.Unlock()
	log.Printf("certificate for %s and *.%s renewed", h.name, h.name)
	return nil
}
