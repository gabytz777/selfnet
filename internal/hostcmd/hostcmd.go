// Package hostcmd is everything a site owner needs (the "selfnet" and
// "selfnet-host" commands):
//
//	claim mysite.lige [-purpose "..."] [-dynamic]   ask the registry for a name
//	claim myending                                  ask for a whole new ending
//	status mysite.lige                              pending / active / rejected / expired
//	describe mysite.lige -purpose "..." [-dynamic]  say what the site hosts
//	serve mysite.lige ./site                        publish a folder
//	serve mysite.lige http://127.0.0.1:3000         publish an app (dynamic sites)
//	    -sub play=./other                           + play.mysite.lige
//
// Your owner key lives in ~/.config/selfnet/owner.key. Back it up: it IS
// your ownership of the name. Only outgoing UDP is needed, so it works
// behind CGNAT, on a home connection, even on a phone hotspot.
package hostcmd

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
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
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

// Commands lists the subcommands Main handles.
var Commands = []string{"claim", "status", "describe", "serve"}

var prog = "selfnet-host"

// Main runs a site-owner command; args start with the subcommand.
func Main(program string, args []string) {
	prog = program
	if len(args) == 0 || !slices.Contains(Commands, args[0]) {
		usage()
	}
	cmd := args[0]
	flags := flag.NewFlagSet(cmd, flag.ExitOnError)
	flags.Usage = func() {
		fmt.Fprint(os.Stderr, usageText()+"options:\n")
		flags.PrintDefaults()
	}
	purpose := flags.String("purpose", "", "what the site will host (required for -dynamic)")
	dynamic := flags.Bool("dynamic", false, "the site will run an app, not just files (needs admin approval)")
	cfgDir := flags.String("config", defaultConfig(), "where your owner key and site certificates live")
	relayURL := flags.String("relay", trust.Relay(), "relay (quic://host:port#name)")
	subs := subFlag{}
	flags.Var(subs, "sub", "extra subdomain: label=./folder (repeatable)")
	// Accept flags before, between and after the name and the folder.
	var pos []string
	for args := args[1:]; ; {
		_ = flags.Parse(args)
		if flags.NArg() == 0 {
			break
		}
		pos, args = append(pos, flags.Arg(0)), flags.Args()[1:]
	}
	if len(pos) == 0 {
		usage()
	}
	name, pos := strings.ToLower(strings.TrimSuffix(pos[0], ".")), pos[1:]

	h := &host{cfg: *cfgDir, name: name, purpose: *purpose, dynamic: *dynamic}
	h.init(*relayURL)
	switch cmd {
	case "claim":
		if *dynamic && strings.TrimSpace(*purpose) == "" {
			fail("say what the app will be: %s claim %s -dynamic -purpose \"a chat server for my friends\"", prog, name)
		}
		r := h.call("claim", "")
		fmt.Println(r.Message)
		fmt.Printf("\nYour owner key: %s\nBack it up — whoever has it owns %s.\n", filepath.Join(h.cfg, "owner.key"), name)
	case "status":
		r := h.call("status", "")
		fmt.Printf("%s: %s", name, r.Status)
		if r.Status == registry.Expired {
			fmt.Printf(" (since %s; claim it again to get it back)", r.Expires.Format("2006-01-02"))
		} else if !r.Expires.IsZero() && strings.Contains(name, ".") {
			fmt.Printf(" (until %s)", r.Expires.Format("2006-01-02"))
		}
		if r.Message != "" {
			fmt.Printf(" — %s", r.Message)
		}
		fmt.Println()
		switch {
		case r.Dynamic:
			fmt.Println("dynamic: yes (can serve an app)")
		case r.DynamicRequested:
			fmt.Println("dynamic: waiting for admin approval")
		case strings.Contains(name, "."):
			fmt.Printf("dynamic: no (files only; ask with: %s describe %s -dynamic -purpose \"...\")\n", prog, name)
		}
		if r.Purpose != "" {
			fmt.Println("hosts:", r.Purpose)
		}
	case "describe":
		if strings.TrimSpace(*purpose) == "" {
			fail("say what the site hosts: %s describe %s -purpose \"my blog\" [-dynamic]", prog, name)
		}
		fmt.Println(h.call("describe", "").Message)
	case "serve":
		if !strings.Contains(name, ".") {
			fail("%s is an ending, not a site: claim a name under it, e.g. mysite.%s", name, name)
		}
		if len(pos) < 1 {
			fail("give the folder (or app address) to publish: %s serve %s ./site", prog, name)
		}
		h.serve(pos[0], subs)
	}
}

func usageText() string {
	return fmt.Sprintf(`usage:
  %[1]s claim NAME [-purpose "what it hosts"] [-dynamic]   request a name (or a new ENDING)
  %[1]s status NAME
  %[1]s describe NAME -purpose "what it hosts" [-dynamic]
  %[1]s serve NAME ./folder | http://127.0.0.1:PORT [-sub label=./folder|URL]
`, prog)
}

func usage() {
	fmt.Fprint(os.Stderr, usageText())
	os.Exit(2)
}

func fail(f string, a ...any) {
	fmt.Fprintf(os.Stderr, prog+": "+f+"\n", a...)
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
	purpose   string
	dynamic   bool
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
	var err error
	if h.key, err = ownerKey(filepath.Join(h.cfg, "owner.key")); err != nil {
		fail("your owner key: %v", err)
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

// ownerKey reads the owner key, or makes one if there is none. A key that
// is there but can't be read is never replaced: it owns the names.
func ownerKey(file string) (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(file)
	if err == nil {
		seed, err := hex.DecodeString(strings.TrimSpace(string(b)))
		if err != nil || len(seed) != ed25519.SeedSize {
			return nil, fmt.Errorf("%s is damaged", file)
		}
		return ed25519.NewKeyFromSeed(seed), nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	_, err = f.WriteString(hex.EncodeToString(key.Seed()) + "\n")
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(file)
		return nil, err
	}
	fmt.Println("Created your owner key:", file)
	return key, nil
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
	if kind == "claim" || kind == "describe" {
		req.Purpose, req.Dynamic = strings.TrimSpace(h.purpose), h.dynamic
	}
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
	apps := false
	for _, d := range append([]string{dir}, values(subs)...) {
		if isApp(d) {
			apps = true
			continue
		}
		if st, err := os.Stat(d); err != nil || !st.IsDir() {
			fail("%s is not a folder (or an app address like http://127.0.0.1:3000)", d)
		}
	}
	st := h.call("status", "")
	if st.Status == registry.Expired {
		fail("%s expired on %s; claim it again: %s claim %s", h.name, st.Expires.Format("2006-01-02"), prog, h.name)
	}
	if st.Status != registry.Active {
		fail("%s is %s — it must be approved first (%s status %s)", h.name, st.Status, prog, h.name)
	}
	if apps && !st.Dynamic {
		fail("%s is approved for files only. To run an app, say what it is and wait for approval:\n  %s describe %s -dynamic -purpose \"what the app does\"", h.name, prog, h.name)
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

	root := target(dir)
	subH := map[string]http.Handler{}
	for label, d := range subs {
		subH[label+"."+h.name] = target(d)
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

func isApp(t string) bool {
	return strings.HasPrefix(t, "http://") || strings.HasPrefix(t, "https://")
}

// target serves a folder, or forwards to a local app (dynamic sites).
// The app sees the visitor's Host and X-Forwarded-Proto: https.
func target(t string) http.Handler {
	if !isApp(t) {
		return folder(t)
	}
	u, err := url.Parse(t)
	if err != nil || u.Host == "" {
		fail("bad app address %q", t)
	}
	return &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(u)
			pr.Out.Host = pr.In.Host
			pr.SetXForwarded()
		},
		Transport: &http.Transport{
			// An app on this machine may use a self-signed certificate.
			TLSClientConfig: &tls.Config{InsecureSkipVerify: isLoopback(u.Hostname())},
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			log.Printf("app %s: %v", t, err)
			http.Error(w, "The site's app isn't responding right now.", http.StatusBadGateway)
		},
	}
}

// folder serves the files in dir, but never hidden files or folders
// (.git, .env, ...; .well-known is allowed) and never anything a symlink
// points to outside dir, so "serve mysite.lige ." in a project folder
// doesn't publish the project's secrets.
//
// It opens dir again for every request: site generators delete and
// recreate their output folder, and an open one would stay on the old one.
func folder(dir string) http.Handler {
	dir, err := filepath.Abs(dir)
	if err != nil {
		fail("%v", err)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if slices.ContainsFunc(strings.Split(r.URL.Path, "/"), hidden) ||
			runtime.GOOS == "windows" && shortName.MatchString(r.URL.Path) {
			http.NotFound(w, r)
			return
		}
		root, err := os.OpenRoot(dir)
		if err != nil {
			log.Printf("%v", err)
			http.Error(w, "The site's files aren't available right now.", http.StatusServiceUnavailable)
			return
		}
		defer root.Close()
		http.FileServerFS(listing{root.FS()}).ServeHTTP(w, r)
	})
}

func hidden(name string) bool {
	return strings.HasPrefix(name, ".") && name != ".well-known"
}

// shortName finds the second name Windows gives files: .git is also GIT~1.
var shortName = regexp.MustCompile(`~[0-9]`)

// listing leaves hidden names out of the page shown for a folder without
// an index.html.
type listing struct{ fs.FS }

func (l listing) Open(name string) (fs.File, error) {
	f, err := l.FS.Open(name)
	if err != nil {
		return nil, err
	}
	if st, err := f.Stat(); err == nil && st.IsDir() {
		if d, ok := f.(fs.ReadDirFile); ok {
			return listedDir{d}, nil
		}
	}
	return f, nil
}

type listedDir struct{ fs.ReadDirFile }

func (d listedDir) ReadDir(n int) ([]fs.DirEntry, error) {
	list, err := d.ReadDirFile.ReadDir(n)
	return slices.DeleteFunc(list, func(e fs.DirEntry) bool { return hidden(e.Name()) }), err
}

func isLoopback(h string) bool {
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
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
