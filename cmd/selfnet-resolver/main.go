// selfnet-resolver is the local Selfnet DNS dispatcher.
//
// Selfnet names (default: *.selfnet) are resolved through Selfnet DNS nodes;
// every other name is forwarded unchanged to a conventional provider.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	_ "embed"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"time"

	"os"
	"os/exec"
	"path/filepath"
	"slices"

	"github.com/miekg/dns"

	"selfnet/internal/hostcmd"
	"selfnet/internal/install"
	"selfnet/internal/relay"
	"selfnet/internal/resolver"
	"selfnet/internal/trust"
)

const helpText = `Selfnet — an internet namespace of its own.

  selfnet panel                         open the control panel
  selfnet claim mysite.lige             request a name (or a whole new ending)
  selfnet status mysite.lige            pending / active / rejected / expired
  selfnet serve mysite.lige ./folder    publish a folder once approved
  selfnet claim app.lige -dynamic -purpose "what it is"
  selfnet serve app.lige http://127.0.0.1:3000   publish an app (dynamic sites)

Setup:
  selfnet update                        install the latest version (--check to only look)
  selfnet repair                        check the installation and fix what's broken
  selfnet uninstall                     remove Selfnet completely
  selfnet version
`

// command is what a command line asks for.
func command(args []string) string {
	if len(args) > 1 {
		switch a := args[1]; {
		case slices.Contains([]string{"-h", "-help", "--help"}, a):
			return "help"
		case slices.Contains([]string{"-v", "-version", "--version"}, a):
			return "version"
		case strings.HasPrefix(a, "-"):
			return "run" // just the resolver's flags
		default:
			return a
		}
	}
	switch strings.TrimSuffix(strings.ToLower(filepath.Base(args[0])), ".exe") {
	case "selfnet", "selfnet-host":
		return "help" // typed in a terminal: never start a second resolver
	}
	return "setup" // the downloaded file, started with no arguments
}

func main() {
	cmd := command(os.Args)
	if slices.Contains(hostcmd.Commands, cmd) {
		updateNotice()
		hostcmd.Main("selfnet", os.Args[1:])
		return
	}
	if len(os.Args) > 1 && cmd == os.Args[1] {
		os.Args = append([]string{os.Args[0]}, os.Args[2:]...)
	}
	switch cmd {
	case "setup":
		if runAsService(runResolver) { // services start with no arguments on some setups
			return
		}
		setupCmd(os.Args[1:])
	case "install":
		setupCmd(os.Args[1:])
	case "uninstall-gui": // Settings → Apps → Uninstall on Windows
		uninstallCmd(nil)
	case "uninstall":
		uninstallCmd(os.Args[1:])
	case "repair":
		repairCmd(os.Args[1:])
	case "update":
		updateCmd(os.Args[1:])
	case "version":
		fmt.Println("selfnet", version)
	case "run":
		if !runAsService(runResolver) {
			runResolver()
		}
	case "panel":
		openPanel()
	case "help":
		updateNotice()
		fmt.Print(helpText)
	case "sync-dns":
		// Run as root by the selfnet-dns-sync timer: copy the running
		// resolver's endings into the OS DNS routing.
		// The answer is untrusted (any local program can listen on the
		// port while the resolver is down); SyncDNS keeps only valid
		// Selfnet endings.
		// A resolver that just started may not have heard from the registry
		// yet. Give it a moment, and until then don't drop any ending.
		var endings []string
		var synced bool
		var err error
		for i := 0; i < 30 && !synced; i++ {
			if i > 0 {
				time.Sleep(time.Second)
			}
			endings, synced, err = runningEndings()
		}
		check(err)
		check(install.SyncDNS(endings, synced, os.Stdout))
	default:
		fmt.Fprint(os.Stderr, helpText)
		os.Exit(2)
	}
}

// runningEndings asks the running resolver which endings it routes, and
// whether it has heard from the registry since it started.
func runningEndings() (endings []string, synced bool, err error) {
	c := http.Client{Timeout: 10 * time.Second}
	resp, err := c.Get("http://127.0.0.1:5380/status")
	if err != nil {
		return nil, false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, false, fmt.Errorf("resolver status: %s", resp.Status)
	}
	var st struct {
		Namespaces []string `json:"namespaces"`
		LastSync   string   `json:"last_sync"`
	}
	err = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&st)
	return st.Namespaces, st.LastSync != "", err
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "selfnet-resolver:", err)
		os.Exit(1)
	}
}

func runResolver() {
	listen := flag.String("listen", "127.0.0.1:5354", "DNS listen address (UDP and TCP)")
	namespaces := flag.String("namespaces", strings.Join(trust.Namespaces(), ","), "comma-separated Selfnet namespaces")
	nodes := flag.String("selfnet-nodes", trust.Nodes(),
		"comma-separated Selfnet DNS nodes: tls://host:port#name (DoT, verified against the Selfnet root) or host:port (plain, testing only)")
	upstream := flag.String("upstream", "https://cloudflare-dns.com/dns-query",
		"conventional DNS: https://... (DoH), tls://host:853 (DoT) or udp://host:53")
	relayURL := flag.String("relay", trust.Relay(),
		"Selfnet relay reached over QUIC: quic://host:port#name ('' = connect to sites directly)")
	fwdIP := flag.String("forward-ip", "127.53.0.1", "local address of the tunnel forwarder")
	fwdHTTPS := flag.String("forward-https-port", "443", "forwarder HTTPS port")
	fwdDoT := flag.String("forward-dot-port", "853", "forwarder DNS-over-TLS port (to ns1.selfnet)")
	control := flag.String("control", "127.0.0.1:5380", "local status/control HTTP address ('' to disable)")
	systemDNS := flag.String("system-dns", "",
		"resolv.conf listing the system's own DNS servers: while there is one, names outside Selfnet are refused, not forwarded")
	flag.Parse()

	up, err := parseUpstream(*upstream)
	if err != nil {
		log.Fatal(err)
	}
	fo := &resolver.Failover{Cooldown: 30 * time.Second}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(trust.RootPEM) {
		log.Fatal("built-in Selfnet root is invalid")
	}
	for _, n := range splitList(*nodes) {
		fo.Nodes = append(fo.Nodes, nodeClient(n, pool))
	}
	if len(fo.Nodes) == 0 {
		log.Fatal("at least one -selfnet-nodes entry is required")
	}
	builtin := splitList(*namespaces)
	r := resolver.New(append(loadEndings(endingsFile()), builtin...), fo, up)
	if *systemDNS != "" {
		own, _, _ := net.SplitHostPort(*listen)
		r.RefuseOthers = func() bool { return otherDNS(*systemDNS, own) }
	}

	if *relayURL != "" {
		rest, ok := strings.CutPrefix(*relayURL, "quic://")
		if !ok {
			log.Fatalf("-relay must start with quic://")
		}
		addr, name, _ := strings.Cut(rest, "#")
		if name == "" {
			name = "relay.selfnet"
		}
		f := &relay.Forwarder{Addr: addr, TLS: &tls.Config{RootCAs: pool, ServerName: name, MinVersion: tls.VersionTLS13}}
		hl, err := net.Listen("tcp", net.JoinHostPort(*fwdIP, *fwdHTTPS))
		if err != nil {
			log.Fatalf("forwarder: %v", err)
		}
		dl, err := net.Listen("tcp", net.JoinHostPort(*fwdIP, *fwdDoT))
		if err != nil {
			log.Fatalf("forwarder: %v", err)
		}
		go func() { log.Fatal(f.ServeTLS(hl)) }()
		go func() { log.Fatal(f.ServeFixed(dl, "ns1.selfnet")) }()
		r.LocalIP = net.ParseIP(*fwdIP).To4()
		log.Printf("forwarder: %s -> relay %s over QUIC", hl.Addr(), addr)
		go syncEndings(r, f, pool, builtin, endingsFile())
	}

	errc := make(chan error, 3)
	for _, n := range []string{"udp", "tcp"} {
		srv := &dns.Server{Addr: *listen, Net: n, Handler: r}
		go func() { errc <- srv.ListenAndServe() }()
	}
	if *control != "" {
		go watchReleases()
		go func() { errc <- http.ListenAndServe(*control, controlAPI(r, *upstream, *nodes, *control)) }()
	}
	log.Printf("selfnet-resolver: DNS on %s, namespaces %v, nodes %s, upstream %s",
		*listen, r.Namespaces(), *nodes, *upstream)
	log.Fatal(<-errc)
}

func parseUpstream(u string) (resolver.Exchanger, error) {
	switch {
	case strings.HasPrefix(u, "https://"):
		return resolver.NewDoHClient(u, 5*time.Second), nil
	case strings.HasPrefix(u, "tls://"):
		return resolver.NewDNSClient(strings.TrimPrefix(u, "tls://"), "tcp-tls", 5*time.Second), nil
	case strings.HasPrefix(u, "udp://"):
		return resolver.NewDNSClient(strings.TrimPrefix(u, "udp://"), "udp", 5*time.Second), nil
	}
	return nil, fmt.Errorf("unsupported upstream %q (use https://, tls:// or udp://)", u)
}

// otherDNS reports whether a resolv.conf names a DNS server besides own.
func otherDNS(file, own string) bool {
	c, err := dns.ClientConfigFromFile(file)
	return err == nil && slices.ContainsFunc(c.Servers, func(s string) bool { return s != own })
}

// nodeClient builds a client for one Selfnet node. DoT nodes must present
// a certificate from the Selfnet root (system CAs are NOT trusted here).
func nodeClient(spec string, pool *x509.CertPool) resolver.Exchanger {
	if rest, ok := strings.CutPrefix(spec, "tls://"); ok {
		addr, name, _ := strings.Cut(rest, "#")
		if name == "" {
			name = "ns1.selfnet"
		}
		cfg := &tls.Config{RootCAs: pool, ServerName: name, MinVersion: tls.VersionTLS12}
		return resolver.NewDoTClient(addr, cfg, 3*time.Second)
	}
	return resolver.NewDNSClient(strings.TrimPrefix(spec, "udp://"), "udp", 2*time.Second)
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// controlAPI is bound to localhost only: the control panel and status API.
// Requests must name this address in Host (no DNS rebinding), and changes
// need the X-Selfnet header, which other websites can't send without a
// CORS preflight that we never approve.
func controlAPI(r *resolver.Resolver, upstream, nodes, addr string) http.Handler {
	mux := http.NewServeMux()
	status := func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		last, serr := syncState()
		m := map[string]any{
			"enabled": r.Enabled(), "namespaces": r.Namespaces(),
			"selfnet_nodes": splitList(nodes), "upstream": upstream, "version": version,
			"sync_error": serr, "update": availableUpdate(),
		}
		if !last.IsZero() {
			m["last_sync"] = last
		}
		_ = json.NewEncoder(w).Encode(m)
	}
	mux.HandleFunc("GET /status", status)
	mux.HandleFunc("POST /enable", func(w http.ResponseWriter, q *http.Request) { r.SetEnabled(true); status(w, q) })
	mux.HandleFunc("POST /disable", func(w http.ResponseWriter, q *http.Request) { r.SetEnabled(false); status(w, q) })
	mux.HandleFunc("GET /{$}", asset("text/html; charset=utf-8", panelHTML))
	mux.HandleFunc("GET /panel.js", asset("text/javascript; charset=utf-8", panelJS))
	mux.HandleFunc("GET /panel.css", asset("text/css; charset=utf-8", panelCSS))
	_, port, _ := net.SplitHostPort(addr)
	allowed := map[string]bool{addr: true, "127.0.0.1:" + port: true, "localhost:" + port: true}
	return http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if !allowed[q.Host] {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if q.Method != http.MethodGet && q.Header.Get("X-Selfnet") != "1" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Security-Policy", "default-src 'self'; object-src 'none'; frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		mux.ServeHTTP(w, q)
	})
}

//go:embed panel.html
var panelHTML []byte

//go:embed panel.js
var panelJS []byte

//go:embed panel.css
var panelCSS []byte

func asset(ct string, b []byte) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", ct)
		w.Write(b)
	}
}

// version is set at build time (scripts/release.sh).
var version = "dev"

var (
	syncMu   sync.Mutex
	syncLast time.Time
	syncErr  string
)

func setSync(err error) {
	syncMu.Lock()
	defer syncMu.Unlock()
	if err != nil {
		syncErr = err.Error()
		return
	}
	syncLast, syncErr = time.Now(), ""
}

func syncState() (time.Time, string) {
	syncMu.Lock()
	defer syncMu.Unlock()
	return syncLast, syncErr
}

// loadEndings returns the endings saved the last time the registry
// answered. Without them, a restarted resolver would take names under an
// approved ending for ordinary ones and ask the normal DNS provider.
func loadEndings(file string) []string {
	var list []string
	if b, err := os.ReadFile(file); err == nil {
		_ = json.Unmarshal(b, &list)
	}
	return list
}

func saveEndings(file string, list []string) error {
	if file == "" {
		return nil
	}
	b, err := json.Marshal(list)
	if err != nil {
		return err
	}
	if err := os.WriteFile(file+".tmp", b, 0o600); err != nil {
		return err
	}
	return os.Rename(file+".tmp", file)
}

// syncEndings keeps the routed endings in step with the registry, so new
// Selfnet endings work without reinstalling. It also merges IANA's latest
// list of real endings: those are never routed, whatever the registry says.
// The registry's list is saved in file, for the next start.
func syncEndings(r *resolver.Resolver, f *relay.Forwarder, pool *x509.CertPool, builtin []string, file string) {
	reg := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{
		DialContext:     func(context.Context, string, string) (net.Conn, error) { return f.DialName("registry.selfnet") },
		TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "registry.selfnet", MinVersion: tls.VersionTLS12},
	}}
	var lastIANA time.Time
	applied := false // saved, and on Windows routed, since we started
	for wait := 3 * time.Second; ; time.Sleep(wait) {
		if time.Since(lastIANA) > 24*time.Hour {
			if n, err := updateReal(); err == nil {
				lastIANA = time.Now()
				if n > 0 {
					log.Printf("endings: %d new real internet endings from IANA", n)
				}
			}
		}
		list, err := fetchEndings(reg)
		if err != nil {
			setSync(err)
			log.Printf("endings: %v (keeping %v)", err, r.Namespaces())
			wait = time.Minute
			continue
		}
		before := strings.Join(r.Namespaces(), ",")
		r.SetNamespaces(append(append([]string(nil), builtin...), list...))
		setSync(nil)
		if now := strings.Join(r.Namespaces(), ","); now != before {
			log.Printf("endings: now routing %s", now)
			applied = false
		}
		if !applied {
			applied = true
			if err := saveEndings(file, trust.CleanEndings(list)); err != nil {
				log.Printf("endings: %v", err)
				applied = false
			}
			// On Linux the selfnet-dns-sync timer does this, as root.
			if runtime.GOOS == "windows" && install.Installed() {
				if err := install.SyncDNS(r.Namespaces(), true, io.Discard); err != nil {
					log.Printf("endings: NRPT: %v", err)
					applied = false
				}
			}
		}
		wait = 10 * time.Minute
	}
}

func fetchEndings(c *http.Client) ([]string, error) {
	resp, err := c.Get("https://registry.selfnet/v1/endings")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("registry: %s", resp.Status)
	}
	var list []string
	err = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&list)
	return list, err
}

func updateReal() (int, error) {
	c := &http.Client{Timeout: 30 * time.Second}
	resp, err := c.Get("https://data.iana.org/TLD/tlds-alpha-by-domain.txt")
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil || resp.StatusCode != 200 || len(b) < 5000 {
		return 0, fmt.Errorf("IANA list unavailable")
	}
	return trust.AddReal(string(b)), nil
}

const panelURL = "http://127.0.0.1:5380/"

func openPanel() {
	var c *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		c = exec.Command("rundll32", "url.dll,FileProtocolHandler", panelURL)
	case "darwin":
		c = exec.Command("open", panelURL)
	default:
		c = exec.Command("xdg-open", panelURL)
	}
	if c.Start() != nil {
		fmt.Println("Open", panelURL, "in your browser.")
	}
}
