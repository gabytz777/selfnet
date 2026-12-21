// selfnet-resolver is the local Selfnet DNS dispatcher.
//
// Selfnet names (default: *.selfnet) are resolved through Selfnet DNS nodes;
// every other name is forwarded unchanged to a conventional provider.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"runtime"
	"strings"
	"time"

	"os"

	"github.com/miekg/dns"

	"selfnet/internal/install"
	"selfnet/internal/relay"
	"selfnet/internal/resolver"
	"selfnet/internal/trust"
)


func main() {
	cmd := defaultCommand()
	if len(os.Args) > 1 && strings.HasPrefix(os.Args[1], "-") {
		cmd = "run"
	}
	if len(os.Args) > 1 && !strings.HasPrefix(os.Args[1], "-") {
		cmd = os.Args[1]
		os.Args = append([]string{os.Args[0]}, os.Args[2:]...)
	}
	switch cmd {
	case "setup":
		if runAsService(runResolver) { // services start with no arguments on some setups
			return
		}
		setup()
	case "uninstall-gui":
		uninstallGUI(true)
	case "run":
		if !runAsService(runResolver) {
			runResolver()
		}
	case "install":
		check(install.Install(trust.RootPEM, trust.Namespaces(), os.Stdout))
		fmt.Println("Selfnet installed. Restart your browser and open https://hello.selfnet")
	case "uninstall":
		check(install.Uninstall(os.Stdout))
	case "sync-dns":
		// Run as root by the selfnet-dns-sync timer: copy the running
		// resolver's endings into the OS DNS routing.
		resp, err := http.Get("http://127.0.0.1:5380/status")
		check(err)
		var st struct {
			Namespaces []string `json:"namespaces"`
		}
		check(json.NewDecoder(resp.Body).Decode(&st))
		resp.Body.Close()
		check(install.SyncDNS(st.Namespaces, os.Stdout))
	default:
		fmt.Fprintln(os.Stderr, "usage: selfnet-resolver [run [flags] | install | uninstall]")
		os.Exit(2)
	}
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
	r := resolver.New(splitList(*namespaces), fo, up)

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
		go syncEndings(r, f, pool, splitList(*namespaces))
	}

	errc := make(chan error, 3)
	for _, n := range []string{"udp", "tcp"} {
		srv := &dns.Server{Addr: *listen, Net: n, Handler: r}
		go func() { errc <- srv.ListenAndServe() }()
	}
	if *control != "" {
		go func() { errc <- http.ListenAndServe(*control, controlAPI(r, *upstream, *nodes)) }()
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

// controlAPI is bound to localhost only; the future GUI talks to it.
func controlAPI(r *resolver.Resolver, upstream, nodes string) http.Handler {
	mux := http.NewServeMux()
	status := func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"enabled": r.Enabled(), "namespaces": r.Namespaces(),
			"selfnet_nodes": splitList(nodes), "upstream": upstream,
		})
	}
	mux.HandleFunc("GET /status", status)
	mux.HandleFunc("POST /enable", func(w http.ResponseWriter, q *http.Request) { r.SetEnabled(true); status(w, q) })
	mux.HandleFunc("POST /disable", func(w http.ResponseWriter, q *http.Request) { r.SetEnabled(false); status(w, q) })
	return mux
}

// syncEndings keeps the routed endings in step with the registry, so new
// Selfnet endings work without reinstalling. It also merges IANA's latest
// list of real endings: those are never routed, whatever the registry says.
func syncEndings(r *resolver.Resolver, f *relay.Forwarder, pool *x509.CertPool, builtin []string) {
	reg := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{
		DialContext:     func(context.Context, string, string) (net.Conn, error) { return f.DialName("registry.selfnet") },
		TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "registry.selfnet", MinVersion: tls.VersionTLS12},
	}}
	var lastIANA time.Time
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
			log.Printf("endings: %v (keeping %v)", err, r.Namespaces())
			wait = time.Minute
			continue
		}
		before := strings.Join(r.Namespaces(), ",")
		r.SetNamespaces(append(append([]string(nil), builtin...), list...))
		if now := strings.Join(r.Namespaces(), ","); now != before {
			log.Printf("endings: now routing %s", now)
			if runtime.GOOS == "windows" && install.Installed() {
				if err := install.SyncDNS(r.Namespaces(), io.Discard); err != nil {
					log.Printf("endings: NRPT: %v", err)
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
