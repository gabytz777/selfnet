// selfnet-relay forwards HTTPS for Selfnet sites behind NAT/CGNAT.
// It reads SNI only and never decrypts site traffic.
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"flag"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go"

	"selfnet/internal/relay"
)

func main() {
	// QUIC (UDP) carries everything: visitors' resolvers and site agents.
	// The TCP listeners are optional extras for direct-network setups.
	public := flag.String("public", "", "optional: plain HTTPS passthrough for browsers on TCP, e.g. :443")
	agents := flag.String("agents", "", "optional: TCP/TLS port for agents, e.g. :7443")
	cert := flag.String("cert", "relay.crt", "relay certificate for the agent port (Selfnet CA)")
	key := flag.String("key", "relay.key", "relay key")
	tokens := flag.String("tokens", "tokens.json", `JSON: {"<token>": ["hello.selfnet", ...]}`)
	quicAddr := flag.String("quic", ":4433", "QUIC (UDP) address for resolvers and agents")
	local := flag.String("local", "ns1.selfnet=127.0.0.1:8853,registry.selfnet=127.0.0.1:9450,admin.registry.selfnet=127.0.0.1:9450", "names this machine serves directly over QUIC: name=host:port,...")
	flag.Parse()

	raw, err := os.ReadFile(*tokens)
	if err != nil {
		log.Fatal(err)
	}
	var tok map[string][]string
	if err := json.Unmarshal(raw, &tok); err != nil {
		log.Fatalf("tokens: %v", err)
	}
	kp, err := tls.LoadX509KeyPair(*cert, *key)
	if err != nil {
		log.Fatal(err)
	}
	r := relay.New(tok)
	// Re-read the token file when it changes, so registry approvals take
	// effect without restarting the relay.
	var tokMod time.Time
	var tokMu sync.Mutex
	r.TokensFn = func() map[string][]string {
		tokMu.Lock()
		defer tokMu.Unlock()
		if st, err := os.Stat(*tokens); err == nil && st.ModTime() != tokMod {
			if raw, err := os.ReadFile(*tokens); err == nil {
				var t map[string][]string
				if json.Unmarshal(raw, &t) == nil {
					tok, tokMod = t, st.ModTime()
				}
			}
		}
		return tok
	}

	// Suspended, expired and transferred names lose their token in
	// tokens.json; drop their running agents too.
	go r.Enforce(context.Background(), 30*time.Second)

	errc := make(chan error, 3)
	if *agents != "" {
		al, err := tls.Listen("tcp", *agents, &tls.Config{Certificates: []tls.Certificate{kp}, MinVersion: tls.VersionTLS13})
		if err != nil {
			log.Fatal(err)
		}
		log.Printf("selfnet-relay: TCP agents on %s", *agents)
		go func() { errc <- r.ServeAgents(al) }()
	}
	if *public != "" {
		pl, err := net.Listen("tcp", *public)
		if err != nil {
			log.Fatal(err)
		}
		log.Printf("selfnet-relay: TCP HTTPS passthrough on %s", *public)
		go func() { errc <- r.ServePublic(pl) }()
	}
	if *quicAddr != "" {
		qc := &tls.Config{Certificates: []tls.Certificate{kp}, NextProtos: []string{relay.ALPN}, MinVersion: tls.VersionTLS13}
		ql, err := quic.ListenAddr(*quicAddr, qc, relay.QUICConfig())
		if err != nil {
			log.Fatal(err)
		}
		lm := map[string]string{}
		for _, kv := range strings.Split(*local, ",") {
			if n, a, ok := strings.Cut(strings.TrimSpace(kv), "="); ok {
				lm[n] = a
			}
		}
		log.Printf("selfnet-relay: QUIC tunnels on %s, local names %v", *quicAddr, lm)
		go func() { errc <- r.ServeQUIC(ql, lm) }()
	}
	if *quicAddr == "" && *agents == "" && *public == "" {
		log.Fatal("nothing to listen on")
	}
	log.Fatal(<-errc)
}
