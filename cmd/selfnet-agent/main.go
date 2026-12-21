// selfnet-agent publishes an existing local HTTPS server through a Selfnet
// relay (most people want selfnet-host instead). Outgoing UDP only.
package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"selfnet/internal/relay"
)

func main() {
	relayAddr := flag.String("relay", "", "relay QUIC address, host:port (or host:7443 with -quic=false)")
	serverName := flag.String("relay-name", "relay.selfnet", "name on the relay's certificate")
	root := flag.String("root", "root.crt", "Selfnet root certificate")
	token := flag.String("token", os.Getenv("SELFNET_TOKEN"), "agent token (or SELFNET_TOKEN)")
	names := flag.String("names", "", "comma-separated names to serve, e.g. demo.selfnet")
	backend := flag.String("backend", "127.0.0.1:9443", "local HTTPS site")
	useQUIC := flag.Bool("quic", true, "connect over QUIC (UDP); false = TLS over TCP")
	flag.Parse()

	if *relayAddr == "" || *names == "" || *token == "" {
		log.Fatal("-relay, -names and -token are required")
	}
	pem, err := os.ReadFile(*root)
	if err != nil {
		log.Fatal(err)
	}
	cfg, err := relay.AgentTLS(pem, *serverName)
	if err != nil {
		log.Fatal(err)
	}
	a := &relay.Agent{RelayAddr: *relayAddr, TLS: cfg, Token: *token,
		Names: strings.Split(*names, ","), Backend: *backend, QUIC: *useQUIC}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	_ = a.Run(ctx)
}
