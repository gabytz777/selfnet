// selfnet-root is a prototype authoritative Selfnet DNS root node.
// It serves one namespace (default "selfnet.") from a zone file.
package main

import (
	"crypto/tls"
	"flag"
	"log"
	"time"

	"github.com/miekg/dns"

	"selfnet/internal/ca"
	"selfnet/internal/zone"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:5300", "address to serve on (UDP and TCP)")
	zonesDir := flag.String("zones", "zones", "directory of <namespace>.zone files (reloaded on change)")
	tlsListen := flag.String("tls-listen", "", "DNS-over-TLS address, e.g. :853 ('' to disable)")
	cert := flag.String("cert", "ns.crt", "DoT certificate (issued by the Selfnet CA)")
	key := flag.String("key", "ns.key", "DoT key")
	flag.Parse()

	set := zone.NewSet(*zonesDir)
	go set.Watch(3*time.Second, nil)
	h := set.Handler()
	errc := make(chan error, 3)
	if *listen != "" {
		for _, n := range []string{"udp", "tcp"} {
			srv := &dns.Server{Addr: *listen, Net: n, Handler: h}
			go func() { errc <- srv.ListenAndServe() }()
		}
	}
	if *tlsListen != "" {
		getCert, err := ca.ServeFiles(*cert, *key)
		if err != nil {
			log.Fatal(err)
		}
		srv := &dns.Server{Addr: *tlsListen, Net: "tcp-tls", Handler: h,
			TLSConfig: &tls.Config{GetCertificate: getCert, MinVersion: tls.VersionTLS12}}
		go func() { errc <- srv.ListenAndServe() }()
	}
	log.Printf("selfnet-root: zones from %s (plain %q, DoT %q)", *zonesDir, *listen, *tlsListen)
	log.Fatal(<-errc)
}
