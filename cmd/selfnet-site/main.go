// selfnet-site is a tiny HTTPS test site for Selfnet.
package main

import (
	"flag"
	"fmt"
	"log"
	"net/http"
	"time"
)

func main() {
	listen := flag.String("listen", ":8443", "HTTPS listen address")
	cert := flag.String("cert", "site.crt", "certificate file")
	key := flag.String("key", "site.key", "key file")
	flag.Parse()

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, `<!DOCTYPE html><html><head><title>Selfnet</title></head>
<body style="font-family:sans-serif;max-width:40em;margin:4em auto">
<h1>Hello from Selfnet</h1>
<p>You reached <b>%s</b> over HTTPS, resolved by Selfnet DNS and verified by the Selfnet CA.</p>
<p><small>%s</small></p></body></html>`, r.Host, time.Now().Format(time.RFC1123))
	})
	srv := &http.Server{Addr: *listen, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	log.Printf("selfnet-site: HTTPS on %s", *listen)
	log.Fatal(srv.ListenAndServeTLS(*cert, *key))
}
