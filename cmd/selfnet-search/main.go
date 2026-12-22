// selfnet-search is the search engine for Selfnet sites (search.selfnet).
//
//	selfnet-search serve            # crawl on a timer and serve the search page
//	selfnet-search crawl            # crawl every site once, save and exit
//	selfnet-search query WORDS...   # search the saved index from the terminal
//
// It gets the list of sites from the registry, so it never has to guess
// what exists. It fetches sites like any visitor, so the machine it runs on
// needs the Selfnet resolver installed, or -relay to go through the relay
// directly. Publish it with:
//
//	selfnet serve search.selfnet http://127.0.0.1:9460
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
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

	"selfnet/internal/relay"
	"selfnet/internal/search"
	"selfnet/internal/trust"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	cmd := os.Args[1]
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	home, _ := os.UserHomeDir()
	data := fs.String("index", filepath.Join(home, "selfnet", "search", "index.gob"), "where the index is saved")
	reg := fs.String("registry", "https://registry.selfnet", "registry that lists the sites")
	listen := fs.String("listen", "127.0.0.1:9460", "HTTP address for the search page (published through selfnet serve)")
	every := fs.Duration("every", 6*time.Hour, "time between crawls")
	pages := fs.Int("pages", 200, "most pages fetched per site")
	delay := fs.Duration("delay", time.Second, "pause between requests to one site")
	n := fs.Int("n", 10, "results shown by query")
	relayURL := fs.String("relay", "", "reach sites through this relay (quic://host:port#name) instead of the system resolver")
	// Accept flags before, between and after the words of a query.
	var words []string
	for args := os.Args[2:]; ; {
		_ = fs.Parse(args)
		if fs.NArg() == 0 {
			break
		}
		words, args = append(words, fs.Arg(0)), fs.Args()[1:]
	}

	ix, err := search.Load(*data)
	check(err)
	client := search.NewClient(trust.RootPEM)
	if *relayURL != "" {
		useRelay(client, *relayURL)
	}
	cr := &search.Crawler{Client: client, Registry: *reg,
		MaxPages: *pages, Delay: *delay, MaxBytes: 2 << 20}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	crawl := func() bool {
		start := time.Now()
		err := cr.Run(ctx, ix)
		if err := ix.Save(*data); err != nil { // also what an interrupted crawl got to
			log.Printf("selfnet-search: save: %v", err)
		}
		if err != nil {
			log.Printf("selfnet-search: crawl: %v", err)
			return false
		}
		log.Printf("selfnet-search: crawl done in %s: %d pages from %d sites",
			time.Since(start).Round(time.Second), ix.Len(), len(ix.Sites()))
		return true
	}

	switch cmd {
	case "serve":
		srv := &search.Server{Index: ix}
		if t := ix.Newest(); !t.IsZero() {
			srv.Updated(t)
		}
		hs := &http.Server{Addr: *listen, Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second}
		var wg sync.WaitGroup
		wg.Go(func() {
			for {
				wait := *every
				if crawl() {
					srv.Updated(time.Now())
				} else { // the registry or this machine's network isn't up yet
					wait = min(wait, 5*time.Minute)
				}
				select {
				case <-ctx.Done():
					return
				case <-time.After(wait):
				}
			}
		})
		wg.Go(func() {
			<-ctx.Done()
			stop() // a second Ctrl-C ends the program at once
			sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			hs.Shutdown(sctx)
		})
		log.Printf("selfnet-search: http://%s, crawling %s every %s", *listen, *reg, *every)
		if err := hs.ListenAndServe(); err != http.ErrServerClosed {
			check(err)
		}
		wg.Wait() // open pages, and the crawl saving what it has

	case "crawl":
		if !crawl() {
			os.Exit(1)
		}

	case "query":
		q := strings.Join(words, " ")
		if q == "" {
			fail("usage: selfnet-search query WORDS...")
		}
		res := ix.Search(q, *n)
		if len(res) == 0 {
			fmt.Println("no results")
		}
		for i, r := range res {
			fmt.Printf("%d. %s\n   %s\n   %s\n\n", i+1, r.Title, r.URL, r.Snippet)
		}

	default:
		usage()
	}
}

// useRelay sends every connection through the relay by name, the way the
// resolver's forwarder does, so no Selfnet DNS is needed on this machine.
func useRelay(c *http.Client, u string) {
	rest, ok := strings.CutPrefix(u, "quic://")
	if !ok {
		fail("-relay must start with quic://")
	}
	addr, name, _ := strings.Cut(rest, "#")
	if name == "" {
		name = "relay.selfnet"
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(trust.RootPEM) {
		fail("built-in Selfnet root is invalid")
	}
	f := &relay.Forwarder{Addr: addr, TLS: &tls.Config{RootCAs: pool, ServerName: name, MinVersion: tls.VersionTLS13}}
	c.Transport.(*http.Transport).DialContext = func(ctx context.Context, _, hostport string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(hostport)
		if err != nil {
			return nil, err
		}
		return f.DialName(host)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage: selfnet-search serve | crawl | query WORDS... [flags]
  -index FILE      saved index (default ~/selfnet/search/index.gob)
  -registry URL    registry listing the sites (default https://registry.selfnet)
  -listen ADDR     search page address (default 127.0.0.1:9460)
  -every DUR       time between crawls (default 6h)
  -pages N         most pages per site (default 200)
  -delay DUR       pause between requests to one site (default 1s)
  -relay URL       reach sites through the relay (quic://host:port#name), no resolver needed`)
	os.Exit(2)
}

func check(err error) {
	if err != nil {
		fail("%v", err)
	}
}

func fail(f string, a ...any) {
	fmt.Fprintf(os.Stderr, "selfnet-search: "+f+"\n", a...)
	os.Exit(1)
}
