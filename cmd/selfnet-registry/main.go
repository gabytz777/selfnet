// selfnet-registry runs the Selfnet domain registry and its admin commands.
//
//	selfnet-registry serve                 # the API + public page (registry.selfnet)
//	selfnet-registry pending               # requests waiting for you
//	selfnet-registry approve mysite.lige     # or: reject NAME "reason"
//	selfnet-registry list | suspend | restore | delete | log
//	selfnet-registry admin-new "my laptop"  # sign-in link for admin.registry.selfnet
//
// Admin commands work on the local files directly, so only someone logged
// in on the registry machine can approve anything.
package main

import (
	"crypto/tls"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"selfnet/internal/ca"
	"selfnet/internal/registry"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	cmd := os.Args[1]
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	home, _ := os.UserHomeDir()
	base := filepath.Join(home, "selfnet")
	dir := fs.String("dir", filepath.Join(base, "registry"), "registry state directory")
	zones := fs.String("zones", filepath.Join(base, "zones"), "zone directory the root server reads")
	tokens := fs.String("tokens", filepath.Join(base, "tokens.json"), "token file the relay reads")
	nsList := fs.String("namespaces", "selfnet,lige", "endings open for registration")
	// Clients send every Selfnet connection through their local tunnel
	// forwarder, so this address is only a placeholder in the zone.
	relayIP := fs.String("relay-ip", "192.0.2.1", "address written into site records (placeholder unless clients connect directly)")
	listen := fs.String("listen", "127.0.0.1:9450", "HTTPS address (reached through the relay as registry.selfnet)")
	cert := fs.String("cert", filepath.Join(base, "registry.crt"), "TLS cert for registry.selfnet")
	key := fs.String("key", filepath.Join(base, "registry.key"), "TLS key")
	caDir := fs.String("ca", filepath.Join(base, "issuing"), "issuing CA directory (ca.crt, ca.key)")
	_ = fs.Parse(os.Args[2:])

	st := &registry.Store{Cfg: registry.Config{
		Dir: *dir, Namespaces: strings.Split(*nsList, ","), Reserved: registry.DefaultReserved,
		RelayIP: *relayIP, MaxPending: 3, Term: 365 * 24 * time.Hour,
	}}
	publish := func() { check(st.Publish(*zones, *tokens)) }
	arg := func(i int) string {
		if fs.NArg() <= i {
			fail("missing argument")
		}
		return fs.Arg(i)
	}

	switch cmd {
	case "serve":
		im, err := ca.Load(filepath.Join(*caDir, "ca.crt"), filepath.Join(*caDir, "ca.key"))
		check(err)
		publish()
		const certTerm = 90 * 24 * time.Hour
		// Nobody else renews the certificates of the relay, the root DNS
		// and this registry, which are kept in one folder.
		var warned time.Time
		renew := func() {
			files, err := im.RenewFiles(filepath.Dir(*cert), certTerm)
			for _, f := range files {
				log.Printf("selfnet-registry: renewed %s", f)
			}
			if err != nil {
				log.Printf("selfnet-registry: renewing certificates: %v", err)
			}
			if end := im.Cert.NotAfter; time.Until(end) < certTerm && time.Since(warned) > 24*time.Hour {
				warned = time.Now()
				log.Printf("selfnet-registry: the issuing CA ends on %s, and every certificate with it: make a new one with selfnet-ca intermediate, then restart the registry", end.Format("2006-01-02"))
			}
		}
		renew()
		go func() { // expired names drop out of DNS on their own
			for range time.Tick(10 * time.Minute) {
				if err := st.Publish(*zones, *tokens); err != nil {
					log.Printf("selfnet-registry: publish: %v", err)
				}
				renew()
			}
		}()
		getCert, err := ca.ServeFiles(*cert, *key)
		check(err)
		rs := &registry.Server{Store: st, CA: im, CertTerm: certTerm,
			Publish: func() error { return st.Publish(*zones, *tokens) }}
		srv := &http.Server{Addr: *listen, Handler: rs.Handler(),
			TLSConfig: &tls.Config{GetCertificate: getCert}, ReadHeaderTimeout: 10 * time.Second}
		log.Printf("selfnet-registry: %s, open endings %s", *listen, *nsList)
		log.Fatal(srv.ListenAndServeTLS("", ""))
	case "pending", "list":
		list, err := st.List("")
		if cmd == "pending" {
			list, err = st.Waiting()
		}
		check(err)
		tw := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "NAME\tSTATUS\tKIND\tREQUESTED\tEXPIRES\tOWNER KEY")
		for _, d := range list {
			exp := ""
			if !d.Expires.IsZero() {
				exp = d.Expires.Format("2006-01-02")
			}
			kind := "static"
			switch {
			case registry.IsEnding(d.Name):
				kind = "ending"
			case d.Dynamic:
				kind = "dynamic"
			case d.DynamicRequested:
				kind = "WANTS DYNAMIC"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%.12s…\n", d.Name, d.Current(), kind, d.Requested.Format("2006-01-02 15:04"), exp, d.Owner)
		}
		tw.Flush()
		for _, d := range list {
			if d.Purpose != "" {
				fmt.Printf("  %s: %s\n", d.Name, d.Purpose)
			}
		}
	case "approve", "reject", "suspend", "restore", "delete", "static":
		note := strings.Join(fs.Args()[min(1, fs.NArg()):], " ")
		check(st.Decide(arg(0), cmd, note))
		publish()
		past := map[string]string{"approve": "approved", "reject": "rejected", "suspend": "suspended", "restore": "restored", "delete": "deleted", "static": "set to static files only"}
		fmt.Printf("%s: %s\n", arg(0), past[cmd])
	case "transfer":
		check(st.Transfer(arg(0), arg(1), "admin"))
		publish()
		fmt.Printf("%s now belongs to %.12s…; serve it with that owner key.\n", arg(0), arg(1))
	case "admin-new":
		seed, err := st.NewAdmin(strings.Join(fs.Args(), " "))
		check(err)
		fmt.Println("New admin key made and allowed. Open this link in your browser to sign in:")
		fmt.Println()
		fmt.Println("  https://admin.registry.selfnet/#key=" + seed)
		fmt.Println()
		fmt.Println("Treat the link like a password: anyone who opens it is an admin.")
		fmt.Println("The page saves the key in that browser and removes it from the address bar.")
		fmt.Println("Lost it? Run admin-remove on this key and make a new one.")
	case "admin-add":
		check(st.AddAdmin(arg(0), strings.Join(fs.Args()[1:], " ")))
		fmt.Println("Admin key allowed. Reload admin.registry.selfnet.")
	case "admin-remove":
		check(st.RemoveAdmin(arg(0)))
		fmt.Println("Admin key removed.")
	case "admins":
		for k, label := range st.Admins() {
			fmt.Printf("%s  %s\n", k, label)
		}
	case "log":
		b, _ := os.ReadFile(filepath.Join(*dir, "log.jsonl"))
		os.Stdout.Write(b)
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: selfnet-registry serve | pending | list | approve NAME | reject NAME [reason] | suspend NAME [reason] | restore NAME | static NAME [reason] | delete NAME | transfer NAME OWNERKEY | log | admin-new [label] | admin-add KEY [label] | admin-remove KEY | admins")
	os.Exit(2)
}

func check(err error) {
	if err != nil {
		fail("%v", err)
	}
}

func fail(f string, a ...any) {
	fmt.Fprintf(os.Stderr, "selfnet-registry: "+f+"\n", a...)
	os.Exit(1)
}
