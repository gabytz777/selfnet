// selfnet-ca creates the Selfnet root and issues site certificates.
//
//	selfnet-ca init  -dir ca/
//	selfnet-ca issue -dir ca/ -out site/ hello.selfnet www.selfnet
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"selfnet/internal/ca"
	"selfnet/internal/trust"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "init":
		fs := flag.NewFlagSet("init", flag.ExitOnError)
		dir := fs.String("dir", "ca", "output directory")
		ns := fs.String("namespaces", "", "limit the root to these endings instead (e.g. selfnet,lige); default: any ending except the real internet's")
		_ = fs.Parse(os.Args[2:])
		check(os.MkdirAll(*dir, 0o700))
		certPath := filepath.Join(*dir, "root.crt")
		if _, err := os.Stat(certPath); err == nil {
			fail("refusing to overwrite existing root in %s", *dir)
		}
		var root *ca.Authority
		var err error
		desc := "any ending except the real internet's " + fmt.Sprint(len(trust.RealEndings()))
		if *ns != "" {
			root, err = ca.NewRoot(strings.Split(*ns, ","), 10*365*24*time.Hour)
			desc = *ns
		} else {
			root, err = ca.NewOpenRoot(trust.RealEndings(), 10*365*24*time.Hour)
		}
		check(err)
		check(ca.WriteCert(certPath, root.Cert))
		check(ca.WriteKey(filepath.Join(*dir, "root.key"), root.Key))
		fmt.Printf("Root CA written to %s (constrained to %s). Keep root.key secret.\n", *dir, desc)
	case "intermediate":
		fs := flag.NewFlagSet("intermediate", flag.ExitOnError)
		dir := fs.String("dir", "ca", "root CA directory")
		out := fs.String("out", "issuing", "output directory for ca.crt / ca.key")
		_ = fs.Parse(os.Args[2:])
		root, err := ca.Load(filepath.Join(*dir, "root.crt"), filepath.Join(*dir, "root.key"))
		check(err)
		im, err := root.NewIntermediate(3 * 365 * 24 * time.Hour)
		check(err)
		check(os.MkdirAll(*out, 0o700))
		check(ca.WriteCert(filepath.Join(*out, "ca.crt"), im.Cert))
		check(ca.WriteKey(filepath.Join(*out, "ca.key"), im.Key))
		fmt.Printf("Issuing CA written to %s; the root key can now stay offline.\n", *out)
	case "issue":
		fs := flag.NewFlagSet("issue", flag.ExitOnError)
		dir := fs.String("dir", "ca", "CA directory (root.crt/root.key or ca.crt/ca.key)")
		out := fs.String("out", ".", "output directory for site.crt / site.key")
		days := fs.Int("days", 90, "validity in days")
		_ = fs.Parse(os.Args[2:])
		crt, key := filepath.Join(*dir, "ca.crt"), filepath.Join(*dir, "ca.key")
		if _, err := os.Stat(crt); err != nil {
			crt, key = filepath.Join(*dir, "root.crt"), filepath.Join(*dir, "root.key")
		}
		root, err := ca.Load(crt, key)
		check(err)
		leaf, err := root.Issue(fs.Args(), time.Duration(*days)*24*time.Hour)
		check(err)
		check(os.MkdirAll(*out, 0o700))
		check(os.WriteFile(filepath.Join(*out, "site.crt"), root.ChainPEM(leaf.Cert), 0o644))
		check(ca.WriteKey(filepath.Join(*out, "site.key"), leaf.Key))
		fmt.Printf("Issued %v, valid %d days, in %s\n", fs.Args(), *days, *out)
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: selfnet-ca init [-dir ca] [-namespaces a,b] | intermediate [-dir ca] [-out issuing] | issue [-dir ca] [-out dir] [-days 90] names...")
	os.Exit(2)
}

func check(err error) {
	if err != nil {
		fail("%v", err)
	}
}

func fail(f string, a ...any) {
	fmt.Fprintf(os.Stderr, "selfnet-ca: "+f+"\n", a...)
	os.Exit(1)
}
