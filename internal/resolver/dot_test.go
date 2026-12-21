package resolver

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"selfnet/internal/ca"
	"selfnet/internal/zone"
)

func startDoT(t *testing.T, root *ca.Authority) string {
	leaf, err := root.Issue([]string{"ns1.selfnet"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	z, _ := zone.Parse(strings.NewReader(testZone), "selfnet.", "t")
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{
		Certificate: [][]byte{leaf.Cert.Raw}, PrivateKey: leaf.Key}}})
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{Listener: l, Net: "tcp-tls", Handler: zone.Handler(z)}
	go srv.ActivateAndServe()
	t.Cleanup(func() { srv.Shutdown() })
	return l.Addr().(*net.TCPAddr).String()
}

func dotQuery(addr string, trusted *ca.Authority) (*dns.Msg, error) {
	pool := x509.NewCertPool()
	pool.AddCert(trusted.Cert)
	c := NewDoTClient(addr, &tls.Config{RootCAs: pool, ServerName: "ns1.selfnet"}, 2*time.Second)
	return c.Exchange(context.Background(), new(dns.Msg).SetQuestion("hello.selfnet.", dns.TypeA))
}

func TestDoTWithSelfnetRoot(t *testing.T) {
	root, _ := ca.NewRoot([]string{"selfnet"}, time.Hour)
	addr := startDoT(t, root)
	m, err := dotQuery(addr, root)
	if err != nil || len(m.Answer) != 1 {
		t.Fatalf("DoT query failed: %v %v", m, err)
	}
}

func TestDoTRejectsImpostorNode(t *testing.T) {
	real, _ := ca.NewRoot([]string{"selfnet"}, time.Hour)
	impostor, _ := ca.NewRoot([]string{"selfnet"}, time.Hour)
	addr := startDoT(t, impostor)
	if _, err := dotQuery(addr, real); err == nil {
		t.Fatal("resolver accepted a node not signed by the Selfnet root")
	}
}
