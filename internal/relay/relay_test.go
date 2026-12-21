package relay

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"selfnet/internal/ca"
)

// testPKI returns a Selfnet root and a function issuing tls.Certificates.
func testPKI(t *testing.T) (*ca.Authority, []byte, func(...string) tls.Certificate) {
	t.Helper()
	root, err := ca.NewRoot([]string{"selfnet"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	rootPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Cert.Raw})
	issue := func(names ...string) tls.Certificate {
		l, err := root.Issue(names, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{l.Cert.Raw}, PrivateKey: l.Key, Leaf: l.Cert}
	}
	return root, rootPEM, issue
}

func listen(t *testing.T) net.Listener {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

type env struct {
	public, agents string
	rootPEM        []byte
	pool           *x509.CertPool
	issue          func(...string) tls.Certificate
	relay          *Relay
}

func startRelay(t *testing.T) *env {
	_, rootPEM, issue := testPKI(t)
	r := New(map[string][]string{"tok-a": {"demo.selfnet"}, "tok-b": {"other.selfnet"}})
	al := tls.NewListener(listen(t), &tls.Config{Certificates: []tls.Certificate{issue("relay.selfnet")}})
	pl := listen(t)
	go r.ServeAgents(al)
	go r.ServePublic(pl)
	return &env{pl.Addr().String(), al.Addr().String(), rootPEM, newPool(rootPEM), issue, r}
}

// startSite runs an HTTPS backend; the relay never sees its key.
func (e *env) startSite(t *testing.T, name, body string) string {
	l := tls.NewListener(listen(t), &tls.Config{Certificates: []tls.Certificate{e.issue(name)}})
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, body) })}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
	return l.Addr().String()
}

func (e *env) startAgent(t *testing.T, token, names, backend string) {
	cfg, err := AgentTLS(e.rootPEM, "relay.selfnet")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	a := &Agent{RelayAddr: e.agents, TLS: cfg, Token: token, Names: strings.Split(names, ","), Backend: backend}
	go a.Run(ctx)
}

func (e *env) get(name string) (string, error) {
	c := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: e.pool},
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", e.public)
		},
	}}
	resp, err := c.Get("https://" + name + "/")
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return string(b), err
}

func waitFor(t *testing.T, e *env, name string) string {
	t.Helper()
	var last error
	for i := 0; i < 50; i++ {
		body, err := e.get(name)
		if err == nil {
			return body
		}
		last = err
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("%s never reachable: %v", name, last)
	return ""
}

func TestEndToEndThroughRelay(t *testing.T) {
	e := startRelay(t)
	e.startAgent(t, "tok-a", "demo.selfnet", e.startSite(t, "demo.selfnet", "hi from demo"))
	if body := waitFor(t, e, "demo.selfnet"); body != "hi from demo" {
		t.Fatalf("body %q", body)
	}
}

func TestUnknownNameGetsNoSite(t *testing.T) {
	e := startRelay(t)
	e.startAgent(t, "tok-a", "demo.selfnet", e.startSite(t, "demo.selfnet", "x"))
	waitFor(t, e, "demo.selfnet")
	if _, err := e.get("nobody.selfnet"); err == nil {
		t.Fatal("unregistered name returned a site")
	}
}

func TestTokenCannotHijackOtherName(t *testing.T) {
	e := startRelay(t)
	// tok-b is only allowed other.selfnet
	e.startAgent(t, "tok-b", "demo.selfnet", e.startSite(t, "demo.selfnet", "hijack"))
	e.startAgent(t, "bad-token", "demo.selfnet", e.startSite(t, "demo.selfnet", "hijack"))
	time.Sleep(300 * time.Millisecond)
	if e.relay.lookup("demo.selfnet") != nil {
		t.Fatal("unauthorized agent registered demo.selfnet")
	}
}

func TestSecondAgentCannotStealLiveName(t *testing.T) {
	e := startRelay(t)
	e.startAgent(t, "tok-a", "demo.selfnet", e.startSite(t, "demo.selfnet", "first"))
	waitFor(t, e, "demo.selfnet")
	e.startAgent(t, "tok-a", "demo.selfnet", e.startSite(t, "demo.selfnet", "second"))
	time.Sleep(300 * time.Millisecond)
	for i := 0; i < 5; i++ {
		if body, _ := e.get("demo.selfnet"); body != "first" {
			t.Fatalf("got %q", body)
		}
	}
}

// The relay only forwards bytes: a site whose cert doesn't match is still
// rejected by the browser, so a malicious relay can't impersonate sites.
func TestRelayCannotImpersonate(t *testing.T) {
	e := startRelay(t)
	_, _, otherIssue := testPKI(t) // a different, untrusted CA
	l := tls.NewListener(listen(t), &tls.Config{Certificates: []tls.Certificate{otherIssue("demo.selfnet")}})
	go http.Serve(l, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	e.startAgent(t, "tok-a", "demo.selfnet", l.Addr().String())
	time.Sleep(300 * time.Millisecond)
	if _, err := e.get("demo.selfnet"); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("expected certificate error, got %v", err)
	}
}

// A transfer replaces the token: the old owner's agent must be cut off and
// the new owner must be able to take over the name.
func TestRevokedTokenDisconnectsAgent(t *testing.T) {
	e := startRelay(t)
	var mu sync.Mutex
	tokens := map[string][]string{"tok-a": {"demo.selfnet"}}
	e.relay.TokensFn = func() map[string][]string {
		mu.Lock()
		defer mu.Unlock()
		return tokens
	}
	e.startAgent(t, "tok-a", "demo.selfnet", e.startSite(t, "demo.selfnet", "old owner"))
	waitFor(t, e, "demo.selfnet")

	mu.Lock()
	tokens = map[string][]string{"tok-new": {"demo.selfnet"}}
	mu.Unlock()
	e.relay.recheck()
	if e.relay.lookup("demo.selfnet") != nil {
		t.Fatal("revoked agent still serves the name")
	}
	e.startAgent(t, "tok-new", "demo.selfnet", e.startSite(t, "demo.selfnet", "new owner"))
	for i := 0; i < 50; i++ {
		if body, _ := e.get("demo.selfnet"); body == "new owner" {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("new owner never took over the name")
}
