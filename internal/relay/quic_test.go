package relay

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

func TestForwarderOverQUIC(t *testing.T) {
	e := startRelay(t)
	site := e.startSite(t, "demo.selfnet", "via quic")
	e.startAgent(t, "tok-a", "demo.selfnet", site)
	ns := e.startSite(t, "ns1.selfnet", "dns node") // stands in for the DoT root

	qc := &tls.Config{Certificates: []tls.Certificate{e.issue("relay.selfnet")}, NextProtos: []string{ALPN}}
	ql, err := quic.ListenAddr("127.0.0.1:0", qc, QUICConfig())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ql.Close() })
	go e.relay.ServeQUIC(ql, map[string]string{"ns1.selfnet": ns})

	f := &Forwarder{Addr: ql.Addr().String(), TLS: &tls.Config{RootCAs: e.pool, ServerName: "relay.selfnet"}}
	hl, fl := listen(t), listen(t)
	go f.ServeTLS(hl)
	go f.ServeFixed(fl, "ns1.selfnet")

	get := func(addr, name string) (string, error) {
		c := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: e.pool, ServerName: name},
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
			}}}
		resp, err := c.Get("https://" + name + "/")
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		return string(b), err
	}
	var body string
	for i := 0; i < 50; i++ {
		if body, err = get(hl.Addr().String(), "demo.selfnet"); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if body != "via quic" {
		t.Fatalf("site via forwarder: %q %v", body, err)
	}
	if body, err := get(fl.Addr().String(), "ns1.selfnet"); body != "dns node" {
		t.Fatalf("fixed route: %q %v", body, err)
	}
	if _, err := get(hl.Addr().String(), "nobody.selfnet"); err == nil {
		t.Fatal("unknown name returned a site")
	}
}

func TestAgentOverQUIC(t *testing.T) {
	e := startRelay(t)
	qc := &tls.Config{Certificates: []tls.Certificate{e.issue("relay.selfnet")}, NextProtos: []string{ALPN}}
	ql, err := quic.ListenAddr("127.0.0.1:0", qc, QUICConfig())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ql.Close() })
	go e.relay.ServeQUIC(ql, nil)

	site := e.startSite(t, "demo.selfnet", "agent via quic")
	cfg, _ := AgentTLS(e.rootPEM, "relay.selfnet")
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go (&Agent{RelayAddr: ql.Addr().String(), TLS: cfg, Token: "tok-a", Names: []string{"demo.selfnet"}, Backend: site, QUIC: true}).Run(ctx)
	// bad token must not register
	go (&Agent{RelayAddr: ql.Addr().String(), TLS: cfg, Token: "nope", Names: []string{"other.selfnet"}, Backend: site, QUIC: true}).Run(ctx)

	if body := waitFor(t, e, "demo.selfnet"); body != "agent via quic" {
		t.Fatalf("got %q", body)
	}
	if e.relay.lookup("other.selfnet") != nil {
		t.Fatal("bad token registered")
	}
}

// When no stream is free, the one connection that waits gives up; the
// shared QUIC connection (and everyone else's streams on it) must survive.
func TestStreamTimeoutKeepsSharedConnection(t *testing.T) {
	_, _, issue := testPKI(t)
	qc := &tls.Config{Certificates: []tls.Certificate{issue("relay.selfnet")}, NextProtos: []string{ALPN}}
	cfg := QUICConfig()
	cfg.MaxIncomingStreams = 1
	ql, err := quic.ListenAddr("127.0.0.1:0", qc, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ql.Close() })
	go func() {
		c, err := ql.Accept(context.Background())
		if err != nil {
			return
		}
		for {
			st, err := c.AcceptStream(context.Background())
			if err != nil {
				return
			}
			go io.Copy(io.Discard, st) // holds the only stream open
		}
	}()
	f := &Forwarder{Addr: ql.Addr().String(), StreamTimeout: 300 * time.Millisecond,
		TLS: &tls.Config{InsecureSkipVerify: true}}
	first, err := f.open("a.selfnet")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.open("b.selfnet"); err == nil {
		t.Fatal("second stream opened past the limit")
	}
	if f.conn.Context().Err() != nil {
		t.Fatal("a stream timeout closed the shared connection")
	}
	if _, err := first.Write([]byte("still alive")); err != nil {
		t.Fatalf("first stream broken: %v", err)
	}
}
