package relay

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// tunnels is a relay with two sites, demo.selfnet and other.selfnet, both
// connected over QUIC as in real use.
type tunnels struct {
	*env
	addr string // the relay's QUIC address
}

func startTunnels(t *testing.T) *tunnels {
	t.Helper()
	e := startRelay(t)
	n := &tunnels{e, e.serveQUIC(t)}
	n.agent(t, "tok-a", "demo.selfnet", n.site(t, "demo.selfnet"))
	n.agent(t, "tok-b", "other.selfnet", n.site(t, "other.selfnet"))
	v := n.visitor(t)
	for _, name := range []string{"demo.selfnet", "other.selfnet"} {
		err := n.load(v, name)
		for i := 0; i < 50 && err != nil; i++ {
			time.Sleep(20 * time.Millisecond)
			err = n.load(v, name)
		}
		if err != nil {
			t.Fatalf("%s never came up: %v", name, err)
		}
	}
	return n
}

func (e *env) serveQUIC(t *testing.T) string {
	t.Helper()
	qc := &tls.Config{Certificates: []tls.Certificate{e.issue("relay.selfnet")}, NextProtos: []string{ALPN}}
	ql, err := quic.ListenAddr("127.0.0.1:0", qc, QUICConfig())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ql.Close() })
	go e.relay.ServeQUIC(ql, nil)
	return ql.Addr().String()
}

func (n *tunnels) agent(t *testing.T, token, name, backend string) {
	cfg, err := AgentTLS(n.rootPEM, "relay.selfnet")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go (&Agent{RelayAddr: n.addr, TLS: cfg, Token: token, Names: []string{name}, Backend: backend, QUIC: true}).Run(ctx)
}

// site serves a short home page and an 100 MB file at /big.
func (n *tunnels) site(t *testing.T, name string) string {
	l := tls.NewListener(listen(t), &tls.Config{Certificates: []tls.Certificate{n.issue(name)}})
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/big" {
			io.WriteString(w, "home of "+name)
			return
		}
		buf := make([]byte, 64<<10)
		for i := 0; i < 1600; i++ {
			if _, err := w.Write(buf); err != nil {
				return
			}
		}
	})}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
	return l.Addr().String()
}

func (n *tunnels) forwarder() *Forwarder {
	return &Forwarder{Addr: n.addr, TLS: &tls.Config{RootCAs: n.pool, ServerName: "relay.selfnet"}}
}

// visitor sets up another visitor's machine, with its own tunnel, and
// returns the address its browser connects to.
func (n *tunnels) visitor(t *testing.T) string {
	l := listen(t)
	go n.forwarder().ServeTLS(l)
	return l.Addr().String()
}

func (n *tunnels) get(name, path string, max int64, dial func(ctx context.Context) (net.Conn, error)) error {
	c := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{DisableKeepAlives: true,
		TLSClientConfig: &tls.Config{RootCAs: n.pool, ServerName: name},
		DialContext:     func(ctx context.Context, _, _ string) (net.Conn, error) { return dial(ctx) }}}
	resp, err := c.Get("https://" + name + path)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, err = io.Copy(io.Discard, io.LimitReader(resp.Body, max))
	return err
}

// load opens a site's home page in the visitor's browser.
func (n *tunnels) load(visitor, name string) error {
	return n.get(name, "/", 1<<20, func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", visitor)
	})
}

// download starts a big download, reads a little of it and stops there.
func (n *tunnels) download(t *testing.T, visitor, name string) net.Conn {
	t.Helper()
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", visitor,
		&tls.Config{RootCAs: n.pool, ServerName: name})
	if err != nil {
		t.Fatalf("download: %v", err)
	}
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	fmt.Fprintf(c, "GET /big HTTP/1.1\r\nHost: %s\r\n\r\n", name)
	if _, err := io.CopyN(io.Discard, c, 200<<10); err != nil {
		t.Fatalf("download: %v", err)
	}
	return c
}

// Everything a visitor opens shares one QUIC connection, and so does
// everything a site sends. Downloads that nobody reads any more must not use
// up that connection: the site has to stay online for everyone, and the
// visitor's other sites have to keep loading.
func TestAbandonedDownloadsDontBlockTheTunnel(t *testing.T) {
	for _, how := range []string{"cancelled", "paused"} {
		t.Run(how, func(t *testing.T) {
			n := startTunnels(t)
			v := n.visitor(t)
			for range 6 {
				c := n.download(t, v, "demo.selfnet")
				if how == "cancelled" {
					c.Close()
				}
				defer c.Close()
			}
			time.Sleep(500 * time.Millisecond) // let whatever is in flight pile up
			if err := n.load(v, "demo.selfnet"); err != nil {
				t.Errorf("same visitor, same site: %v", err)
			}
			if err := n.load(v, "other.selfnet"); err != nil {
				t.Errorf("same visitor, other site: %v", err)
			}
			if err := n.load(n.visitor(t), "demo.selfnet"); err != nil {
				t.Errorf("another visitor, same site: %v", err)
			}
		})
	}
}

// The search crawler and the registry client dial names directly and may
// close a connection before reading everything.
func TestDialNameCloseFreesTheTunnel(t *testing.T) {
	n := startTunnels(t)
	f := n.forwarder()
	dial := func(name string) func(context.Context) (net.Conn, error) {
		return func(context.Context) (net.Conn, error) { return f.DialName(name) }
	}
	for range 6 {
		if err := n.get("demo.selfnet", "/big", 200<<10, dial("demo.selfnet")); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(500 * time.Millisecond)
	if err := n.get("other.selfnet", "/", 1<<20, dial("other.selfnet")); err != nil {
		t.Fatalf("after closing half-read pages: %v", err)
	}
}

// A receiver that takes nothing for the stall time is cut off, both ways.
func TestStalledReceiverIsCutOff(t *testing.T) {
	reader, a := net.Pipe() // nobody ever reads from reader
	b, sender := net.Pipe()
	defer reader.Close()
	ended := make(chan struct{})
	go func() { pipeStall(a, b, 100*time.Millisecond); close(ended) }()
	if _, err := sender.Write([]byte("data nobody takes")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("the stalled connection is still open")
	}
	_ = sender.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := sender.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("the sender wasn't disconnected: %v", err)
	}
}

// A site may answer before it has read a whole upload (413 Too Large) and
// close. The answer must still get through.
func TestEarlyReplyToAnUploadArrives(t *testing.T) {
	e := startRelay(t)
	n := &tunnels{e, e.serveQUIC(t)}
	l := listen(t)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			io.ReadFull(c, make([]byte, 1000))
			io.WriteString(c, "too large")
			c.Close()
		}
	}()
	n.agent(t, "tok-a", "demo.selfnet", l.Addr().String())
	for i := 0; i < 100 && e.relay.lookup("demo.selfnet") == nil; i++ {
		time.Sleep(20 * time.Millisecond)
	}
	c, err := n.forwarder().DialName("demo.selfnet")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	for i := 0; i < 500; i++ { // up to 16 MB, or until the site says stop
		if _, err := c.Write(make([]byte, 32<<10)); err != nil {
			break
		}
	}
	if got, err := io.ReadAll(c); string(got) != "too large" {
		t.Fatalf("got %q, %v", got, err)
	}
}

// The first line comes from strangers, so its length must be limited.
func TestFirstLineIsLimited(t *testing.T) {
	src := &countingReader{r: strings.NewReader(strings.Repeat("x", 10<<20))}
	if _, err := readLine(bufio.NewReader(src)); err == nil {
		t.Fatal("a 10 MB line was accepted")
	}
	if src.n > maxLine+8<<10 {
		t.Fatalf("read %d bytes before giving up", src.n)
	}
	hello := `{"token":"t","names":["` + strings.Repeat("a", 200) + strings.Repeat(`.selfnet","b`, 1000) + `"]}` + "\n"
	if line, err := readLine(bufio.NewReader(strings.NewReader(hello + "rest"))); err != nil || line != hello {
		t.Fatalf("a long but reasonable line: %d bytes, %v", len(line), err)
	}
	if _, err := readLine(bufio.NewReader(strings.NewReader("no newline"))); err != io.EOF {
		t.Fatalf("unfinished line: %v", err)
	}
}

type countingReader struct {
	r io.Reader
	n int
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}
