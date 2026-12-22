package relay

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go"

	"selfnet/internal/trust"
)

// ALPN identifies Selfnet's QUIC tunnel protocol.
const ALPN = "selfnet-relay/1"

// QUICConfig keeps tunnels alive through NAT and UDP tunnel services.
func QUICConfig() *quic.Config {
	return &quic.Config{KeepAlivePeriod: 5 * time.Second, MaxIdleTimeout: 20 * time.Second,
		// One QUIC connection carries every browser connection of a machine
		// (or every visitor of a site), so allow far more than the default
		// 100 streams at once.
		MaxIncomingStreams: 4096,
		// Data that a slow or paused reader hasn't taken yet counts against
		// one window for the whole connection. With quic-go's default of
		// 15 MB a few paused downloads (6 MB each at most, 2 MB or less at
		// ordinary speeds) fill it and every other stream stops, so make
		// room for many. That much memory is also the most one connection
		// can take up here, for at most stallTimeout.
		InitialConnectionReceiveWindow: 256 << 20,
		MaxConnectionReceiveWindow:     256 << 20,
	}
}

// Each QUIC stream starts with "<name>\n" and then carries raw bytes
// (usually a still-encrypted TLS connection) for that name.

// tunnelStream is a stream whose first line was already read through r.
type tunnelStream struct {
	*quic.Stream
	r *bufio.Reader
}

func (s *tunnelStream) Read(p []byte) (int, error) { return s.r.Read(p) }

// ServeQUIC accepts resolver tunnels. local maps names served directly by
// this machine (e.g. ns1.selfnet -> 127.0.0.1:8853); other names go to
// registered agents.
func (r *Relay) ServeQUIC(ln *quic.Listener, local map[string]string) error {
	for {
		c, err := ln.Accept(context.Background())
		if err != nil {
			return err
		}
		go func() {
			for {
				st, err := c.AcceptStream(context.Background())
				if err != nil {
					return
				}
				go r.handleQUICStream(c, st, local)
			}
		}()
	}
}

// quicBackend is an agent connected over QUIC (works through UDP-only
// tunnels such as playit, so site hosts need no open ports or VPN).
type quicBackend struct{ c *quic.Conn }

func (q quicBackend) Open() (io.ReadWriteCloser, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return q.c.OpenStreamSync(ctx)
}
func (q quicBackend) IsClosed() bool { return q.c.Context().Err() != nil }
func (q quicBackend) Close() error   { return q.c.CloseWithError(0, "token revoked") }

// handleQUICAgent: the control stream stays open for the agent's lifetime.
func (r *Relay) handleQUICAgent(c *quic.Conn, st *quic.Stream, hello string) {
	var h Hello
	err := json.Unmarshal([]byte(hello), &h)
	if err == nil {
		err = r.login(h)
	}
	if err != nil {
		fmt.Fprintf(st, "ERR %v\n", err)
		log.Printf("quic agent %s rejected: %v", c.RemoteAddr(), err)
		st.Close()
		return
	}
	fmt.Fprint(st, "OK\n")
	b := quicBackend{c}
	r.claim(h.Names, h.Token, b)
	log.Printf("quic agent %s serving %v", c.RemoteAddr(), h.Names)
	_, _ = io.Copy(io.Discard, st) // returns when the agent goes away
	<-c.Context().Done()
	r.release(h.Names, b)
	log.Printf("quic agent %s disconnected (%v)", c.RemoteAddr(), h.Names)
}

func (r *Relay) handleQUICStream(c *quic.Conn, st *quic.Stream, local map[string]string) {
	defer finish(st)
	br := bufio.NewReaderSize(st, 512)
	_ = st.SetReadDeadline(time.Now().Add(10 * time.Second))
	line, err := readLine(br)
	_ = st.SetReadDeadline(time.Time{})
	if err != nil {
		return
	}
	if hello, ok := strings.CutPrefix(line, "AGENT "); ok {
		r.handleQUICAgent(c, st, hello)
		return
	}
	name := normalize(strings.TrimSpace(line))
	if !inNamespaces(name) {
		return
	}
	client := &tunnelStream{st, br}

	if addr, ok := local[name]; ok {
		be, err := net.DialTimeout("tcp", addr, 5*time.Second)
		if err != nil {
			log.Printf("quic: local %s: %v", addr, err)
			return
		}
		defer be.Close()
		pipe(client, be)
		return
	}
	sess := r.lookup(name)
	if sess == nil {
		log.Printf("quic: no agent for %q", name)
		return
	}
	as, err := sess.Open()
	if err != nil {
		return
	}
	defer finish(as)
	if _, err := fmt.Fprintf(as, "%s\n", name); err != nil {
		return
	}
	pipe(client, as)
}

// Forwarder runs on the user's machine. Browsers connect to it locally; it
// carries each connection, still encrypted, to the relay over one QUIC
// connection. Only outgoing UDP is needed.
type Forwarder struct {
	Addr string      // relay QUIC address, host:port
	TLS  *tls.Config // trusts only the Selfnet root
	// StreamTimeout bounds waiting for a free stream (default 10s).
	StreamTimeout time.Duration

	mu       sync.Mutex
	conn     *quic.Conn
	failedAt time.Time // last failed dial, so waiters don't each redial
	failErr  error
}

// dialBackoff: after a failed dial, connections arriving within this
// window fail at once instead of queueing up behind another 10s dial.
const dialBackoff = 2 * time.Second

func (f *Forwarder) getConn(ctx context.Context) (*quic.Conn, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.conn != nil && f.conn.Context().Err() == nil {
		return f.conn, nil
	}
	if f.failErr != nil && time.Since(f.failedAt) < dialBackoff {
		return nil, f.failErr
	}
	cfg := f.TLS.Clone()
	cfg.NextProtos = []string{ALPN}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	c, err := quic.DialAddr(ctx, f.Addr, cfg, QUICConfig())
	if err != nil {
		f.failedAt, f.failErr = time.Now(), fmt.Errorf("relay %s: %w", f.Addr, err)
		return nil, f.failErr
	}
	f.conn, f.failErr = c, nil
	return c, nil
}

// open starts a stream for name, reconnecting once if the old connection
// died. A connection that is alive is never closed here: it carries every
// other browser connection too.
func (f *Forwarder) open(name string) (*quic.Stream, error) {
	timeout := f.StreamTimeout
	if timeout == 0 {
		timeout = 10 * time.Second
	}
	for attempt := 0; attempt < 2; attempt++ {
		c, err := f.getConn(context.Background())
		if err != nil {
			return nil, err
		}
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		st, err := c.OpenStreamSync(ctx)
		cancel()
		if err == nil {
			if _, err = fmt.Fprintf(st, "%s\n", name); err == nil {
				return st, nil
			}
			st.CancelRead(1)
			st.CancelWrite(1)
		}
		if c.Context().Err() == nil {
			return nil, fmt.Errorf("tunnel stream for %s: %w", name, err)
		}
	}
	return nil, errors.New("could not open tunnel stream")
}

// ServeTLS accepts browser connections and routes them by SNI.
func (f *Forwarder) ServeTLS(l net.Listener) error {
	return serveLoop(l, f.HandleTLS)
}

// HandleTLS carries one browser connection to the relay, routed by SNI.
func (f *Forwarder) HandleTLS(c net.Conn) {
	name, hello, err := peekSNI(c, 10*time.Second)
	if err != nil {
		return
	}
	st, err := f.open(normalize(name))
	if err != nil {
		log.Printf("forwarder: %v", err)
		return
	}
	defer finish(st)
	if err := writeWithin(st, hello, stallTimeout); err != nil {
		return
	}
	pipe(c, st)
}

// ServeFixed sends every connection on l to one name (e.g. DNS-over-TLS
// to ns1.selfnet).
func (f *Forwarder) ServeFixed(l net.Listener, name string) error {
	return serveLoop(l, func(c net.Conn) {
		st, err := f.open(name)
		if err != nil {
			log.Printf("forwarder: %v", err)
			return
		}
		defer finish(st)
		pipe(c, st)
	})
}

func serveLoop(l net.Listener, h func(net.Conn)) error {
	for {
		c, err := l.Accept()
		if err != nil {
			return err
		}
		go func() { defer c.Close(); h(c) }()
	}
}

// inNamespaces accepts any Selfnet name: at least two labels and not under
// a real internet ending. Which names actually have a site is decided by
// the agents' tokens.
func inNamespaces(name string) bool {
	i := strings.LastIndex(name, ".")
	return i > 0 && !trust.IsReal(name[i+1:])
}

// streamConn makes a QUIC stream usable as a net.Conn (for http clients).
type streamConn struct {
	*quic.Stream
	name string
}

type nameAddr string

func (a nameAddr) Network() string { return "selfnet" }
func (a nameAddr) String() string  { return string(a) }

// Close ends both directions and unblocks calls in progress, as net.Conn
// promises. The stream's own Close only ends ours (see finish).
func (c streamConn) Close() error {
	c.CancelRead(0)
	_ = c.SetWriteDeadline(time.Now())
	return c.Stream.Close()
}

func (c streamConn) LocalAddr() net.Addr  { return nameAddr("local") }
func (c streamConn) RemoteAddr() net.Addr { return nameAddr(c.name) }

// DialName opens a raw connection to a Selfnet name through the relay, e.g.
// to talk HTTPS to registry.selfnet from a machine with no Selfnet resolver.
func (f *Forwarder) DialName(name string) (net.Conn, error) {
	st, err := f.open(normalize(name))
	if err != nil {
		return nil, err
	}
	return streamConn{st, name}, nil
}
