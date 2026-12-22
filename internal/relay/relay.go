package relay

import (
	"bufio"
	"context"
	"crypto/subtle"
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

	"github.com/hashicorp/yamux"
	"github.com/quic-go/quic-go"
)

// Hello is the first message an agent sends after connecting.
type Hello struct {
	Token string   `json:"token"`
	Names []string `json:"names"`
}

// backend is a connected agent that the relay can open streams to.
type backend interface {
	Open() (io.ReadWriteCloser, error)
	IsClosed() bool
	Close() error
}

type yamuxBackend struct{ *yamux.Session }

func (y yamuxBackend) Open() (io.ReadWriteCloser, error) { return y.Session.Open() }

// Relay accepts public HTTPS connections and agent tunnels.
type Relay struct {
	// Tokens maps an agent token to the names (and their subdomains) it
	// may serve. This stops one site owner from hijacking another's name.
	Tokens map[string][]string
	// TokensFn, if set, is called on every agent login instead of using
	// Tokens, so the registry can add tokens without a restart.
	TokensFn func() map[string][]string

	mu       sync.Mutex
	sessions map[string]backend // lower-case name -> agent
	tokenOf  map[string]string  // lower-case name -> token it logged in with
}

func New(tokens map[string][]string) *Relay {
	return &Relay{Tokens: tokens, sessions: map[string]backend{}, tokenOf: map[string]string{}}
}

func (r *Relay) tokens() map[string][]string {
	if r.TokensFn != nil {
		return r.TokensFn()
	}
	return r.Tokens
}

func normalize(n string) string { return strings.ToLower(strings.TrimSuffix(n, ".")) }

func covers(allowed, name string) bool {
	allowed = normalize(allowed)
	return name == allowed || strings.HasSuffix(name, "."+allowed)
}

// ServeAgents accepts agent tunnels on l (wrap l in TLS).
func (r *Relay) ServeAgents(l net.Listener) error {
	for {
		c, err := l.Accept()
		if err != nil {
			return err
		}
		go r.handleAgent(c)
	}
}

func (r *Relay) authorize(h Hello) error { return authorizeWith(r.tokens(), h) }

func authorizeWith(tokens map[string][]string, h Hello) error {
	for tok, allowed := range tokens {
		if subtle.ConstantTimeCompare([]byte(tok), []byte(h.Token)) != 1 {
			continue
		}
		for _, n := range h.Names {
			ok := false
			for _, a := range allowed {
				if covers(a, normalize(n)) {
					ok = true
				}
			}
			if !ok {
				return fmt.Errorf("token not allowed to serve %q", n)
			}
		}
		return nil
	}
	return errors.New("unknown token")
}

func (r *Relay) handleAgent(c net.Conn) {
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReader(c)
	line, err := readLine(br)
	var h Hello
	if err == nil {
		err = json.Unmarshal([]byte(line), &h)
	}
	if err == nil && len(h.Names) == 0 {
		err = errors.New("no names")
	}
	if err == nil {
		err = r.login(h)
	}
	if err != nil {
		fmt.Fprintf(c, "ERR %v\n", err)
		log.Printf("agent %s rejected: %v", c.RemoteAddr(), err)
		c.Close()
		return
	}
	fmt.Fprint(c, "OK\n")
	_ = c.SetDeadline(time.Time{})

	sess, err := yamux.Client(&bufConn{Conn: c, r: br}, nil)
	if err != nil {
		c.Close()
		r.release(h.Names, nil)
		return
	}
	b := yamuxBackend{sess}
	r.claim(h.Names, h.Token, b)
	log.Printf("agent %s serving %v", c.RemoteAddr(), h.Names)
	<-sess.CloseChan()
	r.release(h.Names, b)
	log.Printf("agent %s disconnected (%v)", c.RemoteAddr(), h.Names)
}

// login checks an agent's token and reserves its names.
func (r *Relay) login(h Hello) error {
	if len(h.Names) == 0 {
		return errors.New("no names")
	}
	if err := r.authorize(h); err != nil {
		return err
	}
	return r.claim(h.Names, h.Token, nil)
}

// claim reserves names. With sess == nil it only checks availability and
// marks them pending; a second call stores the live session.
func (r *Relay) claim(names []string, token string, sess backend) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if sess == nil {
		for _, n := range names {
			if s, ok := r.sessions[normalize(n)]; ok && (s == nil || !s.IsClosed()) {
				return fmt.Errorf("%s is already served by another agent", n)
			}
		}
	}
	for _, n := range names {
		r.sessions[normalize(n)] = sess
		r.tokenOf[normalize(n)] = token
	}
	return nil
}

// Enforce re-checks live agents against the current tokens every interval
// until ctx ends, so a name that is suspended, expires or is transferred
// (its token replaced) stops being served, and the new owner can connect.
func (r *Relay) Enforce(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			r.recheck()
		}
	}
}

// recheck drops every live agent whose token no longer covers its names.
func (r *Relay) recheck() {
	tokens := r.tokens()
	r.mu.Lock()
	var drop []backend
	for n, sess := range r.sessions {
		if sess == nil {
			continue // still logging in; login checked the token just now
		}
		if authorizeWith(tokens, Hello{Token: r.tokenOf[n], Names: []string{n}}) != nil {
			drop = append(drop, sess)
		}
	}
	for _, sess := range drop {
		for n, s := range r.sessions {
			if s == sess {
				delete(r.sessions, n)
				delete(r.tokenOf, n)
			}
		}
	}
	r.mu.Unlock()
	for _, sess := range drop {
		log.Printf("relay: token revoked; disconnecting agent")
		_ = sess.Close()
	}
}

func (r *Relay) release(names []string, sess backend) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, n := range names {
		if s, ok := r.sessions[normalize(n)]; ok && s == sess {
			delete(r.sessions, normalize(n))
			delete(r.tokenOf, normalize(n))
		}
	}
}

// lookup finds the agent for name, trying parent names for subdomains.
func (r *Relay) lookup(name string) backend {
	r.mu.Lock()
	defer r.mu.Unlock()
	for n := normalize(name); n != ""; {
		if s := r.sessions[n]; s != nil && !s.IsClosed() {
			return s
		}
		i := strings.IndexByte(n, '.')
		if i < 0 {
			break
		}
		n = n[i+1:]
	}
	return nil
}

// ServePublic accepts browser connections on l (plain TCP, not TLS).
func (r *Relay) ServePublic(l net.Listener) error {
	for {
		c, err := l.Accept()
		if err != nil {
			return err
		}
		go r.handlePublic(c)
	}
}

func (r *Relay) handlePublic(c net.Conn) {
	defer c.Close()
	name, hello, err := peekSNI(c, 10*time.Second)
	if err != nil {
		return
	}
	sess := r.lookup(name)
	if sess == nil {
		log.Printf("no agent for %q", name)
		return // browser sees a connection error, never a wrong site
	}
	st, err := sess.Open()
	if err != nil {
		return
	}
	defer finish(st)
	if _, err := fmt.Fprintf(st, "%s\n", normalize(name)); err != nil {
		return
	}
	if err := writeWithin(st, hello, stallTimeout); err != nil {
		return
	}
	pipe(c, st)
}

// maxLine limits the first line of a connection or stream, which is read
// before anyone has logged in. It has room for hundreds of names.
const maxLine = 64 << 10

func readLine(br *bufio.Reader) (string, error) {
	var line []byte
	for {
		part, err := br.ReadSlice('\n')
		line = append(line, part...)
		if len(line) > maxLine {
			return "", errors.New("first line is too long")
		}
		if err != bufio.ErrBufferFull {
			return string(line), err
		}
	}
}

// stallTimeout ends a connection whose receiver doesn't take even one buffer
// (32 KB) in this long, such as a paused download. The data waiting for it
// takes up room that the whole tunnel shares, and browsers ask for the rest
// again when they resume.
const stallTimeout = 2 * time.Minute

// pipe copies both ways until both directions have ended.
func pipe(a, b io.ReadWriteCloser) { pipeStall(a, b, stallTimeout) }

func pipeStall(a, b io.ReadWriteCloser, stall time.Duration) {
	var wg sync.WaitGroup
	wg.Go(func() { copyStream(a, b, stall) })
	wg.Go(func() { copyStream(b, a, stall) })
	wg.Wait()
}

// copyStream copies src to dst until src ends or dst takes no more.
func copyStream(dst, src io.ReadWriteCloser, stall time.Duration) {
	buf := make([]byte, 32<<10)
	for {
		n, rerr := src.Read(buf)
		if n > 0 {
			if err := writeWithin(dst, buf[:n], stall); err != nil {
				// Tell the sender to stop, and drop what is still queued.
				cancelRead(src)
				cancelWrite(dst)
				// A failed write only ends this direction: the reply to an
				// upload that was refused may still be on its way. A stalled
				// receiver isn't coming back, so end both.
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() {
					cancelWrite(src)
					finish(src)
					finish(dst)
				}
				return
			}
		}
		if rerr != nil {
			break
		}
	}
	if cw, ok := dst.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	} else {
		_ = dst.Close()
	}
}

// writeWithin writes p, giving up when the receiver takes too long.
func writeWithin(dst io.Writer, p []byte, d time.Duration) error {
	if s, ok := dst.(interface{ SetWriteDeadline(time.Time) error }); ok {
		_ = s.SetWriteDeadline(time.Now().Add(d))
	}
	_, err := dst.Write(p)
	return err
}

// finish ends a stream in both directions. Closing a QUIC stream only ends
// our side: what the other side sent and nobody read would stay in the
// receive window, which all streams of the tunnel share, until nothing else
// fits and every site stops loading.
func finish(c io.Closer) {
	cancelRead(c)
	_ = c.Close()
}

func cancelRead(v any) {
	if s, ok := v.(interface{ CancelRead(quic.StreamErrorCode) }); ok {
		s.CancelRead(0)
	}
}

func cancelWrite(v any) {
	if s, ok := v.(interface{ CancelWrite(quic.StreamErrorCode) }); ok {
		s.CancelWrite(0)
	}
}

type bufConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// AgentTLS builds the agent-side TLS config that trusts only the Selfnet root.
func AgentTLS(rootPEM []byte, serverName string) (*tls.Config, error) {
	pool := newPool(rootPEM)
	if pool == nil {
		return nil, errors.New("invalid Selfnet root certificate")
	}
	return &tls.Config{RootCAs: pool, ServerName: serverName, MinVersion: tls.VersionTLS13}, nil
}
