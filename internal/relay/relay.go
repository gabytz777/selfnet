package relay

import (
	"bufio"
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
}

func New(tokens map[string][]string) *Relay {
	return &Relay{Tokens: tokens, sessions: map[string]backend{}}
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

func (r *Relay) authorize(h Hello) error {
	for tok, allowed := range r.tokens() {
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
	line, err := br.ReadBytes('\n')
	var h Hello
	if err == nil {
		err = json.Unmarshal(line, &h)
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
	r.claim(h.Names, b)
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
	return r.claim(h.Names, nil)
}

// claim reserves names. With sess == nil it only checks availability and
// marks them pending; a second call stores the live session.
func (r *Relay) claim(names []string, sess backend) error {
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
	}
	return nil
}

func (r *Relay) release(names []string, sess backend) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, n := range names {
		if r.sessions[normalize(n)] == sess {
			delete(r.sessions, normalize(n))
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
	defer st.Close()
	if _, err := fmt.Fprintf(st, "%s\n", normalize(name)); err != nil {
		return
	}
	if _, err := st.Write(hello); err != nil {
		return
	}
	pipe(c, st)
}

// pipe copies both ways until either side finishes.
func pipe(a, b io.ReadWriteCloser) {
	done := make(chan struct{}, 2)
	cp := func(dst, src io.ReadWriteCloser) {
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = dst.Close()
		}
		done <- struct{}{}
	}
	go cp(a, b)
	go cp(b, a)
	<-done
	<-done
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
