package relay

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"strings"
	"time"

	"github.com/hashicorp/yamux"
	"github.com/quic-go/quic-go"
)

func newPool(pemData []byte) *x509.CertPool {
	p := x509.NewCertPool()
	if !p.AppendCertsFromPEM(pemData) {
		return nil
	}
	return p
}

// Agent keeps an outgoing tunnel to a relay and forwards incoming streams
// to a local HTTPS backend. Only outgoing connections are made, so it works
// behind CGNAT without port forwarding.
type Agent struct {
	RelayAddr string
	TLS       *tls.Config
	Token     string
	Names     []string
	Backend   string // e.g. 127.0.0.1:9443 (the site terminates TLS itself)
	// QUIC, if true, connects to RelayAddr over QUIC (UDP) instead of TLS
	// over TCP. Use it when the relay sits behind a UDP-only tunnel.
	QUIC bool
}

// Run reconnects with backoff until ctx is cancelled.
func (a *Agent) Run(ctx context.Context) error {
	backoff := time.Second
	for ctx.Err() == nil {
		start := time.Now()
		err := a.session(ctx)
		if ctx.Err() != nil {
			break
		}
		if time.Since(start) > time.Minute {
			backoff = time.Second
		}
		log.Printf("agent: tunnel down (%v); retrying in %s", err, backoff)
		select {
		case <-time.After(backoff):
		case <-ctx.Done():
		}
		if backoff < time.Minute {
			backoff *= 2
		}
	}
	return ctx.Err()
}

func (a *Agent) session(ctx context.Context) error {
	if a.QUIC {
		return a.sessionQUIC(ctx)
	}
	d := tls.Dialer{Config: a.TLS, NetDialer: &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}}
	c, err := d.DialContext(ctx, "tcp", a.RelayAddr)
	if err != nil {
		return err
	}
	defer c.Close()
	hello, _ := json.Marshal(Hello{Token: a.Token, Names: a.Names})
	if _, err := c.Write(append(hello, '\n')); err != nil {
		return err
	}
	br := bufio.NewReader(c)
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	line, err := br.ReadString('\n')
	if err != nil {
		return err
	}
	if strings.TrimSpace(line) != "OK" {
		return fmt.Errorf("relay refused: %s", strings.TrimSpace(line))
	}
	_ = c.SetReadDeadline(time.Time{})
	sess, err := yamux.Server(&bufConn{Conn: c, r: br}, nil)
	if err != nil {
		return err
	}
	defer sess.Close()
	go func() { <-ctx.Done(); sess.Close() }()
	log.Printf("agent: serving %v via %s", a.Names, a.RelayAddr)
	for {
		st, err := sess.Accept()
		if err != nil {
			return err
		}
		go a.forward(st)
	}
}

func (a *Agent) forward(st net.Conn) {
	defer st.Close()
	br := bufio.NewReader(st)
	if _, err := br.ReadString('\n'); err != nil { // requested name; one backend for now
		return
	}
	be, err := net.DialTimeout("tcp", a.Backend, 5*time.Second)
	if err != nil {
		log.Printf("agent: backend %s: %v", a.Backend, err)
		return
	}
	defer be.Close()
	pipe(&bufConn{Conn: st, r: br}, be)
}

func (a *Agent) sessionQUIC(ctx context.Context) error {
	cfg := a.TLS.Clone()
	cfg.NextProtos = []string{ALPN}
	dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	c, err := quic.DialAddr(dctx, a.RelayAddr, cfg, QUICConfig())
	cancel()
	if err != nil {
		return err
	}
	defer c.CloseWithError(0, "bye")
	ctl, err := c.OpenStreamSync(ctx)
	if err != nil {
		return err
	}
	hello, _ := json.Marshal(Hello{Token: a.Token, Names: a.Names})
	if _, err := fmt.Fprintf(ctl, "AGENT %s\n", hello); err != nil {
		return err
	}
	_ = ctl.SetReadDeadline(time.Now().Add(10 * time.Second))
	line, err := bufio.NewReader(ctl).ReadString('\n')
	if err != nil {
		return err
	}
	if strings.TrimSpace(line) != "OK" {
		return fmt.Errorf("relay refused: %s", strings.TrimSpace(line))
	}
	_ = ctl.SetReadDeadline(time.Time{})
	log.Printf("agent: serving %v via %s (QUIC)", a.Names, a.RelayAddr)
	for {
		st, err := c.AcceptStream(ctx)
		if err != nil {
			return err
		}
		go a.forwardStream(st)
	}
}

func (a *Agent) forwardStream(st *quic.Stream) {
	defer st.Close()
	br := bufio.NewReader(st)
	if _, err := br.ReadString('\n'); err != nil {
		return
	}
	be, err := net.DialTimeout("tcp", a.Backend, 5*time.Second)
	if err != nil {
		log.Printf("agent: backend %s: %v", a.Backend, err)
		st.CancelRead(1)
		return
	}
	defer be.Close()
	pipe(&rwc{br, st, st}, be)
}
