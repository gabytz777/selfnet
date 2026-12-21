// Package relay forwards HTTPS connections to Selfnet sites behind NAT/CGNAT.
//
// The relay reads only the server name (SNI) from the TLS ClientHello and
// passes the still-encrypted connection through a tunnel to the site's
// agent. It never holds site keys and cannot decrypt traffic.
package relay

import (
	"bytes"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"time"
)

var errSNIRead = errors.New("sni captured")

// peekSNI reads the ClientHello from conn and returns the requested server
// name plus every byte consumed, so they can be replayed to the backend.
func peekSNI(conn net.Conn, timeout time.Duration) (string, []byte, error) {
	var buf bytes.Buffer
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	defer conn.SetReadDeadline(time.Time{})

	var sni string
	rec := &recordConn{r: io.TeeReader(conn, &buf)}
	err := tls.Server(rec, &tls.Config{
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			sni = h.ServerName
			return nil, errSNIRead
		},
	}).Handshake()
	if sni == "" {
		if err == nil || errors.Is(err, errSNIRead) {
			err = errors.New("client sent no server name")
		}
		return "", nil, err
	}
	return sni, buf.Bytes(), nil
}

// recordConn is a read-only net.Conn for the throwaway handshake.
type recordConn struct {
	net.Conn
	r io.Reader
}

func (c *recordConn) Read(p []byte) (int, error)       { return c.r.Read(p) }
func (c *recordConn) Write(p []byte) (int, error)      { return 0, io.ErrClosedPipe }
func (c *recordConn) Close() error                     { return nil }
func (c *recordConn) SetDeadline(time.Time) error      { return nil }
func (c *recordConn) SetReadDeadline(time.Time) error  { return nil }
func (c *recordConn) SetWriteDeadline(time.Time) error { return nil }
func (c *recordConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *recordConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
