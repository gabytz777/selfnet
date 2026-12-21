package resolver

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// Exchanger sends one DNS query and returns the response.
type Exchanger interface {
	Exchange(ctx context.Context, req *dns.Msg) (*dns.Msg, error)
}

// DNSClient talks classic DNS (UDP, retrying over TCP when truncated) or
// DNS-over-TLS when Net is "tcp-tls".
type DNSClient struct {
	Addr   string
	Client *dns.Client
}

func NewDNSClient(addr, network string, timeout time.Duration) *DNSClient {
	return &DNSClient{Addr: addr, Client: &dns.Client{Net: network, Timeout: timeout}}
}

// NewDoTClient talks DNS-over-TLS, verifying the server with cfg (for
// Selfnet nodes: the Selfnet root only, so nobody else can answer).
func NewDoTClient(addr string, cfg *tls.Config, timeout time.Duration) *DNSClient {
	return &DNSClient{Addr: addr, Client: &dns.Client{Net: "tcp-tls", Timeout: timeout, TLSConfig: cfg}}
}

func (c *DNSClient) Exchange(ctx context.Context, req *dns.Msg) (*dns.Msg, error) {
	resp, _, err := c.Client.ExchangeContext(ctx, req, c.Addr)
	if err == nil && resp.Truncated && c.Client.Net == "udp" {
		tcp := *c.Client
		tcp.Net = "tcp"
		resp, _, err = tcp.ExchangeContext(ctx, req, c.Addr)
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", c.Addr, err)
	}
	return resp, nil
}

// DoHClient speaks DNS-over-HTTPS (RFC 8484, POST).
type DoHClient struct {
	URL  string
	HTTP *http.Client
}

func NewDoHClient(url string, timeout time.Duration) *DoHClient {
	return &DoHClient{URL: url, HTTP: &http.Client{Timeout: timeout}}
}

func (c *DoHClient) Exchange(ctx context.Context, req *dns.Msg) (*dns.Msg, error) {
	q := req.Copy()
	q.Id = 0 // RFC 8484 recommends ID 0 for cache friendliness
	wire, err := q.Pack()
	if err != nil {
		return nil, err
	}
	hreq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.URL, bytes.NewReader(wire))
	if err != nil {
		return nil, err
	}
	hreq.Header.Set("Content-Type", "application/dns-message")
	hreq.Header.Set("Accept", "application/dns-message")
	hresp, err := c.HTTP.Do(hreq)
	if err != nil {
		return nil, fmt.Errorf("doh %s: %w", c.URL, err)
	}
	defer hresp.Body.Close()
	if hresp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("doh %s: HTTP %d", c.URL, hresp.StatusCode)
	}
	if ct := hresp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/dns-message") {
		return nil, fmt.Errorf("doh %s: unexpected content type %q", c.URL, ct)
	}
	body, err := io.ReadAll(io.LimitReader(hresp.Body, 65535))
	if err != nil {
		return nil, err
	}
	resp := new(dns.Msg)
	if err := resp.Unpack(body); err != nil {
		return nil, fmt.Errorf("doh %s: bad response: %w", c.URL, err)
	}
	resp.Id = req.Id
	return resp, nil
}

// Failover tries each node in order and returns the first usable answer.
// Nodes that fail are skipped for a cool-down period.
type Failover struct {
	Nodes    []Exchanger
	Cooldown time.Duration
	mu       sync.Mutex
	down     []time.Time
}

func (f *Failover) isDown(i int) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.down == nil {
		f.down = make([]time.Time, len(f.Nodes))
	}
	return time.Now().Before(f.down[i])
}

func (f *Failover) mark(i int, until time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.down[i] = until
}

var ErrAllNodesDown = errors.New("all nodes unavailable")

func (f *Failover) Exchange(ctx context.Context, req *dns.Msg) (*dns.Msg, error) {
	var errs []error
	for pass := 0; pass < 2; pass++ { // second pass retries nodes in cool-down
		for i, n := range f.Nodes {
			inCooldown := f.isDown(i)
			if (pass == 0) == inCooldown {
				continue
			}
			resp, err := n.Exchange(ctx, req)
			if err == nil && resp.Rcode != dns.RcodeServerFailure && resp.Rcode != dns.RcodeRefused {
				f.mark(i, time.Time{})
				return resp, nil
			}
			if err == nil {
				err = fmt.Errorf("node %d: rcode %s", i, dns.RcodeToString[resp.Rcode])
			}
			errs = append(errs, err)
			f.mark(i, time.Now().Add(f.Cooldown))
		}
	}
	return nil, fmt.Errorf("%w: %w", ErrAllNodesDown, errors.Join(errs...))
}
