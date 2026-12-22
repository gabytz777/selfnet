// Package resolver routes DNS queries: Selfnet namespaces go to Selfnet
// nodes, everything else to the user's conventional DNS provider.
package resolver

import (
	"context"
	"log"
	"net"
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"

	"selfnet/internal/trust"
)

// Resolver is a dns.Handler that dispatches by namespace.
type Resolver struct {
	ns       atomic.Pointer[[]string] // FQDNs, e.g. "selfnet."
	Selfnet  Exchanger                // Selfnet DNS nodes (usually a *Failover)
	Upstream Exchanger                // conventional DNS (DoH, DoT or plain)
	Cache    *Cache
	Timeout  time.Duration
	// LocalIP, when set, replaces the addresses in Selfnet A answers so
	// browsers connect to the local tunnel forwarder (AAAA answers are
	// dropped). Used when the relay is only reachable through a tunnel.
	LocalIP net.IP
	// RefuseOthers, when set and true, refuses names outside Selfnet
	// instead of forwarding them: the system asks its own DNS servers too.
	RefuseOthers func() bool
	enabled      atomic.Bool
}

func New(namespaces []string, selfnet, upstream Exchanger) *Resolver {
	r := &Resolver{Selfnet: selfnet, Upstream: upstream, Cache: NewCache(time.Hour), Timeout: 5 * time.Second}
	r.SetNamespaces(namespaces)
	r.enabled.Store(true)
	return r
}

// SetEnabled turns Selfnet resolution on or off. When off, Selfnet names
// get NXDOMAIN; normal browsing is unaffected either way.
func (r *Resolver) SetEnabled(on bool) { r.enabled.Store(on) }
func (r *Resolver) Enabled() bool      { return r.enabled.Load() }

// SetNamespaces replaces the endings routed to Selfnet (e.g. after
// fetching the registry's list). Real internet endings and anything that
// isn't a plain DNS label are always dropped, so a hostile list can never
// take over .com or smuggle text into the OS DNS configuration.
func (r *Resolver) SetNamespaces(list []string) {
	var out []string
	for _, n := range trust.CleanEndings(list) {
		out = append(out, dns.Fqdn(n))
	}
	sort.Strings(out)
	old := r.ns.Swap(&out)
	// Cached answers came from whichever side the routing chose at the
	// time: a new ending would keep the old internet's NXDOMAIN, and a
	// dropped one would keep Selfnet answers. Start over when it changes.
	if old != nil && !slices.Equal(*old, out) && r.Cache != nil {
		r.Cache.Flush()
	}
}

// Namespaces returns the routed endings without dots, e.g. ["lige", "selfnet"].
func (r *Resolver) Namespaces() []string {
	var out []string
	for _, n := range r.fqdns() {
		out = append(out, strings.TrimSuffix(n, "."))
	}
	return out
}

func (r *Resolver) fqdns() []string {
	if p := r.ns.Load(); p != nil {
		return *p
	}
	return nil
}

// NamespaceOf returns the Selfnet namespace a name belongs to, or "".
func (r *Resolver) NamespaceOf(name string) string {
	name = strings.ToLower(dns.Fqdn(name))
	for _, ns := range r.fqdns() {
		if dns.IsSubDomain(ns, name) {
			return ns
		}
	}
	return ""
}

func (r *Resolver) ServeDNS(w dns.ResponseWriter, req *dns.Msg) {
	resp := r.Resolve(context.Background(), req)
	if _, udp := w.RemoteAddr().(*net.UDPAddr); udp {
		// Fit the client's UDP buffer; TC tells it to retry over TCP.
		size := dns.MinMsgSize
		if o := req.IsEdns0(); o != nil && int(o.UDPSize()) > size {
			size = int(o.UDPSize())
		}
		resp.Truncate(size)
	}
	if err := w.WriteMsg(resp); err != nil {
		log.Printf("write response: %v", err)
	}
}

// Resolve answers req. It never returns nil.
func (r *Resolver) Resolve(ctx context.Context, req *dns.Msg) *dns.Msg {
	if len(req.Question) != 1 {
		return errorReply(req, dns.RcodeFormatError)
	}
	q := req.Question[0]
	ns := r.NamespaceOf(q.Name)

	if ns != "" && !r.Enabled() {
		return errorReply(req, dns.RcodeNameError)
	}
	if ns == "" && r.RefuseOthers != nil && r.RefuseOthers() {
		return errorReply(req, dns.RcodeRefused)
	}
	if cached := r.Cache.Get(q); cached != nil {
		cached.Id = req.Id
		return cached
	}

	ctx, cancel := context.WithTimeout(ctx, r.Timeout)
	defer cancel()
	out := new(dns.Msg)
	out.SetQuestion(q.Name, q.Qtype)
	out.Question[0].Qclass = q.Qclass
	out.RecursionDesired = true
	if o := req.IsEdns0(); o != nil {
		out.SetEdns0(o.UDPSize(), o.Do())
	}

	var resp *dns.Msg
	var err error
	if ns != "" {
		// Selfnet names are NEVER sent to the conventional provider:
		// that would leak them and let ICANN DNS answer for Selfnet.
		resp, err = r.Selfnet.Exchange(ctx, out)
		if err == nil {
			err = validateSelfnet(q, ns, resp)
		}
		if err == nil && r.LocalIP != nil {
			resp = r.toLocal(resp)
		}
	} else {
		resp, err = r.Upstream.Exchange(ctx, out)
		if err == nil {
			err = validateQuestion(q, resp)
		}
	}
	if err != nil {
		log.Printf("resolve %s %s: %v", q.Name, dns.TypeToString[q.Qtype], err)
		return errorReply(req, dns.RcodeServerFailure)
	}
	r.Cache.Put(q, resp)
	resp = resp.Copy()
	resp.Id = req.Id
	resp.RecursionAvailable = true
	return resp
}

func errorReply(req *dns.Msg, rcode int) *dns.Msg {
	m := new(dns.Msg)
	m.SetRcode(req, rcode)
	m.RecursionAvailable = true
	return m
}

// toLocal points Selfnet address answers at the local forwarder.
func (r *Resolver) toLocal(m *dns.Msg) *dns.Msg {
	m = m.Copy()
	ans := m.Answer[:0]
	for _, rr := range m.Answer {
		switch a := rr.(type) {
		case *dns.A:
			a.A = r.LocalIP
		case *dns.AAAA:
			continue
		}
		ans = append(ans, rr)
	}
	m.Answer = ans
	return m
}
