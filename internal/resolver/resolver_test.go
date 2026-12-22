package resolver

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"selfnet/internal/zone"
)

const testZone = `$ORIGIN selfnet.
$TTL 300
@     IN SOA ns1 admin 1 3600 600 86400 60
hello IN A 10.0.0.1
www   IN CNAME hello
`

// zoneExchanger answers from a zone in-process, counting calls.
type zoneExchanger struct {
	h     dns.HandlerFunc
	calls atomic.Int32
}

func (z *zoneExchanger) Exchange(_ context.Context, req *dns.Msg) (*dns.Msg, error) {
	z.calls.Add(1)
	rec := &recorder{}
	z.h(rec, req)
	return rec.msg, nil
}

type recorder struct {
	dns.ResponseWriter
	msg *dns.Msg
}

func (r *recorder) WriteMsg(m *dns.Msg) error { r.msg = m; return nil }

// fixed returns a canned response (or error).
type fixed struct {
	fn    func(req *dns.Msg) (*dns.Msg, error)
	calls atomic.Int32
}

func (f *fixed) Exchange(_ context.Context, req *dns.Msg) (*dns.Msg, error) {
	f.calls.Add(1)
	return f.fn(req)
}

func aReply(ip string) func(*dns.Msg) (*dns.Msg, error) {
	return func(req *dns.Msg) (*dns.Msg, error) {
		m := new(dns.Msg)
		m.SetReply(req)
		rr, _ := dns.NewRR(req.Question[0].Name + " 60 IN A " + ip)
		m.Answer = []dns.RR{rr}
		return m, nil
	}
}

func setup(t *testing.T) (*Resolver, *zoneExchanger, *fixed) {
	t.Helper()
	z, err := zone.Parse(strings.NewReader(testZone), "selfnet.", "test")
	if err != nil {
		t.Fatal(err)
	}
	sn := &zoneExchanger{h: zone.Handler(z)}
	up := &fixed{fn: aReply("93.184.216.34")}
	return New([]string{"selfnet"}, sn, up), sn, up
}

func query(r *Resolver, name string, t uint16) *dns.Msg {
	q := new(dns.Msg)
	q.SetQuestion(name, t)
	return r.Resolve(context.Background(), q)
}

func TestRoutesSelfnetToSelfnet(t *testing.T) {
	r, sn, up := setup(t)
	m := query(r, "hello.selfnet.", dns.TypeA)
	if m.Rcode != dns.RcodeSuccess || len(m.Answer) != 1 || m.Answer[0].(*dns.A).A.String() != "10.0.0.1" {
		t.Fatalf("bad answer: %v", m)
	}
	if sn.calls.Load() != 1 || up.calls.Load() != 0 {
		t.Fatalf("selfnet=%d upstream=%d", sn.calls.Load(), up.calls.Load())
	}
}

func TestRoutesOthersUpstream(t *testing.T) {
	r, sn, up := setup(t)
	for _, n := range []string{"google.com.", "wikipedia.org.", "selfnet.com.", "notselfnet."} {
		if m := query(r, n, dns.TypeA); m.Rcode != dns.RcodeSuccess {
			t.Fatalf("%s: %s", n, dns.RcodeToString[m.Rcode])
		}
	}
	if sn.calls.Load() != 0 || up.calls.Load() != 4 {
		t.Fatalf("selfnet=%d upstream=%d", sn.calls.Load(), up.calls.Load())
	}
}

func TestCaseInsensitiveAndCNAME(t *testing.T) {
	r, _, _ := setup(t)
	m := query(r, "WWW.SelfNet.", dns.TypeA)
	if len(m.Answer) != 2 {
		t.Fatalf("want CNAME+A, got %v", m.Answer)
	}
}

func TestNXDOMAINNeverLeaksUpstream(t *testing.T) {
	r, _, up := setup(t)
	m := query(r, "missing.selfnet.", dns.TypeA)
	if m.Rcode != dns.RcodeNameError {
		t.Fatalf("want NXDOMAIN, got %s", dns.RcodeToString[m.Rcode])
	}
	if up.calls.Load() != 0 {
		t.Fatal("selfnet name was sent to the conventional provider")
	}
}

func TestCacheHit(t *testing.T) {
	r, sn, _ := setup(t)
	query(r, "hello.selfnet.", dns.TypeA)
	query(r, "hello.selfnet.", dns.TypeA)
	if sn.calls.Load() != 1 {
		t.Fatalf("expected 1 node call, got %d", sn.calls.Load())
	}
}

func TestCacheExpiry(t *testing.T) {
	c := NewCache(time.Hour)
	now := time.Unix(1000, 0)
	c.now = func() time.Time { return now }
	q := dns.Question{Name: "a.selfnet.", Qtype: dns.TypeA, Qclass: dns.ClassINET}
	m := new(dns.Msg)
	m.SetQuestion(q.Name, q.Qtype)
	rr, _ := dns.NewRR("a.selfnet. 10 IN A 1.2.3.4")
	m.Answer = []dns.RR{rr}
	c.Put(q, m)
	now = now.Add(4 * time.Second)
	got := c.Get(q)
	if got == nil || got.Answer[0].Header().Ttl != 6 {
		t.Fatalf("want TTL 6, got %v", got)
	}
	now = now.Add(7 * time.Second)
	if c.Get(q) != nil {
		t.Fatal("entry should have expired")
	}
}

func TestDisableBlocksOnlySelfnet(t *testing.T) {
	r, _, _ := setup(t)
	r.SetEnabled(false)
	if m := query(r, "hello.selfnet.", dns.TypeA); m.Rcode != dns.RcodeNameError {
		t.Fatal("disabled resolver still answered selfnet")
	}
	if m := query(r, "google.com.", dns.TypeA); m.Rcode != dns.RcodeSuccess {
		t.Fatal("disabling selfnet broke normal DNS")
	}
}

func TestRejectsPoisoning(t *testing.T) {
	cases := map[string]string{
		"out-of-zone record": "bank.com. 60 IN A 6.6.6.6",
		"CNAME out of zone":  "hello.selfnet. 60 IN CNAME evil.com.",
	}
	for name, bad := range cases {
		t.Run(name, func(t *testing.T) {
			evil := &fixed{fn: func(req *dns.Msg) (*dns.Msg, error) {
				m := new(dns.Msg)
				m.SetReply(req)
				rr, _ := dns.NewRR(bad)
				m.Answer = []dns.RR{rr}
				return m, nil
			}}
			r := New([]string{"selfnet"}, evil, &fixed{fn: aReply("1.1.1.1")})
			if m := query(r, "hello.selfnet.", dns.TypeA); m.Rcode != dns.RcodeServerFailure {
				t.Fatalf("poisoned answer accepted: %v", m)
			}
			if r.Cache.Get(dns.Question{Name: "hello.selfnet.", Qtype: dns.TypeA, Qclass: dns.ClassINET}) != nil {
				t.Fatal("poisoned answer was cached")
			}
		})
	}
}

func TestRejectsQuestionMismatch(t *testing.T) {
	up := &fixed{fn: func(req *dns.Msg) (*dns.Msg, error) {
		m := new(dns.Msg)
		m.SetQuestion("other.com.", dns.TypeA)
		m.Response = true
		return m, nil
	}}
	r := New([]string{"selfnet"}, &fixed{fn: aReply("1.1.1.1")}, up)
	if m := query(r, "google.com.", dns.TypeA); m.Rcode != dns.RcodeServerFailure {
		t.Fatal("mismatched response accepted")
	}
}

func TestFailover(t *testing.T) {
	dead := &fixed{fn: func(*dns.Msg) (*dns.Msg, error) { return nil, errors.New("timeout") }}
	good := &fixed{fn: aReply("10.0.0.2")}
	fo := &Failover{Nodes: []Exchanger{dead, good}, Cooldown: time.Minute}
	r := New([]string{"selfnet"}, fo, &fixed{fn: aReply("1.1.1.1")})
	r.Cache = NewCache(0) // disable caching
	for i := 0; i < 3; i++ {
		if m := query(r, "hello.selfnet.", dns.TypeA); m.Rcode != dns.RcodeSuccess {
			t.Fatalf("query %d failed", i)
		}
	}
	if dead.calls.Load() != 1 {
		t.Fatalf("dead node should be skipped during cooldown, called %d times", dead.calls.Load())
	}
}

func TestAllNodesDown(t *testing.T) {
	dead := &fixed{fn: func(*dns.Msg) (*dns.Msg, error) { return nil, errors.New("down") }}
	fo := &Failover{Nodes: []Exchanger{dead, dead}, Cooldown: time.Minute}
	if _, err := fo.Exchange(context.Background(), new(dns.Msg).SetQuestion("a.selfnet.", dns.TypeA)); !errors.Is(err, ErrAllNodesDown) {
		t.Fatalf("want ErrAllNodesDown, got %v", err)
	}
}

func TestLocalIPRewrite(t *testing.T) {
	r, _, _ := setup(t)
	r.LocalIP = net.ParseIP("127.53.0.1").To4()
	m := query(r, "www.selfnet.", dns.TypeA)
	if len(m.Answer) != 2 || m.Answer[1].(*dns.A).A.String() != "127.53.0.1" {
		t.Fatalf("not rewritten: %v", m.Answer)
	}
	if m := query(r, "google.com.", dns.TypeA); m.Answer[0].(*dns.A).A.String() == "127.53.0.1" {
		t.Fatal("non-selfnet answer rewritten")
	}
}

func TestSetNamespacesDropsReal(t *testing.T) {
	r := New([]string{"selfnet"}, nil, nil)
	r.SetNamespaces([]string{"selfnet", "com", "Lige.", "org", "brandnew", "a.b", "lige"})
	if got := strings.Join(r.Namespaces(), ","); got != "brandnew,lige,selfnet" {
		t.Fatalf("got %s", got)
	}
	if r.NamespaceOf("google.com.") != "" || r.NamespaceOf("x.brandnew.") != "brandnew." {
		t.Fatal("routing wrong")
	}
}

func TestSetNamespacesDropsUnsafeEndings(t *testing.T) {
	r := New([]string{"selfnet", "x';Start-Process calc;'", "a b", "com", "lige", "x\ny"}, nil, nil)
	if got := strings.Join(r.Namespaces(), ","); got != "lige,selfnet" {
		t.Fatalf("got %s", got)
	}
}

type udpWriter struct {
	recorder
}

func (udpWriter) RemoteAddr() net.Addr { return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5000} }

func TestLargeUDPAnswerIsTruncated(t *testing.T) {
	big := &fixed{fn: func(req *dns.Msg) (*dns.Msg, error) {
		m := new(dns.Msg)
		m.SetReply(req)
		for i := 0; i < 60; i++ {
			rr, _ := dns.NewRR(req.Question[0].Name + " 60 IN TXT \"" + strings.Repeat("x", 100) + "\"")
			m.Answer = append(m.Answer, rr)
		}
		return m, nil
	}}
	r := New([]string{"selfnet"}, big, big)
	req := new(dns.Msg)
	req.SetQuestion("big.example.", dns.TypeTXT)
	w := &udpWriter{}
	r.ServeDNS(w, req)
	b, _ := w.msg.Pack()
	if !w.msg.Truncated || len(b) > dns.MinMsgSize {
		t.Fatalf("tc=%v size=%d", w.msg.Truncated, len(b))
	}
	// The cached copy stays whole for TCP clients.
	if full := r.Resolve(context.Background(), req); full.Truncated || len(full.Answer) != 60 {
		t.Fatalf("cache damaged: tc=%v answers=%d", full.Truncated, len(full.Answer))
	}
}

func TestCacheForgetsNamesNeverAskedAgain(t *testing.T) {
	c := NewCache(time.Hour)
	now := time.Unix(1000, 0)
	c.now = func() time.Time { return now }
	reply := func(name string) (dns.Question, *dns.Msg) {
		q := dns.Question{Name: name, Qtype: dns.TypeA, Qclass: dns.ClassINET}
		m := new(dns.Msg)
		m.SetQuestion(name, dns.TypeA)
		rr, _ := dns.NewRR(name + " 30 IN A 10.0.0.1")
		m.Answer = []dns.RR{rr}
		return q, m
	}
	for i := 0; i < 100; i++ {
		c.Put(reply(fmt.Sprintf("a%d.example.", i)))
	}
	now = now.Add(2 * time.Minute) // all expired, none asked again
	c.Put(reply("fresh.example."))
	if n := c.Len(); n != 1 {
		t.Fatalf("%d entries kept, want 1", n)
	}

	c.MaxEntries = 10
	for i := 0; i < 50; i++ {
		c.Put(reply(fmt.Sprintf("b%d.example.", i)))
	}
	if n := c.Len(); n > 10 {
		t.Fatalf("cache grew to %d past its cap of 10", n)
	}
}

func TestNewEndingIsNotStuckOnCachedNXDOMAIN(t *testing.T) {
	up := &fixed{fn: func(req *dns.Msg) (*dns.Msg, error) {
		m := new(dns.Msg)
		m.SetRcode(req, dns.RcodeNameError)
		soa, _ := dns.NewRR(". 3600 IN SOA a. b. 1 1 1 1 3600")
		m.Ns = []dns.RR{soa}
		return m, nil
	}}
	sn := &fixed{fn: aReply("10.0.0.9")}
	r := New([]string{"selfnet"}, sn, up)
	req := new(dns.Msg)
	req.SetQuestion("site.newend.", dns.TypeA)
	if got := r.Resolve(context.Background(), req); got.Rcode != dns.RcodeNameError {
		t.Fatalf("before: rcode %d", got.Rcode)
	}
	r.SetNamespaces([]string{"selfnet", "newend"})
	got := r.Resolve(context.Background(), req)
	if got.Rcode != dns.RcodeSuccess || len(got.Answer) != 1 {
		t.Fatalf("after the ending was added: %v", got)
	}
}

// When the system also asks its own DNS servers, names outside Selfnet are
// refused, so no other provider learns about them.
func TestRefuseOthersKeepsOrdinaryNamesHome(t *testing.T) {
	r, sn, up := setup(t)
	refuse := true
	r.RefuseOthers = func() bool { return refuse }
	if m := query(r, "example.com.", dns.TypeA); m.Rcode != dns.RcodeRefused || up.calls.Load() != 0 {
		t.Fatalf("got %s after %d upstream calls", dns.RcodeToString[m.Rcode], up.calls.Load())
	}
	if m := query(r, "hello.selfnet.", dns.TypeA); m.Rcode != dns.RcodeSuccess || sn.calls.Load() != 1 {
		t.Fatalf("a Selfnet name stopped working: %v", m)
	}
	refuse = false // the system has no DNS server of its own any more
	if m := query(r, "example.com.", dns.TypeA); m.Rcode != dns.RcodeSuccess || up.calls.Load() != 1 {
		t.Fatalf("got %s: nobody else can answer it", dns.RcodeToString[m.Rcode])
	}
}
