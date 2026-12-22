package zone

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/miekg/dns"
)

type rec struct {
	dns.ResponseWriter
	m *dns.Msg
}

func (r *rec) WriteMsg(m *dns.Msg) error { r.m = m; return nil }

func ask(s *Set, name string) *dns.Msg {
	r := &rec{}
	s.Handler()(r, new(dns.Msg).SetQuestion(name, dns.TypeA))
	return r.m
}

const soa = "@ IN SOA ns1.selfnet. admin.selfnet. 1 3600 600 86400 60\n"

func TestSetMultiZoneAndReload(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "selfnet.zone"), []byte("$TTL 60\n"+soa+"hello IN A 10.0.0.1\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "lige.zone"), []byte("$TTL 60\n"+soa+"mysite IN A 10.0.0.2\n"), 0o644)
	s := NewSet(dir)
	if m := ask(s, "mysite.lige."); len(m.Answer) != 1 {
		t.Fatalf("lige: %v", m)
	}
	if m := ask(s, "hello.selfnet."); len(m.Answer) != 1 {
		t.Fatalf("selfnet: %v", m)
	}
	if m := ask(s, "x.sam."); m.Rcode != dns.RcodeRefused {
		t.Fatalf("unknown namespace should be refused: %v", m)
	}
	// New record appears after reload; a broken file keeps the old version.
	time.Sleep(10 * time.Millisecond)
	os.WriteFile(filepath.Join(dir, "lige.zone"), []byte("$TTL 60\n"+soa+"mysite IN A 10.0.0.2\nplay.mysite IN A 10.0.0.3\n"), 0o644)
	s.Reload()
	if m := ask(s, "play.mysite.lige."); len(m.Answer) != 1 {
		t.Fatalf("reload: %v", m)
	}
	time.Sleep(10 * time.Millisecond)
	os.WriteFile(filepath.Join(dir, "lige.zone"), []byte("garbage {{{"), 0o644)
	s.Reload()
	if m := ask(s, "play.mysite.lige."); len(m.Answer) != 1 {
		t.Fatal("broken zone file took the namespace down")
	}
}

func TestWildcard(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "lige.zone"), []byte("$TTL 60\n"+soa+"mysite IN A 10.0.0.2\n*.mysite IN A 10.0.0.2\n"), 0o644)
	s := NewSet(dir)
	m := ask(s, "play.mysite.lige.")
	if len(m.Answer) != 1 || m.Answer[0].Header().Name != "play.mysite.lige." {
		t.Fatalf("wildcard: %v", m)
	}
	if m := ask(s, "other.lige."); m.Rcode != dns.RcodeNameError {
		t.Fatalf("wildcard leaked to sibling: %v", m)
	}
}

// Two CNAMEs that point at each other used to crash the DNS server.
func TestCNAMEsInACircle(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "lige.zone"), []byte("$TTL 60\n"+soa+
		"a IN CNAME b\nb IN CNAME A\nself IN CNAME self\nc IN CNAME d\nd IN CNAME site\nsite IN A 10.0.0.2\n"), 0o644)
	s := NewSet(dir)
	for name, want := range map[string]int{"a.lige.": 2, "self.lige.": 1, "c.lige.": 3} {
		if m := ask(s, name); m.Rcode != dns.RcodeSuccess || len(m.Answer) != want {
			t.Errorf("%s: want %d records, got %v", name, want, m)
		}
	}
}
