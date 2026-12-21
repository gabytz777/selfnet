package resolver

import (
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// Cache stores responses until their smallest TTL expires.
type Cache struct {
	mu      sync.Mutex
	entries map[cacheKey]cacheEntry
	maxTTL  time.Duration
	now     func() time.Time
}

type cacheKey struct {
	name         string
	qtype, class uint16
}

type cacheEntry struct {
	msg     *dns.Msg
	expires time.Time
	stored  time.Time
}

// NewCache creates a cache. TTLs above maxTTL are capped.
func NewCache(maxTTL time.Duration) *Cache {
	return &Cache{entries: map[cacheKey]cacheEntry{}, maxTTL: maxTTL, now: time.Now}
}

func keyFor(q dns.Question) cacheKey {
	return cacheKey{strings.ToLower(q.Name), q.Qtype, q.Qclass}
}

// Get returns a copy of a cached response with TTLs counted down, or nil.
func (c *Cache) Get(q dns.Question) *dns.Msg {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[keyFor(q)]
	now := c.now()
	if !ok {
		return nil
	}
	if !now.Before(e.expires) {
		delete(c.entries, keyFor(q))
		return nil
	}
	elapsed := uint32(now.Sub(e.stored).Seconds())
	m := e.msg.Copy()
	for _, sec := range [][]dns.RR{m.Answer, m.Ns, m.Extra} {
		for _, rr := range sec {
			if rr.Header().Rrtype == dns.TypeOPT {
				continue
			}
			if rr.Header().Ttl > elapsed {
				rr.Header().Ttl -= elapsed
			} else {
				rr.Header().Ttl = 0
			}
		}
	}
	return m
}

// Put stores a successful or NXDOMAIN response. Other errors are not cached.
func (c *Cache) Put(q dns.Question, m *dns.Msg) {
	if m == nil || (m.Rcode != dns.RcodeSuccess && m.Rcode != dns.RcodeNameError) || m.Truncated {
		return
	}
	ttl := minTTL(m)
	if ttl > c.maxTTL {
		ttl = c.maxTTL
	}
	if ttl <= 0 {
		return
	}
	now := c.now()
	c.mu.Lock()
	c.entries[keyFor(q)] = cacheEntry{msg: m.Copy(), expires: now.Add(ttl), stored: now}
	c.mu.Unlock()
}

// minTTL is the smallest TTL in the answer, or for negative answers the
// SOA minimum (RFC 2308).
func minTTL(m *dns.Msg) time.Duration {
	var min uint32
	set := false
	for _, rr := range m.Answer {
		if !set || rr.Header().Ttl < min {
			min, set = rr.Header().Ttl, true
		}
	}
	if !set {
		for _, rr := range m.Ns {
			if soa, ok := rr.(*dns.SOA); ok {
				min = soa.Minttl
				if soa.Hdr.Ttl < min {
					min = soa.Hdr.Ttl
				}
				set = true
			}
		}
	}
	if !set {
		return 0
	}
	return time.Duration(min) * time.Second
}
