package resolver

import (
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// Cache stores responses until their smallest TTL expires.
type Cache struct {
	mu        sync.Mutex
	entries   map[cacheKey]cacheEntry
	maxTTL    time.Duration
	now       func() time.Time
	lastSweep time.Time
	// MaxEntries caps the cache; past it, expired entries go first,
	// then arbitrary ones.
	MaxEntries int
}

// DefaultMaxEntries is the default cache size cap.
const DefaultMaxEntries = 20000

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
	return &Cache{entries: map[cacheKey]cacheEntry{}, maxTTL: maxTTL, now: time.Now, MaxEntries: DefaultMaxEntries}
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
	defer c.mu.Unlock()
	if now.Sub(c.lastSweep) > time.Minute || len(c.entries) >= c.MaxEntries {
		c.sweep(now)
	}
	c.entries[keyFor(q)] = cacheEntry{msg: m.Copy(), expires: now.Add(ttl), stored: now}
}

// Len reports how many responses are cached.
func (c *Cache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}

// Flush empties the cache.
func (c *Cache) Flush() {
	c.mu.Lock()
	defer c.mu.Unlock()
	clear(c.entries)
}

// sweep drops expired entries, then arbitrary ones if still too full.
// Without it, every name ever looked up and never asked again would stay
// in memory for the life of the resolver.
func (c *Cache) sweep(now time.Time) {
	c.lastSweep = now
	for k, e := range c.entries {
		if !now.Before(e.expires) {
			delete(c.entries, k)
		}
	}
	for k := range c.entries {
		if len(c.entries) < c.MaxEntries {
			break
		}
		delete(c.entries, k)
	}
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
