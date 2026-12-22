// Package zone loads a Selfnet zone file and answers lookups from it.
package zone

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/miekg/dns"
)

// Zone is an in-memory authoritative zone.
type Zone struct {
	Origin  string              // e.g. "selfnet."
	records map[string][]dns.RR // keyed by lower-case owner name
	soa     *dns.SOA
}

// Load parses a standard RFC 1035 zone file.
func Load(path, origin string) (*Zone, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open zone %s: %w", path, err)
	}
	defer f.Close()
	return Parse(f, origin, path)
}

// Parse reads zone data from r.
func Parse(r io.Reader, origin, name string) (*Zone, error) {
	z := &Zone{Origin: dns.Fqdn(strings.ToLower(origin)), records: map[string][]dns.RR{}}
	zp := dns.NewZoneParser(r, z.Origin, name)
	for rr, ok := zp.Next(); ok; rr, ok = zp.Next() {
		owner := strings.ToLower(rr.Header().Name)
		if !dns.IsSubDomain(z.Origin, owner) {
			return nil, fmt.Errorf("record %q is outside zone %s", owner, z.Origin)
		}
		if soa, isSOA := rr.(*dns.SOA); isSOA {
			z.soa = soa
		}
		z.records[owner] = append(z.records[owner], rr)
	}
	if err := zp.Err(); err != nil {
		return nil, fmt.Errorf("parse zone %s: %w", name, err)
	}
	if z.soa == nil {
		return nil, fmt.Errorf("zone %s has no SOA record", z.Origin)
	}
	return z, nil
}

// Lookup answers a question. found is false for NXDOMAIN.
// Answers follow CNAMEs inside the zone.
func (z *Zone) Lookup(name string, qtype uint16) (answers []dns.RR, found bool) {
	return z.lookup(name, qtype, map[string]bool{})
}

// lookup visits each name once, so CNAMEs that point at each other end.
func (z *Zone) lookup(name string, qtype uint16, seen map[string]bool) (answers []dns.RR, found bool) {
	name = strings.ToLower(dns.Fqdn(name))
	seen[name] = true
	rrs, found := z.records[name]
	if !found {
		// Wildcard (RFC 4592, simplified): *.mysite.lige covers play.mysite.lige
		// when play.mysite.lige has no records of its own.
		if i := strings.IndexByte(name, '.'); i > 0 && name != z.Origin {
			if wild, ok := z.records["*"+name[i:]]; ok {
				for _, rr := range wild {
					if rr.Header().Rrtype == qtype || qtype == dns.TypeANY {
						c := dns.Copy(rr)
						c.Header().Name = name
						answers = append(answers, c)
					}
				}
				return answers, true
			}
		}
		// A name with records below it exists (empty non-terminal).
		for owner := range z.records {
			if dns.IsSubDomain(name, owner) {
				return nil, true
			}
		}
		return nil, false
	}
	for _, rr := range rrs {
		t := rr.Header().Rrtype
		if t == qtype || qtype == dns.TypeANY {
			answers = append(answers, dns.Copy(rr))
		} else if cname, ok := rr.(*dns.CNAME); ok && qtype != dns.TypeCNAME {
			answers = append(answers, dns.Copy(rr))
			if !seen[strings.ToLower(cname.Target)] {
				more, _ := z.lookup(cname.Target, qtype, seen)
				answers = append(answers, more...)
			}
		}
	}
	return answers, true
}

// SOA returns the zone's SOA record (used for negative answers).
func (z *Zone) SOA() *dns.SOA { return dns.Copy(z.soa).(*dns.SOA) }
