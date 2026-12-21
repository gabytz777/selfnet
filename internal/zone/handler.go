package zone

import (
	"strings"

	"github.com/miekg/dns"
)

// Handler answers authoritatively from z and refuses anything outside it.
func Handler(z *Zone) dns.HandlerFunc {
	return func(w dns.ResponseWriter, req *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(req)
		m.Authoritative = true
		if len(req.Question) != 1 {
			m.Rcode = dns.RcodeFormatError
			_ = w.WriteMsg(m)
			return
		}
		q := req.Question[0]
		if !dns.IsSubDomain(z.Origin, strings.ToLower(q.Name)) {
			m.Authoritative = false
			m.Rcode = dns.RcodeRefused
			_ = w.WriteMsg(m)
			return
		}
		ans, found := z.Lookup(q.Name, q.Qtype)
		m.Answer = ans
		if !found {
			m.Rcode = dns.RcodeNameError
		}
		if len(ans) == 0 {
			m.Ns = []dns.RR{z.SOA()} // negative caching info (RFC 2308)
		}
		_ = w.WriteMsg(m)
	}
}
