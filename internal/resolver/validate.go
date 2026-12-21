package resolver

import (
	"errors"
	"fmt"
	"strings"

	"github.com/miekg/dns"
)

var ErrInvalidResponse = errors.New("invalid response")

// validateQuestion checks the response answers the question that was asked.
func validateQuestion(q dns.Question, resp *dns.Msg) error {
	if !resp.Response {
		return fmt.Errorf("%w: not a response", ErrInvalidResponse)
	}
	if len(resp.Question) != 1 || !strings.EqualFold(resp.Question[0].Name, q.Name) ||
		resp.Question[0].Qtype != q.Qtype {
		return fmt.Errorf("%w: question mismatch", ErrInvalidResponse)
	}
	return nil
}

// validateSelfnet enforces bailiwick rules against cache poisoning: a Selfnet
// node may only return records inside the namespace it was asked about.
// A node for "selfnet." cannot inject records for "bank.com.".
// Out-of-zone records are a hard failure, not silently stripped, so a
// misbehaving node is noticed.
func validateSelfnet(q dns.Question, ns string, resp *dns.Msg) error {
	if err := validateQuestion(q, resp); err != nil {
		return err
	}
	for _, sec := range [][]dns.RR{resp.Answer, resp.Ns, resp.Extra} {
		for _, rr := range sec {
			if rr.Header().Rrtype == dns.TypeOPT {
				continue
			}
			if !dns.IsSubDomain(ns, strings.ToLower(rr.Header().Name)) {
				return fmt.Errorf("%w: out-of-namespace record %q", ErrInvalidResponse, rr.Header().Name)
			}
			if c, ok := rr.(*dns.CNAME); ok && !dns.IsSubDomain(ns, strings.ToLower(c.Target)) {
				// Prototype rule: no CNAMEs pointing out of Selfnet, so a
				// Selfnet name can't silently send users to the old internet.
				return fmt.Errorf("%w: CNAME %s leaves namespace", ErrInvalidResponse, c.Target)
			}
		}
	}
	return nil
}
