package registry

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"html/template"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"selfnet/internal/ca"
)

// Server is the registry's HTTPS API and public page.
type Server struct {
	Store    *Store
	CA       *ca.Authority // issuing CA (not the root)
	CertTerm time.Duration
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/request", s.api)
	mux.HandleFunc("GET /v1/domains", s.domains)
	mux.HandleFunc("GET /v1/endings", s.endingsList)
	mux.HandleFunc("GET /v1/log", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-ndjson")
		f, err := os.Open(s.Store.path("log.jsonl"))
		if err == nil {
			defer f.Close()
			io.Copy(w, f)
		}
	})
	mux.HandleFunc("GET /{$}", s.page)
	return mux
}

func reply(w http.ResponseWriter, code int, r Response) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(r)
}

func (s *Server) api(w http.ResponseWriter, hr *http.Request) {
	var req Request
	if err := json.NewDecoder(io.LimitReader(hr.Body, 64<<10)).Decode(&req); err != nil {
		reply(w, 400, Response{Error: "bad JSON"})
		return
	}
	if err := req.Verify(); err != nil {
		reply(w, 401, Response{Error: err.Error()})
		return
	}
	name, err := s.Store.Cfg.CheckName(req.Name)
	if err != nil && req.Kind == "claim" {
		reply(w, 400, Response{Error: err.Error()})
		return
	}
	if name == "" {
		name = strings.ToLower(req.Name)
	}
	switch req.Kind {
	case "claim":
		if err := s.Store.Request(name, req.PubKey); err != nil {
			reply(w, 409, Response{Error: err.Error()})
			return
		}
		log.Printf("registry: %s requested", name)
		msg := "Requested. An admin will review it; check back with status."
		if IsEnding(name) {
			msg = "Ending ." + name + " requested. An admin will review it; once approved, anyone can request names under it."
		}
		reply(w, 200, Response{Status: Pending, Message: msg})

	case "status":
		d, ok := s.Store.Get(name)
		if !ok || d.Owner != req.PubKey {
			reply(w, 404, Response{Error: "you have no request for " + name})
			return
		}
		r := Response{Status: d.Status, Expires: d.Expires, Message: d.Note}
		if d.Status == Active {
			r.Token = d.Token
		}
		reply(w, 200, r)

	case "cert":
		d, ok := s.Store.Get(name)
		if !ok || d.Owner != req.PubKey || !live(&d) || IsEnding(d.Name) {
			reply(w, 403, Response{Error: name + " is not an active site name for this key"})
			return
		}
		cert, err := s.issue(d.Name, req.CSR)
		if err != nil {
			reply(w, 400, Response{Error: err.Error()})
			return
		}
		s.Store.Touch(d.Name) // checking in renews the name
		reply(w, 200, Response{Status: Active, Cert: cert, Expires: time.Now().Add(s.Store.Cfg.Term)})

	default:
		reply(w, 400, Response{Error: "unknown kind"})
	}
}

// issue signs a CSR whose names all belong to domain (domain or *.domain).
func (s *Server) issue(domain, csrPEM string) (string, error) {
	blk, _ := pem.Decode([]byte(csrPEM))
	if blk == nil {
		return "", fmt.Errorf("bad CSR")
	}
	csr, err := x509.ParseCertificateRequest(blk.Bytes)
	if err != nil {
		return "", err
	}
	if err := csr.CheckSignature(); err != nil {
		return "", fmt.Errorf("CSR signature: %w", err)
	}
	if len(csr.DNSNames) == 0 || len(csr.DNSNames) > 20 || len(csr.IPAddresses) > 0 {
		return "", fmt.Errorf("CSR must list 1-20 DNS names and no IPs")
	}
	for _, n := range csr.DNSNames {
		n = strings.ToLower(n)
		if n != domain && !strings.HasSuffix(n, "."+domain) {
			return "", fmt.Errorf("%s is not part of %s", n, domain)
		}
	}
	leaf, err := s.CA.IssueKey(csr.DNSNames, csr.PublicKey, s.CertTerm)
	if err != nil {
		return "", err
	}
	return string(s.CA.ChainPEM(leaf)), nil
}

type publicDomain struct {
	Name    string    `json:"name"`
	Status  Status    `json:"status"`
	Expires time.Time `json:"expires,omitempty"`
	Site    bool      `json:"site"` // false for an ending
}

func (s *Server) public() []publicDomain {
	var out []publicDomain
	for _, d := range s.Store.List("") {
		if d.Status == Active || d.Status == Pending || d.Status == Suspended {
			out = append(out, publicDomain{d.Name, d.Status, d.Expires, !IsEnding(d.Name)})
		}
	}
	return out
}

// endingsList is what resolvers fetch to learn which endings to route.
func (s *Server) endingsList(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "max-age=300")
	json.NewEncoder(w).Encode(s.Store.Endings())
}

func (s *Server) domains(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(s.public())
}

var pageTmpl = template.Must(template.New("p").Parse(`<!DOCTYPE html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Selfnet Registry</title>
<style>body{font-family:system-ui,sans-serif;max-width:46em;margin:3em auto;padding:0 1em;line-height:1.5}
table{border-collapse:collapse;width:100%}td,th{text-align:left;padding:.3em .6em;border-bottom:1px solid #ddd}
code{background:#f3f3f3;padding:.1em .3em;border-radius:3px}.pending{color:#a60}.suspended{color:#b00}</style></head><body>
<h1>Selfnet Registry</h1>
<p>Open endings: {{range .NS}}<code>.{{.}}</code> {{end}}</p>
<p>Request a name with <code>selfnet-host claim mysite.{{index .NS 0}}</code>, or a whole new ending with <code>selfnet-host claim myending</code>. Every request is reviewed by an admin.
Names last a year and renew automatically while the site is online. Every change is public: <a href="/v1/log">log</a>.</p>
<h2>Domains</h2><table><tr><th>Name</th><th>Status</th><th>Expires</th></tr>
{{range .Domains}}<tr><td>{{if and (eq .Status "active") .Site}}<a href="https://{{.Name}}">{{.Name}}</a>{{else}}{{.Name}}{{end}}</td>
<td class="{{.Status}}">{{.Status}}</td><td>{{if not .Expires.IsZero}}{{.Expires.Format "2006-01-02"}}{{end}}</td></tr>{{end}}
</table></body></html>`))

func (s *Server) page(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	pageTmpl.Execute(w, map[string]any{"NS": s.Store.Endings(), "Domains": s.public()})
}
