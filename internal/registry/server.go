package registry

import (
	"crypto/x509"
	_ "embed"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log"
	"net/http"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	"selfnet/internal/ca"
)

// Server is the registry's HTTPS API and public page.
type Server struct {
	Store    *Store
	CA       *ca.Authority // issuing CA (not the root)
	CertTerm time.Duration
	// Publish rewrites zones and tokens after an admin decision.
	Publish   func() error
	adminSeen seen
	ownerSeen seen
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
	mux.HandleFunc("POST /v1/admin", s.admin)
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		if isAdminHost(r.Host) {
			adminPage(w, r)
			return
		}
		s.page(w, r)
	})
	mux.HandleFunc("GET /admin.js", static("text/javascript; charset=utf-8", adminJS))
	mux.HandleFunc("GET /app.js", static("text/javascript; charset=utf-8", appJS))
	mux.HandleFunc("GET /style.css", static("text/css; charset=utf-8", styleCSS))
	return mux
}

func reply(w http.ResponseWriter, code int, r Response) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(r)
}

// refuse answers with why a request failed. Trouble with the registry's own
// files isn't the sender's fault, and its details are only for the log.
func refuse(w http.ResponseWriter, code int, err error) {
	if errors.Is(err, errStorage) {
		unavailable(w, err)
		return
	}
	reply(w, code, Response{Error: err.Error()})
}

func unavailable(w http.ResponseWriter, err error) {
	log.Printf("registry: %v", err)
	reply(w, 503, Response{Error: "the registry can't read its records right now; try again later"})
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
	// Requests that change something work once; status may be repeated.
	if req.Kind != "status" && !s.ownerSeen.first(req.Sig) {
		reply(w, 409, Response{Error: "this signed request was already used; send a new one"})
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
		if err := s.Store.RequestWith(name, req.PubKey, req.Purpose, req.Dynamic); err != nil {
			refuse(w, 409, err)
			return
		}
		log.Printf("registry: %s requested", name)
		msg := "Requested. An admin will review it; check back with status."
		if IsEnding(name) {
			msg = "Ending ." + name + " requested. An admin will review it; once approved, anyone can request names under it."
		}
		reply(w, 200, Response{Status: Pending, Message: msg})

	case "status":
		d, err := s.Store.Get(name)
		if errors.Is(err, errStorage) {
			unavailable(w, err)
			return
		}
		if err != nil || d.Owner != req.PubKey {
			reply(w, 404, Response{Error: "you have no request for " + name})
			return
		}
		r := Response{Status: d.Current(), Expires: d.Expires, Message: d.Note,
			Dynamic: d.Dynamic, DynamicRequested: d.DynamicRequested, Purpose: d.Purpose}
		if r.Status == Active {
			r.Token = d.Token
		}
		reply(w, 200, r)

	case "describe":
		if err := s.Store.Describe(name, req.PubKey, req.Purpose, req.Dynamic); err != nil {
			refuse(w, 409, err)
			return
		}
		msg := "Description saved."
		if d, err := s.Store.Get(name); err == nil && d.Dynamic {
			msg = "Description saved. The site is still approved to run an app."
		} else if err == nil && d.DynamicRequested {
			msg = "Saved. An admin will review the dynamic request; check back with status."
		}
		reply(w, 200, Response{Message: msg})

	case "cert":
		d, err := s.Store.Get(name)
		if errors.Is(err, errStorage) {
			unavailable(w, err)
			return
		}
		if err != nil || d.Owner != req.PubKey || !live(&d) || IsEnding(d.Name) {
			reply(w, 403, Response{Error: name + " is not an active site name for this key"})
			return
		}
		cert, err := s.issue(d.Name, req.CSR)
		if err != nil {
			reply(w, 400, Response{Error: err.Error()})
			return
		}
		if err := s.Store.Touch(d.Name); err != nil { // checking in renews the name
			log.Printf("registry: renewing %s: %v", d.Name, err)
		}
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
	Purpose string    `json:"purpose,omitempty"`
	Dynamic bool      `json:"dynamic,omitempty"`
	BuiltIn bool      `json:"builtin,omitempty"` // fixed site from base/tokens.json
}

func (s *Server) public() ([]publicDomain, error) {
	list, err := s.Store.List("")
	if err != nil {
		return nil, err
	}
	var out []publicDomain
	for _, d := range list {
		// Rejected and expired names are free again.
		if c := d.Current(); c == Active || c == Pending || c == Suspended {
			out = append(out, publicDomain{d.Name, d.Status, d.Expires, !IsEnding(d.Name), d.Purpose, d.Dynamic, false})
		}
	}
	// Built-in sites run on fixed records and tokens, not claims.
	base, err := s.Store.BaseSites()
	if err != nil {
		return nil, err
	}
	for _, n := range base {
		out = append(out, publicDomain{Name: n, Status: Active, Site: true, Purpose: "Built into Selfnet", BuiltIn: true})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// endingsList is what resolvers fetch to learn which endings to route.
func (s *Server) endingsList(w http.ResponseWriter, _ *http.Request) {
	list, err := s.Store.Endings()
	if err != nil {
		unavailable(w, err) // not a shorter list: resolvers would stop routing the rest
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "max-age=300")
	json.NewEncoder(w).Encode(list)
}

func (s *Server) domains(w http.ResponseWriter, _ *http.Request) {
	list, err := s.public()
	if err != nil {
		unavailable(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(list)
}

//go:embed web/page.html
var pageHTML string

//go:embed web/admin.html
var adminHTML []byte

//go:embed web/admin.js
var adminJS []byte

// isAdminHost: the admin page lives at admin.<registry host>.
func isAdminHost(host string) bool {
	h := strings.ToLower(host)
	if i := strings.LastIndexByte(h, ':'); i > 0 && !strings.Contains(h[i:], "]") {
		h = h[:i]
	}
	return strings.HasPrefix(h, "admin.")
}

func adminPage(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", csp)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.WriteHeader(http.StatusNotFound) // looks missing until a key signs in
	w.Write(adminHTML)
}

//go:embed web/app.js
var appJS []byte

//go:embed web/style.css
var styleCSS []byte

var pageTmpl = template.Must(template.New("p").Parse(pageHTML))

// Strict CSP: only our own script, no inline code, so a site name or
// description can never run as script.
const csp = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

func static(ct string, b []byte) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", ct)
		w.Header().Set("Cache-Control", "max-age=300")
		w.Write(b)
	}
}

func (s *Server) page(w http.ResponseWriter, _ *http.Request) {
	domains, err := s.public()
	var ns []string
	if err == nil {
		ns, err = s.Store.Endings()
	}
	if err != nil {
		log.Printf("registry: %v", err)
		http.Error(w, "The registry can't read its records right now. Try again later.", 503)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", csp)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	// Examples use the network's own first ending, not whatever sorts first.
	if c := s.Store.Cfg.Namespaces; len(c) > 0 {
		ns = append([]string{c[0]}, slices.DeleteFunc(ns, func(n string) bool { return n == c[0] })...)
	}
	pageTmpl.Execute(w, map[string]any{"NS": ns, "Domains": domains})
}
