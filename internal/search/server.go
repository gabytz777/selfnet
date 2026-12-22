package search

import (
	_ "embed"
	"encoding/json"
	"html/template"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

//go:embed web/page.html
var pageHTML string

//go:embed web/style.css
var styleCSS []byte

var pageTmpl = template.Must(template.New("p").Parse(pageHTML))

const csp = "default-src 'none'; style-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

// Server serves the search page and GET /api/search?q=...&n=...
type Server struct {
	Index   *Index
	updated atomic.Int64 // unix seconds of the last finished crawl
}

// Updated records when a crawl finished.
func (s *Server) Updated(t time.Time) { s.updated.Store(t.Unix()) }

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.page)
	mux.HandleFunc("GET /api/search", s.api)
	mux.HandleFunc("GET /style.css", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		w.Header().Set("Cache-Control", "max-age=3600")
		w.Write(styleCSS)
	})
	mux.HandleFunc("GET /robots.txt", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Write([]byte("User-agent: *\nDisallow: /\n")) // don't crawl result pages
	})
	return mux
}

func query(r *http.Request) string {
	return cut(strings.TrimSpace(r.URL.Query().Get("q")), 200)
}

func (s *Server) page(w http.ResponseWriter, r *http.Request) {
	q := query(r)
	var updated time.Time
	if u := s.updated.Load(); u > 0 {
		updated = time.Unix(u, 0)
	}
	data := struct {
		Query        string
		Results      []Result
		Pages, Sites int
		Updated      time.Time
	}{Query: q, Pages: s.Index.Len(), Sites: len(s.Index.Sites()), Updated: updated}
	if q != "" {
		data.Results = s.Index.Search(q, 20)
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", csp)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if err := pageTmpl.Execute(w, data); err != nil {
		log.Printf("selfnet-search: page: %v", err)
	}
}

func (s *Server) api(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.URL.Query().Get("n"))
	if n <= 0 || n > 100 {
		n = 20
	}
	res := s.Index.Search(query(r), n)
	if res == nil {
		res = []Result{}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	json.NewEncoder(w).Encode(map[string]any{"query": query(r), "results": res})
}
