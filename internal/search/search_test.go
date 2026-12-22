package search

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func doc(site, path, title, text string) *Doc {
	return &Doc{URL: "https://" + site + path, Site: site, Title: title, Text: text}
}

func TestSearchRanking(t *testing.T) {
	ix := NewIndex()
	ix.SetSite("bread.lige", []*Doc{
		doc("bread.lige", "/", "Sourdough at home", "How to bake sourdough bread with a starter."),
		doc("bread.lige", "/rye/", "Rye loaves", "Dark rye bread, dense and sour."),
	})
	ix.SetSite("cats.selfnet", []*Doc{
		doc("cats.selfnet", "/", "Cat photos", "Pictures of cats sleeping on bread."),
	})
	ix.SetSite("music.lige", []*Doc{
		doc("music.lige", "/", "Synths", "Analog synthesizers and modular patches."),
	})

	res := ix.Search("sourdough bread", 10)
	if len(res) == 0 || res[0].URL != "https://bread.lige/" {
		t.Fatalf("want the sourdough page first, got %+v", res)
	}
	// Every word must match before partial matches.
	for _, r := range res[1:] {
		if r.URL == "https://bread.lige/" {
			t.Fatal("duplicate result")
		}
	}

	// Typing a site's name finds it.
	if res := ix.Search("music", 10); len(res) == 0 || res[0].Site != "music.lige" {
		t.Fatalf("site name: %+v", res)
	}
	// The last word matches as a prefix.
	if res := ix.Search("synth", 10); len(res) == 0 || res[0].Site != "music.lige" {
		t.Fatalf("prefix: %+v", res)
	}
	if res := ix.Search("zzzz", 10); len(res) != 0 {
		t.Fatalf("no match expected: %+v", res)
	}
	if res := ix.Search("  ", 10); res != nil {
		t.Fatal("empty query should give nothing")
	}

	// Re-crawling a site replaces its pages.
	ix.SetSite("bread.lige", []*Doc{doc("bread.lige", "/", "Closed", "We stopped baking.")})
	if res := ix.Search("sourdough", 10); len(res) != 0 {
		t.Fatalf("old pages still found: %+v", res)
	}
	if ix.Len() != 3 {
		t.Fatalf("Len = %d", ix.Len())
	}
	ix.SetSite("bread.lige", nil)
	if got := strings.Join(ix.Sites(), ","); got != "cats.selfnet,music.lige" {
		t.Fatalf("Sites = %s", got)
	}
}

func TestPerSiteCap(t *testing.T) {
	ix := NewIndex()
	var docs []*Doc
	for i := range 10 {
		docs = append(docs, doc("big.lige", fmt.Sprintf("/p%d", i), "Garden", "garden tomatoes"))
	}
	ix.SetSite("big.lige", docs)
	ix.SetSite("small.lige", []*Doc{doc("small.lige", "/", "Tomatoes", "garden notes")})
	res := ix.Search("garden", 10)
	n := 0
	for _, r := range res {
		if r.Site == "big.lige" {
			n++
		}
	}
	if n != 3 || len(res) != 4 {
		t.Fatalf("want 3 from big.lige and 1 other, got %d of %d", n, len(res))
	}
}

func TestCompactAndSaveLoad(t *testing.T) {
	ix := NewIndex()
	for i := range 200 { // enough replacements to trigger compaction
		ix.SetSite("a.lige", []*Doc{doc("a.lige", "/", "Hello", fmt.Sprintf("round %d apples", i))})
	}
	ix.SetSite("b.lige", []*Doc{doc("b.lige", "/", "Pears", "pears and apples")})
	if len(ix.docs) > 2*ix.live+64 {
		t.Fatalf("not compacted: %d slots for %d pages", len(ix.docs), ix.live)
	}
	path := filepath.Join(t.TempDir(), "sub", "index.gob")
	if err := ix.Save(path); err != nil {
		t.Fatal(err)
	}
	got, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.Len() != 2 || len(got.Search("apples", 10)) != 2 {
		t.Fatalf("loaded %d pages", got.Len())
	}
	if empty, err := Load(filepath.Join(t.TempDir(), "missing")); err != nil || empty.Len() != 0 {
		t.Fatal("missing file should load empty")
	}
}

func TestExtract(t *testing.T) {
	base, _ := url.Parse("https://x.lige/docs/")
	p := extract(strings.NewReader(`<!doctype html><html><head>
<title> My
 page </title><meta name="description" content="About me">
<meta name="robots" content="nofollow"><style>body{color:red}</style>
<script>var hidden = "secret";</script></head>
<body><h1>Hello</h1><p>World <a href="next">next</a> <a href="/x" rel="nofollow">no</a>
<a href="https://other.lige/">other</a></p><noscript>enable js</noscript></body></html>`), base)
	if p.Title != "My page" || p.Description != "About me" {
		t.Fatalf("title/description: %q %q", p.Title, p.Description)
	}
	if p.Text != "Hello World next no other" {
		t.Fatalf("text: %q", p.Text)
	}
	if !p.NoFollow || p.NoIndex {
		t.Fatal("robots meta")
	}
	var links []string
	for _, l := range p.Links {
		links = append(links, l.String())
	}
	if got := strings.Join(links, " "); got != "https://x.lige/docs/next https://other.lige/" {
		t.Fatalf("links: %s", got)
	}
}

func TestRobots(t *testing.T) {
	rb := parseRobots(strings.NewReader(`
User-agent: Googlebot
Disallow: /

User-agent: *
Disallow: /private/
Allow: /private/ok
Disallow: /*.cgi$
`))
	for path, want := range map[string]bool{
		"/": true, "/private/": false, "/private/a": false, "/private/ok": true,
		"/run.cgi": false, "/run.cgi/x": true, "/public": true,
	} {
		if rb.allowed(path) != want {
			t.Errorf("allowed(%s) != %v", path, want)
		}
	}
	own := parseRobots(strings.NewReader("User-agent: *\nDisallow: /\n\nUser-agent: selfnet-search\nDisallow:\n"))
	if !own.allowed("/anything") {
		t.Error("a group for selfnet-search overrides *")
	}
}

// TestCrawl runs the crawler against a fake registry and two fake sites.
func TestCrawl(t *testing.T) {
	pages := map[string]string{
		"/":           `<title>Home</title><meta name="description" content="Garden blog"><a href="/tomatoes/">t</a> <a href="/secret/">s</a> <a href="/hidden">h</a> <a href="/pic.png">p</a> <a href="/?page=2">q</a> <a href="https://elsewhere.lige/">x</a>`,
		"/tomatoes/":  `<title>Tomatoes</title><p>Growing heirloom tomatoes.</p><a href="../">home</a>`,
		"/secret/":    `<title>Secret</title>`,
		"/hidden":     `<title>Hidden</title><meta name="robots" content="noindex"><a href="/via-hidden">v</a>`,
		"/via-hidden": `<title>Linked from hidden</title><p>still found</p>`,
		"/robots.txt": "User-agent: *\nDisallow: /secret/\n",
	}
	var (
		mu   sync.Mutex
		hits []string
	)
	site := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits = append(hits, r.Host+r.URL.RequestURI())
		mu.Unlock()
		body, ok := pages[r.URL.Path]
		if !ok || (r.URL.RawQuery != "" && r.URL.Path == "/") {
			http.NotFound(w, r)
			return
		}
		if r.URL.Path == "/robots.txt" {
			w.Header().Set("Content-Type", "text/plain")
		} else {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
		}
		fmt.Fprint(w, body)
	}))
	defer site.Close()
	reg := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode([]Site{
			{Name: "garden.lige", Status: "active", Site: true, Purpose: "vegetables"},
			{Name: "app.lige", Status: "active", Site: true, Dynamic: true},
			{Name: "waiting.lige", Status: "pending", Site: true},
			{Name: "lige", Status: "active", Site: false},
		})
	}))
	defer reg.Close()

	// Every *.lige name goes to the fake site, like the resolver sends
	// them all through the relay.
	addr := site.Listener.Addr().String()
	client := NewClient(nil)
	tr := client.Transport.(*http.Transport)
	tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	tr.DialContext = func(ctx context.Context, network, a string) (net.Conn, error) {
		if strings.HasPrefix(a, "registry.test:") {
			a = reg.Listener.Addr().String()
		} else {
			a = addr
		}
		return (&net.Dialer{}).DialContext(ctx, network, a)
	}
	cr := &Crawler{Client: client, Registry: "https://registry.test", MaxPages: 50}

	ix := NewIndex()
	ix.SetSite("gone.lige", []*Doc{doc("gone.lige", "/", "Gone", "deleted site")})
	if err := cr.Run(context.Background(), ix); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(ix.Sites(), ","); got != "app.lige,garden.lige" {
		t.Fatalf("sites: %s", got)
	}
	var urls []string
	for _, d := range ix.docs {
		if d != nil && d.Site == "garden.lige" {
			urls = append(urls, strings.TrimPrefix(d.URL, "https://garden.lige"))
		}
	}
	if got := strings.Join(urls, " "); got != "/ /tomatoes/ /via-hidden" {
		t.Fatalf("garden pages: %s", got)
	}
	for _, h := range hits {
		if strings.Contains(h, "/secret/") || strings.Contains(h, ".png") || strings.Contains(h, "?") || strings.HasPrefix(h, "elsewhere") {
			t.Errorf("should not have fetched %s", h)
		}
	}
	// Dynamic sites: only the home page.
	if n := len(ix.bySite["app.lige"]); n != 1 {
		t.Fatalf("app.lige pages: %d", n)
	}
	if res := ix.Search("heirloom", 5); len(res) != 1 || res[0].URL != "https://garden.lige/tomatoes/" {
		t.Fatalf("search: %+v", res)
	}
	// The registry purpose is searchable on the home page.
	if res := ix.Search("vegetables", 5); len(res) == 0 || res[0].URL != "https://garden.lige/" {
		t.Fatalf("purpose: %+v", res)
	}

	// The page and the API work.
	srv := httptest.NewServer((&Server{Index: ix}).Handler())
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/api/search?q=heirloom")
	if err != nil {
		t.Fatal(err)
	}
	var out struct{ Results []Result }
	json.NewDecoder(resp.Body).Decode(&out)
	resp.Body.Close()
	if len(out.Results) != 1 {
		t.Fatalf("api: %+v", out)
	}
	resp, err = http.Get(srv.URL + "/?q=%3Cscript%3E")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if strings.Contains(string(body), "<script>") || resp.Header.Get("Content-Security-Policy") == "" {
		t.Fatal("query not escaped or no CSP")
	}
}
