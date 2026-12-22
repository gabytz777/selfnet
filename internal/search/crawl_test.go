package search

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeSite is one Selfnet site behind a fake registry.
type fakeSite struct {
	*Crawler
	ix *Index

	mu   sync.Mutex
	hits []string // paths asked for, without robots.txt
}

// newFakeSite serves s.lige with h, which answers robots.txt too.
func newFakeSite(t *testing.T, s Site, h http.HandlerFunc) *fakeSite {
	t.Helper()
	f := &fakeSite{ix: NewIndex()}
	s.Name, s.Status, s.Site = "s.lige", "active", true
	site := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/robots.txt" {
			f.mu.Lock()
			f.hits = append(f.hits, r.URL.RequestURI())
			f.mu.Unlock()
		}
		h(w, r)
	}))
	t.Cleanup(site.Close)
	reg := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode([]Site{s})
	}))
	t.Cleanup(reg.Close)
	client := NewClient(nil)
	tr := client.Transport.(*http.Transport)
	tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	tr.DialContext = func(ctx context.Context, network, a string) (net.Conn, error) {
		to := site
		if strings.HasPrefix(a, "registry.test:") {
			to = reg
		}
		return (&net.Dialer{}).DialContext(ctx, network, to.Listener.Addr().String())
	}
	f.Crawler = &Crawler{Client: client, Registry: "https://registry.test", MaxPages: 20}
	return f
}

// had fills the index as if an earlier crawl had found these pages.
func (f *fakeSite) had(age time.Duration, paths ...string) {
	docs := f.ix.Pages("s.lige")
	for _, p := range paths {
		d := doc("s.lige", p, "Old "+p, "from the last crawl")
		d.Crawled = time.Now().Add(-age)
		docs = append(docs, d)
	}
	f.ix.SetSite("s.lige", docs)
}

func (f *fakeSite) wantPages(t *testing.T, want ...string) {
	t.Helper()
	var got []string
	for _, d := range f.ix.Pages("s.lige") {
		got = append(got, strings.TrimPrefix(d.URL, "https://s.lige"))
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatalf("indexed %v, want %v", got, want)
	}
}

func (f *fakeSite) wantHits(t *testing.T, want ...string) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if !slices.Equal(f.hits, want) {
		t.Fatalf("fetched %v, want %v", f.hits, want)
	}
}

func htmlPage(w http.ResponseWriter, body string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprint(w, body)
}

// Stopping the service in the middle of a crawl used to replace a site by
// the few pages fetched so far.
func TestStoppingACrawlKeepsTheOldPages(t *testing.T) {
	for _, at := range []string{"/robots.txt", "/", "/b"} {
		ctx, stop := context.WithCancel(context.Background())
		f := newFakeSite(t, Site{}, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == at {
				stop()
				<-r.Context().Done()
				return
			}
			htmlPage(w, `<a href="/a">a</a><a href="/b">b</a><a href="/c">c</a>`)
		})
		f.had(time.Hour, "/", "/a", "/b", "/c")
		if err := f.Run(ctx, f.ix); err == nil {
			t.Fatal("a stopped crawl counts as finished")
		}
		f.wantPages(t, "/", "/a", "/b", "/c")
		if res := f.ix.Search("crawl", 9); len(res) != 3 {
			t.Fatalf("stopped at %s: the old pages were replaced: %+v", at, res)
		}
	}
}

// Pages that aren't indexed count too, so a site that makes up new links
// forever can't keep the crawler busy.
func TestEveryCrawlEnds(t *testing.T) {
	n := 0
	f := newFakeSite(t, Site{}, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/robots.txt" {
			http.NotFound(w, r)
			return
		}
		n++ // one request at a time
		htmlPage(w, fmt.Sprintf(`<meta name="robots" content="noindex"><a href="/%d-a">a</a><a href="/%d-b">b</a>`, n, n))
	})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := f.Run(ctx, f.ix); err != nil {
		t.Fatal(err)
	}
	if len(f.hits) != f.MaxPages {
		t.Fatalf("%d requests, want %d", len(f.hits), f.MaxPages)
	}
	f.wantPages(t)
}

// Apps get one request, also when their home page isn't to be indexed.
func TestDynamicSitesGetOneRequest(t *testing.T) {
	for _, header := range []bool{false, true} {
		f := newFakeSite(t, Site{Dynamic: true}, func(w http.ResponseWriter, r *http.Request) {
			meta := `<meta name="robots" content="noindex">`
			if header {
				w.Header().Set("X-Robots-Tag", "none")
				meta = ""
			}
			htmlPage(w, meta+`<a href="/user/ana">Ana</a>`)
		})
		if err := f.Run(context.Background(), f.ix); err != nil {
			t.Fatal(err)
		}
		f.wantHits(t, "/")
		f.wantPages(t)
	}
}

func TestRedirects(t *testing.T) {
	f := newFakeSite(t, Site{Purpose: "vegetables"}, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/robots.txt":
			fmt.Fprint(w, "\ufeffUser-agent: *\nDisallow: /private/\n") // saved by Notepad
		case "/":
			http.Redirect(w, r, "/en/", http.StatusFound)
		case "/en/":
			htmlPage(w, `Welcome <a href="index.html">home</a> <a href="/en/">en</a> <a href="/go">go</a> <a href="/away">away</a>
				<a href="/new">new</a> <a href="https://ana:secret@S.lige/login">login</a> <a href="/list?page=2">more</a>`)
		case "/en/index.html": // what "selfnet serve" answers for it
			w.Header().Set("Location", "./")
			w.WriteHeader(http.StatusMovedPermanently)
		case "/go":
			http.Redirect(w, r, "/private/x", http.StatusFound)
		case "/away":
			http.Redirect(w, r, "https://other.lige/", http.StatusFound)
		case "/new", "/login":
			if u, _, ok := r.BasicAuth(); ok {
				t.Errorf("signed in as %s", u)
			}
			htmlPage(w, "Tomatoes")
		default:
			t.Errorf("fetched %s", r.URL)
			http.NotFound(w, r)
		}
	})
	f.had(time.Hour, "/", "/go", "/away")
	if err := f.Run(context.Background(), f.ix); err != nil {
		t.Fatal(err)
	}
	f.wantPages(t, "/", "/login", "/new")
	if res := f.ix.Search("vegetables", 5); len(res) != 1 || res[0].URL != "https://s.lige/" {
		t.Fatalf("the registry's description got lost: %+v", res)
	}
}

func TestPagesThatDontAnswer(t *testing.T) {
	home := `<title>Home</title><a href="/gone">1</a><a href="/broken">2</a><a href="/cut">3</a><a href="/ok">4</a>`
	answer := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			htmlPage(w, home)
		case "/broken":
			http.Error(w, "database is down", http.StatusInternalServerError)
		case "/cut":
			w.Header().Set("Content-Length", "1000")
			htmlPage(w, "only the first ha")
		case "/ok":
			htmlPage(w, "fine")
		default:
			http.NotFound(w, r)
		}
	}
	run := func(f *fakeSite) {
		t.Helper()
		if err := f.Run(context.Background(), f.ix); err != nil {
			t.Fatal(err)
		}
	}

	f := newFakeSite(t, Site{}, answer)
	f.had(time.Hour, "/", "/gone", "/broken", "/cut", "/only-linked-from-broken")
	f.had(8*24*time.Hour, "/last-week")
	run(f)
	f.wantPages(t, "/", "/broken", "/cut", "/ok", "/only-linked-from-broken")
	if len(f.ix.Search("half first", 5)) != 0 {
		t.Fatal("half a page was indexed")
	}

	// Everything was deleted: nothing stays searchable.
	f = newFakeSite(t, Site{}, http.NotFound)
	f.had(time.Hour, "/", "/bio")
	run(f)
	f.wantPages(t)

	// Unreachable, or its rules are: everything stays, however old.
	for _, down := range []string{"/robots.txt", "/"} {
		f = newFakeSite(t, Site{}, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == down {
				panic(http.ErrAbortHandler)
			}
			answer(w, r)
		})
		f.had(30*24*time.Hour, "/", "/bio")
		run(f)
		f.wantPages(t, "/", "/bio")
	}
}

// A home computer that is switched off during a crawl isn't tried for
// every page it had.
func TestGivesUpOnASiteThatWentOffline(t *testing.T) {
	f := newFakeSite(t, Site{}, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/robots.txt":
			http.NotFound(w, r)
		case "/":
			var links strings.Builder
			for i := range 15 {
				fmt.Fprintf(&links, `<a href="/%d">x</a>`, i)
			}
			htmlPage(w, links.String())
		default:
			panic(http.ErrAbortHandler)
		}
	})
	f.had(time.Hour, "/", "/3", "/14")
	if err := f.Run(context.Background(), f.ix); err != nil {
		t.Fatal(err)
	}
	f.wantPages(t, "/", "/14", "/3")
	pages := map[string]bool{} // Go's HTTP client may ask twice after a lost connection
	for _, h := range f.hits {
		pages[h] = true
	}
	if len(pages) != 1+maxFailures {
		t.Fatalf("asked for %d pages: %v", len(pages), f.hits)
	}
}

func TestHomePageDoesntBeatABetterPage(t *testing.T) {
	ix := NewIndex()
	ix.SetSite("blog.lige", []*Doc{
		doc("blog.lige", "/", "Blog", "Posts about bikes, bread, sourdough, travel, music, code, cats and a long list of other things."),
		doc("blog.lige", "/sourdough", "Sourdough guide", strings.Repeat("sourdough starter flour ", 20)),
	})
	if res := ix.Search("sourdough", 5); len(res) != 2 || res[0].URL != "https://blog.lige/sourdough" {
		t.Fatalf("got %+v", res)
	}
	if res := ix.Search("blog", 5); len(res) != 2 || res[0].URL != "https://blog.lige/" {
		t.Fatalf("typing a site's name should give its home page first: %+v", res)
	}
}

func TestExtractTitleTextAndTags(t *testing.T) {
	base, _ := url.Parse("https://x.lige/")
	p := extract(strings.NewReader(`<body><svg><title>Menu</title></svg><title>My site</title>
		<svg><title>GitHub</title><path/></svg>hi<title>again</title>`), base)
	if p.Title != "My site" || !strings.HasPrefix(p.Text, "hi") {
		t.Fatalf("title %q, text %q", p.Title, p.Text)
	}
	p = extract(strings.NewReader("a"+strings.Repeat("é", maxText)), base)
	if len(p.Text) != maxText-1 || strings.TrimLeft(p.Text, "aé") != "" {
		t.Fatalf("%d bytes of text kept", len(p.Text))
	}
	if s := snippet(&Doc{Text: p.Text}, []string{"a"}); len([]rune(s)) > 410 {
		t.Fatalf("a snippet of %d characters", len([]rune(s)))
	}
	for v, want := range map[string][2]bool{
		"noindex": {true, false}, "NoIndex, NoFollow": {true, true}, "none": {true, true},
		"max-image-preview: none": {false, false}, "nofollow": {false, true}, "": {false, false},
	} {
		if noIndex, noFollow := robotsTag(v); noIndex != want[0] || noFollow != want[1] {
			t.Errorf("%q: got %v %v", v, noIndex, noFollow)
		}
	}
}
