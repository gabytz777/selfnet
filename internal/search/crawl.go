package search

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"
)

// Site is an entry of the registry's GET /v1/domains.
type Site struct {
	Name    string `json:"name"`
	Status  string `json:"status"`
	Site    bool   `json:"site"`
	Purpose string `json:"purpose"`
	Dynamic bool   `json:"dynamic"`
}

// Crawler visits Selfnet sites. It is deliberately slow: many sites run on
// home connections, so it fetches one page at a time per site.
type Crawler struct {
	Client   *http.Client
	Registry string        // e.g. https://registry.selfnet
	MaxPages int           // fetched per static site; dynamic sites get only their home page
	Delay    time.Duration // between requests to the same site
	MaxBytes int64         // largest page read
}

// NewClient returns an HTTP client that trusts the system roots plus
// rootPEM and follows redirects only within the same https host.
func NewClient(rootPEM []byte) *http.Client {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	pool.AppendCertsFromPEM(rootPEM)
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	tr.Proxy = nil
	tr.MaxIdleConnsPerHost = 2
	return &http.Client{
		Transport:     tr,
		Timeout:       30 * time.Second,
		CheckRedirect: sameHost,
	}
}

func sameHost(req *http.Request, via []*http.Request) error {
	if len(via) >= 5 {
		return errors.New("too many redirects")
	}
	if req.URL.Scheme != "https" || !strings.EqualFold(req.URL.Host, via[0].URL.Host) {
		return fmt.Errorf("not following redirect to another site: %s", req.URL)
	}
	return nil
}

// Sites asks the registry for the active site names.
func (c *Crawler) Sites(ctx context.Context) ([]Site, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", strings.TrimSuffix(c.Registry, "/")+"/v1/domains", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	resp, err := c.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("registry: %s", resp.Status)
	}
	var all []Site
	if err := json.NewDecoder(io.LimitReader(resp.Body, 32<<20)).Decode(&all); err != nil {
		return nil, fmt.Errorf("registry: %w", err)
	}
	var out []Site
	for _, s := range all {
		if s.Site && s.Status == "active" {
			out = append(out, s)
		}
	}
	return out, nil
}

const userAgent = agentName + "/1 (+https://search.selfnet)"

const (
	// How long a page stays in the index while it can't be reached and the
	// rest of its site can.
	keepFor = 7 * 24 * time.Hour
	// A site that fails this often in a row went offline during the crawl.
	maxFailures = 5
)

// temporary is trouble that may be over by the next crawl: no connection,
// or a server error. Any other error is an answer, like "no such page".
type temporary struct{ error }

// CrawlSite fetches one site, breadth first from its home page, staying on
// its own host, and returns the pages to index. If it can't get at some of
// them, the pages in old that it didn't get an answer for stay for a
// while. An unreachable site returns an error so the caller can keep what
// it had.
func (c *Crawler) CrawlSite(ctx context.Context, s Site, old []*Doc) ([]*Doc, error) {
	host := strings.ToLower(s.Name)
	home := &url.URL{Scheme: "https", Host: host, Path: "/"}
	limit := c.MaxPages
	if s.Dynamic || limit < 1 {
		limit = 1
	}
	rb, err := c.robots(ctx, host)
	if err != nil {
		return nil, err
	}
	if !rb.allowed("/") {
		return nil, nil
	}
	client := *c.Client
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if !rb.allowed(req.URL.EscapedPath()) {
			return fmt.Errorf("robots.txt doesn't allow %s", req.URL)
		}
		return sameHost(req, via)
	}
	queue := []*url.URL{home}
	queued := map[string]bool{home.String(): true}
	answered := map[string]bool{} // addresses, also ones redirected to
	fetched, failures := 0, 0
	var docs []*Doc
	var trouble error
	// Every page fetched counts, indexed or not, so a crawl always ends.
	for len(queue) > 0 && fetched < limit && failures < maxFailures {
		u := queue[0]
		queue = queue[1:]
		if answered[u.String()] {
			continue
		}
		p, final, err := c.fetch(ctx, &client, u)
		fetched++
		sleep(ctx, c.Delay)
		if err := ctx.Err(); err != nil {
			return nil, err // stopped halfway: this isn't the whole site
		}
		if errors.As(err, new(temporary)) {
			failures++
			trouble = err
			continue
		}
		failures = 0
		again := err == nil && answered[final.String()]
		answered[u.String()] = true
		if err != nil || again {
			continue
		}
		answered[final.String()] = true
		if !p.NoFollow {
			for _, l := range p.Links {
				// Query strings tend to be endless; skip them in v1.
				if l.Scheme != "https" || !strings.EqualFold(l.Hostname(), host) || l.Port() != "" || l.RawQuery != "" {
					continue
				}
				l = &url.URL{Scheme: "https", Host: host, Path: cleanPath(l.Path)}
				if fetched+len(queue) < limit && !queued[l.String()] && !skippable(l.Path) && rb.allowed(l.EscapedPath()) {
					queued[l.String()] = true
					queue = append(queue, l)
				}
			}
		}
		if p.NoIndex {
			continue
		}
		if u == home {
			final = home // where people go, wherever it sends them today
		}
		docs = append(docs, &Doc{URL: final.String(), Site: host, Title: clip(p.Title, 200),
			Description: clip(p.Description, 400), Text: p.Text, Crawled: time.Now()})
	}
	if trouble != nil {
		if len(answered) == 0 {
			return nil, trouble
		}
		log.Printf("selfnet-search: %s: only partly reached: %v", s.Name, trouble)
		for _, d := range old {
			u, err := url.Parse(d.URL)
			if err == nil && !answered[d.URL] && rb.allowed(u.EscapedPath()) && time.Since(d.Crawled) < keepFor && len(docs) < limit {
				docs = append(docs, d)
			}
		}
	}
	// The registry's description helps apps whose pages say little.
	if s.Purpose != "" {
		for _, d := range docs {
			if d.URL == home.String() {
				if d.Description == "" {
					d.Description = clip(s.Purpose, 400)
				} else {
					d.Text += " " + s.Purpose
				}
			}
		}
	}
	return docs, nil
}

func cleanPath(p string) string {
	if p == "" {
		return "/"
	}
	c := path.Clean(p)
	if strings.HasSuffix(p, "/") && c != "/" {
		c += "/"
	}
	return c
}

// skippable: files that are not pages.
func skippable(p string) bool {
	switch strings.ToLower(path.Ext(p)) {
	case ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".css", ".js", ".mjs",
		".pdf", ".zip", ".gz", ".tar", ".mp3", ".mp4", ".webm", ".ogg", ".wav", ".woff", ".woff2",
		".ttf", ".exe", ".apk", ".deb", ".rpm", ".iso", ".json", ".xml", ".wasm":
		return true
	}
	return false
}

// robots gets a site's rules. It returns an error when it can't tell what
// they are: then nothing on the site may be fetched.
func (c *Crawler) robots(ctx context.Context, host string) (robots, error) {
	resp, err := get(ctx, c.Client, "https://"+host+"/robots.txt", "text/plain")
	if errors.As(err, new(temporary)) {
		return robots{}, err
	}
	if err != nil {
		if resp != nil && (resp.StatusCode == 401 || resp.StatusCode == 403) {
			return robots{disallow: []string{"/"}}, nil
		}
		return robots{}, nil // there is none
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	if err != nil {
		return robots{}, temporary{err}
	}
	return parseRobots(bytes.NewReader(b)), nil
}

func (c *Crawler) fetch(ctx context.Context, client *http.Client, u *url.URL) (page, *url.URL, error) {
	resp, err := get(ctx, client, u.String(), "text/html")
	if err != nil {
		return page{}, nil, err
	}
	defer resp.Body.Close()
	final := *resp.Request.URL
	final.Fragment, final.RawFragment = "", ""
	if mt, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type")); mt != "text/html" && mt != "application/xhtml+xml" {
		return page{}, nil, fmt.Errorf("%s: not HTML (%s)", u, mt)
	}
	if noIndex, _ := robotsTag(strings.Join(resp.Header.Values("X-Robots-Tag"), ",")); noIndex {
		return page{NoIndex: true}, &final, nil
	}
	max := c.MaxBytes
	if max <= 0 {
		max = 2 << 20
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, max))
	if err != nil { // cut off: half a page isn't the page
		return page{}, nil, temporary{fmt.Errorf("%s: %w", u, err)}
	}
	return extract(bytes.NewReader(b), &final), &final, nil
}

// get fetches an address and returns an error unless the answer is 200.
// The response that comes with an error is for its status only.
func get(ctx context.Context, client *http.Client, addr, accept string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", addr, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", accept)
	resp, err := client.Do(req)
	switch {
	case err != nil && resp != nil: // a redirect that isn't followed
		return resp, err
	case err != nil:
		return nil, temporary{err}
	case resp.StatusCode == 200:
		return resp, nil
	}
	resp.Body.Close()
	err = fmt.Errorf("%s: %s", addr, resp.Status)
	if resp.StatusCode >= 500 || resp.StatusCode == 408 || resp.StatusCode == 429 {
		err = temporary{err}
	}
	return resp, err
}

func sleep(ctx context.Context, d time.Duration) {
	if d <= 0 {
		return
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// Run crawls every active site once and updates ix. Sites that are gone
// from the registry are dropped; sites that fail keep their old pages.
func (c *Crawler) Run(ctx context.Context, ix *Index) error {
	sites, err := c.Sites(ctx)
	if err != nil {
		return err
	}
	live := map[string]bool{}
	for _, s := range sites {
		live[strings.ToLower(s.Name)] = true
	}
	for _, name := range ix.Sites() {
		if !live[name] {
			ix.SetSite(name, nil)
		}
	}
	// Sites are independent, so a few run at once; each site still sees
	// one request at a time.
	sem := make(chan struct{}, 4)
	done := make(chan struct{})
	for _, s := range sites {
		go func(s Site) {
			defer func() { done <- struct{}{} }()
			sem <- struct{}{}
			defer func() { <-sem }()
			if ctx.Err() != nil {
				return
			}
			name := strings.ToLower(s.Name)
			docs, err := c.CrawlSite(ctx, s, ix.Pages(name))
			if err != nil {
				if ctx.Err() == nil {
					log.Printf("selfnet-search: %s: %v", s.Name, err)
				}
				return
			}
			ix.SetSite(name, docs)
		}(s)
	}
	for range sites {
		<-done
	}
	return ctx.Err()
}
