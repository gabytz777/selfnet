// Package search is Selfnet's search engine: a crawler that visits every
// site the registry lists, an in-memory BM25 index, and the search page.
package search

import (
	"encoding/gob"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
)

// Doc is one indexed page.
type Doc struct {
	URL         string
	Site        string // registered name, e.g. mysite.lige
	Title       string
	Description string
	Text        string
	Crawled     time.Time
}

// Result is one search hit.
type Result struct {
	URL     string  `json:"url"`
	Site    string  `json:"site"`
	Title   string  `json:"title"`
	Snippet string  `json:"snippet"`
	Score   float64 `json:"score"`
}

type posting struct {
	doc int
	tf  float32 // weighted term frequency (title and site name count more)
}

// Index holds every page and an inverted index over them. It is safe for
// concurrent use; a crawl swaps in a site's pages all at once.
type Index struct {
	mu       sync.RWMutex
	docs     []*Doc // nil slots are removed pages
	length   []float32
	terms    map[string][]posting
	bySite   map[string][]int
	totalLen float64
	live     int
}

func NewIndex() *Index {
	return &Index{terms: map[string][]posting{}, bySite: map[string][]int{}}
}

const (
	maxTermLen  = 40
	titleWeight = 4
	descWeight  = 2
	siteWeight  = 4
)

// tokens splits text into lowercase words of letters and digits.
func tokens(s string) []string {
	var out []string
	for _, f := range strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	}) {
		if len([]rune(f)) <= maxTermLen {
			out = append(out, f)
		}
	}
	return out
}

// SetSite replaces everything indexed for site with docs.
func (ix *Index) SetSite(site string, docs []*Doc) {
	ix.mu.Lock()
	defer ix.mu.Unlock()
	ix.removeLocked(site)
	for _, d := range docs {
		ix.addLocked(d)
	}
	if len(ix.docs) > 2*ix.live+64 {
		ix.compactLocked()
	}
}

// Sites lists the names that have pages in the index.
func (ix *Index) Sites() []string {
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	out := make([]string, 0, len(ix.bySite))
	for s := range ix.bySite {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// Pages returns what is indexed for site. The pages must not be changed.
func (ix *Index) Pages(site string) []*Doc {
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	var out []*Doc
	for _, id := range ix.bySite[site] {
		out = append(out, ix.docs[id])
	}
	return out
}

// Newest is when the latest page was crawled; zero for an empty index.
func (ix *Index) Newest() (t time.Time) {
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	for _, d := range ix.docs {
		if d != nil && d.Crawled.After(t) {
			t = d.Crawled
		}
	}
	return t
}

// Len is the number of indexed pages.
func (ix *Index) Len() int {
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	return ix.live
}

func (ix *Index) addLocked(d *Doc) {
	id := len(ix.docs)
	tf := map[string]float32{}
	var n float32
	add := func(text string, w float32) {
		for _, t := range tokens(text) {
			tf[t] += w
			n += w
		}
	}
	add(d.Text, 1)
	add(d.Title, titleWeight)
	add(d.Description, descWeight)
	add(strings.ReplaceAll(d.Site, ".", " "), siteWeight)
	ix.docs = append(ix.docs, d)
	ix.length = append(ix.length, n)
	for t, f := range tf {
		ix.terms[t] = append(ix.terms[t], posting{id, f})
	}
	ix.bySite[d.Site] = append(ix.bySite[d.Site], id)
	ix.totalLen += float64(n)
	ix.live++
}

func (ix *Index) removeLocked(site string) {
	for _, id := range ix.bySite[site] {
		ix.totalLen -= float64(ix.length[id])
		ix.docs[id] = nil
		ix.live--
	}
	delete(ix.bySite, site)
	// Postings to removed docs are skipped at search time and dropped on compaction.
}

func (ix *Index) compactLocked() {
	old := ix.docs
	ix.docs, ix.length, ix.totalLen, ix.live = nil, nil, 0, 0
	ix.terms, ix.bySite = map[string][]posting{}, map[string][]int{}
	for _, d := range old {
		if d != nil {
			ix.addLocked(d)
		}
	}
}

// Search ranks pages by BM25. The last query word also matches as a
// prefix, so results show up while someone is still typing.
func (ix *Index) Search(q string, limit int) []Result {
	words := tokens(q)
	if len(words) == 0 || limit <= 0 {
		return nil
	}
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	if ix.live == 0 {
		return nil
	}
	const k1, b = 1.2, 0.75
	avg := ix.totalLen / float64(ix.live)
	scores := map[int]float64{}
	matched := map[int]int{}
	for i, w := range words {
		terms := []string{w}
		if i == len(words)-1 && len([]rune(w)) >= 3 {
			terms = ix.prefixLocked(w)
		}
		seen := map[int]bool{}
		for _, t := range terms {
			ps := ix.terms[t]
			df := 0
			for _, p := range ps {
				if ix.docs[p.doc] != nil {
					df++
				}
			}
			if df == 0 {
				continue
			}
			idf := math.Log(1 + (float64(ix.live)-float64(df)+0.5)/(float64(df)+0.5))
			if t != w {
				idf *= 0.7 // a prefix match counts for less than the whole word
			}
			for _, p := range ps {
				if ix.docs[p.doc] == nil {
					continue
				}
				f := float64(p.tf)
				norm := k1 * (1 - b + b*float64(ix.length[p.doc])/avg)
				scores[p.doc] += idf * f * (k1 + 1) / (f + norm)
				if !seen[p.doc] {
					seen[p.doc] = true
					matched[p.doc]++
				}
			}
		}
	}
	// Pages that match every word come first.
	type hit struct {
		id    int
		score float64
	}
	var hits []hit
	for id, s := range scores {
		s *= float64(matched[id]) / float64(len(words))
		d := ix.docs[id]
		if isHome(d) {
			s *= 1.1
		}
		if matched[id] == len(words) {
			s += 1000
		}
		if strings.EqualFold(d.Site, strings.TrimSpace(q)) || strings.EqualFold(strings.SplitN(d.Site, ".", 2)[0], strings.TrimSpace(q)) {
			s += 500 // typed the site's name
			if isHome(d) {
				s += 100
			}
		}
		hits = append(hits, hit{id, s})
	}
	sort.Slice(hits, func(i, j int) bool {
		if hits[i].score != hits[j].score {
			return hits[i].score > hits[j].score
		}
		return ix.docs[hits[i].id].URL < ix.docs[hits[j].id].URL
	})
	// At most three pages from one site, so one big site can't fill the page.
	perSite := map[string]int{}
	var out []Result
	for _, h := range hits {
		d := ix.docs[h.id]
		if perSite[d.Site] >= 3 {
			continue
		}
		perSite[d.Site]++
		title := d.Title
		if title == "" {
			title = d.Site
		}
		out = append(out, Result{URL: d.URL, Site: d.Site, Title: title,
			Snippet: snippet(d, words), Score: math.Round(h.score*1000) / 1000})
		if len(out) == limit {
			break
		}
	}
	return out
}

func isHome(d *Doc) bool { return d.URL == "https://"+d.Site+"/" }

func (ix *Index) prefixLocked(w string) []string {
	var out []string
	for t := range ix.terms {
		if strings.HasPrefix(t, w) {
			out = append(out, t)
		}
	}
	return out
}

// snippet picks about 30 words of the page around the first query word.
func snippet(d *Doc, words []string) string {
	src := d.Text
	if src == "" {
		src = d.Description
	}
	fields := strings.Fields(src)
	if len(fields) == 0 {
		return ""
	}
	at := -1
	for i, f := range fields {
		for _, t := range tokens(f) {
			for _, w := range words {
				if strings.HasPrefix(t, w) {
					at = i
					break
				}
			}
			if at >= 0 {
				break
			}
		}
		if at >= 0 {
			break
		}
	}
	if at < 0 && d.Description != "" {
		return clip(d.Description, 240)
	}
	start := max(0, at-10)
	end := min(len(fields), start+30)
	s := clip(strings.Join(fields[start:end], " "), 400) // "words" can be very long
	if start > 0 {
		s = "… " + s
	}
	if end < len(fields) {
		s += " …"
	}
	return s
}

func clip(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

// Save writes the pages to path atomically; the index is rebuilt on Load.
func (ix *Index) Save(path string) error {
	ix.mu.RLock()
	var docs []*Doc
	for _, d := range ix.docs {
		if d != nil {
			docs = append(docs, d)
		}
	}
	ix.mu.RUnlock()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".index-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := gob.NewEncoder(tmp).Encode(docs); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// Load reads pages saved by Save. A missing file is an empty index.
func Load(path string) (*Index, error) {
	ix := NewIndex()
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return ix, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var docs []*Doc
	if err := gob.NewDecoder(f).Decode(&docs); err != nil {
		return nil, err
	}
	bySite := map[string][]*Doc{}
	for _, d := range docs {
		bySite[d.Site] = append(bySite[d.Site], d)
	}
	for s, ds := range bySite {
		ix.SetSite(s, ds)
	}
	return ix, nil
}
