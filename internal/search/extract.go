package search

import (
	"bufio"
	"io"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/html"
)

// page is what the crawler takes from one HTML document.
type page struct {
	Title       string
	Description string
	Text        string
	Links       []*url.URL
	NoIndex     bool
	NoFollow    bool
}

const maxText = 64 << 10 // bytes of body text kept per page

// cut shortens s to at most n bytes without splitting a character.
func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// robotsTag reads the value of a robots meta tag or X-Robots-Tag header.
func robotsTag(v string) (noIndex, noFollow bool) {
	v = strings.ReplaceAll(strings.ToLower(v), ": ", ":") // "max-image-preview: none" isn't "none"
	none := slices.Contains(strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' }), "none")
	return none || strings.Contains(v, "noindex"), none || strings.Contains(v, "nofollow")
}

// extract reads an HTML page; base resolves relative links.
func extract(r io.Reader, base *url.URL) page {
	var p page
	var text strings.Builder
	z := html.NewTokenizer(r)
	skip := 0 // inside script, style and the like
	inTitle := false
	for {
		tt := z.Next()
		switch tt {
		case html.ErrorToken:
			p.Text = cut(strings.Join(strings.Fields(text.String()), " "), maxText)
			p.Title = strings.Join(strings.Fields(p.Title), " ")
			return p
		case html.StartTagToken, html.SelfClosingTagToken:
			name, hasAttr := z.TagName()
			tag := string(name)
			attrs := map[string]string{}
			for hasAttr {
				var k, v []byte
				k, v, hasAttr = z.TagAttr()
				attrs[string(k)] = string(v)
			}
			switch tag {
			case "script", "style", "noscript", "template", "svg":
				if tt == html.StartTagToken {
					skip++
				}
			case "title": // icons (svg) have titles too; the page's comes first
				inTitle = tt == html.StartTagToken && skip == 0 && strings.TrimSpace(p.Title) == ""
			case "meta":
				switch strings.ToLower(attrs["name"]) {
				case "description":
					p.Description = strings.TrimSpace(attrs["content"])
				case "robots", "selfnet-search":
					noIndex, noFollow := robotsTag(attrs["content"])
					p.NoIndex, p.NoFollow = p.NoIndex || noIndex, p.NoFollow || noFollow
				}
			case "a":
				if strings.Contains(strings.ToLower(attrs["rel"]), "nofollow") {
					break
				}
				if u, err := base.Parse(strings.TrimSpace(attrs["href"])); err == nil && attrs["href"] != "" {
					p.Links = append(p.Links, u)
				}
			case "base":
				if u, err := base.Parse(attrs["href"]); err == nil && attrs["href"] != "" {
					base = u
				}
			case "br", "p", "div", "li", "h1", "h2", "h3", "h4", "h5", "h6", "tr", "td", "th":
				text.WriteByte(' ')
			}
		case html.EndTagToken:
			name, _ := z.TagName()
			switch string(name) {
			case "script", "style", "noscript", "template", "svg":
				if skip > 0 {
					skip--
				}
			case "title":
				inTitle = false
			default:
				text.WriteByte(' ')
			}
		case html.TextToken:
			if inTitle {
				p.Title += string(z.Text())
			} else if skip == 0 && text.Len() < maxText {
				text.Write(z.Text())
			}
		}
	}
}

// robots is the part of a robots.txt that applies to this crawler.
type robots struct {
	allow, disallow []string
}

const agentName = "selfnet-search"

// parseRobots keeps the rules for selfnet-search, or for * when there are none.
func parseRobots(r io.Reader) robots {
	groups := map[string]*robots{}
	var current []string
	lastWasAgent := false
	sc := bufio.NewScanner(io.LimitReader(r, 256<<10))
	for sc.Scan() {
		line := strings.TrimPrefix(sc.Text(), "\ufeff") // Windows Notepad starts files with one
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		k, v = strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
		switch k {
		case "user-agent":
			if !lastWasAgent {
				current = nil
			}
			a := strings.ToLower(v)
			current = append(current, a)
			if groups[a] == nil {
				groups[a] = &robots{}
			}
			lastWasAgent = true
		case "allow", "disallow":
			lastWasAgent = false
			for _, a := range current {
				if v == "" {
					continue // "Disallow:" with nothing allows everything
				}
				if k == "allow" {
					groups[a].allow = append(groups[a].allow, v)
				} else {
					groups[a].disallow = append(groups[a].disallow, v)
				}
			}
		default:
			lastWasAgent = false
		}
	}
	if g := groups[agentName]; g != nil {
		return *g
	}
	if g := groups["*"]; g != nil {
		return *g
	}
	return robots{}
}

// allowed applies the longest matching rule; Allow wins a tie.
func (rb robots) allowed(path string) bool {
	best, ok := -1, true
	for _, rule := range rb.disallow {
		if n := ruleMatch(rule, path); n > best {
			best, ok = n, false
		}
	}
	for _, rule := range rb.allow {
		if n := ruleMatch(rule, path); n >= best && n >= 0 {
			best, ok = n, true
		}
	}
	return ok
}

// ruleMatch returns the rule's length if it matches path, else -1.
// It understands the common * and $ wildcards.
func ruleMatch(rule, path string) int {
	anchored := strings.HasSuffix(rule, "$")
	pat := strings.TrimSuffix(rule, "$")
	parts := strings.Split(pat, "*")
	if !strings.HasPrefix(path, parts[0]) {
		return -1
	}
	rest := path[len(parts[0]):]
	for _, part := range parts[1:] {
		i := strings.Index(rest, part)
		if i < 0 {
			return -1
		}
		rest = rest[i+len(part):]
	}
	if anchored {
		if len(parts) == 1 && path != pat || !strings.HasSuffix(path, parts[len(parts)-1]) {
			return -1
		}
	}
	return len(rule)
}
