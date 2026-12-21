package zone

import (
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// Set serves several namespaces, one zone file each (<dir>/<namespace>.zone),
// and reloads files when they change. A file that fails to parse keeps the
// previous version live, so a bad edit never takes a namespace down.
type Set struct {
	Dir   string
	mu    sync.RWMutex
	zones map[string]*Zone // origin -> zone
	mtime map[string]time.Time
}

func NewSet(dir string) *Set {
	s := &Set{Dir: dir, zones: map[string]*Zone{}, mtime: map[string]time.Time{}}
	s.Reload()
	return s
}

// Reload re-reads changed zone files and drops deleted ones.
func (s *Set) Reload() {
	files, _ := filepath.Glob(filepath.Join(s.Dir, "*.zone"))
	seen := map[string]bool{}
	for _, f := range files {
		origin := dns.Fqdn(strings.TrimSuffix(filepath.Base(f), ".zone"))
		seen[origin] = true
		st, err := os.Stat(f)
		if err != nil {
			continue
		}
		s.mu.RLock()
		same := s.mtime[origin].Equal(st.ModTime())
		s.mu.RUnlock()
		if same {
			continue
		}
		z, err := Load(f, origin)
		if err != nil {
			log.Printf("zone %s: %v (keeping previous version)", origin, err)
			continue
		}
		s.mu.Lock()
		s.zones[origin], s.mtime[origin] = z, st.ModTime()
		s.mu.Unlock()
		log.Printf("zone %s loaded", origin)
	}
	s.mu.Lock()
	for o := range s.zones {
		if !seen[o] {
			delete(s.zones, o)
			delete(s.mtime, o)
			log.Printf("zone %s removed", o)
		}
	}
	s.mu.Unlock()
}

// Watch reloads every interval until stop is closed.
func (s *Set) Watch(interval time.Duration, stop <-chan struct{}) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			s.Reload()
		case <-stop:
			return
		}
	}
}

func (s *Set) find(name string) *Zone {
	s.mu.RLock()
	defer s.mu.RUnlock()
	name = strings.ToLower(dns.Fqdn(name))
	var best *Zone
	for o, z := range s.zones {
		if dns.IsSubDomain(o, name) && (best == nil || len(o) > len(best.Origin)) {
			best = z
		}
	}
	return best
}

// Handler answers from whichever zone holds the name.
func (s *Set) Handler() dns.HandlerFunc {
	return func(w dns.ResponseWriter, req *dns.Msg) {
		if len(req.Question) == 1 {
			if z := s.find(req.Question[0].Name); z != nil {
				Handler(z)(w, req)
				return
			}
		}
		m := new(dns.Msg)
		m.SetRcode(req, dns.RcodeRefused)
		_ = w.WriteMsg(m)
	}
}
