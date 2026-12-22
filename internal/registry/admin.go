package registry

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
)

// The web admin (admin.registry.selfnet). Every action is signed with an
// admin key whose public half is listed in admins.txt, which only someone
// with a shell on the registry machine can edit (selfnet-registry
// admin-add). The private key never leaves the admin's browser.

// AdminRequest is one signed admin action.
type AdminRequest struct {
	Action string `json:"action"` // list | approve | reject | suspend | restore | static | delete
	Name   string `json:"name"`
	Note   string `json:"note,omitempty"`
	PubKey string `json:"pubkey"` // base64 ed25519
	TS     int64  `json:"ts"`
	Sig    string `json:"sig"`
}

func (r *AdminRequest) Message() []byte {
	h := sha256.Sum256([]byte(r.Note))
	return []byte(fmt.Sprintf("selfnet-admin/1\n%s\n%s\n%d\n%s", r.Action, r.Name, r.TS, hex.EncodeToString(h[:])))
}

// Sign fills PubKey, TS and Sig (for tests and tools).
func (r *AdminRequest) Sign(priv ed25519.PrivateKey) {
	r.PubKey = base64.StdEncoding.EncodeToString(priv.Public().(ed25519.PublicKey))
	r.TS = time.Now().Unix()
	r.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, r.Message()))
}

func (r *AdminRequest) verify() error {
	pub, err := base64.StdEncoding.DecodeString(r.PubKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return errors.New("bad public key")
	}
	sig, err := base64.StdEncoding.DecodeString(r.Sig)
	// Only the canonical encoding: the decoder skips newlines, so another
	// spelling of the same signature would get past the replay check.
	if err != nil || base64.StdEncoding.EncodeToString(sig) != r.Sig ||
		base64.StdEncoding.EncodeToString(pub) != r.PubKey {
		return errors.New("bad signature")
	}
	if d := time.Since(time.Unix(r.TS, 0)); d > 2*time.Minute || d < -2*time.Minute {
		return errors.New("request too old (check your clock)")
	}
	if !ed25519.Verify(pub, r.Message(), sig) {
		return errors.New("signature does not match")
	}
	return nil
}

// Admins reads admins.txt: one base64 public key per line, then an
// optional label; # starts a comment.
func (s *Store) Admins() map[string]string {
	out := map[string]string{}
	f, err := os.Open(s.path("admins.txt"))
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line, _, _ := strings.Cut(sc.Text(), "#")
		if f := strings.Fields(line); len(f) > 0 {
			out[f[0]] = strings.Join(f[1:], " ")
		}
	}
	return out
}

// NewAdmin makes an admin key, allows it, and returns its seed (hex), for
// a sign-in link. The seed isn't stored anywhere on the registry.
func (s *Store) NewAdmin(label string) (string, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	if err := s.AddAdmin(base64.StdEncoding.EncodeToString(pub), label); err != nil {
		return "", err
	}
	return hex.EncodeToString(priv.Seed()), nil
}

// AddAdmin lists pub (base64 ed25519) in admins.txt.
func (s *Store) AddAdmin(pub, label string) error {
	if b, err := base64.StdEncoding.DecodeString(pub); err != nil || len(b) != ed25519.PublicKeySize {
		return errors.New("that isn't an admin public key (copy it from admin.registry.selfnet)")
	}
	if _, ok := s.Admins()[pub]; ok {
		return errors.New("already an admin")
	}
	f, err := os.OpenFile(s.path("admins.txt"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	line := fmt.Sprintf("%s %s\n", pub, strings.ReplaceAll(label, "\n", " "))
	// An editor may have left out the last line's newline.
	if b, err := os.ReadFile(f.Name()); err != nil {
		return err
	} else if len(b) > 0 && b[len(b)-1] != '\n' {
		line = "\n" + line
	}
	_, err = f.WriteString(line)
	if err == nil {
		s.logEvent(Event{Action: "admin added", Name: short(pub), By: "registry shell", Detail: label})
	}
	return err
}

// RemoveAdmin takes pub (or a unique prefix of it) out of admins.txt.
func (s *Store) RemoveAdmin(pub string) error {
	b, err := os.ReadFile(s.path("admins.txt"))
	if err != nil {
		return err
	}
	var keep []string
	found := 0
	for _, l := range strings.Split(strings.TrimRight(string(b), "\n"), "\n") {
		if f := strings.Fields(l); len(f) > 0 && strings.HasPrefix(f[0], pub) && pub != "" {
			found++
			continue
		}
		keep = append(keep, l)
	}
	if found != 1 {
		return fmt.Errorf("%d admin keys match %q; give more of the key", found, pub)
	}
	s.logEvent(Event{Action: "admin removed", Name: short(pub), By: "registry shell"})
	return os.WriteFile(s.path("admins.txt"), []byte(strings.Join(keep, "\n")+"\n"), 0o600)
}

// seen remembers recent admin signatures so none can be replayed.
// Entries must outlive the whole timestamp window (±5 minutes for owner
// requests, ±2 for admin ones).
type seen struct {
	mu sync.Mutex
	m  map[string]time.Time
}

const seenFor = 11 * time.Minute

func (s *seen) first(sig string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = map[string]time.Time{}
	}
	for k, t := range s.m {
		if time.Since(t) > seenFor {
			delete(s.m, k)
		}
	}
	if _, ok := s.m[sig]; ok {
		return false
	}
	s.m[sig] = time.Now()
	return true
}

// adminDomain is everything the admin sees about a name.
type adminDomain struct {
	Domain
	Kind string `json:"kind"` // static | dynamic | wants-dynamic | ending
}

func kindOf(d Domain) string {
	switch {
	case IsEnding(d.Name):
		return "ending"
	case d.Dynamic:
		return "dynamic"
	case d.DynamicRequested:
		return "wants-dynamic"
	}
	return "static"
}

func (s *Server) admin(w http.ResponseWriter, hr *http.Request) {
	fail := func(code int, msg string) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		json.NewEncoder(w).Encode(map[string]string{"error": msg})
	}
	// Anything not signed by an allowed key gets the same plain 404 as
	// a missing page, so the admin API doesn't reveal that it exists.
	var req AdminRequest
	if json.NewDecoder(io.LimitReader(hr.Body, 16<<10)).Decode(&req) != nil || req.verify() != nil {
		http.NotFound(w, hr)
		return
	}
	label, ok := s.Store.Admins()[req.PubKey]
	// Actions work once. Listing changes nothing and may be repeated: two
	// in the same second have the same signature.
	if !ok || (req.Action != "list" && !s.adminSeen.first(req.Sig)) {
		http.NotFound(w, hr)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if req.Action == "list" {
		all, err := s.Store.List("")
		if err != nil {
			log.Printf("registry: %v", err)
			fail(503, err.Error())
			return
		}
		conv := func(ds []Domain) []adminDomain {
			out := []adminDomain{}
			for _, d := range ds {
				d.Status = d.Current()
				out = append(out, adminDomain{d, kindOf(d)})
			}
			return out
		}
		json.NewEncoder(w).Encode(map[string]any{"admin": label, "waiting": conv(waiting(all)), "all": conv(all)})
		return
	}
	if !slices.Contains([]string{"approve", "reject", "suspend", "restore", "static", "delete"}, req.Action) {
		fail(400, "unknown action")
		return
	}
	by := "admin:" + short(req.PubKey)
	if label != "" {
		by = "admin:" + label
	}
	if err := s.Store.DecideBy(req.Name, req.Action, strings.TrimSpace(req.Note), by); err != nil {
		fail(409, err.Error())
		return
	}
	if s.Publish != nil {
		if err := s.Publish(); err != nil {
			log.Printf("registry: publish after %s %s: %v", req.Action, req.Name, err)
		}
	}
	log.Printf("registry: %s %s by %s", req.Action, req.Name, by)
	json.NewEncoder(w).Encode(map[string]string{"ok": req.Name + ": " + req.Action + " done"})
}
