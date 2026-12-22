// Package registry runs the Selfnet domain registry: people request names,
// an admin approves them, and approved names get DNS records, a relay
// token and certificates. Ownership is an ed25519 key held by the owner,
// not an account, so nobody can take a name by resetting a password.
// Every change is appended to a public log.
package registry

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"selfnet/internal/trust"
)

type Status string

const (
	Pending   Status = "pending"
	Active    Status = "active"
	Rejected  Status = "rejected"
	Suspended Status = "suspended"
	// Expired is never stored; see Current.
	Expired Status = "expired"
)

// Domain is one registered (or requested) name, e.g. mysite.lige.
// The owner automatically controls every subdomain (play.mysite.lige).
// A name without a dot (e.g. "lige") is an ending: once approved, people
// can request names under it.
type Domain struct {
	Name      string    `json:"name"`
	Owner     string    `json:"owner"` // base64 ed25519 public key
	Status    Status    `json:"status"`
	Requested time.Time `json:"requested"`
	Decided   time.Time `json:"decided,omitempty"`
	Expires   time.Time `json:"expires,omitempty"`
	Token     string    `json:"token,omitempty"` // relay token, never public
	Note      string    `json:"note,omitempty"`
	// Purpose is the owner's description of what the site hosts.
	Purpose string `json:"purpose,omitempty"`
	// Dynamic: approved to run an app (not just static files).
	// DynamicRequested: waiting for an admin to approve that.
	Dynamic          bool `json:"dynamic,omitempty"`
	DynamicRequested bool `json:"dynamic_requested,omitempty"`
}

// Current is the status to show. An active name whose term is over no
// longer works, and anyone can claim it.
func (d *Domain) Current() Status {
	if d.Status == Active && !live(d) {
		return Expired
	}
	return d.Status
}

// Config is the registry's policy.
type Config struct {
	Dir        string   // state directory
	Namespaces []string // endings open for registration, e.g. selfnet, lige
	Reserved   []string // labels nobody may register
	RelayIP    string   // where site names point
	MaxPending int      // per owner key
	Term       time.Duration
}

var DefaultReserved = []string{
	"ns1", "ns2", "relay", "registry", "www", "admin", "root", "api", "mail",
	"selfnet", "support", "help", "security", "abuse", "login", "account",
	"hello", "demo", "localhost", "test", "example", "invalid",
}

var (
	labelRE  = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	endingRE = regexp.MustCompile(`^[a-z][a-z0-9-]{0,22}[a-z0-9]$`)
)

// IsEnding reports whether a (normalized) name is an ending, like "lige".
func IsEnding(name string) bool { return !strings.Contains(name, ".") }

// CheckName returns the normalized name, or why it can't be registered.
// Either "<label>.<ending>" (subdomains come with it) or a new ending
// such as "xyz". Whether the ending is open is checked by Request.
func (c *Config) CheckName(name string) (string, error) {
	name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	if IsEnding(name) {
		if !endingRE.MatchString(name) || strings.Contains(name, "--") {
			return "", errors.New("an ending is 2-24 lowercase letters, digits or hyphens, starting with a letter")
		}
		if trust.IsReal(name) {
			return "", fmt.Errorf(".%s exists on the real internet; Selfnet can't use it", name)
		}
		for _, n := range c.Namespaces {
			if n == name {
				return "", fmt.Errorf(".%s already exists", name)
			}
		}
		return name, nil
	}
	label, ns, _ := strings.Cut(name, ".")
	if strings.Contains(ns, ".") {
		return "", fmt.Errorf("ask for a name like mysite.%s (subdomains come with it)", ns[strings.LastIndex(ns, ".")+1:])
	}
	if trust.IsReal(ns) {
		return "", fmt.Errorf(".%s is a real internet ending, not Selfnet", ns)
	}
	if !labelRE.MatchString(label) || strings.Contains(label, "--") {
		return "", errors.New("use lowercase letters, digits and single hyphens (max 63)")
	}
	for _, r := range c.Reserved {
		if r == label {
			return "", fmt.Errorf("%q is reserved", label)
		}
	}
	return name, nil
}

// Store is the registry state on disk (registry.json + log.jsonl).
// Every operation takes an exclusive file lock, so the server and the
// admin CLI can run at the same time.
type Store struct {
	Cfg Config
}

type state struct {
	Domains map[string]*Domain `json:"domains"`
}

func (s *Store) path(f string) string { return filepath.Join(s.Cfg.Dir, f) }

// load reads registry.json. Only a missing file means an empty registry:
// taking any other error for one would switch every site off, and the next
// save would erase all the names.
func (s *Store) load() (*state, error) {
	st := &state{}
	b, err := os.ReadFile(s.path("registry.json"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if err == nil {
		if err := json.Unmarshal(b, st); err != nil {
			return nil, fmt.Errorf("registry.json is corrupt: %w", err)
		}
	}
	if st.Domains == nil {
		st.Domains = map[string]*Domain{}
	}
	return st, nil
}

// Update runs fn on the locked state and saves it if fn returns nil.
// Read-only callers pass a fn that returns errNoSave. Trouble with the
// files is an errStorage; anything else is fn's own error.
func (s *Store) Update(fn func(st *state) error) error {
	storage := func(err error) error {
		if err != nil {
			err = fmt.Errorf("%w: %w", errStorage, err)
		}
		return err
	}
	if err := os.MkdirAll(s.Cfg.Dir, 0o700); err != nil {
		return storage(err)
	}
	lf, err := os.OpenFile(s.path(".lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return storage(err)
	}
	defer lf.Close()
	if err := lockFile(lf); err != nil {
		return storage(err)
	}
	defer unlockFile(lf)

	st, err := s.load()
	if err != nil {
		return storage(err)
	}
	if err := fn(st); err != nil {
		if errors.Is(err, errNoSave) {
			return nil
		}
		return err
	}
	b, _ := json.MarshalIndent(st, "", "  ")
	tmp := s.path("registry.json.tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return storage(err)
	}
	return storage(os.Rename(tmp, s.path("registry.json")))
}

var (
	errNoSave  = errors.New("no save")
	errStorage = errors.New("can't use the registry's files")
	errNoName  = errors.New("no such name")
)

// View reads the state without saving.
func (s *Store) View(fn func(st *state)) error {
	return s.Update(func(st *state) error { fn(st); return errNoSave })
}

// Event is one line of the public log.
type Event struct {
	Time   time.Time `json:"time"`
	Action string    `json:"action"`
	Name   string    `json:"name"`
	By     string    `json:"by"` // "owner:<key prefix>" or "admin"
	Detail string    `json:"detail,omitempty"`
}

func (s *Store) logEvent(e Event) {
	e.Time = time.Now().UTC()
	f, err := os.OpenFile(s.path("log.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		log.Printf("registry: public log: %v (lost: %s %s)", err, e.Action, e.Name)
		return
	}
	b, _ := json.Marshal(e)
	_, err = f.Write(append(b, '\n'))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		log.Printf("registry: public log: %v (lost: %s %s)", err, e.Action, e.Name)
	}
}

func short(key string) string {
	if len(key) > 10 {
		return key[:10]
	}
	return key
}

// Request records a new pending name for owner.
func (s *Store) Request(name, owner string) error { return s.RequestWith(name, owner, "", false) }

// MaxPurpose limits the description of what a site hosts, in characters.
const MaxPurpose = 500

func checkPurpose(purpose string, dynamic bool) (string, error) {
	purpose = strings.TrimSpace(purpose)
	if utf8.RuneCountInString(purpose) > MaxPurpose {
		return "", fmt.Errorf("keep the description under %d characters", MaxPurpose)
	}
	if dynamic && len(purpose) < 10 {
		return "", errors.New("a dynamic site must say what it will host (at least a sentence)")
	}
	return purpose, nil
}

// RequestWith records a new pending name, with what it will host and
// whether it will run an app (dynamic), which the admin approves too.
func (s *Store) RequestWith(name, owner, purpose string, dynamic bool) error {
	purpose, err := checkPurpose(purpose, dynamic)
	if err != nil {
		return err
	}
	if dynamic && IsEnding(strings.ToLower(strings.Trim(name, ". "))) {
		return errors.New("endings can't be dynamic; request a name under one")
	}
	name, err = s.Cfg.CheckName(name)
	if err != nil {
		return err
	}
	err = s.Update(func(st *state) error {
		if !IsEnding(name) {
			_, ns, _ := strings.Cut(name, ".")
			if !s.open(st, ns) {
				return fmt.Errorf(".%s is not open for registration (open: %s)", ns, strings.Join(s.endings(st), ", "))
			}
		}
		if d, ok := st.Domains[name]; ok {
			if d.Owner == owner && d.Status == Pending {
				return errors.New("already requested; waiting for approval")
			}
			if d.Status != Rejected && !(d.Status == Active && time.Now().After(d.Expires)) {
				return fmt.Errorf("%s is taken", name)
			}
		}
		pending := 0
		for _, d := range st.Domains {
			if d.Owner == owner && d.Status == Pending {
				pending++
			}
		}
		if pending >= s.Cfg.MaxPending {
			return fmt.Errorf("you already have %d requests waiting", pending)
		}
		st.Domains[name] = &Domain{Name: name, Owner: owner, Status: Pending, Requested: time.Now().UTC(),
			Purpose: purpose, DynamicRequested: dynamic}
		return nil
	})
	if err == nil {
		s.logEvent(Event{Action: "requested", Name: name, By: "owner:" + short(owner)})
	}
	return err
}

// Get returns a copy of a domain, or errNoName.
func (s *Store) Get(name string) (d Domain, err error) {
	found := false
	err = s.View(func(st *state) {
		if p, ok := st.Domains[strings.ToLower(name)]; ok {
			d, found = *p, true
		}
	})
	if err == nil && !found {
		err = errNoName
	}
	return d, err
}

// List returns domains sorted by name, optionally filtered by status.
func (s *Store) List(only Status) ([]Domain, error) {
	var out []Domain
	err := s.View(func(st *state) {
		for _, d := range st.Domains {
			if only == "" || d.Status == only {
				out = append(out, *d)
			}
		}
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, err
}

// pastTense names each admin action in the public log.
var pastTense = map[string]string{
	"approve": "approved", "reject": "rejected", "suspend": "suspended",
	"restore": "restored", "static": "made static", "delete": "deleted",
}

// Decide is an admin action: approve, reject, suspend, restore or delete.
func (s *Store) Decide(name, action, note string) error {
	return s.DecideBy(name, action, note, "admin")
}

// DecideBy is Decide with who did it, for the public log.
func (s *Store) DecideBy(name, action, note, by string) error {
	name = strings.ToLower(name)
	err := s.Update(func(st *state) error {
		d, ok := st.Domains[name]
		if !ok {
			return fmt.Errorf("no such name: %s", name)
		}
		now := time.Now().UTC()
		switch action {
		case "approve":
			if d.Status == Active && d.DynamicRequested {
				d.Dynamic, d.DynamicRequested = true, false
				break
			}
			if d.Status != Pending {
				return fmt.Errorf("%s is %s, not pending", name, d.Status)
			}
			d.Status, d.Token, d.Expires = Active, newToken(), now.Add(s.Cfg.Term)
			d.Dynamic, d.DynamicRequested = d.DynamicRequested, false
			if IsEnding(name) {
				// Endings don't expire and have no site of their own.
				d.Token, d.Expires = "", now.AddDate(100, 0, 0)
			}
		case "reject":
			if d.Status == Active && d.DynamicRequested {
				d.DynamicRequested = false
				break
			}
			if d.Status != Pending {
				return fmt.Errorf("%s is %s, not pending", name, d.Status)
			}
			d.Status = Rejected
		case "suspend":
			if d.Status != Active {
				return fmt.Errorf("%s is %s, not active", name, d.Status)
			}
			d.Status = Suspended
		case "restore":
			if d.Status != Suspended {
				return fmt.Errorf("%s is %s, not suspended", name, d.Status)
			}
			d.Status = Active
			if !live(d) { // the term ran out while it was suspended
				d.Expires = now.Add(s.Cfg.Term)
			}
		case "static":
			if !d.Dynamic && !d.DynamicRequested {
				return fmt.Errorf("%s is already static", name)
			}
			d.Dynamic, d.DynamicRequested = false, false
		case "delete":
			delete(st.Domains, name)
			return nil
		default:
			return fmt.Errorf("unknown action %q", action)
		}
		d.Decided, d.Note = now, note
		return nil
	})
	if err == nil {
		s.logEvent(Event{Action: pastTense[action], Name: name, By: by, Detail: note})
	}
	return err
}

// Transfer gives a name to another owner key (base64 ed25519). The
// relay token is replaced, so the old owner's running site stops.
func (s *Store) Transfer(name, newOwner, by string) error {
	if b, err := base64.StdEncoding.DecodeString(newOwner); err != nil || len(b) != ed25519.PublicKeySize {
		return errors.New("that isn't an owner public key")
	}
	name = strings.ToLower(name)
	var old string
	err := s.Update(func(st *state) error {
		d, ok := st.Domains[name]
		if !ok {
			return fmt.Errorf("no such name: %s", name)
		}
		if d.Owner == newOwner {
			return fmt.Errorf("%s already belongs to that key", name)
		}
		old, d.Owner = d.Owner, newOwner
		if d.Token != "" {
			d.Token = newToken()
		}
		d.Decided = time.Now().UTC()
		return nil
	})
	if err == nil {
		s.logEvent(Event{Action: "transferred", Name: name, By: by, Detail: short(old) + " → " + short(newOwner)})
	}
	return err
}

// Touch extends an active domain's term (sites renew by checking in).
func (s *Store) Touch(name string) error {
	return s.Update(func(st *state) error {
		if d, ok := st.Domains[name]; ok && d.Status == Active {
			d.Expires = time.Now().UTC().Add(s.Cfg.Term)
			return nil
		}
		return errNoSave
	})
}

// Endings lists every ending open for registration: the configured ones
// plus approved endings.
func (s *Store) Endings() ([]string, error) {
	var out []string
	err := s.View(func(st *state) { out = s.endings(st) })
	return out, err
}

func (s *Store) endings(st *state) []string {
	out := append([]string(nil), s.Cfg.Namespaces...)
	for _, d := range st.Domains {
		if IsEnding(d.Name) && live(d) {
			out = append(out, d.Name)
		}
	}
	sort.Strings(out)
	return out
}

func (s *Store) open(st *state, ns string) bool {
	for _, e := range s.endings(st) {
		if e == ns {
			return true
		}
	}
	return false
}

// Describe updates what a site hosts; asking for dynamic puts it back in
// front of the admin. Without dynamic, a site that already is (or asked to
// be) dynamic stays that way: only an admin takes that away.
func (s *Store) Describe(name, owner, purpose string, dynamic bool) error {
	asked := false
	err := s.Update(func(st *state) error {
		d, ok := st.Domains[name]
		if !ok || d.Owner != owner {
			return fmt.Errorf("you have no request for %s", name)
		}
		if IsEnding(name) {
			return errors.New("endings can't be dynamic")
		}
		asked = dynamic && !d.Dynamic
		p, err := checkPurpose(purpose, dynamic || d.Dynamic || d.DynamicRequested)
		if err != nil {
			return err
		}
		purpose, d.Purpose = p, p
		if asked {
			d.DynamicRequested = true
		}
		return nil
	})
	if err == nil {
		act := "described"
		if asked {
			act = "asked for dynamic"
		}
		s.logEvent(Event{Action: act, Name: name, By: "owner:" + short(owner), Detail: purpose})
	}
	return err
}

// Waiting lists what needs an admin: pending requests and active sites
// that asked to become dynamic.
func (s *Store) Waiting() ([]Domain, error) {
	all, err := s.List("")
	return waiting(all), err
}

func waiting(all []Domain) []Domain {
	var out []Domain
	for _, d := range all {
		if c := d.Current(); c == Pending || (c == Active && d.DynamicRequested) {
			out = append(out, d)
		}
	}
	return out
}

func newToken() string {
	b := make([]byte, 24)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// live reports whether a domain should currently resolve.
func live(d *Domain) bool { return d.Status == Active && time.Now().Before(d.Expires) }
