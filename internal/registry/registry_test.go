package registry

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"selfnet/internal/ca"
)

func setup(t *testing.T) (*Server, *httptest.Server, *ca.Authority) {
	root, _ := ca.NewRoot([]string{"selfnet", "lige"}, time.Hour)
	im, _ := root.NewIntermediate(time.Hour)
	st := &Store{Cfg: Config{Dir: t.TempDir(), Namespaces: []string{"lige", "selfnet"},
		Reserved: DefaultReserved, RelayIP: "192.0.2.1", MaxPending: 2, Term: 365 * 24 * time.Hour}}
	s := &Server{Store: st, CA: im, CertTerm: time.Hour}
	hs := httptest.NewServer(s.Handler())
	t.Cleanup(hs.Close)
	return s, hs, root
}

func call(t *testing.T, hs *httptest.Server, key ed25519.PrivateKey, kind, name, csr string) (int, Response) {
	req := Request{Kind: kind, Name: name, CSR: csr}
	req.Sign(key)
	b, _ := json.Marshal(req)
	resp, err := http.Post(hs.URL+"/v1/request", "application/json", bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var r Response
	json.NewDecoder(resp.Body).Decode(&r)
	return resp.StatusCode, r
}

func csrFor(names ...string) string {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: names[0]}, DNSNames: names}, k)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

func TestFullFlow(t *testing.T) {
	s, hs, root := setup(t)
	_, owner, _ := ed25519.GenerateKey(nil)
	_, other, _ := ed25519.GenerateKey(nil)

	if code, r := call(t, hs, owner, "claim", "mysite.lige", ""); code != 200 || r.Status != Pending {
		t.Fatalf("claim: %d %+v", code, r)
	}
	if code, _ := call(t, hs, other, "claim", "mysite.lige", ""); code != 409 {
		t.Fatal("second owner could request a pending name")
	}
	if _, r := call(t, hs, owner, "status", "mysite.lige", ""); r.Status != Pending || r.Token != "" {
		t.Fatalf("pending status leaked token: %+v", r)
	}
	if code, _ := call(t, hs, owner, "cert", "mysite.lige", csrFor("mysite.lige")); code != 403 {
		t.Fatal("cert issued before approval")
	}

	if err := s.Store.Decide("mysite.lige", "approve", ""); err != nil {
		t.Fatal(err)
	}
	_, r := call(t, hs, owner, "status", "mysite.lige", "")
	if r.Status != Active || r.Token == "" {
		t.Fatalf("after approve: %+v", r)
	}
	if code, _ := call(t, hs, other, "status", "mysite.lige", ""); code != 404 {
		t.Fatal("non-owner saw status/token")
	}

	code, cr := call(t, hs, owner, "cert", "mysite.lige", csrFor("mysite.lige", "play.mysite.lige"))
	if code != 200 {
		t.Fatalf("cert: %d %+v", code, cr)
	}
	blk, rest := pem.Decode([]byte(cr.Cert))
	leaf, _ := x509.ParseCertificate(blk.Bytes)
	iblk, _ := pem.Decode(rest)
	inter := x509.NewCertPool()
	if ic, err := x509.ParseCertificate(iblk.Bytes); err == nil {
		inter.AddCert(ic)
	}
	roots := x509.NewCertPool()
	roots.AddCert(root.Cert)
	if _, err := leaf.Verify(x509.VerifyOptions{DNSName: "play.mysite.lige", Roots: roots, Intermediates: inter}); err != nil {
		t.Fatalf("issued chain does not verify: %v", err)
	}
	if code, _ := call(t, hs, owner, "cert", "mysite.lige", csrFor("mysite.lige", "evil.lige")); code != 400 {
		t.Fatal("cert issued for a name outside the domain")
	}
	if code, _ := call(t, hs, other, "cert", "mysite.lige", csrFor("mysite.lige")); code != 403 {
		t.Fatal("non-owner got a cert")
	}

	zones, tokens := t.TempDir(), filepath.Join(t.TempDir(), "tokens.json")
	if err := s.Store.Publish(zones, tokens); err != nil {
		t.Fatal(err)
	}
	z, _ := os.ReadFile(filepath.Join(zones, "lige.zone"))
	if !strings.Contains(string(z), "mysite IN A 192.0.2.1") || !strings.Contains(string(z), "*.mysite IN A") {
		t.Fatalf("zone missing domain:\n%s", z)
	}
	tb, _ := os.ReadFile(tokens)
	if !strings.Contains(string(tb), r.Token) {
		t.Fatal("token not published")
	}

	s.Store.Decide("mysite.lige", "suspend", "abuse report")
	s.Store.Publish(zones, tokens)
	z, _ = os.ReadFile(filepath.Join(zones, "lige.zone"))
	if strings.Contains(string(z), "mysite IN A") {
		t.Fatal("suspended domain still published")
	}
}

func TestNameRules(t *testing.T) {
	c := Config{Namespaces: []string{"lige", "selfnet"}, Reserved: DefaultReserved}
	for _, bad := range []string{"play.mysite.lige", "mysite.com", "relay.selfnet", "-x.lige", "a--b.lige", "UPPER_.lige", "lige"} {
		if _, err := c.CheckName(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if n, err := c.CheckName("MySite.Lige."); err != nil || n != "mysite.lige" {
		t.Errorf("normalize: %q %v", n, err)
	}
}

func TestReplayRejected(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(nil)
	r := Request{Kind: "claim", Name: "x.lige"}
	r.Sign(key)
	r.Name = "y.lige" // tampered
	if r.Verify() == nil {
		t.Fatal("tampered request verified")
	}
	r.Name, r.TS = "x.lige", time.Now().Add(-time.Hour).Unix()
	if r.Verify() == nil {
		t.Fatal("old request verified")
	}
}

func TestEndings(t *testing.T) {
	dir := t.TempDir()
	s := &Store{Cfg: Config{Dir: dir, Namespaces: []string{"lige", "selfnet"}, Reserved: DefaultReserved,
		RelayIP: "192.0.2.1", MaxPending: 3, Term: time.Hour}}
	for _, bad := range []string{"com", "org", "local", "onion", "lige", "x", "-ab", "a_b"} {
		if err := s.Request(bad, "k1"); err == nil {
			t.Errorf("ending %q accepted", bad)
		}
	}
	if err := s.Request("mysite.brandnew", "k1"); err == nil {
		t.Fatal("name under an unapproved ending accepted")
	}
	if err := s.Request("brandnew", "k1"); err != nil {
		t.Fatal(err)
	}
	if err := s.Decide("brandnew", "approve", ""); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Endings(); strings.Join(got, ",") != "brandnew,lige,selfnet" {
		t.Fatalf("endings %v, %v", got, err)
	}
	if err := s.Request("mysite.brandnew", "k2"); err != nil {
		t.Fatal(err)
	}
	s.Decide("mysite.brandnew", "approve", "")
	zones := filepath.Join(dir, "zones")
	if err := s.Publish(zones, filepath.Join(dir, "tokens.json")); err != nil {
		t.Fatal(err)
	}
	z, err := os.ReadFile(filepath.Join(zones, "brandnew.zone"))
	if err != nil || !strings.Contains(string(z), "mysite IN A 192.0.2.1") {
		t.Fatalf("zone: %v\n%s", err, z)
	}
	tok, _ := os.ReadFile(filepath.Join(dir, "tokens.json"))
	if strings.Contains(string(tok), `""`) || !strings.Contains(string(tok), "mysite.brandnew") {
		t.Fatalf("tokens: %s", tok)
	}
}

func TestDynamic(t *testing.T) {
	s := &Store{Cfg: Config{Dir: t.TempDir(), Namespaces: []string{"lige"}, Reserved: DefaultReserved,
		RelayIP: "192.0.2.1", MaxPending: 3, Term: time.Hour}}
	if err := s.RequestWith("app.lige", "k1", "", true); err == nil {
		t.Fatal("dynamic without purpose accepted")
	}
	if err := s.RequestWith("app.lige", "k1", "a chat server for my friends", true); err != nil {
		t.Fatal(err)
	}
	s.Decide("app.lige", "approve", "")
	if d, _ := s.Get("app.lige"); !d.Dynamic || d.DynamicRequested {
		t.Fatalf("approve should grant dynamic: %+v", d)
	}
	// A static site asking later shows up for review again.
	s.RequestWith("blog.lige", "k2", "", false)
	s.Decide("blog.lige", "approve", "")
	if err := s.Describe("blog.lige", "k1", "my game server panel", true); err == nil {
		t.Fatal("someone else's key changed the site")
	}
	if err := s.Describe("blog.lige", "k2", "my game server panel", true); err != nil {
		t.Fatal(err)
	}
	if w, err := s.Waiting(); len(w) != 1 || w[0].Name != "blog.lige" {
		t.Fatalf("waiting: %+v, %v", w, err)
	}
	s.Decide("blog.lige", "approve", "")
	if d, _ := s.Get("blog.lige"); !d.Dynamic || d.Status != Active {
		t.Fatalf("%+v", d)
	}
	s.Decide("blog.lige", "static", "")
	if d, _ := s.Get("blog.lige"); d.Dynamic {
		t.Fatal("static did not revoke")
	}
}

func TestSignatureCoversPurpose(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(nil)
	r := Request{Kind: "claim", Name: "x.lige", Purpose: "files", Dynamic: false}
	r.Sign(key)
	r.Dynamic = true
	if r.Verify() == nil {
		t.Fatal("tampered dynamic flag verified")
	}
}

func TestTransfer(t *testing.T) {
	s := &Store{Cfg: Config{Dir: t.TempDir(), Namespaces: []string{"lige"}, Reserved: DefaultReserved,
		RelayIP: "192.0.2.1", MaxPending: 3, Term: time.Hour}}
	a, _, _ := ed25519.GenerateKey(rand.Reader)
	b, _, _ := ed25519.GenerateKey(rand.Reader)
	ka, kb := base64.StdEncoding.EncodeToString(a), base64.StdEncoding.EncodeToString(b)
	if err := s.Request("x.lige", ka); err != nil {
		t.Fatal(err)
	}
	s.Decide("x.lige", "approve", "")
	before, _ := s.Get("x.lige")
	if err := s.Transfer("x.lige", "nope", "t"); err == nil {
		t.Fatal("accepted a bad key")
	}
	if err := s.Transfer("x.lige", kb, "t"); err != nil {
		t.Fatal(err)
	}
	after, _ := s.Get("x.lige")
	if after.Owner != kb || after.Token == before.Token || after.Status != Active {
		t.Fatalf("after transfer: %+v", after)
	}
	if err := s.Transfer("x.lige", kb, "t"); err == nil {
		t.Fatal("transfer to the same key should fail")
	}
}

func TestLogActionNames(t *testing.T) {
	s := &Store{Cfg: Config{Dir: t.TempDir(), Namespaces: []string{"lige"}, MaxPending: 5, Term: time.Hour}}
	owner := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	for _, step := range [][2]string{{"a.lige", "reject"}, {"b.lige", "approve"}, {"b.lige", "suspend"}, {"b.lige", "restore"}, {"b.lige", "delete"}} {
		if _, err := s.Get(step[0]); err != nil {
			if err := s.RequestWith(step[0], owner, "a site about cats", true); err != nil {
				t.Fatal(err)
			}
		}
		if err := s.Decide(step[0], step[1], ""); err != nil {
			t.Fatal(step, err)
		}
	}
	if err := s.RequestWith("c.lige", owner, "a site about cats", true); err != nil {
		t.Fatal(err)
	}
	s.Decide("c.lige", "approve", "")
	if err := s.Decide("c.lige", "static", ""); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(s.Cfg.Dir, "log.jsonl"))
	for _, bad := range []string{"rejectd", "suspendd", "staticd"} {
		if strings.Contains(string(b), bad) {
			t.Errorf("log says %q", bad)
		}
	}
	for _, good := range []string{`"rejected"`, `"suspended"`, `"made static"`, `"restored"`, `"deleted"`} {
		if !strings.Contains(string(b), good) {
			t.Errorf("log lacks %s", good)
		}
	}
}

func TestLogFailureIsReported(t *testing.T) {
	dir := t.TempDir()
	s := &Store{Cfg: Config{Dir: dir}}
	if err := os.Mkdir(filepath.Join(dir, "log.jsonl"), 0o755); err != nil { // can't be opened as a file
		t.Fatal(err)
	}
	var buf bytes.Buffer
	log.SetOutput(&buf)
	defer log.SetOutput(os.Stderr)
	s.logEvent(Event{Action: "approved", Name: "x.lige"})
	if !strings.Contains(buf.String(), "lost: approved x.lige") {
		t.Fatalf("failure not reported: %q", buf.String())
	}
}

func TestOwnerRequestCannotBeReplayed(t *testing.T) {
	s, hs, _ := setup(t)
	_, owner, _ := ed25519.GenerateKey(rand.Reader)
	post := func(r Request) (int, Response) {
		b, _ := json.Marshal(r)
		resp, err := http.Post(hs.URL+"/v1/request", "application/json", bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out Response
		json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}
	claim := Request{Kind: "claim", Name: "mysite.lige"}
	claim.Sign(owner)
	if code, r := post(claim); code != 200 {
		t.Fatal(r.Error)
	}
	s.Store.Decide("mysite.lige", "approve", "")

	// The owner asks for dynamic, then changes their mind; replaying the
	// first request must not undo that.
	dyn := Request{Kind: "describe", Name: "mysite.lige", Purpose: "a chat server for friends", Dynamic: true}
	dyn.Sign(owner)
	if code, r := post(dyn); code != 200 {
		t.Fatal(r.Error)
	}
	if code, _ := post(dyn); code != 409 {
		t.Fatalf("replay accepted: %d", code)
	}
	dyn.Sig = dyn.Sig[:8] + "\n" + dyn.Sig[8:]
	if code, _ := post(dyn); code == 200 {
		t.Fatal("respelled replay accepted")
	}
	// Status is read-only and may be repeated.
	st := Request{Kind: "status", Name: "mysite.lige"}
	st.Sign(owner)
	for i := 0; i < 2; i++ {
		if code, r := post(st); code != 200 {
			t.Fatalf("status %d: %d %s", i, code, r.Error)
		}
	}
}

// breakFile makes a file unreadable (for root too) and returns a function
// that puts it back.
func breakFile(t *testing.T, path string) (restore func()) {
	t.Helper()
	if err := os.Rename(path, path+".kept"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path, path); err != nil { // a link to itself can't be opened
		t.Fatal(err)
	}
	return func() {
		if err := os.Rename(path+".kept", path); err != nil {
			t.Fatal(err)
		}
	}
}

// If registry.json can't be read (say, a sudo command left it owned by
// root), nothing may treat the registry as empty.
func TestUnreadableRegistryKeepsEverything(t *testing.T) {
	log.SetOutput(io.Discard)
	defer log.SetOutput(os.Stderr)
	s, hs, _ := setup(t)
	for _, n := range []string{"a.lige", "b.lige", "coolstuff"} {
		if err := s.Store.Request(n, "owner of "+n); err != nil {
			t.Fatal(err)
		}
		if err := s.Store.Decide(n, "approve", ""); err != nil {
			t.Fatal(err)
		}
	}
	zones, tokens := t.TempDir(), filepath.Join(t.TempDir(), "tokens.json")
	if err := s.Store.Publish(zones, tokens); err != nil {
		t.Fatal(err)
	}
	published := func() string {
		z, _ := os.ReadFile(filepath.Join(zones, "lige.zone"))
		z2, _ := os.ReadFile(filepath.Join(zones, "coolstuff.zone"))
		tk, _ := os.ReadFile(tokens)
		return string(z) + string(z2) + string(tk)
	}
	before := published()

	restore := breakFile(t, s.Store.path("registry.json"))
	if err := s.Store.Publish(zones, tokens); err == nil {
		t.Error("published without knowing the names")
	}
	_, owner, _ := ed25519.GenerateKey(rand.Reader)
	for _, kind := range []string{"claim", "status"} {
		if code, r := call(t, hs, owner, kind, "new.lige", ""); code != 503 || strings.Contains(r.Error, s.Store.Cfg.Dir) {
			t.Errorf("%s: %d %q", kind, code, r.Error)
		}
	}
	// Resolvers and the search crawler keep their last list on an error;
	// a short list would make them drop everything.
	for _, path := range []string{"/", "/v1/domains", "/v1/endings"} {
		resp, err := http.Get(hs.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 503 {
			t.Errorf("%s: %d, want 503", path, resp.StatusCode)
		}
	}
	restore()

	if published() != before {
		t.Error("the published files changed")
	}
	if all, err := s.Store.List(""); err != nil || len(all) != 3 {
		t.Errorf("names left: %v, %v", all, err)
	}
}

// The same goes for the fixed records and tokens in base/.
func TestUnreadableBaseFilesStopPublishing(t *testing.T) {
	s, _, _ := setup(t)
	base := filepath.Join(s.Store.Cfg.Dir, "base")
	if err := os.MkdirAll(base, 0o700); err != nil {
		t.Fatal(err)
	}
	for f, data := range map[string]string{"selfnet.zone": "ns1 IN A 192.0.2.1\n", "tokens.json": `{"tok":["hello.selfnet"]}`} {
		if err := os.WriteFile(filepath.Join(base, f), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	zones, tokens := t.TempDir(), filepath.Join(t.TempDir(), "tokens.json")
	if err := s.Store.Publish(zones, tokens); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"selfnet.zone", "tokens.json"} {
		restore := breakFile(t, filepath.Join(base, f))
		if err := s.Store.Publish(zones, tokens); err == nil {
			t.Errorf("published without base/%s", f)
		}
		restore()
		z, _ := os.ReadFile(filepath.Join(zones, "selfnet.zone"))
		tk, _ := os.ReadFile(tokens)
		if !strings.Contains(string(z), "ns1 IN A") || !strings.Contains(string(tk), "hello.selfnet") {
			t.Errorf("base/%s unreadable: fixed records or tokens were dropped", f)
		}
	}
}

func TestPublishingAtTheSameTime(t *testing.T) {
	s, _, _ := setup(t)
	s.Store.Cfg.MaxPending = 100
	zones, tokens := t.TempDir(), filepath.Join(t.TempDir(), "tokens.json")
	var wg sync.WaitGroup
	for i := range 40 {
		wg.Go(func() {
			name := fmt.Sprintf("site%d.lige", i)
			if err := s.Store.Request(name, "k"); err != nil {
				t.Error(err)
			}
			if err := s.Store.Decide(name, "approve", ""); err != nil {
				t.Error(err)
			}
			if err := s.Store.Publish(zones, tokens); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	z, _ := os.ReadFile(filepath.Join(zones, "lige.zone"))
	if n := strings.Count(string(z), "\nsite"); n != 40 {
		t.Errorf("%d sites published, want 40", n)
	}
}

func TestDescribeKeepsTheApp(t *testing.T) {
	s, hs, _ := setup(t)
	_, owner, _ := ed25519.GenerateKey(rand.Reader)
	describe := func(purpose string, dynamic bool) (int, Response) {
		r := Request{Kind: "describe", Name: "app.lige", Purpose: purpose, Dynamic: dynamic}
		r.Sign(owner)
		b, _ := json.Marshal(r)
		resp, err := http.Post(hs.URL+"/v1/request", "application/json", bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out Response
		json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}
	call(t, hs, owner, "claim", "app.lige", "")
	s.Store.Decide("app.lige", "approve", "")
	if _, r := describe("a chat server", true); !strings.Contains(r.Message, "review") {
		t.Fatalf("asking for an app: %+v", r)
	}
	// Fixing a typo keeps the request, and later the approval.
	if _, r := describe("a chat server for friends", false); !strings.Contains(r.Message, "review") {
		t.Fatalf("while waiting: %+v", r)
	}
	s.Store.Decide("app.lige", "approve", "")
	if code, r := describe("a chat server for my friends", false); code != 200 || !strings.Contains(r.Message, "still approved") {
		t.Fatalf("once approved: %d %+v", code, r)
	}
	if d, _ := s.Store.Get("app.lige"); !d.Dynamic || d.DynamicRequested || d.Purpose != "a chat server for my friends" {
		t.Fatalf("%+v", d)
	}
	if code, _ := describe("chat", false); code == 200 {
		t.Fatal("an app may not drop its description")
	}
}

func TestExpiredNames(t *testing.T) {
	s, hs, _ := setup(t)
	_, owner, _ := ed25519.GenerateKey(rand.Reader)
	call(t, hs, owner, "claim", "old.lige", "")
	s.Store.Decide("old.lige", "approve", "")
	expire := func() {
		if err := s.Store.Update(func(st *state) error {
			st.Domains["old.lige"].Expires = time.Now().Add(-time.Hour)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	expire()
	if list, err := s.public(); err != nil || len(list) != 0 {
		t.Errorf("an expired name is still listed: %+v, %v", list, err)
	}
	if _, r := call(t, hs, owner, "status", "old.lige", ""); r.Status != Expired || r.Token != "" {
		t.Errorf("owner sees %+v", r)
	}
	// A suspended name isn't free. If its term ran out meanwhile, restoring
	// it has to bring the site back.
	s.Store.Decide("old.lige", "suspend", "")
	if list, _ := s.public(); len(list) != 1 || list[0].Status != Suspended {
		t.Errorf("suspended: %+v", list)
	}
	s.Store.Decide("old.lige", "restore", "")
	if d, _ := s.Store.Get("old.lige"); !live(&d) {
		t.Errorf("restored, but still offline: %+v", d)
	}
}

func TestPurposeLimitCountsCharacters(t *testing.T) {
	if _, err := checkPurpose(strings.Repeat("ő", MaxPurpose), false); err != nil {
		t.Error(err)
	}
	if _, err := checkPurpose(strings.Repeat("ő", MaxPurpose+1), false); err == nil {
		t.Error("over the limit, but accepted")
	}
}
