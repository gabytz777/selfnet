package registry

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"maps"
	"net/http"
	"os"
	"testing"
)

func adminCall(t *testing.T, url string, req AdminRequest) (int, map[string]any) {
	t.Helper()
	b, _ := json.Marshal(req)
	resp, err := http.Post(url+"/v1/admin", "application/json", bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func TestAdminWeb(t *testing.T) {
	s, hs, _ := setup(t)
	_, owner, _ := ed25519.GenerateKey(rand.Reader)
	if code, r := call(t, hs, owner, "claim", "mysite.lige", ""); code != 200 {
		t.Fatal(r.Error)
	}
	_, adm, _ := ed25519.GenerateKey(rand.Reader)
	signed := func(action, name, note string) AdminRequest {
		r := AdminRequest{Action: action, Name: name, Note: note}
		r.Sign(adm)
		return r
	}

	// Not allowed until admins.txt lists it.
	if code, _ := adminCall(t, hs.URL, signed("approve", "mysite.lige", "")); code != 404 {
		t.Fatalf("unlisted key: got %d, want 404", code)
	}
	pub := signed("list", "", "").PubKey
	// The page itself answers 404 to everyone.
	pr, _ := http.NewRequest("GET", hs.URL+"/", nil)
	pr.Host = "admin.registry.selfnet"
	if resp, err := http.DefaultClient.Do(pr); err != nil || resp.StatusCode != 404 {
		t.Fatalf("admin page: %v %v", resp, err)
	}
	seed, err := s.Store.NewAdmin("link")
	if err != nil || len(seed) != 64 {
		t.Fatalf("NewAdmin: %q %v", seed, err)
	}
	if err := s.Store.AddAdmin(pub, "laptop"); err != nil {
		t.Fatal(err)
	}

	listReq := signed("list", "", "")
	code, r := adminCall(t, hs.URL, listReq)
	if code != 200 || len(r["waiting"].([]any)) != 1 {
		t.Fatalf("list: %d %v", code, r)
	}
	// Two lists in the same second are signed the same; that's no replay.
	if code, _ := adminCall(t, hs.URL, listReq); code != 200 {
		t.Fatalf("listing again: got %d, want 200", code)
	}
	// The base64 decoder skips newlines; a respelled signature is still a replay.
	listReq.Sig = listReq.Sig[:10] + "\n" + listReq.Sig[10:]
	if code, _ := adminCall(t, hs.URL, listReq); code != 404 {
		t.Fatalf("respelled replay: got %d, want 404", code)
	}

	// A tampered note breaks the signature.
	req := signed("reject", "mysite.lige", "spam")
	req.Note = "something else"
	if code, _ := adminCall(t, hs.URL, req); code != 404 {
		t.Fatalf("tampered: got %d, want 404", code)
	}

	req = signed("approve", "mysite.lige", "")
	if code, r := adminCall(t, hs.URL, req); code != 200 {
		t.Fatalf("approve: %d %v", code, r)
	}
	if d, _ := s.Store.Get("mysite.lige"); d.Status != Active {
		t.Fatalf("status %s, want active", d.Status)
	}
	// The same signed request can't be sent twice.
	if code, _ := adminCall(t, hs.URL, req); code != 404 {
		t.Fatalf("replay: got %d, want 404", code)
	}

	if err := s.Store.RemoveAdmin(pub[:10]); err != nil {
		t.Fatal(err)
	}
	if code, _ := adminCall(t, hs.URL, signed("suspend", "mysite.lige", "")); code != 404 {
		t.Fatalf("removed key: got %d, want 404", code)
	}
}

func TestAdminHost(t *testing.T) {
	for h, want := range map[string]bool{
		"admin.registry.selfnet": true, "admin.registry.selfnet:443": true, "ADMIN.registry.selfnet": true,
		"registry.selfnet": false, "127.0.0.1:9450": false, "evil.admin.x": false,
	} {
		if isAdminHost(h) != want {
			t.Errorf("isAdminHost(%q) = %v", h, !want)
		}
	}
}

// admins.txt may have been edited by hand, so its last line may have no
// newline.
func TestAddAdminAfterAHandEdit(t *testing.T) {
	s, _, _ := setup(t)
	key := func() string {
		pub, _, _ := ed25519.GenerateKey(rand.Reader)
		return base64.StdEncoding.EncodeToString(pub)
	}
	byHand, added, last := key(), key(), key()
	if err := os.WriteFile(s.Store.path("admins.txt"), []byte("# the team\n"+byHand+" ana"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{added, last} {
		if err := s.Store.AddAdmin(k, "laptop"); err != nil {
			t.Fatal(err)
		}
	}
	want := map[string]string{byHand: "ana", added: "laptop", last: "laptop"}
	if got := s.Store.Admins(); !maps.Equal(got, want) {
		t.Fatalf("admins: %v, want %v", got, want)
	}
}
