package hostcmd

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAppProxy(t *testing.T) {
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, r.Host+" "+r.Header.Get("X-Forwarded-Proto")+" "+r.URL.Path)
	}))
	defer app.Close()
	front := httptest.NewTLSServer(target(app.URL))
	defer front.Close()
	req, _ := http.NewRequest("GET", front.URL+"/chat", nil)
	req.Host = "mysite.lige"
	resp, err := front.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	if got := string(b); got != "mysite.lige https /chat" {
		t.Fatalf("app saw %q", got)
	}
	if !isApp("http://127.0.0.1:3000") || isApp("./site") || !strings.Contains(app.URL, "127.0.0.1") {
		t.Fatal("isApp")
	}
}

func TestFolderHidesDotfilesAndOutsideLinks(t *testing.T) {
	dir, outside := t.TempDir(), t.TempDir()
	write := func(p, body string) {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(dir, "index.html"), "home")
	write(filepath.Join(dir, ".env"), "SECRET=1")
	write(filepath.Join(dir, ".git", "config"), "[remote]")
	write(filepath.Join(dir, ".well-known", "security.txt"), "contact")
	write(filepath.Join(outside, "passwd"), "root:x")
	if err := os.Symlink(filepath.Join(outside, "passwd"), filepath.Join(dir, "leak")); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(folder(dir))
	defer srv.Close()
	for path, want := range map[string]int{
		"/": 200, "/.well-known/security.txt": 200,
		"/.env": 404, "/.git/config": 404, "/.git/": 404, "/sub/../.env": 404, "/leak": 0,
	} {
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if want == 0 { // anything but the outside file
			if strings.Contains(string(b), "root:x") {
				t.Errorf("%s served a file outside the folder", path)
			}
			continue
		}
		if resp.StatusCode != want {
			t.Errorf("%s: %d, want %d", path, resp.StatusCode, want)
		}
	}
}

// Site generators delete and recreate their output folder on every build.
func TestFolderFollowsARebuild(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "public")
	build := func(body string) {
		t.Helper()
		if err := os.RemoveAll(dir); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	h := folder(dir)
	get := func() (int, string) {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
		return w.Code, w.Body.String()
	}
	for _, body := range []string{"first", "second"} {
		build(body)
		if code, got := get(); code != 200 || got != body {
			t.Fatalf("%s build: %d %q", body, code, got)
		}
	}
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if code, got := get(); code != http.StatusServiceUnavailable || strings.Contains(got, dir) {
		t.Fatalf("during a build: %d %q", code, got)
	}
}

func TestListingLeavesOutHiddenNames(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{".env.production", ".git/config", "a.txt", "docs/b.txt"} {
		if err := os.MkdirAll(filepath.Join(dir, filepath.Dir(n)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, n), []byte("text"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	w := httptest.NewRecorder()
	folder(dir).ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
	if got := w.Body.String(); strings.Contains(got, ".env") || strings.Contains(got, ".git") ||
		!strings.Contains(got, "a.txt") || !strings.Contains(got, "docs/") {
		t.Fatalf("listing: %s", got)
	}
}

// The owner key is the ownership of every name: only a missing one may be
// made anew.
func TestOwnerKeyIsNeverReplaced(t *testing.T) {
	file := filepath.Join(t.TempDir(), "owner.key")
	made, err := ownerKey(file)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := ownerKey(file); err != nil || !again.Equal(made) {
		t.Fatalf("the saved key isn't the one that was made: %v", err)
	}
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ownerKey(file); err == nil {
		t.Fatal("a damaged key was accepted")
	}
	// Something that is there but can't be read: a folder, or a link to a
	// USB stick that isn't plugged in.
	if _, err := ownerKey(filepath.Dir(file)); err == nil {
		t.Fatal("an unreadable key was accepted")
	}
	link := file + ".link"
	if err := os.Symlink(filepath.Join(filepath.Dir(file), "usb", "owner.key"), link); err != nil {
		t.Skip(err)
	}
	if _, err := ownerKey(link); err == nil {
		t.Fatal("a new key was made although the real one is elsewhere")
	}
	if _, err := os.Lstat(link); err != nil {
		t.Fatal("the link to the real key is gone")
	}
}
