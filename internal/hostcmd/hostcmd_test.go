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
