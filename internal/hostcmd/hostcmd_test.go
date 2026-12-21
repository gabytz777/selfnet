package hostcmd

import (
	"io"
	"net/http"
	"net/http/httptest"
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
