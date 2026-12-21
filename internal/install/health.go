package install

import (
	"net/http"
	"time"
)

// Check is one line of a health report.
type Check struct {
	Name string
	OK   bool
}

// panelUp reports whether the installed resolver is answering.
func panelUp() bool {
	c := http.Client{Timeout: 2 * time.Second}
	resp, err := c.Get("http://127.0.0.1:5380/status")
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode == 200
}
