package main

import "testing"

func TestNewer(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"v0.5.0", "v0.4.0", true},
		{"v0.4.0", "v0.4.0", false},
		{"v0.4.1", "v0.4.0", true},
		{"v0.10.0", "v0.9.9", true},
		{"v0.3.9", "v0.4.0", false},
		{"v0.4.0", "dev", true},
		{"", "v0.4.0", false},
		{"garbage", "v0.4.0", false},
	} {
		if got := newer(c.a, c.b); got != c.want {
			t.Errorf("newer(%q, %q) = %v", c.a, c.b, got)
		}
	}
}
