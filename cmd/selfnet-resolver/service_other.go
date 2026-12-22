//go:build !windows

package main

import (
	"os"
	"path/filepath"
)

func runAsService(func()) bool { return false }

// endingsFile is where the last known endings are kept: in the directory
// systemd gives the service. Run by hand, the resolver keeps none ("").
func endingsFile() string {
	if d := os.Getenv("STATE_DIRECTORY"); d != "" {
		return filepath.Join(d, "endings.json")
	}
	return ""
}
