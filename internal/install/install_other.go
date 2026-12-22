//go:build !linux && !windows

package install

import (
	"errors"
	"io"
)

// Only Linux and Windows are supported so far.
func Install(rootPEM []byte, namespaces []string, out io.Writer) error {
	return errors.New("install is only implemented for Linux so far")
}

func Uninstall(out io.Writer) error {
	return errors.New("uninstall is only implemented for Linux so far")
}

func Installed() bool { return false }

func Removes() []string { return nil }

func Health() []Check { return nil }

func SyncDNS(namespaces []string, prune bool, out io.Writer) error { return nil }
