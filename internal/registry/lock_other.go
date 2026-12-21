//go:build !unix

package registry

import "os"

// The registry server runs on Unix; other systems only use the client types.
func lockFile(*os.File) error   { return nil }
func unlockFile(*os.File) error { return nil }
