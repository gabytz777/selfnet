//go:build !windows

package main

import (
	"fmt"
	"os"
	"os/exec"
	"syscall"
)

// becomeAdmin re-runs this program through sudo with args. On success it
// never returns; it returns false when we are already root.
func becomeAdmin(args ...string) bool {
	if os.Geteuid() == 0 {
		return false
	}
	sudo, err := exec.LookPath("sudo")
	if err != nil {
		fmt.Println("[FAIL] This step needs root. Run it again as root.")
		os.Exit(1)
	}
	exe, _ := os.Executable()
	fmt.Println("Selfnet changes your system DNS settings and trusted certificates,")
	fmt.Println("so it needs your password (sudo) for this step.")
	fmt.Println()
	err = syscall.Exec(sudo, append([]string{"sudo", exe}, args...), os.Environ())
	fmt.Println("[FAIL] could not start sudo:", err)
	os.Exit(1)
	return true
}

// runAdmin runs exe with args as root and waits for it.
func runAdmin(exe string, args ...string) error {
	if os.Geteuid() == 0 {
		return runAttached(exe, args...)
	}
	return runAttached("sudo", append([]string{exe}, args...)...)
}

func pauseWindow() {}

const newTerminalHint = "Try it now: selfnet help"
const menuName = "your app menu"
