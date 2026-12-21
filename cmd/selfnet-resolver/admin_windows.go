//go:build windows

package main

import (
	"bufio"
	"fmt"
	"os"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
)

// becomeAdmin relaunches this exe elevated (UAC prompt) with args. It
// returns true when the elevated copy took over and this one should exit.
func becomeAdmin(args ...string) bool {
	if windows.GetCurrentProcessToken().IsElevated() {
		return false
	}
	exe, _ := os.Executable()
	if err := shellRunAs(exe, args...); err != nil {
		fmt.Println("[FAIL] Administrator permission is needed:", err)
		pauseWindow()
		os.Exit(1)
	}
	return true
}

func shellRunAs(exe string, args ...string) error {
	verb, _ := syscall.UTF16PtrFromString("runas")
	file, _ := syscall.UTF16PtrFromString(exe)
	params, _ := syscall.UTF16PtrFromString(strings.Join(args, " "))
	return windows.ShellExecute(0, verb, file, params, nil, windows.SW_NORMAL)
}

// runAdmin starts exe with args as Administrator, in its own window.
func runAdmin(exe string, args ...string) error {
	if windows.GetCurrentProcessToken().IsElevated() {
		return runAttached(exe, args...)
	}
	return shellRunAs(exe, args...)
}

// pauseWindow keeps a double-clicked console open until Enter.
func pauseWindow() {
	if !isTerminal(os.Stdin) {
		return
	}
	fmt.Print("\nPress Enter to close this window...")
	bufio.NewReader(os.Stdin).ReadString('\n')
}

const newTerminalHint = "Open a new terminal and run: selfnet help"
const menuName = "your Start menu"
