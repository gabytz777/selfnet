package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"time"

	"selfnet/internal/install"
	"selfnet/internal/trust"
)

// The installer, uninstaller and repair tool people see. Every step
// prints one [OK]/[WARN]/[FIX] line, like a checklist.

func hasFlag(args []string, names ...string) bool {
	for _, a := range args {
		if slices.Contains(names, a) {
			return true
		}
	}
	return false
}

func isTerminal(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// steps paces checklist lines a little in a real terminal, so progress
// reads as progress; scripts and pipes get it instantly.
type steps struct{}

func (steps) Write(p []byte) (int, error) {
	n, err := os.Stdout.Write(p)
	if isTerminal(os.Stdout) {
		time.Sleep(time.Duration(strings.Count(string(p), "\n")) * 150 * time.Millisecond)
	}
	return n, err
}

func confirm(prompt string) bool {
	fmt.Print(prompt + " [Y/n] ")
	if !isTerminal(os.Stdin) {
		fmt.Println("y")
		return true
	}
	ans, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	a := strings.ToLower(strings.TrimSpace(ans))
	return a == "" || a == "y" || a == "yes"
}

func fail(err error) {
	fmt.Println()
	fmt.Println("[FAIL]", err)
	pauseWindow()
	os.Exit(1)
}

func runAttached(name string, args ...string) error {
	c := exec.Command(name, args...)
	c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
	return c.Run()
}

// setupCmd is both "selfnet install" and what runs when the downloaded
// file is started with no arguments (double-click on Windows).
func setupCmd(args []string) {
	yes := hasFlag(args, "--yes", "-y")
	fmt.Print("Selfnet Setup\n\n")
	if install.Installed() {
		if becomeAdmin("install", "--yes") {
			return
		}
		fmt.Print("Selfnet is already installed. Updating it and re-checking its health...\n\n")
		if err := install.Install(trust.RootPEM, trust.Namespaces(), io.Discard); err != nil {
			fail(err)
		}
		time.Sleep(2 * time.Second)
		report(install.Health())
		done()
		return
	}
	fmt.Print("Welcome to Selfnet!\n\n")
	fmt.Println("This will:")
	fmt.Println("  - Install the Selfnet resolver, a small background service")
	fmt.Println("  - Send only Selfnet endings (." + strings.Join(trust.Namespaces(), ", .") + ", ...) to it; every other site is untouched")
	fmt.Println("  - Trust the Selfnet certificate, which can never vouch for real sites like .com")
	fmt.Println("  - Add the 'selfnet' command and a Selfnet entry to " + menuName)
	fmt.Println()
	if !yes && !confirm("Continue?") {
		fmt.Println("Setup cancelled. Nothing was changed.")
		pauseWindow()
		return
	}
	if becomeAdmin("install", "--yes") {
		return
	}
	fmt.Print("\nInstalling Selfnet...\n\n")
	if err := install.Install(trust.RootPEM, trust.Namespaces(), steps{}); err != nil {
		fail(err)
	}
	done()
}

func done() {
	fmt.Println()
	fmt.Println("Selfnet is ready.")
	fmt.Println()
	fmt.Println("  Restart your browser, then open https://registry.selfnet")
	fmt.Println("  Control panel: Selfnet in " + menuName + " (or http://127.0.0.1:5380)")
	fmt.Println("  " + newTerminalHint)
	fmt.Println()
	fmt.Println("Remove it any time with: selfnet uninstall")
	if runtime.GOOS == "windows" {
		time.Sleep(2 * time.Second) // let the service answer first
		openPanel()
	}
	pauseWindow()
}

func uninstallCmd(args []string) {
	fmt.Print("Selfnet Uninstall\n\n")
	if !install.Installed() {
		fmt.Println("Selfnet does not appear to be installed on this machine.")
		pauseWindow()
		return
	}
	fmt.Println("This will remove:")
	for _, r := range install.Removes() {
		fmt.Println("  - " + r)
	}
	fmt.Println()
	if !hasFlag(args, "--yes", "-y") && !confirm("Uninstall Selfnet?") {
		fmt.Println("Uninstall cancelled.")
		pauseWindow()
		return
	}
	if becomeAdmin("uninstall", "--yes") {
		return
	}
	fmt.Println()
	if err := install.Uninstall(steps{}); err != nil {
		fail(err)
	}
	fmt.Println()
	fmt.Println("Selfnet has been uninstalled. Your DNS settings are back to normal.")
	pauseWindow()
}

func repairCmd(args []string) {
	fmt.Print("Selfnet Repair\n\n")
	if !install.Installed() {
		fmt.Println("Selfnet isn't installed. Install it with: selfnet install")
		return
	}
	before := install.Health()
	if report(before) {
		fmt.Println("\nEverything looks healthy.")
		return
	}
	if !hasFlag(args, "--yes", "-y") && !confirm("\nFix these now?") {
		return
	}
	if becomeAdmin("repair", "--yes") {
		return
	}
	if err := install.Install(trust.RootPEM, trust.Namespaces(), io.Discard); err != nil {
		fail(err)
	}
	time.Sleep(2 * time.Second)
	fmt.Println()
	after := install.Health()
	healthy := true
	for i, c := range after {
		switch {
		case c.OK && !before[i].OK:
			fmt.Println("[FIX]", c.Name)
		case !c.OK:
			fmt.Println("[WARN]", c.Name, "still isn't working")
			healthy = false
		}
	}
	if healthy {
		fmt.Println("\nRepair complete. Everything looks healthy.")
	} else {
		fmt.Println("\nRepair complete, with warnings. Reinstalling may help: selfnet uninstall, then install again.")
	}
}

// report prints the health checklist and says whether all passed.
func report(checks []install.Check) bool {
	ok := true
	out := steps{}
	for _, c := range checks {
		if c.OK {
			fmt.Fprintln(out, "[OK]", c.Name)
		} else {
			fmt.Fprintln(out, "[WARN]", c.Name)
			ok = false
		}
	}
	return ok
}
