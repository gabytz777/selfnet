//go:build windows

package main

import (
	"bufio"
	"fmt"
	"os"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"

	"selfnet/internal/install"
	"selfnet/internal/trust"
)

// defaultCommand is what a double-click does: open the setup.
func defaultCommand() string { return "setup" } // SelfnetSetup.exe double-clicked

// elevate relaunches this exe with a UAC prompt. It returns true if the
// elevated copy was started (the caller should then exit).
func elevate(args string) bool {
	if windows.GetCurrentProcessToken().IsElevated() {
		return false
	}
	exe, _ := os.Executable()
	verb, _ := syscall.UTF16PtrFromString("runas")
	file, _ := syscall.UTF16PtrFromString(exe)
	params, _ := syscall.UTF16PtrFromString(args)
	if err := windows.ShellExecute(0, verb, file, params, nil, windows.SW_NORMAL); err != nil {
		fmt.Println("Administrator permission is needed:", err)
		pause()
	}
	return true
}

func pause() {
	fmt.Print("\nPress Enter to close...")
	bufio.NewReader(os.Stdin).ReadString('\n')
}

// setup is the interactive installer shown on double-click.
func setup() {
	if elevate("setup") {
		return
	}
	fmt.Println("Selfnet Setup")
	fmt.Println("=============")
	if install.Installed() {
		fmt.Print("Selfnet is already installed. [R]einstall, [U]ninstall or [C]ancel? ")
		ans, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		switch strings.ToLower(strings.TrimSpace(ans)) {
		case "u":
			uninstallGUI(false)
			return
		case "r":
		default:
			return
		}
	}
	fmt.Println("This will:")
	fmt.Println("  • install the Selfnet Resolver service")
	fmt.Println("  • send only .selfnet names to it (other DNS is untouched)")
	fmt.Println("  • trust the Selfnet root certificate")
	fmt.Print("\nContinue? [Y/n] ")
	ans, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	if a := strings.ToLower(strings.TrimSpace(ans)); a != "" && a != "y" {
		return
	}
	if err := install.Install(trust.RootPEM, trust.Namespaces(), os.Stdout); err != nil {
		fmt.Println("\nSetup failed:", err)
	} else {
		fmt.Println("\nDone! Restart your browser and open https://registry.selfnet")
		fmt.Println("Selfnet is in your Start menu, and 'selfnet' works in any new terminal.")
		fmt.Println("To remove: Settings → Apps → Selfnet Resolver → Uninstall.")
		time.Sleep(2 * time.Second) // let the service answer before opening the panel
		openPanel()
	}
	pause()
}

// uninstallGUI is what Settings → Apps → Uninstall runs.
func uninstallGUI(doElevate bool) {
	if doElevate && elevate("uninstall-gui") {
		return
	}
	if err := install.Uninstall(os.Stdout); err != nil {
		fmt.Println("Uninstall failed:", err)
	} else {
		fmt.Println("\nSelfnet removed. Your DNS settings are back to normal.")
	}
	pause()
}
