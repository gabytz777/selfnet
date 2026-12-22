//go:build windows

package install

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"selfnet/internal/trust"
)

const (
	uninstallKey = `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Selfnet`
	ServiceName  = "SelfnetResolver"
	nrptComment  = "Selfnet"
)

func installDir() string { return filepath.Join(os.Getenv("ProgramFiles"), "Selfnet") }
func statePath() string  { return filepath.Join(os.Getenv("ProgramData"), "Selfnet", "install.json") }

// EndingsFile is where the service keeps the last known endings. The
// program folder goes away on uninstall, and only administrators and the
// service can write there.
func EndingsFile() string { return filepath.Join(installDir(), "endings.json") }

type winState struct {
	CertSerial string `json:"cert_serial"`
	// OldSerials are roots trusted by earlier installs, from before the
	// network changed its root, that still have to be removed.
	OldSerials []string `json:"old_serials,omitempty"`
}

func loadState() (st winState) {
	if b, err := os.ReadFile(statePath()); err == nil {
		_ = json.Unmarshal(b, &st)
	}
	return st
}

func saveState(st winState) error {
	b, _ := json.Marshal(st)
	return os.WriteFile(statePath(), b, 0o600)
}

// Install copies the exe to Program Files, registers it as an auto-start
// service listening on 127.0.0.1:53, adds an NRPT rule so ONLY .selfnet
// queries go to it, and trusts the Selfnet root in the machine store
// (which Edge, Chrome and Firefox on Windows read).
func Install(rootPEM []byte, namespaces []string, out io.Writer) error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("run as Administrator (right-click → Run as administrator)")
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	// Record the install before changing anything, so that if a later
	// step fails, uninstall still removes what was done (the certificate
	// serial is known up front).
	serial, _ := certSerial(rootPEM)
	st := loadState()
	if st.CertSerial != "" && st.CertSerial != serial {
		st.OldSerials = append(st.OldSerials, st.CertSerial)
	}
	st.CertSerial = serial
	st.OldSerials = slices.DeleteFunc(st.OldSerials, func(s string) bool { return s == serial })
	if err := os.MkdirAll(filepath.Dir(statePath()), 0o755); err != nil {
		return err
	}
	if err := saveState(st); err != nil {
		return err
	}
	dir := installDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	exe := filepath.Join(dir, "selfnet-resolver.exe")
	_ = stopService() // allow overwriting on reinstall
	if err := copyFile(self, exe); err != nil {
		return fmt.Errorf("copy exe: %w", err)
	}
	// "selfnet" in any terminal: same program, on the system PATH.
	if err := copyFile(self, filepath.Join(dir, "selfnet.exe")); err != nil {
		return fmt.Errorf("copy exe: %w", err)
	}
	if err := addToPath(dir); err != nil {
		fmt.Fprintln(out, "[WARN] Could not add Selfnet to PATH:", err)
	} else {
		fmt.Fprintln(out, "[OK] 'selfnet' command on your PATH")
	}
	if err := os.WriteFile(shortcutPath(), []byte("[InternetShortcut]\r\nURL=http://127.0.0.1:5380/\r\nIconFile="+exe+"\r\nIconIndex=0\r\n"), 0o644); err == nil {
		fmt.Fprintln(out, "[OK] Start menu entry")
	}

	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	// Reuse an existing service rather than deleting and recreating it:
	// a deleted service lingers "marked for deletion" while anything (the
	// Services window, Task Manager) holds it open, and creating it again
	// would fail and leave no service at all.
	cfg := mgr.Config{
		DisplayName: "Selfnet Resolver",
		Description: "Resolves .selfnet domains through Selfnet; all other DNS is untouched.",
		StartType:   mgr.StartAutomatic,
	}
	args := []string{"run", "-listen", "127.0.0.1:53"}
	s, err := m.OpenService(ServiceName)
	if err == nil {
		cur, err := s.Config()
		if err == nil {
			cur.DisplayName, cur.Description, cur.StartType = cfg.DisplayName, cfg.Description, cfg.StartType
			cur.BinaryPathName = syscall.EscapeArg(exe) + " " + strings.Join(args, " ")
			err = s.UpdateConfig(cur)
		}
		if err != nil {
			s.Close()
			return fmt.Errorf("update service: %w", err)
		}
	} else {
		s, err = m.CreateService(ServiceName, exe, cfg, args...)
		if err != nil {
			return fmt.Errorf("create service: %w", err)
		}
	}
	_ = s.SetRecoveryActions([]mgr.RecoveryAction{{Type: mgr.ServiceRestart, Delay: 5 * time.Second}}, 60)
	if err := s.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		s.Close()
		return fmt.Errorf("start service: %w", err)
	}
	s.Close()
	fmt.Fprintln(out, "[OK] Program")
	fmt.Fprintln(out, "[OK] Resolver service")

	// NRPT: Windows' built-in per-namespace DNS routing. Endings approved
	// since the last release stay routed; the service drops the ones that
	// are gone when it hears from the registry.
	if err := SyncDNS(namespaces, false, io.Discard); err != nil {
		return fmt.Errorf("NRPT rule: %w", err)
	}
	fmt.Fprintln(out, "[OK] DNS routing for ."+strings.Join(namespaces, " .")+" (every other site is untouched)")

	tmp, err := os.CreateTemp("", "selfnet-root-*.crt")
	if err != nil {
		return err
	}
	tmp.Write(rootPEM)
	tmp.Close()
	defer os.Remove(tmp.Name())
	if err := run("certutil", "-f", "-addstore", "Root", tmp.Name()); err != nil {
		return fmt.Errorf("trust root: %w", err)
	}
	fmt.Fprintln(out, "[OK] Certificate trusted by Windows and your browsers")
	for _, old := range st.OldSerials {
		_ = run("certutil", "-delstore", "Root", old)
	}
	st.OldSerials = nil
	if err := saveState(st); err != nil {
		return err
	}

	// Settings → Apps entry.
	if k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, uninstallKey, registry.ALL_ACCESS); err == nil {
		k.SetStringValue("DisplayName", "Selfnet Resolver")
		k.SetStringValue("Publisher", "Selfnet")
		k.SetStringValue("DisplayIcon", exe)
		k.SetStringValue("InstallLocation", dir)
		k.SetStringValue("UninstallString", `"`+exe+`" uninstall-gui`)
		k.SetDWordValue("NoModify", 1)
		k.SetDWordValue("NoRepair", 1)
		k.Close()
	}
	return nil
}

// Uninstall removes the service, NRPT rules, root certificate and files.
func Uninstall(out io.Writer) error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("run as Administrator")
	}
	st := loadState()
	_ = stopService()
	if m, err := mgr.Connect(); err == nil {
		if s, err := m.OpenService(ServiceName); err == nil {
			s.Delete()
			s.Close()
		}
		m.Disconnect()
	}
	_ = ps(fmt.Sprintf(`Get-DnsClientNrptRule | Where-Object Comment -eq "%s" | Remove-DnsClientNrptRule -Force`, nrptComment))
	_ = ps("Clear-DnsClientCache")
	fmt.Fprintln(out, "[OK] Resolver service removed")
	fmt.Fprintln(out, "[OK] DNS settings restored")
	if st.CertSerial != "" {
		for _, s := range append(st.OldSerials, st.CertSerial) {
			_ = run("certutil", "-delstore", "Root", s)
		}
		fmt.Fprintln(out, "[OK] Certificate removed")
	}
	_ = registry.DeleteKey(registry.LOCAL_MACHINE, uninstallKey)
	_ = removeFromPath(installDir())
	_ = os.Remove(shortcutPath())
	fmt.Fprintln(out, "[OK] 'selfnet' command and Start menu entry removed")
	time.Sleep(time.Second)
	if err := removeProgram(installDir()); err != nil {
		fmt.Fprintln(out, "[WARN] Delete this folder yourself:", installDir())
	}
	_ = os.RemoveAll(filepath.Dir(statePath()))
	return nil
}

// removeProgram deletes the program folder. Windows won't delete a running
// program, and this one may stay open until someone presses Enter, but it
// can be moved: into a folder that is deleted in the background, for up to
// ten minutes. Installing Selfnet again meanwhile is safe.
func removeProgram(dir string) error {
	files, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	trash, err := os.MkdirTemp(filepath.Dir(dir), "Selfnet-removed-")
	if err != nil {
		return err
	}
	var stuck error
	for _, f := range files {
		if err := os.Rename(filepath.Join(dir, f.Name()), filepath.Join(trash, f.Name())); err != nil {
			stuck = err
		}
	}
	c := exec.Command("cmd")
	c.Dir = os.Getenv("SystemRoot") // a folder can't be deleted while a program runs in it
	c.SysProcAttr = &syscall.SysProcAttr{
		// cmd has its own quoting rules, so this is the raw command line; /s
		// takes off just the outer quotes. Without /s, rmdir only deletes
		// an empty folder.
		CmdLine: `cmd /d /s /c "for /l %i in (1,1,600) do @(rmdir "` + dir + `" 2>nul & rmdir /s /q "` + trash + `" 2>nul & if not exist "` + trash + `" exit & ping -n 2 127.0.0.1 >nul)"`,
		// A console of its own: closing ours doesn't stop it.
		CreationFlags: windows.CREATE_NO_WINDOW,
	}
	return errors.Join(stuck, c.Start())
}

func stopService() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(ServiceName)
	if err != nil {
		return err
	}
	defer s.Close()
	if _, err := s.Control(svc.Stop); err != nil {
		return err
	}
	for i := 0; i < 20; i++ {
		if st, err := s.Query(); err != nil || st.State == svc.Stopped {
			return nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	return nil
}

func ps(script string) error {
	return run("powershell", "-NoProfile", "-NonInteractive", "-Command", script)
}

func run(args ...string) error {
	out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %w: %s", strings.Join(args, " "), err, out)
	}
	return nil
}

func copyFile(src, dst string) error {
	if strings.EqualFold(src, dst) {
		return nil
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	// A running exe (an update started from "selfnet update") can't be
	// overwritten, but it can be renamed out of the way.
	_ = os.Remove(dst + ".old")
	if _, err := os.Stat(dst); err == nil {
		_ = os.Rename(dst, dst+".old")
	}
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, in)
	return err
}

// Installed reports whether Selfnet is installed, even partly (an
// install that failed halfway).
func Installed() bool {
	for _, p := range []string{statePath(), filepath.Join(installDir(), "selfnet-resolver.exe")} {
		if _, err := os.Stat(p); err == nil {
			return true
		}
	}
	return false
}

// SyncDNS adds NRPT rules for these endings, and with prune removes the
// rules for any others. The service runs as LocalSystem, so it calls this
// itself when the registry announces new endings.
func SyncDNS(namespaces []string, prune bool, out io.Writer) error {
	// Endings are pasted into a script run as LocalSystem: only strict
	// labels (no quotes, spaces or dots) may get in.
	namespaces = trust.CleanEndings(namespaces)
	if len(namespaces) == 0 {
		return errors.New("no valid endings")
	}
	var want []string
	for _, ns := range namespaces {
		want = append(want, "'."+ns+"'")
	}
	remove := ""
	if prune {
		remove = `foreach ($r in $have) { if ($want -notcontains $r.Namespace[0]) { Remove-DnsClientNrptRule -Name $r.Name -Force; $changed = $true } }`
	}
	script := fmt.Sprintf(`$want = @(%s)
$have = @(Get-DnsClientNrptRule | Where-Object Comment -eq '%s')
$changed = $false
%s
foreach ($n in $want) { if (-not ($have | Where-Object { $_.Namespace -contains $n })) { Add-DnsClientNrptRule -Namespace $n -NameServers '127.0.0.1' -Comment '%s'; $changed = $true } }
if ($changed) { Clear-DnsClientCache }`, strings.Join(want, ","), nrptComment, remove, nrptComment)
	return ps(script)
}

func shortcutPath() string {
	return filepath.Join(os.Getenv("ProgramData"), `Microsoft\Windows\Start Menu\Programs`, "Selfnet.url")
}

const envKey = `SYSTEM\CurrentControlSet\Control\Session Manager\Environment`

func editPath(fn func([]string) []string) error {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, envKey, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	cur, _, err := k.GetStringValue("Path")
	if err != nil {
		return err
	}
	var parts []string
	for _, p := range strings.Split(cur, ";") {
		if p != "" {
			parts = append(parts, p)
		}
	}
	next := strings.Join(fn(parts), ";")
	if next == cur {
		return nil
	}
	if err := k.SetExpandStringValue("Path", next); err != nil {
		return err
	}
	broadcastEnvChange()
	return nil
}

func addToPath(dir string) error {
	return editPath(func(p []string) []string {
		for _, x := range p {
			if strings.EqualFold(strings.TrimRight(x, `\`), dir) {
				return p
			}
		}
		return append(p, dir)
	})
}

func removeFromPath(dir string) error {
	return editPath(func(p []string) []string {
		var out []string
		for _, x := range p {
			if !strings.EqualFold(strings.TrimRight(x, `\`), dir) {
				out = append(out, x)
			}
		}
		return out
	})
}

// broadcastEnvChange tells Explorer (and new terminals) that PATH changed.
func broadcastEnvChange() {
	env, _ := windows.UTF16PtrFromString("Environment")
	user32 := windows.NewLazySystemDLL("user32.dll")
	send := user32.NewProc("SendMessageTimeoutW")
	const hwndBroadcast, wmSettingChange, smtoAbortIfHung = 0xffff, 0x001A, 0x0002
	var res uintptr
	send.Call(hwndBroadcast, wmSettingChange, 0, uintptr(unsafe.Pointer(env)), smtoAbortIfHung, 5000, uintptr(unsafe.Pointer(&res)))
}

// Removes lists, for people, what Uninstall takes away.
func Removes() []string {
	return []string{
		"The Selfnet Resolver service and its DNS rule (normal DNS is untouched)",
		"The Selfnet certificate",
		"The 'selfnet' command, its PATH entry and the Start menu entry",
	}
}

// Health checks every piece Install puts in place.
func Health() []Check {
	exists := func(p string) bool { _, err := os.Stat(p); return err == nil }
	running := false
	if m, err := mgr.Connect(); err == nil {
		if s, err := m.OpenService(ServiceName); err == nil {
			if st, err := s.Query(); err == nil {
				running = st.State == svc.Running
			}
			s.Close()
		}
		m.Disconnect()
	}
	onPath := false
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, envKey, registry.QUERY_VALUE); err == nil {
		cur, _, _ := k.GetStringValue("Path")
		k.Close()
		for _, p := range strings.Split(cur, ";") {
			if strings.EqualFold(strings.TrimRight(p, `\`), installDir()) {
				onPath = true
			}
		}
	}
	rule := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command",
		fmt.Sprintf(`if (@(Get-DnsClientNrptRule | Where-Object Comment -eq '%s').Count -eq 0) { exit 1 }`, nrptComment)).Run() == nil
	cert := false
	if st := loadState(); st.CertSerial != "" {
		cert = exec.Command("certutil", "-store", "Root", st.CertSerial).Run() == nil
	}
	return []Check{
		{"Program", exists(filepath.Join(installDir(), "selfnet-resolver.exe"))},
		{"'selfnet' command on your PATH", exists(filepath.Join(installDir(), "selfnet.exe")) && onPath},
		{"Start menu entry", exists(shortcutPath())},
		{"Resolver service", running},
		{"DNS routing", rule},
		{"Certificate trusted", cert},
		{"Resolver answering", panelUp()},
	}
}
