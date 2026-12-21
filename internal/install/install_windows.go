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
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	uninstallKey = `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Selfnet`
	ServiceName  = "SelfnetResolver"
	nrptComment  = "Selfnet"
)

func installDir() string { return filepath.Join(os.Getenv("ProgramFiles"), "Selfnet") }
func statePath() string  { return filepath.Join(os.Getenv("ProgramData"), "Selfnet", "install.json") }

type winState struct {
	CertSerial string `json:"cert_serial"`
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
	dir := installDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	exe := filepath.Join(dir, "selfnet-resolver.exe")
	_ = stopService() // allow overwriting on reinstall
	if err := copyFile(self, exe); err != nil {
		return fmt.Errorf("copy exe: %w", err)
	}

	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	if s, err := m.OpenService(ServiceName); err == nil {
		s.Delete()
		s.Close()
		time.Sleep(time.Second)
	}
	s, err := m.CreateService(ServiceName, exe, mgr.Config{
		DisplayName: "Selfnet Resolver",
		Description: "Resolves .selfnet domains through Selfnet; all other DNS is untouched.",
		StartType:   mgr.StartAutomatic,
	}, "run", "-listen", "127.0.0.1:53")
	if err != nil {
		return fmt.Errorf("create service: %w", err)
	}
	_ = s.SetRecoveryActions([]mgr.RecoveryAction{{Type: mgr.ServiceRestart, Delay: 5 * time.Second}}, 60)
	if err := s.Start(); err != nil {
		s.Close()
		return fmt.Errorf("start service: %w", err)
	}
	s.Close()
	fmt.Fprintln(out, "✓ service SelfnetResolver running")

	// NRPT: Windows' built-in per-namespace DNS routing.
	if err := SyncDNS(namespaces, io.Discard); err != nil {
		return fmt.Errorf("NRPT rule: %w", err)
	}
	fmt.Fprintln(out, "✓ ."+namespaces[0]+" routed to the resolver (NRPT)")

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
	serial, _ := certSerial(rootPEM)
	fmt.Fprintln(out, "✓ Selfnet root trusted in the Windows certificate store")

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

	os.MkdirAll(filepath.Dir(statePath()), 0o755)
	b, _ := json.Marshal(winState{CertSerial: serial})
	return os.WriteFile(statePath(), b, 0o600)
}

// Uninstall removes the service, NRPT rules, root certificate and files.
func Uninstall(out io.Writer) error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("run as Administrator")
	}
	var st winState
	if b, err := os.ReadFile(statePath()); err == nil {
		_ = json.Unmarshal(b, &st)
	}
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
	fmt.Fprintln(out, "✓ service and DNS rule removed")
	if st.CertSerial != "" {
		_ = run("certutil", "-delstore", "Root", st.CertSerial)
		fmt.Fprintln(out, "✓ Selfnet root removed")
	}
	_ = registry.DeleteKey(registry.LOCAL_MACHINE, uninstallKey)
	time.Sleep(time.Second)
	// A running exe can't delete itself; remove the folder just after we exit.
	_ = exec.Command("cmd", "/c", "ping -n 3 127.0.0.1 >nul & rmdir /s /q \""+installDir()+"\"").Start()
	_ = os.RemoveAll(filepath.Dir(statePath()))
	return nil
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
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, in)
	return err
}

// Installed reports whether Selfnet is installed.
func Installed() bool {
	_, err := os.Stat(statePath())
	return err == nil
}

// SyncDNS makes the Selfnet NRPT rules match exactly these endings.
// The service runs as LocalSystem, so it calls this itself when the
// registry announces new endings.
func SyncDNS(namespaces []string, out io.Writer) error {
	if len(namespaces) == 0 {
		return errors.New("no endings")
	}
	var want []string
	for _, ns := range namespaces {
		want = append(want, "'."+ns+"'")
	}
	script := fmt.Sprintf(`$want = @(%s)
$have = @(Get-DnsClientNrptRule | Where-Object Comment -eq '%s')
$changed = $false
foreach ($r in $have) { if ($want -notcontains $r.Namespace[0]) { Remove-DnsClientNrptRule -Name $r.Name -Force; $changed = $true } }
foreach ($n in $want) { if (-not ($have | Where-Object { $_.Namespace -contains $n })) { Add-DnsClientNrptRule -Namespace $n -NameServers '127.0.0.1' -Comment '%s'; $changed = $true } }
if ($changed) { Clear-DnsClientCache }`, strings.Join(want, ","), nrptComment, nrptComment)
	return ps(script)
}
