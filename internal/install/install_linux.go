//go:build linux

// Package install sets Selfnet up on the local machine and removes it again.
package install

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"selfnet/internal/trust"
)

const (
	binPath    = "/usr/local/bin/selfnet-resolver"
	unitPath   = "/etc/systemd/system/selfnet-resolver.service"
	dropInPath = "/etc/systemd/resolved.conf.d/selfnet.conf"
	syncUnit   = "/etc/systemd/system/selfnet-dns-sync.service"
	desktop    = "/usr/share/applications/selfnet.desktop"
	syncTimer  = "/etc/systemd/system/selfnet-dns-sync.timer"
	sysCAPath  = "/usr/local/share/ca-certificates/selfnet-root.crt"          // Debian, Ubuntu
	archCAPath = "/etc/ca-certificates/trust-source/anchors/selfnet-root.crt" // Arch, Fedora-style p11-kit
	statePath  = "/var/lib/selfnet/install.json"
	nick       = "Selfnet Root CA"
	listenAddr = "127.0.0.1:5354"
)

var commandLinks = []string{"/usr/local/bin/selfnet", "/usr/local/bin/selfnet-host"}

// State records what install changed, so uninstall removes exactly that.
type State struct {
	NSSDBs []string `json:"nss_dbs,omitempty"` // older records: one user's sql:/path databases
	Owner  string   `json:"owner,omitempty"`   // older records: that user
	// Users maps each user whose browser stores we touched to those
	// stores. Reinstalls add to it; nothing is forgotten until uninstall.
	Users map[string][]string `json:"users,omitempty"`
}

// stores is every user's browser stores, old and new records alike.
func (st State) stores() map[string][]string {
	out := map[string][]string{}
	for u, dbs := range st.Users {
		out[u] = append(out[u], dbs...)
	}
	if st.Owner != "" {
		out[st.Owner] = append(out[st.Owner], st.NSSDBs...)
	}
	for u, dbs := range out {
		slices.Sort(dbs)
		out[u] = slices.Compact(dbs)
	}
	return out
}

// add records that user's root was added to dbs, keeping earlier records.
func (st *State) add(user string, dbs []string) {
	all := st.stores()
	all[user] = append(all[user], dbs...)
	slices.Sort(all[user])
	all[user] = slices.Compact(all[user])
	st.Users, st.Owner, st.NSSDBs = all, "", nil
}

func loadState() State {
	var st State
	if b, err := os.ReadFile(statePath); err == nil {
		_ = json.Unmarshal(b, &st)
	}
	return st
}

// Install copies the running binary, starts it as a service, routes only
// the Selfnet namespaces to it and trusts the built-in Selfnet root.
func Install(rootPEM []byte, namespaces []string, out io.Writer) error {
	if os.Geteuid() != 0 {
		return errors.New("run with sudo")
	}
	if exec.Command("systemctl", "is-active", "--quiet", "systemd-resolved").Run() != nil {
		return errors.New(`Selfnet needs systemd-resolved, which isn't running. On Arch:
    sudo systemctl enable --now systemd-resolved
    sudo ln -sf ../run/systemd/resolve/stub-resolv.conf /etc/resolv.conf
then run this installer again`)
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	// Record the install before changing anything, so that if a later
	// step fails, "selfnet uninstall" still knows there is something to
	// remove. It is rewritten with the browser stores at the end.
	st := loadState() // a reinstall keeps what earlier installs touched
	if err := saveState(st); err != nil {
		return err
	}
	if err := copyFile(self, binPath, 0o755); err != nil {
		return fmt.Errorf("copy binary: %w", err)
	}
	// One program, several names: "selfnet" for people, "selfnet-host"
	// for existing scripts. /usr/local/bin is on everyone's PATH.
	for _, l := range commandLinks {
		_ = os.Remove(l)
		if err := os.Symlink(binPath, l); err != nil {
			return fmt.Errorf("link %s: %w", l, err)
		}
	}
	_ = writeFile(desktop, `[Desktop Entry]
Type=Application
Name=Selfnet
Comment=Selfnet control panel
Exec=xdg-open http://127.0.0.1:5380/
Icon=network-workgroup
Categories=Network;
`, 0o644)
	fmt.Fprintln(out, "[OK] Program")
	fmt.Fprintln(out, "[OK] 'selfnet' command on your PATH")
	fmt.Fprintln(out, "[OK] App menu entry")
	unit := fmt.Sprintf(`[Unit]
Description=Selfnet Resolver
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=%s run -listen %s
Restart=on-failure
DynamicUser=yes
NoNewPrivileges=yes
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
ProtectSystem=strict
ProtectHome=yes

[Install]
WantedBy=multi-user.target
`, binPath, listenAddr)
	if err := writeFile(unitPath, unit, 0o644); err != nil {
		return err
	}
	if _, err := writeDropIn(namespaces); err != nil {
		return err
	}
	// The resolver runs unprivileged, so a small root timer copies its
	// current endings (learned from the registry) into resolved's config.
	if err := writeFile(syncUnit, fmt.Sprintf(`[Unit]
Description=Selfnet: route new endings to the resolver
After=selfnet-resolver.service

[Service]
Type=oneshot
ExecStart=%s sync-dns
`, binPath), 0o644); err != nil {
		return err
	}
	if err := writeFile(syncTimer, `[Unit]
Description=Selfnet: check for new endings

[Timer]
OnBootSec=1min
OnUnitActiveSec=5min

[Install]
WantedBy=timers.target
`, 0o644); err != nil {
		return err
	}
	for _, args := range [][]string{
		{"systemctl", "daemon-reload"},
		{"systemctl", "enable", "selfnet-resolver"},
		{"systemctl", "restart", "selfnet-resolver"},
		{"systemctl", "enable", "--now", "selfnet-dns-sync.timer"},
		{"systemctl", "restart", "systemd-resolved"},
	} {
		if err := run(args...); err != nil {
			return err
		}
	}
	fmt.Fprintln(out, "[OK] Resolver service")
	fmt.Fprintln(out, "[OK] DNS routing for ."+strings.Join(namespaces, " .")+" (every other site is untouched)")

	// System store (curl, most CLI tools).
	if _, err := exec.LookPath("update-ca-trust"); err == nil {
		// p11-kit (Arch): NSS uses the same store, so Chromium and Firefox
		// trust it too.
		if writeFile(archCAPath, string(rootPEM), 0o644) == nil && run("update-ca-trust") == nil {
			fmt.Fprintln(out, "[OK] Certificate trusted by the system and browsers")
		}
	} else if err := os.WriteFile(sysCAPath, rootPEM, 0o644); err == nil {
		_ = run("update-ca-certificates")
		fmt.Fprintln(out, "[OK] Certificate trusted by the system")
	}

	// Browser stores of the user who ran sudo.
	if u, err := invokingUser(); err == nil {
		if _, err := exec.LookPath("certutil"); err != nil {
			fmt.Fprintln(out, "[WARN] Browsers may not trust Selfnet sites: certutil is missing.")
			fmt.Fprintln(out, "       Install it (Debian/Ubuntu: sudo apt install libnss3-tools, Arch: sudo pacman -S nss), then run: sudo selfnet repair")
		} else {
			if certFile, err := tempCert(rootPEM); err != nil {
				fmt.Fprintln(out, "[WARN] Browsers may not trust Selfnet sites:", err)
			} else {
				defer os.Remove(certFile)
				var added []string
				for _, db := range nssDBs(u.HomeDir) {
					if err := asUser(u, "certutil", "-d", db, "-A", "-t", "C,,", "-n", nick, "-i", certFile); err == nil {
						added = append(added, db)
						fmt.Fprintln(out, "[OK] Certificate trusted by", browserName(db))
					}
				}
				st.add(u.Username, added)
			}
		}
	}
	return saveState(st)
}

// tempCert writes the root to a file the browser user can read.
func tempCert(rootPEM []byte) (string, error) {
	tmp, err := os.CreateTemp("", "selfnet-root-*.crt")
	if err != nil {
		return "", err
	}
	_, err = tmp.Write(rootPEM)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(tmp.Name(), 0o644)
	}
	if err != nil {
		os.Remove(tmp.Name())
		return "", err
	}
	return tmp.Name(), nil
}

func saveState(st State) error {
	b, _ := json.MarshalIndent(st, "", "  ")
	return writeFile(statePath, string(b), 0o600)
}

// Uninstall removes everything Install added and restores DNS.
func Uninstall(out io.Writer) error {
	if os.Geteuid() != 0 {
		return errors.New("run with sudo")
	}
	st := loadState()
	_ = run("systemctl", "disable", "--now", "selfnet-dns-sync.timer")
	_ = run("systemctl", "disable", "--now", "selfnet-resolver")
	for _, p := range append([]string{dropInPath, unitPath, syncUnit, syncTimer, binPath, statePath, desktop}, commandLinks...) {
		_ = os.Remove(p)
	}
	_ = run("systemctl", "daemon-reload")
	_ = run("systemctl", "restart", "systemd-resolved")
	fmt.Fprintln(out, "[OK] Resolver service removed")
	fmt.Fprintln(out, "[OK] DNS settings restored")
	fmt.Fprintln(out, "[OK] 'selfnet' command and app menu entry removed")
	if os.Remove(sysCAPath) == nil {
		_ = run("update-ca-certificates", "--fresh")
	}
	if os.Remove(archCAPath) == nil {
		_ = run("update-ca-trust")
	}
	for name, dbs := range st.stores() {
		if u, err := user.Lookup(name); err == nil {
			for _, db := range dbs {
				_ = asUser(u, "certutil", "-d", db, "-D", "-n", nick)
			}
		}
	}
	fmt.Fprintln(out, "[OK] Certificate removed from the system and browsers")
	_ = os.Remove(filepath.Dir(statePath))
	return nil
}

// nssDBs lists the NSS stores used by Chromium-family browsers, Falkon
// and every Firefox profile (deb and snap).
func nssDBs(home string) []string {
	dbs := []string{}
	pki := filepath.Join(home, ".pki/nssdb")
	if _, err := os.Stat(filepath.Join(pki, "cert9.db")); err == nil {
		dbs = append(dbs, "sql:"+pki)
	}
	for _, pat := range []string{".mozilla/firefox/*", "snap/firefox/common/.mozilla/firefox/*", ".librewolf/*"} {
		m, _ := filepath.Glob(filepath.Join(home, pat))
		for _, p := range m {
			if _, err := os.Stat(filepath.Join(p, "cert9.db")); err == nil {
				dbs = append(dbs, "sql:"+p)
			}
		}
	}
	return dbs
}

func invokingUser() (*user.User, error) {
	name := os.Getenv("SUDO_USER")
	if name == "" || name == "root" {
		return nil, errors.New("not run via sudo")
	}
	return user.Lookup(name)
}

func asUser(u *user.User, name string, args ...string) error {
	cmd := exec.Command(name, args...)
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	cmd.SysProcAttr = credential(uint32(uid), uint32(gid))
	cmd.Env = []string{"HOME=" + u.HomeDir, "PATH=/usr/bin:/bin"}
	return cmd.Run()
}

func run(args ...string) error {
	out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%v: %w: %s", args, err, out)
	}
	return nil
}

func writeFile(path, data string, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(data), mode)
}

func copyFile(src, dst string, mode os.FileMode) error {
	if src == dst {
		return nil
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".new"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	out.Close()
	return os.Rename(tmp, dst)
}

// Installed reports whether Selfnet is installed, even partly (an
// install that failed halfway, or one from before the install record).
// The Arch package's files (/usr/bin, /usr/lib/systemd) don't count.
func Installed() bool {
	for _, p := range []string{statePath, unitPath, binPath} {
		if _, err := os.Stat(p); err == nil {
			return true
		}
	}
	return false
}

// dropIn is the systemd-resolved snippet routing namespaces to the
// resolver. Only well-formed Selfnet endings get in: this file is written
// as root, so a hostile list must never add lines (DNS=...) or route
// "~." or a real ending such as .com.
func dropIn(namespaces []string) (string, error) {
	clean := trust.CleanEndings(namespaces)
	if len(clean) == 0 {
		return "", errors.New("no valid endings")
	}
	return fmt.Sprintf("[Resolve]\nDNS=%s\nDomains= ~%s\n", listenAddr, strings.Join(clean, " ~")), nil
}

func writeDropIn(namespaces []string) (changed bool, err error) {
	want, err := dropIn(namespaces)
	if err != nil {
		return false, err
	}
	if cur, err := os.ReadFile(dropInPath); err == nil && string(cur) == want {
		return false, nil
	}
	return true, writeFile(dropInPath, want, 0o644)
}

// SyncDNS routes exactly these endings to the resolver, restarting
// systemd-resolved only when something changed.
func SyncDNS(namespaces []string, out io.Writer) error {
	if len(namespaces) == 0 {
		return errors.New("no endings")
	}
	changed, err := writeDropIn(namespaces)
	if err != nil || !changed {
		return err
	}
	fmt.Fprintln(out, "routing", strings.Join(trust.CleanEndings(namespaces), " "))
	return run("systemctl", "try-reload-or-restart", "systemd-resolved")
}

func browserName(db string) string {
	switch {
	case strings.Contains(db, ".pki"):
		return "Chrome / Chromium"
	case strings.Contains(db, "librewolf"):
		return "LibreWolf (" + filepath.Base(db) + ")"
	default:
		return "Firefox (" + filepath.Base(db) + ")"
	}
}

// Removes lists, for people, what Uninstall takes away.
func Removes() []string {
	return []string{
		"The Selfnet resolver service and its DNS rule (normal DNS is untouched)",
		"The Selfnet certificate, from the system and your browsers",
		"The 'selfnet' command and the app menu entry",
	}
}

// Health checks every piece Install puts in place.
func Health() []Check {
	exists := func(p string) bool { _, err := os.Stat(p); return err == nil }
	active := func(u string) bool { return exec.Command("systemctl", "is-active", "--quiet", u).Run() == nil }
	links := true
	for _, l := range commandLinks {
		if t, err := os.Readlink(l); err != nil || t != binPath {
			links = false
		}
	}
	return []Check{
		{"Program", exists(binPath)},
		{"'selfnet' command on your PATH", links},
		{"App menu entry", exists(desktop)},
		{"Resolver service", active("selfnet-resolver")},
		{"New-endings sync", active("selfnet-dns-sync.timer")},
		{"DNS routing", exists(dropInPath)},
		{"Certificate trusted", exists(sysCAPath) || exists(archCAPath)},
		{"Resolver answering", panelUp()},
	}
}
