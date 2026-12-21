package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

const repo = "gabytz777/selfnet"

type release struct {
	Tag    string `json:"tag_name"`
	Assets []struct {
		Name string `json:"name"`
		URL  string `json:"browser_download_url"`
	} `json:"assets"`
}

func (r *release) asset(name string) string {
	for _, a := range r.Assets {
		if a.Name == name {
			return a.URL
		}
	}
	return ""
}

func latestRelease(timeout time.Duration) (*release, error) {
	c := http.Client{Timeout: timeout}
	resp, err := c.Get("https://api.github.com/repos/" + repo + "/releases/latest")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("GitHub answered %s", resp.Status)
	}
	var r release
	if err := json.NewDecoder(resp.Body).Decode(&r); err != nil {
		return nil, err
	}
	return &r, nil
}

// parseVersion turns "v1.2.3" into [1 2 3]; anything else is nil.
func parseVersion(v string) []int {
	parts := strings.Split(strings.TrimPrefix(v, "v"), ".")
	if len(parts) != 3 {
		return nil
	}
	out := make([]int, 3)
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil {
			return nil
		}
		out[i] = n
	}
	return out
}

// newer reports whether release tag a is newer than version b. A
// development build counts as older than any release.
func newer(a, b string) bool {
	va, vb := parseVersion(a), parseVersion(b)
	if va == nil {
		return false
	}
	if vb == nil {
		return true
	}
	for i := range va {
		if va[i] != vb[i] {
			return va[i] > vb[i]
		}
	}
	return false
}

func assetName() string {
	if runtime.GOOS == "windows" {
		if runtime.GOARCH == "arm64" {
			return "SelfnetSetup-arm64.exe"
		}
		return "SelfnetSetup.exe"
	}
	return "selfnet-resolver-" + runtime.GOOS + "-" + runtime.GOARCH
}

func download(url, dst string) error {
	c := http.Client{Timeout: 5 * time.Minute}
	resp, err := c.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("download failed: %s", resp.Status)
	}
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, resp.Body); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// verify checks file against the release's SHA256SUMS.
func verify(r *release, name, file string) error {
	sums := r.asset("SHA256SUMS")
	if sums == "" {
		return errors.New("this release has no SHA256SUMS")
	}
	c := http.Client{Timeout: time.Minute}
	resp, err := c.Get(sums)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	want := ""
	sc := bufio.NewScanner(resp.Body)
	for sc.Scan() {
		if f := strings.Fields(sc.Text()); len(f) == 2 && strings.TrimPrefix(f[1], "*") == name {
			want = f[0]
		}
	}
	if want == "" {
		return errors.New("SHA256SUMS doesn't list " + name)
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(b)
	if got := hex.EncodeToString(sum[:]); got != want {
		return fmt.Errorf("checksum mismatch (expected %s, got %s); nothing was changed", want, got)
	}
	return nil
}

func updateCmd(args []string) {
	fmt.Print("Selfnet Update\n\n")
	if exe, err := os.Executable(); err == nil {
		if p, _ := filepath.EvalSymlinks(exe); p == "/usr/bin/selfnet-resolver" {
			fmt.Println("This Selfnet came from the Arch package, so pacman keeps it up to date:")
			fmt.Println("download the new selfnet-resolver-*.pkg.tar.zst from https://github.com/" + repo + "/releases")
			fmt.Println("and run: sudo pacman -U selfnet-resolver-*.pkg.tar.zst")
			return
		}
	}
	r, err := latestRelease(20 * time.Second)
	if err != nil {
		fail(fmt.Errorf("could not check for updates: %w", err))
	}
	fmt.Printf("You have %s. The latest release is %s.\n", version, r.Tag)
	if !newer(r.Tag, version) && !hasFlag(args, "--force") {
		fmt.Println("Selfnet is up to date.")
		return
	}
	if hasFlag(args, "--check") {
		fmt.Println("Run 'selfnet update' to install it.")
		return
	}
	name := assetName()
	url := r.asset(name)
	if url == "" {
		fail(fmt.Errorf("%s has no %s; download Selfnet from https://github.com/%s/releases", r.Tag, name, repo))
	}
	dir, err := os.MkdirTemp("", "selfnet-update-")
	if err != nil {
		fail(err)
	}
	file := filepath.Join(dir, name)
	fmt.Println()
	if err := download(url, file); err != nil {
		fail(err)
	}
	fmt.Fprintln(steps{}, "[OK] Downloaded", name)
	if err := verify(r, name, file); err != nil {
		fail(err)
	}
	fmt.Fprintln(steps{}, "[OK] Checksum verified")
	out, err := exec.Command(file, "version").Output()
	if err != nil || !strings.Contains(string(out), r.Tag) {
		fail(errors.New("the downloaded program didn't start correctly; nothing was changed"))
	}
	fmt.Fprintln(steps{}, "[OK] New version runs")
	fmt.Println()
	if err := runAdmin(file, "install", "--yes"); err != nil {
		fail(err)
	}
	if runtime.GOOS != "windows" {
		os.RemoveAll(dir)
	}
}

// updateNotice prints one line when a newer release exists. It checks
// GitHub at most once a day, only in a terminal, and never fails.
func updateNotice() {
	if version == "dev" || os.Getenv("SELFNET_NO_UPDATE_CHECK") != "" || !isTerminal(os.Stdout) {
		return
	}
	cache, err := os.UserCacheDir()
	if err != nil {
		return
	}
	path := filepath.Join(cache, "selfnet", "update-check.json")
	var c struct {
		Checked time.Time `json:"checked"`
		Latest  string    `json:"latest"`
	}
	if b, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(b, &c)
	}
	if time.Since(c.Checked) > 24*time.Hour {
		c.Checked = time.Now()
		if r, err := latestRelease(2 * time.Second); err == nil {
			c.Latest = r.Tag
		}
		if b, err := json.Marshal(c); err == nil {
			os.MkdirAll(filepath.Dir(path), 0o755)
			os.WriteFile(path, b, 0o644)
		}
	}
	if newer(c.Latest, version) {
		fmt.Fprintf(os.Stderr, "Update available: %s (you have %s). Run 'selfnet update' to install.\n\n", c.Latest, version)
	}
}

// latestKnown is what the running resolver last saw on GitHub, for the panel.
var latestKnown atomic.Value

func watchReleases() {
	if version == "dev" || os.Getenv("SELFNET_NO_UPDATE_CHECK") != "" {
		return
	}
	for {
		if r, err := latestRelease(20 * time.Second); err == nil {
			latestKnown.Store(r.Tag)
		}
		time.Sleep(24 * time.Hour)
	}
}

func availableUpdate() string {
	if t, _ := latestKnown.Load().(string); newer(t, version) {
		return t
	}
	return ""
}
