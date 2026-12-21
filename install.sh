#!/bin/sh
# Selfnet installer for Linux.
#
#   curl -fsSL https://raw.githubusercontent.com/gabytz777/selfnet/main/install.sh | sh
#
# It downloads the Selfnet program for this computer from the latest
# GitHub release, checks it against the release's SHA256SUMS, and runs its
# setup (which asks before changing anything, then asks for your password
# once). Windows: download SelfnetSetup.exe from the releases page instead.
set -eu

REPO="gabytz777/selfnet"
VERSION="${SELFNET_VERSION:-latest}"
YES=0

usage() {
    cat <<EOF
Selfnet installer

Usage:
    install.sh [options]

Options:
    --version <tag>    Install a specific release (default: latest)
    -y, --yes          Don't ask before installing
    -h, --help         Show this help

Environment:
    SELFNET_VERSION    Same as --version

Linux only. On Windows, download SelfnetSetup.exe from:
    https://github.com/$REPO/releases
EOF
}

say() { printf '%s\n' "$*"; }
warn() { printf 'Warning: %s\n' "$*" >&2; }
die() { printf 'Error: %s\n' "$*" >&2; exit 1; }

# download <url> [destination]
download() {
    if command -v curl >/dev/null 2>&1; then
        if [ "$#" -ge 2 ]; then curl -fsSL "$1" -o "$2"; else curl -fsSL "$1"; fi
    elif command -v wget >/dev/null 2>&1; then
        if [ "$#" -ge 2 ]; then wget -qO "$2" "$1"; else wget -qO- "$1"; fi
    else
        die "this install needs curl or wget"
    fi
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --version)
            [ "$#" -ge 2 ] || die "--version needs a release tag"
            VERSION="$2"
            shift 2
            ;;
        -y|--yes) YES=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) die "unknown option '$1' (try --help)" ;;
    esac
done

if [ "$VERSION" != "latest" ]; then
    case "$VERSION" in
        v*) ;;
        *) VERSION="v$VERSION" ;;
    esac
fi

case "$(uname -s 2>/dev/null || true)" in
    Linux) ;;
    *) die "this installer is for Linux. On Windows, download SelfnetSetup.exe from https://github.com/$REPO/releases" ;;
esac

machine=$(uname -m 2>/dev/null || true)
case "$machine" in
    x86_64|amd64) arch=amd64 ;;
    aarch64|arm64) arch=arm64 ;;
    *) die "unsupported CPU architecture '$machine' (Selfnet has builds for x86_64 and arm64)" ;;
esac

command -v systemctl >/dev/null 2>&1 || die "Selfnet needs a systemd-based Linux (Ubuntu, Debian, Fedora, Arch, ...)"

tmpdir=$(mktemp -d "${TMPDIR:-/tmp}/selfnet.XXXXXX")
cleanup() { rm -rf "$tmpdir"; }
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

if [ "$VERSION" = "latest" ]; then
    base="https://github.com/$REPO/releases/latest/download"
else
    base="https://github.com/$REPO/releases/download/$VERSION"
fi
asset="selfnet-resolver-linux-$arch"

say "Downloading Selfnet for linux-$arch..."
download "$base/$asset" "$tmpdir/selfnet" || die "could not download $base/$asset"

# Never run an unverified download: every release ships SHA256SUMS.
download "$base/SHA256SUMS" "$tmpdir/SHA256SUMS" 2>/dev/null ||
    die "could not download $base/SHA256SUMS to verify the program; nothing was installed"
expected=$(awk -v f="$asset" '$2 == f || $2 == "*"f {print tolower($1); exit}' "$tmpdir/SHA256SUMS")
[ -n "$expected" ] || die "SHA256SUMS does not list $asset"
if command -v sha256sum >/dev/null 2>&1; then
    actual=$(sha256sum "$tmpdir/selfnet" | awk '{print $1}')
elif command -v shasum >/dev/null 2>&1; then
    actual=$(shasum -a 256 "$tmpdir/selfnet" | awk '{print $1}')
else
    die "need sha256sum or shasum to verify the download"
fi
[ "$expected" = "$actual" ] || die "checksum mismatch for the download (expected $expected, got $actual)"
say "Checksum verified."

chmod +x "$tmpdir/selfnet"
say ""

# The program's own setup explains what it changes, asks first, and then
# uses sudo. curl | sh takes over stdin, so give it the terminal back.
if [ "$YES" -eq 1 ]; then
    set -- install --yes
else
    set -- install
fi
if [ "$YES" -eq 0 ] && [ -c /dev/tty ] && (: </dev/tty) 2>/dev/null; then
    "$tmpdir/selfnet" "$@" </dev/tty
else
    "$tmpdir/selfnet" "$@"
fi
