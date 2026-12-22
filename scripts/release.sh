#!/usr/bin/env bash
# Build every release file into release/ with SHA256SUMS.
#   scripts/release.sh v0.1.0
set -euo pipefail
cd "$(dirname "$0")/.."
V=${1:?usage: scripts/release.sh vX.Y.Z}
OUT=release/$V
rm -rf "$OUT" && mkdir -p "$OUT"
LD="-s -w -X main.version=$V"
b() { # os arch cmd name
  CGO_ENABLED=0 GOOS=$1 GOARCH=$2 go build -trimpath -ldflags="$LD" -o "$OUT/$4" ./cmd/$3
  echo "  $4"
}
echo "• resolver (what visitors need)"
b windows amd64 selfnet-resolver SelfnetSetup.exe
b windows arm64 selfnet-resolver SelfnetSetup-arm64.exe
b linux   amd64 selfnet-resolver selfnet-resolver-linux-amd64
b linux   arm64 selfnet-resolver selfnet-resolver-linux-arm64
echo "• site hosting tool"
b windows amd64 selfnet-host selfnet-host-windows-amd64.exe
b linux   amd64 selfnet-host selfnet-host-linux-amd64
b linux   arm64 selfnet-host selfnet-host-linux-arm64
b darwin  arm64 selfnet-host selfnet-host-macos-arm64
echo "• operator tools (linux)"
for c in selfnet-relay selfnet-root selfnet-registry selfnet-ca selfnet-search; do
  b linux amd64 $c $c-linux-amd64
  b linux arm64 $c $c-linux-arm64
done
cp internal/trust/root.crt "$OUT/selfnet-root.crt"
(cd "$OUT" && sha256sum * > SHA256SUMS)
echo "✓ $OUT"
