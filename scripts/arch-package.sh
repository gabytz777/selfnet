#!/usr/bin/env bash
# Build the Arch package from a release folder, inside an Arch container.
#   scripts/arch-package.sh v0.3.0      (after scripts/release.sh v0.3.0)
set -euo pipefail
cd "$(dirname "$0")/.."
V=${1:?usage: scripts/arch-package.sh vX.Y.Z}
REL=$PWD/release/$V
W=$(mktemp -d) && chmod 755 "$W"
cp packaging/arch/* "$W/"
cp "$REL"/selfnet-resolver-linux-amd64 "$REL"/selfnet-resolver-linux-arm64 "$REL"/selfnet-root.crt "$W/"
docker run --rm -v "$W:/build" -e HOST_UID="$(id -u)" -e HOST_GID="$(id -g)" -e SELFNET_PKGVER="$(echo "${V#v}" | tr - _)" archlinux:latest bash -c '
  set -e
  pacman -Sy --noconfirm --needed base-devel >/dev/null
  useradd -m b && chown -R b /build
  cd /build && su b -c "SELFNET_PKGVER=$SELFNET_PKGVER makepkg --noconfirm --nodeps"
  sed "s/^CARCH=.*/CARCH=\"aarch64\"/; s/^CHOST=.*/CHOST=\"aarch64-unknown-linux-gnu\"/" /etc/makepkg.conf > /tmp/arm.conf
  su b -c "SELFNET_PKGVER=$SELFNET_PKGVER makepkg --config /tmp/arm.conf --noconfirm --nodeps --ignorearch -f"
  # Smoke test: install the x86_64 package and check the root is trusted.
  pacman -U --noconfirm /build/selfnet-resolver-*-x86_64.pkg.tar.zst 2>&1 | grep -v -i "systemctl\|system has not been booted\|failed to connect" || true
  /usr/bin/selfnet-resolver run -h 2>&1 | grep -q forward-ip
  /usr/bin/selfnet help | grep -q "selfnet claim"
  trust list | grep -q "Selfnet Root CA"
  echo "smoke test passed"
  chown -R "$HOST_UID:$HOST_GID" /build
'
cp "$W"/*.pkg.tar.zst "$REL/"
rm -rf "$W"
(cd "$REL" && rm -f SHA256SUMS && sha256sum * > SHA256SUMS)
ls "$REL"/*.pkg.tar.zst
