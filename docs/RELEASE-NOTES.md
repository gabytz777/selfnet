## Which file do I need?

**Just want to visit Selfnet sites?** You only need the resolver. No VPN, no account.

| Your device | Download |
|---|---|
| Windows | `SelfnetSetup.exe` (double-click) |
| Linux | one line in a terminal: `curl -fsSL https://raw.githubusercontent.com/REPO/main/install.sh \| sh` |
| Arch Linux | `selfnet-resolver-*-x86_64.pkg.tar.zst` → `sudo pacman -U selfnet-resolver-*.pkg.tar.zst` |

**Want to host a site?** The installers include the `selfnet` command (standalone: `selfnet-host`) and read [HOSTING.md](https://github.com/REPO/blob/main/docs/HOSTING.md).

**Running your own network?** The `selfnet-relay`, `selfnet-root`, `selfnet-registry` and `selfnet-ca` files. See [OPERATORS.md](https://github.com/REPO/blob/main/docs/OPERATORS.md).

Check downloads against `SHA256SUMS`.

**Already have Selfnet?** From v0.5.0 on, run `selfnet update`. From an older version, install once more as above.
