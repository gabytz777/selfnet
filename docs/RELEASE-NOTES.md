## Which file do I need?

**Just want to visit Selfnet sites?** You only need the resolver. No VPN, no account.

| Your device | Download |
|---|---|
| Windows | `SelfnetSetup.exe` (double-click) |
| Linux | `selfnet-resolver-linux-amd64` → `sudo ./selfnet-resolver-linux-amd64 install` |
| Arch Linux | `selfnet-resolver-*-x86_64.pkg.tar.zst` → `sudo pacman -U selfnet-resolver-*.pkg.tar.zst` |

**Want to host a site?** The installers include the `selfnet` command (standalone: `selfnet-host`) and read [HOSTING.md](https://github.com/REPO/blob/main/docs/HOSTING.md).

**Running your own network?** The `selfnet-relay`, `selfnet-root`, `selfnet-registry` and `selfnet-ca` files. See [OPERATORS.md](https://github.com/REPO/blob/main/docs/OPERATORS.md).

Check downloads against `SHA256SUMS`.

**Upgrading from v0.1.0?** This release has a new root certificate. Run the new installer once (Windows: `SelfnetSetup.exe`; Linux: `sudo ./selfnet-resolver-linux-amd64 install`). After that, new Selfnet endings work automatically with no further reinstalls.
