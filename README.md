# Selfnet

**An independent internet namespace that you can join with one app.**

Selfnet gives websites addresses like `https://mysite.selfnet` or `https://mysite.lige`, outside the ICANN DNS system and without hosting companies. Anyone can also request a whole new ending (`.whatever`), and once it's approved it works on every device with no update. Anyone can host a site from their own computer, even behind CGNAT or a phone hotspot, and visitors only need the Selfnet resolver.

- **Visitors:** install the resolver and open `.selfnet` sites in a normal browser, with a padlock. Normal internet use is untouched.
- **Site owners:** `selfnet claim mysite.lige` (or the form on registry.selfnet), wait for approval, then `selfnet serve mysite.lige ./folder`, or point it at an app. No public IP, port forwarding or VPN needed.
- **Operators:** one small server (or a home machine with a free UDP tunnel) runs the relay, the root DNS and the registry.

> Status: working prototype. It runs end to end on Linux. Windows is built but needs more real-world testing. An Android app is in progress.

## Install the resolver

The resolver is the only thing a visitor needs.

### Linux

```bash
curl -fsSL https://raw.githubusercontent.com/gabytz777/selfnet/main/install.sh | sh
```

It downloads the right build for your computer, checks it against the release's checksums, shows what it will change and asks before doing anything. It then asks for your password once. Needs systemd-resolved (Ubuntu, Fedora and most desktops have it; on Arch, enable it first). For browsers to trust Selfnet sites, `certutil` should be installed (`libnss3-tools` on Debian/Ubuntu, `nss` on Arch).

### Windows 10/11

Download `SelfnetSetup.exe` from **[Releases](../../releases)** and double-click it.

### Arch Linux package

`selfnet-resolver-*-x86_64.pkg.tar.zst` (or `-aarch64`) from Releases: `sudo pacman -U selfnet-resolver-*.pkg.tar.zst`.

### After installing

Restart your browser and open **https://registry.selfnet** to see every registered site. You also get **Selfnet** in your Start or app menu (a control panel with an on/off switch, connection status and endings) and the `selfnet` command:

```bash
selfnet help        # everything it can do
selfnet update      # install the latest version (Selfnet also tells you when one is out)
selfnet repair      # check the installation and fix what's broken
selfnet uninstall   # remove it completely; your DNS goes back to normal
```

What the installer changes, and nothing else:
- a background service
- a DNS rule that sends **only** Selfnet endings to it (the list updates itself as new endings are approved). Linux with systemd older than 258 can't be told "only", so there the service refuses every other name and your usual DNS answers it
- the Selfnet root certificate, which can never vouch for real internet endings such as `.com`

## Host a site

See **[docs/HOSTING.md](docs/HOSTING.md)**. Short version:

```bash
selfnet claim mysite.lige          # request a name (reviewed by an admin), or use the form on registry.selfnet
selfnet status mysite.lige         # pending → active
selfnet serve mysite.lige ./site   # publish a folder, plus -sub blog=./blog for subdomains
selfnet claim myending             # or request a whole new ending
selfnet claim app.lige -dynamic -purpose "what it runs"   # an app instead of files
selfnet serve app.lige http://127.0.0.1:3000
```

## How it works

```
 browser ── https://mysite.lige
    │
 the visitor's system
    ├─ normal names ──► your usual DNS, as before
    └─ Selfnet names ─► selfnet-resolver (on the same device)
                         answers 127.53.0.1 (a local forwarder)
                         └─ one QUIC connection (UDP) ──► relay
                                                           ├─ ns1.selfnet      root DNS over TLS
                                                           ├─ registry.selfnet registry
                                                           └─ mysite.lige ◄── QUIC ── selfnet (owner's computer)
```

- **Only outgoing UDP**, for visitors and site owners alike. The relay can sit behind a free UDP tunnel.
- **End-to-end HTTPS.** The relay sees only the requested name (SNI) and passes the encrypted connection through. It can't read pages, and a site certificate it doesn't hold would be rejected.
- **A name-constrained CA.** The Selfnet root carries a critical X.509 Name Constraints extension that excludes every real internet ending (the IANA root zone, about 1,450 endings, plus special-use names), so even a stolen key can't mint a certificate browsers accept for `google.com`, while new Selfnet endings need no new root. Sites get 90-day certificates from an online issuing CA; the root key stays offline.
- **Ownership is a key, not an account.** Every registry request is signed with the owner's ed25519 key, and every change goes into a public log.
- **New endings without updates.** Resolvers fetch the list of approved endings from the registry every 10 minutes, and never route an ending that exists on the real internet. They also download IANA's latest list daily.
- **Validated answers.** Selfnet DNS answers containing records outside the asked-for ending are rejected and never cached, and Selfnet names are never sent to the normal DNS provider.

## Repository layout

| Path | What |
|---|---|
| `cmd/selfnet-resolver` | The `selfnet` program: resolver, control panel, installer, and the site-owner commands |
| `internal/hostcmd`, `cmd/selfnet-host` | Site owners' commands (`selfnet claim/status/describe/serve`); `selfnet-host` is the standalone build |
| `cmd/selfnet-relay` | QUIC relay (SNI passthrough, agent tunnels) |
| `cmd/selfnet-root` | Root DNS server (DNS-over-TLS, one zone file per ending, live reload) |
| `cmd/selfnet-registry` | Registry API, public page and admin commands |
| `cmd/selfnet-ca` | Root and issuing CA tool |
| `cmd/selfnet-search`, `internal/search` | search.selfnet: crawls every registered site and serves the search page |
| `cmd/selfnet-agent`, `cmd/selfnet-site` | Low-level agent and a test HTTPS site |
| `internal/trust` | What every client ships with: root certificate, relay address, built-in endings, the real-internet ending list |
| `docs/` | Hosting, operating and admin guides |

## Build

Needs Go 1.25+.

```bash
go test ./...
scripts/release.sh v0.1.0          # everything into release/, with SHA256SUMS
```

Clients embed `internal/trust/`. To run your **own** Selfnet network, see **[docs/OPERATORS.md](docs/OPERATORS.md)**.

## Documentation

- [docs/HOSTING.md](docs/HOSTING.md): host a site
- [docs/OPERATORS.md](docs/OPERATORS.md): run a relay, root DNS and registry
- [docs/REGISTRY-ADMIN.md](docs/REGISTRY-ADMIN.md): approve names, handle abuse
- [SECURITY.md](SECURITY.md): trust model and reporting vulnerabilities

## Known limits

- A single relay and root server for now. Several independent operators, signed root zones and community relays are planned.
- Certificates aren't revocable yet (they're short-lived instead), and there's no Certificate Transparency log.
- Windows doesn't reliably enforce X.509 Name Constraints.
- If ICANN adds a new real ending after a root is made, that root doesn't exclude it. Resolvers still refuse to route it, but a stolen root key could sign for it.

## License

[AGPL-3.0-or-later](LICENSE). If you run a modified Selfnet service for others, you have to share your changes.
