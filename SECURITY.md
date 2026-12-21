# Security

## Reporting a vulnerability

Please **don't open a public issue** for security problems. Use GitHub's private reporting instead (Security tab → "Report a vulnerability"). You'll get an answer within a week.

Especially wanted: anything that lets someone get a certificate for a name they don't own, take over a name, read or change traffic through the relay, make the resolver leak Selfnet names to normal DNS, or make it accept forged DNS answers.

## Trust model

| Piece | Who must trust it | What it can do if it's malicious or stolen |
|---|---|---|
| **Root CA key** (offline) | every client | Issue certificates for any Selfnet name. Can't touch normal sites: the root carries critical X.509 Name Constraints excluding every real internet ending that existed when it was made. |
| **Issuing CA key** (on the relay host) | via the root | The same, but it can be replaced without reinstalling clients. Certificates are short-lived. |
| **Relay** | nobody, for content | Sees which names are visited and when, and can drop connections. It can't decrypt or change pages (end-to-end TLS). |
| **Root DNS / registry** | clients, for name lookups | Could point names elsewhere, but without the site's key the browser shows a certificate error. |
| **Owner key** (site owner's machine) | the registry | Controls one name: claims, renewals, certificates. Lost = name lost; stolen = name stolen. |

Clients reach DNS and the registry only through the relay's QUIC tunnel, authenticated against the embedded root. Answers containing records outside the asked-for ending are dropped.

## Known gaps

- No certificate revocation or transparency log yet.
- Real endings ICANN adds after the root was made aren't in its exclusions. Resolvers refuse to route them (they refresh IANA's list daily), but a stolen root key could sign for them.
- The registry decides which endings resolvers route. Resolvers drop real endings, but a compromised registry could add misleading Selfnet ones.
- One operator controls the root DNS, the registry and the issuing CA.
- **Windows** doesn't reliably enforce Name Constraints on user-added roots, so on Windows a stolen root key could be abused for ordinary domains. Keep the root key offline.
- The registry's admin approval is manual and trusts whoever has shell access to the relay host.

## For operators

- Never put `root.key` on an internet-facing machine. Back it up offline.
- `issuing/` and `registry/registry.json` are secrets too. None of them belong in git; `.gitignore` covers the default paths.
