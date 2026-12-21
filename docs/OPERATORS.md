# Running a Selfnet network

A Selfnet network is three small services on one machine (the **relay host**), plus a CA whose root key you keep offline. The relay host needs no public IP: a free **UDP** tunnel (for example a playit.gg UDP tunnel) is enough, because everything travels over one QUIC port.

```
             UDP tunnel / public port ──► :4433  selfnet-relay
                                                   ├─ ns1.selfnet      ─► selfnet-root     (DoT, 127.0.0.1:8853)
                                                   ├─ registry.selfnet ─► selfnet-registry (HTTPS, 127.0.0.1:9450)
                                                   └─ <sites>          ─► site owners' agents (selfnet-host)
```

## 1. Create the CA (on an offline or admin machine)

```bash
go build -o bin/ ./cmd/...
bin/selfnet-ca init -dir ca          # any ending except the real internet's
bin/selfnet-ca intermediate -dir ca -out relayhost/issuing
```

- `ca/root.key` is the most sensitive file in the system. Keep it offline and backed up, and never put it on the relay host.
- The root excludes the real internet's endings as listed in `internal/trust/icann.txt` when you run `init`. Refresh that file from https://data.iana.org/TLD/tlds-alpha-by-domain.txt first. New Selfnet endings never need a new root.

Issue the service certificates with the issuing CA:

```bash
for n in ns1.selfnet relay.selfnet registry.selfnet; do
  bin/selfnet-ca issue -dir relayhost/issuing -out /tmp/c $n && mv /tmp/c/site.crt relayhost/${n%%.*}.crt && mv /tmp/c/site.key relayhost/${n%%.*}.key
done
```

You get `ns1.crt/key`, `relay.crt/key` and `registry.crt/key`. The `.crt` files contain the full chain.

## 2. Point the clients at your network

Edit `internal/trust/` and rebuild every client:

| File | Contents |
|---|---|
| `root.crt` | your `ca/root.crt` |
| `relay.txt` | `quic://<public host or IP>:<public UDP port>#relay.selfnet` |
| `namespaces.txt` | built-in endings; more are fetched from the registry at runtime |
| `nodes.txt` | `tls://127.53.0.1:853#ns1.selfnet` (leave as is: DNS goes through the tunnel) |

```bash
scripts/release.sh v0.1.0
```

## 3. Set up the relay host

Copy `bin/selfnet-{relay,root,registry}`, the certificates and `issuing/` to the relay host, for example into `~/selfnet`. Then:

```bash
mkdir -p ~/selfnet/zones ~/selfnet/registry/base
cp examples/registry-base/* ~/selfnet/registry/base/   # fixed records and tokens
```

Run the three services. As user units (`loginctl enable-linger $USER` keeps them up after logout):

```ini
# selfnet-registry.service
ExecStart=%h/selfnet/selfnet-registry serve -namespaces selfnet,lige
# selfnet-root.service
ExecStart=%h/selfnet/selfnet-root -listen '' -tls-listen 127.0.0.1:8853 -zones %h/selfnet/zones -cert ns1.crt -key ns1.key
# selfnet-relay.service
ExecStart=%h/selfnet/selfnet-relay -quic :4433 -tokens %h/selfnet/tokens.json -cert relay.crt -key relay.key
```

Give each one `WorkingDirectory=%h/selfnet`, `Restart=always` and `WantedBy=default.target`. Start the registry first: it writes `zones/` and `tokens.json`, which the others read.

Finally, forward UDP from your public port (or tunnel) to the relay host's `:4433`.

## 4. Check it

On any machine with your rebuilt resolver installed:

```bash
curl https://registry.selfnet/v1/domains
```

Then host a test site by following [HOSTING.md](HOSTING.md), and approve it as in [REGISTRY-ADMIN.md](REGISTRY-ADMIN.md).

## Operational notes

- **Updating a running binary:** upload it under a new name and `mv` it into place; Linux refuses to overwrite a running program ("text file busy").
- **UDP buffers:** quic-go warns if it can't enlarge the UDP buffers. It still works; to silence it, raise `net.core.rmem_max`/`wmem_max`.
- **Backups:** `registry/registry.json` (owners and tokens) and `issuing/`. Both are secret.
- **Compromise:** see [REGISTRY-ADMIN.md](REGISTRY-ADMIN.md#if-the-relay-host-is-compromised).
