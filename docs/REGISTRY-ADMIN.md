# Running the Selfnet registry (admins)

The registry runs on the relay host as the service `selfnet-registry` (setup: [OPERATORS.md](OPERATORS.md)). You can manage it on the web or in a terminal.

## On the web: admin.registry.selfnet

1. Open **https://admin.registry.selfnet** and click **Create an admin key**. The key stays in your browser and is also downloaded as `admin.key`; keep that file safe, since anyone holding it can approve and delete names.
2. The page shows a command. Run it on the relay host (or through your `selfnet-admin` alias):
   ```bash
   ./selfnet-registry admin-add <the key it shows> "my laptop"
   ```
3. Click **I ran it, check again**. You now see everything waiting for you, with **Approve** and **Reject** (plus an optional reason the owner sees), and every name with its actions: suspend, restore, files only, delete.

Every action is signed by the key in your browser, and the registry only accepts keys listed in `registry/admins.txt`, which only someone with a shell on the relay host can change. A stolen browser key can be cut off with `./selfnet-registry admin-remove <start of the key>`; `./selfnet-registry admins` lists them. Actions show up in the public log with the key's label.

## In a terminal

```bash
ssh you@relay-host
cd ~/selfnet

./selfnet-registry pending                          # requests waiting for you
./selfnet-registry approve mysite.lige
./selfnet-registry reject  mysite.lige "name too close to an existing site"
./selfnet-registry list                             # everything
./selfnet-registry static mysite.lige "not what was described"   # take away app permission
```

`pending` also lists active sites that asked to run an app (KIND `WANTS DYNAMIC`), with the owner's description underneath. `approve` grants it, `reject` keeps the site static. Read the description: approve only apps you're comfortable relaying, and suspend sites that run something else.

Approving a name takes effect within seconds: DNS records, the relay token and certificate issuing all switch on automatically. Approving an ending (a request without a dot, like `coolstuff`) opens it for names; resolvers start routing it within about 10 minutes.

## Problems and disputes

```bash
./selfnet-registry suspend badsite.lige "phishing, report #3"   # goes offline right away
./selfnet-registry restore badsite.lige
./selfnet-registry delete  oldsite.lige                         # frees the name
./selfnet-registry log                                           # full history
```

Always write a reason. It's shown to the owner and goes into the public log (`https://registry.selfnet/v1/log`).

## Policy (current)

- **Approval:** manual. Check the name isn't misleading (looks like a bank, a brand, or another Selfnet site) and isn't offensive.
- **Reserved names:** `ns1 ns2 relay registry www admin root api mail selfnet support help security abuse login account hello demo localhost test example invalid`. They're in `internal/registry/store.go` (`DefaultReserved`).
- **Term:** 1 year, renewed automatically every time the owner's site renews its certificate.
- **Limit:** 3 pending requests per owner key.
- **Endings:** the built-in ones are set with `-namespaces` (for example `selfnet,lige`). People request new ones with `selfnet-host claim myending`; they show up in `pending` like names and you approve them the same way. Real internet endings are refused automatically. An approved ending doesn't expire; `delete` removes it. Names under it still need your approval.
- **Ending review:** refuse endings that look like real brands or future real endings (`.google`, `.shop`), misleading ones (`.bank`), and offensive ones. Every approved ending starts routing on every device within about 10 minutes.

## Files on the relay host (`~/selfnet`)

| Path | What it is |
|---|---|
| `registry/registry.json` | All names, owners and tokens. **Private**: back it up, never publish it |
| `registry/log.jsonl` | Public append-only history |
| `registry/base/*.zone` | Fixed records (ns1, relay, registry, hello…). Edit these, not `zones/` |
| `registry/base/tokens.json` | Fixed relay tokens (hello, demo) |
| `zones/` | Generated zones the root server reads (rewritten on every change) |
| `tokens.json` | Generated relay tokens |
| `issuing/` | The issuing CA that signs site certificates. **Secret** |

The **root** CA key is not on the relay host. It's in `ca/root.key` on the admin's offline machine and is only needed to create a new issuing CA (every 3 years, or after a compromise). Keep it offline and backed up.

## If the relay host is compromised

1. Stop everything: `systemctl --user stop selfnet-registry selfnet-relay selfnet-root`.
2. On the admin machine, create a new issuing CA with `bin/selfnet-ca intermediate -dir ca -out relayhost/issuing`, reissue the service certificates, and redeploy.
3. Site owners keep their names. Their next renewal fetches a certificate from the new issuing CA.
