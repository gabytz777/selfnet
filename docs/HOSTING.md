# Host your own Selfnet site

You can host a website on Selfnet from your own computer: a laptop, an old PC, a Raspberry Pi. You don't need a public IP address, port forwarding or a hosting company. It works behind a router, behind CGNAT, even on a phone hotspot, because your computer only makes **outgoing** connections.

Your site gets an address like `https://mysite.selfnet` or `https://mysite.lige`, with a padlock. You can even request your own ending. Every subdomain comes with it: `blog.mysite.selfnet`, `play.mysite.selfnet`, and so on.

## What you need

- A folder with your website: at least an `index.html`. Plain HTML, CSS, images and JavaScript all work.
- Selfnet installed on that computer (see the main README). The installer adds the `selfnet` command, which works in any terminal. On a machine without the resolver, the standalone `selfnet-host` program does the same.

Your computer has to be on for your site to be online.

## 1. Pick a name and ask for it

Names look like `something.selfnet` or `something.lige`: lowercase letters, digits and hyphens. Some names are reserved (`www`, `admin`, `relay`, `registry` and others).

```bash
selfnet claim mysite.lige
```

The first time, this creates your **owner key** at `~/.config/selfnet/owner.key` (on Windows: `%AppData%\selfnet\owner.key`).

> **Back up your owner key.** It *is* your ownership of the name. There is no password reset: whoever holds the key controls the name, and if you lose it you lose the name.

## 2. Wait for approval

You can also request a name (or a new ending) on the web: open **https://registry.selfnet**, create an owner key there (it downloads as `owner.key`; put it in the folder above to use it with the `selfnet` command), and fill in the form.

A Selfnet admin reviews every request. Check where yours stands:

```bash
selfnet status mysite.lige
```

You'll see `pending`, then `active` (approved) or `rejected` (with a reason). A name that wasn't renewed for a year is `expired`: claim it again to get it back.

## 3. Publish your folder

```bash
selfnet serve mysite.lige ./my-website
```

That's it. Open `https://mysite.lige` on any device that has Selfnet.

To serve other folders on subdomains, add `-sub`:

```bash
selfnet serve mysite.lige ./my-website -sub blog=./blog -sub play=./games
```

This gives you `https://blog.mysite.lige` and `https://play.mysite.lige` too.

`selfnet` takes care of the rest on its own:
- It gets a certificate for `mysite.lige` and `*.mysite.lige`. Your site's private key never leaves your computer.
- It renews the certificate before it expires.
- Each renewal also **renews your name** for another year. A name whose site stays offline for a year expires and can be claimed by someone else.

## Run an app (dynamic sites)

A folder is a **static** site. To run a program instead, like a chat server, a game panel or a Node/Python app, the site has to be approved as **dynamic**, and you have to say what it will host:

```bash
selfnet claim myapp.lige -dynamic -purpose "a chat server for my friends"
```

For a name you already have:

```bash
selfnet describe mysite.lige -dynamic -purpose "my Minecraft server's web map"
```

An admin reviews the description. Once `selfnet status` says `dynamic: yes`, point `serve` at your app's local address instead of a folder:

```bash
selfnet serve myapp.lige http://127.0.0.1:3000
```

Your app sees the visitor's `Host` and `X-Forwarded-Proto: https`; WebSockets work. Subdomains can mix both: `-sub files=./public -sub api=http://127.0.0.1:8080`.

Keep the description honest: running something other than what you described can get the site suspended.

## Keep it running (Linux)

Run it as a service so it starts at boot and restarts if it crashes:

```ini
# ~/.config/systemd/user/my-selfnet-site.service
[Unit]
Description=my Selfnet site

[Service]
ExecStart=/path/to/selfnet serve mysite.lige /path/to/my-website
Restart=always
RestartSec=5

[Install]
WantedBy=default.target
```

```bash
systemctl --user daemon-reload
systemctl --user enable --now my-selfnet-site
loginctl enable-linger $USER   # keep it running when you're logged out
```

On Windows, you can start it with Task Scheduler at log-on.

## Request your own ending

Want `.something` instead of `.lige`? On https://registry.selfnet choose **A new ending**, or request the ending itself, without a dot:

```bash
selfnet claim something
selfnet status something
```

Endings that exist on the real internet (`.com`, `.app`, `.dev`…) are never allowed. Once an admin approves it, **anyone** can request names under it, for example `selfnet claim mysite.something`. Every device picks up the new ending within about 10 minutes, with no update.

## Updating your site

Edit the files in your folder. Changes show up right away; there's nothing to restart.

## Rules

- No phishing, malware, or impersonating other people or sites. Sites that break this get **suspended**.
- Name disputes are decided by the admins. Every decision is in the public log at `https://registry.selfnet/v1/log`.
- All registered names are listed at `https://registry.selfnet`.

## Troubleshooting

| Message | What it means |
|---|---|
| `cannot reach the registry` | Your internet is down, or the Selfnet relay is offline. Try again later. |
| `... is taken` | Someone else has that name. Pick another one. |
| `must be approved first` | Your request is still pending. Check `selfnet status`. |
| `you have no request for ...` | You're using a different owner key than the one you claimed with. |
| Site doesn't load, but `serve` is running | Make sure the visiting device has the Selfnet app turned on and the Selfnet certificate installed. |

## How it works (short version)

```
visitor ── Selfnet app ── QUIC ──► relay ◄── QUIC ── selfnet (your computer) ──► your folder or app
```

The relay only sees *which name* a visitor asked for. The connection stays encrypted from the visitor's browser all the way to your computer, so the relay can't read or change your pages.
