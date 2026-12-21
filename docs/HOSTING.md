# Host your own Selfnet site

You can host a website on Selfnet from your own computer: a laptop, an old PC, a Raspberry Pi. You don't need a public IP address, port forwarding or a hosting company. It works behind a router, behind CGNAT, even on a phone hotspot, because your computer only makes **outgoing** connections.

Your site gets an address like `https://mysite.selfnet` or `https://mysite.lige`, with a padlock. You can even request your own ending. Every subdomain comes with it: `blog.mysite.selfnet`, `play.mysite.selfnet`, and so on.

## What you need

- A folder with your website: at least an `index.html`. Plain HTML, CSS, images and JavaScript all work.
- The `selfnet-host` program for your computer (`selfnet-host` for Linux, `selfnet-host.exe` for Windows), from whoever runs your Selfnet.
- To visit Selfnet sites yourself, the Selfnet app for your device (see the main README).

Your computer has to be on for your site to be online.

## 1. Pick a name and ask for it

Names look like `something.selfnet` or `something.lige`: lowercase letters, digits and hyphens. Some names are reserved (`www`, `admin`, `relay`, `registry` and others).

```bash
selfnet-host claim mysite.lige
```

The first time, this creates your **owner key** at `~/.config/selfnet/owner.key` (on Windows: `%AppData%\selfnet\owner.key`).

> **Back up your owner key.** It *is* your ownership of the name. There is no password reset: whoever holds the key controls the name, and if you lose it you lose the name.

## 2. Wait for approval

A Selfnet admin reviews every request. Check where yours stands:

```bash
selfnet-host status mysite.lige
```

You'll see `pending`, then `active` (approved) or `rejected` (with a reason).

## 3. Publish your folder

```bash
selfnet-host serve mysite.lige ./my-website
```

That's it. Open `https://mysite.lige` on any device that has Selfnet.

To serve other folders on subdomains, add `-sub`:

```bash
selfnet-host serve mysite.lige ./my-website -sub blog=./blog -sub play=./games
```

This gives you `https://blog.mysite.lige` and `https://play.mysite.lige` too.

`selfnet-host` takes care of the rest on its own:
- It gets a certificate for `mysite.lige` and `*.mysite.lige`. Your site's private key never leaves your computer.
- It renews the certificate before it expires.
- Each renewal also **renews your name** for another year. A name whose site stays offline for a year expires and can be claimed by someone else.

## Keep it running (Linux)

Run it as a service so it starts at boot and restarts if it crashes:

```ini
# ~/.config/systemd/user/my-selfnet-site.service
[Unit]
Description=my Selfnet site

[Service]
ExecStart=/path/to/selfnet-host serve mysite.lige /path/to/my-website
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

Want `.something` instead of `.lige`? Request the ending itself, without a dot:

```bash
selfnet-host claim something
selfnet-host status something
```

Endings that exist on the real internet (`.com`, `.app`, `.dev`…) are never allowed. Once an admin approves it, **anyone** can request names under it, for example `selfnet-host claim mysite.something`. Every device picks up the new ending within about 10 minutes, with no update.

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
| `must be approved first` | Your request is still pending. Check `selfnet-host status`. |
| `you have no request for ...` | You're using a different owner key than the one you claimed with. |
| Site doesn't load, but `serve` is running | Make sure the visiting device has the Selfnet app turned on and the Selfnet certificate installed. |

## How it works (short version)

```
visitor ── Selfnet app ── QUIC ──► relay ◄── QUIC ── selfnet-host (your computer) ──► your folder
```

The relay only sees *which name* a visitor asked for. The connection stays encrypted from the visitor's browser all the way to your computer, so the relay can't read or change your pages.
