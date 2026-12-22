# Haven 5.3

**Private, encrypted, self-hosted chat for your own network.**

Haven runs on a single Ubuntu (or Debian) server and gives you a Discord/Slack-style
chat — rooms, private channels, DMs, polls, reactions, voice messages, files — that
nobody outside your network can reach, and no third party can ever see. Direct
messages are end-to-end encrypted in your browser; the server only ever stores
scrambled data.

Everything installs with **one command**, from apt packages only. No Docker,
no cloud, no tracking.

---

## Install

On a fresh Ubuntu 22.04 / 24.04 (or Debian) server:

```bash
sudo bash haven5.3.sh
```

That's it. The installer:

1. Installs everything it needs (`python3`, Flask, Waitress, Pillow, nginx, OpenSSL)
2. Creates a dedicated `haven` system user and private data folders
3. Builds your own **private certificate authority** + HTTPS certificate
4. Puts nginx in front so the app is reachable at `https://YOUR-SERVER:6060`
5. Starts Haven as a hardened systemd service that comes back on boot
6. Sets up **nightly backups** (keeps the newest 14)

When it finishes it prints your address — open it on your phone or laptop.

> **Upgrading?** Running `sudo bash haven5.3.sh` over an existing Haven install
> keeps every account, message, DM, room, file and certificate. A safety backup
> is taken automatically first, and the previous app is kept as a fallback copy.

First time? **The first account you create becomes the admin.**

### Trusting the certificate

The app runs HTTPS with its own certificate, so browsers show a warning the first
time. That's expected. To make it go away permanently on each device:

```
https://YOUR-SERVER:6060/trust
```

That page has step-by-step instructions for iPhone, Android, Windows, Mac and Linux,
plus a download button for the certificate. Trusting it also lets you install Haven
as a home-screen app (it's a PWA).

---

## What's included

| | |
|---|---|
| 💬 **Public rooms** | Anyone on the network can read and post |
| 🔒 **Private rooms** | Invite-only, hidden from everyone else |
| 🔐 **Encrypted DMs** | End-to-end encrypted in the browser (ECDH P-256 + AES-256-GCM). Private keys are wrapped with your password via PBKDF2 — the server can never read them |
| 🗳️ **Polls** | Single or multi-choice, live results |
| 👍 **Reactions** | One-tap emoji on any message |
| 📌 **Pins & saved messages** | Cross-room library |
| 🖼️ **Photos** | Auto re-encoded, EXIF stripped, dimensions checked (decompression-bomb guard) |
| 🎙️ **Voice messages** | Recorded in the browser, streamed as audio |
| 📎 **Files** | Up to 25 MB, served sandboxed with `nosniff` |
| 💨 **Disappearing messages** | Per-room timers (1 h → 30 days), tombstoned for everyone |
| 🔎 **Search** | Full-text across all rooms you can see (DMs stay private) |
| ✏️ **Edit, delete, replies, threads-style quotes** | Standard chat features |
| ✅ **Read receipts** | In DMs, with an opt-out that hides yours too |
| 📣 **Announcement banner** | Set by admins, shown to everyone |
| ✉️ **Invite links** | Open sign-up optional; expire after N days / M uses |
| 🛠️ **Admin panel** | Promote/demote admins, reset passwords, remove users, moderation |
| 📱 **PWA + mobile-first UI** | Dark / Black (OLED) / Light themes, accent colors, quick switcher (Ctrl+K), slash commands, `:emoji:` shortcuts |
| 🗄️ **Nightly backups** | Kept in `/var/backups`, verifiable with one command |

The app listens **only on `127.0.0.1:6061`** — nginx is the only front door. If UFW
is active, the installer opens port 6060 for **your LAN subnet only**.

---

## Commands

After installing, there's a short `haven` command:

```bash
sudo haven status            # health, address, certificate expiry, backups, disk, DB integrity
sudo haven backup            # take a backup now (nightly runs happen automatically)
sudo haven backup --verify   # prove the newest backup can actually be restored
sudo haven restore FILE      # restore from a backup file (validated before anything is touched)
sudo haven regen-cert        # refresh the HTTPS cert after an IP change
sudo haven uninstall         # remove the app — KEEPS accounts and messages
sudo haven uninstall --purge # remove everything, including all data (final backup saved first)
```

Other useful commands:

```bash
sudo journalctl -u haven -f          # live logs
python3 /opt/haven/app.py --list-users
sudo -u haven python3 /opt/haven/app.py --make-admin SOMEUSER
sudo -u haven python3 /opt/haven/app.py --reset-password SOMEUSER
```

---

## Security in 5.3

Haven 5.3 keeps every feature of 5.0 but hardens the whole stack:

**App**
- Passwords hashed with **PBKDF2-SHA256 (310,000 rounds)** and compared in constant time; existing accounts upgrade transparently on next login
- Rate limiting on login, registration, sends, uploads, searches and reactions
- Request body-size and content-type checks, control-character stripping
- Uploads are fully decoded/re-encoded before storage (strips metadata, kills malformed images), written atomically
- Sandboxed static serving (`Content-Security-Policy`, `X-Content-Type-Options: nosniff`)
- New headers: **HSTS**, `Cross-Origin-Opener-Policy`, `frame-ancestors 'none'`, `base-uri 'none'`
- SQLite hardened: WAL mode, busy timeouts, periodic checkpointing
- Expired invites and orphan files cleaned automatically

**Service (systemd)**
- Runs as a dedicated `haven` user, never root
- `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, `NoNewPrivileges`, `UMask=0077`
- Capability sets emptied, syscall filtering, restricted address families
- Memory, CPU and task limits; auto-restart with no restart-spam lockout

**Installer**
- **Syntax-checks its own generated code** before installing — a broken file can never replace a working one (the previous version is kept as a fallback)
- Install lock prevents two installs racing
- Verifies Python version and required modules
- Port-in-use detection, disk-space awareness, clean rollback

**Backups**
- Taken via SQLite's **online backup API** (no corruption, no downtime)
- Every backup runs `integrity_check`; `sudo haven backup --verify` confirms restore-ability
- Restores are validated *before* anything is replaced, and Haven is confirmed alive afterward

---

## How the encryption works (DMs)

1. On first sign-in, your browser generates an **ECDH P-256** key pair.
2. The **private key is encrypted (AES-256-GCM) with a key derived from your password** (PBKDF2, 250k iterations) and only that wrapped copy goes to the server.
3. When you open a DM, both browsers derive a shared secret (ECDH → HKDF → AES-256-GCM).
4. Messages, photos, voice notes and files are encrypted **in your browser, before upload**. The server stores opaque blobs.
5. Tap the 🔒 icon in any DM to see a **security code** — compare it with the other person to be sure nobody is intercepting the chat.

Channel messages are not end-to-end encrypted (they're stored so everyone in the room — and the admin panel — can see them), but the entire transport is HTTPS with your own private CA.

---

## File layout

| Path | What it is |
|---|---|
| `/opt/haven/app.py` | The application (single file, Python/Flask) |
| `/var/lib/haven/` | Database, uploads, avatars, secret key (mode `700`, owner `haven`) |
| `/etc/haven/tls/` | Your private CA and server certificate |
| `/etc/nginx/conf.d/haven.conf` | The nginx front door (port 6060) |
| `/usr/local/bin/haven` | The short `haven` command |
| `/var/backups/haven-*.tar.gz` | Nightly backups (14 kept) |
| `/etc/systemd/system/haven*.service` / `.timer` | Service units |

---

## Requirements

- Ubuntu 22.04+ / Debian 12 (any distro will try anyway; warnings will tell you)
- Root via `sudo`
- A network port free on **6060** (HTTPS) and **6061** (internal, localhost only)

Everything else is installed for you.

---

## Uninstall

```bash
sudo haven uninstall          # removes the app, KEEPS your data
sudo haven uninstall --purge  # removes everything (a final backup is saved first)
```

Reinstalling later brings all accounts and messages back.

---

## License

Do whatever you want with it — it's yours. Runs on your hardware, answers to nobody else.

---

*Haven 5.3 — your chat, on your machine.*
