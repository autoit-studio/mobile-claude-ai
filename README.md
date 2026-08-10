# Mobile Claude AI

**English** · [繁體中文](README.zh-TW.md)

Carry your own Claude Code on a USB stick — credentials encrypted at rest,
authorized by your own server on every launch, and **revocable the moment you
lose the stick**.

Plug it into any Windows machine, type a PIN, work. Unplug it and nothing is
left behind. Lose it and one command on your server makes the vault
permanently undecryptable — without touching any of your other devices.

> **This is a personal tool for your own credentials on your own machines.**
> It is not a way to give other people access to your Claude subscription, and
> it is not a hosted service. See [Scope and limits](#scope-and-limits).

---

## Why

Claude Code stores its credentials in plaintext under your home directory, per
machine. If you move between computers you re-authenticate everywhere, and if a
machine is lost there is no way to revoke just that one.

This project puts the credentials on the stick instead, encrypted under three
independent factors, and puts a kill switch on your own server.

## Three-factor vault

`vault_key = PBKDF2(usb_serial | server_key | pin)` — all three required:

| Factor | Source | Defeats |
|---|---|---|
| Something you **have** | USB hardware serial | copying the files to another stick |
| Remote **authorization** | `server_key` from your server | a lost stick — revoke it server-side |
| Something you **know** | PIN, verified server-side | someone who physically finds the stick |

The PIN never leaves the stick: only a PBKDF2 verifier is sent, and the server
refuses to return `server_key` unless it matches. So a stolen stick has **no
offline attack surface** — without `server_key` there is nothing to brute-force
the vault against. Wrong PINs are throttled with an escalating lockout
(5 tries → 15 min → 1 h → 6 h → 24 h).

**No long-term secret lives on the stick.** Authentication is `serial + PIN`;
a successful unlock mints a 12-hour session token used for everything else.

## What it does

- **Portable** — bundled Node + Claude Code CLI; no install on the host, adapts
  to whatever drive letter it gets.
- **Native CLI** — runs the real `claude` binary, so you get the full
  interactive session and conversation continuity, not a wrapper.
- **Audit** — every launch (time, IP, hostname, user, OS) and every prompt is
  recorded on your server; queued locally when offline and shipped later.
- **Session audit** — on exit, a condensed record of what actually ran
  (tools, commands, files) is filed.
- **Portable memory** — a searchable experience log the assistant reads and
  writes, injected automatically at session start, so know-how follows you
  between machines. Entries can be corrected or archived.
- **Ops mode** — optionally delivers session-scoped secrets (SSH keys, tokens)
  that exist only while the vault is open and are shredded when it closes.
- **Remote directives** — queue `force_lock`, `rotate_pin`, or a message; the
  stick obeys on next contact.
- **Signed self-update** — the server publishes an Ed25519-signed manifest;
  the stick refuses any manifest it cannot verify against a pinned public key.
- **Work journal** — file entries into your own journal API through the server,
  so its token never touches the stick.

## Layout

```
disk/                        # contents of the USB stick
  Mobile Claude.bat               # launcher
  Mobile Claude (ops).bat         # launcher + session-scoped secrets
  Change PIN.bat
  Update.bat
  .mca/                      # hidden; all machinery
    claude-cli/              # (you provide) Node + @anthropic-ai/claude-code
    claude-home/             # redirected HOME; credentials live here only while running
    vault/
      vault.js               # three-factor encrypt/decrypt, PIN entry, change-pin
      get-serial.ps1         # reads the USB hardware serial
      setup-hook.js          # registers the hooks for today's drive letter
      log-prompt.js          # UserPromptSubmit -> local queue
      flush-log.js           # ships the queue (offline tolerant)
      digest.js              # SessionStart -> injects recalled experience
      session-end.js         # Stop -> files a session audit
      exp.js                 # experience log client (add/list/get/edit/del)
      worklog.js             # work journal client
      update.js              # signed self-update
      config.json.example
    workspace/
      CLAUDE.md              # tells the portable assistant what it is
      MEMORY.md

server/
  api.php                    # verify / set-pin / cmd-log / exp-* / worklog-add /
                             # session-log / manifest / file
  auth.py                    # admin CLI: register / revoke / enable / status / log
  schema.sql                 # database schema
  config.example.php
```

## Setup

### 1. Server

Requires PHP 8 with mysqli + openssl (libsodium only if you want signed
updates), MySQL/MariaDB, Python 3 with `pymysql` for the admin CLI, and HTTPS.

```bash
mysql -u root -p < server/schema.sql            # creates the mobile_claude_ai database
# grant a least-privilege user SELECT/INSERT/UPDATE on it, then:
cp server/config.example.php /path/outside/webroot/config.php   # fill it in
# serve server/api.php over HTTPS; it includes ../includes/config.php by default —
# adjust that require to wherever you put config.php.
```

### 2. Register a stick

Read the USB hardware serial on the machine where the stick is plugged in:

```
node disk/.mca/vault/vault.js --action=serial --drive=D
```

Then, on the server:

```bash
export MCA_DB_PASS=...        # see DB_CONFIG in auth.py
python3 server/auth.py register 'HW:XXXXXXXXXXXX' 'my stick' 'Jane Doe'
```

Each device record can carry a label, a holder, a contact and a note — useful
once you hand sticks out or run more than one:

```bash
python3 server/auth.py set-info 'HW:XXXX' owner   'Jane Doe'
python3 server/auth.py set-info 'HW:XXXX' contact 'jane@example.com'
python3 server/auth.py set-info 'HW:XXXX' name    'field laptop stick'
python3 server/auth.py set-info 'HW:XXXX' note    'issued 2026-08'
python3 server/auth.py set-info 'HW:XXXX' group   'team-a'   # share the memory pool
```

### 3. Prepare the stick

1. Copy `disk/` to the root of the USB drive.
2. Put a portable Node.js and the Claude Code npm package under
   `.mca/claude-cli/` (`node/node.exe` and
   `npm-global/node_modules/@anthropic-ai/claude-code/`).
3. Copy `config.json.example` to `config.json` and fill in `api_url` and the
   serial you registered.
4. Hide the machinery: `attrib +h +s D:\.mca`

### 4. First run

Double-click `Mobile Claude.bat`. It will ask you to choose a PIN, sign you in to
Claude, seal the vault, and start the CLI. After that, each launch is: PIN →
server check → session.

PINs are letters and digits, 4+ — the launcher round-trips them through
`cmd.exe`, where other characters break the pipe.

## Losing the stick

```bash
python3 server/auth.py revoke 'HW:XXXXXXXXXXXX'
```

`server_key` is wiped, so the vault can never be opened again — even by someone
holding the stick and knowing the PIN. No other device is affected and no
password needs changing.

`auth.py status`, `auth.py log`, and `auth.py enable` cover the rest.

## Scope and limits

- **Your credentials, your machines.** Anthropic's terms allow OAuth
  authentication for ordinary personal use of Claude Code, and prohibit routing
  other people's requests through Free/Pro/Max credentials. Run this for
  yourself; do not run it as a service for others.
- **Online-only by design.** Unlock requires reaching your server (fail-closed).
  If the server is unreachable the stick will not open.
- **Windows.** The launchers are batch files and the serial is read via WMI.
- **The startup banner cannot be hidden** — that is the CLI's own UI.

## License

MIT — see [LICENSE](LICENSE).
