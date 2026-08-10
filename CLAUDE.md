# Mobile Claude AI — notes for Claude

A portable Claude Code that lives on a USB stick. Credentials are sealed on the
stick under three factors and every launch is authorized by the owner's own
server, so a lost stick can be killed remotely.

Read `README.md` for the user-facing description. This file is about working on
the code.

## Shape of the repo

- `disk/` — what gets copied to the USB stick.
  - `*.bat` — the Windows launchers. `cmd.exe`, so **CRLF line endings and
    ASCII only** (LF silently mangles every line; non-ASCII breaks on CP950
    systems).
  - `*.command` — the macOS launchers, and the exact mirror image: **LF only**
    (CRLF makes `bash` choke on every line) and they must keep the executable
    bit. `.gitattributes` pins both conventions; don't undo it.
    They are thin wrappers — the real state machine is `.mca/vault/launch.sh`,
    so a fix lands in one place rather than four.
  - `.mca/vault/*.js` — plain Node, no dependencies, no build step. Run them
    directly with the bundled Node.
  - Platform-specific pieces are exactly two: the launcher and the serial probe
    (`get-serial.ps1` on Windows, `get-serial-mac.js` on macOS). Everything else
    is shared — keep it that way, and keep both probes answering in the same
    `HW:` / `VOL:` shape so key derivation stays platform-blind.
  - `.mca/workspace/CLAUDE.md` — instructions for the *portable assistant that
    runs from the stick*. Not this file; don't confuse the two.
- `server/` — deploy on the owner's own host.
  - `api.php` — the only endpoint the stick talks to.
  - `auth.py` — admin CLI (register / revoke / enable / status / set-info / log).
  - `schema.sql`, `config.example.php`.

## The security model — read before touching crypto

```
vault_key = PBKDF2(usb_serial | server_key | pin, salt=MobileClaude-Vault-v1, 150k)
```

Three independent factors, all required. Two properties hold the design up:

1. **The PIN is verified server-side.** The stick sends only
   `PBKDF2(pin, "mca-pin|"+serial, 200k)`; the server hashes that again before
   storing it, and refuses to return `server_key` unless it matches. This is
   what makes a stolen stick useless offline: without `server_key` there is
   nothing to brute-force the vault against. **Never** add a client-side PIN
   check that gates decryption locally — that would hand an attacker an offline
   oracle and undo the whole model.

2. **No long-term secret lives on the stick.** Auth is `serial + PIN`; a
   successful unlock mints a 12-hour session token used for every other call.
   Don't introduce a static API token on the disk.

Related invariants, each of which exists because it was got wrong once:

- **Changing `SALT` or the PIN-verifier salt invalidates every existing vault.**
  Treat both as frozen.
- **`change-pin` must stay atomic**: seal the new vault to `credentials.vault.new`
  *first*, then flip the server verifier, then `renameSync`. Reverse that order
  and a crash leaves the vault unopenable by either PIN.
- **`lock` never prompts.** It runs unattended (session exit, startup re-seal)
  with stdout redirected; a prompt there hangs the launcher invisibly, and a
  blind Enter burns a server lockout attempt.
- **Shred only after a successful seal.** If `lock` fails (offline), keep the
  plaintext — a token refreshed during the session would otherwise be lost.
- **The launcher is fail-closed.** Only `OK` proceeds; unknown or empty results
  must halt.
- **Warnings are printed, not encoded into the result code.** Following from the
  above: `unlock` once reported `OK_EXPIRING_6` when the refresh token had a week
  left. The launcher has no branch for it, so a well-meant reminder became a
  stick that refused to boot for that entire final week. `report()` carries
  control signals only.
- **A blanked credential is not a credential.** When a refresh is rejected,
  Claude Code empties the token fields but keeps `scopes` and
  `subscriptionType`, so the file still parses. Sealing it overwrites the last
  good token in the vault; serving it produces a stick that unlocks and then
  demands a login. Both paths go through `hasUsableTokens()` first.
- **PINs are `[A-Za-z0-9]{4,}`.** The launcher round-trips the PIN through
  `cmd.exe`, where `& | < > ^ % " ( )` and spaces corrupt the pipe. Validation
  lives in `validPin()`; don't relax it without changing how the PIN is passed.
- **Failed PIN attempts must feed `mca_bad_pin()`** from every path that checks
  a PIN (`verify` *and* `set-pin`), or that path becomes an unthrottled oracle.

## Rotating the update signing key

`MCA_UPDATE_SIGN_KEY` is the only trust root for updates — whoever holds it can
ship arbitrary code to every stick pinning its public half. Leaks happen (a
paste, a `grep` into a saved terminal session, a backup that turned out to be
readable), so rotation is a rehearsed procedure: `server/rotate-sign-key.php`.

**Server first, sticks second.** Flip `config.php` while a stick still pins the
old public key and that stick rejects every manifest you sign — including the
one that would deliver the new key. It fails closed, which is correct, but the
only way back is editing its `config.json` by hand.

Verify in three steps, because the middle one proves the rotation actually took:

1. old-key stick → `update.js --check` reports the signature **INVALID**
2. write the new public key into that stick's `config.json`
3. `update.js --check` reports **up to date**

`config.json` can never be shipped through the shared manifest when more than
one stick exists: it carries a per-device `serial`, so one pushed copy would
overwrite everyone else's.

Related: keep `config.php` backups **out of the web root**. A `.bak` suffix
stops PHP from parsing the file but not from serving it — the whole config,
every `define()` in plain text, one GET away.

## Conventions

- Node scripts take `--action=...` / `--drive=X`; results go to stdout, or to a
  file via `--result=` when the console is needed for a PIN prompt.
- Hooks (`log-prompt`, `digest`, `session-end`) must never block or fail the
  session: queue locally, ship in the background, always exit 0.
- Anything written to the stick during a session (credentials, session token,
  delivered secrets) must be removed by `lock` *and* by `cleanup`.
- Server responses are JSON `{ok: true|false, ...}`; the disk maps `error`
  strings to launcher labels, and anything unmapped is treated as failure.

## Testing

There is no test suite. Verify by hand against a real device record:

```
node disk/.mca/vault/vault.js --action=serial --drive=D   # omit --drive on macOS
printf 'PIN\n' | node disk/.mca/vault/vault.js --action=unlock --drive=D
node disk/.mca/vault/vault.js --action=cleanup --drive=D
php -l server/api.php
python3 -c "import ast;ast.parse(open('server/auth.py').read())"
bash -n disk/.mca/vault/launch.sh disk/*.command
```

Check `file disk/*.bat` still reports **CRLF**, and `disk/*.command` **LF**,
after editing a launcher.

`launch.sh` can be exercised without a stick: point `.mca/claude-cli-mac/node/bin/node`
and `.mca/claude-cli-mac/npm-global/bin/claude` at stub scripts that echo a
scripted result code, and drive it with a PIN on stdin. Every branch should be
walked — `OK`, `BAD_PIN`, `PIN_NOT_SET`, `NO_VAULT`, `EXPIRED`, `REVOKED`,
`NOT_REGISTERED`, `LOCKED_OUT`, `WRONG_DRIVE`, `SERVER_UNREACHABLE`, and an
unmapped code — and **only `OK` may reach the CLI**; everything else must exit
non-zero. A failed `lock` after login must never shred the fresh credential.

## Scope

This is a personal tool for its owner's own credentials on their own machines.
Anthropic's terms permit OAuth for ordinary personal use of Claude Code and
prohibit routing other people's requests through Free/Pro/Max credentials —
don't add features that turn this into a service for third parties.
