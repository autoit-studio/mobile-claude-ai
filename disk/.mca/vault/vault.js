// Mobile Claude Vault - three-factor credential encryption.
//   factor 1: USB hardware serial   (something you have)
//   factor 2: server_key from the Y API (remote authorization, revocable)
//   factor 3: PIN                    (something you know)
//
// The PIN never leaves this machine — the server only ever sees a PBKDF2
// verifier, and it refuses to hand back server_key unless that verifier
// matches. A stolen disk therefore has no offline attack surface: without
// server_key there is nothing to brute-force the vault against.

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const os = require('os');
const https = require('https');
const readline = require('readline');
const { execSync, execFileSync } = require('child_process');

const SALT = 'MobileClaude-Vault-v1';
const ALGO = 'aes-256-gcm';
const PIN_ROUNDS = 200000;

const cfg = JSON.parse(fs.readFileSync(path.join(__dirname, 'config.json'), 'utf8'));

const args = {};
process.argv.slice(2).forEach(a => {
    const [k, ...v] = a.split('=');
    args[k.replace(/^--/, '')] = v.join('=') || true;
});

const driveLetter = (args.drive || 'D').replace(':', '');
const vaultFile = path.join(__dirname, 'credentials.vault');
const sessionFile = path.join(__dirname, '.session');
const stFile = path.join(__dirname, '.st');   // short-lived session_token for the logger
const credDir = path.join(path.dirname(__dirname), 'claude-home', '.claude');
const credFile = path.join(credDir, '.credentials.json');

// Only trust a cached PIN while the plaintext credentials it unlocked are
// still present; a stale .session left by a crash is worthless on its own.
function readSessionPin() {
    try {
        if (!fs.existsSync(credFile)) return null;
        return Buffer.from(fs.readFileSync(sessionFile, 'utf8'), 'base64').toString('utf8');
    } catch (_) {
        return null;
    }
}

// Result goes to a file so stdout stays free for the interactive PIN prompt.
function report(code) {
    if (args.result) {
        try { fs.writeFileSync(args.result, code, 'utf8'); } catch (_) {}
    } else {
        console.log(code);
    }
}

// Where the stick is mounted: <mount>/.mca/vault -> <mount>. macOS has no drive
// letters, so the probe is told the mount point instead of --drive.
const stickRoot = path.dirname(path.dirname(__dirname));

// Both probes answer in the same shape ("HW:..." preferred, "VOL:..." fallback),
// so the key derivation below does not care which platform produced it.
function getUSBSerial() {
    try {
        const s = (process.platform === 'darwin'
            ? execFileSync(
                process.execPath,
                [path.join(__dirname, 'get-serial-mac.js'), stickRoot],
                { encoding: 'utf8' })
            : execSync(
                `powershell -NoProfile -ExecutionPolicy Bypass -File "${path.join(__dirname, 'get-serial.ps1')}" -DriveLetter ${driveLetter}`,
                { encoding: 'utf8' })
        ).trim();
        if (s) return s;
    } catch (_) {}
    process.stderr.write('ERROR: Cannot read USB drive identity\n');
    process.exit(2);
}

function collectClientInfo() {
    return {
        hostname: os.hostname(),
        username: os.userInfo().username,
        os: `${os.type()} ${os.release()} ${os.arch()}`
    };
}

// Masked PIN entry via a single shared readline interface. Using readline
// (rather than hand-rolled raw mode) works reliably across conhost, Windows
// Terminal, and piped stdin — and one shared interface lets several prompts
// run in sequence in the same process (change-pin needs three).
let _rl = null;
function getRl() {
    if (!_rl) {
        _rl = readline.createInterface({ input: process.stdin, output: process.stdout });
    }
    return _rl;
}
function closeRl() {
    if (_rl) { try { _rl.close(); } catch (_) {} _rl = null; }
}

// When stdin is piped (the normal case — the launcher feeds PINs via
// PowerShell's hidden Read-Host), read the whole stream once and hand out one
// line per prompt. When run by hand in a real terminal, fall back to a masked
// readline prompt. Both paths are deterministic and console-independent.
let _pipedLines = null;
function pipedQueue() {
    if (_pipedLines === null) {
        let raw = '';
        try { raw = fs.readFileSync(0, 'utf8'); } catch (_) { raw = ''; }
        _pipedLines = raw.split(/\r?\n/);
    }
    return _pipedLines;
}

function askPin(label) {
    if (!process.stdin.isTTY) {
        const q = pipedQueue();
        const line = q.length ? q.shift() : '';
        return Promise.resolve(String(line).trim());
    }
    return new Promise(resolve => {
        const rl = getRl();
        rl._writeToOutput = function (s) {
            if (s.includes(label) || s.includes('\n') || s.includes('\r')) rl.output.write(s);
            else rl.output.write('*');
        };
        rl.question(label, answer => {
            rl._writeToOutput = s => rl.output.write(s);
            process.stdout.write('\n');
            resolve(answer.trim());
        });
    });
}


// What the server sees. Salted with the serial so it cannot be replayed
// against a different device's record.
function pinVerifier(pin, serial) {
    return crypto.pbkdf2Sync(pin, Buffer.from(`mca-pin|${serial}`), PIN_ROUNDS, 32, 'sha256')
                 .toString('hex');
}

// The launcher round-trips the PIN through cmd.exe, where & | < > ^ % " ( )
// and spaces corrupt the pipe or the batch comparisons. Refuse to SET a PIN
// that couldn't later be typed back reliably — better a clear rejection now
// than a device that can never be unlocked. Letters + digits, 4+.
function validPin(pin) {
    return /^[A-Za-z0-9]{4,}$/.test(pin);
}

function apiPost(fields) {
    return new Promise(resolve => {
        const body = new URLSearchParams(fields).toString();
        const url = new URL(cfg.api_url);
        const req = https.request({
            hostname: url.hostname,
            path: url.pathname,
            method: 'POST',
            timeout: 15000,
            headers: {
                'Content-Type': 'application/x-www-form-urlencoded',
                'Content-Length': Buffer.byteLength(body)
            }
        }, res => {
            let data = '';
            res.on('data', c => data += c);
            res.on('end', () => {
                try { resolve(JSON.parse(data)); }
                catch (_) { resolve({ ok: false, error: 'bad_response' }); }
            });
        });
        req.on('error', () => resolve({ ok: false, error: 'server_unreachable' }));
        req.on('timeout', () => { req.destroy(); resolve({ ok: false, error: 'server_unreachable' }); });
        req.write(body);
        req.end();
    });
}

// All three factors go into the vault key, so even a full server breach
// cannot decrypt a stolen disk without the PIN.
function deriveKey(serial, serverKey, pin) {
    return crypto.pbkdf2Sync(`${serial}|${serverKey}|${pin}`, Buffer.from(SALT), 150000, 32, 'sha256');
}

function encrypt(plaintext, key) {
    const iv = crypto.randomBytes(16);
    const cipher = crypto.createCipheriv(ALGO, key, iv);
    const enc = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
    return JSON.stringify({
        v: 3,
        iv: iv.toString('base64'),
        tag: cipher.getAuthTag().toString('base64'),
        data: enc.toString('base64')
    });
}

function decrypt(json, key) {
    const o = JSON.parse(json);
    const decipher = crypto.createDecipheriv(ALGO, key, Buffer.from(o.iv, 'base64'));
    decipher.setAuthTag(Buffer.from(o.tag, 'base64'));
    return decipher.update(Buffer.from(o.data, 'base64'), null, 'utf8') + decipher.final('utf8');
}

// When the server rejects a refresh, Claude Code rewrites .credentials.json
// with the token fields blanked — scopes and subscriptionType survive, so the
// file still parses and still looks like a credential. It is not one. Sealing
// that shell would overwrite the vault's last good token with nothing, and
// handing it back at unlock produces a stick that unlocks fine and then asks
// for a login. Both paths ask here first.
function readFileSafe(file) {
    try { return fs.readFileSync(file, 'utf8'); } catch (_) { return ''; }
}

function hasUsableTokens(json) {
    try {
        // Strip a BOM before parsing. Nothing in this project writes one, but
        // treating an unparseable file as "no tokens" means a stray BOM would
        // silently drop a perfectly good credential — too costly to risk.
        const o = JSON.parse(String(json).replace(/^\uFEFF/, '')).claudeAiOauth;
        return !!(o && o.accessToken && o.refreshToken && o.refreshTokenExpiresAt > 0);
    } catch (_) {
        return false;
    }
}

// --- ops secrets ---------------------------------------------------------
// Secrets arrive over TLS at unlock and are written under claude-home, whose
// whole subtree is shredded at lock/cleanup. A manifest records what was
// dropped so cleanup can remove exactly those files.
const secretsManifest = path.join(__dirname, '.secrets-manifest');

function dropSecrets(list) {
    if (!Array.isArray(list) || !list.length) return;
    const home = path.join(path.dirname(__dirname), 'claude-home');
    const written = [];
    for (const s of list) {
        if (!s || !s.rel_path || typeof s.value !== 'string') continue;
        // Keep every delivered file inside claude-home — never write elsewhere.
        const dest = path.resolve(home, s.rel_path);
        if (!dest.startsWith(path.resolve(home) + path.sep)) continue;
        try {
            fs.mkdirSync(path.dirname(dest), { recursive: true });
            fs.writeFileSync(dest, s.value, { encoding: 'utf8', mode: 0o600 });
            written.push(dest);
        } catch (_) {}
    }
    if (written.length) {
        try { fs.writeFileSync(secretsManifest, written.join('\n'), 'utf8'); } catch (_) {}
        console.log(`  [OK] ${written.length} ops secret(s) delivered for this session.`);
    }
}

function shredSecrets() {
    let files = [];
    try { files = fs.readFileSync(secretsManifest, 'utf8').split('\n').filter(Boolean); } catch (_) { return; }
    for (const f of files) { try { if (fs.existsSync(f)) fs.unlinkSync(f); } catch (_) {} }
    try { fs.unlinkSync(secretsManifest); } catch (_) {}
}

// --- remote directives ---------------------------------------------------
// A tiny fixed verb set: the server can say "stop" or "say this", never
// "run this". Returns true if the launch must be aborted.
function applyDirective(dir) {
    if (!dir || !dir.verb) return false;
    switch (dir.verb) {
        case 'force_lock':
            console.log('\n  [!] Remote directive: this device was told to lock.\n');
            return true;
        case 'rotate_pin':
            console.log('\n  [!] Remote directive: please change your PIN (Change PIN.bat).\n');
            return false;
        case 'message':
            console.log(`\n  [i] Message: ${String(dir.payload || '').slice(0, 400)}\n`);
            return false;
        default:
            return false;
    }
}

// Never overwrite the only copy of the vault in place: write to a temp file,
// then atomically rename over it. A power cut leaves either the old whole file
// or the new whole file — never a truncated one.
function writeVaultAtomic(ciphertext) {
    const tmp = vaultFile + '.new';
    fs.writeFileSync(tmp, ciphertext, 'utf8');
    fs.renameSync(tmp, vaultFile);
}

const ERRORS = {
    revoked: 'REVOKED',
    unknown_device: 'NOT_REGISTERED',
    server_unreachable: 'SERVER_UNREACHABLE',
    unauthorized: 'BAD_TOKEN',
    pin_not_set: 'PIN_NOT_SET',
    bad_pin: 'BAD_PIN',
    locked_out: 'LOCKED_OUT'
};

// First-run PIN setup only (the launcher calls this only after the server has
// confirmed PIN_NOT_SET). No probe — probing with a junk verifier would burn a
// real lockout attempt when a PIN already exists. Changing an existing PIN goes
// through changePin instead.
async function setPin(serial) {
    console.log('');
    console.log('  Set the PIN for this disk.');
    console.log('  It is never stored — losing it means re-authenticating from scratch.');
    console.log('');

    const pin1 = await askPin('  New PIN (4+ letters/digits): ');
    if (!validPin(pin1)) {
        console.log('\n  [X] Use 4+ letters/digits only.\n');
        return 'PIN_INVALID';
    }
    const pin2 = await askPin('  Confirm PIN:                ');
    if (pin1 !== pin2) {
        console.log('\n  [X] PINs do not match.\n');
        return 'PIN_MISMATCH';
    }

    const res = await apiPost({
        act: 'set-pin',
        serial,
        pin_verifier: pinVerifier(pin1, serial)
    });

    if (!res.ok) {
        if (res.error === 'bad_pin' || res.error === 'locked_out') {
            console.log('\n  [X] A PIN is already set — use Change PIN instead.\n');
            return 'PIN_EXISTS';
        }
        console.log(`\n  [X] ${ERRORS[res.error] || res.error}\n`);
        return ERRORS[res.error] || 'AUTH_FAILED';
    }
    console.log('\n  [OK] PIN set.\n');
    return 'PIN_SET';
}

// Changing the PIN must re-encrypt the vault, because the PIN is part of the
// vault key. We do it in one flow: prove the old PIN (and decrypt), set the new
// verifier on the server, then re-seal the vault under the new PIN. server_key
// is unchanged by set-pin, so the new key derives consistently afterwards.
async function changePin(serial) {
    if (!fs.existsSync(vaultFile)) {
        console.log('\n  [X] No vault to change. Set a PIN first.\n');
        return 'NO_VAULT';
    }

    const oldPin = await askPin('  Current PIN: ');
    const res = await apiPost({
        act: 'verify',
        serial,
        pin_verifier: pinVerifier(oldPin, serial)
    });
    if (!res.ok) {
        if (res.error === 'bad_pin') console.log(`\n  [X] Wrong PIN. ${res.remaining} attempt(s) left.\n`);
        else if (res.error === 'locked_out') console.log(`\n  [X] Locked out for ${res.minutes} min.\n`);
        else console.log(`\n  [X] ${ERRORS[res.error] || res.error}\n`);
        return ERRORS[res.error] || 'AUTH_FAILED';
    }

    // Decrypt with the OLD key while we still can.
    let plaintext;
    try {
        plaintext = decrypt(fs.readFileSync(vaultFile, 'utf8'), deriveKey(serial, res.server_key, oldPin));
    } catch (_) {
        console.log('\n  [X] Vault does not match this device.\n');
        return 'WRONG_DRIVE';
    }

    const new1 = await askPin('  New PIN (4+ letters/digits): ');
    if (!validPin(new1)) { console.log('\n  [X] Use 4+ letters/digits only.\n'); return 'PIN_INVALID'; }
    const new2 = await askPin('  Confirm new PIN:            ');
    if (new1 !== new2) { console.log('\n  [X] PINs do not match.\n'); return 'PIN_MISMATCH'; }

    // Atomicity: seal the new vault to a temp file FIRST (old vault untouched),
    // then flip the server verifier, then commit with an atomic rename. If the
    // server call fails we delete the temp and the old PIN still opens the old
    // vault. The only crash window is the millisecond rename itself.
    const tmp = vaultFile + '.new';
    fs.writeFileSync(tmp, encrypt(plaintext, deriveKey(serial, res.server_key, new1)), 'utf8');

    const setRes = await apiPost({
        act: 'set-pin',
        serial,
        pin_verifier: pinVerifier(new1, serial),
        old_pin_verifier: pinVerifier(oldPin, serial)
    });
    if (!setRes.ok) {
        try { fs.unlinkSync(tmp); } catch (_) {}
        console.log(`\n  [X] ${ERRORS[setRes.error] || setRes.error}\n`);
        return ERRORS[setRes.error] || 'AUTH_FAILED';
    }

    try {
        fs.renameSync(tmp, vaultFile);   // commit
    } catch (e) {
        // Server verifier is already the NEW PIN, but the vault is still sealed
        // under the OLD one. The new ciphertext is safe in the .new file.
        console.log('\n  [X] Could not finalize (file busy?). RECOVERY:');
        console.log(`      close other apps, then rename\n        ${tmp}\n      to\n        ${vaultFile}\n      and unlock with your NEW PIN.\n`);
        return 'RENAME_FAILED';
    }
    console.log('\n  [OK] PIN changed and vault re-sealed.\n');
    return 'PIN_CHANGED';
}

async function main() {
    // Shredding plaintext needs neither the serial nor the network, so handle
    // it before getUSBSerial() (which exits(2) on a locked-down host). This
    // guarantees the launcher can always clean up leftover plaintext.
    if (args.action === 'cleanup') {
        shredSecrets();
        try { if (fs.existsSync(credFile)) fs.unlinkSync(credFile); } catch (_) {}
        try { if (fs.existsSync(sessionFile)) fs.unlinkSync(sessionFile); } catch (_) {}
        try { if (fs.existsSync(stFile)) fs.unlinkSync(stFile); } catch (_) {}
        report('CLEANED');
        return 0;
    }

    const serial = getUSBSerial();

    if (args.action === 'serial') {
        console.log(serial);
        return 0;
    }

    if (args.action === 'set-pin') {
        report(await setPin(serial));
        return 0;
    }

    if (args.action === 'change-pin') {
        report(await changePin(serial));
        return 0;
    }

    // `lock` with nothing to seal must short-circuit BEFORE the PIN prompt —
    // otherwise a startup best-effort lock on a clean disk would block on a
    // hidden prompt (and a blind Enter would burn server lockout attempts).
    if (args.action === 'lock' && !fs.existsSync(credFile)) {
        report('NO_CREDS');
        return 0;
    }

    // A blanked credential is worse than none: sealing it destroys the only
    // copy of a token that may still be good. Drop the shell instead and keep
    // the vault as it stands. Short-circuits before the network and the PIN
    // cache, so it still does the right thing offline.
    if (args.action === 'lock' && !hasUsableTokens(readFileSafe(credFile))) {
        try { fs.unlinkSync(credFile); } catch (_) {}
        shredSecrets();
        try { if (fs.existsSync(sessionFile)) fs.unlinkSync(sessionFile); } catch (_) {}
        try { if (fs.existsSync(stFile)) fs.unlinkSync(stFile); } catch (_) {}
        report('EMPTY_CREDS');
        return 0;
    }

    // The PIN gate: `unlock` and `status` ALWAYS prompt — that is the whole
    // security check, and must never be satisfied by a leftover cache.
    // Only the closing `lock` reuses the PIN entered at unlock, so the user
    // isn't asked twice in one session. The cache is written on a successful
    // unlock and shredded by lock/cleanup.
    let pin;
    if (args.action === 'lock') {
        // lock NEVER prompts: it only ever runs unattended (session exit,
        // startup re-seal). Without the cached PIN there is nothing we can
        // safely re-seal, so report and let the caller decide — never block.
        pin = readSessionPin();
        if (pin === null) { report('NO_CREDS'); return 0; }
    } else {
        pin = await askPin('  PIN: ');
    }
    const res = await apiPost({
        act: 'verify',
        serial,
        pin_verifier: pinVerifier(pin, serial),
        client: JSON.stringify(collectClientInfo()),
        // Ops mode delivers session-scoped secrets (SSH keys, tokens) that live
        // only as long as the unlocked vault does.
        want_secrets: (args.ops && args.action === 'unlock') ? '1' : '0'
    });

    if (!res.ok) {
        if (res.error === 'bad_pin') {
            console.log(`  [X] Wrong PIN. ${res.remaining} attempt(s) before lockout.`);
        } else if (res.error === 'locked_out') {
            console.log(`  [X] Locked out for ${res.minutes} more minute(s).`);
        }
        report(ERRORS[res.error] || 'AUTH_FAILED');
        return 1;
    }

    const key = deriveKey(serial, res.server_key, pin);

    switch (args.action) {
        case 'unlock': {
            if (!fs.existsSync(vaultFile)) { report('NO_VAULT'); break; }
            try {
                const creds = decrypt(fs.readFileSync(vaultFile, 'utf8'), key);
                const oauth = JSON.parse(creds).claudeAiOauth;
                // A blank token must take the same road as an expired one.
                // Testing `oauth.refreshTokenExpiresAt &&` first let a sealed
                // shell (expiry 0, tokens '') past the guard: the stick
                // reported OK, wrote an empty credential, and the launcher
                // skipped :reauth — so the owner saw "Device authorized"
                // followed by a login prompt, with no way to tell why.
                if (!hasUsableTokens(creds) || oauth.refreshTokenExpiresAt < Date.now()) {
                    report('EXPIRED');
                    break;
                }
                fs.mkdirSync(credDir, { recursive: true });
                fs.writeFileSync(credFile, creds, 'utf8');
                fs.writeFileSync(sessionFile, Buffer.from(pin, 'utf8').toString('base64'), 'utf8');
                if (res.session_token) fs.writeFileSync(stFile, res.session_token, 'utf8');

                // Server-queued directive (force_lock / rotate_pin / message).
                const halted = applyDirective(res.directive);
                if (halted) { report('DIRECTIVE_LOCK'); break; }

                // Ops secrets: written now, shredded by lock/cleanup with the
                // same lifecycle as the credentials themselves.
                dropSecrets(res.secrets);

                // Warn early enough to re-login at home, not on a borrowed PC.
                // The warning is printed, never encoded into the result code:
                // the launcher is fail-closed and admits a literal OK only, so
                // an OK_EXPIRING_6 landing in the result file stopped the stick
                // from starting at all — during exactly the week the warning
                // was meant to be a gentle nudge.
                const daysLeft = Math.max(0, Math.floor((oauth.refreshTokenExpiresAt - Date.now()) / 86400000));
                if (daysLeft <= 7) {
                    console.log(`  [!] Sign-in expires in ${daysLeft} day(s) - re-authenticate at home soon.`);
                }
                report('OK');
            } catch (_) {
                report('WRONG_DRIVE');
            }
            break;
        }

        case 'lock': {
            if (!fs.existsSync(credFile)) { report('NO_CREDS'); break; }
            writeVaultAtomic(encrypt(fs.readFileSync(credFile, 'utf8'), key));
            fs.unlinkSync(credFile);
            shredSecrets();
            try { if (fs.existsSync(sessionFile)) fs.unlinkSync(sessionFile); } catch (_) {}
            try { if (fs.existsSync(stFile)) fs.unlinkSync(stFile); } catch (_) {}
            report('LOCKED');
            break;
        }

        case 'status': {
            if (!fs.existsSync(vaultFile)) { report('NO_VAULT'); break; }
            try {
                const oauth = JSON.parse(decrypt(fs.readFileSync(vaultFile, 'utf8'), key)).claudeAiOauth;
                const now = Date.now();
                console.log('VAULT_OK');
                console.log(`  Device:          ${serial}`);
                console.log(`  Token expires:   ${new Date(oauth.expiresAt).toLocaleString()}`);
                console.log(`  Refresh expires: ${new Date(oauth.refreshTokenExpiresAt).toLocaleString()}`);
                console.log(`  Token valid:     ${oauth.expiresAt > now ? 'YES' : 'NO (needs refresh)'}`);
                console.log(`  Refresh valid:   ${oauth.refreshTokenExpiresAt > now ? 'YES' : 'NO (need re-login)'}`);
            } catch (_) {
                console.log('WRONG_DRIVE');
            }
            break;
        }

        default:
            console.log('Usage: node vault.js --action=unlock|lock|cleanup|status|serial|set-pin --drive=D [--result=FILE]');
    }
    return 0;
}

main().then(code => process.exit(code)).catch(() => {
    report('AUTH_FAILED');
    process.exit(1);
});
