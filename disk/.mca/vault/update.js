// Mobile Claude - self-update.
// Fetches a signed manifest of the vault scripts and replaces any file whose
// hash differs. The signature is verified against a public key pinned in
// config.json, so a compromised server cannot push code to the stick: without
// the private key it cannot produce a manifest this disk will accept.
//
// Run with --check to only report, or --apply to install.

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const https = require('https');

const cfg = JSON.parse(fs.readFileSync(path.join(__dirname, 'config.json'), 'utf8'));
const apply = process.argv.includes('--apply');

function post(fields) {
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
            let d = '';
            res.on('data', c => d += c);
            res.on('end', () => { try { resolve(JSON.parse(d)); } catch (_) { resolve({ ok: false, error: 'bad_response' }); } });
        });
        req.on('error', () => resolve({ ok: false, error: 'server_unreachable' }));
        req.on('timeout', () => { req.destroy(); resolve({ ok: false, error: 'server_unreachable' }); });
        req.write(body);
        req.end();
    });
}

// Ed25519 over the canonical JSON of the file->hash map.
function verifyManifest(files, sigB64) {
    if (!cfg.update_pubkey) return false;
    if (!sigB64) return false;
    const canon = JSON.stringify(files);
    const der = Buffer.concat([
        Buffer.from('302a300506032b6570032100', 'hex'),   // SPKI prefix for Ed25519
        Buffer.from(cfg.update_pubkey, 'hex')
    ]);
    const key = crypto.createPublicKey({ key: der, format: 'der', type: 'spki' });
    try {
        return crypto.verify(null, Buffer.from(canon, 'utf8'), key, Buffer.from(sigB64, 'base64'));
    } catch (_) {
        return false;
    }
}

function localHash(file) {
    try { return crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex'); }
    catch (_) { return null; }
}

async function main() {
    const m = await post({ act: 'manifest' });
    if (!m.ok) { console.log(`  [!] Update check skipped (${m.error}).`); return; }

    if (!verifyManifest(m.files, m.sig)) {
        // Refuse rather than trust: an unsigned or mis-signed manifest is
        // exactly what a hijacked server would send.
        console.log('  [X] Update manifest signature INVALID — refusing to update.');
        return;
    }

    const stale = [];
    for (const [rel, hash] of Object.entries(m.files)) {
        const dest = path.resolve(__dirname, rel);
        // Never write outside the vault directory.
        if (!dest.startsWith(path.resolve(__dirname) + path.sep)) continue;
        if (localHash(dest) !== hash) stale.push({ rel, dest, hash });
    }

    if (!stale.length) { console.log('  [OK] Vault scripts are up to date.'); return; }

    console.log(`  [!] ${stale.length} update(s) available: ${stale.map(s => s.rel).join(', ')}`);
    if (!apply) { console.log('      Run "Update.bat" to install.'); return; }

    let done = 0;
    for (const s of stale) {
        const r = await post({ act: 'file', path: s.rel });
        if (!r.ok || typeof r.content !== 'string') continue;
        const buf = Buffer.from(r.content, 'base64');
        // Trust nothing that doesn't hash to the signed value.
        if (crypto.createHash('sha256').update(buf).digest('hex') !== s.hash) {
            console.log(`  [X] ${s.rel}: hash mismatch, skipped.`);
            continue;
        }
        const tmp = s.dest + '.new';
        fs.mkdirSync(path.dirname(s.dest), { recursive: true });
        fs.writeFileSync(tmp, buf);
        fs.renameSync(tmp, s.dest);
        done++;
        console.log(`  [OK] updated ${s.rel}`);
    }
    console.log(`  [OK] ${done}/${stale.length} file(s) updated.`);
}

main().catch(() => {}).then(() => process.exit(0));
