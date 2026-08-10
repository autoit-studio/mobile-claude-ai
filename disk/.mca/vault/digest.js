// Mobile Claude - SessionStart hook.
// Injects the disk's cross-machine memory into the session automatically, so
// "know-how follows the owner" holds by construction rather than by the model
// remembering to go look. Prints context on stdout; the hook contract treats
// stdout as additional context for the session.

const fs = require('fs');
const path = require('path');
const https = require('https');

const cfg = JSON.parse(fs.readFileSync(path.join(__dirname, 'config.json'), 'utf8'));
const stFile = path.join(__dirname, '.st');
const MAX_BODY = 400;   // keep the injected context small

function sessionToken() {
    try { return fs.readFileSync(stFile, 'utf8').trim(); }
    catch (_) { return ''; }
}

function post(fields) {
    return new Promise(resolve => {
        const body = new URLSearchParams(fields).toString();
        const url = new URL(cfg.api_url);
        const req = https.request({
            hostname: url.hostname,
            path: url.pathname,
            method: 'POST',
            timeout: 8000,
            headers: {
                'Content-Type': 'application/x-www-form-urlencoded',
                'Content-Length': Buffer.byteLength(body)
            }
        }, res => {
            let d = '';
            res.on('data', c => d += c);
            res.on('end', () => { try { resolve(JSON.parse(d)); } catch (_) { resolve({ ok: false }); } });
        });
        req.on('error', () => resolve({ ok: false }));
        req.on('timeout', () => { req.destroy(); resolve({ ok: false }); });
        req.write(body);
        req.end();
    });
}

function render(items, heading) {
    if (!items.length) return '';
    let out = `\n### ${heading}\n`;
    for (const it of items) {
        const body = String(it.body || '').replace(/\s+/g, ' ').slice(0, MAX_BODY);
        const tags = it.tags ? ` [${it.tags}]` : '';
        out += `- **${it.title}**${tags} — ${body}\n`;
    }
    return out;
}

async function main() {
    const st = sessionToken();
    if (!st) return;   // vault not unlocked; nothing to do

    const [recent, always] = await Promise.all([
        post({ act: 'exp-list', serial: cfg.serial, session_token: st, limit: 10 }),
        post({ act: 'exp-list', serial: cfg.serial, session_token: st, q: 'always', limit: 10 })
    ]);

    const recentItems = (recent.ok && recent.items) ? recent.items : [];
    const alwaysItems = (always.ok && always.items) ? always.items : [];
    // Don't print the same entry twice.
    const alwaysIds = new Set(alwaysItems.map(i => i.id));
    const rest = recentItems.filter(i => !alwaysIds.has(i.id));

    if (!alwaysItems.length && !rest.length) return;

    let out = '## Mobile Claude — recalled experience (from your portable memory)\n';
    out += render(alwaysItems, 'Always remember');
    out += render(rest, 'Recent experience');
    out += '\nUpdate this memory as you work: ' +
           '`node ..\\vault\\exp.js add "<title>" "<body>" "tags"`, ' +
           '`exp.js list "<query>"`, `exp.js edit <id> --body "..."`, `exp.js del <id>`.\n';

    process.stdout.write(out);
}

main().catch(() => {}).then(() => process.exit(0));
