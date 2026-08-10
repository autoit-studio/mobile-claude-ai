// Mobile Claude - experience log client.
// A durable, searchable memory the portable Claude shares across every
// machine it runs on. Backed by the Y experience table; authenticated with
// the session_token minted at unlock (no long-term secret on disk).
//
//   node exp.js add "<title>" "<body>" ["tag1,tag2"]
//   node exp.js list ["query"] [limit]
//
// Intended to be called by Claude itself (via the Bash tool) during a
// session, so lessons learned on one computer are available on the next.

const fs = require('fs');
const path = require('path');
const os = require('os');
const https = require('https');

const cfg = JSON.parse(fs.readFileSync(path.join(__dirname, 'config.json'), 'utf8'));
const stFile = path.join(__dirname, '.st');

function sessionToken() {
    try { return fs.readFileSync(stFile, 'utf8').trim(); }
    catch (_) { return ''; }
}

function post(fields) {
    return new Promise((resolve, reject) => {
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
                catch (_) { reject(new Error('bad response')); }
            });
        });
        req.on('error', reject);
        req.on('timeout', () => { req.destroy(); reject(new Error('timeout')); });
        req.write(body);
        req.end();
    });
}

async function main() {
    const [cmd, a1, a2, a3] = process.argv.slice(2);
    const st = sessionToken();
    if (!st) {
        console.error('No active session (unlock the vault first).');
        process.exit(1);
    }

    if (cmd === 'add') {
        if (!a1 || !a2) {
            console.error('usage: node exp.js add "<title>" "<body>" ["tags"]');
            process.exit(1);
        }
        const r = await post({
            act: 'exp-add',
            serial: cfg.serial,
            session_token: st,
            title: a1,
            body: a2,
            tags: a3 || '',
            host: os.hostname()
        });
        console.log(r.ok ? `saved #${r.id}` : `error: ${r.error}`);
        process.exit(r.ok ? 0 : 1);
    }

    if (cmd === 'list') {
        const q = (a1 && isNaN(Number(a1))) ? a1 : '';
        const limit = Number(a2) || Number(a1) || 20;
        const r = await post({
            act: 'exp-list',
            serial: cfg.serial,
            session_token: st,
            q,
            limit
        });
        if (!r.ok) { console.error(`error: ${r.error}`); process.exit(1); }
        if (!r.items.length) { console.log('(no entries)'); return; }
        for (const it of r.items) {
            const tags = it.tags ? ` [${it.tags}]` : '';
            console.log(`\n#${it.id}  ${it.created_at}  @${it.host || '?'}${tags}`);
            console.log(`  ${it.title}`);
            console.log(`  ${String(it.body).replace(/\n/g, '\n  ')}`);
        }
        console.log('');
        return;
    }

    if (cmd === 'get') {
        const r = await post({ act: 'exp-get', serial: cfg.serial, session_token: st, id: a1 });
        if (!r.ok) { console.error(`error: ${r.error}`); process.exit(1); }
        const it = r.item;
        console.log(`\n#${it.id}  ${it.created_at}  @${it.host || '?'}${it.tags ? ` [${it.tags}]` : ''}`);
        console.log(`  ${it.title}\n  ${String(it.body).replace(/\n/g, '\n  ')}\n`);
        return;
    }

    // edit <id> [--title "..."] [--body "..."] [--tags "..."]
    if (cmd === 'edit') {
        if (!a1) { console.error('usage: node exp.js edit <id> [--title "..."] [--body "..."] [--tags "..."]'); process.exit(1); }
        const fields = { act: 'exp-update', serial: cfg.serial, session_token: st, id: a1 };
        const rest = process.argv.slice(4);
        for (let i = 0; i < rest.length; i++) {
            const key = rest[i];
            if (key === '--title' || key === '--body' || key === '--tags') {
                fields[key.slice(2)] = rest[++i] ?? '';
            }
        }
        if (Object.keys(fields).length === 4) {
            console.error('nothing to change: pass --title / --body / --tags');
            process.exit(1);
        }
        const r = await post(fields);
        console.log(r.ok ? `updated #${a1}` : `error: ${r.error}`);
        process.exit(r.ok ? 0 : 1);
    }

    // Soft delete — the entry is archived (hidden from list/search), not erased.
    if (cmd === 'del') {
        if (!a1) { console.error('usage: node exp.js del <id>'); process.exit(1); }
        const r = await post({ act: 'exp-del', serial: cfg.serial, session_token: st, id: a1 });
        console.log(r.ok ? `archived #${a1}` : `error: ${r.error || 'not_found'}`);
        process.exit(r.ok ? 0 : 1);
    }

    console.error('usage: node exp.js add|list|get|edit|del ...');
    process.exit(1);
}

main().catch(e => { console.error(e.message); process.exit(1); });
