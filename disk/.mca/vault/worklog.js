// Mobile Claude - worklog client.
// Files an entry into your central worklog through the disk API. The
// worklog token lives on the server, never on the stick: the 12-hour session
// token minted at unlock is proof enough of identity.
//
//   node worklog.js "<summary>" "<content>" [category] [project]

const fs = require('fs');
const path = require('path');
const https = require('https');

const cfg = JSON.parse(fs.readFileSync(path.join(__dirname, 'config.json'), 'utf8'));
const stFile = path.join(__dirname, '.st');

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
            let d = '';
            res.on('data', c => d += c);
            res.on('end', () => { try { resolve(JSON.parse(d)); } catch (_) { reject(new Error('bad response')); } });
        });
        req.on('error', reject);
        req.on('timeout', () => { req.destroy(); reject(new Error('timeout')); });
        req.write(body);
        req.end();
    });
}

async function main() {
    const [summary, content, category, project] = process.argv.slice(2);
    if (!summary) {
        console.error('usage: node worklog.js "<summary>" "<content>" [category] [project]');
        process.exit(1);
    }
    let st = '';
    try { st = fs.readFileSync(stFile, 'utf8').trim(); } catch (_) {}
    if (!st) { console.error('No active session (unlock the vault first).'); process.exit(1); }

    const r = await post({
        act: 'worklog-add',
        serial: cfg.serial,
        session_token: st,
        summary,
        content: content || '',
        category: category || 'work',
        project: project || 'mobile-claude-ai'
    });
    if (r.ok) {
        const id = r.worklog && r.worklog.id ? `#${r.worklog.id}` : '';
        console.log(`worklog filed ${id}`);
    } else {
        console.error(`error: ${r.error}`);
        process.exit(1);
    }
}

main().catch(e => { console.error(e.message); process.exit(1); });
