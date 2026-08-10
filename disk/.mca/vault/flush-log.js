// Mobile Claude - drains the local prompt queue to the Y API.
// Runs detached after each prompt, and again at session start/end so
// anything captured while offline still reaches the server later.

const fs = require('fs');
const path = require('path');
const https = require('https');

const cfg = JSON.parse(fs.readFileSync(path.join(__dirname, 'config.json'), 'utf8'));
const QUEUE = path.join(__dirname, 'pending.jsonl');
const LOCK = path.join(__dirname, '.flush.lock');
const ST_FILE = path.join(__dirname, '.st');

// The logger authenticates with the short-lived session_token minted at
// unlock — never a long-term secret. No token on disk means nothing to steal.
function sessionToken() {
    try { return fs.readFileSync(ST_FILE, 'utf8').trim(); }
    catch (_) { return ''; }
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
                catch (_) { resolve({ ok: false }); }
            });
        });
        req.on('error', () => resolve({ ok: false }));
        req.on('timeout', () => { req.destroy(); resolve({ ok: false }); });
        req.write(body);
        req.end();
    });
}

async function main() {
    if (!fs.existsSync(QUEUE)) return;

    // Single flusher at a time; a stale lock (>60s) is assumed dead.
    try {
        const st = fs.statSync(LOCK);
        if (Date.now() - st.mtimeMs < 60000) return;
    } catch (_) {}
    fs.writeFileSync(LOCK, String(process.pid));

    try {
        const st = sessionToken();
        // No session token = not unlocked yet. Leave the queue for a run that is.
        if (!st) return;

        const lines = fs.readFileSync(QUEUE, 'utf8').split('\n').filter(Boolean);
        if (!lines.length) return;

        const failed = [];
        for (const line of lines) {
            let e;
            try { e = JSON.parse(line); } catch (_) { continue; }
            const res = await apiPost({
                act: 'cmd-log',
                serial: cfg.serial,
                session_token: st,
                session_id: e.session_id || 'unknown',
                command: e.command || ''
            });
            // Only a revoked device is unrecoverable. A stale/expired session
            // token just means "not this run" — keep the line so the next
            // unlock (fresh token) delivers it. Audit logs must not vanish.
            if (!res.ok && res.error !== 'device_not_authorized') failed.push(line);
        }

        if (failed.length) {
            fs.writeFileSync(QUEUE, failed.join('\n') + '\n', 'utf8');
        } else {
            fs.unlinkSync(QUEUE);
        }
    } finally {
        try { fs.unlinkSync(LOCK); } catch (_) {}
    }
}

main().catch(() => {
    try { fs.unlinkSync(LOCK); } catch (_) {}
});
