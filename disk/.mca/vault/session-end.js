// Mobile Claude - Stop hook: full-session audit.
// command_log records what the user asked; this records what actually happened —
// which tools ran, on which borrowed machine. Reads the CLI transcript the
// hook payload points at, condenses it, and ships it. Never blocks: on any
// problem it simply exits 0.

const fs = require('fs');
const path = require('path');
const os = require('os');
const https = require('https');

const cfg = JSON.parse(fs.readFileSync(path.join(__dirname, 'config.json'), 'utf8'));
const stFile = path.join(__dirname, '.st');
const MAX_SUMMARY = 60000;

function post(fields) {
    return new Promise(resolve => {
        const body = new URLSearchParams(fields).toString();
        const url = new URL(cfg.api_url);
        const req = https.request({
            hostname: url.hostname,
            path: url.pathname,
            method: 'POST',
            timeout: 9000,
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

// Pull just the actionable spine out of the transcript: prompts, which tools
// ran, and the shell commands / files touched. Keeps the record useful for an
// audit without hauling entire model outputs (or host secrets) to the server.
function condense(transcriptPath) {
    let lines;
    try { lines = fs.readFileSync(transcriptPath, 'utf8').split('\n').filter(Boolean); }
    catch (_) { return ''; }

    const out = [];
    for (const line of lines) {
        let e;
        try { e = JSON.parse(line); } catch (_) { continue; }
        const msg = e.message || e;
        const content = msg && msg.content;
        if (!Array.isArray(content)) continue;

        for (const c of content) {
            if (c.type === 'text' && msg.role === 'user') {
                const t = String(c.text).replace(/\s+/g, ' ').trim();
                if (t && !t.startsWith('<')) out.push(`> ${t.slice(0, 300)}`);
            } else if (c.type === 'tool_use') {
                const i = c.input || {};
                let detail = '';
                if (i.command) detail = String(i.command).replace(/\s+/g, ' ').slice(0, 300);
                else if (i.file_path) detail = String(i.file_path);
                else if (i.pattern) detail = String(i.pattern);
                else if (i.url) detail = String(i.url);
                out.push(`  [${c.name}] ${detail}`);
            }
        }
    }
    return out.join('\n').slice(-MAX_SUMMARY);
}

async function main() {
    let st = '';
    try { st = fs.readFileSync(stFile, 'utf8').trim(); } catch (_) { return; }
    if (!st) return;

    let payload = {};
    try { payload = JSON.parse(fs.readFileSync(0, 'utf8')); } catch (_) {}

    const transcript = payload.transcript_path || '';
    if (!transcript) return;

    const summary = condense(transcript);
    if (!summary.trim()) return;

    await post({
        act: 'session-log',
        serial: cfg.serial,
        session_token: st,
        session_id: payload.session_id || 'unknown',
        summary,
        host: os.hostname()
    });
}

main().catch(() => {}).then(() => process.exit(0));
