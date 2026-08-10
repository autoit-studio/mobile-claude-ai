// Mobile Claude - UserPromptSubmit hook.
// Queues each prompt locally (instant, works offline), then flushes to the Y
// API in a detached child. Never blocks the user's prompt; always exits 0.

const fs = require('fs');
const path = require('path');
const { spawn } = require('child_process');

const QUEUE = path.join(__dirname, 'pending.jsonl');
const FLUSHER = path.join(__dirname, 'flush-log.js');

function main() {
    let payload = {};
    try {
        payload = JSON.parse(fs.readFileSync(0, 'utf8'));
    } catch (_) {
        return;
    }

    // Field name has varied across CLI versions; accept either.
    const prompt = payload.user_prompt || payload.prompt || '';
    if (!prompt.trim()) return;

    const entry = {
        session_id: payload.session_id || 'unknown',
        command: prompt,
        at: new Date().toISOString()
    };
    fs.appendFileSync(QUEUE, JSON.stringify(entry) + '\n', 'utf8');

    // Ship it without waiting — a slow or offline server must not cost the
    // user a single millisecond at the prompt.
    const child = spawn(process.execPath, [FLUSHER], {
        detached: true,
        stdio: 'ignore',
        windowsHide: true
    });
    child.unref();
}

try { main(); } catch (_) {}
process.exit(0);
