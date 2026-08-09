// Writes the UserPromptSubmit hook config for whatever drive letter the USB
// got mounted as today, so the disk works on any machine.

const fs = require('fs');
const path = require('path');

const usbRoot = path.dirname(__dirname);
const settingsDir = path.join(usbRoot, 'claude-home', '.claude');
const settingsFile = path.join(settingsDir, 'settings.json');
const hookScript = path.join(__dirname, 'log-prompt.js');

let settings = {};
try {
    settings = JSON.parse(fs.readFileSync(settingsFile, 'utf8'));
} catch (_) {}

// This CLI wants each event to hold a list of { matcher, hooks:[…] } groups —
// the command objects live inside the inner `hooks` array, not at the top level.
const group = (script, timeout) => [
    { matcher: '', hooks: [{ type: 'command', command: `node "${script}"`, timeout }] }
];

settings.hooks = settings.hooks || {};
// Audit every prompt (queued locally, shipped in the background).
settings.hooks.UserPromptSubmit = group(hookScript, 5);
// Recall the portable memory at session start...
settings.hooks.SessionStart = group(path.join(__dirname, 'digest.js'), 10);
// ...and file a session summary on the way out.
settings.hooks.Stop = group(path.join(__dirname, 'session-end.js'), 10);

fs.mkdirSync(settingsDir, { recursive: true });
fs.writeFileSync(settingsFile, JSON.stringify(settings, null, 2) + '\n', 'utf8');
console.log('HOOK_OK');
