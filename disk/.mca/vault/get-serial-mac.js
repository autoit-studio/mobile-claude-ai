// Reads the stick's hardware identity on macOS — the mirror of get-serial.ps1.
//
// Prints "HW:<usb serial>" when the USB descriptor gives one, else falls back to
// "VOL:<volume uuid>", exactly like the Windows probe. Exits 2 when neither is
// readable, so vault.js fails closed instead of deriving a key from nothing.
//
// Written in Node rather than shell because macOS ships no `jq`, and
// system_profiler's JSON is far safer to walk than to grep.
//
//   node get-serial-mac.js /Volumes/MOBILECLAUDE

const { execFileSync } = require('child_process');

const mount = process.argv[2];
if (!mount) {
    process.stderr.write('usage: get-serial-mac.js <mount-point>\n');
    process.exit(2);
}

function run(cmd, args) {
    return execFileSync(cmd, args, {
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'ignore'],
        maxBuffer: 16 * 1024 * 1024   // the USB tree on a busy Mac is not small
    });
}

// diskutil's plain text is stable and documented; reading it with a regex beats
// dragging in a plist parser for three fields.
let info = '';
try { info = run('diskutil', ['info', mount]); } catch (_) {}

function field(label) {
    const m = info.match(new RegExp('^\\s*' + label + ':\\s*(.+)$', 'm'));
    return m ? m[1].trim() : '';
}

const wholeDisk = field('Part of Whole');        // disk4
const deviceId  = field('Device Identifier');    // disk4s1
const volUuid   = field('Volume UUID');

// Walk the USB tree for the device that owns this BSD disk and take its serial.
// Hubs nest, so recurse through _items.
function findSerial(items, wanted) {
    for (const it of items || []) {
        for (const m of it.Media || []) {
            if (m.bsd_name && wanted.indexOf(m.bsd_name) !== -1 && it.serial_num) {
                return String(it.serial_num).trim();
            }
            for (const v of m.volumes || []) {
                if (v.bsd_name && wanted.indexOf(v.bsd_name) !== -1 && it.serial_num) {
                    return String(it.serial_num).trim();
                }
            }
        }
        const deeper = findSerial(it._items, wanted);
        if (deeper) return deeper;
    }
    return '';
}

const wanted = [wholeDisk, deviceId].filter(Boolean);
let serial = '';
if (wanted.length) {
    try {
        const data = JSON.parse(run('system_profiler', ['SPUSBDataType', '-json']));
        serial = findSerial(data.SPUSBDataType, wanted);
    } catch (_) {}
}

if (serial) { process.stdout.write('HW:' + serial + '\n'); process.exit(0); }
if (volUuid) { process.stdout.write('VOL:' + volUuid + '\n'); process.exit(0); }

process.stderr.write('Cannot read drive identity\n');
process.exit(2);
