<?php
// Rotate MCA_UPDATE_SIGN_KEY in place.
//
// That Ed25519 key is the only trust root for updates: whoever holds it can
// ship arbitrary code to every stick that pins its public half. If it ever
// leaks — pasted into a chat, caught by a `grep` in a saved terminal session,
// copied into a backup that turned out to be readable — rotate it.
//
//   sudo php rotate-sign-key.php /path/to/config.php
//
// The keypair is generated here, on the server, and the secret half is written
// straight into config.php: it never crosses the network and never reaches a
// shell history. Only the PUBLIC half is printed. Put that in each stick's
// config.json as "update_pubkey".
//
// ORDER MATTERS, and the wrong one deadlocks. Rotate the SERVER first and the
// sticks second. If you flip config.php while a stick still pins the old public
// key, that stick rejects every manifest you sign — including the one that would
// have delivered the new public key — and the only way back is to edit its
// config.json by hand. Note also that config.json cannot be shipped through the
// shared manifest at all when you run more than one stick: it carries a
// per-device serial, so a single pushed copy would overwrite everyone else's.

$file = $argv[1] ?? '';
if ($file === '' || !is_file($file)) {
    fwrite(STDERR, "usage: php rotate-sign-key.php /path/to/config.php\n");
    exit(1);
}

$src = file_get_contents($file);
if ($src === false) { fwrite(STDERR, "cannot read $file\n"); exit(1); }

$kp = sodium_crypto_sign_keypair();
$sk = bin2hex(sodium_crypto_sign_secretkey($kp));   // 64 bytes: seed || public
$pk = bin2hex(sodium_crypto_sign_publickey($kp));   // 32 bytes

$out = preg_replace(
    "/define\('MCA_UPDATE_SIGN_KEY',\s*'[0-9a-fA-F]*'\);/",
    "define('MCA_UPDATE_SIGN_KEY', '" . $sk . "');",
    $src,
    1,
    $count
);

// Exactly one definition, or don't touch the file: a config that defines the
// key twice, or not at all, is not one this script understands.
if ($count !== 1) {
    fwrite(STDERR, "PATTERN MISS: matched $count time(s), refusing\n");
    exit(1);
}

// Write beside the original and rename over it, so a crash leaves the old whole
// config rather than a truncated one. Lint before committing to it — this file
// is included by every request, and a syntax error takes the API down.
$tmp = $file . '.rot';
if (file_put_contents($tmp, $out) === false) { fwrite(STDERR, "write failed\n"); exit(1); }

$lint = [];
exec('php -l ' . escapeshellarg($tmp) . ' 2>&1', $lint, $rc);
if ($rc !== 0) {
    unlink($tmp);
    fwrite(STDERR, "LINT FAILED: " . implode("\n", $lint) . "\n");
    exit(1);
}

$st = stat($file);
chmod($tmp, $st['mode'] & 0777);
chown($tmp, $st['uid']);
chgrp($tmp, $st['gid']);
rename($tmp, $file);

echo "public key: $pk\n";
echo "\nNext:\n";
echo "  1. On a stick that still pins the OLD key, run update.js --check.\n";
echo "     It must report the manifest signature as INVALID — that confirms\n";
echo "     the rotation took effect and that fail-closed still works.\n";
echo "  2. Put the public key above into that stick's config.json\n";
echo "     as \"update_pubkey\".\n";
echo "  3. Run update.js --check again. It must report up to date.\n";
