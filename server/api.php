<?php
// Keith AI Disk API — device authorization, audit, memory, ops delivery.
// DB: keith_ai_disk (www-data via unix_socket, least privilege).
//
// Auth model (v7):
//   verify   : serial + pin_verifier  -> server_key + short-lived session_token
//              (+ optional secrets bundle, + any queued directive)
//   set-pin  : first-run / change; escalating lockout shared with verify
//   everything else: session_token minted by a correct verify (12h)
//
// No long-term secret lives on the disk. A lost stick is killed with
// `auth.py revoke`; escalating lockout throttles PIN guessing meanwhile.
declare(strict_types=1);
date_default_timezone_set('Asia/Taipei');
header('Content-Type: application/json; charset=utf-8');

require __DIR__ . '/../includes/config.php';

const KAD_MAX_ATTEMPTS  = 5;
const KAD_LOCK_TIERS    = [15, 60, 360, 1440];   // minutes
const KAD_SESSION_HOURS = 12;
const KAD_EXPIRY_WARN_DAYS = 7;

function kad_out($arr, $code = 200) {
    http_response_code($code);
    echo json_encode($arr, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    exit;
}

// --- DB ---
$sock = defined('WL_DB_SOCKET') ? WL_DB_SOCKET : '/run/mysqld/mysqld.sock';
mysqli_report(MYSQLI_REPORT_OFF);
$db = @mysqli_connect('localhost', 'www-data', '', 'keith_ai_disk', 0, $sock);
if (!$db) kad_out(['ok' => false, 'error' => 'db_connect_failed'], 500);
mysqli_set_charset($db, 'utf8mb4');

function kad_client_ip(): string {
    foreach (['HTTP_CF_CONNECTING_IP', 'HTTP_X_REAL_IP'] as $h) {
        if (!empty($_SERVER[$h])) return substr((string)$_SERVER[$h], 0, 45);
    }
    if (!empty($_SERVER['HTTP_X_FORWARDED_FOR'])) {
        $p = explode(',', (string)$_SERVER['HTTP_X_FORWARDED_FOR']);
        return substr(trim($p[0]), 0, 45);
    }
    return substr((string)($_SERVER['REMOTE_ADDR'] ?? ''), 0, 45);
}

function kad_log_access($db, string $serial, string $action, bool $ok, string $detail, array $c): void {
    $ip = kad_client_ip();
    $st = mysqli_prepare($db,
        'INSERT INTO access_log (serial, action, success, detail, client_ip, client_hostname, client_username, client_os)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)');
    $s = $ok ? 1 : 0;
    $h = substr((string)($c['hostname'] ?? ''), 0, 128);
    $u = substr((string)($c['username'] ?? ''), 0, 64);
    $o = substr((string)($c['os'] ?? ''), 0, 128);
    mysqli_stmt_bind_param($st, 'ssisssss', $serial, $action, $s, $detail, $ip, $h, $u, $o);
    mysqli_stmt_execute($st);
    mysqli_stmt_close($st);
}

// --- Phone push (ntfy or any webhook). Fire-and-forget, never blocks. ---
function kad_push(string $title, string $message): void {
    if (!defined('KAD_PUSH_URL') || KAD_PUSH_URL === '') return;
    $ch = curl_init(KAD_PUSH_URL);
    curl_setopt_array($ch, [
        CURLOPT_POST => true,
        CURLOPT_POSTFIELDS => $message,
        CURLOPT_HTTPHEADER => ['Title: ' . $title, 'Priority: default'],
        CURLOPT_TIMEOUT => 4,
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_NOSIGNAL => true,
    ]);
    curl_exec($ch);
    curl_close($ch);
}

// verifier -> stored hash (salted by serial, un-replayable across devices)
function kad_hash_verifier(string $verifier, string $serial): string {
    return hash('sha256', $serial . '|' . $verifier);
}

function kad_fetch_device($db, string $serial) {
    $st = mysqli_prepare($db,
        'SELECT server_key, enabled, name, pin_verifier, failed_attempts, locked_until,
                lockout_level, session_token, session_expires, owner_group
         FROM devices WHERE serial=?');
    mysqli_stmt_bind_param($st, 's', $serial);
    mysqli_stmt_execute($st);
    $row = mysqli_fetch_assoc(mysqli_stmt_get_result($st));
    mysqli_stmt_close($st);
    return $row;
}

// Shared bad-PIN handler: increments failure + escalating lockout. Used by BOTH
// verify and set-pin so neither is an unthrottled PIN oracle.
function kad_bad_pin($db, string $serial, array $row, string $action, array $client) {
    $fails = (int)$row['failed_attempts'] + 1;
    $level = (int)$row['lockout_level'];
    $lockUntil = null; $mins = 0;
    if ($fails >= KAD_MAX_ATTEMPTS) {
        $mins = KAD_LOCK_TIERS[min($level, count(KAD_LOCK_TIERS) - 1)];
        $lockUntil = date('Y-m-d H:i:s', time() + $mins * 60);
        $fails = 0;
        $level = min($level + 1, count(KAD_LOCK_TIERS) - 1);
    }
    $u = mysqli_prepare($db,
        'UPDATE devices SET failed_attempts=?, locked_until=?, lockout_level=? WHERE serial=?');
    mysqli_stmt_bind_param($u, 'isis', $fails, $lockUntil, $level, $serial);
    mysqli_stmt_execute($u);
    mysqli_stmt_close($u);
    kad_log_access($db, $serial, $action, false,
        $lockUntil ? "bad_pin - locked {$mins}min (tier $level)" : "bad_pin (attempt $fails)", $client);
    $host = (string)($client['hostname'] ?? '?');
    kad_push('Keith AI: FAILED ' . ($lockUntil ? 'LOCKED' : 'PIN'),
             "$action bad PIN from $host (" . kad_client_ip() . ')');
    kad_out([
        'ok' => false,
        'error' => $lockUntil ? 'locked_out' : 'bad_pin',
        'remaining' => $lockUntil ? 0 : (KAD_MAX_ATTEMPTS - $fails),
        'minutes' => $mins
    ], 403);
}

function kad_require_session($db, string $serial, string $session) {
    $row = kad_fetch_device($db, $serial);
    if (!$row || (int)$row['enabled'] !== 1) kad_out(['ok' => false, 'error' => 'device_not_authorized'], 403);
    if ($row['session_token'] === '' || !hash_equals((string)$row['session_token'], $session))
        kad_out(['ok' => false, 'error' => 'bad_session'], 403);
    if (empty($row['session_expires']) || strtotime((string)$row['session_expires']) < time())
        kad_out(['ok' => false, 'error' => 'session_expired'], 403);
    return $row;
}

// group scope: which serials share this device's memory pool
function kad_group_serials($db, array $row): array {
    $serials = [$row['serial'] ?? ''];
    $grp = (string)($row['owner_group'] ?? '');
    if ($grp === '') return $serials;
    $st = mysqli_prepare($db, 'SELECT serial FROM devices WHERE owner_group=?');
    mysqli_stmt_bind_param($st, 's', $grp);
    mysqli_stmt_execute($st);
    $res = mysqli_stmt_get_result($st);
    $out = [];
    while ($r = mysqli_fetch_assoc($res)) $out[] = $r['serial'];
    mysqli_stmt_close($st);
    return $out ?: $serials;
}

// --- secrets: AES-256-GCM at rest, decrypted only to return over TLS ---
function kad_secret_encrypt(string $plain): string {
    $key = hex2bin(KAD_SECRETS_KEY);
    $iv = random_bytes(12);
    $tag = '';
    $ct = openssl_encrypt($plain, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag);
    return base64_encode($iv . $tag . $ct);
}
function kad_secret_decrypt(string $blob): ?string {
    $raw = base64_decode($blob, true);
    if ($raw === false || strlen($raw) < 28) return null;
    $key = hex2bin(KAD_SECRETS_KEY);
    $iv = substr($raw, 0, 12);
    $tag = substr($raw, 12, 16);
    $ct = substr($raw, 28);
    $p = openssl_decrypt($ct, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag);
    return $p === false ? null : $p;
}
function kad_secrets_bundle($db, array $row): array {
    $grp = (string)($row['owner_group'] ?? '');
    $ser = (string)($row['serial'] ?? '');
    $st = mysqli_prepare($db,
        'SELECT name, rel_path, value_enc FROM secrets
         WHERE enabled=1 AND (owner_group=? AND owner_group<>"" OR serial=?)');
    mysqli_stmt_bind_param($st, 'ss', $grp, $ser);
    mysqli_stmt_execute($st);
    $res = mysqli_stmt_get_result($st);
    $out = [];
    while ($r = mysqli_fetch_assoc($res)) {
        $v = kad_secret_decrypt((string)$r['value_enc']);
        if ($v !== null) $out[] = ['name' => $r['name'], 'rel_path' => $r['rel_path'], 'value' => $v];
    }
    mysqli_stmt_close($st);
    return $out;
}

// oldest unconsumed directive for a serial; marks it consumed
function kad_pop_directive($db, string $serial): ?array {
    $st = mysqli_prepare($db,
        'SELECT id, verb, payload FROM directives
         WHERE serial=? AND consumed_at IS NULL ORDER BY id ASC LIMIT 1');
    mysqli_stmt_bind_param($st, 's', $serial);
    mysqli_stmt_execute($st);
    $d = mysqli_fetch_assoc(mysqli_stmt_get_result($st));
    mysqli_stmt_close($st);
    if (!$d) return null;
    $u = mysqli_prepare($db, 'UPDATE directives SET consumed_at=NOW() WHERE id=?');
    mysqli_stmt_bind_param($u, 'i', $d['id']);
    mysqli_stmt_execute($u);
    mysqli_stmt_close($u);
    return ['verb' => $d['verb'], 'payload' => $d['payload']];
}

$act = isset($_REQUEST['act']) ? (string)$_REQUEST['act'] : '';

// ================= verify =================
if ($act === 'verify') {
    $serial = trim((string)($_POST['serial'] ?? $_GET['serial'] ?? ''));
    if ($serial === '') kad_out(['ok' => false, 'error' => 'serial required'], 400);
    $verifier = trim((string)($_POST['pin_verifier'] ?? ''));
    $wantSecrets = (string)($_POST['want_secrets'] ?? '') === '1';

    $client = [];
    if (!empty($_POST['client'])) { $d = json_decode((string)$_POST['client'], true); if (is_array($d)) $client = $d; }

    $row = kad_fetch_device($db, $serial);
    if (!$row) { kad_log_access($db, $serial, 'VERIFY', false, 'unknown_device', $client); kad_out(['ok' => false, 'error' => 'unknown_device'], 403); }
    if ((int)$row['enabled'] !== 1) { kad_log_access($db, $serial, 'VERIFY', false, 'revoked', $client); kad_out(['ok' => false, 'error' => 'revoked'], 403); }
    if (!empty($row['locked_until']) && strtotime((string)$row['locked_until']) > time()) {
        $m = (int)ceil((strtotime((string)$row['locked_until']) - time()) / 60);
        kad_log_access($db, $serial, 'VERIFY', false, 'locked_out', $client);
        kad_out(['ok' => false, 'error' => 'locked_out', 'minutes' => $m], 403);
    }
    if ($row['pin_verifier'] === '') { kad_log_access($db, $serial, 'VERIFY', false, 'pin_not_set', $client); kad_out(['ok' => false, 'error' => 'pin_not_set'], 403); }
    if ($verifier === '') kad_out(['ok' => false, 'error' => 'pin_required'], 400);
    if (!hash_equals((string)$row['pin_verifier'], kad_hash_verifier($verifier, $serial))) {
        kad_bad_pin($db, $serial, $row, 'VERIFY', $client);
    }

    $session = bin2hex(random_bytes(32));
    $expires = date('Y-m-d H:i:s', time() + KAD_SESSION_HOURS * 3600);
    $u = mysqli_prepare($db,
        'UPDATE devices SET access_count=access_count+1, last_access_at=NOW(),
         failed_attempts=0, locked_until=NULL, lockout_level=0,
         session_token=?, session_expires=? WHERE serial=?');
    mysqli_stmt_bind_param($u, 'sss', $session, $expires, $serial);
    mysqli_stmt_execute($u);
    mysqli_stmt_close($u);

    $host = (string)($client['hostname'] ?? '?');
    kad_log_access($db, $serial, 'VERIFY', true, "granted to $host", $client);
    kad_push('Keith AI unlocked', "$host (" . kad_client_ip() . ')');

    $resp = ['ok' => true, 'server_key' => $row['server_key'], 'session_token' => $session];
    $row['serial'] = $serial;
    if ($wantSecrets) $resp['secrets'] = kad_secrets_bundle($db, $row);
    $dir = kad_pop_directive($db, $serial);
    if ($dir) $resp['directive'] = $dir;
    kad_out($resp);
}

// ================= set-pin =================
if ($act === 'set-pin') {
    $serial = trim((string)($_POST['serial'] ?? ''));
    $newV = trim((string)($_POST['pin_verifier'] ?? ''));
    $oldV = trim((string)($_POST['old_pin_verifier'] ?? ''));
    if ($serial === '' || $newV === '') kad_out(['ok' => false, 'error' => 'serial and pin_verifier required'], 400);
    $row = kad_fetch_device($db, $serial);
    if (!$row) kad_out(['ok' => false, 'error' => 'unknown_device'], 403);
    if ((int)$row['enabled'] !== 1) kad_out(['ok' => false, 'error' => 'revoked'], 403);
    if (!empty($row['locked_until']) && strtotime((string)$row['locked_until']) > time())
        kad_out(['ok' => false, 'error' => 'locked_out'], 403);
    if ($row['pin_verifier'] !== '') {
        if ($oldV === '' || !hash_equals((string)$row['pin_verifier'], kad_hash_verifier($oldV, $serial)))
            kad_bad_pin($db, $serial, $row, 'SET-PIN', []);
    }
    $hashed = kad_hash_verifier($newV, $serial);
    $u = mysqli_prepare($db,
        'UPDATE devices SET pin_verifier=?, failed_attempts=0, locked_until=NULL, lockout_level=0 WHERE serial=?');
    mysqli_stmt_bind_param($u, 'ss', $hashed, $serial);
    mysqli_stmt_execute($u);
    mysqli_stmt_close($u);
    kad_log_access($db, $serial, 'SET-PIN', true, 'pin updated', []);
    kad_out(['ok' => true]);
}

// ================= cmd-log =================
if ($act === 'cmd-log') {
    $serial = trim((string)($_POST['serial'] ?? ''));
    $session = trim((string)($_POST['session_token'] ?? ''));
    $sid = trim((string)($_POST['session_id'] ?? ''));
    $command = (string)($_POST['command'] ?? '');
    if ($serial === '' || $command === '' || $session === '') kad_out(['ok' => false, 'error' => 'serial, session_token and command required'], 400);
    kad_require_session($db, $serial, $session);
    $st = mysqli_prepare($db, 'INSERT INTO command_log (serial, session_id, command) VALUES (?, ?, ?)');
    mysqli_stmt_bind_param($st, 'sss', $serial, $sid, $command);
    mysqli_stmt_execute($st);
    mysqli_stmt_close($st);
    kad_out(['ok' => true]);
}

// ================= experience: add / list / get / update / del =================
if ($act === 'exp-add') {
    $serial = trim((string)($_POST['serial'] ?? ''));
    $session = trim((string)($_POST['session_token'] ?? ''));
    $title = trim((string)($_POST['title'] ?? ''));
    $body = (string)($_POST['body'] ?? '');
    $tags = trim((string)($_POST['tags'] ?? ''));
    $host = trim((string)($_POST['host'] ?? ''));
    if ($serial === '' || $session === '' || $title === '' || $body === '') kad_out(['ok' => false, 'error' => 'serial, session_token, title, body required'], 400);
    kad_require_session($db, $serial, $session);
    $st = mysqli_prepare($db, 'INSERT INTO experience (serial, title, body, tags, host) VALUES (?, ?, ?, ?, ?)');
    if (!$st) kad_out(['ok' => false, 'error' => 'prep:' . mysqli_error($db)], 500);
    mysqli_stmt_bind_param($st, 'sssss', $serial, $title, $body, $tags, $host);
    if (!mysqli_stmt_execute($st)) kad_out(['ok' => false, 'error' => 'exec:' . mysqli_stmt_error($st)], 500);
    $id = mysqli_stmt_insert_id($st);
    mysqli_stmt_close($st);
    kad_out(['ok' => true, 'id' => $id]);
}

if ($act === 'exp-list') {
    $serial = trim((string)($_POST['serial'] ?? ''));
    $session = trim((string)($_POST['session_token'] ?? ''));
    $q = trim((string)($_POST['q'] ?? ''));
    $limit = (int)($_POST['limit'] ?? 20);
    if ($limit < 1) $limit = 1; if ($limit > 100) $limit = 100;
    if ($serial === '' || $session === '') kad_out(['ok' => false, 'error' => 'serial and session_token required'], 400);
    $row = kad_require_session($db, $serial, $session);
    $row['serial'] = $serial;
    $serials = kad_group_serials($db, $row);
    $ph = implode(',', array_fill(0, count($serials), '?'));
    $types = str_repeat('s', count($serials));
    if ($q !== '') {
        $like = '%' . str_replace(['\\', '%', '_'], ['\\\\', '\\%', '\\_'], $q) . '%';
        $sql = "SELECT id, serial, title, body, tags, host, created_at FROM experience
                WHERE serial IN ($ph) AND archived=0 AND (title LIKE ? OR body LIKE ? OR tags LIKE ?)
                ORDER BY created_at DESC LIMIT ?";
        $st = mysqli_prepare($db, $sql);
        $args = array_merge($serials, [$like, $like, $like, $limit]);
        mysqli_stmt_bind_param($st, $types . 'sssi', ...$args);
    } else {
        $sql = "SELECT id, serial, title, body, tags, host, created_at FROM experience
                WHERE serial IN ($ph) AND archived=0 ORDER BY created_at DESC LIMIT ?";
        $st = mysqli_prepare($db, $sql);
        $args = array_merge($serials, [$limit]);
        mysqli_stmt_bind_param($st, $types . 'i', ...$args);
    }
    mysqli_stmt_execute($st);
    $res = mysqli_stmt_get_result($st);
    $rows = [];
    while ($r = mysqli_fetch_assoc($res)) $rows[] = $r;
    mysqli_stmt_close($st);
    kad_out(['ok' => true, 'items' => $rows]);
}

if ($act === 'exp-get') {
    $serial = trim((string)($_POST['serial'] ?? ''));
    $session = trim((string)($_POST['session_token'] ?? ''));
    $id = (int)($_POST['id'] ?? 0);
    if ($serial === '' || $session === '' || $id < 1) kad_out(['ok' => false, 'error' => 'serial, session_token, id required'], 400);
    $row = kad_require_session($db, $serial, $session);
    $row['serial'] = $serial;
    $serials = kad_group_serials($db, $row);
    $ph = implode(',', array_fill(0, count($serials), '?'));
    $st = mysqli_prepare($db, "SELECT id, serial, title, body, tags, host, archived, created_at FROM experience WHERE id=? AND serial IN ($ph)");
    mysqli_stmt_bind_param($st, 'i' . str_repeat('s', count($serials)), $id, ...$serials);
    mysqli_stmt_execute($st);
    $r = mysqli_fetch_assoc(mysqli_stmt_get_result($st));
    mysqli_stmt_close($st);
    if (!$r) kad_out(['ok' => false, 'error' => 'not_found'], 404);
    kad_out(['ok' => true, 'item' => $r]);
}

if ($act === 'exp-update') {
    $serial = trim((string)($_POST['serial'] ?? ''));
    $session = trim((string)($_POST['session_token'] ?? ''));
    $id = (int)($_POST['id'] ?? 0);
    if ($serial === '' || $session === '' || $id < 1) kad_out(['ok' => false, 'error' => 'serial, session_token, id required'], 400);
    $row = kad_require_session($db, $serial, $session);
    $row['serial'] = $serial;
    $serials = kad_group_serials($db, $row);
    $ph = implode(',', array_fill(0, count($serials), '?'));
    // fetch existing (scoped) then patch provided fields
    $st = mysqli_prepare($db, "SELECT title, body, tags FROM experience WHERE id=? AND serial IN ($ph)");
    mysqli_stmt_bind_param($st, 'i' . str_repeat('s', count($serials)), $id, ...$serials);
    mysqli_stmt_execute($st);
    $cur = mysqli_fetch_assoc(mysqli_stmt_get_result($st));
    mysqli_stmt_close($st);
    if (!$cur) kad_out(['ok' => false, 'error' => 'not_found'], 404);
    $title = isset($_POST['title']) ? trim((string)$_POST['title']) : $cur['title'];
    $body  = isset($_POST['body'])  ? (string)$_POST['body']       : $cur['body'];
    $tags  = isset($_POST['tags'])  ? trim((string)$_POST['tags']) : $cur['tags'];
    $u = mysqli_prepare($db, 'UPDATE experience SET title=?, body=?, tags=? WHERE id=?');
    mysqli_stmt_bind_param($u, 'sssi', $title, $body, $tags, $id);
    mysqli_stmt_execute($u);
    mysqli_stmt_close($u);
    kad_out(['ok' => true]);
}

if ($act === 'exp-del') {
    $serial = trim((string)($_POST['serial'] ?? ''));
    $session = trim((string)($_POST['session_token'] ?? ''));
    $id = (int)($_POST['id'] ?? 0);
    if ($serial === '' || $session === '' || $id < 1) kad_out(['ok' => false, 'error' => 'serial, session_token, id required'], 400);
    $row = kad_require_session($db, $serial, $session);
    $row['serial'] = $serial;
    $serials = kad_group_serials($db, $row);
    $ph = implode(',', array_fill(0, count($serials), '?'));
    // soft delete
    $u = mysqli_prepare($db, "UPDATE experience SET archived=1 WHERE id=? AND serial IN ($ph)");
    mysqli_stmt_bind_param($u, 'i' . str_repeat('s', count($serials)), $id, ...$serials);
    mysqli_stmt_execute($u);
    $n = mysqli_stmt_affected_rows($u);
    mysqli_stmt_close($u);
    kad_out(['ok' => $n > 0, 'archived' => $n]);
}

// ================= worklog-add (server holds the worklog token) =================
if ($act === 'worklog-add') {
    $serial = trim((string)($_POST['serial'] ?? ''));
    $session = trim((string)($_POST['session_token'] ?? ''));
    $summary = trim((string)($_POST['summary'] ?? ''));
    $content = (string)($_POST['content'] ?? '');
    $category = trim((string)($_POST['category'] ?? 'work'));
    $project = trim((string)($_POST['project'] ?? 'keith-ai-disk'));
    if ($serial === '' || $session === '' || $summary === '') kad_out(['ok' => false, 'error' => 'serial, session_token, summary required'], 400);
    kad_require_session($db, $serial, $session);
    if (!defined('KAD_WORKLOG_URL') || KAD_WORKLOG_URL === ''
        || !defined('KAD_WORKLOG_TOKEN') || KAD_WORKLOG_TOKEN === '') {
        kad_out(['ok' => false, 'error' => 'worklog_not_configured'], 500);
    }
    // forward to whatever worklog endpoint the operator configured
    $body = http_build_query([
        'token' => KAD_WORKLOG_TOKEN, 'act' => 'add',
        'work_content' => ($summary . ($content !== '' ? "\n\n" . $content : '')),
        'origin_machine' => 'keith-ai-disk', 'source' => 'keith-ai-disk',
        'category' => $category, 'project' => $project,
    ]);
    $ch = curl_init(KAD_WORKLOG_URL);
    curl_setopt_array($ch, [CURLOPT_POST => true, CURLOPT_POSTFIELDS => $body, CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 10]);
    $out = curl_exec($ch);
    curl_close($ch);
    kad_out(['ok' => true, 'worklog' => json_decode((string)$out, true)]);
}

// ================= session-log (full-session audit) =================
if ($act === 'session-log') {
    $serial = trim((string)($_POST['serial'] ?? ''));
    $session = trim((string)($_POST['session_token'] ?? ''));
    $sid = trim((string)($_POST['session_id'] ?? ''));
    $summary = (string)($_POST['summary'] ?? '');
    $host = trim((string)($_POST['host'] ?? ''));
    if ($serial === '' || $session === '' || $summary === '') kad_out(['ok' => false, 'error' => 'serial, session_token, summary required'], 400);
    kad_require_session($db, $serial, $session);
    $st = mysqli_prepare($db, 'INSERT INTO session_log (serial, session_id, summary, host) VALUES (?, ?, ?, ?)');
    mysqli_stmt_bind_param($st, 'ssss', $serial, $sid, $summary, $host);
    mysqli_stmt_execute($st);
    mysqli_stmt_close($st);
    kad_out(['ok' => true]);
}

// ================= self-update: signed manifest + file fetch =================
if ($act === 'manifest') {
    // returns { files: {rel: sha256}, sig: base64(ed25519 over canonical json) }
    $dir = defined('KAD_UPDATE_DIR') ? KAD_UPDATE_DIR : '';
    if ($dir === '' || !is_dir($dir)) kad_out(['ok' => false, 'error' => 'updates_not_configured'], 500);
    $files = [];
    $rii = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS));
    foreach ($rii as $f) {
        if ($f->isFile()) {
            $rel = str_replace('\\', '/', substr($f->getPathname(), strlen($dir) + 1));
            $files[$rel] = hash_file('sha256', $f->getPathname());
        }
    }
    ksort($files);
    $canon = json_encode($files, JSON_UNESCAPED_SLASHES);
    $sig = '';
    if (defined('KAD_UPDATE_SIGN_KEY') && KAD_UPDATE_SIGN_KEY !== '') {
        $sk = hex2bin(KAD_UPDATE_SIGN_KEY);
        $sig = base64_encode(sodium_crypto_sign_detached($canon, $sk));
    }
    kad_out(['ok' => true, 'files' => $files, 'sig' => $sig]);
}
if ($act === 'file') {
    $dir = defined('KAD_UPDATE_DIR') ? KAD_UPDATE_DIR : '';
    $rel = (string)($_POST['path'] ?? $_GET['path'] ?? '');
    // path traversal guard
    if ($dir === '' || $rel === '' || strpos($rel, '..') !== false || strpos($rel, ':') !== false)
        kad_out(['ok' => false, 'error' => 'bad_path'], 400);
    $full = $dir . '/' . $rel;
    if (!is_file($full)) kad_out(['ok' => false, 'error' => 'not_found'], 404);
    kad_out(['ok' => true, 'path' => $rel, 'content' => base64_encode(file_get_contents($full))]);
}

kad_out(['ok' => false, 'error' => 'unknown act'], 400);
