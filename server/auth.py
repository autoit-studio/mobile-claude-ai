#!/usr/bin/env python3
"""Mobile Claude AI - Remote device authorization server (MariaDB).

Stores half of the vault decryption key. USB must SSH here to retrieve it.
Revoke = vault permanently locked, no other devices affected.

Usage:
    python3 auth.py register <serial> [name]
    python3 auth.py revoke <serial>
    python3 auth.py enable <serial>
    python3 auth.py status [serial]
    python3 auth.py log [n]
"""
import json, sys, os, secrets
import pymysql

DB_CONFIG = {
    'host': os.environ.get('MCA_DB_HOST', '127.0.0.1'),
    'user': os.environ.get('MCA_DB_USER', 'mobile_claude'),
    'password': os.environ.get('MCA_DB_PASS', ''),
    'database': os.environ.get('MCA_DB_NAME', 'mobile_claude_ai'),
    'charset': 'utf8mb4'
}

def db():
    return pymysql.connect(**DB_CONFIG)

def _log_access(cur, serial, action, ok, detail='', client=None):
    c = client or {}
    cur.execute(
        'INSERT INTO access_log (serial, action, success, detail, client_ip, client_hostname, client_username, client_os) '
        'VALUES (%s, %s, %s, %s, %s, %s, %s, %s)',
        (serial, action, int(ok), detail,
         c.get('ip'), c.get('hostname'), c.get('username'), c.get('os')))

def register(serial, name='', force=False):
    conn = db()
    cur = conn.cursor()
    server_key = secrets.token_hex(32)
    try:
        cur.execute('SELECT serial FROM devices WHERE serial=%s', (serial,))
        if cur.fetchone() and not force:
            print(json.dumps({'ok': False, 'error': 'already_registered',
                              'hint': 'serial exists; rotating server_key would BRICK its vault. Use enable to re-key, or pass force=1.'}))
            return
        cur.execute(
            'INSERT INTO devices (serial, name, server_key) VALUES (%s, %s, %s) '
            'ON DUPLICATE KEY UPDATE server_key=%s, name=%s, enabled=1, revoked_at=NULL',
            (serial, name or serial, server_key, server_key, name or serial))
        _log_access(cur, serial, 'REGISTER', True, name)
        conn.commit()
        print(json.dumps({'ok': True, 'server_key': server_key}))
    finally:
        cur.close(); conn.close()

def revoke(serial):
    conn = db()
    cur = conn.cursor()
    try:
        cur.execute(
            'UPDATE devices SET enabled=0, server_key="", revoked_at=NOW() WHERE serial=%s',
            (serial,))
        if cur.rowcount:
            _log_access(cur, serial, 'REVOKE', True)
            conn.commit()
            print(json.dumps({'ok': True, 'message': 'revoked'}))
        else:
            print(json.dumps({'ok': False, 'error': 'unknown_device'}))
    finally:
        cur.close(); conn.close()

def enable(serial):
    conn = db()
    cur = conn.cursor()
    try:
        new_key = secrets.token_hex(32)
        cur.execute(
            'UPDATE devices SET enabled=1, server_key=%s, revoked_at=NULL WHERE serial=%s',
            (new_key, serial))
        if cur.rowcount:
            _log_access(cur, serial, 'ENABLE', True, 'new server_key issued')
            conn.commit()
            print(json.dumps({'ok': True, 'server_key': new_key,
                              'message': 'enabled with new key - vault must be re-created'}))
        else:
            print(json.dumps({'ok': False, 'error': 'unknown_device'}))
    finally:
        cur.close(); conn.close()

def status(serial=None):
    conn = db()
    cur = conn.cursor(pymysql.cursors.DictCursor)
    try:
        if serial:
            cur.execute('SELECT serial, name, enabled, created_at, revoked_at, access_count, last_access_at FROM devices WHERE serial=%s', (serial,))
            row = cur.fetchone()
            if row:
                row = {k: (str(v) if v is not None else None) for k, v in row.items()}
                print(json.dumps({'ok': True, **row}, ensure_ascii=False))
            else:
                print(json.dumps({'ok': False, 'error': 'unknown_device'}))
        else:
            cur.execute('SELECT serial, name, enabled, access_count, last_access_at FROM devices ORDER BY created_at')
            for r in cur.fetchall():
                flag = 'ACTIVE' if r['enabled'] else 'REVOKED'
                print(f'  [{flag}] {r["serial"]}  "{r["name"]}"  accesses={r["access_count"]}  last={r["last_access_at"]}')
    finally:
        cur.close(); conn.close()

def show_log(n=20):
    conn = db()
    cur = conn.cursor(pymysql.cursors.DictCursor)
    try:
        cur.execute('SELECT logged_at, action, serial, success, detail, client_ip, client_hostname FROM access_log ORDER BY id DESC LIMIT %s', (int(n),))
        rows = list(cur.fetchall())
        for r in reversed(rows):
            ok = 'OK' if r['success'] else 'DENIED'
            ip = r['client_ip'] or '-'
            host = r['client_hostname'] or '-'
            print(f'  {r["logged_at"]}  {r["action"]:<10} {r["serial"]}  {ok}  {ip}  {host}  {r["detail"]}')
    finally:
        cur.close(); conn.close()

if __name__ == '__main__':
    args = sys.argv[1:]
    cmd = args[0] if args else 'help'
    a1 = args[1] if len(args) > 1 else None
    a2 = args[2] if len(args) > 2 else ''
    a3 = args[3] if len(args) > 3 else ''

    dispatch = {
        'register': lambda: register(a1, a2, a3 in ('1','force','true')),
        'revoke':   lambda: revoke(a1),
        'enable':   lambda: enable(a1),
        'status':   lambda: status(a1),
        'log':      lambda: show_log(a1 or 20),
    }

    if cmd in dispatch:
        dispatch[cmd]()
    else:
        print(__doc__)
