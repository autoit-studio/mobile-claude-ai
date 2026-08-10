#!/bin/bash
# Mobile Claude — macOS launcher. Shared by "Mobile Claude.command" and the ops
# variant, which differ only by the --ops flag.
#
# This mirrors "Mobile Claude.bat" state for state:
#   1. re-seal whatever an abnormal exit (window closed) left in the clear,
#      and only shred once that succeeded — an offline launch must not destroy
#      a token the last session refreshed;
#   2. take the PIN and ask the server;
#   3. start the CLI only on OK. Any unknown result halts (fail-closed).
#
# Usage: launch.sh [--ops] [extra args passed through to claude]

set -u

OPS=""
if [ "${1:-}" = "--ops" ]; then OPS="--ops"; shift; fi

BASE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"          # .../.mca
NODE="$BASE/claude-cli-mac/node/bin/node"
CLAUDE="$BASE/claude-cli-mac/npm-global/bin/claude"
VAULT="$BASE/vault/vault.js"
RES="$BASE/vault/.result"

export PATH="$BASE/claude-cli-mac/node/bin:$BASE/claude-cli-mac/npm-global/bin:$PATH"
export NODE_PATH="$BASE/claude-cli-mac/npm-global/lib/node_modules"
export HOME="$BASE/claude-home"                                   # macOS honours HOME

if [ ! -x "$NODE" ]; then
    printf '\n  [X] Bundled Node not found at:\n      %s\n' "$NODE"
    printf '      See "Prepare the stick" in the README.\n\n'
    read -r -n 1 -s -p "  Press any key to close..." _ ; echo
    exit 1
fi

mkdir -p "$BASE/workspace" "$BASE/claude-home/.claude"
cd "$BASE/workspace" || exit 1

# Reads and consumes the one-line status vault.js leaves in --result.
read_result() {
    local r=''
    [ -f "$RES" ] && r="$(tr -d '\r\n' < "$RES")"
    rm -f "$RES"
    printf '%s' "$r"
}

# Runs vault.js with the PIN on stdin (never as an argv, which `ps` would show).
vault_with_pin() {
    local action="$1"; shift
    rm -f "$RES"
    printf '%s\n' "$PINVAL" | "$NODE" "$VAULT" --action="$action" "$@" --result="$RES" >/dev/null
    read_result
}

shred_and_halt() {
    PINVAL=''
    "$NODE" "$VAULT" --action=cleanup >/dev/null 2>&1
    echo
    read -r -n 1 -s -p "  Press any key to close..." _ ; echo
    exit 1
}

clear
cat <<'BANNER'

  ==========================================
    Mobile Claude - Portable Assistant
  ==========================================

BANNER
[ -n "$OPS" ] && printf '  OPS MODE (secrets delivered)\n\n'

"$NODE" "$BASE/vault/setup-hook.js" >/dev/null

# Recover from an abnormal previous exit: try to re-seal leftover plaintext
# BEFORE shredding, and shred only if that worked (or there was nothing to seal).
rm -f "$RES"
"$NODE" "$VAULT" --action=lock --result="$RES" >/dev/null 2>&1
SL="$(read_result)"
case "$SL" in
    LOCKED|NO_CREDS|EMPTY_CREDS) "$NODE" "$VAULT" --action=cleanup >/dev/null 2>&1 ;;
esac
"$NODE" "$BASE/vault/flush-log.js" >/dev/null 2>&1 &

PINVAL=''
STATE='unlock'

while true; do
case "$STATE" in

unlock)
    PINVAL=''
    while [ -z "$PINVAL" ]; do
        # A failed read means stdin closed (not a terminal). Bail out rather
        # than spin forever asking a question nobody can answer.
        if ! read -r -s -p "  PIN: " PINVAL; then
            echo; printf '  [X] No console input available.\n'
            shred_and_halt
        fi
        echo
        [ -z "$PINVAL" ] && printf '  [!] No PIN entered.\n\n'
    done
    # shellcheck disable=SC2086  # $OPS is a single optional flag, intentionally unquoted
    VR="$(vault_with_pin unlock $OPS)"
    case "$VR" in
        OK)                 STATE='authorized' ;;
        BAD_PIN)            printf '  [!] Wrong PIN, try again.\n\n'; STATE='unlock' ;;
        PIN_NOT_SET)        STATE='setpin' ;;
        NO_VAULT)           STATE='first_run' ;;
        EXPIRED)            STATE='reauth' ;;
        SERVER_UNREACHABLE) printf '  [X] Cannot reach the authorization server. Internet required.\n'; shred_and_halt ;;
        REVOKED)            printf '  [X] This device has been REVOKED. Access denied.\n'; shred_and_halt ;;
        NOT_REGISTERED)     printf '  [X] This device is not registered.\n'; shred_and_halt ;;
        LOCKED_OUT)         printf '  [X] Too many wrong PINs. Locked out, try later.\n'; shred_and_halt ;;
        WRONG_DRIVE)
            printf '  [X] Vault does not match this device (wrong stick, or PIN/key reset).\n'
            printf '      If you reset the device on the server on purpose, delete\n'
            printf '      .mca/vault/credentials.vault to re-run first-time setup.\n'
            shred_and_halt ;;
        *)                  printf '  [X] Unexpected result: "%s". Not launching (fail-closed).\n' "$VR"; shred_and_halt ;;
    esac
    ;;

setpin)
    printf '\n  [*] No PIN set yet. Choose a new PIN.\n'
    NP1=''; NP2=''
    if ! read -r -s -p "  New PIN:     " NP1; then echo; shred_and_halt; fi; echo
    if ! read -r -s -p "  Confirm PIN: " NP2; then echo; shred_and_halt; fi; echo
    if [ -z "$NP1" ] || [ -z "$NP2" ]; then
        printf '  [!] Empty PIN not allowed.\n\n'
        STATE='setpin'; continue
    fi
    # vault.js validates the new PIN (4+ letters/digits) and that the two match.
    rm -f "$RES"
    printf '%s\n%s\n' "$NP1" "$NP2" | "$NODE" "$VAULT" --action=set-pin --result="$RES"
    PR="$(read_result)"
    PINVAL="$NP1"; NP1=''; NP2=''
    if [ "$PR" != "PIN_SET" ]; then
        printf '  [X] Could not set PIN (%s).\n' "$PR"
        shred_and_halt
    fi
    STATE='unlock'
    ;;

first_run|reauth)
    if [ "$STATE" = 'first_run' ]; then
        printf '  [*] First-time setup. Please sign in to Claude...\n\n'
    else
        printf '  [!] OAuth expired. Please sign in again...\n\n'
    fi
    if ! "$CLAUDE" auth login; then
        printf '  [X] Authentication failed.\n'
        shred_and_halt
    fi
    LR2="$(vault_with_pin lock)"
    if [ "$LR2" != 'LOCKED' ]; then
        # Never shred a fresh login we failed to seal — it is the only copy.
        printf '  [X] Could not seal the vault after login (%s) - likely offline.\n' "$LR2"
        printf '      Your login was kept (not shredded); re-run while online.\n'
        PINVAL=''
        echo
        read -r -n 1 -s -p "  Press any key to close..." _ ; echo
        exit 1
    fi
    # shellcheck disable=SC2086
    VR2="$(vault_with_pin unlock $OPS)"
    if [ "$VR2" != 'OK' ]; then
        printf '  [X] Unexpected result: "%s". Not launching (fail-closed).\n' "$VR2"
        shred_and_halt
    fi
    [ "$STATE" = 'first_run' ] && printf '  [OK] Vault created.\n'
    STATE='authorized'
    ;;

authorized)
    PINVAL=''
    printf '  [OK] Device authorized.\n\n'
    "$CLAUDE" --name "Mobile Claude" "$@"

    printf '\n  [*] Locking...\n'
    "$NODE" "$BASE/vault/flush-log.js" >/dev/null 2>&1
    rm -f "$RES"
    "$NODE" "$VAULT" --action=lock --result="$RES" >/dev/null
    LR="$(read_result)"
    if [ "$LR" = 'LOCKED' ]; then
        "$NODE" "$VAULT" --action=cleanup >/dev/null 2>&1
        printf '  [OK] Vault locked. Safe to eject.\n'
    elif [ "$LR" = 'EMPTY_CREDS' ]; then
        printf '  [!] Signed out during this session - nothing new to seal.\n'
        printf '      The vault still holds the previous credential; you will be asked\n'
        printf '      to sign in again next launch. Safe to eject.\n'
    else
        printf '  [!] Could not lock (%s) - likely offline.\n' "$LR"
        printf '      Credentials were NOT shredded, to avoid losing a refreshed token.\n'
        printf '      Re-run while online to re-seal, or eject now (the next online\n'
        printf '      launch re-seals automatically).\n'
    fi
    echo
    sleep 4
    exit 0
    ;;

esac
done
