#!/bin/bash
# Mobile Claude — change the PIN (macOS). Mirrors "Change PIN.bat".
#
# vault.js re-seals the vault under the new PIN before it flips the server-side
# verifier, so an interruption always leaves exactly one PIN that works.

set -u

BASE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/.mca"
NODE="$BASE/claude-cli-mac/node/bin/node"
VAULT="$BASE/vault/vault.js"

clear
cat <<'BANNER'

  ==========================================
    Mobile Claude - Change PIN
  ==========================================

BANNER

if [ ! -x "$NODE" ]; then
    printf '  [X] Bundled Node not found at:\n      %s\n\n' "$NODE"
    read -r -n 1 -s -p "  Press any key to close..." _ ; echo
    exit 1
fi

P1=''; P2=''; P3=''
read -r -s -p "  Current PIN: " P1; echo
read -r -s -p "  New PIN:     " P2; echo
read -r -s -p "  Confirm PIN: " P3; echo
echo

if [ -z "$P1" ] || [ -z "$P2" ] || [ -z "$P3" ]; then
    printf '  [X] Empty PIN not allowed.\n\n'
    P1=''; P2=''; P3=''
    read -r -n 1 -s -p "  Press any key to close..." _ ; echo
    exit 1
fi

# vault.js validates the new PIN (4+ letters/digits) and that P2 == P3.
printf '%s\n%s\n%s\n' "$P1" "$P2" "$P3" | "$NODE" "$VAULT" --action=change-pin
RC=$?

P1=''; P2=''; P3=''
echo
read -r -n 1 -s -p "  Press any key to close..." _ ; echo
exit $RC
