#!/bin/bash
# Mobile Claude — pull signed vault-script updates (macOS). Mirrors "Update.bat".

set -u

BASE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/.mca"
NODE="$BASE/claude-cli-mac/node/bin/node"

clear
cat <<'BANNER'

  ==========================================
    Mobile Claude - Update vault scripts
  ==========================================

  Updates are signature-checked; an unsigned or
  tampered manifest is refused.

BANNER

if [ ! -x "$NODE" ]; then
    printf '  [X] Bundled Node not found at:\n      %s\n\n' "$NODE"
    read -r -n 1 -s -p "  Press any key to close..." _ ; echo
    exit 1
fi

"$NODE" "$BASE/vault/update.js" --apply
RC=$?

echo
read -r -n 1 -s -p "  Press any key to close..." _ ; echo
exit $RC
