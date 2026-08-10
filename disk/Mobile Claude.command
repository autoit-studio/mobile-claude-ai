#!/bin/bash
# Double-click this on macOS. Everything lives in .mca/vault/launch.sh.
exec "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/.mca/vault/launch.sh" "$@"
