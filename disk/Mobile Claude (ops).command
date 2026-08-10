#!/bin/bash
# Same as "Mobile Claude.command" but also delivers session-scoped secrets,
# which are shredded when the vault closes.
exec "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/.mca/vault/launch.sh" --ops "$@"
