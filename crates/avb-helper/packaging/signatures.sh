#!/bin/bash
# The signatures each side asks of the other are valid requirements.
set -euo pipefail
cd "$(dirname "$0")"
found=0
# shellcheck disable=SC1003
while read -r requirement; do
    csreq -r="$requirement" -t
    found=$((found + 1))
done < <(sed -n 's/^    c"\(anchor.*\)",$/\1/p' ../src/protocol.rs | tr -d '\\')
[ "$found" = 2 ]
