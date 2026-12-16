#!/bin/sh
set -eu
cd "$(dirname "$0")"
sha256sum -c SHA256SUMS
sh replay.sh
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
python -I hardware.py > "$t/hardware"
cmp hardware.log "$t/hardware"
python -I matrix.py > "$t/matrix"
cmp matrix.csv "$t/matrix"
echo 'Six chains and all 36 pairings reproduced.'
