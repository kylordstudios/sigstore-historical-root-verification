#!/bin/sh
set -eu
cd "$(dirname "$0")"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
python -B verify.py > "$tmp/python"
node crosscheck.cjs > "$tmp/node"
python -B controls.py > "$tmp/controls"
python -B identities.py > "$tmp/identities"
for file in python node controls identities
do
    diff -u "$file.log" "$tmp/$file"
done
diff -u "$tmp/python" "$tmp/node"
echo "All four records reproduced. Origin remains unauthenticated."
