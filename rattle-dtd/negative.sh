#!/usr/bin/env bash
# Check the certificate independently of the executable's table.
set -eu
cd "$(dirname "$0")"
mkdir -p build
work=$(mktemp -d build/broken.XXXXXXXX)
trap 'rm -rf "$work"' EXIT
cp -r src specs proofs "$work/"
# In the example, this state expects a title. Corrupt *both* tables,
# keeping them consistent with each other but contradicting the DTD.
sed -i 's/step S0 E_title = S6/step S0 E_title = S5/' "$work/specs/Table.antt"
sed -i '0,/E_title => S6,/s//E_title => S5,/' "$work/src/table.rt"
grep -q 'step S0 E_title = S5' "$work/specs/Table.antt"
grep -q 'E_title => S5,' "$work/src/table.rt"
if rattle-run --proved --name dtd --build-only -o "$work/dtd" "$work" >"$work/log" 2>&1; then
    echo "broken table passed the proof" >&2
    exit 1
fi
grep -q 'Certificate.antt' "$work/log" || { cat "$work/log"; exit 1; }
head -n 10 "$work/log"
