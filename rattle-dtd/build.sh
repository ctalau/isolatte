#!/usr/bin/env bash
set -eu
cd "$(dirname "$0")"
mkdir -p build
rm -f build/dtd
node generate.mjs "$@"
rattle-run --proved --name dtd --build-only -o build/dtd .
cp tokens.json build/tokens.json
