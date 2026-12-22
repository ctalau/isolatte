#!/usr/bin/env bash
# Build the same validator and proof against a different, recursive DTD.
set -eu
cd "$(dirname "$0")"
mkdir -p build
work=$(mktemp -d build/recursive.XXXXXXXX)
trap 'rm -rf "$work"' EXIT
cp -r *.mjs src specs proofs build.sh validate.py "$work/"
cd "$work"
cat >tree.dtd <<'DTD'
<!-- Recursive content, grouped repetition and an unrestricted element. -->
<!ELEMENT tree (leaf | branch)*>
<!ELEMENT leaf EMPTY>
<!ELEMENT branch (tree, note?)>
<!ELEMENT note ANY>
DTD
./build.sh tree.dtd
python3 - <<'PY'
from validate import validate

for xml in ['<tree/>', '<tree><leaf/><branch><tree/><note>a<leaf/></note></branch></tree>']:
    assert validate(xml.encode(), 'tree')[0], xml
for xml in ['<tree><branch/></tree>', '<tree><branch><note/><tree/></branch></tree>',
            '<tree><branch><tree/><note><unknown/></note></branch></tree>']:
    assert not validate(xml.encode(), 'tree')[0], xml
print('Recursive schema proved and tested.')
PY
