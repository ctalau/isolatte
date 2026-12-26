#!/usr/bin/env bash
# Build inside the experiment's ignored cache. Never zip the working tree.
set -euo pipefail
cd "$(dirname "$0")/.."
[[ "$(uname -sm)" == "Linux x86_64" ]] || { echo "Build on Linux x86_64." >&2; exit 1; }
work="$PWD/.cache/package"
mkdir -p "$work" dist
python="$work/env/bin/python"
if [[ ! -x "$python" ]]; then
    uv venv --python 3.12.14 "$work/env"
fi
uv pip sync --python "$python" packaging/requirements-linux.txt
"$python" -c 'import tkinter'
if [[ ! -f .cache/pb/model.int8.onnx ]]; then
    "$python" -m checker.setup pb
fi

# Standalone Python distributions can keep their Tcl/Tk libs beside libpython.
lib=$("$python" -c 'import sys; print(sys.base_prefix + "/lib")')
LD_LIBRARY_PATH="$lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" \
PYINSTALLER_CONFIG_DIR="$work/pyinstaller" \
"$python" -m PyInstaller --onedir --noconfirm --noupx --log-level WARN \
    --distpath "$work/dist" --workpath "$work/build" --specpath "$work" \
    --paths "$PWD" --name isolatte \
    --exclude-module huggingface_hub --exclude-module onnx --exclude-module setuptools \
    --exclude-module onnxruntime.quantization --exclude-module onnxruntime.transformers \
    --exclude-module baselines.roberta --exclude-module baselines.kotoshu \
    --exclude-module baselines.languagetool --exclude-module checker.setup \
    packaging/launcher.py

# PyInstaller would otherwise copy these from our build host and raise the
# minimum glibc version from 2.28 to 2.38. Use the desktop's GCC runtime.
rm -f "$work/dist/isolatte/_internal/"{libstdc++.so.6,libgcc_s.so.1}
"$python" packaging/assets.py "$work/dist/isolatte"
archive="$PWD/dist/isolatte-linux-x86_64.zip"
# Start a fresh archive so removed files cannot survive a rebuild.
stage=$(mktemp -d "$work/stage.XXXXXXXX")
trap 'rm -rf "$stage"' EXIT
(cd "$work/dist" && zip -q -4 -X -r -y "$stage/app.zip" isolatte)
unzip -q "$stage/app.zip" -d "$stage"
"$python" packaging/smoke.py "$stage/isolatte/isolatte"
test "$(stat -c %s "$stage/app.zip")" -lt 200000000
mv "$stage/app.zip" "$archive"
du -sb "$stage/isolatte" "$archive"
sha256sum "$archive"
