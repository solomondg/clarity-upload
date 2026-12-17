#!/usr/bin/env bash
# Create a local virtualenv, install dependencies, and link the two commands
# into ~/.local/bin.
set -euo pipefail
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PY="${PYTHON:-python3}"

# The Clarity provider library (Dexcom G7 app key table + session-key decoder)
# is extracted from the public Juggluco 11.5.6 APK rather than redistributed in
# this repo. Set JUGGLUCO_APK=/path/to/Juggluco-11.5.6.apk to skip the download.
fetch_provider() {
    local so="$DIR/assets/liblibre_receiver_skb.so"
    [ -s "$so" ] && return
    mkdir -p "$DIR/assets"
    local apk="${JUGGLUCO_APK:-}"
    local tmp=""
    if [ -z "$apk" ]; then
        tmp="$(mktemp -d)"
        apk="$tmp/Juggluco-11.5.6.apk"
        echo "Downloading Juggluco 11.5.6 APK for the Clarity provider library (~34 MB)..."
        curl -fsSL -o "$apk" "https://sourceforge.net/projects/juggluco/files/Juggluco-11.5.6.apk/download"
    fi
    "$PY" - "$apk" "$so" <<'PYEOF'
import hashlib, os, sys, zipfile
apk, out = sys.argv[1], sys.argv[2]
want = "7b946a3012ad278a74c9cccfc7da615582a494ae963439e8c9f0b6931b7fa038"
with zipfile.ZipFile(apk) as z:
    data = z.read("lib/arm64-v8a/liblibre_receiver_skb.so")
got = hashlib.sha256(data).hexdigest()
if got != want:
    raise SystemExit(f"provider library hash mismatch: {got}")
tmp = out + ".tmp"
open(tmp, "wb").write(data)
os.replace(tmp, out)
print("Extracted", out)
PYEOF
    if [ -n "$tmp" ]; then rm -rf "$tmp"; fi
}

fetch_provider

if [ ! -x "$DIR/.venv/bin/python" ]; then
    if command -v uv >/dev/null 2>&1; then
        uv venv "$DIR/.venv"
    else
        "$PY" -m venv "$DIR/.venv"
    fi
fi

if command -v uv >/dev/null 2>&1; then
    uv pip install --python "$DIR/.venv/bin/python" -r "$DIR/requirements.txt"
else
    "$DIR/.venv/bin/python" -m pip install --upgrade pip >/dev/null
    "$DIR/.venv/bin/python" -m pip install -r "$DIR/requirements.txt"
fi

mkdir -p "$HOME/.local/bin"
ln -sf "$DIR/clarity-upload" "$HOME/.local/bin/clarity-upload"
ln -sf "$DIR/clarity-backfill" "$HOME/.local/bin/clarity-backfill"

echo
echo "Installed. Commands linked in $HOME/.local/bin:"
echo "  clarity-upload login    # sign in to Dexcom"
echo "  clarity-upload upload   # upload from Nightscout"
echo "  clarity-backfill CSV    # upload an xDrip+ CSV with a progress bar"
echo
echo "Make sure $HOME/.local/bin is on your PATH."
