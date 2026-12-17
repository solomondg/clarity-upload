#!/usr/bin/env bash
# Create a local virtualenv, install dependencies, and link the two commands
# into ~/.local/bin.
set -euo pipefail
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PY="${PYTHON:-python3}"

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
