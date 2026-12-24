#!/bin/sh
set -eu
cd "$(dirname "$0")"
if [ ! -x .venv/bin/python ]; then python3 -m venv .venv; fi
if ! .venv/bin/python -c 'import cryptography' >/dev/null 2>&1; then
  .venv/bin/python -m pip install -r requirements.txt
fi
echo 'Open http://localhost:8787 once the monitor starts.'
exec .venv/bin/python cybwatch.py "$@"
