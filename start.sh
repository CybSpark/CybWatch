#!/bin/sh
set -eu
cd "$(dirname "$0")"
if [ ! -x .venv/bin/python ]; then python3 -m venv .venv; fi
if ! .venv/bin/python -c 'import cryptography; assert cryptography.__version__ == "50.0.2"' >/dev/null 2>&1; then
  .venv/bin/python -m pip install -r requirements.txt
fi
echo 'Open the private dashboard link printed by CybWatch once it starts.'
exec .venv/bin/python cybwatch.py "$@"
