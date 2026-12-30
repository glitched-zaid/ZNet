#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
if command -v python3 >/dev/null 2>&1; then
  python3 -c "import psutil" >/dev/null 2>&1 || python3 -m pip install --quiet --disable-pip-version-check psutil >/dev/null 2>&1 || true
  exec python3 app.py "$@"
else
  echo "Python 3 is required. Install python3 and try again."
  exit 1
fi
