#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
if [ ! -d ".venv" ]; then
  python3 -m venv .venv
fi
source .venv/bin/activate
pip install -q -r requirements.txt
HOST="${HOST:-127.0.0.1}"
PORT="${PORT:-5000}"
if command -v waitress-serve >/dev/null 2>&1; then
  echo "Starting School Tracker v2 with Waitress at http://${HOST}:${PORT}"
  exec waitress-serve --listen="${HOST}:${PORT}" server:app
else
  exec python3 server.py
fi
