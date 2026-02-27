#!/usr/bin/env bash
set -euo pipefail
PORT="${1:-8127}"

python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

exec uvicorn main:app --host 0.0.0.0 --port "$PORT"
