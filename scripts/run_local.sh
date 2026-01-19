#!/usr/bin/env bash
set -euo pipefail

python3 -m venv .venv
source .venv/bin/activate
pip install -r services/backend/requirements.txt
python3 services/backend/app/main.py
