#!/usr/bin/env bash
set -euo pipefail
python -m pip install --upgrade pip >/dev/null
python -m pip install -r requirements.txt >/dev/null
python secret_scanner.py --scan . --report output.json
pytest -q
echo "Report generated at output.json"
