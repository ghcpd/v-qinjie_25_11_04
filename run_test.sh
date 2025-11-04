#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PYTHON_BIN="${PYTHON:-python}"

cd "$ROOT_DIR"

if [ -f "requirements.txt" ]; then
  "$PYTHON_BIN" -m pip install --quiet --upgrade pip
  if [ -s "requirements.txt" ]; then
    "$PYTHON_BIN" -m pip install --quiet -r requirements.txt
  fi
fi

"$PYTHON_BIN" -m unittest discover -s tests -p "test_*.py"
"$PYTHON_BIN" - <<'PYCODE'
from pathlib import Path

from secrets_scanner import write_report

output = Path("output.json")
report = write_report(output)
print(f"Security report written to {output.resolve()}")
print(f"Total findings: {report['summary']['total_findings']}")
PYCODE
