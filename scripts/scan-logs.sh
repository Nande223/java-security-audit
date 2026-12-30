#!/usr/bin/env bash
set -u

LOG_TARGET="${1:-}"
OUT="${2:-security-reports}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

mkdir -p "$OUT"
OUT_ABS="$(cd "$OUT" && pwd)"
TS="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

if [ -z "$LOG_TARGET" ]; then
  python3 - "$OUT_ABS/log-scan-status.json" "$TS" <<'PYEOF'
import json, sys
p, ts = sys.argv[1:]
data = {
    "name": "log-scanner",
    "version": "1.1.0",
    "status": "NOT_RUN_NO_EVIDENCE",
    "exit_code": 0,
    "output_file": None,
    "timestamp": ts,
    "notes": "No attack log file or directory provided by user.",
}
with open(p, "w", encoding="utf-8") as f:
    json.dump(data, f, ensure_ascii=False, indent=2)
    f.write("\n")
PYEOF
  echo "NOT_RUN_NO_EVIDENCE: log-scanner (no log path provided)"
  exit 0
fi

if [ ! -e "$LOG_TARGET" ]; then
  echo "ERROR: log path not found: $LOG_TARGET" >&2
  exit 2
fi

python3 "$SCRIPT_DIR/scan-logs.py" "$LOG_TARGET" "$OUT_ABS"
exit $?
