#!/usr/bin/env bash
set -u

ROOT="${1:-.}"
OUT_ARG="${2:-}"
LOG_ARG="${3:-}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

ROOT="$(cd "$ROOT" 2>/dev/null && pwd)" || {
  echo "ERROR: directory not found: $ROOT" >&2
  exit 2
}

TS_DIR="$(date +"%Y%m%d-%H%M%S")"
if [ -z "$OUT_ARG" ]; then
  OUT="$ROOT/security-reports/$TS_DIR"
else
  OUT="$OUT_ARG"
  if [ "${ALLOW_OVERWRITE:-0}" != "1" ] && { [ -f "$OUT/security-report.md" ] || [ -f "$OUT/execution-summary.json" ]; }; then
    OUT="$OUT/$TS_DIR"
  fi
fi

mkdir -p "$OUT/raw"
chmod 700 "$OUT/raw" 2>/dev/null || true
OUT_ABS="$(cd "$OUT" && pwd)"

echo "Starting JavaLens 洞见 (java-security-audit) local read-only scan"
echo "  Target : $ROOT"
echo "  Output : $OUT_ABS"
if [ -n "$LOG_ARG" ]; then
  echo "  Logs   : $LOG_ARG"
fi

bash "$SCRIPT_DIR/detect-project.sh" "$ROOT" "$OUT_ABS" > /dev/null 2>&1
S_DETECT=$?

bash "$SCRIPT_DIR/scan-static.sh" "$ROOT" "$OUT_ABS" >/dev/null 2>&1
S_SEMGREP=$?

bash "$SCRIPT_DIR/scan-dependencies.sh" "$ROOT" "$OUT_ABS" >/dev/null 2>&1
S_DC=$?

bash "$SCRIPT_DIR/scan-secrets.sh" "$ROOT" "$OUT_ABS" >/dev/null 2>&1
S_GITLEAKS=$?

python3 "$SCRIPT_DIR/prescan-java.py" "$ROOT" "$OUT_ABS"
S_PRESCAN=$?

bash "$SCRIPT_DIR/scan-logs.sh" "$LOG_ARG" "$OUT_ABS" >/dev/null 2>&1
S_LOGS=$?

# Runtime telemetry is only evaluated when user explicitly provides EDR/audit/process/network evidence
python3 - "$OUT_ABS/runtime-evidence-status.json" <<'PYEOF'
import json, sys
from datetime import datetime, timezone
p = sys.argv[1]
data = {
    "name": "runtime-evidence",
    "version": "1.1.0",
    "status": "NOT_RUN_NO_EVIDENCE",
    "exit_code": 0,
    "output_file": None,
    "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "notes": "No host/EDR/Wazuh/Falco/network/process runtime telemetry provided; do not extrapolate runtime conclusions from static analysis.",
}
with open(p, "w", encoding="utf-8") as f:
    json.dump(data, f, ensure_ascii=False, indent=2)
    f.write("\n")
PYEOF

python3 "$SCRIPT_DIR/aggregate-results.py" "$OUT_ABS"
S_AGG=$?

python3 - "$OUT_ABS" "$ROOT" "$S_DETECT" "$S_SEMGREP" "$S_DC" "$S_GITLEAKS" "$S_PRESCAN" "$S_LOGS" "$S_AGG" <<'PYEOF'
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

out_dir = Path(sys.argv[1])
root = sys.argv[2]
codes = {
    "detect_project": int(sys.argv[3]),
    "semgrep": int(sys.argv[4]),
    "dependency_check": int(sys.argv[5]),
    "gitleaks": int(sys.argv[6]),
    "builtin_prescan": int(sys.argv[7]),
    "log_scanner": int(sys.argv[8]),
    "aggregate": int(sys.argv[9]),
}

tools = []
for fn in (
    "semgrep-status.json",
    "dependency-check-status.json",
    "gitleaks-status.json",
    "prescan-status.json",
    "log-scan-status.json",
    "runtime-evidence-status.json",
):
    p = out_dir / fn
    if p.exists():
        try:
            tools.append(json.loads(p.read_text(encoding="utf-8")))
        except Exception:
            pass

summary = {
    "tool_brand": "JavaLens 洞见",
    "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "target_root": root,
    "output_dir": str(out_dir),
    "mode": "local-readonly",
    "exit_codes": codes,
    "tools": tools,
    "artifacts": {
        "project_profile": "project-profile.json",
        "triage_summary": "triage-summary.md",
        "candidates": "candidates.json",
        "attack_events": "attack-events.json" if (out_dir / "attack-events.json").is_file() else None,
        "raw_dir": "raw/",
    },
    "reminders": [
        "Ensure security-reports/ is added to .gitignore before committing.",
        "Clean up raw/ subdirectory after review if external scanners wrote raw JSON files.",
    ],
}

(out_dir / "execution-summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

txt_lines = [
    f"Target: {root}",
    f"Output: {out_dir}",
    f"Timestamp: {summary['timestamp']}",
]
for t in tools:
    txt_lines.append(f"- {t.get('name')}: {t.get('status')} (exit_code={t.get('exit_code')}) - {t.get('notes', '')}")
txt_lines.append("")
txt_lines.append("Reminders:")
txt_lines.append("- Add security-reports/ to .gitignore to avoid committing audit artifacts.")
txt_lines.append("- Review and remove raw/ (chmod 700) after triage is complete.")
(out_dir / "execution-summary.txt").write_text("\n".join(txt_lines) + "\n", encoding="utf-8")
PYEOF

echo "Finished read-only scan. Triage summary: $OUT_ABS/triage-summary.md"
echo "Reminder: add security-reports/ to .gitignore and clean up $OUT_ABS/raw/ after review."
exit 0
