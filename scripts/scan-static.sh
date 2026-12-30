#!/usr/bin/env bash
set -u

ROOT="${1:-.}"
OUT="${2:-security-reports}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
RULES="$SCRIPT_DIR/../rules/semgrep"

ROOT="$(cd "$ROOT" 2>/dev/null && pwd)" || {
  echo "ERROR: directory not found: $ROOT" >&2
  exit 2
}

mkdir -p "$OUT/raw"
chmod 700 "$OUT/raw" 2>/dev/null || true
OUT_ABS="$(cd "$OUT" && pwd)"
TS="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

write_status() {
  local st="$1"
  local rc="$2"
  local ver="$3"
  local out_file="$4"
  local note="$5"
  printf '%s: semgrep (exit_code=%s)\n' "$st" "$rc" > "$OUT_ABS/semgrep-status.txt"
  python3 - "$OUT_ABS/semgrep-status.json" "$st" "$rc" "$ver" "$out_file" "$note" "$TS" <<'PYEOF'
import json, sys
p, st, rc, ver, of, note, ts = sys.argv[1:]
data = {
    "name": "semgrep",
    "version": ver or None,
    "status": st,
    "exit_code": int(rc),
    "output_file": of or None,
    "timestamp": ts,
    "notes": note,
}
with open(p, "w", encoding="utf-8") as f:
    json.dump(data, f, ensure_ascii=False, indent=2)
    f.write("\n")
PYEOF
}

if ! command -v semgrep >/dev/null 2>&1; then
  write_status "NOT_RUN_TOOL_MISSING" "127" "" "" "semgrep command not found in PATH"
  echo "NOT_RUN_TOOL_MISSING: semgrep"
  exit 127
fi

VER="$(semgrep --version 2>&1 | head -n 1)"
printf '%s\n' "$VER" > "$OUT_ABS/semgrep-version.txt"

umask 077
RAW_OUT="$OUT_ABS/raw/semgrep.json"

semgrep scan \
  --config "$RULES" \
  --exclude ".git" \
  --exclude "target" \
  --exclude "build" \
  --exclude ".gradle" \
  --exclude "node_modules" \
  --exclude "dist" \
  --exclude "ruoyi-ui" \
  --exclude "frontend" \
  --exclude "security-reports" \
  --exclude "$OUT_ABS" \
  --json \
  --output "$RAW_OUT" \
  "$ROOT" > "$OUT_ABS/raw/semgrep.log" 2>&1
RC=$?

if [ "$RC" -eq 0 ] && [ -f "$RAW_OUT" ]; then
  write_status "SUCCESS" "$RC" "$VER" "raw/semgrep.json" "Executed with bundled rules/semgrep/"
elif [ -f "$RAW_OUT" ]; then
  write_status "FAILED" "$RC" "$VER" "raw/semgrep.json" "Semgrep exited with non-zero code; inspect raw/semgrep.log"
else
  write_status "FAILED" "$RC" "$VER" "" "Semgrep failed without producing JSON output; inspect raw/semgrep.log"
fi

exit "$RC"
