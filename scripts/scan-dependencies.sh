#!/usr/bin/env bash
set -u

ROOT="${1:-.}"
OUT="${2:-security-reports}"

ROOT="$(cd "$ROOT" 2>/dev/null && pwd)" || {
  echo "ERROR: directory not found: $ROOT" >&2
  exit 2
}

mkdir -p "$OUT/raw/dependency-check"
chmod 700 "$OUT/raw" "$OUT/raw/dependency-check" 2>/dev/null || true
OUT_ABS="$(cd "$OUT" && pwd)"
TS="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

write_status() {
  local st="$1"
  local rc="$2"
  local ver="$3"
  local out_file="$4"
  local note="$5"
  printf '%s: dependency-check (exit_code=%s)\n' "$st" "$rc" > "$OUT_ABS/dependency-check-status.txt"
  python3 - "$OUT_ABS/dependency-check-status.json" "$st" "$rc" "$ver" "$out_file" "$note" "$TS" <<'PYEOF'
import json, sys
p, st, rc, ver, of, note, ts = sys.argv[1:]
data = {
    "name": "dependency-check",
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

CMD=""
if command -v dependency-check.sh >/dev/null 2>&1; then
  CMD="dependency-check.sh"
elif command -v dependency-check >/dev/null 2>&1; then
  CMD="dependency-check"
fi

if [ -z "$CMD" ]; then
  write_status "NOT_RUN_TOOL_MISSING" "127" "" "" "OWASP Dependency-Check CLI not found in PATH"
  echo "NOT_RUN_TOOL_MISSING: OWASP Dependency-Check CLI"
  exit 127
fi

VER="$("$CMD" --version 2>&1 | head -n 1 || true)"
printf '%s\n' "$VER" > "$OUT_ABS/dependency-check-version.txt"

umask 077
RAW_DIR="$OUT_ABS/raw/dependency-check"
NOTE="Standard scan"

# Build argument list safely without leaking NVD_API_KEY into logs/status
set -- --project "java-security-audit" --scan "$ROOT" --format JSON --out "$RAW_DIR" \
  --exclude "**/security-reports/**" \
  --exclude "**/node_modules/**" \
  --exclude "**/dist/**" \
  --exclude "**/ruoyi-ui/**" \
  --exclude "**/.git/**"

if [ "${DC_OFFLINE:-0}" = "1" ]; then
  set -- "$@" --noupdate
  NOTE="Offline mode (--noupdate); verify local NVD DB freshness"
fi

if [ -n "${NVD_API_KEY:-}" ]; then
  set -- "$@" --nvdApiKey "$NVD_API_KEY"
  NOTE="$NOTE; NVD API key provided via environment (redacted)"
fi

"$CMD" "$@" > "$OUT_ABS/raw/dependency-check.log" 2>&1
RC=$?

JSON_OUT="$RAW_DIR/dependency-check-report.json"
if [ "$RC" -eq 0 ] && [ -f "$JSON_OUT" ]; then
  write_status "SUCCESS" "$RC" "$VER" "raw/dependency-check/dependency-check-report.json" "$NOTE"
elif [ -f "$JSON_OUT" ]; then
  write_status "FAILED" "$RC" "$VER" "raw/dependency-check/dependency-check-report.json" "$NOTE; non-zero exit code"
else
  write_status "FAILED" "$RC" "$VER" "" "$NOTE; failed without JSON report (check NVD DB / raw/dependency-check.log)"
fi

exit "$RC"
