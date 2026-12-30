#!/usr/bin/env bash
set -u

ROOT="${1:-.}"
OUT="${2:-security-reports}"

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
  printf '%s: gitleaks (exit_code=%s)\n' "$st" "$rc" > "$OUT_ABS/gitleaks-status.txt"
  python3 - "$OUT_ABS/gitleaks-status.json" "$st" "$rc" "$ver" "$out_file" "$note" "$TS" <<'PYEOF'
import json, sys
p, st, rc, ver, of, note, ts = sys.argv[1:]
data = {
    "name": "gitleaks",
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

if ! command -v gitleaks >/dev/null 2>&1; then
  write_status "NOT_RUN_TOOL_MISSING" "127" "" "" "gitleaks command not found in PATH"
  echo "NOT_RUN_TOOL_MISSING: gitleaks"
  exit 127
fi

VER="$(gitleaks version 2>&1 | head -n 1)"
printf '%s\n' "$VER" > "$OUT_ABS/gitleaks-version.txt"

# Raw gitleaks JSON may contain plaintext secrets; keep strictly chmod 600 inside raw/
umask 077
DIR_OUT="$OUT_ABS/raw/gitleaks.json"
GIT_OUT="$OUT_ABS/raw/gitleaks-git-history.json"

if gitleaks dir --help >/dev/null 2>&1; then
  gitleaks dir "$ROOT" --report-format json --report-path "$DIR_OUT" --redact > "$OUT_ABS/raw/gitleaks-dir.log" 2>&1
  RC_DIR=$?
else
  gitleaks detect --no-git --source "$ROOT" --report-format json --report-path "$DIR_OUT" --redact > "$OUT_ABS/raw/gitleaks-dir.log" 2>&1
  RC_DIR=$?
fi

NOTE="Directory scan completed"
RC_GIT=0
if [ -d "$ROOT/.git" ]; then
  if gitleaks git --help >/dev/null 2>&1; then
    gitleaks git "$ROOT" --report-format json --report-path "$GIT_OUT" --redact > "$OUT_ABS/raw/gitleaks-git.log" 2>&1
    RC_GIT=$?
  else
    gitleaks detect --source "$ROOT" --report-format json --report-path "$GIT_OUT" --redact > "$OUT_ABS/raw/gitleaks-git.log" 2>&1
    RC_GIT=$?
  fi
  NOTE="$NOTE; git history scanned"
else
  echo "Git history scan skipped: not a Git repository." > "$OUT_ABS/gitleaks-git-history-status.txt"
  NOTE="$NOTE; git history skipped (not a Git repository)"
fi

# Gitleaks returns exit code 1 when leaks are found (expected non-error scan result)
FINAL_RC=0
if [ "$RC_DIR" -ne 0 ] && [ "$RC_DIR" -ne 1 ]; then
  FINAL_RC="$RC_DIR"
elif [ "$RC_GIT" -ne 0 ] && [ "$RC_GIT" -ne 1 ]; then
  FINAL_RC="$RC_GIT"
fi

if [ "$FINAL_RC" -eq 0 ] && [ -f "$DIR_OUT" ]; then
  write_status "SUCCESS" "$RC_DIR" "$VER" "raw/gitleaks.json" "$NOTE (leaks found if exit_code=1; raw files protected with umask 077)"
else
  write_status "FAILED" "$FINAL_RC" "$VER" "" "$NOTE; execution error (inspect raw/gitleaks-*.log)"
fi

exit "$FINAL_RC"
