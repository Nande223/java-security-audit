#!/usr/bin/env python3
"""Validate final security-findings.json and security-report.md against schema & secret-redaction gate.

Pure Python 3 stdlib (zero third-party dependencies).
Exit code 0 = PASS; non-zero = FAIL with detailed diagnostic errors.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any, List, Tuple

VALID_SEVERITIES = {"P0", "P1", "P2", "P3", "INFO"}
VALID_CONFIDENCES = {"HIGH", "MEDIUM", "LOW"}
VALID_STATUSES = {"CONFIRMED", "POTENTIAL", "NEEDS_REVIEW", "FALSE_POSITIVE", "NOT_RUN"}
VALID_SOURCES = {"semgrep", "dependency-check", "gitleaks", "builtin-prescan", "ai-audit", "hybrid"}
VALID_SCOPES = {"prod", "test-secrets-only", "config", "dependency"}
VALID_TOOL_NAMES = {"semgrep", "dependency-check", "gitleaks", "builtin-prescan", "log-scanner", "runtime-evidence"}
VALID_TOOL_STATUSES = {
    "SUCCESS",
    "FAILED",
    "NOT_RUN_TOOL_MISSING",
    "NOT_RUN_NOT_APPLICABLE",
    "NOT_RUN_NO_EVIDENCE",
}
VALID_ATTACK_STATUSES = {
    "ATTEMPT_SUSPECTED",
    "ACTIVITY_SUSPECTED",
    "EXECUTION_EVIDENCE",
    "POSSIBLE_COMPROMISE",
    "INCONCLUSIVE",
    "FALSE_POSITIVE",
    "NOT_RUN_NO_EVIDENCE",
}
VALID_ATTACK_SEVERITIES = {"Critical", "High", "Medium", "Low", "Info"}

FINDING_REQUIRED = [
    "id", "title", "category", "severity", "confidence", "status", "file", "description", "recommendation"
]
FINDING_ALLOWED = set(FINDING_REQUIRED) | {
    "cwe", "source", "scope", "line", "end_line", "rule_id", "component",
    "evidence", "data_flow", "preconditions", "verification", "false_positive_reason",
}

REPORT_REQUIRED = [
    "metadata", "project_profile", "tools", "summary", "findings", "special_checks", "limitations"
]

# High-confidence plaintext secret leak detectors (internal IPs/hostnames are explicitly ALLOWED)
LEAK_PATTERNS: List[Tuple[str, re.Pattern[str]]] = [
    ("Unredacted PEM private key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?!\[REDACTED\])")),
    ("Unredacted AWS AccessKeyId", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Unredacted Aliyun AccessKeyId", re.compile(r"\bLTAI[A-Za-z0-9]{12,30}\b")),
    ("Unredacted GitHub Token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{16,}\b")),
    ("Unredacted full JWT token", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("Unredacted JDBC password", re.compile(r"(?i)jdbc:[^\s\"']*password=(?!\*+\b|\$\{)[^&\s\"']{4,}")),
    ("Unredacted known Shiro default Base64 CipherKey", re.compile(r"(?:kPH\+bIxk5D2deZiIxcaaaA==|4AvVhmFLUs0KTA3Kprsdag==|2AvVhdsgUs0FSA3SDFAdag==)")),
    (
        "Unredacted secret/password/accessKeySecret literal",
        re.compile(
            r'(?i)\b(?:accessKeySecret|access-key-secret|secretKey|secret-key|jwt-secret|jwtSecret)\s*[:=]\s*["\']?(?!\$\{)(?![A-Za-z0-9]{0,4}\*{3,})[A-Za-z0-9+/=_-]{10,}["\']?'
        ),
    ),
]


def scan_for_secret_leaks(content: str, label: str) -> List[str]:
    errs: List[str] = []
    for lineno, line in enumerate(content.splitlines(), 1):
        for desc, pat in LEAK_PATTERNS:
            if pat.search(line):
                errs.append(f"[SECRET_LEAK_GATE] {label}:{lineno} -> {desc}")
    return errs


def validate_json_report(json_path: Path, exec_summary_path: Path | None = None) -> List[str]:
    errs: List[str] = []
    if not json_path.is_file():
        return [f"[JSON] File not found: {json_path}"]
    raw_text = json_path.read_text(encoding="utf-8", errors="ignore")
    try:
        doc = json.loads(raw_text)
    except Exception as exc:
        return [f"[JSON] Invalid JSON syntax: {exc}"]

    if not isinstance(doc, dict):
        return ["[JSON] Root must be a JSON object"]

    for req in REPORT_REQUIRED:
        if req not in doc:
            errs.append(f"[JSON] Missing required top-level field: {req}")

    # metadata
    meta = doc.get("metadata")
    if isinstance(meta, dict):
        for k in ("project_name", "project_path", "scan_time", "audit_scope", "mode", "skill_version"):
            if not meta.get(k):
                errs.append(f"[JSON] metadata.{k} is required and must be non-empty")
        if meta.get("mode") != "local-readonly":
            errs.append(f"[JSON] metadata.mode must be 'local-readonly', got {meta.get('mode')!r}")
    else:
        errs.append("[JSON] metadata must be an object")

    # tools
    tools = doc.get("tools")
    tool_status_map = {}
    if isinstance(tools, list) and len(tools) >= 1:
        for idx, t in enumerate(tools):
            if not isinstance(t, dict):
                errs.append(f"[JSON] tools[{idx}] must be an object")
                continue
            name = t.get("name")
            st = t.get("status")
            if name not in VALID_TOOL_NAMES:
                errs.append(f"[JSON] tools[{idx}].name invalid: {name!r}")
            if st not in VALID_TOOL_STATUSES:
                errs.append(f"[JSON] tools[{idx}].status invalid: {st!r}")
            if name:
                tool_status_map[name] = st
    else:
        errs.append("[JSON] tools must be a non-empty array")

    # Cross-check against execution-summary.json if provided (prevents fabricating SUCCESS for missing tools)
    if exec_summary_path and exec_summary_path.is_file():
        try:
            es = json.loads(exec_summary_path.read_text(encoding="utf-8"))
            for t in es.get("tools", []):
                tname, tst = t.get("name"), t.get("status")
                if tst == "NOT_RUN_TOOL_MISSING" and tool_status_map.get(tname) == "SUCCESS":
                    errs.append(
                        f"[HONESTY_GATE] Tool {tname} was NOT_RUN_TOOL_MISSING in execution-summary.json but reported as SUCCESS"
                    )
        except Exception:
            pass

    # findings
    findings = doc.get("findings")
    seen_ids = set()
    calc_sev_effective = {"P0": 0, "P1": 0, "P2": 0, "P3": 0, "INFO": 0}
    calc_status = {"CONFIRMED": 0, "POTENTIAL": 0, "NEEDS_REVIEW": 0, "FALSE_POSITIVE": 0, "NOT_RUN": 0}

    if isinstance(findings, list):
        for idx, f in enumerate(findings):
            if not isinstance(f, dict):
                errs.append(f"[JSON] findings[{idx}] must be an object")
                continue
            for req in FINDING_REQUIRED:
                if req not in f or f[req] in (None, ""):
                    errs.append(f"[JSON] findings[{idx}] missing required field: {req}")
            unknown = set(f.keys()) - FINDING_ALLOWED
            if unknown:
                errs.append(f"[JSON] findings[{idx}] has disallowed extra fields: {sorted(unknown)}")

            fid = f.get("id")
            if isinstance(fid, str):
                if fid in seen_ids:
                    errs.append(f"[JSON] Duplicate finding id: {fid}")
                seen_ids.add(fid)
                if not re.match(r"^[A-Z0-9_-]+$", fid):
                    errs.append(f"[JSON] findings[{idx}].id invalid format: {fid!r}")

            sev = f.get("severity")
            conf = f.get("confidence")
            st = f.get("status")
            if sev not in VALID_SEVERITIES:
                errs.append(f"[JSON] findings[{idx}].severity invalid: {sev!r}")
            if conf not in VALID_CONFIDENCES:
                errs.append(f"[JSON] findings[{idx}].confidence invalid: {conf!r}")
            if st not in VALID_STATUSES:
                errs.append(f"[JSON] findings[{idx}].status invalid: {st!r}")
            if "source" in f and f["source"] not in VALID_SOURCES:
                errs.append(f"[JSON] findings[{idx}].source invalid: {f['source']!r}")
            if "scope" in f and f["scope"] not in VALID_SCOPES:
                errs.append(f"[JSON] findings[{idx}].scope invalid: {f['scope']!r}")
            if f.get("cwe") is not None and not re.match(r"^CWE-[0-9]+$", str(f["cwe"])):
                errs.append(f"[JSON] findings[{idx}].cwe invalid format: {f['cwe']!r}")
            if f.get("line") is not None and (not isinstance(f["line"], int) or f["line"] < 1):
                errs.append(f"[JSON] findings[{idx}].line must be integer >= 1 or null")
            if st == "FALSE_POSITIVE" and not (f.get("false_positive_reason") or f.get("description")):
                errs.append(f"[JSON] findings[{idx}] is FALSE_POSITIVE but lacks false_positive_reason")

            if st in calc_status:
                calc_status[st] += 1
            if st in ("CONFIRMED", "POTENTIAL") and sev in calc_sev_effective:
                calc_sev_effective[sev] += 1
    else:
        errs.append("[JSON] findings must be an array")

    # summary consistency
    summary = doc.get("summary")
    if isinstance(summary, dict):
        by_sev = summary.get("by_severity")
        by_st = summary.get("by_status")
        if by_sev != calc_sev_effective:
            errs.append(
                f"[JSON] summary.by_severity mismatch (must count CONFIRMED+POTENTIAL only): "
                f"got {by_sev}, expected {calc_sev_effective}"
            )
        if by_st != calc_status:
            errs.append(f"[JSON] summary.by_status mismatch: got {by_st}, expected {calc_status}")
    else:
        errs.append("[JSON] summary must be an object")

    # Optional attack_events validation & escalation honesty gate
    attack_events = doc.get("attack_events")
    runtime_status = tool_status_map.get("runtime-evidence")
    if isinstance(doc.get("attack_events_summary"), dict):
        runtime_status = doc["attack_events_summary"].get("runtime_audit_status") or runtime_status
    if attack_events is not None:
        if not isinstance(attack_events, list):
            errs.append("[JSON] attack_events must be an array when present")
        else:
            seen_atk_ids = set()
            for idx, ev in enumerate(attack_events):
                if not isinstance(ev, dict):
                    errs.append(f"[JSON] attack_events[{idx}] must be an object")
                    continue
                for req in ("id", "event_type", "status", "severity", "confidence", "title", "source", "evidence", "assessment"):
                    if not ev.get(req):
                        errs.append(f"[JSON] attack_events[{idx}] missing required field: {req}")
                aid = ev.get("id")
                if isinstance(aid, str):
                    if aid in seen_atk_ids:
                        errs.append(f"[JSON] Duplicate attack_event id: {aid}")
                    seen_atk_ids.add(aid)
                ast = ev.get("status")
                if ast not in VALID_ATTACK_STATUSES:
                    errs.append(f"[JSON] attack_events[{idx}].status invalid: {ast!r}")
                if ev.get("severity") not in VALID_ATTACK_SEVERITIES:
                    errs.append(f"[JSON] attack_events[{idx}].severity invalid: {ev.get('severity')!r}")
                if ev.get("confidence") not in VALID_CONFIDENCES:
                    errs.append(f"[JSON] attack_events[{idx}].confidence invalid: {ev.get('confidence')!r}")
                if runtime_status == "NOT_RUN_NO_EVIDENCE" and ast in ("EXECUTION_EVIDENCE", "POSSIBLE_COMPROMISE"):
                    errs.append(
                        f"[HONESTY_GATE] attack_events[{idx}] ({aid}) claims {ast} while runtime-evidence is NOT_RUN_NO_EVIDENCE"
                    )

    errs.extend(scan_for_secret_leaks(raw_text, str(json_path)))
    return errs


def validate_md_report(md_path: Path) -> List[str]:
    errs: List[str] = []
    if not md_path.is_file():
        return [f"[MD] File not found: {md_path}"]
    text = md_path.read_text(encoding="utf-8", errors="ignore")

    required_markers = [
        ("Section 1 (基本信息/扫描范围)", r"##\s*1\."),
        ("Section 2 (技术栈)", r"##\s*2\."),
        ("Section 3 (工具执行)", r"##\s*3\."),
        ("Section 4 (风险摘要)", r"##\s*4\."),
        ("Section 5 (主漏洞详情)", r"##\s*5\."),
        ("Section 6 (待复核/误报)", r"##\s*6\."),
        ("Section 7 (专项检查)", r"##\s*7\."),
        ("Section 8 (未覆盖与限制)", r"##\s*8\."),
        ("Section 9 (修复优先级)", r"##\s*9\."),
        ("Section 10 (结论与安全提醒)", r"##\s*10\."),
        ("Read-only declaration (只读/未修改)", r"(?:只读|未修改)"),
        (".gitignore / raw cleanup reminder", r"(?:\.gitignore|raw/)"),
    ]
    for label, pat in required_markers:
        if not re.search(pat, text):
            errs.append(f"[MD] Missing required content: {label}")

    errs.extend(scan_for_secret_leaks(text, str(md_path)))
    return errs


def validate_attack_md_report(md_path: Path) -> List[str]:
    errs: List[str] = []
    if not md_path.is_file():
        return [f"[ATTACK_MD] File not found: {md_path}"]
    text = md_path.read_text(encoding="utf-8", errors="ignore")
    for label, pat in (
        ("Section 1 (基本信息与取证范围)", r"##\s*1\."),
        ("Section 2 (攻击事件摘要)", r"##\s*2\."),
        ("Section 3 (攻击链时间线)", r"##\s*3\."),
        ("Section 4 (攻击日志事件详情)", r"##\s*4\."),
        ("Section 5 (运行时行为证据)", r"##\s*5\."),
        ("Section 7 (未覆盖项与应急响应)", r"##\s*7\."),
        ("Read-only / IR boundary declaration", r"(?:只读|不自动清理|不自动隔离)"),
    ):
        if not re.search(pat, text):
            errs.append(f"[ATTACK_MD] Missing required content: {label}")
    errs.extend(scan_for_secret_leaks(text, str(md_path)))
    return errs


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate final Java security audit reports (JSON + Markdown).")
    parser.add_argument("--json", dest="json_path", help="Path to security-findings.json")
    parser.add_argument("--md", dest="md_path", help="Path to security-report.md")
    parser.add_argument("--attack-md", dest="attack_md_path", help="Optional path to attack-event-report.md")
    parser.add_argument("--exec-summary", dest="exec_summary", help="Optional path to execution-summary.json")
    args = parser.parse_args()

    if not args.json_path and not args.md_path and not args.attack_md_path:
        parser.error("At least one of --json, --md, or --attack-md must be provided.")

    all_errors: List[str] = []
    if args.json_path:
        all_errors.extend(
            validate_json_report(
                Path(args.json_path),
                Path(args.exec_summary) if args.exec_summary else None,
            )
        )
    if args.md_path:
        all_errors.extend(validate_md_report(Path(args.md_path)))
    if args.attack_md_path:
        all_errors.extend(validate_attack_md_report(Path(args.attack_md_path)))

    if all_errors:
        print(f"VALIDATION FAILED ({len(all_errors)} issue(s)):")
        for e in all_errors:
            print(f"  - {e}")
        return 1

    print("VALIDATION PASSED: schema, required sections, and plaintext secret redaction gate all OK.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
