#!/usr/bin/env python3
"""Aggregate, deduplicate, and redact scan outputs into triage-summary.md + candidates.json.

Pure Python 3 stdlib (zero third-party dependencies).
Redacts passwords, tokens, private keys, and cloud AK/SK while preserving internal IPs and hostnames.
"""
from __future__ import annotations

import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Tuple

SEVERITY_ORDER = {"P0": 0, "P1": 1, "P2": 2, "P3": 3, "INFO": 4}


def mask_value(val: str) -> str:
    v = val.strip().strip("'\"")
    if not v or "****" in v or v.startswith("${"):
        return v or "****"
    if len(v) <= 6:
        return "****"
    if len(v) <= 12:
        return v[:2] + "****" + v[-2:]
    return v[:4] + "****" + v[-4:]


def redact_text(text: str) -> str:
    if not text:
        return text
    text = re.sub(
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
        "-----BEGIN PRIVATE KEY-----[REDACTED]-----END PRIVATE KEY-----",
        text,
    )
    text = re.sub(
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----",
        "-----BEGIN PRIVATE KEY-----[REDACTED]",
        text,
    )
    text = re.sub(r"\b(AKIA[0-9A-Z]{16})\b", lambda m: mask_value(m.group(1)), text)
    text = re.sub(r"\b(LTAI[A-Za-z0-9]{12,30})\b", lambda m: mask_value(m.group(1)), text)
    text = re.sub(r"\b(gh[pousr]_[A-Za-z0-9]{16,})\b", lambda m: mask_value(m.group(1)), text)
    text = re.sub(
        r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b",
        "eyJ****REDACTED_JWT",
        text,
    )
    text = re.sub(
        r"(?i)(Bearer\s+)([A-Za-z0-9._~+/=-]{12,})",
        lambda m: m.group(1) + mask_value(m.group(2)),
        text,
    )
    text = re.sub(
        r"(?i)(password=)([^&\s'\",;}{]+)",
        lambda m: m.group(1) + (m.group(2) if m.group(2).startswith("${") else "****"),
        text,
    )
    text = re.sub(
        r'(setCipherKey\s*\(\s*Base64\.decode\s*\(\s*")([^"]{8,})("\s*\)\s*\))',
        lambda m: m.group(1) + mask_value(m.group(2)) + m.group(3),
        text,
    )

    def _kv(m: re.Match[str]) -> str:
        prefix, val, suffix = m.group(1), m.group(2), m.group(3)
        if val.startswith("${") or val.lower() in ("default_token", "true", "false", "null", "none"):
            return m.group(0)
        return f"{prefix}{mask_value(val)}{suffix}"

    text = re.sub(
        r'(?i)(\b(?:password|passwd|secret|secretKey|accessKeyId|accessKeySecret|access-key-id|access-key-secret|secret-key|access-key|jwtSecret|jwt-secret|signing-key|signingKey|cipherKey|apiKey|api-key)\s*[:=]\s*["\']?)([^"\'\s#,;)}\]]{4,})(["\']?)',
        _kv,
        text,
    )
    return text


def load_json(path: Path) -> Any:
    if not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except Exception:
        return None


def norm_rel(path_str: str, root: str) -> str:
    if not path_str:
        return "unknown"
    p = path_str.replace("\\", "/")
    r = root.replace("\\", "/").rstrip("/")
    if r and p.startswith(r + "/"):
        return p[len(r) + 1:]
    return p.lstrip("./")


def parse_semgrep(raw_path: Path, root: str) -> List[Dict[str, Any]]:
    data = load_json(raw_path)
    if not isinstance(data, dict):
        return []
    out: List[Dict[str, Any]] = []
    sev_map = {"ERROR": "P1", "WARNING": "P2", "INFO": "INFO"}
    for item in data.get("results", []) or []:
        extra = item.get("extra", {}) or {}
        meta = extra.get("metadata", {}) or {}
        cwe_raw = meta.get("cwe")
        cwe = cwe_raw[0] if isinstance(cwe_raw, list) and cwe_raw else (cwe_raw if isinstance(cwe_raw, str) else None)
        if cwe and ":" in cwe:
            cwe = cwe.split(":", 1)[0].strip()
        rel = norm_rel(item.get("path", ""), root)
        is_test = "/src/test/" in f"/{rel}" or rel.startswith("src/test/")
        category = str(meta.get("category", "security"))
        if is_test and category != "secrets":
            continue
        out.append({
            "rule_id": item.get("check_id"),
            "title": redact_text(str(extra.get("message", item.get("check_id", "Semgrep finding")))),
            "category": "Hardcoded Secrets" if category == "secrets" else category,
            "cwe": cwe,
            "severity": sev_map.get(str(extra.get("severity", "WARNING")).upper(), "P2"),
            "confidence": str(meta.get("confidence", "MEDIUM")).upper(),
            "status": "POTENTIAL",
            "source": "semgrep",
            "scope": "test-secrets-only" if is_test else "prod",
            "file": rel,
            "line": (item.get("start") or {}).get("line"),
            "evidence": redact_text(str(extra.get("lines", "")))[:600],
            "notes": "Semgrep 静态规则命中，需结合数据流核验。",
        })
    return out


def parse_gitleaks(raw_path: Path, root: str, is_git: bool = False) -> List[Dict[str, Any]]:
    data = load_json(raw_path)
    if not isinstance(data, list):
        return []
    out: List[Dict[str, Any]] = []
    for item in data:
        if not isinstance(item, dict):
            continue
        rel = norm_rel(str(item.get("File", "")), root)
        is_test = "/src/test/" in f"/{rel}" or rel.startswith("src/test/")
        secret_preview = mask_value(str(item.get("Secret", "")))
        commit = item.get("Commit")
        notes = f"Gitleaks {'Git 历史' if is_git else '工作树'}命中"
        if commit:
            notes += f" (commit={str(commit)[:10]})"
        out.append({
            "rule_id": item.get("RuleID") or "gitleaks",
            "title": f"疑似密钥泄露：{item.get('Description') or item.get('RuleID')}",
            "category": "Hardcoded Secrets",
            "cwe": "CWE-798",
            "severity": "P2" if is_test else "P1",
            "confidence": "HIGH",
            "status": "POTENTIAL",
            "source": "gitleaks",
            "scope": "test-secrets-only" if is_test else "prod",
            "file": rel,
            "line": item.get("StartLine"),
            "evidence": redact_text(f"Matched rule={item.get('RuleID')}, secret={secret_preview}"),
            "notes": notes,
        })
    return out


def parse_dependency_check(raw_path: Path, root: str) -> List[Dict[str, Any]]:
    data = load_json(raw_path)
    if not isinstance(data, dict):
        return []
    out: List[Dict[str, Any]] = []
    sev_map = {"CRITICAL": "P0", "HIGH": "P1", "MEDIUM": "P2", "LOW": "P3"}
    for dep in data.get("dependencies", []) or []:
        vulns = dep.get("vulnerabilities") or []
        if not vulns:
            continue
        rel = norm_rel(str(dep.get("filePath") or dep.get("fileName") or "pom.xml"), root)
        pkgs = dep.get("packages") or []
        pkg_id = pkgs[0].get("id", "") if pkgs else dep.get("fileName", "")
        cves = [v.get("name") for v in vulns if v.get("name")]
        top_sev = "P3"
        for v in vulns:
            sv = sev_map.get(str(v.get("severity", "")).upper(), "P3")
            if SEVERITY_ORDER[sv] < SEVERITY_ORDER[top_sev]:
                top_sev = sv
        out.append({
            "rule_id": "dependency-check",
            "title": f"依赖组件存在已知 CVE：{pkg_id} ({len(cves)} 项)",
            "category": "Vulnerable Dependency",
            "cwe": "CWE-1395",
            "severity": top_sev,
            "confidence": "MEDIUM",
            "status": "POTENTIAL",
            "source": "dependency-check",
            "scope": "dependency",
            "file": rel,
            "line": None,
            "component": {
                "group_id": None,
                "artifact_id": str(pkg_id),
                "version": None,
                "fixed_version": None,
                "cve": cves[:10],
                "advisory": "OWASP Dependency-Check 检出，请核查实际生效版本与代码可达性。",
            },
            "evidence": f"{pkg_id} -> {', '.join(cves[:6])}",
            "notes": "需复核是否传递依赖、实际打包范围及代码可达性。",
        })
    return out


def deduplicate(items: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    merged: Dict[Tuple[Any, ...], Dict[str, Any]] = {}
    for item in items:
        comp = item.get("component")
        if item.get("scope") == "dependency" and isinstance(comp, dict):
            key = ("dep", comp.get("group_id"), comp.get("artifact_id"), comp.get("version"), item.get("file"))
        else:
            line = item.get("line")
            line_bucket = int(line) // 3 if isinstance(line, int) else -1
            key = (item.get("file"), line_bucket, item.get("cwe") or item.get("category"))

        if key not in merged:
            entry = dict(item)
            entry["sources"] = [item.get("source", "unknown")]
            entry["evidence"] = redact_text(str(entry.get("evidence") or ""))[:700]
            entry["title"] = redact_text(str(entry.get("title") or ""))
            merged[key] = entry
        else:
            existing = merged[key]
            src = item.get("source", "unknown")
            if src not in existing["sources"]:
                existing["sources"].append(src)
                existing["source"] = "hybrid"
            if SEVERITY_ORDER.get(item.get("severity", "INFO"), 4) < SEVERITY_ORDER.get(existing.get("severity", "INFO"), 4):
                existing["severity"] = item["severity"]
            if item.get("notes") and item["notes"] not in (existing.get("notes") or ""):
                existing["notes"] = ((existing.get("notes") or "") + " | " + item["notes"]).strip(" |")

    result = list(merged.values())
    result.sort(key=lambda x: (SEVERITY_ORDER.get(x.get("severity", "INFO"), 4), x.get("file", ""), x.get("line") or 0))
    for i, entry in enumerate(result, 1):
        entry["candidate_id"] = f"CAND-{i:04d}"
    return result


def main() -> int:
    if len(sys.argv) < 2:
        sys.stderr.write("Usage: aggregate-results.py <OUT_DIR>\n")
        return 2

    out_dir = Path(sys.argv[1]).resolve()
    profile = load_json(out_dir / "project-profile.json") or {}
    root = str(profile.get("root", ""))

    tools: List[Dict[str, Any]] = []
    for fn in (
        "semgrep-status.json",
        "dependency-check-status.json",
        "gitleaks-status.json",
        "prescan-status.json",
        "log-scan-status.json",
        "runtime-evidence-status.json",
    ):
        st = load_json(out_dir / fn)
        if isinstance(st, dict):
            tools.append(st)

    all_items: List[Dict[str, Any]] = []
    all_items.extend(parse_semgrep(out_dir / "raw" / "semgrep.json", root))
    all_items.extend(parse_gitleaks(out_dir / "raw" / "gitleaks.json", root, is_git=False))
    all_items.extend(parse_gitleaks(out_dir / "raw" / "gitleaks-git-history.json", root, is_git=True))
    all_items.extend(parse_dependency_check(out_dir / "raw" / "dependency-check" / "dependency-check-report.json", root))

    prescan = load_json(out_dir / "prescan-candidates.json")
    if isinstance(prescan, dict):
        for c in prescan.get("candidates", []) or []:
            all_items.append(c)

    deduped = deduplicate(all_items)

    by_sev = {"P0": 0, "P1": 0, "P2": 0, "P3": 0, "INFO": 0}
    by_cat: Dict[str, int] = {}
    for c in deduped:
        s = c.get("severity", "INFO")
        if s in by_sev:
            by_sev[s] += 1
        cat = c.get("category", "Other")
        by_cat[cat] = by_cat.get(cat, 0) + 1

    cand_doc = {
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "project_name": profile.get("project_name", "unknown"),
        "tools": tools,
        "total_raw_items": len(all_items),
        "total_deduped_candidates": len(deduped),
        "by_severity": by_sev,
        "by_category": by_cat,
        "candidates": deduped,
    }
    (out_dir / "candidates.json").write_text(
        json.dumps(cand_doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )

    # Generate compact triage-summary.md for LLM Phase 4 consumption
    md: List[str] = [
        f"# JavaLens 洞见 · 候选安全线索聚合摘要（{profile.get('project_name', 'Java Project')}）",
        "",
        "> 本文件为自动化扫描与内置预索引的**脱敏候选线索**，不等于最终确认漏洞。所有候选必须经 AI 源码数据流核验后再定态定级。",
        "",
        "## 工具执行状态",
        "",
        "| 工具 | 版本 | 状态 | 备注 |",
        "|---|---|---|---|",
    ]
    for t in tools:
        md.append(f"| {t.get('name')} | {t.get('version') or '-'} | {t.get('status')} | {t.get('notes') or '-'} |")

    md.extend([
        "",
        "## 候选统计（去重后）",
        "",
        f"- 原始命中总数：{len(all_items)} → 去重后候选总数：{len(deduped)}",
        f"- 按候选级别：P0={by_sev['P0']}, P1={by_sev['P1']}, P2={by_sev['P2']}, P3={by_sev['P3']}, INFO={by_sev['INFO']}",
        "- 按类别：" + (", ".join(f"{k}={v}" for k, v in sorted(by_cat.items(), key=lambda kv: -kv[1])) if by_cat else "无"),
        "",
        "## 候选清单（按优先级排序）",
        "",
    ])

    for c in deduped[:120]:
        loc = f"`{c.get('file')}:{c.get('line')}`" if c.get("line") else f"`{c.get('file')}`"
        srcs = ",".join(c.get("sources") or [c.get("source", "unknown")])
        md.append(f"### [{c['candidate_id']}] [{c.get('severity')}] {c.get('title')}")
        md.append(f"- **位置：** {loc} | **类别：** {c.get('category')} ({c.get('cwe') or 'N/A'}) | **来源：** `{srcs}` | **范围：** `{c.get('scope', 'prod')}`")
        if c.get("notes"):
            md.append(f"- **预检提示：** {c['notes']}")
        ev = (c.get("evidence") or "").strip()
        if ev:
            md.append("```text")
            md.append(ev[:450])
            md.append("```")
        md.append("")

    if len(deduped) > 120:
        md.append(f"> 仅展示前 120 条高优候选；完整 {len(deduped)} 条见 `candidates.json`。")

    atk = load_json(out_dir / "attack-events.json")
    if isinstance(atk, dict) and atk.get("events"):
        ev_list = atk["events"]
        md.extend([
            "",
            "## 攻击日志事件初筛摘要（仅限 ATTEMPT_SUSPECTED，与漏洞风险独立定级）",
            "",
            f"- 扫描日志文件数：{atk.get('files_scanned', 0)}，总行数：{atk.get('lines_scanned', 0)}，命中事件：{len(ev_list)}",
            "- 按类型：" + ", ".join(f"{k}={v}" for k, v in sorted((atk.get("by_event_type") or {}).items())),
            "",
        ])
        for ev in ev_list[:40]:
            md.append(
                f"- **[{ev.get('id')}]** `{ev.get('event_type')}` | `{ev.get('status')}` | `{ev.get('source')}` | "
                f"IP=`{ev.get('source_ip') or '-'}` | indicator=`{ev.get('matched_indicator') or '-'}`"
            )
        md.append("")

    (out_dir / "triage-summary.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
