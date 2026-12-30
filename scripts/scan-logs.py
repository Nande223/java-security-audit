#!/usr/bin/env python3
"""Read-only, untrusted-data-safe attack log scanner (Python 3 stdlib, zero third-party deps).

Security invariants:
- Never executes commands, never resolves or fetches URLs, never evaluates expressions.
- Performs bounded (max 2-pass) URL decoding + case normalization on in-memory copies only.
- Redacts Cookie/Authorization/password/token values from evidence snippets.
- Caps all log-only findings strictly at status='ATTEMPT_SUSPECTED' (never claims RCE/compromise).
"""
from __future__ import annotations

import json
import os
import re
import sys
import urllib.parse
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SCANNER_VERSION = "1.1.0"
MAX_FILE_BYTES = 20 * 1024 * 1024
MAX_EVENTS_PER_RULE = 40

LOG_EXTS = {".log", ".txt", ".out", ".jsonl", ".json"}

# Timestamp extraction patterns (ISO-8601, Nginx CLF, Spring/Logback)
TS_PATTERNS = [
    re.compile(r"\b(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\b"),
    re.compile(r"\[(\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2}\s*[+-]\d{4})\]"),
]
IP_PATTERN = re.compile(r"\b((?:\d{1,3}\.){3}\d{1,3})\b")
REQ_TARGET_PATTERN = re.compile(r'"(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+([^\s"]{1,300})\s+HTTP/')


def mask_val(val: str) -> str:
    v = val.strip().strip("'\"")
    if not v or "****" in v:
        return v or "****"
    if len(v) <= 6:
        return "****"
    return v[:3] + "****" + v[-3:]


def redact_log_line(line: str) -> str:
    s = line.strip()
    s = re.sub(r"(?i)(Authorization\s*[:=]\s*(?:Bearer|Basic)\s+)([^\s\"',;]+)", lambda m: m.group(1) + mask_val(m.group(2)), s)
    s = re.sub(r"(?i)(Cookie\s*[:=]\s*)([^\"'\r\n;]{6,})", lambda m: m.group(1) + "****REDACTED_COOKIE", s)
    s = re.sub(r"(?i)(password|passwd|token|secret|access_token|api_key)([=:])([^&\s\"',;]{4,})", lambda m: m.group(1) + m.group(2) + "****", s)
    s = re.sub(r"\b(AKIA[0-9A-Z]{16}|LTAI[A-Za-z0-9]{12,30})\b", lambda m: mask_val(m.group(1)), s)
    s = re.sub(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b", "eyJ****REDACTED_JWT", s)
    return s[:420]


def normalize_untrusted(raw: str) -> str:
    """Bounded 2-pass URL decode + lowercasing on an in-memory copy for obfuscation matching."""
    cur = raw
    for _ in range(2):
        try:
            nxt = urllib.parse.unquote(cur)
        except Exception:
            break
        if nxt == cur:
            break
        cur = nxt
    return cur.lower()


def extract_meta(line: str) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    ts = None
    for tp in TS_PATTERNS:
        m = tp.search(line)
        if m:
            ts = m.group(1)
            break
    ip_m = IP_PATTERN.search(line)
    ip = ip_m.group(1) if ip_m else None
    req_m = REQ_TARGET_PATTERN.search(line)
    target = redact_log_line(req_m.group(1))[:180] if req_m else None
    return ts, ip, target


LOG_RULES: List[Dict[str, Any]] = [
    {
        "event_type": "LOG4SHELL_ATTEMPT",
        "title": "检测到 Log4Shell / JNDI Lookup 攻击尝试特征",
        "severity": "High",
        "confidence": "HIGH",
        "regex": re.compile(
            r"\$\{(?:\s*jndi\s*:|\$\{(?:lower|upper|::-)[^}]*\}[^}]{0,60}(?:j|n|d|i|ldap|rmi|dns|iiop|corba))|\$\{[^}]{0,40}:(?:ldap|ldaps|rmi|dns|iiop|corba)://",
            re.I,
        ),
        "assessment": "日志中出现 JNDI Lookup 表达式或其混淆变形，仅证明攻击输入到达日志或请求层（ATTEMPT_SUSPECTED），不等同于 RCE 成功；须交叉核验项目 log4j-core 实际依赖及运行时出站网络/进程证据。",
        "recommendation": "核实运行依赖是否包含受影响 log4j-core 并按 Apache 官方安全公告升级至受支持安全版本；结合出站 LDAP/RMI/DNS 与进程遥测确认是否发生实际利用。",
    },
    {
        "event_type": "SQLI_PROBE",
        "title": "检测到 SQL 注入探测特征",
        "severity": "Medium",
        "confidence": "MEDIUM",
        "regex": re.compile(
            r"(?:union\s+(?:all\s+)?select\b|(?:'|%27)\s*or\s+1\s*=\s*1|\bsleep\s*\(\s*\d+\s*\)|\bbenchmark\s*\(|\bwaitfor\s+delay\b|information_schema\.(?:tables|columns))",
            re.I,
        ),
        "assessment": "请求/日志命中 SQL 注入探测特征（ATTEMPT_SUSPECTED），需结合响应状态码及对应后端 SQL 实现判断是否存在真实注入点。",
        "recommendation": "对照对应接口检查是否存在 MyBatis ${} 或动态 SQL 拼接，确认是否产生数据库报错或异常耗时。",
    },
    {
        "event_type": "PATH_TRAVERSAL_PROBE",
        "title": "检测到路径穿越或敏感文件读取探测",
        "severity": "Medium",
        "confidence": "MEDIUM",
        "regex": re.compile(
            r"(?:\.\./\.\./|\.\.\\\.\.\\|/etc/passwd|/etc/shadow|win\.ini|web-inf/web\.xml|/proc/self/environ)",
            re.I,
        ),
        "assessment": "请求命中目录穿越或敏感文件探测特征（ATTEMPT_SUSPECTED），需结合响应码与文件下载/读取接口实现核查。",
        "recommendation": "排查对应文件下载/读取端点是否实施 Path.normalize().startsWith(baseDir) 边界校验。",
    },
    {
        "event_type": "SSRF_ATTEMPT",
        "title": "检测到 SSRF 或云元数据地址访问尝试",
        "severity": "High",
        "confidence": "HIGH",
        "regex": re.compile(
            r"(?:169\.254\.169\.254|100\.100\.100\.200|metadata\.google\.internal|\bgopher://|\bdict://|\bfile:///etc/)",
            re.I,
        ),
        "assessment": "请求命中云元数据或危险协议探测特征（ATTEMPT_SUSPECTED），需结合服务端外部 HTTP 请求能力与响应内容评估。",
        "recommendation": "检查服务端 HTTP 客户端是否校验协议、域名及 DNS 解析后的目标 IP，阻断私网与元数据地址。",
    },
    {
        "event_type": "CMD_EXPR_INJECTION_PROBE",
        "title": "检测到命令注入或表达式/模板注入探测",
        "severity": "High",
        "confidence": "MEDIUM",
        "regex": re.compile(
            r"(?:t\(java\.lang\.runtime\)|runtime\.getruntime\(\)|processbuilder|ognl\.ognlcontext|(?:;|\||&&)\s*(?:whoami|id\b|cat\s+/etc/|curl\s+http|wget\s+http))",
            re.I,
        ),
        "assessment": "请求命中命令或表达式（SpEL/OGNL）注入探测特征（ATTEMPT_SUSPECTED），需结合后端表达式/命令执行入口及主机进程证据复核。",
        "recommendation": "检查接口是否存在 SpEL/OGNL 求值或命令拼接，并核查对应时间窗内 JVM 子进程记录。",
    },
    {
        "event_type": "DESER_ATTACK_TRACE",
        "title": "检测到反序列化异常或已知 Gadget 类名特征",
        "severity": "High",
        "confidence": "HIGH",
        "regex": re.compile(
            r"(?:jdbcrowsetimpl|templatesimpl|commonscollections|autotype\s+is\s+not\s+support|com\.sun\.rowset|java\.io\.invalidclassexception.*(?:fastjson|shiro|readobject))",
            re.I,
        ),
        "assessment": "应用日志出现反序列化异常或经典 Gadget 类名（ATTEMPT_SUSPECTED），说明外部恶意载荷已触达反序列化解析层，需优先核查 Fastjson/Shiro/ObjectInputStream 入口及运行时证据。",
        "recommendation": "立即核对对应接口及组件版本、关闭 AutoType/默认 RememberMe 密钥，并审查主机出站与子进程遥测。",
    },
    {
        "event_type": "XSS_PROBE",
        "title": "检测到 XSS 脚本注入探测特征",
        "severity": "Low",
        "confidence": "LOW",
        "regex": re.compile(r"(?:<script\b[^>]*>|onerror\s*=|onload\s*=|javascript:alert\()", re.I),
        "assessment": "请求中出现常见 XSS 探测片段（ATTEMPT_SUSPECTED），需结合输出编码与响应 Content-Type 核实。",
        "recommendation": "确认接口响应 Content-Type 及前端渲染转义策略。",
    },
]

AUTH_FAIL_RE = re.compile(r'(?:"\s+(?:401|403)\s+|\b(?:authentication failed|bad credentials|invalid token|login fail|access denied)\b)', re.I)


def collect_log_files(target: Path) -> List[Path]:
    if target.is_file():
        return [target]
    files: List[Path] = []
    for dirpath, dirnames, filenames in os.walk(target):
        dirnames[:] = sorted(d for d in dirnames if not d.startswith("."))
        for fn in sorted(filenames):
            fp = Path(dirpath) / fn
            if fp.suffix.lower() in LOG_EXTS or "log" in fn.lower():
                try:
                    if fp.stat().st_size <= MAX_FILE_BYTES:
                        files.append(fp)
                except Exception:
                    pass
    return files


def main() -> int:
    if len(sys.argv) < 3:
        sys.stderr.write("Usage: scan-logs.py <LOG_FILE_OR_DIR> <OUT_DIR>\n")
        return 2

    target = Path(sys.argv[1]).resolve()
    out_dir = Path(sys.argv[2]).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    ts_now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    if not target.exists():
        sys.stderr.write(f"ERROR: log target does not exist: {target}\n")
        return 2

    log_files = collect_log_files(target)
    events: List[Dict[str, Any]] = []
    rule_counts: Dict[str, int] = defaultdict(int)
    auth_fails_by_ip: Dict[str, List[Tuple[str, int, Optional[str], str]]] = defaultdict(list)

    total_lines = 0
    for lf in log_files:
        rel_name = lf.name if target.is_file() else lf.relative_to(target).as_posix()
        try:
            with lf.open("r", encoding="utf-8", errors="ignore") as fh:
                for lineno, raw_line in enumerate(fh, 1):
                    total_lines += 1
                    norm = normalize_untrusted(raw_line)
                    ts, ip, req_target = extract_meta(raw_line)

                    if AUTH_FAIL_RE.search(raw_line):
                        auth_fails_by_ip[ip or "unknown"].append((rel_name, lineno, ts, redact_log_line(raw_line)))

                    for rule in LOG_RULES:
                        etype = rule["event_type"]
                        if rule_counts[etype] >= MAX_EVENTS_PER_RULE:
                            continue
                        m = rule["regex"].search(norm)
                        if not m:
                            continue
                        rule_counts[etype] += 1
                        events.append({
                            "id": f"ATK-EVT-{len(events) + 1:04d}",
                            "event_type": etype,
                            "status": "ATTEMPT_SUSPECTED",
                            "severity": rule["severity"],
                            "confidence": rule["confidence"],
                            "title": rule["title"],
                            "timestamp": ts,
                            "source": f"{rel_name}:L{lineno}",
                            "source_ip": ip,
                            "request_target": req_target,
                            "matched_indicator": m.group(0)[:120],
                            "evidence": redact_log_line(raw_line),
                            "assessment": rule["assessment"],
                            "timeline_stage": "app_log_processing" if etype == "DESER_ATTACK_TRACE" else "malicious_request",
                            "related_finding_ids": [],
                            "recommendation": rule["recommendation"],
                        })
        except Exception:
            continue

    # Correlate high-frequency authentication failures (>= 5 from same IP)
    for ip, hits in sorted(auth_fails_by_ip.items()):
        if len(hits) >= 5:
            first_file, first_line, first_ts, sample_ev = hits[0]
            events.append({
                "id": f"ATK-EVT-{len(events) + 1:04d}",
                "event_type": "AUTH_FAILURE_BURST",
                "status": "ATTEMPT_SUSPECTED",
                "severity": "Medium",
                "confidence": "MEDIUM",
                "title": f"检测到高频认证失败 / 权限探测聚集（来源 IP: {ip}，共 {len(hits)} 次）",
                "timestamp": first_ts,
                "source": f"{first_file}:L{first_line} (and {len(hits) - 1} more)",
                "source_ip": ip,
                "request_target": None,
                "matched_indicator": f"auth_failures={len(hits)}",
                "evidence": sample_ev,
                "assessment": "同一来源出现高频 401/403 或登录失败记录（ATTEMPT_SUSPECTED），疑似口令爆破、Token 枚举或接口遍历。",
                "timeline_stage": "malicious_request",
                "related_finding_ids": [],
                "recommendation": "核查登录与敏感接口限流、锁定与验证码策略，并结合历史访问基线确认来源 IP 属性。",
            })

    by_type: Dict[str, int] = defaultdict(int)
    for ev in events:
        by_type[ev["event_type"]] += 1

    payload = {
        "tool": "log-scanner",
        "version": SCANNER_VERSION,
        "timestamp": ts_now,
        "log_target": str(target),
        "files_scanned": len(log_files),
        "lines_scanned": total_lines,
        "events_count": len(events),
        "by_event_type": dict(by_type),
        "events": events,
    }
    (out_dir / "attack-events.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )

    status = {
        "name": "log-scanner",
        "version": SCANNER_VERSION,
        "status": "SUCCESS",
        "exit_code": 0,
        "output_file": "attack-events.json",
        "timestamp": ts_now,
        "notes": (
            f"Read-only untrusted-safe log scan: files={len(log_files)}, lines={total_lines}, "
            f"events={len(events)} (all log-only events capped at ATTEMPT_SUSPECTED)"
        ),
    }
    (out_dir / "log-scan-status.json").write_text(
        json.dumps(status, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(f"Log scan finished: files={len(log_files)}, lines={total_lines}, events={len(events)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
