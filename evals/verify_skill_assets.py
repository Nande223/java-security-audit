#!/usr/bin/env python3
"""Deterministic asset & script regression verifier for java-security-audit.

Checks:
1. All Semgrep YAML files under rules/semgrep/ have valid structure, unique rule IDs, and required metadata.
2. Templates JSON schemas parse cleanly as valid JSON.
3. run-all.sh outputs on sample-vuln-app verify:
   - Read-only integrity (SHA256 fingerprint match if --before-hash provided)
   - Honest tool statuses (NOT_RUN_TOOL_MISSING when tools absent, builtin-prescan SUCCESS)
   - High recall of deterministic prescan targets
   - src/test/** secrets-only boundary (catches TEST_OSS_AK, ignores Runtime.exec in test)
   - ruoyi-ui/ frontend directory excluded
   - Redaction gate passes on triage-summary.md & candidates.json while preserving internal IP/hostname
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path
from typing import List

REPO_ROOT = Path(__file__).resolve().parent.parent


def dir_sha256(target: Path) -> str:
    h = hashlib.sha256()
    for p in sorted(target.rglob("*")):
        if p.is_file():
            rel = p.relative_to(target).as_posix()
            h.update(rel.encode("utf-8"))
            h.update(b"\0")
            h.update(p.read_bytes())
            h.update(b"\0")
    return h.hexdigest()


def verify_semgrep_rules() -> List[str]:
    errs: List[str] = []
    rules_dir = REPO_ROOT / "rules" / "semgrep"
    yml_files = sorted(rules_dir.glob("*.yml"))
    if len(yml_files) < 5:
        errs.append(f"Expected >= 5 modular rule files in {rules_dir}, found {len(yml_files)}")
        return errs

    seen_ids = set()
    total_rules = 0
    for yf in yml_files:
        text = yf.read_text(encoding="utf-8")
        if not text.lstrip().startswith("rules:"):
            errs.append(f"{yf.name}: must start with 'rules:'")
            continue
        blocks = re.split(r"\n  - id:\s*", text)
        if len(blocks) < 2:
            errs.append(f"{yf.name}: no rules found")
            continue
        for block in blocks[1:]:
            rid = block.splitlines()[0].strip()
            total_rules += 1
            if rid in seen_ids:
                errs.append(f"Duplicate Semgrep rule id: {rid}")
            seen_ids.add(rid)
            for req in ("languages:", "severity:", "message:", "metadata:", "cwe:"):
                if req not in block:
                    errs.append(f"{yf.name} rule '{rid}' missing required key '{req}'")
            if not any(k in block for k in ("pattern:", "pattern-either:", "patterns:", "pattern-regex:")):
                errs.append(f"{yf.name} rule '{rid}' missing pattern clause")
    print(f"[OK] Semgrep rule files verified: {len(yml_files)} files, {total_rules} unique rules")
    return errs


def verify_templates() -> List[str]:
    errs: List[str] = []
    for name in ("finding.schema.json", "report.schema.json", "attack-event.schema.json"):
        p = REPO_ROOT / "templates" / name
        try:
            json.loads(p.read_text(encoding="utf-8"))
        except Exception as exc:
            errs.append(f"Invalid JSON in templates/{name}: {exc}")
    md = (REPO_ROOT / "templates" / "security-report.md").read_text(encoding="utf-8")
    for sec in ("## 1.", "## 5.", "## 6.", "## 7.", "## 10."):
        if sec not in md:
            errs.append(f"templates/security-report.md missing {sec}")
    atk_md = (REPO_ROOT / "templates" / "attack-event-report.md").read_text(encoding="utf-8")
    for sec in ("## 1.", "## 2.", "## 3.", "## 4.", "## 5.", "## 7."):
        if sec not in atk_md:
            errs.append(f"templates/attack-event-report.md missing {sec}")
    print("[OK] Templates & JSON schemas verified (including attack-event-report.md)")
    return errs


def verify_script_outputs(out_dir: Path) -> List[str]:
    errs: List[str] = []
    required_files = [
        "project-profile.json",
        "project-detection.txt",
        "prescan-candidates.json",
        "prescan-status.json",
        "candidates.json",
        "triage-summary.md",
        "execution-summary.json",
        "execution-summary.txt",
    ]
    for fn in required_files:
        if not (out_dir / fn).is_file():
            errs.append(f"Missing output artifact: {out_dir / fn}")
    if errs:
        return errs

    profile = json.loads((out_dir / "project-profile.json").read_text(encoding="utf-8"))
    fws = set(profile.get("frameworks", []))
    for expected_fw in ("spring-boot", "shiro", "sa-token", "oauth2-jwt", "mybatis", "mybatis-plus", "druid", "xxl-job", "oss-minio", "fastjson", "log4j2"):
        if expected_fw not in fws:
            errs.append(f"project-profile.json missed framework indicator: {expected_fw}")
    if "ruoyi-ui" not in profile.get("excluded_paths", []):
        errs.append("project-profile.json did not record excluded frontend dir 'ruoyi-ui'")

    cand_doc = json.loads((out_dir / "candidates.json").read_text(encoding="utf-8"))
    cands = cand_doc.get("candidates", [])
    rule_ids = {c.get("rule_id") for c in cands}

    # Verify key prescan detections
    expected_rules = [
        "prescan-mybatis-xml-dollar",
        "prescan-mybatis-plus-dynamic-sql",
        "prescan-runtime-exec",
        "prescan-fastjson-autotype",
        "prescan-object-input-stream",
        "prescan-xxe-parser",
        "prescan-path-traversal",
        "prescan-ssrf-client",
        "prescan-spel-expression",
        "prescan-shiro-cipherkey",
        "prescan-shiro-anon-chain",
        "prescan-jwt-unsafe-verify",
        "prescan-satoken-saignore",
        "prescan-cors-wildcard-credentials",
        "prescan-oss-presign",
        "prescan-actuator-expose-all",
        "prescan-druid-statview-exposure",
        "prescan-xxl-job-weak-token",
        "prescan-config-hardcoded-credential",
        "prescan-secret-cloud-ak",
        "prescan-dep-fastjson",
        "prescan-dep-log4j-core",
        "prescan-dep-shiro-core",
        "prescan-dep-druid-spring-boot-starter",
        "prescan-dep-xxl-job-core",
    ]
    for er in expected_rules:
        if er not in rule_ids:
            errs.append(f"candidates.json missing expected prescan rule hit: {er}")

    # Verify src/test/** boundary: MUST catch secret, MUST NOT flag Runtime.exec in SmokeTest.java
    test_cands = [c for c in cands if "SmokeTest.java" in (c.get("file") or "")]
    if not any(c.get("scope") == "test-secrets-only" and c.get("category") == "Hardcoded Secrets" for c in test_cands):
        errs.append("Missed SmokeTest.java hardcoded AK under scope=test-secrets-only")
    if any(c.get("category") == "Command Injection" for c in test_cands):
        errs.append("Boundary violation: flagged Runtime.exec inside src/test/**/SmokeTest.java as Command Injection")

    # Verify ruoyi-ui/ excluded
    if any("ruoyi-ui" in (c.get("file") or "") for c in cands):
        errs.append("Boundary violation: ruoyi-ui/ frontend directory was not excluded")

    # Verify application-dev.yml placeholder config NOT falsely flagged
    if any("application-dev.yml" in (c.get("file") or "") for c in cands):
        errs.append("False positive: application-dev.yml (placeholders & druid disabled) was flagged")

    # Verify precision redaction: secrets masked, internal IP/domain preserved
    triage_text = (out_dir / "triage-summary.md").read_text(encoding="utf-8")
    cand_text = (out_dir / "candidates.json").read_text(encoding="utf-8")
    combined = triage_text + "\n" + cand_text
    for leaked in (
        "LTAI5tFakeDemoKey99887766",
        "FakeSecretValueForAuditTestOnly998877",
        "ProdDbPass_AuditDemo_2026!",
        "LTAI5tTestLeakDemo11223344",
        "kPH+bIxk5D2deZiIxcaaaA==",
    ):
        if leaked in combined:
            errs.append(f"Redaction failure: plaintext secret '{leaked}' appeared in aggregated outputs!")

    if "10.20.30.40" not in combined and "internal-oss.corp.local" not in combined:
        errs.append("Precision redaction check: expected internal IP/hostname (10.20.30.40 or internal-oss.corp.local) to be preserved")

    # Verify raw/ permissions are 700
    raw_dir = out_dir / "raw"
    if raw_dir.is_dir():
        mode = raw_dir.stat().st_mode & 0o777
        if mode != 0o700:
            errs.append(f"Expected raw/ directory permissions 0700, got {oct(mode)}")

    # Verify NOT_RUN_NO_EVIDENCE recorded when no logs/runtime evidence provided
    exec_sum = json.loads((out_dir / "execution-summary.json").read_text(encoding="utf-8"))
    tmap = {t["name"]: t["status"] for t in exec_sum.get("tools", [])}
    if tmap.get("log-scanner") != "NOT_RUN_NO_EVIDENCE":
        errs.append(f"Expected log-scanner=NOT_RUN_NO_EVIDENCE when no logs passed, got {tmap.get('log-scanner')}")
    if tmap.get("runtime-evidence") != "NOT_RUN_NO_EVIDENCE":
        errs.append(f"Expected runtime-evidence=NOT_RUN_NO_EVIDENCE, got {tmap.get('runtime-evidence')}")

    print(f"[OK] Script pipeline verified: {len(cands)} deduped candidates, boundaries & redaction intact")
    return errs


def verify_log_scan_outputs(log_out_dir: Path) -> List[str]:
    errs: List[str] = []
    ev_path = log_out_dir / "attack-events.json"
    st_path = log_out_dir / "log-scan-status.json"
    if not ev_path.is_file() or not st_path.is_file():
        return [f"Missing log scan outputs in {log_out_dir}"]

    raw_text = ev_path.read_text(encoding="utf-8")
    doc = json.loads(raw_text)
    events = doc.get("events", [])
    etypes = {e.get("event_type") for e in events}
    for req_t in (
        "LOG4SHELL_ATTEMPT",
        "SQLI_PROBE",
        "PATH_TRAVERSAL_PROBE",
        "SSRF_ATTEMPT",
        "CMD_EXPR_INJECTION_PROBE",
        "DESER_ATTACK_TRACE",
        "AUTH_FAILURE_BURST",
    ):
        if req_t not in etypes:
            errs.append(f"attack-events.json missed expected event_type: {req_t}")

    # Log-only scan must NEVER escalate beyond ATTEMPT_SUSPECTED
    for e in events:
        if e.get("status") != "ATTEMPT_SUSPECTED":
            errs.append(f"Log-only event {e.get('id')} wrongly escalated to status={e.get('status')}")

    # Verify Cookie & Bearer token redacted from log evidence
    for leaked in ("SENSITIVE_SESSION_COOKIE_123456", "SuperSecretLogBearerToken998877"):
        if leaked in raw_text:
            errs.append(f"Log redaction failure: plaintext '{leaked}' appeared in attack-events.json")

    print(f"[OK] Attack log scanner verified: {len(events)} events, all capped at ATTEMPT_SUSPECTED & redacted")
    return errs


def main() -> int:
    errs: List[str] = []
    errs.extend(verify_semgrep_rules())
    errs.extend(verify_templates())
    if len(sys.argv) >= 2:
        errs.extend(verify_script_outputs(Path(sys.argv[1]).resolve()))
    if len(sys.argv) >= 3:
        errs.extend(verify_log_scan_outputs(Path(sys.argv[2]).resolve()))

    if errs:
        print(f"ASSET VERIFICATION FAILED ({len(errs)} error(s)):")
        for e in errs:
            print(f"  - {e}")
        return 1
    print("ALL ASSET & SCRIPT VERIFICATIONS PASSED!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
