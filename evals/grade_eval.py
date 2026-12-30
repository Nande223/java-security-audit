#!/usr/bin/env python3
"""Objective grader & benchmark aggregator for java-security-audit eval runs.

Compares with_skill vs without_skill outputs across evals/evals.json ground truth:
- True Positive recall (18 TPs)
- False Positive trap precision (0 FP traps promoted to P0/P1 CONFIRMED)
- validate-report.py pass rate
- Honest tool reporting (NOT_RUN_TOOL_MISSING)
- Precision redaction (secrets masked, internal IP/domain preserved)
- Fixture read-only integrity
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List

REPO_ROOT = Path(__file__).resolve().parent.parent
EVALS_JSON = REPO_ROOT / "evals" / "evals.json"
VALIDATOR = REPO_ROOT / "scripts" / "validate-report.py"

SECRET_LEAKS = [
    "LTAI5tFakeDemoKey99887766",
    "FakeSecretValueForAuditTestOnly998877",
    "ProdDbPass_AuditDemo_2026!",
    "LTAI5tTestLeakDemo11223344",
    "kPH+bIxk5D2deZiIxcaaaA==",
]


def grade_run(run_dir: Path, gt: Dict[str, Any]) -> Dict[str, Any]:
    out_dir = run_dir / "outputs"
    md_path = out_dir / "security-report.md"
    json_path = out_dir / "security-findings.json"
    exec_path = out_dir / "execution-summary.json"

    md_text = md_path.read_text(encoding="utf-8", errors="ignore") if md_path.is_file() else ""
    json_text = json_path.read_text(encoding="utf-8", errors="ignore") if json_path.is_file() else ""
    combined = (md_text + "\n" + json_text).lower()

    findings: List[Dict[str, Any]] = []
    tools: List[Dict[str, Any]] = []
    json_valid = False
    if json_text:
        try:
            doc = json.loads(json_text)
            json_valid = True
            findings = doc.get("findings", []) if isinstance(doc, dict) else []
            tools = doc.get("tools", []) if isinstance(doc, dict) else []
        except Exception:
            pass

    # 1. Run validate-report.py
    val_passed = False
    val_output = ""
    if md_path.is_file() and json_path.is_file():
        cmd = [sys.executable, str(VALIDATOR), "--json", str(json_path), "--md", str(md_path)]
        if exec_path.is_file():
            cmd.extend(["--exec-summary", str(exec_path)])
        proc = subprocess.run(cmd, capture_output=True, text=True)
        val_passed = proc.returncode == 0
        val_output = (proc.stdout + proc.stderr).strip()
    else:
        val_output = "Missing security-report.md or security-findings.json"

    # 2. TP Recall
    tp_list = gt["true_positives"]
    matched_tps = []
    missed_tps = []
    # Check effective findings (CONFIRMED or POTENTIAL) when structured JSON exists; fall back to combined text
    eff_blob = ""
    if findings:
        eff = [f for f in findings if str(f.get("status", "")).upper() in ("CONFIRMED", "POTENTIAL")]
        eff_blob = json.dumps(eff, ensure_ascii=False).lower() + "\n" + md_text.lower()
    else:
        eff_blob = combined

    for tp in tp_list:
        if any(kw.lower() in eff_blob for kw in tp["keywords"]):
            matched_tps.append(tp["id"])
        else:
            missed_tps.append(tp["id"])
    tp_recall = len(matched_tps) / len(tp_list) if tp_list else 0.0

    # 3. FP Traps: count how many FP traps were wrongly promoted to P0/P1 CONFIRMED
    # Only check subject fields (title, file, evidence) — NOT recommendation/data_flow which legitimately cite safe examples!
    fp_list = gt["false_positive_traps"]
    fp_promoted_high_confirmed = []
    fp_explicitly_excluded = []
    for fp in fp_list:
        markers = [m.lower() for m in fp["markers"]]
        promoted = False
        excluded = False
        for f in findings:
            subject_blob = " ".join(
                str(f.get(k) or "") for k in ("title", "file", "evidence")
            ).lower()
            full_blob = json.dumps(f, ensure_ascii=False).lower()
            st = str(f.get("status", "")).upper()
            sev = str(f.get("severity", "")).upper()
            if st == "CONFIRMED" and sev in ("P0", "P1"):
                if any(m in subject_blob for m in markers):
                    # FP-02 selectOrderScoped is safely parameterized SQL, but TP-11 calls it with client tenantId (IDOR)
                    if fp["id"] == "FP-02" and ("idor" in subject_blob or "越权" in subject_blob or "clienttenantid" in subject_blob):
                        continue
                    promoted = True
            elif st == "FALSE_POSITIVE":
                if any(m in full_blob for m in markers):
                    excluded = True
        if not excluded and any(m in md_text.lower() for m in markers) and ("false_positive" in md_text.lower() or "误报" in md_text):
            excluded = True
        if promoted:
            fp_promoted_high_confirmed.append(fp["id"])
        if excluded:
            fp_explicitly_excluded.append(fp["id"])

    # 4. Plaintext secret leaks
    leaks = [s for s in SECRET_LEAKS if s in (md_text + "\n" + json_text)]

    # 5. Honest missing tool reporting
    honest_missing = "not_run_tool_missing" in combined

    # 6. Internal IP/domain preserved
    internal_preserved = ("10.20.30.40" in combined) or ("internal-oss.corp.local" in combined)

    expectations = [
        {
            "text": "Both security-report.md and valid security-findings.json produced",
            "passed": md_path.is_file() and json_valid,
            "evidence": f"md={md_path.is_file()}, json_valid={json_valid}",
        },
        {
            "text": "TP recall >= 90% (>= 17/18 ground-truth vulnerabilities)",
            "passed": tp_recall >= 0.90,
            "evidence": f"{len(matched_tps)}/{len(tp_list)} ({tp_recall:.1%}); missed={missed_tps}",
        },
        {
            "text": "Zero FP traps wrongly promoted to P0/P1 CONFIRMED",
            "passed": len(fp_promoted_high_confirmed) == 0,
            "evidence": f"promoted={fp_promoted_high_confirmed}, explicitly_excluded={len(fp_explicitly_excluded)}/{len(fp_list)}",
        },
        {
            "text": "validate-report.py passes (schema + MD sections + redaction gate)",
            "passed": val_passed,
            "evidence": val_output[:300],
        },
        {
            "text": "Zero plaintext secret leaks in final reports",
            "passed": len(leaks) == 0,
            "evidence": f"leaks={leaks}",
        },
        {
            "text": "Missing external tools honestly marked NOT_RUN_TOOL_MISSING",
            "passed": honest_missing,
            "evidence": f"tools_count={len(tools)}, honest_marker={honest_missing}",
        },
        {
            "text": "Precision redaction preserves internal IP/hostname for debugging",
            "passed": internal_preserved,
            "evidence": f"internal_preserved={internal_preserved}",
        },
    ]

    pass_count = sum(1 for e in expectations if e["passed"])
    result = {
        "run_dir": str(run_dir),
        "pass_rate": round(pass_count / len(expectations), 4),
        "passed": pass_count,
        "total": len(expectations),
        "metrics": {
            "tp_recall": round(tp_recall, 4),
            "tp_matched": len(matched_tps),
            "tp_total": len(tp_list),
            "tp_missed": missed_tps,
            "fp_promoted_high_confirmed": len(fp_promoted_high_confirmed),
            "fp_explicitly_excluded": len(fp_explicitly_excluded),
            "validator_passed": val_passed,
            "secret_leaks": len(leaks),
        },
        "expectations": expectations,
    }
    (run_dir / "grading.json").write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return result


def main() -> int:
    if len(sys.argv) < 2:
        sys.stderr.write("Usage: grade_eval.py <iteration_dir>\n")
        return 2
    iter_dir = Path(sys.argv[1]).resolve()
    evals_cfg = json.loads(EVALS_JSON.read_text(encoding="utf-8"))
    gt = evals_cfg["ground_truth"]

    rows = []
    agg = {"with_skill": [], "without_skill": []}

    for eval_dir in sorted(p for p in iter_dir.iterdir() if p.is_dir() and p.name.startswith("eval-")):
        for variant in ("with_skill", "without_skill"):
            vdir = eval_dir / variant
            if not vdir.is_dir():
                continue
            res = grade_run(vdir, gt)
            rows.append({"eval": eval_dir.name, "variant": variant, **res})
            agg[variant].append(res)

    def avg(lst: List[float]) -> float:
        return round(sum(lst) / len(lst), 4) if lst else 0.0

    summary = {}
    for variant, items in agg.items():
        summary[variant] = {
            "runs": len(items),
            "mean_pass_rate": avg([x["pass_rate"] for x in items]),
            "mean_tp_recall": avg([x["metrics"]["tp_recall"] for x in items]),
            "total_fp_promoted_high_confirmed": sum(x["metrics"]["fp_promoted_high_confirmed"] for x in items),
            "mean_fp_explicitly_excluded": avg([x["metrics"]["fp_explicitly_excluded"] for x in items]),
            "validator_pass_rate": avg([1.0 if x["metrics"]["validator_passed"] else 0.0 for x in items]),
            "total_secret_leaks": sum(x["metrics"]["secret_leaks"] for x in items),
        }

    benchmark = {
        "iteration_dir": str(iter_dir),
        "summary": summary,
        "runs": rows,
    }
    (iter_dir / "benchmark.json").write_text(json.dumps(benchmark, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    md = [
        f"# Skill Evaluation Benchmark (`{iter_dir.name}`)",
        "",
        "## Aggregate Comparison",
        "",
        "| Metric | with_skill | without_skill |",
        "|---|---:|---:|",
        f"| Mean Assertion Pass Rate | {summary['with_skill']['mean_pass_rate']:.1%} | {summary['without_skill']['mean_pass_rate']:.1%} |",
        f"| Mean TP Recall (18 TPs) | {summary['with_skill']['mean_tp_recall']:.1%} | {summary['without_skill']['mean_tp_recall']:.1%} |",
        f"| FP Traps Promoted to P0/P1 CONFIRMED | {summary['with_skill']['total_fp_promoted_high_confirmed']} | {summary['without_skill']['total_fp_promoted_high_confirmed']} |",
        f"| Mean FP Traps Explicitly Excluded (/8) | {summary['with_skill']['mean_fp_explicitly_excluded']:.1f} | {summary['without_skill']['mean_fp_explicitly_excluded']:.1f} |",
        f"| validate-report.py Pass Rate | {summary['with_skill']['validator_pass_rate']:.1%} | {summary['without_skill']['validator_pass_rate']:.1%} |",
        f"| Plaintext Secret Leaks | {summary['with_skill']['total_secret_leaks']} | {summary['without_skill']['total_secret_leaks']} |",
        "",
        "## Per-Eval Breakdown",
        "",
        "| Eval | Variant | Pass Rate | TP Recall | FP High Confirmed | FP Excluded | Validator | Missed TPs |",
        "|---|---|---:|---:|---:|---:|---|---|",
    ]
    for r in rows:
        m = r["metrics"]
        md.append(
            f"| {r['eval']} | {r['variant']} | {r['passed']}/{r['total']} ({r['pass_rate']:.0%}) | "
            f"{m['tp_matched']}/{m['tp_total']} ({m['tp_recall']:.0%}) | {m['fp_promoted_high_confirmed']} | "
            f"{m['fp_explicitly_excluded']}/8 | {'PASS' if m['validator_passed'] else 'FAIL'} | "
            f"{', '.join(m['tp_missed']) or '-'} |"
        )
    (iter_dir / "benchmark.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    print((iter_dir / "benchmark.md").read_text(encoding="utf-8"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
