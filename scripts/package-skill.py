#!/usr/bin/env python3
"""Package JavaLens 洞见 (java-security-audit) into a clean SkillHub / ClawHub release bundle.

Pure Python 3 stdlib (zero external dependencies).
- Copies only runtime skill assets (SKILL.md, README.md, rules/, scripts/, references/, templates/).
- Strictly excludes evals/ (synthetic vuln fixtures & fake keys), .git/, dist/, __pycache__/, and logs
  so registry security scanners do not flag test fixtures.
- Produces:
    1. dist/java-security-audit/               (clean folder for `clawhub publish` or local install)
    2. dist/java-security-audit-v<ver>.zip     (standard ZIP for SkillHub web upload)
    3. dist/java-security-audit-v<ver>.skill   (Agent Skill archive format)
"""
from __future__ import annotations

import os
import re
import shutil
import stat
import sys
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
INCLUDE_TOP_FILES = ["SKILL.md", "README.md"]
INCLUDE_TOP_DIRS = ["rules", "scripts", "references", "templates"]
SKIP_NAMES = {"__pycache__", ".DS_Store", ".git", ".gitignore", "package-skill.py"}
SKIP_SUFFIXES = {".pyc", ".pyo", ".log"}


def read_skill_meta(skill_md: Path) -> tuple[str, str]:
    text = skill_md.read_text(encoding="utf-8")
    name_m = re.search(r"^name:\s*([^\s]+)", text, re.M)
    ver_m = re.search(r"^version:\s*([^\s]+)", text, re.M)
    name = name_m.group(1).strip().strip("'\"") if name_m else "java-security-audit"
    ver = ver_m.group(1).strip().strip("'\"") if ver_m else "1.1.0"
    return name, ver


def collect_clean_files(root: Path) -> list[Path]:
    files: list[Path] = []
    for fname in INCLUDE_TOP_FILES:
        p = root / fname
        if p.is_file():
            files.append(p)
    for dname in INCLUDE_TOP_DIRS:
        base = root / dname
        if not base.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(base):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_NAMES)
            for fn in sorted(filenames):
                if fn in SKIP_NAMES or Path(fn).suffix in SKIP_SUFFIXES:
                    continue
                files.append(Path(dirpath) / fn)
    return files


def write_zip(archive_path: Path, stage_dir: Path, slug: str) -> None:
    with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for fpath in sorted(stage_dir.rglob("*")):
            if not fpath.is_file():
                continue
            rel = fpath.relative_to(stage_dir).as_posix()
            arcname = f"{slug}/{rel}"
            zi = zipfile.ZipInfo(arcname)
            st = fpath.stat()
            zi.date_time = (2026, 12, 31, 10, 0, 0)
            zi.compress_type = zipfile.ZIP_DEFLATED
            mode = stat.S_IMODE(st.st_mode)
            if rel.startswith("scripts/") and rel.endswith((".sh", ".py")):
                mode |= 0o755
            zi.external_attr = (stat.S_IFREG | mode) << 16
            zf.writestr(zi, fpath.read_bytes())


def main() -> int:
    slug, version = read_skill_meta(REPO_ROOT / "SKILL.md")
    dist_dir = REPO_ROOT / "dist"
    stage_dir = dist_dir / slug
    if stage_dir.exists():
        shutil.rmtree(stage_dir)
    stage_dir.mkdir(parents=True, exist_ok=True)

    files = collect_clean_files(REPO_ROOT)
    for src in files:
        rel = src.relative_to(REPO_ROOT)
        dst = stage_dir / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
        if rel.parts[0] == "scripts" and src.suffix in (".sh", ".py"):
            os.chmod(dst, 0o755)

    # Safety assertion: ensure zero test fixtures or synthetic secret strings leaked into release bundle
    for fpath in stage_dir.rglob("*"):
        if fpath.is_file():
            rel = fpath.relative_to(stage_dir).as_posix()
            assert not rel.startswith("evals/"), f"Unexpected eval file in bundle: {rel}"
            content = fpath.read_text(encoding="utf-8", errors="ignore")
            for forbidden in ("LTAI5tFakeDemoKey99887766", "ProdDbPass_AuditDemo_2026!", "LTAI5tTestLeakDemo11223344"):
                assert forbidden not in content, f"Synthetic fixture secret leaked into {rel}"

    zip_path = dist_dir / f"{slug}-v{version}.zip"
    skill_path = dist_dir / f"{slug}-v{version}.skill"
    write_zip(zip_path, stage_dir, slug)
    shutil.copy2(zip_path, skill_path)

    print(f"Packaged clean Skill bundle: {slug} v{version}")
    print(f"  Files included : {len(files)} (evals/, .git/, __pycache__/ excluded)")
    print(f"  Stage folder   : {stage_dir}")
    print(f"  ZIP archive    : {zip_path} ({zip_path.stat().st_size} bytes)")
    print(f"  SKILL archive  : {skill_path} ({skill_path.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
