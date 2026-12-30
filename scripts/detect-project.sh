#!/usr/bin/env bash
set -u

ROOT="${1:-.}"
OUT="${2:-}"

ROOT="$(cd "$ROOT" 2>/dev/null && pwd)" || {
  echo "ERROR: directory not found: $ROOT" >&2
  exit 2
}

if [ -n "$OUT" ]; then
  mkdir -p "$OUT"
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "ERROR: python3 is required for structured project profiling." >&2
  exit 127
fi

JAVA_VER="NOT_INSTALLED"
if command -v java >/dev/null 2>&1; then
  JAVA_VER="$(java -version 2>&1 | head -n 1)"
fi

MVN_VER="NOT_INSTALLED"
if command -v mvn >/dev/null 2>&1; then
  MVN_VER="$(mvn -version 2>&1 | head -n 1)"
fi

GRADLE_VER="NOT_INSTALLED"
if command -v gradle >/dev/null 2>&1; then
  GRADLE_VER="$(gradle --version 2>&1 | grep -i '^Gradle ' | head -n 1)"
  if [ -z "$GRADLE_VER" ]; then
    GRADLE_VER="INSTALLED"
  fi
fi

python3 - "$ROOT" "$OUT" "$JAVA_VER" "$MVN_VER" "$GRADLE_VER" <<'PYEOF'
import json
import os
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

root = Path(sys.argv[1]).resolve()
out_dir = Path(sys.argv[2]).resolve() if sys.argv[2] else None
env_java = sys.argv[3]
env_mvn = sys.argv[4]
env_gradle = sys.argv[5]

EXCLUDED_DIRS = {
    ".git", ".svn", ".idea", ".vscode", "target", "build", ".gradle", "out",
    "node_modules", "dist", "ruoyi-ui", "frontend", "web", "security-reports",
    "__pycache__",
}

def is_excluded(rel_parts):
    for p in rel_parts:
        if p in EXCLUDED_DIRS:
            return True
    if out_dir:
        try:
            full = root.joinpath(*rel_parts).resolve()
            if full == out_dir or out_dir in full.parents:
                return True
        except Exception:
            pass
    return False

build_systems = set()
build_files = []
modules = []
java_versions = set()
excluded_seen = set()

stats = {
    "java_files": 0,
    "test_java_files": 0,
    "controllers": 0,
    "mappers": 0,
    "xml_mappers": 0,
    "config_files": 0,
}

indicators = {
    "spring-boot": False,
    "spring-security": False,
    "shiro": False,
    "sa-token": False,
    "oauth2-jwt": False,
    "mybatis": False,
    "mybatis-plus": False,
    "jpa": False,
    "ruoyi": False,
    "renren": False,
    "jeecg": False,
    "multitenancy": False,
    "druid": False,
    "xxl-job": False,
    "oss-minio": False,
    "fastjson": False,
    "jackson": False,
    "snakeyaml": False,
    "log4j2": False,
    "logback": False,
    "swagger-knife4j": False,
}

INDICATOR_PATTERNS = {
    "spring-boot": re.compile(r"spring-boot|@SpringBootApplication", re.I),
    "spring-security": re.compile(r"spring-security|@EnableWebSecurity|SecurityFilterChain|@PreAuthorize", re.I),
    "shiro": re.compile(r"org\.apache\.shiro|ShiroFilterFactoryBean|@RequiresPermissions|shiro\.ini", re.I),
    "sa-token": re.compile(r"cn\.dev33\.satoken|sa-token|@SaCheck|@SaIgnore|SaInterceptor", re.I),
    "oauth2-jwt": re.compile(r"io\.jsonwebtoken|com\.auth0\.jwt|oauth2|JwtDecoder|parseClaimsJwt|parseClaimsJws", re.I),
    "mybatis": re.compile(r"mybatis|<!DOCTYPE mapper|<mapper\s+namespace", re.I),
    "mybatis-plus": re.compile(r"mybatis-plus|com\.baomidou\.mybatisplus|QueryWrapper|LambdaQueryWrapper", re.I),
    "jpa": re.compile(r"spring-boot-starter-data-jpa|javax\.persistence|jakarta\.persistence|createNativeQuery", re.I),
    "ruoyi": re.compile(r"com\.ruoyi|@DataScope|@ss\.hasPermi|ruoyi", re.I),
    "renren": re.compile(r"io\.renren|renren-fast|renren-security|OAuth2Filter", re.I),
    "jeecg": re.compile(r"org\.jeecg|jeecg-boot|@PermissionData|QueryGenerator", re.I),
    "multitenancy": re.compile(r"TenantLineInnerInterceptor|TenantContext|tenant_id|tenantId|@InterceptorIgnore", re.I),
    "druid": re.compile(r"com\.alibaba\.druid|stat-view-servlet|StatViewServlet|druid", re.I),
    "xxl-job": re.compile(r"xxl-job|XxlJob|xxl\.job", re.I),
    "oss-minio": re.compile(r"aliyun-sdk-oss|OSSClientBuilder|io\.minio|MinioClient|generatePresignedUrl|getPresignedObjectUrl", re.I),
    "fastjson": re.compile(r"com\.alibaba\.fastjson|fastjson2", re.I),
    "jackson": re.compile(r"com\.fasterxml\.jackson|ObjectMapper", re.I),
    "snakeyaml": re.compile(r"org\.yaml\.snakeyaml|new\s+Yaml\s*\(", re.I),
    "log4j2": re.compile(r"log4j-core|log4j2|org\.apache\.logging\.log4j", re.I),
    "logback": re.compile(r"logback-classic|ch\.qos\.logback|logback-spring\.xml", re.I),
    "swagger-knife4j": re.compile(r"springfox|springdoc|knife4j|@EnableSwagger|@OpenAPIDefinition", re.I),
}

def strip_ns(tag):
    return tag.split("}", 1)[-1] if "}" in tag else tag

def parse_pom(pom_path, rel_str):
    build_systems.add("maven")
    build_files.append(rel_str)
    try:
        tree = ET.parse(pom_path)
        r = tree.getroot()
        for elem in r.iter():
            t = strip_ns(elem.tag)
            if t == "module" and elem.text and elem.text.strip():
                modules.append(elem.text.strip())
            elif t in ("java.version", "maven.compiler.source", "maven.compiler.target", "maven.compiler.release"):
                if elem.text and elem.text.strip() and not elem.text.strip().startswith("${"):
                    java_versions.add(elem.text.strip())
    except Exception:
        pass

def parse_gradle(gpath, rel_str):
    build_systems.add("gradle")
    build_files.append(rel_str)
    try:
        txt = gpath.read_text(encoding="utf-8", errors="ignore")
        for m in re.finditer(r"(?:sourceCompatibility|targetCompatibility)\s*=\s*['\"]?(?:JavaVersion\.VERSION_)?([0-9_.]+)", txt):
            java_versions.add(m.group(1).replace("_", "."))
        for m in re.finditer(r"JavaLanguageVersion\.of\((\d+)\)", txt):
            java_versions.add(m.group(1))
        if gpath.name.startswith("settings.gradle"):
            for m in re.finditer(r"include\s*\(?([^\n\)]+)\)?", txt):
                for part in re.findall(r"['\"]:?([^'\"]+)['\"]", m.group(1)):
                    modules.append(part)
    except Exception:
        pass

module_controller_counts = {}

for dirpath, dirnames, filenames in os.walk(root):
    rel_dir = Path(dirpath).relative_to(root)
    kept = []
    for d in list(dirnames):
        cand_parts = list(rel_dir.parts) + [d] if str(rel_dir) != "." else [d]
        if is_excluded(cand_parts):
            excluded_seen.add("/".join(cand_parts))
        else:
            kept.append(d)
    dirnames[:] = sorted(kept)

    for fname in sorted(filenames):
        fpath = Path(dirpath) / fname
        rel_path = fpath.relative_to(root)
        rel_str = rel_path.as_posix()
        lower = fname.lower()

        if fname == "pom.xml":
            parse_pom(fpath, rel_str)
        elif fname in ("build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts"):
            parse_gradle(fpath, rel_str)

        is_test = "/src/test/" in f"/{rel_str}" or rel_str.startswith("src/test/")
        is_java = lower.endswith(".java")
        is_xml = lower.endswith(".xml")
        is_cfg = (
            lower.endswith((".yml", ".yaml", ".properties"))
            or lower == "shiro.ini"
            or lower.startswith("logback")
        )

        if not (is_java or is_xml or is_cfg or fname in ("pom.xml", "build.gradle", "build.gradle.kts")):
            continue

        try:
            if fpath.stat().st_size > 2 * 1024 * 1024:
                continue
            text = fpath.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            continue

        for key, pat in INDICATOR_PATTERNS.items():
            if not indicators[key] and pat.search(text):
                indicators[key] = True

        if is_java:
            if is_test:
                stats["test_java_files"] += 1
            else:
                stats["java_files"] += 1
                if re.search(r"@(RestController|Controller)\b", text):
                    stats["controllers"] += 1
                    top_mod = rel_path.parts[0] if len(rel_path.parts) > 1 and rel_path.parts[0] != "src" else "(root)"
                    module_controller_counts[top_mod] = module_controller_counts.get(top_mod, 0) + 1
                if re.search(r"@Mapper\b|extends\s+BaseMapper\b", text) or fname.endswith(("Mapper.java", "Dao.java")):
                    stats["mappers"] += 1
        elif is_xml and not is_test:
            if "<mapper" in text and "namespace" in text:
                stats["xml_mappers"] += 1
        elif is_cfg and not is_test:
            stats["config_files"] += 1

frameworks = sorted([k for k, v in indicators.items() if v])
modules = sorted(set(modules))
java_versions = sorted(java_versions)

recommended_refs = [
    "references/security-baseline.md",
    "references/java-security-rules.md",
    "references/vulnerability-level.md",
    "references/tooling-and-limitations.md",
]
if any(x in frameworks for x in ("spring-boot", "spring-security", "sa-token", "oauth2-jwt", "swagger-knife4j")):
    recommended_refs.append("references/spring-security.md")
if "shiro" in frameworks:
    recommended_refs.append("references/shiro-security.md")
if any(x in frameworks for x in ("mybatis", "mybatis-plus")):
    recommended_refs.append("references/mybatis-security.md")
if any(x in frameworks for x in ("ruoyi", "renren", "jeecg", "multitenancy", "shiro", "spring-security", "sa-token")):
    recommended_refs.append("references/authz-multitenancy.md")
recommended_refs.append("references/api-security.md")
if build_systems:
    recommended_refs.append("references/dependency-security.md")
if any(x in frameworks for x in ("druid", "xxl-job", "oss-minio", "spring-boot")) or stats["config_files"] > 0:
    recommended_refs.append("references/config-and-middleware.md")
if any(x in frameworks for x in ("log4j2", "logback")):
    recommended_refs.append("references/log4j-security.md")

is_large = stats["controllers"] >= 50 or len(modules) >= 4 or stats["java_files"] >= 300

profile = {
    "root": str(root),
    "project_name": root.name,
    "is_git_repo": (root / ".git").exists(),
    "runtime_env": {
        "java": env_java,
        "maven": env_mvn,
        "gradle": env_gradle,
    },
    "java_versions": java_versions,
    "build_systems": sorted(build_systems),
    "build_files": sorted(build_files),
    "modules": modules,
    "frameworks": frameworks,
    "stats": stats,
    "module_controller_counts": module_controller_counts,
    "is_large_project": is_large,
    "excluded_paths": sorted(excluded_seen),
    "test_scope_policy": "src/test/** scanned for hardcoded secrets only; excluded from production business-logic vulnerability findings.",
    "recommended_references": recommended_refs,
}

lines = [
    "# Java Project Detection Profile",
    f"project_name: {profile['project_name']}",
    f"root: {profile['root']}",
    f"is_git_repo: {profile['is_git_repo']}",
    f"env_java: {env_java}",
    f"env_maven: {env_mvn}",
    f"env_gradle: {env_gradle}",
    f"java_versions: {', '.join(java_versions) if java_versions else 'UNKNOWN'}",
    f"build_systems: {', '.join(profile['build_systems']) if profile['build_systems'] else 'NONE'}",
    f"modules ({len(modules)}): {', '.join(modules) if modules else '(single-module)'}",
    f"frameworks: {', '.join(frameworks) if frameworks else 'NONE_DETECTED'}",
    f"stats: java={stats['java_files']}, test_java={stats['test_java_files']}, controllers={stats['controllers']}, mappers={stats['mappers']}, xml_mappers={stats['xml_mappers']}, config_files={stats['config_files']}",
    f"is_large_project: {is_large}",
    f"excluded_paths_seen: {', '.join(profile['excluded_paths']) if profile['excluded_paths'] else 'NONE'}",
    f"test_scope_policy: {profile['test_scope_policy']}",
    "recommended_references:",
]
for ref in recommended_refs:
    lines.append(f"  - {ref}")
lines.append("Note: indicators are heuristic; verify effective dependencies and runtime configuration.")

summary_text = "\n".join(lines) + "\n"
sys.stdout.write(summary_text)

if out_dir:
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "project-profile.json").write_text(json.dumps(profile, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (out_dir / "project-detection.txt").write_text(summary_text, encoding="utf-8")
PYEOF
