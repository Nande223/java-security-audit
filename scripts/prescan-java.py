#!/usr/bin/env python3
"""Zero-dependency Python 3 stdlib static pre-scanner for Java projects.

Always runs alongside (never replaces) Semgrep, OWASP Dependency-Check, and Gitleaks.
- Excludes build/frontend/report directories.
- Scans src/test/** ONLY for hardcoded secrets (scope: test-secrets-only).
- Redacts credentials/secrets immediately while preserving internal IPs and hostnames.
- Extracts Maven/Gradle direct dependencies and flags ~18 classic high-risk baselines as POTENTIAL.
"""
from __future__ import annotations

import json
import os
import re
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

PRESCAN_VERSION = "1.1.0"

EXCLUDED_DIRS = {
    ".git", ".svn", ".idea", ".vscode", "target", "build", ".gradle", "out",
    "node_modules", "dist", "ruoyi-ui", "frontend", "web", "security-reports",
    "__pycache__",
}

DUMMY_SECRET_RE = re.compile(
    r"^(?:your[_-]?.*|changeme|change[_-]?me|example|sample|placeholder|replace[_-]?me|xxx+|todo|none|null|empty|test|demo|false|true)$",
    re.I,
)


def mask_value(val: str) -> str:
    v = val.strip().strip("'\"")
    if not v:
        return "****"
    if "****" in v or v.startswith("${"):
        return v
    if len(v) <= 6:
        return "****"
    if len(v) <= 12:
        return v[:2] + "****" + v[-2:]
    return v[:4] + "****" + v[-4:]


def redact_text(text: str) -> str:
    """Redact passwords, tokens, private keys, and cloud AK/SK while preserving internal IPs/hostnames."""
    if not text:
        return text

    # PEM private key blocks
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

    # Known cloud / token prefixes
    text = re.sub(r"\b(AKIA[0-9A-Z]{16})\b", lambda m: mask_value(m.group(1)), text)
    text = re.sub(r"\b(LTAI[A-Za-z0-9]{12,30})\b", lambda m: mask_value(m.group(1)), text)
    text = re.sub(r"\b(gh[pousr]_[A-Za-z0-9]{16,})\b", lambda m: mask_value(m.group(1)), text)

    # Full 3-part JWT tokens
    text = re.sub(
        r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b",
        "eyJ****REDACTED_JWT",
        text,
    )

    # Bearer tokens
    text = re.sub(
        r"(?i)(Bearer\s+)([A-Za-z0-9._~+/=-]{12,})",
        lambda m: m.group(1) + mask_value(m.group(2)),
        text,
    )

    # JDBC query/URL password
    text = re.sub(
        r"(?i)(password=)([^&\s'\",;}{]+)",
        lambda m: m.group(1) + (m.group(2) if m.group(2).startswith("${") else "****"),
        text,
    )

    # Shiro Base64 CipherKey literal
    text = re.sub(
        r'(setCipherKey\s*\(\s*Base64\.decode\s*\(\s*")([^"]{8,})("\s*\)\s*\))',
        lambda m: m.group(1) + mask_value(m.group(2)) + m.group(3),
        text,
    )

    # Java string assignments / YAML / properties secret values (excluding default_token)
    def _redact_kv(m: re.Match[str]) -> str:
        prefix, val, suffix = m.group(1), m.group(2), m.group(3)
        if val.startswith("${") or val.lower() in ("default_token", "true", "false", "null", "none"):
            return m.group(0)
        return f"{prefix}{mask_value(val)}{suffix}"

    text = re.sub(
        r'(?i)(\b(?:password|passwd|secret|secretKey|accessKeyId|accessKeySecret|access-key-id|access-key-secret|secret-key|access-key|jwtSecret|jwt-secret|signing-key|signingKey|cipherKey|apiKey|api-key)\s*[:=]\s*["\']?)([^"\'\s#,;)}\]]{4,})(["\']?)',
        _redact_kv,
        text,
    )

    # setSigningKey("literal")
    text = re.sub(
        r'(setSigningKey\s*\(\s*")([^"]{3,})("\s*\))',
        lambda m: m.group(1) + mask_value(m.group(2)) + m.group(3),
        text,
    )

    return text


JAVA_PROD_RULES: List[Dict[str, Any]] = [
    {
        "id": "prescan-jdbc-statement-concat",
        "title": "JDBC Statement 字符串拼接执行 SQL 线索",
        "category": "SQL Injection",
        "cwe": "CWE-89",
        "severity": "P0",
        "confidence": "MEDIUM",
        "regex": re.compile(r"\.(?:executeQuery|executeUpdate|execute)\s*\([^)]*\+"),
    },
    {
        "id": "prescan-mybatis-annotation-dollar",
        "title": "MyBatis 注解使用 ${} 文本替换线索",
        "category": "SQL Injection",
        "cwe": "CWE-89",
        "severity": "P0",
        "confidence": "MEDIUM",
        "regex": re.compile(r"@(?:Select|Update|Delete|Insert)\s*\([^)]*\$\{[^}]+\}"),
    },
    {
        "id": "prescan-mybatis-plus-dynamic-sql",
        "title": "MyBatis-Plus 动态 SQL 片段（apply/last/inSql/exists/having）线索",
        "category": "SQL Injection",
        "cwe": "CWE-89",
        "severity": "P1",
        "confidence": "MEDIUM",
        "regex": re.compile(r"\.(?:apply|last|inSql|notInSql|exists|notExists|having|orderBySql)\s*\((?![\"'][^\"']*[\"']\s*\))"),
    },
    {
        "id": "prescan-jpa-native-query-concat",
        "title": "JPA createNativeQuery 字符串拼接线索",
        "category": "SQL Injection",
        "cwe": "CWE-89",
        "severity": "P0",
        "confidence": "MEDIUM",
        "regex": re.compile(r"\.createNativeQuery\s*\([^)]*\+"),
    },
    {
        "id": "prescan-runtime-exec",
        "title": "Runtime.getRuntime().exec 命令执行入口",
        "category": "Command Injection",
        "cwe": "CWE-78",
        "severity": "P0",
        "confidence": "MEDIUM",
        "regex": re.compile(r"Runtime\.getRuntime\(\)\.exec\s*\("),
    },
    {
        "id": "prescan-processbuilder-shell",
        "title": "ProcessBuilder 调用系统命令/Shell 线索",
        "category": "Command Injection",
        "cwe": "CWE-78",
        "severity": "P1",
        "confidence": "LOW",
        "regex": re.compile(r"new\s+ProcessBuilder\s*\("),
    },
    {
        "id": "prescan-spel-expression",
        "title": "Spring SpEL 动态表达式解析入口",
        "category": "Expression Injection",
        "cwe": "CWE-917",
        "severity": "P0",
        "confidence": "MEDIUM",
        "regex": re.compile(r"parseExpression\s*\((?![\"'][^\"']*[\"']\s*\))"),
    },
    {
        "id": "prescan-ognl-script-eval",
        "title": "OGNL / Groovy / ScriptEngine 动态脚本求值入口",
        "category": "Code Injection",
        "cwe": "CWE-94",
        "severity": "P0",
        "confidence": "MEDIUM",
        "regex": re.compile(r"(?:Ognl\.getValue|Ognl\.parseExpression|GroovyShell|ScriptEngineManager|\.eval\s*\()"),
    },
    {
        "id": "prescan-jndi-lookup",
        "title": "JNDI InitialContext.lookup 动态查找线索",
        "category": "JNDI Injection",
        "cwe": "CWE-74",
        "severity": "P0",
        "confidence": "MEDIUM",
        "regex": re.compile(r"\.lookup\s*\((?![\"'][^\"']*[\"']\s*\))"),
    },
    {
        "id": "prescan-object-input-stream",
        "title": "Java 原生 ObjectInputStream 反序列化入口",
        "category": "Deserialization",
        "cwe": "CWE-502",
        "severity": "P0",
        "confidence": "MEDIUM",
        "regex": re.compile(r"new\s+ObjectInputStream\s*\(|new\s+XMLDecoder\s*\("),
    },
    {
        "id": "prescan-fastjson-autotype",
        "title": "Fastjson 显式开启 AutoType 支持",
        "category": "Deserialization",
        "cwe": "CWE-502",
        "severity": "P0",
        "confidence": "HIGH",
        "regex": re.compile(r"setAutoTypeSupport\s*\(\s*true\s*\)"),
    },
    {
        "id": "prescan-fastjson-parse",
        "title": "Fastjson JSON.parse / parseObject 调用线索",
        "category": "Deserialization",
        "cwe": "CWE-502",
        "severity": "P1",
        "confidence": "LOW",
        "regex": re.compile(r"\bJSON\.parse(?:Object)?\s*\("),
    },
    {
        "id": "prescan-jackson-default-typing",
        "title": "Jackson 多态反序列化（enableDefaultTyping / activateDefaultTyping）",
        "category": "Deserialization",
        "cwe": "CWE-502",
        "severity": "P0",
        "confidence": "HIGH",
        "regex": re.compile(r"\.(?:enableDefaultTyping|activateDefaultTyping)\s*\("),
    },
    {
        "id": "prescan-snakeyaml-xstream",
        "title": "SnakeYAML / XStream 反序列化实例创建线索",
        "category": "Deserialization",
        "cwe": "CWE-502",
        "severity": "P1",
        "confidence": "MEDIUM",
        "regex": re.compile(r"new\s+Yaml\s*\(\s*\)|new\s+XStream\s*\("),
    },
    {
        "id": "prescan-xxe-parser",
        "title": "XML 解析工厂 XXE 防护核查线索",
        "category": "XXE",
        "cwe": "CWE-611",
        "severity": "P1",
        "confidence": "MEDIUM",
        "regex": re.compile(
            r"(?:DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|TransformerFactory)\.newInstance\s*\(|new\s+SAXReader\s*\("
        ),
    },
    {
        "id": "prescan-path-traversal",
        "title": "动态文件路径构造 / 文件下载路径穿越线索",
        "category": "Path Traversal",
        "cwe": "CWE-22",
        "severity": "P1",
        "confidence": "LOW",
        "regex": re.compile(
            r"new\s+File\s*\([^,)]+,\s*[^\"')][^)]*\)|Paths\.get\s*\([^,)]+,\s*[^\"')][^)]*\)|\.getOriginalFilename\s*\(\)"
        ),
    },
    {
        "id": "prescan-zip-slip",
        "title": "ZipEntry 解压路径（Zip Slip）线索",
        "category": "Path Traversal",
        "cwe": "CWE-22",
        "severity": "P1",
        "confidence": "MEDIUM",
        "regex": re.compile(r"\.getName\s*\(\s*\)"),
        "file_must_contain": "ZipEntry",
    },
    {
        "id": "prescan-ssrf-client",
        "title": "服务端 HTTP 客户端动态 URL 请求（SSRF 线索）",
        "category": "SSRF",
        "cwe": "CWE-918",
        "severity": "P1",
        "confidence": "LOW",
        "regex": re.compile(
            r"(?:restTemplate|RestTemplate)\.(?:getForObject|getForEntity|postForObject|exchange)\s*\((?![\"'])|new\s+URL\s*\((?![\"'])|new\s+Http(?:Get|Post)\s*\((?![\"'])"
        ),
    },
    {
        "id": "prescan-open-redirect",
        "title": "动态 URL 重定向线索",
        "category": "Open Redirect",
        "cwe": "CWE-601",
        "severity": "P2",
        "confidence": "LOW",
        "regex": re.compile(r"\.sendRedirect\s*\((?![\"'])|\"redirect:\"\s*\+"),
    },
    {
        "id": "prescan-oss-presign",
        "title": "OSS / MinIO 预签名 URL 对象归属校验线索",
        "category": "IDOR / Object Storage",
        "cwe": "CWE-639",
        "severity": "P1",
        "confidence": "LOW",
        "regex": re.compile(r"(?:generatePresignedUrl|getPresignedObjectUrl)\s*\("),
    },
    {
        "id": "prescan-shiro-cipherkey",
        "title": "Shiro RememberMe 硬编码或公开默认 CipherKey",
        "category": "Authentication / Deserialization",
        "cwe": "CWE-798",
        "severity": "P0",
        "confidence": "HIGH",
        "regex": re.compile(r"setCipherKey\s*\("),
    },
    {
        "id": "prescan-shiro-anon-chain",
        "title": "Shiro FilterChain 匿名放行规则（需核查顺序与范围）",
        "category": "Access Control",
        "cwe": "CWE-862",
        "severity": "P1",
        "confidence": "LOW",
        "regex": re.compile(r'put\s*\(\s*"[^"]*"\s*,\s*"anon"\s*\)'),
    },
    {
        "id": "prescan-jwt-unsafe-verify",
        "title": "JWT 跳过签名校验或硬编码弱密钥线索",
        "category": "Authentication / JWT",
        "cwe": "CWE-347",
        "severity": "P1",
        "confidence": "HIGH",
        "regex": re.compile(r"parseClaimsJwt\s*\(|parsePlaintextJwt\s*\(|Algorithm\.none\s*\(|setSigningKey\s*\(\s*\"[^\"]{1,31}\"\s*\)"),
    },
    {
        "id": "prescan-satoken-saignore",
        "title": "Sa-Token @SaIgnore 匿名放行注解线索",
        "category": "Access Control",
        "cwe": "CWE-862",
        "severity": "P1",
        "confidence": "LOW",
        "regex": re.compile(r"@SaIgnore\b"),
    },
    {
        "id": "prescan-cors-wildcard-credentials",
        "title": "CORS 通配符来源与 allowCredentials(true) 组合风险线索",
        "category": "Security Misconfiguration",
        "cwe": "CWE-942",
        "severity": "P2",
        "confidence": "MEDIUM",
        "regex": re.compile(r"setAllowCredentials\s*\(\s*true\s*\)|allowCredentials\s*\(\s*true\s*\)"),
        "file_must_contain": "*",
    },
    {
        "id": "prescan-tls-bypass",
        "title": "TLS 证书或主机名校验绕过线索",
        "category": "Cryptographic / TLS",
        "cwe": "CWE-295",
        "severity": "P1",
        "confidence": "MEDIUM",
        "regex": re.compile(r"HostnameVerifier|X509TrustManager"),
    },
    {
        "id": "prescan-weak-crypto",
        "title": "弱哈希或弱对称加密算法线索（MD5/SHA-1/DES/AES-ECB）",
        "category": "Cryptographic Issues",
        "cwe": "CWE-327",
        "severity": "P3",
        "confidence": "LOW",
        "regex": re.compile(r'MessageDigest\.getInstance\s*\(\s*"(?:MD5|SHA-?1)"\s*\)|Cipher\.getInstance\s*\(\s*"(?:DES|DESede|AES(?:/ECB)?[^"]*)"\s*\)'),
    },
    {
        "id": "prescan-spring-security-permissive",
        "title": "Spring Security 过宽通配符放行线索",
        "category": "Access Control",
        "cwe": "CWE-862",
        "severity": "P1",
        "confidence": "MEDIUM",
        "regex": re.compile(r'(?:antMatchers|requestMatchers)\s*\(\s*"/\*\*"\s*\)\s*\.permitAll\s*\(|ignoring\s*\(\s*\)\s*\.(?:antMatchers|requestMatchers)\s*\(\s*"/\*\*"\s*\)'),
    },
]

SECRET_PATTERNS: List[Tuple[str, str, str, re.Pattern[str]]] = [
    (
        "prescan-secret-private-key",
        "疑似硬编码私钥块",
        "P0",
        re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    ),
    (
        "prescan-secret-cloud-ak",
        "疑似硬编码云厂商 AccessKey（AWS/阿里云）",
        "P1",
        re.compile(r"\b(?:AKIA[0-9A-Z]{16}|LTAI[A-Za-z0-9]{12,30})\b"),
    ),
    (
        "prescan-secret-github-token",
        "疑似硬编码 GitHub Token",
        "P1",
        re.compile(r"\bgh[pousr]_[A-Za-z0-9]{16,}\b"),
    ),
    (
        "prescan-secret-java-literal",
        "Java 代码中疑似硬编码密码/密钥字面量",
        "P1",
        re.compile(
            r'(?i)\b(?:password|passwd|secretKey|accessKeyId|accessKeySecret|jwtSecret|cipherKey|apiKey)\s*=\s*"([^"${}\s]{6,})"'
        ),
    ),
]

# ~18 classic high-risk Java dependency baselines (STRICTLY emitted as POTENTIAL)
# Each entry: (group_id, artifact_id, predicate_fn, fixed_version, cve_list, severity, advisory)
def parse_ver(v: str) -> Tuple[int, ...]:
    nums = [int(x) for x in re.findall(r"\d+", v)]
    return tuple(nums[:4]) if nums else (0,)


def ver_lt(v: str, target: str) -> bool:
    a, b = parse_ver(v), parse_ver(target)
    ln = max(len(a), len(b))
    a = a + (0,) * (ln - len(a))
    b = b + (0,) * (ln - len(b))
    return a < b


def ver_between(v: str, lo: str, hi: str) -> bool:
    a, l, h = parse_ver(v), parse_ver(lo), parse_ver(hi)
    ln = max(len(a), len(l), len(h))
    a = a + (0,) * (ln - len(a))
    l = l + (0,) * (ln - len(l))
    h = h + (0,) * (ln - len(h))
    return l <= a <= h


HIGH_RISK_DEPS = [
    (
        "org.apache.logging.log4j", "log4j-core",
        lambda v: ver_between(v, "2.0", "2.17.0"),
        "升级至 Apache 官方当前支持的安全版本（以官方安全公告及兼容性测试为准）",
        ["CVE-2021-44228", "CVE-2021-45046"], "P0",
        "Log4j2 JNDI 远程代码执行风险区间（需核查实际打包依赖、桥接关系、日志调用链及运行时证据）",
    ),
    (
        "com.alibaba", "fastjson",
        lambda v: ver_lt(v, "1.2.83"),
        "1.2.83+ (开启 safeMode) 或迁移 fastjson2", ["CVE-2022-25845"], "P0",
        "Fastjson 1.2.x AutoType 反序列化 RCE 历史高危版本区间",
    ),
    (
        "com.alibaba.fastjson2", "fastjson2",
        lambda v: ver_lt(v, "2.0.26"),
        "2.0.26+", [], "P2",
        "较早期 Fastjson2 版本，建议核查官方安全修复记录",
    ),
    (
        "org.apache.shiro", "shiro-core",
        lambda v: ver_lt(v, "1.13.0"),
        "1.13.0+ / 2.x", ["CVE-2020-1957", "CVE-2022-32532", "CVE-2023-34478"], "P1",
        "Shiro 1.x 旧版本存在多起路径解析认证绕过与 RememberMe 历史漏洞",
    ),
    (
        "org.apache.shiro", "shiro-web",
        lambda v: ver_lt(v, "1.13.0"),
        "1.13.0+ / 2.x", ["CVE-2020-1957", "CVE-2022-32532"], "P1",
        "Shiro Web 路径匹配绕过历史高危版本区间",
    ),
    (
        "org.apache.shiro", "shiro-spring",
        lambda v: ver_lt(v, "1.13.0"),
        "1.13.0+ / 2.x", ["CVE-2020-1957", "CVE-2023-34478"], "P1",
        "Shiro Spring 集成旧版本存在路径解析差异绕过风险",
    ),
    (
        "org.yaml", "snakeyaml",
        lambda v: ver_lt(v, "2.0"),
        "2.0+", ["CVE-2022-1471"], "P1",
        "SnakeYAML 1.x 默认 Constructor 反序列化不可信 YAML 存在 RCE 风险",
    ),
    (
        "com.fasterxml.jackson.core", "jackson-databind",
        lambda v: ver_lt(v, "2.13.4.2"),
        "2.15+ / 2.17+", ["CVE-2022-42003", "CVE-2022-42004"], "P2",
        "Jackson-databind 旧版本存在深层嵌套 DoS 及历史多态反序列化风险",
    ),
    (
        "org.springframework", "spring-beans",
        lambda v: ver_between(v, "5.3.0", "5.3.17") or ver_between(v, "5.2.0", "5.2.19"),
        "5.3.18+ / 6.x", ["CVE-2022-22965"], "P1",
        "Spring4Shell 受影响版本区间（需核查 JDK>=9 与 WAR/Tomcat 部署前提）",
    ),
    (
        "org.springframework.boot", "spring-boot-starter-web",
        lambda v: ver_lt(v, "2.6.6"),
        "2.7.18+ / 3.2+", ["CVE-2022-22965"], "P2",
        "Spring Boot 过旧版本（可能间接引入受影响 Spring Framework/Tomcat）",
    ),
    (
        "commons-collections", "commons-collections",
        lambda v: ver_between(v, "3.0", "3.2.1"),
        "3.2.2+", ["CVE-2015-6420"], "P1",
        "Commons-Collections 3.2.1 及以下包含经典反序列化 Gadget 链",
    ),
    (
        "org.apache.commons", "commons-collections4",
        lambda v: v.strip() == "4.0",
        "4.1+", [], "P1",
        "Commons-Collections4 4.0 包含反序列化 Gadget 链",
    ),
    (
        "org.apache.commons", "commons-text",
        lambda v: ver_between(v, "1.5", "1.9"),
        "1.10.0+", ["CVE-2022-42889"], "P1",
        "Commons-Text Text4Shell 漏洞版本区间（需核查是否使用 StringSubstitutor）",
    ),
    (
        "com.thoughtworks.xstream", "xstream",
        lambda v: ver_lt(v, "1.4.20"),
        "1.4.20+", ["CVE-2021-39144", "CVE-2022-41966"], "P1",
        "XStream 旧版本反序列化及 DoS 高危区间",
    ),
    (
        "com.alibaba", "druid",
        lambda v: ver_lt(v, "1.2.16"),
        "1.2.22+", [], "P2",
        "Druid 旧版本建议核查 StatViewServlet 暴露与历史安全修复",
    ),
    (
        "com.alibaba", "druid-spring-boot-starter",
        lambda v: ver_lt(v, "1.2.16"),
        "1.2.22+", [], "P2",
        "Druid Starter 旧版本建议核查监控页鉴权与安全更新",
    ),
    (
        "com.xuxueli", "xxl-job-core",
        lambda v: ver_lt(v, "2.4.0"),
        "2.4.0+", [], "P1",
        "XXL-JOB Executor 旧版本需重点核查 accessToken 与端口暴露风险",
    ),
    (
        "cn.hutool", "hutool-all",
        lambda v: ver_lt(v, "5.8.20"),
        "5.8.25+", [], "P2",
        "Hutool 较旧版本存在历史 XML/解压路径等安全修复",
    ),
    (
        "mysql", "mysql-connector-java",
        lambda v: ver_lt(v, "8.0.28"),
        "com.mysql:mysql-connector-j 8.0.33+", ["CVE-2021-2471"], "P2",
        "MySQL Connector/J 旧版本存在历史 JDBC 反序列化/XXE 风险",
    ),
]


def strip_ns(tag: str) -> str:
    return tag.split("}", 1)[-1] if "}" in tag else tag


def is_excluded(rel_parts: Tuple[str, ...], root: Path, out_dir: Path) -> bool:
    for p in rel_parts:
        if p in EXCLUDED_DIRS:
            return True
    try:
        full = root.joinpath(*rel_parts).resolve()
        if full == out_dir or out_dir in full.parents:
            return True
    except Exception:
        pass
    return False


def get_context_window(lines: List[str], idx: int, before: int = 2, after: int = 4) -> str:
    start = max(0, idx - before)
    end = min(len(lines), idx + after + 1)
    snippet = "\n".join(f"{i + 1}: {lines[i]}" for i in range(start, end))
    return redact_text(snippet)


def get_method_window(lines: List[str], idx: int, max_before: int = 4, max_after: int = 10) -> str:
    """Extract a bounded context window without crossing into neighboring Java methods."""
    start = idx
    for i in range(idx - 1, max(-1, idx - max_before - 1), -1):
        s = lines[i].strip()
        if s.startswith("@") and any(m in s for m in ("Mapping", "Test", "Bean")):
            break
        start = i
        if re.match(r"^(?:public|private|protected)\s+", s):
            break
    end = idx + 1
    for i in range(idx + 1, min(len(lines), idx + max_after + 1)):
        s = lines[i].strip()
        if s == "}" or s.startswith("@") and any(m in s for m in ("Mapping", "Test", "Bean")):
            end = i + 1
            break
        end = i + 1
    return "\n".join(lines[start:end])


def scan_java_file(fpath: Path, rel_str: str, is_test: bool) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    try:
        text = fpath.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return findings
    lines = text.splitlines()

    # Always scan secrets (both prod and src/test/**)
    scope = "test-secrets-only" if is_test else "prod"
    for idx, line in enumerate(lines):
        stripped = line.strip()
        if stripped.startswith("//") or stripped.startswith("*"):
            continue
        for rid, title, sev, pat in SECRET_PATTERNS:
            m = pat.search(line)
            if not m:
                continue
            if rid == "prescan-secret-java-literal":
                raw_val = m.group(1)
                if DUMMY_SECRET_RE.match(raw_val):
                    continue
            findings.append({
                "rule_id": rid,
                "title": f"{title}{'（测试代码目录）' if is_test else ''}",
                "category": "Hardcoded Secrets",
                "cwe": "CWE-798",
                "severity": "P2" if (is_test and sev == "P1") else sev,
                "confidence": "HIGH" if rid != "prescan-secret-java-literal" else "MEDIUM",
                "status": "POTENTIAL",
                "source": "builtin-prescan",
                "scope": scope,
                "file": rel_str,
                "line": idx + 1,
                "evidence": get_context_window(lines, idx, 1, 1),
                "notes": "src/test/** 仅扫密钥泄露" if is_test else "请确认是否为真实凭证",
            })

    # Per policy: src/test/** ONLY scans secrets, NEVER production business/sink rules
    if is_test:
        return findings

    for rule in JAVA_PROD_RULES:
        must = rule.get("file_must_contain")
        if must and must not in text:
            continue
        pat = rule["regex"]
        for idx, line in enumerate(lines):
            stripped = line.strip()
            if stripped.startswith("//") or stripped.startswith("*") or stripped.startswith("import "):
                continue
            if not pat.search(line):
                continue

            # Extra local context hints bounded to current method to assist AI anti-false-positive triage
            local_window = get_method_window(lines, idx)
            hint = ""
            if rule["id"] == "prescan-xxe-parser":
                if "disallow-doctype-decl" in local_window or "ACCESS_EXTERNAL_DTD" in local_window:
                    hint = "局部窗口检测到 disallow-doctype-decl / ACCESS_EXTERNAL_DTD 防护配置，请核实是否为误报。"
                else:
                    hint = "局部窗口未见 disallow-doctype-decl 防护配置，请重点核查 XXE。"
            elif rule["id"] == "prescan-path-traversal":
                if ".normalize()" in local_window and ".startsWith(" in local_window:
                    hint = "局部窗口检测到 normalize() 与 startsWith() 边界校验，请核实是否为误报。"
                else:
                    hint = "局部窗口未见 normalize()+startsWith() 边界校验，请追踪路径参数来源。"
            elif rule["id"] == "prescan-processbuilder-shell":
                if any(sh in line for sh in ('"sh"', '"/bin/sh"', '"bash"', '"/bin/bash"', '"cmd"', '"cmd.exe"')):
                    hint = "检测到 shell 解释器调用，高风险，请核查参数是否可控。"
                else:
                    hint = "未直接见 shell 解释器，请核查可执行文件与参数是否全部受白名单约束。"
            elif rule["id"] == "prescan-shiro-cipherkey":
                known_defaults = (
                    "kPH+bIxk5D2deZiIxcaaaA==",
                    "4AvVhmFLUs0KTA3Kprsdag==",
                    "2AvVhdsgUs0FSA3SDFAdag==",
                    "3AvVhmFLUs0KTA3Kprsdag==",
                    "Z3VucwAAAAAAAAAAAAAAAA==",
                    "fCq+/xW488hMTCD+cmJ3aQ==",
                    "wGiHplamyXlVB11UXWol8g==",
                )
                if any(dk in line for dk in known_defaults):
                    hint = "命中公开已知 Shiro 默认 CipherKey（已在证据中脱敏），存在 RememberMe 反序列化高危风险。"

            findings.append({
                "rule_id": rule["id"],
                "title": rule["title"],
                "category": rule["category"],
                "cwe": rule["cwe"],
                "severity": rule["severity"],
                "confidence": rule["confidence"],
                "status": "POTENTIAL",
                "source": "builtin-prescan",
                "scope": "prod",
                "file": rel_str,
                "line": idx + 1,
                "evidence": get_context_window(lines, idx, 2, 3),
                "notes": hint,
            })

    return findings


def scan_mybatis_xml(fpath: Path, rel_str: str) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    try:
        text = fpath.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return findings
    if "<mapper" not in text:
        return findings

    ns_match = re.search(r'<mapper\s+[^>]*namespace\s*=\s*["\']([^"\']+)["\']', text)
    namespace = ns_match.group(1) if ns_match else "unknown"

    lines = text.splitlines()
    current_stmt = "unknown"
    in_comment = False
    for idx, line in enumerate(lines):
        if "<!--" in line:
            if "-->" not in line:
                in_comment = True
                continue
            else:
                line_clean = re.sub(r"<!--.*?-->", "", line)
        elif in_comment:
            if "-->" in line:
                in_comment = False
            continue
        else:
            line_clean = line

        sm = re.search(r"<(select|update|delete|insert|sql)\b[^>]*\bid\s*=\s*[\"']([^\"']+)[\"']", line_clean)
        if sm:
            current_stmt = f"{sm.group(1)}#{sm.group(2)}"

        for m in re.finditer(r"\$\{([A-Za-z0-9_.\[\]]+)\}", line_clean):
            expr = m.group(1)
            findings.append({
                "rule_id": "prescan-mybatis-xml-dollar",
                "title": f"MyBatis XML 使用 ${{{expr}}} 文本替换（{namespace}.{current_stmt}）",
                "category": "SQL Injection",
                "cwe": "CWE-89",
                "severity": "P0",
                "confidence": "MEDIUM",
                "status": "POTENTIAL",
                "source": "builtin-prescan",
                "scope": "prod",
                "file": rel_str,
                "line": idx + 1,
                "evidence": get_context_window(lines, idx, 2, 2),
                "notes": f"Mapper={namespace}, Statement={current_stmt}。请向上追踪参数来源与白名单映射，若经严格白名单则判 FALSE_POSITIVE。",
            })
    return findings


def scan_config_file(fpath: Path, rel_str: str) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    try:
        text = fpath.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return findings
    lines = text.splitlines()
    lower_name = fpath.name.lower()
    is_dev_only = any(tag in lower_name for tag in ("-dev.", "-local.", "-test."))

    for idx, line in enumerate(lines):
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("//"):
            continue

        # Actuator expose all
        if re.search(r"include\s*[:=]\s*['\"]?\*['\"]?", stripped):
            local = "\n".join(lines[max(0, idx - 6): idx + 2])
            if "management" in local or "endpoints" in local or "exposure" in local:
                findings.append({
                    "rule_id": "prescan-actuator-expose-all",
                    "title": "Spring Boot Actuator 暴露全部 Web 端点（include: *）",
                    "category": "Security Misconfiguration",
                    "cwe": "CWE-200",
                    "severity": "P3" if is_dev_only else "P1",
                    "confidence": "HIGH",
                    "status": "POTENTIAL",
                    "source": "builtin-prescan",
                    "scope": "config",
                    "file": rel_str,
                    "line": idx + 1,
                    "evidence": get_context_window(lines, idx, 3, 2),
                    "notes": "请核实该配置文件是否在生产激活以及是否受认证保护。",
                })

        # Stacktrace always
        if re.search(r"include-stacktrace\s*[:=]\s*['\"]?always['\"]?", stripped, re.I):
            findings.append({
                "rule_id": "prescan-error-stacktrace",
                "title": "配置开启异常堆栈输出（include-stacktrace: always）",
                "category": "Information Exposure",
                "cwe": "CWE-209",
                "severity": "P3",
                "confidence": "HIGH",
                "status": "POTENTIAL",
                "source": "builtin-prescan",
                "scope": "config",
                "file": rel_str,
                "line": idx + 1,
                "evidence": get_context_window(lines, idx, 2, 2),
                "notes": "生产环境应设为 never。",
            })

        # Druid StatViewServlet
        if re.search(r"stat-view-servlet\s*:", stripped):
            block = "\n".join(lines[idx: min(len(lines), idx + 14)])
            if not re.search(r"enabled\s*:\s*false", block, re.I):
                missing_auth = not re.search(r"login-password\s*:\s*\S+", block)
                weak_auth = bool(re.search(r"login-password\s*:\s*['\"]?(123456|admin|druid|root)['\"]?\s*$", block, re.M | re.I))
                if missing_auth or weak_auth or "allow:" not in block:
                    findings.append({
                        "rule_id": "prescan-druid-statview-exposure",
                        "title": "Druid StatViewServlet 监控配置缺少强鉴权或 IP 白名单",
                        "category": "Middleware Misconfiguration",
                        "cwe": "CWE-306",
                        "severity": "P1" if (missing_auth or weak_auth) else "P2",
                        "confidence": "HIGH" if (missing_auth or weak_auth) else "MEDIUM",
                        "status": "POTENTIAL",
                        "source": "builtin-prescan",
                        "scope": "config",
                        "file": rel_str,
                        "line": idx + 1,
                        "evidence": get_context_window(lines, idx, 1, 8),
                        "notes": "核查生产环境是否关闭 Druid 监控页或已配置强密码 + 内网 IP 白名单。",
                    })

        # XXL-JOB weak/default accessToken
        m_xxl = re.search(r"accessToken\s*[:=]\s*['\"]?([^'\"\s#]*)['\"]?", stripped)
        if m_xxl:
            local = "\n".join(lines[max(0, idx - 5): idx + 3]).lower()
            tok = m_xxl.group(1)
            if "xxl" in local and tok.lower() in ("", "default_token", "123456", "xxl-job", "admin"):
                findings.append({
                    "rule_id": "prescan-xxl-job-weak-token",
                    "title": f"XXL-JOB 使用默认或弱 accessToken（{tok or '<empty>'}）",
                    "category": "Middleware Misconfiguration",
                    "cwe": "CWE-798",
                    "severity": "P0" if not is_dev_only else "P2",
                    "confidence": "HIGH",
                    "status": "POTENTIAL",
                    "source": "builtin-prescan",
                    "scope": "config",
                    "file": rel_str,
                    "line": idx + 1,
                    "evidence": get_context_window(lines, idx, 2, 2),
                    "notes": "若执行器端口暴露且使用默认 token，攻击者可能下发任意任务实现 RCE。",
                })

        # Log4j2 / Logback unsafe JNDI or ctx lookup config clues
        if re.search(r"<insertFromJNDI\b|\$\{ctx:|\$\{web:", stripped, re.I):
            findings.append({
                "rule_id": "prescan-logging-jndi-or-ctx-lookup",
                "title": "日志配置文件存在 JNDI / 上下文 Lookup 风险线索",
                "category": "Logging / JNDI",
                "cwe": "CWE-74",
                "severity": "P1",
                "confidence": "MEDIUM",
                "status": "POTENTIAL",
                "source": "builtin-prescan",
                "scope": "config",
                "file": rel_str,
                "line": idx + 1,
                "evidence": get_context_window(lines, idx, 2, 2),
                "notes": "请核查日志框架版本及外部输入是否写入 MDC/ThreadContext。",
            })

        # Hardcoded secrets in YAML/properties (ignoring ${ENV} placeholders & dummy values)
        m_cred = re.search(
            r"(?i)^([a-z0-9_.-]*(?:password|passwd|secret|access-key-id|access-key-secret|accessKeyId|accessKeySecret|secret-key|jwt-secret|signing-key|api-key))\s*[:=]\s*['\"]?([^'\"\s#]+)['\"]?",
            stripped,
        )
        if m_cred:
            key_name, raw_val = m_cred.group(1), m_cred.group(2)
            if raw_val.startswith("${") or raw_val.startswith("@") or DUMMY_SECRET_RE.match(raw_val) or len(raw_val) < 6:
                continue
            findings.append({
                "rule_id": "prescan-config-hardcoded-credential",
                "title": f"配置文件疑似硬编码凭证字段（{key_name}）",
                "category": "Hardcoded Secrets",
                "cwe": "CWE-798",
                "severity": "P3" if is_dev_only else "P1",
                "confidence": "HIGH" if raw_val.startswith(("LTAI", "AKIA")) else "MEDIUM",
                "status": "POTENTIAL",
                "source": "builtin-prescan",
                "scope": "config",
                "file": rel_str,
                "line": idx + 1,
                "evidence": get_context_window(lines, idx, 2, 2),
                "notes": "已在证据中自动脱敏凭证值（保留内网 IP/域名）。请确认是否为真实环境凭证。",
            })

    return findings


def resolve_props(val: str, props: Dict[str, str]) -> str:
    if not val:
        return ""
    out = val.strip()
    for _ in range(4):
        m = re.search(r"\$\{([^}]+)\}", out)
        if not m:
            break
        k = m.group(1)
        if k in props:
            out = out.replace(m.group(0), props[k])
        else:
            break
    return out


def parse_dependencies(root: Path, out_dir: Path) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    inventory: List[Dict[str, Any]] = []
    dep_findings: List[Dict[str, Any]] = []
    global_props: Dict[str, str] = {}

    pom_files: List[Tuple[Path, str]] = []
    gradle_files: List[Tuple[Path, str]] = []

    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = Path(dirpath).relative_to(root)
        dirnames[:] = sorted(
            d for d in dirnames
            if not is_excluded((tuple(rel_dir.parts) + (d,)) if str(rel_dir) != "." else (d,), root, out_dir)
        )
        for fn in sorted(filenames):
            fp = Path(dirpath) / fn
            rel_s = fp.relative_to(root).as_posix()
            if fn == "pom.xml":
                pom_files.append((fp, rel_s))
            elif fn in ("build.gradle", "build.gradle.kts"):
                gradle_files.append((fp, rel_s))

    # Pass 1: collect Maven properties (root pom first)
    pom_files.sort(key=lambda x: len(Path(x[1]).parts))
    for fp, _ in pom_files:
        try:
            tree = ET.parse(fp)
            r = tree.getroot()
            for child in r:
                if strip_ns(child.tag) == "properties":
                    for prop in child:
                        if prop.text and prop.text.strip():
                            global_props[strip_ns(prop.tag)] = prop.text.strip()
        except Exception:
            pass

    # Pass 2: parse Maven dependencies
    for fp, rel_s in pom_files:
        try:
            raw_lines = fp.read_text(encoding="utf-8", errors="ignore").splitlines()
            tree = ET.parse(fp)
            r = tree.getroot()
            local_props = dict(global_props)
            for child in r:
                if strip_ns(child.tag) == "properties":
                    for prop in child:
                        if prop.text and prop.text.strip():
                            local_props[strip_ns(prop.tag)] = prop.text.strip()

            for dep in r.iter():
                if strip_ns(dep.tag) != "dependency":
                    continue
                gid = aid = ver = scope = ""
                for sub in dep:
                    t = strip_ns(sub.tag)
                    val = (sub.text or "").strip()
                    if t == "groupId":
                        gid = val
                    elif t == "artifactId":
                        aid = val
                    elif t == "version":
                        ver = resolve_props(val, local_props)
                    elif t == "scope":
                        scope = val
                if not gid or not aid:
                    continue
                if scope == "test":
                    continue
                line_no = 1
                for i, l in enumerate(raw_lines):
                    if f"<artifactId>{aid}</artifactId>" in l:
                        line_no = i + 1
                        break
                inventory.append({
                    "group_id": gid,
                    "artifact_id": aid,
                    "version": ver or None,
                    "scope": scope or "compile",
                    "file": rel_s,
                    "line": line_no,
                })
        except Exception:
            pass

    # Parse Gradle dependencies
    for fp, rel_s in gradle_files:
        try:
            raw_lines = fp.read_text(encoding="utf-8", errors="ignore").splitlines()
            for idx, line in enumerate(raw_lines):
                if re.search(r"\btestImplementation\b|\btestCompile\b|\bandroidTest", line):
                    continue
                m = re.search(r'["\']([A-Za-z0-9_.-]+):([A-Za-z0-9_.-]+):([0-9][A-Za-z0-9_.-]*)["\']', line)
                if m:
                    inventory.append({
                        "group_id": m.group(1),
                        "artifact_id": m.group(2),
                        "version": m.group(3),
                        "scope": "compile",
                        "file": rel_s,
                        "line": idx + 1,
                    })
        except Exception:
            pass

    # Match against curated ~18 classic high-risk baselines (strictly POTENTIAL)
    seen_dep_keys = set()
    for dep in inventory:
        gid = dep["group_id"]
        aid = dep["artifact_id"]
        ver = dep["version"]
        if not ver or ver.startswith("${"):
            continue
        for b_gid, b_aid, pred, fixed, cves, sev, adv in HIGH_RISK_DEPS:
            if gid == b_gid and aid == b_aid:
                try:
                    matched = pred(ver)
                except Exception:
                    matched = False
                if matched:
                    key = (gid, aid, ver, dep["file"])
                    if key in seen_dep_keys:
                        continue
                    seen_dep_keys.add(key)
                    dep_findings.append({
                        "rule_id": f"prescan-dep-{aid}",
                        "title": f"依赖组件命中经典高危版本基线：{gid}:{aid}:{ver}",
                        "category": "Vulnerable Dependency",
                        "cwe": "CWE-1395",
                        "severity": sev,
                        "confidence": "MEDIUM",
                        "status": "POTENTIAL",
                        "source": "builtin-prescan",
                        "scope": "dependency",
                        "file": dep["file"],
                        "line": dep["line"],
                        "component": {
                            "group_id": gid,
                            "artifact_id": aid,
                            "version": ver,
                            "fixed_version": fixed,
                            "cve": cves,
                            "advisory": adv,
                        },
                        "evidence": f"{gid}:{aid}:{ver} (declared in {dep['file']}:{dep['line']})",
                        "notes": f"{adv}。此结果来自内置高危版本基线，须结合依赖树、可达性与 Dependency-Check 复核。",
                    })

    return inventory, dep_findings


def main() -> int:
    if len(sys.argv) < 3:
        sys.stderr.write("Usage: prescan-java.py <ROOT> <OUT_DIR>\n")
        return 2

    root = Path(sys.argv[1]).resolve()
    out_dir = Path(sys.argv[2]).resolve()
    if not root.is_dir():
        sys.stderr.write(f"ERROR: target root not found: {root}\n")
        return 2

    out_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    candidates: List[Dict[str, Any]] = []
    scanned_counts = {"java_prod": 0, "java_test_secrets_only": 0, "mybatis_xml": 0, "config": 0}

    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = Path(dirpath).relative_to(root)
        dirnames[:] = sorted(
            d for d in dirnames
            if not is_excluded((tuple(rel_dir.parts) + (d,)) if str(rel_dir) != "." else (d,), root, out_dir)
        )
        for fn in sorted(filenames):
            fpath = Path(dirpath) / fn
            try:
                if fpath.stat().st_size > 2 * 1024 * 1024:
                    continue
            except Exception:
                continue

            rel_str = fpath.relative_to(root).as_posix()
            lower = fn.lower()
            is_test = "/src/test/" in f"/{rel_str}" or rel_str.startswith("src/test/")

            if lower.endswith(".java"):
                if is_test:
                    scanned_counts["java_test_secrets_only"] += 1
                else:
                    scanned_counts["java_prod"] += 1
                candidates.extend(scan_java_file(fpath, rel_str, is_test))
            elif lower.endswith(".xml") and not is_test:
                if lower.startswith(("logback", "log4j")):
                    scanned_counts["config"] += 1
                    candidates.extend(scan_config_file(fpath, rel_str))
                else:
                    res = scan_mybatis_xml(fpath, rel_str)
                    if res:
                        scanned_counts["mybatis_xml"] += 1
                        candidates.extend(res)
            elif not is_test and (
                lower.endswith((".yml", ".yaml", ".properties"))
                or lower == "shiro.ini"
            ):
                if any(lower.startswith(p) for p in ("application", "bootstrap", "shiro", "druid", "xxl", "config")):
                    scanned_counts["config"] += 1
                    candidates.extend(scan_config_file(fpath, rel_str))

    dep_inventory, dep_findings = parse_dependencies(root, out_dir)
    candidates.extend(dep_findings)

    payload = {
        "tool": "builtin-prescan",
        "version": PRESCAN_VERSION,
        "timestamp": ts,
        "root": str(root),
        "scanned_counts": scanned_counts,
        "dependencies_inventory": dep_inventory,
        "candidates_count": len(candidates),
        "candidates": candidates,
    }
    (out_dir / "prescan-candidates.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )

    status = {
        "name": "builtin-prescan",
        "version": PRESCAN_VERSION,
        "status": "SUCCESS",
        "exit_code": 0,
        "output_file": "prescan-candidates.json",
        "timestamp": ts,
        "notes": (
            f"Read-only stdlib prescan: java_prod={scanned_counts['java_prod']}, "
            f"test_secrets_only={scanned_counts['java_test_secrets_only']}, "
            f"config={scanned_counts['config']}, deps={len(dep_inventory)}, "
            f"candidates={len(candidates)} (supplemental index; does not replace external scanners)"
        ),
    }
    (out_dir / "prescan-status.json").write_text(
        json.dumps(status, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
