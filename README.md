# JavaLens 洞见（java-security-audit）

> **JavaLens 洞见**：**Lens**（只读透视，不侵入业务源码）+ **洞见**（洞察真实漏洞，精准甄别误报）。  
> 通用 Java 后端工程全量只读安全审计 Skill（v1.1，机器标识符 `java-security-audit`），面向 Antigravity、Claude Code、Codex 等代码 Agent。

## 核心特性（v1.1）

- **严格本地只读**：不修改源码、构建文件或依赖版本；不自动安装工具；不上传源码或日志；不执行动态攻击（DAST）、不自动杀进程或隔离主机。
- **零新增第三方工具链 + 离线友好**：
  - 集成三款本地扫描器：`Semgrep`、`OWASP Dependency-Check`、`Gitleaks`；
  - 内置纯 **Python 3 标准库（零第三方包）** 引擎（`prescan-java.py`、`scan-logs.py`、`aggregate-results.py`、`validate-report.py`），外置工具缺失如实标注 `NOT_RUN_TOOL_MISSING`，未提供日志/运行时证据如实标注 `NOT_RUN_NO_EVIDENCE`。
- **漏洞审计 + 攻击迹象双轨区分**：
  - 静态源码/依赖/配置/密钥审计覆盖 45 条模块化 Semgrep 规则与 13 份实战参考剧本；
  - 可选只读攻击日志检测（`scan-logs.sh`）覆盖 Log4Shell/JNDI 混淆探测、SQLi/XSS/路径穿越/SSRF/命令与表达式注入/反序列化异常/高频认证失败（绝不执行或访问日志中 URL，日志单源命中严格封顶 `ATTEMPT_SUSPECTED`）；
  - 可选运行时行为证据关联（EDR/Wazuh/Falco/Audit/网络/进程/文件变化时间线），攻击事件与漏洞风险独立定级。
- **企业后台与国产组件深度覆盖**：Spring Boot/Security、Apache Shiro、Sa-Token、OAuth2/JWT、MyBatis/MyBatis-Plus、若依（RuoYi）、人人权限（Renren）、JeecgBoot、多租户隔离、IDOR/BOLA、Log4j/Logback、Druid 监控、XXL-JOB、MinIO/阿里云 OSS。
- **精准脱敏与强制门禁**：原始工具产物隔离于 `raw/`（`chmod 700`）；仅脱敏密码/Token/Cookie/私钥/AK-SK，保留内网 IP 与域名方便排查；交付前强制通过 `validate-report.py`（Schema 校验 + 诚实度门禁 + 明文凭证泄露门禁）。

## 目录结构

```text
java-security-audit/
├── SKILL.md                  # JavaLens 洞见 Skill 主入口与 9 阶段审计工作流（v1.1）
├── README.md                 # 使用与维护说明
├── rules/semgrep/            # 5 个模块化 Semgrep 规则文件（共 45 条规则）
├── scripts/                  # Bash 3.2 兼容脚本 + Python 3 标准库引擎
│   ├── run-all.sh            # 总调度：画像 → 三件套 → 内置预扫描 → 日志扫描(可选) → 聚合脱敏
│   ├── detect-project.sh     # 项目画像（project-profile.json + 文本摘要）
│   ├── scan-static.sh        # Semgrep 封装
│   ├── scan-dependencies.sh  # OWASP Dependency-Check 封装
│   ├── scan-secrets.sh       # Gitleaks 封装（工作树 + Git 历史）
│   ├── scan-logs.sh/.py      # 只读不可信安全攻击日志扫描器（Log4Shell/SQLi/SSRF/认证聚集等）
│   ├── prescan-java.py       # 零依赖预扫描（Sink/XML/配置脱敏/18+高危依赖基线）
│   ├── aggregate-results.py  # 跨源去重合并、精准脱敏与紧凑摘要
│   └── validate-report.py    # 最终 JSON Schema、MD 章节、诚实度与明文泄露门禁
├── references/               # 13 份按需加载的实战审计剧本（含 log4j-security & runtime-attack-detection）
├── templates/                # security-report.md + attack-event-report.md + 3 份 JSON Schema
└── evals/                    # 合成 Java 漏洞靶场、合成攻击日志、回归脚本与触发词集（安装 Skill 时可忽略）
```

> **安装分发提示**：将本目录复制或软链接到你的 Agent 全局或项目级 Skills 目录（保持目录名为 `java-security-audit`）时，仅需核心目录（`SKILL.md`、`rules/`、`scripts/`、`references/`、`templates/`），可按需忽略 `evals/` 开发验证目录。

## 快速开始

### 1. 环境要求

- 必需：`bash`（兼容 macOS Bash 3.2+ 与 Linux）与 `python3`（3.8+，零第三方包）。
- 可选（按组织规范自行安装，缺失时自动降级并标注 `NOT_RUN_TOOL_MISSING`）：`semgrep`、`dependency-check`、`gitleaks`。

### 2. 手动运行本地只读采集

```bash
# {skill-root} 为本仓库绝对路径，{project-root} 为待审计 Java 工程根目录
# 仅源码/配置/依赖只读扫描（默认输出到 {project-root}/security-reports/{timestamp}/）
bash "{skill-root}/scripts/run-all.sh" "{project-root}"

# 如同时授权提供攻击日志文件或目录（第 3 参数）
bash "{skill-root}/scripts/run-all.sh" "{project-root}" "{project-root}/security-reports/run-1" "{log_path}"
```

### 3. 由代码 Agent 执行完整审计与门禁校验

让 Agent 加载 `./SKILL.md`（或直接指令“用 JavaLens 洞见审计当前 Java 项目”）开展 9 阶段审计，产出 `security-report.md`、`security-findings.json`（及提供日志/运行时证据时的 `attack-event-report.md`），并执行门禁自检：

```bash
python3 "{skill-root}/scripts/validate-report.py" \
  --json "{out_dir}/security-findings.json" \
  --md "{out_dir}/security-report.md" \
  --exec-summary "{out_dir}/execution-summary.json"
```

## 验证与评估（开发维护）

```bash
# 1. Shell 语法检查
for f in scripts/*.sh; do bash -n "$f" || exit 1; done

# 2. 对合成 Java 靶场 + 合成攻击日志运行采集并校验规则、Schema、只读性与脱敏门禁
ALLOW_OVERWRITE=1 bash scripts/run-all.sh evals/fixtures/sample-vuln-app evals/workspace/script-test-out
bash scripts/scan-logs.sh evals/fixtures/sample-attack-logs evals/workspace/script-test-logs-out
python3 evals/verify_skill_assets.py evals/workspace/script-test-out evals/workspace/script-test-logs-out
```
