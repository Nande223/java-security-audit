# 工具职责、离线降级、脱敏与安全限制

## 1. 扫描组件职责边界（零新增第三方工具链）

本 Skill 仅集成三款标准本地扫描器，并搭配零外部依赖的内置 Python3 标准库预索引脚本：

| 组件 | 类型 | 职责 | 关键限制 |
|---|---|---|---|
| **Semgrep** | 外置工具 | 基于 `<SKILL_DIR>/rules/semgrep/` 的 AST/语法规则扫描 | 跨文件复杂数据流与业务越权需 AI 深度审计补齐 |
| **OWASP Dependency-Check** | 外置工具 | Maven/Gradle 传递依赖与 NVD CVE 匹配 | 依赖本地 NVD 数据库与 CPE 匹配；首次需联网更新 |
| **Gitleaks** | 外置工具 | 工作树与 Git 历史密钥扫描 | 仅在 `.git` 存在时扫描提交历史；可能含明文 `Secret` 字段 |
| **`builtin-prescan` (`prescan-java.py`)** | 内置 Python3 标准库 | 始终运行：Java 高危 Sink、MyBatis XML `${}`、配置与密钥（即刻脱敏）、POM/Gradle 直接依赖提取与 ~18 个经典高危组件版本基线 | **不替代三件套**；不做完整传递依赖解析；依赖命中仅标 `POTENTIAL` |

> **诚实标注铁律**：当 Semgrep / Dependency-Check / Gitleaks 任一工具未安装时，必须在报告中明确标为 `NOT_RUN_TOOL_MISSING`，绝不可因 `builtin-prescan` 成功运行而宣称对应外置扫描已通过。

---

## 2. 退出码语义约定

- `0`：扫描执行成功（且未因工具自身故障中断）。
- `1`：部分扫描器（如 Gitleaks、部分规则模式）在发现告警时返回非零退出码；需结合 `*-status.json` 中的 `status` 与输出文件判断，**不可将工具退出码直接等同于漏洞数量或最终结论**。
- `127`：`NOT_RUN_TOOL_MISSING`（本机未安装对应命令）。
- `2`：参数或目标目录不存在。

---

## 3. 原始产物隔离与精准脱敏规范

1. **目录隔离**：`run-all.sh` 默认输出至 `<TARGET_DIR>/security-reports/<YYYYMMDD-HHMMSS>/`（永不覆盖历史报告）；所有外置工具原始输出统一写入 `<OUT_DIR>/raw/`，并设置目录权限 `chmod 700` 与 `umask 077`。
2. **精准脱敏粒度**：
   - **必须脱敏**：私钥块（`-----BEGIN ... PRIVATE KEY-----`）、云厂商 AK/SK（如 `AKIA...`、`LTAI...`）、JWT/Bearer Token、JDBC 连接串密码、`password`/`secret`/`token`/`cipherKey`/`accessToken` 真实值。
   - **明确保留**：内网 IP（如 `10.x.x.x`、`192.168.x.x`）、内部服务域名、文件路径与行号，方便研发团队内部定位排查。
3. **交付门禁**：最终生成的 `security-report.md` 与 `security-findings.json` 必须通过 `<SKILL_DIR>/scripts/validate-report.py` 的 Schema 与明文密钥泄露门禁校验。
4. **防误提交与清理**：审计结束必须提醒用户将 `security-reports/` 加入 `.gitignore`，并在复核完毕后清理可能含原始明文的 `raw/` 子目录。

---

## 4. 本地安装参考（仅供用户自行决策，Skill 绝不自动安装）

- Semgrep：https://semgrep.dev/docs/getting-started/
- OWASP Dependency-Check：https://owasp.org/www-project-dependency-check/
- Gitleaks：https://github.com/gitleaks/gitleaks

## 5. 安全执行红线

- 不执行被审计项目中的未知 Maven 插件、Gradle task、`mvn test`、`mvn package` 或应用启动命令。
- 不将 `NVD_API_KEY` 等敏感环境变量写入报告、状态文件或命令行回显日志。
- 不执行任何主动漏洞利用、爆破、动态探测（DAST）或联网上传源码。
