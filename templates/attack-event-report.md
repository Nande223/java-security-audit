# JavaLens 洞见 · Java 攻击日志与运行时行为证据审计报告

## 1. 基本信息与取证范围

- **项目名称：**
- **审计时间：**
- **执行模式：** 本地只读（不执行日志中载荷、不访问其中 URL、不自动隔离进程或修改主机配置）
- **日志证据来源：**（如 Nginx / 应用日志 / WAF 路径；未提供则写 `NOT_RUN_NO_EVIDENCE`）
- **运行时证据来源：**（如 EDR / Wazuh / Falco / Linux Audit / 网络与进程清单；未提供则写 `NOT_RUN_NO_EVIDENCE`）
- **脱敏说明：** 已脱敏 Cookie、Token、密码与个人敏感信息；保留必要时间与关联标识

## 2. 攻击事件摘要（与漏洞风险独立定级）

### 2.1 按攻击事件状态统计

| 攻击事件状态 | 数量 | 含义说明 |
|---|---:|---|
| POSSIBLE_COMPROMISE | 0 | 多项独立证据共同指向疑似失陷，需立即启动人工事件响应 |
| EXECUTION_EVIDENCE | 0 | 存在可复核的命令/恶意代码执行直接证据 |
| ACTIVITY_SUSPECTED | 0 | 发现与攻击链吻合的异常网络/进程/文件迹象，待进一步核实 |
| ATTEMPT_SUSPECTED | 0 | 仅发现攻击输入或探测特征，无利用成功证据 |
| INCONCLUSIVE | 0 | 证据不足，无法判断 |
| FALSE_POSITIVE | 0 | 经核实属于正常业务或运维行为 |
| NOT_RUN_NO_EVIDENCE | 0 | 未提供对应日志或运行时遥测证据 |

### 2.2 按事件风险等级统计

| 等级 | 数量 |
|---|---:|
| Critical | 0 |
| High | 0 |
| Medium | 0 |
| Low | 0 |
| Info | 0 |

## 3. 攻击链时间线关联

> 仅记录具有可验证证据的阶段；缺失遥测的阶段标 `NOT_RUN_NO_EVIDENCE`，不凭猜测补齐。

| 时间（含时区） | 阶段 | 证据来源 | 脱敏摘要 | 关联状态 |
|---|---|---|---|---|
| - | 恶意请求 | | | |
| - | 应用/日志处理 | | | |
| - | 异常出站网络（DNS/LDAP/RMI） | | | |
| - | JVM 子进程 / 异常类加载 | | | |
| - | 文件落地 / 持久化 | | | |

## 4. 攻击日志事件详情（阶段 5）

### [ATK-EVT-0001] 标题

- **事件类型（`event_type`）：** `LOG4SHELL_ATTEMPT` / `SQLI_PROBE` / `SSRF_ATTEMPT` / ...
- **状态（`status`）：** `ATTEMPT_SUSPECTED` / `ACTIVITY_SUSPECTED` / `FALSE_POSITIVE` / ...
- **风险等级（`severity`）：** Critical / High / Medium / Low / Info
- **置信度（`confidence`）：** HIGH / MEDIUM / LOW
- **时间（`timestamp`）：**
- **日志来源（`source`）：** `path/to/access.log:L123`
- **来源 IP（`source_ip`）：**（按策略保留或脱敏）
- **请求目标（`request_target`）：**（已脱敏）
- **命中特征（`matched_indicator`）：**

**脱敏证据摘要：**

```text
// 仅保留不可执行的脱敏原始摘要，不访问或求值其中 URL/表达式
```

**关联评估与漏洞交叉核验：**（说明项目是否实际存在对应脆弱组件/接口，例如是否真实包含受影响 `log4j-core`）

**处置与复核建议：**

---

## 5. 运行时行为证据分析（阶段 6）

- **异常出站网络：**（`NOT_RUN_NO_EVIDENCE` 或具体证据）
- **异常子进程：**（`NOT_RUN_NO_EVIDENCE` 或具体证据）
- **异常文件变化：**（`NOT_RUN_NO_EVIDENCE` 或具体证据）
- **类加载与 JVM 异常：**（`NOT_RUN_NO_EVIDENCE` 或具体证据）
- **持久化 / 后续行为：**（`NOT_RUN_NO_EVIDENCE` 或具体证据）

## 6. 误报与无法判断项

| ID | 事件类型 | 位置/来源 | 状态 | 排除依据或待补证据 |
|---|---|---|---|---|

## 7. 未覆盖项与应急响应建议

- **未覆盖与限制：** 明确列出未提供的日志类型与运行时遥测（`NOT_RUN_NO_EVIDENCE`），声明静态扫描结果不代表运行时未遭入侵。
- **证据保全与应急响应（IR）：** 若存在 `EXECUTION_EVIDENCE` 或 `POSSIBLE_COMPROMISE`，建议由授权安全响应人员立即保全原始日志、内存、进程树、网络连接和文件哈希，再按预案处置；本 Skill 不自动清理、杀进程或隔离主机。
- **修复建议原则：** 组件升级须以官方安全公告（如 Apache 官方支持版本）及项目兼容性测试为准，并配合出站访问控制与日志监控加固。
