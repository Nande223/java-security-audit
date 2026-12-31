# JavaLens 洞见 · Java 项目安全审计报告

## 1. 基本信息与扫描范围

- **项目名称：**
- **项目路径：**
- **扫描时间：**
- **审计范围：** 全量 Java 后端只读审计（默认排除前端目录、构建产物 `target/`/`build/`/`.gradle/`、`node_modules/` 及历史报告目录；`src/test/**` 仅检查硬编码密钥泄露，不作为生产业务逻辑漏洞报出）
- **执行模式：** 本地只读（未修改任何源码、依赖或配置）
- **脱敏策略：** 仅脱敏密码、Token、私钥、AK/SK 等凭证；保留内网 IP/域名以便排查
- **审计版本：** JavaLens 洞见（java-security-audit v1.1）

## 2. 技术栈识别

- **Java 版本线索：**
- **构建工具与模块：**
- **核心 Web / 认证框架：**（Spring Boot / Spring Security / Shiro / Sa-Token / OAuth2 / JWT）
- **ORM / 持久层：**（MyBatis / MyBatis-Plus / JPA）
- **企业后台框架：**（若依 / 人人权限 / JeecgBoot / 多租户）
- **中间件与组件：**（Druid / XXL-JOB / MinIO / 阿里云 OSS / Fastjson / Log4j2 / Swagger / Knife4j 等）

## 3. 工具执行情况

| 工具 / 证据维度 | 版本 | 状态 | 产物路径 | 备注 |
|---|---|---|---|---|
| Semgrep | | | | |
| OWASP Dependency-Check | | | | |
| Gitleaks | | | | |
| builtin-prescan（内置只读预索引） | | | | 仅作辅助索引与高危组件基线提示，不替代外置扫描器 |
| log-scanner（攻击日志分析） | | | | 未提供日志时标 `NOT_RUN_NO_EVIDENCE` |
| runtime-evidence（运行时行为证据） | | | | 未提供主机/EDR/网络证据时标 `NOT_RUN_NO_EVIDENCE` |

> 状态说明：`SUCCESS` / `FAILED` / `NOT_RUN_TOOL_MISSING` / `NOT_RUN_NOT_APPLICABLE` / `NOT_RUN_NO_EVIDENCE`。工具缺失或证据未提供时不得宣称对应维度通过。

## 4. 风险摘要

### 4.1 有效风险分布（仅统计 `CONFIRMED` 与 `POTENTIAL`）

| 严重等级 | CONFIRMED | POTENTIAL | 合计 |
|---|---:|---:|---:|
| P0 Critical | 0 | 0 | 0 |
| P1 High | 0 | 0 | 0 |
| P2 Medium | 0 | 0 | 0 |
| P3 Low | 0 | 0 | 0 |
| INFO | 0 | 0 | 0 |
| **总计** | **0** | **0** | **0** |

### 4.2 全量状态总览

| 状态 | 数量 | 说明 |
|---|---:|---|
| CONFIRMED | 0 | 有完整输入、汇点与防护缺失证据 |
| POTENTIAL | 0 | 风险模式成立或依赖命中文献基线，可利用性待运行时/环境复核 |
| NEEDS_REVIEW | 0 | 缺少关键业务或网关/运行时上下文，单列于第 6 节 |
| FALSE_POSITIVE | 0 | 有充分代码证据证明存在有效防护，单列于第 6 节 |

## 5. 主漏洞详情（CONFIRMED / POTENTIAL）

> 本节仅展示经去重与数据流核验后的 `CONFIRMED` 与 `POTENTIAL` 发现，按严重等级（P0 → INFO）排序。

### [JAVA-SEC-0001] 标题

- **类别 / CWE：**
- **严重等级：** P0 / P1 / P2 / P3 / INFO
- **置信度：** HIGH / MEDIUM / LOW
- **状态：** CONFIRMED / POTENTIAL
- **来源：** semgrep / dependency-check / gitleaks / builtin-prescan / ai-audit / hybrid
- **位置：** `path/to/File.java:L10-L25`
- **规则 / 组件：**

**脱敏证据：**

```java
// 仅展示必要且已脱敏的代码片段，严禁出现明文密钥/Token/密码
```

**数据流与调用链：**

1. **输入来源（Source）：**
2. **中间处理与校验（Sanitizer/Transform）：**
3. **危险汇点（Sink）：**
4. **缺失或不足的安全边界（Guard）：**

**影响与利用前提：**

**修复建议：**

**验证建议：**

---

## 6. 待复核项与已排除误报

### 6.1 待复核项（NEEDS_REVIEW）

| ID | 标题 | 位置 | 类别 | 待补充上下文 / 核验问题 |
|---|---|---|---|---|

### 6.2 已排除误报（FALSE_POSITIVE）

| ID | 候选模式 / 标题 | 位置 | 排除依据（安全防护证据） |
|---|---|---|---|

## 7. 企业后台与中间件专项检查

> 每项标记 `PASS` / `FAIL` / `NEEDS_REVIEW` / `NOT_APPLICABLE`，并附代码或配置文件证据。

### 7.1 接口权限与认证（Spring Security / Shiro / Sa-Token / OAuth2 / JWT）
- [ ] Controller 写/删/导/管接口权限覆盖
- [ ] 方法级权限生效且无代理自调用绕过
- [ ] 路径匹配放行规则（`permitAll` / `anon` / `@SaIgnore`）最小化
- [ ] JWT 签名算法/密钥强度/过期校验与 RememberMe 密钥独立性
- [ ] 批量操作逐项授权

### 7.2 数据权限与对象级越权（IDOR / BOLA）
- [ ] 主键查询/更新/删除校验当前主体归属
- [ ] 部门/组织数据范围由服务端可信身份计算（如 `@DataScope` 无注入与绕过）
- [ ] 自定义 SQL / 报表 / 导出未绕过数据权限

### 7.3 多租户隔离
- [ ] 租户 ID 来自可信认证上下文而非前端请求参数
- [ ] CRUD / Join / 子查询 / 批量 SQL 均落实租户条件
- [ ] `@InterceptorIgnore` / 跨租户管理能力受严格授权
- [ ] `ThreadLocal` / `@Async` / 定时任务 / 缓存 Key / 文件路径具备租户隔离

### 7.4 中间件与生产配置（Druid / XXL-JOB / OSS·MinIO / Actuator）
- [ ] Spring Boot Actuator 与 Swagger/Knife4j 生产访问控制
- [ ] Druid `StatViewServlet` 监控鉴权与 IP 白名单
- [ ] XXL-JOB `accessToken` 强度与执行器访问隔离
- [ ] MinIO / 阿里云 OSS 凭证安全、Bucket 权限与预签名对象归属校验

### 7.5 Log4j / 日志框架与攻击迹象核查
- [ ] `log4j-core` 实际生效依赖、桥接关系与配置（区分 `log4j-api`/`log4j-to-slf4j`）
- [ ] 攻击日志检测状态（若已提供日志，摘要见此并详列于 `attack-event-report.md`；未提供标 `NOT_RUN_NO_EVIDENCE`）
- [ ] 运行时行为证据关联状态（异常出站网络/子进程/文件变化；未提供标 `NOT_RUN_NO_EVIDENCE`）

## 8. 未覆盖与限制

- **未执行的外部工具及原因：**
- **漏洞数据库 / 离线基线限制：**
- **排除的目录与测试目录策略：**
- **未执行项：** 本次不包含 DAST、渗透测试、漏洞利用与生产环境验证
- **需要人工确认的运行时/网关配置：**

## 9. 修复优先级计划

| 优先级 | 漏洞 ID | 建议修复动作 | 预期影响面 | 建议排期 |
|---|---|---|---|---|

## 10. 结论与安全提醒

- 本报告基于指定源码范围与本地静态分析结果生成，**不构成无漏洞保证**。
- 本次审计全程只读，**未修改项目源码、构建文件或依赖版本**。
- **防误提交提醒**：若报告输出在项目目录内，请确认将 `security-reports/` 加入 `.gitignore`，勿将审计报告提交至公共仓库。
- **原始中间产物清理**：`raw/` 子目录可能包含外置扫描工具生成的未脱敏原始 JSON（已设 `chmod 700` 保护），复核完毕后请及时安全清理。
