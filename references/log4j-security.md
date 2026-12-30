# Log4j / Logback 日志框架安全与 Log4Shell 专项审计

## 1. 核心审计原则

1. **不能只看 `pom.xml` 直接依赖**：Log4Shell（`log4j-core` JNDI Lookup）常通过 Spring Boot Starter、Elasticsearch、Hadoop、Flink、Kafka 或三方 SDK 传递引入；必须结合依赖树线索、实际打包产物与日志桥接关系判断。
2. **区分组件坐标，防止误报**：
   - `org.apache.logging.log4j:log4j-core`：实际包含 `JndiLookup` 实现的核心风险组件。
   - `org.apache.logging.log4j:log4j-api` / `log4j-to-slf4j`：仅 API 或桥接到 Logback 时，若运行类路径中不存在受影响的 `log4j-core`，**不得直接定为确认 Log4Shell RCE**（核实后判 `FALSE_POSITIVE` 或 `NEEDS_REVIEW`）。
3. **日志命中 JNDI 字符 ≠ RCE 成功**：在访问日志或应用日志中发现 `${jndi:...}` 只能判定为 `ATTEMPT_SUSPECTED`，必须结合 `log4j-core` 实际可达性与运行时出站网络/进程/类加载证据才能推进评估。
4. **修复版本不写死**：修复建议应指引升级至 **Apache 官方当前支持的安全版本**（以 Apache Log4j 官方安全公告及项目兼容性验证为准），不在审计结论中写死某一个静态版本号。

---

## 2. 快速检索定位入口

- **构建与依赖**：`pom.xml` / `build.gradle(.kts)` 中搜索 `log4j-core`、`log4j-api`、`spring-boot-starter-log4j2`、`logback-classic`、`log4j:log4j`（已 EOL 的 Log4j 1.x）。
- **日志配置文件**：`log4j2.xml`、`log4j2-spring.xml`、`log4j2.properties`、`logback.xml`、`logback-spring.xml`。
- **源码日志用法**：`LoggerFactory.getLogger`、`LogManager.getLogger`、`log.info/warn/error`、`ThreadContext.put`、`MDC.put`、`WebLogAspect`。

---

## 3. 重点检查项

### 3.1 Log4j 2.x 配置与 Lookup 风险
1. **配置文件 PatternLayout 风险**：检查 `log4j2*.xml` 中是否使用 `${ctx:...}`、`${web:...}` 等上下文 Lookup，或自定义 Lookup 插件将外部请求头/参数（如 `User-Agent`、`X-Forwarded-For`、`X-Api-Version`）写入 `ThreadContext` / `MDC` 后再被 Pattern 解析。
2. **缓解参数不可当作彻底根治**：即使存在 `-Dlog4j2.formatMsgNoLookups=true` 或 `%m{nolookups}`，在较旧受影响版本或特定上下文 Lookup 配置下仍可能存在绕过风险，应提示核对官方安全公告。
3. **JDBCAppender / SocketAppender / JMSAppender**：检查 `log4j2.xml` 或旧版 `log4j.properties` 是否启用了不安全的远程/JNDI Appender。

### 3.2 Logback 专项风险
1. **动态配置重载与 JNDI**：检查 `logback*.xml` 是否启用 `<insertFromJNDI>`、`<configuration scan="true">`（若配置文件路径可写）或旧版 `SocketAppender` / `ServerSocketReceiver` 反序列化入口。
2. **敏感信息落盘与日志注入（CRLF）**：检查 AOP 请求日志切面是否直接打印 `Authorization`、`Cookie`、`password`、`token`、`idCard`、`mobile`；检查是否未过滤 `\r`/`\n` 导致伪造日志行（CWE-117）。

### 3.3 外部输入 → 日志数据流追踪
沿着以下链路核验可达性：
`HTTP Header / Query / Body / 异常消息 → Controller / Filter / ExceptionHandler → logger.info/warn/error 或 MDC/ThreadContext → 实际生效日志实现（log4j-core vs logback）`

---

## 4. 误报排除清单

1. 项目仅依赖 `log4j-api` + `log4j-to-slf4j`（Spring Boot 默认 Logback 桥接）且实际运行环境无受影响 `log4j-core` → 不判确认 Log4Shell，标 `FALSE_POSITIVE` 或 `NEEDS_REVIEW`（需核实最终打包 JAR/WAR）。
2. 仅在 `<scope>test</scope>` 中存在且未进入生产部署包 → 降级或排除，并注明需核对构建产物。
3. 静态代码与依赖均无 `log4j-core`，仅在接入层 Nginx 日志发现互联网扫描器发送的 `${jndi:...}` 探测 → 归类为攻击事件 `ATTEMPT_SUSPECTED`，而非代码确认漏洞。

---

## 5. 修复与缓解建议规范

- **升级组件**：升级 `log4j-core` / `logback` 至 Apache / QOS 官方当前支持的安全版本（以官方最新安全公告与项目 JDK/框架兼容性测试为准）。
- **纵深防御**：移除不必要的日志组件或 JNDI Lookup 能力；限制应用服务器对公网 LDAP/RMI/非预期 DNS 的出站访问；在日志切面对凭证与 PII 脱敏并转义换行符。
