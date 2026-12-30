# 配置文件与国产常用企业中间件专项审计

覆盖 `application*.yml/properties`、`bootstrap*.yml`、Druid 监控、XXL-JOB、MinIO/阿里云 OSS、Redis/DB 连接与 Logback 日志脱敏。此类配置缺陷在真实 Java 工程中极易引发 P0/P1 风险。

---

## 1. 快速检索定位入口

- **配置文件**：`src/main/resources/application*.yml`、`application*.properties`、`bootstrap*.yml`、`logback*.xml`、`shiro.ini`
- **关键字**：`management.endpoints`、`include-stacktrace`、`stat-view-servlet`、`login-username`、`xxl.job`、`accessToken`、`access-key`、`accessKeySecret`、`minio`、`oss`、`spring.datasource.password`、`spring.redis.password`

---

## 2. 高频配置与中间件审计项

### 2.1 多环境配置文件隔离（`dev` / `test` / `prod`）
- 重点核查 `application.yml`（公共基线）与 `application-prod.yml`（生产配置）：
  - 公共 `application.yml` 中开启了危险项（如 Actuator 全暴露、Swagger 开启、堆栈输出）而 `application-prod.yml` 未显式关闭 → **实际在生产生效！**
  - `application-prod.yml` 中直接硬编码明文数据库密码、Redis 密码、JWT 密钥、OSS AK/SK（而非 `${ENV_VAR}` 或受控配置中心）→ **`CONFIRMED`（报告中必须脱敏）**。
  - 若仅在 `application-dev.yml` 中使用 `${DB_PASSWORD}` 环境变量占位符 → **`FALSE_POSITIVE`**。

### 2.2 Druid 监控页面（`StatViewServlet`）
```yaml
# [VULN] 开启 Druid 监控但未配置登录账密或使用 admin/123456 弱口令，且未限制 allow 白名单
spring:
  datasource:
    druid:
      stat-view-servlet:
        enabled: true
        url-pattern: /druid/*
        reset-enable: true
        # 缺失 login-username / login-password 或为弱口令，缺失 allow IP 白名单
```
风险影响：未授权访问 `/druid/index.html` 可泄露 SQL 执行记录、数据库连接信息、甚至活跃用户的 `JSESSIONID` / Session 信息（可导致会话劫持，通常 P1/P2）。
检查要点：
1. 生产环境是否关闭 `stat-view-servlet.enabled: false`；
2. 若开启，是否配置强账密、`allow` 仅限内网管理 IP、`reset-enable: false`，且未被 Spring Security/Shiro 放行到公网。

### 2.3 XXL-JOB 调度与执行器安全
```yaml
# [VULN] 使用默认 accessToken（default_token）或置空，导致任何可访问执行器端口的攻击者执行任意 GLUE/Shell 任务
xxl:
  job:
    accessToken: default_token
    executor:
      port: 9999
```
检查要点：
1. `xxl.job.accessToken` 不得为空、不得为 `default_token` 或简单弱串；
2. 结合 `xxl-job-core` 版本与执行器监听地址（是否绑定内网 IP），评估未授权命令执行风险（通常 P0/P1）。

### 2.4 MinIO / 阿里云 OSS 配置与凭据
- 检查 `aliyun.oss.access-key-id` / `access-key-secret`、`minio.access-key` / `secret-key` 是否为硬编码明文凭证（而非 `${...}` / RAM 角色 / STS 临时凭证）。
- 区分测试占位符（如 `your-access-key`、`changeme`、`example`）与高熵疑似真实凭证（如 `LTAI...` 前缀、长随机串）。
- 报告展示配置证据时，**必须对密钥值脱敏**（如 `LTAI****WXYZ`），但**保留内网 Endpoint/IP/域名**便于开发排查。

### 2.5 Logback / Log4j2 敏感日志泄露
- 检查日志配置与 AOP 请求日志切面（如 `WebLogAspect`、`@Log`）：是否直接将整个 `HttpServletRequest` Header（含 `Authorization`、`Cookie`）或请求体（含 `password`、`oldPassword`、`token`、`idCard`、`mobile`）原样打印到日志文件。
- 检查日志中是否缺乏换行过滤，存在伪造日志行（CRLF Log Forging）风险。

---

## 3. 误报排除清单

1. 配置文件中使用 `${DB_PASSWORD}`、`${OSS_ACCESS_KEY:}` 等环境变量/配置中心占位符（且默认值非真实密码）→ 判 **`FALSE_POSITIVE`**。
2. `druid.stat-view-servlet.enabled: false` 明确关闭监控页 → 判 **`FALSE_POSITIVE`**。
3. 明显的文档/示例占位值（如 `password: your_password_here`、`accessKeyId: xxx`）→ 降为 **`FALSE_POSITIVE`** 或 **`INFO`**，不按真实凭证泄露报高危。
