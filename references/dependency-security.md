# 第三方依赖安全（Maven / Gradle）

## 1. 检查范围与数据源分工

- **检查范围**：Maven `pom.xml`（含父 POM、`<properties>`、`<dependencyManagement>`、BOM、`profiles`、子模块）、Gradle `build.gradle` / `build.gradle.kts` / `gradle.lockfile`。
- **双轨机制**：
  1. **OWASP Dependency-Check**（权威组件库匹配）：已安装且具备有效 NVD 本地库时，作为主要 CVE 来源；缺失时如实标 `NOT_RUN_TOOL_MISSING`。
  2. **`builtin-prescan` 经典高危组件基线**：始终解析 `pom.xml` / `build.gradle` 直接依赖与版本，对照约 18 个高频高危 Java 组件版本区间（如 Log4j2、Fastjson、Shiro、SnakeYAML、Spring Framework/Boot、Jackson-databind、Commons-Collections/Text、XStream、Druid、Hutool、Tomcat、Netty、XXL-JOB、MySQL Connector），产出 **`POTENTIAL`** 候选线索，绝不冒充完整 CVE 数据库扫描。

---

## 2. 经典高危 Java 组件复核要点

| 组件 | 典型受影响区间（线索） | 重点核验的可达性条件 |
|---|---|---|
| `org.apache.logging.log4j:log4j-core` | `2.0-beta9` ~ `2.14.1` (Log4Shell) / `< 2.17.1` | 外部可控输入是否进入日志、JDK 版本与 `formatMsgNoLookups` 配置 |
| `com.alibaba:fastjson` | `< 1.2.83` | 是否对不可信外部 JSON 调用 `JSON.parse`/`parseObject`、是否未开启 `safeMode` |
| `org.apache.shiro:shiro-core` / `shiro-web` | `< 1.9.1` / `< 1.13.0` | 是否启用 RememberMe + 已知/弱密钥、是否存在与 Spring 路径解析差异的拦截规则 |
| `org.yaml:snakeyaml` | `< 2.0` | 代码中是否使用无参 `new Yaml()` 解析外部可控 YAML |
| `com.fasterxml.jackson.core:jackson-databind` | `< 2.13.4.2` / 开启多态 | 是否调用 `enableDefaultTyping` / `activateDefaultTyping` |
| `org.apache.commons:commons-text` | `1.5` ~ `1.9` | 是否将外部输入传入 `StringSubstitutor.createInterpolator().replace(...)` |
| `com.thoughtworks.xstream:xstream` | `< 1.4.20` | 是否反序列化外部 XML 且未配置 `allowTypes` 白名单 |
| `com.alibaba:druid` | `< 1.2.16` | 是否暴露 `StatViewServlet` 监控页且无强认证/IP 白名单 |
| `com.xuxueli:xxl-job-core` | `< 2.4.0` | 执行器端口是否可访问、是否使用默认或空 `accessToken` |
| `org.springframework:spring-beans` / `spring-boot` | Spring 5.3.0-5.3.17 (JDK9+) 等 | JDK 版本（>=9）、部署形态（WAR/Tomcat）与数据绑定入口 |

---

## 3. CVE 可达性 4 步核验法（避免见 CVE 就报 P0）

1. **确认实际生效版本**：检查是否被 `<dependencyManagement>` / Spring Boot BOM / `<exclusions>` 覆盖或排除。
2. **确认作用域（Scope）**：`test` / `provided` 且未进入运行期包体的依赖应显著降级或排除。
3. **确认代码可达性**：搜索项目源码是否实际调用了受影响 API（例如引入 `commons-text 1.9` 但从未调用 `StringSubstitutor`，则不可直接判 P0 `CONFIRMED`）。
4. **确认运行配置与前置条件**：例如 Fastjson 是否全局开启 `safeMode`、Log4j2 是否仅引入 `log4j-api` 而实际桥接到 Logback。

---

## 4. 升级建议规范

- **严禁自动修改 `pom.xml` 或 `build.gradle`**。
- 给出升级建议时，必须提醒 Spring Boot 主版本 BOM 兼容性、JDK 版本约束（如 Spring Boot 3 要求 JDK 17、Fastjson 2 包名变更）以及无直接升级条件时的临时缓解措施。
- 离线扫描时，必须在“未覆盖与限制”明确标注本地数据库状态与传递依赖未展开解析的局限。
