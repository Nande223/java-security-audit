# 通用安全基线与大型项目分层策略

## 1. 核心审计原则

- **可验证证据优先**：每条 `CONFIRMED` 漏洞必须能指出具体文件、行号、可控输入（Source）、危险操作（Sink）及缺失的安全边界（Guard）；缺失任一环节应降级为 `POTENTIAL` 或 `NEEDS_REVIEW`。
- **区分危险 API 与可利用漏洞**：调用 `ProcessBuilder`、`JSON.parseObject` 或出现 `${}` 本身不是漏洞，必须追踪参数来源与校验逻辑。
- **默认最小权限、拒绝优先**：默认拒绝未认证请求，敏感操作需显式授权与对象归属校验。
- **严格只读与精准脱敏**：不修改目标仓库任何源码或配置；报告仅脱敏密码、Token、私钥、AK/SK 等凭证，**保留内网 IP 与域名**便于团队内部定位。

## 2. 信任边界与代码目录范围

### 不可信输入源（Source）
HTTP Query/Path/Form/JSON Body、HTTP Header（`X-Forwarded-For`、`Host`、`Origin`、`Tenant-Id` 等）、Cookie、上传文件名与内容、消息队列消息体、第三方 Webhook 回调、外部数据库同步数据。

### 目录排除与测试目录策略
- **默认排除**：构建产物（`target/`、`build/`、`.gradle/`、`out/`）、版本库对象（`.git/`）、历史审计报告（`security-reports/`）、前端静态目录（`node_modules/`、`dist/`、`ruoyi-ui/`、`web/`、`frontend/`、`static/lib/` 等）。
- **`src/test/**` 边界**：仅检查硬编码真实凭证/AK-SK/私钥泄露（标记 `scope: test-secrets-only`），**不作为生产业务逻辑漏洞报出**，且必须在报告“扫描范围”章节明确说明。
- **自动生成代码**：MyBatis Generator / MapStruct / Protobuf 生成文件默认降低优先级，重点审手写扩展 Mapper 与自定义 XML。

## 3. 大型 / 多模块工程分层攻击面优先策略

面对 50+ Controller 或多模块工程时，按以下 3 层优先级推进，避免平均用力浪费上下文：

### 第 1 层：全局安全边界与配置（必全量审）
1. 认证/授权总配置：`SecurityConfig`、`ShiroConfig`、`SaTokenConfigure`、全局 `Filter`/`HandlerInterceptor`、CORS 配置。
2. 全部生产/公共配置：`application.yml`、`application-prod.yml`、`bootstrap.yml`、`shiro.ini`、`logback*.xml`。
3. 依赖清单：`pom.xml` / `build.gradle(.kts)` 与 `prescan-java.py` 标出的高危组件基线。

### 第 2 层：高危候选线索全量核验（必全量审）
基于 `triage-summary.md` 逐项复核所有静态扫描与预索引命中的高危类别：
- SQL 注入（`${}` / MP 动态片段 / `Statement`）
- 反序列化与 XXE（Fastjson / `ObjectInputStream` / SnakeYAML / Jackson / XML 解析器）
- 命令执行 / SpEL / OGNL / JNDI
- 文件上传下载 / Zip Slip / SSRF / 开放重定向
- 密钥泄露 / JWT 弱验签 / Shiro 默认密钥 / 中间件暴露（Druid / XXL-JOB / Actuator / OSS）

### 第 3 层：核心业务越权与租户隔离（按模块分组，大项目可子代理并行）
1. 按模块和 Controller 敏感度排序：**认证登录/找回密码 → 系统管理/用户角色授权 → 文件导入导出/OSS 预签名 → 资金/订单/租户核心业务 → 普通查询接口**。
2. 当项目超过 4 个业务模块或 80+ Controller 时，可按模块切分并行调研（读只读代码并返回带行号的结构化发现），最后由主审计统一去重与定级。
3. 任何未全量覆盖的低优先级模块，必须在报告“未覆盖与限制”中如实记录。

## 4. 审计记录最低要求

每条主发现必须包含：规则/来源、文件路径与行号、脱敏代码证据、4 步数据流（Source → Sanitizer → Sink → Guard）、利用前提、修复建议、复测建议、严重度、置信度与状态。
