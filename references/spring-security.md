# Spring / Spring Security / Sa-Token / OAuth2·JWT 专项审计

## 1. 快速检索定位入口

- **Spring Security**：`@EnableWebSecurity`、`SecurityFilterChain`、`WebSecurityConfigurerAdapter`、`@EnableMethodSecurity`、`@EnableGlobalMethodSecurity`、`permitAll`、`web.ignoring`、`@PreAuthorize`、`CorsConfiguration`
- **Sa-Token**：`SaInterceptor`、`SaRouter`、`@SaCheckLogin`、`@SaCheckPermission`、`@SaCheckRole`、`@SaIgnore`、`sa-token.` 配置前缀
- **OAuth2 / JWT**：`Jwts.parser`、`parseClaimsJwt`、`parseClaimsJws`、`JWT.require`、`Algorithm.HMAC256`、`Algorithm.none`、`setSigningKey`、`JwtDecoder`、`OAuth2`
- **Spring Boot 暴露面**：`management.endpoints`、`server.error`、`swagger`、`knife4j`、`springdoc`、`addResourceHandlers`

---

## 2. 核心审计项与代码对照

### 2.1 Spring Security（5 vs 6 差异与常见缺陷）
1. **过宽放行**：`antMatchers("/**").permitAll()`、`requestMatchers("/**").permitAll()` 或 `web.ignoring()` 放行了含写操作/敏感查询的接口。
2. **方法级安全未启用**：Controller 上写了 `@PreAuthorize`，但配置类漏加 `@EnableMethodSecurity`（Security 6）或 `@EnableGlobalMethodSecurity(prePostEnabled = true)`（Security 5），导致注解完全不生效！
3. **路径匹配边界**：检查规则顺序（宽泛规则写在具体规则前会提前命中）、前缀白名单（如 `/api/public/**` 误包含敏感子路径）以及 Spring MVC 末尾斜杠/后缀匹配差异。
4. **CSRF 判断准则**：
   - 使用 Cookie 自动携带会话（`JSESSIONID` 等）且面向浏览器交互 → 关闭 CSRF 需评估风险（`P2/P3`）。
   - 纯前后端分离、认证凭证仅通过自定义 `Authorization: Bearer` Header 传递且不接受 Cookie 兜底 → 关闭 CSRF **不得判为漏洞**（`FALSE_POSITIVE`）。
5. **CORS 配置**：
   ```java
   // [VULN] 通配符来源 + 允许携带凭证
   config.addAllowedOriginPattern("*");
   config.setAllowCredentials(true);
   ```

### 2.2 Sa-Token 专项审计
1. **全局拦截器注册**：核查 `WebMvcConfigurer.addInterceptors` 中 `SaInterceptor` 的 `addPathPatterns("/**")` 与 `excludePathPatterns(...)` 是否过度放行（如误把 `/admin/**`、`/file/**` 加入白名单）。
2. **`@SaIgnore` 审计**：全局检索所有 `@SaIgnore` 注解，逐一核验该接口是否确实应匿名访问；若出现在删除、修改、导出、系统配置接口上，直接升级为高危未授权访问（P0/P1）。
3. **注解与路由一致性**：确认开启了注解鉴权（`SaInterceptor` 内部执行鉴权或启用 AOP 注解切面）；检查 `SaRouter.match(...)` 是否漏写 `.stop()` 导致后续逻辑跳过校验。
4. **Token 配置**：检查 `sa-token.token-style`（避免可预测）、`timeout` / `active-timeout`、`is-read-cookie` 与 `is-read-body`（从 URL query/body 读 token 易被日志或 Referer 泄露）。

### 2.3 OAuth2 / JWT 专项审计
```java
// [VULN-1] 使用 parseClaimsJwt() 解析无签名 JWT（跳过验签，可任意伪造 payload）
Claims claims = Jwts.parser().parseClaimsJwt(token).getBody();

// [VULN-2] 硬编码极短/弱密钥（可离线暴力破解伪造任意用户 Token）
Jwts.parser().setSigningKey("123456").parseClaimsJws(token);

// [SAFE] 强密钥来自安全配置 + 显式使用 parseClaimsJws / verifyWith 校验签名与过期时间
Claims claims = Jwts.parserBuilder()
    .setSigningKey(Keys.hmacShaKeyFor(secretBytes))
    .build()
    .parseClaimsJws(token)
    .getBody();
```
还需核查：
- 是否校验 `exp`（过期时间）、`iss`/`aud`（多系统间防 Token 复用）；
- 是否强制限定签名算法，防止 `alg: none` 或 RS256 降级 HS256 混淆攻击；
- 注销/改密/禁用账号后，旧 JWT 是否能通过黑名单或版本号立即失效；
- OAuth2 `redirect_uri` 是否严格精确匹配白名单、`state` 参数是否校验防 CSRF。

### 2.4 Spring Boot 端点与错误处理
- `management.endpoints.web.exposure.include: "*"` 且无独立管理端口/认证 → 暴露 `env`、`heapdump`、`configprops`、`mappings`（P1/P0）。
- `server.error.include-stacktrace: always` / `include-message: always` 在 `application-prod.yml` 开启 → 信息泄露（P3/P2）。
- Swagger / Knife4j / Springdoc 是否在生产环境默认开启且位于白名单放行路径中（`doc.html`、`/v3/api-docs/**`）。

---

## 3. 误报排除清单

1. **Controller 无 `@PreAuthorize`/`@SaCheckPermission`**：必须先检查全局 `SecurityFilterChain`、`SaInterceptor` 或自定义 `HandlerInterceptor` 是否已在 URL 层统一拦截；若存在统一 RBAC URL 鉴权且覆盖该路径，则非未授权（仅核查是否存在更细粒度对象越权）。
2. **仅在 `application-dev.yml` 中开启 Swagger/Actuator**：如 `application-prod.yml` 显式关闭，则不判生产漏洞（可记 `INFO` 或 `FALSE_POSITIVE`）。
3. **纯 Header Bearer Token API 禁用 CSRF**：明确判 `FALSE_POSITIVE`。
