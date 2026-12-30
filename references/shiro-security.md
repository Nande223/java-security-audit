# Apache Shiro 专项审计

## 1. 快速检索定位入口

- 配置类与文件：`ShiroConfig`、`ShiroFilterFactoryBean`、`FilterChainDefinitionMap`、`shiro.ini`、`CookieRememberMeManager`、`AuthorizingRealm`、`OAuth2Filter`（人人权限常见）
- 注解：`@RequiresPermissions`、`@RequiresRoles`、`@RequiresAuthentication`、`@RequiresUser`
- 依赖：`org.apache.shiro:shiro-core`、`shiro-spring`、`shiro-web`

---

## 2. 核心审计项与代码对照

### 2.1 URL 过滤链顺序与宽泛 `anon`
Shiro 遵循**首次匹配优先**原则：
```java
// [VULN] 宽泛 anon 规则写在具体保护规则之前，或误将管理/导出接口设为 anon
Map<String, String> filterMap = new LinkedHashMap<>();
filterMap.put("/api/**", "anon");          // 覆盖后续 /api/admin/** ！
filterMap.put("/api/admin/**", "authc");   // 永不生效
filterMap.put("/**", "authc");
```
必须检查：
- `filterChainDefinitionMap` 是否使用有序 `LinkedHashMap`（使用 `HashMap` 会导致过滤链顺序随机失效！）；
- `anon` 白名单是否包含测试接口、文件下载、Druid、Swagger、Actuator 或通配过宽路径；
- 末尾是否有兜底 `filterMap.put("/**", "authc")` 或自定义认证过滤器。

### 2.2 RememberMe 硬编码与公开默认 `CipherKey`（高危 RCE 根因）
Shiro 1.2.4 及大量开源后台模板曾硬编码公开已知的 AES `CipherKey`：
- 典型已知公开密钥前缀/特征：`kPH+bIxk5D2deZiIxcaaaA==`、`4AvVhmFLUs0KTA3Kprsdag==`、`2AvVhdsgUs0FSA3SDFAdag==`、`3AvVhmFLUs0KTA3Kprsdag==`、`Z3VucwAAAAAAAAAAAAAAAA==`、`fCq+/xW488hMTCD+cmJ3aQ==`、`wGiHplamyXlVB11UXWol8g==` 等。
```java
// [VULN] 硬编码公开或固定 CipherKey
CookieRememberMeManager manager = new CookieRememberMeManager();
manager.setCipherKey(Base64.decode("kPH+bIxk5D2deZiIxcaaaA=="));

// [SAFE] 禁用 RememberMe 或从密钥管理/独立环境配置注入随机高熵 128/256 位密钥，并升级 Shiro >= 1.13.0 / 2.x
```

### 2.3 Shiro 与 Spring 路径解析差异绕过
结合 `pom.xml` 中 Shiro 实际版本核查：
- `< 1.5.2` / `< 1.5.3` / `< 1.6.0` / `< 1.7.1` / `< 1.9.1` 历史存在多个与 Spring MVC 路径解析不一致导致的认证绕过（如 `/;`, `..;`, 末尾 `/`、URL 编码换行等）；
- 若版本命中历史缺陷区间且使用路径通配规则（如 `/admin/*`、`anon` 放行局部路径），记为 `POTENTIAL`（含版本与配置证据）并建议升级至安全版本。

### 2.4 自定义 Realm、OAuth2Filter 与权限缓存
1. `doGetAuthenticationInfo` 是否校验账号禁用/锁定/删除状态；
2. `OAuth2Filter`（人人权限架构常见）中 `isAccessAllowed` 是否仅放行 `OPTIONS` 预检，避免误放行其他 HTTP 方法；
3. 是否启用 `AuthorizationAttributeSourceAdvisor` 使 `@RequiresPermissions` 注解真正生效；
4. 角色/权限变更后是否正确调用 `clearCachedAuthorizationInfo` 清除权限缓存；
5. Session Cookie 是否设置 `HttpOnly=true` 与 `Secure=true`（HTTPS 场景）。

---

## 3. 误报排除清单

1. **项目引入 Shiro 但完全禁用了 RememberMe**（未配置 `rememberMeManager` 且前端/Cookie 不使用 `rememberMe`）：不得仅凭版本直接定性为已确认 RememberMe RCE，应结合配置降为 `POTENTIAL` 或 `NEEDS_REVIEW`。
2. **仅使用 Shiro 注解鉴权但已在 `FilterChainDefinitionMap` 对 `/**` 施加 `oauth2`/`jwt` 过滤器**：缺少某个 Controller 注解时需先看该接口是否需要细粒度角色权限，不要误判为完全未登录可访问。
3. **版本已为最新安全版本且使用随机外部密钥**：不要仅因“使用了 Shiro”给出高危告警。
