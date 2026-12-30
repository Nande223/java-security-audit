# 企业后台专项：接口权限、数据权限、IDOR 与多租户隔离

适用于若依（RuoYi）、人人权限（Renren）、JeecgBoot、Sa-Token 及自研多租户企业后台。此类漏洞高度依赖业务与权限模型，**严禁仅靠缺少单个注解直接定为确认漏洞**，必须追踪全局拦截链与 Service 归属校验。

---

## 1. 快速检索定位入口

- **若依（RuoYi）**：`@PreAuthorize("@ss.hasPermi(...)")`、`@DataScope`、`DataScopeAspect`、`BaseEntity.params.dataScope`、`/common/download`、`/common/upload`
- **人人权限（Renren）**：`@RequiresPermissions`、`OAuth2Filter`、`ShiroUtils.getUserId()`、`Constant.SUPER_ADMIN`
- **JeecgBoot**：`@RequiresPermissions`、`@AutoLog`、`sys/dict/getDictItems`、`online/cgform`、`QueryGenerator`、`@PermissionData`
- **多租户**：`TenantContext`、`TenantContextHolder`、`TenantLineInnerInterceptor`、`@InterceptorIgnore`、`tenant_id`、`tenantId`、`ThreadLocal`

---

## 2. 四大高频高危审计维度

### 2.1 接口权限（功能级越权 BFLA）
1. **高敏感接口清单优先核查**：用户增删改、重置密码、分配角色/权限、系统参数修改、数据导入/导出、定时任务管理、文件上传/下载、代码生成/在线表单接口。
2. **AOP 自调用绕过**：同一类内 `this.internalSensitiveMethod()` 调用带 `@PreAuthorize`/`@RequiresPermissions`/`@SaCheckPermission` 的方法会导致 Spring 代理失效。
3. **批量接口逐项校验**：删除/导出/审批接收 `List<Long> ids` 时，不能只检查接口权限或只校验第一个 `id`，必须在 SQL `WHERE` 中或循环中对**每个 ID** 校验归属。

### 2.2 对象级越权（IDOR / BOLA，CWE-639）
```java
// [VULN] 仅按前端传入 id 查询/删除，或轻信前端传入的 userId / tenantId
@GetMapping("/order/{id}")
public Order getOrder(@PathVariable Long id, @RequestParam Long tenantId) {
    return orderMapper.selectByIdAndTenant(id, tenantId); // 攻击者可改任意 id 与 tenantId！
}

// [SAFE] 强制从服务端可信认证上下文获取主体与租户 ID，并在查询/更新条件中落实
@GetMapping("/order/{id}")
public Order getOrder(@PathVariable Long id) {
    Long currentTenantId = SecurityContext.currentTenantId();
    Long currentUserId = SecurityContext.currentUserId();
    return orderMapper.selectByIdScoped(id, currentTenantId, currentUserId);
}
```
> 典型陷阱：Controller 加了 `@RequiresPermissions("order:view")`，只代表“角色拥有查看订单的功能权限”，**不代表能查看其他租户或其他用户的订单**！必须继续深入 Service 与 Mapper 核查对象归属条件。

### 2.3 数据权限与若依 `@DataScope` 专项
1. **客户端覆盖 `params.dataScope`**：若依等框架常把数据权限 SQL 拼到 `entity.getParams().put("dataScope", ...)` 再由 XML `${params.dataScope}` 拼入 SQL。**必须检查** Controller/AOP 是否在执行前清空了前端可能通过 JSON Body 传入的 `params.dataScope`！若未清空且直接进入 `${params.dataScope}`，会直接导致 **SQL 注入 + 数据权限完全绕过**（P0）！
2. **自定义导出/报表绕过**：列表查询加了 `@DataScope`，但同 Controller 下的 `/export` 或统计接口忘记加 `@DataScope`，导致全量数据越权导出。

### 2.4 多租户隔离专项
1. **租户 ID 来源可信度**：严禁直接信任请求头 `X-Tenant-Id` 或请求体 `tenantId` 作为查询/写入租户，必须与当前登录 Token/Session 绑定的租户做一致性校验（超级管理员跨租户切换除外，且需显式超管鉴权）。
2. **`ThreadLocal` 污染与异步丢失**：
   - 检查拦截器 `afterCompletion` / `finally` 中是否调用 `TenantContextHolder.clear()`，否则线程池复用会导致**跨请求串租户**！
   - 检查 `@Async`、线程池、`@Scheduled` 定时任务与 MQ 消费者是否显式传递并清理租户上下文。
3. **非 SQL 资源隔离**：检查 Redis 缓存 Key（是否拼入 `tenantId`）、文件/OSS 存储路径前缀、导出临时文件是否包含租户隔离。

---

## 3. 误报排除与定态纪律

1. 若 Service 层没有显式写 `tenant_id` 条件，**必须先检查**是否全局启用了 MyBatis-Plus `TenantLineInnerInterceptor` 且该表不在 `ignoreTables` 中；若由全局插件自动注入租户条件，则为 **`FALSE_POSITIVE`**（但仍需检查手写 XML 中的子查询与 `JOIN`）。
2. 若接口明确仅限平台级 `SUPER_ADMIN` 访问且存在强鉴权，跨租户管理属于合法设计，判 `FALSE_POSITIVE`。
3. 无法从静态代码判断业务表是否属于公共字典表（无需租户隔离）还是租户私有表时，标 **`NEEDS_REVIEW`** 并列明待确认表归属。
