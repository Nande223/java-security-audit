# MyBatis / MyBatis-Plus 专项审计

## 1. 快速检索定位入口

- **Mapper XML**：`src/main/resources/**/*Mapper*.xml` 中所有 `${...}`、`<bind>`、动态 `ORDER BY` / `GROUP BY` / `LIKE` / `IN`
- **Mapper 注解**：`@Select`、`@Update`、`@Delete`、`@Insert`、`@SelectProvider`、`@SqlParser`
- **MyBatis-Plus**：`.apply(`、`.last(`、`.inSql(`、`.notInSql(`、`.exists(`、`.notExists(`、`.having(`、`.orderBy(`、`orderByAsc`/`orderByDesc`（动态列名）、`SqlInjector`
- **分页与插件**：`PageHelper.orderBy`、`PageHelper.startPage`、`TableSupport`、`TenantLineInnerInterceptor`、`DataPermissionInterceptor`、`@InterceptorIgnore`

---

## 2. 漏洞模式 vs 安全写法对照

### 2.1 MyBatis XML `${}` 注入（CWE-89）
```xml
<!-- [VULN] 直接拼接外部传入的排序字段或模糊查询值 -->
<select id="listOrders" resultType="Order">
  SELECT * FROM t_order WHERE name LIKE '%${keyword}%'
  ORDER BY ${orderBy}
</select>

<!-- [SAFE] 值参数用 #{} / CONCAT；动态排序字段在 Java 层先做严格枚举白名单映射 -->
<select id="listOrders" resultType="Order">
  SELECT * FROM t_order WHERE name LIKE CONCAT('%', #{keyword}, '%')
  ORDER BY ${safeSortColumn} ${safeSortDir}
</select>
```
> 注意：即使看到 `ORDER BY ${safeSortColumn}`，必须向上追踪到 Service/Controller！若上游存在严格白名单映射（如 `ALLOWED_SORT_COLS.get(req.getSort())` 仅返回固定常量列名），则该处为 **`FALSE_POSITIVE`**。

### 2.2 MyBatis-Plus 动态 SQL 片段注入
```java
// [VULN] 将用户参数直接拼入 apply / last / inSql
wrapper.apply("status = " + req.getStatus());
wrapper.last("ORDER BY " + req.getOrderBy());

// [SAFE] apply 使用占位符参数绑定；排序字段映射固定 Lambda 字段或白名单
wrapper.apply("status = {0}", req.getStatus());
```

### 2.3 PageHelper 与若依 `startPage()` 排序注入
- 检查 `PageDomain.getOrderBy()` / `SqlUtil.escapeOrderBySql(...)`：若 `orderByColumn` 直接透传至 `PageHelper.orderBy(...)` 且未做字符白名单校验（仅允许 `[A-Za-z0-9_., ]` 且限制长度/字段白名单），存在 `ORDER BY` 盲注风险。

### 2.4 插件绕过（租户插件 / 数据权限插件 / 逻辑删除）
- 检查所有 `@InterceptorIgnore(tenantLine = "true")` 或 `@InterceptorIgnore(dataPermission = "true")` 注解，确认是否被滥用于普通业务接口导致跨租户/越权。
- 检查手写自定义复杂 SQL（多表 `JOIN`、子查询、`UNION`、批量 `UPDATE`/`DELETE`）是否绕过 `TenantLineInnerInterceptor` 或遗漏 `tenant_id = #{tenantId}` 条件。

---

## 3. 数据流核验步骤（处理 `${}` 必走）

1. 定位 XML 中 `<select/update/delete/insert id="xxx">` 及其 `namespace` 对应的 Mapper 接口方法。
2. 全局搜索调用该 Mapper 方法的 Service 与 Controller。
3. 检查传入 `${}` 对应字段的来源：
   - 来自请求参数且无校验 / 仅简单黑名单替换 → **`CONFIRMED`**（通常 P0/P1）。
   - 来自请求参数但经过严格白名单（`Map`/`Set`/枚举映射到硬编码常量） → **`FALSE_POSITIVE`**（记录白名单代码行号）。
   - 仅来自框架内部可信常量（如固定表名后缀且不可被外部影响） → **`FALSE_POSITIVE`**。
   - 调用链中断（如反射/动态代理/未找到调用方） → **`NEEDS_REVIEW`**。
