# API 业务安全与对象存储（OSS / MinIO）专项审计

## 1. 快速检索定位入口

- **Mass Assignment**：Controller 直接接收数据库 `@TableName` / `@Entity` 类作为 `@RequestBody`、无白名单的 `BeanUtils.copyProperties(req, entity)`
- **业务逻辑与并发**：金额/价格/折扣/积分/审批状态字段来自 DTO、扣减余额/库存缺少乐观锁或分布式锁、短信/验证码/登录接口无限流
- **对象存储（阿里云 OSS / MinIO）**：`OSSClientBuilder`、`MinioClient`、`generatePresignedUrl`、`getPresignedObjectUrl`、`putObject`、`CannedAccessControlList.PublicRead`、`AssumeRoleRequest`

---

## 2. 核心审计项与代码对照

### 2.1 Mass Assignment（批量赋值越权，CWE-915）
```java
// [VULN] 直接把请求体绑定到 SysUser 实体并整对象更新，攻击者可在 JSON 中传入 roleId=1 或 isAdmin=true
@PostMapping("/profile/update")
public R updateProfile(@RequestBody SysUser user) {
    userMapper.updateById(user);
    return R.ok();
}

// [SAFE] 使用仅含允许修改字段的独立 UpdateProfileDTO，并从服务端上下文取当前 userId
```

### 2.2 批量操作越权与分页滥用
- 批量删除/导出接口（`ids` 数组）：必须在 SQL `WHERE id IN (...) AND tenant_id = #{currentTenantId}` 中落地归属范围，不能仅验证第一个元素或只验接口功能权限。
- 分页参数 `pageSize`：检查是否设置上限（如最大 100/500），防止传入 `pageSize=1000000` 引发 OOM/全库拖库。

### 2.3 MinIO / 阿里云 OSS 专项审计
1. **预签名 URL 对象越权（IDOR）**：
   ```java
   // [VULN] 直接把前端传入的 objectKey 生成预签名下载链接，未校验该文件是否属于当前租户/用户
   @GetMapping("/oss/presign")
   public String presign(@RequestParam String objectKey) {
       return ossClient.generatePresignedUrl(bucket, objectKey, expiration).toString();
   }
   ```
   必须核查：服务端是否先按业务 `fileId` 查库校验归属（`tenantId`/`ownerId`）后再映射服务端存储的 `objectKey`；且预签名 URL 有效期应短（如 5–15 分钟，不宜数天/永久）。
2. **上传路径与存储隔离**：使用服务端生成的 UUID + 租户前缀作为对象 Key，禁止直接拼接客户端 `originalFilename`（防止覆盖他人文件或路径穿越）。
3. **Bucket 公开读与 STS 权限过大**：检查是否将含敏感业务数据的 Bucket 设为 `PublicRead`/`PublicReadWrite`；检查 STS 临时凭证 Policy 是否错误授予 `oss:*` 全桶权限而非单路径前缀只读/只写。
4. **凭证硬编码**：严禁在代码或 `application*.yml` 中硬编码真实阿里云 `LTAI...` AK/SK 或 MinIO 生产密钥（报告中必须脱敏）。

### 2.4 滥用与信息泄露防护
- 登录、找回密码、发送短信/邮件、大文件导出与复杂报表应检查限流、防重放与幂等控制。
- 错误响应不得直接返回异常堆栈、SQL 原文、内部路径或敏感请求头。

---

## 3. 误报排除清单

1. **OSS 公开读仅用于公开静态素材**（如公开商品封面图、门户 Logo，不含私有单据/个人信息）：可降为 `INFO` 或 `FALSE_POSITIVE`。
2. **`BeanUtils.copyProperties` 源对象为严格收敛字段的专用 RequestDTO**：仅包含 `nickname`、`avatar` 等普通字段，不含 `role`/`status`/`tenantId` → 判 `FALSE_POSITIVE`。
3. **网关层已实现统一限流**：若静态代码未见限流注解，应标 `NEEDS_REVIEW` 而非直接判 `CONFIRMED`。
