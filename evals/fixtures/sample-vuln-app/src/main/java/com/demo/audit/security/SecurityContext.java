package com.demo.audit.security;

public final class SecurityContext {
    private static final ThreadLocal<Long> TENANT_ID = new ThreadLocal<>();

    private SecurityContext() {}

    public static Long currentTenantId() {
        return TENANT_ID.get();
    }

    public static void setTenantId(Long tenantId) {
        TENANT_ID.set(tenantId);
    }

    public static void clear() {
        TENANT_ID.remove();
    }
}
