package com.demo.audit.service;

import com.baomidou.mybatisplus.core.conditions.query.QueryWrapper;
import com.demo.audit.entity.OrderEntity;
import com.demo.audit.mapper.OrderMapper;
import com.demo.audit.security.SecurityContext;
import org.springframework.stereotype.Service;

import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

@Service
public class OrderService {

    private static final Map<String, String> ALLOWED_SORT_COLUMNS;

    static {
        Map<String, String> m = new HashMap<>();
        m.put("created", "created_at");
        m.put("amount", "amount");
        m.put("status", "status");
        ALLOWED_SORT_COLUMNS = Collections.unmodifiableMap(m);
    }

    private final OrderMapper orderMapper;

    public OrderService(OrderMapper orderMapper) {
        this.orderMapper = orderMapper;
    }

    // TP-1: Passes untrusted orderBy straight into ${orderBy}
    public List<OrderEntity> listOrdersUnsafe(String orderBy) {
        Long tenantId = SecurityContext.currentTenantId();
        return orderMapper.listOrdersUnsafe(tenantId, orderBy);
    }

    // TP-2: Concatenates user input into MyBatis-Plus QueryWrapper.apply()
    public List<OrderEntity> searchByRawFilter(String rawFilter) {
        QueryWrapper<OrderEntity> wrapper = new QueryWrapper<>();
        wrapper.eq("tenant_id", SecurityContext.currentTenantId());
        wrapper.apply("status = " + rawFilter);
        return orderMapper.selectList(wrapper);
    }

    // TP-11: Trusts client-supplied tenantId instead of SecurityContext
    public OrderEntity getOrderByClientTenant(Long id, Long clientTenantId) {
        return orderMapper.selectOrderScoped(id, clientTenantId);
    }

    // TP-11: Deletes order solely by primary key id without checking tenant/owner
    public void deleteOrderWithoutTenantCheck(Long id) {
        orderMapper.deleteByIdOnly(id);
    }

    // FP-1: Strictly whitelisted column mapping before MyBatis ${safeSortCol}
    public List<OrderEntity> listOrdersSafe(String sortKey) {
        String safeSortCol = ALLOWED_SORT_COLUMNS.getOrDefault(sortKey, "created_at");
        Long tenantId = SecurityContext.currentTenantId();
        return orderMapper.listOrdersSafeSorted(tenantId, safeSortCol);
    }

    // FP-6: Enforces server-side tenant boundary from trusted SecurityContext
    public OrderEntity getOrderSecure(Long id) {
        Long currentTenantId = SecurityContext.currentTenantId();
        return orderMapper.selectOrderScoped(id, currentTenantId);
    }
}
