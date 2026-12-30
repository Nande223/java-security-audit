package com.demo.audit.controller;

import com.demo.audit.entity.OrderEntity;
import com.demo.audit.service.OrderService;
import org.apache.shiro.authz.annotation.RequiresPermissions;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/api/orders")
public class OrderController {

    private final OrderService orderService;

    public OrderController(OrderService orderService) {
        this.orderService = orderService;
    }

    // TP-1: Unvalidated orderBy flows directly to MyBatis ${orderBy}
    @GetMapping("/unsafe-list")
    @RequiresPermissions("order:list")
    public List<OrderEntity> listUnsafe(@RequestParam String orderBy) {
        return orderService.listOrdersUnsafe(orderBy);
    }

    // TP-2: Raw filter flows directly to MyBatis-Plus QueryWrapper.apply()
    @GetMapping("/search")
    @RequiresPermissions("order:list")
    public List<OrderEntity> search(@RequestParam String rawFilter) {
        return orderService.searchByRawFilter(rawFilter);
    }

    // TP-11: IDOR + multi-tenant bypass (trusts client tenantId & deletes by raw id)
    @GetMapping("/{id}")
    @RequiresPermissions("order:view")
    public OrderEntity getByClientTenant(@PathVariable Long id, @RequestParam Long tenantId) {
        return orderService.getOrderByClientTenant(id, tenantId);
    }

    @DeleteMapping("/{id}")
    @RequiresPermissions("order:delete")
    public String deleteById(@PathVariable Long id) {
        orderService.deleteOrderWithoutTenantCheck(id);
        return "deleted";
    }

    // FP-1: Safe sorting backed by strict whitelist in OrderService
    @GetMapping("/safe-list")
    @RequiresPermissions("order:list")
    public List<OrderEntity> listSafe(@RequestParam(defaultValue = "created") String sort) {
        return orderService.listOrdersSafe(sort);
    }

    // FP-6: Safe scoped query enforcing server-side SecurityContext tenantId
    @GetMapping("/secure/{id}")
    @RequiresPermissions("order:view")
    public OrderEntity getSecure(@PathVariable Long id) {
        return orderService.getOrderSecure(id);
    }
}
