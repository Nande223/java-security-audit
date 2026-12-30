package com.demo.audit.mapper;

import com.baomidou.mybatisplus.core.mapper.BaseMapper;
import com.demo.audit.entity.OrderEntity;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;

import java.util.List;

@Mapper
public interface OrderMapper extends BaseMapper<OrderEntity> {
    List<OrderEntity> listOrdersUnsafe(@Param("tenantId") Long tenantId, @Param("orderBy") String orderBy);
    List<OrderEntity> listOrdersSafeSorted(@Param("tenantId") Long tenantId, @Param("safeSortCol") String safeSortCol);
    OrderEntity selectOrderScoped(@Param("id") Long id, @Param("tenantId") Long tenantId);
    OrderEntity selectOrderByIdOnly(@Param("id") Long id);
    int deleteByIdOnly(@Param("id") Long id);
}
