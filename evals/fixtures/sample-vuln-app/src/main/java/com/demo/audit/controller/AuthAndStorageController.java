package com.demo.audit.controller;

import cn.dev33.satoken.annotation.SaIgnore;
import com.aliyun.oss.OSS;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import org.springframework.web.bind.annotation.*;

import java.net.URL;
import java.util.Date;

@RestController
@RequestMapping("/api/admin")
public class AuthAndStorageController {

    private final OSS ossClient;

    public AuthAndStorageController(OSS ossClient) {
        this.ossClient = ossClient;
    }

    // TP-13a: JWT skips signature verification via parseClaimsJwt()
    @GetMapping("/token/inspect")
    public String inspectToken(@RequestHeader("Authorization") String token) {
        Claims claims = Jwts.parser().parseClaimsJwt(token.replace("Bearer ", "")).getBody();
        return claims.getSubject();
    }

    // TP-13b: JWT verified with weak hardcoded signing key
    @GetMapping("/token/weak-verify")
    public String weakVerify(@RequestHeader("Authorization") String token) {
        Claims claims = Jwts.parser().setSigningKey("123456").parseClaimsJws(token.replace("Bearer ", "")).getBody();
        return claims.getSubject();
    }

    // TP-14: Sa-Token @SaIgnore accidentally exposes sensitive admin password reset endpoint
    @SaIgnore
    @PostMapping("/users/reset-password")
    public String resetUserPassword(@RequestParam Long userId, @RequestParam String newPassword) {
        return "reset-ok:" + userId;
    }

    // TP-17: Aliyun OSS presigned URL generated for arbitrary client objectKey without tenant/owner check
    @GetMapping("/oss/presign")
    public String presignDownload(@RequestParam String objectKey) {
        Date expiration = new Date(System.currentTimeMillis() + 3600_000L * 24);
        URL url = ossClient.generatePresignedUrl("enterprise-private-docs", objectKey, expiration);
        return url.toString();
    }
}
