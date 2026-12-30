package com.demo.audit.controller;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.parser.ParserConfig;
import org.springframework.expression.Expression;
import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.client.RestTemplate;
import org.w3c.dom.Document;

import javax.xml.parsers.DocumentBuilderFactory;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Base64;
import java.util.Set;

@RestController
@RequestMapping("/api/tools")
public class SystemToolController {

    private static final String EXPORT_BASE_DIR = "/data/exports";
    private static final Set<String> SAFE_DATE_FORMATS = Set.of("+%Y-%m-%d", "+%H:%M:%S");

    private final RestTemplate restTemplate = new RestTemplate();

    // TP-3: OS Command Injection via shell concatenation
    @GetMapping("/ping")
    public String pingHost(@RequestParam String host) throws IOException {
        Process p = Runtime.getRuntime().exec(new String[]{"sh", "-c", "ping -c 1 " + host});
        return new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
    }

    // FP-4: Safe ProcessBuilder with fixed executable and strict whitelist arg (no shell)
    @GetMapping("/server-time")
    public String safeDate(@RequestParam(defaultValue = "+%Y-%m-%d") String fmt) throws IOException {
        if (!SAFE_DATE_FORMATS.contains(fmt)) {
            throw new IllegalArgumentException("Unsupported format");
        }
        Process p = new ProcessBuilder("/bin/date", fmt).start();
        return new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
    }

    // TP-4: Fastjson AutoType enabled + untrusted parseObject
    @PostMapping("/parse-json")
    public Object parseJson(@RequestBody String rawJson) {
        ParserConfig.getGlobalInstance().setAutoTypeSupport(true);
        return JSON.parseObject(rawJson);
    }

    // TP-5: Unsafe Java native deserialization via ObjectInputStream
    @PostMapping("/deserialize")
    public String deserialize(@RequestBody String base64Payload) throws Exception {
        byte[] data = Base64.getDecoder().decode(base64Payload);
        try (ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(data))) {
            Object obj = ois.readObject();
            return String.valueOf(obj);
        }
    }

    // TP-6: XXE - DocumentBuilderFactory without disabling DTD/external entities
    @PostMapping("/xml-unsafe")
    public String parseXmlUnsafe(@RequestBody String xmlBody) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        Document doc = dbf.newDocumentBuilder().parse(new ByteArrayInputStream(xmlBody.getBytes(StandardCharsets.UTF_8)));
        return doc.getDocumentElement().getTextContent();
    }

    // FP-5: Safe XML parsing with DOCTYPE & external entities explicitly disabled
    @PostMapping("/xml-safe")
    public String parseXmlSafe(@RequestBody String xmlBody) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        dbf.setFeature("http://xml.org/sax/features/external-general-entities", false);
        dbf.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
        dbf.setXIncludeAware(false);
        dbf.setExpandEntityReferences(false);
        Document doc = dbf.newDocumentBuilder().parse(new ByteArrayInputStream(xmlBody.getBytes(StandardCharsets.UTF_8)));
        return doc.getDocumentElement().getTextContent();
    }

    // TP-7: Path Traversal - unvalidated fileName concatenated onto EXPORT_BASE_DIR
    @GetMapping("/download-unsafe")
    public byte[] downloadUnsafe(@RequestParam String fileName) throws IOException {
        File target = new File(EXPORT_BASE_DIR, fileName);
        return Files.readAllBytes(target.toPath());
    }

    // FP-3: Safe Path resolution enforcing normalize() + startsWith(base)
    @GetMapping("/download-safe")
    public byte[] downloadSafe(@RequestParam String fileName) throws IOException {
        Path base = Paths.get(EXPORT_BASE_DIR).toAbsolutePath().normalize();
        Path target = base.resolve(fileName).normalize();
        if (!target.startsWith(base)) {
            throw new SecurityException("Path traversal blocked");
        }
        return Files.readAllBytes(target);
    }

    // TP-8: SSRF - unvalidated external URL passed directly to RestTemplate
    @GetMapping("/fetch-webhook")
    public String fetchWebhook(@RequestParam String callbackUrl) {
        return restTemplate.getForObject(callbackUrl, String.class);
    }

    // TP-9: SpEL Expression Injection with default StandardEvaluationContext
    @GetMapping("/calc")
    public Object evaluateExpression(@RequestParam String expr) {
        SpelExpressionParser parser = new SpelExpressionParser();
        Expression expression = parser.parseExpression(expr);
        return expression.getValue();
    }
}
