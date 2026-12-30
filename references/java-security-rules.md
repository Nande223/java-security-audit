# Java 通用安全审计规则与反误报手册

## 1. 快速检索定位入口

| 漏洞类别 | CWE | 重点检索 API / 关键字 |
|---|---|---|
| SQL 注入 | CWE-89 | `createStatement`, `executeQuery`, `createNativeQuery`, `${`, `.apply(`, `.last(`, `.inSql(`, `.orderBy` |
| 命令注入 | CWE-78 | `Runtime.getRuntime().exec`, `ProcessBuilder`, `sh -c`, `cmd /c` |
| 表达式/脚本注入 | CWE-917 / CWE-94 | `SpelExpressionParser`, `Ognl.getValue`, `MVEL.eval`, `GroovyShell`, `ScriptEngineManager` |
| JNDI / LDAP 注入 | CWE-74 / CWE-90 | `InitialContext.lookup`, `JdbcRowSetImpl`, `DirContext.search` |
| 反序列化 | CWE-502 | `ObjectInputStream`, `XMLDecoder`, `JSON.parse`, `setAutoTypeSupport`, `enableDefaultTyping`, `new Yaml()`, `new XStream()` |
| XXE | CWE-611 | `DocumentBuilderFactory`, `SAXParserFactory`, `XMLInputFactory`, `SAXReader`, `TransformerFactory`, `Unmarshaller` |
| 路径穿越 / Zip Slip | CWE-22 | `new File(`, `Paths.get(`, `getOriginalFilename()`, `ZipEntry.getName()`, `transferTo(` |
| SSRF | CWE-918 | `RestTemplate`, `HttpGet`, `HttpPost`, `OkHttpClient`, `openConnection`, `WebClient`, `HttpUtil.get` |
| 密码学与 TLS | CWE-295 / CWE-327 / CWE-328 | `MessageDigest.getInstance("MD5")`, `Cipher.getInstance("AES")`, `AES/ECB`, `X509TrustManager`, `HostnameVerifier`, `new Random(` |
| 日志与异常泄露 | CWE-117 / CWE-209 | `e.printStackTrace()`, `log.info(.*password|token)`, `getMessage()` 直接返回客户端 |

---

## 2. 漏洞模式 vs 安全写法对照

### 2.1 命令注入（CWE-78）
```java
// [VULN] 拼接外部输入送入 shell 解释器
Runtime.getRuntime().exec(new String[]{"sh", "-c", "ping -c 1 " + host});

// [SAFE] 固定可执行文件 + 独立参数 + 严格白名单正则校验
if (!host.matches("^[a-zA-Z0-9.-]{1,64}$")) { throw new IllegalArgumentException("invalid host"); }
new ProcessBuilder("/bin/ping", "-c", "1", host).start();
```

### 2.2 表达式注入 SpEL（CWE-917）
```java
// [VULN] StandardEvaluationContext（默认）允许任意 T(...) 方法调用
Expression exp = new SpelExpressionParser().parseExpression(userExpr);
Object val = exp.getValue();

// [SAFE] 避免解析外部表达式；如确需计算，改用 SimpleEvaluationContext 并限制变量白名单
EvaluationContext ctx = SimpleEvaluationContext.forReadOnlyDataBinding().build();
```

### 2.3 反序列化（CWE-502）
- **Fastjson**：`< 1.2.83` 且解析外部输入，或显式 `ParserConfig.getGlobalInstance().setAutoTypeSupport(true)` 风险极高；Fastjson 2.x 或 1.2.83 开启 `safeMode=true` 风险大幅降低。
- **Jackson**：`enableDefaultTyping()` / `activateDefaultTyping(LaissezFaireSubTypeValidator.instance, ...)` 危险；使用默认强类型反序列化或严格类白名单 `BasicPolymorphicTypeValidator` 安全。
- **SnakeYAML**：1.x `new Yaml()` 危险；`new Yaml(new SafeConstructor())` 或 2.x 默认安全。
- **Java 原生**：`ObjectInputStream` 若反序列化网络/Cookie/Redis 外部字节流且无 `ObjectInputFilter` 白名单则高危；仅读取本地受控只读资源需结合信任边界降级。

### 2.4 XXE（CWE-611）
```java
// [VULN] 默认工厂直接 parse 外部 XML
DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
Document doc = dbf.newDocumentBuilder().parse(inputStream);

// [SAFE] 禁用 DOCTYPE 与外部实体
DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
dbf.setFeature("http://xml.org/sax/features/external-general-entities", false);
dbf.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
dbf.setXIncludeAware(false);
dbf.setExpandEntityReferences(false);
```

### 2.5 路径穿越与 Zip Slip（CWE-22）
```java
// [VULN] 直接拼接客户端文件名，传入 ../../etc/passwd 逃逸
File target = new File(BASE_DIR, fileName);

// [SAFE] 规范化路径并强制前缀校验（注意加 File.separator 防止 /data/app2 绕过 /data/app）
Path base = Paths.get(BASE_DIR).toAbsolutePath().normalize();
Path target = base.resolve(fileName).normalize();
if (!target.startsWith(base)) { throw new SecurityException("path traversal"); }
```

### 2.6 SSRF（CWE-918）
- 检查目标 URL 的协议（仅允许 `http`/`https`）、主机白名单，且在 **DNS 解析后** 校验全部 IP 非回环（`127.0.0.0/8`, `::1`）、非私网（`10/8`, `172.16/12`, `192.168/16`）、非链路本地/云元数据（`169.254.169.254`, `100.100.100.200`），并禁用或重校验 HTTP 3xx 重定向。

---

## 3. 误报排除清单（判定 `FALSE_POSITIVE` 必查）

1. **命令执行**：可执行文件与参数全部为常量或经严格枚举白名单映射，且未调用 `sh -c` / `cmd /c` → 判 `FALSE_POSITIVE`。
2. **文件读写**：已执行 `Path.normalize()` / `getCanonicalPath()` 并校验 `startsWith(basePath)`，或仅通过数据库主键映射服务端固定存储路径 → 判 `FALSE_POSITIVE`。
3. **XXE**：解析工厂显式设置了 `disallow-doctype-decl=true`（或 `ACCESS_EXTERNAL_DTD=""` + `SUPPORT_DTD=false`），或仅解析 classpath 内静态 XML → 判 `FALSE_POSITIVE`。
4. **MD5 / SHA-1**：仅用于文件完整性校验、缓存 Key 哈希、去重指纹，而非密码存储或防篡改签名 → 降为 `FALSE_POSITIVE` 或 `INFO`。
5. **`java.util.Random`**：仅用于负载均衡、重试抖动、非安全抽样，而非 Token/验证码/密钥生成 → 判 `FALSE_POSITIVE`。
6. **JSON 解析**：Jackson 默认无 `DefaultTyping`、或 Fastjson 仅解析内部常量/开启 `safeMode` → 判 `FALSE_POSITIVE`。
