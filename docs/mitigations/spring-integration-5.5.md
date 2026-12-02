<!-- Copyright 2026 the ltsboot contributors. SPDX-License-Identifier: Apache-2.0 -->
# Mitigation: Spring Integration 5.5.20

- **Status:** approved by the maintainer on 2026-11-27 (ADR-016 §3); extended on 2026-11-28 (T-6.1.8 / T-6.1.9)
- **Applies to:** `spring-integration-bom` 5.5.20 (`spring-integration-amqp`, `spring-integration-core`, `spring-integration-file`, `spring-integration-ftp`, `spring-integration-http`, `spring-integration-ip`, `spring-integration-jdbc`, `spring-integration-jms`, `spring-integration-mongodb`, `spring-integration-mqtt`, `spring-integration-redis`, `spring-integration-scripting`, `spring-integration-syslog`, `spring-integration-xmpp`), as managed by Boot 2.7.18 / `lts-dependencies` 2.7.18.1
- **Decision record:** ADR-016 §3, `state/triage/T-6.1.4-bom-sweep-report.md` §4.3, `state/triage/t618-part-b.md`, `state/triage/t618-part-b.json`

## Why there is no default fix

Spring Integration 5.5.20 is the final OSS 5.5.x release on Maven Central compatible with Spring Framework 5.3 and Java 8.
Public OSS fixes ship in Spring Integration 6.5.x / 7.0.x / 7.1.x / `main` (requiring Spring Framework 6+/7+, Jakarta EE, and Java 17+).

**Zero default Boot 2.7 exposure:** `spring-boot-starter-integration` pulls only `spring-integration-core` and `spring-boot-starter-aop`, and Boot's `IntegrationAutoConfiguration` does not register any of the 20 vulnerable components below by default. Every advisory requires explicit application wiring or an optional non-starter module.

> **Not applicable to Boot 2.7.18 BOM:** `CVE-2026-59311`, `CVE-2026-59293`, `CVE-2026-59274`, `CVE-2026-47862`, and `CVE-2026-59382` affect `spring-integration-zip` and `spring-integration-smb`, which are **not** included in `spring-integration-bom:5.5.20` or the Boot 2.7.18 BOM. `CVE-2026-59362` affects `ResourceKnownHostsServerKeyVerifier` (MINA SSHD, 6.0+), which does not exist in JSch-based `spring-integration-sftp` 5.5.20. `CVE-2026-59383` is a regression in the upstream `CVE-2026-59307` fix (absent in 5.5.20), though 5.5.20 exhibits the same `JdbcMessageStore` allow-list reset covered by `CVE-2026-59307` below.

## Summary of advisories (20 CVEs)

| CVE | CVSS / Sev | Module (5.5.20) | Precondition / verified 5.5.20 source location | Control |
|---|---|---|---|---|
| `CVE-2026-47864` | 9.8 CRITICAL | `spring-integration-http` | `SerializingHttpMessageConverter.java:65-72` calls `new ObjectInputStream(inputMessage.getBody()).readObject()` (`:67`) with no class filter. Strictly opt-in: not in `spring-boot-starter-integration` and NOT in `HttpRequestHandlingEndpointSupport.java:146-170` `defaultMessageConverters` | Never register `SerializingHttpMessageConverter` on inbound HTTP endpoints (use JSON/Protobuf). If Java serialization is unavoidable, subclass with an `ObjectInputFilter` allow-list or set `-Djdk.serialFilter` |
| `CVE-2026-59324` | 8.2 HIGH | `spring-integration-core` | `BaseIntegrationFlowDefinition.java:2891-2907` → `Transformers.java:316-341` stores the incoming `Message` in a shared `RequestMessageHolder` (`AtomicReference`, `:322, 329-334, 339`) and copies its headers onto non-`Message` outputs; concurrent/async/reordering fluxes leak headers across requests | Always return `Message<O>` (never raw payloads) from every `.fluxTransform(...)` function, copying headers from the corresponding input `Message` (`Transformers.java:327-328` bypasses `RequestMessageHolder` when `data instanceof Message<?>`) |
| `CVE-2026-59307` (cross-ref `CVE-2026-59383`) | 8.0 HIGH | `spring-integration-jdbc` | **Affected in 5.5.20 despite NVD CPE listing 6.4.0+.** `JdbcMessageStore.java:181-184, 218-222, 278-280`: `addAllowedPatterns()` does not set `deserializerExplicitlySet = true`, so `BeanClassLoaderAware.setBeanClassLoader()` (`:218-222`) overwrites `this.deserializer` with a fresh `AllowListDeserializingConverter` with an empty allow-list (`AllowListDeserializingConverter.java:176-178` permits ALL classes when empty). See `CVE-2026-59383` note below | Call `store.setDeserializer(new DefaultDeserializer(classLoader))` **before** `store.addAllowedPatterns(...)` (see code example below) |
| `CVE-2026-40987` | 7.1 HIGH | `spring-integration-file` | `AbstractInboundFileSynchronizer.java:451-472, 488, 540-545`: `new File(localDirectory, localFileName)` (`:466`) and `localFile.getParentFile().mkdirs()` (`:471`) perform no canonical-path containment check (path traversal from remote FTP/SFTP/file names) | Configure `localFilenameGeneratorExpression` to strip directory segments, reject `..`/`/`/`\` in a `FileListFilter`, and restrict OS write permissions |
| `CVE-2026-59381` | HIGH | `spring-integration-file` | `AbstractRemoteFileOutboundGateway.java:1322-1333` (`generateLocalDirectory()`) populates `#remoteDirectory` (`:1325`) from server listings (`getRemoteFileForMget` `:1284-1297`, recursive MGET) and calls `localDir.mkdirs()` (`:1330`) with no canonical-path containment check; `get()` builds `new File(generateLocalDirectory(...), ...)` (`:1110-1111`) | Do not reference `#remoteDirectory` in MGET `localDirectoryExpression`; if required, wrap it in a bean method that canonicalizes and verifies containment under the intended root, connect only to trusted servers, and restrict OS write permissions |
| `CVE-2026-59416` | HIGH | `spring-integration-ftp` | `FtpMessageHandler.java:81-90` builds `"chmod " + octal + " " + path` (`:83`) and passes it to `client.sendSiteCommand(...)` (`:85`); `FtpOutboundGateway.java:316-318` repeats the pattern; `FtpSession.java` performs no CR/LF/NUL validation on remote paths (covering `chmod`, `STOR`, `RNFR`, `DELE`) | Reject `\r`, `\n`, and `\0` in custom `FileNameGenerator` and remote-directory expressions for all message-derived FTP paths, drop `chmod` if unnecessary, and use a least-privilege FTP account |
| `CVE-2026-59444` | HIGH | `spring-integration-redis` | `RedisQueueInboundGateway.java:114`, `RedisQueueMessageDrivenEndpoint.java:112`, `RedisQueueOutboundGateway.java:77` default to `new JdkSerializationRedisSerializer(beanClassLoader)` (unrestricted `ObjectInputStream`) | Always call `setSerializer(...)` with a non-JDK serializer (`StringRedisSerializer` / Jackson) or a serializer wrapping `AllowListDeserializingConverter` with an explicit allow-list; restrict Redis list write access via ACLs |
| `CVE-2026-47859` | 6.5 MEDIUM | `spring-integration-syslog` | `RFC6587SyslogDeserializer.java:78-88, 107-115`: unbounded sender-supplied `octetCount` passed directly to `new byte[octetCount]` (`:81`), enabling OOM DoS | Wrap or subclass `RFC6587SyslogDeserializer` to enforce a maximum frame length (e.g. 64 KiB) before allocation, and firewall the syslog TCP port to trusted forwarders |
| `CVE-2026-47856` | 6.3 MEDIUM | `spring-integration-core` | `JsonToObjectTransformer.java:162, 193-223` → `JsonHeaders.java:69-90` (`ClassUtils.forName` at `:86`) and `AbstractJacksonJsonObjectMapper.java:76-97` (`:88`) resolve `json__TypeId__` / `json__ContentTypeId__` / `json__KeyTypeId__` headers with no class/package allow-list | Strip `json__*` headers at inbound boundaries via `HeaderFilter`, or set `JsonToObjectTransformer.setValueTypeExpressionString("null")` (or an allow-list expression) to force a fixed `targetType` |
| `CVE-2026-47861` | 6.3 MEDIUM | `spring-integration-ip` | `DatagramPacketMessageMapper.java:245-263` parses `ip_ackTo` from any incoming UDP packet even when `acknowledge=false` (`:245`); `UnicastReceivingChannelAdapter.java:218-220, 160-191` sends a UDP datagram to the attacker-chosen `host:port` (SSRF / reflection) | Subclass `UnicastReceivingChannelAdapter` overriding `sendAck()` as a no-op (or validating `IpHeaders.ACK_ADDRESS` against trusted peers / `IpHeaders.IP_ADDRESS`) and firewall UDP ingress/egress |
| `CVE-2026-59322` | 6.3 MEDIUM | `spring-integration-core` | `EmbeddedJsonHeadersMessageMapper.java:98-100, 117-119, 245-278`: default constructors trust all headers (`"*"`) and construct `GenericMessage` with unfiltered `MutableMessageHeaders` (`:273`), allowing injection of `replyChannel`, `errorChannel`, `json__TypeId__` | Pass an explicit allow-list to `new EmbeddedJsonHeadersMessageMapper("header1", "header2")` (never `"*"`) and add a downstream `HeaderFilter` stripping `replyChannel`, `errorChannel`, and `json__*` |
| `CVE-2026-47880` | 5.4 MEDIUM | `spring-integration-jms` | `DefaultJmsHeaderMapper.java:238-244, 363-373` copies all inbound JMS message properties verbatim into `MessageHeaders` (`:366`), allowing injection of `replyChannel`, `errorChannel`, `json__TypeId__` | Override `DefaultJmsHeaderMapper.toHeaders()` (or set `inboundPrefix` and add a downstream `HeaderFilter`) to drop/prefix untrusted properties and block internal routing/type headers |
| `CVE-2026-59321` | 5.4 MEDIUM | `spring-integration-scripting` | `AbstractScriptExecutor.java:50-64, 72-100` (and `KotlinScriptExecutor.java:42-44`) reuses a single `ScriptEngine` instance (`:50`) across concurrent `executeScript()` calls (`:84`) without checking `THREADING` or synchronizing | Wrap non-thread-safe `ScriptExecutor` beans in a synchronizing decorator (or `ThreadLocal<ScriptEngine>`), route via a single-threaded channel, or use a thread-safe engine |
| `CVE-2026-59363` | MEDIUM | `spring-integration-mqtt` | `MqttHeaderMapper.java:48` defaults `inboundHeaderNames = {"*"}`; `Mqttv5PahoMessageDrivenChannelAdapter.java:257` maps all inbound MQTT v5 user properties via `headerMapper.toHeaders(...)`, allowing injection of `replyChannel`, `errorChannel`, and other framework headers | Configure `MqttHeaderMapper.setInboundHeaderNames(...)` with an explicit list of expected user properties (never `"*"`), strip `replyChannel`/`errorChannel` with a `HeaderFilter`, and set explicit output channels |
| `CVE-2026-59364` | MEDIUM | `spring-integration-ftp` | `DefaultFtpsSessionFactory.java:47, 82, 145-157`: `postProcessClientBeforeConnect()` applies `trustManager` only when non-null (otherwise Apache Commons Net uses a validity-only trust manager that skips certificate chain verification) and never enables TLS hostname verification (`setEndpointCheckingEnabled(true)`) | Call `setTrustManager(...)` with a `TrustManager` from the JRE default `TrustManagerFactory` and subclass `DefaultFtpsSessionFactory` overriding `postProcessClientBeforeConnect` to call `ftpsClient.setEndpointCheckingEnabled(true)` |
| `CVE-2026-59365` | MEDIUM | `spring-integration-amqp` | `DefaultAmqpHeaderMapper.java:347-349, 366-368`: `inboundMapper()` uses `inboundRequestHeaders()` returning `{"*"}`, mapping publisher-supplied `replyChannel` and `errorChannel` headers verbatim | Configure the inbound `DefaultAmqpHeaderMapper` with `setRequestHeaderNames("!replyChannel", "!errorChannel", "*")` (or an explicit allow-list) and set explicit output channels on handlers |
| `CVE-2026-59438` | MEDIUM | `spring-integration-mongodb` | `MongoDbMessageStore.java:182-183, 555-563`: `addAllowedPatterns()` only stores a copy read once in the inner converter's `afterPropertiesSet()` (`:555-563`); calls after bean initialization are silently ignored and an empty allow-list permits all classes | Call `addAllowedPatterns(...)` before `afterPropertiesSet()` (inside the `@Bean` method), never dynamically after startup; restrict write access to the message-store collection |
| `CVE-2026-59443` | MEDIUM | `spring-integration-core` | `FluxAggregatorMessageHandler.java:106-115, 280-282`: `group.window(maxSize)` uses `windowSizeFunction`, whose default `sequenceSizeHeader()` (`:280-282`) reads an unvalidated `sequenceSize` message header, enabling unbounded memory retention | Set a bounded `setWindowSize(...)` / `setWindowSizeFunction(...)` plus `setWindowTimespan(...)`, configure an explicit `CorrelationStrategy`, and do not map `correlationId` / `sequenceSize` from untrusted sources |
| `CVE-2026-59292` | 3.2 LOW | `spring-integration-core` | `PropertiesPersistingMetadataStore.java:68-70, 96-103` defaults to `${java.io.tmpdir}/spring-integration/metadata-store.properties` created via `File.createNewFile()` without POSIX permission tightening | Call `setBaseDirectory(...)` pointing to an application-private `0700` directory (never `/tmp`), run with `umask 0077`, or use a JDBC/Redis metadata store |
| `CVE-2026-59405` | LOW | `spring-integration-xmpp` | `XmppConnectionFactoryBean.java:140-157` constructs `XMPPTCPConnectionConfiguration` without calling `setSecurityMode(...)`, inheriting Smack's `SecurityMode.ifpossible` default (vulnerable to STARTTLS stripping) | Supply an explicit `XMPPTCPConnectionConfiguration` configured with `setSecurityMode(ConnectionConfiguration.SecurityMode.required)` |

## Detailed controls and examples

### CVE-2026-59307 (cross-ref `CVE-2026-59383`): `JdbcMessageStore.addAllowedPatterns(...)` silently reset on bean initialization

In `spring-integration-jdbc` 5.5.20, `JdbcMessageStore.addAllowedPatterns(...)` (`line 278`) modifies `this.deserializer` without setting `this.deserializerExplicitlySet = true`. When Spring subsequently invokes `BeanClassLoaderAware.setBeanClassLoader(ClassLoader)` (`lines 218-222`), `this.deserializer` is replaced with a brand-new `AllowListDeserializingConverter(classLoader)` whose `allowedPatterns` set is empty — and `AllowListDeserializingConverter.java:176-178` allows **every** class when `allowedPatterns` is empty.

> **Cross-reference (`CVE-2026-59383`):** `CVE-2026-59383` tracks a regression introduced by the upstream `CVE-2026-59307` fix on Spring Integration 6.4+. That regression code is **not** present in 5.5.20 (where the message mapper reads `JdbcMessageStore.this.deserializer` directly at `JdbcMessageStore.java:678` without stale rebinding), so `CVE-2026-59383` is triaged `not-applicable` on 5.5.20. However, 5.5.20 exhibits the same underlying allow-list reset covered by `CVE-2026-59307`, and the `setDeserializer(...)` workaround below mitigates it completely.

**Verified workaround:** call `setDeserializer(new DefaultDeserializer(classLoader))` **before** calling `addAllowedPatterns(...)`. `JdbcMessageStore.setDeserializer` (`lines 266-269`) sets `this.deserializerExplicitlySet = true` while wrapping the deserializer in `AllowListDeserializingConverter`, so `setBeanClassLoader` becomes a no-op and the allow-list stays enforced:

```java
@Bean
JdbcMessageStore jdbcMessageStore(DataSource dataSource) {
    JdbcMessageStore store = new JdbcMessageStore(dataSource);
    // Must be called BEFORE addAllowedPatterns so setBeanClassLoader() does not reset the converter
    store.setDeserializer(new DefaultDeserializer(getClass().getClassLoader()));
    store.addAllowedPatterns("com.example.model.*", "java.lang.*", "java.util.*");
    return store;
}
```

### CVE-2026-47864: `SerializingHttpMessageConverter` unsafe deserialization

`SerializingHttpMessageConverter` is never registered automatically by Boot or by `HttpRequestHandlingEndpointSupport`. Do not add it to `HttpRequestHandlingMessagingGateway` / `HttpRequestHandlingController` message converters. Replace Java serialization over HTTP with JSON (`MappingJackson2HttpMessageConverter`) or Protobuf. If Java serialization cannot be removed immediately, restrict deserialization with a JVM-wide `-Djdk.serialFilter` or a subclass overriding `readInternal` with a JEP 290 `ObjectInputFilter`.

### CVE-2026-59324: `.fluxTransform(...)` header leakage under concurrency

Return `Message<O>` instances from every `.fluxTransform(...)` function so `Transformers.java:327-328` bypasses the shared `RequestMessageHolder`:

```java
flow.fluxTransform(flux -> flux.flatMap(msg ->
        asyncTransform(msg.getPayload())
                .map(result -> MessageBuilder.withPayload(result)
                        .copyHeaders(msg.getHeaders())
                        .build())));
```

### CVE-2026-40987: `AbstractInboundFileSynchronizer` path traversal

Strip directory components in `localFilenameGeneratorExpression` and reject traversal tokens in the remote `FileListFilter`:

```java
synchronizer.setLocalFilenameGeneratorExpressionString(
        "T(java.nio.file.Paths).get(#this).getFileName().toString()");
synchronizer.setFilter(file -> {
    String name = file.getFilename();
    return name != null && !name.contains("..") && !name.contains("/") && !name.contains("\\");
});
```

### CVE-2026-59381: `AbstractRemoteFileOutboundGateway` MGET local directory path traversal

In `AbstractRemoteFileOutboundGateway.java:1322-1333`, `generateLocalDirectory()` binds `#remoteDirectory` from the server-supplied directory listing (`getRemoteFileForMget` `:1284-1297`) and calls `localDir.mkdirs()` (`:1330`) with no canonical-path containment check.

- **Preferred:** Do not reference `#remoteDirectory` in the MGET `localDirectoryExpression`; write fetched files into a fixed local directory.
- **If subdirectories must be preserved:** Delegate `localDirectoryExpression` to a Spring bean method that canonicalizes the target directory and rejects any path escaping the base root, connect only to trusted FTP/SFTP servers, and restrict OS write permissions of the JVM process:

```java
@Component("safeLocalDir")
public class SafeLocalDirectoryResolver {
    private final Path root = Paths.get("/var/lib/app/downloads").toAbsolutePath().normalize();

    public File resolve(String remoteDirectory) throws IOException {
        String relative = remoteDirectory == null ? "" : remoteDirectory.replaceFirst("^[/\\\\]+", "");
        Path candidate = root.resolve(relative).normalize();
        if (!candidate.startsWith(root)) {
            throw new IllegalArgumentException("Remote directory escapes local root: " + remoteDirectory);
        }
        return candidate.toFile();
    }
}

// On FtpOutboundGateway / SftpOutboundGateway configured for MGET:
gateway.setLocalDirectoryExpressionString("@safeLocalDir.resolve(#remoteDirectory)");
```

### CVE-2026-59416: FTP `SITE chmod` and remote-path CR/LF/NUL command injection

`FtpMessageHandler.java:81-90` and `FtpOutboundGateway.java:316-318` build `"chmod " + octal + " " + path` and invoke `client.sendSiteCommand(...)`, and `FtpSession.java` does not validate remote paths before passing them to Apache Commons Net (`chmod`, `STOR`, `RNFR`, `DELE`).

- Reject `\r`, `\n`, and `\0` in all message-derived remote file names and remote-directory expressions (not only when `chmod` is set).
- Remove `setChmod(...)` if file-mode changes on the FTP server are not strictly needed, and connect with a least-privilege FTP account:

```java
public final class FtpPathValidator {
    public static String requireSafePath(String path) {
        if (path == null || path.indexOf('\r') >= 0 || path.indexOf('\n') >= 0 || path.indexOf('\0') >= 0) {
            throw new IllegalArgumentException("Invalid control character in FTP path");
        }
        return path;
    }
}

handler.setFileNameGenerator(message ->
        FtpPathValidator.requireSafePath(message.getHeaders().get(FileHeaders.FILENAME, String.class)));
handler.setRemoteDirectoryExpressionString(
        "T(com.example.FtpPathValidator).requireSafePath(headers['remote_dir'])");
```

### CVE-2026-59364: `DefaultFtpsSessionFactory` missing server certificate and hostname verification

`DefaultFtpsSessionFactory.java:145-157` skips configuring a `TrustManager` unless `setTrustManager(...)` is called (causing Apache Commons Net to use a validity-only trust manager that does not verify the certificate chain) and never enables TLS hostname verification.

Configure a `TrustManager` from the JRE default `TrustManagerFactory` and override `postProcessClientBeforeConnect(FTPSClient)` to enable endpoint checking:

```java
@Bean
DefaultFtpsSessionFactory ftpsSessionFactory() throws GeneralSecurityException {
    TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
    tmf.init((KeyStore) null); // JRE default cacerts truststore

    DefaultFtpsSessionFactory factory = new DefaultFtpsSessionFactory() {
        @Override
        protected void postProcessClientBeforeConnect(FTPSClient ftpsClient) {
            super.postProcessClientBeforeConnect(ftpsClient);
            ftpsClient.setEndpointCheckingEnabled(true);
        }
    };
    factory.setTrustManager(tmf.getTrustManagers()[0]);
    factory.setUseClientMode(true);
    return factory;
}
```

### CVE-2026-59444: Redis queue endpoints unsafe Java deserialization

`RedisQueueInboundGateway.java:114`, `RedisQueueMessageDrivenEndpoint.java:112`, and `RedisQueueOutboundGateway.java:77` default to `new JdkSerializationRedisSerializer(beanClassLoader)` (unrestricted `ObjectInputStream`).

- **Preferred:** Configure every Redis queue endpoint/gateway with a non-JDK serializer such as `StringRedisSerializer` or `GenericJackson2JsonRedisSerializer`.
- **If JDK serialization is required:** Wrap `spring-integration-core`'s `AllowListDeserializingConverter` (already present in 5.5.20) with explicit allowed package/class patterns, and restrict Redis list write access using Redis ACLs:

```java
public class AllowListRedisSerializer implements RedisSerializer<Object> {
    private final SerializingConverter serializer = new SerializingConverter();
    private final AllowListDeserializingConverter deserializer = new AllowListDeserializingConverter();

    public AllowListRedisSerializer(String... allowedPatterns) {
        this.deserializer.addAllowedPatterns(allowedPatterns);
    }

    @Override
    public byte[] serialize(Object value) {
        return value == null ? new byte[0] : serializer.convert(value);
    }

    @Override
    public Object deserialize(byte[] bytes) {
        return (bytes == null || bytes.length == 0) ? null : deserializer.convert(bytes);
    }
}

endpoint.setSerializer(new AllowListRedisSerializer("com.example.model.*", "java.lang.*", "java.util.*"));
```

### CVE-2026-59438: `MongoDbMessageStore.addAllowedPatterns(...)` ignored after startup

In `MongoDbMessageStore.java:182-183, 555-563`, `addAllowedPatterns(...)` stores a copy that is applied only once inside the inner converter's `afterPropertiesSet()`. Calling `addAllowedPatterns(...)` after initialization has no effect, and an empty allow-list permits all classes.

Always call `addAllowedPatterns(...)` inside the `@Bean` factory method before `afterPropertiesSet()` runs (never dynamically after startup), and restrict write permissions on the MongoDB message-store collection:

```java
@Bean
MongoDbMessageStore mongoDbMessageStore(MongoDatabaseFactory dbFactory) {
    MongoDbMessageStore store = new MongoDbMessageStore(dbFactory);
    // Must be called BEFORE Spring invokes afterPropertiesSet()
    store.addAllowedPatterns("com.example.model.*", "java.lang.*", "java.util.*");
    return store;
}
```

### CVE-2026-47856, CVE-2026-59322, CVE-2026-47880, CVE-2026-59363, CVE-2026-59365: untrusted inbound header injection

At every untrusted boundary (HTTP, JMS, AMQP, TCP/ZeroMQ, MQTT):
- Construct `EmbeddedJsonHeadersMessageMapper` with an explicit header allow-list (`new EmbeddedJsonHeadersMessageMapper("correlationId", "x-tenant-id")`), never the default `"*"`.
- On `JsonToObjectTransformer`, disable header-based class resolution with `transformer.setValueTypeExpressionString("null")` when using a fixed target class.
- On `DefaultJmsHeaderMapper`, set an `inboundPrefix` (or override `toHeaders()`) and strip internal headers (`replyChannel`, `errorChannel`, `json__*`) with a `HeaderFilter`.
- On `Mqttv5PahoMessageDrivenChannelAdapter` (`CVE-2026-59363`), restrict `MqttHeaderMapper` to expected user properties only (never `"*"`) and configure explicit output channels:

  ```java
  MqttHeaderMapper mqttHeaderMapper = new MqttHeaderMapper();
  mqttHeaderMapper.setInboundHeaderNames("x-tenant-id", "x-correlation-id");
  adapter.setHeaderMapper(mqttHeaderMapper);
  ```
- On inbound `spring-integration-amqp` adapters/gateways/channels (`CVE-2026-59365`), exclude `replyChannel` and `errorChannel` (or specify an explicit allow-list) on `DefaultAmqpHeaderMapper`:

  ```java
  DefaultAmqpHeaderMapper amqpHeaderMapper = DefaultAmqpHeaderMapper.inboundMapper();
  amqpHeaderMapper.setRequestHeaderNames("!replyChannel", "!errorChannel", "*");
  inboundAdapter.setHeaderMapper(amqpHeaderMapper);
  ```

### CVE-2026-59443: `FluxAggregatorMessageHandler` unbounded memory via `sequenceSize` header

In `FluxAggregatorMessageHandler.java:106-115, 280-282`, the default `windowSizeFunction` (`sequenceSizeHeader()`) trusts the inbound `sequenceSize` header with no upper bound.

Configure a bounded window size (or capped `windowSizeFunction`), set a finite `windowTimespan`, supply an explicit `CorrelationStrategy`, and strip untrusted `correlationId` / `sequenceSize` headers at inbound boundaries:

```java
FluxAggregatorMessageHandler handler = new FluxAggregatorMessageHandler();
handler.setWindowSize(100);
handler.setWindowTimespan(Duration.ofSeconds(30));
handler.setCorrelationStrategy(msg -> msg.getHeaders().get("x-batch-id"));
```

### CVE-2026-59405: `XmppConnectionFactoryBean` STARTTLS downgrade

`XmppConnectionFactoryBean.java:140-157` builds `XMPPTCPConnectionConfiguration` without calling `setSecurityMode(...)`, inheriting Smack's `SecurityMode.ifpossible` default.

Construct and pass an explicit `XMPPTCPConnectionConfiguration` with `SecurityMode.required`:

```java
@Bean
XmppConnectionFactoryBean xmppConnectionFactory() throws XmppStringprepException {
    XMPPTCPConnectionConfiguration config = XMPPTCPConnectionConfiguration.builder()
            .setXmppDomain("example.com")
            .setHost("xmpp.example.com")
            .setPort(5222)
            .setSecurityMode(ConnectionConfiguration.SecurityMode.required)
            .build();
    return new XmppConnectionFactoryBean(config);
}
```

## Detection

- `mvn dependency:tree -Dincludes=org.springframework.integration` shows which optional modules are present on the classpath.
- Search application code for opt-in usage:
  `grep -rnE "SerializingHttpMessageConverter|fluxTransform|JdbcMessageStore|AbstractInboundFileSynchronizer|FtpInboundFileSynchronizer|SftpInboundFileSynchronizer|FtpOutboundGateway|SftpOutboundGateway|FtpMessageHandler|DefaultFtpsSessionFactory|RedisQueueMessageDrivenEndpoint|RedisQueueInboundGateway|RedisQueueOutboundGateway|Mqttv5PahoMessageDrivenChannelAdapter|MqttHeaderMapper|DefaultAmqpHeaderMapper|XmppConnectionFactoryBean|MongoDbMessageStore|FluxAggregatorMessageHandler|RFC6587SyslogDeserializer|JsonToObjectTransformer|fromJson|UnicastReceivingChannelAdapter|EmbeddedJsonHeadersMessageMapper|DefaultJmsHeaderMapper|ScriptExecutor|PropertiesPersistingMetadataStore" src`
- Scanners keep reporting these CVEs on Spring Integration 5.5.20. That is expected.
