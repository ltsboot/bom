<!-- Copyright 2026 the ltsboot contributors. SPDX-License-Identifier: Apache-2.0 -->
# Mitigation: Couchbase core-io 2.3.x (bundled snappy)

- **Status:** accepted by the maintainer on 2026-11-22 (ADR-013)
- **Applies to:** `com.couchbase.client:core-io` 2.3.4 (with `java-client` 3.3.4), the version managed by Spring Boot 2.7.18 through `couchbase-client.version`. It is **not** overridden in `lts-dependencies` 2.7.18.1 (see `repos/lts-bom/lts-dependencies/pom.xml`). Used only with `spring-boot-starter-data-couchbase`
- **Decision record:** ADR-013 §8 (batch E), T-3.8.3

## Why there is no default fix

There is no snappy jar. Scanners match `META-INF/maven/org.iq80.snappy/snappy/pom.properties` (0.4) inside `core-io-2.3.4.jar`,
where snappy is relocated to `com.couchbase.client.core.deps.org.iq80.snappy`. `lts-bom` properties cannot reach a shaded
copy. A fixed core-io needs java-client 3.4 or later (core-io 2.4+), and newer core-io depends on reactor-core 3.6, which
moves Reactor and Netty off the lines supported by Boot 2.7. The same shaded-copy case, with Netty 4.1.80, is CVE-2026-73507
(not applicable: `XmlFrameDecoder` is never added to the Couchbase pipeline).

| CVE | Severity | Precondition / exposure in a Boot 2.7 app | Control | How to verify |
|---|---|---|---|---|
| CVE-2024-36124 | Medium (5.3) | Out-of-bounds read in snappy decompression, possible JVM crash. `MemcacheProtocol` calls `Snappy.uncompress` on any key-value response whose datatype has the SNAPPY flag, and the client negotiates SNAPPY when compression is enabled (default). The attacker must be the Couchbase server or a man-in-the-middle | Connect only to trusted clusters over TLS (`couchbases://`, `spring.couchbase.env.ssl.enabled=true`). Optionally disable key-value compression, which stops SNAPPY negotiation (a malicious server could still set the flag) | Connection string starts with `couchbases://`; `spring.couchbase.env.ssl.enabled=true`; the customizer below is present |

```java
@Bean
ClusterEnvironmentBuilderCustomizer disableCompression() {
    return builder -> builder.compressionConfig(CompressionConfig.enable(false));
}
```

`ClusterEnvironmentBuilderCustomizer` is the Boot 2.7 customizer interface in the Couchbase auto-configuration; check the exact
import for the managed version before copying.

## Detection

- `mvn dependency:tree -Dincludes=com.couchbase.client` shows `core-io` 2.3.4. If absent, the application is not exposed.
- Scanners keep reporting snappy 0.4 on `core-io`; that is expected.
