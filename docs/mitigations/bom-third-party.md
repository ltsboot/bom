<!-- Copyright 2026 the ltsboot contributors. SPDX-License-Identifier: Apache-2.0 -->
# Mitigation: Third-party BOM-managed libraries (non-bumpable / opt-in)

- **Status:** approved by the maintainer on 2026-11-27 (ADR-016 §3)
- **Applies to:** Optional, starter-less third-party libraries managed by `lts-dependencies` 2.7.18.1 (either inherited from Boot 2.7.18 BOM or capped at the last Java 8 line in T-6.1.5): `org.hsqldb:hsqldb` 2.5.2, `org.apache.derby:derby` 10.14.2.0, `net.sourceforge.htmlunit:htmlunit` 2.60.0, `org.apache.activemq:artemis-server` 2.19.1, `com.hazelcast:hazelcast` 5.3.8 (bumped from 5.1.7 in T-6.1.5), `org.apache.solr:solr-core` 8.11.4 (bumped from 8.11.2 in T-6.1.5), `com.querydsl:querydsl-{apt,jpa}` 5.0.0, `org.mariadb:r2dbc-mariadb` 1.1.2, `org.infinispan:*` 13.0.20.Final, and `org.infinispan.protostream:protostream` 4.4.4.Final
- **Decision record:** ADR-016 §3, T-6.1.4 / T-6.1.6 (evidence in `state/triage/T-6.1.4-bom-sweep-report.md`)

## Why there is no default fix

None of these 21 CVEs are pulled by default Spring Boot 2.7 starters; an application is only exposed if it explicitly adds the listed library and uses the vulnerable feature. Every library below is blocked from a default `lts-dependencies` bump by at least one of:

- a **Java 11 or Java 17 bytecode floor** on the fixed releases (`lts-dependencies` must stay Java 8 compatible by default, ADR-004);
- a **Maven classifier requirement** (`jdk8`) that a BOM cannot transparently enforce on unclassified consumer dependencies;
- a **breaking major version, groupId change, or SPI incompatibility** with Boot 2.7; or
- an **EOL / unmaintained upstream line** with no fixed release published on Maven Central.

Where a clean opt-in upgrade path exists (on Java 8 via an explicit classifier, on Java 11+/17+, or by running an external patched server), it is listed first in each section.

---

## 1. HSQLDB (`org.hsqldb:hsqldb` 2.5.2 — 1 CVE)

### Why there is no default fix

HSQLDB `2.7.1+` fixes `CVE-2022-41853`, but its default (unclassified) JAR is compiled for **Java 11** (`major=55`). A Java 8 build exists on Maven Central (`org.hsqldb:hsqldb:2.7.4:jdk8`), but Maven/Gradle BOM `<dependencyManagement>` cannot attach `<classifier>jdk8</classifier>` to an unclassified consumer dependency without breaking Java 8 applications.

### Option 1, preferred: explicit upgrade to HSQLDB 2.7.4

- **On Java 8**, declare the `jdk8` classifier explicitly:

  ```xml
  <!-- Maven -->
  <dependency>
    <groupId>org.hsqldb</groupId>
    <artifactId>hsqldb</artifactId>
    <version>2.7.4</version>
    <classifier>jdk8</classifier>
  </dependency>
  ```
  ```groovy
  // Gradle
  implementation 'org.hsqldb:hsqldb:2.7.4:jdk8'
  ```

- **On Java 11 or later**, override the BOM property:

  ```xml
  <properties><hsqldb.version>2.7.4</hsqldb.version></properties>
  ```
  ```groovy
  ext['hsqldb.version'] = '2.7.4'
  ```

### Option 2: stay on 2.5.2 with controls

| CVE | Severity | Precondition / exposure in a Boot 2.7 app | Control | How to verify |
|---|---|---|---|---|
| CVE-2022-41853 | Critical (9.8) | Remote code execution when untrusted SQL or `CALL` statements invoke arbitrary static Java methods in the classpath (`java.sql.Statement` / `PreparedStatement` with attacker-controlled SQL) | Restrict static Java method resolution via `-Dhsqldb.method_class_names=""` (or an explicit safe allowlist). Never execute untrusted SQL; restrict HSQLDB to embedded dev/test databases or migrate to H2 2.2.224 / PostgreSQL | JVM startup flags include `-Dhsqldb.method_class_names=""`; `hsqldb` is `test`-scoped or absent from runtime artifacts |

---

## 2. Apache Derby (`org.apache.derby:derby` 10.14.2.0 — 1 CVE)

### Why there is no default fix

The Java 8 fix (`10.14.2.1`) was never published to Maven Central (HTTP 404; Apache distribution archive only), and `10.15+` (`10.15.2.1`, `10.16.1.2`) requires Java 9+/11+ modular JARs.

### Option 1, preferred (Java 11+): opt in to Derby 10.15.2.1+ or 10.16.1.2+

On Java 11+, override `derby.version` (or migrate embedded dev/test usage to H2 2.2.224).

### Option 2: stay on 10.14.2.0 with controls

| CVE | Severity | Precondition / exposure in a Boot 2.7 app | Control | How to verify |
|---|---|---|---|---|
| CVE-2022-46337 | Critical (9.8) | LDAP injection in Derby's LDAP authentication provider (`derby.authentication.provider=LDAP`). Embedded dev/test Derby without LDAP authentication is **not** exposed | Do not enable Derby's built-in LDAP authenticator (`derby.authentication.provider=LDAP`) on 10.14.2.0; keep Derby restricted to local/embedded dev/test use without network/LDAP auth | `grep -rn "derby.authentication.provider" src config` finds no `LDAP` value |

---

## 3. HtmlUnit (`net.sourceforge.htmlunit:htmlunit` 2.60.0 — 1 CVE, test scope)

### Why there is no default fix

The `net.sourceforge.htmlunit:htmlunit` 2.x line ended at `2.70.0`, which is still affected. The fix ships only in `org.htmlunit:htmlunit:3.0.0+`, which changes both the Maven `groupId` and the public API (`com.gargoylesoftware.htmlunit.*` → `org.htmlunit.*`).

### Option 1, preferred: migrate tests to `org.htmlunit:htmlunit` 3.x+

Exclude `net.sourceforge.htmlunit:htmlunit` and migrate `MockMvc` / `WebClient` tests to `org.htmlunit:htmlunit:3.x+` (or replace with Spring `MockMvc` / `WebTestClient` directly).

### Option 2: stay on 2.60.0 with controls

| CVE | Severity | Precondition / exposure in a Boot 2.7 app | Control | How to verify |
|---|---|---|---|---|
| CVE-2023-26119 | Critical (9.8) | Code injection when HtmlUnit executes untrusted JavaScript from a malicious web page. In Boot 2.7 this library is test-scope only (`MockMvcHtmlUnitDriverBuilder` / `MockMvcWebClientBuilder`) | Keep `htmlunit` strictly in `test` scope (never package in production artifacts). Only point HtmlUnit `WebClient` at trusted in-process `MockMvc` endpoints or static test fixtures—never at untrusted external URLs or user-supplied HTML/JS | `mvn dependency:tree -Dincludes=net.sourceforge.htmlunit` shows `test` scope only (absent from runtime JAR/WAR) |

---

## 4. Apache ActiveMQ Artemis (`org.apache.activemq:artemis-server` 2.19.1 — 3 CVEs)

### Why there is no default fix

`artemis-server` `2.19.1` is the last Java 8 release (`2.20.0+` requires Java 11, `major=55`; `2.40.0+` requires Java 17, `major=61`). `CVE-2026-27446` is fixed only after the upstream groupId move in `org.apache.artemis:artemis-server:2.52.0` (Java 17+).

### Option 1, preferred: run an external patched Apache Artemis 2.52.0+ broker

Do not run an embedded Artemis 2.19.1 broker in production. Run a standalone, externally managed **Apache Artemis 2.52.0+** broker on Java 17+ and connect to it as a JMS/AMQP client (`spring.artemis.mode=native`).

### Option 2: stay on 2.19.1 with controls

| CVE | Severity | Precondition / exposure in a Boot 2.7 app | Control | How to verify |
|---|---|---|---|---|
| CVE-2026-27446 | Critical (9.8) | Missing authentication for critical functions on the Artemis Core protocol acceptor (CWE-306). Affects embedded/standalone brokers whose Core port is reachable by untrusted clients | Never expose an embedded Artemis 2.19.1 Core acceptor on a network interface (`spring.artemis.mode=embedded` defaults to in-VM `vm://` only; do not add TCP acceptors). Enforce broker authentication, RBAC, and TLS on any external broker, and upgrade the external broker to 2.52.0+ | No `artemis-server` TCP acceptor configured in `broker.xml` or `ArtemisConfigurationCustomizer`; `artemis-server` absent when using `spring.artemis.mode=native` |
| CVE-2022-35278 | Medium (6.1) | HTML injection / XSS in the Artemis Web Console (CWE-79/CWE-80; fixed in 2.24.0). Not enabled in Boot's embedded Artemis auto-configuration | Do not deploy or expose the Artemis Web Console alongside an embedded 2.19.1 broker | No `artemis-web` / Jolokia / Hawtio console deployed with the app |
| CVE-2025-27427 | Medium (4.3) | Authenticated user without `createAddress` permission can modify address routing-type (CWE-863; fixed in 2.40.0) when untrusted users connect directly to the broker | Restrict broker network access and user roles to trusted application service accounts; use an external Artemis 2.52.0+ broker for multi-tenant workloads | Broker acceptors are network-isolated and only trusted application credentials exist |

---

## 5. Hazelcast (`com.hazelcast:hazelcast` 5.3.8 — 2 CVEs)

### Why there is no default fix

T-6.1.5 bumped `hazelcast.version` from `5.1.7` to **`5.3.8`** (the last Java 8 line, `major=50..52`), resolving `CVE-2023-45859` and `CVE-2023-45860`. The two remaining 2026 CVEs are fixed only in **`5.7.0`**, which requires **Java 17** (`major=61`).

### Option 1, preferred (Java 17+): opt in to Hazelcast 5.7.0

If the application runs on Java 17 or later, override `hazelcast.version`:

```xml
<!-- Maven -->
<properties><hazelcast.version>5.7.0</hazelcast.version></properties>
```
```groovy
// Gradle
ext['hazelcast.version'] = '5.7.0'
```

### Option 2: stay on 5.3.8 (Java 8–16) with controls

| CVE | Severity | Precondition / exposure in a Boot 2.7 app | Control | How to verify |
|---|---|---|---|---|
| CVE-2026-107726 | Critical (9.3, CVSS 4.0) | Arbitrary member memory access by a low-privileged client via improper input validation (CWE-20; fixed in 5.7.0). Requires network reachability to Hazelcast member/client ports | Isolate Hazelcast cluster and client ports (default 5701+) to a private trusted network segment; enforce TLS/mTLS and strict RBAC so untrusted or low-privilege clients cannot connect directly to members | Cluster/client ports are not exposed outside the private network; mTLS and authentication are enabled in `hazelcast.yaml`/`hazelcast.xml` |
| CVE-2026-107725 | High (8.7, CVSS 4.0) | Authorization bypass in the `IMap` Predicates API (CWE-862; fixed in 5.7.0). Requires untrusted/low-privilege clients executing predicates against a cluster member | Enforce cluster network isolation; do not allow untrusted clients to submit arbitrary `IMap` predicates (`Predicates.sql(...)` / custom `Predicate` classes) or connect directly to Hazelcast members; use dedicated service-tier access control | Only trusted backend services connect to Hazelcast, with no user-controlled predicate expressions |

---

## 6. Apache Solr (`org.apache.solr:solr-core` 8.11.4 — 4 CVEs)

### Why there is no default fix

T-6.1.5 bumped `solr.version` from `8.11.2` to **`8.11.4`** (Java 8, `major=49,52`), resolving four HIGH CVEs (`CVE-2023-50291`, `CVE-2023-50292`, `CVE-2023-50298`, `CVE-2023-50386`) and making the **`solr-solrj` client OSV-clean**. The Solr 8.x server line is EOL; the four remaining CVEs affect **`solr-core` (embedded/server) only** and are fixed in Solr **9.8.0** / **9.10.1** (breaking major bump + Java 11+).

### Option 1, preferred: use `solr-solrj` 8.11.4 against an external Solr 9.10.1+ server

Applications that only talk to Solr over HTTP via `org.apache.solr:solr-solrj` (the normal Spring Boot client pattern) are **not affected** by these four CVEs. Run an external, separately patched **Apache Solr 9.10.1+** server and remove `solr-core` from application runtime dependencies.

### Option 2: stay on embedded `solr-core` 8.11.4 (e.g., tests) with controls

| CVE | Severity | Precondition / exposure in a Boot 2.7 app | Control | How to verify |
|---|---|---|---|---|
| CVE-2026-22022 | High (8.2) | Unauthorized bypass of predefined permission rules in `RuleBasedAuthorizationPlugin` (CWE-285; fixed in 9.10.1). Affects `solr-core` server only | Do not expose embedded `solr-core` 8.11.4 to untrusted callers; move production search to an external Solr 9.10.1+ cluster | `mvn dependency:tree -Dincludes=org.apache.solr:solr-core` is empty in runtime scope |
| CVE-2026-22444 | High (7.1) | Insufficient file-access checking in standalone core-creation requests (CWE-20; fixed in 9.10.1). Affects standalone `solr-core` admin API only | Disable/restrict Solr Admin and core-creation APIs; keep `solr-core` out of production runtime or run external Solr 9.10.1+ | Admin core-creation endpoints unreachable from untrusted networks; `solr-core` test-only |
| CVE-2025-24814 | Medium (5.5) | Execution with unnecessary privileges in `solr-core` server (CWE-250; fixed in 9.8.0) | Run under a least-privilege OS user with restricted filesystem access; use external Solr 9.10.1+ | `solr-core` not packaged in production runtime |
| CVE-2024-52012 | Medium (5.4) | Relative path traversal in `solr-core` server (CWE-23; fixed in 9.8.0) | Do not expose embedded `solr-core` 8.11.4; run external Solr 9.10.1+ | `solr-core` not packaged in production runtime |

---

## 7. Querydsl (`com.querydsl:querydsl-apt`, `querydsl-jpa` 5.0.0 — 1 CVE)

### Why there is no default fix

The upstream `com.querydsl` coordinates are unmaintained (`5.1.0` is still flagged; no fix exists under `com.querydsl`). In addition, `CVE-2024-49203` is **disputed** (NVD CVSS unallocated; GHSA HIGH) because Querydsl's `OrderSpecifier` / `PathBuilder` APIs intentionally accept JPQL/HQL expressions and rely on callers not to pass unsanitized user strings.

| CVE | Severity | Precondition / exposure in a Boot 2.7 app | Control | How to verify |
|---|---|---|---|---|
| CVE-2024-49203 | High (GHSA; NVD CVSS n/a, disputed) | HQL/JPQL injection when raw untrusted user input is passed directly into `JPAQuery.orderBy(...)`, `OrderSpecifier`, or `PathBuilder` sort expressions | Strictly allowlist sort/orderBy property names against a fixed set of entity fields (or static `Q*` paths) before building an `OrderSpecifier`. When exposing Querydsl filters through Spring Data REST, also apply the `QuerydslBinderCustomizer` allowlist in `docs/mitigations/spring-data-2021.2.md` | Every `orderBy(...)` / `OrderSpecifier` / `PathBuilder` call uses compile-time `Q*` fields or a validated allowlist `Map<String, ComparableExpressionBase<?>>` |

---

## 8. MariaDB R2DBC (`org.mariadb:r2dbc-mariadb` 1.1.2 — 2 CVEs)

### Why there is no default fix

Both CVEs are fixed in `org.mariadb:r2dbc-mariadb:1.4.1`, which requires `io.r2dbc:r2dbc-spi:1.0.0.RELEASE` and Reactor BOM 2025.x. Boot 2.7 manages `r2dbc-spi:0.9.1.RELEASE` (and Spring Data R2DBC 1.5.x is compiled against R2DBC SPI 0.9), so bumping `r2dbc-mariadb` to `1.4.1` breaks binary and runtime compatibility. (Note: JDBC `org.mariadb.jdbc:mariadb-java-client` was bumped to `3.5.11` in T-6.1.5, fixing all 9 JDBC MariaDB CVEs.)

| CVE | Severity | Precondition / exposure in a Boot 2.7 app | Control | How to verify |
|---|---|---|---|---|
| CVE-2026-55859 | Medium (5.9) | Improper encoding/escaping for output context (CWE-116/CWE-838; fixed in 1.4.1) when building/interpolating client-side SQL strings or exposed to an active network attacker | Always use server-side prepared/parameterized statements (`DatabaseClient.bind(...)` / Spring Data R2DBC repositories) rather than string concatenation; enforce TLS (`sslMode=VERIFY_FULL`) to prevent MITM tampering | Connection URL includes `sslMode=VERIFY_FULL`; no untrusted strings concatenated into SQL |
| CVE-2026-55860 | Medium (5.9) | Cleartext password disclosure to a man-in-the-middle server because clear-text auth plugins are not gated on a secure transport (CWE-319/CWE-522; fixed in 1.4.1) | Enforce TLS with full server certificate and hostname verification (`sslMode=VERIFY_FULL` with a pinned CA certificate `serverSslCert=...`) on every R2DBC MariaDB connection, and avoid cleartext authentication plugins | R2DBC URL (`spring.r2dbc.url`) sets `sslMode=VERIFY_FULL` and a trusted `serverSslCert` |

---

## 9. Infinispan & ProtoStream (`org.infinispan:*` 13.0.20.Final & `org.infinispan.protostream:protostream` 4.4.4.Final — 6 CVEs)

### Why there is no default fix

Infinispan `14.0+` (`14.0.18.Final` / `14.0.25.Final`) and `protostream` `4.6.2.Final+` require **Java 11** (`major=55`). The last Java 8 release (`13.0.22.Final`) remains affected, and two advisories (`CVE-2024-6875`, `CVE-2025-5731`) have no fix on the 13.x line. Four of the six CVEs affect server/CLI modules (`infinispan-server-rest`, `infinispan-query`, `infinispan-cli-client`) rather than typical Boot JCache/HotRod clients.

### Option 1, preferred (Java 11+): opt in to Infinispan 14.0.25.Final+ / ProtoStream 4.6.5.Final+ or run an external server

For production caches, run an externally managed **Infinispan 14.0.25.Final+ / 15.x** server and avoid embedding Infinispan 13 REST/query servers in the Boot JVM. Applications running on Java 11+ may also override `infinispan.version` and `protostream` explicitly after verifying Spring Cache / HotRod client compatibility.

### Option 2: stay on 13.0.20.Final / 4.4.4.Final with controls

| CVE | Severity | Affected artifact(s) | Precondition / exposure in a Boot 2.7 app | Control | How to verify |
|---|---|---|---|---|---|
| CVE-2023-3628 | Medium (6.5) | `infinispan-server-rest` 13.0.20.Final | REST Server bulk read endpoints do not properly evaluate user permissions (CWE-304; fixed in 14.0.18.Final). Does not affect JCache/HotRod clients | Do not add or expose an embedded Infinispan 13 REST server; run an external patched Infinispan server | `infinispan-server-rest` is absent from runtime classpath |
| CVE-2023-3629 | Medium (6.5) | `infinispan-server-rest` 13.0.20.Final | REST Server cache retrieval endpoints do not properly evaluate required admin permissions (CWE-304; fixed in 14.0.18.Final) | Same as CVE-2023-3628: do not expose embedded Infinispan 13 REST server | `infinispan-server-rest` is absent from runtime classpath |
| CVE-2023-5236 | Medium (6.5) | `org.infinispan.protostream:protostream` 4.4.4.Final | Circular object references in untrusted protobuf/protostream payloads can trigger OutOfMemoryError (fixed in 4.6.2.Final) | Only deserialize ProtoStream payloads from trusted internal cache clusters/producers; bound inbound message sizes and isolate HotRod/cluster network ports | ProtoStream endpoints accept only authenticated, size-bounded internal traffic |
| CVE-2024-6875 | Medium (6.5) | `infinispan-query` 13.0.20.Final | Potential OutOfMemoryError via the REST Compare API buffer (CWE-401; no fix on 13.x) | Do not expose Infinispan 13 query REST endpoints to untrusted callers; isolate query access to trusted backend services | Infinispan REST/query endpoints are not publicly reachable |
| CVE-2025-5731 | Medium (5.5) | `infinispan-cli-client` 13.0.20.Final | CLI error messages may leak sensitive information (CWE-209; no fix on 13.x). Affects the CLI client tool only, not server/app runtime | Do not ship `infinispan-cli-client` in application runtimes or run it in untrusted multi-user environments | `infinispan-cli-client` is absent from runtime classpath |
| CVE-2023-5384 | Low (2.7) | `infinispan-cachestore-{jdbc,remote,sql}`, `infinispan-client-hotrod`, `infinispan-commons`, `infinispan-core` 13.0.20.Final | Credentials cached in cleartext in JVM memory (CWE-312; fixed in 14.0.25.Final). Requires high-privilege access (e.g., heap dump) to read | Restrict JVM heap dump generation/access (`-XX:-HeapDumpOnOutOfMemoryError` on shared hosts, strict OS permissions on diagnostic endpoints and `/actuator/heapdump`), and upgrade to Java 11+ Infinispan 14.0.25.Final+ when possible | `/actuator/heapdump` is disabled or strictly restricted; OS access to JVM process is locked down |

---

## 10. snappy-java (`org.xerial.snappy:snappy-java` 1.1.10.5, via `kafka-clients` 3.9.2 — 3 CVEs)

CVE-2026-93451 (HIGH, heap buffer overflow in `Snappy.uncompress*Array`), CVE-2026-108106 (HIGH, unbounded memory
allocation from an attacker-declared uncompressed length), CVE-2026-116590 (MEDIUM, JVM crash from unchecked ranges in
`Snappy.arrayCopy` / `SnappyOutputStream.rawWrite`). Found by the 2.7.18.1 release scan (T-11.5); fixed in 1.1.10.9.

### Why there is no default fix in 2.7.18.1
The maintainer kept 2.7.18.1 frozen and moved the bump to 2.7.18.2 (decision 2026-12-02). The fixed versions are patch
releases of the same line (1.1.10.9, latest 1.1.10.12) and run on Java 8.

### Option 1, preferred: manage snappy-java yourself
Maven: add `org.xerial.snappy:snappy-java:1.1.10.12` to `<dependencyManagement>` (or set it in your parent). Gradle: a
`constraints { implementation("org.xerial.snappy:snappy-java:1.1.10.12") }` block, or `resolutionStrategy.force`.

### Option 2: stay on 1.1.10.5 with controls
Exposure needs snappy-compressed data from an untrusted source: Kafka consumers reading `compression.type=snappy` batches
from topics that untrusted producers can write to. Restrict producer ACLs on those topics, or avoid snappy compression.

## 11. Apache Tomcat (`tomcat-embed-core` 9.0.124 — 1 CVE)

CVE-2026-133325 (CRITICAL per NVD, reported by Grype only): an unauthenticated node could join a Tomcat cluster secured
with TLS 1.3 and TLS-PSK. Fixed in Tomcat 9.0.125, announced 2026-11-20 but not yet on Maven Central at the 2.7.18.1 freeze.

### Exposure
Only applications that configure Tomcat session clustering (`SimpleTcpCluster` / tribes) with TLS 1.3 PSK. Spring Boot's
embedded Tomcat does not configure clustering, so a default Boot application is **not exposed**.

### Mitigation
Do not use Tomcat clustering with TLS 1.3 PSK; use TLS 1.2 with PSK, or isolate cluster traffic on a trusted network.
Opt in to `tomcat.version=9.0.125` once it is on Maven Central; ltsboot will manage it in 2.7.18.2.

## Detection

Check whether your application pulls any of these optional BOM-managed libraries:

```bash
# Maven
mvn dependency:tree -Dincludes=\
org.hsqldb:hsqldb,\
org.apache.derby:derby,\
net.sourceforge.htmlunit:htmlunit,\
org.apache.activemq:artemis-server,\
com.hazelcast:hazelcast,\
org.apache.solr:solr-core,\
com.querydsl,\
org.mariadb:r2dbc-mariadb,\
org.infinispan,\
org.infinispan.protostream
```

```bash
# Gradle (replace <artifact> with the library of interest, e.g. hsqldb, hazelcast, solr-core, infinispan)
gradle dependencyInsight --dependency <artifact>
```

- If a library does not appear in your dependency tree (or appears only in `test` scope for `htmlunit` / `solr-core` / `hsqldb` / `derby`), your production runtime is **not exposed** to its CVEs.
- Scanners keep reporting these CVEs on the managed Java 8 versions when a project depends on them. That is expected: the mitigation is an operator configuration control or one of the explicit opt-in upgrades documented above.
