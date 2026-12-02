<!-- Copyright 2026 the ltsboot contributors. SPDX-License-Identifier: Apache-2.0 -->
# Mitigation: Spring REST Docs 2.0.8.RELEASE (CVE-2026-40991)

- **Status:** approved by the maintainer on 2026-11-27 (ADR-016 §3)
- **Applies to:** `org.springframework.restdocs:spring-restdocs-core` 2.0.8.RELEASE (pulled transitively by `spring-restdocs-mockmvc`, `spring-restdocs-restassured`, and `spring-restdocs-webtestclient`), as managed by Boot 2.7.18 / `lts-dependencies` 2.7.18.1
- **Decision record:** ADR-016 §3, `state/triage/T-6.1.4-bom-sweep-report.md` §4.3

## Why there is no default fix

Spring REST Docs 2.0.8.RELEASE is the last OSS 2.0.x release on Maven Central compatible with Spring Framework 5.3, Javax Servlet, and Java 8.
The public OSS fix (`spring-projects/spring-restdocs@2979f84bc586`) ships in Spring REST Docs 3.0.6 and 4.0.1 (Framework 6+/7+, Jakarta EE, Java 17+).

## Is your application exposed?

In `spring-restdocs-core` 2.0.8.RELEASE, XML payload formatting and field extraction construct JAXP factories without disabling external entity / DTD processing (XXE):
- `PrettyPrintingContentModifier.java:83, 95-99` calls `TransformerFactory.newInstance()` and `SAXParserFactory.newInstance()`.
- `XmlContentHandler.java:60, 175-180` calls `DocumentBuilderFactory.newInstance()` and `TransformerFactory.newInstance()`.

**Test-scope only — zero production runtime impact:**
- Boot 2.7.18 `RestDocsAutoConfiguration` lives in `spring-boot-test-autoconfigure`; Spring REST Docs is a test-time documentation library and should never be packaged in production runtime artifacts.
- Exploitation requires running REST Docs tests (typically via `spring-restdocs-restassured` or `spring-restdocs-webtestclient`) against an untrusted or compromised remote HTTP server that returns crafted XML responses.

## Controls

1. Keep `spring-restdocs-*` strictly in `<scope>test</scope>` (Maven) / `testImplementation` (Gradle) so it never ships in runtime artifacts.
2. Run REST Docs tests only against local, in-process, or trusted test servers (e.g. `MockMvc`, local `@SpringBootTest` server).
3. If CI or integration tests document external XML endpoints, disable external JAXP access on the test JVM and avoid `prettyPrint()` on untrusted XML responses:

```xml
<!-- Maven Surefire / Failsafe test JVM arguments -->
<argLine>-Djavax.xml.accessExternalDTD="" -Djavax.xml.accessExternalSchema="" -Djavax.xml.accessExternalStylesheet=""</argLine>
```

```groovy
// Gradle test task
test {
    jvmArgs '-Djavax.xml.accessExternalDTD=',
            '-Djavax.xml.accessExternalSchema=',
            '-Djavax.xml.accessExternalStylesheet='
}
```

## Detection

- Verify `spring-restdocs-*` appears only in test scope: `mvn dependency:tree -Dincludes=org.springframework.restdocs -Dscope=runtime` should return no matches.
- Scanners that include test dependencies keep reporting `CVE-2026-40991` (`GHSA-6rpq-6vv2-5222`) on 2.0.8.RELEASE. That is expected.
