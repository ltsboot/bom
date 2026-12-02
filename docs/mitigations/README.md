<!-- Copyright 2026 the ltsboot contributors. SPDX-License-Identifier: Apache-2.0 -->
# Mitigations for known open issues

These documents describe the CVEs that ltsboot 2.7.18.1 does not fix by default, who is exposed and how to mitigate
them (configuration controls or explicit opt-in versions). The release notes of each version list them under
"Known open issues". References to `state/...`, `docs/specs/...` and ADR numbers point to the project's internal
maintenance records.

| Document | Scope |
|---|---|
| [activemq-5.16.md](activemq-5.16.md) | Mitigation: ActiveMQ 5.16.x (Java 8 default of `lts-dependencies`) |
| [bom-third-party.md](bom-third-party.md) | Mitigation: Third-party BOM-managed libraries (non-bumpable / opt-in) |
| [couchbase-core-io-2.3.md](couchbase-core-io-2.3.md) | Mitigation: Couchbase core-io 2.3.x (bundled snappy) |
| [jetty-9.4.md](jetty-9.4.md) | Mitigation: Jetty 9.4.x (`jetty.version` 9.4.58.v20250814) |
| [json-path-2.7.md](json-path-2.7.md) | Mitigation: json-path 2.7.0 (`json-path.version`) |
| [logback-1.2.md](logback-1.2.md) | Mitigation: Logback 1.2.x (`logback.version` 1.2.13) |
| [micrometer-1.9.md](micrometer-1.9.md) | Mitigation: Micrometer 1.9.17 (CVE-2026-40984, CVE-2026-59295, CVE-2026-59296) |
| [reactor-core-3.4.md](reactor-core-3.4.md) | Mitigation: Reactor Core 3.4.41 (CVE-2026-47857) |
| [reactor-netty-1.0.md](reactor-netty-1.0.md) | Mitigation: reactor-netty 1.0.x (`reactor-bom.version` 2020.0.47) |
| [snakeyaml-1.33.md](snakeyaml-1.33.md) | Mitigation: SnakeYAML 1.33 (CVE-2022-1471) |
| [spring-amqp-2.4.md](spring-amqp-2.4.md) | Mitigation: Spring AMQP 2.4.17 (CVE-2026-41701, CVE-2026-41714, CVE-2026-47860, CVE-2026-59272, CVE-2026-59275, CVE-2026-59395, CVE-2026-59404) |
| [spring-batch-4.3.md](spring-batch-4.3.md) | Mitigation: Spring Batch 4.3.10 (CVE-2026-47881, CVE-2026-47878) |
| [spring-boot-2.7.md](spring-boot-2.7.md) | Mitigation: Spring Boot 2.7.18.x — Jersey Actuator Health Endpoint (CVE-2026-59378) |
| [spring-data-2021.2.md](spring-data-2021.2.md) | Mitigation: Spring Data 2021.2.18 (commons, JPA, keyvalue, MongoDB, relational, REST) |
| [spring-expression-5.3.md](spring-expression-5.3.md) | Mitigation: Spring Expression (SpEL) 5.3.39.x (CVE-2026-41850, CVE-2026-59431) |
| [spring-graphql-1.0.md](spring-graphql-1.0.md) | Mitigation: Spring for GraphQL 1.0.6 (CVE-2026-41856, CVE-2026-41700, CVE-2026-59286, CVE-2026-59288) |
| [spring-hateoas-1.5.md](spring-hateoas-1.5.md) | Mitigation: Spring HATEOAS 1.5.6 (CVE-2026-41007, CVE-2026-41006, CVE-2026-59376) |
| [spring-integration-5.5.md](spring-integration-5.5.md) | Mitigation: Spring Integration 5.5.20 |
| [spring-ldap-2.4.md](spring-ldap-2.4.md) | Mitigation: Spring LDAP 2.4.4 (CVE-2026-41720, CVE-2026-59367) |
| [spring-restdocs-2.0.md](spring-restdocs-2.0.md) | Mitigation: Spring REST Docs 2.0.8.RELEASE (CVE-2026-40991) |
| [spring-retry-1.3.md](spring-retry-1.3.md) | Mitigation: Spring Retry 1.3.4 (CVE-2026-41710) |
| [spring-security-crypto-5.7.md](spring-security-crypto-5.7.md) | Mitigation: Spring Security Crypto 5.7.x (`AesBytesEncryptor` with a null IV) |
| [spring-web-5.3.md](spring-web-5.3.md) | Mitigation: Spring Web 5.3.39.x — HTTP Invoker Remoting (CVE-2016-1000027) |
| [spring-ws-3.1.md](spring-ws-3.1.md) | Mitigation: Spring Web Services 3.1.8 |
