<!-- Copyright 2026 the ltsboot contributors. SPDX-License-Identifier: Apache-2.0 -->
# Mitigation: json-path 2.7.0 (`json-path.version`)

- **Status:** accepted by the maintainer on 2026-11-22 (ADR-013)
- **Applies to:** `com.jayway.jsonpath:json-path` 2.7.0, managed by Spring Boot 2.7.18 and kept by `lts-dependencies` 2.7.18.1 (see `repos/lts-bom/lts-dependencies/pom.xml`). It arrives through `spring-boot-starter-test` (test scope)
- **Decision record:** ADR-013 §9 (bump to 2.9.0 rejected), T-3.8.3

## Why there is no default fix

The fix is json-path 2.9.0. It declares a runtime dependency on `slf4j-api` 2.0.x and `json-smart` 2.5.0. Maven keeps the managed
SLF4J 1.7.36, but a Gradle `platform()` import resolves `slf4j-api` 2.0.x and Logback 1.2 stops logging (the ADR-010 trap, same as
`log4j-to-slf4j`, T-4.5.7). The bump was therefore rejected and the CVE is a documented mitigation.

| CVE | Severity | Precondition / exposure in a Boot 2.7 app | Control | How to verify |
|---|---|---|---|---|
| CVE-2023-51074 | Medium (5.3) | Stack overflow in `Criteria.parse()` on crafted filter expressions (denial of service). Reachable in production only if the application evaluates **attacker-supplied** JsonPath expressions. A normal Boot app has json-path in test scope only | Do not evaluate JsonPath expressions or filters taken from untrusted input; use fixed expressions. If user-supplied paths are unavoidable, cap the expression length and nesting, and catch `StackOverflowError` at the boundary. Keep json-path out of the runtime classpath | `mvn dependency:tree -Dincludes=com.jayway.jsonpath` shows scope `test`. `grep -rnE "JsonPath\.(read\|parse\|compile)" src/main` shows only constant expressions |

## Optional opt-in (Maven only)

An application that needs the fix and builds with Maven can set `<json-path.version>2.9.0</json-path.version>`. Check first that
Maven still resolves `slf4j-api` 1.7.x and that the application runs with the managed `json-smart`. Not supported with Gradle `platform()`.

## Detection

- Scanners keep reporting the CVE on 2.7.0; that is expected.
