<!-- Copyright 2026 the ltsboot contributors. SPDX-License-Identifier: Apache-2.0 -->
# Mitigation: Jetty 9.4.x (`jetty.version` 9.4.58.v20250814)

- **Status:** accepted by the maintainer 2026-12-02 (extended 2026-12-02 with CVE-2026-10050, T-3.8.4; earlier sections accepted by the maintainer on 2026-11-22 ADR-013 and extended with CVE-2026-5795 and approved on 2026-11-27 ADR-016 §3)
- **Applies to:** `org.eclipse.jetty:jetty-http`, `jetty-security`, `jetty-server`, optional `jetty-jaspi`, and the Jetty BOM as managed by `lts-dependencies` 2.7.18.1 (`jetty.version` 9.4.58.v20250814, see `repos/lts-bom/lts-dependencies/pom.xml`)
- **Decision record:** ADR-013 §8, T-3.8.3 (CVE-2026-2332 and CVE-2026-10050 follow the same precedent, T-6.1 / T-3.8.4); ADR-016 §3 (CVE-2026-5795), T-6.1.6

## Why there is no default fix

9.4.58.v20250814 is the last 9.4 release on Maven Central; the fixes are in Jetty 12.x (and for `jetty-http`, `jetty-jaspi`, and `jetty-security`, in 9.4.60 / 9.4.61 / 9.4.63, none of which are published on Maven Central). Jetty 10, 11 and 12 are not
compatible with the Servlet 3.1/4 + `javax` baseline of Boot 2.7. **Jetty is used only with `spring-boot-starter-jetty`;
Tomcat is the Boot default.** An application on Tomcat or Undertow is not exposed.

## Option 1, preferred: stay on Tomcat

Do not exclude `spring-boot-starter-tomcat` and do not add `spring-boot-starter-jetty`. This removes all six CVEs.

## Option 2: Jetty with the controls

| CVE | Severity | Precondition / exposure in a Boot 2.7 app | Control | How to verify |
|---|---|---|---|---|
| CVE-2026-2332 | Critical (9.1) | HTTP/1.1 chunk-extension request smuggling in `jetty-http` (the 9.4.60 fix is not on Central). Applies when Jetty sits behind a proxy that parses chunked bodies differently | Put Jetty behind a proxy that rejects chunk extensions containing CR/LF in quoted strings, or use Tomcat | Send a chunked request with CR/LF in a quoted chunk extension through the proxy; it must be rejected |
| CVE-2026-10050 | Critical (9.1) | Lossy ISO-8859-1 encoding in `jetty-security` `DigestAuthenticator` (the 9.4.63 fix is not on Central). Applies **only** if Jetty container-managed HTTP `DIGEST` authentication is enabled; Spring Boot does not configure Jetty digest auth (Spring Security handles application authentication) | Do not enable Jetty container-managed `DIGEST` authentication (`DigestAuthenticator` / `<auth-method>DIGEST</auth-method>`). Authenticate with Spring Security over TLS, or use Tomcat | `grep -rnE "DigestAuthenticator|<auth-method>[[:space:]]*DIGEST" src` returns nothing |
| CVE-2026-5795 | High (7.4) | Early return from `JASPIAuthenticator` in optional `org.eclipse.jetty:jetty-jaspi` (9.4.58.v20250814) may fail to clear `ThreadLocal` variables (CWE-226/CWE-287; the 9.4.61 fix is not on Maven Central). Affects only applications that explicitly add `jetty-jaspi` and enable JASPIC authentication; **not** part of `spring-boot-starter-jetty` defaults | Do not add `org.eclipse.jetty:jetty-jaspi` or enable Jetty's JASPIC `JASPIAuthenticator`. Use Spring Security authentication (or Tomcat) instead | `mvn dependency:tree -Dincludes=org.eclipse.jetty:jetty-jaspi` is empty, and `grep -r "JASPIAuthenticator" src` finds nothing |
| CVE-2024-6763 | Medium | `HttpURI` validates the authority segment insufficiently. Matters only when application code uses `org.eclipse.jetty.http.HttpURI` for URL validation (redirect or proxy allow-lists) | Do not use `HttpURI` for security decisions. Validate with `java.net.URI` or `UriComponentsBuilder` and an explicit host allow-list | `grep -r "org.eclipse.jetty.http.HttpURI" src` finds nothing |
| CVE-2025-11143 | Medium (6.5) | Differential URI parsing between Jetty and another component (security bypass when a front component enforces deny-lists) | Do path-based access control inside the app (Spring Security matchers; keep `StrictHttpFirewall` on) instead of in a front proxy. Make the proxy normalise and reject ambiguous URIs (encoded slashes, dot segments, `;` parameters) | Request `/admin/..;/x` and `/%2e%2e/` variants through the proxy; the app must answer 400 or 403 |
| CVE-2026-6790 | Medium | The request-target authority is not checked against the `Host` header (RFC 9110/9112); can mislead absolute-URL construction and virtual-host routing | The proxy rejects requests whose absolute-form authority differs from `Host`. Set `server.forward-headers-strategy` only with a trusted proxy. Build security-relevant absolute URLs from a configured base URL, not from the request host | Send `GET http://evil/ HTTP/1.1` with `Host: good`; it must be rejected |

### CVE-2026-10050: `DigestAuthenticator` lossy ISO-8859-1 encoding (`jetty-security`)

In `org.eclipse.jetty:jetty-security` `9.4.58.v20250814`, `DigestAuthenticator` uses lossy ISO-8859-1 encoding when processing HTTP Digest authentication challenges/credentials (fixed in Jetty 9.4.63, which is not published on Maven Central, and in Jetty 12.x).

- **Exposure in Boot 2.7:** Spring Boot does **not** configure Jetty container-managed `DIGEST` authentication. An application is exposed only if it explicitly attaches `org.eclipse.jetty.security.authentication.DigestAuthenticator` to a Jetty `ConstraintSecurityHandler` (for example via a `JettyServerCustomizer`) or deploys a `web.xml` declaring `<auth-method>DIGEST</auth-method>`.
- **Controls:**
  1. Prefer Tomcat (Boot's default embedded container, Option 1).
  2. If you stay on Jetty 9.4.58, do not enable container-managed HTTP `DIGEST` authentication; handle authentication in Spring Security over TLS (HTTP Basic, OAuth2/OIDC, or form/session authentication).

## Detection

- `mvn dependency:tree -Dincludes=org.eclipse.jetty` shows 9.4.58. If it is empty, the application is not exposed. For CVE-2026-5795 check `org.eclipse.jetty:jetty-jaspi`; for CVE-2026-10050 check `org.eclipse.jetty:jetty-security` and verify no `DigestAuthenticator` or `<auth-method>DIGEST</auth-method>` configuration exists.
- Scanners keep reporting these CVEs on 9.4.58; that is expected.
