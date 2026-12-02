<!-- Copyright 2026 the ltsboot contributors. SPDX-License-Identifier: Apache-2.0 -->
# Mitigation: Spring Boot 2.7.18.x — Jersey Actuator Health Endpoint (CVE-2026-59378)

- **Status:** accepted by the maintainer 2026-12-02 (updated 2026-12-02 with completed 2026-11-28 Docker probe verdict from `docs/specs/CVE-2026-59378.md`; T-6.1.9)
- **Applies to:** `org.springframework.boot:spring-boot-actuator-autoconfigure` 2.7.18 / `boot27-lts` 2.7.18.x (only applications combining `spring-boot-starter-jersey`, `spring-boot-starter-actuator`, and `spring-boot-starter-security`)
- **Triage / probe record:** `state/triage/t618-part-b.json`; completed Docker probe evidence in `docs/specs/CVE-2026-59378.md`

## CVE-2026-59378: authentication bypass under Actuator health endpoints on Jersey

Although the upstream advisory (`https://spring.io/security/cve-2026-59378`, HIGH, CVSS 8.2: *"Authentication Bypass under Actuator Health Endpoints on Jersey"*) lists Spring Boot `3.0.0+` only, a Docker integration probe on `boot27-lts` `2.7.18.1` (`docs/specs/CVE-2026-59378.md`) **confirmed** that the same default matcher pattern is reachable on 2.7:

- `ManagementWebSecurityAutoConfiguration.java:55-64` (`@ConditionalOnDefaultWebSecurity`) configures `permitAll()` for `EndpointRequest.to(HealthEndpoint.class)`.
- `EndpointRequest.java:259-264` builds servlet matchers using `path + "/**"`, matching `/health/**` when `management.endpoints.web.base-path=/` (or `/actuator/health/**` under the default base path, or `<application-path>/health/**` when `spring.jersey.application-path` is set).
- Because Jersey Actuator endpoints share the same `ResourceConfig` as application JAX-RS resources, a custom `@Path` resource mapped under the health sub-path takes literal-path precedence over the Actuator catch-all and passes Spring Security's `permitAll()` rule unauthenticated.
- *(The Boot 3.x `additional-path` vector does **not** exist in 2.7.18 — verified in the probe; there is no `EndpointRequest.toAdditionalPaths`, consistent with `CVE-2026-22731`.)*

Because `EndpointRequest.to(HealthEndpoint.class)` intentionally uses `/**` so Actuator health groups and component probes (`/health/liveness`, `/health/readiness`, `/health/<component>`) work out of the box — and no public upstream OSS patch removes that `GET` wildcard matcher — this CVE is handled as a documented configuration mitigation.

## Is your application exposed?

You are exposed only if **all** of the following apply:

1. Your application uses **Jersey** (`spring-boot-starter-jersey`) with **Spring Boot Actuator** and **Spring Security**.
2. You rely on Spring Boot's default `ManagementWebSecurityAutoConfiguration` (no custom `SecurityFilterChain` bean) — or your own `SecurityFilterChain` calls `permitAll()` on `EndpointRequest.to(HealthEndpoint.class)`.
3. A JAX-RS `@Path` resource is mapped under the actuator health path (`/actuator/health/...` by default, or `/health/...` when `management.endpoints.web.base-path=/`).

Spring MVC and WebFlux applications are **not** affected by this Jersey-specific advisory.

## Controls

1. **Do not configure `management.endpoints.web.base-path=/` with Jersey.** Keep the default `/actuator` base path, or move actuator endpoints onto an internal management port (`management.server.port=8081`) that is not exposed to untrusted clients.
2. **Never map a JAX-RS `@Path` resource under the health endpoint path or its health group paths** (for example, do not declare `@Path("/health/...")` when `base-path=/`, or `@Path("/actuator/health/...")` under the default base path).
3. **Define an explicit `SecurityFilterChain` bean** (replacing `ManagementWebSecurityAutoConfiguration`) that permits only `GET` requests on the exact health paths you expose and requires authentication for everything else:

   ```java
   @Bean
   SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
       http
           .authorizeHttpRequests(auth -> auth
               .antMatchers(HttpMethod.GET,
                       "/actuator/health",
                       "/actuator/health/liveness",
                       "/actuator/health/readiness").permitAll()
               .anyRequest().authenticated()
           )
           .httpBasic(Customizer.withDefaults());
       return http.build();
   }
   ```
   Adjust the paths if you use a custom `management.endpoints.web.base-path` or `management.endpoints.web.path-mapping.health`, and avoid broad `/**` wildcards in `permitAll()` rules that can overlap application JAX-RS resources.

## Detection

- Check whether `spring-boot-starter-jersey` is on the classpath (`mvn dependency:tree -Dincludes=org.springframework.boot:spring-boot-starter-jersey`).
- Search configuration files for `management.endpoints.web.base-path` and `management.endpoints.web.path-mapping`.
- Audit `@Path` annotations on JAX-RS resource classes for any overlap with the health path or health group paths, and verify an explicit `SecurityFilterChain` bean is registered.
- Scanners or compliance audits reviewing `CVE-2026-59378` on `boot27-lts` `2.7.18.x` should verify these controls when `spring-boot-starter-jersey` is used.
