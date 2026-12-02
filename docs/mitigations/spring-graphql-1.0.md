<!-- Copyright 2026 the ltsboot contributors. SPDX-License-Identifier: Apache-2.0 -->
# Mitigation: Spring for GraphQL 1.0.6 (CVE-2026-41856, CVE-2026-41700, CVE-2026-59286, CVE-2026-59288)

- **Status:** accepted by the maintainer on 2026-11-22 (ADR-013) and updated 2026-11-27 (ADR-016 §4). For CVE-2026-41700 and CVE-2026-59286/CVE-2026-59288 the fixes are Boot fork adaptations in `boot27-lts` `2.7.18.1` (no `spring-graphql` fork); the documented controls below apply as **interim** guidance until `2.7.18.1` is deployed and as defense-in-depth thereafter.
- **Applies to:** `org.springframework.graphql:spring-graphql` 1.0.6, as managed by Boot 2.7.18 (`spring-boot-starter-graphql`)
- **Decision records:** `state/triage/t61-dependency-fork-2026-11-22.md` §6, `docs/decisions/ADR-016-bom-sweep-decisions.md` §4

## Why there is no default fix

The fixes ship in Spring for GraphQL 1.4.6+/2.0.4+ (CVE-2026-41856, CVE-2026-41700) and 1.4.7/2.0.5+/2.0.6 (CVE-2026-59286, CVE-2026-59288), which are built on Framework 6. The 1.0.x fixes (1.0.7, 1.0.8) are commercial only.

## CVE-2026-41856: security annotations ignored in controller hierarchies

You are exposed only if all of these are true:

- Spring Security is on the classpath and you use `@EnableMethodSecurity`.
- Your `@Controller` data fetchers are declared in a type hierarchy, typically generic interfaces.

Controls:

- Declare `@PreAuthorize`/`@Secured` and `@Argument` on the **concrete** controller methods, not only on an interface or a generic superclass.
- Avoid generic handler interfaces for secured controllers, or enforce authorization again in the service layer that the controller calls.
- Add a test per secured field that asserts the denied response for an unauthorised user.

## CVE-2026-41700: cross-site WebSocket hijacking

You are exposed only if `spring.graphql.websocket.path` is set **and** the WebSocket handshake is authenticated with a session cookie.

- If you do not need subscriptions over WebSocket, do not set `spring.graphql.websocket.path`.
- Prefer token authentication in the `connection_init` payload over cookies.
- Otherwise, reject cross-origin upgrade requests. On Spring MVC:

  ```java
  @Bean
  FilterRegistrationBean<OncePerRequestFilter> graphQlWebSocketOriginCheck(
          @Value("${spring.graphql.websocket.path}") String path) {
      OncePerRequestFilter filter = new OncePerRequestFilter() {
          @Override
          protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response,
                  FilterChain chain) throws ServletException, IOException {
              if ("websocket".equalsIgnoreCase(request.getHeader("Upgrade"))
                      && CorsUtils.isCorsRequest(request)) { // Origin differs from scheme/host/port
                  response.sendError(HttpServletResponse.SC_FORBIDDEN);
                  return;
              }
              chain.doFilter(request, response);
          }
      };
      FilterRegistrationBean<OncePerRequestFilter> registration = new FilterRegistrationBean<>(filter);
      registration.addUrlPatterns(path);
      return registration;
  }
  ```

  On WebFlux, use a `WebFilter` with `org.springframework.web.cors.reactive.CorsUtils.isCorsRequest(exchange.getRequest())` on the same path.
  If some cross-origin clients are legitimate, compare the `Origin` header against an allow-list instead of rejecting all of them.
  Behind a reverse proxy, enable `server.forward-headers-strategy` so that the same-origin check sees the public host.

## CVE-2026-59286 and CVE-2026-59288: GraphiQL untrusted CDN assets and cross-origin URL hijacking

You are exposed only if `spring.graphql.graphiql.enabled=true` is explicitly set (it defaults to `false` in Spring Boot 2.7).

- **Fixed in `boot27-lts` `2.7.18.1` (ADR-016 §4):** `GraphQlWebMvcAutoConfiguration` and `GraphQlWebFluxAutoConfiguration` pass a bundled hardened `ClassPathResource` (`org/springframework/boot/autoconfigure/graphql/graphiql/index.html`) to `GraphiQlHandler(path, wsPath, Resource)` with version-pinned `esm.sh` assets, verified SHA-384 Subresource Integrity (`integrity` + `crossorigin="anonymous"` and importmap `integrity`), client-side same-origin checks (`new URL(...)` enforcing `url.origin === location.origin` and `subscriptionUrl.origin === wsOrigin`), and server-side HTTP 400 rejection of non-relative / cross-origin `path` and `wsPath` query parameters.
- **Recommended production control (interim and defense-in-depth):**
  - Keep `spring.graphql.graphiql.enabled=false` (the default) in production; do not expose the GraphiQL developer UI publicly.
  - If an interactive GraphQL IDE is required in a non-production or authenticated internal environment prior to upgrading to `boot27-lts` `2.7.18.1`, disable the built-in GraphiQL endpoint and serve a self-hosted GraphiQL build with pinned assets.
  - If your application instantiates `GraphiQlHandler` directly instead of using Spring Boot auto-configuration, pass a custom hardened HTML `Resource` to the 3-argument constructor and validate `path`/`wsPath`.

## Detection

- `spring.graphql.websocket.path` in your configuration means the WebSocket transport is on.
- `spring.graphql.graphiql.enabled=true` in your configuration means the built-in GraphiQL endpoint is on.
- Scanners keep reporting these CVEs on `spring-graphql` 1.0.6 because the artifact version is unchanged and the fixes live in `boot27-lts` `2.7.18.1`. That is expected.
