<!-- Copyright 2026 the ltsboot contributors. SPDX-License-Identifier: Apache-2.0 -->
# Mitigation: reactor-netty 1.0.x (`reactor-bom.version` 2020.0.47)

- **Status:** accepted by the maintainer on 2026-11-22 (ADR-013); extended on 2026-11-27 (ADR-016 §3)
- **Applies to:** `io.projectreactor.netty:reactor-netty-http`, `reactor-netty-core`, and `reactor-netty-http-brave` 1.0.48, managed through `reactor-bom` 2020.0.47 by `lts-dependencies` 2.7.18.1 (see `repos/lts-bom/lts-dependencies/pom.xml`)
- **Decision record:** ADR-013 §8, T-3.8.3; ADR-016 §3, T-6.1.4 / T-6.1.6

## Why there is no default fix

`reactor-netty` 1.0.48 is the last OSS release on the Reactor 2020.0 train supported by Boot 2.7 and Framework 5.3.
Public OSS fixes for the advisories below ship only in Reactor Netty 1.2.x / 1.3.x (Reactor 2024.0 / 2025.0 trains, requiring newer Reactor Core and Netty lines incompatible with Boot 2.7).
Per ADR-013 §8 and ADR-016 §3, Reactor Netty 1.0.48 stays under documented mitigation rather than a dependency fork.

| CVE | Module | Severity | Precondition / exposure in a Boot 2.7 app | Control | How to verify |
|---|---|---|---|---|---|
| CVE-2025-22227 | `reactor-netty-http` | Medium | The HTTP client leaks credentials (`Authorization`, cookies, proxy credentials) on chained redirects. Needs an `HttpClient` explicitly configured to follow redirects. Spring `WebClient` with `ReactorClientHttpConnector` does not follow redirects by default | Do not call `HttpClient.followRedirect(true)` on clients that send credentials. If redirects are required, use `followRedirect(predicate, redirectRequestConsumer)` and drop sensitive headers on every hop, or handle 3xx in application code and re-issue the request to an allow-listed host | `grep -rn "followRedirect" src` shows no `followRedirect(true)` on authenticated clients. A test against a redirecting stub shows the second request carries no `Authorization` header |
| CVE-2026-41715 | `reactor-netty-http` | Medium (6.1) | Protocol-downgrade redirect (`https://host:port` → `http://host:port`) leaks `Authorization`, `Cookie`, and `Proxy-Authorization` in plaintext. `HttpClientConnect.java:578-593` strips headers only when `!toURI.equals(fromURI)`, and `UriEndpoint.java:102-111` compares only `getRemoteAddress()` while ignoring scheme. Requires explicit `HttpClient.followRedirect(...)` | Do not call `HttpClient.followRedirect(true)` on authenticated clients. If redirects are required, reject `https` → `http` downgrades in the `followRedirect` predicate (inspecting the `Location` header) and strip `Authorization`, `Cookie`, and `Proxy-Authorization` in the redirect consumer | Search for `followRedirect` across `src`; verify a test redirecting `https://` to `http://` on the same host does not follow or forwards no credential headers |
| CVE-2026-47848 | `reactor-netty-http` | Medium (6.1) | WebSocket handshake redirects (`WebsocketClientOperations.java:140`) leak `Authorization`, `Cookie`, and `Proxy-Authorization` across origins. In 1.0.48, `HttpClientConnect.java:568-575` returns early when `websocketClientSpec != null`, **before** cross-origin credential stripping (`lines 577-593`) and **before** `ch.redirectRequestConsumer(consumer)` (`line 603`). Requires explicit `followRedirect(...)` on a WebSocket `HttpClient` | Never enable `followRedirect` on `HttpClient` instances used for `.websocket()` (e.g. custom `ReactorNettyWebSocketClient`). **1.0.48 caveat:** `redirectRequestConsumer` is not invoked for WebSocket redirects, so a header-stripping consumer does **not** protect WebSocket handshakes — the `followRedirect` predicate itself must return `false` for cross-origin or scheme-downgrade redirects (or disable `followRedirect` completely) | Search for `websocket` combined with `followRedirect` in `src`; confirm WebSocket clients do not enable redirect following |
| CVE-2026-47845 | `reactor-netty-http` | Medium (5.3) | HAProxy PROXY protocol remote IP evaluation. `HAProxyMessageReader.java:58-64` calls `channel.attr(REMOTE_ADDRESS_FROM_PROXY_PROTOCOL).getAndSet(null)` (`line 60`), clearing the parsed client address on the first lookup; subsequent lookups fall back to the proxy's TCP peer address. `HttpServerConfig.java:214` defaults `proxyProtocolSupportType` to `OFF`; Boot 2.7 has no `proxyProtocol` wiring | Prefer `Forwarded` / `X-Forwarded-For` with `server.forward-headers-strategy` and trusted proxy filtering over HAProxy PROXY protocol on 1.0.48. If `HttpServer.proxyProtocol(ON\|AUTO)` is required, do not use `HttpServerRequest.remoteAddress()` for IP allow-listing or security decisions; enforce IP controls at HAProxy or the edge proxy | `grep -rn "proxyProtocol" src` returns no matches, or confirms `remoteAddress()` is never used for access control |
| CVE-2026-47874 | `reactor-netty-http` | Medium (5.3) | Unbounded memory consumption on HTTP/1.1 pipelined requests. `HttpTrafficHandler.java:181-190, 291-299` allocates `Queues.unbounded().get()` (`line 293`) without pausing socket reads when pipelined requests accumulate. Affects WebFlux / `spring-boot-starter-reactor-netty` HTTP/1.1 servers directly exposed to untrusted clients (Servlet servers Tomcat/Jetty/Undertow are unaffected) | Place a reverse proxy (nginx, Envoy, HAProxy, ALB) in front of Reactor Netty that terminates client HTTP/1.1 without upstream pipelining, or disable HTTP/1.1 keep-alive/pipelining via `HttpServer.maxKeepAliveRequests(1)` (or require HTTP/2) and configure tight idle timeouts | Verify edge proxy configuration does not pipeline upstream HTTP/1.1, or check `NettyServerCustomizer` sets `maxKeepAliveRequests(1)` |
| CVE-2026-47843 | `reactor-netty-core` | Low (3.7) | DNS resolver reuse across clients with distinct `hostsFileEntriesResolver` settings. `NameResolverProvider.java:446-497` omits `hostsFileEntriesResolver` (`line 559`) from `equals()` and `hashCode()`, causing `ClientTransportConfig.java:236-244` `RESOLVERS_CACHE` to collide and reuse the first client's `DnsAddressResolverGroup` | When multiple `HttpClient`/`TcpClient` instances require distinct `hostsFileEntriesResolver` settings, bypass `RESOLVERS_CACHE` by passing an explicit `AddressResolverGroup<?>` via `client.resolver(NameResolverProvider.builder().hostsFileEntriesResolver(...).build().newNameResolverGroup(loopResources, preferNative))` | `grep -rn "hostsFileEntriesResolver" src` confirms either at most one configuration or explicit `.resolver(...)` wiring |
| CVE-2026-47844 | `reactor-netty-http-brave` | Low (3.7 NVD / 5.3 Spring) | Cross-request exception leak in Brave server tracing. `TracingHttpServerDecorator.java:251-299` stores `volatile Throwable throwable` (`line 256`) on a shared `TracingMapHandle`, sets it in `doOnError`, and never clears it, passing stale exceptions into `DelegatingHttpResponse` (`line 275`) for subsequent or concurrent requests. Boot 2.7 does not include or auto-configure `reactor-netty-http-brave` | Do not use `ReactorNettyHttpTracing.decorateHttpServer(...)` from `reactor-netty-http-brave` 1.0.48; instrument Brave tracing at the Spring WebFlux `WebFilter` layer instead (the Spring Cloud Sleuth default) | Confirm `reactor-netty-http-brave` is absent from `mvn dependency:tree` and `grep -rn "ReactorNettyHttpTracing" src` returns no matches |

## Examples

Drop credentials on every hop and reject HTTPS-to-HTTP downgrades (`CVE-2025-22227`, `CVE-2026-41715`):

```java
HttpClient client = HttpClient.create().followRedirect(
        (request, response) -> {
            int code = response.status().code();
            if (code < 300 || code >= 400) {
                return false;
            }
            String location = response.responseHeaders().get("Location");
            boolean downgrade = request.scheme().equalsIgnoreCase("https")
                    && location != null && location.regionMatches(true, 0, "http://", 0, 7);
            return !downgrade;
        },
        redirectRequest -> redirectRequest.requestHeaders()
                .remove("Authorization")
                .remove("Cookie")
                .remove("Proxy-Authorization"));
```

Disable HTTP/1.1 pipelining/keep-alive on a directly exposed Reactor Netty server (`CVE-2026-47874`):

```java
@Bean
NettyServerCustomizer disableHttp1Pipelining() {
    return httpServer -> httpServer.maxKeepAliveRequests(1);
}
```

Bypass `RESOLVERS_CACHE` when distinct `hostsFileEntriesResolver` instances are required (`CVE-2026-47843`):

```java
NameResolverProvider provider = NameResolverProvider.builder()
        .hostsFileEntriesResolver(customResolver)
        .build();
HttpClient client = HttpClient.create()
        .resolver(provider.newNameResolverGroup(LoopResources.create("dns"), false));
```

## Detection

- `mvn dependency:tree -Dincludes=io.projectreactor.netty` shows `1.0.48`; scanners keep reporting these CVEs (expected).
- Audit application code with `grep -rnE "followRedirect|proxyProtocol|hostsFileEntriesResolver|ReactorNettyHttpTracing" src`.
