<!-- Copyright 2026 the ltsboot contributors. SPDX-License-Identifier: Apache-2.0 -->
# Mitigation: Spring Web 5.3.39.x — HTTP Invoker Remoting (CVE-2016-1000027)

- **Status:** accepted by the maintainer 2026-12-02 (2026-12-02, T-3.8.4 / 2.7.18.1 partial release)
- **Applies to:** `org.springframework:spring-web` 5.3.39 / `framework53-lts` 5.3.39.x (`org.springframework.remoting.httpinvoker`)
- **Related spec / record:** `docs/specs/CVE-2016-1000027.md`, `state/triage/batch-a-spring.json`

## Why there is no default fix

`HttpInvokerServiceExporter` and `AbstractHttpInvokerRequestExecutor` rely on Java object serialization (`ObjectInputStream.readObject()`) as their wire protocol. Upstream Spring Framework deprecated HTTP Invoker remoting in 5.3.0 and resolved `CVE-2016-1000027` only by removing the `org.springframework.remoting.httpinvoker` classes in Spring Framework 6.0.0. Removing those public classes in `framework53-lts` `5.3.39.x` would break binary and source compatibility for the 2.7 / 5.3 line, so `CVE-2016-1000027` is handled as a documented mitigation.

## CVE-2016-1000027: unsafe Java deserialization in `HttpInvokerServiceExporter`

### Is your application exposed?

- **Default Spring Boot applications are not exposed.** Spring Boot 2.7 does not auto-configure `HttpInvokerServiceExporter` or any Java-serialization remoting endpoint.
- **You are exposed** only if your application explicitly registers and exposes an `HttpInvokerServiceExporter` (or `SimpleHttpInvokerServiceExporter` / `RmiServiceExporter`) on an HTTP endpoint reachable by untrusted callers, or uses `HttpInvokerProxyFactoryBean` / `AbstractHttpInvokerRequestExecutor` against an untrusted server.

### Controls

1. **Do not expose `HttpInvokerServiceExporter` (or related Java-serialization remoting exporters) to untrusted callers.** Replace HTTP Invoker endpoints with JSON/REST, gRPC, or another protocol that does not deserialize arbitrary Java object graphs.
2. **If a legacy internal HTTP Invoker endpoint cannot be removed immediately:**
   - Restrict access with network segmentation and strong mutual authentication (mTLS or authenticated internal-only ingress) so untrusted callers cannot reach the endpoint.
   - Enforce a JVM-wide JEP 290 serialization filter allow-listing only the required DTO and Spring remoting classes and rejecting everything else (adjust packages and limits to your payload types):
     ```text
     -Djdk.serialFilter=maxdepth=20;maxarray=1000;maxbytes=1048576;org.springframework.remoting.support.*;com.example.remoting.dto.*;java.lang.*;java.util.*;!*
     ```
   - Or subclass `HttpInvokerServiceExporter` and override `createObjectInputStream(InputStream)` to return an `ObjectInputStream` whose `resolveClass(ObjectStreamClass)` enforces an explicit class allow-list before calling `super.resolveClass(desc)`.

## Detection

- Search application sources and XML/Spring configurations for HTTP Invoker or Java-serialization remoting classes:
  ```sh
  grep -rnE "HttpInvokerServiceExporter|SimpleHttpInvokerServiceExporter|HttpInvokerProxyFactoryBean|AbstractHttpInvokerRequestExecutor|RmiServiceExporter" src
  ```
- Scanners keep reporting `CVE-2016-1000027` against `spring-web` `5.3.39.x` because the deprecated classes remain present for compatibility. That is expected.
