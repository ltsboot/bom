<!-- Copyright 2026 the ltsboot contributors. SPDX-License-Identifier: Apache-2.0 -->
# Mitigation: Spring Retry 1.3.4 (CVE-2026-41710)

- **Status:** accepted by the maintainer on 2026-11-22 (ADR-013)
- **Applies to:** `org.springframework.retry:spring-retry` 1.3.4, as managed by Boot 2.7.18
- **Decision record:** `state/triage/t61-dependency-fork-2026-11-22.md` §9

## Why there is no default fix

The fix (LRU eviction and separate caches) ships in Spring Retry 2.0.13, which needs Java 17. 1.3.4 is the last 1.x release.

## Is your application exposed?

Only **stateful** retry is affected: `@Retryable(stateful = true)`, `@CircuitBreaker`, or a `RetryTemplate` used with a `RetryState`.
The state is kept in an application-wide `MapRetryContextCache` with a capacity of 4096. Once an attacker fills it with distinct keys, for example
one key per request parameter value, every later stateful retry and circuit breaker fails with `RetryCacheCapacityExceededException`.
Stateless `@Retryable` (the default) is not affected.

## Controls

- Key stateful retry and circuit breakers on a **bounded** value, such as the operation name or the downstream service, not on raw request data.
  For `@CircuitBreaker`, keep the default key or set a fixed `label`.
- If keys must come from data, give each use case its own `RetryTemplate` with a dedicated cache sized for the legitimate key space:

  ```java
  RetryTemplate template = new RetryTemplate();
  template.setRetryContextCache(new MapRetryContextCache(10_000));
  ```
  Also validate the key against what the application knows, for example an existing order id.
- Monitor `RetryCacheCapacityExceededException` in the logs.

## Detection

- Search for `stateful = true`, `@CircuitBreaker` and `RetryState` in your code.
- Scanners keep reporting this CVE on 1.3.4. That is expected.
