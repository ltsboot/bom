<!-- Copyright 2026 the ltsboot contributors. SPDX-License-Identifier: Apache-2.0 -->
# Mitigation: Micrometer 1.9.17 (CVE-2026-40984, CVE-2026-59295, CVE-2026-59296)

- **Status:** accepted by the maintainer on 2026-11-22 (ADR-013); extended on 2026-11-27 (ADR-016 §3). For `CVE-2026-40984`, the Boot fork adaptation normalises the HTTP method tag for Jersey server metrics (ADR-013 §5) and the `MeterFilter` below covers direct Micrometer API usage; for `CVE-2026-59295` and `CVE-2026-59296`, these controls are the approved permanent mitigation.
- **Applies to:** `io.micrometer:micrometer-core` 1.9.17 and `io.micrometer:micrometer-registry-statsd` 1.9.17, as managed by Boot 2.7.18 / `lts-dependencies` 2.7.18.1
- **Decision record:** ADR-013 §5, `state/triage/t61-dependency-fork-2026-11-22.md` §3; ADR-016 §3, `state/triage/T-6.1.4-bom-sweep-report.md` §4.3

## Why there is no default fix

Micrometer 1.9.17 is the last OSS 1.9.x release on Maven Central. Public OSS fixes for these advisories ship only in Micrometer 1.15.12 / 1.16.6 (`CVE-2026-40984`) and 1.16.7 / 1.17.1 (`CVE-2026-59295`, `CVE-2026-59296`).
Micrometer registries are released in lockstep with `micrometer-core`, so a newer core cannot be mixed with the 1.9 registries that Boot 2.7 uses, and a Micrometer 1.9 fork is rejected (ADR-013).

> **Not applicable in 1.9.17:** `CVE-2026-40983` (gRPC server Observation cardinality DoS) does **not** affect Micrometer 1.9.17. The Micrometer Observation API (`ObservationRegistry`, `DefaultGrpcServerObservationConvention`, `ObservationGrpcServerInterceptor`) was introduced in Micrometer 1.10.0; the legacy 1.9.17 gRPC binder (`AbstractMetricCollectingInterceptor`, `MetricCollectingServerInterceptor`) tags only `service`, `method`, `methodType`, and `statusCode`.

---

## CVE-2026-40984: HTTP server instrumentation method-tag cardinality DoS

### Is your application exposed?

Requests with arbitrary method tokens (for example `FOO123`) can create one new timer per distinct method, which exhausts memory.

- **Spring MVC and WebFlux metrics (`http.server.requests`) are not affected.** Boot 2.7 builds the `method` tag itself and maps unknown methods to `UNKNOWN`.
- **Jersey** (`spring-boot-starter-jersey` with Actuator) **is affected** on stock Boot 2.7.18 (covered by the `boot27-lts` adaptation, ADR-013 §5). Boot uses Micrometer's `DefaultJerseyTagsProvider`, which copies the raw method.
- Your own code is affected if it uses `HttpRequestTags`, `DefaultHttpServletRequestTagsProvider` or `JerseyTags` from `micrometer-core`.

### Control: normalise the method tag

Add a `MeterFilter` bean. Boot applies every `MeterFilter` bean to all registries.

```java
@Bean
MeterFilter standardHttpMethodTag() {
    Set<String> standard = new HashSet<>(Arrays.asList(
            "GET", "HEAD", "POST", "PUT", "DELETE", "CONNECT", "OPTIONS", "TRACE", "PATCH"));
    return new MeterFilter() {
        @Override
        public Meter.Id map(Meter.Id id) {
            String method = id.getTag("method");
            if (!"http.server.requests".equals(id.getName()) || method == null
                    || standard.contains(method) || "UNKNOWN".equals(method)) {
                return id;
            }
            List<Tag> tags = new ArrayList<>();
            for (Tag tag : id.getTagsAsIterable()) {
                tags.add("method".equals(tag.getKey()) ? Tag.of("method", "UNKNOWN") : tag);
            }
            return id.replaceTags(tags);
        }
    };
}
```

If you changed `management.metrics.web.server.request.metric-name`, use that name instead of `http.server.requests`.
A reverse proxy that rejects non-standard methods is an extra control.

---

## CVE-2026-59295: Apache `HttpAsyncClient` `MicrometerHttpClientInterceptor` heap leak (Medium, CVSS 5.9)

### Is your application exposed?

In `micrometer-core` 1.9.17, `io.micrometer.core.instrument.binder.httpcomponents.MicrometerHttpClientInterceptor` (`lines 55-80`) stores each in-flight `Timer.ResourceSample` in a `ConcurrentHashMap<HttpContext, Timer.ResourceSample>` (`line 55`) inside `requestInterceptor` (`line 70`) and removes it only in `responseInterceptor` (`line 75`).
When a request fails before receiving an HTTP response (connection timeout, connection reset, DNS failure), `responseInterceptor` never runs, leaking map entries until `OutOfMemoryError`. (`hc5` classes do not exist in 1.9.17.)

- **Boot 2.7 auto-configuration is not affected.** Boot never instantiates or references `MicrometerHttpClientInterceptor`. Spring `RestTemplate` (`MetricsClientHttpRequestInterceptor`) and `WebClient` (`MetricsWebClientFilterFunction`) use Boot's own unaffected interceptors.
- Only applications that explicitly wire `MicrometerHttpClientInterceptor` onto an Apache `HttpAsyncClient` 4.x are exposed.

### Controls

1. Prefer Boot-instrumented `WebClient` or `RestTemplate` instead of manually wiring `MicrometerHttpClientInterceptor`.
2. If you must instrument Apache `HttpAsyncClient` 4.x directly, replace `MicrometerHttpClientInterceptor` with a custom `HttpRequestInterceptor`/`HttpResponseInterceptor` pair that stores `Timer.ResourceSample` in the per-request `HttpContext` attributes (`context.setAttribute("micrometer.timerSample", sample)` / `context.removeAttribute("micrometer.timerSample")`), matching upstream commit `1ceb131347a6`, so GC reclaims the sample when a failed request ends.

---

## CVE-2026-59296: StatsD (`DATADOG`/`ETSY`) and `LoggingMeterRegistry` line/log injection (Medium, CVSS 5.9)

### Is your application exposed?

In Micrometer 1.9.17:
- `DatadogStatsdLineBuilder.java:147-156` (`sanitizeName` / `sanitizeTagValue`) and `EtsyStatsdLineBuilder.java:71-74` (`etsyName`) in `micrometer-registry-statsd` replace only `:`, leaving `\r` and `\n` unescaped.
- `LoggingMeterRegistry.java:187-189` (`Printer.id()`) in `micrometer-core` emits `meterIdPrinter.apply(meter)` without stripping `\r` or `\n`.

In Boot 2.7, `StatsdProperties.java:45` defaults to `StatsdFlavor.DATADOG` whenever `micrometer-registry-statsd` is on the classpath; `LoggingMeterRegistry` is manual opt-in. Exploitation requires application code to pass untrusted, unvalidated user input into metric names, tag keys, or tag values.

### Controls

1. Never pass raw untrusted user input into metric names, tag keys, or tag values (which also risks unbounded cardinality).
2. As defence-in-depth for applications using `StatsdMeterRegistry` (`DATADOG` / `ETSY`) or `LoggingMeterRegistry`, register a global `MeterFilter` bean (automatically applied to all registries by Boot) that replaces `\r` and `\n` with `_` (matching upstream commit `21095149cbb8`):

```java
@Bean
MeterFilter sanitizeMetricLineTerminators() {
    return new MeterFilter() {
        @Override
        public Meter.Id map(Meter.Id id) {
            String name = sanitize(id.getName());
            List<Tag> tags = new ArrayList<>();
            boolean changed = !name.equals(id.getName());
            for (Tag tag : id.getTagsAsIterable()) {
                String k = sanitize(tag.getKey());
                String v = sanitize(tag.getValue());
                if (!k.equals(tag.getKey()) || !v.equals(tag.getValue())) {
                    changed = true;
                }
                tags.add(Tag.of(k, v));
            }
            return changed ? id.withName(name).replaceTags(tags) : id;
        }

        private String sanitize(String s) {
            return s.replace('\r', '_').replace('\n', '_');
        }
    };
}
```

---

## Detection

- `GET /actuator/metrics/http.server.requests` shows the `method` tag values (`CVE-2026-40984`). Any value outside the standard list means you are exposed.
- Audit code with `grep -rnE "MicrometerHttpClientInterceptor|LoggingMeterRegistry|StatsdMeterRegistry" src` and check `mvn dependency:tree -Dincludes=io.micrometer`.
- Scanners keep reporting `CVE-2026-40984`, `CVE-2026-59295`, and `CVE-2026-59296` on Micrometer 1.9.17. That is expected.
