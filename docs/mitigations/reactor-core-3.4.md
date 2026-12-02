<!-- Copyright 2026 the ltsboot contributors. SPDX-License-Identifier: Apache-2.0 -->
# Mitigation: Reactor Core 3.4.41 (CVE-2026-47857)

- **Status:** approved by the maintainer on 2026-11-27 (ADR-016 §3)
- **Applies to:** `io.projectreactor:reactor-core` 3.4.41, managed through `reactor-bom` 2020.0.47 by Boot 2.7.18 / `lts-dependencies` 2.7.18.1
- **Decision record:** ADR-016 §3, `state/triage/T-6.1.4-bom-sweep-report.md` §4.3

## Why there is no default fix

`reactor-core` 3.4.41 is the last OSS release on the Reactor 2020.0 train supported by Boot 2.7 and Framework 5.3.
The public OSS fix (`reactor/reactor-core@9fdb2cf7108d`) ships in Reactor Core 3.8.7 (Reactor 2025.0 train), which is incompatible with Boot 2.7.

> **CVE-2026-47863 (`Flux.bufferTimeout` with `fairBackpressure`) is NOT applicable to Reactor Core 3.4.41.**
> Verified in `reactor-core` 3.4.41 (`Flux.java:3057-3121`): `Flux.bufferTimeout` has only 4 overloads and none accept `boolean fairBackpressure` (that overload was introduced in Reactor Core 3.5.7).

## Is your application exposed?

In `reactor-core` 3.4.41, `Flux.java:9986, 10048` expose `Flux.windowTimeout(..., boolean fairBackpressure)`; the standard overloads (`lines 9955, 10016`) default `fairBackpressure` to `false`.

When `fairBackpressure` is explicitly set to `true`, `FluxWindowTimeout.java:72-73` uses `WindowTimeoutWithBackpressureSubscriber`, which packs 20-bit `ACTIVE_WINDOW_INDEX_MASK` and `NEXT_WINDOW_INDEX_MASK` counters into a `volatile long state` (`lines 125-131`, wrap helpers at `lines 725-739`).
At `FluxWindowTimeout.java:419`, the subscriber checks `if (nextWindowIndex > activeWindowIndex && ...)`. After `1,048,575` (`2^20 - 1`) windows on a single subscription, `nextWindowIndex` wraps to `0`, making `0 > 1_048_575` evaluate to `false` and hanging the stream permanently without signalling an error.

- **Not exposed by default:** requires explicitly calling a `Flux.windowTimeout` overload with `fairBackpressure = true` on a long-lived stream that opens at least `2^20` windows.

## Controls

1. Audit all `windowTimeout` call sites and do **not** pass `fairBackpressure = true` on long-lived streams.
2. Prefer the default `Flux.windowTimeout(maxSize, maxTime)` (`fairBackpressure = false`) or `Flux.bufferTimeout(maxSize, maxTime)`.
3. If `fairBackpressure = true` cannot be removed from a long-lived pipeline, periodically recycle the subscription well before `1,048,575` windows are created (for example via `take(...)` + `repeat()`).

## Detection

- Search application code for opt-in usage: `grep -rn "windowTimeout" src`.
- `mvn dependency:tree -Dincludes=io.projectreactor:reactor-core` shows 3.4.41; scanners keep reporting `CVE-2026-47857`. That is expected.
