<!-- Copyright 2026 the ltsboot contributors. SPDX-License-Identifier: Apache-2.0 -->
# Mitigation: Spring Batch 4.3.10 (CVE-2026-47881, CVE-2026-47878)

- **Status:** approved by the maintainer on 2026-11-27 (ADR-016 §3)
- **Applies to:** `org.springframework.batch:spring-batch-core` and `spring-batch-infrastructure` 4.3.10, as managed by Boot 2.7.18 / `lts-dependencies` 2.7.18.1 (`spring-boot-starter-batch`)
- **Decision record:** ADR-016 §3, `state/triage/T-6.1.4-bom-sweep-report.md` §4.3

## Why there is no default fix

Spring Batch 4.3.10 is the final OSS 4.3.x release on Maven Central compatible with Spring Framework 5.3 and Java 8.
Public OSS fixes ship only in Spring Batch 6.0.5 (Framework 7 / Java 17+).
**Neither applicable CVE is exposed in Spring Batch 4.3.10 / Boot 2.7.18 defaults.**

> **CVE-2026-47875 (CRITICAL 9.8) is NOT applicable to Spring Batch 4.3.10.**
> Verified in `spring-batch-core` 4.3.10 (`Jackson2ExecutionContextStringSerializer.java:164-202`): `JobParameterDeserializer` switches exclusively on the closed 4-value enum `JobParameter.ParameterType.valueOf(type)` (`STRING`, `DATE`, `LONG`, `DOUBLE`) and never calls `Class.forName(type)` or `objectMapper.convertValue(value, parameterType)`. The generic `JobParameter<T>` dynamic class-loading path fixed by upstream commit `8c5305c0fe98` was introduced in Spring Batch 5.0. All other polymorphic types in 4.3.10 are strictly gated by `TrustedTypeResolverBuilder` (`:224-248`) and `TrustedTypeIdResolver.typeFromId` (`:337-357`).

---

## CVE-2026-47881: `FlatFileItemReader` unbounded multi-line record concatenation DoS (High, CVSS 7.5)

### Is your application exposed?

In `spring-batch-infrastructure` 4.3.10, `FlatFileItemReader.java:294-320` (`applyRecordSeparatorPolicy()`) appends continuation lines with `record = recordSeparatorPolicy.preProcess(record) + line` (`:315`) in an unbounded loop, causing O(N^2) string copying and unbounded heap growth on malformed multi-line input (for example, an unclosed quote).

- **Not exposed by default:** `FlatFileItemReader.java:56` defaults to `SimpleRecordSeparatorPolicy` (`SimpleRecordSeparatorPolicy.java:35-37`), whose `isEndOfRecord()` always returns `true`.
- Only applications that explicitly configure a multi-line `RecordSeparatorPolicy` (such as `DefaultRecordSeparatorPolicy` or `JsonRecordSeparatorPolicy`) and process untrusted input files are exposed.

### Controls

1. Keep `SimpleRecordSeparatorPolicy` for single-line flat files.
2. When a multi-line `RecordSeparatorPolicy` is required on untrusted files, wrap the policy to enforce maximum lines and characters per logical record and fail fast with `FlatFileParseException`:

```java
public final class BoundedRecordSeparatorPolicy implements RecordSeparatorPolicy {
    private final RecordSeparatorPolicy delegate;
    private final int maxChars;

    public BoundedRecordSeparatorPolicy(RecordSeparatorPolicy delegate, int maxChars) {
        this.delegate = delegate;
        this.maxChars = maxChars;
    }

    @Override
    public boolean isEndOfRecord(String record) {
        if (record != null && record.length() > maxChars) {
            throw new FlatFileParseException("Logical record exceeds maximum length of " + maxChars, record);
        }
        return delegate.isEndOfRecord(record);
    }

    @Override
    public String postProcess(String record) {
        return delegate.postProcess(record);
    }

    @Override
    public String preProcess(String record) {
        if (record != null && record.length() > maxChars) {
            throw new FlatFileParseException("Logical record exceeds maximum length of " + maxChars, record);
        }
        return delegate.preProcess(record);
    }
}
```

3. Enforce maximum input file sizes before launching batch jobs on externally supplied files.

---

## CVE-2026-47878: `DefaultExecutionContextSerializer` unsafe Java deserialization (High, CVSS 7.3)

### Is your application exposed?

In `spring-batch-core` 4.3.10, `DefaultExecutionContextSerializer.java:42-43, 79-81` delegates to Spring's `DefaultDeserializer` (raw `ObjectInputStream.readObject()` with no `ObjectInputFilter`).

- **Not exposed by default in 4.3.10 (unlike Spring Batch 5.x/6.x):** Boot 2.7.18 `BasicBatchConfigurer.java:111-118, 127-136` uses `JobRepositoryFactoryBean` and `JobExplorerFactoryBean`, and **both default to `Jackson2ExecutionContextStringSerializer`** (`JobRepositoryFactoryBean.java:193-197`, `JobExplorerFactoryBean.java:130-132`), **not** `DefaultExecutionContextSerializer`.
- Exposure requires both (a) explicitly configuring `DefaultExecutionContextSerializer` and (b) an attacker able to write to the `BATCH_JOB_EXECUTION_CONTEXT` or `BATCH_STEP_EXECUTION_CONTEXT` database tables.

### Controls

1. Keep the 4.3.10 default `Jackson2ExecutionContextStringSerializer` — do not wire `DefaultExecutionContextSerializer`.
2. Restrict database write privileges on `BATCH_*` metadata tables to the batch service account only.
3. If legacy binary execution contexts force temporary use of `DefaultExecutionContextSerializer`, configure a JVM-wide JEP 290 `-Djdk.serialFilter` allow-list (or wrap the serializer with an `ObjectInputFilter`) and migrate stored contexts to JSON.

---

## Detection

- Search application code for non-default wiring:
  `grep -rnE "DefaultRecordSeparatorPolicy|JsonRecordSeparatorPolicy|setRecordSeparatorPolicy|DefaultExecutionContextSerializer" src`
- `mvn dependency:tree -Dincludes=org.springframework.batch` shows 4.3.10; scanners keep reporting these CVEs (and may also flag `CVE-2026-47875`, which is not applicable to 4.3.10). That is expected.
