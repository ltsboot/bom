<!-- Copyright 2026 the ltsboot contributors. SPDX-License-Identifier: Apache-2.0 -->
# Mitigation: Spring Security Crypto 5.7.x (`AesBytesEncryptor` with a null IV)

- **Status:** accepted by the maintainer on 2026-11-22 (ADR-013)
- **Applies to:** `org.springframework.security:spring-security-crypto` as managed by `lts-dependencies` 2.7.18.1 (`spring-security.version` 5.7.14, see `repos/lts-bom/lts-dependencies/pom.xml`)
- **Decision record:** ADR-013 §7, T-3.8.3

## Why there is no default fix

Upstream did not change the behaviour: doing so would break decryption of existing data. The public commit
`0123ae098150c6dd82c9ea19fb09c2e53373a430` ("Deprecate AesBytesEncryptor", 2026-06-03, github.com/spring-projects/spring-security)
only deprecates the class and adds `AesCbcBytesEncryptor` and `AesGcmBytesEncryptor`. Confirmed at tag 5.7.14:
the two-argument `AesBytesEncryptor` constructor uses CBC with `NULL_IV_GENERATOR`, and `Encryptors.queryableText()` uses it
on purpose (deterministic output). `Encryptors.stronger()` and `Encryptors.standard()` pass `KeyGenerators.secureRandom(16)`
and are not affected. Porting the two new classes is optional additive API, not done now.

| CVE | Severity | Precondition / exposure in a Boot 2.7 app | Control | How to verify |
|---|---|---|---|---|
| CVE-2026-47842 | not rated in the triage | Applies only if code calls `new AesBytesEncryptor(password, salt)` or `Encryptors.queryableText(...)`, or builds CBC with a null IV generator. Equal plaintexts then give equal ciphertexts and leak patterns | Do not use those for confidential data. Use `Encryptors.stronger(password, salt)` (AES-GCM) or `Encryptors.standard(password, salt)`. Keep `queryableText` only for values that must be searchable and are not secret. Re-encrypt stored data when migrating | `grep -rnE "queryableText\|new AesBytesEncryptor\(" src` finds no use on confidential data. Encrypting the same value twice gives different ciphertexts |

## Detection

- `mvn dependency:tree -Dincludes=org.springframework.security:spring-security-crypto`. Scanners keep reporting the CVE on 5.7.14 (expected).
