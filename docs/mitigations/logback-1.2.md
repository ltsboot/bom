<!-- Copyright 2026 the ltsboot contributors. SPDX-License-Identifier: Apache-2.0 -->
# Mitigation: Logback 1.2.x (`logback.version` 1.2.13)

- **Status:** accepted by the maintainer on 2026-11-22 (ADR-013)
- **Applies to:** `ch.qos.logback:logback-core` and `logback-classic` as managed by `lts-dependencies` 2.7.18.1 (`logback.version` 1.2.13, see `repos/lts-bom/lts-dependencies/pom.xml`)
- **Decision record:** ADR-013 §8, ADR-004, T-3.8.3

## Why there is no default fix

1.2.13 is the last 1.2.x release on Maven Central. The fixes exist only in 1.3.x and 1.5.x, which require SLF4J 2 and do
not work with stock Boot 2.7.18 (lts-bom README, "Logback 1.3/1.5 is evaluated, not offered"; build evidence
`state/build-logs/T-4.5-logback13-optin.log`). A logback 1.2.x fork was considered and not adopted: every CVE below needs
control of the logging configuration or a log-receiver socket, and a Boot application exposes neither by default.

## Controls

Two rules cover all six CVEs.

1. **Treat Logback configuration as code.** `logback.xml`, `logback-spring.xml`, any file named by `logging.config`,
   `LOGGING_CONFIG` or `-Dlogback.configurationFile` must be read-only for the service account and not writable by
   untrusted parties. Untrusted input must never set those properties or environment variables.
2. **Never run Logback's socket servers.** Boot does not start `SimpleSocketServer`, `SimpleSSLSocketServer` or a
   `ServerSocketReceiver`; do not add them.

| CVE | Severity | Precondition / exposure in a Boot 2.7 app | Control | How to verify |
|---|---|---|---|---|
| CVE-2024-12798 | Medium | Arbitrary code execution through `JaninoEventEvaluator` in a compromised configuration file or an injected environment variable. Needs Janino on the classpath | Rule 1. Do not add `org.codehaus.janino:janino` (Boot does not ship it); without it `JaninoEventEvaluator` cannot run | `mvn dependency:tree -Dincludes=org.codehaus.janino` is empty. Config files are not writable by the service user |
| CVE-2025-11226 | Medium | Arbitrary code execution in conditional configuration (`<if>`); needs Janino and Spring Framework on the classpath plus write access to the configuration or an injected environment variable | Rule 1. Do not add Janino, so `<if>` conditionals are unavailable | Same as CVE-2024-12798. `grep -r "<if " src/main/resources` finds nothing |
| CVE-2026-1225 | Medium | A compromised configuration file can instantiate classes already on the classpath (the instance is normally discarded) | Rule 1 | Config files are not writable by the service user; `LOGGING_CONFIG` is not derived from user input |
| CVE-2024-12801 | Medium | SSRF in `SaxEventRecorder` through a `DOCTYPE` in a compromised XML configuration file | Rule 1. Restrict outbound network egress of the service | Config files are not writable; egress policy reviewed |
| CVE-2026-10532 | Medium | `HardenedObjectInputStream` whitelist bypass for `Proxy` objects. The attacker must send serialised data to `SimpleSocketServer`/`SimpleSSLSocketServer`; no practical RCE is known | Rule 2. If a log collector is needed, bind it to localhost or a private network with TLS client authentication | `grep -rE "SimpleSocketServer\|SimpleSSLSocketServer\|ServerSocketReceiver" src logback*.xml` finds nothing |
| CVE-2026-9828 | Medium | `HardenedObjectInputStream` whitelist bypass for `java.lang` / `java.util` classes through the same socket servers | Rule 2 | Same as CVE-2026-10532 |

Severity is recorded as Medium for all six (none is rated High in `state/triage/batch-e-new-2026-11-22.json`).

## Detection

- `mvn dependency:tree -Dincludes=ch.qos.logback` shows 1.2.13. Scanners keep reporting these CVEs on 1.2.13. That is
  expected: the mitigation is a configuration control, not a version.
- Opt-in 1.3.x/1.5.x is not supported for Boot 2.7.
