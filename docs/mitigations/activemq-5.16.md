<!-- Copyright 2026 the ltsboot contributors. SPDX-License-Identifier: Apache-2.0 -->
# Mitigation: ActiveMQ 5.16.x (Java 8 default of `lts-dependencies`)

- **Status:** approved by the maintainer on 2026-11-20; extended with 5 CVEs and re-approved on 2026-11-22 (ADR-013 §10); extended with 3 BOM-sweep CVEs and approved on 2026-11-27 (ADR-016 §3)
- **Applies to:** `org.apache.activemq:activemq-client`, `activemq-broker`, `activemq-openwire-legacy`, plus optional `activemq-mqtt`, `activemq-stomp`, `activemq-web` as managed by `lts-dependencies` 2.7.18.1 (5.16.8)
- **Decision record:** ADR-004 §5 (Java floor), T-4.6; ADR-013 §10 (CVE-2026-74761, -41043, -33227, -46605, -61487), T-3.8.2; ADR-016 §3 (CVE-2025-66168, CVE-2026-49432, CVE-2026-42253), T-6.1.6

## Why there is no default fix

Every fix for the CVEs below ships in ActiveMQ 5.19.x and later, which is compiled for Java 11 (class files major 55).
`lts-dependencies` must keep Java 8 working by default, so it manages **5.16.8**, the last Java 8 release. That release fixes
CVE-2025-27533 but none of the CVEs listed here.

## Option 1, preferred: opt in to ActiveMQ 5.19.12 (Java 11 or later)

If the application runs on Java 11 or later, set the property. Boot already uses it:

```xml
<!-- Maven: lts-starter-parent, or a property next to the lts-dependencies import -->
<properties><activemq.version>5.19.12</activemq.version></properties>
```
```groovy
// Gradle, io.spring.dependency-management
ext['activemq.version'] = '5.19.12'
```

This fixes all 19 CVEs listed below (the highest fixed version needed is 5.19.11, for CVE-2026-74761; 5.19.2, 5.19.7, and 5.19.8 cover the three optional-module CVEs). Boot 2.7 only uses `ActiveMQConnectionFactory` and `ActiveMQXAConnectionFactory`, and neither was
flagged by the binary-compatibility check (ADR-004).

## Option 2: stay on 5.16.8 (Java 8) and apply the controls

Most of these CVEs need an **embedded broker** (`activemq-broker` on the classpath, `spring.activemq.in-memory=true`, or a
`BrokerService` bean) that can be reached through a management interface or a network connector. An application that is
only a JMS **client** of an external broker is exposed only to the client-side items (CVE-2026-50734, CVE-2026-53917,
CVE-2026-39304), and those still need a malicious broker or a reachable OpenWire listener in the same process.
Patch the external broker itself separately.

| CVE | CVSS | Precondition | Control on 5.16.8 |
|---|---|---|---|
| CVE-2026-34197 (**KEV**) | 8.8 | Authenticated Jolokia/JMX access to an embedded broker (`addNetworkConnector` with a `vm://` brokerConfig) | Do not add `jolokia-core`. Keep `management.endpoint.jolokia.enabled=false` and the actuator off public networks. Do not enable remote JMX (`com.sun.management.jmxremote*`). Do not deploy the ActiveMQ web console |
| CVE-2026-40466 | 8.8 | Same, plus `activemq-http` (HTTP discovery) | Same as above. Do not add `activemq-http` |
| CVE-2026-41044 | 8.8 | Jolokia access to the `DestinationView` MBean | Same as CVE-2026-34197 |
| CVE-2026-42588 | 8.1 | Jolokia `addNetworkConnector` | Same as CVE-2026-34197 |
| CVE-2026-45505 | 8.8 | Jolokia/JMX, discovery wrappers | Same as CVE-2026-34197 |
| CVE-2026-50734 | 7.5 | OpenWire TCP listener reachable before authentication | Embedded brokers: use only `vm://` (Boot's default in-memory broker opens no TCP connector) |
| CVE-2026-53917 | 7.5 | Authenticated OpenWire client, TCP listener | Same as CVE-2026-50734. Require authentication on any TCP connector |
| CVE-2026-39304 | 7.5 | `nio+ssl://` connector with TLS 1.3 | Do not configure `nio+ssl://` connectors on an embedded broker |
| CVE-2026-49434 | 7.6 | `LdapNetworkConnector` with attacker-writable LDAP entries | Do not use LDAP network connectors |
| CVE-2026-49270 | 7.5 | Network connector with `syncDurableSubs=true` | Do not configure broker networks on an embedded broker |
| CVE-2026-54475 | 8.2 | Several untrusted connections to the same broker (temporary-destination isolation) | Embedded brokers: serve only the application's own connections (`vm://`) |
| CVE-2026-74761 | 7.5 (HIGH) | Authenticated client spoofs the `clientId` when removing a durable topic subscription (`TopicRegion`); needs an embedded broker shared by several clients with durable subscriptions | Embedded brokers serve only the application's own `vm://` connections (no TCP connectors), as for CVE-2026-54475 |
| CVE-2026-41043 | n/a (authenticated XSS) | ActiveMQ web console, when browsing queues | Do not deploy the ActiveMQ web console (`activemq-web-console`) next to an embedded broker. Boot does not ship it |
| CVE-2026-33227 | n/a (authenticated) | Classpath path traversal through a user-supplied `key` when creating a STOMP consumer or browsing in the web console | Do not add STOMP transport connectors (`activemq-stomp`) to an embedded broker and do not deploy the web console. Boot's in-memory broker is `vm://` only |
| CVE-2026-46605 | n/a (authenticated) | Incomplete authorization on destination removal; needs a broker with an authorization plugin and untrusted clients | Same as CVE-2026-54475: `vm://` only, no untrusted connections |
| CVE-2026-61487 | n/a (authenticated) | Per-destination write ACL bypass through a temporary composite destination; needs an authorization plugin and untrusted low-privilege clients | Same as CVE-2026-54475 |
| CVE-2025-66168 | 8.8 (HIGH) | Integer overflow or wraparound in optional `activemq-mqtt` transport module (CWE-190; fixed in 5.19.2 / 6.1.9 / 6.2.1); requires an embedded broker with `activemq-mqtt` on the classpath and an MQTT connector reachable by authenticated clients | Do not add `activemq-mqtt` or expose an embedded MQTT transport connector to untrusted clients. Boot's in-memory broker is `vm://` only; for networked MQTT, use Option 1 (`5.19.12` on Java 11+) or an external patched broker |
| CVE-2026-49432 | 7.5 (HIGH) | Improper input validation (DoS) in optional `activemq-stomp` transport module (CWE-20; fixed in 5.19.8 / 6.2.7); requires an embedded broker exposing a STOMP connector | Do not add `activemq-stomp` or configure STOMP transport connectors on an embedded broker; isolate any STOMP listener to trusted networks, or use Option 1 (`5.19.12` on Java 11+) or an external patched broker |
| CVE-2026-42253 | 6.1 (MEDIUM) | Cross-site scripting (XSS) in optional `activemq-web` module (CWE-79; fixed in 5.19.7 / 6.2.6) | Do not add `activemq-web` or expose the ActiveMQ web console/HTTP endpoints alongside an embedded broker. Boot does not ship `activemq-web` |

If the application needs a networked broker, management access, or broker networks, use option 1 (Java 11) or a
separately managed, patched ActiveMQ broker. Do not embed one.

## Detection

- `mvn dependency:tree -Dincludes=org.apache.activemq` or `gradle dependencyInsight --dependency activemq`.
  If `activemq-broker` is present, the application embeds a broker; check also whether optional `activemq-mqtt`, `activemq-stomp`, or `activemq-web` appear on the classpath.
- Scanners keep reporting these CVEs on 5.16.8. That is expected: the mitigation is a configuration control, not a version.
