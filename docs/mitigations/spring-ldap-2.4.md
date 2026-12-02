<!-- Copyright 2026 the ltsboot contributors. SPDX-License-Identifier: Apache-2.0 -->
# Mitigation: Spring LDAP 2.4.4 (CVE-2026-41720, CVE-2026-59367)

- **Status:** accepted by the maintainer on 2026-11-22 (ADR-013); extended on 2026-11-28 (T-6.1.9)
- **Applies to:** `org.springframework.ldap:spring-ldap-core` and `org.springframework.ldap:spring-ldap-test` 2.4.4, as managed by `lts-dependencies` 2.7.18.1 (Boot 2.7.18 manages 2.4.1; `lts-bom` overrides to 2.4.4 per ADR-003)
- **Decision record:** `state/triage/t61-dependency-fork-2026-11-22.md` §8 (ADR-013 §7); T-6.1.8 triage in `state/triage/t618-part-a.json`

## Why there is no default fix

The OSS fixes ship in Spring LDAP 3.3.8 / 4.0.4 (`CVE-2026-41720`) and 4.0.7 / 4.1.3 (`CVE-2026-59367`), all on Spring Framework 6+/7+. 2.4.4 is the last OSS 2.x release (2.4.5+ / 2.4.7+ are commercial-only). ADR-013 §7 accepts documented mitigation for Spring LDAP without a fork.

## CVE-2026-41720: empty-password bind bypass (`spring-ldap-core`)

### Is your application exposed?

Many directories treat a simple bind with a user DN and an **empty password** as an anonymous bind and report success.

- **Spring Security LDAP authentication is not affected.** `BindAuthenticator` and `AbstractLdapAuthenticationProvider` (Security 5.7.14) reject empty passwords before they bind.
- You are exposed if your code authenticates users directly with Spring LDAP, using user-supplied passwords:
  `LdapTemplate.authenticate(...)`, `ContextSource.getContext(userDn, password)`, or `LdapClient`-style code.

### Controls

1. Reject empty passwords before calling Spring LDAP:

   ```java
   if (!StringUtils.hasLength(password)) {
       throw new BadCredentialsException("Empty password");
   }
   ldapTemplate.authenticate(base, filter, password);
   ```
2. Or install a strategy that rejects them for every bind made through the context source:

   ```java
   public final class RejectEmptyPasswordStrategy implements DirContextAuthenticationStrategy {
       private final DirContextAuthenticationStrategy delegate = new SimpleDirContextAuthenticationStrategy();
       @Override
       public void setupEnvironment(Hashtable<String, Object> env, String userDn, String password) throws NamingException {
           if (StringUtils.hasLength(userDn) && !StringUtils.hasLength(password)) {
               throw new javax.naming.AuthenticationException("password must be provided when userDn is set");
           }
           delegate.setupEnvironment(env, userDn, password);
       }
       @Override
       public DirContext processContextAfterCreation(DirContext ctx, String userDn, String password) throws NamingException {
           return delegate.processContextAfterCreation(ctx, userDn, password);
       }
   }

   @Bean
   static BeanPostProcessor ldapEmptyPasswordGuard() {
       return new BeanPostProcessor() {
           @Override
           public Object postProcessBeforeInitialization(Object bean, String name) {
               if (bean instanceof AbstractContextSource) {
                   ((AbstractContextSource) bean).setAuthenticationStrategy(new RejectEmptyPasswordStrategy());
               }
               return bean;
           }
       };
   }
   ```
   If you use TLS strategies, wrap `DefaultTlsDirContextAuthenticationStrategy` the same way. Do not configure `spring.ldap.username` with an empty `spring.ldap.password`.
3. Configure the directory to refuse unauthenticated binds (RFC 4513 §5.1.2). Most directories have a switch for this.

## CVE-2026-59367: `EmbeddedLdapServer` binds all interfaces with hardcoded admin credentials (`spring-ldap-test`, CRITICAL)

### Scope and exposure

- **Test-only artifact:** This CVE affects only `org.springframework.ldap:spring-ldap-test` (`test-support`), **not** `spring-ldap-core` and not production Spring Boot auto-configuration unless `spring-ldap-test` is mistakenly placed on the runtime classpath.
- **Root cause (verified in Spring LDAP 2.4.4):**
  - UnboundID variant (`org.springframework.ldap.test.unboundid.EmbeddedLdapServer`, `EmbeddedLdapServer.java:43,45`): registers hardcoded administrative credentials `addAdditionalBindCredentials("uid=admin,ou=system", "secret")` and binds all network interfaces (`0.0.0.0`) via `InMemoryListenerConfig.createLDAPConfig("LDAP", port)`.
  - ApacheDS variant (`org.springframework.ldap.test.EmbeddedLdapServer`, `EmbeddedLdapServer.java:78`): binds all network interfaces via `new TcpTransport(port)`.
- **Upstream fix caveat:** Public upstream commit `44a615888bc0a79e6a9802a70599e1dc06fd4910` (OSS 4.0.7 / 4.1.3) binds only the UnboundID `EmbeddedLdapServer` to loopback; both the hardcoded `uid=admin,ou=system` / `secret` credential and the ApacheDS `EmbeddedLdapServer` variant remain unchanged upstream.
- **Exposure:** Any host, developer workstation, or CI runner that starts `EmbeddedLdapServer` on a port reachable by untrusted network peers exposes full administrative read/write access to the in-memory LDAP directory (including LDIF fixtures and test credentials). If `spring-ldap-test` is packaged at runtime and started in a deployed service, exposure is CRITICAL.
- *Adjacent note (outside this advisory):* Spring Boot 2.7.18 `EmbeddedLdapAutoConfiguration.java:97` also calls `InMemoryListenerConfig.createLDAPConfig("LDAP", port)` (all interfaces), though with user-configured credentials; upstream Boot 4.0.10 is unchanged. Keep embedded LDAP out of production and restrict test/CI network access regardless.

### Controls

1. **Never include `spring-ldap-test` on the runtime classpath.** Declare it strictly in `test` scope (`<scope>test</scope>` in Maven, `testImplementation` in Gradle) and verify it is excluded from packaged JARs/WARs and container images.
2. **Isolate test environments and CI agents.** Never run `org.springframework.ldap.test.EmbeddedLdapServer` or `org.springframework.ldap.test.unboundid.EmbeddedLdapServer` on hosts or containers reachable from untrusted networks: do not publish the LDAP test port (`-p` / `ports:`) and ensure the host/CI firewall blocks inbound traffic to ephemeral test ports.
3. **Construct UnboundID `InMemoryDirectoryServer` bound explicitly to `127.0.0.1`** instead of using `spring-ldap-test`'s `EmbeddedLdapServer`, with an ephemeral port (`0`) and test-specific credentials:

   ```java
   InMemoryDirectoryServerConfig config = new InMemoryDirectoryServerConfig("dc=example,dc=com");
   config.addAdditionalBindCredentials("cn=test-admin,dc=example,dc=com", UUID.randomUUID().toString());
   config.setListenerConfigs(
           InMemoryListenerConfig.createLDAPConfig("LDAP", InetAddress.getLoopbackAddress(), 0, null));
   InMemoryDirectoryServer server = new InMemoryDirectoryServer(config);
   server.startListening();
   int port = server.getListenPort();
   ```
4. **Prefer Spring Security's `UnboundIdContainer` (in `security57-lts`)** — patched for `CVE-2026-59270` to bind loopback by default — or Spring Boot's `spring.ldap.embedded.*` with `spring.ldap.embedded.port=0` and non-default credentials on a firewalled host.
5. **Do not use the ApacheDS `org.springframework.ldap.test.EmbeddedLdapServer` variant**, as its `TcpTransport(port)` binds all interfaces even in newer upstream lines.

## Detection

- Run `mvn dependency:tree -Dincludes=org.springframework.ldap` (or `gradle dependencyInsight --dependency spring-ldap`) and confirm `spring-ldap-test` is either absent or strictly in `test` scope (never in `compile`/`runtime` or packaged artifacts).
- For `CVE-2026-41720`, search for `.authenticate(`, `getContext(` and `LdapClient` in code that handles user logins.
- For `CVE-2026-59367`, search for `EmbeddedLdapServer`, `EmbeddedLdapServerFactoryBean`, and `spring-ldap-test` (`grep -rnE "EmbeddedLdapServer|spring-ldap-test" src pom.xml build.gradle*`).
- Scanners keep reporting these CVEs on 2.4.4. That is expected.
