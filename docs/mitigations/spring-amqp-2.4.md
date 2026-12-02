<!-- Copyright 2026 the ltsboot contributors. SPDX-License-Identifier: Apache-2.0 -->
# Mitigation: Spring AMQP 2.4.17 (CVE-2026-41701, CVE-2026-41714, CVE-2026-47860, CVE-2026-59272, CVE-2026-59275, CVE-2026-59395, CVE-2026-59404)

- **Status:** accepted by the maintainer 2026-12-02 (extended 2026-12-02 with CVE-2026-59275/-47860/-59272 and Jackson converter `trustedPackages` hardening note from T-6.1.2/T-6.1.3; earlier sections accepted by the maintainer on 2026-11-22 ADR-013 and extended on 2026-11-28 T-6.1.9)
- **Applies to:** `org.springframework.amqp:spring-amqp` and `org.springframework.amqp:spring-rabbit` 2.4.17, as managed by Boot 2.7.18 / `lts-dependencies` 2.7.18.1 (`spring-boot-starter-amqp`)
- **Decision record:** `state/triage/t61-dependency-fork-2026-11-22.md` §9 (ADR-013 §7); `state/triage/T-6.1.2-report.md`; T-6.1.8 triage in `state/triage/t618-part-b.json`

## Why there is no default fix

The OSS fixes ship in Spring AMQP 3.2.11 / 4.0.4 (`CVE-2026-41701`, `CVE-2026-41714`), 4.0.5 / 4.1.1 (`CVE-2026-59275`, `CVE-2026-47860`, `CVE-2026-59272`), and 4.0.7 / 4.1.3 (`CVE-2026-59395`, `CVE-2026-59404`), which require Spring Framework 6+/7+. 2.4.17 is the last OSS 2.x release (2.4.18–2.4.20 are commercial-only).

- **Boot's auto-configuration is not affected by `CVE-2026-41701`, `CVE-2026-41714`, `CVE-2026-47860`, or `CVE-2026-59272` (Logback default).**
- **`CVE-2026-59275`** affects the default `SimpleMessageConverter` path if untrusted publishers can send `application/x-java-serialized-object` payloads.
- **`CVE-2026-59395`** affects `@RabbitListener` applications that rely on `amqp_*` entries in Spring Messaging `MessageHeaders` / `@Header`.
- **`CVE-2026-59404`** is **already mitigated for `lts-bom` users** via the `com.rabbitmq:amqp-client` `5.38.0` override (see below); plain Boot 2.7.18 users remain exposed.

## CVE-2026-41701: predictable correlation ids with a fixed reply queue

`RabbitTemplate.sendAndReceive()` uses counter-based correlation ids. That matters only with a **fixed reply queue** (`setReplyAddress(...)`).
Boot's `RabbitTemplate` uses direct reply-to by default.

- Keep direct reply-to: do not call `setReplyAddress`.
- If you need a fixed reply queue, set random ids and restrict who can publish to that queue:

  ```java
  template.setUserCorrelationId(true);
  template.setCorrelationKey("correlation_id");
  // when sending:
  message.getMessageProperties().setCorrelationId(UUID.randomUUID().toString());
  ```

## CVE-2026-41714: `amqps://` URI without certificate validation

`RabbitConnectionFactoryBean.setUri("amqps://...")` enables TLS without certificate or hostname checks, unless `setUseSSL(true)` is also called.
Boot's `RabbitConnectionFactoryBeanConfigurer` always calls `setUseSSL(true)` when `spring.rabbitmq.ssl.enabled` is set or the address is `amqps://`.
Only applications that build the factory bean themselves are exposed.

- If you create `RabbitConnectionFactoryBean` yourself, call `setUseSSL(true)`, configure a trust store, and keep `setEnableHostnameVerification(true)`.
- Prefer the Boot properties `spring.rabbitmq.addresses` and `spring.rabbitmq.ssl.*`.

## CVE-2026-59395: publisher-controlled headers overwrite framework-derived `amqp_*` headers

In `spring-amqp` 2.4.17, `SimpleAmqpHeaderMapper` (`support/SimpleAmqpHeaderMapper.java:162-170`) first writes framework-derived headers (`amqp_receivedUserId`, `amqp_consumerQueue`, `amqp_consumerTag`, `amqp_receivedExchange`, `amqp_receivedRoutingKey`, `amqp_deliveryTag`, `amqp_redelivered`, etc.) into the Spring Messaging header map, and then copies every raw AMQP application header on top (`headers.put(entry.getKey(), ...)`). A malicious publisher can include a custom AMQP header named e.g. `amqp_receivedUserId` or `amqp_consumerQueue` and overwrite the framework-derived value seen by `@Header(...)` or `org.springframework.messaging.MessageHeaders`. (Fixed upstream in OSS 4.0.7 / 4.1.3, commit `18c39080d063` / `dc3c7e3b5e`.)

### Is your application exposed?

You are exposed if `@RabbitListener` methods (or Spring Messaging handlers fed by `SimpleAmqpHeaderMapper`) read `AmqpHeaders.*` values via `@Header` or `MessageHeaders` for authorization, tenant selection, audit logging, or routing decisions on messages from untrusted or semi-trusted publishers.

### Controls

1. **Read framework-derived metadata directly from `org.springframework.amqp.core.Message#getMessageProperties()`** instead of `@Header` / `MessageHeaders`. Inject `org.springframework.amqp.core.Message` as a `@RabbitListener` parameter — its dedicated `MessageProperties` fields are populated from the AMQP `Envelope` / `BasicProperties` and listener container rather than the raw custom header map:

   ```java
   @RabbitListener(queues = "orders")
   public void handleOrder(OrderPayload payload, org.springframework.amqp.core.Message rawMessage) {
       MessageProperties props = rawMessage.getMessageProperties();
       String verifiedUserId = props.getReceivedUserId();     // AMQP BasicProperties.userId (validated by RabbitMQ)
       String consumerQueue  = props.getConsumerQueue();      // set by listener container
       String exchange       = props.getReceivedExchange();   // AMQP Envelope
       String routingKey     = props.getReceivedRoutingKey(); // AMQP Envelope
       // Use these fields instead of @Header(AmqpHeaders.*)
   }
   ```
2. **Or strip publisher-supplied `amqp_*` custom headers before header mapping** by registering an `afterReceivePostProcessors` hook on your listener containers:

   ```java
   @Bean
   ContainerCustomizer<AbstractMessageListenerContainer> stripSpoofedAmqpHeaders() {
       return container -> container.addAfterReceivePostProcessors(message -> {
           message.getMessageProperties().getHeaders()
                   .keySet().removeIf(key -> key != null && key.startsWith(AmqpHeaders.PREFIX));
           return message;
       });
   }
   ```
3. Restrict broker publish permissions to trusted principals and rely on RabbitMQ's built-in `user_id` validation (which validates `BasicProperties.userId` against the authenticated connection user, reflected in `MessageProperties#getReceivedUserId()`).

## CVE-2026-59404: unbounded recursion on deeply nested AMQP header field-tables / field-arrays

In `spring-rabbit` 2.4.17, `DefaultMessagePropertiesConverter.convertLongStringIfNecessary()` (`support/DefaultMessagePropertiesConverter.java:100,255-272`) recurses into nested `List` and `Map` header values with no depth limit, allowing deeply nested AMQP field-tables or field-arrays to trigger a `StackOverflowError` (fixed upstream in OSS 4.0.7 / 4.1.3, commit `10123ede9357`).

- **`lts-bom` users are already protected:** `lts-dependencies` `2.7.18.1` manages `com.rabbitmq:amqp-client` `5.38.0` (`repos/lts-bom/lts-dependencies/pom.xml:46`, delivered for `CVE-2026-69220`). `amqp-client` `5.38.0` caps AMQP header nesting at **`MAX_FIELD_VALUE_NESTING_DEPTH = 32`** in `com.rabbitmq.client.impl.ValueReader` (`ValueReader.java:43`, enforced in `readTable` at `:165-170` and `readArray` at `:272-277`, called by `ContentHeaderPropertyReader.readTable()`). Deeply nested frames are rejected at the wire-decoding layer before `spring-rabbit` ever runs `DefaultMessagePropertiesConverter`.
- **Plain Spring Boot 2.7.18 users (without `lts-bom`) remain exposed:** Boot 2.7.18 ships `amqp-client` `5.14.3`, which has no nesting depth cap. Adopt `lts-dependencies` `2.7.18.1` or explicitly override `rabbit-amqp-client.version` to `5.38.0` (or newer compatible `5.x`).
- **Residual operational risk — poison-message redelivery loop:** When `amqp-client` `5.38.0` rejects a deeply nested header frame, the client raises a channel/connection error and cannot acknowledge the message normally; on a broker without redelivery caps, that poison message can trigger a continuous redelivery loop. Configure a **dead-letter exchange (DLX)** and a **delivery/retry limit** on queues:
  - Prefer **RabbitMQ quorum queues** with `x-delivery-limit` (e.g. `3`–`5`) and `x-dead-letter-exchange`, so poison messages that fail at the wire/channel layer are dead-lettered by the broker after a fixed number of deliveries.
  - Pair with bounded listener retries and a `RejectAndDontRequeueRecoverer` (`spring.rabbitmq.listener.simple.retry.enabled=true`, `default-requeue-rejected=false`) for application-level deserialization errors.

## CVE-2026-59275: hostile Java-serialized array message terminates the consumer JVM

In `spring-amqp` 2.4.17, `SimpleMessageConverter` (Spring Boot's default `MessageConverter` when no custom converter bean is declared) deserializes `application/x-java-serialized-object` payloads (`SimpleMessageConverter.java:110-118`). `SerializationUtils.checkAllowedList` (`SerializationUtils.java:153`) returns early when `clazz.isArray()`, allowing deeply nested `Object[]` graphs past the allow-list and triggering a `StackOverflowError`. In `spring-rabbit` 2.4.17, `AbstractMessageListenerContainer.java:253` defines the default `javaLangErrorHandler` as `error -> System.exit(EXIT_99)` (invoked by `SimpleMessageListenerContainer` and `DirectMessageListenerContainer`), so a single crafted message can terminate the consumer JVM. (Fixed upstream in OSS 4.0.5 / 4.1.1, commit `f49c8cb1ed7f`.)

### Controls

1. **Best: reject Java-serialized payloads completely.** Register a `MessageConverter` bean (such as `Jackson2JsonMessageConverter` with explicit trusted packages — see the hardening note below) so `SimpleMessageConverter` is never used.
2. **Bound deserialization depth at the JVM level** with a JEP 290 serial filter if Java serialization cannot be removed:
   ```text
   -Djdk.serialFilter=maxdepth=20;maxarray=1000;maxbytes=1048576;!*
   ```
   (Add explicit allowed packages before `;!*` if your application intentionally deserializes Java objects.)
3. **Override `javaLangErrorHandler` so `StackOverflowError` does not exit the JVM** by declaring a `ContainerCustomizer` bean (Boot 2.7.18 wires a unique customizer into the auto-configured container factory):

   ```java
   @Bean
   ContainerCustomizer<SimpleMessageListenerContainer> safeErrorHandlerCustomizer() {
       return container -> container.setjavaLangErrorHandler(error -> {
           if (error instanceof StackOverflowError) {
               log.error("Rejected message triggering StackOverflowError during deserialization", error);
               return;
           }
           System.exit(99);
       });
   }
   ```
   *(Use `ContainerCustomizer<DirectMessageListenerContainer>` if `spring.rabbitmq.listener.type=direct`.)*

## CVE-2026-47860: unbounded decompression in after-receive post-processors

In `spring-amqp` 2.4.17, `AbstractDecompressingPostProcessor.java:89-91` copies decompressed bytes via `FileCopyUtils.copy(unzipper, out)` with no upper bound (`maxDecompressedSize` does not exist in 2.4.17). A small (~1 MB) decompression bomb sent with `contentEncoding` of `gzip`, `deflate`, or `zip` can exhaust consumer heap and crash the JVM. (Fixed upstream in OSS 4.0.5 / 4.1.1, commit `6c8f7ef9a712`.)

Boot does **not** register any decompressing post-processor by default; only applications that explicitly configure `GUnzipPostProcessor`, `UnzipPostProcessor`, `InflaterPostProcessor`, or `DelegatingDecompressingPostProcessor` as an after-receive post-processor are exposed.

- **Controls:**
  1. Do not register the stock decompressing post-processors on queues that untrusted or semi-trusted producers can publish to.
  2. If compressed messages are required, replace the stock post-processor with a custom `MessagePostProcessor` that reads from `GZIPInputStream` / `InflaterInputStream` in chunks and aborts once a strict byte ceiling (for example 10–100 MB) is exceeded, rejecting the message without requeueing (`AmqpRejectAndDontRequeueException`).

## CVE-2026-59272: Log4j2 `AmqpAppender` disables TLS hostname verification by default

In `spring-rabbit` 2.4.17, the Log4j2 `AmqpAppender` builder (`log4j2/AmqpAppender.java:752-753`) declares `private boolean verifyHostname;` (default `false`) and copies it unconditionally into the manager at `:1076`, overriding the manager's `true` default (`:464`). Log4j2 applications using `AmqpAppender` with `useSsl="true"` therefore skip TLS hostname verification unless explicitly enabled. (Fixed upstream in OSS 3.2.x / 4.0.5 / 4.1.1, commit `a36a15aa8695`.)

Boot's default Logback logging (`logback/AmqpAppender.java:291`) defaults `verifyHostname` to `true` and is **not** affected.

- **Control:** In every Log4j2 configuration that defines an `AmqpAppender` with TLS enabled, explicitly set `verifyHostname="true"`:

  ```xml
  <Amqp name="RabbitMq" host="broker.example.com" port="5671" useSsl="true" verifyHostname="true" .../>
  ```

## Hardening note: `Jackson2JsonMessageConverter` / `Jackson2XmlMessageConverter` trusted packages (no CVE)

Upstream Spring AMQP 3.2.11 (commit `fbf921f59a8a`, GH-3449 — hardening enhancement, no CVE) changed the no-trusted-packages constructors of `Jackson2JsonMessageConverter` and `Jackson2XmlMessageConverter` so they no longer trust `"*"` by default. In `spring-amqp` 2.4.17, `new Jackson2JsonMessageConverter()` and `new Jackson2XmlMessageConverter()` still pass `"*"` to `DefaultJackson2JavaTypeMapper`, allowing `__TypeId__` headers to reference any class permitted by Jackson when the listener type cannot be inferred concretely.

Boot never instantiates a Jackson message converter automatically. If your application declares one:

- Always specify explicit trusted packages in the constructor (for example `new Jackson2JsonMessageConverter("com.example.dto")`), and keep `DefaultJackson2JavaTypeMapper`'s default `TypePrecedence.INFERRED` with concrete `@RabbitListener` payload types.

## Detection

- Search for `setReplyAddress` and `new RabbitConnectionFactoryBean` in your code (`CVE-2026-41701`, `CVE-2026-41714`).
- Check whether your app declares a custom `MessageConverter` bean; if it relies on `SimpleMessageConverter`, review `CVE-2026-59275` controls.
- Search for `GUnzipPostProcessor`, `UnzipPostProcessor`, `InflaterPostProcessor`, `DelegatingDecompressingPostProcessor`, and `AbstractDecompressingPostProcessor` (`CVE-2026-47860`).
- Search Log4j2 XML/YAML/properties config files for `AmqpAppender` / `<Amqp` and verify `verifyHostname="true"` when `useSsl="true"` (`CVE-2026-59272`).
- Search for `new Jackson2JsonMessageConverter()` / `new Jackson2XmlMessageConverter()` without explicit trusted packages (hardening note).
- Search for `@Header(AmqpHeaders.` / `AmqpHeaders.` / `amqp_` reads in `@RabbitListener` methods (`CVE-2026-59395`).
- Run `mvn dependency:tree -Dincludes=com.rabbitmq:amqp-client` (or `gradle dependencyInsight --dependency amqp-client`) and confirm `com.rabbitmq:amqp-client` resolves to `5.38.0` or newer (`CVE-2026-59404`).
- Scanners keep reporting these CVEs on `spring-amqp` / `spring-rabbit` 2.4.17. That is expected.
