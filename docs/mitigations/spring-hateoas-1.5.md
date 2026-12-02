<!-- Copyright 2026 the ltsboot contributors. SPDX-License-Identifier: Apache-2.0 -->
# Mitigation: Spring HATEOAS 1.5.6 (CVE-2026-41007, CVE-2026-41006, CVE-2026-59376)

- **Status:** accepted by the maintainer on 2026-11-22 (ADR-013); extended on 2026-11-28 (T-6.1.9)
- **Applies to:** `org.springframework.hateoas:spring-hateoas` 1.5.6, as managed by Boot 2.7.18 (`spring-boot-starter-hateoas`, and transitively `spring-boot-starter-data-rest`)
- **Decision record:** `state/triage/t61-dependency-fork-2026-11-22.md` §7 (ADR-013 §7); T-6.1.8 triage in `state/triage/t618-part-a.json`

## Why there is no default fix

The OSS fixes ship in Spring HATEOAS 2.5.3 / 3.0.4 (`CVE-2026-41007`, `CVE-2026-41006`) and 3.0.7 / 3.1.4 (`CVE-2026-59376`), which require Spring Framework 6+/7+. The 1.5.x fixes (1.5.7+, 1.5.9) are commercial only.

## CVE-2026-41007: unbounded link-relation cache

Every distinct link relation string is kept forever in a static cache. An attacker who can make the application create links with
arbitrary relation names can exhaust the heap. This happens when:

- a controller accepts HAL or HAL-FORMS request bodies into `RepresentationModel`, `EntityModel` or `CollectionModel` types, so that the `_links` keys become relations;
- the application parses untrusted `Link` headers (`Link.valueOf`, `Links.parse`);
- a client (`Traverson`, `LinkDiscoverer`) follows links from an untrusted server.

Controls:

- Bind request bodies to plain DTOs, not to `RepresentationModel` types.
- Do not parse `Link` headers or HAL documents from untrusted sources. If you must, reject relations that are not on an allow-list **before** calling `LinkRelation.of`, `Link.of` or `Links.parse`.
- Limit request body size at the proxy or the container.

## CVE-2026-41006: Collection+JSON and UBER deserialisers ignore Jackson access control

Boot enables only HAL. The issue applies only if you enable `@EnableHypermediaSupport(type = { COLLECTION_JSON, UBER })` and accept those media types as input.
Do not accept `application/vnd.collection+json` or `application/vnd.amundsen-uber+json` request bodies from untrusted clients.

## CVE-2026-59376: Collection+JSON and UBER deserialisers allow mutation of `@JsonProperty(access = READ_ONLY)` properties

In `spring-hateoas` 1.5.6, `PropertyUtils.getPropertyDescriptors` (`PropertyUtils.java:245-252`) filters out only `@JsonIgnore` and `@JsonIgnoreProperties` and does not inspect `@JsonProperty(access = JsonProperty.Access.READ_ONLY)`. Because `Jackson2CollectionJsonModule.java:763` and `Jackson2UberModule.java:637,873` bind incoming request payloads via `PropertyUtils.createObjectFromProperties(...)`, clients can overwrite properties marked `READ_ONLY` (such as `id`, `role`, or audit fields).

- **Precondition:** Boot auto-configuration enables only HAL (`HypermediaAutoConfiguration.java:72`). You are affected **only** if you explicitly enable `@EnableHypermediaSupport(type = { COLLECTION_JSON, UBER })` (or register `Jackson2CollectionJsonModule` / `Jackson2UberModule`) and deserialize untrusted request bodies.
- **Controls:**
  1. **Do not enable Collection+JSON or UBER** for untrusted client request bodies; keep the default HAL media type.
  2. **Bind Collection+JSON / UBER request bodies to dedicated input DTOs** that omit read-only fields entirely rather than reusing domain entities or response models.
  3. **Use `@JsonIgnore` on the setter (or remove the public setter)** instead of relying solely on `@JsonProperty(access = READ_ONLY)` on any model deserialized from Collection+JSON or UBER, because `PropertyUtils.getPropertyDescriptors` does honour `@JsonIgnore`:

     ```java
     public class AccountRepresentation {
         private String id;
         private String displayName;

         @JsonProperty("id")
         public String getId() {
             return this.id;
         }

         @JsonIgnore // Honoured by PropertyUtils.getPropertyDescriptors in 1.5.6
         public void setId(String id) {
             this.id = id;
         }
     }
     ```
  4. *Optional fork note:* Upstream commit `52765ef69a38810512126da3511e3955a4e1a2f3` (OSS 3.0.7 / 3.1.4) is small (~20 lines in `PropertyUtils.getPropertyDescriptors` using `MergedAnnotations`, which exists in Framework 5.3; `var` needs Java 8 adaptation) if the maintainer ever approves a `spring-hateoas` fork under ADR-013.

## Detection

- Search for `@RequestBody EntityModel`, `@RequestBody RepresentationModel`, `Links.parse`, `Link.valueOf`, `COLLECTION_JSON`, `UBER`, `Jackson2CollectionJsonModule`, `Jackson2UberModule`, and `Access.READ_ONLY`.
- Scanners keep reporting these CVEs on 1.5.6. That is expected.
