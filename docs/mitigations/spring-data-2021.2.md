<!-- Copyright 2026 the ltsboot contributors. SPDX-License-Identifier: Apache-2.0 -->
# Mitigation: Spring Data 2021.2.18 (commons, JPA, keyvalue, MongoDB, relational, REST)

- **Status:** accepted by the maintainer 2026-12-02 (updated 2026-12-02 for the `2.7.18.1` partial release — Spring Data fork fixes ship in `2.7.18.2`, added `CVE-2026-59377`; earlier sections accepted by the maintainer on 2026-11-22 ADR-013, extended 2026-11-27 ADR-016 §3 and 2026-11-28 T-6.1.9).
  For **REST**, **KeyValue**, and **Commons** (`11` CVEs below), the forked fixes are **not included in `2.7.18.1`** and **ship in `2.7.18.2`**; these configuration controls apply until `2.7.18.2` is adopted.
  For **JPA** (`CVE-2026-47834`), **MongoDB** (`CVE-2026-41717`, `CVE-2026-41696`, `CVE-2026-59342`), and **Relational** (`CVE-2026-41697`), these controls are the approved permanent mitigation.
- **Applies to:** `spring-data-bom` 2021.2.18 as managed by Boot 2.7.18: spring-data-commons 2.7.18, spring-data-jpa 2.7.18, spring-data-keyvalue 2.7.18,
  spring-data-mongodb 3.4.18, spring-data-relational 2.4.18, spring-data-rest 3.7.18
- **Decision record:** ADR-013 §1/§4, `state/triage/t61-dependency-fork-2026-11-22.md` §4; ADR-016 §3, `state/triage/T-6.1.4-bom-sweep-report.md` §4.3; T-6.1.8 triage in `state/triage/t618-part-a.json`

## Why there is no default fix

Spring Data 2021.2 (Boot 2.7) is the last OSS train on Framework 5.3. The fixed OSS releases are on the 2025.0/2025.1/4.x trains, which need Framework 6+, Jakarta EE and
Java 17.

## Spring Data REST (CVE-2026-41729, CVE-2026-41728, CVE-2026-47849, CVE-2026-47850, CVE-2026-41730, CVE-2026-41837, CVE-2026-59377)

> **Release schedule:** The `spring-data-rest` fork (`3.7.18.1`) is **not included in `2.7.18.1`**; all seven fixes ship in **`2.7.18.2`**. Until you upgrade to `2.7.18.2`, apply the configuration mitigations below if your application includes `spring-boot-starter-data-rest`.

| CVE | Severity | Summary (3.7.18) | Configuration mitigation on 2.7.18.1 | Target |
|---|---|---|---|---|
| `CVE-2026-41729` | HIGH (8.1) | SpEL injection via map keys in JSON Patch requests on entities with `Map`-typed properties | Disable `PATCH` on item resources via `RepositoryRestConfigurer`, or restrict `PATCH` to trusted roles and do not expose `Map`-typed properties through Data REST | `2.7.18.2` |
| `CVE-2026-41728` | HIGH (7.5) | JSON Patch intermediate path segments bypass write-access checks | Disable `PATCH` on item resources via `RepositoryRestConfigurer`, or restrict `PATCH` to trusted roles with Spring Security | `2.7.18.2` |
| `CVE-2026-47849` | HIGH (7.1) | JSON Patch requests can mutate `@Id` and `@Version` fields | Disable `PATCH` on item resources via `RepositoryRestConfigurer`, or restrict `PATCH` to trusted roles and annotate `@Id`/`@Version` setters with `@JsonIgnore` (or make them non-public) | `2.7.18.2` |
| `CVE-2026-47850` | MEDIUM (4.3) | `PUT` on immutable aggregates can overwrite `@Version` | Restrict `PUT` on item resources to trusted roles with Spring Security and annotate `@Id`/`@Version` accessors with `@JsonIgnore` | `2.7.18.2` |
| `CVE-2026-41730` | MEDIUM (5.3) | Full exception cause chain serialized into Data REST error responses | Register an `@ControllerAdvice` returning generic error bodies instead of `RepositoryRestExceptionHandler` exception chains | `2.7.18.2` |
| `CVE-2026-41837` | MEDIUM (5.3) | Querydsl web filter parameters accept Jackson-hidden persistent properties | Register a `QuerydslBinderCustomizer` with `bindings.excludeUnlistedProperties(true)` and an explicit allow-list | `2.7.18.2` |
| `CVE-2026-59377` | MEDIUM | `POST` on collection-like association resources (`/{repo}/{id}/{association}`) is permitted even when `save(...)` is not exported | Restrict `POST` on association resources in Spring Security, disable `POST` with `withAssociationExposure(...)`, or annotate the association with `@RestResource(exported = false)` | `2.7.18.2` |

Configuration examples for `2.7.18.1` users:

1. **Disable `PATCH` on item resources (and `POST` on association resources when `save(...)` is not exported)** if clients do not require them. This blocks JSON Patch (`CVE-2026-41729`, `CVE-2026-41728`, `CVE-2026-47849`) and unintended association writes (`CVE-2026-59377`):

   ```java
   @Bean
   RepositoryRestConfigurer hardenRestExposure() {
       return RepositoryRestConfigurer.withConfig(config -> config.getExposureConfiguration()
               .withItemExposure((metadata, methods) -> methods.disable(HttpMethod.PATCH))
               .withAssociationExposure((metadata, methods) -> methods.disable(HttpMethod.POST)));
   }
   ```
   *(If some repositories legitimately accept association `POST` while read-only repositories do not, restrict `POST` per path in Spring Security or annotate read-only collection associations with `@RestResource(exported = false)`.)*
2. **If you keep `PATCH` or `PUT`:** restrict them to trusted roles in Spring Security, and do not expose entities with `Map`-typed properties through Data REST (`CVE-2026-41729`).
3. **Protect `@Id` and `@Version` (`CVE-2026-47849`, `CVE-2026-47850`):** annotate `@Id`/`@Version` setters or fields with `@JsonIgnore` (or make setters non-public) so clients cannot bind them.
4. **Prevent error-detail leakage (`CVE-2026-41730`):** add an `@ControllerAdvice` that handles Data REST exceptions and returns generic error bodies instead of exposing nested exception causes.
5. **Allow-list Querydsl filter keys (`CVE-2026-41837`):** register a `QuerydslBinderCustomizer` calling `bindings.excludeUnlistedProperties(true)` and explicitly binding only the filterable properties.

## Spring Data KeyValue / Redis repositories (CVE-2026-41719)

> **Release schedule:** The `spring-data-keyvalue` fork (`2.7.18.1`) is **not included in `2.7.18.1`**; the fix ships in **`2.7.18.2`**.

On `spring-data-keyvalue` 2.7.18, `SpelPropertyComparator` evaluates the `Sort` property as a SpEL expression with a full evaluation context, reachable from KeyValue and Redis repositories (`spring-boot-starter-data-redis`). Treat user-controlled sort parameters as expression/code injection.

If a Redis or KeyValue repository receives a `Sort` or `Pageable` from a request, **validate every `Sort.Order` property against a strict allow-list** before calling the repository:

```java
private static final Set<String> SORTABLE = new HashSet<>(Arrays.asList("name", "createdAt"));

static Pageable safe(Pageable pageable) {
    for (Sort.Order order : pageable.getSort()) {
        if (!SORTABLE.contains(order.getProperty())) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Unsupported sort property");
        }
    }
    return pageable;
}
```

## Spring Data Commons (CVE-2026-41716, CVE-2026-41711, CVE-2026-41721)

> **Release schedule:** The `spring-data-commons` fork (`2.7.18.1`) is **not included in `2.7.18.1`**; all three fixes ship in **`2.7.18.2`**.

- **`CVE-2026-41716` (HIGH, 7.5 — unbounded internal property-lookup cache):** Internal property-lookup caches retain attacker-supplied unresolvable property names (for example when a store resolves request `Sort` keys against entity `TypeInformation`), and type-alias caches are unbounded.
  - Validate every request `Sort.Order` property against a strict allow-list (using the `safe(Pageable)` helper above or a `SortHandlerMethodArgumentResolverCustomizer`) before passing it to repositories.
  - For Querydsl web bindings (`@QuerydslPredicate`), configure a `QuerydslBinderCustomizer` with `bindings.excludeUnlistedProperties(true)` and an explicit allow-list.
  - Where stored documents or type hints can originate from untrusted data, restrict type mappers to `MappingContextTypeInformationMapper` / `ConfigurableTypeInformationMapper` rather than `SimpleTypeInformationMapper`.
- **`CVE-2026-41711` (MEDIUM, 5.9 — `StackOverflowError` on crafted `Sort` parameters):** Boot auto-configures `Sort`/`Pageable` resolution, and deeply crafted `sort` parameters can trigger a `StackOverflowError` when converted to a query (`PropertyPath`). Use the same `Sort.Order` allow-list above on every controller that passes `Sort`/`Pageable` to a repository.
- **`CVE-2026-41721` (MEDIUM, 5.9 — memory DoS via `@ProjectedPayload` data binding):** Do not bind `@ProjectedPayload` interfaces directly from untrusted HTTP query or form parameters. Bind a concrete DTO with explicit size validation instead.

## Spring Data JPA (CVE-2026-47834)

Although NVD CPE ranges list Spring Data JPA 3.0+, `spring-data-jpa` 2.7.18 is **confirmed affected**:
`QueryUtils.java:121` defines `PUNCTATION_PATTERN = Pattern.compile(".*((?![._])[\\p{Punct}|\\s])")` without `Pattern.UNICODE_CHARACTER_CLASS`, and `checkSortExpression(Order)` (`QueryUtils.java:933-942`, called via `QueryUtils.getOrderClause` at `:320` and `JSqlParserQueryEnhancer.getOrderClause` at `:270` from `AbstractStringBasedJpaQuery.doCreateQuery` at `:91-92`) relies solely on that regex.
Because Java `\s` and `\p{Punct}` without `UNICODE_CHARACTER_CLASS` match only ASCII whitespace and punctuation, non-ASCII Unicode whitespace or separators (such as `\u00A0` NBSP, `\u2000`, `\u3000`) bypass `checkSortExpression` when passed into `@Query(nativeQuery = true)` methods with dynamic `Sort`/`Pageable` on databases that treat those characters as SQL token separators.

- **Validate every `Sort.Order` property against a strict allow-list** (using the same `safe(Pageable)` helper shown above for KeyValue/Commons) before calling any `@Query(nativeQuery = true)` repository method that accepts `Sort` or `Pageable`.
- As an additional safeguard, reject any `Sort.Order` property not matching `^[A-Za-z0-9._]+$` (and never construct `JpaSort.unsafe(...)` from user input).

## Spring Data MongoDB (CVE-2026-41717, -41696, -59342)

- **CVE-2026-41717 / CVE-2026-41696:**
  - Do not use a capture-all placeholder (`@Query("?0")`, `@Query(":#{?0}")`, or the `@Aggregation` equivalents) with a `String` argument that comes from users.
    Pass a `Document` or `Criteria` built in code, or use derived query methods or `MongoTemplate`.
  - For regex parameters, quote user input: `Criteria.where("name").regex(Pattern.quote(input))`. Do not bind raw input into `$regex` placeholders.
- **CVE-2026-59342 (String query logic injection via `$where`/`$function`/`$accumulator` bind parameters):**
  In `spring-data-mongodb` 3.4.18, `ParameterBindingJsonReader` (`ParameterBindingJsonReader.java:231-234,358-372`) substitutes `?N` and `:#{...}` placeholders inside `STRING` tokens via `bindableValueFor(token).getValue().toString()` without JavaScript/function-operator context escaping (upstream fix `abc6b01ba7a4c8b10a54686246711d3478392f47` in OSS 5.0.9 is a 469-line rewrite of `ParameterBindingJsonReader`; 3.4.22 is commercial-only; even upgraded versions require properly structured queries). All preconditions are on the application and database configuration side:
  1. **Disable MongoDB server-side JavaScript** in `mongod.conf` (or start `mongod` with `--noscripting`):
     ```yaml
     security:
       javascriptEnabled: false
     ```
     This blocks `$where`, `$function`, and `$accumulator` execution at the database layer.
  2. **Never place `?N` or `:#{...}` `String` placeholders inside `$where`, `$function`, or `$accumulator` script strings** in `@Query` or `@Aggregation` annotations (for example, avoid `@Query("{ $where: 'this.name == \"?0\"' }")`). Replace them with native MongoDB query/aggregation operators (`$expr`, `$eq`), derived repository methods, or `MongoTemplate` / `Criteria`.
  3. **Validate and strictly allow-list any `String` arguments** passed into JSON `@Query` / `@Aggregation` templates if server-side JavaScript cannot be disabled immediately (for instance, enforce an alphanumeric allow-list such as `^[A-Za-z0-9._-]+$` before calling the repository).

## Spring Data JDBC/R2DBC Query by Example (CVE-2026-41697)

Before building an `Example` with `StringMatcher.STARTING/ENDING/CONTAINING`, escape `%`, `_` and `\` in user input. Alternatively, use explicit `Criteria` with escaping.

## Detection

- `mvn dependency:tree -Dincludes=org.springframework.data` or `gradle dependencyInsight --dependency spring-data` shows which modules are present.
- For `CVE-2026-47834`, search for `@Query` with `nativeQuery = true` on repository methods taking `Sort` or `Pageable` (`grep -rn "nativeQuery" src`).
- For `CVE-2026-59342`, search for server-side JavaScript operators in MongoDB queries (`grep -rnE '\$(where|function|accumulator)' src`) and verify `security.javascriptEnabled: false` in your MongoDB server configuration.
- Scanners keep reporting these CVEs on the 2021.2.18 artifacts in `2.7.18.1` (and for JPA, MongoDB, and Relational permanently; REST, KeyValue, and Commons fixes ship in `2.7.18.2`).
