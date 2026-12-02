<!-- Copyright 2026 the ltsboot contributors. SPDX-License-Identifier: Apache-2.0 -->
# Mitigation: SnakeYAML 1.33 (CVE-2022-1471)

- **Status:** accepted by the maintainer on 2026-11-22 (ADR-013)
- **Applies to:** `org.yaml:snakeyaml` 1.33, as managed by `lts-dependencies` 2.7.18.1
- **Decision record:** `state/triage/t61-dependency-fork-2026-11-22.md` §2

## Why there is no default fix

The fix for CVE-2022-1471 changes the defaults so that global tags (`!!some.Class`) are denied. It ships only in SnakeYAML 2.0 and later.
SnakeYAML 2.x removes the no-argument `Constructor()` and `SafeConstructor()` constructors. Liquibase 4.9.1, the version Boot 2.7 manages, and
Boot's `YamlJsonParser` still call them. So `lts-dependencies` keeps 1.33 as the default, which fixes every other SnakeYAML CVE.

## Is your application exposed?

Spring Boot and Spring Framework do **not** load YAML with an unsafe constructor:

- `application.yml` and other config files go through `OriginTrackedYamlLoader`, which uses a `SafeConstructor`.
- `YamlPropertiesFactoryBean` and `YamlMapFactoryBean` go through Framework's `YamlProcessor`, which allows no custom types unless you call `setSupportedTypes`.

Your application is exposed only if **your own code, or a library you add**, calls `new Yaml()`, `new Yaml(new Constructor(...))` or
`new Constructor(SomeType.class)` and loads YAML that an attacker can influence, such as uploads, HTTP bodies or messages.

## Controls on 1.33

1. Load untrusted YAML only with a safe constructor:

   ```java
   Yaml yaml = new Yaml(new SafeConstructor(new LoaderOptions()));
   Map<String, Object> data = yaml.load(untrustedInput);
   ```
2. If you must bind to your own classes, load into a `Map` with `SafeConstructor` and map it with Jackson or a binder. Alternatively, use Framework's
   `YamlProcessor` and list the allowed types with `setSupportedTypes(...)`.
3. Do not use `Constructor`, `CustomClassLoaderConstructor`, or `Yaml.loadAs(input, SomeType.class)` on untrusted input.
4. For `@ConfigurationProperties`, keep YAML config files trusted: read-only for the service account, and not taken from user input.

## Option, pending validation: opt in to SnakeYAML 2.x

Boot 2.7.18 and Framework 5.3.39 run on SnakeYAML 2.0 (upstream tests this). If your application does not use Liquibase YAML changelogs, or if it
uses Liquibase 4.20.0 or later, you can set:

```xml
<properties><snakeyaml.version>2.5</snakeyaml.version></properties>
```

Known breaks:

- Liquibase 4.9.1 to 4.18.x fail on YAML changelogs (`NoSuchMethodError: SafeConstructor.<init>()`).
- Boot's `YamlJsonParser` fails. Boot uses it only when neither Jackson nor Gson is on the classpath.
- Any library compiled against the removed 1.x constructors fails.

This option is not validated yet in the ltsboot test matrix.

## Detection

- `grep -rn "new Yaml(\|new Constructor(" src/`. Check every hit that loads untrusted input.
- Scanners keep reporting CVE-2022-1471 on 1.33. That is expected: the mitigation is in the code that calls SnakeYAML.
