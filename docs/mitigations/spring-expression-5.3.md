<!-- Copyright 2026 the ltsboot contributors. SPDX-License-Identifier: Apache-2.0 -->
# Mitigation: Spring Expression (SpEL) 5.3.39.x (CVE-2026-41850, CVE-2026-59431)

- **Status:** accepted by the maintainer 2026-12-02 (2026-12-02, T-3.8.4; `CVE-2026-41850` triaged in T-3.4, `CVE-2026-59431` added 2026-11-28 in T-6.1.9)
- **Applies to:** `org.springframework:spring-expression` 5.3.39 / `framework53-lts` 5.3.39.x
- **Related specs / records:** `docs/specs/CVE-2026-41850.md`, `docs/specs/CVE-2026-41851.md`, `docs/specs/CVE-2026-59431.md`, `state/triage/t618-part-a.json` (group `G-fw-spel-maxops`)

## CVE-2026-41850: algorithmic DoS via unbounded SpEL evaluation

Upstream's fix (`76a36dfd70` in Framework 6.2.19 / `2c18c33ce0` on `main`) adds an operation counter (`spring.expression.maxOperations`, default `10000`, `ExpressionState.trackOperation(...)`, and new public API `SpelParserConfiguration.getMaximumOperations()`) across 42 files (~615 insertions across ~35 AST node classes). Because of its footprint and new public API, it is recorded as a documented mitigation in `framework53-lts` (whereas the bounded regex-cache fix for `CVE-2026-41851`, `OpMultiply` limit for `CVE-2026-41849`, power-result size limit for `CVE-2026-47886`, and `SimpleEvaluationContext` hardening for `CVE-2026-59283` and `CVE-2026-59430` are backported in `framework53-lts`).

## CVE-2026-59431: SpEL collection selection operations accounting

The upstream advisory (fixed in OSS Framework 7.0.11 / 6.2.21, commit `37c9d20d1330e1de6b9d25040d901e4a99362e32`, `'Track each element in SpEL selection operations'`) fixes a bypass of the `maxOperations` limit introduced for `CVE-2026-41850`, where `Selection` (`.?[...]`, `.^[...]`, `.$[...]`) did not track each evaluated element against `maxOperations`. Because `framework53-lts` 5.3.39.x has **no `maxOperations` counter** (`Selection.java:50` has no `trackOperation`; `git grep 'trackOperation|maxOperations'` returns no match in `spring-expression`), there is no `maxOperations` limit to bypass. It is therefore classified **`partial`**: the specific counter-bypass does not exist, while the underlying DoS from evaluating untrusted SpEL collection selection expressions is the same risk covered by `CVE-2026-41850`.

If a backport of `CVE-2026-41850` (`maxOperations`) is ever approved for `framework53-lts`, `CVE-2026-59431` should be applied on top as a 2-file addition (`Selection.java`, `OperatorBetween.java`) in group `G-fw-spel-maxops`.

## Is your application exposed?

- **Static, developer-authored SpEL is not exposed.** Expressions written in source code or trusted configuration (`@Value`, `@PreAuthorize`, `@Cacheable`, `@EventListener`, Spring Security URL/method rules) are unaffected unless untrusted user input is concatenated directly into the expression string itself.
- **You are exposed** if your application passes user-controlled or untrusted strings to `SpelExpressionParser.parseExpression(...)` (or `ExpressionParser.parseExpression(...)`) for dynamic rules, filters, templates, or computed fields.

## Controls

1. **Do not evaluate untrusted SpEL expressions.** Replace user-supplied SpEL with a structured query/rule model (JSON AST, allow-listed field/operator predicates, or a purpose-built non-Turing-complete expression language with explicit cost bounds).
2. **If evaluating untrusted expressions is unavoidable, harden parser, context, inputs, and execution:**
   - **Restrict the evaluation context and parser:** Always use `SimpleEvaluationContext.forReadOnlyDataBinding().build()` (never `StandardEvaluationContext`) and disable auto-grow and SpEL compilation in `SpelParserConfiguration`:
     ```java
     SpelParserConfiguration parserConfig = new SpelParserConfiguration(
             SpelCompilerMode.OFF, null, false, false, 0);
     ExpressionParser parser = new SpelExpressionParser(parserConfig);
     EvaluationContext context = SimpleEvaluationContext.forReadOnlyDataBinding().build();
     ```
     *(Note: `framework53-lts` also disables SpEL compilation in `SimpleEvaluationContext` via `CVE-2026-59283` and removes reflective `ObjectToObjectConverter`/`IdToEntityConverter` via `CVE-2026-59430`.)*
   - **Validate expression input and bound data before parsing:**
     - Cap expression length (e.g. `<= 256` characters) and nesting depth (parentheses/brackets).
     - Reject expensive operators when not needed — in particular collection selection/projection (`?[`, `^[`, `$[`, `![`), exponentiation (`^`), and regex `matches`.
     - Bound the size of any `Collection` or `Map` exposed on the root object or variables before evaluating an expression against it.
   - **Isolate execution with a timeout and bounded thread pool:** Run untrusted evaluations on a dedicated bounded `ExecutorService` with a strict `Future.get(timeout, TimeUnit.MILLISECONDS)` budget (and cancel/reject on timeout), combined with per-client rate limiting at the API edge.

## Detection

- Search the codebase for dynamic SpEL parsing: `grep -rnE "SpelExpressionParser|ExpressionParser|parseExpression" src`.
- Audit every call site to confirm the expression argument is a compile-time constant or strictly validated/allow-listed.
- Scanners reporting `CVE-2026-41850` and `CVE-2026-59431` on `spring-expression` 5.3.39.x are expected while `maxOperations` remains documented-mitigation only.
