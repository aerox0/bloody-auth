# AGENTS.md — Engineering Constitution for Bloody Auth

This repository is **Bloody Auth**, a pure-Blood 1:1 port of [Better Auth](https://github.com/better-auth/better-auth) (currently pinned to `v1.7.31` at commit `4428f08025f4183537a6c29fc924d994a9f974a1`).

Every human contributor and AI coding agent working in this repository MUST adhere to the principles below.

---

## 1. Blood Toolchain & Workspace Orientation

- Run `blood guide` for Blood language syntax and laws, `blood guide std` for typed stdlib signatures, `blood guide packages` for package/workspace/capability rules, and `blood guide list` for all topics.
- Pinned toolchain: Blood `0.0.29` (`workspace.blood`). Do not change `toolchain` or `package.lock` without following [docs/upgrades.md](docs/upgrades.md).
- Workspace layout:
  - `package.blood` + `src/` — The publishable `bloody_auth` library package (`src: "src"`). Keep it directly installable via `blood pkg add` from the repository root with zero `main` entrypoints inside `src/`.
  - `settings/` — `bloody_auth_settings`: TOML configuration parser and fail-closed startup validator.
  - `server_runtime/` — `bloody_auth_server_runtime`: shared HTTP server/sidecar host runtime and pure-Blood Redis `SecondaryStorage` provider.
  - `server/` — `bloody_auth_server`: production standalone HTTP server binary (`serve <config.toml>`), always wiring `ProbeDirect.None`.
  - `tools/` — Operational CLIs (`bloody_auth_schema`, `bloody_auth_types`, `bloody_auth_admin`).
  - `examples/` — Runnable example programs and standalone server configs (verified by `blood check`).
  - `compat/` — External TypeScript/Bun parity harness, contract inventory (`compat/contracts/1.7.31.json`), coverage matrix (`compat/contracts/coverage-matrix.json`), and test-only `compat/probes/` binary.

---

## 2. Non-Negotiable Principle: 1:1 Parity with Better Auth

Bloody Auth's contract is **strict wire, schema, and behavioral parity with pinned Better Auth (`v1.7.31`)**:

1. **Upstream is the specification:** Match Better Auth's HTTP paths, methods, query/body schemas, JSON field names, HTTP status codes, error codes, `Set-Cookie` attributes, signing/encryption wire formats, and database schemas. Do not invent custom routes, renamed fields, or divergent auth semantics.
2. **Typed declarative equivalents only for JS-only APIs:** Pure Blood cannot execute arbitrary JavaScript callbacks or export npm packages. Where upstream accepts a JS callback (e.g., custom validators, hooks, or key resolvers), map it to an explicit, bounded, typed Blood configuration or DI service (`needs { ... }`), and reject unsupported JS-only options fail-closed at startup.
3. **Never silently widen or falsify coverage claims:**
   - Every compatibility claim must be backed by automated tests in `src/*_tests.blood` and/or cross-host parity tests in `compat/cases/*.test.ts`.
   - Withheld JS-only / unsupported-driver items (`status: "withheld"` in `compat/contracts/coverage-matrix.json`) must never be marked as matched.
   - Any intentional fail-closed security divergence (such as authoritative DB session checks) must be explicitly documented in `compat/contracts/coverage-matrix.json` and `docs/compatibility.md`.
4. **Database parity & additive-only schema evolution:**
   - Supported durable authorities are PostgreSQL (`sql.pg`) and pure-Blood SQLite (`sql.sqlite` / `bsqlite`). Do not add half-working stubs for MySQL, MSSQL, or MongoDB.
   - Never execute DDL at server startup or during request handling. All schema changes belong to `src/storage/schema.blood` / `src/storage/migrate.blood` and `bloody_auth_schema` (`check` / `preview` / `apply` / `generate`), and must remain additive and rollback-safe.

---

## 3. Non-Negotiable Principle: Better Auth-Grade Security Standards

Authentication code is security-critical. Hold every change to at least Better Auth's security standard—and fail closed whenever in doubt:

1. **Fail-closed defaults everywhere:**
   - Enforce `Origin` / `Referer` / `trustedOrigins` / Fetch Metadata (`Sec-Fetch-Site`, `Sec-Fetch-Mode`) CSRF checks and open-redirect validation on every mutation, callback, and redirect.
   - Reject `\r`, `\n`, and NUL bytes in all redirect locations, cookie values, and response headers.
   - Enforce explicit bounds on HTTP headers (`MAX_HEAD = 8192`), request bodies (`max_body_bytes`), stdin (`MAX_STDIN_BYTES = 65_536`), XML/DEFLATE, CBOR/WebAuthn, SCIM pages/attributes, and outbound HTTP metadata/JWKS/CIMD fetches.
   - Block SSRF to loopback/private IP ranges and cross-origin JWKS URIs on outbound fetches unless explicitly allowed in test-only fixtures.
2. **Strict server-only isolation:**
   - Operations marked `Visibility.Private` or `Policy.Trusted` (e.g., `setPassword`, `addMember`, `viewBackupCodes`, `verifyApiKey`, `signJWT`/`verifyJWT`, SCIM managed connection ops) MUST NEVER be mounted on the HTTP router or emitted into OpenAPI schemas or generated `.d.ts` declarations.
   - Test helpers and probe hooks MUST remain strictly inside `compat/probes/`. Never depend on `bloody_auth_probe` from `package.blood`, `settings/`, `server_runtime/`, `server/`, `tools/`, or `examples/`.
3. **Cryptography, secrets & zero-leak hygiene:**
   - Use constant-time comparisons for passwords, HMACs, tokens, and secrets; use `std.sys.Random` for all tokens, nonces, salts, and secrets; wipe raw secret/stdin buffers when practical.
   - Verify webhook signatures (e.g., Stripe) strictly against raw wire bytes with timestamp tolerance before parsing or mutating state.
   - Never serialize, log, or include `BETTER_AUTH_SECRET`, `BETTER_AUTH_SECRETS`, `DATABASE_URL`, `REDIS_URL`, OAuth client secrets, passwords, session cookies, or tokens in error messages, HTTP responses, `AuthLogger`, `AuthTelemetry`, `CheckSummary`, or test reports.
   - Preserve the **100% pure-Blood, zero-FFI** invariant in this repository: never add `allow_ffi` or link `crypto.awslc`/`tls.awslc` in `workspace.blood`, `package.blood`, `package.lock`, `server/`, `server_runtime/`, `settings/`, or `tools/`. Always thread `needs { crypto.Crypto, tls.Tls }` so downstream consumers can swap in AWS-LC at their own `main()`.
   - Never remove or weaken the pre-alpha cryptography/TLS notice in `docs/security.md`, `docs/compatibility.md`, or `README.md`, and never claim `securityParity: true` or `productionReady: true` without an independent specialist security audit bound to the target commit.
4. **Concurrency & single-use token integrity:**
   - Single-use tokens, OTPs, backup codes, magic links, passkey/SIWE nonces, OAuth authorization codes, SAML assertions, API key allowances, and org invitations must remain atomic / single-winner under concurrent requests across mixed hosts.

---

## 4. Verification Requirements

After making edits, always verify your work before finishing:

```sh
# 1. Typecheck all workspace packages (including library, server, tools, and examples)
blood check

# 2. Run native Blood unit tests
blood test
```

*(Pass `BLOOD_NO_VERDICT_CACHE=1` only when you explicitly need to bypass Blood's verdict cache for a cold re-check, such as after a toolchain upgrade.)*

When changing HTTP/protocol behavior, configuration, schemas, or `compat/`:

```sh
# 3. Lint and typecheck the compatibility harness
cd compat && bun run lint && bun run typecheck

# 4. Run relevant compatibility suites
bun run test cases/<relevant>.test.ts
```

When modifying `package.blood`, `workspace.blood`, or public library exports:
- Verify that an external Blood package can install `bloody_auth` via `blood pkg add` and pass `blood check`.

---

## 5. Pull Request & Documentation Discipline

- **Mandatory AI agent self-reporting:** Any AI agent creating, updating, or contributing to a pull request **MUST explicitly report itself** (tool/agent name and model) in the PR description, along with what it changed and the verification commands run, as required by [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
- Keep `README.md`, `examples/`, `docs/compatibility.md`, `docs/security.md`, `docs/operations.md`, and `compat/contracts/coverage-matrix.json` accurate and in sync with the implementation.
- Keep commits and PRs focused, clean, and free of temporary files, build artifacts, or secrets.
