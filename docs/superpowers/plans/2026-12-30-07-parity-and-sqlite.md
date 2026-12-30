# 07 · SQLite Backend, Offline Schema Generation, Secondary-Storage API Keys, Runtime DI, Passkey Attestation & Parity Polish

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Close all remaining practical Better Auth v1.7.31 functional gaps in pure Blood `0.0.28` (excluding OpenTelemetry instrumentation and MySQL/MSSQL/MongoDB): SQLite support + dialect-aware offline/live schema generation, API-Key secondary-storage mode, structured `AuthLogger` & async `BackgroundTasks` DI services, stateless `cookieCache.refreshCache`, WebAuthn vendor hardware attestation (`tpm`, `android-key`, `android-safetynet`, `apple`), OAuth discovery/JWKS TTL caching, Stripe OAuth-redirect customer creation, and dynamic `NODE_ENV=development` `exp://` origin checks.

**Architecture:** Preserve 100% pure Blood with zero FFI / zero `unsafe`. Drive PostgreSQL (`pkg/sql/pg`) and SQLite (`pkg/sql/sqlite` + `pkg/bsqlite`) from a single logical `Schema` IR and a compact `sql.Dialect` portability helper (`src/storage/dialect.blood`). Expose logging and background work as Blood DI `service` capabilities (`AuthLogger`, `BackgroundTasks`) alongside `SecondaryStorage`, `crypto.Crypto`, and `tls.Tls`.

**Tech Stack:** Blood `0.0.28`, `sql`, `sql.pg`, `sql.sqlite`, `bsqlite`, `redis`, `pool`, `http`, `crypto`, `tls`, Bun 1.3.14, TypeScript 6.0.3, oxlint.

## Global Constraints

- Keep `bloody-auth` 100% pure Blood with zero `allow_ffi` grants.
- Never leak secrets, tokens, cookies, passwords, database URLs, or Redis URLs into logs, errors, CLI output, or public reports.
- Run `blood check`, `BLOOD_NO_VERDICT_CACHE=1 BLOOD_JOBS=1 blood test`, `bun run lint`, `bun run typecheck`, and targeted `BLOODY_PAIR_MODE=all` compat suites per task.
- Review each task cleanly before advancing to the next task; commit each completed task atomically on `plan-07-parity-and-sqlite`.

## Review Focus

- SQLite `check`/`preview`/`apply` and offline `generate --format sql|blood` must match Better Auth's SQLite DDL and never run DDL from the HTTP server (7.1).
- `apiKey.storage = "secondary-storage"` must enforce atomic usage/rate-limit bounds and clean fallback semantics without leaking raw API keys (7.2).
- `AuthLogger` must strictly redact sensitive fields; `BackgroundTasks` must bound concurrency and drain cleanly on shutdown (7.3).
- Stateless `cookieCache.refreshCache` must never bypass authoritative revocation checks on `Policy.Stored` sensitive routes (7.4).
- Passkey vendor attestation (`tpm`, `android-key`, `android-safetynet`, `apple`) must fail closed on untrusted/tampered chains, mismatched nonces, or invalid signatures (7.5).
- OAuth discovery/JWKS cache must bound entries, respect TTL, and refresh on unknown `kid`; Stripe OAuth sign-ups must not break redirects on Stripe errors (7.6).

---

### Task 7.1: SQL Dialect Layer, Pure-Blood SQLite Backend (`pkg/sql/sqlite`), & Offline Schema Generation (`bloody_auth_schema generate`)

**Files:**
- Lock `sql.sqlite` & `bsqlite` in `package.lock`, `server_runtime/package.blood`, `tools/package.blood`, `compat/probes/package.blood`.
- Create `src/storage/dialect.blood`, `src/storage/sqlite_tests.blood`.
- Update `src/storage/schema.blood`, `src/storage/migrate.blood`, `src/storage/{fields,sessions,identity,verification}.blood`, feature storage queries, `src/config.blood`, `settings/settings.blood`, `server_runtime/runtime.blood`, `tools/schema.blood`, `tools/admin.blood`.
- Add `compat/cases/sqlite.test.ts` + harness support for `sqlite` database backend.

- [ ] **1.** Lock pure-Blood `sql.sqlite` + `bsqlite` (`v0.0.28`) and add `src/storage/dialect.blood`.
- [ ] **2.** Refactor `src/storage/schema.blood` and `src/storage/migrate.blood` into dialect-aware PostgreSQL + SQLite DDL/introspection/migration + offline `render_schema_sql(schema, dialect)` and `render_schema_blood_migration(schema, dialect)`.
- [ ] **3.** Port Postgres-specific SQL idioms (`CAST(? AS timestamptz)`, `FOR UPDATE`, `::text`, `::jsonb`, schema qualification) through `dialect.blood` helpers so auth flows run natively on both PostgreSQL and SQLite (`authority = "sqlite"`).
- [ ] **4.** Add `bloody_auth_schema generate <config.toml> [--dialect postgres|sqlite] [--format sql|blood] [--out <path>]` (effect-isolated: no DB connection needed).
- [ ] **5.** Verify with `src/storage/sqlite_tests.blood` (`sql.sqlite.Memory`), `compat/cases/sqlite.test.ts` (live SQLite server + Better Auth SQLite + CLI `generate`/`check`/`preview`/`apply`), and existing Postgres suites.

### Task 7.2: API-Key `secondary-storage` Mode (`storage`, `fallbackToDatabase`, `deferUpdates`)

**Files:**
- Update `src/config.blood`, `settings/settings.blood`, `src/features/api_key.blood`, `src/features/api_key_tests.blood`.
- Update `compat/harness/{profile,blood,peer}.ts`, `compat/cases/api_key.test.ts`, create `compat/cases/api_key_secondary.test.ts`.

- [ ] **1.** Add `ApiKeyStorage.SecondaryStorage`, `fallback_to_database`, and `defer_updates` to `ApiKeySettings` and TOML settings (still rejecting `storage = "secondary-storage"` at startup when `secondary_storage.enabled == false`).
- [ ] **2.** Wire `api_key.blood` CRUD, verify, usage decrement, refill, and rate-limit updates to `SecondaryStorage` (`api-key:<hash>`, `api-key:by-id:<id>`, `api-key:by-ref:<refId>`) with optional `fallbackToDatabase` read-through and `deferUpdates`.
- [ ] **3.** Verify with unit tests + cross-host Redis compat tests in `compat/cases/api_key_secondary.test.ts` across Better Auth and Blood.

### Task 7.3: Structured `AuthLogger` DI (`options.logger`) & Pluggable `BackgroundTasks` DI (`options.advanced.backgroundTasks`)

**Files:**
- Create `src/host/logger.blood`, `src/host/background.blood`, `src/host/runtime_services_tests.blood`.
- Update `src/config.blood`, `settings/settings.blood`, `server_runtime/runtime.blood`, `compat/cases/runtime_services.test.ts`.

- [ ] **1.** Implement `pub service AuthLogger` (`None`, `Stderr`, `Memory`) honoring `options.logger.{disabled, level, disableColors}` with strict secret redaction.
- [ ] **2.** Implement `pub service BackgroundTasks` (`Inline`, `Scoped` bounded worker pool with clean drain on shutdown) and wire post-reply tasks (delivery/Stripe/API-key deferred updates) through it.
- [ ] **3.** Verify with unit tests + compat tests (`compat/cases/runtime_services.test.ts`).

### Task 7.4: Stateless `cookieCache.refreshCache` Mode

**Files:**
- Update `src/config.blood`, `src/auth/cache.blood`, `src/auth/session.blood`, `src/auth/cache_tests.blood`, `compat/cases/session_cache.test.ts`.

- [ ] **1.** Honor `SessionCacheRefresh.Enabled` / `Custom { update_age_seconds }` when stateless cookie-cache refresh is enabled, re-signing Compact/JWT/JWE cache cookies when past `updateAge` while preserving authoritative DB verification on `Policy.Stored` sensitive routes.
- [ ] **2.** Verify with unit tests + compat tests.

### Task 7.5: Passkey Vendor Hardware Attestation (`tpm`, `android-key`, `android-safetynet`, `apple`)

**Files:**
- Create `src/features/passkey_attestation.blood`, `src/features/passkey_attestation_tests.blood`.
- Update `src/config.blood`, `settings/settings.blood`, `src/features/passkey.blood`, `compat/cases/passkey.test.ts`.

- [ ] **1.** Implement pure-Blood X.509 cert-chain / extension parsing and verification for `tpm`, `android-key`, `android-safetynet`, and `apple` WebAuthn attestation statement formats with configurable trust anchors (`attestation_trust_anchors`) and fail-closed verification.
- [ ] **2.** Verify with synthetic positive + tamper/untrusted negative unit and compat tests.

### Task 7.6: OAuth Discovery/JWKS TTL Cache, Stripe OAuth-Redirect Customer Creation, Dynamic Expo `exp://` Dev Check, Matrix & Release PR

**Files:**
- Create `src/oauth/discovery_cache.blood`, `src/oauth/discovery_cache_tests.blood`.
- Update `src/oauth/flow.blood`, `src/features/stripe.blood`, `src/features/expo.blood`, `src/http/origin.blood`.
- Update `compat/contracts/{coverage-matrix.json,1.7.31.json}`, `compat/cases/{inventory,coverage,report_emitter}.test.ts`, `docs/{compatibility,security}.md`, `THIRD_PARTY_NOTICES.md`.

- [ ] **1.** Add bounded TTL cache (in-memory + optional `SecondaryStorage`) for OAuth/OIDC discovery & JWKS with unknown-`kid` refresh.
- [ ] **2.** Wire Stripe `createCustomerOnSignUp` on OAuth callback new-user creation paths (preserving redirect success on Stripe failure with warning log).
- [ ] **3.** Evaluate `NODE_ENV=development` `exp://` trusted origin per request instead of only at settings load.
- [ ] **4.** Update coverage matrix, regenerate `1.7.31.json`, update docs & notices, run full verification, and open the PR.
