# Bloody Auth Compatibility Guide

Compatibility claims for **Bloody Auth** are derived strictly from executed, redacted compatibility reports (`PublicReport`) evaluated against the pinned upstream inventory and interaction contracts—never from manual checklists or partial runs.

## Pinned Baseline

Every compatibility verdict is bound to explicit software revisions and database versions:

| Component | Pinned Value |
| --- | --- |
| Upstream Reference | Better Auth `v1.7.31` at commit `4428f08025f4183537a6c29fc924d994a9f974a1` (independent checkout outside this repository with verified `pnpm-lock.yaml` SHA-256) |
| Consumer SDK | Published `better-auth@1.7.31` installed independently in `compat/node_modules` |
| Runtime | Pure Blood `0.0.29` (library `src/` + standalone server `server/`, with pluggable `crypto.Crypto` / `tls.Tls` DI) |
| Database Authority | PostgreSQL 16 via `sql.pg` (`SHOW server_version` recorded in every report) and pure-Blood SQLite via `pkg/bsqlite` + `pkg/sql/sqlite` (zero FFI) |
| Suite Contract | `compat/contracts/1.7.31.json`, `compat/contracts/coverage-matrix.json`, `compat/contracts/interactions.json` (`suiteVersion: 1.7.31-compat.1`) |

Compatibility with other Better Auth 1.x versions or older SDK releases is never inferred from a single pinned release.

## How Compatibility Claims Are Derived

1. **Upstream Contract Inventory (`compat/contracts/1.7.31.json`)**: Extracted deterministically from the pinned Better Auth TypeScript AST (`compat/harness/inventory.ts`), tracking 844 rows across HTTP routes, server-only library operations, social providers, generic OAuth presets, options, allowed values, companion package/plugin exports, and upstream security tests.
2. **Interaction & Risk Matrix (`compat/contracts/interactions.json`)**: Expands required cases beyond single-route rows:
   - **Session cache cross-product**: **48** base permutations (`4 strategies: disabled | compact | jwt | jwe` × `2 deferredRefresh: off | on` × `3 validity: valid | expired | revoked` × `2 issuers: upstream | blood`), doubled across `2 readKinds: ordinary | sensitive` = **96** required cache cases.
   - **ID & Schema Naming Matrix**: **8** pairs (`text | uuid | serial | configured` × `default | mapped`).
   - **Valid Interacting Feature Pairs**: Cross-feature combinations such as `two_factor+organization`, `two_factor+phone_number`, `bearer+oauth_popup`, `oauth_provider+device_authorization`, `sso+scim`, `stripe+organization`, `i18n+open_api`, `multi_session+custom_session`, `admin+session_refresh`, `api_key+organization`, `recovery+key_rotation`, `organization+dynamic_roles`, and `additional_fields+custom_session`.
   - **Explicit Rejection Pairs**: Incompatible or disabled combinations that must fail closed (unsupported cache strategies, missing JWT capability for OAuth provider, device grant without OAuth provider, missing PostgreSQL authority, disabled sibling routes, standalone refusal of probe-only hooks, withheld JS callbacks/secondary storage modes, unsupported vendor passkey attestation).
   - **Named Mixed-Host Races**: Single-winner concurrent races across mixed upstream/Blood hosts (one-time-token verify, API-key last-allowance verify, organization invitation accept, email/phone OTP lockout, magic-link redeem, passkey/SIWE nonce, OAuth code/refresh rotation, SAML assertion replay, SCIM user duplicate & decommission fencing, Electron PKCE token replay, password reset redemption, admin ban during refresh, and two-factor backup code redemption).
   - **Both Blood Host Modes**: `embedded` and `standalone` across all 7 pairings (`upstream/upstream`, `blood/blood`, `upstream/blood`, `blood/upstream` for each Blood host mode).
   - **Upstream Security Regressions**: Revoked-session cookie-cache denial, CSRF/origin checks, CRLF header injection, raw-byte Stripe webhook verification, untrusted mobile custom-scheme redirects, private-field omission in generated declarations, server-only route non-exposure, open-redirect rejection, cross-origin JWKS/CIMD SSRF protections, and pending 2FA session isolation.
3. **Redacted Evidence & Strict Qualification (`compat/harness/report.ts`, `compat/harness/coverage.ts`)**:
   - `report(run)` redacts traces and outcomes into allowlisted `PublicReport` artifacts containing zero cookies, passwords, tokens, database URLs, or raw payload data.
   - `requiredCases(inventory)` expands all non-withheld inventory rows (`covered` + genuinely `uncovered` Blood-compatible rows) and `interactions.json` matrices into unique `CaseKey` requirements, while `withheldCases(inventory)` tracks pure-Blood design exclusions explicitly (`349` JS/npm exports, arbitrary JS callbacks, experimental OpenTelemetry instrumentation, and non-PostgreSQL/SQLite Kysely dialects such as MySQL/MSSQL).
   - `qualify(required, reports, expectedProvenance?, withheld?)` returns `complete: true` **only** when every required case has consistent `"match"` evidence under matching provenance (Better Auth commit/version/SDK pin, repository commit, Blood version/commit, `suiteVersion`, and PostgreSQL version) with:
     - zero missing cases (`gaps.length === 0`),
     - zero skipped cases (`skipped.length === 0`),
     - zero failed/error cases (`failed.length === 0`),
     - zero contradictory outcomes across reports (`conflicts.length === 0`),
     - zero withheld cases falsely claimed as matched (`withheld_case_claimed_matched`), and
     - zero stale or mismatched provenance entries (`stale.length === 0`).
   - `publishUncovered(verdict)` serializes uncovered keys and summary counts with strict field allowlisting and provenance sanitization so no secrets or data payloads can be published.

## Current Covered Scope (`495` Covered / `349` Withheld / `0` Uncovered of `844` Inventory Rows)

As recorded in `compat/contracts/coverage-matrix.json`, the current claim boundary is:

- `fixtureOnly`: `true` (tested against controlled offline peers, delivery sinks, and local PostgreSQL 16 fixtures)
- `productionInterop`: `false`
- `securityParity`: `false`

| Area | Covered Rows | Notes |
| --- | ---: | --- |
| Core HTTP & library (`setPassword`) | 33 | All 30 HTTP paths, 32 method/path pairs, and server-only `setPassword` |
| Social providers & One Tap | 37 | 36 social providers + `oneTapCallback` (withheld JS `clientAssertion`/`private_key_jwt` callbacks rejected) |
| Two-Factor Authentication | 10 | TOTP, OTP, backup codes, trust device, server-only `viewBackupCodes`/`generateTOTP` |
| Organization, Teams & Dynamic Roles | 37 | 23 base + 9 team + 5 dynamic-role rows (`addMember` server-only) |
| Generic OAuth Presets | 10 | All 10 bundled presets |
| OAuth Popup & Proxy | 3 | `oauthPopupStart`, `oAuthProxy`, `oauthProxyCompletion` |
| Admin | 15 | Roles, bans, impersonation, session revocation, permissions |
| Anonymous & Username | 4 | Guest upgrade, username normalization and uniqueness |
| Email OTP & Phone Number | 17 | 11 email-OTP + 6 phone-number rows including server-only helpers |
| Magic Link | 2 | `signInMagicLink`, `magicLinkVerify` |
| Multi-Session, Custom Session & Additional Fields | 6 | 3 multi-session, custom-session `/get-session`, user/session `additionalFields` |
| One-Time Token | 2 | `generateOneTimeToken`, `verifyOneTimeToken` (bearer hook verified in `cases/one_time_token.test.ts`) |
| API Key | 7 | 5 HTTP + 2 server-only (`deleteAllExpiredApiKeys`, `verifyApiKey`) |
| JWT & JWKS | 4 | `getJwks`, `getToken`, server-only `signJWT`/`verifyJWT` |
| Passkey (WebAuthn) | 7 | Registration, authentication, CRUD |
| SIWE | 3 | `getSiweNonce`, `getNonce`, `verifySiweMessage` |
| Device Authorization | 5 | `deviceCode`, `deviceToken`, `deviceVerify`, `deviceApprove`, `deviceDeny` |
| OAuth 2.1 / OIDC Provider, Tokens & Resources | 37 | 22 provider + 8 token/OIDC + 7 protected-resource rows |
| Enterprise SSO & SAML | 16 | OIDC SSO + SAML metadata, ACS, SLO |
| SCIM Provisioning | 26 | 17 HTTP discovery/User/Group + 9 server-only connection/reconciliation ops |
| Expo & Electron | 4 | Mobile authorization proxy and Electron PKCE transfer/token handoff |
| Stripe Billing & Webhooks | 7 | Raw-byte webhook verification and subscription routes |
| OpenAPI | 2 | Public schema generation and reference HTML |
| Upstream Security Test Checkpoints | 30 | All 30 pinned `security-test` checkpoints verified in `compat/cases/*.test.ts` |
| Core Options & Allowed Values | 171 | 151 additional implemented & compat-tested core options + 20 allowed values (plus 2 `additionalFields` counted above = 153 options; includes `cases/core_options.test.ts`, `cases/secondary_storage.test.ts`, and `cases/sqlite.test.ts` covering native SQL JOINs `options.advanced.database.joins`, pure-Blood SQLite, `AuthLogger` DI, `BackgroundTasks` DI, non-experimental `AuthTelemetry` DI, and stateless `cookieCache.refreshCache`) |
| **Total Covered Upstream Rows** | **495 / 844** | **100% of Blood-compatible upstream surface: HTTP routes (215), providers (36), library ops (31), presets (10), security tests (30), options (153), allowed values (20)** |
| **Explicitly Withheld by Pure-Blood Design** | **349 / 844** | 257 JS/npm/plugin/client exports, 4 non-Postgres/SQLite allowed values (`mysql`, `mssql`), 88 JS callback/ORM/experimental-instrumentation options (`status: "withheld"`) |
| **Genuinely Uncovered Blood-Compatible Rows** | **0 / 844** | **0 uncovered gaps** |

Combined with the `154` interaction cases (`compat/contracts/interactions.json`), a full passing run matches **`649 / 649`** (`100%`) required compatibility cases (`compatibilityComplete: true`, `0` gaps, `0` stale, `349` explicitly tracked withheld rows).

Additional host capabilities verified by dedicated suites without inflating upstream JavaScript export counts: Bearer auth (`cases/one_time_token.test.ts`), CAPTCHA & HIBP (`cases/checks.test.ts`), MCP & CIMD (`cases/mcp.test.ts`), i18n localization (`cases/public_metadata.test.ts`), generated TypeScript declarations (`cases/declarations.test.ts`), 6 reactive frontend SDK bindings + SSR (`cases/bindings.test.ts`), privileged admin CLI + isolated test helpers (`cases/tools.test.ts`), Redis secondary storage via Blood DI + pure-Blood `pkg/redis` (`cases/secondary_storage.test.ts`), pure-Blood SQLite authority + offline `bloody_auth_schema generate` (`--format sql|blood`) + bidirectional `bun:sqlite` ↔ `pkg/bsqlite` interop (`cases/sqlite.test.ts`), API-key `secondary-storage`/`fallbackToDatabase`/`deferUpdates` (`src/features/api_key_secondary_tests.blood`), structured `AuthLogger`, bounded `BackgroundTasks`, and non-experimental `AuthTelemetry` DI (`src/host/runtime_services_tests.blood`), stateless `cookieCache.refreshCache` (`src/auth/cache_tests.blood`), pure-Blood Passkey vendor hardware attestation (`apple`, `android-key`, `android-safetynet`, `tpm` in `src/features/passkey_attestation_tests.blood`), OAuth discovery/JWKS bounded TTL cache (`src/oauth/discovery_cache.blood`), Stripe `createCustomerOnSignUp` on OAuth/SSO callback redirects (`src/features/stripe.blood`), OAuth Provider `scopeExpirations` & cross-request social/SSO `oauth_query` continuation (`src/features/oauth_provider_parity_tests.blood`), RFC 7523 `private_key_jwt` for social (Microsoft/Vercel) & SSO OIDC plus `defaultSSO` SAML/keys (`src/oauth/client_assertion_tests.blood`), SSO `SecondaryStorage` domain verification + RFC 1035 DNS-over-TCP fallback on `TC=1` (`src/features/sso_tests.blood`), SIWE EIP-1271 smart-contract verification (`src/features/siwe_tests.blood`), SAML HTTP-POST binding & remote IdP metadata fetch (`src/features/saml_codec_tests.blood`), flat composite DI defaults (`bloody_auth.Defaults`, `DefaultsWithKdfBudget`, `Runtime`, `RuntimeWithKdfBudget` in `src/runtime.blood`), lazy once-per-host embedded OAuth/MCP resource seeding (`src/features/oauth_resource.blood`), external-project differential parity regressions (`src/parity_regression_tests.blood`), opt-in pure-Blood RFC 6455 WebSocket auth & `WsSocket` lifecycle (`bloody_auth.ws` in `src/ws/`, zero core route/schema/OpenAPI changes; see `docs/websockets.md`), and downstream AWS-LC `crypto.Crypto` / `tls.Tls` DI replacement (`cases/awslc_di.test.ts`).

## Explicitly Withheld Surface & Security Warning

### Withheld JavaScript Package Exports & Callbacks

Bloody Auth is a pure Blood implementation and provides **no JavaScript runtime or npm package export surface**. Upstream JavaScript plugin exports, client exports, package subpaths, locale bundles, non-PostgreSQL/SQLite Kysely dialects (MySQL/MSSQL), experimental OpenTelemetry instrumentation, and arbitrary JavaScript callbacks (`349` rows total) are explicitly marked `status: "withheld"` in `compat/contracts/coverage-matrix.json` and `compat/contracts/1.7.31.json`. They are excluded from required compatibility gaps, reported explicitly in `withheld` / `withheldCount`, and fail closed (`withheld_case_claimed_matched`) if any report attempts to claim them as matched.

### Unaudited Pre-Alpha Blood Cryptography and TLS Warning

> **WARNING:** Blood `0.0.29` ships pluggable `crypto.Crypto` and `tls.Tls` dependency-injection capabilities, and upstream Blood standard-library cryptography/TLS audit is owned by the Blood maintainers. By default, Bloody Auth's built-in entrypoints provide `crypto.Unaudited` and `tls.Unaudited` (**unaudited pre-alpha** software) to keep the repository 100% pure Blood with zero FFI. Downstream developers may swap in `crypto.awslc.Sys, crypto.awslc.Live, tls.awslc.Sys, tls.awslc.Live` at their `main()` entrypoint without modifying `bloody_auth` (verified by `compat/cases/awslc_di.test.ts`; see `docs/security.md`). Pure-Blood auth codecs (including AES-CBC/GCM, A256CBC-HS512, XChaCha20-Poly1305, RSA/JOSE, WebAuthn, EIP-191/secp256k1, SAML XMLDSig/XMLEnc, and NFKC normalization) have **not** undergone independent specialist security review. Do **not** infer production readiness or security parity from passing compatibility tests.

### Session Authority Divergence

Built-in Blood routes resolve sessions authoritatively against PostgreSQL (`disableCookieCache=true`) so a stale or revoked `session_data` cookie cache cannot authorize protected routes, while aligning `Policy.Session` vs `Policy.Stored` and suppressing redundant `Set-Cookie: session_data` re-emission on fresh non-sensitive middleware checks for wire parity. Where upstream `sessionMiddleware`/`freshSessionMiddleware` may trust a valid cache cookie, Blood is intentionally stricter and fails closed; this divergence is explicitly disclosed in `compat/contracts/coverage-matrix.json`.

## Running Checks, Probes, and Compatibility Locally

### Prerequisites

- Blood `0.0.29` on `PATH` (`blood --version`)
- Bun (compat runner, test harness, and reference peer) and Node 26 / pnpm 12.23.0 (building the external Better Auth reference checkout on cold cache)
- Docker (disposable PostgreSQL 16 container) and Playwright Chromium
- Sibling pinned Better Auth checkout at `../better-auth` on commit `4428f08025f4183537a6c29fc924d994a9f974a1`

### Commands

```sh
# 1. Blood typecheck and native unit tests (set BLOOD_NO_VERDICT_CACHE=1 to force a cold run)
BLOOD_JOBS=1 blood check
BLOOD_JOBS=1 blood test

# 2. Compatibility harness lint and strict TypeScript check
cd compat
bun run lint
bun run typecheck

# 3. Pure coverage qualification, contract inventory, and redacted trace reports
bun run test cases/coverage.test.ts cases/inventory.test.ts cases/trace.test.ts

# 4. Native Blood transport/format probes
bun run test cases/native.test.ts cases/probes.test.ts cases/vectors.test.ts

# 5. Frontend SDK bindings and SSR framework fixtures
bun run test cases/bindings.test.ts

# 6. Full compatibility suite across all 7 pairings and both Blood host modes
BLOODY_PAIR_MODE=all bun run test

# 7. Aggregate redacted PublicReport files and emit uncovered keys (no secrets/payloads)
bun harness/coverage.ts \
  --inventory contracts/1.7.31.json \
  --reports-dir /path/to/public-reports \
  --out /path/to/coverage-summary.json
```
