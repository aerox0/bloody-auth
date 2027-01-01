# Bloody Auth Security Model & Dependency Audit

This document defines the threat model, pure-Blood runtime dependency audit, security controls, residual risks, and independent specialist review record for **Bloody Auth**.

> **CRITICAL PRE-ALPHA CRYPTOGRAPHY & TLS WARNING:**
> Bloody Auth targets **Blood `0.0.29`**, whose official documentation explicitly notes that its native standard-library cryptography and TLS implementations are **unaudited pre-alpha software** (an independent audit of Blood's native stdlib is owned by the Blood maintainers; see [Blood v0.0.29 `pkg/README.md`](https://github.com/anomalyco/blood/blob/v0.0.29/pkg/README.md)). Blood `0.0.29` ships pluggable `crypto.Crypto` (19 operations including HMAC, PBKDF2-SHA256, AES-GCM, Ed25519, P-256, P-384, and RSA-PKCS1/PSS) and `tls.Tls` dependency injection so downstream consumers can swap `crypto.Unaudited`/`tls.Unaudited` for statically linked AWS-LC (`crypto.awslc` with `caps: [.Random]` / `tls.awslc`) at their `main()` entrypoint without modifying `bloody_auth` (see §3.3 and `compat/cases/awslc_di.test.ts`). JOSE/JWT/JWE/JWK/JWKS operations are delegated to [`bloody_jose`](https://github.com/aerox0/bloody-jose) (100% pure Blood, zero FFI, `caps: [.Clock, .Random]`), whose `PureCrypto` backend is likewise unaudited when paired with `crypto.Unaudited`; consumers requiring native AWS-LC acceleration for `A*CBC-HS*`, `AES-KW`, `A192GCM`, `PBES2-HS384`/`512`, `RSA-OAEP*`, `P-521`, `X25519`/`ECDH-ES`, and `ML-DSA` can optionally swap `bloody_jose.JoseCrypto` to [`bloody_jose_awslc`](https://github.com/aerox0/bloody-jose-awslc) (`allow_ffi: true`, pinned `anomalyco/awslc` `v5.19.0-1`). In addition, Bloody Auth keeps a thin Better Auth JWT/JWE adapter (`src/crypto/jose.blood`), a legacy SAML RSA-SHA1/1024-bit helper (`src/features/saml_crypto.blood`), and pure-Blood protocol codecs over `std` primitives (`HMAC-SHA-1` TOTP, WebAuthn/CBOR verification, EIP-191/secp256k1 SIWE recovery, SAML XML canonicalization/XMLDSig/XML Encryption/DEFLATE, and Unicode NFKC/SpecialCasing). **Independent specialist security review is currently `Pending`.** Passing compatibility tests proves behavioral parity against controlled fixtures—it does **not** establish production security parity.

---

## 1. Runtime Targets & Trust Boundaries

Every member of `workspace.blood` has a distinct deployment role and capability surface:

| Workspace Member | Package / Binaries | Deployment Role | Network Listeners | Privileged / Test Surface |
| --- | --- | --- | --- | --- |
| `package.blood` + `src/` | `bloody_auth` (library) | Embedded pure-Blood auth library (`configure`, `handle`, `invoke`, `inspect_schema`, `preview`, `apply`, `declarations`, flat composite `Defaults` / `DefaultsWithKdfBudget` / `Runtime` / `RuntimeWithKdfBudget` layers, and lazy once-per-host `oauth_resource_ensure_seeded`) | None (host-provided) | Server-only `Policy.Trusted` / `Visibility.Private` operations require explicit `TrustedContext { trusted: true }`; never exposed via HTTP router |
| `settings/` | `bloody_auth_settings` (library) | TOML config loader, environment-reference resolver, fail-closed startup validator | None | Reads `[server]`/`[auth]` settings and env vars; rejects inline secrets where env references are required |
| `server/` | `bloody_auth_server` (`bloody_auth_server.main`) | Production standalone HTTP host (`serve <config.toml>`) | Separate public auth listener (`[server] host:port`) + private readiness listener (`[server] ready_host:ready_port`) | Supplies `ProbeDirect.None` — zero test fixtures, zero probe hooks, zero runtime DDL |
| `server_runtime/` | `bloody_auth_server_runtime` (library) | Shared HTTP server/sidecar host runtime library imported by `server/` and `compat/probes/` | Provided by caller (`serve` / `sidecar`) | No `entry` root; standalone caller wires `ProbeDirect.None` |
| `tools/` | `bloody_auth_schema` (`bloody_auth_schema.main`), `bloody_auth_types` (`bloody_auth_types.main`), `bloody_auth_admin` (`bloody_auth_admin.main`) | Operational CLIs: schema `check`/`preview`/`apply` (Postgres & SQLite) + offline `generate` (`--format sql\|blood`), strict `.d.ts` generation, privileged `secret`/`check`/`create-admin` | None | `bloody_auth_admin create-admin` reads JSON from private stdin only (`MAX_STDIN_BYTES = 65_536`), never CLI argv, and never binds HTTP |
| `compat/probes/` | `bloody_auth_probe` (`main`, `transport`, `formats`, `schema`) | **Test-only** harness binary (`fixture_login`, hook/delivery capture, direct-call IPC) | Localhost test harness only | **Never linked** into `src/`, `settings/`, `server/`, or `tools/` |

---

## 2. Dependency & Capability Audit (`workspace.blood` + `package.lock`)

### Pure-Blood Runtime Verification

- **Zero native crypto wrappers, zero FFI, zero Node.js runtime service in this repository.** All shipped production targets in `bloody-auth` compile strictly under Blood `0.0.29` with zero `allow_ffi` grants and zero C/Rust/OpenSSL/Node runtime bindings. Downstream consumers may optionally opt into Blood's statically linked `crypto.awslc` / `tls.awslc` providers in their own application `main()` via Blood dependency injection.
- All JavaScript/TypeScript packages in `compat/package.json` (`better-auth@1.7.31`, `pg`, `tough-cookie`, `oxlint`, `oxlint-tsgolint`, `playwright`, `typescript`, `esbuild`, framework bindings) live **exclusively** in the external compatibility test harness and are never compiled into or shipped with any Blood binary.

### Locked Runtime Dependencies (`package.lock`)

All 15 locked runtime dependencies (plus `verify` as `test_only`) in `package.lock` resolve to the pinned Blood `v0.0.29` monorepo tag at commit `e81cbcb1b714fe58b5f7105029795fb684385674` or `aerox0/bloody-jose` tag `v0.5.0` (`2fa796541d70ca6b08faa94fea9208ef708e12b7`) with verified BLAKE3 content hashes:

| Locked Package | Source / Path | Pinned Ref / Commit | BLAKE3 Hash | Transitive Deps | Declared Capabilities |
| --- | --- | --- | --- | --- | --- |
| `bloody_jose` | `aerox0/bloody-jose` | `refs/tags/v0.5.0` (`2fa79654...`) | `blake3:02796002...4acf16d4` | `crypto` | `.Clock`, `.Random` |
| `bsqlite` | `pkg/bsqlite` | `e81cbcb1b714fe58b5f7105029795fb684385674` | `blake3:e77b922a...6b32795e` | none | `.Clock`, `.Fs`, `.Random`, `.Stdio` |
| `crypto` | `pkg/crypto` | `refs/tags/v0.0.29` (`e81cbcb1...`) | `blake3:bb934588...80ef4abb` | none | none |
| `html` | `pkg/html` | `e81cbcb1b714fe58b5f7105029795fb684385674` | `blake3:c923c8d8...3fafcbf` | none | none |
| `http` | `pkg/http` | `refs/tags/v0.0.29` (`e81cbcb1...`) | `blake3:5b107830...f7ab366` | `html`, `schedule`, `tls`, `tls.io` | `.Clock`, `.Fs`, `.Net`, `.Process`, `.Random`, `.Scheduler` |
| `pg` | `pkg/pg` | `refs/tags/v0.0.29` (`e81cbcb1...`) | `blake3:7a1c9451...a68280c` | `crypto`, `tls`, `tls.io` | `.Clock`, `.Fs`, `.Net`, `.Random` |
| `pool` | `pkg/pool` | `refs/tags/v0.0.29` (`e81cbcb1...`) | `blake3:8c04eb64...27e999c` | none | none |
| `redis` | `pkg/redis` | `refs/tags/v0.0.29` (`e81cbcb1...`) | `blake3:fe69f69d...1d5656e` | `tls`, `tls.io` | `.Clock`, `.Fs`, `.Net`, `.Random` |
| `schedule` | `pkg/schedule` | `e81cbcb1b714fe58b5f7105029795fb684385674` | `blake3:31fc3f5d...a720351` | none | `.Clock` |
| `sql` | `pkg/sql` | `refs/tags/v0.0.29` (`e81cbcb1...`) | `blake3:2d376e9b...2451b4d` | none | `.Clock` |
| `sql.pg` | `pkg/sql/pg` | `refs/tags/v0.0.29` (`e81cbcb1...`) | `blake3:5b62c0eb...40e2365` | `crypto`, `pg`, `pool`, `sql`, `tls` | `.Clock`, `.Fs`, `.Net`, `.Random` |
| `sql.sqlite` | `pkg/sql/sqlite` | `refs/tags/v0.0.29` (`e81cbcb1...`) | `blake3:c38f0276...98ed7b` | `bsqlite`, `sql` | `.Clock`, `.Fs`, `.Random`, `.Stdio` |
| `tls` | `pkg/tls` | `refs/tags/v0.0.29` (`e81cbcb1...`) | `blake3:c13f4fce...39fece2` | none | `.Fs` |
| `tls.io` | `pkg/tls/io` | `e81cbcb1b714fe58b5f7105029795fb684385674` | `blake3:17013d8e...ae6ba5e` | `tls` | `.Fs`, `.Net` |
| `toml` | `pkg/toml` | `refs/tags/v0.0.29` (`e81cbcb1...`) | `blake3:e6099072...cc58b24` | none | none |
| `verify` _(test_only)_ | `pkg/verify` | `refs/tags/v0.0.29` (`e81cbcb1...`) | `blake3:1d51e4a7...ed531b1` | none | none |

### Workspace Capability Grants (`workspace.blood`)

- `Grant { via: ["http", "schedule"], source: .Blood, caps: [.Clock] }`
- `Grant { via: ["http", "tls.io"], source: .Blood, caps: [.Fs, .Net] }`
- `Grant { via: ["sql.sqlite", "bsqlite"], source: .Blood, caps: [.Clock, .Fs, .Random, .Stdio] }`

Package-level capability scopes:
- `bloody_auth`: `[.Clock, .Fs, .Net, .Process, .Random, .Scheduler, .Stdio]` (direct deps: `crypto`, `http`, `sql`, `tls`, `bloody_jose`; `test_deps`: `sql.sqlite`)
- `bloody_auth_settings`: `[.Clock, .Env, .Fs, .Net, .Process, .Random, .Scheduler, .Stdio]` (direct deps: `bloody_auth`, `toml`)
- `bloody_auth_server`: `[.Clock, .Env, .Fs, .Net, .Process, .Random, .Scheduler, .Stdio, .Tty]` (direct deps: `bloody_auth`, `bloody_jose`, `crypto`, `tls`, plus via `bloody_auth_server_runtime`: `bloody_auth_settings`, `http`, `pg`, `pool`, `redis`, `sql`, `sql.pg`, `sql.sqlite`)
- `bloody_auth_schema` / `bloody_auth_types` / `bloody_auth_admin` (`tools/package.blood`): `[.Clock, .Env, .Fs, .Net, .Process, .Random, .Scheduler, .Stdio, .Tty]` (direct deps: `bloody_auth`, `bloody_auth_settings`, `pg`, `redis`, `sql`, `sql.pg`, `sql.sqlite`)

External library consumers that do not declare `bloody_jose` directly also add:
- `Grant { via: ["bloody_auth", "bloody_jose"], source: .Git { url: "https://github.com/aerox0/bloody-jose.git" }, caps: [.Clock, .Random] }`

---

## 3. Threat Model & Controls

### 3.1 Input Bounds & Parser Hardening

- **HTTP head cap (`MAX_HEAD = 8192`):** Enforced by `http.MAX_HEAD` and `DEFAULT_MAX_HEADER_BYTES = 8192` (`src/config.blood`); standalone startup rejects any mismatched `max_header_bytes`.
- **HTTP body cap (`max_body_bytes`):** Defaults to `DEFAULT_MAX_BODY_BYTES = 1_048_576` (1 MiB) with per-route overrides enforced in `src/http/limits.blood` and `src/http/dispatch.blood`.
- **Privileged admin CLI stdin cap:** `bloody_auth_admin create-admin` enforces `MAX_STDIN_BYTES = 65_536` (64 KiB) before JSON parsing.
- **SAML XML & DEFLATE bounds:** `SAML_XML_MAX_DEPTH = 64`, `SAML_XML_MAX_ATTRS = 256`, `SAML_XML_MAX_NODES = 200_000`, `SAML_DEFLATE_MAX_OUTPUT = 4_194_304` (4 MiB), rejecting DTD/ENTITY expansion and decompression bombs.
- **SCIM 2.0 bounds:** `SCIM_MAX_PAGE_SIZE = 100`, `SCIM_MAX_GROUP_MEMBERS = 1_000`, `SCIM_MAX_MULTI_VALUE_COUNT = 20`, `SCIM_MAX_STRUCTURED_VALUE_COUNT = 10`, `SCIM_MAX_SERIALIZED_USER_ATTRIBUTES_LENGTH = 65_535`.
- **Passkey WebAuthn / CBOR bounds:** `PASSKEY_CBOR_MAX_BYTES = 65_536`, `PASSKEY_CBOR_MAX_DEPTH = 16`, `PASSKEY_CBOR_MAX_ITEMS = 1_024`, `PASSKEY_CBOR_MAX_CONTAINER = 1_024`, `PASSKEY_MAX_WEBAUTHN_FIELD_BYTES = 65_536`.
- **CIMD / OAuth outbound metadata fetch bounds:** `CIMD_MAX_RESPONSE_BYTES = 5_120`, bounded per-origin/global concurrency, LRU cache caps (`max_cache_entries`), private-IP/loopback SSRF rejection, and cross-origin JWKS URI denial.
- **CRLF & header injection:** All redirect locations, cookie values, and response headers reject `\r`, `\n`, and NUL bytes fail-closed.
- **WebSocket (`bloody_auth.ws`) bounds & CSWSH defense:** Opt-in `src/ws/` enforces strict RFC 6455 §4.2.1 upgrade checks, CSWSH `Origin` validation (`require_origin = true` by default; mandatory for cookies), client frame masking (`1002`), bounded auth/data frames & fragmented message reassembly (`max_auth_frame_bytes = 4096`, `max_frame_bytes = 65536`, `max_message_bytes = 256 KiB`, `max_fragments = 64`), wall-clock `std.sys.Poll` deadlines (`auth_timeout_ms = 5s` -> `4408`, `write_timeout_ms = 5s`), non-reflected credential subprotocols, direct authoritative session/ban/freshness checks, and live `WsSessionGuard` revocation (`4440`/`4403`/`4401`). See `docs/websockets.md`.

### 3.2 Authorization, Session Authority & Server-Only Isolation

- **Typed route policies (`src/http/dispatch.blood`):** Every registered operation declares `Policy.Public`, `Policy.Session`, `Policy.Fresh`, `Policy.Stored`, or `Policy.Trusted`, plus `Visibility.Public` or `Visibility.Private`.
- **Server-only non-exposure:** Operations with `Visibility.Private` or `Policy.Trusted` (e.g., `setPassword`, `addMember`, `viewBackupCodes`, `generateTOTP`, `verifyApiKey`, `signJWT`, `verifyJWT`, SCIM managed-connection operations) are never mounted on the public HTTP router and never emitted into `/open-api/generate-schema` or generated `.d.ts` declarations.
- **Authoritative PostgreSQL sessions:** Built-in Blood routes resolve sessions authoritatively against PostgreSQL (`disableCookieCache = true`), ensuring revoked sessions or banned users fail closed immediately even when presenting an otherwise valid signed `session_data` cookie cache (while aligning `Policy.Session` vs `Policy.Stored` and suppressing redundant `Set-Cookie: session_data` re-emission on fresh non-sensitive middleware checks for wire parity with Better Auth).
- **RBAC & tenant isolation:** Admin routes enforce explicit `adminRoles`/`adminUserIds` and statement/permission checks; organization and team routes enforce per-request tenant membership, dynamic role demotion, and owner protections; Stripe subscription routes enforce organization reference authorization before mutation.
- **Pending 2FA isolation:** Pending two-factor logins never emit completed session cookies or allow Expo/Electron handoffs.

### 3.3 Cryptography & TLS

- **Password hashing:** RFC 7914 `scrypt(N=16384, r=16, p=1, dkLen=64)` (`std.crypto.pbkdf2_hmac_sha256_into` + diagonal-SIMD pure-Blood `ROMix` with bounded volatile-wiped scratch reuse in `PasswordKdfBudget`, cross-checked against `std.crypto.scrypt`), NFKC normalization (`src/crypto/unicode_data.blood`, Unicode 17.0.0), and constant-time comparison (`std.crypto.ct_eq`).
- **Session & cookie protection:** HMAC-SHA-256 signed cookies, versioned `KeyRing` support (`BETTER_AUTH_SECRETS`), `A256CBC-HS512` JWE, `XChaCha20-Poly1305` sealed envelopes, and purpose-scoped OAuth/verification state.
- **JOSE / OIDC / WebAuthn / SIWE / SAML:** All JWS/JWE/JWT/JWK/JWKS operations (`EdDSA` / Ed25519, `ES256` / P-256, `ES384` / P-384, `ES512` / P-521, `PS256`, `RS256`, RFC 7523 `private_key_jwt` client assertions strictly rejecting `HS*`/`none`) delegate to `bloody_jose@v0.1.0` over its swappable `bloody_jose.JoseCrypto` DI service. `src/crypto/jose.blood` is a thin Better Auth adapter mapping `bloody_jose.JoseError` to sanitized `AuthError` codes and enforcing HS256-only compact JWS and `dir`+`A256CBC-HS512` (plus legacy `A256GCM` read) compact JWE. `src/features/saml_crypto.blood` retains a scoped legacy SAML RSA private-key helper for PKCS#1 v1.5 signing (`RSA-SHA1` / 1024-bit IdP interop) and XMLEnc decryption. WebAuthn attestation verification (including pure-Blood `apple`, `android-key`, `android-safetynet`, and `tpm` X.509 certificate chain verification against explicit `[auth.passkey] attestation_trust_anchors`, failing closed when no matching trust anchor is configured), EIP-191/secp256k1 low-s recovery plus EIP-1271 `isValidSignature` JSON-RPC `eth_call` verification over HTTPS, and SAML XMLDSig/XML Encryption + SSRF-guarded remote IdP metadata fetching + HTTP-POST binding forms complete the protocol surface.
- **Webhook raw-byte verification:** Stripe webhooks verify HMAC signatures strictly over raw wire bytes with timestamp tolerance before any JSON mutation or DB write.
- **TLS & outbound verification:** Outbound HTTPS (`pg`/`sql.pg`, `redis` over `rediss://`, OAuth/OIDC/JWKS/CIMD/CAPTCHA/HIBP/delivery webhooks) uses Blood's `tls` / `tls.io` with certificate and hostname validation; private-IP SSRF protections fail closed unless explicitly overridden in test-only profiles.
- **Secondary Storage DI (`SecondaryStorage` + pure-Blood `pkg/redis`):** Optional secondary storage (`src/storage/secondary.blood`) is modeled as a Blood DI service (`SecondaryStorage.None`, `SecondaryStorage.Memory`, or `bloody_auth_server_runtime.RedisSecondaryStorage` backed by pooled pure-Blood `pkg/redis`). `REDIS_URL` is resolved strictly from environment variables (`[auth.secondary_storage] url_env = "REDIS_URL"`), validated without leaking URLs or credentials, and uses ambient `tls.Tls` so `rediss://` automatically inherits AWS-LC TLS swaps.
- **Pluggable `crypto.Crypto`, `tls.Tls`, and `bloody_jose.JoseCrypto` DI (Blood `0.0.29`):** Neither `bloody_auth` (`src/`) nor `bloody_auth_server_runtime` (`server_runtime/`) hardcodes `crypto.Unaudited` or `tls.Unaudited`—both thread `needs { crypto.Crypto, tls.Tls }` to the outermost entrypoint. Embedded `bloody_auth.Defaults` wires `bloody_jose.PureCrypto` automatically over the caller's `crypto.Crypto` (and exposes `bloody_jose.JoseCrypto` for inner-block override), while standalone `bloody_auth_server_runtime` callers thread `bloody_jose.JoseCrypto` explicitly to `main()`. Downstream developers can replace the unaudited stdlib providers with Blood's statically linked AWS-LC packages (`crypto.awslc` with `caps: [.Random]` + `tls.awslc`) at `main()` with zero edits to `bloody-auth`:
  ```blood
  namespace my_auth_server

  pub fn main() -> u8 {
      provide {
          std.sys.Host,
          std.tasks.PoolTasks,
          crypto.awslc.Sys,
          crypto.awslc.Live,
          tls.awslc.Sys,
          tls.awslc.Live,
          bloody_jose.PureCrypto,
          bloody_auth.OAuthCustomProvider.None,
          bloody_auth.VerificationHooks.None,
          bloody_auth.VerificationCleanup.Default,
          bloody_auth.CacheSigner.Default,
      } {
          // http TLS 1.3 and pg/sql.pg TLS 1.3 + SCRAM-SHA-256 now run on AWS-LC;
          // bloody_jose.PureCrypto also delegates HS*/Ed25519/A128GCM/A256GCM/PBES2-HS256 to crypto.awslc.
          match std.sys.Env.arg(1u64) {
              .Some(path) => bloody_auth_server_runtime.run_standalone(path),
              .None => 1u8,
          }
      }
  }
  ```
  For full native AWS-LC acceleration across `A*CBC-HS*` (Better Auth JWE session cache), `AES-KW`, `A192GCM`, `PBES2-HS384`/`512`, `RSA-OAEP*`, `P-521`, `X25519`/`ECDH-ES`, keygen, `ML-DSA`, and thread-local `EVP_PKEY` caching, downstream consumers can replace `bloody_jose.PureCrypto` with the optional [`bloody_jose_awslc`](https://github.com/aerox0/bloody-jose-awslc) provider (`bloody_jose_awslc.Sys` + `bloody_jose_awslc.Live`; `allow_ffi: true`, stateless `blood_jose_*` C11 entry points over pinned `anomalyco/awslc` `v5.19.0-1`, zero `std.Unsafe`). The `bloody_auth` workspace itself stays 100% FFI-free. The `crypto.awslc` / `tls.awslc` drop-in swap is verified end-to-end by `compat/cases/awslc_di.test.ts` (static `anomaly_awslc_*` symbol linkage, RFC 4231 HMAC check, and live PostgreSQL 16 SCRAM + HTTP auth flows). Primitives not yet exposed on Blood `0.0.29`'s 19-op `crypto.Crypto` service (`std.crypto.scrypt`, `sha256`, `hkdf_sha256`, `chacha20_poly1305`) continue to use `std.crypto` until expanded or audited upstream by the Blood maintainers.
- **Unaudited status:** Blood `0.0.29`'s native `std.crypto`/`tls` implementations remain **unaudited pre-alpha** by default (upstream audit is owned by the Blood maintainers), and Bloody Auth's own pure-Blood codecs/protocols require independent specialist review before claiming production security parity.

### 3.4 Trusted Forwarding, Origin & CSRF Protection

- Public origin (`BETTER_AUTH_URL`), `trustedOrigins` (including wildcard matching), `Origin`/`Referer`, and Fetch Metadata (`Sec-Fetch-Site` / `Sec-Fetch-Mode`) checks enforce CSRF and open-redirect defenses across form posts, OAuth callbacks, magic links, Expo custom-scheme redirects, and Electron transfers.
- Proxy forwarding headers (`X-Forwarded-Host`, `X-Forwarded-Proto`, `X-Forwarded-For`) are honored only when explicitly enabled in trusted proxy configuration.

### 3.5 Secret Handling, Redaction & Memory Wiping

- Secrets (`BETTER_AUTH_SECRET`, `BETTER_AUTH_SECRETS`, `DATABASE_URL`, OAuth client secrets, `private_key_jwt` JWKs, webhook secrets, CAPTCHA secrets) are referenced via environment variables in TOML configuration and never serialized into error messages, readiness responses, `CheckSummary`, generated `.d.ts` files, `AuthLogger` output (`redact_log_text` scrubs URL credentials, Bearer tokens, secret/password/token/cookie key-value pairs, and CRLF), `AuthTelemetry` payloads (one-way SHA-256 `anonymousId` + boolean feature flags only, zero PII/secrets/URLs), or `PublicReport` artifacts.
- `bloody_auth_admin secret` generates 32 CSPRNG bytes via `std.sys.Random`, emits base64url once on stdout, and wipes intermediate key buffers; `create-admin` wipes its raw stdin byte buffers (`raw: Vec<u8>` and `chunk: std.bytes.Bytes`) on return from `read_private_stdin()`.
- Compatibility reports (`compat/harness/report.ts`), coverage summaries (`compat/harness/coverage.ts`), and release qualification reports (`compat/harness/qualify.ts`) enforce strict field allowlisting and regex sanitization so raw tokens, cookies, passwords, and DB URLs cannot leak into CI artifacts.

### 3.6 Denial-of-Service & Rate Limits

- Built-in sliding/fixed-window rate limiters guard sensitive authentication endpoints (`sign-in`, `sign-up`, password reset, OTP verification, magic link, API-key verification) with PostgreSQL-backed single-winner locking for concurrent single-use token/code redemption.
- Bounded standalone `http.WorkerPool` concurrency (`[server] workers`, `max_in_flight` with `503 Retry-After: 1` load shedding) and bounded volatile-wiped scrypt scratch memory (`PasswordKdfBudget`, `[server] password_kdf_budget_bytes`), bounded PostgreSQL connection pools (`[server.pool] max_size`, `acquire_timeout_ms`, `connect_timeout_ms`), bounded `BackgroundTasks` scoped queues (`[auth.background_tasks] max_pending`, draining cleanly on scope exit with inline overflow fallback), bounded OAuth discovery/JWKS TTL caches (`src/oauth/discovery_cache.blood`), and outbound HTTP timeouts (CAPTCHA deadline, HIBP timeout, 5s backchannel logout per target, CIMD fetch governor) prevent unbounded resource exhaustion.

### 3.7 Compile-Time Isolation of Test Facilities

- Test helpers (`compat/probes/helpers.blood`, `fixture_login`, probe direct-call IPC, OTP/email/state capture hooks) exist **exclusively** in workspace member `compat/probes` (`bloody_auth_probe`).
- Neither `package.blood`, `settings/package.blood`, `server/package.blood`, nor `tools/package.blood` depends on `bloody_auth_probe`. Production `bloody_auth_server` wires `ProbeDirect.None`, guaranteeing test fixtures and probe hooks cannot be compiled into or activated in production binaries.

---

## 4. Independent Specialist Security Assessment Record

> **Current Status: `Pending`** — No independent external security audit or cryptographic specialist review has been commissioned or completed. Release qualification (`bun harness/qualify.ts`) enforces `securityParity: false` and `productionReady: false` (exiting non-zero) until every required row AND independent specialist security review pass against the exact target commit scope.

| Assessment Scope | Status | Independent Reviewer | Review Date(s) | Version / Commit Scope | Finding Dispositions |
| --- | --- | --- | --- | --- | --- |
| Blood `0.0.29` Native `std.crypto`/`tls` Audit | **Upstream (Blood Maintainers)** | _Owned by Blood maintainers; consumers may swap `crypto.awslc`/`tls.awslc` via DI_ | _Pending_ | _Target: Blood `0.0.29` (or AWS-LC DI swap `provider_swapped_awslc`)_ | _Upstream pre-alpha risk open by default; swappable at `main()`_ |
| Pure-Blood Auth Codecs, Protocol, Session, OAuth/OIDC, SAML, SCIM, WebAuthn & HTTP Surface Review | **Pending** | _Unassigned — requires independent specialist_ | _Pending_ | _Pending (target: Better Auth `v1.7.31` / Blood `0.0.29`)_ | _Pending_ |
| Runtime Dependency & Capability Audit (`workspace.blood` + `package.lock`) | **Completed (Internal Baseline)** | Repository maintainers (automated + manual inspection) | `2026-12-31` | Blood `0.0.29` (`e81cbcb1b714fe58b5f7105029795fb684385674`), `bloody_jose` `v0.5.0` (`2fa796541d70ca6b08faa94fea9208ef708e12b7`), `package.lock` | 1 pure-Blood external runtime dep (`bloody_jose@v0.5.0`, `caps: [.Clock, .Random]`); 0 `allow_ffi` grants; Blood `0.0.29` DI swappability verified via `cases/awslc_di.test.ts` |

### Finding Disposition Legend

When independent specialist review findings are recorded in `ReviewEvidence` JSON passed to `compat/harness/qualify.ts`:
- `open`: Blocks `securityParity` and `productionReady` (`qualify.ts` exits non-zero).
- `mitigated`: Mitigated by documented control/policy; must be confirmed by reviewer.
- `accepted`: Residual risk formally accepted; remains surfaced in `Decision.residualRisks`.
- `resolved`: Remediated in code and verified against the reviewed commit SHA.
