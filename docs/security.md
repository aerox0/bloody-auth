# Bloody Auth Security Model & Dependency Audit

This document defines the threat model, pure-Blood runtime dependency audit, security controls, residual risks, and independent specialist review record for **Bloody Auth**.

> **CRITICAL PRE-ALPHA CRYPTOGRAPHY & TLS WARNING:**
> Bloody Auth targets **Blood `0.0.26`**, whose official documentation explicitly warns that its standard-library cryptography and TLS implementations are **unaudited pre-alpha software** (see [Blood v0.0.26 `pkg/README.md`](https://github.com/anomalyco/blood/blob/v0.0.26/pkg/README.md)). In addition, Bloody Auth implements several Better Auth wire codecs and protocols in minimal pure Blood over `std` primitives (`AES-256-CBC` / `A256CBC-HS512`, `XChaCha20-Poly1305`, `RS256` / `PS256` / `ES256` / `ES512` / `EdDSA` JOSE helpers, `HMAC-SHA-1` TOTP, WebAuthn/CBOR verification, EIP-191/secp256k1 SIWE recovery, SAML XML canonicalization/XMLDSig/XML Encryption/DEFLATE, and Unicode NFKC/SpecialCasing). **Independent specialist security review is currently `Pending`.** Passing compatibility tests proves behavioral parity against controlled fixtures—it does **not** establish production security parity.

---

## 1. Runtime Targets & Trust Boundaries

Every member of `workspace.blood` has a distinct deployment role and capability surface:

| Workspace Member | Package / Binaries | Deployment Role | Network Listeners | Privileged / Test Surface |
| --- | --- | --- | --- | --- |
| `src/` | `bloody_auth` (library) | Embedded pure-Blood auth library (`configure`, `handle`, `call`, `inspect_schema`, `preview`, `apply`, `declarations`) | None (host-provided) | Server-only `Policy.Trusted` / `Visibility.Private` operations require explicit `TrustedContext { trusted: true }`; never exposed via HTTP router |
| `settings/` | `bloody_auth_settings` (library) | TOML config loader, environment-reference resolver, fail-closed startup validator | None | Reads `[server]`/`[auth]` settings and env vars; rejects inline secrets where env references are required |
| `server/` | `bloody_auth_server` (`bloody_auth_server.main`) | Production standalone HTTP host (`serve <config.toml>`) | Separate public auth listener (`[server] host:port`) + private readiness listener (`[server] ready_host:ready_port`) | Supplies `ProbeDirect.None` — zero test fixtures, zero probe hooks, zero runtime DDL |
| `server_runtime/` | `bloody_auth_server_runtime` (library) | Shared HTTP server/sidecar host runtime library imported by `server/` and `compat/probes/` | Provided by caller (`serve` / `sidecar`) | No `entry` root; standalone caller wires `ProbeDirect.None` |
| `tools/` | `bloody_auth_schema` (`bloody_auth_schema.main`), `bloody_auth_types` (`bloody_auth_types.main`), `bloody_auth_admin` (`bloody_auth_admin.main`) | Operational CLIs: schema `check`/`preview`/`apply`, strict `.d.ts` generation, privileged `secret`/`check`/`create-admin` | None | `bloody_auth_admin create-admin` reads JSON from private stdin only (`MAX_STDIN_BYTES = 65_536`), never CLI argv, and never binds HTTP |
| `compat/probes/` | `bloody_auth_probe` (`main`, `transport`, `formats`, `schema`) | **Test-only** harness binary (`fixture_login`, hook/delivery capture, direct-call IPC) | Localhost test harness only | **Never linked** into `src/`, `settings/`, `server/`, or `tools/` |

---

## 2. Dependency & Capability Audit (`workspace.blood` + `package.lock`)

### Pure-Blood Runtime Verification

- **Zero native crypto wrappers, zero FFI, zero Node.js runtime service.** All production targets compile strictly under Blood `0.0.26` with zero C/Rust/OpenSSL/Node runtime bindings.
- All JavaScript/TypeScript packages in `compat/package.json` (`better-auth@1.7.31`, `pg`, `tough-cookie`, `oxlint`, `oxlint-tsgolint`, `playwright`, `typescript`, `esbuild`, framework bindings) live **exclusively** in the external compatibility test harness and are never compiled into or shipped with any Blood binary.

### Locked Runtime Dependencies (`package.lock`)

All 10 locked dependencies in `package.lock` resolve to the pinned Blood `v0.0.26` monorepo tag at commit `5e39bf1df33b6f948a10ad29dc8060682bf0233d` with verified BLAKE3 content hashes:

| Locked Package | Path in `anomalyco/blood` | Pinned Ref / Commit | BLAKE3 Hash | Transitive Deps | Declared Capabilities |
| --- | --- | --- | --- | --- | --- |
| `html` | `pkg/html` | `5e39bf1df33b6f948a10ad29dc8060682bf0233d` | `blake3:16460216...7702b20` | none | none |
| `http` | `pkg/http` | `refs/tags/v0.0.26` (`5e39bf1d...`) | `blake3:4132cdf3...8dc4b4b` | `html`, `schedule`, `tls`, `tls.io` | `.Clock`, `.Fs`, `.Net`, `.Process`, `.Random`, `.Scheduler` |
| `pg` | `pkg/pg` | `refs/tags/v0.0.26` (`5e39bf1d...`) | `blake3:22bdfe90...3cb6505` | `tls`, `tls.io` | `.Clock`, `.Fs`, `.Net`, `.Random` |
| `pool` | `pkg/pool` | `5e39bf1df33b6f948a10ad29dc8060682bf0233d` | `blake3:9ce12f36...5b652e0` | none | none |
| `schedule` | `pkg/schedule` | `5e39bf1df33b6f948a10ad29dc8060682bf0233d` | `blake3:6c4a1890...0acd288` | none | `.Clock` |
| `sql` | `pkg/sql` | `refs/tags/v0.0.26` (`5e39bf1d...`) | `blake3:50749264...e6b935e` | none | `.Clock` |
| `sql.pg` | `pkg/sql/pg` | `refs/tags/v0.0.26` (`5e39bf1d...`) | `blake3:4cf99976...f236444` | `pg`, `pool`, `sql`, `tls` | `.Clock`, `.Fs`, `.Net`, `.Random` |
| `tls` | `pkg/tls` | `refs/tags/v0.0.26` (`5e39bf1d...`) | `blake3:51a776da...dbda80f` | none | `.Fs` |
| `tls.io` | `pkg/tls/io` | `5e39bf1df33b6f948a10ad29dc8060682bf0233d` | `blake3:0c1048d3...7b6f929` | `tls` | `.Fs`, `.Net` |
| `toml` | `pkg/toml` | `refs/tags/v0.0.26` (`5e39bf1d...`) | `blake3:8a6e9b43...0174becc` | none | none |

### Workspace Capability Grants (`workspace.blood`)

- `Grant { via: ["http", "schedule"], caps: [.Clock] }`
- `Grant { via: ["http", "tls.io"], caps: [.Fs, .Net] }`

Package-level capability scopes:
- `bloody_auth`: `[.Clock, .Fs, .Net, .Process, .Random, .Scheduler]` (direct deps: `http`, `sql`)
- `bloody_auth_settings`: `[.Clock, .Env, .Fs, .Net, .Process, .Random, .Scheduler]` (direct deps: `bloody_auth`, `toml`)
- `bloody_auth_server`: `[.Clock, .Env, .Fs, .Net, .Process, .Random, .Scheduler, .Stdio, .Tty]` (direct deps: `bloody_auth`, `bloody_auth_settings`, `http`, `pg`, `sql`, `sql.pg`)
- `bloody_auth_schema` / `bloody_auth_types` / `bloody_auth_admin` (`tools/package.blood`): `[.Clock, .Env, .Fs, .Net, .Process, .Random, .Scheduler, .Stdio, .Tty]` (direct deps: `bloody_auth`, `bloody_auth_settings`, `pg`, `sql`, `sql.pg`)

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

### 3.2 Authorization, Session Authority & Server-Only Isolation

- **Typed route policies (`src/http/dispatch.blood`):** Every registered operation declares `Policy.Public`, `Policy.Session`, `Policy.Fresh`, `Policy.Stored`, or `Policy.Trusted`, plus `Visibility.Public` or `Visibility.Private`.
- **Server-only non-exposure:** Operations with `Visibility.Private` or `Policy.Trusted` (e.g., `setPassword`, `addMember`, `viewBackupCodes`, `generateTOTP`, `verifyApiKey`, `signJWT`, `verifyJWT`, SCIM managed-connection operations) are never mounted on the public HTTP router and never emitted into `/open-api/generate-schema` or generated `.d.ts` declarations.
- **Authoritative PostgreSQL sessions:** Built-in Blood routes resolve sessions authoritatively against PostgreSQL (`disableCookieCache = true`), ensuring revoked sessions or banned users fail closed immediately even when presenting an otherwise valid signed `session_data` cookie cache.
- **RBAC & tenant isolation:** Admin routes enforce explicit `adminRoles`/`adminUserIds` and statement/permission checks; organization and team routes enforce per-request tenant membership, dynamic role demotion, and owner protections; Stripe subscription routes enforce organization reference authorization before mutation.
- **Pending 2FA isolation:** Pending two-factor logins never emit completed session cookies or allow Expo/Electron handoffs.

### 3.3 Cryptography & TLS

- **Password hashing:** `std.crypto.scrypt` with NFKC normalization (`src/crypto/unicode_data.blood`, Unicode 17.0.0) and constant-time comparison.
- **Session & cookie protection:** HMAC-SHA-256 signed cookies, versioned `KeyRing` support (`BETTER_AUTH_SECRETS`), `A256CBC-HS512` JWE, `XChaCha20-Poly1305` sealed envelopes, and purpose-scoped OAuth/verification state.
- **JOSE / OIDC / WebAuthn / SIWE / SAML:** Pure-Blood `EdDSA` (Ed25519), `ES256` (P-256), `ES512` (P-521), `PS256` (RSA-PSS), `RS256` (RSA PKCS#1 v1.5), WebAuthn attestation verification (unsupported vendor trust-anchor formats `tpm`/`android-key`/`android-safetynet`/`apple` fail closed), EIP-191/secp256k1 low-s recovery, and SAML XMLDSig/XML Encryption.
- **Webhook raw-byte verification:** Stripe webhooks verify HMAC signatures strictly over raw wire bytes with timestamp tolerance before any JSON mutation or DB write.
- **TLS & outbound verification:** Outbound HTTPS (`pg`/`sql.pg`, OAuth/OIDC/JWKS/CIMD/CAPTCHA/HIBP/delivery webhooks) uses Blood's `tls` / `tls.io` with certificate and hostname validation; private-IP SSRF protections fail closed unless explicitly overridden in test-only profiles.
- **Unaudited status:** All Blood `0.0.26` `std.crypto`/`tls` primitives and pure-Blood codecs remain **unaudited pre-alpha** and require independent specialist cryptographic review before any production security claim.

### 3.4 Trusted Forwarding, Origin & CSRF Protection

- Public origin (`BETTER_AUTH_URL`), `trustedOrigins` (including wildcard matching), `Origin`/`Referer`, and Fetch Metadata (`Sec-Fetch-Site` / `Sec-Fetch-Mode`) checks enforce CSRF and open-redirect defenses across form posts, OAuth callbacks, magic links, Expo custom-scheme redirects, and Electron transfers.
- Proxy forwarding headers (`X-Forwarded-Host`, `X-Forwarded-Proto`, `X-Forwarded-For`) are honored only when explicitly enabled in trusted proxy configuration.

### 3.5 Secret Handling, Redaction & Memory Wiping

- Secrets (`BETTER_AUTH_SECRET`, `BETTER_AUTH_SECRETS`, `DATABASE_URL`, OAuth client secrets, webhook secrets, CAPTCHA secrets) are referenced via environment variables in TOML configuration and never serialized into error messages, readiness responses, `CheckSummary`, generated `.d.ts` files, or `PublicReport` artifacts.
- `bloody_auth_admin secret` generates 32 CSPRNG bytes via `std.sys.Random`, emits base64url once on stdout, and wipes intermediate key buffers; `create-admin` wipes its raw stdin byte buffers (`raw: Vec<u8>` and `chunk: std.bytes.Bytes`) on return from `read_private_stdin()`.
- Compatibility reports (`compat/harness/report.ts`), coverage summaries (`compat/harness/coverage.ts`), and release qualification reports (`compat/harness/qualify.ts`) enforce strict field allowlisting and regex sanitization so raw tokens, cookies, passwords, and DB URLs cannot leak into CI artifacts.

### 3.6 Denial-of-Service & Rate Limits

- Built-in sliding/fixed-window rate limiters guard sensitive authentication endpoints (`sign-in`, `sign-up`, password reset, OTP verification, magic link, API-key verification) with PostgreSQL-backed single-winner locking for concurrent single-use token/code redemption.
- Bounded PostgreSQL connection pools (`[server.pool] max_size`, `acquire_timeout_ms`, `connect_timeout_ms`) and outbound HTTP timeouts (CAPTCHA deadline, HIBP timeout, 5s backchannel logout per target, CIMD fetch governor) prevent unbounded resource exhaustion.

### 3.7 Compile-Time Isolation of Test Facilities

- Test helpers (`compat/probes/helpers.blood`, `fixture_login`, probe direct-call IPC, OTP/email/state capture hooks) exist **exclusively** in workspace member `compat/probes` (`bloody_auth_probe`).
- Neither `src/package.blood`, `settings/package.blood`, `server/package.blood`, nor `tools/package.blood` depends on `bloody_auth_probe`. Production `bloody_auth_server` wires `ProbeDirect.None`, guaranteeing test fixtures and probe hooks cannot be compiled into or activated in production binaries.

---

## 4. Independent Specialist Security Assessment Record

> **Current Status: `Pending`** — No independent external security audit or cryptographic specialist review has been commissioned or completed. Release qualification (`bun harness/qualify.ts`) enforces `securityParity: false` and `productionReady: false` (exiting non-zero) until every required row AND independent specialist security review pass against the exact target commit scope.

| Assessment Scope | Status | Independent Reviewer | Review Date(s) | Version / Commit Scope | Finding Dispositions |
| --- | --- | --- | --- | --- | --- |
| Pure-Blood Cryptography & Blood `0.0.26` `std.crypto`/`tls` Review | **Pending** | _Unassigned — requires independent specialist_ | _Pending_ | _Pending (target: Better Auth `v1.7.31` / Blood `0.0.26`)_ | _Pending_ |
| Auth Protocol, Session, OAuth/OIDC, SAML, SCIM, WebAuthn & HTTP Surface Review | **Pending** | _Unassigned — requires independent specialist_ | _Pending_ | _Pending (target: Better Auth `v1.7.31` / Blood `0.0.26`)_ | _Pending_ |
| Runtime Dependency & Capability Audit (`workspace.blood` + `package.lock`) | **Completed (Internal Baseline)** | Repository maintainers (automated + manual inspection) | `2026-12-30` | Blood `0.0.26` (`5e39bf1df33b6f948a10ad29dc8060682bf0233d`), `package.lock` | 0 external non-Blood runtime deps; Blood `0.0.26` pre-alpha crypto/TLS risk explicitly open |

### Finding Disposition Legend

When independent specialist review findings are recorded in `ReviewEvidence` JSON passed to `compat/harness/qualify.ts`:
- `open`: Blocks `securityParity` and `productionReady` (`qualify.ts` exits non-zero).
- `mitigated`: Mitigated by documented control/policy; must be confirmed by reviewer.
- `accepted`: Residual risk formally accepted; remains surfaced in `Decision.residualRisks`.
- `resolved`: Remediated in code and verified against the reviewed commit SHA.
