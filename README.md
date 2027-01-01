# Bloody Auth

A pure-[Blood](https://github.com/anomalyco/blood) 1:1 port of [**Better Auth**](https://github.com/better-auth/better-auth) (`v1.7.31`).

Bloody Auth implements Better Auth's HTTP wire protocol, cookies, signing/encryption envelopes, database schemas, and plugin ecosystem natively in Blood `0.0.29` with **zero JavaScript runtime and zero FFI** in the core workspace. You can embed it directly as a Blood library (`bloody_auth`), run it as a standalone auth server (`bloody_auth_server`), or share a database side-by-side with upstream Better Auth while continuing to use official `better-auth/client` SDKs in your frontend.

> **Credit & Attribution:** Bloody Auth is a Blood-language port inspired by and wire-compatible with [**Better Auth**](https://github.com/better-auth/better-auth) by Bereket Engida and the Better Auth contributors (MIT License). See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for full upstream attributions and pinned baselines.

> **Recommended for Production (AWS-LC):** Blood `0.0.29`'s default `crypto.Unaudited` / `tls.Unaudited` providers and `bloody_jose.PureCrypto` are **unaudited** pure-Blood fallbacks intended for local development, tests, and zero-FFI environments. For production deployments, **always wire statically linked AWS-LC (`crypto.awslc`, `tls.awslc`, and optionally [`bloody_jose_awslc`](https://github.com/aerox0/bloody-jose-awslc))** at your application's `main()` entrypoint via Blood dependency injection (no edits to `bloody_auth` required; see [5. Production Wiring (Recommended: AWS-LC)](#5-production-wiring-recommended-aws-lc) and [docs/security.md](docs/security.md)). Note that Bloody Auth's own auth codecs have not yet undergone independent specialist security review.

## Contents

- [Compatibility with Better Auth `v1.7.31`](#compatibility-with-better-auth-v1731)
- [Performance Benchmarks](#performance-benchmarks)
- [Installation](#installation)
  - [Install `bloody_auth` as a Library](#option-1-install-bloody_auth-as-a-library-in-another-blood-project)
  - [Build the Standalone Server & CLI Tools](#option-2-build-the-standalone-server--cli-tools)
- [How to Use](#how-to-use)
  - [1. Embedded in a Blood Application](#1-embedded-in-a-blood-application)
  - [2. Standalone Server (`bloody_auth_server`)](#2-standalone-server-bloody_auth_server)
  - [3. CLI Reference (Schema, Migrations, Types & Admin)](#3-cli-reference-schema-migrations-types--admin)
  - [4. Connect with the Official Better Auth JS/TS Client](#4-connect-with-the-official-better-auth-jsts-client)
  - [5. Production Wiring (Recommended: AWS-LC)](#5-production-wiring-recommended-aws-lc)
- [Side-by-Side Comparison: Better Auth vs Bloody Auth](#side-by-side-comparison-better-auth-vs-bloody-auth)
- [Examples](#examples)
- [Documentation & Community](#documentation--community)
- [License](#license)

---

## Compatibility with Better Auth `v1.7.31`

Bloody Auth covers **495 / 844** upstream Better Auth AST inventory rows (**100% of the Blood-compatible surface**, `0` uncovered gaps, `349` explicitly withheld JS/npm/non-Postgres-SQLite rows) and **649 / 649** required compatibility + interaction cases across embedded and standalone host modes. See [docs/compatibility.md](docs/compatibility.md) for the full contract breakdown.

| Capability / Area | Status | Notes |
| --- | --- | --- |
| **PostgreSQL** (`sql.pg`) | Supported | Full parity including native SQL JOINs (`database_joins = true`), UUID/text/serial/custom IDs, mapped tables/columns, additive schema CLI |
| **SQLite** (`sql.sqlite` / `bsqlite`) | Supported | Pure-Blood SQLite (zero FFI), bidirectional `bun:sqlite` ↔ `pkg/bsqlite` interop, offline SQL & Blood migration generator |
| **Redis Secondary Storage** (`pkg/redis`) | Supported | Pure-Blood pooled Redis via Blood `SecondaryStorage` DI (sessions, rate limits, API key storage, domain verification) |
| **MySQL / MSSQL / MongoDB** | **Not supported** | Inexistent Blood database drivers (no pure-Blood MySQL, MSSQL, or MongoDB drivers exist yet) |
| **Core Auth** | Supported | Email & password (scrypt + NFKC), sessions, cookie cache (`compact`/`jwt`/`jwe`), email verification, password reset, user lifecycle, key rotation (`BETTER_AUTH_SECRETS`) |
| **Social OAuth & One Tap** | Supported | All 36 social providers, Google One Tap, Generic OAuth (all 10 presets), OAuth Popup & Proxy, RFC 7523 `private_key_jwt` |
| **MFA & Passwordless** | Supported | Two-Factor (TOTP, OTP, backup codes, trusted devices, lockout), Passkey / WebAuthn (incl. `apple`, `android-key`, `android-safetynet`, `tpm` attestation), Magic Link, Email OTP, Phone Number, SIWE (EIP-191 + EIP-1271) |
| **B2B, Admin & Enterprise** | Supported | Organization, Teams, Dynamic Roles/RBAC, Admin (bans, impersonation, permissions), Enterprise SSO (OIDC + SAML 2.0 POST/Redirect/SLO + DNS verification), SCIM 2.0 |
| **Tokens, APIs & Integrations** | Supported | API Key, Bearer, JWT/JWKS (`EdDSA`/`ES256`/`ES512`/`PS256`/`RS256`), One-Time Token, Device Authorization, OAuth 2.1 / OIDC Provider, MCP, CIMD, Stripe Billing & Webhooks, Expo, Electron, OpenAPI, i18n, CAPTCHA, HaveIBeenPwned |
| **Frontend SDKs** | Supported | Wire-compatible with official `better-auth@1.7.31` clients (Vanilla JS/TS, React, Vue, Svelte, Solid, SSR) + `bloody_auth_types` `.d.ts` generator |
| **JS/npm Server Plugins & Arbitrary JS Callbacks** | **Withheld by design** | Pure Blood provides no JS runtime or npm server exports; callbacks map to typed declarative Blood config or DI services (`needs { ... }`) |
| **Experimental OpenTelemetry JS Instrumentation** | **Withheld by design** | Non-experimental `AuthTelemetry`, `AuthLogger`, and `BackgroundTasks` DI services are supported natively |

---

## Performance Benchmarks

Measured sequentially against **Better Auth `v1.7.31`** on the same PostgreSQL 16 instance (equal `taskset` CPU pins, equal 16-connection PostgreSQL pool, identical config with `emailAndPassword`, `cookieCache` compact, `organization`, `twoFactor`, `admin`, `bearer`, `joins: true`, and **0 errors** across all runs).

### 4 CPU Cores — Bloody Auth (1 process) vs Better Auth Bun / Node (4 processes)

| Endpoint | Bloody Auth (1p) | Better Auth Bun (4p) | Better Auth Node (4p) | vs Bun | vs Node |
| --- | ---: | ---: | ---: | ---: | ---: |
| `GET /ok` (router) | **125,700 RPS** (0.20 ms p50) | 20,317 RPS (0.88 ms) | 8,624 RPS (2.10 ms) | **6.19×** | **14.6×** |
| `GET /get-session` (cookie cache) | **48,996 RPS** (0.68 ms p50) | 10,608 RPS (2.03 ms) | 4,445 RPS (5.80 ms) | **4.62×** | **11.0×** |
| `GET /get-session` (DB query) | **10,645 RPS** (2.95 ms p50) | 4,410 RPS (6.35 ms) | 2,536 RPS (11.3 ms) | **2.41×** | **4.20×** |
| `GET /organization/list` (DB) | **7,190 RPS** (4.37 ms p50) | 4,422 RPS (6.33 ms) | 2,454 RPS (11.4 ms) | **1.63×** | **2.93×** |
| `POST /sign-in/email` (scrypt + DB) | **79.7 RPS** (97.2 ms p50) | 65.6 RPS (124 ms) | 47.0 RPS (181 ms) | **1.21×** | **1.70×** |
| `POST /sign-up/email` (scrypt + DB) | **82.7 RPS** (95.0 ms p50) | 66.3 RPS (123 ms) | 46.3 RPS (183 ms) | **1.25×** | **1.79×** |

| Resource Metric (4 Cores) | Bloody Auth (1p) | Better Auth Bun (4p) | Better Auth Node (4p) | Efficiency |
| --- | ---: | ---: | ---: | --- |
| Cold Start | **20.9 ms** | 81.6 ms | 240.4 ms | **3.9× faster than Bun · 11.5× faster than Node** |
| Idle RSS | **14.6 MB** | 224.0 MB | 444.6 MB | **15.3× less than Bun · 30.5× less than Node** |
| Peak RSS (under scrypt) | **151.0 MB** | 706.8 MB | 1,231.8 MB | **4.68× less than Bun · 8.16× less than Node** |

### 1 CPU Core — Bloody Auth (1 process) vs Better Auth Bun / Node (1 process)

| Endpoint | Bloody Auth (1p) | Better Auth Bun (1p) | Better Auth Node (1p) | vs Bun | vs Node |
| --- | ---: | ---: | ---: | ---: | ---: |
| `GET /ok` (router) | **126,466 RPS** (0.20 ms p50) | 8,406 RPS (3.40 ms) | 3,392 RPS (7.48 ms) | **15.0×** | **37.3×** |
| `GET /get-session` (cookie cache) | **16,222 RPS** (1.98 ms p50) | 4,047 RPS (6.80 ms) | 2,240 RPS (12.5 ms) | **4.01×** | **7.24×** |
| `GET /get-session` (DB query) | **4,087 RPS** (7.73 ms p50) | 1,907 RPS (14.9 ms) | 1,322 RPS (24.0 ms) | **2.14×** | **3.09×** |
| `GET /organization/list` (DB) | **3,030 RPS** (10.4 ms p50) | 2,087 RPS (13.8 ms) | 1,247 RPS (25.1 ms) | **1.45×** | **2.43×** |
| `POST /sign-in/email` (scrypt + DB) | **29.8 RPS** (267 ms p50) | 24.5 RPS (322 ms) | 16.5 RPS (489 ms) | **1.22×** | **1.81×** |
| `POST /sign-up/email` (scrypt + DB) | **30.1 RPS** (264 ms p50) | 24.4 RPS (322 ms) | 16.4 RPS (492 ms) | **1.23×** | **1.84×** |

| Resource Metric (1 Core) | Bloody Auth (1p) | Better Auth Bun (1p) | Better Auth Node (1p) | Efficiency |
| --- | ---: | ---: | ---: | --- |
| Cold Start | **22.1 ms** | 121.7 ms | 303.8 ms | **5.5× faster than Bun · 13.7× faster than Node** |
| Idle RSS | **14.5 MB** | 58.6 MB | 109.5 MB | **4.04× less than Bun · 7.55× less than Node** |
| Peak RSS (under scrypt) | **150.4 MB** | 215.2 MB | 413.8 MB | **1.43× less than Bun · 2.75× less than Node** |

---

## Installation

Blood uses Git-based package management (no central registry) and targets **Blood `0.0.29`**.

### Option 1: Install `bloody_auth` as a Library in Another Blood Project

1. Add transitive grants for `bloody_auth`'s external dependencies (first-party Blood packages plus pure-Blood [`bloody-jose`](https://github.com/aerox0/bloody-jose) `v0.5.1`) to your `package.blood` (or `workspace.blood`):

```blood
Package {
    name: "my_app"
    entry: "my_app.main"
    toolchain: "0.0.29"
    grants: [
        Grant { via: ["bloody_auth", "http"], source: .Blood, caps: [.Clock, .Fs, .Net, .Process, .Random, .Scheduler] }
        Grant { via: ["bloody_auth", "http", "schedule"], source: .Blood, caps: [.Clock] }
        Grant { via: ["bloody_auth", "sql"], source: .Blood, caps: [.Clock] }
        Grant { via: ["bloody_auth", "tls"], source: .Blood, caps: [.Fs] }
        Grant { via: ["bloody_auth", "http", "tls.io"], source: .Blood, caps: [.Fs, .Net] }
        Grant { via: ["bloody_auth", "bloody_jose"], source: .Git { url: "https://github.com/aerox0/bloody-jose.git" }, caps: [.Clock, .Random] }
    ]
}
```

> Note: If your package already declares `http`, `sql`, `tls`, or `bloody_jose` directly in `deps`, omit the duplicate `Grant` for that direct dependency (Blood allows one `Grant` per transitive target package). `bloody_jose` (`v0.5.1`) is 100% pure Blood with zero FFI and requires only `[.Clock, .Random]`.

2. Install `bloody_auth` with the Blood CLI:

```sh
blood pkg add github:aerox0/bloody-auth@v0.3.1 \
  --name bloody_auth \
  --caps Clock,Fs,Net,Process,Random,Scheduler,Stdio
```

*(You can also pin a branch with `--branch main` or a commit SHA with `@<40-hex-sha>`.)*

### Option 2: Build the Standalone Server & CLI Tools

Clone this repository and build the release binaries:

```sh
git clone https://github.com/aerox0/bloody-auth.git
cd bloody-auth
blood pkg fetch

# Standalone HTTP auth server (public + private readiness listener)
blood build bloody_auth_server.main --release -o .blood/bloody-auth

# Operational CLIs
blood build bloody_auth_schema.main -o .blood/bloody-auth-schema
blood build bloody_auth_types.main  -o .blood/bloody-auth-types
blood build bloody_auth_admin.main  -o .blood/bloody-auth-admin
```

---

## How to Use

### 1. Embedded in a Blood Application

```blood
namespace my_app

pub fn main() -> u8 {
    let secret: str = "replace-with-32-byte-secret-from-env-0123456789"
    let cfg: bloody_auth.Config = bloody_auth.Config {
        authority: bloody_auth.Authority.sqlite(),
        origin: "http://127.0.0.1:3000".clone(),
        base_path: "/api/auth".clone(),
        keys: bloody_auth.KeyRing.single(secret.clone()),
        cookies: bloody_auth.CookieSettings {
            secret: secret,
            ..bloody_auth.CookieSettings.default()
        },
        ..bloody_auth.Config.default()
    }

    try {
        provide {
            std.sys.Host,
            crypto.Unaudited,
            tls.Unaudited,
            sql.sqlite.Memory,
            http.Client.Stub(http.ClientStubConfig.empty()),
            bloody_auth.Defaults,
        } {
            let result: Result<(), bloody_auth.AuthError> = try {
                // Apply Better Auth-compatible schema
                let expected: bloody_auth.Schema = bloody_auth.schema(cfg.clone())?
                bloody_auth.apply(expected)?

                // Build the runtime and invoke typed server-side APIs (or pass http.Request to bloody_auth.handle)
                let auth: bloody_auth.Auth = bloody_auth.configure(cfg)?
                let created: bloody_auth.SignUpEmailOutput = bloody_auth.api_signup_email(
                    auth,
                    bloody_auth.TrustedContext.library(),
                    bloody_auth.SignUpEmailInput {
                        name: "Ada Lovelace".clone(),
                        email: "ada@example.com".clone(),
                        password: "StrongPass123!".clone(),
                    },
                )?
                let _ = try { std.sys.Stdio.write_out(std.bytes.of_str("Created user ${created.user.email}\n"))? } catch { _ => () }
                Result.Ok(())
            } catch {
                err => Result.Err(err),
            }
            match result {
                .Ok(()) => 0u8,
                .Err(err) => {
                    std.sys.Stdio.eprintln("${err.code}: ${err.message}")
                    1u8
                },
            }
        }
    } catch {
        _ => 1u8,
    }
}
```

See [examples/http_server_sqlite.blood](examples/http_server_sqlite.blood) for mounting `bloody_auth.handle` onto Blood's `http.BoundServer`.

### 2. Standalone Server (`bloody_auth_server`)

```sh
export BETTER_AUTH_URL="http://127.0.0.1:3000"
export BETTER_AUTH_SECRET="$(.blood/bloody-auth-admin secret)"
export DATABASE_URL="sqlite://./auth.sqlite"

# Validate config, apply additive schema, and serve
.blood/bloody-auth-admin check examples/configs/minimal-sqlite.toml
.blood/bloody-auth-schema apply examples/configs/minimal-sqlite.toml
.blood/bloody-auth serve examples/configs/minimal-sqlite.toml
```

### 3. CLI Reference (Schema, Migrations, Types & Admin)

You can run every CLI either from compiled binaries (`.blood/bloody-auth-*` built via `blood build` above) or directly from a checkout without a separate build step using `blood run <target> -- <args>`.

#### `bloody-auth-schema` (`blood run bloody_auth_schema.main -- ...`)

Manages Better Auth-compatible PostgreSQL and SQLite schemas. Neither `bloody_auth_server` nor embedded apps run DDL at runtime — use this CLI (or the library functions below) to inspect, preview, generate, or apply additive migrations explicitly.

| Command | DB Connection? | What it does |
| --- | :---: | --- |
| `bloody-auth-schema check <config.toml>` | Yes | Verifies the live DB matches the config schema (exits `0` if aligned, `1` with drift details if mismatched). |
| `bloody-auth-schema preview <config.toml>` | Yes | Prints additive SQL statements required to align the DB without mutating anything (empty stdout when up to date). |
| `bloody-auth-schema apply <config.toml>` | Yes | Applies additive schema migrations (`CREATE TABLE`, `ALTER TABLE ... ADD COLUMN`, `CREATE INDEX`). |
| `bloody-auth-schema generate <config.toml> [flags]` | **No (offline)** | Emits deterministic SQL DDL or pure-Blood `sql.Migration` source without connecting to a database. |

**`generate` flags:**
- `--dialect postgres|sqlite` — target SQL dialect (defaults to `[auth] authority` in `<config.toml>`).
- `--format sql|blood` — emit raw `.sql` DDL (default: `sql`) or a pure-Blood `sql.Migration` file (`blood`).
- `--name <name>` — migration identifier when using `--format blood` (default: `bloody_auth_initial`).
- `--out <path>` — write atomically to `<path>` instead of stdout.

```sh
# Offline SQL migration file for PostgreSQL (no DB connection needed)
.blood/bloody-auth-schema generate examples/configs/postgres-saas.toml \
  --dialect postgres --format sql --out migrations/001_auth.sql

# Offline pure-Blood sql.Migration module for SQLite
.blood/bloody-auth-schema generate examples/configs/minimal-sqlite.toml \
  --dialect sqlite --format blood --name auth_initial --out src/migrations/auth_initial.blood

# Against a live database: preview first, then apply, then verify zero drift
.blood/bloody-auth-schema preview examples/configs/minimal-sqlite.toml
.blood/bloody-auth-schema apply   examples/configs/minimal-sqlite.toml
.blood/bloody-auth-schema check   examples/configs/minimal-sqlite.toml
```

#### `bloody-auth-admin` (`blood run bloody_auth_admin.main -- ...`)

Privileged operational CLI (never binds a network listener, never runs migrations, never accepts passwords in CLI arguments):

```sh
# 1. Generate a 32-byte CSPRNG base64url secret for BETTER_AUTH_SECRET
.blood/bloody-auth-admin secret

# 2. Validate TOML, env vars, and DATABASE_URL/REDIS_URL syntax offline (prints JSON summary)
.blood/bloody-auth-admin check examples/configs/postgres-saas.toml

# 3. Bootstrap an admin user via private stdin JSON (requires [auth.features] admin = true)
printf '%s\n' '{"email":"admin@example.com","password":"StrongPass123!","name":"Admin","role":"admin","emailVerified":true}' \
  | .blood/bloody-auth-admin create-admin examples/configs/postgres-saas.toml
```

#### `bloody-auth-types` (`blood run bloody_auth_types.main -- ...`)

Generates strict type-only `.d.ts` declarations for Better Auth TypeScript frontends completely offline (no DB or listener):

```sh
.blood/bloody-auth-types types examples/configs/postgres-saas.toml ./web/src/bloody-auth.d.ts
```

#### `bloody-auth` (`blood run bloody_auth_server.main -- ...`)

Runs the standalone HTTP auth server (public listener on `[server] host:port`, private readiness listener on `[server] ready_host:ready_port` serving `GET /ready` and `GET /healthz`; fails closed with `schema_mismatch` if migrations have not been applied):

```sh
.blood/bloody-auth serve examples/configs/postgres-saas.toml
```

> **Using `bloody_auth` as a library (`blood pkg add`) without cloning this repo?**
> `blood pkg add` installs the `bloody_auth` library package directly — you don't need the standalone CLIs to manage schemas or types in an embedded Blood app. Call the exact same functions from your own Blood binary or migration tool:
> - **Offline DDL / Blood migration generation:** `bloody_auth.schema_for_config(cfg)?` → `bloody_auth.render_schema_sql(expected, sql.Dialect.Postgres)?` or `bloody_auth.render_schema_blood_migration(expected, sql.Dialect.Postgres, "auth_init")?`
> - **Live DB check / preview / apply:** `bloody_auth.schema(cfg)?` → `bloody_auth.check_schema(expected)?` / `bloody_auth.inspect_schema(expected)?` / `bloody_auth.preview(expected)?` / `bloody_auth.apply(expected)?`
> - **Frontend `.d.ts` declarations:** `bloody_auth.declarations(auth.registry)`

### 4. Connect with the Official Better Auth JS/TS Client

No custom client library is required—point `better-auth@1.7.31` straight at Bloody Auth:

```ts
import { createAuthClient } from "better-auth/client";
import { organizationClient, twoFactorClient } from "better-auth/client/plugins";

export const authClient = createAuthClient({
  baseURL: "http://127.0.0.1:3000",
  plugins: [twoFactorClient(), organizationClient()],
});

await authClient.signUp.email({
  name: "Ada Lovelace",
  email: "ada@example.com",
  password: "StrongPass123!",
});

const { data: session } = await authClient.getSession();
```

### 5. Production Wiring (Recommended: AWS-LC)

**AWS-LC is the recommended cryptographic backend for all production deployments.** Because `bloody_auth` threads `needs { crypto.Crypto, tls.Tls }` without hardcoding `crypto.Unaudited`/`tls.Unaudited`, downstream apps should wire Blood's statically linked AWS-LC providers (`crypto.awslc` + `tls.awslc`) together with [`bloody-jose-awslc`](https://github.com/aerox0/bloody-jose-awslc) at `main()` so that TLS 1.3, PostgreSQL SCRAM-SHA-256, passwords/HMAC/GCM, and **100% of JOSE algorithms** (RSA, NIST EC, X25519, AES-CBC/KW/GCM, HMAC, Ed25519) run on AWS-LC's constant-time native assembly:

```sh
blood pkg add crypto.awslc --allow-ffi --caps Random
blood pkg add tls.awslc --allow-ffi --caps Fs,Random
blood pkg add github:aerox0/bloody-jose-awslc@v0.5.1 --name bloody_jose_awslc --allow-ffi --caps Clock,Random
```

```blood
provide {
    std.sys.Host,
    std.tasks.PoolTasks,
    crypto.awslc.Sys,
    crypto.awslc.Live,
    tls.awslc.Sys,
    tls.awslc.Live,
    bloody_jose_awslc.Sys,
    sql.pg.Pooled(pg_pool),
    http.DnsLookup,
    http.ClientFetch(http.ClientFetchConfig {
        allow_http: false,
        allow_private_ips: false,
    }),
    bloody_auth.DefaultsWithKdfBudget(4u64 * bloody_auth.PASSWORD_DERIVATION_MEMORY_BYTES),
} {
    // Override bloody_jose.JoseCrypto with AWS-LC plus any app-specific services
    provide {
        bloody_jose_awslc.Live,
        MySmtpEmailServices,
        MyRedisSecondaryStorage(redis_pool),
    } {
        // HTTP TLS 1.3, PostgreSQL TLS 1.3 + SCRAM-SHA-256, and all JOSE ops run on AWS-LC
        let auth: bloody_auth.Auth = bloody_auth.configure(cfg)?
        // ...
    }
}
```

> **Note:** `bloody_auth.Defaults` wires `bloody_jose.PureCrypto` automatically over your caller-provided `crypto.Crypto` so local/dev apps need zero extra packages. On Blood `0.0.29`, wiring `crypto.awslc.Live` alone (without `bloody_jose_awslc`) already accelerates `HS*`, `EdDSA`/`Ed25519`, `A128GCM`/`A256GCM`, `PBES2-HS256`, **`ES256`/`ES384` (P-256/P-384)**, and **`RS*`/`PS*` (RSA PKCS#1/PSS)** natively across JWT, OIDC, WebAuthn Passkeys, and SAML XMLDSig. Adding `bloody_jose_awslc.Live` further accelerates `A*CBC-HS*` (JWE session cookie cache), `AES-KW`, `RSA-OAEP`, `P-521`, `ECDH-ES`/`X25519`, key generation, and `ML-DSA` with thread-local `EVP_PKEY` LRU caching. In standalone `bloody_auth_server_runtime` hosts, provide `bloody_jose_awslc.Sys` and `bloody_jose_awslc.Live` alongside `bloody_auth.CacheSigner.Default`.

---

## Side-by-Side Comparison: Better Auth vs Bloody Auth

Bloody Auth mirrors Better Auth's configuration structure, plugin model, routes, cookies, and database tables so teams already familiar with Better Auth feel immediately at home.

You can configure Bloody Auth **either in typed Blood code** (`bloody_auth.Config` when embedding the library) **or via `config.toml`** (when running the standalone `bloody_auth_server` and CLIs — `bloody_auth_settings` simply parses TOML into the exact same `bloody_auth.Config` struct).

### Configuration Comparison

**Better Auth (TypeScript):**

```ts
import { betterAuth } from "better-auth";
import { bearer, organization, twoFactor } from "better-auth/plugins";
import { Pool } from "pg";

export const auth = betterAuth({
  baseURL: process.env.BETTER_AUTH_URL,
  secret: process.env.BETTER_AUTH_SECRET,
  database: new Pool({ connectionString: process.env.DATABASE_URL }),
  emailAndPassword: { enabled: true },
  session: {
    cookieCache: { enabled: true, strategy: "compact", maxAge: 300 },
  },
  socialProviders: {
    github: {
      clientId: process.env.GITHUB_CLIENT_ID!,
      clientSecret: process.env.GITHUB_CLIENT_SECRET!,
    },
  },
  plugins: [
    twoFactor({ issuer: "Acme SaaS" }),
    organization({ teams: { enabled: true } }),
    bearer(),
  ],
  experimental: { joins: true },
});
```

**Bloody Auth — In Blood Code (Embedded Library `bloody_auth.Config`):**

```blood
let cfg: bloody_auth.Config = bloody_auth.apply_organization_models(
    bloody_auth.apply_two_factor_models(bloody_auth.Config {
        authority: bloody_auth.Authority.postgres(),
        origin: origin.clone(),
        database_joins: true,
        keys: bloody_auth.KeyRing.single(secret.clone()),
        cookies: bloody_auth.CookieSettings {
            secret: secret,
            ..bloody_auth.CookieSettings.default()
        },
        features: bloody_auth.Features {
            session_cache: true,
            two_factor: true,
            organization: true,
            bearer: true,
            ..bloody_auth.Features.default()
        },
        session_cache: bloody_auth.SessionCacheSettings {
            enabled: true,
            strategy: .Compact,
            max_age_seconds: 300u64,
            ..bloody_auth.SessionCacheSettings.default()
        },
        oauth: bloody_auth.OAuthSettings {
            github: .Some(bloody_auth.GitHubProviderConfig {
                client_id: github_client_id,
                client_secret: github_client_secret,
                ..bloody_auth.GitHubProviderConfig.default()
            }),
            ..bloody_auth.OAuthSettings.default()
        },
        two_factor: bloody_auth.TwoFactorSettings {
            enabled: true,
            issuer: "Acme SaaS".clone(),
            ..bloody_auth.TwoFactorSettings.default()
        },
        organization: bloody_auth.OrganizationSettings {
            enabled: true,
            teams_enabled: true,
            ..bloody_auth.OrganizationSettings.default()
        },
        bearer: bloody_auth.BearerSettings {
            enabled: true,
            ..bloody_auth.BearerSettings.default()
        },
        ..bloody_auth.Config.default()
    }),
)
let auth: bloody_auth.Auth = bloody_auth.configure(cfg)?
```

**Bloody Auth — Declarative TOML (Standalone Server & CLIs `config.toml`):**

```toml
[auth]
origin_env = "BETTER_AUTH_URL"
secret_env = "BETTER_AUTH_SECRET"
database_url_env = "DATABASE_URL"
authority = "postgres"
database_joins = true

[auth.features]
email_and_password = true
session_cache = true
two_factor = true
organization = true
bearer = true

[auth.session_cache]
enabled = true
strategy = "compact"
max_age = 300

[auth.oauth.github]
client_id_env = "GITHUB_CLIENT_ID"
client_secret_env = "GITHUB_CLIENT_SECRET"

[auth.two_factor]
enabled = true
issuer = "Acme SaaS"

[auth.organization]
enabled = true
teams_enabled = true

[auth.bearer]
enabled = true
```

### Wire & Runtime Parity at a Glance

| Aspect | Better Auth (`v1.7.31`) | Bloody Auth (`v0.3.1`) |
| --- | --- | --- |
| Configuration | TypeScript `betterAuth({ ... })` | Typed Blood code (`bloody_auth.Config`) **or** declarative `config.toml` (standalone & CLIs) |
| HTTP endpoints | `/api/auth/sign-up/email`, `/api/auth/get-session`, `/api/auth/organization/*`, etc. | Identical paths, methods, status codes, JSON shapes & error codes |
| Cookies & crypto formats | `better-auth.session_token`, `better-auth.session_data`, scrypt + NFKC, JWE/JWT/compact | Byte-for-byte interoperable across mixed upstream/Blood hosts |
| Database schema | `user`, `session`, `account`, `verification`, plugin tables | Identical tables/columns; supports live mixed-host traffic on one PostgreSQL 16 DB |
| Server-side calls | `auth.api.signInEmail({ body })` | `bloody_auth.api_signin_email(auth, TrustedContext.library(), SignInEmailInput { ... })` |
| Frontend clients | `createAuthClient()` (React/Vue/Svelte/Solid/Vanilla) | Exact same `createAuthClient()` from `better-auth@1.7.31` |
| Runtime footprint (4 cores) | 224 MB (Bun) / 445 MB (Node) idle, 4 processes | **14.6 MB idle**, **20.9 ms cold start**, 1 native process |

---

## Examples

Explore runnable Blood programs and standalone configs in [`examples/`](examples/README.md):

- [`examples/email_password.blood`](examples/email_password.blood) — Email & password sign-up, cookie session lookup, sign-out, and typed sign-in
- [`examples/organizations_and_api_keys.blood`](examples/organizations_and_api_keys.blood) — Multi-tenant Organizations, Teams, SQL JOINs, Bearer auth & API Keys
- [`examples/social_and_2fa.blood`](examples/social_and_2fa.blood) — GitHub OAuth, Two-Factor Authentication (TOTP + backup codes), and OpenAPI
- [`examples/http_server_sqlite.blood`](examples/http_server_sqlite.blood) — Embedded Blood `http.BoundServer` mounting `/api/auth/*` + custom routes
- [`examples/websocket_auth.blood`](examples/websocket_auth.blood) — Opt-in [`bloody_auth.ws`](docs/websockets.md) WebSocket authentication (CSWSH `Origin` defense, Cookie/Bearer/OTT/JWT, deferred first-frame auth, RFC 6455 `WsSocket`, and live `WsSessionGuard` revocation)
- [`examples/websocket_server_sqlite.blood`](examples/websocket_server_sqlite.blood) — Live TCP `http.BoundServer` mounting `/api/auth/*`, `/ws` (deferred OTT/JWT), and `/ws/cookie` over a single-`Poller` `WsConn` multiplexer with graceful shutdown
- [`examples/configs/minimal-sqlite.toml`](examples/configs/minimal-sqlite.toml) — Zero-dependency standalone SQLite server config
- [`examples/configs/postgres-saas.toml`](examples/configs/postgres-saas.toml) — Full PostgreSQL 16 + Redis + OAuth + 2FA + Orgs + API Keys config
- [`examples/configs/better-auth-client.ts`](examples/configs/better-auth-client.ts) — Official Better Auth TypeScript client example

---

## Documentation & Community

- [WebSocket Authentication (`bloody_auth.ws`)](docs/websockets.md) — Opt-in pure-Blood RFC 6455 WebSocket authentication, fragmented `WsSocket`, `Poll` deadlines, and live `WsSessionGuard` revocation
- [Compatibility Guide](docs/compatibility.md) — Exact contract inventory, coverage counts, and how to run the cross-host compatibility suite
- [Security Model & Dependency Audit](docs/security.md) — Threat model, capability audit, pre-alpha crypto/TLS status, and AWS-LC DI swap
- [Operations Runbook](docs/operations.md) — Zero-downtime mixed-traffic rollout, key rotation, graceful drain, and rollback rehearsal
- [Upgrade & Reproducible Build Playbook](docs/upgrades.md) — Upgrading pinned Better Auth / Blood versions and building release artifacts
- [Code of Conduct](CODE_OF_CONDUCT.md) — Community standards, 1:1 parity scope, diagnostic issue guidelines, and mandatory PR AI disclosure
- [Engineering Guidelines (AGENTS.md)](AGENTS.md) — Core 1:1 parity and security rules for contributors and AI agents
- [Third-Party Notices](THIRD_PARTY_NOTICES.md) — License notices for Better Auth, Blood, Unicode 17.0.0, and test harness dependencies

## License

MIT — see [LICENSE](LICENSE).
