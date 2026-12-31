# Bloody Auth Examples

Runnable examples covering the most common authentication setups in Blood and with the standalone Bloody Auth server.

## Embedded Blood Library Examples

All `.blood` examples live in the `bloody_auth_examples` workspace member and use `bloody_auth.Defaults` plus pure-Blood in-memory SQLite (`sql.sqlite.Memory`), so you can run them locally with zero external services:

| Example | What it demonstrates | Run command |
| --- | --- | --- |
| [`email_password.blood`](email_password.blood) | Email/password sign-up, signed session cookies, `GET /api/auth/get-session`, sign-out revocation, and typed `api_signin_email` | `blood run bloody_auth_examples.email_password.main` |
| [`organizations_and_api_keys.blood`](organizations_and_api_keys.blood) | Multi-tenant Organizations + Teams + native SQL JOINs + Bearer auth + API key minting & server-only `api_api_key_verify` | `blood run bloody_auth_examples.organizations_and_api_keys.main` |
| [`social_and_2fa.blood`](social_and_2fa.blood) | GitHub OAuth sign-in initiation, Two-Factor Authentication (TOTP URI + backup codes), and OpenAPI schema generation | `blood run bloody_auth_examples.social_and_2fa.main` |
| [`http_server_sqlite.blood`](http_server_sqlite.blood) | Full Blood `http.BoundServer` mounting `bloody_auth.handle` at `/api/auth/*` alongside a custom `/health` endpoint | `blood run bloody_auth_examples.http_server_sqlite.main` |
| [`websocket_auth.blood`](websocket_auth.blood) | Opt-in `bloody_auth.ws` WebSocket auth: CSWSH `Origin` defense, pre-upgrade Cookie/OTT/JWT auth, first-frame masked auth, RFC 6455 `WsSocket`, and live `WsSessionGuard` revocation | `blood run bloody_auth_examples.websocket_auth.main` |
| [`websocket_server_sqlite.blood`](websocket_server_sqlite.blood) | Full live TCP `http.BoundServer` mounting `/api/auth/*`, deferred first-frame `/ws` (OTT/JWT), and same-origin Cookie `/ws/cookie` over a single-`Poller` `WsConn` multiplexer with `WsSessionGuard` & graceful shutdown | `blood run bloody_auth_examples.websocket_server_sqlite.main` |

## Standalone Server Configs & Better Auth Client

| File | Description |
| --- | --- |
| [`configs/minimal-sqlite.toml`](configs/minimal-sqlite.toml) | Minimal standalone `bloody_auth_server` config using pure-Blood SQLite and OpenAPI |
| [`configs/postgres-saas.toml`](configs/postgres-saas.toml) | Full SaaS config with PostgreSQL 16, Redis secondary storage, compact cookie cache, GitHub OAuth, 2FA, Organizations, API Keys, Bearer, and OpenAPI |
| [`configs/better-auth-client.ts`](configs/better-auth-client.ts) | Official `better-auth@1.7.31` TypeScript client calling Bloody Auth directly |
| [`configs/better-auth-ws-client.ts`](configs/better-auth-ws-client.ts) | Official `better-auth@1.7.31` TypeScript client connecting to `bloody_auth.ws` (Cookie, OTT, JWT, Bearer, and close-code handling) |

### Running a Standalone Server Config

```sh
# 1. Generate a 32-byte CSPRNG secret
export BETTER_AUTH_URL="http://127.0.0.1:3000"
export BETTER_AUTH_SECRET="$(blood run bloody_auth_admin.main -- secret)"
export DATABASE_URL="sqlite://./auth.sqlite"

# 2. Validate config without starting a server
blood run bloody_auth_admin.main -- check examples/configs/minimal-sqlite.toml

# 3. Preview and apply additive schema migrations
blood run bloody_auth_schema.main -- preview examples/configs/minimal-sqlite.toml
blood run bloody_auth_schema.main -- apply examples/configs/minimal-sqlite.toml

# 4. Start the standalone auth server (public :3000, readiness :3001)
blood run bloody_auth_server.main -- serve examples/configs/minimal-sqlite.toml
```

### Generate Offline Migrations or TypeScript Declarations

```sh
# Emit SQL or pure-Blood sql.Migration code offline (zero DB connection)
blood run bloody_auth_schema.main -- generate examples/configs/minimal-sqlite.toml --format sql
blood run bloody_auth_schema.main -- generate examples/configs/minimal-sqlite.toml --format blood

# Emit strict type-only .d.ts declarations for Better Auth TypeScript clients
blood run bloody_auth_types.main -- types examples/configs/minimal-sqlite.toml ./bloody-auth.d.ts
```
