# Bloody Auth Operations Runbook

This runbook covers preflight verification, additive schema ownership, staged mixed-traffic rollout, key rotation, graceful drain, immediate traffic reversal (rollback), and isolated rehearsal for **Bloody Auth** (`bloody_auth` embedded library and `bloody_auth_server` standalone host) sharing a PostgreSQL 16 authority with upstream Better Auth `v1.7.31`.

> **Security Status Notice:** Consistent with [compatibility.md](compatibility.md) and [security.md](security.md), Blood `0.0.28` default standard-library cryptography and TLS (`crypto.Unaudited` / `tls.Unaudited`) remain **unaudited pre-alpha** software and have not undergone independent specialist security review (downstream apps may swap in statically linked AWS-LC via `crypto.awslc` / `tls.awslc` DI without modifying `bloody_auth`). Treat compatibility and rollback rehearsals as fixture-verified operational proof rather than a production security certification.

---

## 1. Preflight Checklist

Complete every check below before shifting live traffic or deploying a new host cohort:

1. **Prove PostgreSQL Session Authority**
   - Verify `[auth] authority = "postgres"` in every host configuration.
   - Do not rely on cookie-cache trust for revocation-sensitive routes. Bloody Auth resolves sessions authoritatively against PostgreSQL (`disableCookieCache = true`) so revoked sessions fail closed immediately across all hosts (while suppressing redundant `Set-Cookie: session_data` re-emission on fresh non-sensitive middleware checks for wire parity with Better Auth).
   - If using optional Redis secondary storage (`[auth.secondary_storage] kind = "redis"`, backed by pure-Blood `pkg/redis` via Blood `SecondaryStorage` DI), verify `REDIS_URL` connectivity and TLS settings across all cohorts; otherwise leave secondary storage disabled so PostgreSQL remains the sole session store.
   - Confirm PostgreSQL 16 connectivity and `SHOW server_version;` matches the qualified baseline.

2. **Verify Matched Configuration & Key Rings Across All Cohorts**
   - Ensure every upstream Better Auth host and every Bloody Auth host serving the same public origin agrees on:
     - `BETTER_AUTH_URL` (public origin), `base_path`, and `schema`
     - `id_generation` (`text`, `uuid`, `serial`, or `configured`) and any `[[auth.models]]` table/column/additional-field mappings
     - Enabled features/plugins (email/password, passkey, OAuth providers, account linking rules, cookie attributes)
     - `max_header_bytes = 8192` (the fixed Bloody Auth host header cap; other values are rejected at startup)
     - Signing/encryption key rings (`BETTER_AUTH_SECRET` and, during rotation, versioned `BETTER_AUTH_SECRETS="1:<new_secret>,0:<old_secret>"`)
   - Generate new high-entropy secrets using the privileged admin CLI (writes one 32-byte CSPRNG base64url secret to stdout and wipes raw key bytes):
     ```sh
     bloody_auth_admin secret
     ```

3. **Take a Verified Backup Before Schema Changes**
   - Capture a PostgreSQL logical dump or verified point-in-time recovery (PITR) restore point before any additive migration or rollout window.
   - Confirm you can restore the backup into an isolated scratch instance.

4. **Run Non-Mutating Preflight CLI Checks**
   - Validate configuration, environment references, and `DATABASE_URL` syntax without opening network sockets, binding any public listener, or running migrations:
     ```sh
     bloody_auth_admin check /etc/bloody-auth/config.toml
     ```
     Expected: exit status `0` with a JSON `CheckSummary` (`ok: true`, `basePath`, `schema`, `idGeneration`, `adminEnabled`, `publicOperations`) and zero secrets in stdout/stderr.
   - Verify live PostgreSQL connectivity, inspect schema alignment, and confirm zero pending drift:
     ```sh
     bloody_auth_schema check /etc/bloody-auth/config.toml
     bloody_auth_schema preview /etc/bloody-auth/config.toml
     ```
     Expected: `check` exits `0` and `preview` produces empty stdout when the schema already matches.

---

## 2. Additive Schema Ownership

PostgreSQL schema changes must be explicit, deterministic, and strictly decoupled from request-serving workers:

- **Single Designated Migrator:** Choose one schema creator/migrator per environment—either upstream Better Auth migrations **or** `bloody_auth_schema apply <config.toml>`. Never run both migrators concurrently against the same database.
- **Zero Runtime DDL:** Neither `bloody_auth_server` nor embedded hosts execute DDL at startup or during live traffic. Both fail closed (`schema_mismatch`) on startup if required tables, columns, primary/foreign keys, or indexes are missing or mismatched.
- **Preview Before Apply (Expand-Only Upgrades):**
  1. Run `bloody_auth_schema preview /etc/bloody-auth/next-config.toml` and inspect every emitted SQL statement.
  2. Confirm the plan contains **only additive operations** (e.g., `CREATE TABLE`, nullable or safely defaulted `ALTER TABLE ... ADD COLUMN`, additive `CREATE INDEX`).
  3. **Abort immediately** if `preview` contains unexpected drift or any destructive statement (`DROP TABLE`, `DROP COLUMN`, narrowing `ALTER COLUMN ... TYPE`, `TRUNCATE`) while older hosts are still running or rollback remains possible.
  4. Apply once from the designated migrator host:
     ```sh
     bloody_auth_schema apply /etc/bloody-auth/next-config.toml
     ```
  5. Re-verify `bloody_auth_schema check` passes for **both** the upgraded config **and** the baseline config (confirming older hosts remain compatible if traffic must be reversed).
- **Contract Only After Rollback Window Closes:** Any destructive column/table cleanup belongs to a separate post-stabilization release after the older cohort has been permanently decommissioned.

---

## 3. Staged Rollout & Mixed-Traffic Serving

### Host Topologies

- **Standalone Host (`bloody_auth_server serve <config.toml>`):** Binds two separate listeners:
  - Public auth listener (`[server] host`, `port`, optional `reuseport`, `workers`, `max_in_flight`, `password_kdf_budget_bytes`) serving `base_path` (e.g., `/api/auth/*`) behind your TLS-terminating reverse proxy. `GET <base_path>/ok` runs inline on the HTTP reactor while auth routes run concurrently on Blood's bounded `http.WorkerPool` sharing one `sql.pg.Pool` (with `503 Retry-After: 1` load shedding when `max_in_flight` is exceeded).
  - Private readiness listener (`[server] ready_host`, `ready_port`) serving `GET /ready` and `GET /healthz`. Keep `ready_host` on loopback or an internal control network—never expose `/ready` through the public reverse proxy (public requests to `<base_path>/ready` return `404`).
- **Embedded Host (`bloody_auth` library):** Integrates directly inside a Blood application server using the same PostgreSQL authority (`sql.pg.Pool.open(pool_cfg)` + `sql.pg.Pooled(pg_pool)`), flat default service wiring (`bloody_auth.Defaults` or `bloody_auth.DefaultsWithKdfBudget(...)`, or `bloody_auth.Runtime` / `RuntimeWithKdfBudget(...)` when providing custom hook layers separately), and startup schema check.

### Connection Pool Sizing & Pressure Handling

Configure `[server.pool]` explicitly so workers fail fast rather than queuing indefinitely under database pressure:

```toml
[server.pool]
max_size = 16
min_idle = 2
acquire_timeout_ms = 2000
connect_timeout_ms = 2000
idle_ttl_ms = 300000
max_lifetime_ms = 1800000
test_on_checkout = true
```

- Keep `(sum of max_size across all upstream + Bloody Auth workers) + admin/migrator headroom < PostgreSQL max_connections`.
- Under transient lock contention or pool exhaustion, requests exceeding `acquire_timeout_ms` return a sanitized `5xx` error without leaking connection strings, credentials, or secrets, and subsequent traffic recovers automatically once locks or connections clear.

### Phased Rollout Procedure

1. **Canary Startup:** Start the new Bloody Auth cohort pointing at the shared PostgreSQL database. Confirm startup succeeds, `GET http://<ready_host>:<ready_port>/ready` returns `200 {"ready":true}`, and `GET <public_origin><base_path>/ok` returns `200 {"ok":true}`.
2. **Canary Traffic Slice (5% -> 25% -> 50% -> 100%):** Gradually shift traffic at the reverse proxy while preserving the exact shared `Origin`, `Host`, and `Cookie` headers across both cohorts. Do not introduce custom routing headers into the application contract.
3. **Monitor During Mixed Traffic:**
   - Zero unplanned DDL events on PostgreSQL.
   - Zero elevated `5xx` or pool acquire-timeout spikes.
   - Cross-cohort mutations (password changes, passkey registrations, OAuth account linking, session revocations) reflect immediately on both cohorts.

### Key Rotation Overlap Phases

Rotate `BETTER_AUTH_SECRET` / `BETTER_AUTH_SECRETS` in three explicit phases across both cohorts:

1. **Phase 1 — Baseline (`v0` only):** All hosts run with `BETTER_AUTH_SECRET=<K0>` (no `BETTER_AUTH_SECRETS`).
2. **Phase 2 — Multi-Key Overlap (`v1` current + `v0` previous):**
   - Generate `<K1>` with `bloody_auth_admin secret`.
   - Deploy `BETTER_AUTH_SECRET=<K1>` and `BETTER_AUTH_SECRETS="1:<K1>,0:<K0>"` to **every** upstream and Bloody Auth host before retiring `<K0>`.
   - During Phase 2, versioned encrypted database artifacts (encrypted OAuth tokens, sealed envelopes, JWE payloads, and verification flows) encrypted under `v0` continue decrypting across both upstream Better Auth and Bloody Auth while new writes seal with `v1`. Note that in Better Auth `v1.7.31` (and matching Bloody Auth behavior), HMAC-signed `session_token` cookies bind to the active current secret—so changing the active secret invalidates `v0`-signed session cookies and requires fresh sign-in under `v1`, while credentials, passkeys, database verification rows, and `v0`-encrypted OAuth tokens remain intact.
3. **Phase 3 — Retire `v0` (`v1` only):**
   - Once all encrypted database artifacts have been re-encrypted/refreshed under `v1` (or after the planned rotation window), remove `0:<K0>` so hosts run with `BETTER_AUTH_SECRETS="1:<K1>"` (or `BETTER_AUTH_SECRET=<K1>`).
   - Any remaining `v0`-only encrypted artifacts fail closed without leaking secrets, while `v1` sessions and credentials continue uninterrupted.

### Graceful Worker Drain (`SIGTERM`)

When stopping or replacing a standalone worker:

1. Send `SIGTERM` to `bloody_auth_server`.
2. The readiness endpoint immediately flips from `200 {"ready":true}` to `503 {"ready":false}` so load balancers stop sending new requests while in-flight requests drain.
3. Once in-flight connections complete (within the bounded drain window), the server closes its PostgreSQL pool cleanly and exits with status `0`.
4. Confirm zero abandoned worker connections remain in PostgreSQL:
   ```sql
   SELECT pid, application_name, state
   FROM pg_stat_activity
   WHERE datname = current_database()
     AND application_name = 'bloody_auth_server';
   ```
   Expected after drain completes: `0` rows for the stopped worker.

---

## 4. Traffic Reversal (Rollback) Procedure

If anomalies appear during rollout—even after an additive schema upgrade—reverse traffic immediately without running destructive database downgrades:

1. **Shift 100% of Traffic Back to the Original Cohort:** Update load-balancer weights to route all public requests back to the original backend (`a`).
2. **Drain the Canary Cohort:** Send `SIGTERM` to the rolled-out cohort, confirm `/ready` returns `503` while draining, wait for exit `0`, and verify zero lingering connections in `pg_stat_activity`.
3. **Keep Additive Schema Objects Intact:** Do **not** drop newly added nullable columns or additive tables during an incident rollback; baseline hosts ignore additive columns/tables and dropping them risks data loss or lock stalls.
4. **Run Mandatory Post-Reversal Verification Reads on the Original Cohort:**
   Verify all eight invariants against the restored original backend:
   - [ ] **Old password rejected:** A user whose password changed during mixed traffic cannot sign in with the old password (`401`).
   - [ ] **New password accepted:** The same user signs in cleanly with the new password (`200`).
   - [ ] **New passkeys accepted:** Passkeys registered during mixed traffic authenticate cleanly on the original backend (`200`).
   - [ ] **Linked OAuth accounts preserved:** Accounts linked during mixed traffic remain persisted and visible (`GET <base_path>/list-accounts`).
   - [ ] **Revoked sessions stay revoked:** Sessions signed out or revoked during mixed traffic return `null` on `GET <base_path>/get-session`.
   - [ ] **Unaffected users survive:** Legitimate sessions of unaffected users remain valid (`GET <base_path>/get-session` returns the active user).
   - [ ] **Zero unplanned DDL:** PostgreSQL audit logs / event triggers show zero unplanned DDL statements during the rollout and reversal window.
   - [ ] **Pool and lock health:** `pg_stat_activity` shows zero abandoned connections from drained workers and zero blocked transactions.

---

## 5. Isolated Rehearsal & Redacted Failure Hygiene

### Never Rehearse Against Production

Always rehearse rollouts, additive upgrades, key rotations, and traffic reversals on **isolated, disposable local PostgreSQL 16 databases** with synthetic users, Chromium virtual authenticators, and controlled offline OAuth peers—never against production data, real user credentials, or external OAuth tenants.

### Running the Automated Rollback Rehearsal Suite

```sh
export PATH="/root/.cache/kd-swift/usr/bin:/root/.blood/bin:$PATH"
export BLOOD_JOBS=1
export PLAYWRIGHT_BROWSERS_PATH=/root/.cache/bloody-auth-playwright-1.64.1
export PLAYWRIGHT_SKIP_BROWSER_GC=1

cd compat
bun run lint
bun run typecheck

# Rehearse mixed traffic, rollback across both schema creators, additive upgrade
# rollback, key rotation phases, contention, interrupted transactions, worker
# drain, pool pressure, plus core isolation/transport/host invariants:
bun run test \
  cases/rollback.test.ts \
  cases/isolation.test.ts \
  cases/transport.test.ts \
  cases/hosts.test.ts
```

What `cases/rollback.test.ts` proves automatically:
- `scenario("reversible rollout")`: full rolling deployment and rollback across all 7 pairings (`upstream/upstream`, `blood/blood`, `upstream/blood`, `blood/upstream` for both `embedded` and `standalone` Blood hosts) on an upstream Better Auth-created schema, exercising password change, Chromium CDP `addVirtualAuthenticator` passkey registration, controlled offline GitHub OAuth account linking, separate session logout/revocation, unaffected surviving user, traffic reversal, and `unplannedDDL === []`.
- Identical reversible rollout on a **Blood-created schema** (`bloody_auth_schema apply` from an empty database, after proving read-only `preview`).
- Additive schema upgrade (`bloody_auth_schema preview` + `apply` + `check` for both baseline and upgraded configs) followed by mixed traffic and rollback to the baseline backend.
- Three-phase key rotation (`v0` -> `v1+v0` overlap -> `v1` retired) with rollback and zero secret leakage.
- Concurrent mixed load & same-email contention across upstream and Blood with alternating proxy routing.
- Interrupted mid-transaction database failures leaving zero partial state and verified redacted failure capture.
- Graceful `SIGTERM` worker shutdown reporting `/ready` `503` while draining and leaving zero abandoned PostgreSQL connections.
- Tight connection pool exhaustion (`max_size = 1`, `acquire_timeout_ms = 300`) failing cleanly without secret leakage and recovering once locks clear.

### Redacted Failure Capture & Incident Hygiene

- **Never** paste raw `DATABASE_URL` values, PostgreSQL passwords, `BETTER_AUTH_SECRET`, `BETTER_AUTH_SECRETS`, session/OAuth cookies, CSRF/state tokens, or unredacted query strings into tickets, chat logs, or CI artifacts.
- Use `bloody_auth_admin create-admin <config.toml>` with private stdin JSON rather than CLI flags so credentials never appear in `ps` output or shell history.
- Keep query values redacted (`?token=[redacted]`) in proxy/request logs and share only redacted `PublicReport` artifacts generated by `compat/harness/report.ts`.
