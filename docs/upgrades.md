# Bloody Auth Upstream Upgrade & Reproducible Build Playbook

This playbook defines the required procedure for upgrading the pinned **Better Auth** reference version or **Blood** toolchain without silently drifting compatibility claims, plus reproducible local build instructions for the library and every standalone executable.

---

## 1. Current Pinned Baseline

| Component | Pinned Value | Verification Command |
| --- | --- | --- |
| Upstream Better Auth checkout | `v1.7.31` at commit `4428f08025f4183537a6c29fc924d994a9f974a1` | `git -C ../better-auth rev-parse HEAD` |
| Upstream `pnpm-lock.yaml` SHA-256 | `438ac013c7b69588b8db05c9d12544c7fbd0d30e92cb45fc6694895a1eef6c37` | `sha256sum ../better-auth/pnpm-lock.yaml` |
| Independent consumer SDK | `better-auth@1.7.31` in `compat/node_modules/better-auth` | `node -p "require('./compat/node_modules/better-auth/package.json').version"` |
| Blood toolchain & locked pkgs | `0.0.29` (`e81cbcb1b714fe58b5f7105029795fb684385674` in `package.lock`) | `blood --version` |
| PostgreSQL container image | `postgres:16@sha256:8c56a5f8982cf54400049fdfa1887ac6c3894f9a3c2e1c96646a69a7b9751084` | `docker run --rm "$POSTGRES_IMAGE" postgres -V` |
| Suite contract version | `1.7.31-compat.1` (`compat/contracts/interactions.json`) | `cat compat/contracts/interactions.json` |

---

## 2. Step-by-Step Upstream Better Auth Upgrade Checklist

Never change a published compatibility claim or bump `PINNED_COMMIT` / `PINNED_VERSION` until every step below succeeds against **both** the old pin and the proposed pin.

### Step 1: Verify Current Pin Cleanliness

```sh
git -C ../better-auth status --short
git -C ../better-auth rev-parse HEAD
sha256sum ../better-auth/pnpm-lock.yaml
node -p "require('./compat/node_modules/better-auth/package.json').version"
```

Confirm all four match `compat/harness/reference.ts` before starting any upgrade diff.

### Step 2: Diff Old Pin vs. Proposed Pin Across Five Critical Surfaces

Fetch the proposed tag/commit into a clean worktree or temporary clone (`NEW_REF`) without mutating the old checkout yet, then inspect diffs across all five surfaces:

1. **Database Schema & Migrations**
   ```sh
   git -C ../better-auth diff 4428f08025f4183537a6c29fc924d994a9f974a1.."$NEW_REF" -- \
     packages/core/src/db/get-tables.ts \
     packages/better-auth/src/db/get-migration.ts \
     packages/better-auth/src/db/schema.ts \
     'packages/*/src/**/schema.ts'
   ```
   Check for new tables, column renames/types, foreign keys, unique constraints, indexes, or ID generation changes. Update `src/storage/schema.blood` and `src/storage/migrate.blood` and verify additive migration safety (`bloody_auth_schema preview`).

2. **Protected Wire Formats, Cookies, Crypto & State**
   ```sh
   git -C ../better-auth diff 4428f08025f4183537a6c29fc924d994a9f974a1.."$NEW_REF" -- \
     packages/better-auth/src/cookies/ \
     packages/better-auth/src/crypto/ \
     packages/better-auth/src/oauth2/state.ts \
     packages/better-auth/src/state.ts \
     packages/better-auth/src/utils/password.ts
   ```
   Compare against `compat/contracts/formats.json` and `compat/cases/vectors.test.ts`. Any change to cookie prefixes, HMAC payload framing, JWE/XChaCha20-Poly1305 envelopes, scrypt parameters, or OAuth state serialization must update cross-host vector tests first.

3. **Options, Validation & Public Error Codes**
   ```sh
   git -C ../better-auth diff 4428f08025f4183537a6c29fc924d994a9f974a1.."$NEW_REF" -- \
     'packages/*/src/**/*error-code*.ts' \
     'packages/*/src/**/*types*.ts' \
     packages/better-auth/src/api/middlewares/origin-check.ts
   ```
   Verify error code strings, HTTP status codes, default option values, and config validation bounds in `src/config.blood` and `settings/`.

4. **HTTP Routes, Server-Only Operations & Contract Inventory (`compat/contracts/1.7.31.json`)**
   - Run the AST contract extractor (`compat/harness/inventory.ts`) against the proposed checkout and diff the resulting inventory against `compat/contracts/1.7.31.json`.
   - Every newly added route, operation, provider, preset, or option surfaces automatically in `qualify(requiredCases(newInventory), oldReports).gaps` and blocks `compatibilityComplete` until covered or explicitly disclosed in `compat/contracts/coverage-matrix.json`.

5. **Upstream Security Fixes & Advisories**
   - Review release notes, GitHub Security Advisories (GHSAs), and commits touching `*.security.test.ts`, CSRF/origin checks, session revocation, SAML/OIDC/OAuth validation, passkey/SIWE verification, and Stripe/SCIM parsing.
   - Add regression tests in `compat/cases/` and register new named regressions in `compat/contracts/interactions.json` before shipping.

### Step 3: Re-Run Full Compatibility, Rollback & Qualification Against Both Old and New Pins

Before changing any published compatibility claim:

1. **Against the OLD pin (`v1.7.31` at `4428f08025f4183537a6c29fc924d994a9f974a1`):**
   Confirm zero regressions on the current baseline, including mixed-host rollback rehearsal:
   ```sh
   export PATH="/root/.cache/kd-swift/usr/bin:/root/.blood/bin:$PATH"
   export BLOOD_JOBS=1

   blood check
   BLOOD_JOBS=1 blood test

   cd compat
   bun run lint
   bun run typecheck
   bun run test cases/rollback.test.ts
   BLOODY_PAIR_MODE=all bun run test
   ```
2. **Against the PROPOSED pin (`NEW_REF` + matching `compat/package.json` `better-auth` SDK version):**
   - Update `compat/harness/reference.ts` (`PINNED_COMMIT`, `PINNED_VERSION`, `PINNED_LOCKFILE_SHA256`, `PINNED_SDK_VERSION`), regenerate `compat/contracts/<new-version>.json`, bump `suiteVersion` in `compat/contracts/interactions.json`, and update `THIRD_PARTY_NOTICES.md` / `src/storage/BETTER_AUTH_LICENSE.txt` if upstream license/attribution changed.
   - Rebuild the pinned Better Auth reference (`pnpm install --frozen-lockfile && pnpm build`) and install the matching independent `better-auth` SDK in `compat/`.
   - Re-run `blood check`, `BLOOD_JOBS=1 blood test`, `bun run lint`, `bun run typecheck`, `bun run test cases/rollback.test.ts`, `BLOODY_PAIR_MODE=all bun run test`, and `bun harness/qualify.ts`!
   - Re-validate independent specialist security review scope: because `assess(verdict, evidence)` binds `versionScope.betterAuthCommit`, `repositoryCommit`, and `bloodVersion`, any commit or toolchain upgrade invalidates prior security parity until specialist review is re-confirmed for the new commit scope.

---

## 3. Blood Toolchain Upgrade Checklist

When upgrading Blood beyond `0.0.29`:

1. Update `toolchain` in `workspace.blood` and re-lock packages (`blood pkg lock`), verifying every BLAKE3 hash and capability grant in `package.lock` and updating `docs/security.md` and `THIRD_PARTY_NOTICES.md`.
2. Re-check Blood's upstream `pkg/README.md` security status for `std.crypto` and `tls` — never remove the pre-alpha warning unless upstream declares audited stability **and** independent specialist review completes for the new toolchain version.
3. Re-run `blood check`, `BLOOD_JOBS=1 blood test`, native probes (`cases/native.test.ts`, `cases/probes.test.ts`, `cases/vectors.test.ts`), rollback rehearsal (`cases/rollback.test.ts`), full compatibility suite, and `bun harness/qualify.ts`.

---

## 4. Reproducible Local Build Instructions

All commands below run from the repository root (`bloody-auth/`) with Blood `0.0.29` on `PATH` and `BLOOD_JOBS=1` (pass `BLOOD_NO_VERDICT_CACHE=1` if you want to force a cold re-check after a toolchain upgrade).

### Environment Setup

```sh
export PATH="/root/.cache/kd-swift/usr/bin:/root/.blood/bin:$PATH"
export BLOOD_JOBS=1
blood --version
```

### Library Verification (`bloody_auth`, `bloody_auth_settings`)

```sh
# Typecheck all workspace members (src, compat/probes, server, settings, tools)
blood check

# Run native Blood unit test suite across the workspace
BLOOD_JOBS=1 blood test
```

### Standalone Executables

Build every production standalone executable deterministically into `.blood/` (or any output directory):

```sh
# 1. Standalone public + readiness HTTP server
blood build bloody_auth_server.main -o .blood/bloody-auth

# 2. Schema verification, preview, and apply CLI
blood build bloody_auth_schema.main -o .blood/schema

# 3. Type-only TypeScript declaration generator CLI
blood build bloody_auth_types.main -o .blood/types

# 4. Privileged operational administration CLI (secret, check, create-admin)
blood build bloody_auth_admin.main -o .blood/admin
```

Verify the built binaries without connecting to production or mutating state:

```sh
.blood/admin secret >/dev/null && echo "admin secret OK"
.blood/admin check /path/to/isolated-config.toml
.blood/schema check /path/to/isolated-config.toml
.blood/types types /path/to/isolated-config.toml /tmp/bloody-auth-client.d.ts
```

### Local Release Qualification Check

```sh
cd compat
bun run lint
bun run typecheck
bun run test cases/qualification.test.ts cases/coverage.test.ts cases/inventory.test.ts

# Emits redacted evidence-backed JSON qualification report.
# Exits 1 (non-zero) until all required compatibility rows AND independent specialist security reviews pass.
bun harness/qualify.ts
```

> **Handoff Boundary:** Building artifacts and running local qualification checks does **not** publish packages, mutate live deployments, or transmit data for external security review. Each of those actions requires separate explicit authorization.
