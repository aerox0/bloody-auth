# 01 · Reference harness setup, evidence and gaps

This guide covers the Plan 01 reference harness and feasibility probes only. Plan 01 does not implement or claim production authentication support.

## Current evidence (Plan 01)

- Reference: Better Auth `1.7.31` at commit `4428f08025f4183537a6c29fc924d994a9f974a1`, with its frozen lockfile and build, kept outside this repository at `../better-auth`.
- Independent consumer SDK: `better-auth@1.7.31` installed separately in `compat/node_modules/better-auth` with its own frozen lockfile. The harness checks real paths for both installations and rejects SDK entries outside the independent compat install.
- Toolchain revisions recorded in `compat/contracts/formats.json`:
  - Blood `0.0.19`, compiler revision `#5e13f0cd`, store vintage `#c0ae8ad1` (`blood --version` output `blood 0.0.19 (#5e13f0cd, store vintage #c0ae8ad1)`). The compiler revision is distinct from the package tag.
  - PostgreSQL `16.16` (`Debian 16.16-1.pgdg13+1`), image `postgres:16@sha256:8c56a5f8982cf54400049fdfa1887ac6c3894f9a3c2e1c96646a69a7b9751084`.
- Harness coverage: two independent reference peers behind one ephemeral loopback origin per scenario, disposable PostgreSQL database per run, real Chromium cookie jar and unchanged SDK, proxy transport with repeated headers and redirects, trace comparison, allowlisted public reports, native Blood HTTP/TLS/PostgreSQL probes, and fixture format vectors.
- Tests verify the tracked Blood revision against `blood --version` and the tracked PostgreSQL version/image digest against the running native fixture (`SHOW server_version` and Docker image digests).
- Native probes are built from current sources by the tests themselves (`compat/harness/probes.ts`) using a content/toolchain fingerprint and a cross-process build lock. A clean checkout does not need committed probe binaries; missing or stale `.blood/transport` and `.blood/formats` are rebuilt.

## Current gaps (not production support)

- Blocked pure Blood capabilities remain explicit and uncovered with `fixtureInterop: false` and `productionInterop: false`:
  - `password`: `nfkc_normalization` (02/2.1), `scrypt_password_kdf` (02/2.2).
  - `jwe`: `aes_256_cbc_pkcs7`, `jwe_dir_a256cbc_hs512` (03/3.6).
  - `versioned-encryption` and `oauth-purpose`: `xchacha20_poly1305` (03/3.5).
- `compact`, `jwt` and `signed-cookie` vectors are synthetic fixture/probe comparisons only (`scope: "fixture-only"`, `fixtureInterop: true`, `productionInterop: false`). They do not establish production interoperability or parity.
- HTTP request-head boundary: Blood `0.0.19` accepts an 8192-byte head and rejects 8193 bytes with `431`, while the Node 26 reference peer accepts 8193 bytes (`http.maxHeaderSize = 16384`). Sizes above 8192 bytes stay explicitly uncovered and tracked for Task 3.7; no parity claim is made.
- Blood `0.0.19` documents its cryptography and TLS as unaudited; the accepted security risk for a pure Blood runtime is recorded in the approved design and is not resolved by Plan 01.
- Plan 01 has no production auth implementation, no Blood host/server, and no deployment support claim. Production compatibility, security assessment and release evidence are separate outcomes in later plans.

## Prerequisites

Use synthetic fixtures only; never put real deployment credentials in profiles, fixtures, reports or logs.

- Node `26` (tested `v26.15.1`) and pnpm `12.23.0` (the compat project pins `packageManager: pnpm@12.23.0`).
- Pinned upstream checkout outside this repository:
  ```sh
  git clone --depth 1 --branch v1.7.31 https://github.com/better-auth/better-auth.git ../better-auth
  test "$(git -C ../better-auth rev-parse HEAD)" = 4428f08025f4183537a6c29fc924d994a9f974a1
  pnpm --dir ../better-auth install --frozen-lockfile
  pnpm --dir ../better-auth build
  ```
- Independent compat install with frozen lockfile and symlink-free layout (`compat/pnpm-workspace.yaml` sets `nodeLinker: hoisted` and `preferSymlinkedExecutables: false`):
  ```sh
  pnpm --dir compat install --frozen-lockfile
  ```
- Blood `0.0.19` toolchain (`blood` on `PATH`, for example `$HOME/.blood/bin`). The workspace grants and locks are tracked in `workspace.blood`, `compat/probes/package.blood` and `package.lock`; do not add native crypto bindings. If grants are intentionally regenerated, inspect `blood pkg add <name> --dry-run` and lock with `blood pkg lock`.
- Native compiler toolchain: Clang 16+ and lld on `PATH` (for example the Swift/LLVM toolchain bin directory) or select an installed compiler with `BLOOD_CC`. Verify `clang --version` before running native probes.
- Docker (for isolated loopback-only PostgreSQL containers), OpenSSL (for synthetic test certificates) and Playwright Chromium:
  ```sh
  pnpm --dir compat exec playwright install chromium
  ```
  If browsers are installed in a custom location, export `PLAYWRIGHT_BROWSERS_PATH` pointing at that cache (for example `$HOME/.cache/bloody-auth-playwright-1.64.1`). `PLAYWRIGHT_SKIP_BROWSER_GC=1` is supported for stable local caches.
- Set `BLOOD_NO_VERDICT_CACHE=1` when you need fresh Blood checks/tests.

Example environment exports (adjust paths to your machine; no local absolute paths are required):

```sh
export PATH="$HOME/.blood/bin:$HOME/.cache/kd-swift/usr/bin:$PATH"
export BLOOD_NO_VERDICT_CACHE=1
export PLAYWRIGHT_BROWSERS_PATH="${PLAYWRIGHT_BROWSERS_PATH:-$HOME/.cache/bloody-auth-playwright-1.64.1}"
export PLAYWRIGHT_SKIP_BROWSER_GC=1
```

## Single verification command

With the prerequisites above installed, run the whole Plan 01 reference suite (it bootstraps/refreshes both native probes automatically):

```sh
pnpm --dir compat exec vitest run
```

Supporting checks:

```sh
pnpm --dir compat typecheck
blood check
blood test
blood test --engine vm
```

To build both probes explicitly (optional; tests do this on demand):

```sh
pnpm --dir compat run probes
```
