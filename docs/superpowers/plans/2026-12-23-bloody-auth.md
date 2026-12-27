# Bloody Auth Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver a pure Blood library and server that can exchange live sessions, credentials and in-progress flows with Better Auth behind an unchanged frontend.

**Architecture:** Build a reference harness before implementing the shared handler. Prove a reversible email sign-in first, then extend the same registry, PostgreSQL operations and test harness through the full first-party feature set. Each linked plan produces its own verifiable result.

**Tech Stack:** Blood 0.0.25, `sql` and `sql.pg`, PostgreSQL, Blood HTTP and TLS. Test tooling uses Node 26, pnpm 12.23.0, Vitest and Playwright.

**Spec:** [Approved Bloody Auth design](../specs/2026-12-23-bloody-auth-design.md)

## Global Constraints

- Use Better Auth v1.7.31 at `4428f08025f4183537a6c29fc924d994a9f974a1` with its frozen lockfile and matching published SDK. Keep the checkout outside this repository.
- Pure Blood runtime. No native crypto bindings, Node service, alternate databases, general ORM adapter layer or JavaScript plugin execution.
- PostgreSQL owns durable authentication, verification, session and revocation state. Require matched configuration and explicit authority in both directions.
- Use one shared handler, one public origin, `/api/auth` by default, both Blood hosts, no sticky routing and no private tables required for existing installations.
- Keep the frontend SDK unchanged. Port first-party features in the pinned workspace. External products require separate pins. Keep server-only calls private.
- Never weaken security to match an unsafe result. Block that claim, document discrepancies and retain outstanding risk. Protect all test and deployment credentials.
- Record each revision and tested PostgreSQL version. Keep upstream MIT notices with reused material. Follow `AGENTS.md` for checks.

## Review Focus

- Existing clients keep valid sessions through a routing switch without copying cookies manually (2.12).
- An audit-only PostgreSQL session row must never silently become authoritative (2.4).
- A one-time credential presented concurrently to different hosts permits only one successful redemption (3.3, 3.10, 4.2).
- A revoked session with a valid cache cookie cannot perform sensitive operations (3.7, 5.4).
- A rollback must accept new credentials and refuse the old ones, including after a schema upgrade (6.8).

---

## Execution order

This is the index for 66 test-first tasks. The numbered files are the working checklists. They describe future changes. Their case names, commands and expected outcomes are acceptance criteria. Start in `bloody-auth/` at [task 1.1](2026-12-23-01-reference.md#task-11-pin-the-two-independent-references). Keep the first implementation change confined to the reference tests.

| Plan | Tasks | Result to demonstrate before moving on |
| --- | ---: | --- |
| [01 · Reference harness](2026-12-23-01-reference.md) | 7 | Two pinned upstream processes share a disposable database. Real cookie handling, TLS, rollback and format probes produce a baseline. |
| [02 · First reversible sign-in](2026-12-23-02-switch.md) | 12 | Register, authenticate, refresh and sign out across both servers with the unmodified SDK. Replay of a revoked cookie fails on the original server. |
| [03 · Complete core](2026-12-23-03-core.md) | 13 | All 31 core operations, mappings, migrations, delivery, caches, rotation, GitHub and account lifecycle work in both directions. |
| [04 · Identity and access](2026-12-23-04-identity-and-access.md) | 12 | Social login, second factors, organizations, permissions and remaining identity plugins survive a switch. |
| [05 · Protocols](2026-12-23-05-protocols.md) | 13 | Keys, passkeys, wallets, authorization servers, SSO and provisioning interoperate with controlled peers. |
| [06 · Integrations and release](2026-12-23-06-release.md) | 9 | Companion integrations, generated declarations, SDK consumers, operator tools, rollback and release evidence are complete. |

Follow these dependencies when moving between plans. Run **6.4** for core declarations after 3.13, then extend its fixtures as each plugin lands. Plans 04, 05 and 6.1–6.6 together complete the feature milestone. Implement RS256 verification in 4.1, then run 5.3 before finishing any provider that needs additional signing algorithms. Run 5.2 after 4.3 establishes organization permissions. Run 6.7–6.9 last. Every grouped task repeats its test cycle per independently releasable operation or mode. A single representative example cannot close a family.

## Source checkpoints

Use paths under the [pinned repository](https://github.com/better-auth/better-auth/tree/4428f08025f4183537a6c29fc924d994a9f974a1). Verify the sibling checkout with `git -C ../better-auth rev-parse HEAD`. If absent, clone it with `git clone --depth 1 --branch v1.7.31 https://github.com/better-auth/better-auth.git ../better-auth` and verify the full hash. Keep the reference free of application patches. Unless a path starts with `packages/`, reference paths such as `api/routes/` are relative to `packages/better-auth/src/`.

| Source under `packages/` | Contract |
| --- | --- |
| `better-auth/src/api/{index,dispatch}.ts`, `api/routes/`, `core/src/types/init-options.ts` | 30 HTTP paths, 32 method/path pairs and server-only `setPassword`. Use route metadata, validators, behavior and tests together. |
| `core/src/db/get-tables.ts`, `better-auth/src/db/{get-migration,internal-adapter}.ts` | Logical tables, physical PostgreSQL DDL, transactions, claim and revocation behavior. |
| `better-auth/src/{cookies,crypto,client}/`, `better-auth/src/state.ts` | Cookie bytes, protected state, redirects, session invalidation and client type expectations. Include locked `@better-auth/utils@0.5.3` and `better-call@1.4.6`. |
| `core/src/social-providers/index.ts`, `better-auth/src/plugins/{index.ts,generic-oauth/providers/index.ts}`, `better-auth/src/client/plugins/index.ts` | 36 social registry keys, ten generic OAuth presets and bundled plugin exports. |
| `api-key`, `cimd`, `electron`, `expo`, `i18n`, `mcp`, `oauth-provider`, `passkey`, `scim`, `sso`, `stripe` | Separately packaged first-party features. Include their public APIs, tests, client plugins and private operations. |

## Test interface

Plan 01 creates `compat/harness/pair.ts`. Import `scenario` there and assertions from Vitest. The code examples in the checklists are the assertions within each named case. The preceding setup defines local values. Each case file selects its matching profile by filename, falling back to `default.ts` only for baseline cases. Setup-only tests use Vitest `it` directly.

```ts
type Side = {
  get(path: string): Promise<Response>
  post(path: string, body: object): Promise<Response>
  request(path: string, init: RequestInit): Promise<Response>
  direct(operation: string, input: object): Promise<unknown>
}
type Pair = {
  a: Side
  b: Side
  db: import("pg").Pool
  page: import("playwright").Page
  profile: Profile
  route(side: Side): Promise<void>
}
declare function scenario(name: string, run: (s: Pair) => Promise<void>): void
```

- Resolve paths relative to the configured mount. A leading `~/` addresses the origin root. Use JSON POST by default, manual redirects and one shared HTTP cookie jar per pair. `credentials: "omit"` disables jar reads and writes. Explicit fixture headers still apply. The browser has its own context.
- `route` selects the backend for browser requests. HTTP sides always target the named peer. Synchronize races with database barriers or fixture service gates and give concurrent requests identical starting cookies. Compare outcomes after both settle.
- `direct` is private test IPC. Map trusted methods to `auth.api` with the required headers, body and query, and internal fixtures to explicit test adapters. Run the Blood equivalent through `compat/probes/main.blood`. Keep diagnostic commands out of the shipped host. Arbitrary host code and test hooks use the embedded fixture. Test standalone with equivalent supported settings or assert refusal of an unavailable hook.
- Use `BLOODY_PAIR_MODE=control` for upstream/upstream only and `BLOODY_PAIR_MODE=all` for upstream/upstream, Blood/Blood and both mixed orders. Each pair gets isolated state. Require identical matched settings. Fail a requested run if a peer is unavailable. Switch the default to `all` in 2.12. Until then use `all` explicitly for 2.6 onward.

## Definition of done

Every cycle starts with the named failing assertion, verifies the failure reason, implements the stated interface, then reruns the targeted test and required project checks. Stage only that cycle's named files and test fixtures using `git add --` followed by their paths. Check the staged diff and commit by path if unrelated work is staged. Keep reports and fixtures free of real secrets.

Extend 01's coverage matrix in the owning task. Include defaults, distinct modes, valid and invalid boundaries, interacting setting pairs, source regressions, denial and rollback cases. A pure Blood capability gap stays uncovered until independent vectors and interoperability pass. Record the [Blood cryptography and TLS warning](https://github.com/anomalyco/blood/blob/v0.0.25/pkg/README.md) in release evidence. Compatibility, production readiness and security assessment have separate outcomes.
