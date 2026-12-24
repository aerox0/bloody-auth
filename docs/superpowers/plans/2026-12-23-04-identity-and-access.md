# Identity and Access Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Switch servers during social sign-in, authentication challenges, recovery and tenant administration without losing identity or granting unintended access.

**Architecture:** Extend the registry and shared handler from plans 01–03 in [the root plan](2026-12-23-bloody-auth.md). Provider adapters reuse the OAuth flow. Plugins contribute their own schema, policies, hooks and public metadata.

**Tech Stack:** Blood 0.0.19, typed SQL with `sql.pg`, PostgreSQL, pnpm and Vitest for compatibility tests.

**Spec:** [Approved design](../specs/2026-12-23-bloody-auth-design.md)

## Global Constraints

- Pin Better Auth v1.7.31 at `4428f08025f4183537a6c29fc924d994a9f974a1`, locked dependencies and matching SDK outside the package.
- Pure Blood runtime, no native crypto bindings or Node service. Require reviewed primitives, known-answer vectors and interoperability before enabling protected formats.
- PostgreSQL owns state. Use typed transactions, validated mappings and bound parameters. Preserve unknown columns and peer-readable rows.
- Match configurations and test both hosts, both controls and both mixed directions with real cookies and disposable databases. Redact secrets.
- Inherit the root matrix requirements for defaults, mode pairs, boundaries, denials, security regressions, failure injection and rollback. Record divergences and withhold affected claims. Retain the MIT notice for reused material.

## Review Focus

- A signed Google credential for a different client grants no session (4.1).
- Two simultaneous uses of one backup code yield one success (4.2).
- A failed membership insert leaves the invitation redeemable (4.3).
- Removing a role takes effect within the same session (4.4).
- A refresh racing an admin ban cannot restore a session (4.7).

---

## Files and interfaces

From `bloody-auth/`, each row creates `compat/profiles/<case>.ts`, `compat/cases/<case>.test.ts` and `src/features/<slug>.blood` per listed slug. Extend `src/config.blood`, `server/main.blood` and `src/registry.blood` to validate and wire enabled features only. Record each mode in the plan 01 matrix. Use `packages/better-auth/src/plugins/<upstream-name>/` in the reference checkout for exact operation, option, error, schema and hook inventories.

| Task | Case | Slugs and responsibility |
|---|---|---|
| 4.1 | social | `social` provider registration, `one_tap` Google callback |
| 4.2 | two_factor | `two_factor` enrollment and challenges |
| 4.3 | organization | `access` statement checks, `organization` membership and invitations |
| 4.4 | teams | `teams`, `dynamic_roles` conditional organization extensions |
| 4.5 | generic_oauth | `generic_oauth` custom providers and presets |
| 4.6 | redirects | `oauth_popup`, `oauth_proxy` browser handoff |
| 4.7 | admin | `admin` privileged operations |
| 4.8 | accounts | `anonymous`, `username` account transitions |
| 4.9 | codes | `email_otp`, `phone_number` challenge delivery and redemption |
| 4.10 | magic_link | `magic_link` emailed sign-in |
| 4.11 | sessions | `multi_session`, `last_login_method`, `additional_fields`, `custom_session` device state and projections |
| 4.12 | checks | `captcha`, `haveibeenpwned` request and password checks |

Use namespace `bloody_auth` for the library. Substitute the slug into both signatures, with service effects elided.

```blood
fn <slug>_feature(config: Config) -> Feature fails { AuthError }
fn <slug>_handle(call: Call) -> Reply fails { AuthError }
```

Consume plan 02's `Registry` and dispatch types. Use plan 03's `oauth_begin(call: Call) -> Reply`, `oauth_finish(call: Call) -> Reply`, `consume_verification(identifier: str) -> Option<Verification>`, `deliver(message: Message) -> ()`, `seal(plain: str, keys: KeyRing) -> str` and `open_sealed(value: str, keys: KeyRing) -> str`. Require explicit trusted context for internal calls. Exercise direct grants and denials for every server-only operation. Hooks and provider registration add no synthetic routes.

Each named test uses plan 01's `scenario(name: string, run: (s: Pair) => Promise<void>): void`. Sides `s.a` and `s.b` share a jar. Their `get(path: string)`, `post(path: string, body: object)` and `request(path: string, init: RequestInit)` return `Promise<Response>` under `/api/auth`. Use separate scenarios for independent logins. Supply a fixture principal's signed Cookie header with `credentials: "omit"` for a concurrent second user. Use the case profile for setup and controlled peers, `s.db` for row assertions and `s.route(side)` to switch `s.page` in browser tests. Test server-only methods through `direct(operation: string, input: object): Promise<unknown>` by extending `compat/probes/main.blood` with private stdin cases in `compat/probes/identity.blood` and matching reference API calls.

Repeat all five steps per provider, preset, plugin and distinct behavior in each row. Begin with the assertions shown. For each enabled feature test its disabled sibling profile for absence of routes and schema. Require a passing reference control and a behavioral failure on Blood. Green includes `blood check && blood test` and the named command. Stage only that iteration's files with `git add -- <paths>` before committing.

### Task 4.1 Social providers and One Tap

- [ ] **Test** `provider survives switch`. For each key in `packages/core/src/social-providers/index.ts`, POST `/sign-in/social` on A with that provider and `disableRedirect: true`. Follow the fixture redirect through B. Compare requests, profile and linked `account` row. For One Tap POST a validly signed wrong-audience `idToken` as `bad` in a separate scenario with a fresh jar. Check the RS256 signature primitive against RFC 7515 Appendix A.2 and a corrupt signature.

```ts
expect((await (await s.a.get("/get-session")).json()).user.id).toBe(account.userId)
// Separate One Tap scenario
expect(bad.status).toBe(400)
expect(await (await s.b.get("/get-session")).json()).toBeNull()
```

- [ ] **Red** `pnpm --dir compat exec vitest run cases/social.test.ts` fails on missing Google.
- [ ] **Implement** 35 adapters in `src/features/social/<key>.blood`, each `fn <key>(config: Config) -> Provider fails { AuthError }` following `src/oauth/github.blood`. Include GitHub in the 36-key comparison. Match scopes, exchange, refresh, claim validation and mapping. Create `src/features/jose.blood` with `fn jose_verify(token: str, keys: str, issuer: str, audience: str, alg: str) -> str fails { AuthError }` taking trusted JWKS JSON and returning verified claims. Start with RS256, pin algorithm and key type, validate issuer, audience and time. Route `/one-tap/callback` through Google verification, hosted-domain checks and shared subject-based linking.
- [ ] **Green** rerun the social command. Require all 36 keys plus accepted and rejected One Tap credentials. Complete rows requiring additional JOSE algorithms with 5.3 before claiming parity.
- [ ] **Commit** `git commit -m "Support verified social sign-in"`.

### Task 4.2 Two-factor and backup codes

- [ ] **Test** `challenge precedes session`. Configure OTP delivery, enroll TOTP, confirm using an independent clocked generator, sign out and POST `/sign-in/email` on A as `login`. Race both sides on `/two-factor/verify-backup-code` with the first enrollment backup code, `code`.

```ts
expect(login.status).toBe(200)
expect(await login.json()).toEqual({twoFactorRedirect:true,twoFactorMethods:["totp","otp"]})
expect(await (await s.b.get("/get-session")).json()).toBeNull()
const attempts = await Promise.all([s.a,s.b].map(side =>
  side.post("/two-factor/verify-backup-code",{code})))
expect(attempts.filter(r => r.ok)).toHaveLength(1)
```

- [ ] **Red** `pnpm --dir compat exec vitest run cases/two_factor.test.ts` fails at enrollment.
- [ ] **Implement** `two_factor` with authoritative enable/disable, URI retrieval, attempt limits, TOTP windows, OTP delivery and signed challenge/trust cookies. Seal secrets and codes per storage mode. Conditionally replace spent codes, support regeneration and restrict `viewBackupCodes` to trusted calls.
- [ ] **Green** rerun two_factor including recovery across key rotation, trust expiry and concurrent redemption.
- [ ] **Commit** `git commit -m "Carry second-factor challenges across hosts"`.

### Task 4.3 Access, membership and invitations

- [ ] **Test** `single invitation acceptance`. Create an organization, invite a verified account and sign in as invitee. Race A and B on `/organization/accept-invitation` with the delivered `invitationId`, collecting `attempts` and querying `inviteeMembershipRows`. Separately inject a membership insert failure, remove the fault and retry as `retry`.

```ts
expect(attempts.filter(r => r.ok)).toHaveLength(1)
expect(inviteeMembershipRows).toHaveLength(1)
expect(retry.ok).toBe(true)
expect((await s.a.post("/organization/add-member", {})).status).toBe(404)
```

- [ ] **Red** `pnpm --dir compat exec vitest run cases/organization.test.ts` fails on creation.
- [ ] **Implement** internal `access_handle` with AND/OR connectors, empty and unknown resource denials. Use it in `organization_handle` for organization, member, invitation and permission operations. Enforce owner and membership limits. Claim pending invitations conditionally, transact membership and release failed claims. Keep `addMember` internal.
- [ ] **Green** rerun organization including wrong recipient, cancellation, expiry, hook veto and organization switching after two-factor completion.
- [ ] **Commit** `git commit -m "Enforce tenant membership and invitation claims"`.

### Task 4.4 Teams and dynamic roles

- [ ] **Test** `demotion applies immediately`. Grant a dynamic role with team creation, then replace it with member via a separate owner session on A. Reuse B's session and active organization.

```ts
const body = {permissions:{team:["create"]}}
expect((await (await s.b.post("/organization/has-permission",body)).json()).success).toBe(false)
expect((await s.b.post("/organization/create-team",{name:"Ops"})).ok).toBe(false)
```

- [ ] **Red** `pnpm --dir compat exec vitest run cases/teams.test.ts` fails to grant initial access.
- [ ] **Implement** extend `organization.blood` with conditional team, teamMember and organizationRole schemas. Resolve permissions per tenant per request. Match team membership, selection, invitation assignment, role CRUD, limits and escalation checks.
- [ ] **Green** rerun teams requiring success before demotion, denial afterward and rejection of foreign team IDs.
- [ ] **Commit** `git commit -m "Resolve team and dynamic permissions per tenant"`.

### Task 4.5 Generic OAuth

- [ ] **Test** `preset exchanges code on peer`. Configure each preset separately. Start `/sign-in/social` on A as `start`, complete on B and read the linked `account`. Repeat with custom discovery and static endpoints. Use each configured `providerId` and compare against registry keys for completeness.

```ts
expect((await start.json()).redirect).toBe(false) // disableRedirect enabled
expect(account.providerId).toBe(providerId)
expect(account.userId).toBe((await (await s.a.get("/get-session")).json()).user.id)
```

- [ ] **Red** `pnpm --dir compat exec vitest run cases/generic_oauth.test.ts` fails to resolve the provider.
- [ ] **Implement** `fn generic_provider(config: Config, id: str) -> Provider fails { AuthError }` in `generic_oauth.blood`. Port all ten exports from `generic-oauth/providers/index.ts` with custom Blood callbacks, PKCE, client authentication, bounded discovery retry, token validation and logout.
- [ ] **Green** rerun generic_oauth including discovery outage, issuer mismatch and link denial.
- [ ] **Commit** `git commit -m "Adapt generic OAuth providers to shared dispatch"`.

### Task 4.6 Popup and proxy

- [ ] **Test** `trusted opener only`. Begin a trusted popup on A, complete on B as `page`. Repeat through production and preview origins with a proxy, checking destination and cookies.

```ts
expect(page.headers.get("cache-control")).toBe("no-store")
expect((await s.a.get("/oauth-popup/start?provider=github&popupOrigin=https%3A%2F%2Fforeign.test")).status).toBe(403)
```

- [ ] **Red** `pnpm --dir compat exec vitest run cases/redirects.test.ts` fails at popup start.
- [ ] **Implement** signed marker, escaped completion page, CSP and nonce-bound messaging. Match proxy state and profile purpose keys, provider binding, expiry, linking, `/callback/:id/oauth-proxy` and legacy `/oauth-proxy-callback`.
- [ ] **Green** rerun redirects in a browser including mismatched provider, expired payload and untrusted return URLs.
- [ ] **Commit** `git commit -m "Preserve popup and proxy callback boundaries"`.

### Task 4.7 Administration

- [ ] **Test** `ban wins over refresh`. Pause a user's refresh before its write. Ban that user on A in a separate admin session as `ban`, resume B and query `userSessionRows` by user ID.

```ts
expect((await ban.json()).user.banned).toBe(true)
expect(userSessionRows).toHaveLength(0)
expect(await (await s.b.get("/get-session?disableCookieCache=true")).json()).toBeNull()
```

- [ ] **Red** `pnpm --dir compat exec vitest run cases/admin.test.ts` fails on ban.
- [ ] **Implement** `admin` using `access_handle` for all 15 operations in `admin/routes.ts`. Check role and field permissions, ban expiry, session revocation and signed impersonation restoration against authoritative state.
- [ ] **Green** rerun admin with denied role changes, impersonation across hosts, revoked administrator and temporary bans.
- [ ] **Commit** `git commit -m "Enforce admin permissions across session changes"`.

### Task 4.8 Anonymous upgrade and usernames

- [ ] **Test** `guest claims normalized username`. POST `/sign-in/anonymous` as `guest`, then sign up on B using username `Ada`. Count successful link callbacks in `linkCount`.

```ts
expect((await guest.json()).user.isAnonymous).toBe(true)
expect(linkCount).toBe(1)
expect(await (await s.a.post("/is-username-available",{username:"ada"})).json()).toEqual({available:false})
```

- [ ] **Red** `pnpm --dir compat exec vitest run cases/accounts.test.ts` fails on guest creation.
- [ ] **Implement** placeholder addresses, deletion policies and upgrade hooks gated by completed login. Match display names, normalization order, uniqueness, update hooks and username sign-in.
- [ ] **Green** rerun accounts with colliding registrations, pending two-factor sign-in and interrupted OAuth upgrade.
- [ ] **Commit** `git commit -m "Upgrade guest accounts and resolve usernames"`.

### Task 4.9 Email OTP and phone

- [ ] **Test** `codes retain purpose`. Send a sign-in OTP via `/email-otp/send-verification-otp` and SMS via `/phone-number/send-otp` on A. Read each sink and redeem independently on B with phone signup enabled.

```ts
expect((await s.b.post("/sign-in/email-otp",{email,otp})).ok).toBe(true)
expect((await s.a.post("/sign-in/email-otp",{email,otp})).ok).toBe(false)
expect((await (await s.b.post("/phone-number/verify",{phoneNumber,code})).json()).user.phoneNumberVerified).toBe(true)
```

- [ ] **Red** `pnpm --dir compat exec vitest run cases/codes.test.ts` fails before delivery.
- [ ] **Implement** purpose-specific identifiers, storage modes, atomic attempt accounting, resend, verification, address changes, password sign-in and reset routes. Keep email OTP creation and retrieval and `consumePhoneNumberOTP` server-only. Preserve enumeration resistance and callbacks.
- [ ] **Green** rerun codes with wrong purposes, concurrent guesses, expiry, delivery failure and two-factor phone login.
- [ ] **Commit** `git commit -m "Scope verification codes to destination and purpose"`.

### Task 4.10 Magic links

- [ ] **Test** `one link one session`. POST `/sign-in/magic-link` with `callbackURL: "/welcome"` on A. Race unmodified delivered links on both hosts as `results`.

```ts
expect(results.filter(r => r.headers.get("location")?.endsWith("/welcome"))).toHaveLength(1)
expect(results.some(r => r.headers.get("location")?.includes("INVALID_TOKEN"))).toBe(true)
```

- [ ] **Red** `pnpm --dir compat exec vitest run cases/magic_link.test.ts` fails to send.
- [ ] **Implement** `magic_link` with tagged verification records, plain and hashed identifiers, trusted callbacks, signup policy and atomic consumption before granting a session.
- [ ] **Green** rerun magic_link including expired links, JSON verification without callback and ignored `allowedAttempts`.
- [ ] **Commit** `git commit -m "Redeem magic links once across hosts"`.

### Task 4.11 Device sessions and projections

- [ ] **Test** `switch preserves public fields`. Sign in two users on A. Activate the first user's `sessionToken` on B. Configure a custom session returning public user fields and a derived `label` from `nickname`, with hidden `staffNote`.

```ts
expect((await s.b.post("/multi-session/set-active",{sessionToken})).ok).toBe(true)
const view = await (await s.a.get("/get-session")).json()
expect(view.label).toBe("Ada")
expect(view.user).not.toHaveProperty("staffNote")
```

- [ ] **Red** `pnpm --dir compat exec vitest run cases/sessions.test.ts` fails to switch.
- [ ] **Implement** signed device cookies, limits, list, revoke and sign-out. Track last method in cookie and optional database field. Apply input/output field policies and declaration metadata. Wrap GET session preserving headers and nulls, optionally projecting device lists.
- [ ] **Green** rerun sessions with revoked tokens, mismatched cookie names, last-method veto and forbidden field writes.
- [ ] **Commit** `git commit -m "Switch device sessions with public session projections"`.

### Task 4.12 CAPTCHA and Have I Been Pwned

- [ ] **Test** `blocked signup writes nothing`. Submit valid signup to `/sign-up/email` without CAPTCHA as `missing`, then with an accepted `x-captcha-response` and a positive password range match as `blocked`. Read `createdUserRows` by signup email.

```ts
expect((await missing.json()).code).toBe("MISSING_RESPONSE")
expect((await blocked.json()).code).toBe("PASSWORD_COMPROMISED")
expect(createdUserRows).toHaveLength(0)
```

- [ ] **Red** `pnpm --dir compat exec vitest run cases/checks.test.ts` fails on unguarded signup.
- [ ] **Implement** request filtering for all five entries in `captcha/constants.ts`, including BotID callback, wildcard paths and 10-second verification deadline for HTTP providers. Wrap configured password hashing paths with padded five-character SHA-1 prefix queries and strict local suffix/count parsing.
- [ ] **Green** rerun checks with action, hostname and score mismatches, timeout, malformed counts, zero padding and successful signup. Verify no full hash leaves the host.
- [ ] **Commit** `git commit -m "Apply CAPTCHA and password exposure checks"`.
