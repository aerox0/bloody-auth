import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "bun:test";
import { renderBloodHostConfig } from "../harness/blood.js";
import { closeDatabaseFixture } from "../harness/database.js";
import {
  generateDeliveryCertificates,
  startDeliverySink,
  type DeliveryCertificates,
  type DeliverySink,
} from "../harness/delivery-sink.js";
import { startGithubPeer, type GithubPeer } from "../harness/github-peer.js";
import { ensureBloodHosts } from "../harness/probes.js";
import {
  canFastSeedProfile,
  seedAuthenticatedUser,
} from "../harness/fast-seed.js";
import { runPair, scenario, type Pair, type Side } from "../harness/pair.js";
import { referenceProfile, type Profile } from "../harness/profile.js";
import { GITHUB_ENV } from "../profiles/github.js";
import {
  linkedAccountsAccountCookieProfile,
  linkedAccountsAllowUnlinkingAllProfile,
  linkedAccountsChunkedCookieProfile,
  linkedAccountsEncryptedTokensProfile,
  linkedAccountsFieldsProfile,
  linkedAccountsFixtureProfile,
  linkedAccountsLinkDisabledProfile,
  linkedAccountsLinkProfile,
  linkedAccountsMappedProfile,
  linkedAccountsProfile,
  linkedAccountsScopeProfile,
  linkedAccountsSessionRefreshProfile,
  linkedAccountsUntrustedProfile,
  linkedAccountsUpdateFalseProfile,
  linkedAccountsUuidProfile,
  linkedAccountsValidateCreateUserEmailProfile,
  linkedAccountsValidateCreateUserEmailStrictProfile,
  linkedAccountsValidateCreateUserOAuthProfile,
  linkedAccountsValidateSignInProfile,
  linkedAccountsValidateThrowProfile,
  linkedAccountsValidateUserInfoProfile,
  linkedAccountsValidateWildcardProfile,
  linkedAccountsUniqueFieldProfile,
} from "../profiles/linked_accounts.js";

const CLIENT_ID = "synthetic-linked-accounts-client-id";
const CLIENT_SECRET = randomBytes(24).toString("hex");

let peer: GithubPeer | null = null;
let certs: DeliveryCertificates | null = null;
let sink: DeliverySink | null = null;
let emailToken = "";

beforeAll(async () => {
  certs = await generateDeliveryCertificates();
  emailToken = randomBytes(24).toString("hex");
  sink = await startDeliverySink({
    certPem: certs.serverCertPem,
    keyPem: certs.serverKeyPem,
    tokens: { email: emailToken },
  });
  peer = await startGithubPeer({
    clientId: CLIENT_ID,
    clientSecret: CLIENT_SECRET,
  });
  process.env[GITHUB_ENV.clientId] = CLIENT_ID;
  process.env[GITHUB_ENV.clientSecret] = CLIENT_SECRET;
  process.env[GITHUB_ENV.authorizeUrl] = peer.authorizeUrl;
  process.env[GITHUB_ENV.tokenUrl] = peer.tokenUrl;
  process.env[GITHUB_ENV.userUrl] = peer.userUrl;
  process.env[GITHUB_ENV.emailsUrl] = peer.emailsUrl;
  process.env[GITHUB_ENV.trustRoots] = peer.caPath;
  process.env[GITHUB_ENV.emailUrl] = `${sink.url}/email`;
  process.env[GITHUB_ENV.emailToken] = emailToken;
  process.env[GITHUB_ENV.emailTrustRoots] = certs.caPath;
});

afterAll(async () => {
  const errors: unknown[] = [];
  for (const key of Object.values(GITHUB_ENV)) {
    delete process.env[key];
  }
  for (const close of [
    () => peer?.close(),
    () => sink?.close(),
    () => certs?.close(),
    () => closeDatabaseFixture(),
  ]) {
    try {
      await close();
    } catch (error) {
      errors.push(error);
    }
  }
  if (errors.length > 0) throw errors[0];
});

function requirePeer(): GithubPeer {
  if (!peer) throw new Error("github peer is not started");
  return peer;
}

function setCookies(response: Response): string[] {
  return response.headers.getSetCookie();
}

function cookieName(header: string): string {
  return (header.split(";")[0] ?? "").split("=")[0] ?? "";
}

function cookiePair(header: string): string {
  return header.split(";")[0] ?? "";
}

function cookieValue(header: string): string {
  const pair = cookiePair(header);
  const index = pair.indexOf("=");
  return index >= 0 ? pair.slice(index + 1) : "";
}

function cookieNamed(cookies: string[], name: string): string {
  const found = cookies.find((cookie) => cookieName(cookie) === name);
  if (!found) {
    throw new Error(
      `expected Set-Cookie ${name}; got ${cookies.map(cookieName).join(",")}`,
    );
  }
  return found;
}

function cookieHeader(cookies: string[], names?: string[]): string {
  const selected = cookies.filter((cookie) => {
    if (cookie.toLowerCase().includes("max-age=0")) return false;
    if (names) return names.includes(cookieName(cookie));
    return true;
  });
  return selected.map((cookie) => cookiePair(cookie)).join("; ");
}

function accountCookieHeader(cookies: string[]): string {
  const byName = new Map<string, string>();
  for (const cookie of cookies) {
    const name = cookieName(cookie);
    if (!name.startsWith("better-auth.account_data")) continue;
    if (cookie.toLowerCase().includes("max-age=0")) {
      byName.delete(name);
      continue;
    }
    byName.delete(name);
    byName.set(name, cookiePair(cookie));
  }
  return [...byName.values()].join("; ");
}

function signedToken(header: string): string {
  const pair = cookiePair(header);
  const index = pair.indexOf("=");
  const value = index >= 0 ? pair.slice(index + 1) : "";
  const decoded = decodeURIComponent(value);
  const dot = decoded.lastIndexOf(".");
  return dot >= 0 ? decoded.slice(0, dot) : decoded;
}

function expectExpiredCookie(cookies: string[], name: string): void {
  const found = cookies.find((cookie) => cookieName(cookie) === name);
  expect(found, `expected expired ${name}`).toBeDefined();
  expect(cookieValue(found!)).toBe("");
  expect(found!.toLowerCase()).toContain("max-age=0");
}

async function postJson(
  side: Side,
  origin: string,
  path: string,
  body: object,
  headers: Record<string, string> = {},
): Promise<Response> {
  return await side.request(path, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      origin,
      ...headers,
    },
    body: JSON.stringify(body),
  });
}

async function getJson(
  side: Side,
  path: string,
  headers: Record<string, string> = {},
): Promise<Response> {
  return await side.request(path, { method: "GET", headers });
}

async function signUpLocal(s: Pair, side: Side, email: string): Promise<void> {
  const signup = await postJson(side, s.profile.origin, "/sign-up/email", {
    name: "Local User",
    email,
    password: "Local-pass-1234",
  });
  expect(signup.status).toBe(200);
}

async function signInLocal(
  s: Pair,
  side: Side,
  email: string,
): Promise<{ cookie: string; userId: string }> {
  const signIn = await postJson(side, s.profile.origin, "/sign-in/email", {
    email,
    password: "Local-pass-1234",
  });
  expect(signIn.status).toBe(200);
  const cookie = cookiePair(cookieNamed(setCookies(signIn), "better-auth.session_token"));
  const p = physicalFor(s.profile);
  const row = (
    await s.db.query(
      `SELECT ${qi(p.user.id)} FROM ${qt(p.schema, p.user.table)} WHERE ${qi(p.user.email)} = $1`,
      [email],
    )
  ).rows[0] as { id: string };
  return { cookie, userId: row.id };
}

async function createLocalUser(
  s: Pair,
  side: Side,
  email: string,
): Promise<{ cookie: string; userId: string }> {
  if (canFastSeedProfile(s.profile)) {
    const seeded = await seedAuthenticatedUser(s, {
      email,
      name: "Local User",
      password: "Local-pass-1234",
      emailVerified: false,
    });
    return { cookie: seeded.cookie, userId: seeded.userId };
  }
  await signUpLocal(s, side, email);
  return await signInLocal(s, side, email);
}

type Physical = {
  schema: string;
  user: { table: string; id: string; name: string; email: string; emailVerified: string; image: string };
  account: {
    table: string;
    id: string;
    accountId: string;
    providerId: string;
    userId: string;
    accessToken: string;
    refreshToken: string;
    idToken: string;
    accessTokenExpiresAt: string;
    refreshTokenExpiresAt: string;
    scope: string;
    password: string;
    accountTier: string;
    createdAt: string;
    updatedAt: string;
  };
  session: { table: string; id: string; token: string; userId: string; expiresAt: string; createdAt: string };
  verification: { table: string; id: string; identifier: string; value: string; expiresAt: string };
};

function physicalFor(profile: Profile): Physical {
  if (profile.schema === "auth_alt") {
    return {
      schema: "auth_alt",
      user: { table: "app_user", id: "id", name: "full_name", email: "email_address", emailVerified: "email_verified", image: "avatar_url" },
      account: {
        table: "app_account", id: "id", accountId: "account_id", providerId: "provider_id",
        userId: "user_id", accessToken: "access_token", refreshToken: "refresh_token",
        idToken: "id_token", accessTokenExpiresAt: "access_token_expires_at",
        refreshTokenExpiresAt: "refresh_token_expires_at", scope: "scope", password: "password_hash",
        accountTier: "account_tier", createdAt: "created_at", updatedAt: "updated_at",
      },
      session: { table: "app_session", id: "id", token: "session_token", userId: "user_id", expiresAt: "expires_at", createdAt: "created_at" },
      verification: { table: "app_verification", id: "id", identifier: "identifier_value", value: "stored_value", expiresAt: "expires_at" },
    };
  }
  return {
    schema: "public",
    user: { table: "user", id: "id", name: "name", email: "email", emailVerified: "emailVerified", image: "image" },
    account: {
      table: "account", id: "id", accountId: "accountId", providerId: "providerId",
      userId: "userId", accessToken: "accessToken", refreshToken: "refreshToken",
      idToken: "idToken", accessTokenExpiresAt: "accessTokenExpiresAt",
      refreshTokenExpiresAt: "refreshTokenExpiresAt", scope: "scope", password: "password",
      accountTier: "accountTier", createdAt: "createdAt", updatedAt: "updatedAt",
    },
    session: { table: "session", id: "id", token: "token", userId: "userId", expiresAt: "expiresAt", createdAt: "createdAt" },
    verification: { table: "verification", id: "id", identifier: "identifier", value: "value", expiresAt: "expiresAt" },
  };
}

function qi(name: string): string {
  return `"${name.replaceAll('"', '""')}"`;
}
function qt(schema: string, table: string): string {
  return schema === "public" ? qi(table) : `${qi(schema)}.${qi(table)}`;
}

async function accountRows(s: Pair): Promise<Array<Record<string, unknown>>> {
  const p = physicalFor(s.profile);
  const result = await s.db.query(`SELECT * FROM ${qt(p.schema, p.account.table)} ORDER BY ${qi(p.account.createdAt)} ASC, ${qi(p.account.id)} ASC`);
  return result.rows as Array<Record<string, unknown>>;
}

async function userRows(s: Pair): Promise<Array<Record<string, unknown>>> {
  const p = physicalFor(s.profile);
  const result = await s.db.query(`SELECT * FROM ${qt(p.schema, p.user.table)} ORDER BY ${qi(p.user.id)} ASC`);
  return result.rows as Array<Record<string, unknown>>;
}

async function stateRow(s: Pair, state: string): Promise<Record<string, unknown> | undefined> {
  const p = physicalFor(s.profile);
  const result = await s.db.query(
    `SELECT * FROM ${qt(p.schema, p.verification.table)} WHERE ${qi(p.verification.identifier)} = $1 LIMIT 1`,
    [`auth-state:${state}`],
  );
  return result.rows[0] as Record<string, unknown> | undefined;
}

type LinkStart = {
  response: Response;
  url: string;
  redirect: boolean;
  state: string;
  stateCookie: string;
};

async function beginLinkHttp(
  s: Pair,
  side: Side,
  sessionCookie: string,
  body: Record<string, unknown> = {},
): Promise<LinkStart> {
  const response = await postJson(
    side,
    s.profile.origin,
    "/link-social",
    { provider: "github", callbackURL: "/linked", ...body },
    { cookie: sessionCookie },
  );
  expect(response.status).toBe(200);
  const parsed = (await response.json()) as { url?: string; redirect?: boolean };
  const url = parsed.url ?? "";
  const state = url ? new URL(url).searchParams.get("state") ?? "" : "";
  const cookies = setCookies(response);
  const stateHeader = cookies.find(
    (cookie) => cookieName(cookie) === "better-auth.state",
  ) ?? cookies.find((cookie) => cookieName(cookie) === "better-auth.oauth_state");
  expect(stateHeader, "expected state cookie").toBeDefined();
  return {
    response,
    url,
    redirect: parsed.redirect ?? false,
    state,
    stateCookie: cookiePair(stateHeader!),
  };
}

async function completeLink(
  s: Pair,
  link: LinkStart,
  sessionCookie: string,
  side: Side = s.b,
): Promise<Response> {
  const auth = requirePeer().authorizeFromUrl(link.url);
  return await side.request(
    `/callback/github?code=${encodeURIComponent(auth.code)}&state=${encodeURIComponent(link.state)}`,
    {
      method: "GET",
      headers: { cookie: `${sessionCookie}; ${link.stateCookie}` },
    },
  );
}

function githubBehavior(email: string, overrides: Record<string, unknown> = {}): Parameters<GithubPeer["setBehavior"]>[0] {
  const baseProfile = {
    login: "octocat",
    id: 583231,
    name: "The Octocat",
    avatar_url: "https://avatars.example.test/u/583231",
    company: "Octo Corp",
    blog: "Mixed.Case@Example.com",
    twitter_username: "octo_tw",
    email,
  };
  const overrideProfile =
    typeof overrides.profile === "object" && overrides.profile !== null
      ? (overrides.profile as Record<string, unknown>)
      : {};
  const merged: Record<string, unknown> = {
    ...overrides,
    profile: { ...baseProfile, ...overrideProfile },
  };
  if (!Object.prototype.hasOwnProperty.call(overrides, "emails")) {
    const mergedProfile = merged.profile as Record<string, unknown>;
    const profileEmail =
      typeof mergedProfile.email === "string" ? mergedProfile.email : email;
    merged.emails = [
      { email: profileEmail, primary: true, verified: true, visibility: "public" },
    ];
  }
  return merged as Parameters<GithubPeer["setBehavior"]>[0];
}

type OAuthSignInResult = {
  response: Response;
  location: string | null;
  cookies: string[];
  sessionCookie: string;
};

async function oauthSignIn(
  s: Pair,
  email: string,
  overrides: Record<string, unknown> = {},
): Promise<OAuthSignInResult> {
  requirePeer().reset();
  requirePeer().setBehavior(githubBehavior(email, overrides));
  const start = await postJson(s.a, s.profile.origin, "/sign-in/social", {
    provider: "github",
    callbackURL: "/done",
  });
  expect(start.status).toBe(200);
  const startBody = (await start.json()) as { url: string };
  const state = new URL(startBody.url).searchParams.get("state") ?? "";
  const stateCookie = cookiePair(
    cookieNamed(setCookies(start), "better-auth.state"),
  );
  const auth = requirePeer().authorizeFromUrl(startBody.url);
  const callback = await s.b.request(
    `/callback/github?code=${encodeURIComponent(auth.code)}&state=${encodeURIComponent(state)}`,
    { method: "GET", headers: { cookie: stateCookie } },
  );
  const cookies = setCookies(callback);
  const session = cookies.find((cookie) => cookieName(cookie) === "better-auth.session_token");
  return {
    response: callback,
    location: callback.headers.get("location"),
    cookies,
    sessionCookie: session ? cookiePair(session) : "",
  };
}

async function linkGithub(
  s: Pair,
  sessionCookie: string,
  email: string,
  overrides: Record<string, unknown> = {},
): Promise<Response> {
  requirePeer().reset();
  requirePeer().setBehavior(githubBehavior(email, overrides));
  const link = await beginLinkHttp(s, s.a, sessionCookie);
  return await completeLink(s, link, sessionCookie);
}

async function foreignAccount(
  s: Pair,
  side: Side,
  providerId = "github",
  accountId = `foreign-${randomBytes(6).toString("hex")}`,
  accessToken = "foreign-access-token",
): Promise<{ id: string; userId: string; accountId: string; accessToken: string }> {
  const email = `foreign-${randomBytes(6).toString("hex")}@example.test`;
  const user = await createLocalUser(s, side, email);
  const p = physicalFor(s.profile);
  const id = `foreign-${randomBytes(8).toString("hex")}`;
  await s.db.query(
    `INSERT INTO ${qt(p.schema, p.account.table)} (${qi(p.account.id)}, ${qi(p.account.accountId)}, ${qi(p.account.providerId)}, ${qi(p.account.userId)}, ${qi(p.account.accessToken)}, ${qi(p.account.createdAt)}, ${qi(p.account.updatedAt)}) VALUES ($1,$2,$3,$4,$5,NOW(),NOW())`,
    [id, accountId, providerId, user.userId, accessToken],
  );
  return { id, userId: user.userId, accountId, accessToken };
}

function assertNoSecretFields(account: Record<string, unknown>): void {
  for (const key of [
    "accessToken",
    "refreshToken",
    "idToken",
    "password",
    "accessTokenExpiresAt",
    "refreshTokenExpiresAt",
  ]) {
    expect(account).not.toHaveProperty(key);
  }
}

// ---------------------------------------------------------------------------
// Default scenario: mandatory revoked-session link and foreign token checks,
// plus positive linking, listing, token routes and unlinking across hosts.
// ---------------------------------------------------------------------------
scenario("linked_accounts", async (s) => {
  requirePeer().reset();
  const email = `link-${randomBytes(6).toString("hex")}@example.test`;
  const local = await createLocalUser(s, s.a, email);
  requirePeer().setBehavior(githubBehavior(email));

  // Start linking on A.
  const link = await beginLinkHttp(s, s.a, local.cookie);
  expect(link.redirect).toBe(true);
  expect(link.state.length).toBe(32);
  expect(link.response.headers.get("location")).toBe(link.url);

  // Revoke the source session before the provider callback returns on B.
  const sessionToken = signedToken(local.cookie);
  await s.db.query(
    `DELETE FROM ${qt(physicalFor(s.profile).schema, physicalFor(s.profile).session.table)} WHERE ${qi(physicalFor(s.profile).session.token)} = $1`,
    [sessionToken],
  );
  const auth = requirePeer().authorizeFromUrl(link.url);
  const callback = await s.b.request(
    `/callback/github?code=${encodeURIComponent(auth.code)}&state=${encodeURIComponent(link.state)}`,
    {
      method: "GET",
      headers: { cookie: `${local.cookie}; ${link.stateCookie}` },
    },
  );
  expect(callback.status).toBe(302);
  expect(callback.headers.get("location")).toContain("error=unable_to_link_account");
  const newLinks = (
    await s.db.query(
      `SELECT * FROM ${qt(physicalFor(s.profile).schema, physicalFor(s.profile).account.table)} WHERE ${qi(physicalFor(s.profile).account.providerId)} = $1 AND ${qi(physicalFor(s.profile).account.accountId)} = $2`,
      ["github", "583231"],
    )
  ).rows;
  expect(newLinks).toHaveLength(0);

  // Separately attempt foreign token access with a valid local session.
  const foreign = await foreignAccount(s, s.a);
  const valid = await signInLocal(s, s.a, email);
  expect(
    (await s.b.post("/get-access-token", { accountId: foreign.id })).ok,
  ).toBe(false);
  const foreignToken = await postJson(
    s.b,
    s.profile.origin,
    "/get-access-token",
    { accountId: foreign.id },
    { cookie: valid.cookie },
  );
  expect(foreignToken.status).toBe(400);
  expect(((await foreignToken.json()) as { code?: string }).code).toBe(
    "ACCOUNT_NOT_FOUND",
  );
  const foreignRefresh = await postJson(
    s.b,
    s.profile.origin,
    "/refresh-token",
    { accountId: foreign.id },
    { cookie: valid.cookie },
  );
  expect(foreignRefresh.status).toBe(400);
  expect(((await foreignRefresh.json()) as { code?: string }).code).toBe(
    "ACCOUNT_NOT_FOUND",
  );
  const foreignInfo = await getJson(s.b, `/account-info?accountId=${encodeURIComponent(foreign.id)}`, {
    cookie: valid.cookie,
  });
  expect(foreignInfo.status).toBe(400);
  const foreignInfoText = await foreignInfo.text();
  expect((JSON.parse(foreignInfoText) as { code?: string }).code).toBe(
    "ACCOUNT_NOT_FOUND",
  );
  expect(foreignInfoText).not.toContain(foreign.accessToken);

  // Positive link handoff from A to B.
  requirePeer().reset();
  requirePeer().setBehavior(githubBehavior(email));
  const link2 = await beginLinkHttp(s, s.a, valid.cookie);
  const linked = await completeLink(s, link2, valid.cookie);
  expect(linked.status).toBe(302);
  expect(linked.headers.get("location")).toBe("/linked");
  const linkedAccounts = await accountRows(s);
  const p = physicalFor(s.profile);
  const githubRow = linkedAccounts.find((row) => {
    return (
      row[p.account.providerId] === "github" &&
      row[p.account.accountId] === "583231" &&
      row[p.account.userId] === valid.userId
    );
  });
  expect(githubRow).toBeDefined();
  const localAccountId = String(githubRow![p.account.id]);
  expect(githubRow![p.account.accountId]).toBe("583231");
  expect(githubRow![p.account.userId]).toBe(valid.userId);
  expect(githubRow![p.account.accountTier]).toBe("octo_tw");

  // List accounts: public fields, parsed scopes, no secrets.
  const listed = await getJson(s.b, "/list-accounts", { cookie: valid.cookie });
  expect(listed.status).toBe(200);
  const accounts = (await listed.json()) as Array<Record<string, unknown>>;
  expect(accounts.length).toBeGreaterThanOrEqual(2);
  const listedGithub = accounts.find((account) => account.providerId === "github");
  expect(listedGithub).toBeDefined();
  expect(listedGithub).toMatchObject({
    id: localAccountId,
    providerId: "github",
    accountId: "583231",
    userId: valid.userId,
    scopes: ["read:user", "user:email"],
    accountTier: "octo_tw",
  });
  assertNoSecretFields(listedGithub!);
  const listedCredential = accounts.find((account) => account.providerId === "credential");
  expect(listedCredential).toBeDefined();
  expect(listedCredential).toMatchObject({ scopes: [] });
  assertNoSecretFields(listedCredential!);

  // Token selection validation (both, neither, extra key).
  for (const path of ["/get-access-token", "/refresh-token"]) {
    for (const body of [
      { accountId: localAccountId, useAccountCookie: true },
      {},
      { accountId: localAccountId, extra: 1 },
      { useAccountCookie: "true" },
    ]) {
      const bad = await postJson(s.b, s.profile.origin, path, body, { cookie: valid.cookie });
      expect(bad.status).toBe(400);
    }
  }
  for (const query of [
    `accountId=${encodeURIComponent(localAccountId)}&useAccountCookie=true`,
    "",
    `accountId=${encodeURIComponent(localAccountId)}&extra=1`,
  ]) {
    const bad = await getJson(s.b, `/account-info${query ? `?${query}` : ""}`, {
      cookie: valid.cookie,
    });
    expect(bad.status).toBe(400);
  }

  // get-access-token by local account id returns the decrypted raw token.
  const rawAccess = requirePeer().accessTokens[requirePeer().accessTokens.length - 1]!;
  const tokenResponse = await postJson(
    s.b,
    s.profile.origin,
    "/get-access-token",
    { accountId: localAccountId },
    { cookie: valid.cookie },
  );
  expect(tokenResponse.status).toBe(200);
  const tokenBody = (await tokenResponse.json()) as Record<string, unknown>;
  expect(tokenBody.accessToken).toBe(rawAccess);
  expect(tokenBody.scopes).toEqual(["read:user", "user:email"]);
  expect(tokenBody).not.toHaveProperty("refreshToken");
  expect(typeof tokenBody.accessTokenExpiresAt).toBe("string");

  // account-info by local account id.
  const infoResponse = await getJson(
    s.b,
    `/account-info?accountId=${encodeURIComponent(localAccountId)}`,
    { cookie: valid.cookie },
  );
  const infoText = await infoResponse.text();
  expect(infoResponse.status, infoText).toBe(200);
  const infoBody = JSON.parse(infoText) as Record<string, unknown>;
  expect(infoBody.account, infoText).toEqual({
    id: localAccountId,
    providerId: "github",
    accountId: "583231",
  });
  expect(infoBody.user).toMatchObject({
    name: "The Octocat",
    email,
    emailVerified: true,
    company: "Octo Corp",
  });
  expect(infoBody.data).toMatchObject({ login: "octocat", company: "Octo Corp" });

  // HTTP userId without session is rejected; session user wins over userId.
  const httpUserId = await s.b.request(
    `/account-info?accountId=${encodeURIComponent(localAccountId)}&userId=${encodeURIComponent(foreign.userId)}`,
    { method: "GET", credentials: "omit" },
  );
  expect(httpUserId.status).toBe(401);
  const sessionWins = await getJson(
    s.b,
    `/account-info?accountId=${encodeURIComponent(localAccountId)}&userId=${encodeURIComponent(foreign.userId)}`,
    { cookie: valid.cookie },
  );
  expect(sessionWins.status).toBe(200);
  expect(((await sessionWins.json()) as Record<string, unknown>).account).toMatchObject({
    id: localAccountId,
  });
  const otherUsersAccount = await getJson(
    s.b,
    `/account-info?accountId=${encodeURIComponent(foreign.id)}&userId=${encodeURIComponent(valid.userId)}`,
    { cookie: valid.cookie },
  );
  expect(otherUsersAccount.status).toBe(400);

  // Trusted sessionless direct calls may supply explicit userId.
  const directInfo = (await s.a.direct("linked.direct.accountInfo", {
    query: { accountId: localAccountId, userId: valid.userId },
  })) as { ok: boolean; value?: Record<string, unknown> };
  expect(directInfo.ok).toBe(true);
  expect(directInfo.value?.account).toEqual({
    id: localAccountId,
    providerId: "github",
    accountId: "583231",
  });
  const directNoUser = (await s.a.direct("linked.direct.accountInfo", {
    query: { accountId: localAccountId },
  })) as { ok: boolean; status?: number; code?: string };
  expect(directNoUser.ok).toBe(false);
  expect(directNoUser.status).toBe(400);
  expect(directNoUser.code).toBe("USER_ID_OR_SESSION_REQUIRED");
  const directForeign = (await s.a.direct("linked.direct.accountInfo", {
    query: { accountId: foreign.id, userId: valid.userId },
  })) as { ok: boolean; status?: number; code?: string };
  expect(directForeign.ok).toBe(false);
  expect(directForeign.code).toBe("ACCOUNT_NOT_FOUND");

  // A signed account cookie is not selected when storeAccountCookie is off.
  const signedCookieResult = (await s.a.direct("accountCookie.set", {
    data: {
      id: "stale-account",
      accountId: "583231",
      providerId: "github",
      userId: valid.userId,
      accessToken: rawAccess,
    },
  })) as { headers?: string[] };
  const signedCookieHeader = (signedCookieResult.headers ?? [])[0] ?? "";
  const signedCookiePair = cookiePair(signedCookieHeader);
  expect(signedCookiePair.length).toBeGreaterThan(0);
  const disabledCookie = await postJson(
    s.b,
    s.profile.origin,
    "/get-access-token",
    { useAccountCookie: true },
    { cookie: `${valid.cookie}; ${signedCookiePair}` },
  );
  expect(disabledCookie.status).toBe(400);
  expect(await disabledCookie.json()).toMatchObject({ code: "ACCOUNT_NOT_FOUND" });

  // Local rows sharing a provider subject across providers select by local ID.
  const collisionId = `collision-${randomBytes(6).toString("hex")}`;
  await s.db.query(
    `INSERT INTO ${qt(p.schema, p.account.table)} (${qi(p.account.id)}, ${qi(p.account.accountId)}, ${qi(p.account.providerId)}, ${qi(p.account.userId)}, ${qi(p.account.accessToken)}, ${qi(p.account.createdAt)}, ${qi(p.account.updatedAt)}) VALUES ($1,$2,$3,$4,$5,NOW(),NOW())`,
    [collisionId, "583231", "google", valid.userId, "google-access-token"],
  );
  const collisionInfo = await getJson(
    s.b,
    `/account-info?accountId=${encodeURIComponent(localAccountId)}`,
    { cookie: valid.cookie },
  );
  expect(collisionInfo.status).toBe(200);
  expect(((await collisionInfo.json()) as Record<string, unknown>).account).toEqual({
    id: localAccountId,
    providerId: "github",
    accountId: "583231",
  });
  const collisionOther = await getJson(
    s.b,
    `/account-info?accountId=${encodeURIComponent(collisionId)}`,
    { cookie: valid.cookie },
  );
  expect(collisionOther.status).toBe(400);
  expect(await collisionOther.json()).toMatchObject({ code: "PROVIDER_NOT_CONFIGURED" });

  // Missing token records fail with the upstream codes.
  const noTokenId = `no-token-${randomBytes(6).toString("hex")}`;
  await s.db.query(
    `INSERT INTO ${qt(p.schema, p.account.table)} (${qi(p.account.id)}, ${qi(p.account.accountId)}, ${qi(p.account.providerId)}, ${qi(p.account.userId)}, ${qi(p.account.createdAt)}, ${qi(p.account.updatedAt)}) VALUES ($1,$2,$3,$4,NOW(),NOW())`,
    [noTokenId, "no-token-subject", "github", valid.userId],
  );
  const noTokenInfo = await getJson(
    s.b,
    `/account-info?accountId=${encodeURIComponent(noTokenId)}`,
    { cookie: valid.cookie },
  );
  expect(noTokenInfo.status).toBe(400);
  expect(await noTokenInfo.json()).toMatchObject({
    code: "ACCESS_TOKEN_NOT_FOUND",
    message: "Access token not found",
  });
  const noRefresh = await postJson(
    s.b,
    s.profile.origin,
    "/refresh-token",
    { accountId: noTokenId },
    { cookie: valid.cookie },
  );
  expect(noRefresh.status).toBe(400);
  expect(await noRefresh.json()).toMatchObject({
    code: "REFRESH_TOKEN_NOT_FOUND",
    message: "Refresh token not found",
  });
  // Remove the extra rows before unlink last-account checks.
  await s.db.query(
    `DELETE FROM ${qt(p.schema, p.account.table)} WHERE ${qi(p.account.id)} IN ($1,$2)`,
    [collisionId, noTokenId],
  );

  // Credential account handling for token routes.
  const credentialId = String(listedCredential!.id);
  const credentialToken = await postJson(
    s.b,
    s.profile.origin,
    "/get-access-token",
    { accountId: credentialId },
    { cookie: valid.cookie },
  );
  expect(credentialToken.status).toBe(400);
  expect(await credentialToken.json()).toMatchObject({
    code: "PROVIDER_NOT_SUPPORTED",
    message: "Provider credential is not supported.",
  });
  const credentialInfo = await getJson(
    s.b,
    `/account-info?accountId=${encodeURIComponent(credentialId)}`,
    { cookie: valid.cookie },
  );
  expect(credentialInfo.status).toBe(400);
  expect(await credentialInfo.json()).toMatchObject({
    code: "PROVIDER_NOT_CONFIGURED",
    message: "Account is not associated with a configured social provider.",
  });

  // Unlink a foreign local account id (user has >1 accounts).
  const unlinkForeign = await postJson(
    s.b,
    s.profile.origin,
    "/unlink-account",
    { accountId: foreign.id },
    { cookie: valid.cookie },
  );
  expect(unlinkForeign.status).toBe(400);
  expect(((await unlinkForeign.json()) as { code?: string }).code).toBe(
    "ACCOUNT_NOT_FOUND",
  );

  // Unlink the selected local account row.
  const unlink = await postJson(
    s.b,
    s.profile.origin,
    "/unlink-account",
    { accountId: localAccountId },
    { cookie: valid.cookie },
  );
  expect(unlink.status).toBe(200);
  expect(await unlink.json()).toEqual({ status: true });
  const afterUnlink = (await accountRows(s)).filter(
    (row) => String(row[p.account.id]) === localAccountId,
  );
  expect(afterUnlink).toHaveLength(0);

  // Unlink the last account fails unless allowUnlinkingAll is configured.
  const last = await postJson(
    s.b,
    s.profile.origin,
    "/unlink-account",
    { accountId: credentialId },
    { cookie: valid.cookie },
  );
  expect(last.status).toBe(400);
  expect(await last.json()).toMatchObject({
    code: "FAILED_TO_UNLINK_LAST_ACCOUNT",
    message: "You can't unlink your last account",
  });

  // Stale and revoked sessions.
  await s.db.query(
    `UPDATE ${qt(p.schema, p.session.table)} SET ${qi(p.session.createdAt)} = NOW() - INTERVAL '2 hours' WHERE ${qi(p.session.userId)} = $1`,
    [valid.userId],
  );
  const stale = await postJson(
    s.b,
    s.profile.origin,
    "/unlink-account",
    { accountId: credentialId },
    { cookie: valid.cookie },
  );
  expect(stale.status).toBe(403);
  expect(await stale.json()).toMatchObject({ code: "SESSION_NOT_FRESH" });
  await s.db.query(
    `DELETE FROM ${qt(p.schema, p.session.table)} WHERE ${qi(p.session.userId)} = $1`,
    [valid.userId],
  );
  const revoked = await postJson(
    s.b,
    s.profile.origin,
    "/unlink-account",
    { accountId: credentialId },
    { cookie: valid.cookie },
  );
  expect(revoked.status).toBe(401);

  // Probe operations are never mounted on the public listener.
  for (const operation of [
    "oauth.fixture.configure",
    "linked.direct.linkSocial",
    "linked.direct.getAccessToken",
  ]) {
    expect((await s.a.get(`/${operation}`)).status).toBe(404);
    expect((await s.a.post(`/${operation}`, {})).status).toBe(404);
  }
});

// ---------------------------------------------------------------------------
// Account cookie, encrypted tokens, chunking, re-login and session refresh.
// ---------------------------------------------------------------------------
describe("linked account cookies and token refresh", () => {
  it("stores encrypted account cookies and refreshes rotated tokens", async () => {
    await runPair(linkedAccountsEncryptedTokensProfile, async (s) => {
      const email = `enc-${randomBytes(6).toString("hex")}@example.test`;
      const signedIn = await oauthSignIn(s, email);
      expect(signedIn.location).toBe("/done");
      const p = physicalFor(s.profile);
      const row = (await accountRows(s)).find(
        (account) => account[p.account.providerId] === "github",
      )!;
      const rawAccess = requirePeer().accessTokens[0]!;
      const rawRefresh = requirePeer().refreshTokens[0]!;
      expect(row[p.account.accessToken] === rawAccess).toBe(false);
      expect(row[p.account.refreshToken] === rawRefresh).toBe(false);

      const accountCookie = cookieNamed(signedIn.cookies, "better-auth.account_data");
      expect(cookieValue(accountCookie).startsWith("ey")).toBe(true);
      expect(cookieValue(accountCookie)).not.toContain(rawAccess);
      const cookiePayload = (await s.a.direct("accountCookie.get", {
        cookie: accountCookieHeader(signedIn.cookies),
      })) as Record<string, unknown>;
      expect(cookiePayload.providerId).toBe("github");
      expect(cookiePayload.accessToken).not.toBe(rawAccess);
      const opened = (await s.a.direct("openSealed", {
        value: String(cookiePayload.accessToken),
      })) as string;
      expect(opened).toBe(rawAccess);

      const cookie = `${signedIn.sessionCookie}; ${accountCookieHeader(signedIn.cookies)}`;
      const byCookie = await postJson(
        s.b,
        s.profile.origin,
        "/get-access-token",
        { useAccountCookie: true },
        { cookie },
      );
      expect(byCookie.status).toBe(200);
      expect(((await byCookie.json()) as Record<string, unknown>).accessToken).toBe(rawAccess);

      // Make the token due for auto-refresh and rotate the refresh token.
      const localId = String(row[p.account.id]);
      const expiredAt = new Date(Date.now() - 60_000).toISOString();
      await s.db.query(
        `UPDATE ${qt(p.schema, p.account.table)} SET ${qi(p.account.accessTokenExpiresAt)} = $1 WHERE ${qi(p.account.id)} = $2`,
        [expiredAt, localId],
      );
      requirePeer().clearRequests();
      requirePeer().setBehavior(githubBehavior(email, {
        refreshTokenBehavior: "success",
        refreshExpiresIn: 7200,
        refreshIdToken: "refreshed-id-token",
      }));
      const auto = await postJson(
        s.b,
        s.profile.origin,
        "/get-access-token",
        { accountId: localId },
        { cookie: signedIn.sessionCookie },
      );
      expect(auto.status).toBe(200);
      const autoBody = (await auto.json()) as Record<string, unknown>;
      const newAccess = requirePeer().accessTokens[requirePeer().accessTokens.length - 1]!;
      const newRefresh = requirePeer().refreshTokens[requirePeer().refreshTokens.length - 1]!;
      expect(autoBody.accessToken).toBe(newAccess);
      expect(autoBody.idToken).toBe("refreshed-id-token");
      const refreshRequests = requirePeer().tokenRequests.filter(
        (request) => request.body.grant_type === "refresh_token",
      );
      expect(refreshRequests).toHaveLength(1);
      expect(refreshRequests[0]!.body.refresh_token).toBe(rawRefresh);
      const refreshedRow = (await accountRows(s)).find(
        (account) => String(account[p.account.id]) === localId,
      )!;
      expect(refreshedRow[p.account.accessToken] === newAccess).toBe(false);
      expect(refreshedRow[p.account.refreshToken] === newRefresh).toBe(false);
      expect(refreshedRow[p.account.idToken]).toBe("refreshed-id-token");
      expect(refreshedRow[p.account.scope]).toBe("read:user,user:email");
      const setCookiesAuto = setCookies(auto);
      expect(setCookiesAuto.some((c) => cookieName(c) === "better-auth.account_data")).toBe(true);

      // Explicit refresh-token route: no_rotate preserves the stored token.
      requirePeer().clearRequests();
      requirePeer().setBehavior(githubBehavior(email, { refreshTokenBehavior: "no_rotate" }));
      const refresh = await postJson(
        s.b,
        s.profile.origin,
        "/refresh-token",
        { accountId: localId },
        { cookie: signedIn.sessionCookie },
      );
      expect(refresh.status).toBe(200);
      const refreshBody = (await refresh.json()) as Record<string, unknown>;
      const latestAccess = requirePeer().accessTokens[requirePeer().accessTokens.length - 1]!;
      expect(refreshBody).toMatchObject({
        accessToken: latestAccess,
        refreshToken: newRefresh,
        providerId: "github",
        accountId: localId,
      });
      expect(setCookies(refresh).some((c) => cookieName(c).includes("account_data"))).toBe(false);
      const refreshReqs = requirePeer().tokenRequests.filter(
        (request) => request.body.grant_type === "refresh_token",
      );
      expect(refreshReqs[refreshReqs.length - 1]!.body.refresh_token).toBe(newRefresh);

      // Failed refresh (200 error) fails closed without mutating DB or cookie.
      requirePeer().setBehavior(githubBehavior(email, { refreshTokenBehavior: "error_200" }));
      const beforeFail = (await accountRows(s)).find(
        (account) => String(account[p.account.id]) === localId,
      )!;
      const failed = await postJson(
        s.b,
        s.profile.origin,
        "/refresh-token",
        { accountId: localId },
        { cookie: signedIn.sessionCookie },
      );
      expect(failed.status).toBe(400);
      expect(await failed.json()).toMatchObject({
        code: "FAILED_TO_REFRESH_ACCESS_TOKEN",
        message: "Failed to refresh access token",
      });
      expect(setCookies(failed).some((c) => cookieName(c).includes("account_data"))).toBe(false);
      const afterFail = (await accountRows(s)).find(
        (account) => String(account[p.account.id]) === localId,
      )!;
      expect(afterFail[p.account.accessToken]).toBe(beforeFail[p.account.accessToken]);
      expect(afterFail[p.account.refreshToken]).toBe(beforeFail[p.account.refreshToken]);
      await s.db.query(
        `UPDATE ${qt(p.schema, p.account.table)} SET ${qi(p.account.accessTokenExpiresAt)} = $1 WHERE ${qi(p.account.id)} = $2`,
        [expiredAt, localId],
      );
      const failedAuto = await postJson(
        s.b,
        s.profile.origin,
        "/get-access-token",
        { accountId: localId },
        { cookie: signedIn.sessionCookie },
      );
      expect(failedAuto.status).toBe(400);
      expect(await failedAuto.json()).toMatchObject({
        code: "FAILED_TO_GET_ACCESS_TOKEN",
        message: "Failed to get a valid access token",
      });
    });
  }, { timeout: 600_000 });

  it("chunks large account cookies and keeps useAccountCookie working", async () => {
    await runPair(linkedAccountsChunkedCookieProfile, async (s) => {
      const email = `chunk-${randomBytes(6).toString("hex")}@example.test`;
      const signedIn = await oauthSignIn(s, email);
      const chunkCookies = signedIn.cookies.filter((cookie) =>
        cookieName(cookie).startsWith("better-auth.account_data."),
      );
      expect(chunkCookies.length).toBeGreaterThan(1);
      const cookiePayload = (await s.a.direct("accountCookie.get", {
        cookie: accountCookieHeader(signedIn.cookies),
      })) as Record<string, unknown>;
      expect(String(cookiePayload.largeField)).toHaveLength(5000);
      const response = await postJson(
        s.b,
        s.profile.origin,
        "/get-access-token",
        { useAccountCookie: true },
        {
          cookie: `${signedIn.sessionCookie}; ${accountCookieHeader(signedIn.cookies)}`,
        },
      );
      expect(response.status).toBe(200);
      expect(((await response.json()) as Record<string, unknown>).accessToken).toBe(
        requirePeer().accessTokens[0],
      );
    });
  }, { timeout: 600_000 });

  it("sets account cookies on re-login when updateAccountOnSignIn is false", async () => {
    await runPair(linkedAccountsUpdateFalseProfile, async (s) => {
      const email = `relogin-${randomBytes(6).toString("hex")}@example.test`;
      const first = await oauthSignIn(s, email);
      const firstAccessToken = requirePeer().accessTokens[0]!;
      expect(first.cookies.some((c) => cookieName(c) === "better-auth.account_data")).toBe(true);
      const signOut = await postJson(
        s.b,
        s.profile.origin,
        "/sign-out",
        {},
        { cookie: first.sessionCookie },
      );
      expect(signOut.status).toBe(200);
      expectExpiredCookie(setCookies(signOut), "better-auth.account_data");
      const second = await oauthSignIn(s, email);
      expect(second.cookies.some((c) => cookieName(c) === "better-auth.account_data")).toBe(true);
      const token = await postJson(
        s.b,
        s.profile.origin,
        "/get-access-token",
        { useAccountCookie: true },
        { cookie: `${second.sessionCookie}; ${accountCookieHeader(second.cookies)}` },
      );
      expect(token.status).toBe(200);
      expect(((await token.json()) as Record<string, unknown>).accessToken).toBe(
        firstAccessToken,
      );
    });
  }, { timeout: 600_000 });

  it("refreshes account_data cookie when the session is refreshed", async () => {
    await runPair(linkedAccountsSessionRefreshProfile, async (s) => {
      const email = `refresh-cookie-${randomBytes(6).toString("hex")}@example.test`;
      const signedIn = await oauthSignIn(s, email);
      expect(signedIn.cookies.some((c) => cookieName(c) === "better-auth.session_data")).toBe(true);
      expect(signedIn.cookies.some((c) => cookieName(c) === "better-auth.account_data")).toBe(true);
      const p = physicalFor(s.profile);
      const due = new Date(Date.now() + 7 * 24 * 3600 * 1000 - 10 * 1000 - 1000).toISOString();
      await s.db.query(
        `UPDATE ${qt(p.schema, p.session.table)} SET ${qi(p.session.expiresAt)} = $1 WHERE ${qi(p.session.userId)} = (SELECT ${qi(p.user.id)} FROM ${qt(p.schema, p.user.table)} WHERE ${qi(p.user.email)} = $2)`,
        [due, email],
      );
      const refreshed = await getJson(s.b, "/get-session?disableCookieCache=true", {
        cookie: `${signedIn.sessionCookie}; ${cookieHeader(signedIn.cookies)}`,
      });
      expect(refreshed.status).toBe(200);
      const refreshedCookies = setCookies(refreshed);
      expect(refreshedCookies.some((c) => cookieName(c) === "better-auth.session_data")).toBe(true);
      expect(refreshedCookies.some((c) => cookieName(c) === "better-auth.account_data")).toBe(true);
      // A foreign account cookie is expired during a stateful session refresh.
      const otherEmail = `refresh-other-${randomBytes(6).toString("hex")}@example.test`;
      const other = await oauthSignIn(s, otherEmail, { profile: { id: 777777, login: "other" } });
      const mixed = await getJson(s.b, "/get-session?disableCookieCache=true", {
        cookie: `${signedIn.sessionCookie}; ${accountCookieHeader(other.cookies)}`,
      });
      expect(mixed.status).toBe(200);
      const mixedCookies = setCookies(mixed);
      expect(
        mixedCookies.some(
          (cookie) =>
            cookieName(cookie) === "better-auth.account_data" &&
            cookie.toLowerCase().includes("max-age=0"),
        ),
      ).toBe(true);
    });
  }, { timeout: 600_000 });

  it("rejects stale foreign account cookies and explicit accountId ignores the cookie", async () => {
    await runPair(linkedAccountsAccountCookieProfile, async (s) => {
      const emailA = `cookie-a-${randomBytes(6).toString("hex")}@example.test`;
      const emailB = `cookie-b-${randomBytes(6).toString("hex")}@example.test`;
      const a = await oauthSignIn(s, emailA);
      const tokenA = requirePeer().accessTokens[0]!;
      const b = await oauthSignIn(s, emailB, { profile: { id: 777777, login: "second" } });
      const mixed = `${a.sessionCookie}; ${accountCookieHeader(b.cookies)}`;
      const getToken = await postJson(
        s.b,
        s.profile.origin,
        "/get-access-token",
        { useAccountCookie: true },
        { cookie: mixed },
      );
      expect(getToken.status).toBe(400);
      expect(await getToken.json()).toMatchObject({ code: "ACCOUNT_NOT_FOUND" });
      const refresh = await postJson(
        s.b,
        s.profile.origin,
        "/refresh-token",
        { useAccountCookie: true },
        { cookie: mixed },
      );
      expect(refresh.status).toBe(400);
      expect(await refresh.json()).toMatchObject({ code: "ACCOUNT_NOT_FOUND" });
      const info = (await s.a.direct("linked.direct.accountInfo", {
        cookie: mixed,
        query: { useAccountCookie: true },
      })) as { ok: boolean; status?: number; code?: string };
      expect(info.ok).toBe(false);
      expect(info.status).toBe(400);
      expect(info.code).toBe("ACCOUNT_NOT_FOUND");

      // Explicit accountId resolves the DB row even with a stale cookie.
      const p = physicalFor(s.profile);
      const userA = (
        await s.db.query(`SELECT ${qi(p.user.id)} FROM ${qt(p.schema, p.user.table)} WHERE ${qi(p.user.email)} = $1`, [emailA])
      ).rows[0] as { id: string };
      const accountA = (
        await s.db.query(`SELECT ${qi(p.account.id)} FROM ${qt(p.schema, p.account.table)} WHERE ${qi(p.account.userId)} = $1 AND ${qi(p.account.providerId)} = 'github'`, [userA.id])
      ).rows[0] as { id: string };
      const byId = await postJson(
        s.b,
        s.profile.origin,
        "/get-access-token",
        { accountId: accountA.id },
        { cookie: mixed },
      );
      expect(byId.status).toBe(200);
      expect(((await byId.json()) as Record<string, unknown>).accessToken).toBe(
        tokenA,
      );
      // Tampered account cookies fail closed.
      const goodAccountCookie = cookieNamed(b.cookies, "better-auth.account_data");
      const goodPair = cookiePair(goodAccountCookie);
      const eq = goodPair.indexOf("=");
      const tampered = `${goodPair.slice(0, eq + 1)}${goodPair[eq + 1] === "A" ? "B" : "A"}${goodPair.slice(eq + 2)}`;
      const tamperedResp = await postJson(
        s.b,
        s.profile.origin,
        "/get-access-token",
        { useAccountCookie: true },
        { cookie: `${b.sessionCookie}; ${tampered}` },
      );
      expect(tamperedResp.status).toBe(400);
      expect(await tamperedResp.json()).toMatchObject({ code: "ACCOUNT_NOT_FOUND" });

      // Cookie-selected refresh updates the account cookie for later reads.
      const emailC = `cookie-c-${randomBytes(6).toString("hex")}@example.test`;
      const c = await oauthSignIn(s, emailC, { profile: { id: 888888, login: "third" } });
      const cookieC = `${c.sessionCookie}; ${accountCookieHeader(c.cookies)}`;
      requirePeer().setBehavior(githubBehavior(emailC, {
        profile: { id: 888888, login: "third" },
        refreshTokenBehavior: "success",
      }));
      const cookieRefresh = await postJson(
        s.b,
        s.profile.origin,
        "/refresh-token",
        { useAccountCookie: true },
        { cookie: cookieC },
      );
      expect(cookieRefresh.status).toBe(200);
      const cookieRefreshCookies = setCookies(cookieRefresh);
      expect(cookieRefreshCookies.some((x) => cookieName(x) === "better-auth.account_data")).toBe(true);
      const refreshedCookieHeader = accountCookieHeader(cookieRefreshCookies);
      expect(refreshedCookieHeader.length).toBeGreaterThan(0);
      const refreshedToken = requirePeer().accessTokens[requirePeer().accessTokens.length - 1]!;
      const afterRefresh = await postJson(
        s.b,
        s.profile.origin,
        "/get-access-token",
        { useAccountCookie: true },
        { cookie: `${c.sessionCookie}; ${refreshedCookieHeader}` },
      );
      expect(afterRefresh.status).toBe(200);
      expect(((await afterRefresh.json()) as Record<string, unknown>).accessToken).toBe(refreshedToken);

    });
  }, { timeout: 600_000 });

  it("refreshes due sessions on list-accounts", async () => {
    await runPair(linkedAccountsProfile, async (s) => {
      const email = `list-due-${randomBytes(6).toString("hex")}@example.test`;
      const local = await createLocalUser(s, s.a, email);
      const p = physicalFor(s.profile);
      const token = signedToken(local.cookie);
      await s.db.query(
        `UPDATE ${qt(p.schema, p.session.table)}
            SET ${qi(p.session.expiresAt)} = $2
          WHERE ${qi(p.session.token)} = $1`,
        [token, new Date(Date.now() + 60_000).toISOString()],
      );
      const response = await getJson(s.b, "/list-accounts", {
        cookie: local.cookie,
      });
      expect(response.status).toBe(200);
      const cookies = setCookies(response);
      expect(
        cookies.some((cookie) => cookieName(cookie) === "better-auth.session_token"),
      ).toBe(true);
      expect(
        cookies.some((cookie) => cookieName(cookie) === "better-auth.session_data"),
      ).toBe(true);
      const row = await s.db.query<{ expiresAt: string }>(
        `SELECT ${qi(p.session.expiresAt)}::text AS "expiresAt"
           FROM ${qt(p.schema, p.session.table)}
          WHERE ${qi(p.session.token)} = $1`,
        [token],
      );
      expect(new Date(row.rows[0]!.expiresAt).getTime()).toBeGreaterThan(
        Date.now() + 3_000_000,
      );
    });
  }, { timeout: 600_000 });
});

// ---------------------------------------------------------------------------
// Account fields, validators, transforms, updateAccountOnSignIn and
// validateUserInfo.
// ---------------------------------------------------------------------------
describe("linked account fields and validation", () => {
  it("persists provider account fields with validators/transforms and protects reserved columns", async () => {
    await runPair(linkedAccountsFieldsProfile, async (s) => {
      const email = `fields-${randomBytes(6).toString("hex")}@example.test`;
      const signedIn = await oauthSignIn(s, email);
      expect(signedIn.location).toBe("/done");
      const p = physicalFor(s.profile);
      const row = (await accountRows(s)).find(
        (account) => account[p.account.providerId] === "github",
      )!;
      expect(row[p.account.accountId]).toBe("583231");
      expect(row[p.account.accountTier]).toBe("octo_tw");
      expect(row["someAccountField"]).toBe("Octo Corp");
      expect(row["providerEmail"]).toBe(email);
      expect(row["checkedField"]).toBe("mixed.case@example.com");
      expect(row["prefixedField"]).toBe("prefix:octo_tw");
      expect(row["serverOwnedField"]).toBeNull();
      expect(row).not.toHaveProperty("notDeclared");

      // Re-sign-in updates the stored fields.
      requirePeer().setBehavior({
        profile: {
          login: "octocat",
          id: 583231,
          name: "The Octocat",
          email,
          company: "New Corp",
          blog: "Second@Example.com",
          twitter_username: "octo_2",
        },
        emails: [{ email, primary: true, verified: true, visibility: "public" }],
      });
      const start = await postJson(s.a, s.profile.origin, "/sign-in/social", {
        provider: "github",
        callbackURL: "/done",
      });
      const startBody = (await start.json()) as { url: string };
      const state = new URL(startBody.url).searchParams.get("state") ?? "";
      const stateCookie = cookiePair(cookieNamed(setCookies(start), "better-auth.state"));
      const auth = requirePeer().authorizeFromUrl(startBody.url);
      await s.b.request(
        `/callback/github?code=${encodeURIComponent(auth.code)}&state=${encodeURIComponent(state)}`,
        { method: "GET", headers: { cookie: stateCookie } },
      );
      const updated = (await accountRows(s)).find(
        (account) => account[p.account.providerId] === "github",
      )!;
      expect(updated["someAccountField"]).toBe("New Corp");
      expect(updated["checkedField"]).toBe("second@example.com");
      expect(updated["prefixedField"]).toBe("prefix:octo_2");

      // Keep stored value when the provider omits the mapped field.
      await s.db.query(
        `UPDATE ${qt(p.schema, p.account.table)} SET "someAccountField" = $1 WHERE ${qi(p.account.id)} = $2`,
        ["stored-value", String(updated[p.account.id])],
      );
      requirePeer().setBehavior({
        profile: {
          login: "octocat",
          id: 583231,
          name: "The Octocat",
          email,
          blog: "Third@Example.com",
          twitter_username: "octo_3",
        },
        emails: [{ email, primary: true, verified: true, visibility: "public" }],
      });
      const start2 = await postJson(s.a, s.profile.origin, "/sign-in/social", {
        provider: "github",
        callbackURL: "/done",
      });
      const start2Body = (await start2.json()) as { url: string };
      const state2 = new URL(start2Body.url).searchParams.get("state") ?? "";
      const stateCookie2 = cookiePair(cookieNamed(setCookies(start2), "better-auth.state"));
      const auth2 = requirePeer().authorizeFromUrl(start2Body.url);
      await s.b.request(
        `/callback/github?code=${encodeURIComponent(auth2.code)}&state=${encodeURIComponent(state2)}`,
        { method: "GET", headers: { cookie: stateCookie2 } },
      );
      const kept = (await accountRows(s)).find(
        (account) => account[p.account.providerId] === "github",
      )!;
      expect(kept["someAccountField"]).toBe("stored-value");
      expect(kept["checkedField"]).toBe("third@example.com");

      // Explicit link persists the same account fields.
      const linkEmail = `fields-link-${randomBytes(6).toString("hex")}@example.test`;
      const local = await createLocalUser(s, s.a, linkEmail);
      const linked = await linkGithub(s, local.cookie, linkEmail, {
        profile: {
          login: "linked-fields",
          id: 999999,
          name: "Linked Fields",
          email: linkEmail,
          company: "Linked Co",
          blog: "Link@Example.com",
          twitter_username: "link_tw",
        },
      });
      expect(linked.headers.get("location")).toBe("/linked");
      const linkedRow = (await accountRows(s)).find(
        (account) => account[p.account.accountId] === "999999",
      )!;
      expect(linkedRow["someAccountField"]).toBe("Linked Co");
      expect(linkedRow["checkedField"]).toBe("link@example.com");
      expect(linkedRow["prefixedField"]).toBe("prefix:link_tw");
      expect(linkedRow["serverOwnedField"]).toBeNull();
    });
  }, { timeout: 600_000 });

  it("redirects VALIDATION_ERROR when a provider account field fails validation", async () => {
    await runPair(linkedAccountsFieldsProfile, async (s) => {
      const email = `invalid-field-${randomBytes(6).toString("hex")}@example.test`;
      const result = await oauthSignIn(s, email, {
        profile: {
          login: "octocat",
          id: 583231,
          name: "The Octocat",
          email,
          company: "Octo Corp",
          blog: "not-an-email",
          twitter_username: "octo_tw",
        },
      });
      expect(result.response.status).toBe(302);
      expect(result.location).toContain("error=VALIDATION_ERROR");
      expect(
        (await accountRows(s)).filter((account) => {
          const p = physicalFor(s.profile);
          return account[p.account.providerId] === "github";
        }),
      ).toHaveLength(0);
    });
  }, { timeout: 600_000 });

  it("still validates fields on sign-in when updateAccountOnSignIn is false", async () => {
    const profile: Profile = {
      ...linkedAccountsFieldsProfile,
      id: "linked_accounts_fields_update_false",
      options: {
        ...(linkedAccountsFieldsProfile.options as Record<string, unknown>),
        account: {
          ...((linkedAccountsFieldsProfile.options as Record<string, unknown>).account as Record<string, unknown>),
          updateAccountOnSignIn: false,
        },
      } as Profile["options"],
    };
    await runPair(profile, async (s) => {
      const email = `update-false-${randomBytes(6).toString("hex")}@example.test`;
      const first = await oauthSignIn(s, email);
      expect(first.location).toBe("/done");
      const p = physicalFor(s.profile);
      const before = (await accountRows(s)).find(
        (account) => account[p.account.providerId] === "github",
      )!;
      expect(before["someAccountField"]).toBe("Octo Corp");
      requirePeer().setBehavior({
        profile: {
          login: "octocat",
          id: 583231,
          name: "The Octocat",
          email,
          company: "Should Not Update",
          blog: "Second@Example.com",
          twitter_username: "octo_2",
        },
        emails: [{ email, primary: true, verified: true, visibility: "public" }],
      });
      const start = await postJson(s.a, s.profile.origin, "/sign-in/social", {
        provider: "github",
        callbackURL: "/done",
      });
      const startBody = (await start.json()) as { url: string };
      const state = new URL(startBody.url).searchParams.get("state") ?? "";
      const stateCookie = cookiePair(cookieNamed(setCookies(start), "better-auth.state"));
      const auth = requirePeer().authorizeFromUrl(startBody.url);
      await s.b.request(
        `/callback/github?code=${encodeURIComponent(auth.code)}&state=${encodeURIComponent(state)}`,
        { method: "GET", headers: { cookie: stateCookie } },
      );
      const after = (await accountRows(s)).find(
        (account) => account[p.account.providerId] === "github",
      )!;
      expect(after["someAccountField"]).toBe("Octo Corp");
      expect(after["checkedField"]).toBe("mixed.case@example.com");

      // Invalid value still rejects even though updates are off.
      requirePeer().setBehavior({
        profile: {
          login: "octocat",
          id: 583231,
          name: "The Octocat",
          email,
          blog: "not-an-email",
        },
        emails: [{ email, primary: true, verified: true, visibility: "public" }],
      });
      const badStart = await postJson(s.a, s.profile.origin, "/sign-in/social", {
        provider: "github",
        callbackURL: "/done",
      });
      const badBody = (await badStart.json()) as { url: string };
      const badState = new URL(badBody.url).searchParams.get("state") ?? "";
      const badCookie = cookiePair(cookieNamed(setCookies(badStart), "better-auth.state"));
      const badAuth = requirePeer().authorizeFromUrl(badBody.url);
      const bad = await s.b.request(
        `/callback/github?code=${encodeURIComponent(badAuth.code)}&state=${encodeURIComponent(badState)}`,
        { method: "GET", headers: { cookie: badCookie } },
      );
      expect(bad.status).toBe(302);
      expect(bad.headers.get("location")).toContain("error=VALIDATION_ERROR");
    });
  }, { timeout: 600_000 });

  it("enforces validateUserInfo rejections and thrown callbacks on link", async () => {
    await runPair(linkedAccountsValidateUserInfoProfile, async (s) => {
      const email = `validated-${randomBytes(6).toString("hex")}@example.test`;
      const local = await createLocalUser(s, s.a, email);
      const callback = await linkGithub(s, local.cookie, email);
      expect(callback.status).toBe(302);
      const location = callback.headers.get("location") ?? "";
      expect(location).toContain("error=domain_blocked");
      expect(location).toContain("error_description=This+email+domain+is+not+allowed");
      expect(
        (await accountRows(s)).filter((account) => {
          const p = physicalFor(s.profile);
          return account[p.account.providerId] === "github";
        }),
      ).toHaveLength(0);
    });
    await runPair(linkedAccountsValidateThrowProfile, async (s) => {
      const email = `validated-throw-${randomBytes(6).toString("hex")}@example.test`;
      const local = await createLocalUser(s, s.a, email);
      const callback = await linkGithub(s, local.cookie, email);
      expect(callback.status).toBe(302);
      const location = callback.headers.get("location") ?? "";
      expect(location).toContain("error=validation_failed");
      expect(location).toContain("error_description=User+validation+failed");
    });
  }, { timeout: 600_000 });

  it("returns 403 for id-token sign-in validateUserInfo rejections", async () => {
    const profile: Profile = {
      ...linkedAccountsValidateSignInProfile,
      id: "linked_accounts_validate_sign_in_fixture",
      options: {
        ...(linkedAccountsValidateSignInProfile.options as Record<string, unknown>),
        user: {
          ...(((linkedAccountsValidateSignInProfile.options as Record<string, unknown>)
            .user as Record<string, unknown>) ?? {}),
          validateUserInfo: {
            action: "sign-in",
            providerId: "fixture",
            errorCode: "signin_blocked",
            errorDescription: "Sign-in is blocked",
          },
        },
      } as unknown as Profile["options"],
    };
    await runPair(profile, async (s) => {
      const suffix = randomBytes(6).toString("hex");
      const email = `signin-idtoken-${suffix}@example.test`;
      const subject = `signin-subject-${suffix}`;
      await s.a.direct("oauth.fixture.configure", {
        id: "fixture",
        supportsIdToken: true,
        profile: { name: "SignIn", email, emailVerified: true, subject },
      });
      const first = (await s.a.direct("linked.direct.signInSocial", {
        body: { provider: "fixture", idToken: { token: "valid-token" } },
      })) as { ok: boolean; status?: number; code?: string; message?: string };
      expect(first.ok).toBe(true);
      expect(await userRows(s)).toHaveLength(1);
      await s.a.direct("oauth.fixture.configure", {
        id: "fixture",
        supportsIdToken: true,
        profile: { name: "SignIn", email, emailVerified: true, subject },
      });
      const second = (await s.a.direct("linked.direct.signInSocial", {
        body: { provider: "fixture", idToken: { token: "valid-token" } },
      })) as { ok: boolean; status?: number; code?: string; message?: string };
      expect(second.ok).toBe(false);
      expect(second.status).toBe(403);
      expect(second.code).toBe("signin_blocked");
      expect(second.message).toBe("Sign-in is blocked");
    });
  }, { timeout: 600_000 });

  it("validates link/unlink bodies before session and defaults link callback to origin", async () => {
    await runPair(linkedAccountsProfile, async (s) => {
      for (const side of [s.a, s.b]) {
        const invalidLink = await postJson(
          side,
          s.profile.origin,
          "/link-social",
          { provider: 7 },
          {},
        );
        expect(invalidLink.status).toBe(400);
        expect(await invalidLink.json()).toMatchObject({ code: "VALIDATION_ERROR" });
        const invalidUnlink = await postJson(
          side,
          s.profile.origin,
          "/unlink-account",
          { accountId: 7 },
          {},
        );
        expect(invalidUnlink.status).toBe(400);
        expect(await invalidUnlink.json()).toMatchObject({ code: "VALIDATION_ERROR" });
        const validLink = await postJson(
          side,
          s.profile.origin,
          "/link-social",
          { provider: "github", callbackURL: "/done" },
          {},
        );
        expect(validLink.status).toBe(401);
        expect(await validLink.json()).toMatchObject({ code: "UNAUTHORIZED" });
        const validUnlink = await postJson(
          side,
          s.profile.origin,
          "/unlink-account",
          { accountId: "synthetic-account-id" },
          {},
        );
        expect(validUnlink.status).toBe(401);
        expect(await validUnlink.json()).toMatchObject({ code: "UNAUTHORIZED" });
      }

      for (const [index, body] of [
        { provider: "github" },
        { provider: "github", callbackURL: "" },
      ].entries()) {
        const suffix = randomBytes(6).toString("hex");
        const email = `link-default-${index}-${suffix}@example.test`;
        const local = await createLocalUser(s, s.a, email);
        const githubId = 610000 + index;
        requirePeer().reset();
        requirePeer().setBehavior(
          githubBehavior(email, {
            profile: { login: `default-${index}`, id: githubId, email },
          }),
        );
        const start = await postJson(
          s.a,
          s.profile.origin,
          "/link-social",
          body,
          { cookie: local.cookie },
        );
        expect(start.status).toBe(200);
        const startBody = (await start.json()) as { url: string };
        const state = new URL(startBody.url).searchParams.get("state") ?? "";
        const startCookies = setCookies(start);
        const stateHeader =
          startCookies.find((cookie) => cookieName(cookie) === "better-auth.state") ??
          startCookies.find((cookie) => cookieName(cookie) === "better-auth.oauth_state");
        expect(stateHeader).toBeDefined();
        const auth = requirePeer().authorizeFromUrl(startBody.url);
        const callback = await s.b.request(
          `/callback/github?code=${encodeURIComponent(auth.code)}&state=${encodeURIComponent(state)}`,
          {
            method: "GET",
            headers: {
              cookie: `${local.cookie}; ${cookiePair(stateHeader!)}`,
            },
          },
        );
        expect(callback.status).toBe(302);
        expect(callback.headers.get("location")).toBe(s.profile.origin);
      }
    });
  }, { timeout: 600_000 });

  it("propagates promote and override user update failures as empty 500", async () => {
    const withUpdateFailure = async (
      s: Pair,
      table: string,
      run: () => Promise<void>,
    ): Promise<void> => {
      const name = `fail_user_update_${randomBytes(5).toString("hex")}`;
      const trg = `${name}_trg`;
      await s.db.query(
        `CREATE OR REPLACE FUNCTION "${name}"() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN
           RAISE EXCEPTION 'synthetic user update failure';
         END
         $$`,
      );
      await s.db.query(
        `CREATE TRIGGER "${trg}" BEFORE UPDATE ON ${table}
         FOR EACH ROW EXECUTE FUNCTION "${name}"()`,
      );
      try {
        await run();
      } finally {
        await s.db.query(`DROP TRIGGER IF EXISTS "${trg}" ON ${table}`);
        await s.db.query(`DROP FUNCTION IF EXISTS public."${name}"()`);
      }
    };

    // Promote unverified local user on github sign-in: updateUser failure must
    // propagate as an uncaught empty 500 rather than being swallowed.
    await runPair(linkedAccountsLinkProfile, async (s) => {
      const email = `promote-fail-${randomBytes(6).toString("hex")}@example.test`;
      const local = await createLocalUser(s, s.a, email);
      const p = physicalFor(s.profile);
      const linked = await linkGithub(s, local.cookie, email);
      expect(linked.status).toBe(302);
      const before = await s.db.query<{ emailVerified: boolean }>(
        `SELECT ${qi(p.user.emailVerified)} AS "emailVerified"
           FROM ${qt(p.schema, p.user.table)}
          WHERE ${qi(p.user.id)} = $1`,
        [local.userId],
      );
      expect(before.rows[0]?.emailVerified).toBe(false);
      await withUpdateFailure(
        s,
        qt(p.schema, p.user.table),
        async () => {
          const failed = await oauthSignIn(s, email);
          expect(failed.response.status).toBe(500);
          expect(await failed.response.text()).toBe("");
        },
      );
    });

    // overrideUserInfoOnSignIn updateUser failure propagates the same way.
    const baseOAuth = (linkedAccountsProfile.oauth ?? {}) as Record<
      string,
      unknown
    >;
    const baseGithub = (baseOAuth.github ?? {}) as Record<string, unknown>;
    const overrideProfile: Profile = {
      ...linkedAccountsProfile,
      id: "linked_accounts_override_failure",
      oauth: {
        ...baseOAuth,
        github: { ...baseGithub, overrideUserInfoOnSignIn: true },
      } as unknown as NonNullable<Profile["oauth"]>,
    };
    await runPair(overrideProfile, async (s) => {
      const email = `override-fail-${randomBytes(6).toString("hex")}@example.test`;
      const first = await oauthSignIn(s, email);
      expect(first.location).toBe("/done");
      const p = physicalFor(s.profile);
      await withUpdateFailure(
        s,
        qt(p.schema, p.user.table),
        async () => {
          const failed = await oauthSignIn(s, email);
          expect(failed.response.status).toBe(500);
          expect(await failed.response.text()).toBe("");
        },
      );
    });
  }, { timeout: 600_000 });
});

// ---------------------------------------------------------------------------
// Link policy gates, legacy state, key rotation, allowUnlinkingAll and
// mapped/UUID storage.
// ---------------------------------------------------------------------------
describe("linked account policies and storage variants", () => {
  it("enforces trusted/email-verified/disabled/different-email gates on link", async () => {
    await runPair(linkedAccountsLinkDisabledProfile, async (s) => {
      const email = `disabled-${randomBytes(6).toString("hex")}@example.test`;
      const local = await createLocalUser(s, s.a, email);
      const callback = await linkGithub(s, local.cookie, email);
      expect(callback.headers.get("location")).toContain("error=unable_to_link_account");
    });
    await runPair(linkedAccountsUntrustedProfile, async (s) => {
      const email = `untrusted-${randomBytes(6).toString("hex")}@example.test`;
      const local = await createLocalUser(s, s.a, email);
      const callback = await linkGithub(s, local.cookie, email, {
        emails: [{ email, primary: true, verified: false, visibility: "public" }],
      });
      expect(callback.headers.get("location")).toContain("error=unable_to_link_account");
    });
    await runPair(linkedAccountsLinkProfile, async (s) => {
      // Different emails are allowed and updateUserInfoOnLink applies.
      const email = `different-${randomBytes(6).toString("hex")}@example.test`;
      const providerEmail = `provider-${randomBytes(6).toString("hex")}@example.test`;
      const local = await createLocalUser(s, s.a, email);
      const callback = await linkGithub(s, local.cookie, providerEmail, {
        profile: {
          login: "renamed",
          id: 777777,
          name: "Linked Name",
          avatar_url: "https://avatars.example.test/u/777777",
          company: "Linked Corp",
          twitter_username: "linked_tw",
          email: providerEmail,
        },
        emails: [{ email: providerEmail, primary: true, verified: true, visibility: "public" }],
      });
      expect(callback.headers.get("location")).toBe("/linked");
      const p = physicalFor(s.profile);
      const user = (await userRows(s)).find((row) => row[p.user.email] === email)!;
      expect(user[p.user.name]).toBe("Linked Name");
      expect(user[p.user.image]).toBe("https://avatars.example.test/u/777777");

      // Owner conflict for an account key already linked to another user.
      const ownerEmail = `owner-${randomBytes(6).toString("hex")}@example.test`;
      const owner = await createLocalUser(s, s.a, ownerEmail);
      const conflict = await linkGithub(s, owner.cookie, providerEmail, {
        profile: {
          login: "renamed",
          id: 777777,
          name: "Linked Name",
          email: providerEmail,
        },
        emails: [{ email: providerEmail, primary: true, verified: true, visibility: "public" }],
      });
      expect(conflict.headers.get("location")).toContain(
        "error=account_already_linked_to_different_user",
      );
    });
    await runPair(linkedAccountsAllowUnlinkingAllProfile, async (s) => {
      const email = `unlink-all-${randomBytes(6).toString("hex")}@example.test`;
      const local = await createLocalUser(s, s.a, email);
      const accounts = (
        await s.db.query(
          `SELECT ${qi(physicalFor(s.profile).account.id)} FROM ${qt(physicalFor(s.profile).schema, physicalFor(s.profile).account.table)} WHERE ${qi(physicalFor(s.profile).account.userId)} = $1`,
          [local.userId],
        )
      ).rows as Array<{ id: string }>;
      expect(accounts).toHaveLength(1);
      const unlink = await postJson(
        s.b,
        s.profile.origin,
        "/unlink-account",
        { accountId: accounts[0]!.id },
        { cookie: local.cookie },
      );
      expect(unlink.status).toBe(200);
      expect(await unlink.json()).toEqual({ status: true });
      const remaining = await getJson(s.b, "/list-accounts", { cookie: local.cookie });
      expect(await remaining.json()).toEqual([]);
    });
  }, { timeout: 600_000 });

  it("supports legacy state, link-token key rotation and cached-session rejection", async () => {
    const rotationProfile: Profile = {
      ...linkedAccountsLinkProfile,
      id: "linked_accounts_rotation",
      options: {
        ...(linkedAccountsLinkProfile.options as Record<string, unknown>),
        account: {
          ...((linkedAccountsLinkProfile.options as Record<string, unknown>).account as Record<string, unknown>),
          skipStateCookieCheck: true,
        },
      } as Profile["options"],
    };
    await runPair(rotationProfile, async (s) => {
      const email = `legacy-${randomBytes(6).toString("hex")}@example.test`;
      const local = await createLocalUser(s, s.a, email);
      requirePeer().setBehavior(githubBehavior(email));
      const link = await beginLinkHttp(s, s.a, local.cookie);
      const p = physicalFor(s.profile);
      const row = await stateRow(s, link.state);
      const value = JSON.parse(String(row![p.verification.value])) as Record<string, unknown>;
      const linkState = value.link as Record<string, unknown>;
      delete linkState.encryptedSessionToken;
      await s.db.query(
        `UPDATE ${qt(p.schema, p.verification.table)} SET ${qi(p.verification.value)} = $1 WHERE ${qi(p.verification.identifier)} = $2`,
        [JSON.stringify(value), `auth-state:${link.state}`],
      );
      // Revoked source session is allowed for legacy state without token.
      await s.db.query(
        `DELETE FROM ${qt(p.schema, p.session.table)} WHERE ${qi(p.session.token)} = $1`,
        [signedToken(local.cookie)],
      );
      const auth = requirePeer().authorizeFromUrl(link.url);
      const legacy = await s.b.request(
        `/callback/github?code=${encodeURIComponent(auth.code)}&state=${encodeURIComponent(link.state)}`,
        { method: "GET", headers: { cookie: `${local.cookie}; ${link.stateCookie}` } },
      );
      expect(legacy.status).toBe(302);
      expect(legacy.headers.get("location")).toBe("/linked");

      // Link-token key rotation: state minted before rotation still links.
      const email2 = `rotate-${randomBytes(6).toString("hex")}@example.test`;
      const local2 = await createLocalUser(s, s.a, email2);
      requirePeer().setBehavior({
        profile: {
          login: "rotated",
          id: 777777,
          name: "Rotated Octocat",
          email: email2,
        },
        emails: [{ email: email2, primary: true, verified: true, visibility: "public" }],
      });
      const rotateLink = await beginLinkHttp(s, s.a, local2.cookie);
      const rotated = await s.rotateKeys();
      expect(rotated.keys.version).toBeDefined();
      const rotateAuth = requirePeer().authorizeFromUrl(rotateLink.url);
      const rotatedCallback = await s.b.request(
        `/callback/github?code=${encodeURIComponent(rotateAuth.code)}&state=${encodeURIComponent(rotateLink.state)}`,
        { method: "GET", headers: { cookie: `${local2.cookie}; ${rotateLink.stateCookie}` } },
      );
      expect(rotatedCallback.status).toBe(302);
      expect(rotatedCallback.headers.get("location")).toBe("/linked");
    });
  }, { timeout: 600_000 });

  it("builds link URLs with scopes, loginHint, additionalParams and nonce; rejects reserved/origin violations", async () => {
    await runPair(linkedAccountsScopeProfile, async (s) => {
      const email = `scope-${randomBytes(6).toString("hex")}@example.test`;
      const local = await createLocalUser(s, s.a, email);
      requirePeer().reset();
      requirePeer().setBehavior(githubBehavior(email));
      const link = await beginLinkHttp(s, s.a, local.cookie, {
        scopes: ["repo"],
        loginHint: "octo",
        additionalParams: { allow_signup: "false", login: "octo" },
      });
      const url = new URL(link.url);
      expect(url.searchParams.get("scope")).toBe("gist repo");
      expect(url.searchParams.get("prompt")).toBe("consent");
      expect(url.searchParams.get("login_hint")).toBe("octo");
      expect(url.searchParams.get("allow_signup")).toBe("false");
      expect(url.searchParams.get("login")).toBe("octo");
      const p = physicalFor(s.profile);
      const row = await stateRow(s, link.state);
      const stored = JSON.parse(String(row![p.verification.value])) as Record<string, unknown>;
      expect(typeof stored.idTokenNonce).toBe("string");
      expect(String(stored.idTokenNonce)).toMatch(/^[A-Za-z0-9_-]{32}$/);
      const callback = await completeLink(s, link, local.cookie);
      expect(callback.headers.get("location")).toBe("/linked");

      const reserved = await postJson(
        s.a,
        s.profile.origin,
        "/link-social",
        {
          provider: "github",
          callbackURL: "/linked",
          additionalParams: { state: "forged" },
        },
        { cookie: local.cookie },
      );
      expect(reserved.status).toBe(400);
      expect(await reserved.json()).toMatchObject({ code: "VALIDATION_ERROR" });
      for (const [field, code] of [
        ["callbackURL", "INVALID_CALLBACK_URL"],
        ["errorCallbackURL", "INVALID_ERROR_CALLBACK_URL"],
      ] as const) {
        const bad = await postJson(
          s.a,
          s.profile.origin,
          "/link-social",
          {
            provider: "github",
            callbackURL: "/linked",
            [field]: "https://evil.example.test/steal",
          },
          { cookie: local.cookie },
        );
        expect(bad.status).toBe(403);
        expect(await bad.json()).toMatchObject({ code });
      }
    });
  }, { timeout: 600_000 });

  it("rejects link initiation from a revoked cached session and invalid callback subjects", async () => {
    await runPair(linkedAccountsProfile, async (s) => {
      const email = `cached-${randomBytes(6).toString("hex")}@example.test`;
      const local = await createLocalUser(s, s.a, email);
      const sessionResp = await getJson(s.b, "/get-session", { cookie: local.cookie });
      const cachedCookies = setCookies(sessionResp);
      expect(cachedCookies.some((c) => cookieName(c) === "better-auth.session_data")).toBe(true);
      const p = physicalFor(s.profile);
      await s.db.query(
        `DELETE FROM ${qt(p.schema, p.session.table)} WHERE ${qi(p.session.token)} = $1`,
        [signedToken(local.cookie)],
      );
      const cookieHeaderValue = `${local.cookie}; ${cookieHeader(cachedCookies)}`;
      const blocked = await postJson(
        s.a,
        s.profile.origin,
        "/link-social",
        { provider: "github", callbackURL: "/linked" },
        { cookie: cookieHeaderValue },
      );
      expect(blocked.status).toBe(401);
      expect(await blocked.json()).toMatchObject({ code: "UNAUTHORIZED" });
    });
    await runPair(linkedAccountsLinkProfile, async (s) => {
      const email = `subject-${randomBytes(6).toString("hex")}@example.test`;
      const local = await createLocalUser(s, s.a, email);
      requirePeer().reset();
      requirePeer().setBehavior({
        profile: { login: "bad", id: "", name: "Bad", email },
        emails: [{ email, primary: true, verified: true, visibility: "public" }],
      });
      const link = await beginLinkHttp(s, s.a, local.cookie);
      const bad = await completeLink(s, link, local.cookie);
      expect(bad.status).toBe(302);
      expect(bad.headers.get("location")).toContain("error=unable_to_get_user_info");
      const p = physicalFor(s.profile);
      expect(
        (await accountRows(s)).filter((account) => account[p.account.providerId] === "github"),
      ).toHaveLength(0);

      // Two accounts from the same provider unlink individually by local ID.
      const firstLink = await linkGithub(s, local.cookie, email, {
        profile: { login: "first", id: 111111, name: "First", email },
      });
      expect(firstLink.headers.get("location")).toBe("/linked");
      const secondLink = await linkGithub(s, local.cookie, email, {
        profile: { login: "second", id: 222222, name: "Second", email },
      });
      expect(secondLink.headers.get("location")).toBe("/linked");
      const listed = (await (
        await getJson(s.b, "/list-accounts", { cookie: local.cookie })
      ).json()) as Array<Record<string, unknown>>;
      const githubs = listed.filter((account) => account.providerId === "github");
      expect(githubs).toHaveLength(2);
      const removeId = String(githubs[0]!.id);
      const unlink = await postJson(
        s.b,
        s.profile.origin,
        "/unlink-account",
        { accountId: removeId },
        { cookie: local.cookie },
      );
      expect(unlink.status).toBe(200);
      const after = (await (
        await getJson(s.b, "/list-accounts", { cookie: local.cookie })
      ).json()) as Array<Record<string, unknown>>;
      expect(after.some((account) => account.id === removeId)).toBe(false);
      expect(after.filter((account) => account.providerId === "github")).toHaveLength(1);
    });
  }, { timeout: 600_000 });

  it("persists mapped schema and UUID rows and serves token routes", async () => {
    await runPair(linkedAccountsMappedProfile, async (s) => {
      const email = `mapped-${randomBytes(6).toString("hex")}@example.test`;
      const local = await createLocalUser(s, s.a, email);
      requirePeer().reset();
      requirePeer().setBehavior(githubBehavior(email));
      const link = await beginLinkHttp(s, s.a, local.cookie);
      const linked = await completeLink(s, link, local.cookie);
      expect(linked.headers.get("location")).toBe("/linked");
      const p = physicalFor(s.profile);
      const row = (await accountRows(s)).find(
        (account) => account[p.account.providerId] === "github",
      )!;
      const localId = String(row[p.account.id]);
      const list = await getJson(s.b, "/list-accounts", { cookie: local.cookie });
      expect(list.status).toBe(200);
      const listed = (await list.json()) as Array<Record<string, unknown>>;
      expect(listed.find((account) => account.id === localId)).toMatchObject({
        providerId: "github",
        accountId: "583231",
        accountTier: "octo_tw",
      });
      const token = await postJson(
        s.b,
        s.profile.origin,
        "/get-access-token",
        { accountId: localId },
        { cookie: local.cookie },
      );
      expect(token.status).toBe(200);
      expect(((await token.json()) as Record<string, unknown>).accessToken).toBe(
        requirePeer().accessTokens[0],
      );
      const unlink = await postJson(
        s.b,
        s.profile.origin,
        "/unlink-account",
        { accountId: localId },
        { cookie: local.cookie },
      );
      const unlinkText = await unlink.text();
      expect(unlink.status, unlinkText).toBe(200);
    });
    await runPair(linkedAccountsUuidProfile, async (s) => {
      const email = `uuid-${randomBytes(6).toString("hex")}@example.test`;
      const local = await createLocalUser(s, s.a, email);
      requirePeer().reset();
      requirePeer().setBehavior(githubBehavior(email));
      const link = await beginLinkHttp(s, s.a, local.cookie);
      const linked = await completeLink(s, link, local.cookie);
      expect(linked.headers.get("location")).toBe("/linked");
      const p = physicalFor(s.profile);
      const rows = await accountRows(s);
      const github = rows.find((row) => row[p.account.providerId] === "github")!;
      const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
      expect(uuid.test(String(github[p.account.id]))).toBe(true);
      const list = await getJson(s.b, "/list-accounts", { cookie: local.cookie });
      expect(list.status).toBe(200);
      const listed = (await list.json()) as Array<Record<string, unknown>>;
      expect(listed.some((account) => account.id === github[p.account.id])).toBe(true);
    });
  }, { timeout: 600_000 });
});

// ---------------------------------------------------------------------------
// Fixture provider direct paths: ID-token linking, gates, account fields hook
// failures and provider token edge cases.
// ---------------------------------------------------------------------------
describe("linked account fixture provider direct paths", () => {
  it("handles ID-token linking, gates, account fields and refresh edge cases", async () => {
    await runPair(linkedAccountsFixtureProfile, async (s) => {
      const email = `fixture-${randomBytes(6).toString("hex")}@example.test`;
      const local = await createLocalUser(s, s.a, email);
      const configured = (await s.a.direct("oauth.fixture.configure", {
        id: "fixture",
        supportsIdToken: true,
        supportsRefresh: true,
        profile: {
          name: "Fixture User",
          email,
          emailVerified: true,
          subject: "fixture-subject",
          data: { source: "fixture" },
        },
        accountFields: {
          someAccountField: "from-fixture",
          providerId: "attacker-provider",
          accountId: "attacker-account",
          notDeclared: "ignored",
          serverOwnedField: "ignored",
        },
      })) as { ok: boolean };
      expect(configured.ok).toBe(true);

      // ID-token link success stores tokens and filtered account fields.
      const linked = (await s.a.direct("linked.direct.linkSocial", {
        cookie: local.cookie,
        body: {
          provider: "fixture",
          idToken: {
            token: "valid-id-token",
            accessToken: "fixture-access",
            refreshToken: "fixture-refresh",
          },
        },
      })) as { ok: boolean; value?: Record<string, unknown> };
      expect(linked.ok).toBe(true);
      expect(linked.value).toEqual({ url: "", status: true, redirect: false });
      const p = physicalFor(s.profile);
      const fixtureRow = (await accountRows(s)).find(
        (account) => account[p.account.providerId] === "fixture",
      )!;
      expect(fixtureRow[p.account.accountId]).toBe("fixture-subject");
      expect(fixtureRow[p.account.accessToken]).toBe("fixture-access");
      expect(fixtureRow[p.account.refreshToken]).toBe("fixture-refresh");
      expect(fixtureRow[p.account.idToken]).toBe("valid-id-token");
      expect(fixtureRow["someAccountField"]).toBe("from-fixture");
      expect(fixtureRow["serverOwnedField"]).toBeNull();
      const linkedUser = (await userRows(s)).find((row) => row[p.user.id] === local.userId)!;
      expect(linkedUser[p.user.name]).toBe("Fixture User");
      const recorded = (await s.a.direct("oauth.fixture.last", {})) as {
        tokens?: Record<string, unknown>;
        profile?: Record<string, unknown>;
      };
      expect(recorded.tokens).toMatchObject({
        idToken: "valid-id-token",
        accessToken: "fixture-access",
        refreshToken: "fixture-refresh",
      });
      expect(recorded.profile).toMatchObject({
        name: "Fixture User",
        email,
        emailVerified: true,
      });

      // Linking the same account again updates tokens/fields.
      await s.a.direct("oauth.fixture.configure", {
        profile: {
          name: "Fixture User",
          email,
          emailVerified: true,
          subject: "fixture-subject",
        },
        accountFields: { someAccountField: "updated-fixture" },
      });
      const again = (await s.a.direct("linked.direct.linkSocial", {
        cookie: local.cookie,
        body: { provider: "fixture", idToken: { token: "valid-id-token-2" } },
      })) as { ok: boolean; value?: Record<string, unknown> };
      expect(again.ok).toBe(true);
      const updatedRow = (await accountRows(s)).find(
        (account) => account[p.account.providerId] === "fixture",
      )!;
      expect(updatedRow[p.account.idToken]).toBe("valid-id-token-2");
      expect(updatedRow["someAccountField"]).toBe("updated-fixture");
      const facadeFixtureId = String(updatedRow[p.account.id]);

      // Typed façade operations exercise api_account_info/get_access_token/
      // refresh_token/list_accounts/link_social/unlink_account.
      const facadeInfo = (await s.a.direct("linked.facade.accountInfo", {
        cookie: local.cookie,
        query: { accountId: facadeFixtureId },
      })) as { ok: boolean; value?: Record<string, unknown> };
      expect(facadeInfo.ok).toBe(true);
      expect(facadeInfo.value?.account).toEqual({
        id: facadeFixtureId,
        providerId: "fixture",
        accountId: "fixture-subject",
      });
      const facadeToken = (await s.a.direct("linked.facade.getAccessToken", {
        cookie: local.cookie,
        body: { accountId: facadeFixtureId },
      })) as { ok: boolean; value?: Record<string, unknown> };
      expect(facadeToken.ok).toBe(true);
      expect(facadeToken.value?.accessToken).toBe("fixture-access");
      const facadeRefresh = (await s.a.direct("linked.facade.refreshToken", {
        cookie: local.cookie,
        body: { accountId: facadeFixtureId },
      })) as { ok: boolean; value?: Record<string, unknown> };
      expect(facadeRefresh.ok).toBe(true);
      expect(facadeRefresh.value).toMatchObject({
        accessToken: "fixture-refreshed-access-token",
        refreshToken: "fixture-refreshed-refresh-token",
        providerId: "fixture",
        accountId: facadeFixtureId,
      });
      const facadeList = (await s.a.direct("linked.facade.listAccounts", {
        cookie: local.cookie,
      })) as { ok: boolean; value?: Array<Record<string, unknown>> };
      expect(facadeList.ok).toBe(true);
      expect(
        (facadeList.value ?? []).some((account) => account.id === facadeFixtureId),
      ).toBe(true);
      const facadeLink = (await s.a.direct("linked.facade.linkSocial", {
        cookie: local.cookie,
        body: {
          provider: "fixture",
          idToken: { token: "facade-token" },
        },
      })) as { ok: boolean; value?: Record<string, unknown> };
      expect(facadeLink.ok).toBe(true);
      expect(facadeLink.value).toEqual({
        url: "",
        redirect: false,
        status: true,
      });
      const facadeUpdated = (await accountRows(s)).find(
        (account) => String(account[p.account.id]) === facadeFixtureId,
      )!;
      expect(facadeUpdated[p.account.idToken]).toBe("facade-token");
      // Restore the token expected by the update-fields test path.
      await s.a.direct("oauth.fixture.configure", {
        profile: {
          name: "Fixture User",
          email,
          emailVerified: true,
          subject: "fixture-subject",
        },
        accountFields: { someAccountField: "updated-fixture" },
      });
      await s.a.direct("linked.facade.linkSocial", {
        cookie: local.cookie,
        body: { provider: "fixture", idToken: { token: "valid-id-token-2" } },
      });
      await s.a.direct("oauth.fixture.configure", {
        profile: {
          name: "Unlink Me",
          email,
          emailVerified: true,
          subject: "fixture-unlink",
        },
      });
      const facadeLink2 = (await s.a.direct("linked.facade.linkSocial", {
        cookie: local.cookie,
        body: { provider: "fixture", idToken: { token: "unlink-token" } },
      })) as { ok: boolean };
      expect(facadeLink2.ok).toBe(true);
      const unlinkRow = (await accountRows(s)).find(
        (account) => account[p.account.accountId] === "fixture-unlink",
      )!;
      const facadeUnlink = (await s.a.direct("linked.facade.unlinkAccount", {
        cookie: local.cookie,
        body: { accountId: unlinkRow[p.account.id] },
      })) as { ok: boolean; value?: Record<string, unknown> };
      expect(facadeUnlink.ok).toBe(true);
      expect(facadeUnlink.value).toEqual({ status: true });

      // Existing account owned by another user conflicts.
      const otherEmail = `fixture-other-${randomBytes(6).toString("hex")}@example.test`;
      const other = await createLocalUser(s, s.a, otherEmail);
      await s.a.direct("oauth.fixture.configure", {
        profile: {
          name: "Fixture User",
          email: otherEmail,
          emailVerified: true,
          subject: "fixture-subject",
        },
      });
      const conflict = (await s.a.direct("linked.direct.linkSocial", {
        cookie: other.cookie,
        body: { provider: "fixture", idToken: { token: "valid-id-token" } },
      })) as { ok: boolean; status?: number; code?: string };
      expect(conflict.ok).toBe(false);
      expect(conflict.status).toBe(409);
      expect(conflict.code).toBe("SOCIAL_ACCOUNT_ALREADY_LINKED");

      // Invalid token, nonce mismatch, missing email and invalid subject.
      await s.a.direct("oauth.fixture.configure", {
        validTokens: ["expected-token"],
        expectedNonce: "expected-nonce",
        profile: {
          name: "Fixture User",
          email,
          emailVerified: true,
          subject: "fixture-subject-2",
        },
      });
      const invalid = (await s.a.direct("linked.direct.linkSocial", {
        cookie: local.cookie,
        body: { provider: "fixture", idToken: { token: "wrong-token", nonce: "expected-nonce" } },
      })) as { ok: boolean; status?: number; code?: string };
      expect(invalid.status).toBe(401);
      expect(invalid.code).toBe("INVALID_TOKEN");
      const badNonce = (await s.a.direct("linked.direct.linkSocial", {
        cookie: local.cookie,
        body: { provider: "fixture", idToken: { token: "expected-token", nonce: "wrong" } },
      })) as { ok: boolean; code?: string };
      expect(badNonce.code).toBe("INVALID_TOKEN");

      await s.a.direct("oauth.fixture.configure", {
        profile: {
          name: "No Email",
          email: "",
          emailVerified: true,
          subject: "fixture-no-email",
        },
      });
      const noEmail = (await s.a.direct("linked.direct.linkSocial", {
        cookie: local.cookie,
        body: { provider: "fixture", idToken: { token: "any-token" } },
      })) as { ok: boolean; status?: number; code?: string };
      expect(noEmail.status).toBe(401);
      expect(noEmail.code).toBe("USER_EMAIL_NOT_FOUND");

      await s.a.direct("oauth.fixture.configure", {
        profile: {
          name: "No Subject",
          email,
          emailVerified: true,
          subject: "",
        },
      });
      const noSubject = (await s.a.direct("linked.direct.linkSocial", {
        cookie: local.cookie,
        body: { provider: "fixture", idToken: { token: "any-token" } },
      })) as { ok: boolean; status?: number; code?: string };
      expect(noSubject.status).toBe(401);
      expect(noSubject.code).toBe("FAILED_TO_GET_USER_INFO");

      // Untrusted provider with unverified email and different email gates.
      await s.a.direct("oauth.fixture.configure", {
        profile: {
          name: "Untrusted",
          email,
          emailVerified: false,
          subject: "fixture-untrusted",
        },
      });
      const untrusted = (await s.a.direct("linked.direct.linkSocial", {
        cookie: local.cookie,
        body: { provider: "fixture", idToken: { token: "any-token" } },
      })) as { ok: boolean; status?: number; code?: string };
      expect(untrusted.status).toBe(401);
      expect(untrusted.code).toBe("LINKING_NOT_ALLOWED");

      const differentEmail = `different-fixture-${randomBytes(6).toString("hex")}@example.test`;
      await s.a.direct("oauth.fixture.configure", {
        profile: {
          name: "Different",
          email: differentEmail,
          emailVerified: true,
          subject: "fixture-different",
        },
      });
      // The relaxed profile allows different emails; use a strict variant check
      // via default profile semantics would be covered elsewhere.
      const allowedDifferent = (await s.a.direct("linked.direct.linkSocial", {
        cookie: local.cookie,
        body: { provider: "fixture", idToken: { token: "any-token" } },
      })) as { ok: boolean };
      expect(allowedDifferent.ok).toBe(true);

      // Provider userInfo null -> accountInfo 401.
      const fixtureAccount = (await accountRows(s)).find(
        (account) => account[p.account.providerId] === "fixture",
      )!;
      await s.a.direct("oauth.fixture.configure", {
        userInfoNull: true,
        profile: {
          name: "Fixture",
          email,
          emailVerified: true,
          subject: String(fixtureAccount[p.account.accountId]),
        },
      });
      const infoNull = (await s.a.direct("linked.direct.accountInfo", {
        cookie: local.cookie,
        query: { accountId: fixtureAccount[p.account.id] },
      })) as { ok: boolean; status?: number; code?: string };
      expect(infoNull.status).toBe(401);
      expect(infoNull.code).toBe("FAILED_TO_GET_USER_INFO");

      // Refresh failure and no-refresh provider behavior.
      const fixtureId = String(fixtureAccount[p.account.id]);
      const expiredAt = new Date(Date.now() - 60_000).toISOString();
      await s.db.query(
        `UPDATE ${qt(p.schema, p.account.table)} SET ${qi(p.account.accessTokenExpiresAt)} = $1, ${qi(p.account.refreshToken)} = $2 WHERE ${qi(p.account.id)} = $3`,
        [expiredAt, "fixture-refresh-old", fixtureId],
      );
      await s.a.direct("oauth.fixture.configure", {
        refreshMode: "error_200",
        profile: { name: "Fixture", email, emailVerified: true, subject: "fixture-subject" },
      });
      const failedRefresh = (await s.a.direct("linked.direct.refreshToken", {
        cookie: local.cookie,
        body: { accountId: fixtureId },
      })) as { ok: boolean; status?: number; code?: string };
      expect(failedRefresh.status).toBe(400);
      expect(failedRefresh.code).toBe("FAILED_TO_REFRESH_ACCESS_TOKEN");
      await s.a.direct("oauth.fixture.configure", {
        supportsRefresh: false,
        profile: { name: "Fixture", email, emailVerified: true, subject: "fixture-subject" },
      });
      const noRefresh = (await s.a.direct("linked.direct.refreshToken", {
        cookie: local.cookie,
        body: { accountId: fixtureId },
      })) as { ok: boolean; status?: number; code?: string; message?: string };
      expect(noRefresh.status).toBe(400);
      expect(noRefresh.code).toBe("TOKEN_REFRESH_NOT_SUPPORTED");
      expect(noRefresh.message).toBe("Provider fixture does not support token refreshing.");

      // Provider account-fields hook throw on OAuth callback redirects.
      await s.a.direct("oauth.fixture.configure", {
        accountFieldsError: "hook exploded",
        profile: {
          name: "Hook Throw",
          email: `hook-${randomBytes(6).toString("hex")}@example.test`,
          emailVerified: true,
          subject: "fixture-hook-throw",
        },
      });
      const start = (await s.a.direct("linked.direct.signInSocial", {
        body: { provider: "fixture", callbackURL: "/done" },
      })) as {
        ok: boolean;
        value?: { url?: string };
        headers?: Array<[string, string]>;
      };
      expect(start.ok).toBe(true);
      const startUrl = start.value?.url ?? "";
      const state = new URL(startUrl).searchParams.get("state") ?? "";
      const stateHeader = (start.headers ?? []).find(
        ([name, value]) => name === "set-cookie" && cookieName(value) === "better-auth.state",
      );
      expect(stateHeader).toBeDefined();
      const hookCallback = (await s.a.direct("linked.direct.callback", {
        id: "fixture",
        code: "fixture-code",
        state,
        cookie: cookiePair(stateHeader![1]),
      })) as { ok: boolean; redirect?: boolean; location?: string };
      expect(hookCallback.ok).toBe(true);
      expect(hookCallback.redirect).toBe(true);
      expect(hookCallback.location).toContain("error=unable_to_get_user_info");
    });
  }, { timeout: 600_000 });
});

describe("linked account validateUserInfo actions and coverage gaps", () => {
  it("enforces create-user, wildcard and sign-in validateUserInfo actions", async () => {
    await runPair(linkedAccountsValidateCreateUserOAuthProfile, async (s) => {
      const email = `create-blocked-${randomBytes(6).toString("hex")}@example.test`;
      const blocked = await oauthSignIn(s, email);
      expect(blocked.response.status).toBe(302);
      expect(blocked.location).toContain("error=registration_blocked");
      expect(blocked.location).toContain("error_description=Registration+is+blocked");
      expect(await userRows(s)).toHaveLength(0);
      expect(await accountRows(s)).toHaveLength(0);
      // Email-password creation does not match the github-scoped rule.
      await signUpLocal(s, s.a, `allowed-${randomBytes(6).toString("hex")}@example.test`);
      expect(await userRows(s)).toHaveLength(1);
    });
    await runPair(linkedAccountsValidateCreateUserEmailProfile, async (s) => {
      const email = `email-blocked-${randomBytes(6).toString("hex")}@example.test`;
      // autoSignIn=false uses the opaque generic-duplicate success shape.
      const signup = await postJson(s.a, s.profile.origin, "/sign-up/email", {
        name: "Blocked User",
        email,
        password: "Local-pass-1234",
      });
      expect(signup.status).toBe(200);
      const signupBody = (await signup.json()) as { token?: unknown; user?: Record<string, unknown> };
      expect(signupBody.token).toBeNull();
      expect(signupBody.user?.email).toBe(email);
      expect(await userRows(s)).toHaveLength(0);
      const oauth = await oauthSignIn(s, email);
      expect(oauth.location).toContain("error=email_registration_blocked");
      expect(await userRows(s)).toHaveLength(0);
    });
    await runPair(linkedAccountsValidateCreateUserEmailStrictProfile, async (s) => {
      const email = `email-strict-${randomBytes(6).toString("hex")}@example.test`;
      const signup = await postJson(s.a, s.profile.origin, "/sign-up/email", {
        name: "Blocked User",
        email,
        password: "Local-pass-1234",
      });
      expect(signup.status).toBe(403);
      expect(await signup.json()).toMatchObject({
        code: "email_registration_blocked",
        message: "Email registration is blocked",
      });
      expect(await userRows(s)).toHaveLength(0);
    });
    await runPair(linkedAccountsValidateWildcardProfile, async (s) => {
      const email = `wildcard-${randomBytes(6).toString("hex")}@example.test`;
      const signup = await postJson(s.a, s.profile.origin, "/sign-up/email", {
        name: "Wildcard User",
        email,
        password: "Local-pass-1234",
      });
      expect(signup.status).toBe(200);
      expect(((await signup.json()) as { token?: unknown }).token).toBeNull();
      expect(await userRows(s)).toHaveLength(0);
      await s.a.direct("oauth.fixture.configure", {
        profile: { name: "Fixture", email, emailVerified: true, subject: "wildcard-subject" },
      });
      const idTokenSignIn = (await s.a.direct("linked.direct.signInSocial", {
        body: { provider: "fixture", idToken: { token: "valid-token" } },
      })) as { ok: boolean; status?: number; code?: string; message?: string };
      expect(idTokenSignIn.ok).toBe(false);
      expect(idTokenSignIn.status).toBe(403);
      expect(idTokenSignIn.code).toBe("blocked_all");
      expect(idTokenSignIn.message).toBe("All provisioning is blocked");
    });
    await runPair(linkedAccountsValidateSignInProfile, async (s) => {
      const email = `signin-blocked-${randomBytes(6).toString("hex")}@example.test`;
      const first = await oauthSignIn(s, email);
      expect(first.location).toBe("/done");
      expect(await userRows(s)).toHaveLength(1);
      const second = await oauthSignIn(s, email);
      expect(second.response.status).toBe(302);
      expect(second.location).toContain("error=signin_blocked");
      expect(second.location).toContain("error_description=Sign-in+is+blocked");
    });
  }, { timeout: 600_000 });

  it("covers link provider/id-token/different-email/linking-failed paths and omitted transforms", async () => {
    await runPair(linkedAccountsLinkProfile, async (s) => {
      const email = `link-errors-${randomBytes(6).toString("hex")}@example.test`;
      const local = await createLocalUser(s, s.a, email);
      const missingProvider = await postJson(
        s.a,
        s.profile.origin,
        "/link-social",
        { provider: "not-a-provider", callbackURL: "/linked" },
        { cookie: local.cookie },
      );
      expect(missingProvider.status).toBe(404);
      expect(await missingProvider.json()).toMatchObject({ code: "PROVIDER_NOT_FOUND" });
      const unsupportedIdToken = await postJson(
        s.a,
        s.profile.origin,
        "/link-social",
        { provider: "github", callbackURL: "/linked", idToken: { token: "token" } },
        { cookie: local.cookie },
      );
      expect(unsupportedIdToken.status).toBe(404);
      expect(await unsupportedIdToken.json()).toMatchObject({ code: "ID_TOKEN_NOT_SUPPORTED" });
    });
    await runPair(linkedAccountsFieldsProfile, async (s) => {
      const email = `different-idtoken-${randomBytes(6).toString("hex")}@example.test`;
      const local = await createLocalUser(s, s.a, email);
      await s.a.direct("oauth.fixture.configure", {
        profile: {
          name: "Different",
          email: `other-${randomBytes(6).toString("hex")}@example.test`,
          emailVerified: true,
          subject: "different-subject",
        },
      });
      const different = (await s.a.direct("linked.direct.linkSocial", {
        cookie: local.cookie,
        body: { provider: "fixture", idToken: { token: "valid-token" } },
      })) as { ok: boolean; status?: number; code?: string };
      expect(different.ok).toBe(false);
      expect(different.status).toBe(401);
      expect(different.code).toBe("LINKING_DIFFERENT_EMAILS_NOT_ALLOWED");

      // Provider account-field hook throw on ID-token link maps to 500.
      await s.a.direct("oauth.fixture.configure", {
        accountFieldsError: "hook exploded",
        profile: { name: "Hook Throw", email, emailVerified: true, subject: "hook-subject" },
      });
      const hookThrow = (await s.a.direct("linked.direct.linkSocial", {
        cookie: local.cookie,
        body: { provider: "fixture", idToken: { token: "valid-token" } },
      })) as { ok: boolean; status?: number; code?: string };
      expect(hookThrow.ok).toBe(false);
      expect(hookThrow.status).toBe(500);

      // Omitted transformed fields follow adapter create semantics.
      const omittedEmail = `omitted-fields-${randomBytes(6).toString("hex")}@example.test`;
      const omitted = await oauthSignIn(s, omittedEmail, {
        profile: {
          login: "omitted",
          id: 444444,
          name: "Omitted Fields",
          email: omittedEmail,
          blog: undefined,
          twitter_username: undefined,
        },
      });
      expect(omitted.location).toBe("/done");
      const p = physicalFor(s.profile);
      const row = (await accountRows(s)).find(
        (account) => account[p.account.accountId] === "444444",
      )!;
      expect(row["checkedField"]).toBe("undefined");
      expect(row["prefixedField"]).toBe("prefix:undefined");
    });
    await runPair(linkedAccountsUniqueFieldProfile, async (s) => {
      const email1 = `unique-a-${randomBytes(6).toString("hex")}@example.test`;
      const email2 = `unique-b-${randomBytes(6).toString("hex")}@example.test`;
      const user1 = await createLocalUser(s, s.a, email1);
      const user2 = await createLocalUser(s, s.a, email2);
      await s.a.direct("oauth.fixture.configure", {
        accountFields: { uniqueField: "duplicate-value" },
        profile: { name: "Unique A", email: email1, emailVerified: true, subject: "unique-a" },
      });
      const first = (await s.a.direct("linked.direct.linkSocial", {
        cookie: user1.cookie,
        body: { provider: "fixture", idToken: { token: "valid-a" } },
      })) as { ok: boolean };
      expect(first.ok).toBe(true);
      await s.a.direct("oauth.fixture.configure", {
        accountFields: { uniqueField: "duplicate-value" },
        profile: { name: "Unique B", email: email2, emailVerified: true, subject: "unique-b" },
      });
      const second = (await s.a.direct("linked.direct.linkSocial", {
        cookie: user2.cookie,
        body: { provider: "fixture", idToken: { token: "valid-b" } },
      })) as { ok: boolean; status?: number; code?: string; message?: string };
      expect(second.ok).toBe(false);
      expect(second.status).toBe(417);
      expect(second.code).toBe("LINKING_FAILED");
      expect(second.message).toBe("Account not linked - unable to create account");
    });
  }, { timeout: 600_000 });
});

// ---------------------------------------------------------------------------
// Profile/TOML validation, startup rejection and final registry inventory.
// ---------------------------------------------------------------------------
describe("linked account profile, startup and registry inventory", () => {
  it("renders account field fixtures and validateUserInfo into host TOML", () => {
    const fieldsToml = renderBloodHostConfig(linkedAccountsFieldsProfile);
    expect(fieldsToml).toContain('validator = "email"');
    expect(fieldsToml).toContain('transform = "lowercase"');
    expect(fieldsToml).toContain('transform = "prefix"');
    expect(fieldsToml).toContain('transform_prefix = "prefix:"');
    const validateToml = renderBloodHostConfig(linkedAccountsValidateUserInfoProfile);
    expect(validateToml).toContain("[auth.user.validate_user_info]");
    expect(validateToml).toContain('action = "link-account"');
    expect(validateToml).toContain('provider_id = "github"');
    expect(validateToml).toContain('error_code = "domain_blocked"');
    expect(validateToml).toContain(
      'error_description = "This email domain is not allowed"',
    );
  });

  it("rejects unsupported validateUserInfo callbacks and field fixtures", () => {
    const base = linkedAccountsFieldsProfile;
    const withUser = (validateUserInfo: unknown): Profile =>
      ({
        ...base,
        options: {
          ...(base.options as Record<string, unknown>),
          user: { validateUserInfo },
        },
      }) as unknown as Profile;
    expect(() =>
      referenceProfile(withUser(() => undefined)),
    ).toThrow(/validateUserInfo/i);
    expect(() =>
      referenceProfile(withUser({ unknownKey: true })),
    ).toThrow(/validateUserInfo/i);
    expect(() =>
      referenceProfile(withUser({ action: "delete-user" })),
    ).toThrow(/action/i);
    const badField = {
      ...base,
      id: "bad-field",
      options: {
        ...(base.options as Record<string, unknown>),
        account: {
          ...((base.options as Record<string, unknown>).account as Record<string, unknown>),
          additionalFields: {
            checked: {
              type: "string",
              validator: { kind: "regex" },
            },
          },
        },
      } as Profile["options"],
    } as Profile;
    expect(() => renderBloodHostConfig(badField)).toThrow(/validator/i);
  });

  it(
    "rejects invalid account field/validateUserInfo TOML at startup without leaking secrets",
    async () => {
      const hosts = await ensureBloodHosts();
      const directory = await mkdtemp("/tmp/opencode/linked-accounts-startup-");
      const secret = randomBytes(24).toString("hex");
      const dbPassword = "synthetic-linked-startup-password";
      const fieldsBase = renderBloodHostConfig(linkedAccountsFieldsProfile);
      const validateBase = renderBloodHostConfig(linkedAccountsValidateUserInfoProfile);
      const cases: Array<{ label: string; toml: string; code: string }> = [
        {
          label: "unknown-validator",
          toml: fieldsBase.replace('validator = "email"', 'validator = "regex"'),
          code: "invalid_config",
        },
        {
          label: "unknown-transform",
          toml: fieldsBase.replace('transform = "lowercase"', 'transform = "reverse"'),
          code: "invalid_config",
        },
        {
          label: "missing-transform-prefix",
          toml: fieldsBase.replace('transform_prefix = "prefix:"\n', ""),
          code: "invalid_config",
        },
        {
          label: "unknown-validate-user-key",
          toml: validateBase.replace(
            "[auth.user.validate_user_info]\n",
            "[auth.user.validate_user_info]\nunknown_key = true\n",
          ),
          code: "unknown_config_key",
        },
        {
          label: "unknown-user-table-key",
          toml: validateBase.replace(
            "[auth.user.validate_user_info]\n",
            "[auth.user]\nunknown_key = true\n\n[auth.user.validate_user_info]\n",
          ),
          code: "unknown_config_key",
        },
        {
          label: "invalid-validate-action",
          toml: validateBase.replace(
            'action = "link-account"',
            'action = "delete-user"',
          ),
          code: "invalid_config",
        },
      ];
      try {
        for (const entry of cases) {
          const configPath = join(directory, `${entry.label}.toml`);
          await writeFile(configPath, entry.toml, { encoding: "utf8", mode: 0o600 });
          const env: NodeJS.ProcessEnv = {
            ...process.env,
            BETTER_AUTH_URL: "http://127.0.0.1:4317",
            BETTER_AUTH_SECRET: secret,
            DATABASE_URL: `postgresql://postgres:${dbPassword}@127.0.0.1:1/synthetic`,
          };
          delete env.BETTER_AUTH_SECRETS;
          for (const binary of [hosts.probe, hosts.server]) {
            const result = await runProcess(binary, ["serve", configPath], env);
            expect(result.code, `${entry.label} ${binary}`).toBe(1);
            expect(result.stderr).toContain(entry.code);
            expect(result.stderr).not.toContain(secret);
            expect(result.stderr).not.toContain(dbPassword);
            expect(result.stderr).not.toContain(CLIENT_SECRET);
          }
        }
      } finally {
        await rm(directory, { recursive: true, force: true });
      }
    },
    { timeout: 120_000 },
  );

  it("matches the pinned core registry inventory and keeps setPassword library-only", async () => {
    await runPair(linkedAccountsAccountCookieProfile, async (s) => {
      const bloodSide =
        s.pairing.a === "blood" ? s.a : s.pairing.b === "blood" ? s.b : null;
      if (bloodSide === null) {
        const referenceSummary = (await s.a.direct("registry.inventory", {})) as {
          operations: Array<Record<string, unknown>>;
        };
        expect(referenceSummary.operations.length).toBeGreaterThan(0);
        return;
      }
      const summary = (await bloodSide.direct("registry.inventory", {})) as {
        operations: Array<{
          id: string;
          method: string;
          path: string;
          visibility: string;
          policy: string;
          errors: string[];
          input_type: string;
          output_type: string;
        }>;
        public_types: string[];
        public_type_defs: Array<{
          name: string;
          fields: Array<{ name: string; type_name: string; optional: boolean }>;
          array: boolean;
          item_type: string;
        }>;
        features: string[];
      };
      expect(summary.features).toContain("accounts");
      expect(summary.public_types).toContain("LinkSocialAccountInput");
      expect(summary.public_types).toContain("RefreshTokenOutput");
      expect(summary.public_types).toContain("AccountSummary");
      expect(summary.public_types).toContain("AccountRef");
      const typeDef = (name: string) =>
        summary.public_type_defs.find((entry) => entry.name === name);
      const listOutputType = typeDef("ListUserAccountsOutput");
      expect(listOutputType).toBeDefined();
      expect(listOutputType!.array).toBe(true);
      expect(listOutputType!.item_type).toBe("AccountSummary");
      expect(listOutputType!.fields).toEqual([]);
      expect(typeDef("AccountSummary")?.fields.map((field) => field.name)).toEqual([
        "id",
        "providerId",
        "createdAt",
        "updatedAt",
        "accountId",
        "userId",
        "scopes",
      ]);
      expect(typeDef("AccountRef")?.fields.map((field) => field.name)).toEqual([
        "id",
        "providerId",
        "accountId",
      ]);
      expect(typeDef("AccountInfoOutput")?.fields).toEqual([
        { name: "user", type_name: "AccountInfoUser", optional: false },
        { name: "data", type_name: "json", optional: false },
        { name: "account", type_name: "AccountRef", optional: false },
      ]);
      const httpOps = summary.operations.filter(
        (op) => op.visibility === "public" && op.path.length > 0,
      );
      const paths = new Set(httpOps.map((op) => op.path));
      const pairs = new Set(httpOps.map((op) => `${op.method} ${op.path}`));
      expect(paths.size).toBe(30);
      expect(pairs.size).toBe(32);
      // GET/POST method variants are split into separate dispatch ids; the
      // pinned inventory counts 31 logical operations (30 HTTP + setPassword).
      const alias = new Map<string, string>([
        ["session.get", "getSession"],
        ["session.post", "getSession"],
        ["signup.email", "signUpEmail"],
        ["signin.email", "signInEmail"],
        ["session.list", "listSessions"],
        ["session.revoke", "revokeSession"],
        ["session.revoke_all", "revokeSessions"],
        ["session.revoke_others", "revokeOtherSessions"],
        ["signout", "signOut"],
        ["email.send_verification", "sendVerificationEmail"],
        ["email.verify", "verifyEmail"],
        ["email.change", "changeEmail"],
        ["error.page", "error"],
        ["resetPasswordCallback", "requestPasswordResetCallback"],
        ["callbackOAuthPost", "callbackOAuth"],
      ]);
      const logical = new Set(
        summary.operations.map((op) => alias.get(op.id) ?? op.id),
      );
      expect(logical.size).toBe(31);
      const setPassword = summary.operations.find((op) => op.id === "setPassword");
      expect(setPassword).toBeDefined();
      expect(setPassword!.visibility).toBe("private");
      expect(setPassword!.path).toBe("");
      expect(setPassword!.errors).toEqual(
        expect.arrayContaining([
          "PASSWORD_ALREADY_SET",
          "PASSWORD_TOO_LONG",
          "PASSWORD_TOO_SHORT",
          "UNAUTHORIZED",
        ]),
      );
      const requiredOps: Array<[string, string, string, string, string]> = [
        ["listUserAccounts", "GET", "/list-accounts", "ListUserAccountsInput", "ListUserAccountsOutput"],
        ["linkSocialAccount", "POST", "/link-social", "LinkSocialAccountInput", "LinkSocialAccountOutput"],
        ["unlinkAccount", "POST", "/unlink-account", "UnlinkAccountInput", "UnlinkAccountOutput"],
        ["accountInfo", "GET", "/account-info", "AccountInfoInput", "AccountInfoOutput"],
        ["getAccessToken", "POST", "/get-access-token", "GetAccessTokenInput", "GetAccessTokenOutput"],
        ["refreshToken", "POST", "/refresh-token", "RefreshTokenInput", "RefreshTokenOutput"],
      ];
      for (const [id, method, path, inputType, outputType] of requiredOps) {
        const op = summary.operations.find((candidate) => candidate.id === id);
        expect(op, id).toBeDefined();
        expect(op!.method).toBe(method);
        expect(op!.path).toBe(path);
        expect(op!.visibility).toBe("public");
        expect(op!.input_type).toBe(inputType);
        expect(op!.output_type).toBe(outputType);
      }
      const pinned = JSON.parse(
        await (
          await import("node:fs/promises")
        ).readFile(
          join(process.cwd(), "contracts/1.7.31.json"),
          "utf8",
        ),
      ) as {
        rows: Array<{
          feature: string;
          operation: string;
          method: string;
          path: string;
          visibility: string;
          mode: string;
          publicErrors: string[];
        }>;
      };
      const pinnedCore = pinned.rows.filter(
        (row) =>
          row.feature === "core" &&
          (row.mode === "http" || row.mode === "library"),
      );
      const pinnedLogical = new Set(pinnedCore.map((row) => row.operation));
      expect(pinnedLogical.size).toBe(31);
      expect(logical).toEqual(pinnedLogical);
      for (const [bloodId, pinnedName] of alias) {
        expect(
          summary.operations.some((op) => op.id === bloodId),
          `alias key ${bloodId}`,
        ).toBe(true);
        expect(pinnedLogical.has(pinnedName), `alias value ${pinnedName}`).toBe(
          true,
        );
      }
      const pinnedHttp = pinnedCore.filter((row) => row.mode === "http");
      expect(new Set(pinnedHttp.map((row) => `${row.method} ${row.path}`))).toEqual(
        pairs,
      );
      const bloodByPair = new Map(
        summary.operations.map((op) => [`${op.method} ${op.path}`, op]),
      );
      for (const row of pinnedCore) {
        if (row.mode === "library") {
          const op = summary.operations.find((candidate) => candidate.id === row.operation);
          expect(op, row.operation).toBeDefined();
          expect(op!.visibility).toBe("private");
          for (const code of row.publicErrors) {
            expect(op!.errors).toContain(code);
          }
          continue;
        }
        const op = bloodByPair.get(`${row.method} ${row.path}`);
        expect(op, `${row.method} ${row.path}`).toBeDefined();
        for (const code of row.publicErrors) {
          expect(op!.errors, `${row.operation}:${code}`).toContain(code);
        }
      }
      const exactPairs = new Set([
        "GET /list-accounts",
        "POST /link-social",
        "POST /unlink-account",
        "GET /account-info",
        "POST /get-access-token",
        "POST /refresh-token",
      ]);
      for (const row of pinnedHttp) {
        const pair = `${row.method} ${row.path}`;
        if (!exactPairs.has(pair)) continue;
        const op = bloodByPair.get(pair);
        expect(op, pair).toBeDefined();
        expect([...(op!.errors ?? [])].sort(), pair).toEqual(
          [...row.publicErrors].sort(),
        );
      }
    });
  }, { timeout: 120_000 });
});

function runProcess(
  binary: string,
  args: readonly string[],
  env: NodeJS.ProcessEnv,
): Promise<{ code: number | null; stdout: string; stderr: string }> {
  return new Promise((resolveRun) => {
    const child = spawn(binary, [...args], {
      env,
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout?.on("data", (chunk: Buffer) => {
      stdout += chunk.toString("utf8");
    });
    child.stderr?.on("data", (chunk: Buffer) => {
      stderr += chunk.toString("utf8");
    });
    child.once("error", (error) => {
      resolveRun({ code: null, stdout, stderr: `${stderr}\n${error.message}` });
    });
    child.once("exit", (code) => {
      resolveRun({ code, stdout, stderr });
    });
  });
}
