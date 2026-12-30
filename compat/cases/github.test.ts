import { spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "bun:test";
import { renderBloodHostConfig } from "../harness/blood.js";
import { closeDatabaseFixture } from "../harness/database.js";
import {
  canFastSeedProfile,
  seedAuthenticatedUser,
} from "../harness/fast-seed.js";
import {
  generateDeliveryCertificates,
  startDeliverySink,
  type DeliveryCertificates,
  type DeliverySink,
} from "../harness/delivery-sink.js";
import { startGithubPeer, type GithubPeer } from "../harness/github-peer.js";
import { ensureBloodHosts } from "../harness/probes.js";
import { runPair, scenario, type Pair, type Side } from "../harness/pair.js";
import { referenceProfile, type Profile } from "../harness/profile.js";
import { record, type Trace } from "../harness/trace.js";
import {
  GITHUB_EMAIL_TEMPLATE,
  GITHUB_ENV,
  githubAccountCookieProfile,
  githubCacheOffProfile,
  githubCookieStateProfile,
  githubDisableImplicitLinkingProfile,
  githubDisableImplicitSignUpProfile,
  githubDisableSignUpProfile,
  githubEncryptedTokensProfile,
  githubLinkAccountCookieProfile,
  githubLinkDisabledProfile,
  githubIssuerProfile,
  githubLinkRelaxedProfile,
  githubLinkStrictEmailProfile,
  githubOnApiErrorProfile,
  githubTrustedLinkProfile,
  githubLinkUntrustedProfile,
  githubMappedProfile,
  githubNonceProfile,
  githubOverrideProfile,
  githubProfile,
  githubRequireEmailVerificationProfile,
  githubRequireEmailVerificationSignInProfile,
  githubScopeProfile,
  githubServerContextProfile,
  githubSkipStateCheckProfile,
  githubUuidProfile,
  githubUpdateAccountFalseProfile,
} from "../profiles/github.js";

const CLIENT_ID = "synthetic-github-client-id";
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

function requireSink(): DeliverySink {
  if (!sink) throw new Error("delivery sink is not started");
  return sink;
}

function sideIsBloodStandalone(s: Pair, side: Side): boolean {
  const kind = side === s.a ? s.pairing.a : s.pairing.b;
  return kind === "blood" && s.pairing.bloodMode === "standalone";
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

/// Flip one middle character so tampering changes decoded bytes regardless of
/// hex case or trailing base64 padding bits.
function tamperedCookiePair(header: string): string {
  const pair = cookiePair(header);
  const equals = pair.indexOf("=");
  const start = equals >= 0 ? equals + 1 : 0;
  const mid = start + Math.floor((pair.length - start) / 2);
  for (let offset = 0; offset < pair.length - start; offset += 1) {
    const index =
      offset % 2 === 0 ? mid + offset / 2 : mid - (offset + 1) / 2;
    if (index < start || index >= pair.length) continue;
    const ch = pair[index]!;
    if (/^[0-9a-f]$/i.test(ch)) {
      const next = ch === "0" ? "1" : "0";
      return pair.slice(0, index) + next + pair.slice(index + 1);
    }
    if (/^[A-Za-z0-9_-]$/.test(ch)) {
      const next = ch === "A" ? "B" : "A";
      return pair.slice(0, index) + next + pair.slice(index + 1);
    }
  }
  throw new Error("could not tamper cookie value");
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

function cookieValue(header: string): string {
  const pair = cookiePair(header);
  const index = pair.indexOf("=");
  return index >= 0 ? pair.slice(index + 1) : "";
}

function signedToken(header: string): string {
  const decoded = decodeURIComponent(cookieValue(header));
  const dot = decoded.lastIndexOf(".");
  return dot >= 0 ? decoded.slice(0, dot) : decoded;
}

function expectExpiredCookie(cookies: string[], name: string): void {
  const found = cookies.find((cookie) => cookieName(cookie) === name);
  expect(found, `expected expired ${name}`).toBeDefined();
  expect(cookieValue(found!)).toBe("");
  expect(found!.toLowerCase()).toContain("max-age=0");
}

function expectSessionCookie(cookies: string[], name: string): void {
  const found = cookieNamed(cookies, name);
  expect(found.toLowerCase()).toContain("httponly");
  expect(found.toLowerCase()).toContain("samesite=lax");
  expect(found.toLowerCase()).toContain("path=/");
  expect(cookieValue(found).length).toBeGreaterThan(0);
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

type StartBody = {
  url: string;
  redirect: boolean;
};

async function beginGithub(
  s: Pair,
  side: Side,
  body: Record<string, unknown> = {},
): Promise<{ response: Response; body: StartBody; state: string; stateCookie: string }> {
  const response = await postJson(side, s.profile.origin, "/sign-in/social", {
    provider: "github",
    callbackURL: "/done",
    ...body,
  });
  expect(response.status).toBe(200);
  const parsed = (await response.json()) as StartBody;
  const state = new URL(parsed.url).searchParams.get("state") ?? "";
  expect(state.length).toBe(32);
  const cookies = setCookies(response);
  const stateCookie = cookies.find(
    (cookie) => cookieName(cookie) === "better-auth.state",
  ) ?? cookieNamed(cookies, "better-auth.oauth_state");
  return { response, body: parsed, state, stateCookie };
}

type CallbackResult = {
  response: Response;
  location: string | null;
  cookies: string[];
};

async function callbackGithub(
  side: Side,
  code: string,
  state: string,
  path = "/callback/github",
): Promise<CallbackResult> {
  const response = await side.get(
    `${path}?code=${encodeURIComponent(code)}&state=${encodeURIComponent(state)}`,
  );
  return {
    response,
    location: response.headers.get("location"),
    cookies: setCookies(response),
  };
}

type Physical = {
  schema: string;
  user: { table: string; id: string; name: string; email: string; emailVerified: string; image: string; company: string; internal: string };
  account: { table: string; id: string; accountId: string; providerId: string; userId: string; accessToken: string; refreshToken: string; idToken: string; accessTokenExpiresAt: string; refreshTokenExpiresAt: string; scope: string; accountTier: string };
  session: { table: string; id: string; token: string; userId: string; expiresAt: string };
  verification: { table: string; id: string; identifier: string; value: string; expiresAt: string };
};

function physicalFor(profile: Profile): Physical {
  if (profile.schema === "auth_alt") {
    return {
      schema: "auth_alt",
      user: {
        table: "app_user",
        id: "id",
        name: "full_name",
        email: "email_address",
        emailVerified: "email_verified",
        image: "avatar_url",
        company: "github_company",
        internal: "github_internal",
      },
      account: {
        table: "app_account",
        id: "id",
        accountId: "account_id",
        providerId: "provider_id",
        userId: "user_id",
        accessToken: "access_token",
        refreshToken: "refresh_token",
        idToken: "id_token",
        accessTokenExpiresAt: "access_token_expires_at",
        refreshTokenExpiresAt: "refresh_token_expires_at",
        scope: "scope_value",
        accountTier: "account_tier",
      },
      session: {
        table: "app_session",
        id: "id",
        token: "session_token",
        userId: "user_id",
        expiresAt: "expires_at",
      },
      verification: {
        table: "app_verification",
        id: "id",
        identifier: "identifier_value",
        value: "stored_value",
        expiresAt: "expires_at",
      },
    };
  }
  return {
    schema: "public",
    user: {
      table: "user",
      id: "id",
      name: "name",
      email: "email",
      emailVerified: "emailVerified",
      image: "image",
      company: "company",
      internal: "internal",
    },
    account: {
      table: "account",
      id: "id",
      accountId: "accountId",
      providerId: "providerId",
      userId: "userId",
      accessToken: "accessToken",
      refreshToken: "refreshToken",
      idToken: "idToken",
      accessTokenExpiresAt: "accessTokenExpiresAt",
      refreshTokenExpiresAt: "refreshTokenExpiresAt",
      scope: "scope",
      accountTier: "accountTier",
    },
    session: {
      table: "session",
      id: "id",
      token: "token",
      userId: "userId",
      expiresAt: "expiresAt",
    },
    verification: {
      table: "verification",
      id: "id",
      identifier: "identifier",
      value: "value",
      expiresAt: "expiresAt",
    },
  };
}

function qi(name: string): string {
  return `"${name.replaceAll('"', '""')}"`;
}

function qt(schema: string, table: string): string {
  return schema === "public" ? qi(table) : `${qi(schema)}.${qi(table)}`;
}

async function githubAccountRows(s: Pair): Promise<Array<Record<string, unknown>>> {
  const p = physicalFor(s.profile);
  return (await accountRows(s)).filter(
    (row) => row[p.account.providerId] === "github",
  );
}

async function accountRows(s: Pair): Promise<Array<Record<string, unknown>>> {
  const p = physicalFor(s.profile);
  const result = await s.db.query(
    `SELECT * FROM ${qt(p.schema, p.account.table)} ORDER BY ${qi(p.account.id)} ASC`,
  );
  return result.rows as Array<Record<string, unknown>>;
}

async function userRows(s: Pair): Promise<Array<Record<string, unknown>>> {
  const p = physicalFor(s.profile);
  const result = await s.db.query(
    `SELECT * FROM ${qt(p.schema, p.user.table)} ORDER BY ${qi(p.user.id)} ASC`,
  );
  return result.rows as Array<Record<string, unknown>>;
}

async function sessionRows(s: Pair): Promise<Array<Record<string, unknown>>> {
  const p = physicalFor(s.profile);
  const result = await s.db.query(
    `SELECT * FROM ${qt(p.schema, p.session.table)} ORDER BY ${qi(p.session.id)} ASC`,
  );
  return result.rows as Array<Record<string, unknown>>;
}

async function verificationRows(
  s: Pair,
): Promise<Array<Record<string, unknown>>> {
  const p = physicalFor(s.profile);
  const result = await s.db.query(
    `SELECT * FROM ${qt(p.schema, p.verification.table)} ORDER BY ${qi(p.verification.id)} ASC`,
  );
  return result.rows as Array<Record<string, unknown>>;
}

async function stateVerificationRow(
  s: Pair,
  state: string,
): Promise<Record<string, unknown> | undefined> {
  const p = physicalFor(s.profile);
  const result = await s.db.query(
    `SELECT * FROM ${qt(p.schema, p.verification.table)} WHERE ${qi(p.verification.identifier)} = $1 LIMIT 1`,
    [`auth-state:${state}`],
  );
  return result.rows[0] as Record<string, unknown> | undefined;
}

function decodeFormCookie(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}





async function signUpLocal(s: Pair, side: Side, email: string): Promise<void> {
  const opts = s.profile.options as Record<string, unknown>;
  const emailVerification = opts.emailVerification as
    | Record<string, unknown>
    | undefined;
  if (
    emailVerification?.sendOnSignUp !== true &&
    canFastSeedProfile(s.profile)
  ) {
    await seedAuthenticatedUser(s, {
      email,
      name: "Local User",
      password: "Local-pass-1234",
      emailVerified: false,
      createSession: false,
    });
    return;
  }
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
): Promise<string> {
  const signIn = await postJson(side, s.profile.origin, "/sign-in/email", {
    email,
    password: "Local-pass-1234",
  });
  expect(signIn.status).toBe(200);
  return cookiePair(cookieNamed(setCookies(signIn), "better-auth.session_token"));
}

type LinkBeginResult = {
  url: string;
  state: string;
  stateCookie: string;
  ok: boolean;
};

async function beginLink(
  side: Side,
  sessionCookie: string,
  callbackURL = "/linked",
): Promise<LinkBeginResult> {
  const response = (await side.direct("oauth.direct.linkBegin", {
    cookie: sessionCookie,
    callbackURL,
  })) as {
    ok: true;
    value: { url: string; redirect: boolean };
    headers?: Array<[string, string]>;
  };
  expect(response.ok).toBe(true);
  const state = new URL(response.value.url).searchParams.get("state") ?? "";
  expect(state.length).toBe(32);
  const stateHeader = (response.headers ?? []).find(
    ([name, value]) =>
      name.toLowerCase() === "set-cookie" &&
      (cookieName(value) === "better-auth.state" ||
        cookieName(value) === "better-auth.oauth_state"),
  );
  expect(stateHeader).toBeDefined();
  return {
    url: response.value.url,
    state,
    stateCookie: cookiePair(stateHeader![1]),
    ok: true,
  };
}

async function completeLink(
  s: Pair,
  sessionCookie: string,
  link: LinkBeginResult,
): Promise<Response> {
  const auth = requirePeer().authorizeFromUrl(link.url);
  return await s.b.request(
    `/callback/github?code=${encodeURIComponent(auth.code)}&state=${encodeURIComponent(link.state)}`,
    {
      method: "GET",
      headers: {
        cookie: `${sessionCookie}; ${link.stateCookie}`,
      },
    },
  );
}
async function verifyLocalEmail(
  s: Pair,
  side: Side,
  email: string,
): Promise<void> {
  requireSink().clearReceipts();
  const send = await postJson(side, s.profile.origin, "/send-verification-email", {
    email,
    callbackURL: "/verified",
  });
  expect(send.status).toBe(200);
  const receipt = requireSink().receipts.find(
    (entry) =>
      entry.recipient === email && entry.template === GITHUB_EMAIL_TEMPLATE,
  );
  expect(receipt).toBeDefined();
  const decoded = decodeURIComponent(receipt!.body);
  const match = /\/verify-email\?token=([^&\s]+)/.exec(decoded);
  expect(match).not.toBeNull();
  const verify = await side.get(
    `/verify-email?token=${encodeURIComponent(match![1]!)}`,
  );
  expect(verify.status).toBe(200);
  const body = (await verify.json()) as { status?: boolean };
  expect(body.status).toBe(true);
  const p = physicalFor(s.profile);
  const row = (await userRows(s)).find(
    (candidate) => candidate[p.user.email] === email,
  );
  expect(row?.[p.user.emailVerified]).toBe(true);
}
async function waitForHookEffect(s: Pair, name: string): Promise<Trace> {
  const deadline = Date.now() + 3000;
  for (;;) {
    const trace = await record(s);
    if (trace.effects.hooks.some((hook) => hook.name === name)) return trace;
    if (Date.now() > deadline) {
      expect(trace.effects.hooks.some((hook) => hook.name === name)).toBe(true);
      return trace;
    }
    await new Promise((resolveWait) => setTimeout(resolveWait, 20));
  }
}

function sha256Challenge(verifier: string): string {
  return createHash("sha256").update(verifier).digest("base64url");
}

scenario("github", async (s) => {
  const p = physicalFor(s.profile);
  requirePeer().reset();

  const startResponse = await postJson(s.a, s.profile.origin, "/sign-in/social", {
    provider: "github",
    callbackURL: "/done",
  });
  expect(startResponse.status).toBe(200);
  const start = (await startResponse.json()) as StartBody;
  expect(new URL(start.url).searchParams.get("code_challenge_method")).toBe(
    "S256",
  );
  expect(start.redirect).toBe(true);
  const startUrl = new URL(start.url);
  expect(startUrl.origin).toBe(requirePeer().url);
  expect(startUrl.pathname).toBe("/github/login/oauth/authorize");
  expect(startUrl.searchParams.get("response_type")).toBe("code");
  expect(startUrl.searchParams.get("client_id")).toBe(CLIENT_ID);
  expect(startUrl.searchParams.get("redirect_uri")).toBe(
    `${s.profile.origin}${s.profile.basePath}/callback/github`,
  );
  expect(startUrl.searchParams.get("scope")).toBe("read:user user:email");
  const state = startUrl.searchParams.get("state") ?? "";
  expect(state).toMatch(/^[A-Za-z0-9_-]{32}$/);
  const challenge = startUrl.searchParams.get("code_challenge") ?? "";
  expect(challenge).toMatch(/^[A-Za-z0-9_-]{43}$/);
  expect(startUrl.searchParams.has("nonce")).toBe(false);

  const startCookies = setCookies(startResponse);
  const stateCookie = cookieNamed(startCookies, "better-auth.state");
  expect(stateCookie).toContain("Max-Age=300");
  expect(stateCookie.toLowerCase()).toContain("httponly");
  expect(stateCookie.toLowerCase()).toContain("samesite=lax");
  expect(stateCookie.toLowerCase()).toContain("path=/");
  expect(signedToken(stateCookie)).toBe(state);

  const verification = await stateVerificationRow(s, state);
  expect(verification).toBeDefined();
  const stateValue = JSON.parse(
    String(verification![p.verification.value]),
  ) as Record<string, unknown>;
  expect(stateValue.oauthState).toBe(state);
  expect(stateValue.callbackURL).toBe("/done");
  expect(stateValue.codeVerifier).toMatch(/^[A-Za-z0-9_-]{128}$/);
  expect(sha256Challenge(String(stateValue.codeVerifier))).toBe(challenge);
  const expiresAt = Date.parse(String(verification![p.verification.expiresAt]));
  expect(Number.isFinite(expiresAt)).toBe(true);
  const now = Date.now();
  expect(expiresAt).toBeGreaterThan(now + 500_000);
  expect(expiresAt).toBeLessThan(now + 700_000);

  const auth = requirePeer().authorizeFromUrl(start.url);
  expect(auth.query.code_challenge).toBe(challenge);
  expect(requirePeer().issuedCodes.length).toBe(1);

  const callback = await callbackGithub(s.b, auth.code, state);
  expect(callback.response.status).toBe(302);
  expect(callback.location).toBe("/done");
  expect(callback.response.headers.get("content-type")).toBe("application/json");
  expect((await callback.response.text()).length).toBe(0);
  expectSessionCookie(callback.cookies, "better-auth.session_token");
  expectSessionCookie(callback.cookies, "better-auth.session_data");
  expectExpiredCookie(callback.cookies, "better-auth.state");
  expect(await stateVerificationRow(s, state)).toBeUndefined();

  const sessionResponse = await s.a.get("/get-session");
  expect(sessionResponse.status).toBe(200);
  const sessionBody = (await sessionResponse.json()) as {
    user?: Record<string, unknown>;
    session?: Record<string, unknown>;
  };
  expect(sessionBody.user?.emailVerified).toBe(true);
  expect(sessionBody.user?.email).toBe("octocat@example.test");
  expect(sessionBody.user?.name).toBe("The Octocat");
  expect(sessionBody.user?.image).toBe(
    "https://avatars.example.test/u/583231",
  );
  expect(sessionBody.user?.company).toBe("Octo Corp");
  expect(Object.prototype.hasOwnProperty.call(sessionBody.user ?? {}, "internal")).toBe(
    false,
  );

  const users = await userRows(s);
  expect(users).toHaveLength(1);
  const user = users[0]!;
  expect(user[p.user.email]).toBe("octocat@example.test");
  expect(user[p.user.emailVerified]).toBe(true);
  expect(user[p.user.company]).toBe("Octo Corp");
  expect(user[p.user.internal]).toBe("internal-default");

  const accounts = await accountRows(s);
  expect(accounts).toHaveLength(1);
  const account = accounts[0]!;
  const issuedToken = requirePeer().accessTokens[0]!;
  const issuedRefresh = requirePeer().refreshTokens[0]!;
  expect(account[p.account.providerId]).toBe("github");
  expect(account[p.account.accountId]).toBe("583231");
  expect(account[p.account.userId]).toBe(user[p.user.id]);
  expect(account[p.account.accessToken] === issuedToken).toBe(true);
  expect(account[p.account.refreshToken] === issuedRefresh).toBe(true);
  expect(account[p.account.scope]).toBe("read:user,user:email");
  expect(account[p.account.accountTier]).toBe("octo_tw");
  const tokenExpiry = Date.parse(String(account[p.account.accessTokenExpiresAt]));
  expect(Number.isFinite(tokenExpiry)).toBe(true);
  expect(tokenExpiry).toBeGreaterThan(now + 7 * 3600 * 1000);
  expect(tokenExpiry).toBeLessThan(now + 9 * 3600 * 1000);

  const sessions = await sessionRows(s);
  expect(sessions).toHaveLength(1);
  expect(sessions[0]![p.session.userId]).toBe(user[p.user.id]);

  expect(requirePeer().tokenRequests).toHaveLength(1);
  const tokenRequest = requirePeer().tokenRequests[0]!;
  expect(tokenRequest.method).toBe("POST");
  expect(tokenRequest.path).toBe("/github/login/oauth/access_token");
  expect(tokenRequest.contentType.toLowerCase()).toContain(
    "application/x-www-form-urlencoded",
  );
  expect(tokenRequest.headers.accept).toBe("application/json");
  expect(tokenRequest.body.grant_type).toBe("authorization_code");
  expect(tokenRequest.body.code).toBe(auth.code);
  expect(tokenRequest.body.redirect_uri).toBe(
    `${s.profile.origin}${s.profile.basePath}/callback/github`,
  );
  expect(tokenRequest.body.client_id).toBe(CLIENT_ID);
  expect(tokenRequest.body.client_secret).toBe(CLIENT_SECRET);
  expect(tokenRequest.body.code_verifier).toBe(String(stateValue.codeVerifier));

  expect(requirePeer().userRequests).toHaveLength(1);
  const userRequest = requirePeer().userRequests[0]!;
  expect(userRequest.headers.authorization === `Bearer ${issuedToken}`).toBe(
    true,
  );
  expect(userRequest.headers["user-agent"]).toBe("better-auth");
  expect(requirePeer().emailsRequests).toHaveLength(1);
  expect(
    requirePeer().emailsRequests[0]!.headers.authorization ===
      `Bearer ${issuedToken}`,
  ).toBe(true);
  expect(requirePeer().emailsRequests[0]!.headers["user-agent"]).toBe(
    "better-auth",
  );

  // Default configuration does not set account_data; private probe ops are
  // never mounted on the public handler.
  expect(
    callback.cookies.some((cookie) => cookieName(cookie).includes("account_data")),
  ).toBe(false);
  for (const operation of [
    "oauth.direct.state",
    "oauth.direct.begin",
    "oauth.direct.callback",
    "oauth.direct.linkBegin",
    "oauth.facade.begin",
    "oauth.facade.callback",
  ]) {
    const probeGet = await s.a.get(`/${operation}`);
    expect(probeGet.status).toBe(404);
    const probePost = await s.a.post(`/${operation}`, {});
    expect(probePost.status).toBe(404);
  }
  // Replaying the same callback cannot reuse the consumed state or code.
  const replay = await callbackGithub(s.b, auth.code, state);
  expect(replay.response.status).toBe(302);
  expect(replay.location).toBe(
    `${s.profile.origin}${s.profile.basePath}/error?error=state_mismatch`,
  );
  expect(requirePeer().tokenRequests).toHaveLength(1);
  expect(requirePeer().redirectTargetRequests).toBe(0);
});

// ---------------------------------------------------------------------------
// State storage, cookie strategy, POST-to-GET and callback error redirects.
// ---------------------------------------------------------------------------
describe("github state and callback handling", () => {
  it("uses an encrypted oauth_state cookie with 600s lifetime", async () => {
    await runPair(githubCookieStateProfile, async (s) => {
      requirePeer().reset();
      const start = await beginGithub(s, s.a);
      const startCookies = setCookies(start.response);
      const oauthStateCookie = cookieNamed(
        startCookies,
        "better-auth.oauth_state",
      );
      expect(oauthStateCookie).toContain("Max-Age=600");
      expect(oauthStateCookie.toLowerCase()).toContain("httponly");
      expect(oauthStateCookie.toLowerCase()).toContain("samesite=lax");
      expect((await verificationRows(s)).length).toBe(0);
      const rawEncrypted = decodeFormCookie(cookieValue(oauthStateCookie));
      const opened = await s.a.direct("openPurpose", {
        purpose: "oauth-state-cookie",
        value: rawEncrypted,
      });
      const payload = (
        typeof opened === "string" ? JSON.parse(opened) : opened
      ) as Record<string, unknown>;
      expect(payload.oauthState).toBe(start.state);
      expect(payload.callbackURL).toBe("/done");
      expect(payload.codeVerifier).toMatch(/^[A-Za-z0-9_-]{128}$/);
      const auth = requirePeer().authorizeFromUrl(start.body.url);
      const callback = await callbackGithub(s.b, auth.code, start.state);
      expect(callback.response.status).toBe(302);
      expect(callback.location).toBe("/done");
      expectExpiredCookie(callback.cookies, "better-auth.oauth_state");
      const session = (await (await s.a.get("/get-session")).json()) as {
        user?: { emailVerified?: boolean };
      };
      expect(session.user?.emailVerified).toBe(true);

      const defaultError = `${s.profile.origin}${s.profile.basePath}/error`;
      // Missing encrypted state cookie.
      requirePeer().reset();
      const missingFlow = await beginGithub(s, s.a);
      const missingAuth = requirePeer().authorizeFromUrl(missingFlow.body.url);
      const missingResp = await s.b.request(
        `/callback/github?code=${encodeURIComponent(missingAuth.code)}&state=${encodeURIComponent(missingFlow.state)}`,
        {
          method: "GET",
          credentials: "omit",
          headers: { cookie: "unrelated=1" },
        },
      );
      expect(missingResp.status).toBe(302);
      expect(missingResp.headers.get("location")).toBe(
        `${defaultError}?error=state_mismatch`,
      );
      // Tampered encrypted cookie fails decryption/parsing as state_invalid.
      requirePeer().reset();
      const tamperedFlow = await beginGithub(s, s.a);
      const tamperedAuth = requirePeer().authorizeFromUrl(tamperedFlow.body.url);
      const tamperedValue = tamperedCookiePair(tamperedFlow.stateCookie);
      const tamperedResp = await s.b.request(
        `/callback/github?code=${encodeURIComponent(tamperedAuth.code)}&state=${encodeURIComponent(tamperedFlow.state)}`,
        {
          method: "GET",
          credentials: "omit",
          headers: { cookie: tamperedValue },
        },
      );
      expect(tamperedResp.status).toBe(302);
      expect(tamperedResp.headers.get("location")).toBe(
        `${defaultError}?error=state_invalid`,
      );
      // Replaying a completed cookie-state callback cannot succeed again.
      requirePeer().reset();
      const replayFlow = await beginGithub(s, s.a);
      const replayAuth = requirePeer().authorizeFromUrl(replayFlow.body.url);
      const firstCallback = await callbackGithub(
        s.b,
        replayAuth.code,
        replayFlow.state,
      );
      expect(firstCallback.location).toBe("/done");
      const replay = await s.b.request(
        `/callback/github?code=${encodeURIComponent(replayAuth.code)}&state=${encodeURIComponent(replayFlow.state)}`,
        { method: "GET", credentials: "omit", headers: { cookie: "unrelated=1" } },
      );
      expect(replay.status).toBe(302);
      expect(replay.headers.get("location")).toBe(
        `${defaultError}?error=state_mismatch`,
      );

      // Expired encrypted state payload is rejected and clears the cookie.
      requirePeer().reset();
      const expiryFlow = await beginGithub(s, s.a);
      const expiryCookie = cookieNamed(
        setCookies(expiryFlow.response),
        "better-auth.oauth_state",
      );
      const expiryRaw = decodeFormCookie(cookieValue(expiryCookie));
      const openedExpiry = await s.a.direct("openPurpose", {
        purpose: "oauth-state-cookie",
        value: expiryRaw,
      });
      const expiryPayload = (
        typeof openedExpiry === "string"
          ? JSON.parse(openedExpiry)
          : openedExpiry
      ) as Record<string, unknown>;
      expiryPayload.expiresAt = 1;
      const resealed = (await s.a.direct("sealPurpose", {
        purpose: "oauth-state-cookie",
        plain: JSON.stringify(expiryPayload),
      })) as string;
      const expiryAuth = requirePeer().authorizeFromUrl(expiryFlow.body.url);
      const expiryResp = await s.b.request(
        `/callback/github?code=${encodeURIComponent(expiryAuth.code)}&state=${encodeURIComponent(expiryFlow.state)}`,
        {
          method: "GET",
          credentials: "omit",
          headers: {
            cookie: `better-auth.oauth_state=${encodeURIComponent(resealed)}`,
          },
        },
      );
      expect(expiryResp.status).toBe(302);
      expect(expiryResp.headers.get("location")).toBe(
        `${defaultError}?error=state_mismatch`,
      );
      expectExpiredCookie(setCookies(expiryResp), "better-auth.oauth_state");
    });
  }, { timeout: 600_000 });

  it("redirects callback errors and supports POST-to-GET form/json/query merging", async () => {
    await runPair(githubProfile, async (s) => {
      requirePeer().reset();
      const errorUrl = `${s.profile.origin}${s.profile.basePath}/error`;
      // Missing state.
      const missingState = await s.a.get("/callback/github?code=abc");
      expect(missingState.status).toBe(302);
      expect(missingState.headers.get("location")).toBe(
        `${errorUrl}?error=state_not_found`,
      );
      // Unknown provider after valid state parse.
      const unknown = await beginGithub(s, s.a);
      const unknownAuth = requirePeer().authorizeFromUrl(unknown.body.url);
      const unknownCallback = await callbackGithub(
        s.b,
        unknownAuth.code,
        unknown.state,
        "/callback/unknown",
      );
      expect(unknownCallback.response.status).toBe(302);
      expect(unknownCallback.location).toBe(
        `${errorUrl}?error=oauth_provider_not_found`,
      );

      // Provider error parameter wins before code exchange.
      const providerError = await beginGithub(s, s.a, {
        errorCallbackURL: "/oauth-error",
      });
      const errorCallback = await s.b.get(
        `/callback/github?error=access_denied&error_description=User%20denied&state=${encodeURIComponent(providerError.state)}`,
      );
      expect(errorCallback.status).toBe(302);
      expect(errorCallback.headers.get("location")).toBe(
        "/oauth-error?error=access_denied&error_description=User+denied",
      );
      expectExpiredCookie(setCookies(errorCallback), "better-auth.state");

      // Missing code.
      const noCodeFlow = await beginGithub(s, s.a, {
        errorCallbackURL: "/oauth-error",
      });
      const noCode = await s.b.get(
        `/callback/github?state=${encodeURIComponent(noCodeFlow.state)}`,
      );
      expect(noCode.status).toBe(302);
      expect(noCode.headers.get("location")).toBe(
        "/oauth-error?error=no_code",
      );

      // Invalid code maps to invalid_code.
      const invalidCodeFlow = await beginGithub(s, s.a, {
        errorCallbackURL: "/oauth-error",
      });
      const invalidCode = await callbackGithub(
        s.b,
        "not-a-valid-code",
        invalidCodeFlow.state,
      );
      expect(invalidCode.response.status).toBe(302);
      expect(invalidCode.location).toBe("/oauth-error?error=invalid_code");
      expect(requirePeer().tokenRequests.length).toBeGreaterThan(0);

      // Token endpoint redirect is refused (never followed).
      requirePeer().reset();
      requirePeer().setBehavior({ tokenBehavior: "redirect" });
      const redirectFlow = await beginGithub(s, s.a, {
        errorCallbackURL: "/oauth-error",
      });
      const redirectAuth = requirePeer().authorizeFromUrl(redirectFlow.body.url);
      const redirectResult = await callbackGithub(
        s.b,
        redirectAuth.code,
        redirectFlow.state,
      );
      expect(redirectResult.response.status).toBe(302);
      expect(redirectResult.location).toBe("/oauth-error?error=invalid_code");
      expect(requirePeer().redirectTargetRequests).toBe(0);

      // Provider token error JSON maps to invalid_code.
      requirePeer().reset();
      requirePeer().setBehavior({ tokenBehavior: "error_json" });
      const tokenErrorFlow = await beginGithub(s, s.a, {
        errorCallbackURL: "/oauth-error",
      });
      const tokenErrorAuth = requirePeer().authorizeFromUrl(tokenErrorFlow.body.url);
      const tokenError = await callbackGithub(
        s.b,
        tokenErrorAuth.code,
        tokenErrorFlow.state,
      );
      expect(tokenError.response.status).toBe(302);
      expect(tokenError.location).toBe("/oauth-error?error=invalid_code");

      // User info failure maps to unable_to_get_user_info.
      requirePeer().reset();
      requirePeer().setBehavior({ userBehavior: "status500" });
      const userFailFlow = await beginGithub(s, s.a, {
        errorCallbackURL: "/oauth-error",
      });
      const userFailAuth = requirePeer().authorizeFromUrl(userFailFlow.body.url);
      const userFail = await callbackGithub(
        s.b,
        userFailAuth.code,
        userFailFlow.state,
      );
      expect(userFail.response.status).toBe(302);
      expect(userFail.location).toBe(
        "/oauth-error?error=unable_to_get_user_info",
      );

      // Missing email maps to email_not_found.
      requirePeer().reset();
      requirePeer().setBehavior({ emails: [] });
      const noEmailFlow = await beginGithub(s, s.a, {
        errorCallbackURL: "/oauth-error",
      });
      const noEmailAuth = requirePeer().authorizeFromUrl(noEmailFlow.body.url);
      const noEmail = await callbackGithub(
        s.b,
        noEmailAuth.code,
        noEmailFlow.state,
      );
      expect(noEmail.response.status).toBe(302);
      expect(noEmail.location).toBe("/oauth-error?error=email_not_found");

      // Expired state uses the state's errorCallbackURL and clears the cookie.
      requirePeer().reset();
      const expiredFlow = await beginGithub(s, s.a, {
        errorCallbackURL: "/oauth-error",
      });
      const p = physicalFor(s.profile);
      const expiredRow = await stateVerificationRow(s, expiredFlow.state);
      expect(expiredRow).toBeDefined();
      const expiredValue = JSON.parse(
        String(expiredRow![p.verification.value]),
      ) as Record<string, unknown>;
      expiredValue.expiresAt = 1;
      await s.db.query(
        `UPDATE ${qt(p.schema, p.verification.table)} SET ${qi(p.verification.expiresAt)} = $1, ${qi(p.verification.value)} = $2 WHERE ${qi(p.verification.identifier)} = $3`,
        [
          "2000-01-01T00:00:00.000Z",
          JSON.stringify(expiredValue),
          `auth-state:${expiredFlow.state}`,
        ],
      );
      const expired = await callbackGithub(
        s.b,
        "any-code",
        expiredFlow.state,
      );
      expect(expired.response.status).toBe(302);
      expect(expired.location).toBe("/oauth-error?error=state_mismatch");
      expectExpiredCookie(expired.cookies, "better-auth.state");

      // Security mismatch: valid state row, wrong signed state cookie.
      requirePeer().reset();
      const mismatchFlow = await beginGithub(s, s.a, {
        errorCallbackURL: "/oauth-error",
      });
      const wrongCookie = tamperedCookiePair(mismatchFlow.stateCookie);
      const mismatchAuth = requirePeer().authorizeFromUrl(mismatchFlow.body.url);
      const mismatch = await s.b.request(
        `/callback/github?code=${encodeURIComponent(mismatchAuth.code)}&state=${encodeURIComponent(mismatchFlow.state)}`,
        {
          method: "GET",
          headers: { cookie: wrongCookie },
        },
      );
      expect(mismatch.status).toBe(302);
      expect(mismatch.headers.get("location")).toBe(
        "/oauth-error?error=state_mismatch",
      );

      // POST-to-GET: form body redirects to GET with defined params in schema order.
      requirePeer().reset();
      const formFlow = await beginGithub(s, s.a);
      const formAuth = requirePeer().authorizeFromUrl(formFlow.body.url);
      const postForm = await s.b.request("/callback/github", {
        method: "POST",
        credentials: "omit",
        headers: {
          "content-type": "application/x-www-form-urlencoded",
        },
        body: `code=${encodeURIComponent(formAuth.code)}&state=${encodeURIComponent(formFlow.state)}&ignored=1`,
      });
      expect(postForm.status).toBe(302);
      expect(postForm.headers.get("location")).toBe(
        `${s.profile.origin}${s.profile.basePath}/callback/github?code=${encodeURIComponent(formAuth.code)}&state=${encodeURIComponent(formFlow.state)}`,
      );
      expect((await postForm.text()).length).toBe(0);

      // POST JSON merges body and query, query overrides body.
      const postJsonResp = await s.b.request("/callback/github?state=query-wins", {
        method: "POST",
        credentials: "omit",
        headers: {
          "content-type": "application/json",
        },
        body: JSON.stringify({
          code: "json-code",
          state: "body-loses",
          iss: "issuer",
        }),
      });
      expect(postJsonResp.status).toBe(302);
      expect(postJsonResp.headers.get("location")).toBe(
        `${s.profile.origin}${s.profile.basePath}/callback/github?code=json-code&state=query-wins&iss=issuer`,
      );
    });
  }, { timeout: 600_000 });

  it("handles duplicate callback query and form keys like better-call", async () => {
    await runPair(githubProfile, async (s) => {
      // Duplicate unknown GET query keys are stripped without failing validation.
      requirePeer().reset();
      const unknownStart = await beginGithub(s, s.a);
      const unknownAuth = requirePeer().authorizeFromUrl(unknownStart.body.url);
      const unknownResp = await s.b.get(
        `/callback/github?code=${encodeURIComponent(unknownAuth.code)}&state=${encodeURIComponent(unknownStart.state)}&utm=a&utm=b`,
      );
      expect(unknownResp.status).toBe(302);
      expect(unknownResp.headers.get("location")).toBe("/done");
      const unknownSession = (await (await s.a.get("/get-session")).json()) as {
        user?: { emailVerified?: boolean };
      };
      expect(unknownSession.user?.emailVerified).toBe(true);

      // Duplicate schema-known GET query keys become arrays and fail schema parse.
      requirePeer().reset();
      const knownStart = await beginGithub(s, s.a);
      const knownAuth = requirePeer().authorizeFromUrl(knownStart.body.url);
      const knownResp = await s.b.get(
        `/callback/github?code=${encodeURIComponent(knownAuth.code)}&state=${encodeURIComponent(knownStart.state)}&state=${encodeURIComponent("other")}`,
      );
      expect(knownResp.status).toBe(400);
      const knownBody = (await knownResp.json()) as {
        code?: string;
        message?: string;
      };
      expect(knownBody.code).toBe("VALIDATION_ERROR");
      expect(knownBody.message).toBe(
        "[query.state] Invalid input: expected string, received array",
      );

      // Duplicate form fields last-win upstream, including known fields.
      requirePeer().reset();
      const formStart = await beginGithub(s, s.a);
      const formAuth = requirePeer().authorizeFromUrl(formStart.body.url);
      const formBody = [
        `state=${encodeURIComponent("wrong")}`,
        `state=${encodeURIComponent(formStart.state)}`,
        "code=bad-code",
        `code=${encodeURIComponent(formAuth.code)}`,
        "utm=a",
        "utm=b",
      ].join("&");
      const formResp = await s.b.request("/callback/github", {
        method: "POST",
        credentials: "omit",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: formBody,
      });
      expect(formResp.status).toBe(302);
      const formLocation = new URL(formResp.headers.get("location") ?? "");
      expect(formLocation.origin).toBe(s.profile.origin);
      expect(formLocation.pathname).toBe(
        `${s.profile.basePath}/callback/github`,
      );
      expect(formLocation.searchParams.get("state")).toBe(formStart.state);
      expect(formLocation.searchParams.get("code")).toBe(formAuth.code);
      const formGet = await s.b.request(
        `/callback/github${formLocation.search}`,
        {
          method: "GET",
          headers: { cookie: cookiePair(formStart.stateCookie) },
        },
      );
      expect(formGet.status).toBe(302);
      expect(formGet.headers.get("location")).toBe("/done");
    });
  }, { timeout: 600_000 });

  it("honors skipStateCookieCheck and cache-off session cookies", async () => {
    await runPair(githubSkipStateCheckProfile, async (s) => {
      requirePeer().reset();
      const start = await beginGithub(s, s.a);
      const auth = requirePeer().authorizeFromUrl(start.body.url);
      const callback = await s.b.request(
        `/callback/github?code=${encodeURIComponent(auth.code)}&state=${encodeURIComponent(start.state)}`,
        {
          method: "GET",
          headers: { cookie: "unrelated=1" },
        },
      );
      expect(callback.status).toBe(302);
      expect(callback.headers.get("location")).toBe("/done");
      const session = (await (await s.a.get("/get-session")).json()) as {
        user?: { emailVerified?: boolean };
      };
      expect(session.user?.emailVerified).toBe(true);
    });
    await runPair(githubCacheOffProfile, async (s) => {
      requirePeer().reset();
      const start = await beginGithub(s, s.a);
      const auth = requirePeer().authorizeFromUrl(start.body.url);
      const callback = await callbackGithub(s.b, auth.code, start.state);
      expect(callback.response.status).toBe(302);
      expect(
        callback.cookies.some((cookie) =>
          cookieName(cookie).includes("session_data"),
        ),
      ).toBe(false);
      expectSessionCookie(callback.cookies, "better-auth.session_token");
    });
  }, { timeout: 600_000 });

  it("rejects untrusted callback origins and preserves redirect URLs", async () => {
    await runPair(githubProfile, async (s) => {
      requirePeer().reset();
      for (const [field, code] of [
        ["callbackURL", "INVALID_CALLBACK_URL"],
        ["newUserCallbackURL", "INVALID_NEW_USER_CALLBACK_URL"],
        ["errorCallbackURL", "INVALID_ERROR_CALLBACK_URL"],
      ] as const) {
        const response = await postJson(s.a, s.profile.origin, "/sign-in/social", {
          provider: "github",
          callbackURL: "/done",
          [field]: "https://evil.example.test/steal",
        });
        expect(response.status).toBe(403);
        expect(((await response.json()) as { code?: string }).code).toBe(code);
      }
      requirePeer().reset();
      const first = await beginGithub(s, s.a, {
        callbackURL: "/done?next=1&x=a%20b",
        newUserCallbackURL: "/welcome?first=1",
      });
      const firstAuth = requirePeer().authorizeFromUrl(first.body.url);
      const firstCallback = await callbackGithub(s.b, firstAuth.code, first.state);
      expect(firstCallback.location).toBe("/welcome?first=1");

      requirePeer().reset();
      const second = await beginGithub(s, s.a, {
        callbackURL: "/done?next=1&x=a%20b",
        newUserCallbackURL: "/welcome?first=1",
      });
      const secondAuth = requirePeer().authorizeFromUrl(second.body.url);
      const secondCallback = await callbackGithub(
        s.b,
        secondAuth.code,
        second.state,
      );
      expect(secondCallback.location).toBe("/done?next=1&x=a%20b");

      requirePeer().reset();
      const trusted = await beginGithub(s, s.a, {
        callbackURL: "https://trusted.example.test/cb?x=1",
      });
      const trustedAuth = requirePeer().authorizeFromUrl(trusted.body.url);
      const trustedCallback = await callbackGithub(
        s.b,
        trustedAuth.code,
        trusted.state,
      );
      expect(trustedCallback.location).toBe("https://trusted.example.test/cb?x=1");
    });
    await runPair(githubOnApiErrorProfile, async (s) => {
      requirePeer().reset();
      const missing = await s.a.get("/callback/github?code=abc");
      expect(missing.status).toBe(302);
      expect(missing.headers.get("location")).toBe(
        "/custom-error?error=state_not_found",
      );
      const expiredFlow = await beginGithub(s, s.a);
      const p = physicalFor(s.profile);
      const row = await stateVerificationRow(s, expiredFlow.state);
      const value = JSON.parse(String(row![p.verification.value])) as Record<
        string,
        unknown
      >;
      value.expiresAt = 1;
      await s.db.query(
        `UPDATE ${qt(p.schema, p.verification.table)} SET ${qi(p.verification.expiresAt)} = $1, ${qi(p.verification.value)} = $2 WHERE ${qi(p.verification.identifier)} = $3`,
        ["2000-01-01T00:00:00.000Z", JSON.stringify(value), `auth-state:${expiredFlow.state}`],
      );
      const expired = await callbackGithub(s.b, "any-code", expiredFlow.state);
      expect(expired.location).toBe("/custom-error?error=state_mismatch");
    });
  }, { timeout: 600_000 });

  it("maps token, user info and subject failures", async () => {
    await runPair(githubProfile, async (s) => {
      const scenarios: Array<{
        behavior: Parameters<GithubPeer["setBehavior"]>[0];
        error: string;
      }> = [
        { behavior: { tokenBehavior: "status400" }, error: "invalid_code" },
        { behavior: { tokenBehavior: "error_json" }, error: "invalid_code" },
        { behavior: { tokenBehavior: "missing_token" }, error: "unable_to_get_user_info" },
        { behavior: { userBehavior: "status500" }, error: "unable_to_get_user_info" },
        { behavior: { userBehavior: "status404" }, error: "unable_to_get_user_info" },
        { behavior: { profile: { login: "octocat", id: "", email: "octocat@example.test" } }, error: "unable_to_get_user_info" },
        { behavior: { profile: { login: "octocat", id: null, email: "octocat@example.test" } }, error: "unable_to_get_user_info" },
      ];
      for (const scenario of scenarios) {
        requirePeer().reset();
        requirePeer().setBehavior(scenario.behavior);
        const start = await beginGithub(s, s.a, { errorCallbackURL: "/oauth-error" });
        const auth = requirePeer().authorizeFromUrl(start.body.url);
        const callback = await callbackGithub(s.b, auth.code, start.state);
        expect(callback.response.status).toBe(302);
        expect(callback.location).toBe(`/oauth-error?error=${scenario.error}`);
      }
      // Emails endpoint failure tolerates missing verification data.
      requirePeer().reset();
      requirePeer().setBehavior({
        emailsBehavior: "status500",
        profile: {
          login: "octocat",
          id: 583231,
          name: "The Octocat",
          avatar_url: "https://avatars.example.test/u/583231",
          email: "octocat@example.test",
        },
      });
      const emailFail = await beginGithub(s, s.a);
      const emailFailAuth = requirePeer().authorizeFromUrl(emailFail.body.url);
      const emailFailCallback = await callbackGithub(
        s.b,
        emailFailAuth.code,
        emailFail.state,
      );
      expect(emailFailCallback.location).toBe("/done");
      const p = physicalFor(s.profile);
      const users = await userRows(s);
      expect(users[0]![p.user.emailVerified]).toBe(false);
    });
  }, { timeout: 600_000 });
});

// ---------------------------------------------------------------------------
// Signup restrictions, verification gate, overrides and account updates.
// ---------------------------------------------------------------------------
describe("github signup and account policy", () => {
  it("enforces disableSignUp and disableImplicitSignUp with requestSignUp", async () => {
    await runPair(githubDisableSignUpProfile, async (s) => {
      requirePeer().reset();
      const start = await beginGithub(s, s.a, { errorCallbackURL: "/oauth-error" });
      const auth = requirePeer().authorizeFromUrl(start.body.url);
      const callback = await callbackGithub(s.b, auth.code, start.state);
      expect(callback.response.status).toBe(302);
      expect(callback.location).toBe("/oauth-error?error=signup_disabled");
      expect(await userRows(s)).toHaveLength(0);
      expect(await accountRows(s)).toHaveLength(0);
      expect(await sessionRows(s)).toHaveLength(0);
    });
    await runPair(githubDisableImplicitSignUpProfile, async (s) => {
      requirePeer().reset();
      const blocked = await beginGithub(s, s.a, { errorCallbackURL: "/oauth-error" });
      const blockedAuth = requirePeer().authorizeFromUrl(blocked.body.url);
      const blockedCallback = await callbackGithub(
        s.b,
        blockedAuth.code,
        blocked.state,
      );
      expect(blockedCallback.response.status).toBe(302);
      expect(blockedCallback.location).toBe(
        "/oauth-error?error=signup_disabled",
      );
      expect(await userRows(s)).toHaveLength(0);

      requirePeer().reset();
      const explicit = await beginGithub(s, s.a, { requestSignUp: true });
      const explicitAuth = requirePeer().authorizeFromUrl(explicit.body.url);
      const explicitCallback = await callbackGithub(
        s.b,
        explicitAuth.code,
        explicit.state,
      );
      expect(explicitCallback.response.status).toBe(302);
      expect(explicitCallback.location).toBe("/done");
      expect(await userRows(s)).toHaveLength(1);
      expect(await sessionRows(s)).toHaveLength(1);
    });
  }, { timeout: 600_000 });

  it("gates unverified provider emails and sends verification mail per options", async () => {
    await runPair(githubRequireEmailVerificationProfile, async (s) => {
      requirePeer().reset();
      requireSink().clearReceipts();
      requirePeer().setBehavior({
        emails: [
          {
            email: "octocat@example.test",
            primary: true,
            verified: false,
            visibility: "public",
          },
        ],
      });
      const start = await beginGithub(s, s.a, { errorCallbackURL: "/oauth-error" });
      const auth = requirePeer().authorizeFromUrl(start.body.url);
      const callback = await callbackGithub(s.b, auth.code, start.state);
      expect(callback.response.status).toBe(302);
      expect(callback.location).toBe("/oauth-error?error=email_not_verified");
      expect(await userRows(s)).toHaveLength(1);
      expect(await accountRows(s)).toHaveLength(1);
      expect(await sessionRows(s)).toHaveLength(0);
      expect(
        callback.cookies.some((cookie) =>
          cookieName(cookie).includes("session_token"),
        ),
      ).toBe(false);
      const receipts = requireSink().receipts.filter(
        (receipt) => receipt.template === GITHUB_EMAIL_TEMPLATE,
      );
      expect(receipts.length).toBeGreaterThan(0);
      expect(receipts[0]!.recipient).toBe("octocat@example.test");
      const decodedBody = decodeURIComponent(receipts[0]!.body);
      expect(decodedBody).toContain("/verify-email?token=");
      expect(decodedBody).toContain("callbackURL=%2Fdone");

      // A verified provider email promotes the local row; the in-memory
      // user for the same request still carries the prior verification state
      // (matching upstream), so a subsequent sign-in issues the session.
      requirePeer().reset();
      const verified = await beginGithub(s, s.a, { errorCallbackURL: "/oauth-error" });
      const verifiedAuth = requirePeer().authorizeFromUrl(verified.body.url);
      const verifiedCallback = await callbackGithub(
        s.b,
        verifiedAuth.code,
        verified.state,
      );
      expect(verifiedCallback.response.status).toBe(302);
      expect(verifiedCallback.location).toBe("/oauth-error?error=email_not_verified");
      const p = physicalFor(s.profile);
      const promotedUsers = await userRows(s);
      expect(promotedUsers[0]![p.user.emailVerified]).toBe(true);
      requirePeer().reset();
      const third = await beginGithub(s, s.a);
      const thirdAuth = requirePeer().authorizeFromUrl(third.body.url);
      const thirdCallback = await callbackGithub(
        s.b,
        thirdAuth.code,
        third.state,
      );
      expect(thirdCallback.response.status).toBe(302);
      expect(thirdCallback.location).toBe("/done");
      expect(await sessionRows(s)).toHaveLength(1);
    });
    await runPair(githubRequireEmailVerificationSignInProfile, async (s) => {
      requirePeer().reset();
      requirePeer().setBehavior({
        emails: [
          {
            email: "octocat@example.test",
            primary: true,
            verified: false,
            visibility: "public",
          },
        ],
      });
      const first = await beginGithub(s, s.a, { errorCallbackURL: "/oauth-error" });
      const firstAuth = requirePeer().authorizeFromUrl(first.body.url);
      await callbackGithub(s.b, firstAuth.code, first.state);
      requireSink().clearReceipts();
      requirePeer().reset();
      const second = await beginGithub(s, s.a, { errorCallbackURL: "/oauth-error" });
      const secondAuth = requirePeer().authorizeFromUrl(second.body.url);
      const secondCallback = await callbackGithub(
        s.b,
        secondAuth.code,
        second.state,
      );
      expect(secondCallback.response.status).toBe(302);
      expect(secondCallback.location).toBe("/oauth-error?error=email_not_verified");
      expect(
        requireSink().receipts.some(
          (receipt) => receipt.template === GITHUB_EMAIL_TEMPLATE,
        ),
      ).toBe(true);
    });
  }, { timeout: 600_000 });

  it("updates existing linked accounts, honors updateAccountOnSignIn and overrideUserInfoOnSignIn", async () => {
    await runPair(githubProfile, async (s) => {
      requirePeer().reset();
      const first = await beginGithub(s, s.a);
      const firstAuth = requirePeer().authorizeFromUrl(first.body.url);
      await callbackGithub(s.b, firstAuth.code, first.state);
      const before = await accountRows(s);
      const beforeToken = before[0]!.accessToken;
      requirePeer().reset();
      const second = await beginGithub(s, s.a);
      const secondAuth = requirePeer().authorizeFromUrl(second.body.url);
      await callbackGithub(s.b, secondAuth.code, second.state);
      const after = await accountRows(s);
      expect(after).toHaveLength(1);
      expect(after[0]!.accessToken === beforeToken).toBe(false);
      expect(
        after[0]!.accessToken === requirePeer().accessTokens[0],
      ).toBe(true);
      expect(await userRows(s)).toHaveLength(1);
    });
    await runPair(githubUpdateAccountFalseProfile, async (s) => {
      requirePeer().reset();
      const first = await beginGithub(s, s.a);
      const firstAuth = requirePeer().authorizeFromUrl(first.body.url);
      await callbackGithub(s.b, firstAuth.code, first.state);
      const before = await accountRows(s);
      const beforeToken = before[0]!.accessToken;
      const beforeRefresh = before[0]!.refreshToken;
      requirePeer().reset();
      const second = await beginGithub(s, s.a);
      const secondAuth = requirePeer().authorizeFromUrl(second.body.url);
      await callbackGithub(s.b, secondAuth.code, second.state);
      const after = await accountRows(s);
      expect(after[0]!.accessToken).toBe(beforeToken);
      expect(after[0]!.refreshToken).toBe(beforeRefresh);
    });
    await runPair(githubOverrideProfile, async (s) => {
      requirePeer().reset();
      const first = await beginGithub(s, s.a);
      const firstAuth = requirePeer().authorizeFromUrl(first.body.url);
      await callbackGithub(s.b, firstAuth.code, first.state);
      const p = physicalFor(s.profile);
      requirePeer().reset();
      requirePeer().setBehavior({
        profile: {
          login: "renamed",
          id: 583231,
          name: "Renamed Octocat",
          avatar_url: "https://avatars.example.test/u/583231-v2",
          company: "New Corp",
          twitter_username: "octo_new",
          email: "octocat@example.test",
        },
      });
      const second = await beginGithub(s, s.a);
      const secondAuth = requirePeer().authorizeFromUrl(second.body.url);
      await callbackGithub(s.b, secondAuth.code, second.state);
      const users = await userRows(s);
      expect(users[0]![p.user.name]).toBe("Renamed Octocat");
      expect(users[0]![p.user.image]).toBe(
        "https://avatars.example.test/u/583231-v2",
      );
      expect(users[0]![p.user.company]).toBe("New Corp");
      expect(users[0]![p.user.emailVerified]).toBe(true);
    });
  }, { timeout: 600_000 });
});

// ---------------------------------------------------------------------------
// Implicit linking policy and explicit link branch.
// ---------------------------------------------------------------------------
describe("github account linking", () => {
  it("enforces implicit linking policy gates and supports allowed linking", async () => {
    await runPair(githubProfile, async (s) => {
      requirePeer().reset();
      const email = `local-${randomBytes(6).toString("hex")}@example.test`;
      const signup = await postJson(s.a, s.profile.origin, "/sign-up/email", {
        name: "Local User",
        email,
        password: "Local-pass-1234",
      });
      expect(signup.status).toBe(200);
      requirePeer().setBehavior({
        profile: {
          login: "octocat",
          id: 583231,
          name: "The Octocat",
          avatar_url: "https://avatars.example.test/u/583231",
          company: "Octo Corp",
          twitter_username: "octo_tw",
          email,
        },
        emails: [
          { email, primary: true, verified: true, visibility: "public" },
        ],
      });
      const start = await beginGithub(s, s.a, { errorCallbackURL: "/oauth-error" });
      const auth = requirePeer().authorizeFromUrl(start.body.url);
      const callback = await callbackGithub(s.b, auth.code, start.state);
      expect(callback.response.status).toBe(302);
      expect(callback.location).toBe("/oauth-error?error=account_not_linked");
      expect(await githubAccountRows(s)).toHaveLength(0);
      expect(await sessionRows(s)).toHaveLength(0);

      // A locally verified email satisfies requireLocalEmailVerified even for
      // an untrusted provider whose email is verified.
      requirePeer().reset();
      const verifiedEmail = `verified-${randomBytes(6).toString("hex")}@example.test`;
      await signUpLocal(s, s.a, verifiedEmail);
      await verifyLocalEmail(s, s.a, verifiedEmail);
      requirePeer().setBehavior({
        profile: {
          login: "octocat",
          id: 583231,
          name: "Provider Name",
          avatar_url: "https://avatars.example.test/u/583231",
          company: "Provider Corp",
          twitter_username: "octo_verified",
          email: verifiedEmail,
        },
        emails: [
          { email: verifiedEmail, primary: true, verified: true, visibility: "public" },
        ],
      });
      const verifiedStart = await beginGithub(s, s.a);
      const verifiedAuth = requirePeer().authorizeFromUrl(verifiedStart.body.url);
      const verifiedCallback = await callbackGithub(
        s.b,
        verifiedAuth.code,
        verifiedStart.state,
      );
      expect(verifiedCallback.response.status).toBe(302);
      expect(verifiedCallback.location).toBe("/done");
      expectSessionCookie(verifiedCallback.cookies, "better-auth.session_token");
      expect(await githubAccountRows(s)).toHaveLength(1);
      expect(await sessionRows(s)).toHaveLength(1);
      const p = physicalFor(s.profile);
      const verifiedUsers = await userRows(s);
      const verifiedUser = verifiedUsers.find(
        (row) => row[p.user.email] === verifiedEmail,
      );
      expect(verifiedUser![p.user.emailVerified]).toBe(true);
      expect(verifiedUser![p.user.name]).toBe("Local User");
    });
    await runPair(githubLinkRelaxedProfile, async (s) => {
      requirePeer().reset();
      const email = `relaxed-${randomBytes(6).toString("hex")}@example.test`;
      const signup = await postJson(s.a, s.profile.origin, "/sign-up/email", {
        name: "Local User",
        email,
        password: "Local-pass-1234",
      });
      expect(signup.status).toBe(200);
      requirePeer().setBehavior({
        profile: {
          login: "octocat",
          id: 583231,
          name: "Linked Octocat",
          avatar_url: "https://avatars.example.test/u/583231-linked",
          company: "Linked Corp",
          twitter_username: "octo_linked",
          email,
        },
        emails: [
          { email, primary: true, verified: true, visibility: "public" },
        ],
      });
      const start = await beginGithub(s, s.a);
      const auth = requirePeer().authorizeFromUrl(start.body.url);
      const callback = await callbackGithub(s.b, auth.code, start.state);
      expect(callback.response.status).toBe(302);
      expect(callback.location).toBe("/done");
      expectSessionCookie(callback.cookies, "better-auth.session_token");
      const p = physicalFor(s.profile);
      const users = await userRows(s);
      expect(users).toHaveLength(1);
      expect(users[0]![p.user.name]).toBe("Linked Octocat");
      expect(users[0]![p.user.image]).toBe(
        "https://avatars.example.test/u/583231-linked",
      );
      expect(users[0]![p.user.company]).toBe("Linked Corp");
      expect(users[0]![p.user.emailVerified]).toBe(true);
      expect(users[0]![p.user.email]).toBe(email);
      const accounts = await githubAccountRows(s);
      expect(accounts).toHaveLength(1);
      expect(accounts[0]![p.account.providerId]).toBe("github");
      expect(accounts[0]![p.account.accountTier]).toBe("octo_linked");
    });
    await runPair(githubLinkAccountCookieProfile, async (s) => {
      requirePeer().reset();
      const email = `cookie-link-${randomBytes(6).toString("hex")}@example.test`;
      await signUpLocal(s, s.a, email);
      requirePeer().setBehavior({
        profile: {
          login: "octocat",
          id: 583231,
          name: "The Octocat",
          avatar_url: "https://avatars.example.test/u/583231",
          company: "Octo Corp",
          twitter_username: "octo_cookie",
          email,
        },
        emails: [
          { email, primary: true, verified: true, visibility: "public" },
        ],
      });
      const start = await beginGithub(s, s.a);
      const auth = requirePeer().authorizeFromUrl(start.body.url);
      const callback = await callbackGithub(s.b, auth.code, start.state);
      expect(callback.location).toBe("/done");
      const p = physicalFor(s.profile);
      const accountCookie = cookieNamed(
        callback.cookies,
        "better-auth.account_data",
      );
      const accountJson = (await s.a.direct("accountCookie.get", {
        cookie: cookiePair(accountCookie),
      })) as Record<string, unknown>;
      expect(accountJson.providerId).toBe("github");
      expect(accountJson.accountId).toBe("583231");
      const accounts = await githubAccountRows(s);
      expect(accountJson.userId).toBe(accounts[0]![p.account.userId]);
      expect(accountJson.accountTier).toBe("octo_cookie");
      const signOut = await postJson(s.a, s.profile.origin, "/sign-out", {});
      expect(signOut.status).toBe(200);
      expectExpiredCookie(setCookies(signOut), "better-auth.account_data");
    });
    await runPair(githubLinkDisabledProfile, async (s) => {
      requirePeer().reset();
      const email = `disabled-${randomBytes(6).toString("hex")}@example.test`;
      await postJson(s.a, s.profile.origin, "/sign-up/email", {
        name: "Local User",
        email,
        password: "Local-pass-1234",
      });
      requirePeer().setBehavior({
        profile: {
          login: "octocat",
          id: 583231,
          name: "The Octocat",
          email,
        },
        emails: [
          { email, primary: true, verified: true, visibility: "public" },
        ],
      });
      const start = await beginGithub(s, s.a, { errorCallbackURL: "/oauth-error" });
      const auth = requirePeer().authorizeFromUrl(start.body.url);
      const callback = await callbackGithub(s.b, auth.code, start.state);
      expect(callback.location).toBe("/oauth-error?error=account_not_linked");
      expect(await githubAccountRows(s)).toHaveLength(0);
    });
    await runPair(githubDisableImplicitLinkingProfile, async (s) => {
      requirePeer().reset();
      const email = `noimplicit-${randomBytes(6).toString("hex")}@example.test`;
      await postJson(s.a, s.profile.origin, "/sign-up/email", {
        name: "Local User",
        email,
        password: "Local-pass-1234",
      });
      requirePeer().setBehavior({
        profile: {
          login: "octocat",
          id: 583231,
          name: "The Octocat",
          email,
        },
        emails: [
          { email, primary: true, verified: true, visibility: "public" },
        ],
      });
      const start = await beginGithub(s, s.a, { errorCallbackURL: "/oauth-error" });
      const auth = requirePeer().authorizeFromUrl(start.body.url);
      const callback = await callbackGithub(s.b, auth.code, start.state);
      expect(callback.location).toBe("/oauth-error?error=account_not_linked");
    });
    await runPair(githubLinkUntrustedProfile, async (s) => {
      requirePeer().reset();
      const email = `untrusted-${randomBytes(6).toString("hex")}@example.test`;
      await postJson(s.a, s.profile.origin, "/sign-up/email", {
        name: "Local User",
        email,
        password: "Local-pass-1234",
      });
      requirePeer().setBehavior({
        profile: {
          login: "octocat",
          id: 583231,
          name: "The Octocat",
          email,
        },
        emails: [
          { email, primary: true, verified: false, visibility: "public" },
        ],
      });
      const start = await beginGithub(s, s.a, { errorCallbackURL: "/oauth-error" });
      const auth = requirePeer().authorizeFromUrl(start.body.url);
      const callback = await callbackGithub(s.b, auth.code, start.state);
      expect(callback.location).toBe("/oauth-error?error=account_not_linked");
      // Verified provider email with requireLocalEmailVerified false links even when untrusted.
      requirePeer().reset();
      requirePeer().setBehavior({
        profile: {
          login: "octocat",
          id: 583231,
          name: "The Octocat",
          email,
        },
        emails: [
          { email, primary: true, verified: true, visibility: "public" },
        ],
      });
      const allowed = await beginGithub(s, s.a);
      const allowedAuth = requirePeer().authorizeFromUrl(allowed.body.url);
      const allowedCallback = await callbackGithub(
        s.b,
        allowedAuth.code,
        allowed.state,
      );
      expect(allowedCallback.location).toBe("/done");
      expect(await githubAccountRows(s)).toHaveLength(1);
    });
  }, { timeout: 600_000 });

  it("completes explicit link flows, rejects mismatches, revoked sessions and different owners", async () => {
    await runPair(githubLinkRelaxedProfile, async (s) => {
      requirePeer().reset();
      const email = `link-${randomBytes(6).toString("hex")}@example.test`;
      await signUpLocal(s, s.a, email);
      const sessionCookie = await signInLocal(s, s.a, email);
      const link = await beginLink(s.a, sessionCookie);
      requirePeer().setBehavior({
        profile: {
          login: "octocat",
          id: 583231,
          name: "Link Octocat",
          avatar_url: "https://avatars.example.test/u/583231-link",
          company: "Link Corp",
          twitter_username: "octo_link",
          email,
        },
        emails: [
          { email, primary: true, verified: true, visibility: "public" },
        ],
      });
      const callback = await completeLink(s, sessionCookie, link);
      expect(callback.status).toBe(302);
      expect(callback.headers.get("location")).toBe("/linked");
      const p = physicalFor(s.profile);
      const accounts = await githubAccountRows(s);
      expect(accounts).toHaveLength(1);
      expect(accounts[0]![p.account.providerId]).toBe("github");
      expect(accounts[0]![p.account.accountId]).toBe("583231");
      const users = await userRows(s);
      const linkedUser = users.find((row) => row[p.user.email] === email);
      expect(linkedUser![p.user.name]).toBe("Link Octocat");
      expect(linkedUser![p.user.email]).toBe(email);
      // The link branch never rebinds email/emailVerified.
      expect(linkedUser![p.user.emailVerified]).toBe(false);

      // allowDifferentEmails=true permits a different provider email.
      requirePeer().reset();
      const otherEmail = `other-${randomBytes(6).toString("hex")}@example.test`;
      await signUpLocal(s, s.a, otherEmail);
      const otherCookie = await signInLocal(s, s.a, otherEmail);
      const otherLink = await beginLink(s.a, otherCookie);
      const differentEmail = `different-${randomBytes(6).toString("hex")}@example.test`;
      requirePeer().setBehavior({
        profile: {
          login: "other",
          id: 777777,
          name: "Other",
          email: differentEmail,
        },
        emails: [
          { email: differentEmail, primary: true, verified: true, visibility: "public" },
        ],
      });
      const otherCallback = await completeLink(s, otherCookie, otherLink);
      expect(otherCallback.status).toBe(302);
      expect(otherCallback.headers.get("location")).toBe("/linked");
      expect(await githubAccountRows(s)).toHaveLength(2);

      // An account key owned by another user cannot be linked to this user.
      requirePeer().reset();
      const ownerEmail = `owner-${randomBytes(6).toString("hex")}@example.test`;
      await signUpLocal(s, s.a, ownerEmail);
      const ownerCookie = await signInLocal(s, s.a, ownerEmail);
      const ownerLink = await beginLink(s.a, ownerCookie);
      requirePeer().setBehavior({
        profile: {
          login: "octocat",
          id: 583231,
          name: "The Octocat",
          email: ownerEmail,
        },
        emails: [
          { email: ownerEmail, primary: true, verified: true, visibility: "public" },
        ],
      });
      const ownerCallback = await completeLink(s, ownerCookie, ownerLink);
      expect(ownerCallback.status).toBe(302);
      expect(ownerCallback.headers.get("location")).toBe(
        `${s.profile.origin}${s.profile.basePath}/error?error=account_already_linked_to_different_user`,
      );
      expect(await githubAccountRows(s)).toHaveLength(2);

      // Revoked initiating session cannot complete a new link.
      requirePeer().reset();
      const revokedLink = await beginLink(s.a, sessionCookie);
      const sessionToken = signedToken(
        `${sessionCookie};` /* cookiePair is already name=value */,
      );
      await s.db.query(
        `DELETE FROM ${qt(p.schema, p.session.table)} WHERE ${qi(p.session.token)} = $1`,
        [sessionToken],
      );
      requirePeer().setBehavior({
        profile: {
          login: "second",
          id: 999999,
          name: "Second",
          email,
        },
        emails: [
          { email, primary: true, verified: true, visibility: "public" },
        ],
      });
      const revokedCallback = await completeLink(s, sessionCookie, revokedLink);
      expect(revokedCallback.status).toBe(302);
      expect(revokedCallback.headers.get("location")).toBe(
        `${s.profile.origin}${s.profile.basePath}/error?error=unable_to_link_account`,
      );
      expect(await githubAccountRows(s)).toHaveLength(2);
    });
    await runPair(githubLinkStrictEmailProfile, async (s) => {
      requirePeer().reset();
      const email = `strict-${randomBytes(6).toString("hex")}@example.test`;
      await signUpLocal(s, s.a, email);
      const sessionCookie = await signInLocal(s, s.a, email);
      const link = await beginLink(s.a, sessionCookie);
      const other = `mismatch-${randomBytes(6).toString("hex")}@example.test`;
      requirePeer().setBehavior({
        profile: { login: "octocat", id: 583231, name: "The Octocat", email: other },
        emails: [{ email: other, primary: true, verified: true, visibility: "public" }],
      });
      const callback = await completeLink(s, sessionCookie, link);
      expect(callback.status).toBe(302);
      expect(callback.headers.get("location")).toBe(
        `${s.profile.origin}${s.profile.basePath}/error?error=email_does_not_match`,
      );
      expect(await githubAccountRows(s)).toHaveLength(0);
    });
    await runPair(githubTrustedLinkProfile, async (s) => {
      requirePeer().reset();
      const email = `trusted-${randomBytes(6).toString("hex")}@example.test`;
      await signUpLocal(s, s.a, email);
      const sessionCookie = await signInLocal(s, s.a, email);
      const link = await beginLink(s.a, sessionCookie);
      requirePeer().setBehavior({
        profile: { login: "octocat", id: 777777, name: "Trusted", email },
        emails: [{ email, primary: true, verified: false, visibility: "public" }],
      });
      const callback = await completeLink(s, sessionCookie, link);
      expect(callback.status).toBe(302);
      expect(callback.headers.get("location")).toBe("/linked");
      expect(await githubAccountRows(s)).toHaveLength(1);
    });
    await runPair(githubProfile, async (s) => {
      requirePeer().reset();
      const email = `untrusted-${randomBytes(6).toString("hex")}@example.test`;
      await signUpLocal(s, s.a, email);
      const sessionCookie = await signInLocal(s, s.a, email);
      const link = await beginLink(s.a, sessionCookie);
      requirePeer().setBehavior({
        profile: { login: "octocat", id: 888888, name: "Untrusted", email },
        emails: [{ email, primary: true, verified: false, visibility: "public" }],
      });
      const callback = await completeLink(s, sessionCookie, link);
      expect(callback.status).toBe(302);
      expect(callback.headers.get("location")).toBe(
        `${s.profile.origin}${s.profile.basePath}/error?error=unable_to_link_account`,
      );
      expect(await githubAccountRows(s)).toHaveLength(0);
    });
    await runPair(githubLinkDisabledProfile, async (s) => {
      requirePeer().reset();
      const email = `disabled-link-${randomBytes(6).toString("hex")}@example.test`;
      await signUpLocal(s, s.a, email);
      const sessionCookie = await signInLocal(s, s.a, email);
      const link = await beginLink(s.a, sessionCookie);
      requirePeer().setBehavior({
        profile: { login: "octocat", id: 583231, name: "The Octocat", email },
        emails: [{ email, primary: true, verified: true, visibility: "public" }],
      });
      const callback = await completeLink(s, sessionCookie, link);
      expect(callback.status).toBe(302);
      expect(callback.headers.get("location")).toBe(
        `${s.profile.origin}${s.profile.basePath}/error?error=unable_to_link_account`,
      );
      expect(await githubAccountRows(s)).toHaveLength(0);
    });
  }, { timeout: 600_000 });
});

// ---------------------------------------------------------------------------
// Token encryption, account cookies, mapped schema, server context, issuer.
// ---------------------------------------------------------------------------
describe("github storage and provider variants", () => {
  it("encrypts tokens and stores account_data cookies", async () => {
    await runPair(githubEncryptedTokensProfile, async (s) => {
      requirePeer().reset();
      const start = await beginGithub(s, s.a);
      const auth = requirePeer().authorizeFromUrl(start.body.url);
      const callback = await callbackGithub(s.b, auth.code, start.state);
      expect(callback.response.status).toBe(302);
      const p = physicalFor(s.profile);
      const accounts = await accountRows(s);
      expect(accounts).toHaveLength(1);
      const storedAccess = String(accounts[0]![p.account.accessToken]);
      const storedRefresh = String(accounts[0]![p.account.refreshToken]);
      const rawAccess = requirePeer().accessTokens[0]!;
      const rawRefresh = requirePeer().refreshTokens[0]!;
      expect(storedAccess === rawAccess).toBe(false);
      expect(storedRefresh === rawRefresh).toBe(false);
      const openedAccess = (await s.a.direct("openSealed", {
        value: storedAccess,
      })) as string;
      expect(openedAccess === rawAccess).toBe(true);
      const openedRefresh = (await s.a.direct("openSealed", {
        value: storedRefresh,
      })) as string;
      expect(openedRefresh === rawRefresh).toBe(true);

      const accountCookie = cookieNamed(callback.cookies, "better-auth.account_data");
      expect(accountCookie.toLowerCase()).toContain("httponly");
      const accountJson = (await s.a.direct("accountCookie.get", {
        cookie: cookiePair(accountCookie),
      })) as Record<string, unknown>;
      expect(accountJson.providerId).toBe("github");
      expect(accountJson.accountId).toBe("583231");
      expect(accountJson.userId).toBe(accounts[0]![p.account.userId]);
      expect(accountJson.scope).toBe("read:user,user:email");
      const cookieAccess = String(accountJson.accessToken);
      expect(cookieAccess === rawAccess).toBe(false);
      const openedCookieAccess = (await s.a.direct("openSealed", {
        value: cookieAccess,
      })) as string;
      expect(openedCookieAccess === rawAccess).toBe(true);
      expect(accountJson.accountTier).toBe("octo_tw");
    });
    await runPair(githubAccountCookieProfile, async (s) => {
      requirePeer().reset();
      const start = await beginGithub(s, s.a);
      const auth = requirePeer().authorizeFromUrl(start.body.url);
      const callback = await callbackGithub(s.b, auth.code, start.state);
      expect(callback.response.status).toBe(302);
      const accountCookie = cookieNamed(callback.cookies, "better-auth.account_data");
      const accountJson = (await s.a.direct("accountCookie.get", {
        cookie: cookiePair(accountCookie),
      })) as Record<string, unknown>;
      expect(accountJson.providerId).toBe("github");
      expect(accountJson.accountId).toBe("583231");
      const signOut = await postJson(s.a, s.profile.origin, "/sign-out", {});
      expect(signOut.status).toBe(200);
      expectExpiredCookie(setCookies(signOut), "better-auth.account_data");
    });
  }, { timeout: 600_000 });

  it("persists mapped schema and UUID rows with additional fields", async () => {
    await runPair(githubMappedProfile, async (s) => {
      requirePeer().reset();
      const start = await beginGithub(s, s.a);
      const auth = requirePeer().authorizeFromUrl(start.body.url);
      const callback = await callbackGithub(s.b, auth.code, start.state);
      expect(callback.response.status).toBe(302);
      expect(callback.location).toBe("/done");
      const p = physicalFor(s.profile);
      const users = await userRows(s);
      expect(users).toHaveLength(1);
      expect(users[0]![p.user.email]).toBe("octocat@example.test");
      expect(users[0]![p.user.company]).toBe("Octo Corp");
      expect(users[0]![p.user.internal]).toBe("internal-default");
      const accounts = await accountRows(s);
      expect(accounts).toHaveLength(1);
      expect(accounts[0]![p.account.providerId]).toBe("github");
      expect(accounts[0]![p.account.accountTier]).toBe("octo_tw");
      const session = (await (await s.a.get("/get-session")).json()) as {
        user?: { emailVerified?: boolean; company?: string };
      };
      expect(session.user?.emailVerified).toBe(true);
      expect(session.user?.company).toBe("Octo Corp");
    });
    await runPair(githubUuidProfile, async (s) => {
      requirePeer().reset();
      const start = await beginGithub(s, s.a);
      const auth = requirePeer().authorizeFromUrl(start.body.url);
      const callback = await callbackGithub(s.b, auth.code, start.state);
      expect(callback.response.status).toBe(302);
      const p = physicalFor(s.profile);
      const users = await userRows(s);
      const accounts = await accountRows(s);
      const sessions = await sessionRows(s);
      const uuid =
        /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
      expect(uuid.test(String(users[0]![p.user.id]))).toBe(true);
      expect(uuid.test(String(accounts[0]![p.account.id]))).toBe(true);
      expect(uuid.test(String(sessions[0]![p.session.id]))).toBe(true);
      expect(accounts[0]![p.account.userId]).toBe(users[0]![p.user.id]);
    });
  }, { timeout: 600_000 });

  it("protects server context from client forgery", async () => {
    await runPair(githubServerContextProfile, async (s) => {
      requirePeer().reset();
      const start = await beginGithub(s, s.a, {
        additionalData: {
          marker: "client",
          serverContext: { forged: true },
        },
      });
      const p = physicalFor(s.profile);
      const storedRow = await stateVerificationRow(s, start.state);
      expect(storedRow).toBeDefined();
      const stored = JSON.parse(
        String(storedRow![p.verification.value]),
      ) as Record<string, unknown>;
      expect(stored.marker).toBe("client");
      expect(stored.serverContext).toEqual({ tenant: "acme", role: "member" });
      const auth = requirePeer().authorizeFromUrl(start.body.url);
      const callback = await callbackGithub(s.b, auth.code, start.state);
      expect(callback.response.status).toBe(302);
      expect(callback.location).toBe("/done");
      if (!sideIsBloodStandalone(s, s.b)) {
        const state = (await s.b.direct("oauth.direct.state", {})) as Record<
          string,
          unknown
        >;
        expect(state.marker).toBe("client");
        expect(state.serverContext).toEqual({ tenant: "acme", role: "member" });
      }
    });
    await runPair(githubProfile, async (s) => {
      requirePeer().reset();
      const start = await beginGithub(s, s.a, {
        additionalData: { serverContext: { forged: true } },
      });
      const p = physicalFor(s.profile);
      const storedRow = await stateVerificationRow(s, start.state);
      expect(storedRow).toBeDefined();
      const stored = JSON.parse(
        String(storedRow![p.verification.value]),
      ) as Record<string, unknown>;
      expect(
        Object.prototype.hasOwnProperty.call(stored, "serverContext"),
      ).toBe(false);
      const auth = requirePeer().authorizeFromUrl(start.body.url);
      const callback = await callbackGithub(s.b, auth.code, start.state);
      expect(callback.response.status).toBe(302);
      if (!sideIsBloodStandalone(s, s.b)) {
        const state = (await s.b.direct("oauth.direct.state", {})) as Record<
          string,
          unknown
        >;
        expect(
          Object.prototype.hasOwnProperty.call(state, "serverContext"),
        ).toBe(false);
      }
    });
  }, { timeout: 600_000 });


  it("emits user.create.after hook effects for OAuth registration", async () => {
    const hookProfile: Profile = {
      ...githubProfile,
      id: "github-hook",
      effects: {
        hooks: [{ hook: "user.create.after", name: "github.afterCreate" }],
      },
    };
    await runPair(hookProfile, async (s) => {
      requirePeer().reset();
      const start = await beginGithub(s, s.a);
      const auth = requirePeer().authorizeFromUrl(start.body.url);
      const callback = await callbackGithub(s.b, auth.code, start.state);
      expect(callback.response.status).toBe(302);
      expect(callback.location).toBe("/done");
      if (!sideIsBloodStandalone(s, s.b)) {
        const trace = await waitForHookEffect(s, "github.afterCreate");
        const hook = trace.effects.hooks.find(
          (entry) =>
            entry.name === "github.afterCreate" && entry.peer === "b",
        );
        expect(hook).toBeDefined();
        expect(hook!.data).toMatchObject({
          user: {
            email: "octocat@example.test",
            emailVerified: true,
          },
        });
      }
    });
  }, { timeout: 600_000 });

  it("validates issuer and ID-token nonce binding", async () => {
    await runPair(githubIssuerProfile, async (s) => {
      requirePeer().reset();
      const start = await beginGithub(s, s.a, { errorCallbackURL: "/oauth-error" });
      const auth = requirePeer().authorizeFromUrl(start.body.url);
      const mismatch = await s.b.get(
        `/callback/github?code=${encodeURIComponent(auth.code)}&state=${encodeURIComponent(start.state)}&iss=${encodeURIComponent("https://wrong.example.test")}`,
      );
      expect(mismatch.status).toBe(302);
      expect(mismatch.headers.get("location")).toBe(
        "/oauth-error?error=issuer_mismatch",
      );
      requirePeer().reset();
      const good = await beginGithub(s, s.a);
      const goodAuth = requirePeer().authorizeFromUrl(good.body.url);
      const ok = await s.b.get(
        `/callback/github?code=${encodeURIComponent(goodAuth.code)}&state=${encodeURIComponent(good.state)}&iss=${encodeURIComponent("https://issuer.example.test")}`,
      );
      expect(ok.status).toBe(302);
      expect(ok.headers.get("location")).toBe("/done");
    });
    await runPair(githubNonceProfile, async (s) => {
      requirePeer().reset();
      const start = await beginGithub(s, s.a, { errorCallbackURL: "/oauth-error" });
      const p = physicalFor(s.profile);
      const row = await stateVerificationRow(s, start.state);
      expect(row).toBeDefined();
      const value = JSON.parse(String(row![p.verification.value])) as Record<
        string,
        unknown
      >;
      expect(typeof value.idTokenNonce).toBe("string");
      expect(String(value.idTokenNonce)).toMatch(/^[A-Za-z0-9_-]{32}$/);
      const auth = requirePeer().authorizeFromUrl(start.body.url);
      const ok = await callbackGithub(s.b, auth.code, start.state);
      expect(ok.response.status).toBe(302);
      expect(ok.location).toBe("/done");

      requirePeer().reset();
      const missing = await beginGithub(s, s.a, { errorCallbackURL: "/oauth-error" });
      const missingRow = await stateVerificationRow(s, missing.state);
      const missingValue = JSON.parse(
        String(missingRow![p.verification.value]),
      ) as Record<string, unknown>;
      delete missingValue.idTokenNonce;
      await s.db.query(
        `UPDATE ${qt(p.schema, p.verification.table)} SET ${qi(p.verification.value)} = $1 WHERE ${qi(p.verification.identifier)} = $2`,
        [JSON.stringify(missingValue), `auth-state:${missing.state}`],
      );
      const missingAuth = requirePeer().authorizeFromUrl(missing.body.url);
      const missingCallback = await callbackGithub(
        s.b,
        missingAuth.code,
        missing.state,
      );
      expect(missingCallback.response.status).toBe(302);
      expect(missingCallback.location).toBe(
        "/oauth-error?error=nonce_binding_missing",
      );
    });
  }, { timeout: 600_000 });

  it("builds scoped authorization URLs and rejects reserved additionalParams", async () => {
    await runPair(githubScopeProfile, async (s) => {
      requirePeer().reset();
      const start = await beginGithub(s, s.a, {
        scopes: ["repo"],
        additionalParams: { allow_signup: "false", login: "octo" },
      });
      const url = new URL(start.body.url);
      expect(url.searchParams.get("scope")).toBe("gist repo");
      expect(url.searchParams.get("prompt")).toBe("consent");
      expect(url.searchParams.get("allow_signup")).toBe("false");
      expect(url.searchParams.get("login")).toBe("octo");
      const reserved = await postJson(s.a, s.profile.origin, "/sign-in/social", {
        provider: "github",
        callbackURL: "/done",
        additionalParams: { state: "forged" },
      });
      expect(reserved.status).toBe(400);
      const reservedBody = (await reserved.json()) as {
        code?: string;
        message?: string;
      };
      expect(reservedBody.code).toBe("VALIDATION_ERROR");
      expect(reservedBody.message).toContain("additionalParams cannot include reserved");
    });
  }, { timeout: 600_000 });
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

// ---------------------------------------------------------------------------
// Direct invoke parity and profile/TOML validation.
// ---------------------------------------------------------------------------
describe("github direct invocation", () => {
  it("matches direct begin/callback envelopes and invalid callback requests", async () => {
    await runPair(githubProfile, async (s) => {
      requirePeer().reset();
      const begin = (await s.a.direct("oauth.direct.begin", {
        body: {
          provider: "github",
          callbackURL: "/direct-done",
          disableRedirect: true,
          additionalData: { direct: "yes" },
        },
        returnHeaders: true,
      })) as {
        ok: true;
        value: { url: string; redirect: boolean };
        headers?: Array<[string, string]>;
      };
      expect(begin.ok).toBe(true);
      expect(begin.value.redirect).toBe(false);
      const beginUrl = new URL(begin.value.url);
      expect(beginUrl.searchParams.get("code_challenge_method")).toBe("S256");
      const state = beginUrl.searchParams.get("state") ?? "";
      expect(state.length).toBe(32);
      const stateHeader = (begin.headers ?? []).find(
        ([name, value]) =>
          name.toLowerCase() === "set-cookie" &&
          (cookieName(value) === "better-auth.state" ||
            cookieName(value) === "better-auth.oauth_state"),
      );
      expect(stateHeader).toBeDefined();
      expect(
        (begin.headers ?? []).some(
          ([name]) => name.toLowerCase() === "location",
        ),
      ).toBe(false);
      const auth = requirePeer().authorizeFromUrl(begin.value.url);
      const callback = (await s.b.direct("oauth.direct.callback", {
        id: "github",
        cookie: cookiePair(stateHeader![1]),
        query: { code: auth.code, state },
        returnHeaders: true,
      })) as {
        ok: true;
        redirect: true;
        location: string;
        headers?: Array<[string, string]>;
      };
      expect(callback.ok).toBe(true);
      expect(callback.redirect).toBe(true);
      expect(callback.location).toBe("/direct-done");
      const sessionHeader = (callback.headers ?? []).find(
        ([name, value]) =>
          name.toLowerCase() === "set-cookie" &&
          cookieName(value) === "better-auth.session_token",
      );
      expect(sessionHeader).toBeDefined();
      const session = await s.a.request("/get-session", {
        headers: { cookie: cookiePair(sessionHeader![1]) },
      });
      expect(session.status).toBe(200);
      const sessionBody = (await session.json()) as {
        user?: { emailVerified?: boolean; email?: string };
      };
      expect(sessionBody.user?.emailVerified).toBe(true);
      expect(sessionBody.user?.email).toBe("octocat@example.test");

      const invalid = (await s.b.direct("oauth.direct.callback", {
        id: "github",
      })) as { ok: true; redirect: true; location: string };
      expect(invalid.ok).toBe(true);
      expect(invalid.redirect).toBe(true);
      expect(invalid.location).toContain("error=invalid_callback_request");
      const invalidHeaders = (await s.b.direct("oauth.direct.callback", {
        id: "github",
        returnHeaders: true,
      })) as { ok: true; redirect: true; location: string };
      expect(invalidHeaders.ok).toBe(true);
      expect(invalidHeaders.redirect).toBe(true);
      expect(invalidHeaders.location).toContain("error=invalid_callback_request");

      requirePeer().reset();
      const facade = (await s.a.direct("oauth.facade.begin", {
        body: {
          provider: "github",
          callbackURL: "/facade-done",
          disableRedirect: true,
        },
      })) as {
        ok: true;
        value: { url: string; redirect: boolean };
      };
      expect(facade.ok).toBe(true);
      expect(facade.value.redirect).toBe(false);
      expect(new URL(facade.value.url).searchParams.get("client_id")).toBe(
        CLIENT_ID,
      );

      // Typed callback façades exercise api_callback_o_auth,
      // api_callback_o_auth_post and api_oauth_finish directly.
      requirePeer().reset();
      const facadeCallbackStart = await beginGithub(s, s.a);
      const facadeCallbackAuth = requirePeer().authorizeFromUrl(
        facadeCallbackStart.body.url,
      );
      const facadeCallback = (await s.b.direct("oauth.facade.callback", {
        id: "github",
        code: facadeCallbackAuth.code,
        state: facadeCallbackStart.state,
        cookie: cookiePair(facadeCallbackStart.stateCookie),
      })) as { ok: true; redirect: true; location: string };
      expect(facadeCallback.ok).toBe(true);
      expect(facadeCallback.redirect).toBe(true);
      expect(facadeCallback.location).toBe("/done");

      requirePeer().reset();
      const facadePostStart = await beginGithub(s, s.a);
      const facadePostAuth = requirePeer().authorizeFromUrl(
        facadePostStart.body.url,
      );
      const facadePost = (await s.b.direct("oauth.facade.callbackPost", {
        id: "github",
        code: facadePostAuth.code,
        state: facadePostStart.state,
      })) as { ok: true; redirect: true; location: string };
      expect(facadePost.ok).toBe(true);
      expect(facadePost.redirect).toBe(true);
      const facadePostUrl = new URL(facadePost.location);
      expect(facadePostUrl.origin).toBe(s.profile.origin);
      expect(facadePostUrl.pathname).toBe(
        `${s.profile.basePath}/callback/github`,
      );
      expect(facadePostUrl.searchParams.get("code")).toBe(facadePostAuth.code);
      expect(facadePostUrl.searchParams.get("state")).toBe(facadePostStart.state);

      requirePeer().reset();
      const facadeFinishStart = await beginGithub(s, s.a);
      const facadeFinishAuth = requirePeer().authorizeFromUrl(
        facadeFinishStart.body.url,
      );
      const facadeFinish = (await s.b.direct("oauth.facade.finish", {
        id: "github",
        code: facadeFinishAuth.code,
        state: facadeFinishStart.state,
        cookie: cookiePair(facadeFinishStart.stateCookie),
      })) as { ok: true; redirect: true; location: string };
      expect(facadeFinish.ok).toBe(true);
      expect(facadeFinish.redirect).toBe(true);
      expect(facadeFinish.location).toBe("/done");
    });
  }, { timeout: 600_000 });

  it("returns 404 PROVIDER_NOT_FOUND for unknown providers over HTTP and direct", async () => {
    await runPair(githubProfile, async (s) => {
      const httpResp = await postJson(
        s.a,
        s.profile.origin,
        "/sign-in/social",
        { provider: "not-a-provider", callbackURL: "/done" },
      );
      expect(httpResp.status).toBe(404);
      const httpBody = (await httpResp.json()) as {
        code?: string;
        message?: string;
      };
      expect(httpBody.code).toBe("PROVIDER_NOT_FOUND");
      expect(httpBody.message).toBe("Provider not found");

      const direct = (await s.a.direct("oauth.direct.begin", {
        body: { provider: "not-a-provider", callbackURL: "/done" },
      })) as {
        ok: boolean;
        status?: number;
        code?: string;
        message?: string;
      };
      expect(direct.ok).toBe(false);
      expect(direct.status).toBe(404);
      expect(direct.code).toBe("PROVIDER_NOT_FOUND");
      expect(direct.message).toBe("Provider not found");

      const facade = (await s.a.direct("oauth.facade.begin", {
        body: { provider: "not-a-provider", callbackURL: "/done" },
      })) as {
        ok: boolean;
        status?: number;
        code?: string;
        message?: string;
      };
      expect(facade.ok).toBe(false);
      expect(facade.status).toBe(404);
      expect(facade.code).toBe("PROVIDER_NOT_FOUND");
      expect(facade.message).toBe("Provider not found");
    });
  }, { timeout: 600_000 });
});

describe("github profile and TOML validation", () => {
  it("maps OAuth, account, cookie and mapping settings into host TOML", () => {
    const toml = renderBloodHostConfig(githubProfile);
    expect(toml).toContain("[auth.account]");
    expect(toml).toContain('store_state_strategy = "database"');
    expect(toml).toContain("update_account_on_sign_in = true");
    expect(toml).toContain("encrypt_oauth_tokens = false");
    expect(toml).toContain("[auth.account.account_linking]");
    expect(toml).toContain("require_local_email_verified = true");
    expect(toml).toContain("[auth.oauth]");
    expect(toml).toContain("[auth.oauth.github]");
    expect(toml).toContain(`client_id_env = ${JSON.stringify(GITHUB_ENV.clientId)}`);
    expect(toml).toContain(
      `client_secret_env = ${JSON.stringify(GITHUB_ENV.clientSecret)}`,
    );
    expect(toml).toContain('authorization_endpoint_env = "BLOOD_TEST_GITHUB_AUTHORIZE_URL"');
    expect(toml).toContain("[[auth.oauth.github.user_field_mappings]]");
    expect(toml).toContain('target = "company"');
    expect(toml).toContain("[[auth.oauth.github.account_field_mappings]]");
    expect(toml).toContain('target = "accountTier"');
    expect(toml).toContain(
      `state_name = ${JSON.stringify("better-auth.state")}`,
    );
    expect(toml).toContain(
      `oauth_state_name = ${JSON.stringify("better-auth.oauth_state")}`,
    );
    expect(toml).toContain("[auth.cookies.state]");
    expect(toml).toContain("[auth.cookies.oauth_state]");
    expect(toml).not.toContain(CLIENT_SECRET);
    const cookieToml = renderBloodHostConfig(githubCookieStateProfile);
    expect(cookieToml).toContain('store_state_strategy = "cookie"');
    const serverContextToml = renderBloodHostConfig(githubServerContextProfile);
    expect(serverContextToml).toContain(
      `server_context_json = ${JSON.stringify(JSON.stringify({ tenant: "acme", role: "member" }))}`,
    );
    const standaloneServerContextToml = renderBloodHostConfig(
      githubServerContextProfile,
      { includeProbeFixtures: false },
    );
    expect(standaloneServerContextToml).toContain(
      `server_context_json = ${JSON.stringify(JSON.stringify({ tenant: "acme", role: "member" }))}`,
    );
  });

  it("rejects unsupported OAuth/account callbacks, providers and fields", () => {
    const base = githubProfile;
    const withOAuth = (oauth: unknown): Profile =>
      ({ ...base, oauth } as unknown as Profile);
    const withOptions = (options: Record<string, unknown>): Profile =>
      ({ ...base, options: { ...base.options, ...options } } as unknown as Profile);
    expect(() =>
      referenceProfile(withOAuth({ ...base.oauth, unknownField: true })),
    ).toThrow(/unsupported field/i);
    expect(() =>
      referenceProfile(withOAuth({ ...base.oauth, google: { clientIdEnv: "A" } })),
    ).toThrow(/unsupported field/i);
    expect(() =>
      referenceProfile(
        withOAuth({
          ...base.oauth,
          github: {
            ...(base.oauth as { github: Record<string, unknown> }).github,
            mapProfileToUser: () => ({}),
          },
        }),
      ),
    ).toThrow(/callback/i);
    expect(() =>
      referenceProfile(
        withOAuth({
          ...base.oauth,
          github: {
            ...(base.oauth as { github: Record<string, unknown> }).github,
            unknownKey: true,
          },
        }),
      ),
    ).toThrow(/unsupported field/i);
    expect(() =>
      referenceProfile(
        withOAuth({
          ...base.oauth,
          github: {
            ...(base.oauth as { github: Record<string, unknown> }).github,
            allowIdpInitiated: true,
          },
        }),
      ),
    ).toThrow(/unsupported field/i);
    expect(() =>
      referenceProfile(
        withOAuth({
          ...base.oauth,
          github: {
            ...(base.oauth as { github: Record<string, unknown> }).github,
            clientIdEnv: "",
          },
        }),
      ),
    ).toThrow(/environment variable name/i);
    expect(() =>
      referenceProfile(
        withOAuth({
          ...base.oauth,
          github: {
            ...(base.oauth as { github: Record<string, unknown> }).github,
            prompt: "invalid",
          },
        }),
      ),
    ).toThrow(/prompt/i);
    expect(() =>
      referenceProfile(
        withOAuth({
          ...base.oauth,
          github: {
            ...(base.oauth as { github: Record<string, unknown> }).github,
            issuer: "not-a-url",
          },
        }),
      ),
    ).toThrow(/issuer/i);
    expect(() =>
      referenceProfile(
        withOptions({
          account: {
            ...(base.options.account as Record<string, unknown>),
            unknownKey: true,
          },
        }),
      ),
    ).toThrow(/unsupported field/i);
    expect(() =>
      referenceProfile(
        withOptions({
          account: {
            ...(base.options.account as Record<string, unknown>),
            storeStateStrategy: "memory",
          },
        }),
      ),
    ).toThrow(/storeStateStrategy/i);
    expect(() =>
      referenceProfile(
        withOptions({
          account: {
            ...(base.options.account as Record<string, unknown>),
            accountLinking: {
              ...((base.options.account as Record<string, unknown>)
                .accountLinking as Record<string, unknown>),
              trustedProviders: () => ["github"],
            },
          },
        }),
      ),
    ).toThrow(/trustedProviders/i);
    expect(() =>
      referenceProfile(
        withOptions({
          account: {
            ...(base.options.account as Record<string, unknown>),
            accountLinking: {
              ...((base.options.account as Record<string, unknown>)
                .accountLinking as Record<string, unknown>),
              unknownLinkKey: true,
            },
          },
        }),
      ),
    ).toThrow(/unsupported field/i);
  });

  it(
    "rejects invalid OAuth/account TOML at startup without leaking secrets",
    async () => {
      const hosts = await ensureBloodHosts();
      const directory = await mkdtemp("/tmp/opencode/github-startup-");
      const secret = randomBytes(24).toString("hex");
      const dbPassword = "synthetic-github-startup-password";
      const base = renderBloodHostConfig(githubProfile);
      const scopeBase = renderBloodHostConfig(githubScopeProfile);
      const cases: Array<{
        label: string;
        toml: string;
        code: string;
        env?: Record<string, string>;
      }> = [
        {
          label: "unknown-oauth-key",
          toml: base.replace("[auth.oauth]\n", "[auth.oauth]\nunknown_key = true\n"),
          code: "unknown_config_key",
        },
        {
          label: "invalid-server-context-json",
          toml: base.replace(
            "[auth.oauth]\n",
            '[auth.oauth]\nserver_context_json = "{bad"\n',
          ),
          code: "invalid_config",
        },
        {
          label: "non-object-server-context-json",
          toml: base.replace(
            "[auth.oauth]\n",
            '[auth.oauth]\nserver_context_json = "[1,2]"\n',
          ),
          code: "invalid_config",
        },
        {
          label: "unknown-github-key",
          toml: base.replace(
            "[auth.oauth.github]\n",
            "[auth.oauth.github]\nunknown_key = true\n",
          ),
          code: "unknown_config_key",
        },
        {
          label: "unsupported-provider",
          toml: base.replace(
            "[auth.oauth.github]\n",
            "[auth.oauth.bogus]\nclient_id_env = \"A\"\n\n[auth.oauth.github]\n",
          ),
          code: "unknown_config_key",
        },
        {
          label: "google-provider-missing-secret-env",
          toml: base.replace(
            "[auth.oauth.github]\n",
            "[auth.oauth.google]\nclient_id_env = \"BLOOD_TEST_SOCIAL_GOOGLE_CLIENT_ID\"\n\n[auth.oauth.github]\n",
          ),
          code: "invalid_config",
        },
        {
          label: "unsupported-allow-idp-initiated",
          toml: base.replace(
            "[auth.oauth.github]\n",
            "[auth.oauth.github]\nallow_idp_initiated = true\n",
          ),
          code: "unknown_config_key",
        },
        {
          label: "missing-client-secret-env",
          toml: base.replace(
            `client_secret_env = ${JSON.stringify(GITHUB_ENV.clientSecret)}`,
            'client_secret_env = "BLOOD_TEST_GITHUB_MISSING_SECRET"',
          ),
          code: "missing_oauth_config",
        },
        {
          label: "invalid-endpoint-env",
          toml: base.replace(
            `authorization_endpoint_env = ${JSON.stringify(GITHUB_ENV.authorizeUrl)}`,
            'authorization_endpoint_env = "BLOOD_TEST_GITHUB_BAD_ENDPOINT"',
          ),
          code: "invalid_oauth_config",
          env: { BLOOD_TEST_GITHUB_BAD_ENDPOINT: "http://insecure.example.test/authorize" },
        },
        {
          label: "invalid-prompt",
          toml: scopeBase.replace('prompt = "consent"', 'prompt = "bogus"'),
          code: "invalid_config",
        },
        {
          label: "invalid-timeout",
          toml: base.replace("timeout_ms = 2000", "timeout_ms = 0"),
          code: "invalid_config",
        },
        {
          label: "unknown-account-key",
          toml: base.replace("[auth.account]\n", "[auth.account]\nunknown_key = true\n"),
          code: "unknown_config_key",
        },
        {
          label: "invalid-state-strategy",
          toml: base.replace(
            'store_state_strategy = "database"',
            'store_state_strategy = "memory"',
          ),
          code: "invalid_config",
        },
        {
          label: "unknown-linking-key",
          toml: base.replace(
            "[auth.account.account_linking]\n",
            "[auth.account.account_linking]\nunknown_key = true\n",
          ),
          code: "unknown_config_key",
        },
      ];
      try {
        for (const entry of cases) {
          const configPath = join(directory, `${entry.label}.toml`);
          await writeFile(configPath, entry.toml, { encoding: "utf8", mode: 0o600 });
          const env: NodeJS.ProcessEnv = {
            ...process.env,
            ...(entry.env ?? {}),
            BETTER_AUTH_URL: "http://127.0.0.1:4317",
            BETTER_AUTH_SECRET: secret,
            DATABASE_URL: `postgresql://postgres:${dbPassword}@127.0.0.1:1/synthetic`,
          };
          delete env.BETTER_AUTH_SECRETS;
          delete env.BLOOD_TEST_GITHUB_MISSING_SECRET;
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
});
