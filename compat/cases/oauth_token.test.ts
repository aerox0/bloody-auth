import { createHash, createHmac, generateKeyPairSync, randomBytes, sign } from "node:crypto";
import { spawnSync } from "node:child_process";
import {
  appendFileSync,
  readFileSync,
  writeFileSync,
} from "node:fs";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:https";
import type { AddressInfo } from "node:net";
import { join } from "node:path";
import { expect, it } from "vitest";
import * as jose from "jose";
import { renderBloodHostConfig } from "../harness/blood.js";
import { referenceProfile } from "../harness/profile.js";
import { seedAuthenticatedUserForSide } from "../harness/fast-seed.js";
import { runPair, scenario, type Side } from "../harness/pair.js";
import { ensureSchemaTool } from "../harness/probes.js";
import {
  OAUTH_TOKEN_TRUST_ROOTS_ENV,
  oauthTokenBackchannelProfile,
  oauthTokenConfiguredProfile,
  oauthTokenDisableJwtProfile,
  oauthTokenDpopProfile,
  oauthTokenMappedProfile,
  oauthTokenPrefixProfile,
  oauthTokenProfile,
  oauthTokenReuseProfile,
  oauthTokenRotationProfile,
  oauthTokenSerialDpopProfile,
  oauthTokenSerialProfile,
  oauthDeviceOAuthProfile,
  oauthDeviceSerialProfile,
} from "../profiles/oauth_token.js";
import {
  oauthProviderDisabledProfile,
  oauthProviderPairwiseProfile,
} from "../profiles/oauth_provider.js";

function waitMs(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function uniqueEmail(label: string): string {
  return `${label}-${randomBytes(6).toString("hex")}@example.test`;
}

function syntheticPassword(): string {
  return `Synthetic-Pass-${randomBytes(8).toString("hex")}`;
}

function cookiesFromResponse(response: Response): string {
  return response.headers
    .getSetCookie()
    .map((entry) => entry.split(";")[0]!)
    .filter((entry) => {
      const index = entry.indexOf("=");
      return index > 0 && entry.slice(index + 1).length > 0;
    })
    .join("; ");
}

function postJson(
  side: Side,
  origin: string,
  path: string,
  body: object,
  headers: Record<string, string> = {},
): Promise<Response> {
  return side.request(path, {
    method: "POST",
    credentials: "omit",
    headers: {
      "content-type": "application/json",
      origin,
      ...headers,
    },
    body: JSON.stringify(body),
  });
}

function postForm(
  side: Side,
  path: string,
  body: Record<string, string>,
  headers: Record<string, string> = {},
): Promise<Response> {
  return side.request(path, {
    method: "POST",
    credentials: "omit",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      ...headers,
    },
    body: new URLSearchParams(body).toString(),
  });
}

async function signUp(
  side: Side,
  origin: string,
  label: string,
): Promise<{ id: string; email: string; password: string; cookie: string }> {
  const email = uniqueEmail(label);
  const seeded = await seedAuthenticatedUserForSide(side, {
    label,
    name: `OAuth ${label}`,
    email,
  });
  if (seeded) {
    return {
      id: seeded.userId,
      email: seeded.email,
      password: seeded.password,
      cookie: seeded.cookie,
    };
  }
  const password = syntheticPassword();
  const response = await postJson(side, origin, "/sign-up/email", {
    name: `OAuth ${label}`,
    email,
    password,
  });
  expect(response.status, await response.clone().text()).toBe(200);
  const body = (await response.json()) as { user: { id: string } };
  return {
    id: body.user.id,
    email,
    password,
    cookie: cookiesFromResponse(response),
  };
}

async function signIn(
  side: Side,
  origin: string,
  email: string,
  password: string,
): Promise<{ id: string; cookie: string }> {
  const response = await postJson(side, origin, "/sign-in/email", {
    email,
    password,
  });
  expect(response.status, await response.clone().text()).toBe(200);
  const body = (await response.json()) as { user: { id: string } };
  return { id: body.user.id, cookie: cookiesFromResponse(response) };
}

async function authorizeCode(
  s: Parameters<Parameters<typeof scenario>[1]>[0],
  input: {
    clientId: string;
    redirectUri: string;
    cookie: string;
    verifier: string;
    scope: string;
    state: string;
    nonce?: string;
    dpopJkt?: string;
  },
): Promise<string> {
  const origin = s.profile.origin;
  const challenge = createHash("sha256")
    .update(input.verifier)
    .digest("base64url");
  const query = new URLSearchParams({
    client_id: input.clientId,
    redirect_uri: input.redirectUri,
    response_type: "code",
    scope: input.scope,
    state: input.state,
    code_challenge: challenge,
    code_challenge_method: "S256",
  });
  if (input.nonce !== undefined) query.set("nonce", input.nonce);
  if (input.dpopJkt !== undefined) query.set("dpop_jkt", input.dpopJkt);
  const authorize = await s.a.request(`/oauth2/authorize?${query}`, {
    method: "GET",
    credentials: "omit",
    headers: { cookie: input.cookie },
  });
  const authorizeText = await authorize.clone().text();
  let consentLocation = authorize.headers.get("location") ?? "";
  if (authorize.status === 200) {
    const body = JSON.parse(authorizeText) as { redirect?: boolean; url?: string };
    expect(body.redirect).toBe(true);
    consentLocation = body.url ?? "";
  } else {
    expect(authorize.status, authorizeText).toBe(302);
  }
  const consentUrl = new URL(consentLocation, origin);
  if (consentUrl.pathname !== "/consent") {
    expect(consentUrl.searchParams.get("state")).toBe(input.state);
    expect(consentUrl.searchParams.get("error")).toBeNull();
    const directCode = consentUrl.searchParams.get("code");
    expect(directCode).toBeTruthy();
    return directCode!;
  }
  const consent = await postJson(
    s.b,
    origin,
    "/oauth2/consent",
    { accept: true, oauth_query: consentUrl.searchParams.toString() },
    { cookie: input.cookie },
  );
  expect(consent.status, await consent.clone().text()).toBe(200);
  const consentBody = (await consent.json()) as { redirect: boolean; url: string };
  expect(consentBody.redirect).toBe(true);
  const callback = new URL(consentBody.url);
  expect(callback.searchParams.get("state")).toBe(input.state);
  const code = callback.searchParams.get("code");
  expect(code).toBeTruthy();
  return code!;
}

async function fetchJwks(s: Parameters<Parameters<typeof scenario>[1]>[0]) {
  const response = await s.a.request("/jwks", {
    method: "GET",
    credentials: "omit",
  });
  expect(response.status, await response.clone().text()).toBe(200);
  return (await response.json()) as { keys: jose.JWK[] };
}

scenario("oauth_token", async (s) => {
  const origin = s.profile.origin;
  const redirectUri = "https://rp.example.test/callback";

  const registration = await postJson(s.a, origin, "/oauth2/register", {
    redirect_uris: [redirectUri],
    client_name: "Token Switcher",
    token_endpoint_auth_method: "client_secret_basic",
  });
  expect(registration.status, await registration.clone().text()).toBe(201);
  const client = (await registration.json()) as {
    client_id: string;
    client_secret: string;
  };

  const user = await signUp(s.b, origin, "scenario");
  const verifier = randomBytes(32).toString("base64url");
  const nonce = `nonce-${randomBytes(8).toString("hex")}`;
  const code = await authorizeCode(s, {
    clientId: client.client_id,
    redirectUri,
    cookie: user.cookie,
    verifier,
    scope: "openid offline_access",
    state: "token-state-1",
    nonce,
  });

  const basic = `Basic ${Buffer.from(
    `${client.client_id}:${client.client_secret}`,
  ).toString("base64")}`;
  const form = {
    grant_type: "authorization_code",
    code,
    redirect_uri: redirectUri,
    code_verifier: verifier,
  };
  const token = await postForm(s.a, "/oauth2/token", form, {
    authorization: basic,
  });
  const tokenText = await token.clone().text();
  expect(token.status, tokenText).toBe(200);
  expect(token.headers.get("cache-control")).toBe("no-store");
  expect(token.headers.get("pragma")).toBe("no-cache");
  const tokens = JSON.parse(tokenText) as {
    access_token: string;
    id_token: string;
    refresh_token: string;
    token_type: string;
    expires_in: number;
    expires_at: number;
    scope: string;
  };
  expect(tokens.access_token.length).toBeGreaterThan(0);
  expect(tokens.refresh_token.length).toBeGreaterThan(0);
  expect(tokens.token_type).toBe("Bearer");
  expect(tokens.scope).toBe("openid offline_access");
  expect(tokens.expires_at).toBeGreaterThan(Math.floor(Date.now() / 1000));
  expect(tokens.expires_at - tokens.expires_in).toBeGreaterThan(0);

  const jwks = await fetchJwks(s);
  const verified = await jose.jwtVerify(
    tokens.id_token,
    jose.createLocalJWKSet(jwks),
    { issuer: `${origin}/api/auth`, audience: client.client_id },
  );
  const claims = verified.payload;
  expect(claims.sub).toBe(user.id);
  expect(claims.iss).toBe(`${origin}/api/auth`);
  expect(claims.aud).toBe(client.client_id);
  expect(claims.auth_time).toEqual(expect.any(Number));
  expect(claims.acr).toBe("0");
  expect(claims.at_hash).toEqual(expect.any(String));
  expect(claims.sid).toBeUndefined();

  const replayResponse = await postForm(s.b, "/oauth2/token", form, {
    authorization: basic,
  });
  const replayText = await replayResponse.clone().text();
  expect(replayResponse.status, replayText).toBe(400);
  expect(replayResponse.headers.get("cache-control")).toBe("no-store");
  expect(replayResponse.headers.get("pragma")).toBe("no-cache");
  const replay = JSON.parse(replayText) as {
    error: string;
    error_description: string;
  };
  expect(claims.nonce).toBe(nonce)
  expect(replay.error).toBe("invalid_grant")
});


function basicAuth(clientId: string, secret: string): string {
  return `Basic ${Buffer.from(`${clientId}:${secret}`).toString("base64")}`;
}

async function registerClient(
  side: Side,
  origin: string,
  body: Record<string, unknown>,
  headers: Record<string, string> = {},
): Promise<{ client_id: string; client_secret?: string }> {
  const response = await postJson(side, origin, "/oauth2/register", body, headers);
  expect(response.status, await response.clone().text()).toBe(201);
  return (await response.json()) as { client_id: string; client_secret?: string };
}

async function adminCreateClient(
  side: Side,
  cookie: string,
  body: Record<string, unknown>,
): Promise<{ client_id: string; client_secret?: string }> {
  const result = (await side.direct(
    "oauthProvider.direct.adminCreateOAuthClient",
    { cookie, body },
  )) as { ok: boolean; status: number; value?: any; code?: string; message?: string };
  expect(result, JSON.stringify(result)).toMatchObject({ ok: true, status: 201 });
  return result.value as { client_id: string; client_secret?: string };
}

async function exchangeCode(
  side: Side,
  form: Record<string, string>,
  headers: Record<string, string> = {},
): Promise<Response> {
  return postForm(side, "/oauth2/token", form, headers);
}

async function introspectToken(
  side: Side,
  client: { client_id: string; client_secret?: string },
  token: string,
  extra: Record<string, string> = {},
): Promise<{ status: number; body: any }> {
  const response = await postForm(side, "/oauth2/introspect", {
    client_id: client.client_id,
    client_secret: client.client_secret ?? "",
    token,
    ...extra,
  });
  return {
    status: response.status,
    body: await response.json(),
  };
}

async function revokeToken(
  side: Side,
  client: { client_id: string; client_secret?: string },
  token: string,
  extra: Record<string, string> = {},
): Promise<Response> {
  return postForm(side, "/oauth2/revoke", {
    client_id: client.client_id,
    client_secret: client.client_secret ?? "",
    token,
    ...extra,
  });
}

async function userInfoRequest(
  side: Side,
  token: string,
  method: "GET" | "POST" = "GET",
  extraHeaders: Record<string, string> = {},
  body?: Record<string, string>,
): Promise<Response> {
  if (method === "POST" && body !== undefined) {
    return postForm(side, "/oauth2/userinfo", body, extraHeaders);
  }
  return side.request("/oauth2/userinfo", {
    method,
    credentials: "omit",
    headers: { authorization: `Bearer ${token}`, ...extraHeaders },
  });
}

function base64urlJson(value: unknown): string {
  return Buffer.from(JSON.stringify(value)).toString("base64url");
}

function ed25519Jwk(publicKey: any, kid: string): any {
  return {
    ...publicKey.export({ format: "jwk" }),
    kid,
    alg: "EdDSA",
    use: "sig",
  };
}

function signClientAssertion(
  privateKey: any,
  header: Record<string, unknown>,
  payload: Record<string, unknown>,
): string {
  const signingInput = `${base64urlJson(header)}.${base64urlJson(payload)}`;
  const signature = sign(null, Buffer.from(signingInput), privateKey).toString(
    "base64url",
  );
  return `${signingInput}.${signature}`;
}

scenario("oauth_token lifecycle", async (s) => {
  const origin = s.profile.origin;
  const base = `${origin}/api/auth`;
  const redirectUri = "https://rp.example.test/callback";
  const userinfoEndpoint = `${base}/oauth2/userinfo`;

  const client = await registerClient(s.a, origin, {
    redirect_uris: [redirectUri],
    client_name: "Lifecycle Client",
    token_endpoint_auth_method: "client_secret_post",
  });
  expect(client.client_secret).toBeTruthy();
  const user = await signUp(s.b, origin, "lifecycle");

  // Authorization code exchange with PKCE, nonce and offline_access.
  const verifier = randomBytes(32).toString("base64url");
  const nonce = `lifecycle-nonce-${randomBytes(4).toString("hex")}`;
  const code = await authorizeCode(s, {
    clientId: client.client_id,
    redirectUri,
    cookie: user.cookie,
    verifier,
    scope: "openid profile email offline_access",
    state: "lifecycle-state",
    nonce,
  });
  const tokenResponse = await exchangeCode(s.a, {
    grant_type: "authorization_code",
    client_id: client.client_id,
    client_secret: client.client_secret!,
    code,
    redirect_uri: redirectUri,
    code_verifier: verifier,
  });
  const tokenText = await tokenResponse.clone().text();
  expect(tokenResponse.status, tokenText).toBe(200);
  const tokens = JSON.parse(tokenText) as {
    access_token: string;
    refresh_token: string;
    id_token: string;
    token_type: string;
    expires_in: number;
    expires_at: number;
    scope: string;
  };
  expect(tokens.token_type).toBe("Bearer");
  expect(tokens.scope).toBe("openid profile email offline_access");
  expect(tokens.refresh_token).toBeTruthy();
  expect(tokens.id_token.split(".")).toHaveLength(3);

  const jwks = await fetchJwks(s);
  const idVerified = await jose.jwtVerify(
    tokens.id_token,
    jose.createLocalJWKSet(jwks),
    { issuer: base, audience: client.client_id },
  );
  expect(idVerified.payload.sub).toBe(user.id);
  expect(idVerified.payload.nonce).toBe(nonce);
  expect(idVerified.payload.acr).toBe("0");
  expect(idVerified.payload.auth_time).toEqual(expect.any(Number));
  expect(idVerified.payload.at_hash).toEqual(expect.any(String));
  expect(idVerified.payload.sid).toBeUndefined();

  // Opaque access token introspection and UserInfo.
  const introspected = await introspectToken(s.b, client, tokens.access_token);
  expect(introspected.status, JSON.stringify(introspected.body)).toBe(200);
  expect(introspected.body).toMatchObject({
    active: true,
    client_id: client.client_id,
    azp: client.client_id,
    sub: user.id,
    iss: base,
    scope: "openid profile email offline_access",
    token_type: "Bearer",
    exp: expect.any(Number),
    iat: expect.any(Number),
    sid: expect.any(String),
  });
  expect(introspected.body.aud).toBeUndefined();

  const userinfo = await userInfoRequest(s.a, tokens.access_token);
  expect(userinfo.status, await userinfo.clone().text()).toBe(200);
  const userinfoBody = (await userinfo.json()) as Record<string, unknown>;
  expect(userinfoBody).toMatchObject({
    sub: user.id,
    name: "OAuth lifecycle",
    given_name: "OAuth",
    family_name: "lifecycle",
    email: user.email,
    email_verified: false,
  });
  const userinfoPost = await userInfoRequest(
    s.b,
    tokens.access_token,
    "POST",
    { "content-type": "application/x-www-form-urlencoded" },
    { access_token: tokens.access_token },
  );
  expect(userinfoPost.status).toBe(200);
  expect(((await userinfoPost.json()) as any).sub).toBe(user.id);
  const bothTransports = await postForm(
    s.a,
    "/oauth2/userinfo",
    { access_token: tokens.access_token },
    { authorization: `Bearer ${tokens.access_token}` },
  );
  expect(bothTransports.status).toBe(400);
  expect(await bothTransports.json()).toMatchObject({
    error: "invalid_request",
    error_description: "Multiple access token transport methods are not allowed",
  });
  const noToken = await s.a.request("/oauth2/userinfo", {
    method: "GET",
    credentials: "omit",
  });
  expect(noToken.status).toBe(401);
  expect(noToken.headers.get("www-authenticate")).toBe(
    'Bearer, DPoP algs="EdDSA ES256 ES512 PS256 RS256"',
  );
  expect(await noToken.json()).toMatchObject({
    error: "invalid_request",
    error_description: "access token not found",
  });
  const invalidToken = await userInfoRequest(s.a, "not-a-valid-token");
  expect(invalidToken.status).toBe(401);
  expect(invalidToken.headers.get("www-authenticate")).toBe(
    'Bearer error="invalid_token", error_description="Invalid access token"',
  );
  expect(await invalidToken.json()).toMatchObject({ error: "invalid_token" });
  const unknownSchemeUserInfo = await s.a.request("/oauth2/userinfo", {
    method: "GET",
    credentials: "omit",
    headers: { authorization: `Basic ${tokens.access_token}` },
  });
  expect(unknownSchemeUserInfo.status).toBe(401);
  expect(await unknownSchemeUserInfo.json()).toMatchObject({
    error: "invalid_token",
  });
  const mixedSchemeIntrospection = await introspectToken(
    s.b,
    client,
    `bEaReR ${tokens.access_token}`,
  );
  expect(mixedSchemeIntrospection.body).toMatchObject({
    active: true,
    client_id: client.client_id,
  });

  const emptyScopeRefresh = await exchangeCode(s.a, {
    grant_type: "refresh_token",
    client_id: client.client_id,
    client_secret: client.client_secret!,
    refresh_token: tokens.refresh_token,
    scope: "",
  });
  expect(emptyScopeRefresh.status).toBe(400);
  expect(await emptyScopeRefresh.json()).toMatchObject({
    error: "invalid_scope",
  });
  const doubleSpaceRefresh = await exchangeCode(s.b, {
    grant_type: "refresh_token",
    client_id: client.client_id,
    client_secret: client.client_secret!,
    refresh_token: tokens.refresh_token,
    scope: "openid  offline_access",
  });
  expect(doubleSpaceRefresh.status).toBe(400);
  expect(await doubleSpaceRefresh.json()).toMatchObject({
    error: "invalid_scope",
  });

  // Refresh token rotation, introspection and family revocation on reuse.
  const refreshForm = {
    grant_type: "refresh_token",
    client_id: client.client_id,
    client_secret: client.client_secret!,
    refresh_token: tokens.refresh_token,
  };
  const refreshedResponse = await exchangeCode(s.b, refreshForm);
  const refreshedText = await refreshedResponse.clone().text();
  expect(refreshedResponse.status, refreshedText).toBe(200);
  const refreshed = JSON.parse(refreshedText) as {
    access_token: string;
    refresh_token: string;
    id_token: string;
    scope: string;
  };
  expect(refreshed.refresh_token).not.toBe(tokens.refresh_token);
  expect(refreshed.access_token).not.toBe(tokens.access_token);
  expect(refreshed.scope).toBe("openid profile email offline_access");
  const refreshedId = await jose.jwtVerify(
    refreshed.id_token,
    jose.createLocalJWKSet(jwks),
    { issuer: base, audience: client.client_id },
  );
  expect(refreshedId.payload.auth_time).toBe(idVerified.payload.auth_time);
  expect(refreshedId.payload.nonce).toBeUndefined();

  const refreshIntrospect = await introspectToken(s.a, client, refreshed.refresh_token, {
    token_type_hint: "refresh_token",
  });
  expect(refreshIntrospect.body).toMatchObject({
    active: true,
    client_id: client.client_id,
    sub: user.id,
    scope: "openid profile email offline_access",
    token_type: "Bearer",
  });
  const refreshAccessIntrospect = await introspectToken(s.b, client, refreshed.access_token);
  expect(refreshAccessIntrospect.body).toMatchObject({
    active: true,
    client_id: client.client_id,
    sub: user.id,
  });

  const reused = await exchangeCode(s.a, refreshForm);
  expect(reused.status).toBe(400);
  expect(await reused.json()).toMatchObject({
    error: "invalid_grant",
    error_description: "invalid refresh token",
  });
  const childAfterReuse = await exchangeCode(s.b, {
    ...refreshForm,
    refresh_token: refreshed.refresh_token,
  });
  expect(childAfterReuse.status).toBe(400);
  expect(await childAfterReuse.json()).toMatchObject({ error: "invalid_grant" });
  expect((await introspectToken(s.a, client, refreshed.access_token)).body).toEqual({
    active: false,
  });

  // Scope narrowing on refresh; widening is rejected.
  const narrowVerifier = randomBytes(32).toString("base64url");
  const narrowCode2 = await authorizeCode(s, {
    clientId: client.client_id,
    redirectUri,
    cookie: user.cookie,
    verifier: narrowVerifier,
    scope: "openid profile offline_access",
    state: "narrow-state-2",
  });
  const narrowTokens = (await (
    await exchangeCode(s.a, {
      grant_type: "authorization_code",
      client_id: client.client_id,
      client_secret: client.client_secret!,
      code: narrowCode2,
      redirect_uri: redirectUri,
      code_verifier: narrowVerifier,
    })
  ).json()) as { refresh_token: string };
  const narrowedResponse = await exchangeCode(s.b, {
    ...refreshForm,
    refresh_token: narrowTokens.refresh_token,
    scope: "openid offline_access",
  });
  expect(narrowedResponse.status, await narrowedResponse.clone().text()).toBe(200);
  const narrowed = (await narrowedResponse.json()) as { scope: string };
  expect(narrowed.scope).toBe("openid offline_access");
  const widenedResponse = await exchangeCode(s.a, {
    ...refreshForm,
    refresh_token: narrowTokens.refresh_token,
    scope: "openid profile email offline_access",
  });
  expect(widenedResponse.status).toBe(400);
  expect(await widenedResponse.json()).toMatchObject({
    error: "invalid_scope",
    error_description: "unable to issue scope email",
  });

  // Wrong client cannot refresh another client's grant.
  const otherClient = await registerClient(s.b, origin, {
    redirect_uris: [redirectUri],
    token_endpoint_auth_method: "client_secret_post",
  });
  const wrongClientVerifier = randomBytes(32).toString("base64url");
  const wrongClientCode = await authorizeCode(s, {
    clientId: client.client_id,
    redirectUri,
    cookie: user.cookie,
    verifier: wrongClientVerifier,
    scope: "openid offline_access",
    state: "wrong-client-state",
  });
  const wrongClientTokens = (await (
    await exchangeCode(s.a, {
      grant_type: "authorization_code",
      client_id: client.client_id,
      client_secret: client.client_secret!,
      code: wrongClientCode,
      redirect_uri: redirectUri,
      code_verifier: wrongClientVerifier,
    })
  ).json()) as { refresh_token: string };
  const wrongClientRefresh = await exchangeCode(s.a, {
    grant_type: "refresh_token",
    client_id: otherClient.client_id,
    client_secret: otherClient.client_secret!,
    refresh_token: wrongClientTokens.refresh_token,
  });
  expect(wrongClientRefresh.status).toBe(400);
  expect(await wrongClientRefresh.json()).toMatchObject({
    error: "invalid_grant",
    error_description: "invalid refresh token",
  });

  // Revoke an active access token and confirm it is inactive and rejected at UserInfo.
  const revokeVerifier = randomBytes(32).toString("base64url");
  const revokeCode = await authorizeCode(s, {
    clientId: client.client_id,
    redirectUri,
    cookie: user.cookie,
    verifier: revokeVerifier,
    scope: "openid profile offline_access",
    state: "revoke-state",
  });
  const revokeTokens = (await (
    await exchangeCode(s.a, {
      grant_type: "authorization_code",
      client_id: client.client_id,
      client_secret: client.client_secret!,
      code: revokeCode,
      redirect_uri: redirectUri,
      code_verifier: revokeVerifier,
    })
  ).json()) as { access_token: string; refresh_token: string };
  const revokeAccess = await revokeToken(s.a, client, revokeTokens.access_token, {
    token_type_hint: "access_token",
  });
  const revokeAccessText = await revokeAccess.clone().text();
  expect(revokeAccess.status, revokeAccessText).toBe(200);
  expect(["", "null"]).toContain(revokeAccessText);
  expect((await introspectToken(s.b, client, revokeTokens.access_token)).body).toEqual({
    active: false,
  });
  const revokedUserInfo = await userInfoRequest(s.a, revokeTokens.access_token);
  expect(revokedUserInfo.status).toBe(401);
  expect(await revokedUserInfo.json()).toMatchObject({ error: "invalid_token" });

  // Revoke a refresh token and confirm the family is blocked.
  const revokeRefresh = await revokeToken(s.b, client, revokeTokens.refresh_token, {
    token_type_hint: "refresh_token",
  });
  const revokeRefreshText = await revokeRefresh.clone().text();
  expect(revokeRefresh.status, revokeRefreshText).toBe(200);
  expect(["", "null"]).toContain(revokeRefreshText);
  const afterRevoke = await exchangeCode(s.a, {
    ...refreshForm,
    refresh_token: revokeTokens.refresh_token,
  });
  expect(afterRevoke.status).toBe(400);
  expect(await afterRevoke.json()).toMatchObject({ error: "invalid_grant" });

  // Client credentials grant: opaque token, JWT token with resource, scopes.
  const ccClient = await adminCreateClient(s.a, user.cookie, {
    redirect_uris: [redirectUri],
    token_endpoint_auth_method: "client_secret_post",
    grant_types: ["client_credentials"],
    client_credentials_scopes: ["m2m:read", "m2m:write"],
  });
  const ccResponse = await exchangeCode(s.b, {
    grant_type: "client_credentials",
    client_id: ccClient.client_id,
    client_secret: ccClient.client_secret!,
  });
  expect(ccResponse.status, await ccResponse.clone().text()).toBe(200);
  const ccTokens = (await ccResponse.json()) as {
    access_token: string;
    token_type: string;
    scope: string;
    refresh_token?: string;
    id_token?: string;
  };
  expect(ccTokens.token_type).toBe("Bearer");
  expect(ccTokens.scope).toBe("m2m:read m2m:write");
  expect(ccTokens.refresh_token).toBeUndefined();
  expect(ccTokens.id_token).toBeUndefined();
  const ccIntrospect = await introspectToken(s.a, ccClient, ccTokens.access_token);
  expect(ccIntrospect.body).toMatchObject({
    active: true,
    client_id: ccClient.client_id,
    azp: ccClient.client_id,
    scope: "m2m:read m2m:write",
    token_type: "Bearer",
  });
  expect(ccIntrospect.body.sub).toBeUndefined();
  const ccScoped = await exchangeCode(s.b, {
    grant_type: "client_credentials",
    client_id: ccClient.client_id,
    client_secret: ccClient.client_secret!,
    scope: "m2m:read",
  });
  expect(ccScoped.status).toBe(200);
  expect(((await ccScoped.json()) as any).scope).toBe("m2m:read");
  const ccEmptyScope = await exchangeCode(s.a, {
    grant_type: "client_credentials",
    client_id: ccClient.client_id,
    client_secret: ccClient.client_secret!,
    scope: "",
  });
  expect(ccEmptyScope.status).toBe(400);
  expect(await ccEmptyScope.json()).toMatchObject({ error: "invalid_scope" });
  const ccDoubleSpaceScope = await exchangeCode(s.b, {
    grant_type: "client_credentials",
    client_id: ccClient.client_id,
    client_secret: ccClient.client_secret!,
    scope: "m2m:read  m2m:write",
  });
  expect(ccDoubleSpaceScope.status).toBe(400);
  expect(await ccDoubleSpaceScope.json()).toMatchObject({
    error: "invalid_scope",
  });
  const ccInvalid = await exchangeCode(s.a, {
    grant_type: "client_credentials",
    client_id: ccClient.client_id,
    client_secret: ccClient.client_secret!,
    scope: "openid m2m:read",
  });
  expect(ccInvalid.status).toBe(400);
  expect(await ccInvalid.json()).toMatchObject({
    error: "invalid_scope",
    error_description: "The following scopes are invalid: openid",
  });
  const ccJwtResponse = await exchangeCode(s.b, {
    grant_type: "client_credentials",
    client_id: ccClient.client_id,
    client_secret: ccClient.client_secret!,
    resource: userinfoEndpoint,
  });
  expect(ccJwtResponse.status, await ccJwtResponse.clone().text()).toBe(200);
  const ccJwtTokens = (await ccJwtResponse.json()) as { access_token: string };
  expect(ccJwtTokens.access_token.split(".")).toHaveLength(3);
  const ccJwtVerified = await jose.jwtVerify(
    ccJwtTokens.access_token,
    jose.createLocalJWKSet(jwks),
    { issuer: base, audience: userinfoEndpoint },
  );
  expect(ccJwtVerified.protectedHeader.typ).toBe("at+jwt");
  expect(ccJwtVerified.payload.azp).toBe(ccClient.client_id);
  expect(ccJwtVerified.payload.client_id).toBe(ccClient.client_id);
  expect(ccJwtVerified.payload.sub).toBe(ccClient.client_id);
  expect(ccJwtVerified.payload.scope).toBe("m2m:read m2m:write");
  expect(ccJwtVerified.payload.jti).toEqual(expect.any(String));
  const ccJwtIntrospect = await introspectToken(s.a, ccClient, ccJwtTokens.access_token);
  expect(ccJwtIntrospect.body).toMatchObject({
    active: true,
    client_id: ccClient.client_id,
    sub: ccClient.client_id,
    aud: userinfoEndpoint,
    token_type: "Bearer",
  });
  const ccJwtRevoke = await revokeToken(s.b, ccClient, ccJwtTokens.access_token, {
    token_type_hint: "access_token",
  });
  expect(ccJwtRevoke.status).toBe(400);
  expect(await ccJwtRevoke.json()).toMatchObject({
    error: "unsupported_token_type",
  });

  // JWT access token from authorization_code with resource indicator.
  const jwtVerifier = randomBytes(32).toString("base64url");
  const jwtChallenge = createHash("sha256").update(jwtVerifier).digest("base64url");
  const jwtAuthQuery = new URLSearchParams({
    client_id: client.client_id,
    redirect_uri: redirectUri,
    response_type: "code",
    scope: "openid profile offline_access",
    state: "jwt-resource-state",
    code_challenge: jwtChallenge,
    code_challenge_method: "S256",
    resource: userinfoEndpoint,
  });
  const jwtAuthorize = await s.a.request(`/oauth2/authorize?${jwtAuthQuery}`, {
    method: "GET",
    credentials: "omit",
    headers: { cookie: user.cookie },
  });
  const jwtAuthorizeText = await jwtAuthorize.clone().text();
  let jwtConsentLocation = jwtAuthorize.headers.get("location") ?? "";
  if (jwtAuthorize.status === 200) {
    jwtConsentLocation = (JSON.parse(jwtAuthorizeText) as { url: string }).url;
  }
  const jwtConsentUrl = new URL(jwtConsentLocation, origin);
  const jwtConsent = await postJson(
    s.b,
    origin,
    "/oauth2/consent",
    { accept: true, oauth_query: jwtConsentUrl.searchParams.toString() },
    { cookie: user.cookie },
  );
  expect(jwtConsent.status).toBe(200);
  const jwtCode = new URL(((await jwtConsent.json()) as { url: string }).url).searchParams.get("code")!;
  const jwtTokenResponse = await exchangeCode(s.a, {
    grant_type: "authorization_code",
    client_id: client.client_id,
    client_secret: client.client_secret!,
    code: jwtCode,
    redirect_uri: redirectUri,
    code_verifier: jwtVerifier,
    resource: userinfoEndpoint,
  });
  expect(jwtTokenResponse.status, await jwtTokenResponse.clone().text()).toBe(200);
  const jwtTokens = (await jwtTokenResponse.json()) as {
    access_token: string;
    refresh_token: string;
  };
  expect(jwtTokens.access_token.split(".")).toHaveLength(3);
  const jwtAccess = await jose.jwtVerify(
    jwtTokens.access_token,
    jose.createLocalJWKSet(jwks),
    { issuer: base, audience: userinfoEndpoint },
  );
  expect(jwtAccess.protectedHeader.typ).toBe("at+jwt");
  expect(jwtAccess.payload.sub).toBe(user.id);
  expect(jwtAccess.payload.azp).toBe(client.client_id);
  expect(jwtAccess.payload.sid).toEqual(expect.any(String));
  expect(jwtAccess.payload.aud).toBe(userinfoEndpoint);
  const jwtUserInfo = await userInfoRequest(s.b, jwtTokens.access_token);
  expect(jwtUserInfo.status).toBe(200);
  expect(((await jwtUserInfo.json()) as any).sub).toBe(user.id);
  const jwtIntrospect = await introspectToken(s.a, client, jwtTokens.access_token);
  expect(jwtIntrospect.body).toMatchObject({
    active: true,
    client_id: client.client_id,
    sub: user.id,
    aud: userinfoEndpoint,
  });
  const jwtRevoke = await revokeToken(s.b, client, jwtTokens.access_token, {
    token_type_hint: "access_token",
  });
  expect(jwtRevoke.status).toBe(400);
  expect(await jwtRevoke.json()).toMatchObject({ error: "unsupported_token_type" });

  // Signing out ends the session-bound JWT access token.
  const signOut = await postJson(s.a, origin, "/sign-out", {}, { cookie: user.cookie });
  expect(signOut.status).toBe(200);
  expect((await introspectToken(s.b, client, jwtTokens.access_token)).body).toEqual({
    active: false,
  });
  const afterSignOutUserInfo = await userInfoRequest(s.a, jwtTokens.access_token);
  expect(afterSignOutUserInfo.status).toBe(401);
});

scenario("oauth_token grant security", async (s) => {
  const origin = s.profile.origin;
  const base = `${origin}/api/auth`;
  const redirectUri = "https://rp.example.test/callback";

  const client = await registerClient(s.a, origin, {
    redirect_uris: [redirectUri],
    token_endpoint_auth_method: "client_secret_post",
  });
  const user = await signUp(s.b, origin, "security");

  const verifier = randomBytes(32).toString("base64url");
  const code = await authorizeCode(s, {
    clientId: client.client_id,
    redirectUri,
    cookie: user.cookie,
    verifier,
    scope: "openid offline_access",
    state: "security-1",
  });
  const form = {
    grant_type: "authorization_code",
    client_id: client.client_id,
    client_secret: client.client_secret!,
    code,
    redirect_uri: redirectUri,
    code_verifier: verifier,
  };

  // Wrong verifier fails before consuming the code; retry succeeds.
  const badVerifier = await exchangeCode(s.a, {
    ...form,
    code_verifier: randomBytes(32).toString("base64url"),
  });
  expect(badVerifier.status).toBe(400);
  expect(await badVerifier.json()).toMatchObject({
    error: "invalid_grant",
    error_description: "code verification failed",
  });
  const missingRedirect = await exchangeCode(s.a, {
    grant_type: "authorization_code",
    client_id: client.client_id,
    client_secret: client.client_secret!,
    code,
    code_verifier: verifier,
  });
  expect(missingRedirect.status).toBe(400);
  expect(await missingRedirect.json()).toMatchObject({
    error: "invalid_request",
    error_description: "redirect_uri is required",
  });
  const wrongRedirect = await exchangeCode(s.a, {
    ...form,
    redirect_uri: "https://rp.example.test/other",
  });
  expect(wrongRedirect.status).toBe(400);
  expect(await wrongRedirect.json()).toMatchObject({
    error: "invalid_grant",
    error_description: "redirect_uri mismatch",
  });
  const wrongSecret = await exchangeCode(s.a, {
    ...form,
    client_secret: "wrong-secret",
  });
  expect(wrongSecret.status).toBe(400);
  expect(await wrongSecret.json()).toMatchObject({
    error: "invalid_client",
    error_description: "invalid client_secret",
  });
  const unknownClient = await exchangeCode(s.a, {
    ...form,
    client_id: "unknown-client",
  });
  expect(unknownClient.status).toBe(400);
  expect(await unknownClient.json()).toMatchObject({
    error: "invalid_client",
    error_description: "client not found",
  });
  const basicUnknown = await exchangeCode(
    s.a,
    {
      grant_type: "authorization_code",
      code,
      redirect_uri: redirectUri,
      code_verifier: verifier,
    },
    { authorization: basicAuth("unknown-client", "secret") },
  );
  expect(basicUnknown.status).toBe(401);
  expect(basicUnknown.headers.get("www-authenticate")).toBe('Basic realm="oauth"');
  expect(await basicUnknown.json()).toMatchObject({
    error: "invalid_client",
    error_description: "client not found",
  });

  // Successful exchange then sequential replay revokes issued tokens.
  const success = await exchangeCode(s.b, form);
  expect(success.status, await success.clone().text()).toBe(200);
  const issued = (await success.json()) as {
    access_token: string;
    refresh_token: string;
  };
  const replay = await exchangeCode(s.a, form);
  expect(replay.status).toBe(400);
  expect(await replay.json()).toMatchObject({
    error: "invalid_grant",
    error_description: "invalid code",
  });
  expect((await introspectToken(s.b, client, issued.access_token)).body).toEqual({
    active: false,
  });
  const revokedRefresh = await exchangeCode(s.a, {
    grant_type: "refresh_token",
    client_id: client.client_id,
    client_secret: client.client_secret!,
    refresh_token: issued.refresh_token,
  });
  expect(revokedRefresh.status).toBe(400);
  expect(await revokedRefresh.json()).toMatchObject({ error: "invalid_grant" });

  // Concurrent redemption of one code across hosts: exactly one caller wins
  // (pinned upstream may additionally fail the in-flight winner when a replay
  // arrives mid-issuance, so retry a fresh code until a one-winner race occurs).
  let raceWinner: {
    access_token: string;
    refresh_token: string;
    id_token: string;
  } | null = null;
  for (let attempt = 0; attempt < 8 && raceWinner === null; attempt += 1) {
    const raceVerifier = randomBytes(32).toString("base64url");
    const raceCode = await authorizeCode(s, {
      clientId: client.client_id,
      redirectUri,
      cookie: user.cookie,
      verifier: raceVerifier,
      scope: "openid offline_access",
      state: `security-race-${attempt}`,
    });
    const raceForm = {
      grant_type: "authorization_code",
      client_id: client.client_id,
      client_secret: client.client_secret!,
      code: raceCode,
      redirect_uri: redirectUri,
      code_verifier: raceVerifier,
    };
    const [raceOne, raceTwo] = await Promise.all([
      exchangeCode(s.a, raceForm).then(async (response) => ({
        status: response.status,
        body: await response.json(),
      })),
      waitMs(2)
        .then(() => exchangeCode(s.b, raceForm))
        .then(async (response) => ({
          status: response.status,
          body: await response.json(),
        })),
    ]);
    const raceResults = [raceOne, raceTwo];
    const raceWinners = raceResults.filter((entry) => entry.status === 200);
    const raceFailures = raceResults.filter((entry) => entry.status === 400);
    expect(raceWinners.length).toBeLessThanOrEqual(1);
    expect(raceWinners.length + raceFailures.length).toBe(2);
    for (const failure of raceFailures) {
      const failureBody = failure.body as {
        error?: string;
        error_description?: string;
      };
      expect(failureBody).toMatchObject({ error: "invalid_grant" });
      expect(["invalid code", "grant revoked during token issuance"]).toContain(
        failureBody.error_description,
      );
    }
    if (raceWinners.length === 1) {
      raceWinner = raceWinners[0]!.body as {
        access_token: string;
        refresh_token: string;
        id_token: string;
      };
    }
  }
  expect(raceWinner).not.toBeNull();
  expect(raceWinner!.access_token).toBeTruthy();
  expect(raceWinner!.refresh_token).toBeTruthy();
  const raceIdToken = await jose.jwtVerify(
    raceWinner!.id_token,
    jose.createLocalJWKSet(await fetchJwks(s)),
    { issuer: base, audience: client.client_id },
  );
  expect(raceIdToken.payload.sub).toBe(user.id);
  expect(raceIdToken.payload.iss).toBe(base);
  expect(raceIdToken.payload.aud).toBe(client.client_id);
  expect(raceIdToken.payload.at_hash).toEqual(expect.any(String));
  const raceIntrospection = await introspectToken(
    s.a,
    client,
    raceWinner!.access_token,
  );
  expect(raceIntrospection.status).toBe(200);
  expect(typeof raceIntrospection.body.active).toBe("boolean");
  if (raceIntrospection.body.active) {
    expect(raceIntrospection.body).toMatchObject({
      client_id: client.client_id,
      sub: user.id,
    });
  }

  // Public client with PKCE only.
  const publicClient = await registerClient(s.b, origin, {
    redirect_uris: ["http://localhost:9000/cb"],
    token_endpoint_auth_method: "none",
    application_type: "native",
  });
  expect(publicClient.client_secret).toBeUndefined();
  const publicRedirect = "http://localhost:9000/cb";
  const publicVerifier = randomBytes(32).toString("base64url");
  const publicCode = await authorizeCode(s, {
    clientId: publicClient.client_id,
    redirectUri: publicRedirect,
    cookie: user.cookie,
    verifier: publicVerifier,
    scope: "openid offline_access",
    state: "public-state",
  });
  const publicMissing = await exchangeCode(s.a, {
    grant_type: "authorization_code",
    client_id: publicClient.client_id,
    code: publicCode,
    redirect_uri: publicRedirect,
  });
  expect(publicMissing.status).toBe(400);
  expect(await publicMissing.json()).toMatchObject({
    error: "invalid_request",
    error_description: "Either code_verifier or client_secret is required",
  });
  const publicSuccess = await exchangeCode(s.b, {
    grant_type: "authorization_code",
    client_id: publicClient.client_id,
    code: publicCode,
    redirect_uri: publicRedirect,
    code_verifier: publicVerifier,
  });
  expect(publicSuccess.status, await publicSuccess.clone().text()).toBe(200);
  const publicTokens = (await publicSuccess.json()) as { access_token: string };
  expect(publicTokens.access_token).toBeTruthy();

  // PKCE optional confidential client (require_pkce: false).
  const optionalClient = await adminCreateClient(s.a, user.cookie, {
    redirect_uris: [redirectUri],
    token_endpoint_auth_method: "client_secret_post",
    require_pkce: false,
  });
  const optionalVerifier = randomBytes(32).toString("base64url");
  const optionalChallenge = createHash("sha256")
    .update(optionalVerifier)
    .digest("base64url");
  const noPkceQuery = new URLSearchParams({
    client_id: optionalClient.client_id,
    redirect_uri: redirectUri,
    response_type: "code",
    scope: "openid",
    state: "optional-no-pkce",
  });
  const noPkceAuthorize = await s.a.request(`/oauth2/authorize?${noPkceQuery}`, {
    method: "GET",
    credentials: "omit",
    headers: { cookie: user.cookie },
  });
  const noPkceText = await noPkceAuthorize.clone().text();
  let noPkceLocation = noPkceAuthorize.headers.get("location") ?? "";
  if (noPkceAuthorize.status === 200) {
    noPkceLocation = (JSON.parse(noPkceText) as { url: string }).url;
  }
  const noPkceConsentUrl = new URL(noPkceLocation, origin);
  let noPkceCode = noPkceConsentUrl.searchParams.get("code") ?? "";
  if (!noPkceCode) {
    const noPkceConsent = await postJson(
      s.b,
      origin,
      "/oauth2/consent",
      { accept: true, oauth_query: noPkceConsentUrl.searchParams.toString() },
      { cookie: user.cookie },
    );
    expect(noPkceConsent.status).toBe(200);
    noPkceCode = new URL(
      ((await noPkceConsent.json()) as { url: string }).url,
    ).searchParams.get("code")!;
  }
  const noPkceToken = await exchangeCode(s.a, {
    grant_type: "authorization_code",
    client_id: optionalClient.client_id,
    client_secret: optionalClient.client_secret!,
    code: noPkceCode,
    redirect_uri: redirectUri,
  });
  expect(noPkceToken.status, await noPkceToken.clone().text()).toBe(200);
  const noPkceTokens = (await noPkceToken.json()) as { access_token: string };
  expect(noPkceTokens.access_token).toBeTruthy();

  // Authorization without PKCE rejects a supplied verifier.
  const noPkce2Query = new URLSearchParams({
    client_id: optionalClient.client_id,
    redirect_uri: redirectUri,
    response_type: "code",
    scope: "openid",
    state: "optional-no-pkce-2",
  });
  const noPkce2Authorize = await s.a.request(`/oauth2/authorize?${noPkce2Query}`, {
    method: "GET",
    credentials: "omit",
    headers: { cookie: user.cookie },
  });
  const noPkce2Text = await noPkce2Authorize.clone().text();
  let noPkce2Location = noPkce2Authorize.headers.get("location") ?? "";
  if (noPkce2Authorize.status === 200) {
    noPkce2Location = (JSON.parse(noPkce2Text) as { url: string }).url;
  }
  const noPkce2Url = new URL(noPkce2Location, origin);
  let noPkce2Code = noPkce2Url.searchParams.get("code") ?? "";
  if (!noPkce2Code) {
    const consent = await postJson(
      s.a,
      origin,
      "/oauth2/consent",
      { accept: true, oauth_query: noPkce2Url.searchParams.toString() },
      { cookie: user.cookie },
    );
    expect(consent.status).toBe(200);
    noPkce2Code = new URL(
      ((await consent.json()) as { url: string }).url,
    ).searchParams.get("code")!;
  }
  const unexpectedVerifier = await exchangeCode(s.b, {
    grant_type: "authorization_code",
    client_id: optionalClient.client_id,
    client_secret: optionalClient.client_secret!,
    code: noPkce2Code,
    redirect_uri: redirectUri,
    code_verifier: optionalVerifier,
  });
  expect(unexpectedVerifier.status).toBe(400);
  expect(await unexpectedVerifier.json()).toMatchObject({
    error: "invalid_request",
    error_description: "code_verifier provided but PKCE was not used in authorization",
  });
  void optionalChallenge;

  // private_key_jwt client authentication with assertion replay rejection.
  const keyPair = generateKeyPairSync("ed25519");
  const jwk = ed25519Jwk(keyPair.publicKey, "assertion-key");
  const assertionClient = await adminCreateClient(s.a, user.cookie, {
    redirect_uris: [redirectUri],
    token_endpoint_auth_method: "private_key_jwt",
    jwks: { keys: [jwk] },
  });
  const assertionAudience = `${base}/oauth2/token`;
  const now = Math.floor(Date.now() / 1000);
  const jti = randomBytes(12).toString("hex");
  const makeAssertion = (overrides: Record<string, unknown> = {}) =>
    signClientAssertion(
      keyPair.privateKey,
      { alg: "EdDSA", kid: "assertion-key", typ: "JWT" },
      {
        iss: assertionClient.client_id,
        sub: assertionClient.client_id,
        aud: assertionAudience,
        iat: now,
        exp: now + 120,
        jti,
        ...overrides,
      },
    );
  const assertionVerifier = randomBytes(32).toString("base64url");
  const assertionCode = await authorizeCode(s, {
    clientId: assertionClient.client_id,
    redirectUri,
    cookie: user.cookie,
    verifier: assertionVerifier,
    scope: "openid offline_access",
    state: "assertion-state",
  });
  const assertionForm = {
    grant_type: "authorization_code",
    code: assertionCode,
    redirect_uri: redirectUri,
    code_verifier: assertionVerifier,
    client_assertion_type:
      "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
    client_assertion: makeAssertion(),
  };
  const assertionToken = await exchangeCode(s.a, assertionForm);
  expect(assertionToken.status, await assertionToken.clone().text()).toBe(200);

  const assertionVerifier2 = randomBytes(32).toString("base64url");
  const assertionCode2 = await authorizeCode(s, {
    clientId: assertionClient.client_id,
    redirectUri,
    cookie: user.cookie,
    verifier: assertionVerifier2,
    scope: "openid offline_access",
    state: "assertion-state-2",
  });
  const replayAssertion = await exchangeCode(s.b, {
    ...assertionForm,
    code: assertionCode2,
    code_verifier: assertionVerifier2,
  });
  expect(replayAssertion.status).toBe(400);
  expect(await replayAssertion.json()).toMatchObject({
    error: "invalid_client",
    error_description: "client assertion jti has already been used",
  });

  const assertionVerifier3 = randomBytes(32).toString("base64url");
  const assertionCode3 = await authorizeCode(s, {
    clientId: assertionClient.client_id,
    redirectUri,
    cookie: user.cookie,
    verifier: assertionVerifier3,
    scope: "openid offline_access",
    state: "assertion-state-3",
  });
  const wrongAudience = await exchangeCode(s.a, {
    ...assertionForm,
    code: assertionCode3,
    code_verifier: assertionVerifier3,
    client_assertion: makeAssertion({
      aud: "https://wrong.example.test/token",
      jti: randomBytes(12).toString("hex"),
    }),
  });
  expect(wrongAudience.status).toBe(401);
  expect(wrongAudience.headers.get("www-authenticate")).toBe(
    'Basic realm="oauth"',
  );
  expect(await wrongAudience.json()).toMatchObject({
    error: "invalid_client",
    error_description: "client assertion signature verification failed",
  });
  const missingExp = await exchangeCode(s.b, {
    ...assertionForm,
    code: assertionCode3,
    code_verifier: assertionVerifier3,
    client_assertion: makeAssertion({
      exp: undefined,
      jti: randomBytes(12).toString("hex"),
    }),
  });
  expect(missingExp.status).toBe(400);
  expect(await missingExp.json()).toMatchObject({
    error: "invalid_client",
    error_description: "client assertion must include exp claim",
  });
});


async function makeDpopProof(input: {
  privateKey: CryptoKey;
  publicJwk: jose.JWK;
  htm: string;
  htu: string;
  jti?: string;
  iat?: number;
  ath?: string;
  alg?: string;
  typ?: string;
}): Promise<string> {
  const payload: Record<string, unknown> = {
    jti: input.jti ?? randomBytes(12).toString("hex"),
    htm: input.htm,
    htu: input.htu,
    iat: input.iat ?? Math.floor(Date.now() / 1000),
  };
  if (input.ath !== undefined) payload.ath = input.ath;
  return new jose.SignJWT(payload)
    .setProtectedHeader({
      typ: input.typ ?? "dpop+jwt",
      alg: input.alg ?? "ES256",
      jwk: input.publicJwk,
    })
    .sign(input.privateKey);
}

function dpopAth(token: string): string {
  return createHash("sha256").update(token).digest("base64url");
}

it(
  "oauth_token dpop binding proofs and replay",
  { timeout: 900_000 },
  async () => {
    await runPair(oauthTokenDpopProfile, async (s) => {
      const origin = s.profile.origin;
      const base = `${origin}/api/auth`;
      const redirectUri = "https://rp.example.test/callback";
      const tokenEndpoint = `${base}/oauth2/token`;
      const userinfoEndpoint = `${base}/oauth2/userinfo`;
      const dpopMetadata = await s.a.request(
        "~/.well-known/oauth-authorization-server/api/auth",
        { method: "GET", credentials: "omit" },
      );
      expect(dpopMetadata.status).toBe(200);
      expect(
        ((await dpopMetadata.json()) as {
          dpop_signing_alg_values_supported: string[];
        }).dpop_signing_alg_values_supported,
      ).toEqual(["ES256", "EdDSA"]);
      const user = await signUp(s.b, origin, "dpop");
      const keyPair = await jose.generateKeyPair("ES256", { extractable: true });
      const publicJwk = await jose.exportJWK(keyPair.publicKey);
      const jkt = await jose.calculateJwkThumbprint(publicJwk, "sha256");
      const otherPair = await jose.generateKeyPair("ES256", { extractable: true });
      const otherPublicJwk = await jose.exportJWK(otherPair.publicKey);

      const client = await adminCreateClient(s.a, user.cookie, {
        redirect_uris: [redirectUri],
        token_endpoint_auth_method: "client_secret_post",
        dpop_bound_access_tokens: true,
      });

      const verifier = randomBytes(32).toString("base64url");
      const challenge = createHash("sha256").update(verifier).digest("base64url");
      const query = new URLSearchParams({
        client_id: client.client_id,
        redirect_uri: redirectUri,
        response_type: "code",
        scope: "openid profile offline_access",
        state: "dpop-state",
        code_challenge: challenge,
        code_challenge_method: "S256",
        dpop_jkt: jkt,
      });
      const authorize = await s.a.request(`/oauth2/authorize?${query}`, {
        method: "GET",
        credentials: "omit",
        headers: { cookie: user.cookie },
      });
      const authorizeText = await authorize.clone().text();
      let location = authorize.headers.get("location") ?? "";
      if (authorize.status === 200) {
        location = (JSON.parse(authorizeText) as { url: string }).url;
      }
      const consentUrl = new URL(location, origin);
      let code = consentUrl.searchParams.get("code") ?? "";
      if (!code) {
        const consent = await postJson(
          s.b,
          origin,
          "/oauth2/consent",
          { accept: true, oauth_query: consentUrl.searchParams.toString() },
          { cookie: user.cookie },
        );
        expect(consent.status).toBe(200);
        code = new URL(
          ((await consent.json()) as { url: string }).url,
        ).searchParams.get("code")!;
      }
      const form = {
        grant_type: "authorization_code",
        client_id: client.client_id,
        client_secret: client.client_secret!,
        code,
        redirect_uri: redirectUri,
        code_verifier: verifier,
      };

      const missingProof = await exchangeCode(s.a, form);
      expect(missingProof.status).toBe(400);
      expect(await missingProof.json()).toMatchObject({
        error: "invalid_dpop_proof",
        error_description: "DPoP proof header is required",
      });
      const wrongHtm = await exchangeCode(s.a, form, {
        DPoP: await makeDpopProof({
          privateKey: keyPair.privateKey,
          publicJwk,
          htm: "GET",
          htu: tokenEndpoint,
        }),
      });
      expect(wrongHtm.status).toBe(400);
      expect(await wrongHtm.json()).toMatchObject({
        error: "invalid_dpop_proof",
        error_description: "DPoP proof htm does not match the request method",
      });
      const wrongHtu = await exchangeCode(s.b, form, {
        DPoP: await makeDpopProof({
          privateKey: keyPair.privateKey,
          publicJwk,
          htm: "POST",
          htu: `${base}/oauth2/other`,
        }),
      });
      expect(wrongHtu.status).toBe(400);
      expect(await wrongHtu.json()).toMatchObject({
        error: "invalid_dpop_proof",
        error_description: "DPoP proof htu does not match the request URL",
      });
      const staleProof = await exchangeCode(s.a, form, {
        DPoP: await makeDpopProof({
          privateKey: keyPair.privateKey,
          publicJwk,
          htm: "POST",
          htu: tokenEndpoint,
          iat: Math.floor(Date.now() / 1000) - 120,
        }),
      });
      expect(staleProof.status).toBe(400);
      expect(await staleProof.json()).toMatchObject({
        error: "invalid_dpop_proof",
        error_description: "DPoP proof iat is outside the accepted window",
      });
      const wrongKeyProof = await exchangeCode(s.b, form, {
        DPoP: await makeDpopProof({
          privateKey: otherPair.privateKey,
          publicJwk: otherPublicJwk,
          htm: "POST",
          htu: tokenEndpoint,
        }),
      });
      expect(wrongKeyProof.status).toBe(400);
      expect(await wrongKeyProof.json()).toMatchObject({
        error: "invalid_dpop_proof",
        error_description: "DPoP proof key does not match the bound token",
      });

      const firstProofJti = randomBytes(12).toString("hex");
      const tokenResponse = await exchangeCode(s.a, form, {
        DPoP: await makeDpopProof({
          privateKey: keyPair.privateKey,
          publicJwk,
          htm: "POST",
          htu: tokenEndpoint,
          jti: firstProofJti,
        }),
      });
      expect(tokenResponse.status, await tokenResponse.clone().text()).toBe(200);
      const tokens = (await tokenResponse.json()) as {
        access_token: string;
        refresh_token: string;
        token_type: string;
      };
      expect(tokens.token_type).toBe("DPoP");

      const introspected = await introspectToken(s.b, client, tokens.access_token);
      expect(introspected.body).toMatchObject({
        active: true,
        token_type: "DPoP",
        cnf: { jkt },
      });

      const bearerUserInfo = await userInfoRequest(s.a, tokens.access_token);
      expect(bearerUserInfo.status).toBe(401);
      expect(bearerUserInfo.headers.get("www-authenticate")).toBe(
        'DPoP error="invalid_token", error_description="DPoP-bound access token requires the DPoP authorization scheme", algs="ES256 EdDSA"',
      );
      expect(await bearerUserInfo.json()).toMatchObject({
        error: "invalid_token",
        error_description:
          "DPoP-bound access token requires the DPoP authorization scheme",
      });
      const missingProofUserInfo = await s.a.request("/oauth2/userinfo", {
        method: "GET",
        credentials: "omit",
        headers: { authorization: `DPoP ${tokens.access_token}` },
      });
      expect(missingProofUserInfo.status).toBe(401);
      expect(missingProofUserInfo.headers.get("www-authenticate")).toBe(
        'DPoP error="invalid_dpop_proof", error_description="DPoP proof header is required", algs="ES256 EdDSA"',
      );
      const badAth = await s.a.request("/oauth2/userinfo", {
        method: "GET",
        credentials: "omit",
        headers: {
          authorization: `DPoP ${tokens.access_token}`,
          DPoP: await makeDpopProof({
            privateKey: keyPair.privateKey,
            publicJwk,
            htm: "GET",
            htu: userinfoEndpoint,
            ath: "wrong",
          }),
        },
      });
      expect(badAth.status).toBe(401);
      expect(await badAth.json()).toMatchObject({
        error: "invalid_dpop_proof",
        error_description: "DPoP proof ath does not match the access token",
      });
      const userinfoProofJti = randomBytes(12).toString("hex");
      const userinfoProof = await makeDpopProof({
        privateKey: keyPair.privateKey,
        publicJwk,
        htm: "GET",
        htu: userinfoEndpoint,
        jti: userinfoProofJti,
        ath: dpopAth(tokens.access_token),
      });
      const validUserInfo = await s.b.request("/oauth2/userinfo", {
        method: "GET",
        credentials: "omit",
        headers: {
          authorization: `DPoP ${tokens.access_token}`,
          DPoP: userinfoProof,
        },
      });
      expect(validUserInfo.status, await validUserInfo.clone().text()).toBe(200);
      expect(((await validUserInfo.json()) as any).sub).toBe(user.id);
      const replayUserInfo = await s.b.request("/oauth2/userinfo", {
        method: "GET",
        credentials: "omit",
        headers: {
          authorization: `DPoP ${tokens.access_token}`,
          DPoP: userinfoProof,
        },
      });
      expect(replayUserInfo.status).toBe(401);
      expect(await replayUserInfo.json()).toMatchObject({
        error: "invalid_dpop_proof",
        error_description: "DPoP proof jti has already been used",
      });

      // DPoP-bound refresh requires matching proof and carries binding forward.
      const refreshForm = {
        grant_type: "refresh_token",
        client_id: client.client_id,
        client_secret: client.client_secret!,
        refresh_token: tokens.refresh_token,
      };
      const refreshNoProof = await exchangeCode(s.a, refreshForm);
      expect(refreshNoProof.status).toBe(400);
      expect(await refreshNoProof.json()).toMatchObject({
        error: "invalid_dpop_proof",
        error_description: "DPoP proof header is required",
      });
      const refreshWrongKey = await exchangeCode(s.a, refreshForm, {
        DPoP: await makeDpopProof({
          privateKey: otherPair.privateKey,
          publicJwk: otherPublicJwk,
          htm: "POST",
          htu: tokenEndpoint,
        }),
      });
      expect(refreshWrongKey.status).toBe(400);
      expect(await refreshWrongKey.json()).toMatchObject({
        error: "invalid_dpop_proof",
        error_description: "DPoP proof key does not match the bound token",
      });
      const refreshed = await exchangeCode(s.b, refreshForm, {
        DPoP: await makeDpopProof({
          privateKey: keyPair.privateKey,
          publicJwk,
          htm: "POST",
          htu: tokenEndpoint,
        }),
      });
      expect(refreshed.status, await refreshed.clone().text()).toBe(200);
      const refreshedTokens = (await refreshed.json()) as {
        access_token: string;
        refresh_token: string;
        token_type: string;
      };
      expect(refreshedTokens.token_type).toBe("DPoP");
      expect(refreshedTokens.refresh_token).not.toBe(tokens.refresh_token);
      expect((await introspectToken(s.a, client, refreshedTokens.access_token)).body).toMatchObject({
        active: true,
        token_type: "DPoP",
        cnf: { jkt },
      });

      // Replaying a DPoP proof jti spends the code but fails issuance.
      const secondVerifier = randomBytes(32).toString("base64url");
      const secondChallenge = createHash("sha256")
        .update(secondVerifier)
        .digest("base64url");
      const secondQuery = new URLSearchParams({
        client_id: client.client_id,
        redirect_uri: redirectUri,
        response_type: "code",
        scope: "openid offline_access",
        state: "dpop-state-2",
        code_challenge: secondChallenge,
        code_challenge_method: "S256",
        dpop_jkt: jkt,
      });
      const secondAuthorize = await s.a.request(`/oauth2/authorize?${secondQuery}`, {
        method: "GET",
        credentials: "omit",
        headers: { cookie: user.cookie },
      });
      const secondAuthorizeText = await secondAuthorize.clone().text();
      let secondLocation = secondAuthorize.headers.get("location") ?? "";
      if (secondAuthorize.status === 200) {
        secondLocation = (JSON.parse(secondAuthorizeText) as { url: string }).url;
      }
      const secondConsentUrl = new URL(secondLocation, origin);
      let secondCode = secondConsentUrl.searchParams.get("code") ?? "";
      if (!secondCode) {
        const secondConsent = await postJson(
          s.b,
          origin,
          "/oauth2/consent",
          { accept: true, oauth_query: secondConsentUrl.searchParams.toString() },
          { cookie: user.cookie },
        );
        expect(secondConsent.status).toBe(200);
        secondCode = new URL(
          ((await secondConsent.json()) as { url: string }).url,
        ).searchParams.get("code")!;
      }
      const replayProof = await makeDpopProof({
        privateKey: keyPair.privateKey,
        publicJwk,
        htm: "POST",
        htu: tokenEndpoint,
        jti: firstProofJti,
      });
      const replayToken = await exchangeCode(
        s.a,
        {
          grant_type: "authorization_code",
          client_id: client.client_id,
          client_secret: client.client_secret!,
          code: secondCode,
          redirect_uri: redirectUri,
          code_verifier: secondVerifier,
        },
        { DPoP: replayProof },
      );
      expect(replayToken.status).toBe(400);
      expect(await replayToken.json()).toMatchObject({
        error: "invalid_dpop_proof",
        error_description: "DPoP proof jti has already been used",
      });
      const spentCodeRetry = await exchangeCode(
        s.b,
        {
          grant_type: "authorization_code",
          client_id: client.client_id,
          client_secret: client.client_secret!,
          code: secondCode,
          redirect_uri: redirectUri,
          code_verifier: secondVerifier,
        },
        {
          DPoP: await makeDpopProof({
            privateKey: keyPair.privateKey,
            publicJwk,
            htm: "POST",
            htu: tokenEndpoint,
          }),
        },
      );
      expect(spentCodeRetry.status).toBe(400);
      expect(await spentCodeRetry.json()).toMatchObject({
        error: "invalid_grant",
        error_description: "invalid code",
      });
    });
  },
);

it(
  "oauth_token refresh reuse interval and token TTLs",
  { timeout: 900_000 },
  async () => {
    await runPair(oauthTokenReuseProfile, async (s) => {
      const origin = s.profile.origin;
      const base = `${origin}/api/auth`;
      const redirectUri = "https://rp.example.test/callback";
      const client = await registerClient(s.a, origin, {
        redirect_uris: [redirectUri],
        token_endpoint_auth_method: "client_secret_post",
      });
      const user = await signUp(s.b, origin, "reuse");
      const verifier = randomBytes(32).toString("base64url");
      const code = await authorizeCode(s, {
        clientId: client.client_id,
        redirectUri,
        cookie: user.cookie,
        verifier,
        scope: "openid offline_access",
        state: "reuse-state",
      });
      const exchange = await exchangeCode(s.a, {
        grant_type: "authorization_code",
        client_id: client.client_id,
        client_secret: client.client_secret!,
        code,
        redirect_uri: redirectUri,
        code_verifier: verifier,
      });
      expect(exchange.status, await exchange.clone().text()).toBe(200);
      const initial = (await exchange.json()) as {
        access_token: string;
        refresh_token: string;
        id_token: string;
        expires_in: number;
      };
      expect(initial.expires_in).toBeGreaterThan(0);
      expect(initial.expires_in).toBeLessThanOrEqual(300);
      const jwks = await fetchJwks(s);
      const idToken = await jose.jwtVerify(
        initial.id_token,
        jose.createLocalJWKSet(jwks),
        { issuer: base, audience: client.client_id },
      );
      expect(Number(idToken.payload.exp) - Number(idToken.payload.iat)).toBe(600);

      const refreshForm = {
        grant_type: "refresh_token",
        client_id: client.client_id,
        client_secret: client.client_secret!,
        refresh_token: initial.refresh_token,
        scope: "openid offline_access",
      };
      const firstRefresh = await exchangeCode(s.b, refreshForm);
      expect(firstRefresh.status, await firstRefresh.clone().text()).toBe(200);
      const firstTokens = (await firstRefresh.json()) as {
        access_token: string;
        refresh_token: string;
        id_token: string;
        expires_in: number;
        expires_at: number;
        scope: string;
      };
      const replay = await exchangeCode(s.a, refreshForm);
      expect(replay.status, await replay.clone().text()).toBe(200);
      const replayed = (await replay.json()) as typeof firstTokens;
      expect(replayed.access_token).toBe(firstTokens.access_token);
      expect(replayed.refresh_token).toBe(firstTokens.refresh_token);
      expect(replayed.id_token).toBe(firstTokens.id_token);
      expect(replayed.scope).toBe(firstTokens.scope);
      expect(replayed.expires_at).toBe(firstTokens.expires_at);
      expect(replayed.expires_in).toBeLessThanOrEqual(firstTokens.expires_in);
      expect(replayed.expires_in).toBeGreaterThanOrEqual(0);

      const mismatchedReplay = await exchangeCode(s.a, {
        ...refreshForm,
        scope: "openid",
      });
      expect(mismatchedReplay.status).toBe(400);
      expect(await mismatchedReplay.json()).toMatchObject({
        error: "invalid_grant",
        error_description: "invalid refresh token",
      });
      const childRefresh = await exchangeCode(s.b, {
        grant_type: "refresh_token",
        client_id: client.client_id,
        client_secret: client.client_secret!,
        refresh_token: firstTokens.refresh_token,
      });
      expect(childRefresh.status, await childRefresh.clone().text()).toBe(200);
      const childTokens = (await childRefresh.json()) as { refresh_token: string };
      expect(childTokens.refresh_token).not.toBe(firstTokens.refresh_token);

      const refreshRows = await s.db.query(
        'SELECT EXTRACT(EPOCH FROM ("expiresAt"::timestamptz - "createdAt"::timestamptz)) AS ttl FROM "oauthRefreshToken" WHERE "clientId" = $1 ORDER BY "createdAt" DESC LIMIT 1',
        [client.client_id],
      );
      const ttl = Number(refreshRows.rows[0].ttl);
      expect(ttl).toBeGreaterThan(3400);
      expect(ttl).toBeLessThanOrEqual(3601);

      const ccClient = await adminCreateClient(s.a, user.cookie, {
        redirect_uris: [redirectUri],
        token_endpoint_auth_method: "client_secret_post",
        grant_types: ["client_credentials"],
        client_credentials_scopes: ["m2m:read"],
      });
      const m2m = await exchangeCode(s.b, {
        grant_type: "client_credentials",
        client_id: ccClient.client_id,
        client_secret: ccClient.client_secret!,
      });
      expect(m2m.status, await m2m.clone().text()).toBe(200);
      const m2mTokens = (await m2m.json()) as { expires_in: number };
      expect(m2mTokens.expires_in).toBeGreaterThan(0);
      expect(m2mTokens.expires_in).toBeLessThanOrEqual(120);
    });
  },
);

it(
  "oauth_token prefixes and storage hashes",
  { timeout: 900_000 },
  async () => {
    await runPair(oauthTokenPrefixProfile, async (s) => {
      const origin = s.profile.origin;
      const redirectUri = "https://rp.example.test/callback";
      const client = await registerClient(s.a, origin, {
        redirect_uris: [redirectUri],
        token_endpoint_auth_method: "client_secret_post",
      });
      expect(client.client_secret!.startsWith("cs_")).toBe(true);
      const user = await signUp(s.b, origin, "prefix");
      const verifier = randomBytes(32).toString("base64url");
      const code = await authorizeCode(s, {
        clientId: client.client_id,
        redirectUri,
        cookie: user.cookie,
        verifier,
        scope: "openid offline_access",
        state: "prefix-state",
      });
      const withoutPrefix = await exchangeCode(s.a, {
        grant_type: "authorization_code",
        client_id: client.client_id,
        client_secret: client.client_secret!.slice(3),
        code,
        redirect_uri: redirectUri,
        code_verifier: verifier,
      });
      expect(withoutPrefix.status).toBe(400);
      expect(await withoutPrefix.json()).toMatchObject({
        error: "invalid_client",
        error_description: "invalid client_secret",
      });
      const exchange = await exchangeCode(s.a, {
        grant_type: "authorization_code",
        client_id: client.client_id,
        client_secret: client.client_secret!,
        code,
        redirect_uri: redirectUri,
        code_verifier: verifier,
      });
      expect(exchange.status, await exchange.clone().text()).toBe(200);
      const tokens = (await exchange.json()) as {
        access_token: string;
        refresh_token: string;
      };
      expect(tokens.access_token.startsWith("at_")).toBe(true);
      expect(tokens.refresh_token.startsWith("rt_")).toBe(true);
      const accessRaw = tokens.access_token.slice(3);
      const refreshRaw = tokens.refresh_token.slice(3);
      const accessRows = await s.db.query(
        'SELECT "token" FROM "oauthAccessToken" WHERE "clientId" = $1',
        [client.client_id],
      );
      expect(accessRows.rows).toHaveLength(1);
      expect(accessRows.rows[0].token).toBe(
        createHash("sha256").update(accessRaw).digest("base64url"),
      );
      const refreshRows = await s.db.query(
        'SELECT "token" FROM "oauthRefreshToken" WHERE "clientId" = $1',
        [client.client_id],
      );
      expect(refreshRows.rows).toHaveLength(1);
      expect(refreshRows.rows[0].token).toBe(
        createHash("sha256").update(refreshRaw).digest("base64url"),
      );
      const introspected = await introspectToken(s.b, client, tokens.access_token);
      expect(introspected.body).toMatchObject({ active: true });
      const userinfo = await userInfoRequest(s.a, tokens.access_token);
      expect(userinfo.status).toBe(200);
      const wrongPrefixRefresh = await exchangeCode(s.b, {
        grant_type: "refresh_token",
        client_id: client.client_id,
        client_secret: client.client_secret!,
        refresh_token: `xx_${refreshRaw}`,
      });
      expect(wrongPrefixRefresh.status).toBe(400);
      expect(await wrongPrefixRefresh.json()).toMatchObject({
        error: "invalid_token",
        error_description: "refresh token not found",
      });
      const refreshed = await exchangeCode(s.b, {
        grant_type: "refresh_token",
        client_id: client.client_id,
        client_secret: client.client_secret!,
        refresh_token: tokens.refresh_token,
      });
      expect(refreshed.status, await refreshed.clone().text()).toBe(200);
      const refreshedTokens = (await refreshed.json()) as {
        access_token: string;
        refresh_token: string;
      };
      expect(refreshedTokens.access_token.startsWith("at_")).toBe(true);
      expect(refreshedTokens.refresh_token.startsWith("rt_")).toBe(true);
      const revoked = await revokeToken(s.a, client, tokens.access_token, {
        token_type_hint: "access_token",
      });
      expect(revoked.status).toBe(200);
      expect((await introspectToken(s.b, client, tokens.access_token)).body).toEqual({
        active: false,
      });
    });
  },
);

it(
  "oauth_token disable jwt profile HS256 and logout hint",
  { timeout: 900_000 },
  async () => {
    await runPair(oauthTokenDisableJwtProfile, async (s) => {
      const origin = s.profile.origin;
      const base = `${origin}/api/auth`;
      const redirectUri = "https://rp.example.test/callback";
      const metadata = await s.a.request(
        "~/.well-known/oauth-authorization-server/api/auth",
        { method: "GET", credentials: "omit" },
      );
      expect(metadata.status).toBe(200);
      const metadataBody = (await metadata.json()) as Record<string, any>;
      expect(metadataBody.jwks_uri).toBeUndefined();
      expect(metadataBody.id_token_signing_alg_values_supported).toEqual(["HS256"]);
      expect(metadataBody.backchannel_logout_supported).toBe(false);

      const client = await registerClient(s.a, origin, {
        redirect_uris: [redirectUri],
        token_endpoint_auth_method: "client_secret_post",
      });
      const user = await signUp(s.b, origin, "hs256");
      const verifier = randomBytes(32).toString("base64url");
      const nonce = `hs256-nonce-${randomBytes(4).toString("hex")}`;
      const code = await authorizeCode(s, {
        clientId: client.client_id,
        redirectUri,
        cookie: user.cookie,
        verifier,
        scope: "openid offline_access",
        state: "hs256-state",
        nonce,
      });
      const exchange = await exchangeCode(s.a, {
        grant_type: "authorization_code",
        client_id: client.client_id,
        client_secret: client.client_secret!,
        code,
        redirect_uri: redirectUri,
        code_verifier: verifier,
      });
      expect(exchange.status, await exchange.clone().text()).toBe(200);
      const tokens = (await exchange.json()) as {
        access_token: string;
        refresh_token: string;
        id_token: string;
      };
      expect(tokens.access_token.includes(".")).toBe(false);
      expect(jose.decodeProtectedHeader(tokens.id_token).alg).toBe("HS256");
      const verified = await jose.jwtVerify(
        tokens.id_token,
        new TextEncoder().encode(client.client_secret!),
        { issuer: base, audience: client.client_id },
      );
      expect(verified.payload.nonce).toBe(nonce);
      expect(verified.payload.sub).toBe(user.id);
      expect(verified.payload.at_hash).toEqual(expect.any(String));
      expect((await introspectToken(s.b, client, tokens.access_token)).body).toMatchObject({
        active: true,
      });
      expect((await userInfoRequest(s.a, tokens.access_token)).status).toBe(200);
      const refreshed = await exchangeCode(s.b, {
        grant_type: "refresh_token",
        client_id: client.client_id,
        client_secret: client.client_secret!,
        refresh_token: tokens.refresh_token,
      });
      expect(refreshed.status, await refreshed.clone().text()).toBe(200);
      const refreshedTokens = (await refreshed.json()) as { id_token: string };
      expect(jose.decodeProtectedHeader(refreshedTokens.id_token).alg).toBe("HS256");

      const logoutClient = await adminCreateClient(s.a, user.cookie, {
        redirect_uris: [redirectUri],
        token_endpoint_auth_method: "client_secret_post",
        enable_end_session: true,
        skip_consent: true,
        post_logout_redirect_uris: ["https://rp.example.test/logout"],
      });
      const logoutVerifier = randomBytes(32).toString("base64url");
      const logoutCode = await authorizeCode(s, {
        clientId: logoutClient.client_id,
        redirectUri,
        cookie: user.cookie,
        verifier: logoutVerifier,
        scope: "openid offline_access",
        state: "hs256-logout",
      });
      const logoutExchange = await exchangeCode(s.a, {
        grant_type: "authorization_code",
        client_id: logoutClient.client_id,
        client_secret: logoutClient.client_secret!,
        code: logoutCode,
        redirect_uri: redirectUri,
        code_verifier: logoutVerifier,
      });
      expect(logoutExchange.status).toBe(200);
      const logoutTokens = (await logoutExchange.json()) as { id_token: string };
      const logoutVerified = await jose.jwtVerify(
        logoutTokens.id_token,
        new TextEncoder().encode(logoutClient.client_secret!),
        { issuer: base, audience: logoutClient.client_id },
      );
      expect(logoutVerified.payload.sid).toEqual(expect.any(String));
      const sessionBefore = await s.b.request("/get-session", {
        method: "GET",
        credentials: "omit",
        headers: { cookie: user.cookie },
      });
      expect(sessionBefore.status).toBe(200);
      expect(((await sessionBefore.json()) as any).session.id).toBe(
        logoutVerified.payload.sid,
      );
      const endSessionQuery = new URLSearchParams({
        id_token_hint: logoutTokens.id_token,
        post_logout_redirect_uri: "https://rp.example.test/logout",
        state: "hs256-bye",
      });
      const endSession = await s.a.request(`/oauth2/end-session?${endSessionQuery}`, {
        method: "GET",
        credentials: "omit",
        headers: { accept: "application/json", cookie: user.cookie },
      });
      expect(endSession.status, await endSession.clone().text()).toBe(200);
      const endBody = (await endSession.json()) as { redirect: boolean; url: string };
      expect(endBody.redirect).toBe(true);
      expect(endBody.url).toBe("https://rp.example.test/logout?state=hs256-bye");
      const sessionAfter = await s.b.request("/get-session", {
        method: "GET",
        credentials: "omit",
        headers: { cookie: user.cookie },
      });
      expect(sessionAfter.status).toBe(200);
      expect(await sessionAfter.json()).toBeNull();

      const stateRedirect = "https://rp.example.test/logout?state=old&keep=1";
      const stateSession = await signIn(s.b, origin, user.email, user.password);
      const stateClient = await adminCreateClient(s.a, stateSession.cookie, {
        redirect_uris: [redirectUri],
        token_endpoint_auth_method: "client_secret_post",
        enable_end_session: true,
        skip_consent: true,
        post_logout_redirect_uris: [stateRedirect],
      });
      const stateVerifier = randomBytes(32).toString("base64url");
      const stateCode = await authorizeCode(s, {
        clientId: stateClient.client_id,
        redirectUri,
        cookie: stateSession.cookie,
        verifier: stateVerifier,
        scope: "openid offline_access",
        state: "state-replace",
      });
      const stateExchange = await exchangeCode(s.a, {
        grant_type: "authorization_code",
        client_id: stateClient.client_id,
        client_secret: stateClient.client_secret!,
        code: stateCode,
        redirect_uri: redirectUri,
        code_verifier: stateVerifier,
      });
      expect(stateExchange.status).toBe(200);
      const stateTokens = (await stateExchange.json()) as { id_token: string };
      const stateQuery = new URLSearchParams({
        id_token_hint: stateTokens.id_token,
        post_logout_redirect_uri: stateRedirect,
        state: "hs256-new",
      });
      const stateEnd = await s.a.request(`/oauth2/end-session?${stateQuery}`, {
        method: "GET",
        credentials: "omit",
        headers: { accept: "application/json", cookie: stateSession.cookie },
      });
      expect(stateEnd.status, await stateEnd.clone().text()).toBe(200);
      const stateEndBody = (await stateEnd.json()) as { redirect: boolean; url: string };
      expect(stateEndBody.redirect).toBe(true);
      const stateEndUrl = new URL(stateEndBody.url);
      expect(stateEndUrl.searchParams.getAll("state")).toEqual(["hs256-new"]);
      expect(stateEndUrl.searchParams.get("keep")).toBe("1");

      const publicClient = await registerClient(s.b, origin, {
        redirect_uris: ["http://localhost:9100/cb"],
        token_endpoint_auth_method: "none",
        application_type: "native",
      });
      const publicSession = await signIn(s.b, origin, user.email, user.password);
      const publicVerifier = randomBytes(32).toString("base64url");
      const publicCode = await authorizeCode(s, {
        clientId: publicClient.client_id,
        redirectUri: "http://localhost:9100/cb",
        cookie: publicSession.cookie,
        verifier: publicVerifier,
        scope: "openid offline_access",
        state: "hs256-public",
      });
      const publicExchange = await exchangeCode(s.a, {
        grant_type: "authorization_code",
        client_id: publicClient.client_id,
        code: publicCode,
        redirect_uri: "http://localhost:9100/cb",
        code_verifier: publicVerifier,
      });
      expect(publicExchange.status, await publicExchange.clone().text()).toBe(200);
      const publicTokens = (await publicExchange.json()) as {
        access_token: string;
        id_token?: string;
      };
      expect(publicTokens.access_token).toBeTruthy();
      expect(publicTokens.id_token).toBeUndefined();

      const rejectedBackchannel = await postJson(s.a, origin, "/oauth2/register", {
        redirect_uris: [redirectUri],
        backchannel_logout_uri: "https://rp.example.test/backchannel",
      });
      expect(rejectedBackchannel.status).toBe(400);
      expect(await rejectedBackchannel.json()).toMatchObject({
        error: "invalid_client_metadata",
        error_description:
          "backchannel_logout_uri requires the jwt plugin (disableJwtPlugin must be false)",
      });
    });
  },
);

it(
  "oauth_token pairwise subjects across ID token UserInfo and introspection",
  { timeout: 900_000 },
  async () => {
    await runPair(oauthProviderPairwiseProfile, async (s) => {
      const origin = s.profile.origin;
      const base = `${origin}/api/auth`;
      const redirectUri = "https://pair.example.test/cb";
      const pairwiseSecret = "synthetic-pairwise-secret-0123456789abcdef";
      const client = await registerClient(s.a, origin, {
        redirect_uris: [redirectUri],
        token_endpoint_auth_method: "client_secret_post",
        subject_type: "pairwise",
      });
      const user = await signUp(s.b, origin, "pairwise");
      const expectedSub = createHmac("sha256", pairwiseSecret)
        .update(`pair.example.test.${user.id}`)
        .digest("base64");
      const verifier = randomBytes(32).toString("base64url");
      const code = await authorizeCode(s, {
        clientId: client.client_id,
        redirectUri,
        cookie: user.cookie,
        verifier,
        scope: "openid profile email offline_access",
        state: "pairwise-state",
      });
      const exchange = await exchangeCode(s.a, {
        grant_type: "authorization_code",
        client_id: client.client_id,
        client_secret: client.client_secret!,
        code,
        redirect_uri: redirectUri,
        code_verifier: verifier,
      });
      expect(exchange.status, await exchange.clone().text()).toBe(200);
      const tokens = (await exchange.json()) as {
        access_token: string;
        refresh_token: string;
        id_token: string;
      };
      const jwks = await fetchJwks(s);
      const idToken = await jose.jwtVerify(
        tokens.id_token,
        jose.createLocalJWKSet(jwks),
        { issuer: base, audience: client.client_id },
      );
      expect(idToken.payload.sub).toBe(expectedSub);
      expect(idToken.payload.email).toBeUndefined();
      expect((await introspectToken(s.b, client, tokens.access_token)).body).toMatchObject({
        active: true,
        sub: expectedSub,
      });
      const userinfo = await userInfoRequest(s.a, tokens.access_token);
      expect(userinfo.status).toBe(200);
      expect(await userinfo.json()).toMatchObject({
        sub: expectedSub,
        name: "OAuth pairwise",
        email: user.email,
        email_verified: false,
      });
      const refreshed = await exchangeCode(s.b, {
        grant_type: "refresh_token",
        client_id: client.client_id,
        client_secret: client.client_secret!,
        refresh_token: tokens.refresh_token,
      });
      expect(refreshed.status, await refreshed.clone().text()).toBe(200);
      const refreshedTokens = (await refreshed.json()) as {
        access_token: string;
        id_token: string;
      };
      const refreshedId = await jose.jwtVerify(
        refreshedTokens.id_token,
        jose.createLocalJWKSet(jwks),
        { issuer: base, audience: client.client_id },
      );
      expect(refreshedId.payload.sub).toBe(expectedSub);
      expect((await introspectToken(s.a, client, refreshedTokens.access_token)).body).toMatchObject({
        active: true,
        sub: expectedSub,
      });
    });
  },
);

it(
  "oauth_token key rotation grace and verification",
  { timeout: 900_000 },
  async () => {
    await runPair(oauthTokenRotationProfile, async (s) => {
      const origin = s.profile.origin;
      const base = `${origin}/api/auth`;
      const redirectUri = "https://rp.example.test/callback";
      const userinfoEndpoint = `${base}/oauth2/userinfo`;
      const client = await registerClient(s.a, origin, {
        redirect_uris: [redirectUri],
        token_endpoint_auth_method: "client_secret_post",
      });
      const user = await signUp(s.b, origin, "rotation");

      const issueTokens = async (state: string) => {
        const verifier = randomBytes(32).toString("base64url");
        const code = await authorizeCode(s, {
          clientId: client.client_id,
          redirectUri,
          cookie: user.cookie,
          verifier,
          scope: "openid offline_access",
          state,
        });
        const response = await exchangeCode(s.a, {
          grant_type: "authorization_code",
          client_id: client.client_id,
          client_secret: client.client_secret!,
          code,
          redirect_uri: redirectUri,
          code_verifier: verifier,
          resource: userinfoEndpoint,
        });
        expect(response.status, await response.clone().text()).toBe(200);
        return (await response.json()) as {
          access_token: string;
          id_token: string;
        };
      };
      const fetchJwksFrom = async (side: Side) => {
        const response = await side.request("/jwks", {
          method: "GET",
          credentials: "omit",
        });
        expect(response.status).toBe(200);
        return (await response.json()) as { keys: jose.JWK[] };
      };

      const first = await issueTokens("rotation-1");
      const firstKid = jose.decodeProtectedHeader(first.id_token).kid!;
      const firstRows = await s.db.query(
        'SELECT "id", "expiresAt" FROM "jwks" ORDER BY "createdAt" ASC',
      );
      expect(firstRows.rows).toHaveLength(1);
      expect(String(firstRows.rows[0].id)).toBe(firstKid);
      await s.db.query(
        'UPDATE "jwks" SET "expiresAt" = $1 WHERE "id" = $2',
        [new Date(Date.now() - 1000).toISOString(), firstKid],
      );

      const second = await issueTokens("rotation-2");
      const secondKid = jose.decodeProtectedHeader(second.id_token).kid!;
      expect(secondKid).not.toBe(firstKid);
      const secondRows = await s.db.query(
        'SELECT "id" FROM "jwks" ORDER BY "createdAt" ASC',
      );
      expect(secondRows.rows).toHaveLength(2);
      await s.db.query(
        'UPDATE "jwks" SET "expiresAt" = $1 WHERE "id" = $2',
        [new Date(Date.now() + 60_000).toISOString(), secondKid],
      );

      const graceA = await fetchJwksFrom(s.a);
      const graceB = await fetchJwksFrom(s.b);
      expect(graceA.keys.map((key) => key.kid).sort()).toEqual(
        [firstKid, secondKid].sort(),
      );
      expect(graceB.keys.map((key) => key.kid).sort()).toEqual(
        [firstKid, secondKid].sort(),
      );
      const firstIdVerified = await jose.jwtVerify(
        first.id_token,
        jose.createLocalJWKSet(graceA),
        { issuer: base, audience: client.client_id },
      );
      expect(firstIdVerified.payload.sub).toBe(user.id);
      const secondIdVerified = await jose.jwtVerify(
        second.id_token,
        jose.createLocalJWKSet(graceB),
        { issuer: base, audience: client.client_id },
      );
      expect(secondIdVerified.payload.sub).toBe(user.id);
      const firstAccessVerified = await jose.jwtVerify(
        first.access_token,
        jose.createLocalJWKSet(graceB),
        { issuer: base, audience: userinfoEndpoint },
      );
      expect(firstAccessVerified.payload.sub).toBe(user.id);
      expect((await introspectToken(s.a, client, first.access_token)).body).toMatchObject({
        active: true,
        client_id: client.client_id,
      });
      expect((await introspectToken(s.b, client, second.access_token)).body).toMatchObject({
        active: true,
        client_id: client.client_id,
      });

      await s.db.query(
        'UPDATE "jwks" SET "expiresAt" = $1 WHERE "id" = $2',
        [new Date(Date.now() - 6000).toISOString(), firstKid],
      );
      const afterA = await fetchJwksFrom(s.a);
      const afterB = await fetchJwksFrom(s.b);
      expect(afterA.keys.map((key) => key.kid)).toEqual([secondKid]);
      expect(afterB.keys.map((key) => key.kid)).toEqual([secondKid]);
      const secondIdAfter = await jose.jwtVerify(
        second.id_token,
        jose.createLocalJWKSet(afterA),
        { issuer: base, audience: client.client_id },
      );
      expect(secondIdAfter.payload.sub).toBe(user.id);
      await expect(
        jose.jwtVerify(first.id_token, jose.createLocalJWKSet(afterA), {
          issuer: base,
          audience: client.client_id,
        }),
      ).rejects.toThrow();
      // The in-process JWKS cache retains the rotated key for its cache TTL,
      // so stored-key introspection keeps accepting the older token while the
      // published JWKS already excludes it.
      expect((await introspectToken(s.a, client, first.access_token)).body).toMatchObject({
        active: true,
      });
      expect((await introspectToken(s.b, client, second.access_token)).body).toMatchObject({
        active: true,
      });
    });
  },
);

it(
  "oauth_token mapped serial configured schema and CLI parity",
  { timeout: 900_000 },
  async () => {
    const schemaTool = await ensureSchemaTool();
    for (const profile of [
      oauthTokenProfile,
      oauthTokenMappedProfile,
      oauthTokenSerialProfile,
      oauthTokenConfiguredProfile,
    ]) {
      await runPair(profile, async (s) => {
        const origin = s.profile.origin;
        const redirectUri = "https://rp.example.test/callback";
        const client = await registerClient(s.a, origin, {
          redirect_uris: [redirectUri],
          token_endpoint_auth_method: "client_secret_post",
        });
        const user = await signUp(s.b, origin, `schema-${profile.id}`);
        const verifier = randomBytes(32).toString("base64url");
        const code = await authorizeCode(s, {
          clientId: client.client_id,
          redirectUri,
          cookie: user.cookie,
          verifier,
          scope: "openid offline_access",
          state: `schema-${profile.id}`,
        });
        const exchange = await exchangeCode(s.a, {
          grant_type: "authorization_code",
          client_id: client.client_id,
          client_secret: client.client_secret!,
          code,
          redirect_uri: redirectUri,
          code_verifier: verifier,
        });
        const exchangeText = await exchange.clone().text();
        expect(exchange.status, `${profile.id} ${s.pairing.a}/${s.pairing.b}: ${exchangeText}`).toBe(200);
        const tokens = (await exchange.json()) as {
          access_token: string;
          refresh_token: string;
        };
        const writeSide = profile.id === "oauth_token-configured" ? s.a : s.b;
        const refreshed = await exchangeCode(writeSide, {
          grant_type: "refresh_token",
          client_id: client.client_id,
          client_secret: client.client_secret!,
          refresh_token: tokens.refresh_token,
        });
        expect(refreshed.status, await refreshed.clone().text()).toBe(200);
        const refreshedTokens = (await refreshed.json()) as {
          access_token: string;
          refresh_token: string;
        };
        expect((await introspectToken(s.a, client, refreshedTokens.access_token)).body).toMatchObject({
          active: true,
          client_id: client.client_id,
          sub: user.id,
        });
        expect((await userInfoRequest(s.b, refreshedTokens.access_token)).status).toBe(200);
        const revoked = await revokeToken(s.a, client, refreshedTokens.refresh_token, {
          token_type_hint: "refresh_token",
        });
        expect(revoked.status).toBe(200);

        const mapped = profile.id === "oauth_token-mapped";
        const accessTable = mapped ? "app_oauth_access_token" : "oauthAccessToken";
        const refreshTable = mapped ? "app_oauth_refresh_token" : "oauthRefreshToken";
        const clientColumn = mapped ? "client_id" : "clientId";
        const userColumn = mapped ? "user_id" : "userId";
        const accessRows = await s.db.query(
          `SELECT "${clientColumn}" AS client_id, "${userColumn}" AS user_id FROM "${s.profile.schema}"."${accessTable}"`,
        );
        expect(accessRows.rows.length).toBeGreaterThanOrEqual(1);
        expect(String(accessRows.rows[0].client_id)).toBe(client.client_id);
        const refreshRows = await s.db.query(
          `SELECT "${clientColumn}" AS client_id FROM "${s.profile.schema}"."${refreshTable}"`,
        );
        expect(refreshRows.rows.length).toBeGreaterThanOrEqual(1);
        expect(String(refreshRows.rows[0].client_id)).toBe(client.client_id);

        const dir = await mkdtemp("/tmp/opencode/oauth-token-schema-");
        const configPath = join(dir, "config.toml");
        await writeFile(configPath, renderBloodHostConfig(s.profile), "utf8");
        const env: NodeJS.ProcessEnv = {
          ...process.env,
          BETTER_AUTH_URL: s.profile.origin,
          BETTER_AUTH_SECRET: s.profile.keys.secret,
          DATABASE_URL: s.db.options.connectionString ?? "",
        };
        delete env.BETTER_AUTH_SECRETS;
        try {
          for (const command of ["check", "preview", "apply", "check"]) {
            const result = spawnSync(schemaTool, [command, configPath], {
              cwd: join(process.cwd(), ".."),
              env,
              encoding: "utf8",
              timeout: 30_000,
            });
            expect(result.status, `${profile.id} ${command}: ${result.stderr}`).toBe(0);
            if (command === "preview") {
              expect(result.stdout.trim(), `${profile.id} preview`).toBe("");
            }
          }
        } finally {
          await rm(dir, { recursive: true, force: true });
        }
      });
    }
  },
);

it(
  "oauth_token disabled sibling absence",
  { timeout: 900_000 },
  async () => {
    await runPair(oauthProviderDisabledProfile, async (s) => {
      for (const [path, method] of [
        ["/oauth2/token", "POST"],
        ["/oauth2/userinfo", "GET"],
        ["/oauth2/introspect", "POST"],
        ["/oauth2/revoke", "POST"],
        ["/oauth2/end-session", "GET"],
        ["/oauth2/end-session/confirm", "POST"],
      ] as const) {
        const response =
          method === "GET"
            ? await s.a.request(path, { method, credentials: "omit" })
            : await s.a.request(path, {
                method,
                credentials: "omit",
                headers: { "content-type": "application/json" },
                body: "{}",
              });
        expect(response.status, path).toBe(404);
      }
      const tables = (await s.a.direct("fixture.tables", {})) as string[];
      expect(tables).not.toContain("oauthRefreshToken");
      expect(tables).not.toContain("oauthAccessToken");
      const existing = await s.db.query(
        "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public' AND table_name IN ('oauthRefreshToken','oauthAccessToken')",
      );
      expect(existing.rows).toHaveLength(0);
      const bloodSide =
        s.pairing.a === "blood" ? s.a : s.pairing.b === "blood" ? s.b : null;
      if (bloodSide !== null) {
        const summary = (await bloodSide.direct("registry.inventory", {})) as {
          features: string[];
          operations: Array<{ id: string }>;
        };
        expect(summary.features).not.toContain("oauth_provider");
        for (const id of [
          "oauth2Token",
          "oauth2UserInfo",
          "oauth2Introspect",
          "oauth2Revoke",
          "oauth2EndSession",
          "oauth2EndSessionConfirmation",
        ]) {
          expect(summary.operations.some((op) => op.id === id)).toBe(false);
        }
      }
    });
  },
);

it(
  "oauth_token device authorization grant over oauth2 token",
  { timeout: 900_000 },
  async () => {
    await runPair(oauthDeviceOAuthProfile, async (s) => {
      const origin = s.profile.origin;
      const base = `${origin}/api/auth`;
      const deviceGrant = "urn:ietf:params:oauth:grant-type:device_code";
      const metadata = await s.a.request(
        "~/.well-known/oauth-authorization-server/api/auth",
        { method: "GET", credentials: "omit" },
      );
      expect(metadata.status).toBe(200);
      const metadataBody = (await metadata.json()) as {
        grant_types_supported: string[];
        device_authorization_endpoint: string;
      };
      expect(metadataBody.grant_types_supported).toContain(deviceGrant);
      expect(metadataBody.device_authorization_endpoint).toBe(
        `${base}/device/code`,
      );

      const user = await signUp(s.b, origin, "device-oauth");
      const client = await adminCreateClient(s.a, user.cookie, {
        token_endpoint_auth_method: "none",
        grant_types: [deviceGrant, "refresh_token"],
        scope: "openid profile email offline_access",
        application_type: "native",
      });
      const missingClient = await postJson(s.a, origin, "/device/code", {
        scope: "openid",
      });
      expect(missingClient.status).toBe(400);
      expect(await missingClient.json()).toMatchObject({
        error: "invalid_request",
        error_description: "client_id is required",
      });
      const unknownClient = await postJson(s.b, origin, "/device/code", {
        client_id: "missing-device-oauth-client",
        scope: "openid",
      });
      expect(unknownClient.status).toBe(400);
      expect(await unknownClient.json()).toMatchObject({
        error: "invalid_client",
        error_description: "Invalid client ID",
      });

      const codeResponse = await postJson(s.a, origin, "/device/code", {
        client_id: client.client_id,
        scope: "openid profile email offline_access",
      });
      expect(codeResponse.status, await codeResponse.clone().text()).toBe(200);
      const code = (await codeResponse.json()) as {
        device_code: string;
        user_code: string;
        verification_uri: string;
        interval: number;
      };
      expect(code.device_code).toMatch(/^[A-Za-z0-9]{40}$/);
      const verification = await s.b.request(
        `/device?user_code=${encodeURIComponent(code.user_code)}`,
        {
          method: "GET",
          credentials: "omit",
          headers: { cookie: user.cookie },
        },
      );
      expect(verification.status).toBe(200);
      expect(await verification.json()).toMatchObject({
        status: "pending",
        client_id: client.client_id,
        scope: "openid profile email offline_access",
      });
      const approved = await postJson(
        s.a,
        origin,
        "/device/approve",
        { userCode: code.user_code },
        { cookie: user.cookie },
      );
      expect(approved.status, await approved.clone().text()).toBe(200);
      expect(await approved.json()).toMatchObject({ success: true });

      const firstParty = await postJson(s.b, origin, "/device/token", {
        grant_type: deviceGrant,
        device_code: code.device_code,
        client_id: client.client_id,
      });
      expect(firstParty.status).toBe(400);
      expect(await firstParty.json()).toMatchObject({
        error: "invalid_grant",
        error_description:
          "This device code must be exchanged at the OAuth token endpoint (/oauth2/token).",
      });
      const wrongClient = await exchangeCode(s.a, {
        grant_type: deviceGrant,
        device_code: code.device_code,
        client_id: "wrong-device-client",
      });
      expect(wrongClient.status).toBe(400);
      expect(await wrongClient.json()).toMatchObject({
        error: "invalid_client",
        error_description: "client not found",
      });
      const issued = await exchangeCode(s.b, {
        grant_type: deviceGrant,
        device_code: code.device_code,
        client_id: client.client_id,
      });
      expect(issued.status, await issued.clone().text()).toBe(200);
      const tokens = (await issued.json()) as {
        access_token: string;
        refresh_token: string;
        id_token: string;
        token_type: string;
        scope: string;
      };
      expect(tokens.token_type).toBe("Bearer");
      expect(tokens.access_token.length).toBeGreaterThan(0);
      expect(tokens.refresh_token.length).toBeGreaterThan(0);
      expect(tokens.id_token.length).toBeGreaterThan(0);
      expect(tokens.scope).toBe("openid profile email offline_access");
      const jwks = await fetchJwks(s);
      const idToken = await jose.jwtVerify(
        tokens.id_token,
        jose.createLocalJWKSet(jwks),
        { issuer: base, audience: client.client_id },
      );
      expect(idToken.payload.sub).toBe(user.id);
      expect((await userInfoRequest(s.b, tokens.access_token)).status).toBe(200);
      const publicRefresh = await exchangeCode(s.a, {
        grant_type: "refresh_token",
        client_id: client.client_id,
        refresh_token: tokens.refresh_token,
      });
      expect(publicRefresh.status, await publicRefresh.clone().text()).toBe(200);
      const replay = await exchangeCode(s.a, {
        grant_type: deviceGrant,
        device_code: code.device_code,
        client_id: client.client_id,
      });
      expect(replay.status).toBe(400);
      expect(await replay.json()).toMatchObject({ error: "invalid_grant" });

      const confidential = await adminCreateClient(s.a, user.cookie, {
        token_endpoint_auth_method: "client_secret_basic",
        grant_types: [deviceGrant],
        scope: "openid",
        application_type: "web",
        redirect_uris: ["https://device.example.test/callback"],
      });
      const basic = basicAuth(
        confidential.client_id,
        confidential.client_secret!,
      );
      const basicCode = await postForm(
        s.b,
        "/device/code",
        { scope: "openid" },
        { authorization: basic },
      );
      expect(basicCode.status, await basicCode.clone().text()).toBe(200);
      const basicCodeBody = (await basicCode.json()) as {
        device_code: string;
        user_code: string;
      };
      const basicVerify = await s.a.request(
        `/device?user_code=${encodeURIComponent(basicCodeBody.user_code)}`,
        {
          method: "GET",
          credentials: "omit",
          headers: { cookie: user.cookie },
        },
      );
      expect(basicVerify.status).toBe(200);
      expect(await basicVerify.json()).toMatchObject({
        client_id: confidential.client_id,
      });
      const basicApprove = await postJson(
        s.b,
        origin,
        "/device/approve",
        { userCode: basicCodeBody.user_code },
        { cookie: user.cookie },
      );
      expect(basicApprove.status).toBe(200);
      const basicToken = await exchangeCode(
        s.a,
        {
          grant_type: deviceGrant,
          device_code: basicCodeBody.device_code,
        },
        { authorization: basic },
      );
      expect(basicToken.status, await basicToken.clone().text()).toBe(200);
      const basicTokens = (await basicToken.json()) as {
        access_token: string;
        token_type: string;
      };
      expect(basicTokens.token_type).toBe("Bearer");
      expect(basicTokens.access_token.length).toBeGreaterThan(0);
      const basicIntrospection = await postForm(
        s.b,
        "/oauth2/introspect",
        { token: basicTokens.access_token },
        { authorization: basic },
      );
      expect(basicIntrospection.status).toBe(200);
      expect(await basicIntrospection.json()).toMatchObject({
        active: true,
        client_id: confidential.client_id,
        sub: user.id,
      });

      const postClient = await adminCreateClient(s.a, user.cookie, {
        token_endpoint_auth_method: "client_secret_post",
        grant_types: [deviceGrant],
        scope: "openid",
        application_type: "web",
        redirect_uris: ["https://device-post.example.test/callback"],
      });
      const postCode = await postForm(s.b, "/device/code", {
        client_id: postClient.client_id,
        client_secret: postClient.client_secret!,
        scope: "openid",
      });
      expect(postCode.status, await postCode.clone().text()).toBe(200);
      const postCodeBody = (await postCode.json()) as {
        device_code: string;
        user_code: string;
      };
      const mismatchAuth = await postForm(
        s.b,
        "/device/code",
        {
          client_id: client.client_id,
          scope: "openid",
        },
        { authorization: basic },
      );
      expect(mismatchAuth.status).toBe(400);
      expect(await mismatchAuth.json()).toMatchObject({
        error: "invalid_client",
        error_description: "Client ID mismatch",
      });
      const postVerify = await s.a.request(
        `/device?user_code=${encodeURIComponent(postCodeBody.user_code)}`,
        {
          method: "GET",
          credentials: "omit",
          headers: { cookie: user.cookie },
        },
      );
      expect(postVerify.status).toBe(200);
      expect(await postVerify.json()).toMatchObject({
        client_id: postClient.client_id,
      });
      const postApprove = await postJson(
        s.a,
        origin,
        "/device/approve",
        { userCode: postCodeBody.user_code },
        { cookie: user.cookie },
      );
      expect(postApprove.status, await postApprove.clone().text()).toBe(200);
      const postToken = await exchangeCode(s.b, {
        grant_type: deviceGrant,
        device_code: postCodeBody.device_code,
        client_id: postClient.client_id,
        client_secret: postClient.client_secret!,
      });
      expect(postToken.status, await postToken.clone().text()).toBe(200);
      const postTokens = (await postToken.json()) as { access_token: string };
      expect(postTokens.access_token.length).toBeGreaterThan(0);
      const missingTokenClient = await exchangeCode(s.a, {
        grant_type: deviceGrant,
        device_code: "missing-device-code",
      });
      expect(missingTokenClient.status).toBe(400);
      expect(await missingTokenClient.json()).toMatchObject({
        error: "invalid_request",
        error_description: "Missing required client_id",
      });
      const missingCode = await exchangeCode(s.b, {
        grant_type: deviceGrant,
        client_id: client.client_id,
      });
      expect(missingCode.status).toBe(400);
      expect(await missingCode.json()).toMatchObject({
        error: "invalid_request",
        error_description: "device_code is required",
      });
      const unknownCode = await exchangeCode(s.a, {
        grant_type: deviceGrant,
        client_id: client.client_id,
        device_code: "unknown-device-code",
      });
      expect(unknownCode.status).toBe(400);
      expect(await unknownCode.json()).toMatchObject({
        error: "invalid_grant",
        error_description: "Invalid device code",
      });
    });
  },
);

function mergeCookies(baseCookie: string, response: Response): string {
  const merged = new Map<string, string>();
  for (const part of baseCookie.split(";")) {
    const trimmed = part.trim();
    const index = trimmed.indexOf("=");
    if (index > 0) {
      merged.set(trimmed.slice(0, index), trimmed.slice(index + 1));
    }
  }
  for (const cookie of response.headers.getSetCookie()) {
    const pair = cookie.split(";")[0] ?? "";
    const index = pair.indexOf("=");
    if (index > 0) {
      merged.set(pair.slice(0, index), pair.slice(index + 1));
    }
  }
  return [...merged.entries()].map(([name, value]) => `${name}=${value}`).join("; ");
}

function confirmationCookieFromResponse(
  response: Response,
): { name: string; value: string } {
  for (const cookie of response.headers.getSetCookie()) {
    const pair = cookie.split(";")[0] ?? "";
    const index = pair.indexOf("=");
    if (index <= 0) continue;
    const name = pair.slice(0, index);
    if (name.endsWith(".oauth_logout_confirmation")) {
      return { name, value: pair.slice(index + 1) };
    }
  }
  throw new Error("logout confirmation cookie was not set");
}

async function waitForLogoutToken(
  records: Array<{ token: string; aud: string; sid: string }>,
  aud: string,
  sid: string,
  timeoutMs = 10_000,
): Promise<string> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const found = records.find((entry) => entry.aud === aud && entry.sid === sid);
    if (found) return found.token;
    await new Promise((resolve) => setTimeout(resolve, 25));
  }
  throw new Error(`Timed out waiting for back-channel logout token for ${aud}`);
}

it(
  "oauth_token end-session confirmation browser redirects and backchannel logout",
  { timeout: 900_000 },
  async () => {
    const dir = await mkdtemp("/tmp/opencode/oauth-token-backchannel-");
    const hostname = `bc-${randomBytes(6).toString("hex")}.rp.example.test`;
    const caKey = join(dir, "ca.key");
    const caCert = join(dir, "ca.pem");
    const serverKey = join(dir, "server.key");
    const serverCsr = join(dir, "server.csr");
    const serverCert = join(dir, "server.crt");
    const extFile = join(dir, "ext.cnf");
    await writeFile(extFile, `subjectAltName=DNS:${hostname}\n`, "utf8");
    const openssl = (
      args: string[],
      label: string,
    ): void => {
      const result = spawnSync("openssl", args, {
        encoding: "utf8",
        timeout: 30_000,
      });
      expect(result.status, `${label}: ${result.stderr}`).toBe(0);
    };
    openssl(
      [
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-keyout",
        caKey,
        "-out",
        caCert,
        "-days",
        "2",
        "-subj",
        "/CN=Bloody Auth Test CA",
      ],
      "ca",
    );
    openssl(
      [
        "req",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-keyout",
        serverKey,
        "-out",
        serverCsr,
        "-subj",
        `/CN=${hostname}`,
      ],
      "server-csr",
    );
    openssl(
      [
        "x509",
        "-req",
        "-in",
        serverCsr,
        "-CA",
        caCert,
        "-CAkey",
        caKey,
        "-CAcreateserial",
        "-out",
        serverCert,
        "-days",
        "2",
        "-extfile",
        extFile,
      ],
      "server-cert",
    );

    const records: Array<{ token: string; aud: string; sid: string }> = [];
    const server = createServer(
      {
        key: readFileSync(serverKey),
        cert: readFileSync(serverCert),
      },
      (req, res) => {
        let body = "";
        req.on("data", (chunk: Buffer) => {
          body += chunk.toString("utf8");
        });
        req.on("end", () => {
          if (req.method !== "POST" || req.url !== "/backchannel") {
            res.writeHead(404, { "content-type": "application/json" });
            res.end("{}");
            return;
          }
          const token = new URLSearchParams(body).get("logout_token");
          if (token) {
            try {
              const payload = jose.decodeJwt(token);
              records.push({
                token,
                aud: typeof payload.aud === "string" ? payload.aud : "",
                sid: typeof payload.sid === "string" ? payload.sid : "",
              });
            } catch {
              // Ignore malformed tokens; assertions below fail on timeout.
            }
          }
          res.writeHead(200, { "content-type": "application/json" });
          res.end("{}");
        });
      },
    );
    await new Promise<void>((resolve, reject) => {
      server.once("error", reject);
      server.listen(0, "127.0.0.1", () => resolve());
    });
    const port = (server.address() as AddressInfo).port;
    const hostsPath = "/etc/hosts";
    const hostsLine = `127.0.0.1 ${hostname}`;
    appendFileSync(hostsPath, `\n${hostsLine}\n`);
    const previousTrustRoots = process.env[OAUTH_TOKEN_TRUST_ROOTS_ENV];
    process.env[OAUTH_TOKEN_TRUST_ROOTS_ENV] = caCert;
    try {
      await runPair(oauthTokenBackchannelProfile, async (s) => {
        const origin = s.profile.origin;
        const base = `${origin}/api/auth`;
        const redirectUri = "https://rp.example.test/callback";
        const logoutUri = "https://rp.example.test/logged-out";
        const backchannelUri = `https://${hostname}:${port}/backchannel`;
        const client = await adminCreateClient(s.a, (await signUp(s.b, origin, "backchannel-admin")).cookie, {
          redirect_uris: [redirectUri],
          token_endpoint_auth_method: "client_secret_post",
          enable_end_session: true,
          skip_consent: true,
          post_logout_redirect_uris: [logoutUri],
          backchannel_logout_uri: backchannelUri,
          backchannel_logout_session_required: true,
        });
        const currentSessionId = async (side: Side, cookie: string) => {
          const response = await side.request("/get-session", {
            method: "GET",
            credentials: "omit",
            headers: { cookie },
          });
          expect(response.status).toBe(200);
          const body = (await response.json()) as { session?: { id: string } } | null;
          return body?.session?.id;
        };
        const issue = async (cookie: string) => {
          const verifier = randomBytes(32).toString("base64url");
          const code = await authorizeCode(s, {
            clientId: client.client_id,
            redirectUri,
            cookie,
            verifier,
            scope: "openid offline_access",
            state: `backchannel-${randomBytes(4).toString("hex")}`,
          });
          const response = await exchangeCode(s.a, {
            grant_type: "authorization_code",
            client_id: client.client_id,
            client_secret: client.client_secret!,
            code,
            redirect_uri: redirectUri,
            code_verifier: verifier,
          });
          expect(response.status, await response.clone().text()).toBe(200);
          return (await response.json()) as {
            access_token: string;
            refresh_token: string;
            id_token: string;
          };
        };
        const assertLogoutToken = async (token: string, sid: string, sub: string) => {
          const header = jose.decodeProtectedHeader(token);
          expect(header.typ).toBe("logout+jwt");
          expect(header.alg).not.toBe("none");
          const jwks = await fetchJwks(s);
          const verified = await jose.jwtVerify(
            token,
            jose.createLocalJWKSet(jwks),
            { issuer: base, audience: client.client_id },
          );
          expect(verified.payload.sub).toBe(sub);
          expect(verified.payload.sid).toBe(sid);
          expect(verified.payload.jti).toEqual(expect.any(String));
          expect(verified.payload.nonce).toBeUndefined();
          expect(verified.payload.events).toEqual({
            "http://schemas.openid.net/event/backchannel-logout": {},
          });
          expect(Number(verified.payload.iat)).toEqual(expect.any(Number));
          expect(Number(verified.payload.exp) - Number(verified.payload.iat)).toBeGreaterThan(0);
          expect(Number(verified.payload.exp) - Number(verified.payload.iat)).toBeLessThanOrEqual(120);
        };

        const waitForSingleLogout = async (sid: string) => {
          const token = await waitForLogoutToken(records, client.client_id, sid);
          expect(
            records.filter(
              (entry) => entry.aud === client.client_id && entry.sid === sid,
            ),
          ).toHaveLength(1);
          return token;
        };

        const user = await signUp(s.b, origin, "backchannel");
        const firstTokens = await issue(user.cookie);
        const firstSid = await currentSessionId(s.a, user.cookie);
        expect(firstSid).toEqual(expect.any(String));

        const missingState = await postForm(
          s.a,
          "/oauth2/end-session/confirm",
          { action: "confirm" },
          { cookie: user.cookie, origin, accept: "text/html", "x-bloody-browser-navigation": "1" },
        );
        expect(missingState.status).toBe(400);
        expect(await currentSessionId(s.b, user.cookie)).toBe(firstSid);

        const query = new URLSearchParams({
          client_id: client.client_id,
          post_logout_redirect_uri: logoutUri,
          state: "confirmed-state",
        });
        const confirmation = await s.a.request(
          `/oauth2/end-session?${query}`,
          {
            method: "GET",
            credentials: "omit",
            headers: { cookie: user.cookie, accept: "text/html", "x-bloody-browser-navigation": "1" },
          },
        );
        expect(confirmation.status).toBe(200);
        expect(confirmation.headers.get("location")).toBeNull();
        expect(confirmation.headers.get("cache-control")).toBe("no-store");
        expect(confirmation.headers.get("content-security-policy")).toBe(
          "default-src 'none'; base-uri 'none'; frame-ancestors 'none'",
        );
        const confirmationText = await confirmation.clone().text();
        expect(confirmationText).toContain(
          '<form method="post" data-oidc-logout-confirmation',
        );
        expect(confirmationText).toContain('name="action" value="confirm"');
        expect(confirmationText).toContain("Confirm logout");
        const confirmationCookie = confirmationCookieFromResponse(confirmation);
        const confirmedCookies = mergeCookies(user.cookie, confirmation);
        expect(await currentSessionId(s.b, user.cookie)).toBe(firstSid);

        const tampered = await postForm(
          s.a,
          "/oauth2/end-session/confirm",
          { action: "confirm" },
          {
            cookie: `${user.cookie}; ${confirmationCookie.name}=tampered`,
            origin,
            accept: "text/html", "x-bloody-browser-navigation": "1",
          },
        );
        expect(tampered.status).toBe(400);
        expect(await currentSessionId(s.a, user.cookie)).toBe(firstSid);

        const crossOrigin = await postForm(
          s.b,
          "/oauth2/end-session/confirm",
          { action: "confirm" },
          {
            cookie: confirmedCookies,
            origin: "https://attacker.example",
            accept: "text/html", "x-bloody-browser-navigation": "1",
          },
        );
        expect(crossOrigin.status).toBe(403);
        expect(await currentSessionId(s.b, user.cookie)).toBe(firstSid);

        const completed = await postForm(
          s.a,
          "/oauth2/end-session/confirm",
          { action: "confirm" },
          { cookie: confirmedCookies, origin, accept: "text/html", "x-bloody-browser-navigation": "1" },
        );
        expect(completed.status, await completed.clone().text()).toBe(302);
        expect(completed.headers.get("location")).toBe(
          `${logoutUri}?state=confirmed-state`,
        );
        expect(completed.headers.get("cache-control")).toBe("no-store");
        expect(await currentSessionId(s.b, user.cookie)).toBeUndefined();
        const firstLogoutToken = await waitForSingleLogout(firstSid!);
        await assertLogoutToken(firstLogoutToken, firstSid!, user.id);
        expect((await introspectToken(s.a, client, firstTokens.access_token)).body).toEqual({
          active: false,
        });
        const survivingRefresh = await exchangeCode(s.b, {
          grant_type: "refresh_token",
          client_id: client.client_id,
          client_secret: client.client_secret!,
          refresh_token: firstTokens.refresh_token,
        });
        expect(survivingRefresh.status, await survivingRefresh.clone().text()).toBe(200);

        const secondSignIn = await signIn(s.b, origin, user.email, user.password);
        const secondTokens = await issue(secondSignIn.cookie);
        const secondSid = await currentSessionId(s.a, secondSignIn.cookie);
        expect(secondSid).toEqual(expect.any(String));
        const initialPost = await postForm(
          s.a,
          "/oauth2/end-session",
          {},
          {
            cookie: secondSignIn.cookie,
            origin,
            accept: "text/html", "x-bloody-browser-navigation": "1",
          },
        );
        expect(initialPost.status).toBe(200);
        expect(initialPost.headers.get("location")).toBeNull();
        expect(initialPost.headers.get("cache-control")).toBe("no-store");
        expect(initialPost.headers.get("content-security-policy")).toBe(
          "default-src 'none'; base-uri 'none'; frame-ancestors 'none'",
        );
        expect(await initialPost.clone().text()).toContain(
          "data-oidc-logout-confirmation",
        );
        expect(await currentSessionId(s.b, secondSignIn.cookie)).toBe(secondSid);
        const secondCompleted = await postForm(
          s.b,
          "/oauth2/end-session/confirm",
          { action: "confirm" },
          {
            cookie: mergeCookies(secondSignIn.cookie, initialPost),
            origin,
            accept: "text/html", "x-bloody-browser-navigation": "1",
          },
        );
        expect(secondCompleted.status, await secondCompleted.clone().text()).toBe(200);
        expect(secondCompleted.headers.get("location")).toBeNull();
        expect(secondCompleted.headers.get("cache-control")).toBe("no-store");
        expect(secondCompleted.headers.get("content-security-policy")).toBe(
          "default-src 'none'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
        );
        const secondBody = await secondCompleted.clone().text();
        expect(secondBody).toContain('data-oidc-logout-state="logged-out"');
        expect(secondBody).toContain("Logged out");
        expect(await currentSessionId(s.a, secondSignIn.cookie)).toBeUndefined();
        await assertLogoutToken(
          await waitForSingleLogout(secondSid!),
          secondSid!,
          user.id,
        );
        expect((await introspectToken(s.b, client, secondTokens.access_token)).body).toEqual({
          active: false,
        });

        const thirdSignIn = await signIn(s.a, origin, user.email, user.password);
        const thirdTokens = await issue(thirdSignIn.cookie);
        const thirdSid = await currentSessionId(s.b, thirdSignIn.cookie);
        const invalidHint = await s.a.request(
          `/oauth2/end-session?id_token_hint=not-a-jwt&post_logout_redirect_uri=${encodeURIComponent("https://evil.example/logout")}`,
          {
            method: "GET",
            credentials: "omit",
            headers: { cookie: thirdSignIn.cookie, accept: "text/html", "x-bloody-browser-navigation": "1" },
          },
        );
        expect(invalidHint.status).toBe(200);
        expect(invalidHint.headers.get("location")).toBeNull();
        const invalidHintBody = await invalidHint.clone().text();
        expect(invalidHintBody).toContain("data-oidc-logout-confirmation");
        expect(invalidHintBody).not.toContain("evil.example");
        expect(await currentSessionId(s.b, thirdSignIn.cookie)).toBe(thirdSid);
        const hintQuery = new URLSearchParams({
          id_token_hint: thirdTokens.id_token,
          post_logout_redirect_uri: logoutUri,
          state: "hint-state",
        });
        const hinted = await s.a.request(`/oauth2/end-session?${hintQuery}`, {
          method: "GET",
          credentials: "omit",
          headers: { cookie: thirdSignIn.cookie, accept: "text/html", "x-bloody-browser-navigation": "1" },
        });
        expect(hinted.status, await hinted.clone().text()).toBe(302);
        expect(hinted.headers.get("location")).toBe(`${logoutUri}?state=hint-state`);
        expect(await currentSessionId(s.b, thirdSignIn.cookie)).toBeUndefined();
        await assertLogoutToken(
          await waitForSingleLogout(thirdSid!),
          thirdSid!,
          user.id,
        );
        expect((await introspectToken(s.a, client, thirdTokens.access_token)).body).toEqual({
          active: false,
        });

        const fourthSignIn = await signIn(s.b, origin, user.email, user.password);
        const fourthTokens = await issue(fourthSignIn.cookie);
        const fourthSid = await currentSessionId(s.a, fourthSignIn.cookie);
        const signOut = await postJson(
          s.a,
          origin,
          "/sign-out",
          {},
          { cookie: fourthSignIn.cookie },
        );
        expect(signOut.status, await signOut.clone().text()).toBe(200);
        expect(await currentSessionId(s.b, fourthSignIn.cookie)).toBeUndefined();
        await assertLogoutToken(
          await waitForSingleLogout(fourthSid!),
          fourthSid!,
          user.id,
        );
        expect((await introspectToken(s.b, client, fourthTokens.access_token)).body).toEqual({
          active: false,
        });

        const issueNarrowed = async (cookie: string) => {
          const initial = await issue(cookie);
          const narrowedResponse = await exchangeCode(s.a, {
            grant_type: "refresh_token",
            client_id: client.client_id,
            client_secret: client.client_secret!,
            refresh_token: initial.refresh_token,
            scope: "openid",
          });
          expect(
            narrowedResponse.status,
            await narrowedResponse.clone().text(),
          ).toBe(200);
          const narrowed = (await narrowedResponse.json()) as {
            access_token: string;
            refresh_token: string;
          };
          return { initial, narrowed };
        };
        const assertSessionTokensEnded = async (
          tokens: { access_token: string },
          refreshToken: string,
        ) => {
          expect((await introspectToken(s.a, client, tokens.access_token)).body).toEqual({
            active: false,
          });
          const refreshAfter = await exchangeCode(s.b, {
            grant_type: "refresh_token",
            client_id: client.client_id,
            client_secret: client.client_secret!,
            refresh_token: refreshToken,
          });
          expect(refreshAfter.status).toBe(400);
          expect(await refreshAfter.json()).toMatchObject({
            error: "invalid_grant",
          });
        };
        const rawSessionToken = async (sid: string) => {
          const rows = await s.db.query(
            "SELECT token FROM session WHERE id = $1",
            [sid],
          );
          expect(rows.rows).toHaveLength(1);
          return String(rows.rows[0].token);
        };

        const revokeCurrent = await signIn(
          s.a,
          origin,
          user.email,
          user.password,
        );
        const revokeCurrentSid = await currentSessionId(
          s.b,
          revokeCurrent.cookie,
        );
        const revokeTarget = await signIn(
          s.b,
          origin,
          user.email,
          user.password,
        );
        const revokeTargetSid = await currentSessionId(
          s.a,
          revokeTarget.cookie,
        );
        const revokeTargetTokens = await issueNarrowed(revokeTarget.cookie);
        const revokedSingle = await postJson(
          s.a,
          origin,
          "/revoke-session",
          { token: await rawSessionToken(revokeTargetSid!) },
          { cookie: revokeCurrent.cookie },
        );
        expect(revokedSingle.status, await revokedSingle.clone().text()).toBe(200);
        expect(await revokedSingle.json()).toMatchObject({ status: true });
        expect(await currentSessionId(s.a, revokeTarget.cookie)).toBeUndefined();
        expect(await currentSessionId(s.b, revokeCurrent.cookie)).toBe(
          revokeCurrentSid,
        );
        await assertSessionTokensEnded(
          revokeTargetTokens.initial,
          revokeTargetTokens.narrowed.refresh_token,
        );
        await assertLogoutToken(
          await waitForSingleLogout(revokeTargetSid!),
          revokeTargetSid!,
          user.id,
        );

        const revokeAllTokens = await issueNarrowed(revokeCurrent.cookie);
        const revokedAll = await postJson(
          s.b,
          origin,
          "/revoke-sessions",
          {},
          { cookie: revokeCurrent.cookie },
        );
        expect(revokedAll.status, await revokedAll.clone().text()).toBe(200);
        expect(await revokedAll.json()).toMatchObject({ status: true });
        expect(await currentSessionId(s.a, revokeCurrent.cookie)).toBeUndefined();
        await assertSessionTokensEnded(
          revokeAllTokens.initial,
          revokeAllTokens.narrowed.refresh_token,
        );
        await assertLogoutToken(
          await waitForSingleLogout(revokeCurrentSid!),
          revokeCurrentSid!,
          user.id,
        );

        const otherKeep = await signIn(
          s.a,
          origin,
          user.email,
          user.password,
        );
        const otherKeepSid = await currentSessionId(s.b, otherKeep.cookie);
        const otherDrop = await signIn(
          s.b,
          origin,
          user.email,
          user.password,
        );
        const otherDropSid = await currentSessionId(s.a, otherDrop.cookie);
        const otherDropTokens = await issueNarrowed(otherDrop.cookie);
        const revokedOthers = await postJson(
          s.a,
          origin,
          "/revoke-other-sessions",
          {},
          { cookie: otherKeep.cookie },
        );
        expect(revokedOthers.status, await revokedOthers.clone().text()).toBe(200);
        expect(await revokedOthers.json()).toMatchObject({ status: true });
        expect(await currentSessionId(s.b, otherDrop.cookie)).toBeUndefined();
        expect(await currentSessionId(s.a, otherKeep.cookie)).toBe(otherKeepSid);
        await assertSessionTokensEnded(
          otherDropTokens.initial,
          otherDropTokens.narrowed.refresh_token,
        );
        await assertLogoutToken(
          await waitForSingleLogout(otherDropSid!),
          otherDropSid!,
          user.id,
        );

        // Transaction rollback after session deletion/revocation must not
        // deliver logout tokens and must leave session/tokens consistent.
        const rollbackSession = await signIn(
          s.a,
          origin,
          user.email,
          user.password,
        );
        const rollbackSid = await currentSessionId(
          s.b,
          rollbackSession.cookie,
        );
        const rollbackTokens = await issueNarrowed(rollbackSession.cookie);
        const bloodSide =
          s.pairing.a === "blood" ? s.a : s.pairing.b === "blood" ? s.b : null;
        if (bloodSide !== null) {
          const beforeRollback = records.filter(
            (entry) =>
              entry.aud === client.client_id && entry.sid === rollbackSid,
          ).length;
          const rollbackResult = (await bloodSide.direct(
            "oauthProvider.direct.rollbackSessionDeletion",
            { token: await rawSessionToken(rollbackSid!) },
          )) as { ok: boolean; status: number; value?: { rolledBack: boolean } };
          expect(rollbackResult, JSON.stringify(rollbackResult)).toMatchObject({
            ok: true,
            status: 200,
            value: { rolledBack: true },
          });
          await waitMs(100);
          expect(
            records.filter(
              (entry) =>
                entry.aud === client.client_id && entry.sid === rollbackSid,
            ),
          ).toHaveLength(beforeRollback);
          expect(await currentSessionId(s.a, rollbackSession.cookie)).toBe(
            rollbackSid,
          );
          expect(
            (await introspectToken(s.a, client, rollbackTokens.initial.access_token))
              .body,
          ).toMatchObject({ active: true });
          expect(
            (await introspectToken(s.b, client, rollbackTokens.narrowed.access_token))
              .body,
          ).toMatchObject({ active: true });
        }

        // Expired session cleanup through get-session revokes tokens and
        // delivers backchannel logout after commit.
        const expiredSession = await signIn(
          s.a,
          origin,
          user.email,
          user.password,
        );
        const expiredSid = await currentSessionId(s.b, expiredSession.cookie);
        const expiredTokens = await issueNarrowed(expiredSession.cookie);
        await s.db.query(
          'UPDATE "session" SET "expiresAt" = $1 WHERE "id" = $2',
          [new Date(Date.now() - 60_000).toISOString(), expiredSid],
        );
        const expiredGet = await s.a.request("/get-session", {
          method: "GET",
          credentials: "omit",
          headers: { cookie: expiredSession.cookie },
        });
        expect(expiredGet.status).toBe(200);
        expect(await expiredGet.json()).toBeNull();
        expect(await currentSessionId(s.b, expiredSession.cookie)).toBeUndefined();
        await assertSessionTokensEnded(
          expiredTokens.initial,
          expiredTokens.narrowed.refresh_token,
        );
        await assertLogoutToken(
          await waitForSingleLogout(expiredSid!),
          expiredSid!,
          user.id,
        );

        // Blocked/banned session cleanup through get-session (Blood enforces
        // blocked-session deletion in get-session; pinned upstream keeps it).
        if (bloodSide !== null) {
          const blockedUser = await signUp(bloodSide, origin, "blocked-session");
          const blockedTokens = await issueNarrowed(blockedUser.cookie);
          const blockedSid = await currentSessionId(s.b, blockedUser.cookie);
          await s.db.query(
            'UPDATE "user" SET "banned" = $1 WHERE "id" = $2',
            [true, blockedUser.id],
          );
          const blockedGet = await bloodSide.request("/get-session", {
            method: "GET",
            credentials: "omit",
            headers: { cookie: blockedUser.cookie },
          });
          expect(blockedGet.status).toBe(200);
          expect(await blockedGet.json()).toBeNull();
          expect(await currentSessionId(s.b, blockedUser.cookie)).toBeUndefined();
          await assertSessionTokensEnded(
            blockedTokens.initial,
            blockedTokens.narrowed.refresh_token,
          );
          await assertLogoutToken(
            await waitForSingleLogout(blockedSid!),
            blockedSid!,
            blockedUser.id,
          );
        }

        // Admin remove-user deletes the user/session atomically with token
        // revocation and delivers backchannel logout after commit.
        await s.db.query('UPDATE "user" SET "role" = $1 WHERE "id" = $2', [
          "admin",
          user.id,
        ]);
        const adminSession = await signIn(s.a, origin, user.email, user.password);
        const removeTarget = await signUp(s.b, origin, "remove-target");
        const removeTokens = await issueNarrowed(removeTarget.cookie);
        const removeSid = await currentSessionId(s.a, removeTarget.cookie);
        const removeResponse = await postJson(
          s.a,
          origin,
          "/admin/remove-user",
          { userId: removeTarget.id },
          { cookie: adminSession.cookie },
        );
        expect(removeResponse.status, await removeResponse.clone().text()).toBe(200);
        expect(await removeResponse.json()).toMatchObject({ success: true });
        expect(await currentSessionId(s.b, removeTarget.cookie)).toBeUndefined();
        await assertSessionTokensEnded(
          removeTokens.initial,
          removeTokens.narrowed.refresh_token,
        );
        await assertLogoutToken(
          await waitForSingleLogout(removeSid!),
          removeSid!,
          removeTarget.id,
        );

        // Anonymous user link deletion (delete_user_with_config path) revokes
        // tokens and delivers backchannel logout.
        const anonymousSignIn = await postJson(
          s.a,
          origin,
          "/sign-in/anonymous",
          {},
        );
        expect(
          anonymousSignIn.status,
          await anonymousSignIn.clone().text(),
        ).toBe(200);
        const anonymousBody = (await anonymousSignIn.json()) as {
          user: { id: string };
        };
        const anonymousCookie = cookiesFromResponse(anonymousSignIn);
        const anonymousTokens = await issueNarrowed(anonymousCookie);
        const anonymousSid = await currentSessionId(s.b, anonymousCookie);
        const linkedSignup = await postJson(
          s.b,
          origin,
          "/sign-up/email",
          {
            name: "Linked User",
            email: uniqueEmail("anonymous-linked"),
            password: syntheticPassword(),
          },
          { cookie: anonymousCookie },
        );
        expect(linkedSignup.status, await linkedSignup.clone().text()).toBe(200);
        expect(await currentSessionId(s.a, anonymousCookie)).toBeUndefined();
        await assertSessionTokensEnded(
          anonymousTokens.initial,
          anonymousTokens.narrowed.refresh_token,
        );
        await assertLogoutToken(
          await waitForSingleLogout(anonymousSid!),
          anonymousSid!,
          anonymousBody.user.id,
        );

        // Transactional change-password session deletion delivers backchannel
        // logout only after the outer transaction commits.
        const changeSession = await signIn(
          s.a,
          origin,
          user.email,
          user.password,
        );
        const changeTokens = await issueNarrowed(changeSession.cookie);
        const changeSid = await currentSessionId(s.b, changeSession.cookie);
        const newPassword = syntheticPassword();
        const changeResponse = await postJson(
          s.a,
          origin,
          "/change-password",
          {
            currentPassword: user.password,
            newPassword,
            revokeOtherSessions: true,
          },
          { cookie: changeSession.cookie },
        );
        expect(changeResponse.status, await changeResponse.clone().text()).toBe(200);
        expect(await currentSessionId(s.b, changeSession.cookie)).toBeUndefined();
        await assertSessionTokensEnded(
          changeTokens.initial,
          changeTokens.narrowed.refresh_token,
        );
        await assertLogoutToken(
          await waitForSingleLogout(changeSid!),
          changeSid!,
          user.id,
        );
      });
    } finally {
      if (previousTrustRoots === undefined) {
        delete process.env[OAUTH_TOKEN_TRUST_ROOTS_ENV];
      } else {
        process.env[OAUTH_TOKEN_TRUST_ROOTS_ENV] = previousTrustRoots;
      }
      try {
        const currentHosts = readFileSync(hostsPath, "utf8");
        const filtered = currentHosts
          .split("\n")
          .filter((line) => !line.includes(hostname))
          .join("\n");
        writeFileSync(hostsPath, filtered, "utf8");
      } catch {
        // Best effort cleanup for the temporary host entry.
      }
      await new Promise<void>((resolve) => server.close(() => resolve()));
      await rm(dir, { recursive: true, force: true });
    }
  },
);

it(
  "oauth_token config profile validation and redaction",
  { timeout: 900_000 },
  async () => {
    const baseOAuth = oauthTokenProfile.oauthProvider!;
    const invalidConfigs: Array<{ config: Record<string, unknown>; match: RegExp }> = [
      {
        config: {
          ...baseOAuth,
          refreshTokenExpiresIn: 5,
          refreshTokenReuseInterval: 10,
        },
        match: /refreshTokenReuseInterval must not exceed refreshTokenExpiresIn/,
      },
      {
        config: { ...baseOAuth, accessTokenExpiresIn: 0 },
        match: /oauthProvider\.accessTokenExpiresIn must be an integer between/,
      },
      {
        config: { ...baseOAuth, m2mAccessTokenExpiresIn: 0 },
        match: /oauthProvider\.m2mAccessTokenExpiresIn must be an integer between/,
      },
      {
        config: { ...baseOAuth, idTokenExpiresIn: 0 },
        match: /oauthProvider\.idTokenExpiresIn must be an integer between/,
      },
      {
        config: { ...baseOAuth, refreshTokenExpiresIn: 0 },
        match: /oauthProvider\.refreshTokenExpiresIn must be an integer between/,
      },
      {
        config: { ...baseOAuth, prefixOpaqueAccessToken: "bad prefix" },
        match: /oauthProvider\.prefixOpaqueAccessToken must be a printable non-whitespace prefix/,
      },
      {
        config: { ...baseOAuth, prefixRefreshToken: "" },
        match: /oauthProvider\.prefixRefreshToken must be a printable non-whitespace prefix/,
      },
      {
        config: { ...baseOAuth, dpopProofMaxAgeSeconds: 0 },
        match: /oauthProvider\.dpopProofMaxAgeSeconds must be an integer between/,
      },
      {
        config: { ...baseOAuth, dpopSigningAlgorithms: ["ES256", "ES256"] },
        match: /oauthProvider\.dpopSigningAlgorithms\[1\] must not be repeated/,
      },
      {
        config: { ...baseOAuth, dpopSigningAlgorithms: ["HS256"] },
        match: /oauthProvider\.dpopSigningAlgorithms\[0\] is not a supported DPoP signing algorithm/,
      },
    ];
    for (const entry of invalidConfigs) {
      expect(() =>
        referenceProfile({
          ...oauthTokenProfile,
          id: "oauth_token-invalid-profile",
          oauthProvider: entry.config as typeof baseOAuth,
        }),
      ).toThrow(entry.match);
    }
    const prefixMarker = "bad prefix marker";
    let prefixError = "";
    try {
      referenceProfile({
        ...oauthTokenProfile,
        id: "oauth_token-prefix-redaction",
        oauthProvider: {
          ...baseOAuth,
          prefixOpaqueAccessToken: prefixMarker,
        },
      });
    } catch (error) {
      prefixError = String(error);
    }
    expect(prefixError).toMatch(/prefixOpaqueAccessToken/);
    expect(prefixError).not.toContain(prefixMarker);
    expect(() =>
      referenceProfile({
        ...oauthTokenProfile,
        id: "oauth_token-dpop-valid-profile",
        oauthProvider: {
          ...baseOAuth,
          accessTokenExpiresIn: 300,
          m2mAccessTokenExpiresIn: 120,
          idTokenExpiresIn: 600,
          refreshTokenExpiresIn: 3600,
          refreshTokenReuseInterval: 60,
          prefixOpaqueAccessToken: "at_",
          prefixRefreshToken: "rt_",
          dpopProofMaxAgeSeconds: 60,
          dpopSigningAlgorithms: ["ES256", "EdDSA"],
        },
      }),
    ).not.toThrow();

    const schemaTool = await ensureSchemaTool();
    await runPair(oauthTokenProfile, async (s) => {
      const runCheck = async (toml: string, secret: string) => {
        const dir = await mkdtemp("/tmp/opencode/oauth-token-invalid-");
        const configPath = join(dir, "config.toml");
        await writeFile(configPath, toml, "utf8");
        const env: NodeJS.ProcessEnv = {
          ...process.env,
          BETTER_AUTH_URL: s.profile.origin,
          BETTER_AUTH_SECRET: secret,
          DATABASE_URL: s.db.options.connectionString ?? "",
        };
        delete env.BETTER_AUTH_SECRETS;
        try {
          const result = spawnSync(schemaTool, ["check", configPath], {
            cwd: join(process.cwd(), ".."),
            env,
            encoding: "utf8",
            timeout: 30_000,
          });
          return {
            status: result.status,
            output: `${result.stdout ?? ""}\n${result.stderr ?? ""}`,
          };
        } finally {
          await rm(dir, { recursive: true, force: true });
        }
      };
      const marker = "redaction-prefix-marker-0123456789";
      const reuseToml = renderBloodHostConfig(oauthTokenReuseProfile);
      const prefixToml = renderBloodHostConfig(oauthTokenPrefixProfile);
      const dpopToml = renderBloodHostConfig(oauthTokenDpopProfile);
      const invalidBloodConfigs: Array<{
        label: string;
        toml: string;
        marker?: string;
      }> = [
        {
          label: "reuse-interval",
          toml: reuseToml.replace(
            "refresh_token_reuse_interval = 60",
            "refresh_token_reuse_interval = 4000",
          ),
        },
        {
          label: "access-ttl",
          toml: reuseToml.replace(
            "access_token_expires_in = 300",
            "access_token_expires_in = 0",
          ),
        },
        {
          label: "m2m-ttl",
          toml: reuseToml.replace(
            "m2m_access_token_expires_in = 120",
            "m2m_access_token_expires_in = 0",
          ),
        },
        {
          label: "id-ttl",
          toml: reuseToml.replace(
            "id_token_expires_in = 600",
            "id_token_expires_in = 0",
          ),
        },
        {
          label: "refresh-ttl",
          toml: reuseToml
            .replace(
              "refresh_token_expires_in = 3600",
              "refresh_token_expires_in = 0",
            )
            .replace(
              "refresh_token_reuse_interval = 60",
              "refresh_token_reuse_interval = 0",
            ),
        },
        {
          label: "access-prefix",
          toml: prefixToml.replace(
            'prefix_opaque_access_token = "at_"',
            `prefix_opaque_access_token = ${JSON.stringify(`${marker} bad`)}`,
          ),
          marker,
        },
        {
          label: "refresh-prefix",
          toml: prefixToml.replace(
            'prefix_refresh_token = "rt_"',
            `prefix_refresh_token = ${JSON.stringify(`${marker} bad`)}`,
          ),
          marker,
        },
        {
          label: "dpop-age",
          toml: dpopToml.replace(
            "dpop_proof_max_age = 60",
            "dpop_proof_max_age = 0",
          ),
        },
        {
          label: "dpop-alg",
          toml: dpopToml.replace(
            'dpop_signing_algorithms = ["ES256","EdDSA"]',
            'dpop_signing_algorithms = ["HS256"]',
          ),
        },
        {
          label: "dpop-duplicate",
          toml: dpopToml.replace(
            'dpop_signing_algorithms = ["ES256","EdDSA"]',
            'dpop_signing_algorithms = ["ES256","ES256"]',
          ),
        },
        {
          label: "dpop-empty",
          toml: dpopToml.replace(
            'dpop_signing_algorithms = ["ES256","EdDSA"]',
            "dpop_signing_algorithms = []",
          ),
        },
      ];
      for (const entry of invalidBloodConfigs) {
        const result = await runCheck(entry.toml, oauthTokenProfile.keys.secret);
        expect(result.status, `${entry.label}: ${result.output}`).not.toBe(0);
        expect(result.output).not.toContain(oauthTokenProfile.keys.secret);
        if (entry.marker !== undefined) {
          expect(result.output).not.toContain(entry.marker);
        }
      }
    });
  },
);

it(
  "oauth_token typed facades direct probes registry metadata and isolation",
  { timeout: 900_000 },
  async () => {
    await runPair(oauthTokenProfile, async (s) => {
      const origin = s.profile.origin;
      const base = `${origin}/api/auth`;
      const redirectUri = "https://rp.example.test/facade";
      const logoutUri = "https://rp.example.test/facade-logout";
      const user = await signUp(s.b, origin, "token-facade");
      const client = await adminCreateClient(s.a, user.cookie, {
        redirect_uris: [redirectUri],
        token_endpoint_auth_method: "client_secret_post",
        skip_consent: true,
      });
      const facade = (operation: string, input: object) =>
        s.a.direct(`oauthProvider.facade.${operation}`, input) as Promise<{
          ok: boolean;
          status: number;
          value?: any;
          code?: string;
          message?: string;
        }>;
      const direct = (operation: string, input: object) =>
        s.a.direct(`oauthProvider.direct.${operation}`, input) as Promise<{
          ok: boolean;
          status: number;
          value?: any;
          code?: string;
          message?: string;
        }>;
      const issueCode = async (clientId: string, clientSecret: string) => {
        const verifier = randomBytes(32).toString("base64url");
        const code = await authorizeCode(s, {
          clientId,
          redirectUri,
          cookie: user.cookie,
          verifier,
          scope: "openid offline_access",
          state: `facade-${randomBytes(4).toString("hex")}`,
        });
        return { code, verifier, clientId, clientSecret };
      };

      const first = await issueCode(client.client_id, client.client_secret!);
      const tokenFacade = await facade("oauth2Token", {
        body: {
          grant_type: "authorization_code",
          client_id: first.clientId,
          client_secret: first.clientSecret,
          code: first.code,
          redirect_uri: redirectUri,
          code_verifier: first.verifier,
        },
      });
      expect(tokenFacade, JSON.stringify(tokenFacade)).toMatchObject({
        ok: true,
        status: 200,
      });
      const facadeTokens = tokenFacade.value as {
        access_token: string;
        refresh_token: string;
        id_token: string;
      };
      expect(facadeTokens.access_token.length).toBeGreaterThan(0);
      expect(facadeTokens.refresh_token.length).toBeGreaterThan(0);
      expect(facadeTokens.id_token.length).toBeGreaterThan(0);
      const userInfoFacade = await facade("oauth2UserInfo", {
        headers: { authorization: `Bearer ${facadeTokens.access_token}` },
      });
      expect(userInfoFacade, JSON.stringify(userInfoFacade)).toMatchObject({
        ok: true,
        status: 200,
      });
      expect(userInfoFacade.value.sub).toBe(user.id);
      const introspectFacade = await facade("oauth2Introspect", {
        body: {
          client_id: client.client_id,
          client_secret: client.client_secret!,
          token: facadeTokens.access_token,
        },
      });
      expect(introspectFacade, JSON.stringify(introspectFacade)).toMatchObject({
        ok: true,
        status: 200,
      });
      expect(introspectFacade.value).toMatchObject({
        active: true,
        client_id: client.client_id,
        sub: user.id,
      });
      const revokeFacade = await facade("oauth2Revoke", {
        body: {
          client_id: client.client_id,
          client_secret: client.client_secret!,
          token: facadeTokens.access_token,
          token_type_hint: "access_token",
        },
      });
      expect(revokeFacade, JSON.stringify(revokeFacade)).toMatchObject({
        ok: true,
        status: 200,
      });
      const revokedIntrospection = await facade("oauth2Introspect", {
        body: {
          client_id: client.client_id,
          client_secret: client.client_secret!,
          token: facadeTokens.access_token,
        },
      });
      expect(revokedIntrospection.value).toEqual({ active: false });

      const second = await issueCode(client.client_id, client.client_secret!);
      const tokenDirect = await direct("oauth2Token", {
        body: {
          grant_type: "authorization_code",
          client_id: second.clientId,
          client_secret: second.clientSecret,
          code: second.code,
          redirect_uri: redirectUri,
          code_verifier: second.verifier,
        },
      });
      expect(tokenDirect, JSON.stringify(tokenDirect)).toMatchObject({
        ok: true,
        status: 200,
      });
      const directTokens = tokenDirect.value as {
        access_token: string;
        id_token: string;
      };
      const userInfoDirect = await direct("oauth2UserInfo", {
        headers: { authorization: `Bearer ${directTokens.access_token}` },
      });
      expect(userInfoDirect, JSON.stringify(userInfoDirect)).toMatchObject({
        ok: true,
        status: 200,
      });
      expect(userInfoDirect.value.sub).toBe(user.id);
      const introspectDirect = await direct("oauth2Introspect", {
        body: {
          client_id: client.client_id,
          client_secret: client.client_secret!,
          token: directTokens.access_token,
        },
      });
      expect(introspectDirect, JSON.stringify(introspectDirect)).toMatchObject({
        ok: true,
        status: 200,
      });
      expect(introspectDirect.value).toMatchObject({
        active: true,
        client_id: client.client_id,
      });
      const revokeDirect = await direct("oauth2Revoke", {
        body: {
          client_id: client.client_id,
          client_secret: client.client_secret!,
          token: directTokens.access_token,
        },
      });
      expect(revokeDirect, JSON.stringify(revokeDirect)).toMatchObject({
        ok: true,
        status: 200,
      });
      const directRevoked = await direct("oauth2Introspect", {
        body: {
          client_id: client.client_id,
          client_secret: client.client_secret!,
          token: directTokens.access_token,
        },
      });
      expect(directRevoked.value).toEqual({ active: false });

      const logoutClient = await adminCreateClient(s.a, user.cookie, {
        redirect_uris: [redirectUri],
        token_endpoint_auth_method: "client_secret_post",
        enable_end_session: true,
        skip_consent: true,
        post_logout_redirect_uris: [logoutUri],
      });
      const logoutCode = await issueCode(
        logoutClient.client_id,
        logoutClient.client_secret!,
      );
      const logoutTokenFacade = await facade("oauth2Token", {
        body: {
          grant_type: "authorization_code",
          client_id: logoutCode.clientId,
          client_secret: logoutCode.clientSecret,
          code: logoutCode.code,
          redirect_uri: redirectUri,
          code_verifier: logoutCode.verifier,
        },
      });
      expect(logoutTokenFacade.ok, JSON.stringify(logoutTokenFacade)).toBe(true);
      const logoutTokens = logoutTokenFacade.value as { id_token: string };
      const endSessionDirect = await direct("oauth2EndSession", {
        query: {
          id_token_hint: logoutTokens.id_token,
          post_logout_redirect_uri: logoutUri,
          state: "facade-end",
        },
        cookie: user.cookie,
        headers: { accept: "application/json" },
      });
      expect(endSessionDirect, JSON.stringify(endSessionDirect)).toMatchObject({
        ok: true,
        status: 200,
      });
      expect(endSessionDirect.value).toMatchObject({
        redirect: true,
        url: `${logoutUri}?state=facade-end`,
      });
      const endedSession = await s.a.request("/get-session", {
        method: "GET",
        credentials: "omit",
        headers: { cookie: user.cookie },
      });
      expect(endedSession.status).toBe(200);
      expect(await endedSession.json()).toBeNull();

      const confirmationSignIn = await signIn(
        s.b,
        origin,
        user.email,
        user.password,
      );
      const confirmation = await s.a.request("/oauth2/end-session", {
        method: "GET",
        credentials: "omit",
        headers: {
          cookie: confirmationSignIn.cookie,
          accept: "text/html",
          "x-bloody-browser-navigation": "1",
        },
      });
      expect(confirmation.status).toBe(200);
      expect(await confirmation.clone().text()).toContain(
        "data-oidc-logout-confirmation",
      );
      const confirmationCookies = mergeCookies(
        confirmationSignIn.cookie,
        confirmation,
      );
      const confirmDirect = await direct("oauth2EndSessionConfirmation", {
        body: { action: "confirm" },
        headers: {
          cookie: confirmationCookies,
          accept: "text/html",
          "sec-fetch-mode": "navigate",
        },
      });
      expect(confirmDirect, JSON.stringify(confirmDirect)).toMatchObject({
        ok: true,
        status: 200,
      });
      const confirmedSession = await s.b.request("/get-session", {
        method: "GET",
        credentials: "omit",
        headers: { cookie: confirmationSignIn.cookie },
      });
      expect(confirmedSession.status).toBe(200);
      expect(await confirmedSession.json()).toBeNull();

      for (const operation of [
        "oauthProvider.facade.oauth2Token",
        "oauthProvider.direct.oauth2Token",
        "oauthProvider.facade.oauth2UserInfo",
        "oauthProvider.direct.oauth2UserInfo",
        "oauthProvider.facade.oauth2Introspect",
        "oauthProvider.direct.oauth2Introspect",
        "oauthProvider.facade.oauth2Revoke",
        "oauthProvider.direct.oauth2Revoke",
        "oauthProvider.facade.oauth2EndSession",
        "oauthProvider.direct.oauth2EndSession",
        "oauthProvider.facade.oauth2EndSessionConfirmation",
        "oauthProvider.direct.oauth2EndSessionConfirmation",
      ]) {
        const response = await postJson(s.a, origin, `/${operation}`, {});
        expect(response.status, operation).toBe(404);
      }

      const bloodSide =
        s.pairing.a === "blood" ? s.a : s.pairing.b === "blood" ? s.b : null;
      if (bloodSide !== null) {
        const summary = (await bloodSide.direct("registry.inventory", {})) as {
          features: string[];
          operations: Array<{
            id: string;
            method: string;
            path: string;
            visibility: string;
            policy: string;
            errors: string[];
          }>;
          public_types: string[];
        };
        expect(summary.features).toContain("oauth_provider");
        const byId = new Map(summary.operations.map((op) => [op.id, op]));
        for (const [id, method, path] of [
          ["oauth2Token", "POST", "/oauth2/token"],
          ["oauth2UserInfo", "GET", "/oauth2/userinfo"],
          ["oauth2UserInfoPost", "POST", "/oauth2/userinfo"],
          ["oauth2Introspect", "POST", "/oauth2/introspect"],
          ["oauth2Revoke", "POST", "/oauth2/revoke"],
          ["oauth2EndSession", "GET", "/oauth2/end-session"],
          ["oauth2EndSessionPost", "POST", "/oauth2/end-session"],
          [
            "oauth2EndSessionConfirmation",
            "POST",
            "/oauth2/end-session/confirm",
          ],
        ] as const) {
          expect(byId.get(id), id).toMatchObject({
            method,
            path,
            visibility: "public",
            policy: "public",
          });
        }
        for (const id of [
          "oauth2Token",
          "oauth2UserInfo",
          "oauth2Introspect",
          "oauth2Revoke",
          "oauth2EndSession",
          "oauth2EndSessionConfirmation",
        ]) {
          expect(byId.get(id)?.errors, id).toEqual(
            expect.arrayContaining([
              "invalid_dpop_proof",
              "unsupported_grant_type",
              "invalid_user",
              "unsupported_token_type",
            ]),
          );
        }
        for (const type of [
          "OAuthProviderTokenInput",
          "OAuthProviderTokenOutput",
          "OAuthProviderUserInfoInput",
          "OAuthProviderUserInfoOutput",
          "OAuthProviderIntrospectInput",
          "OAuthProviderIntrospectOutput",
          "OAuthProviderRevokeInput",
          "OAuthProviderEndSessionInput",
          "OAuthProviderEndSessionConfirmInput",
        ]) {
          expect(summary.public_types, type).toContain(type);
        }
        expect(base).toBe(`${origin}/api/auth`);
      }
    });
  },
);

it(
  "oauth_token concurrent refresh rotation race across hosts",
  { timeout: 900_000 },
  async () => {
    await runPair(oauthTokenProfile, async (s) => {
      const origin = s.profile.origin;
      const base = `${origin}/api/auth`;
      const redirectUri = "https://rp.example.test/refresh-race";
      const user = await signUp(s.b, origin, "refresh-race");
      const client = await registerClient(s.a, origin, {
        redirect_uris: [redirectUri],
        token_endpoint_auth_method: "client_secret_post",
      });
      const issueParent = async () => {
        const verifier = randomBytes(32).toString("base64url");
        const code = await authorizeCode(s, {
          clientId: client.client_id,
          redirectUri,
          cookie: user.cookie,
          verifier,
          scope: "openid offline_access",
          state: `refresh-race-${randomBytes(4).toString("hex")}`,
        });
        const issued = await exchangeCode(s.a, {
          grant_type: "authorization_code",
          client_id: client.client_id,
          client_secret: client.client_secret!,
          code,
          redirect_uri: redirectUri,
          code_verifier: verifier,
        });
        expect(issued.status, await issued.clone().text()).toBe(200);
        return (await issued.json()) as {
          access_token: string;
          refresh_token: string;
        };
      };
      let winner: {
        parentRefreshToken: string;
        access_token: string;
        refresh_token: string;
        id_token: string;
      } | null = null;
      for (let attempt = 0; attempt < 8 && winner === null; attempt += 1) {
        const parent = await issueParent();
        const refreshForm = {
          grant_type: "refresh_token",
          client_id: client.client_id,
          client_secret: client.client_secret!,
          refresh_token: parent.refresh_token,
        };
        const [first, second] = await Promise.all([
          exchangeCode(s.a, refreshForm).then(async (response) => ({
            status: response.status,
            body: await response.json(),
          })),
          waitMs(2)
            .then(() => exchangeCode(s.b, refreshForm))
            .then(async (response) => ({
              status: response.status,
              body: await response.json(),
            })),
        ]);
        const results = [first, second];
        const winners = results.filter((entry) => entry.status === 200);
        const failures = results.filter((entry) => entry.status === 400);
        expect(winners.length).toBeLessThanOrEqual(1);
        expect(winners.length + failures.length).toBe(2);
        for (const failure of failures) {
          expect(failure.body).toMatchObject({ error: "invalid_grant" });
        }
        if (winners.length === 1) {
          winner = {
            parentRefreshToken: parent.refresh_token,
            ...(winners[0]!.body as {
              access_token: string;
              refresh_token: string;
              id_token: string;
            }),
          };
        }
      }
      expect(winner).not.toBeNull();
      expect(winner!.access_token).toBeTruthy();
      expect(winner!.refresh_token).toBeTruthy();
      expect(winner!.refresh_token).not.toBe(winner!.parentRefreshToken);
      const idToken = await jose.jwtVerify(
        winner!.id_token,
        jose.createLocalJWKSet(await fetchJwks(s)),
        { issuer: base, audience: client.client_id },
      );
      expect(idToken.payload.sub).toBe(user.id);

      const parentReplay = await exchangeCode(s.a, {
        grant_type: "refresh_token",
        client_id: client.client_id,
        client_secret: client.client_secret!,
        refresh_token: winner!.parentRefreshToken,
      });
      expect(parentReplay.status).toBe(400);
      expect(await parentReplay.json()).toMatchObject({
        error: "invalid_grant",
      });
      const childAfterFamilyRevoke = await exchangeCode(s.b, {
        grant_type: "refresh_token",
        client_id: client.client_id,
        client_secret: client.client_secret!,
        refresh_token: winner!.refresh_token,
      });
      expect(childAfterFamilyRevoke.status).toBe(400);
      expect(await childAfterFamilyRevoke.json()).toMatchObject({
        error: "invalid_grant",
      });
    });
  },
);

it(
  "oauth_token revocation ownership hints revoked and unknown tokens",
  { timeout: 900_000 },
  async () => {
    await runPair(oauthTokenProfile, async (s) => {
      const origin = s.profile.origin;
      const redirectUri = "https://rp.example.test/revoke-ownership";
      const user = await signUp(s.b, origin, "revoke-ownership");
      const client = await registerClient(s.a, origin, {
        redirect_uris: [redirectUri],
        token_endpoint_auth_method: "client_secret_post",
      });
      const otherClient = await registerClient(s.b, origin, {
        redirect_uris: [redirectUri],
        token_endpoint_auth_method: "client_secret_post",
      });
      const issue = async () => {
        const verifier = randomBytes(32).toString("base64url");
        const code = await authorizeCode(s, {
          clientId: client.client_id,
          redirectUri,
          cookie: user.cookie,
          verifier,
          scope: "openid offline_access",
          state: `revoke-${randomBytes(4).toString("hex")}`,
        });
        const response = await exchangeCode(s.a, {
          grant_type: "authorization_code",
          client_id: client.client_id,
          client_secret: client.client_secret!,
          code,
          redirect_uri: redirectUri,
          code_verifier: verifier,
        });
        expect(response.status, await response.clone().text()).toBe(200);
        return (await response.json()) as {
          access_token: string;
          refresh_token: string;
        };
      };
      const tokens = await issue();

      const foreignAccess = await revokeToken(
        s.a,
        otherClient,
        tokens.access_token,
        { token_type_hint: "access_token" },
      );
      const foreignAccessText = await foreignAccess.clone().text();
      expect(foreignAccess.status, foreignAccessText).toBe(200);
      expect(["", "null"]).toContain(foreignAccessText);
      expect((await introspectToken(s.b, client, tokens.access_token)).body).toMatchObject({
        active: true,
        client_id: client.client_id,
      });
      expect((await userInfoRequest(s.a, tokens.access_token)).status).toBe(200);

      const foreignRefresh = await revokeToken(
        s.b,
        otherClient,
        tokens.refresh_token,
        { token_type_hint: "refresh_token" },
      );
      const foreignRefreshText = await foreignRefresh.clone().text();
      expect(foreignRefresh.status, foreignRefreshText).toBe(200);
      expect(["", "null"]).toContain(foreignRefreshText);
      const refreshed = await exchangeCode(s.a, {
        grant_type: "refresh_token",
        client_id: client.client_id,
        client_secret: client.client_secret!,
        refresh_token: tokens.refresh_token,
      });
      expect(refreshed.status, await refreshed.clone().text()).toBe(200);
      const refreshedTokens = (await refreshed.json()) as {
        access_token: string;
        refresh_token: string;
      };

      const wrongHint = await revokeToken(
        s.a,
        client,
        refreshedTokens.refresh_token,
        { token_type_hint: "access_token" },
      );
      expect(wrongHint.status).toBe(400);
      expect(await wrongHint.json()).toMatchObject({ error: "invalid_request" });

      const revokeAccess = await revokeToken(
        s.a,
        client,
        refreshedTokens.access_token,
        { token_type_hint: "access_token" },
      );
      const revokeAccessText = await revokeAccess.clone().text();
      expect(revokeAccess.status, revokeAccessText).toBe(200);
      expect(["", "null"]).toContain(revokeAccessText);
      expect((await introspectToken(s.b, client, refreshedTokens.access_token)).body).toEqual({
        active: false,
      });
      const revokedAccessAgain = await revokeToken(
        s.b,
        client,
        refreshedTokens.access_token,
        { token_type_hint: "access_token" },
      );
      expect(revokedAccessAgain.status).toBe(400);
      expect(await revokedAccessAgain.json()).toMatchObject({
        error: "invalid_request",
      });

      const revokeRefresh = await revokeToken(
        s.b,
        client,
        refreshedTokens.refresh_token,
        { token_type_hint: "refresh_token" },
      );
      const revokeRefreshText = await revokeRefresh.clone().text();
      expect(revokeRefresh.status, revokeRefreshText).toBe(200);
      expect(["", "null"]).toContain(revokeRefreshText);
      expect(
        (await introspectToken(s.a, client, refreshedTokens.refresh_token, {
          token_type_hint: "refresh_token",
        })).body,
      ).toEqual({ active: false });
      const revokedAgain = await revokeToken(
        s.a,
        client,
        refreshedTokens.refresh_token,
        { token_type_hint: "refresh_token" },
      );
      expect(revokedAgain.status).toBe(400);
      expect(await revokedAgain.json()).toMatchObject({
        error: "invalid_request",
        error_description: "refresh token revoked",
      });
      const refreshAfterRevoke = await exchangeCode(s.b, {
        grant_type: "refresh_token",
        client_id: client.client_id,
        client_secret: client.client_secret!,
        refresh_token: refreshedTokens.refresh_token,
      });
      expect(refreshAfterRevoke.status).toBe(400);
      expect(await refreshAfterRevoke.json()).toMatchObject({
        error: "invalid_grant",
      });

      const unknownAccess = await revokeToken(s.a, client, "unknown-token", {
        token_type_hint: "access_token",
      });
      expect(unknownAccess.status).toBe(400);
      expect(await unknownAccess.json()).toMatchObject({
        error: "invalid_request",
      });
      const unknownNoHint = await revokeToken(s.b, client, "unknown-token");
      expect(unknownNoHint.status).toBe(400);
      expect(await unknownNoHint.json()).toMatchObject({
        error: "invalid_request",
      });

      const fallbackTokens = await issue();
      const ignoredHint = await revokeToken(s.a, client, fallbackTokens.access_token, {
        token_type_hint: "unknown-hint",
      });
      const ignoredHintText = await ignoredHint.clone().text();
      expect(ignoredHint.status, ignoredHintText).toBe(200);
      expect(["", "null"]).toContain(ignoredHintText);
      expect((await introspectToken(s.b, client, fallbackTokens.access_token)).body).toEqual({
        active: false,
      });
    });
  },
);

it(
  "oauth_token serial id DPoP replay protection",
  { timeout: 900_000 },
  async () => {
    await runPair(oauthTokenSerialDpopProfile, async (s) => {
      const origin = s.profile.origin;
      const base = `${origin}/api/auth`;
      const redirectUri = "https://rp.example.test/serial-dpop";
      const tokenEndpoint = `${base}/oauth2/token`;
      const user = await signUp(s.b, origin, "serial-dpop");
      const keyPair = await jose.generateKeyPair("ES256", { extractable: true });
      const publicJwk = await jose.exportJWK(keyPair.publicKey);
      const jkt = await jose.calculateJwkThumbprint(publicJwk, "sha256");
      const client = await adminCreateClient(s.a, user.cookie, {
        redirect_uris: [redirectUri],
        token_endpoint_auth_method: "client_secret_post",
        dpop_bound_access_tokens: true,
      });
      const issue = async (state: string) => {
        const verifier = randomBytes(32).toString("base64url");
        const code = await authorizeCode(s, {
          clientId: client.client_id,
          redirectUri,
          cookie: user.cookie,
          verifier,
          scope: "openid offline_access",
          state,
          dpopJkt: jkt,
        });
        return { code, verifier };
      };
      const first = await issue("serial-dpop-1");
      const proofJti = randomBytes(12).toString("hex");
      const proof = await makeDpopProof({
        privateKey: keyPair.privateKey,
        publicJwk,
        htm: "POST",
        htu: tokenEndpoint,
        jti: proofJti,
      });
      const firstExchange = await exchangeCode(
        s.a,
        {
          grant_type: "authorization_code",
          client_id: client.client_id,
          client_secret: client.client_secret!,
          code: first.code,
          redirect_uri: redirectUri,
          code_verifier: first.verifier,
        },
        { DPoP: proof },
      );
      expect(firstExchange.status, await firstExchange.clone().text()).toBe(200);
      const tokens = (await firstExchange.json()) as {
        access_token: string;
        token_type: string;
      };
      expect(tokens.token_type).toBe("DPoP");
      expect((await introspectToken(s.b, client, tokens.access_token)).body).toMatchObject({
        active: true,
        token_type: "DPoP",
        cnf: { jkt },
      });

      const second = await issue("serial-dpop-2");
      const replayedProof = await exchangeCode(
        s.b,
        {
          grant_type: "authorization_code",
          client_id: client.client_id,
          client_secret: client.client_secret!,
          code: second.code,
          redirect_uri: redirectUri,
          code_verifier: second.verifier,
        },
        { DPoP: proof },
      );
      if (s.pairing.b === "blood") {
        expect(replayedProof.status).toBe(400);
        expect(await replayedProof.json()).toMatchObject({
          error: "invalid_dpop_proof",
          error_description: "DPoP proof jti has already been used",
        });
      } else {
        // Pinned upstream replaces deterministic verification ids under serial
        // ids and therefore accepts the replay; Blood keeps the reservation.
        expect(replayedProof.status, await replayedProof.clone().text()).toBe(200);
      }

      const third = await issue("serial-dpop-3");
      const freshProof = await exchangeCode(
        s.a,
        {
          grant_type: "authorization_code",
          client_id: client.client_id,
          client_secret: client.client_secret!,
          code: third.code,
          redirect_uri: redirectUri,
          code_verifier: third.verifier,
        },
        {
          DPoP: await makeDpopProof({
            privateKey: keyPair.privateKey,
            publicJwk,
            htm: "POST",
            htu: tokenEndpoint,
          }),
        },
      );
      expect(freshProof.status, await freshProof.clone().text()).toBe(200);

      const bloodSide =
        s.pairing.a === "blood" ? s.a : s.pairing.b === "blood" ? s.b : null;
      if (bloodSide !== null) {
        const raceFirst = await issue("serial-dpop-race-1");
        const raceSecond = await issue("serial-dpop-race-2");
        const raceJti = randomBytes(12).toString("hex");
        const raceProof = await makeDpopProof({
          privateKey: keyPair.privateKey,
          publicJwk,
          htm: "POST",
          htu: tokenEndpoint,
          jti: raceJti,
        });
        const raceForm = (input: { code: string; verifier: string }) => ({
          grant_type: "authorization_code",
          client_id: client.client_id,
          client_secret: client.client_secret!,
          code: input.code,
          redirect_uri: redirectUri,
          code_verifier: input.verifier,
        });
        const raceResults = await Promise.all([
          exchangeCode(bloodSide, raceForm(raceFirst), {
            DPoP: raceProof,
          }).then(async (response) => ({
            status: response.status,
            body: await response.json(),
          })),
          exchangeCode(bloodSide, raceForm(raceSecond), {
            DPoP: raceProof,
          }).then(async (response) => ({
            status: response.status,
            body: await response.json(),
          })),
        ]);
        const raceWinners = raceResults.filter((entry) => entry.status === 200);
        const raceLosers = raceResults.filter((entry) => entry.status === 400);
        expect(raceWinners).toHaveLength(1);
        expect(raceLosers).toHaveLength(1);
        expect(raceLosers[0]!.body).toMatchObject({
          error: "invalid_dpop_proof",
          error_description: "DPoP proof jti has already been used",
        });
      }
    });
  },
);

it(
  "oauth_token serial id private_key_jwt assertions and device code audience",
  { timeout: 900_000 },
  async () => {
    await runPair(oauthTokenSerialProfile, async (s) => {
      const origin = s.profile.origin;
      const base = `${origin}/api/auth`;
      const redirectUri = "https://rp.example.test/serial-pkjwt";
      const tokenEndpoint = `${base}/oauth2/token`;
      const introspectEndpoint = `${base}/oauth2/introspect`;
      const revokeEndpoint = `${base}/oauth2/revoke`;
      const user = await signUp(s.b, origin, "serial-pkjwt");
      const keyPair = generateKeyPairSync("ed25519");
      const jwk = ed25519Jwk(keyPair.publicKey, "serial-assertion-key");
      const client = await adminCreateClient(s.a, user.cookie, {
        redirect_uris: [redirectUri],
        token_endpoint_auth_method: "private_key_jwt",
        jwks: { keys: [jwk] },
      });
      const now = Math.floor(Date.now() / 1000);
      const makeAssertion = (aud: string, jti: string) =>
        signClientAssertion(
          keyPair.privateKey,
          { alg: "EdDSA", kid: "serial-assertion-key", typ: "JWT" },
          {
            iss: client.client_id,
            sub: client.client_id,
            aud,
            iat: now,
            exp: now + 120,
            jti,
          },
        );
      const assertionType =
        "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
      const issueCode = async (state: string) => {
        const verifier = randomBytes(32).toString("base64url");
        const code = await authorizeCode(s, {
          clientId: client.client_id,
          redirectUri,
          cookie: user.cookie,
          verifier,
          scope: "openid offline_access",
          state,
        });
        return { code, verifier };
      };
      const firstJti = randomBytes(12).toString("hex");
      const firstAssertion = makeAssertion(tokenEndpoint, firstJti);
      const first = await issueCode("serial-pkjwt-1");
      const firstExchange = await exchangeCode(s.a, {
        grant_type: "authorization_code",
        code: first.code,
        redirect_uri: redirectUri,
        code_verifier: first.verifier,
        client_assertion_type: assertionType,
        client_assertion: firstAssertion,
      });
      expect(firstExchange.status, await firstExchange.clone().text()).toBe(200);
      const tokens = (await firstExchange.json()) as {
        access_token: string;
        refresh_token: string;
      };

      const introspect = await postForm(s.b, "/oauth2/introspect", {
        token: tokens.access_token,
        client_assertion_type: assertionType,
        client_assertion: makeAssertion(
          introspectEndpoint,
          randomBytes(12).toString("hex"),
        ),
      });
      expect(introspect.status, await introspect.clone().text()).toBe(200);
      expect(await introspect.json()).toMatchObject({
        active: true,
        client_id: client.client_id,
        sub: user.id,
      });

      const revoke = await postForm(s.a, "/oauth2/revoke", {
        token: tokens.access_token,
        token_type_hint: "access_token",
        client_assertion_type: assertionType,
        client_assertion: makeAssertion(
          revokeEndpoint,
          randomBytes(12).toString("hex"),
        ),
      });
      expect(revoke.status, await revoke.clone().text()).toBe(200);
      const afterRevoke = await postForm(s.b, "/oauth2/introspect", {
        token: tokens.access_token,
        client_assertion_type: assertionType,
        client_assertion: makeAssertion(
          introspectEndpoint,
          randomBytes(12).toString("hex"),
        ),
      });
      expect(afterRevoke.status, await afterRevoke.clone().text()).toBe(200);
      expect(await afterRevoke.json()).toEqual({ active: false });

      // Pinned upstream accepts repeated assertions under serial IDs (the
      // deterministic tombstone id is replaced by a database-generated id).
      const replay = await issueCode("serial-pkjwt-replay");
      const replayExchange = await exchangeCode(s.b, {
        grant_type: "authorization_code",
        code: replay.code,
        redirect_uri: redirectUri,
        code_verifier: replay.verifier,
        client_assertion_type: assertionType,
        client_assertion: firstAssertion,
      });
      expect(replayExchange.status, await replayExchange.clone().text()).toBe(200);
      const replayTokens = (await replayExchange.json()) as {
        access_token: string;
      };
      expect(replayTokens.access_token).toBeTruthy();
    });

    await runPair(oauthDeviceSerialProfile, async (s) => {
      const origin = s.profile.origin;
      const base = `${origin}/api/auth`;
      const deviceEndpoint = `${base}/device/code`;
      const tokenEndpoint = `${base}/oauth2/token`;
      const deviceGrant = "urn:ietf:params:oauth:grant-type:device_code";
      const user = await signUp(s.b, origin, "serial-device-pkjwt");
      const keyPair = generateKeyPairSync("ed25519");
      const jwk = ed25519Jwk(keyPair.publicKey, "device-assertion-key");
      const client = await adminCreateClient(s.a, user.cookie, {
        token_endpoint_auth_method: "private_key_jwt",
        grant_types: [deviceGrant, "refresh_token"],
        scope: "openid",
        application_type: "native",
        jwks: { keys: [jwk] },
      });
      const now = Math.floor(Date.now() / 1000);
      const makeAssertion = (aud: string, jti: string) =>
        signClientAssertion(
          keyPair.privateKey,
          { alg: "EdDSA", kid: "device-assertion-key", typ: "JWT" },
          {
            iss: client.client_id,
            sub: client.client_id,
            aud,
            iat: now,
            exp: now + 120,
            jti,
          },
        );
      const assertionType =
        "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
      const wrongAudience = await postForm(s.a, "/device/code", {
        scope: "openid",
        client_assertion_type: assertionType,
        client_assertion: makeAssertion(
          tokenEndpoint,
          randomBytes(12).toString("hex"),
        ),
      });
      expect(wrongAudience.status).toBe(401);
      expect(await wrongAudience.json()).toMatchObject({
        error: "invalid_client",
      });
      const deviceCodeResponse = await postForm(s.b, "/device/code", {
        scope: "openid",
        client_assertion_type: assertionType,
        client_assertion: makeAssertion(
          deviceEndpoint,
          randomBytes(12).toString("hex"),
        ),
      });
      expect(
        deviceCodeResponse.status,
        await deviceCodeResponse.clone().text(),
      ).toBe(200);
      const deviceCode = (await deviceCodeResponse.json()) as {
        device_code: string;
        user_code: string;
      };
      const verification = await s.a.request(
        `/device?user_code=${encodeURIComponent(deviceCode.user_code)}`,
        {
          method: "GET",
          credentials: "omit",
          headers: { cookie: user.cookie },
        },
      );
      expect(verification.status).toBe(200);
      expect(await verification.json()).toMatchObject({
        client_id: client.client_id,
      });
      const approved = await postJson(
        s.b,
        origin,
        "/device/approve",
        { userCode: deviceCode.user_code },
        { cookie: user.cookie },
      );
      expect(approved.status, await approved.clone().text()).toBe(200);
      const tokenResponse = await postForm(s.a, "/oauth2/token", {
        grant_type: deviceGrant,
        device_code: deviceCode.device_code,
        client_assertion_type: assertionType,
        client_assertion: makeAssertion(
          tokenEndpoint,
          randomBytes(12).toString("hex"),
        ),
      });
      expect(tokenResponse.status, await tokenResponse.clone().text()).toBe(200);
      const tokens = (await tokenResponse.json()) as {
        access_token: string;
        token_type: string;
      };
      expect(tokens.token_type).toBe("Bearer");
      expect(tokens.access_token).toBeTruthy();
    });
  },
);
