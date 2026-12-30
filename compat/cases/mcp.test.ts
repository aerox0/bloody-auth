import { spawnSync } from "node:child_process";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { createHash, randomBytes } from "node:crypto";
import { afterAll, beforeAll, expect, it } from "bun:test";
import { renderBloodHostConfig } from "../harness/blood.js";
import { startCimdPeer } from "../harness/cimd-peer.js";
import { addHostsEntries, removeHostsEntries } from "../harness/hosts-file.js";
import { seedAuthenticatedUserForSide } from "../harness/fast-seed.js";
import { runPair, scenario, type Side } from "../harness/pair.js";
import { parseMcpConfig, parseCimdConfig, withOrigin } from "../harness/profile.js";
import { ensureSchemaTool } from "../harness/probes.js";
import {
  mcpProfile,
  mcpCacheProfile,
  mcpAllowedOriginsProfile,
  mcpCrossOriginProfile,
  mcpDisabledProfile,
  mcpMappedProfile,
  mcpSerialProfile,
  mcpConfiguredProfile,
  mcpMinIntervalProfile,
  mcpReuseProfile,
  mcpCacheSmallProfile,
  mcpRateOriginProfile,
  mcpRateGlobalProfile,
  mcpConcurrencyProfile,
  mcpPairwiseProfile,
  mcpMinIntervalShortProfile,
  MCP_TRUST_ROOTS_ENV,
} from "../profiles/mcp.js";

let cimdPeer!: Awaited<ReturnType<typeof startCimdPeer>>;
let hostsLine = "";

beforeAll(async () => {
  cimdPeer = await startCimdPeer();
  process.env[MCP_TRUST_ROOTS_ENV] = cimdPeer.caPath;
  hostsLine = `127.0.0.1 ${cimdPeer.hostname}`;
  addHostsEntries([hostsLine]);
});

afterAll(async () => {
  try {
    if (hostsLine) removeHostsEntries([hostsLine]);
  } catch {
    // Ignore hosts cleanup failures.
  }
  delete process.env[MCP_TRUST_ROOTS_ENV];
  if (cimdPeer) await cimdPeer.close();
});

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

async function signUp(
  side: Side,
  origin: string,
  label: string,
): Promise<{ id: string; email: string; password: string; cookie: string }> {
  const email = uniqueEmail(label);
  const seeded = await seedAuthenticatedUserForSide(side, {
    label,
    name: `MCP ${label}`,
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
    name: `MCP ${label}`,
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

async function authorizeCode(
  s: Parameters<Parameters<typeof scenario>[1]>[0],
  input: {
    side: Side;
    consentSide: Side;
    clientId: string;
    redirectUri: string;
    cookie: string;
    verifier: string;
    scope: string;
    state: string;
    resources?: string[];
  },
): Promise<{ code: string; redirectUrl: URL }> {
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
  for (const resource of input.resources ?? []) query.append("resource", resource);
  const authorize = await input.side.request(`/oauth2/authorize?${query}`, {
    method: "GET",
    credentials: "omit",
    headers: { cookie: input.cookie, accept: "application/json" },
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
  expect(consentUrl.pathname).toBe("/consent");
  const consent = await postJson(
    input.consentSide,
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
  expect(typeof code).toBe("string");
  return { code: code!, redirectUrl: callback };
}

async function exchangeToken(
  side: Side,
  body: Record<string, string>,
  extraResources: string[] = [],
): Promise<Response> {
  const params = new URLSearchParams(body);
  for (const resource of extraResources) params.append("resource", resource);
  return await side.request("/oauth2/token", {
    method: "POST",
    credentials: "omit",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      accept: "application/json",
    },
    body: params.toString(),
  });
}

async function requestAuthorize(
  side: Side,
  cookie: string,
  fields: Record<string, string>,
  resources: string[] = [],
): Promise<Response> {
  const query = new URLSearchParams({
    response_type: "code",
    scope: "openid mcp:read",
    state: `state-${randomBytes(4).toString("hex")}`,
    code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
    code_challenge_method: "S256",
    ...fields,
  });
  for (const resource of resources) query.append("resource", resource);
  return await side.request(`/oauth2/authorize?${query}`, {
    method: "GET",
    credentials: "omit",
    headers: { cookie, accept: "application/json" },
  });
}

function httpDate(epochMs: number): string {
  return new Date(epochMs).toUTCString();
}

function cimdDocument(clientId: string, redirectUri: string, overrides: Record<string, unknown> = {}) {
  return {
    client_id: clientId,
    client_name: "Discovered MCP Client",
    redirect_uris: [redirectUri],
    token_endpoint_auth_method: "none",
    application_type: "native",
    grant_types: ["authorization_code", "refresh_token"],
    response_types: ["code"],
    ...overrides,
  };
}

scenario("mcp", async (s) => {
  const origin = s.profile.origin;
  const resource = `${origin}/mcp`;
  const redirectUri = "https://client.example.test/callback";
  const clientId = cimdPeer.documentUrl("/client.json");
  cimdPeer.setDocument("/client.json", {
    json: cimdDocument(clientId, redirectUri),
    headers: { "cache-control": "no-cache" },
  });
  const user = await signUp(s.b, origin, "discovered");
  const verifier = randomBytes(32).toString("base64url");
  const { code } = await authorizeCode(s, {
    side: s.a,
    consentSide: s.b,
    clientId,
    redirectUri,
    cookie: user.cookie,
    verifier,
    scope: "openid mcp:read",
    state: "mcp-discovered-state",
    resources: [resource],
  });
  const tokenResponse = await exchangeToken(
    s.a,
    {
      grant_type: "authorization_code",
      client_id: clientId,
      code,
      redirect_uri: redirectUri,
      code_verifier: verifier,
    },
    [resource],
  );
  expect(tokenResponse.status, await tokenResponse.clone().text()).toBe(200);
  const tokenBody = (await tokenResponse.json()) as { access_token: string };

  const ok = await s.a.request("~/mcp", {
    method: "POST",
    credentials: "omit",
    headers: {
      "content-type": "application/json",
      authorization: `Bearer ${tokenBody.access_token}`,
    },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }),
  });
  const challenge = await s.b.request("~/mcp", {
    method: "POST",
    credentials: "omit",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }),
  });
  expect([ok.status, challenge.status]).toEqual([200, 401]);
  expect(ok.headers.get("content-type")).toContain("application/json");
  const okBody = (await ok.json()) as {
    jsonrpc: string;
    id: number;
    result: { serverInfo: { name: string; version: string }; claims: { sub: string; client_id: string } };
  };
  expect(okBody.jsonrpc).toBe("2.0");
  expect(okBody.id).toBe(1);
  expect(okBody.result.serverInfo.name).toBe("bloody-auth-mcp");
  expect(okBody.result.claims.client_id).toBe(clientId);
  expect(challenge.headers.get("www-authenticate")).toContain(
    `resource_metadata="${origin}/.well-known/oauth-protected-resource/mcp"`,
  );
  expect(challenge.headers.get("access-control-expose-headers")).toBe(
    "WWW-Authenticate",
  );
  const challengeBody = (await challenge.json()) as {
    jsonrpc: string;
    error: { code: number; message: string };
    id: null;
  };
  expect(challengeBody.jsonrpc).toBe("2.0");
  expect(challengeBody.error.code).toBe(-32000);
  expect(challengeBody.id).toBeNull();

  // Missing scope gets a 403 insufficient_scope challenge.
  const limitedClientId = cimdPeer.documentUrl("/limited-client.json");
  cimdPeer.setDocument("/limited-client.json", {
    json: cimdDocument(limitedClientId, redirectUri),
  });
  const limitedUser = await signUp(s.a, origin, "limited");
  const limitedVerifier = randomBytes(32).toString("base64url");
  const limitedAuth = await authorizeCode(s, {
    side: s.b,
    consentSide: s.a,
    clientId: limitedClientId,
    redirectUri,
    cookie: limitedUser.cookie,
    verifier: limitedVerifier,
    scope: "openid",
    state: "mcp-limited-state",
    resources: [resource],
  });
  const limitedTokenResponse = await exchangeToken(
    s.b,
    {
      grant_type: "authorization_code",
      client_id: limitedClientId,
      code: limitedAuth.code,
      redirect_uri: redirectUri,
      code_verifier: limitedVerifier,
    },
    [resource],
  );
  expect(limitedTokenResponse.status, await limitedTokenResponse.clone().text()).toBe(200);
  const limitedToken = ((await limitedTokenResponse.json()) as { access_token: string }).access_token;
  const insufficient = await s.a.request("~/mcp", {
    method: "POST",
    credentials: "omit",
    headers: {
      "content-type": "application/json",
      authorization: `Bearer ${limitedToken}`,
    },
    body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "initialize", params: {} }),
  });
  expect(insufficient.status).toBe(403);
  const insufficientChallenge = insufficient.headers.get("www-authenticate") ?? "";
  expect(insufficientChallenge).toContain('error="insufficient_scope"');
  expect(insufficientChallenge).toContain('scope="mcp:read"');
  expect(insufficientChallenge).toContain("resource_metadata=");

  // Invalid bearer token challenge.
  const invalid = await s.b.request("~/mcp", {
    method: "POST",
    credentials: "omit",
    headers: {
      "content-type": "application/json",
      authorization: "Bearer not-a-token",
    },
    body: JSON.stringify({ jsonrpc: "2.0", id: 3, method: "initialize", params: {} }),
  });
  expect(invalid.status).toBe(401);
  expect(invalid.headers.get("www-authenticate")).toContain('error="invalid_token"');

  // Metadata discovery aliases, HEAD and 405.
  const meta = await s.a.request("~/.well-known/oauth-protected-resource", {
    method: "GET",
    credentials: "omit",
  });
  expect(meta.status).toBe(200);
  const metadata = (await meta.json()) as {
    resource: string;
    authorization_servers: string[];
    bearer_methods_supported: string[];
    scopes_supported: string[];
    dpop_signing_alg_values_supported: string[];
  };
  expect(metadata.resource).toBe(resource);
  expect(metadata.authorization_servers).toEqual([`${origin}/api/auth`]);
  expect(metadata.bearer_methods_supported).toEqual(["header"]);
  expect(metadata.scopes_supported).toEqual(["mcp:read", "mcp:write", "greeting"]);
  expect(metadata.dpop_signing_alg_values_supported).toContain("EdDSA");
  const alias = await s.b.request("~/.well-known/oauth-protected-resource/mcp", {
    method: "GET",
    credentials: "omit",
  });
  expect(alias.status).toBe(200);
  expect(((await alias.json()) as { resource: string }).resource).toBe(resource);
  const head = await s.a.request("~/.well-known/oauth-protected-resource", {
    method: "HEAD",
    credentials: "omit",
  });
  expect(head.status).toBe(200);
  expect(head.headers.get("content-type")).toContain("application/json");
  expect(await head.text()).toBe("");
  const wrongMethod = await s.b.request("~/.well-known/oauth-protected-resource", {
    method: "POST",
    credentials: "omit",
  });
  expect(wrongMethod.status).toBe(405);
  expect(wrongMethod.headers.get("allow")).toBe("GET, HEAD");
  const trailingRoot = await s.a.request("~/.well-known/oauth-protected-resource/", {
    method: "GET",
    credentials: "omit",
  });
  expect(trailingRoot.status).toBe(404);
  const trailingAlias = await s.b.request("~/.well-known/oauth-protected-resource/mcp/", {
    method: "GET",
    credentials: "omit",
  });
  expect(trailingAlias.status).toBe(404);

  // Mismatched document client_id is rejected.
  const mismatchId = cimdPeer.documentUrl("/mismatch.json");
  cimdPeer.setDocument("/mismatch.json", {
    json: cimdDocument("https://other.example.test/client.json", redirectUri),
  });
  const mismatch = await s.a.request(
    `/oauth2/authorize?${new URLSearchParams({
      client_id: mismatchId,
      redirect_uri: redirectUri,
      response_type: "code",
      scope: "openid",
      state: "mismatch",
      code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
      code_challenge_method: "S256",
    })}`,
    { method: "GET", credentials: "omit", headers: { cookie: user.cookie, accept: "application/json" } },
  );
  const mismatchText = await mismatch.clone().text();
  expect(mismatch.status).toBe(400);
  expect(mismatchText).toContain("does not match the metadata document URL");

  // Private/loopback client_id is rejected before any fetch.
  const privateId = "https://127.0.0.1/client.json";
  const privateResponse = await s.b.request(
    `/oauth2/authorize?${new URLSearchParams({
      client_id: privateId,
      redirect_uri: redirectUri,
      response_type: "code",
      scope: "openid",
      state: "private",
      code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
      code_challenge_method: "S256",
    })}`,
    { method: "GET", credentials: "omit", headers: { cookie: user.cookie, accept: "application/json" } },
  );
  expect(privateResponse.status).toBe(400);
  expect(await privateResponse.clone().text()).toContain("private or reserved address");

  // Redirect responses are refused.
  const redirectId = cimdPeer.documentUrl("/redirect.json");
  cimdPeer.setDocument("/redirect.json", {
    status: 302,
    headers: { location: `${origin}/elsewhere` },
    json: {},
  });
  const redirectResponse = await s.a.request(
    `/oauth2/authorize?${new URLSearchParams({
      client_id: redirectId,
      redirect_uri: redirectUri,
      response_type: "code",
      scope: "openid",
      state: "redirect",
      code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
      code_challenge_method: "S256",
    })}`,
    { method: "GET", credentials: "omit", headers: { cookie: user.cookie, accept: "application/json" } },
  );
  expect(redirectResponse.status).toBe(400);
  expect(await redirectResponse.clone().text()).toContain("HTTP 302");

  // Race a conflicting source update against an in-flight metadata refresh:
  // the conflicting registration owns the row and the refresh must not overwrite it.
  const raceClientId = cimdPeer.documentUrl("/race-client.json");
  cimdPeer.setDocument("/race-client.json", {
    json: cimdDocument(raceClientId, redirectUri, { client_name: "Race Initial Client" }),
    headers: { "cache-control": "no-store" },
  });
  const raceInitial = await requestAuthorize(s.a, user.cookie, {
    client_id: raceClientId,
    redirect_uri: redirectUri,
    state: "race-initial",
  });
  expect([200, 302], await raceInitial.clone().text()).toContain(raceInitial.status);
  cimdPeer.setDocument("/race-client.json", {
    json: cimdDocument(raceClientId, redirectUri, { client_name: "Race Refreshed Client" }),
    delayMs: 400,
  });
  cimdPeer.clearRequests();
  const racePromise = requestAuthorize(s.a, user.cookie, {
    client_id: raceClientId,
    redirect_uri: redirectUri,
    state: "race-refresh",
  });
  const raceFetchDeadline = Date.now() + 5000;
  while (
    Date.now() < raceFetchDeadline &&
    !cimdPeer.requests.some((request) => request.path === "/race-client.json")
  ) {
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  expect(
    cimdPeer.requests.some((request) => request.path === "/race-client.json"),
  ).toBe(true);
  await s.db.query(
    'UPDATE "oauthClient" SET "clientDiscoveryId" = $1, "name" = $2, "updatedAt" = now() WHERE "clientId" = $3',
    ["other-source", "Conflicting Managed Client", raceClientId],
  );
  const beforeRows = await s.db.query(
    'SELECT "clientDiscoveryId", "name" FROM "oauthClient" WHERE "clientId" = $1',
    [raceClientId],
  );
  expect(beforeRows.rows).toHaveLength(1);
  const before = beforeRows.rows[0]!.clientDiscoveryId;
  const beforeName = beforeRows.rows[0]!.name;
  expect(before).toBe("other-source");
  expect(beforeName).toBe("Conflicting Managed Client");
  const raceResponse = await racePromise;
  const raceText = await raceResponse.clone().text();
  expect(raceResponse.status, raceText).toBeGreaterThanOrEqual(400);
  const afterRows = await s.db.query(
    'SELECT "clientDiscoveryId", "name" FROM "oauthClient" WHERE "clientId" = $1',
    [raceClientId],
  );
  const after = afterRows.rows[0]!.clientDiscoveryId;
  expect(after).toEqual(before);
  expect(afterRows.rows[0]!.name).toBe(beforeName);

  // Managed HTTPS clients are never taken over or fetched by CIMD discovery.
  const managedClientId = cimdPeer.documentUrl("/managed-https.json");
  cimdPeer.setDocument("/managed-https.json", {
    json: cimdDocument(managedClientId, redirectUri, { client_name: "Should Not Be Fetched" }),
  });
  await s.db.query(
    'INSERT INTO "oauthClient" ("id", "clientId", "clientDiscoveryId", "name", "disabled", "redirectUris", "grantTypes", "responseTypes", "tokenEndpointAuthMethod", "scopes", "createdAt", "updatedAt") SELECT $1, $2, $3, $4, false, "redirectUris", "grantTypes", "responseTypes", "tokenEndpointAuthMethod", "scopes", now(), now() FROM "oauthClient" WHERE "clientId" = $5',
    [
      `managed-${randomBytes(8).toString("hex")}`,
      managedClientId,
      "managed",
      "Managed HTTPS Client",
      clientId,
    ],
  );
  cimdPeer.clearRequests();
  const managedResponse = await requestAuthorize(s.a, user.cookie, {
    client_id: managedClientId,
    redirect_uri: redirectUri,
    state: "managed-https",
  });
  expect([200, 302], await managedResponse.clone().text()).toContain(managedResponse.status);
  expect(
    cimdPeer.requests.filter((request) => request.path === "/managed-https.json").length,
  ).toBe(0);
  const managedRows = await s.db.query(
    'SELECT "clientDiscoveryId", "name" FROM "oauthClient" WHERE "clientId" = $1',
    [managedClientId],
  );
  expect(managedRows.rows[0]).toMatchObject({
    clientDiscoveryId: "managed",
    name: "Managed HTTPS Client",
  });

  // Terminal document rejection blocks stale-if-error until a fetch succeeds.
  const terminalClientId = cimdPeer.documentUrl("/terminal-client.json");
  cimdPeer.setDocument("/terminal-client.json", {
    json: cimdDocument(terminalClientId, redirectUri, { client_name: "Terminal Client" }),
  });
  const terminalInitial = await requestAuthorize(s.a, user.cookie, {
    client_id: terminalClientId,
    redirect_uri: redirectUri,
    state: "terminal-initial",
  });
  expect([200, 302], await terminalInitial.clone().text()).toContain(terminalInitial.status);
  cimdPeer.setDocument("/terminal-client.json", { status: 404, json: { error: "gone" } });
  const terminal404 = await requestAuthorize(s.a, user.cookie, {
    client_id: terminalClientId,
    redirect_uri: redirectUri,
    state: "terminal-404",
  });
  const terminal404Text = await terminal404.clone().text();
  expect(terminal404.status, terminal404Text).toBe(400);
  expect(terminal404Text).toContain("HTTP 404");
  cimdPeer.setDocument("/terminal-client.json", { status: 503, json: { error: "unavailable" } });
  const terminal503 = await requestAuthorize(s.a, user.cookie, {
    client_id: terminalClientId,
    redirect_uri: redirectUri,
    state: "terminal-503",
  });
  const terminal503Text = await terminal503.clone().text();
  expect(terminal503.status, terminal503Text).toBe(400);
  expect(terminal503Text).toContain("HTTP 503");
  cimdPeer.setDocument("/terminal-client.json", {
    json: cimdDocument(terminalClientId, redirectUri, { client_name: "Terminal Restored" }),
  });
  const terminalRestored = await requestAuthorize(s.a, user.cookie, {
    client_id: terminalClientId,
    redirect_uri: redirectUri,
    state: "terminal-restored",
  });
  expect([200, 302], await terminalRestored.clone().text()).toContain(terminalRestored.status);
  cimdPeer.setDocument("/terminal-client.json", { status: 503, json: { error: "unavailable" } });
  const terminalStale = await requestAuthorize(s.a, user.cookie, {
    client_id: terminalClientId,
    redirect_uri: redirectUri,
    state: "terminal-stale",
  });
  expect([200, 302], await terminalStale.clone().text()).toContain(terminalStale.status);

  // Validation rejection is also terminal for stale-if-error until success.
  const terminalInvalidId = cimdPeer.documentUrl("/terminal-invalid-client.json");
  cimdPeer.setDocument("/terminal-invalid-client.json", {
    json: cimdDocument(terminalInvalidId, redirectUri, { client_name: "Terminal Invalid Client" }),
  });
  const terminalInvalidInitial = await requestAuthorize(s.a, user.cookie, {
    client_id: terminalInvalidId,
    redirect_uri: redirectUri,
    state: "terminal-invalid-initial",
  });
  expect([200, 302], await terminalInvalidInitial.clone().text()).toContain(
    terminalInvalidInitial.status,
  );
  cimdPeer.setDocument("/terminal-invalid-client.json", {
    json: cimdDocument("https://other.example.test/client.json", redirectUri),
  });
  const terminalInvalid = await requestAuthorize(s.a, user.cookie, {
    client_id: terminalInvalidId,
    redirect_uri: redirectUri,
    state: "terminal-invalid",
  });
  const terminalInvalidText = await terminalInvalid.clone().text();
  expect(terminalInvalid.status, terminalInvalidText).toBe(400);
  expect(terminalInvalidText).toContain("does not match");
  cimdPeer.setDocument("/terminal-invalid-client.json", { status: 503, json: { error: "unavailable" } });
  const terminalInvalidThen503 = await requestAuthorize(s.a, user.cookie, {
    client_id: terminalInvalidId,
    redirect_uri: redirectUri,
    state: "terminal-invalid-503",
  });
  const terminalInvalidThen503Text = await terminalInvalidThen503.clone().text();
  expect(terminalInvalidThen503.status, terminalInvalidThen503Text).toBe(400);
  expect(terminalInvalidThen503Text).toContain("HTTP 503");
  cimdPeer.setDocument("/terminal-invalid-client.json", {
    json: cimdDocument(terminalInvalidId, redirectUri, { client_name: "Terminal Restored Again" }),
  });
  const terminalRestoredAgain = await requestAuthorize(s.a, user.cookie, {
    client_id: terminalInvalidId,
    redirect_uri: redirectUri,
    state: "terminal-restored-again",
  });
  expect([200, 302], await terminalRestoredAgain.clone().text()).toContain(terminalRestoredAgain.status);
  cimdPeer.setDocument("/terminal-invalid-client.json", { status: 503, json: { error: "unavailable" } });
  const terminalStaleAgain = await requestAuthorize(s.a, user.cookie, {
    client_id: terminalInvalidId,
    redirect_uri: redirectUri,
    state: "terminal-stale-again",
  });
  expect([200, 302], await terminalStaleAgain.clone().text()).toContain(terminalStaleAgain.status);
  cimdPeer.setDocument("/terminal-invalid-client.json", {
    json: cimdDocument(terminalInvalidId, redirectUri, { client_name: "Terminal Restored Again" }),
  });

  // Document validation: forbidden fields, symmetric auth, private URIs and MCP profile requirements.
  const invalidDocs: Array<{ path: string; overrides: Record<string, unknown>; expected: string }> = [
    {
      path: "/forbidden.json",
      overrides: { skip_consent: true },
      expected: 'MUST NOT contain "skip_consent"',
    },
    {
      path: "/symmetric.json",
      overrides: { token_endpoint_auth_method: "client_secret_basic" },
      expected: "symmetric auth method",
    },
    {
      path: "/private-uri.json",
      overrides: { client_uri: "https://127.0.0.1/about" },
      expected: "private or reserved address",
    },
    {
      path: "/missing-name.json",
      overrides: { client_name: undefined },
      expected: "client_name",
    },
    {
      path: "/cross-origin-jwks.json",
      overrides: {
        token_endpoint_auth_method: "private_key_jwt",
        jwks_uri: "https://jwks-other.example.test/jwks.json",
      },
      expected: "trusted origin",
    },
  ];
  for (const entry of invalidDocs) {
    const docId = cimdPeer.documentUrl(entry.path);
    const doc = cimdDocument(docId, redirectUri, entry.overrides);
    if ("client_name" in entry.overrides && entry.overrides.client_name === undefined) {
      delete (doc as Record<string, unknown>).client_name;
    }
    cimdPeer.setDocument(entry.path, { json: doc });
    const response = await s.a.request(
      `/oauth2/authorize?${new URLSearchParams({
        client_id: docId,
        redirect_uri: redirectUri,
        response_type: "code",
        scope: "openid",
        state: "invalid-doc",
        code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
        code_challenge_method: "S256",
      })}`,
      { method: "GET", credentials: "omit", headers: { cookie: user.cookie, accept: "application/json" } },
    );
    const text = await response.clone().text();
    expect(response.status, `${entry.path}: ${text}`).toBe(400);
    const errorBody = JSON.parse(text) as { error_description?: string; message?: string };
    expect(
      `${errorBody.error_description ?? ""} ${errorBody.message ?? ""}`,
      entry.path,
    ).toContain(entry.expected);
  }

  // Stale-if-error: transient refresh failure serves stored client within the bound.
  cimdPeer.setDocument("/client.json", {
    status: 503,
    json: { error: "unavailable" },
  });
  const staleAuthorize = await s.a.request(
    `/oauth2/authorize?${new URLSearchParams({
      client_id: clientId,
      redirect_uri: redirectUri,
      response_type: "code",
      scope: "openid mcp:read",
      state: "stale-served",
      code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
      code_challenge_method: "S256",
    })}`,
    { method: "GET", credentials: "omit", headers: { cookie: user.cookie, accept: "application/json" } },
  );
  const staleText = await staleAuthorize.clone().text();
  expect([200, 302], staleText).toContain(staleAuthorize.status);
  expect(staleText).not.toContain("invalid_client");
  await s.db.query(
    'UPDATE "oauthClient" SET "updatedAt" = now() - interval \'2 hours\' WHERE "clientId" = $1',
    [clientId],
  );
  const staleExpired = await s.b.request(
    `/oauth2/authorize?${new URLSearchParams({
      client_id: clientId,
      redirect_uri: redirectUri,
      response_type: "code",
      scope: "openid mcp:read",
      state: "stale-expired",
      code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
      code_challenge_method: "S256",
    })}`,
    { method: "GET", credentials: "omit", headers: { cookie: user.cookie, accept: "application/json" } },
  );
  const staleExpiredText = await staleExpired.clone().text();
  expect(staleExpired.status, staleExpiredText).toBe(400);
  expect(staleExpiredText).toContain("HTTP 503");
  cimdPeer.setDocument("/client.json", {
    json: cimdDocument(clientId, redirectUri, { client_name: "Refreshed MCP Client" }),
  });

  // Concurrent refresh coalescing: one peer fetch serves both requests.
  cimdPeer.clearRequests();
  cimdPeer.setDocument("/client.json", {
    json: cimdDocument(clientId, redirectUri, { client_name: "Coalesced MCP Client" }),
    delayMs: 350,
  });
  const coalesceQuery = `/oauth2/authorize?${new URLSearchParams({
    client_id: clientId,
    redirect_uri: redirectUri,
    response_type: "code",
    scope: "openid mcp:read",
    state: "coalesce",
    code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
    code_challenge_method: "S256",
  })}`;
  const pureBloodPairing =
    s.pairing.a === "blood" && s.pairing.b === "blood";
  const coalesceFirst = pureBloodPairing
    ? s.a
    : s.pairing.a === "upstream"
      ? s.a
      : s.b;
  const coalesceSecond = pureBloodPairing
    ? s.b
    : coalesceFirst;
  const [coalescedA, coalescedB] = await Promise.all([
    coalesceFirst.request(coalesceQuery, {
      method: "GET",
      credentials: "omit",
      headers: { cookie: user.cookie, accept: "application/json" },
    }),
    coalesceSecond.request(coalesceQuery, {
      method: "GET",
      credentials: "omit",
      headers: { cookie: user.cookie, accept: "application/json" },
    }),
  ]);
  expect([200, 302]).toContain(coalescedA.status);
  expect([200, 302]).toContain(coalescedB.status);
  expect(
    cimdPeer.requests.filter((request) => request.path === "/client.json").length,
  ).toBe(1);
  cimdPeer.setDocument("/client.json", {
    json: cimdDocument(clientId, redirectUri, { client_name: "Refreshed MCP Client" }),
  });

  // Pinned MCP default refreshTokenReuseInterval is 30 seconds.
  const reuseVerifier = randomBytes(32).toString("base64url");
  const reuseAuth = await authorizeCode(s, {
    side: s.a,
    consentSide: s.b,
    clientId,
    redirectUri,
    cookie: user.cookie,
    verifier: reuseVerifier,
    scope: "openid offline_access mcp:read",
    state: "mcp-reuse-default",
    resources: [resource],
  });
  const reuseExchange = await exchangeToken(
    s.a,
    {
      grant_type: "authorization_code",
      client_id: clientId,
      code: reuseAuth.code,
      redirect_uri: redirectUri,
      code_verifier: reuseVerifier,
    },
    [resource],
  );
  expect(reuseExchange.status, await reuseExchange.clone().text()).toBe(200);
  const reuseInitial = (await reuseExchange.json()) as { refresh_token: string };
  const reuseForm = {
    grant_type: "refresh_token",
    client_id: clientId,
    refresh_token: reuseInitial.refresh_token,
    scope: "openid offline_access mcp:read",
  };
  const firstRefresh = await exchangeToken(s.a, reuseForm, [resource]);
  expect(firstRefresh.status, await firstRefresh.clone().text()).toBe(200);
  const firstRefreshTokens = (await firstRefresh.json()) as {
    access_token: string;
    refresh_token: string;
    id_token?: string;
  };
  const ttlRows = await s.db.query(
    'SELECT EXTRACT(EPOCH FROM ("rotationReplayExpiresAt"::timestamptz - "rotatedAt"::timestamptz)) AS ttl FROM "oauthRefreshToken" WHERE "clientId" = $1 AND "rotatedAt" IS NOT NULL ORDER BY "rotatedAt" DESC LIMIT 1',
    [clientId],
  );
  const reuseTtl = Number(ttlRows.rows[0]!.ttl);
  expect(reuseTtl).toBeGreaterThanOrEqual(29);
  expect(reuseTtl).toBeLessThanOrEqual(31);
  const replayRefresh = await exchangeToken(s.b, reuseForm, [resource]);
  expect(replayRefresh.status, await replayRefresh.clone().text()).toBe(200);
  const replayedTokens = (await replayRefresh.json()) as typeof firstRefreshTokens;
  expect(replayedTokens.access_token).toBe(firstRefreshTokens.access_token);
  expect(replayedTokens.refresh_token).toBe(firstRefreshTokens.refresh_token);

  // Direct probes and typed façades (private stdin only), plus registry metadata.
  const directEnvelope = async (side: Side, operation: string, body: object) => {
    return (await side.direct(operation, body)) as {
      ok?: boolean;
      status?: number;
      value?: any;
      code?: string;
      message?: string;
      body?: string;
      headers?: Array<[string, string]>;
    };
  };
  const validateDoc = cimdDocument("https://validated.example.test/client.json", redirectUri);
  for (const prefix of ["cimd.direct.", "cimd.facade."]) {
    const valid = await directEnvelope(s.a, `${prefix}validateMetadata`, {
      client_id: "https://validated.example.test/client.json",
      document: validateDoc,
    });
    expect(valid.ok, JSON.stringify(valid)).toBe(true);
    expect(valid.value.client_id).toBe("https://validated.example.test/client.json");
    const invalidDoc = await directEnvelope(s.b, `${prefix}validateMetadata`, {
      client_id: "https://validated.example.test/client.json",
      document: { ...validateDoc, client_id: "https://wrong.example.test/client.json" },
    });
    expect(invalidDoc.ok).toBe(false);
    expect(invalidDoc.status).toBe(400);
    expect(invalidDoc.message).toContain("does not match");
  }
  for (const prefix of ["cimd.direct.", "cimd.facade."]) {
    const unauthenticated = await directEnvelope(s.a, `${prefix}resolveClient`, {
      client_id: clientId,
    });
    expect(unauthenticated.ok).toBe(false);
    expect(unauthenticated.status).toBe(401);
    const resolved = await directEnvelope(s.a, `${prefix}resolveClient`, {
      client_id: clientId,
      cookie: user.cookie,
    });
    expect(resolved.ok, JSON.stringify(resolved)).toBe(true);
    expect(resolved.value.client_id).toBe(clientId);
  }
  for (const prefix of ["mcp.direct.", "mcp.facade."]) {
    const metadataProbe = await directEnvelope(s.b, `${prefix}metadata`, {});
    expect(metadataProbe.ok, JSON.stringify(metadataProbe)).toBe(true);
    expect(metadataProbe.value.resource).toBe(resource);
    expect(metadataProbe.value.bearer_methods_supported).toEqual(["header"]);
  }
  const mcpDirect = await directEnvelope(s.a, "mcp.direct.request", {
    headers: { authorization: `Bearer ${tokenBody.access_token}` },
    body: { jsonrpc: "2.0", id: 9, method: "tools/call", params: {} },
  });
  expect(mcpDirect.status).toBe(200);
  expect(JSON.parse(mcpDirect.body ?? "{}")).toMatchObject({
    jsonrpc: "2.0",
    id: 9,
    result: { content: [{ type: "text", text: "guarded" }] },
  });
  const mcpFacade = await directEnvelope(s.a, "mcp.facade.request", {
    headers: { authorization: `Bearer ${tokenBody.access_token}` },
    body: { jsonrpc: "2.0", id: 10, method: "initialize", params: {} },
  });
  expect(mcpFacade.ok, JSON.stringify(mcpFacade)).toBe(true);
  expect(mcpFacade.value.result.serverInfo.name).toBe("bloody-auth-mcp");

  // Private operations and internal routes are not mounted on public HTTP.
  for (const path of [
    "/api/auth/cimd/resolve-client",
    "/api/auth/cimd/validate-metadata",
    "/api/auth/mcp",
  ]) {
    const response = await s.b.request(path, {
      method: "POST",
      credentials: "omit",
      headers: { "content-type": "application/json" },
      body: "{}",
    });
    expect(response.status, path).toBe(404);
  }
  const bloodSide =
    s.pairing.a === "blood" ? s.a : s.pairing.b === "blood" ? s.b : null;
  if (bloodSide !== null) {
    const summary = (await bloodSide.direct("registry.inventory", {})) as {
      features: string[];
      operations: Array<{
        id: string;
        method?: string;
        path?: string;
        visibility?: string;
        policy?: string;
        errors?: string[];
        input_type?: string;
        output_type?: string;
      }>;
    };
    expect(summary.features).toContain("mcp");
    expect(summary.features).toContain("cimd");
    const mcpOp = summary.operations.find((op) => op.id === "mcpRequest");
    expect(mcpOp).toMatchObject({
      id: "mcpRequest",
      method: "POST",
      path: "/mcp",
      visibility: "private",
      policy: "trusted",
      input_type: "MCPRequestInput",
      output_type: "MCPResponseOutput",
    });
    expect(mcpOp?.errors).toEqual(
      expect.arrayContaining(["UNAUTHORIZED", "invalid_token", "insufficient_scope"]),
    );
    const resolveOp = summary.operations.find((op) => op.id === "cimdResolveClient");
    expect(resolveOp).toMatchObject({
      id: "cimdResolveClient",
      method: "POST",
      path: "/cimd/resolve-client",
      visibility: "private",
      policy: "trusted",
      input_type: "CimdResolveInput",
      output_type: "CimdResolveOutput",
      errors: [],
    });
    const validateOp = summary.operations.find((op) => op.id === "cimdValidateMetadata");
    expect(validateOp).toMatchObject({
      id: "cimdValidateMetadata",
      method: "POST",
      path: "/cimd/validate-metadata",
      visibility: "private",
      policy: "trusted",
      input_type: "CimdValidateInput",
      output_type: "CimdValidateOutput",
      errors: [],
    });
  }

});

it(
  "mcp cache fetch policy allowed origins and cross-origin JWKS policy",
  async () => {
    await runPair(mcpCacheProfile, async (s) => {
      const origin = s.profile.origin;
      const redirectUri = "https://client.example.test/callback";
      const clientId = cimdPeer.documentUrl("/cache-client.json");
      cimdPeer.setDocument("/cache-client.json", {
        json: cimdDocument(clientId, redirectUri),
      });
      const user = await signUp(s.a, origin, "cache");
      const query = `/oauth2/authorize?${new URLSearchParams({
        client_id: clientId,
        redirect_uri: redirectUri,
        response_type: "code",
        scope: "openid mcp:read",
        state: "cache",
        code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
        code_challenge_method: "S256",
      })}`;
      const first = await s.a.request(query, {
        method: "GET",
        credentials: "omit",
        headers: { cookie: user.cookie, accept: "application/json" },
      });
      expect([200, 302]).toContain(first.status);
      cimdPeer.clearRequests();
      const second = await s.a.request(query, {
        method: "GET",
        credentials: "omit",
        headers: { cookie: user.cookie, accept: "application/json" },
      });
      expect([200, 302]).toContain(second.status);
      expect(
        cimdPeer.requests.filter((request) => request.path === "/cache-client.json").length,
      ).toBe(0);

      const cacheDoc = (path: string, overrides: Record<string, unknown> = {}) => {
        const id = cimdPeer.documentUrl(path);
        return { id, doc: cimdDocument(id, redirectUri, overrides) };
      };
      const requestCache = (side: Side, id: string, state: string) =>
        requestAuthorize(side, user.cookie, {
          client_id: id,
          redirect_uri: redirectUri,
          state,
        });
      const countRequests = (path: string) =>
        cimdPeer.requests.filter((request) => request.path === path).length;

      // Cache-Control max-age keeps a fresh document without a peer fetch.
      const maxAge = cacheDoc("/cache-max-age.json");
      cimdPeer.setDocument("/cache-max-age.json", {
        json: maxAge.doc,
        headers: { "cache-control": "max-age=60" },
      });
      cimdPeer.clearRequests();
      expect([200, 302]).toContain(
        (await requestCache(s.a, maxAge.id, "max-age-1")).status,
      );
      expect([200, 302]).toContain(
        (await requestCache(s.a, maxAge.id, "max-age-2")).status,
      );
      expect(countRequests("/cache-max-age.json")).toBe(1);

      // no-store, private and Vary: * documents are not cached.
      for (const [path, headers] of [
        ["/cache-no-store.json", { "cache-control": "no-store" }],
        ["/cache-vary-star.json", { "cache-control": "max-age=60", vary: "*" }],
      ] as const) {
        const entry = cacheDoc(path);
        cimdPeer.setDocument(path, { json: entry.doc, headers });
        cimdPeer.clearRequests();
        expect([200, 302]).toContain(
          (await requestCache(s.a, entry.id, "uncached-1")).status,
        );
        expect([200, 302]).toContain(
          (await requestCache(s.a, entry.id, "uncached-2")).status,
        );
        expect(countRequests(path), path).toBe(2);
      }

      // ETag revalidation sends If-None-Match and reuses the cached metadata on 304.
      const etagEntry = cacheDoc("/cache-etag.json");
      cimdPeer.setDocument("/cache-etag.json", {
        json: etagEntry.doc,
        etag: '"v1"',
        headers: { "cache-control": "max-age=0" },
      });
      cimdPeer.clearRequests();
      expect([200, 302]).toContain(
        (await requestCache(s.a, etagEntry.id, "etag-1")).status,
      );
      expect([200, 302]).toContain(
        (await requestCache(s.a, etagEntry.id, "etag-2")).status,
      );
      expect(countRequests("/cache-etag.json")).toBe(2);
      const etagRequests = cimdPeer.requests.filter(
        (request) => request.path === "/cache-etag.json",
      );
      expect(etagRequests[1]!.headers["if-none-match"]).toBe('"v1"');

      // Expires freshness is honored; Age reduces the remaining freshness.
      const expiresEntry = cacheDoc("/cache-expires.json");
      const expiresNow = Date.now();
      cimdPeer.setDocument("/cache-expires.json", {
        json: expiresEntry.doc,
        headers: {
          date: httpDate(expiresNow),
          expires: httpDate(expiresNow + 60_000),
        },
      });
      cimdPeer.clearRequests();
      expect([200, 302]).toContain(
        (await requestCache(s.a, expiresEntry.id, "expires-1")).status,
      );
      expect([200, 302]).toContain(
        (await requestCache(s.a, expiresEntry.id, "expires-2")).status,
      );
      expect(countRequests("/cache-expires.json")).toBe(1);
      const agedEntry = cacheDoc("/cache-aged.json");
      cimdPeer.setDocument("/cache-aged.json", {
        json: agedEntry.doc,
        headers: { "cache-control": "max-age=60", age: "120" },
      });
      cimdPeer.clearRequests();
      expect([200, 302]).toContain(
        (await requestCache(s.a, agedEntry.id, "aged-1")).status,
      );
      expect([200, 302]).toContain(
        (await requestCache(s.a, agedEntry.id, "aged-2")).status,
      );
      expect(countRequests("/cache-aged.json")).toBe(2);

      // 5KB body, content-type and timeout bounds reject before registration.
      const largeEntry = cacheDoc("/cache-too-large.json");
      cimdPeer.setDocument("/cache-too-large.json", {
        json: { ...largeEntry.doc, padding: "x".repeat(6000) },
      });
      const largeResponse = await requestCache(s.a, largeEntry.id, "too-large");
      const largeText = await largeResponse.clone().text();
      expect(largeResponse.status, largeText).toBe(400);
      expect(largeText).toContain("5KB");
      for (const contentType of ["application/jsonp", "application/json-extra", "application/x+jsonfoo"]) {
        const entry = cacheDoc("/cache-content-type.json");
        cimdPeer.setDocument("/cache-content-type.json", {
          json: entry.doc,
          contentType,
        });
        const response = await requestCache(s.a, entry.id, "content-type");
        const text = await response.clone().text();
        expect(response.status, `${contentType}: ${text}`).toBe(400);
        expect(text).toContain("must be JSON");
      }
      const structuredJson = cacheDoc("/cache-structured-json.json");
      cimdPeer.setDocument("/cache-structured-json.json", {
        json: structuredJson.doc,
        contentType: "application/problem+json; charset=utf-8",
      });
      const structuredResponse = await requestCache(s.a, structuredJson.id, "structured-json");
      expect([200, 302], await structuredResponse.clone().text()).toContain(structuredResponse.status);
      const slowEntry = cacheDoc("/cache-slow.json");
      cimdPeer.setDocument("/cache-slow.json", {
        json: slowEntry.doc,
        delayMs: 5200,
      });
      const slowResponse = await requestCache(s.a, slowEntry.id, "slow");
      const slowText = await slowResponse.clone().text();
      expect(slowResponse.status, slowText).toBe(400);
      expect(slowText).toContain("timed out after 5000ms");

      // Dot segments in the raw client_id URL are rejected before fetching.
      const dotSegmentId = `https://${cimdPeer.hostname}:${cimdPeer.port}/%2e%2e/dot.json`;
      const dotResponse = await requestCache(s.a, dotSegmentId, "dot-segment");
      const dotText = await dotResponse.clone().text();
      expect(dotResponse.status, dotText).toBe(400);
      expect(dotText).toContain("dot segments");

      // Registration rejects jwks + jwks_uri together.
      const bothKeys = cacheDoc("/cache-both-keys.json", {
        token_endpoint_auth_method: "private_key_jwt",
        jwks: { keys: [{ kty: "RSA", n: "public-modulus", e: "AQAB" }] },
        jwks_uri: `https://${cimdPeer.hostname}:${cimdPeer.port}/jwks.json`,
      });
      cimdPeer.setDocument("/cache-both-keys.json", { json: bothKeys.doc });
      const bothKeysResponse = await requestCache(s.a, bothKeys.id, "both-keys");
      const bothKeysText = await bothKeysResponse.clone().text();
      expect(bothKeysResponse.status, bothKeysText).toBe(400);
      expect(bothKeysText).toContain("jwks and jwks_uri are mutually exclusive");

      // Direct validation aligns reserved schemes and stripped output shape.
      const directCall = async (side: Side, body: object) =>
        (await side.direct("cimd.direct.validateMetadata", body)) as {
          ok?: boolean;
          status?: number;
          value?: Record<string, unknown>;
          message?: string;
        };
      const reservedSchemeId = `https://${cimdPeer.hostname}:${cimdPeer.port}/reserved-scheme.json`;
      const reservedScheme = await directCall(s.a, {
        client_id: reservedSchemeId,
        document: {
          client_id: reservedSchemeId,
          client_name: "Reserved Scheme",
          redirect_uris: ["ftp://client.example.test/callback"],
          token_endpoint_auth_method: "none",
        },
      });
      expect(reservedScheme.ok).toBe(false);
      expect(reservedScheme.status).toBe(400);
      expect(reservedScheme.message).toContain("redirect_uris");
      const strippedId = `https://${cimdPeer.hostname}:${cimdPeer.port}/stripped.json`;
      const stripped = await directCall(s.a, {
        client_id: strippedId,
        document: {
          client_id: strippedId,
          client_name: "Stripped Output",
          redirect_uris: [redirectUri],
          x_extension: "unknown-extension-value",
        },
      });
      expect(stripped.ok, JSON.stringify(stripped)).toBe(true);
      expect(stripped.value?.token_endpoint_auth_method).toBe("none");
      expect(stripped.value?.client_id).toBe(strippedId);
      expect("x_extension" in (stripped.value ?? {})).toBe(false);
      expect("application_type" in (stripped.value ?? {})).toBe(false);
      expect("post_logout_redirect_uris" in (stripped.value ?? {})).toBe(false);
    });

    await runPair(mcpAllowedOriginsProfile, async (s) => {
      const origin = s.profile.origin;
      const redirectUri = "https://client.example.test/callback";
      const clientId = cimdPeer.documentUrl("/not-allowed.json");
      cimdPeer.setDocument("/not-allowed.json", {
        json: cimdDocument(clientId, redirectUri),
      });
      const user = await signUp(s.b, origin, "allowed-origins");
      cimdPeer.clearRequests();
      const response = await s.a.request(
        `/oauth2/authorize?${new URLSearchParams({
          client_id: clientId,
          redirect_uri: redirectUri,
          response_type: "code",
          scope: "openid",
          state: "allowed-origins",
          code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
          code_challenge_method: "S256",
        })}`,
        { method: "GET", credentials: "omit", headers: { cookie: user.cookie, accept: "application/json" } },
      );
      const text = await response.clone().text();
      expect(response.status, text).toBe(400);
      expect(text).toContain("not permitted by the server's fetch policy");
      expect(
        cimdPeer.requests.filter((request) => request.path === "/not-allowed.json").length,
      ).toBe(0);
    });

    await runPair(mcpCrossOriginProfile, async (s) => {
      const origin = s.profile.origin;
      const redirectUri = "https://client.example.test/callback";
      const clientId = cimdPeer.documentUrl("/cross-origin-allowed.json");
      cimdPeer.setDocument("/cross-origin-allowed.json", {
        json: cimdDocument(clientId, redirectUri, {
          token_endpoint_auth_method: "private_key_jwt",
          jwks_uri: "https://jwks.example.test/jwks.json",
        }),
      });
      const user = await signUp(s.a, origin, "cross-origin");
      const response = await s.a.request(
        `/oauth2/authorize?${new URLSearchParams({
          client_id: clientId,
          redirect_uri: redirectUri,
          response_type: "code",
          scope: "openid",
          state: "cross-origin",
          code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
          code_challenge_method: "S256",
        })}`,
        { method: "GET", credentials: "omit", headers: { cookie: user.cookie, accept: "application/json" } },
      );
      const text = await response.clone().text();
      expect([200, 302], text).toContain(response.status);
      const row = await s.db.query(
        'SELECT "jwksUri", "clientDiscoveryId" FROM "oauthClient" WHERE "clientId" = $1',
        [clientId],
      );
      expect(row.rows[0]).toMatchObject({
        jwksUri: "https://jwks.example.test/jwks.json",
        clientDiscoveryId: "cimd",
      });
    });

    await runPair(mcpMinIntervalProfile, async (s) => {
      const origin = s.profile.origin;
      const redirectUri = "https://client.example.test/callback";
      const clientId = cimdPeer.documentUrl("/min-interval.json");
      cimdPeer.setDocument("/min-interval.json", {
        status: 500,
        json: { error: "unavailable" },
      });
      const user = await signUp(s.b, origin, "min-interval");
      const query = `/oauth2/authorize?${new URLSearchParams({
        client_id: clientId,
        redirect_uri: redirectUri,
        response_type: "code",
        scope: "openid",
        state: "min-interval",
        code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
        code_challenge_method: "S256",
      })}`;
      const first = await s.a.request(query, {
        method: "GET",
        credentials: "omit",
        headers: { cookie: user.cookie, accept: "application/json" },
      });
      expect(first.status, await first.clone().text()).toBe(400);
      const second = await s.a.request(query, {
        method: "GET",
        credentials: "omit",
        headers: { cookie: user.cookie, accept: "application/json" },
      });
      const secondText = await second.clone().text();
      expect(second.status, secondText).toBe(429);
      expect(secondText).toContain("minimum interval");
    });
  },
  { timeout: 900_000 },
);

it(
  "mcp mapped serial configured schema and CLI parity",
  async () => {
    const schemaTool = await ensureSchemaTool();
    for (const [label, profile, table, column] of [
      ["mapped", mcpMappedProfile, "app_oauth_client", "client_discovery_id"],
      ["serial", mcpSerialProfile, "oauthClient", "clientDiscoveryId"],
      ["configured", mcpConfiguredProfile, "oauthClient", "clientDiscoveryId"],
    ] as const) {
      await runPair(profile, async (s) => {
        const origin = s.profile.origin;
        const schemaName = s.profile.schema;
        const tables = await s.db.query(
          "SELECT table_name FROM information_schema.tables WHERE table_schema = $1 AND table_name = $2",
          [schemaName, table],
        );
        expect(tables.rows.map((row) => row.table_name), label).toEqual([table]);
        const columns = await s.db.query(
          "SELECT column_name FROM information_schema.columns WHERE table_schema = $1 AND table_name = $2",
          [schemaName, table],
        );
        expect(
          columns.rows.map((row) => String(row.column_name)),
          `${label} ${column}`,
        ).toContain(column);
        const redirectUri = "https://client.example.test/callback";
        const clientId = cimdPeer.documentUrl(`/schema-${label}.json`);
        cimdPeer.setDocument(`/schema-${label}.json`, {
          json: cimdDocument(clientId, redirectUri),
        });
        const user = await signUp(s.a, origin, `schema-${label}`);
        const authorize = await s.a.request(
          `/oauth2/authorize?${new URLSearchParams({
            client_id: clientId,
            redirect_uri: redirectUri,
            response_type: "code",
            scope: "openid",
            state: "schema",
            code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-CM",
            code_challenge_method: "S256",
          })}`,
          { method: "GET", credentials: "omit", headers: { cookie: user.cookie, accept: "application/json" } },
        );
        expect([200, 302], await authorize.clone().text()).toContain(authorize.status);
        const prefix = schemaName === "public" ? "" : `"${schemaName}".`;
        const idCol = label === "mapped" ? "id" : "id";
        const clientIdColumn = label === "mapped" ? "client_id" : "clientId";
        const row = await s.db.query(
          `SELECT "${idCol}" AS id, "${column}" AS source FROM ${prefix}"${table}" WHERE "${clientIdColumn}" = $1`,
          [clientId],
        );
        expect(row.rows, `${label} row`).toHaveLength(1);
        expect(row.rows[0].source).toBe("cimd");
        if (label === "mapped") {
          expect(String(row.rows[0].id)).toMatch(
            /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i,
          );
        } else if (label === "serial") {
          expect(Number.isInteger(row.rows[0].id)).toBe(true);
        } else {
          expect(String(row.rows[0].id)).toMatch(/^cfg_/);
        }
        const dir = await mkdtemp("/tmp/opencode/mcp-schema-");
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
            expect(result.status, `${label} ${command}: ${result.stderr}`).toBe(0);
            if (command === "preview") {
              expect(result.stdout.trim(), `${label} preview`).toBe("");
            }
          }
        } finally {
          await rm(dir, { recursive: true, force: true });
        }
      });
    }
  },
  { timeout: 900_000 },
);

it(
  "mcp disabled sibling absence and config TOML profile validation",
  async () => {
    expect(() => parseMcpConfig({ resource: "https://x.example.test/mcp", unknown: true })).toThrow(TypeError);
    expect(() => parseCimdConfig({ metadataProfile: "draft-99" })).toThrow(TypeError);
    expect(() => parseCimdConfig({ metadataStaleIfError: "25h" })).toThrow(TypeError);
    expect(() => parseCimdConfig({ allowCrossOriginJwks: true })).toThrow(TypeError);
    expect(() => parseCimdConfig({ clientStoreEnabled: false })).toThrow(TypeError);
    const schemaTool = await ensureSchemaTool();
    await runPair(mcpDisabledProfile, async (s) => {
      for (const [method, path] of [
        ["POST", "~/mcp"],
        ["GET", "~/.well-known/oauth-protected-resource"],
        ["GET", "~/.well-known/oauth-protected-resource/mcp"],
      ] as const) {
        const response = await s.a.request(path, {
          method,
          credentials: "omit",
          ...(method === "POST"
            ? { headers: { "content-type": "application/json" }, body: "{}" }
            : {}),
        });
        expect(response.status, `${method} ${path}`).toBe(404);
      }
      const metadata = await s.b.request("~/.well-known/oauth-authorization-server/api/auth", {
        method: "GET",
        credentials: "omit",
      });
      if (metadata.status === 200) {
        const body = (await metadata.json()) as Record<string, unknown>;
        expect(body.client_id_metadata_document_supported).toBeUndefined();
      }
      const bloodSide =
        s.pairing.a === "blood" ? s.a : s.pairing.b === "blood" ? s.b : null;
      if (bloodSide !== null) {
        const summary = (await bloodSide.direct("registry.inventory", {})) as {
          features: string[];
          operations: Array<{ id: string }>;
        };
        expect(summary.features).not.toContain("mcp");
        expect(summary.features).not.toContain("cimd");
        expect(summary.operations.some((op) => op.id === "mcpRequest")).toBe(false);
        expect(summary.operations.some((op) => op.id === "cimdResolveClient")).toBe(false);
      }
      const runCheck = async (toml: string, secret: string) => {
        const dir = await mkdtemp("/tmp/opencode/mcp-invalid-");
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
            output: `${result.stdout ?? ""}
${result.stderr ?? ""}`,
          };
        } finally {
          await rm(dir, { recursive: true, force: true });
        }
      };
      const replaceLine = (toml: string, prefix: string, replacement: string) =>
        toml
          .split("\n")
          .map((line) => (line.startsWith(prefix) ? replacement : line))
          .join("\n");
      const insertBefore = (toml: string, prefix: string, line: string) =>
        toml
          .split("\n")
          .map((existing) =>
            existing.startsWith(prefix) ? `${line}\n${existing}` : existing,
          )
          .join("\n");
      const validProfile = withOrigin(mcpProfile, s.profile.origin);
      const mcpToml = renderBloodHostConfig(validProfile);
      const marker = "mcp-redaction-marker-0123456789";
      const invalidConfigs: Array<{ label: string; toml: string }> = [
        {
          label: "mcp without oauth provider",
          toml: replaceLine(mcpToml, "oauth_provider = ", "oauth_provider = false"),
        },
        {
          label: "mcp invalid resource scheme",
          toml: replaceLine(mcpToml, "resource = ", 'resource = "http://api.example.test/mcp"'),
        },
        {
          label: "mcp over-broad loopback resource",
          toml: replaceLine(
            mcpToml,
            "resource = ",
            'resource = "http://127.invalid.example.com/mcp"',
          ),
        },
        {
          label: "mcp query resource",
          toml: replaceLine(mcpToml, "resource = ", 'resource = "https://api.example.test/mcp?tenant=a"'),
        },
        {
          label: "mcp invalid path",
          toml: replaceLine(mcpToml, "path = ", 'path = "mcp"'),
        },
        {
          label: "mcp unknown key",
          toml: mcpToml.replace("path = ", `unknown_mcp_option = "${marker}"\npath = `),
        },
        {
          label: "cimd bad profile",
          toml: replaceLine(mcpToml, "metadata_profile = ", 'metadata_profile = "draft-99"'),
        },
        {
          label: "cimd stale bound",
          toml: replaceLine(mcpToml, "metadata_stale_if_error = ", "metadata_stale_if_error = 90000"),
        },
        {
          label: "cimd cross origin without origins",
          toml: insertBefore(mcpToml, "metadata_profile = ", "allow_cross_origin_jwks = true"),
        },
        {
          label: "cimd client store disabled",
          toml: insertBefore(mcpToml, "metadata_profile = ", "client_store_enabled = false"),
        },
        {
          label: "cimd unknown key",
          toml: insertBefore(mcpToml, "metadata_profile = ", `unknown_cimd_option = "${marker}"`),
        },
      ];
      for (const entry of invalidConfigs) {
        const result = await runCheck(entry.toml, mcpProfile.keys.secret);
        expect(result.status, `${entry.label}: ${result.output}`).not.toBe(0);
        expect(result.output).not.toContain(mcpProfile.keys.secret);
        expect(result.output).not.toContain(marker);
      }
      const validToml = mcpToml;
      expect(validToml).toContain("[auth.mcp]");
      expect(validToml).toContain("[auth.cimd]");
      expect(validToml).toContain('path = "/mcp"');
      const validResult = await runCheck(validToml, mcpProfile.keys.secret);
      expect(validResult.status, validResult.output).toBe(0);
      expect(validResult.output).not.toContain(mcpProfile.keys.secret);
      expect(validResult.output).not.toContain(marker);
    });
  },
  { timeout: 900_000 },
);

it(
  "mcp refresh reuse override and pairwise registration checks",
  async () => {
    await runPair(mcpReuseProfile, async (s) => {
      const origin = s.profile.origin;
      const resource = `${origin}/mcp`;
      const redirectUri = "https://client.example.test/callback";
      const clientId = cimdPeer.documentUrl("/reuse-override.json");
      cimdPeer.setDocument("/reuse-override.json", {
        json: cimdDocument(clientId, redirectUri, { client_name: "Reuse Override Client" }),
      });
      const user = await signUp(s.a, origin, "reuse-override");
      const verifier = randomBytes(32).toString("base64url");
      const auth = await authorizeCode(s, {
        side: s.a,
        consentSide: s.b,
        clientId,
        redirectUri,
        cookie: user.cookie,
        verifier,
        scope: "openid offline_access mcp:read",
        state: "reuse-override",
        resources: [resource],
      });
      const exchange = await exchangeToken(
        s.a,
        {
          grant_type: "authorization_code",
          client_id: clientId,
          code: auth.code,
          redirect_uri: redirectUri,
          code_verifier: verifier,
        },
        [resource],
      );
      expect(exchange.status, await exchange.clone().text()).toBe(200);
      const initial = (await exchange.json()) as { refresh_token: string };
      const refreshForm = {
        grant_type: "refresh_token",
        client_id: clientId,
        refresh_token: initial.refresh_token,
        scope: "openid offline_access mcp:read",
      };
      const first = await exchangeToken(s.a, refreshForm, [resource]);
      expect(first.status, await first.clone().text()).toBe(200);
      const firstTokens = (await first.json()) as {
        access_token: string;
        refresh_token: string;
      };
      const ttlRows = await s.db.query(
        'SELECT EXTRACT(EPOCH FROM ("rotationReplayExpiresAt"::timestamptz - "rotatedAt"::timestamptz)) AS ttl FROM "oauthRefreshToken" WHERE "clientId" = $1 AND "rotatedAt" IS NOT NULL ORDER BY "rotatedAt" DESC LIMIT 1',
        [clientId],
      );
      const ttl = Number(ttlRows.rows[0]!.ttl);
      expect(ttl).toBeGreaterThanOrEqual(4.5);
      expect(ttl).toBeLessThanOrEqual(5.5);
      const replay = await exchangeToken(s.b, refreshForm, [resource]);
      expect(replay.status, await replay.clone().text()).toBe(200);
      const replayed = (await replay.json()) as typeof firstTokens;
      expect(replayed.access_token).toBe(firstTokens.access_token);
      expect(replayed.refresh_token).toBe(firstTokens.refresh_token);
    });

    await runPair(mcpPairwiseProfile, async (s) => {
      const origin = s.profile.origin;
      const redirectUri = "https://client.example.test/callback";
      const clientId = cimdPeer.documentUrl("/pairwise.json");
      const user = await signUp(s.b, origin, "pairwise");
      cimdPeer.setDocument("/pairwise.json", {
        json: cimdDocument(clientId, redirectUri, {
          subject_type: "pairwise",
          redirect_uris: ["app://rp.example.test/callback"],
        }),
      });
      const customHost = await requestAuthorize(s.a, user.cookie, {
        client_id: clientId,
        redirect_uri: "app://rp.example.test/callback",
        state: "pairwise-custom-host",
      });
      const customHostText = await customHost.clone().text();
      expect(customHost.status, customHostText).toBe(400);
      expect(customHostText).toContain(
        "pairwise clients cannot use custom-scheme redirect URIs that include a host",
      );
      cimdPeer.setDocument("/pairwise.json", {
        json: cimdDocument(clientId, redirectUri, {
          subject_type: "pairwise",
          redirect_uris: [
            "https://a.example.test/callback",
            "https://b.example.test/callback",
          ],
        }),
      });
      const multiHost = await requestAuthorize(s.b, user.cookie, {
        client_id: clientId,
        redirect_uri: "https://a.example.test/callback",
        state: "pairwise-multi-host",
      });
      const multiHostText = await multiHost.clone().text();
      expect(multiHost.status, multiHostText).toBe(400);
      expect(multiHostText).toContain(
        "different hosts require a sector_identifier_uri",
      );
      cimdPeer.setDocument("/pairwise.json", {
        json: cimdDocument(clientId, redirectUri, {
          subject_type: "pairwise",
        }),
      });
      const valid = await requestAuthorize(s.a, user.cookie, {
        client_id: clientId,
        redirect_uri: redirectUri,
        state: "pairwise-valid",
      });
      expect([200, 302], await valid.clone().text()).toContain(valid.status);
      const rows = await s.db.query(
        'SELECT "subjectType", "clientDiscoveryId" FROM "oauthClient" WHERE "clientId" = $1',
        [clientId],
      );
      expect(rows.rows[0]).toMatchObject({
        subjectType: "pairwise",
        clientDiscoveryId: "cimd",
      });
    });
  },
  { timeout: 900_000 },
);

it(
  "mcp LRU cache bounds fetch rate limits and concurrency limits",
  async () => {
    await runPair(mcpCacheSmallProfile, async (s) => {
      const origin = s.profile.origin;
      const redirectUri = "https://client.example.test/callback";
      const user = await signUp(s.a, origin, "lru");
      const ids = ["a", "b", "c"].map((name) => {
        const id = cimdPeer.documentUrl(`/lru-${name}.json`);
        cimdPeer.setDocument(`/lru-${name}.json`, {
          json: cimdDocument(id, redirectUri, { client_name: `LRU ${name.toUpperCase()}` }),
        });
        return { name, id, path: `/lru-${name}.json` };
      });
      const [a, b, c] = ids as [
        (typeof ids)[number],
        (typeof ids)[number],
        (typeof ids)[number],
      ];
      const authorize = (entry: (typeof ids)[number], state: string) =>
        requestAuthorize(s.a, user.cookie, {
          client_id: entry.id,
          redirect_uri: redirectUri,
          state,
        });
      const count = (path: string) =>
        cimdPeer.requests.filter((request) => request.path === path).length;
      cimdPeer.clearRequests();
      for (const [entry, state] of [
        [a, "lru-a-1"],
        [b, "lru-b-1"],
        [a, "lru-a-2"],
        [c, "lru-c-1"],
        [a, "lru-a-3"],
        [b, "lru-b-2"],
      ] as const) {
        const response = await authorize(entry, state);
        expect([200, 302], `${state}: ${await response.clone().text()}`).toContain(
          response.status,
        );
      }
      expect(count(a.path), "a requests").toBe(1);
      expect(count(b.path), "b requests").toBe(2);
      expect(count(c.path), "c requests").toBe(1);
    });

    await runPair(mcpRateOriginProfile, async (s) => {
      const origin = s.profile.origin;
      const redirectUri = "https://client.example.test/callback";
      const user = await signUp(s.a, origin, "rate-origin");
      const firstId = cimdPeer.documentUrl("/rate-origin-a.json");
      const secondId = cimdPeer.documentUrl("/rate-origin-b.json");
      cimdPeer.setDocument("/rate-origin-a.json", {
        json: cimdDocument(firstId, redirectUri),
      });
      cimdPeer.setDocument("/rate-origin-b.json", {
        json: cimdDocument(secondId, redirectUri),
      });
      const first = await requestAuthorize(s.a, user.cookie, {
        client_id: firstId,
        redirect_uri: redirectUri,
        state: "rate-origin-1",
      });
      expect([200, 302], await first.clone().text()).toContain(first.status);
      const second = await requestAuthorize(s.a, user.cookie, {
        client_id: secondId,
        redirect_uri: redirectUri,
        state: "rate-origin-2",
      });
      const secondText = await second.clone().text();
      expect(second.status, secondText).toBe(429);
      expect(secondText).toContain("rate limit exceeded for client origin");
    });

    await runPair(mcpRateGlobalProfile, async (s) => {
      const origin = s.profile.origin;
      const redirectUri = "https://client.example.test/callback";
      const user = await signUp(s.a, origin, "rate-global");
      const firstId = cimdPeer.documentUrl("/rate-global-a.json");
      const secondId = cimdPeer.documentUrl("/rate-global-b.json");
      cimdPeer.setDocument("/rate-global-a.json", {
        json: cimdDocument(firstId, redirectUri),
      });
      cimdPeer.setDocument("/rate-global-b.json", {
        json: cimdDocument(secondId, redirectUri),
      });
      const first = await requestAuthorize(s.a, user.cookie, {
        client_id: firstId,
        redirect_uri: redirectUri,
        state: "rate-global-1",
      });
      expect([200, 302], await first.clone().text()).toContain(first.status);
      const second = await requestAuthorize(s.a, user.cookie, {
        client_id: secondId,
        redirect_uri: redirectUri,
        state: "rate-global-2",
      });
      const secondText = await second.clone().text();
      expect(second.status, secondText).toBe(429);
      expect(secondText).toContain("global metadata fetch rate limit exceeded");
    });

    await runPair(mcpConcurrencyProfile, async (s) => {
      const origin = s.profile.origin;
      const redirectUri = "https://client.example.test/callback";
      const user = await signUp(s.a, origin, "concurrency");
      const firstId = cimdPeer.documentUrl("/concurrency-a.json");
      const secondId = cimdPeer.documentUrl("/concurrency-b.json");
      const thirdId = cimdPeer.documentUrl("/concurrency-c.json");
      for (const [path, id] of [
        ["/concurrency-a.json", firstId],
        ["/concurrency-b.json", secondId],
        ["/concurrency-c.json", thirdId],
      ] as const) {
        cimdPeer.setDocument(path, {
          json: cimdDocument(id, redirectUri),
          delayMs: 600,
        });
      }
      const target =
        s.pairing.a === "upstream"
          ? s.a
          : s.pairing.b === "upstream"
            ? s.b
            : s.a;
      const firstPromise = requestAuthorize(target, user.cookie, {
        client_id: firstId,
        redirect_uri: redirectUri,
        state: "concurrency-1",
      });
      await new Promise((resolve) => setTimeout(resolve, 120));
      const secondPromise = requestAuthorize(target, user.cookie, {
        client_id: secondId,
        redirect_uri: redirectUri,
        state: "concurrency-2",
      });
      const [first, second] = await Promise.all([firstPromise, secondPromise]);
      const statuses = [first.status, second.status];
      const sequentialBlood =
        s.pairing.a === "blood" &&
        s.pairing.b === "blood" &&
        s.pairing.bloodMode === "embedded";
      if (sequentialBlood) {
        // The embedded IPC probe host handles blocking HTTP requests
        // sequentially; standalone Blood runs http.WorkerPool concurrently
        // and enforces the live 429 concurrency limit just like upstream.
        expect(
          statuses.filter((status) => status === 200 || status === 302),
        ).toHaveLength(2);
      } else {
        expect(statuses.filter((status) => status === 429)).toHaveLength(1);
        expect(
          statuses.filter((status) => status === 200 || status === 302),
        ).toHaveLength(1);
        const limited = first.status === 429 ? first : second;
        expect(await limited.clone().text()).toContain("concurrency limit exceeded");
      }
      const third = await requestAuthorize(target, user.cookie, {
        client_id: thirdId,
        redirect_uri: redirectUri,
        state: "concurrency-3",
      });
      expect([200, 302], await third.clone().text()).toContain(third.status);
    });

    await runPair(mcpMinIntervalShortProfile, async (s) => {
      const origin = s.profile.origin;
      const redirectUri = "https://client.example.test/callback";
      const user = await signUp(s.a, origin, "pacing-reset");
      const clientId = cimdPeer.documentUrl("/pacing-reset.json");
      cimdPeer.setDocument("/pacing-reset.json", {
        status: 500,
        json: { error: "unavailable" },
      });
      const authorize = (state: string) =>
        requestAuthorize(s.a, user.cookie, {
          client_id: clientId,
          redirect_uri: redirectUri,
          state,
        });
      const firstFailure = await authorize("pacing-fail-1");
      expect(firstFailure.status, await firstFailure.clone().text()).toBe(400);
      const paced = await authorize("pacing-fail-2");
      const pacedText = await paced.clone().text();
      expect(paced.status, pacedText).toBe(429);
      expect(pacedText).toContain("minimum interval");
      await new Promise((resolve) => setTimeout(resolve, 1150));
      cimdPeer.setDocument("/pacing-reset.json", {
        json: cimdDocument(clientId, redirectUri, { client_name: "Pacing Reset Client" }),
      });
      const success = await authorize("pacing-success");
      expect([200, 302], await success.clone().text()).toContain(success.status);
      cimdPeer.setDocument("/pacing-reset.json", {
        status: 500,
        json: { error: "unavailable" },
      });
      const afterSuccessFailure = await authorize("pacing-after-success");
      const afterSuccessFailureText = await afterSuccessFailure.clone().text();
      expect(afterSuccessFailure.status, afterSuccessFailureText).toBe(400);
      expect(afterSuccessFailureText).not.toContain("minimum interval");
      const afterSuccessPaced = await authorize("pacing-after-success-2");
      const afterSuccessPacedText = await afterSuccessPaced.clone().text();
      expect(afterSuccessPaced.status, afterSuccessPacedText).toBe(429);
      expect(afterSuccessPacedText).toContain("minimum interval");
    });
  },
  { timeout: 900_000 },
);
