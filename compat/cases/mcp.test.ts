import { spawnSync } from "node:child_process";
import { appendFileSync, readFileSync, writeFileSync } from "node:fs";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { createHash, randomBytes } from "node:crypto";
import { expect, it, afterAll } from "vitest";
import { renderBloodHostConfig } from "../harness/blood.js";
import { startCimdPeer } from "../harness/cimd-peer.js";
import { runPair, scenario, type Side } from "../harness/pair.js";
import { parseMcpConfig, parseCimdConfig } from "../harness/profile.js";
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
  MCP_TRUST_ROOTS_ENV,
} from "../profiles/mcp.js";

const cimdPeer = await startCimdPeer();
process.env[MCP_TRUST_ROOTS_ENV] = cimdPeer.caPath;
const hostsPath = "/etc/hosts";
const hostsLine = `127.0.0.1 ${cimdPeer.hostname}`;
appendFileSync(hostsPath, `\n${hostsLine}\n`);
afterAll(async () => {
  try {
    const contents = readFileSync(hostsPath, "utf8");
    writeFileSync(
      hostsPath,
      contents
        .split("\n")
        .filter((line) => line.trim() !== hostsLine)
        .join("\n"),
      "utf8",
    );
  } catch {
    // Ignore hosts cleanup failures.
  }
  await cimdPeer.close();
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

  // Race a conflicting source against metadata refresh: persisted source stays.
  const beforeRows = await s.db.query(
    'SELECT "clientDiscoveryId" FROM "oauthClient" WHERE "clientId" = $1',
    [clientId],
  );
  expect(beforeRows.rows).toHaveLength(1);
  const before = beforeRows.rows[0]!.clientDiscoveryId;
  expect(before).toBe("cimd");
  cimdPeer.setDocument("/client.json", {
    json: cimdDocument(clientId, redirectUri, { client_name: "Refreshed MCP Client" }),
    delayMs: 250,
  });
  const refreshPromise = s.a.request(
    `/oauth2/authorize?${new URLSearchParams({
      client_id: clientId,
      redirect_uri: redirectUri,
      response_type: "code",
      scope: "openid mcp:read",
      state: "refresh-race",
      code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
      code_challenge_method: "S256",
    })}`,
    { method: "GET", credentials: "omit", headers: { cookie: user.cookie, accept: "application/json" } },
  );
  await new Promise((resolve) => setTimeout(resolve, 60));
  await s.db.query(
    'INSERT INTO "oauthClient" ("id", "clientId", "clientDiscoveryId", "disabled", "redirectUris", "grantTypes", "createdAt", "updatedAt") VALUES ($1, $2, $3, false, $4, $5, now(), now()) ON CONFLICT ("clientId") DO NOTHING',
    [
      `conflict-${randomBytes(8).toString("hex")}`,
      clientId,
      "other-source",
      JSON.stringify([redirectUri]),
      JSON.stringify(["authorization_code"]),
    ],
  );
  await refreshPromise;
  const afterRows = await s.db.query(
    'SELECT "clientDiscoveryId", "name" FROM "oauthClient" WHERE "clientId" = $1',
    [clientId],
  );
  const after = afterRows.rows[0]!.clientDiscoveryId;
  expect(after).toEqual(before);
  expect(afterRows.rows[0]!.name).toBe("Refreshed MCP Client");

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
      operations: Array<{ id: string; visibility?: string }>;
    };
    expect(summary.features).toContain("mcp");
    expect(summary.features).toContain("cimd");
    const mcpOp = summary.operations.find((op) => op.id === "mcpRequest");
    expect(mcpOp).toBeDefined();
    expect(summary.operations.some((op) => op.id === "cimdResolveClient")).toBe(true);
    expect(summary.operations.some((op) => op.id === "cimdValidateMetadata")).toBe(true);
  }

});

it(
  "mcp cache fetch policy allowed origins and cross-origin JWKS policy",
  { timeout: 900_000 },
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
);

it(
  "mcp mapped serial configured schema and CLI parity",
  { timeout: 900_000 },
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
);

it(
  "mcp disabled sibling absence and config TOML profile validation",
  { timeout: 900_000 },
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
      const mcpToml = renderBloodHostConfig(mcpProfile);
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
          toml: replaceLine(mcpToml, "allow_cross_origin_jwks = ", "allow_cross_origin_jwks = true"),
        },
        {
          label: "cimd client store disabled",
          toml: replaceLine(mcpToml, "client_store_enabled = ", "client_store_enabled = false"),
        },
        {
          label: "cimd unknown key",
          toml: mcpToml.replace("enabled = true\nresource = ", `unknown_cimd_option = "${marker}"\nenabled = true\nresource = `),
        },
      ];
      for (const entry of invalidConfigs) {
        const result = await runCheck(entry.toml, mcpProfile.keys.secret);
        expect(result.status, `${entry.label}: ${result.output}`).not.toBe(0);
        expect(result.output).not.toContain(mcpProfile.keys.secret);
        expect(result.output).not.toContain(marker);
      }
      const validToml = renderBloodHostConfig(mcpProfile);
      expect(validToml).not.toContain(marker);
    });
  },
);
