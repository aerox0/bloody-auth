import { createHash, randomBytes } from "node:crypto";
import { spawnSync } from "node:child_process";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import * as jose from "jose";
import { expect, it } from "bun:test";
import { renderBloodHostConfig } from "../harness/blood.js";
import { referenceProfile } from "../harness/profile.js";
import { seedAuthenticatedUserForSide } from "../harness/fast-seed.js";
import { runPair, scenario, type Side } from "../harness/pair.js";
import { ensureSchemaTool } from "../harness/probes.js";
import {
  oauthResourceConfiguredProfile,
  oauthResourceDeviceProfile,
  oauthResourceDisableJwtProfile,
  oauthResourceDisabledProfile,
  oauthResourceMappedProfile,
  oauthResourcePinsProfile,
  oauthResourcePrivilegesProfile,
  oauthResourceProfile,
  oauthResourceRefreshReuseProfile,
  oauthResourceRootSlashProfile,
  oauthResourceSeededProfile,
  oauthResourceSeedMergeProfile,
  oauthResourceSeedOverwriteProfile,
  oauthResourceSerialProfile,
} from "../profiles/oauth_resource.js";

type DirectEnvelope = {
  ok: boolean;
  status: number;
  value?: any;
  code?: string;
  message?: string;
  headers?: Array<[string, string]>;
};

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
  emailOverride?: string,
  extra: Record<string, unknown> = {},
): Promise<{ id: string; email: string; password: string; cookie: string }> {
  const email = emailOverride ?? uniqueEmail(label);
  if (Object.keys(extra).length === 0) {
    const seeded = await seedAuthenticatedUserForSide(side, {
      label,
      name: `Resource ${label}`,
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
  }
  const password = syntheticPassword();
  const response = await postJson(side, origin, "/sign-up/email", {
    name: `Resource ${label}`,
    email,
    password,
    ...extra,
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

async function direct(
  side: Side,
  operation: string,
  input: object,
): Promise<DirectEnvelope> {
  return (await side.direct(operation, input)) as DirectEnvelope;
}

async function adminCreateResource(
  side: Side,
  cookie: string | undefined,
  body: object,
): Promise<DirectEnvelope> {
  const input: Record<string, unknown> = { body };
  if (cookie !== undefined) input.cookie = cookie;
  return await direct(side, "oauthProvider.direct.adminCreateOAuthResource", input);
}

async function adminLink(
  side: Side,
  cookie: string | undefined,
  identifier: string,
  clientId: string,
): Promise<DirectEnvelope> {
  const input: Record<string, unknown> = {
    params: { identifier, client_id: clientId },
  };
  if (cookie !== undefined) input.cookie = cookie;
  return await direct(side, "oauthProvider.direct.adminLinkClientResource", input);
}

async function adminUnlink(
  side: Side,
  cookie: string | undefined,
  identifier: string,
  clientId: string,
): Promise<DirectEnvelope> {
  const input: Record<string, unknown> = {
    params: { identifier, client_id: clientId },
  };
  if (cookie !== undefined) input.cookie = cookie;
  return await direct(
    side,
    "oauthProvider.direct.adminUnlinkClientResource",
    input,
  );
}

async function adminCreateClient(
  side: Side,
  cookie: string | undefined,
  body: object,
): Promise<DirectEnvelope> {
  const input: Record<string, unknown> = { body };
  if (cookie !== undefined) input.cookie = cookie;
  return await direct(side, "oauthProvider.direct.adminCreateOAuthClient", input);
}

async function submitResource(
  s: Parameters<Parameters<typeof scenario>[1]>[0],
  side: Side,
  input: {
    resource: string;
    scopes?: string[];
    method?: string;
    url?: string;
    headers?: Record<string, string>;
    remoteVerify?: Record<string, unknown>;
    dpopSigningAlgorithms?: string[];
  },
): Promise<Response> {
  const origin = s.profile.origin;
  const base = `${origin}/api/auth`;
  const result = (await side.direct("oauthResource.handler", {
    resource: input.resource,
    scopes: input.scopes ?? [],
    method: input.method ?? "GET",
    url: input.url ?? `${input.resource}/resource`,
    headers: input.headers ?? {},
    issuer: base,
    jwksUrl: `${base}/jwks?__bloody_test_peer=a`,
    ...(input.remoteVerify !== undefined
      ? { remoteVerify: input.remoteVerify }
      : {}),
    ...(input.dpopSigningAlgorithms !== undefined
      ? { dpopSigningAlgorithms: input.dpopSigningAlgorithms }
      : {}),
  })) as {
    status: number;
    body: string;
    headers: Array<[string, string]>;
  };
  const headers = new Headers();
  for (const [name, value] of result.headers) headers.append(name, value);
  return new Response(result.body, { status: result.status, headers });
}

async function fetchMetadata(
  side: Side,
  resource: string,
): Promise<{ status: number; body: any; headers: Record<string, string> }> {
  const result = (await side.direct("oauthResource.metadata", {
    resource,
  })) as {
    status: number;
    body: string;
    headers: Array<[string, string]>;
  };
  const headers: Record<string, string> = {};
  for (const [name, value] of result.headers) headers[name.toLowerCase()] = value;
  return {
    status: result.status,
    body: result.body ? JSON.parse(result.body) : null,
    headers,
  };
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
    resources?: string[];
  },
): Promise<{ code: string | undefined; redirectUrl: URL }> {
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
  const authorize = await s.a.request(`/oauth2/authorize?${query}`, {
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
  if (consentUrl.pathname !== "/consent") {
    const directCode = consentUrl.searchParams.get("code") ?? undefined;
    return { code: directCode, redirectUrl: consentUrl };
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
  const code = callback.searchParams.get("code") ?? undefined;
  if (code !== undefined) expect(code.length).toBeGreaterThan(0);
  return { code, redirectUrl: callback };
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

async function introspect(
  side: Side,
  body: Record<string, string>,
): Promise<{ status: number; body: any }> {
  const response = await postForm(side, "/oauth2/introspect", body);
  const text = await response.text();
  return { status: response.status, body: text ? JSON.parse(text) : null };
}

function audienceValues(aud: unknown): string[] {
  if (Array.isArray(aud)) return aud as string[];
  if (typeof aud === "string") return [aud];
  return [];
}

async function dpopProof(
  privateKey: CryptoKey,
  publicJwk: jose.JWK,
  method: string,
  url: string,
  accessToken?: string,
  jti?: string,
): Promise<string> {
  const payload: Record<string, unknown> = {
    jti: jti ?? randomBytes(12).toString("hex"),
    htm: method,
    htu: url,
    iat: Math.floor(Date.now() / 1000),
  };
  if (accessToken !== undefined) {
    const digest = createHash("sha256").update(accessToken).digest("base64url");
    payload.ath = digest;
  }
  return await new jose.SignJWT(payload)
    .setProtectedHeader({ typ: "dpop+jwt", alg: "ES256", jwk: publicJwk })
    .sign(privateKey);
}

async function createDpopKeyPair() {
  const { privateKey, publicKey } = await jose.generateKeyPair("ES256", {
    extractable: true,
  });
  const publicJwk = await jose.exportJWK(publicKey);
  return { privateKey, publicJwk };
}

scenario("oauth_resource", async (s) => {
  const origin = s.profile.origin;
  const base = `${origin}/api/auth`;
  const user = await signUp(s.b, origin, "one-audience");
  const resourceA = "https://api-a.example.test";
  const resourceB = "https://api-b.example.test";

  // Required `one audience` scenario: direct resource CRUD/link only; HTTP
  // admin resource requests never mount.
  const createdA = await adminCreateResource(s.a, user.cookie, {
    identifier: resourceA,
    name: "Resource A",
  });
  expect(createdA, JSON.stringify(createdA)).toMatchObject({
    ok: true,
    status: 200,
  });
  expect(createdA.value).toMatchObject({
    identifier: resourceA,
    name: "Resource A",
    disabled: false,
    policyVersion: 1,
  });
  const createdB = await adminCreateResource(s.b, user.cookie, {
    identifier: resourceB,
    name: "Resource B",
  });
  expect(createdB).toMatchObject({ ok: true, status: 200 });
  expect(createdB.value.identifier).toBe(resourceB);

  const clientResult = await adminCreateClient(s.a, user.cookie, {
    client_name: "One Audience Client",
    grant_types: ["client_credentials"],
    client_credentials_scopes: ["read:data", "write:data"],
    token_endpoint_auth_method: "client_secret_post",
  });
  expect(clientResult, JSON.stringify(clientResult)).toMatchObject({
    ok: true,
    status: 201,
  });
  const client = clientResult.value as {
    client_id: string;
    client_secret: string;
  };
  expect(client.client_id).toBeTruthy();
  expect(client.client_secret).toBeTruthy();

  const linked = await adminLink(
    s.b,
    user.cookie,
    resourceA,
    client.client_id,
  );
  expect(linked, JSON.stringify(linked)).toMatchObject({
    ok: true,
    status: 200,
    value: { linked: true },
  });

  for (const [side, method, path] of [
    [s.a, "GET", "/admin/oauth2/resources"],
    [s.b, "POST", "/admin/oauth2/resources"],
    [s.a, "PATCH", "/admin/oauth2/resources"],
    [s.b, "DELETE", "/admin/oauth2/resources"],
    [s.a, "PUT", "/admin/oauth2/resources"],
  ] as const) {
    const response = await side.request(path, {
      method,
      credentials: "omit",
      headers: { "content-type": "application/json" },
      ...(method === "POST" || method === "PATCH"
        ? { body: JSON.stringify({ identifier: resourceA, name: "HTTP" }) }
        : {}),
    });
    const responseText = await response.clone().text();
    expect(
      [404, 401, 405].includes(response.status),
      `${method} ${path} -> ${response.status}: ${responseText}`,
    ).toBe(true);
  }

  const tokenResponse = await postForm(s.a, "/oauth2/token", {
    grant_type: "client_credentials",
    client_id: client.client_id,
    client_secret: client.client_secret,
    scope: "read:data",
    resource: resourceA,
  });
  expect(tokenResponse.status, await tokenResponse.clone().text()).toBe(200);
  const tokenBody = (await tokenResponse.json()) as {
    access_token: string;
    token_type: string;
    scope: string;
    expires_in: number;
  };
  expect(tokenBody.token_type).toBe("Bearer");
  expect(tokenBody.scope).toBe("read:data");
  const claims = jose.decodeJwt(tokenBody.access_token);
  expect(audienceValues(claims.aud)).toContain(resourceA);
  expect(audienceValues(claims.aud)).not.toContain(resourceB);
  expect(claims.scope).toBe("read:data");
  expect(claims.iss).toBe(base);
  expect(claims.client_id).toBe(client.client_id);

  const allowed = await submitResource(s, s.b, {
    resource: resourceA,
    scopes: ["read:data"],
    url: `${resourceA}/allowed`,
    headers: { authorization: `Bearer ${tokenBody.access_token}` },
  });
  const other = await submitResource(s, s.a, {
    resource: resourceB,
    scopes: ["read:data"],
    url: `${resourceB}/other`,
    headers: { authorization: `Bearer ${tokenBody.access_token}` },
  });
  const limited = await submitResource(s, s.b, {
    resource: resourceA,
    scopes: ["write:data"],
    url: `${resourceA}/limited`,
    headers: { authorization: `Bearer ${tokenBody.access_token}` },
  });
  expect([allowed.status, other.status, limited.status]).toEqual([200, 401, 403]);
  expect(limited.headers.get("www-authenticate")).toContain("insufficient_scope");
  expect(await allowed.json()).toMatchObject({
    sub: client.client_id,
    client_id: client.client_id,
    scope: "read:data",
  });
  const otherChallenge = other.headers.get("www-authenticate") ?? "";
  expect(otherChallenge).toContain('error="invalid_token"');
  expect(otherChallenge).toContain(
    `resource_metadata="${resourceB}/.well-known/oauth-protected-resource"`,
  );
  const limitedChallenge = limited.headers.get("www-authenticate") ?? "";
  expect(limitedChallenge).toContain('scope="write:data"');
  expect(limitedChallenge).toContain(
    `resource_metadata="${resourceA}/.well-known/oauth-protected-resource"`,
  );
  expect(limitedChallenge).toContain(
    'error_description="access token is missing required scope: write:data"',
  );
  const limitedBody = (await limited.clone().json()) as Record<string, unknown>;
  expect(limitedBody).toMatchObject({
    error: "insufficient_scope",
    error_description: "access token is missing required scope: write:data",
  });
  expect(limitedBody).not.toHaveProperty("scope");
  expect(limited.headers.get("access-control-expose-headers")).toBe(
    "WWW-Authenticate",
  );

  // Metadata discovery and RFC 9728 challenge shapes.
  const metaA = await fetchMetadata(s.a, resourceA);
  expect(metaA.status).toBe(200);
  expect(metaA.body).toMatchObject({
    resource: resourceA,
    authorization_servers: [base],
  });
  expect(metaA.body.bearer_methods_supported).toBeUndefined();
  expect(metaA.body.dpop_signing_alg_values_supported).toContain("EdDSA");
  expect(metaA.headers["cache-control"]).toContain("max-age=15");

  const resourceC = "https://api-c.example.test/mcp";
  const createdC = await adminCreateResource(s.a, user.cookie, {
    identifier: resourceC,
    name: "Resource C",
    allowedScopes: ["read:data"],
    dpopBoundAccessTokensRequired: true,
    customClaims: { department: "platform", client_id: "override" },
    metadata: { resource_name: "C API", custom_extension: "kept" },
  });
  expect(createdC).toMatchObject({ ok: true, status: 200 });
  expect(createdC.value).toMatchObject({
    allowedScopes: ["read:data"],
    dpopBoundAccessTokensRequired: true,
    customClaims: { department: "platform", client_id: "override" },
    metadata: { resource_name: "C API", custom_extension: "kept" },
  });
  const metaC = await fetchMetadata(s.b, resourceC);
  expect(metaC.status).toBe(200);
  expect(metaC.body).toMatchObject({
    resource: resourceC,
  });
  expect(metaC.body.dpop_signing_alg_values_supported).toContain("EdDSA");

  const parityResource = "https://api-meta-parity.example.test";
  const parityMeta = (await s.a.direct("oauthResource.metadata", {
    resource: parityResource,
    overrides: {
      resource: "https://ignored-override.example.test",
      resource_name: "Parity API",
      authorization_servers: [
        "https://as-one.example.test",
        "https://as-two.example.test",
      ],
      scopes_supported: ["read:data", "external:read"],
    },
    externalScopes: ["external:read"],
  })) as {
    status: number;
    body: string;
    headers: Array<[string, string]>;
  };
  expect(parityMeta.status).toBe(200);
  expect(JSON.parse(parityMeta.body)).toMatchObject({
    resource: parityResource,
    resource_name: "Parity API",
    authorization_servers: [
      "https://as-one.example.test",
      "https://as-two.example.test",
    ],
    scopes_supported: ["read:data", "external:read"],
  });
  expect((parityMeta.body.match(/"resource"/g) ?? []).length).toBe(1);
  const openidMeta = (await s.b.direct("oauthResource.metadata", {
    resource: parityResource,
    overrides: { scopes_supported: ["openid"] },
  })) as { status: number; body: string };
  expect(openidMeta.status).toBe(400);
  expect(JSON.parse(openidMeta.body)).toMatchObject({
    error: "invalid_request",
    error_description: "Only the Auth Server should utilize the openid scope",
  });
  const unsupportedMeta = (await s.a.direct("oauthResource.metadata", {
    resource: parityResource,
    overrides: { scopes_supported: ["not:configured"] },
  })) as { status: number; body: string };
  expect(unsupportedMeta.status).toBe(400);
  expect(JSON.parse(unsupportedMeta.body).error_description).toContain(
    "Unsupported scope not:configured",
  );
  const externalSingleServer = (await s.b.direct("oauthResource.metadata", {
    resource: parityResource,
    overrides: { scopes_supported: ["read:data"] },
    externalScopes: ["read:data"],
  })) as { status: number; body: string };
  expect(externalSingleServer.status).toBe(400);
  expect(JSON.parse(externalSingleServer.body).error_description).toBe(
    "external scopes should not be provided with one authorization server",
  );

  const missingCredentials = await submitResource(s, s.a, {
    resource: resourceA,
    scopes: ["read:data"],
    url: `${resourceA}/allowed`,
  });
  expect(missingCredentials.status).toBe(401);
  expect(missingCredentials.headers.get("www-authenticate")).toBe(
    `Bearer resource_metadata="${resourceA}/.well-known/oauth-protected-resource"`,
  );
  const missingBody = (await missingCredentials.json()) as Record<string, unknown>;
  expect(missingBody).toHaveProperty("message");
  expect(missingBody).not.toHaveProperty("error");

  const invalidToken = await submitResource(s, s.b, {
    resource: resourceA,
    scopes: ["read:data"],
    url: `${resourceA}/allowed`,
    headers: { authorization: "Bearer not-a-token" },
  });
  expect(invalidToken.status).toBe(401);
  expect(invalidToken.headers.get("www-authenticate")).toContain(
    'error="invalid_token"',
  );
  expect(invalidToken.headers.get("www-authenticate")).toContain(
    'error_description="',
  );
  expect(invalidToken.headers.get("www-authenticate")).toContain(
    `resource_metadata="${resourceA}/.well-known/oauth-protected-resource"`,
  );

  const unknownScheme = await submitResource(s, s.a, {
    resource: resourceA,
    scopes: ["read:data"],
    url: `${resourceA}/allowed`,
    headers: { authorization: "Basic dXNlcjpwYXNz" },
  });
  expect(unknownScheme.status).toBe(401);
  expect(unknownScheme.headers.get("www-authenticate")).toContain(
    'error="invalid_token"',
  );
  expect(unknownScheme.headers.get("www-authenticate")).toContain(
    "authorization scheme must be Bearer or DPoP",
  );

  const resourceQuery = "https://api-d.example.test/mcp/tools?tenant=a";
  expect(
    (
      await adminCreateResource(s.a, user.cookie, {
        identifier: resourceQuery,
      })
    ).ok,
  ).toBe(true);
  const queryChallenge = await submitResource(s, s.b, {
    resource: resourceQuery,
    scopes: [],
    url: "https://api-d.example.test/mcp/tools?tenant=a",
  });
  expect(queryChallenge.status).toBe(401);
  expect(queryChallenge.headers.get("www-authenticate")).toBe(
    'Bearer resource_metadata="https://api-d.example.test/.well-known/oauth-protected-resource/mcp/tools?tenant=a"',
  );

  // Authorization server metadata aliases remain available alongside
  // protected-resource metadata.
  for (const path of [
    "~/.well-known/oauth-authorization-server/api/auth",
    "~/api/auth/.well-known/oauth-authorization-server",
    "~/api/auth/.well-known/openid-configuration",
  ]) {
    const response = await s.a.request(path, {
      method: "GET",
      credentials: "omit",
    });
    expect(response.status, path).toBe(200);
    const metadata = (await response.json()) as Record<string, unknown>;
    expect(metadata.issuer).toBe(base);
    expect(metadata.authorization_endpoint).toBe(`${base}/oauth2/authorize`);
    expect(metadata.token_endpoint).toBe(`${base}/oauth2/token`);
  }

  // Blood host RFC 9728 protected-resource metadata endpoints and aliases.
  const bloodSide = s.pairing.a === "blood" ? s.a : s.pairing.b === "blood" ? s.b : null;
  if (bloodSide !== null) {
    const side = bloodSide;
    const rootResource = origin;
    const pathResource = `${origin}/protected-api`;
    const slashResource = `${origin}/protected-slash/`;
    const queryHostResource = `${origin}/protected-query?tenant=b`;
    const richResource = `${origin}/protected-rich`;
    expect(
      (await adminCreateResource(side, user.cookie, { identifier: rootResource }))
        .ok,
    ).toBe(true);
    expect(
      (await adminCreateResource(side, user.cookie, { identifier: pathResource }))
        .ok,
    ).toBe(true);
    expect(
      (await adminCreateResource(side, user.cookie, { identifier: slashResource }))
        .ok,
    ).toBe(true);
    expect(
      (
        await adminCreateResource(side, user.cookie, {
          identifier: queryHostResource,
        })
      ).ok,
    ).toBe(true);
    expect(
      (
        await adminCreateResource(side, user.cookie, {
          identifier: richResource,
          allowedScopes: ["read:data"],
          dpopBoundAccessTokensRequired: true,
          metadata: {
            resource_name: "Rich API",
            custom_extension: "kept",
            resource: "https://spoofed.example.test",
            authorization_servers: ["https://spoofed-as.example.test"],
            bearer_methods_supported: ["body"],
            dpop_signing_alg_values_supported: ["none"],
            scopes_supported: ["fake"],
            dpop_bound_access_tokens_required: false,
          },
        })
      ).ok,
    ).toBe(true);
    const richMeta = await side.request(
      "~/.well-known/oauth-protected-resource/protected-rich",
      { method: "GET", credentials: "omit" },
    );
    expect(richMeta.status).toBe(200);
    const richMetaText = await richMeta.clone().text();
    expect(JSON.parse(richMetaText)).toMatchObject({
      resource: richResource,
      resource_name: "Rich API",
      custom_extension: "kept",
      authorization_servers: [base],
      bearer_methods_supported: ["header"],
      dpop_bound_access_tokens_required: true,
      scopes_supported: ["read:data"],
    });
    expect(JSON.parse(richMetaText).dpop_signing_alg_values_supported).toContain(
      "EdDSA",
    );
    for (const key of [
      "resource",
      "authorization_servers",
      "bearer_methods_supported",
      "dpop_signing_alg_values_supported",
      "scopes_supported",
      "dpop_bound_access_tokens_required",
    ]) {
      expect(richMetaText.split(`"${key}"`).length - 1, key).toBe(1);
    }
    const rootMeta = await side.request("~/.well-known/oauth-protected-resource", {
      method: "GET",
      credentials: "omit",
    });
    expect(rootMeta.status).toBe(200);
    expect(rootMeta.headers.get("cache-control")).toContain("max-age=15");
    expect(await rootMeta.json()).toMatchObject({
      resource: rootResource,
      authorization_servers: [base],
      bearer_methods_supported: ["header"],
    });
    const pathMeta = await side.request(
      "~/.well-known/oauth-protected-resource/protected-api",
      { method: "GET", credentials: "omit" },
    );
    expect(pathMeta.status).toBe(200);
    expect(await pathMeta.json()).toMatchObject({
      resource: pathResource,
      authorization_servers: [base],
    });
    for (const [resource, advertisedPath] of [
      [rootResource, "/.well-known/oauth-protected-resource"],
      [pathResource, "/.well-known/oauth-protected-resource/protected-api"],
      [
        slashResource,
        "/.well-known/oauth-protected-resource/protected-slash",
      ],
      [
        queryHostResource,
        "/.well-known/oauth-protected-resource/protected-query?tenant=b",
      ],
    ] as const) {
      const challenge = await submitResource(s, side, {
        resource,
        scopes: [],
        url: `${origin}/metadata-check`,
      });
      expect(challenge.status, resource).toBe(401);
      expect(
        challenge.headers.get("www-authenticate"),
        resource,
      ).toContain(`resource_metadata="${origin}${advertisedPath}"`);
      const advertised = await side.request(`~${advertisedPath}`, {
        method: "GET",
        credentials: "omit",
      });
      expect(advertised.status, `${resource} ${advertisedPath}`).toBe(200);
      expect(await advertised.json(), resource).toMatchObject({ resource });
    }
    const headMeta = await side.request(
      "~/.well-known/oauth-protected-resource/protected-api",
      { method: "HEAD", credentials: "omit" },
    );
    expect(headMeta.status).toBe(200);
    expect(await headMeta.text()).toBe("");
    expect(headMeta.headers.get("cache-control")).toContain("max-age=15");
    const postMeta = await side.request(
      "~/.well-known/oauth-protected-resource/protected-api",
      { method: "POST", credentials: "omit" },
    );
    expect(postMeta.status).toBe(405);
    expect(postMeta.headers.get("allow")).toBe("GET, HEAD");
    const unknownMeta = await side.request(
      "~/.well-known/oauth-protected-resource/not-configured",
      { method: "GET", credentials: "omit" },
    );
    expect(unknownMeta.status).toBe(404);
    const update = await direct(
      side,
      "oauthProvider.direct.adminUpdateOAuthResource",
      {
        cookie: user.cookie,
        params: { identifier: pathResource },
        body: { disabled: true },
      },
    );
    expect(update).toMatchObject({ ok: true, status: 200 });
    const disabledMeta = await side.request(
      "~/.well-known/oauth-protected-resource/protected-api",
      { method: "GET", credentials: "omit" },
    );
    expect(disabledMeta.status).toBe(404);
  }

  // Resource CRUD, validation and client linkage lifecycle.
  for (const invalid of [
    "not-a-uri",
    "/relative",
    `${resourceA}#fragment`,
    "javascript:alert(1)",
    "data:text/plain,hello",
    "vbscript:msgbox(1)",
  ]) {
    const rejected = await adminCreateResource(s.a, user.cookie, {
      identifier: invalid,
    });
    expect(rejected, invalid).toMatchObject({ ok: false, status: 400 });
    expect(rejected.code).toBe("invalid_target");
  }
  const duplicate = await adminCreateResource(s.a, user.cookie, {
    identifier: resourceA,
  });
  expect(duplicate).toMatchObject({ ok: false, status: 400, code: "invalid_request" });
  expect(duplicate.message).toContain("already exists");
  const badAlg = await adminCreateResource(s.a, user.cookie, {
    identifier: "https://api-bad-alg.example.test",
    signingAlgorithm: "HS256",
  });
  expect(badAlg.ok).toBe(false);
  expect(badAlg.status).toBe(400);
  const missingSession = await adminCreateResource(s.a, undefined, {
    identifier: "https://api-no-session.example.test",
  });
  expect(missingSession).toMatchObject({ ok: false, status: 401 });

  const encodedGet = await direct(
    s.a,
    "oauthProvider.direct.adminGetOAuthResource",
    {
      cookie: user.cookie,
      params: { identifier: encodeURIComponent(resourceA) },
    },
  );
  expect(encodedGet, JSON.stringify(encodedGet)).toMatchObject({
    ok: true,
    status: 200,
  });
  expect(encodedGet.value).toMatchObject({
    identifier: resourceA,
    name: "Resource A",
  });
  const missingGet = await direct(
    s.b,
    "oauthProvider.direct.adminGetOAuthResource",
    {
      cookie: user.cookie,
      params: { identifier: encodeURIComponent("https://missing.example.test") },
    },
  );
  expect(missingGet).toMatchObject({
    ok: false,
    status: 404,
    code: "not_found",
  });
  const updatedB = await direct(
    s.a,
    "oauthProvider.direct.adminUpdateOAuthResource",
    {
      cookie: user.cookie,
      params: { identifier: encodeURIComponent(resourceB) },
      body: {
        name: "Resource B Updated",
        accessTokenTtl: 120,
        allowedScopes: ["read:data"],
      },
    },
  );
  expect(updatedB, JSON.stringify(updatedB)).toMatchObject({
    ok: true,
    status: 200,
  });
  expect(updatedB.value).toMatchObject({
    identifier: resourceB,
    name: "Resource B Updated",
    accessTokenTtl: 120,
    refreshTokenTtl: null,
    allowedScopes: ["read:data"],
  });
  const fetchedB = await direct(
    s.b,
    "oauthProvider.direct.adminGetOAuthResource",
    {
      cookie: user.cookie,
      params: { identifier: resourceB },
    },
  );
  expect(fetchedB.value.name).toBe("Resource B Updated");
  expect(fetchedB.value.allowedScopes).toEqual(["read:data"]);
  const missingUpdate = await direct(
    s.a,
    "oauthProvider.direct.adminUpdateOAuthResource",
    {
      cookie: user.cookie,
      params: { identifier: "https://missing-update.example.test" },
      body: { accessTokenTtl: 60 },
    },
  );
  expect(missingUpdate).toMatchObject({
    ok: false,
    status: 404,
    code: "not_found",
  });
  const badUpdate = await direct(
    s.a,
    "oauthProvider.direct.adminUpdateOAuthResource",
    {
      cookie: user.cookie,
      params: { identifier: resourceB },
      body: { signingAlgorithm: "HS256" },
    },
  );
  expect(badUpdate.ok).toBe(false);
  expect(badUpdate.status).toBe(400);
  const nullNameCreate = await adminCreateResource(s.a, user.cookie, {
    identifier: "https://api-null-name.example.test",
    name: null,
  });
  expect(nullNameCreate).toMatchObject({ ok: false, status: 400 });
  const nullNameUpdate = await direct(
    s.a,
    "oauthProvider.direct.adminUpdateOAuthResource",
    {
      cookie: user.cookie,
      params: { identifier: resourceB },
      body: { name: null },
    },
  );
  expect(nullNameUpdate).toMatchObject({ ok: false, status: 400 });

  const listed = await direct(
    s.a,
    "oauthProvider.direct.adminListOAuthResources",
    { cookie: user.cookie },
  );
  expect(listed, JSON.stringify(listed)).toMatchObject({ ok: true, status: 200 });
  const listedIds = (listed.value as Array<{ identifier: string }>).map(
    (row) => row.identifier,
  );
  expect(listedIds).toEqual(
    expect.arrayContaining([resourceA, resourceB, resourceC, resourceQuery]),
  );

  const linkUnknownResource = await adminLink(
    s.a,
    user.cookie,
    "https://missing-link.example.test",
    client.client_id,
  );
  expect(linkUnknownResource).toMatchObject({
    ok: false,
    status: 404,
    code: "not_found",
  });
  const linkUnknownClient = await adminLink(
    s.a,
    user.cookie,
    resourceA,
    "missing-client",
  );
  expect(linkUnknownClient).toMatchObject({
    ok: false,
    status: 404,
    code: "not_found",
  });
  const linkedAgain = await adminLink(s.a, user.cookie, resourceA, client.client_id);
  expect(linkedAgain).toMatchObject({
    ok: true,
    status: 200,
    value: { linked: true, alreadyLinked: true },
  });
  const unlinked = await adminUnlink(
    s.b,
    user.cookie,
    resourceA,
    client.client_id,
  );
  expect(unlinked).toMatchObject({
    ok: true,
    status: 200,
    value: { unlinked: true },
  });
  const unlinkedAgain = await adminUnlink(
    s.a,
    user.cookie,
    resourceA,
    client.client_id,
  );
  expect(unlinkedAgain).toMatchObject({ ok: true, status: 200 });

  const unassignedClientResult = await adminCreateClient(s.b, user.cookie, {
    client_name: "Unassigned Client",
    grant_types: ["client_credentials"],
    client_credentials_scopes: ["read:data"],
    token_endpoint_auth_method: "client_secret_post",
  });
  expect(unassignedClientResult).toMatchObject({ ok: true, status: 201 });
  const unassignedClient = unassignedClientResult.value as {
    client_id: string;
    client_secret: string;
  };
  const unassignedToken = await postForm(s.a, "/oauth2/token", {
    grant_type: "client_credentials",
    client_id: unassignedClient.client_id,
    client_secret: unassignedClient.client_secret,
    scope: "read:data",
    resource: resourceA,
  });
  expect(unassignedToken.status).toBe(400);
  const unassignedBody = (await unassignedToken.json()) as {
    error: string;
    error_description: string;
  };
  expect(unassignedBody.error).toBe("invalid_target");
  expect(unassignedBody.error_description).toBe(
    `client ${unassignedClient.client_id} is not linked to resource(s) ${resourceA}`,
  );
  const unknownResourceToken = await postForm(s.b, "/oauth2/token", {
    grant_type: "client_credentials",
    client_id: unassignedClient.client_id,
    client_secret: unassignedClient.client_secret,
    scope: "read:data",
    resource: "https://unknown.example.test",
  });
  expect(unknownResourceToken.status).toBe(400);
  expect(await unknownResourceToken.json()).toMatchObject({
    error: "invalid_target",
    error_description: "requested resource https://unknown.example.test is not configured",
  });
  await adminLink(s.a, user.cookie, resourceA, unassignedClient.client_id);

  // RFC 8707 authorization-code binding, refresh narrowing and resource policy.
  const redirectUri = "https://rp.example.test/callback";
  const resourceE = "https://api-e.example.test/data";
  expect(
    (
      await adminCreateResource(s.a, user.cookie, {
        identifier: resourceE,
        name: "Resource E",
        accessTokenTtl: 120,
        refreshTokenTtl: 300,
        allowedScopes: ["read:data"],
        customClaims: {
          department: "eng",
          client_id: "attacker",
          scope: "attacker",
          aud: "attacker",
        },
        signingAlgorithm: "EdDSA",
      })
    ).ok,
  ).toBe(true);
  const resourceF = "https://api-f.example.test/data";
  const resourceG = "https://api-g.example.test/data";
  const resourceH = "https://api-h.example.test/data";
  for (const identifier of [resourceF, resourceG, resourceH]) {
    expect(
      (await adminCreateResource(s.b, user.cookie, { identifier })).ok,
    ).toBe(true);
  }
  const authClientResult = await adminCreateClient(s.a, user.cookie, {
    client_name: "Auth Code Resource Client",
    redirect_uris: [redirectUri],
    token_endpoint_auth_method: "client_secret_post",
    grant_types: ["authorization_code", "refresh_token"],
    skip_consent: true,
  });
  expect(authClientResult).toMatchObject({ ok: true, status: 201 });
  const authClient = authClientResult.value as {
    client_id: string;
    client_secret: string;
  };
  for (const identifier of [resourceE, resourceF, resourceG, resourceH]) {
    expect(
      (await adminLink(s.a, user.cookie, identifier, authClient.client_id)).ok,
    ).toBe(true);
  }

  const verifierE = randomBytes(32).toString("base64url");
  const codeE = await authorizeCode(s, {
    clientId: authClient.client_id,
    redirectUri,
    cookie: user.cookie,
    verifier: verifierE,
    scope: "read:data write:data",
    state: "resource-e",
    resources: [resourceE],
  });
  expect(codeE.code, codeE.redirectUrl.toString()).toBeTruthy();
  const exchangeE = await exchangeToken(s.a, {
    grant_type: "authorization_code",
    client_id: authClient.client_id,
    client_secret: authClient.client_secret,
    code: codeE.code!,
    redirect_uri: redirectUri,
    code_verifier: verifierE,
  });
  expect(exchangeE.status, await exchangeE.clone().text()).toBe(200);
  const tokensE = (await exchangeE.json()) as {
    access_token: string;
    scope: string;
    expires_in: number;
  };
  expect(tokensE.scope).toBe("read:data");
  expect(tokensE.expires_in).toBeLessThanOrEqual(120);
  const claimsE = jose.decodeJwt(tokensE.access_token);
  expect(audienceValues(claimsE.aud)).toEqual([resourceE]);
  expect(claimsE.scope).toBe("read:data");
  expect(claimsE.department).toBe("eng");
  expect(claimsE.client_id).toBe(authClient.client_id);
  expect(claimsE.scope).not.toBe("attacker");
  expect(audienceValues(claimsE.aud)).not.toContain("attacker");
  expect(
    jose.decodeProtectedHeader(tokensE.access_token).alg,
  ).toBe("EdDSA");
  expect(Number(claimsE.exp) - Number(claimsE.iat)).toBeLessThanOrEqual(120);

  const disallowedScopeAuthorize = await authorizeCode(s, {
    clientId: authClient.client_id,
    redirectUri,
    cookie: user.cookie,
    verifier: randomBytes(32).toString("base64url"),
    scope: "write:data",
    state: "resource-e-scope",
    resources: [resourceE],
  });
  expect(disallowedScopeAuthorize.code).toBeUndefined();
  expect(disallowedScopeAuthorize.redirectUrl.searchParams.get("error")).toBe(
    "invalid_scope",
  );

  const verifierFG = randomBytes(32).toString("base64url");
  const codeFG = await authorizeCode(s, {
    clientId: authClient.client_id,
    redirectUri,
    cookie: user.cookie,
    verifier: verifierFG,
    scope: "openid offline_access read:data",
    state: "resource-fg",
    resources: [resourceF, resourceG],
  });
  expect(codeFG.code).toBeTruthy();
  const exchangeFG = await exchangeToken(s.a, {
    grant_type: "authorization_code",
    client_id: authClient.client_id,
    client_secret: authClient.client_secret,
    code: codeFG.code!,
    redirect_uri: redirectUri,
    code_verifier: verifierFG,
  });
  expect(exchangeFG.status, await exchangeFG.clone().text()).toBe(200);
  const tokensFG = (await exchangeFG.json()) as {
    access_token: string;
    refresh_token: string;
    id_token: string;
  };
  const claimsFG = jose.decodeJwt(tokensFG.access_token);
  expect(audienceValues(claimsFG.aud)).toEqual(
    expect.arrayContaining([resourceF, resourceG]),
  );
  expect(audienceValues(claimsFG.aud)).not.toContain(resourceH);
  const refreshRows = await s.db.query(
    'SELECT "resources", "expiresAt", "createdAt" FROM "oauthRefreshToken" WHERE "clientId" = $1',
    [authClient.client_id],
  );
  expect(refreshRows.rows.length).toBeGreaterThan(0);
  const storedRefreshResources = refreshRows.rows
    .map((row) => row.resources)
    .filter(Boolean)
    .map((value) => (Array.isArray(value) ? value : JSON.parse(String(value))));
  expect(
    storedRefreshResources.some(
      (list) => list.includes(resourceF) && list.includes(resourceG),
    ),
  ).toBe(true);

  const narrowed = await exchangeToken(
    s.b,
    {
      grant_type: "refresh_token",
      client_id: authClient.client_id,
      client_secret: authClient.client_secret,
      refresh_token: tokensFG.refresh_token,
    },
    [resourceF],
  );
  expect(narrowed.status, await narrowed.clone().text()).toBe(200);
  const narrowedTokens = (await narrowed.json()) as {
    access_token: string;
    refresh_token: string;
  };
  const narrowedClaims = jose.decodeJwt(narrowedTokens.access_token);
  expect(audienceValues(narrowedClaims.aud)).toContain(resourceF);
  expect(audienceValues(narrowedClaims.aud)).not.toContain(resourceG);
  const rebound = await exchangeToken(s.a, {
    grant_type: "refresh_token",
    client_id: authClient.client_id,
    client_secret: authClient.client_secret,
    refresh_token: narrowedTokens.refresh_token,
  });
  expect(rebound.status, await rebound.clone().text()).toBe(200);
  const reboundTokens = (await rebound.json()) as { access_token: string };
  const reboundClaims = jose.decodeJwt(reboundTokens.access_token);
  expect(audienceValues(reboundClaims.aud)).toEqual(
    expect.arrayContaining([resourceF, resourceG]),
  );
  const widenedRefresh = await exchangeToken(
    s.b,
    {
      grant_type: "refresh_token",
      client_id: authClient.client_id,
      client_secret: authClient.client_secret,
      refresh_token: reboundTokens.access_token ? tokensFG.refresh_token : tokensFG.refresh_token,
    },
    [resourceH],
  );
  expect(widenedRefresh.status).toBe(400);
  expect(await widenedRefresh.json()).toMatchObject({
    error: "invalid_target",
    error_description: "requested resource invalid",
  });

  const verifierWiden = randomBytes(32).toString("base64url");
  const codeWiden = await authorizeCode(s, {
    clientId: authClient.client_id,
    redirectUri,
    cookie: user.cookie,
    verifier: verifierWiden,
    scope: "read:data",
    state: "resource-widen",
    resources: [resourceF],
  });
  const widenExchange = await exchangeToken(
    s.a,
    {
      grant_type: "authorization_code",
      client_id: authClient.client_id,
      client_secret: authClient.client_secret,
      code: codeWiden.code!,
      redirect_uri: redirectUri,
      code_verifier: verifierWiden,
    },
    [resourceG],
  );
  expect(widenExchange.status).toBe(400);
  expect(await widenExchange.json()).toMatchObject({
    error: "invalid_target",
    error_description: "requested resource not authorized",
  });

  const introspectedFG = await introspect(s.b, {
    client_id: authClient.client_id,
    client_secret: authClient.client_secret,
    token: tokensFG.access_token,
  });
  expect(introspectedFG.body).toMatchObject({ active: true });
  expect(audienceValues(introspectedFG.body.aud)).toEqual(
    expect.arrayContaining([resourceF, resourceG]),
  );

  // Disabled resources block new issuance but keep existing tokens active;
  // deletion hard-rejects introspection.
  const updateDisabled = await direct(
    s.a,
    "oauthProvider.direct.adminUpdateOAuthResource",
    {
      cookie: user.cookie,
      params: { identifier: resourceG },
      body: { disabled: true },
    },
  );
  expect(updateDisabled).toMatchObject({ ok: true, status: 200 });
  const disabledAuthorize = await authorizeCode(s, {
    clientId: authClient.client_id,
    redirectUri,
    cookie: user.cookie,
    verifier: randomBytes(32).toString("base64url"),
    scope: "read:data",
    state: "resource-disabled",
    resources: [resourceG],
  });
  expect(disabledAuthorize.code).toBeUndefined();
  expect(disabledAuthorize.redirectUrl.searchParams.get("error")).toBe(
    "invalid_target",
  );
  expect(
    disabledAuthorize.redirectUrl.searchParams.get("error_description"),
  ).toContain("is disabled");
  const disabledToken = await postForm(s.a, "/oauth2/token", {
    grant_type: "client_credentials",
    client_id: client.client_id,
    client_secret: client.client_secret,
    scope: "read:data",
    resource: resourceG,
  });
  expect(disabledToken.status).toBe(400);
  expect(await disabledToken.json()).toMatchObject({
    error: "invalid_target",
    error_description: `requested resource ${resourceG} is disabled`,
  });
  const existingAfterDisable = await introspect(s.a, {
    client_id: authClient.client_id,
    client_secret: authClient.client_secret,
    token: tokensFG.access_token,
  });
  expect(existingAfterDisable.body).toMatchObject({ active: true });

  const deleted = await direct(s.a, "oauthProvider.direct.adminDeleteOAuthResource", {
    cookie: user.cookie,
    params: { identifier: resourceF },
  });
  expect(deleted).toMatchObject({
    ok: true,
    status: 200,
    value: { deleted: true },
  });
  const deletedGet = await direct(
    s.b,
    "oauthProvider.direct.adminGetOAuthResource",
    {
      cookie: user.cookie,
      params: { identifier: resourceF },
    },
  );
  expect(deletedGet).toMatchObject({
    ok: false,
    status: 404,
    code: "not_found",
  });
  const introspectedAfterDelete = await introspect(s.a, {
    client_id: authClient.client_id,
    client_secret: authClient.client_secret,
    token: tokensFG.access_token,
  });
  expect(introspectedAfterDelete.body).toEqual({ active: false });

  // DPoP-bound resource enforcement and proof URL/ath/replay checks.
  const resourceDpop = "https://api-dpop.example.test";
  expect(
    (
      await adminCreateResource(s.a, user.cookie, {
        identifier: resourceDpop,
        name: "DPoP API",
        dpopBoundAccessTokensRequired: true,
        allowedScopes: ["read:data"],
      })
    ).ok,
  ).toBe(true);
  const dpopClientResult = await adminCreateClient(s.b, user.cookie, {
    client_name: "DPoP Client",
    grant_types: ["client_credentials"],
    client_credentials_scopes: ["read:data"],
    token_endpoint_auth_method: "client_secret_post",
  });
  expect(dpopClientResult).toMatchObject({ ok: true, status: 201 });
  const dpopClient = dpopClientResult.value as {
    client_id: string;
    client_secret: string;
  };
  await adminLink(s.a, user.cookie, resourceDpop, dpopClient.client_id);
  const noProof = await postForm(s.a, "/oauth2/token", {
    grant_type: "client_credentials",
    client_id: dpopClient.client_id,
    client_secret: dpopClient.client_secret,
    scope: "read:data",
    resource: resourceDpop,
  });
  expect(noProof.status).toBe(400);
  expect(await noProof.json()).toMatchObject({
    error: "invalid_dpop_proof",
    error_description: "DPoP proof header is required",
  });
  const dpopKeys = await createDpopKeyPair();
  const tokenEndpoint = `${base}/oauth2/token`;
  const tokenProof = await dpopProof(
    dpopKeys.privateKey,
    dpopKeys.publicJwk,
    "POST",
    tokenEndpoint,
  );
  const dpopTokenResponse = await postForm(
    s.a,
    "/oauth2/token",
    {
      grant_type: "client_credentials",
      client_id: dpopClient.client_id,
      client_secret: dpopClient.client_secret,
      scope: "read:data",
      resource: resourceDpop,
    },
    { dpop: tokenProof },
  );
  expect(dpopTokenResponse.status, await dpopTokenResponse.clone().text()).toBe(200);
  const dpopTokens = (await dpopTokenResponse.json()) as {
    access_token: string;
    token_type: string;
  };
  expect(dpopTokens.token_type).toBe("DPoP");
  const expectedJkt = await jose.calculateJwkThumbprint(dpopKeys.publicJwk, "sha256");
  const dpopClaims = jose.decodeJwt(dpopTokens.access_token);
  expect(dpopClaims.cnf).toEqual({ jkt: expectedJkt });

  const bearerForDpop = await submitResource(s, s.b, {
    resource: resourceDpop,
    scopes: ["read:data"],
    url: `${resourceDpop}/allowed`,
    headers: { authorization: `Bearer ${dpopTokens.access_token}` },
  });
  expect(bearerForDpop.status).toBe(401);
  expect(bearerForDpop.headers.get("www-authenticate")).toContain(
    'DPoP error="invalid_token"',
  );
  const missingProof = await submitResource(s, s.a, {
    resource: resourceDpop,
    scopes: ["read:data"],
    url: `${resourceDpop}/allowed`,
    headers: { authorization: `DPoP ${dpopTokens.access_token}` },
  });
  expect(missingProof.status).toBe(401);
  expect(missingProof.headers.get("www-authenticate")).toContain(
    'DPoP error="invalid_dpop_proof"',
  );
  expect(missingProof.headers.get("www-authenticate")).toContain(
    "DPoP proof header is required",
  );

  const validProof = await dpopProof(
    dpopKeys.privateKey,
    dpopKeys.publicJwk,
    "GET",
    `${resourceDpop}/allowed`,
    dpopTokens.access_token,
  );
  const mismatchedProof = await dpopProof(
    dpopKeys.privateKey,
    dpopKeys.publicJwk,
    "GET",
    `${resourceDpop}/different`,
    dpopTokens.access_token,
  );
  const mismatched = await submitResource(s, s.b, {
    resource: resourceDpop,
    scopes: ["read:data"],
    url: `${resourceDpop}/allowed`,
    headers: {
      authorization: `DPoP ${dpopTokens.access_token}`,
      dpop: mismatchedProof,
    },
  });
  expect(mismatched.status).toBe(401);
  expect(mismatched.headers.get("www-authenticate")).toContain(
    'DPoP error="invalid_dpop_proof"',
  );
  expect(mismatched.headers.get("www-authenticate")).toContain(
    "htu does not match the request URL",
  );

  const missingAthProof = await dpopProof(
    dpopKeys.privateKey,
    dpopKeys.publicJwk,
    "GET",
    `${resourceDpop}/allowed`,
  );
  const missingAth = await submitResource(s, s.b, {
    resource: resourceDpop,
    scopes: ["read:data"],
    url: `${resourceDpop}/allowed`,
    headers: {
      authorization: `DPoP ${dpopTokens.access_token}`,
      dpop: missingAthProof,
    },
  });
  expect(missingAth.status).toBe(401);
  expect(missingAth.headers.get("www-authenticate")).toContain(
    'DPoP error="invalid_dpop_proof"',
  );
  expect(missingAth.headers.get("www-authenticate")).toContain(
    "must include an ath claim",
  );
  const wrongAthProof = await dpopProof(
    dpopKeys.privateKey,
    dpopKeys.publicJwk,
    "GET",
    `${resourceDpop}/allowed`,
    "not-the-access-token",
  );
  const wrongAth = await submitResource(s, s.a, {
    resource: resourceDpop,
    scopes: ["read:data"],
    url: `${resourceDpop}/allowed`,
    headers: {
      authorization: `DPoP ${dpopTokens.access_token}`,
      dpop: wrongAthProof,
    },
  });
  expect(wrongAth.status).toBe(401);
  expect(wrongAth.headers.get("www-authenticate")).toContain(
    'DPoP error="invalid_dpop_proof"',
  );
  expect(wrongAth.headers.get("www-authenticate")).toContain(
    "ath does not match the access token",
  );

  const allowedDpop = await submitResource(s, s.a, {
    resource: resourceDpop,
    scopes: ["read:data"],
    url: `${resourceDpop}/allowed`,
    headers: {
      authorization: `DPoP ${dpopTokens.access_token}`,
      dpop: validProof,
    },
  });
  expect(allowedDpop.status, await allowedDpop.clone().text()).toBe(200);
  const replay = await submitResource(s, s.a, {
    resource: resourceDpop,
    scopes: ["read:data"],
    url: `${resourceDpop}/allowed`,
    headers: {
      authorization: `DPoP ${dpopTokens.access_token}`,
      dpop: validProof,
    },
  });
  expect(replay.status).toBe(401);
  expect(replay.headers.get("www-authenticate")).toContain(
    'DPoP error="invalid_dpop_proof"',
  );
  expect(replay.headers.get("www-authenticate")).toContain("already been used");

  const limitedProof = await dpopProof(
    dpopKeys.privateKey,
    dpopKeys.publicJwk,
    "GET",
    `${resourceDpop}/limited`,
    dpopTokens.access_token,
  );
  const limitedDpop = await submitResource(s, s.b, {
    resource: resourceDpop,
    scopes: ["write:data"],
    url: `${resourceDpop}/limited`,
    headers: {
      authorization: `DPoP ${dpopTokens.access_token}`,
      dpop: limitedProof,
    },
  });
  expect(limitedDpop.status).toBe(403);
  expect(limitedDpop.headers.get("www-authenticate")).toContain(
    'DPoP error="insufficient_scope"',
  );
  expect(limitedDpop.headers.get("www-authenticate")).toContain(
    'scope="write:data"',
  );
  const limitedNoProof = await submitResource(s, s.a, {
    resource: resourceDpop,
    scopes: ["write:data"],
    url: `${resourceDpop}/limited`,
    headers: {
      authorization: `DPoP ${dpopTokens.access_token}`,
    },
  });
  expect(limitedNoProof.status).toBe(403);
  expect(limitedNoProof.headers.get("www-authenticate")).toContain(
    'DPoP error="insufficient_scope"',
  );

  // private_key_jwt client authentication binds the same resource audience.
  const assertionKeys = await jose.generateKeyPair("ES256", { extractable: true });
  const assertionPublicJwk = await jose.exportJWK(assertionKeys.publicKey);
  const pkiClientResult = await adminCreateClient(s.b, user.cookie, {
    client_name: "Private Key JWT Resource Client",
    grant_types: ["client_credentials"],
    client_credentials_scopes: ["read:data"],
    token_endpoint_auth_method: "private_key_jwt",
    jwks: { keys: [{ ...assertionPublicJwk, alg: "ES256", use: "sig" }] },
  });
  expect(pkiClientResult, JSON.stringify(pkiClientResult)).toMatchObject({
    ok: true,
    status: 201,
  });
  const pkiClient = pkiClientResult.value as { client_id: string };
  await adminLink(s.a, user.cookie, resourceA, pkiClient.client_id);
  const makeAssertion = async (audience: string) =>
    await new jose.SignJWT({})
      .setProtectedHeader({ alg: "ES256" })
      .setIssuer(pkiClient.client_id)
      .setSubject(pkiClient.client_id)
      .setAudience(audience)
      .setJti(randomBytes(12).toString("hex"))
      .setIssuedAt()
      .setExpirationTime("2m")
      .sign(assertionKeys.privateKey);
  const pkiToken = await postForm(s.a, "/oauth2/token", {
    grant_type: "client_credentials",
    client_assertion_type:
      "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
    client_assertion: await makeAssertion(tokenEndpoint),
    scope: "read:data",
    resource: resourceA,
  });
  expect(pkiToken.status, await pkiToken.clone().text()).toBe(200);
  const pkiTokens = (await pkiToken.json()) as { access_token: string };
  expect(audienceValues(jose.decodeJwt(pkiTokens.access_token).aud)).toContain(
    resourceA,
  );
  const wrongAudienceAssertion = await postForm(s.b, "/oauth2/token", {
    grant_type: "client_credentials",
    client_assertion_type:
      "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
    client_assertion: await makeAssertion("https://wrong-audience.example.test"),
    scope: "read:data",
    resource: resourceA,
  });
  expect(wrongAudienceAssertion.status).toBe(401);

  const nowSeconds = Math.floor(Date.now() / 1000);
  const wrongIssuerSign = (await s.a.direct("jwt.direct.signJWT", {
    body: {
      payload: {
        sub: client.client_id,
        iss: "https://wrong-issuer.example.test",
        aud: resourceA,
        client_id: client.client_id,
        azp: client.client_id,
        scope: "read:data",
        iat: nowSeconds,
        exp: nowSeconds + 300,
      },
    },
  })) as { ok: boolean; value?: { token?: string } };
  expect(wrongIssuerSign.ok).toBe(true);
  expect(wrongIssuerSign.value?.token).toBeTruthy();
  const wrongIssuer = await submitResource(s, s.b, {
    resource: resourceA,
    scopes: ["read:data"],
    url: `${resourceA}/wrong-issuer`,
    headers: {
      authorization: `Bearer ${wrongIssuerSign.value!.token}`,
    },
  });
  expect(wrongIssuer.status).toBe(401);
  expect(wrongIssuer.headers.get("www-authenticate")).toContain(
    'error="invalid_token"',
  );
  const noAzpSign = (await s.a.direct("jwt.direct.signJWT", {
    body: {
      payload: {
        sub: client.client_id,
        iss: base,
        aud: resourceA,
        client_id: client.client_id,
        scope: "read:data",
        iat: nowSeconds,
        exp: nowSeconds + 300,
      },
    },
  })) as { ok: boolean; value?: { token?: string } };
  expect(noAzpSign.ok).toBe(true);
  const noAzp = await submitResource(s, s.b, {
    resource: resourceA,
    scopes: ["read:data"],
    url: `${resourceA}/no-azp`,
    headers: {
      authorization: `Bearer ${noAzpSign.value!.token}`,
    },
  });
  expect(noAzp.status, await noAzp.clone().text()).toBe(200);
  expect(await noAzp.json()).toMatchObject({
    client_id: client.client_id,
    scope: "read:data",
  });
  const malformedAudSign = (await s.b.direct("jwt.direct.signJWT", {
    body: {
      payload: {
        sub: client.client_id,
        iss: base,
        aud: [resourceA, 42],
        client_id: client.client_id,
        azp: client.client_id,
        scope: "read:data",
        iat: nowSeconds,
        exp: nowSeconds + 300,
      },
    },
  })) as { ok: boolean; value?: { token?: string } };
  expect(malformedAudSign.ok).toBe(true);
  const malformedAud = await submitResource(s, s.a, {
    resource: resourceA,
    scopes: ["read:data"],
    url: `${resourceA}/malformed-aud`,
    headers: {
      authorization: `Bearer ${malformedAudSign.value!.token}`,
    },
  });
  expect(malformedAud.status, await malformedAud.clone().text()).toBe(200);
  const malformedIntrospect = await introspect(s.b, {
    client_id: client.client_id,
    client_secret: client.client_secret,
    token: malformedAudSign.value!.token!,
  });
  expect(malformedIntrospect.body).toEqual({ active: false });
});

it(
  "oauth_resource opaque tokens introspection and remote verification",
  async () => {
    await runPair(oauthResourceDisableJwtProfile, async (s) => {
      const origin = s.profile.origin;
      const base = `${origin}/api/auth`;
      const user = await signUp(s.a, origin, "opaque");
      const resource = "https://api-opaque.example.test";
      const created = await adminCreateResource(s.a, user.cookie, {
        identifier: resource,
        name: "Opaque API",
        allowedScopes: ["read:data", "write:data"],
        accessTokenTtl: 120,
        customClaims: { department: "ops", client_id: "override" },
      });
      expect(created).toMatchObject({ ok: true, status: 200 });

      const clientResult = await adminCreateClient(s.b, user.cookie, {
        client_name: "Opaque Client",
        grant_types: ["client_credentials"],
        client_credentials_scopes: ["read:data", "write:data"],
        token_endpoint_auth_method: "client_secret_post",
      });
      expect(clientResult).toMatchObject({ ok: true, status: 201 });
      const client = clientResult.value as {
        client_id: string;
        client_secret: string;
      };
      await adminLink(s.a, user.cookie, resource, client.client_id);
      const tokenResponse = await postForm(s.a, "/oauth2/token", {
        grant_type: "client_credentials",
        client_id: client.client_id,
        client_secret: client.client_secret,
        scope: "read:data",
        resource,
      });
      expect(tokenResponse.status, await tokenResponse.clone().text()).toBe(200);
      const tokens = (await tokenResponse.json()) as {
        access_token: string;
        token_type: string;
        scope: string;
      };
      expect(tokens.access_token.includes(".")).toBe(false);
      expect(tokens.token_type).toBe("Bearer");
      expect(tokens.scope).toBe("read:data");

      const introspected = await introspect(s.b, {
        client_id: client.client_id,
        client_secret: client.client_secret,
        token: tokens.access_token,
      });
      expect(introspected.status).toBe(200);
      expect(introspected.body).toMatchObject({
        active: true,
        aud: resource,
        client_id: client.client_id,
        scope: "read:data",
        department: "ops",
      });
      expect(introspected.body.client_id).not.toBe("override");
      expect(introspected.body.exp - introspected.body.iat).toBeLessThanOrEqual(120);

      const resourceServerResult = await adminCreateClient(s.a, user.cookie, {
        client_name: "Resource Server Client",
        grant_types: ["client_credentials"],
        client_credentials_scopes: ["read:data"],
        token_endpoint_auth_method: "client_secret_post",
      });
      expect(resourceServerResult).toMatchObject({ ok: true, status: 201 });
      const resourceServer = resourceServerResult.value as {
        client_id: string;
        client_secret: string;
      };
      await adminLink(s.b, user.cookie, resource, resourceServer.client_id);
      const unlinkedResult = await adminCreateClient(s.a, user.cookie, {
        client_name: "Unlinked Introspector",
        grant_types: ["client_credentials"],
        client_credentials_scopes: ["read:data"],
        token_endpoint_auth_method: "client_secret_post",
      });
      const unlinked = unlinkedResult.value as {
        client_id: string;
        client_secret: string;
      };
      const crossIntrospect = await introspect(s.a, {
        client_id: resourceServer.client_id,
        client_secret: resourceServer.client_secret,
        token: tokens.access_token,
      });
      expect(crossIntrospect.body).toMatchObject({
        active: true,
        aud: resource,
        department: "ops",
      });
      const unauthorizedIntrospect = await introspect(s.b, {
        client_id: unlinked.client_id,
        client_secret: unlinked.client_secret,
        token: tokens.access_token,
      });
      expect(unauthorizedIntrospect.body).toEqual({ active: false });

      const remoteVerify = {
        introspectUrl: `${base}/oauth2/introspect?__bloody_test_peer=a`,
        clientId: resourceServer.client_id,
        clientSecret: resourceServer.client_secret,
      };
      const allowed = await submitResource(s, s.a, {
        resource,
        scopes: ["read:data"],
        url: `${resource}/allowed`,
        headers: { authorization: `Bearer ${tokens.access_token}` },
        remoteVerify,
      });
      expect(allowed.status, await allowed.clone().text()).toBe(200);
      expect(await allowed.json()).toMatchObject({
        department: "ops",
        aud: resource,
      });
      const limited = await submitResource(s, s.b, {
        resource,
        scopes: ["write:data"],
        url: `${resource}/limited`,
        headers: { authorization: `Bearer ${tokens.access_token}` },
        remoteVerify,
      });
      expect(limited.status).toBe(403);
      expect(limited.headers.get("www-authenticate")).toContain(
        "insufficient_scope",
      );
      const other = await submitResource(s, s.a, {
        resource: "https://api-other-opaque.example.test",
        scopes: ["read:data"],
        url: "https://api-other-opaque.example.test/x",
        headers: { authorization: `Bearer ${tokens.access_token}` },
        remoteVerify,
      });
      expect(other.status).toBe(401);

      await direct(s.a, "oauthProvider.direct.adminUpdateOAuthResource", {
        cookie: user.cookie,
        params: { identifier: resource },
        body: { disabled: true },
      });
      const disabledIntrospect = await introspect(s.a, {
        client_id: client.client_id,
        client_secret: client.client_secret,
        token: tokens.access_token,
      });
      expect(disabledIntrospect.body).toMatchObject({ active: true });
      const disabledAllowed = await submitResource(s, s.b, {
        resource,
        scopes: ["read:data"],
        url: `${resource}/allowed`,
        headers: { authorization: `Bearer ${tokens.access_token}` },
        remoteVerify,
      });
      expect(disabledAllowed.status).toBe(200);

      await direct(s.a, "oauthProvider.direct.adminDeleteOAuthResource", {
        cookie: user.cookie,
        params: { identifier: resource },
      });
      const deletedIntrospect = await introspect(s.b, {
        client_id: client.client_id,
        client_secret: client.client_secret,
        token: tokens.access_token,
      });
      expect(deletedIntrospect.body).toEqual({ active: false });
      const deletedHandler = await submitResource(s, s.a, {
        resource,
        scopes: ["read:data"],
        url: `${resource}/allowed`,
        headers: { authorization: `Bearer ${tokens.access_token}` },
        remoteVerify,
      });
      expect(deletedHandler.status).toBe(401);
    });
  },
  { timeout: 900_000 },
);

it(
  "oauth_resource privileges gates",
  async () => {
    await runPair(oauthResourcePrivilegesProfile, async (s) => {
      const origin = s.profile.origin;
      const allowedUser = await signUp(
        s.a,
        origin,
        "allowed-resource-user",
        "allowed@example.test",
      );
      const deniedUser = await signUp(s.b, origin, "denied-resource-user");
      const created = await adminCreateResource(s.a, allowedUser.cookie, {
        identifier: "https://api-privileges.example.test",
        name: "Privileged API",
      });
      expect(created, JSON.stringify(created)).toMatchObject({
        ok: true,
        status: 200,
      });
      const listed = await direct(
        s.b,
        "oauthProvider.direct.adminListOAuthResources",
        { cookie: allowedUser.cookie },
      );
      expect(listed).toMatchObject({ ok: true, status: 200 });
      expect(
        (listed.value as Array<{ identifier: string }>).some(
          (row) => row.identifier === "https://api-privileges.example.test",
        ),
      ).toBe(true);
      const read = await direct(
        s.a,
        "oauthProvider.direct.adminGetOAuthResource",
        {
          cookie: allowedUser.cookie,
          params: { identifier: "https://api-privileges.example.test" },
        },
      );
      expect(read).toMatchObject({ ok: true, status: 200 });

      const deniedCreate = await adminCreateResource(s.a, deniedUser.cookie, {
        identifier: "https://api-denied.example.test",
      });
      expect(deniedCreate).toMatchObject({ ok: false, status: 401 });
      const deniedRead = await direct(
        s.b,
        "oauthProvider.direct.adminGetOAuthResource",
        {
          cookie: deniedUser.cookie,
          params: { identifier: "https://api-privileges.example.test" },
        },
      );
      expect(deniedRead).toMatchObject({ ok: false, status: 401 });
      const deniedList = await direct(
        s.a,
        "oauthProvider.direct.adminListOAuthResources",
        { cookie: deniedUser.cookie },
      );
      expect(deniedList).toMatchObject({ ok: false, status: 401 });

      // update/delete/link/unlink are outside the configured action allowlist.
      const deniedUpdate = await direct(
        s.a,
        "oauthProvider.direct.adminUpdateOAuthResource",
        {
          cookie: allowedUser.cookie,
          params: { identifier: "https://api-privileges.example.test" },
          body: { name: "Denied Update" },
        },
      );
      expect(deniedUpdate).toMatchObject({ ok: false, status: 401 });
      const deniedDelete = await direct(
        s.b,
        "oauthProvider.direct.adminDeleteOAuthResource",
        {
          cookie: allowedUser.cookie,
          params: { identifier: "https://api-privileges.example.test" },
        },
      );
      expect(deniedDelete).toMatchObject({ ok: false, status: 401 });
      const clientResult = await adminCreateClient(s.a, allowedUser.cookie, {
        client_name: "Privilege Client",
        grant_types: ["client_credentials"],
        client_credentials_scopes: ["read:data"],
        token_endpoint_auth_method: "client_secret_post",
      });
      expect(clientResult, JSON.stringify(clientResult)).toMatchObject({
        ok: true,
        status: 201,
      });
      const client = clientResult.value as { client_id: string };
      const deniedLink = await adminLink(
        s.a,
        allowedUser.cookie,
        "https://api-privileges.example.test",
        client.client_id,
      );
      expect(deniedLink).toMatchObject({ ok: false, status: 401 });
      const deniedUnlink = await adminUnlink(
        s.b,
        allowedUser.cookie,
        "https://api-privileges.example.test",
        client.client_id,
      );
      expect(deniedUnlink).toMatchObject({ ok: false, status: 401 });
    });
  },
  { timeout: 900_000 },
);

it(
  "oauth_resource configured seeding and registration resource linkage",
  async () => {
    await runPair(oauthResourceSeededProfile, async (s) => {
      const origin = s.profile.origin;
      const base = `${origin}/api/auth`;
      const rows = await s.db.query(
        'SELECT "identifier", "name", "accessTokenTtl", "refreshTokenTtl", "signingAlgorithm", "allowedScopes", "customClaims", "metadata", "policyVersion", "disabled" FROM "oauthResource" ORDER BY "identifier" ASC',
      );
      const byId = new Map(
        rows.rows.map((row) => [String(row.identifier), row] as const),
      );
      expect([...byId.keys()]).toEqual([
        "https://api-seeded.example.test",
        "https://api-seeded.example.test/admin",
        "https://api-seeded.example.test/other",
      ]);
      expect(byId.get("https://api-seeded.example.test")).toMatchObject({
        name: "https://api-seeded.example.test",
        accessTokenTtl: null,
        refreshTokenTtl: null,
        signingAlgorithm: null,
        allowedScopes: null,
        policyVersion: 1,
        disabled: false,
      });
      expect(byId.get("https://api-seeded.example.test/admin")).toMatchObject({
        name: "Seeded Admin API",
        accessTokenTtl: 300,
        refreshTokenTtl: 600,
        signingAlgorithm: "EdDSA",
        allowedScopes: ["read:data", "write:data"],
        customClaims: { department: "engineering", client_id: "override" },
        metadata: { resource_name: "Seeded Admin API", custom_extension: "kept" },
      });

      const user = await signUp(s.a, origin, "seeded");
      const registered = await postJson(s.a, origin, "/oauth2/register", {
        redirect_uris: ["https://rp.example.test/callback"],
        resources: [
          "https://api-seeded.example.test/admin",
          "https://api-seeded.example.test",
        ],
      });
      expect(registered.status, await registered.clone().text()).toBe(201);
      const registeredBody = (await registered.json()) as {
        client_id: string;
        resources?: string[];
      };
      expect(registeredBody.resources).toEqual([
        "https://api-seeded.example.test",
        "https://api-seeded.example.test/admin",
      ]);
      const links = await s.db.query(
        'SELECT "resourceId" FROM "oauthClientResource" WHERE "clientId" = $1 ORDER BY "resourceId" ASC',
        [registeredBody.client_id],
      );
      expect(links.rows.map((row) => row.resourceId)).toEqual([
        "https://api-seeded.example.test",
        "https://api-seeded.example.test/admin",
      ]);

      const disallowedRegistration = await postJson(
        s.b,
        origin,
        "/oauth2/register",
        {
          redirect_uris: ["https://rp.example.test/callback"],
          resources: ["https://api-seeded.example.test/other"],
        },
      );
      expect(disallowedRegistration.status).toBe(400);
      expect(await disallowedRegistration.json()).toMatchObject({
        error: "invalid_target",
        error_description:
          "requested resource https://api-seeded.example.test/other is not allowed for client registration",
      });

      const adminCreated = await adminCreateClient(s.a, user.cookie, {
        client_name: "Seeded Admin Client",
        grant_types: ["client_credentials"],
        client_credentials_scopes: ["read:data"],
        token_endpoint_auth_method: "client_secret_post",
        resources: ["https://api-seeded.example.test/admin"],
      });
      expect(adminCreated, JSON.stringify(adminCreated)).toMatchObject({
        ok: true,
        status: 201,
      });
      expect(adminCreated.value.resources).toEqual([
        "https://api-seeded.example.test",
        "https://api-seeded.example.test/admin",
      ]);
      const adminLinks = await s.db.query(
        'SELECT "resourceId" FROM "oauthClientResource" WHERE "clientId" = $1 ORDER BY "resourceId" ASC',
        [adminCreated.value.client_id],
      );
      expect(adminLinks.rows.map((row) => row.resourceId)).toEqual([
        "https://api-seeded.example.test",
        "https://api-seeded.example.test/admin",
      ]);

      const blocked = await adminCreateResource(s.a, user.cookie, {
        identifier: "https://blocked.example.test/api",
      });
      expect(blocked).toMatchObject({ ok: false, status: 400, code: "invalid_target" });
      expect(blocked.message).toContain("failed validation");
      const customAllowed = await adminCreateResource(s.b, user.cookie, {
        identifier: "https://api-custom.example.test",
        name: "Custom Allowed",
      });
      expect(customAllowed).toMatchObject({ ok: true, status: 200 });

      // enforcePerClientResources=false allows unlinked clients to request
      // enabled configured resources; seeded policy fields apply at issuance.
      const otherClientResult = await adminCreateClient(s.b, user.cookie, {
        client_name: "Unlinked Seeded Client",
        grant_types: ["client_credentials"],
        client_credentials_scopes: ["read:data", "write:data"],
        token_endpoint_auth_method: "client_secret_post",
      });
      expect(otherClientResult).toMatchObject({ ok: true, status: 201 });
      const otherClient = otherClientResult.value as {
        client_id: string;
        client_secret: string;
      };
      const tokenResponse = await postForm(s.a, "/oauth2/token", {
        grant_type: "client_credentials",
        client_id: otherClient.client_id,
        client_secret: otherClient.client_secret,
        scope: "read:data",
        resource: "https://api-seeded.example.test/other",
      });
      expect(tokenResponse.status, await tokenResponse.clone().text()).toBe(200);
      const tokenBody = (await tokenResponse.json()) as { access_token: string };
      expect(audienceValues(jose.decodeJwt(tokenBody.access_token).aud)).toContain(
        "https://api-seeded.example.test/other",
      );

      const adminResourceToken = await postForm(s.b, "/oauth2/token", {
        grant_type: "client_credentials",
        client_id: otherClient.client_id,
        client_secret: otherClient.client_secret,
        scope: "read:data write:data",
        resource: "https://api-seeded.example.test/admin",
      });
      expect(
        adminResourceToken.status,
        await adminResourceToken.clone().text(),
      ).toBe(200);
      const adminTokenBody = (await adminResourceToken.json()) as {
        access_token: string;
        scope: string;
        expires_in: number;
      };
      expect(adminTokenBody.scope).toBe("read:data write:data");
      expect(adminTokenBody.expires_in).toBeLessThanOrEqual(300);
      const adminClaims = jose.decodeJwt(adminTokenBody.access_token);
      expect(adminClaims.department).toBe("engineering");
      expect(adminClaims.client_id).toBe(otherClient.client_id);
      expect(jose.decodeProtectedHeader(adminTokenBody.access_token).alg).toBe(
        "EdDSA",
      );

      const allowedAdmin = await submitResource(s, s.a, {
        resource: "https://api-seeded.example.test/admin",
        scopes: ["read:data"],
        url: "https://api-seeded.example.test/admin/resource",
        headers: { authorization: `Bearer ${adminTokenBody.access_token}` },
      });
      expect(allowedAdmin.status, await allowedAdmin.clone().text()).toBe(200);
      expect(await allowedAdmin.json()).toMatchObject({
        department: "engineering",
      });

      // insertOnly default preserves admin edits across a host restart.
      const updated = await direct(
        s.a,
        "oauthProvider.direct.adminUpdateOAuthResource",
        {
          cookie: user.cookie,
          params: { identifier: "https://api-seeded.example.test/admin" },
          body: { name: "Admin Edited Seeded" },
        },
      );
      expect(updated).toMatchObject({ ok: true, status: 200 });
      await s.rotateKeys();
      const restartedUser = await signIn(s.b, origin, user.email, user.password);
      const afterRestart = await direct(
        s.b,
        "oauthProvider.direct.adminGetOAuthResource",
        {
          cookie: restartedUser.cookie,
          params: { identifier: "https://api-seeded.example.test/admin" },
        },
      );
      expect(afterRestart.value.name).toBe("Admin Edited Seeded");
      const reIssued = await postForm(s.a, "/oauth2/token", {
        grant_type: "client_credentials",
        client_id: otherClient.client_id,
        client_secret: otherClient.client_secret,
        scope: "read:data",
        resource: "https://api-seeded.example.test",
      });
      expect(reIssued.status, await reIssued.clone().text()).toBe(200);
      expect(base).toBe(`${origin}/api/auth`);
    });
  },
  { timeout: 900_000 },
);

it(
  "oauth_resource seed merge and overwrite modes",
  async () => {
    await runPair(oauthResourceSeedMergeProfile, async (s) => {
      const origin = s.profile.origin;
      const user = await signUp(s.a, origin, "seed-merge");
      const identifier = "https://api-merge.example.test";
      const seeded = await direct(
        s.a,
        "oauthProvider.direct.adminGetOAuthResource",
        { cookie: user.cookie, params: { identifier } },
      );
      expect(seeded.value).toMatchObject({
        name: "Config Merge Name",
        accessTokenTtl: 600,
        allowedScopes: ["read:data", "write:data"],
      });
      const edited = await direct(
        s.a,
        "oauthProvider.direct.adminUpdateOAuthResource",
        {
          cookie: user.cookie,
          params: { identifier },
          body: {
            name: "Admin Merge Edit",
            accessTokenTtl: 90,
            allowedScopes: ["read:data"],
            customClaims: { preserved: "yes" },
          },
        },
      );
      expect(edited).toMatchObject({ ok: true, status: 200 });
      await s.rotateKeys();
      const restarted = await signIn(s.b, origin, user.email, user.password);
      const after = await direct(
        s.b,
        "oauthProvider.direct.adminGetOAuthResource",
        { cookie: restarted.cookie, params: { identifier } },
      );
      expect(after.value).toMatchObject({
        name: "Config Merge Name",
        accessTokenTtl: 600,
        allowedScopes: ["read:data", "write:data"],
        customClaims: { preserved: "yes" },
      });
    });

    await runPair(oauthResourceSeedOverwriteProfile, async (s) => {
      const origin = s.profile.origin;
      const user = await signUp(s.b, origin, "seed-overwrite");
      const identifier = "https://api-overwrite.example.test";
      const edited = await direct(
        s.a,
        "oauthProvider.direct.adminUpdateOAuthResource",
        {
          cookie: user.cookie,
          params: { identifier },
          body: {
            name: "Admin Overwrite Edit",
            accessTokenTtl: 45,
            allowedScopes: ["read:data"],
            customClaims: { dropped: "yes" },
            metadata: { dropped: "yes" },
          },
        },
      );
      expect(edited).toMatchObject({ ok: true, status: 200 });
      await s.rotateKeys();
      const restarted = await signIn(s.b, origin, user.email, user.password);
      const after = await direct(
        s.b,
        "oauthProvider.direct.adminGetOAuthResource",
        { cookie: restarted.cookie, params: { identifier } },
      );
      expect(after.value).toMatchObject({
        name: "Config Overwrite Name",
        accessTokenTtl: 240,
        allowedScopes: null,
        customClaims: null,
        metadata: null,
      });
    });
  },
  { timeout: 900_000 },
);

it(
  "oauth_resource device grant indicators and resource binding",
  async () => {
    await runPair(oauthResourceDeviceProfile, async (s) => {
      const origin = s.profile.origin;
      const base = `${origin}/api/auth`;
      const user = await signUp(s.a, origin, "device-resource");
      const resource = "https://api-device.example.test";
      const otherResource = "https://api-device-other.example.test";
      for (const identifier of [resource, otherResource]) {
        expect(
          (await adminCreateResource(s.a, user.cookie, { identifier })).ok,
        ).toBe(true);
      }
      const deviceGrant =
        "urn:ietf:params:oauth:grant-type:device_code";
      const clientResult = await adminCreateClient(s.b, user.cookie, {
        client_name: "Device Resource Client",
        redirect_uris: ["https://device.example.test/callback"],
        grant_types: ["authorization_code", deviceGrant],
        token_endpoint_auth_method: "client_secret_post",
        require_pkce: false,
      });
      expect(clientResult, JSON.stringify(clientResult)).toMatchObject({
        ok: true,
        status: 201,
      });
      const client = clientResult.value as {
        client_id: string;
        client_secret: string;
      };
      await adminLink(s.a, user.cookie, resource, client.client_id);
      await adminLink(s.b, user.cookie, otherResource, client.client_id);

      const unknownResource = await postForm(s.a, "/device/code", {
        client_id: client.client_id,
        client_secret: client.client_secret,
        scope: "read:data",
        resource: "https://unknown-device.example.test",
      });
      expect(unknownResource.status).toBe(400);
      expect(await unknownResource.json()).toMatchObject({
        error: "invalid_target",
      });

      const codeResponse = await postForm(s.b, "/device/code", {
        client_id: client.client_id,
        client_secret: client.client_secret,
        scope: "read:data",
        resource,
      });
      expect(codeResponse.status, await codeResponse.clone().text()).toBe(200);
      const deviceCode = (await codeResponse.json()) as {
        device_code: string;
        user_code: string;
      };
      const verify = await s.a.request(
        `/device?user_code=${encodeURIComponent(deviceCode.user_code)}`,
        {
          method: "GET",
          credentials: "omit",
          headers: { cookie: user.cookie },
        },
      );
      expect(verify.status).toBe(200);
      expect(await verify.json()).toMatchObject({
        client_id: client.client_id,
        resource,
      });
      const approved = await postJson(
        s.b,
        origin,
        "/device/approve",
        { userCode: deviceCode.user_code },
        { cookie: user.cookie },
      );
      expect(approved.status, await approved.clone().text()).toBe(200);

      const deniedWiden = await postForm(s.a, "/oauth2/token", {
        grant_type: deviceGrant,
        device_code: deviceCode.device_code,
        client_id: client.client_id,
        client_secret: client.client_secret,
        resource: otherResource,
      });
      expect(deniedWiden.status).toBe(400);
      expect(await deniedWiden.json()).toMatchObject({
        error: "invalid_target",
        error_description: "Requested resource was not authorized by the user",
      });
      await new Promise((resolve) => setTimeout(resolve, 1200));

      const redeemed = await postForm(s.b, "/oauth2/token", {
        grant_type: deviceGrant,
        device_code: deviceCode.device_code,
        client_id: client.client_id,
        client_secret: client.client_secret,
        resource,
      });
      expect(redeemed.status, await redeemed.clone().text()).toBe(200);
      const tokens = (await redeemed.json()) as { access_token: string };
      const claims = jose.decodeJwt(tokens.access_token);
      expect(audienceValues(claims.aud)).toContain(resource);
      expect(claims.iss).toBe(base);
      const allowed = await submitResource(s, s.a, {
        resource,
        scopes: ["read:data"],
        url: `${resource}/resource`,
        headers: { authorization: `Bearer ${tokens.access_token}` },
      });
      expect(allowed.status, await allowed.clone().text()).toBe(200);
    });
  },
  { timeout: 900_000 },
);

it(
  "oauth_resource mapped serial configured schema and CLI parity",
  async () => {
    const schemaTool = await ensureSchemaTool();
    for (const [label, profile, resourceTable, linkTable, resourceCols, linkCols] of [
      [
        "mapped",
        oauthResourceMappedProfile,
        "app_oauth_resource",
        "app_oauth_client_resource",
        ["identifier", "access_token_ttl", "refresh_token_ttl", "custom_claims", "dpop_bound_access_tokens_required", "policy_version"],
        ["client_id", "resource_id", "created_at"],
      ],
      [
        "serial",
        oauthResourceSerialProfile,
        "oauthResource",
        "oauthClientResource",
        ["identifier", "accessTokenTtl", "customClaims"],
        ["clientId", "resourceId"],
      ],
      [
        "configured",
        oauthResourceConfiguredProfile,
        "oauthResource",
        "oauthClientResource",
        ["identifier", "accessTokenTtl", "customClaims"],
        ["clientId", "resourceId"],
      ],
    ] as const) {
      await runPair(profile, async (s) => {
        const origin = s.profile.origin;
        const schemaName = s.profile.schema;
        const tables = await s.db.query(
          "SELECT table_name FROM information_schema.tables WHERE table_schema = $1 AND table_name = ANY($2)",
          [schemaName, [resourceTable, linkTable]],
        );
        expect(tables.rows.map((row) => row.table_name).sort(), label).toEqual(
          [resourceTable, linkTable].sort(),
        );
        const columns = await s.db.query(
          "SELECT table_name, column_name FROM information_schema.columns WHERE table_schema = $1 AND table_name = ANY($2)",
          [schemaName, [resourceTable, linkTable]],
        );
        const resourceColumnSet = new Set(
          columns.rows
            .filter((row) => row.table_name === resourceTable)
            .map((row) => String(row.column_name)),
        );
        const linkColumnSet = new Set(
          columns.rows
            .filter((row) => row.table_name === linkTable)
            .map((row) => String(row.column_name)),
        );
        for (const column of resourceCols) {
          expect(resourceColumnSet.has(column), `${label} ${column}`).toBe(true);
        }
        for (const column of linkCols) {
          expect(linkColumnSet.has(column), `${label} ${column}`).toBe(true);
        }
        const user = await signUp(s.a, origin, `schema-${label}`);
        const resource = `https://api-${label}.example.test`;
        const created = await adminCreateResource(s.b, user.cookie, {
          identifier: resource,
          name: `${label} API`,
          accessTokenTtl: 180,
          customClaims: { mode: label },
        });
        expect(created, JSON.stringify(created)).toMatchObject({
          ok: true,
          status: 200,
        });
        const clientResult = await adminCreateClient(s.a, user.cookie, {
          client_name: `${label} client`,
          grant_types: ["client_credentials"],
          client_credentials_scopes: ["read:data"],
          token_endpoint_auth_method: "client_secret_post",
        });
        expect(clientResult).toMatchObject({ ok: true, status: 201 });
        const client = clientResult.value as {
          client_id: string;
          client_secret: string;
        };
        const linked = await adminLink(
          s.a,
          user.cookie,
          resource,
          client.client_id,
        );
        expect(linked).toMatchObject({ ok: true, status: 200 });

        const rowQuery =
          label === "mapped"
            ? `SELECT "id", "identifier", "access_token_ttl", "custom_claims" FROM ${schemaName === "public" ? "" : `"${schemaName}".`}"${resourceTable}" WHERE "identifier" = $1`
            : `SELECT "id", "identifier", "accessTokenTtl", "customClaims" FROM ${schemaName === "public" ? "" : `"${schemaName}".`}"${resourceTable}" WHERE "identifier" = $1`;
        const row = await s.db.query(rowQuery, [resource]);
        expect(row.rows).toHaveLength(1);
        if (label === "mapped") {
          expect(String(row.rows[0].id)).toMatch(
            /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i,
          );
          expect(row.rows[0].access_token_ttl).toBe(180);
          expect(row.rows[0].custom_claims).toMatchObject({ mode: label });
        } else if (label === "serial") {
          expect(Number.isInteger(row.rows[0].id)).toBe(true);
          expect(row.rows[0].accessTokenTtl).toBe(180);
        } else {
          expect(String(row.rows[0].id)).toMatch(/^cfg_/);
          expect(row.rows[0].accessTokenTtl).toBe(180);
        }
        const linkQuery =
          label === "mapped"
            ? `SELECT "client_id", "resource_id" FROM ${schemaName === "public" ? "" : `"${schemaName}".`}"${linkTable}" WHERE "client_id" = $1`
            : `SELECT "clientId", "resourceId" FROM ${schemaName === "public" ? "" : `"${schemaName}".`}"${linkTable}" WHERE "clientId" = $1`;
        const linkRow = await s.db.query(linkQuery, [client.client_id]);
        expect(linkRow.rows).toHaveLength(1);
        if (label === "mapped") {
          expect(linkRow.rows[0].resource_id).toBe(resource);
        } else {
          expect(linkRow.rows[0].resourceId).toBe(resource);
        }

        const tokenResponse = await postForm(s.b, "/oauth2/token", {
          grant_type: "client_credentials",
          client_id: client.client_id,
          client_secret: client.client_secret,
          scope: "read:data",
          resource,
        });
        expect(tokenResponse.status, await tokenResponse.clone().text()).toBe(200);
        const tokenBody = (await tokenResponse.json()) as { access_token: string };
        const claims = jose.decodeJwt(tokenBody.access_token);
        expect(audienceValues(claims.aud)).toContain(resource);
        expect(claims.mode).toBe(label);
        const allowed = await submitResource(s, s.a, {
          resource,
          scopes: ["read:data"],
          url: `${resource}/resource`,
          headers: { authorization: `Bearer ${tokenBody.access_token}` },
        });
        expect(allowed.status, await allowed.clone().text()).toBe(200);

        const dir = await mkdtemp("/tmp/opencode/oauth-resource-schema-");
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
            expect(
              result.status,
              `${label} ${command}: ${result.stderr}`,
            ).toBe(0);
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
  "oauth_resource disabled sibling absence",
  async () => {
    await runPair(oauthResourceDisabledProfile, async (s) => {
      for (const [method, path] of [
        ["POST", "/oauth2/register"],
        ["GET", "/admin/oauth2/resources"],
        ["POST", "/admin/oauth2/resources"],
        ["GET", "~/.well-known/oauth-protected-resource"],
      ] as const) {
        const response = await s.a.request(path, {
          method,
          credentials: "omit",
          headers: { "content-type": "application/json" },
          ...(method === "POST"
            ? { body: JSON.stringify({ identifier: "https://disabled.example.test" }) }
            : {}),
        });
        expect(response.status, `${method} ${path}`).toBe(404);
      }
      const tables = (await s.a.direct("fixture.tables", {})) as string[];
      for (const table of ["oauthResource", "oauthClientResource"]) {
        expect(tables).not.toContain(table);
      }
      const existing = await s.db.query(
        "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public' AND table_name IN ('oauthResource','oauthClientResource')",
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
        expect(
          summary.operations.some((op) =>
            [
              "adminCreateOAuthResource",
              "adminListOAuthResources",
              "adminGetOAuthResource",
              "adminUpdateOAuthResource",
              "adminDeleteOAuthResource",
              "adminLinkClientResource",
              "adminUnlinkClientResource",
            ].includes(op.id),
          ),
        ).toBe(false);
      }
    });
  },
  { timeout: 900_000 },
);

it(
  "oauth_resource typed facades probes registry metadata and isolation",
  async () => {
    await runPair(oauthResourceProfile, async (s) => {
      const origin = s.profile.origin;
      const user = await signUp(s.b, origin, "facade-resource");
      const facade = (operation: string, input: object) =>
        direct(s.a, `oauthProvider.facade.${operation}`, input);
      const directOp = (operation: string, input: object) =>
        direct(s.b, `oauthProvider.direct.${operation}`, input);

      const created = await facade("adminCreateOAuthResource", {
        cookie: user.cookie,
        body: {
          identifier: "https://api-facade.example.test",
          name: "Facade API",
          accessTokenTtl: 300,
          allowedScopes: ["read:data"],
          customClaims: { tier: "gold" },
          metadata: { display: "Facade" },
        },
      });
      expect(created, JSON.stringify(created)).toMatchObject({
        ok: true,
        status: 200,
      });
      expect(created.value).toMatchObject({
        identifier: "https://api-facade.example.test",
        name: "Facade API",
        accessTokenTtl: 300,
        allowedScopes: ["read:data"],
        customClaims: { tier: "gold" },
        metadata: { display: "Facade" },
      });
      const directCreated = await directOp("adminCreateOAuthResource", {
        cookie: user.cookie,
        body: { identifier: "https://api-facade-direct.example.test" },
      });
      expect(directCreated, JSON.stringify(directCreated)).toMatchObject({
        ok: true,
        status: 200,
      });
      const listed = await facade("adminListOAuthResources", {
        cookie: user.cookie,
      });
      expect(listed).toMatchObject({ ok: true, status: 200 });
      expect(
        (listed.value as Array<{ identifier: string }>).map((row) => row.identifier),
      ).toEqual(
        expect.arrayContaining([
          "https://api-facade.example.test",
          "https://api-facade-direct.example.test",
        ]),
      );
      const got = await facade("adminGetOAuthResource", {
        cookie: user.cookie,
        params: { identifier: "https://api-facade.example.test" },
      });
      expect(got, JSON.stringify(got)).toMatchObject({ ok: true, status: 200 });
      expect(got.value.name).toBe("Facade API");
      const gotMissing = await facade("adminGetOAuthResource", {
        cookie: user.cookie,
        params: { identifier: "https://api-missing-facade.example.test" },
      });
      expect(gotMissing).toMatchObject({
        ok: false,
        status: 404,
        code: "not_found",
      });
      const gotNoSession = await facade("adminListOAuthResources", {});
      expect(gotNoSession).toMatchObject({ ok: false, status: 401 });
      const updated = await facade("adminUpdateOAuthResource", {
        cookie: user.cookie,
        params: { identifier: "https://api-facade.example.test" },
        body: { name: "Facade API Updated", disabled: true },
      });
      expect(updated, JSON.stringify(updated)).toMatchObject({
        ok: true,
        status: 200,
      });
      expect(updated.value).toMatchObject({
        name: "Facade API Updated",
        disabled: true,
      });
      const clientResult = await facade("adminCreateOAuthClient", {
        cookie: user.cookie,
        body: {
          client_name: "Facade Resource Client",
          grant_types: ["client_credentials"],
          client_credentials_scopes: ["read:data"],
          token_endpoint_auth_method: "client_secret_post",
        },
      });
      expect(clientResult).toMatchObject({ ok: true, status: 200 });
      const client = clientResult.value as { client_id: string };
      const linked = await facade("adminLinkClientResource", {
        cookie: user.cookie,
        params: {
          identifier: "https://api-facade.example.test",
          client_id: client.client_id,
        },
      });
      expect(linked, JSON.stringify(linked)).toMatchObject({
        ok: true,
        status: 200,
        value: { linked: true },
      });
      const unlinked = await facade("adminUnlinkClientResource", {
        cookie: user.cookie,
        params: {
          identifier: "https://api-facade.example.test",
          client_id: client.client_id,
        },
      });
      expect(unlinked).toMatchObject({
        ok: true,
        status: 200,
        value: { unlinked: true },
      });
      const deleted = await facade("adminDeleteOAuthResource", {
        cookie: user.cookie,
        params: { identifier: "https://api-facade.example.test" },
      });
      expect(deleted).toMatchObject({
        ok: true,
        status: 200,
        value: { deleted: true },
      });
      const deletedDirect = await directOp("adminDeleteOAuthResource", {
        cookie: user.cookie,
        params: { identifier: "https://api-facade-direct.example.test" },
      });
      expect(deletedDirect).toMatchObject({
        ok: true,
        status: 200,
        value: { deleted: true },
      });

      // Probe-only handlers and direct operations are never public HTTP.
      for (const path of [
        "/admin/oauth2/resources",
        "/oauthResource.handler",
        "/oauthProvider.direct.adminListOAuthResources",
      ]) {
        const response = await s.a.request(path, {
          method: "GET",
          credentials: "omit",
          headers: { cookie: user.cookie },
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
            method: string;
            path: string;
            visibility: string;
            policy: string;
            errors?: string[];
          }>;
          public_types: string[];
          errors?: Array<{ code: string; status: number }>;
        };
        expect(summary.features).toContain("oauth_provider");
        const expectedOps: Record<string, [string, string]> = {
          adminCreateOAuthResource: ["POST", "/admin/oauth2/resources"],
          adminListOAuthResources: ["GET", "/admin/oauth2/resources"],
          adminGetOAuthResource: [
            "GET",
            "/admin/oauth2/resources/:identifier",
          ],
          adminUpdateOAuthResource: [
            "PATCH",
            "/admin/oauth2/resources/:identifier",
          ],
          adminDeleteOAuthResource: [
            "DELETE",
            "/admin/oauth2/resources/:identifier",
          ],
          adminLinkClientResource: [
            "POST",
            "/admin/oauth2/resources/:identifier/clients/:client_id",
          ],
          adminUnlinkClientResource: [
            "DELETE",
            "/admin/oauth2/resources/:identifier/clients/:client_id",
          ],
        };
        for (const [id, [method, path]] of Object.entries(expectedOps)) {
          const op = summary.operations.find((entry) => entry.id === id);
          expect(op, id).toMatchObject({
            method,
            path,
            visibility: "private",
            policy: "trusted",
          });
          expect(op?.errors, id).toEqual(
            expect.arrayContaining([
              "invalid_request",
              "invalid_target",
              "invalid_scope",
              "invalid_token",
              "insufficient_scope",
              "not_found",
              "UNAUTHORIZED",
              "VALIDATION_ERROR",
            ]),
          );
        }
        expect(
          summary.operations.some(
            (op) =>
              op.path === "/admin/oauth2/resources" &&
              op.visibility !== "private",
          ),
        ).toBe(false);
        expect(summary.public_types).toEqual(
          expect.arrayContaining([
            "OAuthProviderResourceInput",
            "OAuthProviderResourceIdInput",
            "OAuthProviderResourceLinkInput",
            "OAuthProviderResourceOutput",
            "OAuthProviderResourceListOutput",
          ]),
        );
      }
    });
  },
  { timeout: 900_000 },
);

it(
  "oauth_resource signing pins conflicts and role privileges",
  async () => {
    await runPair(oauthResourcePinsProfile, async (s) => {
      const origin = s.profile.origin;
      const roleAdmin = await signUp(s.a, origin, "pin-role-admin");
      const viewerSignup = await signUp(s.b, origin, "pin-role-viewer");
      await s.db.query(
        'UPDATE "user" SET "role" = $1 WHERE "id" = $2',
        ["viewer", viewerSignup.id],
      );
      const viewer = await signIn(
        s.b,
        origin,
        viewerSignup.email,
        viewerSignup.password,
      );
      const algResource = "https://api-pin-alg.example.test";
      const kidResource = "https://api-pin-kid.example.test";
      const rsResource = "https://api-pin-rs.example.test";
      const defaultResource = "https://api-pin-default.example.test";
      const defaultKidResource = "https://api-pin-default-kid.example.test";

      expect(
        await adminCreateResource(s.a, roleAdmin.cookie, {
          identifier: algResource,
          signingAlgorithm: "ES256",
        }),
      ).toMatchObject({ ok: true, status: 200 });
      expect(
        await adminCreateResource(s.b, viewer.cookie, {
          identifier: "https://api-pin-denied.example.test",
        }),
      ).toMatchObject({ ok: false, status: 401 });
      expect(
        await direct(s.a, "oauthProvider.direct.adminListOAuthResources", {
          cookie: viewer.cookie,
        }),
      ).toMatchObject({ ok: false, status: 401 });

      const now = Math.floor(Date.now() / 1000);
      const minted = (await s.a.direct("jwt.direct.signJWT", {
        body: {
          payload: { sub: "pin-key", iat: now, exp: now + 300 },
          overrideOptions: { jwks: { keyPairConfig: { alg: "ES256" } } },
        },
      })) as { ok: boolean; value?: { token?: string } };
      expect(minted.ok).toBe(true);
      expect(minted.value?.token).toBeTruthy();
      const esKid = String(jose.decodeProtectedHeader(minted.value!.token!).kid);
      expect(jose.decodeProtectedHeader(minted.value!.token!).alg).toBe("ES256");

      expect(
        await adminCreateResource(s.b, roleAdmin.cookie, {
          identifier: kidResource,
          signingKeyId: esKid,
        }),
      ).toMatchObject({ ok: true, status: 200 });
      expect(
        await adminCreateResource(s.a, roleAdmin.cookie, {
          identifier: rsResource,
          signingAlgorithm: "RS256",
        }),
      ).toMatchObject({ ok: true, status: 200 });
      expect(
        await adminCreateResource(s.b, roleAdmin.cookie, {
          identifier: defaultResource,
        }),
      ).toMatchObject({ ok: true, status: 200 });

      const clientResult = await adminCreateClient(s.a, roleAdmin.cookie, {
        client_name: "Pin Client",
        grant_types: ["client_credentials"],
        client_credentials_scopes: ["read:data", "write:data"],
        token_endpoint_auth_method: "client_secret_post",
      });
      expect(clientResult).toMatchObject({ ok: true, status: 201 });
      const client = clientResult.value as {
        client_id: string;
        client_secret: string;
      };
      for (const resource of [
        algResource,
        kidResource,
        rsResource,
        defaultResource,
      ]) {
        expect(
          await adminLink(s.b, roleAdmin.cookie, resource, client.client_id),
        ).toMatchObject({ ok: true, status: 200 });
      }

      const issue = (resource: string, extraResources: string[] = []) =>
        exchangeToken(
          s.a,
          {
            grant_type: "client_credentials",
            client_id: client.client_id,
            client_secret: client.client_secret,
            scope: "read:data",
            resource,
          },
          extraResources,
        );
      const defaultToken = await issue(defaultResource);
      expect(defaultToken.status, await defaultToken.clone().text()).toBe(200);
      const defaultBody = (await defaultToken.json()) as { access_token: string };
      const defaultHeader = jose.decodeProtectedHeader(defaultBody.access_token);
      expect(defaultHeader.alg).toBe("EdDSA");
      const defaultKid = String(defaultHeader.kid);
      expect(defaultKid).toBeTruthy();
      expect(
        await adminCreateResource(s.a, roleAdmin.cookie, {
          identifier: defaultKidResource,
          signingKeyId: defaultKid,
        }),
      ).toMatchObject({ ok: true, status: 200 });
      expect(
        await adminLink(s.b, roleAdmin.cookie, defaultKidResource, client.client_id),
      ).toMatchObject({ ok: true, status: 200 });

      const algToken = await issue(algResource);
      expect(algToken.status, await algToken.clone().text()).toBe(200);
      const algBody = (await algToken.json()) as { access_token: string };
      expect(jose.decodeProtectedHeader(algBody.access_token).alg).toBe("ES256");

      const kidToken = await issue(kidResource);
      expect(kidToken.status, await kidToken.clone().text()).toBe(200);
      const kidBody = (await kidToken.json()) as { access_token: string };
      const kidHeader = jose.decodeProtectedHeader(kidBody.access_token);
      expect(kidHeader.alg).toBe("ES256");
      expect(kidHeader.kid).toBe(esKid);

      const conflictingAlgs = await issue(algResource, [rsResource]);
      expect(conflictingAlgs.status).toBe(400);
      const conflictingAlgsBody = (await conflictingAlgs.json()) as {
        error: string;
        error_description: string;
      };
      expect(conflictingAlgsBody.error).toBe("invalid_request");
      expect(conflictingAlgsBody.error_description).toContain(
        "conflicting signingAlgorithm pins",
      );

      const conflictingKids = await issue(kidResource, [defaultKidResource]);
      expect(conflictingKids.status).toBe(400);
      const conflictingKidsBody = (await conflictingKids.json()) as {
        error: string;
        error_description: string;
      };
      expect(conflictingKidsBody.error).toBe("invalid_request");
      expect(conflictingKidsBody.error_description).toContain(
        "conflicting signingKeyId pins",
      );
    });
  },
  { timeout: 900_000 },
);

it(
  "oauth_resource root slash metadata and refresh reuse policy skip",
  async () => {
    await runPair(oauthResourceRootSlashProfile, async (s) => {
      const origin = s.profile.origin;
      const resource = `${origin}/`;
      const directMeta = await fetchMetadata(s.a, resource);
      expect(directMeta.status).toBe(200);
      expect(directMeta.body).toMatchObject({ resource });
      const bloodSide =
        s.pairing.a === "blood" ? s.a : s.pairing.b === "blood" ? s.b : null;
      if (bloodSide !== null) {
        const rootMeta = await bloodSide.request(
          "~/.well-known/oauth-protected-resource",
          { method: "GET", credentials: "omit" },
        );
        expect(rootMeta.status).toBe(200);
        expect(await rootMeta.json()).toMatchObject({ resource });
        const challenge = await submitResource(s, bloodSide, {
          resource,
          scopes: [],
          url: `${origin}/root-check`,
        });
        expect(challenge.status).toBe(401);
        expect(challenge.headers.get("www-authenticate")).toContain(
          `resource_metadata="${origin}/.well-known/oauth-protected-resource"`,
        );
      }
    });

    await runPair(oauthResourceRefreshReuseProfile, async (s) => {
      const origin = s.profile.origin;
      const user = await signUp(s.a, origin, "reuse-policy");
      const resource = "https://api-reuse.example.test";
      expect(
        await adminCreateResource(s.a, user.cookie, {
          identifier: resource,
        }),
      ).toMatchObject({ ok: true, status: 200 });
      const redirectUri = "https://rp.example.test/callback";
      const clientResult = await adminCreateClient(s.b, user.cookie, {
        client_name: "Reuse Client",
        redirect_uris: [redirectUri],
        token_endpoint_auth_method: "client_secret_post",
        grant_types: ["authorization_code", "refresh_token"],
        skip_consent: true,
      });
      expect(clientResult).toMatchObject({ ok: true, status: 201 });
      const client = clientResult.value as {
        client_id: string;
        client_secret: string;
      };
      expect(
        await adminLink(s.a, user.cookie, resource, client.client_id),
      ).toMatchObject({ ok: true, status: 200 });
      const verifier = randomBytes(32).toString("base64url");
      const code = await authorizeCode(s, {
        clientId: client.client_id,
        redirectUri,
        cookie: user.cookie,
        verifier,
        scope: "openid offline_access read:data",
        state: "reuse-policy",
        resources: [resource],
      });
      expect(code.code, code.redirectUrl.toString()).toBeTruthy();
      const first = await exchangeToken(s.a, {
        grant_type: "authorization_code",
        client_id: client.client_id,
        client_secret: client.client_secret,
        code: code.code!,
        redirect_uri: redirectUri,
        code_verifier: verifier,
      });
      expect(first.status, await first.clone().text()).toBe(200);
      const firstTokens = (await first.json()) as { refresh_token: string };
      expect(firstTokens.refresh_token).toBeTruthy();
      const rotated = await exchangeToken(s.b, {
        grant_type: "refresh_token",
        client_id: client.client_id,
        client_secret: client.client_secret,
        refresh_token: firstTokens.refresh_token,
      });
      expect(rotated.status, await rotated.clone().text()).toBe(200);
      const rotatedTokens = (await rotated.json()) as { refresh_token: string };
      expect(rotatedTokens.refresh_token).toBeTruthy();
      const deleted = await direct(
        s.a,
        "oauthProvider.direct.adminDeleteOAuthResource",
        {
          cookie: user.cookie,
          params: { identifier: resource },
        },
      );
      expect(deleted).toMatchObject({ ok: true, status: 200 });
      await new Promise((resolve) => setTimeout(resolve, 1200));
      const replay = await exchangeToken(s.a, {
        grant_type: "refresh_token",
        client_id: client.client_id,
        client_secret: client.client_secret,
        refresh_token: firstTokens.refresh_token,
      });
      expect(replay.status, await replay.clone().text()).toBe(400);
      expect(await replay.json()).toMatchObject({
        error: "invalid_grant",
        error_description: "invalid refresh token",
      });
      const child = await exchangeToken(s.b, {
        grant_type: "refresh_token",
        client_id: client.client_id,
        client_secret: client.client_secret,
        refresh_token: rotatedTokens.refresh_token,
      });
      expect(child.status).toBe(400);
      expect(await child.json()).toMatchObject({ error: "invalid_grant" });
    });
  },
  { timeout: 900_000 },
);

it(
  "oauth_resource config TOML profile validation and redaction",
  async () => {
    const baseOAuth = oauthResourceProfile.oauthProvider!;
    expect(() =>
      referenceProfile({
        ...oauthResourceProfile,
        id: "oauth_resource-profile-valid",
        oauthProvider: {
          ...baseOAuth,
          resources: [
            "https://api-profile.example.test",
            {
              identifier: "https://api-profile.example.test/admin",
              accessTokenTtl: 300,
              refreshTokenTtl: 600,
              allowedScopes: ["read:data"],
              customClaims: { team: "core" },
              metadata: { owner: "ops" },
            },
          ],
          clientRegistrationDefaultResources: [
            "https://api-profile.example.test",
          ],
          clientRegistrationAllowedResources: [
            "https://api-profile.example.test/admin",
          ],
          identifierValidatorDeniedPrefixes: ["https://blocked.example.test"],
          resourcePrivileges: {
            enabled: true,
            allowedEmails: ["allowed@example.test"],
            actions: ["create", "read"],
          },
        },
      }),
    ).not.toThrow();

    const invalidProfiles: Array<[string, Partial<typeof baseOAuth>]> = [
      ["relative resource", { resources: ["/relative"] }],
      ["fragment resource", { resources: ["https://api.example.test#frag"] }],
      ["dangerous scheme", { resources: ["javascript:alert(1)"] }],
      ["duplicate resource", { resources: ["https://api.example.test", "https://api.example.test"] }],
      [
        "bad signing algorithm",
        { resources: [{ identifier: "https://api.example.test", signingAlgorithm: "HS256" as never }] },
      ],
      [
        "zero ttl",
        { resources: [{ identifier: "https://api.example.test", accessTokenTtl: 0 }] },
      ],
      [
        "unconfigured registration default",
        {
          resources: ["https://api.example.test"],
          clientRegistrationDefaultResources: ["https://missing.example.test"],
        },
      ],
      ["bad seed mode", { resourceSeedMode: "replace" as never }],
      ["bad seed scope", { resourceSeedScope: "global" as never }],
      [
        "bad privilege action",
        { resourcePrivileges: { enabled: true, actions: ["approve"] } },
      ],
      [
        "bad resource scope",
        {
          resources: [
            {
              identifier: "https://api.example.test",
              allowedScopes: ["read data"],
            },
          ],
        },
      ],
      [
        "duplicate privilege role",
        {
          resourcePrivileges: {
            enabled: true,
            allowedRoles: ["admin", "admin"],
          },
        },
      ],
      [
        "duplicate registration resource",
        {
          resources: ["https://api.example.test"],
          clientRegistrationDefaultResources: [
            "https://api.example.test",
            "https://api.example.test",
          ],
        },
      ],
      [
        "non-boolean enforce",
        { enforcePerClientResources: "yes" as never },
      ],
    ];
    for (const [label, overrides] of invalidProfiles) {
      expect(
        () =>
          referenceProfile({
            ...oauthResourceProfile,
            id: `oauth_resource-invalid-${label.replaceAll(" ", "-")}`,
            oauthProvider: { ...baseOAuth, ...overrides },
          }),
        label,
      ).toThrow(TypeError);
    }

    const schemaTool = await ensureSchemaTool();
    await runPair(oauthResourceProfile, async (s) => {
      const runCheck = async (toml: string, secret: string) => {
        const dir = await mkdtemp("/tmp/opencode/oauth-resource-invalid-");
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
      const replaceLine = (toml: string, prefix: string, replacement: string) =>
        toml
          .split("\n")
          .map((line) => (line.startsWith(prefix) ? replacement : line))
          .join("\n");
      const seededToml = renderBloodHostConfig(oauthResourceSeededProfile);
      const marker = "resource-redaction-marker-0123456789";
      const invalidConfigs: Array<{ label: string; toml: string }> = [
        {
          label: "invalid resource URI",
          toml: replaceLine(
            seededToml,
            "resources_json = ",
            `resources_json = ${JSON.stringify(
              JSON.stringify([{ identifier: "not-a-uri" }]),
            )}`,
          ),
        },
        {
          label: "fragment resource URI",
          toml: replaceLine(
            seededToml,
            "resources_json = ",
            `resources_json = ${JSON.stringify(
              JSON.stringify([{ identifier: "https://api.example.test#frag" }]),
            )}`,
          ),
        },
        {
          label: "duplicate resources",
          toml: replaceLine(
            seededToml,
            "resources_json = ",
            `resources_json = ${JSON.stringify(
              JSON.stringify([
                "https://api.example.test",
                "https://api.example.test",
              ]),
            )}`,
          ),
        },
        {
          label: "bad signing algorithm",
          toml: replaceLine(
            seededToml,
            "resources_json = ",
            `resources_json = ${JSON.stringify(
              JSON.stringify([
                {
                  identifier: "https://api.example.test",
                  signingAlgorithm: "HS256",
                },
              ]),
            )}`,
          ),
        },
        {
          label: "invalid resource scope token",
          toml: replaceLine(
            seededToml,
            "resources_json = ",
            `resources_json = ${JSON.stringify(
              JSON.stringify([
                {
                  identifier: "https://api.example.test",
                  allowedScopes: ["read data"],
                },
              ]),
            )}`,
          ),
        },
        {
          label: "control character resource identifier",
          toml: replaceLine(
            seededToml,
            "resources_json = ",
            `resources_json = ${JSON.stringify(
              JSON.stringify([
                { identifier: "https://api.example.test/\u0001" },
              ]),
            )}`,
          ),
        },
        {
          label: "duplicate privilege role",
          toml: replaceLine(
            seededToml,
            "resource_privileges_json = ",
            `resource_privileges_json = ${JSON.stringify(
              JSON.stringify({
                enabled: true,
                allowedRoles: ["admin", "admin"],
              }),
            )}`,
          ),
        },
        {
          label: "duplicate registration default resource",
          toml: replaceLine(
            seededToml,
            "client_registration_default_resources = ",
            `client_registration_default_resources = ["https://api-seeded.example.test", "https://api-seeded.example.test"]`,
          ),
        },
        {
          label: "zero resource ttl",
          toml: replaceLine(
            seededToml,
            "resources_json = ",
            `resources_json = ${JSON.stringify(
              JSON.stringify([
                { identifier: "https://api.example.test", accessTokenTtl: 0 },
              ]),
            )}`,
          ),
        },
        {
          label: "unconfigured registration resource",
          toml: replaceLine(
            seededToml,
            "client_registration_default_resources = ",
            `client_registration_default_resources = ["https://missing.example.test"]`,
          ),
        },
        {
          label: "bad seed mode",
          toml: replaceLine(
            seededToml,
            "resource_seed_mode = ",
            `resource_seed_mode = "replace"`,
          ),
        },
        {
          label: "bad seed scope",
          toml: replaceLine(
            seededToml,
            "resource_seed_scope = ",
            `resource_seed_scope = "global"`,
          ),
        },
        {
          label: "bad resource privileges",
          toml: replaceLine(
            seededToml,
            "resource_privileges_json = ",
            `resource_privileges_json = ${JSON.stringify(
              JSON.stringify({ enabled: true, actions: ["approve"] }),
            )}`,
          ),
        },
        {
          label: "unknown resource field",
          toml: replaceLine(
            seededToml,
            "resources_json = ",
            `resources_json = ${JSON.stringify(
              JSON.stringify([
                {
                  identifier: "https://api.example.test",
                  unsupportedField: marker,
                },
              ]),
            )}`,
          ),
        },
        {
          label: "unknown oauth provider key",
          toml: seededToml.replace(
            "resource_seed_mode = ",
            `unknown_resource_option = "${marker}"\nresource_seed_mode = `,
          ),
        },
      ];
      for (const entry of invalidConfigs) {
        const result = await runCheck(entry.toml, oauthResourceProfile.keys.secret);
        expect(result.status, `${entry.label}: ${result.output}`).not.toBe(0);
        expect(result.output).not.toContain(oauthResourceProfile.keys.secret);
        expect(result.output).not.toContain(marker);
      }
      const validSeeded = renderBloodHostConfig(oauthResourceSeededProfile);
      expect(validSeeded).not.toContain(marker);
    });
  },
  { timeout: 900_000 },
);
