import { createHash, createHmac, generateKeyPairSync, randomBytes, sign } from "node:crypto";
import { expect, it } from "bun:test";
import { seedAuthenticatedUserForSide } from "../harness/fast-seed.js";
import { runPair, scenario, type Side } from "../harness/pair.js";
import { renderBloodHostConfig } from "../harness/blood.js";
import { referenceProfile } from "../harness/profile.js";
import { ensureSchemaTool } from "../harness/probes.js";
import { spawnSync } from "node:child_process";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import {
  oauthProviderClockToleranceProfile,
  oauthProviderConfiguredProfile,
  oauthProviderEncryptedSecretProfile,
  oauthProviderInitialTokenProfile,
  oauthProviderDisableJwtProfile,
  oauthProviderDisabledProfile,
  oauthProviderDynamicDisabledProfile,
  oauthProviderInsecureProfile,
  oauthProviderKeyRotationProfile,
  oauthProviderMappedProfile,
  oauthProviderNoOpenIdProfile,
  oauthProviderPairwiseProfile,
  oauthProviderPostLoginGateProfile,
  oauthProviderPostLoginProfile,
  oauthProviderPrefixProfile,
  oauthProviderProfile,
  oauthProviderPrivilegesProfile,
  oauthProviderSelectAccountFallbackProfile,
  oauthProviderSelectAccountProfile,
  oauthProviderSerialProfile,
  oauthProviderValidateRedirectProfile,
} from "../profiles/oauth_provider.js";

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
): Promise<{ id: string; cookie: string }> {
  const seeded = await seedAuthenticatedUserForSide(side, {
    label,
    name: `OAuth ${label}`,
    email: uniqueEmail(label),
  });
  if (seeded) return { id: seeded.userId, cookie: seeded.cookie };
  const response = await postJson(side, origin, "/sign-up/email", {
    name: `OAuth ${label}`,
    email: uniqueEmail(label),
    password: syntheticPassword(),
  });
  expect(response.status, await response.clone().text()).toBe(200);
  const body = (await response.json()) as { user: { id: string } };
  return { id: body.user.id, cookie: cookiesFromResponse(response) };
}

scenario("oauth_provider", async (s) => {
  const origin = s.profile.origin;
  const redirectUri = "https://rp.example.test/callback";

  const registration = await postJson(s.a, origin, "/oauth2/register", {
    redirect_uris: [redirectUri],
    client_name: "Consent Switcher",
    token_endpoint_auth_method: "client_secret_basic",
  });
  expect(registration.status, await registration.clone().text()).toBe(201);
  expect(registration.headers.get("cache-control")).toBe("no-store");
  const client = (await registration.json()) as {
    client_id: string;
    client_secret?: string;
    scope?: string;
    redirect_uris: string[];
  };
  expect(typeof client.client_id).toBe("string");
  expect(client.client_id.length).toBeGreaterThan(0);
  expect(typeof client.client_secret).toBe("string");
  expect(client.client_secret!.length).toBeGreaterThan(0);
  expect(client.redirect_uris).toEqual([redirectUri]);
  expect(client.scope?.split(" ")).toContain("openid");

  const user = await signUp(s.b, origin, "scenario");

  const verifier = randomBytes(32).toString("base64url");
  const challenge = createHash("sha256").update(verifier).digest("base64url");
  const state = "consent-state-1";
  const authorizeQuery = new URLSearchParams({
    client_id: client.client_id,
    redirect_uri: redirectUri,
    response_type: "code",
    scope: "openid",
    state,
    code_challenge: challenge,
    code_challenge_method: "S256",
  });
  const authorize = await s.a.request(`/oauth2/authorize?${authorizeQuery}`, {
    method: "GET",
    credentials: "omit",
    headers: { cookie: user.cookie },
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
  expect(consentLocation).toBeTruthy();
  const consentUrl = new URL(consentLocation, origin);
  expect(consentUrl.pathname).toBe("/consent");
  const oauthQuery = consentUrl.searchParams.toString();
  expect(consentUrl.searchParams.get("sig")).toBeTruthy();
  expect(consentUrl.searchParams.get("client_id")).toBe(client.client_id);

  const consent = await postJson(
    s.b,
    origin,
    "/oauth2/consent",
    { accept: true, oauth_query: oauthQuery },
    { cookie: user.cookie },
  );
  expect(consent.status, await consent.clone().text()).toBe(200);
  const consentBody = (await consent.json()) as { redirect: boolean; url: string };
  expect(consentBody.redirect).toBe(true);
  const callback = new URL(consentBody.url);
  expect(callback.searchParams.has("code")).toBe(true);
  expect(callback.searchParams.get("state")).toBe(state);
  expect(callback.searchParams.get("iss")).toBe(`${origin}/api/auth`);

  const deniedResponse = await postJson(
    s.a,
    origin,
    "/oauth2/consent",
    { accept: false, oauth_query: oauthQuery },
    { cookie: user.cookie },
  );
  expect(deniedResponse.status, await deniedResponse.clone().text()).toBe(200);
  const deniedBody = (await deniedResponse.json()) as { redirect: boolean; url: string };
  expect(deniedBody.redirect).toBe(true);
  const denied = new URL(deniedBody.url);
  expect(denied.searchParams.get("error")).toBe("access_denied");
});

function getJson(
  side: Side,
  path: string,
  headers: Record<string, string> = {},
): Promise<Response> {
  return side.request(path, {
    method: "GET",
    credentials: "omit",
    headers,
  });
}

function getWithCookie(
  side: Side,
  path: string,
  cookie: string,
): Promise<Response> {
  return side.request(path, {
    method: "GET",
    credentials: "omit",
    headers: { cookie },
  });
}

function parseRedirect(response: Response, text: string, origin: string): URL {
  const location = response.headers.get("location") ?? "";
  if (response.status === 200) {
    const body = JSON.parse(text) as { redirect?: boolean; url?: string };
    expect(body.redirect).toBe(true);
    return new URL(body.url ?? "", origin);
  }
  expect(response.status, text).toBe(302);
  return new URL(location, origin);
}

scenario("oauth_provider flows", async (s) => {
  const origin = s.profile.origin;
  const base = `${origin}/api/auth`;
  const redirectUri = "https://rp.example.test/callback";

  // Well-known metadata aliases, HEAD, 405 and server-only direct parity.
  const authMetadataPaths = [
    "~/.well-known/oauth-authorization-server/api/auth",
    "~/api/auth/.well-known/oauth-authorization-server",
  ];
  for (const path of authMetadataPaths) {
    const response = await getJson(s.a, path);
    expect(response.status, path).toBe(200);
    expect(response.headers.get("cache-control")).toBe(
      "public, max-age=15, stale-while-revalidate=15, stale-if-error=86400",
    );
    const metadata = (await response.json()) as Record<string, unknown>;
    expect(metadata.issuer).toBe(base);
    expect(metadata.authorization_endpoint).toBe(`${base}/oauth2/authorize`);
    expect(metadata.token_endpoint).toBe(`${base}/oauth2/token`);
    expect(metadata.registration_endpoint).toBe(`${base}/oauth2/register`);
    expect(metadata.jwks_uri).toBe(`${base}/jwks`);
    expect(metadata.claims_supported).toContain("sub");
    expect(metadata.userinfo_endpoint).toBe(`${base}/oauth2/userinfo`);
    expect(metadata.subject_types_supported).toEqual(["public"]);
  }
  const head = await s.a.request("~/.well-known/oauth-authorization-server/api/auth", {
    method: "HEAD",
    credentials: "omit",
  });
  expect(head.status).toBe(200);
  expect(head.headers.get("cache-control")).toContain("max-age=15");
  expect(await head.text()).toBe("");
  const postMetadata = await postJson(
    s.a,
    origin,
    "~/.well-known/oauth-authorization-server/api/auth",
    {},
  );
  expect(postMetadata.status).toBe(405);
  expect(postMetadata.headers.get("allow")).toBe("GET, HEAD");
  const openid = await getJson(s.a, "~/api/auth/.well-known/openid-configuration");
  expect(openid.status).toBe(200);
  expect(((await openid.json()) as any).end_session_endpoint).toBe(
    `${base}/oauth2/end-session`,
  );

  // Dynamic registration validation: insecure web redirect, excess scope,
  // skip_consent, native loopback and public client shape.
  const insecureWeb = await postJson(s.a, origin, "/oauth2/register", {
    redirect_uris: ["http://example.test/callback"],
  });
  expect(insecureWeb.status).toBe(400);
  expect(await insecureWeb.json()).toMatchObject({ error: "invalid_redirect_uri" });
  const missingRedirects = await postJson(s.a, origin, "/oauth2/register", {
    grant_types: ["authorization_code"],
  });
  expect(missingRedirects.status).toBe(400);
  expect(await missingRedirects.json()).toMatchObject({ error: "invalid_redirect_uri" });
  const excessScope = await postJson(s.a, origin, "/oauth2/register", {
    redirect_uris: [redirectUri],
    scope: "openid admin:all",
  });
  expect(excessScope.status).toBe(400);
  expect(await excessScope.json()).toMatchObject({ error: "invalid_scope" });
  const skipConsent = await postJson(s.a, origin, "/oauth2/register", {
    redirect_uris: [redirectUri],
    skip_consent: true,
  });
  expect(skipConsent.status).toBe(400);
  expect(await skipConsent.json()).toMatchObject({
    error: "invalid_client_metadata",
  });
  const nativeLoopback = await postJson(s.a, origin, "/oauth2/register", {
    redirect_uris: ["http://127.0.0.1:8123/cb"],
    client_name: "Native Loopback",
    application_type: "native",
  });
  expect(nativeLoopback.status, await nativeLoopback.clone().text()).toBe(201);
  const nativeClient = (await nativeLoopback.json()) as {
    client_id: string;
    application_type?: string;
  };
  expect(nativeClient.application_type).toBe("native");
  const publicRegistration = await postJson(s.a, origin, "/oauth2/register", {
    redirect_uris: ["http://localhost:9000/cb"],
    token_endpoint_auth_method: "none",
    application_type: "native",
  });
  expect(publicRegistration.status).toBe(201);
  const publicClient = (await publicRegistration.json()) as {
    client_id: string;
    client_secret?: string;
  };
  expect(publicClient.client_secret).toBeUndefined();

  // Dynamic registration filters requested grants to the mutually supported set.
  const filteredGrants = await postJson(s.a, origin, "/oauth2/register", {
    redirect_uris: [redirectUri],
    grant_types: ["authorization_code", "urn:example:unsupported"],
  });
  expect(filteredGrants.status, await filteredGrants.clone().text()).toBe(201);
  const filteredClient = (await filteredGrants.json()) as {
    grant_types: string[];
    response_types: string[];
  };
  expect(filteredClient.grant_types).toEqual(["authorization_code"]);
  expect(filteredClient.response_types).toEqual(["code"]);
  const unsupportedOnly = await postJson(s.a, origin, "/oauth2/register", {
    redirect_uris: [redirectUri],
    grant_types: ["urn:example:unsupported"],
  });
  expect(unsupportedOnly.status).toBe(400);
  expect(await unsupportedOnly.json()).toMatchObject({
    error: "invalid_client_metadata",
  });
  const anonClientCredentials = await postJson(s.a, origin, "/oauth2/register", {
    redirect_uris: [redirectUri],
    grant_types: ["client_credentials", "urn:example:unsupported"],
  });
  expect(anonClientCredentials.status).toBe(400);
  expect(await anonClientCredentials.json()).toMatchObject({
    error: "invalid_client_metadata",
    error_description:
      "client_credentials grant requires authenticated registration",
  });

  const user = await signUp(s.b, origin, "flows");
  const authedClientCredentials = await postJson(
    s.a,
    origin,
    "/oauth2/register",
    {
      redirect_uris: [redirectUri],
      grant_types: ["client_credentials", "urn:example:unsupported"],
    },
    { cookie: user.cookie },
  );
  expect(
    authedClientCredentials.status,
    await authedClientCredentials.clone().text(),
  ).toBe(201);
  const authedCcClient = (await authedClientCredentials.json()) as {
    grant_types: string[];
    response_types?: string[];
  };
  expect(authedCcClient.grant_types).toEqual(["client_credentials"]);
  expect(authedCcClient.response_types).toBeUndefined();

  // Authorize error paths: tampered query, excess scope, untrusted redirect,
  // prompt=none without login, stale max_age.
  const verifier = randomBytes(32).toString("base64url");
  const challenge = createHash("sha256").update(verifier).digest("base64url");
  const authQuery = new URLSearchParams({
    client_id: nativeClient.client_id,
    redirect_uri: "http://127.0.0.1:8123/cb",
    response_type: "code",
    scope: "openid",
    state: "flows-state",
    code_challenge: challenge,
    code_challenge_method: "S256",
  });
  const authorize = await getWithCookie(
    s.a,
    `/oauth2/authorize?${authQuery}`,
    user.cookie,
  );
  const authorizeText = await authorize.clone().text();
  const consentUrl = parseRedirect(authorize, authorizeText, origin);
  expect(consentUrl.pathname).toBe("/consent");
  const signedQuery = consentUrl.searchParams.toString();
  const tampered = new URLSearchParams(signedQuery);
  tampered.set("scope", "openid email");
  const tamperedResponse = await postJson(
    s.a,
    origin,
    "/oauth2/consent",
    { accept: true, oauth_query: tampered.toString() },
    { cookie: user.cookie },
  );
  expect(tamperedResponse.status).toBe(400);
  expect(await tamperedResponse.json()).toMatchObject({ error: "invalid_signature" });

  const consentEscalation = await postJson(
    s.a,
    origin,
    "/oauth2/consent",
    { accept: true, scope: "openid email", oauth_query: signedQuery },
    { cookie: user.cookie },
  );
  expect(consentEscalation.status).toBe(400);
  expect(await consentEscalation.json()).toMatchObject({
    error: "invalid_request",
    error_description: "Scope not originally requested",
  });

  const excessAuthQuery = new URLSearchParams(authQuery);
  excessAuthQuery.set("scope", "openid unknown");
  const excessAuth = await getWithCookie(
    s.a,
    `/oauth2/authorize?${excessAuthQuery}`,
    user.cookie,
  );
  const excessAuthUrl = parseRedirect(
    excessAuth,
    await excessAuth.clone().text(),
    origin,
  );
  expect(excessAuthUrl.searchParams.get("error")).toBe("invalid_scope");
  expect(excessAuthUrl.searchParams.get("state")).toBe("flows-state");

  const untrustedRedirect = new URLSearchParams(authQuery);
  untrustedRedirect.set("redirect_uri", "https://evil.example.test/cb");
  const untrustedAuth = await getWithCookie(
    s.a,
    `/oauth2/authorize?${untrustedRedirect}`,
    user.cookie,
  );
  const untrustedUrl = parseRedirect(
    untrustedAuth,
    await untrustedAuth.clone().text(),
    origin,
  );
  expect(untrustedUrl.pathname).toBe("/api/auth/error");
  expect(untrustedUrl.searchParams.get("error")).toBe("invalid_redirect");
  expect(untrustedUrl.toString()).not.toContain("evil.example.test");

  const promptNoneQuery = new URLSearchParams(authQuery);
  promptNoneQuery.set("prompt", "none");
  const promptNone = await getJson(s.a, `/oauth2/authorize?${promptNoneQuery}`);
  const promptNoneUrl = parseRedirect(
    promptNone,
    await promptNone.clone().text(),
    origin,
  );
  expect(promptNoneUrl.searchParams.get("error")).toBe("login_required");
  expect(promptNoneUrl.searchParams.get("state")).toBe("flows-state");

  const maxAgeQuery = new URLSearchParams(authQuery);
  maxAgeQuery.set("max_age", "0");
  const maxAge = await getWithCookie(
    s.a,
    `/oauth2/authorize?${maxAgeQuery}`,
    user.cookie,
  );
  const maxAgeUrl = parseRedirect(maxAge, await maxAge.clone().text(), origin);
  expect(maxAgeUrl.pathname).toBe("/login");
  expect(maxAgeUrl.searchParams.get("sig")).toBeTruthy();
  expect(maxAgeUrl.searchParams.get("max_age")).toBe("0");

  // Accept consent and verify the persisted consent and authorization code row.
  const accepted = await postJson(
    s.a,
    origin,
    "/oauth2/consent",
    { accept: true, oauth_query: signedQuery },
    { cookie: user.cookie },
  );
  expect(accepted.status).toBe(200);
  const acceptedBody = (await accepted.json()) as { redirect: boolean; url: string };
  const callback = new URL(acceptedBody.url);
  const code = callback.searchParams.get("code")!;
  expect(code.length).toBeGreaterThan(0);
  const codeRows = await s.db.query(
    'SELECT "identifier", "value", "expiresAt" FROM "verification" WHERE "identifier" = $1',
    [createHash("sha256").update(code).digest("base64url")],
  );
  expect(codeRows.rows).toHaveLength(1);
  const codeValue = JSON.parse(String(codeRows.rows[0].value)) as {
    type: string;
    query: Record<string, unknown>;
    userId: string;
    sessionId: string;
    authTime: number;
    resource: string[];
  };
  expect(codeValue.type).toBe("authorization_code");
  expect(codeValue.userId).toBe(user.id);
  expect(codeValue.query.client_id).toBe(nativeClient.client_id);
  expect(codeValue.query.redirect_uri).toBe("http://127.0.0.1:8123/cb");
  expect(codeValue.query.scope).toBe("openid");
  expect(codeValue.query.state).toBe("flows-state");
  expect(codeValue.query.code_challenge).toBe(challenge);
  expect(codeValue.resource).toEqual([]);
  expect(typeof codeValue.authTime).toBe("number");
  expect(codeValue.sessionId.length).toBeGreaterThan(0);

  const consentsResponse = await getWithCookie(
    s.a,
    "/oauth2/get-consents",
    user.cookie,
  );
  expect(consentsResponse.status).toBe(200);
  const consents = (await consentsResponse.json()) as Array<{
    id: string;
    clientId: string;
    userId: string;
    scopes: string[];
    requestedUserInfoClaims: string[];
  }>;
  expect(consents).toHaveLength(1);
  expect(consents[0]).toMatchObject({
    clientId: nativeClient.client_id,
    userId: user.id,
    scopes: ["openid"],
    requestedUserInfoClaims: [],
  });
  const consentId = consents[0]!.id;
  const fetchedConsent = await getWithCookie(
    s.a,
    `/oauth2/get-consent?id=${consentId}`,
    user.cookie,
  );
  expect(fetchedConsent.status).toBe(200);
  expect(((await fetchedConsent.json()) as any).id).toBe(consentId);
  const badConsentUpdate = await postJson(
    s.a,
    origin,
    "/oauth2/update-consent",
    { id: consentId, update: { scopes: ["admin:all"] } },
    { cookie: user.cookie },
  );
  expect(badConsentUpdate.status).toBe(400);
  const goodConsentUpdate = await postJson(
    s.a,
    origin,
    "/oauth2/update-consent",
    { id: consentId, update: { scopes: ["openid", "profile"] } },
    { cookie: user.cookie },
  );
  expect(goodConsentUpdate.status, await goodConsentUpdate.clone().text()).toBe(200);
  expect(((await goodConsentUpdate.json()) as any).scopes).toEqual([
    "openid",
    "profile",
  ]);
  const otherUser = await signUp(s.a, origin, "other");
  const foreignConsent = await getWithCookie(
    s.a,
    `/oauth2/get-consent?id=${consentId}`,
    otherUser.cookie,
  );
  expect(foreignConsent.status).toBe(401);
  const foreignUpdate = await postJson(
    s.a,
    origin,
    "/oauth2/update-consent",
    { id: consentId, update: { scopes: ["openid"] } },
    { cookie: otherUser.cookie },
  );
  expect(foreignUpdate.status).toBe(401);
  const deletedConsent = await postJson(
    s.a,
    origin,
    "/oauth2/delete-consent",
    { id: consentId },
    { cookie: user.cookie },
  );
  expect(deletedConsent.status).toBe(200);
  expect(await deletedConsent.text()).toBe("");

  // Client lifecycle over HTTP: create, read, list, update, rotate, delete.
  const createdResponse = await postJson(
    s.a,
    origin,
    "/oauth2/create-client",
    {
      redirect_uris: [redirectUri],
      client_name: "Owner Client",
      scope: "openid profile",
    },
    { cookie: user.cookie },
  );
  expect(createdResponse.status, await createdResponse.clone().text()).toBe(201);
  const created = (await createdResponse.json()) as {
    client_id: string;
    client_secret: string;
    client_name: string;
    scope: string;
  };
  expect(created.client_secret.length).toBeGreaterThan(0);
  expect(created.client_name).toBe("Owner Client");
  expect(created.scope).toBe("openid profile");
  const secretRows = await s.db.query(
    'SELECT "clientSecret" FROM "oauthClient" WHERE "clientId" = $1',
    [created.client_id],
  );
  expect(secretRows.rows).toHaveLength(1);
  expect(secretRows.rows[0].clientSecret).not.toBe(created.client_secret);
  expect(secretRows.rows[0].clientSecret).toBe(
    createHash("sha256").update(created.client_secret).digest("base64url"),
  );
  const fetchedClient = await getWithCookie(
    s.a,
    `/oauth2/get-client?client_id=${created.client_id}`,
    user.cookie,
  );
  expect(fetchedClient.status).toBe(200);
  const fetchedClientBody = (await fetchedClient.json()) as any;
  expect(fetchedClientBody.client_secret).toBeUndefined();
  expect(fetchedClientBody.client_name).toBe("Owner Client");
  const publicFetched = await getWithCookie(
    s.a,
    `/oauth2/public-client?client_id=${created.client_id}`,
    user.cookie,
  );
  expect(publicFetched.status).toBe(200);
  const publicFetchedBody = (await publicFetched.json()) as any;
  expect(publicFetchedBody.client_id).toBe(created.client_id);
  expect(publicFetchedBody.client_secret).toBeUndefined();
  expect(publicFetchedBody.redirect_uris).toEqual([]);
  const listClients = await getWithCookie(
    s.a,
    "/oauth2/get-clients",
    user.cookie,
  );
  expect(listClients.status).toBe(200);
  const clientList = (await listClients.json()) as any[];
  expect(clientList.some((entry) => entry.client_id === created.client_id)).toBe(true);
  const foreignGet = await getWithCookie(
    s.a,
    `/oauth2/get-client?client_id=${created.client_id}`,
    otherUser.cookie,
  );
  expect(foreignGet.status).toBe(401);
  const updatedClient = await postJson(
    s.a,
    origin,
    "/oauth2/update-client",
    {
      client_id: created.client_id,
      update: {
        client_name: "Renamed Client",
        redirect_uris: ["https://rp.example.test/renamed"],
      },
    },
    { cookie: user.cookie },
  );
  expect(updatedClient.status, await updatedClient.clone().text()).toBe(200);
  const updatedBody = (await updatedClient.json()) as any;
  expect(updatedBody.client_name).toBe("Renamed Client");
  expect(updatedBody.redirect_uris).toEqual(["https://rp.example.test/renamed"]);
  expect(updatedBody.client_secret).toBeUndefined();
  const rotatedResponse = await postJson(
    s.a,
    origin,
    "/oauth2/client/rotate-secret",
    { client_id: created.client_id },
    { cookie: user.cookie },
  );
  expect(rotatedResponse.status, await rotatedResponse.clone().text()).toBe(200);
  expect(rotatedResponse.headers.get("cache-control")).toBe("no-store");
  const rotated = (await rotatedResponse.json()) as any;
  expect(rotated.client_secret).toBeTruthy();
  expect(rotated.client_secret).not.toBe(created.client_secret);
  const ownedPublicResponse = await postJson(
    s.a,
    origin,
    "/oauth2/create-client",
    {
      redirect_uris: [redirectUri],
      token_endpoint_auth_method: "none",
    },
    { cookie: user.cookie },
  );
  expect(ownedPublicResponse.status).toBe(201);
  const ownedPublic = (await ownedPublicResponse.json()) as any;
  expect(ownedPublic.client_secret).toBeUndefined();
  const publicRotate = await postJson(
    s.a,
    origin,
    "/oauth2/client/rotate-secret",
    { client_id: ownedPublic.client_id },
    { cookie: user.cookie },
  );
  expect(publicRotate.status).toBe(400);
  expect(await publicRotate.json()).toMatchObject({ error: "invalid_client" });
  const deleteClient = await postJson(
    s.a,
    origin,
    "/oauth2/delete-client",
    { client_id: created.client_id },
    { cookie: user.cookie },
  );
  expect(deleteClient.status).toBe(200);
  const afterDelete = await getWithCookie(
    s.a,
    `/oauth2/get-client?client_id=${created.client_id}`,
    user.cookie,
  );
  expect(afterDelete.status).toBe(404);

  // Public client prelogin requires a signed query bound to the same client.
  const preloginQuery = new URLSearchParams({
    client_id: nativeClient.client_id,
    redirect_uri: "http://127.0.0.1:8123/cb",
    response_type: "code",
    scope: "openid",
    state: "prelogin",
    code_challenge: challenge,
    code_challenge_method: "S256",
  });
  const preloginAuthorize = await getWithCookie(
    s.a,
    `/oauth2/authorize?${preloginQuery}`,
    user.cookie,
  );
  const preloginConsentUrl = parseRedirect(
    preloginAuthorize,
    await preloginAuthorize.clone().text(),
    origin,
  );
  const preloginSigned = preloginConsentUrl.searchParams.toString();
  const prelogin = await postJson(s.a, origin, "/oauth2/public-client-prelogin", {
    client_id: nativeClient.client_id,
    oauth_query: preloginSigned,
  });
  expect(prelogin.status).toBe(200);
  const preloginBody = (await prelogin.json()) as any;
  expect(preloginBody.client_id).toBe(nativeClient.client_id);
  expect(preloginBody.client_secret).toBeUndefined();
  const preloginWrongClient = await postJson(
    s.a,
    origin,
    "/oauth2/public-client-prelogin",
    {
      client_id: publicClient.client_id,
      oauth_query: preloginSigned,
    },
  );
  expect(preloginWrongClient.status).toBe(401);
  expect(await preloginWrongClient.json()).toMatchObject({
    error: "invalid_client",
  });
  const preloginBadSig = await postJson(
    s.a,
    origin,
    "/oauth2/public-client-prelogin",
    {
      client_id: nativeClient.client_id,
      oauth_query: "client_id=x&sig=bad&exp=9999999999",
    },
  );
  expect(preloginBadSig.status).toBe(400);
  expect(await preloginBadSig.json()).toMatchObject({
    error: "invalid_signature",
  });

  // Direct server-only metadata and typed facade/direct probes.
  const metadataDirect = (await s.a.direct(
    "oauthProvider.direct.getOAuthServerConfig",
    {},
  )) as { ok: boolean; status: number; value: any };
  expect(metadataDirect.ok).toBe(true);
  expect(metadataDirect.status).toBe(200);
  expect(metadataDirect.value.issuer).toBe(base);
  const metadataFacade = (await s.a.direct(
    "oauthProvider.facade.getOAuthServerConfig",
    {},
  )) as { ok: boolean; status: number; value: any };
  expect(metadataFacade).toMatchObject({ ok: true, status: 200 });
  expect(metadataFacade.value.token_endpoint).toBe(`${base}/oauth2/token`);
  const openIdDirect = (await s.a.direct(
    "oauthProvider.direct.getOpenIdConfig",
    {},
  )) as { ok: boolean; status: number; value: any };
  expect(openIdDirect).toMatchObject({ ok: true, status: 200 });
  expect(openIdDirect.value.end_session_endpoint).toBe(
    `${base}/oauth2/end-session`,
  );
  expect(openIdDirect.value.claims_supported).toContain("email");
  const openIdFacade = (await s.a.direct(
    "oauthProvider.facade.getOpenIdConfig",
    {},
  )) as { ok: boolean; status: number; value: any };
  expect(openIdFacade).toMatchObject({ ok: true, status: 200 });
  expect(openIdFacade.value.userinfo_endpoint).toBe(`${base}/oauth2/userinfo`);
  const registerFacade = (await s.a.direct(
    "oauthProvider.facade.registerOAuthClient",
    { body: { redirect_uris: [redirectUri], client_name: "Facade Client" } },
  )) as { ok: boolean; status: number; value: any };
  expect(registerFacade).toMatchObject({ ok: true, status: 200 });
  expect(registerFacade.value.client_id).toBeTruthy();
  const registerDirect = (await s.a.direct(
    "oauthProvider.direct.registerOAuthClient",
    { body: { redirect_uris: [redirectUri], client_name: "Direct Client" } },
  )) as { ok: boolean; status: number; value: any };
  expect(registerDirect).toMatchObject({ ok: true, status: 201 });
  expect(registerDirect.value.client_secret).toBeTruthy();
  const adminDirect = (await s.a.direct(
    "oauthProvider.direct.adminCreateOAuthClient",
    {
      cookie: user.cookie,
      body: { redirect_uris: [redirectUri], client_name: "Admin Direct" },
    },
  )) as { ok: boolean; status: number; value: any };
  expect(adminDirect).toMatchObject({ ok: true, status: 201 });
  expect(adminDirect.value.client_credentials_scopes).toEqual([]);
  const adminFacade = (await s.a.direct(
    "oauthProvider.facade.adminCreateOAuthClient",
    {
      cookie: user.cookie,
      body: { redirect_uris: [redirectUri], client_name: "Admin Facade" },
    },
  )) as { ok: boolean; status: number; value: any };
  expect(adminFacade).toMatchObject({ ok: true, status: 200 });
  expect(adminFacade.value.client_credentials_scopes).toEqual([]);
  const adminUpdateDirect = (await s.a.direct(
    "oauthProvider.direct.adminUpdateOAuthClient",
    {
      cookie: user.cookie,
      body: {
        client_id: adminDirect.value.client_id,
        update: { client_name: "Admin Direct Updated" },
      },
    },
  )) as { ok: boolean; status: number; value: any };
  expect(adminUpdateDirect).toMatchObject({ ok: true, status: 200 });
  expect(adminUpdateDirect.value.client_name).toBe("Admin Direct Updated");
  const getClientDirect = (await s.a.direct(
    "oauthProvider.direct.getOAuthClient",
    { cookie: user.cookie, query: { client_id: adminDirect.value.client_id } },
  )) as { ok: boolean; status: number; value: any };
  expect(getClientDirect).toMatchObject({ ok: true, status: 200 });
  expect(getClientDirect.value.client_id).toBe(adminDirect.value.client_id);
  expect(getClientDirect.value.client_secret).toBeUndefined();
  const publicPreloginFacade = (await s.a.direct(
    "oauthProvider.facade.getOAuthClientPublicPrelogin",
    {
      body: {
        client_id: nativeClient.client_id,
        oauth_query: preloginSigned,
      },
    },
  )) as { ok: boolean; status: number; value: any };
  expect(publicPreloginFacade).toMatchObject({ ok: true, status: 200 });
  expect(publicPreloginFacade.value.client_id).toBe(nativeClient.client_id);

  const disabledRotate = (await s.a.direct(
    "oauthProvider.direct.rotateClientKeys",
    {
      body: {
        client_assertion: "x",
        client_assertion_type:
          "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        jwks: { keys: [{}] },
      },
    },
  )) as { ok: boolean; status: number; code: string };
  expect(disabledRotate).toMatchObject({
    ok: false,
    status: 403,
    code: "access_denied",
  });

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
      }>;
      public_types: string[];
    };
    expect(summary.features).toContain("oauth_provider");
    const oauthOps = summary.operations.filter((op) =>
      [
        "adminCreateOAuthClient",
        "adminUpdateOAuthClient",
        "createOAuthClient",
        "deleteOAuthClient",
        "deleteOAuthConsent",
        "getOAuthClient",
        "getOAuthClientPublic",
        "getOAuthClientPublicPrelogin",
        "getOAuthClients",
        "getOAuthConsent",
        "getOAuthConsents",
        "getOAuthServerConfig",
        "getOpenIdConfig",
        "oauth2Authorize",
        "oauth2AuthorizePost",
        "oauth2Consent",
        "oauth2Continue",
        "registerOAuthClient",
        "rotateClientKeys",
        "rotateClientSecret",
        "updateOAuthClient",
        "updateOAuthConsent",
      ].includes(op.id),
    );
    expect(oauthOps).toHaveLength(22);
    const byId = new Map(oauthOps.map((op) => [op.id, op]));
    expect(byId.get("oauth2Authorize")).toMatchObject({
      method: "GET",
      path: "/oauth2/authorize",
      visibility: "public",
    });
    expect(byId.get("oauth2AuthorizePost")).toMatchObject({
      method: "POST",
      path: "/oauth2/authorize",
      visibility: "public",
    });
    for (const privateId of [
      "adminCreateOAuthClient",
      "adminUpdateOAuthClient",
      "getOAuthServerConfig",
      "getOpenIdConfig",
    ]) {
      expect(byId.get(privateId)?.visibility).toBe("private");
      expect(byId.get(privateId)?.policy).toBe("trusted");
    }
    expect(summary.public_types).toContain("OAuthProviderRedirectOutput");
    expect(summary.public_types).toContain("OAuthProviderClientOutput");
    expect(summary.public_types).toContain("OAuthProviderConsentOutput");
  }

  // Private probe operations are never mounted on public HTTP.
  for (const operation of [
    "oauthProvider.facade.adminCreateOAuthClient",
    "oauthProvider.direct.adminCreateOAuthClient",
    "oauthProvider.facade.getOAuthServerConfig",
    "oauthProvider.direct.getOpenIdConfig",
  ]) {
    const response = await postJson(s.a, origin, `/${operation}`, {});
    expect(response.status, operation).toBe(404);
  }
});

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

it(
  "oauth_provider rotate client keys with client assertion",
  async () => {
    await runPair(oauthProviderKeyRotationProfile, async (s) => {
      const origin = s.profile.origin;
      const base = `${origin}/api/auth`;
      const redirectUri = "https://rp.example.test/callback";
      const user = await signUp(s.b, origin, "rotate");
      const oldPair = generateKeyPairSync("ed25519");
      const newPair = generateKeyPairSync("ed25519");
      const oldJwk = ed25519Jwk(oldPair.publicKey, "old-key");
      const newJwk = ed25519Jwk(newPair.publicKey, "new-key");
      const created = (await s.a.direct(
        "oauthProvider.direct.adminCreateOAuthClient",
        {
          cookie: user.cookie,
          body: {
            redirect_uris: [redirectUri],
            token_endpoint_auth_method: "private_key_jwt",
            jwks: { keys: [oldJwk] },
          },
        },
      )) as { ok: boolean; status: number; value: any };
      expect(created, JSON.stringify(created)).toMatchObject({
        ok: true,
        status: 201,
      });
      expect(created.value.client_secret).toBeUndefined();
      const clientId = created.value.client_id as string;
      const audience = `${base}/oauth2/client/rotate-keys`;
      const now = Math.floor(Date.now() / 1000);
      const futureNbfAssertion = signClientAssertion(
        oldPair.privateKey,
        { alg: "EdDSA", kid: "old-key", typ: "JWT" },
        {
          iss: clientId,
          sub: clientId,
          aud: audience,
          iat: now,
          nbf: now + 5,
          exp: now + 60,
          jti: randomBytes(12).toString("hex"),
        },
      );
      const futureNbf = (await s.a.direct(
        "oauthProvider.direct.rotateClientKeys",
        {
          body: {
            client_assertion: futureNbfAssertion,
            client_assertion_type:
              "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            jwks: { keys: [newJwk] },
          },
        },
      )) as {
        ok: boolean;
        status: number;
        code: string;
        message: string;
        headers?: Array<[string, string]>;
      };
      expect(futureNbf).toMatchObject({
        ok: false,
        status: 401,
        code: "invalid_client",
        message: "client assertion signature verification failed",
      });
      expect(
        futureNbf.headers?.some(([name]) => name === "www-authenticate"),
      ).toBe(true);
      const malformedNbfAssertion = signClientAssertion(
        oldPair.privateKey,
        { alg: "EdDSA", kid: "old-key", typ: "JWT" },
        {
          iss: clientId,
          sub: clientId,
          aud: audience,
          iat: now,
          nbf: "soon",
          exp: now + 60,
          jti: randomBytes(12).toString("hex"),
        },
      );
      const malformedNbf = (await s.a.direct(
        "oauthProvider.direct.rotateClientKeys",
        {
          body: {
            client_assertion: malformedNbfAssertion,
            client_assertion_type:
              "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            jwks: { keys: [newJwk] },
          },
        },
      )) as { ok: boolean; status: number; code: string };
      expect(malformedNbf).toMatchObject({
        ok: false,
        status: 401,
        code: "invalid_client",
      });
      const expiredAssertion = signClientAssertion(
        oldPair.privateKey,
        { alg: "EdDSA", kid: "old-key", typ: "JWT" },
        {
          iss: clientId,
          sub: clientId,
          aud: audience,
          iat: now - 120,
          exp: now - 30,
          jti: randomBytes(12).toString("hex"),
        },
      );
      const expired = (await s.a.direct(
        "oauthProvider.direct.rotateClientKeys",
        {
          body: {
            client_assertion: expiredAssertion,
            client_assertion_type:
              "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            jwks: { keys: [newJwk] },
          },
        },
      )) as { ok: boolean; status: number; code: string };
      expect(expired).toMatchObject({
        ok: false,
        status: 401,
        code: "invalid_client",
      });
      const missingExpAssertion = signClientAssertion(
        oldPair.privateKey,
        { alg: "EdDSA", kid: "old-key", typ: "JWT" },
        {
          iss: clientId,
          sub: clientId,
          aud: audience,
          iat: now,
          jti: randomBytes(12).toString("hex"),
        },
      );
      const missingExp = (await s.a.direct(
        "oauthProvider.direct.rotateClientKeys",
        {
          body: {
            client_assertion: missingExpAssertion,
            client_assertion_type:
              "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            jwks: { keys: [newJwk] },
          },
        },
      )) as {
        ok: boolean;
        status: number;
        code: string;
        message: string;
        headers?: Array<[string, string]>;
      };
      expect(missingExp).toMatchObject({
        ok: false,
        status: 400,
        code: "invalid_client",
        message: "client assertion must include exp claim",
      });
      expect(
        missingExp.headers?.some(([name]) => name === "www-authenticate"),
      ).toBe(false);
      const assertionOne = signClientAssertion(
        oldPair.privateKey,
        { alg: "EdDSA", kid: "old-key", typ: "JWT" },
        {
          iss: clientId,
          sub: clientId,
          aud: audience,
          iat: now,
          nbf: now - 5,
          exp: now + 60,
          jti: randomBytes(12).toString("hex"),
        },
      );
      const rotated = (await s.a.direct(
        "oauthProvider.direct.rotateClientKeys",
        {
          body: {
            client_assertion: assertionOne,
            client_assertion_type:
              "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            jwks: { keys: [oldJwk, newJwk] },
          },
        },
      )) as { ok: boolean; status: number; value: any };
      expect(rotated, JSON.stringify(rotated)).toMatchObject({
        ok: true,
        status: 200,
      });
      expect(rotated.value.client_id).toBe(clientId);
      expect(rotated.value.jwks.keys[1].kid).toBe("new-key");
      const stored = await s.db.query(
        'SELECT "jwks" FROM "oauthClient" WHERE "clientId" = $1',
        [clientId],
      );
      expect(JSON.parse(String(stored.rows[0].jwks)).keys).toHaveLength(2);
      const replay = (await s.a.direct(
        "oauthProvider.direct.rotateClientKeys",
        {
          body: {
            client_assertion: assertionOne,
            client_assertion_type:
              "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            jwks: { keys: [oldJwk] },
          },
        },
      )) as { ok: boolean; status: number; code: string; message: string };
      expect(replay).toMatchObject({ ok: false, status: 400 });
      expect(replay.code).toBe("invalid_client");
      expect(replay.message).toContain("jti has already been used");
      const newAssertion = signClientAssertion(
        newPair.privateKey,
        { alg: "EdDSA", kid: "new-key", typ: "JWT" },
        {
          iss: clientId,
          sub: clientId,
          aud: audience,
          iat: now,
          exp: now + 60,
          jti: randomBytes(12).toString("hex"),
        },
      );
      const droppedOld = (await s.a.direct(
        "oauthProvider.direct.rotateClientKeys",
        {
          body: {
            client_assertion: newAssertion,
            client_assertion_type:
              "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            jwks: { keys: [newJwk] },
          },
        },
      )) as { ok: boolean; status: number; value: any };
      expect(droppedOld, JSON.stringify(droppedOld)).toMatchObject({
        ok: true,
        status: 200,
      });
      expect(droppedOld.value.jwks.keys).toHaveLength(1);
      const staleKeyAssertion = signClientAssertion(
        oldPair.privateKey,
        { alg: "EdDSA", kid: "old-key", typ: "JWT" },
        {
          iss: clientId,
          sub: clientId,
          aud: audience,
          iat: now,
          exp: now + 60,
          jti: randomBytes(12).toString("hex"),
        },
      );
      const stale = (await s.a.direct(
        "oauthProvider.direct.rotateClientKeys",
        {
          body: {
            client_assertion: staleKeyAssertion,
            client_assertion_type:
              "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            jwks: { keys: [oldJwk] },
          },
        },
      )) as {
        ok: boolean;
        status: number;
        code: string;
        headers?: Array<[string, string]>;
      };
      expect(stale).toMatchObject({ ok: false, status: 401, code: "invalid_client" });
      expect(stale.headers?.some(([name]) => name === "www-authenticate")).toBe(
        true,
      );
      const facadeAssertion = signClientAssertion(
        newPair.privateKey,
        { alg: "EdDSA", kid: "new-key", typ: "JWT" },
        {
          iss: clientId,
          sub: clientId,
          aud: audience,
          iat: now,
          exp: now + 60,
          jti: randomBytes(12).toString("hex"),
        },
      );
      const facadeRotate = (await s.a.direct(
        "oauthProvider.facade.rotateClientKeys",
        {
          body: {
            client_assertion: facadeAssertion,
            client_assertion_type:
              "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            jwks: { keys: [oldJwk, newJwk] },
          },
        },
      )) as { ok: boolean; status: number; value: any };
      expect(facadeRotate, JSON.stringify(facadeRotate)).toMatchObject({
        ok: true,
        status: 200,
      });
      expect(facadeRotate.value.jwks.keys).toHaveLength(2);

      // Concurrent rotation across hosts: hold the row lock so both writers
      // verify against the old JWKS and reach the CAS UPDATE, then release;
      // one CAS wins and the stale writer receives 409.
      const raceCreated = (await s.a.direct(
        "oauthProvider.direct.adminCreateOAuthClient",
        {
          cookie: user.cookie,
          body: {
            redirect_uris: [redirectUri],
            token_endpoint_auth_method: "private_key_jwt",
            jwks: { keys: [oldJwk] },
          },
        },
      )) as { ok: boolean; status: number; value: any };
      expect(raceCreated).toMatchObject({ ok: true, status: 201 });
      const raceClientId = raceCreated.value.client_id as string;
      const raceAssertionA = signClientAssertion(
        oldPair.privateKey,
        { alg: "EdDSA", kid: "old-key", typ: "JWT" },
        {
          iss: raceClientId,
          sub: raceClientId,
          aud: audience,
          iat: now,
          exp: now + 60,
          jti: randomBytes(12).toString("hex"),
        },
      );
      const raceAssertionB = signClientAssertion(
        oldPair.privateKey,
        { alg: "EdDSA", kid: "old-key", typ: "JWT" },
        {
          iss: raceClientId,
          sub: raceClientId,
          aud: audience,
          iat: now,
          exp: now + 60,
          jti: randomBytes(12).toString("hex"),
        },
      );
      const raceBodyA = {
        client_assertion: raceAssertionA,
        client_assertion_type:
          "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        jwks: { keys: [newJwk] },
      };
      const raceBodyB = {
        client_assertion: raceAssertionB,
        client_assertion_type:
          "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        jwks: { keys: [newJwk] },
      };
      const lockClient = await s.db.connect();
      let raceA: unknown = null;
      let raceB: unknown = null;
      try {
        await lockClient.query("BEGIN");
        await lockClient.query(
          'SELECT 1 FROM "oauthClient" WHERE "clientId" = $1 FOR UPDATE',
          [raceClientId],
        );
        const pending = Promise.all([
          s.a.direct("oauthProvider.direct.rotateClientKeys", {
            body: raceBodyA,
          }),
          s.b.direct("oauthProvider.direct.rotateClientKeys", {
            body: raceBodyB,
          }),
        ]);
        await new Promise((resolve) => setTimeout(resolve, 400));
        await lockClient.query("COMMIT");
        [raceA, raceB] = await pending;
      } finally {
        await lockClient.query("ROLLBACK").catch(() => {});
        lockClient.release();
      }
      const raceStatuses = [
        (raceA as { status: number }).status,
        (raceB as { status: number }).status,
      ].sort((left, right) => left - right);
      expect(raceStatuses[0], JSON.stringify([raceA, raceB])).toBe(200);
      expect(raceStatuses[1], JSON.stringify([raceA, raceB])).toBe(409);
    });
  },
  { timeout: 600_000 },
);

async function signUpWithEmail(
  side: Side,
  origin: string,
  label: string,
  email: string,
): Promise<{ id: string; cookie: string }> {
  const seeded = await seedAuthenticatedUserForSide(side, {
    label,
    name: `OAuth ${label}`,
    email,
  });
  if (seeded) return { id: seeded.userId, cookie: seeded.cookie };
  const response = await postJson(side, origin, "/sign-up/email", {
    name: `OAuth ${label}`,
    email,
    password: syntheticPassword(),
  });
  expect(response.status, await response.clone().text()).toBe(200);
  const body = (await response.json()) as { user: { id: string } };
  return { id: body.user.id, cookie: cookiesFromResponse(response) };
}

it(
  "oauth_provider disabled and profile-specific configuration",
  async () => {
    await runPair(oauthProviderDisabledProfile, async (s) => {
      for (const [path, method] of [
        ["/oauth2/register", "POST"],
        ["/oauth2/authorize", "GET"],
        ["/oauth2/consent", "POST"],
        ["/oauth2/continue", "POST"],
        ["/oauth2/create-client", "POST"],
        ["/oauth2/get-clients", "GET"],
        ["/oauth2/get-consent", "GET"],
      ] as const) {
        const response =
          method === "GET"
            ? await s.a.request(path, {
                method,
                credentials: "omit",
              })
            : await s.a.request(path, {
                method,
                credentials: "omit",
                headers: { "content-type": "application/json" },
                body: "{}",
              });
        expect(response.status, path).toBe(404);
      }
      const tables = (await s.a.direct("fixture.tables", {})) as string[];
      for (const table of ["oauthClient", "oauthConsent", "oauthClientAssertion"]) {
        expect(tables).not.toContain(table);
      }
      const existing = await s.db.query(
        "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public' AND table_name IN ('oauthClient','oauthConsent','oauthClientAssertion')",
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
          summary.operations.some((op) => op.id === "registerOAuthClient"),
        ).toBe(false);
        expect(
          summary.operations.some((op) => op.id === "oauth2Authorize"),
        ).toBe(false);
      }
      const metadata = await getJson(
        s.a,
        "~/.well-known/oauth-authorization-server/api/auth",
      );
      expect(metadata.status).toBe(404);
    });

    await runPair(oauthProviderDynamicDisabledProfile, async (s) => {
      const origin = s.profile.origin;
      const registration = await postJson(s.a, origin, "/oauth2/register", {
        redirect_uris: ["https://rp.example.test/callback"],
      });
      expect(registration.status).toBe(403);
      expect(await registration.json()).toMatchObject({
        error: "access_denied",
        error_description: "Client registration is disabled",
      });
      const metadata = await getJson(
        s.a,
        "~/.well-known/oauth-authorization-server/api/auth",
      );
      expect(metadata.status).toBe(200);
      expect(((await metadata.json()) as any).registration_endpoint).toBeUndefined();
      const prelogin = await postJson(
        s.a,
        origin,
        "/oauth2/public-client-prelogin",
        { client_id: "missing", oauth_query: "client_id=missing" },
      );
      expect(prelogin.status).toBe(400);
    });

    await runPair(oauthProviderNoOpenIdProfile, async (s) => {
      const origin = s.profile.origin;
      const metadata = await getJson(
        s.a,
        "~/.well-known/oauth-authorization-server/api/auth",
      );
      expect(metadata.status).toBe(200);
      const body = (await metadata.json()) as any;
      expect(body.issuer).toBe(`${origin}/api/auth`);
      expect(body.claims_supported).toBeUndefined();
      expect(body.userinfo_endpoint).toBeUndefined();
      const openid = await getJson(
        s.a,
        "~/api/auth/.well-known/openid-configuration",
      );
      expect(openid.status).toBe(404);
      const direct = (await s.a.direct(
        "oauthProvider.direct.getOpenIdConfig",
        {},
      )) as { ok: boolean; status: number };
      expect(direct).toMatchObject({ ok: false, status: 404 });
      const serverConfig = (await s.a.direct(
        "oauthProvider.direct.getOAuthServerConfig",
        {},
      )) as { ok: boolean; status: number; value: any };
      expect(serverConfig).toMatchObject({ ok: true, status: 200 });
      expect(serverConfig.value.userinfo_endpoint).toBeUndefined();
    });

    await runPair(oauthProviderDisableJwtProfile, async (s) => {
      const origin = s.profile.origin;
      const metadata = await getJson(
        s.a,
        "~/.well-known/oauth-authorization-server/api/auth",
      );
      expect(metadata.status).toBe(200);
      const body = (await metadata.json()) as any;
      expect(body.jwks_uri).toBeUndefined();
      expect(body.backchannel_logout_supported).toBe(false);
      expect(body.backchannel_logout_session_supported).toBe(false);
      expect(body.id_token_signing_alg_values_supported).toEqual(["HS256"]);
      const registration = await postJson(s.a, origin, "/oauth2/register", {
        redirect_uris: ["https://rp.example.test/callback"],
      });
      expect(registration.status, await registration.clone().text()).toBe(201);
      const client = (await registration.json()) as {
        client_id: string;
        client_secret: string;
      };
      const rows = await s.db.query(
        'SELECT "clientSecret" FROM "oauthClient" WHERE "clientId" = $1',
        [client.client_id],
      );
      expect(rows.rows[0].clientSecret).not.toBe(client.client_secret);
      expect(rows.rows[0].clientSecret).not.toBe(
        createHash("sha256").update(client.client_secret).digest("base64url"),
      );
    });

    await runPair(oauthProviderInsecureProfile, async (s) => {
      const origin = s.profile.origin;
      const allowed = await postJson(s.a, origin, "/oauth2/register", {
        redirect_uris: ["http://192.168.1.50:8000/callback"],
      });
      expect(allowed.status, await allowed.clone().text()).toBe(201);
      const rejected = await postJson(s.a, origin, "/oauth2/register", {
        redirect_uris: ["http://192.168.1.51:8000/callback"],
      });
      expect(rejected.status).toBe(400);
      expect(await rejected.json()).toMatchObject({
        error: "invalid_redirect_uri",
      });
    });

    await runPair(oauthProviderValidateRedirectProfile, async (s) => {
      const origin = s.profile.origin;
      const registration = await postJson(s.a, origin, "/oauth2/register", {
        redirect_uris: ["https://rp.example.test/callback"],
      });
      expect(registration.status).toBe(201);
      const client = (await registration.json()) as { client_id: string };
      const verifier = randomBytes(32).toString("base64url");
      const challenge = createHash("sha256").update(verifier).digest("base64url");
      const baseQuery = {
        client_id: client.client_id,
        response_type: "code",
        scope: "openid",
        state: "custom-redirect",
        code_challenge: challenge,
        code_challenge_method: "S256",
        prompt: "none",
      };
      const allowedQuery = new URLSearchParams({
        ...baseQuery,
        redirect_uri: "https://pr-123.preview.example.com/callback",
      });
      const allowed = await getJson(s.a, `/oauth2/authorize?${allowedQuery}`);
      const allowedUrl = parseRedirect(
        allowed,
        await allowed.clone().text(),
        origin,
      );
      expect(allowedUrl.searchParams.get("error")).toBe("login_required");
      expect(allowedUrl.origin).toBe("https://pr-123.preview.example.com");
      const rejectedQuery = new URLSearchParams({
        ...baseQuery,
        redirect_uri: "https://pr-999.preview.example.com/callback",
      });
      const rejected = await getJson(s.a, `/oauth2/authorize?${rejectedQuery}`);
      const rejectedUrl = parseRedirect(
        rejected,
        await rejected.clone().text(),
        origin,
      );
      expect(rejectedUrl.pathname).toBe("/api/auth/error");
      expect(rejectedUrl.searchParams.get("error")).toBe("invalid_redirect");
    });

    await runPair(oauthProviderPairwiseProfile, async (s) => {
      const origin = s.profile.origin;
      const metadata = await getJson(
        s.a,
        "~/.well-known/oauth-authorization-server/api/auth",
      );
      expect(((await metadata.json()) as any).subject_types_supported).toEqual([
        "public",
        "pairwise",
      ]);
      const customHost = await postJson(s.a, origin, "/oauth2/register", {
        redirect_uris: ["com.example.app://rp.example.com/callback"],
        subject_type: "pairwise",
        application_type: "native",
      });
      expect(customHost.status).toBe(400);
      expect(await customHost.json()).toMatchObject({
        error: "invalid_client_metadata",
      });
      const multiHost = await postJson(s.a, origin, "/oauth2/register", {
        redirect_uris: [
          "https://one.example.test/cb",
          "https://two.example.test/cb",
        ],
        subject_type: "pairwise",
      });
      expect(multiHost.status).toBe(400);
      expect(await multiHost.json()).toMatchObject({
        error: "invalid_client_metadata",
      });
      const accepted = await postJson(s.a, origin, "/oauth2/register", {
        redirect_uris: ["https://pair.example.test/cb"],
        subject_type: "pairwise",
      });
      expect(accepted.status, await accepted.clone().text()).toBe(201);
    });
  },
  { timeout: 900_000 },
);

it(
  "oauth_provider privileges and conditional schema profiles",
  async () => {
    await runPair(oauthProviderPrivilegesProfile, async (s) => {
      const origin = s.profile.origin;
      const deniedUser = await signUp(s.a, origin, "denied");
      const deniedCreate = await postJson(
        s.a,
        origin,
        "/oauth2/create-client",
        { redirect_uris: ["https://rp.example.test/callback"] },
        { cookie: deniedUser.cookie },
      );
      expect(deniedCreate.status).toBe(401);
      const allowedUser = await signUpWithEmail(
        s.b,
        origin,
        "allowed",
        "allowed@example.test",
      );
      const createdResponse = await postJson(
        s.b,
        origin,
        "/oauth2/create-client",
        { redirect_uris: ["https://rp.example.test/callback"] },
        { cookie: allowedUser.cookie },
      );
      expect(createdResponse.status, await createdResponse.clone().text()).toBe(201);
      const created = (await createdResponse.json()) as any;
      expect(created.reference_id).toBe("oauth-client-test");
      expect(created.user_id).toBeUndefined();
      const list = await getWithCookie(
        s.b,
        "/oauth2/get-clients",
        allowedUser.cookie,
      );
      expect(list.status).toBe(200);
      const listBody = (await list.json()) as any[];
      expect(listBody.some((entry) => entry.client_id === created.client_id)).toBe(
        true,
      );
      const adminCreated = (await s.b.direct(
        "oauthProvider.direct.adminCreateOAuthClient",
        {
          cookie: allowedUser.cookie,
          body: {
            redirect_uris: ["https://rp.example.test/m2m"],
            grant_types: ["client_credentials"],
            client_credentials_scopes: ["m2m:read"],
          },
        },
      )) as { ok: boolean; status: number; value: any };
      expect(adminCreated, JSON.stringify(adminCreated)).toMatchObject({
        ok: true,
        status: 201,
      });
      expect(adminCreated.value.client_credentials_scopes).toEqual(["m2m:read"]);
      const deniedAdmin = (await s.a.direct(
        "oauthProvider.direct.adminCreateOAuthClient",
        {
          cookie: deniedUser.cookie,
          body: { redirect_uris: ["https://rp.example.test/denied"] },
        },
      )) as { ok: boolean; status: number };
      expect(deniedAdmin).toMatchObject({ ok: false, status: 401 });
    });

    for (const [label, profile, expectedTables] of [
      [
        "mapped",
        oauthProviderMappedProfile,
        ["app_oauth_client", "app_oauth_consent", "app_oauth_client_assertion"],
      ],
      ["serial", oauthProviderSerialProfile, null],
      ["configured", oauthProviderConfiguredProfile, null],
    ] as const) {
      await runPair(profile, async (s) => {
        const origin = s.profile.origin;
        if (expectedTables !== null) {
          const schemaName = s.profile.schema;
          const found = await s.db.query(
            "SELECT table_name FROM information_schema.tables WHERE table_schema = $1 AND table_name = ANY($2)",
            [schemaName, expectedTables],
          );
          expect(found.rows.map((row) => row.table_name).sort(), label).toEqual(
            [...expectedTables].sort(),
          );
          const bloodSide =
            s.pairing.a === "blood" ? s.a : s.pairing.b === "blood" ? s.b : null;
          if (bloodSide !== null) {
            const tables = (await bloodSide.direct("fixture.tables", {})) as string[];
            for (const table of expectedTables) {
              expect(tables, label).toContain(table);
            }
          }
        }
        const registration = await postJson(s.a, origin, "/oauth2/register", {
          redirect_uris: ["https://rp.example.test/callback"],
          client_name: `Profile ${label}`,
        });
        expect(registration.status, await registration.clone().text()).toBe(201);
        const client = (await registration.json()) as { client_id: string };
        const user = await signUp(s.b, origin, `profile-${label}`);
        if (label === "mapped") {
          expect(user.id).toMatch(
            /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i,
          );
        }
        const verifier = randomBytes(32).toString("base64url");
        const challenge = createHash("sha256").update(verifier).digest("base64url");
        const query = new URLSearchParams({
          client_id: client.client_id,
          redirect_uri: "https://rp.example.test/callback",
          response_type: "code",
          scope: "openid",
          state: `profile-${label}`,
          code_challenge: challenge,
          code_challenge_method: "S256",
        });
        const authorize = await getWithCookie(
          s.a,
          `/oauth2/authorize?${query}`,
          user.cookie,
        );
        const consentUrl = parseRedirect(
          authorize,
          await authorize.clone().text(),
          origin,
        );
        const consent = await postJson(
          s.a,
          origin,
          "/oauth2/consent",
          { accept: true, oauth_query: consentUrl.searchParams.toString() },
          { cookie: user.cookie },
        );
        expect(consent.status, await consent.clone().text()).toBe(200);
        const callback = new URL(
          ((await consent.json()) as { url: string }).url,
        );
        expect(callback.searchParams.has("code")).toBe(true);
        const consents = await getWithCookie(
          s.b,
          "/oauth2/get-consents",
          user.cookie,
        );
        expect(consents.status).toBe(200);
        expect(((await consents.json()) as any[]).length).toBe(1);
      });
    }
  },
  { timeout: 900_000 },
);

function canonicalSortedQuery(params: URLSearchParams): string {
  const entries = [...params.entries()].sort(([ka, va], [kb, vb]) => {
    if (ka < kb) return -1;
    if (ka > kb) return 1;
    if (va < vb) return -1;
    if (va > vb) return 1;
    return 0;
  });
  const canonical = new URLSearchParams();
  for (const [key, value] of entries) canonical.append(key, value);
  return canonical.toString();
}

function signOAuthQuery(params: URLSearchParams, secret: string): string {
  const copy = new URLSearchParams(params);
  copy.delete("sig");
  const signature = createHmac("sha256", secret)
    .update(canonicalSortedQuery(copy))
    .digest("base64");
  copy.set("sig", signature);
  return copy.toString();
}

scenario("oauth_provider authorize prompts claims and continue", async (s) => {
  const origin = s.profile.origin;
  const webRedirect = "https://rp.example.test/callback";
  const nativeRedirect = "http://127.0.0.1:8123/cb";
  const verifier = randomBytes(32).toString("base64url");
  const challenge = createHash("sha256").update(verifier).digest("base64url");

  const webRegistration = await postJson(s.a, origin, "/oauth2/register", {
    redirect_uris: [webRedirect],
    client_name: "Web Client",
  });
  expect(webRegistration.status).toBe(201);
  const webClient = (await webRegistration.json()) as { client_id: string };
  const nativeRegistration = await postJson(s.a, origin, "/oauth2/register", {
    redirect_uris: [nativeRedirect],
    client_name: "Native Client",
    application_type: "native",
  });
  expect(nativeRegistration.status).toBe(201);
  const nativeClient = (await nativeRegistration.json()) as { client_id: string };
  const publicRegistration = await postJson(s.a, origin, "/oauth2/register", {
    redirect_uris: ["http://127.0.0.1:9123/cb"],
    client_name: "Public Client",
    application_type: "native",
    token_endpoint_auth_method: "none",
  });
  expect(publicRegistration.status).toBe(201);
  const publicClient = (await publicRegistration.json()) as { client_id: string };
  const user = await signUp(s.b, origin, "prompts");

  // Native loopback port variance; mismatched loopback host fails.
  const portQuery = new URLSearchParams({
    client_id: nativeClient.client_id,
    redirect_uri: "http://127.0.0.1:7777/cb",
    response_type: "code",
    scope: "openid",
    state: "port-variance",
    code_challenge: challenge,
    code_challenge_method: "S256",
  });
  const portAuthorize = await getWithCookie(
    s.a,
    `/oauth2/authorize?${portQuery}`,
    user.cookie,
  );
  const portConsent = parseRedirect(
    portAuthorize,
    await portAuthorize.clone().text(),
    origin,
  );
  expect(portConsent.pathname).toBe("/consent");
  expect(portConsent.searchParams.get("redirect_uri")).toBe(
    "http://127.0.0.1:7777/cb",
  );
  const hostMismatch = new URLSearchParams(portQuery);
  hostMismatch.set("redirect_uri", "http://localhost:8123/cb");
  const hostMismatchResponse = await getWithCookie(
    s.a,
    `/oauth2/authorize?${hostMismatch}`,
    user.cookie,
  );
  const hostMismatchUrl = parseRedirect(
    hostMismatchResponse,
    await hostMismatchResponse.clone().text(),
    origin,
  );
  expect(hostMismatchUrl.searchParams.get("error")).toBe("invalid_redirect");

  // Missing response_type, prompt=none consent_required, public client PKCE.
  const missingResponseType = new URLSearchParams({
    client_id: webClient.client_id,
    redirect_uri: webRedirect,
    scope: "openid",
    state: "missing-response-type",
  });
  const missingRt = await getWithCookie(
    s.a,
    `/oauth2/authorize?${missingResponseType}`,
    user.cookie,
  );
  const missingRtUrl = parseRedirect(
    missingRt,
    await missingRt.clone().text(),
    origin,
  );
  expect(missingRtUrl.searchParams.get("error")).toBe("invalid_request");
  expect(missingRtUrl.searchParams.get("error_description")).toBe(
    "response_type is required",
  );
  const promptNone = new URLSearchParams({
    client_id: webClient.client_id,
    redirect_uri: webRedirect,
    response_type: "code",
    scope: "openid",
    state: "consent-required",
    code_challenge: challenge,
    code_challenge_method: "S256",
    prompt: "none",
  });
  const consentRequired = await getWithCookie(
    s.a,
    `/oauth2/authorize?${promptNone}`,
    user.cookie,
  );
  const consentRequiredUrl = parseRedirect(
    consentRequired,
    await consentRequired.clone().text(),
    origin,
  );
  expect(consentRequiredUrl.searchParams.get("error")).toBe("consent_required");
  const publicNoPkce = new URLSearchParams({
    client_id: publicClient.client_id,
    redirect_uri: "http://127.0.0.1:9123/cb",
    response_type: "code",
    scope: "openid",
    state: "public-pkce",
  });
  const publicNoPkceResponse = await getWithCookie(
    s.a,
    `/oauth2/authorize?${publicNoPkce}`,
    user.cookie,
  );
  const publicNoPkceUrl = parseRedirect(
    publicNoPkceResponse,
    await publicNoPkceResponse.clone().text(),
    origin,
  );
  expect(publicNoPkceUrl.searchParams.get("error")).toBe("invalid_request");
  expect(publicNoPkceUrl.searchParams.get("error_description")).toBe(
    "pkce is required for public clients",
  );

  // Signed query expiry and tampering.
  const consentQuery = new URLSearchParams({
    client_id: webClient.client_id,
    redirect_uri: webRedirect,
    response_type: "code",
    scope: "openid profile email",
    state: "claims-state",
    code_challenge: challenge,
    code_challenge_method: "S256",
  });
  const authorize = await getWithCookie(
    s.a,
    `/oauth2/authorize?${consentQuery}`,
    user.cookie,
  );
  const consentUrl = parseRedirect(
    authorize,
    await authorize.clone().text(),
    origin,
  );
  const validSigned = consentUrl.searchParams.toString();
  const expiredParams = new URLSearchParams(validSigned);
  expiredParams.set("exp", String(Math.floor(Date.now() / 1000) - 30));
  expiredParams.delete("sig");
  const expiredSigned = signOAuthQuery(expiredParams, s.profile.keys.secret);
  const expiredConsent = await postJson(
    s.a,
    origin,
    "/oauth2/consent",
    { accept: true, oauth_query: expiredSigned },
    { cookie: user.cookie },
  );
  expect(expiredConsent.status).toBe(400);
  expect(await expiredConsent.json()).toMatchObject({
    error: "invalid_signature",
  });
  const expiredButReordered = signOAuthQuery(
    new URLSearchParams(
      [...new URLSearchParams(validSigned).entries()].reverse(),
    ),
    s.profile.keys.secret,
  );
  const reorderedConsent = await postJson(
    s.a,
    origin,
    "/oauth2/consent",
    { accept: false, oauth_query: expiredButReordered },
    { cookie: user.cookie },
  );
  expect(reorderedConsent.status).toBe(200);

  // Claim requests: validation, subset consent, persistence and filtering.
  const claimsValue = JSON.stringify({
    userinfo: { email: null, name: null },
    id_token: { acr: { essential: true, value: "0" } },
  });
  const claimsQuery = new URLSearchParams({
    client_id: webClient.client_id,
    redirect_uri: webRedirect,
    response_type: "code",
    scope: "openid profile email",
    state: "claims-request",
    code_challenge: challenge,
    code_challenge_method: "S256",
    claims: claimsValue,
  });
  const claimsAuthorize = await getWithCookie(
    s.a,
    `/oauth2/authorize?${claimsQuery}`,
    user.cookie,
  );
  const claimsConsentUrl = parseRedirect(
    claimsAuthorize,
    await claimsAuthorize.clone().text(),
    origin,
  );
  const claimsSigned = claimsConsentUrl.searchParams.toString();
  const claimsEscalation = await postJson(
    s.a,
    origin,
    "/oauth2/consent",
    {
      accept: true,
      claims: { userinfo: { email_verified: null } },
      oauth_query: claimsSigned,
    },
    { cookie: user.cookie },
  );
  expect(claimsEscalation.status).toBe(400);
  expect(await claimsEscalation.json()).toMatchObject({
    error: "invalid_request",
    error_description: "Claim not originally requested",
  });
  const claimsAccepted = await postJson(
    s.a,
    origin,
    "/oauth2/consent",
    {
      accept: true,
      scope: "openid profile",
      claims: { userinfo: { email: null } },
      oauth_query: claimsSigned,
    },
    { cookie: user.cookie },
  );
  expect(claimsAccepted.status, await claimsAccepted.clone().text()).toBe(200);
  const claimsCallback = new URL(
    ((await claimsAccepted.json()) as { url: string }).url,
  );
  const claimsCode = claimsCallback.searchParams.get("code")!;
  const claimsRows = await s.db.query(
    'SELECT "value" FROM "verification" WHERE "identifier" = $1',
    [createHash("sha256").update(claimsCode).digest("base64url")],
  );
  expect(claimsRows.rows).toHaveLength(1);
  const claimsStored = JSON.parse(String(claimsRows.rows[0].value)) as {
    query: { scope: string; claims?: string };
  };
  expect(claimsStored.query.scope).toBe("openid profile");
  expect(claimsStored.query.claims).toBeTruthy();
  const filteredClaims = JSON.parse(claimsStored.query.claims!) as {
    userinfo: Record<string, unknown>;
    id_token?: Record<string, unknown>;
  };
  expect(Object.keys(filteredClaims.userinfo)).toEqual(["email"]);
  expect(filteredClaims.id_token).toBeTruthy();
  const consents = (await (
    await getWithCookie(s.a, "/oauth2/get-consents", user.cookie)
  ).json()) as any[];
  const claimsConsent = consents.find(
    (entry) => entry.clientId === webClient.client_id,
  );
  expect(claimsConsent).toMatchObject({
    scopes: ["openid", "profile"],
    requestedUserInfoClaims: ["email"],
  });

  const claimsWithoutOpenid = new URLSearchParams({
    client_id: webClient.client_id,
    redirect_uri: webRedirect,
    response_type: "code",
    scope: "profile",
    state: "claims-no-openid",
    code_challenge: challenge,
    code_challenge_method: "S256",
    claims: claimsValue,
  });
  const claimsWithoutOpenidResponse = await getWithCookie(
    s.a,
    `/oauth2/authorize?${claimsWithoutOpenid}`,
    user.cookie,
  );
  const claimsWithoutOpenidUrl = parseRedirect(
    claimsWithoutOpenidResponse,
    await claimsWithoutOpenidResponse.clone().text(),
    origin,
  );
  expect(claimsWithoutOpenidUrl.searchParams.get("error")).toBe(
    "invalid_request",
  );
  const invalidClaims = new URLSearchParams(claimsQuery);
  invalidClaims.set("claims", "not-json");
  const invalidClaimsResponse = await getWithCookie(
    s.a,
    `/oauth2/authorize?${invalidClaims}`,
    user.cookie,
  );
  const invalidClaimsUrl = parseRedirect(
    invalidClaimsResponse,
    await invalidClaimsResponse.clone().text(),
    origin,
  );
  expect(invalidClaimsUrl.searchParams.get("error")).toBe("invalid_request");
  const essentialAcr = new URLSearchParams(claimsQuery);
  essentialAcr.set(
    "claims",
    JSON.stringify({ id_token: { acr: { essential: true, value: "1" } } }),
  );
  const essentialAcrResponse = await getWithCookie(
    s.a,
    `/oauth2/authorize?${essentialAcr}`,
    user.cookie,
  );
  const essentialAcrUrl = parseRedirect(
    essentialAcrResponse,
    await essentialAcrResponse.clone().text(),
    origin,
  );
  expect(essentialAcrUrl.searchParams.get("error")).toBe("access_denied");

  // prompt=create redirects to signup/login; continue created resumes consent.
  const createQuery = new URLSearchParams({
    client_id: webClient.client_id,
    redirect_uri: webRedirect,
    response_type: "code",
    scope: "openid email",
    state: "prompt-create",
    code_challenge: challenge,
    code_challenge_method: "S256",
    prompt: "create",
  });
  const createAuthorize = await getWithCookie(
    s.a,
    `/oauth2/authorize?${createQuery}`,
    user.cookie,
  );
  const createUrl = parseRedirect(
    createAuthorize,
    await createAuthorize.clone().text(),
    origin,
  );
  expect(createUrl.pathname).toBe("/login");
  expect(createUrl.searchParams.get("prompt")).toBe("create");
  const createSigned = createUrl.searchParams.toString();
  const missingContinue = await postJson(
    s.a,
    origin,
    "/oauth2/continue",
    { oauth_query: createSigned },
    { cookie: user.cookie },
  );
  expect(missingContinue.status).toBe(400);
  expect(await missingContinue.json()).toMatchObject({
    error: "invalid_request",
    error_description: "Missing parameters",
  });
  const badContinue = await postJson(
    s.a,
    origin,
    "/oauth2/continue",
    { created: true, oauth_query: "client_id=x&sig=bad" },
    { cookie: user.cookie },
  );
  expect(badContinue.status).toBe(400);
  expect(await badContinue.json()).toMatchObject({
    error: "invalid_signature",
  });
  const missingQueryContinue = await postJson(
    s.a,
    origin,
    "/oauth2/continue",
    { selected: true },
    { cookie: user.cookie },
  );
  expect(missingQueryContinue.status).toBe(400);
  expect(await missingQueryContinue.json()).toMatchObject({
    error: "invalid_request",
    error_description: "missing oauth query",
  });
  const createdContinue = await postJson(
    s.a,
    origin,
    "/oauth2/continue",
    { created: true, oauth_query: createSigned },
    { cookie: user.cookie },
  );
  expect(createdContinue.status, await createdContinue.clone().text()).toBe(200);
  const createdContinueBody = (await createdContinue.json()) as {
    redirect: boolean;
    url: string;
  };
  expect(createdContinueBody.redirect).toBe(true);
  const createdConsentUrl = new URL(createdContinueBody.url, origin);
  expect(createdConsentUrl.pathname).toBe("/consent");
  expect(createdConsentUrl.searchParams.get("prompt")).toBeNull();
  expect(createdConsentUrl.searchParams.get("sig")).toBeTruthy();

  // prompt=login stale session re-enters authorize and redirects to login.
  const loginQuery = new URLSearchParams({
    client_id: webClient.client_id,
    redirect_uri: webRedirect,
    response_type: "code",
    scope: "openid",
    state: "prompt-login",
    code_challenge: challenge,
    code_challenge_method: "S256",
    prompt: "login",
  });
  const loginAuthorize = await getWithCookie(
    s.a,
    `/oauth2/authorize?${loginQuery}`,
    user.cookie,
  );
  const loginUrl = parseRedirect(
    loginAuthorize,
    await loginAuthorize.clone().text(),
    origin,
  );
  expect(loginUrl.pathname).toBe("/login");
  const staleConsent = await postJson(
    s.a,
    origin,
    "/oauth2/consent",
    { accept: true, oauth_query: loginUrl.searchParams.toString() },
    { cookie: user.cookie },
  );
  expect(staleConsent.status, await staleConsent.clone().text()).toBe(200);
  const staleBody = (await staleConsent.json()) as { redirect: boolean; url: string };
  expect(staleBody.redirect).toBe(true);
  const staleUrl = new URL(staleBody.url, origin);
  expect(staleUrl.pathname).toBe("/login");
  expect(staleUrl.searchParams.get("sig")).toBeTruthy();

  // POST /oauth2/authorize with a form body, stored passthrough params,
  // prompt=consent forcing re-consent, and query-mode resource errors.
  const extraRedirect = "https://rp.example.test/extra";
  const extraRegistration = await postJson(s.a, origin, "/oauth2/register", {
    redirect_uris: [extraRedirect],
    client_name: "Extra Client",
  });
  expect(extraRegistration.status).toBe(201);
  const extraClient = (await extraRegistration.json()) as { client_id: string };
  const postAuthorizeBody = new URLSearchParams({
    client_id: extraClient.client_id,
    redirect_uri: extraRedirect,
    response_type: "code",
    scope: "openid",
    state: "post-authorize",
    code_challenge: challenge,
    code_challenge_method: "S256",
    custom_param: "tenant-a",
    response_mode: "query",
  });
  const postAuthorize = await s.a.request("/oauth2/authorize", {
    method: "POST",
    credentials: "omit",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      cookie: user.cookie,
    },
    body: postAuthorizeBody.toString(),
  });
  const postConsentUrl = parseRedirect(
    postAuthorize,
    await postAuthorize.clone().text(),
    origin,
  );
  expect(postConsentUrl.pathname).toBe("/consent");
  expect(postConsentUrl.searchParams.get("custom_param")).toBe("tenant-a");
  expect(postConsentUrl.searchParams.get("response_mode")).toBe("query");
  const postConsent = await postJson(
    s.a,
    origin,
    "/oauth2/consent",
    { accept: true, oauth_query: postConsentUrl.searchParams.toString() },
    { cookie: user.cookie },
  );
  expect(postConsent.status, await postConsent.clone().text()).toBe(200);
  const postCallback = new URL(((await postConsent.json()) as { url: string }).url);
  const postCode = postCallback.searchParams.get("code")!;
  const postRows = await s.db.query(
    'SELECT "value" FROM "verification" WHERE "identifier" = $1',
    [createHash("sha256").update(postCode).digest("base64url")],
  );
  expect(postRows.rows).toHaveLength(1);
  const postStored = JSON.parse(String(postRows.rows[0].value)) as {
    query: Record<string, unknown>;
  };
  expect(postStored.query.custom_param).toBe("tenant-a");
  expect(postStored.query.response_mode).toBe("query");

  const forcedConsentQuery = new URLSearchParams({
    client_id: extraClient.client_id,
    redirect_uri: extraRedirect,
    response_type: "code",
    scope: "openid",
    state: "forced-consent",
    code_challenge: challenge,
    code_challenge_method: "S256",
    prompt: "consent",
  });
  const forcedConsentAuthorize = await getWithCookie(
    s.a,
    `/oauth2/authorize?${forcedConsentQuery}`,
    user.cookie,
  );
  const forcedConsentUrl = parseRedirect(
    forcedConsentAuthorize,
    await forcedConsentAuthorize.clone().text(),
    origin,
  );
  expect(forcedConsentUrl.pathname).toBe("/consent");
  expect(forcedConsentUrl.searchParams.get("prompt")).toBe("consent");
  const forcedConsentAccept = await postJson(
    s.a,
    origin,
    "/oauth2/consent",
    { accept: true, oauth_query: forcedConsentUrl.searchParams.toString() },
    { cookie: user.cookie },
  );
  expect(
    forcedConsentAccept.status,
    await forcedConsentAccept.clone().text(),
  ).toBe(200);
  const forcedCallback = new URL(
    ((await forcedConsentAccept.json()) as { url: string }).url,
  );
  expect(forcedCallback.searchParams.has("code")).toBe(true);

  const resourceErrorQuery = new URLSearchParams({
    client_id: extraClient.client_id,
    redirect_uri: extraRedirect,
    response_type: "code",
    scope: "openid",
    state: "resource-error",
    response_mode: "fragment",
    code_challenge: challenge,
    code_challenge_method: "S256",
    resource: "https://missing.example.test/resource",
  });
  const resourceErrorResponse = await getWithCookie(
    s.a,
    `/oauth2/authorize?${resourceErrorQuery}`,
    user.cookie,
  );
  const resourceErrorUrl = parseRedirect(
    resourceErrorResponse,
    await resourceErrorResponse.clone().text(),
    origin,
  );
  expect(resourceErrorUrl.searchParams.get("error")).toBe("invalid_target");
  expect(resourceErrorUrl.hash).toBe("");

  // Unauthenticated authorize redirects to login with a signed query; sign-in
  // carrying oauth_query resumes authorization through the after hook.
  const loginEmail = `login-${randomBytes(6).toString("hex")}@example.test`;
  const loginPassword = syntheticPassword();
  const loginSignup = await postJson(s.a, origin, "/sign-up/email", {
    name: "Login Continuation",
    email: loginEmail,
    password: loginPassword,
  });
  expect(loginSignup.status).toBe(200);
  const unauthenticatedQuery = new URLSearchParams({
    client_id: webClient.client_id,
    redirect_uri: webRedirect,
    response_type: "code",
    scope: "openid email",
    state: "login-continuation",
    code_challenge: challenge,
    code_challenge_method: "S256",
  });
  const unauthenticatedAuthorize = await getJson(
    s.a,
    `/oauth2/authorize?${unauthenticatedQuery}`,
  );
  const unauthenticatedUrl = parseRedirect(
    unauthenticatedAuthorize,
    await unauthenticatedAuthorize.clone().text(),
    origin,
  );
  expect(unauthenticatedUrl.pathname).toBe("/login");
  expect(unauthenticatedUrl.searchParams.get("sig")).toBeTruthy();
  const unauthenticatedSigned = unauthenticatedUrl.searchParams.toString();
  const badSignIn = await postJson(s.a, origin, "/sign-in/email", {
    email: loginEmail,
    password: loginPassword,
    oauth_query: "client_id=x&sig=bad",
  });
  expect(badSignIn.status).toBe(400);
  expect(await badSignIn.json()).toMatchObject({ error: "invalid_signature" });
  const signInWithQuery = await postJson(s.a, origin, "/sign-in/email", {
    email: loginEmail,
    password: loginPassword,
    oauth_query: unauthenticatedSigned,
  });
  const signInUrl = parseRedirect(
    signInWithQuery,
    await signInWithQuery.clone().text(),
    origin,
  );
  expect(signInUrl.pathname).toBe("/consent");
  expect(signInUrl.searchParams.get("sig")).toBeTruthy();
  const signInCookie = cookiesFromResponse(signInWithQuery);
  expect(signInCookie).toContain("better-auth.session_token=");
  const loginConsent = await postJson(
    s.a,
    origin,
    "/oauth2/consent",
    { accept: true, oauth_query: signInUrl.searchParams.toString() },
    { cookie: signInCookie },
  );
  expect(loginConsent.status, await loginConsent.clone().text()).toBe(200);
  const loginCallback = new URL(
    ((await loginConsent.json()) as { url: string }).url,
  );
  expect(loginCallback.searchParams.has("code")).toBe(true);
  expect(loginCallback.searchParams.get("state")).toBe("login-continuation");
});

it(
  "oauth_provider initial access tokens and schema CLI parity",
  async () => {
    await runPair(oauthProviderInitialTokenProfile, async (s) => {
      const origin = s.profile.origin;
      const noToken = await postJson(s.a, origin, "/oauth2/register", {
        redirect_uris: ["https://rp.example.test/callback"],
      });
      expect(noToken.status).toBe(401);
      expect(noToken.headers.get("www-authenticate")).toBe("Bearer");
      expect(await noToken.json()).toMatchObject({
        error_description: "Authentication required for client registration",
      });
      const nonBearer = await postJson(
        s.a,
        origin,
        "/oauth2/register",
        { redirect_uris: ["https://rp.example.test/callback"] },
        { authorization: "Basic abc" },
      );
      expect(nonBearer.status).toBe(401);
      expect(nonBearer.headers.get("www-authenticate")).toBe("Bearer");
      const malformed = await postJson(
        s.a,
        origin,
        "/oauth2/register",
        { redirect_uris: ["https://rp.example.test/callback"] },
        { authorization: "Bearer a b" },
      );
      expect(malformed.status).toBe(400);
      expect(malformed.headers.get("www-authenticate")).toContain(
        'Bearer error="invalid_request"',
      );
      expect(await malformed.json()).toMatchObject({
        error: "invalid_request",
      });
      const invalid = await postJson(
        s.a,
        origin,
        "/oauth2/register",
        { redirect_uris: ["https://rp.example.test/callback"] },
        { authorization: "Bearer wrong-token" },
      );
      expect(invalid.status).toBe(401);
      expect(invalid.headers.get("www-authenticate")).toContain(
        'Bearer error="invalid_token"',
      );
      expect(await invalid.json()).toMatchObject({ error: "invalid_token" });
      const valid = await postJson(
        s.a,
        origin,
        "/oauth2/register",
        { redirect_uris: ["https://rp.example.test/callback"] },
        { authorization: "Bearer initial-access-token-secret" },
      );
      expect(valid.status, await valid.clone().text()).toBe(201);
      const client = (await valid.json()) as any;
      expect(client.reference_id).toBe("org-initial");
      expect(client.user_id).toBeUndefined();
      const user = await signUpWithEmail(
        s.b,
        origin,
        "initial-owner",
        `initial-${randomBytes(4).toString("hex")}@example.test`,
      );
      const fetched = await getWithCookie(
        s.a,
        `/oauth2/get-client?client_id=${client.client_id}`,
        user.cookie,
      );
      expect(fetched.status, await fetched.clone().text()).toBe(200);
      expect(((await fetched.json()) as any).client_id).toBe(client.client_id);
    });

    const schemaTool = await ensureSchemaTool();
    for (const profile of [
      oauthProviderProfile,
      oauthProviderMappedProfile,
      oauthProviderSerialProfile,
      oauthProviderConfiguredProfile,
    ]) {
      await runPair(profile, async (s) => {
        const dir = await mkdtemp("/tmp/opencode/oauth-schema-");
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
  { timeout: 900_000 },
);

it(
  "oauth_provider client assertion clock tolerance",
  async () => {
    await runPair(oauthProviderClockToleranceProfile, async (s) => {
      const origin = s.profile.origin;
      const base = `${origin}/api/auth`;
      const redirectUri = "https://rp.example.test/callback";
      const user = await signUp(s.b, origin, "clock-tolerance");
      const keyPair = generateKeyPairSync("ed25519");
      const newPair = generateKeyPairSync("ed25519");
      const oldJwk = ed25519Jwk(keyPair.publicKey, "tolerance-key");
      const newJwk = ed25519Jwk(newPair.publicKey, "tolerance-new-key");
      const created = (await s.a.direct(
        "oauthProvider.direct.adminCreateOAuthClient",
        {
          cookie: user.cookie,
          body: {
            redirect_uris: [redirectUri],
            token_endpoint_auth_method: "private_key_jwt",
            jwks: { keys: [oldJwk] },
          },
        },
      )) as { ok: boolean; status: number; value: any };
      expect(created).toMatchObject({ ok: true, status: 201 });
      const clientId = created.value.client_id as string;
      const audience = `${base}/oauth2/client/rotate-keys`;
      const now = Math.floor(Date.now() / 1000);
      const rotate = (payload: Record<string, unknown>, keys: any[]) => {
        const assertion = signClientAssertion(
          keyPair.privateKey,
          { alg: "EdDSA", kid: "tolerance-key", typ: "JWT" },
          {
            iss: clientId,
            sub: clientId,
            aud: audience,
            iat: now,
            ...payload,
          },
        );
        return s.a.direct("oauthProvider.direct.rotateClientKeys", {
          body: {
            client_assertion: assertion,
            client_assertion_type:
              "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            jwks: { keys },
          },
        }) as Promise<{ ok: boolean; status: number; code?: string }>;
      };
      const clampedFuture = await rotate(
        { nbf: now + 100, exp: now + 160, jti: randomBytes(12).toString("hex") },
        [oldJwk, newJwk],
      );
      expect(clampedFuture).toMatchObject({ ok: false, status: 401 });
      const withinTolerance = await rotate(
        { nbf: now + 30, exp: now + 160, jti: randomBytes(12).toString("hex") },
        [oldJwk, newJwk],
      );
      expect(withinTolerance).toMatchObject({ ok: true, status: 200 });
      const expWithinTolerance = await rotate(
        { exp: now - 30, jti: randomBytes(12).toString("hex") },
        [oldJwk, newJwk],
      );
      expect(expWithinTolerance).toMatchObject({ ok: true, status: 200 });
      const expOutsideTolerance = await rotate(
        { exp: now - 90, jti: randomBytes(12).toString("hex") },
        [oldJwk, newJwk],
      );
      expect(expOutsideTolerance).toMatchObject({ ok: false, status: 401 });
    });
  },
  { timeout: 900_000 },
);

it(
  "oauth_provider prefix encrypted select account and post login profiles",
  async () => {
    await runPair(oauthProviderPrefixProfile, async (s) => {
      const origin = s.profile.origin;
      const redirectUri = "https://rp.example.test/callback";
      const user = await signUp(s.b, origin, "prefix");
      const registration = await postJson(
        s.a,
        origin,
        "/oauth2/register",
        { redirect_uris: [redirectUri] },
        { cookie: user.cookie },
      );
      expect(registration.status, await registration.clone().text()).toBe(201);
      const client = (await registration.json()) as {
        client_id: string;
        client_secret: string;
      };
      expect(client.client_secret.startsWith("cs_")).toBe(true);
      const raw = client.client_secret.slice(3);
      const rows = await s.db.query(
        'SELECT "clientSecret" FROM "oauthClient" WHERE "clientId" = $1',
        [client.client_id],
      );
      expect(rows.rows[0].clientSecret).toBe(
        createHash("sha256").update(raw).digest("base64url"),
      );
      const rotated = await postJson(
        s.a,
        origin,
        "/oauth2/client/rotate-secret",
        { client_id: client.client_id },
        { cookie: user.cookie },
      );
      expect(rotated.status, await rotated.clone().text()).toBe(200);
      const rotatedBody = (await rotated.json()) as { client_secret: string };
      expect(rotatedBody.client_secret.startsWith("cs_")).toBe(true);
      expect(rotatedBody.client_secret).not.toBe(client.client_secret);
      const rotatedRows = await s.db.query(
        'SELECT "clientSecret" FROM "oauthClient" WHERE "clientId" = $1',
        [client.client_id],
      );
      expect(rotatedRows.rows[0].clientSecret).toBe(
        createHash("sha256")
          .update(rotatedBody.client_secret.slice(3))
          .digest("base64url"),
      );
    });

    await runPair(oauthProviderEncryptedSecretProfile, async (s) => {
      const origin = s.profile.origin;
      const metadata = await getJson(
        s.a,
        "~/.well-known/oauth-authorization-server/api/auth",
      );
      expect(metadata.status).toBe(200);
      expect(((await metadata.json()) as any).jwks_uri).toBeUndefined();
      const user = await signUp(s.b, origin, "encrypted");
      const registration = await postJson(
        s.a,
        origin,
        "/oauth2/register",
        { redirect_uris: ["https://rp.example.test/callback"] },
        { cookie: user.cookie },
      );
      expect(registration.status, await registration.clone().text()).toBe(201);
      const client = (await registration.json()) as {
        client_id: string;
        client_secret: string;
      };
      expect(client.client_secret.startsWith("cs_")).toBe(true);
      const raw = client.client_secret.slice(3);
      const rows = await s.db.query(
        'SELECT "clientSecret" FROM "oauthClient" WHERE "clientId" = $1',
        [client.client_id],
      );
      expect(rows.rows[0].clientSecret).not.toBe(raw);
      expect(rows.rows[0].clientSecret).not.toBe(
        createHash("sha256").update(raw).digest("base64url"),
      );
      const rotated = await postJson(
        s.a,
        origin,
        "/oauth2/client/rotate-secret",
        { client_id: client.client_id },
        { cookie: user.cookie },
      );
      expect(rotated.status, await rotated.clone().text()).toBe(200);
      const rotatedBody = (await rotated.json()) as { client_secret: string };
      expect(rotatedBody.client_secret.startsWith("cs_")).toBe(true);
      const rotatedRows = await s.db.query(
        'SELECT "clientSecret" FROM "oauthClient" WHERE "clientId" = $1',
        [client.client_id],
      );
      expect(rotatedRows.rows[0].clientSecret).not.toBe(
        rotatedBody.client_secret.slice(3),
      );
      expect(rotatedRows.rows[0].clientSecret).not.toBe(
        rows.rows[0].clientSecret,
      );
    });

    await runPair(oauthProviderSelectAccountProfile, async (s) => {
      const origin = s.profile.origin;
      const redirectUri = "https://rp.example.test/callback";
      const registration = await postJson(s.a, origin, "/oauth2/register", {
        redirect_uris: [redirectUri],
      });
      expect(registration.status).toBe(201);
      const client = (await registration.json()) as { client_id: string };
      const user = await signUp(s.b, origin, "select-account");
      const verifier = randomBytes(32).toString("base64url");
      const challenge = createHash("sha256").update(verifier).digest("base64url");
      const query = new URLSearchParams({
        client_id: client.client_id,
        redirect_uri: redirectUri,
        response_type: "code",
        scope: "openid",
        state: "select-account-state",
        code_challenge: challenge,
        code_challenge_method: "S256",
      });
      const authorize = await getWithCookie(
        s.a,
        `/oauth2/authorize?${query}`,
        user.cookie,
      );
      const selection = parseRedirect(
        authorize,
        await authorize.clone().text(),
        origin,
      );
      expect(selection.pathname).toBe("/select-account");
      expect(selection.searchParams.get("sig")).toBeTruthy();
      const continued = await postJson(
        s.a,
        origin,
        "/oauth2/continue",
        { selected: true, oauth_query: selection.searchParams.toString() },
        { cookie: user.cookie },
      );
      expect(continued.status, await continued.clone().text()).toBe(200);
      const continuedBody = (await continued.json()) as {
        redirect: boolean;
        url: string;
      };
      const consentUrl = new URL(continuedBody.url, origin);
      expect(consentUrl.pathname).toBe("/consent");
      expect(consentUrl.searchParams.get("sig")).toBeTruthy();
      const consent = await postJson(
        s.a,
        origin,
        "/oauth2/consent",
        { accept: true, oauth_query: consentUrl.searchParams.toString() },
        { cookie: user.cookie },
      );
      expect(consent.status, await consent.clone().text()).toBe(200);
      const callback = new URL(((await consent.json()) as { url: string }).url);
      expect(callback.searchParams.has("code")).toBe(true);
      expect(callback.searchParams.get("state")).toBe("select-account-state");
    });

    await runPair(oauthProviderSelectAccountFallbackProfile, async (s) => {
      const origin = s.profile.origin;
      const redirectUri = "https://rp.example.test/callback";
      const registration = await postJson(s.a, origin, "/oauth2/register", {
        redirect_uris: [redirectUri],
      });
      expect(registration.status).toBe(201);
      const client = (await registration.json()) as { client_id: string };
      const user = await signUp(s.b, origin, "select-fallback");
      const verifier = randomBytes(32).toString("base64url");
      const challenge = createHash("sha256").update(verifier).digest("base64url");
      const query = new URLSearchParams({
        client_id: client.client_id,
        redirect_uri: redirectUri,
        response_type: "code",
        scope: "openid",
        state: "select-fallback-state",
        code_challenge: challenge,
        code_challenge_method: "S256",
      });
      const authorize = await getWithCookie(
        s.a,
        `/oauth2/authorize?${query}`,
        user.cookie,
      );
      const fallback = parseRedirect(
        authorize,
        await authorize.clone().text(),
        origin,
      );
      expect(fallback.pathname).toBe("/login");
      expect(fallback.searchParams.get("sig")).toBeTruthy();
      const promptNone = new URLSearchParams(query);
      promptNone.set("prompt", "none");
      const noneResponse = await getWithCookie(
        s.a,
        `/oauth2/authorize?${promptNone}`,
        user.cookie,
      );
      const noneUrl = parseRedirect(
        noneResponse,
        await noneResponse.clone().text(),
        origin,
      );
      expect(noneUrl.searchParams.get("error")).toBe(
        "account_selection_required",
      );
      expect(noneUrl.searchParams.get("state")).toBe("select-fallback-state");
    });

    await runPair(oauthProviderPostLoginProfile, async (s) => {
      const origin = s.profile.origin;
      const redirectUri = "https://rp.example.test/callback";
      const registration = await postJson(s.a, origin, "/oauth2/register", {
        redirect_uris: [redirectUri],
      });
      expect(registration.status).toBe(201);
      const client = (await registration.json()) as { client_id: string };
      const user = await signUp(s.b, origin, "post-login");
      const verifier = randomBytes(32).toString("base64url");
      const challenge = createHash("sha256").update(verifier).digest("base64url");
      const query = new URLSearchParams({
        client_id: client.client_id,
        redirect_uri: redirectUri,
        response_type: "code",
        scope: "openid",
        state: "post-login-state",
        code_challenge: challenge,
        code_challenge_method: "S256",
      });
      const authorize = await getWithCookie(
        s.a,
        `/oauth2/authorize?${query}`,
        user.cookie,
      );
      const selection = parseRedirect(
        authorize,
        await authorize.clone().text(),
        origin,
      );
      expect(selection.pathname).toBe("/select-account");
      const continued = await postJson(
        s.a,
        origin,
        "/oauth2/continue",
        { selected: true, oauth_query: selection.searchParams.toString() },
        { cookie: user.cookie },
      );
      expect(continued.status, await continued.clone().text()).toBe(200);
      const setup = new URL(
        ((await continued.json()) as { url: string }).url,
        origin,
      );
      expect(setup.pathname).toBe("/setup");
      expect(setup.searchParams.get("sig")).toBeTruthy();
    });

    await runPair(oauthProviderPostLoginGateProfile, async (s) => {
      const origin = s.profile.origin;
      const redirectUri = "https://rp.example.test/callback";
      const registration = await postJson(s.a, origin, "/oauth2/register", {
        redirect_uris: [redirectUri],
      });
      expect(registration.status).toBe(201);
      const client = (await registration.json()) as { client_id: string };
      const user = await signUp(s.b, origin, "post-login-gate");
      const verifier = randomBytes(32).toString("base64url");
      const challenge = createHash("sha256").update(verifier).digest("base64url");
      const query = new URLSearchParams({
        client_id: client.client_id,
        redirect_uri: redirectUri,
        response_type: "code",
        scope: "openid",
        state: "post-login-gate-state",
        code_challenge: challenge,
        code_challenge_method: "S256",
      });
      const authorize = await getWithCookie(
        s.a,
        `/oauth2/authorize?${query}`,
        user.cookie,
      );
      const gate = parseRedirect(
        authorize,
        await authorize.clone().text(),
        origin,
      );
      expect(gate.pathname).toBe("/select-organization");
      expect(gate.searchParams.get("sig")).toBeTruthy();
      const continued = await postJson(
        s.a,
        origin,
        "/oauth2/continue",
        { postLogin: true, oauth_query: gate.searchParams.toString() },
        { cookie: user.cookie },
      );
      expect(continued.status, await continued.clone().text()).toBe(200);
      const stillGate = new URL(
        ((await continued.json()) as { url: string }).url,
        origin,
      );
      expect(stillGate.pathname).toBe("/select-organization");
      const promptNone = new URLSearchParams(query);
      promptNone.set("prompt", "none");
      const noneResponse = await getWithCookie(
        s.a,
        `/oauth2/authorize?${promptNone}`,
        user.cookie,
      );
      const noneUrl = parseRedirect(
        noneResponse,
        await noneResponse.clone().text(),
        origin,
      );
      expect(noneUrl.searchParams.get("error")).toBe("interaction_required");
    });
  },
  { timeout: 900_000 },
);

scenario("oauth_provider facade coverage", async (s) => {
  const origin = s.profile.origin;
  const base = `${origin}/api/auth`;
  const redirectUri = "https://rp.example.test/facade";
  const user = await signUp(s.b, origin, "facade");
  const verifier = randomBytes(32).toString("base64url");
  const challenge = createHash("sha256").update(verifier).digest("base64url");
  const direct = (operation: string, input: object) =>
    s.a.direct(`oauthProvider.facade.${operation}`, input) as Promise<{
      ok: boolean;
      status: number;
      value?: any;
      code?: string;
    }>;

  const registered = await direct("registerOAuthClient", {
    body: { redirect_uris: [redirectUri], client_name: "Facade Registered" },
  });
  expect(registered, JSON.stringify(registered)).toMatchObject({
    ok: true,
    status: 200,
  });
  const registeredClient = registered.value as {
    client_id: string;
    client_secret: string;
  };
  expect(registeredClient.client_id).toBeTruthy();

  const adminCreated = await direct("adminCreateOAuthClient", {
    cookie: user.cookie,
    body: { redirect_uris: [redirectUri], client_name: "Facade Admin" },
  });
  expect(adminCreated).toMatchObject({ ok: true, status: 200 });
  const adminClient = adminCreated.value as { client_id: string };

  const adminUpdated = await direct("adminUpdateOAuthClient", {
    cookie: user.cookie,
    body: {
      client_id: adminClient.client_id,
      update: { client_name: "Facade Admin Updated" },
    },
  });
  expect(adminUpdated).toMatchObject({ ok: true, status: 200 });
  expect(adminUpdated.value.client_name).toBe("Facade Admin Updated");

  const created = await direct("createOAuthClient", {
    cookie: user.cookie,
    body: { redirect_uris: [redirectUri], client_name: "Facade Created" },
  });
  expect(created).toMatchObject({ ok: true, status: 200 });
  const ownedClient = created.value as { client_id: string };

  const fetched = await direct("getOAuthClient", {
    cookie: user.cookie,
    query: { client_id: adminClient.client_id },
  });
  expect(fetched).toMatchObject({ ok: true, status: 200 });
  expect(fetched.value.client_secret).toBeUndefined();

  const publicFetched = await direct("getOAuthClientPublic", {
    cookie: user.cookie,
    query: { client_id: adminClient.client_id },
  });
  expect(publicFetched).toMatchObject({ ok: true, status: 200 });
  expect(publicFetched.value.client_id).toBe(adminClient.client_id);

  const clients = await direct("getOAuthClients", { cookie: user.cookie });
  expect(clients).toMatchObject({ ok: true, status: 200 });
  expect(
    (clients.value as any[]).some(
      (entry) => entry.client_id === adminClient.client_id,
    ),
  ).toBe(true);

  const updated = await direct("updateOAuthClient", {
    cookie: user.cookie,
    body: {
      client_id: ownedClient.client_id,
      update: { client_name: "Facade Updated" },
    },
  });
  expect(updated).toMatchObject({ ok: true, status: 200 });
  expect(updated.value.client_name).toBe("Facade Updated");

  const rotated = await direct("rotateClientSecret", {
    cookie: user.cookie,
    body: { client_id: ownedClient.client_id },
  });
  expect(rotated).toMatchObject({ ok: true, status: 200 });
  expect(rotated.value.client_secret).toBeTruthy();
  expect(rotated.value.client_secret).not.toBe(created.value.client_secret);

  const serverConfig = await direct("getOAuthServerConfig", {});
  expect(serverConfig).toMatchObject({ ok: true, status: 200 });
  expect(serverConfig.value.issuer).toBe(base);
  const openidConfig = await direct("getOpenIdConfig", {});
  expect(openidConfig).toMatchObject({ ok: true, status: 200 });
  expect(openidConfig.value.end_session_endpoint).toBe(
    `${base}/oauth2/end-session`,
  );

  const authorizeInput = {
    query: {
      client_id: adminClient.client_id,
      redirect_uri: redirectUri,
      response_type: "code",
      scope: "openid",
      state: "facade-authorize",
      code_challenge: challenge,
      code_challenge_method: "S256",
    },
    cookie: user.cookie,
    headers: { accept: "application/json" },
  };
  const authorized = await direct("oauth2Authorize", authorizeInput);
  expect(authorized, JSON.stringify(authorized)).toMatchObject({
    ok: true,
    status: 200,
  });
  const authorizeUrl = new URL(authorized.value.url, origin);
  expect(authorizeUrl.pathname).toBe("/consent");
  const signedConsentQuery = authorizeUrl.searchParams.toString();

  const publicPrelogin = await direct("getOAuthClientPublicPrelogin", {
    body: {
      client_id: adminClient.client_id,
      oauth_query: signedConsentQuery,
    },
  });
  expect(publicPrelogin, JSON.stringify(publicPrelogin)).toMatchObject({
    ok: true,
    status: 200,
  });
  expect(publicPrelogin.value.client_id).toBe(adminClient.client_id);

  const consent = await direct("oauth2Consent", {
    cookie: user.cookie,
    body: { accept: true, oauth_query: signedConsentQuery },
  });
  expect(consent, JSON.stringify(consent)).toMatchObject({
    ok: true,
    status: 200,
  });
  const consentCallback = new URL(consent.value.url);
  expect(consentCallback.searchParams.has("code")).toBe(true);

  const consents = await direct("getOAuthConsents", { cookie: user.cookie });
  expect(consents).toMatchObject({ ok: true, status: 200 });
  const consentRow = (consents.value as any[]).find(
    (entry) => entry.clientId === adminClient.client_id,
  );
  expect(consentRow).toBeTruthy();
  const fetchedConsent = await direct("getOAuthConsent", {
    cookie: user.cookie,
    query: { id: consentRow.id },
  });
  expect(fetchedConsent).toMatchObject({ ok: true, status: 200 });
  expect(fetchedConsent.value.id).toBe(consentRow.id);
  const updatedConsent = await direct("updateOAuthConsent", {
    cookie: user.cookie,
    body: { id: consentRow.id, update: { scopes: ["openid", "profile"] } },
  });
  expect(updatedConsent).toMatchObject({ ok: true, status: 200 });
  expect(updatedConsent.value.scopes).toEqual(["openid", "profile"]);
  const deletedConsent = await direct("deleteOAuthConsent", {
    cookie: user.cookie,
    body: { id: consentRow.id },
  });
  expect(deletedConsent).toMatchObject({ ok: true, status: 200 });

  const secondAuthorize = await direct("oauth2Authorize", {
    query: {
      client_id: ownedClient.client_id,
      redirect_uri: redirectUri,
      response_type: "code",
      scope: "openid",
      state: "facade-alias",
      code_challenge: challenge,
      code_challenge_method: "S256",
    },
    cookie: user.cookie,
    headers: { accept: "application/json" },
  });
  expect(secondAuthorize).toMatchObject({ ok: true, status: 200 });
  const secondConsent = await direct("oauth2Consent", {
    cookie: user.cookie,
    body: {
      accept: true,
      oauth_query: new URL(secondAuthorize.value.url, origin).searchParams.toString(),
    },
  });
  expect(secondConsent).toMatchObject({ ok: true, status: 200 });
  const secondConsents = await direct("getOAuthConsents", {
    cookie: user.cookie,
  });
  const secondConsentRow = (secondConsents.value as any[]).find(
    (entry) => entry.clientId === ownedClient.client_id,
  );
  const bloodSide =
    s.pairing.a === "blood" ? s.a : s.pairing.b === "blood" ? s.b : null;
  if (bloodSide !== null) {
    const aliasDeleted = (await bloodSide.direct(
      "oauthProvider.facade.deleteOAuthClientConsent",
      { cookie: user.cookie, body: { id: secondConsentRow.id } },
    )) as { ok: boolean; status: number };
    expect(aliasDeleted).toMatchObject({ ok: true, status: 200 });
  }

  const createQuery = new URLSearchParams({
    client_id: adminClient.client_id,
    redirect_uri: redirectUri,
    response_type: "code",
    scope: "openid email",
    state: "facade-continue",
    code_challenge: challenge,
    code_challenge_method: "S256",
    prompt: "create",
  });
  const createAuthorize = await getWithCookie(
    s.a,
    `/oauth2/authorize?${createQuery}`,
    user.cookie,
  );
  const createUrl = parseRedirect(
    createAuthorize,
    await createAuthorize.clone().text(),
    origin,
  );
  expect(createUrl.pathname).toBe("/login");
  const continued = await direct("oauth2Continue", {
    cookie: user.cookie,
    body: {
      created: true,
      oauth_query: createUrl.searchParams.toString(),
    },
  });
  expect(continued, JSON.stringify(continued)).toMatchObject({
    ok: true,
    status: 200,
  });
  expect(new URL(continued.value.url, origin).pathname).toBe("/consent");

  const disabledRotateKeys = await direct("rotateClientKeys", {
    body: {
      client_assertion: "not-a-jwt",
      client_assertion_type:
        "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      jwks: { keys: [{}] },
    },
  });
  expect(disabledRotateKeys).toMatchObject({
    ok: false,
    status: 403,
    code: "access_denied",
  });

  const deleted = await direct("deleteOAuthClient", {
    cookie: user.cookie,
    body: { client_id: ownedClient.client_id },
  });
  expect(deleted).toMatchObject({ ok: true, status: 200 });
});

it(
  "oauth_provider config profile validation and redaction",
  async () => {
    const baseOAuth = oauthProviderProfile.oauthProvider!;
    const invalidConfigs: Array<{ config: Record<string, unknown>; match: RegExp }> = [
      {
        config: {
          ...baseOAuth,
          disableJwtPlugin: true,
          storeClientSecret: "hashed",
        },
        match: /hashed requires the jwt plugin/,
      },
      {
        config: {
          ...baseOAuth,
          disableJwtPlugin: false,
          storeClientSecret: "encrypted",
        },
        match: /encrypted requires disableJwtPlugin/,
      },
      {
        config: {
          ...baseOAuth,
          advertisedTokenEndpointAuthMethodsSupported: ["not-supported"],
        },
        match: /not a supported token endpoint auth method/,
      },
      {
        config: {
          ...baseOAuth,
          initialAccessTokens: [
            { token: "duplicate-token" },
            { token: "duplicate-token" },
          ],
        },
        match: /must not be repeated/,
      },
      {
        config: { ...baseOAuth, requireOpenId: true, scopes: ["profile"] },
        match: /requires openid in scopes/,
      },
      {
        config: {
          ...baseOAuth,
          validateRedirectOrigins: ["http://insecure.example.test"],
        },
        match: /must be an origin/,
      },
    ];
    for (const entry of invalidConfigs) {
      expect(() =>
        referenceProfile({
          ...oauthProviderProfile,
          id: "oauth_provider-invalid-profile",
          oauthProvider: entry.config as typeof baseOAuth,
        }),
      ).toThrow(entry.match);
    }
    const shortPairwise = "short-pairwise-marker";
    let pairwiseError = "";
    try {
      referenceProfile({
        ...oauthProviderProfile,
        id: "oauth_provider-short-pairwise",
        oauthProvider: {
          ...baseOAuth,
          pairwiseSecret: shortPairwise,
        },
      });
    } catch (error) {
      pairwiseError = String(error);
    }
    expect(pairwiseError).toMatch(/pairwiseSecret/);
    expect(pairwiseError).not.toContain(shortPairwise);
    expect(() =>
      referenceProfile({
        ...oauthProviderProfile,
        id: "oauth_provider-clock-tolerance-valid",
        oauthProvider: { ...baseOAuth, assertionClockTolerance: 120 },
      }),
    ).not.toThrow();

    const schemaTool = await ensureSchemaTool();
    await runPair(oauthProviderProfile, async (s) => {
      const runCheck = async (profile: typeof oauthProviderProfile) => {
        const dir = await mkdtemp("/tmp/opencode/oauth-invalid-");
        const configPath = join(dir, "config.toml");
        await writeFile(configPath, renderBloodHostConfig(profile), "utf8");
        const env: NodeJS.ProcessEnv = {
          ...process.env,
          BETTER_AUTH_URL: profile.origin,
          BETTER_AUTH_SECRET: profile.keys.secret,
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
      const pairwiseMarker = "redaction-pairwise-marker-0123456789abcdef";
      const { jwt: _jwt, ...withoutJwt } = oauthProviderProfile;
      const missingJwtProfile = {
        ...withoutJwt,
        id: "oauth_provider-missing-jwt",
        oauthProvider: {
          ...baseOAuth,
          pairwiseSecret: pairwiseMarker,
        },
      } as typeof oauthProviderProfile;
      const missingJwt = await runCheck(missingJwtProfile);
      expect(missingJwt.status, missingJwt.output).not.toBe(0);
      expect(missingJwt.output).not.toContain(oauthProviderProfile.keys.secret);
      expect(missingJwt.output).not.toContain(pairwiseMarker);
      const badIssuerProfile = {
        ...oauthProviderProfile,
        id: "oauth_provider-bad-issuer",
        jwt: {
          jwks: {},
          jwt: { issuer: "not-a-valid-url" },
        },
      } as typeof oauthProviderProfile;
      const badIssuer = await runCheck(badIssuerProfile);
      expect(badIssuer.status, badIssuer.output).not.toBe(0);
      expect(badIssuer.output).not.toContain(oauthProviderProfile.keys.secret);
      expect(badIssuer.output).not.toContain("not-a-valid-url");
    });
  },
  { timeout: 900_000 },
);
