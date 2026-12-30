import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { request as httpsRequest } from "node:https";
import { join } from "node:path";
import { afterAll, beforeAll, expect, it } from "bun:test";
import { renderBloodHostConfig } from "../harness/blood.js";
import { startDnsPeer } from "../harness/dns-peer.js";
import { startGenericOAuthPeer } from "../harness/generic-oauth-peer.js";
import { seedAuthenticatedUserForSide } from "../harness/fast-seed.js";
import { addHostsEntries, removeHostsEntries } from "../harness/hosts-file.js";
import { runPair, scenario, type Side } from "../harness/pair.js";
import { parseSsoConfig, withOrigin } from "../harness/profile.js";
import { ensureSchemaTool } from "../harness/probes.js";
import { startSsoIdpPeer } from "../harness/sso-peer.js";
import {
  SSO_DNS_ENV,
  SSO_IDP_ORIGIN_ENV,
  SSO_SOCIAL_ENV,
  SSO_SOCIAL_PROVIDER_ID,
  SSO_TRUST_ROOTS_ENV,
  makeSsoDefaultSsoProfile,
  ssoAdditionalFieldsProfile,
  ssoConfiguredProfile,
  ssoCustomTokenPrefixProfile,
  ssoDefaultOverrideProfile,
  ssoDisabledProfile,
  ssoDisabledSignupProfile,
  ssoDomainVerificationDisabledProfile,
  ssoMappedProfile,
  ssoMappingProfile,
  ssoOrganizationProfile,
  ssoOrganizationSocialProfile,
  ssoProfile,
  ssoProvidersLimitOneProfile,
  ssoProvidersLimitZeroProfile,
  ssoSerialProfile,
  ssoSharedRedirectProfile,
  ssoTrustEmailVerifiedProfile,
} from "../profiles/sso.js";

const publicLookingHost = "sso-public-looking.example.test";
const publicLookingLine = `127.0.0.1 ${publicLookingHost}`;
let dnsPeer!: Awaited<ReturnType<typeof startDnsPeer>>;
let idpPeer!: Awaited<ReturnType<typeof startSsoIdpPeer>>;
let genericPeer!: Awaited<ReturnType<typeof startGenericOAuthPeer>>;
let combinedCaPath = "";
let hostsLine = "";

beforeAll(async () => {
  dnsPeer = await startDnsPeer();
  idpPeer = await startSsoIdpPeer();
  genericPeer = await startGenericOAuthPeer({
    clientId: "sso-social-client",
    clientSecret: "sso-social-secret",
    providers: { [SSO_SOCIAL_PROVIDER_ID]: {} },
  });
  mkdirSync("/tmp/opencode", { recursive: true });
  combinedCaPath = `/tmp/opencode/sso-combined-ca-${randomBytes(8).toString("hex")}.pem`;
  writeFileSync(combinedCaPath, `${idpPeer.caPem}\n${genericPeer.caPem}\n`, "utf8");
  process.env[SSO_DNS_ENV] = dnsPeer.address;
  process.env[SSO_IDP_ORIGIN_ENV] = idpPeer.origin;
  process.env[SSO_TRUST_ROOTS_ENV] = combinedCaPath;
  process.env[SSO_SOCIAL_ENV.clientId] = "sso-social-client";
  process.env[SSO_SOCIAL_ENV.clientSecret] = "sso-social-secret";
  const socialEndpoints = genericPeer.endpoints(SSO_SOCIAL_PROVIDER_ID);
  process.env[SSO_SOCIAL_ENV.authorizeUrl] = socialEndpoints.authorizeUrl;
  process.env[SSO_SOCIAL_ENV.tokenUrl] = socialEndpoints.tokenUrl;
  process.env[SSO_SOCIAL_ENV.userInfoUrl] = socialEndpoints.userInfoUrl;
  hostsLine = `127.0.0.1 ${idpPeer.hostname}`;
  addHostsEntries([hostsLine, publicLookingLine]);
});

afterAll(async () => {
  try {
    removeHostsEntries([hostsLine, publicLookingLine]);
  } catch {
    // Ignore hosts cleanup failures.
  }
  try {
    if (combinedCaPath) rmSync(combinedCaPath, { force: true });
  } catch {
    // Ignore temp CA cleanup failures.
  }
  if (dnsPeer) await dnsPeer.close();
  if (idpPeer) await idpPeer.close();
  if (genericPeer) await genericPeer.close();
  delete process.env[SSO_DNS_ENV];
  delete process.env[SSO_IDP_ORIGIN_ENV];
  delete process.env[SSO_TRUST_ROOTS_ENV];
  delete process.env[SSO_SOCIAL_ENV.clientId];
  delete process.env[SSO_SOCIAL_ENV.clientSecret];
  delete process.env[SSO_SOCIAL_ENV.authorizeUrl];
  delete process.env[SSO_SOCIAL_ENV.tokenUrl];
  delete process.env[SSO_SOCIAL_ENV.userInfoUrl];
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
    name: `SSO ${label}`,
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
    name: `SSO ${label}`,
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

function publishToken(
  providerId: string,
  domain: string,
  token: string,
  tokenPrefix = "better-auth-token",
): string {
  const name = `_${tokenPrefix}-${providerId}.${domain}`;
  const split = Math.max(1, Math.floor(token.length / 2));
  dnsPeer.setTxt(name, [[token.slice(0, split), token.slice(split)]]);
  return name;
}

async function fetchAuthorizationRedirect(
  url: string,
): Promise<{ status: number; location: string }> {
  return await new Promise((resolveRequest, rejectRequest) => {
    const parsed = new URL(url);
    const req = httpsRequest(
      {
        hostname: parsed.hostname,
        port: parsed.port,
        path: `${parsed.pathname}${parsed.search}`,
        method: "GET",
        ca: idpPeer.caPem,
        headers: { host: parsed.host },
      },
      (res) => {
        res.resume();
        res.on("end", () => {
          resolveRequest({
            status: res.statusCode ?? 0,
            location: String(res.headers.location ?? ""),
          });
        });
      },
    );
    req.on("error", rejectRequest);
    req.end();
  });
}

function delay(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

scenario("domain proof to login", async (s) => {
  const origin = s.profile.origin;
  const providerId = `workforce-${randomBytes(4).toString("hex")}`;
  const domain = "example.com";
  const clientId = `sso-client-${randomBytes(4).toString("hex")}`;
  const clientSecret = `sso-secret-${randomBytes(8).toString("hex")}`;
  idpPeer.reset();
  idpPeer.configure({
    clientId,
    clientSecret,
    claims: {
      sub: "ada-subject",
      email: "ada@example.com",
      email_verified: true,
      name: "Ada Lovelace",
    },
  });

  const user = await signUp(s.a, origin, "owner");
  const register = await postJson(
    s.b,
    origin,
    "/sso/register",
    {
      providerId,
      issuer: idpPeer.issuer(),
      domain,
      oidcConfig: {
        clientId,
        clientSecret,
        discoveryEndpoint: idpPeer.discoveryUrl(),
        pkce: true,
        scopes: ["openid", "email", "profile"],
      },
    },
    { cookie: user.cookie },
  );
  expect(register.status, await register.clone().text()).toBe(200);
  const registered = (await register.json()) as {
    providerId: string;
    domainVerified: boolean;
    domainVerificationToken: string;
  };
  expect(registered.providerId).toBe(providerId);
  expect(registered.domainVerified).toBe(false);
  expect(typeof registered.domainVerificationToken).toBe("string");
  publishToken(providerId, domain, registered.domainVerificationToken);

  const requestVerification = await postJson(
    s.a,
    origin,
    "/sso/request-domain-verification",
    { providerId },
    { cookie: user.cookie },
  );
  expect(requestVerification.status, await requestVerification.clone().text()).toBe(201);

  const proof = await postJson(
    s.b,
    origin,
    "/sso/verify-domain",
    { providerId },
    { cookie: user.cookie },
  );
  expect(proof.status).toBe(204);

  const signIn = await postJson(
    s.a,
    origin,
    "/sign-in/sso",
    { email: "ada@example.com", callbackURL: "/dashboard" },
  );
  expect(signIn.status, await signIn.clone().text()).toBe(200);
  const signInBody = (await signIn.json()) as { url: string; redirect: boolean };
  expect(signInBody.redirect).toBe(true);
  const stateCookie = cookiesFromResponse(signIn);

  const peerRedirect = await fetchAuthorizationRedirect(signInBody.url);
  expect(peerRedirect.status).toBe(302);
  const callbackUrl = new URL(peerRedirect.location);
  expect(callbackUrl.pathname).toMatch(/\/sso\/callback\//);

  const callbackPath = `${callbackUrl.pathname.replace(/^\/api\/auth/, "")}${callbackUrl.search}`;
  const callback = await s.b.request(callbackPath, {
    method: "GET",
    credentials: "omit",
    redirect: "manual",
    headers: {
      cookie: stateCookie,
      origin,
    },
  });
  expect(callback.status, await callback.clone().text()).toBe(302);
  expect(callback.headers.get("location")).toBe("/dashboard");
  const sessionCookie = cookiesFromResponse(callback);
  expect(sessionCookie.length).toBeGreaterThan(0);

  const sessionResponse = await s.a.request("/get-session", {
    method: "GET",
    credentials: "omit",
    headers: { cookie: sessionCookie },
  });
  expect(sessionResponse.status).toBe(200);
  const session = (await sessionResponse.json()) as {
    user: { email: string };
  };
  expect(session.user.email).toBe("ada@example.com");
});


scenario("sso", async (s) => {
  const origin = s.profile.origin;
  const suffix = randomBytes(4).toString("hex");
  const domain = `lifecycle-${suffix}.example.test`;
  const providerId = `lifecycle-${suffix}`;
  const clientId = `client-${suffix}`;
  const clientSecret = `secret-${suffix}`;
  idpPeer.reset();
  idpPeer.configure({
    clientId,
    clientSecret,
    claims: {
      sub: `subject-${suffix}`,
      email: `ada@${domain}`,
      email_verified: true,
      name: "Ada Lifecycle",
    },
  });
  const owner = await signUp(s.a, origin, "lifecycle-owner");
  const register = await postJson(
    s.a,
    origin,
    "/sso/register",
    {
      providerId,
      issuer: idpPeer.issuer(),
      domain,
      oidcConfig: {
        clientId,
        clientSecret,
        discoveryEndpoint: idpPeer.discoveryUrl(),
        pkce: true,
        scopes: ["openid", "email", "profile"],
      },
    },
    { cookie: owner.cookie },
  );
  expect(register.status, await register.clone().text()).toBe(200);
  const registered = (await register.json()) as {
    providerId: string;
    domainVerified: boolean;
    domainVerificationToken: string;
    oidcConfig: { clientSecret?: string; clientId?: string };
  };
  expect(registered.oidcConfig.clientSecret).toBe(clientSecret);
  expect(registered.oidcConfig.clientId).toBe(clientId);

  const list = await s.b.request("/sso/providers", {
    method: "GET",
    credentials: "omit",
    headers: { cookie: owner.cookie },
  });
  expect(list.status, await list.clone().text()).toBe(200);
  const listText = await list.clone().text();
  expect(listText).not.toContain(clientSecret);
  expect(listText).not.toContain(clientId);
  const listed = JSON.parse(listText) as {
    providers: Array<{ providerId: string; oidcConfig?: { clientIdLastFour?: string; clientSecret?: string } }>;
  };
  const listedProvider = listed.providers.find((p) => p.providerId === providerId);
  expect(listedProvider?.oidcConfig?.clientIdLastFour).toBe(
    `****${clientId.slice(-4)}`,
  );
  expect(listedProvider?.oidcConfig?.clientSecret).toBeUndefined();

  const get = await s.a.request(
    `/sso/get-provider?providerId=${encodeURIComponent(providerId)}`,
    {
      method: "GET",
      credentials: "omit",
      headers: { cookie: owner.cookie },
    },
  );
  expect(get.status, await get.clone().text()).toBe(200);
  const getText = await get.clone().text();
  expect(getText).not.toContain(clientSecret);
  expect(getText).not.toContain(clientId);

  // OIDC partial update preserves omitted secret.
  const update = await postJson(
    s.b,
    origin,
    "/sso/update-provider",
    {
      providerId,
      oidcConfig: { scopes: ["openid", "email", "profile", "offline_access"] },
    },
    { cookie: owner.cookie },
  );
  expect(update.status, await update.clone().text()).toBe(200);
  const updateText = await update.clone().text();
  expect(updateText).not.toContain(clientSecret);
  const rowAfterUpdate = await s.db.query(
    'SELECT "oidcConfig" FROM "ssoProvider" WHERE "providerId" = $1',
    [providerId],
  );
  expect(rowAfterUpdate.rows).toHaveLength(1);
  const storedOidc = JSON.parse(String(rowAfterUpdate.rows[0].oidcConfig)) as {
    clientSecret?: string;
    scopes?: string[];
  };
  expect(storedOidc.clientSecret).toBe(clientSecret);
  expect(storedOidc.scopes).toContain("offline_access");

  const requestVerification = await postJson(
    s.a,
    origin,
    "/sso/request-domain-verification",
    { providerId },
    { cookie: owner.cookie },
  );
  expect(requestVerification.status).toBe(201);
  const verificationBody = (await requestVerification.json()) as {
    domainVerificationToken: string;
  };
  expect(typeof verificationBody.domainVerificationToken).toBe("string");
  const dnsName = `_better-auth-token-${providerId}.${domain}`;
  dnsPeer.clear(dnsName);
  const missing = await postJson(
    s.b,
    origin,
    "/sso/verify-domain",
    { providerId },
    { cookie: owner.cookie },
  );
  expect(missing.status).toBe(502);
  const missingBody = (await missing.json()) as { code: string; message: string };
  expect(missingBody.code).toBe("DOMAIN_VERIFICATION_FAILED");
  expect(missingBody.message).toBe(
    `Unable to verify domain ownership for ${domain}. Try again later`,
  );
  dnsPeer.setTxt(dnsName, [["wrong-token"]]);
  const wrongToken = await postJson(
    s.a,
    origin,
    "/sso/verify-domain",
    { providerId },
    { cookie: owner.cookie },
  );
  expect(wrongToken.status).toBe(502);
  dnsPeer.setTxt(dnsName, [
    [
      verificationBody.domainVerificationToken.slice(0, 10),
      verificationBody.domainVerificationToken.slice(10),
    ],
  ]);
  const verified = await postJson(
    s.b,
    origin,
    "/sso/verify-domain",
    { providerId },
    { cookie: owner.cookie },
  );
  expect(verified.status).toBe(204);
  const verifyAgain = await postJson(
    s.a,
    origin,
    "/sso/verify-domain",
    { providerId },
    { cookie: owner.cookie },
  );
  expect(verifyAgain.status).toBe(409);
  expect(((await verifyAgain.json()) as { code: string }).code).toBe(
    "DOMAIN_VERIFIED",
  );
  const requestAgain = await postJson(
    s.b,
    origin,
    "/sso/request-domain-verification",
    { providerId },
    { cookie: owner.cookie },
  );
  expect(requestAgain.status).toBe(409);

  // Domain update resets verification.
  const newDomain = `changed-${suffix}.example.test`;
  const domainUpdate = await postJson(
    s.a,
    origin,
    "/sso/update-provider",
    { providerId, domain: newDomain },
    { cookie: owner.cookie },
  );
  expect(domainUpdate.status).toBe(200);
  const afterDomainUpdate = (await domainUpdate.json()) as {
    domain: string;
    domainVerified: boolean;
  };
  expect(afterDomainUpdate.domain).toBe(newDomain);
  expect(afterDomainUpdate.domainVerified).toBe(false);
  const reverifyRequest = await postJson(
    s.a,
    origin,
    "/sso/request-domain-verification",
    { providerId },
    { cookie: owner.cookie },
  );
  expect(reverifyRequest.status).toBe(201);
  const reverifyToken = ((await reverifyRequest.json()) as {
    domainVerificationToken: string;
  }).domainVerificationToken;
  publishToken(providerId, newDomain, reverifyToken);
  const reverify = await postJson(
    s.b,
    origin,
    "/sso/verify-domain",
    { providerId },
    { cookie: owner.cookie },
  );
  expect(reverify.status, await reverify.clone().text()).toBe(204);
  const reverifiedRow = await s.db.query(
    'SELECT "domainVerified" FROM "ssoProvider" WHERE "providerId" = $1',
    [providerId],
  );
  expect(reverifiedRow.rows[0].domainVerified).toBe(true);

  // Unauthorized / forbidden access and validation errors.
  const other = await signUp(s.b, origin, "lifecycle-other");
  for (const [path, body] of [
    ["/sso/get-provider", null],
    ["/sso/update-provider", { providerId, domain: "evil.example.test" }],
    ["/sso/delete-provider", { providerId }],
    ["/sso/request-domain-verification", { providerId }],
    ["/sso/verify-domain", { providerId }],
  ] as const) {
    const pathWithQuery =
      path === "/sso/get-provider"
        ? `${path}?providerId=${encodeURIComponent(providerId)}`
        : path;
    const response =
      body === null
        ? await s.a.request(pathWithQuery, {
            method: "GET",
            credentials: "omit",
            headers: { cookie: other.cookie },
          })
        : await postJson(s.a, origin, pathWithQuery, body, {
            cookie: other.cookie,
          });
    expect(response.status, `${path} forbidden`).toBe(403);
  }
  const unauth = await s.b.request("/sso/providers", {
    method: "GET",
    credentials: "omit",
  });
  expect(unauth.status).toBe(401);
  const duplicate = await postJson(
    s.a,
    origin,
    "/sso/register",
    {
      providerId,
      issuer: idpPeer.issuer(),
      domain,
      oidcConfig: { clientId, clientSecret, discoveryEndpoint: idpPeer.discoveryUrl() },
    },
    { cookie: owner.cookie },
  );
  expect(duplicate.status).toBe(422);
  const reserved = await postJson(
    s.b,
    origin,
    "/sso/register",
    {
      providerId: "credential",
      issuer: idpPeer.issuer(),
      domain,
      oidcConfig: { clientId, clientSecret, discoveryEndpoint: idpPeer.discoveryUrl() },
    },
    { cookie: owner.cookie },
  );
  expect(reserved.status).toBe(422);
  const unknownVerify = await postJson(
    s.a,
    origin,
    "/sso/verify-domain",
    { providerId: `missing-${suffix}` },
    { cookie: owner.cookie },
  );
  expect(unknownVerify.status).toBe(404);

  // Helper to register a fresh provider for race checks.
  const registerProvider = async (
    pid: string,
    providerDomain: string,
  ): Promise<{ token: string }> => {
    const response = await postJson(
      s.a,
      origin,
      "/sso/register",
      {
        providerId: pid,
        issuer: idpPeer.issuer(),
        domain: providerDomain,
        oidcConfig: {
          clientId,
          clientSecret,
          discoveryEndpoint: idpPeer.discoveryUrl(),
        },
      },
      { cookie: owner.cookie },
    );
    expect(response.status, await response.clone().text()).toBe(200);
    return (await response.json()) as { token: string };
  };
  const requestToken = async (pid: string): Promise<string> => {
    const response = await postJson(
      s.b,
      origin,
      "/sso/request-domain-verification",
      { providerId: pid },
      { cookie: owner.cookie },
    );
    expect(response.status, await response.clone().text()).toBe(201);
    return ((await response.json()) as { domainVerificationToken: string })
      .domainVerificationToken;
  };

  // Domain changed while DNS lookup is in flight -> conditional conflict.
  const raceId = `race-${suffix}`;
  const raceDomain = `race-${suffix}.example.test`;
  await registerProvider(raceId, raceDomain);
  const raceToken = await requestToken(raceId);
  const raceName = `_better-auth-token-${raceId}.${raceDomain}`;
  dnsPeer.setTxt(raceName, [[raceToken]]);
  const raceHold = dnsPeer.holdNext(raceName);
  const raceVerifyPromise = postJson(
    s.a,
    origin,
    "/sso/verify-domain",
    { providerId: raceId },
    { cookie: owner.cookie },
  );
  await raceHold.started;
  const raceUpdate = await postJson(
    s.b,
    origin,
    "/sso/update-provider",
    { providerId: raceId, domain: `victim-${suffix}.example.test` },
    { cookie: owner.cookie },
  );
  expect(raceUpdate.status).toBe(200);
  raceHold.release();
  const raceVerify = await raceVerifyPromise;
  expect(raceVerify.status).toBe(409);
  expect(await raceVerify.json()).toEqual({
    code: "SSO_PROVIDER_CHANGED",
    message:
      "SSO provider changed while domain verification was in progress. Reload the provider and try again",
  });
  const raceRow = await s.db.query(
    'SELECT "domain", "domainVerified" FROM "ssoProvider" WHERE "providerId" = $1',
    [raceId],
  );
  expect(raceRow.rows[0].domain).toBe(`victim-${suffix}.example.test`);
  expect(raceRow.rows[0].domainVerified).toBe(false);

  // Provider deleted while DNS lookup is in flight.
  const deleteId = `delete-race-${suffix}`;
  const deleteDomain = `delete-${suffix}.example.test`;
  await registerProvider(deleteId, deleteDomain);
  const deleteToken = await requestToken(deleteId);
  const deleteName = `_better-auth-token-${deleteId}.${deleteDomain}`;
  dnsPeer.setTxt(deleteName, [[deleteToken]]);
  const deleteHold = dnsPeer.holdNext(deleteName);
  const deleteVerifyPromise = postJson(
    s.b,
    origin,
    "/sso/verify-domain",
    { providerId: deleteId },
    { cookie: owner.cookie },
  );
  await deleteHold.started;
  const deleted = await postJson(
    s.a,
    origin,
    "/sso/delete-provider",
    { providerId: deleteId },
    { cookie: owner.cookie },
  );
  expect(deleted.status).toBe(200);
  deleteHold.release();
  const deleteVerify = await deleteVerifyPromise;
  expect(deleteVerify.status).toBe(409);

  // Replacement with the same providerId cannot inherit an old proof.
  const replacementId = `replacement-${suffix}`;
  const replacementDomain = `replacement-${suffix}.example.test`;
  await registerProvider(replacementId, replacementDomain);
  const replacementToken = await requestToken(replacementId);
  const replacementName = `_better-auth-token-${replacementId}.${replacementDomain}`;
  dnsPeer.setTxt(replacementName, [[replacementToken]]);
  const replacementHold = dnsPeer.holdNext(replacementName);
  const replacementVerifyPromise = postJson(
    s.a,
    origin,
    "/sso/verify-domain",
    { providerId: replacementId },
    { cookie: owner.cookie },
  );
  await replacementHold.started;
  const removed = await postJson(
    s.b,
    origin,
    "/sso/delete-provider",
    { providerId: replacementId },
    { cookie: owner.cookie },
  );
  expect(removed.status).toBe(200);
  const replacementDomain2 = `replacement2-${suffix}.example.test`;
  const recreated = await postJson(
    s.b,
    origin,
    "/sso/register",
    {
      providerId: replacementId,
      issuer: idpPeer.issuer(),
      domain: replacementDomain2,
      oidcConfig: {
        clientId,
        clientSecret,
        discoveryEndpoint: idpPeer.discoveryUrl(),
      },
    },
    { cookie: owner.cookie },
  );
  expect(recreated.status).toBe(200);
  replacementHold.release();
  const replacementVerify = await replacementVerifyPromise;
  expect(replacementVerify.status).toBe(409);
  const replacementRow = await s.db.query(
    'SELECT "domain", "domainVerified" FROM "ssoProvider" WHERE "providerId" = $1',
    [replacementId],
  );
  expect(replacementRow.rows[0].domain).toBe(replacementDomain2);
  expect(replacementRow.rows[0].domainVerified).toBe(false);

  // Unrelated update while DNS lookup is in flight still verifies.
  const unrelatedId = `unrelated-${suffix}`;
  const unrelatedDomain = `unrelated-${suffix}.example.test`;
  await registerProvider(unrelatedId, unrelatedDomain);
  const unrelatedToken = await requestToken(unrelatedId);
  const unrelatedName = `_better-auth-token-${unrelatedId}.${unrelatedDomain}`;
  dnsPeer.setTxt(unrelatedName, [[unrelatedToken]]);
  const unrelatedHold = dnsPeer.holdNext(unrelatedName);
  const unrelatedVerifyPromise = postJson(
    s.a,
    origin,
    "/sso/verify-domain",
    { providerId: unrelatedId },
    { cookie: owner.cookie },
  );
  await unrelatedHold.started;
  const unrelatedUpdate = await postJson(
    s.b,
    origin,
    "/sso/update-provider",
    { providerId: unrelatedId, oidcConfig: { scopes: ["openid", "email"] } },
    { cookie: owner.cookie },
  );
  expect(unrelatedUpdate.status).toBe(200);
  unrelatedHold.release();
  const unrelatedVerify = await unrelatedVerifyPromise;
  expect(unrelatedVerify.status).toBe(204);

  // Two simultaneous verifications proving the same unchanged domain both pass.
  const simultaneousId = `simultaneous-${suffix}`;
  const simultaneousDomain = `simultaneous-${suffix}.example.test`;
  await registerProvider(simultaneousId, simultaneousDomain);
  const simultaneousToken = await requestToken(simultaneousId);
  const simultaneousName = `_better-auth-token-${simultaneousId}.${simultaneousDomain}`;
  dnsPeer.setTxt(simultaneousName, [[simultaneousToken]]);
  const simultaneousHold = dnsPeer.holdNext(simultaneousName);
  const firstVerify = postJson(
    s.a,
    origin,
    "/sso/verify-domain",
    { providerId: simultaneousId },
    { cookie: owner.cookie },
  );
  const secondVerify = postJson(
    s.b,
    origin,
    "/sso/verify-domain",
    { providerId: simultaneousId },
    { cookie: owner.cookie },
  );
  await simultaneousHold.started;
  await delay(120);
  simultaneousHold.release();
  const simultaneousResponses = await Promise.all([firstVerify, secondVerify]);
  expect(simultaneousResponses.map((r) => r.status)).toEqual([204, 204]);

  // Multi-domain providers require proof for every listed domain.
  const multiId = `multi-${suffix}`;
  const multiDomain1 = `multi-a-${suffix}.example.test`;
  const multiDomain2 = `multi-b-${suffix}.example.test`;
  await registerProvider(multiId, `${multiDomain1},${multiDomain2}`);
  const multiToken = await requestToken(multiId);
  const multiName1 = `_better-auth-token-${multiId}.${multiDomain1}`;
  const multiName2 = `_better-auth-token-${multiId}.${multiDomain2}`;
  dnsPeer.setTxt(multiName1, [[multiToken.slice(0, 8), multiToken.slice(8)]]);
  dnsPeer.clear(multiName2);
  const multiMissing = await postJson(
    s.a,
    origin,
    "/sso/verify-domain",
    { providerId: multiId },
    { cookie: owner.cookie },
  );
  expect(multiMissing.status).toBe(502);
  expect(await multiMissing.json()).toEqual({
    code: "DOMAIN_VERIFICATION_FAILED",
    message: `Unable to verify domain ownership for ${multiDomain2}. Try again later`,
  });
  const multiRowUnverified = await s.db.query(
    'SELECT "domainVerified" FROM "ssoProvider" WHERE "providerId" = $1',
    [multiId],
  );
  expect(multiRowUnverified.rows[0].domainVerified).toBe(false);
  dnsPeer.setTxt(multiName2, [[`prefix-${multiToken}-suffix`]]);
  const multiSubstring = await postJson(
    s.b,
    origin,
    "/sso/verify-domain",
    { providerId: multiId },
    { cookie: owner.cookie },
  );
  expect(multiSubstring.status).toBe(502);
  dnsPeer.setTxt(multiName2, [[`_better-auth-token-${multiId}=${multiToken}`]]);
  const multiVerified = await postJson(
    s.a,
    origin,
    "/sso/verify-domain",
    { providerId: multiId },
    { cookie: owner.cookie },
  );
  expect(multiVerified.status, await multiVerified.clone().text()).toBe(204);
  const multiRowVerified = await s.db.query(
    'SELECT "domainVerified" FROM "ssoProvider" WHERE "providerId" = $1',
    [multiId],
  );
  expect(multiRowVerified.rows[0].domainVerified).toBe(true);

  // Long providerId exceeds DNS label limit at verification time.
  const longId = `long-${"a".repeat(48)}-${suffix}`;
  await registerProvider(longId, domain);
  await requestToken(longId);
  const tooLong = await postJson(
    s.a,
    origin,
    "/sso/verify-domain",
    { providerId: longId },
    { cookie: owner.cookie },
  );
  expect(tooLong.status).toBe(400);
  expect(((await tooLong.json()) as { code: string }).code).toBe(
    "IDENTIFIER_TOO_LONG",
  );

  // Delete the main provider.
  const deletedMain = await postJson(
    s.b,
    origin,
    "/sso/delete-provider",
    { providerId },
    { cookie: owner.cookie },
  );
  expect(deletedMain.status).toBe(200);
  expect(await deletedMain.json()).toEqual({ success: true });
  const gone = await s.a.request(
    `/sso/get-provider?providerId=${encodeURIComponent(providerId)}`,
    {
      method: "GET",
      credentials: "omit",
      headers: { cookie: owner.cookie },
    },
  );
  expect(gone.status).toBe(404);
});


type SsoFlowResult = {
  signIn: Response;
  signInBody: { url: string; redirect: boolean };
  stateCookie: string;
  callbackUrl: URL;
  callback: Response;
  sessionCookie: string;
};

async function completeSsoFlow(
  s: Parameters<Parameters<typeof scenario>[1]>[0],
  input: {
    signInSide: Side;
    callbackSide: Side;
    body: Record<string, unknown>;
    expectedCallbackStatus?: number;
  },
): Promise<SsoFlowResult> {
  const origin = s.profile.origin;
  const signIn = await postJson(
    input.signInSide,
    origin,
    "/sign-in/sso",
    input.body,
  );
  expect(signIn.status, await signIn.clone().text()).toBe(200);
  const signInBody = (await signIn.json()) as { url: string; redirect: boolean };
  expect(signInBody.redirect).toBe(true);
  const stateCookie = cookiesFromResponse(signIn);
  const peerRedirect = await fetchAuthorizationRedirect(signInBody.url);
  expect(peerRedirect.status).toBe(302);
  const callbackUrl = new URL(peerRedirect.location);
  const callbackPath = `${callbackUrl.pathname.replace(/^\/api\/auth/, "")}${callbackUrl.search}`;
  const callback = await input.callbackSide.request(callbackPath, {
    method: "GET",
    credentials: "omit",
    redirect: "manual",
    headers: {
      cookie: stateCookie,
      origin,
    },
  });
  expect(
    callback.status,
    await callback.clone().text(),
  ).toBe(input.expectedCallbackStatus ?? 302);
  const sessionCookie = cookiesFromResponse(callback);
  return { signIn, signInBody, stateCookie, callbackUrl, callback, sessionCookie };
}

async function registerVerifiedProvider(
  s: Parameters<Parameters<typeof scenario>[1]>[0],
  input: {
    providerId: string;
    domain: string;
    clientId: string;
    clientSecret: string;
    cookie: string;
    tokenPrefix?: string;
    organizationId?: string;
    extra?: Record<string, unknown>;
    oidcExtra?: Record<string, unknown>;
  },
): Promise<{ token: string }> {
  const origin = s.profile.origin;
  const register = await postJson(
    s.a,
    origin,
    "/sso/register",
    {
      providerId: input.providerId,
      issuer: idpPeer.issuer(),
      domain: input.domain,
      ...(input.organizationId !== undefined
        ? { organizationId: input.organizationId }
        : {}),
      oidcConfig: {
        clientId: input.clientId,
        clientSecret: input.clientSecret,
        discoveryEndpoint: idpPeer.discoveryUrl(),
        pkce: true,
        scopes: ["openid", "email", "profile"],
        ...(input.oidcExtra ?? {}),
      },
      ...(input.extra ?? {}),
    },
    { cookie: input.cookie },
  );
  expect(register.status, await register.clone().text()).toBe(200);
  const body = (await register.json()) as { domainVerificationToken: string };
  const token = body.domainVerificationToken;
  const prefix = input.tokenPrefix ?? "better-auth-token";
  publishToken(input.providerId, input.domain, token, prefix);
  const requestVerification = await postJson(
    s.b,
    origin,
    "/sso/request-domain-verification",
    { providerId: input.providerId },
    { cookie: input.cookie },
  );
  expect(requestVerification.status).toBe(201);
  const verify = await postJson(
    s.a,
    origin,
    "/sso/verify-domain",
    { providerId: input.providerId },
    { cookie: input.cookie },
  );
  expect(verify.status, await verify.clone().text()).toBe(204);
  return { token };
}

async function sessionFromCookie(
  side: Side,
  cookie: string,
): Promise<{ user: { id: string; email: string; emailVerified: boolean } }> {
  const response = await side.request("/get-session", {
    method: "GET",
    credentials: "omit",
    headers: { cookie },
  });
  expect(response.status).toBe(200);
  return (await response.json()) as {
    user: { id: string; email: string; emailVerified: boolean };
  };
}

async function beginSsoSignIn(
  s: Parameters<Parameters<typeof scenario>[1]>[0],
  side: Side,
  body: Record<string, unknown>,
): Promise<{ state: string; stateCookie: string; callbackPath: string; callbackUrl: URL }> {
  const origin = s.profile.origin;
  const signIn = await postJson(side, origin, "/sign-in/sso", body);
  expect(signIn.status, await signIn.clone().text()).toBe(200);
  const signInBody = (await signIn.json()) as { url: string };
  const stateCookie = cookiesFromResponse(signIn);
  const peerRedirect = await fetchAuthorizationRedirect(signInBody.url);
  expect(peerRedirect.status).toBe(302);
  const callbackUrl = new URL(peerRedirect.location);
  const callbackPath = `${callbackUrl.pathname.replace(/^\/api\/auth/, "")}${callbackUrl.search}`;
  return {
    state: callbackUrl.searchParams.get("state") ?? "",
    stateCookie,
    callbackPath,
    callbackUrl,
  };
}

async function socialSignIn(
  s: Parameters<Parameters<typeof scenario>[1]>[0],
  input: { email: string; sub: string; name?: string },
): Promise<{ id: string; email: string }> {
  const origin = s.profile.origin;
  genericPeer.setBehavior(SSO_SOCIAL_PROVIDER_ID, {
    profileOverride: {
      id: input.sub,
      sub: input.sub,
      email: input.email,
      email_verified: true,
      name: input.name ?? "Social User",
    },
  });
  const start = await postJson(s.a, origin, "/sign-in/social", {
    provider: SSO_SOCIAL_PROVIDER_ID,
    callbackURL: "/done",
    disableRedirect: true,
  });
  expect(start.status, await start.clone().text()).toBe(200);
  const stateCookie = cookiesFromResponse(start);
  const startBody = (await start.json()) as { url: string };
  const authorization = genericPeer.authorizeFromUrl(
    SSO_SOCIAL_PROVIDER_ID,
    startBody.url,
  );
  const callback = await s.b.request(
    `/callback/${SSO_SOCIAL_PROVIDER_ID}?code=${encodeURIComponent(authorization.code)}&state=${encodeURIComponent(authorization.state)}`,
    {
      method: "GET",
      credentials: "omit",
      redirect: "manual",
      headers: { cookie: stateCookie, origin },
    },
  );
  expect(callback.status, await callback.clone().text()).toBe(302);
  const location = new URL(callback.headers.get("location") ?? "", origin);
  expect(location.pathname, location.toString()).toBe("/done");
  const rows = await s.db.query(
    'SELECT "id", "email" FROM "user" WHERE "email" = $1',
    [input.email],
  );
  expect(rows.rows, location.toString()).toHaveLength(1);
  return {
    id: String(rows.rows[0].id),
    email: String(rows.rows[0].email),
  };
}

async function clearSsoStateProviderReference(
  s: Parameters<Parameters<typeof scenario>[1]>[0],
  state: string,
): Promise<void> {
  const rows = await s.db.query(
    'SELECT "id", "value" FROM "verification" WHERE "identifier" = $1',
    [`auth-state:${state}`],
  );
  expect(rows.rows).toHaveLength(1);
  const payload = JSON.parse(String(rows.rows[0].value)) as Record<string, unknown>;
  delete payload.serverContext;
  await s.db.query('UPDATE "verification" SET "value" = $1 WHERE "id" = $2', [
    JSON.stringify(payload),
    rows.rows[0].id,
  ]);
}

async function createOrganization(
  s: Parameters<Parameters<typeof scenario>[1]>[0],
  side: Side,
  cookie: string,
  label: string,
): Promise<string> {
  const suffix = randomBytes(4).toString("hex");
  const created = await postJson(
    side,
    s.profile.origin,
    "/organization/create",
    { name: `${label}-${suffix}`, slug: `${label}-${suffix}` },
    { cookie },
  );
  expect(created.status, await created.clone().text()).toBe(200);
  return ((await created.json()) as { id: string }).id;
}

scenario("sso oidc identity linking and validation", async (s) => {
  const origin = s.profile.origin;
  const suffix = randomBytes(4).toString("hex");
  const domain = `link-${suffix}.example.test`;
  const providerId = `link-${suffix}`;
  const clientId = `client-${suffix}`;
  const clientSecret = `secret-${suffix}`;
  const owner = await signUp(s.a, origin, "link-owner");
  idpPeer.reset();
  idpPeer.configure({
    clientId,
    clientSecret,
    claims: {
      sub: "ada-subject",
      email: `ada@${domain}`,
      email_verified: true,
      name: "Ada Link",
    },
  });
  await registerVerifiedProvider(s, {
    providerId,
    domain,
    clientId,
    clientSecret,
    cookie: owner.cookie,
  });

  // Denied implicit link: local email exists but is unverified.
  const localEmail = `ada@${domain}`;
  const localPassword = syntheticPassword();
  const localSignup = await postJson(s.a, origin, "/sign-up/email", {
    name: "Local Ada",
    email: localEmail,
    password: localPassword,
  });
  expect(localSignup.status, await localSignup.clone().text()).toBe(200);
  const localUser = (await localSignup.json()) as { user: { id: string } };
  const denied = await completeSsoFlow(s, {
    signInSide: s.a,
    callbackSide: s.b,
    body: { email: localEmail, callbackURL: "/dashboard" },
  });
  const deniedLocation = new URL(
    denied.callback.headers.get("location") ?? "",
    origin,
  );
  expect(deniedLocation.pathname).toBe("/api/auth/error");
  expect(deniedLocation.searchParams.get("error")).toBe("account not linked");
  expect(denied.sessionCookie).toBe("");
  const deniedExplicit = await completeSsoFlow(s, {
    signInSide: s.b,
    callbackSide: s.a,
    body: {
      email: localEmail,
      callbackURL: "/dashboard",
      errorCallbackURL: "/link-error",
    },
  });
  const deniedExplicitLocation = new URL(
    deniedExplicit.callback.headers.get("location") ?? "",
    origin,
  );
  expect(deniedExplicitLocation.pathname).toBe("/link-error");
  expect(deniedExplicitLocation.searchParams.get("error")).toBe(
    "account not linked",
  );

  // Local verified user links the provider account.
  await s.db.query('UPDATE "user" SET "emailVerified" = true WHERE id = $1', [
    localUser.user.id,
  ]);
  const linked = await completeSsoFlow(s, {
    signInSide: s.b,
    callbackSide: s.a,
    body: { email: localEmail, callbackURL: "/dashboard" },
  });
  expect(linked.callback.headers.get("location")).toBe("/dashboard");
  expect(linked.sessionCookie.length).toBeGreaterThan(0);
  const linkedSession = await sessionFromCookie(s.b, linked.sessionCookie);
  expect(linkedSession.user.id).toBe(localUser.user.id);
  expect(linkedSession.user.email).toBe(localEmail);
  const linkedAccounts = await s.db.query(
    'SELECT "providerId", "accountId", "userId" FROM "account" WHERE "providerId" = $1 AND "accountId" = $2',
    [providerId, "ada-subject"],
  );
  expect(linkedAccounts.rows).toHaveLength(1);
  expect(linkedAccounts.rows[0].userId).toBe(localUser.user.id);

  // Identity-boundary changes are rejected while linked accounts exist.
  const boundaryUpdate = await postJson(
    s.a,
    origin,
    "/sso/update-provider",
    { providerId, oidcConfig: { clientId: `${clientId}-changed` } },
    { cookie: owner.cookie },
  );
  expect(boundaryUpdate.status).toBe(409);
  expect(((await boundaryUpdate.json()) as { message: string }).message).toBe(
    "Cannot change SSO provider identity fields while linked accounts exist",
  );
  const boundaryRow = await s.db.query(
    'SELECT "oidcConfig" FROM "ssoProvider" WHERE "providerId" = $1',
    [providerId],
  );
  expect(
    (JSON.parse(String(boundaryRow.rows[0].oidcConfig)) as { clientId?: string })
      .clientId,
  ).toBe(clientId);

  // New user provisioning and subsequent sign-in reuse.
  const newEmail = `new@${domain}`;
  idpPeer.configure({
    clientId,
    clientSecret,
    claims: {
      sub: "new-subject",
      email: newEmail,
      email_verified: true,
      name: "New User",
    },
  });
  const provisioned = await completeSsoFlow(s, {
    signInSide: s.a,
    callbackSide: s.b,
    body: { email: newEmail, callbackURL: "/welcome" },
  });
  expect(provisioned.callback.headers.get("location")).toBe("/welcome");
  const provisionedSession = await sessionFromCookie(
    s.a,
    provisioned.sessionCookie,
  );
  expect(provisionedSession.user.email).toBe(newEmail);
  expect(provisionedSession.user.emailVerified).toBe(false);
  const secondLogin = await completeSsoFlow(s, {
    signInSide: s.b,
    callbackSide: s.a,
    body: { email: newEmail, callbackURL: "/dashboard" },
  });
  const secondSession = await sessionFromCookie(
    s.b,
    secondLogin.sessionCookie,
  );
  expect(secondSession.user.id).toBe(provisionedSession.user.id);

  // Provider reference replacement during an in-flight sign-in is rejected.
  const stateFlow = await postJson(s.a, origin, "/sign-in/sso", {
    email: newEmail,
    callbackURL: "/dashboard",
  });
  expect(stateFlow.status).toBe(200);
  const stateBody = (await stateFlow.json()) as { url: string };
  const stateCookie = cookiesFromResponse(stateFlow);
  const peerRedirect = await fetchAuthorizationRedirect(stateBody.url);
  const callbackUrl = new URL(peerRedirect.location);
  const changed = await postJson(
    s.b,
    origin,
    "/sso/update-provider",
    {
      providerId,
      oidcConfig: { scopes: ["openid", "email", "profile", "offline_access"] },
    },
    { cookie: owner.cookie },
  );
  expect(changed.status, await changed.clone().text()).toBe(200);
  const staleCallbackPath = `${callbackUrl.pathname.replace(/^\/api\/auth/, "")}${callbackUrl.search}`;
  const staleCallback = await s.a.request(staleCallbackPath, {
    method: "GET",
    credentials: "omit",
    redirect: "manual",
    headers: { cookie: stateCookie, origin },
  });
  expect(staleCallback.status).toBe(302);
  const staleLocation = new URL(
    staleCallback.headers.get("location") ?? "",
    origin,
  );
  expect(staleLocation.searchParams.get("error")).toBe("invalid_state");
  expect(staleLocation.searchParams.get("error_description")).toBe(
    "sso_provider_changed_during_authentication",
  );
});

it("sso disable implicit signup, trust verified email and shared callback", async () => {
  await runPair(ssoDisabledSignupProfile, async (s) => {
    const origin = s.profile.origin;
    const suffix = randomBytes(4).toString("hex");
    const domain = `signup-${suffix}.example.test`;
    const providerId = `signup-${suffix}`;
    const clientId = `client-${suffix}`;
    const clientSecret = `secret-${suffix}`;
    idpPeer.reset();
    idpPeer.configure({
      clientId,
      clientSecret,
      claims: {
        sub: `signup-subject-${suffix}`,
        email: `new@${domain}`,
        email_verified: true,
        name: "Signup User",
      },
    });
    const owner = await signUp(s.a, origin, "signup-owner");
    await registerVerifiedProvider(s, {
      providerId,
      domain,
      clientId,
      clientSecret,
      cookie: owner.cookie,
    });
    const blocked = await completeSsoFlow(s, {
      signInSide: s.a,
      callbackSide: s.b,
      body: { email: `new@${domain}`, callbackURL: "/dashboard" },
    });
    expect(
      new URL(blocked.callback.headers.get("location") ?? "", origin).searchParams.get(
        "error",
      ),
    ).toBe("signup disabled");
    const requested = await completeSsoFlow(s, {
      signInSide: s.b,
      callbackSide: s.a,
      body: {
        email: `new@${domain}`,
        callbackURL: "/dashboard",
        requestSignUp: true,
      },
    });
    expect(requested.callback.headers.get("location")).toBe("/dashboard");
    const session = await sessionFromCookie(s.b, requested.sessionCookie);
    expect(session.user.email).toBe(`new@${domain}`);
  });

  await runPair(ssoTrustEmailVerifiedProfile, async (s) => {
    const origin = s.profile.origin;
    const suffix = randomBytes(4).toString("hex");
    const domain = `trust-${suffix}.example.test`;
    const providerId = `trust-${suffix}`;
    const clientId = `client-${suffix}`;
    const clientSecret = `secret-${suffix}`;
    idpPeer.reset();
    idpPeer.configure({
      clientId,
      clientSecret,
      claims: {
        sub: `trust-subject-${suffix}`,
        email: `trust@${domain}`,
        email_verified: true,
        name: "Trust User",
      },
    });
    const owner = await signUp(s.a, origin, "trust-owner");
    await registerVerifiedProvider(s, {
      providerId,
      domain,
      clientId,
      clientSecret,
      cookie: owner.cookie,
    });
    const flow = await completeSsoFlow(s, {
      signInSide: s.a,
      callbackSide: s.b,
      body: { email: `trust@${domain}`, callbackURL: "/dashboard" },
    });
    const session = await sessionFromCookie(s.a, flow.sessionCookie);
    expect(session.user.emailVerified).toBe(true);
  });

  await runPair(ssoSharedRedirectProfile, async (s) => {
    const origin = s.profile.origin;
    const suffix = randomBytes(4).toString("hex");
    const domain = `shared-${suffix}.example.test`;
    const providerId = `shared-${suffix}`;
    const clientId = `client-${suffix}`;
    const clientSecret = `secret-${suffix}`;
    idpPeer.reset();
    idpPeer.configure({
      clientId,
      clientSecret,
      claims: {
        sub: `shared-subject-${suffix}`,
        email: `shared@${domain}`,
        email_verified: true,
        name: "Shared User",
      },
    });
    const owner = await signUp(s.a, origin, "shared-owner");
    await registerVerifiedProvider(s, {
      providerId,
      domain,
      clientId,
      clientSecret,
      cookie: owner.cookie,
    });
    const flow = await completeSsoFlow(s, {
      signInSide: s.b,
      callbackSide: s.a,
      body: { email: `shared@${domain}`, callbackURL: "/dashboard" },
    });
    expect(flow.callbackUrl.pathname).toBe("/api/auth/sso/callback");
    expect(flow.callbackUrl.searchParams.get("providerId")).toBeNull();
    const session = await sessionFromCookie(s.b, flow.sessionCookie);
    expect(session.user.email).toBe(`shared@${domain}`);

    // Shared callback missing provider reference uses default error URL or
    // explicit errorCallbackURL (errorURL || callbackURL with state default).
    const missingNoError = await beginSsoSignIn(s, s.a, {
      email: `shared@${domain}`,
      callbackURL: "/dashboard",
    });
    await clearSsoStateProviderReference(s, missingNoError.state);
    const missingNoErrorResponse = await s.b.request(
      `/sso/callback?state=${encodeURIComponent(missingNoError.state)}`,
      {
        method: "GET",
        credentials: "omit",
        redirect: "manual",
        headers: { cookie: missingNoError.stateCookie, origin },
      },
    );
    expect(missingNoErrorResponse.status).toBe(302);
    const missingNoErrorLocation = new URL(
      missingNoErrorResponse.headers.get("location") ?? "",
      origin,
    );
    expect(missingNoErrorLocation.pathname).toBe("/api/auth/error");
    expect(missingNoErrorLocation.searchParams.get("error")).toBe(
      "invalid_state",
    );
    expect(missingNoErrorLocation.searchParams.get("error_description")).toBe(
      "missing_sso_provider_reference",
    );

    const missingExplicit = await beginSsoSignIn(s, s.a, {
      email: `shared@${domain}`,
      callbackURL: "/dashboard",
      errorCallbackURL: "/shared-error",
    });
    await clearSsoStateProviderReference(s, missingExplicit.state);
    const missingExplicitResponse = await s.b.request(
      `/sso/callback?state=${encodeURIComponent(missingExplicit.state)}`,
      {
        method: "GET",
        credentials: "omit",
        redirect: "manual",
        headers: { cookie: missingExplicit.stateCookie, origin },
      },
    );
    expect(missingExplicitResponse.status).toBe(302);
    const missingExplicitLocation = new URL(
      missingExplicitResponse.headers.get("location") ?? "",
      origin,
    );
    expect(missingExplicitLocation.pathname).toBe("/shared-error");
    expect(missingExplicitLocation.searchParams.get("error")).toBe(
      "invalid_state",
    );
    expect(missingExplicitLocation.searchParams.get("error_description")).toBe(
      "missing_sso_provider_reference",
    );
  });

  await runPair(ssoCustomTokenPrefixProfile, async (s) => {
    const origin = s.profile.origin;
    const suffix = randomBytes(4).toString("hex");
    const domain = `prefix-${suffix}.example.test`;
    const providerId = `prefix-${suffix}`;
    const clientId = `client-${suffix}`;
    const clientSecret = `secret-${suffix}`;
    idpPeer.reset();
    idpPeer.configure({
      clientId,
      clientSecret,
      claims: {
        sub: `prefix-subject-${suffix}`,
        email: `prefix@${domain}`,
        email_verified: true,
        name: "Prefix User",
      },
    });
    const owner = await signUp(s.a, origin, "prefix-owner");
    await registerVerifiedProvider(s, {
      providerId,
      domain,
      clientId,
      clientSecret,
      cookie: owner.cookie,
      tokenPrefix: "custom-token",
    });
    expect(
      dnsPeer.queries.some(
        (q) =>
          q.name === `_custom-token-${providerId}.${domain}` && q.type === 16,
      ),
    ).toBe(true);
    const flow = await completeSsoFlow(s, {
      signInSide: s.a,
      callbackSide: s.b,
      body: { email: `prefix@${domain}`, callbackURL: "/dashboard" },
    });
    const session = await sessionFromCookie(s.a, flow.sessionCookie);
    expect(session.user.email).toBe(`prefix@${domain}`);
  });

  await runPair(ssoOrganizationProfile, async (s) => {
    const origin = s.profile.origin;
    const suffix = randomBytes(4).toString("hex");
    const domain = `org-${suffix}.example.test`;
    const providerId = `org-${suffix}`;
    const clientId = `client-${suffix}`;
    const clientSecret = `secret-${suffix}`;
    idpPeer.reset();
    idpPeer.configure({
      clientId,
      clientSecret,
      claims: {
        sub: `org-subject-${suffix}`,
        email: `member@${domain}`,
        email_verified: true,
        name: "Org Member",
      },
    });
    const owner = await signUp(s.a, origin, "org-owner");
    const createdOrg = await postJson(
      s.b,
      origin,
      "/organization/create",
      { name: `Acme ${suffix}`, slug: `acme-${suffix}` },
      { cookie: owner.cookie },
    );
    expect(createdOrg.status, await createdOrg.clone().text()).toBe(200);
    const organizationId = ((await createdOrg.json()) as { id: string }).id;
    await registerVerifiedProvider(s, {
      providerId,
      domain,
      clientId,
      clientSecret,
      cookie: owner.cookie,
      organizationId,
    });
    const flow = await completeSsoFlow(s, {
      signInSide: s.a,
      callbackSide: s.b,
      body: { email: `member@${domain}`, callbackURL: "/dashboard" },
    });
    const session = await sessionFromCookie(s.a, flow.sessionCookie);
    const member = await s.db.query(
      'SELECT "role" FROM "member" WHERE "organizationId" = $1 AND "userId" = $2',
      [organizationId, session.user.id],
    );
    expect(member.rows).toHaveLength(1);
    expect(member.rows[0].role).toBe("admin");
  });
}, { timeout: 900_000 });

it("sso oidc negative validation and provider lifecycle edge cases", async () => {
  await runPair(ssoDomainVerificationDisabledProfile, async (s) => {
    const origin = s.profile.origin;
    const suffix = randomBytes(4).toString("hex");
    const domain = `negative-${suffix}.example.test`;
    const providerId = `negative-${suffix}`;
    const clientId = `client-${suffix}`;
    const clientSecret = `secret-${suffix}`;
    const owner = await signUp(s.a, origin, "negative-owner");

    // Domain verification routes are absent when the option is disabled.
    const absentRequest = await postJson(
      s.a,
      origin,
      "/sso/request-domain-verification",
      { providerId },
      { cookie: owner.cookie },
    );
    expect(absentRequest.status).toBe(404);
    const absentVerify = await postJson(
      s.a,
      origin,
      "/sso/verify-domain",
      { providerId },
      { cookie: owner.cookie },
    );
    expect(absentVerify.status).toBe(404);

    // Discovery failures.
    idpPeer.reset();
    idpPeer.configure({
      clientId,
      clientSecret,
      discoveryOverride: { issuer: "https://wrong-issuer.example.test" },
    });
    const wrongIssuer = await postJson(
      s.a,
      origin,
      "/sso/register",
      {
        providerId: `${providerId}-wrong-issuer`,
        issuer: idpPeer.issuer(),
        domain,
        oidcConfig: {
          clientId,
          clientSecret,
          discoveryEndpoint: idpPeer.discoveryUrl(),
        },
      },
      { cookie: owner.cookie },
    );
    expect(wrongIssuer.status).toBe(400);
    expect(((await wrongIssuer.json()) as { code: string }).code).toBe(
      "issuer_mismatch",
    );

    idpPeer.reset();
    idpPeer.configure({
      clientId,
      clientSecret,
      discoveryOverride: { authorization_endpoint: "" },
    });
    const incomplete = await postJson(
      s.a,
      origin,
      "/sso/register",
      {
        providerId: `${providerId}-incomplete`,
        issuer: idpPeer.issuer(),
        domain,
        oidcConfig: {
          clientId,
          clientSecret,
          discoveryEndpoint: idpPeer.discoveryUrl(),
        },
      },
      { cookie: owner.cookie },
    );
    expect(incomplete.status).toBe(400);
    expect(((await incomplete.json()) as { code: string }).code).toBe(
      "discovery_incomplete",
    );

    const privateDiscovery = await postJson(
      s.b,
      origin,
      "/sso/register",
      {
        providerId: `${providerId}-private`,
        issuer: "https://169.254.169.254",
        domain,
        oidcConfig: {
          clientId,
          clientSecret,
          discoveryEndpoint:
            "https://169.254.169.254/.well-known/openid-configuration",
        },
      },
      { cookie: owner.cookie },
    );
    expect(privateDiscovery.status).toBe(400);
    expect(
      ["discovery_private_host", "discovery_untrusted_origin"],
    ).toContain(
      ((await privateDiscovery.json()) as { code: string }).code,
    );

    // Register a valid provider for callback negatives.
    idpPeer.reset();
    idpPeer.configure({
      clientId,
      clientSecret,
      claims: {
        sub: `subject-${suffix}`,
        email: `ada@${domain}`,
        email_verified: true,
        name: "Ada Negative",
      },
    });
    const register = await postJson(
      s.a,
      origin,
      "/sso/register",
      {
        providerId,
        issuer: idpPeer.issuer(),
        domain,
        oidcConfig: {
          clientId,
          clientSecret,
          discoveryEndpoint: idpPeer.discoveryUrl(),
          pkce: true,
        },
      },
      { cookie: owner.cookie },
    );
    expect(register.status, await register.clone().text()).toBe(200);

    // Token endpoint error description is surfaced.
    idpPeer.configure({
      clientId,
      clientSecret,
      tokenError: {
        status: 400,
        body: { error: "invalid_grant", error_description: "bad code" },
      },
    });
    const tokenError = await completeSsoFlow(s, {
      signInSide: s.a,
      callbackSide: s.b,
      body: { email: `ada@${domain}`, callbackURL: "/dashboard" },
    });
    const tokenErrorLocation = new URL(
      tokenError.callback.headers.get("location") ?? "",
      origin,
    );
    expect(tokenErrorLocation.searchParams.get("error")).toBe(
      "invalid_provider",
    );
    expect(tokenErrorLocation.searchParams.get("error_description")).toBe(
      "bad code",
    );

    const beginCallback = async (): Promise<{
      state: string;
      stateCookie: string;
    }> => {
      const signIn = await postJson(s.a, origin, "/sign-in/sso", {
        email: `ada@${domain}`,
        callbackURL: "/dashboard",
      });
      expect(signIn.status, await signIn.clone().text()).toBe(200);
      const signInBody = (await signIn.json()) as { url: string };
      const stateCookie = cookiesFromResponse(signIn);
      const authRedirect = await fetchAuthorizationRedirect(signInBody.url);
      expect(authRedirect.status).toBe(302);
      const callbackUrl = new URL(authRedirect.location);
      return {
        state: callbackUrl.searchParams.get("state") ?? "",
        stateCookie,
      };
    };

    // Callback missing code.
    idpPeer.reset();
    idpPeer.configure({
      clientId,
      clientSecret,
      claims: {
        sub: `subject-${suffix}`,
        email: `ada@${domain}`,
        email_verified: true,
        name: "Ada Negative",
      },
    });
    const noCodeState = await beginCallback();
    const noCode = await s.b.request(
      `/sso/callback/${providerId}?state=${encodeURIComponent(noCodeState.state)}`,
      {
        method: "GET",
        credentials: "omit",
        redirect: "manual",
        headers: { cookie: noCodeState.stateCookie, origin },
      },
    );
    expect(noCode.status).toBe(302);
    const noCodeLocation = new URL(
      noCode.headers.get("location") ?? "",
      origin,
    );
    expect(noCodeLocation.searchParams.get("error")).toBe("invalid_request");
    expect(noCodeLocation.searchParams.get("error_description")).toBe(
      "authorization_code_not_found",
    );

    // State mismatch / CSRF.
    const mismatchState = await beginCallback();
    const mismatch = await s.a.request(
      `/sso/callback/${providerId}?code=code&state=wrong-state`,
      {
        method: "GET",
        credentials: "omit",
        redirect: "manual",
        headers: { cookie: mismatchState.stateCookie, origin },
      },
    );
    expect(mismatch.status).toBe(302);
    expect(
      new URL(mismatch.headers.get("location") ?? "", origin).searchParams.get(
        "error",
      ),
    ).toBe("state_mismatch");

    // Callback error parameter redirect.
    const errorState = await beginCallback();
    const errorCallback = await s.b.request(
      `/sso/callback/${providerId}?state=${encodeURIComponent(errorState.state)}&error=access_denied&error_description=denied`,
      {
        method: "GET",
        credentials: "omit",
        redirect: "manual",
        headers: { cookie: errorState.stateCookie, origin },
      },
    );
    expect(errorCallback.status).toBe(302);
    const errorLocation = new URL(
      errorCallback.headers.get("location") ?? "",
      origin,
    );
    expect(errorLocation.searchParams.get("error")).toBe("access_denied");
    expect(errorLocation.searchParams.get("error_description")).toBe(
      "denied",
    );

    // Replay of a consumed state is rejected.
    const success = await completeSsoFlow(s, {
      signInSide: s.a,
      callbackSide: s.b,
      body: { email: `ada@${domain}`, callbackURL: "/dashboard" },
    });
    expect(success.sessionCookie.length).toBeGreaterThan(0);
    const replayPath = `${success.callbackUrl.pathname.replace(/^\/api\/auth/, "")}${success.callbackUrl.search}`;
    const replay = await s.a.request(replayPath, {
      method: "GET",
      credentials: "omit",
      redirect: "manual",
      headers: { cookie: success.stateCookie, origin },
    });
    expect(replay.status).toBe(302);
    expect(
      new URL(replay.headers.get("location") ?? "", origin).searchParams.get(
        "error",
      ),
    ).toBe("state_mismatch");

    // Unknown provider callback id.
    const unknownProvider = await s.a.request(
      "/sso/callback/does-not-exist?code=code&state=state",
      {
        method: "GET",
        credentials: "omit",
        redirect: "manual",
        headers: { cookie: success.stateCookie, origin },
      },
    );
    expect(unknownProvider.status).toBe(302);

    // JWKS failure / invalid ID token.
    idpPeer.configure({
      clientId,
      clientSecret,
      jwksOverride: { keys: [] },
      claims: {
        sub: `subject-${suffix}`,
        email: `ada@${domain}`,
        email_verified: true,
        name: "Ada Negative",
      },
    });
    const badJwks = await completeSsoFlow(s, {
      signInSide: s.a,
      callbackSide: s.b,
      body: { email: `ada@${domain}`, callbackURL: "/dashboard" },
    });
    expect(
      new URL(badJwks.callback.headers.get("location") ?? "", origin)
        .searchParams.get("error_description"),
    ).toBe("token_not_verified");

    // Missing id_token and userinfo endpoint.
    const noUserInfoProviderId = `${providerId}-no-userinfo`;
    const noUserInfoDomain = `nouserinfo-${suffix}.example.test`;
    const noUserInfoEmail = `ada@${noUserInfoDomain}`;
    idpPeer.configure({
      clientId,
      clientSecret,
      omitIdToken: true,
      omitUserInfoEndpoint: true,
      claims: {
        sub: `nouserinfo-subject-${suffix}`,
        email: noUserInfoEmail,
        email_verified: true,
        name: "Ada Negative",
      },
    });
    const noUserInfoRegister = await postJson(
      s.a,
      origin,
      "/sso/register",
      {
        providerId: noUserInfoProviderId,
        issuer: idpPeer.issuer(),
        domain: noUserInfoDomain,
        oidcConfig: {
          clientId,
          clientSecret,
          skipDiscovery: true,
          authorizationEndpoint: `${idpPeer.issuer()}/authorize`,
          tokenEndpoint: `${idpPeer.issuer()}/token`,
          jwksEndpoint: `${idpPeer.issuer()}/jwks`,
          pkce: true,
        },
      },
      { cookie: owner.cookie },
    );
    expect(
      noUserInfoRegister.status,
      await noUserInfoRegister.clone().text(),
    ).toBe(200);
    const noUserInfo = await completeSsoFlow(s, {
      signInSide: s.a,
      callbackSide: s.b,
      body: { email: noUserInfoEmail, callbackURL: "/dashboard" },
    });
    expect(
      new URL(noUserInfo.callback.headers.get("location") ?? "", origin)
        .searchParams.get("error_description"),
    ).toBe("user_info_endpoint_not_found");
    idpPeer.configure({
      clientId,
      clientSecret,
      claims: {
        sub: `subject-${suffix}`,
        email: `ada@${domain}`,
        email_verified: true,
        name: "Ada Negative",
      },
    });

    // UserInfo subject mismatch.
    idpPeer.configure({
      clientId,
      clientSecret,
      claims: {
        sub: `subject-${suffix}`,
        email: `ada@${domain}`,
        email_verified: true,
        name: "Ada Negative",
      },
      userInfo: {
        sub: "different-subject",
        email: `ada@${domain}`,
        email_verified: true,
        name: "Ada Negative",
      },
    });
    const subjectMismatch = await completeSsoFlow(s, {
      signInSide: s.a,
      callbackSide: s.b,
      body: { email: `ada@${domain}`, callbackURL: "/dashboard" },
    });
    expect(
      new URL(subjectMismatch.callback.headers.get("location") ?? "", origin)
        .searchParams.get("error_description"),
    ).toBe("id_token_userinfo_subject_mismatch");

    // Missing email claim.
    idpPeer.configure({
      clientId,
      clientSecret,
      claims: {
        sub: `subject-${suffix}`,
        email: "",
        email_verified: true,
        name: "Ada Negative",
      },
    });
    const missingEmail = await completeSsoFlow(s, {
      signInSide: s.a,
      callbackSide: s.b,
      body: { email: `ada@${domain}`, callbackURL: "/dashboard" },
    });
    expect(
      new URL(missingEmail.callback.headers.get("location") ?? "", origin)
        .searchParams.get("error_description"),
    ).toBe("missing_user_info");

    // Multiple audiences require azp; matching azp succeeds.
    idpPeer.configure({
      clientId,
      clientSecret,
      claims: {
        sub: `subject-${suffix}`,
        email: `ada@${domain}`,
        email_verified: true,
        name: "Ada Negative",
        aud: [clientId, "other-client"],
      },
    });
    const missingAzp = await completeSsoFlow(s, {
      signInSide: s.a,
      callbackSide: s.b,
      body: { email: `ada@${domain}`, callbackURL: "/dashboard" },
    });
    expect(
      new URL(missingAzp.callback.headers.get("location") ?? "", origin)
        .searchParams.get("error_description"),
    ).toBe("token_not_verified");
    idpPeer.configure({
      clientId,
      clientSecret,
      claims: {
        sub: `subject-${suffix}`,
        email: `ada@${domain}`,
        email_verified: true,
        name: "Ada Negative",
        aud: [clientId, "other-client"],
        azp: clientId,
      },
    });
    const withAzp = await completeSsoFlow(s, {
      signInSide: s.a,
      callbackSide: s.b,
      body: { email: `ada@${domain}`, callbackURL: "/dashboard" },
    });
    expect(withAzp.sessionCookie.length).toBeGreaterThan(0);

    // skipDiscovery with untrusted/private endpoints is rejected.
    const privateToken = await postJson(
      s.a,
      origin,
      "/sso/register",
      {
        providerId: `${providerId}-private-endpoint`,
        issuer: "https://169.254.169.254",
        domain,
        oidcConfig: {
          clientId,
          clientSecret,
          skipDiscovery: true,
          authorizationEndpoint: "https://169.254.169.254/authorize",
          tokenEndpoint: "https://169.254.169.254/token",
          jwksEndpoint: "https://169.254.169.254/jwks",
        },
      },
      { cookie: owner.cookie },
    );
    expect(privateToken.status).toBe(400);
    expect(((await privateToken.json()) as { code: string }).code).toBe(
      "discovery_private_host",
    );
  });

  await runPair(ssoProvidersLimitZeroProfile, async (s) => {
    const origin = s.profile.origin;
    const owner = await signUp(s.a, origin, "limit-owner");
    const response = await postJson(
      s.a,
      origin,
      "/sso/register",
      {
        providerId: "limit-provider",
        issuer: "https://idp.example.test",
        domain: "example.test",
        oidcConfig: {
          clientId: "client",
          clientSecret: "secret",
          skipDiscovery: true,
          authorizationEndpoint: "https://idp.example.test/authorize",
          tokenEndpoint: "https://idp.example.test/token",
          jwksEndpoint: "https://idp.example.test/jwks",
        },
      },
      { cookie: owner.cookie },
    );
    expect(response.status).toBe(403);
    expect(((await response.json()) as { message: string }).message).toBe(
      "SSO provider registration is disabled",
    );
  });
}, { timeout: 900_000 });


it(
  "sso schema mapped serial configured disabled sibling config and facades",
  async () => {
    expect(() => parseSsoConfig({ unknown: true })).toThrow(TypeError);
    expect(() =>
      parseSsoConfig({ domainVerification: { tokenPrefix: "_bad" } }),
    ).toThrow(TypeError);
    expect(() => parseSsoConfig({ providersLimit: 1001 })).toThrow(TypeError);
    expect(() => parseSsoConfig({ redirectURI: "relative/path" })).toThrow(
      TypeError,
    );
    expect(() =>
      parseSsoConfig({ schema: { ssoProvider: { fields: { bad: "x" } } } }),
    ).toThrow(TypeError);
    expect(() =>
      parseSsoConfig({
        defaultSSO: [
          {
            domain: "default.example.test",
            providerId: "default",
            oidcConfig: { unknown: true },
          },
        ],
      }),
    ).toThrow(TypeError);
    expect(() =>
      parseSsoConfig({
        defaultSSO: [
          {
            domain: "default.example.test",
            providerId: "default",
            oidcConfig: {
              issuer: "https://idp.example.test",
              clientId: "client",
              clientSecret: "secret",
              tokenEndpointAuthentication: "private_key_jwt",
            },
          },
        ],
      }),
    ).toThrow(TypeError);
    expect(() =>
      parseSsoConfig({
        schema: {
          ssoProvider: {
            additionalFields: { tier: { type: "string", transform: () => "x" } },
          },
        },
      }),
    ).toThrow(TypeError);
    for (const missing of ["issuer", "clientId", "clientSecret"] as const) {
      const oidc: Record<string, unknown> = {
        issuer: "https://idp.example.test",
        clientId: "client",
        clientSecret: "secret",
      };
      delete oidc[missing];
      expect(
        () =>
          parseSsoConfig({
            defaultSSO: [
              {
                domain: "default.example.test",
                providerId: "default",
                oidcConfig: oidc,
              },
            ],
          }),
        missing,
      ).toThrow(TypeError);
    }
    expect(() =>
      parseSsoConfig({
        defaultSSO: [
          {
            domain: "default.example.test",
            providerId: "default",
            oidcConfig: {
              issuer: "https://idp.example.test",
              clientId: "client",
              clientSecret: "secret",
              discoveryEndpoint:
                "https://idp.example.test/.well-known/openid-configuration",
              pkce: true,
              scopes: ["openid", "email"],
              overrideUserInfo: true,
            },
          },
        ],
        schema: {
          ssoProvider: {
            additionalFields: {
              tier: { type: "string", required: false, fieldName: "sso_tier" },
            },
          },
        },
      }),
    ).not.toThrow();
    expect(() =>
      parseSsoConfig({
        domainVerification: { enabled: true, tokenPrefix: "custom-token" },
        providersLimit: 5,
        disableImplicitSignUp: true,
        trustEmailVerified: true,
        defaultOverrideUserInfo: true,
        organizationProvisioning: { disabled: false, defaultRole: "admin" },
        redirectURI: "/api/auth/sso/callback",
        dnsResolver: "127.0.0.1:5353",
        schema: {
          ssoProvider: {
            modelName: "app_sso_provider",
            fields: { providerId: "provider_key" },
          },
        },
      }),
    ).not.toThrow();

    const schemaTool = await ensureSchemaTool();

    await runPair(ssoDisabledProfile, async (s) => {
      for (const [method, path] of [
        ["POST", "/sso/register"],
        ["GET", "/sso/providers"],
        ["GET", "/sso/get-provider?providerId=x"],
        ["POST", "/sso/update-provider"],
        ["POST", "/sso/delete-provider"],
        ["POST", "/sso/request-domain-verification"],
        ["POST", "/sso/verify-domain"],
        ["POST", "/sign-in/sso"],
        ["GET", "/sso/callback"],
        ["GET", "/sso/callback/provider"],
        ["GET", "/sso/saml2/sp/metadata?providerId=x"],
      ] as const) {
        const response = await s.a.request(path, {
          method,
          credentials: "omit",
          ...(method === "POST"
            ? {
                headers: { "content-type": "application/json" },
                body: "{}",
              }
            : {}),
        });
        expect(response.status, `${method} ${path}`).toBe(404);
      }
      const tables = await s.db.query(
        "SELECT table_name FROM information_schema.tables WHERE table_schema = $1 AND table_name = 'ssoProvider'",
        [s.profile.schema],
      );
      expect(tables.rows).toHaveLength(0);
      const bloodSide =
        s.pairing.a === "blood" ? s.a : s.pairing.b === "blood" ? s.b : null;
      if (bloodSide !== null) {
        const summary = (await bloodSide.direct("registry.inventory", {})) as {
          features: string[];
          operations: Array<{ id: string }>;
        };
        expect(summary.features).not.toContain("sso");
        expect(
          summary.operations.some((op) =>
            [
              "registerSSOProvider",
              "listSSOProviders",
              "getSSOProvider",
              "updateSSOProvider",
              "deleteSSOProvider",
              "requestDomainVerification",
              "verifyDomain",
              "signInSSO",
              "callbackSSO",
              "callbackSSOShared",
            ].includes(op.id),
          ),
        ).toBe(false);
        const fixtureTables = (await bloodSide.direct("fixture.tables", {})) as string[];
        expect(fixtureTables).not.toContain("ssoProvider");
      }
    });

    for (const [label, profile, table, idColumn, providerColumn] of [
      ["mapped", ssoMappedProfile, "app_sso_provider", "id", "provider_key"],
      ["serial", ssoSerialProfile, "ssoProvider", "id", "providerId"],
      ["configured", ssoConfiguredProfile, "ssoProvider", "id", "providerId"],
    ] as const) {
      await runPair(profile, async (s) => {
        const origin = s.profile.origin;
        const schemaName = s.profile.schema;
        const columns = await s.db.query(
          "SELECT column_name FROM information_schema.columns WHERE table_schema = $1 AND table_name = $2",
          [schemaName, table],
        );
        expect(
          columns.rows.map((row) => String(row.column_name)),
          label,
        ).toContain(providerColumn);
        const user = await signUp(s.a, origin, `schema-${label}`);
        const providerId = `schema-${label}-${randomBytes(3).toString("hex")}`;
        const register = await postJson(
          s.a,
          origin,
          "/sso/register",
          {
            providerId,
            issuer: "https://idp.example.test",
            domain: "example.test",
            oidcConfig: {
              clientId: "schema-client",
              clientSecret: "schema-secret",
              skipDiscovery: true,
              authorizationEndpoint: "https://idp.example.test/authorize",
              tokenEndpoint: "https://idp.example.test/token",
              jwksEndpoint: "https://idp.example.test/jwks",
            },
          },
          { cookie: user.cookie },
        );
        expect(register.status, await register.clone().text()).toBe(200);
        const prefix = schemaName === "public" ? "" : `"${schemaName}".`;
        const row = await s.db.query(
          `SELECT "${idColumn}" AS id, "${providerColumn}" AS provider FROM ${prefix}"${table}" WHERE "${providerColumn}" = $1`,
          [providerId],
        );
        expect(row.rows, `${label} row`).toHaveLength(1);
        if (label === "mapped") {
          expect(String(row.rows[0].id)).toMatch(
            /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i,
          );
        } else if (label === "serial") {
          expect(Number.isInteger(row.rows[0].id)).toBe(true);
        } else {
          expect(String(row.rows[0].id)).toMatch(/^cfg_/);
        }
        const dir = await mkdtemp("/tmp/opencode/sso-schema-");
        const configPath = join(dir, "config.toml");
        await writeFile(
          configPath,
          renderBloodHostConfig(s.profile),
          "utf8",
        );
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
            expect(result.status, `${label} ${command}: ${result.stderr}`).toBe(
              0,
            );
            if (command === "preview") {
              expect(result.stdout.trim(), `${label} preview`).toBe("");
            }
          }
        } finally {
          await rm(dir, { recursive: true, force: true });
        }
      });
    }

    await runPair(ssoProfile, async (s) => {
      const origin = s.profile.origin;
      const user = await signUp(s.a, origin, "facade");
      const bloodSide =
        s.pairing.a === "blood" ? s.a : s.pairing.b === "blood" ? s.b : null;
      if (bloodSide !== null) {
        const listed = (await bloodSide.direct("sso.facade.listSSOProviders", {
          cookie: user.cookie,
        })) as { ok: boolean; value?: { providers: unknown[] } };
        expect(listed.ok).toBe(true);
        expect(Array.isArray(listed.value?.providers)).toBe(true);
        const providerId = `facade-${randomBytes(3).toString("hex")}`;
        const registered = (await bloodSide.direct(
          "sso.facade.registerSSOProvider",
          {
            cookie: user.cookie,
            body: {
              providerId,
              issuer: "https://idp.example.test",
              domain: "example.test",
              oidcConfig: {
                clientId: "facade-client",
                clientSecret: "facade-secret",
                skipDiscovery: true,
                authorizationEndpoint: "https://idp.example.test/authorize",
                tokenEndpoint: "https://idp.example.test/token",
                jwksEndpoint: "https://idp.example.test/jwks",
              },
            },
          },
        )) as { ok: boolean; value?: { providerId: string } };
        expect(registered.ok, JSON.stringify(registered)).toBe(true);
        expect(registered.value?.providerId).toBe(providerId);
        const fetched = (await bloodSide.direct("sso.facade.getSSOProvider", {
          cookie: user.cookie,
          body: { providerId },
        })) as { ok: boolean; value?: { providerId: string } };
        expect(fetched.ok).toBe(true);
        expect(fetched.value?.providerId).toBe(providerId);
        const updated = (await bloodSide.direct("sso.facade.updateSSOProvider", {
          cookie: user.cookie,
          body: { providerId, domain: "changed.example.test" },
        })) as { ok: boolean; value?: { domain: string } };
        expect(updated.ok).toBe(true);
        expect(updated.value?.domain).toBe("changed.example.test");
        const directList = (await bloodSide.direct("sso.direct.listSSOProviders", {
          cookie: user.cookie,
        })) as { ok: boolean };
        expect(directList.ok).toBe(true);
        const deleted = (await bloodSide.direct("sso.facade.deleteSSOProvider", {
          cookie: user.cookie,
          body: { providerId },
        })) as { ok: boolean; value?: { success: boolean } };
        expect(deleted.ok).toBe(true);
        expect(deleted.value?.success).toBe(true);
        const summary = (await bloodSide.direct("registry.inventory", {})) as {
          features: string[];
          operations: Array<{ id: string }>;
        };
        expect(summary.features).toContain("sso");
        for (const op of [
          "registerSSOProvider",
          "listSSOProviders",
          "getSSOProvider",
          "updateSSOProvider",
          "deleteSSOProvider",
          "requestDomainVerification",
          "verifyDomain",
          "signInSSO",
          "callbackSSO",
          "callbackSSOShared",
        ]) {
          expect(summary.operations.some((entry) => entry.id === op), op).toBe(
            true,
          );
        }
      }
      const isolated = await s.a.request("/sso.facade.listSSOProviders", {
        method: "GET",
        credentials: "omit",
      });
      expect(isolated.status).toBe(404);

      const runCheck = async (toml: string, secret: string) => {
        const dir = await mkdtemp("/tmp/opencode/sso-invalid-");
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
      const insertBefore = (toml: string, prefix: string, line: string) =>
        toml
          .split("\n")
          .map((existing) =>
            existing.startsWith(prefix) ? `${line}\n${existing}` : existing,
          )
          .join("\n");
      const validProfile = withOrigin(ssoProfile, s.profile.origin);
      const ssoToml = renderBloodHostConfig(validProfile);
      const marker = "sso-redaction-marker-0123456789";
      const invalidConfigs = [
        {
          label: "sso feature mismatch",
          toml: replaceLine(ssoToml, "sso = ", "sso = false"),
        },
        {
          label: "sso bad token prefix",
          toml: insertBefore(
            ssoToml,
            "domain_verification_enabled = ",
            'domain_verification_token_prefix = "bad_prefix!"',
          ),
        },
        {
          label: "sso bad role",
          toml: insertBefore(
            ssoToml,
            "providers_limit = ",
            'organization_provisioning_default_role = "owner"',
          ),
        },
        {
          label: "sso bad redirect URI",
          toml: insertBefore(
            ssoToml,
            "providers_limit = ",
            'redirect_uri = "relative/path"',
          ),
        },
        {
          label: "sso providers limit",
          toml: replaceLine(ssoToml, "providers_limit = ", "providers_limit = 1001"),
        },
        {
          label: "sso unknown key",
          toml: insertBefore(
            ssoToml,
            "domain_verification_enabled = ",
            `unknown_sso_option = "${marker}"`,
          ),
        },
        {
          label: "sso default_sso missing client secret",
          toml: `${ssoToml}\n[[auth.sso.default_sso]]\nprovider_id = "bad-default"\ndomain = "bad.example.test"\nissuer = "https://idp.example.test"\nclient_id = "bad-client"\n`,
        },
        {
          label: "sso default_sso duplicate provider",
          toml: `${ssoToml}\n[[auth.sso.default_sso]]\nprovider_id = "dup-default"\ndomain = "dup.example.test"\nissuer = "https://idp.example.test"\nclient_id = "dup-client"\nclient_secret = "dup-secret"\n[[auth.sso.default_sso]]\nprovider_id = "dup-default"\ndomain = "dup2.example.test"\nissuer = "https://idp.example.test"\nclient_id = "dup-client"\nclient_secret = "dup-secret"\n`,
        },
      ];
      for (const entry of invalidConfigs) {
        const result = await runCheck(entry.toml, ssoProfile.keys.secret);
        expect(result.status, `${entry.label}: ${result.output}`).not.toBe(0);
        expect(result.output).not.toContain(ssoProfile.keys.secret);
        expect(result.output).not.toContain(marker);
      }
      const validResult = await runCheck(ssoToml, ssoProfile.keys.secret);
      expect(validResult.status, validResult.output).toBe(0);
      expect(validResult.output).not.toContain(ssoProfile.keys.secret);
      expect(validResult.output).not.toContain(marker);
    });
  },
  { timeout: 900_000 },
);

scenario("sso provider lock serializes callback and update", async (s) => {
  const origin = s.profile.origin;
  const suffix = randomBytes(4).toString("hex");
  const domain = `lock-${suffix}.example.test`;
  const providerId = `lock-${suffix}`;
  const clientId = `client-${suffix}`;
  const clientSecret = `secret-${suffix}`;
  const owner = await signUp(s.a, origin, "lock-owner");
  idpPeer.reset();
  idpPeer.configure({
    clientId,
    clientSecret,
    claims: {
      sub: `lock-subject-${suffix}`,
      email: `lock@${domain}`,
      email_verified: true,
      name: "Lock User",
    },
  });
  await registerVerifiedProvider(s, {
    providerId,
    domain,
    clientId,
    clientSecret,
    cookie: owner.cookie,
  });
  const flow = await beginSsoSignIn(s, s.a, {
    email: `lock@${domain}`,
    callbackURL: "/dashboard",
  });
  const functionName = `sso_test_block_${suffix}`;
  const triggerName = `sso_test_block_${suffix}`;
  const lockKey = `sso-lock-${suffix}`;
  const lockClient = await s.db.connect();
  let triggerCreated = false;
  try {
    await s.db.query(
      `CREATE FUNCTION "${functionName}"() RETURNS trigger AS $$ BEGIN IF NEW."providerId" = '${providerId}' THEN PERFORM pg_advisory_xact_lock(hashtext('${lockKey}')::bigint); END IF; RETURN NEW; END; $$ LANGUAGE plpgsql`,
    );
    await s.db.query(
      `CREATE TRIGGER "${triggerName}" BEFORE INSERT ON "account" FOR EACH ROW EXECUTE FUNCTION "${functionName}"()`,
    );
    triggerCreated = true;
    await lockClient.query("SELECT pg_advisory_lock(hashtext($1)::bigint)", [
      lockKey,
    ]);
    let callbackSettled = false;
    const callbackPromise = s.b
      .request(flow.callbackPath, {
        method: "GET",
        credentials: "omit",
        redirect: "manual",
        headers: { cookie: flow.stateCookie, origin },
      })
      .then((response) => {
        callbackSettled = true;
        return response;
      });
    const waitDeadline = Date.now() + 8000;
    let blocked = false;
    while (Date.now() < waitDeadline) {
      const waiters = await s.db.query(
        "SELECT COUNT(*)::int AS count FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock' AND query ILIKE '%\"account\"%'",
      );
      if (Number(waiters.rows[0].count) > 0) {
        blocked = true;
        break;
      }
      await delay(25);
    }
    expect(blocked).toBe(true);
    expect(callbackSettled).toBe(false);
    let updateSettled = false;
    const updatePromise = postJson(
      s.a,
      origin,
      "/sso/update-provider",
      { providerId, oidcConfig: { clientId: `${clientId}-changed` } },
      { cookie: owner.cookie },
    ).then((response) => {
      updateSettled = true;
      return response;
    });
    await delay(250);
    expect(updateSettled).toBe(false);
    expect(callbackSettled).toBe(false);
    await lockClient.query("SELECT pg_advisory_unlock(hashtext($1)::bigint)", [
      lockKey,
    ]);
    const [callbackResponse, updateResponse] = await Promise.all([
      callbackPromise,
      updatePromise,
    ]);
    expect(
      callbackResponse.status,
      await callbackResponse.clone().text(),
    ).toBe(302);
    expect(callbackResponse.headers.get("location")).toBe("/dashboard");
    expect(updateResponse.status).toBe(409);
    expect(((await updateResponse.json()) as { message: string }).message).toBe(
      "Cannot change SSO provider identity fields while linked accounts exist",
    );
    const linked = await s.db.query(
      'SELECT "userId" FROM "account" WHERE "providerId" = $1',
      [providerId],
    );
    expect(linked.rows).toHaveLength(1);

    const bloodSide =
      s.pairing.a === "blood" ? s.a : s.pairing.b === "blood" ? s.b : null;
    if (bloodSide !== null) {
      const hiddenTable = `account_sso_hidden_${suffix}`;
      await s.db.query(`ALTER TABLE "account" RENAME TO "${hiddenTable}"`);
      try {
        const failedUpdate = await postJson(
          bloodSide,
          origin,
          "/sso/update-provider",
          { providerId, oidcConfig: { clientId: `${clientId}-failed` } },
          { cookie: owner.cookie },
        );
        expect(failedUpdate.status).toBe(500);
        const row = await s.db.query(
          'SELECT "oidcConfig" FROM "ssoProvider" WHERE "providerId" = $1',
          [providerId],
        );
        expect(
          (JSON.parse(String(row.rows[0].oidcConfig)) as { clientId?: string })
            .clientId,
        ).toBe(clientId);
      } finally {
        await s.db.query(
          `ALTER TABLE "${hiddenTable}" RENAME TO "account"`,
        );
      }
    }
  } finally {
    try {
      await lockClient.query("SELECT pg_advisory_unlock_all()");
    } catch {
      // Ignore unlock cleanup failures.
    }
    lockClient.release();
    if (triggerCreated) {
      try {
        await s.db.query(
          `DROP TRIGGER IF EXISTS "${triggerName}" ON "account"`,
        );
      } catch {
        // Ignore trigger cleanup failures.
      }
      try {
        await s.db.query(`DROP FUNCTION IF EXISTS "${functionName}"()`);
      } catch {
        // Ignore function cleanup failures.
      }
    }
  }
});

it(
  "sso discovery validation skipDiscovery validation overrideUserInfo and provider limit",
  async () => {
    await runPair(ssoProfile, async (s) => {
      const origin = s.profile.origin;
      const suffix = randomBytes(4).toString("hex");
      const owner = await signUp(s.a, origin, "discovery-owner");
      const clientId = `discovery-client-${suffix}`;
      const clientSecret = `discovery-secret-${suffix}`;
      const issuer = idpPeer.issuer();
      const registerDiscovery = async (
        label: string,
        discoveryOverride?: Record<string, unknown>,
        oidcOverride?: Record<string, unknown>,
        issuerOverride?: string,
      ): Promise<Response> => {
        idpPeer.reset();
        idpPeer.configure({
          clientId,
          clientSecret,
          ...(discoveryOverride !== undefined
            ? { discoveryOverride }
            : {}),
        });
        const providerId = `${label}-${suffix}`;
        const domain = `${label}-${suffix}.example.test`;
        return postJson(
          s.a,
          origin,
          "/sso/register",
          {
            providerId,
            issuer: issuerOverride ?? issuer,
            domain,
            oidcConfig: {
              clientId,
              clientSecret,
              discoveryEndpoint: idpPeer.discoveryUrl(),
              ...(oidcOverride ?? {}),
            },
          },
          { cookie: owner.cookie },
        );
      };

      const untrustedToken = await registerDiscovery("untrusted-token", {
        token_endpoint: "https://evil.example.test/token",
      });
      expect(untrustedToken.status).toBe(400);
      expect(((await untrustedToken.json()) as { code: string }).code).toBe(
        "discovery_untrusted_origin",
      );
      for (const field of [
        "revocation_endpoint",
        "end_session_endpoint",
        "introspection_endpoint",
      ]) {
        const response = await registerDiscovery(`untrusted-${field}`, {
          [field]: "https://evil.example.test/ignored",
        });
        expect(response.status, field).toBe(400);
        expect(((await response.json()) as { code: string }).code, field).toBe(
          "discovery_untrusted_origin",
        );
      }

      // Relative discovered endpoints resolve against the issuer path.
      const relativeDomain = `relative-${suffix}.example.test`;
      const relativeEmail = `relative@${relativeDomain}`;
      const relativeProviderId = `relative-${suffix}`;
      idpPeer.reset();
      idpPeer.configure({
        clientId,
        clientSecret,
        discoveryOverride: {
          authorization_endpoint: "authorize",
          token_endpoint: "token",
          jwks_uri: "jwks",
          userinfo_endpoint: "userinfo",
        },
        claims: {
          sub: `relative-subject-${suffix}`,
          email: relativeEmail,
          email_verified: true,
          name: "Relative User",
        },
      });
      const relativeRegister = await postJson(
        s.a,
        origin,
        "/sso/register",
        {
          providerId: relativeProviderId,
          issuer,
          domain: relativeDomain,
          oidcConfig: {
            clientId,
            clientSecret,
            discoveryEndpoint: idpPeer.discoveryUrl(),
            pkce: true,
            scopes: ["openid", "email", "profile"],
          },
        },
        { cookie: owner.cookie },
      );
      expect(
        relativeRegister.status,
        await relativeRegister.clone().text(),
      ).toBe(200);
      const relativeBody = (await relativeRegister.json()) as {
        domainVerificationToken: string;
        oidcConfig: {
          authorizationEndpoint?: string;
          tokenEndpoint?: string;
          jwksEndpoint?: string;
          userInfoEndpoint?: string;
        };
      };
      expect(relativeBody.oidcConfig.authorizationEndpoint).toBe(
        `${issuer}/authorize`,
      );
      expect(relativeBody.oidcConfig.tokenEndpoint).toBe(`${issuer}/token`);
      expect(relativeBody.oidcConfig.jwksEndpoint).toBe(`${issuer}/jwks`);
      expect(relativeBody.oidcConfig.userInfoEndpoint).toBe(
        `${issuer}/userinfo`,
      );
      publishToken(
        relativeProviderId,
        relativeDomain,
        relativeBody.domainVerificationToken,
      );
      const relativeVerifyReq = await postJson(
        s.b,
        origin,
        "/sso/request-domain-verification",
        { providerId: relativeProviderId },
        { cookie: owner.cookie },
      );
      expect(relativeVerifyReq.status).toBe(201);
      const relativeVerify = await postJson(
        s.a,
        origin,
        "/sso/verify-domain",
        { providerId: relativeProviderId },
        { cookie: owner.cookie },
      );
      expect(relativeVerify.status, await relativeVerify.clone().text()).toBe(
        204,
      );
      const relativeFlow = await completeSsoFlow(s, {
        signInSide: s.a,
        callbackSide: s.b,
        body: { email: relativeEmail, callbackURL: "/dashboard" },
      });
      const relativeSession = await sessionFromCookie(
        s.a,
        relativeFlow.sessionCookie,
      );
      expect(relativeSession.user.email).toBe(relativeEmail);

      // Empty scopes are preserved (no fallback to default scopes).
      const emptyScopes = await postJson(
        s.a,
        origin,
        "/sign-in/sso",
        { email: relativeEmail, callbackURL: "/dashboard", scopes: [] },
      );
      expect(emptyScopes.status, await emptyScopes.clone().text()).toBe(200);
      const emptyScopesUrl = new URL(
        ((await emptyScopes.json()) as { url: string }).url,
      );
      expect(emptyScopesUrl.searchParams.has("scope")).toBe(false);

      // Explicit missing providerId does not fall back to domain lookup.
      const missingProvider = await postJson(
        s.a,
        origin,
        "/sign-in/sso",
        {
          providerId: `missing-${suffix}`,
          email: relativeEmail,
          callbackURL: "/dashboard",
        },
      );
      expect(missingProvider.status).toBe(404);
      expect(((await missingProvider.json()) as { message: string }).message).toBe(
        "No provider found for the issuer",
      );

      // Multi-@ email domain uses split("@")[1] like pinned upstream.
      const multiAtMatch = await postJson(
        s.a,
        origin,
        "/sign-in/sso",
        {
          email: `user@${relativeDomain}@ignored`,
          callbackURL: "/dashboard",
        },
      );
      expect(multiAtMatch.status, await multiAtMatch.clone().text()).toBe(200);
      const multiAtMismatch = await postJson(
        s.a,
        origin,
        "/sign-in/sso",
        {
          email: `user@ignored@${relativeDomain}`,
          callbackURL: "/dashboard",
        },
      );
      expect(multiAtMismatch.status).toBe(404);

      idpPeer.reset();
      idpPeer.configure({
        clientId,
        clientSecret,
        discoveryError: { status: 302, body: "" },
      });
      const redirectRegister = await postJson(
        s.a,
        origin,
        "/sso/register",
        {
          providerId: `redirect-${suffix}`,
          issuer,
          domain: `redirect-${suffix}.example.test`,
          oidcConfig: {
            clientId,
            clientSecret,
            discoveryEndpoint: idpPeer.discoveryUrl(),
          },
        },
        { cookie: owner.cookie },
      );
      expect(redirectRegister.status).toBe(400);
      expect(((await redirectRegister.json()) as { code: string }).code).toBe(
        "oidc_endpoint_redirect",
      );

      idpPeer.reset();
      idpPeer.configure({
        clientId,
        clientSecret,
        discoveryError: { status: 200, body: "not-json" },
      });
      const invalidJsonRegister = await postJson(
        s.a,
        origin,
        "/sso/register",
        {
          providerId: `invalid-json-${suffix}`,
          issuer,
          domain: `invalid-json-${suffix}.example.test`,
          oidcConfig: {
            clientId,
            clientSecret,
            discoveryEndpoint: idpPeer.discoveryUrl(),
          },
        },
        { cookie: owner.cookie },
      );
      expect(invalidJsonRegister.status).toBe(400);
      expect(((await invalidJsonRegister.json()) as { code: string }).code).toBe(
        "discovery_invalid_json",
      );

      idpPeer.reset();
      idpPeer.configure({
        clientId,
        clientSecret,
        discoveryDelayMs: 10_500,
      });
      const timeoutRegister = await postJson(
        s.a,
        origin,
        "/sso/register",
        {
          providerId: `timeout-${suffix}`,
          issuer,
          domain: `timeout-${suffix}.example.test`,
          oidcConfig: {
            clientId,
            clientSecret,
            discoveryEndpoint: idpPeer.discoveryUrl(),
          },
        },
        { cookie: owner.cookie },
      );
      expect(timeoutRegister.status).toBe(502);
      expect(((await timeoutRegister.json()) as { code: string }).code).toBe(
        "discovery_timeout",
      );

      // Runtime revalidation rejects a stored public-looking endpoint whose
      // hostname resolves to loopback.
      idpPeer.reset();
      idpPeer.configure({ clientId, clientSecret });
      const runtimeDomain = `runtime-${suffix}.example.test`;
      const runtimeIssuer = `https://${publicLookingHost}:${idpPeer.port}`;
      const runtimeRegister = await postJson(
        s.a,
        origin,
        "/sso/register",
        {
          providerId: `runtime-${suffix}`,
          issuer: runtimeIssuer,
          domain: runtimeDomain,
          oidcConfig: {
            clientId,
            clientSecret,
            skipDiscovery: true,
            authorizationEndpoint: `${runtimeIssuer}/authorize`,
            tokenEndpoint: `${runtimeIssuer}/token`,
            jwksEndpoint: `${runtimeIssuer}/jwks`,
          },
        },
        { cookie: owner.cookie },
      );
      expect(runtimeRegister.status, await runtimeRegister.clone().text()).toBe(
        200,
      );
      const runtimeToken = ((await runtimeRegister.json()) as {
        domainVerificationToken: string;
      }).domainVerificationToken;
      publishToken(`runtime-${suffix}`, runtimeDomain, runtimeToken);
      const runtimeVerifyReq = await postJson(
        s.b,
        origin,
        "/sso/request-domain-verification",
        { providerId: `runtime-${suffix}` },
        { cookie: owner.cookie },
      );
      expect(runtimeVerifyReq.status).toBe(201);
      const runtimeVerify = await postJson(
        s.a,
        origin,
        "/sso/verify-domain",
        { providerId: `runtime-${suffix}` },
        { cookie: owner.cookie },
      );
      expect(runtimeVerify.status, await runtimeVerify.clone().text()).toBe(204);
      const runtimeSignIn = await postJson(
        s.a,
        origin,
        "/sign-in/sso",
        { email: `ada@${runtimeDomain}`, callbackURL: "/dashboard" },
      );
      expect(runtimeSignIn.status).toBe(400);
      expect(((await runtimeSignIn.json()) as { code: string }).code).toBe(
        "discovery_private_host",
      );

      // skipDiscovery validation applies clientSecret and private_key_jwt rules.
      idpPeer.reset();
      idpPeer.configure({ clientId, clientSecret });
      const missingSecret = await postJson(
        s.a,
        origin,
        "/sso/register",
        {
          providerId: `skip-no-secret-${suffix}`,
          issuer,
          domain: `skip-no-secret-${suffix}.example.test`,
          oidcConfig: {
            clientId,
            skipDiscovery: true,
            authorizationEndpoint: `${issuer}/authorize`,
            tokenEndpoint: `${issuer}/token`,
            jwksEndpoint: `${issuer}/jwks`,
          },
        },
        { cookie: owner.cookie },
      );
      expect(missingSecret.status).toBe(400);
      expect(((await missingSecret.json()) as { message: string }).message).toBe(
        "clientSecret is required when using client_secret_basic or client_secret_post authentication",
      );
      const privateKeyJwt = await postJson(
        s.a,
        origin,
        "/sso/register",
        {
          providerId: `skip-pkjwt-${suffix}`,
          issuer,
          domain: `skip-pkjwt-${suffix}.example.test`,
          oidcConfig: {
            clientId,
            clientSecret,
            skipDiscovery: true,
            tokenEndpointAuthentication: "private_key_jwt",
            authorizationEndpoint: `${issuer}/authorize`,
            tokenEndpoint: `${issuer}/token`,
            jwksEndpoint: `${issuer}/jwks`,
          },
        },
        { cookie: owner.cookie },
      );
      expect(privateKeyJwt.status).toBe(400);
      expect(((await privateKeyJwt.json()) as { message: string }).message).toBe(
        "private_key_jwt authentication requires either a resolvePrivateKey callback or a privateKey in defaultSSO",
      );

      // Explicit top-level overrideUserInfo true/false behavior.
      const runOverrideCase = async (
        label: string,
        explicitOverride: boolean | undefined,
        expectedStored: boolean,
        expectNameUpdated: boolean,
      ): Promise<void> => {
        const domain = `${label}-${suffix}.example.test`;
        const email = `user@${domain}`;
        const providerId = `${label}-${suffix}`;
        const password = syntheticPassword();
        idpPeer.reset();
        idpPeer.configure({
          clientId,
          clientSecret,
          claims: {
            sub: `override-${label}-${suffix}`,
            email,
            email_verified: true,
            name: "IdP Initial",
          },
        });
        const register = await postJson(
          s.a,
          origin,
          "/sso/register",
          {
            providerId,
            issuer,
            domain,
            ...(explicitOverride !== undefined
              ? { overrideUserInfo: explicitOverride }
              : {}),
            oidcConfig: {
              clientId,
              clientSecret,
              discoveryEndpoint: idpPeer.discoveryUrl(),
              pkce: true,
              scopes: ["openid", "email", "profile"],
            },
          },
          { cookie: owner.cookie },
        );
        expect(register.status, await register.clone().text()).toBe(200);
        const registerBody = (await register.json()) as {
          oidcConfig: { overrideUserInfo?: boolean };
        };
        expect(registerBody.oidcConfig.overrideUserInfo).toBe(expectedStored);
        const verifyReq = await postJson(
          s.b,
          origin,
          "/sso/request-domain-verification",
          { providerId },
          { cookie: owner.cookie },
        );
        expect(verifyReq.status).toBe(201);
        const token = ((await verifyReq.json()) as { domainVerificationToken: string })
          .domainVerificationToken;
        publishToken(providerId, domain, token);
        const verify = await postJson(
          s.b,
          origin,
          "/sso/verify-domain",
          { providerId },
          { cookie: owner.cookie },
        );
        expect(verify.status, await verify.clone().text()).toBe(204);
        const signup = await postJson(s.a, origin, "/sign-up/email", {
          name: "Local Name",
          email,
          password,
        });
        expect(signup.status, await signup.clone().text()).toBe(200);
        const userId = ((await signup.json()) as { user: { id: string } }).user.id;
        await s.db.query('UPDATE "user" SET "emailVerified" = true WHERE id = $1', [
          userId,
        ]);
        const linked = await completeSsoFlow(s, {
          signInSide: s.a,
          callbackSide: s.b,
          body: { email, callbackURL: "/dashboard" },
        });
        expect(linked.callback.headers.get("location")).toBe("/dashboard");
        idpPeer.configure({
          clientId,
          clientSecret,
          claims: {
            sub: `override-${label}-${suffix}`,
            email,
            email_verified: true,
            name: "IdP Updated",
          },
        });
        const second = await completeSsoFlow(s, {
          signInSide: s.b,
          callbackSide: s.a,
          body: { email, callbackURL: "/dashboard" },
        });
        expect(second.callback.headers.get("location")).toBe("/dashboard");
        const row = await s.db.query('SELECT "name" FROM "user" WHERE id = $1', [
          userId,
        ]);
        expect(row.rows[0].name).toBe(
          expectNameUpdated ? "IdP Updated" : "Local Name",
        );
      };
      await runOverrideCase("override-true", true, true, true);
      await runOverrideCase("override-false", false, false, false);
    });

    await runPair(ssoDefaultOverrideProfile, async (s) => {
      const origin = s.profile.origin;
      const suffix = randomBytes(4).toString("hex");
      const owner = await signUp(s.a, origin, "default-override-owner");
      const clientId = `default-override-client-${suffix}`;
      const clientSecret = `default-override-secret-${suffix}`;
      const issuer = idpPeer.issuer();
      const domain = `default-override-${suffix}.example.test`;
      const email = `user@${domain}`;
      const providerId = `default-override-${suffix}`;
      idpPeer.reset();
      idpPeer.configure({
        clientId,
        clientSecret,
        claims: {
          sub: `default-override-sub-${suffix}`,
          email,
          email_verified: true,
          name: "IdP Initial",
        },
      });
      const register = await postJson(
        s.a,
        origin,
        "/sso/register",
        {
          providerId,
          issuer,
          domain,
          oidcConfig: {
            clientId,
            clientSecret,
            discoveryEndpoint: idpPeer.discoveryUrl(),
            pkce: true,
            scopes: ["openid", "email", "profile"],
          },
        },
        { cookie: owner.cookie },
      );
      expect(register.status, await register.clone().text()).toBe(200);
      const registerBody = (await register.json()) as {
        oidcConfig: { overrideUserInfo?: boolean };
      };
      expect(registerBody.oidcConfig.overrideUserInfo).toBe(true);
      const verifyReq = await postJson(
        s.b,
        origin,
        "/sso/request-domain-verification",
        { providerId },
        { cookie: owner.cookie },
      );
      expect(verifyReq.status).toBe(201);
      const token = ((await verifyReq.json()) as { domainVerificationToken: string })
        .domainVerificationToken;
      publishToken(providerId, domain, token);
      const verify = await postJson(
        s.a,
        origin,
        "/sso/verify-domain",
        { providerId },
        { cookie: owner.cookie },
      );
      expect(verify.status, await verify.clone().text()).toBe(204);
      const password = syntheticPassword();
      const signup = await postJson(s.a, origin, "/sign-up/email", {
        name: "Local Default",
        email,
        password,
      });
      expect(signup.status).toBe(200);
      const userId = ((await signup.json()) as { user: { id: string } }).user.id;
      await s.db.query('UPDATE "user" SET "emailVerified" = true WHERE id = $1', [
        userId,
      ]);
      await completeSsoFlow(s, {
        signInSide: s.a,
        callbackSide: s.b,
        body: { email, callbackURL: "/dashboard" },
      });
      idpPeer.configure({
        clientId,
        clientSecret,
        claims: {
          sub: `default-override-sub-${suffix}`,
          email,
          email_verified: true,
          name: "IdP Updated",
        },
      });
      const second = await completeSsoFlow(s, {
        signInSide: s.b,
        callbackSide: s.a,
        body: { email, callbackURL: "/dashboard" },
      });
      expect(second.callback.headers.get("location")).toBe("/dashboard");
      const row = await s.db.query('SELECT "name" FROM "user" WHERE id = $1', [
        userId,
      ]);
      expect(row.rows[0].name).toBe("IdP Updated");

      const explicitFalse = await postJson(
        s.a,
        origin,
        "/sso/register",
        {
          providerId: `default-override-false-${suffix}`,
          issuer,
          domain: `default-override-false-${suffix}.example.test`,
          overrideUserInfo: false,
          oidcConfig: {
            clientId,
            clientSecret,
            discoveryEndpoint: idpPeer.discoveryUrl(),
            pkce: true,
          },
        },
        { cookie: owner.cookie },
      );
      expect(explicitFalse.status).toBe(200);
      expect(
        ((await explicitFalse.json()) as { oidcConfig: { overrideUserInfo?: boolean } })
          .oidcConfig.overrideUserInfo,
      ).toBe(true);
    });

    await runPair(ssoProvidersLimitOneProfile, async (s) => {
      const origin = s.profile.origin;
      const suffix = randomBytes(4).toString("hex");
      const owner = await signUp(s.a, origin, "limit-one-owner");
      const registerProvider = (providerId: string) =>
        postJson(
          s.a,
          origin,
          "/sso/register",
          {
            providerId,
            issuer: "https://idp.example.test",
            domain: `limit-one-${providerId}.example.test`,
            oidcConfig: {
              clientId: "limit-client",
              clientSecret: "limit-secret",
              skipDiscovery: true,
              authorizationEndpoint: "https://idp.example.test/authorize",
              tokenEndpoint: "https://idp.example.test/token",
              jwksEndpoint: "https://idp.example.test/jwks",
            },
          },
          { cookie: owner.cookie },
        );
      const first = await registerProvider(`first-${suffix}`);
      expect(first.status, await first.clone().text()).toBe(200);
      const second = await registerProvider(`second-${suffix}`);
      expect(second.status).toBe(403);
      expect(((await second.json()) as { message: string }).message).toBe(
        "You have reached the maximum number of SSO providers",
      );
    });
  },
  { timeout: 900_000 },
);

it(
  "sso organization membership and by-domain assignment",
  async () => {
    await runPair(ssoOrganizationSocialProfile, async (s) => {
      const origin = s.profile.origin;
      const suffix = randomBytes(4).toString("hex");
      const owner = await signUp(s.a, origin, "org-sso-owner");
      const clientId = `org-client-${suffix}`;
      const clientSecret = `org-secret-${suffix}`;
      idpPeer.reset();
      idpPeer.configure({ clientId, clientSecret });

      const singleOrg = await createOrganization(s, s.b, owner.cookie, "single");
      const singleDomain = `single-${suffix}.example.test`;
      await registerVerifiedProvider(s, {
        providerId: `single-${suffix}`,
        domain: singleDomain,
        clientId,
        clientSecret,
        cookie: owner.cookie,
        organizationId: singleOrg,
      });
      const singleEmail = `member@${singleDomain}`;
      const singleUser = await socialSignIn(s, {
        email: singleEmail,
        sub: `social-single-${suffix}`,
        name: "Single Member",
      });
      const singleMembership = await s.db.query(
        'SELECT "role" FROM "member" WHERE "organizationId" = $1 AND "userId" = $2',
        [singleOrg, singleUser.id],
      );
      expect(singleMembership.rows).toHaveLength(1);
      expect(singleMembership.rows[0].role).toBe("admin");

      // Already-member users keep their existing membership role.
      const existingEmail = `existing@${singleDomain}`;
      const existingPassword = syntheticPassword();
      const existingSignup = await postJson(s.a, origin, "/sign-up/email", {
        name: "Existing Member",
        email: existingEmail,
        password: existingPassword,
      });
      expect(existingSignup.status, await existingSignup.clone().text()).toBe(
        200,
      );
      const existingUserId = ((await existingSignup.json()) as {
        user: { id: string };
      }).user.id;
      await s.db.query('UPDATE "user" SET "emailVerified" = true WHERE id = $1', [
        existingUserId,
      ]);
      const existingMemberId = randomBytes(12).toString("hex");
      await s.db.query(
        'INSERT INTO "member" ("id", "organizationId", "userId", "role", "createdAt") VALUES ($1, $2, $3, $4, $5)',
        [
          existingMemberId,
          singleOrg,
          existingUserId,
          "member",
          new Date().toISOString(),
        ],
      );
      const existingSocial = await socialSignIn(s, {
        email: existingEmail,
        sub: `social-existing-${suffix}`,
        name: "Existing Member",
      });
      expect(existingSocial.id).toBe(existingUserId);
      const existingMembership = await s.db.query(
        'SELECT "role" FROM "member" WHERE "organizationId" = $1 AND "userId" = $2',
        [singleOrg, existingUserId],
      );
      expect(existingMembership.rows).toHaveLength(1);
      expect(existingMembership.rows[0].role).toBe("member");

      // Pending invitations block automatic verified-domain membership.
      const inviteOrg = await createOrganization(s, s.a, owner.cookie, "invite");
      const inviteDomain = `invite-${suffix}.example.test`;
      await registerVerifiedProvider(s, {
        providerId: `invite-${suffix}`,
        domain: inviteDomain,
        clientId,
        clientSecret,
        cookie: owner.cookie,
        organizationId: inviteOrg,
      });
      const inviteEmail = `invited@${inviteDomain}`;
      const invitationId = randomBytes(12).toString("hex");
      const now = new Date();
      await s.db.query(
        'INSERT INTO "invitation" ("id", "organizationId", "email", "role", "status", "expiresAt", "createdAt", "inviterId") VALUES ($1, $2, $3, $4, $5, $6, $7, $8)',
        [
          invitationId,
          inviteOrg,
          inviteEmail,
          "member",
          "pending",
          new Date(now.getTime() + 3_600_000).toISOString(),
          now.toISOString(),
          owner.id,
        ],
      );
      const inviteUser = await socialSignIn(s, {
        email: inviteEmail,
        sub: `social-invite-${suffix}`,
        name: "Invited User",
      });
      const inviteMembership = await s.db.query(
        'SELECT "role" FROM "member" WHERE "organizationId" = $1 AND "userId" = $2',
        [inviteOrg, inviteUser.id],
      );
      expect(inviteMembership.rows).toHaveLength(0);
      const invitationRow = await s.db.query(
        'SELECT "status" FROM "invitation" WHERE "id" = $1',
        [invitationId],
      );
      expect(invitationRow.rows[0].status).toBe("pending");

      // Ambiguous verified-domain mapping to two organizations is skipped.
      const orgA = await createOrganization(s, s.b, owner.cookie, "ambig-a");
      const orgB = await createOrganization(s, s.a, owner.cookie, "ambig-b");
      const ambiguousDomain = `ambiguous-${suffix}.example.test`;
      await registerVerifiedProvider(s, {
        providerId: `ambig-a-${suffix}`,
        domain: ambiguousDomain,
        clientId,
        clientSecret,
        cookie: owner.cookie,
        organizationId: orgA,
      });
      await registerVerifiedProvider(s, {
        providerId: `ambig-b-${suffix}`,
        domain: ambiguousDomain,
        clientId,
        clientSecret,
        cookie: owner.cookie,
        organizationId: orgB,
      });
      const ambiguousUser = await socialSignIn(s, {
        email: `user@${ambiguousDomain}`,
        sub: `social-ambiguous-${suffix}`,
        name: "Ambiguous User",
      });
      for (const orgId of [orgA, orgB]) {
        const memberships = await s.db.query(
          'SELECT "role" FROM "member" WHERE "organizationId" = $1 AND "userId" = $2',
          [orgId, ambiguousUser.id],
        );
        expect(memberships.rows, orgId).toHaveLength(0);
      }

      // SSO callback performs only provider-bound assignment, not verified-domain
      // auto-join from a sibling provider with the same domain.
      const extraOrg = await createOrganization(s, s.b, owner.cookie, "extra");
      const extraDomain = `extra-${suffix}.example.test`;
      await registerVerifiedProvider(s, {
        providerId: `extra-org-${suffix}`,
        domain: extraDomain,
        clientId,
        clientSecret,
        cookie: owner.cookie,
        organizationId: extraOrg,
      });
      const noOrgProviderId = `extra-noorg-${suffix}`;
      await registerVerifiedProvider(s, {
        providerId: noOrgProviderId,
        domain: extraDomain,
        clientId,
        clientSecret,
        cookie: owner.cookie,
      });
      const extraEmail = `user@${extraDomain}`;
      idpPeer.reset();
      idpPeer.configure({
        clientId,
        clientSecret,
        claims: {
          sub: `extra-sso-sub-${suffix}`,
          email: extraEmail,
          email_verified: true,
          name: "Extra SSO",
        },
      });
      const extraFlow = await completeSsoFlow(s, {
        signInSide: s.a,
        callbackSide: s.b,
        body: { providerId: noOrgProviderId, callbackURL: "/dashboard" },
      });
      expect(extraFlow.callback.headers.get("location")).toBe("/dashboard");
      const extraUser = await s.db.query(
        'SELECT "id" FROM "user" WHERE "email" = $1',
        [extraEmail],
      );
      expect(extraUser.rows).toHaveLength(1);
      const extraMembership = await s.db.query(
        'SELECT "role" FROM "member" WHERE "organizationId" = $1 AND "userId" = $2',
        [extraOrg, String(extraUser.rows[0].id)],
      );
      expect(extraMembership.rows).toHaveLength(0);
    });
  },
  { timeout: 900_000 },
);

it(
  "sso defaultSSO providers additionalFields and mapping extraFields",
  async () => {
    const defaultIssuer = `${idpPeer.origin}/idp`;
    const defaultDomain = "default-sso.example.test";
    const defaultEmail = `ada@${defaultDomain}`;
    const defaultClientId = "default-sso-client";
    const defaultClientSecret = "default-sso-secret";
    idpPeer.reset();
    idpPeer.configure({
      clientId: defaultClientId,
      clientSecret: defaultClientSecret,
      claims: {
        sub: "default-sso-subject",
        email: defaultEmail,
        email_verified: true,
        name: "Default SSO User",
      },
    });
    const defaultSsoProfile = makeSsoDefaultSsoProfile({
      id: "sso-default-sso",
      issuer: defaultIssuer,
      discoveryEndpoint: `${defaultIssuer}/.well-known/openid-configuration`,
      clientId: defaultClientId,
      clientSecret: defaultClientSecret,
      providerId: "default-sso-provider",
      domain: defaultDomain,
      pkce: true,
      scopes: ["openid", "email", "profile"],
    });
    await runPair(defaultSsoProfile, async (s) => {
      const byProvider = await completeSsoFlow(s, {
        signInSide: s.a,
        callbackSide: s.b,
        body: {
          providerId: "default-sso-provider",
          callbackURL: "/dashboard",
        },
      });
      expect(byProvider.callback.headers.get("location")).toBe("/dashboard");
      const providerSession = await sessionFromCookie(
        s.b,
        byProvider.sessionCookie,
      );
      expect(providerSession.user.email).toBe(defaultEmail);
      const byDomain = await completeSsoFlow(s, {
        signInSide: s.b,
        callbackSide: s.a,
        body: { email: defaultEmail, callbackURL: "/dashboard" },
      });
      expect(byDomain.callback.headers.get("location")).toBe("/dashboard");
      const domainSession = await sessionFromCookie(
        s.a,
        byDomain.sessionCookie,
      );
      expect(domainSession.user.email).toBe(defaultEmail);
      const rows = await s.db.query(
        'SELECT COUNT(*)::int AS count FROM "ssoProvider"',
      );
      expect(Number(rows.rows[0].count)).toBe(0);
    });

    await runPair(ssoAdditionalFieldsProfile, async (s) => {
      const origin = s.profile.origin;
      const suffix = randomBytes(4).toString("hex");
      const owner = await signUp(s.a, origin, "additional-fields-owner");
      const providerId = `additional-${suffix}`;
      const register = await postJson(
        s.a,
        origin,
        "/sso/register",
        {
          providerId,
          issuer: "https://idp.example.test",
          domain: `additional-${suffix}.example.test`,
          tier: "gold",
          oidcConfig: {
            clientId: "additional-client",
            clientSecret: "additional-secret",
            skipDiscovery: true,
            authorizationEndpoint: "https://idp.example.test/authorize",
            tokenEndpoint: "https://idp.example.test/token",
            jwksEndpoint: "https://idp.example.test/jwks",
          },
        },
        { cookie: owner.cookie },
      );
      expect(register.status, await register.clone().text()).toBe(200);
      expect(((await register.json()) as { tier?: string }).tier).toBe("gold");
      const stored = await s.db.query(
        'SELECT "sso_tier" FROM "ssoProvider" WHERE "providerId" = $1',
        [providerId],
      );
      expect(stored.rows[0].sso_tier).toBe("gold");
      const list = await s.a.request("/sso/providers", {
        method: "GET",
        credentials: "omit",
        headers: { cookie: owner.cookie },
      });
      expect(list.status).toBe(200);
      const listBody = (await list.json()) as {
        providers: Array<{ providerId: string; tier?: string }>;
      };
      expect(
        listBody.providers.find((entry) => entry.providerId === providerId)?.tier,
      ).toBe("gold");
      const get = await s.a.request(
        `/sso/get-provider?providerId=${encodeURIComponent(providerId)}`,
        {
          method: "GET",
          credentials: "omit",
          headers: { cookie: owner.cookie },
        },
      );
      expect(get.status).toBe(200);
      expect(((await get.json()) as { tier?: string }).tier).toBe("gold");
      const update = await postJson(
        s.b,
        origin,
        "/sso/update-provider",
        { providerId, tier: "platinum" },
        { cookie: owner.cookie },
      );
      expect(update.status, await update.clone().text()).toBe(200);
      expect(((await update.json()) as { tier?: string }).tier).toBe(
        "platinum",
      );
      const updatedRow = await s.db.query(
        'SELECT "sso_tier" FROM "ssoProvider" WHERE "providerId" = $1',
        [providerId],
      );
      expect(updatedRow.rows[0].sso_tier).toBe("platinum");
      const updateOther = await postJson(
        s.a,
        origin,
        "/sso/update-provider",
        { providerId, oidcConfig: { scopes: ["openid", "email"] } },
        { cookie: owner.cookie },
      );
      expect(updateOther.status, await updateOther.clone().text()).toBe(200);
      expect(((await updateOther.json()) as { tier?: string }).tier).toBe(
        "platinum",
      );
    });

    await runPair(ssoMappingProfile, async (s) => {
      const origin = s.profile.origin;
      const suffix = randomBytes(4).toString("hex");
      const owner = await signUp(s.a, origin, "mapping-owner");
      const domain = `mapping-${suffix}.example.test`;
      const email = `mapping@${domain}`;
      const providerId = `mapping-${suffix}`;
      const clientId = `mapping-client-${suffix}`;
      const clientSecret = `mapping-secret-${suffix}`;
      idpPeer.reset();
      idpPeer.configure({
        clientId,
        clientSecret,
        claims: {
          sub: `mapping-subject-${suffix}`,
          email,
          email_verified: true,
          name: "Mapping User",
          dept: "Engineering",
        },
      });
      await registerVerifiedProvider(s, {
        providerId,
        domain,
        clientId,
        clientSecret,
        cookie: owner.cookie,
        oidcExtra: {
          mapping: { extraFields: { department: "dept" } },
        },
      });
      const flow = await completeSsoFlow(s, {
        signInSide: s.a,
        callbackSide: s.b,
        body: { email, callbackURL: "/dashboard" },
      });
      expect(flow.callback.headers.get("location")).toBe("/dashboard");
      const row = await s.db.query(
        'SELECT "department" FROM "user" WHERE "email" = $1',
        [email],
      );
      expect(row.rows).toHaveLength(1);
      expect(row.rows[0].department).toBe("Engineering");
    });
  },
  { timeout: 900_000 },
);

it(
  "sso typed facades callbacks and registry metadata",
  async () => {
    await runPair(ssoProfile, async (s) => {
      const origin = s.profile.origin;
      const suffix = randomBytes(4).toString("hex");
      const owner = await signUp(s.a, origin, "facade-callback-owner");
      const clientId = `facade-callback-client-${suffix}`;
      const clientSecret = `facade-callback-secret-${suffix}`;
      const domain = `facade-callback-${suffix}.example.test`;
      const providerId = `facade-callback-${suffix}`;
      const issuer = idpPeer.issuer();
      idpPeer.reset();
      idpPeer.configure({ clientId, clientSecret });
      const register = await postJson(
        s.a,
        origin,
        "/sso/register",
        {
          providerId,
          issuer,
          domain,
          oidcConfig: {
            clientId,
            clientSecret,
            skipDiscovery: true,
            authorizationEndpoint: `${issuer}/authorize`,
            tokenEndpoint: `${issuer}/token`,
            jwksEndpoint: `${issuer}/jwks`,
          },
        },
        { cookie: owner.cookie },
      );
      expect(register.status, await register.clone().text()).toBe(200);
      const registered = (await register.json()) as {
        domainVerificationToken: string;
      };
      const bloodSide =
        s.pairing.a === "blood" ? s.a : s.pairing.b === "blood" ? s.b : null;
      if (bloodSide !== null) {
        const direct = (operation: string, input: object) =>
          bloodSide.direct(operation, input) as Promise<{
            ok: boolean;
            status?: number;
            code?: string;
            message?: string;
            value?: any;
          }>;
        const requested = await direct("sso.facade.requestDomainVerification", {
          cookie: owner.cookie,
          body: { providerId },
        });
        expect(requested, JSON.stringify(requested)).toMatchObject({
          ok: true,
        });
        expect(requested.value.domainVerificationToken).toBe(
          registered.domainVerificationToken,
        );
        publishToken(
          providerId,
          domain,
          requested.value.domainVerificationToken,
        );
        const verified = await direct("sso.facade.verifyDomain", {
          cookie: owner.cookie,
          body: { providerId },
        });
        expect(verified, JSON.stringify(verified)).toMatchObject({ ok: true });
        const verifiedRow = await s.db.query(
          'SELECT "domainVerified" FROM "ssoProvider" WHERE "providerId" = $1',
          [providerId],
        );
        expect(verifiedRow.rows[0].domainVerified).toBe(true);
        const listed = await direct("sso.facade.listSSOProviders", {
          cookie: owner.cookie,
        });
        expect(listed.ok).toBe(true);
        expect(
          listed.value.providers.some(
            (entry: { providerId: string }) => entry.providerId === providerId,
          ),
        ).toBe(true);
        const fetched = await direct("sso.facade.getSSOProvider", {
          cookie: owner.cookie,
          body: { providerId },
        });
        expect(fetched.ok).toBe(true);
        expect(fetched.value.providerId).toBe(providerId);
        const updated = await direct("sso.facade.updateSSOProvider", {
          cookie: owner.cookie,
          body: {
            providerId,
            oidcConfig: { scopes: ["openid", "email", "profile"] },
          },
        });
        expect(updated.ok).toBe(true);
        expect(updated.value.providerId).toBe(providerId);

        const email = `facade-callback@${domain}`;
        idpPeer.reset();
        idpPeer.configure({
          clientId,
          clientSecret,
          claims: {
            sub: `facade-callback-sub-${suffix}`,
            email,
            email_verified: true,
            name: "Facade Callback",
          },
        });
        const facadeSignIn = await direct("sso.facade.signInSSO", {
          body: { email, callbackURL: "/dashboard" },
        });
        expect(facadeSignIn, JSON.stringify(facadeSignIn)).toMatchObject({
          ok: true,
        });
        expect(facadeSignIn.value.redirect).toBe(true);
        expect(String(facadeSignIn.value.url)).toContain("/authorize");

        const flow = await beginSsoSignIn(s, s.a, {
          email,
          callbackURL: "/dashboard",
        });
        const code = flow.callbackUrl.searchParams.get("code") ?? "";
        const facadeCallback = await direct("sso.facade.callbackSSO", {
          cookie: flow.stateCookie,
          body: { providerId, code, state: flow.state },
        });
        expect(
          facadeCallback,
          JSON.stringify(facadeCallback),
        ).toMatchObject({ ok: true });
        const callbackUser = await s.db.query(
          'SELECT "email" FROM "user" WHERE "email" = $1',
          [email],
        );
        expect(callbackUser.rows).toHaveLength(1);

        const unknownGet = await direct("sso.facade.getSSOProvider", {
          cookie: owner.cookie,
          body: { providerId: `missing-${suffix}` },
        });
        expect(unknownGet).toEqual({
          ok: false,
          status: 404,
          code: "NOT_FOUND",
          message: "Provider not found",
        });
        const invalidRegister = await direct("sso.facade.registerSSOProvider", {
          cookie: owner.cookie,
          body: { issuer, domain },
        });
        expect(invalidRegister.ok).toBe(false);
        expect(invalidRegister.status).toBe(400);
        expect(invalidRegister.code).toBe("VALIDATION_ERROR");
        const invalidSignIn = await direct("sso.facade.signInSSO", {
          body: { callbackURL: "/dashboard" },
        });
        expect(invalidSignIn).toMatchObject({
          ok: false,
          status: 400,
          code: "BAD_REQUEST",
          message:
            "email, organizationSlug, domain or providerId is required",
        });
        const unknownRequest = await direct(
          "sso.facade.requestDomainVerification",
          {
            cookie: owner.cookie,
            body: { providerId: `missing-${suffix}` },
          },
        );
        expect(unknownRequest).toMatchObject({
          ok: false,
          status: 404,
          code: "NOT_FOUND",
        });
        const deleted = await direct("sso.facade.deleteSSOProvider", {
          cookie: owner.cookie,
          body: { providerId },
        });
        expect(deleted.ok).toBe(true);
        expect(deleted.value.success).toBe(true);

        const summary = (await bloodSide.direct("registry.inventory", {})) as {
          features: string[];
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
        };
        expect(summary.features).toContain("sso");
        const expectedOps: Record<
          string,
          {
            method: string;
            path: string;
            policy: string;
            input: string;
            output: string;
          }
        > = {
          registerSSOProvider: {
            method: "POST",
            path: "/sso/register",
            policy: "session",
            input: "SsoRegisterInput",
            output: "SsoProviderOutput",
          },
          listSSOProviders: {
            method: "GET",
            path: "/sso/providers",
            policy: "session",
            input: "SsoEmptyInput",
            output: "SsoProviderListOutput",
          },
          getSSOProvider: {
            method: "GET",
            path: "/sso/get-provider",
            policy: "session",
            input: "SsoGetProviderInput",
            output: "SsoProviderOutput",
          },
          updateSSOProvider: {
            method: "POST",
            path: "/sso/update-provider",
            policy: "session",
            input: "SsoUpdateProviderInput",
            output: "SsoProviderOutput",
          },
          deleteSSOProvider: {
            method: "POST",
            path: "/sso/delete-provider",
            policy: "session",
            input: "SsoProviderIdInput",
            output: "SsoDeleteOutput",
          },
          requestDomainVerification: {
            method: "POST",
            path: "/sso/request-domain-verification",
            policy: "session",
            input: "SsoProviderIdInput",
            output: "SsoDomainVerificationOutput",
          },
          verifyDomain: {
            method: "POST",
            path: "/sso/verify-domain",
            policy: "session",
            input: "SsoProviderIdInput",
            output: "SsoEmptyOutput",
          },
          signInSSO: {
            method: "POST",
            path: "/sign-in/sso",
            policy: "public",
            input: "SsoSignInInput",
            output: "SsoSignInOutput",
          },
          callbackSSO: {
            method: "GET",
            path: "/sso/callback/:providerId",
            policy: "public",
            input: "SsoCallbackQuery",
            output: "SsoEmptyOutput",
          },
          callbackSSOShared: {
            method: "GET",
            path: "/sso/callback",
            policy: "public",
            input: "SsoCallbackQuery",
            output: "SsoEmptyOutput",
          },
        };
        for (const [id, expected] of Object.entries(expectedOps)) {
          const op = summary.operations.find((entry) => entry.id === id);
          expect(op, id).toMatchObject({
            id,
            method: expected.method,
            path: expected.path,
            visibility: "public",
            policy: expected.policy,
            input_type: expected.input,
            output_type: expected.output,
          });
          expect(op?.errors, id).toEqual(
            expect.arrayContaining([
              "UNAUTHORIZED",
              "FORBIDDEN",
              "NOT_FOUND",
              "BAD_REQUEST",
              "VALIDATION_ERROR",
              "CONFLICT",
              "UNPROCESSABLE_ENTITY",
              "INTERNAL_SERVER_ERROR",
              "FAILED_TO_CREATE_VERIFICATION",
              "DOMAIN_VERIFIED",
              "DOMAIN_VERIFICATION_FAILED",
              "SSO_PROVIDER_CHANGED",
              "IDENTIFIER_TOO_LONG",
              "NO_PENDING_VERIFICATION",
              "INVALID_DOMAIN",
              "discovery_timeout",
              "discovery_untrusted_origin",
              "discovery_private_host",
              "discovery_invalid_json",
              "issuer_mismatch",
              "oidc_endpoint_redirect",
              "invalid_provider",
              "invalid_state",
              "token_not_verified",
              "user_info_endpoint_not_found",
              "dns_lookup_failed",
            ]),
          );
        }
      }
    });

    await runPair(ssoSharedRedirectProfile, async (s) => {
      const origin = s.profile.origin;
      const suffix = randomBytes(4).toString("hex");
      const owner = await signUp(s.a, origin, "shared-facade-owner");
      const clientId = `shared-facade-client-${suffix}`;
      const clientSecret = `shared-facade-secret-${suffix}`;
      const domain = `shared-facade-${suffix}.example.test`;
      const providerId = `shared-facade-${suffix}`;
      const email = `shared-facade@${domain}`;
      idpPeer.reset();
      idpPeer.configure({
        clientId,
        clientSecret,
        claims: {
          sub: `shared-facade-sub-${suffix}`,
          email,
          email_verified: true,
          name: "Shared Facade",
        },
      });
      await registerVerifiedProvider(s, {
        providerId,
        domain,
        clientId,
        clientSecret,
        cookie: owner.cookie,
      });
      const bloodSide =
        s.pairing.a === "blood" ? s.a : s.pairing.b === "blood" ? s.b : null;
      if (bloodSide !== null) {
        const flow = await beginSsoSignIn(s, s.a, {
          email,
          callbackURL: "/dashboard",
        });
        const code = flow.callbackUrl.searchParams.get("code") ?? "";
        const sharedCallback = (await bloodSide.direct(
          "sso.facade.callbackSSOShared",
          {
            cookie: flow.stateCookie,
            body: { code, state: flow.state },
          },
        )) as { ok: boolean; status?: number; code?: string; message?: string };
        expect(sharedCallback, JSON.stringify(sharedCallback)).toMatchObject({
          ok: true,
        });
        const rows = await s.db.query(
          'SELECT "email" FROM "user" WHERE "email" = $1',
          [email],
        );
        expect(rows.rows).toHaveLength(1);
      }
    });
  },
  { timeout: 900_000 },
);
