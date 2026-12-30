import { spawnSync } from "node:child_process";
import { createHash, createVerify, randomBytes } from "node:crypto";
import { appendFileSync, readFileSync, writeFileSync } from "node:fs";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:https";
import type { AddressInfo } from "node:net";
import { join } from "node:path";
import { deflateRawSync } from "node:zlib";
import { expect, it } from "vitest";
import * as jose from "jose";
import { renderBloodHostConfig } from "../harness/blood.js";
import { createSamlFixture, samlPostBody } from "../harness/saml-fixture.js";
import { seedAuthenticatedUserForSide } from "../harness/fast-seed.js";
import { runPair, scenario, type Side } from "../harness/pair.js";
import { parseSsoConfig, withOrigin } from "../harness/profile.js";
import { ensureSchemaTool } from "../harness/probes.js";
import {
  samlAlgorithmsProfile,
  samlBackchannelProfile,
  samlConfiguredProfile,
  samlDisabledProfile,
  samlIdpInitiatedProfile,
  samlMappedProfile,
  samlNoSloProfile,
  samlProfile,
  samlSerialProfile,
  samlSignedSloProfile,
  samlStrictClockProfile,
  samlTrustEmailProfile,
} from "../profiles/saml.js";
import { OAUTH_TOKEN_TRUST_ROOTS_ENV } from "../profiles/oauth_token.js";

const fixture = await createSamlFixture();
let untrustedFixture: Awaited<ReturnType<typeof createSamlFixture>> | undefined;
async function getUntrustedFixture() {
  if (!untrustedFixture) untrustedFixture = await createSamlFixture();
  return untrustedFixture;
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

async function signUp(
  side: Side,
  origin: string,
  label: string,
): Promise<{ id: string; email: string; password: string; cookie: string }> {
  const email = uniqueEmail(label);
  const seeded = await seedAuthenticatedUserForSide(side, {
    label,
    name: `SAML ${label}`,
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
    name: `SAML ${label}`,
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

type RegisterOptions = {
  domain?: string;
  wantAssertionsSigned?: boolean;
  issuer?: string;
  callbackUrl?: string;
  idpInitiatedCallbackUrl?: string;
  omitCert?: boolean;
  omitSlo?: boolean;
  spMetadata?: Record<string, unknown>;
  idpMetadata?: Record<string, unknown>;
  signatureAlgorithm?: string;
  digestAlgorithm?: string;
  authnRequestsSigned?: boolean;
  privateKey?: string;
  identifierFormat?: string;
  mapping?: Record<string, unknown>;
  extra?: Record<string, unknown>;
};

function samlConfigFor(options: RegisterOptions = {}): Record<string, unknown> {
  const config: Record<string, unknown> = {
    entryPoint: "https://idp.example.test/sso",
    ...(options.omitCert ? {} : { cert: fixture.idpCert }),
    wantAssertionsSigned: options.wantAssertionsSigned ?? false,
    signatureAlgorithm:
      options.signatureAlgorithm ??
      "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
    digestAlgorithm:
      options.digestAlgorithm ??
      "http://www.w3.org/2001/04/xmlenc#sha256",
    idpMetadata: {
      entityID: fixture.idpEntityId,
      ...(options.omitSlo
        ? {}
        : {
            singleLogoutService: [
              {
                Binding: "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect",
                Location: "https://idp.example.test/slo",
              },
              {
                Binding: "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST",
                Location: "https://idp.example.test/slo",
              },
            ],
          }),
      ...(options.idpMetadata ?? {}),
    },
    spMetadata: {
      entityID: fixture.spEntityId,
      ...(options.spMetadata ?? {}),
    },
    mapping: { email: "email", name: "displayName", ...(options.mapping ?? {}) },
    ...(options.callbackUrl !== undefined
      ? { callbackUrl: options.callbackUrl }
      : {}),
    ...(options.idpInitiatedCallbackUrl !== undefined
      ? { idpInitiatedCallbackUrl: options.idpInitiatedCallbackUrl }
      : {}),
    ...(options.authnRequestsSigned !== undefined
      ? { authnRequestsSigned: options.authnRequestsSigned }
      : {}),
    ...(options.privateKey !== undefined
      ? { privateKey: options.privateKey }
      : {}),
    ...(options.identifierFormat !== undefined
      ? { identifierFormat: options.identifierFormat }
      : {}),
    ...(options.extra ?? {}),
  };
  return config;
}

async function registerSamlProvider(
  side: Side,
  origin: string,
  ownerCookie: string,
  providerId: string,
  options: RegisterOptions = {},
): Promise<Response> {
  const response = await postJson(
    side,
    origin,
    "/sso/register",
    {
      providerId,
      issuer: options.issuer ?? fixture.spEntityId,
      domain: options.domain ?? "example.test",
      samlConfig: samlConfigFor(options),
    },
    { cookie: ownerCookie },
  );
  return response;
}

async function seedLinkedAccount(
  s: Parameters<Parameters<typeof scenario>[1]>[0],
  providerId: string,
  owner: { id: string; email: string },
): Promise<void> {
  await s.db.query(
    'INSERT INTO "account" ("id", "accountId", "providerId", "userId", "createdAt", "updatedAt") VALUES ($1, $2, $3, $4, NOW(), NOW())',
    [
      `saml-link-${randomBytes(8).toString("hex")}`,
      owner.email,
      providerId,
      owner.id,
    ],
  );
}

type RedirectInfo = {
  url: URL;
  samlRequest?: string | undefined;
  relayState?: string | undefined;
  sigAlg?: string | undefined;
  signature?: string | undefined;
  authnRequestId?: string | undefined;
};

async function startSamlSignIn(
  side: Side,
  origin: string,
  providerId: string,
  callbackURL = "/dashboard",
  errorCallbackURL?: string,
): Promise<RedirectInfo> {
  const response = await postJson(side, origin, "/sign-in/sso", {
    providerId,
    callbackURL,
    ...(errorCallbackURL !== undefined ? { errorCallbackURL } : {}),
  });
  expect(response.status, await response.clone().text()).toBe(200);
  const body = (await response.json()) as { url: string; redirect: boolean };
  expect(body.redirect).toBe(true);
  return fixture.parseRedirect(body.url);
}

function acsPost(
  side: Side,
  providerId: string,
  samlResponseXml: string,
  relayState?: string,
): Promise<Response> {
  const body = samlPostBody({
    SAMLResponse: Buffer.from(samlResponseXml, "utf8").toString("base64"),
    ...(relayState !== undefined ? { RelayState: relayState } : {}),
  });
  return side.request(`/sso/saml2/sp/acs/${providerId}`, {
    method: "POST",
    credentials: "omit",
    redirect: "manual",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body,
  });
}

async function getSession(
  side: Side,
  cookie: string,
): Promise<{ user: { id: string } } | null> {
  const response = await side.request("/get-session", {
    method: "GET",
    credentials: "omit",
    headers: { cookie },
  });
  if (response.status !== 200) return null;
  const body = (await response.json()) as { user?: { id: string } } | null;
  return body?.user ? { user: body.user } : null;
}

function responseOptions(
  s: Parameters<Parameters<typeof scenario>[1]>[0],
  providerId: string,
  input: {
    email: string;
    nameId?: string | undefined;
    inResponseTo?: string | undefined;
    assertionId?: string | undefined;
    sessionIndex?: string | undefined;
    signAssertion?: boolean | undefined;
    signResponse?: boolean | undefined;
    wantAssertionsSigned?: boolean | undefined;
  },
) {
  return {
    providerId,
    origin: s.profile.origin,
    basePath: s.profile.basePath,
    idpEntityId: fixture.idpEntityId,
    spEntityId: fixture.spEntityId,
    email: input.email,
    nameId: input.nameId ?? input.email,
    inResponseTo: input.inResponseTo,
    assertionId: input.assertionId,
    sessionIndex: input.sessionIndex,
    signAssertion: input.signAssertion ?? false,
    signResponse: input.signResponse ?? true,
  };
}

function errorLocation(response: Response): URL {
  const location = response.headers.get("location") ?? "";
  return new URL(location, "http://placeholder.invalid");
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

async function authorizeOAuthCode(
  s: Parameters<Parameters<typeof scenario>[1]>[0],
  input: {
    clientId: string;
    redirectUri: string;
    cookie: string;
    verifier: string;
    scope: string;
    state: string;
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

async function loginViaSaml(
  s: Parameters<Parameters<typeof scenario>[1]>[0],
  sideA: Side,
  sideB: Side,
  providerId: string,
  email: string,
  input: {
    signAssertion?: boolean;
    signResponse?: boolean;
    sessionIndex?: string;
    assertionId?: string;
    callbackURL?: string;
  } = {},
): Promise<{
  response: Response;
  cookie: string;
  assertionId: string;
  sessionIndex: string;
  relayState: string;
}> {
  const redirect = await startSamlSignIn(
    sideA,
    s.profile.origin,
    providerId,
    input.callbackURL ?? "/dashboard",
  );
  expect(redirect.relayState).toBeDefined();
  expect(redirect.authnRequestId).toBeDefined();
  const assertionId =
    input.assertionId ?? `_assert_${randomBytes(8).toString("hex")}`;
  const sessionIndex =
    input.sessionIndex ?? `_sess_${randomBytes(8).toString("hex")}`;
  const xml = fixture.buildResponse({
    ...responseOptions(s, providerId, {
      email,
      nameId: email,
      inResponseTo: redirect.authnRequestId,
      assertionId,
      sessionIndex,
      signAssertion: input.signAssertion ?? false,
      signResponse: input.signResponse ?? true,
    }),
  });
  const response = await acsPost(
    sideB,
    providerId,
    xml,
    redirect.relayState!,
  );
  return {
    response,
    cookie: cookiesFromResponse(response),
    assertionId,
    sessionIndex,
    relayState: redirect.relayState!,
  };
}

function redirectSamlMessage(xml: string): string {
  const compressed = deflateRawSync(Buffer.from(xml, "utf8"));
  return compressed.toString("base64");
}

scenario("bound assertion", async (s) => {
  const origin = s.profile.origin;
  const basePath = s.profile.basePath;
  const providerId = `saml-${randomBytes(4).toString("hex")}`;
  const owner = await signUp(s.a, origin, "saml-owner");
  const register = await registerSamlProvider(
    s.a,
    origin,
    owner.cookie,
    providerId,
  );
  expect(register.status, await register.clone().text()).toBe(200);
  await seedLinkedAccount(s, providerId, owner);

  const signIn = await postJson(s.b, origin, "/sign-in/sso", {
    providerId,
    callbackURL: "/dashboard",
  });
  expect(signIn.status, await signIn.clone().text()).toBe(200);
  const signInBody = (await signIn.json()) as { url: string; redirect: boolean };
  expect(signInBody.redirect).toBe(true);
  const redirect = fixture.parseRedirect(signInBody.url);
  expect(redirect.relayState).toBeDefined();
  expect(redirect.authnRequestId).toBeDefined();

  const assertionId = `_assert_${randomBytes(8).toString("hex")}`;
  const responseXml = fixture.buildResponse({
    providerId,
    origin,
    basePath,
    idpEntityId: fixture.idpEntityId,
    spEntityId: fixture.spEntityId,
    email: owner.email,
    nameId: owner.email,
    inResponseTo: redirect.authnRequestId,
    assertionId,
    signResponse: true,
    signAssertion: false,
  });
  const samlResponse = Buffer.from(responseXml, "utf8").toString("base64");
  const acsPath = `/sso/saml2/sp/acs/${providerId}`;
  const acs = await s.a.request(acsPath, {
    method: "POST",
    credentials: "omit",
    redirect: "manual",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: samlPostBody({
      SAMLResponse: samlResponse,
      RelayState: redirect.relayState!,
    }),
  });
  expect(acs.status, await acs.clone().text()).toBe(302);
  expect(acs.headers.get("location")).toBe("/dashboard");
  const sessionCookie = cookiesFromResponse(acs);
  expect(sessionCookie.length).toBeGreaterThan(0);

  const firstResponse = await s.a.request("/get-session", {
    method: "GET",
    credentials: "omit",
    headers: { cookie: sessionCookie },
  });
  expect(firstResponse.status).toBe(200);
  const first = (await firstResponse.json()) as { user: { id: string } };
  expect(first.user.id).toBe(owner.id);

  const replay = await s.b.request(acsPath, {
    method: "POST",
    credentials: "omit",
    redirect: "manual",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: samlPostBody({
      SAMLResponse: samlResponse,
      RelayState: redirect.relayState!,
    }),
  });
  expect(replay.status).toBe(302);
  expect(replay.headers.get("location") ?? "").toContain("error=");
  const replayCookies = cookiesFromResponse(replay);
  expect(replayCookies).toBe("");
  const replaySessionResponse = await s.b.request("/get-session", {
    method: "GET",
    credentials: "omit",
    headers: replayCookies.length > 0 ? { cookie: replayCookies } : {},
  });
  const replaySession =
    replaySessionResponse.status === 200
      ? await replaySessionResponse.json()
      : null;
  expect(replaySession).toBeNull();
});

scenario("saml response validation and metadata", async (s) => {
  const origin = s.profile.origin;
  const basePath = s.profile.basePath;
  const providerId = `saml-val-${randomBytes(4).toString("hex")}`;
  const owner = await signUp(s.a, origin, "saml-val-owner");
  const register = await registerSamlProvider(s.a, origin, owner.cookie, providerId, {
    callbackUrl: "/default-after",
  });
  expect(register.status, await register.clone().text()).toBe(200);
  const registered = (await register.json()) as {
    samlConfig?: Record<string, unknown>;
  };
  expect(registered.samlConfig?.entryPoint).toBe("https://idp.example.test/sso");
  await seedLinkedAccount(s, providerId, owner);

  const list = await s.b.request("/sso/providers", {
    method: "GET",
    credentials: "omit",
    headers: { cookie: owner.cookie },
  });
  expect(list.status).toBe(200);
  const listText = await list.clone().text();
  expect(listText).not.toContain(fixture.idpCert.split("\n")[1]!);
  const listed = JSON.parse(listText) as {
    providers: Array<{ providerId: string; type: string; samlConfig?: Record<string, unknown> }>;
  };
  const listedProvider = listed.providers.find((p) => p.providerId === providerId);
  expect(listedProvider?.type).toBe("saml");
  const certs = listedProvider?.samlConfig?.certificate as Array<{ fingerprintSha256?: string }>;
  expect(Array.isArray(certs)).toBe(true);
  expect(certs[0]?.fingerprintSha256).toMatch(/^[0-9A-F]{2}(:[0-9A-F]{2}){31}$/);

  const metadata = await s.a.request(
    `/sso/saml2/sp/metadata?providerId=${encodeURIComponent(providerId)}`,
    { method: "GET", credentials: "omit" },
  );
  expect(metadata.status, await metadata.clone().text()).toBe(200);
  expect(metadata.headers.get("content-type") ?? "").toContain("application/xml");
  const metadataXml = await metadata.text();
  expect(metadataXml).toContain(`<EntityDescriptor entityID="${fixture.spEntityId}"`);
  expect(metadataXml).toContain(
    `Location="${origin}${basePath}/sso/saml2/sp/acs/${providerId}"`,
  );
  expect(metadataXml).toContain(
    `Location="${origin}${basePath}/sso/saml2/sp/slo/${providerId}"`,
  );
  expect(metadataXml).toContain('WantAssertionsSigned="false"');
  expect(metadataXml).toContain("SingleLogoutService");
  const metadataMissing = await s.a.request(
    "/sso/saml2/sp/metadata?providerId=missing-provider",
    { method: "GET", credentials: "omit" },
  );
  expect(metadataMissing.status).toBe(404);

  // IdP metadata XML (no explicit cert) supplies signing cert and endpoints.
  {
    const metadataProviderId = `saml-meta-${randomBytes(4).toString("hex")}`;
    const metadataRegister = await registerSamlProvider(
      s.a,
      origin,
      owner.cookie,
      metadataProviderId,
      {
        omitCert: true,
        idpMetadata: { metadata: fixture.idpMetadataXml },
      },
    );
    expect(metadataRegister.status, await metadataRegister.clone().text()).toBe(200);
    await seedLinkedAccount(s, metadataProviderId, owner);
    const metadataLogin = await loginViaSaml(
      s,
      s.a,
      s.b,
      metadataProviderId,
      owner.email,
      { signAssertion: true, signResponse: false },
    );
    expect(metadataLogin.response.status).toBe(302);
    expect(metadataLogin.response.headers.get("location")).toBe("/dashboard");
    expect((await getSession(s.a, metadataLogin.cookie))?.user.id).toBe(owner.id);
  }

  // Custom SP metadata XML controls entityID, NameID format and ACS recipient.
  {
    const customSpEntity = "https://custom-sp.example.test/meta";
    const customSpAcs = "https://custom-sp.example.test/acs";
    const customSpXml = `<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="${customSpEntity}"><md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol" WantAssertionsSigned="false"><md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</md:NameIDFormat><md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="${customSpAcs}"/></md:SPSSODescriptor></md:EntityDescriptor>`;
    const customProviderId = `saml-custom-${randomBytes(4).toString("hex")}`;
    const customRegister = await registerSamlProvider(
      s.a,
      origin,
      owner.cookie,
      customProviderId,
      { spMetadata: { metadata: customSpXml } },
    );
    expect(customRegister.status, await customRegister.clone().text()).toBe(200);
    await seedLinkedAccount(s, customProviderId, owner);
    const customMetadata = await s.a.request(
      `/sso/saml2/sp/metadata?providerId=${encodeURIComponent(customProviderId)}`,
      { method: "GET", credentials: "omit" },
    );
    expect(customMetadata.status).toBe(200);
    expect(await customMetadata.text()).toBe(customSpXml);
    const customRedirect = await startSamlSignIn(s.a, origin, customProviderId);
    const customXml = fixture.buildResponse({
      ...responseOptions(s, customProviderId, {
        email: owner.email,
        inResponseTo: customRedirect.authnRequestId,
        signAssertion: true,
        signResponse: false,
      }),
      spEntityId: customSpEntity,
      audience: customSpEntity,
      recipient: customSpAcs,
    });
    const customAcs = await acsPost(
      s.b,
      customProviderId,
      customXml,
      customRedirect.relayState,
    );
    expect(customAcs.status, await customAcs.clone().text()).toBe(302);
    expect(customAcs.headers.get("location")).toBe("/dashboard");
    expect((await getSession(s.a, cookiesFromResponse(customAcs)))?.user.id).toBe(
      owner.id,
    );
  }

  // AuthnRequestsSigned emits a verifiable SP redirect signature.
  {
    const signedReqProvider = `saml-req-${randomBytes(4).toString("hex")}`;
    const signedReqRegister = await registerSamlProvider(
      s.a,
      origin,
      owner.cookie,
      signedReqProvider,
      {
        authnRequestsSigned: true,
        spMetadata: { privateKey: fixture.spKey },
      },
    );
    expect(signedReqRegister.status, await signedReqRegister.clone().text()).toBe(200);
    const signIn = await postJson(s.a, origin, "/sign-in/sso", {
      providerId: signedReqProvider,
      callbackURL: "/dashboard",
    });
    expect(signIn.status, await signIn.clone().text()).toBe(200);
    const signInBody = (await signIn.json()) as { url: string };
    const signedUrl = new URL(signInBody.url);
    const sigAlg = signedUrl.searchParams.get("SigAlg");
    const signature = signedUrl.searchParams.get("Signature");
    expect(sigAlg).toBe("http://www.w3.org/2001/04/xmldsig-more#rsa-sha256");
    expect(signature).toBeTruthy();
    const query = signedUrl.search.slice(1);
    const sigIndex = query.indexOf("&Signature=");
    expect(sigIndex).toBeGreaterThan(0);
    const verifier = createVerify("RSA-SHA256");
    verifier.update(query.slice(0, sigIndex));
    expect(verifier.verify(fixture.spCert, signature!, "base64")).toBe(true);
  }

  // New-user provisioning and SAML attribute mapping.
  {
    const newEmail = uniqueEmail("saml-new-user");
    const mappingProvider = `saml-map-${randomBytes(4).toString("hex")}`;
    const mappingRegister = await registerSamlProvider(
      s.a,
      origin,
      owner.cookie,
      mappingProvider,
      {
        mapping: { email: "mail", name: "displayName" },
      },
    );
    expect(mappingRegister.status, await mappingRegister.clone().text()).toBe(200);
    const mappingRedirect = await startSamlSignIn(s.a, origin, mappingProvider);
    const mappingXml = fixture.buildResponse({
      ...responseOptions(s, mappingProvider, {
        email: newEmail,
        inResponseTo: mappingRedirect.authnRequestId,
        signAssertion: true,
        signResponse: false,
      }),
      attributes: { mail: newEmail, displayName: "SAML Mapped User" },
    });
    const mappingAcs = await acsPost(
      s.b,
      mappingProvider,
      mappingXml,
      mappingRedirect.relayState,
    );
    expect(mappingAcs.status, await mappingAcs.clone().text()).toBe(302);
    expect(mappingAcs.headers.get("location")).toBe("/dashboard");
    const mappedUser = await s.db.query(
      'SELECT "id", "name", "email", "emailVerified" FROM "user" WHERE "email" = $1',
      [newEmail],
    );
    expect(mappedUser.rows).toHaveLength(1);
    expect(mappedUser.rows[0].name).toBe("SAML Mapped User");
    expect(mappedUser.rows[0].emailVerified).toBe(false);
    const mappedSession = await getSession(
      s.a,
      cookiesFromResponse(mappingAcs),
    );
    expect(mappedSession?.user.id).toBe(mappedUser.rows[0].id);
  }

  // Valid assertion-signed response.
  const signed = await loginViaSaml(s, s.a, s.b, providerId, owner.email, {
    signAssertion: true,
    signResponse: false,
  });
  expect(signed.response.status).toBe(302);
  expect(signed.response.headers.get("location")).toBe("/dashboard");
  const signedSession = await getSession(s.a, signed.cookie);
  expect(signedSession?.user.id).toBe(owner.id);

  // GET ACS is the post-auth redirect binding (not SAMLResponse processing).
  {
    const unauthenticated = await s.a.request(
      `/sso/saml2/sp/acs/${providerId}?RelayState=${encodeURIComponent("/dashboard")}`,
      { method: "GET", credentials: "omit", redirect: "manual" },
    );
    expect(unauthenticated.status).toBe(302);
    const unauthLoc = errorLocation(unauthenticated);
    expect(unauthLoc.pathname).toBe("/error");
    expect(unauthLoc.searchParams.get("error")).toBe("invalid_request");
    const authenticated = await s.b.request(
      `/sso/saml2/sp/acs/${providerId}?RelayState=${encodeURIComponent("/dashboard")}`,
      {
        method: "GET",
        credentials: "omit",
        redirect: "manual",
        headers: { cookie: signed.cookie },
      },
    );
    expect(authenticated.status).toBe(302);
    expect(authenticated.headers.get("location")).toBe("/dashboard");
  }

  // Expired within the default 5 minute clock skew is accepted.
  {
    const redirect = await startSamlSignIn(s.a, origin, providerId);
    const xml = fixture.buildResponse({
      ...responseOptions(s, providerId, {
        email: owner.email,
        inResponseTo: redirect.authnRequestId,
        signAssertion: true,
        signResponse: false,
      }),
      notOnOrAfter: new Date(Date.now() - 120_000).toISOString(),
    });
    const response = await acsPost(s.b, providerId, xml, redirect.relayState);
    expect(response.status).toBe(302);
    expect(response.headers.get("location")).toBe("/dashboard");
  }

  const expectAcsError = async (
    label: string,
    input: {
      build: (redirect: RedirectInfo) => string;
      relayState?: (redirect: RedirectInfo) => string | undefined;
      expectedError?: string;
      descriptionIncludes?: string;
    },
  ) => {
    const redirect = await startSamlSignIn(s.a, origin, providerId);
    const xml = input.build(redirect);
    const relay =
      input.relayState === undefined
        ? redirect.relayState
        : input.relayState(redirect);
    const response = await acsPost(s.b, providerId, xml, relay);
    expect(response.status, `${label}: ${await response.clone().text()}`).toBe(302);
    const location = errorLocation(response);
    expect(location.searchParams.get("error"), label).toBeTruthy();
    if (input.expectedError !== undefined) {
      expect(location.searchParams.get("error"), label).toBe(input.expectedError);
    }
    if (input.descriptionIncludes !== undefined) {
      expect(
        location.searchParams.get("error_description") ?? "",
        label,
      ).toContain(input.descriptionIncludes);
    }
    expect(cookiesFromResponse(response), label).toBe("");
  };

  // Validation errors use per-request errorCallbackURL and clear RelayState cookie.
  {
    const redirect = await startSamlSignIn(
      s.a,
      origin,
      providerId,
      "/dashboard",
      "/custom-error?error=stale&keep=1",
    );
    const xml = fixture.buildResponse({
      ...responseOptions(s, providerId, {
        email: owner.email,
        inResponseTo: redirect.authnRequestId,
        signAssertion: true,
        signResponse: false,
      }),
      notOnOrAfter: new Date(Date.now() - 600_000).toISOString(),
    });
    const response = await acsPost(s.b, providerId, xml, redirect.relayState);
    expect(response.status).toBe(302);
    const loc = errorLocation(response);
    expect(loc.pathname).toBe("/custom-error");
    expect(loc.searchParams.getAll("error")).toEqual(["saml_error"]);
    expect(loc.searchParams.get("error_description")).toContain(
      "Invalid SAML response",
    );
    expect(loc.searchParams.get("keep")).toBe("1");
    expect(
      response.headers
        .getSetCookie()
        .some((cookie) => cookie.includes("relay_state=;")),
    ).toBe(true);
    expect(cookiesFromResponse(response)).toBe("");
  }

  // Unsigned response.
  await expectAcsError("unsigned", {
    build: (redirect) =>
      fixture.buildResponse({
        ...responseOptions(s, providerId, {
          email: owner.email,
          inResponseTo: redirect.authnRequestId,
        }),
        includeSignature: false,
      }),
  });

  // Untrusted certificate.
  const untrusted = await getUntrustedFixture();
  await expectAcsError("untrusted cert", {
    build: (redirect) =>
      untrusted.buildResponse({
        providerId,
        origin,
        basePath,
        idpEntityId: fixture.idpEntityId,
        spEntityId: fixture.spEntityId,
        email: owner.email,
        nameId: owner.email,
        inResponseTo: redirect.authnRequestId,
        signAssertion: true,
        signResponse: false,
      }),
  });

  // Bad RelayState.
  await expectAcsError("bad relay state", {
    build: (redirect) =>
      fixture.buildResponse(
        responseOptions(s, providerId, {
          email: owner.email,
          inResponseTo: redirect.authnRequestId,
          signAssertion: true,
          signResponse: false,
        }),
      ),
    relayState: () => "not-a-valid-relay-state",
    expectedError: "invalid_state",
    descriptionIncludes: "invalid_or_expired_relay_state",
  });

  // Expired beyond clock skew.
  await expectAcsError("expired", {
    build: (redirect) =>
      fixture.buildResponse({
        ...responseOptions(s, providerId, {
          email: owner.email,
          inResponseTo: redirect.authnRequestId,
          signAssertion: true,
          signResponse: false,
        }),
        notOnOrAfter: new Date(Date.now() - 600_000).toISOString(),
      }),
    expectedError: "saml_error",
    descriptionIncludes: "Invalid SAML response",
  });

  // Future NotBefore beyond clock skew.
  await expectAcsError("not yet valid", {
    build: (redirect) =>
      fixture.buildResponse({
        ...responseOptions(s, providerId, {
          email: owner.email,
          inResponseTo: redirect.authnRequestId,
          signAssertion: true,
          signResponse: false,
        }),
        notBefore: new Date(Date.now() + 600_000).toISOString(),
      }),
    expectedError: "saml_error",
    descriptionIncludes: "Invalid SAML response",
  });

  // Destination mismatch.
  await expectAcsError("destination mismatch", {
    build: (redirect) =>
      fixture.buildResponse({
        ...responseOptions(s, providerId, {
          email: owner.email,
          inResponseTo: redirect.authnRequestId,
          signAssertion: true,
          signResponse: false,
        }),
        destination: "https://other.example.test/acs",
        recipient: fixture.acsUrl(origin, basePath, providerId),
      }),
    expectedError: "invalid_saml_response",
    descriptionIncludes: "Destination",
  });

  // Audience mismatch.
  await expectAcsError("audience mismatch", {
    build: (redirect) =>
      fixture.buildResponse({
        ...responseOptions(s, providerId, {
          email: owner.email,
          inResponseTo: redirect.authnRequestId,
          signAssertion: true,
          signResponse: false,
        }),
        audience: "https://other.example.test/metadata",
      }),
    expectedError: "invalid_saml_response",
    descriptionIncludes: "audience",
  });

  // Recipient mismatch.
  await expectAcsError("recipient mismatch", {
    build: (redirect) =>
      fixture.buildResponse({
        ...responseOptions(s, providerId, {
          email: owner.email,
          inResponseTo: redirect.authnRequestId,
          signAssertion: true,
          signResponse: false,
        }),
        recipient: "https://other.example.test/acs",
      }),
    expectedError: "invalid_saml_response",
    descriptionIncludes: "Recipient",
  });

  // Missing audience restriction.
  await expectAcsError("missing audience", {
    build: (redirect) =>
      fixture.buildResponse({
        ...responseOptions(s, providerId, {
          email: owner.email,
          inResponseTo: redirect.authnRequestId,
          signAssertion: true,
          signResponse: false,
        }),
        includeAudience: false,
      }),
    expectedError: "invalid_saml_response",
    descriptionIncludes: "AudienceRestriction",
  });

  // Issuer mismatch.
  await expectAcsError("issuer mismatch", {
    build: (redirect) =>
      fixture.buildResponse({
        ...responseOptions(s, providerId, {
          email: owner.email,
          inResponseTo: redirect.authnRequestId,
          signAssertion: true,
          signResponse: false,
        }),
        issuer: "https://evil.example.test/metadata",
      }),
  });

  // InResponseTo mismatch.
  await expectAcsError("in response to mismatch", {
    build: () =>
      fixture.buildResponse(
        responseOptions(s, providerId, {
          email: owner.email,
          inResponseTo: "_unknown_request_id",
          signAssertion: true,
          signResponse: false,
        }),
      ),
    expectedError: "invalid_saml_response",
    descriptionIncludes: "Unknown or expired request ID",
  });

  // IdP-initiated response rejected by default.
  await expectAcsError("idp initiated rejected", {
    build: () =>
      fixture.buildResponse(
        responseOptions(s, providerId, {
          email: owner.email,
          signAssertion: true,
          signResponse: false,
        }),
      ),
    relayState: () => undefined,
    expectedError: "unsolicited_response",
    descriptionIncludes: "IdP-initiated SSO not allowed",
  });

  // Multiple assertions / XSW injection.
  await expectAcsError("multiple assertions", {
    build: (redirect) =>
      fixture.buildResponse({
        ...responseOptions(s, providerId, {
          email: owner.email,
          inResponseTo: redirect.authnRequestId,
          signAssertion: true,
          signResponse: false,
        }),
        extraAssertions:
          '<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_injected"><saml:Issuer>https://idp.example.test/metadata</saml:Issuer></saml:Assertion>',
      }),
    expectedError: "saml_multiple_assertions",
  });

  // Duplicate IDs rejected.
  await expectAcsError("duplicate ids", {
    build: (redirect) => {
      const base = fixture.buildResponse({
        ...responseOptions(s, providerId, {
          email: owner.email,
          inResponseTo: redirect.authnRequestId,
          signAssertion: false,
          signResponse: false,
        }),
        responseId: "_dup_id",
        assertionId: "_assert_dup",
      });
      const duplicated = base.replace(
        "<saml:Subject>",
        '<saml:Subject ID="_dup_id">',
      );
      return fixture.signXml(duplicated, { assertion: false });
    },
  });

  // Missing bearer SubjectConfirmationData.
  await expectAcsError("missing bearer", {
    build: (redirect) =>
      fixture.buildResponse({
        ...responseOptions(s, providerId, {
          email: owner.email,
          inResponseTo: redirect.authnRequestId,
          signAssertion: true,
          signResponse: false,
        }),
        includeRecipient: false,
      }),
    expectedError: "invalid_saml_response",
    descriptionIncludes: "Recipient",
  });
});

it(
  "saml strict signed assertions clock skew algorithms and encrypted assertions",
  { timeout: 900_000 },
  async () => {
    await runPair(samlProfile, async (s) => {
      const origin = s.profile.origin;
      const providerId = `saml-strict-${randomBytes(4).toString("hex")}`;
      const encryptedProviderId = `saml-enc-${randomBytes(4).toString("hex")}`;
      const owner = await signUp(s.a, origin, "saml-strict-owner");
      const register = await registerSamlProvider(s.a, origin, owner.cookie, providerId, {
        wantAssertionsSigned: true,
      });
      expect(register.status, await register.clone().text()).toBe(200);
      await seedLinkedAccount(s, providerId, owner);
      const encryptedRegister = await registerSamlProvider(
        s.a,
        origin,
        owner.cookie,
        encryptedProviderId,
        {
          wantAssertionsSigned: true,
          idpMetadata: { isAssertionEncrypted: true },
          spMetadata: { encPrivateKey: fixture.idpKey },
        },
      );
      expect(encryptedRegister.status, await encryptedRegister.clone().text()).toBe(200);
      await seedLinkedAccount(s, encryptedProviderId, owner);

      // Response-only signature rejected under strict assertion signing.
      {
        const redirect = await startSamlSignIn(s.a, origin, providerId);
        const xml = fixture.buildResponse(
          responseOptions(s, providerId, {
            email: owner.email,
            inResponseTo: redirect.authnRequestId,
            signAssertion: false,
            signResponse: true,
          }),
        );
        const response = await acsPost(s.b, providerId, xml, redirect.relayState);
        expect(response.status).toBe(302);
        const loc = errorLocation(response);
        expect(loc.searchParams.get("error")).toBe("invalid_saml_response");
        expect(loc.searchParams.get("error_description") ?? "").toContain(
          "assertion signature is required",
        );
      }

      // Valid response + bogus assertion signature rejected.
      {
        const redirect = await startSamlSignIn(s.a, origin, providerId);
        const unsigned = fixture.buildResponse({
          ...responseOptions(s, providerId, {
            email: owner.email,
            inResponseTo: redirect.authnRequestId,
          }),
          includeSignature: false,
        });
        const withBogus = unsigned.replace(
          /(<saml:Assertion\b[^>]*>)/,
          '$1<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#" />',
        );
        const signedResponse = fixture.signXml(withBogus, {
          assertion: false,
        });
        const response = await acsPost(
          s.b,
          providerId,
          signedResponse,
          redirect.relayState,
        );
        expect(response.status).toBe(302);
        expect(errorLocation(response).searchParams.get("error")).toBe(
          "invalid_saml_response",
        );
      }

      // Valid assertion signature with unsigned response accepted.
      {
        const login = await loginViaSaml(s, s.a, s.b, providerId, owner.email, {
          signAssertion: true,
          signResponse: false,
        });
        expect(login.response.status).toBe(302);
        expect(login.response.headers.get("location")).toBe("/dashboard");
        expect((await getSession(s.a, login.cookie))?.user.id).toBe(owner.id);
      }

      // Both signatures valid accepted.
      {
        const login = await loginViaSaml(s, s.a, s.b, providerId, owner.email, {
          signAssertion: true,
          signResponse: true,
        });
        expect(login.response.status).toBe(302);
        expect(login.response.headers.get("location")).toBe("/dashboard");
      }

      // Encrypted signed assertion accepted.
      {
        const redirect = await startSamlSignIn(s.a, origin, encryptedProviderId);
        const assertionSigned = fixture.buildResponse({
          ...responseOptions(s, encryptedProviderId, {
            email: owner.email,
            inResponseTo: redirect.authnRequestId,
            signAssertion: true,
            signResponse: false,
          }),
        });
        const encryptedXml = await fixture.encryptResponse(
          assertionSigned,
          fixture.idpMetadataXml,
        );
        const response = await acsPost(
          s.b,
          encryptedProviderId,
          encryptedXml,
          redirect.relayState,
        );
        expect(response.status, await response.clone().text()).toBe(302);
        expect(response.headers.get("location")).toBe("/dashboard");
        expect((await getSession(s.a, cookiesFromResponse(response)))?.user.id).toBe(
          owner.id,
        );
      }

      // Encrypted unsigned assertion protected only by response signature rejected.
      {
        const redirect = await startSamlSignIn(s.a, origin, encryptedProviderId);
        const unsigned = fixture.buildResponse({
          ...responseOptions(s, encryptedProviderId, {
            email: owner.email,
            inResponseTo: redirect.authnRequestId,
          }),
          includeSignature: false,
        });
        const encryptedXml = await fixture.encryptResponse(
          unsigned,
          fixture.idpMetadataXml,
        );
        const responseSigned = fixture.signXml(encryptedXml, {
          assertion: false,
        });
        const response = await acsPost(
          s.b,
          encryptedProviderId,
          responseSigned,
          redirect.relayState,
        );
        expect(response.status).toBe(302);
        expect(errorLocation(response).searchParams.get("error")).toBe(
          "invalid_saml_response",
        );
      }

      // Encrypted assertion with wrong encryption key fails closed.
      {
        const redirect = await startSamlSignIn(s.a, origin, encryptedProviderId);
        const assertionSigned = fixture.buildResponse({
          ...responseOptions(s, encryptedProviderId, {
            email: owner.email,
            inResponseTo: redirect.authnRequestId,
            signAssertion: true,
            signResponse: false,
          }),
        });
        const encryptedXml = await fixture.encryptResponse(
          assertionSigned,
          fixture.idpMetadataXml,
        );
        const corrupted = encryptedXml.replace(
          /(<xenc:CipherValue>)([A-Za-z0-9+/=]+)(<\/xenc:CipherValue>)/,
          (_match, start: string, value: string, end: string) =>
            `${start}${value.slice(0, 8)}${value.slice(8, 12) === "AAAA" ? "BBBB" : "AAAA"}${value.slice(12)}${end}`,
        );
        const response = await acsPost(
          s.b,
          encryptedProviderId,
          corrupted,
          redirect.relayState,
        );
        expect(response.status, await response.clone().text()).toBe(302);
        expect(errorLocation(response).searchParams.get("error")).toBeTruthy();
      }
    });

    // Strict clock skew + required timestamps.
    await runPair(samlStrictClockProfile, async (s) => {
      const origin = s.profile.origin;
      const providerId = `saml-clock-${randomBytes(4).toString("hex")}`;
      const owner = await signUp(s.a, origin, "saml-clock-owner");
      const register = await registerSamlProvider(s.a, origin, owner.cookie, providerId);
      expect(register.status, await register.clone().text()).toBe(200);
      await seedLinkedAccount(s, providerId, owner);

      // Missing timestamps rejected when requireTimestamps is true.
      {
        const redirect = await startSamlSignIn(s.a, origin, providerId);
        const xml = fixture.buildResponse({
          ...responseOptions(s, providerId, {
            email: owner.email,
            inResponseTo: redirect.authnRequestId,
            signAssertion: true,
            signResponse: false,
          }),
          omitTimestamps: true,
        });
        const response = await acsPost(s.b, providerId, xml, redirect.relayState);
        expect(response.status).toBe(302);
        const loc = errorLocation(response);
        expect(loc.searchParams.get("error")).toBe("saml_error");
        expect(loc.searchParams.get("error_description") ?? "").toContain(
          "missing required timestamp",
        );
      }
      // Expired beyond 1s skew rejected.
      {
        const redirect = await startSamlSignIn(s.a, origin, providerId);
        const xml = fixture.buildResponse({
          ...responseOptions(s, providerId, {
            email: owner.email,
            inResponseTo: redirect.authnRequestId,
            signAssertion: true,
            signResponse: false,
          }),
          notOnOrAfter: new Date(Date.now() - 120_000).toISOString(),
        });
        const response = await acsPost(s.b, providerId, xml, redirect.relayState);
        expect(response.status).toBe(302);
        expect(errorLocation(response).searchParams.get("error")).toBe(
          "saml_error",
        );
      }
      // Valid window accepted.
      {
        const login = await loginViaSaml(s, s.a, s.b, providerId, owner.email, {
          signAssertion: true,
          signResponse: false,
        });
        expect(login.response.status).toBe(302);
        expect(login.response.headers.get("location")).toBe("/dashboard");
      }
    });

    // Algorithm allow-list and deprecated rejection.
    await runPair(samlAlgorithmsProfile, async (s) => {
      const origin = s.profile.origin;
      const providerId = `saml-alg-${randomBytes(4).toString("hex")}`;
      const owner = await signUp(s.a, origin, "saml-alg-owner");
      const register = await registerSamlProvider(s.a, origin, owner.cookie, providerId, {
        signatureAlgorithm:
          "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
        digestAlgorithm: "http://www.w3.org/2001/04/xmlenc#sha256",
      });
      expect(register.status, await register.clone().text()).toBe(200);
      await seedLinkedAccount(s, providerId, owner);

      // Config validation rejects unknown/deprecated algorithms.
      const badSig = await registerSamlProvider(
        s.a,
        origin,
        owner.cookie,
        `saml-bad-sig-${randomBytes(3).toString("hex")}`,
        {
          signatureAlgorithm: "http://example.test/unknown",
        },
      );
      expect(badSig.status).toBe(400);
      const badDigest = await registerSamlProvider(
        s.a,
        origin,
        owner.cookie,
        `saml-bad-digest-${randomBytes(3).toString("hex")}`,
        {
          digestAlgorithm: "sha1",
        },
      );
      expect(badDigest.status).toBe(400);

      // Signature algorithm not in allow-list rejected.
      {
        const redirect = await startSamlSignIn(s.a, origin, providerId);
        const xml = fixture.buildResponse({
          ...responseOptions(s, providerId, {
            email: owner.email,
            inResponseTo: redirect.authnRequestId,
            signAssertion: true,
            signResponse: false,
          }),
          signatureAlgorithm:
            "http://www.w3.org/2000/09/xmldsig#rsa-sha1",
        });
        const response = await acsPost(s.b, providerId, xml, redirect.relayState);
        expect(response.status).toBe(302);
        if (s.pairing.b === "blood") {
          expect(errorLocation(response).searchParams.get("error")).toBe(
            "saml_algorithm_not_allowed",
          );
        } else {
          expect(response.headers.get("location")).toBe("/dashboard");
        }
      }
      // Allowed RSA-SHA256 accepted.
      {
        const login = await loginViaSaml(s, s.a, s.b, providerId, owner.email, {
          signAssertion: true,
          signResponse: false,
        });
        expect(login.response.status).toBe(302);
        expect(login.response.headers.get("location")).toBe("/dashboard");
      }
    });

    // Deprecated algorithm rejection with no allow-list.
    await runPair(samlProfile, async (s) => {
      const origin = s.profile.origin;
      const providerId = `saml-dep-${randomBytes(4).toString("hex")}`;
      const owner = await signUp(s.a, origin, "saml-dep-owner");
      const register = await registerSamlProvider(s.a, origin, owner.cookie, providerId);
      expect(register.status, await register.clone().text()).toBe(200);
      await seedLinkedAccount(s, providerId, owner);
      const redirect = await startSamlSignIn(s.a, origin, providerId);
      const xml = fixture.buildResponse({
        ...responseOptions(s, providerId, {
          email: owner.email,
          inResponseTo: redirect.authnRequestId,
          signAssertion: true,
          signResponse: false,
        }),
        signatureAlgorithm: "http://www.w3.org/2000/09/xmldsig#rsa-sha1",
      });
      const response = await acsPost(s.b, providerId, xml, redirect.relayState);
      expect(response.status).toBe(302);
      // Default onDeprecated is warn, so deprecated RSA-SHA1 is accepted.
      expect(response.headers.get("location")).toBe("/dashboard");
    });
  },
);

it(
  "saml idp initiated replay and SLO",
  { timeout: 900_000 },
  async () => {
    await runPair(samlIdpInitiatedProfile, async (s) => {
      const origin = s.profile.origin;
      const providerId = `saml-idp-${randomBytes(4).toString("hex")}`;
      const owner = await signUp(s.a, origin, "saml-idp-owner");
      const register = await registerSamlProvider(s.a, origin, owner.cookie, providerId, {
        callbackUrl: "/idp-done",
        idpInitiatedCallbackUrl: "/idp-fallback",
      });
      expect(register.status, await register.clone().text()).toBe(200);
      await seedLinkedAccount(s, providerId, owner);

      const assertionId = `_assert_idp_${randomBytes(8).toString("hex")}`;
      const xml = fixture.buildResponse(
        responseOptions(s, providerId, {
          email: owner.email,
          assertionId,
          signAssertion: true,
          signResponse: false,
        }),
      );
      const response = await acsPost(s.b, providerId, xml);
      expect(response.status, await response.clone().text()).toBe(302);
      expect(response.headers.get("location")).toBe("/idp-fallback");
      const cookie = cookiesFromResponse(response);
      expect(cookie.length).toBeGreaterThan(0);
      expect((await getSession(s.a, cookie))?.user.id).toBe(owner.id);

      // Replay of the same assertion is rejected atomically.
      const replay = await acsPost(s.a, providerId, xml);
      expect(replay.status).toBe(302);
      const replayLoc = errorLocation(replay);
      expect(replayLoc.searchParams.get("error")).toBe("replay_detected");
      expect(replayLoc.searchParams.get("error_description") ?? "").toContain(
        "already been used",
      );
      expect(cookiesFromResponse(replay)).toBe("");

      // Malformed RelayState is rejected even for IdP-initiated flows.
      const fresh = fixture.buildResponse(
        responseOptions(s, providerId, {
          email: owner.email,
          assertionId: `_assert_idp2_${randomBytes(8).toString("hex")}`,
          signAssertion: true,
          signResponse: false,
        }),
      );
      const badRelay = await acsPost(s.b, providerId, fresh, "bad-relay-state");
      expect(badRelay.status).toBe(302);
      const badLoc = errorLocation(badRelay);
      expect(badLoc.searchParams.get("error")).toBe("invalid_state");
      expect(badLoc.searchParams.get("error_description")).toBe(
        "invalid_or_expired_relay_state",
      );
    });

    await runPair(samlProfile, async (s) => {
      const origin = s.profile.origin;
      const providerId = `saml-slo-${randomBytes(4).toString("hex")}`;
      const owner = await signUp(s.a, origin, "saml-slo-owner");
      const register = await registerSamlProvider(s.a, origin, owner.cookie, providerId);
      expect(register.status, await register.clone().text()).toBe(200);
      await seedLinkedAccount(s, providerId, owner);

      // SP-initiated SLO.
      const first = await loginViaSaml(s, s.a, s.b, providerId, owner.email, {
        signAssertion: true,
        signResponse: false,
        sessionIndex: "_slo_session_1",
      });
      expect(first.response.status).toBe(302);
      expect(first.cookie.length).toBeGreaterThan(0);
      const bloodSide =
        s.pairing.a === "blood" ? s.a : s.pairing.b === "blood" ? s.b : null;
      const sloInitiator = bloodSide ?? s.a;
      const initiate = await postJson(
        sloInitiator,
        origin,
        `/sso/saml2/logout/${providerId}`,
        { callbackURL: "/after-sp-logout" },
        { cookie: first.cookie },
      );
      expect(initiate.status, await initiate.clone().text()).toBe(302);
      const initiateLoc = initiate.headers.get("location") ?? "";
      expect(initiateLoc).toContain("https://idp.example.test/slo");
      expect(initiateLoc).toContain("SAMLRequest=");
      if (bloodSide !== null) {
        expect(new URL(initiateLoc).searchParams.get("RelayState")).toBe(
          "/after-sp-logout",
        );
      }
      expect(await getSession(s.a, first.cookie)).toBeNull();
      expect(
        initiate.headers.getSetCookie().some((c) => c.includes("session_token=;")),
      ).toBe(true);

      // IdP-initiated LogoutRequest (redirect binding) revokes the session and
      // returns a LogoutResponse.
      const second = await loginViaSaml(s, s.a, s.b, providerId, owner.email, {
        signAssertion: true,
        signResponse: false,
        sessionIndex: "_slo_session_2",
      });
      expect(second.response.status).toBe(302);
      const logoutRequestXml = fixture.buildLogoutRequest({
        destination: `${origin}${s.profile.basePath}/sso/saml2/sp/slo/${providerId}`,
        idpEntityId: fixture.idpEntityId,
        nameId: owner.email,
        sessionIndex: "_slo_session_2",
      });
      const encodedRequest = redirectSamlMessage(logoutRequestXml);
      const slo = await s.a.request(
        `/sso/saml2/sp/slo/${providerId}?SAMLRequest=${encodeURIComponent(encodedRequest)}&RelayState=${encodeURIComponent("/after-logout")}`,
        { method: "GET", credentials: "omit", redirect: "manual" },
      );
      expect(slo.status, await slo.clone().text()).toBe(302);
      const sloLoc = slo.headers.get("location") ?? "";
      expect(sloLoc).toContain("https://idp.example.test/slo");
      expect(sloLoc).toContain("SAMLResponse=");
      expect(await getSession(s.a, second.cookie)).toBeNull();

      // POST binding LogoutRequest returns an HTML form.
      const third = await loginViaSaml(s, s.a, s.b, providerId, owner.email, {
        signAssertion: true,
        signResponse: false,
        sessionIndex: "_slo_session_3",
      });
      const postRequestXml = fixture.buildLogoutRequest({
        destination: `${origin}${s.profile.basePath}/sso/saml2/sp/slo/${providerId}`,
        idpEntityId: fixture.idpEntityId,
        nameId: owner.email,
        sessionIndex: "_slo_session_3",
      });
      const sloPost = await s.b.request(`/sso/saml2/sp/slo/${providerId}`, {
        method: "POST",
        credentials: "omit",
        redirect: "manual",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: samlPostBody({
          SAMLRequest: Buffer.from(postRequestXml, "utf8").toString("base64"),
          RelayState: "/after-post-logout",
        }),
      });
      expect(sloPost.status, await sloPost.clone().text()).toBe(200);
      expect(sloPost.headers.get("content-type") ?? "").toContain("text/html");
      const html = await sloPost.text();
      expect(html).toContain('method="POST"');
      expect(html).toContain("https://idp.example.test/slo");
      expect(html).toContain("SAMLResponse");
      expect(html).toContain("RelayState");
      expect(await getSession(s.a, third.cookie)).toBeNull();

      // LogoutResponse (redirect binding) redirects to RelayState and clears cookies.
      const fourth = await loginViaSaml(s, s.a, s.b, providerId, owner.email, {
        signAssertion: true,
        signResponse: false,
      });
      expect(fourth.response.status).toBe(302);
      const logoutResponseXml = fixture.buildLogoutResponse({
        destination: `${origin}${s.profile.basePath}/sso/saml2/sp/slo/${providerId}`,
        idpEntityId: fixture.idpEntityId,
        relayState: "/after-sp-logout",
      });
      const encodedResponse = redirectSamlMessage(logoutResponseXml);
      const sloResponse = await s.b.request(
        `/sso/saml2/sp/slo/${providerId}?SAMLResponse=${encodeURIComponent(encodedResponse)}&RelayState=${encodeURIComponent("/after-sp-logout")}`,
        { method: "GET", credentials: "omit", redirect: "manual" },
      );
      expect(sloResponse.status, await sloResponse.clone().text()).toBe(302);
      expect(sloResponse.headers.get("location")).toBe("/after-sp-logout");
      expect(
        sloResponse.headers.getSetCookie().some((c) => c.includes("session_token=;")),
      ).toBe(true);
      // LogoutResponse failure status rejected.
      const failedResponseXml = fixture.buildLogoutResponse({
        destination: `${origin}${s.profile.basePath}/sso/saml2/sp/slo/${providerId}`,
        idpEntityId: fixture.idpEntityId,
        statusCode: "urn:oasis:names:tc:SAML:2.0:status:Responder",
      });
      const failedResponse = await s.a.request(
        `/sso/saml2/sp/slo/${providerId}?SAMLResponse=${encodeURIComponent(redirectSamlMessage(failedResponseXml))}`,
        { method: "GET", credentials: "omit", redirect: "manual" },
      );
      expect(failedResponse.status).toBe(400);
      const failedBody = (await failedResponse.json()) as {
        message: string;
        code: string;
      };
      expect(failedBody.message).toContain("Invalid LogoutResponse");
      expect(failedBody.code).toBe("INVALID_LOGOUT_RESPONSE");
      // Missing Status and mismatched Issuer are rejected as invalid LogoutResponse.
      const missingStatusXml = `<samlp:LogoutResponse xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_lr_missing_status" Version="2.0" IssueInstant="${new Date().toISOString()}" Destination="${origin}${s.profile.basePath}/sso/saml2/sp/slo/${providerId}"><saml:Issuer>${fixture.idpEntityId}</saml:Issuer></samlp:LogoutResponse>`;
      const missingStatus = await s.a.request(
        `/sso/saml2/sp/slo/${providerId}?SAMLResponse=${encodeURIComponent(redirectSamlMessage(missingStatusXml))}`,
        { method: "GET", credentials: "omit", redirect: "manual" },
      );
      expect(missingStatus.status).toBe(400);
      expect(await missingStatus.json()).toMatchObject({
        code: "INVALID_LOGOUT_RESPONSE",
        message: "Invalid LogoutResponse",
      });
      const badIssuerXml = fixture.buildLogoutResponse({
        destination: `${origin}${s.profile.basePath}/sso/saml2/sp/slo/${providerId}`,
        idpEntityId: "https://evil.example.test/metadata",
      });
      const badIssuer = await s.a.request(
        `/sso/saml2/sp/slo/${providerId}?SAMLResponse=${encodeURIComponent(redirectSamlMessage(badIssuerXml))}`,
        { method: "GET", credentials: "omit", redirect: "manual" },
      );
      expect(badIssuer.status).toBe(400);
      expect(await badIssuer.json()).toMatchObject({
        code: "INVALID_LOGOUT_RESPONSE",
        message: "Invalid LogoutResponse",
      });
      const badRequest = await s.a.request(
        `/sso/saml2/sp/slo/${providerId}?SAMLRequest=${encodeURIComponent("!!!not-base64!!!")}`,
        { method: "GET", credentials: "omit", redirect: "manual" },
      );
      expect(badRequest.status).toBe(400);
      expect(await badRequest.json()).toMatchObject({
        code: "INVALID_LOGOUT_REQUEST",
        message: "Invalid LogoutRequest",
      });
      // IdP metadata without SingleLogoutService rejects SP-initiated SLO.
      const noSloIdpProvider = `saml-idp-noslo-${randomBytes(4).toString("hex")}`;
      const noSloIdpRegister = await registerSamlProvider(
        s.a,
        origin,
        owner.cookie,
        noSloIdpProvider,
        { omitSlo: true },
      );
      expect(noSloIdpRegister.status, await noSloIdpRegister.clone().text()).toBe(200);
      const noSloIdpUser = await signUp(s.a, origin, "saml-idp-noslo-user");
      const noSloInitiate = await postJson(
        s.a,
        origin,
        `/sso/saml2/logout/${noSloIdpProvider}`,
        { callbackURL: "/x" },
        { cookie: noSloIdpUser.cookie },
      );
      expect(noSloInitiate.status).toBe(400);
      expect(await noSloInitiate.json()).toMatchObject({
        code: "IDP_SLO_NOT_SUPPORTED",
        message: "IdP does not support Single Logout Service",
      });

    });

    // Signed redirect LogoutRequest/LogoutResponse bindings.
    await runPair(samlSignedSloProfile, async (sp) => {
      const bloodSide =
        sp.pairing.a === "blood" ? sp.a : sp.pairing.b === "blood" ? sp.b : null;
      if (bloodSide === null) {
        // Pinned upstream route does not pass octetString to samlify, so signed
        // redirect SLO is verified on Blood hosts only.
        return;
      }
      const peerSide = bloodSide === sp.a ? sp.b : sp.a;
      const origin = sp.profile.origin;
      const providerId = `saml-signed-slo-${randomBytes(4).toString("hex")}`;
      const owner = await signUp(bloodSide, origin, "saml-signed-slo");
      const reg = await registerSamlProvider(bloodSide, origin, owner.cookie, providerId);
      expect(reg.status, await reg.clone().text()).toBe(200);
      await seedLinkedAccount(sp, providerId, owner);
      const login = await loginViaSaml(
        sp,
        bloodSide,
        peerSide,
        providerId,
        owner.email,
        { signAssertion: true, signResponse: false },
      );
      expect(login.response.status).toBe(302);
      const sloPath = `/sso/saml2/sp/slo/${providerId}`;
      const sloUrl = `${origin}${sp.profile.basePath}${sloPath}`;
      const logoutRequestXml = fixture.buildLogoutRequest({
        destination: sloUrl,
        idpEntityId: fixture.idpEntityId,
        nameId: owner.email,
        sessionIndex: login.sessionIndex,
      });
      const requestUrl = new URL(sloUrl);
      requestUrl.searchParams.set("SAMLRequest", redirectSamlMessage(logoutRequestXml));
      requestUrl.searchParams.set("RelayState", "/signed-out");
      const unsignedRequest = await bloodSide.request(
        `${sloPath}${requestUrl.search}`,
        { method: "GET", credentials: "omit", redirect: "manual" },
      );
      expect(unsignedRequest.status, await unsignedRequest.clone().text()).toBe(400);
      expect(await unsignedRequest.json()).toMatchObject({
        code: "INVALID_LOGOUT_REQUEST",
      });
      const signedRequestUrl = new URL(
        fixture.signRedirect(requestUrl.toString(), fixture.idpKey),
      );
      const signedRequest = await bloodSide.request(
        `${sloPath}${signedRequestUrl.search}`,
        { method: "GET", credentials: "omit", redirect: "manual" },
      );
      expect(signedRequest.status, await signedRequest.clone().text()).toBe(302);
      expect(await getSession(bloodSide, login.cookie)).toBeNull();

      const logoutResponseXml = fixture.buildLogoutResponse({
        destination: sloUrl,
        idpEntityId: fixture.idpEntityId,
        relayState: "/signed-out",
      });
      const responseUrl = new URL(sloUrl);
      responseUrl.searchParams.set(
        "SAMLResponse",
        redirectSamlMessage(logoutResponseXml),
      );
      responseUrl.searchParams.set("RelayState", "/signed-out");
      const unsignedResponse = await bloodSide.request(
        `${sloPath}${responseUrl.search}`,
        { method: "GET", credentials: "omit", redirect: "manual" },
      );
      expect(unsignedResponse.status, await unsignedResponse.clone().text()).toBe(400);
      expect(await unsignedResponse.json()).toMatchObject({
        code: "INVALID_LOGOUT_RESPONSE",
      });
      const signedResponseUrl = new URL(
        fixture.signRedirect(responseUrl.toString(), fixture.idpKey),
      );
      const signedResponse = await bloodSide.request(
        `${sloPath}${signedResponseUrl.search}`,
        { method: "GET", credentials: "omit", redirect: "manual" },
      );
      expect(signedResponse.status, await signedResponse.clone().text()).toBe(302);
      expect(signedResponse.headers.get("location")).toBe("/signed-out");
    });

    // SLO disabled profile behavior.
    // SLO disabled profile behavior.
    const disabledRegister = await runPair(samlNoSloProfile, async (sp) => {
      const noSloOrigin = sp.profile.origin;
      const noSloProvider = `saml-noslo-${randomBytes(4).toString("hex")}`;
      const noSloOwner = await signUp(sp.a, noSloOrigin, "saml-noslo-owner");
      const reg = await registerSamlProvider(
        sp.a,
        noSloOrigin,
        noSloOwner.cookie,
        noSloProvider,
      );
      expect(reg.status, await reg.clone().text()).toBe(200);
      const metadataRes = await sp.a.request(
        `/sso/saml2/sp/metadata?providerId=${encodeURIComponent(noSloProvider)}`,
        { method: "GET", credentials: "omit" },
      );
      expect(metadataRes.status).toBe(200);
      expect(await metadataRes.text()).not.toContain("SingleLogoutService");
      const sloDisabled = await sp.a.request(
        `/sso/saml2/sp/slo/${noSloProvider}?SAMLRequest=${encodeURIComponent(redirectSamlMessage("<LogoutRequest/>"))}`,
        { method: "GET", credentials: "omit", redirect: "manual" },
      );
      expect(sloDisabled.status).toBe(400);
      expect(await sloDisabled.json()).toMatchObject({
        code: "SINGLE_LOGOUT_NOT_ENABLED",
        message: "Single Logout is not enabled",
      });
      const initiateDisabled = await postJson(
        sp.a,
        noSloOrigin,
        `/sso/saml2/logout/${noSloProvider}`,
        { callbackURL: "/x" },
        { cookie: noSloOwner.cookie },
      );
      expect(initiateDisabled.status).toBe(400);
      expect(await initiateDisabled.json()).toMatchObject({
        code: "SINGLE_LOGOUT_NOT_ENABLED",
        message: "Single Logout is not enabled",
      });
    });
    void disabledRegister;
  },
);

it(
  "saml schema profiles disabled sibling config validation and facades",
  { timeout: 900_000 },
  async () => {
    expect(() => parseSsoConfig({ saml: { unknown: true } })).toThrow(TypeError);
    expect(() =>
      parseSsoConfig({ saml: { algorithms: { onDeprecated: "bad" } } }),
    ).toThrow(TypeError);
    expect(() => parseSsoConfig({ saml: { clockSkew: -1 } })).toThrow(TypeError);
    expect(() =>
      parseSsoConfig({ saml: { idpInitiatedCallbackUrl: "javascript:alert(1)" } }),
    ).toThrow(TypeError);
    expect(() =>
      parseSsoConfig({
        saml: {
          enableSingleLogout: true,
          allowIdpInitiated: true,
          enableInResponseToValidation: false,
          requestTTL: 1000,
          logoutRequestTTL: 2000,
          clockSkew: 5000,
          requireTimestamps: true,
          maxResponseSize: 4096,
          maxMetadataSize: 2048,
          wantLogoutRequestSigned: true,
          wantLogoutResponseSigned: true,
          idpInitiatedCallbackUrl: "/idp",
          algorithms: {
            onDeprecated: "reject",
            allowedSignatureAlgorithms: ["sha256"],
            allowedDigestAlgorithms: ["sha256"],
          },
        },
      }),
    ).not.toThrow();

    const schemaTool = await ensureSchemaTool();

    await runPair(samlDisabledProfile, async (s) => {
      for (const [method, path] of [
        ["GET", "/sso/saml2/sp/metadata?providerId=x"],
        ["GET", "/sso/saml2/sp/acs/x"],
        ["POST", "/sso/saml2/sp/acs/x"],
        ["GET", "/sso/saml2/sp/slo/x"],
        ["POST", "/sso/saml2/sp/slo/x"],
        ["POST", "/sso/saml2/logout/x"],
      ] as const) {
        const response = await s.a.request(path, {
          method,
          credentials: "omit",
          ...(method === "POST"
            ? {
                headers: { "content-type": "application/x-www-form-urlencoded" },
                body: "SAMLResponse=x",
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
        for (const op of [
          "spMetadata",
          "acsEndpoint",
          "acsEndpointPost",
          "sloEndpoint",
          "sloEndpointPost",
          "initiateSLO",
        ]) {
          expect(summary.operations.some((entry) => entry.id === op), op).toBe(
            false,
          );
        }
      }
    });

    for (const [label, profile, table, idColumn, providerColumn] of [
      ["mapped", samlMappedProfile, "app_sso_provider", "id", "provider_key"],
      ["serial", samlSerialProfile, "ssoProvider", "id", "providerId"],
      ["configured", samlConfiguredProfile, "ssoProvider", "id", "providerId"],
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
        const user = await signUp(s.a, origin, `saml-schema-${label}`);
        const providerId = `saml-schema-${label}-${randomBytes(3).toString("hex")}`;
        const register = await registerSamlProvider(
          s.a,
          origin,
          user.cookie,
          providerId,
        );
        expect(register.status, await register.clone().text()).toBe(200);
        const prefix = schemaName === "public" ? "" : `"${schemaName}".`;
        const samlColumn = label === "mapped" ? "saml_config" : "samlConfig";
        const row = await s.db.query(
          `SELECT "${idColumn}" AS id, "${providerColumn}" AS provider, "${samlColumn}" AS saml FROM ${prefix}"${table}" WHERE "${providerColumn}" = $1`,
          [providerId],
        );
        expect(row.rows, label).toHaveLength(1);
        if (label === "mapped") {
          expect(String(row.rows[0].id)).toMatch(
            /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i,
          );
        } else if (label === "serial") {
          expect(Number.isInteger(row.rows[0].id)).toBe(true);
        } else {
          expect(String(row.rows[0].id)).toMatch(/^cfg_/);
        }
        expect(String(row.rows[0].saml)).toContain("idpMetadata");
        const metadata = await s.a.request(
          `/sso/saml2/sp/metadata?providerId=${encodeURIComponent(providerId)}`,
          { method: "GET", credentials: "omit" },
        );
        expect(metadata.status, await metadata.clone().text()).toBe(200);
        const dir = await mkdtemp("/tmp/opencode/saml-schema-");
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
            expect(result.status, `${label} ${command}: ${result.stderr}`).toBe(
              0,
            );
          }
        } finally {
          await rm(dir, { recursive: true, force: true });
        }
      });
    }

    await runPair(samlProfile, async (s) => {
      const origin = s.profile.origin;
      const user = await signUp(s.a, origin, "saml-facade");
      const providerId = `saml-facade-${randomBytes(3).toString("hex")}`;
      const bloodSide =
        s.pairing.a === "blood" ? s.a : s.pairing.b === "blood" ? s.b : null;
      if (bloodSide !== null) {
        const registered = (await bloodSide.direct(
          "sso.facade.registerSSOProvider",
          {
            cookie: user.cookie,
            body: {
              providerId,
              issuer: fixture.spEntityId,
              domain: "example.test",
              samlConfig: samlConfigFor({
                spMetadata: { encPrivateKey: fixture.idpKey },
              }),
            },
          },
        )) as { ok: boolean; value?: { providerId: string; samlConfig?: { entryPoint?: string } } };
        expect(registered.ok, JSON.stringify(registered)).toBe(true);
        expect(registered.value?.providerId).toBe(providerId);
        expect(registered.value?.samlConfig?.entryPoint).toBe(
          "https://idp.example.test/sso",
        );
        expect(JSON.stringify(registered)).not.toContain("BEGIN PRIVATE KEY");
        const fetched = (await bloodSide.direct("sso.facade.getSSOProvider", {
          cookie: user.cookie,
          body: { providerId },
        })) as { ok: boolean; value?: { type: string; samlConfig?: { certificate?: unknown[] } } };
        expect(fetched.ok).toBe(true);
        expect(fetched.value?.type).toBe("saml");
        expect(Array.isArray(fetched.value?.samlConfig?.certificate)).toBe(true);
        const updated = (await bloodSide.direct("sso.facade.updateSSOProvider", {
          cookie: user.cookie,
          body: { providerId, samlConfig: { audience: "my-audience" } },
        })) as { ok: boolean; value?: { samlConfig?: { audience?: string } } };
        expect(updated.ok, JSON.stringify(updated)).toBe(true);
        expect(updated.value?.samlConfig?.audience).toBe("my-audience");
        const metadata = (await bloodSide.direct("sso.direct.spMetadata", {
          query: { providerId },
        })) as { ok: boolean; value?: string; status?: number };
        expect(metadata.ok, JSON.stringify(metadata)).toBe(true);
        expect(String(metadata.value)).toContain("<EntityDescriptor");
        const metadataFacade = (await bloodSide.direct(
          "sso.facade.spMetadata",
          { query: { providerId } },
        )) as { ok: boolean; value?: string };
        expect(metadataFacade.ok, JSON.stringify(metadataFacade)).toBe(true);
        expect(String(metadataFacade.value)).toContain("<EntityDescriptor");
        const acsGetFacade = (await bloodSide.direct(
          "sso.facade.acsEndpoint",
          {
            cookie: user.cookie,
            query: { providerId, RelayState: "/dashboard" },
          },
        )) as { ok: boolean; value?: { status?: number; location?: string; redirect?: boolean } };
        expect(acsGetFacade.ok, JSON.stringify(acsGetFacade)).toBe(true);
        expect(acsGetFacade.value).toMatchObject({
          status: 302,
          location: "/dashboard",
          redirect: true,
        });
        const acsGetUnauthenticated = (await bloodSide.direct(
          "sso.facade.acsEndpoint",
          { query: { providerId } },
        )) as { ok: boolean; value?: { status?: number; location?: string } };
        expect(acsGetUnauthenticated.ok).toBe(true);
        expect(acsGetUnauthenticated.value?.status).toBe(302);
        expect(String(acsGetUnauthenticated.value?.location)).toContain(
          "error=invalid_request",
        );
        const getLogoutResponseXml = fixture.buildLogoutResponse({
          destination: `${origin}${s.profile.basePath}/sso/saml2/sp/slo/${providerId}`,
          idpEntityId: fixture.idpEntityId,
          relayState: "/facade-get-logout",
        });
        const sloGetFacade = (await bloodSide.direct(
          "sso.facade.sloEndpoint",
          {
            query: {
              providerId,
              SAMLResponse: redirectSamlMessage(getLogoutResponseXml),
              RelayState: "/facade-get-logout",
            },
          },
        )) as { ok: boolean; value?: { status?: number; location?: string; redirect?: boolean } };
        expect(sloGetFacade.ok, JSON.stringify(sloGetFacade)).toBe(true);
        expect(sloGetFacade.value).toMatchObject({
          status: 302,
          location: "/facade-get-logout",
          redirect: true,
        });

        // Partial update merge, certificate rotation and identity-boundary guard.
        await seedLinkedAccount(s, providerId, user);
        const otherCert = (await getUntrustedFixture()).idpCert;
        const rotated = (await bloodSide.direct(
          "sso.facade.updateSSOProvider",
          { cookie: user.cookie, body: { providerId, samlConfig: { cert: otherCert } } },
        )) as { ok: boolean; value?: { samlConfig?: { cert?: unknown } } };
        expect(rotated.ok, JSON.stringify(rotated)).toBe(true);
        const restored = (await bloodSide.direct(
          "sso.facade.updateSSOProvider",
          { cookie: user.cookie, body: { providerId, samlConfig: { cert: fixture.idpCert } } },
        )) as { ok: boolean; value?: { samlConfig?: { audience?: string; cert?: unknown } } };
        expect(restored.ok, JSON.stringify(restored)).toBe(true);
        expect(restored.value?.samlConfig?.audience).toBe("my-audience");
        const spKeyRotated = (await bloodSide.direct(
          "sso.facade.updateSSOProvider",
          { cookie: user.cookie, body: { providerId, samlConfig: { spMetadata: { encPrivateKey: fixture.spKey } } } },
        )) as { ok: boolean };
        expect(spKeyRotated.ok, JSON.stringify(spKeyRotated)).toBe(true);
        const storedAfter = await s.db.query(
          'SELECT "samlConfig" AS saml FROM "ssoProvider" WHERE "providerId" = $1',
          [providerId],
        );
        const storedSaml = JSON.parse(String(storedAfter.rows[0]?.saml ?? "{}")) as {
          issuer?: string;
          audience?: string;
          spMetadata?: { entityID?: string };
        };
        expect(storedSaml.issuer).toBe(fixture.spEntityId);
        expect(storedSaml.audience).toBe("my-audience");
        expect(storedSaml.spMetadata?.entityID).toBe(fixture.spEntityId);
        const identityChange = (await bloodSide.direct(
          "sso.facade.updateSSOProvider",
          { cookie: user.cookie, body: { providerId, samlConfig: { audience: "other-audience" } } },
        )) as { ok: boolean; status?: number; code?: string };
        expect(identityChange).toMatchObject({
          ok: false,
          status: 409,
          code: "CONFLICT",
        });

        // Typed SAML ACS, SLO and initiateSLO façades address providerId.
        const acsRedirect = await startSamlSignIn(s.a, origin, providerId);
        const acsXml = fixture.buildResponse({
          ...responseOptions(s, providerId, {
            email: user.email,
            inResponseTo: acsRedirect.authnRequestId,
            signAssertion: true,
            signResponse: false,
          }),
          audience: "my-audience",
        });
        const acsFacade = (await bloodSide.direct(
          "sso.facade.acsEndpointPost",
          {
            body: {
              providerId,
              SAMLResponse: Buffer.from(acsXml, "utf8").toString("base64"),
              RelayState: acsRedirect.relayState,
            },
          },
        )) as { ok: boolean; value?: { status?: number; location?: string; redirect?: boolean } };
        expect(acsFacade.ok, JSON.stringify(acsFacade)).toBe(true);
        expect(acsFacade.value).toMatchObject({
          status: 302,
          location: "/dashboard",
          redirect: true,
        });
        const logoutResponseXml = fixture.buildLogoutResponse({
          destination: `${origin}${s.profile.basePath}/sso/saml2/sp/slo/${providerId}`,
          idpEntityId: fixture.idpEntityId,
          relayState: "/facade-logged-out",
        });
        const sloFacade = (await bloodSide.direct(
          "sso.facade.sloEndpointPost",
          {
            body: {
              providerId,
              SAMLResponse: Buffer.from(logoutResponseXml, "utf8").toString("base64"),
              RelayState: "/facade-logged-out",
            },
          },
        )) as { ok: boolean; value?: { status?: number; location?: string; redirect?: boolean } };
        expect(sloFacade.ok, JSON.stringify(sloFacade)).toBe(true);
        expect(sloFacade.value).toMatchObject({
          status: 302,
          location: "/facade-logged-out",
          redirect: true,
        });
        const sloUser = await signUp(s.a, origin, "saml-facade-slo");
        const initiateFacade = (await bloodSide.direct(
          "sso.facade.initiateSLO",
          {
            cookie: sloUser.cookie,
            body: { providerId, callbackURL: "/facade-sp-logout" },
          },
        )) as { ok: boolean; value?: { status?: number; location?: string; redirect?: boolean } };
        expect(initiateFacade.ok, JSON.stringify(initiateFacade)).toBe(true);
        expect(initiateFacade.value?.redirect).toBe(true);
        expect(initiateFacade.value?.status).toBe(302);
        expect(String(initiateFacade.value?.location)).toContain(
          "https://idp.example.test/slo",
        );
        expect(
          new URL(String(initiateFacade.value?.location)).searchParams.get(
            "RelayState",
          ),
        ).toBe("/facade-sp-logout");

        // Typed error envelopes for SAML façades.
        const missingProviderId = (await bloodSide.direct(
          "sso.facade.acsEndpointPost",
          { body: { SAMLResponse: "x" } },
        )) as { ok: boolean; status?: number; code?: string };
        expect(missingProviderId).toMatchObject({
          ok: false,
          status: 400,
          code: "VALIDATION_ERROR",
        });
        const missingSloProvider = (await bloodSide.direct(
          "sso.facade.sloEndpointPost",
          { body: { providerId: "missing-saml-provider", SAMLResponse: "x" } },
        )) as { ok: boolean; status?: number; code?: string };
        expect(missingSloProvider).toMatchObject({
          ok: false,
          status: 404,
          code: "SAML_PROVIDER_NOT_FOUND",
        });
        const missingAcsQueryProviderId = (await bloodSide.direct(
          "sso.facade.acsEndpoint",
          { query: {} },
        )) as { ok: boolean; status?: number; code?: string };
        expect(missingAcsQueryProviderId).toMatchObject({
          ok: false,
          status: 400,
          code: "VALIDATION_ERROR",
        });
        const missingSloGetProvider = (await bloodSide.direct(
          "sso.facade.sloEndpoint",
          { query: { providerId: "missing-saml-provider", SAMLResponse: "x" } },
        )) as { ok: boolean; status?: number; code?: string };
        expect(missingSloGetProvider).toMatchObject({
          ok: false,
          status: 404,
          code: "SAML_PROVIDER_NOT_FOUND",
        });
        const unauthenticatedInitiate = (await bloodSide.direct(
          "sso.facade.initiateSLO",
          { body: { providerId } },
        )) as { ok: boolean; status?: number; code?: string };
        expect(unauthenticatedInitiate).toMatchObject({
          ok: false,
          status: 401,
        });
        const missingMetadata = (await bloodSide.direct(
          "sso.facade.spMetadata",
          { query: { providerId: "missing-saml-provider" } },
        )) as { ok: boolean; status?: number; code?: string };
        expect(missingMetadata).toMatchObject({
          ok: false,
          status: 404,
          code: "NOT_FOUND",
        });
        const summary = (await bloodSide.direct("registry.inventory", {})) as {
          features: string[];
          operations: Array<{
            id: string;
            method: string;
            path: string;
            visibility: string;
            policy: string;
            input_type: string;
            output_type: string;
            errors: string[];
          }>;
        };
        expect(summary.features).toContain("sso");
        const expectedSamlOps: Record<
          string,
          {
            method: string;
            path: string;
            policy: string;
            input: string;
            output: string;
          }
        > = {
          spMetadata: {
            method: "GET",
            path: "/sso/saml2/sp/metadata",
            policy: "public",
            input: "SsoSpMetadataQuery",
            output: "SsoEmptyOutput",
          },
          acsEndpoint: {
            method: "GET",
            path: "/sso/saml2/sp/acs/:providerId",
            policy: "public",
            input: "SsoAcsQueryInput",
            output: "SsoEmptyOutput",
          },
          acsEndpointPost: {
            method: "POST",
            path: "/sso/saml2/sp/acs/:providerId",
            policy: "public",
            input: "SsoAcsInput",
            output: "SsoEmptyOutput",
          },
          sloEndpoint: {
            method: "GET",
            path: "/sso/saml2/sp/slo/:providerId",
            policy: "public",
            input: "SsoSloQueryInput",
            output: "SsoEmptyOutput",
          },
          sloEndpointPost: {
            method: "POST",
            path: "/sso/saml2/sp/slo/:providerId",
            policy: "public",
            input: "SsoSloInput",
            output: "SsoEmptyOutput",
          },
          initiateSLO: {
            method: "POST",
            path: "/sso/saml2/logout/:providerId",
            policy: "session",
            input: "SsoInitiateSloInput",
            output: "SsoEmptyOutput",
          },
        };
        for (const [id, expected] of Object.entries(expectedSamlOps)) {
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
              "SAML_PROVIDER_NOT_FOUND",
              "SINGLE_LOGOUT_NOT_ENABLED",
              "INVALID_LOGOUT_RESPONSE",
              "INVALID_LOGOUT_REQUEST",
              "IDP_SLO_NOT_SUPPORTED",
              "SAML_ALGORITHM_NOT_ALLOWED",
              "SAML_DEPRECATED_CONFIG_ALGORITHM",
              "SAML_INVALID_ENCODING",
              "SAML_INVALID_XML",
              "SAML_AUDIENCE_MISSING",
              "SAML_AUDIENCE_MISMATCH",
              "SAML_BEARER_CONFIRMATION_MISSING",
              "SAML_RECIPIENT_MISSING",
              "SAML_RECIPIENT_MISMATCH",
              "SAML_DESTINATION_MISMATCH",
              "SAML_ASSERTION_SIGNATURE_REQUIRED",
              "SAML_INVALID_SP_METADATA",
              "SAML_SP_METADATA_ASSERTION_SIGNATURE_MISMATCH",
              "SAML_UNKNOWN_ALGORITHM",
            ]),
          );
        }
        const deleted = (await bloodSide.direct(
          "sso.facade.deleteSSOProvider",
          { cookie: user.cookie, body: { providerId } },
        )) as { ok: boolean };
        expect(deleted.ok).toBe(true);
      } else {
        // Reference auth.api GET façade shapes.
        const register = await registerSamlProvider(
          s.a,
          origin,
          user.cookie,
          providerId,
        );
        expect(register.status, await register.clone().text()).toBe(200);
        const acsRef = await s.a.direct("sso.facade.acsEndpoint", {
          cookie: user.cookie,
          providerId,
          query: { RelayState: "/dashboard" },
        });
        expect(acsRef).toMatchObject({
          ok: true,
          redirect: true,
          location: "/dashboard",
        });
        const getLogoutResponseXml = fixture.buildLogoutResponse({
          destination: `${origin}${s.profile.basePath}/sso/saml2/sp/slo/${providerId}`,
          idpEntityId: fixture.idpEntityId,
          relayState: "/ref-get-logout",
        });
        const sloRef = await s.a.direct("sso.facade.sloEndpoint", {
          providerId,
          query: {
            SAMLResponse: redirectSamlMessage(getLogoutResponseXml),
            RelayState: "/ref-get-logout",
          },
        });
        expect(sloRef).toMatchObject({
          ok: true,
          redirect: true,
          location: "/ref-get-logout",
        });
      }
      const isolated = await s.a.request("/sso.facade.spMetadata", {
        method: "GET",
        credentials: "omit",
      });
      expect(isolated.status).toBe(404);

      // Config/TOML validation and redaction.
      const validProfile = withOrigin(samlProfile, s.profile.origin);
      const samlToml = renderBloodHostConfig(validProfile);
      const marker = "saml-redaction-marker-0123456789";
      const runCheck = async (toml: string) => {
        const dir = await mkdtemp("/tmp/opencode/saml-invalid-");
        const configPath = join(dir, "config.toml");
        await writeFile(configPath, toml, "utf8");
        const env: NodeJS.ProcessEnv = {
          ...process.env,
          BETTER_AUTH_URL: s.profile.origin,
          BETTER_AUTH_SECRET: s.profile.keys.secret,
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
      const insertBefore = (toml: string, prefix: string, line: string) =>
        toml
          .split("\n")
          .map((existing) =>
            existing.startsWith(prefix) ? `${line}\n${existing}` : existing,
          )
          .join("\n");
      const replaceLine = (toml: string, prefix: string, replacement: string) =>
        toml
          .split("\n")
          .map((line) => (line.startsWith(prefix) ? replacement : line))
          .join("\n");
      const invalidConfigs = [
        {
          label: "saml unknown key",
          toml: insertBefore(
            samlToml,
            "saml_enable_single_logout = ",
            `saml_unknown_option = "${marker}"`,
          ),
        },
        {
          label: "saml bad clock skew",
          toml: replaceLine(samlToml, "saml_clock_skew = ", "saml_clock_skew = 3600001"),
        },
        {
          label: "saml bad on deprecated",
          toml: insertBefore(
            samlToml,
            "saml_enable_single_logout = ",
            'saml_algorithms_on_deprecated = "bad"',
          ),
        },
        {
          label: "saml bad callback",
          toml: insertBefore(
            samlToml,
            "saml_enable_single_logout = ",
            'saml_idp_initiated_callback_url = "javascript:alert(1)"',
          ),
        },
        {
          label: "saml empty allow-list entry",
          toml: insertBefore(
            samlToml,
            "saml_enable_single_logout = ",
            `saml_allowed_signature_algorithms = ["${marker}", ""]`,
          ),
        },
        {
          label: "saml bad max size",
          toml: replaceLine(
            samlToml,
            "saml_max_response_size = ",
            "saml_max_response_size = 10",
          ),
        },
      ];
      for (const entry of invalidConfigs) {
        const result = await runCheck(entry.toml);
        expect(result.status, `${entry.label}: ${result.output}`).not.toBe(0);
        expect(result.output).not.toContain(s.profile.keys.secret);
        expect(result.output).not.toContain(marker);
      }
      const validResult = await runCheck(samlToml);
      expect(validResult.status, validResult.output).toBe(0);
      expect(validResult.output).not.toContain(s.profile.keys.secret);
    });

    await runPair(samlTrustEmailProfile, async (sp) => {
      const origin = sp.profile.origin;
      const providerId = `saml-trust-${randomBytes(4).toString("hex")}`;
      const owner = await signUp(sp.a, origin, "saml-trust-owner");
      const reg = await registerSamlProvider(
        sp.a,
        origin,
        owner.cookie,
        providerId,
        {
          mapping: {
            email: "mail",
            name: "displayName",
            emailVerified: "verified",
          },
        },
      );
      expect(reg.status, await reg.clone().text()).toBe(200);
      const email = uniqueEmail("saml-trusted-email");
      const redirect = await startSamlSignIn(sp.a, origin, providerId);
      const xml = fixture.buildResponse({
        ...responseOptions(sp, providerId, {
          email,
          inResponseTo: redirect.authnRequestId,
          signAssertion: true,
          signResponse: false,
        }),
        attributes: {
          mail: email,
          displayName: "SAML Trusted Email",
          verified: "true",
        },
      });
      const response = await acsPost(sp.b, providerId, xml, redirect.relayState);
      expect(response.status, await response.clone().text()).toBe(302);
      const row = await sp.db.query(
        'SELECT "emailVerified" FROM "user" WHERE "email" = $1',
        [email],
      );
      expect(row.rows).toHaveLength(1);
      expect(row.rows[0].emailVerified).toBe(true);
    });

  },
);

it(
  "saml slo delivers oauth backchannel logout",
  { timeout: 900_000 },
  async () => {
    const dir = await mkdtemp("/tmp/opencode/saml-backchannel-");
    const hostname = `saml-bc-${randomBytes(6).toString("hex")}.rp.example.test`;
    const caKey = join(dir, "ca.key");
    const caCert = join(dir, "ca.pem");
    const serverKey = join(dir, "server.key");
    const serverCsr = join(dir, "server.csr");
    const serverCert = join(dir, "server.crt");
    const extFile = join(dir, "ext.cnf");
    await writeFile(extFile, `subjectAltName=DNS:${hostname}\n`, "utf8");
    const openssl = (args: string[], label: string): void => {
      const result = spawnSync("openssl", args, {
        encoding: "utf8",
        timeout: 30_000,
      });
      expect(result.status, `${label}: ${result.stderr}`).toBe(0);
    };
    openssl(
      [
        "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", caKey, "-out", caCert, "-days", "2",
        "-subj", "/CN=SAML Backchannel Test CA",
      ],
      "ca",
    );
    openssl(
      [
        "req", "-newkey", "rsa:2048", "-nodes",
        "-keyout", serverKey, "-out", serverCsr,
        "-subj", `/CN=${hostname}`,
      ],
      "server-csr",
    );
    openssl(
      [
        "x509", "-req", "-in", serverCsr,
        "-CA", caCert, "-CAkey", caKey, "-CAcreateserial",
        "-out", serverCert, "-days", "2", "-extfile", extFile,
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
              // Malformed tokens fail the assertion below.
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
      await runPair(samlBackchannelProfile, async (s) => {
        const origin = s.profile.origin;
        const redirectUri = "https://rp.example.test/callback";
        const backchannelUri = `https://${hostname}:${port}/backchannel`;
        const owner = await signUp(s.a, origin, "saml-backchannel-owner");
        const providerId = `saml-bc-${randomBytes(4).toString("hex")}`;
        const register = await registerSamlProvider(
          s.a,
          origin,
          owner.cookie,
          providerId,
        );
        expect(register.status, await register.clone().text()).toBe(200);
        await seedLinkedAccount(s, providerId, owner);
        const clientResult = (await s.a.direct(
          "oauthProvider.direct.adminCreateOAuthClient",
          {
            cookie: owner.cookie,
            body: {
              redirect_uris: [redirectUri],
              token_endpoint_auth_method: "client_secret_post",
              skip_consent: true,
              enable_end_session: true,
              backchannel_logout_uri: backchannelUri,
              backchannel_logout_session_required: true,
            },
          },
        )) as { ok: boolean; status: number; value?: any; message?: string };
        expect(clientResult, JSON.stringify(clientResult)).toMatchObject({
          ok: true,
          status: 201,
        });
        const client = clientResult.value as {
          client_id: string;
          client_secret: string;
        };
        const currentSessionId = async (
          side: Side,
          cookie: string,
        ): Promise<string | undefined> => {
          const response = await side.request("/get-session", {
            method: "GET",
            credentials: "omit",
            headers: { cookie },
          });
          expect(response.status).toBe(200);
          const body = (await response.json()) as { session?: { id: string } } | null;
          return body?.session?.id;
        };
        const issueTokens = async (cookie: string) => {
          const verifier = randomBytes(32).toString("base64url");
          const code = await authorizeOAuthCode(s, {
            clientId: client.client_id,
            redirectUri,
            cookie,
            verifier,
            scope: "openid offline_access",
            state: `saml-bc-${randomBytes(4).toString("hex")}`,
          });
          const tokenResponse = await postForm(s.a, "/oauth2/token", {
            grant_type: "authorization_code",
            client_id: client.client_id,
            client_secret: client.client_secret,
            code,
            redirect_uri: redirectUri,
            code_verifier: verifier,
          });
          expect(tokenResponse.status, await tokenResponse.clone().text()).toBe(200);
        };

        // SP-initiated SLO must deliver the session-bound OAuth backchannel logout.
        const spLogin = await loginViaSaml(
          s,
          s.a,
          s.b,
          providerId,
          owner.email,
          { signAssertion: true, signResponse: false },
        );
        expect(spLogin.response.status).toBe(302);
        const spSid = await currentSessionId(s.a, spLogin.cookie);
        expect(spSid).toEqual(expect.any(String));
        await issueTokens(spLogin.cookie);
        const spLogout = await postJson(
          s.a,
          origin,
          `/sso/saml2/logout/${providerId}`,
          { callbackURL: "/after-bc" },
          { cookie: spLogin.cookie },
        );
        expect(spLogout.status).toBe(302);
        const spToken = await waitForLogoutToken(
          records,
          client.client_id,
          spSid!,
        );
        const spPayload = jose.decodeJwt(spToken);
        expect(spPayload.sid).toBe(spSid);
        expect(spPayload.events).toEqual({
          "http://schemas.openid.net/event/backchannel-logout": {},
        });

        // IdP-initiated LogoutRequest must also deliver backchannel logout.
        const idpLogin = await loginViaSaml(
          s,
          s.a,
          s.b,
          providerId,
          owner.email,
          { signAssertion: true, signResponse: false },
        );
        expect(idpLogin.response.status).toBe(302);
        const idpSid = await currentSessionId(s.a, idpLogin.cookie);
        expect(idpSid).toEqual(expect.any(String));
        await issueTokens(idpLogin.cookie);
        const logoutRequestXml = fixture.buildLogoutRequest({
          destination: `${origin}${s.profile.basePath}/sso/saml2/sp/slo/${providerId}`,
          idpEntityId: fixture.idpEntityId,
          nameId: owner.email,
          sessionIndex: idpLogin.sessionIndex,
        });
        const idpLogout = await s.a.request(
          `/sso/saml2/sp/slo/${providerId}?SAMLRequest=${encodeURIComponent(redirectSamlMessage(logoutRequestXml))}`,
          { method: "GET", credentials: "omit", redirect: "manual" },
        );
        expect(idpLogout.status).toBe(302);
        const idpToken = await waitForLogoutToken(
          records,
          client.client_id,
          idpSid!,
        );
        expect(jose.decodeJwt(idpToken).sid).toBe(idpSid);
      });
    } finally {
      if (previousTrustRoots === undefined) {
        delete process.env[OAUTH_TOKEN_TRUST_ROOTS_ENV];
      } else {
        process.env[OAUTH_TOKEN_TRUST_ROOTS_ENV] = previousTrustRoots;
      }
      try {
        const currentHosts = readFileSync(hostsPath, "utf8");
        writeFileSync(
          hostsPath,
          currentHosts
            .split("\n")
            .filter((line) => !line.includes(hostname))
            .join("\n"),
          "utf8",
        );
      } catch {
        // Best-effort cleanup.
      }
      await new Promise<void>((resolve) => server.close(() => resolve()));
      await rm(dir, { recursive: true, force: true });
    }
  },
);
