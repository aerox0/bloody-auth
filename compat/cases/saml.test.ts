import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { deflateRawSync } from "node:zlib";
import { expect, it } from "vitest";
import { renderBloodHostConfig } from "../harness/blood.js";
import { createSamlFixture, samlPostBody } from "../harness/saml-fixture.js";
import { runPair, scenario, type Side } from "../harness/pair.js";
import { parseSsoConfig, withOrigin } from "../harness/profile.js";
import { ensureSchemaTool } from "../harness/probes.js";
import {
  samlAlgorithmsProfile,
  samlConfiguredProfile,
  samlDisabledProfile,
  samlIdpInitiatedProfile,
  samlMappedProfile,
  samlNoSloProfile,
  samlProfile,
  samlSerialProfile,
  samlStrictClockProfile,
} from "../profiles/saml.js";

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
  return {
    entryPoint: "https://idp.example.test/sso",
    cert: fixture.idpCert,
    wantAssertionsSigned: options.wantAssertionsSigned ?? false,
    signatureAlgorithm:
      options.signatureAlgorithm ??
      "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
    digestAlgorithm:
      options.digestAlgorithm ??
      "http://www.w3.org/2001/04/xmlenc#sha256",
    idpMetadata: {
      entityID: fixture.idpEntityId,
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
): Promise<RedirectInfo> {
  const response = await postJson(side, origin, "/sign-in/sso", {
    providerId,
    callbackURL,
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
  const replaySessionResponse = await s.b.request("/get-session", {
    method: "GET",
    credentials: "omit",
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
        expect(response.status).toBe(302);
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
      const initiate = await postJson(
        s.a,
        origin,
        `/sso/saml2/logout/${providerId}`,
        { callbackURL: "/logged-out" },
        { cookie: first.cookie },
      );
      expect(initiate.status, await initiate.clone().text()).toBe(302);
      const initiateLoc = initiate.headers.get("location") ?? "";
      expect(initiateLoc).toContain("https://idp.example.test/slo");
      expect(initiateLoc).toContain("SAMLRequest=");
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
        relayState: "/logged-out",
      });
      const encodedResponse = redirectSamlMessage(logoutResponseXml);
      const sloResponse = await s.b.request(
        `/sso/saml2/sp/slo/${providerId}?SAMLResponse=${encodeURIComponent(encodedResponse)}&RelayState=${encodeURIComponent("/logged-out")}`,
        { method: "GET", credentials: "omit", redirect: "manual" },
      );
      expect(sloResponse.status, await sloResponse.clone().text()).toBe(302);
      expect(sloResponse.headers.get("location")).toBe("/logged-out");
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
      expect(((await failedResponse.json()) as { message: string }).message).toContain(
        "Invalid LogoutResponse",
      );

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
      expect(
        ((await sloDisabled.json()) as { message: string }).message,
      ).toContain("Single Logout is not enabled");
      const initiateDisabled = await postJson(
        sp.a,
        noSloOrigin,
        `/sso/saml2/logout/${noSloProvider}`,
        { callbackURL: "/x" },
        { cookie: noSloOwner.cookie },
      );
      expect(initiateDisabled.status).toBe(400);
      expect(
        ((await initiateDisabled.json()) as { message: string }).message,
      ).toContain("Single Logout is not enabled");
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
              samlConfig: samlConfigFor(),
            },
          },
        )) as { ok: boolean; value?: { providerId: string; samlConfig?: { entryPoint?: string } } };
        expect(registered.ok, JSON.stringify(registered)).toBe(true);
        expect(registered.value?.providerId).toBe(providerId);
        expect(registered.value?.samlConfig?.entryPoint).toBe(
          "https://idp.example.test/sso",
        );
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
        const summary = (await bloodSide.direct("registry.inventory", {})) as {
          features: string[];
          operations: Array<{ id: string }>;
        };
        expect(summary.features).toContain("sso");
        for (const op of [
          "spMetadata",
          "acsEndpoint",
          "acsEndpointPost",
          "sloEndpoint",
          "sloEndpointPost",
          "initiateSLO",
        ]) {
          expect(summary.operations.some((entry) => entry.id === op), op).toBe(
            true,
          );
        }
        const deleted = (await bloodSide.direct(
          "sso.facade.deleteSSOProvider",
          { cookie: user.cookie, body: { providerId } },
        )) as { ok: boolean };
        expect(deleted.ok).toBe(true);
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
  },
);
