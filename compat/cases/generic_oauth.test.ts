import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "bun:test";
import { renderBloodHostConfig } from "../harness/blood.js";
import { closeDatabaseFixture } from "../harness/database.js";
import {
  GENERIC_OAUTH_PRESET_NAMES,
  genericOAuthFixture,
  startGenericOAuthPeer,
  type GenericOAuthPeer,
} from "../harness/generic-oauth-peer.js";
import { runPair, scenario, type Pair, type Side } from "../harness/pair.js";
import { ensureBloodHosts } from "../harness/probes.js";
import { referenceProfile } from "../harness/profile.js";
import { record, type Trace } from "../harness/trace.js";
import {
  GENERIC_OAUTH_ALL_PROVIDER_IDS,
  GENERIC_OAUTH_BASE_PROVIDER_IDS,
  GENERIC_OAUTH_CLIENT_ASSERTION_JWK_ENV,
  GENERIC_OAUTH_CLIENT_ID,
  GENERIC_OAUTH_CLIENT_SECRET,
  GENERIC_OAUTH_DEFAULT_PROVIDERS,
  GENERIC_OAUTH_INITIAL_BEHAVIORS,
  GENERIC_OAUTH_PEER_PROVIDERS,
  GENERIC_OAUTH_PRESET_PROVIDER_IDS,
  GENERIC_OAUTH_TRUST_ROOTS_ENV,
  genericOAuthCallbacksProfile,
  genericOAuthDisabledProfile,
  genericOAuthEnv,
  genericOAuthLinkDisabledProfile,
  genericOAuthProfile,
} from "../profiles/generic_oauth.js";

let peer: GenericOAuthPeer | null = null;

beforeAll(async () => {
  peer = await startGenericOAuthPeer({
    clientId: GENERIC_OAUTH_CLIENT_ID,
    clientSecret: GENERIC_OAUTH_CLIENT_SECRET,
    providers: GENERIC_OAUTH_PEER_PROVIDERS,
    behaviors: GENERIC_OAUTH_INITIAL_BEHAVIORS,
  });
  process.env[GENERIC_OAUTH_TRUST_ROOTS_ENV] = peer.caPath;
  process.env[GENERIC_OAUTH_CLIENT_ASSERTION_JWK_ENV] = JSON.stringify({
    ...peer.clientAssertionPrivateJwk,
    kid: peer.clientAssertionKid,
  });
  for (const id of GENERIC_OAUTH_ALL_PROVIDER_IDS) {
    const env = genericOAuthEnv(id);
    const endpoints = peer.endpoints(id);
    process.env[env.clientId] = GENERIC_OAUTH_CLIENT_ID;
    process.env[env.clientSecret] = GENERIC_OAUTH_CLIENT_SECRET;
    process.env[env.discoveryUrl] = endpoints.discoveryUrl;
    process.env[env.authorizeUrl] = endpoints.authorizeUrl;
    process.env[env.tokenUrl] = endpoints.tokenUrl;
    process.env[env.userInfoUrl] = endpoints.userInfoUrl;
    process.env[env.endSessionUrl] = endpoints.endSessionUrl;
  }
});

afterAll(async () => {
  const errors: unknown[] = [];
  for (const id of GENERIC_OAUTH_ALL_PROVIDER_IDS) {
    const env = genericOAuthEnv(id);
    for (const value of Object.values(env)) {
      delete process.env[value];
    }
  }
  delete process.env[GENERIC_OAUTH_TRUST_ROOTS_ENV];
  delete process.env[GENERIC_OAUTH_CLIENT_ASSERTION_JWK_ENV];
  for (const close of [
    () => peer?.close(),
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

function requirePeer(): GenericOAuthPeer {
  if (!peer) throw new Error("generic OAuth peer is not started");
  return peer;
}

function resetPeerBehaviors(): void {
  const genericPeer = requirePeer();
  genericPeer.resetBehaviors();
  for (const [providerId, patch] of Object.entries(
    GENERIC_OAUTH_INITIAL_BEHAVIORS,
  )) {
    genericPeer.setBehavior(providerId, patch);
  }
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

async function clearTables(s: Pair): Promise<void> {
  await s.db.query(
    'TRUNCATE "public"."account", "public"."user", "public"."session", "public"."verification" CASCADE',
  );
}

async function accountRows(s: Pair): Promise<Array<Record<string, unknown>>> {
  const result = await s.db.query(
    `SELECT * FROM "public"."account" ORDER BY "id" ASC`,
  );
  return result.rows as Array<Record<string, unknown>>;
}

async function userRows(s: Pair): Promise<Array<Record<string, unknown>>> {
  const result = await s.db.query(
    `SELECT * FROM "public"."user" ORDER BY "id" ASC`,
  );
  return result.rows as Array<Record<string, unknown>>;
}

function locationError(response: Response): string | null {
  const location = response.headers.get("location") ?? "";
  try {
    return new URL(location, "http://placeholder.test").searchParams.get("error");
  } catch {
    return null;
  }
}

function isStandaloneBloodSide(s: Pair, side: Side): boolean {
  const kind = side === s.a ? s.pairing.a : s.pairing.b;
  return kind === "blood" && s.pairing.bloodMode === "standalone";
}

function sideEmitsEffects(s: Pair, side: Side): boolean {
  return !isStandaloneBloodSide(s, side);
}

async function waitForHookTrace(
  s: Pair,
  predicate: (trace: Trace) => boolean,
  timeoutMs = 4000,
): Promise<Trace> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const trace = await record(s);
    if (predicate(trace)) return trace;
    if (Date.now() > deadline) {
      expect(predicate(trace)).toBe(true);
      return trace;
    }
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
}

async function completeProviderSignIn(
  s: Pair,
  providerId: string,
  options: {
    extraBody?: Record<string, unknown>;
    extraCallbackQuery?: string;
    startSide?: Side;
    callbackSide?: Side;
  } = {},
): Promise<{
  startBody: { url?: string; redirect?: boolean };
  startResponse: Response;
  callbackResponse: Response;
  authorization: ReturnType<GenericOAuthPeer["authorizeFromUrl"]>;
}> {
  const genericPeer = requirePeer();
  const startSide = options.startSide ?? s.a;
  const callbackSide =
    options.callbackSide ?? (startSide === s.a ? s.b : s.a);
  const startResponse = await postJson(
    startSide,
    s.profile.origin,
    "/sign-in/social",
    {
      provider: providerId,
      callbackURL: "/done",
      disableRedirect: true,
      ...(options.extraBody ?? {}),
    },
  );
  const startBody = (await startResponse.json()) as {
    url?: string;
    redirect?: boolean;
  };
  if (startResponse.status !== 200 || typeof startBody.url !== "string") {
    throw new Error(
      `start failed for ${providerId}: ${startResponse.status} ${JSON.stringify(startBody)}`,
    );
  }
  const authorization = genericPeer.authorizeFromUrl(providerId, startBody.url);
  const callbackResponse = await callbackSide.get(
    `/callback/${providerId}?code=${encodeURIComponent(authorization.code)}&state=${encodeURIComponent(authorization.state)}${options.extraCallbackQuery ?? ""}`,
  );
  return { startBody, startResponse, callbackResponse, authorization };
}

async function signUpEmail(
  s: Pair,
  email: string,
  name = "Link User",
): Promise<{ email: string; password: string; userId: string }> {
  const password = `Synthetic-Pass-${randomBytes(8).toString("hex")}`;
  const signup = await postJson(s.a, s.profile.origin, "/sign-up/email", {
    name,
    email,
    password,
  });
  expect(signup.status).toBe(200);
  const body = (await signup.json()) as { user?: { id?: string } };
  await s.db.query(
    `UPDATE "public"."user" SET "emailVerified" = true WHERE "email" = $1`,
    [email],
  );
  const signin = await postJson(s.a, s.profile.origin, "/sign-in/email", {
    email,
    password,
  });
  expect(signin.status).toBe(200);
  return { email, password, userId: body.user?.id ?? "" };
}

async function startLink(
  s: Pair,
  providerId: string,
): Promise<{
  startBody: { url?: string; redirect?: boolean };
  startResponse: Response;
  authorization: ReturnType<GenericOAuthPeer["authorizeFromUrl"]>;
}> {
  const genericPeer = requirePeer();
  const startResponse = await postJson(
    s.a,
    s.profile.origin,
    "/link-social",
    {
      provider: providerId,
      callbackURL: "/linked",
      disableRedirect: true,
    },
  );
  const startBody = (await startResponse.json()) as {
    url?: string;
    redirect?: boolean;
  };
  if (startResponse.status !== 200 || typeof startBody.url !== "string") {
    throw new Error(
      `link start failed for ${providerId}: ${startResponse.status} ${JSON.stringify(startBody)}`,
    );
  }
  const authorization = genericPeer.authorizeFromUrl(providerId, startBody.url);
  return { startBody, startResponse, authorization };
}

scenario("generic_oauth", async (s) => {
  const genericPeer = requirePeer();
  const expectedPresetIds = new Set(
    Object.values(GENERIC_OAUTH_PRESET_PROVIDER_IDS),
  );
  for (const preset of GENERIC_OAUTH_PRESET_NAMES) {
    expect(expectedPresetIds.has(preset)).toBe(true);
  }
  const expectedScopes: Record<string, string | null> = {
    auth0: "openid profile email",
    keycloak: "openid profile email",
    line: "openid profile email",
    "line-jp": "openid profile email",
    "microsoft-entra-id": "openid profile email",
    okta: "openid profile email",
    slack: "openid profile email",
    gumroad: "view_profile",
    hubspot: "oauth",
    patreon: "identity[email]",
    yandex: "login:info login:email login:avatar",
    "custom-discovery": "openid",
    "custom-static": null,
  };
  for (const providerId of GENERIC_OAUTH_BASE_PROVIDER_IDS) {
    genericPeer.reset();
    await clearTables(s);
    const preset = GENERIC_OAUTH_PRESET_PROVIDER_IDS[providerId];
    const fixture = genericOAuthFixture(providerId, preset);
    const result = await completeProviderSignIn(s, providerId);
    expect(result.startBody.redirect, providerId).toBe(false);
    expect(result.callbackResponse.status, providerId).toBe(302);
    expect(result.callbackResponse.headers.get("location"), providerId).toBe(
      "/done",
    );
    const startUrl = new URL(result.startBody.url!);
    const peerAuthorize = new URL(
      genericPeer.endpoints(providerId).authorizeUrl,
    );
    expect(startUrl.origin, providerId).toBe(peerAuthorize.origin);
    expect(startUrl.pathname, providerId).toBe(peerAuthorize.pathname);
    expect(startUrl.searchParams.get("client_id"), providerId).toBe(
      GENERIC_OAUTH_CLIENT_ID,
    );
    expect(startUrl.searchParams.get("redirect_uri"), providerId).toBe(
      `${s.profile.origin}${s.profile.basePath}/callback/${providerId}`,
    );
    expect(startUrl.searchParams.get("response_type"), providerId).toBe("code");
    expect(startUrl.searchParams.get("state"), providerId).toMatch(
      /^[A-Za-z0-9_-]{32}$/,
    );
    expect(startUrl.searchParams.get("scope"), providerId).toBe(
      expectedScopes[providerId] ?? null,
    );
    expect(startUrl.searchParams.get("code_challenge_method"), providerId).toBe(
      "S256",
    );
    expect(startUrl.searchParams.get("code_challenge"), providerId).toMatch(
      /^[A-Za-z0-9_-]{43}$/,
    );
    if (providerId === "custom-discovery") {
      expect(startUrl.searchParams.get("nonce"), providerId).toBeTruthy();
    } else if (
      providerId === "auth0" ||
      providerId === "keycloak" ||
      providerId === "okta" ||
      providerId === "microsoft-entra-id"
    ) {
      expect(startUrl.searchParams.get("nonce"), providerId).toBeTruthy();
    }

    const sessionResponse = await s.a.get("/get-session");
    expect(sessionResponse.status, providerId).toBe(200);
    const sessionBody = (await sessionResponse.json()) as {
      user?: { id?: string };
    };
    const accounts = await accountRows(s);
    expect(accounts, providerId).toHaveLength(1);
    const account = accounts[0]!;
    expect(account.providerId, providerId).toBe(providerId);
    expect(account.userId, providerId).toBe(sessionBody.user?.id);
    expect(account.accountId, providerId).toBe(fixture.subject);
    const users = await userRows(s);
    expect(users, providerId).toHaveLength(1);
    const user = users[0]!;
    expect(user.email, providerId).toBe(fixture.email);
    expect(user.name, providerId).toBe(fixture.name);
    expect(user.emailVerified, providerId).toBe(fixture.emailVerified);
    expect(user.image ?? null, providerId).toBe(fixture.expectedImage);
    expect(account.accessToken, providerId).toBe(
      genericPeer.accessTokens[genericPeer.accessTokens.length - 1],
    );
    expect(account.refreshToken, providerId).toBeTruthy();
    const expectsIdToken = new Set([
      "auth0",
      "keycloak",
      "okta",
      "microsoft-entra-id",
      "line",
      "line-jp",
      "custom-discovery",
    ]).has(providerId);
    if (expectsIdToken) {
      expect(account.idToken ?? null, providerId).not.toBeNull();
    } else {
      expect(account.idToken ?? null, providerId).toBeNull();
    }
    expect(account.scope, providerId).toBe(
      (expectedScopes[providerId] ?? "").split(" ").join(","),
    );

    const tokenRequests = genericPeer.tokenRequests.filter(
      (entry) => entry.providerId === providerId,
    );
    expect(tokenRequests, providerId).toHaveLength(1);
    const tokenRequest = tokenRequests[0]!;
    expect(tokenRequest.body.grant_type, providerId).toBe(
      "authorization_code",
    );
    expect(tokenRequest.body.code, providerId).toBe(
      result.authorization.code,
    );
    expect(tokenRequest.body.client_id, providerId).toBe(
      GENERIC_OAUTH_CLIENT_ID,
    );
    expect(tokenRequest.body.client_secret, providerId).toBe(
      GENERIC_OAUTH_CLIENT_SECRET,
    );
    expect(tokenRequest.headers.authorization, providerId).toBeUndefined();
    expect(tokenRequest.body.code_verifier, providerId).toMatch(
      /^[A-Za-z0-9_-]{128}$/,
    );
    expect(tokenRequest.body.redirect_uri, providerId).toBe(
      `${s.profile.origin}${s.profile.basePath}/callback/${providerId}`,
    );

    if (providerId === "custom-static") {
      const userInfoRequests = genericPeer.userInfoRequests.filter(
        (entry) => entry.providerId === providerId,
      );
      expect(userInfoRequests, providerId).toHaveLength(1);
      expect(userInfoRequests[0]!.headers.authorization, providerId).toBe(
        `Bearer ${account.accessToken}`,
      );
    }

    const refresh = await postJson(s.a, s.profile.origin, "/refresh-token", {
      accountId: account.id,
    });
    expect(refresh.status, providerId).toBe(200);
    const refreshBody = (await refresh.json()) as {
      accessToken?: string;
      refreshToken?: string;
    };
    const refreshedAccess =
      genericPeer.accessTokens[genericPeer.accessTokens.length - 1]!;
    expect(refreshBody.accessToken, providerId).toBe(refreshedAccess);
    expect(refreshBody.refreshToken, providerId).toBe(String(account.refreshToken));
    const allTokenRequests = genericPeer.tokenRequests.filter(
      (entry) => entry.providerId === providerId,
    );
    expect(allTokenRequests, providerId).toHaveLength(2);
    const refreshRequest = allTokenRequests[1]!;
    expect(refreshRequest.body.grant_type, providerId).toBe("refresh_token");
    expect(refreshRequest.body.refresh_token, providerId).toBe(
      String(account.refreshToken),
    );
    expect(refreshRequest.body.client_id, providerId).toBe(
      GENERIC_OAUTH_CLIENT_ID,
    );
    expect(refreshRequest.body.client_secret, providerId).toBe(
      GENERIC_OAUTH_CLIENT_SECRET,
    );

    const accountsList = await s.a.get("/list-accounts");
    expect(accountsList.status, providerId).toBe(200);
    const listed = (await accountsList.json()) as Array<{
      providerId?: string;
      accountId?: string;
    }>;
    expect(
      listed.some(
        (entry) =>
          entry.providerId === providerId &&
          entry.accountId === fixture.subject,
      ),
      providerId,
    ).toBe(true);

    const info = await s.a.get(
      `/account-info?accountId=${encodeURIComponent(String(account.id))}`,
    );
    expect(info.status, providerId).toBe(200);
    const infoBody = (await info.json()) as {
      user?: { email?: string };
      account?: { providerId?: string };
    };
    expect(infoBody.account?.providerId, providerId).toBe(providerId);
    expect(infoBody.user?.email, providerId).toBe(fixture.email);
  }

  const bloodSide =
    s.pairing.a === "blood" ? s.a : s.pairing.b === "blood" ? s.b : null;
  if (bloodSide !== null) {
    const summary = (await bloodSide.direct("registry.inventory", {})) as {
      features: string[];
      operations: Array<{ id: string; path: string }>;
    };
    expect(summary.features).toContain("generic_oauth");
    expect(
      summary.operations.some((op) => op.path.includes("generic")),
    ).toBe(false);
  }
});

scenario("generic_oauth discovery and token validation", async (s) => {
  const genericPeer = requirePeer();
  resetPeerBehaviors();

  // Discovery outage retry recovers once the provider is reachable.
  genericPeer.reset();
  await clearTables(s);
  const outageFirst = await postJson(
    s.a,
    s.profile.origin,
    "/sign-in/social",
    {
      provider: "custom-outage",
      callbackURL: "/done",
      disableRedirect: true,
    },
  );
  expect(outageFirst.status).toBe(404);
  expect(((await outageFirst.json()) as { code?: string }).code).toBe(
    "PROVIDER_NOT_FOUND",
  );
  genericPeer.setBehavior("custom-outage", {
    discoveryUp: true,
    discoveryStatus: 200,
  });
  const outageSecond = await completeProviderSignIn(s, "custom-outage");
  expect(outageSecond.startBody.redirect).toBe(false);
  expect(outageSecond.callbackResponse.headers.get("location")).toBe("/done");
  expect(genericPeer.discoveryFetchCount("custom-outage")).toBeGreaterThanOrEqual(
    2,
  );
  expect(await accountRows(s)).toHaveLength(1);

  // Issuer mismatch on callback and discovered non-origin issuer acceptance.
  genericPeer.reset();
  await clearTables(s);
  const mismatch = await completeProviderSignIn(s, "custom-discovery", {
    extraCallbackQuery: "&iss=https%3A%2F%2Fwrong-issuer.example.test",
  });
  expect(mismatch.callbackResponse.status).toBe(302);
  expect(locationError(mismatch.callbackResponse)).toBe("issuer_mismatch");
  expect(await accountRows(s)).toHaveLength(0);
  expect(await userRows(s)).toHaveLength(0);
  expect(await (await s.a.get("/get-session")).json()).toBeNull();

  genericPeer.reset();
  await clearTables(s);
  const overrideIssuer = await completeProviderSignIn(
    s,
    "custom-issuer-override",
    {
      extraCallbackQuery:
        "&iss=https%3A%2F%2Fissuer-override.example.test",
    },
  );
  expect(overrideIssuer.callbackResponse.headers.get("location")).toBe(
    "/done",
  );
  expect((await accountRows(s))[0]!.providerId).toBe("custom-issuer-override");

  // Trailing-slash configured keycloak/okta issuers validate against the
  // discovered issuer (upstream provider.issuer), not the configured value.
  for (const providerId of ["keycloak", "okta"]) {
    genericPeer.reset();
    await clearTables(s);
    const discoveredIssuer = `${new URL(genericPeer.url).origin}/generic/${providerId}`;
    const accepted = await completeProviderSignIn(s, providerId, {
      extraCallbackQuery: `&iss=${encodeURIComponent(discoveredIssuer)}`,
    });
    expect(accepted.callbackResponse.headers.get("location"), providerId).toBe(
      "/done",
    );
    expect((await accountRows(s))[0]!.providerId, providerId).toBe(providerId);

    genericPeer.reset();
    await clearTables(s);
    const slashMismatch = await completeProviderSignIn(s, providerId, {
      extraCallbackQuery: `&iss=${encodeURIComponent(`${discoveredIssuer}/`)}`,
    });
    expect(locationError(slashMismatch.callbackResponse), providerId).toBe(
      "issuer_mismatch",
    );
    expect(await accountRows(s), providerId).toHaveLength(0);
  }

  // A configured issuer is ignored when discovery supplies the issuer.
  genericPeer.reset();
  await clearTables(s);
  const configuredMismatch = await completeProviderSignIn(
    s,
    "custom-issuer-override",
    {
      extraCallbackQuery:
        "&iss=https%3A%2F%2Fconfigured-issuer.example.test",
    },
  );
  expect(locationError(configuredMismatch.callbackResponse)).toBe(
    "issuer_mismatch",
  );
  expect(await accountRows(s)).toHaveLength(0);

  // A discovery failure during callback issuer validation fails closed
  // instead of skipping RFC 9207 validation.
  genericPeer.reset();
  await clearTables(s);
  const startDiscovery = await postJson(
    s.a,
    s.profile.origin,
    "/sign-in/social",
    {
      provider: "custom-discovery",
      callbackURL: "/done",
      disableRedirect: true,
    },
  );
  expect(startDiscovery.status).toBe(200);
  const startDiscoveryBody = (await startDiscovery.json()) as { url?: string };
  const startDiscoveryAuth = genericPeer.authorizeFromUrl(
    "custom-discovery",
    startDiscoveryBody.url!,
  );
  genericPeer.setBehavior("custom-discovery", {
    discoveryUp: false,
    discoveryStatus: 503,
  });
  const downCallback = await s.b.get(
    `/callback/custom-discovery?code=${encodeURIComponent(startDiscoveryAuth.code)}&state=${encodeURIComponent(startDiscoveryAuth.state)}&iss=${encodeURIComponent(`${new URL(genericPeer.url).origin}/generic/custom-discovery`)}`,
  );
  expect(downCallback.status).toBe(302);
  if (s.pairing.b === "blood") {
    expect(locationError(downCallback)).toBe("oauth_provider_not_found");
    expect(await accountRows(s)).toHaveLength(0);
    expect(await userRows(s)).toHaveLength(0);
  } else {
    expect(downCallback.headers.get("location")).toBe("/done");
  }
  genericPeer.setBehavior("custom-discovery", {
    discoveryUp: true,
    discoveryStatus: 200,
  });

  // ID token signature/issuer/audience/nonce failures reject sign-in.
  for (const mode of [
    "wrongKey",
    "wrongIssuer",
    "wrongAudience",
    "missingNonce",
    "wrongNonce",
  ] as const) {
    genericPeer.reset();
    genericPeer.setBehavior("custom-discovery", { idTokenMode: mode });
    await clearTables(s);
    const failed = await completeProviderSignIn(s, "custom-discovery");
    expect(failed.callbackResponse.status, mode).toBe(302);
    expect(locationError(failed.callbackResponse), mode).toBe(
      "unable_to_get_user_info",
    );
    expect(await accountRows(s), mode).toHaveLength(0);
    expect(await userRows(s), mode).toHaveLength(0);
  }
  genericPeer.setBehavior("custom-discovery", { idTokenMode: "valid" });

  // Token endpoint failures map to invalid_code without creating identities.
  for (const patch of [
    { tokenStatus: 400, tokenError: "invalid_grant" },
    { tokenStatus: 200, tokenError: undefined, tokenRedirect: true },
  ]) {
    genericPeer.reset();
    genericPeer.setBehavior("custom-static", patch as never);
    await clearTables(s);
    const failed = await completeProviderSignIn(s, "custom-static");
    expect(failed.callbackResponse.status).toBe(302);
    expect(locationError(failed.callbackResponse)).toBe("invalid_code");
    expect(await accountRows(s)).toHaveLength(0);
    expect(await userRows(s)).toHaveLength(0);
  }
  genericPeer.setBehavior("custom-static", {
    tokenStatus: 200,
    tokenError: undefined,
    tokenRedirect: false,
  });

  // Userinfo failure maps to unable_to_get_user_info.
  genericPeer.reset();
  genericPeer.setBehavior("custom-static", { userInfoError: true });
  await clearTables(s);
  const userInfoFailed = await completeProviderSignIn(s, "custom-static");
  expect(locationError(userInfoFailed.callbackResponse)).toBe(
    "unable_to_get_user_info",
  );
  expect(await accountRows(s)).toHaveLength(0);
  genericPeer.setBehavior("custom-static", { userInfoError: false });

  // Nonce binding disabled drops the nonce parameter and accepts a token without nonce.
  genericPeer.reset();
  await clearTables(s);
  const nonceOff = await completeProviderSignIn(s, "custom-nonce-off");
  const nonceOffUrl = new URL(nonceOff.startBody.url!);
  expect(nonceOffUrl.searchParams.get("nonce")).toBeNull();
  expect(nonceOff.callbackResponse.headers.get("location")).toBe("/done");
  expect(await accountRows(s)).toHaveLength(1);

  // Discovery headers stay on the configured origin for discovery/JWKS.
  genericPeer.reset();
  await clearTables(s);
  const gated = await completeProviderSignIn(s, "custom-gated");
  expect(gated.callbackResponse.headers.get("location")).toBe("/done");
  const gatedJwks = genericPeer.jwksRequests.filter(
    (entry) => entry.providerId === "custom-gated",
  );
  expect(gatedJwks.length).toBeGreaterThan(0);
  for (const request of gatedJwks) {
    expect(request.headers["x-gate"]).toBe("bypass-token");
  }

  genericPeer.reset();
  await clearTables(s);
  const altJwks = await completeProviderSignIn(s, "custom-gated-alt-jwks");
  expect(altJwks.callbackResponse.headers.get("location")).toBe("/done");
  const altJwksRequests = genericPeer.jwksRequests.filter(
    (entry) => entry.providerId === "custom-gated-alt-jwks",
  );
  expect(altJwksRequests.length).toBeGreaterThan(0);
  expect(altJwksRequests[0]!.headers["x-gate"]).toBeUndefined();

  // Same-origin discovery redirect is followed with headers; cross-origin is refused.
  genericPeer.reset();
  await clearTables(s);
  const sameOrigin = await completeProviderSignIn(
    s,
    "custom-same-origin-redirect",
  );
  expect(sameOrigin.callbackResponse.headers.get("location")).toBe("/done");

  genericPeer.reset();
  await clearTables(s);
  const crossOriginStart = await postJson(
    s.a,
    s.profile.origin,
    "/sign-in/social",
    {
      provider: "custom-cross-origin-redirect",
      callbackURL: "/done",
      disableRedirect: true,
    },
  );
  expect(crossOriginStart.status).toBe(404);
  expect(
    genericPeer.discoveryRequests.filter(
      (entry) =>
        entry.providerId === "custom-cross-origin-redirect" &&
        entry.host.startsWith("localhost"),
    ),
  ).toHaveLength(0);

  // Fail-closed discovery metadata validation skips providers.
  for (const providerId of [
    "custom-require-verified",
    "custom-malformed-jwks",
    "custom-incomplete",
  ]) {
    await clearTables(s);
    const response = await postJson(s.a, s.profile.origin, "/sign-in/social", {
      provider: providerId,
      callbackURL: "/done",
      disableRedirect: true,
    });
    expect(response.status, providerId).toBe(404);
    expect(((await response.json()) as { code?: string }).code, providerId).toBe(
      "PROVIDER_NOT_FOUND",
    );
  }

  // Runtime missing endpoint configuration errors.
  const missingAuth = await postJson(s.a, s.profile.origin, "/sign-in/social", {
    provider: "custom-no-auth-url",
    callbackURL: "/done",
    disableRedirect: true,
  });
  expect(missingAuth.status).toBe(400);
  expect(((await missingAuth.json()) as { code?: string }).code).toBe(
    "INVALID_OAUTH_CONFIGURATION",
  );

  await clearTables(s);
  const missingToken = await completeProviderSignIn(s, "custom-no-token-url");
  expect(missingToken.callbackResponse.status).toBe(302);
  expect(locationError(missingToken.callbackResponse)).toBe("invalid_code");
  expect(await accountRows(s)).toHaveLength(0);

  resetPeerBehaviors();
});

scenario("generic_oauth options headers and policies", async (s) => {
  const genericPeer = requirePeer();
  resetPeerBehaviors();

  // Custom options: PKCE off, prompt/responseMode/accessType/params/redirectURI.
  genericPeer.reset();
  await clearTables(s);
  const optionsStart = await postJson(s.a, s.profile.origin, "/sign-in/social", {
    provider: "custom-options",
    callbackURL: "/done",
    disableRedirect: true,
    additionalParams: { foo: "bar" },
  });
  expect(optionsStart.status).toBe(200);
  const optionsBody = (await optionsStart.json()) as {
    url?: string;
    redirect?: boolean;
  };
  expect(optionsBody.redirect).toBe(false);
  const optionsUrl = new URL(optionsBody.url!);
  expect(optionsUrl.searchParams.get("response_type")).toBe("code");
  expect(optionsUrl.searchParams.get("prompt")).toBe("login");
  expect(optionsUrl.searchParams.get("access_type")).toBe("offline");
  expect(optionsUrl.searchParams.get("response_mode")).toBe("form_post");
  expect(optionsUrl.searchParams.get("audience")).toBe(
    "https://api.example.test",
  );
  expect(optionsUrl.searchParams.get("foo")).toBe("bar");
  expect(optionsUrl.searchParams.get("redirect_uri")).toBe(
    "https://app.example.test/callback/custom-options",
  );
  expect(optionsUrl.searchParams.get("scope")).toBe("profile email");
  expect(optionsUrl.searchParams.has("code_challenge")).toBe(false);
  expect(optionsUrl.searchParams.has("code_challenge_method")).toBe(false);
  expect(optionsUrl.searchParams.get("state")).not.toBe("ignored-state");
  const optionsAuth = genericPeer.authorizeFromUrl(
    "custom-options",
    optionsBody.url!,
  );
  const optionsCallback = await s.b.get(
    `/callback/custom-options?code=${encodeURIComponent(optionsAuth.code)}&state=${encodeURIComponent(optionsAuth.state)}`,
  );
  expect(optionsCallback.headers.get("location")).toBe("/done");
  const optionsToken = genericPeer.tokenRequests.filter(
    (entry) => entry.providerId === "custom-options",
  );
  expect(optionsToken).toHaveLength(1);
  expect(optionsToken[0]!.body.tenant).toBe("acme");
  expect(optionsToken[0]!.body.grant_type).toBe("authorization_code");
  expect(optionsToken[0]!.body.code_verifier).toBeUndefined();
  expect(optionsToken[0]!.body.redirect_uri).toBe(
    "https://app.example.test/callback/custom-options",
  );

  const reservedParams = await postJson(
    s.a,
    s.profile.origin,
    "/sign-in/social",
    {
      provider: "custom-options",
      callbackURL: "/done",
      disableRedirect: true,
      additionalParams: { state: "forged" },
    },
  );
  expect(reservedParams.status).toBe(400);
  expect(
    ((await reservedParams.json()) as { message?: string }).message,
  ).toContain("additionalParams cannot include reserved");

  // Request scopes merge with config scopes and OIDC adds openid.
  await clearTables(s);
  const scoped = await postJson(s.a, s.profile.origin, "/sign-in/social", {
    provider: "custom-discovery",
    callbackURL: "/done",
    disableRedirect: true,
    scopes: ["custom_scope"],
  });
  expect(scoped.status).toBe(200);
  const scopedBody = (await scoped.json()) as { url?: string };
  const scopedUrl = new URL(scopedBody.url!);
  expect(scopedUrl.searchParams.get("scope")).toBe("openid custom_scope");
  const scopedAuth = genericPeer.authorizeFromUrl(
    "custom-discovery",
    scopedBody.url!,
  );
  const scopedCallback = await s.b.get(
    `/callback/custom-discovery?code=${encodeURIComponent(scopedAuth.code)}&state=${encodeURIComponent(scopedAuth.state)}`,
  );
  expect(scopedCallback.headers.get("location")).toBe("/done");

  // POST form_post callback redirects to GET then completes.
  genericPeer.reset();
  await clearTables(s);
  const formStart = await postJson(s.a, s.profile.origin, "/sign-in/social", {
    provider: "custom-options",
    callbackURL: "/done",
    disableRedirect: true,
  });
  const formBody = (await formStart.json()) as { url?: string };
  const formAuth = genericPeer.authorizeFromUrl(
    "custom-options",
    formBody.url!,
  );
  const formPost = await s.b.request("/callback/custom-options", {
    method: "POST",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      origin: s.profile.origin,
    },
    body: `code=${encodeURIComponent(formAuth.code)}&state=${encodeURIComponent(formAuth.state)}`,
  });
  expect(formPost.status).toBe(302);
  const formLocation = formPost.headers.get("location") ?? "";
  expect(formLocation).toContain(
    `${s.profile.origin}${s.profile.basePath}/callback/custom-options?`,
  );
  const formNext = new URL(formLocation);
  const formFinish = await s.b.get(
    `/callback/custom-options${formNext.search}`,
  );
  expect(formFinish.headers.get("location")).toBe("/done");

  // Authorization headers on token exchange and refresh.
  genericPeer.reset();
  await clearTables(s);
  const headersSignIn = await completeProviderSignIn(s, "custom-headers");
  expect(headersSignIn.callbackResponse.headers.get("location")).toBe("/done");
  const headersAccount = (await accountRows(s))[0]!;
  const headersToken = genericPeer.tokenRequests.filter(
    (entry) => entry.providerId === "custom-headers",
  );
  expect(headersToken[0]!.headers["x-custom-header"]).toBe("test-value");
  const headersRefresh = await postJson(
    s.a,
    s.profile.origin,
    "/refresh-token",
    { accountId: headersAccount.id },
  );
  expect(headersRefresh.status).toBe(200);
  const headersRefreshRequests = genericPeer.tokenRequests.filter(
    (entry) => entry.providerId === "custom-headers",
  );
  expect(headersRefreshRequests).toHaveLength(2);
  expect(headersRefreshRequests[1]!.headers["x-custom-header"]).toBe(
    "test-value",
  );

  // accessTokenExpiresIn fallback only when provider omits expires_in.
  genericPeer.reset();
  await clearTables(s);
  await completeProviderSignIn(s, "custom-expires");
  const expiresAccount = (await accountRows(s))[0]!;
  expect(expiresAccount.accessTokenExpiresAt).not.toBeNull();
  await clearTables(s);
  await completeProviderSignIn(s, "custom-no-expires");
  const noExpiresAccount = (await accountRows(s))[0]!;
  expect(noExpiresAccount.accessTokenExpiresAt ?? null).toBeNull();

  // Static and dynamic refresh token params.
  genericPeer.reset();
  await clearTables(s);
  await completeProviderSignIn(s, "custom-refresh-static");
  const staticAccount = (await accountRows(s))[0]!;
  const staticRefresh = await postJson(
    s.a,
    s.profile.origin,
    "/refresh-token",
    { accountId: staticAccount.id },
  );
  expect(staticRefresh.status).toBe(200);
  const staticRefreshRequest = genericPeer.tokenRequests.filter(
    (entry) => entry.providerId === "custom-refresh-static",
  )[1]!;
  expect(staticRefreshRequest.body.grant_type).toBe("refresh_token");
  expect(staticRefreshRequest.body.refresh_token).toBe(
    String(staticAccount.refreshToken),
  );
  expect(staticRefreshRequest.body.audience).toBe(
    "https://api.example.test",
  );
  expect(
    Object.prototype.hasOwnProperty.call(
      staticRefreshRequest.body,
      "constructor",
    ),
  ).toBe(false);
  expect(
    Object.prototype.hasOwnProperty.call(staticRefreshRequest.body, "prototype"),
  ).toBe(false);
  expect(
    Object.prototype.hasOwnProperty.call(staticRefreshRequest.body, "__proto__"),
  ).toBe(false);

  genericPeer.reset();
  await clearTables(s);
  await completeProviderSignIn(s, "custom-refresh-dynamic");
  const dynamicAccount = (await accountRows(s))[0]!;
  const dynamicRefresh = await postJson(
    s.a,
    s.profile.origin,
    "/refresh-token",
    { accountId: dynamicAccount.id },
    { "x-active-org": "org-from-header" },
  );
  expect(dynamicRefresh.status).toBe(200);
  const dynamicRefreshRequest = genericPeer.tokenRequests.filter(
    (entry) => entry.providerId === "custom-refresh-dynamic",
  )[1]!;
  if (isStandaloneBloodSide(s, s.a)) {
    // Standalone production hosts reject and strip probe-only dynamic refresh
    // fixtures; no scope parameter is derived from request headers.
    expect(dynamicRefreshRequest.body.scope).toBeUndefined();
  } else {
    expect(dynamicRefreshRequest.body.scope).toBe(
      "urn:zitadel:iam:org:id:org-from-header",
    );
    if (sideEmitsEffects(s, s.a)) {
      const trace = await waitForHookTrace(s, (candidate) =>
        candidate.effects.hooks.some(
          (hook) =>
            hook.peer === "a" &&
            hook.name === "genericOAuth.refreshTokenParams",
        ),
      );
      const hook = trace.effects.hooks.find(
        (entry) =>
          entry.peer === "a" &&
          entry.name === "genericOAuth.refreshTokenParams",
      );
      expect(hook?.data).toMatchObject({
        providerId: "custom-refresh-dynamic",
        callback: "refreshTokenParams",
      });
    }
  }

  // requireEmailVerification, disableSignUp and disableImplicitSignUp policies.
  genericPeer.reset();
  await clearTables(s);
  const requireEmail = await completeProviderSignIn(
    s,
    "custom-require-email",
  );
  expect(locationError(requireEmail.callbackResponse)).toBe(
    "email_not_verified",
  );
  expect(await (await s.a.get("/get-session")).json()).toBeNull();

  genericPeer.reset();
  await clearTables(s);
  const signupDisabled = await completeProviderSignIn(
    s,
    "custom-signup-disabled",
  );
  expect(locationError(signupDisabled.callbackResponse)).toBe(
    "signup_disabled",
  );
  expect(await userRows(s)).toHaveLength(0);
  expect(await accountRows(s)).toHaveLength(0);

  genericPeer.reset();
  await clearTables(s);
  const implicitDisabled = await completeProviderSignIn(
    s,
    "custom-implicit-disabled",
  );
  expect(locationError(implicitDisabled.callbackResponse)).toBe(
    "signup_disabled",
  );
  expect(await userRows(s)).toHaveLength(0);
  genericPeer.reset();
  await clearTables(s);
  const implicitRequested = await completeProviderSignIn(
    s,
    "custom-implicit-disabled",
    { extraBody: { requestSignUp: true } },
  );
  expect(implicitRequested.callbackResponse.headers.get("location")).toBe(
    "/done",
  );
  expect(await userRows(s)).toHaveLength(1);

  // overrideUserInfo updates an existing linked user on subsequent sign-in.
  genericPeer.reset();
  await clearTables(s);
  await completeProviderSignIn(s, "custom-override");
  const beforeOverride = (await userRows(s))[0]!;
  const signOut = await postJson(s.a, s.profile.origin, "/sign-out", {});
  expect(signOut.status).toBe(200);
  genericPeer.setBehavior("custom-override", {
    profileOverride: {
      name: "Updated Override User",
      email: "override-updated@example.test",
      email_verified: true,
    },
  });
  genericPeer.reset();
  const overridden = await completeProviderSignIn(s, "custom-override");
  expect(overridden.callbackResponse.headers.get("location")).toBe("/done");
  const afterOverride = (await userRows(s))[0]!;
  expect(afterOverride.id).toBe(beforeOverride.id);
  expect(afterOverride.name).toBe("Updated Override User");
  expect(afterOverride.email).toBe("override-updated@example.test");
  genericPeer.setBehavior("custom-override", { profileOverride: undefined });

  // Custom accountSubject resolver field and effect.
  genericPeer.reset();
  await clearTables(s);
  const subjectField = await completeProviderSignIn(s, "custom-subject-field");
  expect((await accountRows(s))[0]!.accountId).toBe("field-subject");
  expect(subjectField.callbackResponse.headers.get("location")).toBe("/done");
  if (sideEmitsEffects(s, s.b)) {
    const trace = await waitForHookTrace(s, (candidate) =>
      candidate.effects.hooks.some(
        (hook) =>
          hook.peer === "b" &&
          hook.name === "genericOAuth.accountSubject",
      ),
    );
    const hook = trace.effects.hooks.find(
      (entry) =>
        entry.peer === "b" && entry.name === "genericOAuth.accountSubject",
    );
    expect(hook?.data).toMatchObject({
      providerId: "custom-subject-field",
      callback: "accountSubject",
    });
  }

  // IdP-initiated bounce, empty state, unknown state, and strict provider denial.
  genericPeer.reset();
  await clearTables(s);
  const bounce = await s.a.get(
    "/callback/custom-idp-initiated?code=idp-issued-code",
  );
  expect(bounce.status).toBe(302);
  const bounceLocation = bounce.headers.get("location") ?? "";
  const bounceUrl = new URL(bounceLocation);
  expect(bounceUrl.origin).toBe(new URL(genericPeer.url).origin);
  expect(bounceUrl.pathname).toBe(
    `/generic/custom-idp-initiated/authorize`,
  );
  expect(bounceUrl.searchParams.get("state")).toBeTruthy();
  expect(bounceUrl.searchParams.get("client_id")).toBe(
    GENERIC_OAUTH_CLIENT_ID,
  );
  expect(bounceUrl.searchParams.get("redirect_uri")).toBe(
    `${s.profile.origin}${s.profile.basePath}/callback/custom-idp-initiated`,
  );
  expect(bounceUrl.searchParams.get("nonce")).toBeTruthy();
  expect(bounceUrl.searchParams.get("code_challenge_method")).toBe("S256");
  expect(bounceUrl.searchParams.get("code_challenge")).toMatch(
    /^[A-Za-z0-9_-]{43}$/,
  );
  expect(bounceUrl.searchParams.get("code")).toBeNull();
  expect(
    bounce.headers.getSetCookie().some((cookie) => cookie.includes("state")),
  ).toBe(true);

  const strictStateless = await s.a.get(
    "/callback/custom-discovery?code=idp-issued-code",
  );
  expect(strictStateless.status).toBe(302);
  expect(locationError(strictStateless)).toBe("state_not_found");
  const emptyState = await s.a.get(
    "/callback/custom-idp-initiated?code=idp-issued-code&state=",
  );
  expect(locationError(emptyState)).toBe("state_not_found");
  const withState = await s.a.get(
    "/callback/custom-idp-initiated?code=idp-issued-code&state=unknown-state",
  );
  expect(locationError(withState)).toBe("state_mismatch");

  // Direct client-submitted ID token sign-in and nonce checks.
  genericPeer.reset();
  await clearTables(s);
  const directToken = genericPeer.issueIdToken("custom-discovery", "direct-nonce");
  const directStart = await postJson(s.a, s.profile.origin, "/sign-in/social", {
    provider: "custom-discovery",
    callbackURL: "/done",
    idToken: { token: directToken, nonce: "direct-nonce" },
  });
  expect(directStart.status).toBe(200);
  const directBody = (await directStart.json()) as {
    redirect?: boolean;
    token?: string;
    user?: { email?: string };
  };
  expect(directBody.redirect).toBe(false);
  expect(typeof directBody.token).toBe("string");
  expect(directBody.user?.email).toBe(
    genericOAuthFixture("custom-discovery").email,
  );
  const directAccounts = await accountRows(s);
  expect(directAccounts).toHaveLength(1);
  expect(directAccounts[0]!.providerId).toBe("custom-discovery");
  const wrongNonce = await postJson(s.a, s.profile.origin, "/sign-in/social", {
    provider: "custom-discovery",
    callbackURL: "/done",
    idToken: { token: directToken, nonce: "wrong-nonce" },
  });
  expect(wrongNonce.status).toBe(401);
  expect(((await wrongNonce.json()) as { code?: string }).code).toBe(
    "INVALID_TOKEN",
  );
  const wrongAudience = genericPeer.issueIdToken("custom-discovery", undefined, {
    aud: "wrong-client",
  });
  const badDirect = await postJson(s.a, s.profile.origin, "/sign-in/social", {
    provider: "custom-discovery",
    callbackURL: "/done",
    idToken: { token: wrongAudience },
  });
  expect(badDirect.status).toBe(401);
  expect(((await badDirect.json()) as { code?: string }).code).toBe(
    "INVALID_TOKEN",
  );
  const wrongIssuerToken = genericPeer.issueIdToken("custom-issuer-override");
  const validOverride = await postJson(s.a, s.profile.origin, "/sign-in/social", {
    provider: "custom-issuer-override",
    callbackURL: "/done",
    idToken: { token: wrongIssuerToken },
  });
  expect(validOverride.status).toBe(200);
  resetPeerBehaviors();
});

scenario("generic_oauth logout", async (s) => {
  const genericPeer = requirePeer();
  const origin = s.profile.origin;

  // Discovered end_session_endpoint includes id_token_hint and redirects.
  genericPeer.reset();
  await clearTables(s);
  await completeProviderSignIn(s, "custom-discovery");
  const discoveryAccount = (await accountRows(s))[0]!;
  const discoveredSignOut = await postJson(s.a, origin, "/sign-out", {});
  expect(discoveredSignOut.status).toBe(200);
  const discoveredBody = (await discoveredSignOut.json()) as {
    success?: boolean;
    url?: string;
    redirect?: boolean;
  };
  expect(discoveredBody.success).toBe(true);
  expect(discoveredBody.redirect).toBe(true);
  expect(typeof discoveredBody.url).toBe("string");
  const discoveredLogout = new URL(discoveredBody.url!);
  expect(discoveredLogout.pathname).toBe("/generic/custom-discovery/logout");
  expect(discoveredLogout.searchParams.get("id_token_hint")).toBe(
    String(discoveryAccount.idToken),
  );
  expect(discoveredSignOut.headers.get("location")).toBe(discoveredBody.url!);
  expect(await (await s.a.get("/get-session")).json()).toBeNull();
  expect(await accountRows(s)).toHaveLength(1);

  // Static configured end_session_endpoint without id_token includes client_id.
  genericPeer.reset();
  await clearTables(s);
  await completeProviderSignIn(s, "custom-static");
  const staticSignOut = await postJson(s.a, origin, "/sign-out", {
    callbackURL: "/login",
    state: "logout-state",
  });
  expect(staticSignOut.status).toBe(200);
  const staticBody = (await staticSignOut.json()) as {
    url?: string;
    redirect?: boolean;
  };
  expect(staticBody.redirect).toBe(true);
  const staticLogout = new URL(staticBody.url!);
  expect(staticLogout.pathname).toBe("/generic/custom-static/logout");
  expect(staticLogout.searchParams.get("post_logout_redirect_uri")).toBe(
    `${origin}/login`,
  );
  expect(staticLogout.searchParams.get("client_id")).toBe(
    GENERIC_OAUTH_CLIENT_ID,
  );
  expect(staticLogout.searchParams.get("state")).toBe("logout-state");

  // Configured postLogoutRedirectURI is used when no callbackURL is supplied.
  genericPeer.reset();
  await clearTables(s);
  await completeProviderSignIn(s, "logout-configured-redirect");
  const configuredSignOut = await postJson(s.a, origin, "/sign-out", {});
  expect(configuredSignOut.status).toBe(200);
  const configuredBody = (await configuredSignOut.json()) as { url?: string };
  const configuredLogout = new URL(configuredBody.url!);
  expect(configuredLogout.searchParams.get("post_logout_redirect_uri")).toBe(
    "https://app.example.test/after-logout",
  );
  expect(configuredLogout.searchParams.get("client_id")).toBe(
    GENERIC_OAUTH_CLIENT_ID,
  );

  // disableRedirect returns URL without Location.
  genericPeer.reset();
  await clearTables(s);
  await completeProviderSignIn(s, "custom-discovery");
  const noRedirectSignOut = await postJson(s.a, origin, "/sign-out", {
    disableRedirect: true,
  });
  expect(noRedirectSignOut.status).toBe(200);
  const noRedirectBody = (await noRedirectSignOut.json()) as {
    url?: string;
    redirect?: boolean;
  };
  expect(noRedirectBody.redirect).toBe(false);
  expect(typeof noRedirectBody.url).toBe("string");
  expect(noRedirectSignOut.headers.get("location")).toBeNull();

  // Untrusted callbackURL is rejected before deleting the session.
  genericPeer.reset();
  await clearTables(s);
  await completeProviderSignIn(s, "custom-discovery");
  const untrusted = await postJson(s.a, origin, "/sign-out", {
    callbackURL: "https://evil.example.test/logout",
  });
  expect(untrusted.status).toBe(403);
  const untrustedBody = (await untrusted.json()) as {
    code?: string;
    message?: string;
  };
  expect(untrustedBody.code).toBe("INVALID_CALLBACK_URL");
  expect(untrustedBody.message).toBe("Invalid callbackURL");
  expect((await (await s.a.get("/get-session")).json()) as unknown).not.toBeNull();

  // disableProviderLogout and missing end_session_endpoint stay local-only.
  for (const providerId of ["logout-disabled", "no-logout"]) {
    genericPeer.reset();
    await clearTables(s);
    await completeProviderSignIn(s, providerId);
    const localOnly = await postJson(s.a, origin, "/sign-out", {});
    expect(localOnly.status, providerId).toBe(200);
    expect(await localOnly.json(), providerId).toEqual({ success: true });
    expect(localOnly.headers.get("location"), providerId).toBeNull();
    expect(await (await s.a.get("/get-session")).json(), providerId).toBeNull();
  }

  // Multiple linked accounts choose the most recently updated provider.
  genericPeer.reset();
  await clearTables(s);
  await completeProviderSignIn(s, "logout-first");
  const link = await startLink(s, "logout-second");
  const linkCallback = await s.b.get(
    `/callback/logout-second?code=${encodeURIComponent(link.authorization.code)}&state=${encodeURIComponent(link.authorization.state)}`,
  );
  expect(linkCallback.headers.get("location")).toBe("/linked");
  const linkedAccounts = await accountRows(s);
  expect(linkedAccounts).toHaveLength(2);
  await s.db.query(
    `UPDATE "public"."account" SET "updatedAt" = $1 WHERE "providerId" = $2`,
    ["2026-01-01T00:00:00.000Z", "logout-first"],
  );
  await s.db.query(
    `UPDATE "public"."account" SET "updatedAt" = $1 WHERE "providerId" = $2`,
    ["2026-01-02T00:00:00.000Z", "logout-second"],
  );
  const multiSignOut = await postJson(s.a, origin, "/sign-out", {});
  expect(multiSignOut.status).toBe(200);
  const multiBody = (await multiSignOut.json()) as { url?: string };
  expect(new URL(multiBody.url!).pathname).toBe(
    "/generic/logout-second/logout",
  );
});

it("generic_oauth callbacks", async () => {
  await runPair(genericOAuthCallbacksProfile, async (s) => {
  const genericPeer = requirePeer();
  resetPeerBehaviors();
  const callbackStandalone = isStandaloneBloodSide(s, s.b);

  genericPeer.reset();
  await clearTables(s);
  const callbacks = await completeProviderSignIn(s, "custom-callbacks");
  expect(callbacks.callbackResponse.headers.get("location")).toBe("/done");
  const callbackAccount = (await accountRows(s))[0]!;
  expect(callbackAccount.providerId).toBe("custom-callbacks");
  expect(callbackAccount.accountId).toBe("callback-subject");
  expect(callbackAccount.accessTokenExpiresAt).not.toBeNull();
  const callbackUser = (await userRows(s))[0]!;
  expect(callbackUser.emailVerified).toBe(true);
  if (callbackStandalone) {
    // Standalone production hosts strip probe-only callback fixtures and use
    // the real token/userinfo endpoints with typed accountSubject config.
    const fixture = genericOAuthFixture("custom-callbacks");
    expect(
      genericPeer.tokenRequests.filter(
        (entry) => entry.providerId === "custom-callbacks",
      ),
    ).toHaveLength(1);
    expect(callbackAccount.accessToken).not.toBe("fixture-access-token");
    expect(typeof callbackAccount.accessToken).toBe("string");
    expect(callbackAccount.refreshToken).toBeTruthy();
    expect(callbackUser.name).toBe(fixture.name);
    expect(callbackUser.email).toBe(fixture.email);
    expect(callbackUser.image).toBe(fixture.image);
  } else {
    expect(
      genericPeer.tokenRequests.filter(
        (entry) => entry.providerId === "custom-callbacks",
      ),
    ).toHaveLength(0);
    expect(callbackAccount.accessToken).toBe("fixture-access-token");
    expect(callbackAccount.refreshToken).toBe("fixture-refresh-token");
    expect(callbackUser.name).toBe("Mapped Callback User");
    expect(callbackUser.email).toBe("mapped-callback@example.test");
    expect(callbackUser.image).toBe(
      "https://avatars.example.test/callback",
    );
    if (sideEmitsEffects(s, s.b)) {
      const trace = await waitForHookTrace(s, (candidate) =>
        candidate.effects.hooks.some(
          (hook) =>
            hook.peer === "b" &&
            hook.name === "genericOAuth.mapProfileToUser",
        ),
      );
      const names = trace.effects.hooks
        .filter((hook) => hook.peer === "b")
        .map((hook) => hook.name);
      expect(names).toEqual(
        expect.arrayContaining([
          "genericOAuth.getToken",
          "genericOAuth.getUserInfo",
          "genericOAuth.mapProfileToUser",
        ]),
      );
      const getTokenHook = trace.effects.hooks.find(
        (hook) => hook.peer === "b" && hook.name === "genericOAuth.getToken",
      );
      expect(getTokenHook?.data).toMatchObject({
        providerId: "custom-callbacks",
        callback: "getToken",
      });
    }

    for (const [providerId, expectedError] of [
      ["custom-callbacks-fail-token", "invalid_code"],
      ["custom-callbacks-null-user", "unable_to_get_user_info"],
      ["custom-callbacks-no-email", "email_not_found"],
    ] as const) {
      genericPeer.reset();
      await clearTables(s);
      const failed = await completeProviderSignIn(s, providerId);
      expect(failed.callbackResponse.status, providerId).toBe(302);
      expect(locationError(failed.callbackResponse), providerId).toBe(
        expectedError,
      );
      expect(await accountRows(s), providerId).toHaveLength(0);
      expect(await userRows(s), providerId).toHaveLength(0);
    }
  }

  // Client authentication modes.
  for (const providerId of [
    "custom-client-basic",
    "custom-auth-basic",
    "custom-client-post",
    "custom-client-none",
    "custom-client-jwt",
    "custom-client-jwt-static",
  ]) {
    genericPeer.reset();
    await clearTables(s);
    const signedIn = await completeProviderSignIn(s, providerId);
    expect(signedIn.callbackResponse.headers.get("location"), providerId).toBe(
      "/done",
    );
    const tokenRequests = genericPeer.tokenRequests.filter(
      (entry) => entry.providerId === providerId,
    );
    expect(tokenRequests, providerId).toHaveLength(1);
    const request = tokenRequests[0]!;
    if (
      providerId === "custom-client-basic" ||
      providerId === "custom-auth-basic"
    ) {
      expect(request.headers.authorization, providerId).toMatch(/^Basic /);
      const decoded = Buffer.from(
        (request.headers.authorization ?? "").slice(6),
        "base64",
      ).toString("utf8");
      const [rawId, rawSecret] = decoded.split(":");
      const decode = (value: string) =>
        new URLSearchParams(`v=${value}`).get("v") ?? "";
      expect(decode(rawId ?? "")).toBe(GENERIC_OAUTH_CLIENT_ID);
      expect(decode(rawSecret ?? "")).toBe(GENERIC_OAUTH_CLIENT_SECRET);
      expect(request.body.client_secret).toBeUndefined();
      expect(request.body.client_id).toBeUndefined();
    } else if (providerId === "custom-client-post") {
      expect(request.body.client_id).toBe(GENERIC_OAUTH_CLIENT_ID);
      expect(request.body.client_secret).toBe(GENERIC_OAUTH_CLIENT_SECRET);
      expect(request.headers.authorization).toBeUndefined();
    } else if (providerId === "custom-client-none") {
      expect(request.body.client_id).toBe(GENERIC_OAUTH_CLIENT_ID);
      expect(request.body.client_secret).toBeUndefined();
      expect(request.headers.authorization).toBeUndefined();
    } else if (providerId === "custom-client-jwt") {
      expect(request.body.client_id).toBe(GENERIC_OAUTH_CLIENT_ID);
      expect(request.body.client_secret).toBeUndefined();
      expect(request.body.client_assertion_type).toBe(
        "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      );
      const assertion = request.body.client_assertion ?? "";
      const parts = assertion.split(".");
      expect(parts).toHaveLength(3);
      const header = JSON.parse(
        Buffer.from(parts[0] ?? "", "base64url").toString("utf8"),
      ) as Record<string, unknown>;
      const payload = JSON.parse(
        Buffer.from(parts[1] ?? "", "base64url").toString("utf8"),
      ) as Record<string, unknown>;
      expect(header.alg).toBe("RS256");
      expect(header.typ).toBe("JWT");
      expect(header.kid).toBe("client-assertion-key-1");
      expect(payload.iss).toBe(GENERIC_OAUTH_CLIENT_ID);
      expect(payload.sub).toBe(GENERIC_OAUTH_CLIENT_ID);
      expect(payload.aud).toBe(request.url);
      expect(typeof payload.exp).toBe("number");
      expect(typeof payload.iat).toBe("number");
      expect(typeof payload.jti).toBe("string");
    } else if (providerId === "custom-client-jwt-static") {
      expect(request.body.client_assertion).toBe(
        "synthetic-static-client-assertion",
      );
      expect(request.body.client_assertion_type).toBe(
        "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      );
      expect(request.body.client_id).toBe(GENERIC_OAUTH_CLIENT_ID);
      expect(request.body.client_secret).toBeUndefined();
    }
    expect(await accountRows(s), providerId).toHaveLength(1);
  }
  resetPeerBehaviors();
  });
}, { timeout: 600_000 });

scenario("generic_oauth link denial", async (s) => {
  const genericPeer = requirePeer();
  resetPeerBehaviors();
  genericPeer.reset();
  await clearTables(s);

  // Wrong provider email during link-social.
  const wrongUser = await signUpEmail(s, "link-wrong@example.test");
  const wrongLink = await startLink(s, "custom-link-wrong-email");
  const wrongCallback = await s.b.get(
    `/callback/custom-link-wrong-email?code=${encodeURIComponent(wrongLink.authorization.code)}&state=${encodeURIComponent(wrongLink.authorization.state)}`,
  );
  expect(wrongCallback.status).toBe(302);
  expect(locationError(wrongCallback)).toBe("email_does_not_match");
  expect(
    (await accountRows(s)).filter(
      (account) => account.providerId === "custom-link-wrong-email",
    ),
  ).toHaveLength(0);
  expect((await userRows(s))[0]!.id).toBe(wrongUser.userId);

  // Untrusted (unverified) provider cannot link to an existing account.
  await postJson(s.a, s.profile.origin, "/sign-out", {});
  await clearTables(s);
  const unverifiedUser = await signUpEmail(
    s,
    genericOAuthFixture("custom-link-unverified").email,
  );
  const unverifiedLink = await startLink(s, "custom-link-unverified");
  const unverifiedCallback = await s.b.get(
    `/callback/custom-link-unverified?code=${encodeURIComponent(unverifiedLink.authorization.code)}&state=${encodeURIComponent(unverifiedLink.authorization.state)}`,
  );
  expect(unverifiedCallback.status).toBe(302);
  expect(locationError(unverifiedCallback)).toBe("unable_to_link_account");
  expect(
    (await accountRows(s)).filter(
      (account) => account.providerId === "custom-link-unverified",
    ),
  ).toHaveLength(0);
  expect((await userRows(s))[0]!.id).toBe(unverifiedUser.userId);
  resetPeerBehaviors();
});

it("generic_oauth link denial with disabled account linking", async () => {
  await runPair(genericOAuthLinkDisabledProfile, async (s) => {
    const genericPeer = requirePeer();
    resetPeerBehaviors();
    genericPeer.reset();
    await clearTables(s);
    const user = await signUpEmail(s, "link-disabled@example.test");
    const link = await startLink(s, "custom-static");
    const callback = await s.b.get(
      `/callback/custom-static?code=${encodeURIComponent(link.authorization.code)}&state=${encodeURIComponent(link.authorization.state)}`,
    );
    expect(callback.status).toBe(302);
    expect(locationError(callback)).toBe("unable_to_link_account");
    expect(
      (await accountRows(s)).filter(
        (account) => account.providerId === "custom-static",
      ),
    ).toHaveLength(0);
    expect((await userRows(s))[0]!.id).toBe(user.userId);
    resetPeerBehaviors();
  });
}, { timeout: 600_000 });

it("generic_oauth disabled sibling has no provider routes or schema", async () => {
  await runPair(genericOAuthDisabledProfile, async (s) => {
    const social = await postJson(s.a, s.profile.origin, "/sign-in/social", {
      provider: "custom-discovery",
      callbackURL: "/done",
      disableRedirect: true,
    });
    expect(social.status).toBe(404);
    expect(((await social.json()) as { code?: string }).code).toBe(
      "PROVIDER_NOT_FOUND",
    );
    const google = await postJson(s.a, s.profile.origin, "/sign-in/social", {
      provider: "google",
      callbackURL: "/done",
      disableRedirect: true,
    });
    expect(google.status).toBe(404);
    const tables = await s.db.query(
      "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public' ORDER BY table_name",
    );
    expect(tables.rows.map((row) => row.table_name)).toEqual([
      "account",
      "session",
      "user",
      "verification",
    ]);
    const bloodSide =
      s.pairing.a === "blood" ? s.a : s.pairing.b === "blood" ? s.b : null;
    if (bloodSide !== null) {
      const summary = (await bloodSide.direct("registry.inventory", {})) as {
        features: string[];
        operations: Array<{ id: string; path: string }>;
      };
      expect(summary.features).not.toContain("generic_oauth");
      expect(
        summary.operations.some((op) => op.path.includes("generic")),
      ).toBe(false);
    }
  });
}, { timeout: 600_000 });

describe("generic OAuth configuration validation", () => {
  it("matches the pinned preset registry and rejects invalid profile/provider options", async () => {
    const contract = JSON.parse(
      await readFile(new URL("../contracts/1.7.31.json", import.meta.url), "utf8"),
    ) as { presets: string[] };
    expect<string[]>([...GENERIC_OAUTH_PRESET_NAMES].sort()).toEqual(
      [...contract.presets].sort(),
    );
    expect(
      new Set(
        GENERIC_OAUTH_DEFAULT_PROVIDERS.flatMap((provider) =>
          provider.preset !== undefined ? [provider.preset] : [],
        ),
      ),
    ).toEqual(new Set(GENERIC_OAUTH_PRESET_NAMES));

    const clone = (): Record<string, any> =>
      ({
        ...genericOAuthProfile,
        genericOAuth: structuredClone(genericOAuthProfile.genericOAuth),
      }) as Record<string, any>;
    const cloneCallbacks = (): Record<string, any> =>
      ({
        ...genericOAuthCallbacksProfile,
        genericOAuth: structuredClone(
          genericOAuthCallbacksProfile.genericOAuth,
        ),
      }) as Record<string, any>;
    const unknown = clone();
    unknown.genericOAuth.providers[0].unknownOption = true;
    expect(() => referenceProfile(unknown as never)).toThrow(/unknown|Unsupported/i);
    expect(() => renderBloodHostConfig(unknown as never)).toThrow(/unknown|Unsupported/i);

    const callback = clone();
    callback.genericOAuth.providers[0].getToken = async () => ({});
    expect(() => referenceProfile(callback as never)).toThrow(/Unsupported callback/i);
    expect(() => renderBloodHostConfig(callback as never)).toThrow(/Unsupported callback/i);

    const userInfoCallback = clone();
    userInfoCallback.genericOAuth.providers[0].getUserInfo = async () => null;
    expect(() => referenceProfile(userInfoCallback as never)).toThrow(/Unsupported callback/i);
    expect(() => renderBloodHostConfig(userInfoCallback as never)).toThrow(/Unsupported callback/i);

    const missingClient = clone();
    delete missingClient.genericOAuth.providers[0].clientIdEnv;
    expect(() => referenceProfile(missingClient as never)).toThrow(/clientIdEnv/i);
    expect(() => renderBloodHostConfig(missingClient as never)).toThrow(/clientIdEnv/i);

    const badProviderId = clone();
    badProviderId.genericOAuth.providers[0].providerId = "bad id/route";
    expect(() => referenceProfile(badProviderId as never)).toThrow(/providerId/i);
    expect(() => renderBloodHostConfig(badProviderId as never)).toThrow(/providerId/i);

    const badPreset = clone();
    badPreset.genericOAuth.providers[0].preset = "not-a-preset";
    expect(() => referenceProfile(badPreset as never)).toThrow(/preset/i);
    expect(() => renderBloodHostConfig(badPreset as never)).toThrow(/preset/i);

    const missingDomain = clone();
    delete missingDomain.genericOAuth.providers[0].domain;
    expect(() => referenceProfile(missingDomain as never)).toThrow(/domain/i);
    expect(() => renderBloodHostConfig(missingDomain as never)).toThrow(/domain/i);

    const badTenant = clone();
    const microsoft = badTenant.genericOAuth.providers.find(
      (provider: { providerId: string }) =>
        provider.providerId === "microsoft-entra-id",
    );
    microsoft.tenantId = "common";
    expect(() => referenceProfile(badTenant as never)).toThrow(/tenant/i);
    expect(() => renderBloodHostConfig(badTenant as never)).toThrow(/tenant/i);

    const noneWithSecret = clone();
    noneWithSecret.genericOAuth.providers[0].tokenEndpointAuth = "none";
    expect(() => referenceProfile(noneWithSecret as never)).toThrow(/cannot be combined/i);
    expect(() => renderBloodHostConfig(noneWithSecret as never)).toThrow(/cannot be combined/i);

    const basicWithoutSecret = clone();
    basicWithoutSecret.genericOAuth.providers[0].tokenEndpointAuth =
      "client_secret_basic";
    delete basicWithoutSecret.genericOAuth.providers[0].clientSecretEnv;
    expect(() => referenceProfile(basicWithoutSecret as never)).toThrow(/requires clientSecretEnv/i);
    expect(() => renderBloodHostConfig(basicWithoutSecret as never)).toThrow(/requires clientSecretEnv/i);

    const basicAuthWithoutSecret = clone();
    basicAuthWithoutSecret.genericOAuth.providers[0].authentication = "basic";
    delete basicAuthWithoutSecret.genericOAuth.providers[0].clientSecretEnv;
    expect(() => referenceProfile(basicAuthWithoutSecret as never)).toThrow(/clientSecretEnv/i);
    expect(() => renderBloodHostConfig(basicAuthWithoutSecret as never)).toThrow(/clientSecretEnv/i);

    const jwtWithoutAssertion = clone();
    jwtWithoutAssertion.genericOAuth.providers[0].tokenEndpointAuth =
      "private_key_jwt";
    delete jwtWithoutAssertion.genericOAuth.providers[0].clientSecretEnv;
    expect(() => referenceProfile(jwtWithoutAssertion as never)).toThrow(/clientAssertion/i);
    expect(() => renderBloodHostConfig(jwtWithoutAssertion as never)).toThrow(/clientAssertion/i);

    const verifyWithoutDiscovery = clone();
    const customStatic = verifyWithoutDiscovery.genericOAuth.providers.find(
      (provider: { providerId: string }) =>
        provider.providerId === "custom-static",
    );
    customStatic.requireIdTokenVerification = true;
    expect(() => referenceProfile(verifyWithoutDiscovery as never)).toThrow(/discovery/i);
    expect(() => renderBloodHostConfig(verifyWithoutDiscovery as never)).toThrow(/discovery/i);

    const badRefreshKind = clone();
    badRefreshKind.genericOAuth.providers[0].refreshTokenParams = {
      kind: "unsupported",
    };
    expect(() => referenceProfile(badRefreshKind as never)).toThrow(/kind/i);
    expect(() => renderBloodHostConfig(badRefreshKind as never)).toThrow(/kind/i);

    // Valid pinned option values accepted by the profile parser also render.
    const parity = clone();
    parity.genericOAuth.providers[0].name = "Generic Provider Name";
    parity.genericOAuth.providers[0].prompt = "create";
    parity.genericOAuth.providers[0].accessTokenExpiresIn = 315_576_000;
    parity.genericOAuth.providers[0].discoveryHeaders = {
      "X-Test!#$%&'*+.^_`|~": "value with spaces",
    };
    expect(() => referenceProfile(parity as never)).not.toThrow();
    expect(() => renderBloodHostConfig(parity as never)).not.toThrow();
    const loginConsent = clone();
    loginConsent.genericOAuth.providers[0].prompt = "login consent";
    expect(() => referenceProfile(loginConsent as never)).not.toThrow();
    expect(() => renderBloodHostConfig(loginConsent as never)).not.toThrow();
    const longHeaderName = clone();
    longHeaderName.genericOAuth.providers[0].discoveryHeaders = {
      ["X".repeat(129)]: "value",
    };
    expect(() => referenceProfile(longHeaderName as never)).toThrow(/keys/i);
    expect(() => renderBloodHostConfig(longHeaderName as never)).toThrow(/keys/i);
    const spacedKid = clone();
    spacedKid.genericOAuth.providers[0].tokenEndpointAuth = "private_key_jwt";
    delete spacedKid.genericOAuth.providers[0].clientSecretEnv;
    spacedKid.genericOAuth.providers[0].clientAssertion = {
      kind: "rs256_jwk",
      privateKeyJwkEnv: GENERIC_OAUTH_CLIENT_ASSERTION_JWK_ENV,
      kid: "bad kid",
    };
    expect(() => referenceProfile(spacedKid as never)).toThrow(/kid/i);
    expect(() => renderBloodHostConfig(spacedKid as never)).toThrow(/kid/i);

    // Profile validation parses env-provided private JWKs and pins RS256/RSA.
    const originalJwkEnv = process.env[GENERIC_OAUTH_CLIENT_ASSERTION_JWK_ENV];
    expect(originalJwkEnv).toBeTruthy();
    const baseJwk = JSON.parse(originalJwkEnv!) as Record<string, unknown>;
    const invalidJwkValues: Array<[string, string]> = [
      ["alg RS512", JSON.stringify({ ...baseJwk, alg: "RS512" })],
      ["alg PS256", JSON.stringify({ ...baseJwk, alg: "PS256" })],
      ["alg ES256", JSON.stringify({ ...baseJwk, alg: "ES256" })],
      ["kty EC", JSON.stringify({ ...baseJwk, kty: "EC" })],
      ["kty oct", JSON.stringify({ ...baseJwk, kty: "oct" })],
      ["malformed", "{not-json"],
      [
        "oversized",
        JSON.stringify({ ...baseJwk, n: "A".repeat(17_000) }),
      ],
      ["small key", JSON.stringify({ ...baseJwk, n: "AQAB", d: "AQAB" })],
      [
        "128-byte leading-zero modulus",
        JSON.stringify({
          ...baseJwk,
          n: Buffer.concat([
            Buffer.from([0]),
            Buffer.alloc(127, 0xff),
          ]).toString("base64url"),
        }),
      ],
    ];
    try {
      for (const [label, value] of invalidJwkValues) {
        process.env[GENERIC_OAUTH_CLIENT_ASSERTION_JWK_ENV] = value;
        expect(() => referenceProfile(cloneCallbacks() as never), label).toThrow(
          /privateKeyJwkEnv|RSA|RS256|base64|bounds|key|JSON/i,
        );
        expect(
          () => renderBloodHostConfig(cloneCallbacks() as never),
          label,
        ).toThrow(/privateKeyJwkEnv|RSA|RS256|base64|bounds|key|JSON/i);
      }
    } finally {
      if (originalJwkEnv === undefined) {
        delete process.env[GENERIC_OAUTH_CLIENT_ASSERTION_JWK_ENV];
      } else {
        process.env[GENERIC_OAUTH_CLIENT_ASSERTION_JWK_ENV] = originalJwkEnv;
      }
    }

    const rendered = renderBloodHostConfig(genericOAuthProfile);
    expect(rendered).toContain("generic_oauth = true");
    expect(rendered).toContain("[auth.generic_oauth]");
    expect(rendered).toContain("[[auth.generic_oauth.providers]]");
    for (const preset of GENERIC_OAUTH_PRESET_NAMES) {
      expect(rendered).toContain(`preset = "${preset}"`);
    }
    expect(rendered).not.toContain(GENERIC_OAUTH_CLIENT_SECRET);
    expect(rendered).toContain("client_secret_env =");

    const callbacksEmbedded = renderBloodHostConfig(
      genericOAuthCallbacksProfile,
    );
    const callbacksStandalone = renderBloodHostConfig(
      genericOAuthCallbacksProfile,
      { includeProbeFixtures: false },
    );
    expect(callbacksEmbedded).toContain("genericOAuth.getToken");
    expect(callbacksEmbedded).toContain(
      "[auth.generic_oauth.providers.get_token]",
    );
    expect(callbacksStandalone).not.toContain("genericOAuth.getToken");
    expect(callbacksStandalone).not.toContain(
      "[auth.generic_oauth.providers.get_token]",
    );
    expect(callbacksStandalone).not.toContain(
      "[auth.generic_oauth.providers.get_user_info]",
    );
    expect(callbacksStandalone).not.toContain(
      "[auth.generic_oauth.providers.map_profile_to_user]",
    );
    expect(callbacksStandalone).not.toContain(
      "[auth.generic_oauth.providers.refresh_token_params_fixture]",
    );
    expect(callbacksStandalone).toContain("[[auth.generic_oauth.providers]]");

    const defaultStandalone = renderBloodHostConfig(genericOAuthProfile, {
      includeProbeFixtures: false,
    });
    expect(defaultStandalone).toContain(
      "[auth.generic_oauth.providers.refresh_token_params]",
    );
    expect(defaultStandalone).toContain('account_subject_source = "field"');
    expect(defaultStandalone).not.toContain(
      "[auth.generic_oauth.providers.refresh_token_params_fixture]",
    );
    expect(defaultStandalone).not.toContain(
      "[auth.generic_oauth.providers.get_token]",
    );
    expect(defaultStandalone).not.toContain(
      "[auth.generic_oauth.providers.get_user_info]",
    );
    expect(defaultStandalone).not.toContain(
      "[auth.generic_oauth.providers.map_profile_to_user]",
    );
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

  it(
    "rejects invalid generic OAuth TOML at startup without leaking secrets",
    async () => {
      const hosts = await ensureBloodHosts();
      const directory = await mkdtemp("/tmp/opencode/generic-oauth-startup-");
      const secret = randomBytes(24).toString("hex");
      const clientSecret = randomBytes(24).toString("hex");
      const dbPassword = "synthetic-generic-startup-password";
      const base = renderBloodHostConfig(genericOAuthDisabledProfile);
      const enabledBase = base.replace(
        "generic_oauth = false",
        "generic_oauth = true",
      );
      const providerTable = (lines: string[]): string =>
        `\n[[auth.generic_oauth.providers]]\n${lines.join("\n")}\n`;
      const startupToml = (lines: string[], extra = ""): string =>
        `${enabledBase}\n[auth.generic_oauth]\nenabled = true\n${extra}${providerTable(lines)}`;
      const startupJwkBase = JSON.parse(
        process.env[GENERIC_OAUTH_CLIENT_ASSERTION_JWK_ENV] ?? "{}",
      ) as Record<string, unknown>;
      const startupJwkEnv = "BLOOD_TEST_GENERIC_STARTUP_CLIENT_ASSERTION_JWK";
      const startupJwkCase = (
        label: string,
        jwk: string,
      ): {
        label: string;
        toml: string;
        code: string;
        env: Record<string, string>;
      } => ({
        label,
        toml: startupToml([
          'provider_id = "startup"',
          'client_id_env = "BLOOD_TEST_GENERIC_STARTUP_CLIENT_ID"',
          'token_endpoint_auth = "private_key_jwt"',
          `client_assertion_private_key_jwk_env = "${startupJwkEnv}"`,
        ]),
        code: "invalid_config",
        env: {
          BLOOD_TEST_GENERIC_STARTUP_CLIENT_ID: "synthetic-startup-client-id",
          [startupJwkEnv]: jwk,
        },
      });
      const cases: Array<{
        label: string;
        toml: string;
        code: string;
        env?: Record<string, string>;
        unset?: string;
        standaloneOnly?: boolean;
      }> = [
        {
          label: "unknown-provider-option",
          toml: startupToml([
            'provider_id = "startup"',
            'client_id_env = "BLOOD_TEST_GENERIC_STARTUP_CLIENT_ID"',
            'client_secret_env = "BLOOD_TEST_GENERIC_STARTUP_CLIENT_SECRET"',
            "unknown_option = true",
          ]),
          code: "unknown_config_key",
          env: {
            BLOOD_TEST_GENERIC_STARTUP_CLIENT_ID: "synthetic-startup-client-id",
            BLOOD_TEST_GENERIC_STARTUP_CLIENT_SECRET: clientSecret,
          },
        },
        {
          label: "missing-client-secret-env",
          toml: startupToml([
            'provider_id = "startup"',
            'client_id_env = "BLOOD_TEST_GENERIC_STARTUP_CLIENT_ID"',
            'client_secret_env = "BLOOD_TEST_GENERIC_STARTUP_CLIENT_SECRET"',
          ]),
          code: "missing_oauth_config",
          env: {
            BLOOD_TEST_GENERIC_STARTUP_CLIENT_ID: "synthetic-startup-client-id",
          },
          unset: "BLOOD_TEST_GENERIC_STARTUP_CLIENT_SECRET",
        },
        {
          label: "invalid-provider-endpoint",
          toml: startupToml([
            'provider_id = "startup"',
            'client_id_env = "BLOOD_TEST_GENERIC_STARTUP_CLIENT_ID"',
            'client_secret_env = "BLOOD_TEST_GENERIC_STARTUP_CLIENT_SECRET"',
            'authorization_url_env = "BLOOD_TEST_GENERIC_STARTUP_BAD_ENDPOINT"',
          ]),
          code: "invalid_oauth_config",
          env: {
            BLOOD_TEST_GENERIC_STARTUP_CLIENT_ID: "synthetic-startup-client-id",
            BLOOD_TEST_GENERIC_STARTUP_CLIENT_SECRET: clientSecret,
            BLOOD_TEST_GENERIC_STARTUP_BAD_ENDPOINT:
              "http://insecure.example.test/authorize",
          },
        },
        {
          label: "none-with-secret",
          toml: startupToml([
            'provider_id = "startup"',
            'client_id_env = "BLOOD_TEST_GENERIC_STARTUP_CLIENT_ID"',
            'client_secret_env = "BLOOD_TEST_GENERIC_STARTUP_CLIENT_SECRET"',
            'token_endpoint_auth = "none"',
          ]),
          code: "invalid_config",
          env: {
            BLOOD_TEST_GENERIC_STARTUP_CLIENT_ID: "synthetic-startup-client-id",
            BLOOD_TEST_GENERIC_STARTUP_CLIENT_SECRET: clientSecret,
          },
        },
        {
          label: "basic-without-secret",
          toml: startupToml([
            'provider_id = "startup"',
            'client_id_env = "BLOOD_TEST_GENERIC_STARTUP_CLIENT_ID"',
            'token_endpoint_auth = "client_secret_basic"',
          ]),
          code: "invalid_config",
          env: {
            BLOOD_TEST_GENERIC_STARTUP_CLIENT_ID: "synthetic-startup-client-id",
          },
          unset: "BLOOD_TEST_GENERIC_STARTUP_CLIENT_SECRET",
        },
        {
          label: "jwt-without-assertion",
          toml: startupToml([
            'provider_id = "startup"',
            'client_id_env = "BLOOD_TEST_GENERIC_STARTUP_CLIENT_ID"',
            'token_endpoint_auth = "private_key_jwt"',
          ]),
          code: "invalid_config",
          env: {
            BLOOD_TEST_GENERIC_STARTUP_CLIENT_ID: "synthetic-startup-client-id",
          },
          unset: "BLOOD_TEST_GENERIC_STARTUP_CLIENT_SECRET",
        },
        {
          label: "unknown-preset",
          toml: startupToml([
            'provider_id = "startup"',
            'preset = "unknown-preset"',
            'client_id_env = "BLOOD_TEST_GENERIC_STARTUP_CLIENT_ID"',
            'client_secret_env = "BLOOD_TEST_GENERIC_STARTUP_CLIENT_SECRET"',
          ]),
          code: "invalid_config",
          env: {
            BLOOD_TEST_GENERIC_STARTUP_CLIENT_ID: "synthetic-startup-client-id",
            BLOOD_TEST_GENERIC_STARTUP_CLIENT_SECRET: clientSecret,
          },
        },
        {
          label: "auth0-without-domain",
          toml: startupToml([
            'provider_id = "startup"',
            'preset = "auth0"',
            'client_id_env = "BLOOD_TEST_GENERIC_STARTUP_CLIENT_ID"',
            'client_secret_env = "BLOOD_TEST_GENERIC_STARTUP_CLIENT_SECRET"',
          ]),
          code: "invalid_config",
          env: {
            BLOOD_TEST_GENERIC_STARTUP_CLIENT_ID: "synthetic-startup-client-id",
            BLOOD_TEST_GENERIC_STARTUP_CLIENT_SECRET: clientSecret,
          },
        },
        {
          label: "keycloak-without-issuer",
          toml: startupToml([
            'provider_id = "startup"',
            'preset = "keycloak"',
            'client_id_env = "BLOOD_TEST_GENERIC_STARTUP_CLIENT_ID"',
            'client_secret_env = "BLOOD_TEST_GENERIC_STARTUP_CLIENT_SECRET"',
          ]),
          code: "invalid_config",
          env: {
            BLOOD_TEST_GENERIC_STARTUP_CLIENT_ID: "synthetic-startup-client-id",
            BLOOD_TEST_GENERIC_STARTUP_CLIENT_SECRET: clientSecret,
          },
        },
        {
          label: "microsoft-invalid-tenant",
          toml: startupToml([
            'provider_id = "startup"',
            'preset = "microsoftEntraId"',
            'tenant_id = "common"',
            'client_id_env = "BLOOD_TEST_GENERIC_STARTUP_CLIENT_ID"',
            'client_secret_env = "BLOOD_TEST_GENERIC_STARTUP_CLIENT_SECRET"',
          ]),
          code: "invalid_config",
          env: {
            BLOOD_TEST_GENERIC_STARTUP_CLIENT_ID: "synthetic-startup-client-id",
            BLOOD_TEST_GENERIC_STARTUP_CLIENT_SECRET: clientSecret,
          },
        },
        {
          label: "negative-token-fixture-expiry",
          toml: startupToml([
            'provider_id = "startup"',
            'client_id_env = "BLOOD_TEST_GENERIC_STARTUP_CLIENT_ID"',
            'client_secret_env = "BLOOD_TEST_GENERIC_STARTUP_CLIENT_SECRET"',
            "[auth.generic_oauth.providers.get_token]",
            "expires_in = -1",
          ]),
          code: "invalid_config",
          env: {
            BLOOD_TEST_GENERIC_STARTUP_CLIENT_ID: "synthetic-startup-client-id",
            BLOOD_TEST_GENERIC_STARTUP_CLIENT_SECRET: clientSecret,
          },
        },
        {
          label: "require-verification-without-discovery",
          toml: startupToml([
            'provider_id = "startup"',
            'client_id_env = "BLOOD_TEST_GENERIC_STARTUP_CLIENT_ID"',
            'client_secret_env = "BLOOD_TEST_GENERIC_STARTUP_CLIENT_SECRET"',
            "require_id_token_verification = true",
          ]),
          code: "invalid_config",
          env: {
            BLOOD_TEST_GENERIC_STARTUP_CLIENT_ID: "synthetic-startup-client-id",
            BLOOD_TEST_GENERIC_STARTUP_CLIENT_SECRET: clientSecret,
          },
        },
        {
          label: "disabled-feature-with-enabled-table",
          toml: `${base}\n[auth.generic_oauth]\nenabled = true\n${providerTable([
            'provider_id = "startup"',
            'client_id_env = "BLOOD_TEST_GENERIC_STARTUP_CLIENT_ID"',
            'client_secret_env = "BLOOD_TEST_GENERIC_STARTUP_CLIENT_SECRET"',
          ])}`,
          code: "invalid_config",
          env: {
            BLOOD_TEST_GENERIC_STARTUP_CLIENT_ID: "synthetic-startup-client-id",
            BLOOD_TEST_GENERIC_STARTUP_CLIENT_SECRET: clientSecret,
          },
        },
        {
          ...startupJwkCase(
            "jwk-alg-rs512",
            JSON.stringify({ ...startupJwkBase, alg: "RS512" }),
          ),
        },
        {
          ...startupJwkCase(
            "jwk-alg-ps256",
            JSON.stringify({ ...startupJwkBase, alg: "PS256" }),
          ),
        },
        {
          ...startupJwkCase(
            "jwk-alg-es256",
            JSON.stringify({ ...startupJwkBase, alg: "ES256" }),
          ),
        },
        {
          ...startupJwkCase(
            "jwk-kty-ec",
            JSON.stringify({ ...startupJwkBase, kty: "EC" }),
          ),
        },
        {
          ...startupJwkCase(
            "jwk-kty-oct",
            JSON.stringify({ ...startupJwkBase, kty: "oct" }),
          ),
        },
        {
          ...startupJwkCase("jwk-malformed", "{not-json"),
        },
        {
          ...startupJwkCase(
            "jwk-oversized",
            JSON.stringify({ ...startupJwkBase, n: "A".repeat(17_000) }),
          ),
        },
        {
          ...startupJwkCase(
            "jwk-small-key",
            JSON.stringify({ ...startupJwkBase, n: "AQAB", d: "AQAB" }),
          ),
        },
        {
          label: "standalone-get-token-fixture",
          toml: startupToml([
            'provider_id = "startup"',
            'client_id_env = "BLOOD_TEST_GENERIC_STARTUP_CLIENT_ID"',
            'client_secret_env = "BLOOD_TEST_GENERIC_STARTUP_CLIENT_SECRET"',
            "[auth.generic_oauth.providers.get_token]",
            'access_token = "fixture-access"',
          ]),
          code: "probe_only_config",
          env: {
            BLOOD_TEST_GENERIC_STARTUP_CLIENT_ID: "synthetic-startup-client-id",
            BLOOD_TEST_GENERIC_STARTUP_CLIENT_SECRET: clientSecret,
          },
          standaloneOnly: true,
        },
        {
          label: "standalone-get-user-info-fixture",
          toml: startupToml([
            'provider_id = "startup"',
            'client_id_env = "BLOOD_TEST_GENERIC_STARTUP_CLIENT_ID"',
            'client_secret_env = "BLOOD_TEST_GENERIC_STARTUP_CLIENT_SECRET"',
            "[auth.generic_oauth.providers.get_user_info]",
            'profile_json = "{}"',
          ]),
          code: "probe_only_config",
          env: {
            BLOOD_TEST_GENERIC_STARTUP_CLIENT_ID: "synthetic-startup-client-id",
            BLOOD_TEST_GENERIC_STARTUP_CLIENT_SECRET: clientSecret,
          },
          standaloneOnly: true,
        },
        {
          label: "standalone-map-profile-fixture",
          toml: startupToml([
            'provider_id = "startup"',
            'client_id_env = "BLOOD_TEST_GENERIC_STARTUP_CLIENT_ID"',
            'client_secret_env = "BLOOD_TEST_GENERIC_STARTUP_CLIENT_SECRET"',
            "[auth.generic_oauth.providers.map_profile_to_user]",
            'name = "Mapped"',
          ]),
          code: "probe_only_config",
          env: {
            BLOOD_TEST_GENERIC_STARTUP_CLIENT_ID: "synthetic-startup-client-id",
            BLOOD_TEST_GENERIC_STARTUP_CLIENT_SECRET: clientSecret,
          },
          standaloneOnly: true,
        },
        {
          label: "standalone-refresh-fixture",
          toml: startupToml([
            'provider_id = "startup"',
            'client_id_env = "BLOOD_TEST_GENERIC_STARTUP_CLIENT_ID"',
            'client_secret_env = "BLOOD_TEST_GENERIC_STARTUP_CLIENT_SECRET"',
            "[auth.generic_oauth.providers.refresh_token_params_fixture]",
            'kind = "header_scope"',
            'header = "x-active-org"',
          ]),
          code: "probe_only_config",
          env: {
            BLOOD_TEST_GENERIC_STARTUP_CLIENT_ID: "synthetic-startup-client-id",
            BLOOD_TEST_GENERIC_STARTUP_CLIENT_SECRET: clientSecret,
          },
          standaloneOnly: true,
        },
        {
          label: "probe-only-callback-effect",
          toml: renderBloodHostConfig(genericOAuthCallbacksProfile),
          code: "probe_only_config",
          standaloneOnly: true,
        },
      ];
      try {
        for (const entry of cases) {
          const configPath = join(directory, `${entry.label}.toml`);
          await writeFile(configPath, entry.toml, {
            encoding: "utf8",
            mode: 0o600,
          });
          const env: NodeJS.ProcessEnv = {
            ...process.env,
            ...(entry.env ?? {}),
            BETTER_AUTH_URL: "http://127.0.0.1:4317",
            BETTER_AUTH_SECRET: secret,
            DATABASE_URL: `postgresql://postgres:${dbPassword}@127.0.0.1:1/synthetic`,
          };
          delete env.BETTER_AUTH_SECRETS;
          if (entry.unset) delete env[entry.unset];
          for (const binary of [hosts.probe, hosts.server]) {
            if (entry.standaloneOnly && binary === hosts.probe) {
              continue;
            }
            const result = await runProcess(binary, ["serve", configPath], env);
            expect(result.code, entry.label).not.toBe(0);
            const combined = `${result.stdout}\n${result.stderr}`;
            expect(combined, entry.label).toContain(entry.code);
            expect(combined, entry.label).not.toContain(secret);
            expect(combined, entry.label).not.toContain(clientSecret);
            expect(combined, entry.label).not.toContain(dbPassword);
          }
        }
      } finally {
        await rm(directory, { recursive: true, force: true });
      }
    },
    { timeout: 360_000 },
  );
});
