import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "bun:test";
import { renderBloodHostConfig } from "../harness/blood.js";
import { closeDatabaseFixture } from "../harness/database.js";
import { ensureBloodHosts } from "../harness/probes.js";
import { runPair, scenario, type Pair, type Side } from "../harness/pair.js";
import { startSocialPeer, type SocialPeer } from "../harness/social-peer.js";
import {
  SOCIAL_AUTHORIZE_PKCE,
  SOCIAL_BASIC_AUTH_PROVIDERS,
  SOCIAL_CLIENT_KEY_PROVIDERS,
  SOCIAL_PROVIDER_KEYS,
  SOCIAL_TOKEN_CODE_VERIFIER,
  socialDefaultScopeText,
  socialProfileFixture,
} from "../harness/social-providers.js";
import {
  SOCIAL_ENV,
  SOCIAL_TRUST_ROOTS_ENV,
  socialCloudflarePostProfile,
  socialDisabledProfile,
  socialOneTapClientIdProfile,
  socialOneTapDisableImplicitSignUpProfile,
  socialOneTapDisableSignUpProfile,
  socialSecretlessProfile,
  socialWildcardHdProfile,
} from "../profiles/social.js";

const CLIENT_ID = "synthetic-social-client-id";
const CLIENT_SECRET = randomBytes(24).toString("hex");
const TIKTOK_CLIENT_KEY = "synthetic-tiktok-client-key";

let peer: SocialPeer | null = null;

beforeAll(async () => {
  peer = await startSocialPeer({
    clientId: CLIENT_ID,
    clientSecret: CLIENT_SECRET,
    clientKey: TIKTOK_CLIENT_KEY,
    googleHd: "company.test",
    cognitoRegion: "us-east-1",
    cognitoUserPoolId: "us-east-1_example",
  });
  process.env[SOCIAL_TRUST_ROOTS_ENV] = peer.caPath;
  for (const provider of SOCIAL_PROVIDER_KEYS) {
    const env = SOCIAL_ENV[provider]!;
    const endpoints = peer.endpoints(provider);
    process.env[env.clientId] = CLIENT_ID;
    process.env[env.clientSecret] = CLIENT_SECRET;
    if (env.clientKey) process.env[env.clientKey] = TIKTOK_CLIENT_KEY;
    process.env[env.authorizeUrl] = endpoints.authorizeUrl;
    process.env[env.tokenUrl] = endpoints.tokenUrl;
    process.env[env.userUrl] = endpoints.userUrl;
    process.env[env.emailsUrl] = endpoints.emailsUrl;
    process.env[env.jwksUrl] = endpoints.jwksUrl;
    process.env[env.verifyUrl] = endpoints.verifyUrl;
    process.env[env.photoUrl] = endpoints.photoUrl;
    process.env[env.debugTokenUrl] = endpoints.debugTokenUrl;
    process.env[env.refreshUrl] = endpoints.refreshUrl;
  }
});

afterAll(async () => {
  const errors: unknown[] = [];
  for (const provider of SOCIAL_PROVIDER_KEYS) {
    const env = SOCIAL_ENV[provider]!;
    for (const value of Object.values(env)) {
      delete process.env[value];
    }
  }
  delete process.env[SOCIAL_TRUST_ROOTS_ENV];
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

function requirePeer(): SocialPeer {
  if (!peer) throw new Error("social peer is not started");
  return peer;
}

async function postJson(
  side: Side,
  origin: string,
  path: string,
  body: object,
): Promise<Response> {
  return await side.request(path, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      origin,
    },
    body: JSON.stringify(body),
  });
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

function expectedAccountScope(scope: string): string {
  return scope
    .trim()
    .split(/\s+/)
    .filter((part) => part.length > 0)
    .join(",");
}

scenario("social", async (s) => {
  const socialPeer = requirePeer();
  for (const provider of SOCIAL_PROVIDER_KEYS) {
    socialPeer.reset();
    await s.db.query(
      'TRUNCATE "public"."account", "public"."user", "public"."session", "public"."verification" CASCADE',
    );
    const fixture = socialProfileFixture(provider);
    const start = await postJson(
      s.a,
      s.profile.origin,
      "/sign-in/social",
      {
        provider,
        callbackURL: "/done",
        disableRedirect: true,
      },
    );
    expect(start.status, provider).toBe(200);
    const startBody = (await start.json()) as {
      url?: string;
      redirect?: boolean;
    };
    expect(startBody.redirect, provider).toBe(false);
    expect(typeof startBody.url, provider).toBe("string");
    const startUrl = new URL(startBody.url!);
    const peerEndpoint = new URL(socialPeer.endpoints(provider).authorizeUrl);
    expect(startUrl.origin, provider).toBe(peerEndpoint.origin);
    expect(startUrl.pathname, provider).toBe(peerEndpoint.pathname);

    const expectedScope = socialDefaultScopeText(provider);
    expect(startUrl.searchParams.get("scope") ?? "", provider).toBe(
      expectedScope,
    );
    const clientParam = SOCIAL_CLIENT_KEY_PROVIDERS.has(provider)
      ? "client_key"
      : provider === "wechat"
        ? "appid"
        : "client_id";
    expect(startUrl.searchParams.get(clientParam), provider).toBe(
      provider === "tiktok" ? TIKTOK_CLIENT_KEY : CLIENT_ID,
    );
    expect(startUrl.searchParams.get("redirect_uri"), provider).toBe(
      `${s.profile.origin}${s.profile.basePath}/callback/${provider}`,
    );
    expect(startUrl.searchParams.get("response_type"), provider).toBe(
      provider === "apple" ? "code id_token" : "code",
    );
    const state = startUrl.searchParams.get("state") ?? "";
    expect(state, provider).toMatch(/^[A-Za-z0-9_-]{32}$/);
    if (SOCIAL_AUTHORIZE_PKCE.has(provider)) {
      expect(startUrl.searchParams.get("code_challenge_method"), provider).toBe(
        "S256",
      );
      expect(startUrl.searchParams.get("code_challenge"), provider).toMatch(
        /^[A-Za-z0-9_-]{43}$/,
      );
    } else {
      expect(startUrl.searchParams.has("code_challenge_method"), provider).toBe(
        false,
      );
    }

    const auth = socialPeer.authorizeFromUrl(provider, startBody.url!);
    expect(auth.state, provider).toBe(state);
    const callback = await s.b.get(
      `/callback/${provider}?code=${encodeURIComponent(auth.code)}&state=${encodeURIComponent(state)}`,
    );
    expect(callback.status, provider).toBe(302);
    expect(callback.headers.get("location"), provider).toBe("/done");

    const sessionResponse = await s.a.get("/get-session");
    expect(sessionResponse.status, provider).toBe(200);
    const sessionBody = (await sessionResponse.json()) as {
      user?: { id?: string; email?: string; name?: string };
    };
    const users = await userRows(s);
    expect(users, provider).toHaveLength(1);
    const user = users[0]!;
    const accounts = await accountRows(s);
    expect(accounts, provider).toHaveLength(1);
    const account = accounts[0]!;
    expect(sessionBody.user?.id, provider).toBe(String(account.userId));
    expect(account.userId, provider).toBe(user.id);
    expect(account.providerId, provider).toBe(provider);
    expect(account.accountId, provider).toBe(fixture.subject);
    expect(user.email, provider).toBe(fixture.email);
    expect(user.name, provider).toBe(fixture.name);
    expect(user.emailVerified, provider).toBe(fixture.emailVerified);
    expect(user.image ?? null, provider).toBe(fixture.image);
    expect(account.accessToken, provider).toBe(socialPeer.accessTokens[0]);
    expect(account.refreshToken, provider).toBe(socialPeer.refreshTokens[0]);
    expect(account.scope, provider).toBe(expectedAccountScope(auth.scope));

    const tokenRequests = socialPeer.tokenRequests.filter(
      (entry) => entry.provider === provider,
    );
    expect(tokenRequests, provider).toHaveLength(1);
    const tokenRequest = tokenRequests[0]!;
    if (provider === "wechat") {
      expect(tokenRequest.method, provider).toBe("GET");
      expect(tokenRequest.query.appid, provider).toBe(CLIENT_ID);
      expect(tokenRequest.query.secret, provider).toBe(CLIENT_SECRET);
      expect(tokenRequest.query.code, provider).toBe(auth.code);
      expect(tokenRequest.query.grant_type, provider).toBe("authorization_code");
    } else {
      expect(tokenRequest.method, provider).toBe("POST");
      expect(tokenRequest.body.grant_type, provider).toBe("authorization_code");
      expect(tokenRequest.body.code, provider).toBe(auth.code);
      expect(tokenRequest.body.redirect_uri, provider).toBe(
        `${s.profile.origin}${s.profile.basePath}/callback/${provider}`,
      );
      if (provider === "tiktok") {
        expect(tokenRequest.body.client_key, provider).toBe(TIKTOK_CLIENT_KEY);
        expect(tokenRequest.body.client_secret, provider).toBe(CLIENT_SECRET);
        expect(tokenRequest.body.client_id, provider).toBeUndefined();
      } else if (SOCIAL_BASIC_AUTH_PROVIDERS.has(provider)) {
        expect(tokenRequest.headers.authorization, provider).toMatch(
          /^Basic /,
        );
        expect(tokenRequest.body.client_secret, provider).toBeUndefined();
      } else {
        expect(tokenRequest.body.client_id, provider).toBe(CLIENT_ID);
        expect(tokenRequest.body.client_secret, provider).toBe(CLIENT_SECRET);
      }
      if (SOCIAL_TOKEN_CODE_VERIFIER.has(provider)) {
        expect(tokenRequest.body.code_verifier, provider).toMatch(
          /^[A-Za-z0-9_-]{128}$/,
        );
      } else {
        expect(tokenRequest.body.code_verifier, provider).toBeUndefined();
      }
    }

    const userRequests = socialPeer.userRequests.filter(
      (entry) => entry.provider === provider,
    );
    const idTokenOnly = new Set([
      "apple",
      "google",
      "cognito",
      "paybin",
      "twitch",
    ]);
    const expectedUserRequests = idTokenOnly.has(provider)
      ? 0
      : provider === "facebook" ||
          provider === "github" ||
          provider === "twitter"
        ? 2
        : 1;
    expect(userRequests, provider).toHaveLength(expectedUserRequests);
    const accessToken = socialPeer.accessTokens[0]!;
    for (const request of userRequests) {
      if (provider === "facebook" && request.path.endsWith("/debug-token")) {
        expect(request.query.input_token, provider).toBe(accessToken);
        expect(request.query.access_token, provider).toBe(
          `${CLIENT_ID}|${CLIENT_SECRET}`,
        );
      } else if (provider === "wechat") {
        expect(request.query.access_token, provider).toBe(accessToken);
      } else if (provider === "vk") {
        expect(request.body.access_token, provider).toBe(accessToken);
      } else {
        expect(request.headers.authorization, provider).toBe(
          `Bearer ${accessToken}`,
        );
      }
    }

    const refresh = await postJson(
      s.a,
      s.profile.origin,
      "/refresh-token",
      { accountId: account.id },
    );
    if (provider === "vercel") {
      expect(refresh.status, provider).toBe(400);
      const refreshError = (await refresh.json()) as {
        code?: string;
        message?: string;
      };
      expect(refreshError.code, provider).toBe("TOKEN_REFRESH_NOT_SUPPORTED");
      expect(refreshError.message, provider).toContain("vercel");
      expect(
        socialPeer.tokenRequests.filter((entry) => entry.provider === provider),
        provider,
      ).toHaveLength(1);
    } else {
      expect(refresh.status, provider).toBe(200);
      const refreshBody = (await refresh.json()) as Record<string, unknown>;
      const refreshedAccess =
        socialPeer.accessTokens[socialPeer.accessTokens.length - 1]!;
      expect(refreshBody.accessToken, provider).toBe(refreshedAccess);
      expect(refreshBody.refreshToken, provider).toBe(
        socialPeer.refreshTokens[0],
      );
      const allTokenRequests = socialPeer.tokenRequests.filter(
        (entry) => entry.provider === provider,
      );
      expect(allTokenRequests, provider).toHaveLength(2);
      const refreshRequest = allTokenRequests[1]!;
      expect(refreshRequest.path, provider).toMatch(/\/(token|refresh)$/);
      if (provider === "wechat") {
        expect(refreshRequest.method, provider).toBe("GET");
        expect(refreshRequest.query.appid, provider).toBe(CLIENT_ID);
        expect(refreshRequest.query.secret, provider).toBeUndefined();
        expect(refreshRequest.query.grant_type, provider).toBe("refresh_token");
        expect(refreshRequest.query.refresh_token, provider).toBe(
          socialPeer.refreshTokens[0],
        );
      } else {
        expect(refreshRequest.method, provider).toBe("POST");
        expect(refreshRequest.body.grant_type, provider).toBe("refresh_token");
        expect(refreshRequest.body.refresh_token, provider).toBe(
          socialPeer.refreshTokens[0],
        );
        if (provider === "tiktok") {
          expect(refreshRequest.body.client_key, provider).toBe(
            TIKTOK_CLIENT_KEY,
          );
          expect(refreshRequest.body.client_secret, provider).toBe(
            CLIENT_SECRET,
          );
          expect(refreshRequest.body.client_id, provider).toBeUndefined();
        } else if (
          SOCIAL_BASIC_AUTH_PROVIDERS.has(provider) &&
          provider !== "notion"
        ) {
          expect(refreshRequest.headers.authorization, provider).toMatch(
            /^Basic /,
          );
          expect(refreshRequest.body.client_secret, provider).toBeUndefined();
        } else {
          expect(refreshRequest.body.client_id, provider).toBe(CLIENT_ID);
          expect(refreshRequest.body.client_secret, provider).toBe(
            CLIENT_SECRET,
          );
        }
      }
    }
  }
});

scenario("social one tap wrong audience", async (s) => {
  const socialPeer = requirePeer();
  socialPeer.reset();
  const invalidJson = await s.a.request("/one-tap/callback", {
    method: "POST",
    headers: {
      "content-type": "application/json",
      origin: s.profile.origin,
    },
    body: "not-json",
  });
  expect(invalidJson.status).toBe(400);
  expect(await invalidJson.json()).toEqual({
    message: "Invalid JSON in request body",
    code: "BAD_REQUEST",
  });
  const missingToken = await postJson(s.a, s.profile.origin, "/one-tap/callback", {});
  expect(missingToken.status).toBe(400);
  expect(await missingToken.json()).toEqual({
    message: "[body.idToken] Invalid input: expected string, received undefined",
    code: "VALIDATION_ERROR",
  });
  const numberToken = await postJson(s.a, s.profile.origin, "/one-tap/callback", {
    idToken: 42,
  });
  expect(numberToken.status).toBe(400);
  expect(await numberToken.json()).toEqual({
    message: "[body.idToken] Invalid input: expected string, received number",
    code: "VALIDATION_ERROR",
  });
  const emptyToken = await postJson(s.a, s.profile.origin, "/one-tap/callback", {
    idToken: "",
  });
  expect(emptyToken.status).toBe(400);
  expect(await emptyToken.json()).toEqual({ message: "invalid id token" });
  const badCallback = await postJson(
    s.a,
    s.profile.origin,
    "/one-tap/callback",
    { idToken: "stub", callbackURL: 42 },
  );
  expect(badCallback.status).toBe(400);
  expect(await badCallback.json()).toMatchObject({
    message: "Invalid callbackURL: expected a string",
  });
  const token = socialPeer.issueGoogleIdToken({
    audience: "other-google-client",
    hd: "company.test",
  });
  const bad = await postJson(s.a, s.profile.origin, "/one-tap/callback", {
    idToken: token,
  });
  expect(bad.status).toBe(400);
  expect(await (await s.b.get("/get-session")).json()).toBeNull();
  expect(await accountRows(s)).toHaveLength(0);
  expect(await userRows(s)).toHaveLength(0);
});

scenario("social one tap accepted and subject linking", async (s) => {
  const socialPeer = requirePeer();
  socialPeer.reset();
  const fixture = socialProfileFixture("google");
  const token = socialPeer.issueGoogleIdToken({
    audience: CLIENT_ID,
    hd: "company.test",
  });
  const accepted = await postJson(s.a, s.profile.origin, "/one-tap/callback", {
    idToken: token,
    callbackURL: "/welcome",
  });
  expect(accepted.status).toBe(200);
  const acceptedBody = (await accepted.json()) as {
    token?: string;
    user?: { id?: string; email?: string };
  };
  expect(typeof acceptedBody.token).toBe("string");
  expect(acceptedBody.user?.email).toBe(fixture.email);
  const session = await s.b.get("/get-session");
  expect(session.status).toBe(200);
  const sessionBody = (await session.json()) as { user?: { id?: string } };
  const accounts = await accountRows(s);
  expect(accounts).toHaveLength(1);
  const account = accounts[0]!;
  expect(account.providerId).toBe("google");
  expect(account.accountId).toBe(fixture.subject);
  expect(sessionBody.user?.id).toBe(String(account.userId));
  expect(acceptedBody.user?.id).toBe(String(account.userId));

  // A second credential with the same Google subject but a different email
  // must resolve through the linked Google subject, not create a new user.
  const returning = socialPeer.issueGoogleIdToken({
    audience: CLIENT_ID,
    sub: fixture.subject,
    email: "changed-google@example.test",
    hd: "company.test",
  });
  const second = await postJson(s.a, s.profile.origin, "/one-tap/callback", {
    idToken: returning,
  });
  expect(second.status).toBe(200);
  const secondBody = (await second.json()) as { user?: { id?: string } };
  expect(secondBody.user?.id).toBe(String(account.userId));
  expect(await userRows(s)).toHaveLength(1);
  expect(await accountRows(s)).toHaveLength(1);
});

scenario("social one tap typed facade", async (s) => {
  const socialPeer = requirePeer();
  socialPeer.reset();
  const token = socialPeer.issueGoogleIdToken({
    audience: CLIENT_ID,
    hd: "company.test",
  });
  const first = (await s.a.direct("oneTap.facade.callback", {
    body: { idToken: token, callbackURL: "/welcome" },
  })) as {
    ok: boolean;
    status: number;
    value?: { token?: string; user?: { id?: string } };
  };
  expect(first.ok).toBe(true);
  expect(first.status).toBe(200);
  expect(typeof first.value?.token).toBe("string");
  const second = (await s.b.direct("oneTap.facade.callback", {
    body: { idToken: token },
  })) as {
    ok: boolean;
    status: number;
    value?: { token?: string; user?: { id?: string } };
  };
  expect(second.ok).toBe(true);
  expect(second.value?.user?.id).toBe(first.value?.user?.id);
  const accounts = await accountRows(s);
  expect(accounts).toHaveLength(1);
  expect(accounts[0]!.userId).toBe(first.value?.user?.id);
  for (const side of [s.a, s.b]) {
    const missingBody = (await side.direct("oneTap.facade.callback", {})) as {
      ok: boolean;
      status: number;
      code?: string;
      message?: string;
    };
    expect(missingBody).toMatchObject({
      ok: false,
      status: 400,
      code: "VALIDATION_ERROR",
      message:
        "[body.idToken] Invalid input: expected string, received undefined",
    });
    const topLevelToken = (await side.direct("oneTap.facade.callback", {
      idToken: token,
    })) as { ok: boolean; status: number; code?: string };
    expect(topLevelToken).toMatchObject({
      ok: false,
      status: 400,
      code: "VALIDATION_ERROR",
    });
    const numberToken = (await side.direct("oneTap.facade.callback", {
      body: { idToken: 42 },
    })) as { ok: boolean; status: number; code?: string; message?: string };
    expect(numberToken).toMatchObject({
      ok: false,
      status: 400,
      code: "VALIDATION_ERROR",
      message: "[body.idToken] Invalid input: expected string, received number",
    });
    const badCallback = (await side.direct("oneTap.facade.callback", {
      body: { idToken: "stub", callbackURL: 42 },
    })) as { ok: boolean; status: number; code?: string; message?: string };
    expect(badCallback).toMatchObject({
      ok: false,
      status: 400,
      code: "VALIDATION_ERROR",
      message:
        "[body.callbackURL] Invalid input: expected string, received number",
    });
    for (const operation of ["jose.rs256Verify", "oneTap.facade.callback"]) {
      expect((await side.get(`/${operation}`)).status).toBe(404);
      expect((await side.post(`/${operation}`, {})).status).toBe(404);
    }
  }
});

scenario("social one tap hosted domain", async (s) => {
  const socialPeer = requirePeer();
  socialPeer.reset();
  const mismatch = socialPeer.issueGoogleIdToken({
    audience: CLIENT_ID,
    hd: "other.test",
  });
  const mismatchResponse = await postJson(
    s.a,
    s.profile.origin,
    "/one-tap/callback",
    { idToken: mismatch },
  );
  expect(mismatchResponse.status).toBe(400);
  const missing = socialPeer.issueGoogleIdToken({
    audience: CLIENT_ID,
    hd: null,
  });
  const missingResponse = await postJson(
    s.a,
    s.profile.origin,
    "/one-tap/callback",
    { idToken: missing },
  );
  expect(missingResponse.status).toBe(400);
  const untrustedCallback = await postJson(
    s.a,
    s.profile.origin,
    "/one-tap/callback",
    {
      idToken: socialPeer.issueGoogleIdToken({
        audience: CLIENT_ID,
        hd: "company.test",
      }),
      callbackURL: "https://untrusted.example.test/callback",
    },
  );
  expect(untrustedCallback.status).toBe(403);
  const untrustedBody = (await untrustedCallback.json()) as { code?: string };
  expect(untrustedBody.code).toBe("INVALID_CALLBACK_URL");
  expect(await (await s.b.get("/get-session")).json()).toBeNull();
  expect(await accountRows(s)).toHaveLength(0);
  expect(await userRows(s)).toHaveLength(0);
});

it(
  "runs secretless Cloudflare/Vercel/Cognito/Microsoft providers",
  async () => {
    await runPair(socialSecretlessProfile, async (s) => {
  const socialPeer = requirePeer();
  for (const provider of ["cloudflare", "vercel", "cognito", "microsoft"] as const) {
    socialPeer.reset();
    await s.db.query(
      'TRUNCATE "public"."account", "public"."user", "public"."session", "public"."verification" CASCADE',
    );
    const fixture = socialProfileFixture(provider);
    const start = await postJson(
      s.a,
      s.profile.origin,
      "/sign-in/social",
      {
        provider,
        callbackURL: "/done",
        disableRedirect: true,
      },
    );
    expect(start.status, provider).toBe(200);
    const startBody = (await start.json()) as { url?: string };
    const auth = socialPeer.authorizeFromUrl(provider, startBody.url!);
    const callback = await s.b.get(
      `/callback/${provider}?code=${encodeURIComponent(auth.code)}&state=${encodeURIComponent(auth.state)}`,
    );
    expect(callback.status, provider).toBe(302);
    expect(callback.headers.get("location"), provider).toBe("/done");
    const accounts = await accountRows(s);
    expect(accounts, provider).toHaveLength(1);
    const account = accounts[0]!;
    expect(account.providerId, provider).toBe(provider);
    expect(account.accountId, provider).toBe(fixture.subject);
    expect(account.accessToken, provider).toBe(socialPeer.accessTokens[0]);
    const tokenRequests = socialPeer.tokenRequests.filter(
      (entry) => entry.provider === provider,
    );
    expect(tokenRequests, provider).toHaveLength(1);
    const tokenRequest = tokenRequests[0]!;
    expect(tokenRequest.method, provider).toBe("POST");
    expect(tokenRequest.body.client_id, provider).toBe(CLIENT_ID);
    expect(tokenRequest.body.client_secret, provider).toBeUndefined();
    expect(tokenRequest.headers.authorization, provider).toBeUndefined();

    const refresh = await postJson(
      s.a,
      s.profile.origin,
      "/refresh-token",
      { accountId: account.id },
    );
    if (provider === "vercel") {
      expect(refresh.status, provider).toBe(400);
      const refreshError = (await refresh.json()) as { code?: string };
      expect(refreshError.code, provider).toBe("TOKEN_REFRESH_NOT_SUPPORTED");
      expect(
        socialPeer.tokenRequests.filter((entry) => entry.provider === provider),
        provider,
      ).toHaveLength(1);
    } else {
      expect(refresh.status, provider).toBe(200);
      const refreshRequests = socialPeer.tokenRequests.filter(
        (entry) => entry.provider === provider,
      );
      expect(refreshRequests, provider).toHaveLength(2);
      const refreshRequest = refreshRequests[1]!;
      expect(refreshRequest.method, provider).toBe("POST");
      expect(refreshRequest.body.grant_type, provider).toBe("refresh_token");
      expect(refreshRequest.body.client_id, provider).toBe(CLIENT_ID);
      expect(refreshRequest.body.client_secret, provider).toBeUndefined();
      expect(refreshRequest.headers.authorization, provider).toBeUndefined();
    }
  }

    });
  },
  { timeout: 600_000 },
);

it(
  "runs Cloudflare client_secret_post token auth with a secret",
  async () => {
    await runPair(socialCloudflarePostProfile, async (s) => {
      const socialPeer = requirePeer();
      socialPeer.reset();
      await s.db.query(
        'TRUNCATE "public"."account", "public"."user", "public"."session", "public"."verification" CASCADE',
      );
      const fixture = socialProfileFixture("cloudflare");
      const start = await postJson(
        s.a,
        s.profile.origin,
        "/sign-in/social",
        {
          provider: "cloudflare",
          callbackURL: "/done",
          disableRedirect: true,
        },
      );
      expect(start.status).toBe(200);
      const startBody = (await start.json()) as { url?: string };
      const auth = socialPeer.authorizeFromUrl("cloudflare", startBody.url!);
      const callback = await s.b.get(
        `/callback/cloudflare?code=${encodeURIComponent(auth.code)}&state=${encodeURIComponent(auth.state)}`,
      );
      expect(callback.status).toBe(302);
      expect(callback.headers.get("location")).toBe("/done");
      const accounts = await accountRows(s);
      expect(accounts).toHaveLength(1);
      const account = accounts[0]!;
      expect(account.providerId).toBe("cloudflare");
      expect(account.accountId).toBe(fixture.subject);
      const tokenRequests = socialPeer.tokenRequests.filter(
        (entry) => entry.provider === "cloudflare",
      );
      expect(tokenRequests).toHaveLength(1);
      const tokenRequest = tokenRequests[0]!;
      expect(tokenRequest.method).toBe("POST");
      expect(tokenRequest.body.client_id).toBe(CLIENT_ID);
      expect(tokenRequest.body.client_secret).toBe(CLIENT_SECRET);
      expect(tokenRequest.headers.authorization).toBeUndefined();
      const refresh = await postJson(
        s.a,
        s.profile.origin,
        "/refresh-token",
        { accountId: account.id },
      );
      expect(refresh.status).toBe(200);
      const refreshRequests = socialPeer.tokenRequests.filter(
        (entry) => entry.provider === "cloudflare",
      );
      expect(refreshRequests).toHaveLength(2);
      const refreshRequest = refreshRequests[1]!;
      expect(refreshRequest.body.grant_type).toBe("refresh_token");
      expect(refreshRequest.body.client_id).toBe(CLIENT_ID);
      expect(refreshRequest.body.client_secret).toBe(CLIENT_SECRET);
      expect(refreshRequest.headers.authorization).toBeUndefined();
    });
  },
  { timeout: 600_000 },
);

scenario("social id token sign-in", async (s) => {
  const socialPeer = requirePeer();
  const supported = [
    "apple",
    "cognito",
    "facebook",
    "google",
    "kakao",
    "line",
    "microsoft",
  ] as const;
  const unsupported = SOCIAL_PROVIDER_KEYS.filter(
    (provider) => !(supported as readonly string[]).includes(provider),
  );
  socialPeer.reset();
  await s.db.query(
    'TRUNCATE "public"."account", "public"."user", "public"."session", "public"."verification" CASCADE',
  );
  for (const provider of unsupported) {
    const response = await postJson(s.a, s.profile.origin, "/sign-in/social", {
      provider,
      callbackURL: "/done",
      idToken: { token: "stub" },
    });
    expect(response.status, provider).toBe(404);
    const body = (await response.json()) as { code?: string; message?: string };
    expect(body.code, provider).toBe("ID_TOKEN_NOT_SUPPORTED");
    expect(body.message, provider).toBe("id_token not supported");
  }
  expect(await userRows(s)).toHaveLength(0);
  expect(await accountRows(s)).toHaveLength(0);

  for (const provider of supported) {
    socialPeer.reset();
    await s.db.query(
      'TRUNCATE "public"."account", "public"."user", "public"."session", "public"."verification" CASCADE',
    );
    const fixture = socialProfileFixture(provider);
    const wrongAudience = socialPeer.issueProviderIdToken(provider, {
      audience: "other-client",
    });
    const rejected = await postJson(s.a, s.profile.origin, "/sign-in/social", {
      provider,
      callbackURL: "/done",
      idToken: { token: wrongAudience },
    });
    expect(rejected.status, provider).toBe(401);
    expect(((await rejected.json()) as { code?: string }).code, provider).toBe(
      "INVALID_TOKEN",
    );
    expect(await accountRows(s), provider).toHaveLength(0);
    expect(await userRows(s), provider).toHaveLength(0);

    if (provider === "google") {
      const wrongHd = socialPeer.issueProviderIdToken("google", {
        hd: "other.test",
      });
      const hdRejected = await postJson(s.a, s.profile.origin, "/sign-in/social", {
        provider: "google",
        callbackURL: "/done",
        idToken: { token: wrongHd },
      });
      expect(hdRejected.status).toBe(401);
      expect(((await hdRejected.json()) as { code?: string }).code).toBe(
        "INVALID_TOKEN",
      );
    }
    if (provider === "facebook") {
      const noAccess = await postJson(s.a, s.profile.origin, "/sign-in/social", {
        provider: "facebook",
        callbackURL: "/done",
        idToken: { token: "opaque-facebook-token" },
      });
      expect(noAccess.status).toBe(401);
      expect(((await noAccess.json()) as { code?: string }).code).toBe(
        "FAILED_TO_GET_USER_INFO",
      );
      const foreignAccess = socialPeer.issueAccessToken("google");
      const foreign = await postJson(s.a, s.profile.origin, "/sign-in/social", {
        provider: "facebook",
        callbackURL: "/done",
        idToken: {
          token: "opaque-facebook-token",
          accessToken: foreignAccess,
        },
      });
      expect(foreign.status).toBe(401);
      expect(((await foreign.json()) as { code?: string }).code).toBe(
        "FAILED_TO_GET_USER_INFO",
      );
      expect(await accountRows(s)).toHaveLength(0);
      expect(await userRows(s)).toHaveLength(0);
    }

    const token = socialPeer.issueProviderIdToken(provider);
    const opaqueAccess =
      provider === "facebook"
        ? socialPeer.issueAccessToken("facebook")
        : undefined;
    const accepted = await postJson(s.a, s.profile.origin, "/sign-in/social", {
      provider,
      callbackURL: "/done",
      idToken: {
        token,
        ...(opaqueAccess ? { accessToken: opaqueAccess } : {}),
      },
    });
    expect(accepted.status, provider).toBe(200);
    const acceptedBody = (await accepted.json()) as {
      redirect?: boolean;
      token?: string;
      user?: {
        id?: string;
        email?: string;
        name?: string;
        emailVerified?: boolean;
      };
    };
    expect(acceptedBody.redirect, provider).toBe(false);
    expect(typeof acceptedBody.token, provider).toBe("string");
    expect(acceptedBody.user?.email, provider).toBe(fixture.email);
    expect(acceptedBody.user?.name, provider).toBe(fixture.name);
    const accounts = await accountRows(s);
    expect(accounts, provider).toHaveLength(1);
    const account = accounts[0]!;
    expect(account.providerId, provider).toBe(provider);
    expect(account.accountId, provider).toBe(fixture.subject);
    expect(account.idToken, provider).toBe(token);
    if (opaqueAccess) {
      expect(account.accessToken, provider).toBe(opaqueAccess);
    } else {
      expect(account.accessToken ?? null, provider).toBeNull();
    }
    expect(acceptedBody.user?.id, provider).toBe(String(account.userId));
    const users = await userRows(s);
    expect(users, provider).toHaveLength(1);
    expect(users[0]!.email, provider).toBe(fixture.email);
    expect(users[0]!.name, provider).toBe(fixture.name);
    expect(users[0]!.emailVerified, provider).toBe(
      ["apple", "cognito", "google", "microsoft"].includes(provider),
    );
    const session = await s.b.get("/get-session");
    expect(session.status, provider).toBe(200);
    expect(
      ((await session.json()) as { user?: { id?: string } }).user?.id,
      provider,
    ).toBe(String(account.userId));

    if (provider === "facebook") {
      socialPeer.reset();
      await s.db.query(
        'TRUNCATE "public"."account", "public"."user", "public"."session", "public"."verification" CASCADE',
      );
      const jws = socialPeer.issueProviderIdToken("facebook");
      const jwsAccepted = await postJson(s.a, s.profile.origin, "/sign-in/social", {
        provider: "facebook",
        callbackURL: "/done",
        idToken: { token: jws },
      });
      expect(jwsAccepted.status).toBe(200);
      const jwsAccounts = await accountRows(s);
      expect(jwsAccounts).toHaveLength(1);
      expect(jwsAccounts[0]!.idToken).toBe(jws);
      expect(jwsAccounts[0]!.accessToken ?? null).toBeNull();
    }
  }
});

scenario("social apple form post", async (s) => {
  const socialPeer = requirePeer();
  socialPeer.reset();
  await s.db.query(
    'TRUNCATE "public"."account", "public"."user", "public"."session", "public"."verification" CASCADE',
  );
  const fixture = socialProfileFixture("apple");
  const start = await postJson(s.a, s.profile.origin, "/sign-in/social", {
    provider: "apple",
    callbackURL: "/done",
    disableRedirect: true,
  });
  expect(start.status).toBe(200);
  const startBody = (await start.json()) as { url?: string };
  const auth = socialPeer.authorizeFromUrl("apple", startBody.url!);
  const userJson = JSON.stringify({
    name: { firstName: "Posted", lastName: "Apple" },
  });
  const post = await s.b.request("/callback/apple", {
    method: "POST",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      origin: s.profile.origin,
    },
    body: `code=${encodeURIComponent(auth.code)}&state=${encodeURIComponent(auth.state)}&user=${encodeURIComponent(userJson)}`,
  });
  expect(post.status).toBe(302);
  const location = post.headers.get("location") ?? "";
  expect(location).toContain(
    `${s.profile.origin}${s.profile.basePath}/callback/apple?`,
  );
  const next = new URL(location);
  expect(next.searchParams.get("user")).toBe(userJson);
  const finish = await s.b.get(`/callback/apple${next.search}`);
  expect(finish.status).toBe(302);
  expect(finish.headers.get("location")).toBe("/done");
  const users = await userRows(s);
  expect(users).toHaveLength(1);
  expect(users[0]!.name).toBe("Posted Apple");
  expect(users[0]!.email).toBe(fixture.email);
  expect(users[0]!.image ?? null).toBeNull();
  const accounts = await accountRows(s);
  expect(accounts).toHaveLength(1);
  expect(accounts[0]!.providerId).toBe("apple");
  expect(accounts[0]!.accountId).toBe(fixture.subject);
  const session = await s.a.get("/get-session");
  expect(session.status).toBe(200);
  expect(
    ((await session.json()) as { user?: { name?: string } }).user?.name,
  ).toBe("Posted Apple");
});

describe("social profile variants and One Tap boundaries", () => {
  it("accepts any Workspace hosted domain for wildcard hd", async () => {
    await runPair(socialWildcardHdProfile, async (s) => {
      const socialPeer = requirePeer();
      socialPeer.reset();
      const token = socialPeer.issueGoogleIdToken({
        audience: CLIENT_ID,
        hd: "any-workspace.test",
      });
      const response = await postJson(s.a, s.profile.origin, "/one-tap/callback", {
        idToken: token,
      });
      expect(response.status).toBe(200);
      const missing = socialPeer.issueGoogleIdToken({
        audience: CLIENT_ID,
        hd: null,
      });
      const missingResponse = await postJson(
        s.a,
        s.profile.origin,
        "/one-tap/callback",
        { idToken: missing },
      );
      expect(missingResponse.status).toBe(400);
    });
  }, { timeout: 600_000 });

  it("uses explicit One Tap clientId as the audience", async () => {
    await runPair(socialOneTapClientIdProfile, async (s) => {
      const socialPeer = requirePeer();
      socialPeer.reset();
      const wrong = await postJson(s.a, s.profile.origin, "/one-tap/callback", {
        idToken: socialPeer.issueGoogleIdToken({
          audience: CLIENT_ID,
          hd: "company.test",
        }),
      });
      expect(wrong.status).toBe(400);
      const accepted = await postJson(s.a, s.profile.origin, "/one-tap/callback", {
        idToken: socialPeer.issueGoogleIdToken({
          audience: "explicit-one-tap-client",
          hd: "company.test",
        }),
      });
      expect(accepted.status).toBe(200);
    });
  }, { timeout: 600_000 });

  it("rejects One Tap sign-up when disabled on the plugin", async () => {
    await runPair(socialOneTapDisableSignUpProfile, async (s) => {
      const socialPeer = requirePeer();
      socialPeer.reset();
      const token = socialPeer.issueGoogleIdToken({
        audience: CLIENT_ID,
        hd: "company.test",
      });
      const response = await postJson(s.a, s.profile.origin, "/one-tap/callback", {
        idToken: token,
      });
      expect(response.status).toBe(401);
      expect(await userRows(s)).toHaveLength(0);
      expect(await accountRows(s)).toHaveLength(0);
    });
  }, { timeout: 600_000 });

  it("ignores provider disableImplicitSignUp for One Tap", async () => {
    await runPair(socialOneTapDisableImplicitSignUpProfile, async (s) => {
      const socialPeer = requirePeer();
      socialPeer.reset();
      const token = socialPeer.issueGoogleIdToken({
        audience: CLIENT_ID,
        hd: "company.test",
      });
      const response = await postJson(s.a, s.profile.origin, "/one-tap/callback", {
        idToken: token,
      });
      expect(response.status).toBe(200);
      expect(await userRows(s)).toHaveLength(1);
      expect(await accountRows(s)).toHaveLength(1);
    });
  }, { timeout: 600_000 });

  it("mounts no One Tap or social provider routes when disabled", async () => {
    await runPair(socialDisabledProfile, async (s) => {
      const oneTap = await postJson(s.a, s.profile.origin, "/one-tap/callback", {
        idToken: "stub",
      });
      expect(oneTap.status).toBe(404);
      const social = await postJson(s.a, s.profile.origin, "/sign-in/social", {
        provider: "google",
        callbackURL: "/done",
        disableRedirect: true,
      });
      expect(social.status).toBe(404);
      const body = (await social.json()) as { code?: string };
      expect(body.code).toBe("PROVIDER_NOT_FOUND");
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
        expect(summary.features).not.toContain("social");
        expect(summary.features).not.toContain("one_tap");
        expect(
          summary.operations.some((op) => op.path === "/one-tap/callback"),
        ).toBe(false);
      }
    });
  }, { timeout: 600_000 });
});

describe("RS256 JOSE primitive compatibility", () => {
  const rfcToken =
    "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.cC4hiUPoj9Eetdgtv3hF80EGrhuB__dzERat0XF9g2VtQgr9PJbu3XOiZj5RZmh7AAuHIm4Bh-0Qc_lF5YKt_O8W2Fp5jujGbds9uJdbF9CUAr7t1dnZcAcQjbKBYNX4BAynRFdiuB--f_nZLgrnbyTyWzO75vRK5h6xBArLIARNPvkSjtQBMHlb1L07Qe7K0GarZRmB_eSN9383LcOLn6_dO--xi12jzDwusC-eOkHWEsqtFZESc6BfI7noOPqvhJ1phCnvWh6IeYI2w9QOYEUipUTI8np6LbgGY9Fs98rqVt5AXLIhWkWywlVmtVrBp0igcN_IoypGlUPQGe77Rw";
  const signatureStart = rfcToken.lastIndexOf(".") + 1;
  const corruptToken =
    rfcToken.slice(0, signatureStart) +
    (rfcToken[signatureStart] === "c" ? "d" : "c") +
    rfcToken.slice(signatureStart + 1);
  const rfcJwks = JSON.stringify({
    keys: [
      {
        kty: "RSA",
        n: "ofgWCuLjybRlzo0tZWJjNiuSfb4p4fAkd_wWJcyQoTbji9k0l8W26mPddxHmfHQp-Vaw-4qPCJrcS2mJPMEzP1Pt0Bm4d4QlL-yRT-SFd2lZS-pCgNMsD1W_YpRPEwOWvG6b32690r2jZ47soMZo9wGzjb_7OMg0LOL-bSf63kpaSHSXndS5z5rexMdbBYUsLA9e-KXBdQOS-UTo7WTBEMa2R2CapHg665xsmtdVMTBQY4uDZlxvb3qCo5ZwKh9kG4LT6_I5IhlJH7aGhyxXFvUK-DWNmoudF8NAco9_h9iaGNj8q2ethFkMLs91kzk2PAcDTW9gb54h4FRWyuXpoQ",
        e: "AQAB",
        kid: "2010-12-29",
        alg: "RS256",
        use: "sig",
      },
    ],
  });

  it("verifies RFC 7515 A.2 and rejects corrupt signatures on both hosts", async () => {
    await runPair(socialDisabledProfile, async (s) => {
      for (const side of [s.a, s.b]) {
        const verified = (await side.direct("jose.rs256Verify", {
          token: rfcToken,
          keys: rfcJwks,
        })) as { ok: boolean; claims?: Record<string, unknown> };
        expect(verified.ok).toBe(true);
        expect(verified.claims?.iss).toBe("joe");
        const corrupt = (await side.direct("jose.rs256Verify", {
          token: corruptToken,
          keys: rfcJwks,
        })) as { ok: boolean; code?: string };
        expect(corrupt.ok).toBe(false);
      }
    });
  });
});

describe("social configuration validation", () => {
  it("rejects unknown provider options, callbacks and missing secrets", async () => {
    const { referenceProfile } = await import("../harness/profile.js");
    const { socialProfile } = await import("../profiles/social.js");
    const clone = (): Record<string, any> => ({
      ...socialProfile,
      oauth: structuredClone(socialProfile.oauth),
    }) as unknown as Record<string, any>;
    const unknown = clone();
    unknown.oauth.providers.google.unknownOption = true;
    expect(() => referenceProfile(unknown as never)).toThrow(
      /Unsupported|unknown/i,
    );
    const callback = clone();
    callback.oauth.providers.google.mapProfileToUser = () => ({});
    expect(() => referenceProfile(callback as never)).toThrow(
      /Unsupported callback/i,
    );
    const missingSecret = clone();
    delete missingSecret.oauth.providers.google.clientSecretEnv;
    expect(() => referenceProfile(missingSecret as never)).toThrow(
      /clientSecretEnv is required/i,
    );
    const missingClient = clone();
    delete missingClient.oauth.providers.google.clientIdEnv;
    expect(() => referenceProfile(missingClient as never)).toThrow(
      /clientIdEnv is required/i,
    );
    const noneWithSecret = clone();
    noneWithSecret.oauth.providers.cloudflare.tokenEndpointAuth = "none";
    expect(() => referenceProfile(noneWithSecret as never)).toThrow(
      /cannot be combined/i,
    );
    const basicWithoutSecret = clone();
    delete basicWithoutSecret.oauth.providers.vercel.clientSecretEnv;
    basicWithoutSecret.oauth.providers.vercel.tokenEndpointAuth =
      "client_secret_basic";
    expect(() => referenceProfile(basicWithoutSecret as never)).toThrow(
      /requires clientSecretEnv/i,
    );
    const microsoftCallback = clone();
    microsoftCallback.oauth.providers.microsoft.clientAssertion = () => ({});
    expect(() => referenceProfile(microsoftCallback as never)).toThrow(
      /Unsupported callback/i,
    );
    const microsoftPrivateKey = clone();
    microsoftPrivateKey.oauth.providers.microsoft.tokenEndpointAuth =
      "private_key_jwt";
    expect(() => referenceProfile(microsoftPrivateKey as never)).toThrow(
      /Unsupported|not supported/i,
    );
    const tiktokClientId = clone();
    tiktokClientId.oauth.providers.tiktok.clientIdEnv =
      "BLOOD_TEST_SOCIAL_TIKTOK_UNUSED_CLIENT_ID";
    expect(() => referenceProfile(tiktokClientId as never)).toThrow(
      /clientIdEnv is not supported/i,
    );
    const { renderBloodHostConfig } = await import("../harness/blood.js");
    expect(() => renderBloodHostConfig(unknown as never)).toThrow(
      /Unsupported|unknown/i,
    );
    expect(() => renderBloodHostConfig(callback as never)).toThrow(
      /Unsupported callback/i,
    );
    expect(() => renderBloodHostConfig(noneWithSecret as never)).toThrow(
      /cannot be combined/i,
    );
    expect(() => renderBloodHostConfig(basicWithoutSecret as never)).toThrow(
      /requires clientSecretEnv/i,
    );
    expect(() => renderBloodHostConfig(microsoftCallback as never)).toThrow(
      /Unsupported callback/i,
    );
    expect(() => renderBloodHostConfig(microsoftPrivateKey as never)).toThrow(
      /Unsupported|not supported|unknown/i,
    );
    expect(() => renderBloodHostConfig(tiktokClientId as never)).toThrow(
      /clientIdEnv is not supported/i,
    );
    const socialPromptCreate = clone();
    socialPromptCreate.oauth.providers.google.prompt = "create";
    expect(() => referenceProfile(socialPromptCreate as never)).toThrow(/prompt/i);
    expect(() => renderBloodHostConfig(socialPromptCreate as never)).toThrow(/prompt/i);
    const googleTokenEndpointAuth = clone();
    googleTokenEndpointAuth.oauth.providers.google.tokenEndpointAuth = "none";
    expect(() => referenceProfile(googleTokenEndpointAuth as never)).toThrow(
      /tokenEndpointAuth/i,
    );
    expect(() => renderBloodHostConfig(googleTokenEndpointAuth as never)).toThrow(
      /tokenEndpointAuth|unsupported|unknown/i,
    );
    const badOneTap = { ...socialProfile, oneTap: { unknown: true } };
    expect(() => referenceProfile(badOneTap as never)).toThrow(/oneTap/i);
    expect(() => renderBloodHostConfig(badOneTap as never)).toThrow(/oneTap/i);
    const rendered = renderBloodHostConfig(socialProfile);
    expect(rendered).toContain("[auth.oauth.google]");
    expect(rendered).toContain("[auth.one_tap]");
    expect(rendered).not.toContain(CLIENT_SECRET);
    expect(rendered).not.toContain(TIKTOK_CLIENT_KEY);
    const secretlessRendered = renderBloodHostConfig(socialSecretlessProfile);
    expect(secretlessRendered).toContain('token_endpoint_auth = "none"');
    for (const provider of ["cloudflare", "vercel", "cognito", "microsoft"] as const) {
      expect(secretlessRendered).not.toContain(
        SOCIAL_ENV[provider]!.clientSecret,
      );
    }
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
    "rejects invalid social provider TOML at startup without leaking secrets",
    async () => {
      const hosts = await ensureBloodHosts();
      const directory = await mkdtemp("/tmp/opencode/social-startup-");
      const secret = randomBytes(24).toString("hex");
      const clientSecret = randomBytes(24).toString("hex");
      const dbPassword = "synthetic-social-startup-password";
      const base = renderBloodHostConfig(socialDisabledProfile);
      const googleTable = (extra: string): string =>
        `\n[auth.oauth.google]\nclient_id_env = "BLOOD_TEST_SOCIAL_STARTUP_CLIENT_ID"\nclient_secret_env = "BLOOD_TEST_SOCIAL_STARTUP_CLIENT_SECRET"\n${extra}`;
      const providerTable = (id: string, lines: string[]): string =>
        `\n[auth.oauth.${id}]\n${lines.join("\n")}\n`;
      const cases: Array<{
        label: string;
        toml: string;
        code: string;
        env?: Record<string, string>;
        unset?: string;
      }> = [
        {
          label: "unknown-provider-option",
          toml: `${base}${googleTable("unknown_option = true\n")}`,
          code: "unknown_config_key",
        },
        {
          label: "missing-provider-secret-env",
          toml: `${base}${googleTable("")}`,
          code: "missing_oauth_config",
          env: { BLOOD_TEST_SOCIAL_STARTUP_CLIENT_ID: "synthetic-startup-client-id" },
          unset: "BLOOD_TEST_SOCIAL_STARTUP_CLIENT_SECRET",
        },
        {
          label: "invalid-provider-endpoint",
          toml: `${base}${googleTable("authorization_endpoint_env = \"BLOOD_TEST_SOCIAL_STARTUP_BAD_ENDPOINT\"\n")}`,
          code: "invalid_oauth_config",
          env: {
            BLOOD_TEST_SOCIAL_STARTUP_CLIENT_ID: "synthetic-startup-client-id",
            BLOOD_TEST_SOCIAL_STARTUP_CLIENT_SECRET: clientSecret,
            BLOOD_TEST_SOCIAL_STARTUP_BAD_ENDPOINT: "http://insecure.example.test/authorize",
          },
        },
        {
          label: "cognito-requires-secret",
          toml: `${base}${providerTable("cognito", [
            'client_id_env = "BLOOD_TEST_SOCIAL_STARTUP_CLIENT_ID"',
            'domain = "example.auth.us-east-1.amazoncognito.com"',
            'region = "us-east-1"',
            'user_pool_id = "us-east-1_example"',
            "require_client_secret = true",
          ])}`,
          code: "invalid_config",
          env: { BLOOD_TEST_SOCIAL_STARTUP_CLIENT_ID: "synthetic-startup-client-id" },
          unset: "BLOOD_TEST_SOCIAL_STARTUP_CLIENT_SECRET",
        },
        {
          label: "cloudflare-none-with-secret",
          toml: `${base}${providerTable("cloudflare", [
            'client_id_env = "BLOOD_TEST_SOCIAL_STARTUP_CLIENT_ID"',
            'client_secret_env = "BLOOD_TEST_SOCIAL_STARTUP_CLIENT_SECRET"',
            'token_endpoint_auth = "none"',
          ])}`,
          code: "invalid_config",
          env: {
            BLOOD_TEST_SOCIAL_STARTUP_CLIENT_ID: "synthetic-startup-client-id",
            BLOOD_TEST_SOCIAL_STARTUP_CLIENT_SECRET: clientSecret,
          },
        },
        {
          label: "vercel-basic-without-secret",
          toml: `${base}${providerTable("vercel", [
            'client_id_env = "BLOOD_TEST_SOCIAL_STARTUP_CLIENT_ID"',
            'token_endpoint_auth = "client_secret_basic"',
          ])}`,
          code: "invalid_config",
          env: { BLOOD_TEST_SOCIAL_STARTUP_CLIENT_ID: "synthetic-startup-client-id" },
          unset: "BLOOD_TEST_SOCIAL_STARTUP_CLIENT_SECRET",
        },
        {
          label: "microsoft-private-key-jwt-missing-key",
          toml: `${base}${providerTable("microsoft", [
            'client_id_env = "BLOOD_TEST_SOCIAL_STARTUP_CLIENT_ID"',
            'token_endpoint_auth = "private_key_jwt"',
          ])}`,
          code: "invalid_config",
          env: { BLOOD_TEST_SOCIAL_STARTUP_CLIENT_ID: "synthetic-startup-client-id" },
        },
        {
          label: "tiktok-client-id-env",
          toml: `${base}${providerTable("tiktok", [
            'client_id_env = "BLOOD_TEST_SOCIAL_STARTUP_CLIENT_ID"',
            'client_key_env = "BLOOD_TEST_SOCIAL_STARTUP_TIKTOK_KEY"',
            'client_secret_env = "BLOOD_TEST_SOCIAL_STARTUP_CLIENT_SECRET"',
          ])}`,
          code: "unknown_config_key",
          env: {
            BLOOD_TEST_SOCIAL_STARTUP_CLIENT_ID: "synthetic-startup-client-id",
            BLOOD_TEST_SOCIAL_STARTUP_TIKTOK_KEY: "synthetic-startup-tiktok-key",
            BLOOD_TEST_SOCIAL_STARTUP_CLIENT_SECRET: clientSecret,
          },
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
          if (entry.unset) delete env[entry.unset];
          for (const binary of [hosts.probe, hosts.server]) {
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
    { timeout: 120_000 },
  );
});

