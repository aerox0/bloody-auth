import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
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
  socialDisabledProfile,
  socialOneTapClientIdProfile,
  socialOneTapDisableSignUpProfile,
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
    cognitoDomain: "example.auth.us-east-1.amazoncognito.com",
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

scenario("social providers", async (s) => {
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
    expect(sessionBody.user?.id, provider).toBe(account.userId);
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
  }
});

scenario("social one tap wrong audience", async (s) => {
  const socialPeer = requirePeer();
  socialPeer.reset();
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
  expect(sessionBody.user?.id).toBe(account.userId);
  expect(acceptedBody.user?.id).toBe(account.userId);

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
  expect(secondBody.user?.id).toBe(account.userId);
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
  for (const operation of ["jose.rs256Verify", "oneTap.facade.callback"]) {
    expect((await s.a.get(`/${operation}`)).status).toBe(404);
    expect((await s.a.post(`/${operation}`, {})).status).toBe(404);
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

describe("social profile variants and One Tap boundaries", () => {
  it("accepts any Workspace hosted domain for wildcard hd", { timeout: 600_000 }, async () => {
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
  });

  it("uses explicit One Tap clientId as the audience", { timeout: 600_000 }, async () => {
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
  });

  it("rejects One Tap sign-up when disabled on the plugin", { timeout: 600_000 }, async () => {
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
  });

  it("mounts no One Tap or social provider routes when disabled", { timeout: 600_000 }, async () => {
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
  });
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
    const { renderBloodHostConfig } = await import("../harness/blood.js");
    expect(() => renderBloodHostConfig(unknown as never)).toThrow(
      /Unsupported|unknown/i,
    );
    expect(() => renderBloodHostConfig(callback as never)).toThrow(
      /Unsupported callback/i,
    );
    const badOneTap = { ...socialProfile, oneTap: { unknown: true } };
    expect(() => referenceProfile(badOneTap as never)).toThrow(/oneTap/i);
    expect(() => renderBloodHostConfig(badOneTap as never)).toThrow(/oneTap/i);
    const rendered = renderBloodHostConfig(socialProfile);
    expect(rendered).toContain("[auth.oauth.google]");
    expect(rendered).toContain("[auth.one_tap]");
    expect(rendered).not.toContain(CLIENT_SECRET);
    expect(rendered).not.toContain(TIKTOK_CLIENT_KEY);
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
    { timeout: 120_000 },
    async () => {
      const hosts = await ensureBloodHosts();
      const directory = await mkdtemp("/tmp/opencode/social-startup-");
      const secret = randomBytes(24).toString("hex");
      const clientSecret = randomBytes(24).toString("hex");
      const dbPassword = "synthetic-social-startup-password";
      const base = renderBloodHostConfig(socialDisabledProfile);
      const googleTable = (extra: string): string =>
        `\n[auth.oauth.google]\nclient_id_env = "BLOOD_TEST_SOCIAL_STARTUP_CLIENT_ID"\nclient_secret_env = "BLOOD_TEST_SOCIAL_STARTUP_CLIENT_SECRET"\n${extra}`;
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
  );
});

