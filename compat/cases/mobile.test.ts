import { spawn } from "node:child_process";
import { createHash, createHmac, randomBytes } from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "bun:test";
import {
  ensureBloodHosts,
  renderBloodHostConfig,
} from "../harness/blood.js";
import { closeDatabaseFixture } from "../harness/database.js";
import {
  generateDeliveryCertificates,
  startDeliverySink,
  type DeliveryCertificates,
  type DeliverySink,
} from "../harness/delivery-sink.js";
import { startGithubPeer, type GithubPeer } from "../harness/github-peer.js";
import { runPair, scenario, type Pair, type Side } from "../harness/pair.js";
import {
  parseElectronConfig,
  parseExpoConfig,
  withOrigin,
} from "../harness/profile.js";
import {
  MOBILE_DELIVERY_ENV,
  MOBILE_GITHUB_ENV,
  MOBILE_TRUST_ROOTS_ENV,
  mobileAdminProfile,
  mobileCookieStateProfile,
  mobileDisableOriginCheckProfile,
  mobileDisableOriginOverrideProfile,
  mobileDisabledProfile,
  mobileMappedSchemaProfile,
  mobileOptionsProfile,
  mobileOverrideOriginProfile,
  mobileProfile,
  mobileSecureCookiesProfile,
  mobileSerialSchemaProfile,
  mobileTwoFactorProfile,
  mobileVerifyEmailProfile,
} from "../profiles/mobile.js";

const CLIENT_ID = "synthetic-mobile-github-client-id";
const CLIENT_SECRET = "synthetic-mobile-github-client-secret";
const EMAIL_TOKEN = "synthetic-mobile-email-token";

let githubPeer: GithubPeer | null = null;
let deliveryCerts: DeliveryCertificates | null = null;
let deliverySink: DeliverySink | null = null;

beforeAll(async () => {
  githubPeer = await startGithubPeer({
    clientId: CLIENT_ID,
    clientSecret: CLIENT_SECRET,
  });
  deliveryCerts = await generateDeliveryCertificates();
  deliverySink = await startDeliverySink({
    certPem: deliveryCerts.serverCertPem,
    keyPem: deliveryCerts.serverKeyPem,
    tokens: { email: EMAIL_TOKEN },
  });
  process.env[MOBILE_TRUST_ROOTS_ENV] = githubPeer.caPath;
  process.env[MOBILE_GITHUB_ENV.clientId] = CLIENT_ID;
  process.env[MOBILE_GITHUB_ENV.clientSecret] = CLIENT_SECRET;
  process.env[MOBILE_GITHUB_ENV.authorizeUrl] = githubPeer.authorizeUrl;
  process.env[MOBILE_GITHUB_ENV.tokenUrl] = githubPeer.tokenUrl;
  process.env[MOBILE_GITHUB_ENV.userUrl] = githubPeer.userUrl;
  process.env[MOBILE_GITHUB_ENV.emailsUrl] = githubPeer.emailsUrl;

  process.env[MOBILE_DELIVERY_ENV.emailUrl] = `${deliverySink.url}/email`;
  process.env[MOBILE_DELIVERY_ENV.emailToken] = EMAIL_TOKEN;
  process.env[MOBILE_DELIVERY_ENV.trustRoots] = deliveryCerts.caPath;
});

afterAll(async () => {
  const errors: unknown[] = [];
  for (const key of Object.values(MOBILE_GITHUB_ENV)) {
    delete process.env[key];
  }
  for (const key of Object.values(MOBILE_DELIVERY_ENV)) {
    delete process.env[key];
  }
  delete process.env[MOBILE_TRUST_ROOTS_ENV];
  for (const close of [
    () => githubPeer?.close(),
    () => deliverySink?.close(),
    () => deliveryCerts?.close(),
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

function requireGithubPeer(): GithubPeer {
  if (!githubPeer) throw new Error("mobile github peer is not started");
  return githubPeer;
}

function requireDeliverySink(): DeliverySink {
  if (!deliverySink) throw new Error("mobile delivery sink is not started");
  return deliverySink;
}

function s256Challenge(verifier: string): string {
  return createHash("sha256").update(verifier).digest("base64url");
}

function cookieHeaderFromResponse(response: Response): string {
  return response.headers
    .getSetCookie()
    .map((header) => header.split(";")[0]?.trim() ?? "")
    .filter((pair) => pair.length > 0 && !pair.endsWith("="))
    .join("; ");
}

function findSetCookie(response: Response, cookieName: string): string | null {
  for (const header of response.headers.getSetCookie()) {
    const first = header.split(";")[0]?.trim() ?? "";
    if (first.startsWith(`${cookieName}=`)) {
      return header;
    }
  }
  return null;
}

function parseSetCookieValue(header: string): string {
  const first = header.split(";")[0]?.trim() ?? "";
  const eq = first.indexOf("=");
  if (eq === -1) return "";
  return decodeURIComponent(first.slice(eq + 1));
}

function decodeBase32(secret: string): Buffer {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = 0;
  let value = 0;
  const bytes: number[] = [];
  for (const ch of secret.toUpperCase().replace(/[^A-Z2-7]/g, "")) {
    const idx = alphabet.indexOf(ch);
    if (idx === -1) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((value >>> bits) & 0xff);
    }
  }
  return Buffer.from(bytes);
}

function computeTotp(secretBase32: string, nowMs = Date.now()): string {
  const key = decodeBase32(secretBase32);
  const counter = Math.floor(nowMs / 1000 / 30);
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(BigInt(counter), 0);
  const hmac = createHmac("sha1", key).update(buf).digest();
  const offset = hmac[hmac.length - 1]! & 0x0f;
  const bin =
    ((hmac[offset]! & 0x7f) << 24) |
    ((hmac[offset + 1]! & 0xff) << 16) |
    ((hmac[offset + 2]! & 0xff) << 8) |
    (hmac[offset + 3]! & 0xff);
  return String(bin % 1_000_000).padStart(6, "0");
}

async function clearTables(s: Pair): Promise<void> {
  await s.db.query(
    'TRUNCATE "public"."account", "public"."user", "public"."session", "public"."verification" CASCADE',
  );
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

async function signUpUser(
  side: Side,
  origin: string,
  prefix: string,
  query = "",
): Promise<{ email: string; password: string; cookie: string; body: Record<string, unknown>; response: Response }> {
  const email = `${prefix}-${randomBytes(4).toString("hex")}@example.test`;
  const password = "Password123!";
  const response = await postJson(
    side,
    origin,
    `/sign-up/email${query}`,
    {
      email,
      password,
      name: `${prefix} user`,
    },
  );
  expect(response.status).toBe(200);
  const cookie = cookieHeaderFromResponse(response);
  const body = (await response.json()) as Record<string, unknown>;
  return { email, password, cookie, body, response };
}

scenario("bound mobile handoff", async (s) => {
  await clearTables(s);
  const peer = requireGithubPeer();
  peer.reset();

  // 1. Trusted custom-scheme OAuth callback receives `cookie` query param.
  const trustedBegin = await postJson(
    s.a,
    s.profile.origin,
    "/sign-in/social",
    {
      provider: "github",
      callbackURL: "myapp:///auth/done",
      disableRedirect: true,
    },
  );
  expect(trustedBegin.status).toBe(200);
  const trustedBeginBody = (await trustedBegin.json()) as { url: string };
  const trustedAuth = peer.authorizeFromUrl(trustedBeginBody.url);
  const trustedStateCookie = cookieHeaderFromResponse(trustedBegin);
  const trustedCallback = await s.b.request(
    `/callback/github?code=${encodeURIComponent(trustedAuth.code)}&state=${encodeURIComponent(trustedAuth.state)}`,
    {
      method: "GET",
      headers: { cookie: trustedStateCookie },
    },
  );
  expect(trustedCallback.status).toBe(302);
  const trustedLocation = trustedCallback.headers.get("location");
  expect(trustedLocation).toBeTruthy();
  const trusted = new URL(trustedLocation!);

  // 2. Untrusted custom-scheme redirect must NEVER receive `cookie` query param.
  const untrustedBegin = await postJson(
    s.a,
    s.profile.origin,
    "/sign-in/social",
    {
      provider: "github",
      callbackURL: "evilapp:///steal",
      disableRedirect: true,
    },
  );
  expect(untrustedBegin.status).toBe(403);
  const untrustedLocationHeader = untrustedBegin.headers.get("location");
  const untrusted = untrustedLocationHeader
    ? new URL(untrustedLocationHeader)
    : null;

  // 3. Transfer a signed-in Electron user on host A and exchange with PKCE S256 on host B,
  // then replay the same code.
  const { email, cookie: sessionCookie } = await signUpUser(
    s.a,
    s.profile.origin,
    "electron-handoff",
  );
  expect(sessionCookie).toContain("better-auth.session_token=");

  const verifier = randomBytes(32).toString("base64url");
  const challenge = s256Challenge(verifier);
  const transferState = `state-${randomBytes(8).toString("hex")}`;
  const transfer = await postJson(
    s.a,
    s.profile.origin,
    `/electron/transfer-user?client_id=electron&state=${encodeURIComponent(transferState)}&code_challenge=${encodeURIComponent(challenge)}`,
    {},
    { cookie: sessionCookie },
  );
  expect(transfer.status).toBe(200);
  const transferBody = (await transfer.json()) as {
    url: string | null;
    redirect: boolean;
    electron_authorization_code: string;
  };
  expect(transferBody.electron_authorization_code).toBeTruthy();

  const exchange = await postJson(s.b, s.profile.origin, "/electron/token", {
    token: transferBody.electron_authorization_code,
    state: transferState,
    code_verifier: verifier,
  });
  const replay = await postJson(s.a, s.profile.origin, "/electron/token", {
    token: transferBody.electron_authorization_code,
    state: transferState,
    code_verifier: verifier,
  });

  expect(trusted.searchParams.has("cookie")).toBe(true);
  expect(untrusted?.searchParams.has("cookie") ?? false).toBe(false);
  expect([exchange.ok, replay.ok]).toEqual([true, false]);

  const exchangeBody = (await exchange.json()) as {
    token: string;
    user: { email: string };
  };
  expect(exchangeBody.token).toBeTruthy();
  expect(exchangeBody.user.email).toBe(email);
  expect(replay.status).toBe(404);
});

it("expo origin override preserves explicit Origin and respects disableOriginOverride", async () => {
  await runPair(mobileOverrideOriginProfile, async (s) => {
    await clearTables(s);
    const { cookie } = await signUpUser(s.a, s.profile.origin, "expo-origin");

    // Absent Origin + trusted expo-origin succeeds.
    const trustedFallback = await s.b.request("/sign-out", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        cookie,
        "expo-origin": "myapp://",
      },
      body: "{}",
    });
    expect(trustedFallback.status).toBe(200);

    // Re-sign in for next checks.
    const { cookie: cookie2 } = await signUpUser(
      s.a,
      s.profile.origin,
      "expo-origin-2",
    );

    // Absent Origin + untrusted expo-origin fails with 403 INVALID_ORIGIN.
    const untrustedFallback = await s.b.request("/sign-out", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        cookie: cookie2,
        "expo-origin": "evilapp://",
      },
      body: "{}",
    });
    expect(untrustedFallback.status).toBe(403);
    expect(((await untrustedFallback.json()) as { code: string }).code).toBe(
      "INVALID_ORIGIN",
    );

    // Explicit untrusted Origin MUST be preserved over trusted expo-origin!
    const explicitUntrusted = await s.b.request("/sign-out", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        cookie: cookie2,
        origin: "https://evil.example.test",
        "expo-origin": "myapp://",
      },
      body: "{}",
    });
    expect(explicitUntrusted.status).toBe(403);
    expect(((await explicitUntrusted.json()) as { code: string }).code).toBe(
      "INVALID_ORIGIN",
    );

    // Explicit trusted Origin MUST be preserved over untrusted expo-origin!
    const explicitTrusted = await s.b.request("/sign-out", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        cookie: cookie2,
        origin: "https://trusted.example.test",
        "expo-origin": "evilapp://",
      },
      body: "{}",
    });
    expect(explicitTrusted.status).toBe(200);

    // Electron must NEVER substitute `electron-origin` into Origin.
    const { cookie: cookie3 } = await signUpUser(
      s.a,
      s.profile.origin,
      "electron-no-origin",
    );
    const electronHeaderOnly = await s.b.request("/sign-out", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        cookie: cookie3,
        "electron-origin": "myapp://",
      },
      body: "{}",
    });
    expect(electronHeaderOnly.status).toBe(403);
    expect(((await electronHeaderOnly.json()) as { code: string }).code).toBe(
      "MISSING_OR_NULL_ORIGIN",
    );
  });

  await runPair(mobileDisableOriginOverrideProfile, async (s) => {
    await clearTables(s);
    const { cookie } = await signUpUser(s.a, s.profile.origin, "expo-no-ov");

    // With disableOriginOverride=true, expo-origin is NOT copied to Origin.
    const blocked = await s.b.request("/sign-out", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        cookie,
        "expo-origin": "myapp://",
      },
      body: "{}",
    });
    expect(blocked.status).toBe(403);
    expect(((await blocked.json()) as { code: string }).code).toBe(
      "MISSING_OR_NULL_ORIGIN",
    );
  });
});

it("expo deep-link cookie injection handles magic-link, wildcards, HTTP skips, and proxy boundaries", async () => {
  await runPair(mobileProfile, async (s) => {
    await clearTables(s);
    const peer = requireGithubPeer();
    const sink = requireDeliverySink();
    peer.reset();
    sink.clearReceipts();

    // 1. Magic-link verify with wildcard trusted custom scheme receives cookie param.
    const magicEmail = `magic-mobile-${randomBytes(4).toString("hex")}@example.test`;
    const sendMagic = await postJson(
      s.a,
      s.profile.origin,
      "/sign-in/magic-link",
      {
        email: magicEmail,
        callbackURL: "wildapp:///magic?tab=inbox",
      },
    );
    expect(sendMagic.status).toBe(200);
    const receipt = sink.receipts.find((r) => r.recipient === magicEmail);
    expect(receipt).toBeDefined();
    const rawMagicLink =
      receipt!.link.startsWith("http://") || receipt!.link.startsWith("https://")
        ? receipt!.link
        : decodeURIComponent(receipt!.link);
    const magicUrl = new URL(rawMagicLink);
    const magicToken = magicUrl.searchParams.get("token");
    expect(magicToken).toBeTruthy();

    // Untrusted custom scheme on magic-link verify is rejected and NEVER gets cookie.
    const untrustedVerify = await s.b.get(
      `/magic-link/verify?token=${encodeURIComponent(magicToken!)}&callbackURL=${encodeURIComponent("evilapp:///steal")}`,
    );
    expect(untrustedVerify.status).toBe(403);
    expect(untrustedVerify.headers.get("location")).toBeNull();

    // Trusted wildcard custom scheme on magic-link verify receives cookie param.
    const trustedVerify = await s.b.get(
      `/magic-link/verify?token=${encodeURIComponent(magicToken!)}&callbackURL=${encodeURIComponent("wildapp:///magic?tab=inbox")}`,
    );
    expect(trustedVerify.status).toBe(302);
    const magicLoc = new URL(trustedVerify.headers.get("location")!);
    expect(magicLoc.protocol).toBe("wildapp:");
    expect(magicLoc.searchParams.get("tab")).toBe("inbox");
    expect(magicLoc.searchParams.get("cookie")).toContain(
      "better-auth.session_token=",
    );

    // 2. HTTPS callback redirect does NOT get cookie param appended.
    const httpsBegin = await postJson(s.a, s.profile.origin, "/sign-in/social", {
      provider: "github",
      callbackURL: "https://trusted.example.test/web-done",
      disableRedirect: true,
    });
    expect(httpsBegin.status).toBe(200);
    const httpsBeginBody = (await httpsBegin.json()) as { url: string };
    const httpsAuth = peer.authorizeFromUrl(httpsBeginBody.url);
    const httpsCb = await s.b.request(
      `/callback/github?code=${encodeURIComponent(httpsAuth.code)}&state=${encodeURIComponent(httpsAuth.state)}`,
      {
        method: "GET",
        headers: { cookie: cookieHeaderFromResponse(httpsBegin) },
      },
    );
    expect(httpsCb.status).toBe(302);
    const httpsLoc = new URL(httpsCb.headers.get("location")!);
    expect(httpsLoc.origin).toBe("https://trusted.example.test");
    expect(httpsLoc.searchParams.has("cookie")).toBe(false);

    // 3. GET /expo-authorization-proxy positive (issued DB state -> signed state cookie).
    const issuedBegin = await postJson(s.a, s.profile.origin, "/sign-in/social", {
      provider: "github",
      callbackURL: "myapp:///proxy-done",
      disableRedirect: true,
    });
    expect(issuedBegin.status).toBe(200);
    const issuedUrl = ((await issuedBegin.json()) as { url: string }).url;
    const issuedState = new URL(issuedUrl).searchParams.get("state")!;
    const proxyRes = await s.b.get(
      `/expo-authorization-proxy?authorizationURL=${encodeURIComponent(issuedUrl)}`,
    );
    expect(proxyRes.status).toBe(302);
    expect(proxyRes.headers.get("location")).toBe(issuedUrl);
    const stateCookie = findSetCookie(proxyRes, "better-auth.state");
    expect(stateCookie).toBeTruthy();
    expect(stateCookie).toContain(`better-auth.state=${issuedState}.`);

    // 4. GET /expo-authorization-proxy with unissued state -> 302 with NO Set-Cookie.
    const unissuedUrl = `${peer.authorizeUrl}?client_id=${CLIENT_ID}&state=unissued-state-xyz`;
    const unissuedRes = await s.b.get(
      `/expo-authorization-proxy?authorizationURL=${encodeURIComponent(unissuedUrl)}`,
    );
    expect(unissuedRes.status).toBe(302);
    expect(unissuedRes.headers.get("location")).toBe(unissuedUrl);
    expect(unissuedRes.headers.getSetCookie()).toHaveLength(0);

    // 5. GET /expo-authorization-proxy rejections (all 400, no Location, no Set-Cookie).
    const badTargets = [
      `${s.profile.origin}/api/auth/callback/github?state=x`,
      `http://127.0.0.1:9999/login/oauth/authorize?state=x`,
      "not-a-valid-url",
      `${peer.authorizeUrl}?state=x#frag`,
      `${peer.authorizeUrl}?state=x#`,
      `${peer.authorizeUrl}?client_id=x`,
      `${peer.authorizeUrl}?client_id=x&state=`,
      "https://unconfigured.example.test/authorize?state=abc",
      "https://trusted.example.test/authorize?state=abc",
    ];
    for (const target of badTargets) {
      const badRes = await s.a.get(
        `/expo-authorization-proxy?authorizationURL=${encodeURIComponent(target)}&oauthState=planted`,
      );
      expect(badRes.status).toBe(400);
      expect(badRes.headers.get("location")).toBeNull();
      expect(badRes.headers.getSetCookie()).toHaveLength(0);
    }

    // 6. CRLF / control-character injection in authorizationURL MUST NEVER inject headers or redirect.
    const crlfUrl = `${peer.authorizeUrl}?state=crlf-test\r\nSet-Cookie:injected=1`;
    const crlfRes = await s.b.get(
      `/expo-authorization-proxy?authorizationURL=${encodeURIComponent(crlfUrl)}`,
    );
    expect(crlfRes.status).toBeGreaterThanOrEqual(400);
    expect(crlfRes.headers.get("location")).toBeNull();
    expect(crlfRes.headers.getSetCookie()).toHaveLength(0);
    if (s.pairing.b === "blood") {
      expect(crlfRes.status).toBe(400);
    }
  });

  // 7. Defense-in-depth: under disableOriginCheck=true, an untrusted custom-scheme redirect
  // reaches expo_after_deep_link_redirect and returns 302 with NO cookie query parameter.
  await runPair(mobileDisableOriginCheckProfile, async (s) => {
    await clearTables(s);
    const peer = requireGithubPeer();
    const sink = requireDeliverySink();
    peer.reset();
    sink.clearReceipts();

    // OAuth callback with untrusted custom scheme -> 302 Location: evilapp:///steal WITHOUT cookie!
    const untrustedBegin = await postJson(
      s.a,
      s.profile.origin,
      "/sign-in/social",
      {
        provider: "github",
        callbackURL: "evilapp:///steal",
        disableRedirect: true,
      },
    );
    expect(untrustedBegin.status).toBe(200);
    const untrustedAuth = peer.authorizeFromUrl(
      ((await untrustedBegin.json()) as { url: string }).url,
    );
    const untrustedCb = await s.b.request(
      `/callback/github?code=${encodeURIComponent(untrustedAuth.code)}&state=${encodeURIComponent(untrustedAuth.state)}`,
      {
        method: "GET",
        headers: { cookie: cookieHeaderFromResponse(untrustedBegin) },
      },
    );
    expect(untrustedCb.status).toBe(302);
    const untrustedLoc = new URL(untrustedCb.headers.get("location")!);
    expect(untrustedLoc.protocol).toBe("evilapp:");
    expect(untrustedLoc.searchParams.has("cookie")).toBe(false);

    // Magic-link verify with untrusted custom scheme -> 302 WITHOUT cookie!
    const magicEmail = `magic-untrusted-${randomBytes(4).toString("hex")}@example.test`;
    const sendUntrustedMagic = await postJson(
      s.a,
      s.profile.origin,
      "/sign-in/magic-link",
      {
        email: magicEmail,
        callbackURL: "evilapp:///steal-magic",
      },
    );
    expect(sendUntrustedMagic.status).toBe(200);
    const receipt = sink.receipts.find((r) => r.recipient === magicEmail);
    expect(receipt).toBeDefined();
    const rawLink =
      receipt!.link.startsWith("http://") || receipt!.link.startsWith("https://")
        ? receipt!.link
        : decodeURIComponent(receipt!.link);
    const token = new URL(rawLink).searchParams.get("token")!;
    const untrustedMagicCb = await s.b.get(
      `/magic-link/verify?token=${encodeURIComponent(token)}&callbackURL=${encodeURIComponent("evilapp:///steal-magic")}`,
    );
    expect(untrustedMagicCb.status).toBe(302);
    const untrustedMagicLoc = new URL(untrustedMagicCb.headers.get("location")!);
    expect(untrustedMagicLoc.protocol).toBe("evilapp:");
    expect(untrustedMagicLoc.searchParams.has("cookie")).toBe(false);

    // Control on same profile: trusted custom scheme STILL gets cookie!
    const trustedBegin = await postJson(
      s.a,
      s.profile.origin,
      "/sign-in/social",
      {
        provider: "github",
        callbackURL: "myapp:///trusted-ok",
        disableRedirect: true,
      },
    );
    expect(trustedBegin.status).toBe(200);
    const trustedAuth = peer.authorizeFromUrl(
      ((await trustedBegin.json()) as { url: string }).url,
    );
    const trustedCb = await s.b.request(
      `/callback/github?code=${encodeURIComponent(trustedAuth.code)}&state=${encodeURIComponent(trustedAuth.state)}`,
      {
        method: "GET",
        headers: { cookie: cookieHeaderFromResponse(trustedBegin) },
      },
    );
    expect(trustedCb.status).toBe(302);
    const trustedLoc = new URL(trustedCb.headers.get("location")!);
    expect(trustedLoc.protocol).toBe("myapp:");
    expect(trustedLoc.searchParams.has("cookie")).toBe(true);
  });

  // 8. /verify-email trusted vs untrusted custom-scheme redirect.
  await runPair(mobileVerifyEmailProfile, async (s) => {
    await clearTables(s);
    const sink = requireDeliverySink();
    sink.clearReceipts();

    const email = `verify-mobile-${randomBytes(4).toString("hex")}@example.test`;
    const signUp = await postJson(s.a, s.profile.origin, "/sign-up/email", {
      email,
      password: "Password123!",
      name: "Verify Mobile",
    });
    expect(signUp.status).toBe(200);
    const receipt = sink.receipts.find((r) => r.recipient === email);
    expect(receipt).toBeDefined();
    const rawLink =
      receipt!.link.startsWith("http://") || receipt!.link.startsWith("https://")
        ? receipt!.link
        : decodeURIComponent(receipt!.link);
    const token = new URL(rawLink).searchParams.get("token");
    expect(token).toBeTruthy();

    // Untrusted custom scheme on /verify-email is rejected and NEVER receives cookie.
    const untrustedVerify = await s.b.get(
      `/verify-email?token=${encodeURIComponent(token!)}&callbackURL=${encodeURIComponent("evilapp:///steal")}`,
    );
    expect(untrustedVerify.status).toBe(403);
    expect(untrustedVerify.headers.get("location")).toBeNull();

    // Trusted custom scheme on /verify-email receives cookie query param.
    const trustedVerify = await s.b.get(
      `/verify-email?token=${encodeURIComponent(token!)}&callbackURL=${encodeURIComponent("myapp:///verified")}`,
    );
    expect(trustedVerify.status).toBe(302);
    const verifyLoc = new URL(trustedVerify.headers.get("location")!);
    expect(verifyLoc.protocol).toBe("myapp:");
    expect(verifyLoc.searchParams.get("cookie")).toContain(
      "better-auth.session_token=",
    );
  });

  // Cookie state strategy: /expo-authorization-proxy?oauthState=... sets unsigned oauth_state cookie.
  await runPair(mobileCookieStateProfile, async (s) => {
    await clearTables(s);
    const peer = requireGithubPeer();
    peer.reset();

    const target = `${peer.authorizeUrl}?client_id=${CLIENT_ID}&state=cookie-state-123`;
    const res = await s.b.get(
      `/expo-authorization-proxy?authorizationURL=${encodeURIComponent(target)}&oauthState=encrypted-state-blob`,
    );
    expect(res.status).toBe(302);
    expect(res.headers.get("location")).toBe(target);
    const oauthStateCookie = findSetCookie(res, "better-auth.oauth_state");
    expect(oauthStateCookie).toBeTruthy();
    expect(parseSetCookieValue(oauthStateCookie!)).toBe("encrypted-state-blob");
  });
});

it("electron init-oauth-proxy, transfer-user, token exchange, race, PKCE, expiry, and revocation", async () => {
  await runPair(mobileProfile, async (s) => {
    await clearTables(s);
    const peer = requireGithubPeer();
    peer.reset();

    // 1. Full OAuth flow through GET /electron/init-oauth-proxy -> /callback/github -> POST /electron/token
    const oauthVerifier = randomBytes(32).toString("base64url");
    const oauthChallenge = s256Challenge(oauthVerifier);
    const oauthState = `el-oauth-${randomBytes(6).toString("hex")}`;
    await s.route(s.a);
    const initRes = await s.a.get(
      `/electron/init-oauth-proxy?provider=github&state=${encodeURIComponent(oauthState)}&code_challenge=${encodeURIComponent(oauthChallenge)}`,
    );
    expect(initRes.status).toBe(302);
    const authUrl = initRes.headers.get("location");
    expect(authUrl).toBeTruthy();
    expect(findSetCookie(initRes, "better-auth.state")).toBeTruthy();
    expect(findSetCookie(initRes, "better-auth.transfer_token")).toBeTruthy();

    const ghAuth = peer.authorizeFromUrl(authUrl!);
    const initCookies = cookieHeaderFromResponse(initRes);
    const cbRes = await s.b.request(
      `/callback/github?code=${encodeURIComponent(ghAuth.code)}&state=${encodeURIComponent(ghAuth.state)}`,
      {
        method: "GET",
        headers: { cookie: initCookies },
      },
    );
    expect(cbRes.status).toBe(302);
    const redirectCookieHeader = findSetCookie(cbRes, "better-auth.electron");
    expect(redirectCookieHeader).toBeTruthy();
    expect(redirectCookieHeader!.toLowerCase()).not.toContain("httponly");
    const decodedRedirect = JSON.parse(
      Buffer.from(parseSetCookieValue(redirectCookieHeader!), "base64url").toString("utf8"),
    ) as { identifier: string; state: string };
    expect(decodedRedirect.state).toBe(oauthState);
    expect(decodedRedirect.identifier).toBeTruthy();

    // Exchange on opposite host (A)
    const oauthExchange = await postJson(s.a, s.profile.origin, "/electron/token", {
      token: decodedRedirect.identifier,
      state: oauthState,
      code_verifier: oauthVerifier,
    });
    expect(oauthExchange.status).toBe(200);
    expect(findSetCookie(oauthExchange, "better-auth.session_token")).toBeTruthy();

    // 2. Sign-up with query params returns electron_authorization_code + non-HttpOnly redirect cookie.
    const suVerifier = randomBytes(32).toString("base64url");
    const suChallenge = s256Challenge(suVerifier);
    const suState = `su-${randomBytes(6).toString("hex")}`;
    const su = await signUpUser(
      s.b,
      s.profile.origin,
      "electron-signup",
      `?client_id=electron&state=${encodeURIComponent(suState)}&code_challenge=${encodeURIComponent(suChallenge)}`,
    );
    expect(typeof su.body.electron_authorization_code).toBe("string");
    const suRedirectCookie = findSetCookie(su.response, "better-auth.electron");
    expect(suRedirectCookie).toBeTruthy();
    expect(suRedirectCookie!.toLowerCase()).not.toContain("httponly");

    // Verify verification row stores digest of source session token, NEVER the raw token.
    const suCode = String(su.body.electron_authorization_code);
    const suSessionToken = String(su.body.token);
    const verRows = await s.db.query<{ value: string }>(
      'SELECT "value" FROM "public"."verification" WHERE "identifier" = $1',
      [`electron:${suCode}`],
    );
    expect(verRows.rows).toHaveLength(1);
    expect(verRows.rows[0]!.value).not.toContain(suSessionToken);
    expect(JSON.parse(verRows.rows[0]!.value).sourceSessionTokenHash).toBe(
      s256Challenge(suSessionToken),
    );

    // 3. Concurrent single-winner /electron/token race across hosts A & B!
    const [raceA, raceB] = await Promise.all([
      postJson(s.a, s.profile.origin, "/electron/token", {
        token: suCode,
        state: suState,
        code_verifier: suVerifier,
      }),
      postJson(s.b, s.profile.origin, "/electron/token", {
        token: suCode,
        state: suState,
        code_verifier: suVerifier,
      }),
    ]);
    const winners = [raceA, raceB].filter((r) => r.status === 200);
    const losers = [raceA, raceB].filter((r) => r.status !== 200);
    expect(winners).toHaveLength(1);
    expect(losers).toHaveLength(1);
    expect(losers[0]!.status).toBe(404);
    expect(losers[0]!.headers.getSetCookie()).toHaveLength(0);

    // 4. Transfer-user callbackURL variants, reverse B -> A, wrong PKCE verifier, wrong state, missing auth, revoked session.
    const { cookie: userCookie } = await signUpUser(
      s.b,
      s.profile.origin,
      "electron-edge",
    );

    // Unauthenticated transfer-user -> 401 (explicit empty cookie overrides side jar)
    const unauthTransfer = await postJson(
      s.a,
      s.profile.origin,
      `/electron/transfer-user?client_id=electron&state=st1&code_challenge=${encodeURIComponent(s256Challenge("v1"))}`,
      {},
      { cookie: "" },
    );
    expect(unauthTransfer.status).toBe(401);

    // Invalid client_id -> 400 INVALID_CLIENT_ID
    const badClient = await postJson(
      s.a,
      s.profile.origin,
      `/electron/transfer-user?client_id=wrong&state=st1&code_challenge=${encodeURIComponent(s256Challenge("v1"))}`,
      {},
      { cookie: userCookie },
    );
    expect(badClient.status).toBe(400);
    expect(((await badClient.json()) as { code: string }).code).toBe(
      "INVALID_CLIENT_ID",
    );

    // Empty state -> 400 MISSING_STATE, empty code_challenge -> 400 MISSING_PKCE
    const missingState = await postJson(
      s.a,
      s.profile.origin,
      `/electron/transfer-user?client_id=electron&state=&code_challenge=${encodeURIComponent(s256Challenge("v1"))}`,
      {},
      { cookie: userCookie },
    );
    expect(missingState.status).toBe(400);
    expect(((await missingState.json()) as { code: string }).code).toBe(
      "MISSING_STATE",
    );
    const missingPkce = await postJson(
      s.a,
      s.profile.origin,
      `/electron/transfer-user?client_id=electron&state=st1&code_challenge=`,
      {},
      { cookie: userCookie },
    );
    expect(missingPkce.status).toBe(400);
    expect(((await missingPkce.json()) as { code: string }).code).toBe(
      "MISSING_PKCE",
    );

    // Transfer with callbackURL -> url & redirect=true; test mismatched verifier -> 400 INVALID_CODE_VERIFIER.
    const vWrong = randomBytes(32).toString("base64url");
    const t1 = await postJson(
      s.b,
      s.profile.origin,
      `/electron/transfer-user?client_id=electron&state=st-wrong-v&code_challenge=${encodeURIComponent(s256Challenge(vWrong))}`,
      { callbackURL: "https://trusted.example.test/electron-done" },
      { cookie: userCookie },
    );
    expect(t1.status).toBe(200);
    const t1Body = (await t1.json()) as {
      url: string | null;
      redirect: boolean;
      electron_authorization_code: string;
    };
    expect(t1Body.url).toBe("https://trusted.example.test/electron-done");
    expect(t1Body.redirect).toBe(true);

    const badVerifierRes = await postJson(s.a, s.profile.origin, "/electron/token", {
      token: t1Body.electron_authorization_code,
      state: "st-wrong-v",
      code_verifier: "completely-wrong-verifier",
    });
    expect(badVerifierRes.status).toBe(400);
    expect(((await badVerifierRes.json()) as { code: string }).code).toBe(
      "INVALID_CODE_VERIFIER",
    );

    // Plaintext PKCE challenge (verifier === challenge) must be rejected!
    const tPlain = await postJson(
      s.b,
      s.profile.origin,
      `/electron/transfer-user?client_id=electron&state=st-plain&code_challenge=plaintext-challenge`,
      {},
      { cookie: userCookie },
    );
    expect(tPlain.status).toBe(200);
    const tPlainCode = (
      (await tPlain.json()) as { electron_authorization_code: string }
    ).electron_authorization_code;
    const plainRes = await postJson(s.a, s.profile.origin, "/electron/token", {
      token: tPlainCode,
      state: "st-plain",
      code_verifier: "plaintext-challenge",
    });
    expect(plainRes.status).toBe(400);
    expect(((await plainRes.json()) as { code: string }).code).toBe(
      "INVALID_CODE_VERIFIER",
    );

    // State mismatch -> 400 STATE_MISMATCH
    const vState = randomBytes(32).toString("base64url");
    const tState = await postJson(
      s.b,
      s.profile.origin,
      `/electron/transfer-user?client_id=electron&state=expected-state&code_challenge=${encodeURIComponent(s256Challenge(vState))}`,
      {},
      { cookie: userCookie },
    );
    const tStateCode = (
      (await tState.json()) as { electron_authorization_code: string }
    ).electron_authorization_code;
    const stateMismatchRes = await postJson(
      s.a,
      s.profile.origin,
      "/electron/token",
      {
        token: tStateCode,
        state: "wrong-state",
        code_verifier: vState,
      },
    );
    expect(stateMismatchRes.status).toBe(400);
    expect(((await stateMismatchRes.json()) as { code: string }).code).toBe(
      "STATE_MISMATCH",
    );

    // Source session revoked BEFORE exchange -> /electron/token fails 404 INVALID_TOKEN.
    const vRevoke = randomBytes(32).toString("base64url");
    const tRevoke = await postJson(
      s.a,
      s.profile.origin,
      `/electron/transfer-user?client_id=electron&state=st-rev&code_challenge=${encodeURIComponent(s256Challenge(vRevoke))}`,
      {},
      { cookie: userCookie },
    );
    expect(tRevoke.status).toBe(200);
    const tRevokeCode = (
      (await tRevoke.json()) as { electron_authorization_code: string }
    ).electron_authorization_code;

    const signOutRes = await postJson(
      s.b,
      s.profile.origin,
      "/sign-out",
      {},
      { cookie: userCookie },
    );
    expect(signOutRes.status).toBe(200);

    // Revoked session token cannot call transfer-user either -> 401.
    const sessionTokenOnly = userCookie
      .split(";")
      .map((part) => part.trim())
      .find((part) => part.startsWith("better-auth.session_token=")) ?? "";
    expect(sessionTokenOnly).toBeTruthy();
    const revokedTransfer = await postJson(
      s.a,
      s.profile.origin,
      `/electron/transfer-user?client_id=electron&state=st-rev2&code_challenge=${encodeURIComponent(s256Challenge(vRevoke))}`,
      {},
      { cookie: sessionTokenOnly },
    );
    expect(revokedTransfer.status).toBe(401);

    const revokedExchange = await postJson(
      s.b,
      s.profile.origin,
      "/electron/token",
      {
        token: tRevokeCode,
        state: "st-rev",
        code_verifier: vRevoke,
      },
    );
    expect(revokedExchange.status).toBe(404);
    expect(revokedExchange.headers.getSetCookie()).toHaveLength(0);
  });

  // Custom options: codeExpiresIn=2, redirectCookieExpiresIn=60, cookiePrefix="mobile-auth", clientID="desktop-app", disableCache=true.
  await runPair(mobileOptionsProfile, async (s) => {
    await clearTables(s);
    const { cookie } = await signUpUser(s.a, s.profile.origin, "electron-opts");
    const verifier = randomBytes(32).toString("base64url");
    const challenge = s256Challenge(verifier);

    // Default client_id="electron" is rejected when clientID="desktop-app".
    const wrongClient = await postJson(
      s.a,
      s.profile.origin,
      `/electron/transfer-user?client_id=electron&state=st-opt&code_challenge=${encodeURIComponent(challenge)}`,
      {},
      { cookie },
    );
    expect(wrongClient.status).toBe(400);
    expect(((await wrongClient.json()) as { code: string }).code).toBe(
      "INVALID_CLIENT_ID",
    );

    const transfer = await postJson(
      s.a,
      s.profile.origin,
      `/electron/transfer-user?client_id=desktop-app&state=st-opt&code_challenge=${encodeURIComponent(challenge)}`,
      {},
      { cookie },
    );
    expect(transfer.status).toBe(200);
    const customCookie = findSetCookie(transfer, "mobile-auth.desktop-app");
    expect(customCookie).toBeTruthy();
    expect(customCookie).toContain("Max-Age=60");
    expect(customCookie!.toLowerCase()).not.toContain("httponly");
    const code = (
      (await transfer.json()) as { electron_authorization_code: string }
    ).electron_authorization_code;

    // Wait for codeExpiresIn=2s to expire, then verify 404 INVALID_TOKEN.
    await new Promise((resolve) => setTimeout(resolve, 2300));
    const expired = await postJson(s.b, s.profile.origin, "/electron/token", {
      token: code,
      state: "st-opt",
      code_verifier: verifier,
    });
    expect(expired.status).toBe(404);
    expect(((await expired.json()) as { code: string }).code).toBe(
      "INVALID_TOKEN",
    );
  });

  // useSecureCookies=true: session cookie uses __Secure- prefix, while Electron redirect cookie
  // MUST keep raw <cookiePrefix>.<clientID> name without __Secure- (matching pinned upstream).
  await runPair(mobileSecureCookiesProfile, async (s) => {
    await clearTables(s);
    const verifier = randomBytes(32).toString("base64url");
    const challenge = s256Challenge(verifier);
    const su = await signUpUser(
      s.a,
      s.profile.origin,
      "electron-secure",
      `?client_id=electron&state=st-sec-su&code_challenge=${encodeURIComponent(challenge)}`,
    );
    expect(
      findSetCookie(su.response, "__Secure-better-auth.session_token"),
    ).toBeTruthy();
    const suRedirect = findSetCookie(su.response, "better-auth.electron");
    expect(suRedirect).toBeTruthy();
    expect(
      findSetCookie(su.response, "__Secure-better-auth.electron"),
    ).toBeNull();
    expect(suRedirect).toContain("; Secure");
    expect(suRedirect!.toLowerCase()).not.toContain("httponly");

    const transfer = await postJson(
      s.b,
      s.profile.origin,
      `/electron/transfer-user?client_id=electron&state=st-sec-tx&code_challenge=${encodeURIComponent(challenge)}`,
      {},
      { cookie: su.cookie },
    );
    expect(transfer.status).toBe(200);
    const txRedirect = findSetCookie(transfer, "better-auth.electron");
    expect(txRedirect).toBeTruthy();
    expect(
      findSetCookie(transfer, "__Secure-better-auth.electron"),
    ).toBeNull();
    expect(txRedirect).toContain("; Secure");
    expect(txRedirect!.toLowerCase()).not.toContain("httponly");
  });
});

it("electron denies pending two-factor sessions and banned users", async () => {
  await runPair(mobileTwoFactorProfile, async (s) => {
    await clearTables(s);
    const { email, password, cookie } = await signUpUser(
      s.a,
      s.profile.origin,
      "electron-2fa",
    );

    const enableRes = await postJson(
      s.a,
      s.profile.origin,
      "/two-factor/enable",
      { password },
      { cookie },
    );
    expect(enableRes.status).toBe(200);
    const { totpURI } = (await enableRes.json()) as { totpURI: string };
    const secret = new URL(totpURI).searchParams.get("secret")!;
    const verifyEnable = await postJson(
      s.a,
      s.profile.origin,
      "/two-factor/verify-totp",
      { code: computeTotp(secret) },
      { cookie },
    );
    expect(verifyEnable.status).toBe(200);

    // Sign in with Electron query params while 2FA is pending: MUST NOT issue authorization code or redirect cookie!
    const verifier = randomBytes(32).toString("base64url");
    const challenge = s256Challenge(verifier);
    const pendingSignIn = await postJson(
      s.b,
      s.profile.origin,
      `/sign-in/email?client_id=electron&state=st-2fa&code_challenge=${encodeURIComponent(challenge)}`,
      { email, password },
    );
    expect(pendingSignIn.status).toBe(200);
    const pendingBody = (await pendingSignIn.json()) as Record<string, unknown>;
    expect(pendingBody.twoFactorRedirect).toBe(true);
    expect(pendingBody.electron_authorization_code).toBeUndefined();
    expect(findSetCookie(pendingSignIn, "better-auth.electron")).toBeNull();

    // Pending two_factor cookie cannot authorize /electron/transfer-user!
    const pendingCookie = cookieHeaderFromResponse(pendingSignIn);
    const pendingTransfer = await postJson(
      s.a,
      s.profile.origin,
      `/electron/transfer-user?client_id=electron&state=st-2fa&code_challenge=${encodeURIComponent(challenge)}`,
      {},
      { cookie: pendingCookie },
    );
    expect(pendingTransfer.status).toBe(401);
  });

  await runPair(mobileAdminProfile, async (s) => {
    await clearTables(s);
    const { cookie: adminCookie } = await signUpUser(
      s.a,
      s.profile.origin,
      "electron-admin",
    );
    const { body: userBody, cookie: userCookie } = await signUpUser(
      s.a,
      s.profile.origin,
      "electron-banned",
    );
    const userId = (userBody.user as { id: string }).id;
    await s.db.query(
      'UPDATE "public"."user" SET "role" = \'admin\' WHERE "id" != $1',
      [userId],
    );

    const verifier = randomBytes(32).toString("base64url");
    const transfer = await postJson(
      s.a,
      s.profile.origin,
      `/electron/transfer-user?client_id=electron&state=st-ban&code_challenge=${encodeURIComponent(s256Challenge(verifier))}`,
      {},
      { cookie: userCookie },
    );
    expect(transfer.status).toBe(200);
    const code = (
      (await transfer.json()) as { electron_authorization_code: string }
    ).electron_authorization_code;

    const banRes = await postJson(
      s.b,
      s.profile.origin,
      "/admin/ban-user",
      { userId, banReason: "compromised" },
      { cookie: adminCookie },
    );
    expect(banRes.status).toBe(200);

    const exchangeBanned = await postJson(
      s.b,
      s.profile.origin,
      "/electron/token",
      {
        token: code,
        state: "st-ban",
        code_verifier: verifier,
      },
    );
    expect(exchangeBanned.status).toBe(404);
    expect(exchangeBanned.headers.getSetCookie()).toHaveLength(0);
  });
});

it("expo and electron work under mapped UUID and serial database schemas", async () => {
  for (const profile of [mobileMappedSchemaProfile, mobileSerialSchemaProfile]) {
    await runPair(profile, async (s) => {
      const { email, cookie } = await signUpUser(
        s.a,
        s.profile.origin,
        `schema-${profile.id}`,
      );
      const verifier = randomBytes(32).toString("base64url");
      const transfer = await postJson(
        s.a,
        s.profile.origin,
        `/electron/transfer-user?client_id=electron&state=st-schema&code_challenge=${encodeURIComponent(s256Challenge(verifier))}`,
        {},
        { cookie },
      );
      expect(transfer.status).toBe(200);
      const code = (
        (await transfer.json()) as { electron_authorization_code: string }
      ).electron_authorization_code;
      const exchange = await postJson(s.b, s.profile.origin, "/electron/token", {
        token: code,
        state: "st-schema",
        code_verifier: verifier,
      });
      expect(exchange.status).toBe(200);
      const body = (await exchange.json()) as {
        token: string;
        user: { email: string };
      };
      expect(body.token).toBeTruthy();
      expect(body.user.email).toBe(email);
    });
  }
});

it("disabled sibling omits all Expo and Electron routes and hooks", async () => {
  await runPair(mobileDisabledProfile, async (s) => {
    await clearTables(s);
    const peer = requireGithubPeer();
    peer.reset();

    // All 4 HTTP routes return 404.
    const r1 = await s.a.get(
      `/expo-authorization-proxy?authorizationURL=${encodeURIComponent(`${peer.authorizeUrl}?state=x`)}`,
    );
    expect(r1.status).toBe(404);
    const r2 = await s.b.get(
      "/electron/init-oauth-proxy?provider=github&state=x&code_challenge=y",
    );
    expect(r2.status).toBe(404);
    const r3 = await postJson(
      s.a,
      s.profile.origin,
      "/electron/transfer-user?client_id=electron&state=x&code_challenge=y",
      {},
    );
    expect(r3.status).toBe(404);
    const r4 = await postJson(s.b, s.profile.origin, "/electron/token", {
      token: "x",
      state: "y",
      code_verifier: "z",
    });
    expect(r4.status).toBe(404);

    // Electron sign-up hook inactive: no electron_authorization_code or redirect cookie.
    const su = await signUpUser(
      s.a,
      s.profile.origin,
      "disabled-mobile",
      `?client_id=electron&state=st-off&code_challenge=${encodeURIComponent(s256Challenge("v"))}`,
    );
    expect(su.body.electron_authorization_code).toBeUndefined();
    expect(findSetCookie(su.response, "better-auth.electron")).toBeNull();

    // Expo expo-origin hook inactive: cookie-bearing POST without Origin fails 403 MISSING_OR_NULL_ORIGIN.
    const noOverride = await s.b.request("/sign-out", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        cookie: su.cookie,
        "expo-origin": "myapp://",
      },
      body: "{}",
    });
    expect(noOverride.status).toBe(403);
    expect(((await noOverride.json()) as { code: string }).code).toBe(
      "MISSING_OR_NULL_ORIGIN",
    );

    // Expo deep-link cookie injection inactive: custom-scheme callback redirect has NO cookie query param.
    const begin = await postJson(s.a, s.profile.origin, "/sign-in/social", {
      provider: "github",
      callbackURL: "myapp:///disabled-cb",
      disableRedirect: true,
    });
    expect(begin.status).toBe(200);
    const auth = peer.authorizeFromUrl(
      ((await begin.json()) as { url: string }).url,
    );
    const cb = await s.b.request(
      `/callback/github?code=${encodeURIComponent(auth.code)}&state=${encodeURIComponent(auth.state)}`,
      {
        method: "GET",
        headers: { cookie: cookieHeaderFromResponse(begin) },
      },
    );
    expect(cb.status).toBe(302);
    const loc = new URL(cb.headers.get("location")!);
    expect(loc.protocol).toBe("myapp:");
    expect(loc.searchParams.has("cookie")).toBe(false);
  });
});

it("typed facades, direct probes, and standalone probe isolation match upstream", async () => {
  await runPair(mobileProfile, async (s) => {
    await clearTables(s);
    const peer = requireGithubPeer();
    peer.reset();

    // 1. Expo facade + direct probe for expoAuthorizationProxy.
    const unissuedUrl = `${peer.authorizeUrl}?client_id=${CLIENT_ID}&state=probe-state-1`;
    const expoFacade = (await s.a.direct("expo.facade.expoAuthorizationProxy", {
      query: { authorizationURL: unissuedUrl },
    })) as { ok: boolean; status: number; value: { location: string | null } };
    expect(expoFacade.ok).toBe(true);
    expect(expoFacade.status).toBe(302);
    expect(expoFacade.value.location).toBe(unissuedUrl);

    const expoDirectBad = (await s.b.direct(
      "expo.direct.expoAuthorizationProxy",
      {
        query: { authorizationURL: "http://insecure.example.test/auth?state=x" },
      },
    )) as { ok: boolean; status: number };
    expect(expoDirectBad.ok).toBe(false);
    expect(expoDirectBad.status).toBe(400);

    // 2. Electron facade + direct probe for initOAuthProxy, transferUser, token.
    const initFacade = (await s.a.direct(
      "electron.facade.electronInitOAuthProxy",
      {
        query: {
          provider: "github",
          state: "probe-el-state",
          code_challenge: s256Challenge("probe-verifier"),
        },
      },
    )) as { ok: boolean; status: number; value: { location: string | null } };
    expect(initFacade.ok).toBe(true);
    expect(initFacade.status).toBe(302);
    expect(initFacade.value.location).toContain(peer.authorizeUrl);

    const { email, cookie } = await signUpUser(
      s.a,
      s.profile.origin,
      "electron-probe",
    );
    const verifier = randomBytes(32).toString("base64url");
    const transferFacade = (await s.b.direct(
      "electron.facade.electronTransferUser",
      {
        cookie,
        query: {
          client_id: "electron",
          state: "probe-transfer",
          code_challenge: s256Challenge(verifier),
        },
        body: { callbackURL: "https://trusted.example.test/probe" },
      },
    )) as {
      ok: boolean;
      status: number;
      value: {
        url: string | null;
        redirect: boolean;
        electron_authorization_code: string;
      };
    };
    expect(transferFacade.ok).toBe(true);
    expect(transferFacade.status).toBe(200);
    expect(transferFacade.value.redirect).toBe(true);
    expect(transferFacade.value.url).toBe("https://trusted.example.test/probe");

    const tokenFacade = (await s.a.direct("electron.facade.electronToken", {
      body: {
        token: transferFacade.value.electron_authorization_code,
        state: "probe-transfer",
        code_verifier: verifier,
      },
    })) as {
      ok: boolean;
      status: number;
      value: { token: string; user: { email: string } };
    };
    expect(tokenFacade.ok).toBe(true);
    expect(tokenFacade.status).toBe(200);
    expect(tokenFacade.value.token).toBeTruthy();
    expect(tokenFacade.value.user.email).toBe(email);

    // Public HTTP listener never mounts probe-only routes.
    const probeLeak = await s.b.get("/expo.facade.expoAuthorizationProxy");
    expect(probeLeak.status).toBe(404);
  });
});

describe("mobile profile, TOML rendering, and startup validation", () => {
  it("validates expo and electron profile options and rejects callbacks/invalid tokens", () => {
    expect(parseExpoConfig({})).toEqual({});
    expect(parseExpoConfig({ disableOriginOverride: true })).toEqual({
      disableOriginOverride: true,
    });
    expect(() => parseExpoConfig({ unknown: true })).toThrow();
    expect(() => parseExpoConfig({ disableOriginOverride: "yes" })).toThrow();

    expect(parseElectronConfig({})).toEqual({});
    expect(
      parseElectronConfig({
        codeExpiresIn: 120,
        redirectCookieExpiresIn: 60,
        cookiePrefix: "my-app",
        clientID: "desktop",
      }),
    ).toEqual({
      codeExpiresIn: 120,
      redirectCookieExpiresIn: 60,
      cookiePrefix: "my-app",
      clientID: "desktop",
    });
    expect(() => parseElectronConfig({ codeExpiresIn: 0 })).toThrow();
    expect(() => parseElectronConfig({ codeExpiresIn: 1.5 })).toThrow();
    expect(() => parseElectronConfig({ codeExpiresIn: 34_560_001 })).toThrow();
    expect(() =>
      parseElectronConfig({ redirectCookieExpiresIn: -1 }),
    ).toThrow();
    expect(() => parseElectronConfig({ cookiePrefix: "bad;prefix" })).toThrow();
    expect(() => parseElectronConfig({ clientID: "bad=id" })).toThrow();
    expect(() => parseElectronConfig({ clientID: "" })).toThrow();
    expect(() => parseElectronConfig({ extra: 1 })).toThrow();
    expect(() => parseElectronConfig({ clientID: () => "x" })).toThrow();
  });

  it("renders Blood TOML with max_header_bytes=8192 and rejects invalid startup config without leaking secrets", async () => {
    const profile = withOrigin(mobileOptionsProfile, "http://127.0.0.1:41234");
    const toml = renderBloodHostConfig(profile, {
      includeProbeFixtures: false,
    });
    expect(toml).toContain("max_header_bytes = 8192");
    expect(toml).toContain("expo = true");
    expect(toml).toContain("electron = true");
    expect(toml).toContain("[auth.expo]");
    expect(toml).toContain("[auth.electron]");
    expect(toml).toContain('cookie_prefix = "mobile-auth"');
    expect(toml).toContain('client_id = "desktop-app"');
    expect(toml).not.toContain(profile.keys.secret);

    const hosts = await ensureBloodHosts();
    const dir = await mkdtemp("/tmp/bloody-mobile-startup-");
    const syntheticSecret = "synthetic-mobile-startup-secret-must-not-leak-987654";
    const syntheticDb =
      "postgresql://postgres:synthetic-mobile-db-secret-987654@127.0.0.1:1/unused";
    try {
      const badToml = toml.replace(
        "code_expires_in = 2",
        "code_expires_in = 0",
      );
      const cfgPath = join(dir, "bad-mobile.toml");
      await writeFile(cfgPath, badToml, "utf8");
      const result = await new Promise<{ code: number | null; stderr: string }>(
        (resolve) => {
          const child = spawn(hosts.server, [cfgPath], {
            env: {
              ...process.env,
              BETTER_AUTH_SECRET: syntheticSecret,
              BETTER_AUTH_URL: "http://127.0.0.1:41234",
              DATABASE_URL: syntheticDb,
            },
          });
          let stderr = "";
          child.stderr.on("data", (chunk: Buffer) => {
            stderr += chunk.toString("utf8");
          });
          child.on("close", (code) => resolve({ code, stderr }));
        },
      );
      expect(result.code).not.toBe(0);
      expect(result.stderr).not.toContain(syntheticSecret);
      expect(result.stderr).not.toContain("synthetic-mobile-db-secret-987654");
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
});
