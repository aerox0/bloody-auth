import { spawnSync } from "node:child_process";
import { createHash, randomBytes, randomInt } from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { afterAll, beforeAll, expect, it } from "bun:test";
import { renderBloodHostConfig } from "../harness/blood.js";
import {
  startChecksPeer,
  type ChecksPeer,
} from "../harness/checks-peer.js";
import { closeDatabaseFixture } from "../harness/database.js";
import {
  generateDeliveryCertificates,
  startDeliverySink,
  type DeliveryCertificates,
  type DeliverySink,
} from "../harness/delivery-sink.js";
import { runPair, scenario, type Pair, type Side } from "../harness/pair.js";
import { ensureBloodHosts } from "../harness/probes.js";
import { referenceProfile, type Profile } from "../harness/profile.js";
import {
  CHECKS_BOTID_TOKEN,
  CHECKS_CAPTCHA_SECRET,
  CHECKS_EMAIL_OTP_TEMPLATE,
  CHECKS_ENV,
  CHECKS_PHONE_RESET_TEMPLATE,
  CHECKS_PHONE_TEMPLATE,
  CHECKS_RESET_TEMPLATE,
  checksBotIdBotProfile,
  checksBotIdDenyProfile,
  checksBotIdErrorProfile,
  checksBotIdHttpErrorProfile,
  checksBotIdProfile,
  checksBotIdTimeoutProfile,
  checksBotIdVerifiedProfile,
  checksCaptchaDisabledProfile,
  checksCaptchaFoxProfile,
  checksCaptchaMissingSecretProfile,
  checksCaptchaTimeoutProfile,
  checksCustomBasePathProfile,
  checksCustomEndpointsProfile,
  checksDisabledProfile,
  checksGoogleProfile,
  checksHCaptchaProfile,
  checksHibpDisabledProfile,
  checksHibpNoPathsProfile,
  checksHibpOptionsProfile,
  checksHibpPathsProfile,
  checksHibpSignupDuplicateProfile,
  checksHibpTimeoutProfile,
  checksHibpUsernamePathProfile,
  checksOriginProfile,
  checksPasswordPathsProfile,
  checksProfile,
  checksRateLimitProfile,
  checksTwoFactorPathsProfile,
  checksWildcardNestedProfile,
  checksWildcardSingleProfile,
} from "../profiles/checks.js";

let peer: ChecksPeer | null = null;
let certs: DeliveryCertificates | null = null;
let sink: DeliverySink | null = null;
let emailToken = "";
let smsToken = "";

beforeAll(async () => {
  peer = await startChecksPeer();
  process.env[CHECKS_ENV.captchaUrl] = peer.captchaUrl;
  process.env[CHECKS_ENV.hibpUrl] = peer.hibpUrl;
  process.env[CHECKS_ENV.botidUrl] = peer.botidUrl;
  process.env[CHECKS_ENV.botidToken] = CHECKS_BOTID_TOKEN;
  process.env[CHECKS_ENV.trustRoots] = peer.caPath;

  certs = await generateDeliveryCertificates();
  emailToken = randomBytes(24).toString("hex");
  smsToken = randomBytes(24).toString("hex");
  sink = await startDeliverySink({
    certPem: certs.serverCertPem,
    keyPem: certs.serverKeyPem,
    tokens: { email: emailToken, sms: smsToken },
  });
  process.env[CHECKS_ENV.emailUrl] = `${sink.url}/email`;
  process.env[CHECKS_ENV.emailToken] = emailToken;
  process.env[CHECKS_ENV.smsUrl] = `${sink.url}/sms`;
  process.env[CHECKS_ENV.smsToken] = smsToken;
  process.env[CHECKS_ENV.deliveryTrustRoots] = certs.caPath;
});

afterAll(async () => {
  const errors: unknown[] = [];
  for (const key of Object.values(CHECKS_ENV)) {
    delete process.env[key];
  }
  for (const close of [
    () => peer?.close(),
    () => sink?.close(),
    () => certs?.close(),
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

function requirePeer(): ChecksPeer {
  if (!peer) throw new Error("checks peer unavailable");
  return peer;
}

function uniqueEmail(label: string): string {
  return `${label}-${randomBytes(6).toString("hex")}@example.test`;
}

function uniquePhone(): string {
  return `+1${String(randomInt(100000000, 999999999))}`;
}

function syntheticPassword(): string {
  return `Synthetic-Pass-${randomBytes(8).toString("hex")}`;
}

function sha1Upper(value: string): string {
  return createHash("sha1").update(value, "utf8").digest("hex").toUpperCase();
}

function configureHibpRange(
  target: ChecksPeer,
  password: string,
  line: (suffix: string) => string,
): { prefix: string; suffix: string } {
  const hash = sha1Upper(password);
  const prefix = hash.slice(0, 5);
  const suffix = hash.slice(5);
  target.setBehavior({
    hibpRanges: {
      ...target.behavior.hibpRanges,
      [prefix]: line(suffix),
    },
  });
  return { prefix, suffix };
}

function cookieHeaderFromResponse(response: Response): string {
  const map = new Map<string, string>();
  for (const entry of response.headers.getSetCookie()) {
    const first = entry.split(";")[0] ?? "";
    const eq = first.indexOf("=");
    if (eq <= 0) continue;
    const name = first.slice(0, eq);
    const value = first.slice(eq + 1);
    if (value.length === 0 || /;\s*max-age=0\b/i.test(entry)) map.delete(name);
    else map.set(name, value);
  }
  return [...map.entries()].map(([name, value]) => `${name}=${value}`).join("; ");
}

async function postJson(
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

async function directOp(
  side: Side,
  operation: string,
  input: object,
): Promise<unknown> {
  try {
    return await side.direct(operation, input);
  } catch (error) {
    throw new Error(
      `direct ${operation} failed: ${error instanceof Error ? error.message : String(error)}`,
    );
  }
}

async function userRowsByEmail(
  s: Pair,
  email: string,
): Promise<Array<Record<string, unknown>>> {
  const result = await s.db.query('SELECT * FROM "user" WHERE "email" = $1', [
    email,
  ]);
  return result.rows as Array<Record<string, unknown>>;
}

function receiptStart(): number {
  return sink?.receipts.length ?? 0;
}

function latestEmailReceipt(
  recipient: string,
  template: string,
  since: number,
): { body: string; link: string } {
  const all = sink?.receipts ?? [];
  for (let index = all.length - 1; index >= since; index--) {
    const receipt = all[index]!;
    if (
      receipt.channel === "email" &&
      receipt.recipient === recipient &&
      receipt.template === template
    ) {
      return { body: receipt.body, link: receipt.link };
    }
  }
  throw new Error(`email receipt missing for ${recipient}/${template}`);
}

function latestSmsReceipt(
  recipient: string,
  template: string,
  since: number,
): string {
  const all = sink?.receipts ?? [];
  for (let index = all.length - 1; index >= since; index--) {
    const receipt = all[index]!;
    if (
      receipt.channel === "sms" &&
      receipt.recipient === recipient &&
      receipt.template === template
    ) {
      const match = /(\d{6,64})/.exec(receipt.body);
      if (match) return match[1]!;
    }
  }
  throw new Error(`sms receipt missing for ${recipient}/${template}`);
}

// ---------------------------------------------------------------------------
// Required scenario: blocked signup writes nothing
// ---------------------------------------------------------------------------

scenario("checks", async (s) => {
  const origin = s.profile.origin;
  const checksPeer = requirePeer();
  checksPeer.reset();
  const email = uniqueEmail("blocked-signup");
  const password = "Compromised-Pass-1";
  configureHibpRange(checksPeer, password, (suffix) => `${suffix}:42\r\n`);
  const body = { name: "Blocked User", email, password };
  const missing = await postJson(s.a, origin, "/sign-up/email", body);
  const blocked = await postJson(s.a, origin, "/sign-up/email", body, {
    "x-captcha-response": "accepted-token",
  });
  const createdUserRows = (
    await s.db.query('SELECT "id" FROM "user" WHERE "email" = $1', [email])
  ).rows;
  // @ts-expect-error Response.json() is typed unknown in the harness
  expect((await missing.json()).code).toBe("MISSING_RESPONSE")
  // @ts-expect-error Response.json() is typed unknown in the harness
  expect((await blocked.json()).code).toBe("PASSWORD_COMPROMISED")
  expect(createdUserRows).toHaveLength(0)
  const sessionRows = (
    await s.db.query('SELECT "id" FROM "session"')
  ).rows;
  const verificationRows = (
    await s.db.query('SELECT "id" FROM "verification"')
  ).rows;
  expect(sessionRows).toHaveLength(0);
  expect(verificationRows).toHaveLength(0);
});

// ---------------------------------------------------------------------------
// CAPTCHA providers, policies and request filtering
// ---------------------------------------------------------------------------

it("checks captcha cloudflare, policies, filtering and ordering", async () => {
  await runPair(checksProfile, async (s) => {
    const origin = s.profile.origin;
    const checksPeer = requirePeer();
    checksPeer.reset();

    // Missing response returns JSON 400 before route body handling.
    const missingEmail = uniqueEmail("captcha-missing");
    const missing = await postJson(s.a, origin, "/sign-up/email", {
      name: "Missing",
      email: missingEmail,
      password: syntheticPassword(),
    });
    expect(missing.status).toBe(400);
    expect(missing.headers.get("content-type")).toBe("application/json");
    expect(await missing.json()).toEqual({
      message: "Missing CAPTCHA response",
      code: "MISSING_RESPONSE",
    });
    expect(await userRowsByEmail(s, missingEmail)).toHaveLength(0);

    // Captcha runs before body validation: malformed JSON without a token is
    // blocked as MISSING_RESPONSE rather than a body validation error.
    const malformedBody = await s.a.request("/sign-up/email", {
      method: "POST",
      credentials: "omit",
      headers: { "content-type": "application/json", origin },
      body: "{",
    });
    expect(malformedBody.status).toBe(400);
    expect((await malformedBody.json() as any).code).toBe("MISSING_RESPONSE");

    // Trailing slash is normalized and still protected.
    const trailing = await s.a.request("/sign-up/email/", {
      method: "POST",
      credentials: "omit",
      headers: { "content-type": "application/json", origin },
      body: JSON.stringify({
        name: "Trailing",
        email: uniqueEmail("captcha-trailing"),
        password: syntheticPassword(),
      }),
    });
    expect(trailing.status).toBe(400);
    expect((await trailing.json() as any).code).toBe("MISSING_RESPONSE");

    // Duplicate slashes and sub-routes are not treated as matches.
    const countBefore = checksPeer.captchaRequests.length;
    const duplicate = await postJson(s.a, origin, "/sign-up//email", {
      name: "Duplicate",
      email: uniqueEmail("captcha-duplicate"),
      password: syntheticPassword(),
    });
    expect(duplicate.status).toBe(404);
    const subroute = await postJson(s.a, origin, "/sign-in/email/extra-segment", {});
    expect(subroute.status).not.toBe(400);
    expect(checksPeer.captchaRequests.length).toBe(countBefore);

    // Rejected token -> 403 VERIFICATION_FAILED.
    checksPeer.setBehavior({
      captchaBody: { success: false, "error-codes": ["invalid-input-response"] },
    });
    const rejected = await postJson(
      s.a,
      origin,
      "/sign-up/email",
      {
        name: "Rejected",
        email: uniqueEmail("captcha-rejected"),
        password: syntheticPassword(),
      },
      { "x-captcha-response": "bad-token" },
    );
    expect(rejected.status).toBe(403);
    expect(await rejected.json()).toEqual({
      message: "Captcha verification failed",
      code: "VERIFICATION_FAILED",
    });

    // Action and hostname mismatches fail closed.
    checksPeer.setBehavior({
      captchaBody: { success: true, action: "signup", hostname: "example.test" },
    });
    const actionMismatch = await postJson(
      s.a,
      origin,
      "/sign-up/email",
      {
        name: "Action",
        email: uniqueEmail("captcha-action"),
        password: syntheticPassword(),
      },
      { "x-captcha-response": "action-token" },
    );
    expect(actionMismatch.status).toBe(403);
    checksPeer.setBehavior({
      captchaBody: { success: true, action: "login", hostname: "evil.example" },
    });
    const hostnameMismatch = await postJson(
      s.a,
      origin,
      "/sign-up/email",
      {
        name: "Host",
        email: uniqueEmail("captcha-host"),
        password: syntheticPassword(),
      },
      { "x-captcha-response": "host-token" },
    );
    expect(hostnameMismatch.status).toBe(403);

    // Successful signup with accepted CAPTCHA and uncompromised password.
    checksPeer.setBehavior({
      captchaBody: {
        success: true,
        challenge_ts: "2026-01-01T00:00:00.000Z",
        hostname: "example.test",
        action: "login",
        score: 0.9,
        "error-codes": [],
      },
    });
    checksPeer.clearRequests();
    const acceptedEmail = uniqueEmail("captcha-accepted");
    const accepted = await postJson(
      s.a,
      origin,
      "/sign-up/email",
      {
        name: "Accepted",
        email: acceptedEmail,
        password: syntheticPassword(),
      },
      { "X-CAPTCHA-RESPONSE": "accepted-token", "x-forwarded-for": "127.0.0.1" },
    );
    expect(accepted.status).toBe(200);
    expect(await userRowsByEmail(s, acceptedEmail)).toHaveLength(1);
    expect(checksPeer.captchaRequests).toHaveLength(1);
    const captchaRequest = checksPeer.captchaRequests[0]!;
    expect(captchaRequest.method).toBe("POST");
    expect(captchaRequest.path).toBe("/captcha/siteverify");
    expect(captchaRequest.headers["content-type"]).toBe("application/json");
    expect(captchaRequest.body.secret).toBe(CHECKS_CAPTCHA_SECRET);
    expect(captchaRequest.body.response).toBe("accepted-token");
    expect(captchaRequest.body.remoteip).toBe("127.0.0.1");

    // Malformed provider response and non-2xx provider status fail closed 500.
    checksPeer.setBehavior({ captchaRawBody: "not-json" });
    const malformedProviderEmail = uniqueEmail("captcha-malformed-provider");
    const malformedProvider = await postJson(
      s.a,
      origin,
      "/sign-up/email",
      {
        name: "Malformed Provider",
        email: malformedProviderEmail,
        password: syntheticPassword(),
      },
      { "x-captcha-response": "token" },
    );
    expect(malformedProvider.status).toBe(403);
    expect(await malformedProvider.json()).toEqual({
      message: "Captcha verification failed",
      code: "VERIFICATION_FAILED",
    });
    expect(await userRowsByEmail(s, malformedProviderEmail)).toHaveLength(0);
    checksPeer.setBehavior({ captchaRawBody: "" });
    const emptyProviderEmail = uniqueEmail("captcha-empty-provider");
    const emptyProvider = await postJson(
      s.a,
      origin,
      "/sign-up/email",
      {
        name: "Empty Provider",
        email: emptyProviderEmail,
        password: syntheticPassword(),
      },
      { "x-captcha-response": "token" },
    );
    expect(emptyProvider.status).toBe(500);
    expect((await emptyProvider.json() as any).code).toBe("UNKNOWN_ERROR");
    expect(await userRowsByEmail(s, emptyProviderEmail)).toHaveLength(0);
    checksPeer.setBehavior({
      captchaRawBody: null,
      captchaStatus: 503,
      captchaBody: { success: true },
    });
    const statusProviderEmail = uniqueEmail("captcha-status-provider");
    const statusProvider = await postJson(
      s.a,
      origin,
      "/sign-up/email",
      {
        name: "Status Provider",
        email: statusProviderEmail,
        password: syntheticPassword(),
      },
      { "x-captcha-response": "token" },
    );
    expect(statusProvider.status).toBe(500);
    expect((await statusProvider.json() as any).code).toBe("UNKNOWN_ERROR");
    expect(await userRowsByEmail(s, statusProviderEmail)).toHaveLength(0);
    checksPeer.setBehavior({ captchaStatus: 200, captchaBody: {
      success: true,
      challenge_ts: "2026-01-01T00:00:00.000Z",
      hostname: "example.test",
      action: "login",
      score: 0.9,
      "error-codes": [],
    } });
  });

  await runPair(checksGoogleProfile, async (s) => {
    const origin = s.profile.origin;
    const checksPeer = requirePeer();
    checksPeer.reset();
    checksPeer.setBehavior({
      captchaBody: {
        success: true,
        score: 0.4,
        action: "login",
        hostname: "example.test",
        challenge_ts: "2026-01-01T00:00:00.000Z",
      },
    });
    const lowScore = await postJson(
      s.a,
      origin,
      "/sign-up/email",
      {
        name: "Low Score",
        email: uniqueEmail("google-low"),
        password: syntheticPassword(),
      },
      { "x-captcha-response": "token" },
    );
    expect(lowScore.status).toBe(403);

    checksPeer.setBehavior({
      captchaBody: {
        success: true,
        score: 0.9,
        action: "login",
        hostname: "example.test",
        challenge_ts: "2026-01-01T00:00:00.000Z",
      },
    });
    checksPeer.clearRequests();
    const highScore = await postJson(
      s.a,
      origin,
      "/sign-up/email",
      {
        name: "High Score",
        email: uniqueEmail("google-high"),
        password: syntheticPassword(),
      },
      { "x-captcha-response": "token", "x-forwarded-for": "203.0.113.9" },
    );
    expect(highScore.status).toBe(200);
    expect(checksPeer.captchaRequests).toHaveLength(1);
    const googleRequest = checksPeer.captchaRequests[0]!;
    expect(googleRequest.headers["content-type"]).toBe(
      "application/x-www-form-urlencoded",
    );
    expect(googleRequest.body.secret).toBe(CHECKS_CAPTCHA_SECRET);
    expect(googleRequest.body.response).toBe("token");
    expect(googleRequest.body.remoteip).toBe("203.0.113.9");

    checksPeer.setBehavior({
      captchaBody: {
        success: true,
        action: "signup",
        hostname: "example.test",
        challenge_ts: "2026-01-01T00:00:00.000Z",
      },
    });
    const v2Mismatch = await postJson(
      s.a,
      origin,
      "/sign-up/email",
      {
        name: "Action",
        email: uniqueEmail("google-action"),
        password: syntheticPassword(),
      },
      { "x-captcha-response": "token" },
    );
    expect(v2Mismatch.status).toBe(403);

    checksPeer.setBehavior({
      captchaBody: {
        success: true,
        score: 0.9,
        action: "login",
        hostname: "other.example",
        challenge_ts: "2026-01-01T00:00:00.000Z",
      },
    });
    const hostMismatch = await postJson(
      s.a,
      origin,
      "/sign-up/email",
      {
        name: "Host",
        email: uniqueEmail("google-host"),
        password: syntheticPassword(),
      },
      { "x-captcha-response": "token" },
    );
    expect(hostMismatch.status).toBe(403);
  });

  await runPair(checksHCaptchaProfile, async (s) => {
    const origin = s.profile.origin;
    const checksPeer = requirePeer();
    checksPeer.reset();
    checksPeer.clearRequests();
    const success = await postJson(
      s.a,
      origin,
      "/sign-up/email",
      {
        name: "HCaptcha",
        email: uniqueEmail("hcaptcha"),
        password: syntheticPassword(),
      },
      { "x-captcha-response": "token", "x-forwarded-for": "198.51.100.7" },
    );
    expect(success.status).toBe(200);
    expect(checksPeer.captchaRequests).toHaveLength(1);
    expect(checksPeer.captchaRequests[0]!.body.sitekey).toBe("hcaptcha-site-key");
    expect(checksPeer.captchaRequests[0]!.body.remoteip).toBe("198.51.100.7");
    checksPeer.setBehavior({ captchaBody: { success: false } });
    const failure = await postJson(
      s.a,
      origin,
      "/sign-up/email",
      {
        name: "HCaptcha Fail",
        email: uniqueEmail("hcaptcha-fail"),
        password: syntheticPassword(),
      },
      { "x-captcha-response": "token" },
    );
    expect(failure.status).toBe(403);
  });

  await runPair(checksCaptchaFoxProfile, async (s) => {
    const origin = s.profile.origin;
    const checksPeer = requirePeer();
    checksPeer.reset();
    checksPeer.clearRequests();
    const success = await postJson(
      s.a,
      origin,
      "/sign-up/email",
      {
        name: "CaptchaFox",
        email: uniqueEmail("captchafox"),
        password: syntheticPassword(),
      },
      { "x-captcha-response": "token", "x-forwarded-for": "198.51.100.8" },
    );
    expect(success.status).toBe(200);
    expect(checksPeer.captchaRequests).toHaveLength(1);
    const body = checksPeer.captchaRequests[0]!.body;
    expect(body.sitekey).toBe("captchafox-site-key");
    expect(body.remoteIp).toBe("198.51.100.8");
    expect(body.remoteip).toBeUndefined();
    checksPeer.setBehavior({ captchaBody: { success: false } });
    const failure = await postJson(
      s.a,
      origin,
      "/sign-up/email",
      {
        name: "CaptchaFox Fail",
        email: uniqueEmail("captchafox-fail"),
        password: syntheticPassword(),
      },
      { "x-captcha-response": "token" },
    );
    expect(failure.status).toBe(403);
  });

  await runPair(checksBotIdProfile, async (s) => {
    const origin = s.profile.origin;
    const checksPeer = requirePeer();
    checksPeer.reset();
    checksPeer.setBehavior({
      botidBody: { isBot: false, isVerifiedBot: false },
    });
    checksPeer.clearRequests();
    const human = await postJson(s.a, origin, "/sign-up/email", {
      name: "Human",
      email: uniqueEmail("botid-human"),
      password: syntheticPassword(),
    });
    expect(human.status).toBe(200);
    if (s.pairing.a === "blood") {
      expect(checksPeer.botidRequests).toHaveLength(1);
      const botRequest = checksPeer.botidRequests[0]!;
      expect(botRequest.method).toBe("POST");
      expect(botRequest.path).toBe("/botid/v1/is-bot");
      expect(botRequest.headers["x-vercel-oidc-token"]).toBe(CHECKS_BOTID_TOKEN);
      expect(botRequest.body.vercelOidcToken).toBe(CHECKS_BOTID_TOKEN);
    }
  });

  await runPair(checksBotIdBotProfile, async (s) => {
    const origin = s.profile.origin;
    const checksPeer = requirePeer();
    checksPeer.reset();
    checksPeer.setBehavior({
      botidBody: { isBot: true, isVerifiedBot: false },
    });
    const bot = await postJson(s.a, origin, "/sign-up/email", {
      name: "Bot",
      email: uniqueEmail("botid-bot"),
      password: syntheticPassword(),
    });
    expect(bot.status).toBe(403);
    expect((await bot.json() as any).code).toBe("VERIFICATION_FAILED");
  });

  await runPair(checksBotIdVerifiedProfile, async (s) => {
    const origin = s.profile.origin;
    const checksPeer = requirePeer();
    checksPeer.reset();
    checksPeer.setBehavior({
      botidBody: {
        isBot: true,
        isVerifiedBot: true,
        verifiedBotName: "trusted-agent",
        verifiedBotCategory: "search",
      },
    });
    const verified = await postJson(s.a, origin, "/sign-up/email", {
      name: "Verified Bot",
      email: uniqueEmail("botid-verified"),
      password: syntheticPassword(),
    });
    expect(verified.status).toBe(200);
  });

  await runPair(checksBotIdDenyProfile, async (s) => {
    const origin = s.profile.origin;
    const checksPeer = requirePeer();
    checksPeer.reset();
    checksPeer.setBehavior({
      botidBody: { isBot: false, isVerifiedBot: false },
    });
    const denied = await postJson(s.a, origin, "/sign-up/email", {
      name: "Denied",
      email: uniqueEmail("botid-denied"),
      password: syntheticPassword(),
    });
    expect(denied.status).toBe(403);
  });

  await runPair(checksBotIdErrorProfile, async (s) => {
    const origin = s.profile.origin;
    const checksPeer = requirePeer();
    checksPeer.reset();
    const email = uniqueEmail("botid-error");
    const failed = await postJson(s.a, origin, "/sign-up/email", {
      name: "BotID Error",
      email,
      password: syntheticPassword(),
    });
    expect(failed.status).toBe(500);
    expect(await failed.json()).toEqual({
      message: "Something went wrong",
      code: "UNKNOWN_ERROR",
    });
    expect(await userRowsByEmail(s, email)).toHaveLength(0);
  });

  await runPair(checksBotIdHttpErrorProfile, async (s) => {
    const origin = s.profile.origin;
    const checksPeer = requirePeer();
    checksPeer.reset();
    checksPeer.setBehavior({ botidStatus: 500, botidBody: { error: "synthetic" } });
    const statusEmail = uniqueEmail("botid-http-status");
    const statusFailed = await postJson(s.a, origin, "/sign-up/email", {
      name: "BotID HTTP Status",
      email: statusEmail,
      password: syntheticPassword(),
    });
    expect(statusFailed.status).toBe(500);
    expect((await statusFailed.json() as any).code).toBe("UNKNOWN_ERROR");
    expect(await userRowsByEmail(s, statusEmail)).toHaveLength(0);

    checksPeer.setBehavior({ botidStatus: 200, botidRawBody: "not-json" });
    const malformedEmail = uniqueEmail("botid-http-malformed");
    const malformedFailed = await postJson(s.a, origin, "/sign-up/email", {
      name: "BotID HTTP Malformed",
      email: malformedEmail,
      password: syntheticPassword(),
    });
    expect(malformedFailed.status).toBe(500);
    expect((await malformedFailed.json() as any).code).toBe("UNKNOWN_ERROR");
    expect(await userRowsByEmail(s, malformedEmail)).toHaveLength(0);
    checksPeer.setBehavior({ botidRawBody: null });
  });

  await runPair(checksBotIdTimeoutProfile, async (s) => {
    const origin = s.profile.origin;
    const checksPeer = requirePeer();
    checksPeer.reset();
    checksPeer.setBehavior({ botidHang: true });
    const email = uniqueEmail("botid-timeout");
    const timedOut = await postJson(s.a, origin, "/sign-up/email", {
      name: "BotID Timeout",
      email,
      password: syntheticPassword(),
    });
    expect(timedOut.status).toBe(500);
    expect((await timedOut.json() as any).code).toBe("UNKNOWN_ERROR");
    expect(await userRowsByEmail(s, email)).toHaveLength(0);
  });

  await runPair(checksCaptchaMissingSecretProfile, async (s) => {
    const origin = s.profile.origin;
    const checksPeer = requirePeer();
    checksPeer.reset();
    const email = uniqueEmail("captcha-no-secret");
    const failed = await postJson(
      s.a,
      origin,
      "/sign-up/email",
      { name: "No Secret", email, password: syntheticPassword() },
      { "x-captcha-response": "token" },
    );
    expect(failed.status).toBe(500);
    expect(await failed.json()).toEqual({
      message: "Something went wrong",
      code: "UNKNOWN_ERROR",
    });
    expect(await userRowsByEmail(s, email)).toHaveLength(0);
    expect(checksPeer.captchaRequests).toHaveLength(0);
  });

  await runPair(checksCaptchaTimeoutProfile, async (s) => {
    const origin = s.profile.origin;
    const checksPeer = requirePeer();
    checksPeer.reset();
    checksPeer.setBehavior({ captchaHang: true });
    const email = uniqueEmail("captcha-timeout");
    const timedOut = await postJson(
      s.a,
      origin,
      "/sign-up/email",
      { name: "Captcha Timeout", email, password: syntheticPassword() },
      { "x-captcha-response": "token" },
    );
    expect(timedOut.status).toBe(500);
    expect((await timedOut.json() as any).code).toBe("UNKNOWN_ERROR");
    expect(await userRowsByEmail(s, email)).toHaveLength(0);
  });
}, { timeout: 600_000 });

it("checks captcha wildcard, custom endpoints, base path, origin and rate limit", async () => {
  await runPair(checksWildcardSingleProfile, async (s) => {
    const origin = s.profile.origin;
    const checksPeer = requirePeer();
    checksPeer.reset();
    const signIn = await postJson(s.a, origin, "/sign-in/email", {
      email: uniqueEmail("wild-single"),
      password: syntheticPassword(),
    });
    expect(signIn.status).toBe(400);
    expect((await signIn.json() as any).code).toBe("MISSING_RESPONSE");
    const nested = await postJson(s.a, origin, "/sign-in/social/google", {});
    expect(nested.status).not.toBe(400);
    const signupEmail = uniqueEmail("wild-single-signup");
    const signup = await postJson(s.a, origin, "/sign-up/email", {
      name: "Wildcard Single",
      email: signupEmail,
      password: syntheticPassword(),
    });
    expect(signup.status).toBe(200);
    expect(await userRowsByEmail(s, signupEmail)).toHaveLength(1);
  });

  await runPair(checksWildcardNestedProfile, async (s) => {
    const origin = s.profile.origin;
    const checksPeer = requirePeer();
    checksPeer.reset();
    const nested = await postJson(s.a, origin, "/sign-in/social/google", {});
    expect(nested.status).toBe(400);
    expect((await nested.json() as any).code).toBe("MISSING_RESPONSE");
  });

  await runPair(checksCustomEndpointsProfile, async (s) => {
    const origin = s.profile.origin;
    const checksPeer = requirePeer();
    checksPeer.reset();
    const signupEmail = uniqueEmail("custom-endpoints");
    const signup = await postJson(s.a, origin, "/sign-up/email", {
      name: "Custom Endpoints",
      email: signupEmail,
      password: syntheticPassword(),
    });
    expect(signup.status).toBe(200);
    const reset = await postJson(s.a, origin, "/request-password-reset", {
      email: signupEmail,
    });
    expect(reset.status).toBe(400);
    expect((await reset.json() as any).code).toBe("MISSING_RESPONSE");
  });

  await runPair(checksCustomBasePathProfile, async (s) => {
    const origin = s.profile.origin;
    const checksPeer = requirePeer();
    checksPeer.reset();
    const signup = await postJson(s.a, origin, "/sign-up/email", {
      name: "Base Path",
      email: uniqueEmail("base-path"),
      password: syntheticPassword(),
    });
    expect(signup.status).toBe(400);
    expect((await signup.json() as any).code).toBe("MISSING_RESPONSE");
    const wrongMount = await s.a.request("~/api/auth/sign-up/email", {
      method: "POST",
      credentials: "omit",
      headers: { "content-type": "application/json", origin },
      body: JSON.stringify({
        name: "Wrong Mount",
        email: uniqueEmail("wrong-mount"),
        password: syntheticPassword(),
      }),
    });
    expect(wrongMount.status).toBe(404);
  });

  await runPair(checksOriginProfile, async (s) => {
    const checksPeer = requirePeer();
    checksPeer.reset();
    const email = uniqueEmail("origin-order");
    const missing = await postJson(
      s.a,
      "https://evil.example.test",
      "/sign-up/email",
      { name: "Origin", email, password: syntheticPassword() },
    );
    expect(missing.status).toBe(400);
    expect((await missing.json() as any).code).toBe("MISSING_RESPONSE");
    checksPeer.clearRequests();
    const accepted = await postJson(
      s.a,
      "https://evil.example.test",
      "/sign-up/email",
      { name: "Origin", email, password: syntheticPassword() },
      { "x-captcha-response": "token" },
    );
    expect(accepted.status).toBe(403);
    expect((await accepted.json() as any).code).toBe("INVALID_ORIGIN");
    expect(checksPeer.hibpRequests).toHaveLength(0);
  });

  await runPair(checksRateLimitProfile, async (s) => {
    const origin = s.profile.origin;
    const checksPeer = requirePeer();
    checksPeer.reset();
    checksPeer.setBehavior({ captchaBody: { success: false } });
    checksPeer.clearRequests();
    const body = { email: uniqueEmail("rate-limit"), password: syntheticPassword() };
    const first = await postJson(s.a, origin, "/sign-in/email", body, {
      "x-captcha-response": "token",
    });
    expect(first.status).toBe(403);
    const second = await postJson(s.a, origin, "/sign-in/email", body, {
      "x-captcha-response": "token",
    });
    expect(second.status).toBe(429);
    expect(checksPeer.captchaRequests).toHaveLength(1);
  });
}, { timeout: 600_000 });

// ---------------------------------------------------------------------------
// Have I Been Pwned range queries, parsing and password paths
// ---------------------------------------------------------------------------

it("checks have i been pwned ranges, parsing and failures", async () => {
  await runPair(checksProfile, async (s) => {
    const origin = s.profile.origin;
    const checksPeer = requirePeer();
    checksPeer.reset();

    const compromised = "Compromised-Pass-2";
    const range = configureHibpRange(
      checksPeer,
      compromised,
      (suffix) => `${suffix}:42\r\n`,
    );
    checksPeer.clearRequests();
    const email = uniqueEmail("hibp-compromised");
    const blocked = await postJson(
      s.a,
      origin,
      "/sign-up/email",
      { name: "Compromised", email, password: compromised },
      { "x-captcha-response": "token" },
    );
    expect(blocked.status).toBe(400);
    expect(await blocked.json()).toEqual({
      message:
        "The password you entered has been compromised. Please choose a different password.",
      code: "PASSWORD_COMPROMISED",
    });
    expect(await userRowsByEmail(s, email)).toHaveLength(0);
    expect(checksPeer.hibpRequests).toHaveLength(1);
    const request = checksPeer.hibpRequests[0]!;
    expect(request.method).toBe("GET");
    expect(request.path).toBe(`/hibp/range/${range.prefix}`);
    expect(request.headers["add-padding"]).toBe("true");
    expect(request.headers["user-agent"]).toBe("BetterAuth Password Checker");
    const fullHash = `${range.prefix}${range.suffix}`;
    const requestText = `${request.rawUrl} ${JSON.stringify(request.headers)} ${request.rawBody}`;
    expect(requestText).not.toContain(range.suffix);
    expect(requestText).not.toContain(fullHash);
    expect(requestText).not.toContain(compromised);

    // Zero-padding entry with matching suffix and count 0 is safe.
    const padded = "Padded-Pass-1";
    configureHibpRange(checksPeer, padded, (suffix) => `${suffix}:0\r\n`);
    const paddedEmail = uniqueEmail("hibp-padded");
    const paddedSignup = await postJson(
      s.a,
      origin,
      "/sign-up/email",
      { name: "Padded", email: paddedEmail, password: padded },
      { "x-captcha-response": "token" },
    );
    expect(paddedSignup.status).toBe(200);
    expect(await userRowsByEmail(s, paddedEmail)).toHaveLength(1);

    // Lowercase suffix in a CRLF response still matches.
    const lowercase = "Lowercase-Pass-1";
    configureHibpRange(
      checksPeer,
      lowercase,
      (suffix) => `${suffix.toLowerCase()}:1\r\n`,
    );
    const lowercaseEmail = uniqueEmail("hibp-lowercase");
    const lowercaseSignup = await postJson(
      s.a,
      origin,
      "/sign-up/email",
      { name: "Lowercase", email: lowercaseEmail, password: lowercase },
      { "x-captcha-response": "token" },
    );
    expect(lowercaseSignup.status).toBe(400);
    expect((await lowercaseSignup.json() as any).code).toBe("PASSWORD_COMPROMISED");
    expect(await userRowsByEmail(s, lowercaseEmail)).toHaveLength(0);

    // Malformed counts fail closed with the generic message.
    for (const badCount of ["invalid", "00", "01", "+1", "1e3", ""]) {
      const malformed = `Malformed-Pass-${badCount}`;
      configureHibpRange(
        checksPeer,
        malformed,
        (suffix) => `${suffix}:${badCount}\n`,
      );
      const malformedEmail = uniqueEmail("hibp-malformed");
      const malformedSignup = await postJson(
        s.a,
        origin,
        "/sign-up/email",
        { name: "Malformed", email: malformedEmail, password: malformed },
        { "x-captcha-response": "token" },
      );
      expect(malformedSignup.status).toBe(500);
      expect(await malformedSignup.json()).toMatchObject({
        message: "Failed to check password. Please try again later.",
      });
      expect(await userRowsByEmail(s, malformedEmail)).toHaveLength(0);
    }

    // A bare trailing CR (no following LF) is not stripped by the pinned
    // /\r?\n/ split and fails closed as a malformed count.
    const trailingCr = "Trailing-CR-Pass";
    configureHibpRange(
      checksPeer,
      trailingCr,
      (suffix) => `${suffix}:0\r`,
    );
    const trailingCrEmail = uniqueEmail("hibp-trailing-cr");
    const trailingCrSignup = await postJson(
      s.a,
      origin,
      "/sign-up/email",
      { name: "Trailing CR", email: trailingCrEmail, password: trailingCr },
      { "x-captcha-response": "token" },
    );
    expect(trailingCrSignup.status).toBe(500);
    expect(await trailingCrSignup.json()).toMatchObject({
      message: "Failed to check password. Please try again later.",
    });
    expect(await userRowsByEmail(s, trailingCrEmail)).toHaveLength(0);

    // Non-2xx range response reports its status.
    checksPeer.setBehavior({ hibpStatus: 503 });
    const statusEmail = uniqueEmail("hibp-status");
    const statusFailure = await postJson(
      s.a,
      origin,
      "/sign-up/email",
      {
        name: "Status",
        email: statusEmail,
        password: syntheticPassword(),
      },
      { "x-captcha-response": "token" },
    );
    expect(statusFailure.status).toBe(500);
    expect(await statusFailure.json()).toMatchObject({
      message: "Failed to check password. Status: 503",
    });
    expect(await userRowsByEmail(s, statusEmail)).toHaveLength(0);
    checksPeer.setBehavior({ hibpStatus: 200 });

    // Network failure hides internal details.
    checksPeer.setBehavior({ hibpNetworkError: true });
    const networkEmail = uniqueEmail("hibp-network");
    const networkFailure = await postJson(
      s.a,
      origin,
      "/sign-up/email",
      {
        name: "Network",
        email: networkEmail,
        password: syntheticPassword(),
      },
      { "x-captcha-response": "token" },
    );
    expect(networkFailure.status).toBe(500);
    expect(await networkFailure.json()).toMatchObject({
      message: "Failed to check password. Please try again later.",
    });
    expect(await userRowsByEmail(s, networkEmail)).toHaveLength(0);
    checksPeer.setBehavior({ hibpNetworkError: false });
  });

  await runPair(checksHibpOptionsProfile, async (s) => {
    const origin = s.profile.origin;
    const checksPeer = requirePeer();
    checksPeer.reset();
    const password = "Custom-Message-Pass";
    configureHibpRange(checksPeer, password, (suffix) => `${suffix}:2\n`);
    const email = uniqueEmail("hibp-custom-message");
    const blocked = await postJson(
      s.a,
      origin,
      "/sign-up/email",
      { name: "Custom", email, password },
      { "x-captcha-response": "token" },
    );
    expect(blocked.status).toBe(400);
    expect(await blocked.json()).toEqual({
      message: "Use another password",
      code: "PASSWORD_COMPROMISED",
    });
  });

  await runPair(checksHibpTimeoutProfile, async (s) => {
    const origin = s.profile.origin;
    const checksPeer = requirePeer();
    checksPeer.reset();
    checksPeer.setBehavior({ hibpHang: true });
    const email = uniqueEmail("hibp-timeout");
    const timedOut = await postJson(
      s.a,
      origin,
      "/sign-up/email",
      { name: "Timeout", email, password: syntheticPassword() },
      { "x-captcha-response": "token" },
    );
    expect(timedOut.status).toBe(500);
    expect(await timedOut.json()).toMatchObject({
      message: "Failed to check password. Please try again later.",
    });
    expect(await userRowsByEmail(s, email)).toHaveLength(0);
  });

  await runPair(checksHibpDisabledProfile, async (s) => {
    const origin = s.profile.origin;
    const checksPeer = requirePeer();
    checksPeer.reset();
    const password = "Disabled-Hibp-Pass";
    configureHibpRange(checksPeer, password, (suffix) => `${suffix}:42\n`);
    checksPeer.clearRequests();
    const email = uniqueEmail("hibp-disabled");
    const signup = await postJson(
      s.a,
      origin,
      "/sign-up/email",
      { name: "Disabled HIBP", email, password },
      { "x-captcha-response": "token" },
    );
    expect(signup.status).toBe(200);
    expect(await userRowsByEmail(s, email)).toHaveLength(1);
    expect(checksPeer.hibpRequests).toHaveLength(0);
  });

  await runPair(checksHibpPathsProfile, async (s) => {
    const origin = s.profile.origin;
    const checksPeer = requirePeer();
    checksPeer.reset();
    const password = "Configured-Path-Pass";
    configureHibpRange(checksPeer, password, (suffix) => `${suffix}:3\n`);
    checksPeer.clearRequests();
    const signIn = await postJson(
      s.a,
      origin,
      "/sign-in/email",
      { email: uniqueEmail("hibp-path"), password },
      { "x-captcha-response": "token" },
    );
    expect(signIn.status).toBe(400);
    expect((await signIn.json() as any).code).toBe("PASSWORD_COMPROMISED");
    expect(checksPeer.hibpRequests).toHaveLength(1);
    const signupEmail = uniqueEmail("hibp-path-signup");
    const signup = await postJson(
      s.a,
      origin,
      "/sign-up/email",
      { name: "Unlisted Path", email: signupEmail, password },
      { "x-captcha-response": "token" },
    );
    expect(signup.status).toBe(200);
    expect(await userRowsByEmail(s, signupEmail)).toHaveLength(1);
  });

  await runPair(checksHibpNoPathsProfile, async (s) => {
    const origin = s.profile.origin;
    const checksPeer = requirePeer();
    checksPeer.reset();
    const password = "No-Paths-Pass";
    configureHibpRange(checksPeer, password, (suffix) => `${suffix}:4\n`);
    checksPeer.clearRequests();
    const email = uniqueEmail("hibp-no-paths");
    const signup = await postJson(
      s.a,
      origin,
      "/sign-up/email",
      { name: "No Paths", email, password },
      { "x-captcha-response": "token" },
    );
    expect(signup.status).toBe(200);
    expect(checksPeer.hibpRequests).toHaveLength(0);
  });

  await runPair(checksHibpUsernamePathProfile, async (s) => {
    const origin = s.profile.origin;
    const checksPeer = requirePeer();
    checksPeer.reset();
    const password = "Username-Path-Pass";
    configureHibpRange(checksPeer, password, (suffix) => `${suffix}:5\n`);
    checksPeer.clearRequests();
    const signIn = await postJson(s.a, origin, "/sign-in/username", {
      username: "missinguser",
      password,
    });
    expect(signIn.status).toBe(400);
    expect((await signIn.json() as any).code).toBe("PASSWORD_COMPROMISED");
    expect(checksPeer.hibpRequests).toHaveLength(1);
  });

  await runPair(checksHibpSignupDuplicateProfile, async (s) => {
    const origin = s.profile.origin;
    const checksPeer = requirePeer();
    checksPeer.reset();
    const email = uniqueEmail("hibp-duplicate");
    const safe = syntheticPassword();
    const first = await postJson(
      s.a,
      origin,
      "/sign-up/email",
      { name: "Duplicate", email, password: safe },
      { "x-captcha-response": "token" },
    );
    expect(first.status).toBe(200);
    const duplicatePassword = "Duplicate-Compromised-Pass";
    configureHibpRange(
      checksPeer,
      duplicatePassword,
      (suffix) => `${suffix}:6\n`,
    );
    checksPeer.clearRequests();
    const duplicate = await postJson(
      s.a,
      origin,
      "/sign-up/email",
      { name: "Duplicate", email, password: duplicatePassword },
      { "x-captcha-response": "token" },
    );
    expect(duplicate.status).toBe(400);
    expect((await duplicate.json() as any).code).toBe("PASSWORD_COMPROMISED");
    expect(checksPeer.hibpRequests).toHaveLength(1);
  });

  await runPair(checksTwoFactorPathsProfile, async (s) => {
    const origin = s.profile.origin;
    const checksPeer = requirePeer();
    checksPeer.reset();
    const email = uniqueEmail("hibp-two-factor");
    const safe = syntheticPassword();
    const signup = await postJson(
      s.a,
      origin,
      "/sign-up/email",
      { name: "Two Factor", email, password: safe },
      { "x-captcha-response": "token" },
    );
    expect(signup.status).toBe(200);
    const cookie = cookieHeaderFromResponse(signup);
    const enabled = await postJson(
      s.a,
      origin,
      "/two-factor/enable",
      { password: safe },
      { cookie },
    );
    expect(enabled.status).toBe(200);
    const enabledCookie = cookieHeaderFromResponse(enabled);
    const activeCookie = enabledCookie.length > 0 ? enabledCookie : cookie;
    const userRows = await userRowsByEmail(s, email);
    const userId = String(userRows[0]!.id);
    await s.db.query('DELETE FROM "account" WHERE "userId" = $1', [userId]);
    const compromised = "TwoFactor-Path-Compromised";
    configureHibpRange(
      checksPeer,
      compromised,
      (suffix) => `${suffix}:7\n`,
    );
    checksPeer.clearRequests();
    const totpUri = await postJson(
      s.a,
      origin,
      "/two-factor/get-totp-uri",
      { password: compromised },
      { cookie: activeCookie },
    );
    expect(totpUri.status).toBe(400);
    expect((await totpUri.json() as any).code).toBe("PASSWORD_COMPROMISED");
    expect(checksPeer.hibpRequests).toHaveLength(1);
    const backupCodes = await postJson(
      s.a,
      origin,
      "/two-factor/generate-backup-codes",
      { password: compromised },
      { cookie: activeCookie },
    );
    expect(backupCodes.status).toBe(400);
    expect((await backupCodes.json() as any).code).toBe("PASSWORD_COMPROMISED");
    expect(checksPeer.hibpRequests).toHaveLength(2);
  });
}, { timeout: 600_000 });

it("checks password paths across reset, change and admin flows", async () => {
  await runPair(checksPasswordPathsProfile, async (s) => {
    const origin = s.profile.origin;
    const checksPeer = requirePeer();
    checksPeer.reset();
    const compromised = "Paths-Compromised-Pass";
    configureHibpRange(checksPeer, compromised, (suffix) => `${suffix}:9\n`);

    const email = uniqueEmail("paths-user");
    const password = syntheticPassword();
    const signup = await postJson(
      s.a,
      origin,
      "/sign-up/email",
      { name: "Paths User", email, password },
      { "x-captcha-response": "token" },
    );
    expect(signup.status).toBe(200);
    const cookie = cookieHeaderFromResponse(signup);

    // change-password
    const change = await postJson(
      s.a,
      origin,
      "/change-password",
      { currentPassword: password, newPassword: compromised },
      { cookie },
    );
    expect(change.status).toBe(400);
    expect((await change.json() as any).code).toBe("PASSWORD_COMPROMISED");

    // reset-password: compromised rejection leaves the token usable.
    const resetBefore = receiptStart();
    const requestReset = await postJson(
      s.a,
      origin,
      "/request-password-reset",
      { email },
      { "x-captcha-response": "token" },
    );
    expect(requestReset.status).toBe(200);
    const resetReceipt = latestEmailReceipt(
      email,
      CHECKS_RESET_TEMPLATE,
      resetBefore,
    );
    const resetUrl = new URL(decodeURIComponent(resetReceipt.link));
    const resetToken = decodeURIComponent(
      resetUrl.pathname.slice(
        resetUrl.pathname.indexOf("/reset-password/") + "/reset-password/".length,
      ),
    );
    const resetBlocked = await postJson(s.a, origin, "/reset-password", {
      token: resetToken,
      newPassword: compromised,
    });
    expect(resetBlocked.status).toBe(400);
    expect((await resetBlocked.json() as any).code).toBe("PASSWORD_COMPROMISED");
    const newPassword = syntheticPassword();
    const resetOk = await postJson(s.a, origin, "/reset-password", {
      token: resetToken,
      newPassword,
    });
    expect(resetOk.status).toBe(200);
    const signedIn = await postJson(
      s.a,
      origin,
      "/sign-in/email",
      { email, password: newPassword },
      { "x-captcha-response": "token" },
    );
    expect(signedIn.status).toBe(200);

    // admin/create-user and admin/set-user-password
    await s.db.query('UPDATE "user" SET "role" = $1 WHERE "email" = $2', [
      "admin",
      email,
    ]);
    const adminSignIn = await postJson(
      s.a,
      origin,
      "/sign-in/email",
      { email, password: newPassword },
      { "x-captcha-response": "token" },
    );
    expect(adminSignIn.status).toBe(200);
    const adminCookie = cookieHeaderFromResponse(adminSignIn);
    const adminCreatedEmail = uniqueEmail("paths-admin-created");
    const adminCreate = await postJson(
      s.a,
      origin,
      "/admin/create-user",
      {
        name: "Admin Created",
        email: adminCreatedEmail,
        password: compromised,
      },
      { cookie: adminCookie },
    );
    expect(adminCreate.status).toBe(400);
    expect((await adminCreate.json() as any).code).toBe("PASSWORD_COMPROMISED");
    expect(await userRowsByEmail(s, adminCreatedEmail)).toHaveLength(0);
    const targetEmail = uniqueEmail("paths-admin-target");
    const targetPassword = syntheticPassword();
    const targetSignup = await postJson(
      s.a,
      origin,
      "/sign-up/email",
      { name: "Target", email: targetEmail, password: targetPassword },
      { "x-captcha-response": "token" },
    );
    expect(targetSignup.status).toBe(200);
    const targetRows = await userRowsByEmail(s, targetEmail);
    const targetId = String(targetRows[0]!.id);
    const adminSet = await postJson(
      s.a,
      origin,
      "/admin/set-user-password",
      { userId: targetId, newPassword: compromised },
      { cookie: adminCookie },
    );
    expect(adminSet.status).toBe(400);
    expect((await adminSet.json() as any).code).toBe("PASSWORD_COMPROMISED");
    const targetSignIn = await postJson(
      s.a,
      origin,
      "/sign-in/email",
      { email: targetEmail, password: targetPassword },
      { "x-captcha-response": "token" },
    );
    expect(targetSignIn.status).toBe(200);

    // email-otp/reset-password
    const emailOtpBefore = receiptStart();
    const requestEmailOtp = await postJson(
      s.a,
      origin,
      "/email-otp/request-password-reset",
      { email },
    );
    expect(requestEmailOtp.status).toBe(200);
    const emailOtpReceipt = latestEmailReceipt(
      email,
      CHECKS_EMAIL_OTP_TEMPLATE,
      emailOtpBefore,
    );
    const emailOtp = /(\d{6})/.exec(emailOtpReceipt.body)?.[1] ?? "";
    expect(emailOtp).toMatch(/^\d{6}$/);
    const emailOtpBlocked = await postJson(
      s.a,
      origin,
      "/email-otp/reset-password",
      { email, otp: emailOtp, password: compromised },
    );
    expect(emailOtpBlocked.status).toBe(400);
    expect((await emailOtpBlocked.json() as any).code).toBe("PASSWORD_COMPROMISED");
    const emailOtpOk = await postJson(
      s.a,
      origin,
      "/email-otp/reset-password",
      { email, otp: emailOtp, password: syntheticPassword() },
    );
    expect(emailOtpOk.status).toBe(200);

    // phone-number/reset-password
    const phone = uniquePhone();
    const phoneBefore = receiptStart();
    const sendPhone = await postJson(s.a, origin, "/phone-number/send-otp", {
      phoneNumber: phone,
    });
    expect(sendPhone.status).toBe(200);
    const phoneCode = latestSmsReceipt(
      phone,
      CHECKS_PHONE_TEMPLATE,
      phoneBefore,
    );
    const verifyPhone = await postJson(s.a, origin, "/phone-number/verify", {
      phoneNumber: phone,
      code: phoneCode,
    });
    expect(verifyPhone.status).toBe(200);
    const phoneResetBefore = receiptStart();
    const requestPhoneReset = await postJson(
      s.a,
      origin,
      "/phone-number/request-password-reset",
      { phoneNumber: phone },
    );
    expect(requestPhoneReset.status).toBe(200);
    const phoneResetCode = latestSmsReceipt(
      phone,
      CHECKS_PHONE_RESET_TEMPLATE,
      phoneResetBefore,
    );
    const phoneBlocked = await postJson(
      s.a,
      origin,
      "/phone-number/reset-password",
      { phoneNumber: phone, otp: phoneResetCode, newPassword: compromised },
    );
    expect(phoneBlocked.status).toBe(400);
    expect((await phoneBlocked.json() as any).code).toBe("PASSWORD_COMPROMISED");
    const phoneOk = await postJson(
      s.a,
      origin,
      "/phone-number/reset-password",
      {
        phoneNumber: phone,
        otp: phoneResetCode,
        newPassword: syntheticPassword(),
      },
    );
    expect(phoneOk.status).toBe(200);
    expect(checksPeer.hibpRequests.length).toBeGreaterThan(0);
  });
}, { timeout: 600_000 });

// ---------------------------------------------------------------------------
// Disabled sibling, config/TOML/startup validation, façades and probe isolation
// ---------------------------------------------------------------------------

it("checks disabled sibling has no checks and no peer calls", async () => {
  await runPair(checksDisabledProfile, async (s) => {
    const origin = s.profile.origin;
    const checksPeer = requirePeer();
    checksPeer.reset();
    const password = "Disabled-Pass-1";
    configureHibpRange(checksPeer, password, (suffix) => `${suffix}:42\n`);
    checksPeer.clearRequests();
    const email = uniqueEmail("checks-disabled");
    const signup = await postJson(s.a, origin, "/sign-up/email", {
      name: "Disabled",
      email,
      password,
    });
    expect(signup.status).toBe(200);
    expect(await userRowsByEmail(s, email)).toHaveLength(1);
    expect(checksPeer.captchaRequests).toHaveLength(0);
    expect(checksPeer.hibpRequests).toHaveLength(0);
    const tables = (
      await s.db.query<{ table_name: string }>(
        "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public' ORDER BY table_name",
      )
    ).rows.map((row) => row.table_name);
    expect(tables).toEqual(["account", "session", "user", "verification"]);
    const bloodSide =
      s.pairing.a === "blood" ? s.a : s.pairing.b === "blood" ? s.b : null;
    if (bloodSide !== null) {
      const summary = (await directOp(bloodSide, "registry.inventory", {})) as {
        features: string[];
        operations: Array<{ method: string; path: string }>;
      };
      expect(summary.features).not.toContain("captcha");
      expect(summary.features).not.toContain("haveibeenpwned");
      for (const path of [
        "/captcha/siteverify",
        "/hibp/range/AAAAA",
        "/haveIBeenPwned/direct/isPasswordCompromised",
      ]) {
        expect(summary.operations.some((op) => op.path === path)).toBe(false);
      }
    }
    const toml = renderBloodHostConfig(checksDisabledProfile);
    expect(toml).toContain("captcha = false");
    expect(toml).toContain("haveibeenpwned = false");
    expect(toml).not.toContain("[auth.captcha]");
    expect(toml).not.toContain("[auth.haveibeenpwned]");
  });

  await runPair(checksCaptchaDisabledProfile, async (s) => {
    const origin = s.profile.origin;
    const checksPeer = requirePeer();
    checksPeer.reset();
    const password = "Captcha-Disabled-Compromised";
    configureHibpRange(checksPeer, password, (suffix) => `${suffix}:42\n`);
    checksPeer.clearRequests();
    const email = uniqueEmail("captcha-disabled-hibp");
    const signup = await postJson(s.a, origin, "/sign-up/email", {
      name: "Captcha Disabled",
      email,
      password,
    });
    expect(signup.status).toBe(400);
    expect((await signup.json() as any).code).toBe("PASSWORD_COMPROMISED");
    expect(await userRowsByEmail(s, email)).toHaveLength(0);
    expect(checksPeer.captchaRequests).toHaveLength(0);
    expect(checksPeer.hibpRequests).toHaveLength(1);
    const bloodSide =
      s.pairing.a === "blood" ? s.a : s.pairing.b === "blood" ? s.b : null;
    if (bloodSide !== null) {
      const summary = (await directOp(bloodSide, "registry.inventory", {})) as {
        features: string[];
      };
      expect(summary.features).not.toContain("captcha");
      expect(summary.features).toContain("haveibeenpwned");
    }
    const toml = renderBloodHostConfig(checksCaptchaDisabledProfile);
    expect(toml).toContain("captcha = false");
    expect(toml).toContain("haveibeenpwned = true");
    expect(toml).not.toContain("[auth.captcha]");
    expect(toml).toContain("[auth.haveibeenpwned]");
  });
}, { timeout: 600_000 });

it("checks config, TOML rendering and startup validation", async () => {
  const toml = renderBloodHostConfig(checksProfile);
  expect(toml).toContain("captcha = true");
  expect(toml).toContain("haveibeenpwned = true");
  expect(toml).toContain("[auth.captcha]");
  expect(toml).toContain('provider = "cloudflare-turnstile"');
  expect(toml).toContain('secret_key_env = "BLOOD_PROFILE_CAPTCHA_SECRET"');
  expect(toml).toContain(`site_verify_url_env = "${CHECKS_ENV.captchaUrl}"`);
  expect(toml).toContain('expected_action = "login"');
  expect(toml).toContain('allowed_hostnames = ["example.test"]');
  expect(toml).toContain("timeout_ms = 2000");
  expect(toml).toContain("[auth.haveibeenpwned]");
  expect(toml).toContain("enabled = true");
  expect(toml).toContain(`endpoint_env = "${CHECKS_ENV.hibpUrl}"`);
  expect(toml).not.toContain(CHECKS_CAPTCHA_SECRET);
  expect(toml).not.toContain(checksProfile.keys.secret);
  expect(toml).not.toContain(checksProfile.origin);

  const googleToml = renderBloodHostConfig(checksGoogleProfile);
  expect(googleToml).toContain('provider = "google-recaptcha"');
  expect(googleToml).toContain("min_score = 0.6");
  const botIdToml = renderBloodHostConfig(checksBotIdProfile);
  expect(botIdToml).toContain('provider = "vercel-botid"');
  expect(botIdToml).toContain(`botid_endpoint_env = "${CHECKS_ENV.botidUrl}"`);
  expect(botIdToml).toContain(`botid_token_env = "${CHECKS_ENV.botidToken}"`);
  expect(botIdToml).toContain('botid_validation = "default"');
  expect(botIdToml).not.toContain("secret_key_env");
  const verifiedToml = renderBloodHostConfig(checksBotIdVerifiedProfile);
  expect(verifiedToml).toContain('botid_validation = "verified_bot"');
  expect(verifiedToml).toContain('botid_verified_bot_name = "trusted-agent"');
  const hibpDisabledToml = renderBloodHostConfig(checksHibpDisabledProfile);
  expect(hibpDisabledToml).toContain("haveibeenpwned = false");
  expect(hibpDisabledToml).toContain("[auth.haveibeenpwned]");
  expect(hibpDisabledToml).toContain("enabled = false");
  const noPathsToml = renderBloodHostConfig(checksHibpNoPathsProfile);
  expect(noPathsToml).toContain("paths = []");
  const customToml = renderBloodHostConfig(checksHibpOptionsProfile);
  expect(customToml).toContain(
    'custom_password_compromised_message = "Use another password"',
  );
  const wildcardToml = renderBloodHostConfig(checksWildcardSingleProfile);
  expect(wildcardToml).toContain('endpoints = ["/sign-in/*"]');

  const withOptions = (patch: Record<string, unknown>): Profile =>
    ({ ...checksProfile, ...patch }) as unknown as Profile;
  expect(() =>
    referenceProfile(
      withOptions({ captcha: { provider: "unknown-provider" } }),
    ),
  ).toThrow(/provider|not supported/i);
  expect(() =>
    referenceProfile(
      withOptions({
        captcha: {
          provider: "vercel-botid",
          checkBotId: () => ({ isBot: false }),
        },
      }),
    ),
  ).toThrow(/callback|botId/i);
  expect(() =>
    referenceProfile(
      withOptions({
        captcha: {
          provider: "cloudflare-turnstile",
          endpoints: "not-an-array",
        },
      }),
    ),
  ).toThrow(/endpoints/i);
  expect(() =>
    referenceProfile(
      withOptions({
        captcha: {
          provider: "google-recaptcha",
          minScore: Number.NaN,
        },
      }),
    ),
  ).toThrow(/minScore|finite/i);
  expect(() =>
    referenceProfile(
      withOptions({
        captcha: { provider: "cloudflare-turnstile", timeoutMs: 0 },
      }),
    ),
  ).toThrow(/timeoutMs/i);
  expect(() =>
    referenceProfile(
      withOptions({
        haveIBeenPwned: { customPasswordCompromisedMessage: () => "x" },
      }),
    ),
  ).toThrow(/callback|haveIBeenPwned/i);
  expect(() =>
    referenceProfile(
      withOptions({ haveIBeenPwned: { paths: "not-an-array" } }),
    ),
  ).toThrow(/paths/i);
  expect(() =>
    referenceProfile(
      withOptions({ haveIBeenPwned: { endpointEnv: "bad env" } }),
    ),
  ).toThrow(/endpointEnv|environment/i);

  const hosts = await ensureBloodHosts();
  const secret = "synthetic-checks-secret-0123456789";
  const dbPassword = "synthetic-checks-db-password";
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    BETTER_AUTH_URL: "http://127.0.0.1:4317",
    BETTER_AUTH_SECRET: secret,
    DATABASE_URL: `postgres://user:${dbPassword}@127.0.0.1:5432/db`,
    BLOOD_PROFILE_CAPTCHA_SECRET: CHECKS_CAPTCHA_SECRET,
  };
  delete env.BETTER_AUTH_SECRETS;
  const invalidCases: Array<{ label: string; toml: string; code: string }> = [
    {
      label: "unknown-feature-key",
      toml: toml.replace(
        "haveibeenpwned = true",
        "haveibeenpwned = true\nunknown_feature = true",
      ),
      code: "unknown_config_key",
    },
    {
      label: "unknown-captcha-key",
      toml: toml.replace(
        "[auth.captcha]\n",
        "[auth.captcha]\nbogus = true\n",
      ),
      code: "unknown_config_key",
    },
    {
      label: "bad-provider",
      toml: toml.replace(
        'provider = "cloudflare-turnstile"',
        'provider = "bogus"',
      ),
      code: "invalid_config",
    },
    {
      label: "captcha-feature-mismatch",
      toml: toml.replace("captcha = true", "captcha = false"),
      code: "invalid_config",
    },
    {
      label: "captcha-timeout-zero",
      toml: toml.replace("timeout_ms = 2000", "timeout_ms = 0"),
      code: "invalid_config",
    },
    {
      label: "captcha-bad-min-score",
      toml: toml.replace("timeout_ms = 2000", 'min_score = "high"'),
      code: "invalid_config",
    },
    {
      label: "unknown-hibp-key",
      toml: toml.replace(
        "[auth.haveibeenpwned]\n",
        "[auth.haveibeenpwned]\nbogus = true\n",
      ),
      code: "unknown_config_key",
    },
    {
      label: "hibp-feature-mismatch",
      toml: toml.replace("haveibeenpwned = true", "haveibeenpwned = false"),
      code: "invalid_config",
    },
    {
      label: "hibp-timeout-zero",
      toml: toml.replace(
        `endpoint_env = "${CHECKS_ENV.hibpUrl}"\ntimeout_ms = 2000`,
        `endpoint_env = "${CHECKS_ENV.hibpUrl}"\ntimeout_ms = 0`,
      ),
      code: "invalid_config",
    },
    {
      label: "bad-botid-validation",
      toml: botIdToml.replace(
        'botid_validation = "default"',
        'botid_validation = "bogus"',
      ),
      code: "invalid_config",
    },
  ];
  for (const entry of invalidCases) {
    if (entry.toml === toml || entry.toml === botIdToml) {
      throw new Error(`mutation did not apply for ${entry.label}`);
    }
    const directory = await mkdtemp("/tmp/opencode/checks-startup-");
    const configPath = join(directory, "config.toml");
    try {
      await writeFile(configPath, entry.toml, "utf8");
      for (const binary of [hosts.probe, hosts.server]) {
        const result = spawnSync(binary, ["serve", configPath], {
          cwd: join(process.cwd(), ".."),
          env,
          encoding: "utf8",
          timeout: 30_000,
        });
        expect(
          result.status,
          `${entry.label} ${binary}: ${result.stderr}`,
        ).not.toBe(0);
        expect(result.stderr, `${entry.label} ${binary}`).toContain(entry.code);
        expect(result.stderr).not.toContain(secret);
        expect(result.stderr).not.toContain(dbPassword);
        expect(result.stderr).not.toContain(CHECKS_CAPTCHA_SECRET);
      }
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  }
}, { timeout: 600_000 });

it("checks typed facade and probe isolation", async () => {
  await runPair(checksProfile, async (s) => {
    const origin = s.profile.origin;
    const checksPeer = requirePeer();
    checksPeer.reset();
    const password = "Facade-Pass-1";
    configureHibpRange(checksPeer, password, (suffix) => `${suffix}:7\n`);
    for (const side of [s.a, s.b]) {
      const compromised = (await directOp(
        side,
        "haveIBeenPwned.direct.isPasswordCompromised",
        { password },
      )) as { ok: boolean; status: number; value: boolean };
      expect(compromised).toMatchObject({ ok: true, status: 200, value: true });
      const safe = (await directOp(
        side,
        "haveIBeenPwned.facade.isPasswordCompromised",
        { password: "Unique-Safe-Pass-1" },
      )) as { ok: boolean; status: number; value: boolean };
      expect(safe).toMatchObject({ ok: true, status: 200, value: false });
    }
    const malformedPassword = "Facade-Malformed-Pass-1";
    configureHibpRange(
      checksPeer,
      malformedPassword,
      (suffix) => `${suffix}:invalid\n`,
    );
    for (const side of [s.a, s.b]) {
      const malformed = (await directOp(
        side,
        "haveIBeenPwned.direct.isPasswordCompromised",
        { password: malformedPassword },
      )) as { ok: boolean; status: number; message: string };
      expect(malformed).toMatchObject({
        ok: false,
        status: 500,
        message: "Failed to check password. Please try again later.",
      });
    }
    checksPeer.setBehavior({ hibpStatus: 503 });
    for (const side of [s.a, s.b]) {
      const statusFailure = (await directOp(
        side,
        "haveIBeenPwned.direct.isPasswordCompromised",
        { password: "Unique-Safe-Pass-1" },
      )) as { ok: boolean; status: number; message: string };
      expect(statusFailure).toMatchObject({
        ok: false,
        status: 500,
        message: "Failed to check password. Status: 503",
      });
    }
    checksPeer.setBehavior({ hibpStatus: 200 });
    for (const path of [
      "/haveIBeenPwned/direct/isPasswordCompromised",
      "/haveIBeenPwned/facade/isPasswordCompromised",
      "/captcha/siteverify",
      "/hibp/range/AAAAA",
    ]) {
      const response = await postJson(s.a, origin, path, {});
      expect(response.status, path).toBe(404);
    }
    const bloodSide =
      s.pairing.a === "blood" ? s.a : s.pairing.b === "blood" ? s.b : null;
    if (bloodSide !== null) {
      const summary = (await directOp(bloodSide, "registry.inventory", {})) as {
        features: string[];
        operations: Array<{ id: string; path: string }>;
      };
      expect(summary.features).toContain("captcha");
      expect(summary.features).toContain("haveibeenpwned");
      expect(
        summary.operations.some(
          (op) =>
            op.id.includes("captcha") ||
            op.id.includes("haveIBeenPwned") ||
            op.id.includes("PasswordCompromised"),
        ),
      ).toBe(false);
    }
  });
}, { timeout: 600_000 });
