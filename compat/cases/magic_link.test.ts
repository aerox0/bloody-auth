import { spawnSync } from "node:child_process";
import { createHash, createHmac, randomBytes, randomInt } from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { request as httpRequest } from "node:http";
import { join } from "node:path";
import { afterAll, beforeAll, expect, it } from "bun:test";
import { renderBloodHostConfig } from "../harness/blood.js";
import { closeDatabaseFixture } from "../harness/database.js";
import {
  generateDeliveryCertificates,
  startDeliverySink,
  type DeliveryCertificates,
  type DeliverySink,
} from "../harness/delivery-sink.js";
import { runPair, scenario, type Pair, type Side } from "../harness/pair.js";
import { ensureBloodHosts, ensureSchemaTool } from "../harness/probes.js";
import { referenceProfile, type Profile } from "../harness/profile.js";
import { record } from "../harness/trace.js";
import {
  MAGIC_LINK_EMAIL_OTP_TEMPLATE,
  MAGIC_LINK_ENV,
  MAGIC_LINK_EFFECT,
  MAGIC_LINK_FAIL_ENV,
  MAGIC_LINK_PHONE_TEMPLATE,
  MAGIC_LINK_PHONE_RESET_TEMPLATE,
  MAGIC_LINK_RESET_TEMPLATE,
  MAGIC_LINK_TEMPLATE,
  MAGIC_LINK_USER_HOOK,
  MAGIC_LINK_VERIFICATION_CREATE_HOOK,
  MAGIC_LINK_VERIFICATION_DELETE_HOOK,
  MAGIC_LINK_VERIFICATION_TEMPLATE,
  magicLinkAllowedAttemptsProfile,
  magicLinkCustomHashProfile,
  magicLinkDeleteVetoProfile,
  magicLinkDisableSignUpProfile,
  magicLinkDisabledProfile,
  magicLinkFailureProfile,
  magicLinkFixedTokenProfile,
  magicLinkHashedIdentifierProfile,
  magicLinkHashedProfile,
  magicLinkHooksProfile,
  magicLinkMappedProfile,
  magicLinkOptionsProfile,
  magicLinkOriginProfile,
  magicLinkOverrideIdentifierProfile,
  magicLinkPrefixTokenProfile,
  magicLinkProfile,
  magicLinkPurposesProfile,
  magicLinkRateLimitProfile,
  magicLinkSerialProfile,
  magicLinkSuffixTokenProfile,
  magicLinkValidateProfile,
  magicLinkVetoProfile,
} from "../profiles/magic_link.js";

let certs: DeliveryCertificates | null = null;
let sink: DeliverySink | null = null;
let emailToken = "";
let smsToken = "";
let failureCerts: DeliveryCertificates | null = null;
let failureSink: DeliverySink | null = null;
let failureEmailToken = "";
let failureSmsToken = "";

beforeAll(async () => {
  certs = await generateDeliveryCertificates();
  emailToken = randomBytes(24).toString("hex");
  smsToken = randomBytes(24).toString("hex");
  sink = await startDeliverySink({
    certPem: certs.serverCertPem,
    keyPem: certs.serverKeyPem,
    tokens: { email: emailToken, sms: smsToken },
  });
  process.env[MAGIC_LINK_ENV.emailUrl] = `${sink.url}/email`;
  process.env[MAGIC_LINK_ENV.emailToken] = emailToken;
  process.env[MAGIC_LINK_ENV.smsUrl] = `${sink.url}/sms`;
  process.env[MAGIC_LINK_ENV.smsToken] = smsToken;
  process.env[MAGIC_LINK_ENV.trustRoots] = certs.caPath;

  failureCerts = await generateDeliveryCertificates();
  failureEmailToken = randomBytes(24).toString("hex");
  failureSmsToken = randomBytes(24).toString("hex");
  failureSink = await startDeliverySink({
    certPem: failureCerts.serverCertPem,
    keyPem: failureCerts.serverKeyPem,
    tokens: { email: failureEmailToken, sms: failureSmsToken },
    behavior: "status503",
  });
  process.env[MAGIC_LINK_FAIL_ENV.emailUrl] = `${failureSink.url}/email`;
  process.env[MAGIC_LINK_FAIL_ENV.emailToken] = failureEmailToken;
  process.env[MAGIC_LINK_FAIL_ENV.smsUrl] = `${failureSink.url}/sms`;
  process.env[MAGIC_LINK_FAIL_ENV.smsToken] = failureSmsToken;
  process.env[MAGIC_LINK_FAIL_ENV.trustRoots] = failureCerts.caPath;
});

afterAll(async () => {
  const errors: unknown[] = [];
  for (const key of [
    ...Object.values(MAGIC_LINK_ENV),
    ...Object.values(MAGIC_LINK_FAIL_ENV),
  ]) {
    delete process.env[key];
  }
  for (const close of [
    () => sink?.close(),
    () => failureSink?.close(),
    () => certs?.close(),
    () => failureCerts?.close(),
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

function uniqueEmail(label: string): string {
  return `${label}-${randomBytes(6).toString("hex")}@example.test`;
}

function uniquePhone(): string {
  return `+1${String(randomInt(100000000, 999999999))}`;
}

function syntheticPassword(): string {
  return `Synthetic-Pass-${randomBytes(8).toString("hex")}`;
}

function latestReceipt(
  recipient: string,
  template = MAGIC_LINK_TEMPLATE,
  target: DeliverySink | null = sink,
): { recipient: string; template: string; body: string; link: string } {
  const receipts = (target?.receipts ?? []).filter(
    (receipt) =>
      receipt.channel === "email" &&
      receipt.recipient === recipient &&
      receipt.template === template,
  );
  const receipt = receipts[receipts.length - 1];
  if (!receipt) {
    throw new Error(`delivery receipt missing for ${recipient}/${template}`);
  }
  return receipt;
}

function receiptCount(recipient: string, template = MAGIC_LINK_TEMPLATE): number {
  return (sink?.receipts ?? []).filter(
    (receipt) =>
      receipt.channel === "email" &&
      receipt.recipient === recipient &&
      receipt.template === template,
  ).length;
}

function latestSms(recipient: string, template = MAGIC_LINK_PHONE_TEMPLATE): string {
  const receipts = (sink?.receipts ?? []).filter(
    (receipt) =>
      receipt.channel === "sms" &&
      receipt.recipient === recipient &&
      receipt.template === template,
  );
  const receipt = receipts[receipts.length - 1];
  if (!receipt) {
    throw new Error(`sms receipt missing for ${recipient}/${template}`);
  }
  const match = /(\d{6,64})/.exec(receipt.body);
  if (!match) throw new Error("sms receipt missing code");
  return match[1]!;
}

function latestEmailCode(recipient: string, template: string): string {
  const receipt = latestReceipt(recipient, template);
  const match = /(\d{6,64})/.exec(receipt.body);
  if (!match) throw new Error("email receipt missing code");
  return match[1]!;
}

function latestLink(recipient: string, template = MAGIC_LINK_TEMPLATE): string {
  return decodeURIComponent(latestReceipt(recipient, template).link);
}

function latestTokenFromLink(recipient: string, template = MAGIC_LINK_TEMPLATE): string {
  const token = new URL(latestLink(recipient, template)).searchParams.get("token");
  if (!token) throw new Error("delivered link missing token");
  return token;
}

function mountPath(profileOrigin: string, link: string): string {
  const url = new URL(link);
  expect(url.origin).toBe(profileOrigin);
  return `~${url.pathname}${url.search}`;
}

async function sendMagicLink(
  side: Side,
  email: string,
  body: Record<string, unknown> = {},
): Promise<Response> {
  return await side.post("/sign-in/magic-link", { email, ...body });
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

async function rawHttpPost(
  profile: Pair["profile"],
  side: "a" | "b",
  path: string,
  headers: Record<string, string>,
  body: string,
): Promise<{ status: number; body: string }> {
  const origin = new URL(profile.origin);
  return await new Promise((resolve, reject) => {
    const request = httpRequest(
      {
        hostname: origin.hostname,
        port: Number(origin.port),
        method: "POST",
        path: `${profile.basePath}${path}?__bloody_test_peer=${side}`,
        headers: {
          ...headers,
          "content-length": String(Buffer.byteLength(body)),
        },
      },
      (response) => {
        const chunks: Buffer[] = [];
        response.on("data", (chunk: Buffer) => chunks.push(chunk));
        response.on("end", () => {
          resolve({
            status: response.statusCode ?? 0,
            body: Buffer.concat(chunks).toString("utf8"),
          });
        });
      },
    );
    request.on("error", reject);
    request.end(body);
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

function sessionCookieFromResponse(response: Response): string {
  const entries = response.headers.getSetCookie();
  const entry = entries.find((value) =>
    value.startsWith("better-auth.session_token="),
  );
  if (!entry) throw new Error("session cookie missing");
  return entry.split(";")[0]!;
}

function signedCookieValue(value: string, secret: string): string {
  const signature = createHmac("sha256", secret).update(value).digest("base64");
  return encodeURIComponent(`${value}.${signature}`);
}

async function rowsFor(
  s: Pair,
  table: string,
  where = "",
  schema = "public",
): Promise<Array<Record<string, unknown>>> {
  const result = await s.db.query(
    `SELECT * FROM "${schema}"."${table}"${where ? ` WHERE ${where}` : ""} ORDER BY 1`,
  );
  return result.rows as Array<Record<string, unknown>>;
}

async function insertVerification(
  s: Pair,
  identifier: string,
  value: string,
  expiresAt: string = new Date(Date.now() + 60_000).toISOString(),
): Promise<void> {
  await s.db.query(
    `INSERT INTO "verification" ("id", "identifier", "value", "expiresAt", "createdAt", "updatedAt")
     VALUES ($1, $2, $3, $4, $5, $6)`,
    [
      `synthetic-${randomBytes(8).toString("hex")}`,
      identifier,
      value,
      expiresAt,
      new Date().toISOString(),
      new Date().toISOString(),
    ],
  );
}

function errorRedirectLocation(response: Response): URL {
  const location = response.headers.get("location");
  expect(location).toBeTruthy();
  return new URL(location!);
}

async function directOp(side: Side, operation: string, input: object): Promise<unknown> {
  try {
    return await side.direct(operation, input);
  } catch (error) {
    throw new Error(
      `direct ${operation} failed: ${error instanceof Error ? error.message : String(error)}`,
    );
  }
}

// ---------------------------------------------------------------------------
// Required scenario: one link one session
// ---------------------------------------------------------------------------

scenario("magic_link", async (s) => {
  const email = uniqueEmail("race");
  const sent = await s.a.post("/sign-in/magic-link", {
    email,
    callbackURL: "/welcome",
  });
  expect(sent.status).toBe(200);
  expect(await sent.json()).toEqual({ status: true });
  const link = latestLink(email);
  expect(new URL(link).pathname).toBe(
    `${s.profile.basePath}/magic-link/verify`,
  );
  expect(new URL(link).searchParams.get("token")).toMatch(/^[a-zA-Z]{32}$/);
  expect(new URL(link).searchParams.get("callbackURL")).toBe("/welcome");
  const path = mountPath(s.profile.origin, link);

  const results = await Promise.all([
    s.a.request(path, { method: "GET", credentials: "omit" }),
    s.b.request(path, { method: "GET", credentials: "omit" }),
  ]);

  expect(results.filter(r => r.headers.get("location")?.endsWith("/welcome"))).toHaveLength(1)
  expect(results.some(r => r.headers.get("location")?.includes("INVALID_TOKEN"))).toBe(true)

  const users = await s.db.query(
    'SELECT "id", "email", "emailVerified" FROM "user" WHERE "email" = $1',
    [email],
  );
  expect(users.rows).toHaveLength(1);
  expect(users.rows[0]!.emailVerified).toBe(true);
  const sessions = await s.db.query(
    'SELECT "id" FROM "session" WHERE "userId" = $1',
    [users.rows[0]!.id],
  );
  expect(sessions.rows).toHaveLength(1);
  const verification = await s.db.query(
    'SELECT "id" FROM "verification" WHERE "identifier" LIKE $1',
    [`magic-link:%`],
  );
  expect(verification.rows).toHaveLength(0);
});

// ---------------------------------------------------------------------------
// Verification, JSON mode, expiry, callbacks, promotion and new/existing users
// ---------------------------------------------------------------------------

it("magic_link verification modes, expiry, callbacks and promotion", async () => {
  await runPair(magicLinkProfile, async (s) => {
    const origin = s.profile.origin;

    // Validation errors and media types.
    const missingEmail = await s.a.post("/sign-in/magic-link", {});
    expect(missingEmail.status).toBe(400);
    expect((await missingEmail.json() as any).code).toBe("VALIDATION_ERROR");
    const invalidEmail = await s.a.post("/sign-in/magic-link", {
      email: "not-an-email",
    });
    expect(invalidEmail.status).toBe(400);
    expect((await invalidEmail.json() as any).message).toContain(
      "[body.email] Invalid email address",
    );
    const badMetadata = await s.a.post("/sign-in/magic-link", {
      email: uniqueEmail("bad-meta"),
      metadata: [],
    });
    expect(badMetadata.status).toBe(400);
    expect((await badMetadata.json() as any).message).toContain(
      "[body.metadata]",
    );
    const formPost = await s.a.request("/sign-in/magic-link", {
      method: "POST",
      credentials: "omit",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: "email=form%40example.test",
    });
    expect(formPost.status).toBe(415);
    const missingToken = await s.a.get("/magic-link/verify");
    expect(missingToken.status).toBe(400);
    expect((await missingToken.json() as any).code).toBe("VALIDATION_ERROR");

    // JSON verification without callbackURL returns token/user/session and
    // sets the session cookie.
    const jsonEmail = uniqueEmail("json");
    expect(
      (await sendMagicLink(s.a, jsonEmail, {
        name: "JSON User",
        metadata: { inviteId: "123" },
      })).status,
    ).toBe(200);
    const jsonToken = latestTokenFromLink(jsonEmail);
    const jsonVerify = await s.a.request(
      `/magic-link/verify?token=${encodeURIComponent(jsonToken)}`,
      { method: "GET", credentials: "omit" },
    );
    expect(jsonVerify.status).toBe(200);
    expect(jsonVerify.headers.get("content-type")).toContain("application/json");
    const jsonBody = (await jsonVerify.json()) as {
      token: string;
      user: { email: string; name: string; emailVerified: boolean };
      session: { token: string; userId: string };
    };
    expect(jsonBody.token).toBeTruthy();
    expect(jsonBody.user.email).toBe(jsonEmail);
    expect(jsonBody.user.name).toBe("JSON User");
    expect(jsonBody.user.emailVerified).toBe(true);
    expect(jsonBody.session.token).toBe(jsonBody.token);
    const jsonCookie = sessionCookieFromResponse(jsonVerify);
    const sessionResponse = await getWithCookie(
      s.a,
      "/get-session?disableCookieCache=true",
      jsonCookie,
    );
    expect(sessionResponse.status).toBe(200);
    const sessionBody = (await sessionResponse.json()) as {
      user: { email: string };
    };
    expect(sessionBody.user.email).toBe(jsonEmail);
    // Metadata was forwarded to the delivery effect fixture.
    if (s.pairing.a === "upstream" || s.pairing.bloodMode === "embedded") {
      const trace = await record(s);
      const delivery = trace.effects.deliveries.find(
        (entry) => entry.name === MAGIC_LINK_EFFECT,
      );
      expect(delivery?.data).toMatchObject({ metadata: { inviteId: "123" } });
    }

    // Empty callbackURL also takes the JSON branch.
    const emptyCallbackEmail = uniqueEmail("empty-cb");
    await sendMagicLink(s.a, emptyCallbackEmail, { callbackURL: "" });
    const emptyCallbackToken = latestTokenFromLink(emptyCallbackEmail);
    const emptyCallbackVerify = await s.a.get(
      `/magic-link/verify?token=${encodeURIComponent(emptyCallbackToken)}&callbackURL=`,
    );
    expect(emptyCallbackVerify.status).toBe(200);

    // Expired link is rejected and leaves no session.
    const expiredEmail = uniqueEmail("expired");
    await sendMagicLink(s.a, expiredEmail, { callbackURL: "/welcome" });
    const expiredToken = latestTokenFromLink(expiredEmail);
    await s.db.query(
      'UPDATE "verification" SET "expiresAt" = $1 WHERE "identifier" = $2',
      [new Date(Date.now() - 60_000).toISOString(), `magic-link:${expiredToken}`],
    );
    const expiredVerify = await s.a.request(
      `/magic-link/verify?token=${encodeURIComponent(expiredToken)}&callbackURL=/welcome`,
      { method: "GET", credentials: "omit" },
    );
    expect(expiredVerify.status).toBe(302);
    expect(errorRedirectLocation(expiredVerify).searchParams.get("error")).toBe(
      "INVALID_TOKEN",
    );
    expect(await rowsFor(s, "user", `"email" = '${expiredEmail}'`)).toHaveLength(0);

    // Callback encoding preservation for existing/new users and errors.
    const existingEmail = uniqueEmail("callback-existing");
    const existingPassword = syntheticPassword();
    const signup = await s.a.post("/sign-up/email", {
      name: "Existing",
      email: existingEmail,
      password: existingPassword,
    });
    expect(signup.status).toBe(200);
    const existingCallback = `${origin}/cb?sig=a%2Bb&returnTo=https%3A%2F%2Fexample.com%2Fresume%3Fstate%3Dabc%26step%3D2`;
    await sendMagicLink(s.a, existingEmail, {
      callbackURL: existingCallback,
      newUserCallbackURL: `${origin}/welcome`,
    });
    const existingVerify = await s.a.request(
      mountPath(origin, latestLink(existingEmail)),
      { method: "GET", credentials: "omit" },
    );
    expect(existingVerify.status).toBe(302);
    expect(new URL(existingVerify.headers.get("location")!).href).toBe(
      existingCallback,
    );

    const newUserCallback = `${origin}/welcome?sig=a%2Bb&returnTo=https%3A%2F%2Fexample.com%2Fresume%3Fstate%3Dabc%26step%3D2`;
    const newCallbackEmail = uniqueEmail("callback-new");
    await sendMagicLink(s.a, newCallbackEmail, {
      callbackURL: `${origin}/cb`,
      newUserCallbackURL: newUserCallback,
    });
    const newCallbackVerify = await s.a.request(
      mountPath(origin, latestLink(newCallbackEmail)),
      { method: "GET", credentials: "omit" },
    );
    expect(newCallbackVerify.status).toBe(302);
    expect(new URL(newCallbackVerify.headers.get("location")!).href).toBe(
      newUserCallback,
    );
    expect(sessionCookieFromResponse(newCallbackVerify)).toContain(
      "better-auth.session_token=",
    );

    const errorEmail = uniqueEmail("callback-error");
    await sendMagicLink(s.a, errorEmail, {
      callbackURL: `${origin}/cb`,
      errorCallbackURL: `${origin}/error?sig=a%2Bb&returnTo=https%3A%2F%2Fexample.com%2Fresume%3Fstate%3Dabc%26step%3D2`,
    });
    const deliveredErrorUrl = new URL(latestLink(errorEmail));
    deliveredErrorUrl.searchParams.set("token", "invalid-token");
    const errorVerify = await s.a.request(
      mountPath(origin, deliveredErrorUrl.toString()),
      { method: "GET", credentials: "omit" },
    );
    expect(errorVerify.status).toBe(302);
    const errorLocation = errorRedirectLocation(errorVerify);
    expect(errorLocation.origin).toBe(origin);
    expect(errorLocation.pathname).toBe("/error");
    expect(Object.fromEntries(errorLocation.searchParams)).toEqual({
      sig: "a+b",
      returnTo: "https://example.com/resume?state=abc&step=2",
      error: "INVALID_TOKEN",
    });

    // Existing unverified user is promoted: accounts and old sessions are
    // stripped and emailVerified becomes true.
    const unverifiedEmail = uniqueEmail("promote");
    const unverifiedPassword = syntheticPassword();
    const unverifiedSignup = await s.a.post("/sign-up/email", {
      name: "Unverified",
      email: unverifiedEmail,
      password: unverifiedPassword,
    });
    expect(unverifiedSignup.status).toBe(200);
    const unverifiedUser = (await rowsFor(
      s,
      "user",
      `"email" = '${unverifiedEmail}'`,
    ))[0]!;
    const unverifiedId = String(unverifiedUser.id);
    expect(unverifiedUser.emailVerified).toBe(false);
    const oldSession = await s.a.post("/sign-in/email", {
      email: unverifiedEmail,
      password: unverifiedPassword,
    });
    expect(oldSession.status).toBe(200);
    const oldCookie = sessionCookieFromResponse(oldSession);
    await s.db.query(
      `INSERT INTO "account" ("id", "accountId", "providerId", "userId", "createdAt", "updatedAt")
       VALUES ($1, $2, 'google', $3, $4, $5)`,
      [
        `synthetic-${randomBytes(6).toString("hex")}`,
        "attacker-google",
        unverifiedId,
        new Date().toISOString(),
        new Date().toISOString(),
      ],
    );
    await sendMagicLink(s.a, unverifiedEmail, { callbackURL: "/promoted" });
    const promotedVerify = await s.a.request(
      mountPath(origin, latestLink(unverifiedEmail)),
      { method: "GET", credentials: "omit" },
    );
    expect(promotedVerify.status).toBe(302);
    expect(promotedVerify.headers.get("location")).toMatch(/\/promoted$/);
    const promotedRows = await rowsFor(s, "user", `"id" = '${unverifiedId}'`);
    expect(promotedRows[0]!.emailVerified).toBe(true);
    expect(
      await rowsFor(s, "account", `"userId" = '${unverifiedId}'`),
    ).toHaveLength(0);
    expect(
      await rowsFor(s, "session", `"userId" = '${unverifiedId}'`),
    ).toHaveLength(1);
    const oldSessionCheck = await getWithCookie(
      s.a,
      "/get-session?disableCookieCache=true",
      oldCookie,
    );
    expect(await oldSessionCheck.json()).toBeNull();

    // Signed dont_remember marker is honored by verify session issuance.
    const marker = `better-auth.dont_remember=${signedCookieValue(
      "true",
      s.profile.keys.secret,
    )}`;
    const markerEmail = uniqueEmail("marker");
    await sendMagicLink(s.a, markerEmail, { callbackURL: "/marked" });
    const markerVerify = await s.a.request(
      mountPath(origin, latestLink(markerEmail)),
      {
        method: "GET",
        credentials: "omit",
        headers: { cookie: marker },
      },
    );
    expect(markerVerify.status).toBe(302);
    const markerSession = markerVerify.headers
      .getSetCookie()
      .find((entry) => entry.startsWith("better-auth.session_token="));
    expect(markerSession).toBeDefined();
    expect(markerSession!.toLowerCase()).not.toContain("max-age");
    expect(
      markerVerify.headers
        .getSetCookie()
        .some((entry) => entry.startsWith("better-auth.dont_remember=")),
    ).toBe(true);

    // Default name for a new user without a name is the empty string.
    const noNameEmail = uniqueEmail("no-name");
    await sendMagicLink(s.a, noNameEmail, { callbackURL: "/none" });
    const noNameVerify = await s.a.request(
      mountPath(origin, latestLink(noNameEmail)),
      { method: "GET", credentials: "omit" },
    );
    expect(noNameVerify.status).toBe(302);
    const noNameUser = (
      await rowsFor(s, "user", `"email" = '${noNameEmail}'`)
    )[0]!;
    expect(noNameUser.name).toBe("");
    expect(noNameUser.emailVerified).toBe(true);
  });
}, { timeout: 600_000 });

// ---------------------------------------------------------------------------
// allowedAttempts ignored and single-use within one host
// ---------------------------------------------------------------------------

it("magic_link ignores allowedAttempts and consumes tokens once", async () => {
  await runPair(magicLinkAllowedAttemptsProfile, async (s) => {
    const origin = s.profile.origin;
    const email = uniqueEmail("attempts");
    await sendMagicLink(s.a, email, { callbackURL: "/welcome" });
    const link = latestLink(email);
    const first = await s.a.request(mountPath(origin, link), {
      method: "GET",
      credentials: "omit",
    });
    expect(first.status).toBe(302);
    expect(first.headers.get("location")).toMatch(/\/welcome$/);
    const second = await s.a.request(mountPath(origin, link), {
      method: "GET",
      credentials: "omit",
    });
    expect(second.status).toBe(302);
    expect(errorRedirectLocation(second).searchParams.get("error")).toBe(
      "INVALID_TOKEN",
    );

    // Concurrent redemptions on one host also mint at most one session.
    const raceEmail = uniqueEmail("single-host-race");
    await sendMagicLink(s.a, raceEmail, { callbackURL: "/welcome" });
    const racePath = mountPath(origin, latestLink(raceEmail));
    const results = await Promise.all([
      s.a.request(racePath, { method: "GET", credentials: "omit" }),
      s.a.request(racePath, { method: "GET", credentials: "omit" }),
    ]);
    expect(
      results.filter((r) => r.headers.get("location")?.endsWith("/welcome")),
    ).toHaveLength(1);
    expect(
      results.some((r) =>
        r.headers.get("location")?.includes("INVALID_TOKEN"),
      ),
    ).toBe(true);
    const user = (
      await rowsFor(s, "user", `"email" = '${raceEmail}'`)
    )[0]!;
    expect(
      await rowsFor(s, "session", `"userId" = '${String(user.id)}'`),
    ).toHaveLength(1);
  });
}, { timeout: 600_000 });

// ---------------------------------------------------------------------------
// Token storage modes, generators, strict tagged record parsing and legacy rows
// ---------------------------------------------------------------------------

it("magic_link token storage modes, generators and tagged records", async () => {
  await runPair(magicLinkFixedTokenProfile, async (s) => {
    const origin = s.profile.origin;
    const email = uniqueEmail("fixed");
    const sent = await sendMagicLink(s.a, email, {
      name: "Fixed User",
      callbackURL: "/welcome",
    });
    expect(sent.status).toBe(200);
    const receipt = latestReceipt(email);
    const link = decodeURIComponent(receipt.link);
    expect(new URL(link).searchParams.get("token")).toBe(
      "fixed-magic-link-token",
    );
    const stored = (
      await rowsFor(
        s,
        "verification",
        `"identifier" = 'magic-link:fixed-magic-link-token'`,
      )
    )[0]!;
    expect(stored.value).toBe(
      JSON.stringify({
        type: "magic-link",
        email,
        name: "Fixed User",
      }),
    );
    expect(new URL(link).searchParams.get("callbackURL")).toBe("/welcome");
    expect(new URL(link).searchParams.has("newUserCallbackURL")).toBe(false);
    expect(new URL(link).searchParams.has("errorCallbackURL")).toBe(false);
    const expiryMs = Date.parse(String(stored.expiresAt));
    expect(expiryMs).toBeGreaterThan(Date.now() + 250_000);
    expect(expiryMs).toBeLessThan(Date.now() + 320_000);

    // Unprefixed legacy record under plain storeToken is never redeemed and is
    // preserved.
    await insertVerification(
      s,
      "legacy-plain-token",
      JSON.stringify({ type: "magic-link", email }),
    );
    const legacy = await s.a.request(
      `/magic-link/verify?token=legacy-plain-token&callbackURL=/x`,
      { method: "GET", credentials: "omit" },
    );
    expect(legacy.status).toBe(302);
    expect(errorRedirectLocation(legacy).searchParams.get("error")).toBe(
      "INVALID_TOKEN",
    );
    expect(
      await rowsFor(
        s,
        "verification",
        `"identifier" = 'legacy-plain-token'`,
      ),
    ).toHaveLength(1);

    // Strict record validation rejects wrong-purpose, malformed and extra-key
    // records without consuming them.
    const invalidRecords: Array<[string, string]> = [
      ["malformed", "invalid JSON"],
      ["missing-type", JSON.stringify({ email })],
      [
        "wrong-type",
        JSON.stringify({ type: "email-otp", email }),
      ],
      [
        "extra-key",
        JSON.stringify({ type: "magic-link", email, extra: true }),
      ],
      [
        "bad-email",
        JSON.stringify({ type: "magic-link", email: "not-an-email" }),
      ],
      [
        "bad-name",
        JSON.stringify({ type: "magic-link", email, name: 5 }),
      ],
    ];
    for (const [token, value] of invalidRecords) {
      await insertVerification(s, `magic-link:${token}`, value);
      const response = await s.a.request(
        `/magic-link/verify?token=${encodeURIComponent(token)}&callbackURL=/x`,
        { method: "GET", credentials: "omit" },
      );
      expect(response.status, token).toBe(302);
      expect(
        errorRedirectLocation(response).searchParams.get("error"),
        token,
      ).toBe("INVALID_TOKEN");
      expect(
        await rowsFor(
          s,
          "verification",
          `"identifier" = 'magic-link:${token}'`,
        ),
        token,
      ).toHaveLength(1);
    }

    // The real link is still redeemable after rejected records.
    const verified = await s.a.request(mountPath(origin, link), {
      method: "GET",
      credentials: "omit",
    });
    expect(verified.status).toBe(302);
    expect(verified.headers.get("location")).toMatch(/\/welcome$/);
    const user = (await rowsFor(s, "user", `"email" = '${email}'`))[0]!;
    expect(user.name).toBe("Fixed User");
  });

  await runPair(magicLinkPrefixTokenProfile, async (s) => {
    const email = uniqueEmail("prefix");
    await sendMagicLink(s.a, email, { callbackURL: "/welcome" });
    const token = latestTokenFromLink(email);
    expect(token).toMatch(/^ml_[a-zA-Z]{32}$/);
    const verified = await s.a.request(
      mountPath(s.profile.origin, latestLink(email)),
      { method: "GET", credentials: "omit" },
    );
    expect(verified.status).toBe(302);
    expect(verified.headers.get("location")).toMatch(/\/welcome$/);
  });

  await runPair(magicLinkSuffixTokenProfile, async (s) => {
    const email = uniqueEmail("suffix");
    await sendMagicLink(s.a, email, { callbackURL: "/welcome" });
    const token = latestTokenFromLink(email);
    expect(token).toMatch(/^[a-zA-Z]{32}_lm$/);
    const verified = await s.a.request(
      mountPath(s.profile.origin, latestLink(email)),
      { method: "GET", credentials: "omit" },
    );
    expect(verified.status).toBe(302);
    expect(verified.headers.get("location")).toMatch(/\/welcome$/);
  });

  await runPair(magicLinkHashedProfile, async (s) => {
    const email = uniqueEmail("hashed");
    await sendMagicLink(s.a, email, { callbackURL: "/welcome" });
    const token = latestTokenFromLink(email);
    const digest = createHash("sha256").update(token).digest("base64url");
    const rows = await rowsFor(
      s,
      "verification",
      `"identifier" = 'magic-link:${digest}'`,
    );
    expect(rows).toHaveLength(1);
    expect(await rowsFor(s, "verification", `"identifier" = '${token}'`)).toHaveLength(0);
    expect(
      await rowsFor(s, "verification", `"identifier" = 'magic-link:${token}'`),
    ).toHaveLength(0);
    // Unprefixed hashed legacy record is not redeemed.
    await insertVerification(
      s,
      digest.replace(digest, createHash("sha256").update("legacy").digest("base64url")),
      JSON.stringify({ type: "magic-link", email }),
    );
    const legacy = await s.a.request(
      `/magic-link/verify?token=legacy&callbackURL=/x`,
      { method: "GET", credentials: "omit" },
    );
    expect(legacy.status).toBe(302);
    expect(errorRedirectLocation(legacy).searchParams.get("error")).toBe(
      "INVALID_TOKEN",
    );
    const verified = await s.a.request(
      mountPath(s.profile.origin, latestLink(email)),
      { method: "GET", credentials: "omit" },
    );
    expect(verified.status).toBe(302);
    expect(verified.headers.get("location")).toMatch(/\/welcome$/);
  });

  await runPair(magicLinkCustomHashProfile, async (s) => {
    const email = uniqueEmail("custom-hash");
    await sendMagicLink(s.a, email, { callbackURL: "/welcome" });
    const token = latestTokenFromLink(email);
    const digest = createHash("sha256").update(token).digest("hex");
    expect(
      await rowsFor(
        s,
        "verification",
        `"identifier" = 'magic-link:${digest}'`,
      ),
    ).toHaveLength(1);
    const verified = await s.a.request(
      mountPath(s.profile.origin, latestLink(email)),
      { method: "GET", credentials: "omit" },
    );
    expect(verified.status).toBe(302);
    expect(verified.headers.get("location")).toMatch(/\/welcome$/);
  });

  await runPair(magicLinkHashedIdentifierProfile, async (s) => {
    const email = uniqueEmail("hashed-identifier");
    await sendMagicLink(s.a, email, { callbackURL: "/welcome" });
    const token = latestTokenFromLink(email);
    const tokenHash = createHash("sha256").update(token).digest("base64url");
    const stored = createHash("sha256")
      .update(`magic-link:${tokenHash}`)
      .digest("base64url");
    expect(
      await rowsFor(s, "verification", `"identifier" = '${stored}'`),
    ).toHaveLength(1);
    // Unprefixed hashed legacy row is not redeemed and stays intact.
    const legacyToken = "legacy-hashed-identifier-token";
    const legacyStored = createHash("sha256")
      .update(legacyToken)
      .digest("base64url");
    await insertVerification(
      s,
      legacyStored,
      JSON.stringify({ type: "magic-link", email }),
    );
    const legacy = await s.a.request(
      `/magic-link/verify?token=${encodeURIComponent(legacyToken)}&callbackURL=/x`,
      { method: "GET", credentials: "omit" },
    );
    expect(legacy.status).toBe(302);
    expect(errorRedirectLocation(legacy).searchParams.get("error")).toBe(
      "INVALID_TOKEN",
    );
    expect(
      await rowsFor(s, "verification", `"identifier" = '${legacyStored}'`),
    ).toHaveLength(1);
    const verified = await s.a.request(
      mountPath(s.profile.origin, latestLink(email)),
      { method: "GET", credentials: "omit" },
    );
    expect(verified.status).toBe(302);
    expect(verified.headers.get("location")).toMatch(/\/welcome$/);
  });

  await runPair(magicLinkOverrideIdentifierProfile, async (s) => {
    const email = uniqueEmail("override-identifier");
    await sendMagicLink(s.a, email, { callbackURL: "/welcome" });
    const token = latestTokenFromLink(email);
    const tokenHash = createHash("sha256").update(token).digest("base64url");
    const stored = createHash("sha256")
      .update(`magic-link:${tokenHash}`)
      .digest("base64url");
    expect(
      await rowsFor(s, "verification", `"identifier" = '${stored}'`),
    ).toHaveLength(1);
    // Legacy unprefixed row (hashed token only) is not redeemed and the real
    // link remains redeemable.
    const legacyToken = "legacy-override-token";
    const legacyStored = createHash("sha256")
      .update(legacyToken)
      .digest("base64url");
    await insertVerification(
      s,
      legacyStored,
      JSON.stringify({ type: "magic-link", email }),
    );
    const legacy = await s.a.request(
      `/magic-link/verify?token=${encodeURIComponent(legacyToken)}&callbackURL=/x`,
      { method: "GET", credentials: "omit" },
    );
    expect(legacy.status).toBe(302);
    expect(errorRedirectLocation(legacy).searchParams.get("error")).toBe(
      "INVALID_TOKEN",
    );
    expect(
      await rowsFor(s, "verification", `"identifier" = '${legacyStored}'`),
    ).toHaveLength(1);
    const verified = await s.a.request(
      mountPath(s.profile.origin, latestLink(email)),
      { method: "GET", credentials: "omit" },
    );
    expect(verified.status).toBe(302);
    expect(verified.headers.get("location")).toMatch(/\/welcome$/);
  });
}, { timeout: 600_000 });

// ---------------------------------------------------------------------------
// Purpose isolation across flows, cross-destination tokens, OAuth state collision
// ---------------------------------------------------------------------------

it("magic_link purpose isolation and cross-purpose tokens", async () => {
  await runPair(magicLinkPurposesProfile, async (s) => {
    const origin = s.profile.origin;
    const base = `${origin}${s.profile.basePath}`;

    // Magic-link token cannot be used by email OTP, reset, phone or verification.
    const magicEmail = uniqueEmail("magic-purpose");
    await sendMagicLink(s.a, magicEmail, { callbackURL: "/welcome" });
    const magicToken = latestTokenFromLink(magicEmail);
    const wrongEmailOtp = await s.a.post("/sign-in/email-otp", {
      email: magicEmail,
      otp: magicToken,
    });
    expect(wrongEmailOtp.status).toBe(400);
    expect((await wrongEmailOtp.json() as any).code).toBe("INVALID_OTP");
    const wrongEmailVerify = await s.a.post("/email-otp/verify-email", {
      email: magicEmail,
      otp: magicToken,
    });
    expect(wrongEmailVerify.status).toBe(400);
    const wrongEmailReset = await s.a.post("/email-otp/reset-password", {
      email: magicEmail,
      otp: magicToken,
      password: syntheticPassword(),
    });
    expect(wrongEmailReset.status).toBe(400);
    const wrongPhoneVerify = await s.a.post("/phone-number/verify", {
      phoneNumber: uniquePhone(),
      code: magicToken,
    });
    expect(wrongPhoneVerify.status).toBe(400);
    const wrongReset = await s.a.post("/reset-password", {
      token: magicToken,
      newPassword: syntheticPassword(),
    });
    expect(wrongReset.status).toBe(400);
    expect((await wrongReset.json() as any).code).toBe("INVALID_TOKEN");
    const magicVerified = await s.a.request(
      mountPath(origin, latestLink(magicEmail)),
      { method: "GET", credentials: "omit" },
    );
    expect(magicVerified.status).toBe(302);
    expect(magicVerified.headers.get("location")).toMatch(/\/welcome$/);

    // Email OTP code is rejected by magic-link verify and its row is preserved.
    const otpEmail = uniqueEmail("otp-purpose");
    expect(
      (await s.a.post("/email-otp/send-verification-otp", {
        email: otpEmail,
        type: "sign-in",
      })).status,
    ).toBe(200);
    const emailOtp = latestEmailCode(otpEmail, MAGIC_LINK_EMAIL_OTP_TEMPLATE);
    const otpAsMagic = await s.a.request(
      `/magic-link/verify?token=${encodeURIComponent(emailOtp)}&callbackURL=/x`,
      { method: "GET", credentials: "omit" },
    );
    expect(otpAsMagic.status).toBe(302);
    expect(errorRedirectLocation(otpAsMagic).searchParams.get("error")).toBe(
      "INVALID_TOKEN",
    );
    const otpSignIn = await s.a.post("/sign-in/email-otp", {
      email: otpEmail,
      otp: emailOtp,
    });
    expect(otpSignIn.status).toBe(200);

    // Password reset token is rejected by magic-link verify and still resets.
    const resetEmail = uniqueEmail("reset-purpose");
    const resetPassword = syntheticPassword();
    expect(
      (await s.a.post("/sign-up/email", {
        name: "Reset User",
        email: resetEmail,
        password: resetPassword,
      })).status,
    ).toBe(200);
    expect(
      (await s.a.post("/request-password-reset", { email: resetEmail })).status,
    ).toBe(200);
    const resetLink = latestLink(resetEmail, MAGIC_LINK_RESET_TEMPLATE);
    const resetPath = new URL(resetLink).pathname;
    const resetToken = decodeURIComponent(
      resetPath.slice(resetPath.indexOf("/reset-password/") + "/reset-password/".length),
    );
    const resetAsMagic = await s.a.request(
      `/magic-link/verify?token=${encodeURIComponent(resetToken)}&callbackURL=/x`,
      { method: "GET", credentials: "omit" },
    );
    expect(resetAsMagic.status).toBe(302);
    expect(errorRedirectLocation(resetAsMagic).searchParams.get("error")).toBe(
      "INVALID_TOKEN",
    );
    const newPassword = syntheticPassword();
    const reset = await s.a.post("/reset-password", {
      token: resetToken,
      newPassword,
    });
    expect(reset.status).toBe(200);
    expect(
      (await s.a.post("/sign-in/email", {
        email: resetEmail,
        password: newPassword,
      })).status,
    ).toBe(200);

    // Phone OTP code is rejected by magic-link verify and still verifies phone.
    const phone = uniquePhone();
    expect(
      (await s.a.post("/phone-number/send-otp", { phoneNumber: phone })).status,
    ).toBe(200);
    const phoneCode = latestSms(phone, MAGIC_LINK_PHONE_TEMPLATE);
    const phoneAsMagic = await s.a.request(
      `/magic-link/verify?token=${encodeURIComponent(phoneCode)}&callbackURL=/x`,
      { method: "GET", credentials: "omit" },
    );
    expect(phoneAsMagic.status).toBe(302);
    expect(errorRedirectLocation(phoneAsMagic).searchParams.get("error")).toBe(
      "INVALID_TOKEN",
    );
    const phoneVerify = await s.a.post("/phone-number/verify", {
      phoneNumber: phone,
      code: phoneCode,
    });
    expect(phoneVerify.status).toBe(200);

    // Email verification token is rejected by magic-link verify and still works.
    const verifyEmail = uniqueEmail("verify-purpose");
    expect(
      (await s.a.post("/sign-up/email", {
        name: "Verify User",
        email: verifyEmail,
        password: syntheticPassword(),
      })).status,
    ).toBe(200);
    expect(
      (await s.a.post("/send-verification-email", { email: verifyEmail })).status,
    ).toBe(200);
    const verifyToken = new URL(
      latestLink(verifyEmail, MAGIC_LINK_VERIFICATION_TEMPLATE),
    ).searchParams.get("token")!;
    const verifyAsMagic = await s.a.request(
      `/magic-link/verify?token=${encodeURIComponent(verifyToken)}&callbackURL=/x`,
      { method: "GET", credentials: "omit" },
    );
    expect(verifyAsMagic.status).toBe(302);
    expect(errorRedirectLocation(verifyAsMagic).searchParams.get("error")).toBe(
      "INVALID_TOKEN",
    );
    const emailVerified = await s.a.get(
      `/verify-email?token=${encodeURIComponent(verifyToken)}`,
    );
    expect(emailVerified.status).toBe(200);

    // OAuth state record and a synthetic colliding record are rejected without
    // consuming either record.
    const state = `state-${randomBytes(8).toString("hex")}`;
    const stateValue = JSON.stringify({
      callbackURL: "/x",
      codeVerifier: "synthetic",
    });
    await insertVerification(s, `auth-state:${state}`, stateValue);
    const stateAsMagic = await s.a.request(
      `/magic-link/verify?token=${encodeURIComponent(state)}&callbackURL=/x`,
      { method: "GET", credentials: "omit" },
    );
    expect(stateAsMagic.status).toBe(302);
    expect(errorRedirectLocation(stateAsMagic).searchParams.get("error")).toBe(
      "INVALID_TOKEN",
    );
    expect(
      await rowsFor(s, "verification", `"identifier" = 'auth-state:${state}'`),
    ).toHaveLength(1);

    const collision = `collision-${randomBytes(8).toString("hex")}`;
    await insertVerification(
      s,
      `magic-link:${collision}`,
      stateValue,
    );
    const collisionVerify = await s.a.request(
      `/magic-link/verify?token=${encodeURIComponent(collision)}&callbackURL=/x`,
      { method: "GET", credentials: "omit" },
    );
    expect(collisionVerify.status).toBe(302);
    expect(
      errorRedirectLocation(collisionVerify).searchParams.get("error"),
    ).toBe("INVALID_TOKEN");
    expect(
      await rowsFor(
        s,
        "verification",
        `"identifier" = 'magic-link:${collision}'`,
      ),
    ).toHaveLength(1);

    // Phone reset OTP is also rejected as a magic-link token.
    const resetPhone = uniquePhone();
    expect(
      (await s.a.post("/phone-number/send-otp", { phoneNumber: resetPhone }))
        .status,
    ).toBe(200);
    await s.a.post("/phone-number/verify", {
      phoneNumber: resetPhone,
      code: latestSms(resetPhone, MAGIC_LINK_PHONE_TEMPLATE),
    });
    expect(
      (await s.a.post("/phone-number/request-password-reset", {
        phoneNumber: resetPhone,
      })).status,
    ).toBe(200);
    const phoneResetCode = latestSms(
      resetPhone,
      MAGIC_LINK_PHONE_RESET_TEMPLATE,
    );
    const phoneResetAsMagic = await s.a.request(
      `/magic-link/verify?token=${encodeURIComponent(phoneResetCode)}&callbackURL=/x`,
      { method: "GET", credentials: "omit" },
    );
    expect(phoneResetAsMagic.status).toBe(302);
    expect(
      errorRedirectLocation(phoneResetAsMagic).searchParams.get("error"),
    ).toBe("INVALID_TOKEN");
    expect(base).toBe(`${origin}${s.profile.basePath}`);
  });
}, { timeout: 600_000 });

// ---------------------------------------------------------------------------
// Trusted callbacks, origin and CSRF validation
// ---------------------------------------------------------------------------

it("magic_link trusted callbacks, origin and CSRF", async () => {
  await runPair(magicLinkOriginProfile, async (s) => {
    const origin = s.profile.origin;

    // POST body untrusted callbacks are rejected before any row/delivery.
    for (const [key, code] of [
      ["callbackURL", "INVALID_CALLBACK_URL"],
      ["newUserCallbackURL", "INVALID_NEW_USER_CALLBACK_URL"],
      ["errorCallbackURL", "INVALID_ERROR_CALLBACK_URL"],
    ] as const) {
      const email = uniqueEmail(`untrusted-${key}`);
      const rejected = await postJson(s.a, origin, "/sign-in/magic-link", {
        email,
        [key]: "https://evil.example.test/escape",
      });
      expect(rejected.status, key).toBe(403);
      expect((await rejected.json() as any).code, key).toBe(code);
      expect(receiptCount(email), key).toBe(0);
      expect(await rowsFor(s, "verification", `"identifier" LIKE 'magic-link:%'`)).toHaveLength(0);
    }

    // Cross-site navigation metadata and evil origins are blocked.
    const crossEmail = uniqueEmail("cross-site");
    const crossSite = await rawHttpPost(
      s.profile,
      "a",
      "/sign-in/magic-link",
      {
        "content-type": "application/json",
        origin: "https://evil.example.test",
        "sec-fetch-site": "cross-site",
        "sec-fetch-mode": "navigate",
        "sec-fetch-dest": "document",
      },
      JSON.stringify({ email: crossEmail }),
    );
    expect(crossSite.status).toBe(403);
    expect((JSON.parse(crossSite.body) as { code?: string }).code).toBe(
      "CROSS_SITE_NAVIGATION_LOGIN_BLOCKED",
    );
    const evilOrigin = await postJson(s.a, origin, "/sign-in/magic-link", {
      email: crossEmail,
    }, { origin: "https://evil.example.test" });
    expect(evilOrigin.status).toBe(403);
    expect((await evilOrigin.json() as any).code).toBe("INVALID_ORIGIN");
    expect(receiptCount(crossEmail)).toBe(0);

    // Server-to-server request with no Origin/metadata is allowed.
    const allowedEmail = uniqueEmail("server");
    const allowed = await rawHttpPost(
      s.profile,
      "a",
      "/sign-in/magic-link",
      { "content-type": "application/json" },
      JSON.stringify({ email: allowedEmail, callbackURL: "/welcome" }),
    );
    expect(allowed.status).toBe(200);

    // Verify rejects untrusted callback URLs without consuming the token.
    const untrustedEmail = uniqueEmail("verify-untrusted");
    const posted = await postJson(s.a, origin, "/sign-in/magic-link", {
      email: untrustedEmail,
      callbackURL: "/welcome",
    });
    expect(posted.status).toBe(200);
    const token = latestTokenFromLink(untrustedEmail);
    for (const key of [
      "callbackURL",
      "newUserCallbackURL",
      "errorCallbackURL",
    ] as const) {
      const rejected = await s.a.request(
        `/magic-link/verify?token=${encodeURIComponent(token)}&${key}=${encodeURIComponent("https://evil.example.test/escape")}`,
        { method: "GET", credentials: "omit" },
      );
      expect(rejected.status, key).toBe(403);
      const body = (await rejected.json()) as { code?: string; message?: string };
      expect(body.code, key).toBe("INVALID_CALLBACK_URL");
      expect(body.message, key).toBe("Invalid callbackURL");
    }
    for (const bad of ["//evil.example.test/path", "/\\evil.example.test"]) {
      const rejected = await s.a.request(
        `/magic-link/verify?token=${encodeURIComponent(token)}&callbackURL=${encodeURIComponent(bad)}`,
        { method: "GET", credentials: "omit" },
      );
      expect(rejected.status, bad).toBe(403);
    }
    // Token is still redeemable with trusted relative and absolute callbacks.
    const trustedAbsolute = "https://trusted.example.test/ok";
    const verified = await s.a.request(
      `/magic-link/verify?token=${encodeURIComponent(token)}&callbackURL=${encodeURIComponent(trustedAbsolute)}`,
      { method: "GET", credentials: "omit" },
    );
    expect(verified.status).toBe(302);
    expect(verified.headers.get("location")).toBe(trustedAbsolute);
  });
}, { timeout: 600_000 });

// ---------------------------------------------------------------------------
// disableSignUp, validateUserInfo gate and existing-user bypass
// ---------------------------------------------------------------------------

it("magic_link disableSignUp and validateUserInfo", async () => {
  await runPair(magicLinkDisableSignUpProfile, async (s) => {
    const origin = s.profile.origin;
    const unknown = uniqueEmail("disabled-signup");
    expect(
      (await sendMagicLink(s.a, unknown, { callbackURL: "/welcome" })).status,
    ).toBe(200);
    const rejected = await s.a.request(
      mountPath(origin, latestLink(unknown)),
      { method: "GET", credentials: "omit" },
    );
    expect(rejected.status).toBe(302);
    const location = errorRedirectLocation(rejected);
    expect(location.searchParams.get("error")).toBe("new_user_signup_disabled");
    expect(location.searchParams.has("error_description")).toBe(false);
    expect(await rowsFor(s, "user", `"email" = '${unknown}'`)).toHaveLength(0);
    expect(
      await rowsFor(s, "verification", `"identifier" LIKE 'magic-link:%'`),
    ).toHaveLength(0);

    const existing = uniqueEmail("disabled-existing");
    expect(
      (await s.a.post("/sign-up/email", {
        name: "Existing",
        email: existing,
        password: syntheticPassword(),
      })).status,
    ).toBe(200);
    await sendMagicLink(s.a, existing, { callbackURL: "/welcome" });
    const verified = await s.a.request(
      mountPath(origin, latestLink(existing)),
      { method: "GET", credentials: "omit" },
    );
    expect(verified.status).toBe(302);
    expect(verified.headers.get("location")).toMatch(/\/welcome$/);
  });

  await runPair(magicLinkValidateProfile, async (s) => {
    const origin = s.profile.origin;
    const blocked = uniqueEmail("validate-blocked");
    expect(
      (await sendMagicLink(s.a, blocked, { callbackURL: "/welcome" })).status,
    ).toBe(200);
    const rejected = await s.a.request(
      mountPath(origin, latestLink(blocked)),
      { method: "GET", credentials: "omit" },
    );
    expect(rejected.status).toBe(302);
    const location = errorRedirectLocation(rejected);
    expect(location.searchParams.get("error")).toBe("magic_link_blocked");
    expect(location.searchParams.get("error_description")).toBe(
      "Magic link sign-up is not allowed",
    );
    expect(await rowsFor(s, "user", `"email" = '${blocked}'`)).toHaveLength(0);

    const existing = uniqueEmail("validate-existing");
    expect(
      (await s.a.post("/sign-up/email", {
        name: "Existing",
        email: existing,
        password: syntheticPassword(),
      })).status,
    ).toBe(200);
    await sendMagicLink(s.a, existing, { callbackURL: "/welcome" });
    const allowed = await s.a.request(
      mountPath(origin, latestLink(existing)),
      { method: "GET", credentials: "omit" },
    );
    expect(allowed.status).toBe(302);
    expect(allowed.headers.get("location")).toMatch(/\/welcome$/);
  });
}, { timeout: 600_000 });

// ---------------------------------------------------------------------------
// Delivery failure, verification vetoes and failure-injection rollback
// ---------------------------------------------------------------------------

it("magic_link delivery failure, vetoes and failure injection", async () => {
  await runPair(magicLinkFailureProfile, async (s) => {
    const known = uniqueEmail("fail-known");
    expect(
      (await s.a.post("/sign-up/email", {
        name: "Known",
        email: known,
        password: syntheticPassword(),
      })).status,
    ).toBe(200);
    const unknown = uniqueEmail("fail-unknown");
    for (const email of [known, unknown]) {
      const response = await sendMagicLink(s.a, email, {
        callbackURL: "/welcome",
      });
      expect(response.status).toBe(500);
      expect(await response.text()).toBe("");
    }
    const rows = await s.db.query(
      'SELECT "identifier" FROM "verification" WHERE "identifier" LIKE $1',
      [`magic-link:%`],
    );
    expect(rows.rows.length).toBe(2);
    const knownUser = (
      await rowsFor(s, "user", `"email" = '${known}'`)
    )[0]!;
    expect(
      await rowsFor(s, "session", `"userId" = '${String(knownUser.id)}'`),
    ).toHaveLength(1);
    expect(await rowsFor(s, "user", `"email" = '${unknown}'`)).toHaveLength(0);
    expect(failureSink?.receipts.length ?? 0).toBe(0);
  });

  await runPair(magicLinkVetoProfile, async (s) => {
    const origin = s.profile.origin;
    const emits = s.pairing.a === "upstream" || s.pairing.bloodMode === "embedded";
    const email = uniqueEmail("veto-create");
    const send = await s.a.post("/sign-in/magic-link", {
      email,
      callbackURL: "/welcome",
    });
    if (emits) {
      expect(send.status).toBe(500);
      const body = (await send.json()) as { code?: string; message?: string };
      expect(body.code).toBe("FAILED_TO_CREATE_VERIFICATION");
      expect(body.message).toBe("Unable to create verification");
      expect(receiptCount(email)).toBe(0);
      expect(
        await rowsFor(s, "verification", `"identifier" LIKE 'magic-link:%'`),
      ).toHaveLength(0);
    } else {
      expect(send.status).toBe(200);
    }
    // Direct probe always runs the probe verification hooks.
    const direct = (await s.a.direct("magicLink.facade.send", {
      body: { email: uniqueEmail("veto-direct") },
    })) as { ok: boolean; status?: number; code?: string; message?: string };
    expect(direct.ok).toBe(false);
    expect(direct.status).toBe(500);
    expect(direct.code).toBe("FAILED_TO_CREATE_VERIFICATION");
    expect(direct.message).toBe("Unable to create verification");
    expect(origin).toBeTruthy();
  });

  await runPair(magicLinkDeleteVetoProfile, async (s) => {
    const origin = s.profile.origin;
    const emits = s.pairing.a === "upstream" || s.pairing.bloodMode === "embedded";
    const email = uniqueEmail("veto-delete");
    await sendMagicLink(s.a, email, { callbackURL: "/welcome" });
    const link = latestLink(email);
    const verify = await s.a.request(mountPath(origin, link), {
      method: "GET",
      credentials: "omit",
    });
    if (emits) {
      expect(verify.status).toBe(302);
      expect(errorRedirectLocation(verify).searchParams.get("error")).toBe(
        "INVALID_TOKEN",
      );
      expect(
        await rowsFor(s, "verification", `"identifier" LIKE 'magic-link:%'`),
      ).toHaveLength(1);
      expect(await rowsFor(s, "user", `"email" = '${email}'`)).toHaveLength(0);
    } else {
      expect(verify.status).toBe(302);
      expect(verify.headers.get("location")).toMatch(/\/welcome$/);
    }
    // Direct probe with probe delete.before veto rejects without consuming.
    const directEmail = uniqueEmail("veto-delete-direct");
    const directSend = (await s.a.direct("magicLink.facade.send", {
      body: { email: directEmail, callbackURL: "/welcome" },
    })) as { ok: boolean; value?: { status?: boolean } };
    expect(directSend.ok).toBe(true);
    const directLink = latestLink(directEmail);
    const directToken = new URL(directLink).searchParams.get("token")!;
    const directVerify = (await s.a.direct("magicLink.facade.verify", {
      body: { token: directToken, callbackURL: "/welcome" },
    })) as {
      ok: boolean;
      value?: { redirect?: boolean; url?: string };
    };
    expect(directVerify.ok).toBe(true);
    expect(directVerify.value?.redirect).toBe(true);
    expect(directVerify.value?.url).toContain("INVALID_TOKEN");
  });

  await runPair(magicLinkProfile, async (s) => {
    // User creation failure after consumption burns the token and leaves no user.
    const userFailEmail = uniqueEmail("fail-user-create");
    await sendMagicLink(s.a, userFailEmail, { callbackURL: "/welcome" });
    const userFailToken = latestTokenFromLink(userFailEmail);
    await s.db.query(
      `CREATE OR REPLACE FUNCTION magic_link_fail_user() RETURNS trigger AS $$ BEGIN RAISE EXCEPTION 'injected user failure'; END; $$ LANGUAGE plpgsql`,
    );
    await s.db.query(
      `CREATE TRIGGER magic_link_fail_user BEFORE INSERT ON "user" FOR EACH ROW WHEN (NEW."email" = '${userFailEmail}') EXECUTE FUNCTION magic_link_fail_user()`,
    );
    try {
      const failed = await s.a.request(
        `/magic-link/verify?token=${encodeURIComponent(userFailToken)}&callbackURL=/welcome`,
        { method: "GET", credentials: "omit" },
      );
      expect(failed.status).toBe(500);
      expect(await rowsFor(s, "user", `"email" = '${userFailEmail}'`)).toHaveLength(0);
      expect(
        await rowsFor(s, "verification", `"identifier" LIKE 'magic-link:%'`),
      ).toHaveLength(0);
      const retry = await s.a.request(
        `/magic-link/verify?token=${encodeURIComponent(userFailToken)}&callbackURL=/welcome`,
        { method: "GET", credentials: "omit" },
      );
      expect(retry.status).toBe(302);
      expect(errorRedirectLocation(retry).searchParams.get("error")).toBe(
        "INVALID_TOKEN",
      );
    } finally {
      await s.db.query(`DROP TRIGGER IF EXISTS magic_link_fail_user ON "user"`);
    }

    // Session creation failure after consumption burns the token, leaves the
    // user created, and creates no session.
    const sessionFailEmail = uniqueEmail("fail-session-create");
    await sendMagicLink(s.a, sessionFailEmail, { callbackURL: "/welcome" });
    const sessionFailToken = latestTokenFromLink(sessionFailEmail);
    const createdUser = await s.db.query(
      `INSERT INTO "user" ("id", "name", "email", "emailVerified", "createdAt", "updatedAt")
       VALUES ($1, 'Existing', $2, true, $3, $4) RETURNING "id"`,
      [
        `synthetic-${randomBytes(8).toString("hex")}`,
        sessionFailEmail,
        new Date().toISOString(),
        new Date().toISOString(),
      ],
    );
    const sessionFailUserId = String(createdUser.rows[0].id);
    await s.db.query(
      `CREATE OR REPLACE FUNCTION magic_link_fail_session() RETURNS trigger AS $$ BEGIN RAISE EXCEPTION 'injected session failure'; END; $$ LANGUAGE plpgsql`,
    );
    await s.db.query(
      `CREATE TRIGGER magic_link_fail_session BEFORE INSERT ON "session" FOR EACH ROW WHEN (NEW."userId" = '${sessionFailUserId}') EXECUTE FUNCTION magic_link_fail_session()`,
    );
    try {
      const failed = await s.a.request(
        `/magic-link/verify?token=${encodeURIComponent(sessionFailToken)}&callbackURL=/welcome`,
        { method: "GET", credentials: "omit" },
      );
      expect(failed.status).toBe(500);
      expect(
        await rowsFor(s, "session", `"userId" = '${sessionFailUserId}'`),
      ).toHaveLength(0);
      expect(
        await rowsFor(s, "verification", `"identifier" LIKE 'magic-link:%'`),
      ).toHaveLength(0);
      const retry = await s.a.request(
        `/magic-link/verify?token=${encodeURIComponent(sessionFailToken)}&callbackURL=/welcome`,
        { method: "GET", credentials: "omit" },
      );
      expect(retry.status).toBe(302);
      expect(errorRedirectLocation(retry).searchParams.get("error")).toBe(
        "INVALID_TOKEN",
      );
    } finally {
      await s.db.query(
        `DROP TRIGGER IF EXISTS magic_link_fail_session ON "session"`,
      );
    }
  });
}, { timeout: 600_000 });

// ---------------------------------------------------------------------------
// Rate limiting and hook effects
// ---------------------------------------------------------------------------

it("magic_link rate limiting and hook effects", async () => {
  await runPair(magicLinkRateLimitProfile, async (s) => {
    const origin = s.profile.origin;
    const emails = [uniqueEmail("rate-1"), uniqueEmail("rate-2")];
    for (const email of emails) {
      expect(
        (await sendMagicLink(s.a, email, { callbackURL: "/welcome" })).status,
      ).toBe(200);
    }
    const limited = await sendMagicLink(s.a, uniqueEmail("rate-3"), {
      callbackURL: "/welcome",
    });
    expect(limited.status).toBe(429);
    // The verify route has its own limit bucket and still redeems.
    const verified = await s.a.request(
      mountPath(origin, latestLink(emails[0]!)),
      { method: "GET", credentials: "omit" },
    );
    expect(verified.status).toBe(302);
    expect(verified.headers.get("location")).toMatch(/\/welcome$/);
    // Verify route uses its own limit bucket (max 2 per window).
    const invalidOne = await s.a.request(
      "/magic-link/verify?token=invalid-one&callbackURL=/x",
      { method: "GET", credentials: "omit" },
    );
    expect(invalidOne.status).toBe(302);
    const invalidTwo = await s.a.request(
      "/magic-link/verify?token=invalid-two&callbackURL=/x",
      { method: "GET", credentials: "omit" },
    );
    expect(invalidTwo.status).toBe(429);
    const verifyLimited = await s.a.request(
      "/magic-link/verify?token=invalid-three&callbackURL=/x",
      { method: "GET", credentials: "omit" },
    );
    expect(verifyLimited.status).toBe(429);
  });

  await runPair(magicLinkHooksProfile, async (s) => {
    const email = uniqueEmail("hooks");
    expect(
      (await sendMagicLink(s.a, email, { callbackURL: "/welcome" })).status,
    ).toBe(200);
    const verified = await s.a.request(
      mountPath(s.profile.origin, latestLink(email)),
      { method: "GET", credentials: "omit" },
    );
    expect(verified.status).toBe(302);
    if (s.pairing.a === "upstream" || s.pairing.bloodMode === "embedded") {
      const deadline = Date.now() + 3000;
      let trace = await record(s);
      let hooks = trace.effects.hooks.filter(
        (hook) =>
          hook.name === MAGIC_LINK_USER_HOOK ||
          hook.name === MAGIC_LINK_VERIFICATION_CREATE_HOOK ||
          hook.name === MAGIC_LINK_VERIFICATION_DELETE_HOOK,
      );
      while (
        Date.now() <= deadline &&
        !(
          hooks.length >= 3 &&
          hooks.some((hook) => hook.name === MAGIC_LINK_USER_HOOK) &&
          hooks.some((hook) => hook.name === MAGIC_LINK_VERIFICATION_CREATE_HOOK) &&
          hooks.some((hook) => hook.name === MAGIC_LINK_VERIFICATION_DELETE_HOOK)
        )
      ) {
        await new Promise((resolve) => setTimeout(resolve, 20));
        trace = await record(s);
        hooks = trace.effects.hooks.filter(
          (hook) =>
            hook.name === MAGIC_LINK_USER_HOOK ||
            hook.name === MAGIC_LINK_VERIFICATION_CREATE_HOOK ||
            hook.name === MAGIC_LINK_VERIFICATION_DELETE_HOOK,
        );
      }
      expect(hooks.map((hook) => hook.name)).toEqual([
        MAGIC_LINK_VERIFICATION_CREATE_HOOK,
        MAGIC_LINK_VERIFICATION_DELETE_HOOK,
        MAGIC_LINK_USER_HOOK,
      ]);
      const createData = hooks[0]!.data as {
        verification?: { id?: string; createdAt?: string };
      };
      const deleteData = hooks[1]!.data as {
        verification?: { id?: string; createdAt?: string };
      };
      const userData = hooks[2]!.data as { user?: { email?: string } };
      expect(createData.verification?.id).toBeTruthy();
      expect(createData.verification?.createdAt).toBeTruthy();
      expect(deleteData.verification?.id).toBe(createData.verification?.id);
      expect(userData.user?.email).toBe(email);
    }
  });
}, { timeout: 600_000 });

// ---------------------------------------------------------------------------
// Mapped and serial schema, CLI parity
// ---------------------------------------------------------------------------

it("magic_link mapped and serial schema and CLI parity", async () => {
  await runPair(magicLinkMappedProfile, async (s) => {
    const schema = s.profile.schema;
    await s.db.query(
      `ALTER TABLE "${schema}"."app_user" ADD COLUMN "legacy_extra" text DEFAULT 'keep'`,
    );
    const email = uniqueEmail("mapped");
    await sendMagicLink(s.a, email, {
      name: "Mapped User",
      callbackURL: "/welcome",
    });
    const token = latestTokenFromLink(email);
    const verificationRows = await s.db.query(
      `SELECT * FROM "${schema}"."app_verification" WHERE "identifier_value" = $1`,
      [`magic-link:${token}`],
    );
    expect(verificationRows.rows).toHaveLength(1);
    expect(verificationRows.rows[0]!.stored_value).toContain('"magic-link"');
    expect(verificationRows.rows[0]!.verification_internal).toBe("ver-hidden");
    const verified = await s.b.request(
      mountPath(s.profile.origin, latestLink(email)),
      { method: "GET", credentials: "omit" },
    );
    expect(verified.status).toBe(302);
    expect(verified.headers.get("location")).toMatch(/\/welcome$/);
    const userRows = await s.db.query(
      `SELECT "id", "email_address", "email_verified", "legacy_extra" FROM "${schema}"."app_user" WHERE "email_address" = $1`,
      [email],
    );
    expect(userRows.rows).toHaveLength(1);
    expect(userRows.rows[0]!.email_verified).toBe(true);
    expect(userRows.rows[0]!.legacy_extra).toBe("keep");
    expect(String(userRows.rows[0]!.id)).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i,
    );
    const sessionRows = await s.db.query(
      `SELECT "id" FROM "${schema}"."app_session" WHERE "user_id" = $1`,
      [userRows.rows[0]!.id],
    );
    expect(sessionRows.rows).toHaveLength(1);

    const schemaTool = await ensureSchemaTool();
    const configPath = join(
      "/tmp/opencode",
      `magic-link-mapped-schema-${randomBytes(6).toString("hex")}.toml`,
    );
    await writeFile(configPath, renderBloodHostConfig(s.profile), "utf8");
    const env: NodeJS.ProcessEnv = {
      ...process.env,
      BETTER_AUTH_URL: s.profile.origin,
      BETTER_AUTH_SECRET: s.profile.keys.secret,
      DATABASE_URL: s.db.options.connectionString ?? "",
    };
    delete env.BETTER_AUTH_SECRETS;
    try {
      const check = spawnSync(schemaTool, ["check", configPath], {
        cwd: join(process.cwd(), ".."),
        env,
        encoding: "utf8",
        timeout: 30_000,
      });
      expect(check.status, check.stderr).toBe(0);
      const preview = spawnSync(schemaTool, ["preview", configPath], {
        cwd: join(process.cwd(), ".."),
        env,
        encoding: "utf8",
        timeout: 30_000,
      });
      expect(preview.status, preview.stderr).toBe(0);
      const apply = spawnSync(schemaTool, ["apply", configPath], {
        cwd: join(process.cwd(), ".."),
        env,
        encoding: "utf8",
        timeout: 30_000,
      });
      expect(apply.status, apply.stderr).toBe(0);
    } finally {
      await rm(configPath, { force: true });
    }
  });

  await runPair(magicLinkSerialProfile, async (s) => {
    const email = uniqueEmail("serial");
    await sendMagicLink(s.a, email, { callbackURL: "/welcome" });
    const verified = await s.b.request(
      mountPath(s.profile.origin, latestLink(email)),
      { method: "GET", credentials: "omit" },
    );
    expect(verified.status).toBe(302);
    expect(verified.headers.get("location")).toMatch(/\/welcome$/);
    const users = await rowsFor(s, "user", `"email" = '${email}'`);
    expect(users).toHaveLength(1);
    expect(Number.isInteger(Number(users[0]!.id))).toBe(true);
    const sessions = await rowsFor(
      s,
      "session",
      `"userId" = ${String(users[0]!.id)}`,
    );
    expect(sessions).toHaveLength(1);
    const schemaTool = await ensureSchemaTool();
    const configPath = join(
      "/tmp/opencode",
      `magic-link-serial-schema-${randomBytes(6).toString("hex")}.toml`,
    );
    await writeFile(configPath, renderBloodHostConfig(s.profile), "utf8");
    const env: NodeJS.ProcessEnv = {
      ...process.env,
      BETTER_AUTH_URL: s.profile.origin,
      BETTER_AUTH_SECRET: s.profile.keys.secret,
      DATABASE_URL: s.db.options.connectionString ?? "",
    };
    delete env.BETTER_AUTH_SECRETS;
    try {
      const check = spawnSync(schemaTool, ["check", configPath], {
        cwd: join(process.cwd(), ".."),
        env,
        encoding: "utf8",
        timeout: 30_000,
      });
      expect(check.status, check.stderr).toBe(0);
      const preview = spawnSync(schemaTool, ["preview", configPath], {
        cwd: join(process.cwd(), ".."),
        env,
        encoding: "utf8",
        timeout: 30_000,
      });
      expect(preview.status, preview.stderr).toBe(0);
      const apply = spawnSync(schemaTool, ["apply", configPath], {
        cwd: join(process.cwd(), ".."),
        env,
        encoding: "utf8",
        timeout: 30_000,
      });
      expect(apply.status, apply.stderr).toBe(0);
    } finally {
      await rm(configPath, { force: true });
    }
  });
}, { timeout: 600_000 });

// ---------------------------------------------------------------------------
// Disabled sibling absence
// ---------------------------------------------------------------------------

it("magic_link disabled sibling has no routes or schema", async () => {
  await runPair(magicLinkDisabledProfile, async (s) => {
    const origin = s.profile.origin;
    const email = uniqueEmail("disabled");
    const send = await postJson(s.a, origin, "/sign-in/magic-link", {
      email,
      callbackURL: "/welcome",
    });
    expect(send.status).toBe(404);
    const verify = await s.a.get(`/magic-link/verify?token=anything`);
    expect(verify.status).toBe(404);
    const tables = await s.db.query(
      `SELECT table_name FROM information_schema.tables WHERE table_schema = 'public' ORDER BY table_name`,
    );
    const names = (tables.rows as Array<{ table_name: string }>).map(
      (row) => row.table_name,
    );
    expect(names).not.toContain("magicLink");
    const rendered = renderBloodHostConfig(s.profile);
    expect(rendered).toContain("magic_link = false");
    expect(rendered).not.toContain("[auth.magic_link]");
  });
}, { timeout: 600_000 });

// ---------------------------------------------------------------------------
// Config, TOML rendering, profile validation and startup rejection
// ---------------------------------------------------------------------------

it("magic_link config, TOML rendering and startup validation", async () => {
  const rendered = renderBloodHostConfig(magicLinkProfile);
  expect(rendered).toContain("magic_link = true");
  expect(rendered).toContain("[auth.magic_link]");
  expect(rendered).toContain("expires_in = 300");
  expect(rendered).toContain('store_token = "plain"');
  expect(rendered).toContain("send_magic_link_configured = true");
  expect(rendered).toContain(
    `send_magic_link_template = ${JSON.stringify(MAGIC_LINK_TEMPLATE)}`,
  );
  expect(rendered).toContain(
    `send_magic_link_effects = ${JSON.stringify([MAGIC_LINK_EFFECT])}`,
  );
  expect(rendered).not.toContain(magicLinkProfile.keys.secret);
  const standalone = renderBloodHostConfig(magicLinkProfile, {
    includeProbeFixtures: false,
  });
  expect(standalone).toContain("send_magic_link_effects = []");

  const optionsRendered = renderBloodHostConfig(magicLinkOptionsProfile);
  expect(optionsRendered).toContain("expires_in = 120");
  expect(optionsRendered).toContain("allowed_attempts = 3");
  expect(optionsRendered).toContain("disable_sign_up = true");
  expect(optionsRendered).toContain("rate_limit_window = 30");
  expect(optionsRendered).toContain("rate_limit_max = 5");
  expect(optionsRendered).toContain('generate_kind = "fixed"');
  expect(optionsRendered).toContain('generate_value = "options-token"');
  expect(optionsRendered).toContain('store_token = "hashed"');

  const largeOptions = {
    ...magicLinkProfile,
    magicLink: {
      ...magicLinkProfile.magicLink!,
      expiresIn: 400_000_000,
      allowedAttempts: 1001,
      rateLimit: { window: 90_000, max: 200_000 },
    },
  } as Profile;
  expect(() => referenceProfile(largeOptions)).not.toThrow();
  const largeRendered = renderBloodHostConfig(largeOptions);
  expect(largeRendered).toContain("expires_in = 400000000");
  expect(largeRendered).toContain("allowed_attempts = 1001");
  expect(largeRendered).toContain("rate_limit_window = 90000");
  expect(largeRendered).toContain("rate_limit_max = 200000");
  const zeroOptions = {
    ...magicLinkProfile,
    magicLink: {
      ...magicLinkProfile.magicLink!,
      expiresIn: 0,
      allowedAttempts: 0,
      rateLimit: { window: 0, max: 0 },
    },
  } as Profile;
  expect(() => referenceProfile(zeroOptions)).not.toThrow();
  expect(renderBloodHostConfig(zeroOptions)).toContain("expires_in = 0");

  const disabledRendered = renderBloodHostConfig(magicLinkDisabledProfile);
  expect(disabledRendered).toContain("magic_link = false");
  expect(disabledRendered).not.toContain("[auth.magic_link]");

  const expectBothReject = (candidate: Profile, pattern?: RegExp): void => {
    if (pattern) {
      expect(() => referenceProfile(candidate)).toThrow(pattern);
      expect(() => renderBloodHostConfig(candidate)).toThrow(pattern);
    } else {
      expect(() => referenceProfile(candidate)).toThrow();
      expect(() => renderBloodHostConfig(candidate)).toThrow();
    }
  };
  for (const candidate of [
    {
      ...magicLinkProfile,
      magicLink: { ...magicLinkProfile.magicLink!, unknown: true },
    },
    {
      ...magicLinkProfile,
      magicLink: { ...magicLinkProfile.magicLink!, expiresIn: -1 },
    },
    {
      ...magicLinkProfile,
      magicLink: { ...magicLinkProfile.magicLink!, expiresIn: 1.5 },
    },
    {
      ...magicLinkProfile,
      magicLink: { ...magicLinkProfile.magicLink!, allowedAttempts: -1 },
    },
    {
      ...magicLinkProfile,
      magicLink: { ...magicLinkProfile.magicLink!, allowedAttempts: 1.5 },
    },
    {
      ...magicLinkProfile,
      magicLink: { ...magicLinkProfile.magicLink!, disableSignUp: "yes" },
    },
    {
      ...magicLinkProfile,
      magicLink: {
        ...magicLinkProfile.magicLink!,
        rateLimit: { window: -1 },
      },
    },
    {
      ...magicLinkProfile,
      magicLink: {
        ...magicLinkProfile.magicLink!,
        rateLimit: { max: 1.5 },
      },
    },
    {
      ...magicLinkProfile,
      magicLink: {
        ...magicLinkProfile.magicLink!,
        generateToken: { kind: "callback" },
      },
    },
    {
      ...magicLinkProfile,
      magicLink: {
        ...magicLinkProfile.magicLink!,
        generateToken: { kind: "fixed" },
      },
    },
    {
      ...magicLinkProfile,
      magicLink: {
        ...magicLinkProfile.magicLink!,
        generateToken: { kind: "default", value: "x" },
      },
    },
    {
      ...magicLinkProfile,
      magicLink: {
        ...magicLinkProfile.magicLink!,
        storeToken: "encrypted",
      },
    },
    {
      ...magicLinkProfile,
      magicLink: {
        ...magicLinkProfile.magicLink!,
        storeToken: { type: "custom-hasher", hash: (v: string) => v },
      },
    },
    {
      ...magicLinkProfile,
      magicLink: {
        ...magicLinkProfile.magicLink!,
        sendMagicLink: undefined,
      },
    },
  ] as Profile[]) {
    expectBothReject(candidate);
  }
  expectBothReject(
    {
      ...magicLinkProfile,
      magicLink: {
        ...magicLinkProfile.magicLink!,
        sendMagicLink: { template: "missing.template" },
      },
    },
    /not configured/i,
  );
  expectBothReject(
    {
      ...magicLinkProfile,
      delivery: {
        ...magicLinkProfile.delivery!,
        sms: {
          urlEnv: MAGIC_LINK_ENV.smsUrl,
          tokenEnv: MAGIC_LINK_ENV.smsToken,
          timeoutMs: 2000,
          maxResponseBytes: 4096,
        },
        templates: [
          ...magicLinkProfile.delivery!.templates,
          {
            name: "sms.wrong",
            channel: "sms",
            body: "x",
            link: "",
          },
        ],
      },
      magicLink: {
        ...magicLinkProfile.magicLink!,
        sendMagicLink: { template: "sms.wrong" },
      },
    },
    /email template|channel/i,
  );

  const hosts = await ensureBloodHosts();
  const startupSecret = "synthetic-magic-link-startup-secret-0123456789";
  const startupDbPassword = "synthetic-magic-link-db-password";
  const startupDbUrl = `postgresql://postgres:${startupDbPassword}@127.0.0.1:1/unused`;
  const startupToml = (extra: string[]): string =>
    [
      "[server]",
      'host = "127.0.0.1"',
      "port = 0",
      'ready_host = "127.0.0.1"',
      "ready_port = 0",
      "",
      "[auth]",
      'origin_env = "BETTER_AUTH_URL"',
      'secret_env = "BETTER_AUTH_SECRET"',
      'secrets_env = "BETTER_AUTH_SECRETS"',
      'database_url_env = "DATABASE_URL"',
      'base_path = "/api/auth"',
      'schema = "public"',
      'authority = "postgres"',
      'id_generation = "text"',
      "session_expires_in = 604800",
      "max_body_bytes = 1048576",
      "max_header_bytes = 8192",
      "plugins = []",
      "",
      "[auth.features]",
      "email_and_password = true",
      "email_verification = false",
      "session_cache = false",
      ...extra,
      "",
    ].join("\n");
  const runStartup = async (
    text: string,
  ): Promise<{ exitCode: number | null; stderr: string }> => {
    const directory = await mkdtemp("/tmp/opencode/magic-link-startup-");
    try {
      const configPath = join(directory, "config.toml");
      await writeFile(configPath, text, "utf8");
      return await new Promise((resolve) => {
        const child = spawnSync(hosts.server, ["serve", configPath], {
          cwd: join(process.cwd(), ".."),
          env: {
            ...process.env,
            BETTER_AUTH_URL: "http://127.0.0.1:4317",
            BETTER_AUTH_SECRET: startupSecret,
            DATABASE_URL: startupDbUrl,
          },
          encoding: "utf8",
          timeout: 30_000,
        });
        resolve({
          exitCode: child.status,
          stderr: child.stderr ?? "",
        });
      });
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  };
  const invalidCases = [
    {
      label: "feature flag mismatch",
      text: startupToml([
        "magic_link = false",
        "",
        "[auth.magic_link]",
        "enabled = true",
      ]),
      code: "invalid_config",
    },
    {
      label: "unknown magic link key",
      text: startupToml([
        "magic_link = true",
        "",
        "[auth.magic_link]",
        'storeToken = "custom"',
      ]),
      code: "unknown_config_key",
    },
    {
      label: "invalid magic link store mode",
      text: startupToml([
        "magic_link = true",
        "",
        "[auth.magic_link]",
        'store_token = "encrypted"',
      ]),
      code: "invalid_config",
    },
    {
      label: "fixed generator missing value",
      text: startupToml([
        "magic_link = true",
        "",
        "[auth.magic_link]",
        'generate_kind = "fixed"',
      ]),
      code: "invalid_config",
    },
    {
      label: "missing send callback",
      text: startupToml([
        "magic_link = true",
        "",
        "[auth.magic_link]",
        "send_magic_link_configured = false",
      ]),
      code: "invalid_config",
    },
    {
      label: "missing template",
      text: startupToml([
        "magic_link = true",
        "",
        "[auth.magic_link]",
        "send_magic_link_configured = true",
        'send_magic_link_template = "email.magic_link"',
      ]),
      code: "invalid_config",
    },
  ];
  for (const testCase of invalidCases) {
    const result = await runStartup(testCase.text);
    expect(result.exitCode, testCase.label).not.toBe(0);
    expect(result.stderr, testCase.label).toContain(
      `bloody_auth_server: ${testCase.code}`,
    );
    expect(result.stderr, testCase.label).not.toContain(startupSecret);
    expect(result.stderr, testCase.label).not.toContain(startupDbUrl);
    expect(result.stderr, testCase.label).not.toContain(startupDbPassword);
  }
  const probeOnly = standalone.replace(
    "send_magic_link_effects = []",
    `send_magic_link_effects = ${JSON.stringify([MAGIC_LINK_EFFECT])}`,
  );
  expect(probeOnly).not.toBe(standalone);
  const probeRejected = await runStartup(probeOnly);
  expect(probeRejected.exitCode).not.toBe(0);
  expect(probeRejected.stderr).toContain("bloody_auth_server: probe_only_config");
  expect(probeRejected.stderr).not.toContain(startupSecret);
}, { timeout: 600_000 });

// ---------------------------------------------------------------------------
// Typed façades, probe isolation and registry metadata
// ---------------------------------------------------------------------------

it("magic_link typed facades and probe isolation", async () => {
  await runPair(magicLinkProfile, async (s) => {
    const origin = s.profile.origin;
    const email = uniqueEmail("facade");
    const sent = (await directOp(s.a, "magicLink.facade.send", {
      body: {
        email,
        name: "Facade User",
        callbackURL: "/welcome",
        metadata: { source: "facade" },
      },
    })) as { ok: boolean; status?: number; value?: { status?: boolean } };
    expect(sent.ok).toBe(true);
    expect(sent.value?.status).toBe(true);
    const token = latestTokenFromLink(email);

    const directSent = (await directOp(s.a, "magicLink.direct.signInMagicLink", {
      body: { email: uniqueEmail("direct-send") },
    })) as { ok: boolean; status?: number; value?: { status?: boolean } };
    expect(directSent.ok).toBe(true);
    expect(directSent.status).toBe(200);
    expect(directSent.value?.status).toBe(true);

    const jsonVerify = (await directOp(s.a, "magicLink.facade.verify", {
      body: { token },
    })) as {
      ok: boolean;
      value?: {
        redirect?: boolean;
        token?: string;
        user?: { email?: string; emailVerified?: boolean };
        session?: { token?: string };
      };
    };
    expect(jsonVerify.ok).toBe(true);
    expect(jsonVerify.value?.redirect).toBe(false);
    expect(jsonVerify.value?.token).toBeTruthy();
    expect(jsonVerify.value?.user?.email).toBe(email);
    expect(jsonVerify.value?.user?.emailVerified).toBe(true);
    expect(jsonVerify.value?.session?.token).toBe(jsonVerify.value?.token);

    // Direct redirect response envelope.
    const redirectEmail = uniqueEmail("direct-verify");
    await sendMagicLink(s.a, redirectEmail, { callbackURL: "/welcome" });
    const redirectToken = latestTokenFromLink(redirectEmail);
    const directRedirect = (await directOp(s.a, "magicLink.direct.verify", {
      body: { token: redirectToken, callbackURL: "/welcome" },
    })) as {
      ok: boolean;
      redirect?: boolean;
      status?: number;
      location?: string;
    };
    expect(directRedirect.ok).toBe(true);
    expect(directRedirect.redirect).toBe(true);
    expect(directRedirect.status).toBe(302);
    expect(directRedirect.location).toMatch(/\/welcome$/);

    // Facade redirect output.
    const facadeRedirectEmail = uniqueEmail("facade-verify-redirect");
    await sendMagicLink(s.a, facadeRedirectEmail, { callbackURL: "/welcome" });
    const facadeRedirect = (await directOp(s.a, "magicLink.facade.verify", {
      body: {
        token: latestTokenFromLink(facadeRedirectEmail),
        callbackURL: "/welcome",
      },
    })) as { ok: boolean; value?: { redirect?: boolean; url?: string } };
    expect(facadeRedirect.ok).toBe(true);
    expect(facadeRedirect.value?.redirect).toBe(true);
    expect(facadeRedirect.value?.url).toMatch(/\/welcome$/);

    // Private probe operations are never mounted on the public HTTP listener.
    for (const operation of [
      "magicLink.facade.send",
      "magicLink.facade.verify",
      "magicLink.direct.signInMagicLink",
      "magicLink.direct.verify",
    ]) {
      const response = await s.a.request(`/${operation}`, {
        method: "POST",
        credentials: "omit",
        headers: { "content-type": "application/json" },
        body: "{}",
      });
      expect(response.status).toBe(404);
    }

    // Registry inventory exposes the pinned public operations on both sides.
    for (const side of [s.a, s.b]) {
      const summary = (await directOp(side, "registry.inventory", {})) as {
        operations: Array<{
          id: string;
          method: string;
          path: string;
          visibility: string;
        }>;
      };
      const ids = summary.operations.map((op) => `${op.method} ${op.path}`);
      expect(ids).toContain("POST /sign-in/magic-link");
      expect(ids).toContain("GET /magic-link/verify");
      expect(
        summary.operations.some((op) => op.id.startsWith("magicLink.")),
      ).toBe(false);
    }
    expect(origin).toBeTruthy();
  });
}, { timeout: 600_000 });
