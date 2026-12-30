import { spawn } from "node:child_process";
import { createHmac, randomBytes } from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "bun:test";
import { renderBloodHostConfig } from "../harness/blood.js";
import { ensureBloodHosts } from "../harness/probes.js";
import { closeDatabaseFixture } from "../harness/database.js";
import {
  generateDeliveryCertificates,
  startDeliverySink,
  type DeliveryCertificates,
  type DeliverySink,
} from "../harness/delivery-sink.js";
import { runPair, scenario, type Pair, type Side } from "../harness/pair.js";
import {
  referenceProfile,
  type Profile,
} from "../harness/profile.js";
import { record, type Trace } from "../harness/trace.js";
import {
  EMAIL_LINKS_AFTER_HOOK,
  EMAIL_LINKS_BEFORE_HOOK,
  EMAIL_LINKS_CONFIRMATION_EFFECT,
  EMAIL_LINKS_CONFIRMATION_TEMPLATE,
  EMAIL_LINKS_ENV,
  EMAIL_LINKS_FAILURE_ENV,
  EMAIL_LINKS_VERIFICATION_EFFECT,
  EMAIL_LINKS_VERIFICATION_TEMPLATE,
  emailLinksErrorURLProfile,
  emailLinksFailureProfile,
  emailLinksNoDeliveryProfile,
  emailLinksProfile,
  emailLinksProductionProfile,
  emailLinksSignInProfile,
  emailLinksUpdateProfile,
} from "../profiles/email_links.js";

let mainCerts: DeliveryCertificates | null = null;
let mainSink: DeliverySink | null = null;
let mainEmailToken = "";
let failureCerts: DeliveryCertificates | null = null;
let failureSink: DeliverySink | null = null;
let failureEmailToken = "";

beforeAll(async () => {
  mainCerts = await generateDeliveryCertificates();
  mainEmailToken = randomBytes(24).toString("hex");
  mainSink = await startDeliverySink({
    certPem: mainCerts.serverCertPem,
    keyPem: mainCerts.serverKeyPem,
    tokens: { email: mainEmailToken },
  });
  process.env[EMAIL_LINKS_ENV.emailUrl] = `${mainSink.url}/email`;
  process.env[EMAIL_LINKS_ENV.emailToken] = mainEmailToken;
  process.env[EMAIL_LINKS_ENV.trustRoots] = mainCerts.caPath;

  failureCerts = await generateDeliveryCertificates();
  failureEmailToken = randomBytes(24).toString("hex");
  failureSink = await startDeliverySink({
    certPem: failureCerts.serverCertPem,
    keyPem: failureCerts.serverKeyPem,
    tokens: { email: failureEmailToken },
    behavior: "status503",
  });
  process.env[EMAIL_LINKS_FAILURE_ENV.emailUrl] = `${failureSink.url}/email`;
  process.env[EMAIL_LINKS_FAILURE_ENV.emailToken] = failureEmailToken;
  process.env[EMAIL_LINKS_FAILURE_ENV.trustRoots] = failureCerts.caPath;
});

afterAll(async () => {
  const errors: unknown[] = [];
  for (const key of [
    ...Object.values(EMAIL_LINKS_ENV),
    ...Object.values(EMAIL_LINKS_FAILURE_ENV),
  ]) {
    delete process.env[key];
  }
  for (const close of [
    () => mainSink?.close(),
    () => failureSink?.close(),
    () => mainCerts?.close(),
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

type Sent = {
  status: number;
  body: unknown;
  text: string;
  cookies: string[];
  contentType: string | null;
  location: string | null;
  response: Response;
};

async function send(
  side: Side,
  path: string,
  init: RequestInit = {},
): Promise<Sent> {
  const response = await side.request(path, {
    credentials: "omit",
    ...init,
  });
  const text = await response.text();
  let body: unknown = null;
  if (text.length > 0) {
    try {
      body = JSON.parse(text);
    } catch {
      body = text;
    }
  }
  return {
    status: response.status,
    body,
    text,
    cookies: response.headers.getSetCookie(),
    contentType: response.headers.get("content-type"),
    location: response.headers.get("location"),
    response,
  };
}

function jsonPost(
  side: Side,
  origin: string,
  path: string,
  payload: unknown,
  headers: Record<string, string> = {},
): Promise<Sent> {
  return send(side, path, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      origin,
      ...headers,
    },
    body: JSON.stringify(payload),
  });
}

function cookieHeader(sent: Sent): string {
  const latest = new Map<string, string>();
  for (const cookie of sent.cookies) {
    const pair = cookie.split(";")[0] ?? "";
    const equals = pair.indexOf("=");
    if (equals <= 0) continue;
    const name = pair.slice(0, equals);
    if (pair.slice(equals + 1).length === 0) {
      latest.delete(name);
    } else {
      latest.set(name, pair);
    }
  }
  return [...latest.values()].join("; ");
}

function cookieNames(sent: Sent): string[] {
  return sent.cookies.map((cookie) => (cookie.split(";")[0] ?? "").split("=")[0] ?? "");
}

async function signUp(
  side: Side,
  profile: Profile,
  email: string,
  name = "Email Links",
  password = "Synthetic-Pass-123",
): Promise<Sent> {
  return await jsonPost(side, profile.origin, "/sign-up/email", {
    name,
    email,
    password,
  });
}

function tokenFromLink(link: string): string {
  const token = new URL(link).searchParams.get("token");
  if (!token) throw new Error("delivery link missing token");
  return token;
}

function receiptsFor(
  recipient: string,
  template = EMAIL_LINKS_VERIFICATION_TEMPLATE,
  sink: DeliverySink | null = mainSink,
): Array<{ recipient: string; template: string; link: string; body: string }> {
  return (sink?.receipts ?? []).filter(
    (receipt) =>
      receipt.recipient === recipient && receipt.template === template,
  );
}

function clearReceipts(sink: DeliverySink | null = mainSink): void {
  sink?.clearReceipts();
}

async function directJwt(
  side: Side,
  secret: string,
  claims: Record<string, unknown>,
): Promise<string> {
  return (await side.direct("jwtSign", {
    claims: JSON.stringify(claims),
    secret,
  })) as string;
}

function manualJwt(
  header: Record<string, unknown>,
  claims: Record<string, unknown>,
  secret: string,
  algorithm = "sha256",
): string {
  const encode = (value: unknown) =>
    Buffer.from(JSON.stringify(value), "utf8").toString("base64url");
  const signingInput = `${encode(header)}.${encode(claims)}`;
  const signature = createHmac(algorithm, secret)
    .update(signingInput)
    .digest("base64url");
  return `${signingInput}.${signature}`;
}

function nowSeconds(): number {
  return Math.floor(Date.now() / 1000);
}

async function userRow(
  s: Pair,
  email: string,
): Promise<{ id: string; email: string; emailVerified: boolean } | undefined> {
  const result = await s.db.query<{
    id: string;
    email: string;
    emailVerified: boolean;
  }>(
    'SELECT "id", "email", "emailVerified" FROM "user" WHERE "email" = $1',
    [email],
  );
  return result.rows[0];
}

async function sessionRowForUser(
  s: Pair,
  userId: string,
): Promise<{ id: string; userId: string } | undefined> {
  const result = await s.db.query<{ id: string; userId: string }>(
    'SELECT "id", "userId" FROM "session" WHERE "userId" = $1 ORDER BY "createdAt" DESC LIMIT 1',
    [userId],
  );
  return result.rows[0];
}

async function setUserEmail(s: Pair, id: string, email: string): Promise<void> {
  await s.db.query('UPDATE "user" SET "email" = $1 WHERE "id" = $2', [
    email,
    id,
  ]);
}

function sideLabel(s: Pair, side: Side): "a" | "b" {
  return side === s.a ? "a" : "b";
}

function sideEmitsEffects(s: Pair, side: Side): boolean {
  const label = sideLabel(s, side);
  const kind = label === "a" ? s.pairing.a : s.pairing.b;
  return !(kind === "blood" && s.pairing.bloodMode === "standalone");
}

async function waitForTrace(
  s: Pair,
  predicate: (trace: Trace) => boolean,
  timeoutMs = 3000,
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

async function compareGet(s: Pair, path: string): Promise<Sent> {
  const a = await send(s.a, path);
  const b = await send(s.b, path);
  expect(a.status).toBe(b.status);
  expect(a.contentType).toBe(b.contentType);
  expect(a.location).toBe(b.location);
  expect(a.text).toBe(b.text);
  return a;
}

scenario("email_links", async (s) => {
  const profile = s.profile;
  const secret = profile.keys.secret;
  const suffix = randomBytes(6).toString("hex");
  const password = "Synthetic-Pass-123";
  const now = nowSeconds();

  // Private direct-only probe operations are never mounted publicly.
  for (const operation of [
    "jwtSign",
    "jwtVerify",
    "saveVerification",
    "email.direct.send",
    "email.direct.verify",
    "email.direct.change",
  ]) {
    for (const side of [s.a, s.b]) {
      const response = await send(side, `/${operation}`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: profile.origin,
        },
        body: "{}",
      });
      expect(response.status).toBe(404);
    }
  }

  // Required scenario: send verification on A, reassign the address, then
  // redeem the original link on B. The old userId binding must reject it and
  // the new owner must remain unverified.
  {
    const ownerEmail = `reassign-owner-${suffix}@example.test`;
    const movedEmail = `reassign-moved-${suffix}@example.test`;
    const ownerSignup = await signUp(s.a, profile, ownerEmail, "Owner", password);
    expect(ownerSignup.status).toBe(200);
    // sendOnSignUp=true sends verification after the sign-up transaction.
    expect(receiptsFor(ownerEmail)).toHaveLength(1);
    const owner = await userRow(s, ownerEmail);
    expect(owner).toBeDefined();
    clearReceipts();
    const sent = await jsonPost(s.a, profile.origin, "/send-verification-email", {
      email: ownerEmail,
    });
    expect(sent.status).toBe(200);
    expect(sent.body).toEqual({ status: true });
    const receipts = receiptsFor(ownerEmail);
    expect(receipts).toHaveLength(1);
    const token = tokenFromLink(receipts[0]!.link);

    await setUserEmail(s, owner!.id, movedEmail);
    const newOwnerSignup = await signUp(s.b, profile, ownerEmail, "New Owner", password);
    expect(newOwnerSignup.status).toBe(200);
    const newOwner = await userRow(s, ownerEmail);
    expect(newOwner).toBeDefined();
    expect(newOwner!.id).not.toBe(owner!.id);
    expect(newOwner!.emailVerified).toBe(false);

    expect(
      await (await s.b.get("/verify-email?token=" + token)).json(),
    ).toMatchObject({ code: "INVALID_TOKEN" });
    const after = await userRow(s, ownerEmail);
    expect(after?.emailVerified).toBe(false);
    const moved = await userRow(s, movedEmail);
    expect(moved?.emailVerified).toBe(false);

    const redirected = await s.b.get(
      `/verify-email?token=${token}&callbackURL=${encodeURIComponent("/done?x=1")}`,
    );
    expect(redirected.status).toBe(302);
    expect(redirected.headers.get("location")).toBe("/done?x=1&error=INVALID_TOKEN");
    expect(redirected.headers.get("content-type")).toBe("application/json");
    expect(await redirected.text()).toBe("");
  }

  // Normal verification across sides: hooks, replay, legacy no-userId link,
  // userId mismatch, expiry, malformed/wrong algorithm and callback checks.
  {
    const verifyEmail = `verify-${suffix}@example.test`;
    const signup = await signUp(s.b, profile, verifyEmail, "Verify User", password);
    expect(signup.status).toBe(200);
    clearReceipts();
    const anonymousSend = await jsonPost(
      s.a,
      profile.origin,
      "/send-verification-email",
      { email: verifyEmail },
    );
    expect(anonymousSend.status).toBe(200);
    const receipt = receiptsFor(verifyEmail)[0];
    expect(receipt).toBeDefined();
    const token = tokenFromLink(receipt!.link);
    const [payloadPart] = token.split(".").slice(1, 2);
    const claims = JSON.parse(
      Buffer.from(payloadPart!, "base64url").toString("utf8"),
    ) as { email: string; userId: string; iat: number; exp: number };
    expect(claims.email).toBe(verifyEmail);
    const verifyUser = await userRow(s, verifyEmail);
    expect(claims.userId).toBe(verifyUser!.id);
    expect(claims.exp - claims.iat).toBe(3600);

    const verified = await send(s.a, `/verify-email?token=${token}`);
    expect(verified.status).toBe(200);
    expect(verified.body).toEqual({ status: true, user: null });
    expect((await userRow(s, verifyEmail))?.emailVerified).toBe(true);

    if (sideEmitsEffects(s, s.a)) {
      const trace = await waitForTrace(s, (candidate) => {
        const peer = sideLabel(s, s.a);
        const before = candidate.effects.hooks.some(
          (hook) =>
            hook.peer === peer &&
            hook.name === EMAIL_LINKS_BEFORE_HOOK &&
            (hook.data as { user?: { email?: string } } | undefined)?.user
              ?.email === verifyEmail,
        );
        const after = candidate.effects.hooks.some(
          (hook) =>
            hook.peer === peer &&
            hook.name === EMAIL_LINKS_AFTER_HOOK &&
            (hook.data as { user?: { email?: string } } | undefined)?.user
              ?.email === verifyEmail,
        );
        return before && after;
      });
      const delivery = trace.effects.deliveries.find(
        (effect) =>
          effect.peer === sideLabel(s, s.a) &&
          effect.name === EMAIL_LINKS_VERIFICATION_EFFECT &&
          effect.target === verifyEmail,
      );
      expect(delivery).toBeDefined();
      expect(delivery?.url).toContain("/api/auth/verify-email?token=");
      expect(
        (delivery?.data as { token?: string; user?: { email?: string } } | undefined)
          ?.token,
      ).toBe(token);
    }

    const replay = await send(s.b, `/verify-email?token=${token}`);
    expect(replay.status).toBe(200);
    expect(replay.body).toEqual({ status: true, user: null });

    // Legacy link without userId remains accepted.
    const legacyEmail = `legacy-${suffix}@example.test`;
    expect((await signUp(s.a, profile, legacyEmail, "Legacy", password)).status).toBe(200);
    const legacyToken = await directJwt(s.a, secret, {
      email: legacyEmail,
      iat: now,
      exp: now + 3600,
    });
    const legacyVerify = await send(s.b, `/verify-email?token=${legacyToken}`);
    expect(legacyVerify.status).toBe(200);
    expect(legacyVerify.body).toEqual({ status: true, user: null });
    expect((await userRow(s, legacyEmail))?.emailVerified).toBe(true);

    // A token bound to another user cannot verify this address.
    const mismatchEmail = `mismatch-${suffix}@example.test`;
    expect((await signUp(s.a, profile, mismatchEmail, "Mismatch", password)).status).toBe(200);
    const mismatchToken = await directJwt(s.b, secret, {
      email: mismatchEmail,
      userId: "synthetic-other-user",
      iat: now,
      exp: now + 3600,
    });
    const mismatch = await send(s.a, `/verify-email?token=${mismatchToken}`);
    expect(mismatch.status).toBe(401);
    expect(mismatch.body).toMatchObject({ code: "INVALID_TOKEN" });
    expect((await userRow(s, mismatchEmail))?.emailVerified).toBe(false);

    // Expired token: JSON 401 without callbackURL, error redirect with it.
    const expiredEmail = `expired-${suffix}@example.test`;
    expect((await signUp(s.b, profile, expiredEmail, "Expired", password)).status).toBe(200);
    const expiredToken = await directJwt(s.a, secret, {
      email: expiredEmail,
      iat: now - 100,
      exp: now - 10,
    });
    const expired = await send(s.a, `/verify-email?token=${expiredToken}`);
    expect(expired.status).toBe(401);
    expect(expired.body).toEqual({ message: "Token expired", code: "TOKEN_EXPIRED" });
    const expiredRedirect = await send(
      s.b,
      `/verify-email?token=${expiredToken}&callbackURL=${encodeURIComponent("/done?x=1#frag")}`,
    );
    expect(expiredRedirect.status).toBe(302);
    expect(expiredRedirect.location).toBe("/done?x=1&error=TOKEN_EXPIRED#frag");
    expect(expiredRedirect.contentType).toBe("application/json");
    expect(expiredRedirect.text).toBe("");
    expect((await userRow(s, expiredEmail))?.emailVerified).toBe(false);

    // Malformed and wrong-algorithm tokens are invalid tokens.
    const malformed = await send(s.a, "/verify-email?token=not-a-jwt");
    expect(malformed.status).toBe(401);
    expect(malformed.body).toMatchObject({ code: "INVALID_TOKEN" });
    const wrongAlgEmail = `wrongalg-${suffix}@example.test`;
    expect((await signUp(s.a, profile, wrongAlgEmail, "Wrong Alg", password)).status).toBe(200);
    const wrongAlg = manualJwt(
      { alg: "HS384", typ: "JWT" },
      { email: wrongAlgEmail, iat: now, exp: now + 3600 },
      secret,
      "sha384",
    );
    const wrongAlgResult = await send(s.b, `/verify-email?token=${wrongAlg}`);
    expect(wrongAlgResult.status).toBe(401);
    expect(wrongAlgResult.body).toMatchObject({ code: "INVALID_TOKEN" });

    // Callback origin validation: untrusted absolute rejected, trusted
    // absolute and relative redirects accepted.
    const callbackEmail = `callback-${suffix}@example.test`;
    expect((await signUp(s.a, profile, callbackEmail, "Callback", password)).status).toBe(200);
    const callbackToken = await directJwt(s.a, secret, {
      email: callbackEmail,
      iat: now,
      exp: now + 3600,
    });
    const untrusted = await send(
      s.b,
      `/verify-email?token=${callbackToken}&callbackURL=${encodeURIComponent("https://evil.example.test/done")}`,
    );
    expect(untrusted.status).toBe(403);
    expect(untrusted.body).toMatchObject({ code: "INVALID_CALLBACK_URL" });
    expect((await userRow(s, callbackEmail))?.emailVerified).toBe(false);
    const trusted = await send(
      s.b,
      `/verify-email?token=${callbackToken}&callbackURL=${encodeURIComponent("https://trusted.example.test/done")}`,
    );
    expect(trusted.status).toBe(302);
    expect(trusted.location).toBe("https://trusted.example.test/done");
    expect(trusted.contentType).toBe("application/json");
    expect(trusted.text).toBe("");
    expect((await userRow(s, callbackEmail))?.emailVerified).toBe(true);

    // Query validation parity (no mutation).
    const missingQuery = await compareGet(s, "/verify-email");
    expect(missingQuery.status).toBe(400);
    expect(missingQuery.body).toMatchObject({ code: "VALIDATION_ERROR" });
  }

  // send-verification-email: duplicate masking, timing floor, authenticated
  // mismatch/already-verified checks and validation parity.
  {
    const unknownEmail = `unknown-${suffix}@example.test`;
    clearReceipts();
    const started = Date.now();
    const unknown = await jsonPost(
      s.a,
      profile.origin,
      "/send-verification-email",
      { email: unknownEmail },
    );
    const elapsed = Date.now() - started;
    expect(unknown.status).toBe(200);
    expect(unknown.body).toEqual({ status: true });
    expect(receiptsFor(unknownEmail)).toHaveLength(0);
    expect(elapsed).toBeGreaterThanOrEqual(400);

    const alreadyVerified = await jsonPost(
      s.b,
      profile.origin,
      "/send-verification-email",
      { email: `verify-${suffix}@example.test` },
    );
    expect(alreadyVerified.status).toBe(200);
    expect(alreadyVerified.body).toEqual({ status: true });
    expect(receiptsFor(`verify-${suffix}@example.test`)).toHaveLength(0);

    // Authenticated path uses the session email.
    const authEmail = `auth-${suffix}@example.test`;
    const authSignup = await signUp(s.a, profile, authEmail, "Auth", password);
    expect(authSignup.status).toBe(200);
    const authCookie = cookieHeader(authSignup);
    expect(authCookie.length).toBeGreaterThan(0);
    clearReceipts();
    const mismatch = await jsonPost(
      s.a,
      profile.origin,
      "/send-verification-email",
      { email: `other-${suffix}@example.test` },
      { cookie: authCookie },
    );
    expect(mismatch.status).toBe(400);
    expect(mismatch.body).toEqual({
      message: "Email mismatch",
      code: "EMAIL_MISMATCH",
    });
    const untrustedSend = await jsonPost(
      s.a,
      profile.origin,
      "/send-verification-email",
      {
        email: authEmail,
        callbackURL: "https://evil.example.test/steal",
      },
      { cookie: authCookie },
    );
    expect(untrustedSend.status).toBe(403);
    expect(untrustedSend.body).toMatchObject({ code: "INVALID_CALLBACK_URL" });
    expect(receiptsFor(authEmail)).toHaveLength(0);
    const authSend = await jsonPost(
      s.a,
      profile.origin,
      "/send-verification-email",
      { email: authEmail, callbackURL: "/welcome" },
      { cookie: authCookie },
    );
    expect(authSend.status).toBe(200);
    const authReceipt = receiptsFor(authEmail)[0];
    expect(authReceipt).toBeDefined();
    const authToken = tokenFromLink(authReceipt!.link);
    expect(
      Buffer.from(authToken.split(".")[1]!, "base64url")
        .toString("utf8")
        .includes("/welcome"),
    ).toBe(false);
    const verified = await send(
      s.b,
      `/verify-email?token=${authToken}`,
      { headers: { cookie: authCookie } },
    );
    expect(verified.status).toBe(200);
    const freshSignIn = await jsonPost(s.a, profile.origin, "/sign-in/email", {
      email: authEmail,
      password,
    });
    expect(freshSignIn.status).toBe(200);
    const freshCookie = cookieHeader(freshSignIn);
    const again = await jsonPost(
      s.a,
      profile.origin,
      "/send-verification-email",
      { email: authEmail },
      { cookie: freshCookie },
    );
    expect(again.status).toBe(400);
    expect(again.body).toEqual({
      message: "Email is already verified",
      code: "EMAIL_ALREADY_VERIFIED",
    });

    // Invalid body validation parity on both sides (no mutation).
    const invalidA = await jsonPost(s.a, profile.origin, "/send-verification-email", {
      email: "not-an-email",
    });
    const invalidB = await jsonPost(s.b, profile.origin, "/send-verification-email", {
      email: "not-an-email",
    });
    expect(invalidA.status).toBe(invalidB.status);
    expect(invalidA.body).toEqual(invalidB.body);
    expect(invalidA.status).toBe(400);
    expect(invalidA.body).toMatchObject({ code: "VALIDATION_ERROR" });
  }

  // Change email: same email, existing-email masking, confirmation flow,
  // change-email-verification, legacy token and callback redirects.
  {
    const authEmail = `auth-${suffix}@example.test`;
    const authCookie = cookieHeader(
      await jsonPost(s.a, profile.origin, "/sign-in/email", {
        email: authEmail,
        password,
      }),
    );
    expect(authCookie.length).toBeGreaterThan(0);

    const same = await jsonPost(
      s.a,
      profile.origin,
      "/change-email",
      { newEmail: authEmail },
      { cookie: authCookie },
    );
    expect(same.status).toBe(400);
    expect(same.body).toEqual({ message: "Email is the same" });

    const existingEmail = `existing-${suffix}@example.test`;
    expect((await signUp(s.b, profile, existingEmail, "Existing", password)).status).toBe(200);
    clearReceipts();
    const existing = await jsonPost(
      s.a,
      profile.origin,
      "/change-email",
      { newEmail: existingEmail },
      { cookie: authCookie },
    );
    expect(existing.status).toBe(200);
    expect(existing.body).toEqual({ status: true });
    expect(receiptsFor(authEmail)).toHaveLength(0);
    expect(receiptsFor(existingEmail, EMAIL_LINKS_CONFIRMATION_TEMPLATE)).toHaveLength(0);
    expect((await userRow(s, authEmail))?.id).toBeDefined();
    expect((await userRow(s, existingEmail))?.id).toBeDefined();

    const untrustedChange = await jsonPost(
      s.a,
      profile.origin,
      "/change-email",
      {
        newEmail: `evil-callback-${suffix}@example.test`,
        callbackURL: "https://evil.example.test/steal",
      },
      { cookie: authCookie },
    );
    expect(untrustedChange.status).toBe(403);
    expect(untrustedChange.body).toMatchObject({ code: "INVALID_CALLBACK_URL" });
    expect(await userRow(s, authEmail)).toBeDefined();

    // Verified user: confirmation email -> verification email -> email update.
    const confirmedEmail = `confirmed-${suffix}@example.test`;
    clearReceipts();
    const change = await jsonPost(
      s.a,
      profile.origin,
      "/change-email",
      {
        newEmail: confirmedEmail,
        callbackURL: "https://trusted.example.test/changed",
      },
      { cookie: authCookie },
    );
    expect(change.status).toBe(200);
    expect(change.body).toEqual({ status: true });
    const confirmationReceipt = receiptsFor(
      authEmail,
      EMAIL_LINKS_CONFIRMATION_TEMPLATE,
    )[0];
    expect(confirmationReceipt).toBeDefined();
    const confirmationToken = tokenFromLink(confirmationReceipt!.link);
    expect(new URL(confirmationReceipt!.link).searchParams.get("email")).toBe(
      confirmedEmail,
    );
    const confirmationClaims = JSON.parse(
      Buffer.from(confirmationToken.split(".")[1]!, "base64url").toString("utf8"),
    ) as Record<string, unknown>;
    expect(confirmationClaims).toMatchObject({
      email: authEmail,
      updateTo: confirmedEmail,
      requestType: "change-email-confirmation",
      userId: (await userRow(s, authEmail))!.id,
    });

    const confirmation = await send(
      s.b,
      `/verify-email?token=${confirmationToken}&callbackURL=${encodeURIComponent("https://trusted.example.test/changed")}`,
      { headers: { cookie: authCookie } },
    );
    expect(confirmation.status).toBe(302);
    expect(confirmation.location).toBe("https://trusted.example.test/changed");
    expect(confirmation.contentType).toBe("application/json");
    expect(confirmation.text).toBe("");
    const verificationReceipt = receiptsFor(confirmedEmail)[0];
    expect(verificationReceipt).toBeDefined();
    const verificationToken = tokenFromLink(verificationReceipt!.link);
    const verificationClaims = JSON.parse(
      Buffer.from(verificationToken.split(".")[1]!, "base64url").toString("utf8"),
    ) as Record<string, unknown>;
    expect(verificationClaims).toMatchObject({
      email: authEmail,
      updateTo: confirmedEmail,
      requestType: "change-email-verification",
      userId: (await userRow(s, authEmail))!.id,
    });

    const verifiedChange = await send(
      s.a,
      `/verify-email?token=${verificationToken}`,
      { headers: { cookie: authCookie } },
    );
    expect(verifiedChange.status).toBe(200);
    expect(verifiedChange.body).toMatchObject({
      status: true,
      user: { email: confirmedEmail, emailVerified: true },
    });
    expect((await userRow(s, confirmedEmail))?.emailVerified).toBe(true);
    expect(await userRow(s, authEmail)).toBeUndefined();
    expect(cookieNames(verifiedChange).some((name) => name.includes("session_token"))).toBe(true);
    expect(cookieNames(verifiedChange).some((name) => name.includes("session_data"))).toBe(true);
    const refreshedCookie = cookieHeader(verifiedChange);
    expect(refreshedCookie.length).toBeGreaterThan(0);
    const refreshedSession = await send(s.b, "/get-session", {
      headers: { cookie: refreshedCookie },
    });
    expect(refreshedSession.status).toBe(200);
    expect(refreshedSession.body).toMatchObject({
      user: { email: confirmedEmail, emailVerified: true },
    });
    if (sideEmitsEffects(s, s.a)) {
      const trace = await waitForTrace(s, (candidate) =>
        candidate.effects.hooks.some(
          (hook) =>
            hook.peer === sideLabel(s, s.a) &&
            hook.name === EMAIL_LINKS_AFTER_HOOK &&
            (hook.data as { user?: { email?: string } } | undefined)?.user
              ?.email === confirmedEmail,
        ),
      );
      expect(
        trace.effects.deliveries.some(
          (effect) =>
            effect.peer === sideLabel(s, s.a) &&
            effect.name === EMAIL_LINKS_CONFIRMATION_EFFECT &&
            effect.target === authEmail,
        ),
      ).toBe(true);
    }

    // Confirmation without callbackURL returns {status:true} after sending the
    // second-stage verification email.
    const secondEmail = `confirmed-again-${suffix}@example.test`;
    clearReceipts();
    const secondChange = await jsonPost(
      s.a,
      profile.origin,
      "/change-email",
      { newEmail: secondEmail },
      { cookie: refreshedCookie },
    );
    expect(secondChange.status).toBe(200);
    expect(secondChange.body).toEqual({ status: true });
    const secondConfirmation = receiptsFor(
      confirmedEmail,
      EMAIL_LINKS_CONFIRMATION_TEMPLATE,
    )[0];
    expect(secondConfirmation).toBeDefined();
    const secondConfirmationToken = tokenFromLink(secondConfirmation!.link);
    const secondConfirmationResult = await send(
      s.b,
      `/verify-email?token=${secondConfirmationToken}`,
      { headers: { cookie: refreshedCookie } },
    );
    expect(secondConfirmationResult.status).toBe(200);
    expect(secondConfirmationResult.body).toEqual({ status: true });
    const secondVerification = receiptsFor(secondEmail)[0];
    expect(secondVerification).toBeDefined();
    const secondVerificationToken = tokenFromLink(secondVerification!.link);
    const secondVerified = await send(
      s.a,
      `/verify-email?token=${secondVerificationToken}`,
      { headers: { cookie: refreshedCookie } },
    );
    expect(secondVerified.status).toBe(200);
    expect(secondVerified.body).toMatchObject({
      status: true,
      user: { email: secondEmail, emailVerified: true },
    });

    // Unverified user: change-email-verification preserves emailVerified false
    // and does not call the after hook.
    const unverifiedEmail = `unverified-change-${suffix}@example.test`;
    const unverifiedNewEmail = `unverified-new-${suffix}@example.test`;
    const unverifiedSignup = await signUp(s.a, profile, unverifiedEmail, "Unverified", password);
    expect(unverifiedSignup.status).toBe(200);
    const unverifiedCookie = cookieHeader(unverifiedSignup);
    clearReceipts();
    const unverifiedChange = await jsonPost(
      s.b,
      profile.origin,
      "/change-email",
      { newEmail: unverifiedNewEmail },
      { cookie: unverifiedCookie },
    );
    expect(unverifiedChange.status).toBe(200);
    expect(unverifiedChange.body).toEqual({ status: true });
    const unverifiedReceipt = receiptsFor(unverifiedNewEmail)[0];
    expect(unverifiedReceipt).toBeDefined();
    const unverifiedToken = tokenFromLink(unverifiedReceipt!.link);
    const unverifiedVerify = await send(
      s.a,
      `/verify-email?token=${unverifiedToken}`,
      { headers: { cookie: unverifiedCookie } },
    );
    expect(unverifiedVerify.status).toBe(200);
    expect(unverifiedVerify.body).toMatchObject({
      status: true,
      user: { email: unverifiedNewEmail, emailVerified: false },
    });
    expect((await userRow(s, unverifiedNewEmail))?.emailVerified).toBe(false);
    if (sideEmitsEffects(s, s.a)) {
      await new Promise((resolve) => setTimeout(resolve, 100));
      const trace = await record(s);
      expect(
        trace.effects.hooks.some(
          (hook) =>
            hook.peer === sideLabel(s, s.a) &&
            hook.name === EMAIL_LINKS_AFTER_HOOK &&
            (hook.data as { user?: { email?: string } } | undefined)?.user
              ?.email === unverifiedNewEmail,
        ),
      ).toBe(false);
    }

    // Legacy updateTo token without requestType updates immediately, clears
    // verification, sends a new verification token and refreshes the session.
    const legacyOldEmail = `legacy-old-${suffix}@example.test`;
    const legacyNewEmail = `legacy-new-${suffix}@example.test`;
    const legacySignup = await signUp(s.b, profile, legacyOldEmail, "Legacy Change", password);
    expect(legacySignup.status).toBe(200);
    const legacyCookie = cookieHeader(legacySignup);
    const legacyUser = await userRow(s, legacyOldEmail);
    const legacyToken = await directJwt(s.a, secret, {
      email: legacyOldEmail,
      updateTo: legacyNewEmail,
      userId: legacyUser!.id,
      iat: now,
      exp: now + 3600,
    });
    clearReceipts();
    const legacyResult = await send(
      s.a,
      `/verify-email?token=${legacyToken}`,
      { headers: { cookie: legacyCookie } },
    );
    expect(legacyResult.status).toBe(200);
    expect(legacyResult.body).toMatchObject({
      status: true,
      user: { email: legacyNewEmail, emailVerified: false },
    });
    expect((await userRow(s, legacyNewEmail))?.emailVerified).toBe(false);
    expect(receiptsFor(legacyNewEmail)).toHaveLength(1);
    expect(cookieNames(legacyResult).some((name) => name.includes("session_token"))).toBe(true);

    // updateTo links without a bound userId or with a missing/mismatched user
    // are rejected.
    const unboundToken = await directJwt(s.b, secret, {
      email: legacyNewEmail,
      updateTo: `unbound-${suffix}@example.test`,
      iat: now,
      exp: now + 3600,
    });
    const unbound = await send(s.a, `/verify-email?token=${unboundToken}`);
    expect(unbound.status).toBe(401);
    expect(unbound.body).toMatchObject({ code: "INVALID_TOKEN" });
    const missingUserToken = await directJwt(s.a, secret, {
      email: legacyNewEmail,
      updateTo: `missing-${suffix}@example.test`,
      userId: "synthetic-missing-user",
      iat: now,
      exp: now + 3600,
    });
    const missingUser = await send(s.b, `/verify-email?token=${missingUserToken}`);
    expect(missingUser.status).toBe(401);
    expect(missingUser.body).toMatchObject({ code: "USER_NOT_FOUND" });
    const emailMismatchToken = await directJwt(s.a, secret, {
      email: `wrong-owner-${suffix}@example.test`,
      updateTo: `mismatch-target-${suffix}@example.test`,
      userId: legacyUser!.id,
      iat: now,
      exp: now + 3600,
    });
    const emailMismatch = await send(s.b, `/verify-email?token=${emailMismatchToken}`);
    expect(emailMismatch.status).toBe(401);
    expect(emailMismatch.body).toMatchObject({ code: "INVALID_TOKEN" });

    // A different existing session cannot redeem an updateTo link.
    const otherEmail = `other-session-${suffix}@example.test`;
    const otherSignup = await signUp(s.b, profile, otherEmail, "Other Session", password);
    expect(otherSignup.status).toBe(200);
    const otherCookie = cookieHeader(otherSignup);
    const sessionMismatchToken = await directJwt(s.a, secret, {
      email: legacyNewEmail,
      updateTo: `session-target-${suffix}@example.test`,
      userId: legacyUser!.id,
      iat: now,
      exp: now + 3600,
    });
    const sessionMismatch = await send(
      s.a,
      `/verify-email?token=${sessionMismatchToken}`,
      { headers: { cookie: otherCookie } },
    );
    expect(sessionMismatch.status).toBe(401);
    expect(sessionMismatch.body).toMatchObject({ code: "INVALID_USER" });
  }

  // Direct invoke / typed facade parity: send success, verify success and
  // redirect, untrusted callbackURL direct vs HTTP, message-only errors and
  // Stored session policy (revoked/stale-cache sessions cannot change email).
  {
    const directA = `direct-a-${suffix}@example.test`;
    const directB = `direct-b-${suffix}@example.test`;
    const directANew = `direct-a-new-${suffix}@example.test`;
    const directBNew = `direct-b-new-${suffix}@example.test`;
    expect((await signUp(s.a, profile, directA, "Direct A", password)).status).toBe(200);
    expect((await signUp(s.b, profile, directB, "Direct B", password)).status).toBe(200);
    clearReceipts();
    const directSendA = await s.a.direct("email.direct.send", { email: directA });
    expect(directSendA).toEqual({ ok: true, value: { status: true } });
    const directSendB = await s.b.direct("email.direct.send", { email: directB });
    expect(directSendB).toEqual({ ok: true, value: { status: true } });
    const directTokenA = tokenFromLink(receiptsFor(directA)[0]!.link);
    const directTokenB = tokenFromLink(receiptsFor(directB)[0]!.link);
    const directVerifyA = await s.b.direct("email.direct.verify", {
      token: directTokenA,
    });
    expect(directVerifyA).toEqual({
      ok: true,
      value: { status: true, user: null },
    });
    const directVerifyB = await s.a.direct("email.direct.verify", {
      token: directTokenB,
      callbackURL: "https://trusted.example.test/direct",
    });
    expect(directVerifyB).toEqual({
      ok: true,
      redirect: true,
      location: "https://trusted.example.test/direct",
    });
    expect((await userRow(s, directA))?.emailVerified).toBe(true);
    expect((await userRow(s, directB))?.emailVerified).toBe(true);

    const directUntrustedA = await s.a.direct("email.direct.verify", {
      token: "invalid-token",
      callbackURL: "https://evil.example.test/direct",
    });
    const directUntrustedB = await s.b.direct("email.direct.verify", {
      token: "invalid-token",
      callbackURL: "https://evil.example.test/direct",
    });
    expect(directUntrustedA).toEqual({
      ok: true,
      redirect: true,
      location: "https://evil.example.test/direct?error=INVALID_TOKEN",
    });
    expect(directUntrustedB).toEqual(directUntrustedA);
    const httpUntrusted = await compareGet(
      s,
      `/verify-email?token=invalid-token&callbackURL=${encodeURIComponent("https://evil.example.test/direct")}`,
    );
    expect(httpUntrusted.status).toBe(403);
    expect(httpUntrusted.body).toMatchObject({ code: "INVALID_CALLBACK_URL" });

    const directASignIn = await jsonPost(s.a, profile.origin, "/sign-in/email", {
      email: directA,
      password,
    });
    expect(directASignIn.status).toBe(200);
    const directACookie = cookieHeader(directASignIn);
    const directAUser = await userRow(s, directA);
    const directASession = await sessionRowForUser(s, directAUser!.id);
    expect(directASession).toBeDefined();
    const sameDirectA = await s.a.direct("email.direct.change", {
      newEmail: directA,
      cookie: directACookie,
      userId: directAUser!.id,
      sessionId: directASession!.id,
    });
    const sameDirectB = await s.b.direct("email.direct.change", {
      newEmail: directA,
      cookie: directACookie,
      userId: directAUser!.id,
      sessionId: directASession!.id,
    });
    expect(sameDirectA).toEqual({
      ok: false,
      status: 400,
      code: "",
      message: "Email is the same",
    });
    expect(sameDirectB).toEqual(sameDirectA);

    const directBSignIn = await jsonPost(s.a, profile.origin, "/sign-in/email", {
      email: directB,
      password,
    });
    expect(directBSignIn.status).toBe(200);
    const directBCookie = cookieHeader(directBSignIn);
    const directBUser = await userRow(s, directB);
    const directBSession = await sessionRowForUser(s, directBUser!.id);
    expect(directBSession).toBeDefined();
    const changeDirectA = await s.a.direct("email.direct.change", {
      newEmail: directBNew,
      callbackURL: "https://evil.example.test/change",
      cookie: directBCookie,
      userId: directBUser!.id,
      sessionId: directBSession!.id,
    });
    const changeDirectB = await s.b.direct("email.direct.change", {
      newEmail: directBNew,
      callbackURL: "https://evil.example.test/change",
      cookie: directBCookie,
      userId: directBUser!.id,
      sessionId: directBSession!.id,
    });
    expect(changeDirectA).toEqual({ ok: true, value: { status: true } });
    expect(changeDirectB).toEqual(changeDirectA);

    // Revoked session cannot invoke Stored change-email.
    await s.db.query('DELETE FROM "session" WHERE "id" = $1', [directBSession!.id]);
    const revokedDirectA = await s.a.direct("email.direct.change", {
      newEmail: directANew,
      cookie: directBCookie,
      userId: directBUser!.id,
      sessionId: directBSession!.id,
    });
    const revokedDirectB = await s.b.direct("email.direct.change", {
      newEmail: directANew,
      cookie: directBCookie,
      userId: directBUser!.id,
      sessionId: directBSession!.id,
    });
    expect(revokedDirectA).toEqual({
      ok: false,
      status: 401,
      code: "UNAUTHORIZED",
      message: "Unauthorized",
    });
    expect(revokedDirectB).toEqual(revokedDirectA);

    // A stale cookie cache without a live session token cannot authorize.
    const staleCacheDirectA = await s.a.direct("email.direct.change", {
      newEmail: directANew,
      cookie: "better-auth.session_data=stale-cache-value",
    });
    const staleCacheDirectB = await s.b.direct("email.direct.change", {
      newEmail: directANew,
      cookie: "better-auth.session_data=stale-cache-value",
    });
    expect(staleCacheDirectA).toEqual({
      ok: false,
      status: 401,
      code: "UNAUTHORIZED",
      message: "Unauthorized",
    });
    expect(staleCacheDirectB).toEqual(staleCacheDirectA);
  }

  // Error page: default HTML, escaping, invalid codes and descriptions match
  // byte-for-byte across both peers.
  {
    const defaultPage = await compareGet(s, "/error");
    expect(defaultPage.status).toBe(200);
    expect(defaultPage.contentType).toBe("text/html");
    expect(defaultPage.text).toContain("<!DOCTYPE html>");
    expect(defaultPage.text).toContain("ERROR");
    expect(defaultPage.text).toContain("UNKNOWN");

    const escaped = await compareGet(
      s,
      `/error?error=${encodeURIComponent("bad!code")}&error_description=${encodeURIComponent(
        `<script>alert("x") & 'y' &amp; &#39; &unknown;</script>`,
      )}`,
    );
    expect(escaped.status).toBe(200);
    expect(escaped.text).toContain("UNKNOWN");
    expect(escaped.text).not.toContain("<script>");
    expect(escaped.text).toContain(
      "&lt;script&gt;alert(&quot;x&quot;) &amp; &#39;y&#39; &amp; &#39; &amp;unknown;&lt;/script&gt;",
    );

    const valid = await compareGet(
      s,
      `/error?error=${encodeURIComponent("INVALID_TOKEN")}`,
    );
    expect(valid.status).toBe(200);
    expect(valid.text).toContain("INVALID_TOKEN");
    expect(valid.text).toContain(
      "https://better-auth.com/docs/reference/errors/INVALID_TOKEN",
    );

    const quoteCode = await compareGet(
      s,
      `/error?error=${encodeURIComponent("abc'")}`,
    );
    expect(quoteCode.status).toBe(200);
    expect(quoteCode.text).toContain("abc&#39;");
  }

  // Due-session middleware refresh on Stored change-email and optional-session
  // send-verification-email routes: both refresh the DB expiry and emit
  // replacement session_token + session_data cookies.
  {
    const dueSessionToken = (cookie: string): string => {
      const pair = cookie
        .split(";")
        .map((part) => part.trim())
        .find((part) => part.startsWith("better-auth.session_token="));
      expect(pair).toBeDefined();
      return pair!.split("=")[1]!.split(".")[0]!;
    };
    const sessionExpiry = async (token: string): Promise<number> => {
      const row = await s.db.query<{ expiresAt: string }>(
        'SELECT "expiresAt"::text AS "expiresAt" FROM "session" WHERE "token" = $1',
        [token],
      );
      return new Date(row.rows[0]!.expiresAt).getTime();
    };
    const dueAt = () => new Date(Date.now() + 86_400_000).toISOString();

    const changeEmail = `due-change-${suffix}@example.test`;
    const changeSignup = await signUp(s.a, profile, changeEmail);
    expect(changeSignup.status).toBe(200);
    let changeCookie = cookieHeader(changeSignup);
    const changeToken = dueSessionToken(changeCookie);
    await s.db.query(
      'UPDATE "session" SET "expiresAt" = $2 WHERE "token" = $1',
      [changeToken, dueAt()],
    );
    const changed = await jsonPost(
      s.a,
      profile.origin,
      "/change-email",
      { newEmail: `due-change-new-${suffix}@example.test` },
      { cookie: changeCookie },
    );
    expect(changed.status, changed.text).toBe(200);
    expect(cookieNames(changed).some((name) => name.includes("session_token"))).toBe(true);
    expect(cookieNames(changed).some((name) => name.includes("session_data"))).toBe(true);
    expect(await sessionExpiry(changeToken)).toBeGreaterThan(Date.now() + 6 * 86_400_000);
    changeCookie = cookieHeader({
      ...changed,
      cookies: [...changed.cookies],
    });
    expect(changeCookie.length).toBeGreaterThan(0);

    const optionalEmail = `due-optional-${suffix}@example.test`;
    const optionalSignup = await signUp(s.a, profile, optionalEmail);
    expect(optionalSignup.status).toBe(200);
    // Strip the cookie cache so upstream's getSessionFromCtx (which trusts a
    // valid session_data cache) also performs the DB read and refreshes; Blood
    // forces disableCookieCache=true regardless (documented stricter authority).
    const optionalCookie = cookieHeader({
      ...optionalSignup,
      cookies: optionalSignup.cookies.filter(
        (cookie) => !cookie.startsWith("better-auth.session_data="),
      ),
    });
    const optionalToken = dueSessionToken(optionalCookie);
    await s.db.query(
      'UPDATE "session" SET "expiresAt" = $2 WHERE "token" = $1',
      [optionalToken, dueAt()],
    );
    const sent = await jsonPost(
      s.a,
      profile.origin,
      "/send-verification-email",
      { email: optionalEmail },
      { cookie: optionalCookie },
    );
    expect(sent.status, sent.text).toBe(200);
    expect(cookieNames(sent).some((name) => name.includes("session_token"))).toBe(true);
    expect(cookieNames(sent).some((name) => name.includes("session_data"))).toBe(true);
    expect(await sessionExpiry(optionalToken)).toBeGreaterThan(Date.now() + 6 * 86_400_000);
  }

});

describe("email_links variants", () => {
  it("update-without-verification, legacy change and customized error page", async () => {
    await runPair(emailLinksUpdateProfile, async (s) => {
      const suffix = randomBytes(6).toString("hex");
      const password = "Synthetic-Pass-123";
      const email = `update-${suffix}@example.test`;
      const nextEmail = `update-next-${suffix}@example.test`;
      const signup = await signUp(s.a, s.profile, email, "Update User", password);
      expect(signup.status).toBe(200);
      const cookie = cookieHeader(signup);
      expect(cookie.length).toBeGreaterThan(0);
      expect((await userRow(s, email))?.emailVerified).toBe(false);
      clearReceipts();
      const changed = await jsonPost(
        s.a,
        s.profile.origin,
        "/change-email",
        { newEmail: nextEmail },
        { cookie },
      );
      expect(changed.status).toBe(200);
      expect(changed.body).toEqual({ status: true });
      expect((await userRow(s, nextEmail))?.emailVerified).toBe(false);
      expect(await userRow(s, email)).toBeUndefined();
      expect(cookieNames(changed).some((name) => name.includes("session_token"))).toBe(true);
      expect(cookieNames(changed).some((name) => name.includes("session_data"))).toBe(true);
      const changedCookie = cookieHeader(changed);
      const updatedSession = await send(s.a, "/get-session", {
        headers: { cookie: changedCookie },
      });
      expect(updatedSession.status).toBe(200);
      expect(updatedSession.body).toMatchObject({
        user: { email: nextEmail, emailVerified: false },
      });
      const receipt = receiptsFor(nextEmail)[0];
      expect(receipt).toBeDefined();
      const token = tokenFromLink(receipt!.link);
      const claims = JSON.parse(
        Buffer.from(token.split(".")[1]!, "base64url").toString("utf8"),
      ) as { exp: number; iat: number };
      expect(claims.exp - claims.iat).toBe(1800);
      const verified = await send(s.b, `/verify-email?token=${token}`, {
        headers: { cookie: changedCookie },
      });
      expect(verified.status).toBe(200);
      expect(verified.body).toEqual({ status: true, user: null });
      expect((await userRow(s, nextEmail))?.emailVerified).toBe(true);
      expect(cookieNames(verified).some((name) => name.includes("session_token"))).toBe(true);
      const verifiedCookie = cookieHeader(verified);
      const verifiedSession = await send(s.a, "/get-session", {
        headers: { cookie: verifiedCookie },
      });
      expect(verifiedSession.status).toBe(200);
      expect(verifiedSession.body).toMatchObject({
        user: { email: nextEmail, emailVerified: true },
      });

      const page = await compareGet(
        s,
        `/error?error=${encodeURIComponent("CUSTOM_CODE")}&error_description=${encodeURIComponent(
          `custom <tag> & "quote"`,
        )}`,
      );
      expect(page.status).toBe(200);
      expect(page.text).toContain("#101820");
      expect(page.text).toContain("#ffeedd");
      expect(page.text).toContain("Georgia, serif");
      expect(page.text).toContain("Menlo, monospace");
      expect(page.text).toContain("4px");
      expect(page.text).toContain("2.5rem");
      expect(page.text).not.toContain("<!-- Corner decorations -->");
      expect(page.text).not.toContain("linear-gradient(to right");
      expect(page.text).toContain("custom &lt;tag&gt; &amp; &quot;quote&quot;");
    });
  }, { timeout: 600_000 });

  it("sign-in verification send, gate and auto sign-in", async () => {
    await runPair(emailLinksSignInProfile, async (s) => {
      const suffix = randomBytes(6).toString("hex");
      const password = "Synthetic-Pass-123";
      const email = `signin-${suffix}@example.test`;
      const signup = await signUp(s.a, s.profile, email, "Sign In User", password);
      expect(signup.status).toBe(200);
      expect(signup.cookies).toEqual([]);
      // sendOnSignUp is unset, so it follows requireEmailVerification=true.
      expect(receiptsFor(email)).toHaveLength(1);
      clearReceipts();
      const blocked = await jsonPost(s.a, s.profile.origin, "/sign-in/email", {
        email,
        password,
      });
      expect(blocked.status).toBe(403);
      expect(blocked.body).toEqual({
        message: "Email not verified",
        code: "EMAIL_NOT_VERIFIED",
      });
      expect(blocked.cookies).toEqual([]);
      const receipt = receiptsFor(email)[0];
      expect(receipt).toBeDefined();
      const token = tokenFromLink(receipt!.link);
      const claims = JSON.parse(
        Buffer.from(token.split(".")[1]!, "base64url").toString("utf8"),
      ) as { exp: number; iat: number };
      expect(claims.exp - claims.iat).toBe(120);
      const verified = await send(s.b, `/verify-email?token=${token}`);
      expect(verified.status).toBe(200);
      expect(verified.body).toEqual({ status: true, user: null });
      const sessionCookie = cookieHeader(verified);
      expect(sessionCookie.length).toBeGreaterThan(0);
      const session = await send(s.a, "/get-session", {
        headers: { cookie: sessionCookie },
      });
      expect(session.status).toBe(200);
      expect(session.body).toMatchObject({
        user: { email, emailVerified: true },
      });
    });
  }, { timeout: 600_000 });

  it("errorURL redirect, disabled change-email and missing delivery callback", async () => {
    await runPair(emailLinksErrorURLProfile, async (s) => {
      const suffix = randomBytes(6).toString("hex");
      const password = "Synthetic-Pass-123";
      const redirected = await compareGet(
        s,
        `/error?error=${encodeURIComponent("INVALID_TOKEN")}&error_description=${encodeURIComponent(
          "raw description & more",
        )}`,
      );
      expect(redirected.status).toBe(302);
      expect(redirected.location).toBe(
        "https://trusted.example.test/error-page?existing=1&error=INVALID_TOKEN&error_description=raw+description+%26+more#frag",
      );
      expect(redirected.contentType).toBeNull();
      expect(redirected.text).toBe("");

      const email = `disabled-${suffix}@example.test`;
      const signup = await signUp(s.a, s.profile, email, "Disabled", password);
      expect(signup.status).toBe(200);
      const cookie = cookieHeader(signup);
      clearReceipts();
      const missing = await jsonPost(
        s.a,
        s.profile.origin,
        "/send-verification-email",
        { email },
      );
      expect(missing.status).toBe(400);
      expect(missing.body).toEqual({
        message: "Verification email isn't enabled",
        code: "VERIFICATION_EMAIL_NOT_ENABLED",
      });
      expect(receiptsFor(email)).toHaveLength(0);
      const disabled = await jsonPost(
        s.b,
        s.profile.origin,
        "/change-email",
        { newEmail: `disabled-next-${suffix}@example.test` },
        { cookie },
      );
      expect(disabled.status).toBe(400);
      expect(disabled.body).toEqual({
        message: "Change email is disabled",
        code: "CHANGE_EMAIL_DISABLED",
      });
    });
  }, { timeout: 600_000 });

  it("matches emailVerification options without a send callback or delivery", async () => {
    await runPair(emailLinksNoDeliveryProfile, async (s) => {
      const suffix = randomBytes(6).toString("hex");
      const password = "Synthetic-Pass-123";
      const email = `no-delivery-${suffix}@example.test`;
      const nextEmail = `no-delivery-next-${suffix}@example.test`;
      clearReceipts();
      const signup = await signUp(s.a, s.profile, email, "No Delivery", password);
      expect(signup.status).toBe(200);
      expect(signup.cookies).toEqual([]);
      expect(receiptsFor(email)).toHaveLength(0);
      const blocked = await jsonPost(s.a, s.profile.origin, "/sign-in/email", {
        email,
        password,
      });
      expect(blocked.status).toBe(403);
      expect(blocked.body).toEqual({
        message: "Email not verified",
        code: "EMAIL_NOT_VERIFIED",
      });
      expect(blocked.cookies).toEqual([]);
      expect(receiptsFor(email)).toHaveLength(0);
      const sendResult = await jsonPost(
        s.a,
        s.profile.origin,
        "/send-verification-email",
        { email },
      );
      expect(sendResult.status).toBe(400);
      expect(sendResult.body).toEqual({
        message: "Verification email isn't enabled",
        code: "VERIFICATION_EMAIL_NOT_ENABLED",
      });
      const now = nowSeconds();
      const token = await directJwt(s.a, s.profile.keys.secret, {
        email,
        iat: now,
        exp: now + 3600,
      });
      const verified = await send(s.b, `/verify-email?token=${token}`);
      expect(verified.status).toBe(200);
      expect(verified.body).toEqual({ status: true, user: null });
      expect((await userRow(s, email))?.emailVerified).toBe(true);
      const signedIn = await jsonPost(s.a, s.profile.origin, "/sign-in/email", {
        email,
        password,
      });
      expect(signedIn.status).toBe(200);
      const cookie = cookieHeader(signedIn);
      expect(cookie.length).toBeGreaterThan(0);
      const change = await jsonPost(
        s.b,
        s.profile.origin,
        "/change-email",
        { newEmail: nextEmail },
        { cookie },
      );
      expect(change.status).toBe(400);
      expect(change.body).toEqual({ message: "Verification email isn't enabled" });
      expect(await userRow(s, email)).toBeDefined();
      expect(await userRow(s, nextEmail)).toBeUndefined();
      const verifiedUser = await userRow(s, email);
      const session = await sessionRowForUser(s, verifiedUser!.id);
      expect(session).toBeDefined();
      const directChangeA = await s.a.direct("email.direct.change", {
        newEmail: nextEmail,
        cookie,
        userId: verifiedUser!.id,
        sessionId: session!.id,
      });
      const directChangeB = await s.b.direct("email.direct.change", {
        newEmail: nextEmail,
        cookie,
        userId: verifiedUser!.id,
        sessionId: session!.id,
      });
      expect(directChangeA).toEqual({
        ok: false,
        status: 400,
        code: "",
        message: "Verification email isn't enabled",
      });
      expect(directChangeB).toEqual(directChangeA);
    });
  }, { timeout: 600_000 });

  it("production mode redirects the default error page", async () => {
    await runPair(emailLinksProductionProfile, async (s) => {
      const redirected = await compareGet(
        s,
        `/error?error=${encodeURIComponent("TOKEN_EXPIRED")}&error_description=${encodeURIComponent(
          "expired & raw",
        )}`,
      );
      expect(redirected.status).toBe(302);
      expect(redirected.location).toBe(
        "/?error=TOKEN_EXPIRED&error_description=expired+%26+raw",
      );
      expect(redirected.contentType).toBeNull();
      expect(redirected.text).toBe("");
      const defaultCode = await compareGet(s, "/error");
      expect(defaultCode.status).toBe(302);
      expect(defaultCode.location).toBe("/?error=UNKNOWN");
    });
  }, { timeout: 600_000 });

  it("delivery failures propagate on send and are swallowed in background sends", async () => {
    await runPair(emailLinksFailureProfile, async (s) => {
      const suffix = randomBytes(6).toString("hex");
      const password = "Synthetic-Pass-123";
      const email = `failure-${suffix}@example.test`;
      failureSink?.clearCounters();
      const signup = await signUp(s.a, s.profile, email, "Failure", password);
      expect(signup.status).toBe(200);
      const cookie = cookieHeader(signup);
      expect(cookie.length).toBeGreaterThan(0);
      // Background sign-up verification delivery fails without failing signup.
      expect((failureSink?.attempts ?? 0)).toBeGreaterThanOrEqual(1);
      const sendResult = await jsonPost(
        s.a,
        s.profile.origin,
        "/send-verification-email",
        { email },
        { cookie },
      );
      const upstreamLike = await jsonPost(
        s.b,
        s.profile.origin,
        "/send-verification-email",
        { email },
        { cookie },
      );
      expect(sendResult.status).toBe(upstreamLike.status);
      expect(sendResult.body).toEqual(upstreamLike.body);
      expect(sendResult.status).toBe(500);
      // Background change-email verification delivery failure is swallowed.
      const change = await jsonPost(
        s.b,
        s.profile.origin,
        "/change-email",
        { newEmail: `failure-next-${suffix}@example.test` },
        { cookie },
      );
      expect(change.status).toBe(200);
      expect(change.body).toEqual({ status: true });
    });
  }, { timeout: 600_000 });
});

async function runProcess(
  binary: string,
  args: readonly string[],
  env: NodeJS.ProcessEnv,
): Promise<{ code: number | null; stdout: string; stderr: string }> {
  return await new Promise((resolve, reject) => {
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
    child.once("error", reject);
    child.once("exit", (code) => resolve({ code, stdout, stderr }));
  });
}

describe("email_links profile and host mapping", () => {
  it("maps matched options, hooks, effects and error page settings", () => {
    const reference = referenceProfile(emailLinksProfile);
    expect(reference.effects?.deliveries?.map((fixture) => fixture.delivery)).toEqual([
      "emailVerification",
      "changeEmailConfirmation",
    ]);
    const toml = renderBloodHostConfig(emailLinksProfile);
    expect(toml).toContain("[auth.email_verification]");
    expect(toml).toContain("enabled = true");
    expect(toml).toContain("expires_in = 3600");
    expect(toml).toContain("send_on_sign_up = true");
    expect(toml).toContain("send_on_sign_in = false");
    expect(toml).toContain("auto_sign_in_after_verification = false");
    expect(toml).toContain("send_verification_email = true");
    expect(toml).toContain(
      `send_verification_template = ${JSON.stringify(EMAIL_LINKS_VERIFICATION_TEMPLATE)}`,
    );
    expect(toml).toContain("[auth.change_email]");
    expect(toml).toContain("update_email_without_verification = false");
    expect(toml).toContain("send_change_email_confirmation = true");
    expect(toml).toContain(
      `confirmation_template = ${JSON.stringify(EMAIL_LINKS_CONFIRMATION_TEMPLATE)}`,
    );
    expect(toml).not.toContain(mainEmailToken);
    expect(toml).not.toContain(mainSink?.url ?? "sink.invalid");

    const updateToml = renderBloodHostConfig(emailLinksUpdateProfile);
    expect(updateToml).toContain("[auth.on_api_error]");
    expect(updateToml).toContain('background = "#101820"');
    expect(updateToml).toContain("disable_title_border = true");

    const errorToml = renderBloodHostConfig(emailLinksErrorURLProfile);
    expect(errorToml).toContain(
      'error_url = "https://trusted.example.test/error-page?existing=1#frag"',
    );
    const productionToml = renderBloodHostConfig(emailLinksProductionProfile);
    expect(productionToml).toContain("production = true");
  });

  it("maps no-callback options without delivery and respects explicit enabled:false", () => {
    const noDeliveryToml = renderBloodHostConfig(emailLinksNoDeliveryProfile);
    expect(noDeliveryToml).toContain("email_verification = true");
    expect(noDeliveryToml).toContain("send_on_sign_up = true");
    expect(noDeliveryToml).toContain("send_on_sign_in = true");
    expect(noDeliveryToml).toContain("send_verification_email = false");
    expect(noDeliveryToml).not.toContain("[auth.delivery]");

    const explicitFalse: Profile = {
      ...emailLinksNoDeliveryProfile,
      options: {
        ...emailLinksNoDeliveryProfile.options,
        emailVerification: {
          enabled: false,
          sendOnSignUp: true,
          sendOnSignIn: true,
        },
      } as Profile["options"],
    };
    const explicitToml = renderBloodHostConfig(explicitFalse);
    expect(explicitToml).toContain("email_verification = false");
    expect(explicitToml).toContain("enabled = false");
    expect(explicitToml).toContain("send_on_sign_up = true");
    expect(explicitToml).toContain("send_on_sign_in = true");
  });

  it("rejects unsupported callbacks, unknown fields and invalid mappings", () => {
    const withProfile = (patch: Record<string, unknown>): Profile =>
      ({ ...emailLinksProfile, ...patch }) as Profile;
    const options = emailLinksProfile.options as Record<string, unknown>;
    expect(() =>
      referenceProfile(
        withProfile({
          options: {
            ...options,
            emailVerification: {
              ...(options.emailVerification as Record<string, unknown>),
              sendVerificationEmail: { fixture: "unsupported" },
            },
          },
        }),
      ),
    ).toThrow(/emailVerification|callback|unsupported/i);
    expect(() =>
      referenceProfile(
        withProfile({
          options: {
            ...options,
            emailVerification: {
              ...(options.emailVerification as Record<string, unknown>),
              extra: true,
            },
          },
        }),
      ),
    ).toThrow(/emailVerification/i);
    expect(() =>
      referenceProfile(
        withProfile({
          options: {
            ...options,
            user: {
              ...(options.user as Record<string, unknown>),
              changeEmail: {
                enabled: true,
                sendChangeEmailConfirmation: { fixture: "unsupported" },
              },
            },
          },
        }),
      ),
    ).toThrow(/changeEmail|callback|unsupported/i);
    expect(() =>
      referenceProfile(
        withProfile({
          options: {
            ...options,
            onAPIError: { onError: { fixture: "unsupported" } },
          },
        }),
      ),
    ).toThrow(/onAPIError|callback|unsupported/i);
    expect(() =>
      referenceProfile(
        withProfile({
          effects: {
            hooks: [{ hook: "emailVerification.before", name: "" }],
          },
        }),
      ),
    ).toThrow(/name/i);
    expect(() =>
      renderBloodHostConfig(
        withProfile({
          options: {
            ...options,
            onAPIError: { errorURL: "not a url" },
          },
        }),
      ),
    ).toThrow(/errorURL|URL/i);
    expect(() =>
      renderBloodHostConfig(
        withProfile({
          nodeEnv: "staging",
        }),
      ),
    ).toThrow(/nodeEnv/i);
  });

  it(
    "rejects invalid email verification, change email and error page settings at startup",
    async () => {
      const hosts = await ensureBloodHosts();
      const directory = await mkdtemp("/tmp/opencode/email-links-startup-");
      const secret = randomBytes(24).toString("hex");
      const dbPassword = "synthetic-email-links-startup-password";
      const base = renderBloodHostConfig(emailLinksProfile);
      const cases = [
        {
          label: "missing-verification-template",
          toml: base.replace(
            'send_verification_template = "email.verification"',
            'send_verification_template = "missing.template"',
          ),
          code: "invalid_config",
        },
        {
          label: "missing-confirmation-template",
          toml: base.replace(
            'confirmation_template = "email.change_email_confirmation"',
            'confirmation_template = "missing.template"',
          ),
          code: "invalid_config",
        },
        {
          label: "invalid-error-url",
          toml: renderBloodHostConfig(emailLinksErrorURLProfile).replace(
            'error_url = "https://trusted.example.test/error-page?existing=1#frag"',
            'error_url = "not a url"',
          ),
          code: "invalid_config",
        },
        {
          label: "unknown-error-key",
          toml: base.replace(
            "production = false",
            "production = false\nunknown_key = true",
          ),
          code: "unknown_config_key",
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
            BETTER_AUTH_URL: "http://127.0.0.1:4317",
            BETTER_AUTH_SECRET: secret,
            DATABASE_URL: `postgresql://postgres:${dbPassword}@127.0.0.1:1/synthetic`,
          };
          delete env.BETTER_AUTH_SECRETS;
          for (const binary of [hosts.probe, hosts.server]) {
            const result = await runProcess(binary, ["serve", configPath], env);
            expect(result.code).toBe(1);
            expect(result.stderr).toContain(entry.code);
            expect(result.stderr).not.toContain(secret);
            expect(result.stderr).not.toContain(dbPassword);
            expect(result.stderr).not.toContain("not a url");
            expect(result.stderr).not.toContain("missing.template");
          }
        }
      } finally {
        await rm(directory, { recursive: true, force: true });
      }
    },
    { timeout: 120_000 },
  );
});
