import { spawnSync } from "node:child_process";
import { createHash, createHmac, randomBytes, randomInt } from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { request as httpRequest } from "node:http";
import { join } from "node:path";
import { afterAll, beforeAll, expect, it } from "bun:test";
import { renderBloodHostConfig } from "../harness/blood.js";
import { closeDatabaseFixture } from "../harness/database.js";
import {
  canFastSeedProfile,
  FAST_TEST_PASSWORD,
  seedAuthenticatedUser,
} from "../harness/fast-seed.js";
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
  CODES_ENV,
  CODES_EMAIL_TEMPLATE,
  CODES_FAIL_ENV,
  CODES_PHONE_RESET_TEMPLATE,
  CODES_PHONE_TEMPLATE,
  codesChangeEmailVerifyCurrentProfile,
  codesDisabledProfile,
  codesEmailOtpOnlyProfile,
  codesEmailOtpOptionsProfile,
  codesEmailPrefixProfile,
  codesEmailSuffixProfile,
  codesFailureProfile,
  codesFailureRequireProfile,
  codesGenerateFixedProfile,
  codesHooksProfile,
  codesLargeNumericProfile,
  codesMappedProfile,
  codesNoSendChangeProfile,
  codesNoSendProfile,
  codesOriginProfile,
  codesOverrideNoSendProfile,
  codesOverrideVerificationProfile,
  codesPhoneCallbackProfile,
  codesPhoneCustomVerifyProfile,
  codesPhoneNoSignUpProfile,
  codesPhoneOnlyProfile,
  codesPhonePrefixVerifyProfile,
  codesPhoneRequireVerificationProfile,
  codesPhoneSignUpOptionsProfile,
  codesPhoneTwoFactorAdminProfile,
  codesPhoneTwoFactorProfile,
  codesPhoneValidatorProfile,
  codesProfile,
  codesResendReuseProfile,
  codesSerialProfile,
  codesStoreCustomEncryptProfile,
  codesStoreCustomHashProfile,
  codesStoreEncryptedProfile,
  codesStoreHashedProfile,
  codesValidateProfile,
  codesUpdateHooksProfile,
  codesVetoProfile,
  codesZeroAttemptsProfile,
  codesZeroOtpLengthProfile,
} from "../profiles/codes.js";

let certs: DeliveryCertificates | null = null;
let sink: DeliverySink | null = null;
let failureCerts: DeliveryCertificates | null = null;
let failureSink: DeliverySink | null = null;
let emailToken = "";
let smsToken = "";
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
  process.env[CODES_ENV.emailUrl] = `${sink.url}/email`;
  process.env[CODES_ENV.emailToken] = emailToken;
  process.env[CODES_ENV.smsUrl] = `${sink.url}/sms`;
  process.env[CODES_ENV.smsToken] = smsToken;
  process.env[CODES_ENV.trustRoots] = certs.caPath;

  failureCerts = await generateDeliveryCertificates();
  failureEmailToken = randomBytes(24).toString("hex");
  failureSmsToken = randomBytes(24).toString("hex");
  failureSink = await startDeliverySink({
    certPem: failureCerts.serverCertPem,
    keyPem: failureCerts.serverKeyPem,
    tokens: { email: failureEmailToken, sms: failureSmsToken },
    behavior: "status503",
  });
  process.env[CODES_FAIL_ENV.emailUrl] = `${failureSink.url}/email`;
  process.env[CODES_FAIL_ENV.emailToken] = failureEmailToken;
  process.env[CODES_FAIL_ENV.smsUrl] = `${failureSink.url}/sms`;
  process.env[CODES_FAIL_ENV.smsToken] = failureSmsToken;
  process.env[CODES_FAIL_ENV.trustRoots] = failureCerts.caPath;
});

afterAll(async () => {
  const errors: unknown[] = [];
  for (const key of [
    ...Object.values(CODES_ENV),
    ...Object.values(CODES_FAIL_ENV),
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
  const digits = String(randomInt(100000000, 999999999));
  return `+1${digits}`;
}

function syntheticPassword(): string {
  return `Synthetic-Pass-${randomBytes(8).toString("hex")}`;
}

function receiptStart(): number {
  return sink?.receipts.length ?? 0;
}

async function latestEmailOtp(
  recipient: string,
  template: string,
  since: number,
): Promise<string> {
  const all = sink?.receipts ?? [];
  for (let index = all.length - 1; index >= since; index--) {
    const receipt = all[index]!;
    if (
      receipt.channel !== "email" ||
      receipt.recipient !== recipient ||
      receipt.template !== template
    ) {
      continue;
    }
    const match = /(\d{6,64})/.exec(receipt.body);
    if (match) return match[1]!;
  }
  throw new Error(`email OTP delivery receipt missing for ${recipient}`);
}

async function latestSmsOtp(
  recipient: string,
  template: string,
  since: number,
): Promise<string> {
  const all = sink?.receipts ?? [];
  for (let index = all.length - 1; index >= since; index--) {
    const receipt = all[index]!;
    if (
      receipt.channel !== "sms" ||
      receipt.recipient !== recipient ||
      receipt.template !== template
    ) {
      continue;
    }
    const match = /(\d{6,64})/.exec(receipt.body);
    if (match) return match[1]!;
  }
  throw new Error(`sms OTP delivery receipt missing for ${recipient}`);
}

async function postJson(
  side: Side,
  origin: string,
  path: string,
  body: object,
  cookie?: string,
): Promise<Response> {
  const headers: Record<string, string> = {
    "content-type": "application/json",
    origin,
  };
  if (cookie) headers.cookie = cookie;
  return await side.request(path, {
    method: "POST",
    credentials: "omit",
    headers,
    body: JSON.stringify(body),
  });
}

function setCookieValues(response: Response): Map<string, string> {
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
  return map;
}

function cookieHeaderFromValues(values: Map<string, string>): string {
  return [...values.entries()].map(([name, value]) => `${name}=${value}`).join("; ");
}

function sideEmitsEffects(s: Pair, side: Side): boolean {
  const label = side === s.a ? "a" : "b";
  const kind = label === "a" ? s.pairing.a : s.pairing.b;
  return !(kind === "blood" && s.pairing.bloodMode === "standalone");
}

function signedCookieValue(value: string, secret: string): string {
  const signature = createHmac("sha256", secret).update(value).digest("base64");
  return encodeURIComponent(`${value}.${signature}`);
}

function assertSessionOnlyWithMarker(response: Response, label: string): void {
  const entries = response.headers.getSetCookie();
  const token = entries.find((entry) =>
    entry.startsWith("better-auth.session_token="),
  );
  expect(token, `${label} session_token`).toBeDefined();
  expect(token?.toLowerCase()).not.toContain("max-age");
  const marker = entries.find((entry) =>
    entry.startsWith("better-auth.dont_remember="),
  );
  expect(marker, `${label} dont_remember marker`).toBeDefined();
  expect(marker?.toLowerCase()).not.toContain("max-age=0");
}

async function signUp(
  s: Pair,
  side: Side,
  email: string,
  password: string,
  name = "Codes User",
): Promise<Response> {
  return await postJson(side, s.profile.origin, "/sign-up/email", {
    name,
    email,
    password,
  });
}

async function signUpWithCookie(
  s: Pair,
  side: Side,
  email: string,
  password: string,
): Promise<string> {
  const opts = s.profile.options as Record<string, unknown>;
  const emailVerification = opts.emailVerification as
    | Record<string, unknown>
    | undefined;
  const emailOtp = (s.profile as Record<string, unknown>).emailOtp as
    | Record<string, unknown>
    | undefined;
  const sendsOnSignUp =
    emailOtp?.sendVerificationOnSignUp === true ||
    emailVerification?.sendOnSignUp === true;
  if (!sendsOnSignUp && canFastSeedProfile(s.profile)) {
    const seeded = await seedAuthenticatedUser(s, {
      email,
      password,
      name: "Codes User",
      emailVerified: false,
    });
    return seeded.cookie;
  }
  const response = await signUp(s, side, email, password);
  expect(response.status).toBe(200);
  return cookieHeaderFromValues(setCookieValues(response));
}

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

function base32Decode(text: string): Buffer {
  const clean = text.toUpperCase().replace(/=+$/g, "");
  let buffer = 0;
  let bits = 0;
  const out: number[] = [];
  for (const char of clean) {
    const value = BASE32_ALPHABET.indexOf(char);
    if (value < 0) throw new Error(`invalid base32 character: ${char}`);
    buffer = (buffer << 5) | value;
    bits += 5;
    while (bits >= 8) {
      bits -= 8;
      out.push((buffer >> bits) & 0xff);
    }
  }
  return Buffer.from(out);
}

function totpFromUri(uri: string, timeMs: number = Date.now()): string {
  const parsed = new URL(uri);
  const secret = parsed.searchParams.get("secret");
  if (!secret) throw new Error("totp URI missing secret");
  const digits = Number(parsed.searchParams.get("digits") ?? "6");
  const period = Number(parsed.searchParams.get("period") ?? "30");
  const key = base32Decode(secret);
  const counter = Math.floor(timeMs / 1000 / period);
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(counter));
  const digest = createHmac("sha1", key).update(msg).digest();
  const offset = digest[digest.length - 1]! & 0x0f;
  const binary =
    ((digest[offset]! & 0x7f) << 24) |
    ((digest[offset + 1]! & 0xff) << 16) |
    ((digest[offset + 2]! & 0xff) << 8) |
    (digest[offset + 3]! & 0xff);
  return String(binary % 10 ** digits).padStart(digits, "0");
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

// ---------------------------------------------------------------------------
// Required scenario: codes retain purpose
// ---------------------------------------------------------------------------

scenario("codes", async (s) => {
  const email = uniqueEmail("codes-purpose");
  const phoneNumber = uniquePhone();

  const emailBefore = receiptStart();
  const sentEmail = await s.a.post("/email-otp/send-verification-otp", {
    email,
    type: "sign-in",
  });
  expect(sentEmail.status).toBe(200);
  const otp = await latestEmailOtp(
    email,
    CODES_EMAIL_TEMPLATE,
    emailBefore,
  );

  const smsBefore = receiptStart();
  const sentSms = await s.a.post("/phone-number/send-otp", { phoneNumber });
  expect(sentSms.status).toBe(200);
  const code = await latestSmsOtp(phoneNumber, CODES_PHONE_TEMPLATE, smsBefore);

  expect((await s.b.post("/sign-in/email-otp",{email,otp})).ok).toBe(true)
  expect((await s.a.post("/sign-in/email-otp",{email,otp})).ok).toBe(false)
  expect(((await (await s.b.post("/phone-number/verify",{phoneNumber,code})).json()) as { user: { phoneNumberVerified: boolean } }).user.phoneNumberVerified).toBe(true)
});

// ---------------------------------------------------------------------------
// Wrong-purpose redemption, concurrency, expiry and resend
// ---------------------------------------------------------------------------

scenario("codes wrong purposes", async (s) => {
  const origin = s.profile.origin;
  const email = uniqueEmail("wrong-purpose");
  const password = syntheticPassword();
  const cookie = await signUpWithCookie(s, s.a, email, password);

  const signInBefore = receiptStart();
  expect(
    (await s.a.post("/email-otp/send-verification-otp", {
      email,
      type: "sign-in",
    })).status,
  ).toBe(200);
  const signInOtp = await latestEmailOtp(email, CODES_EMAIL_TEMPLATE, signInBefore);

  const wrongVerify = await s.a.post("/email-otp/verify-email", {
    email,
    otp: signInOtp,
  });
  expect(wrongVerify.status).toBe(400);
  expect((await wrongVerify.json() as any).code).toBe("INVALID_OTP");

  const wrongChange = await postJson(
    s.a,
    origin,
    "/email-otp/change-email",
    { newEmail: uniqueEmail("wrong-change"), otp: signInOtp },
    cookie,
  );
  expect(wrongChange.status).toBe(400);
  expect((await wrongChange.json() as any).code).toBe("INVALID_OTP");

  const wrongReset = await s.a.post("/email-otp/reset-password", {
    email,
    otp: signInOtp,
    password: syntheticPassword(),
  });
  expect(wrongReset.status).toBe(400);
  expect((await wrongReset.json() as any).code).toBe("INVALID_OTP");

  const verifyBefore = receiptStart();
  expect(
    (await s.a.post("/email-otp/send-verification-otp", {
      email,
      type: "email-verification",
    })).status,
  ).toBe(200);
  const verifyOtp = await latestEmailOtp(email, CODES_EMAIL_TEMPLATE, verifyBefore);
  const wrongSignIn = await s.a.post("/sign-in/email-otp", {
    email,
    otp: verifyOtp,
  });
  expect(wrongSignIn.status).toBe(400);
  expect((await wrongSignIn.json() as any).code).toBe("INVALID_OTP");

  const resetBefore = receiptStart();
  expect(
    (await s.a.post("/email-otp/request-password-reset", { email })).status,
  ).toBe(200);
  const resetOtp = await latestEmailOtp(email, CODES_EMAIL_TEMPLATE, resetBefore);
  const wrongResetSignIn = await s.a.post("/sign-in/email-otp", {
    email,
    otp: resetOtp,
  });
  expect(wrongResetSignIn.status).toBe(400);
  expect((await wrongResetSignIn.json() as any).code).toBe("INVALID_OTP");
  const checkReset = await s.a.post("/email-otp/check-verification-otp", {
    email,
    type: "forget-password",
    otp: resetOtp,
  });
  expect(checkReset.status).toBe(200);
  const reset = await s.a.post("/email-otp/reset-password", {
    email,
    otp: resetOtp,
    password: syntheticPassword(),
  });
  expect(reset.status).toBe(200);

  const phone = uniquePhone();
  const otpBefore = receiptStart();
  expect(
    (await s.a.post("/phone-number/send-otp", { phoneNumber: phone })).status,
  ).toBe(200);
  const phoneOtp = await latestSmsOtp(phone, CODES_PHONE_TEMPLATE, otpBefore);
  const resetPhoneBefore = receiptStart();
  expect(
    (await s.a.post("/phone-number/request-password-reset", {
      phoneNumber: phone,
    })).status,
  ).toBe(200);
  // Unknown phone (not yet verified/signed up): no delivery.
  expect(
    (sink?.receipts ?? [])
      .slice(resetPhoneBefore)
      .filter(
        (receipt) =>
          receipt.channel === "sms" &&
          receipt.recipient === phone &&
          receipt.template === CODES_PHONE_RESET_TEMPLATE,
      ).length,
  ).toBe(0);

  // A reset OTP stored under the reset identifier cannot verify the number.
  await s.db.query(
    `INSERT INTO "verification" ("id", "identifier", "value", "expiresAt", "createdAt", "updatedAt")
     VALUES ($1, $2, $3, $4, $5, $6)`,
    [
      `reset-${randomBytes(6).toString("hex")}`,
      `phone-number-reset-${phone}`,
      "999999:0",
      new Date(Date.now() + 60_000).toISOString(),
      new Date().toISOString(),
      new Date().toISOString(),
    ],
  );
  const wrongPhoneVerify = await s.a.post("/phone-number/verify", {
    phoneNumber: phone,
    code: "999999",
  });
  expect(wrongPhoneVerify.status).toBe(400);
  expect((await wrongPhoneVerify.json() as any).code).toBe("INVALID_OTP");
  const wrongPhoneReset = await s.a.post("/phone-number/reset-password", {
    phoneNumber: phone,
    otp: phoneOtp,
    newPassword: syntheticPassword(),
  });
  expect(wrongPhoneReset.status).toBe(400);
  expect((await wrongPhoneReset.json() as any).code).toBe("INVALID_OTP");
  const verified = await s.a.post("/phone-number/verify", {
    phoneNumber: phone,
    code: phoneOtp,
  });
  expect(verified.status).toBe(200);
  expect((await verified.json() as any).user.phoneNumberVerified).toBe(true);
});

it("codes concurrent guesses, lockout and atomic attempts", async () => {
  await runPair(codesGenerateFixedProfile, async (s) => {
    const origin = s.profile.origin;

    // Concurrent correct email OTP: exactly one success.
    const email = uniqueEmail("race-email");
    expect(
      (await s.a.post("/email-otp/send-verification-otp", {
        email,
        type: "sign-in",
      })).status,
    ).toBe(200);
    const parallel = await Promise.all([
      s.a.post("/sign-in/email-otp", { email, otp: "123456" }),
      s.b.post("/sign-in/email-otp", { email, otp: "123456" }),
    ]);
    expect(parallel.filter((response) => response.ok).length).toBe(1);
    expect(parallel.filter((response) => !response.ok).length).toBe(1);

    // Lockout after allowedAttempts (2) wrong guesses.
    const lockedEmail = uniqueEmail("lockout-email");
    expect(
      (await s.a.post("/email-otp/send-verification-otp", {
        email: lockedEmail,
        type: "sign-in",
      })).status,
    ).toBe(200);
    for (let attempt = 0; attempt < 2; attempt++) {
      const wrong = await s.a.post("/sign-in/email-otp", {
        email: lockedEmail,
        otp: "000000",
      });
      expect(wrong.status).toBe(400);
      expect((await wrong.json() as any).code).toBe("INVALID_OTP");
    }
    const locked = await s.a.post("/sign-in/email-otp", {
      email: lockedEmail,
      otp: "123456",
    });
    expect(locked.status).toBe(403);
    expect((await locked.json() as any).code).toBe("TOO_MANY_ATTEMPTS");

    // Concurrent wrong guesses increment at most once per race round and do
    // not exceed the configured attempt budget.
    const burstEmail = uniqueEmail("burst-email");
    expect(
      (await s.a.post("/email-otp/send-verification-otp", {
        email: burstEmail,
        type: "sign-in",
      })).status,
    ).toBe(200);
    const guesses = await Promise.all(
      Array.from({ length: 4 }, () =>
        s.a.post("/sign-in/email-otp", { email: burstEmail, otp: "111111" }),
      ),
    );
    expect(
      guesses.every(
        (response) => response.status === 400 || response.status === 403,
      ),
    ).toBe(true);
    expect(guesses.some((response) => response.status === 400)).toBe(true);
    const rows = await rowsFor(
      s,
      "verification",
      `identifier = 'sign-in-otp-${burstEmail}'`,
    );
    expect(rows.length).toBeLessThanOrEqual(1);
    if (rows.length === 1) {
      const attempts = Number(String(rows[0]!.value).split(":").pop());
      expect(attempts).toBeGreaterThanOrEqual(1);
      expect(attempts).toBeLessThanOrEqual(2);
      // Only the single winner of each race compares a guess; losers are
      // rejected without consuming budget. If the burst recorded one
      // comparison, one sequential wrong guess reaches the budget.
      if (attempts === 1) {
        const followUp = await s.a.post("/sign-in/email-otp", {
          email: burstEmail,
          otp: "111111",
        });
        expect(followUp.status).toBe(400);
        expect((await followUp.json() as any).code).toBe("INVALID_OTP");
        const afterRows = await rowsFor(
          s,
          "verification",
          `identifier = 'sign-in-otp-${burstEmail}'`,
        );
        expect(afterRows).toHaveLength(1);
        expect(Number(String(afterRows[0]!.value).split(":").pop())).toBe(2);
      }
    }
    // Either the burst exhausted the budget (row consumed or attempts >= 2)
    // or the follow-up did, so the correct code is now locked out.
    const afterBurst = await s.a.post("/sign-in/email-otp", {
      email: burstEmail,
      otp: "123456",
    });
    expect([400, 403]).toContain(afterBurst.status);
    expect(afterBurst.ok).toBe(false);

    // Concurrent correct phone OTP: exactly one success.
    const racePhone = uniquePhone();
    const before = receiptStart();
    expect(
      (await s.a.post("/phone-number/send-otp", { phoneNumber: racePhone }))
        .status,
    ).toBe(200);
    const code = await latestSmsOtp(racePhone, CODES_PHONE_TEMPLATE, before);
    const phoneParallel = await Promise.all([
      s.a.post("/phone-number/verify", { phoneNumber: racePhone, code }),
      s.b.post("/phone-number/verify", { phoneNumber: racePhone, code }),
    ]);
    expect(phoneParallel.filter((response) => response.ok).length).toBe(1);
    expect(phoneParallel.filter((response) => !response.ok).length).toBe(1);

    // Phone lockout after allowedAttempts (2).
    const lockedPhone = uniquePhone();
    const lockedBefore = receiptStart();
    expect(
      (await s.a.post("/phone-number/send-otp", { phoneNumber: lockedPhone }))
        .status,
    ).toBe(200);
    const lockedCode = await latestSmsOtp(
      lockedPhone,
      CODES_PHONE_TEMPLATE,
      lockedBefore,
    );
    const wrongCode = lockedCode === "000000" ? "111111" : "000000";
    for (let attempt = 0; attempt < 2; attempt++) {
      const wrong = await s.a.post("/phone-number/verify", {
        phoneNumber: lockedPhone,
        code: wrongCode,
      });
      expect(wrong.status).toBe(400);
      expect((await wrong.json() as any).code).toBe("INVALID_OTP");
    }
    const phoneLocked = await s.a.post("/phone-number/verify", {
      phoneNumber: lockedPhone,
      code: lockedCode,
    });
    expect(phoneLocked.status).toBe(403);
    expect((await phoneLocked.json() as any).code).toBe("TOO_MANY_ATTEMPTS");
    expect(origin).toBeTruthy();
  });
}, { timeout: 600_000 });

it("codes expiry and resend strategies", async () => {
  await runPair(codesProfile, async (s) => {
    const email = uniqueEmail("expiry");
    const before = receiptStart();
    expect(
      (await s.a.post("/email-otp/send-verification-otp", {
        email,
        type: "sign-in",
      })).status,
    ).toBe(200);
    const otp = await latestEmailOtp(email, CODES_EMAIL_TEMPLATE, before);
    await s.db.query(
      `UPDATE "verification" SET "expiresAt" = $1 WHERE "identifier" = $2`,
      [new Date(Date.now() - 60_000).toISOString(), `sign-in-otp-${email}`],
    );
    const expired = await s.a.post("/sign-in/email-otp", { email, otp });
    expect(expired.status).toBe(400);
    expect((await expired.json() as any).code).toBe("OTP_EXPIRED");

    const phone = uniquePhone();
    const phoneBefore = receiptStart();
    expect(
      (await s.a.post("/phone-number/send-otp", { phoneNumber: phone })).status,
    ).toBe(200);
    const code = await latestSmsOtp(phone, CODES_PHONE_TEMPLATE, phoneBefore);
    await s.db.query(
      `UPDATE "verification" SET "expiresAt" = $1 WHERE "identifier" = $2`,
      [new Date(Date.now() - 60_000).toISOString(), `phone-number-otp-${phone}`],
    );
    const phoneExpired = await s.a.post("/phone-number/verify", {
      phoneNumber: phone,
      code,
    });
    expect(phoneExpired.status).toBe(400);
    expect((await phoneExpired.json() as any).code).toBe("OTP_EXPIRED");

    // Rotate strategy: a resend replaces the code and invalidates the old one.
    const rotateEmail = uniqueEmail("rotate");
    const rotateBefore = receiptStart();
    expect(
      (await s.a.post("/email-otp/send-verification-otp", {
        email: rotateEmail,
        type: "sign-in",
      })).status,
    ).toBe(200);
    const first = await latestEmailOtp(rotateEmail, CODES_EMAIL_TEMPLATE, rotateBefore);
    const secondBefore = receiptStart();
    expect(
      (await s.a.post("/email-otp/send-verification-otp", {
        email: rotateEmail,
        type: "sign-in",
      })).status,
    ).toBe(200);
    const second = await latestEmailOtp(
      rotateEmail,
      CODES_EMAIL_TEMPLATE,
      secondBefore,
    );
    expect(second).not.toBe(first);
    const old = await s.a.post("/sign-in/email-otp", {
      email: rotateEmail,
      otp: first,
    });
    expect(old.status).toBe(400);
    expect((await old.json() as any).code).toBe("INVALID_OTP");
    const fresh = await s.a.post("/sign-in/email-otp", {
      email: rotateEmail,
      otp: second,
    });
    expect(fresh.status).toBe(200);
  });

  await runPair(codesResendReuseProfile, async (s) => {
    const email = uniqueEmail("reuse");
    const before = receiptStart();
    expect(
      (await s.a.post("/email-otp/send-verification-otp", {
        email,
        type: "sign-in",
      })).status,
    ).toBe(200);
    const first = await latestEmailOtp(email, CODES_EMAIL_TEMPLATE, before);
    const secondBefore = receiptStart();
    const secondResponse = await s.a.post("/email-otp/send-verification-otp", {
      email,
      type: "sign-in",
    });
    expect(secondResponse.status).toBe(200);
    const second = await latestEmailOtp(email, CODES_EMAIL_TEMPLATE, secondBefore);
    expect(second).toBe(first);
    const signedIn = await s.a.post("/sign-in/email-otp", {
      email,
      otp: first,
    });
    expect(signedIn.status).toBe(200);
  });
}, { timeout: 600_000 });

// ---------------------------------------------------------------------------
// Email OTP flows
// ---------------------------------------------------------------------------

scenario("codes email otp flows", async (s) => {
  const origin = s.profile.origin;

  // Email verification with OTP.
  const verifyEmail = uniqueEmail("verify-email");
  const verifyPassword = syntheticPassword();
  const verifyCookie = await signUpWithCookie(s, s.a, verifyEmail, verifyPassword);
  const verifyBefore = receiptStart();
  expect(
    (await s.a.post("/email-otp/send-verification-otp", {
      email: verifyEmail,
      type: "email-verification",
    })).status,
  ).toBe(200);
  const verifyOtp = await latestEmailOtp(
    verifyEmail,
    CODES_EMAIL_TEMPLATE,
    verifyBefore,
  );
  const verified = await s.a.post("/email-otp/verify-email", {
    email: verifyEmail,
    otp: verifyOtp,
  });
  expect(verified.status).toBe(200);
  const verifiedBody = (await verified.json() as any) as {
    status: boolean;
    token: string | null;
    user: { emailVerified: boolean; email: string };
  };
  expect(verifiedBody.status).toBe(true);
  expect(verifiedBody.token).toBeNull();
  expect(verifiedBody.user.emailVerified).toBe(true);
  const sessionAfterVerify = await s.a.request("/get-session", {
    method: "GET",
    credentials: "omit",
    headers: { origin, cookie: verifyCookie },
  });
  const sessionVerifyBody = (await sessionAfterVerify.json() as any) as {
    user: { emailVerified: boolean };
  } | null;
  expect(sessionVerifyBody?.user.emailVerified).toBe(true);

  // Sign-in OTP creates a user with name/image and verified email.
  const newEmail = uniqueEmail("otp-signup");
  const signUpBefore = receiptStart();
  expect(
    (await s.a.post("/email-otp/send-verification-otp", {
      email: newEmail,
      type: "sign-in",
    })).status,
  ).toBe(200);
  const signUpOtp = await latestEmailOtp(
    newEmail,
    CODES_EMAIL_TEMPLATE,
    signUpBefore,
  );
  const created = await s.a.post("/sign-in/email-otp", {
    email: newEmail,
    otp: signUpOtp,
    name: "OTP Signup",
    image: "https://example.test/avatar.png",
  });
  expect(created.status).toBe(200);
  const createdBody = (await created.json() as any) as {
    token: string;
    user: {
      email: string;
      name: string;
      image: string | null;
      emailVerified: boolean;
    };
  };
  expect(createdBody.token.length).toBeGreaterThan(0);
  expect(createdBody.user.email).toBe(newEmail);
  expect(createdBody.user.name).toBe("OTP Signup");
  expect(createdBody.user.image).toBe("https://example.test/avatar.png");
  expect(createdBody.user.emailVerified).toBe(true);

  // A phone number supplied during email OTP sign-up is rejected by the
  // phone-number create hook.
  const claimedEmail = uniqueEmail("otp-phone-claim");
  const claimBefore = receiptStart();
  expect(
    (await s.a.post("/email-otp/send-verification-otp", {
      email: claimedEmail,
      type: "sign-in",
    })).status,
  ).toBe(200);
  const claimOtp = await latestEmailOtp(
    claimedEmail,
    CODES_EMAIL_TEMPLATE,
    claimBefore,
  );
  const claim = await s.a.post("/sign-in/email-otp", {
    email: claimedEmail,
    otp: claimOtp,
    phoneNumber: uniquePhone(),
  });
  expect(claim.status).toBe(400);
  expect((await claim.json() as any).code).toBe("PHONE_NUMBER_CANNOT_BE_SET");

  // Adopting an unverified password account strips its password and sessions.
  const adoptEmail = uniqueEmail("adopt");
  const adoptPassword = syntheticPassword();
  const adoptCookie = await signUpWithCookie(s, s.a, adoptEmail, adoptPassword);
  const adoptBefore = receiptStart();
  expect(
    (await s.a.post("/email-otp/send-verification-otp", {
      email: adoptEmail,
      type: "sign-in",
    })).status,
  ).toBe(200);
  const adoptOtp = await latestEmailOtp(adoptEmail, CODES_EMAIL_TEMPLATE, adoptBefore);
  const adopted = await s.a.post("/sign-in/email-otp", {
    email: adoptEmail,
    otp: adoptOtp,
  });
  expect(adopted.status).toBe(200);
  const adoptSession = await s.a.request("/get-session", {
    method: "GET",
    credentials: "omit",
    headers: { origin, cookie: adoptCookie },
  });
  expect(await sessionAfterVerify.status).toBe(200);
  expect(await adoptSession.json() as any).toBeNull();
  const oldPassword = await s.a.post("/sign-in/email", {
    email: adoptEmail,
    password: adoptPassword,
  });
  expect(oldPassword.status).toBe(401);

  // Password reset with OTP; a rejected password leaves the OTP usable.
  const resetEmail = uniqueEmail("otp-reset");
  const oldResetPassword = syntheticPassword();
  const newResetPassword = syntheticPassword();
  await signUpWithCookie(s, s.a, resetEmail, oldResetPassword);
  const resetBefore = receiptStart();
  expect(
    (await s.a.post("/email-otp/request-password-reset", { email: resetEmail }))
      .status,
  ).toBe(200);
  const resetOtp = await latestEmailOtp(resetEmail, CODES_EMAIL_TEMPLATE, resetBefore);
  const shortReset = await s.a.post("/email-otp/reset-password", {
    email: resetEmail,
    otp: resetOtp,
    password: "short",
  });
  expect(shortReset.status).toBe(400);
  expect((await shortReset.json() as any).code).toBe("PASSWORD_TOO_SHORT");
  const reset = await s.a.post("/email-otp/reset-password", {
    email: resetEmail,
    otp: resetOtp,
    password: newResetPassword,
  });
  expect(reset.status).toBe(200);
  expect((await s.a.post("/sign-in/email", {
    email: resetEmail,
    password: oldResetPassword,
  })).status).toBe(401);
  expect((await s.a.post("/sign-in/email", {
    email: resetEmail,
    password: newResetPassword,
  })).status).toBe(200);

  // Preflight check keeps a correct OTP available for sign-in.
  const checkEmail = uniqueEmail("otp-check");
  const checkPassword = syntheticPassword();
  await signUpWithCookie(s, s.a, checkEmail, checkPassword);
  const checkBefore = receiptStart();
  expect(
    (await s.a.post("/email-otp/send-verification-otp", {
      email: checkEmail,
      type: "sign-in",
    })).status,
  ).toBe(200);
  const checkOtp = await latestEmailOtp(checkEmail, CODES_EMAIL_TEMPLATE, checkBefore);
  const wrongCheckCode = checkOtp === "000000" ? "111111" : "000000";
  const wrongCheck = await s.a.post("/email-otp/check-verification-otp", {
    email: checkEmail,
    type: "sign-in",
    otp: wrongCheckCode,
  });
  expect(wrongCheck.status).toBe(400);
  expect((await wrongCheck.json() as any).code).toBe("INVALID_OTP");
  const goodCheck = await s.a.post("/email-otp/check-verification-otp", {
    email: checkEmail,
    type: "sign-in",
    otp: checkOtp,
  });
  expect(goodCheck.status).toBe(200);
  expect((await goodCheck.json() as any).success).toBe(true);
  const checkSignIn = await s.a.post("/sign-in/email-otp", {
    email: checkEmail,
    otp: checkOtp,
  });
  expect(checkSignIn.status).toBe(200);
});

it("codes email otp options and override verification", async () => {
  // Options profile: 8-digit OTP, sendVerificationOnSignUp, disableSignUp.
  await runPair(codesEmailOtpOptionsProfile, async (pair) => {
    const origin = pair.profile.origin;
    const unknown = uniqueEmail("disabled-signup");
    const before = receiptStart();
    const sendUnknown = await pair.a.post("/email-otp/send-verification-otp", {
      email: unknown,
      type: "sign-in",
    });
    expect(sendUnknown.status).toBe(200);
    expect((await sendUnknown.json() as any).success).toBe(true);
    expect(
      (sink?.receipts ?? [])
        .slice(before)
        .filter(
          (receipt) =>
            receipt.channel === "email" &&
            receipt.recipient === unknown &&
            receipt.template === CODES_EMAIL_TEMPLATE,
        ).length,
    ).toBe(0);
    const signInUnknown = await pair.a.post("/sign-in/email-otp", {
      email: unknown,
      otp: "12345678",
    });
    expect(signInUnknown.status).toBe(400);
    expect((await signInUnknown.json() as any).code).toBe("INVALID_OTP");

    const email = uniqueEmail("options-signup");
    const password = syntheticPassword();
    const signupBefore = receiptStart();
    const signup = await signUp(pair, pair.a, email, password);
    expect(signup.status).toBe(200);
    // Signup hook delivers an 8-digit email-verification OTP.
    const hookOtp = await latestEmailOtp(
      email,
      CODES_EMAIL_TEMPLATE,
      signupBefore,
    );
    expect(hookOtp).toHaveLength(8);
    const verify = await pair.a.post("/email-otp/verify-email", {
      email,
      otp: hookOtp,
    });
    expect(verify.status).toBe(200);
    expect(origin).toBeTruthy();
  });

  // Override default email verification sends OTP instead of a link.
  await runPair(codesOverrideVerificationProfile, async (pair) => {
    const email = uniqueEmail("override");
    const password = syntheticPassword();
    const before = receiptStart();
    const signup = await signUp(pair, pair.a, email, password);
    expect(signup.status).toBe(200);
    const receipts = (sink?.receipts ?? [])
      .slice(before)
      .filter((receipt) => receipt.recipient === email);
    expect(receipts).toHaveLength(1);
    expect(receipts[0]!.template).toBe(CODES_EMAIL_TEMPLATE);
    const otp = await latestEmailOtp(email, CODES_EMAIL_TEMPLATE, before);
    const verify = await pair.a.post("/email-otp/verify-email", {
      email,
      otp,
    });
    expect(verify.status).toBe(200);
    expect((await verify.json() as any).status).toBe(true);
  });
}, { timeout: 600_000 });

scenario("codes email change flows", async (s) => {
  const origin = s.profile.origin;
  const email = uniqueEmail("change-email");
  const password = syntheticPassword();
  const cookie = await signUpWithCookie(s, s.a, email, password);
  const newEmail = uniqueEmail("changed");
  const before = receiptStart();
  const requested = await postJson(
    s.a,
    origin,
    "/email-otp/request-email-change",
    { newEmail },
    cookie,
  );
  expect(requested.status).toBe(200);
  expect((await requested.json() as any).success).toBe(true);
  const changeOtp = await latestEmailOtp(newEmail, CODES_EMAIL_TEMPLATE, before);
  const changed = await postJson(
    s.a,
    origin,
    "/email-otp/change-email",
    { newEmail, otp: changeOtp },
    cookie,
  );
  expect(changed.status).toBe(200);
  expect((await changed.json() as any).success).toBe(true);
  const session = await s.a.request("/get-session", {
    method: "GET",
    credentials: "omit",
    headers: { origin, cookie },
  });
  const sessionBody = (await session.json() as any) as {
    user: { email: string; emailVerified: boolean };
  };
  expect(sessionBody.user.email).toBe(newEmail);
  expect(sessionBody.user.emailVerified).toBe(true);

  // Same email and existing email addresses are rejected / hidden.
  const same = await postJson(
    s.a,
    origin,
    "/email-otp/request-email-change",
    { newEmail },
    cookie,
  );
  expect(same.status).toBe(400);
  expect((await same.json() as any).message).toContain("Email is the same");

  const otherEmail = uniqueEmail("taken");
  await signUpWithCookie(s, s.a, otherEmail, FAST_TEST_PASSWORD);
  const takenBefore = receiptStart();
  const taken = await postJson(
    s.a,
    origin,
    "/email-otp/request-email-change",
    { newEmail: otherEmail },
    cookie,
  );
  expect(taken.status).toBe(200);
  expect((await taken.json() as any).success).toBe(true);
  expect(
    (sink?.receipts ?? [])
      .slice(takenBefore)
      .filter(
        (receipt) =>
          receipt.channel === "email" && receipt.recipient === otherEmail,
      ).length,
  ).toBe(0);

  // Change-email OTP is bound to the requesting user and new address.
  const bindingEmailA = uniqueEmail("bind-a");
  const bindingEmailB = uniqueEmail("bind-b");
  const cookieA = await signUpWithCookie(s, s.a, bindingEmailA, FAST_TEST_PASSWORD);
  const cookieB = await signUpWithCookie(s, s.a, bindingEmailB, FAST_TEST_PASSWORD);
  const targetEmail = uniqueEmail("bind-target");
  const aBefore = receiptStart();
  expect(
    (await postJson(
      s.a,
      origin,
      "/email-otp/request-email-change",
      { newEmail: targetEmail },
      cookieA,
    )).status,
  ).toBe(200);
  const aOtp = await latestEmailOtp(targetEmail, CODES_EMAIL_TEMPLATE, aBefore);
  const bBefore = receiptStart();
  expect(
    (await postJson(
      s.a,
      origin,
      "/email-otp/request-email-change",
      { newEmail: targetEmail },
      cookieB,
    )).status,
  ).toBe(200);
  const bOtp = await latestEmailOtp(targetEmail, CODES_EMAIL_TEMPLATE, bBefore);
  expect(bOtp).not.toBe(aOtp);
  const cross = await postJson(
    s.a,
    origin,
    "/email-otp/change-email",
    { newEmail: targetEmail, otp: bOtp },
    cookieA,
  );
  expect(cross.status).toBe(400);
  expect((await cross.json() as any).code).toBe("INVALID_OTP");
  const own = await postJson(
    s.a,
    origin,
    "/email-otp/change-email",
    { newEmail: targetEmail, otp: aOtp },
    cookieA,
  );
  expect(own.status).toBe(200);
});

it("codes email change verify-current-email and disabled change", async () => {
  await runPair(codesChangeEmailVerifyCurrentProfile, async (s) => {
    const origin = s.profile.origin;
    const email = uniqueEmail("verify-current");
    const cookie = await signUpWithCookie(s, s.a, email, FAST_TEST_PASSWORD);
    const newEmail = uniqueEmail("verify-current-new");
    const missing = await postJson(
      s.a,
      origin,
      "/email-otp/request-email-change",
      { newEmail },
      cookie,
    );
    expect(missing.status).toBe(400);
    expect((await missing.json() as any).message).toBe(
      "OTP is required to verify current email",
    );
    const currentBefore = receiptStart();
    expect(
      (await s.a.post("/email-otp/send-verification-otp", {
        email,
        type: "email-verification",
      })).status,
    ).toBe(200);
    const currentOtp = await latestEmailOtp(
      email,
      CODES_EMAIL_TEMPLATE,
      currentBefore,
    );
    const wrongCurrent = await postJson(
      s.a,
      origin,
      "/email-otp/request-email-change",
      {
        newEmail,
        otp: currentOtp === "000000" ? "111111" : "000000",
      },
      cookie,
    );
    expect(wrongCurrent.status).toBe(400);
    expect((await wrongCurrent.json() as any).code).toBe("INVALID_OTP");
    const changeBefore = receiptStart();
    const requested = await postJson(
      s.a,
      origin,
      "/email-otp/request-email-change",
      { newEmail, otp: currentOtp },
      cookie,
    );
    expect(requested.status).toBe(200);
    const changeOtp = await latestEmailOtp(
      newEmail,
      CODES_EMAIL_TEMPLATE,
      changeBefore,
    );
    const changed = await postJson(
      s.a,
      origin,
      "/email-otp/change-email",
      { newEmail, otp: changeOtp },
      cookie,
    );
    expect(changed.status).toBe(200);
  });

  await runPair(codesNoSendProfile, async (s) => {
    const origin = s.profile.origin;
    const email = uniqueEmail("change-disabled");
    const cookie = await signUpWithCookie(s, s.a, email, FAST_TEST_PASSWORD);
    const disabled = await postJson(
      s.a,
      origin,
      "/email-otp/request-email-change",
      { newEmail: uniqueEmail("change-disabled-new") },
      cookie,
    );
    expect(disabled.status).toBe(400);
    expect((await disabled.json() as any).message).toBe(
      "Change email with OTP is disabled",
    );
    const send = await s.a.post("/email-otp/send-verification-otp", {
      email,
      type: "sign-in",
    });
    expect(send.status).toBe(400);
    expect((await send.json() as any).message).toBe(
      "send email verification is not implemented",
    );
    const sendPhone = await s.a.post("/phone-number/send-otp", {
      phoneNumber: uniquePhone(),
    });
    expect(sendPhone.status).toBe(501);
    expect((await sendPhone.json() as any).code).toBe("SEND_OTP_NOT_IMPLEMENTED");

    // Unconfigured delivery for existing-account reset/forget endpoints
    // surfaces an empty 500 after the user/veto checks; unknown accounts still
    // return the non-enumerating success.
    const resetExisting = await postJson(
      s.a,
      origin,
      "/email-otp/request-password-reset",
      { email },
      undefined,
    );
    expect(resetExisting.status).toBe(500);
    const forgetExisting = await postJson(
      s.a,
      origin,
      "/forget-password/email-otp",
      { email },
      undefined,
    );
    expect(forgetExisting.status).toBe(500);
    const resetUnknown = await postJson(
      s.a,
      origin,
      "/email-otp/request-password-reset",
      { email: uniqueEmail("no-send-unknown") },
      undefined,
    );
    expect(resetUnknown.status).toBe(200);
    expect((await resetUnknown.json() as any).success).toBe(true);
  });

  await runPair(codesNoSendChangeProfile, async (s) => {
    const origin = s.profile.origin;
    const email = uniqueEmail("no-send-change");
    const cookie = await signUpWithCookie(s, s.a, email, FAST_TEST_PASSWORD);
    const change = await postJson(
      s.a,
      origin,
      "/email-otp/request-email-change",
      { newEmail: uniqueEmail("no-send-change-new") },
      cookie,
    );
    expect(change.status).toBe(500);
    const otherEmail = uniqueEmail("no-send-change-existing");
    await signUpWithCookie(s, s.a, otherEmail, FAST_TEST_PASSWORD);
    const existingChange = await postJson(
      s.a,
      origin,
      "/email-otp/request-email-change",
      { newEmail: otherEmail },
      cookie,
    );
    expect(existingChange.status).toBe(200);
    expect((await existingChange.json() as any).success).toBe(true);
  });

  await runPair(codesOverrideNoSendProfile, async (s) => {
    const email = uniqueEmail("override-no-send");
    const signup = await signUp(s, s.a, email, syntheticPassword());
    expect(signup.status).toBe(200);
    expect(
      await rowsFor(
        s,
        "verification",
        `identifier = 'email-verification-otp-${email}'`,
      ),
    ).toHaveLength(0);
  });
}, { timeout: 600_000 });

// ---------------------------------------------------------------------------
// Phone-number flows
// ---------------------------------------------------------------------------

scenario("codes phone flows", async (s) => {
  const origin = s.profile.origin;
  const phone = uniquePhone();
  const before = receiptStart();
  expect(
    (await s.a.post("/phone-number/send-otp", { phoneNumber: phone })).status,
  ).toBe(200);
  const code = await latestSmsOtp(phone, CODES_PHONE_TEMPLATE, before);
  const verified = await s.a.post("/phone-number/verify", {
    phoneNumber: phone,
    code,
  });
  expect(verified.status).toBe(200);
  const verifiedBody = (await verified.json() as any) as {
    status: boolean;
    token: string;
    user: {
      phoneNumber: string;
      phoneNumberVerified: boolean;
      email: string;
      name: string;
    };
  };
  expect(verifiedBody.status).toBe(true);
  expect(verifiedBody.token.length).toBeGreaterThan(0);
  expect(verifiedBody.user.phoneNumber).toBe(phone);
  expect(verifiedBody.user.phoneNumberVerified).toBe(true);
  expect(verifiedBody.user.email).toBe(`temp-${phone}`);
  expect(verifiedBody.user.name).toBe(`Phone User ${phone}`);
  const cookie = cookieHeaderFromValues(setCookieValues(verified));

  // Reusing the consumed code fails.
  const replay = await s.a.post("/phone-number/verify", {
    phoneNumber: phone,
    code,
  });
  expect(replay.status).toBe(400);

  // Set a password through the server-only operation, then sign in with
  // phone number + password.
  const password = syntheticPassword();
  const setPassword = (await s.a.direct("setPassword", {
    newPassword: password,
    cookie,
  })) as { status?: boolean };
  expect(setPassword.status).toBe(true);
  const signedIn = await s.a.post("/sign-in/phone-number", {
    phoneNumber: phone,
    password,
  });
  expect(signedIn.status).toBe(200);
  expect((await signedIn.json() as any).token.length).toBeGreaterThan(0);
  const wrongPassword = await s.a.post("/sign-in/phone-number", {
    phoneNumber: phone,
    password: syntheticPassword(),
  });
  expect(wrongPassword.status).toBe(401);
  expect((await wrongPassword.json() as any).code).toBe(
    "INVALID_PHONE_NUMBER_OR_PASSWORD",
  );
  const unknownPhone = await s.a.post("/sign-in/phone-number", {
    phoneNumber: uniquePhone(),
    password,
  });
  expect(unknownPhone.status).toBe(401);
  expect((await unknownPhone.json() as any).code).toBe(
    "INVALID_PHONE_NUMBER_OR_PASSWORD",
  );

  // updatePhoneNumber requires an authenticated session and updates the row.
  const updatedPhone = uniquePhone();
  const updateBefore = receiptStart();
  expect(
    (await s.a.post("/phone-number/send-otp", { phoneNumber: updatedPhone }))
      .status,
  ).toBe(200);
  const updateCode = await latestSmsOtp(
    updatedPhone,
    CODES_PHONE_TEMPLATE,
    updateBefore,
  );
  const updated = await postJson(
    s.a,
    origin,
    "/phone-number/verify",
    { phoneNumber: updatedPhone, code: updateCode, updatePhoneNumber: true },
    cookie,
  );
  expect(updated.status).toBe(200);
  const updatedBody = (await updated.json() as any) as {
    status: boolean;
    token: string;
    user: { phoneNumber: string; phoneNumberVerified: boolean };
  };
  expect(updatedBody.status).toBe(true);
  expect(updatedBody.token.length).toBeGreaterThan(0);
  expect(updatedBody.user.phoneNumber).toBe(updatedPhone);
  expect(updatedBody.user.phoneNumberVerified).toBe(true);

  const unauthenticatedPhone = uniquePhone();
  const unauthBefore = receiptStart();
  expect(
    (await s.a.post("/phone-number/send-otp", {
      phoneNumber: unauthenticatedPhone,
    })).status,
  ).toBe(200);
  const unauthCode = await latestSmsOtp(
    unauthenticatedPhone,
    CODES_PHONE_TEMPLATE,
    unauthBefore,
  );
  const unauth = await postJson(
    s.a,
    origin,
    "/phone-number/verify",
    {
      phoneNumber: unauthenticatedPhone,
      code: unauthCode,
      updatePhoneNumber: true,
    },
    undefined,
  );
  expect(unauth.status).toBe(401);
  expect((await unauth.json() as any).code).toBe("USER_NOT_FOUND");

  // Updating to a number owned by another user is rejected.
  const otherPhone = uniquePhone();
  const otherBefore = receiptStart();
  expect(
    (await s.a.post("/phone-number/send-otp", { phoneNumber: otherPhone }))
      .status,
  ).toBe(200);
  const otherCode = await latestSmsOtp(otherPhone, CODES_PHONE_TEMPLATE, otherBefore);
  expect(
    (await s.a.post("/phone-number/verify", {
      phoneNumber: otherPhone,
      code: otherCode,
    })).status,
  ).toBe(200);
  const conflictPhone = uniquePhone();
  const conflictBefore = receiptStart();
  expect(
    (await s.a.post("/phone-number/send-otp", { phoneNumber: conflictPhone }))
      .status,
  ).toBe(200);
  const conflictCode = await latestSmsOtp(
    conflictPhone,
    CODES_PHONE_TEMPLATE,
    conflictBefore,
  );
  const conflict = await postJson(
    s.a,
    origin,
    "/phone-number/verify",
    { phoneNumber: conflictPhone, code: conflictCode, updatePhoneNumber: true },
    cookie,
  );
  expect(conflict.status).toBe(200);
  const takenPhone = uniquePhone();
  const takenBefore = receiptStart();
  expect(
    (await s.a.post("/phone-number/send-otp", { phoneNumber: takenPhone }))
      .status,
  ).toBe(200);
  const takenCode = await latestSmsOtp(takenPhone, CODES_PHONE_TEMPLATE, takenBefore);
  expect(
    (await s.a.post("/phone-number/verify", {
      phoneNumber: takenPhone,
      code: takenCode,
    })).status,
  ).toBe(200);
  const duplicateBefore = receiptStart();
  expect(
    (await s.a.post("/phone-number/send-otp", { phoneNumber: takenPhone }))
      .status,
  ).toBe(200);
  const duplicateCode = await latestSmsOtp(
    takenPhone,
    CODES_PHONE_TEMPLATE,
    duplicateBefore,
  );
  const duplicate = await postJson(
    s.a,
    origin,
    "/phone-number/verify",
    {
      phoneNumber: takenPhone,
      code: duplicateCode,
      updatePhoneNumber: true,
    },
    cookie,
  );
  expect(duplicate.status).toBe(400);
  expect((await duplicate.json() as any).code).toBe("PHONE_NUMBER_EXIST");

  // disableSession creates/updates without issuing a session cookie.
  const noSessionPhone = uniquePhone();
  const noSessionBefore = receiptStart();
  expect(
    (await s.a.post("/phone-number/send-otp", { phoneNumber: noSessionPhone }))
      .status,
  ).toBe(200);
  const noSessionCode = await latestSmsOtp(
    noSessionPhone,
    CODES_PHONE_TEMPLATE,
    noSessionBefore,
  );
  const noSession = await s.a.post("/phone-number/verify", {
    phoneNumber: noSessionPhone,
    code: noSessionCode,
    disableSession: true,
  });
  expect(noSession.status).toBe(200);
  const noSessionBody = (await noSession.json() as any) as {
    status: boolean;
    token: string | null;
    user: { phoneNumberVerified: boolean };
  };
  expect(noSessionBody.status).toBe(true);
  expect(noSessionBody.token).toBeNull();
  expect(noSessionBody.user.phoneNumberVerified).toBe(true);
  expect(noSession.headers.getSetCookie()).toHaveLength(0);

  // Password reset via phone OTP.
  const resetPhone = uniquePhone();
  const resetBefore = receiptStart();
  expect(
    (await s.a.post("/phone-number/send-otp", { phoneNumber: resetPhone }))
      .status,
  ).toBe(200);
  const resetCode = await latestSmsOtp(
    resetPhone,
    CODES_PHONE_TEMPLATE,
    resetBefore,
  );
  expect(
    (await s.a.post("/phone-number/verify", {
      phoneNumber: resetPhone,
      code: resetCode,
    })).status,
  ).toBe(200);
  const resetPhoneBefore = receiptStart();
  const resetRequest = await s.a.post("/phone-number/request-password-reset", {
    phoneNumber: resetPhone,
  });
  expect(resetRequest.status).toBe(200);
  expect((await resetRequest.json() as any).status).toBe(true);
  const resetOtp = await latestSmsOtp(
    resetPhone,
    CODES_PHONE_RESET_TEMPLATE,
    resetPhoneBefore,
  );
  const wrongReset = await s.a.post("/phone-number/reset-password", {
    phoneNumber: resetPhone,
    otp: resetOtp === "000000" ? "111111" : "000000",
    newPassword: syntheticPassword(),
  });
  expect(wrongReset.status).toBe(400);
  expect((await wrongReset.json() as any).code).toBe("INVALID_OTP");
  const shortReset = await s.a.post("/phone-number/reset-password", {
    phoneNumber: resetPhone,
    otp: resetOtp,
    newPassword: "short",
  });
  expect(shortReset.status).toBe(400);
  expect((await shortReset.json() as any).code).toBe("PASSWORD_TOO_SHORT");
  const resetPassword = syntheticPassword();
  const reset = await s.a.post("/phone-number/reset-password", {
    phoneNumber: resetPhone,
    otp: resetOtp,
    newPassword: resetPassword,
  });
  expect(reset.status).toBe(200);
  expect((await reset.json() as any).status).toBe(true);
  const resetSignIn = await postJson(
    s.a,
    origin,
    "/sign-in/phone-number",
    {
      phoneNumber: resetPhone,
      password: resetPassword,
      rememberMe: false,
    },
    undefined,
  );
  expect(resetSignIn.status).toBe(200);
  const rememberCookies = resetSignIn.headers.getSetCookie();
  expect(
    rememberCookies.some((entry) => entry.startsWith("better-auth.dont_remember=")),
  ).toBe(true);
  const sessionCookieEntry = rememberCookies.find((entry) =>
    entry.startsWith("better-auth.session_token="),
  );
  expect(sessionCookieEntry).toBeDefined();
  expect(sessionCookieEntry?.toLowerCase()).not.toContain("max-age");
  const unknownReset = await s.a.post("/phone-number/request-password-reset", {
    phoneNumber: uniquePhone(),
  });
  expect(unknownReset.status).toBe(200);
  expect((await unknownReset.json() as any).status).toBe(true);

  // /update-user rejects non-null phoneNumber and allows null disassociation.
  const updateEmail = uniqueEmail("update-phone");
  const updatePassword = syntheticPassword();
  const updateCookie = await signUpWithCookie(s, s.a, updateEmail, updatePassword);
  const rejectedUpdate = await postJson(
    s.a,
    origin,
    "/update-user",
    { phoneNumber: uniquePhone() },
    updateCookie,
  );
  expect(rejectedUpdate.status).toBe(400);
  expect((await rejectedUpdate.json() as any).code).toBe(
    "PHONE_NUMBER_CANNOT_BE_UPDATED",
  );
  const clearedUpdate = await postJson(
    s.a,
    origin,
    "/update-user",
    { phoneNumber: null },
    updateCookie,
  );
  expect(clearedUpdate.status).toBe(200);

  // A truthy sign-up body phoneNumber is rejected by the create hook; an
  // empty string is falsy and is stripped to null/false.
  const bodyPhone = uniquePhone();
  const signupWithPhone = await postJson(
    s.a,
    origin,
    "/sign-up/email",
    {
      name: "Body Phone",
      email: uniqueEmail("body-phone"),
      password: syntheticPassword(),
      phoneNumber: bodyPhone,
    },
    undefined,
  );
  expect(signupWithPhone.status).toBe(400);
  expect((await signupWithPhone.json() as any).code).toBe(
    "PHONE_NUMBER_CANNOT_BE_SET",
  );
  const emptyPhoneEmail = uniqueEmail("empty-phone");
  const signupEmptyPhone = await postJson(
    s.a,
    origin,
    "/sign-up/email",
    {
      name: "Empty Phone",
      email: emptyPhoneEmail,
      password: syntheticPassword(),
      phoneNumber: "",
    },
    undefined,
  );
  expect(signupEmptyPhone.status).toBe(200);
  const emptyPhoneRows = await rowsFor(
    s,
    "user",
    `"email" = '${emptyPhoneEmail}'`,
  );
  expect(emptyPhoneRows).toHaveLength(1);
  expect(emptyPhoneRows[0]!.phoneNumber).toBeNull();
  expect(emptyPhoneRows[0]!.phoneNumberVerified).toBe(false);

  // Enabled phone fields create a unique index on phoneNumber.
  const indexes = await s.db.query(
    `SELECT indexdef FROM pg_indexes WHERE schemaname = 'public' AND tablename = 'user'`,
  );
  const indexDefs = (indexes.rows as Array<{ indexdef: string }>).map(
    (row) => row.indexdef,
  );
  expect(
    indexDefs.some(
      (definition) =>
        /unique/i.test(definition) && definition.includes('"phoneNumber"'),
    ),
  ).toBe(true);
});

it("codes phone options and verification policy", async () => {
  await runPair(codesPhoneNoSignUpProfile, async (s) => {
    const phone = uniquePhone();
    const before = receiptStart();
    expect(
      (await s.a.post("/phone-number/send-otp", { phoneNumber: phone })).status,
    ).toBe(200);
    const code = await latestSmsOtp(phone, CODES_PHONE_TEMPLATE, before);
    const verify = await s.a.post("/phone-number/verify", {
      phoneNumber: phone,
      code,
    });
    expect(verify.status).toBe(400);
    expect((await verify.json() as any).code).toBe("PHONE_NUMBER_NOT_EXIST");
  });

  await runPair(codesPhoneSignUpOptionsProfile, async (s) => {
    const phone = uniquePhone();
    const before = receiptStart();
    expect(
      (await s.a.post("/phone-number/send-otp", { phoneNumber: phone })).status,
    ).toBe(200);
    const code = await latestSmsOtp(phone, CODES_PHONE_TEMPLATE, before);
    const verify = await s.a.post("/phone-number/verify", {
      phoneNumber: phone,
      code,
    });
    expect(verify.status).toBe(200);
    const body = (await verify.json() as any) as {
      user: { email: string; name: string };
    };
    expect(body.user.email).toBe(`${phone}@phone.example.test`);
    expect(body.user.name).toBe("Phone Signup User");
  });

  await runPair(codesPhoneValidatorProfile, async (s) => {
    const invalidSend = await s.a.post("/phone-number/send-otp", {
      phoneNumber: "not-a-phone",
    });
    expect(invalidSend.status).toBe(400);
    expect((await invalidSend.json() as any).code).toBe("INVALID_PHONE_NUMBER");
    const invalidSignIn = await s.a.post("/sign-in/phone-number", {
      phoneNumber: "not-a-phone",
      password: syntheticPassword(),
    });
    expect(invalidSignIn.status).toBe(400);
    expect((await invalidSignIn.json() as any).code).toBe("INVALID_PHONE_NUMBER");
    const validPhone = uniquePhone();
    const before = receiptStart();
    expect(
      (await s.a.post("/phone-number/send-otp", { phoneNumber: validPhone }))
        .status,
    ).toBe(200);
    const code = await latestSmsOtp(validPhone, CODES_PHONE_TEMPLATE, before);
    expect(
      (await s.a.post("/phone-number/verify", {
        phoneNumber: validPhone,
        code,
      })).status,
    ).toBe(200);
  });

  await runPair(codesPhoneCustomVerifyProfile, async (s) => {
    const phone = uniquePhone();
    const before = receiptStart();
    expect(
      (await s.a.post("/phone-number/send-otp", { phoneNumber: phone })).status,
    ).toBe(200);
    const delivered = await latestSmsOtp(phone, CODES_PHONE_TEMPLATE, before);
    const wrongCode = delivered === "000000" ? "111111" : "000000";
    const wrong = await s.a.post("/phone-number/verify", {
      phoneNumber: phone,
      code: wrongCode,
    });
    expect(wrong.status).toBe(400);
    expect((await wrong.json() as any).code).toBe("INVALID_OTP");
    const verified = await s.a.post("/phone-number/verify", {
      phoneNumber: phone,
      code: "654321",
    });
    expect(verified.status).toBe(200);
    // External provider code works without any stored row.
    const externalPhone = uniquePhone();
    const external = await s.a.post("/phone-number/verify", {
      phoneNumber: externalPhone,
      code: "654321",
    });
    expect(external.status).toBe(200);
    // Server-only consumption delegates to the custom verifier.
    const consumed = (await s.a.direct("phoneNumber.facade.consumePhoneNumberOTP", {
      body: { phoneNumber: externalPhone, code: "654321" },
    })) as { ok: boolean; value?: { status?: boolean } };
    expect(consumed.ok).toBe(true);
    expect(consumed.value?.status).toBe(true);
    const rejected = (await s.a.direct("phoneNumber.facade.consumePhoneNumberOTP", {
      body: { phoneNumber: externalPhone, code: "000000" },
    })) as { ok: boolean; status?: number; code?: string };
    expect(rejected.ok).toBe(false);
    expect(rejected.code).toBe("INVALID_OTP");
    // Password reset uses the custom verifier too.
    const reset = await s.a.post("/phone-number/reset-password", {
      phoneNumber: phone,
      otp: "654321",
      newPassword: syntheticPassword(),
    });
    expect(reset.status).toBe(200);
  });

  await runPair(codesPhoneRequireVerificationProfile, async (s) => {
    const origin = s.profile.origin;
    const email = uniqueEmail("unverified-phone");
    const password = syntheticPassword();
    await signUpWithCookie(s, s.a, email, password);
    const phone = uniquePhone();
    await s.db.query(
      `UPDATE "user" SET "phoneNumber" = $1, "phoneNumberVerified" = false WHERE "email" = $2`,
      [phone, email],
    );
    const signInBefore = receiptStart();
    const signIn = await s.a.post("/sign-in/phone-number", {
      phoneNumber: phone,
      password,
    });
    expect(signIn.status).toBe(401);
    expect((await signIn.json() as any).code).toBe("PHONE_NUMBER_NOT_VERIFIED");
    const code = await latestSmsOtp(phone, CODES_PHONE_TEMPLATE, signInBefore);
    const resetBefore = receiptStart();
    const resetRequest = await s.a.post("/phone-number/request-password-reset", {
      phoneNumber: phone,
    });
    expect(resetRequest.status).toBe(200);
    expect(
      (sink?.receipts ?? [])
        .slice(resetBefore)
        .filter(
          (receipt) =>
            receipt.channel === "sms" &&
            receipt.recipient === phone &&
            receipt.template === CODES_PHONE_RESET_TEMPLATE,
        ).length,
    ).toBe(0);
    await s.db.query(
      `DELETE FROM "verification" WHERE "identifier" = $1`,
      [`phone-number-reset-${phone}`],
    );
    await s.db.query(
      `INSERT INTO "verification" ("id", "identifier", "value", "expiresAt", "createdAt", "updatedAt")
       VALUES ($1, $2, $3, $4, $5, $6)`,
      [
        `reset-${randomBytes(6).toString("hex")}`,
        `phone-number-reset-${phone}`,
        "123456:0",
        new Date(Date.now() + 60_000).toISOString(),
        new Date().toISOString(),
        new Date().toISOString(),
      ],
    );
    const pendingReset = await s.a.post("/phone-number/reset-password", {
      phoneNumber: phone,
      otp: "123456",
      newPassword: syntheticPassword(),
    });
    expect(pendingReset.status).toBe(400);
    expect((await pendingReset.json() as any).code).toBe(
      "PHONE_NUMBER_PENDING_VERIFICATION",
    );
    const verify = await s.a.post("/phone-number/verify", {
      phoneNumber: phone,
      code,
    });
    expect(verify.status).toBe(200);
    const signedIn = await s.a.post("/sign-in/phone-number", {
      phoneNumber: phone,
      password,
    });
    expect(signedIn.status).toBe(200);
    expect(origin).toBeTruthy();
  });
}, { timeout: 600_000 });

it("codes phone callback on verification", async () => {
  await runPair(codesPhoneCallbackProfile, async (s) => {
  const phone = uniquePhone();
  const before = receiptStart();
  expect(
    (await s.a.post("/phone-number/send-otp", { phoneNumber: phone })).status,
  ).toBe(200);
  const code = await latestSmsOtp(phone, CODES_PHONE_TEMPLATE, before);
  const verify = await s.a.post("/phone-number/verify", {
    phoneNumber: phone,
    code,
  });
  expect(verify.status).toBe(200);
  expect((await verify.json() as any).user.phoneNumberVerified).toBe(true);
  const sideA = s.pairing.a === "upstream" || s.pairing.bloodMode === "embedded";
  if (sideA) {
    const deadline = Date.now() + 3000;
    let hooks: Array<{ name: string; data?: unknown }> = [];
    while (Date.now() <= deadline) {
      const trace = await record(s);
      hooks = trace.effects.hooks.filter(
        (hook) => hook.name === "phone.verified",
      );
      if (hooks.length >= 1) break;
      await new Promise((resolve) => setTimeout(resolve, 20));
    }
    expect(hooks.length).toBeGreaterThanOrEqual(1);
    const payload = hooks[0]!.data as {
      phoneNumber?: string;
      user?: { phoneNumber?: string; phoneNumberVerified?: boolean };
    };
    expect(payload.phoneNumber).toBe(phone);
    expect(payload.user?.phoneNumber).toBe(phone);
    expect(payload.user?.phoneNumberVerified).toBe(true);
  }
  });
}, { timeout: 600_000 });

// ---------------------------------------------------------------------------
// Storage modes, delivery failure, enumeration and isolation
// ---------------------------------------------------------------------------

it("codes email OTP storage modes", async () => {
  const modes = [
    {
      profile: codesStoreHashedProfile,
      expected: (otp: string) =>
        createHash("sha256").update(otp).digest("base64url"),
      hashed: true,
    },
    {
      profile: codesStoreEncryptedProfile,
      expected: (_otp: string) => "",
      hashed: false,
    },
    {
      profile: codesStoreCustomHashProfile,
      expected: (otp: string) => createHash("sha256").update(otp).digest("hex"),
      hashed: true,
    },
    {
      profile: codesStoreCustomEncryptProfile,
      expected: (otp: string) =>
        `custom:${Buffer.from(otp, "utf8").toString("base64url")}`,
      hashed: false,
    },
  ];
  for (const mode of modes) {
    await runPair(mode.profile, async (s) => {
      const email = uniqueEmail("store-mode");
      const before = receiptStart();
      expect(
        (await s.a.post("/email-otp/send-verification-otp", {
          email,
          type: "sign-in",
        })).status,
      ).toBe(200);
      const otp = await latestEmailOtp(email, CODES_EMAIL_TEMPLATE, before);
      const rows = await rowsFor(
        s,
        "verification",
        `identifier = 'sign-in-otp-${email}'`,
      );
      expect(rows).toHaveLength(1);
      const storedValue = String(rows[0]!.value);
      expect(storedValue.endsWith(":0")).toBe(true);
      const storedOtp = storedValue.slice(0, storedValue.lastIndexOf(":"));
      expect(storedOtp).not.toBe(otp);
      const expected = mode.expected(otp);
      if (expected.length > 0) {
        expect(storedOtp).toBe(expected);
      }
      const retrieved = (await s.a.direct(
        "emailOtp.facade.getVerificationOTP",
        { body: { email, type: "sign-in" } },
      )) as {
        ok: boolean;
        value?: { otp?: string | null };
        status?: number;
        message?: string;
      };
      if (mode.hashed) {
        expect(retrieved.ok).toBe(false);
        expect(retrieved.status).toBe(400);
        expect(retrieved.message).toBe(
          "OTP is hashed, cannot return the plain text OTP",
        );
      } else {
        expect(retrieved.ok).toBe(true);
        expect(retrieved.value?.otp).toBe(otp);
      }
      const signedIn = await s.a.post("/sign-in/email-otp", { email, otp });
      expect(signedIn.status).toBe(200);
    });
  }
}, { timeout: 600_000 });

it("codes delivery failure keeps stored OTP and reports server error", async () => {
  await runPair(codesFailureProfile, async (s) => {
    const email = uniqueEmail("delivery-fail");
    const emailSend = await s.a.post("/email-otp/send-verification-otp", {
      email,
      type: "sign-in",
    });
    // Email OTP delivery uses runInBackgroundOrAwait, which swallows failures.
    expect(emailSend.status).toBe(200);
    expect((await emailSend.json() as any).success).toBe(true);
    const emailRows = await rowsFor(
      s,
      "verification",
      `identifier = 'sign-in-otp-${email}'`,
    );
    expect(emailRows).toHaveLength(1);
    const emailSignIn = await s.a.post("/sign-in/email-otp", {
      email,
      otp: "123456",
    });
    expect(emailSignIn.status).toBe(200);

    const phone = uniquePhone();
    const phoneSend = await s.a.post("/phone-number/send-otp", {
      phoneNumber: phone,
    });
    expect(phoneSend.status).toBe(500);
    expect(await phoneSend.text()).toBe("");
    const phoneRows = await rowsFor(
      s,
      "verification",
      `identifier = 'phone-number-otp-${phone}'`,
    );
    expect(phoneRows).toHaveLength(1);
    const code = String(phoneRows[0]!.value).split(":")[0]!;
    const verified = await s.a.post("/phone-number/verify", {
      phoneNumber: phone,
      code,
    });
    expect(verified.status).toBe(200);
    expect((await verified.json() as any).user.phoneNumberVerified).toBe(true);

    // Existing-user email password-reset delivery failures are swallowed too.
    const resetEmail = uniqueEmail("delivery-fail-reset");
    await signUpWithCookie(s, s.a, resetEmail, FAST_TEST_PASSWORD);
    const resetRequest = await s.a.post("/email-otp/request-password-reset", {
      email: resetEmail,
    });
    expect(resetRequest.status).toBe(200);
    expect(
      await rowsFor(
        s,
        "verification",
        `identifier = 'forget-password-otp-${resetEmail}'`,
      ),
    ).toHaveLength(1);
  });

  await runPair(codesFailureRequireProfile, async (s) => {
    const email = uniqueEmail("delivery-fail-require");
    const password = syntheticPassword();
    await signUpWithCookie(s, s.a, email, password);
    const phone = uniquePhone();
    await s.db.query(
      `UPDATE "user" SET "phoneNumber" = $1, "phoneNumberVerified" = false WHERE "email" = $2`,
      [phone, email],
    );
    const signIn = await s.a.post("/sign-in/phone-number", {
      phoneNumber: phone,
      password,
    });
    expect(signIn.status).toBe(401);
    expect((await signIn.json() as any).code).toBe("PHONE_NUMBER_NOT_VERIFIED");
    expect(
      await rowsFor(
        s,
        "verification",
        `identifier = 'phone-number-otp-${phone}'`,
      ),
    ).toHaveLength(1);
    await s.db.query(
      `UPDATE "user" SET "phoneNumberVerified" = true WHERE "email" = $1`,
      [email],
    );
    const resetRequest = await s.a.post("/phone-number/request-password-reset", {
      phoneNumber: phone,
    });
    expect(resetRequest.status).toBe(200);
    expect((await resetRequest.json() as any).status).toBe(true);
    expect(
      await rowsFor(
        s,
        "verification",
        `identifier = 'phone-number-reset-${phone}'`,
      ),
    ).toHaveLength(1);
  });
}, { timeout: 600_000 });

scenario("codes enumeration resistance", async (s) => {
  const unknown = uniqueEmail("enumerated");
  const before = receiptStart();
  const send = await s.a.post("/email-otp/send-verification-otp", {
    email: unknown,
    type: "email-verification",
  });
  expect(send.status).toBe(200);
  expect((await send.json() as any).success).toBe(true);
  expect(
    (sink?.receipts ?? [])
      .slice(before)
      .filter((receipt) => receipt.recipient === unknown).length,
  ).toBe(0);
  expect(
    await rowsFor(
      s,
      "verification",
      `identifier = 'email-verification-otp-${unknown}'`,
    ),
  ).toHaveLength(0);

  const resetBefore = receiptStart();
  const reset = await s.a.post("/email-otp/request-password-reset", {
    email: unknown,
  });
  expect(reset.status).toBe(200);
  expect((await reset.json() as any).success).toBe(true);
  expect(
    (sink?.receipts ?? [])
      .slice(resetBefore)
      .filter((receipt) => receipt.recipient === unknown).length,
  ).toBe(0);
  expect(
    await rowsFor(
      s,
      "verification",
      `identifier = 'forget-password-otp-${unknown}'`,
    ),
  ).toHaveLength(0);

  const unknownPhone = uniquePhone();
  const phoneBefore = receiptStart();
  const phoneReset = await s.a.post("/phone-number/request-password-reset", {
    phoneNumber: unknownPhone,
  });
  expect(phoneReset.status).toBe(200);
  expect((await phoneReset.json() as any).status).toBe(true);
  expect(
    (sink?.receipts ?? [])
      .slice(phoneBefore)
      .filter((receipt) => receipt.recipient === unknownPhone).length,
  ).toBe(0);

  // Uppercase email requests deliver to the lowercased account address.
  const email = uniqueEmail("case");
  await signUpWithCookie(s, s.a, email, FAST_TEST_PASSWORD);
  const upper = email.toUpperCase();
  const upperBefore = receiptStart();
  expect(
    (await s.a.post("/email-otp/send-verification-otp", {
      email: upper,
      type: "sign-in",
    })).status,
  ).toBe(200);
  const otp = await latestEmailOtp(email, CODES_EMAIL_TEMPLATE, upperBefore);
  expect(otp).toHaveLength(6);
});

it("codes direct probe isolation and server-only operations", async () => {
  await runPair(codesProfile, async (s) => {
    const origin = s.profile.origin;
    for (const [method, path] of [
      ["POST", "/email-otp/create-verification-otp"],
      ["GET", "/email-otp/get-verification-otp"],
      ["POST", "/phone-number/consume-otp"],
      ["POST", "/phone-number/consumePhoneNumberOTP"],
    ] as const) {
      const response = await s.a.request(path, {
        method,
        credentials: "omit",
        headers: {
          origin,
          "content-type": "application/json",
        },
        ...(method === "POST" ? { body: "{}" } : {}),
      });
      expect(response.status).toBe(404);
    }

    const email = uniqueEmail("direct-otp");
    const created = (await s.a.direct(
      "emailOtp.facade.createVerificationOTP",
      { body: { email, type: "sign-in" } },
    )) as { ok: boolean; value?: string };
    expect(created.ok).toBe(true);
    expect(created.value).toHaveLength(6);
    const fetched = (await s.a.direct(
      "emailOtp.facade.getVerificationOTP",
      { body: { email, type: "sign-in" } },
    )) as { ok: boolean; value?: { otp?: string | null } };
    expect(fetched.ok).toBe(true);
    expect(fetched.value?.otp).toBe(created.value);
    const signIn = await s.a.post("/sign-in/email-otp", {
      email,
      otp: created.value,
    });
    expect(signIn.status).toBe(200);

    const directCreated = (await s.a.direct(
      "emailOtp.direct.createVerificationOTP",
      { body: { email: uniqueEmail("direct-raw"), type: "sign-in" } },
    )) as { ok: boolean; status?: number; value?: string };
    expect(directCreated.ok).toBe(true);
    expect(directCreated.status).toBe(200);
    expect(directCreated.value).toHaveLength(6);

    const unknownEmail = uniqueEmail("unknown-user-otp");
    const unknownOtp = (await s.a.direct(
      "emailOtp.facade.createVerificationOTP",
      { body: { email: unknownEmail, type: "email-verification" } },
    )) as { ok: boolean; value?: string };
    expect(unknownOtp.ok).toBe(true);
    const unknownCheck = await s.a.post("/email-otp/check-verification-otp", {
      email: unknownEmail,
      type: "email-verification",
      otp: unknownOtp.value,
    });
    expect(unknownCheck.status).toBe(400);
    expect((await unknownCheck.json() as any).code).toBe("USER_NOT_FOUND");

    const phone = uniquePhone();
    const before = receiptStart();
    expect(
      (await s.a.post("/phone-number/send-otp", { phoneNumber: phone })).status,
    ).toBe(200);
    const code = await latestSmsOtp(phone, CODES_PHONE_TEMPLATE, before);
    const consumed = (await s.a.direct(
      "phoneNumber.facade.consumePhoneNumberOTP",
      { body: { phoneNumber: phone, code } },
    )) as { ok: boolean; value?: { status?: boolean } };
    expect(consumed.ok).toBe(true);
    expect(consumed.value?.status).toBe(true);
    const afterConsume = await s.a.post("/phone-number/verify", {
      phoneNumber: phone,
      code,
    });
    expect(afterConsume.status).toBe(400);

    const phone2 = uniquePhone();
    const before2 = receiptStart();
    expect(
      (await s.a.post("/phone-number/send-otp", { phoneNumber: phone2 })).status,
    ).toBe(200);
    const code2 = await latestSmsOtp(phone2, CODES_PHONE_TEMPLATE, before2);
    const directConsumed = (await s.a.direct(
      "phoneNumber.direct.consumePhoneNumberOTP",
      { body: { phoneNumber: phone2, code: code2 } },
    )) as { ok: boolean; status?: number; value?: { status?: boolean } };
    expect(directConsumed.ok).toBe(true);
    expect(directConsumed.status).toBe(200);
    expect(directConsumed.value?.status).toBe(true);
  });
}, { timeout: 600_000 });

// ---------------------------------------------------------------------------
// Config, schema, migrations and CLI parity
// ---------------------------------------------------------------------------

it("codes config, TOML rendering and startup validation", async () => {
  const rendered = renderBloodHostConfig(codesProfile);
  expect(rendered).toContain("email_otp = true");
  expect(rendered).toContain("phone_number = true");
  expect(rendered).toContain("[auth.email_otp]");
  expect(rendered).toContain("[auth.phone_number]");
  expect(rendered).toContain('otp_length = 6');
  expect(rendered).toContain('store_otp = "plain"');
  expect(rendered).toContain('resend_strategy = "rotate"');
  expect(rendered).toContain('validator_kind = "any"');
  expect(rendered).toContain('temp_email_kind = "prefix"');
  expect(rendered).not.toContain(codesProfile.keys.secret);
  const standalone = renderBloodHostConfig(codesProfile, {
    includeProbeFixtures: false,
  });
  expect(standalone).toContain("send_otp_effects = []");
  expect(standalone).toContain("callback_on_verification_effects = []");

  const optionsRendered = renderBloodHostConfig(codesEmailOtpOptionsProfile);
  expect(optionsRendered).toContain("otp_length = 8");
  expect(optionsRendered).toContain("expires_in = 120");
  expect(optionsRendered).toContain("send_verification_on_sign_up = true");
  expect(optionsRendered).toContain("disable_sign_up = true");
  expect(optionsRendered).toContain("allowed_attempts = 2");
  expect(optionsRendered).toContain("rate_limit_window = 30");
  expect(optionsRendered).toContain("rate_limit_max = 5");

  const phoneOptions = renderBloodHostConfig(codesPhoneValidatorProfile);
  expect(phoneOptions).toContain('validator_kind = "regex"');
  expect(phoneOptions).toContain('validator_value = "^\\\\+[0-9]{7,15}$"');
  const customVerify = renderBloodHostConfig(codesPhoneCustomVerifyProfile);
  expect(customVerify).toContain('verify_otp_mode = "fixed"');
  expect(customVerify).toContain('verify_otp_value = "654321"');
  const callbackRendered = renderBloodHostConfig(codesPhoneCallbackProfile);
  expect(callbackRendered).toContain(
    'callback_on_verification_effects = ["phone.verified"]',
  );
  const mappedRendered = renderBloodHostConfig(codesMappedProfile);
  expect(mappedRendered).toContain('name = "phoneNumber"');
  expect(mappedRendered).toContain('column = "phone_number"');
  expect(mappedRendered).toContain('name = "phoneNumberVerified"');
  expect(mappedRendered).toContain('column = "phone_verified"');

  const disabledRendered = renderBloodHostConfig(codesDisabledProfile);
  expect(disabledRendered).toContain("email_otp = false");
  expect(disabledRendered).toContain("phone_number = false");
  expect(disabledRendered).not.toContain("[auth.email_otp]");
  expect(disabledRendered).not.toContain("[auth.phone_number]");
  expect(disabledRendered).not.toContain('"phoneNumber"');

  expect(() =>
    renderBloodHostConfig({
      ...codesProfile,
      phoneNumber: {
        ...codesProfile.phoneNumber!,
        schema: { user: { fields: { unknown: "x" } } },
      },
    } as never),
  ).toThrow(/phoneNumber/i);
  expect(() =>
    renderBloodHostConfig({
      ...codesProfile,
      emailOtp: {
        ...codesProfile.emailOtp!,
        otpLength: -1,
      },
    } as never),
  ).toThrow(/otpLength/i);
  expect(
    renderBloodHostConfig({
      ...codesProfile,
      emailOtp: {
        ...codesProfile.emailOtp!,
        otpLength: 0,
      },
    } as never),
  ).toContain("otp_length = 0");
  expect(() =>
    renderBloodHostConfig({
      ...codesProfile,
      phoneNumber: {
        ...codesProfile.phoneNumber!,
        sendOTP: { template: "email.email_otp" },
      },
    } as never),
  ).toThrow(/sms template|channel/i);

  const hosts = await ensureBloodHosts();
  const startupSecret = "synthetic-codes-startup-secret-0123456789";
  const startupDbPassword = "synthetic-codes-db-password";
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
    const directory = await mkdtemp("/tmp/opencode/codes-startup-");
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
        "email_otp = false",
        "",
        "[auth.email_otp]",
        "enabled = true",
      ]),
      code: "invalid_config",
    },
    {
      label: "unknown email otp key",
      text: startupToml([
        "email_otp = true",
        "",
        "[auth.email_otp]",
        'storeOTP = "custom"',
      ]),
      code: "unknown_config_key",
    },
    {
      label: "invalid email otp store mode",
      text: startupToml([
        "email_otp = true",
        "",
        "[auth.email_otp]",
        'store_otp = "custom"',
      ]),
      code: "invalid_config",
    },
    {
      label: "invalid phone validator kind",
      text: startupToml([
        "phone_number = true",
        "",
        "[auth.phone_number]",
        'validator_kind = "callback"',
      ]),
      code: "invalid_config",
    },
    {
      label: "phone signup missing temp email kind",
      text: startupToml([
        "phone_number = true",
        "",
        "[auth.phone_number]",
        "sign_up_on_verification = true",
        'temp_email_kind = "default"',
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
    "callback_on_verification_effects = []",
    'callback_on_verification_effects = ["phone.verified"]',
  );
  expect(probeOnly).not.toBe(standalone);
  const probeRejected = await runStartup(probeOnly);
  expect(probeRejected.exitCode).not.toBe(0);
  expect(probeRejected.stderr).toContain("bloody_auth_server: probe_only_config");
  expect(probeRejected.stderr).not.toContain(startupSecret);
}, { timeout: 600_000 });

it("codes mapped and serial schema, migrations and CLI parity", async () => {
  await runPair(codesMappedProfile, async (s) => {
    const origin = s.profile.origin;
    const phone = uniquePhone();
    const before = receiptStart();
    expect(
      (await s.a.post("/phone-number/send-otp", { phoneNumber: phone })).status,
    ).toBe(200);
    const code = await latestSmsOtp(phone, CODES_PHONE_TEMPLATE, before);
    const verified = await s.a.post("/phone-number/verify", {
      phoneNumber: phone,
      code,
    });
    expect(verified.status).toBe(200);
    const userRows = await rowsFor(
      s,
      "app_user",
      `"phone_number" = '${phone}'`,
      s.profile.schema,
    );
    expect(userRows).toHaveLength(1);
    expect(userRows[0]!.phone_number).toBe(phone);
    expect(userRows[0]!.phone_verified).toBe(true);
    expect(userRows[0]!.email_address).toBe(`temp-${phone}`);
    const verifiedBody = (await verified.json() as any) as {
      user: { phoneNumber: string; phoneNumberVerified: boolean };
    };
    expect(verifiedBody.user.phoneNumber).toBe(phone);
    expect(verifiedBody.user.phoneNumberVerified).toBe(true);
    const sessionCookie = cookieHeaderFromValues(setCookieValues(verified));
    const session = await s.a.request("/get-session", {
      method: "GET",
      credentials: "omit",
      headers: { origin, cookie: sessionCookie },
    });
    const sessionBody = (await session.json() as any) as {
      user: { phoneNumber: string; phoneNumberVerified: boolean };
    };
    expect(sessionBody.user.phoneNumber).toBe(phone);
    expect(sessionBody.user.phoneNumberVerified).toBe(true);
    await s.db.query(
      `ALTER TABLE "${s.profile.schema}"."app_user" ADD COLUMN "legacy_extra" text DEFAULT 'keep'`,
    );
    const updatePhone = uniquePhone();
    const updateBefore = receiptStart();
    expect(
      (await s.a.post("/phone-number/send-otp", { phoneNumber: updatePhone }))
        .status,
    ).toBe(200);
    const updateCode = await latestSmsOtp(
      updatePhone,
      CODES_PHONE_TEMPLATE,
      updateBefore,
    );
    const updated = await postJson(
      s.a,
      origin,
      "/phone-number/verify",
      { phoneNumber: updatePhone, code: updateCode, updatePhoneNumber: true },
      sessionCookie,
    );
    expect(updated.status).toBe(200);
    const preserved = await rowsFor(
      s,
      "app_user",
      `"phone_number" = '${updatePhone}'`,
      s.profile.schema,
    );
    expect(preserved).toHaveLength(1);
    expect(preserved[0]!.legacy_extra).toBe("keep");

    const schemaTool = await ensureSchemaTool();
    const configPath = join(
      "/tmp/opencode",
      `codes-mapped-schema-${randomBytes(6).toString("hex")}.toml`,
    );
    await writeFile(configPath, renderBloodHostConfig(s.profile), "utf8");
    const env: NodeJS.ProcessEnv = {
      ...process.env,
      BETTER_AUTH_URL: origin,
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
      expect(preview.stdout.trim()).toBe("");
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

  await runPair(codesSerialProfile, async (s) => {
    const phone = uniquePhone();
    const before = receiptStart();
    expect(
      (await s.a.post("/phone-number/send-otp", { phoneNumber: phone })).status,
    ).toBe(200);
    const code = await latestSmsOtp(phone, CODES_PHONE_TEMPLATE, before);
    const verified = await s.a.post("/phone-number/verify", {
      phoneNumber: phone,
      code,
    });
    expect(verified.status).toBe(200);
    const body = (await verified.json() as any) as {
      user: { id: string; phoneNumber: string; phoneNumberVerified: boolean };
    };
    expect(body.user.id).toMatch(/^\d+$/);
    expect(body.user.phoneNumberVerified).toBe(true);
    const schemaTool = await ensureSchemaTool();
    const configPath = join(
      "/tmp/opencode",
      `codes-serial-schema-${randomBytes(6).toString("hex")}.toml`,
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
      expect(preview.stdout.trim()).toBe("");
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

it("codes attempt budget zero edge semantics", async () => {
  await runPair(codesZeroAttemptsProfile, async (s) => {
    const phone = uniquePhone();
    const before = receiptStart();
    expect(
      (await s.a.post("/phone-number/send-otp", { phoneNumber: phone })).status,
    ).toBe(200);
    const code = await latestSmsOtp(phone, CODES_PHONE_TEMPLATE, before);
    const locked = await s.a.post("/phone-number/verify", {
      phoneNumber: phone,
      code,
    });
    expect(locked.status).toBe(403);
    expect((await locked.json() as any).code).toBe("TOO_MANY_ATTEMPTS");

    const email = uniqueEmail("zero-email");
    expect(
      (await s.a.post("/email-otp/send-verification-otp", {
        email,
        type: "sign-in",
      })).status,
    ).toBe(200);
    const signedIn = await s.a.post("/sign-in/email-otp", {
      email,
      otp: "123456",
    });
    expect(signedIn.status).toBe(200);

    const lockedEmail = uniqueEmail("zero-email-lock");
    expect(
      (await s.a.post("/email-otp/send-verification-otp", {
        email: lockedEmail,
        type: "sign-in",
      })).status,
    ).toBe(200);
    for (let attempt = 0; attempt < 3; attempt++) {
      const wrong = await s.a.post("/sign-in/email-otp", {
        email: lockedEmail,
        otp: "000000",
      });
      expect(wrong.status).toBe(400);
      expect((await wrong.json() as any).code).toBe("INVALID_OTP");
    }
    const emailLocked = await s.a.post("/sign-in/email-otp", {
      email: lockedEmail,
      otp: "123456",
    });
    expect(emailLocked.status).toBe(403);
    expect((await emailLocked.json() as any).code).toBe("TOO_MANY_ATTEMPTS");
  });
}, { timeout: 600_000 });

it("codes disabled sibling has no routes or schema", async () => {
  await runPair(codesDisabledProfile, async (s) => {
    const origin = s.profile.origin;
    const email = uniqueEmail("disabled");
    const send = await postJson(
      s.a,
      origin,
      "/email-otp/send-verification-otp",
      { email, type: "sign-in" },
    );
    expect(send.status).toBe(404);
    const signIn = await postJson(s.a, origin, "/sign-in/email-otp", {
      email,
      otp: "123456",
    });
    expect(signIn.status).toBe(404);
    const phoneSend = await postJson(s.a, origin, "/phone-number/send-otp", {
      phoneNumber: uniquePhone(),
    });
    expect(phoneSend.status).toBe(404);
    const phoneSignIn = await postJson(s.a, origin, "/sign-in/phone-number", {
      phoneNumber: uniquePhone(),
      password: syntheticPassword(),
    });
    expect(phoneSignIn.status).toBe(404);
    const userColumns = await s.db.query(
      `SELECT column_name FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'user' ORDER BY column_name`,
    );
    const names = (userColumns.rows as Array<{ column_name: string }>).map(
      (row) => row.column_name,
    );
    expect(names).not.toContain("phoneNumber");
    expect(names).not.toContain("phoneNumberVerified");

    const schemaTool = await ensureSchemaTool();
    const configPath = join(
      "/tmp/opencode",
      `codes-disabled-schema-${randomBytes(6).toString("hex")}.toml`,
    );
    await writeFile(configPath, renderBloodHostConfig(s.profile), "utf8");
    const env: NodeJS.ProcessEnv = {
      ...process.env,
      BETTER_AUTH_URL: origin,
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

      // Additive disabled -> enabled migration adds phone columns.
      const enabledPath = join(
        "/tmp/opencode",
        `codes-enabled-schema-${randomBytes(6).toString("hex")}.toml`,
      );
      await writeFile(enabledPath, renderBloodHostConfig(codesProfile), "utf8");
      try {
        const preview = spawnSync(schemaTool, ["preview", enabledPath], {
          cwd: join(process.cwd(), ".."),
          env,
          encoding: "utf8",
          timeout: 30_000,
        });
        expect(preview.status, preview.stderr).toBe(0);
        expect(preview.stdout).toContain('"phoneNumber"');
        expect(preview.stdout).toContain('"phoneNumberVerified"');
        const apply = spawnSync(schemaTool, ["apply", enabledPath], {
          cwd: join(process.cwd(), ".."),
          env,
          encoding: "utf8",
          timeout: 30_000,
        });
        expect(apply.status, apply.stderr).toBe(0);
        const recheck = spawnSync(schemaTool, ["check", enabledPath], {
          cwd: join(process.cwd(), ".."),
          env,
          encoding: "utf8",
          timeout: 30_000,
        });
        expect(recheck.status, recheck.stderr).toBe(0);
        const migrated = await s.db.query(
          `SELECT column_name FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'user'`,
        );
        const migratedNames = (
          migrated.rows as Array<{ column_name: string }>
        ).map((row) => row.column_name);
        expect(migratedNames).toContain("phoneNumber");
        expect(migratedNames).toContain("phoneNumberVerified");
      } finally {
        await rm(enabledPath, { force: true });
      }
    } finally {
      await rm(configPath, { force: true });
    }
  });
}, { timeout: 600_000 });

it("codes send-verification-otp origin and CSRF protection", async () => {
  await runPair(codesOriginProfile, async (s) => {
    const origin = s.profile.origin;
    const email = uniqueEmail("origin");
    const crossSite = await rawHttpPost(
      s.profile,
      "a",
      "/email-otp/send-verification-otp",
      {
        "content-type": "application/json",
        origin: "https://evil.example.test",
        "sec-fetch-site": "cross-site",
        "sec-fetch-mode": "navigate",
        "sec-fetch-dest": "document",
      },
      JSON.stringify({ email, type: "sign-in" }),
    );
    expect(crossSite.status).toBe(403);
    expect((JSON.parse(crossSite.body) as { code?: string }).code).toBe(
      "CROSS_SITE_NAVIGATION_LOGIN_BLOCKED",
    );
    const invalidOrigin = await s.a.request("/email-otp/send-verification-otp", {
      method: "POST",
      credentials: "omit",
      headers: {
        "content-type": "application/json",
        origin: "https://evil.example.test",
      },
      body: JSON.stringify({ email, type: "sign-in" }),
    });
    expect(invalidOrigin.status).toBe(403);
    expect((await invalidOrigin.json() as any).code).toBe("INVALID_ORIGIN");
    // Cookieless requests with no Origin or Fetch Metadata remain allowed
    // (server-to-server), matching pinned formCsrfMiddleware.
    const missingOrigin = await rawHttpPost(
      s.profile,
      "a",
      "/email-otp/send-verification-otp",
      { "content-type": "application/json" },
      JSON.stringify({ email, type: "sign-in" }),
    );
    expect(missingOrigin.status).toBe(200);
    const allowed = await postJson(
      s.a,
      origin,
      "/email-otp/send-verification-otp",
      { email, type: "sign-in" },
    );
    expect(allowed.status).toBe(200);
  });
}, { timeout: 600_000 });

it("codes disabled siblings omit routes and schema", async () => {
  await runPair(codesEmailOtpOnlyProfile, async (s) => {
    const origin = s.profile.origin;
    const phoneSend = await postJson(s.a, origin, "/phone-number/send-otp", {
      phoneNumber: uniquePhone(),
    });
    expect(phoneSend.status).toBe(404);
    const phoneSignIn = await postJson(
      s.a,
      origin,
      "/sign-in/phone-number",
      { phoneNumber: uniquePhone(), password: syntheticPassword() },
    );
    expect(phoneSignIn.status).toBe(404);
    const emailSend = await postJson(
      s.a,
      origin,
      "/email-otp/send-verification-otp",
      { email: uniqueEmail("email-only"), type: "sign-in" },
    );
    expect(emailSend.status).toBe(200);
    const columns = await s.db.query(
      `SELECT column_name FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'user'`,
    );
    const names = (columns.rows as Array<{ column_name: string }>).map(
      (row) => row.column_name,
    );
    expect(names).not.toContain("phoneNumber");
    expect(names).not.toContain("phoneNumberVerified");
  });
  await runPair(codesPhoneOnlyProfile, async (s) => {
    const origin = s.profile.origin;
    const emailSend = await postJson(
      s.a,
      origin,
      "/email-otp/send-verification-otp",
      { email: uniqueEmail("phone-only"), type: "sign-in" },
    );
    expect(emailSend.status).toBe(404);
    const signIn = await postJson(s.a, origin, "/sign-in/email-otp", {
      email: uniqueEmail("phone-only-signin"),
      otp: "123456",
    });
    expect(signIn.status).toBe(404);
    const phone = uniquePhone();
    const before = receiptStart();
    expect(
      (await s.a.post("/phone-number/send-otp", { phoneNumber: phone })).status,
    ).toBe(200);
    const code = await latestSmsOtp(phone, CODES_PHONE_TEMPLATE, before);
    expect(
      (await s.a.post("/phone-number/verify", {
        phoneNumber: phone,
        code,
      })).status,
    ).toBe(200);
    const columns = await s.db.query(
      `SELECT column_name FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'user'`,
    );
    const names = (columns.rows as Array<{ column_name: string }>).map(
      (row) => row.column_name,
    );
    expect(names).toContain("phoneNumber");
    expect(names).toContain("phoneNumberVerified");
  });
}, { timeout: 600_000 });

it("codes profile validation rejects malformed options", () => {
  const profile = referenceProfile(codesProfile);
  expect(profile.emailOtp?.otpLength).toBe(6);
  expect(profile.phoneNumber?.sendOTP?.template).toBe(CODES_PHONE_TEMPLATE);
  const expectBothReject = (candidate: Profile, pattern?: RegExp): void => {
    if (pattern) {
      expect(() => referenceProfile(candidate)).toThrow(pattern);
      expect(() => renderBloodHostConfig(candidate)).toThrow(pattern);
    } else {
      expect(() => referenceProfile(candidate)).toThrow();
      expect(() => renderBloodHostConfig(candidate)).toThrow();
    }
  };
  const expectBothAccept = (candidate: Profile): string => {
    expect(() => referenceProfile(candidate)).not.toThrow();
    return renderBloodHostConfig(candidate);
  };

  // Pinned numeric and generator options accepted by upstream are accepted
  // by both the profile parser and Blood config rendering/validation.
  const zeroLength = expectBothAccept({
    ...codesProfile,
    emailOtp: { otpLength: 0 },
  });
  expect(zeroLength).toContain("otp_length = 0");
  const largeNumeric = expectBothAccept({
    ...codesProfile,
    emailOtp: {
      ...codesProfile.emailOtp!,
      otpLength: 17,
      expiresIn: 400_000_000,
      allowedAttempts: 1001,
      rateLimit: { window: 90_000, max: 200_000 },
    },
    phoneNumber: {
      ...codesProfile.phoneNumber!,
      otpLength: 17,
      expiresIn: 400_000_000,
      allowedAttempts: 1001,
    },
  });
  expect(largeNumeric).toContain("otp_length = 17");
  expect(largeNumeric).toContain("expires_in = 400000000");
  expect(largeNumeric).toContain("allowed_attempts = 1001");
  expect(largeNumeric).toContain("rate_limit_window = 90000");
  expect(largeNumeric).toContain("rate_limit_max = 200000");
  const suffixRendered = expectBothAccept({
    ...codesProfile,
    emailOtp: {
      ...codesProfile.emailOtp!,
      generateOTP: { kind: "suffix", value: "99" },
    },
  });
  expect(suffixRendered).toContain('generate_kind = "suffix"');
  expect(suffixRendered).toContain('generate_value = "99"');

  // Fractional/negative numbers and malformed typed options are rejected
  // consistently by both profile validation and Blood config validation.
  for (const candidate of [
    { ...codesProfile, emailOtp: { otpLength: -1 } },
    { ...codesProfile, emailOtp: { otpLength: 1.5 } },
    { ...codesProfile, emailOtp: { expiresIn: -1 } },
    { ...codesProfile, emailOtp: { expiresIn: 2.5 } },
    { ...codesProfile, emailOtp: { allowedAttempts: -1 } },
    {
      ...codesProfile,
      emailOtp: { generateOTP: { kind: "fixed" as const } },
    },
    {
      ...codesProfile,
      emailOtp: {
        generateOTP: { kind: "default" as const, value: "123" },
      },
    },
    {
      ...codesProfile,
      phoneNumber: { phoneNumberValidator: { kind: "callback" as never } },
    },
    {
      ...codesProfile,
      phoneNumber: {
        phoneNumberValidator: { kind: "any" as const, value: "x" },
      },
    },
    {
      ...codesProfile,
      phoneNumber: {
        phoneNumberValidator: { kind: "prefix" as const },
      },
    },
    {
      ...codesProfile,
      phoneNumber: { verifyOTP: { kind: "fixed" as const } },
    },
    {
      ...codesProfile,
      phoneNumber: {
        verifyOTP: { kind: "default" as const, value: "654321" },
      },
    },
    {
      ...codesProfile,
      phoneNumber: {
        signUpOnVerification: {
          getTempEmail: { kind: "fixed" as const },
        },
      },
    },
  ] as Profile[]) {
    expectBothReject(candidate);
  }
  expectBothReject(
    {
      ...codesProfile,
      emailOtp: { sendVerificationOTP: { template: "missing.template" } },
    },
    /not configured/i,
  );
  expectBothReject(
    {
      ...codesProfile,
      phoneNumber: { sendOTP: { template: CODES_EMAIL_TEMPLATE } },
    },
    /sms template|channel/i,
  );
});

it("codes phone two-factor login challenge", async () => {
  await runPair(codesPhoneTwoFactorProfile, async (s) => {
    const origin = s.profile.origin;
    const phone = uniquePhone();
    const before = receiptStart();
    expect(
      (await s.a.post("/phone-number/send-otp", { phoneNumber: phone })).status,
    ).toBe(200);
    const code = await latestSmsOtp(phone, CODES_PHONE_TEMPLATE, before);
    const verified = await s.a.post("/phone-number/verify", {
      phoneNumber: phone,
      code,
    });
    expect(verified.status).toBe(200);
    const cookie = cookieHeaderFromValues(setCookieValues(verified));
    const password = syntheticPassword();
    const setPassword = (await s.a.direct("setPassword", {
      newPassword: password,
      cookie,
    })) as { status?: boolean };
    expect(setPassword.status).toBe(true);
    const enable = await postJson(
      s.a,
      origin,
      "/two-factor/enable",
      { password, method: "totp" },
      cookie,
    );
    expect(enable.status).toBe(200);
    const enrollment = (await enable.json() as any) as {
      method?: string;
      totpURI?: string;
    };
    expect(enrollment.method).toBe("totp");
    expect(typeof enrollment.totpURI).toBe("string");
    const confirm = await postJson(
      s.a,
      origin,
      "/two-factor/verify-totp",
      { code: totpFromUri(enrollment.totpURI!) },
      cookie,
    );
    expect(confirm.status).toBe(200);

    // Phone sign-in with password now requires a second factor.
    const login = await postJson(
      s.a,
      origin,
      "/sign-in/phone-number",
      { phoneNumber: phone, password },
      undefined,
    );
    expect(login.status).toBe(200);
    const loginBody = (await login.json() as any) as {
      twoFactorRedirect?: boolean;
      token?: string;
    };
    expect(loginBody.twoFactorRedirect).toBe(true);
    const loginCookies = setCookieValues(login);
    expect(loginCookies.has("better-auth.session_token")).toBe(false);
    expect(loginCookies.has("better-auth.two_factor")).toBe(true);
    const challengeCookie = cookieHeaderFromValues(loginCookies);
    const completed = await postJson(
      s.a,
      origin,
      "/two-factor/verify-totp",
      { code: totpFromUri(enrollment.totpURI!) },
      challengeCookie,
    );
    expect(completed.status).toBe(200);
    expect((await completed.json() as any).token.length).toBeGreaterThan(0);
  });
}, { timeout: 600_000 });

it("codes verification create-before veto preserves pinned error codes", async () => {
  await runPair(codesVetoProfile, async (s) => {
    const email = uniqueEmail("veto-email");
    const emits = sideEmitsEffects(s, s.a);
    if (emits) {
      const send = await s.a.post("/email-otp/send-verification-otp", {
        email,
        type: "sign-in",
      });
      expect(send.status).toBe(500);
      const sendBody = (await send.json() as any) as {
        code?: string;
        message?: string;
      };
      expect(sendBody.code).toBe("FAILED_TO_CREATE_VERIFICATION");
      expect(sendBody.message).toBe("Unable to create verification");
    } else {
      // Standalone production hosts withhold probe-only verification hooks.
      const send = await s.a.post("/email-otp/send-verification-otp", {
        email,
        type: "sign-in",
      });
      expect(send.status).toBe(200);
    }

    // Direct probe calls always run through the full probe config, including
    // the create.before veto on standalone hosts.
    const direct = (await s.a.direct(
      "emailOtp.facade.createVerificationOTP",
      { body: { email, type: "sign-in" } },
    )) as {
      ok: boolean;
      status?: number;
      code?: string;
      message?: string;
    };
    expect(direct.ok).toBe(false);
    expect(direct.status).toBe(500);
    expect(direct.code).toBe("FAILED_TO_CREATE_VERIFICATION");
    expect(direct.message).toBe("Unable to create verification");

    const phone = uniquePhone();
    const phoneSend = await s.a.post("/phone-number/send-otp", {
      phoneNumber: phone,
    });
    if (emits) {
      expect(phoneSend.status).toBe(500);
      const phoneBody = (await phoneSend.json() as any) as {
        code?: string;
        message?: string;
      };
      expect(phoneBody.code).toBe("FAILED_TO_CREATE_VERIFICATION");
      expect(phoneBody.message).toBe("Unable to create verification");
    } else {
      expect(phoneSend.status).toBe(200);
    }

    const resetEmail = uniqueEmail("veto-reset");
    await signUpWithCookie(s, s.a, resetEmail, FAST_TEST_PASSWORD);
    const resetBefore = receiptStart();
    const reset = await s.a.post("/email-otp/request-password-reset", {
      email: resetEmail,
    });
    expect(reset.status).toBe(200);
    expect((await reset.json() as any).success).toBe(true);
    if (emits) {
      expect(
        (sink?.receipts ?? [])
          .slice(resetBefore)
          .filter((receipt) => receipt.recipient === resetEmail).length,
      ).toBe(0);
    }

    const requireEmail = uniqueEmail("veto-require");
    const requirePassword = syntheticPassword();
    await signUpWithCookie(s, s.a, requireEmail, requirePassword);
    const requirePhone = uniquePhone();
    await s.db.query(
      `UPDATE "user" SET "phoneNumber" = $1, "phoneNumberVerified" = false WHERE "email" = $2`,
      [requirePhone, requireEmail],
    );
    const signIn = await s.a.post("/sign-in/phone-number", {
      phoneNumber: requirePhone,
      password: requirePassword,
    });
    if (emits) {
      expect(signIn.status).toBe(500);
      const signInBody = (await signIn.json() as any) as {
        code?: string;
        message?: string;
      };
      expect(signInBody.code).toBe("FAILED_TO_CREATE_VERIFICATION");
      expect(signInBody.message).toBe("Unable to create verification");
    } else {
      expect(signIn.status).toBe(401);
      expect((await signIn.json() as any).code).toBe("PHONE_NUMBER_NOT_VERIFIED");
    }
  });
}, { timeout: 600_000 });

it("codes pinned numeric option values and zero otp length semantics", async () => {
  await runPair(codesLargeNumericProfile, async (s) => {
    const email = uniqueEmail("large-numeric");
    const emailBefore = receiptStart();
    expect(
      (await s.a.post("/email-otp/send-verification-otp", {
        email,
        type: "sign-in",
      })).status,
    ).toBe(200);
    const otp = await latestEmailOtp(email, CODES_EMAIL_TEMPLATE, emailBefore);
    expect(otp).toMatch(/^\d{17}$/);
    const emailRows = await rowsFor(
      s,
      "verification",
      `identifier = 'sign-in-otp-${email}'`,
    );
    expect(emailRows).toHaveLength(1);
    expect(
      Date.parse(String(emailRows[0]!.expiresAt)) > Date.now() + 10 * 365 * 24 * 3600 * 1000,
    ).toBe(true);
    const signedIn = await s.b.post("/sign-in/email-otp", { email, otp });
    expect(signedIn.status).toBe(200);

    const phone = uniquePhone();
    const phoneBefore = receiptStart();
    expect(
      (await s.a.post("/phone-number/send-otp", { phoneNumber: phone })).status,
    ).toBe(200);
    const code = await latestSmsOtp(phone, CODES_PHONE_TEMPLATE, phoneBefore);
    expect(code).toMatch(/^\d{17}$/);
    const phoneRows = await rowsFor(
      s,
      "verification",
      `identifier = 'phone-number-otp-${phone}'`,
    );
    expect(phoneRows).toHaveLength(1);
    expect(
      Date.parse(String(phoneRows[0]!.expiresAt)) > Date.now() + 10 * 365 * 24 * 3600 * 1000,
    ).toBe(true);
    const verified = await s.b.post("/phone-number/verify", {
      phoneNumber: phone,
      code,
    });
    expect(verified.status).toBe(200);
  });

  await runPair(codesZeroOtpLengthProfile, async (s) => {
    const email = uniqueEmail("zero-length");
    const emailSend = await s.a.post("/email-otp/send-verification-otp", {
      email,
      type: "sign-in",
    });
    expect(emailSend.status).toBe(500);
    expect(await emailSend.text()).toBe("");
    expect(
      await rowsFor(
        s,
        "verification",
        `identifier = 'sign-in-otp-${email}'`,
      ),
    ).toHaveLength(0);
    const phone = uniquePhone();
    const phoneSend = await s.a.post("/phone-number/send-otp", {
      phoneNumber: phone,
    });
    expect(phoneSend.status).toBe(500);
    expect(
      await rowsFor(
        s,
        "verification",
        `identifier = 'phone-number-otp-${phone}'`,
      ),
    ).toHaveLength(0);
  });
}, { timeout: 600_000 });

it("codes email generator prefix and suffix kinds", async () => {
  await runPair(codesEmailPrefixProfile, async (s) => {
    const email = uniqueEmail("prefix-gen");
    const before = receiptStart();
    expect(
      (await s.a.post("/email-otp/send-verification-otp", {
        email,
        type: "sign-in",
      })).status,
    ).toBe(200);
    const otp = await latestEmailOtp(email, CODES_EMAIL_TEMPLATE, before);
    expect(otp).toMatch(/^12\d{6}$/);
    expect((await s.b.post("/sign-in/email-otp", { email, otp })).status).toBe(200);
  });
  await runPair(codesEmailSuffixProfile, async (s) => {
    const email = uniqueEmail("suffix-gen");
    const before = receiptStart();
    expect(
      (await s.a.post("/email-otp/send-verification-otp", {
        email,
        type: "sign-in",
      })).status,
    ).toBe(200);
    const otp = await latestEmailOtp(email, CODES_EMAIL_TEMPLATE, before);
    expect(otp).toMatch(/^\d{6}99$/);
    expect((await s.b.post("/sign-in/email-otp", { email, otp })).status).toBe(200);
  });
}, { timeout: 600_000 });

it("codes validateUserInfo gates email-OTP and phone sign-up", async () => {
  await runPair(codesValidateProfile, async (s) => {
    const email = uniqueEmail("validate-email");
    const before = receiptStart();
    expect(
      (await s.a.post("/email-otp/send-verification-otp", {
        email,
        type: "sign-in",
      })).status,
    ).toBe(200);
    const otp = await latestEmailOtp(email, CODES_EMAIL_TEMPLATE, before);
    const emailSignUp = await s.a.post("/sign-in/email-otp", { email, otp });
    expect(emailSignUp.status).toBe(403);
    const emailBody = (await emailSignUp.json() as any) as {
      code?: string;
      message?: string;
    };
    expect(emailBody.code).toBe("codes_signup_blocked");
    expect(emailBody.message).toBe("Codes signup blocked");
    expect(await rowsFor(s, "user", `"email" = '${email}'`)).toHaveLength(0);

    const phone = uniquePhone();
    const phoneBefore = receiptStart();
    expect(
      (await s.a.post("/phone-number/send-otp", { phoneNumber: phone })).status,
    ).toBe(200);
    const code = await latestSmsOtp(phone, CODES_PHONE_TEMPLATE, phoneBefore);
    const phoneSignUp = await s.a.post("/phone-number/verify", {
      phoneNumber: phone,
      code,
    });
    expect(phoneSignUp.status).toBe(403);
    const phoneBody = (await phoneSignUp.json() as any) as {
      code?: string;
      message?: string;
    };
    expect(phoneBody.code).toBe("codes_signup_blocked");
    expect(phoneBody.message).toBe("Codes signup blocked");
    expect(await rowsFor(s, "user", `"phoneNumber" = '${phone}'`)).toHaveLength(0);
  });
}, { timeout: 600_000 });

it("codes phone prefix verifyOTP mode", async () => {
  await runPair(codesPhonePrefixVerifyProfile, async (s) => {
    const phone = uniquePhone();
    const before = receiptStart();
    expect(
      (await s.a.post("/phone-number/send-otp", { phoneNumber: phone })).status,
    ).toBe(200);
    await latestSmsOtp(phone, CODES_PHONE_TEMPLATE, before);
    const wrong = await s.a.post("/phone-number/verify", {
      phoneNumber: phone,
      code: "123456",
    });
    expect(wrong.status).toBe(400);
    expect((await wrong.json() as any).code).toBe("INVALID_OTP");
    const verified = await s.a.post("/phone-number/verify", {
      phoneNumber: phone,
      code: "654999",
    });
    expect(verified.status).toBe(200);
    expect((await verified.json() as any).user.phoneNumberVerified).toBe(true);
  });
}, { timeout: 600_000 });

it("codes dont_remember marker honored by email-OTP and phone session issuance", async () => {
  await runPair(codesProfile, async (s) => {
    const origin = s.profile.origin;
    const marker = `better-auth.dont_remember=${signedCookieValue(
      "true",
      s.profile.keys.secret,
    )}`;
    const email = uniqueEmail("marker-signin");
    const before = receiptStart();
    expect(
      (await s.a.post("/email-otp/send-verification-otp", {
        email,
        type: "sign-in",
      })).status,
    ).toBe(200);
    const otp = await latestEmailOtp(email, CODES_EMAIL_TEMPLATE, before);
    const signedIn = await postJson(
      s.a,
      origin,
      "/sign-in/email-otp",
      { email, otp },
      marker,
    );
    expect(signedIn.status).toBe(200);
    assertSessionOnlyWithMarker(signedIn, "email-otp sign-in");
    const signInCookies = setCookieValues(signedIn);
    const sessionCookie = `better-auth.session_token=${signInCookies.get("better-auth.session_token")}`;

    // change-email reissues the session cookie honoring the marker.
    const newEmail = uniqueEmail("marker-change");
    const changeRequest = await postJson(
      s.a,
      origin,
      "/email-otp/request-email-change",
      { newEmail },
      `${sessionCookie}; ${marker}`,
    );
    expect(changeRequest.status).toBe(200);
    const changeOtp = await latestEmailOtp(
      newEmail,
      CODES_EMAIL_TEMPLATE,
      before,
    );
    const changed = await postJson(
      s.a,
      origin,
      "/email-otp/change-email",
      { newEmail, otp: changeOtp },
      `${sessionCookie}; ${marker}`,
    );
    expect(changed.status).toBe(200);
    assertSessionOnlyWithMarker(changed, "email-otp change-email");

    // Phone verify session issuance honors the marker.
    const phone = uniquePhone();
    const phoneBefore = receiptStart();
    expect(
      (await s.a.post("/phone-number/send-otp", { phoneNumber: phone })).status,
    ).toBe(200);
    const code = await latestSmsOtp(phone, CODES_PHONE_TEMPLATE, phoneBefore);
    const verified = await postJson(
      s.a,
      origin,
      "/phone-number/verify",
      { phoneNumber: phone, code },
      marker,
    );
    expect(verified.status).toBe(200);
    assertSessionOnlyWithMarker(verified, "phone verify");
  });

  await runPair(codesOverrideVerificationProfile, async (s) => {
    const origin = s.profile.origin;
    const marker = `better-auth.dont_remember=${signedCookieValue(
      "true",
      s.profile.keys.secret,
    )}`;
    const email = uniqueEmail("marker-verify");
    const signupBefore = receiptStart();
    await signUpWithCookie(s, s.a, email, FAST_TEST_PASSWORD);
    const before = receiptStart();
    expect(
      (await s.a.post("/email-otp/send-verification-otp", {
        email,
        type: "email-verification",
      })).status,
    ).toBe(200);
    const otp = await latestEmailOtp(email, CODES_EMAIL_TEMPLATE, before);
    expect(signupBefore).toBeLessThanOrEqual(before);
    const verified = await postJson(
      s.a,
      origin,
      "/email-otp/verify-email",
      { email, otp },
      marker,
    );
    expect(verified.status).toBe(200);
    const body = (await verified.json() as any) as { token?: string | null };
    expect(typeof body.token).toBe("string");
    expect(body.token?.length).toBeGreaterThan(0);
    assertSessionOnlyWithMarker(verified, "email-otp verify-email auto sign-in");
  });
}, { timeout: 600_000 });

it("codes reset password rollback keeps OTP usable", async () => {
  await runPair(codesProfile, async (s) => {
    const origin = s.profile.origin;
    const email = uniqueEmail("rollback-email");
    const password = syntheticPassword();
    await signUpWithCookie(s, s.a, email, password);
    const before = receiptStart();
    expect(
      (await s.a.post("/email-otp/request-password-reset", { email })).status,
    ).toBe(200);
    const otp = await latestEmailOtp(email, CODES_EMAIL_TEMPLATE, before);
    const newPassword = syntheticPassword();
    await s.db.query(
      `CREATE OR REPLACE FUNCTION codes_fail_account_update() RETURNS trigger AS $$ BEGIN RAISE EXCEPTION 'injected account update failure'; END; $$ LANGUAGE plpgsql`,
    );
    await s.db.query(
      `DROP TRIGGER IF EXISTS codes_fail_account_update ON "account"`,
    );
    await s.db.query(
      `CREATE TRIGGER codes_fail_account_update BEFORE UPDATE ON "account" FOR EACH ROW EXECUTE FUNCTION codes_fail_account_update()`,
    );
    try {
      const failed = await s.a.post("/email-otp/reset-password", {
        email,
        otp,
        password: newPassword,
      });
      expect(failed.status).toBe(500);
      expect(
        await rowsFor(
          s,
          "verification",
          `identifier = 'forget-password-otp-${email}'`,
        ),
      ).toHaveLength(1);
    } finally {
      await s.db.query(
        `DROP TRIGGER IF EXISTS codes_fail_account_update ON "account"`,
      );
    }
    const retried = await s.a.post("/email-otp/reset-password", {
      email,
      otp,
      password: newPassword,
    });
    expect(retried.status).toBe(200);
    const signedIn = await postJson(s.a, origin, "/sign-in/email", {
      email,
      password: newPassword,
    });
    expect(signedIn.status).toBe(200);

    const phone = uniquePhone();
    const phoneBefore = receiptStart();
    expect(
      (await s.a.post("/phone-number/send-otp", { phoneNumber: phone })).status,
    ).toBe(200);
    const code = await latestSmsOtp(phone, CODES_PHONE_TEMPLATE, phoneBefore);
    const verified = await s.a.post("/phone-number/verify", {
      phoneNumber: phone,
      code,
    });
    expect(verified.status).toBe(200);
    const phoneCookie = cookieHeaderFromValues(setCookieValues(verified));
    expect(
      ((await s.a.direct("setPassword", {
        newPassword: password,
        cookie: phoneCookie,
      })) as { status?: boolean }).status,
    ).toBe(true);
    const resetBefore = receiptStart();
    expect(
      (await s.a.post("/phone-number/request-password-reset", {
        phoneNumber: phone,
      })).status,
    ).toBe(200);
    const resetOtp = await latestSmsOtp(
      phone,
      CODES_PHONE_RESET_TEMPLATE,
      resetBefore,
    );
    const phoneNewPassword = syntheticPassword();
    await s.db.query(
      `CREATE TRIGGER codes_fail_account_update BEFORE UPDATE ON "account" FOR EACH ROW EXECUTE FUNCTION codes_fail_account_update()`,
    );
    try {
      const failed = await s.a.post("/phone-number/reset-password", {
        phoneNumber: phone,
        otp: resetOtp,
        newPassword: phoneNewPassword,
      });
      expect(failed.status).toBe(500);
      expect(
        await rowsFor(
          s,
          "verification",
          `identifier = 'phone-number-reset-${phone}'`,
        ),
      ).toHaveLength(1);
    } finally {
      await s.db.query(
        `DROP TRIGGER IF EXISTS codes_fail_account_update ON "account"`,
      );
    }
    const retriedPhone = await s.a.post("/phone-number/reset-password", {
      phoneNumber: phone,
      otp: resetOtp,
      newPassword: phoneNewPassword,
    });
    expect(retriedPhone.status).toBe(200);
  });
}, { timeout: 600_000 });

it("codes admin create-user phone drop and banned 2FA ordering", async () => {
  await runPair(codesPhoneTwoFactorAdminProfile, async (s) => {
    const origin = s.profile.origin;
    const adminEmail = uniqueEmail("phone-admin");
    const adminPassword = syntheticPassword();
    await signUpWithCookie(s, s.a, adminEmail, adminPassword);
    await s.db.query(
      `UPDATE "user" SET "role" = 'admin' WHERE "email" = $1`,
      [adminEmail],
    );
    const adminSignIn = await postJson(s.a, origin, "/sign-in/email", {
      email: adminEmail,
      password: adminPassword,
    });
    expect(adminSignIn.status).toBe(200);
    const adminCookie = cookieHeaderFromValues(setCookieValues(adminSignIn));
    const createdEmail = uniqueEmail("admin-created-phone");
    const droppedPhone = uniquePhone();
    const created = await postJson(
      s.a,
      origin,
      "/admin/create-user",
      {
        name: "Admin Created",
        email: createdEmail,
        password: syntheticPassword(),
        data: { phoneNumber: droppedPhone },
      },
      adminCookie,
    );
    expect(created.status).toBe(200);
    const createdBody = (await created.json() as any) as {
      user: { phoneNumber?: string | null; phoneNumberVerified?: boolean };
    };
    expect(createdBody.user.phoneNumber ?? null).toBeNull();
    expect(createdBody.user.phoneNumberVerified ?? false).toBe(false);
    const createdRows = await rowsFor(
      s,
      "user",
      `"email" = '${createdEmail}'`,
    );
    expect(createdRows).toHaveLength(1);
    expect(createdRows[0]!.phoneNumber).toBeNull();
    expect(createdRows[0]!.phoneNumberVerified).toBe(false);

    // Banned user with 2FA enabled gets BANNED_USER before any 2FA challenge.
    const phone = uniquePhone();
    const phoneBefore = receiptStart();
    expect(
      (await s.a.post("/phone-number/send-otp", { phoneNumber: phone })).status,
    ).toBe(200);
    const code = await latestSmsOtp(phone, CODES_PHONE_TEMPLATE, phoneBefore);
    const verified = await s.a.post("/phone-number/verify", {
      phoneNumber: phone,
      code,
    });
    expect(verified.status).toBe(200);
    const verifiedBody = (await verified.json() as any) as {
      user: { id: string };
    };
    const phoneCookie = cookieHeaderFromValues(setCookieValues(verified));
    const password = syntheticPassword();
    expect(
      ((await s.a.direct("setPassword", {
        newPassword: password,
        cookie: phoneCookie,
      })) as { status?: boolean }).status,
    ).toBe(true);
    const enable = await postJson(
      s.a,
      origin,
      "/two-factor/enable",
      { password, method: "totp" },
      phoneCookie,
    );
    expect(enable.status).toBe(200);
    const enrollment = (await enable.json() as any) as { totpURI?: string };
    expect(typeof enrollment.totpURI).toBe("string");
    const confirm = await postJson(
      s.a,
      origin,
      "/two-factor/verify-totp",
      { code: totpFromUri(enrollment.totpURI!) },
      phoneCookie,
    );
    expect(confirm.status).toBe(200);
    await s.db.query(
      `UPDATE "user" SET "banned" = true WHERE "id" = $1`,
      [verifiedBody.user.id],
    );
    const banned = await postJson(
      s.a,
      origin,
      "/sign-in/phone-number",
      { phoneNumber: phone, password },
      undefined,
    );
    expect(banned.status).toBe(403);
    expect((await banned.json() as any).code).toBe("BANNED_USER");
    const bannedCookies = banned.headers.getSetCookie();
    expect(
      bannedCookies.some((entry) =>
        entry.startsWith("better-auth.two_factor="),
      ),
    ).toBe(false);
    expect(
      bannedCookies.some((entry) =>
        entry.startsWith("better-auth.session_token="),
      ),
    ).toBe(false);

    // Banned email/username sign-in with 2FA enabled also returns BANNED_USER
    // before issuing a challenge or consuming a backup code.
    const bannedEmail = uniqueEmail("banned-2fa-email");
    const bannedUsername = `banned_${randomBytes(3).toString("hex")}`;
    const bannedPassword = syntheticPassword();
    const bannedSignup = await postJson(s.a, origin, "/sign-up/email", {
      name: "Banned Two Factor",
      email: bannedEmail,
      username: bannedUsername,
      password: bannedPassword,
    });
    expect(bannedSignup.status).toBe(200);
    const bannedSignupBody = (await bannedSignup.json() as any) as {
      user: { id: string };
    };
    const bannedSignupCookie = cookieHeaderFromValues(
      setCookieValues(bannedSignup),
    );
    const bannedEnable = await postJson(
      s.a,
      origin,
      "/two-factor/enable",
      { password: bannedPassword, method: "totp" },
      bannedSignupCookie,
    );
    expect(bannedEnable.status).toBe(200);
    const bannedEnrollment = (await bannedEnable.json() as any) as {
      totpURI?: string;
      backupCodes?: string[];
    };
    expect(typeof bannedEnrollment.totpURI).toBe("string");
    expect(bannedEnrollment.backupCodes).toHaveLength(10);
    const bannedConfirm = await postJson(
      s.a,
      origin,
      "/two-factor/verify-totp",
      { code: totpFromUri(bannedEnrollment.totpURI!) },
      bannedSignupCookie,
    );
    expect(bannedConfirm.status).toBe(200);
    await s.db.query(
      `UPDATE "user" SET "banned" = true WHERE "id" = $1`,
      [bannedSignupBody.user.id],
    );
    for (const [label, path, body] of [
      [
        "email",
        "/sign-in/email",
        { email: bannedEmail, password: bannedPassword },
      ],
      [
        "username",
        "/sign-in/username",
        { username: bannedUsername, password: bannedPassword },
      ],
    ] as const) {
      const rejected = await postJson(s.a, origin, path, body);
      expect(rejected.status, label).toBe(403);
      expect((await rejected.json() as any).code, label).toBe("BANNED_USER");
      const rejectedCookies = rejected.headers.getSetCookie();
      expect(
        rejectedCookies.some((entry) =>
          entry.startsWith("better-auth.two_factor="),
        ),
        label,
      ).toBe(false);
      expect(
        rejectedCookies.some((entry) =>
          entry.startsWith("better-auth.session_token="),
        ),
        label,
      ).toBe(false);
    }
    // Banned email-OTP sign-in also fails before issuing a session cookie.
    const bannedOtpEmail = uniqueEmail("banned-email-otp");
    const bannedOtpPassword = syntheticPassword();
    await signUpWithCookie(s, s.a, bannedOtpEmail, bannedOtpPassword);
    await s.db.query(
      `UPDATE "user" SET "emailVerified" = true WHERE "email" = $1`,
      [bannedOtpEmail],
    );
    const bannedOtpBefore = receiptStart();
    expect(
      (await s.a.post("/email-otp/send-verification-otp", {
        email: bannedOtpEmail,
        type: "sign-in",
      })).status,
    ).toBe(200);
    const bannedOtp = await latestEmailOtp(
      bannedOtpEmail,
      CODES_EMAIL_TEMPLATE,
      bannedOtpBefore,
    );
    await s.db.query(
      `UPDATE "user" SET "banned" = true WHERE "email" = $1`,
      [bannedOtpEmail],
    );
    const bannedOtpSignIn = await postJson(
      s.a,
      origin,
      "/sign-in/email-otp",
      { email: bannedOtpEmail, otp: bannedOtp },
    );
    expect(bannedOtpSignIn.status).toBe(403);
    expect((await bannedOtpSignIn.json() as any).code).toBe("BANNED_USER");
    expect(
      bannedOtpSignIn.headers
        .getSetCookie()
        .some((entry) => entry.startsWith("better-auth.session_token=")),
    ).toBe(false);
    await s.db.query(
      `UPDATE "user" SET "banned" = false WHERE "id" = $1`,
      [bannedSignupBody.user.id],
    );
    const unbannedChallenge = await postJson(s.a, origin, "/sign-in/email", {
      email: bannedEmail,
      password: bannedPassword,
    });
    expect(unbannedChallenge.status).toBe(200);
    expect(
      ((await unbannedChallenge.json()) as { twoFactorRedirect?: boolean })
        .twoFactorRedirect,
    ).toBe(true);
    const unbannedVerify = await postJson(
      s.a,
      origin,
      "/two-factor/verify-backup-code",
      { code: bannedEnrollment.backupCodes![0]! },
      cookieHeaderFromValues(setCookieValues(unbannedChallenge)),
    );
    expect(unbannedVerify.status).toBe(200);
    expect(
      typeof ((await unbannedVerify.json()) as { token?: string }).token,
    ).toBe("string");
  });
}, { timeout: 600_000 });

it("codes verification update hooks effects, mutation, veto and no-update", async () => {
  const waitForHooks = async (
    s: Pair,
    predicate: (names: string[]) => boolean,
  ): Promise<string[]> => {
    const deadline = Date.now() + 3000;
    let names: string[] = [];
    while (Date.now() <= deadline) {
      const trace = await record(s);
      names = trace.effects.hooks
        .filter((hook) => hook.peer === "a")
        .map((hook) => hook.name);
      if (predicate(names)) break;
      await new Promise((resolve) => setTimeout(resolve, 20));
    }
    return names;
  };

  await runPair(codesUpdateHooksProfile, async (s) => {
    const emits = sideEmitsEffects(s, s.a);
    const email = uniqueEmail("update-hooks");
    const before = receiptStart();
    expect(
      (await s.a.post("/email-otp/send-verification-otp", {
        email,
        type: "sign-in",
      })).status,
    ).toBe(200);
    const first = await latestEmailOtp(email, CODES_EMAIL_TEMPLATE, before);
    const secondBefore = receiptStart();
    const resend = await s.a.post("/email-otp/send-verification-otp", {
      email,
      type: "sign-in",
    });
    expect(resend.status).toBe(200);
    const second = await latestEmailOtp(
      email,
      CODES_EMAIL_TEMPLATE,
      secondBefore,
    );
    expect(second).toBe(first);
    const emailRow = (await s.db.query(
      'SELECT "id", "expiresAt", "value" FROM "public"."verification" WHERE "identifier" = $1',
      [`sign-in-otp-${email}`],
    )).rows[0] as { id: string; expiresAt: string | Date; value: string };
    expect(emailRow).toBeDefined();
    if (emits) {
      expect(new Date(emailRow.expiresAt).toISOString()).toBe(
        "2035-01-01T00:00:00.000Z",
      );
      const names = await waitForHooks(
        s,
        (list) =>
          list.includes("verification.update.before") &&
          list.includes("verification.update.after"),
      );
      expect(names).toContain("verification.update.before");
      expect(names).toContain("verification.update.after");
      const trace = await record(s);
      const afterHook = trace.effects.hooks.find(
        (hook) =>
          hook.peer === "a" && hook.name === "verification.update.after",
      );
      const afterRow = (afterHook?.data as {
        verification?: { expiresAt?: string };
      } | undefined)?.verification;
      expect(afterRow?.expiresAt).toBe("2035-01-01T00:00:00.000Z");
    } else {
      expect(new Date(emailRow.expiresAt).toISOString()).not.toBe(
        "2035-01-01T00:00:00.000Z",
      );
    }

    // Phone-shaped update write-back through the same verification update path.
    const phone = uniquePhone();
    const phoneIdentifier = `phone-number-otp-${phone}`;
    const saved = (await s.a.direct("saveVerification", {
      id: `phone-update-${randomBytes(6).toString("hex")}`,
      identifier: phoneIdentifier,
      value: "111111:0",
      expiresAt: new Date(Date.now() + 300_000).toISOString(),
      createdAt: new Date(Date.now() - 1_000).toISOString(),
      updatedAt: new Date(Date.now() - 1_000).toISOString(),
    })) as { id: string } | null;
    expect(saved?.id).toBeTruthy();
    const updated = (await s.a.direct("updateVerification", {
      identifier: phoneIdentifier,
      data: {
        value: "222222:0",
        expiresAt: new Date(Date.now() + 600_000).toISOString(),
        createdAt: new Date().toISOString(),
      },
    })) as { expiresAt?: string } | null;
    expect(updated).not.toBeNull();
    const phoneRow = (await s.db.query(
      'SELECT "value", "expiresAt" FROM "public"."verification" WHERE "id" = $1',
      [saved!.id],
    )).rows[0] as { value: string; expiresAt: string | Date };
    expect(phoneRow.value).toBe("222222:0");
    // Direct probe calls run on the probe host with the full profile fixture,
    // so update hook effects and mutation apply in both host modes.
    expect(updated!.expiresAt).toBe("2035-01-01T00:00:00.000Z");
    expect(new Date(phoneRow.expiresAt).toISOString()).toBe(
      "2035-01-01T00:00:00.000Z",
    );

    // No row updated -> before hook runs, update.after does not, result null.
    const beforeMissingTrace = await record(s);
    const beforeMissing = beforeMissingTrace.effects.hooks.filter(
      (hook) =>
        hook.peer === "a" && hook.name === "verification.update.before",
    ).length;
    const afterBeforeMissing = beforeMissingTrace.effects.hooks.filter(
      (hook) =>
        hook.peer === "a" && hook.name === "verification.update.after",
    ).length;
    const missing = await s.a.direct("updateVerification", {
      identifier: `missing-update-${randomBytes(6).toString("hex")}`,
      data: { expiresAt: "2036-01-01T00:00:00.000Z" },
    });
    expect(missing).toBeNull();
    await waitForHooks(
      s,
      (list) =>
        list.filter((name) => name === "verification.update.before").length >
        beforeMissing,
    );
    const afterMissingTrace = await record(s);
    const beforeCount = afterMissingTrace.effects.hooks.filter(
      (hook) =>
        hook.peer === "a" && hook.name === "verification.update.before",
    ).length;
    expect(beforeCount).toBeGreaterThan(beforeMissing);
    const afterCount = afterMissingTrace.effects.hooks.filter(
      (hook) =>
        hook.peer === "a" && hook.name === "verification.update.after",
    ).length;
    expect(afterCount).toBe(afterBeforeMissing);

    // Direct update veto prevents the write and update.after. The veto hook
    // matches a unique value marker so the same profile exercises both
    // data-mutation and veto semantics in one all-pairings run.
    const vetoPhone = uniquePhone();
    const vetoIdentifier = `phone-number-otp-${vetoPhone}`;
    const vetoId = `phone-veto-${randomBytes(6).toString("hex")}`;
    const vetoSaved = (await s.a.direct("saveVerification", {
      id: vetoId,
      identifier: vetoIdentifier,
      value: "333333:0",
      expiresAt: new Date(Date.now() + 300_000).toISOString(),
      createdAt: new Date(Date.now() - 1_000).toISOString(),
      updatedAt: new Date(Date.now() - 1_000).toISOString(),
    })) as { id: string } | null;
    expect(vetoSaved?.id).toBe(vetoId);
    const afterBeforeVeto = (await record(s)).effects.hooks.filter(
      (hook) =>
        hook.peer === "a" && hook.name === "verification.update.after",
    ).length;
    const vetoed = await s.a.direct("updateVerification", {
      identifier: vetoIdentifier,
      data: {
        value: "VETO-ME",
        expiresAt: new Date(Date.now() + 600_000).toISOString(),
      },
    });
    const vetoRow = (await s.db.query(
      'SELECT "value" FROM "public"."verification" WHERE "id" = $1',
      [vetoId],
    )).rows[0] as { value: string };
    expect(vetoed).toBeNull();
    expect(vetoRow.value).toBe("333333:0");
    const vetoTrace = await record(s);
    expect(
      vetoTrace.effects.hooks.filter(
        (hook) =>
          hook.peer === "a" && hook.name === "verification.update.after",
      ).length,
    ).toBe(afterBeforeVeto);
  });


}, { timeout: 600_000 });

it("codes email verification and password-reset hook effects", async () => {
  await runPair(codesHooksProfile, async (s) => {
    const origin = s.profile.origin;
    const email = uniqueEmail("hooks");
    const password = syntheticPassword();
    await signUpWithCookie(s, s.a, email, password);
    const before = receiptStart();
    expect(
      (await s.a.post("/email-otp/send-verification-otp", {
        email,
        type: "email-verification",
      })).status,
    ).toBe(200);
    const otp = await latestEmailOtp(email, CODES_EMAIL_TEMPLATE, before);
    const verified = await s.a.post("/email-otp/verify-email", {
      email,
      otp,
    });
    expect(verified.status).toBe(200);
    const resetBefore = receiptStart();
    expect(
      (await s.a.post("/email-otp/request-password-reset", { email })).status,
    ).toBe(200);
    const resetOtp = await latestEmailOtp(
      email,
      CODES_EMAIL_TEMPLATE,
      resetBefore,
    );
    const reset = await s.a.post("/email-otp/reset-password", {
      email,
      otp: resetOtp,
      password: syntheticPassword(),
    });
    expect(reset.status).toBe(200);
    const sideA = s.pairing.a === "upstream" || s.pairing.bloodMode === "embedded";
    if (sideA) {
      const expected = [
        "email.verification.before",
        "email.verification.after",
        "password.reset",
        "verification.create.after",
        "verification.delete.after",
      ];
      const deadline = Date.now() + 3000;
      let trace = await record(s);
      while (Date.now() <= deadline) {
        const names = new Set(trace.effects.hooks.map((hook) => hook.name));
        if (expected.every((name) => names.has(name))) break;
        await new Promise((resolve) => setTimeout(resolve, 20));
        trace = await record(s);
      }
      const names = new Set(trace.effects.hooks.map((hook) => hook.name));
      for (const name of expected) {
        expect(names.has(name), name).toBe(true);
      }
      for (const name of [
        "email.verification.before",
        "email.verification.after",
        "password.reset",
      ]) {
        const hook = trace.effects.hooks.find((entry) => entry.name === name);
        const payload = hook?.data as { user?: { email?: string; emailVerified?: boolean } };
        expect(payload.user?.email).toBe(email);
      }
      const verifiedHook = trace.effects.hooks.find(
        (entry) => entry.name === "email.verification.after",
      );
      expect(
        (verifiedHook?.data as { user?: { emailVerified?: boolean } }).user
          ?.emailVerified,
      ).toBe(true);
      for (const name of [
        "verification.create.after",
        "verification.delete.after",
      ]) {
        const hook = trace.effects.hooks.find((entry) => entry.name === name);
        const verification = (hook?.data as {
          verification?: { id?: string; expiresAt?: string; createdAt?: string };
        })?.verification;
        expect(typeof verification?.id).toBe("string");
        expect(verification?.id?.length).toBeGreaterThan(0);
        expect(Number.isNaN(Date.parse(String(verification?.expiresAt)))).toBe(false);
        expect(Number.isNaN(Date.parse(String(verification?.createdAt)))).toBe(false);
      }
    }
    expect(origin).toBeTruthy();
  });
}, { timeout: 600_000 });
