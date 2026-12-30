import { spawn, spawnSync } from "node:child_process";
import { createHmac, randomBytes } from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { afterAll, beforeAll, expect, it } from "bun:test";
import { renderBloodHostConfig } from "../harness/blood.js";
import {
  closeDatabaseFixture,
  withDatabase,
} from "../harness/database.js";
import {
  generateDeliveryCertificates,
  startDeliverySink,
  type DeliveryCertificates,
  type DeliverySink,
} from "../harness/delivery-sink.js";
import {
  canFastSeedProfile,
  FAST_TEST_PASSWORD,
  seedAuthenticatedUser,
} from "../harness/fast-seed.js";
import { runPair, scenario, type Pair, type Side } from "../harness/pair.js";
import { migrateReference } from "../harness/peer.js";
import { ensureBloodHosts, ensureSchemaTool } from "../harness/probes.js";
import { referenceProfile } from "../harness/profile.js";
import {
  TWO_FACTOR_ENV,
  TWO_FACTOR_TEMPLATE,
  twoFactorCustomTableProfile,
  twoFactorDisabledProfile,
  twoFactorEncryptedOtpProfile,
  twoFactorHashedOtpProfile,
  twoFactorLockoutProfile,
  twoFactorPasswordlessProfile,
  twoFactorMappedProfile,
  twoFactorPlainBackupProfile,
  twoFactorProfile,
  twoFactorNoOtpProfile,
  twoFactorShortAgeProfile,
  twoFactorSkipProfile,
  twoFactorTotpDisabledProfile,
} from "../profiles/two_factor.js";

let certs: DeliveryCertificates | null = null;
let sink: DeliverySink | null = null;
let emailToken = "";

beforeAll(async () => {
  certs = await generateDeliveryCertificates();
  emailToken = randomBytes(24).toString("hex");
  sink = await startDeliverySink({
    certPem: certs.serverCertPem,
    keyPem: certs.serverKeyPem,
    tokens: { email: emailToken },
  });
  process.env[TWO_FACTOR_ENV.emailUrl] = `${sink.url}/email`;
  process.env[TWO_FACTOR_ENV.emailToken] = emailToken;
  process.env[TWO_FACTOR_ENV.trustRoots] = certs.caPath;
});

afterAll(async () => {
  const errors: unknown[] = [];
  for (const key of Object.values(TWO_FACTOR_ENV)) delete process.env[key];
  for (const close of [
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

function hotp(key: Buffer, counter: number, digits: number): string {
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

function totpFromUri(
  uri: string,
  timeMs: number = Date.now(),
): string {
  const parsed = new URL(uri);
  const secret = parsed.searchParams.get("secret");
  if (!secret) throw new Error("totp URI missing secret");
  const digits = Number(parsed.searchParams.get("digits") ?? "6");
  const period = Number(parsed.searchParams.get("period") ?? "30");
  const key = base32Decode(secret);
  const counter = Math.floor(timeMs / 1000 / period);
  return hotp(key, counter, digits);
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

async function signUpAndIn(
  s: Pair,
  email: string,
  password: string,
  name = "Two Factor User",
  options: { liveHttp?: boolean } = {},
): Promise<Response> {
  if (!options.liveHttp && canFastSeedProfile(s.profile)) {
    const seeded = await seedAuthenticatedUser(s, {
      email,
      password,
      name,
      emailVerified: false,
      populateJar: s.a,
    });
    return new Response(
      JSON.stringify({
        token: seeded.token,
        user: {
          id: seeded.userId,
          email: seeded.email,
          name: seeded.name,
          emailVerified: false,
        },
      }),
      {
        status: 200,
        headers: {
          "content-type": "application/json",
          "set-cookie": seeded.setCookieHeader,
        },
      },
    );
  }
  const signup = await postJson(s.a, s.profile.origin, "/sign-up/email", {
    name,
    email,
    password,
  });
  expect(signup.status).toBe(200);
  return await postJson(s.a, s.profile.origin, "/sign-in/email", {
    email,
    password,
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
    if (value.length === 0) map.delete(name);
    else map.set(name, value);
  }
  return map;
}

function cookieHeaderFromValues(values: Map<string, string>): string {
  return [...values.entries()].map(([name, value]) => `${name}=${value}`).join("; ");
}

function withoutCookieName(cookie: string, name: string): string {
  return cookie
    .split(";")
    .map((part) => part.trim())
    .filter((part) => part.length > 0 && !part.startsWith(`${name}=`))
    .join("; ");
}

function cookieValueFromHeader(cookie: string, name: string): string {
  for (const part of cookie.split(";")) {
    const trimmed = part.trim();
    if (trimmed.startsWith(`${name}=`)) {
      return trimmed.slice(name.length + 1);
    }
  }
  return "";
}

async function rowsFor(
  s: Pair,
  table: string,
  where = "",
): Promise<Array<Record<string, unknown>>> {
  const result = await s.db.query(
    `SELECT * FROM "public"."${table}"${where ? ` WHERE ${where}` : ""} ORDER BY 1`,
  );
  return result.rows as Array<Record<string, unknown>>;
}

async function latestOtpFor(
  recipient: string,
  since = 0,
): Promise<string> {
  const all = sink?.receipts ?? [];
  for (let index = all.length - 1; index >= since; index--) {
    const receipt = all[index]!;
    if (
      receipt.recipient !== recipient ||
      receipt.template !== TWO_FACTOR_TEMPLATE ||
      receipt.body.length === 0
    ) {
      continue;
    }
    const match = /(\d{6})/.exec(receipt.body);
    if (match) return match[1]!;
  }
  throw new Error("two-factor OTP delivery receipt missing");
}

async function clearTables(s: Pair): Promise<void> {
  const tables = await s.db.query(
    "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public' AND table_type = 'BASE TABLE' ORDER BY table_name",
  );
  const names = (tables.rows as Array<{ table_name: string }>).map(
    (row) => `"public"."${row.table_name.replaceAll('"', '""')}"`,
  );
  if (names.length > 0) {
    await s.db.query(`TRUNCATE ${names.join(", ")} CASCADE`);
  }
}

scenario("two_factor", async (s) => {
  await clearTables(s);
  const email = `two-factor-${randomBytes(6).toString("hex")}@example.test`;
  const password = FAST_TEST_PASSWORD;
  const signIn = await signUpAndIn(s, email, password);
  expect(signIn.status).toBe(200);

  const enable = await postJson(s.a, s.profile.origin, "/two-factor/enable", {
    password,
    method: "totp",
  });
  expect(enable.status).toBe(200);
  const enrollment = (await enable.json()) as {
    method?: string;
    totpURI?: string;
    backupCodes?: string[];
  };
  expect(enrollment.method).toBe("totp");
  expect(typeof enrollment.totpURI).toBe("string");
  expect(enrollment.totpURI).toMatch(/^otpauth:\/\/totp\//);
  expect(enrollment.backupCodes).toHaveLength(10);
  const code = enrollment.backupCodes![0]!;
  expect(code).toMatch(/^[A-Za-z0-9]{5}-[A-Za-z0-9]{5}$/);
  const usersBefore = await rowsFor(s, "user");
  expect(usersBefore).toHaveLength(1);
  const user = usersBefore[0]!;
  expect(user.twoFactorEnabled).toBe(false);
  const factorRows = await rowsFor(s, "twoFactor");
  expect(factorRows).toHaveLength(1);
  expect(factorRows[0]!.verified).toBe(false);
  expect(factorRows[0]!.secret).not.toContain(
    new URL(enrollment.totpURI!).searchParams.get("secret") ?? "missing",
  );

  const confirmCode = totpFromUri(enrollment.totpURI!);
  const confirm = await postJson(s.a, s.profile.origin, "/two-factor/verify-totp", {
    code: confirmCode,
  });
  expect(confirm.status).toBe(200);
  const sessionAfterConfirm = (await (await s.b.get("/get-session")).json()) as {
    user?: { twoFactorEnabled?: boolean };
  };
  expect(sessionAfterConfirm.user?.twoFactorEnabled).toBe(true);
  const factorAfter = await rowsFor(s, "twoFactor");
  expect(factorAfter[0]!.verified).toBe(true);

  const signOut = await postJson(s.a, s.profile.origin, "/sign-out", {});
  expect(signOut.status).toBe(200);

  const login = await postJson(s.a, s.profile.origin, "/sign-in/email", {
    email,
    password,
  });
  expect(login.status).toBe(200);
  expect(await login.json()).toEqual({
    twoFactorRedirect: true,
    twoFactorMethods: ["totp", "otp"],
  });
  expect(await (await s.b.get("/get-session")).json()).toBeNull();
  expect(await rowsFor(s, "session")).toHaveLength(0);
  const loginCookies = setCookieValues(login);
  expect(loginCookies.has("better-auth.session_token")).toBe(false);
  expect(loginCookies.has("better-auth.two_factor")).toBe(true);

  const attempts = await Promise.all(
    [s.a, s.b].map((side) =>
      side.post("/two-factor/verify-backup-code", { code }),
    ),
  );
  expect(attempts.filter((r) => r.ok)).toHaveLength(1);
  expect(await rowsFor(s, "session")).toHaveLength(1);
  const signedIn = await s.b.get("/get-session");
  expect(signedIn.status).toBe(200);
  expect(await signedIn.json()).not.toBeNull();

  const view = (await s.a.direct("twoFactor.facade.viewBackupCodes", {
    body: { userId: user.id },
  })) as {
    ok: boolean;
    status: number;
    value?: { status?: boolean; backupCodes?: string[] };
  };
  expect(view.ok).toBe(true);
  expect(view.status).toBe(200);
  expect(view.value?.status).toBe(true);
  expect(view.value?.backupCodes).toHaveLength(9);
  expect(view.value?.backupCodes).not.toContain(code);

  // disableSession consumes the backup code without issuing a session/cookie.
  expect((await postJson(s.a, s.profile.origin, "/sign-out", {})).status).toBe(200);
  const disableSessionLogin = await postJson(s.a, s.profile.origin, "/sign-in/email", {
    email,
    password,
  });
  expect(disableSessionLogin.status).toBe(200);
  const noSession = await s.a.post("/two-factor/verify-backup-code", {
    code: enrollment.backupCodes![1]!,
    disableSession: true,
  });
  expect(noSession.status).toBe(200);
  const noSessionBody = (await noSession.json()) as {
    token?: string;
    user?: { email?: string; twoFactorEnabled?: boolean };
  };
  expect(noSessionBody.token).toBeUndefined();
  expect(noSessionBody.user?.email).toBe(email);
  expect(noSessionBody.user?.twoFactorEnabled).toBe(true);
  expect(setCookieValues(noSession).has("better-auth.session_token")).toBe(false);
  expect(await rowsFor(s, "session")).toHaveLength(0);
});

scenario("two_factor session middleware parity", async (s) => {
  await clearTables(s);
  const origin = s.profile.origin;
  const dueAt = () => new Date(Date.now() + 86_400_000).toISOString();
  const sessionRowFor = async (
    token: string,
  ): Promise<Record<string, unknown>> => {
    const result = await s.db.query(
      'SELECT * FROM "public"."session" WHERE "token" = $1',
      [token],
    );
    expect(result.rows).toHaveLength(1);
    return result.rows[0] as Record<string, unknown>;
  };
  const sessionExpiry = async (token: string): Promise<number> =>
    new Date(String((await sessionRowFor(token)).expiresAt)).getTime();
  const setDue = async (token: string): Promise<void> => {
    await s.db.query(
      'UPDATE "public"."session" SET "expiresAt" = $2 WHERE "token" = $1',
      [token, dueAt()],
    );
  };
  const tokenFromCookie = (cookie: string): string =>
    cookieValueFromHeader(cookie, "better-auth.session_token").split(".")[0]!;
  const createUser = async (label: string) => {
    const email = `${label}-${randomBytes(6).toString("hex")}@example.test`;
    const password = FAST_TEST_PASSWORD;
    const signIn = await signUpAndIn(s, email, password);
    expect(signIn.status).toBe(200);
    const cookie = cookieHeaderFromValues(setCookieValues(signIn));
    const token = tokenFromCookie(cookie);
    return { email, password, cookie, token };
  };
  const cookieLabels = (response: Response): string[] =>
    response.headers.getSetCookie().map((entry) => {
      if (entry.startsWith("better-auth.session_token=")) return "token";
      if (entry.startsWith("better-auth.session_data=")) return "data";
      return "other";
    });

  // Management route: due session refreshes DB expiry and emits replacement
  // session_token + session_data headers (cookie cache stripped so both hosts
  // perform the authoritative read).
  const managed = await createUser("due-manage");
  const managedCookie = withoutCookieName(managed.cookie, "better-auth.session_data");
  await setDue(managed.token);
  const enabled = await postJson(
    s.a,
    origin,
    "/two-factor/enable",
    { password: managed.password, method: "totp" },
    { cookie: managedCookie },
  );
  expect(enabled.status).toBe(200);
  expect(
    enabled.headers
      .getSetCookie()
      .some((entry) => entry.startsWith("better-auth.session_token=")),
  ).toBe(true);
  expect(
    enabled.headers
      .getSetCookie()
      .some((entry) => entry.startsWith("better-auth.session_data=")),
  ).toBe(true);
  expect(await sessionExpiry(managed.token)).toBeGreaterThan(
    Date.now() + 6 * 86_400_000,
  );

  // Fresh management route emits the session cache header.
  const cached = await createUser("cache-manage");
  const cachedCookie = withoutCookieName(cached.cookie, "better-auth.session_data");
  const freshEnable = await postJson(
    s.a,
    origin,
    "/two-factor/enable",
    { password: cached.password, method: "totp" },
    { cookie: cachedCookie },
  );
  expect(freshEnable.status).toBe(200);
  expect(cookieLabels(freshEnable)).toContain("data");
  expect(cookieLabels(freshEnable)).not.toContain("token");

  // Session replacement keeps middleware cache headers before handler cookies,
  // preserves the old session's IP/user-agent, and the replacement token wins.
  const cachedSession = await sessionRowFor(cached.token);
  const cachedUserId = String(cachedSession.userId);
  await s.db.query(
    'UPDATE "public"."session" SET "ipAddress" = $2, "userAgent" = $3 WHERE "token" = $1',
    [cached.token, "198.51.100.10", "two-factor-agent"],
  );
  const disabled = await postJson(
    s.a,
    origin,
    "/two-factor/disable",
    { password: cached.password },
    { cookie: cachedCookie },
  );
  expect(disabled.status).toBe(200);
  expect(await disabled.json()).toEqual({ status: true });
  expect(cookieLabels(disabled)).toEqual(["data", "token", "data"]);
  const sessionResult = await s.db.query(
    'SELECT * FROM "public"."session" WHERE "userId" = $1',
    [cachedUserId],
  );
  const sessions = sessionResult.rows as Array<Record<string, unknown>>;
  expect(sessions).toHaveLength(1);
  const replacement = sessions[0]!;
  expect(replacement.token).not.toBe(cached.token);
  expect(replacement.ipAddress).toBe("198.51.100.10");
  expect(replacement.userAgent).toBe("two-factor-agent");
  const replacementTokenCookies = disabled.headers
    .getSetCookie()
    .filter((entry) => entry.startsWith("better-auth.session_token="));
  expect(replacementTokenCookies.length).toBeGreaterThan(0);
  const finalTokenCookie = replacementTokenCookies.at(-1)!;
  const finalToken = (finalTokenCookie.split(";")[0] ?? "")
    .slice("better-auth.session_token=".length)
    .split(".")[0];
  expect(finalToken).toBe(String(replacement.token));

  // Verify and send routes preserve due-session headers on replies and errors.
  const verifiedUser = await createUser("due-verify");
  const enableVerified = await postJson(s.a, origin, "/two-factor/enable", {
    password: verifiedUser.password,
    method: "totp",
  });
  expect(enableVerified.status).toBe(200);
  const verifiedEnrollment = (await enableVerified.json()) as { totpURI: string };
  const confirmed = await postJson(s.a, origin, "/two-factor/verify-totp", {
    code: totpFromUri(verifiedEnrollment.totpURI),
  });
  expect(confirmed.status).toBe(200);
  const verifiedCookie = cookieHeaderFromValues(setCookieValues(confirmed));
  const verifiedToken = tokenFromCookie(verifiedCookie);
  const verifiedCookieWithoutCache = withoutCookieName(
    verifiedCookie,
    "better-auth.session_data",
  );

  await setDue(verifiedToken);
  const wrongPassword = await postJson(
    s.a,
    origin,
    "/two-factor/get-totp-uri",
    { password: "wrong-password" },
    { cookie: verifiedCookieWithoutCache },
  );
  expect(wrongPassword.status).toBe(400);
  expect(await wrongPassword.json()).toMatchObject({ code: "INVALID_PASSWORD" });
  expect(cookieLabels(wrongPassword)).toEqual(
    expect.arrayContaining(["token", "data"]),
  );
  expect(await sessionExpiry(verifiedToken)).toBeGreaterThan(
    Date.now() + 6 * 86_400_000,
  );

  await setDue(verifiedToken);
  const reverified = await postJson(
    s.a,
    origin,
    "/two-factor/verify-totp",
    { code: totpFromUri(verifiedEnrollment.totpURI) },
    { cookie: verifiedCookieWithoutCache },
  );
  expect(reverified.status).toBe(200);
  expect(cookieLabels(reverified)).toEqual(
    expect.arrayContaining(["token", "data"]),
  );
  expect(await sessionExpiry(verifiedToken)).toBeGreaterThan(
    Date.now() + 6 * 86_400_000,
  );

  await setDue(verifiedToken);
  const sentWithSession = await postJson(
    s.a,
    origin,
    "/two-factor/send-otp",
    {},
    { cookie: verifiedCookieWithoutCache },
  );
  expect(sentWithSession.status).toBe(200);
  expect(await sentWithSession.json()).toEqual({ status: true });
  expect(cookieLabels(sentWithSession)).toEqual(
    expect.arrayContaining(["token", "data"]),
  );
  expect(await sessionExpiry(verifiedToken)).toBeGreaterThan(
    Date.now() + 6 * 86_400_000,
  );

  // Cleanup headers: invalid session cookie on management and verify/send.
  const cleanupManage = await s.a.request("/two-factor/enable", {
    method: "POST",
    credentials: "omit",
    headers: {
      "content-type": "application/json",
      origin,
      cookie: cachedCookie,
    },
    body: JSON.stringify({ password: "unused-password", method: "totp" }),
  });
  expect(cleanupManage.status).toBe(401);
  expect(await cleanupManage.json()).toMatchObject({ code: "UNAUTHORIZED" });
  expect(
    cleanupManage.headers
      .getSetCookie()
      .some(
        (entry) =>
          entry.startsWith("better-auth.session_token=;") &&
          /max-age=0/i.test(entry),
      ),
  ).toBe(true);

  expect((await postJson(s.a, origin, "/sign-out", {})).status).toBe(200);
  const challenge = await postJson(s.a, origin, "/sign-in/email", {
    email: verifiedUser.email,
    password: verifiedUser.password,
  });
  expect(challenge.status).toBe(200);
  const challengeCookie = setCookieValues(challenge).get("better-auth.two_factor");
  expect(challengeCookie).toBeTruthy();
  const cleanupSend = await s.a.request("/two-factor/send-otp", {
    method: "POST",
    credentials: "omit",
    headers: {
      "content-type": "application/json",
      origin,
      cookie: `better-auth.two_factor=${challengeCookie}; ${cachedCookie}`,
    },
    body: "{}",
  });
  expect(cleanupSend.status).toBe(200);
  expect(await cleanupSend.json()).toEqual({ status: true });
  expect(
    cleanupSend.headers
      .getSetCookie()
      .some(
        (entry) =>
          entry.startsWith("better-auth.session_token=;") &&
          /max-age=0/i.test(entry),
      ),
  ).toBe(true);
});

scenario("two_factor otp flow and disable", async (s) => {
  await clearTables(s);
  const email = `otp-flow-${randomBytes(6).toString("hex")}@example.test`;
  const password = FAST_TEST_PASSWORD;
  expect((await signUpAndIn(s, email, password)).status).toBe(200);

  const enableOtp = await postJson(s.a, s.profile.origin, "/two-factor/enable", {
    password,
    method: "otp",
  });
  expect(enableOtp.status).toBe(200);
  expect(await enableOtp.json()).toEqual({ method: "otp" });
  const afterEnable = (await (await s.a.get("/get-session")).json()) as {
    user?: { twoFactorEnabled?: boolean };
  };
  expect(afterEnable.user?.twoFactorEnabled).toBe(true);
  const uri = await postJson(s.a, s.profile.origin, "/two-factor/get-totp-uri", {
    password,
  });
  expect(uri.status).toBe(400);
  expect(((await uri.json()) as { code?: string }).code).toBe("TOTP_NOT_ENABLED");

  expect((await postJson(s.a, s.profile.origin, "/sign-out", {})).status).toBe(200);
  const login = await postJson(s.a, s.profile.origin, "/sign-in/email", {
    email,
    password,
  });
  expect(login.status).toBe(200);
  expect(await login.json()).toEqual({
    twoFactorRedirect: true,
    twoFactorMethods: ["otp"],
  });
  const receiptsBefore = sink?.receipts.length ?? 0;
  const sent = await s.a.post("/two-factor/send-otp", {});
  expect(sent.status).toBe(200);
  expect(await sent.json()).toEqual({ status: true });
  const otp = await latestOtpFor(email, receiptsBefore);
  const wrongOtp = otp === "000000" ? "111111" : "000000";
  const wrong = await s.a.post("/two-factor/verify-otp", { code: wrongOtp });
  expect(wrong.status).toBe(401);
  expect(((await wrong.json()) as { code?: string }).code).toBe("INVALID_CODE");
  const verified = await s.a.post("/two-factor/verify-otp", { code: otp });
  expect(verified.status).toBe(200);
  const verifiedBody = (await verified.json()) as {
    token?: string;
    user?: { email?: string; twoFactorEnabled?: boolean };
  };
  expect(typeof verifiedBody.token).toBe("string");
  expect(verifiedBody.user?.email).toBe(email);
  expect(verifiedBody.user?.twoFactorEnabled).toBe(true);
  expect(await rowsFor(s, "session")).toHaveLength(1);
  const session = await s.b.get("/get-session");
  expect(session.status).toBe(200);
  expect(await session.json()).not.toBeNull();

  const sessionBeforeDisable = (await rowsFor(s, "session"))[0]!;
  const wrongDisable = await postJson(s.a, s.profile.origin, "/two-factor/disable", {
    password: "wrong-password",
  });
  expect(wrongDisable.status).toBe(400);
  expect(((await wrongDisable.json()) as { code?: string }).code).toBe(
    "INVALID_PASSWORD",
  );
  const disabled = await postJson(s.a, s.profile.origin, "/two-factor/disable", {
    password,
  });
  expect(disabled.status).toBe(200);
  expect(await disabled.json()).toEqual({ status: true });
  const sessionsAfterDisable = await rowsFor(s, "session");
  expect(sessionsAfterDisable).toHaveLength(1);
  expect(sessionsAfterDisable[0]!.id).not.toBe(sessionBeforeDisable.id);
  expect(
    new Date(String(sessionsAfterDisable[0]!.createdAt)).getTime(),
  ).toBe(new Date(String(sessionBeforeDisable.createdAt)).getTime());
  const afterDisable = (await (await s.b.get("/get-session")).json()) as {
    user?: { twoFactorEnabled?: boolean };
  };
  expect(afterDisable.user?.twoFactorEnabled).toBe(false);
  expect(await rowsFor(s, "twoFactor")).toHaveLength(0);
  expect((await postJson(s.a, s.profile.origin, "/sign-out", {})).status).toBe(200);
  const plainLogin = await postJson(s.a, s.profile.origin, "/sign-in/email", {
    email,
    password,
  });
  expect(plainLogin.status).toBe(200);
  const plainBody = (await plainLogin.json()) as {
    twoFactorRedirect?: boolean;
    user?: { email?: string };
  };
  expect(plainBody.twoFactorRedirect).toBeUndefined();
  expect(plainBody.user?.email).toBe(email);
});

scenario("two_factor attempts trust rotation expiry and revoke", async (s) => {
  await clearTables(s);
  const email = `trust-${randomBytes(6).toString("hex")}@example.test`;
  const password = FAST_TEST_PASSWORD;
  expect((await signUpAndIn(s, email, password)).status).toBe(200);
  const enable = await postJson(s.a, s.profile.origin, "/two-factor/enable", {
    password,
    method: "totp",
  });
  expect(enable.status).toBe(200);
  const enrollment = (await enable.json()) as { totpURI: string };
  const confirm = await postJson(s.a, s.profile.origin, "/two-factor/verify-totp", {
    code: totpFromUri(enrollment.totpURI),
  });
  expect(confirm.status).toBe(200);
  const users = await rowsFor(s, "user");
  const userId = String(users[0]!.id);
  expect((await postJson(s.a, s.profile.origin, "/sign-out", {})).status).toBe(200);

  // Per-challenge attempt cap on TOTP cancels the challenge.
  const challengeOne = await postJson(s.a, s.profile.origin, "/sign-in/email", {
    email,
    password,
  });
  expect(challengeOne.status).toBe(200);
  for (let i = 0; i < 5; i++) {
    const wrong = await s.a.post("/two-factor/verify-totp", { code: "000000" });
    if (wrong.status === 200) throw new Error("wrong code unexpectedly accepted");
    expect([400, 401]).toContain(wrong.status);
  }
  const lockedChallenge = await s.a.post("/two-factor/verify-totp", {
    code: totpFromUri(enrollment.totpURI),
  });
  expect([400, 401]).toContain(lockedChallenge.status);

  // Fresh challenge with OTP attempts and trust device.
  const challengeTwo = await postJson(s.a, s.profile.origin, "/sign-in/email", {
    email,
    password,
  });
  expect(challengeTwo.status).toBe(200);
  const receiptsBefore = sink?.receipts.length ?? 0;
  expect((await s.a.post("/two-factor/send-otp", {})).status).toBe(200);
  const otp = await latestOtpFor(email, receiptsBefore);
  const trusted = await s.a.post("/two-factor/verify-otp", {
    code: otp,
    trustDevice: true,
  });
  expect(trusted.status).toBe(200);
  const trustedCookies = setCookieValues(trusted);
  const firstTrust = trustedCookies.get("better-auth.trust_device");
  expect(firstTrust).toBeTruthy();
  expect(
    trusted.headers
      .getSetCookie()
      .some(
        (entry) =>
          entry.startsWith("better-auth.trust_device=") &&
          entry.includes("Max-Age=2592000"),
      ),
  ).toBe(true);
  const trustRows = await rowsFor(
    s,
    "verification",
    `"identifier" LIKE 'trust-device-%'`,
  );
  expect(trustRows).toHaveLength(1);
  expect(trustRows[0]!.value).toBe(userId);

  expect((await postJson(s.a, s.profile.origin, "/sign-out", {})).status).toBe(200);
  const trustedLogin = await postJson(s.a, s.profile.origin, "/sign-in/email", {
    email,
    password,
  });
  expect(trustedLogin.status).toBe(200);
  const trustedBody = (await trustedLogin.json()) as {
    twoFactorRedirect?: boolean;
    user?: { email?: string };
  };
  expect(trustedBody.twoFactorRedirect).toBeUndefined();
  expect(trustedBody.user?.email).toBe(email);
  const rotatedCookies = setCookieValues(trustedLogin);
  const secondTrust = rotatedCookies.get("better-auth.trust_device");
  expect(secondTrust).toBeTruthy();
  expect(secondTrust).not.toBe(firstTrust);

  // Old rotated trust cookie is rejected and cleared.
  const oldTrustResponse = await s.a.request("/sign-in/email", {
    method: "POST",
    credentials: "omit",
    headers: {
      "content-type": "application/json",
      origin: s.profile.origin,
      cookie: `better-auth.trust_device=${firstTrust}`,
    },
    body: JSON.stringify({ email, password }),
  });
  expect(oldTrustResponse.status).toBe(200);
  expect(await oldTrustResponse.json()).toEqual({
    twoFactorRedirect: true,
    twoFactorMethods: ["totp", "otp"],
  });
  const oldCookies = oldTrustResponse.headers.getSetCookie();
  expect(oldCookies.some((entry) => entry.startsWith("better-auth.trust_device=;"))).toBe(
    true,
  );

  // Server-side trust expiry forces 2FA and clears the cookie.
  await s.db.query(
    'UPDATE "public"."verification" SET "expiresAt" = now() - interval \'1 minute\' WHERE "identifier" LIKE \'trust-device-%\'',
  );
  expect((await postJson(s.a, s.profile.origin, "/sign-out", {})).status).toBe(200);
  const expiredTrust = await s.a.request("/sign-in/email", {
    method: "POST",
    credentials: "omit",
    headers: {
      "content-type": "application/json",
      origin: s.profile.origin,
      cookie: `better-auth.trust_device=${secondTrust}`,
    },
    body: JSON.stringify({ email, password }),
  });
  expect(expiredTrust.status).toBe(200);
  expect(await expiredTrust.json()).toEqual({
    twoFactorRedirect: true,
    twoFactorMethods: ["totp", "otp"],
  });
  expect(
    expiredTrust.headers
      .getSetCookie()
      .some((entry) => entry.startsWith("better-auth.trust_device=;")),
  ).toBe(true);

  // Disabling 2FA revokes trust records and clears the trust cookie.
  const challengeThree = await postJson(s.a, s.profile.origin, "/sign-in/email", {
    email,
    password,
  });
  expect(challengeThree.status).toBe(200);
  const beforeTrust = sink?.receipts.length ?? 0;
  expect((await s.a.post("/two-factor/send-otp", {})).status).toBe(200);
  const otp2 = await latestOtpFor(email, beforeTrust);
  const trusted2 = await s.a.post("/two-factor/verify-otp", {
    code: otp2,
    trustDevice: true,
  });
  expect(trusted2.status).toBe(200);
  const activeTrust = setCookieValues(trusted2).get("better-auth.trust_device");
  expect(activeTrust).toBeTruthy();
  const disabled = await postJson(s.a, s.profile.origin, "/two-factor/disable", {
    password,
  });
  expect(disabled.status).toBe(200);
  expect(
    disabled.headers
      .getSetCookie()
      .some((entry) => entry.startsWith("better-auth.trust_device=;")),
  ).toBe(true);
  expect(
    await rowsFor(s, "verification", `"identifier" LIKE 'trust-device-%'`),
  ).toHaveLength(0);
});

scenario("two_factor key rotation recovery", async (s) => {
  await clearTables(s);
  const email = `rotate-${randomBytes(6).toString("hex")}@example.test`;
  const password = FAST_TEST_PASSWORD;
  expect((await signUpAndIn(s, email, password)).status).toBe(200);
  const enable = await postJson(s.a, s.profile.origin, "/two-factor/enable", {
    password,
    method: "totp",
  });
  expect(enable.status).toBe(200);
  const enrollment = (await enable.json()) as {
    totpURI: string;
    backupCodes: string[];
  };
  const confirm = await postJson(s.a, s.profile.origin, "/two-factor/verify-totp", {
    code: totpFromUri(enrollment.totpURI),
  });
  expect(confirm.status).toBe(200);
  const users = await rowsFor(s, "user");
  const userId = String(users[0]!.id);
  expect((await postJson(s.a, s.profile.origin, "/sign-out", {})).status).toBe(200);

  const preRotationChallenge = await postJson(
    s.a,
    s.profile.origin,
    "/sign-in/email",
    { email, password },
  );
  expect(preRotationChallenge.status).toBe(200);
  const before = s.profile.keys.secret;
  const rotated = await s.rotateKeys();
  const staleChallenge = await s.a.request("/two-factor/verify-totp", {
    method: "POST",
    credentials: "omit",
    headers: {
      "content-type": "application/json",
      origin: s.profile.origin,
      cookie: `better-auth.two_factor=${setCookieValues(preRotationChallenge).get("better-auth.two_factor")}`,
    },
    body: JSON.stringify({ code: totpFromUri(enrollment.totpURI) }),
  });
  expect(staleChallenge.status).toBe(401);
  expect(((await staleChallenge.json()) as { code?: string }).code).toBe(
    "INVALID_TWO_FACTOR_COOKIE",
  );
  expect(await rowsFor(s, "session")).toHaveLength(0);
  expect(rotated.keys.secret).not.toBe(before);
  expect(
    rotated.keys.previous?.some((entry) => entry.secret === before),
  ).toBe(true);

  const login = await postJson(s.a, s.profile.origin, "/sign-in/email", {
    email,
    password,
  });
  expect(login.status).toBe(200);
  const backup = await s.a.post("/two-factor/verify-backup-code", {
    code: enrollment.backupCodes[0]!,
  });
  expect(backup.status).toBe(200);
  const view = (await s.a.direct("twoFactor.facade.viewBackupCodes", {
    body: { userId },
  })) as {
    ok: boolean;
    value?: { backupCodes?: string[] };
  };
  expect(view.ok).toBe(true);
  expect(view.value?.backupCodes).toHaveLength(9);
  expect(view.value?.backupCodes).not.toContain(enrollment.backupCodes[0]);

  expect((await postJson(s.a, s.profile.origin, "/sign-out", {})).status).toBe(200);
  const login2 = await postJson(s.a, s.profile.origin, "/sign-in/email", {
    email,
    password,
  });
  expect(login2.status).toBe(200);
  const totp = await s.a.post("/two-factor/verify-totp", {
    code: totpFromUri(enrollment.totpURI),
  });
  expect(totp.status).toBe(200);
  const session = await s.b.get("/get-session");
  expect(session.status).toBe(200);
  expect(await session.json()).not.toBeNull();
});

scenario("two_factor trusted facade isolation", async (s) => {
  await clearTables(s);
  const email = `facade-${randomBytes(6).toString("hex")}@example.test`;
  const password = FAST_TEST_PASSWORD;
  expect((await signUpAndIn(s, email, password)).status).toBe(200);
  const enable = await postJson(s.a, s.profile.origin, "/two-factor/enable", {
    password,
    method: "totp",
  });
  expect(enable.status).toBe(200);
  const enrollment = (await enable.json()) as {
    totpURI: string;
    backupCodes: string[];
  };
  const users = await rowsFor(s, "user");
  const userId = String(users[0]!.id);

  for (const side of [s.a, s.b]) {
    for (const path of [
      "/two-factor/view-backup-codes",
      "/two-factor/generate-totp",
      "/twoFactor.facade.viewBackupCodes",
      "/twoFactor.direct.viewBackupCodes",
    ]) {
      expect((await side.post(path, { userId })).status).toBe(404);
    }
    // Unknown paths and public routes never body-sniff into private trusted ops.
    for (const path of [
      "/two-factor/unknown",
      "/two-factor/generate-totp",
      "/two-factor/view-backup-codes",
    ]) {
      const injected = await side.post(path, {
        userId,
        secret: "JBSWY3DPEHPK3PXP",
      });
      expect(injected.status).toBe(404);
      const text = await injected.text();
      expect(text).not.toContain("backupCodes");
      expect(text).not.toMatch(/\{"code":"\d{6}"\}/);
    }
    const publicInjection = await side.post("/two-factor/verify-totp", {
      secret: "JBSWY3DPEHPK3PXP",
    });
    expect(publicInjection.status).toBe(400);
    expect(await publicInjection.json()).toMatchObject({
      code: "VALIDATION_ERROR",
    });
    const view = (await side.direct("twoFactor.facade.viewBackupCodes", {
      body: { userId },
    })) as {
      ok: boolean;
      status: number;
      value?: { status?: boolean; backupCodes?: string[] };
    };
    expect(view).toMatchObject({ ok: true, status: 200 });
    expect(view.value?.status).toBe(true);
    expect(view.value?.backupCodes).toEqual(enrollment.backupCodes);
    const directView = (await side.direct("twoFactor.direct.viewBackupCodes", {
      body: { userId },
    })) as {
      ok: boolean;
      status: number;
      value?: { status?: boolean; backupCodes?: string[] };
    };
    expect(directView).toMatchObject({ ok: true, status: 200 });
    expect(directView.value?.backupCodes).toEqual(enrollment.backupCodes);
    const missing = (await side.direct("twoFactor.facade.viewBackupCodes", {
      body: {},
    })) as { ok: boolean; status: number; code?: string };
    expect(missing).toMatchObject({ ok: false, status: 400, code: "VALIDATION_ERROR" });
    const unknown = (await side.direct("twoFactor.facade.viewBackupCodes", {
      body: { userId: "missing-user" },
    })) as { ok: boolean; status: number; code?: string };
    expect(unknown).toMatchObject({
      ok: false,
      status: 400,
      code: "BACKUP_CODES_NOT_ENABLED",
    });
    const numeric = (await side.direct("twoFactor.facade.viewBackupCodes", {
      body: { userId: 123 },
    })) as { ok: boolean; status: number; code?: string };
    expect(numeric).toMatchObject({
      ok: false,
      status: 400,
      code: "BACKUP_CODES_NOT_ENABLED",
    });
    const numericDirect = (await side.direct(
      "twoFactor.direct.viewBackupCodes",
      { body: { userId: 123 } },
    )) as { ok: boolean; status: number; code?: string };
    expect(numericDirect).toMatchObject({
      ok: false,
      status: 400,
      code: "BACKUP_CODES_NOT_ENABLED",
    });
    const generated = (await side.direct("twoFactor.facade.generateTOTP", {
      body: { secret: "JBSWY3DPEHPK3PXP" },
    })) as {
      ok: boolean;
      status: number;
      value?: { code?: string };
    };
    expect(generated).toMatchObject({ ok: true, status: 200 });
    expect(generated.value?.code).toMatch(/^\d{6}$/);
    const generatedDirect = (await side.direct("twoFactor.direct.generateTOTP", {
      body: { secret: "JBSWY3DPEHPK3PXP" },
    })) as {
      ok: boolean;
      status: number;
      value?: { code?: string };
    };
    expect(generatedDirect).toMatchObject({ ok: true, status: 200 });
    expect(generatedDirect.value?.code).toMatch(/^\d{6}$/);
  }
  const bloodSide =
    s.pairing.a === "blood" ? s.a : s.pairing.b === "blood" ? s.b : null;
  if (bloodSide !== null) {
    const summary = (await bloodSide.direct("registry.inventory", {})) as {
      features: string[];
      public_types: string[];
      public_type_defs: Array<{
        name: string;
        fields: Array<{ name: string; type_name: string; optional: boolean }>;
        array: boolean;
        item_type: string;
      }>;
      operations: Array<{
        id: string;
        method: string;
        path: string;
        visibility: string;
        policy: string;
        errors: string[];
        input_type: string;
        output_type: string;
      }>;
    };
    expect(summary.features).toContain("two_factor");
    expect(summary.public_types).toContain("TwoFactorUser");
    const twoFactorUserType = summary.public_type_defs.find(
      (entry) => entry.name === "TwoFactorUser",
    );
    expect(twoFactorUserType?.fields.map((field) => field.name)).toEqual(
      expect.arrayContaining(["id", "email", "twoFactorEnabled"]),
    );
    const verifyOutputType = summary.public_type_defs.find(
      (entry) => entry.name === "TwoFactorVerifyOutput",
    );
    expect(
      verifyOutputType?.fields.find((field) => field.name === "user"),
    ).toMatchObject({ type_name: "TwoFactorUser", optional: false });
    const expectedOps: Record<
      string,
      {
        method: string;
        path: string;
        visibility: string;
        policy: string;
        errors: string[];
      }
    > = {
      enableTwoFactor: {
        method: "POST",
        path: "/two-factor/enable",
        visibility: "public",
        policy: "stored",
        errors: [
          "INVALID_PASSWORD",
          "OTP_NOT_CONFIGURED",
          "PASSWORD_TOO_LONG",
          "TOTP_ALREADY_ENABLED",
          "TOTP_NOT_CONFIGURED",
          "UNAUTHORIZED",
        ],
      },
      disableTwoFactor: {
        method: "POST",
        path: "/two-factor/disable",
        visibility: "public",
        policy: "stored",
        errors: ["INVALID_PASSWORD", "PASSWORD_TOO_LONG", "UNAUTHORIZED"],
      },
      generateBackupCodes: {
        method: "POST",
        path: "/two-factor/generate-backup-codes",
        visibility: "public",
        policy: "stored",
        errors: ["INVALID_PASSWORD", "TWO_FACTOR_NOT_ENABLED", "UNAUTHORIZED"],
      },
      generateTOTP: {
        method: "POST",
        path: "",
        visibility: "private",
        policy: "trusted",
        errors: ["TOTP_NOT_CONFIGURED"],
      },
      getTOTPURI: {
        method: "POST",
        path: "/two-factor/get-totp-uri",
        visibility: "public",
        policy: "stored",
        errors: [
          "INVALID_PASSWORD",
          "TOTP_NOT_CONFIGURED",
          "TOTP_NOT_ENABLED",
          "UNAUTHORIZED",
        ],
      },
      send2FaOTP: {
        method: "POST",
        path: "/two-factor/send-otp",
        visibility: "public",
        policy: "public",
        errors: [
          "FAILED_TO_CREATE_SESSION",
          "FAILED_TO_CREATE_VERIFICATION",
          "FAILED_TO_INVALIDATE_TWO_FACTOR_CHALLENGE",
          "INVALID_TWO_FACTOR_COOKIE",
          "OTP_NOT_CONFIGURED",
          "TOO_MANY_ATTEMPTS_REQUEST_NEW_CODE",
        ],
      },
      verifyBackupCode: {
        method: "POST",
        path: "/two-factor/verify-backup-code",
        visibility: "public",
        policy: "public",
        errors: [
          "ACCOUNT_TEMPORARILY_LOCKED",
          "BACKUP_CODES_NOT_ENABLED",
          "FAILED_TO_CREATE_SESSION",
          "FAILED_TO_INVALIDATE_TWO_FACTOR_CHALLENGE",
          "INVALID_BACKUP_CODE",
          "INVALID_TWO_FACTOR_COOKIE",
          "TOO_MANY_ATTEMPTS_REQUEST_NEW_CODE",
        ],
      },
      verifyOTP: {
        method: "POST",
        path: "/two-factor/verify-otp",
        visibility: "public",
        policy: "public",
        errors: [
          "ACCOUNT_TEMPORARILY_LOCKED",
          "FAILED_TO_CREATE_SESSION",
          "FAILED_TO_INVALIDATE_TWO_FACTOR_CHALLENGE",
          "INVALID_TWO_FACTOR_COOKIE",
          "OTP_HAS_EXPIRED",
          "TOO_MANY_ATTEMPTS_REQUEST_NEW_CODE",
        ],
      },
      verifyTOTP: {
        method: "POST",
        path: "/two-factor/verify-totp",
        visibility: "public",
        policy: "public",
        errors: [
          "ACCOUNT_TEMPORARILY_LOCKED",
          "FAILED_TO_CREATE_SESSION",
          "FAILED_TO_INVALIDATE_TWO_FACTOR_CHALLENGE",
          "INVALID_TWO_FACTOR_COOKIE",
          "TOO_MANY_ATTEMPTS_REQUEST_NEW_CODE",
          "TOTP_NOT_CONFIGURED",
          "TOTP_NOT_ENABLED",
        ],
      },
      viewBackupCodes: {
        method: "POST",
        path: "",
        visibility: "private",
        policy: "trusted",
        errors: ["BACKUP_CODES_NOT_ENABLED", "INVALID_BACKUP_CODE"],
      },
    };
    for (const [id, expected] of Object.entries(expectedOps)) {
      const op = summary.operations.find((entry) => entry.id === id);
      expect(op, id).toBeDefined();
      expect(op?.method, id).toBe(expected.method);
      expect(op?.path, id).toBe(expected.path);
      expect(op?.visibility, id).toBe(expected.visibility);
      expect(op?.policy, id).toBe(expected.policy);
      for (const code of expected.errors) {
        expect(op?.errors, `${id}:${code}`).toContain(code);
      }
    }
    for (const id of ["verifyTOTP", "verifyOTP", "verifyBackupCode"]) {
      expect(
        summary.operations.find((entry) => entry.id === id)?.output_type,
        id,
      ).toBe("TwoFactorVerifyOutput");
    }
  }
});

it(
  "runs two_factor disabled sibling without routes or schema",
  async () => {
    await runPair(twoFactorDisabledProfile, async (s) => {
      await clearTables(s);
      const email = `disabled-${randomBytes(6).toString("hex")}@example.test`;
      const password = FAST_TEST_PASSWORD;
      const login = await signUpAndIn(s, email, password, "Two Factor User", {
        liveHttp: true,
      });
      expect(login.status).toBe(200);
      const body = (await login.json()) as { twoFactorRedirect?: boolean };
      expect(body.twoFactorRedirect).toBeUndefined();
      for (const path of [
        "/two-factor/enable",
        "/two-factor/disable",
        "/two-factor/get-totp-uri",
        "/two-factor/verify-totp",
        "/two-factor/send-otp",
        "/two-factor/verify-otp",
        "/two-factor/verify-backup-code",
        "/two-factor/generate-backup-codes",
        "/two-factor/view-backup-codes",
      ]) {
        expect((await s.a.post(path, {})).status).toBe(404);
      }
      const tables = await s.db.query(
        "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public' ORDER BY table_name",
      );
      expect(
        (tables.rows as Array<{ table_name: string }>).map((r) => r.table_name),
      ).not.toContain("twoFactor");
      const columns = await s.db.query(
        "SELECT column_name FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'user'",
      );
      expect(
        (columns.rows as Array<{ column_name: string }>).map((r) => r.column_name),
      ).not.toContain("twoFactorEnabled");
      expect(await s.a.direct("fixture.tables", {})).toEqual([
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
          operations: Array<{ id: string }>;
        };
        expect(summary.features).not.toContain("two_factor");
        expect(
          summary.operations.some((op) => op.id === "enableTwoFactor"),
        ).toBe(false);
      }
    });
  },
  { timeout: 600_000 },
);

it(
  "runs two_factor skip verification and passwordless modes",
  async () => {
    await runPair(twoFactorSkipProfile, async (s) => {
      await clearTables(s);
      const email = `skip-${randomBytes(6).toString("hex")}@example.test`;
      const password = FAST_TEST_PASSWORD;
      expect((await signUpAndIn(s, email, password)).status).toBe(200);
      const enable = await postJson(s.a, s.profile.origin, "/two-factor/enable", {
        password,
        method: "totp",
      });
      expect(enable.status).toBe(200);
      const body = (await enable.json()) as {
        method: string;
        totpURI: string;
        backupCodes: string[];
      };
      expect(body.method).toBe("totp");
      expect(body.backupCodes).toHaveLength(10);
      const session = (await (await s.a.get("/get-session")).json()) as {
        user?: { twoFactorEnabled?: boolean };
      };
      expect(session.user?.twoFactorEnabled).toBe(true);
      const rows = await rowsFor(s, "twoFactor");
      expect(rows[0]!.verified).toBe(true);
      const uri = await postJson(s.a, s.profile.origin, "/two-factor/get-totp-uri", {
        password,
      });
      expect(uri.status).toBe(200);
      const fetchedUri = ((await uri.json()) as { totpURI?: string }).totpURI;
      expect(fetchedUri).toMatch(/^otpauth:\/\/totp\/Better%20Auth:/);
      expect(new URL(fetchedUri!).searchParams.get("secret")).toBe(
        new URL(body.totpURI).searchParams.get("secret"),
      );
      const disable = await postJson(s.a, s.profile.origin, "/two-factor/disable", {
        password,
      });
      expect(disable.status).toBe(200);
    });

    await runPair(twoFactorPasswordlessProfile, async (s) => {
      await clearTables(s);
      const email = `passwordless-${randomBytes(6).toString("hex")}@example.test`;
      const password = FAST_TEST_PASSWORD;
      expect((await signUpAndIn(s, email, password)).status).toBe(200);
      const users = await rowsFor(s, "user");
      const userId = String(users[0]!.id);
      const rejected = await postJson(s.a, s.profile.origin, "/two-factor/enable", {
        method: "totp",
      });
      expect(rejected.status).toBe(400);
      expect(((await rejected.json()) as { code?: string }).code).toBe(
        "INVALID_PASSWORD",
      );
      await s.db.query('DELETE FROM "public"."account" WHERE "userId" = $1', [userId]);
      const enable = await postJson(s.a, s.profile.origin, "/two-factor/enable", {
        method: "totp",
      });
      expect(enable.status).toBe(200);
      const enrollment = (await enable.json()) as { totpURI: string };
      const confirm = await postJson(s.a, s.profile.origin, "/two-factor/verify-totp", {
        code: totpFromUri(enrollment.totpURI),
      });
      expect(confirm.status).toBe(200);
      const uri = await postJson(s.a, s.profile.origin, "/two-factor/get-totp-uri", {});
      expect(uri.status).toBe(200);
      const generated = await postJson(
        s.a,
        s.profile.origin,
        "/two-factor/generate-backup-codes",
        {},
      );
      expect(generated.status).toBe(200);
      expect(
        ((await generated.json()) as { backupCodes?: string[] }).backupCodes,
      ).toHaveLength(10);
      const disable = await postJson(s.a, s.profile.origin, "/two-factor/disable", {});
      expect(disable.status).toBe(200);
      expect(await rowsFor(s, "twoFactor")).toHaveLength(0);
    });
  },
  { timeout: 600_000 },
);

it(
  "runs two_factor account lockout and OTP storage modes",
  async () => {

    await runPair(twoFactorLockoutProfile, async (s) => {
      await clearTables(s);
      const email = `lockout-${randomBytes(6).toString("hex")}@example.test`;
      const password = FAST_TEST_PASSWORD;
      expect((await signUpAndIn(s, email, password)).status).toBe(200);
      const enable = await postJson(s.a, s.profile.origin, "/two-factor/enable", {
        password,
        method: "totp",
      });
      expect(enable.status).toBe(200);
      const enrollment = (await enable.json()) as { totpURI: string };
      expect(
        (
          await postJson(s.a, s.profile.origin, "/two-factor/verify-totp", {
            code: totpFromUri(enrollment.totpURI),
          })
        ).status,
      ).toBe(200);
      expect((await postJson(s.a, s.profile.origin, "/sign-out", {})).status).toBe(200);
      for (let i = 0; i < 3; i++) {
        expect(
          (
            await postJson(s.a, s.profile.origin, "/sign-in/email", {
              email,
              password,
            })
          ).status,
        ).toBe(200);
        if (i === 1) {
          const wrong = await s.a.post("/two-factor/verify-backup-code", {
            code: "0000-0000",
          });
          expect(wrong.status).toBe(401);
          expect(((await wrong.json()) as { code?: string }).code).toBe(
            "INVALID_BACKUP_CODE",
          );
        } else {
          const wrong = await s.a.post("/two-factor/verify-totp", {
            code: "000000",
          });
          expect(wrong.status).toBe(401);
        }
      }
      const lockedLogin = await postJson(s.a, s.profile.origin, "/sign-in/email", {
        email,
        password,
      });
      expect(lockedLogin.status).toBe(200);
      const locked = await s.a.post("/two-factor/verify-totp", {
        code: totpFromUri(enrollment.totpURI),
      });
      expect(locked.status).toBe(429);
      expect(((await locked.json()) as { code?: string }).code).toBe(
        "ACCOUNT_TEMPORARILY_LOCKED",
      );
      await s.db.query(
        'UPDATE "public"."twoFactor" SET "lockedUntil" = now() - interval \'1 minute\'',
      );
      expect(
        (
          await postJson(s.a, s.profile.origin, "/sign-in/email", {
            email,
            password,
          })
        ).status,
      ).toBe(200);
      const unlocked = await s.a.post("/two-factor/verify-totp", {
        code: totpFromUri(enrollment.totpURI),
      });
      expect(unlocked.status).toBe(200);
    });

    for (const profile of [twoFactorHashedOtpProfile, twoFactorEncryptedOtpProfile]) {
      await runPair(profile, async (s) => {
        await clearTables(s);
        const email = `storage-${randomBytes(6).toString("hex")}@example.test`;
        const password = FAST_TEST_PASSWORD;
        expect((await signUpAndIn(s, email, password)).status).toBe(200);
        const enable = await postJson(s.a, s.profile.origin, "/two-factor/enable", {
          password,
          method: "otp",
        });
        expect(enable.status).toBe(200);
        expect((await postJson(s.a, s.profile.origin, "/sign-out", {})).status).toBe(200);
        expect(
          (
            await postJson(s.a, s.profile.origin, "/sign-in/email", {
              email,
              password,
            })
          ).status,
        ).toBe(200);
        const before = sink?.receipts.length ?? 0;
        expect((await s.a.post("/two-factor/send-otp", {})).status).toBe(200);
        const otp = await latestOtpFor(email, before);
        const rows = await s.db.query(
          'SELECT "value" FROM "public"."verification" WHERE "identifier" LIKE \'2fa-otp-%\'',
        );
        expect(rows.rows).toHaveLength(1);
        const stored = String(
          (rows.rows[0] as { value: string }).value.split(":")[0],
        );
        expect(stored).not.toContain(otp);
        if (profile.id === "two_factor-hashed-otp") {
          expect(stored).toMatch(/^[A-Za-z0-9_-]{43}$/);
        } else {
          expect(stored).toMatch(/^[0-9a-f]+$/);
        }
        const verified = await s.a.post("/two-factor/verify-otp", { code: otp });
        expect(verified.status).toBe(200);
      });
    }
  },
  { timeout: 600_000 },
);

it(
  "runs two_factor plain backup storage, custom table and mapped schema",
  async () => {

    await runPair(twoFactorPlainBackupProfile, async (s) => {
      await clearTables(s);
      const email = `plain-${randomBytes(6).toString("hex")}@example.test`;
      const password = FAST_TEST_PASSWORD;
      expect((await signUpAndIn(s, email, password)).status).toBe(200);
      const enable = await postJson(s.a, s.profile.origin, "/two-factor/enable", {
        password,
        method: "totp",
      });
      expect(enable.status).toBe(200);
      const enrollment = (await enable.json()) as {
        totpURI: string;
        backupCodes: string[];
      };
      const rows = await rowsFor(s, "twoFactor");
      const storedCodes = JSON.parse(String(rows[0]!.backupCodes)) as string[];
      expect(storedCodes).toEqual(enrollment.backupCodes);
      expect(
        (
          await postJson(s.a, s.profile.origin, "/two-factor/verify-totp", {
            code: totpFromUri(enrollment.totpURI),
          })
        ).status,
      ).toBe(200);
      expect((await postJson(s.a, s.profile.origin, "/sign-out", {})).status).toBe(200);
      expect(
        (
          await postJson(s.a, s.profile.origin, "/sign-in/email", {
            email,
            password,
          })
        ).status,
      ).toBe(200);
      const verified = await s.a.post("/two-factor/verify-backup-code", {
        code: enrollment.backupCodes[0]!,
      });
      expect(verified.status).toBe(200);
      const afterRows = await rowsFor(s, "twoFactor");
      const remaining = JSON.parse(String(afterRows[0]!.backupCodes)) as string[];
      expect(remaining).toHaveLength(9);
      expect(remaining).not.toContain(enrollment.backupCodes[0]);
    });

    await runPair(twoFactorCustomTableProfile, async (s) => {
      await clearTables(s);
      const email = `custom-${randomBytes(6).toString("hex")}@example.test`;
      const password = FAST_TEST_PASSWORD;
      expect((await signUpAndIn(s, email, password)).status).toBe(200);
      const enable = await postJson(s.a, s.profile.origin, "/two-factor/enable", {
        password,
        method: "totp",
      });
      expect(enable.status).toBe(200);
      const rows = await rowsFor(s, "custom_two_factor");
      expect(rows).toHaveLength(1);
      const tables = await s.db.query(
        "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'",
      );
      expect(
        (tables.rows as Array<{ table_name: string }>).map((r) => r.table_name),
      ).not.toContain("twoFactor");
      expect(await s.a.direct("fixture.tables", {})).toContain(
        "custom_two_factor",
      );
      expect(await s.a.direct("fixture.tables", {})).not.toContain("twoFactor");
    });

    await runPair(twoFactorMappedProfile, async (s) => {
      await s.db.query(
        'TRUNCATE "auth_alt"."app_two_factor", "auth_alt"."app_account", "auth_alt"."app_user", "auth_alt"."app_session", "auth_alt"."app_verification" CASCADE',
      );
      await s.db.query(
        'ALTER TABLE "auth_alt"."app_two_factor" ADD COLUMN IF NOT EXISTS "app_note" text DEFAULT \'keep\'',
      );
      const email = `mapped-${randomBytes(6).toString("hex")}@example.test`;
      const password = FAST_TEST_PASSWORD;
      expect((await signUpAndIn(s, email, password)).status).toBe(200);
      const enable = await postJson(s.a, s.profile.origin, "/two-factor/enable", {
        password,
        method: "totp",
      });
      expect(enable.status).toBe(200);
      const enrollment = (await enable.json()) as {
        totpURI: string;
        backupCodes: string[];
      };
      const userRows = await s.db.query(
        'SELECT * FROM "auth_alt"."app_user" ORDER BY 1',
      );
      expect(userRows.rows).toHaveLength(1);
      expect((userRows.rows[0] as Record<string, unknown>).mfa_enabled).toBe(
        false,
      );
      const factorRows = await s.db.query(
        'SELECT * FROM "auth_alt"."app_two_factor" ORDER BY 1',
      );
      expect(factorRows.rows).toHaveLength(1);
      const factorRow = factorRows.rows[0] as Record<string, unknown>;
      expect(typeof factorRow.mfa_secret).toBe("string");
      expect(typeof factorRow.recovery_codes).toBe("string");
      expect(typeof factorRow.owner_id).toBe("string");
      expect(factorRow.is_verified).toBe(false);
      expect(factorRow.secret).toBeUndefined();
      expect(factorRow.backupCodes).toBeUndefined();
      const confirm = await postJson(s.a, s.profile.origin, "/two-factor/verify-totp", {
        code: totpFromUri(enrollment.totpURI),
      });
      expect(confirm.status).toBe(200);
      const updated = await s.db.query(
        'SELECT "mfa_enabled" FROM "auth_alt"."app_user" ORDER BY 1',
      );
      expect(
        (updated.rows[0] as Record<string, unknown>).mfa_enabled,
      ).toBe(true);
      const verifiedRow = await s.db.query(
        'SELECT "is_verified" FROM "auth_alt"."app_two_factor" ORDER BY 1',
      );
      expect(
        (verifiedRow.rows[0] as Record<string, unknown>).is_verified,
      ).toBe(true);
      const tables = await s.db.query(
        "SELECT table_name FROM information_schema.tables WHERE table_schema = 'auth_alt'",
      );
      expect(
        (tables.rows as Array<{ table_name: string }>).map((r) => r.table_name),
      ).toContain("app_two_factor");
      const preserved = await s.db.query(
        'SELECT "app_note" FROM "auth_alt"."app_two_factor" ORDER BY 1',
      );
      expect(
        (preserved.rows[0] as Record<string, unknown>).app_note,
      ).toBe("keep");
      const columns = await s.db.query(
        "SELECT column_name FROM information_schema.columns WHERE table_schema = 'auth_alt' AND table_name = 'app_user'",
      );
      expect(
        (columns.rows as Array<{ column_name: string }>).map((r) => r.column_name),
      ).toEqual(
        expect.arrayContaining([
          "mfa_enabled",
          "full_name",
          "email_address",
          "public_note",
        ]),
      );
      const factorColumns = await s.db.query(
        "SELECT column_name FROM information_schema.columns WHERE table_schema = 'auth_alt' AND table_name = 'app_two_factor'",
      );
      const factorColumnNames = (
        factorColumns.rows as Array<{ column_name: string }>
      ).map((r) => r.column_name);
      expect(factorColumnNames).toEqual(
        expect.arrayContaining([
          "mfa_secret",
          "recovery_codes",
          "owner_id",
          "is_verified",
          "failed_count",
          "locked_until",
        ]),
      );
      expect(factorColumnNames).not.toContain("secret");
      expect(factorColumnNames).not.toContain("backupCodes");
    });
  },
  { timeout: 600_000 },
);

scenario("two_factor cross-host challenge and trust", async (s) => {
  await clearTables(s);
  const email = `cross-${randomBytes(6).toString("hex")}@example.test`;
  const password = FAST_TEST_PASSWORD;
  expect((await signUpAndIn(s, email, password)).status).toBe(200);
  const enable = await postJson(s.a, s.profile.origin, "/two-factor/enable", {
    password,
    method: "totp",
  });
  expect(enable.status).toBe(200);
  const enrollment = (await enable.json()) as {
    totpURI: string;
    backupCodes: string[];
  };
  // TOTP secret enrolled on A is verified on B.
  const crossConfirm = await s.b.post("/two-factor/verify-totp", {
    code: totpFromUri(enrollment.totpURI),
  });
  expect(crossConfirm.status).toBe(200);
  expect((await postJson(s.a, s.profile.origin, "/sign-out", {})).status).toBe(200);

  // Challenge started on A is completed on B with TOTP.
  const login = await postJson(s.a, s.profile.origin, "/sign-in/email", {
    email,
    password,
  });
  expect(login.status).toBe(200);
  expect(await login.json()).toEqual({
    twoFactorRedirect: true,
    twoFactorMethods: ["totp", "otp"],
  });
  const crossTotp = await s.b.post("/two-factor/verify-totp", {
    code: totpFromUri(enrollment.totpURI),
  });
  expect(crossTotp.status).toBe(200);
  expect(await (await s.a.get("/get-session")).json()).not.toBeNull();
  expect((await postJson(s.b, s.profile.origin, "/sign-out", {})).status).toBe(200);

  // Challenge started on A is completed on B with a backup code.
  const loginBackup = await postJson(s.a, s.profile.origin, "/sign-in/email", {
    email,
    password,
  });
  expect(loginBackup.status).toBe(200);
  expect(await loginBackup.json()).toEqual({
    twoFactorRedirect: true,
    twoFactorMethods: ["totp", "otp"],
  });
  const verified = await s.b.post("/two-factor/verify-backup-code", {
    code: enrollment.backupCodes[0]!,
  });
  expect(verified.status).toBe(200);
  expect(await (await s.a.get("/get-session")).json()).not.toBeNull();
  expect((await postJson(s.b, s.profile.origin, "/sign-out", {})).status).toBe(200);

  // OTP sent on A is verified on B with trustDevice.
  const login2 = await postJson(s.a, s.profile.origin, "/sign-in/email", {
    email,
    password,
  });
  expect(login2.status).toBe(200);
  const before = sink?.receipts.length ?? 0;
  expect((await s.a.post("/two-factor/send-otp", {})).status).toBe(200);
  const otp = await latestOtpFor(email, before);
  const trusted = await s.b.post("/two-factor/verify-otp", {
    code: otp,
    trustDevice: true,
  });
  expect(trusted.status).toBe(200);
  const trust = setCookieValues(trusted).get("better-auth.trust_device");
  expect(trust).toBeTruthy();
  expect((await postJson(s.b, s.profile.origin, "/sign-out", {})).status).toBe(200);

  // Trust cookie issued on B is accepted by A.
  const trustedLogin = await s.a.request("/sign-in/email", {
    method: "POST",
    credentials: "omit",
    headers: {
      "content-type": "application/json",
      origin: s.profile.origin,
      cookie: `better-auth.trust_device=${trust}`,
    },
    body: JSON.stringify({ email, password }),
  });
  expect(trustedLogin.status).toBe(200);
  const body = (await trustedLogin.json()) as {
    twoFactorRedirect?: boolean;
    user?: { email?: string };
  };
  expect(body.twoFactorRedirect).toBeUndefined();
  expect(body.user?.email).toBe(email);
});

it(
  "runs two_factor custom cookie and trust max ages",
  async () => {
    await runPair(twoFactorShortAgeProfile, async (s) => {
      await clearTables(s);
      const email = `ages-${randomBytes(6).toString("hex")}@example.test`;
      const password = FAST_TEST_PASSWORD;
      expect((await signUpAndIn(s, email, password)).status).toBe(200);
      const enable = await postJson(s.a, s.profile.origin, "/two-factor/enable", {
        password,
        method: "otp",
      });
      expect(enable.status).toBe(200);
      expect((await postJson(s.a, s.profile.origin, "/sign-out", {})).status).toBe(200);
      const login = await postJson(s.a, s.profile.origin, "/sign-in/email", {
        email,
        password,
      });
      expect(login.status).toBe(200);
      expect(
        login.headers
          .getSetCookie()
          .some(
            (entry) =>
              entry.startsWith("better-auth.two_factor=") &&
              entry.includes("Max-Age=900"),
          ),
      ).toBe(true);
      const before = sink?.receipts.length ?? 0;
      expect((await s.a.post("/two-factor/send-otp", {})).status).toBe(200);
      const otp = await latestOtpFor(email, before);
      const verified = await s.a.post("/two-factor/verify-otp", {
        code: otp,
        trustDevice: true,
      });
      expect(verified.status).toBe(200);
      expect(
        verified.headers
          .getSetCookie()
          .some(
            (entry) =>
              entry.startsWith("better-auth.trust_device=") &&
              entry.includes("Max-Age=604800"),
          ),
      ).toBe(true);
    });
  },
  { timeout: 600_000 },
);

it(
  "validates two_factor profile, TOML startup and schema CLI parity",
  async () => {
    // Profile validation rejects unknown keys and arbitrary callbacks.
    expect(() =>
      referenceProfile({
        ...twoFactorProfile,
        twoFactor: { ...twoFactorProfile.twoFactor!, unknown: true },
      } as never),
    ).toThrow(/twoFactor/i);
    expect(() =>
      renderBloodHostConfig({
        ...twoFactorProfile,
        twoFactor: { ...twoFactorProfile.twoFactor!, unknown: true },
      } as never),
    ).toThrow(/twoFactor/i);
    expect(() =>
      referenceProfile({
        ...twoFactorProfile,
        twoFactor: {
          ...twoFactorProfile.twoFactor!,
          otp: {
            ...twoFactorProfile.twoFactor!.otp!,
            storeOTP: (() => "x") as never,
          },
        },
      } as never),
    ).toThrow(/storeOTP|callback/i);
    expect(() =>
      renderBloodHostConfig({
        ...twoFactorProfile,
        twoFactor: {
          ...twoFactorProfile.twoFactor!,
          totp: { digits: 7 as never },
        },
      } as never),
    ).toThrow(/digits/i);
    expect(() =>
      renderBloodHostConfig({
        ...twoFactorProfile,
        twoFactor: {
          ...twoFactorProfile.twoFactor!,
          otp: {
            ...twoFactorProfile.twoFactor!.otp!,
            sendOTP: {
              channel: "email",
              template: "missing.template",
            },
          },
        },
      } as never),
    ).toThrow(/template/i);
    expect(() =>
      referenceProfile({
        ...twoFactorProfile,
        twoFactor: {
          ...twoFactorProfile.twoFactor!,
          twoFactorTable: "bad table!",
        },
      } as never),
    ).toThrow(/twoFactorTable/i);

    const rendered = renderBloodHostConfig(twoFactorProfile);
    expect(rendered).toContain("two_factor = true");
    expect(rendered).toContain("[auth.two_factor]");
    expect(rendered).toContain(
      'otp_delivery_template = "email.two_factor_otp"',
    );
    expect(rendered).toContain(
      'otp_delivery_effects = ["twoFactor.sendOTP"]',
    );
    for (const sensitive of [
      twoFactorProfile.keys.secret,
      emailToken,
      sink?.url ?? "",
      certs?.caPath ?? "",
    ]) {
      expect(rendered).not.toContain(sensitive);
    }
    const standaloneRendered = renderBloodHostConfig(twoFactorProfile, {
      includeProbeFixtures: false,
    });
    expect(standaloneRendered).toContain("otp_delivery_effects = []");

    // Startup validation rejects invalid two_factor TOML without leaking secrets.
    const hosts = await ensureBloodHosts();
    const secret = "synthetic-two-factor-startup-secret-0123456789";
    const dbPassword = "synthetic-two-factor-db-password";
    const dbUrl = `postgresql://postgres:${dbPassword}@127.0.0.1:1/unused`;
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
      const directory = await mkdtemp("/tmp/opencode/two-factor-startup-");
      try {
        const configPath = join(directory, "config.toml");
        await writeFile(configPath, text, "utf8");
        return await new Promise((resolve) => {
          const child = spawn(hosts.server, ["serve", configPath], {
            cwd: join(process.cwd(), ".."),
            env: {
              ...process.env,
              BETTER_AUTH_URL: "http://127.0.0.1:4317",
              BETTER_AUTH_SECRET: secret,
              DATABASE_URL: dbUrl,
              BETTER_AUTH_SECRETS: "",
            },
            stdio: ["ignore", "pipe", "pipe"],
          });
          let stderr = "";
          let settled = false;
          const finish = (exitCode: number | null) => {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            resolve({ exitCode, stderr });
          };
          const timer = setTimeout(() => {
            child.kill("SIGKILL");
            finish(null);
          }, 15_000);
          child.stderr?.on("data", (chunk: Buffer) => {
            stderr += chunk.toString("utf8");
          });
          child.once("exit", (code) => finish(code));
          child.once("error", () => finish(null));
        });
      } finally {
        await rm(directory, { recursive: true, force: true });
      }
    };
    const cases = [
      startupToml(["two_factor = true", "", "[auth.two_factor]", 'otp_store = "custom"']),
      startupToml(["two_factor = true", "", "[auth.two_factor]", 'table = "bad table!"']),
      startupToml([
        "two_factor = true",
        "",
        "[auth.two_factor]",
        "otp_configured = true",
      ]),
      startupToml([
        "two_factor = true",
        "",
        "[auth.two_factor]",
        "totp_digits = 7",
      ]),
      startupToml([
        "two_factor = false",
        "",
        "[auth.two_factor]",
        "enabled = true",
      ]),
    ];
    for (const text of cases) {
      const result = await runStartup(text);
      expect(result.exitCode).not.toBe(0);
      expect(result.stderr).not.toContain(secret);
      expect(result.stderr).not.toContain(dbUrl);
      expect(result.stderr).not.toContain(dbPassword);
    }

    // Standalone startup rejects probe-only OTP delivery effects.
    const probeOnlyStandalone = standaloneRendered.replace(
      "otp_delivery_effects = []",
      'otp_delivery_effects = ["twoFactor.sendOTP"]',
    );
    expect(probeOnlyStandalone).not.toBe(standaloneRendered);
    const standaloneRejected = await runStartup(probeOnlyStandalone);
    expect(standaloneRejected.exitCode).not.toBe(0);
    expect(standaloneRejected.stderr).toMatch(/probe_only_config|probe-only/i);
    expect(standaloneRejected.stderr).not.toContain(secret);
    expect(standaloneRejected.stderr).not.toContain(dbUrl);
    expect(standaloneRejected.stderr).not.toContain(dbPassword);

  },
  { timeout: 600_000 },
);


scenario("two_factor expired challenge and cleanup", async (s) => {
  await clearTables(s);
  const email = `expired-${randomBytes(6).toString("hex")}@example.test`;
  const password = FAST_TEST_PASSWORD;
  expect((await signUpAndIn(s, email, password)).status).toBe(200);
  const enable = await postJson(s.a, s.profile.origin, "/two-factor/enable", {
    password,
    method: "totp",
  });
  expect(enable.status).toBe(200);
  const enrollment = (await enable.json()) as {
    totpURI: string;
    backupCodes: string[];
  };
  expect(
    (
      await postJson(s.a, s.profile.origin, "/two-factor/verify-totp", {
        code: totpFromUri(enrollment.totpURI),
      })
    ).status,
  ).toBe(200);
  expect((await postJson(s.a, s.profile.origin, "/sign-out", {})).status).toBe(200);

  const login = await postJson(s.a, s.profile.origin, "/sign-in/email", {
    email,
    password,
  });
  expect(login.status).toBe(200);
  await s.db.query(
    'UPDATE "public"."verification" SET "expiresAt" = now() - interval \'1 minute\' WHERE "identifier" LIKE \'2fa-%\' AND "identifier" NOT LIKE \'2fa-attempts-%\' AND "identifier" NOT LIKE \'2fa-otp-%\'',
  );
  const before = sink?.receipts.length ?? 0;
  const sent = await s.a.post("/two-factor/send-otp", {});
  expect(sent.status).toBe(401);
  expect(((await sent.json()) as { code?: string }).code).toBe(
    "INVALID_TWO_FACTOR_COOKIE",
  );
  expect((sink?.receipts.length ?? 0)).toBe(before);
  const verified = await s.a.post("/two-factor/verify-totp", {
    code: totpFromUri(enrollment.totpURI),
  });
  expect(verified.status).toBe(401);
  expect(((await verified.json()) as { code?: string }).code).toBe(
    "INVALID_TWO_FACTOR_COOKIE",
  );
  expect(await rowsFor(s, "session")).toHaveLength(0);

  // Successful verification expires the challenge cookie and creates a session.
  const fresh = await postJson(s.a, s.profile.origin, "/sign-in/email", {
    email,
    password,
  });
  expect(fresh.status).toBe(200);
  const ok = await s.a.post("/two-factor/verify-backup-code", {
    code: enrollment.backupCodes[0]!,
  });
  expect(ok.status).toBe(200);
  expect(
    ok.headers
      .getSetCookie()
      .some(
        (entry) =>
          entry.startsWith("better-auth.two_factor=;") &&
          entry.includes("Max-Age=0"),
      ),
  ).toBe(true);
  expect(await rowsFor(s, "session")).toHaveLength(1);
});

scenario("two_factor concurrent backup code conditional replace", async (s) => {
  await clearTables(s);
  const email = `conflict-${randomBytes(6).toString("hex")}@example.test`;
  const password = FAST_TEST_PASSWORD;
  expect((await signUpAndIn(s, email, password)).status).toBe(200);
  const enable = await postJson(s.a, s.profile.origin, "/two-factor/enable", {
    password,
    method: "totp",
  });
  expect(enable.status).toBe(200);
  const enrollment = (await enable.json()) as {
    totpURI: string;
    backupCodes: string[];
  };
  expect(
    (
      await postJson(s.a, s.profile.origin, "/two-factor/verify-totp", {
        code: totpFromUri(enrollment.totpURI),
      })
    ).status,
  ).toBe(200);
  expect((await postJson(s.a, s.profile.origin, "/sign-out", {})).status).toBe(200);

  const challengeCookies: string[] = [];
  for (let i = 0; i < 2; i++) {
    const response = await s.a.request("/sign-in/email", {
      method: "POST",
      credentials: "omit",
      headers: {
        "content-type": "application/json",
        origin: s.profile.origin,
      },
      body: JSON.stringify({ email, password }),
    });
    expect(response.status).toBe(200);
    const cookie = response.headers
      .getSetCookie()
      .map((entry) => entry.split(";")[0] ?? "")
      .find((entry) => entry.startsWith("better-auth.two_factor="));
    expect(cookie).toBeTruthy();
    challengeCookies.push(cookie!);
  }
  const responses = await Promise.all(
    challengeCookies.map((cookie) =>
      s.a.request("/two-factor/verify-backup-code", {
        method: "POST",
        credentials: "omit",
        headers: {
          "content-type": "application/json",
          origin: s.profile.origin,
          cookie,
        },
        body: JSON.stringify({ code: enrollment.backupCodes[0]! }),
      }),
    ),
  );
  expect(responses.filter((response) => response.ok)).toHaveLength(1);
  const loser = responses.find((response) => !response.ok)!;
  expect([401, 409]).toContain(loser.status);
  if (loser.status === 409) {
    expect(await loser.json()).toEqual({
      message: "Failed to verify backup code. Please try again.",
    });
  } else {
    expect(((await loser.json()) as { code?: string }).code).toBe(
      "INVALID_BACKUP_CODE",
    );
  }
  expect(await rowsFor(s, "session")).toHaveLength(1);
  const rows = await rowsFor(s, "twoFactor");
  expect(rows).toHaveLength(1);
  const users = await rowsFor(s, "user");
  const view = (await s.a.direct("twoFactor.facade.viewBackupCodes", {
    body: { userId: String(users[0]!.id) },
  })) as { ok: boolean; value?: { backupCodes?: string[] } };
  expect(view.ok).toBe(true);
  expect(view.value?.backupCodes).toHaveLength(9);
  expect(view.value?.backupCodes).not.toContain(enrollment.backupCodes[0]);
});

it(
  "runs two_factor totp-disabled and no-otp configurations",
  async () => {
    await runPair(twoFactorTotpDisabledProfile, async (s) => {
      await clearTables(s);
      const email = `totp-disabled-${randomBytes(6).toString("hex")}@example.test`;
      const password = FAST_TEST_PASSWORD;
      expect((await signUpAndIn(s, email, password)).status).toBe(200);
      const enableTotp = await postJson(s.a, s.profile.origin, "/two-factor/enable", {
        password,
        method: "totp",
      });
      expect(enableTotp.status).toBe(400);
      expect(((await enableTotp.json()) as { code?: string }).code).toBe(
        "TOTP_NOT_CONFIGURED",
      );
      const generated = (await s.a.direct("twoFactor.facade.generateTOTP", {
        body: { secret: "JBSWY3DPEHPK3PXP" },
      })) as { ok: boolean; status: number; code?: string };
      expect(generated).toMatchObject({
        ok: false,
        status: 400,
        code: "TOTP_NOT_CONFIGURED",
      });
      const enableOtp = await postJson(s.a, s.profile.origin, "/two-factor/enable", {
        password,
        method: "otp",
      });
      expect(enableOtp.status).toBe(200);
      const uri = await postJson(s.a, s.profile.origin, "/two-factor/get-totp-uri", {
        password,
      });
      expect(uri.status).toBe(400);
      expect(((await uri.json()) as { code?: string }).code).toBe(
        "TOTP_NOT_CONFIGURED",
      );
      expect((await postJson(s.a, s.profile.origin, "/sign-out", {})).status).toBe(200);
      const login = await postJson(s.a, s.profile.origin, "/sign-in/email", {
        email,
        password,
      });
      expect(login.status).toBe(200);
      expect(await login.json()).toEqual({
        twoFactorRedirect: true,
        twoFactorMethods: ["otp"],
      });
    });

    await runPair(twoFactorNoOtpProfile, async (s) => {
      await clearTables(s);
      const email = `no-otp-${randomBytes(6).toString("hex")}@example.test`;
      const password = FAST_TEST_PASSWORD;
      expect((await signUpAndIn(s, email, password)).status).toBe(200);
      const enableOtp = await postJson(s.a, s.profile.origin, "/two-factor/enable", {
        password,
        method: "otp",
      });
      expect(enableOtp.status).toBe(400);
      expect(((await enableOtp.json()) as { code?: string }).code).toBe(
        "OTP_NOT_CONFIGURED",
      );
      const enableTotp = await postJson(s.a, s.profile.origin, "/two-factor/enable", {
        password,
        method: "totp",
      });
      expect(enableTotp.status).toBe(200);
      const enrollment = (await enableTotp.json()) as { totpURI: string };
      expect(
        (
          await postJson(s.a, s.profile.origin, "/two-factor/verify-totp", {
            code: totpFromUri(enrollment.totpURI),
          })
        ).status,
      ).toBe(200);
      expect((await postJson(s.a, s.profile.origin, "/sign-out", {})).status).toBe(200);
      const login = await postJson(s.a, s.profile.origin, "/sign-in/email", {
        email,
        password,
      });
      expect(login.status).toBe(200);
      expect(await login.json()).toEqual({
        twoFactorRedirect: true,
        twoFactorMethods: ["totp"],
      });
      const send = await s.a.post("/two-factor/send-otp", {});
      expect(send.status).toBe(400);
      expect(((await send.json()) as { code?: string }).code).toBe(
        "OTP_NOT_CONFIGURED",
      );
    });
  },
  { timeout: 600_000 },
);


scenario("two_factor dont remember session semantics", async (s) => {
  await clearTables(s);
  const email = `remember-${randomBytes(6).toString("hex")}@example.test`;
  const password = FAST_TEST_PASSWORD;
  expect((await signUpAndIn(s, email, password)).status).toBe(200);
  const enable = await postJson(s.a, s.profile.origin, "/two-factor/enable", {
    password,
    method: "totp",
  });
  expect(enable.status).toBe(200);
  const enrollment = (await enable.json()) as { totpURI: string };
  expect(
    (
      await postJson(s.a, s.profile.origin, "/two-factor/verify-totp", {
        code: totpFromUri(enrollment.totpURI),
      })
    ).status,
  ).toBe(200);
  expect((await postJson(s.a, s.profile.origin, "/sign-out", {})).status).toBe(200);

  const login = await postJson(s.a, s.profile.origin, "/sign-in/email", {
    email,
    password,
    rememberMe: false,
  });
  expect(login.status).toBe(200);
  expect(await login.json()).toEqual({
    twoFactorRedirect: true,
    twoFactorMethods: ["totp", "otp"],
  });
  const loginRaw = login.headers.getSetCookie();
  expect(
    loginRaw.some(
      (entry) =>
        entry.startsWith("better-auth.session_token=;") &&
        entry.includes("Max-Age=0"),
    ),
  ).toBe(true);
  const marker = loginRaw.find((entry) =>
    entry.startsWith("better-auth.dont_remember="),
  );
  expect(marker).toBeTruthy();
  expect(marker).not.toContain("better-auth.dont_remember=;");

  const before = sink?.receipts.length ?? 0;
  expect((await s.a.post("/two-factor/send-otp", {})).status).toBe(200);
  const otp = await latestOtpFor(email, before);
  const verified = await s.a.post("/two-factor/verify-otp", { code: otp });
  expect(verified.status).toBe(200);
  const verifiedRaw = verified.headers.getSetCookie();
  const tokenEntry = verifiedRaw.find((entry) =>
    entry.startsWith("better-auth.session_token="),
  );
  expect(tokenEntry).toBeTruthy();
  expect(tokenEntry).not.toContain("Max-Age=");
  const sessionRow = (await rowsFor(s, "session"))[0]!;
  const createdMs = new Date(String(sessionRow.createdAt)).getTime();
  const expiresMs = new Date(String(sessionRow.expiresAt)).getTime();
  expect(expiresMs - createdMs).toBeGreaterThan(23 * 60 * 60 * 1000);
  expect(expiresMs - createdMs).toBeLessThan(25 * 60 * 60 * 1000);
});

it(
  "two_factor mapped schema CLI parity",
  async () => {
    await withDatabase(async (url) => {
      const profile = twoFactorMappedProfile;
      await migrateReference(profile, url);
      const schemaTool = await ensureSchemaTool();
      const configPath = join(
        "/tmp/opencode",
        `two-factor-schema-${randomBytes(6).toString("hex")}.toml`,
      );
      const text = renderBloodHostConfig(profile);
      await writeFile(configPath, text, "utf8");
      const env: NodeJS.ProcessEnv = {
        ...process.env,
        BETTER_AUTH_URL: profile.origin,
        BETTER_AUTH_SECRET: profile.keys.secret,
        DATABASE_URL: url,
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
  },
  { timeout: 300_000 },
);

it(
  "two_factor additive migration stays compatible with reference migrations",
  async () => {
    const schemaTool = await ensureSchemaTool();
    await withDatabase(async (url) => {
      await migrateReference(twoFactorDisabledProfile, url);
      await migrateReference(twoFactorProfile, url);
      const configPath = join(
        "/tmp/opencode",
        `two-factor-additive-${randomBytes(6).toString("hex")}.toml`,
      );
      await writeFile(
        configPath,
        renderBloodHostConfig(twoFactorProfile),
        "utf8",
      );
      const env: NodeJS.ProcessEnv = {
        ...process.env,
        BETTER_AUTH_URL: twoFactorProfile.origin,
        BETTER_AUTH_SECRET: twoFactorProfile.keys.secret,
        DATABASE_URL: url,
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
      } finally {
        await rm(configPath, { force: true });
      }
    });
  },
  { timeout: 300_000 },
);
