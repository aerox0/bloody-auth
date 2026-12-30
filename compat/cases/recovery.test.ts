import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "bun:test";
import { renderBloodHostConfig } from "../harness/blood.js";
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
import { record, type Trace } from "../harness/trace.js";
import {
  RECOVERY_DELIVERY_EFFECT,
  RECOVERY_ENV,
  RECOVERY_FAILURE_ENV,
  RECOVERY_HOOK_EFFECT,
  RECOVERY_TEMPLATE,
  RECOVERY_VERIFICATION_CREATE_HOOK,
  RECOVERY_VERIFICATION_DELETE_HOOK,
  RECOVERY_VETO_CREATE_VALUE,
  recoveryDisabledProfile,
  recoveryExpiryProfile,
  recoveryFailureProfile,
  recoveryMappedProfile,
  recoveryProfile,
  recoveryRevokeProfile,
  recoveryUuidProfile,
  recoveryVetoProfile,
} from "../profiles/recovery.js";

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
  process.env[RECOVERY_ENV.emailUrl] = `${mainSink.url}/email`;
  process.env[RECOVERY_ENV.emailToken] = mainEmailToken;
  process.env[RECOVERY_ENV.trustRoots] = mainCerts.caPath;

  failureCerts = await generateDeliveryCertificates();
  failureEmailToken = randomBytes(24).toString("hex");
  failureSink = await startDeliverySink({
    certPem: failureCerts.serverCertPem,
    keyPem: failureCerts.serverKeyPem,
    tokens: { email: failureEmailToken },
    behavior: "status503",
  });
  process.env[RECOVERY_FAILURE_ENV.emailUrl] = `${failureSink.url}/email`;
  process.env[RECOVERY_FAILURE_ENV.emailToken] = failureEmailToken;
  process.env[RECOVERY_FAILURE_ENV.trustRoots] = failureCerts.caPath;
});

afterAll(async () => {
  const errors: unknown[] = [];
  for (const key of [
    ...Object.values(RECOVERY_ENV),
    ...Object.values(RECOVERY_FAILURE_ENV),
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
  body: any;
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

function clearReceipts(sink: DeliverySink | null = mainSink): void {
  sink?.clearReceipts();
}

function receiptsFor(
  recipient: string,
  template = RECOVERY_TEMPLATE,
  sink: DeliverySink | null = mainSink,
): Array<{ recipient: string; template: string; link: string; body: string }> {
  return (sink?.receipts ?? []).filter(
    (receipt) =>
      receipt.recipient === recipient && receipt.template === template,
  );
}

function tokenFromReceipt(receipt: { link: string; body: string }): string {
  const token = new URL(receipt.link).searchParams.get("token");
  if (!token) throw new Error("reset delivery link missing token");
  return token;
}

function resetUrlFromReceipt(receipt: { body: string }): string {
  const start = receipt.body.indexOf(" at ");
  const end = receipt.body.indexOf(" (", start);
  if (start < 0 || end < 0) {
    throw new Error("reset delivery body missing rendered URL");
  }
  return decodeURIComponent(receipt.body.slice(start + 4, end));
}

async function signUp(
  side: Side,
  profile: Profile,
  email: string,
  name = "Recovery User",
  password = "Synthetic-Pass-123",
): Promise<Sent> {
  return await jsonPost(side, profile.origin, "/sign-up/email", {
    name,
    email,
    password,
  });
}

async function signIn(
  side: Side,
  profile: Profile,
  email: string,
  password: string,
  headers: Record<string, string> = {},
): Promise<Sent> {
  return await jsonPost(
    side,
    profile.origin,
    "/sign-in/email",
    { email, password },
    headers,
  );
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

function quoteIdent(name: string): string {
  return `"${name.replaceAll('"', '""')}"`;
}

type VerificationPhysical = {
  schema: string;
  table: string;
  id: string;
  identifier: string;
  value: string;
  expiresAt: string;
  createdAt: string;
  updatedAt: string;
};

type AccountPhysical = {
  schema: string;
  table: string;
  id: string;
  accountId: string;
  providerId: string;
  userId: string;
  password: string;
  createdAt: string;
  updatedAt: string;
};

function verificationPhysical(profile: Profile): VerificationPhysical {
  if (profile.schema === "auth_alt") {
    return {
      schema: "auth_alt",
      table: "app_verification",
      id: "id",
      identifier: "identifier_value",
      value: "stored_value",
      expiresAt: "expires_at",
      createdAt: "created_at",
      updatedAt: "updated_at",
    };
  }
  return {
    schema: profile.schema,
    table: "verification",
    id: "id",
    identifier: "identifier",
    value: "value",
    expiresAt: "expiresAt",
    createdAt: "createdAt",
    updatedAt: "updatedAt",
  };
}

function accountPhysical(profile: Profile): AccountPhysical {
  if (profile.schema === "auth_alt") {
    return {
      schema: "auth_alt",
      table: "app_account",
      id: "id",
      accountId: "account_id",
      providerId: "provider_id",
      userId: "user_id",
      password: "password_hash",
      createdAt: "created_at",
      updatedAt: "updated_at",
    };
  }
  return {
    schema: profile.schema,
    table: "account",
    id: "id",
    accountId: "accountId",
    providerId: "providerId",
    userId: "userId",
    password: "password",
    createdAt: "createdAt",
    updatedAt: "updatedAt",
  };
}

function qtable(schema: string, table: string): string {
  return `${quoteIdent(schema)}.${quoteIdent(table)}`;
}

type VerificationRow = Record<string, unknown>;

async function verificationRows(
  s: Pair,
  profile: Profile,
  identifier: string,
): Promise<VerificationRow[]> {
  const t = verificationPhysical(profile);
  const result = await s.db.query(
    `SELECT * FROM ${qtable(t.schema, t.table)} WHERE ${quoteIdent(t.identifier)} = $1 ORDER BY ${quoteIdent(t.createdAt)} DESC, ${quoteIdent(t.id)} DESC`,
    [identifier],
  );
  return result.rows as VerificationRow[];
}

async function countVerificationRows(
  s: Pair,
  profile: Profile,
  identifier: string,
): Promise<number> {
  return (await verificationRows(s, profile, identifier)).length;
}

async function countVerificationPrefix(
  s: Pair,
  profile: Profile,
  prefix: string,
): Promise<number> {
  const t = verificationPhysical(profile);
  const result = await s.db.query<{ n: number }>(
    `SELECT count(*)::int AS n FROM ${qtable(t.schema, t.table)} WHERE ${quoteIdent(t.identifier)} LIKE $1`,
    [`${prefix}%`],
  );
  return result.rows[0]?.n ?? 0;
}

async function insertVerificationRow(
  s: Pair,
  profile: Profile,
  row: {
    id: string;
    identifier: string;
    value: string;
    expiresAt: string;
    createdAt: string;
    updatedAt: string;
  },
): Promise<void> {
  const t = verificationPhysical(profile);
  await s.db.query(
    `INSERT INTO ${qtable(t.schema, t.table)}
      (${quoteIdent(t.id)}, ${quoteIdent(t.identifier)}, ${quoteIdent(t.value)},
       ${quoteIdent(t.expiresAt)}, ${quoteIdent(t.createdAt)}, ${quoteIdent(t.updatedAt)})
     VALUES ($1, $2, $3, $4, $5, $6)`,
    [
      row.id,
      row.identifier,
      row.value,
      row.expiresAt,
      row.createdAt,
      row.updatedAt,
    ],
  );
}

async function deleteVerificationRows(
  s: Pair,
  profile: Profile,
  identifier?: string,
): Promise<void> {
  const t = verificationPhysical(profile);
  if (identifier === undefined) {
    await s.db.query(`DELETE FROM ${qtable(t.schema, t.table)}`);
    return;
  }
  await s.db.query(
    `DELETE FROM ${qtable(t.schema, t.table)} WHERE ${quoteIdent(t.identifier)} = $1`,
    [identifier],
  );
}

async function accountRows(
  s: Pair,
  profile: Profile,
  userId: string,
): Promise<Record<string, unknown>[]> {
  const t = accountPhysical(profile);
  const result = await s.db.query(
    `SELECT * FROM ${qtable(t.schema, t.table)} WHERE ${quoteIdent(t.userId)} = $1 AND ${quoteIdent(t.providerId)} = 'credential'`,
    [userId],
  );
  return result.rows as Record<string, unknown>[];
}

async function userRow(
  s: Pair,
  profile: Profile,
  email: string,
): Promise<{ id: string; email: string } | undefined> {
  if (profile.schema === "auth_alt") {
    const result = await s.db.query<{ id: string; email: string }>(
      'SELECT "id", "email_address" AS "email" FROM "auth_alt"."app_user" WHERE "email_address" = $1',
      [email],
    );
    return result.rows[0];
  }
  const result = await s.db.query<{ id: string; email: string }>(
    'SELECT "id", "email" FROM "public"."user" WHERE "email" = $1',
    [email],
  );
  return result.rows[0];
}

function timestampMs(value: unknown): number {
  if (value instanceof Date) return value.getTime();
  return new Date(String(value)).getTime();
}

const GENERIC_MESSAGE =
  "If this email exists in our system, check your email for the reset link";
const GENERIC_BODY = { status: true, message: GENERIC_MESSAGE };

function forbiddenValues(s: Pair, profile: Profile): string[] {
  const values = [
    profile.keys.secret,
    ...(profile.keys.previous ?? []).map((entry) => entry.secret),
    ...(profile.keys.legacySecret ? [profile.keys.legacySecret] : []),
  ];
  const url = s.db.options.connectionString;
  if (url) {
    values.push(url);
    try {
      const parsed = new URL(url);
      if (parsed.password) values.push(parsed.password);
    } catch {
      // fixture URL is valid
    }
  }
  return values.filter((value) => value.length > 0);
}

function sideSnapshot(s: Pair, side: Side) {
  const label = sideLabel(s, side);
  const kind = label === "a" ? s.pairing.a : s.pairing.b;
  return `${kind}:${kind === "blood" ? s.pairing.bloodMode : "node"}`;
}

scenario("recovery", async (s) => {
  const profile = s.profile;
  const origin = profile.origin;
  const baseUrl = `${origin}${profile.basePath}`;
  const forbidden = forbiddenValues(s, profile);
  const suffix = randomBytes(6).toString("hex");
  const password = "Synthetic-Pass-123";
  const now = Date.now();
  const iso = (offsetMs: number) => new Date(now + offsetMs).toISOString();

  // Private probe operations are never mounted on the public listener.
  for (const operation of [
    "reset.direct.request",
    "reset.direct.callback",
    "reset.direct.password",
  ]) {
    for (const side of [s.a, s.b]) {
      const response = await send(side, `/${operation}`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin,
        },
        body: "{}",
      });
      expect(response.status).toBe(404);
    }
  }

  // Validation, media types and untrusted redirectTo parity.
  {
    const invalidEmail = await jsonPost(
      s.a,
      origin,
      "/request-password-reset",
      { email: "not-an-email" },
    );
    expect(invalidEmail.status).toBe(400);
    expect(invalidEmail.body).toMatchObject({ code: "VALIDATION_ERROR" });
    expect(invalidEmail.body.message).toContain("[body.email] Invalid email address");

    const missingEmail = await jsonPost(
      s.a,
      origin,
      "/request-password-reset",
      {},
    );
    expect(missingEmail.status).toBe(400);
    expect(missingEmail.body.message).toContain(
      "[body.email] Invalid input: expected string, received undefined",
    );

    const badRedirect = await jsonPost(
      s.a,
      origin,
      "/request-password-reset",
      { email: `valid-${suffix}@example.test`, redirectTo: 42 },
    );
    expect(badRedirect.status).toBe(400);
    expect(badRedirect.body).toMatchObject({
      message: "Invalid redirectURL: expected a string",
    });

    const form = await send(s.a, "/request-password-reset", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: `email=${encodeURIComponent(`form-${suffix}@example.test`)}`,
    });
    expect(form.status).toBe(415);
    expect(form.body.code).toBe("UNSUPPORTED_MEDIA_TYPE");

    const invalidJson = await send(s.a, "/request-password-reset", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: "{",
    });
    expect(invalidJson.status).toBe(400);
    expect(invalidJson.body).toEqual({
      message: "Invalid JSON in request body",
      code: "BAD_REQUEST",
    });

    for (const side of [s.a, s.b]) {
      const untrusted = await jsonPost(
        side,
        origin,
        "/request-password-reset",
        {
          email: `untrusted-${suffix}@example.test`,
          redirectTo: "https://evil.example.test/steal",
        },
      );
      expect(untrusted.status).toBe(403);
      expect(untrusted.body).toEqual({
        message: "Invalid redirectURL",
        code: "INVALID_REDIRECT_URL",
      });
    }
  }

  // Unknown email masking, known request, token shape/prefix/expiry, delivery.
  {
    const email = `known-${suffix}@example.test`;
    const signup = await signUp(s.a, profile, email, "Known User", password);
    expect(signup.status).toBe(200);
    const user = await userRow(s, profile, email);
    expect(user).toBeDefined();
    clearReceipts();

    const unknownEmail = `unknown-${suffix}@example.test`;
    for (const side of [s.a, s.b]) {
      const unknown = await jsonPost(
        side,
        origin,
        "/request-password-reset",
        { email: unknownEmail },
      );
      expect(unknown.status).toBe(200);
      expect(unknown.body).toEqual(GENERIC_BODY);
      expect(receiptsFor(unknownEmail)).toHaveLength(0);
      expect(unknown.text).not.toContain(unknownEmail);
    }

    clearReceipts();
    const redirectTo = "https://trusted.example.test/reset?foo=bar&baz=qux";
    const requested = await jsonPost(
      s.a,
      origin,
      "/request-password-reset",
      { email, redirectTo },
    );
    expect(requested.status).toBe(200);
    expect(requested.body).toEqual(GENERIC_BODY);
    const receipt = receiptsFor(email)[0];
    expect(receipt).toBeDefined();
    const token = tokenFromReceipt(receipt!);
    expect(token).toMatch(/^[A-Za-z0-9]{24}$/);
    expect(requested.text).not.toContain(token);
    expect(requested.text).not.toContain(user!.id);
    for (const value of forbidden) {
      expect(requested.text).not.toContain(value);
    }
    const expectedUrl = `${baseUrl}/reset-password/${token}?callbackURL=${encodeURIComponent(redirectTo)}`;
    expect(resetUrlFromReceipt(receipt!)).toBe(expectedUrl);
    const rows = await verificationRows(
      s,
      profile,
      `reset-password:${token}`,
    );
    expect(rows).toHaveLength(1);
    expect(rows[0]![verificationPhysical(profile).value]).toBe(user!.id);
    const delta =
      timestampMs(rows[0]![verificationPhysical(profile).expiresAt]) -
      timestampMs(rows[0]![verificationPhysical(profile).createdAt]);
    expect(Math.abs(delta - 3_600_000)).toBeLessThan(5_000);

    if (sideEmitsEffects(s, s.a)) {
      const trace = await waitForTrace(s, (candidate) =>
        candidate.effects.deliveries.some(
          (effect) =>
            effect.peer === sideLabel(s, s.a) &&
            effect.name === RECOVERY_DELIVERY_EFFECT &&
            effect.target === email,
        ),
      );
      const delivery = trace.effects.deliveries.find(
        (effect) =>
          effect.peer === sideLabel(s, s.a) &&
          effect.name === RECOVERY_DELIVERY_EFFECT &&
          effect.target === email,
      );
      expect(delivery?.url).toBe(expectedUrl);
      expect(
        (delivery?.data as { token?: string; user?: { email?: string } } | undefined)
          ?.token,
      ).toBe(token);
      expect(
        (delivery?.data as { token?: string; user?: { email?: string } } | undefined)
          ?.user?.email,
      ).toBe(email);
      expect(
        trace.effects.hooks.some(
          (hook) =>
            hook.peer === sideLabel(s, s.a) &&
            hook.name === RECOVERY_VERIFICATION_CREATE_HOOK &&
            (hook.data as { verification?: { id?: string } } | undefined)
              ?.verification?.id === String(rows[0]![verificationPhysical(profile).id]),
        ),
      ).toBe(true);
    }

    // GET callback: valid, existing query params/fragment, replacement of an
    // existing token param, relative resolution and untrusted/missing/empty.
    for (const side of [s.a, s.b]) {
      const valid = await send(
        side,
        `/reset-password/${token}?callbackURL=${encodeURIComponent("https://trusted.example.test/reset?foo=bar&baz=qux#frag")}`,
      );
      expect(valid.status).toBe(302);
      expect(valid.location).toBe(
        `https://trusted.example.test/reset?foo=bar&baz=qux&token=${token}#frag`,
      );
      expect(valid.text).toBe("");
      expect(valid.contentType).toBe("application/json");

      const replace = await send(
        side,
        `/reset-password/${token}?callbackURL=${encodeURIComponent("https://trusted.example.test/reset?token=old&x=1")}`,
      );
      expect(replace.status).toBe(302);
      expect(replace.location).toBe(
        `https://trusted.example.test/reset?token=${token}&x=1`,
      );

      const relative = await send(
        side,
        `/reset-password/${token}?callbackURL=${encodeURIComponent("/reset?x=1")}`,
      );
      expect(relative.status).toBe(302);
      expect(relative.location).toBe(`${origin}/reset?x=1&token=${token}`);

      const relativeNoSlash = await send(
        side,
        `/reset-password/${token}?callbackURL=${encodeURIComponent("reset")}`,
      );
      expect(relativeNoSlash.status).toBe(403);
      expect(relativeNoSlash.body).toEqual({
        message: "Invalid callbackURL",
        code: "INVALID_CALLBACK_URL",
      });

      const encoded = await send(
        side,
        `/reset-password/${token}?callbackURL=${encodeURIComponent("https://trusted.example.test/reset?q=a b&r=x~y")}`,
      );
      expect(encoded.status).toBe(302);
      expect(encoded.location).toBe(
        `https://trusted.example.test/reset?q=a+b&r=x%7Ey&token=${token}`,
      );

      const missingCallback = await send(
        side,
        `/reset-password/${token}`,
      );
      expect(missingCallback.status).toBe(400);
      expect(missingCallback.body).toMatchObject({ code: "VALIDATION_ERROR" });
      expect(missingCallback.body.message).toBe(
        "[query.callbackURL] Invalid input: expected string, received undefined",
      );

      const emptyCallback = await send(
        side,
        `/reset-password/${token}?callbackURL=`,
      );
      expect(emptyCallback.status).toBe(302);
      expect(emptyCallback.location).toBe(
        `${baseUrl}/error?error=INVALID_TOKEN`,
      );

      const untrusted = await send(
        side,
        `/reset-password/${token}?callbackURL=${encodeURIComponent("https://evil.example.test/cb")}`,
      );
      expect(untrusted.status).toBe(403);
      expect(untrusted.body).toEqual({
        message: "Invalid callbackURL",
        code: "INVALID_CALLBACK_URL",
      });

      const duplicate = await send(
        side,
        `/reset-password/${token}?callbackURL=%2Fa&callbackURL=%2Fb`,
      );
      expect(duplicate.status).toBe(400);
      expect(duplicate.body.message).toBe(
        "[query.callbackURL] Invalid input: expected string, received array",
      );

      const unknownToken = await send(
        side,
        `/reset-password/not-a-token?callbackURL=${encodeURIComponent("/done?x=1#f")}`,
      );
      expect(unknownToken.status).toBe(302);
      expect(unknownToken.location).toBe(
        `${origin}/done?x=1&error=INVALID_TOKEN#f`,
      );

      const extraSlash = await send(
        side,
        `/reset-password/a/b?callbackURL=%2Fcb`,
      );
      expect(extraSlash.status).toBe(404);
      const emptySegment = await send(
        side,
        `/reset-password/?callbackURL=%2Fcb`,
      );
      expect(emptySegment.status).toBe(404);
    }

    // POST validation and order: token checked before password length.
    {
      const noTokenShort = await jsonPost(
        s.a,
        origin,
        "/reset-password",
        { newPassword: "short" },
      );
      expect(noTokenShort.status).toBe(400);
      expect(noTokenShort.body).toEqual({
        message: "Invalid token",
        code: "INVALID_TOKEN",
      });
      const shortPassword = await jsonPost(
        s.a,
        origin,
        "/reset-password",
        { token, newPassword: "1234567" },
      );
      expect(shortPassword.status).toBe(400);
      expect(shortPassword.body).toEqual({
        message: "Password too short",
        code: "PASSWORD_TOO_SHORT",
      });
      const longPassword = await jsonPost(
        s.a,
        origin,
        "/reset-password",
        { token, newPassword: "a".repeat(129) },
      );
      expect(longPassword.status).toBe(400);
      expect(longPassword.body).toEqual({
        message: "Password too long",
        code: "PASSWORD_TOO_LONG",
      });
      // UTF-16 code unit boundary: 8 emoji = 16 units passes minimum.
      const astralShort = await jsonPost(
        s.a,
        origin,
        "/reset-password",
        { token, newPassword: "😀".repeat(3) },
      );
      expect(astralShort.status).toBe(400);
      expect(astralShort.body.code).toBe("PASSWORD_TOO_SHORT");

      const missingBody = await jsonPost(s.a, origin, "/reset-password", {});
      expect(missingBody.status).toBe(400);
      expect(missingBody.body.message).toContain(
        "[body.newPassword] Invalid input: expected string, received undefined",
      );
      const badTokenType = await jsonPost(s.a, origin, "/reset-password", {
        token: 5,
        newPassword: password,
      });
      expect(badTokenType.status).toBe(400);
      expect(badTokenType.body.message).toContain(
        "[body.token] Invalid input: expected string, received number",
      );
      const badQueryToken = await send(
        s.a,
        "/reset-password?token=a&token=b",
        {
          method: "POST",
          headers: { "content-type": "application/json", origin },
          body: JSON.stringify({ newPassword: password }),
        },
      );
      expect(badQueryToken.status).toBe(400);
      expect(badQueryToken.body.message).toContain(
        "[query.token] Invalid input: expected string, received array",
      );
      const formReset = await send(s.a, "/reset-password", {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: `token=${token}&newPassword=${password}`,
      });
      expect(formReset.status).toBe(415);
      expect(formReset.body.code).toBe("UNSUPPORTED_MEDIA_TYPE");
      const invalidJsonReset = await send(s.a, "/reset-password", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: "{",
      });
      expect(invalidJsonReset.status).toBe(400);
      expect(invalidJsonReset.body).toEqual({
        message: "Invalid JSON in request body",
        code: "BAD_REQUEST",
      });

      // Token remains usable after rejected passwords; reset on B with query
      // token succeeds, updates password/updatedAt and emits hooks after commit.
      const beforeAccount = await accountRows(s, profile, user!.id);
      expect(beforeAccount).toHaveLength(1);
      const beforeUpdatedAt = timestampMs(
        beforeAccount[0]![accountPhysical(profile).updatedAt],
      );
      await new Promise((resolve) => setTimeout(resolve, 30));
      const newPassword = "New-Password-123";
      const reset = await jsonPost(
        s.b,
        origin,
        `/reset-password?token=${token}`,
        { newPassword },
      );
      expect(reset.status).toBe(200);
      expect(reset.body).toEqual({ status: true });
      expect(reset.text).not.toContain(token);
      expect(reset.text).not.toContain(newPassword);
      for (const value of forbidden) {
        expect(reset.text).not.toContain(value);
      }
      const afterAccount = await accountRows(s, profile, user!.id);
      expect(afterAccount).toHaveLength(1);
      expect(
        timestampMs(afterAccount[0]![accountPhysical(profile).updatedAt]),
      ).toBeGreaterThan(beforeUpdatedAt);
      expect(afterAccount[0]![accountPhysical(profile).password]).not.toBe(
        beforeAccount[0]![accountPhysical(profile).password],
      );
      expect(await countVerificationRows(s, profile, `reset-password:${token}`)).toBe(0);

      const oldLogin = await signIn(s.a, profile, email, password);
      expect(oldLogin.status).toBe(401);
      const newLoginA = await signIn(s.a, profile, email, newPassword);
      expect(newLoginA.status).toBe(200);
      const newLoginB = await signIn(s.b, profile, email, newPassword);
      expect(newLoginB.status).toBe(200);
      const replay = await jsonPost(s.b, origin, "/reset-password", {
        token,
        newPassword: "Another-Password-123",
      });
      expect(replay.status).toBe(400);
      expect(replay.body).toEqual({
        message: "Invalid token",
        code: "INVALID_TOKEN",
      });

      if (sideEmitsEffects(s, s.b)) {
        const trace = await waitForTrace(s, (candidate) =>
          candidate.effects.hooks.some(
            (hook) =>
              hook.peer === sideLabel(s, s.b) &&
              hook.name === RECOVERY_HOOK_EFFECT &&
              (hook.data as { user?: { email?: string } } | undefined)?.user
                ?.email === email,
          ),
        );
        const hookIndex = trace.effects.hooks.findIndex(
          (hook) =>
            hook.peer === sideLabel(s, s.b) &&
            hook.name === RECOVERY_HOOK_EFFECT &&
            (hook.data as { user?: { email?: string } } | undefined)?.user
              ?.email === email,
        );
        expect(hookIndex).toBeGreaterThanOrEqual(0);
        const hook = trace.effects.hooks[hookIndex]!;
        expect(
          (hook.data as { user?: { id?: string } } | undefined)?.user?.id,
        ).toBe(user!.id);
        const deleteHookIndex = trace.effects.hooks.findIndex(
          (candidate) =>
            candidate.peer === sideLabel(s, s.b) &&
            candidate.name === RECOVERY_VERIFICATION_DELETE_HOOK &&
            (candidate.data as { verification?: { id?: string } } | undefined)
              ?.verification?.id === String(rows[0]![verificationPhysical(profile).id]),
        );
        expect(deleteHookIndex).toBeGreaterThanOrEqual(0);
        expect(deleteHookIndex).toBeLessThan(hookIndex);
      }
    }
  }

  // Body token takes precedence over query token; empty body token falls back
  // to the query token.
  {
    const emailA = `precedence-a-${suffix}@example.test`;
    const emailB = `precedence-b-${suffix}@example.test`;
    const passwordA = "Precedence-A-123";
    const passwordB = "Precedence-B-123";
    expect((await signUp(s.a, profile, emailA, "Precedence A", passwordA)).status).toBe(200);
    expect((await signUp(s.a, profile, emailB, "Precedence B", passwordB)).status).toBe(200);
    clearReceipts();
    const reqA = await jsonPost(s.a, origin, "/request-password-reset", { email: emailA });
    expect(reqA.status).toBe(200);
    const tokenA = tokenFromReceipt(receiptsFor(emailA)[0]!);
    clearReceipts();
    const reqB = await jsonPost(s.a, origin, "/request-password-reset", { email: emailB });
    expect(reqB.status).toBe(200);
    const tokenB = tokenFromReceipt(receiptsFor(emailB)[0]!);

    const newA = "Precedence-A-New-123";
    const resetA = await jsonPost(
      s.b,
      origin,
      `/reset-password?token=${tokenB}`,
      { token: tokenA, newPassword: newA },
    );
    expect(resetA.status).toBe(200);
    expect((await signIn(s.a, profile, emailA, newA)).status).toBe(200);
    expect((await signIn(s.a, profile, emailB, passwordB)).status).toBe(200);
    expect(await countVerificationRows(s, profile, `reset-password:${tokenA}`)).toBe(0);
    expect(await countVerificationRows(s, profile, `reset-password:${tokenB}`)).toBe(1);

    const newB = "Precedence-B-New-123";
    const resetB = await jsonPost(
      s.a,
      origin,
      `/reset-password?token=${tokenB}`,
      { token: "", newPassword: newB },
    );
    expect(resetB.status).toBe(200);
    expect((await signIn(s.b, profile, emailB, newB)).status).toBe(200);
  }

  // Missing user, expired token, credential account upsert and duplicate
  // verification rows cannot revive an expired challenge.
  {
    const email = `upsert-${suffix}@example.test`;
    const password0 = "Upsert-Start-123";
    expect((await signUp(s.a, profile, email, "Upsert User", password0)).status).toBe(200);
    const user = await userRow(s, profile, email);
    expect(user).toBeDefined();
    const account = await accountRows(s, profile, user!.id);
    expect(account).toHaveLength(1);
    await s.db.query(
      `DELETE FROM ${qtable(accountPhysical(profile).schema, accountPhysical(profile).table)} WHERE ${quoteIdent(accountPhysical(profile).id)} = $1`,
      [account[0]![accountPhysical(profile).id]],
    );
    expect(await accountRows(s, profile, user!.id)).toHaveLength(0);
    clearReceipts();
    expect(
      (await jsonPost(s.a, origin, "/request-password-reset", { email })).status,
    ).toBe(200);
    const token = tokenFromReceipt(receiptsFor(email)[0]!);
    const upsertPassword = "Upsert-New-123";
    const reset = await jsonPost(s.b, origin, "/reset-password", {
      token,
      newPassword: upsertPassword,
    });
    expect(reset.status).toBe(200);
    const created = await accountRows(s, profile, user!.id);
    expect(created).toHaveLength(1);
    expect(created[0]![accountPhysical(profile).providerId]).toBe("credential");
    expect(created[0]![accountPhysical(profile).accountId]).toBe(user!.id);
    expect(String(created[0]![accountPhysical(profile).password])).toMatch(
      /^[a-f0-9]{32}:[a-f0-9]{128}$/,
    );
    expect((await signIn(s.a, profile, email, upsertPassword)).status).toBe(200);

    const missingUserToken = `missingUser${randomBytes(4).toString("hex")}`;
    await insertVerificationRow(s, profile, {
      id: `missing-${suffix}`,
      identifier: `reset-password:${missingUserToken}`,
      value: `missing-user-${suffix}`,
      expiresAt: iso(60_000),
      createdAt: iso(-1_000),
      updatedAt: iso(-1_000),
    });
    const missingUser = await jsonPost(s.b, origin, "/reset-password", {
      token: missingUserToken,
      newPassword: "Missing-User-123",
    });
    expect(missingUser.status).toBe(400);
    expect(missingUser.body).toEqual({
      message: "User not found",
      code: "USER_NOT_FOUND",
    });
    expect(
      await countVerificationRows(s, profile, `reset-password:${missingUserToken}`),
    ).toBe(1);
    await deleteVerificationRows(s, profile, `reset-password:${missingUserToken}`);

    // Expired row: callback and reset both reject.
    const expiredToken = `expiredToken${randomBytes(4).toString("hex")}`;
    await insertVerificationRow(s, profile, {
      id: `expired-${suffix}`,
      identifier: `reset-password:${expiredToken}`,
      value: user!.id,
      expiresAt: iso(-1_000),
      createdAt: iso(-120_000),
      updatedAt: iso(-120_000),
    });
    const expiredCallback = await send(
      s.a,
      `/reset-password/${expiredToken}?callbackURL=${encodeURIComponent("/cb")}`,
    );
    expect(expiredCallback.status).toBe(302);
    expect(expiredCallback.location).toBe(`${origin}/cb?error=INVALID_TOKEN`);
    const expiredReset = await jsonPost(s.b, origin, "/reset-password", {
      token: expiredToken,
      newPassword: "Expired-New-123",
    });
    expect(expiredReset.status).toBe(400);
    expect(expiredReset.body.code).toBe("INVALID_TOKEN");
    await deleteVerificationRows(s, profile, `reset-password:${expiredToken}`);

    // Older valid + newer expired duplicate rows: consume semantics remove
    // every stale sibling and never revive the expired challenge.
    const dupToken = `dupToken${randomBytes(6).toString("hex")}`;
    const dupIdentifier = `reset-password:${dupToken}`;
    await insertVerificationRow(s, profile, {
      id: `dup-older-${suffix}`,
      identifier: dupIdentifier,
      value: user!.id,
      expiresAt: iso(60_000),
      createdAt: iso(-60_000),
      updatedAt: iso(-60_000),
    });
    await insertVerificationRow(s, profile, {
      id: `dup-newer-${suffix}`,
      identifier: dupIdentifier,
      value: user!.id,
      expiresAt: iso(-1_000),
      createdAt: iso(-1_000),
      updatedAt: iso(-1_000),
    });
    expect(
      await s.a.direct("consumeVerification", { identifier: dupIdentifier }),
    ).toBeNull();
    expect(
      await s.b.direct("consumeVerification", { identifier: dupIdentifier }),
    ).toBeNull();
    expect(await countVerificationRows(s, profile, dupIdentifier)).toBe(0);
    const dupCallback = await send(
      s.a,
      `/reset-password/${dupToken}?callbackURL=${encodeURIComponent("/cb")}`,
    );
    expect(dupCallback.status).toBe(302);
    expect(dupCallback.location).toBe(`${origin}/cb?error=INVALID_TOKEN`);
    const dupReset = await jsonPost(s.b, origin, "/reset-password", {
      token: dupToken,
      newPassword: "Dup-New-123",
    });
    expect(dupReset.status).toBe(400);
    expect(dupReset.body.code).toBe("INVALID_TOKEN");
    expect(await countVerificationRows(s, profile, dupIdentifier)).toBe(0);

    // Two valid duplicate rows: the newer row wins, stale siblings are removed
    // on consume, and the older row cannot be replayed.
    const multiToken = `multiToken${randomBytes(4).toString("hex")}`;
    const multiIdentifier = `reset-password:${multiToken}`;
    await insertVerificationRow(s, profile, {
      id: `multi-older-${suffix}`,
      identifier: multiIdentifier,
      value: user!.id,
      expiresAt: iso(120_000),
      createdAt: iso(-20_000),
      updatedAt: iso(-20_000),
    });
    await insertVerificationRow(s, profile, {
      id: `multi-newer-${suffix}`,
      identifier: multiIdentifier,
      value: user!.id,
      expiresAt: iso(120_000),
      createdAt: iso(-10_000),
      updatedAt: iso(-10_000),
    });
    const multiPassword = "Multi-New-123";
    const multiReset = await jsonPost(s.b, origin, "/reset-password", {
      token: multiToken,
      newPassword: multiPassword,
    });
    expect(multiReset.status).toBe(200);
    expect(await countVerificationRows(s, profile, multiIdentifier)).toBe(0);
    const multiReplay = await jsonPost(s.a, origin, "/reset-password", {
      token: multiToken,
      newPassword: "Multi-Replay-123",
    });
    expect(multiReplay.status).toBe(400);
    expect(multiReplay.body.code).toBe("INVALID_TOKEN");
    expect((await signIn(s.a, profile, email, multiPassword)).status).toBe(200);
  }

  // Rollback/retry: account update failure and verification delete failure
  // leave the token, old password and sessions intact; after the failure is
  // removed the same token succeeds.
  {
    const email = `rollback-${suffix}@example.test`;
    const oldPassword = "Rollback-Old-123";
    const newPassword = "Rollback-New-123";
    const signup = await signUp(s.a, profile, email, "Rollback User", oldPassword);
    expect(signup.status).toBe(200);
    const user = await userRow(s, profile, email);
    expect(user).toBeDefined();
    clearReceipts();
    expect(
      (await jsonPost(s.a, origin, "/request-password-reset", { email })).status,
    ).toBe(200);
    const token = tokenFromReceipt(receiptsFor(email)[0]!);
    const identifier = `reset-password:${token}`;
    const accountTable = qtable(
      accountPhysical(profile).schema,
      accountPhysical(profile).table,
    );
    const verificationTable = qtable(
      verificationPhysical(profile).schema,
      verificationPhysical(profile).table,
    );
    const fnName = `recovery_fail_${suffix}`;
    const trgName = `recovery_fail_trg_${suffix}`;

    try {
      await s.db.query(
        `CREATE OR REPLACE FUNCTION ${quoteIdent(fnName)}() RETURNS trigger AS $$ BEGIN RAISE EXCEPTION 'synthetic failure'; END; $$ LANGUAGE plpgsql`,
      );
      await s.db.query(
        `CREATE TRIGGER ${quoteIdent(trgName)} BEFORE UPDATE ON ${accountTable} FOR EACH ROW EXECUTE FUNCTION ${quoteIdent(fnName)}()`,
      );
      const failedAccount = await jsonPost(s.b, origin, "/reset-password", {
        token,
        newPassword,
      });
      expect(failedAccount.status).toBe(500);
      expect(failedAccount.text).toBe("");
      expect(await countVerificationRows(s, profile, identifier)).toBe(1);
      expect((await signIn(s.a, profile, email, oldPassword)).status).toBe(200);
      expect((await signIn(s.a, profile, email, newPassword)).status).toBe(401);
      await s.db.query(
        `DROP TRIGGER ${quoteIdent(trgName)} ON ${accountTable}`,
      );

      await s.db.query(
        `CREATE TRIGGER ${quoteIdent(trgName)} BEFORE DELETE ON ${verificationTable} FOR EACH ROW EXECUTE FUNCTION ${quoteIdent(fnName)}()`,
      );
      const failedConsume = await jsonPost(s.a, origin, "/reset-password", {
        token,
        newPassword,
      });
      expect(failedConsume.status).toBe(500);
      expect(failedConsume.text).toBe("");
      expect(await countVerificationRows(s, profile, identifier)).toBe(1);
      expect((await signIn(s.a, profile, email, oldPassword)).status).toBe(200);
      await s.db.query(
        `DROP TRIGGER ${quoteIdent(trgName)} ON ${verificationTable}`,
      );

      const retry = await jsonPost(s.b, origin, "/reset-password", {
        token,
        newPassword,
      });
      expect(retry.status).toBe(200);
      expect(retry.body).toEqual({ status: true });
      expect(await countVerificationRows(s, profile, identifier)).toBe(0);
      expect((await signIn(s.a, profile, email, newPassword)).status).toBe(200);
    } finally {
      await s.db.query(
        `DROP TRIGGER IF EXISTS ${quoteIdent(trgName)} ON ${accountTable}`,
      );
      await s.db.query(
        `DROP TRIGGER IF EXISTS ${quoteIdent(trgName)} ON ${verificationTable}`,
      );
      await s.db.query(`DROP FUNCTION IF EXISTS ${quoteIdent(fnName)}()`);
    }
  }

  // Direct trusted invocation parity: request, callback (origin skip), reset.
  {
    const email = `direct-${suffix}@example.test`;
    const startPassword = "Direct-Start-123";
    expect((await signUp(s.a, profile, email, "Direct User", startPassword)).status).toBe(200);
    const user = await userRow(s, profile, email);
    expect(user).toBeDefined();
    clearReceipts();
    const directRequest = await s.a.direct("reset.direct.request", { email });
    expect(directRequest).toEqual({ ok: true, value: GENERIC_BODY });
    const directToken = tokenFromReceipt(receiptsFor(email)[0]!);
    const directUnknown = await s.b.direct("reset.direct.request", {
      email: `direct-unknown-${suffix}@example.test`,
    });
    expect(directUnknown).toEqual({ ok: true, value: GENERIC_BODY });

    const directCallbackA = await s.a.direct("reset.direct.callback", {
      token: directToken,
      callbackURL: "https://evil.example.test/direct",
    });
    const directCallbackB = await s.b.direct("reset.direct.callback", {
      token: directToken,
      callbackURL: "https://evil.example.test/direct",
    });
    expect(directCallbackA).toEqual({
      ok: true,
      redirect: true,
      location: `https://evil.example.test/direct?token=${directToken}`,
    });
    expect(directCallbackB).toEqual(directCallbackA);

    const directEmptyCallback = await s.a.direct("reset.direct.callback", {
      token: directToken,
      callbackURL: "",
    });
    expect(directEmptyCallback).toEqual({
      ok: true,
      redirect: true,
      location: `${baseUrl}/error?error=INVALID_TOKEN`,
    });

    const directMissingToken = await s.b.direct("reset.direct.callback", {
      token: "",
      callbackURL: "/cb",
    });
    expect(directMissingToken).toEqual({
      ok: true,
      redirect: true,
      location: `${origin}/cb?error=INVALID_TOKEN`,
    });

    const directResetPassword = "Direct-New-123";
    const directResetA = await s.a.direct("reset.direct.password", {
      token: directToken,
      newPassword: directResetPassword,
    });
    expect(directResetA).toEqual({ ok: true, value: { status: true } });
    expect((await signIn(s.a, profile, email, directResetPassword)).status).toBe(200);
    const directReplay = await s.b.direct("reset.direct.password", {
      token: directToken,
      newPassword: "Direct-New-456",
    });
    expect(directReplay).toEqual({
      ok: false,
      status: 400,
      code: "INVALID_TOKEN",
      message: "Invalid token",
    });
  }

  // Required rotation race: request reset on A, rotate keys on both, follow
  // the captured GET on B, then race the token with distinct valid passwords.
  {
    const email = `rotate-${suffix}@example.test`;
    const startPassword = "Rotate-Start-123";
    const signup = await signUp(s.a, profile, email, "Rotate User", startPassword);
    expect(signup.status).toBe(200);
    const preRotationCookie = cookieHeader(signup);
    expect(preRotationCookie.length).toBeGreaterThan(0);
    clearReceipts();
    const requested = await jsonPost(
      s.a,
      origin,
      "/request-password-reset",
      { email, redirectTo: "https://trusted.example.test/reset" },
    );
    expect(requested.status).toBe(200);
    const receipt = receiptsFor(email)[0];
    expect(receipt).toBeDefined();
    const token = tokenFromReceipt(receipt!);

    const rotated = await s.rotateKeys();
    expect(rotated.keys.secret).not.toBe(profile.keys.secret);
    expect(rotated.keys.previous?.some((entry) => entry.secret === profile.keys.secret)).toBe(true);

    const followed = await send(
      s.b,
      `/reset-password/${token}?callbackURL=${encodeURIComponent("https://trusted.example.test/reset")}`,
    );
    expect(followed.status).toBe(302);
    expect(followed.location).toBe(
      `https://trusted.example.test/reset?token=${token}`,
    );
    // A pre-rotation session cookie does not interfere with the reset token
    // verification row (the row is database authority, independent of KeyRing).
    const followedWithCookie = await send(
      s.b,
      `/reset-password/${token}?callbackURL=${encodeURIComponent("https://trusted.example.test/reset")}`,
      { headers: { cookie: preRotationCookie } },
    );
    expect(followedWithCookie.status).toBe(302);
    expect(followedWithCookie.location).toBe(followed.location);

    const responses = await Promise.all([s.a,s.b].map((host,i) =>
      host.post("/reset-password",{token,newPassword:"replacement-"+i})))
    expect(responses.map(r=>r.status).sort()).toEqual([200,400])

    const bodies = await Promise.all(
      responses.map(async (response) =>
        response.status === 200 ? await response.json() : await response.json(),
      ),
    );
    const invalidBody = { message: "Invalid token", code: "INVALID_TOKEN" };
    expect(bodies[0]).toEqual(
      responses[0]!.status === 200 ? { status: true } : invalidBody,
    );
    expect(bodies[1]).toEqual(
      responses[1]!.status === 200 ? { status: true } : invalidBody,
    );
    const winnerPassword =
      responses[0]!.status === 200 ? "replacement-0" : "replacement-1";
    const loserPassword =
      responses[0]!.status === 200 ? "replacement-1" : "replacement-0";

    expect(await countVerificationRows(s, profile, `reset-password:${token}`)).toBe(0);
    expect((await signIn(s.a, profile, email, startPassword)).status).toBe(401);
    expect((await signIn(s.a, profile, email, loserPassword)).status).toBe(401);
    expect((await signIn(s.b, profile, email, loserPassword)).status).toBe(401);
    expect((await signIn(s.a, profile, email, winnerPassword)).status).toBe(200);
    expect((await signIn(s.b, profile, email, winnerPassword)).status).toBe(200);

    // Pre-rotation session cookies signed with the retired current key do not
    // authorize after rotation on either host, and do not affect the reset.
    for (const side of [s.a, s.b]) {
      const session = await send(side, "/get-session", {
        headers: { cookie: preRotationCookie },
      });
      expect(session.status).toBe(200);
      expect(session.body).toBeNull();
    }
    for (const value of forbiddenValues(s, rotated)) {
      expect(requested.text).not.toContain(value);
      expect(followed.text).not.toContain(value);
    }
  }

  // Keep unused helper referenced for future trace assertions.
  expect(sideSnapshot(s, s.a)).toContain(":");
});

// Configured expiry variant: stored expiry follows resetPasswordTokenExpiresIn,
// and an expired token is rejected on callback and reset.
it("recovery configured expiry", async () => {
  await runPair(recoveryExpiryProfile, async (s) => {
    const profile = s.profile;
    const origin = profile.origin;
    const suffix = randomBytes(6).toString("hex");
    const email = `expiry-${suffix}@example.test`;
    const password = "Expiry-Start-123";
    expect((await signUp(s.a, profile, email, "Expiry User", password)).status).toBe(200);
    const user = await userRow(s, profile, email);
    clearReceipts();
    const requested = await jsonPost(s.a, origin, "/request-password-reset", { email });
    expect(requested.status).toBe(200);
    const token = tokenFromReceipt(receiptsFor(email)[0]!);
    const t = verificationPhysical(profile);
    const rows = await verificationRows(s, profile, `reset-password:${token}`);
    expect(rows).toHaveLength(1);
    const delta =
      timestampMs(rows[0]![t.expiresAt]) - timestampMs(rows[0]![t.createdAt]);
    expect(Math.abs(delta - 120_000)).toBeLessThan(5_000);

    // Expire the row directly and verify callback/reset reject on both hosts.
    await s.db.query(
      `UPDATE ${qtable(t.schema, t.table)} SET ${quoteIdent(t.expiresAt)} = $1 WHERE ${quoteIdent(t.identifier)} = $2`,
      [new Date(Date.now() - 1000).toISOString(), `reset-password:${token}`],
    );
    const callback = await send(
      s.b,
      `/reset-password/${token}?callbackURL=${encodeURIComponent("/cb")}`,
    );
    expect(callback.status).toBe(302);
    expect(callback.location).toBe(`${origin}/cb?error=INVALID_TOKEN`);
    const reset = await jsonPost(s.b, origin, "/reset-password", {
      token,
      newPassword: "Expiry-New-123",
    });
    expect(reset.status).toBe(400);
    expect(reset.body.code).toBe("INVALID_TOKEN");
    expect((await signIn(s.a, profile, email, password)).status).toBe(200);
    expect(user).toBeDefined();
  });
}, { timeout: 600_000 });

// revokeSessionsOnPasswordReset variant: default false keeps sessions; true
// revokes them, and a session-delete failure rolls back the reset.
it("recovery session revocation and rollback", async () => {
  await runPair(recoveryRevokeProfile, async (s) => {
    const profile = s.profile;
    const origin = profile.origin;
    const suffix = randomBytes(6).toString("hex");
    const email = `revoke-${suffix}@example.test`;
    const oldPassword = "Revoke-Old-123";
    const newPassword = "Revoke-New-123";
    const signup = await signUp(s.a, profile, email, "Revoke User", oldPassword);
    expect(signup.status).toBe(200);
    const cookie = cookieHeader(signup);
    expect(cookie.length).toBeGreaterThan(0);
    clearReceipts();
    expect(
      (await jsonPost(s.a, origin, "/request-password-reset", { email })).status,
    ).toBe(200);
    const token = tokenFromReceipt(receiptsFor(email)[0]!);
    const t = verificationPhysical(profile);
    const sessionTable = qtable(
      profile.schema,
      profile.schema === "auth_alt" ? "app_session" : "session",
    );
    const fnName = `recovery_revoke_${suffix}`;
    const trgName = `recovery_revoke_trg_${suffix}`;
    try {
      await s.db.query(
        `CREATE OR REPLACE FUNCTION ${quoteIdent(fnName)}() RETURNS trigger AS $$ BEGIN RAISE EXCEPTION 'synthetic failure'; END; $$ LANGUAGE plpgsql`,
      );
      await s.db.query(
        `CREATE TRIGGER ${quoteIdent(trgName)} BEFORE DELETE ON ${sessionTable} FOR EACH ROW EXECUTE FUNCTION ${quoteIdent(fnName)}()`,
      );
      const failed = await jsonPost(s.b, origin, "/reset-password", {
        token,
        newPassword,
      });
      expect(failed.status).toBe(500);
      expect(failed.text).toBe("");
      expect(
        await countVerificationRows(s, profile, `reset-password:${token}`),
      ).toBe(1);
      const stillValid = await send(s.a, "/get-session", {
        headers: { cookie },
      });
      expect(stillValid.status).toBe(200);
      expect(stillValid.body).toMatchObject({ user: { email } });
      expect((await signIn(s.a, profile, email, oldPassword)).status).toBe(200);
      await s.db.query(`DROP TRIGGER ${quoteIdent(trgName)} ON ${sessionTable}`);

      const retry = await jsonPost(s.b, origin, "/reset-password", {
        token,
        newPassword,
      });
      expect(retry.status).toBe(200);
      expect(
        await countVerificationRows(s, profile, `reset-password:${token}`),
      ).toBe(0);
      // Authoritative reads and sensitive actions reject the revoked session;
      // a pre-reset cache cookie cannot regain authority.
      const revoked = await send(s.a, "/get-session?disableCookieCache=true", {
        headers: { cookie },
      });
      expect(revoked.status).toBe(200);
      expect(revoked.body).toBeNull();
      const staleAuthority = await jsonPost(
        s.a,
        origin,
        "/revoke-sessions",
        {},
        { cookie },
      );
      expect(staleAuthority.status).toBe(401);
      expect(staleAuthority.body).toEqual({
        message: "Unauthorized",
        code: "UNAUTHORIZED",
      });
      expect((await signIn(s.a, profile, email, newPassword)).status).toBe(200);
      expect(t.identifier).toBe("identifier");
    } finally {
      await s.db.query(
        `DROP TRIGGER IF EXISTS ${quoteIdent(trgName)} ON ${sessionTable}`,
      );
      await s.db.query(`DROP FUNCTION IF EXISTS ${quoteIdent(fnName)}()`);
    }
  });
}, { timeout: 600_000 });

// Delivery failure variant: request reset returns generic success, the token
// remains saved and usable, and no delivery effect fires.
it("recovery delivery failure keeps token", async () => {
  await runPair(recoveryFailureProfile, async (s) => {
    const profile = s.profile;
    const origin = profile.origin;
    const suffix = randomBytes(6).toString("hex");
    const email = `failure-${suffix}@example.test`;
    const password = "Failure-Start-123";
    const newPassword = "Failure-New-123";
    expect((await signUp(s.a, profile, email, "Failure User", password)).status).toBe(200);
    failureSink?.clearCounters();
    failureSink?.clearReceipts();
    const requested = await jsonPost(s.a, origin, "/request-password-reset", { email });
    expect(requested.status).toBe(200);
    expect(requested.body).toEqual(GENERIC_BODY);
    expect(failureSink?.attempts ?? 0).toBeGreaterThanOrEqual(1);
    expect(receiptsFor(email, RECOVERY_TEMPLATE, failureSink)).toHaveLength(0);
    const t = verificationPhysical(profile);
    const result = await s.db.query(
      `SELECT * FROM ${qtable(t.schema, t.table)} WHERE ${quoteIdent(t.identifier)} LIKE 'reset-password:%' ORDER BY ${quoteIdent(t.createdAt)} DESC LIMIT 1`,
    );
    expect(result.rows).toHaveLength(1);
    const identifier = String(
      result.rows[0]![t.identifier],
    );
    const token = identifier.slice("reset-password:".length);
    expect(token).toMatch(/^[A-Za-z0-9]{24}$/);
    expect((await signIn(s.a, profile, email, password)).status).toBe(200);
    const reset = await jsonPost(s.b, origin, "/reset-password", {
      token,
      newPassword,
    });
    expect(reset.status).toBe(200);
    expect((await signIn(s.a, profile, email, newPassword)).status).toBe(200);
    expect((await signIn(s.a, profile, email, password)).status).toBe(401);
  });
}, { timeout: 600_000 });

// Verification create.before veto: generic success, no delivery, no row.
it("recovery verification hook veto masks request", async () => {
  await runPair(recoveryVetoProfile, async (s) => {
    const profile = s.profile;
    const origin = profile.origin;
    const suffix = randomBytes(6).toString("hex");
    const email = `veto-${suffix}@example.test`;
    expect((await signUp(s.a, profile, email, "Veto User", "Veto-Pass-123")).status).toBe(200);
    const user = await userRow(s, profile, email);
    expect(user).toBeDefined();
    // Point the user id at the veto sentinel so both reference database hook
    // (vetoValue) and the Blood probe hook veto the reset verification row.
    const at = accountPhysical(profile);
    const accounts = await accountRows(s, profile, user!.id);
    expect(accounts).toHaveLength(1);
    const account = accounts[0]!;
    await s.db.query(
      'DELETE FROM "public"."session" WHERE "userId" = $1',
      [user!.id],
    );
    await s.db.query(
      `DELETE FROM ${qtable(at.schema, at.table)} WHERE ${quoteIdent(at.userId)} = $1`,
      [user!.id],
    );
    await s.db.query('UPDATE "public"."user" SET "id" = $1 WHERE "id" = $2', [
      RECOVERY_VETO_CREATE_VALUE,
      user!.id,
    ]);
    await s.db.query(
      `INSERT INTO ${qtable(at.schema, at.table)}
        (${quoteIdent(at.id)}, ${quoteIdent(at.accountId)}, ${quoteIdent(at.providerId)}, ${quoteIdent(at.userId)}, ${quoteIdent(at.password)}, ${quoteIdent(at.createdAt)}, ${quoteIdent(at.updatedAt)})
       VALUES ($1, $2, 'credential', $3, $4, $5, $6)`,
      [
        account[at.id],
        RECOVERY_VETO_CREATE_VALUE,
        RECOVERY_VETO_CREATE_VALUE,
        account[at.password],
        account[at.createdAt],
        account[at.updatedAt],
      ],
    );
    clearReceipts();
    const before = await countVerificationPrefix(s, profile, "reset-password:");
    // Direct invocation runs through the probe host's real verification hook
    // bridge in both embedded and standalone host modes (and through the
    // reference database hook fixture upstream), so the veto applies even when
    // the public standalone server has no probe hooks installed.
    const requested = await s.a.direct("reset.direct.request", { email });
    expect(requested).toEqual({ ok: true, value: GENERIC_BODY });
    expect(receiptsFor(email)).toHaveLength(0);
    expect(await countVerificationPrefix(s, profile, "reset-password:")).toBe(
      before,
    );
    // Reference and the Blood embedded probe host also enforce the veto over
    // HTTP through the host verification hook bridge.
    if (sideEmitsEffects(s, s.a)) {
      const httpRequested = await jsonPost(
        s.a,
        origin,
        "/request-password-reset",
        { email },
      );
      expect(httpRequested.status).toBe(200);
      expect(httpRequested.body).toEqual(GENERIC_BODY);
      expect(receiptsFor(email)).toHaveLength(0);
      expect(await countVerificationPrefix(s, profile, "reset-password:")).toBe(
        before,
      );
    }
  });
}, { timeout: 600_000 });

// Mapped schema/tables/columns/additional fields and UUID identifier strategy.
it("recovery mapped schema and uuid ids", async () => {
  await runPair(recoveryMappedProfile, async (s) => {
    const profile = s.profile;
    const origin = profile.origin;
    const suffix = randomBytes(6).toString("hex");
    const email = `mapped-${suffix}@example.test`;
    const oldPassword = "Mapped-Old-123";
    const newPassword = "Mapped-New-123";
    expect((await signUp(s.a, profile, email, "Mapped User", oldPassword)).status).toBe(200);
    const user = await userRow(s, profile, email);
    expect(user).toBeDefined();
    clearReceipts();
    expect(
      (await jsonPost(s.a, origin, "/request-password-reset", { email })).status,
    ).toBe(200);
    const token = tokenFromReceipt(receiptsFor(email)[0]!);
    const vt = verificationPhysical(profile);
    const rows = await verificationRows(s, profile, `reset-password:${token}`);
    expect(rows).toHaveLength(1);
    expect(rows[0]![vt.value]).toBe(user!.id);
    expect(rows[0]![vt.identifier]).toBe(`reset-password:${token}`);
    expect(rows[0]!.verification_internal).toBe("ver-hidden");

    const reset = await jsonPost(s.b, origin, "/reset-password", {
      token,
      newPassword,
    });
    expect(reset.status).toBe(200);
    const at = accountPhysical(profile);
    const accounts = await accountRows(s, profile, user!.id);
    expect(accounts).toHaveLength(1);
    expect(accounts[0]![at.password]).not.toBe("");
    expect(accounts[0]!.credential_meta).toBe("cred-meta");
    expect((await signIn(s.a, profile, email, newPassword)).status).toBe(200);
    expect((await signIn(s.a, profile, email, oldPassword)).status).toBe(401);
  });

  await runPair(recoveryUuidProfile, async (s) => {
    const profile = s.profile;
    const origin = profile.origin;
    const suffix = randomBytes(6).toString("hex");
    const email = `uuid-${suffix}@example.test`;
    const oldPassword = "Uuid-Old-123";
    const newPassword = "Uuid-New-123";
    expect((await signUp(s.a, profile, email, "Uuid User", oldPassword)).status).toBe(200);
    const user = await userRow(s, profile, email);
    expect(user?.id).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/,
    );
    clearReceipts();
    expect(
      (await jsonPost(s.a, origin, "/request-password-reset", { email })).status,
    ).toBe(200);
    const token = tokenFromReceipt(receiptsFor(email)[0]!);
    const reset = await jsonPost(s.b, origin, "/reset-password", {
      token,
      newPassword,
    });
    expect(reset.status).toBe(200);
    expect((await signIn(s.a, profile, email, newPassword)).status).toBe(200);
  });
}, { timeout: 600_000 });

// Disabled reset email: valid request returns RESET_PASSWORD_DISABLED after
// validation, while callback/reset routes remain mounted for manual tokens.
it("recovery disabled reset email", async () => {
  await runPair(recoveryDisabledProfile, async (s) => {
    const profile = s.profile;
    const origin = profile.origin;
    const suffix = randomBytes(6).toString("hex");
    const email = `disabled-${suffix}@example.test`;
    const oldPassword = "Disabled-Old-123";
    const newPassword = "Disabled-New-123";
    expect((await signUp(s.a, profile, email, "Disabled User", oldPassword)).status).toBe(200);
    const user = await userRow(s, profile, email);
    expect(user).toBeDefined();

    const invalid = await jsonPost(s.a, origin, "/request-password-reset", {
      email: "not-an-email",
    });
    expect(invalid.status).toBe(400);
    expect(invalid.body.code).toBe("VALIDATION_ERROR");

    const disabled = await jsonPost(s.a, origin, "/request-password-reset", {
      email,
    });
    expect(disabled.status).toBe(400);
    expect(disabled.body).toEqual({
      message: "Reset password isn't enabled",
      code: "RESET_PASSWORD_DISABLED",
    });

    const directDisabled = await s.a.direct("reset.direct.request", { email });
    expect(directDisabled).toEqual({
      ok: false,
      status: 400,
      code: "RESET_PASSWORD_DISABLED",
      message: "Reset password isn't enabled",
    });

    const token = `manualToken${randomBytes(5).toString("hex")}`;
    await insertVerificationRow(s, profile, {
      id: `manual-${suffix}`,
      identifier: `reset-password:${token}`,
      value: user!.id,
      expiresAt: new Date(Date.now() + 60_000).toISOString(),
      createdAt: new Date(Date.now() - 1000).toISOString(),
      updatedAt: new Date(Date.now() - 1000).toISOString(),
    });
    const callback = await send(
      s.b,
      `/reset-password/${token}?callbackURL=${encodeURIComponent("/cb")}`,
    );
    expect(callback.status).toBe(302);
    expect(callback.location).toBe(`${origin}/cb?token=${token}`);
    const reset = await jsonPost(s.a, origin, "/reset-password", {
      token,
      newPassword,
    });
    expect(reset.status).toBe(200);
    expect((await signIn(s.a, profile, email, newPassword)).status).toBe(200);
    if (sideEmitsEffects(s, s.a)) {
      const trace = await waitForTrace(s, (candidate) =>
        candidate.effects.hooks.some(
          (hook) =>
            hook.peer === sideLabel(s, s.a) &&
            hook.name === RECOVERY_HOOK_EFFECT &&
            (hook.data as { user?: { email?: string } } | undefined)?.user
              ?.email === email,
        ),
      );
      expect(
        trace.effects.hooks.some(
          (hook) =>
            hook.peer === sideLabel(s, s.a) &&
            hook.name === RECOVERY_HOOK_EFFECT,
        ),
      ).toBe(true);
    }
  });
}, { timeout: 600_000 });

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

describe("recovery profile and host mapping", () => {
  it("maps matched options, effects and hooks", () => {
    const reference = referenceProfile(recoveryProfile);
    expect(
      reference.effects?.deliveries?.map((fixture) => fixture.delivery),
    ).toEqual(["resetPassword"]);
    expect(reference.effects?.hooks?.map((fixture) => fixture.hook)).toEqual([
      "verification.create.after",
      "verification.delete.after",
      "onPasswordReset",
    ]);
    const toml = renderBloodHostConfig(recoveryProfile);
    expect(toml).toContain("[auth.email_password]");
    expect(toml).toContain("send_reset_password = true");
    expect(toml).toContain(
      `reset_password_template = ${JSON.stringify(RECOVERY_TEMPLATE)}`,
    );
    expect(toml).toContain(
      `reset_password_effects = ${JSON.stringify([RECOVERY_DELIVERY_EFFECT])}`,
    );
    expect(toml).toContain("reset_password_token_expires_in = 3600");
    expect(toml).toContain("revoke_sessions_on_password_reset = false");
    expect(toml).toContain(
      `on_password_reset_effects = ${JSON.stringify([RECOVERY_HOOK_EFFECT])}`,
    );
    expect(toml).not.toContain(mainEmailToken);
    expect(toml).not.toContain(mainSink?.url ?? "sink.invalid");

    const expiryToml = renderBloodHostConfig(recoveryExpiryProfile);
    expect(expiryToml).toContain("reset_password_token_expires_in = 120");
    const revokeToml = renderBloodHostConfig(recoveryRevokeProfile);
    expect(revokeToml).toContain("revoke_sessions_on_password_reset = true");
    const disabledToml = renderBloodHostConfig(recoveryDisabledProfile);
    expect(disabledToml).toContain("send_reset_password = false");
    expect(disabledToml).toContain("reset_password_template = \"\"");
    expect(disabledToml).not.toContain("[auth.delivery]");
  });

  it("rejects unsupported callbacks, unknown fields and invalid mappings", () => {
    const withProfile = (patch: Record<string, unknown>): Profile =>
      ({ ...recoveryProfile, ...patch }) as Profile;
    const options = recoveryProfile.options as Record<string, unknown>;
    const emailAndPassword = options.emailAndPassword as Record<
      string,
      unknown
    >;
    for (const key of [
      "sendResetPassword",
      "onPasswordReset",
      "password",
      "onExistingUserSignUp",
      "customSyntheticUser",
    ]) {
      expect(() =>
        referenceProfile(
          withProfile({
            options: {
              ...options,
              emailAndPassword: { ...emailAndPassword, [key]: () => undefined },
            },
          }),
        ),
      ).toThrow(/callback|unsupported|function/i);
    }
    expect(() =>
      referenceProfile(
        withProfile({
          options: {
            ...options,
            emailAndPassword: { ...emailAndPassword, extra: true },
          },
        }),
      ),
    ).toThrow(/emailAndPassword/i);
    expect(() =>
      referenceProfile(
        withProfile({
          options: {
            ...options,
            emailAndPassword: {
              ...emailAndPassword,
              resetPasswordTokenExpiresIn: -1,
            },
          },
        }),
      ),
    ).toThrow(/resetPasswordTokenExpiresIn/i);
    expect(() =>
      referenceProfile(
        withProfile({
          effects: {
            hooks: [{ hook: "onPasswordReset", name: "" }],
          },
        }),
      ),
    ).toThrow(/name/i);
    expect(() =>
      renderBloodHostConfig(
        withProfile({
          effects: {
            hooks: [],
            deliveries: [
              {
                delivery: "resetPassword",
                name: "email.reset_password",
                channel: "email",
                template: "missing.template",
              },
            ],
          },
        }),
      ),
    ).toThrow(/template|configured/i);
  });

  it(
    "rejects invalid reset settings at startup without leaking secrets",
    async () => {
      const hosts = await ensureBloodHosts();
      const directory = await mkdtemp("/tmp/opencode/recovery-startup-");
      const secret = randomBytes(24).toString("hex");
      const dbPassword = "synthetic-recovery-startup-password";
      const base = renderBloodHostConfig(recoveryProfile);
      const cases = [
        {
          label: "missing-reset-template",
          toml: base.replace(
            `reset_password_template = ${JSON.stringify(RECOVERY_TEMPLATE)}`,
            'reset_password_template = "missing.template"',
          ),
          code: "invalid_config",
        },
        {
          label: "unknown-email-password-key",
          toml: base.replace(
            "revoke_sessions_on_password_reset = false",
            "revoke_sessions_on_password_reset = false\nunknown_key = true",
          ),
          code: "unknown_config_key",
        },
        {
          label: "disabled-with-effects",
          toml: base.replace(
            "send_reset_password = true",
            "send_reset_password = false",
          ),
          code: "invalid_config",
        },
        {
          label: "expiry-out-of-range",
          toml: base.replace(
            "reset_password_token_expires_in = 3600",
            "reset_password_token_expires_in = 999999999999",
          ),
          code: "invalid_config",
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
