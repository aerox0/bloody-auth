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
import type { Profile } from "../harness/profile.js";
import { record, type Trace } from "../harness/trace.js";
import {
  USER_LIFECYCLE_AFTER_FAIL_EMAIL,
  USER_LIFECYCLE_AFTER_HOOK,
  USER_LIFECYCLE_BEFORE_HOOK,
  USER_LIFECYCLE_BEFORE_VETO_EMAIL,
  USER_LIFECYCLE_DELETE_EFFECT,
  USER_LIFECYCLE_DELETE_TEMPLATE,
  USER_LIFECYCLE_ENV,
  USER_LIFECYCLE_FAILURE_ENV,
  USER_LIFECYCLE_VETO_CREATE_VALUE,
  userLifecycleAfterFailProfile,
  userLifecycleCacheOffProfile,
  userLifecycleChunkedProfile,
  userLifecycleConfiguredExpiryProfile,
  userLifecycleDisabledProfile,
  userLifecycleFailureProfile,
  userLifecycleImmediateProfile,
  userLifecycleMappedProfile,
  userLifecycleNoFreshProfile,
  userLifecycleProfile,
  userLifecycleUuidProfile,
  userLifecycleVetoCreateProfile,
  userLifecycleVetoProfile,
} from "../profiles/user_lifecycle.js";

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
  process.env[USER_LIFECYCLE_ENV.emailUrl] = `${mainSink.url}/email`;
  process.env[USER_LIFECYCLE_ENV.emailToken] = mainEmailToken;
  process.env[USER_LIFECYCLE_ENV.trustRoots] = mainCerts.caPath;

  failureCerts = await generateDeliveryCertificates();
  failureEmailToken = randomBytes(24).toString("hex");
  failureSink = await startDeliverySink({
    certPem: failureCerts.serverCertPem,
    keyPem: failureCerts.serverKeyPem,
    tokens: { email: failureEmailToken },
    behavior: "status503",
  });
  process.env[USER_LIFECYCLE_FAILURE_ENV.emailUrl] = `${failureSink.url}/email`;
  process.env[USER_LIFECYCLE_FAILURE_ENV.emailToken] = failureEmailToken;
  process.env[USER_LIFECYCLE_FAILURE_ENV.trustRoots] = failureCerts.caPath;
});

afterAll(async () => {
  const errors: unknown[] = [];
  for (const key of [
    ...Object.values(USER_LIFECYCLE_ENV),
    ...Object.values(USER_LIFECYCLE_FAILURE_ENV),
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

const PUBLIC_USER_KEYS = [
  "createdAt",
  "email",
  "emailVerified",
  "id",
  "image",
  "name",
  "updatedAt",
];

type Sent = {
  status: number;
  body: any;
  text: string;
  cookies: string[];
  contentType: string | null;
  location: string | null;
  response: Response;
};

type DirectResult =
  | { ok: true; value: unknown; headers?: Array<[string, string]> }
  | { ok: true; redirect: true; location: string; headers?: Array<[string, string]> }
  | { ok: false; status: number; code: string; message: string };

type Physical = {
  schema: string;
  user: {
    table: string;
    id: string;
    name: string;
    email: string;
    emailVerified: string;
    image: string;
    createdAt: string;
    updatedAt: string;
    publicNote?: string;
    internal?: string;
  };
  session: {
    table: string;
    id: string;
    token: string;
    userId: string;
    expiresAt: string;
    createdAt: string;
    updatedAt: string;
    theme?: string;
    internal?: string;
  };
  account: {
    table: string;
    id: string;
    accountId: string;
    providerId: string;
    userId: string;
    password: string;
    createdAt: string;
    updatedAt: string;
  };
  verification: {
    table: string;
    id: string;
    identifier: string;
    value: string;
    expiresAt: string;
    createdAt: string;
    updatedAt: string;
  };
};

function physicalFor(profile: Profile): Physical {
  if (profile.schema === "auth_alt") {
    return {
      schema: "auth_alt",
      user: {
        table: "app_user",
        id: "id",
        name: "full_name",
        email: "email_address",
        emailVerified: "email_verified",
        image: "avatar_url",
        createdAt: "created_at",
        updatedAt: "updated_at",
        publicNote: "public_note",
        internal: "internal_note",
      },
      session: {
        table: "app_session",
        id: "id",
        token: "session_token",
        userId: "user_id",
        expiresAt: "expires_at",
        createdAt: "created_at",
        updatedAt: "updated_at",
        theme: "session_theme",
        internal: "session_internal",
      },
      account: {
        table: "app_account",
        id: "id",
        accountId: "account_id",
        providerId: "provider_id",
        userId: "user_id",
        password: "password_hash",
        createdAt: "created_at",
        updatedAt: "updated_at",
      },
      verification: {
        table: "app_verification",
        id: "id",
        identifier: "identifier_value",
        value: "stored_value",
        expiresAt: "expires_at",
        createdAt: "created_at",
        updatedAt: "updated_at",
      },
    };
  }
  return {
    schema: "public",
    user: {
      table: "user",
      id: "id",
      name: "name",
      email: "email",
      emailVerified: "emailVerified",
      image: "image",
      createdAt: "createdAt",
      updatedAt: "updatedAt",
      publicNote: "publicNote",
      internal: "internal",
    },
    session: {
      table: "session",
      id: "id",
      token: "token",
      userId: "userId",
      expiresAt: "expiresAt",
      createdAt: "createdAt",
      updatedAt: "updatedAt",
      theme: "theme",
      internal: "sessionInternal",
    },
    account: {
      table: "account",
      id: "id",
      accountId: "accountId",
      providerId: "providerId",
      userId: "userId",
      password: "password",
      createdAt: "createdAt",
      updatedAt: "updatedAt",
    },
    verification: {
      table: "verification",
      id: "id",
      identifier: "identifier",
      value: "value",
      expiresAt: "expiresAt",
      createdAt: "createdAt",
      updatedAt: "updatedAt",
    },
  };
}

function qi(name: string): string {
  return `"${name.replaceAll('"', '""')}"`;
}

function qt(schema: string, table: string): string {
  return `${qi(schema)}.${qi(table)}`;
}

async function send(
  side: Side,
  path: string,
  init: RequestInit = {},
  cookie?: string | null,
): Promise<Sent> {
  const headers = new Headers(init.headers);
  if (typeof cookie === "string" && cookie.length > 0) {
    headers.set("cookie", cookie);
  }
  const response = await side.request(path, {
    ...init,
    headers,
    credentials: "omit",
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
  options: { cookie?: string | null; headers?: Record<string, string> } = {},
): Promise<Sent> {
  return send(
    side,
    path,
    {
      method: "POST",
      headers: {
        "content-type": "application/json",
        origin,
        ...(options.headers ?? {}),
      },
      body: JSON.stringify(payload),
    },
    options.cookie,
  );
}

function rawPost(
  side: Side,
  origin: string,
  path: string,
  body: string,
  contentType: string,
  cookie?: string,
): Promise<Sent> {
  return send(
    side,
    path,
    {
      method: "POST",
      headers: { "content-type": contentType, origin },
      body,
    },
    cookie,
  );
}

function cookiePairs(setCookies: string[]): Map<string, string> {
  const out = new Map<string, string>();
  for (const cookie of setCookies) {
    const pair = (cookie.split(";")[0] ?? "").trim();
    const equals = pair.indexOf("=");
    if (equals <= 0) continue;
    const name = pair.slice(0, equals);
    const value = pair.slice(equals + 1);
    if (value.length === 0) out.delete(name);
    else out.set(name, pair);
  }
  return out;
}

function cookieHeaderFrom(setCookies: string[]): string {
  return [...cookiePairs(setCookies).values()].join("; ");
}

function cookieNames(setCookies: string[]): string[] {
  return setCookies.map(
    (cookie) => ((cookie.split(";")[0] ?? "").split("=")[0] ?? ""),
  );
}

function mergeCookieHeader(base: string, setCookies: string[]): string {
  const map = new Map<string, string>();
  for (const part of base.split(";")) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const equals = trimmed.indexOf("=");
    if (equals <= 0) continue;
    const name = trimmed.slice(0, equals);
    const value = trimmed.slice(equals + 1);
    if (value.length > 0) map.set(name, trimmed);
  }
  for (const cookie of setCookies) {
    const pair = (cookie.split(";")[0] ?? "").trim();
    const equals = pair.indexOf("=");
    if (equals <= 0) continue;
    const name = pair.slice(0, equals);
    const value = pair.slice(equals + 1);
    if (value.length === 0) map.delete(name);
    else map.set(name, pair);
  }
  return [...map.values()].join("; ");
}

function withoutCookie(cookie: string, namePart: string): string {
  return cookie
    .split(";")
    .map((part) => part.trim())
    .filter((part) => {
      if (!part) return false;
      const name = part.slice(0, part.indexOf("="));
      return !name.includes(namePart);
    })
    .join("; ");
}

function cookieNamed(cookie: string, namePart: string): string {
  return cookie
    .split(";")
    .map((part) => part.trim())
    .filter((part) => {
      if (!part) return false;
      const name = part.slice(0, part.indexOf("="));
      return name.includes(namePart);
    })
    .join("; ");
}

function expectExpiredCookie(cookies: string[], name: string): void {
  const found = cookies.find(
    (cookie) => (cookie.split(";")[0] ?? "").split("=")[0] === name,
  );
  expect(found, `missing expired cookie ${name}`).toBeDefined();
  expect(found).toMatch(/max-age=0/i);
  expect((found!.split(";")[0] ?? "").split("=")[1] ?? "").toBe("");
}

function expectExpiredSessionCookies(
  cookies: string[],
  prefix = "better-auth",
): void {
  expectExpiredCookie(cookies, `${prefix}.session_token`);
  expectExpiredCookie(cookies, `${prefix}.session_data`);
  expectExpiredCookie(cookies, `${prefix}.dont_remember`);
}

function uniqueEmail(prefix: string): string {
  return `${prefix}-${randomBytes(6).toString("hex")}@example.test`;
}

function timestampMs(value: unknown): number {
  if (value instanceof Date) return value.getTime();
  return new Date(String(value)).getTime();
}

function clearReceipts(sink: DeliverySink | null = mainSink): void {
  sink?.clearReceipts();
}

function receiptsFor(
  recipient: string,
  template = USER_LIFECYCLE_DELETE_TEMPLATE,
  sink: DeliverySink | null = mainSink,
): Array<{ recipient: string; template: string; link: string; body: string }> {
  return (sink?.receipts ?? []).filter(
    (receipt) =>
      receipt.recipient === recipient && receipt.template === template,
  );
}

function tokenFromReceipt(
  receipt: { link: string } | undefined,
): string {
  expect(receipt).toBeDefined();
  const token = new URL(receipt!.link).searchParams.get("token");
  expect(token).toBeTruthy();
  return token!;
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

async function signUp(
  s: Pair,
  side: Side,
  email: string,
  password: string,
  extra: Record<string, unknown> = {},
): Promise<Sent & { userId: string; cookie: string }> {
  const sent = await jsonPost(side, s.profile.origin, "/sign-up/email", {
    name: "Lifecycle User",
    email,
    password,
    ...extra,
  });
  expect(sent.status, `signup status for ${email}: ${sent.text}`).toBe(200);
  const userId = String((sent.body as Record<string, any>).user?.id ?? "");
  expect(userId.length).toBeGreaterThan(0);
  return { ...sent, userId, cookie: cookieHeaderFrom(sent.cookies) };
}

async function directUser(
  side: Side,
  operation: string,
  input: object,
): Promise<DirectResult> {
  const raw = await side.direct(operation, input);
  return raw as DirectResult;
}

async function physicalUser(
  s: Pair,
  profile: Profile,
  email: string,
): Promise<Record<string, unknown> | undefined> {
  const p = physicalFor(profile);
  const result = await s.db.query<Record<string, unknown>>(
    `SELECT * FROM ${qt(p.schema, p.user.table)} WHERE ${qi(p.user.email)} = $1`,
    [email],
  );
  return result.rows[0];
}

async function physicalSession(
  s: Pair,
  profile: Profile,
  token: string,
): Promise<Record<string, unknown> | undefined> {
  const p = physicalFor(profile);
  const result = await s.db.query<Record<string, unknown>>(
    `SELECT * FROM ${qt(p.schema, p.session.table)} WHERE ${qi(p.session.token)} = $1`,
    [token],
  );
  return result.rows[0];
}

async function sessionTokensFor(
  s: Pair,
  profile: Profile,
  userId: string,
): Promise<string[]> {
  const p = physicalFor(profile);
  const result = await s.db.query<{ token: string }>(
    `SELECT ${qi(p.session.token)} AS token FROM ${qt(p.schema, p.session.table)} WHERE ${qi(p.session.userId)} = $1`,
    [userId],
  );
  return result.rows.map((row) => row.token);
}

async function verificationRowsFor(
  s: Pair,
  profile: Profile,
  prefix: string,
): Promise<Array<Record<string, unknown>>> {
  const p = physicalFor(profile);
  const result = await s.db.query<Record<string, unknown>>(
    `SELECT * FROM ${qt(p.schema, p.verification.table)} WHERE ${qi(p.verification.identifier)} LIKE $1 ORDER BY ${qi(p.verification.createdAt)} ASC`,
    [`${prefix}%`],
  );
  return result.rows;
}

async function countRowsForUser(
  s: Pair,
  profile: Profile,
  userId: string,
): Promise<{ users: number; accounts: number; sessions: number }> {
  const p = physicalFor(profile);
  const result = await s.db.query<{
    users: number;
    accounts: number;
    sessions: number;
  }>(
    `SELECT
       (SELECT COUNT(*)::int FROM ${qt(p.schema, p.user.table)} WHERE ${qi(p.user.id)} = $1) AS users,
       (SELECT COUNT(*)::int FROM ${qt(p.schema, p.account.table)} WHERE ${qi(p.account.userId)} = $1) AS accounts,
       (SELECT COUNT(*)::int FROM ${qt(p.schema, p.session.table)} WHERE ${qi(p.session.userId)} = $1) AS sessions`,
    [userId],
  );
  return result.rows[0]!;
}

function expectNoSecrets(text: string, secrets: Array<string | null | undefined>): void {
  for (const secret of secrets) {
    if (!secret) continue;
    expect(text).not.toContain(secret);
  }
}

function runProcess(
  binary: string,
  args: readonly string[],
  env: NodeJS.ProcessEnv,
): Promise<{ code: number | null; stdout: string; stderr: string }> {
  return new Promise((resolveRun) => {
    const child = spawn(binary, [...args], { env, stdio: ["ignore", "pipe", "pipe"] });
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

scenario("user_lifecycle", async (s) => {
  const profile = s.profile;
  const origin = profile.origin;
  const password = "Lifecycle-Pass-123";

  // Private direct-only probe operations are never mounted publicly.
  for (const operation of [
    "user.direct.update",
    "user.direct.updateSession",
    "user.direct.delete",
    "user.direct.deleteCallback",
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

  // -------------------------------------------------------------------------
  // updateUser: validation, name/image/additional fields, hidden fields,
  // cookie replacement, revoked/missing session, cache fallback.
  // -------------------------------------------------------------------------
  {
    const email = uniqueEmail("update");
    const signup = await signUp(s, s.a, email, password, {
      publicNote: "note-1",
    });
    expect(signup.body.user.publicNote).toBe("note-1");
    expect(signup.body.user).not.toHaveProperty("internal");
    expect(Object.keys(signup.body.user).sort()).toEqual(
      [...PUBLIC_USER_KEYS, "publicNote"].sort(),
    );
    const cookie = signup.cookie;

    const arrayBody = await rawPost(
      s.a,
      origin,
      "/update-user",
      "[]",
      "application/json",
      cookie,
    );
    expect(arrayBody.status).toBe(400);
    expect(arrayBody.body).toEqual({
      message: "[body] Invalid input: expected record, received array",
      code: "VALIDATION_ERROR",
    });
    const stringBody = await rawPost(
      s.b,
      origin,
      "/update-user",
      '"text"',
      "application/json",
      cookie,
    );
    expect(stringBody.status).toBe(400);
    expect(stringBody.body).toEqual({
      message: "[body] Invalid input: expected record, received string",
      code: "VALIDATION_ERROR",
    });

    const emailReject = await jsonPost(
      s.a,
      origin,
      "/update-user",
      { email: uniqueEmail("other") },
      { cookie },
    );
    expect(emailReject.status).toBe(400);
    expect(emailReject.body).toEqual({
      message: "Email can not be updated",
      code: "EMAIL_CAN_NOT_BE_UPDATED",
    });

    const empty = await jsonPost(s.a, origin, "/update-user", {}, { cookie });
    expect(empty.status).toBe(400);
    expect(empty.body).toEqual({ message: "No fields to update" });
    const unknown = await jsonPost(
      s.a,
      origin,
      "/update-user",
      { unknownField: "value" },
      { cookie },
    );
    expect(unknown.status).toBe(400);
    expect(unknown.body).toEqual({ message: "No fields to update" });
    const falsyEmail = await jsonPost(
      s.a,
      origin,
      "/update-user",
      { email: "" },
      { cookie },
    );
    expect(falsyEmail.status).toBe(400);
    expect(falsyEmail.body).toEqual({ message: "No fields to update" });

    const hidden = await jsonPost(
      s.a,
      origin,
      "/update-user",
      { internal: "forged" },
      { cookie },
    );
    expect(hidden.status).toBe(400);
    expect(hidden.body).toEqual({
      message: "internal is not allowed to be set",
      code: "FIELD_NOT_ALLOWED",
    });
    const hiddenArray = await jsonPost(
      s.a,
      origin,
      "/update-user",
      { internal: [] },
      { cookie },
    );
    expect(hiddenArray.status).toBe(400);
    expect(hiddenArray.body).toEqual({
      message: "internal is not allowed to be set",
      code: "FIELD_NOT_ALLOWED",
    });
    const hiddenObject = await jsonPost(
      s.a,
      origin,
      "/update-user",
      { internal: {} },
      { cookie },
    );
    expect(hiddenObject.status).toBe(400);
    expect(hiddenObject.body).toEqual({
      message: "internal is not allowed to be set",
      code: "FIELD_NOT_ALLOWED",
    });
    const emailArray = await jsonPost(
      s.a,
      origin,
      "/update-user",
      { email: [], name: "Should Not Apply" },
      { cookie },
    );
    expect(emailArray.status).toBe(400);
    expect(emailArray.body).toEqual({
      message: "Email can not be updated",
      code: "EMAIL_CAN_NOT_BE_UPDATED",
    });
    const emailObject = await jsonPost(
      s.a,
      origin,
      "/update-user",
      { email: {}, name: "Should Not Apply" },
      { cookie },
    );
    expect(emailObject.status).toBe(400);
    expect(emailObject.body).toEqual({
      message: "Email can not be updated",
      code: "EMAIL_CAN_NOT_BE_UPDATED",
    });
    const hiddenFalsy = await jsonPost(
      s.a,
      origin,
      "/update-user",
      { internal: "" },
      { cookie },
    );
    expect(hiddenFalsy.status).toBe(400);
    expect(hiddenFalsy.body).toEqual({ message: "No fields to update" });

    const beforeUser = await physicalUser(s, profile, email);
    expect(beforeUser?.[physicalFor(profile).user.publicNote!]).toBe("note-1");
    expect(beforeUser?.[physicalFor(profile).user.internal!]).toBe(
      "internal-default",
    );
    const beforeSession = await physicalSession(
      s,
      profile,
      cookieNamed(cookie, "session_token").split("=")[1]!.split(".")[0]!,
    );

    const updated = await jsonPost(
      s.a,
      origin,
      "/update-user",
      {
        name: "Updated Name",
        image: "https://example.test/avatar.png",
        publicNote: "note-2",
      },
      { cookie },
    );
    expect(updated.status, updated.text).toBe(200);
    expect(updated.body).toEqual({ status: true });
    expect(cookieNames(updated.cookies).some((n) => n.includes("session_token"))).toBe(true);
    expect(cookieNames(updated.cookies).some((n) => n.includes("session_data"))).toBe(true);
    expectNoSecrets(updated.text, [password, cookie]);

    const afterCookie = mergeCookieHeader(cookie, updated.cookies);
    const session = await send(s.b, "/get-session", {}, afterCookie);
    expect(session.status).toBe(200);
    expect(session.body.user).toMatchObject({
      id: signup.userId,
      name: "Updated Name",
      email,
      image: "https://example.test/avatar.png",
      publicNote: "note-2",
    });
    expect(session.body.user).not.toHaveProperty("internal");
    expect(Object.keys(session.body.user).sort()).toEqual(
      [...PUBLIC_USER_KEYS, "publicNote"].sort(),
    );

    const afterUser = await physicalUser(s, profile, email);
    const p = physicalFor(profile);
    expect(afterUser?.[p.user.name]).toBe("Updated Name");
    expect(afterUser?.[p.user.image]).toBe("https://example.test/avatar.png");
    expect(afterUser?.[p.user.publicNote!]).toBe("note-2");
    expect(afterUser?.[p.user.internal!]).toBe("internal-default");
    expect(timestampMs(afterUser?.[p.user.updatedAt])).toBeGreaterThan(
      timestampMs(beforeUser?.[p.user.updatedAt]),
    );
    expect(afterUser?.[p.user.email]).toBe(email);
    const afterSession = await physicalSession(
      s,
      profile,
      cookieNamed(afterCookie, "session_token").split("=")[1]!.split(".")[0]!,
    );
    expect(afterSession?.[p.session.userId]).toBe(signup.userId);
    expect(afterSession?.[p.session.createdAt]).toEqual(
      beforeSession?.[p.session.createdAt],
    );

    const nameOnly = await jsonPost(
      s.a,
      origin,
      "/update-user",
      { name: "Name Only" },
      { cookie: afterCookie },
    );
    expect(nameOnly.status).toBe(200);
    const nameOnlyCookie = mergeCookieHeader(afterCookie, nameOnly.cookies);
    const afterNameOnly = await send(s.a, "/get-session", {}, nameOnlyCookie);
    expect(afterNameOnly.body.user).toMatchObject({
      name: "Name Only",
      image: "https://example.test/avatar.png",
      publicNote: "note-2",
    });

    const clearImage = await jsonPost(
      s.a,
      origin,
      "/update-user",
      { image: null },
      { cookie: nameOnlyCookie },
    );
    expect(clearImage.status).toBe(200);
    const clearedCookie = mergeCookieHeader(nameOnlyCookie, clearImage.cookies);
    const cleared = await send(s.b, "/get-session", {}, clearedCookie);
    expect(cleared.body.user.image).toBeNull();
    expect(cleared.body.user.name).toBe("Name Only");

    const additionalOnly = await jsonPost(
      s.b,
      origin,
      "/update-user",
      { publicNote: "note-3" },
      { cookie: clearedCookie },
    );
    expect(additionalOnly.status).toBe(200);
    const additionalCookie = mergeCookieHeader(clearedCookie, additionalOnly.cookies);
    const additionalRead = await send(s.a, "/get-session", {}, additionalCookie);
    expect(additionalRead.body.user).toMatchObject({
      name: "Name Only",
      image: null,
      publicNote: "note-3",
    });
    const finalUser = await physicalUser(s, profile, email);
    expect(finalUser?.[p.user.publicNote!]).toBe("note-3");
    expect(finalUser?.[p.user.internal!]).toBe("internal-default");

    // Revoked session without a usable cache cannot update the user.
    const tokenOnly = withoutCookie(additionalCookie, "session_data");
    await s.db.query(
      `DELETE FROM ${qt(p.schema, p.session.table)} WHERE ${qi(p.session.userId)} = $1`,
      [signup.userId],
    );
    const revoked = await jsonPost(
      s.a,
      origin,
      "/update-user",
      { name: "Should Not Update" },
      { cookie: tokenOnly },
    );
    expect(revoked.status).toBe(401);
    expect(revoked.body).toEqual({
      message: "Unauthorized",
      code: "UNAUTHORIZED",
    });
    expect(revoked.cookies.every((cookie) => /max-age=0/i.test(cookie))).toBe(true);
    expect((await physicalUser(s, profile, email))?.[p.user.name]).toBe(
      "Name Only",
    );

    // Missing session entirely.
    const anonymous = await jsonPost(
      s.b,
      origin,
      "/update-user",
      { name: "Anonymous" },
    );
    expect(anonymous.status).toBe(401);
    expect(anonymous.body).toEqual({
      message: "Unauthorized",
      code: "UNAUTHORIZED",
    });

    // Valid cookie cache with a missing backing row falls back to the cached
    // user and re-issues the session cookie (upstream updateUser fallback).
    const cacheEmail = uniqueEmail("update-cache");
    const cacheSignup = await signUp(s, s.a, cacheEmail, password, {
      publicNote: "cache-note",
    });
    const materialized = await send(s.a, "/get-session", {}, cacheSignup.cookie);
    expect(materialized.status).toBe(200);
    const cachedCookie = mergeCookieHeader(cacheSignup.cookie, materialized.cookies);
    const cachedToken = cookieNamed(cachedCookie, "session_token")
      .split("=")[1]!
      .split(".")[0]!;
    await s.db.query(
      `DELETE FROM ${qt(p.schema, p.session.table)} WHERE ${qi(p.session.token)} = $1`,
      [cachedToken],
    );
    const fallback = await jsonPost(
      s.a,
      origin,
      "/update-user",
      { name: "Cached Update", publicNote: "cache-note-2" },
      { cookie: cachedCookie },
    );
    expect(fallback.status).toBe(200);
    expect(fallback.body).toEqual({ status: true });
    const fallbackCookie = mergeCookieHeader(cachedCookie, fallback.cookies);
    expect(cookieNames(fallback.cookies).some((n) => n.includes("session_data"))).toBe(true);
    const fallbackRead = await send(s.b, "/get-session", {}, fallbackCookie);
    expect(fallbackRead.status).toBe(200);
    expect(fallbackRead.body.user).toMatchObject({
      id: cacheSignup.userId,
      name: "Cached Update",
      publicNote: "cache-note-2",
    });
    expect(fallbackRead.body.user).not.toHaveProperty("internal");
    expect(await physicalUser(s, profile, cacheEmail)).toBeDefined();

    // dont_remember sessions keep session-only cookies across updateUser.
    const rememberEmail = uniqueEmail("remember");
    const rememberSignup = await jsonPost(
      s.a,
      origin,
      "/sign-up/email",
      {
        name: "Remember",
        email: rememberEmail,
        password,
        rememberMe: false,
      },
    );
    expect(rememberSignup.status).toBe(200);
    const rememberCookie = cookieHeaderFrom(rememberSignup.cookies);
    const rememberUpdated = await jsonPost(
      s.a,
      origin,
      "/update-user",
      { name: "Remember Updated" },
      { cookie: rememberCookie },
    );
    expect(rememberUpdated.status).toBe(200);
    const rememberTokenCookie = rememberUpdated.cookies.find((cookie) =>
      cookie.startsWith("better-auth.session_token="),
    );
    expect(rememberTokenCookie).toBeDefined();
    expect(rememberTokenCookie!.toLowerCase()).not.toContain("max-age=");
    const rememberMarker = rememberUpdated.cookies.find((cookie) =>
      cookie.startsWith("better-auth.dont_remember="),
    );
    expect(rememberMarker).toBeDefined();
  }

  // -------------------------------------------------------------------------
  // updateSession: additional fields, updatedAt, core/hidden/unknown fields,
  // non-object rejection, missing backing row and cookie expiry.
  // -------------------------------------------------------------------------
  {
    const email = uniqueEmail("session-update");
    const signup = await signUp(s, s.a, email, password);
    const cookie = signup.cookie;
    const materialized = await send(s.a, "/get-session", {}, cookie);
    expect(materialized.status).toBe(200);
    expect(materialized.body.session.theme).toBe("light");
    expect(materialized.body.session).not.toHaveProperty("sessionInternal");
    const beforeSession = await physicalSession(
      s,
      profile,
      cookieNamed(cookie, "session_token").split("=")[1]!.split(".")[0]!,
    );
    const p = physicalFor(profile);

    const arrayBody = await rawPost(
      s.a,
      origin,
      "/update-session",
      "[]",
      "application/json",
      cookie,
    );
    expect(arrayBody.status).toBe(400);
    expect(arrayBody.body).toEqual({
      message: "[body] Invalid input: expected record, received array",
      code: "VALIDATION_ERROR",
    });

    for (const payload of [
      {},
      { token: "malicious-token" },
      { userId: "another-user" },
      { unknownField: "value" },
    ]) {
      const response = await jsonPost(
        s.a,
        origin,
        "/update-session",
        payload,
        { cookie },
      );
      expect(response.status).toBe(400);
      expect(response.body).toEqual({ message: "No fields to update" });
    }
    const hidden = await jsonPost(
      s.a,
      origin,
      "/update-session",
      { sessionInternal: "forged" },
      { cookie },
    );
    expect(hidden.status).toBe(400);
    expect(hidden.body).toEqual({
      message: "sessionInternal is not allowed to be set",
      code: "FIELD_NOT_ALLOWED",
    });
    const hiddenFalsy = await jsonPost(
      s.a,
      origin,
      "/update-session",
      { sessionInternal: "" },
      { cookie },
    );
    expect(hiddenFalsy.status).toBe(400);
    expect(hiddenFalsy.body).toEqual({ message: "No fields to update" });

    const updated = await jsonPost(
      s.a,
      origin,
      "/update-session",
      { theme: "dark" },
      { cookie },
    );
    expect(updated.status, updated.text).toBe(200);
    expect(updated.body.session).toMatchObject({
      token: cookieNamed(cookie, "session_token").split("=")[1]!.split(".")[0]!,
      userId: signup.userId,
      theme: "dark",
    });
    expect(updated.body.session).not.toHaveProperty("sessionInternal");
    expect(Object.keys(updated.body.session)).toContain("theme");
    expect(timestampMs(updated.body.session.updatedAt)).toBeGreaterThanOrEqual(
      timestampMs(beforeSession?.[p.session.updatedAt]),
    );
    expect(cookieNames(updated.cookies).some((n) => n.includes("session_token"))).toBe(true);
    expect(cookieNames(updated.cookies).some((n) => n.includes("session_data"))).toBe(true);
    const updatedCookie = mergeCookieHeader(cookie, updated.cookies);
    const read = await send(s.b, "/get-session", {}, updatedCookie);
    expect(read.status).toBe(200);
    expect(read.body.session.theme).toBe("dark");
    expect(read.body.session).not.toHaveProperty("sessionInternal");
    const afterSession = await physicalSession(
      s,
      profile,
      cookieNamed(updatedCookie, "session_token").split("=")[1]!.split(".")[0]!,
    );
    expect(afterSession?.[p.session.theme!]).toBe("dark");
    expect(afterSession?.[p.session.internal!]).toBe("session-hidden");
    expect(timestampMs(afterSession?.[p.session.updatedAt])).toBeGreaterThan(
      timestampMs(beforeSession?.[p.session.updatedAt]),
    );
    expect(afterSession?.[p.session.createdAt]).toEqual(
      beforeSession?.[p.session.createdAt],
    );

    // Missing backing row with a valid cookie cache fails closed and expires
    // every session/cache/marker cookie.
    const missingEmail = uniqueEmail("session-missing");
    const missingSignup = await signUp(s, s.a, missingEmail, password);
    const missingMaterialized = await send(s.a, "/get-session", {}, missingSignup.cookie);
    const missingCookie = mergeCookieHeader(
      missingSignup.cookie,
      missingMaterialized.cookies,
    );
    const missingToken = cookieNamed(missingCookie, "session_token")
      .split("=")[1]!
      .split(".")[0]!;
    await s.db.query(
      `DELETE FROM ${qt(p.schema, p.session.table)} WHERE ${qi(p.session.token)} = $1`,
      [missingToken],
    );
    const missingUpdate = await jsonPost(
      s.a,
      origin,
      "/update-session",
      { theme: "missing" },
      { cookie: missingCookie },
    );
    expect(missingUpdate.status).toBe(401);
    expect(missingUpdate.body).toEqual({
      message: "Failed to get session",
      code: "FAILED_TO_GET_SESSION",
    });
    expectExpiredSessionCookies(missingUpdate.cookies);
    expect(
      missingUpdate.cookies.some(
        (cookie) =>
          cookie.startsWith("better-auth.session_token=") &&
          /max-age=0/i.test(cookie),
      ),
    ).toBe(true);

    // Revoked session with only the token cookie is rejected by middleware.
    const revoked = await jsonPost(
      s.a,
      origin,
      "/update-session",
      { theme: "revoked" },
      { cookie: withoutCookie(missingCookie, "session_data") },
    );
    expect(revoked.status).toBe(401);
    expect(revoked.body).toEqual({
      message: "Unauthorized",
      code: "UNAUTHORIZED",
    });
  }

  // -------------------------------------------------------------------------
  // Session resolution precedes handler-level validation (matching upstream
  // zod -> sessionMiddleware -> handler), and middleware Set-Cookie headers
  // (cache/refresh/cleanup) are attached to handler 400 replies.
  // -------------------------------------------------------------------------
  {
    const unauthArray = await rawPost(
      s.a,
      origin,
      "/update-user",
      "[]",
      "application/json",
    );
    expect(unauthArray.status).toBe(400);
    expect(unauthArray.body).toEqual({
      message: "[body] Invalid input: expected record, received array",
      code: "VALIDATION_ERROR",
    });
    expect(unauthArray.cookies).toEqual([]);
    const unauthSessionArray = await rawPost(
      s.b,
      origin,
      "/update-session",
      "[]",
      "application/json",
    );
    expect(unauthSessionArray.status).toBe(400);
    expect(unauthSessionArray.body).toEqual({
      message: "[body] Invalid input: expected record, received array",
      code: "VALIDATION_ERROR",
    });
    expect(unauthSessionArray.cookies).toEqual([]);

    for (const payload of [
      {},
      { email: uniqueEmail("precedence") },
      { internal: "hidden" },
    ]) {
      const response = await jsonPost(
        s.a,
        origin,
        "/update-user",
        payload,
      );
      expect(response.status, JSON.stringify(payload)).toBe(401);
      expect(response.body).toEqual({
        message: "Unauthorized",
        code: "UNAUTHORIZED",
      });
      expect(response.cookies).toEqual([]);
    }
    for (const payload of [{}, { theme: "dark" }]) {
      const response = await jsonPost(
        s.b,
        origin,
        "/update-session",
        payload,
      );
      expect(response.status, JSON.stringify(payload)).toBe(401);
      expect(response.body).toEqual({
        message: "Unauthorized",
        code: "UNAUTHORIZED",
      });
      expect(response.cookies).toEqual([]);
    }

    // Valid signed token whose backing row was revoked: 401 with expired
    // cleanup cookies even when the handler body would be a 400.
    const revokedEmail = uniqueEmail("precedence-revoked");
    const revokedUser = await signUp(s, s.a, revokedEmail, password);
    const p = physicalFor(profile);
    const revokedToken = cookieNamed(revokedUser.cookie, "session_token")
      .split("=")[1]!
      .split(".")[0]!;
    await s.db.query(
      `DELETE FROM ${qt(p.schema, p.session.table)} WHERE ${qi(p.session.token)} = $1`,
      [revokedToken],
    );
    const revokedPrecedence = await jsonPost(
      s.a,
      origin,
      "/update-user",
      { email: uniqueEmail("precedence-other") },
      { cookie: withoutCookie(revokedUser.cookie, "session_data") },
    );
    expect(revokedPrecedence.status).toBe(401);
    expect(revokedPrecedence.body).toEqual({
      message: "Unauthorized",
      code: "UNAUTHORIZED",
    });
    expect(revokedPrecedence.cookies.length).toBeGreaterThan(0);
    expect(
      revokedPrecedence.cookies.every((cookie) => /max-age=0/i.test(cookie)),
    ).toBe(true);

    // Authenticated token-only cookie (no session_data): middleware reads DB
    // and emits a session_data cache header, which handler 400s must retain.
    const authEmail = uniqueEmail("precedence-auth");
    const authUser = await signUp(s, s.b, authEmail, password);
    const tokenOnly = withoutCookie(authUser.cookie, "session_data");
    const emailReject = await jsonPost(
      s.b,
      origin,
      "/update-user",
      { email: uniqueEmail("precedence-other") },
      { cookie: tokenOnly },
    );
    expect(emailReject.status).toBe(400);
    expect(emailReject.body).toEqual({
      message: "Email can not be updated",
      code: "EMAIL_CAN_NOT_BE_UPDATED",
    });
    expect(
      cookieNames(emailReject.cookies).some((name) =>
        name.includes("session_data"),
      ),
    ).toBe(true);

    const noFields = await jsonPost(
      s.b,
      origin,
      "/update-user",
      {},
      { cookie: tokenOnly },
    );
    expect(noFields.status).toBe(400);
    expect(noFields.body).toEqual({ message: "No fields to update" });
    expect(
      cookieNames(noFields.cookies).some((name) =>
        name.includes("session_data"),
      ),
    ).toBe(true);

    const hidden = await jsonPost(
      s.b,
      origin,
      "/update-user",
      { internal: "forged" },
      { cookie: tokenOnly },
    );
    expect(hidden.status).toBe(400);
    expect(hidden.body).toEqual({
      message: "internal is not allowed to be set",
      code: "FIELD_NOT_ALLOWED",
    });
    expect(
      cookieNames(hidden.cookies).some((name) =>
        name.includes("session_data"),
      ),
    ).toBe(true);

    const sessionNoFields = await jsonPost(
      s.a,
      origin,
      "/update-session",
      {},
      { cookie: tokenOnly },
    );
    expect(sessionNoFields.status).toBe(400);
    expect(sessionNoFields.body).toEqual({ message: "No fields to update" });
    expect(
      cookieNames(sessionNoFields.cookies).some((name) =>
        name.includes("session_data"),
      ),
    ).toBe(true);
  }

  // -------------------------------------------------------------------------
  // Required snippet: mailed deletion token presented under another session
  // owner burns the token; retry as owner fails; neither user is deleted.
  // -------------------------------------------------------------------------
  {
    const ownerEmail = uniqueEmail("owner");
    const wrongEmail = uniqueEmail("wrong");
    const owner = await signUp(s, s.a, ownerEmail, password);
    const wrong = await signUp(s, s.b, wrongEmail, password);
    clearReceipts();
    const requested = await jsonPost(
      s.a,
      origin,
      "/delete-user",
      { callbackURL: "/goodbye?x=1", password },
      { cookie: owner.cookie },
    );
    expect(requested.status, requested.text).toBe(200);
    expect(requested.body).toEqual({
      success: true,
      message: "Verification email sent",
    });
    expectNoSecrets(requested.text, [password, owner.cookie]);
    const receipt = receiptsFor(ownerEmail)[0];
    expect(receipt).toBeDefined();
    const token = tokenFromReceipt(receipt);
    expect(token).toMatch(/^[a-z0-9]{32}$/);
    expect(receipt!.recipient).toBe(ownerEmail);
    expect(receipt!.template).toBe(USER_LIFECYCLE_DELETE_TEMPLATE);
    expect(receipt!.body).toContain(ownerEmail);
    const expectedUrl = `${origin}/api/auth/delete-user/callback?token=${token}&callbackURL=${encodeURIComponent("/goodbye?x=1")}`;
    if (sideEmitsEffects(s, s.a)) {
      const trace = await waitForTrace(s, (candidate) =>
        candidate.effects.deliveries.some(
          (effect) =>
            effect.peer === sideLabel(s, s.a) &&
            effect.name === USER_LIFECYCLE_DELETE_EFFECT &&
            effect.target === ownerEmail,
        ),
      );
      const effect = trace.effects.deliveries.find(
        (candidate) =>
          candidate.peer === sideLabel(s, s.a) &&
          candidate.name === USER_LIFECYCLE_DELETE_EFFECT &&
          candidate.target === ownerEmail,
      );
      expect(effect?.url).toBe(expectedUrl);
      expect((effect?.data as { token?: string } | undefined)?.token).toBe(token);
      expect(
        (effect?.data as { user?: { email?: string } } | undefined)?.user?.email,
      ).toBe(ownerEmail);
    }

    const rows = await verificationRowsFor(s, profile, "delete-account-");
    expect(rows).toHaveLength(1);
    const p = physicalFor(profile);
    expect(rows[0]?.[p.verification.identifier]).toBe(`delete-account-${token}`);
    expect(rows[0]?.[p.verification.value]).toBe(owner.userId);
    const expiresMs = timestampMs(rows[0]?.[p.verification.expiresAt]);
    expect(expiresMs).toBeGreaterThan(Date.now() + 86_000 * 1000);
    expect(expiresMs).toBeLessThan(Date.now() + 86_500 * 1000);

    // POST /delete-user body callbackURL is origin-checked by global middleware.
    const untrustedPostCallback = await jsonPost(
      s.a,
      origin,
      "/delete-user",
      { callbackURL: "https://evil.example.test/steal" },
      { cookie: owner.cookie },
    );
    expect(untrustedPostCallback.status).toBe(403);
    expect(untrustedPostCallback.body).toEqual({
      message: "Invalid callbackURL",
      code: "INVALID_CALLBACK_URL",
    });
    expect(await verificationRowsFor(s, profile, "delete-account-")).toHaveLength(1);
    expect(receiptsFor(ownerEmail)).toHaveLength(1);

    const wrongOwner = await jsonPost(
      s.b,
      origin,
      "/delete-user",
      { token },
      { cookie: wrong.cookie },
    );
    expect(wrongOwner.status).toBe(404);
    expect(wrongOwner.body).toEqual({
      message: "Invalid token",
      code: "INVALID_TOKEN",
    });
    expectNoSecrets(wrongOwner.text, [token, password, wrong.cookie]);
    const retry = await jsonPost(
      s.a,
      origin,
      "/delete-user",
      { token },
      { cookie: owner.cookie },
    );
    expect([wrongOwner.status, retry.status]).toEqual([404, 404]);
    expect(retry.body).toEqual({
      message: "Invalid token",
      code: "INVALID_TOKEN",
    });
    expectNoSecrets(retry.text, [token, password, owner.cookie]);
    expect(await physicalUser(s, profile, ownerEmail)).toBeDefined();
    expect(await physicalUser(s, profile, wrongEmail)).toBeDefined();
    expect(await sessionTokensFor(s, profile, owner.userId)).toHaveLength(1);
    expect(await sessionTokensFor(s, profile, wrong.userId)).toHaveLength(1);
    expect(await verificationRowsFor(s, profile, "delete-account-")).toHaveLength(0);
    // Existing sessions remain valid after failed token attempts.
    const ownerStill = await send(s.a, "/get-session", {}, owner.cookie);
    expect(ownerStill.status).toBe(200);
    expect(ownerStill.body.user.id).toBe(owner.userId);
    const wrongStill = await send(s.b, "/get-session", {}, wrong.cookie);
    expect(wrongStill.status).toBe(200);
    expect(wrongStill.body.user.id).toBe(wrong.userId);
  }

  // -------------------------------------------------------------------------
  // deleteUser token branch + password verification order and single use.
  // -------------------------------------------------------------------------
  {
    const email = uniqueEmail("delete-token");
    const user = await signUp(s, s.a, email, password);
    clearReceipts();
    const requested = await jsonPost(
      s.a,
      origin,
      "/delete-user",
      {},
      { cookie: user.cookie },
    );
    expect(requested.status).toBe(200);
    expect(requested.body).toEqual({
      success: true,
      message: "Verification email sent",
    });
    const token = tokenFromReceipt(receiptsFor(email)[0]);

    const wrongPassword = await jsonPost(
      s.a,
      origin,
      "/delete-user",
      { token, password: "Wrong-Password-999" },
      { cookie: user.cookie },
    );
    expect(wrongPassword.status).toBe(400);
    expect(wrongPassword.body).toEqual({
      message: "Invalid password",
      code: "INVALID_PASSWORD",
    });
    expect(await verificationRowsFor(s, profile, "delete-account-")).toHaveLength(1);

    const tooLong = await jsonPost(
      s.a,
      origin,
      "/delete-user",
      { password: "x".repeat(129) },
      { cookie: user.cookie },
    );
    expect(tooLong.status).toBe(400);
    expect(tooLong.body).toEqual({
      message: "Password too long",
      code: "PASSWORD_TOO_LONG",
    });

    const deleted = await jsonPost(
      s.a,
      origin,
      "/delete-user",
      { token, password },
      { cookie: user.cookie },
    );
    expect(deleted.status, deleted.text).toBe(200);
    expect(deleted.body).toEqual({
      success: true,
      message: "User deleted",
    });
    expectExpiredSessionCookies(deleted.cookies);
    expectNoSecrets(deleted.text, [token, password, user.cookie]);
    expect(await physicalUser(s, profile, email)).toBeUndefined();
    expect(await countRowsForUser(s, profile, user.userId)).toEqual({
      users: 0,
      accounts: 0,
      sessions: 0,
    });
    expect(await verificationRowsFor(s, profile, "delete-account-")).toHaveLength(0);

    const reused = await jsonPost(
      s.a,
      origin,
      "/delete-user",
      { token },
      { cookie: user.cookie },
    );
    expect(reused.status).toBe(401);
    expect(reused.body).toEqual({
      message: "Unauthorized",
      code: "UNAUTHORIZED",
    });
  }

  // -------------------------------------------------------------------------
  // GET /delete-user/callback: validation, origin checks, revoked cache,
  // redirect and JSON responses with cookie expiry.
  // -------------------------------------------------------------------------
  {
    const invalidQuery = await send(s.a, "/delete-user/callback");
    expect(invalidQuery.status).toBe(400);
    expect(invalidQuery.body).toMatchObject({ code: "VALIDATION_ERROR" });
    expect(invalidQuery.body.message).toContain("[query.token]");

    const email = uniqueEmail("callback");
    const user = await signUp(s, s.a, email, password);
    clearReceipts();
    const requested = await jsonPost(
      s.a,
      origin,
      "/delete-user",
      { callbackURL: "/after-delete?x=1" },
      { cookie: user.cookie },
    );
    expect(requested.status).toBe(200);
    const token = tokenFromReceipt(receiptsFor(email)[0]);

    const untrusted = await send(
      s.a,
      `/delete-user/callback?token=${token}&callbackURL=${encodeURIComponent("https://evil.example.test/done")}`,
      {},
      user.cookie,
    );
    expect(untrusted.status).toBe(403);
    expect(untrusted.body).toEqual({
      message: "Invalid callbackURL",
      code: "INVALID_CALLBACK_URL",
    });
    expect(await physicalUser(s, profile, email)).toBeDefined();
    expect(await verificationRowsFor(s, profile, "delete-account-")).toHaveLength(1);

    const noSession = await send(
      s.b,
      `/delete-user/callback?token=${token}`,
    );
    expect(noSession.status).toBe(404);
    expect(noSession.body).toEqual({
      message: "Failed to get user info",
      code: "FAILED_TO_GET_USER_INFO",
    });
    expect(await physicalUser(s, profile, email)).toBeDefined();

    // Revoked backing session with a stale cookie cache cannot delete.
    const materialized = await send(s.a, "/get-session", {}, user.cookie);
    const cachedCookie = mergeCookieHeader(user.cookie, materialized.cookies);
    const p = physicalFor(profile);
    const tokenValue = cookieNamed(cachedCookie, "session_token")
      .split("=")[1]!
      .split(".")[0]!;
    await s.db.query(
      `DELETE FROM ${qt(p.schema, p.session.table)} WHERE ${qi(p.session.token)} = $1`,
      [tokenValue],
    );
    const revokedCached = await send(
      s.a,
      `/delete-user/callback?token=${token}`,
      {},
      cachedCookie,
    );
    expect(revokedCached.status).toBe(404);
    expect(revokedCached.body).toEqual({
      message: "Failed to get user info",
      code: "FAILED_TO_GET_USER_INFO",
    });
    expect(await physicalUser(s, profile, email)).toBeDefined();
    expect(await verificationRowsFor(s, profile, "delete-account-")).toHaveLength(1);

    // Fresh sign-in as owner can still complete deletion with the token.
    const signIn = await jsonPost(s.a, origin, "/sign-in/email", {
      email,
      password,
    });
    expect(signIn.status).toBe(200);
    const freshCookie = cookieHeaderFrom(signIn.cookies);
    clearReceipts();
    const deleteRedirect = await send(
      s.a,
      `/delete-user/callback?token=${token}&callbackURL=${encodeURIComponent("https://trusted.example.test/bye?x=1")}`,
      {},
      freshCookie,
    );
    expect(deleteRedirect.status).toBe(302);
    expect(deleteRedirect.location).toBe("https://trusted.example.test/bye?x=1");
    expect(deleteRedirect.text).toBe("");
    expectExpiredSessionCookies(deleteRedirect.cookies);
    expect(await physicalUser(s, profile, email)).toBeUndefined();
    expect(await countRowsForUser(s, profile, user.userId)).toEqual({
      users: 0,
      accounts: 0,
      sessions: 0,
    });
    expect(await verificationRowsFor(s, profile, "delete-account-")).toHaveLength(0);

    // JSON callback path with relative callbackURL absent.
    const jsonEmail = uniqueEmail("callback-json");
    const jsonUser = await signUp(s, s.b, jsonEmail, password);
    clearReceipts();
    expect(
      (
        await jsonPost(
          s.b,
          origin,
          "/delete-user",
          {},
          { cookie: jsonUser.cookie },
        )
      ).status,
    ).toBe(200);
    const jsonToken = tokenFromReceipt(receiptsFor(jsonEmail)[0]);
    const jsonDelete = await send(
      s.a,
      `/delete-user/callback?token=${jsonToken}`,
      {},
      jsonUser.cookie,
    );
    expect(jsonDelete.status).toBe(200);
    expect(jsonDelete.body).toEqual({
      success: true,
      message: "User deleted",
    });
    expectExpiredSessionCookies(jsonDelete.cookies);
    expect(await physicalUser(s, profile, jsonEmail)).toBeUndefined();

    // Relative callbackURL redirects and preserves query parameters.
    const relativeEmail = uniqueEmail("callback-relative");
    const relativeUser = await signUp(s, s.a, relativeEmail, password);
    clearReceipts();
    expect(
      (
        await jsonPost(
          s.a,
          origin,
          "/delete-user",
          {},
          { cookie: relativeUser.cookie },
        )
      ).status,
    ).toBe(200);
    const relativeToken = tokenFromReceipt(receiptsFor(relativeEmail)[0]);
    const relativeDelete = await send(
      s.b,
      `/delete-user/callback?token=${relativeToken}&callbackURL=${encodeURIComponent("/done?x=1&y=2")}`,
      {},
      relativeUser.cookie,
    );
    expect(relativeDelete.status).toBe(302);
    expect(relativeDelete.location).toBe("/done?x=1&y=2");
    expect(relativeDelete.contentType).toBe("application/json");
    expect(relativeDelete.text).toBe("");
    expectExpiredSessionCookies(relativeDelete.cookies);
    expect(await physicalUser(s, profile, relativeEmail)).toBeUndefined();

    // GET callback wrong owner burns token and leaves both users intact.
    const ownerEmail = uniqueEmail("callback-owner");
    const wrongEmail = uniqueEmail("callback-wrong");
    const owner = await signUp(s, s.a, ownerEmail, password);
    const wrong = await signUp(s, s.b, wrongEmail, password);
    clearReceipts();
    expect(
      (
        await jsonPost(
          s.a,
          origin,
          "/delete-user",
          {},
          { cookie: owner.cookie },
        )
      ).status,
    ).toBe(200);
    const ownerToken = tokenFromReceipt(receiptsFor(ownerEmail)[0]);
    const wrongCallback = await send(
      s.b,
      `/delete-user/callback?token=${ownerToken}`,
      {},
      wrong.cookie,
    );
    expect(wrongCallback.status).toBe(404);
    expect(wrongCallback.body).toEqual({
      message: "Invalid token",
      code: "INVALID_TOKEN",
    });
    const ownerRetry = await send(
      s.a,
      `/delete-user/callback?token=${ownerToken}`,
      {},
      owner.cookie,
    );
    expect([wrongCallback.status, ownerRetry.status]).toEqual([404, 404]);
    expect(ownerRetry.body).toEqual({
      message: "Invalid token",
      code: "INVALID_TOKEN",
    });
    expect(await physicalUser(s, profile, ownerEmail)).toBeDefined();
    expect(await physicalUser(s, profile, wrongEmail)).toBeDefined();
    expect(await verificationRowsFor(s, profile, "delete-account-")).toHaveLength(0);
  }

  // -------------------------------------------------------------------------
  // Direct invocation / typed façade parity for update/updateSession/delete
  // and deleteCallback, including trusted callback origin skip.
  // -------------------------------------------------------------------------
  {
    const email = uniqueEmail("direct");
    const user = await signUp(s, s.a, email, password);
    const directUpdate = await directUser(s.a, "user.direct.update", {
      body: { name: "Direct Name", publicNote: "direct-note" },
      cookie: user.cookie,
    });
    expect(directUpdate).toEqual({ ok: true, value: { status: true } });
    const read = await send(
      s.b,
      "/get-session?disableCookieCache=true",
      {},
      user.cookie,
    );
    expect(read.body.user).toMatchObject({
      name: "Direct Name",
      publicNote: "direct-note",
    });
    const directUpdateBad = await directUser(s.a, "user.direct.update", {
      body: { email: uniqueEmail("bad") },
      cookie: user.cookie,
    });
    expect(directUpdateBad).toEqual({
      ok: false,
      status: 400,
      code: "EMAIL_CAN_NOT_BE_UPDATED",
      message: "Email can not be updated",
    });

    const directSession = await directUser(s.b, "user.direct.updateSession", {
      body: { theme: "direct-theme" },
      cookie: user.cookie,
    });
    expect(directSession.ok).toBe(true);
    if (directSession.ok && "value" in directSession) {
      expect((directSession.value as any).session.theme).toBe("direct-theme");
    }
    const directSessionBad = await directUser(
      s.b,
      "user.direct.updateSession",
      { body: {}, cookie: user.cookie },
    );
    expect(directSessionBad).toEqual({
      ok: false,
      status: 400,
      code: "",
      message: "No fields to update",
    });

    const revokedEmail = uniqueEmail("direct-delete");
    const revokedUser = await signUp(s, s.a, revokedEmail, password);
    clearReceipts();
    const requested = await jsonPost(
      s.a,
      origin,
      "/delete-user",
      {},
      { cookie: revokedUser.cookie },
    );
    expect(requested.status).toBe(200);
    const token = tokenFromReceipt(receiptsFor(revokedEmail)[0]);
    const directCallback = await directUser(s.a, "user.direct.deleteCallback", {
      query: {
        token,
        callbackURL: "https://evil.example.test/direct",
      },
      cookie: revokedUser.cookie,
    });
    expect(directCallback).toEqual({
      ok: true,
      redirect: true,
      location: "https://evil.example.test/direct",
    });
    expect(await physicalUser(s, profile, revokedEmail)).toBeUndefined();

    const directEmail = uniqueEmail("direct-delete");
    const directUserSignup = await signUp(s, s.a, directEmail, password);
    clearReceipts();
    const directRequest = await directUser(s.a, "user.direct.delete", {
      body: {},
      cookie: directUserSignup.cookie,
    });
    expect(directRequest).toEqual({
      ok: true,
      value: { success: true, message: "Verification email sent" },
    });
    const directToken = tokenFromReceipt(receiptsFor(directEmail)[0]);
    const directDelete = await directUser(s.a, "user.direct.delete", {
      body: { token: directToken },
      cookie: directUserSignup.cookie,
    });
    expect(directDelete).toEqual({
      ok: true,
      value: { success: true, message: "User deleted" },
    });
    expect(await physicalUser(s, profile, directEmail)).toBeUndefined();

    // Direct validation precedence mirrors upstream: record-body validation
    // happens before session middleware, while email/additional/no-fields
    // checks happen after session resolution.
    const directArray = await directUser(s.b, "user.direct.update", {
      body: [],
    });
    expect(directArray).toEqual({
      ok: false,
      status: 400,
      code: "VALIDATION_ERROR",
      message: "[body] Invalid input: expected record, received array",
    });
    for (const body of [
      {},
      { email: uniqueEmail("direct-precedence") },
      { internal: "hidden" },
    ]) {
      const noSession = await directUser(s.b, "user.direct.update", { body });
      expect(noSession, JSON.stringify(body)).toEqual({
        ok: false,
        status: 401,
        code: "UNAUTHORIZED",
        message: "Unauthorized",
      });
    }
    const sessionNoSession = await directUser(
      s.b,
      "user.direct.updateSession",
      { body: { theme: "dark" } },
    );
    expect(sessionNoSession).toEqual({
      ok: false,
      status: 401,
      code: "UNAUTHORIZED",
      message: "Unauthorized",
    });
    const directEmailReject = await directUser(s.a, "user.direct.update", {
      body: { email: uniqueEmail("direct-precedence-other") },
      cookie: user.cookie,
    });
    expect(directEmailReject).toEqual({
      ok: false,
      status: 400,
      code: "EMAIL_CAN_NOT_BE_UPDATED",
      message: "Email can not be updated",
    });
    const directInvalidCookie = await directUser(s.a, "user.direct.update", {
      body: { email: uniqueEmail("direct-precedence-other") },
      cookie: "better-auth.session_token=invalid.signature",
    });
    expect(directInvalidCookie).toEqual({
      ok: false,
      status: 401,
      code: "UNAUTHORIZED",
      message: "Unauthorized",
    });

    // Direct cookie-cache semantics: missing user row falls back for
    // updateUser (200) and fails closed for updateSession (401
    // FAILED_TO_GET_SESSION).
    const missingEmail = uniqueEmail("direct-missing");
    const missingUser = await signUp(s, s.a, missingEmail, password, {
      publicNote: "direct-cache",
    });
    const missingMaterialized = await send(
      s.a,
      "/get-session",
      {},
      missingUser.cookie,
    );
    const missingCookie = mergeCookieHeader(
      missingUser.cookie,
      missingMaterialized.cookies,
    );
    const p = physicalFor(profile);
    await s.db.query(
      `DELETE FROM ${qt(p.schema, p.user.table)} WHERE ${qi(p.user.id)} = $1`,
      [missingUser.userId],
    );
    const directFallback = await directUser(s.a, "user.direct.update", {
      body: { name: "Direct Cached", publicNote: "direct-cache-2" },
      cookie: missingCookie,
      returnHeaders: true,
    });
    expect(directFallback.ok).toBe(true);
    if (directFallback.ok && "value" in directFallback) {
      expect(directFallback.value).toEqual({ status: true });
    }
    if (directFallback.ok) {
      const names = (directFallback.headers ?? [])
        .filter(([name]) => name === "set-cookie")
        .map(([, value]) => (value.split(";")[0] ?? "").split("=")[0]);
      expect(names).toContain("better-auth.session_token");
      expect(names).toContain("better-auth.session_data");
    }
    const directMissingSession = await directUser(
      s.b,
      "user.direct.updateSession",
      { body: { theme: "missing" }, cookie: missingCookie },
    );
    expect(directMissingSession).toEqual({
      ok: false,
      status: 401,
      code: "FAILED_TO_GET_SESSION",
      message: "Failed to get session",
    });

    // Direct due-session refresh emits replacement cookies and extends expiry.
    const dueEmail = uniqueEmail("direct-due");
    const dueUser = await signUp(s, s.a, dueEmail, password);
    const dueToken = cookieNamed(dueUser.cookie, "session_token")
      .split("=")[1]!
      .split(".")[0]!;
    const dueExpires = new Date(Date.now() + 100_000).toISOString();
    await s.db.query(
      `UPDATE ${qt(p.schema, p.session.table)} SET ${qi(p.session.expiresAt)} = $1 WHERE ${qi(p.session.token)} = $2`,
      [dueExpires, dueToken],
    );
    const dueCookie = withoutCookie(dueUser.cookie, "session_data");
    const directDue = await directUser(s.a, "user.direct.update", {
      body: { name: "Direct Due" },
      cookie: dueCookie,
      returnHeaders: true,
    });
    expect(directDue.ok).toBe(true);
    if (directDue.ok && "value" in directDue) {
      expect(directDue.value).toEqual({ status: true });
    }
    if (directDue.ok) {
      const names = (directDue.headers ?? [])
        .filter(([name]) => name === "set-cookie")
        .map(([, value]) => (value.split(";")[0] ?? "").split("=")[0]);
      expect(names).toContain("better-auth.session_token");
      expect(names).toContain("better-auth.session_data");
    }
    const refreshedSession = await physicalSession(s, profile, dueToken);
    expect(timestampMs(refreshedSession?.[p.session.expiresAt])).toBeGreaterThan(
      Date.parse(dueExpires),
    );
    expect(
      (await send(s.b, "/get-session?disableCookieCache=true", {}, dueCookie))
        .body.user.name,
    ).toBe("Direct Due");

    // Direct dont_remember replacement keeps session-only cookies and marker.
    const rememberEmail = uniqueEmail("direct-remember");
    const rememberSignup = await jsonPost(
      s.b,
      origin,
      "/sign-up/email",
      {
        name: "Direct Remember",
        email: rememberEmail,
        password,
        rememberMe: false,
      },
    );
    expect(rememberSignup.status).toBe(200);
    const rememberCookie = cookieHeaderFrom(rememberSignup.cookies);
    const directRemember = await directUser(s.b, "user.direct.update", {
      body: { name: "Direct Remember Updated" },
      cookie: rememberCookie,
      returnHeaders: true,
    });
    expect(directRemember.ok).toBe(true);
    if (directRemember.ok) {
      const setCookies = (directRemember.headers ?? [])
        .filter(([name]) => name === "set-cookie")
        .map(([, value]) => value);
      const tokenCookie = setCookies.find((cookie) =>
        cookie.startsWith("better-auth.session_token="),
      );
      expect(tokenCookie).toBeDefined();
      expect(tokenCookie!.toLowerCase()).not.toContain("max-age=");
      const markerCookie = setCookies.find((cookie) =>
        cookie.startsWith("better-auth.dont_remember="),
      );
      expect(markerCookie).toBeDefined();
      const dataCookie = setCookies.find((cookie) =>
        cookie.startsWith("better-auth.session_data"),
      );
      expect(dataCookie).toBeDefined();
      expect(dataCookie!.toLowerCase()).not.toContain("max-age=");
    }

    // Direct revoked cache: updateSession/deleteUser fail closed while
    // updateUser uses the cached session (matching upstream middleware).
    const revokedDirectEmail = uniqueEmail("direct-revoked");
    const revokedDirectUser = await signUp(
      s,
      s.a,
      revokedDirectEmail,
      password,
    );
    const revokedMaterialized = await send(
      s.a,
      "/get-session",
      {},
      revokedDirectUser.cookie,
    );
    const revokedCachedCookie = mergeCookieHeader(
      revokedDirectUser.cookie,
      revokedMaterialized.cookies,
    );
    const revokedDirectToken = cookieNamed(
      revokedCachedCookie,
      "session_token",
    )
      .split("=")[1]!
      .split(".")[0]!;
    await s.db.query(
      `DELETE FROM ${qt(p.schema, p.session.table)} WHERE ${qi(p.session.token)} = $1`,
      [revokedDirectToken],
    );
    const revokedUpdateSession = await directUser(
      s.a,
      "user.direct.updateSession",
      { body: { theme: "revoked" }, cookie: revokedCachedCookie },
    );
    expect(revokedUpdateSession).toEqual({
      ok: false,
      status: 401,
      code: "FAILED_TO_GET_SESSION",
      message: "Failed to get session",
    });
    const revokedDelete = await directUser(s.a, "user.direct.delete", {
      body: {},
      cookie: revokedCachedCookie,
    });
    expect(revokedDelete).toEqual({
      ok: false,
      status: 401,
      code: "UNAUTHORIZED",
      message: "Unauthorized",
    });
    const revokedUpdateUser = await directUser(s.b, "user.direct.update", {
      body: { name: "Revoked Cache User" },
      cookie: revokedCachedCookie,
    });
    expect(revokedUpdateUser).toEqual({
      ok: true,
      value: { status: true },
    });

    // Typed façades: clearImage, additionalJson and callback redirect.
    const facadeEmail = uniqueEmail("direct-facade");
    const facadeUser = await signUp(s, s.a, facadeEmail, password, {
      publicNote: "facade-note",
      image: "https://example.test/facade.png",
    });
    const facadeUpdate = await directUser(s.a, "user.facade.update", {
      name: "Facade Name",
      clearImage: true,
      additionalJson: JSON.stringify({ publicNote: "facade-note-2" }),
      cookie: facadeUser.cookie,
    });
    expect(facadeUpdate).toEqual({ ok: true, value: { status: true } });
    const facadeRead = await send(
      s.b,
      "/get-session?disableCookieCache=true",
      {},
      facadeUser.cookie,
    );
    expect(facadeRead.body.user).toMatchObject({
      name: "Facade Name",
      image: null,
      publicNote: "facade-note-2",
    });
    const facadeSession = await directUser(
      s.b,
      "user.facade.updateSession",
      {
        additionalJson: JSON.stringify({ theme: "facade-dark" }),
        cookie: facadeUser.cookie,
      },
    );
    expect(facadeSession.ok).toBe(true);
    if (facadeSession.ok && "value" in facadeSession) {
      expect((facadeSession.value as any).session).toBeDefined();
      expect(typeof (facadeSession.value as any).session.token).toBe("string");
    }
    const facadeSessionRead = await send(
      s.a,
      "/get-session?disableCookieCache=true",
      {},
      facadeUser.cookie,
    );
    expect(facadeSessionRead.body.session.theme).toBe("facade-dark");
    clearReceipts();
    expect(
      (
        await jsonPost(
          s.a,
          origin,
          "/delete-user",
          {},
          { cookie: facadeUser.cookie },
        )
      ).status,
    ).toBe(200);
    const facadeToken = tokenFromReceipt(receiptsFor(facadeEmail)[0]);
    const facadeCallback = await directUser(
      s.a,
      "user.facade.deleteCallback",
      {
        query: { token: facadeToken, callbackURL: "/facade-done?x=1" },
        cookie: facadeUser.cookie,
      },
    );
    expect(facadeCallback).toEqual({
      ok: true,
      redirect: true,
      location: "/facade-done?x=1",
    });
    expect(await physicalUser(s, profile, facadeEmail)).toBeUndefined();

    const unauth = await directUser(s.b, "user.direct.update", {
      body: { name: "No Session" },
    });
    expect(unauth).toEqual({
      ok: false,
      status: 401,
      code: "UNAUTHORIZED",
      message: "Unauthorized",
    });
  }
});

// Configured delete token expiry (120 seconds).
it("user lifecycle configured delete token expiry", async () => {
  await runPair(userLifecycleConfiguredExpiryProfile, async (s) => {
    const origin = s.profile.origin;
    const email = uniqueEmail("expiry");
    const user = await signUp(s, s.a, email, "Expiry-Pass-123");
    clearReceipts();
    const requested = await jsonPost(
      s.a,
      origin,
      "/delete-user",
      {},
      { cookie: user.cookie },
    );
    expect(requested.status).toBe(200);
    const token = tokenFromReceipt(receiptsFor(email)[0]);
    const p = physicalFor(s.profile);
    const rows = await verificationRowsFor(s, s.profile, "delete-account-");
    expect(rows).toHaveLength(1);
    const expiresMs = timestampMs(rows[0]?.[p.verification.expiresAt]);
    expect(expiresMs).toBeGreaterThan(Date.now() + 60 * 1000);
    expect(expiresMs).toBeLessThan(Date.now() + 180 * 1000);
    // Expire the row and verify the token is rejected and consumed.
    await s.db.query(
      `UPDATE ${qt(p.schema, p.verification.table)} SET ${qi(p.verification.expiresAt)} = $1 WHERE ${qi(p.verification.identifier)} = $2`,
      [new Date(Date.now() - 60_000).toISOString(), `delete-account-${token}`],
    );
    const expired = await send(
      s.a,
      `/delete-user/callback?token=${token}`,
      {},
      user.cookie,
    );
    expect(expired.status).toBe(404);
    expect(expired.body).toEqual({
      message: "Invalid token",
      code: "INVALID_TOKEN",
    });
    expect(await physicalUser(s, s.profile, email)).toBeDefined();
    expect(await verificationRowsFor(s, s.profile, "delete-account-")).toHaveLength(0);
    const expiredPost = await jsonPost(
      s.a,
      origin,
      "/delete-user",
      { token },
      { cookie: user.cookie },
    );
    expect(expiredPost.status).toBe(404);
    expect(expiredPost.body).toEqual({
      message: "Invalid token",
      code: "INVALID_TOKEN",
    });
    const retry = await jsonPost(
      s.a,
      origin,
      "/delete-user",
      { token },
      { cookie: user.cookie },
    );
    expect(retry.status).toBe(404);
  });
}, { timeout: 600_000 });

// Immediate deletion: freshness/password branches, hooks ordering, cascade,
// multiple accounts/sessions, cookie expiry and DB failure rollback.
it("user lifecycle immediate deletion, freshness, hooks and rollback", async () => {
  await runPair(userLifecycleImmediateProfile, async (s) => {
    const profile = s.profile;
    const origin = profile.origin;
    const password = "Immediate-Pass-123";
    const p = physicalFor(profile);
    const suffix = randomBytes(6).toString("hex");

    // Fresh session deletes immediately, cascading sessions/accounts, with
    // before/after hook effects in order.
    const email = uniqueEmail("fresh");
    const user = await signUp(s, s.a, email, password);
    const secondSignIn = await jsonPost(s.a, origin, "/sign-in/email", {
      email,
      password,
    });
    expect(secondSignIn.status).toBe(200);
    await s.db.query(
      `INSERT INTO ${qt(p.schema, p.account.table)}
        (${qi(p.account.id)}, ${qi(p.account.accountId)}, ${qi(p.account.providerId)}, ${qi(p.account.userId)}, ${qi(p.account.createdAt)}, ${qi(p.account.updatedAt)})
       VALUES ($1, $2, 'github', $3, NOW(), NOW())`,
      [`gh-${suffix}`, `gh-${email}`, user.userId],
    );
    expect(await countRowsForUser(s, profile, user.userId)).toEqual({
      users: 1,
      accounts: 2,
      sessions: 2,
    });
    const deleted = await jsonPost(
      s.a,
      origin,
      "/delete-user",
      {},
      { cookie: user.cookie },
    );
    expect(deleted.status, deleted.text).toBe(200);
    expect(deleted.body).toEqual({
      success: true,
      message: "User deleted",
    });
    expectExpiredSessionCookies(deleted.cookies);
    expect(await countRowsForUser(s, profile, user.userId)).toEqual({
      users: 0,
      accounts: 0,
      sessions: 0,
    });
    expect(await physicalUser(s, profile, email)).toBeUndefined();
    if (sideEmitsEffects(s, s.a)) {
      const trace = await waitForTrace(s, (candidate) => {
        const hooks = candidate.effects.hooks.filter(
          (hook) =>
            hook.peer === sideLabel(s, s.a) &&
            (hook.name === USER_LIFECYCLE_BEFORE_HOOK ||
              hook.name === USER_LIFECYCLE_AFTER_HOOK) &&
            (hook.data as { user?: { email?: string } } | undefined)?.user
              ?.email === email,
        );
        return hooks.length >= 2;
      });
      const hooks = trace.effects.hooks.filter(
        (hook) =>
          hook.peer === sideLabel(s, s.a) &&
          (hook.name === USER_LIFECYCLE_BEFORE_HOOK ||
            hook.name === USER_LIFECYCLE_AFTER_HOOK) &&
          (hook.data as { user?: { email?: string } } | undefined)?.user
            ?.email === email,
      );
      expect(hooks.map((hook) => hook.name)).toEqual([
        USER_LIFECYCLE_BEFORE_HOOK,
        USER_LIFECYCLE_AFTER_HOOK,
      ]);
    }
    const clearedCookie = mergeCookieHeader(user.cookie, deleted.cookies);
    expect(cookieNamed(clearedCookie, "session_token")).toBe("");
    expect(cookieNamed(clearedCookie, "session_data")).toBe("");
    const oldRead = await send(s.b, "/get-session", {}, clearedCookie);
    expect(oldRead.status).toBe(200);
    expect(oldRead.body).toBeNull();

    // Stale session without password -> SESSION_EXPIRED; with correct password
    // bypasses freshness and deletes.
    const staleEmail = uniqueEmail("stale");
    const stale = await signUp(s, s.a, staleEmail, password);
    const staleToken = cookieNamed(stale.cookie, "session_token")
      .split("=")[1]!
      .split(".")[0]!;
    await s.db.query(
      `UPDATE ${qt(p.schema, p.session.table)} SET ${qi(p.session.createdAt)} = $1 WHERE ${qi(p.session.token)} = $2`,
      [new Date(Date.now() - 120_000).toISOString(), staleToken],
    );
    const staleRejected = await jsonPost(
      s.a,
      origin,
      "/delete-user",
      {},
      { cookie: stale.cookie },
    );
    expect(staleRejected.status).toBe(400);
    expect(staleRejected.body).toEqual({
      message: "Session expired. Re-authenticate to perform this action.",
      code: "SESSION_EXPIRED",
    });
    expect(await physicalUser(s, profile, staleEmail)).toBeDefined();
    const staleWrongPassword = await jsonPost(
      s.a,
      origin,
      "/delete-user",
      { password: "Wrong-Password-123" },
      { cookie: stale.cookie },
    );
    expect(staleWrongPassword.status).toBe(400);
    expect(staleWrongPassword.body).toEqual({
      message: "Invalid password",
      code: "INVALID_PASSWORD",
    });
    expect(await physicalUser(s, profile, staleEmail)).toBeDefined();
    const stalePasswordDeleted = await jsonPost(
      s.a,
      origin,
      "/delete-user",
      { password },
      { cookie: stale.cookie },
    );
    expect(stalePasswordDeleted.status).toBe(200);
    expect(stalePasswordDeleted.body).toEqual({
      success: true,
      message: "User deleted",
    });
    expect(await physicalUser(s, profile, staleEmail)).toBeUndefined();

    // Missing credential account -> CREDENTIAL_ACCOUNT_NOT_FOUND.
    const noAccountEmail = uniqueEmail("no-account");
    const noAccount = await signUp(s, s.b, noAccountEmail, password);
    await s.db.query(
      `DELETE FROM ${qt(p.schema, p.account.table)} WHERE ${qi(p.account.userId)} = $1`,
      [noAccount.userId],
    );
    const noAccountDelete = await jsonPost(
      s.b,
      origin,
      "/delete-user",
      { password },
      { cookie: noAccount.cookie },
    );
    expect(noAccountDelete.status).toBe(400);
    expect(noAccountDelete.body).toEqual({
      message: "Credential account not found",
      code: "CREDENTIAL_ACCOUNT_NOT_FOUND",
    });
    expect(await physicalUser(s, profile, noAccountEmail)).toBeDefined();

    // DB failure during deletion rolls back everything.
    const rollbackEmail = uniqueEmail("rollback");
    const rollbackUser = await signUp(s, s.a, rollbackEmail, password);
    const userTable = qt(p.schema, p.user.table);
    const failFn = `lifecycle_fail_${suffix}`;
    const failTrg = `lifecycle_fail_trg_${suffix}`;
    await s.db.query(
      `CREATE OR REPLACE FUNCTION ${qi(failFn)}() RETURNS trigger LANGUAGE plpgsql AS $$
       BEGIN
         RAISE EXCEPTION 'injected delete failure';
       END
       $$`,
    );
    await s.db.query(
      `CREATE TRIGGER ${qi(failTrg)} BEFORE DELETE ON ${userTable}
       FOR EACH ROW EXECUTE FUNCTION ${qi(failFn)}()`,
    );
    try {
      const failed = await jsonPost(
        s.a,
        origin,
        "/delete-user",
        {},
        { cookie: rollbackUser.cookie },
      );
      expect(failed.status).toBe(500);
      expect(await physicalUser(s, profile, rollbackEmail)).toBeDefined();
      expect(await countRowsForUser(s, profile, rollbackUser.userId)).toEqual({
        users: 1,
        accounts: 1,
        sessions: 1,
      });
      const stillValid = await send(s.b, "/get-session", {}, rollbackUser.cookie);
      expect(stillValid.status).toBe(200);
      expect(stillValid.body.user.id).toBe(rollbackUser.userId);
      if (sideEmitsEffects(s, s.a)) {
        const trace = await waitForTrace(s, (candidate) =>
          candidate.effects.hooks.some(
            (hook) =>
              hook.peer === sideLabel(s, s.a) &&
              hook.name === USER_LIFECYCLE_BEFORE_HOOK &&
              (hook.data as { user?: { email?: string } } | undefined)?.user
                ?.email === rollbackEmail,
          ),
        );
        expect(
          trace.effects.hooks.some(
            (hook) =>
              hook.peer === sideLabel(s, s.a) &&
              hook.name === USER_LIFECYCLE_AFTER_HOOK &&
              (hook.data as { user?: { email?: string } } | undefined)?.user
                ?.email === rollbackEmail,
          ),
        ).toBe(false);
      }
    } finally {
      await s.db.query(`DROP TRIGGER IF EXISTS ${qi(failTrg)} ON ${userTable}`);
      await s.db.query(`DROP FUNCTION IF EXISTS ${qi(failFn)}()`);
    }

    // A trigger that skips the user delete reports FAILED_TO_DELETE_USER and
    // rolls back the session/account deletion too.
    const skipFn = `lifecycle_skip_${suffix}`;
    const skipTrg = `lifecycle_skip_trg_${suffix}`;
    await s.db.query(
      `CREATE OR REPLACE FUNCTION ${qi(skipFn)}() RETURNS trigger LANGUAGE plpgsql AS $$
       BEGIN
         RETURN NULL;
       END
       $$`,
    );
    await s.db.query(
      `CREATE TRIGGER ${qi(skipTrg)} BEFORE DELETE ON ${userTable}
       FOR EACH ROW EXECUTE FUNCTION ${qi(skipFn)}()`,
    );
    try {
      const skipped = await jsonPost(
        s.a,
        origin,
        "/delete-user",
        {},
        { cookie: rollbackUser.cookie },
      );
      expect(skipped.status).toBe(400);
      expect(skipped.body).toEqual({
        message: "Failed to delete user",
        code: "FAILED_TO_DELETE_USER",
      });
      expect(await physicalUser(s, profile, rollbackEmail)).toBeDefined();
      expect(await countRowsForUser(s, profile, rollbackUser.userId)).toEqual({
        users: 1,
        accounts: 1,
        sessions: 1,
      });
    } finally {
      await s.db.query(`DROP TRIGGER IF EXISTS ${qi(skipTrg)} ON ${userTable}`);
      await s.db.query(`DROP FUNCTION IF EXISTS ${qi(skipFn)}()`);
    }
    const finalDelete = await jsonPost(
      s.a,
      origin,
      "/delete-user",
      {},
      { cookie: rollbackUser.cookie },
    );
    expect(finalDelete.status).toBe(200);
    expect(await physicalUser(s, profile, rollbackEmail)).toBeUndefined();

  // -------------------------------------------------------------------------
  // Record-body update coercion parity: wrong-typed scalar/text values on
  // core name/image and additional user/session fields are forwarded to the
  // PostgreSQL adapter like upstream parseInputData + pg coercion.
  // -------------------------------------------------------------------------
  {
    const email = uniqueEmail("coerce");
    const signup = await signUp(s, s.a, email, password, {
      publicNote: "coerce-start",
    });
    let cookie = signup.cookie;
    const p = physicalFor(profile);

    const coreTypes = await jsonPost(
      s.a,
      origin,
      "/update-user",
      { name: 7, image: true, publicNote: { nested: 1 } },
      { cookie },
    );
    expect(coreTypes.status, coreTypes.text).toBe(200);
    cookie = mergeCookieHeader(cookie, coreTypes.cookies);
    let row = await physicalUser(s, profile, email);
    expect(row?.[p.user.name]).toBe("7");
    expect(row?.[p.user.image]).toBe("true");
    expect(row?.[p.user.publicNote!]).toBe("{\"nested\":1}");

    const publicNoteCases: Array<[unknown, string]> = [
      [7, "7"],
      [true, "true"],
      [{}, "{}"],
      [[], "{}"],
    ];
    for (const [value, stored] of publicNoteCases) {
      const updated = await jsonPost(
        s.a,
        origin,
        "/update-user",
        { publicNote: value },
        { cookie },
      );
      expect(updated.status, JSON.stringify(value)).toBe(200);
      cookie = mergeCookieHeader(cookie, updated.cookies);
      row = await physicalUser(s, profile, email);
      expect(row?.[p.user.publicNote!], JSON.stringify(value)).toBe(stored);
    }

    const sessionToken = cookieNamed(cookie, "session_token")
      .split("=")[1]!
      .split(".")[0]!;
    const themeCases: Array<[unknown, string]> = [
      [7, "7"],
      [false, "false"],
      [{}, "{}"],
      [[], "{}"],
    ];
    for (const [value, stored] of themeCases) {
      const updated = await jsonPost(
        s.a,
        origin,
        "/update-session",
        { theme: value },
        { cookie },
      );
      expect(updated.status, JSON.stringify(value)).toBe(200);
      expect(
        (updated.body as { session?: { theme?: unknown } }).session?.theme,
      ).toBe(stored);
      cookie = mergeCookieHeader(cookie, updated.cookies);
      const sessionRow = await physicalSession(s, profile, sessionToken);
      expect(sessionRow?.[p.session.theme!], JSON.stringify(value)).toBe(stored);
    }
  }
  });
}, { timeout: 600_000 });

// Delete feature disabled.
it("user lifecycle delete disabled", async () => {
  await runPair(userLifecycleDisabledProfile, async (s) => {
    const origin = s.profile.origin;
    const email = uniqueEmail("disabled");
    const user = await signUp(s, s.a, email, "Disabled-Pass-123");
    const post = await jsonPost(
      s.a,
      origin,
      "/delete-user",
      {},
      { cookie: user.cookie },
    );
    expect(post.status).toBe(404);
    expect(post.text).toBe("");
    expect(post.body).toBeNull();
    expect(post.contentType).toBe("application/json");
    const callback = await send(
      s.a,
      "/delete-user/callback?token=synthetic-token",
      {},
      user.cookie,
    );
    expect(callback.status).toBe(404);
    expect(callback.contentType).toBe("application/json");
    expect(callback.body).toEqual({ message: "Not found", code: "NOT_FOUND" });
    expect(await physicalUser(s, s.profile, email)).toBeDefined();
  });
}, { timeout: 600_000 });

// Mapped schema/tables/columns with public and hidden additional fields.
it("user lifecycle mapped schema and additional fields", async () => {
  await runPair(userLifecycleMappedProfile, async (s) => {
    const profile = s.profile;
    const origin = profile.origin;
    const password = "Mapped-Pass-123";
    const p = physicalFor(profile);
    expect(p.schema).toBe("auth_alt");

    const email = uniqueEmail("mapped");
    const user = await signUp(s, s.a, email, password, {
      publicNote: "mapped-note",
    });
    expect(user.body.user.publicNote).toBe("mapped-note");
    expect(user.body.user).not.toHaveProperty("internal");
    const userRow = await physicalUser(s, profile, email);
    expect(userRow?.[p.user.id]).toBe(user.userId);
    expect(userRow?.[p.user.publicNote!]).toBe("mapped-note");
    expect(userRow?.[p.user.internal!]).toBe("internal-default");

    const sessionRow = await physicalSession(
      s,
      profile,
      cookieNamed(user.cookie, "session_token").split("=")[1]!.split(".")[0]!,
    );
    expect(sessionRow?.[p.session.theme!]).toBe("light");
    expect(sessionRow?.[p.session.internal!]).toBe("session-hidden");

    const updatedUser = await jsonPost(
      s.a,
      origin,
      "/update-user",
      { name: "Mapped Updated", publicNote: "mapped-note-2" },
      { cookie: user.cookie },
    );
    expect(updatedUser.status).toBe(200);
    const updatedCookie = mergeCookieHeader(user.cookie, updatedUser.cookies);
    const userAfter = await physicalUser(s, profile, email);
    expect(userAfter?.[p.user.name]).toBe("Mapped Updated");
    expect(userAfter?.[p.user.publicNote!]).toBe("mapped-note-2");
    expect(userAfter?.[p.user.internal!]).toBe("internal-default");
    const sessionRead = await send(s.b, "/get-session", {}, updatedCookie);
    expect(sessionRead.body.user).toMatchObject({
      name: "Mapped Updated",
      publicNote: "mapped-note-2",
    });
    expect(sessionRead.body.user).not.toHaveProperty("internal");
    expect(sessionRead.body.session).not.toHaveProperty("sessionInternal");

    const updatedSession = await jsonPost(
      s.b,
      origin,
      "/update-session",
      { theme: "mapped-dark" },
      { cookie: updatedCookie },
    );
    expect(updatedSession.status).toBe(200);
    expect(updatedSession.body.session.theme).toBe("mapped-dark");
    expect(updatedSession.body.session).not.toHaveProperty("sessionInternal");
    const sessionAfter = await physicalSession(
      s,
      profile,
      cookieNamed(updatedCookie, "session_token").split("=")[1]!.split(".")[0]!,
    );
    expect(sessionAfter?.[p.session.theme!]).toBe("mapped-dark");
    expect(sessionAfter?.[p.session.internal!]).toBe("session-hidden");

    clearReceipts();
    const requested = await jsonPost(
      s.a,
      origin,
      "/delete-user",
      {},
      { cookie: updatedCookie },
    );
    expect(requested.status).toBe(200);
    const token = tokenFromReceipt(receiptsFor(email)[0]);
    const verificationRows = await verificationRowsFor(
      s,
      profile,
      "delete-account-",
    );
    expect(verificationRows).toHaveLength(1);
    expect(verificationRows[0]?.[p.verification.identifier]).toBe(
      `delete-account-${token}`,
    );
    expect(verificationRows[0]?.[p.verification.value]).toBe(user.userId);
    const deleted = await send(
      s.b,
      `/delete-user/callback?token=${token}&callbackURL=${encodeURIComponent("/mapped-done")}`,
      {},
      updatedCookie,
    );
    expect(deleted.status).toBe(302);
    expect(deleted.location).toBe("/mapped-done");
    expectExpiredSessionCookies(deleted.cookies);
    expect(await physicalUser(s, profile, email)).toBeUndefined();
    expect(await countRowsForUser(s, profile, user.userId)).toEqual({
      users: 0,
      accounts: 0,
      sessions: 0,
    });
    expect(await verificationRowsFor(s, profile, "delete-account-")).toHaveLength(0);
  });
}, { timeout: 600_000 });

// UUID identifier strategy.
it("user lifecycle uuid identifiers", async () => {
  await runPair(userLifecycleUuidProfile, async (s) => {
    const origin = s.profile.origin;
    const email = uniqueEmail("uuid");
    const user = await signUp(s, s.a, email, "Uuid-Pass-123");
    expect(user.userId).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/,
    );
    clearReceipts();
    const requested = await jsonPost(
      s.a,
      origin,
      "/delete-user",
      {},
      { cookie: user.cookie },
    );
    expect(requested.status).toBe(200);
    const token = tokenFromReceipt(receiptsFor(email)[0]);
    const deleted = await jsonPost(
      s.a,
      origin,
      "/delete-user",
      { token },
      { cookie: user.cookie },
    );
    expect(deleted.status).toBe(200);
    expect(await physicalUser(s, s.profile, email)).toBeUndefined();
  });
}, { timeout: 600_000 });

// beforeDelete veto aborts deletion and preserves rows.
it("user lifecycle beforeDelete veto", async () => {
  await runPair(userLifecycleVetoProfile, async (s) => {
    const email = USER_LIFECYCLE_BEFORE_VETO_EMAIL;
    const user = await signUp(s, s.a, email, "Veto-Pass-123");
    // Direct invocation uses the probe host's hook bridge in both modes.
    const direct = await directUser(s.a, "user.direct.delete", {
      body: {},
      cookie: user.cookie,
    });
    expect(direct).toEqual({
      ok: false,
      status: 400,
      code: "DELETE_BLOCKED",
      message: "Deletion blocked",
    });
    if (sideEmitsEffects(s, s.a)) {
      const http = await jsonPost(
        s.a,
        s.profile.origin,
        "/delete-user",
        {},
        { cookie: user.cookie },
      );
      expect(http.status).toBe(400);
      expect(http.body).toEqual({
        message: "Deletion blocked",
        code: "DELETE_BLOCKED",
      });
    }
    expect(await physicalUser(s, s.profile, email)).toBeDefined();
    expect(await countRowsForUser(s, s.profile, user.userId)).toEqual({
      users: 1,
      accounts: 1,
      sessions: 1,
    });
    const session = await send(s.b, "/get-session", {}, user.cookie);
    expect(session.status).toBe(200);
    expect(session.body.user.id).toBe(user.userId);
  });
}, { timeout: 600_000 });

// afterDelete failure runs after commit: user is gone, error propagates and
// expired cookies are attached.
it("user lifecycle afterDelete failure", async () => {
  await runPair(userLifecycleAfterFailProfile, async (s) => {
    const email = USER_LIFECYCLE_AFTER_FAIL_EMAIL;
    const user = await signUp(s, s.a, email, "AfterFail-Pass-123");
    const direct = await directUser(s.a, "user.direct.delete", {
      body: {},
      cookie: user.cookie,
    });
    expect(direct).toEqual({
      ok: false,
      status: 400,
      code: "DELETE_BLOCKED",
      message: "Deletion blocked",
    });
    expect(await physicalUser(s, s.profile, email)).toBeUndefined();
    expect(await countRowsForUser(s, s.profile, user.userId)).toEqual({
      users: 0,
      accounts: 0,
      sessions: 0,
    });
    if (sideEmitsEffects(s, s.a)) {
      // HTTP failure after commit: user/sessions are gone, the error
      // propagates, and expired session cookies are attached.
      const httpUser = await signUp(
        s,
        s.a,
        email,
        "AfterFail-Pass-123",
      );
      const httpFail = await jsonPost(
        s.a,
        s.profile.origin,
        "/delete-user",
        {},
        { cookie: httpUser.cookie },
      );
      expect(httpFail.status).toBe(400);
      expect(httpFail.body).toEqual({
        message: "Deletion blocked",
        code: "DELETE_BLOCKED",
      });
      expect(await physicalUser(s, s.profile, email)).toBeUndefined();
      expectExpiredSessionCookies(httpFail.cookies);
      // Ordinary HTTP deletion succeeds when the hook does not fail.
      const okEmail = uniqueEmail("after-fail-ok");
      const okUser = await signUp(s, s.a, okEmail, "AfterFail-Pass-123");
      const ok = await jsonPost(
        s.a,
        s.profile.origin,
        "/delete-user",
        {},
        { cookie: okUser.cookie },
      );
      expect(ok.status).toBe(200);
      expect(await physicalUser(s, s.profile, okEmail)).toBeUndefined();
    }
  });
}, { timeout: 600_000 });

// Delivery failure is swallowed: response success, token retained, no effect.
it("user lifecycle delete delivery failure keeps token", async () => {
  await runPair(userLifecycleFailureProfile, async (s) => {
    const origin = s.profile.origin;
    const email = uniqueEmail("failure");
    const user = await signUp(s, s.a, email, "Failure-Pass-123");
    failureSink?.clearCounters();
    failureSink?.clearReceipts();
    const requested = await jsonPost(
      s.a,
      origin,
      "/delete-user",
      {},
      { cookie: user.cookie },
    );
    expect(requested.status).toBe(200);
    expect(requested.body).toEqual({
      success: true,
      message: "Verification email sent",
    });
    expect(failureSink?.attempts ?? 0).toBeGreaterThanOrEqual(1);
    expect(receiptsFor(email, USER_LIFECYCLE_DELETE_TEMPLATE, failureSink)).toHaveLength(0);
    const rows = await verificationRowsFor(s, s.profile, "delete-account-");
    expect(rows).toHaveLength(1);
    const token = String(rows[0]![physicalFor(s.profile).verification.identifier]).slice(
      "delete-account-".length,
    );
    expect(await physicalUser(s, s.profile, email)).toBeDefined();
    const deleted = await jsonPost(
      s.a,
      origin,
      "/delete-user",
      { token },
      { cookie: user.cookie },
    );
    expect(deleted.status).toBe(200);
    expect(await physicalUser(s, s.profile, email)).toBeUndefined();
  });
}, { timeout: 600_000 });

// Verification create.before veto on delete token returns 500 and no email.
it("user lifecycle delete token verification veto", async () => {
  await runPair(userLifecycleVetoCreateProfile, async (s) => {
    const email = uniqueEmail("veto-create");
    const user = await signUp(s, s.a, email, "VetoCreate-Pass-123");
    expect(user.userId).toBe(USER_LIFECYCLE_VETO_CREATE_VALUE);
    clearReceipts();
    const direct = await directUser(s.a, "user.direct.delete", {
      body: {},
      cookie: user.cookie,
    });
    expect(direct).toEqual({
      ok: false,
      status: 500,
      code: "FAILED_TO_CREATE_VERIFICATION",
      message: "Unable to create verification",
    });
    expect(receiptsFor(email)).toHaveLength(0);
    expect(await verificationRowsFor(s, s.profile, "delete-account-")).toHaveLength(0);
    expect(await physicalUser(s, s.profile, email)).toBeDefined();
    if (sideEmitsEffects(s, s.a)) {
      const http = await jsonPost(
        s.a,
        s.profile.origin,
        "/delete-user",
        {},
        { cookie: user.cookie },
      );
      expect(http.status).toBe(500);
      expect(http.body).toEqual({
        message: "Unable to create verification",
        code: "FAILED_TO_CREATE_VERIFICATION",
      });
      expect(receiptsFor(email)).toHaveLength(0);
    }
  });
}, { timeout: 600_000 });

// Cookie cache disabled variant: revoked/missing sessions fail closed.
it("user lifecycle cache disabled", async () => {
  await runPair(userLifecycleCacheOffProfile, async (s) => {
    const origin = s.profile.origin;
    const password = "CacheOff-Pass-123";
    const email = uniqueEmail("cache-off");
    const user = await signUp(s, s.a, email, password);
    const p = physicalFor(s.profile);
    const updated = await jsonPost(
      s.a,
      origin,
      "/update-user",
      { name: "Cache Off Updated" },
      { cookie: user.cookie },
    );
    expect(updated.status).toBe(200);
    expect(cookieNames(updated.cookies).some((n) => n.includes("session_token"))).toBe(true);
    expect(cookieNames(updated.cookies).some((n) => n.includes("session_data"))).toBe(false);
    const token = cookieNamed(user.cookie, "session_token")
      .split("=")[1]!
      .split(".")[0]!;
    await s.db.query(
      `DELETE FROM ${qt(p.schema, p.session.table)} WHERE ${qi(p.session.token)} = $1`,
      [token],
    );
    const revoked = await jsonPost(
      s.a,
      origin,
      "/update-session",
      { theme: "revoked" },
      { cookie: user.cookie },
    );
    expect(revoked.status).toBe(401);
    expect(revoked.body).toEqual({
      message: "Unauthorized",
      code: "UNAUTHORIZED",
    });
    expect(revoked.cookies.every((cookie) => /max-age=0/i.test(cookie))).toBe(true);
  });
}, { timeout: 600_000 });

// Concurrent token deletion yields exactly one winner and removes all rows.
it("user lifecycle concurrent token deletion one winner", async () => {
  await runPair(userLifecycleProfile, async (s) => {
    const origin = s.profile.origin;
    const email = uniqueEmail("concurrent");
    const user = await signUp(s, s.a, email, "Concurrent-Pass-123");
    clearReceipts();
    const requested = await jsonPost(
      s.a,
      origin,
      "/delete-user",
      {},
      { cookie: user.cookie },
    );
    expect(requested.status).toBe(200);
    const token = tokenFromReceipt(receiptsFor(email)[0]);
    const [first, second] = await Promise.all([
      jsonPost(s.a, origin, "/delete-user", { token }, { cookie: user.cookie }),
      jsonPost(s.b, origin, "/delete-user", { token }, { cookie: user.cookie }),
    ]);
    const successes = [first, second].filter((res) => res.status === 200);
    const failures = [first, second].filter((res) => res.status !== 200);
    expect(successes).toHaveLength(1);
    expect(failures).toHaveLength(1);
    expect(successes[0]!.body).toEqual({
      success: true,
      message: "User deleted",
    });
    expect([401, 404]).toContain(failures[0]!.status);
    if (failures[0]!.status === 404) {
      expect(failures[0]!.body).toEqual({
        message: "Invalid token",
        code: "INVALID_TOKEN",
      });
    } else {
      expect(failures[0]!.body).toEqual({
        message: "Unauthorized",
        code: "UNAUTHORIZED",
      });
    }
    expect(await physicalUser(s, s.profile, email)).toBeUndefined();
    expect(await countRowsForUser(s, s.profile, user.userId)).toEqual({
      users: 0,
      accounts: 0,
      sessions: 0,
    });
    expect(await verificationRowsFor(s, s.profile, "delete-account-")).toHaveLength(0);
  });
}, { timeout: 600_000 });

// freshAge = 0 skips the deletion freshness check.
it("user lifecycle freshAge zero deletes stale sessions", async () => {
  await runPair(userLifecycleNoFreshProfile, async (s) => {
    const email = uniqueEmail("no-fresh");
    const user = await signUp(s, s.a, email, "NoFresh-Pass-123");
    const p = physicalFor(s.profile);
    const token = cookieNamed(user.cookie, "session_token")
      .split("=")[1]!
      .split(".")[0]!;
    await s.db.query(
      `UPDATE ${qt(p.schema, p.session.table)} SET ${qi(p.session.createdAt)} = $1 WHERE ${qi(p.session.token)} = $2`,
      [new Date(Date.now() - 120_000).toISOString(), token],
    );
    const deleted = await jsonPost(
      s.a,
      s.profile.origin,
      "/delete-user",
      {},
      { cookie: user.cookie },
    );
    expect(deleted.status, deleted.text).toBe(200);
    expect(deleted.body).toEqual({
      success: true,
      message: "User deleted",
    });
    expect(await physicalUser(s, s.profile, email)).toBeUndefined();
  });
}, { timeout: 600_000 });

// Chunked session_data/account_data cookies are all expired on deletion.
it("user lifecycle deletion expires chunked cache cookies", async () => {
  await runPair(userLifecycleChunkedProfile, async (s) => {
    // 1. Chunked session_data cookies fit within Blood's 8 KiB MAX_HEAD and are all expired on delete.
    const email = uniqueEmail("chunked-session");
    const bigNote = "n".repeat(3600);
    const user = await signUp(s, s.a, email, "Chunked-Pass-123", {
      publicNote: bigNote,
    });
    const sessionChunks = cookieNames(user.cookies).filter(
      (name) =>
        name.startsWith("better-auth.session_data.") &&
        cookieHeaderFrom(user.cookies).includes(`${name}=`),
    );
    expect(sessionChunks.length).toBeGreaterThanOrEqual(2);

    const deletedSessionUser = await jsonPost(
      s.a,
      s.profile.origin,
      "/delete-user",
      {},
      { cookie: cookieHeaderFrom(user.cookies) },
    );
    expect(deletedSessionUser.status, deletedSessionUser.text).toBe(200);
    expect(deletedSessionUser.body).toEqual({
      success: true,
      message: "User deleted",
    });
    expectExpiredSessionCookies(deletedSessionUser.cookies);
    for (const chunkName of sessionChunks) {
      expectExpiredCookie(deletedSessionUser.cookies, chunkName);
    }
    expect(await physicalUser(s, s.profile, email)).toBeUndefined();

    // 2. Chunked account_data cookies fit within Blood's 8 KiB MAX_HEAD and are all expired on delete.
    const accountEmail = uniqueEmail("chunked-account");
    const accountUser = await signUp(s, s.a, accountEmail, "Chunked-Pass-123", {
      publicNote: "short",
    });
    const accountSet = (await s.a.direct("accountCookie.set", {
      data: {
        id: "synthetic-chunk-account",
        accountId: "synthetic-chunk-account-id",
        providerId: "github",
        userId: accountUser.userId,
        payload: "z".repeat(3600),
      },
    })) as { headers: string[] };
    expect(accountSet.headers.length).toBeGreaterThanOrEqual(2);
    const accountChunks = accountSet.headers
      .map((header) => (header.split(";")[0] ?? "").trim())
      .filter((pair) => {
        const equals = pair.indexOf("=");
        return equals > 0 && pair.slice(equals + 1).length > 0;
      });
    const accountChunkNames = accountChunks.map(
      (pair) => pair.slice(0, pair.indexOf("=")),
    );
    expect(accountChunkNames.some((name) => name.startsWith("better-auth.account_data."))).toBe(true);
    const combinedCookie = `${cookieHeaderFrom(accountUser.cookies)}; ${accountChunks.join("; ")}`;

    const deleted = await jsonPost(
      s.a,
      s.profile.origin,
      "/delete-user",
      {},
      { cookie: combinedCookie },
    );
    expect(deleted.status, deleted.text).toBe(200);
    expect(deleted.body).toEqual({
      success: true,
      message: "User deleted",
    });
    expectExpiredSessionCookies(deleted.cookies);
    for (const chunkName of accountChunkNames) {
      expectExpiredCookie(deleted.cookies, chunkName);
    }
    expect(await physicalUser(s, s.profile, accountEmail)).toBeUndefined();
  });
}, { timeout: 600_000 });

// Profile/TOML mapping validation and rejections.
describe("user lifecycle profile validation", () => {
  it("maps delete settings, hooks, delivery and templates into TOML", () => {
    const toml = renderBloodHostConfig(userLifecycleProfile);
    expect(toml).toContain("[auth.user_delete]");
    expect(toml).toContain("enabled = true");
    expect(toml).toContain("send_delete_account_verification = true");
    expect(toml).toContain(`template = "${USER_LIFECYCLE_DELETE_TEMPLATE}"`);
    expect(toml).toContain(USER_LIFECYCLE_BEFORE_HOOK);
    expect(toml).toContain(USER_LIFECYCLE_AFTER_HOOK);
    expect(toml).toContain(USER_LIFECYCLE_DELETE_EFFECT);
    const mapped = renderBloodHostConfig(userLifecycleMappedProfile);
    expect(mapped).toContain("session_theme");
    expect(mapped).toContain("public_note");
    const expiry = renderBloodHostConfig(userLifecycleConfiguredExpiryProfile);
    expect(expiry).toContain("delete_token_expires_in = 120");
  });

  it("rejects unsupported delete callbacks and unknown keys before spawning", () => {
    const base = userLifecycleProfile;
    const baseOptions = base.options as Record<string, unknown>;
    const baseUser = baseOptions.user as Record<string, unknown>;
    const withUser = (patch: Record<string, unknown>): Profile =>
      ({
        ...base,
        options: {
          ...baseOptions,
          user: { ...baseUser, ...patch },
        },
      }) as unknown as Profile;
    expect(() =>
      renderBloodHostConfig(
        withUser({
          deleteUser: {
            enabled: true,
            sendDeleteAccountVerification: async () => {},
          },
        }),
      ),
    ).toThrow(/sendDeleteAccountVerification|callback/i);
    expect(() =>
      renderBloodHostConfig(
        withUser({
          deleteUser: {
            enabled: true,
            beforeDelete: async () => {},
          },
        }),
      ),
    ).toThrow(/beforeDelete|callback/i);
    expect(() =>
      renderBloodHostConfig(
        withUser({
          deleteUser: {
            enabled: true,
            afterDelete: async () => {},
          },
        }),
      ),
    ).toThrow(/afterDelete|callback/i);
    expect(() =>
      renderBloodHostConfig(
        withUser({
          deleteUser: { enabled: true, unknownOption: true },
        }),
      ),
    ).toThrow(/unknownOption|unsupported/i);
    expect(() =>
      renderBloodHostConfig({
        ...base,
        effects: {
          hooks: [
            { hook: "user.delete.before", name: "bad", vetoValue: "" },
          ],
        },
      } as unknown as Profile),
    ).toThrow(/vetoValue/i);
    expect(() =>
      renderBloodHostConfig({
        ...base,
        delivery: undefined,
        effects: {
          deliveries: [
            {
              delivery: "deleteAccountVerification",
              name: "email.delete_account",
              channel: "email",
              template: USER_LIFECYCLE_DELETE_TEMPLATE,
            },
          ],
        },
      } as unknown as Profile),
    ).toThrow(/delivery/i);
  });

  it(
    "rejects invalid user_delete and verification_hooks TOML at startup without leaking secrets",
    async () => {
      const hosts = await ensureBloodHosts();
      const directory = await mkdtemp("/tmp/opencode/user-lifecycle-startup-");
      const secret = randomBytes(24).toString("hex");
      const dbPassword = "synthetic-lifecycle-startup-password";
      const base = renderBloodHostConfig(userLifecycleProfile);
      const verifyHookBlock = (body: string): string =>
        base.replace(
          "[auth.verification]\n",
          `[auth.verification_hooks]\n${body}\n\n[auth.verification]\n`,
        );
      const cases = [
        {
          label: "unknown-user-delete-key",
          toml: base.replace(
            "delete_token_expires_in = 86400",
            "delete_token_expires_in = 86400\nunknown_key = true",
          ),
          code: "unknown_config_key",
        },
        {
          label: "missing-delete-template",
          toml: base.replace(
            `template = ${JSON.stringify(USER_LIFECYCLE_DELETE_TEMPLATE)}`,
            'template = "missing.template"',
          ),
          code: "invalid_config",
        },
        {
          label: "empty-delete-hook-veto",
          toml: base.replace(
            'name = "user.delete.before"',
            'name = "user.delete.before"\nveto_value = ""',
          ),
          code: "invalid_config",
        },
        {
          label: "unknown-verification-hooks-key",
          toml: verifyHookBlock("unknown_key = []"),
          code: "unknown_config_key",
        },
        {
          label: "empty-verification-hook-veto",
          toml: verifyHookBlock(
            '[[auth.verification_hooks.create_before]]\nname = "verification.create.before"\nveto_value = ""',
          ),
          code: "invalid_config",
        },
        {
          label: "malformed-verification-hooks-entry",
          toml: verifyHookBlock(
            '[[auth.verification_hooks.delete_after]]\nname = "verification.delete.after"\nveto_value = 5',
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
            expect(result.code, `${entry.label} ${binary}`).toBe(1);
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
