import { randomBytes } from "node:crypto";
import { afterAll, describe, expect, it } from "bun:test";
import { closeDatabaseFixture } from "../harness/database.js";
import { runPair, scenario, type Pair, type Side } from "../harness/pair.js";
import type { Profile } from "../harness/profile.js";
import {
  credentialsBoundsProfile,
  credentialsMappedProfile,
  credentialsOriginProfile,
} from "../profiles/credentials.js";

afterAll(async () => {
  await closeDatabaseFixture();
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

const PASSWORD_RECORD = /^[a-f0-9]{32}:[a-f0-9]{128}$/;

type Sent = {
  status: number;
  text: string;
  body: any;
  cookies: string[];
  contentType: string | null;
  response: Response;
};

type DirectResult =
  | { ok: true; value: unknown }
  | { ok: false; status: number; code: string; message: string };

type AccountRow = {
  id: string;
  account_id: string;
  provider_id: string;
  user_id: string;
  password: string | null;
  created_at: unknown;
  updated_at: unknown;
  meta?: string | null;
};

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
  account: {
    table: string;
    id: string;
    accountId: string;
    providerId: string;
    userId: string;
    password: string;
    createdAt: string;
    updatedAt: string;
    meta?: string;
  };
  session: {
    table: string;
    id: string;
    token: string;
    userId: string;
    expiresAt: string;
    createdAt: string;
    updatedAt: string;
  };
};

function qi(name: string): string {
  return `"${name.replaceAll('"', '""')}"`;
}

function qt(schema: string, table: string): string {
  return `${qi(schema)}.${qi(table)}`;
}

function sqlLiteral(text: string): string {
  return `'${text.replaceAll("'", "''")}'`;
}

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
      account: {
        table: "app_account",
        id: "id",
        accountId: "account_id",
        providerId: "provider_id",
        userId: "user_id",
        password: "password_hash",
        createdAt: "created_at",
        updatedAt: "updated_at",
        meta: "credential_meta",
      },
      session: {
        table: "app_session",
        id: "id",
        token: "session_token",
        userId: "user_id",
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
    session: {
      table: "session",
      id: "id",
      token: "token",
      userId: "userId",
      expiresAt: "expiresAt",
      createdAt: "createdAt",
      updatedAt: "updatedAt",
    },
  };
}

function uniqueEmail(prefix: string): string {
  return `${prefix}-${randomBytes(6).toString("hex")}@example.test`;
}

function timestampMs(value: unknown): number {
  if (value instanceof Date) return value.getTime();
  return new Date(String(value)).getTime();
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
  const found = cookie
    .split(";")
    .map((part) => part.trim())
    .filter((part) => {
      if (!part) return false;
      const name = part.slice(0, part.indexOf("="));
      return name.includes(namePart);
    });
  return found.join("; ");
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
    ...(cookie !== undefined ? { credentials: "omit" } : {}),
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
    text,
    body,
    cookies: response.headers.getSetCookie(),
    contentType: response.headers.get("content-type"),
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

async function signUp(
  s: Pair,
  side: Side,
  email: string,
  password: string,
  extra: Record<string, unknown> = {},
): Promise<Sent & { userId: string }> {
  const sent = await jsonPost(side, s.profile.origin, "/sign-up/email", {
    name: "Credential User",
    email,
    password,
    ...extra,
  });
  expect(sent.status, `signup status for ${email}: ${sent.text}`).toBe(200);
  const userId = String((sent.body as Record<string, any>).user?.id ?? "");
  expect(userId.length).toBeGreaterThan(0);
  return { ...sent, userId };
}

async function directCred(
  side: Side,
  operation: string,
  input: object,
): Promise<DirectResult> {
  const raw = await side.direct(operation, input);
  if (
    raw !== null &&
    typeof raw === "object" &&
    !Array.isArray(raw) &&
    Object.prototype.hasOwnProperty.call(raw, "error")
  ) {
    const error = (raw as { error?: unknown }).error;
    if (error !== null && typeof error === "object") {
      const record = error as Record<string, unknown>;
      return {
        ok: false,
        status: typeof record.status === "number" ? record.status : 0,
        code: typeof record.code === "string" ? record.code : "",
        message: typeof record.message === "string" ? record.message : "",
      };
    }
  }
  return { ok: true, value: raw };
}

function expectDirectError(
  result: DirectResult,
  status: number,
  code: string,
  message?: string,
): void {
  expect(result.ok).toBe(false);
  if (result.ok) return;
  expect(result.status).toBe(status);
  expect(result.code).toBe(code);
  if (message !== undefined) expect(result.message).toBe(message);
}

async function setFixtureCookie(s: Pair, cookie: string | null): Promise<void> {
  for (const side of [s.a, s.b]) {
    await side.direct("credentials.fixture", { cookie });
  }
}

async function withFixtureCookie<T>(
  s: Pair,
  cookie: string,
  run: () => Promise<T>,
): Promise<T> {
  await setFixtureCookie(s, cookie);
  try {
    return await run();
  } finally {
    await setFixtureCookie(s, null);
  }
}

async function accountRows(
  s: Pair,
  profile: Profile,
  userId: string,
): Promise<AccountRow[]> {
  const p = physicalFor(profile);
  const metaSelect = p.account.meta
    ? `, ${qi(p.account.meta)} AS meta`
    : "";
  const result = await s.db.query<AccountRow>(
    `SELECT ${qi(p.account.id)} AS id,
            ${qi(p.account.accountId)} AS account_id,
            ${qi(p.account.providerId)} AS provider_id,
            ${qi(p.account.userId)} AS user_id,
            ${qi(p.account.password)} AS password,
            ${qi(p.account.createdAt)} AS created_at,
            ${qi(p.account.updatedAt)} AS updated_at${metaSelect}
       FROM ${qt(p.schema, p.account.table)}
      WHERE ${qi(p.account.userId)} = $1 AND ${qi(p.account.providerId)} = $2
      ORDER BY ${qi(p.account.createdAt)} ASC, ${qi(p.account.id)} ASC`,
    [userId, "credential"],
  );
  return result.rows;
}

async function credentialAccount(
  s: Pair,
  profile: Profile,
  userId: string,
): Promise<AccountRow> {
  const rows = await accountRows(s, profile, userId);
  expect(rows.length).toBe(1);
  return rows[0]!;
}

async function deleteCredentialAccount(
  s: Pair,
  profile: Profile,
  userId: string,
): Promise<void> {
  const p = physicalFor(profile);
  await s.db.query(
    `DELETE FROM ${qt(p.schema, p.account.table)}
      WHERE ${qi(p.account.userId)} = $1 AND ${qi(p.account.providerId)} = $2`,
    [userId, "credential"],
  );
}

async function setStoredPassword(
  s: Pair,
  profile: Profile,
  userId: string,
  value: string | null,
): Promise<void> {
  const p = physicalFor(profile);
  await s.db.query(
    `UPDATE ${qt(p.schema, p.account.table)}
        SET ${qi(p.account.password)} = $2
      WHERE ${qi(p.account.userId)} = $1 AND ${qi(p.account.providerId)} = $3`,
    [userId, value, "credential"],
  );
}

async function setStoredAccountUpdatedAt(
  s: Pair,
  profile: Profile,
  userId: string,
  iso: string,
): Promise<void> {
  const p = physicalFor(profile);
  await s.db.query(
    `UPDATE ${qt(p.schema, p.account.table)}
        SET ${qi(p.account.updatedAt)} = $2
      WHERE ${qi(p.account.userId)} = $1 AND ${qi(p.account.providerId)} = $3`,
    [userId, iso, "credential"],
  );
}

async function sessionRowsFor(
  s: Pair,
  profile: Profile,
  userId: string,
): Promise<Array<{ id: string; token: string; user_id: string }>> {
  const p = physicalFor(profile);
  const result = await s.db.query<{
    id: string;
    token: string;
    user_id: string;
  }>(
    `SELECT ${qi(p.session.id)} AS id,
            ${qi(p.session.token)} AS token,
            ${qi(p.session.userId)} AS user_id
       FROM ${qt(p.schema, p.session.table)}
      WHERE ${qi(p.session.userId)} = $1`,
    [userId],
  );
  return result.rows;
}

async function userRowByEmail(
  s: Pair,
  profile: Profile,
  email: string,
): Promise<Record<string, unknown> | undefined> {
  const p = physicalFor(profile);
  const result = await s.db.query<Record<string, unknown>>(
    `SELECT ${qi(p.user.id)} AS id, ${qi(p.user.email)} AS email
       FROM ${qt(p.schema, p.user.table)}
      WHERE ${qi(p.user.email)} = $1`,
    [email],
  );
  return result.rows[0];
}

async function createTriggerFault(
  s: Pair,
  profile: Profile,
  name: string,
  table: "account" | "session",
  event: "DELETE" | "UPDATE" | "INSERT",
  condition: string,
  returnRow: "OLD" | "NEW",
): Promise<void> {
  const p = physicalFor(profile);
  const tableName = qt(p.schema, p[table].table);
  const fn = `${name}_fn`;
  const trg = `${name}_trg`;
  await s.db.query(
    `CREATE OR REPLACE FUNCTION ${qi(fn)}() RETURNS trigger LANGUAGE plpgsql AS $$
     BEGIN
       IF (${condition}) THEN
         RAISE EXCEPTION 'injected credential transaction failure';
       END IF;
       RETURN ${returnRow};
     END
     $$`,
  );
  await s.db.query(
    `CREATE TRIGGER ${qi(trg)} BEFORE ${event} ON ${tableName}
     FOR EACH ROW EXECUTE FUNCTION ${qi(fn)}()`,
  );
}

async function dropTriggerFault(
  s: Pair,
  profile: Profile,
  name: string,
  table: "account" | "session",
): Promise<void> {
  const p = physicalFor(profile);
  const tableName = qt(p.schema, p[table].table);
  await s.db.query(`DROP TRIGGER IF EXISTS ${qi(`${name}_trg`)} ON ${tableName}`);
  await s.db.query(`DROP FUNCTION IF EXISTS ${qi(`${name}_fn`)}()`);
}

function expectNoSecrets(text: string, secrets: Array<string | null | undefined>): void {
  for (const secret of secrets) {
    if (!secret) continue;
    expect(text).not.toContain(secret);
  }
}

scenario("credentials", async (s) => {
  const origin = s.profile.origin;

  // -------------------------------------------------------------------------
  // Required snippet: seed a signed-in user without credentials, invoke
  // trusted setPassword twice and test public exclusion.
  // -------------------------------------------------------------------------
  {
    const newPassword = "Snippet-Pass-123";
    const email = uniqueEmail("snippet");
    const signup = await signUp(s, s.a, email, "Seed-Pass-123");
    expect(signup.cookies.length).toBeGreaterThan(0);
    const seededCookie = cookieHeaderFrom(signup.cookies);
    await deleteCredentialAccount(s, s.profile, signup.userId);
    expect(await accountRows(s, s.profile, signup.userId)).toEqual([]);
    await setFixtureCookie(s, seededCookie);
    try {
      expect((await s.a.post("/set-password",{newPassword})).status).toBe(404)
      expect(await s.a.direct("setPassword",{newPassword})).toEqual({status:true})
      expect((await s.b.post("/verify-password",{password:newPassword})).status).toBe(200)
    } finally {
      await setFixtureCookie(s, null);
    }
    const second = await directCred(s.a, "setPassword", {
      newPassword,
      cookie: seededCookie,
    });
    expectDirectError(
      second,
      400,
      "PASSWORD_ALREADY_SET",
      "User already has a password set",
    );
    const account = await credentialAccount(s, s.profile, signup.userId);
    expect(account.password).toMatch(PASSWORD_RECORD);
    const verify = await jsonPost(
      s.b,
      origin,
      "/verify-password",
      { password: newPassword },
      { cookie: seededCookie },
    );
    expect(verify.status).toBe(200);
    expect(verify.body).toEqual({ status: true });
    // Upstream sensitiveSessionMiddleware resolves via getSessionFromCtx,
    // which refreshes only the session_data cache cookie (never session_token).
    expect(cookieNames(verify.cookies).some((n) => n.includes("session_data"))).toBe(true);
    expect(cookieNames(verify.cookies).some((n) => n.includes("session_token"))).toBe(false);

    // /set-password is server-only and must be 404 for every public method.
    for (const method of [
      "GET",
      "POST",
      "PUT",
      "PATCH",
      "DELETE",
      "OPTIONS",
      "HEAD",
    ]) {
      const denied = await send(
        s.a,
        "/set-password",
        {
          method,
          headers: { "content-type": "application/json", origin },
          ...(method === "GET" || method === "HEAD"
            ? {}
            : { body: JSON.stringify({ newPassword }) }),
        },
        seededCookie,
      );
      expect(denied.status, `method ${method}`).toBe(404);
    }
    const probeRoute = await send(
      s.a,
      "/credentials.fixture",
      { method: "POST", headers: { "content-type": "application/json" }, body: "{}" },
      seededCookie,
    );
    expect(probeRoute.status).toBe(404);

    // Without a seeded fixture/session, direct setPassword is 401.
    const unauthorized = await directCred(s.a, "setPassword", { newPassword });
    expectDirectError(unauthorized, 401, "UNAUTHORIZED", "Unauthorized");
    const unauthorizedBody = await directCred(s.b, "setPassword", { body: {} });
    expect(unauthorizedBody.ok).toBe(false);
    if (!unauthorizedBody.ok) {
      expect(unauthorizedBody.status).toBe(400);
      expect(unauthorizedBody.code).toBe("VALIDATION_ERROR");
      expect(unauthorizedBody.message).toContain(
        "[body.newPassword] Invalid input: expected string, received undefined",
      );
    }
  }

  // -------------------------------------------------------------------------
  // setPassword: link missing account, update passwordless account, refresh
  // updatedAt, never create sessions/cookies.
  // -------------------------------------------------------------------------
  {
    const seedPassword = "Seed-Pass-123";
    const newPassword = "Linked-Pass-456";
    const email = uniqueEmail("link");
    const signup = await signUp(s, s.a, email, seedPassword);
    const cookie = cookieHeaderFrom(signup.cookies);
    const sessionsBefore = (await sessionRowsFor(s, s.profile, signup.userId)).length;
    await deleteCredentialAccount(s, s.profile, signup.userId);
    await withFixtureCookie(s, cookie, async () => {
      const linked = await directCred(s.a, "setPassword", { newPassword });
      expect(linked).toEqual({ ok: true, value: { status: true } });
      const rows = await accountRows(s, s.profile, signup.userId);
      expect(rows.length).toBe(1);
      expect(rows[0]!.account_id).toBe(signup.userId);
      expect(rows[0]!.user_id).toBe(signup.userId);
      expect(rows[0]!.provider_id).toBe("credential");
      expect(rows[0]!.password).toMatch(PASSWORD_RECORD);
      expect(timestampMs(rows[0]!.created_at)).toBeGreaterThan(0);
      expect(timestampMs(rows[0]!.updated_at)).toBeGreaterThan(0);
      const sessionsAfter = (await sessionRowsFor(s, s.profile, signup.userId)).length;
      expect(sessionsAfter).toBe(sessionsBefore);
    });
    const verify = await jsonPost(
      s.b,
      origin,
      "/verify-password",
      { password: newPassword },
      { cookie },
    );
    expect(verify.status).toBe(200);

    // Existing passwordless credential account is updated in place.
    const email2 = uniqueEmail("passwordless");
    const signup2 = await signUp(s, s.a, email2, seedPassword);
    const cookie2 = cookieHeaderFrom(signup2.cookies);
    await setStoredPassword(s, s.profile, signup2.userId, null);
    await setStoredAccountUpdatedAt(
      s,
      s.profile,
      signup2.userId,
      "2000-01-01T00:00:00.000Z",
    );
    const before = await credentialAccount(s, s.profile, signup2.userId);
    const updatedPassword = "Passwordless-Pass-789";
    await withFixtureCookie(s, cookie2, async () => {
      const updated = await directCred(s.a, "setPassword", {
        newPassword: updatedPassword,
      });
      expect(updated).toEqual({ ok: true, value: { status: true } });
    });
    const rows2 = await accountRows(s, s.profile, signup2.userId);
    expect(rows2.length).toBe(1);
    expect(rows2[0]!.id).toBe(before.id);
    expect(rows2[0]!.password).toMatch(PASSWORD_RECORD);
    expect(rows2[0]!.password).not.toBe(before.password);
    expect(timestampMs(rows2[0]!.updated_at)).toBeGreaterThan(
      timestampMs(before.updated_at),
    );
    const verify2 = await jsonPost(
      s.a,
      origin,
      "/verify-password",
      { password: updatedPassword },
      { cookie: cookie2 },
    );
    expect(verify2.status).toBe(200);

    // Empty-string stored password behaves like a missing password.
    const email3 = uniqueEmail("empty-password");
    const signup3 = await signUp(s, s.a, email3, seedPassword);
    const cookie3 = cookieHeaderFrom(signup3.cookies);
    await setStoredPassword(s, s.profile, signup3.userId, "");
    await withFixtureCookie(s, cookie3, async () => {
      const updated = await directCred(s.a, "setPassword", {
        newPassword: "Empty-Password-Update-1",
      });
      expect(updated).toEqual({ ok: true, value: { status: true } });
    });
    const verify3 = await jsonPost(
      s.a,
      origin,
      "/verify-password",
      { password: "Empty-Password-Update-1" },
      { cookie: cookie3 },
    );
    expect(verify3.status).toBe(200);
  }

  // -------------------------------------------------------------------------
  // setPassword: PASSWORD_ALREADY_SET, length bounds, validation, no mutation.
  // -------------------------------------------------------------------------
  {
    const seedPassword = "Seed-Pass-123";
    const email = uniqueEmail("already");
    const signup = await signUp(s, s.a, email, seedPassword);
    const cookie = cookieHeaderFrom(signup.cookies);
    const before = await credentialAccount(s, s.profile, signup.userId);
    await withFixtureCookie(s, cookie, async () => {
      const already = await directCred(s.a, "setPassword", {
        newPassword: "Replacement-Pass-1",
      });
      expectDirectError(
        already,
        400,
        "PASSWORD_ALREADY_SET",
        "User already has a password set",
      );
      const short = await directCred(s.a, "setPassword", { newPassword: "1234567" });
      expectDirectError(short, 400, "PASSWORD_TOO_SHORT", "Password too short");
      const long = await directCred(s.a, "setPassword", {
        newPassword: "x".repeat(129),
      });
      expectDirectError(long, 400, "PASSWORD_TOO_LONG", "Password too long");
      const missing = await directCred(s.a, "setPassword", { body: {} });
      expectDirectError(missing, 400, "VALIDATION_ERROR");
      if (!missing.ok) {
        expect(missing.message).toContain(
          "[body.newPassword] Invalid input: expected string, received undefined",
        );
      }
      const wrongType = await directCred(s.a, "setPassword", {
        body: { newPassword: 7 },
      });
      expectDirectError(wrongType, 400, "VALIDATION_ERROR");
      if (!wrongType.ok) {
        expect(wrongType.message).toContain(
          "[body.newPassword] Invalid input: expected string, received number",
        );
      }
    });
    const after = await credentialAccount(s, s.profile, signup.userId);
    expect(after.password).toBe(before.password);
    expect(after.updated_at).toEqual(before.updated_at);
  }

  // -------------------------------------------------------------------------
  // verify-password: success, wrong, missing credential/password, length
  // (no min), validation, malformed stored records, media types.
  // -------------------------------------------------------------------------
  {
    const seedPassword = "Seed-Pass-123";
    const email = uniqueEmail("verify");
    const signup = await signUp(s, s.a, email, seedPassword);
    const cookie = cookieHeaderFrom(signup.cookies);

    const ok = await jsonPost(
      s.a,
      origin,
      "/verify-password",
      { password: seedPassword },
      { cookie },
    );
    expect(ok.status).toBe(200);
    expect(ok.body).toEqual({ status: true });
    expect(cookieNames(ok.cookies).some((n) => n.includes("session_data"))).toBe(true);
    expect(cookieNames(ok.cookies).some((n) => n.includes("session_token"))).toBe(false);

    const wrong = await jsonPost(
      s.b,
      origin,
      "/verify-password",
      { password: "Wrong-Pass-999" },
      { cookie },
    );
    expect(wrong.status).toBe(400);
    expect(wrong.body).toEqual({
      message: "Invalid password",
      code: "INVALID_PASSWORD",
    });
    expectNoSecrets(wrong.text, ["Wrong-Pass-999", seedPassword]);

    // Short verify-only passwords are checked against the hash, not minimum.
    const shortVerify = await jsonPost(
      s.a,
      origin,
      "/verify-password",
      { password: "a" },
      { cookie },
    );
    expect(shortVerify.status).toBe(400);
    expect(shortVerify.body).toEqual({
      message: "Invalid password",
      code: "INVALID_PASSWORD",
    });

    const tooLong = await jsonPost(
      s.a,
      origin,
      "/verify-password",
      { password: "x".repeat(129) },
      { cookie },
    );
    expect(tooLong.status).toBe(400);
    expect(tooLong.body).toEqual({
      message: "Password too long",
      code: "PASSWORD_TOO_LONG",
    });

    const missingBody = await jsonPost(
      s.a,
      origin,
      "/verify-password",
      {},
      { cookie },
    );
    expect(missingBody.status).toBe(400);
    expect(missingBody.body).toEqual({
      message: "[body.password] Invalid input: expected string, received undefined",
      code: "VALIDATION_ERROR",
    });

    const wrongType = await jsonPost(
      s.a,
      origin,
      "/verify-password",
      { password: 123 },
      { cookie },
    );
    expect(wrongType.status).toBe(400);
    expect(wrongType.body).toEqual({
      message: "[body.password] Invalid input: expected string, received number",
      code: "VALIDATION_ERROR",
    });

    const arrayBody = await jsonPost(
      s.a,
      origin,
      "/verify-password",
      [seedPassword],
      { cookie },
    );
    expect(arrayBody.status).toBe(400);
    expect(arrayBody.body).toEqual({
      message: "[body] Invalid input: expected object, received array",
      code: "VALIDATION_ERROR",
    });

    // Body validation precedes session middleware (upstream better-call).
    const unauthenticatedInvalid = await jsonPost(
      s.a,
      origin,
      "/verify-password",
      {},
      { cookie: null },
    );
    expect(unauthenticatedInvalid.status).toBe(400);
    expect(unauthenticatedInvalid.body).toEqual({
      message: "[body.password] Invalid input: expected string, received undefined",
      code: "VALIDATION_ERROR",
    });

    const unauthenticated = await jsonPost(
      s.a,
      origin,
      "/verify-password",
      { password: seedPassword },
      { cookie: null },
    );
    expect(unauthenticated.status).toBe(401);
    expect(unauthenticated.body).toEqual({
      message: "Unauthorized",
      code: "UNAUTHORIZED",
    });
    expect(unauthenticated.cookies).toEqual([]);

    const invalidJson = await rawPost(
      s.a,
      origin,
      "/verify-password",
      "{",
      "application/json",
      cookie,
    );
    expect(invalidJson.status).toBe(400);
    expect(invalidJson.body).toEqual({
      message: "Invalid JSON in request body",
      code: "BAD_REQUEST",
    });

    const textPlain = await rawPost(
      s.a,
      origin,
      "/verify-password",
      JSON.stringify({ password: seedPassword }),
      "text/plain",
      cookie,
    );
    expect(textPlain.status).toBe(415);
    expect(textPlain.body).toEqual({
      message:
        'Content-Type "text/plain" is not allowed. Allowed types: application/json',
      code: "UNSUPPORTED_MEDIA_TYPE",
    });

    const vndJson = await rawPost(
      s.a,
      origin,
      "/verify-password",
      JSON.stringify({ password: seedPassword }),
      "application/vnd.api+json",
      cookie,
    );
    expect(vndJson.status).toBe(415);
    expect(vndJson.body).toEqual({
      message:
        'Content-Type "application/vnd.api+json" is not allowed. Allowed types: application/json',
      code: "UNSUPPORTED_MEDIA_TYPE",
    });

    const jsonCharset = await rawPost(
      s.a,
      origin,
      "/verify-password",
      JSON.stringify({ password: seedPassword }),
      "application/json; charset=utf-8",
      cookie,
    );
    expect(jsonCharset.status).toBe(200);

    const form = await rawPost(
      s.a,
      origin,
      "/verify-password",
      new URLSearchParams({ password: seedPassword }).toString(),
      "application/x-www-form-urlencoded",
      cookie,
    );
    expect(form.status).toBe(415);
    expect(form.body).toEqual({
      message:
        'Content-Type "application/x-www-form-urlencoded" is not allowed. Allowed types: application/json',
      code: "UNSUPPORTED_MEDIA_TYPE",
    });

    // Missing credential account and missing password both map to
    // INVALID_PASSWORD (no credential enumeration).
    const emailMissingAccount = uniqueEmail("verify-missing-account");
    const signupMissingAccount = await signUp(s, s.a, emailMissingAccount, seedPassword);
    const cookieMissingAccount = cookieHeaderFrom(signupMissingAccount.cookies);
    await deleteCredentialAccount(s, s.profile, signupMissingAccount.userId);
    const missingAccount = await jsonPost(
      s.a,
      origin,
      "/verify-password",
      { password: seedPassword },
      { cookie: cookieMissingAccount },
    );
    expect(missingAccount.status).toBe(400);
    expect(missingAccount.body).toEqual({
      message: "Invalid password",
      code: "INVALID_PASSWORD",
    });

    const emailMissingPassword = uniqueEmail("verify-missing-password");
    const signupMissingPassword = await signUp(s, s.a, emailMissingPassword, seedPassword);
    const cookieMissingPassword = cookieHeaderFrom(signupMissingPassword.cookies);
    await setStoredPassword(s, s.profile, signupMissingPassword.userId, null);
    const missingPassword = await jsonPost(
      s.a,
      origin,
      "/verify-password",
      { password: seedPassword },
      { cookie: cookieMissingPassword },
    );
    expect(missingPassword.status).toBe(400);
    expect(missingPassword.body).toEqual({
      message: "Invalid password",
      code: "INVALID_PASSWORD",
    });

    // Malformed stored password records match pinned @better-auth/utils:
    // missing salt/key throws (sanitized empty 500); present salt/key that is
    // not a strict record compares false (400 INVALID_PASSWORD).
    const malformedEmail = uniqueEmail("verify-malformed");
    const malformedSignup = await signUp(s, s.a, malformedEmail, seedPassword);
    const malformedCookie = cookieHeaderFrom(malformedSignup.cookies);
    const malformedCases: Array<{
      stored: string;
      status: number;
      body?: { message: string; code: string };
    }> = [
      { stored: "malformed", status: 500 },
      { stored: "abc:", status: 500 },
      { stored: ":abc", status: 500 },
      {
        stored: "abc:def",
        status: 400,
        body: { message: "Invalid password", code: "INVALID_PASSWORD" },
      },
      {
        stored: `${"a".repeat(32)}:${"B".repeat(128)}`,
        status: 400,
        body: { message: "Invalid password", code: "INVALID_PASSWORD" },
      },
      {
        stored: `${"z".repeat(32)}:${"a".repeat(128)}`,
        status: 400,
        body: { message: "Invalid password", code: "INVALID_PASSWORD" },
      },
    ];
    for (const item of malformedCases) {
      await setStoredPassword(s, s.profile, malformedSignup.userId, item.stored);
      const reply = await jsonPost(
        s.a,
        origin,
        "/verify-password",
        { password: seedPassword },
        { cookie: malformedCookie },
      );
      expect(reply.status, `stored shape ${item.stored.length}`).toBe(item.status);
      if (item.body) expect(reply.body).toEqual(item.body);
      else expect(reply.text).toBe("");
      expectNoSecrets(reply.text, [item.stored]);
    }
    // change-password with malformed stored hash also fails sanitized 500
    // without mutating password or sessions.
    await setStoredPassword(s, s.profile, malformedSignup.userId, "malformed");
    const malformedChange = await jsonPost(
      s.a,
      origin,
      "/change-password",
      { newPassword: "New-Password-123", currentPassword: seedPassword },
      { cookie: malformedCookie },
    );
    expect(malformedChange.status).toBe(500);
    expect(malformedChange.text).toBe("");
    expect(malformedChange.cookies).toEqual([]);
    expect((await credentialAccount(s, s.profile, malformedSignup.userId)).password).toBe(
      "malformed",
    );
    expect((await sessionRowsFor(s, s.profile, malformedSignup.userId)).length).toBe(1);
  }

  // -------------------------------------------------------------------------
  // change-password success without revocation: token null, no cookie change,
  // updatedAt refresh, old password rejected, new works.
  // -------------------------------------------------------------------------
  {
    const oldPassword = "Old-Pass-12345";
    const newPassword = "New-Pass-67890";
    const email = uniqueEmail("change");
    const signup = await signUp(s, s.a, email, oldPassword);
    const cookie = cookieHeaderFrom(signup.cookies);
    const before = await credentialAccount(s, s.profile, signup.userId);
    await setStoredAccountUpdatedAt(
      s,
      s.profile,
      signup.userId,
      "2000-01-01T00:00:00.000Z",
    );
    const beforeStale = await credentialAccount(s, s.profile, signup.userId);
    const changed = await jsonPost(
      s.a,
      origin,
      "/change-password",
      { newPassword, currentPassword: oldPassword },
      { cookie },
    );
    expect(changed.status).toBe(200);
    expect(changed.body.token).toBeNull();
    expect(Object.keys(changed.body)).toEqual(["token", "user"]);
    expect(Object.keys(changed.body.user).sort()).toEqual([...PUBLIC_USER_KEYS].sort());
    expect(changed.body.user.email).toBe(email);
    expect(changed.body.user.id).toBe(signup.userId);
    expect(cookieNames(changed.cookies).some((n) => n.includes("session_data"))).toBe(true);
    expect(cookieNames(changed.cookies).some((n) => n.includes("session_token"))).toBe(false);
    expectNoSecrets(changed.text, [oldPassword, newPassword, before.password]);

    const after = await credentialAccount(s, s.profile, signup.userId);
    expect(after.password).toMatch(PASSWORD_RECORD);
    expect(after.password).not.toBe(before.password);
    expect(after.password).not.toBe(beforeStale.password);
    expect(timestampMs(after.updated_at)).toBeGreaterThan(
      timestampMs(beforeStale.updated_at),
    );
    expect(timestampMs(after.created_at)).toBe(timestampMs(before.created_at));

    const oldVerify = await jsonPost(
      s.a,
      origin,
      "/verify-password",
      { password: oldPassword },
      { cookie },
    );
    expect(oldVerify.status).toBe(400);
    expect(oldVerify.body).toEqual({
      message: "Invalid password",
      code: "INVALID_PASSWORD",
    });
    const newVerify = await jsonPost(
      s.b,
      origin,
      "/verify-password",
      { password: newPassword },
      { cookie },
    );
    expect(newVerify.status).toBe(200);
    const existingSession = await send(s.a, "/get-session", {}, cookie);
    expect(existingSession.status).toBe(200);
    expect(existingSession.body.user.id).toBe(signup.userId);
    const oldSignIn = await jsonPost(s.a, origin, "/sign-in/email", {
      email,
      password: oldPassword,
    });
    expect(oldSignIn.status).toBe(401);
    const newSignIn = await jsonPost(s.b, origin, "/sign-in/email", {
      email,
      password: newPassword,
    });
    expect(newSignIn.status).toBe(200);
  }

  // -------------------------------------------------------------------------
  // change-password with revokeOtherSessions: replacement token/cookies,
  // authoritative revocation, stale cache cannot authorize sensitive routes.
  // -------------------------------------------------------------------------
  {
    const oldPassword = "Revoke-Old-Pass-1";
    const newPassword = "Revoke-New-Pass-2";
    const email = uniqueEmail("revoke");
    const signup = await signUp(s, s.a, email, oldPassword);
    const oldCookie = cookieHeaderFrom(signup.cookies);
    expect(cookieNamed(oldCookie, "session_token").length).toBeGreaterThan(0);
    expect(cookieNamed(oldCookie, "session_data").length).toBeGreaterThan(0);
    const beforeSessions = await sessionRowsFor(s, s.profile, signup.userId);
    expect(beforeSessions.length).toBe(1);
    const oldToken = beforeSessions[0]!.token;

    const changed = await jsonPost(
      s.a,
      origin,
      "/change-password",
      {
        newPassword,
        currentPassword: oldPassword,
        revokeOtherSessions: true,
      },
      { cookie: oldCookie },
    );
    expect(changed.status).toBe(200);
    expect(typeof changed.body.token).toBe("string");
    expect(changed.body.token.length).toBeGreaterThan(0);
    expect(changed.body.token).not.toBe(oldToken);
    expect(Object.keys(changed.body)).toEqual(["token", "user"]);
    expect(changed.body.user.email).toBe(email);
    expectNoSecrets(changed.text, [oldPassword, newPassword, oldCookie]);

    const names = cookieNames(changed.cookies);
    // Upstream middleware emits the current session cache first, then
    // setSessionCookie emits the replacement token and cache cookie.
    expect(
      names.map((name) =>
        name.includes("session_token")
          ? "token"
          : name.includes("session_data")
            ? "data"
            : name,
      ),
    ).toEqual(["data", "token", "data"]);
    const newCookie = mergeCookieHeader(oldCookie, changed.cookies);
    expect(cookieNamed(newCookie, "session_token")).not.toBe(
      cookieNamed(oldCookie, "session_token"),
    );

    const afterSessions = await sessionRowsFor(s, s.profile, signup.userId);
    expect(afterSessions.length).toBe(1);
    expect(afterSessions[0]!.token).toBe(changed.body.token);
    expect(afterSessions[0]!.token).not.toBe(oldToken);

    // Old session token (without cache) cannot read a session.
    const oldTokenOnly = withoutCookie(oldCookie, "session_data");
    const oldGet = await send(s.a, "/get-session", {}, oldTokenOnly);
    expect(oldGet.status).toBe(200);
    expect(oldGet.body).toBeNull();

    // Old token with stale cookie cache cannot authorize sensitive routes.
    const staleVerify = await jsonPost(
      s.a,
      origin,
      "/verify-password",
      { password: newPassword },
      { cookie: oldCookie },
    );
    expect(staleVerify.status).toBe(401);
    expect(staleVerify.body).toEqual({
      message: "Unauthorized",
      code: "UNAUTHORIZED",
    });
    expect(staleVerify.cookies.length).toBeGreaterThan(0);
    expect(staleVerify.cookies.every((cookie) => /max-age=0/i.test(cookie))).toBe(true);
    const staleChange = await jsonPost(
      s.b,
      origin,
      "/change-password",
      { newPassword: "Third-Pass-999", currentPassword: newPassword },
      { cookie: oldCookie },
    );
    expect(staleChange.status).toBe(401);
    expect(staleChange.body).toEqual({
      message: "Unauthorized",
      code: "UNAUTHORIZED",
    });
    expect(staleChange.cookies.length).toBeGreaterThan(0);
    expect(staleChange.cookies.every((cookie) => /max-age=0/i.test(cookie))).toBe(true);
    expect(cookieNames(staleChange.cookies).some((n) => n.includes("session_token"))).toBe(true);

    // Stale session_data cache alone cannot authorize sensitive routes.
    const cacheOnly = cookieNamed(oldCookie, "session_data");
    expect(cacheOnly.length).toBeGreaterThan(0);
    const cacheOnlyVerify = await jsonPost(
      s.a,
      origin,
      "/verify-password",
      { password: newPassword },
      { cookie: cacheOnly },
    );
    expect(cacheOnlyVerify.status).toBe(401);
    expect(cacheOnlyVerify.cookies).toEqual([]);

    // Old raw token in the replacement cache cannot be confused with the new
    // session: the new cookie authorizes reads and sensitive verification.
    const newGet = await send(s.b, "/get-session", {}, newCookie);
    expect(newGet.status).toBe(200);
    expect(newGet.body.user.id).toBe(signup.userId);
    expect(newGet.body.session.token).toBe(changed.body.token);
    const newVerify = await jsonPost(
      s.b,
      origin,
      "/verify-password",
      { password: newPassword },
      { cookie: newCookie },
    );
    expect(newVerify.status).toBe(200);
    const newOldPassword = await jsonPost(
      s.a,
      origin,
      "/verify-password",
      { password: oldPassword },
      { cookie: newCookie },
    );
    expect(newOldPassword.status).toBe(400);
  }

  // -------------------------------------------------------------------------
  // change-password error paths: wrong current (no mutation), missing
  // credential/password, length bounds, validation, unauth order, form body.
  // -------------------------------------------------------------------------
  {
    const oldPassword = "Error-Old-Pass-1";
    const email = uniqueEmail("change-errors");
    const signup = await signUp(s, s.a, email, oldPassword);
    const cookie = cookieHeaderFrom(signup.cookies);
    const before = await credentialAccount(s, s.profile, signup.userId);
    const beforeSessions = await sessionRowsFor(s, s.profile, signup.userId);

    const wrong = await jsonPost(
      s.a,
      origin,
      "/change-password",
      {
        newPassword: "Wrong-New-Pass-2",
        currentPassword: "Wrong-Current-3",
        revokeOtherSessions: true,
      },
      { cookie },
    );
    expect(wrong.status).toBe(400);
    expect(wrong.body).toEqual({
      message: "Invalid password",
      code: "INVALID_PASSWORD",
    });
    expect(cookieNames(wrong.cookies).some((n) => n.includes("session_data"))).toBe(true);
    expect(cookieNames(wrong.cookies).some((n) => n.includes("session_token"))).toBe(false);
    expectNoSecrets(wrong.text, [oldPassword, "Wrong-Current-3", "Wrong-New-Pass-2", before.password]);
    const afterWrong = await credentialAccount(s, s.profile, signup.userId);
    expect(afterWrong.password).toBe(before.password);
    expect(afterWrong.updated_at).toEqual(before.updated_at);
    expect((await sessionRowsFor(s, s.profile, signup.userId)).length).toBe(
      beforeSessions.length,
    );

    const tooShortNew = await jsonPost(
      s.a,
      origin,
      "/change-password",
      { newPassword: "1234567", currentPassword: oldPassword },
      { cookie },
    );
    expect(tooShortNew.status).toBe(400);
    expect(tooShortNew.body).toEqual({
      message: "Password too short",
      code: "PASSWORD_TOO_SHORT",
    });

    const tooLongNew = await jsonPost(
      s.a,
      origin,
      "/change-password",
      { newPassword: "x".repeat(129), currentPassword: oldPassword },
      { cookie },
    );
    expect(tooLongNew.status).toBe(400);
    expect(tooLongNew.body).toEqual({
      message: "Password too long",
      code: "PASSWORD_TOO_LONG",
    });

    const tooLongCurrent = await jsonPost(
      s.a,
      origin,
      "/change-password",
      { newPassword: "Valid-New-Pass-2", currentPassword: "x".repeat(129) },
      { cookie },
    );
    expect(tooLongCurrent.status).toBe(400);
    expect(tooLongCurrent.body).toEqual({
      message: "Password too long",
      code: "PASSWORD_TOO_LONG",
    });

    const missingCurrent = await jsonPost(
      s.a,
      origin,
      "/change-password",
      { newPassword: "Valid-New-Pass-2" },
      { cookie },
    );
    expect(missingCurrent.status).toBe(400);
    expect(missingCurrent.body).toEqual({
      message:
        "[body.currentPassword] Invalid input: expected string, received undefined",
      code: "VALIDATION_ERROR",
    });

    const missingNew = await jsonPost(
      s.a,
      origin,
      "/change-password",
      { currentPassword: oldPassword },
      { cookie },
    );
    expect(missingNew.status).toBe(400);
    expect(missingNew.body).toEqual({
      message:
        "[body.newPassword] Invalid input: expected string, received undefined",
      code: "VALIDATION_ERROR",
    });

    const badRevoke = await jsonPost(
      s.a,
      origin,
      "/change-password",
      {
        newPassword: "Valid-New-Pass-2",
        currentPassword: oldPassword,
        revokeOtherSessions: "yes",
      },
      { cookie },
    );
    expect(badRevoke.status).toBe(400);
    expect(badRevoke.body).toEqual({
      message:
        "[body.revokeOtherSessions] Invalid input: expected boolean, received string",
      code: "VALIDATION_ERROR",
    });

    const combinedErrors = await jsonPost(
      s.a,
      origin,
      "/change-password",
      { newPassword: 1, currentPassword: null, revokeOtherSessions: "yes" },
      { cookie },
    );
    expect(combinedErrors.status).toBe(400);
    expect(combinedErrors.body).toEqual({
      message:
        "[body.newPassword] Invalid input: expected string, received number; [body.currentPassword] Invalid input: expected string, received null; [body.revokeOtherSessions] Invalid input: expected boolean, received string",
      code: "VALIDATION_ERROR",
    });

    // Body validation precedes session middleware.
    const unauthInvalid = await jsonPost(s.a, origin, "/change-password", {}, { cookie: null });
    expect(unauthInvalid.status).toBe(400);
    expect(unauthInvalid.body.code).toBe("VALIDATION_ERROR");

    const unauthValid = await jsonPost(
      s.a,
      origin,
      "/change-password",
      {
        newPassword: "Valid-New-Pass-2",
        currentPassword: oldPassword,
      },
      { cookie: null },
    );
    expect(unauthValid.status).toBe(401);
    expect(unauthValid.body).toEqual({
      message: "Unauthorized",
      code: "UNAUTHORIZED",
    });

    // Unauthorized + short password still returns 401 (middleware first).
    const unauthShort = await jsonPost(
      s.a,
      origin,
      "/change-password",
      {
        newPassword: "short",
        currentPassword: oldPassword,
      },
      { cookie: null },
    );
    expect(unauthShort.status).toBe(401);

    // Credential routes accept only application/json; form-urlencoded is 415.
    const form = await rawPost(
      s.a,
      origin,
      "/change-password",
      new URLSearchParams({
        newPassword: "Form-New-Pass-2",
        currentPassword: oldPassword,
        revokeOtherSessions: "false",
      }).toString(),
      "application/x-www-form-urlencoded",
      cookie,
    );
    expect(form.status).toBe(415);
    expect(form.body).toEqual({
      message:
        'Content-Type "application/x-www-form-urlencoded" is not allowed. Allowed types: application/json',
      code: "UNSUPPORTED_MEDIA_TYPE",
    });
    const jsonCharsetChange = await rawPost(
      s.a,
      origin,
      "/change-password",
      JSON.stringify({
        newPassword: "Form-New-Pass-2",
        currentPassword: oldPassword,
      }),
      "application/json; charset=utf-8",
      cookie,
    );
    expect(jsonCharsetChange.status).toBe(200);
    expect(jsonCharsetChange.body.token).toBeNull();
    expect(cookieNames(jsonCharsetChange.cookies).some((n) => n.includes("session_token"))).toBe(false);
    expectNoSecrets(jsonCharsetChange.text, [oldPassword, "Form-New-Pass-2", before.password]);

    // Missing credential account -> CREDENTIAL_ACCOUNT_NOT_FOUND.
    const missingEmail = uniqueEmail("change-missing");
    const missingSignup = await signUp(s, s.a, missingEmail, oldPassword);
    const missingCookie = cookieHeaderFrom(missingSignup.cookies);
    await deleteCredentialAccount(s, s.profile, missingSignup.userId);
    const missingAccount = await jsonPost(
      s.a,
      origin,
      "/change-password",
      { newPassword: "New-Pass-12345", currentPassword: oldPassword },
      { cookie: missingCookie },
    );
    expect(missingAccount.status).toBe(400);
    expect(missingAccount.body).toEqual({
      message: "Credential account not found",
      code: "CREDENTIAL_ACCOUNT_NOT_FOUND",
    });
    expect(cookieNames(missingAccount.cookies).some((n) => n.includes("session_token"))).toBe(false);

    // Passwordless credential account -> CREDENTIAL_ACCOUNT_NOT_FOUND.
    const passwordlessEmail = uniqueEmail("change-passwordless");
    const passwordlessSignup = await signUp(s, s.a, passwordlessEmail, oldPassword);
    const passwordlessCookie = cookieHeaderFrom(passwordlessSignup.cookies);
    await setStoredPassword(s, s.profile, passwordlessSignup.userId, null);
    const passwordlessChange = await jsonPost(
      s.a,
      origin,
      "/change-password",
      { newPassword: "New-Pass-12345", currentPassword: oldPassword },
      { cookie: passwordlessCookie },
    );
    expect(passwordlessChange.status).toBe(400);
    expect(passwordlessChange.body).toEqual({
      message: "Credential account not found",
      code: "CREDENTIAL_ACCOUNT_NOT_FOUND",
    });

    // A too-long currentPassword is rejected before hashing/verifying: the
    // stored record and updatedAt stay untouched even when newPassword is
    // valid.
    const beforeCurrent = await credentialAccount(s, s.profile, signup.userId);
    const longCurrent = await jsonPost(
      s.a,
      origin,
      "/change-password",
      { newPassword: "Another-New-Pass-2", currentPassword: "y".repeat(129) },
      { cookie },
    );
    expect(longCurrent.status).toBe(400);
    expect(longCurrent.body.code).toBe("PASSWORD_TOO_LONG");
    const afterCurrent = await credentialAccount(s, s.profile, signup.userId);
    expect(afterCurrent.password).toBe(beforeCurrent.password);
    expect(afterCurrent.updated_at).toEqual(beforeCurrent.updated_at);
  }

  // -------------------------------------------------------------------------
  // Direct typed façade parity: verifyPassword / changePassword success,
  // validation, unauthorized, revoked and stale-cache cookies.
  // -------------------------------------------------------------------------
  {
    const oldPassword = "Direct-Old-Pass-1";
    const newPassword = "Direct-New-Pass-2";
    const email = uniqueEmail("direct");
    const signup = await signUp(s, s.a, email, oldPassword);
    const cookie = cookieHeaderFrom(signup.cookies);

    const noSessionVerify = await directCred(s.a, "verifyPassword", {
      password: oldPassword,
    });
    expectDirectError(noSessionVerify, 401, "UNAUTHORIZED", "Unauthorized");
    const noSessionChange = await directCred(s.a, "changePassword", {
      newPassword,
      currentPassword: oldPassword,
    });
    expectDirectError(noSessionChange, 401, "UNAUTHORIZED", "Unauthorized");

    await withFixtureCookie(s, cookie, async () => {
      const okVerify = await directCred(s.a, "verifyPassword", {
        password: oldPassword,
      });
      expect(okVerify).toEqual({ ok: true, value: { status: true } });
      const wrongVerify = await directCred(s.b, "verifyPassword", {
        password: "Wrong-Pass-999",
      });
      expectDirectError(wrongVerify, 400, "INVALID_PASSWORD", "Invalid password");
      const longVerify = await directCred(s.a, "verifyPassword", {
        password: "x".repeat(129),
      });
      expectDirectError(longVerify, 400, "PASSWORD_TOO_LONG", "Password too long");
      const missingVerify = await directCred(s.a, "verifyPassword", { body: {} });
      expectDirectError(missingVerify, 400, "VALIDATION_ERROR");

      const noRevoke = await directCred(s.a, "changePassword", {
        newPassword,
        currentPassword: oldPassword,
      });
      expect(noRevoke.ok).toBe(true);
      if (noRevoke.ok) {
        const value = noRevoke.value as Record<string, unknown>;
        expect(value.token).toBeNull();
        expect((value.user as Record<string, unknown>).email).toBe(email);
      }

      const verifyNew = await directCred(s.b, "verifyPassword", {
        password: newPassword,
      });
      expect(verifyNew).toEqual({ ok: true, value: { status: true } });

      const wrongCurrent = await directCred(s.a, "changePassword", {
        newPassword: "Direct-Fourth-Pass-4",
        currentPassword: "Wrong-Current-9",
      });
      expectDirectError(wrongCurrent, 400, "INVALID_PASSWORD", "Invalid password");

      const revoke = await directCred(s.a, "changePassword", {
        newPassword: "Direct-Third-Pass-3",
        currentPassword: newPassword,
        revokeOtherSessions: true,
      });
      expect(revoke.ok).toBe(true);
      if (revoke.ok) {
        const value = revoke.value as Record<string, unknown>;
        expect(typeof value.token).toBe("string");
        expect((value.user as Record<string, unknown>).email).toBe(email);
      }
    });

    // After the revokeOtherSessions change above, the original cookie is
    // revoked. Explicitly passing it must fail direct verify/change.
    const revokedVerify = await directCred(s.a, "verifyPassword", {
      password: "Direct-Third-Pass-3",
      cookie,
    });
    expectDirectError(revokedVerify, 401, "UNAUTHORIZED", "Unauthorized");
    const revokedChange = await directCred(s.a, "changePassword", {
      newPassword: "Direct-Fifth-Pass-5",
      currentPassword: "Direct-Third-Pass-3",
      cookie,
    });
    expectDirectError(revokedChange, 401, "UNAUTHORIZED", "Unauthorized");
    const staleCacheVerify = await directCred(s.a, "verifyPassword", {
      password: "Direct-Third-Pass-3",
      cookie: cookieNamed(cookie, "session_data"),
    });
    expectDirectError(staleCacheVerify, 401, "UNAUTHORIZED", "Unauthorized");
  }

  // -------------------------------------------------------------------------
  // Transactional rollback with real PostgreSQL faults. Every failure leaves
  // the old password working, the new password rejected, sessions intact and
  // no replacement token/cookie leaked.
  // -------------------------------------------------------------------------
  const rollbackCase = async (
    prefix: string,
    install: (
      s: Pair,
      profile: Profile,
      userId: string,
      name: string,
    ) => Promise<void>,
    cleanup: (s: Pair, profile: Profile, name: string) => Promise<void>,
    expected: { status: number; body: unknown },
  ) => {
    const oldPassword = "Rollback-Old-Pass-1";
    const newPassword = "Rollback-New-Pass-2";
    const email = uniqueEmail(prefix);
    const signup = await signUp(s, s.a, email, oldPassword);
    const cookie = cookieHeaderFrom(signup.cookies);
    const name = `cred_${randomBytes(5).toString("hex")}`;
    const before = await credentialAccount(s, s.profile, signup.userId);
    const beforeSessions = await sessionRowsFor(s, s.profile, signup.userId);
    expect(beforeSessions.length).toBe(1);
    await install(s, s.profile, signup.userId, name);
    try {
      const failed = await jsonPost(
        s.a,
        origin,
        "/change-password",
        {
          newPassword,
          currentPassword: oldPassword,
          revokeOtherSessions: true,
        },
        { cookie },
      );
      expect(failed.status).toBe(expected.status);
      expect(failed.body).toEqual(expected.body);
      expect(failed.cookies).toEqual([]);
      expectNoSecrets(failed.text, [oldPassword, newPassword, before.password]);

      const after = await credentialAccount(s, s.profile, signup.userId);
      expect(after.password).toBe(before.password);
      expect(after.updated_at).toEqual(before.updated_at);
      const afterSessions = await sessionRowsFor(s, s.profile, signup.userId);
      expect(afterSessions.length).toBe(1);
      expect(afterSessions[0]!.token).toBe(beforeSessions[0]!.token);

      const session = await send(s.a, "/get-session", {}, cookie);
      expect(session.status).toBe(200);
      expect(session.body.user.id).toBe(signup.userId);
      const oldVerify = await jsonPost(
        s.a,
        origin,
        "/verify-password",
        { password: oldPassword },
        { cookie },
      );
      expect(oldVerify.status).toBe(200);
      const newVerify = await jsonPost(
        s.a,
        origin,
        "/verify-password",
        { password: newPassword },
        { cookie },
      );
      expect(newVerify.status).toBe(400);
      expect(newVerify.body).toEqual({
        message: "Invalid password",
        code: "INVALID_PASSWORD",
      });
    } finally {
      await cleanup(s, s.profile, name);
    }
  };

  await rollbackCase(
    "rollback-delete",
    async (pair, profile, userId, name) => {
      const p = physicalFor(profile);
      await createTriggerFault(
        pair,
        profile,
        name,
        "session",
        "DELETE",
        `OLD.${qi(p.session.userId)} = ${sqlLiteral(userId)}`,
        "OLD",
      );
    },
    (pair, profile, name) => dropTriggerFault(pair, profile, name, "session"),
    { status: 500, body: null },
  );

  await rollbackCase(
    "rollback-update",
    async (pair, profile, userId, name) => {
      const p = physicalFor(profile);
      await createTriggerFault(
        pair,
        profile,
        name,
        "account",
        "UPDATE",
        `OLD.${qi(p.account.userId)} = ${sqlLiteral(userId)} AND NEW.${qi(p.account.password)} IS DISTINCT FROM OLD.${qi(p.account.password)}`,
        "NEW",
      );
    },
    (pair, profile, name) => dropTriggerFault(pair, profile, name, "account"),
    { status: 500, body: null },
  );

  await rollbackCase(
    "rollback-insert",
    async (pair, profile, userId, name) => {
      const p = physicalFor(profile);
      await createTriggerFault(
        pair,
        profile,
        name,
        "session",
        "INSERT",
        `NEW.${qi(p.session.userId)} = ${sqlLiteral(userId)}`,
        "NEW",
      );
    },
    (pair, profile, name) => dropTriggerFault(pair, profile, name, "session"),
    { status: 500, body: null },
  );

});

// ---------------------------------------------------------------------------
// Password length bounds variant (min 6, max 10 UTF-16 code units, including
// non-BMP characters counting as two units).
// ---------------------------------------------------------------------------
describe("credentials variants", () => {
  it("enforces UTF-16 password bounds across credential endpoints", async () => {
    await runPair(credentialsBoundsProfile, async (s) => {
      const origin = s.profile.origin;
      const email = uniqueEmail("bounds");
      const seedPassword = "Abcdef";
      const signup = await signUp(s, s.a, email, seedPassword);
      const cookie = cookieHeaderFrom(signup.cookies);
      await deleteCredentialAccount(s, s.profile, signup.userId);
      await withFixtureCookie(s, cookie, async () => {
        const emojiFive = "😀😀a"; // 5 UTF-16 units
        const emojiSix = "😀😀😀"; // 6 UTF-16 units
        const emojiTen = "😀😀😀😀😀"; // 10 UTF-16 units
        const emojiEleven = "😀😀😀😀😀a"; // 11 UTF-16 units

        const short = await directCred(s.a, "setPassword", {
          newPassword: emojiFive,
        });
        expectDirectError(short, 400, "PASSWORD_TOO_SHORT", "Password too short");
        const tooLong = await directCred(s.a, "setPassword", {
          newPassword: emojiEleven,
        });
        expectDirectError(tooLong, 400, "PASSWORD_TOO_LONG", "Password too long");
        const ok = await directCred(s.a, "setPassword", {
          newPassword: emojiSix,
        });
        expect(ok).toEqual({ ok: true, value: { status: true } });
        const verify = await jsonPost(
          s.b,
          origin,
          "/verify-password",
          { password: emojiSix },
          { cookie },
        );
        expect(verify.status).toBe(200);

        // verifyPassword has no minimum check but enforces the UTF-16 maximum.
        const shortVerify = await jsonPost(
          s.a,
          origin,
          "/verify-password",
          { password: "a" },
          { cookie },
        );
        expect(shortVerify.status).toBe(400);
        expect(shortVerify.body.code).toBe("INVALID_PASSWORD");
        const longVerify = await jsonPost(
          s.a,
          origin,
          "/verify-password",
          { password: emojiEleven },
          { cookie },
        );
        expect(longVerify.status).toBe(400);
        expect(longVerify.body).toEqual({
          message: "Password too long",
          code: "PASSWORD_TOO_LONG",
        });

        const shortNew = await jsonPost(
          s.a,
          origin,
          "/change-password",
          { newPassword: emojiFive, currentPassword: emojiSix },
          { cookie },
        );
        expect(shortNew.status).toBe(400);
        expect(shortNew.body).toEqual({
          message: "Password too short",
          code: "PASSWORD_TOO_SHORT",
        });
        const longNew = await jsonPost(
          s.a,
          origin,
          "/change-password",
          { newPassword: emojiEleven, currentPassword: emojiSix },
          { cookie },
        );
        expect(longNew.status).toBe(400);
        expect(longNew.body).toEqual({
          message: "Password too long",
          code: "PASSWORD_TOO_LONG",
        });
        const longCurrent = await jsonPost(
          s.a,
          origin,
          "/change-password",
          { newPassword: emojiTen, currentPassword: emojiEleven },
          { cookie },
        );
        expect(longCurrent.status).toBe(400);
        expect(longCurrent.body).toEqual({
          message: "Password too long",
          code: "PASSWORD_TOO_LONG",
        });

        const changed = await jsonPost(
          s.a,
          origin,
          "/change-password",
          { newPassword: emojiTen, currentPassword: emojiSix },
          { cookie },
        );
        expect(changed.status).toBe(200);
        expect(changed.body.token).toBeNull();
        const oldVerify = await jsonPost(
          s.a,
          origin,
          "/verify-password",
          { password: emojiSix },
          { cookie },
        );
        expect(oldVerify.status).toBe(400);
        const newVerify = await jsonPost(
          s.b,
          origin,
          "/verify-password",
          { password: emojiTen },
          { cookie },
        );
        expect(newVerify.status).toBe(200);
      });
    });
  }, { timeout: 600_000 });

  it("uses renamed schema/table/column mappings and public additional fields", async () => {
    await runPair(credentialsMappedProfile, async (s) => {
      const origin = s.profile.origin;
      const email = uniqueEmail("mapped");
      const seedPassword = "Mapped-Seed-123";
      const newPassword = "Mapped-New-456";
      const signup = await signUp(s, s.a, email, seedPassword, {
        publicNote: "note-1",
      });
      const cookie = cookieHeaderFrom(signup.cookies);
      const physical = physicalFor(s.profile);
      const userRow = await userRowByEmail(s, s.profile, email);
      expect(userRow?.id).toBe(signup.userId);

      const initial = await credentialAccount(s, s.profile, signup.userId);
      expect(initial.meta).toBe("cred-meta");
      expect(initial.password).toMatch(PASSWORD_RECORD);

      await deleteCredentialAccount(s, s.profile, signup.userId);
      await withFixtureCookie(s, cookie, async () => {
        const linked = await directCred(s.a, "setPassword", {
          newPassword,
        });
        expect(linked).toEqual({ ok: true, value: { status: true } });
      });
      const linked = await credentialAccount(s, s.profile, signup.userId);
      expect(linked.id.length).toBeGreaterThan(0);
      expect(linked.account_id).toBe(signup.userId);
      expect(linked.user_id).toBe(signup.userId);
      expect(linked.provider_id).toBe("credential");
      expect(linked.password).toMatch(PASSWORD_RECORD);
      expect(linked.meta).toBe("cred-meta");
      expect(timestampMs(linked.created_at)).toBeGreaterThan(0);
      expect(timestampMs(linked.updated_at)).toBeGreaterThan(0);

      const verify = await jsonPost(
        s.b,
        origin,
        "/verify-password",
        { password: newPassword },
        { cookie },
      );
      expect(verify.status).toBe(200);

      await setStoredAccountUpdatedAt(
        s,
        s.profile,
        signup.userId,
        "2000-01-01T00:00:00.000Z",
      );
      const before = await credentialAccount(s, s.profile, signup.userId);
      const changed = await jsonPost(
        s.a,
        origin,
        "/change-password",
        {
          newPassword: "Mapped-Third-789",
          currentPassword: newPassword,
          revokeOtherSessions: true,
        },
        { cookie },
      );
      expect(changed.status).toBe(200);
      expect(typeof changed.body.token).toBe("string");
      expect(changed.body.user.email).toBe(email);
      expect(changed.body.user.publicNote).toBe("note-1");
      expect(Object.keys(changed.body.user).sort()).toEqual(
        [...PUBLIC_USER_KEYS, "publicNote"].sort(),
      );
      expect(changed.body.user).not.toHaveProperty("internal");
      expect(cookieNames(changed.cookies).some((n) => n.includes("session_token"))).toBe(
        true,
      );

      const after = await credentialAccount(s, s.profile, signup.userId);
      expect(after.password).not.toBe(before.password);
      expect(after.password).toMatch(PASSWORD_RECORD);
      expect(after.meta).toBe("cred-meta");
      expect(timestampMs(after.updated_at)).toBeGreaterThan(
        timestampMs(before.updated_at),
      );

      const sessions = await sessionRowsFor(s, s.profile, signup.userId);
      expect(sessions.length).toBe(1);
      expect(sessions[0]!.token).toBe(changed.body.token);
      expect(sessions[0]!.user_id).toBe(signup.userId);

      const oldCookieVerify = await jsonPost(
        s.a,
        origin,
        "/verify-password",
        { password: "Mapped-Third-789" },
        { cookie },
      );
      expect(oldCookieVerify.status).toBe(401);
      const newCookie = mergeCookieHeader(cookie, changed.cookies);
      const newCookieVerify = await jsonPost(
        s.b,
        origin,
        "/verify-password",
        { password: "Mapped-Third-789" },
        { cookie: newCookie },
      );
      expect(newCookieVerify.status).toBe(200);
      const sessionRead = await send(s.a, "/get-session", {}, newCookie);
      expect(sessionRead.status).toBe(200);
      expect(sessionRead.body.user.publicNote).toBe("note-1");
      expect(sessionRead.body.user).not.toHaveProperty("internal");

      // The renamed schema/table mapping is the physical target.
      expect(physical.schema).toBe("auth_alt");
    });
  }, { timeout: 600_000 });

  it("enforces origin checks on HTTP but not on trusted direct calls", async () => {
    await runPair(credentialsOriginProfile, async (s) => {
      const origin = s.profile.origin;
      const oldPassword = "Origin-Old-Pass-1";
      const newPassword = "Origin-New-Pass-2";
      const email = uniqueEmail("origin");
      const signup = await signUp(s, s.a, email, oldPassword);
      const cookie = cookieHeaderFrom(signup.cookies);

      const ok = await jsonPost(
        s.a,
        origin,
        "/verify-password",
        { password: oldPassword },
        { cookie },
      );
      expect(ok.status).toBe(200);

      const missingOrigin = await send(
        s.a,
        "/verify-password",
        {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ password: oldPassword }),
        },
        cookie,
      );
      expect(missingOrigin.status).toBe(403);
      expect(missingOrigin.body).toEqual({
        message: "Missing or null Origin",
        code: "MISSING_OR_NULL_ORIGIN",
      });

      const badOrigin = await jsonPost(
        s.a,
        "https://evil.example.test",
        "/verify-password",
        { password: oldPassword },
        { cookie },
      );
      expect(badOrigin.status).toBe(403);
      expect(badOrigin.body).toEqual({
        message: "Invalid origin",
        code: "INVALID_ORIGIN",
      });

      const missingOriginChange = await send(
        s.a,
        "/change-password",
        {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            newPassword,
            currentPassword: oldPassword,
            revokeOtherSessions: true,
          }),
        },
        cookie,
      );
      expect(missingOriginChange.status).toBe(403);
      expect(missingOriginChange.cookies).toEqual([]);
      const afterDenied = await credentialAccount(s, s.profile, signup.userId);
      const oldVerifyAfter = await jsonPost(
        s.a,
        origin,
        "/verify-password",
        { password: oldPassword },
        { cookie },
      );
      expect(oldVerifyAfter.status).toBe(200);

      await withFixtureCookie(s, cookie, async () => {
        const directOk = await directCred(s.a, "verifyPassword", {
          password: oldPassword,
        });
        expect(directOk).toEqual({ ok: true, value: { status: true } });
        const directChange = await directCred(s.a, "changePassword", {
          newPassword,
          currentPassword: oldPassword,
          revokeOtherSessions: true,
        });
        expect(directChange.ok).toBe(true);
        if (directChange.ok) {
          const value = directChange.value as Record<string, unknown>;
          expect(typeof value.token).toBe("string");
        }
      });
      const newVerify = await jsonPost(
        s.b,
        origin,
        "/verify-password",
        { password: newPassword },
        { cookie: withoutCookie(cookie, "session_token") },
      );
      expect(newVerify.status).toBe(401);
      expect(afterDenied.password).toMatch(PASSWORD_RECORD);

  // -------------------------------------------------------------------------
  // Session middleware response semantics: due sessions refresh the DB row
  // and emit replacement session_token + session_data cookies; the
  // FAILED_TO_GET_SESSION APIError carries the resolver cache headers.
  // -------------------------------------------------------------------------
  {
    const email = uniqueEmail("due-refresh");
    const password = "Due-Refresh-Pass-1";
    const signup = await signUp(s, s.a, email, password);
    let cookie = cookieHeaderFrom(signup.cookies);
    const p = physicalFor(s.profile);
    const token = cookieNamed(cookie, "session_token").split("=")[1]!.split(".")[0]!;
    const dueAt = () => new Date(Date.now() + 86_400_000).toISOString();
    const sessionExpiry = async (): Promise<number> => {
      const row = await s.db.query<{ expiresAt: string }>(
        `SELECT ${qi(p.session.expiresAt)}::text AS "expiresAt"
           FROM ${qt(p.schema, p.session.table)}
          WHERE ${qi(p.session.token)} = $1`,
        [token],
      );
      return new Date(row.rows[0]!.expiresAt).getTime();
    };
    await s.db.query(
      `UPDATE ${qt(p.schema, p.session.table)}
          SET ${qi(p.session.expiresAt)} = $2
        WHERE ${qi(p.session.token)} = $1`,
      [token, dueAt()],
    );
    const verify = await jsonPost(
      s.a,
      origin,
      "/verify-password",
      { password },
      { cookie },
    );
    expect(verify.status, verify.text).toBe(200);
    expect(cookieNames(verify.cookies).some((name) => name.includes("session_token"))).toBe(true);
    expect(cookieNames(verify.cookies).some((name) => name.includes("session_data"))).toBe(true);
    expect(await sessionExpiry()).toBeGreaterThan(Date.now() + 6 * 86_400_000);
    cookie = mergeCookieHeader(cookie, verify.cookies);

    await s.db.query(
      `UPDATE ${qt(p.schema, p.session.table)}
          SET ${qi(p.session.expiresAt)} = $2
        WHERE ${qi(p.session.token)} = $1`,
      [token, dueAt()],
    );
    const changed = await jsonPost(
      s.a,
      origin,
      "/change-password",
      { newPassword: "Due-Refresh-Pass-2", currentPassword: password },
      { cookie },
    );
    expect(changed.status, changed.text).toBe(200);
    expect(cookieNames(changed.cookies).some((name) => name.includes("session_token"))).toBe(true);
    expect(cookieNames(changed.cookies).some((name) => name.includes("session_data"))).toBe(true);
    expect(await sessionExpiry()).toBeGreaterThan(Date.now() + 6 * 86_400_000);

    // Trigger returning NULL skips the replacement session insert: Blood and
    // pinned both surface 500 FAILED_TO_GET_SESSION with middleware cache
    // headers and roll back the password/session changes.
    const emailFail = uniqueEmail("failed-session");
    const oldPass = "Failed-Session-Old-1";
    const newPass = "Failed-Session-New-2";
    const failSignup = await signUp(s, s.a, emailFail, oldPass);
    const failCookie = cookieHeaderFrom(failSignup.cookies);
    const failToken = cookieNamed(failCookie, "session_token").split("=")[1]!.split(".")[0]!;
    const fn = `cred_null_session_${randomBytes(5).toString("hex")}`;
    const trg = `${fn}_trg`;
    await s.db.query(
      `CREATE OR REPLACE FUNCTION ${qi(fn)}() RETURNS trigger LANGUAGE plpgsql AS $$
       BEGIN
         RETURN NULL;
       END
       $$`,
    );
    await s.db.query(
      `CREATE TRIGGER ${qi(trg)} BEFORE INSERT ON ${qt(p.schema, p.session.table)}
       FOR EACH ROW EXECUTE FUNCTION ${qi(fn)}()`,
    );
    try {
      const failed = await jsonPost(
        s.a,
        origin,
        "/change-password",
        { newPassword: newPass, currentPassword: oldPass, revokeOtherSessions: true },
        { cookie: failCookie },
      );
      expect(failed.status).toBe(500);
      expect(failed.body).toEqual({
        message: "Failed to get session",
        code: "FAILED_TO_GET_SESSION",
      });
      expect(cookieNames(failed.cookies).some((name) => name.includes("session_data"))).toBe(true);
      const oldVerify = await jsonPost(
        s.a,
        origin,
        "/verify-password",
        { password: oldPass },
        { cookie: failCookie },
      );
      expect(oldVerify.status).toBe(200);
      const still = await s.db.query<{ n: number }>(
        `SELECT COUNT(*)::int AS n FROM ${qt(p.schema, p.session.table)}
          WHERE ${qi(p.session.token)} = $1`,
        [failToken],
      );
      expect(still.rows[0]!.n).toBe(1);
    } finally {
      await s.db.query(`DROP TRIGGER IF EXISTS ${qi(trg)} ON ${qt(p.schema, p.session.table)}`);
      await s.db.query(`DROP FUNCTION IF EXISTS public.${qi(fn)}()`);
    }
  }

  // -------------------------------------------------------------------------
  // setPassword route middleware headers (server-only probe exposes the raw
  // Reply): due sessions refresh session_token/session_data and DB expiry;
  // non-due sessions emit only the cache header.
  // -------------------------------------------------------------------------
  {
    const bloodSide =
      s.pairing.a === "blood" ? s.a : s.pairing.b === "blood" ? s.b : null;
    if (bloodSide) {
      const p = physicalFor(s.profile);
      const dueAt = () => new Date(Date.now() + 86_400_000).toISOString();
      const expiry = async (token: string): Promise<number> => {
        const row = await s.db.query<{ expiresAt: string }>(
          `SELECT ${qi(p.session.expiresAt)}::text AS "expiresAt"
             FROM ${qt(p.schema, p.session.table)}
            WHERE ${qi(p.session.token)} = $1`,
          [token],
        );
        return new Date(row.rows[0]!.expiresAt).getTime();
      };

      const dueEmail = uniqueEmail("set-password-due");
      const dueSignup = await signUp(s, bloodSide, dueEmail, "Set-Due-Pass-1");
      await deleteCredentialAccount(s, s.profile, dueSignup.userId);
      const dueCookie = cookieHeaderFrom(dueSignup.cookies);
      const dueToken = cookieNamed(dueCookie, "session_token")
        .split("=")[1]!
        .split(".")[0]!;
      await s.db.query(
        `UPDATE ${qt(p.schema, p.session.table)}
            SET ${qi(p.session.expiresAt)} = $2
          WHERE ${qi(p.session.token)} = $1`,
        [dueToken, dueAt()],
      );
      const dueReply = (await bloodSide.direct("setPassword.cookieReply", {
        cookie: dueCookie,
        newPassword: "Set-Due-Pass-2",
      })) as { status: number; headers: Array<[string, string]> };
      expect(dueReply.status).toBe(200);
      const dueCookies = dueReply.headers
        .filter(([name]) => name === "set-cookie")
        .map(([, value]) => value);
      expect(
        dueCookies.some((value) => value.startsWith("better-auth.session_token=")),
      ).toBe(true);
      expect(
        dueCookies.some((value) => value.startsWith("better-auth.session_data=")),
      ).toBe(true);
      expect(await expiry(dueToken)).toBeGreaterThan(Date.now() + 6 * 86_400_000);

      const freshEmail = uniqueEmail("set-password-fresh");
      const freshSignup = await signUp(s, bloodSide, freshEmail, "Set-Fresh-Pass-1");
      await deleteCredentialAccount(s, s.profile, freshSignup.userId);
      const freshCookie = cookieHeaderFrom(freshSignup.cookies);
      const freshReply = (await bloodSide.direct("setPassword.cookieReply", {
        cookie: freshCookie,
        newPassword: "Set-Fresh-Pass-2",
      })) as { status: number; headers: Array<[string, string]> };
      expect(freshReply.status).toBe(200);
      const freshCookies = freshReply.headers
        .filter(([name]) => name === "set-cookie")
        .map(([, value]) => value);
      expect(
        freshCookies.some((value) => value.startsWith("better-auth.session_data=")),
      ).toBe(true);
      expect(
        freshCookies.some((value) => value.startsWith("better-auth.session_token=")),
      ).toBe(false);
    }
  }
    });
  }, { timeout: 600_000 });
});
