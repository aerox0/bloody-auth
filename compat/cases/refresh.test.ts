import type { Pool } from "pg";
import { afterAll, expect, it } from "bun:test";
import { renderBloodHostConfig } from "../harness/blood.js";
import { closeDatabaseFixture } from "../harness/database.js";
import { runPair, scenario, type Side } from "../harness/pair.js";
import type { Profile } from "../harness/profile.js";
import { refreshProfile } from "../profiles/refresh.js";

afterAll(async () => {
  await closeDatabaseFixture();
});

const SESSION_EXPIRES_IN = 3600;
const SESSION_UPDATE_AGE = 300;
const DUE_SECONDS = SESSION_EXPIRES_IN - SESSION_UPDATE_AGE - 1;

const PUBLIC_USER_KEYS = [
  "name",
  "email",
  "emailVerified",
  "image",
  "createdAt",
  "updatedAt",
  "id",
];

const SESSION_KEYS = [
  "expiresAt",
  "token",
  "createdAt",
  "updatedAt",
  "ipAddress",
  "userAgent",
  "userId",
  "id",
];

const ISO_MILLIS = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;

type Sent = {
  status: number;
  body: Record<string, unknown> | string | null;
  cookies: string[];
  cacheControl: string | null;
  pragma: string | null;
  contentType: string | null;
};

async function send(
  side: Side,
  path: string,
  init: RequestInit,
): Promise<Sent> {
  const response = await side.request(path, init);
  const text = await response.text();
  let body: Sent["body"] = null;
  if (text.length > 0) {
    try {
      body = JSON.parse(text) as Sent["body"];
    } catch {
      body = text;
    }
  }
  return {
    status: response.status,
    body,
    cookies: response.headers.getSetCookie(),
    cacheControl: response.headers.get("cache-control"),
    pragma: response.headers.get("pragma"),
    contentType: response.headers.get("content-type"),
  };
}

function jsonPost(
  origin: string,
  side: Side,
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

function cookieParts(cookie: string): {
  name: string;
  hasValue: boolean;
  attributes: string[];
  pair: string;
} {
  const parts = cookie.split(";").map((part) => part.trim());
  const first = parts[0] ?? "";
  const equals = first.indexOf("=");
  return {
    name: equals >= 0 ? first.slice(0, equals) : first,
    hasValue: equals >= 0 && first.slice(equals + 1).length > 0,
    attributes: parts.slice(1).map((part) => part.toLowerCase()),
    pair: first,
  };
}

function findCookie(cookies: string[], name: string): string {
  const found = cookies.find((cookie) => cookieParts(cookie).name === name);
  if (!found) {
    throw new Error(`Missing expected cookie ${name}`);
  }
  return found;
}

function expectExpiredSessionCookies(cookies: string[]): void {
  const parsed = cookies.map(cookieParts);
  expect(parsed.map((cookie) => cookie.name)).toEqual([
    "better-auth.session_token",
    "better-auth.session_data",
    "better-auth.dont_remember",
  ]);
  for (const cookie of parsed) {
    expect(cookie.hasValue).toBe(false);
    expect(cookie.attributes).toContain("max-age=0");
  }
}

function objectBody(sent: Sent): Record<string, unknown> {
  expect(typeof sent.body).toBe("object");
  expect(sent.body).not.toBeNull();
  return sent.body as Record<string, unknown>;
}

function expectCacheHeaders(sent: Sent): void {
  expect(sent.cacheControl).toBe("no-store");
  expect(sent.pragma).toBe("no-cache");
}

function expectPublicUser(
  user: Record<string, unknown>,
  expected: { id: string; email: string; name: string },
): void {
  expect(Object.keys(user)).toEqual(PUBLIC_USER_KEYS);
  expect(user.id).toBe(expected.id);
  expect(user.email).toBe(expected.email);
  expect(user.name).toBe(expected.name);
  expect(user.emailVerified).toBe(false);
  expect(user.image).toBeNull();
  expect(String(user.createdAt)).toMatch(ISO_MILLIS);
  expect(String(user.updatedAt)).toMatch(ISO_MILLIS);
}

function expectSessionShape(session: Record<string, unknown>): void {
  expect(Object.keys(session)).toEqual(SESSION_KEYS);
  expect(typeof session.id).toBe("string");
  expect(typeof session.token).toBe("string");
  expect(typeof session.userId).toBe("string");
  expect(String(session.expiresAt)).toMatch(ISO_MILLIS);
  expect(String(session.createdAt)).toMatch(ISO_MILLIS);
  expect(String(session.updatedAt)).toMatch(ISO_MILLIS);
  expect(session.ipAddress === null || typeof session.ipAddress === "string").toBe(
    true,
  );
  expect(session.userAgent === null || typeof session.userAgent === "string").toBe(
    true,
  );
}

async function setSessionDue(db: Pool, token: string): Promise<void> {
  await db.query(
    `UPDATE "session"
        SET "expiresAt" = now() + ($2 * interval '1 second')
      WHERE "token" = $1`,
    [token, DUE_SECONDS],
  );
}

async function setSessionExpired(db: Pool, token: string): Promise<void> {
  await db.query(
    `UPDATE "session"
        SET "expiresAt" = now() - interval '10 seconds'
      WHERE "token" = $1`,
    [token],
  );
}

async function sessionRow(
  db: Pool,
  token: string,
): Promise<{ expiresAt: number; updatedAt: number } | null> {
  const result = await db.query<{ expires_at: Date | string; updated_at: Date | string }>(
    `SELECT "expiresAt" AS expires_at, "updatedAt" AS updated_at
       FROM "session"
      WHERE "token" = $1
      LIMIT 1`,
    [token],
  );
  const row = result.rows[0];
  if (!row) return null;
  return {
    expiresAt: new Date(row.expires_at).getTime(),
    updatedAt: new Date(row.updated_at).getTime(),
  };
}

async function sessionCount(db: Pool, token: string): Promise<number> {
  const result = await db.query<{ count: number }>(
    `SELECT COUNT(*)::int AS count FROM "session" WHERE "token" = $1`,
    [token],
  );
  return result.rows[0]?.count ?? 0;
}

scenario("refresh without resurrection", async (s) => {
  const email = "refresh@example.test";
  const password = "RefreshPass1";
  const name = "Refresh User";

  const registered = await jsonPost(s.profile.origin, s.a, "/sign-up/email", {
    name,
    email,
    password,
  });
  expect(registered.status).toBe(200);
  expect(registered.cookies).toEqual([]);
  const registeredBody = registered.body as {
    token: unknown;
    user: { id: unknown };
  };
  expect(registeredBody.token).toBeNull();
  expect(typeof registeredBody.user.id).toBe("string");
  const userId = String(registeredBody.user.id);

  const login = await jsonPost(s.profile.origin, s.a, "/sign-in/email", {
    email,
    password,
  });
  expect(login.status).toBe(200);
  expect(login.cookies).toHaveLength(1);
  const loginBody = login.body as {
    token: string;
    user: { id: string };
  };
  expect(loginBody.user.id).toBe(userId);
  const loginToken = loginBody.token;
  const originalSessionCookie = findCookie(
    login.cookies,
    "better-auth.session_token",
  );
  const originalCookiePair = cookieParts(originalSessionCookie).pair;
  expect(cookieParts(originalSessionCookie).hasValue).toBe(true);
  expect(cookieParts(originalSessionCookie).attributes).toContain("path=/");
  expect(cookieParts(originalSessionCookie).attributes).toContain("httponly");
  expect(cookieParts(originalSessionCookie).attributes).toContain("samesite=lax");

  const anonymous = await send(s.a, "/get-session", {
    method: "GET",
    credentials: "omit",
  });
  expect(anonymous.status).toBe(200);
  expect(anonymous.body).toBeNull();
  expect(anonymous.cookies).toEqual([]);
  expect(anonymous.contentType).toBe("application/json");
  expectCacheHeaders(anonymous);

  const invalidCookie = await send(s.a, "/get-session", {
    method: "GET",
    credentials: "omit",
    headers: { cookie: "better-auth.session_token=invalid.signature" },
  });
  expect(invalidCookie.status).toBe(200);
  expect(invalidCookie.body).toBeNull();
  expect(invalidCookie.cookies).toEqual([]);
  expectCacheHeaders(invalidCookie);

  const defaultPost = await jsonPost(
    s.profile.origin,
    s.b,
    "/get-session",
    {},
  );
  expect(defaultPost.status).toBe(405);
  expect(defaultPost.body).toEqual({
    message:
      "POST method requires deferSessionRefresh to be enabled in session config",
    code: "METHOD_NOT_ALLOWED_DEFER_SESSION_REQUIRED",
  });
  expect(defaultPost.cookies).toEqual([]);
  expect(defaultPost.contentType).toBe("application/json");
  expectCacheHeaders(defaultPost);

  // disableBody: true ignores non-JSON/malformed POST bodies.
  for (const [contentType, body] of [
    ["text/plain", "not-json"],
    ["application/json", "{bad"],
  ] as const) {
    const ignoredBody = await send(s.b, "/get-session", {
      method: "POST",
      credentials: "omit",
      headers: {
        "content-type": contentType,
        origin: s.profile.origin,
      },
      body,
    });
    expect(ignoredBody.status).toBe(405);
    expect(ignoredBody.body).toEqual(defaultPost.body);
    expect(ignoredBody.cookies).toEqual([]);
    expectCacheHeaders(ignoredBody);
  }

  await setSessionDue(s.db, loginToken);
  const due = await sessionRow(s.db, loginToken);
  expect(due).not.toBeNull();
  const dueExpiry = due!.expiresAt;
  const dueUpdatedAt = due!.updatedAt;
  const threshold =
    dueExpiry - SESSION_EXPIRES_IN * 1000 + SESSION_UPDATE_AGE * 1000;
  expect(threshold).toBeLessThanOrEqual(Date.now());
  expect(dueExpiry).toBeGreaterThan(Date.now());

  const refreshed = await send(s.b, "/get-session", { method: "GET" });
  expect(refreshed.status).toBe(200);
  expect(refreshed.contentType).toBe("application/json");
  expectCacheHeaders(refreshed);
  const refreshedBody = objectBody(refreshed);
  expect(Object.keys(refreshedBody)).toEqual(["session", "user"]);
  const refreshedSession = refreshedBody.session as Record<string, unknown>;
  const refreshedUser = refreshedBody.user as Record<string, unknown>;
  expectSessionShape(refreshedSession);
  expectPublicUser(refreshedUser, { id: userId, email, name });
  expect(refreshedSession.token === loginToken).toBe(true);
  expect(refreshedSession.userId).toBe(userId);
  const refreshedExpiry = new Date(String(refreshedSession.expiresAt)).getTime();
  expect(refreshedExpiry).toBeGreaterThan(dueExpiry);
  expect(refreshed.cookies).toHaveLength(1);
  const refreshedCookie = cookieParts(refreshed.cookies[0]!);
  expect(refreshedCookie.name).toBe("better-auth.session_token");
  expect(refreshedCookie.hasValue).toBe(true);
  expect(refreshedCookie.attributes).toContain(
    `max-age=${SESSION_EXPIRES_IN}`,
  );
  expect(refreshedCookie.attributes).toContain("path=/");
  expect(refreshedCookie.attributes).toContain("httponly");
  expect(refreshedCookie.attributes).toContain("samesite=lax");
  expect(cookieParts(originalSessionCookie).attributes).toContain(
    `max-age=${SESSION_EXPIRES_IN}`,
  );

  const afterRefresh = await sessionRow(s.db, loginToken);
  expect(afterRefresh).not.toBeNull();
  expect(afterRefresh!.expiresAt).toBeGreaterThan(dueExpiry);
  expect(afterRefresh!.updatedAt).toBeGreaterThanOrEqual(dueUpdatedAt);
  expect(
    Math.abs(afterRefresh!.expiresAt - refreshedExpiry),
  ).toBeLessThanOrEqual(2);
  expect(await sessionCount(s.db, loginToken)).toBe(1);

  const deleted = await s.db.query(
    `DELETE FROM "session" WHERE "token" = $1`,
    [loginToken],
  );
  expect(deleted.rowCount).toBe(1);
  expect(await sessionCount(s.db, loginToken)).toBe(0);

  const replay = await send(s.a, "/get-session", {
    method: "GET",
    credentials: "omit",
    headers: { cookie: originalCookiePair },
  });
  expect(replay.status).toBe(200);
  expect(replay.body).toBeNull();
  expect(replay.contentType).toBe("application/json");
  expectCacheHeaders(replay);
  expectExpiredSessionCookies(replay.cookies);
  expect(await sessionCount(s.db, loginToken)).toBe(0);

  // Expired rows are deleted on a normal GET and expire the session cookies.
  const loginExpired = await jsonPost(
    s.profile.origin,
    s.a,
    "/sign-in/email",
    { email, password },
  );
  expect(loginExpired.status).toBe(200);
  expect(loginExpired.cookies).toHaveLength(1);
  const expiredToken = (loginExpired.body as { token: string }).token;
  await setSessionExpired(s.db, expiredToken);
  const expiredRead = await send(s.b, "/get-session", { method: "GET" });
  expect(expiredRead.status).toBe(200);
  expect(expiredRead.body).toBeNull();
  expectCacheHeaders(expiredRead);
  expectExpiredSessionCookies(expiredRead.cookies);
  expect(await sessionCount(s.db, expiredToken)).toBe(0);

  // disableRefresh skips the write and issues no session cookie.
  const loginDisabled = await jsonPost(
    s.profile.origin,
    s.a,
    "/sign-in/email",
    { email, password },
  );
  expect(loginDisabled.status).toBe(200);
  const disabledToken = (loginDisabled.body as { token: string }).token;
  await setSessionDue(s.db, disabledToken);
  const disabledBefore = await sessionRow(s.db, disabledToken);
  const disabledRead = await send(
    s.b,
    "/get-session?disableRefresh=true",
    { method: "GET" },
  );
  expect(disabledRead.status).toBe(200);
  expectCacheHeaders(disabledRead);
  expect(disabledRead.cookies).toEqual([]);
  const disabledBody = objectBody(disabledRead);
  expect(Object.keys(disabledBody)).toEqual(["session", "user"]);
  expectSessionShape(disabledBody.session as Record<string, unknown>);
  expectPublicUser(disabledBody.user as Record<string, unknown>, {
    id: userId,
    email,
    name,
  });
  const disabledAfter = await sessionRow(s.db, disabledToken);
  expect(disabledAfter).not.toBeNull();
  expect(disabledAfter!.expiresAt).toBe(disabledBefore!.expiresAt);
  expect(disabledAfter!.updatedAt).toBe(disabledBefore!.updatedAt);

  // A nonpersistent (dont_remember) session is not refreshed.
  const loginNonPersistent = await jsonPost(
    s.profile.origin,
    s.a,
    "/sign-in/email",
    { email, password, rememberMe: false },
  );
  expect(loginNonPersistent.status).toBe(200);
  expect(loginNonPersistent.cookies).toHaveLength(2);
  const nonPersistentToken = (loginNonPersistent.body as { token: string })
    .token;
  const nonPersistentSession = cookieParts(
    findCookie(loginNonPersistent.cookies, "better-auth.session_token"),
  );
  expect(nonPersistentSession.attributes).not.toContain("max-age");
  const nonPersistentMarker = cookieParts(
    findCookie(loginNonPersistent.cookies, "better-auth.dont_remember"),
  );
  expect(nonPersistentMarker.hasValue).toBe(true);
  await setSessionDue(s.db, nonPersistentToken);
  const nonPersistentBefore = await sessionRow(s.db, nonPersistentToken);
  const nonPersistentRead = await send(s.b, "/get-session", {
    method: "GET",
    credentials: "omit",
    headers: {
      cookie: `${nonPersistentSession.pair}; ${nonPersistentMarker.pair}`,
    },
  });
  expect(nonPersistentRead.status).toBe(200);
  expectCacheHeaders(nonPersistentRead);
  expect(nonPersistentRead.cookies).toEqual([]);
  const nonPersistentBody = objectBody(nonPersistentRead);
  expect(Object.keys(nonPersistentBody)).toEqual(["session", "user"]);
  expectSessionShape(nonPersistentBody.session as Record<string, unknown>);
  const nonPersistentAfter = await sessionRow(s.db, nonPersistentToken);
  expect(nonPersistentAfter).not.toBeNull();
  expect(nonPersistentAfter!.expiresAt).toBe(nonPersistentBefore!.expiresAt);
  expect(nonPersistentAfter!.updatedAt).toBe(nonPersistentBefore!.updatedAt);
});

it(
  "defers refresh to POST when configured",
  async () => {
    const deferredProfile: Profile = {
      ...refreshProfile,
      id: "refresh-deferred",
      options: {
        ...refreshProfile.options,
        session: {
          ...(refreshProfile.options.session as Record<string, unknown>),
          deferSessionRefresh: true,
        },
      },
    };
    await runPair(deferredProfile, async (s) => {
      const email = "deferred-refresh@example.test";
      const password = "RefreshPass1";
      const name = "Deferred User";
      const registered = await jsonPost(s.profile.origin, s.a, "/sign-up/email", {
        name,
        email,
        password,
      });
      expect(registered.status).toBe(200);
      expect(registered.cookies).toEqual([]);
      const userId = String(
        (registered.body as { user: { id: unknown } }).user.id,
      );

      const login = await jsonPost(s.profile.origin, s.a, "/sign-in/email", {
        email,
        password,
      });
      expect(login.status).toBe(200);
      expect(login.cookies).toHaveLength(1);
      const loginToken = (login.body as { token: string }).token;
      expect((login.body as { user: { id: string } }).user.id).toBe(userId);
      const originalCookiePair = cookieParts(
        findCookie(login.cookies, "better-auth.session_token"),
      ).pair;

      await setSessionDue(s.db, loginToken);
      const due = await sessionRow(s.db, loginToken);
      expect(due).not.toBeNull();
      const dueExpiry = due!.expiresAt;
      const dueUpdatedAt = due!.updatedAt;
      const threshold =
        dueExpiry - SESSION_EXPIRES_IN * 1000 + SESSION_UPDATE_AGE * 1000;
      expect(threshold).toBeLessThanOrEqual(Date.now());
      expect(dueExpiry).toBeGreaterThan(Date.now());

      const deferredGet = await send(s.b, "/get-session", { method: "GET" });
      expect(deferredGet.status).toBe(200);
      expectCacheHeaders(deferredGet);
      expect(deferredGet.cookies).toEqual([]);
      const deferredGetBody = objectBody(deferredGet);
      expect(Object.keys(deferredGetBody)).toEqual([
        "session",
        "user",
        "needsRefresh",
      ]);
      expect(deferredGetBody.needsRefresh).toBe(true);
      expectSessionShape(deferredGetBody.session as Record<string, unknown>);
      expectPublicUser(deferredGetBody.user as Record<string, unknown>, {
        id: userId,
        email,
        name,
      });
      const afterGet = await sessionRow(s.db, loginToken);
      expect(afterGet).not.toBeNull();
      expect(afterGet!.expiresAt).toBe(dueExpiry);
      expect(afterGet!.updatedAt).toBe(dueUpdatedAt);

      const deferredPost = await jsonPost(
        s.profile.origin,
        s.b,
        "/get-session",
        {},
      );
      expect(deferredPost.status).toBe(200);
      expectCacheHeaders(deferredPost);
      const deferredPostBody = objectBody(deferredPost);
      expect(Object.keys(deferredPostBody)).toEqual(["session", "user"]);
      expectSessionShape(deferredPostBody.session as Record<string, unknown>);
      expectPublicUser(deferredPostBody.user as Record<string, unknown>, {
        id: userId,
        email,
        name,
      });
      expect(deferredPost.cookies).toHaveLength(1);
      const refreshedCookie = cookieParts(deferredPost.cookies[0]!);
      expect(refreshedCookie.name).toBe("better-auth.session_token");
      expect(refreshedCookie.hasValue).toBe(true);
      expect(refreshedCookie.attributes).toContain(
        `max-age=${SESSION_EXPIRES_IN}`,
      );
      const afterPost = await sessionRow(s.db, loginToken);
      expect(afterPost).not.toBeNull();
      expect(afterPost!.expiresAt).toBeGreaterThan(dueExpiry);
      const refreshedExpiry = new Date(
        String((deferredPostBody.session as Record<string, unknown>).expiresAt),
      ).getTime();
      expect(refreshedExpiry).toBeGreaterThan(dueExpiry);

      const notDuePost = await jsonPost(
        s.profile.origin,
        s.b,
        "/get-session",
        {},
      );
      expect(notDuePost.status).toBe(200);
      expect(notDuePost.cookies).toEqual([]);
      expect(Object.keys(objectBody(notDuePost))).toEqual(["session", "user"]);
      const afterNotDue = await sessionRow(s.db, loginToken);
      expect(afterNotDue).not.toBeNull();
      expect(afterNotDue!.expiresAt).toBe(afterPost!.expiresAt);

      const anonymousOmit = await send(s.b, "/get-session", {
        method: "POST",
        credentials: "omit",
        headers: {
          "content-type": "application/json",
          origin: s.profile.origin,
        },
        body: "{}",
      });
      expect(anonymousOmit.status).toBe(200);
      expect(anonymousOmit.body).toBeNull();
      expect(anonymousOmit.cookies).toEqual([]);
      expectCacheHeaders(anonymousOmit);

      // Deferred GET reports expiry without deleting the row; POST deletes it.
      await setSessionExpired(s.db, loginToken);
      const expiredGet = await send(s.b, "/get-session", { method: "GET" });
      expect(expiredGet.status).toBe(200);
      expect(expiredGet.body).toBeNull();
      expectExpiredSessionCookies(expiredGet.cookies);
      expect(await sessionCount(s.db, loginToken)).toBe(1);
      const expiredPost = await send(s.b, "/get-session", {
        method: "POST",
        credentials: "omit",
        headers: {
          "content-type": "application/json",
          origin: s.profile.origin,
          cookie: originalCookiePair,
        },
        body: "{}",
      });
      expect(expiredPost.status).toBe(200);
      expect(expiredPost.body).toBeNull();
      expectExpiredSessionCookies(expiredPost.cookies);
      expect(await sessionCount(s.db, loginToken)).toBe(0);
    });
  },
  { timeout: 240_000 },
);

it("maps matched refresh profile options into Blood host TOML", () => {
  const toml = renderBloodHostConfig(refreshProfile);
  expect(toml).toContain("session_expires_in = 3600");
  expect(toml).toContain("session_update_age = 300");
  expect(toml).toContain("session_fresh_age = 60");
  expect(toml).toContain("session_defer_refresh = false");
  expect(toml).toContain("session_disable_refresh = false");
  expect(toml).toContain("email_and_password = true");
  expect(toml).toContain("auto_sign_in = false");
  expect(toml).toContain("session_cache = false");
  expect(toml).toContain("disable_origin_check = false");
  expect(toml).toContain("disable_csrf_check = false");
  expect(toml).toContain("rate_limit_enabled = false");
  expect(toml).toContain('trusted_origins = ["https://trusted.example.test"]');
});
