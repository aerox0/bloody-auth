import type { Pool } from "pg";
import { afterAll, expect, it } from "bun:test";
import {
  openVanillaContext,
  routeBrowser,
  snapshotCookies,
  vanillaGetSession,
  vanillaSignIn,
  vanillaSignOut,
  vanillaSignUp,
} from "../browser/vanilla.js";
import { renderBloodHostConfig } from "../harness/blood.js";
import { closeDatabaseFixture } from "../harness/database.js";
import { scenario } from "../harness/pair.js";
import { switchProfile } from "../profiles/switch.js";

afterAll(async () => {
  await closeDatabaseFixture();
});

const SESSION_EXPIRES_IN = 3600;
const SESSION_UPDATE_AGE = 300;
const DUE_SECONDS = SESSION_EXPIRES_IN - SESSION_UPDATE_AGE - 1;

type Sent = {
  status: number;
  body: Record<string, unknown> | string | null;
  cookies: string[];
  cacheControl: string | null;
  pragma: string | null;
  contentType: string | null;
  location: string | null;
};

async function send(
  side: { request(path: string, init: RequestInit): Promise<Response> },
  path: string,
  init: RequestInit,
): Promise<Sent> {
  const response = await side.request(path, {
    credentials: "omit",
    ...init,
  });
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
    location: response.headers.get("location"),
  };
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
    expect(cookie.attributes).toContain("path=/");
    expect(cookie.attributes).toContain("httponly");
    expect(cookie.attributes).toContain("samesite=lax");
  }
}

function expectLogoutSuccess(sent: Sent): void {
  expect(sent.status).toBe(200);
  expect(sent.contentType).toBe("application/json");
  const body =
    typeof sent.body === "object" && sent.body !== null
      ? (sent.body as Record<string, unknown>)
      : null;
  expect(body?.success).toBe(true);
  expect(Object.keys(body ?? {}).sort()).toEqual(["success"]);
  expect(sent.cacheControl).toBeNull();
  expect(sent.pragma).toBeNull();
  expect(sent.location).toBeNull();
  expectExpiredSessionCookies(sent.cookies);
}

function delay(ms: number): Promise<void> {
  return new Promise((resolveDelay) => {
    setTimeout(resolveDelay, ms);
  });
}

async function setSessionDue(db: Pool, token: string): Promise<void> {
  await db.query(
    `UPDATE "session"
        SET "expiresAt" = now() + ($2 * interval '1 second')
      WHERE "token" = $1`,
    [token, DUE_SECONDS],
  );
}

async function sessionRow(
  db: Pool,
  token: string,
): Promise<{ expiresAt: number; updatedAt: number } | null> {
  const result = await db.query<{
    expires_at: Date | string;
    updated_at: Date | string;
  }>(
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

async function sessionCountForUser(db: Pool, userId: string): Promise<number> {
  const result = await db.query<{ count: number }>(
    `SELECT COUNT(*)::int AS count FROM "session" WHERE "userId" = $1`,
    [userId],
  );
  return result.rows[0]?.count ?? 0;
}

scenario("switch back after logout", async (s) => {
  const fixture = s.profile.fixture();
  const unicodePassword = "Ａbc\u030112345";
  const name = "Switch User";
  const email = fixture.user.email;

  await routeBrowser(s, s.a);
  const beforeSignUp = s.requests.length;
  const registeredResult = await vanillaSignUp(s.page, s.profile, {
    name,
    email,
    password: unicodePassword,
  });
  expect(registeredResult.error).toBeNull();
  expect(registeredResult.data).not.toBeNull();
  const registered = registeredResult.data!;
  expect(registered.user.email).toBe(email);
  expect(registered.user.name).toBe(name);
  expect(typeof registered.user.id).toBe("string");
  expect(s.requests.slice(beforeSignUp)).toEqual([
    expect.objectContaining({
      side: "a",
      method: "POST",
      path: "/api/auth/sign-up/email",
    }),
  ]);

  const signUpCookies = await s.page.context().cookies(s.profile.origin);
  expect(
    signUpCookies.some(
      (cookie) =>
        cookie.name === "better-auth.session_token" && cookie.value.length > 0,
    ),
  ).toBe(true);
  expect(await sessionCountForUser(s.db, registered.user.id)).toBe(1);

  const firstLogout = await vanillaSignOut(s.page, s.profile);
  expect(firstLogout.error).toBeNull();
  expect(firstLogout.data?.success).toBe(true);
  expect(await sessionCountForUser(s.db, registered.user.id)).toBe(0);
  const afterFirstLogout = await s.page.context().cookies(s.profile.origin);
  expect(
    afterFirstLogout.some(
      (cookie) => cookie.name === "better-auth.session_token",
    ),
  ).toBe(false);

  const signIn = await vanillaSignIn(s.page, s.profile, {
    email,
    password: unicodePassword,
  });
  expect(signIn.error).toBeNull();
  expect(signIn.data).not.toBeNull();
  const signedIn = signIn.data!;
  expect(signedIn.user.id).toBe(registered.user.id);
  expect(signedIn.user.email).toBe(email);
  expect(typeof signedIn.token).toBe("string");
  expect(signedIn.token.length).toBeGreaterThan(0);
  const token = signedIn.token;
  expect(await sessionCount(s.db, token)).toBe(1);

  const signInCookies = await s.page.context().cookies(s.profile.origin);
  const sessionCookie = signInCookies.find(
    (cookie) => cookie.name === "better-auth.session_token",
  );
  expect(sessionCookie).toBeDefined();
  expect(sessionCookie!.value.length).toBeGreaterThan(0);
  expect(sessionCookie!.httpOnly).toBe(true);
  expect(sessionCookie!.sameSite.toLowerCase()).toBe("lax");

  const snapshot = await snapshotCookies(s.page, s.profile.origin);
  expect(
    snapshot.some(
      (cookie) =>
        cookie.name === "better-auth.session_token" && cookie.value.length > 0,
    ),
  ).toBe(true);

  await setSessionDue(s.db, token);
  const due = await sessionRow(s.db, token);
  expect(due).not.toBeNull();
  const dueExpiry = due!.expiresAt;
  const dueUpdatedAt = due!.updatedAt;

  await routeBrowser(s, s.b);
  const beforeRefresh = s.requests.length;
  const refresh = await vanillaGetSession(s.page, s.profile);
  expect(refresh.error).toBeNull();
  expect(refresh.data).not.toBeNull();
  const afterRefresh = refresh.data!;
  expect(afterRefresh.user.id).toBe(registered.user.id);
  expect(afterRefresh.session.token === token).toBe(true);
  expect(
    Number.isFinite(new Date(afterRefresh.session.expiresAt).getTime()),
  ).toBe(true);
  expect(s.requests.slice(beforeRefresh)).toEqual([
    expect.objectContaining({
      side: "b",
      method: "GET",
      path: "/api/auth/get-session",
    }),
  ]);
  const refreshedRow = await sessionRow(s.db, token);
  expect(refreshedRow).not.toBeNull();
  expect(refreshedRow!.expiresAt).toBeGreaterThan(dueExpiry);
  expect(refreshedRow!.updatedAt).toBeGreaterThanOrEqual(dueUpdatedAt);
  expect(await sessionCount(s.db, token)).toBe(1);

  const beforeLogout = s.requests.length;
  const logout = await vanillaSignOut(s.page, s.profile);
  expect(logout.error).toBeNull();
  expect(logout.data?.success).toBe(true);
  expect(s.requests.slice(beforeLogout)).toEqual([
    expect.objectContaining({
      side: "b",
      method: "POST",
      path: "/api/auth/sign-out",
    }),
  ]);
  const remainingForToken = await sessionCount(s.db, token);
  expect(remainingForToken).toBe(0);
  const afterLogout = await s.page.context().cookies(s.profile.origin);
  expect(
    afterLogout.some((cookie) => cookie.name === "better-auth.session_token"),
  ).toBe(false);

  const replayContext = await openVanillaContext(
    s.page,
    s.profile,
    snapshot,
  );
  try {
    await routeBrowser(s, s.a);
    const beforeReplay = s.requests.length;
    const replay = await vanillaGetSession(replayContext.page, s.profile);
    expect(replay.error).toBeNull();
    expect(replay.data === null).toBe(true);
    expect(s.requests.slice(beforeReplay)).toEqual([
      expect.objectContaining({
        side: "a",
        method: "GET",
        path: "/api/auth/get-session",
      }),
    ]);
    expect(await sessionCount(s.db, token)).toBe(0);
  } finally {
    await replayContext.close();
  }
});

scenario("logout clears only the current session and expires cookies", async (s) => {
  const email = "logout-scope@example.test";
  const password = "LogoutPass1";
  const name = "Logout User";
  const origin = s.profile.origin;

  const registered = await send(s.a, "/sign-up/email", {
    method: "POST",
    headers: { "content-type": "application/json", origin },
    body: JSON.stringify({ name, email, password }),
  });
  expect(registered.status).toBe(200);
  expect(registered.cookies.length).toBe(1);
  const registeredBody = registered.body as {
    token: string;
    user: { id: string };
  };
  const token1 = registeredBody.token;
  const userId = registeredBody.user.id;
  const cookiePair1 = cookieParts(
    findCookie(registered.cookies, "better-auth.session_token"),
  ).pair;
  expect(await sessionCount(s.db, token1)).toBe(1);

  const login = await send(s.b, "/sign-in/email", {
    method: "POST",
    headers: { "content-type": "application/json", origin },
    body: JSON.stringify({ email, password }),
  });
  expect(login.status).toBe(200);
  expect(login.cookies.length).toBe(1);
  const loginBody = login.body as { token: string; user: { id: string } };
  const token2 = loginBody.token;
  expect(token2 === token1).toBe(false);
  expect(loginBody.user.id).toBe(userId);
  const cookiePair2 = cookieParts(
    findCookie(login.cookies, "better-auth.session_token"),
  ).pair;
  expect(await sessionCount(s.db, token2)).toBe(1);

  const loggedOutFirst = await send(s.b, "/sign-out", {
    method: "POST",
    headers: {
      "content-type": "application/json",
      origin,
      cookie: cookiePair1,
    },
    body: "{}",
  });
  expectLogoutSuccess(loggedOutFirst);
  expect(await sessionCount(s.db, token1)).toBe(0);
  expect(await sessionCount(s.db, token2)).toBe(1);

  const repeated = await send(s.a, "/sign-out", {
    method: "POST",
    headers: {
      "content-type": "application/json",
      origin,
      cookie: cookiePair1,
    },
    body: "{}",
  });
  expectLogoutSuccess(repeated);
  expect(await sessionCount(s.db, token1)).toBe(0);
  expect(await sessionCount(s.db, token2)).toBe(1);

  const invalidSignature = await send(s.a, "/sign-out", {
    method: "POST",
    headers: {
      "content-type": "application/json",
      origin,
      cookie: "better-auth.session_token=invalid.signature",
    },
    body: "{}",
  });
  expectLogoutSuccess(invalidSignature);
  expect(await sessionCount(s.db, token2)).toBe(1);

  const noCookie = await send(s.a, "/sign-out", {
    method: "POST",
    headers: { origin },
  });
  expectLogoutSuccess(noCookie);
  expect(await sessionCount(s.db, token2)).toBe(1);

  const loggedOutSecond = await send(s.a, "/sign-out", {
    method: "POST",
    headers: { origin, cookie: cookiePair2 },
  });
  expectLogoutSuccess(loggedOutSecond);
  expect(await sessionCount(s.db, token2)).toBe(0);

  const nonPersistent = await send(s.a, "/sign-in/email", {
    method: "POST",
    headers: { "content-type": "application/json", origin },
    body: JSON.stringify({ email, password, rememberMe: false }),
  });
  expect(nonPersistent.status).toBe(200);
  expect(nonPersistent.cookies.length).toBe(2);
  const nonPersistentToken = (
    nonPersistent.body as { token: string }
  ).token;
  const sessionPair = cookieParts(
    findCookie(nonPersistent.cookies, "better-auth.session_token"),
  ).pair;
  const markerPair = cookieParts(
    findCookie(nonPersistent.cookies, "better-auth.dont_remember"),
  ).pair;
  const loggedOutNonPersistent = await send(s.b, "/sign-out", {
    method: "POST",
    headers: {
      "content-type": "application/json",
      origin,
      cookie: `${sessionPair}; ${markerPair}`,
    },
    body: "{}",
  });
  expectLogoutSuccess(loggedOutNonPersistent);
  expect(await sessionCount(s.db, nonPersistentToken)).toBe(0);
});

scenario("matches sign-out validation and media policy", async (s) => {
  const email = "logout-policy@example.test";
  const password = "PolicyPass1";
  const origin = s.profile.origin;
  const registered = await send(s.a, "/sign-up/email", {
    method: "POST",
    headers: { "content-type": "application/json", origin },
    body: JSON.stringify({ name: "Policy User", email, password }),
  });
  expect(registered.status).toBe(200);
  const registeredBody = registered.body as {
    token: string;
    user: { id: string };
  };
  const token = registeredBody.token;
  const cookiePair = cookieParts(
    findCookie(registered.cookies, "better-auth.session_token"),
  ).pair;

  const expectError = async (
    init: RequestInit,
    status: number,
    body: Record<string, unknown>,
  ): Promise<void> => {
    const sent = await send(s.a, "/sign-out", init);
    expect(sent.status).toBe(status);
    expect(sent.contentType).toBe("application/json");
    const received =
      typeof sent.body === "object" && sent.body !== null
        ? (sent.body as Record<string, unknown>)
        : null;
    expect(received?.message).toBe(body.message);
    expect(received?.code).toBe(body.code);
    expect(sent.cookies.length).toBe(0);
    expect(await sessionCount(s.db, token)).toBe(1);
  };

  const jsonHeaders = {
    "content-type": "application/json",
    origin,
    cookie: cookiePair,
  };
  const anonJsonHeaders = {
    "content-type": "application/json",
    origin,
  };

  const callbackNonString = await send(s.a, "/sign-out", {
    method: "POST",
    headers: jsonHeaders,
    body: JSON.stringify({ callbackURL: 5 }),
  });
  expect(callbackNonString.status).toBe(400);
  expect(callbackNonString.contentType).toBe("application/json");
  const callbackNonStringBody =
    typeof callbackNonString.body === "object" &&
    callbackNonString.body !== null
      ? (callbackNonString.body as Record<string, unknown>)
      : null;
  expect(callbackNonStringBody?.message).toBe(
    "Invalid callbackURL: expected a string",
  );
  expect(callbackNonString.cookies.length).toBe(0);
  expect(await sessionCount(s.db, token)).toBe(1);

  await expectError(
    {
      method: "POST",
      headers: anonJsonHeaders,
      body: JSON.stringify({ disableRedirect: "yes" }),
    },
    400,
    {
      message:
        "[body.disableRedirect] Invalid input: expected boolean, received string",
      code: "VALIDATION_ERROR",
    },
  );
  await expectError(
    {
      method: "POST",
      headers: anonJsonHeaders,
      body: JSON.stringify({ state: null }),
    },
    400,
    {
      message:
        "[body.state] Invalid input: expected string, received null",
      code: "VALIDATION_ERROR",
    },
  );
  await expectError(
    {
      method: "POST",
      headers: anonJsonHeaders,
      body: JSON.stringify([1]),
    },
    400,
    {
      message: "[body] Invalid input: expected object, received array",
      code: "VALIDATION_ERROR",
    },
  );
  await expectError(
    {
      method: "POST",
      headers: anonJsonHeaders,
      body: JSON.stringify(null),
    },
    400,
    {
      message: "[body] Invalid input: expected object, received null",
      code: "VALIDATION_ERROR",
    },
  );
  await expectError(
    {
      method: "POST",
      headers: jsonHeaders,
      body: "{",
    },
    400,
    {
      message: "Invalid JSON in request body",
      code: "BAD_REQUEST",
    },
  );
  await expectError(
    {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        origin,
        cookie: cookiePair,
      },
      body: "callbackURL=%2F",
    },
    415,
    {
      message:
        'Content-Type "application/x-www-form-urlencoded" is not allowed. Allowed types: application/json',
      code: "UNSUPPORTED_MEDIA_TYPE",
    },
  );
  await expectError(
    {
      method: "POST",
      headers: {
        "content-type": "text/plain",
        origin,
        cookie: cookiePair,
      },
      body: "{}",
    },
    415,
    {
      message:
        'Content-Type "text/plain" is not allowed. Allowed types: application/json',
      code: "UNSUPPORTED_MEDIA_TYPE",
    },
  );
  await expectError(
    {
      method: "POST",
      headers: {
        "content-type": "application/json",
        origin: "https://untrusted.example.test",
        cookie: cookiePair,
      },
      body: "{}",
    },
    403,
    { message: "Invalid origin", code: "INVALID_ORIGIN" },
  );
  await expectError(
    {
      method: "POST",
      headers: {
        "content-type": "application/json",
        cookie: cookiePair,
      },
      body: "{}",
    },
    403,
    { message: "Missing or null Origin", code: "MISSING_OR_NULL_ORIGIN" },
  );

  const accepted = await send(s.a, "/sign-out", {
    method: "POST",
    headers: jsonHeaders,
    body: JSON.stringify({
      callbackURL: "/after",
      disableRedirect: true,
      state: "synthetic-state",
      extra: "ignored",
    }),
  });
  expectLogoutSuccess(accepted);
  expect(await sessionCount(s.db, token)).toBe(0);
});

scenario("synchronized logout survives a due refresh", async (s) => {
  const fixture = s.profile.fixture();
  const password = "RacePass1";
  await routeBrowser(s, s.a);
  const registeredResult = await vanillaSignUp(s.page, s.profile, {
    name: "Race User",
    email: fixture.user.email,
    password,
  });
  expect(registeredResult.error).toBeNull();
  expect(registeredResult.data).not.toBeNull();
  const registered = registeredResult.data!;
  expect(typeof registered.token).toBe("string");
  expect(registered.token!.length).toBeGreaterThan(0);
  const token = registered.token!;
  expect(await sessionCount(s.db, token)).toBe(1);

  await setSessionDue(s.db, token);
  const snapshot = await snapshotCookies(s.page, s.profile.origin);
  const sessionCookie = snapshot.find(
    (cookie) => cookie.name === "better-auth.session_token",
  );
  expect(sessionCookie).toBeDefined();
  const cookiePair = `${sessionCookie!.name}=${sessionCookie!.value}`;
  const oldTab = await openVanillaContext(s.page, s.profile, snapshot);
  try {
    const lockClient = await s.db.connect();
    let lockHeld = false;
    let waiting = 0;
    let logoutPromise: Promise<Sent> | null = null;
    let refreshPromise: Promise<Sent> | null = null;
    try {
      await lockClient.query("BEGIN");
      const locked = await lockClient.query(
        'SELECT 1 FROM "session" WHERE "token" = $1 FOR UPDATE',
        [token],
      );
      expect(locked.rowCount).toBe(1);
      lockHeld = true;
      logoutPromise = send(s.a, "/sign-out", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: s.profile.origin,
          cookie: cookiePair,
        },
        body: "{}",
      });
      refreshPromise = send(s.b, "/get-session", {
        method: "GET",
        headers: { cookie: cookiePair },
      });
      const deadline = Date.now() + 10_000;
      while (Date.now() < deadline) {
        const result = await s.db.query<{ waiting: number }>(
          `SELECT COUNT(*)::int AS waiting
             FROM pg_locks
            WHERE NOT granted
              AND pid IN (
                SELECT pid FROM pg_stat_activity
                 WHERE datname = current_database()
              )`,
        );
        waiting = result.rows[0]?.waiting ?? 0;
        if (waiting >= 2) break;
        await delay(25);
      }
    } finally {
      if (lockHeld) {
        try {
          await lockClient.query("COMMIT");
        } catch {
          await lockClient.query("ROLLBACK").catch(() => {});
        }
      }
      lockClient.release();
    }
    const [logoutSent, refreshSent] = await Promise.all([
      logoutPromise!,
      refreshPromise!,
    ]);
    expect(waiting).toBeGreaterThanOrEqual(2);
    expectLogoutSuccess(logoutSent);
    expect([200, 401]).toContain(refreshSent.status);
    expect(refreshSent.contentType).toBe("application/json");
    if (refreshSent.status === 200) {
      expect(refreshSent.cacheControl).toBe("no-store");
      expect(refreshSent.pragma).toBe("no-cache");
      const body = refreshSent.body as {
        session: { token: string };
        user: { id: string };
      };
      expect(Object.keys(body).sort()).toEqual(["session", "user"]);
      expect(body.user.id).toBe(registered.user.id);
      expect(body.session.token === token).toBe(true);
      expect(refreshSent.cookies.length).toBe(1);
      const refreshedCookie = cookieParts(refreshSent.cookies[0]!);
      expect(refreshedCookie.name).toBe("better-auth.session_token");
      expect(refreshedCookie.hasValue).toBe(true);
    } else {
      expect(refreshSent.cacheControl).toBe("no-store");
      expect(refreshSent.pragma).toBe("no-cache");
      const failureBody =
        typeof refreshSent.body === "object" && refreshSent.body !== null
          ? (refreshSent.body as Record<string, unknown>)
          : null;
      expect(failureBody?.message).toBe("Failed to get session");
      expect(failureBody?.code).toBe("FAILED_TO_GET_SESSION");
      expectExpiredSessionCookies(refreshSent.cookies);
    }

    expect(await sessionCount(s.db, token)).toBe(0);
    expect(await sessionCountForUser(s.db, registered.user.id)).toBe(0);

    await routeBrowser(s, s.a);
    const oldTabRead = await vanillaGetSession(oldTab.page, s.profile);
    expect(oldTabRead.error).toBeNull();
    expect(oldTabRead.data === null).toBe(true);
    expect(await sessionCount(s.db, token)).toBe(0);

    const replay = await send(s.b, "/get-session", {
      method: "GET",
      headers: { cookie: cookiePair },
    });
    expect(replay.status).toBe(200);
    expect(replay.body === null).toBe(true);
    expect(replay.contentType).toBe("application/json");
    expect(replay.cacheControl).toBe("no-store");
    expect(replay.pragma).toBe("no-cache");
    expectExpiredSessionCookies(replay.cookies);
    expect(await sessionCount(s.db, token)).toBe(0);
  } finally {
    await oldTab.close();
  }
});

it("maps matched switch profile options into Blood host TOML", () => {
  const toml = renderBloodHostConfig(switchProfile);
  expect(toml).toContain("session_expires_in = 3600");
  expect(toml).toContain("session_update_age = 300");
  expect(toml).toContain("session_fresh_age = 60");
  expect(toml).toContain("session_defer_refresh = false");
  expect(toml).toContain("session_disable_refresh = false");
  expect(toml).toContain("email_and_password = true");
  expect(toml).toContain("auto_sign_in = true");
  expect(toml).toContain("min_password_length = 8");
  expect(toml).toContain("max_password_length = 128");
  expect(toml).toContain("disable_sign_up = false");
  expect(toml).toContain("require_email_verification = false");
  expect(toml).toContain("session_cache = false");
  expect(toml).toContain("disable_origin_check = false");
  expect(toml).toContain("disable_csrf_check = false");
  expect(toml).toContain("rate_limit_enabled = false");
  expect(toml).toContain('trusted_origins = ["https://trusted.example.test"]');
});
