import { spawn } from "node:child_process";
import { createHmac, randomBytes } from "node:crypto";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { createConnection } from "node:net";
import { join } from "node:path";
import { afterAll, expect, it } from "bun:test";
import { renderBloodHostConfig } from "../harness/blood.js";
import { closeDatabaseFixture } from "../harness/database.js";
import { runPair, scenario, type Pair, type Side } from "../harness/pair.js";
import type { Profile } from "../harness/profile.js";
import { ensureBloodHosts } from "../harness/probes.js";
import { pinnedReference } from "../harness/vectors.js";
import {
  SESSION_CACHE_LEGACY_SECRET,
  SESSION_CACHE_PREVIOUS_SECRET,
  SESSION_CACHE_PREVIOUS_VERSION,
  sessionCacheAccountProfile,
  sessionCacheAccountZeroMaxAgeProfile,
  sessionCacheChunkedProfile,
  sessionCacheCustomCookiesProfile,
  sessionCacheDeferredProfile,
  sessionCacheJweProfile,
  sessionCacheJwtProfile,
  sessionCacheOffProfile,
  sessionCacheProfile,
  sessionCacheProfileFor,
  sessionCacheRetiredProfile,
  sessionCacheRotatedProfile,
  type SessionCacheStrategy,
} from "../profiles/session_cache.js";

afterAll(async () => {
  await closeDatabaseFixture();
});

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

type Sent = {
  status: number;
  text: string;
  body: unknown;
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
  value: string;
  hasValue: boolean;
  attributes: string[];
  pair: string;
} {
  const parts = cookie.split(";").map((part) => part.trim());
  const first = parts[0] ?? "";
  const equals = first.indexOf("=");
  return {
    name: equals >= 0 ? first.slice(0, equals) : first,
    value: equals >= 0 ? first.slice(equals + 1) : "",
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

function cookieHeaderFrom(cookies: string[]): string {
  return cookies
    .map(cookieParts)
    .filter((cookie) => cookie.hasValue)
    .map((cookie) => cookie.pair)
    .join("; ");
}


function stripAccountClaims(value: unknown): Record<string, unknown> {
  const record = value as Record<string, unknown>;
  const { iat: _iat, exp: _exp, jti: _jti, ...rest } = record;
  return rest;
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

function referenceKeyConfig(keys: Profile["keys"]): unknown {
  if (keys.version === undefined) return keys.secret;
  const map = new Map<number, string>();
  map.set(keys.version, keys.secret);
  for (const entry of keys.previous ?? []) {
    map.set(entry.version, entry.secret);
  }
  const config: {
    keys: Map<number, string>;
    currentVersion: number;
    legacySecret?: string;
  } = { keys: map, currentVersion: keys.version };
  if (keys.legacySecret !== undefined) config.legacySecret = keys.legacySecret;
  return config;
}

function sessionDataWire(
  cookies: string[],
  baseName = "better-auth.session_data",
): { value: string; chunkCount: number; chunkNames: string[] } {
  const parsed = cookies.map(cookieParts);
  const base = parsed.find((cookie) => cookie.name === baseName);
  if (base && base.hasValue) {
    return { value: base.value, chunkCount: 0, chunkNames: [base.name] };
  }
  const chunks = parsed
    .filter(
      (cookie) =>
        cookie.name.startsWith(`${baseName}.`) && cookie.hasValue,
    )
    .map((cookie) => ({
      name: cookie.name,
      index: Number(cookie.name.slice(baseName.length + 1)),
      value: cookie.value,
    }))
    .filter((chunk) => Number.isSafeInteger(chunk.index))
    .sort((a, b) => a.index - b.index);
  return {
    value: chunks.map((chunk) => chunk.value).join(""),
    chunkCount: chunks.length,
    chunkNames: chunks.map((chunk) => chunk.name),
  };
}

type VerifiedCachePayload = {
  session: Record<string, unknown>;
  user: Record<string, unknown>;
  updatedAt: number;
  version?: string;
  expiresAt: number;
};

async function verifyCacheValue(
  value: string,
  strategy: SessionCacheStrategy,
  profile: Profile,
): Promise<VerifiedCachePayload> {
  if (strategy === "compact") {
    const decoded = Buffer.from(value, "base64url").toString("utf8");
    const wire = JSON.parse(decoded) as {
      session: Record<string, unknown>;
      expiresAt: number;
      signature: string;
    };
    expect(Object.keys(wire)).toEqual(["session", "expiresAt", "signature"]);
    const expected = createHmac("sha256", profile.keys.secret)
      .update(JSON.stringify({ ...wire.session, expiresAt: wire.expiresAt }))
      .digest("base64url");
    expect(wire.signature).toBe(expected);
    expect(typeof wire.expiresAt).toBe("number");
    const payload = wire.session as VerifiedCachePayload;
    return { ...payload, expiresAt: wire.expiresAt };
  }
  const reference = await pinnedReference();
  if (strategy === "jwt") {
    const payload = (await reference.crypto.verifyJWT(
      value,
      profile.keys.secret,
    )) as VerifiedCachePayload & { exp?: number; iat?: number };
    expect(payload).not.toBeNull();
    expect(typeof payload.exp).toBe("number");
    return { ...payload, expiresAt: (payload.exp ?? 0) * 1000 };
  }
  const payload = (await reference.crypto.symmetricDecodeJWT(
    value,
    referenceKeyConfig(profile.keys),
    "better-auth-session",
  )) as VerifiedCachePayload & { exp?: number; iat?: number };
  expect(payload).not.toBeNull();
  expect(typeof payload.exp).toBe("number");
  return { ...payload, expiresAt: (payload.exp ?? 0) * 1000 };
}

async function signIn(
  side: Side,
  origin: string,
  email: string,
  password: string,
  options: { rememberMe?: boolean; credentials?: "omit" | "include" | "same-origin" } = {},
): Promise<Sent> {
  return send(side, "/sign-in/email", {
    method: "POST",
    ...(options.credentials ? { credentials: options.credentials } : {}),
    headers: {
      "content-type": "application/json",
      origin,
    },
    body: JSON.stringify({
      email,
      password,
      ...(options.rememberMe !== undefined
        ? { rememberMe: options.rememberMe }
        : {}),
    }),
  });
}

async function signUp(
  side: Side,
  origin: string,
  input: Record<string, unknown>,
): Promise<Sent> {
  return send(side, "/sign-up/email", {
    method: "POST",
    credentials: "omit",
    headers: {
      "content-type": "application/json",
      origin,
    },
    body: JSON.stringify(input),
  });
}

async function withExplicitCookies(
  side: Side,
  path: string,
  cookie: string,
  method = "GET",
): Promise<Sent> {
  return send(side, path, {
    method,
    credentials: "omit",
    headers: { cookie },
  });
}

async function deleteSessionRow(
  pair: Pair,
  token: string,
): Promise<number> {
  const result = await pair.db.query(
    `DELETE FROM "session" WHERE "token" = $1`,
    [token],
  );
  return result.rowCount ?? 0;
}

async function setSessionDue(pair: Pair, token: string): Promise<void> {
  await pair.db.query(
    `UPDATE "session"
        SET "expiresAt" = now() + ($2 * interval '1 second')
      WHERE "token" = $1`,
    [token, 3600 - 300 - 1],
  );
}

async function setSessionExpired(pair: Pair, token: string): Promise<void> {
  await pair.db.query(
    `UPDATE "session"
        SET "expiresAt" = now() - interval '10 seconds'
      WHERE "token" = $1`,
    [token],
  );
}

async function sessionCount(pair: Pair, token: string): Promise<number> {
  const result = await pair.db.query<{ count: number }>(
    `SELECT COUNT(*)::int AS count FROM "session" WHERE "token" = $1`,
    [token],
  );
  return result.rows[0]?.count ?? 0;
}

function expectExpiredCookies(cookies: string[], names: string[]): void {
  const parsed = cookies.map(cookieParts);
  for (const name of names) {
    const matching = parsed.filter((cookie) => cookie.name === name);
    expect(matching.length, `missing expired cookie ${name}`).toBeGreaterThan(0);
    for (const cookie of matching) {
      expect(cookie.hasValue).toBe(false);
      expect(cookie.attributes).toContain("max-age=0");
    }
  }
}

function expectHasExpiredCookie(cookies: string[], name: string): void {
  const matching = cookies
    .map(cookieParts)
    .filter((cookie) => cookie.name === name);
  expect(
    matching.some(
      (cookie) => !cookie.hasValue && cookie.attributes.includes("max-age=0"),
    ),
    `missing expired cookie ${name}`,
  ).toBe(true);
}

async function expectCachedSessionRead(
  pair: Pair,
  cookie: string,
  expectedToken: string,
  expectedEmail: string,
): Promise<void> {
  const cached = await withExplicitCookies(pair.b, "/get-session", cookie);
  expect(cached.status).toBe(200);
  expectCacheHeaders(cached);
  const body = objectBody(cached);
  expect(Object.keys(body)).toEqual(["session", "user"]);
  const session = body.session as Record<string, unknown>;
  const user = body.user as Record<string, unknown>;
  expect(session.token).toBe(expectedToken);
  expect(user.email).toBe(expectedEmail);
  expect(Object.keys(user).sort()).toEqual([...PUBLIC_USER_KEYS].sort());
}

async function expectCacheDecode(
  side: Side,
  value: string,
  expectedToken: string,
  expectedEmail: string,
): Promise<void> {
  const decoded = (await side.direct("sessionCache.decode", {
    value,
  })) as {
    session: Record<string, unknown>;
    user: Record<string, unknown>;
    expiresAt: number;
    version?: string;
  } | null;
  expect(decoded).not.toBeNull();
  expect(decoded!.session.token).toBe(expectedToken);
  expect(decoded!.user.email).toBe(expectedEmail);
  expect(typeof decoded!.expiresAt).toBe("number");
}

async function captureDirectError(
  run: () => Promise<unknown>,
): Promise<{ name: string; message: string }> {
  try {
    await run();
  } catch (error) {
    return {
      name: error instanceof Error ? error.name : "",
      message: error instanceof Error ? error.message : String(error),
    };
  }
  throw new Error("Expected direct operation to fail");
}

function rawHttpExchange(
  url: string,
  requestText: string,
): Promise<{ status: number; body: string }> {
  return new Promise((resolveRequest, rejectRequest) => {
    const parsed = new URL(url);
    const socket = createConnection({
      host: parsed.hostname,
      port: Number(parsed.port),
    });
    const chunks: Buffer[] = [];
    const timer = setTimeout(() => {
      socket.destroy();
      rejectRequest(new Error("Timed out waiting for raw HTTP response"));
    }, 10_000);
    socket.on("error", (error) => {
      clearTimeout(timer);
      rejectRequest(error);
    });
    socket.on("data", (chunk: Buffer) => chunks.push(chunk));
    socket.on("end", () => {
      clearTimeout(timer);
      const raw = Buffer.concat(chunks).toString("utf8");
      const statusMatch = /^HTTP\/1\.[01] (\d{3})/.exec(raw);
      const separator = raw.indexOf("\r\n\r\n");
      const head = separator >= 0 ? raw.slice(0, separator) : raw;
      let body = separator >= 0 ? raw.slice(separator + 4) : "";
      if (/\r\ntransfer-encoding:\s*chunked/i.test(head)) {
        let rest = body;
        let decoded = "";
        while (rest.length > 0) {
          const lineEnd = rest.indexOf("\r\n");
          if (lineEnd < 0) break;
          const size = Number.parseInt(rest.slice(0, lineEnd), 16);
          rest = rest.slice(lineEnd + 2);
          if (!Number.isFinite(size) || size === 0) break;
          decoded += rest.slice(0, size);
          rest = rest.slice(size + 2);
        }
        body = decoded;
      }
      resolveRequest({
        status: statusMatch ? Number(statusMatch[1]) : 0,
        body,
      });
    });
    socket.write(requestText);
  });
}

function rawRequestLines(lines: string[]): string {
  return `${lines.join("\r\n")}\r\n\r\n`;
}

scenario("session_cache", async (s) => {
  for (const operation of [
    "sessionCache.decode",
    "accountCookie.set",
    "accountCookie.get",
  ]) {
    for (const side of [s.a, s.b]) {
      const response = await side.request(`/${operation}`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: s.profile.origin,
        },
        body: "{}",
      });
      expect(response.status).toBe(404);
      await response.text();
    }
  }
  const email = `cache-${randomBytes(4).toString("hex")}@example.test`;
  const password = "CachePass1!";
  const name = "Cache User";

  const signup = await signUp(s.a, s.profile.origin, {
    name,
    email,
    password,
  });
  expect(signup.status, signup.text).toBe(200);
  const signupBody = objectBody(signup);
  const signupToken = String(signupBody.token);
  expect(signup.cookies.length).toBeGreaterThanOrEqual(2);
  const signupSession = cookieParts(
    findCookie(signup.cookies, "better-auth.session_token"),
  );
  expect(signupSession.attributes).toContain("max-age=3600");
  const signupData = cookieParts(
    findCookie(signup.cookies, "better-auth.session_data"),
  );
  expect(signupData.hasValue).toBe(true);
  expect(signupData.attributes).toContain("max-age=300");
  expect(signupData.attributes).toContain("path=/");
  expect(signupData.attributes).toContain("httponly");
  expect(signupData.attributes).toContain("samesite=lax");
  const signupCache = await verifyCacheValue(
    signupData.value,
    "compact",
    s.profile,
  );
  expect((signupCache.session as Record<string, unknown>).token).toBe(
    signupToken,
  );
  expect((signupCache.user as Record<string, unknown>).email).toBe(email);
  expect(signupCache.version).toBe("1");
  await expectCacheDecode(s.a, signupData.value, signupToken, email);
  await expectCacheDecode(s.b, signupData.value, signupToken, email);
  const now = Date.now();
  expect(signupCache.expiresAt).toBeGreaterThan(now + 290_000);
  expect(signupCache.expiresAt).toBeLessThan(now + 310_000);

  // Both issuers: sign-in issues a cache cookie bound to the new token.
  const login = await signIn(
    s.a,
    s.profile.origin,
    email,
    password,
    { credentials: "omit" },
  );
  expect(login.status, login.text).toBe(200);
  const loginToken = String((objectBody(login)).token);
  const loginCookieHeader = cookieHeaderFrom(login.cookies);
  const loginData = cookieParts(
    findCookie(login.cookies, "better-auth.session_data"),
  );
  const loginCache = await verifyCacheValue(
    loginData.value,
    "compact",
    s.profile,
  );
  expect((loginCache.session as Record<string, unknown>).token).toBe(
    loginToken,
  );

  const normal = await withExplicitCookies(s.b, "/get-session", loginCookieHeader);
  expect(normal.status).toBe(200);
  expectCacheHeaders(normal);
  const normalBody = objectBody(normal);
  expect(Object.keys(normalBody)).toEqual(["session", "user"]);
  expect(Object.keys(normalBody.session as Record<string, unknown>).sort()).toEqual(
    [...SESSION_KEYS].sort(),
  );
  expect(Object.keys(normalBody.user as Record<string, unknown>).sort()).toEqual(
    [...PUBLIC_USER_KEYS].sort(),
  );

  // Cached reads survive a deleted row until cache expiry; bypass reads DB.
  expect(await deleteSessionRow(s, loginToken)).toBe(1);
  await expectCachedSessionRead(s, loginCookieHeader, loginToken, email);
  const bypass = await withExplicitCookies(
    s.b,
    "/get-session?disableCookieCache=true",
    loginCookieHeader,
  );
  expect(bypass.status).toBe(200);
  expect(bypass.body).toBeNull();
  expectCacheHeaders(bypass);
  expectExpiredCookies(bypass.cookies, [
    "better-auth.session_token",
    "better-auth.session_data",
    "better-auth.dont_remember",
  ]);
  expect(await sessionCount(s, loginToken)).toBe(0);

  // Required revocation snippet on a fresh session using the shared jar.
  const jarLogin = await signIn(s.a, s.profile.origin, email, password);
  expect(jarLogin.status).toBe(200);
  const jarToken = String(objectBody(jarLogin).token);
  const revokedAll = await jsonPost(
    s.profile.origin,
    s.b,
    "/revoke-sessions",
    {},
  );
  expect(revokedAll.status, revokedAll.text).toBe(200);
  expect(revokedAll.body).toEqual({ status: true });
  expectExpiredCookies(revokedAll.cookies, [
    "better-auth.session_token",
    "better-auth.session_data",
    "better-auth.dont_remember",
  ]);
  expect(await sessionCount(s, jarToken)).toBe(0);
  expect((await s.b.post("/revoke-sessions", {})).status).toBe(401);
  expect(
    await (await s.a.get("/get-session?disableCookieCache=true")).json(),
  ).toBeNull();

  // Stale cache cookie cannot authorize a sensitive action after revocation.
  const staleLogin = await signIn(
    s.a,
    s.profile.origin,
    email,
    password,
    { credentials: "omit" },
  );
  expect(staleLogin.status).toBe(200);
  const staleToken = String(objectBody(staleLogin).token);
  const staleCookie = cookieHeaderFrom(staleLogin.cookies);
  expect(await deleteSessionRow(s, staleToken)).toBe(1);
  await expectCachedSessionRead(s, staleCookie, staleToken, email);
  const staleRevoke = await jsonPost(
    s.profile.origin,
    s.b,
    "/revoke-sessions",
    {},
    { cookie: staleCookie },
  );
  expect(staleRevoke.status).toBe(401);
  expect(staleRevoke.body).toEqual({
    message: "Unauthorized",
    code: "UNAUTHORIZED",
  });
  expect(staleRevoke.text).not.toContain(s.profile.keys.secret);
  expect(staleRevoke.text).not.toContain(staleToken);
  const staleBypass = await withExplicitCookies(
    s.b,
    "/get-session?disableCookieCache=true",
    staleCookie,
  );
  expect(staleBypass.status).toBe(200);
  expect(staleBypass.body).toBeNull();
});

it("revokes individual, all, and other sessions with authoritative checks", async () => {
  await runPair(sessionCacheProfile, async (s) => {
    const email = `revoke-${randomBytes(4).toString("hex")}@example.test`;
    const password = "RevokePass1!";
    const signup = await signUp(s.a, s.profile.origin, {
      name: "Revoke User",
      email,
      password,
    });
    expect(signup.status).toBe(200);
    const userId = String(
      (objectBody(signup).user as Record<string, unknown>).id,
    );
    expect(await deleteSessionRow(s, String(objectBody(signup).token))).toBe(1);

    const first = await signIn(s.a, s.profile.origin, email, password, {
      credentials: "omit",
    });
    const second = await signIn(s.a, s.profile.origin, email, password, {
      credentials: "omit",
    });
    expect(first.status).toBe(200);
    expect(second.status).toBe(200);
    const firstToken = String(objectBody(first).token);
    const secondToken = String(objectBody(second).token);
    const firstCookie = cookieHeaderFrom(first.cookies);
    const secondCookie = cookieHeaderFrom(second.cookies);

    const listed = await withExplicitCookies(
      s.a,
      "/list-sessions",
      firstCookie,
    );
    expect(listed.status, listed.text).toBe(200);
    expect(Array.isArray(listed.body)).toBe(true);
    const listedSessions = listed.body as Array<Record<string, unknown>>;
    expect(listedSessions.map((row) => row.token).sort()).toEqual(
      [firstToken, secondToken].sort(),
    );
    for (const row of listedSessions) {
      expect(row.userId).toBe(userId);
      expect(Object.keys(row).sort()).toEqual([...SESSION_KEYS].sort());
    }

    // Expired rows are excluded from list-sessions.
    await setSessionExpired(s, secondToken);
    const listedActive = await withExplicitCookies(
      s.a,
      "/list-sessions",
      firstCookie,
    );
    expect(listedActive.status).toBe(200);
    expect(
      (listedActive.body as Array<Record<string, unknown>>).map(
        (row) => row.token,
      ),
    ).toEqual([firstToken]);
    // Restore the second session.
    await s.db.query(
      `UPDATE "session" SET "expiresAt" = now() + interval '3600 seconds' WHERE "token" = $1`,
      [secondToken],
    );

    // Revoke a missing or foreign token reports success without deleting.
    const foreign = await signUp(s.a, s.profile.origin, {
      name: "Foreign User",
      email: `foreign-${randomBytes(4).toString("hex")}@example.test`,
      password,
    });
    expect(foreign.status).toBe(200);
    const foreignToken = String(objectBody(foreign).token);
    const foreignRevoke = await jsonPost(
      s.profile.origin,
      s.a,
      "/revoke-session",
      { token: foreignToken },
      { cookie: firstCookie },
    );
    expect(foreignRevoke.status).toBe(200);
    expect(foreignRevoke.body).toEqual({ status: true });
    expect(await sessionCount(s, foreignToken)).toBe(1);

    // Revoke the second session with the first session's cookie.
    const revokedOne = await jsonPost(
      s.profile.origin,
      s.a,
      "/revoke-session",
      { token: secondToken },
      { cookie: firstCookie },
    );
    expect(revokedOne.status, revokedOne.text).toBe(200);
    expect(revokedOne.body).toEqual({ status: true });
    expect(await sessionCount(s, secondToken)).toBe(0);
    expect(await sessionCount(s, firstToken)).toBe(1);

    // Revoke other sessions keeps the caller's session.
    const third = await signIn(s.a, s.profile.origin, email, password, {
      credentials: "omit",
    });
    expect(third.status).toBe(200);
    const thirdToken = String(objectBody(third).token);
    const revokedOthers = await jsonPost(
      s.profile.origin,
      s.a,
      "/revoke-other-sessions",
      {},
      { cookie: firstCookie },
    );
    expect(revokedOthers.status, revokedOthers.text).toBe(200);
    expect(revokedOthers.body).toEqual({ status: true });
    expect(await sessionCount(s, thirdToken)).toBe(0);
    expect(await sessionCount(s, firstToken)).toBe(1);

    // Validation errors and anonymous access.
    const invalid = await jsonPost(
      s.profile.origin,
      s.a,
      "/revoke-session",
      {},
      { cookie: firstCookie },
    );
    expect(invalid.status).toBe(400);
    expect(invalid.body).toEqual({
      message:
        "[body.token] Invalid input: expected string, received undefined",
      code: "VALIDATION_ERROR",
    });
    const anonymous = await jsonPost(
      s.profile.origin,
      s.a,
      "/revoke-sessions",
      {},
    );
    expect(anonymous.status).toBe(401);
    expect(anonymous.body).toEqual({
      message: "Unauthorized",
      code: "UNAUTHORIZED",
    });
    const anonymousList = await send(s.a, "/list-sessions", {
      method: "GET",
      credentials: "omit",
    });
    expect(anonymousList.status).toBe(401);
    expect(anonymousList.body).toEqual({
      message: "Unauthorized",
      code: "UNAUTHORIZED",
    });

    // Stale non-fresh sessions cannot list sessions.
    await s.db.query(
      `UPDATE "session"
          SET "createdAt" = now() - interval '120 seconds'
        WHERE "token" = $1`,
      [firstToken],
    );
    const staleList = await withExplicitCookies(
      s.a,
      "/list-sessions?disableCookieCache=true",
      firstCookie,
    );
    expect(staleList.status).toBe(403);
    expect(staleList.body).toEqual({
      message: "Session is not fresh",
      code: "SESSION_NOT_FRESH",
    });

    // The remaining second-cookie cache is still stale-usable for reads but
    // cannot authorize a sensitive revocation.
    const staleSecondRevoke = await jsonPost(
      s.profile.origin,
      s.a,
      "/revoke-session",
      { token: firstToken },
      { cookie: secondCookie },
    );
    expect(staleSecondRevoke.status).toBe(401);
    expect(await sessionCount(s, firstToken)).toBe(1);
  });
});

it("issues and reads JWT cache cookies with pinned verification", async () => {
  await runPair(sessionCacheJwtProfile, async (s) => {
    const email = `jwt-${randomBytes(4).toString("hex")}@example.test`;
    const password = "JwtPass1!";
    const signup = await signUp(s.a, s.profile.origin, {
      name: "JWT User",
      email,
      password,
    });
    expect(signup.status).toBe(200);
    const token = String(objectBody(signup).token);
    const dataCookie = cookieParts(
      findCookie(signup.cookies, "better-auth.session_data"),
    );
    expect(dataCookie.attributes).toContain("max-age=300");
    const payload = await verifyCacheValue(
      dataCookie.value,
      "jwt",
      s.profile,
    );
    expect((payload.session as Record<string, unknown>).token).toBe(token);
    expect(payload.expiresAt).toBeGreaterThan(Date.now() + 290_000);
    await expectCacheDecode(s.a, dataCookie.value, token, email);
    await expectCacheDecode(s.b, dataCookie.value, token, email);
    const cookie = cookieHeaderFrom(signup.cookies);
    expect(await deleteSessionRow(s, token)).toBe(1);
    await expectCachedSessionRead(s, cookie, token, email);
    const bypass = await withExplicitCookies(
      s.b,
      "/get-session?disableCookieCache=true",
      cookie,
    );
    expect(bypass.body).toBeNull();
  });
});

it("issues and reads JWE cache cookies with pinned verification", async () => {
  await runPair(sessionCacheJweProfile, async (s) => {
    const email = `jwe-${randomBytes(4).toString("hex")}@example.test`;
    const password = "JwePass1!";
    const signup = await signUp(s.a, s.profile.origin, {
      name: "JWE User",
      email,
      password,
    });
    expect(signup.status).toBe(200);
    const token = String(objectBody(signup).token);
    const dataCookie = cookieParts(
      findCookie(signup.cookies, "better-auth.session_data"),
    );
    expect(dataCookie.attributes).toContain("max-age=300");
    const payload = await verifyCacheValue(
      dataCookie.value,
      "jwe",
      s.profile,
    );
    expect((payload.session as Record<string, unknown>).token).toBe(token);
    await expectCacheDecode(s.a, dataCookie.value, token, email);
    await expectCacheDecode(s.b, dataCookie.value, token, email);
    const cookie = cookieHeaderFrom(signup.cookies);
    expect(await deleteSessionRow(s, token)).toBe(1);
    await expectCachedSessionRead(s, cookie, token, email);
    const bypass = await withExplicitCookies(
      s.b,
      "/get-session?disableCookieCache=true",
      cookie,
    );
    expect(bypass.body).toBeNull();
  });
});

it("supports deferred refresh with cookie cache", async () => {
  await runPair(sessionCacheDeferredProfile, async (s) => {
    const email = `deferred-${randomBytes(4).toString("hex")}@example.test`;
    const password = "DeferredPass1!";
    const signup = await signUp(s.a, s.profile.origin, {
      name: "Deferred User",
      email,
      password,
    });
    expect(signup.status).toBe(200);
    const token = String(objectBody(signup).token);
    const cookie = cookieHeaderFrom(signup.cookies);
    await setSessionDue(s, token);
    const before = await s.db.query<{ expires_at: Date }>(
      `SELECT "expiresAt" AS expires_at FROM "session" WHERE "token" = $1`,
      [token],
    );
    const dueExpiry = new Date(before.rows[0]!.expires_at).getTime();

    // A valid cached snapshot is served as-is on deferred GET (no needsRefresh).
    const cachedDeferred = await withExplicitCookies(
      s.b,
      "/get-session",
      cookie,
    );
    expect(cachedDeferred.status).toBe(200);
    expect(Object.keys(objectBody(cachedDeferred))).toEqual(["session", "user"]);
    expect(cachedDeferred.cookies).toEqual([]);

    const deferredGet = await withExplicitCookies(
      s.b,
      "/get-session?disableCookieCache=true",
      cookie,
    );
    expect(deferredGet.status).toBe(200);
    expectCacheHeaders(deferredGet);
    const getBody = objectBody(deferredGet);
    expect(Object.keys(getBody)).toEqual([
      "session",
      "user",
      "needsRefresh",
    ]);
    expect(getBody.needsRefresh).toBe(true);
    expect(
      deferredGet.cookies.some(
        (header) => cookieParts(header).name === "better-auth.session_data",
      ),
    ).toBe(true);
    expect(
      deferredGet.cookies.some(
        (header) => cookieParts(header).name === "better-auth.session_token",
      ),
    ).toBe(false);
    const afterGet = await s.db.query<{ expires_at: Date }>(
      `SELECT "expiresAt" AS expires_at FROM "session" WHERE "token" = $1`,
      [token],
    );
    expect(new Date(afterGet.rows[0]!.expires_at).getTime()).toBe(dueExpiry);

    const tokenOnly = cookieParts(
      findCookie(signup.cookies, "better-auth.session_token"),
    ).pair;
    const deferredPost = await jsonPost(
      s.profile.origin,
      s.b,
      "/get-session",
      {},
      { cookie: tokenOnly },
    );
    expect(deferredPost.status, deferredPost.text).toBe(200);
    expectCacheHeaders(deferredPost);
    const postBody = objectBody(deferredPost);
    expect(Object.keys(postBody)).toEqual(["session", "user"]);
    const refreshedSession = postBody.session as Record<string, unknown>;
    expect(
      new Date(String(refreshedSession.expiresAt)).getTime(),
    ).toBeGreaterThan(dueExpiry);
    expect(
      deferredPost.cookies.some(
        (header) =>
          cookieParts(header).name === "better-auth.session_token" &&
          cookieParts(header).hasValue,
      ),
    ).toBe(true);
    expect(
      deferredPost.cookies.some(
        (header) => cookieParts(header).name === "better-auth.session_data",
      ),
    ).toBe(true);

    // Deferred refresh after deletion never resurrects the session and clears
    // the stale session/cache cookies.
    const login = await signIn(s.a, s.profile.origin, email, password, {
      credentials: "omit",
    });
    const loginToken = String(objectBody(login).token);
    const loginTokenOnly = cookieParts(
      findCookie(login.cookies, "better-auth.session_token"),
    ).pair;
    await setSessionDue(s, loginToken);
    expect(await deleteSessionRow(s, loginToken)).toBe(1);
    const racePost = await jsonPost(
      s.profile.origin,
      s.b,
      "/get-session?disableCookieCache=true",
      {},
      { cookie: loginTokenOnly },
    );
    expect(racePost.status).toBe(200);
    expect(racePost.body).toBeNull();
    expectExpiredCookies(racePost.cookies, [
      "better-auth.session_token",
      "better-auth.session_data",
      "better-auth.dont_remember",
    ]);
    expect(await sessionCount(s, loginToken)).toBe(0);
  });
});

it("expires and cleans stale cache cookies when cache is disabled", async () => {
  await runPair(sessionCacheOffProfile, async (s) => {
    const email = `off-${randomBytes(4).toString("hex")}@example.test`;
    const password = "OffPass1!";
    const signup = await signUp(s.a, s.profile.origin, {
      name: "Off User",
      email,
      password,
    });
    expect(signup.status).toBe(200);
    expect(
      signup.cookies.some(
        (header) => cookieParts(header).name === "better-auth.session_data",
      ),
    ).toBe(false);
    const token = String(objectBody(signup).token);
    const sessionCookie = cookieParts(
      findCookie(signup.cookies, "better-auth.session_token"),
    );
    const now = Date.now();
    const sessionData = {
      session: {
        id: "synthetic-session-id-0001",
        token,
        userId: "synthetic-user-id-0001",
        expiresAt: new Date(now + 60_000).toISOString(),
        createdAt: new Date(now).toISOString(),
        updatedAt: new Date(now).toISOString(),
      },
      user: {
        id: "synthetic-user-id-0001",
        name: "Off User",
        email,
        emailVerified: false,
        createdAt: new Date(now).toISOString(),
        updatedAt: new Date(now).toISOString(),
      },
      updatedAt: now,
      version: "1",
    };
    const expiresAt = now + 300_000;
    const signature = createHmac("sha256", s.profile.keys.secret)
      .update(JSON.stringify({ ...sessionData, expiresAt }))
      .digest("base64url");
    const compact = Buffer.from(
      JSON.stringify({ session: sessionData, expiresAt, signature }),
      "utf8",
    ).toString("base64url");
    const staleCookie = `${sessionCookie.pair}; better-auth.session_data.0=${compact.slice(0, 10)}; better-auth.session_data.1=${compact.slice(10)}`;
    const read = await withExplicitCookies(
      s.b,
      "/get-session",
      staleCookie,
    );
    expect(read.status).toBe(200);
    expect(objectBody(read).session).toBeDefined();
    const cleaned = read.cookies.map(cookieParts);
    const chunkCookies = cleaned.filter((cookie) =>
      cookie.name.startsWith("better-auth.session_data."),
    );
    expect(chunkCookies.map((cookie) => cookie.name).sort()).toEqual([
      "better-auth.session_data.0",
      "better-auth.session_data.1",
    ]);
    for (const cookie of chunkCookies) {
      expect(cookie.hasValue).toBe(false);
      expect(cookie.attributes).toContain("max-age=0");
    }
    expect(cleaned.some((cookie) => cookie.name === "better-auth.session_token")).toBe(
      false,
    );

    const invalidTokenRead = await withExplicitCookies(
      s.b,
      "/get-session",
      `better-auth.session_token=invalid.signature; better-auth.session_data.0=${compact.slice(0, 10)}; better-auth.session_data.1=${compact.slice(10)}`,
    );
    expect(invalidTokenRead.status).toBe(200);
    expect(invalidTokenRead.body).toBeNull();
    expectHasExpiredCookie(
      invalidTokenRead.cookies,
      "better-auth.session_data.0",
    );
    expectHasExpiredCookie(
      invalidTokenRead.cookies,
      "better-auth.session_data.1",
    );
  });
});

it("chunks large cache cookies within the serialized ceiling", async () => {
  await runPair(sessionCacheChunkedProfile, async (s) => {
    const email = `chunk-${randomBytes(4).toString("hex")}@example.test`;
    const password = "ChunkPass1!";
    const bio = "b".repeat(4200);
    const signup = await signUp(s.a, s.profile.origin, {
      name: "Chunk User",
      email,
      password,
      bio,
    });
    expect(signup.status, signup.text).toBe(200);
    const token = String(objectBody(signup).token);
    const wire = sessionDataWire(signup.cookies);
    expect(wire.chunkCount).toBeGreaterThanOrEqual(2);
    expect(wire.chunkNames[0]).toBe("better-auth.session_data.0");
    expect(wire.chunkNames[1]).toBe("better-auth.session_data.1");
    for (const cookie of signup.cookies) {
      expect(cookie.length).toBeLessThanOrEqual(4050);
    }
    const payload = await verifyCacheValue(
      wire.value,
      "compact",
      s.profile,
    );
    expect((payload.session as Record<string, unknown>).token).toBe(token);
    expect((payload.user as Record<string, unknown>).bio).toBe(bio);
    const cookie = cookieHeaderFrom(signup.cookies);
    expect(cookie.length).toBeGreaterThan(4096);
    expect(cookie.length).toBeLessThan(8192);
    expect(await deleteSessionRow(s, token)).toBe(1);
    const cached = await withExplicitCookies(s.b, "/get-session", cookie);
    expect(cached.status).toBe(200);
    expect(objectBody(cached).session).toBeDefined();
    expect(
      (objectBody(cached).user as Record<string, unknown>).bio,
    ).toBe(bio);

    // Revoking all sessions expires every stale chunk cookie.
    const login = await signIn(s.a, s.profile.origin, email, password, {
      credentials: "omit",
    });
    expect(login.status).toBe(200);
    const loginWire = sessionDataWire(login.cookies);
    expect(loginWire.chunkCount).toBeGreaterThanOrEqual(2);
    const loginHeader = cookieHeaderFrom(login.cookies);
    const revoked = await jsonPost(
      s.profile.origin,
      s.b,
      "/revoke-sessions",
      {},
      { cookie: loginHeader },
    );
    expect(revoked.status, revoked.text).toBe(200);
    for (const chunkName of loginWire.chunkNames) {
      expectHasExpiredCookie(revoked.cookies, chunkName);
    }
    expectHasExpiredCookie(revoked.cookies, "better-auth.session_token");
    expectHasExpiredCookie(revoked.cookies, "better-auth.dont_remember");
  });
});

it("skips caching when more than 100 chunks would be required", async () => {
  await runPair(sessionCacheChunkedProfile, async (s) => {
    const email = `toobig-${randomBytes(4).toString("hex")}@example.test`;
    const password = "BigPass1!";
    const bio = "x".repeat(500_000);
    const signup = await signUp(s.a, s.profile.origin, {
      name: "Big User",
      email,
      password,
      bio,
    });
    expect(signup.status, signup.text).toBe(200);
    expect(
      signup.cookies.some((header) =>
        cookieParts(header).name.startsWith("better-auth.session_data"),
      ),
    ).toBe(false);
    const read = await withExplicitCookies(
      s.a,
      "/get-session",
      cookieHeaderFrom(signup.cookies),
    );
    expect(read.status).toBe(200);
    expect(objectBody(read).session).toBeDefined();
  });
});

it("honors cache version, tampering, token binding and stale chunk cleanup", async () => {
  await runPair(sessionCacheProfile, async (s) => {
    const email = `tamper-${randomBytes(4).toString("hex")}@example.test`;
    const password = "TamperPass1!";
    const signup = await signUp(s.a, s.profile.origin, {
      name: "Tamper User",
      email,
      password,
    });
    expect(signup.status).toBe(200);
    const token = String(objectBody(signup).token);
    const sessionCookie = cookieParts(
      findCookie(signup.cookies, "better-auth.session_token"),
    );
    const dataCookie = cookieParts(
      findCookie(signup.cookies, "better-auth.session_data"),
    );

    // Tampered signature falls back to the authoritative DB session.
    const tampered = `${dataCookie.value.slice(0, -1)}${
      dataCookie.value.endsWith("A") ? "B" : "A"
    }`;
    const tamperedRead = await withExplicitCookies(
      s.b,
      "/get-session",
      `${sessionCookie.pair}; better-auth.session_data=${tampered}`,
    );
    expect(tamperedRead.status).toBe(200);
    expect(
      (objectBody(tamperedRead).session as Record<string, unknown>).token,
    ).toBe(token);
    expectHasExpiredCookie(tamperedRead.cookies, "better-auth.session_data");
    expect(
      tamperedRead.cookies.some(
        (header) =>
          cookieParts(header).name === "better-auth.session_data" &&
          cookieParts(header).hasValue,
      ),
    ).toBe(true);

    // A correctly signed cache with the wrong version is invalidated.
    const wire = JSON.parse(
      Buffer.from(dataCookie.value, "base64url").toString("utf8"),
    ) as {
      session: Record<string, unknown>;
      expiresAt: number;
      signature: string;
    };
    const wrongVersionSession = {
      ...wire.session,
      version: "2",
    };
    const wrongSignature = createHmac("sha256", s.profile.keys.secret)
      .update(
        JSON.stringify({
          ...wrongVersionSession,
          expiresAt: wire.expiresAt,
        }),
      )
      .digest("base64url");
    const wrongVersionWire = Buffer.from(
      JSON.stringify({
        session: wrongVersionSession,
        expiresAt: wire.expiresAt,
        signature: wrongSignature,
      }),
      "utf8",
    ).toString("base64url");
    const versionRead = await withExplicitCookies(
      s.b,
      "/get-session",
      `${sessionCookie.pair}; better-auth.session_data=${wrongVersionWire}`,
    );
    expect(versionRead.status).toBe(200);
    expect(
      (objectBody(versionRead).session as Record<string, unknown>).token,
    ).toBe(token);

    // Cross-user cache token binding: user2's cache cannot authorize user1.
    const otherEmail = `other-${randomBytes(4).toString("hex")}@example.test`;
    const other = await signUp(s.a, s.profile.origin, {
      name: "Other User",
      email: otherEmail,
      password,
    });
    expect(other.status).toBe(200);
    const otherData = cookieParts(
      findCookie(other.cookies, "better-auth.session_data"),
    );
    const mismatch = await withExplicitCookies(
      s.b,
      "/get-session",
      `${sessionCookie.pair}; better-auth.session_data=${otherData.value}`,
    );
    expect(mismatch.status).toBe(200);
    expect(
      (objectBody(mismatch).user as Record<string, unknown>).email,
    ).toBe(email);

    // If user1's row is gone, user2's valid cache cannot substitute.
    expect(await deleteSessionRow(s, token)).toBe(1);
    const mismatchGone = await withExplicitCookies(
      s.b,
      "/get-session",
      `${sessionCookie.pair}; better-auth.session_data=${otherData.value}`,
    );
    expect(mismatchGone.status).toBe(200);
    expect(mismatchGone.body).toBeNull();
    expectExpiredCookies(mismatchGone.cookies, [
      "better-auth.session_token",
      "better-auth.session_data",
    ]);
  });
});

it("rotates and retires cache keys according to strategy", async () => {
  await runPair(sessionCacheRotatedProfile, async (s) => {
    const email = `rotate-${randomBytes(4).toString("hex")}@example.test`;
    const password = "RotatePass1!";
    const signup = await signUp(s.a, s.profile.origin, {
      name: "Rotate User",
      email,
      password,
    });
    expect(signup.status).toBe(200);
    const token = String(objectBody(signup).token);
    const sessionCookie = cookieParts(
      findCookie(signup.cookies, "better-auth.session_token"),
    );
    const reference = await pinnedReference();
    const nowSeconds = Math.floor(Date.now() / 1000);
    const sessionData = {
      session: {
        id: "synthetic-session-id-0001",
        token,
        userId: "synthetic-user-id-0001",
        expiresAt: new Date(Date.now() + 3600_000).toISOString(),
        createdAt: new Date().toISOString(),
        updatedAt: new Date().toISOString(),
      },
      user: {
        id: "synthetic-user-id-0001",
        name: "Rotate User",
        email,
        emailVerified: false,
        createdAt: new Date().toISOString(),
        updatedAt: new Date().toISOString(),
      },
      updatedAt: Date.now(),
      version: "1",
    };
    const previousKey = {
      keys: new Map([[SESSION_CACHE_PREVIOUS_VERSION, SESSION_CACHE_PREVIOUS_SECRET]]),
      currentVersion: SESSION_CACHE_PREVIOUS_VERSION,
    };
    const previousJwe = await reference.crypto.symmetricEncodeJWT(
      sessionData,
      previousKey,
      "better-auth-session",
      300,
    );
    // Remove the row: only the previous-key JWE cache can satisfy the read.
    expect(await deleteSessionRow(s, token)).toBe(1);
    const prevRead = await withExplicitCookies(
      s.b,
      "/get-session",
      `${sessionCookie.pair}; better-auth.session_data=${previousJwe}`,
    );
    expect(prevRead.status).toBe(200);
    expect(
      (objectBody(prevRead).session as Record<string, unknown>).token,
    ).toBe(token);

    // Legacy-secret JWE issued by pinned reference (string secret encodes
    // with the legacy secret, matching pre-rotation tokens).
    const legacyJwe = await reference.crypto.symmetricEncodeJWT(
      sessionData,
      SESSION_CACHE_LEGACY_SECRET,
      "better-auth-session",
      300,
    );
    const legacyRead = await withExplicitCookies(
      s.b,
      "/get-session",
      `${sessionCookie.pair}; better-auth.session_data=${legacyJwe}`,
    );
    expect(legacyRead.status).toBe(200);
    expect(
      (objectBody(legacyRead).session as Record<string, unknown>).token,
    ).toBe(token);
    expect(nowSeconds).toBeGreaterThan(0);
  });

  await runPair(sessionCacheRetiredProfile, async (s) => {
    const email = `retired-${randomBytes(4).toString("hex")}@example.test`;
    const password = "RetiredPass1!";
    const signup = await signUp(s.a, s.profile.origin, {
      name: "Retired User",
      email,
      password,
    });
    expect(signup.status).toBe(200);
    const token = String(objectBody(signup).token);
    const sessionCookie = cookieParts(
      findCookie(signup.cookies, "better-auth.session_token"),
    );
    const reference = await pinnedReference();
    const sessionData = {
      session: {
        id: "synthetic-session-id-0001",
        token,
        userId: "synthetic-user-id-0001",
        expiresAt: new Date(Date.now() + 3600_000).toISOString(),
        createdAt: new Date().toISOString(),
        updatedAt: new Date().toISOString(),
      },
      user: {
        id: "synthetic-user-id-0001",
        name: "Retired User",
        email,
        emailVerified: false,
        createdAt: new Date().toISOString(),
        updatedAt: new Date().toISOString(),
      },
      updatedAt: Date.now(),
      version: "1",
    };
    const previousKey = {
      keys: new Map([[SESSION_CACHE_PREVIOUS_VERSION, SESSION_CACHE_PREVIOUS_SECRET]]),
      currentVersion: SESSION_CACHE_PREVIOUS_VERSION,
    };
    const previousJwe = await reference.crypto.symmetricEncodeJWT(
      sessionData,
      previousKey,
      "better-auth-session",
      300,
    );
    expect(await deleteSessionRow(s, token)).toBe(1);
    const retiredRead = await withExplicitCookies(
      s.b,
      "/get-session",
      `${sessionCookie.pair}; better-auth.session_data=${previousJwe}`,
    );
    expect(retiredRead.status).toBe(200);
    expect(retiredRead.body).toBeNull();
    expectExpiredCookies(retiredRead.cookies, [
      "better-auth.session_token",
      "better-auth.session_data",
    ]);
  });
});

it("interoperates account data cookies with the pinned reference salt and chunks", async () => {
  await runPair(sessionCacheAccountProfile, async (s) => {
    const email = `account-${randomBytes(4).toString("hex")}@example.test`;
    const password = "AccountPass1!";
    const signup = await signUp(s.a, s.profile.origin, {
      name: "Account User",
      email,
      password,
    });
    expect(signup.status, signup.text).toBe(200);
    const signupBody = objectBody(signup);
    const userId = String(
      (signupBody.user as Record<string, unknown>).id,
    );
    const sessionToken = String(signupBody.token);
    const sessionCookies = signup.cookies;

    const account = {
      id: "synthetic-account-id-1",
      accountId: "synthetic-provider-account-1",
      providerId: "github",
      userId,
      accessToken: "synthetic-account-access-token-1",
      refreshToken: "synthetic-account-refresh-token-1",
      scope: "read:user",
      nested: { keep: true },
    };
    const setA = (await s.a.direct("accountCookie.set", {
      data: account,
    })) as { headers: string[] };
    expect(setA.headers.length).toBeGreaterThanOrEqual(1);
    const accountCookieA = cookieParts(setA.headers[0]!);
    expect(accountCookieA.name).toBe("better-auth.account_data");
    expect(accountCookieA.attributes).toContain("max-age=120");
    expect(accountCookieA.attributes).toContain("httponly");
    expect(accountCookieA.hasValue).toBe(true);
    const readB = await s.b.direct("accountCookie.get", {
      cookie: accountCookieA.pair,
    });
    expect(stripAccountClaims(readB)).toEqual(account);

    // Account cookie is a JWE with the account salt, not the session salt.
    const reference = await pinnedReference();
    const keyConfig = referenceKeyConfig(s.profile.keys);
    const decryptedAccount = await reference.crypto.symmetricDecodeJWT(
      accountCookieA.value,
      keyConfig,
      "better-auth-account",
    );
    expect(decryptedAccount).not.toBeNull();
    expect(
      await reference.crypto.symmetricDecodeJWT(
        accountCookieA.value,
        keyConfig,
        "better-auth-session",
      ),
    ).toBeNull();

    // Reverse direction and chunked account data.
    const bigAccount = {
      ...account,
      id: "synthetic-account-id-2",
      payload: "z".repeat(3600),
    };
    const setB = (await s.b.direct("accountCookie.set", {
      data: bigAccount,
    })) as { headers: string[] };
    expect(setB.headers.length).toBeGreaterThanOrEqual(2);
    for (const header of setB.headers) {
      expect(header.length).toBeLessThanOrEqual(4050);
    }
    const names = setB.headers.map((header) => cookieParts(header).name);
    expect(names[0]).toBe("better-auth.account_data.0");
    expect(names[1]).toBe("better-auth.account_data.1");
    const chunkHeader = setB.headers
      .map(cookieParts)
      .filter((cookie) => cookie.hasValue)
      .map((cookie) => cookie.pair)
      .join("; ");
    expect(
      stripAccountClaims(
        await s.a.direct("accountCookie.get", { cookie: chunkHeader }),
      ),
    ).toEqual(bigAccount);

    // A matching account cookie is re-issued by session cache sync.
    const syncCookie = `${cookieHeaderFrom(sessionCookies)}; ${accountCookieA.pair}`;
    const synced = await withExplicitCookies(
      s.b,
      "/get-session?disableCookieCache=true",
      syncCookie,
    );
    expect(synced.status, synced.text).toBe(200);
    expect(objectBody(synced).session).toBeDefined();
    const syncedAccount = synced.cookies
      .map(cookieParts)
      .find(
        (cookie) =>
          cookie.name === "better-auth.account_data" && cookie.hasValue,
      );
    expect(syncedAccount, "missing synced account cookie").toBeDefined();
    expect(syncedAccount!.attributes).toContain("max-age=120");

    // A mismatched-user account cookie is expired and its chunks cleaned.
    const mismatchSet = (await s.b.direct("accountCookie.set", {
      data: { ...bigAccount, userId: "other-user-id" },
    })) as { headers: string[] };
    const mismatchChunkHeader = mismatchSet.headers
      .map(cookieParts)
      .filter((cookie) => cookie.hasValue)
      .map((cookie) => cookie.pair)
      .join("; ");
    const mismatched = await withExplicitCookies(
      s.b,
      "/get-session?disableCookieCache=true",
      `${cookieHeaderFrom(sessionCookies)}; ${mismatchChunkHeader}`,
    );
    expect(mismatched.status, mismatched.text).toBe(200);
    expectHasExpiredCookie(mismatched.cookies, "better-auth.account_data");
    expectHasExpiredCookie(
      mismatched.cookies,
      "better-auth.account_data.0",
    );
    expectHasExpiredCookie(
      mismatched.cookies,
      "better-auth.account_data.1",
    );
    expect(
      mismatched.cookies.some(
        (header) =>
          cookieParts(header).name === "better-auth.account_data" &&
          cookieParts(header).hasValue,
      ),
    ).toBe(false);

    // Revoking all sessions expires account data chunks alongside session data.
    const revokeCookies = `${cookieHeaderFrom(sessionCookies)}; ${chunkHeader}`;
    const revoked = await jsonPost(
      s.profile.origin,
      s.a,
      "/revoke-sessions",
      {},
      { cookie: revokeCookies },
    );
    expect(revoked.status, revoked.text).toBe(200);
    expect(revoked.body).toEqual({ status: true });
    expectHasExpiredCookie(revoked.cookies, "better-auth.account_data");
    expectHasExpiredCookie(revoked.cookies, "better-auth.account_data.0");
    expectHasExpiredCookie(revoked.cookies, "better-auth.account_data.1");
    expect(revoked.text).not.toContain(sessionToken);
  });
});

it("account_data cookie maxAge zero expires immediately with now JWT lifetime", async () => {
  {
    const profile = sessionCacheAccountZeroMaxAgeProfile;
    await runPair(profile, async (s) => {
      const account = {
        id: "zero-account-id",
        accountId: "zero-provider-account",
        providerId: "github",
        userId: "zero-user-id",
        accessToken: "zero-access-token",
        scope: "read:user",
      };
      const set = (await s.a.direct("accountCookie.set", {
        data: account,
      })) as { headers: string[] };
      expect(set.headers.length).toBeGreaterThanOrEqual(1);
      const cookie = cookieParts(set.headers[0]!);
      expect(cookie.name).toBe("better-auth.account_data");
      expect(cookie.hasValue).toBe(true);
      expect(cookie.attributes).toContain("max-age=0");
      expect(cookie.attributes).toContain("httponly");
      const reference = await pinnedReference();
      const keyConfig = referenceKeyConfig(s.profile.keys);
      const decoded = (await reference.crypto.symmetricDecodeJWT(
        cookie.value,
        keyConfig,
        "better-auth-account",
      )) as { exp?: number; iat?: number; userId?: string } | null;
      expect(decoded).not.toBeNull();
      expect(decoded!.userId).toBe("zero-user-id");
      const now = Math.floor(Date.now() / 1000);
      expect(typeof decoded!.exp).toBe("number");
      expect(decoded!.exp!).toBeGreaterThanOrEqual(now - 2);
      expect(decoded!.exp!).toBeLessThanOrEqual(now + 2);
      expect(decoded!.exp!).toBe(decoded!.iat!);
      // The reference decryptor accepts the token within its 15s clock
      // tolerance just like upstream jwtDecrypt, while the browser cookie
      // expires immediately via Max-Age=0.
      const read = await s.b.direct("accountCookie.get", {
        cookie: cookie.pair,
      });
      expect((read as { userId?: string } | null)?.userId).toBe("zero-user-id");
    });
  }
}, { timeout: 240_000 });

it("honors custom cookie names, prefixes, paths and cache lifetime", async () => {
  await runPair(sessionCacheCustomCookiesProfile, async (s) => {
    const email = `custom-${randomBytes(4).toString("hex")}@example.test`;
    const password = "CustomPass1!";
    const signup = await signUp(s.a, s.profile.origin, {
      name: "Custom Cookie User",
      email,
      password,
    });
    expect(signup.status, signup.text).toBe(200);
    const tokenCookie = cookieParts(
      findCookie(signup.cookies, "custom-auth.session_token"),
    );
    const dataCookie = cookieParts(
      findCookie(signup.cookies, "custom-auth.session_data"),
    );
    expect(tokenCookie.attributes).toContain("path=/auth");
    expect(tokenCookie.attributes).toContain("samesite=strict");
    expect(dataCookie.attributes).toContain("path=/cache");
    expect(dataCookie.attributes).toContain("max-age=180");
    const token = String(objectBody(signup).token);
    const cookie = cookieHeaderFrom(signup.cookies);
    expect(await deleteSessionRow(s, token)).toBe(1);
    await expectCachedSessionRead(s, cookie, token, email);
  });
});

it("rejects invalid session cache startup configuration without leaking secrets", async () => {
  const hosts = await ensureBloodHosts();
  const secret = "synthetic-session-cache-startup-secret-0123456789";
  const databaseUrl =
    "postgresql://postgres:synthetic-startup-password@127.0.0.1:1/unused";
  const baseLines = (extra: string[]): string =>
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
      'authority = "postgres"',
      ...extra,
      "",
      "[auth.features]",
      "email_and_password = true",
      "email_verification = false",
      "session_cache = true",
      "",
    ].join("\n");
  const cases: Array<{ name: string; toml: string }> = [
    {
      name: "enabled mismatch",
      toml: baseLines(["", "[auth.session_cache]", "enabled = false"]),
    },
    {
      name: "invalid strategy",
      toml: baseLines([
        "",
        "[auth.session_cache]",
        "enabled = true",
        'strategy = "bogus"',
      ]),
    },
    {
      name: "zero max age",
      toml: baseLines([
        "",
        "[auth.session_cache]",
        "enabled = true",
        "max_age = 0",
      ]),
    },
    {
      name: "invalid refresh mode",
      toml: baseLines([
        "",
        "[auth.session_cache]",
        "enabled = true",
        'refresh_cache = "sometimes"',
      ]),
    },
    {
      name: "update age without custom refresh",
      toml: baseLines([
        "",
        "[auth.session_cache]",
        "enabled = true",
        'refresh_cache = "disabled"',
        "refresh_cache_update_age = 10",
      ]),
    },
    {
      name: "invalid cookie attributes",
      toml: baseLines([
        "",
        "[auth.session_cache]",
        "enabled = true",
        "",
        "[auth.cookies.session_data]",
        'same_site = "sideways"',
      ]),
    },
    {
      name: "invalid account store flag",
      toml: baseLines([
        "",
        "[auth.session_cache]",
        "enabled = true",
        "",
        "[auth.account]",
        'store_account_cookie = "yes"',
      ]),
    },
  ];
  await mkdir("/tmp/opencode", { recursive: true });
  for (const testCase of cases) {
    const directory = await mkdtemp(
      `/tmp/opencode/session-cache-startup-${testCase.name.replace(/[^a-z]+/g, "-")}-`,
    );
    try {
      const configPath = join(directory, "config.toml");
      await writeFile(configPath, testCase.toml, { encoding: "utf8", mode: 0o600 });
      const result = await new Promise<{ exitCode: number | null; stderr: string }>(
        (resolve, reject) => {
          const child = spawn(hosts.server, ["serve", configPath], {
            cwd: process.cwd(),
            env: {
              ...process.env,
              BETTER_AUTH_URL: "http://127.0.0.1:4317",
              BETTER_AUTH_SECRET: secret,
              DATABASE_URL: databaseUrl,
            },
            stdio: ["ignore", "pipe", "pipe"],
          });
          let stderr = "";
          child.stderr.on("data", (chunk: Buffer) => {
            stderr = `${stderr}${chunk.toString("utf8")}`.slice(-8192);
          });
          const timer = setTimeout(() => {
            child.kill("SIGKILL");
            reject(new Error(`Timed out waiting for ${testCase.name}`));
          }, 10_000);
          child.once("error", (error) => {
            clearTimeout(timer);
            reject(error);
          });
          child.once("exit", (code) => {
            clearTimeout(timer);
            resolve({ exitCode: code, stderr });
          });
        },
      );
      expect(result.exitCode, testCase.name).not.toBe(0);
      expect(result.stderr).toContain("invalid_config");
      expect(result.stderr).not.toContain(secret);
      expect(result.stderr).not.toContain(databaseUrl);
      expect(result.stderr).not.toContain("synthetic-startup-password");
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  }
}, { timeout: 240_000 });

it(
  "matches upstream bodyless Content-Length: 0 and chunked empty streams",
  async () => {
    await runPair(sessionCacheProfile, async (s) => {
      const origin = s.profile.origin;
      const originHost = new URL(origin).host;
      const password = "BodylessPass1!";
      for (const [label, side, peerUrl] of [
        ["a", s.a, s.urls.a],
        ["b", s.b, s.urls.b],
      ] as const) {
        const email = `bodyless-${label}-${randomBytes(4).toString("hex")}@example.test`;
        const signup = await signUp(side, origin, {
          name: "Bodyless User",
          email,
          password,
        });
        expect(signup.status, signup.text).toBe(200);
        const token = String(objectBody(signup).token);
        const cookie = cookieHeaderFrom(signup.cookies);

        // GET with a stray Content-Type has no body stream -> 200.
        const getStray = await rawHttpExchange(
          peerUrl,
          rawRequestLines([
            "GET /api/auth/get-session HTTP/1.1",
            `Host: ${originHost}`,
            "Connection: close",
            "Content-Type: application/json",
            `Cookie: ${cookie}`,
          ]),
        );
        expect(getStray.status).toBe(200);
        expect(getStray.body).toContain(token);

        // Chunked empty body is a non-null stream; JSON parsing rejects it.
        const chunkedHead = [
          "POST /api/auth/revoke-sessions HTTP/1.1",
          `Host: ${originHost}`,
          "Connection: close",
          `Origin: ${origin}`,
          "Content-Type: application/json",
          "Transfer-Encoding: chunked",
          `Cookie: ${cookie}`,
        ].join("\r\n");
        const chunkedEmpty = await rawHttpExchange(
          peerUrl,
          `${chunkedHead}\r\n\r\n0\r\n\r\n`,
        );
        expect(chunkedEmpty.status).toBe(400);
        expect(JSON.parse(chunkedEmpty.body)).toEqual({
          message: "Invalid JSON in request body",
          code: "BAD_REQUEST",
        });
        expect(await sessionCount(s, token)).toBe(1);

        // Content-Length: 0 is bodyless even with Content-Type JSON -> 200.
        const contentLengthZero = await rawHttpExchange(
          peerUrl,
          rawRequestLines([
            "POST /api/auth/revoke-sessions HTTP/1.1",
            `Host: ${originHost}`,
            "Connection: close",
            `Origin: ${origin}`,
            "Content-Type: application/json",
            "Content-Length: 0",
            `Cookie: ${cookie}`,
          ]),
        );
        expect(contentLengthZero.status).toBe(200);
        expect(JSON.parse(contentLengthZero.body)).toEqual({ status: true });
        expect(await sessionCount(s, token)).toBe(0);
      }
    });
  },
  { timeout: 240_000 },
);

it(
  "covers cache strategies, deferred refresh, states and issuers matrix",
  async () => {
    const strategies = ["off", "compact", "jwt", "jwe"] as const;
    for (const strategy of strategies) {
      for (const deferred of [false, true]) {
        const enabled = strategy !== "off";
        const cacheStrategy = strategy as SessionCacheStrategy;
        const profile = sessionCacheProfileFor({
          id: `session-cache-matrix-${strategy}-${deferred ? "deferred" : "eager"}`,
          cookieCache: {
            enabled,
            strategy: enabled ? cacheStrategy : "compact",
            maxAge: 300,
            version: "1",
            refreshCache: false,
          },
          deferSessionRefresh: deferred,
        });
        await runPair(profile, async (s) => {
          const origin = s.profile.origin;
          const password = "MatrixPass1!";
          const assertIssued = async (
            sent: Sent,
            expectedToken: string,
            expectedEmail: string,
          ): Promise<void> => {
            expect(sent.status, sent.text).toBe(200);
            if (!enabled) {
              expect(
                sent.cookies.some((header) =>
                  cookieParts(header).name.startsWith(
                    "better-auth.session_data",
                  ),
                ),
              ).toBe(false);
              return;
            }
            const dataCookie = cookieParts(
              findCookie(sent.cookies, "better-auth.session_data"),
            );
            expect(dataCookie.hasValue).toBe(true);
            expect(dataCookie.attributes).toContain("max-age=300");
            const payload = await verifyCacheValue(
              dataCookie.value,
              cacheStrategy,
              s.profile,
            );
            expect((payload.session as Record<string, unknown>).token).toBe(
              expectedToken,
            );
            expect((payload.user as Record<string, unknown>).email).toBe(
              expectedEmail,
            );
            await expectCacheDecode(
              s.a,
              dataCookie.value,
              expectedToken,
              expectedEmail,
            );
            await expectCacheDecode(
              s.b,
              dataCookie.value,
              expectedToken,
              expectedEmail,
            );
          };
          const expectValidRead = async (
            cookie: string,
            token: string,
          ): Promise<void> => {
            const read = await withExplicitCookies(
              s.b,
              "/get-session",
              cookie,
            );
            expect(read.status).toBe(200);
            expectCacheHeaders(read);
            expect(
              (objectBody(read).session as Record<string, unknown>).token,
            ).toBe(token);
          };
          const expectCachedStateRead = async (
            cookie: string,
            token: string,
          ): Promise<void> => {
            const read = await withExplicitCookies(
              s.b,
              "/get-session",
              cookie,
            );
            expect(read.status).toBe(200);
            expectCacheHeaders(read);
            if (enabled) {
              expect(
                (objectBody(read).session as Record<string, unknown>).token,
              ).toBe(token);
            } else {
              expect(read.body).toBeNull();
            }
          };
          const expectBypassNull = async (cookie: string): Promise<void> => {
            const bypass = await withExplicitCookies(
              s.b,
              "/get-session?disableCookieCache=true",
              cookie,
            );
            expect(bypass.status).toBe(200);
            expect(bypass.body).toBeNull();
            expectCacheHeaders(bypass);
            expectExpiredCookies(bypass.cookies, [
              "better-auth.session_token",
              "better-auth.session_data",
              "better-auth.dont_remember",
            ]);
          };
          const expectSensitiveUnauthorized = async (
            cookie: string,
          ): Promise<void> => {
            const response = await jsonPost(
              origin,
              s.b,
              "/revoke-sessions",
              {},
              { cookie },
            );
            expect(response.status).toBe(401);
            expect(response.body).toEqual({
              message: "Unauthorized",
              code: "UNAUTHORIZED",
            });
          };

          // Issuer 1: sign-up autoSignIn, valid/expired/revoked.
          const signupEmail = `matrix-signup-${randomBytes(4).toString("hex")}@example.test`;
          const signup = await signUp(s.a, origin, {
            name: "Matrix Signup",
            email: signupEmail,
            password,
          });
          const signupToken = String(objectBody(signup).token);
          const signupCookie = cookieHeaderFrom(signup.cookies);
          await assertIssued(signup, signupToken, signupEmail);
          await expectValidRead(signupCookie, signupToken);
          await setSessionExpired(s, signupToken);
          await expectCachedStateRead(signupCookie, signupToken);
          await expectBypassNull(signupCookie);
          // Deferred GET cleanup intentionally keeps the expired row for POST.
          expect(await sessionCount(s, signupToken)).toBe(deferred ? 1 : 0);

          const signupRevokeEmail = `matrix-signup-revoke-${randomBytes(4).toString("hex")}@example.test`;
          const signupRevoke = await signUp(s.a, origin, {
            name: "Matrix Signup Revoke",
            email: signupRevokeEmail,
            password,
          });
          const signupRevokeToken = String(objectBody(signupRevoke).token);
          const signupRevokeCookie = cookieHeaderFrom(signupRevoke.cookies);
          await assertIssued(
            signupRevoke,
            signupRevokeToken,
            signupRevokeEmail,
          );
          const revokedSignup = await jsonPost(
            origin,
            s.b,
            "/revoke-sessions",
            {},
            { cookie: signupRevokeCookie },
          );
          expect(revokedSignup.status, revokedSignup.text).toBe(200);
          expect(revokedSignup.body).toEqual({ status: true });
          await expectCachedStateRead(
            signupRevokeCookie,
            signupRevokeToken,
          );
          await expectSensitiveUnauthorized(signupRevokeCookie);
          await expectBypassNull(signupRevokeCookie);
          expect(await sessionCount(s, signupRevokeToken)).toBe(0);

          // Issuer 2: sign-in, valid/expired/revoked.
          const signinEmail = `matrix-signin-${randomBytes(4).toString("hex")}@example.test`;
          const seeded = await signUp(s.a, origin, {
            name: "Matrix Signin",
            email: signinEmail,
            password,
          });
          expect(seeded.status, seeded.text).toBe(200);

          const firstSignin = await signIn(
            s.a,
            origin,
            signinEmail,
            password,
            { credentials: "omit" },
          );
          const firstToken = String(objectBody(firstSignin).token);
          const firstCookie = cookieHeaderFrom(firstSignin.cookies);
          await assertIssued(firstSignin, firstToken, signinEmail);
          await expectValidRead(firstCookie, firstToken);
          await setSessionExpired(s, firstToken);
          await expectCachedStateRead(firstCookie, firstToken);
          await expectBypassNull(firstCookie);
          expect(await sessionCount(s, firstToken)).toBe(deferred ? 1 : 0);

          const revokeLogin = await signIn(
            s.a,
            origin,
            signinEmail,
            password,
            { credentials: "omit" },
          );
          const revokeToken = String(objectBody(revokeLogin).token);
          const revokeCookie = cookieHeaderFrom(revokeLogin.cookies);
          await assertIssued(revokeLogin, revokeToken, signinEmail);
          const revokedSignin = await jsonPost(
            origin,
            s.b,
            "/revoke-sessions",
            {},
            { cookie: revokeCookie },
          );
          expect(revokedSignin.status, revokedSignin.text).toBe(200);
          expect(revokedSignin.body).toEqual({ status: true });
          await expectCachedStateRead(revokeCookie, revokeToken);
          await expectSensitiveUnauthorized(revokeCookie);
          await expectBypassNull(revokeCookie);
          expect(await sessionCount(s, revokeToken)).toBe(0);

          // Deferred refresh on/off with both GET and POST semantics.
          const deferredLogin = await signIn(
            s.a,
            origin,
            signinEmail,
            password,
            { credentials: "omit" },
          );
          const deferredToken = String(objectBody(deferredLogin).token);
          const deferredCookie = cookieHeaderFrom(deferredLogin.cookies);
          const deferredTokenOnly = cookieParts(
            findCookie(deferredLogin.cookies, "better-auth.session_token"),
          ).pair;
          await assertIssued(deferredLogin, deferredToken, signinEmail);
          await setSessionDue(s, deferredToken);
          const dueResult = await s.db.query<{ expires_at: Date }>(
            `SELECT "expiresAt" AS expires_at FROM "session" WHERE "token" = $1`,
            [deferredToken],
          );
          const dueExpiry = new Date(dueResult.rows[0]!.expires_at).getTime();
          const deferredGet = await withExplicitCookies(
            s.b,
            "/get-session?disableCookieCache=true",
            deferredCookie,
          );
          expect(deferredGet.status, deferredGet.text).toBe(200);
          expectCacheHeaders(deferredGet);
          const hasDataCookie = (cookies: string[]): boolean =>
            cookies.some(
              (header) =>
                cookieParts(header).name.startsWith(
                  "better-auth.session_data",
                ) && cookieParts(header).hasValue,
            );
          if (deferred) {
            const getBody = objectBody(deferredGet);
            expect(Object.keys(getBody)).toEqual([
              "session",
              "user",
              "needsRefresh",
            ]);
            expect(getBody.needsRefresh).toBe(true);
            const afterGet = await s.db.query<{ expires_at: Date }>(
              `SELECT "expiresAt" AS expires_at FROM "session" WHERE "token" = $1`,
              [deferredToken],
            );
            expect(new Date(afterGet.rows[0]!.expires_at).getTime()).toBe(
              dueExpiry,
            );
            if (enabled) {
              expect(hasDataCookie(deferredGet.cookies)).toBe(true);
            } else {
              expect(deferredGet.cookies).toEqual([]);
            }
            const deferredPost = await jsonPost(
              origin,
              s.b,
              "/get-session",
              {},
              { cookie: deferredTokenOnly },
            );
            expect(deferredPost.status, deferredPost.text).toBe(200);
            expectCacheHeaders(deferredPost);
            expect(Object.keys(objectBody(deferredPost))).toEqual([
              "session",
              "user",
            ]);
            const postExpiry = new Date(
              String(
                (objectBody(deferredPost).session as Record<string, unknown>)
                  .expiresAt,
              ),
            ).getTime();
            expect(postExpiry).toBeGreaterThan(dueExpiry);
            expect(
              deferredPost.cookies.some(
                (header) =>
                  cookieParts(header).name === "better-auth.session_token" &&
                  cookieParts(header).hasValue,
              ),
            ).toBe(true);
            if (enabled) {
              expect(hasDataCookie(deferredPost.cookies)).toBe(true);
            } else {
              expect(hasDataCookie(deferredPost.cookies)).toBe(false);
            }
          } else {
            const getBody = objectBody(deferredGet);
            expect(Object.keys(getBody)).toEqual(["session", "user"]);
            expect(getBody.needsRefresh).toBeUndefined();
            const refreshedExpiry = new Date(
              String(
                (getBody.session as Record<string, unknown>).expiresAt,
              ),
            ).getTime();
            expect(refreshedExpiry).toBeGreaterThan(dueExpiry);
            expect(
              deferredGet.cookies.some(
                (header) =>
                  cookieParts(header).name === "better-auth.session_token" &&
                  cookieParts(header).hasValue,
              ),
            ).toBe(true);
            if (enabled) {
              expect(hasDataCookie(deferredGet.cookies)).toBe(true);
            } else {
              expect(hasDataCookie(deferredGet.cookies)).toBe(false);
            }
            const postRejected = await jsonPost(
              origin,
              s.b,
              "/get-session",
              {},
              { cookie: deferredTokenOnly },
            );
            expect(postRejected.status).toBe(405);
          }

          // Remember-me TTLs and session-only cookies for both issuers'
          // sign-in path (sign-up default remember=true is asserted above).
          const rememberFalse = await signIn(
            s.a,
            origin,
            signinEmail,
            password,
            { rememberMe: false, credentials: "omit" },
          );
          expect(rememberFalse.status, rememberFalse.text).toBe(200);
          const rememberFalseSession = cookieParts(
            findCookie(rememberFalse.cookies, "better-auth.session_token"),
          );
          expect(
            rememberFalseSession.attributes.some((attribute) =>
              attribute.startsWith("max-age"),
            ),
          ).toBe(false);
          if (enabled) {
            const data = cookieParts(
              findCookie(rememberFalse.cookies, "better-auth.session_data"),
            );
            expect(data.hasValue).toBe(true);
            expect(
              data.attributes.some((attribute) =>
                attribute.startsWith("max-age"),
              ),
            ).toBe(false);
            const payload = await verifyCacheValue(
              data.value,
              cacheStrategy,
              s.profile,
            );
            const delta = payload.expiresAt - Date.now();
            if (strategy === "compact") {
              expect(delta).toBeGreaterThan(50_000);
              expect(delta).toBeLessThan(70_000);
            } else {
              expect(delta).toBeGreaterThan(290_000);
              expect(delta).toBeLessThan(310_000);
            }
          } else {
            expect(hasDataCookie(rememberFalse.cookies)).toBe(false);
          }

          const rememberTrue = await signIn(
            s.a,
            origin,
            signinEmail,
            password,
            { rememberMe: true, credentials: "omit" },
          );
          expect(rememberTrue.status, rememberTrue.text).toBe(200);
          const rememberTrueSession = cookieParts(
            findCookie(rememberTrue.cookies, "better-auth.session_token"),
          );
          expect(rememberTrueSession.attributes).toContain("max-age=3600");
          if (enabled) {
            const data = cookieParts(
              findCookie(rememberTrue.cookies, "better-auth.session_data"),
            );
            expect(data.hasValue).toBe(true);
            expect(data.attributes).toContain("max-age=300");
            const payload = await verifyCacheValue(
              data.value,
              cacheStrategy,
              s.profile,
            );
            const delta = payload.expiresAt - Date.now();
            expect(delta).toBeGreaterThan(290_000);
            expect(delta).toBeLessThan(310_000);
          } else {
            expect(hasDataCookie(rememberTrue.cookies)).toBe(false);
          }
        });
      }
    }
  },
  { timeout: 600_000 },
);

it(
  "falls back to 60/300 TTL when session_data cookie max age is zero",
  async () => {
    for (const strategy of ["jwt", "jwe"] as const) {
      const profile = sessionCacheProfileFor({
        id: `session-cache-zero-max-age-${strategy}`,
        cookieCache: {
          enabled: true,
          strategy,
          maxAge: 300,
          version: "1",
          refreshCache: false,
        },
        advanced: {
          cookies: {
            session_data: {
              attributes: { maxAge: 0 },
            },
          },
        },
      });
      await runPair(profile, async (s) => {
        const email = `zero-max-age-${randomBytes(4).toString("hex")}@example.test`;
        const password = "ZeroMaxAgePass1!";
        const signup = await signUp(s.a, s.profile.origin, {
          name: "Zero Max Age User",
          email,
          password,
        });
        expect(signup.status, signup.text).toBe(200);
        const login = await signIn(
          s.a,
          s.profile.origin,
          email,
          password,
          { rememberMe: true, credentials: "omit" },
        );
        expect(login.status, login.text).toBe(200);
        const data = cookieParts(
          findCookie(login.cookies, "better-auth.session_data"),
        );
        expect(data.hasValue).toBe(true);
        expect(data.attributes).toContain("max-age=0");
        const payload = await verifyCacheValue(
          data.value,
          strategy,
          s.profile,
        );
        const delta = payload.expiresAt - Date.now();
        expect(delta).toBeGreaterThan(290_000);
        expect(delta).toBeLessThan(310_000);

        const nonRemember = await signIn(
          s.a,
          s.profile.origin,
          email,
          password,
          { rememberMe: false, credentials: "omit" },
        );
        expect(nonRemember.status, nonRemember.text).toBe(200);
        const nonRememberData = cookieParts(
          findCookie(nonRemember.cookies, "better-auth.session_data"),
        );
        expect(
          nonRememberData.attributes.some((attribute) =>
            attribute.startsWith("max-age"),
          ),
        ).toBe(false);
      });
    }
  },
  { timeout: 240_000 },
);

it(
  "supports typed direct session list and revocation parity",
  async () => {
    await runPair(sessionCacheProfile, async (s) => {
      const origin = s.profile.origin;
      const password = "DirectPass1!";
      for (const [label, side] of [
        ["a", s.a],
        ["b", s.b],
      ] as const) {
        const email = `direct-${label}-${randomBytes(4).toString("hex")}@example.test`;
        const signup = await signUp(side, origin, {
          name: "Direct User",
          email,
          password,
        });
        expect(signup.status, signup.text).toBe(200);
        const seedToken = String(objectBody(signup).token);
        const first = await signIn(side, origin, email, password, {
          credentials: "omit",
        });
        const second = await signIn(side, origin, email, password, {
          credentials: "omit",
        });
        expect(first.status, first.text).toBe(200);
        expect(second.status, second.text).toBe(200);
        const firstToken = String(objectBody(first).token);
        const secondToken = String(objectBody(second).token);
        const firstCookie = cookieParts(
          findCookie(first.cookies, "better-auth.session_token"),
        ).pair;
        const listed = (await side.direct("listSessions", {
          headers: { cookie: firstCookie },
        })) as Array<Record<string, unknown>>;
        expect(Array.isArray(listed)).toBe(true);
        const listedTokens = listed.map((row) => String(row.token));
        expect(listedTokens).toContain(seedToken);
        expect(listedTokens).toContain(firstToken);
        expect(listedTokens).toContain(secondToken);

        const revokedOne = await side.direct("revokeSession", {
          headers: { cookie: firstCookie },
          body: { token: secondToken },
        });
        expect(revokedOne).toEqual({ status: true });
        expect(await sessionCount(s, secondToken)).toBe(0);

        const third = await signIn(side, origin, email, password, {
          credentials: "omit",
        });
        expect(third.status, third.text).toBe(200);
        const thirdToken = String(objectBody(third).token);
        const revokedOthers = await side.direct("revokeOtherSessions", {
          headers: { cookie: firstCookie },
        });
        expect(revokedOthers).toEqual({ status: true });
        expect(await sessionCount(s, thirdToken)).toBe(0);
        expect(await sessionCount(s, firstToken)).toBe(1);

        const revokedAll = await side.direct("revokeSessions", {
          headers: { cookie: firstCookie },
        });
        expect(revokedAll).toEqual({ status: true });
        expect(await sessionCount(s, firstToken)).toBe(0);
        expect(await sessionCount(s, seedToken)).toBe(0);

        const staleLogin = await signIn(side, origin, email, password, {
          credentials: "omit",
        });
        expect(staleLogin.status, staleLogin.text).toBe(200);
        const staleToken = String(objectBody(staleLogin).token);
        const staleCookie = cookieParts(
          findCookie(staleLogin.cookies, "better-auth.session_token"),
        ).pair;
        await s.db.query(
          `UPDATE "session"
              SET "createdAt" = now() - interval '120 seconds'
            WHERE "token" = $1`,
          [staleToken],
        );
        const httpStale = await withExplicitCookies(
          side,
          "/list-sessions?disableCookieCache=true",
          staleCookie,
        );
        expect(httpStale.status).toBe(403);
        expect(httpStale.body).toEqual({
          message: "Session is not fresh",
          code: "SESSION_NOT_FRESH",
        });
        const directStale = await captureDirectError(() =>
          side.direct("listSessions", {
            headers: { cookie: staleCookie },
          }),
        );
        expect(directStale.message.toLowerCase()).toContain("not fresh");

        const anonymous = await captureDirectError(() =>
          side.direct("listSessions", { headers: {} }),
        );
        expect(anonymous.message.toLowerCase()).toContain("unauthorized");
      }
    });
  },
  { timeout: 300_000 },
);

it("maps session cache options and rejects unsupported profile combinations", () => {
  const toml = renderBloodHostConfig(sessionCacheProfile);
  expect(toml).toContain("session_cache = true");
  expect(toml).toContain('strategy = "compact"');
  expect(toml).toContain("max_age = 300");
  expect(toml).toContain('version = "1"');
  expect(toml).toContain("refresh_cache = \"disabled\"");
  expect(toml).toContain("session_defer_refresh = false");

  const customToml = renderBloodHostConfig(sessionCacheCustomCookiesProfile);
  expect(customToml).toContain('session_token_name = "custom-auth.session_token"');
  expect(customToml).toContain('session_data_name = "custom-auth.session_data"');
  expect(customToml).toContain('account_data_name = "custom-auth.account_data"');
  expect(customToml).toContain('dont_remember_name = "custom-auth.dont_remember"');
  expect(customToml).toContain('[auth.cookies.session_data]');
  expect(customToml).toContain('path = "/cache"');
  expect(customToml).toContain('same_site = "strict"');
  expect(customToml).toContain("max_age = 180");

  const base = sessionCacheProfile.options as Record<string, unknown>;
  const withSession = (patch: Record<string, unknown>): Profile => ({
    ...sessionCacheProfile,
    options: {
      ...base,
      session: {
        ...(base.session as Record<string, unknown>),
        ...patch,
      },
    } as Profile["options"],
  });
  expect(() =>
    renderBloodHostConfig(
      withSession({
        cookieCache: { enabled: true, strategy: "compact", signer: "custom" },
      }),
    ),
  ).toThrow(/cookieCache|signer|unsupported/i);
  expect(() =>
    renderBloodHostConfig(
      withSession({
        cookieCache: { enabled: true, strategy: "unknown" },
      }),
    ),
  ).toThrow(/strategy/i);
  expect(() =>
    renderBloodHostConfig(
      withSession({
        cookieCache: { enabled: true, maxAge: 0 },
      }),
    ),
  ).toThrow(/maxAge/i);
  expect(() =>
    renderBloodHostConfig(
      withSession({
        cookieCache: { enabled: true, version: () => "1" },
      }),
    ),
  ).toThrow(/function|version/i);
  expect(() =>
    renderBloodHostConfig(
      withSession({
        cookieCache: {
          enabled: true,
          refreshCache: { updateAge: -1 },
        },
      }),
    ),
  ).toThrow(/refreshCache|updateAge/i);
  expect(() =>
    renderBloodHostConfig({
      ...sessionCacheProfile,
      options: {
        ...base,
        account: { storeAccountCookie: "yes" },
      } as unknown as Profile["options"],
    }),
  ).toThrow(/storeAccountCookie/i);
  expect(() =>
    renderBloodHostConfig({
      ...sessionCacheProfile,
      options: {
        ...base,
        advanced: {
          disableOriginCheck: false,
          disableCSRFCheck: false,
          cookies: { session_data: { attributes: { expires: "x" } } },
        },
      } as unknown as Profile["options"],
    }),
  ).toThrow(/expires|unsupported/i);
  expect(() =>
    renderBloodHostConfig({
      ...sessionCacheProfile,
      options: {
        ...base,
        advanced: {
          disableOriginCheck: false,
          disableCSRFCheck: false,
          trustedProxyHeaders: "yes",
        },
      } as unknown as Profile["options"],
    }),
  ).toThrow(/trustedProxyHeaders/i);

  const refreshProfile = sessionCacheProfileFor({
    id: "refresh-map",
    cookieCache: {
      enabled: true,
      strategy: "jwt",
      maxAge: 200,
      version: "v2",
      refreshCache: true,
    },
    account: { storeAccountCookie: true },
    advanced: {
      useSecureCookies: true,
      trustedProxyHeaders: true,
      cookiePrefix: "pref",
      crossSubDomainCookies: { enabled: true, domain: "example.test" },
      defaultCookieAttributes: { sameSite: "strict", httpOnly: false },
      cookies: {
        session_data: { name: "custom_data", attributes: { maxAge: 90 } },
      },
    },
  });
  const refreshToml = renderBloodHostConfig(refreshProfile);
  expect(refreshToml).toContain('strategy = "jwt"');
  expect(refreshToml).toContain("max_age = 200");
  expect(refreshToml).toContain('version = "v2"');
  expect(refreshToml).toContain('refresh_cache = "enabled"');
  expect(refreshToml).toContain("store_account_cookie = true");
  expect(refreshToml).toContain('secure_prefix = "__Secure-"');
  expect(refreshToml).toContain("trusted_proxy_headers = true");
  expect(refreshToml).toContain('session_data_name = "custom_data"');
  expect(refreshToml).toContain('domain = "example.test"');
  expect(refreshToml).toContain("http_only = false");
  expect(refreshToml).toContain("max_age = 90");
  expect(refreshToml).toContain("same_site = \"strict\"");
  expect(refreshToml).toContain('session_token_name = "pref.session_token"');
  expect(refreshToml).toContain('account_data_name = "pref.account_data"');

  const customRefresh = sessionCacheProfileFor({
    id: "refresh-custom",
    cookieCache: {
      enabled: true,
      strategy: "jwe",
      maxAge: 300,
      version: "1",
      refreshCache: { updateAge: 45 },
    },
  });
  const customRefreshToml = renderBloodHostConfig(customRefresh);
  expect(customRefreshToml).toContain('refresh_cache = "custom"');
  expect(customRefreshToml).toContain("refresh_cache_update_age = 45");

  expect(
    sessionCacheProfileFor({
      id: "variant-check",
      cookieCache: { enabled: true, strategy: "jwe", maxAge: 120, version: "v2" },
    }).id,
  ).toBe("variant-check");
  expect(sessionCacheCustomCookiesProfile.id).toBe("session-cache-cookies");
  expect(sessionCacheAccountProfile.id).toBe("session-cache-account");
});
