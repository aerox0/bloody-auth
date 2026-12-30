import { spawnSync } from "node:child_process";
import { createHash, createHmac, randomBytes } from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { expect, it } from "bun:test";
import { renderBloodHostConfig } from "../harness/blood.js";
import { seedAuthenticatedUserForSide } from "../harness/fast-seed.js";
import { runPair, scenario, type Pair, type Side } from "../harness/pair.js";
import { ensureBloodHosts, ensureSchemaTool } from "../harness/probes.js";
import { referenceProfile, type Profile } from "../harness/profile.js";
import {
  bearerOnlyProfile,
  bearerRequireSignatureProfile,
  oneTimeTokenCookieCacheProfile,
  oneTimeTokenCreateVetoProfile,
  oneTimeTokenCustomHashProfile,
  oneTimeTokenDisableClientProfile,
  oneTimeTokenDisableCookieProfile,
  oneTimeTokenDisabledProfile,
  oneTimeTokenExpiryProfile,
  oneTimeTokenFixedProfile,
  oneTimeTokenHashedIdentifierProfile,
  oneTimeTokenHashedProfile,
  oneTimeTokenMappedProfile,
  oneTimeTokenNoBearerProfile,
  oneTimeTokenOttHeaderProfile,
  oneTimeTokenOttHeaderVetoProfile,
  oneTimeTokenOverrideIdentifierProfile,
  oneTimeTokenPrefixProfile,
  oneTimeTokenProfile,
  oneTimeTokenSerialProfile,
  oneTimeTokenSuffixProfile,
} from "../profiles/one_time_token.js";

function uniqueEmail(label: string): string {
  return `${label}-${randomBytes(6).toString("hex")}@example.test`;
}

function syntheticPassword(): string {
  return `Synthetic-Pass-${randomBytes(8).toString("hex")}`;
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

function getWithHeaders(
  side: Side,
  path: string,
  headers: Record<string, string>,
): Promise<Response> {
  return side.request(path, {
    method: "GET",
    credentials: "omit",
    headers,
  });
}

function getWithCookie(
  side: Side,
  path: string,
  cookie: string,
): Promise<Response> {
  return getWithHeaders(side, path, { cookie });
}

function sessionCookieFromResponse(response: Response): string {
  const entries = response.headers.getSetCookie();
  const entry = entries.find((value) =>
    value.startsWith("better-auth.session_token="),
  );
  if (!entry) throw new Error("session cookie missing");
  return entry.split(";")[0]!;
}

function sessionTokenFromCookieHeader(cookieHeader: string): string {
  const first = cookieHeader.split(";")[0]!.trim();
  const eq = first.indexOf("=");
  if (eq < 0) throw new Error("session cookie malformed");
  let decoded = first.slice(eq + 1);
  try {
    decoded = decodeURIComponent(decoded);
  } catch {
    // Keep raw value.
  }
  const dot = decoded.lastIndexOf(".");
  return dot >= 0 ? decoded.slice(0, dot) : decoded;
}

function unsignedSignedValue(value: string, secret: string): string {
  const signature = createHmac("sha256", secret).update(value).digest("base64");
  return `${value}.${signature}`;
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

async function directOp(
  side: Side,
  operation: string,
  input: object,
): Promise<unknown> {
  try {
    return await side.direct(operation, input);
  } catch (error) {
    throw new Error(
      `direct ${operation} failed: ${error instanceof Error ? error.message : String(error)}`,
    );
  }
}

async function signUp(
  side: Side,
  origin: string,
  label: string,
  options: { liveHttp?: boolean } = {},
): Promise<{
  email: string;
  password: string;
  response: Response;
  body: { user: { id: string; email: string } };
}> {
  const email = uniqueEmail(label);
  if (!options.liveHttp) {
    const seeded = await seedAuthenticatedUserForSide(side, {
      label,
      name: `OTT ${label}`,
      email,
      createSession: false,
    });
    if (seeded) {
      const body = { user: { id: seeded.userId, email: seeded.email } };
      return {
        email: seeded.email,
        password: seeded.password,
        response: new Response(JSON.stringify(body), {
          status: 200,
          headers: { "content-type": "application/json" },
        }),
        body,
      };
    }
  }
  const password = syntheticPassword();
  const response = await postJson(side, origin, "/sign-up/email", {
    name: `OTT ${label}`,
    email,
    password,
  });
  expect(response.status).toBe(200);
  const body = (await response.json()) as { user: { id: string; email: string } };
  return { email, password, response, body };
}

async function signIn(
  side: Side,
  origin: string,
  email: string,
  password: string,
): Promise<{
  response: Response;
  body: { user: { id: string; email: string }; session?: { token?: string } };
}> {
  const response = await postJson(side, origin, "/sign-in/email", {
    email,
    password,
  });
  expect(response.status).toBe(200);
  const body = (await response.json()) as {
    user: { id: string; email: string };
    session?: { token?: string };
  };
  return { response, body };
}

async function generateWithCookie(
  side: Side,
  cookie: string,
): Promise<Response> {
  return getWithCookie(side, "/one-time-token/generate", cookie);
}

async function verifyToken(
  side: Side,
  origin: string,
  token: string,
  headers: Record<string, string> = {},
): Promise<Response> {
  return postJson(side, origin, "/one-time-token/verify", { token }, headers);
}

// ---------------------------------------------------------------------------
// Required scenario: signed handoff
// ---------------------------------------------------------------------------

scenario("one_time_token", async (s) => {
  const origin = s.profile.origin;
  const created = await signUp(s.a, origin, "handoff");
  const loginResponse = await signIn(s.a, origin, created.email, created.password);
  const login = loginResponse.body;
  const loginCookie = sessionCookieFromResponse(loginResponse.response);
  const tokenHeader = loginResponse.response.headers.get("set-auth-token");
  expect(tokenHeader).toBeTruthy();
  expect(tokenHeader).toContain(".");

  const readResponse = await getWithHeaders(s.a, "/get-session", {
    authorization: `bEaReR ${tokenHeader}`,
  });
  expect(readResponse.status).toBe(200);
  const read = (await readResponse.json()) as {
    user: { id: string };
    session: { userId: string };
  };
  expect(read.user.id).toBe(login.user.id);

  const generated = await generateWithCookie(s.a, loginCookie);
  expect(generated.status).toBe(200);
  const { token } = (await generated.json()) as { token: string };
  expect(token).toMatch(/^[A-Za-z0-9_-]{32}$/);

  const [first, second] = await Promise.all([
    verifyToken(s.a, origin, token),
    verifyToken(s.b, origin, token),
  ]);
  const statuses = [first.status, second.status];
  expect(statuses.sort()).toEqual([200,400]);
  const winner = first.status === 200 ? first : second;
  const loser = first.status === 200 ? second : first;
  const winnerBody = (await winner.json()) as { user: { id: string } };
  expect(winnerBody.user.id).toBe(login.user.id);
  const loserBody = (await loser.json()) as { message?: string };
  expect(loserBody.message).toBe("Invalid token");
  expect(
    await rowsFor(s, "verification", `"identifier" LIKE 'one-time-token:%'`),
  ).toHaveLength(0);
});

// ---------------------------------------------------------------------------
// Bearer hooks, signatures, escaping, exposed headers and failures
// ---------------------------------------------------------------------------

it("bearer hooks, mixed-case schemes, escaping, signatures and failures", async () => {
  await runPair(oneTimeTokenProfile, async (s) => {
    const origin = s.profile.origin;
    const created = await signUp(s.a, origin, "bearer", { liveHttp: true });
    expect(created.response.headers.get("set-auth-token")).toBeTruthy();
    expect(
      created.response.headers.get("access-control-expose-headers"),
    ).toContain("set-auth-token");
    const login = await signIn(s.a, origin, created.email, created.password);
    const token = login.response.headers.get("set-auth-token");
    expect(token).toBeTruthy();
    expect(token!.split(".").length).toBeGreaterThanOrEqual(2);
    expect(
      login.response.headers.get("access-control-expose-headers"),
    ).toBe("set-auth-token");
    const loginCookie = sessionCookieFromResponse(login.response);

    for (const prefix of ["bearer", "BEARER", "BeArEr", "bEaReR", "Bearer "]) {
      const response = await getWithHeaders(s.a, "/get-session", {
        authorization: `${prefix} ${token}`,
      });
      expect(response.status, prefix).toBe(200);
      const body = (await response.json()) as { user: { id: string } };
      expect(body?.user?.id, prefix).toBe(login.body.user.id);
    }

    const extraWhitespace = await getWithHeaders(s.a, "/get-session", {
      authorization: `bEaReR   ${token}`,
    });
    expect(
      ((await extraWhitespace.json()) as { user: { id: string } }).user.id,
    ).toBe(login.body.user.id);

    const encoded = await getWithHeaders(s.a, "/get-session", {
      authorization: `Bearer ${encodeURIComponent(token!)}`,
    });
    expect(
      ((await encoded.json()) as { user: { id: string } }).user.id,
    ).toBe(login.body.user.id);

    const rawToken = token!.split(".")[0]!;
    const unsigned = await getWithHeaders(s.a, "/get-session", {
      authorization: `Bearer ${rawToken}`,
    });
    expect(
      ((await unsigned.json()) as { user: { id: string } }).user.id,
    ).toBe(login.body.user.id);

    for (const bad of [
      "",
      "Basic abc",
      `${rawToken}.invalid`,
      `${rawToken}.${"A".repeat(44)}`,
      `${token}x`,
      "a.b.c",
    ]) {
      const response = await getWithHeaders(s.a, "/get-session", {
        authorization: `Bearer ${bad}`,
      });
      expect(response.status, bad).toBe(200);
      expect(await response.json(), bad).toBeNull();
      expect(response.headers.get("set-auth-token"), bad).toBeNull();
    }

    // Invalid bearer does not clobber a valid cookie session.
    const cookieAndBadBearer = await getWithHeaders(s.a, "/get-session", {
      cookie: loginCookie,
      authorization: "Bearer invalid.token",
    });
    expect(
      ((await cookieAndBadBearer.json()) as { user: { id: string } }).user.id,
    ).toBe(login.body.user.id);

    // Valid bearer overrides/replaces the session cookie and preserves other cookies.
    const cookieWithOther = `other=keep-me; ${loginCookie}`;
    const otherPreserved = await getWithHeaders(s.a, "/get-session", {
      cookie: cookieWithOther,
      authorization: `bEaReR ${token}`,
    });
    expect(
      ((await otherPreserved.json()) as { user: { id: string } }).user.id,
    ).toBe(login.body.user.id);

    // Expired session via bearer resolves null.
    const expired = await signUp(s.a, origin, "bearer-expired");
    const expiredLogin = await signIn(s.a, origin, expired.email, expired.password);
    const expiredToken = expiredLogin.response.headers.get("set-auth-token")!;
    await s.db.query(
      'UPDATE "session" SET "expiresAt" = $1 WHERE "userId" = $2',
      [new Date(Date.now() - 60_000).toISOString(), expired.body.user.id],
    );
    const expiredRead = await getWithHeaders(s.a, "/get-session", {
      authorization: `Bearer ${expiredToken}`,
    });
    expect(await expiredRead.json()).toBeNull();

    // Revoked session via bearer resolves null.
    const revoked = await signUp(s.a, origin, "bearer-revoked");
    const revokedLogin = await signIn(s.a, origin, revoked.email, revoked.password);
    const revokedToken = revokedLogin.response.headers.get("set-auth-token")!;
    await s.db.query('DELETE FROM "session" WHERE "userId" = $1', [
      revoked.body.user.id,
    ]);
    const revokedRead = await getWithHeaders(s.a, "/get-session", {
      authorization: `Bearer ${revokedToken}`,
    });
    expect(await revokedRead.json()).toBeNull();

    // Bearer works on another session-policy route (list-sessions).
    const list = await getWithHeaders(s.a, "/list-sessions", {
      authorization: `Bearer ${token}`,
    });
    expect(list.status).toBe(200);
    const listBody = (await list.json()) as Array<{ userId: string }>;
    expect(listBody.some((entry) => entry.userId === login.body.user.id)).toBe(true);

    // Bearer also authenticates the one-time-token generate route cookie-free.
    const generateBearer = await getWithHeaders(s.a, "/one-time-token/generate", {
      authorization: `bEaReR ${token}`,
    });
    expect(generateBearer.status).toBe(200);
    expect(
      ((await generateBearer.json()) as { token?: string }).token,
    ).toMatch(/^[A-Za-z0-9_-]{32}$/);
  });

  await runPair(bearerRequireSignatureProfile, async (s) => {
    const origin = s.profile.origin;
    const created = await signUp(s.a, origin, "bearer-sig");
    const login = await signIn(s.a, origin, created.email, created.password);
    const token = login.response.headers.get("set-auth-token")!;
    const rawToken = token.split(".")[0]!;
    const unsigned = await getWithHeaders(s.a, "/get-session", {
      authorization: `Bearer ${rawToken}`,
    });
    expect(await unsigned.json()).toBeNull();
    const signed = await getWithHeaders(s.a, "/get-session", {
      authorization: `bEaReR ${token}`,
    });
    expect(
      ((await signed.json()) as { user: { id: string } }).user.id,
    ).toBe(login.body.user.id);
  });
}, { timeout: 600_000 });

// ---------------------------------------------------------------------------
// One-time-token lifecycle, errors, expiry, races and cookie suppression
// ---------------------------------------------------------------------------

it("one_time_token lifecycle, errors, expiry, races and cookie suppression", async () => {
  await runPair(oneTimeTokenProfile, async (s) => {
    const origin = s.profile.origin;
    const created = await signUp(s.a, origin, "ott");
    const login = await signIn(s.a, origin, created.email, created.password);
    const cookie = sessionCookieFromResponse(login.response);
    const sessionToken = sessionTokenFromCookieHeader(cookie);

    const generated = await generateWithCookie(s.a, cookie);
    expect(generated.status).toBe(200);
    const { token } = (await generated.json()) as { token: string };
    expect(token).toMatch(/^[A-Za-z0-9_-]{32}$/);
    const stored = await rowsFor(
      s,
      "verification",
      `"identifier" = 'one-time-token:${token}'`,
    );
    expect(stored).toHaveLength(1);
    expect(stored[0]!.value).toBe(sessionToken);
    const expiryMs = Date.parse(String(stored[0]!.expiresAt));
    expect(expiryMs).toBeGreaterThan(Date.now() + 150_000);
    expect(expiryMs).toBeLessThan(Date.now() + 210_000);

    const verified = await verifyToken(s.a, origin, token);
    expect(verified.status).toBe(200);
    const verifiedBody = (await verified.json()) as {
      user: { id: string; email: string };
      session: { token: string; userId: string };
    };
    expect(verifiedBody.user.id).toBe(created.body.user.id);
    expect(verifiedBody.user.email).toBe(created.email);
    expect(verifiedBody.session.token).toBe(sessionToken);
    const verifiedCookie = sessionCookieFromResponse(verified);
    expect(verifiedCookie).toContain("better-auth.session_token=");
    const read = await getWithCookie(s.a, "/get-session", verifiedCookie);
    expect(
      ((await read.json()) as { user: { id: string } }).user.id,
    ).toBe(created.body.user.id);
    expect(verified.headers.get("set-auth-token")).toBeTruthy();

    // Reuse is rejected.
    const reused = await verifyToken(s.a, origin, token);
    expect(reused.status).toBe(400);
    expect(((await reused.json()) as { message?: string }).message).toBe(
      "Invalid token",
    );

    // Validation errors and missing session auth.
    for (const body of [{}, { token: 1 }, { token: null }]) {
      const response = await postJson(
        s.a,
        origin,
        "/one-time-token/verify",
        body,
      );
      expect(response.status).toBe(400);
      const errorBody = (await response.json()) as {
        code?: string;
        message?: string;
      };
      expect(errorBody.code).toBe("VALIDATION_ERROR");
      expect(errorBody.message).toContain("[body.token]");
    }
    const noSession = await getWithHeaders(
      s.a,
      "/one-time-token/generate",
      {},
    );
    expect(noSession.status).toBe(401);
    const noSessionBody = (await noSession.json()) as {
      code?: string;
      message?: string;
    };
    expect(noSessionBody.code).toBe("UNAUTHORIZED");
    expect(noSessionBody.message).toBe("Unauthorized");

    // Expired token row is burned and rejected.
    const expiredGen = await generateWithCookie(s.a, cookie);
    const expiredToken = ((await expiredGen.json()) as { token: string }).token;
    await s.db.query(
      'UPDATE "verification" SET "expiresAt" = $1 WHERE "identifier" = $2',
      [new Date(Date.now() - 60_000).toISOString(), `one-time-token:${expiredToken}`],
    );
    const expiredVerify = await verifyToken(s.a, origin, expiredToken);
    expect(expiredVerify.status).toBe(400);
    expect(((await expiredVerify.json()) as { message?: string }).message).toBe(
      "Invalid token",
    );
    expect(
      await rowsFor(
        s,
        "verification",
        `"identifier" = 'one-time-token:${expiredToken}'`,
      ),
    ).toHaveLength(0);

    // Session not found (verification row exists, token references no session).
    await insertVerification(
      s,
      "one-time-token:missing-session",
      "no-such-session-token",
    );
    const missingSession = await verifyToken(s.a, origin, "missing-session");
    expect(missingSession.status).toBe(400);
    expect(
      ((await missingSession.json()) as { message?: string }).message,
    ).toBe("Session not found");
    expect(
      await rowsFor(
        s,
        "verification",
        `"identifier" = 'one-time-token:missing-session'`,
      ),
    ).toHaveLength(0);

    // Expired underlying session is rejected (cookie set before expiry check).
    const expUser = await signUp(s.a, origin, "ott-exp-session");
    const expLogin = await signIn(s.a, origin, expUser.email, expUser.password);
    const expCookie = sessionCookieFromResponse(expLogin.response);
    const expGen = await generateWithCookie(s.a, expCookie);
    const expToken = ((await expGen.json()) as { token: string }).token;
    await s.db.query(
      'UPDATE "session" SET "expiresAt" = $1 WHERE "userId" = $2',
      [new Date(Date.now() - 60_000).toISOString(), expUser.body.user.id],
    );
    const sessionExpired = await verifyToken(s.a, origin, expToken);
    expect(sessionExpired.status).toBe(400);
    expect(
      ((await sessionExpired.json()) as { message?: string }).message,
    ).toBe("Session expired");
    expect(
      await rowsFor(
        s,
        "verification",
        `"identifier" = 'one-time-token:${expToken}'`,
      ),
    ).toHaveLength(0);

    // Revoked underlying session maps to Session not found.
    const revUser = await signUp(s.a, origin, "ott-rev-session");
    const revLogin = await signIn(s.a, origin, revUser.email, revUser.password);
    const revCookie = sessionCookieFromResponse(revLogin.response);
    const revGen = await generateWithCookie(s.a, revCookie);
    const revToken = ((await revGen.json()) as { token: string }).token;
    await s.db.query('DELETE FROM "session" WHERE "userId" = $1', [
      revUser.body.user.id,
    ]);
    const sessionRevoked = await verifyToken(s.a, origin, revToken);
    expect(sessionRevoked.status).toBe(400);
    expect(
      ((await sessionRevoked.json()) as { message?: string }).message,
    ).toBe("Session not found");

    // Same-host concurrent race has exactly one winner.
    const raceGen = await generateWithCookie(s.a, cookie);
    const raceToken = ((await raceGen.json()) as { token: string }).token;
    const race = await Promise.all([
      verifyToken(s.a, origin, raceToken),
      verifyToken(s.a, origin, raceToken),
    ]);
    expect(race.map((response) => response.status).sort()).toEqual([200, 400]);
    const third = await verifyToken(s.a, origin, raceToken);
    expect(third.status).toBe(400);
  });

  await runPair(oneTimeTokenCookieCacheProfile, async (s) => {
    const origin = s.profile.origin;
    const created = await signUp(s.a, origin, "ott-cache");
    const login = await signIn(s.a, origin, created.email, created.password);
    const cookie = sessionCookieFromResponse(login.response);
    const generated = await generateWithCookie(s.a, cookie);
    expect(generated.status).toBe(200);
    const { token } = (await generated.json()) as { token: string };
    const verified = await verifyToken(s.a, origin, token);
    expect(verified.status).toBe(200);
    const verifiedCookies = verified.headers.getSetCookie();
    expect(
      verifiedCookies.some((entry) =>
        entry.startsWith("better-auth.session_token="),
      ),
    ).toBe(true);
    expect(
      verifiedCookies.some((entry) =>
        entry.startsWith("better-auth.session_data="),
      ),
    ).toBe(true);
    expect(
      verifiedCookies.some((entry) =>
        entry.startsWith("better-auth.dont_remember="),
      ),
    ).toBe(false);
    const cookieJar = verifiedCookies
      .map((entry) => entry.split(";")[0]!)
      .join("; ");
    const read = await getWithCookie(
      s.a,
      "/get-session?disableCookieCache=true",
      cookieJar,
    );
    expect(
      ((await read.json()) as { user: { id: string } }).user.id,
    ).toBe(created.body.user.id);

    // Signed dont_remember marker: no persistent Max-Age on session cookie,
    // marker reissued, and cache cookie still issued.
    const markedGen = await generateWithCookie(s.a, cookie);
    const markedToken = ((await markedGen.json()) as { token: string }).token;
    const marker = `better-auth.dont_remember=${signedCookieValue(
      "true",
      s.profile.keys.secret,
    )}`;
    const markedVerify = await verifyToken(
      s.a,
      origin,
      markedToken,
      { cookie: marker },
    );
    expect(markedVerify.status).toBe(200);
    const markedCookies = markedVerify.headers.getSetCookie();
    const sessionCookie = markedCookies.find((entry) =>
      entry.startsWith("better-auth.session_token="),
    );
    expect(sessionCookie).toBeDefined();
    expect(sessionCookie!.toLowerCase()).not.toContain("max-age");
    expect(
      markedCookies.some((entry) =>
        entry.startsWith("better-auth.dont_remember="),
      ),
    ).toBe(true);
    expect(
      markedCookies.some((entry) =>
        entry.startsWith("better-auth.session_data="),
      ),
    ).toBe(true);
    const markedJar = markedCookies
      .map((entry) => entry.split(";")[0]!)
      .join("; ");
    const markedRead = await getWithCookie(
      s.a,
      "/get-session?disableCookieCache=true",
      markedJar,
    );
    expect(
      ((await markedRead.json()) as { user: { id: string } }).user.id,
    ).toBe(created.body.user.id);
  });

  await runPair(oneTimeTokenDisableCookieProfile, async (s) => {
    const origin = s.profile.origin;
    const created = await signUp(s.a, origin, "ott-nocookie");
    const login = await signIn(s.a, origin, created.email, created.password);
    const cookie = sessionCookieFromResponse(login.response);
    const generated = await generateWithCookie(s.a, cookie);
    const { token } = (await generated.json()) as { token: string };
    const verified = await verifyToken(s.a, origin, token);
    expect(verified.status).toBe(200);
    const body = (await verified.json()) as {
      user: { id: string };
      session: { token: string };
    };
    expect(body.user.id).toBe(created.body.user.id);
    expect(
      verified.headers
        .getSetCookie()
        .some((entry) => entry.startsWith("better-auth.session_token=")),
    ).toBe(false);
    expect(verified.headers.get("set-auth-token")).toBeNull();
  });

  await runPair(oneTimeTokenDisableClientProfile, async (s) => {
    const origin = s.profile.origin;
    const created = await signUp(s.a, origin, "ott-client");
    const login = await signIn(s.a, origin, created.email, created.password);
    const cookie = sessionCookieFromResponse(login.response);
    const blocked = await generateWithCookie(s.a, cookie);
    expect(blocked.status).toBe(400);
    expect(((await blocked.json()) as { message?: string }).message).toBe(
      "Client requests are disabled",
    );
    const direct = (await directOp(s.a, "oneTimeToken.direct.generateOneTimeToken", {
      cookie,
    })) as {
      ok: boolean;
      status?: number;
      value?: { token?: string };
    };
    expect(direct.ok).toBe(true);
    expect(direct.status).toBe(200);
    expect(direct.value?.token).toMatch(/^[A-Za-z0-9_-]{32}$/);
  });
}, { timeout: 600_000 });

// ---------------------------------------------------------------------------
// Storage modes, generators, identifier processing and expiry option
// ---------------------------------------------------------------------------

it("one_time_token storage modes, generators and identifier processing", async () => {
  await runPair(oneTimeTokenHashedProfile, async (s) => {
    const origin = s.profile.origin;
    const created = await signUp(s.a, origin, "ott-hashed");
    const login = await signIn(s.a, origin, created.email, created.password);
    const cookie = sessionCookieFromResponse(login.response);
    const generated = await generateWithCookie(s.a, cookie);
    const { token } = (await generated.json()) as { token: string };
    expect(token).toBe("123456");
    const digest = createHash("sha256").update(token).digest("base64url");
    expect(
      await rowsFor(
        s,
        "verification",
        `"identifier" = 'one-time-token:${digest}'`,
      ),
    ).toHaveLength(1);
    expect(
      await rowsFor(
        s,
        "verification",
        `"identifier" = 'one-time-token:${token}'`,
      ),
    ).toHaveLength(0);
    const verified = await verifyToken(s.a, origin, token);
    expect(verified.status).toBe(200);
  });

  await runPair(oneTimeTokenCustomHashProfile, async (s) => {
    const origin = s.profile.origin;
    const created = await signUp(s.a, origin, "ott-custom");
    const login = await signIn(s.a, origin, created.email, created.password);
    const cookie = sessionCookieFromResponse(login.response);
    const generated = await generateWithCookie(s.a, cookie);
    const { token } = (await generated.json()) as { token: string };
    const digest = createHash("sha256").update(token).digest("hex");
    expect(
      await rowsFor(
        s,
        "verification",
        `"identifier" = 'one-time-token:${digest}'`,
      ),
    ).toHaveLength(1);
    const verified = await verifyToken(s.a, origin, token);
    expect(verified.status).toBe(200);
  });

  for (const profile of [
    oneTimeTokenHashedIdentifierProfile,
    oneTimeTokenOverrideIdentifierProfile,
  ]) {
    await runPair(profile, async (s) => {
      const origin = s.profile.origin;
      const created = await signUp(s.a, origin, "ott-ident");
      const login = await signIn(s.a, origin, created.email, created.password);
      const cookie = sessionCookieFromResponse(login.response);
      const generated = await generateWithCookie(s.a, cookie);
      const { token } = (await generated.json()) as { token: string };
      expect(token).toBe("123456");
      const tokenHash = createHash("sha256").update(token).digest("base64url");
      const stored = createHash("sha256")
        .update(`one-time-token:${tokenHash}`)
        .digest("base64url");
      expect(
        await rowsFor(s, "verification", `"identifier" = '${stored}'`),
      ).toHaveLength(1);
      const verified = await verifyToken(s.a, origin, token);
      expect(verified.status).toBe(200);
    });
  }

  await runPair(oneTimeTokenFixedProfile, async (s) => {
    const origin = s.profile.origin;
    const created = await signUp(s.a, origin, "ott-fixed");
    const login = await signIn(s.a, origin, created.email, created.password);
    const cookie = sessionCookieFromResponse(login.response);
    const generated = await generateWithCookie(s.a, cookie);
    const { token } = (await generated.json()) as { token: string };
    expect(token).toBe("fixed-one-time-token");
    expect(
      await rowsFor(
        s,
        "verification",
        `"identifier" = 'one-time-token:fixed-one-time-token'`,
      ),
    ).toHaveLength(1);
    const verified = await verifyToken(s.a, origin, token);
    expect(verified.status).toBe(200);
  });

  await runPair(oneTimeTokenPrefixProfile, async (s) => {
    const origin = s.profile.origin;
    const created = await signUp(s.a, origin, "ott-prefix");
    const login = await signIn(s.a, origin, created.email, created.password);
    const cookie = sessionCookieFromResponse(login.response);
    const generated = await generateWithCookie(s.a, cookie);
    const { token } = (await generated.json()) as { token: string };
    expect(token).toMatch(/^ott_[A-Za-z0-9_-]{32}$/);
    const verified = await verifyToken(s.a, origin, token);
    expect(verified.status).toBe(200);
  });

  await runPair(oneTimeTokenSuffixProfile, async (s) => {
    const origin = s.profile.origin;
    const created = await signUp(s.a, origin, "ott-suffix");
    const login = await signIn(s.a, origin, created.email, created.password);
    const cookie = sessionCookieFromResponse(login.response);
    const generated = await generateWithCookie(s.a, cookie);
    const { token } = (await generated.json()) as { token: string };
    expect(token).toMatch(/^[A-Za-z0-9_-]{32}_ott$/);
    const verified = await verifyToken(s.a, origin, token);
    expect(verified.status).toBe(200);
  });

  await runPair(oneTimeTokenExpiryProfile, async (s) => {
    const origin = s.profile.origin;
    const created = await signUp(s.a, origin, "ott-expiry-option");
    const login = await signIn(s.a, origin, created.email, created.password);
    const cookie = sessionCookieFromResponse(login.response);
    const generated = await generateWithCookie(s.a, cookie);
    expect(generated.status).toBe(200);
    const { token } = (await generated.json()) as { token: string };
    expect(token).toBe("expiry-token");
    const stored = await rowsFor(
      s,
      "verification",
      `"identifier" = 'one-time-token:expiry-token'`,
    );
    expect(stored).toHaveLength(1);
    const expiryMs = Date.parse(String(stored[0]!.expiresAt));
    expect(expiryMs).toBeGreaterThan(Date.now() + 9 * 60 * 1000);
    expect(expiryMs).toBeLessThan(Date.now() + 11 * 60 * 1000);
    const verified = await verifyToken(s.a, origin, token);
    expect(verified.status).toBe(200);
  });
}, { timeout: 600_000 });

// ---------------------------------------------------------------------------
// Automatic set-ott header and verification create.before vetoes
// ---------------------------------------------------------------------------

it("one_time_token automatic header and create veto", async () => {
  await runPair(oneTimeTokenOttHeaderProfile, async (s) => {
    const origin = s.profile.origin;
    const created = await signUp(s.a, origin, "ott-header", { liveHttp: true });
    const ottHeader = created.response.headers.get("set-ott");
    expect(ottHeader).toMatch(/^[A-Za-z0-9_-]{32}$/);
    expect(
      created.response.headers.get("access-control-expose-headers"),
    ).toContain("set-ott");
    expect(created.response.headers.get("set-auth-token")).toBeTruthy();
    expect(
      created.response.headers.get("access-control-expose-headers"),
    ).toBe("set-auth-token, set-ott");
    const redeem = await verifyToken(s.a, origin, ottHeader!);
    expect(redeem.status).toBe(200);
    expect(
      ((await redeem.json()) as { user: { id: string } }).user.id,
    ).toBe(created.body.user.id);

    const login = await signIn(s.a, origin, created.email, created.password);
    expect(login.response.headers.get("set-ott")).toMatch(
      /^[A-Za-z0-9_-]{32}$/,
    );
    expect(
      login.response.headers.get("access-control-expose-headers"),
    ).toBe("set-auth-token, set-ott");
  });

  await runPair(oneTimeTokenProfile, async (s) => {
    const origin = s.profile.origin;
    const created = await signUp(s.a, origin, "ott-no-header", {
      liveHttp: true,
    });
    expect(created.response.headers.get("set-ott")).toBeNull();
    expect(
      created.response.headers.get("access-control-expose-headers"),
    ).not.toContain("set-ott");
  });

  await runPair(oneTimeTokenOttHeaderVetoProfile, async (s) => {
    const origin = s.profile.origin;
    const emits = s.pairing.a === "upstream" || s.pairing.bloodMode === "embedded";
    const created = await signUp(s.a, origin, "ott-veto", { liveHttp: true });
    if (emits) {
      expect(created.response.headers.get("set-ott")).toBeNull();
      expect(
        created.response.headers.get("access-control-expose-headers"),
      ).not.toContain("set-ott");
      expect(
        await rowsFor(
          s,
          "verification",
          `"identifier" LIKE 'one-time-token:%'`,
        ),
      ).toHaveLength(0);
    } else {
      expect(created.response.headers.get("set-ott")).toBeTruthy();
    }
    const login = await signIn(s.a, origin, created.email, created.password);
    const cookie = sessionCookieFromResponse(login.response);
    const vetoed = await generateWithCookie(s.a, cookie);
    if (emits) {
      expect(vetoed.status).toBe(500);
      const vetoBody = (await vetoed.json()) as { code?: string; message?: string };
      expect(vetoBody.code).toBe("FAILED_TO_CREATE_VERIFICATION");
      expect(vetoBody.message).toBe("Unable to create verification");
    } else {
      expect(vetoed.status).toBe(200);
    }
    const direct = (await directOp(s.a, "oneTimeToken.direct.generateOneTimeToken", {
      cookie,
    })) as { ok: boolean; status?: number; code?: string; message?: string };
    expect(direct.ok).toBe(false);
    expect(direct.status).toBe(500);
    expect(direct.code).toBe("FAILED_TO_CREATE_VERIFICATION");
    expect(direct.message).toBe("Unable to create verification");
  });

  await runPair(oneTimeTokenCreateVetoProfile, async (s) => {
    const origin = s.profile.origin;
    const emits = s.pairing.a === "upstream" || s.pairing.bloodMode === "embedded";
    const created = await signUp(s.a, origin, "ott-create-veto");
    const login = await signIn(s.a, origin, created.email, created.password);
    const cookie = sessionCookieFromResponse(login.response);
    const vetoed = await generateWithCookie(s.a, cookie);
    if (emits) {
      expect(vetoed.status).toBe(500);
      expect(((await vetoed.json()) as { code?: string }).code).toBe(
        "FAILED_TO_CREATE_VERIFICATION",
      );
    } else {
      expect(vetoed.status).toBe(200);
    }
  });
}, { timeout: 600_000 });

// ---------------------------------------------------------------------------
// Disabled sibling and independent feature registration
// ---------------------------------------------------------------------------

it("one_time_token and bearer disabled sibling absence", async () => {
  await runPair(oneTimeTokenDisabledProfile, async (s) => {
    const origin = s.profile.origin;
    const created = await signUp(s.a, origin, "disabled", { liveHttp: true });
    expect(created.response.headers.get("set-auth-token")).toBeNull();
    expect(created.response.headers.get("set-ott")).toBeNull();
    const login = await signIn(s.a, origin, created.email, created.password);
    const cookie = sessionCookieFromResponse(login.response);
    expect((await generateWithCookie(s.a, cookie)).status).toBe(404);
    expect((await verifyToken(s.a, origin, "anything")).status).toBe(404);

    const sessions = await rowsFor(
      s,
      "session",
      `"userId" = '${created.body.user.id}'`,
    );
    const rawToken = String(sessions[0]!.token);
    const signed = unsignedSignedValue(rawToken, s.profile.keys.secret);
    const read = await getWithHeaders(s.a, "/get-session", {
      authorization: `bEaReR ${signed}`,
    });
    expect(await read.json()).toBeNull();

    const tables = await s.db.query(
      `SELECT table_name FROM information_schema.tables WHERE table_schema = 'public' ORDER BY table_name`,
    );
    expect((tables.rows as Array<{ table_name: string }>).map((r) => r.table_name)).toEqual([
      "account",
      "session",
      "user",
      "verification",
    ]);
    const rendered = renderBloodHostConfig(s.profile);
    expect(rendered).toContain("bearer = false");
    expect(rendered).toContain("one_time_token = false");
    expect(rendered).not.toContain("[auth.bearer]");
    expect(rendered).not.toContain("[auth.one_time_token]");
    const inventory = (await directOp(s.a, "registry.inventory", {})) as {
      features: string[];
      operations: Array<{ id: string }>;
    };
    expect(inventory.features).not.toContain("bearer");
    expect(inventory.features).not.toContain("one_time_token");
    expect(inventory.operations.some((op) => op.id === "generateOneTimeToken")).toBe(false);
    expect(inventory.operations.some((op) => op.id === "verifyOneTimeToken")).toBe(false);
  });

  await runPair(bearerOnlyProfile, async (s) => {
    const origin = s.profile.origin;
    const created = await signUp(s.a, origin, "bearer-only", {
      liveHttp: true,
    });
    expect(created.response.headers.get("set-auth-token")).toBeTruthy();
    const login = await signIn(s.a, origin, created.email, created.password);
    const cookie = sessionCookieFromResponse(login.response);
    expect((await generateWithCookie(s.a, cookie)).status).toBe(404);
    expect((await verifyToken(s.a, origin, "anything")).status).toBe(404);
  });

  await runPair(oneTimeTokenNoBearerProfile, async (s) => {
    const origin = s.profile.origin;
    const created = await signUp(s.a, origin, "no-bearer", { liveHttp: true });
    expect(created.response.headers.get("set-auth-token")).toBeNull();
    const login = await signIn(s.a, origin, created.email, created.password);
    const cookie = sessionCookieFromResponse(login.response);
    const generated = await generateWithCookie(s.a, cookie);
    expect(generated.status).toBe(200);
    const { token } = (await generated.json()) as { token: string };
    const verified = await verifyToken(s.a, origin, token);
    expect(verified.status).toBe(200);
    expect(verified.headers.get("set-auth-token")).toBeNull();
  });
}, { timeout: 600_000 });

// ---------------------------------------------------------------------------
// Mapped and serial schema, CLI parity
// ---------------------------------------------------------------------------

it("one_time_token mapped and serial schema and CLI parity", async () => {
  await runPair(oneTimeTokenMappedProfile, async (s) => {
    const schema = s.profile.schema;
    await s.db.query(
      `ALTER TABLE "${schema}"."app_user" ADD COLUMN "legacy_extra" text DEFAULT 'keep'`,
    );
    const origin = s.profile.origin;
    const created = await signUp(s.a, origin, "mapped");
    const login = await signIn(s.a, origin, created.email, created.password);
    const cookie = sessionCookieFromResponse(login.response);
    const loginToken = sessionTokenFromCookieHeader(cookie);
    const generated = await generateWithCookie(s.a, cookie);
    expect(generated.status).toBe(200);
    const { token } = (await generated.json()) as { token: string };
    expect(token).toBe("mapped-one-time-token");
    const sessionRows = await s.db.query(
      `SELECT "session_token" FROM "${schema}"."app_session" WHERE "session_token" = $1`,
      [loginToken],
    );
    expect(sessionRows.rows).toHaveLength(1);
    const verificationRows = await s.db.query(
      `SELECT * FROM "${schema}"."app_verification" WHERE "identifier_value" = $1`,
      [`one-time-token:${token}`],
    );
    expect(verificationRows.rows).toHaveLength(1);
    expect(verificationRows.rows[0]!.stored_value).toBe(loginToken);
    expect(verificationRows.rows[0]!.verification_internal).toBe("ver-hidden");
    const verified = await verifyToken(s.b, origin, token);
    expect(verified.status).toBe(200);
    const userRows = await s.db.query(
      `SELECT "id", "email_address", "email_verified", "legacy_extra" FROM "${schema}"."app_user" WHERE "email_address" = $1`,
      [created.email],
    );
    expect(userRows.rows).toHaveLength(1);
    expect(userRows.rows[0]!.email_address).toBe(created.email);
    expect(userRows.rows[0]!.legacy_extra).toBe("keep");
    expect(String(userRows.rows[0]!.id)).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i,
    );

    const schemaTool = await ensureSchemaTool();
    const configPath = join(
      "/tmp/opencode",
      `one-time-token-mapped-schema-${randomBytes(6).toString("hex")}.toml`,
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
      for (const command of ["check", "preview", "apply"]) {
        const result = spawnSync(schemaTool, [command, configPath], {
          cwd: join(process.cwd(), ".."),
          env,
          encoding: "utf8",
          timeout: 30_000,
        });
        expect(result.status, `${command}: ${result.stderr}`).toBe(0);
      }
    } finally {
      await rm(configPath, { force: true });
    }
  });

  await runPair(oneTimeTokenSerialProfile, async (s) => {
    const origin = s.profile.origin;
    const created = await signUp(s.a, origin, "serial");
    const login = await signIn(s.a, origin, created.email, created.password);
    const cookie = sessionCookieFromResponse(login.response);
    const generated = await generateWithCookie(s.a, cookie);
    const { token } = (await generated.json()) as { token: string };
    const verified = await verifyToken(s.b, origin, token);
    expect(verified.status).toBe(200);
    const users = await rowsFor(s, "user", `"email" = '${created.email}'`);
    expect(users).toHaveLength(1);
    expect(Number.isInteger(Number(users[0]!.id))).toBe(true);
    const schemaTool = await ensureSchemaTool();
    const configPath = join(
      "/tmp/opencode",
      `one-time-token-serial-schema-${randomBytes(6).toString("hex")}.toml`,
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
      for (const command of ["check", "preview", "apply"]) {
        const result = spawnSync(schemaTool, [command, configPath], {
          cwd: join(process.cwd(), ".."),
          env,
          encoding: "utf8",
          timeout: 30_000,
        });
        expect(result.status, `${command}: ${result.stderr}`).toBe(0);
      }
    } finally {
      await rm(configPath, { force: true });
    }
  });
}, { timeout: 600_000 });

// ---------------------------------------------------------------------------
// Config, TOML rendering, profile validation and startup rejection
// ---------------------------------------------------------------------------

it("one_time_token config, TOML rendering and startup validation", async () => {
  const rendered = renderBloodHostConfig(oneTimeTokenProfile);
  expect(rendered).toContain("bearer = true");
  expect(rendered).toContain("one_time_token = true");
  expect(rendered).toContain("[auth.bearer]");
  expect(rendered).toContain("require_signature = false");
  expect(rendered).toContain("[auth.one_time_token]");
  expect(rendered).toContain("expires_in_minutes = 3");
  expect(rendered).toContain("disable_client_request = false");
  expect(rendered).toContain("disable_set_session_cookie = false");
  expect(rendered).toContain('store_token = "plain"');
  expect(rendered).toContain('generate_kind = "default"');
  expect(rendered).toContain("set_ott_header_on_new_session = false");
  expect(rendered).not.toContain(oneTimeTokenProfile.keys.secret);
  const standalone = renderBloodHostConfig(oneTimeTokenProfile, {
    includeProbeFixtures: false,
  });
  expect(standalone).toContain("[auth.bearer]");
  expect(standalone).toContain("[auth.one_time_token]");
  expect(standalone).not.toContain(oneTimeTokenProfile.keys.secret);

  const optionsRendered = renderBloodHostConfig(oneTimeTokenDisableClientProfile);
  expect(optionsRendered).toContain("disable_client_request = true");
  const expiryRendered = renderBloodHostConfig(oneTimeTokenExpiryProfile);
  expect(expiryRendered).toContain("expires_in_minutes = 10");
  const headerRendered = renderBloodHostConfig(oneTimeTokenOttHeaderProfile);
  expect(headerRendered).toContain("set_ott_header_on_new_session = true");
  const requireRendered = renderBloodHostConfig(bearerRequireSignatureProfile);
  expect(requireRendered).toContain("require_signature = true");

  const disabledRendered = renderBloodHostConfig(oneTimeTokenDisabledProfile);
  expect(disabledRendered).toContain("bearer = false");
  expect(disabledRendered).toContain("one_time_token = false");
  expect(disabledRendered).not.toContain("[auth.bearer]");
  expect(disabledRendered).not.toContain("[auth.one_time_token]");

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
      ...oneTimeTokenProfile,
      bearer: { unknown: true },
    },
    {
      ...oneTimeTokenProfile,
      bearer: { requireSignature: "yes" },
    },
    {
      ...oneTimeTokenProfile,
      oneTimeToken: { unknown: true },
    },
    {
      ...oneTimeTokenProfile,
      oneTimeToken: { expiresIn: -1 },
    },
    {
      ...oneTimeTokenProfile,
      oneTimeToken: { expiresIn: 1.5 },
    },
    {
      ...oneTimeTokenProfile,
      oneTimeToken: { disableClientRequest: "yes" },
    },
    {
      ...oneTimeTokenProfile,
      oneTimeToken: { disableSetSessionCookie: "yes" },
    },
    {
      ...oneTimeTokenProfile,
      oneTimeToken: { setOttHeaderOnNewSession: "yes" },
    },
    {
      ...oneTimeTokenProfile,
      oneTimeToken: { storeToken: "encrypted" },
    },
    {
      ...oneTimeTokenProfile,
      oneTimeToken: {
        storeToken: { type: "custom-hasher", hash: (value: string) => value },
      },
    },
    {
      ...oneTimeTokenProfile,
      oneTimeToken: { generateToken: { kind: "callback" } },
    },
    {
      ...oneTimeTokenProfile,
      oneTimeToken: { generateToken: { kind: "fixed" } },
    },
    {
      ...oneTimeTokenProfile,
      oneTimeToken: { generateToken: { kind: "default", value: "x" } },
    },
  ] as Profile[]) {
    expectBothReject(candidate);
  }

  const hosts = await ensureBloodHosts();
  const startupSecret = "synthetic-one-time-token-startup-secret-0123456789";
  const startupDbPassword = "synthetic-one-time-token-db-password";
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
    const directory = await mkdtemp("/tmp/opencode/one-time-token-startup-");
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
      label: "bearer feature flag mismatch",
      text: startupToml([
        "bearer = false",
        "",
        "[auth.bearer]",
        "enabled = true",
      ]),
      code: "invalid_config",
    },
    {
      label: "unknown bearer key",
      text: startupToml([
        "bearer = true",
        "",
        "[auth.bearer]",
        "requireSignature = true",
      ]),
      code: "unknown_config_key",
    },
    {
      label: "one-time-token feature flag mismatch",
      text: startupToml([
        "one_time_token = false",
        "",
        "[auth.one_time_token]",
        "enabled = true",
      ]),
      code: "invalid_config",
    },
    {
      label: "unknown one-time-token key",
      text: startupToml([
        "one_time_token = true",
        "",
        "[auth.one_time_token]",
        'storeToken = "hashed"',
      ]),
      code: "unknown_config_key",
    },
    {
      label: "invalid one-time-token store mode",
      text: startupToml([
        "one_time_token = true",
        "",
        "[auth.one_time_token]",
        'store_token = "encrypted"',
      ]),
      code: "invalid_config",
    },
    {
      label: "fixed generator missing value",
      text: startupToml([
        "one_time_token = true",
        "",
        "[auth.one_time_token]",
        'generate_kind = "fixed"',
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
}, { timeout: 600_000 });

// ---------------------------------------------------------------------------
// Typed facades, probe isolation and registry metadata
// ---------------------------------------------------------------------------

it("one_time_token and bearer typed facades and probe isolation", async () => {
  await runPair(oneTimeTokenProfile, async (s) => {
    const origin = s.profile.origin;
    const created = await signUp(s.a, origin, "facade");
    const login = await signIn(s.a, origin, created.email, created.password);
    const cookie = sessionCookieFromResponse(login.response);
    const authToken = login.response.headers.get("set-auth-token")!;

    const bearerFacade = (await directOp(s.a, "bearer.facade.getSession", {
      headers: { authorization: `bEaReR ${authToken}` },
    })) as { ok: boolean; status?: number; value?: { user?: { id?: string } } | null };
    expect(bearerFacade.ok).toBe(true);
    expect(bearerFacade.value?.user?.id).toBe(created.body.user.id);

    const bearerDirect = (await directOp(s.a, "bearer.direct.getSession", {
      headers: { authorization: `bEaReR ${authToken}` },
    })) as {
      ok: boolean;
      status?: number;
      value?: { user?: { id?: string } } | null;
      headers?: Array<[string, string]>;
    };
    expect(bearerDirect.ok).toBe(true);
    expect(bearerDirect.status).toBe(200);
    expect(bearerDirect.value?.user?.id).toBe(created.body.user.id);
    expect(
      bearerDirect.headers?.some(
        ([name, value]) => name === "cache-control" && value === "no-store",
      ),
    ).toBe(true);

    const bearerInvalid = (await directOp(s.a, "bearer.facade.getSession", {
      headers: { authorization: "Bearer invalid.token" },
    })) as { ok: boolean; value?: unknown };
    expect(bearerInvalid.ok).toBe(true);
    expect(bearerInvalid.value).toBeNull();

    const generateFacade = (await directOp(
      s.a,
      "oneTimeToken.facade.generateOneTimeToken",
      { cookie },
    )) as { ok: boolean; status?: number; value?: { token?: string } };
    expect(generateFacade.ok).toBe(true);
    expect(generateFacade.status).toBe(200);
    expect(generateFacade.value?.token).toMatch(/^[A-Za-z0-9_-]{32}$/);

    const generateDirect = (await directOp(
      s.a,
      "oneTimeToken.direct.generateOneTimeToken",
      { cookie },
    )) as {
      ok: boolean;
      status?: number;
      value?: { token?: string };
      headers?: Array<[string, string]>;
    };
    expect(generateDirect.ok).toBe(true);
    expect(generateDirect.status).toBe(200);
    expect(generateDirect.value?.token).toMatch(/^[A-Za-z0-9_-]{32}$/);
    expect(
      generateDirect.headers?.some(
        ([name, value]) => name === "content-type" && value.includes("application/json"),
      ),
    ).toBe(true);

    const verifyDirect = (await directOp(
      s.a,
      "oneTimeToken.direct.verifyOneTimeToken",
      { body: { token: generateDirect.value!.token } },
    )) as {
      ok: boolean;
      status?: number;
      value?: { user?: { id?: string }; session?: { token?: string } };
      headers?: Array<[string, string]>;
    };
    expect(verifyDirect.ok).toBe(true);
    expect(verifyDirect.status).toBe(200);
    expect(verifyDirect.value?.user?.id).toBe(created.body.user.id);
    expect(
      verifyDirect.headers?.some(
        ([name, value]) =>
          name === "set-cookie" &&
          value.startsWith("better-auth.session_token="),
      ),
    ).toBe(true);

    const verifyFacade = (await directOp(
      s.a,
      "oneTimeToken.facade.verifyOneTimeToken",
      { body: { token: generateFacade.value!.token } },
    )) as {
      ok: boolean;
      status?: number;
      value?: {
        user?: { id?: string; email?: string };
        session?: { token?: string; userId?: string };
      };
    };
    expect(verifyFacade.ok).toBe(true);
    expect(verifyFacade.status).toBe(200);
    expect(verifyFacade.value?.user?.id).toBe(created.body.user.id);
    expect(verifyFacade.value?.user?.email).toBe(created.email);
    expect(verifyFacade.value?.session?.userId).toBe(created.body.user.id);

    const verifyFacadeError = (await directOp(
      s.a,
      "oneTimeToken.facade.verifyOneTimeToken",
      { body: { token: "invalid-token" } },
    )) as {
      ok: boolean;
      status?: number;
      code?: string;
      message?: string;
    };
    expect(verifyFacadeError.ok).toBe(false);
    expect(verifyFacadeError.status).toBe(400);
    expect(verifyFacadeError.code).toBe("");
    expect(verifyFacadeError.message).toBe("Invalid token");

    const verifyFacadeValidation = (await directOp(
      s.a,
      "oneTimeToken.facade.verifyOneTimeToken",
      { body: { token: 1 } },
    )) as {
      ok: boolean;
      status?: number;
      code?: string;
      message?: string;
    };
    expect(verifyFacadeValidation.ok).toBe(false);
    expect(verifyFacadeValidation.status).toBe(400);
    expect(verifyFacadeValidation.code).toBe("VALIDATION_ERROR");
    expect(verifyFacadeValidation.message).toBe(
      "[body.token] Invalid input: expected string, received number",
    );

    const generateFacadeUnauthorized = (await directOp(
      s.a,
      "oneTimeToken.facade.generateOneTimeToken",
      {},
    )) as {
      ok: boolean;
      status?: number;
      code?: string;
      message?: string;
    };
    expect(generateFacadeUnauthorized.ok).toBe(false);
    expect(generateFacadeUnauthorized.status).toBe(401);
    expect(generateFacadeUnauthorized.code).toBe("UNAUTHORIZED");
    expect(generateFacadeUnauthorized.message).toBe("Unauthorized");

    const verifyError = (await directOp(
      s.a,
      "oneTimeToken.direct.verifyOneTimeToken",
      { body: { token: "invalid-token" } },
    )) as {
      ok: boolean;
      status?: number;
      code?: string;
      message?: string;
      headers?: Array<[string, string]>;
    };
    expect(verifyError.ok).toBe(false);
    expect(verifyError.status).toBe(400);
    expect(verifyError.message).toBe("Invalid token");
    expect(Array.isArray(verifyError.headers)).toBe(true);

    // Private probe operations are never mounted on the public HTTP listener.
    for (const operation of [
      "oneTimeToken.facade.generateOneTimeToken",
      "oneTimeToken.facade.verifyOneTimeToken",
      "oneTimeToken.direct.generateOneTimeToken",
      "oneTimeToken.direct.verifyOneTimeToken",
      "bearer.facade.getSession",
      "bearer.direct.getSession",
    ]) {
      const response = await s.a.request(`/${operation}`, {
        method: "POST",
        credentials: "omit",
        headers: { "content-type": "application/json" },
        body: "{}",
      });
      expect(response.status, operation).toBe(404);
    }

    const bloodSide =
      s.pairing.a === "blood" ? s.a : s.pairing.b === "blood" ? s.b : null;
    for (const side of [s.a, s.b]) {
      const summary = (await directOp(side, "registry.inventory", {})) as {
        operations: Array<{
          id: string;
          method: string;
          path: string;
          visibility: string;
        }>;
        features: string[];
      };
      const ids = summary.operations.map((op) => `${op.method} ${op.path}`);
      expect(ids).toContain("GET /one-time-token/generate");
      expect(ids).toContain("POST /one-time-token/verify");
      const generateOp = summary.operations.find(
        (op) => op.id === "generateOneTimeToken",
      );
      expect(generateOp?.visibility).toBe("public");
      const verifyOp = summary.operations.find(
        (op) => op.id === "verifyOneTimeToken",
      );
      expect(verifyOp?.visibility).toBe("public");
      expect(
        summary.operations.some((op) => op.id.startsWith("oneTimeToken.")),
      ).toBe(false);
      if (bloodSide !== null && side === bloodSide) {
        expect(summary.features).toContain("bearer");
        expect(summary.features).toContain("one_time_token");
      }
    }
  });
}, { timeout: 600_000 });
