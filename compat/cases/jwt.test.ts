import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { expect, it } from "bun:test";
import * as jose from "jose";
import { renderBloodHostConfig } from "../harness/blood.js";
import { seedAuthenticatedUserForSide } from "../harness/fast-seed.js";
import { runPair, scenario, type Pair, type Side } from "../harness/pair.js";
import { ensureBloodHosts, ensureSchemaTool } from "../harness/probes.js";
import { referenceProfile, type Profile } from "../harness/profile.js";
import {
  jwtChunkedProfile,
  jwtConfiguredProfile,
  jwtCustomPathProfile,
  jwtDefaultProfile,
  jwtDisableHeaderProfile,
  jwtDisabledProfile,
  jwtEs256Profile,
  jwtEs512Profile,
  jwtExpirationNumberProfile,
  jwtKeyPairConfigsProfile,
  jwtMappedProfile,
  jwtOverridesProfile,
  jwtPlaintextKeyProfile,
  jwtProfile,
  jwtPs256Profile,
  jwtRemoteUrlProfile,
  jwtRotationProfile,
  jwtRs256Profile,
  jwtSerialProfile,
} from "../profiles/jwt.js";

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

type DirectEnvelope = {
  ok: boolean;
  status?: number;
  code?: string;
  message?: string;
  value?: any;
  headers?: Array<[string, string]>;
};

async function jwtDirect(
  side: Side,
  operation: string,
  input: object,
): Promise<DirectEnvelope> {
  return (await directOp(side, `jwt.direct.${operation}`, input)) as DirectEnvelope;
}

async function jwtFacade(
  side: Side,
  operation: string,
  input: object,
): Promise<DirectEnvelope> {
  return (await directOp(side, `jwt.facade.${operation}`, input)) as DirectEnvelope;
}

async function signUp(
  side: Side,
  origin: string,
  label: string,
  extra: Record<string, unknown> = {},
): Promise<{
  email: string;
  password: string;
  response: Response;
  body: { user: { id: string; email: string; name?: string }; token?: string };
  cookies: string[];
  cookie: string;
}> {
  const email = uniqueEmail(label);
  if (Object.keys(extra).length === 0) {
    const seeded = await seedAuthenticatedUserForSide(side, {
      label,
      name: `JWT ${label}`,
      email,
    });
    if (seeded) {
      return {
        email: seeded.email,
        password: seeded.password,
        response: new Response(null, { status: 200 }),
        body: {
          user: { id: seeded.userId, email: seeded.email, name: `JWT ${label}` },
          token: seeded.token,
        },
        cookies: [seeded.setCookieHeader],
        cookie: seeded.cookie,
      };
    }
  }
  const password = syntheticPassword();
  const response = await postJson(side, origin, "/sign-up/email", {
    name: `JWT ${label}`,
    email,
    password,
    ...extra,
  });
  expect(response.status).toBe(200);
  const body = (await response.json()) as {
    user: { id: string; email: string };
    token?: string;
  };
  const cookies = response.headers.getSetCookie();
  const cookie = cookies
    .map((entry) => entry.split(";")[0]!)
    .filter((entry) => entry.includes("=") && !entry.endsWith("="))
    .join("; ");
  return { email, password, response, body, cookies, cookie };
}

async function signIn(
  side: Side,
  origin: string,
  email: string,
  password: string,
): Promise<{
  response: Response;
  body: { user: { id: string; email: string }; session?: { token?: string } };
  cookie: string;
  sessionCookie: string;
  sessionDataCookie: string;
  cookies: string[];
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
  const cookies = response.headers
    .getSetCookie()
    .map((entry) => entry.split(";")[0]!)
    .filter((entry) => entry.includes("="));
  const sessionCookie =
    cookies.find((entry) => entry.startsWith("better-auth.session_token=")) ?? "";
  if (!sessionCookie) throw new Error("session cookie missing");
  const sessionDataCookie =
    cookies.find((entry) => entry.startsWith("better-auth.session_data=")) ?? "";
  return {
    response,
    body,
    cookie: cookies.join("; "),
    sessionCookie,
    sessionDataCookie,
    cookies: response.headers.getSetCookie(),
  };
}

async function fetchJson(
  side: Side,
  path: string,
  headers: Record<string, string> = {},
): Promise<{ response: Response; text: string; body: any }> {
  const response = await getWithHeaders(side, path, headers);
  const text = await response.text();
  let body: unknown = null;
  if (text.length > 0) {
    try {
      body = JSON.parse(text);
    } catch {
      body = text;
    }
  }
  return { response, text, body };
}

async function getToken(
  side: Side,
  cookie: string,
): Promise<{ response: Response; token: string; body: any }> {
  const result = await fetchJson(side, "/token", { cookie });
  return { response: result.response, token: result.body?.token ?? "", body: result.body };
}

async function getJwks(
  side: Side,
  path = "/jwks",
): Promise<{ response: Response; jwks: jose.JSONWebKeySet; body: any }> {
  const result = await fetchJson(side, path, {});
  return { response: result.response, jwks: result.body as jose.JSONWebKeySet, body: result.body };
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

function base64urlJson(value: unknown): string {
  return Buffer.from(JSON.stringify(value)).toString("base64url");
}

function tamperHeaderAlg(token: string, alg: string): string {
  const parts = token.split(".");
  const header = JSON.parse(
    Buffer.from(parts[0]!, "base64url").toString("utf8"),
  ) as Record<string, unknown>;
  header.alg = alg;
  return `${base64urlJson(header)}.${parts[1]!}.${parts[2]!}`;
}

function tamperSignature(token: string): string {
  const parts = token.split(".");
  const bytes = Buffer.from(parts[2]!, "base64url");
  bytes[Math.floor(bytes.length / 2)]! ^= 0x01;
  return `${parts[0]!}.${parts[1]!}.${bytes.toString("base64url")}`;
}

async function verifyIndependent(
  token: string,
  jwks: jose.JSONWebKeySet,
  options: jose.JWTVerifyOptions = {},
): Promise<jose.JWTPayload> {
  const local = jose.createLocalJWKSet(jwks);
  const result = await jose.jwtVerify(token, local, options);
  return result.payload;
}

// ---------------------------------------------------------------------------
// Required scenario: purpose-separated access JWT and JWKS
// ---------------------------------------------------------------------------

scenario("jwt", async (s) => {
  const origin = s.profile.origin;
  const created = await signUp(s.a, origin, "separate-purposes");
  const login = await signIn(s.b, origin, created.email, created.password);
  const user = created.body.user;

  const tokenResponse = await getWithHeaders(s.a, "/token", {
    cookie: login.cookie,
  });
  expect(tokenResponse.status).toBe(200);
  const { token } = (await tokenResponse.json()) as { token: string };
  expect(typeof token).toBe("string");
  expect(token.split(".")).toHaveLength(3);

  const peerVerified = (await directOp(s.b, "jwt.direct.verifyJWT", {
    body: { token },
  })) as {
    ok: boolean;
    status?: number;
    value?: { payload?: Record<string, unknown> | null };
  };
  expect(peerVerified.ok).toBe(true);
  expect(peerVerified.status).toBe(200);
  const peerPayload = peerVerified.value?.payload;
  expect(peerPayload).not.toBeNull();
  expect(typeof peerPayload).toBe("object");
  const payload = peerPayload as { sub?: string; [key: string]: unknown };
  expect(payload.id).toBe(user.id);
  expect(payload.email).toBe(created.email);
  expect(payload.iss).toBe(origin);
  expect(payload.aud).toBe(origin);
  expect(typeof payload.iat).toBe("number");
  expect(typeof payload.exp).toBe("number");
  expect(Number(payload.exp)).toBeGreaterThan(Number(payload.iat));

  // Reverse cross-host direction: token minted by side B, verified by side A.
  const reverseTokenResponse = await getWithHeaders(s.b, "/token", {
    cookie: login.cookie,
  });
  expect(reverseTokenResponse.status).toBe(200);
  const { token: reverseToken } = (await reverseTokenResponse.json()) as {
    token: string;
  };
  expect(reverseToken.split(".")).toHaveLength(3);
  const reversePeerVerified = (await directOp(s.a, "jwt.direct.verifyJWT", {
    body: { token: reverseToken },
  })) as {
    ok: boolean;
    status?: number;
    value?: { payload?: Record<string, unknown> | null };
  };
  expect(reversePeerVerified.ok).toBe(true);
  expect(reversePeerVerified.status).toBe(200);
  expect(reversePeerVerified.value?.payload?.sub).toBe(user.id);

  const jwksResponse = await getWithHeaders(s.b, "/jwks", {});
  expect(jwksResponse.status).toBe(200);
  const jwks = (await jwksResponse.json()) as {
    keys: Array<Record<string, unknown>>;
  };
  expect(jwks.keys.length).toBeGreaterThan(0);
  expect(jwks.keys[0]!.kty).toBe("OKP");
  expect(jwks.keys[0]!.alg).toBe("EdDSA");
  expect(jwks.keys[0]!.crv).toBe("Ed25519");
  expect(jwks.keys[0]!.kid).toBeTypeOf("string");
  expect(jwks.keys[0]!.privateKey).toBeUndefined();
  expect(jwks.keys[0]!.d).toBeUndefined();

  const jwksFromA = await getWithHeaders(s.a, "/jwks", {});
  expect(jwksFromA.status).toBe(200);
  const jwksA = (await jwksFromA.json()) as jose.JSONWebKeySet;
  expect(jwksA.keys).toHaveLength(1);
  expect(jwksA.keys[0]!.kid).toBe(String(jwks.keys[0]!.kid));

  const localJwks = jose.createLocalJWKSet(jwks as jose.JSONWebKeySet);
  const independent = await jose.jwtVerify(token, localJwks, {
    issuer: origin,
    audience: origin,
  });
  expect(independent.payload.sub).toBe(user.id);
  expect<unknown>(independent.payload).toEqual(peerPayload);

  const reverseIndependent = await jose.jwtVerify(
    reverseToken,
    jose.createLocalJWKSet(jwksA),
    { issuer: origin, audience: origin },
  );
  expect(reverseIndependent.payload.sub).toBe(user.id);

  const jwksRows = await rowsFor(s, "jwks");
  expect(jwksRows).toHaveLength(1);
  expect(jwksRows[0]!.privateKey).not.toContain("Ed25519");
  expect(String(jwksRows[0]!.publicKey)).toContain("OKP");

  await s.db.query('DELETE FROM "session" WHERE "userId" = $1', [user.id]);
  const read = await getWithHeaders(s.b, "/get-session", {
    cookie: `better-auth.session_data=${token}; ${login.sessionCookie}`,
  });
  expect(read.status).toBe(200);
  expect(payload.sub).toBe(user.id);
  expect(await read.json()).toBeNull();
});

// ---------------------------------------------------------------------------
// /token, /jwks, set-auth-jwt, cookie cache purpose separation
// ---------------------------------------------------------------------------

it("jwt token, jwks, set-auth-jwt header and session boundaries", async () => {
  await runPair(jwtProfile, async (s) => {
    const origin = s.profile.origin;
    const created = await signUp(s.a, origin, "headers");
    const login = await signIn(s.b, origin, created.email, created.password);

    const unauthorized = await getWithHeaders(s.a, "/token", {});
    expect(unauthorized.status).toBe(401);
    const unauthorizedBody = (await unauthorized.json()) as { code?: string; message?: string };
    expect(unauthorizedBody.code).toBe("UNAUTHORIZED");
    expect(unauthorizedBody.message).toBe("Unauthorized");

    const { token } = await getToken(s.b, login.cookie);
    expect(token.split(".")).toHaveLength(3);
    const header = jose.decodeProtectedHeader(token);
    expect(header.alg).toBe("EdDSA");
    expect(header.kid).toBeTypeOf("string");
    expect(header.typ).toBeUndefined();
    const claims = jose.decodeJwt(token);
    expect(claims.sub).toBe(created.body.user.id);
    expect(claims.id).toBe(created.body.user.id);
    expect(claims.email).toBe(created.email);
    expect(claims.iss).toBe(origin);
    expect(claims.aud).toBe(origin);
    expect(Number(claims.exp) - Number(claims.iat)).toBe(900);

    const { jwks } = await getJwks(s.a);
    expect(jwks.keys).toHaveLength(1);
    expect(jwks.keys[0]!.kid).toBe(header.kid);
    expect(jwks.keys[0]!.alg).toBe("EdDSA");
    expect(jwks.keys[0]!.use).toBeUndefined();
    expect(Object.keys(jwks.keys[0]!).sort()).toEqual(
      ["alg", "crv", "kid", "kty", "x"].sort(),
    );
    const verified = await verifyIndependent(token, jwks, {
      issuer: origin,
      audience: origin,
    });
    expect(verified.sub).toBe(created.body.user.id);
    const peerVerified = await jwtDirect(s.a, "verifyJWT", {
      body: { token },
    });
    expect(peerVerified.value?.payload?.sub).toBe(created.body.user.id);

    // set-auth-jwt on /get-session for live session (read from the other host).
    const sessionRead = await fetchJson(s.a, "/get-session", {
      cookie: login.cookie,
    });
    expect(sessionRead.response.status).toBe(200);
    expect(sessionRead.body.user.id).toBe(created.body.user.id);
    const authJwt = sessionRead.response.headers.get("set-auth-jwt");
    expect(authJwt).toBeTruthy();
    expect(
      sessionRead.response.headers.get("access-control-expose-headers"),
    ).toContain("set-auth-jwt");
    const headerVerified = await verifyIndependent(authJwt!, jwks, {
      issuer: origin,
      audience: origin,
    });
    expect(headerVerified.sub).toBe(created.body.user.id);
    expect(headerVerified.id).toBe(created.body.user.id);

    // No header without a session.
    const anonymous = await fetchJson(s.b, "/get-session", {});
    expect(anonymous.response.headers.get("set-auth-jwt")).toBeNull();

    // Expired session gets no header.
    const expired = await signUp(s.b, origin, "expired");
    const expiredLogin = await signIn(s.a, origin, expired.email, expired.password);
    await s.db.query(
      'UPDATE "session" SET "expiresAt" = $1 WHERE "userId" = $2',
      [new Date(Date.now() - 60_000).toISOString(), expired.body.user.id],
    );
    const expiredRead = await fetchJson(s.b, "/get-session", {
      cookie: expiredLogin.sessionCookie,
    });
    expect(expiredRead.body).toBeNull();
    expect(expiredRead.response.headers.get("set-auth-jwt")).toBeNull();

    // Revoked session gets no header.
    const revoked = await signUp(s.a, origin, "revoked");
    const revokedLogin = await signIn(s.b, origin, revoked.email, revoked.password);
    await s.db.query('DELETE FROM "session" WHERE "userId" = $1', [
      revoked.body.user.id,
    ]);
    const revokedRead = await fetchJson(s.a, "/get-session", {
      cookie: revokedLogin.sessionCookie,
    });
    expect(revokedRead.body).toBeNull();
    expect(revokedRead.response.headers.get("set-auth-jwt")).toBeNull();

    // Cookie cache is purpose-bound: typ/aud/iss/sub/sid and JWKS key.
    expect(login.sessionDataCookie).toContain("better-auth.session_data=");
    const cacheToken = login.sessionDataCookie.slice(
      login.sessionDataCookie.indexOf("=") + 1,
    );
    const cacheHeader = jose.decodeProtectedHeader(cacheToken);
    expect(cacheHeader.typ).toBe("better-auth.session-cache+jwt");
    expect(cacheHeader.alg).toBe("EdDSA");
    expect(cacheHeader.kid).toBe(header.kid);
    const cachePayload = jose.decodeJwt(cacheToken);
    expect(cachePayload.iss).toBe(origin);
    expect(cachePayload.aud).toBe("better-auth:session-cache");
    expect(cachePayload.sub).toBe(created.body.user.id);
    const sessionRows = await s.db.query(
      'SELECT "token" FROM "session" WHERE "userId" = $1 ORDER BY "createdAt"',
      [created.body.user.id],
    );
    const tokensBefore = new Set(
      (sessionRows.rows as Array<{ token: string }>).map((row) => row.token),
    );
    expect(tokensBefore.has(String(cachePayload.sid))).toBe(true);
    const firstSessionToken = String(cachePayload.sid);
    expect(cachePayload.session).toBeDefined();
    expect(cachePayload.user).toBeDefined();
    const cacheVerified = await jose.jwtVerify(
      cacheToken,
      jose.createLocalJWKSet(jwks),
      { issuer: origin, audience: "better-auth:session-cache" },
    );
    expect(cacheVerified.payload.sid).toBe(firstSessionToken);

    // Access JWT cannot verify as cookie cache and cookie cache cannot verify
    // as an access JWT.
    const accessAsCache = await jose.jwtVerify(
      token,
      jose.createLocalJWKSet(jwks),
      { issuer: origin, audience: "better-auth:session-cache" },
    ).catch(() => null);
    expect(accessAsCache).toBeNull();
    const cacheAsAccess = await jwtDirect(s.a, "verifyJWT", {
      body: { token: cacheToken },
    });
    expect(cacheAsAccess.ok).toBe(true);
    expect(cacheAsAccess.value?.payload).toBeNull();

    // Cache cookie alone cannot populate a browser session.
    const cacheOnly = await fetchJson(s.b, "/get-session", {
      cookie: `better-auth.session_data=${cacheToken}`,
    });
    expect(cacheOnly.body).toBeNull();

    // Cache from another session token is ignored and falls back to DB.
    const second = await signIn(s.a, origin, created.email, created.password);
    const mixed = await fetchJson(s.b, "/get-session", {
      cookie: `better-auth.session_data=${cacheToken}; ${second.sessionCookie}`,
    });
    const sessionRowsAfter = await s.db.query(
      'SELECT "token" FROM "session" WHERE "userId" = $1 ORDER BY "createdAt"',
      [created.body.user.id],
    );
    const newTokens = (sessionRowsAfter.rows as Array<{ token: string }>)
      .map((row) => row.token)
      .filter((token) => !tokensBefore.has(token));
    expect(newTokens).toHaveLength(1);
    expect(mixed.body.session.token).toBe(newTokens[0]);
    expect(mixed.body.session.token).not.toBe(firstSessionToken);

    // Tampered cache is ignored and replaced, falling back to DB.
    const tamperedCache = tamperSignature(cacheToken);
    const tamperedRead = await fetchJson(s.a, "/get-session", {
      cookie: `better-auth.session_data=${tamperedCache}; ${login.sessionCookie}`,
    });
    expect(tamperedRead.body.user.id).toBe(created.body.user.id);
    const replaced = tamperedRead.response.headers
      .getSetCookie()
      .filter(
        (entry) =>
          entry.startsWith("better-auth.session_data=") &&
          !entry.startsWith("better-auth.session_data=;"),
      )
      .at(-1);
    expect(replaced).toBeTruthy();
    const replacedValue = replaced!.split(";")[0]!.slice("better-auth.session_data=".length);
    expect(jose.decodeProtectedHeader(replacedValue).typ).toBe(
      "better-auth.session-cache+jwt",
    );

    // Cross-host cookie-cache flow in both directions: cache JWT signed by
    // one host is accepted by the other host (including after DB row deletion),
    // while an explicit DB bypass returns null.
    for (const [writer, reader, label] of [
      [s.a, s.b, "a-to-b"],
      [s.b, s.a, "b-to-a"],
    ] as const) {
      const cross = await signUp(writer, origin, `cross-cache-${label}`);
      const crossLogin = await signIn(
        writer,
        origin,
        cross.email,
        cross.password,
      );
      const crossCacheToken = crossLogin.sessionDataCookie.slice(
        crossLogin.sessionDataCookie.indexOf("=") + 1,
      );
      const crossCachePayload = jose.decodeJwt(crossCacheToken);
      const crossSid = String(crossCachePayload.sid);
      expect(crossCachePayload.user).toBeDefined();
      const live = await fetchJson(reader, "/get-session", {
        cookie: crossLogin.cookie,
      });
      expect(live.body.user.id).toBe(cross.body.user.id);
      await s.db.query('DELETE FROM "session" WHERE "token" = $1', [crossSid]);
      const cached = await fetchJson(reader, "/get-session", {
        cookie: crossLogin.cookie,
      });
      expect(cached.body?.user?.id).toBe(cross.body.user.id);
      expect(cached.body?.session?.token).toBe(crossSid);
      const bypass = await fetchJson(
        writer,
        "/get-session?disableCookieCache=true",
        { cookie: crossLogin.cookie },
      );
      expect(bypass.body).toBeNull();
    }

    // Large (>4 KB encoded payload) EdDSA signing on one host and
    // verification on the other, plus independent JOSE verification.
    const now = Math.floor(Date.now() / 1000);
    const largeBlob = "x".repeat(6000);
    const largeSigned = await jwtDirect(s.a, "signJWT", {
      body: {
        payload: {
          sub: "large-eddsa",
          iat: now,
          exp: now + 300,
          blob: largeBlob,
        },
      },
    });
    expect(largeSigned.ok).toBe(true);
    const largeToken = largeSigned.value.token as string;
    expect(largeToken.split(".")[1]!.length).toBeGreaterThan(4096);
    const largeVerified = await jwtDirect(s.b, "verifyJWT", {
      body: { token: largeToken },
    });
    expect(largeVerified.value?.payload?.sub).toBe("large-eddsa");
    expect(largeVerified.value?.payload?.blob).toBe(largeBlob);
    const independentLarge = await verifyIndependent(largeToken, jwks, {
      issuer: origin,
      audience: origin,
    });
    expect(independentLarge.blob).toBe(largeBlob);
  });

  await runPair(jwtDisableHeaderProfile, async (s) => {
    const origin = s.profile.origin;
    const created = await signUp(s.a, origin, "disable-header");
    const login = { cookie: created.cookie };
    const read = await fetchJson(s.a, "/get-session", { cookie: login.cookie });
    expect(read.body.user.id).toBe(created.body.user.id);
    expect(read.response.headers.get("set-auth-jwt")).toBeNull();
    const { token } = await getToken(s.b, login.cookie);
    expect(token.split(".")).toHaveLength(3);
    const verified = await jwtDirect(s.a, "verifyJWT", { body: { token } });
    expect(verified.value?.payload?.sub).toBe(created.body.user.id);
  });
}, { timeout: 600_000 });

// ---------------------------------------------------------------------------
// All algorithms and token validation boundaries
// ---------------------------------------------------------------------------

it("jwt supported algorithms, JWKS shapes and invalid tokens", async () => {
  const algorithmProfiles: Array<{
    profile: Profile;
    alg: string;
    kty: string;
    crv?: string;
    coordLen?: number;
    nLen?: number;
  }> = [
    { profile: jwtEs256Profile, alg: "ES256", kty: "EC", crv: "P-256", coordLen: 43 },
    { profile: jwtEs512Profile, alg: "ES512", kty: "EC", crv: "P-521", coordLen: 88 },
    { profile: jwtPs256Profile, alg: "PS256", kty: "RSA", nLen: 342 },
    { profile: jwtRs256Profile, alg: "RS256", kty: "RSA", nLen: 342 },
  ];
  for (const entry of algorithmProfiles) {
    await runPair(entry.profile, async (s) => {
      const origin = s.profile.origin;
      const created = await signUp(s.a, origin, `alg-${entry.alg}`);
      const login = { cookie: created.cookie };
      const { token } = await getToken(s.a, login.cookie);
      const header = jose.decodeProtectedHeader(token);
      expect(header.alg, entry.alg).toBe(entry.alg);
      expect(header.kid, entry.alg).toBeTypeOf("string");

      // Key minted by side A is published and consumed by side B.
      const { jwks } = await getJwks(s.b);
      expect(jwks.keys, entry.alg).toHaveLength(1);
      const key = jwks.keys[0]!;
      expect(key.alg, entry.alg).toBe(entry.alg);
      expect(key.kty, entry.alg).toBe(entry.kty);
      expect(key.kid, entry.alg).toBe(header.kid);
      expect((key as Record<string, unknown>).d, entry.alg).toBeUndefined();
      expect((key as Record<string, unknown>).privateKey, entry.alg).toBeUndefined();
      if (entry.crv !== undefined) {
        expect(key.crv, entry.alg).toBe(entry.crv);
        expect(String(key.x).length, entry.alg).toBe(entry.coordLen!);
        expect(String(key.y).length, entry.alg).toBe(entry.coordLen!);
        expect(key.n, entry.alg).toBeUndefined();
      } else {
        expect(key.crv, entry.alg).toBeUndefined();
        expect(String(key.n).length, entry.alg).toBe(entry.nLen!);
        expect(key.e, entry.alg).toBe("AQAB");
      }
      const verified = await verifyIndependent(token, jwks, {
        issuer: origin,
        audience: origin,
      });
      expect(verified.sub, entry.alg).toBe(created.body.user.id);
      const peer = await jwtDirect(s.b, "verifyJWT", { body: { token } });
      expect(peer.ok, entry.alg).toBe(true);
      expect(peer.value?.payload?.sub, entry.alg).toBe(created.body.user.id);

      const { jwks: jwksFromA } = await getJwks(s.a);
      expect(jwksFromA.keys[0]!.kid, entry.alg).toBe(header.kid);

      // Direct signing with custom claims works for each algorithm; sign on
      // side B and verify on side A (cross-host in mixed pairings).
      const now = Math.floor(Date.now() / 1000);
      const signed = await jwtDirect(s.b, "signJWT", {
        body: {
          payload: {
            sub: "custom-sub",
            iat: now,
            exp: now + 600,
            iss: origin,
            aud: origin,
            custom: entry.alg,
          },
        },
      });
      expect(signed.ok, entry.alg).toBe(true);
      expect(signed.status, entry.alg).toBe(200);
      expect(jose.decodeProtectedHeader(signed.value.token).alg).toBe(entry.alg);
      const independentSigned = await verifyIndependent(
        signed.value.token,
        jwksFromA,
        { issuer: origin, audience: origin },
      );
      expect(independentSigned.sub).toBe("custom-sub");
      expect(independentSigned.custom).toBe(entry.alg);
      const signedPeer = await jwtDirect(s.a, "verifyJWT", {
        body: { token: signed.value.token },
      });
      expect(signedPeer.value?.payload?.sub, entry.alg).toBe("custom-sub");

      // Large (>4 KB base64url payload) tokens verify consistently for every
      // algorithm, across hosts and with independent JOSE.
      const largeBlob = "x".repeat(6000);
      const largeSigned = await jwtDirect(s.b, "signJWT", {
        body: {
          payload: {
            sub: "large-sub",
            iat: now,
            exp: now + 600,
            iss: origin,
            aud: origin,
            blob: largeBlob,
          },
        },
      });
      expect(largeSigned.ok, entry.alg).toBe(true);
      const largeToken = largeSigned.value.token as string;
      expect(largeToken.split(".")[1]!.length, entry.alg).toBeGreaterThan(4096);
      const largeVerified = await jwtDirect(s.a, "verifyJWT", {
        body: { token: largeToken },
      });
      expect(largeVerified.value?.payload?.sub, entry.alg).toBe("large-sub");
      expect(largeVerified.value?.payload?.blob, entry.alg).toBe(largeBlob);
      const largeIndependent = await verifyIndependent(
        largeToken,
        jwksFromA,
        { issuer: origin, audience: origin },
      );
      expect(largeIndependent.blob).toBe(largeBlob);

      // Wrong audience / issuer / expired / corrupted / wrong alg header.
      let invalidIndex = 0;
      for (const payload of [
        { sub: "u", aud: "other-aud", iss: origin, exp: now + 600 },
        { sub: "u", aud: origin, iss: "https://other.example", exp: now + 600 },
        { sub: "u", aud: origin, iss: origin, exp: now - 60 },
      ]) {
        const signer = invalidIndex % 2 === 0 ? s.a : s.b;
        const verifier = invalidIndex % 2 === 0 ? s.b : s.a;
        invalidIndex += 1;
        const bad = await jwtDirect(signer, "signJWT", { body: { payload } });
        expect(bad.ok, entry.alg).toBe(true);
        const verifiedBad = await jwtDirect(verifier, "verifyJWT", {
          body: { token: bad.value.token },
        });
        expect(verifiedBad.ok, entry.alg).toBe(true);
        expect(verifiedBad.value?.payload, entry.alg).toBeNull();
      }
      const corrupt = await jwtDirect(s.b, "verifyJWT", {
        body: { token: tamperSignature(token) },
      });
      expect(corrupt.value?.payload, entry.alg).toBeNull();
      const wrongAlg = tamperHeaderAlg(token, entry.alg === "ES256" ? "ES512" : "ES256");
      const wrongAlgVerified = await jwtDirect(s.a, "verifyJWT", {
        body: { token: wrongAlg },
      });
      expect(wrongAlgVerified.value?.payload, entry.alg).toBeNull();
      const issuerOverride = await jwtDirect(s.b, "verifyJWT", {
        body: { token, issuer: "https://other.example" },
      });
      expect(issuerOverride.value?.payload, entry.alg).toBeNull();
      const issuerMatch = await jwtDirect(s.a, "verifyJWT", {
        body: { token, issuer: origin },
      });
      expect(issuerMatch.value?.payload?.sub, entry.alg).toBe(created.body.user.id);
    });
  }
}, { timeout: 900_000 });

// ---------------------------------------------------------------------------
// Direct signJWT/verifyJWT, overrides, subject/definePayload/expiration
// ---------------------------------------------------------------------------

it("jwt direct signing, verification and overrides", async () => {
  await runPair(jwtDefaultProfile, async (s) => {
    const origin = s.profile.origin;
    const created = await signUp(s.a, origin, "direct");
    const login = { cookie: created.cookie };

    const now = Math.floor(Date.now() / 1000);
    const signed = await jwtDirect(s.a, "signJWT", {
      body: {
        payload: { sub: "subject-1", iat: now, exp: now + 120, custom: "value" },
      },
    });
    expect(signed.ok).toBe(true);
    expect(signed.status).toBe(200);
    const claims = jose.decodeJwt(signed.value.token);
    expect(claims.sub).toBe("subject-1");
    expect(claims.custom).toBe("value");
    expect(claims.iss).toBe(origin);
    expect(claims.aud).toBe(origin);
    expect(claims.exp).toBe(now + 120);

    const verified = await jwtDirect(s.b, "verifyJWT", {
      body: { token: signed.value.token },
    });
    expect(verified.ok).toBe(true);
    expect(verified.status).toBe(200);
    expect(verified.value.payload.sub).toBe("subject-1");
    expect(verified.value.payload.custom).toBe("value");

    const invalid = await jwtDirect(s.a, "verifyJWT", {
      body: { token: "not.a.jwt" },
    });
    expect(invalid.ok).toBe(true);
    expect(invalid.value.payload).toBeNull();

    // Payload iss/aud/exp override defaults; direct verify rejects mismatch.
    const customSigned = await jwtDirect(s.b, "signJWT", {
      body: {
        payload: {
          sub: "u2",
          iat: now,
          exp: 4102444800,
          iss: "https://payload-issuer.example",
          aud: "payload-aud",
        },
      },
    });
    const customClaims = jose.decodeJwt(customSigned.value.token);
    expect(customClaims.iss).toBe("https://payload-issuer.example");
    expect(customClaims.aud).toBe("payload-aud");
    expect(customClaims.exp).toBe(4102444800);
    const rejected = await jwtDirect(s.a, "verifyJWT", {
      body: { token: customSigned.value.token },
    });
    expect(rejected.value.payload).toBeNull();
    const issuerOverrideOnly = await jwtDirect(s.b, "verifyJWT", {
      body: {
        token: customSigned.value.token,
        issuer: "https://payload-issuer.example",
      },
    });
    expect(issuerOverrideOnly.value.payload).toBeNull();

    // overrideOptions replace jwt options for one call.
    const overridden = await jwtDirect(s.a, "signJWT", {
      body: {
        payload: { sub: "u3", iat: now },
        overrideOptions: {
          jwt: {
            issuer: "https://override.example",
            audience: "override-aud",
            expirationTime: "1h",
          },
        },
      },
    });
    expect(overridden.ok).toBe(true);
    const overrideClaims = jose.decodeJwt(overridden.value.token);
    expect(overrideClaims.iss).toBe("https://override.example");
    expect(overrideClaims.aud).toBe("override-aud");
    expect(Number(overrideClaims.exp) - now).toBe(3600);
    const { jwks } = await getJwks(s.b);
    const overrideVerified = await verifyIndependent(
      overridden.value.token,
      jwks,
      { issuer: "https://override.example", audience: "override-aud" },
    );
    expect(overrideVerified.sub).toBe("u3");
    // Malformed runtime overrideOptions reject instead of silently defaulting.
    const invalidSpan = await jwtDirect(s.a, "signJWT", {
      body: {
        payload: { sub: "u-invalid-span", iat: now },
        overrideOptions: { jwt: { expirationTime: "not a span" } },
      },
    });
    expect(invalidSpan.ok).toBe(false);
    expect(invalidSpan.status).toBeGreaterThanOrEqual(400);

    // Validation errors for server-only endpoints.
    for (const [operation, body, expected] of [
      [
        "signJWT",
        {},
        "[body.payload] Invalid input: expected record, received undefined",
      ],
      [
        "signJWT",
        { payload: "text" },
        "[body.payload] Invalid input: expected record, received string",
      ],
      [
        "signJWT",
        { payload: { sub: "u" }, overrideOptions: "bad" },
        "[body.overrideOptions] Invalid input: expected record, received string",
      ],
      [
        "signJWT",
        { payload: { sub: "u" }, overrideOptions: null },
        "[body.overrideOptions] Invalid input: expected record, received null",
      ],
      [
        "verifyJWT",
        {},
        "[body.token] Invalid input: expected string, received undefined",
      ],
      [
        "verifyJWT",
        { token: 1 },
        "[body.token] Invalid input: expected string, received number",
      ],
      [
        "verifyJWT",
        { token: "x", issuer: 1 },
        "[body.issuer] Invalid input: expected string, received number",
      ],
      [
        "verifyJWT",
        { token: "x", issuer: null },
        "[body.issuer] Invalid input: expected string, received null",
      ],
    ] as const) {
      const result = await jwtDirect(
        (expected.length + operation.length) % 2 === 0 ? s.a : s.b,
        operation,
        { body },
      );
      expect(result.ok, `${operation}:${expected}`).toBe(false);
      expect(result.status, `${operation}:${expected}`).toBe(400);
      expect(result.code, `${operation}:${expected}`).toBe("VALIDATION_ERROR");
      expect(result.message, `${operation}:${expected}`).toBe(expected);
    }

    // Server-only endpoints are never public HTTP routes on either host.
    for (const side of [s.a, s.b]) {
      for (const path of ["/sign-jwt", "/verify-jwt"]) {
        const response = await postJson(side, origin, path, {
          payload: { sub: "u" },
          token: signed.value.token,
        });
        expect(response.status, path).toBe(404);
      }
    }

    // /token works with a live session even when no jwt options override.
    const tokenResponse = await getToken(s.b, login.cookie);
    expect(tokenResponse.token.split(".")).toHaveLength(3);
  });

  await runPair(jwtDefaultProfile, async (s) => {
    const now = Math.floor(Date.now() / 1000);
    const es256 = await jwtDirect(s.b, "signJWT", {
      body: {
        payload: { sub: "u4", iat: now, exp: now + 300 },
        overrideOptions: { jwks: { keyPairConfig: { alg: "ES256" } } },
      },
    });
    expect(es256.ok).toBe(true);
    expect(jose.decodeProtectedHeader(es256.value.token).alg).toBe("ES256");
    const afterEs256 = await getJwks(s.a);
    expect(afterEs256.jwks.keys.some((key) => key.alg === "ES256")).toBe(true);
    const es256Verified = await jwtDirect(s.a, "verifyJWT", {
      body: { token: es256.value.token },
    });
    expect(es256Verified.value?.payload?.sub).toBe("u4");
  });

  await runPair(jwtKeyPairConfigsProfile, async (s) => {
    const origin = s.profile.origin;
    const now = Math.floor(Date.now() / 1000);
    // Fresh JWKS with an ES256 override mints the primary override key on
    // side B and publishes/verifies it on side A.
    const es256 = await jwtDirect(s.b, "signJWT", {
      body: {
        payload: { sub: "kp-es256", iat: now, exp: now + 300 },
        overrideOptions: { jwks: { keyPairConfig: { alg: "ES256" } } },
      },
    });
    expect(es256.ok).toBe(true);
    expect(jose.decodeProtectedHeader(es256.value.token).alg).toBe("ES256");
    const es256Verified = await jwtDirect(s.a, "verifyJWT", {
      body: { token: es256.value.token },
    });
    expect(es256Verified.value?.payload?.sub).toBe("kp-es256");
    const created = await signUp(s.a, origin, "key-pair-configs");
    const login = { cookie: created.cookie };
    const { token } = await getToken(s.a, login.cookie);
    expect(jose.decodeProtectedHeader(token).alg).toBe("EdDSA");
    const { jwks } = await getJwks(s.b);
    expect(jwks.keys.map((key) => key.alg)).toEqual(
      expect.arrayContaining(["EdDSA", "ES256"]),
    );
    const verified = await jwtDirect(s.b, "verifyJWT", { body: { token } });
    expect(verified.value?.payload?.sub).toBe(created.body.user.id);
  });

  await runPair(jwtOverridesProfile, async (s) => {
    const origin = s.profile.origin;
    const created = await signUp(s.a, origin, "overrides");
    const login = { cookie: created.cookie };
    const { token } = await getToken(s.a, login.cookie);
    const claims = jose.decodeJwt(token);
    expect(claims.sub).toBe(created.email);
    expect(claims.role).toBe("admin");
    expect(claims.customClaim).toBe(42);
    expect(claims.id).toBeUndefined();
    expect(claims.iss).toBe("https://issuer.example.test");
    expect(claims.aud).toEqual(["aud-one", "aud-two"]);
    expect(Number(claims.exp) - Number(claims.iat)).toBe(300);
    const { jwks } = await getJwks(s.b);
    const verified = await verifyIndependent(token, jwks, {
      issuer: "https://issuer.example.test",
      audience: ["aud-one", "aud-two"],
    });
    expect(verified.sub).toBe(created.email);
    const verifiedSingleAud = await verifyIndependent(token, jwks, {
      issuer: "https://issuer.example.test",
      audience: "aud-two",
    });
    expect(verifiedSingleAud.sub).toBe(created.email);
    const peer = await jwtDirect(s.b, "verifyJWT", { body: { token } });
    expect(peer.value?.payload?.sub).toBe(created.email);
    expect(peer.value?.payload?.role).toBe("admin");
    const issuerMatch = await jwtDirect(s.a, "verifyJWT", {
      body: { token, issuer: "https://issuer.example.test" },
    });
    expect(issuerMatch.value?.payload?.sub).toBe(created.email);

    // A token whose payload carries a non-configured audience is rejected.
    const now = Math.floor(Date.now() / 1000);
    const wrongAudSigned = await jwtDirect(s.a, "signJWT", {
      body: {
        payload: {
          sub: "wrong-aud",
          iat: now,
          exp: now + 300,
          iss: "https://issuer.example.test",
          aud: "aud-wrong",
        },
      },
    });
    expect(wrongAudSigned.ok).toBe(true);
    const wrongAud = await jwtDirect(s.b, "verifyJWT", {
      body: { token: wrongAudSigned.value.token },
    });
    expect(wrongAud.value?.payload).toBeNull();

    // Direct signJWT uses the same configured issuer/audience/expiration.
    const direct = await jwtDirect(s.b, "signJWT", {
      body: { payload: { sub: "direct", iat: now } },
    });
    const directClaims = jose.decodeJwt(direct.value.token);
    expect(directClaims.iss).toBe("https://issuer.example.test");
    expect(directClaims.aud).toEqual(["aud-one", "aud-two"]);
    expect(Number(directClaims.exp) - now).toBe(300);
  });

  await runPair(jwtExpirationNumberProfile, async (s) => {
    const origin = s.profile.origin;
    const created = await signUp(s.a, origin, "exp-number");
    const login = { cookie: created.cookie };
    const { token } = await getToken(s.b, login.cookie);
    const claims = jose.decodeJwt(token);
    expect(claims.exp).toBe(4102444800);
    expect(claims.iss).toBe("https://issuer.example.test");
    expect(claims.aud).toBe("aud-number");
    const { jwks } = await getJwks(s.a);
    const verified = await verifyIndependent(token, jwks, {
      issuer: "https://issuer.example.test",
      audience: "aud-number",
    });
    expect(verified.sub).toBe(created.body.user.id);
    const peer = await jwtDirect(s.a, "verifyJWT", { body: { token } });
    expect(peer.value?.payload?.sub).toBe(created.body.user.id);
  });
}, { timeout: 600_000 });

// ---------------------------------------------------------------------------
// Rotation, grace, key storage and key-ring rotation
// ---------------------------------------------------------------------------

it("jwt rotation, grace, encrypted/plaintext keys and key ring rotation", async () => {
  await runPair(jwtProfile, async (s) => {
    const origin = s.profile.origin;
    const created = await signUp(s.a, origin, "encrypted");
    const login = { cookie: created.cookie };
    const { token } = await getToken(s.a, login.cookie);
    const rows = await rowsFor(s, "jwks");
    expect(rows).toHaveLength(1);
    expect(rows[0]!.expiresAt).toBeNull();
    expect(String(rows[0]!.alg)).toBe("EdDSA");
    expect(String(rows[0]!.crv)).toBe("Ed25519");
    const storedPrivate = String(rows[0]!.privateKey);
    expect(storedPrivate.startsWith('"')).toBe(true);
    expect(storedPrivate).not.toContain('"kty"');
    expect(storedPrivate).not.toContain(created.password);

    // Legacy alg/crv-null rows infer the algorithm from the public JWK and
    // remain consumable by the other host.
    await s.db.query(
      'UPDATE "jwks" SET "alg" = NULL, "crv" = NULL WHERE "id" = $1',
      [String(rows[0]!.id)],
    );
    const legacyJwks = await getJwks(s.b);
    expect(legacyJwks.jwks.keys[0]!.alg).toBe("EdDSA");
    const legacyPeer = await jwtDirect(s.b, "verifyJWT", {
      body: { token },
    });
    expect(legacyPeer.value?.payload?.sub).toBe(created.body.user.id);

    await s.rotateKeys();
    // Existing encrypted key remains decryptable after key ring rotation and
    // a token signed on one host verifies on the other.
    const signed = await jwtDirect(s.b, "signJWT", {
      body: { payload: { sub: "after-rotation", iat: Math.floor(Date.now() / 1000) } },
    });
    expect(signed.ok).toBe(true);
    const verified = await jwtDirect(s.a, "verifyJWT", {
      body: { token: signed.value.token },
    });
    expect(verified.value?.payload?.sub).toBe("after-rotation");
    const oldVerified = await jwtDirect(s.b, "verifyJWT", {
      body: { token },
    });
    expect(oldVerified.value?.payload?.sub).toBe(created.body.user.id);
  });

  await runPair(jwtPlaintextKeyProfile, async (s) => {
    const origin = s.profile.origin;
    const created = await signUp(s.a, origin, "plaintext");
    const login = { cookie: created.cookie };
    const { token } = await getToken(s.a, login.cookie);
    const rows = await rowsFor(s, "jwks");
    expect(rows).toHaveLength(1);
    const storedPrivate = String(rows[0]!.privateKey);
    expect(storedPrivate).toContain('"kty"');
    expect(storedPrivate).toContain('"d"');
    const { jwks } = await getJwks(s.b);
    const verified = await verifyIndependent(token, jwks, {
      issuer: origin,
      audience: origin,
    });
    expect(verified.sub).toBe(created.body.user.id);
    const peer = await jwtDirect(s.b, "verifyJWT", { body: { token } });
    expect(peer.value?.payload?.sub).toBe(created.body.user.id);
    const signed = await jwtDirect(s.b, "signJWT", {
      body: {
        payload: {
          sub: "plaintext-cross",
          iat: Math.floor(Date.now() / 1000),
          exp: Math.floor(Date.now() / 1000) + 300,
        },
      },
    });
    const signedPeer = await jwtDirect(s.a, "verifyJWT", {
      body: { token: signed.value.token },
    });
    expect(signedPeer.value?.payload?.sub).toBe("plaintext-cross");
  });

  await runPair(jwtRotationProfile, async (s) => {
    const origin = s.profile.origin;
    const created = await signUp(s.a, origin, "rotation");
    const login = { cookie: created.cookie };
    const firstToken = (await getToken(s.a, login.cookie)).token;
    const firstRows = await rowsFor(s, "jwks");
    expect(firstRows).toHaveLength(1);
    const firstId = String(firstRows[0]!.id);
    expect(firstRows[0]!.expiresAt).not.toBeNull();
    const firstExpiryMs = Date.parse(String(firstRows[0]!.expiresAt));
    // The 1s rotation interval can elapse while the request/DB round trips
    // complete under load; only require a bounded recent expiry and then
    // expire the key explicitly below.
    expect(firstExpiryMs).toBeGreaterThan(Date.now() - 10_000);
    expect(firstExpiryMs).toBeLessThan(Date.now() + 5_000);

    // Expire the first key; the next signing call on the other host rotates
    // to a new key.
    await s.db.query(
      'UPDATE "jwks" SET "expiresAt" = $1 WHERE "id" = $2',
      [new Date(Date.now() - 1000).toISOString(), firstId],
    );
    const secondToken = (await getToken(s.b, login.cookie)).token;
    const secondRows = await rowsFor(s, "jwks");
    expect(secondRows).toHaveLength(2);
    const secondRow = secondRows.find((row) => String(row.id) !== firstId)!;
    const secondId = String(secondRow.id);
    // Keep the second key live long enough that scheduling delays cannot
    // expire it before the grace-window assertions below.
    await s.db.query(
      'UPDATE "jwks" SET "expiresAt" = $1 WHERE "id" = $2',
      [new Date(Date.now() + 60_000).toISOString(), secondId],
    );
    expect(secondId).not.toBe(firstId);
    expect(jose.decodeProtectedHeader(firstToken).kid).toBe(firstId);
    expect(jose.decodeProtectedHeader(secondToken).kid).toBe(secondId);

    // Within grace period both keys are published by both hosts and old token
    // verifies across hosts.
    const withinGrace = await getJwks(s.a);
    const withinGraceOther = await getJwks(s.b);
    expect(withinGrace.jwks.keys.map((key) => key.kid).sort()).toEqual(
      [firstId, secondId].sort(),
    );
    expect(withinGraceOther.jwks.keys.map((key) => key.kid).sort()).toEqual(
      [firstId, secondId].sort(),
    );
    const oldPeer = await jwtDirect(s.b, "verifyJWT", {
      body: { token: firstToken },
    });
    expect(oldPeer.value?.payload?.sub).toBe(created.body.user.id);
    const oldIndependent = await verifyIndependent(firstToken, withinGrace.jwks, {
      issuer: origin,
      audience: origin,
    });
    expect(oldIndependent.sub).toBe(created.body.user.id);

    // After grace period the expired key is no longer published, but direct
    // verification still resolves it from stored keys on both hosts.
    await s.db.query(
      'UPDATE "jwks" SET "expiresAt" = $1 WHERE "id" = $2',
      [new Date(Date.now() - 4000).toISOString(), firstId],
    );
    const afterGrace = await getJwks(s.a);
    const afterGraceOther = await getJwks(s.b);
    expect(afterGrace.jwks.keys.map((key) => key.kid)).toEqual([secondId]);
    expect(afterGraceOther.jwks.keys.map((key) => key.kid)).toEqual([secondId]);
    const stillPeer = await jwtDirect(s.a, "verifyJWT", {
      body: { token: firstToken },
    });
    expect(stillPeer.value?.payload?.sub).toBe(created.body.user.id);
    const secondPeer = await jwtDirect(s.b, "verifyJWT", {
      body: { token: secondToken },
    });
    expect(secondPeer.value?.payload?.sub).toBe(created.body.user.id);
  });
}, { timeout: 600_000 });

it("jwt large payloads and chunked JWKS-backed cookie cache", async () => {
  await runPair(jwtChunkedProfile, async (s) => {
    const origin = s.profile.origin;
    const bio = "b".repeat(4200);
    const created = await signUp(s.a, origin, "chunked-cache", { bio });
    expect(created.cookie.length).toBeGreaterThan(0);
    const dataCookies = created.cookies
      .map((entry) => entry.split(";")[0]!)
      .filter((entry) => entry.startsWith("better-auth.session_data."));
    expect(dataCookies.length).toBeGreaterThanOrEqual(2);
    expect(dataCookies[0]).toMatch(/^better-auth\.session_data\.0=/);
    expect(dataCookies[1]).toMatch(/^better-auth\.session_data\.1=/);
    const ordered = dataCookies
      .map((pair) => {
        const equals = pair.indexOf("=");
        return {
          name: pair.slice(0, equals),
          value: pair.slice(equals + 1),
        };
      })
      .sort((a, b) => a.name.localeCompare(b.name));
    const cacheToken = ordered.map((entry) => entry.value).join("");
    expect(cacheToken.length).toBeGreaterThan(4096);
    const cacheHeader = jose.decodeProtectedHeader(cacheToken);
    expect(cacheHeader.typ).toBe("better-auth.session-cache+jwt");
    const cachePayload = jose.decodeJwt(cacheToken);
    expect(
      (cachePayload.user as Record<string, unknown> | undefined)?.bio,
    ).toBe(bio);
    const cacheSid = String(cachePayload.sid);
    expect(cacheSid.length).toBeGreaterThan(0);
    expect(cachePayload.sub).toBe(created.body.user.id);

    // The chunked cache JWT signed by side A verifies against JWKS published
    // by side B (shared key state) and via independent JOSE.
    const { jwks } = await getJwks(s.b);
    const cacheVerified = await jose.jwtVerify(
      cacheToken,
      jose.createLocalJWKSet(jwks),
      { issuer: origin, audience: "better-auth:session-cache" },
    );
    expect(cacheVerified.payload.sid).toBe(cacheSid);
    expect(
      (cacheVerified.payload.user as Record<string, unknown>).bio,
    ).toBe(bio);

    // Access JWT for the same large user is minted by side B and verified by
    // side A (both direct verifyJWT and independent JOSE).
    const { token } = await getToken(s.b, created.cookie);
    expect(token.split(".")[1]!.length).toBeGreaterThan(4096);
    expect(jose.decodeJwt(token).bio).toBe(bio);
    const accessVerified = await jwtDirect(s.a, "verifyJWT", {
      body: { token },
    });
    expect(accessVerified.value?.payload?.sub).toBe(created.body.user.id);
    expect(accessVerified.value?.payload?.bio).toBe(bio);
    const { jwks: jwksFromA } = await getJwks(s.a);
    const accessIndependent = await verifyIndependent(token, jwksFromA, {
      issuer: origin,
      audience: origin,
    });
    expect(accessIndependent.bio).toBe(bio);

    // Delete the DB session row: the chunked cache is served by the other
    // host while an explicit DB bypass returns null.
    await s.db.query('DELETE FROM "session" WHERE "token" = $1', [cacheSid]);
    const cachedRead = await fetchJson(s.b, "/get-session", {
      cookie: created.cookie,
    });
    expect(cachedRead.response.status).toBe(200);
    expect(cachedRead.body?.user?.id).toBe(created.body.user.id);
    expect(cachedRead.body?.user?.bio).toBe(bio);
    expect(cachedRead.body?.session?.token).toBe(cacheSid);
    const bypass = await fetchJson(
      s.a,
      "/get-session?disableCookieCache=true",
      { cookie: created.cookie },
    );
    expect(bypass.body).toBeNull();
  });
}, { timeout: 600_000 });

// ---------------------------------------------------------------------------
// Remote URL and custom jwksPath
// ---------------------------------------------------------------------------

it("jwt custom jwksPath and remoteUrl behavior", async () => {
  await runPair(jwtCustomPathProfile, async (s) => {
    const origin = s.profile.origin;
    const created = await signUp(s.a, origin, "custom-path");
    const login = { cookie: created.cookie };
    const oldPath = await fetchJson(s.a, "/jwks", {});
    expect(oldPath.response.status).toBe(404);
    const custom = await fetchJson(s.b, "/.well-known/jwks.json", {});
    expect(custom.response.status).toBe(200);
    expect(custom.body.keys).toHaveLength(1);
    const { token } = await getToken(s.a, login.cookie);
    const verified = await verifyIndependent(token, custom.body, {
      issuer: origin,
      audience: origin,
    });
    expect(verified.sub).toBe(created.body.user.id);
    const peer = await jwtDirect(s.b, "verifyJWT", { body: { token } });
    expect(peer.value?.payload?.sub).toBe(created.body.user.id);
  });

  await runPair(jwtRemoteUrlProfile, async (s) => {
    const origin = s.profile.origin;
    const created = await signUp(s.a, origin, "remote-url");
    const login = { cookie: created.cookie };
    const jwksResponse = await fetchJson(s.a, "/jwks", {});
    expect(jwksResponse.response.status).toBe(404);
    const { token } = await getToken(s.b, login.cookie);
    expect(jose.decodeProtectedHeader(token).alg).toBe("ES256");
    const verified = await jwtDirect(s.a, "verifyJWT", { body: { token } });
    expect(verified.value?.payload?.sub).toBe(created.body.user.id);
    const rows = await rowsFor(s, "jwks");
    expect(rows).toHaveLength(1);
    const sessionRead = await fetchJson(s.b, "/get-session", {
      cookie: login.cookie,
    });
    expect(sessionRead.response.headers.get("set-auth-jwt")).toBeTruthy();
  });
}, { timeout: 600_000 });

// ---------------------------------------------------------------------------
// Mapped/UUID/serial/configured schema and CLI parity
// ---------------------------------------------------------------------------

it("jwt mapped UUID serial configured schema and CLI parity", async () => {
  const runSchemaTool = async (s: Pair): Promise<void> => {
    const schemaTool = await ensureSchemaTool();
    const configPath = join(
      "/tmp/opencode",
      `jwt-schema-${randomBytes(6).toString("hex")}.toml`,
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
        if (command === "preview") {
          expect(result.stdout.trim()).toBe("");
        }
      }
    } finally {
      await rm(configPath, { force: true });
    }
  };

  await runPair(jwtMappedProfile, async (s) => {
    const schema = s.profile.schema;
    await s.db.query(
      `ALTER TABLE "${schema}"."app_jwk" ADD COLUMN "legacy_extra" text DEFAULT 'keep'`,
    );
    const origin = s.profile.origin;
    const created = await signUp(s.a, origin, "mapped");
    const login = { cookie: created.cookie };
    const { token } = await getToken(s.b, login.cookie);
    const kid = String(jose.decodeProtectedHeader(token).kid);
    expect(kid).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i,
    );
    const result = await s.db.query(
      `SELECT * FROM "${schema}"."app_jwk" WHERE "id" = $1`,
      [kid],
    );
    expect(result.rows).toHaveLength(1);
    const row = result.rows[0]! as Record<string, unknown>;
    expect(row.public_key).toContain("OKP");
    expect(String(row.private_key).startsWith('"')).toBe(true);
    expect(row.created_at).not.toBeNull();
    expect(row.expires_at).toBeNull();
    expect(row.alg).toBe("EdDSA");
    expect(row.crv).toBe("Ed25519");
    expect(row.legacy_extra).toBe("keep");
    const { jwks } = await getJwks(s.a);
    expect(jwks.keys[0]!.kid).toBe(kid);
    const verified = await jwtDirect(s.a, "verifyJWT", { body: { token } });
    expect(verified.value?.payload?.sub).toBe(created.body.user.id);
    await runSchemaTool(s);
  });

  for (const [profile, pattern] of [
    [jwtSerialProfile, /^\d+$/],
    [jwtConfiguredProfile, /^cfg_jwks-\d+$/],
  ] as const) {
    await runPair(profile, async (s) => {
      const origin = s.profile.origin;
      // Reference serial/deterministic-ID fixtures are process-local, so
      // account creation stays on one side while JWT requests alternate.
      const authSide = profile.id === "jwt-configured" ? s.b : s.a;
      const otherSide = authSide === s.a ? s.b : s.a;
      const created = await signUp(authSide, origin, `schema-${profile.id}`);
      const login = { cookie: created.cookie };
      const { token } = await getToken(otherSide, login.cookie);
      const kid = String(jose.decodeProtectedHeader(token).kid);
      expect(kid).toMatch(pattern);
      const rows = await rowsFor(
        s,
        "jwks",
        `"id" = '${kid.replaceAll("'", "''")}'`,
      );
      expect(rows).toHaveLength(1);
      const { jwks } = await getJwks(authSide);
      expect(jwks.keys[0]!.kid).toBe(kid);
      const verified = await jwtDirect(otherSide, "verifyJWT", {
        body: { token },
      });
      expect(verified.value?.payload?.sub).toBe(created.body.user.id);
      await runSchemaTool(s);
    });
  }
}, { timeout: 600_000 });

// ---------------------------------------------------------------------------
// Disabled sibling absence, config/TOML validation and startup rejection
// ---------------------------------------------------------------------------

it("jwt disabled sibling config TOML validation and startup rejection", async () => {
  await runPair(jwtDisabledProfile, async (s) => {
    const origin = s.profile.origin;
    const created = await signUp(s.a, origin, "disabled");
    const login = { cookie: created.cookie };
    for (const [side, path] of [
      [s.a, "/token"],
      [s.b, "/jwks"],
    ] as const) {
      const response = await fetchJson(side, path, { cookie: login.cookie });
      expect(response.response.status, path).toBe(404);
    }
    const tables = await s.db.query(
      `SELECT table_name FROM information_schema.tables WHERE table_schema = 'public' ORDER BY table_name`,
    );
    expect(
      (tables.rows as Array<{ table_name: string }>).map((row) => row.table_name),
    ).toEqual(["account", "session", "user", "verification"]);
    const rendered = renderBloodHostConfig(s.profile);
    expect(rendered).toContain("jwt = false");
    expect(rendered).not.toContain("[auth.jwt]");
    for (const side of [s.a, s.b]) {
      const inventory = (await directOp(side, "registry.inventory", {})) as {
        features: string[];
        operations: Array<{ id: string }>;
      };
      expect(inventory.features).not.toContain("jwt");
      for (const operation of ["getJwks", "getToken", "signJWT", "verifyJWT"]) {
        expect(
          inventory.operations.some((entry) => entry.id === operation),
          operation,
        ).toBe(false);
      }
    }
  });

  const rendered = renderBloodHostConfig(jwtProfile);
  expect(rendered).toContain("jwt = true");
  expect(rendered).toContain("[auth.jwt]");
  expect(rendered).toContain("session_cookie_cache = true");
  expect(rendered).toContain("disable_setting_jwt_header = false");
  expect(rendered).toContain('key_pair_alg = "EdDSA"');
  expect(rendered).toContain("key_pair_alg_explicit = false");
  expect(rendered).toContain("disable_private_key_encryption = false");
  expect(rendered).toContain('jwks_path = "/jwks"');
  expect(rendered).toContain('subject_source = "user.id"');
  expect(rendered).not.toContain(jwtProfile.keys.secret);
  const standalone = renderBloodHostConfig(jwtProfile, {
    includeProbeFixtures: false,
  });
  expect(standalone).toContain("[auth.jwt]");
  expect(standalone).not.toContain(jwtProfile.keys.secret);

  const esRendered = renderBloodHostConfig(jwtEs256Profile);
  expect(esRendered).toContain('key_pair_alg = "ES256"');
  expect(esRendered).toContain("key_pair_alg_explicit = true");
  const psRendered = renderBloodHostConfig(jwtPs256Profile);
  expect(psRendered).toContain('key_pair_alg = "PS256"');
  expect(psRendered).toContain("key_pair_modulus_length = 2048");
  const rotationRendered = renderBloodHostConfig(jwtRotationProfile);
  expect(rotationRendered).toContain("rotation_interval = 1");
  expect(rotationRendered).toContain("grace_period = 2");
  const customRendered = renderBloodHostConfig(jwtCustomPathProfile);
  expect(customRendered).toContain('jwks_path = "/.well-known/jwks.json"');
  const remoteRendered = renderBloodHostConfig(jwtRemoteUrlProfile);
  expect(remoteRendered).toContain(
    'remote_url = "https://example.test/.well-known/jwks.json"',
  );
  const overridesRendered = renderBloodHostConfig(jwtOverridesProfile);
  expect(overridesRendered).toContain('issuer = "https://issuer.example.test"');
  expect(overridesRendered).toContain('audience = ["aud-one","aud-two"]');
  expect(overridesRendered).toContain('expiration_time = "5m"');
  expect(overridesRendered).toContain('define_payload_json = "{\\"role\\":\\"admin\\",\\"customClaim\\":42}"');
  expect(overridesRendered).toContain('subject_source = "user.email"');
  const configsRendered = renderBloodHostConfig(jwtKeyPairConfigsProfile);
  expect(configsRendered).toContain("[[auth.jwt.key_pair_configs]]");
  expect(configsRendered).toContain('alg = "ES256"');
  expect(configsRendered).toContain('alg = "RS256"');
  const mappedRendered = renderBloodHostConfig(jwtMappedProfile);
  expect(mappedRendered).toContain('model = "jwks"');
  expect(mappedRendered).toContain('table = "app_jwk"');
  expect(mappedRendered).toContain('canonical = "publicKey"');
  expect(mappedRendered).toContain('column = "public_key"');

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
    { ...jwtProfile, jwt: { unknown: true } },
    { ...jwtProfile, jwt: { sessionCookieCache: "yes" } },
    { ...jwtProfile, jwt: { disableSettingJwtHeader: "yes" } },
    { ...jwtProfile, jwt: { adapter: { getJwks: () => [] } } },
    { ...jwtProfile, jwt: { jwks: { unknown: true } } },
    { ...jwtProfile, jwt: { jwks: { keyPairConfig: { alg: "HS256" } } } },
    { ...jwtProfile, jwt: { jwks: { keyPairConfig: { alg: "EdDSA", crv: "P-256" } } } },
    { ...jwtProfile, jwt: { jwks: { keyPairConfig: { alg: "ES256", crv: "P-256" } } } },
    { ...jwtProfile, jwt: { jwks: { keyPairConfig: { alg: "ES256", modulusLength: 2048 } } } },
    { ...jwtProfile, jwt: { jwks: { keyPairConfig: { alg: "RS256", modulusLength: 1024 } } } },
    { ...jwtProfile, jwt: { jwks: { keyPairConfig: { alg: "PS256", modulusLength: 2050 } } } },
    { ...jwtProfile, jwt: { jwks: { remoteUrl: "https://example.test/jwks" } } },
    { ...jwtProfile, jwt: { jwks: { rotationInterval: -1 } } },
    { ...jwtProfile, jwt: { jwks: { rotationInterval: 1.5 } } },
    { ...jwtProfile, jwt: { jwks: { gracePeriod: -1 } } },
    { ...jwtProfile, jwt: { jwks: { gracePeriod: "60" } } },
    { ...jwtProfile, jwt: { jwks: { jwksPath: "" } } },
    { ...jwtProfile, jwt: { jwks: { jwksPath: "jwks" } } },
    { ...jwtProfile, jwt: { jwks: { jwksPath: "/../jwks" } } },
    { ...jwtProfile, jwt: { jwks: { jwksPath: "/jwks?x=1" } } },
    { ...jwtProfile, jwt: { jwks: { jwksPath: "/jwks#frag" } } },
    { ...jwtProfile, jwt: { jwks: { jwksPath: "/jwks path" } } },
    { ...jwtProfile, jwt: { jwks: { disablePrivateKeyEncryption: "yes" } } },
    { ...jwtProfile, jwt: { jwt: { unknown: true } } },
    { ...jwtProfile, jwt: { jwt: { issuer: "" } } },
    { ...jwtProfile, jwt: { jwt: { issuer: 1 } } },
    { ...jwtProfile, jwt: { jwt: { audience: [] } } },
    { ...jwtProfile, jwt: { jwt: { audience: [""] } } },
    { ...jwtProfile, jwt: { jwt: { audience: 1 } } },
    { ...jwtProfile, jwt: { jwt: { expirationTime: "invalid" } } },
    { ...jwtProfile, jwt: { jwt: { expirationTime: "1h ago extra" } } },
    { ...jwtProfile, jwt: { jwt: { expirationTime: 1.5 } } },
    { ...jwtProfile, jwt: { jwt: { expirationTime: "+1h ago" } } },
    { ...jwtProfile, jwt: { jwt: { expirationTime: 9_000_000_000_001 } } },
    { ...jwtProfile, jwt: { jwt: { expirationTime: -9_000_000_000_001 } } },
    { ...jwtProfile, jwt: { jwt: { definePayload: [] } } },
    { ...jwtProfile, jwt: { jwt: { definePayload: { fn: () => 1 } } } },
    { ...jwtProfile, jwt: { jwt: { subject: "user.unknown" } } },
    { ...jwtProfile, jwt: { jwt: { sign: () => "x" } } },
    { ...jwtProfile, jwt: { jwt: { getSubject: () => "x" } } },
    { ...jwtProfile, jwt: { schema: { jwks: { modelName: "bad name" } } } },
    { ...jwtProfile, jwt: { schema: { jwks: { fields: { nope: "col" } } } } },
    { ...jwtProfile, jwt: { schema: { jwks: { fields: { publicKey: "bad col" } } } } },
  ] as Profile[]) {
    expectBothReject(candidate);
  }
  expectBothReject(
    {
      ...jwtProfile,
      jwt: { jwks: { remoteUrl: "https://example.test/jwks" } },
    },
    /keyPairConfig\.alg/,
  );

  const hosts = await ensureBloodHosts();
  const startupSecret = "synthetic-jwt-startup-secret-0123456789abcdef";
  const startupDbPassword = "synthetic-jwt-db-password";
  const startupDbUrl = `postgresql://postgres:${startupDbPassword}@127.0.0.1:1/unused`;
  const startupToml = (extra: string[], featuresExtra: string[] = []): string =>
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
      ...featuresExtra,
      ...extra,
      "",
    ].join("\n");
  const runStartup = async (
    text: string,
  ): Promise<{ exitCode: number | null; stderr: string }> => {
    const directory = await mkdtemp("/tmp/opencode/jwt-startup-");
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
        "jwt = false",
        "",
        "[auth.jwt]",
        "enabled = true",
      ]),
      code: "invalid_config",
    },
    {
      label: "unknown jwt key",
      text: startupToml([
        "jwt = true",
        "",
        "[auth.jwt]",
        "unknownKey = true",
      ]),
      code: "unknown_config_key",
    },
    {
      label: "session cookie cache requires jwt strategy",
      text: startupToml([
        "jwt = true",
        "",
        "[auth.jwt]",
        "enabled = true",
        "session_cookie_cache = true",
        "",
        "[auth.session_cache]",
        "enabled = true",
        'strategy = "compact"',
      ]),
      code: "invalid_config",
    },
    {
      label: "remote url requires explicit alg",
      text: startupToml([
        "jwt = true",
        "",
        "[auth.jwt]",
        "enabled = true",
        'remote_url = "https://example.test/jwks"',
      ]),
      code: "invalid_config",
    },
    {
      label: "invalid jwks path",
      text: startupToml([
        "jwt = true",
        "",
        "[auth.jwt]",
        "enabled = true",
        'jwks_path = "/../jwks"',
      ]),
      code: "invalid_config",
    },
    {
      label: "invalid jwks path with query",
      text: startupToml([
        "jwt = true",
        "",
        "[auth.jwt]",
        "enabled = true",
        'jwks_path = "/jwks?x=1"',
      ]),
      code: "invalid_config",
    },
    {
      label: "invalid algorithm",
      text: startupToml([
        "jwt = true",
        "",
        "[auth.jwt]",
        "enabled = true",
        'key_pair_alg = "HS256"',
      ]),
      code: "invalid_config",
    },
    {
      label: "invalid modulus length",
      text: startupToml([
        "jwt = true",
        "",
        "[auth.jwt]",
        "enabled = true",
        'key_pair_alg = "RS256"',
        "key_pair_alg_explicit = true",
        "key_pair_modulus_length = 1024",
      ]),
      code: "invalid_config",
    },
    {
      label: "invalid expiration span",
      text: startupToml([
        "jwt = true",
        "",
        "[auth.jwt]",
        "enabled = true",
        'expiration_time = "invalid"',
      ]),
      code: "invalid_config",
    },
    {
      label: "invalid define payload json",
      text: startupToml([
        "jwt = true",
        "",
        "[auth.jwt]",
        "enabled = true",
        'define_payload_json = "[]"',
      ]),
      code: "invalid_config",
    },
    {
      label: "invalid subject source",
      text: startupToml([
        "jwt = true",
        "",
        "[auth.jwt]",
        "enabled = true",
        'subject_source = "user.unknown"',
      ]),
      code: "invalid_config",
    },
    {
      label: "disabled feature with jwks model",
      text: startupToml([
        "jwt = false",
        "",
        "[[auth.models]]",
        'model = "jwks"',
        'table = "jwks"',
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
// Typed facades, direct probes, isolation and registry metadata
// ---------------------------------------------------------------------------

it("jwt typed facades direct probes isolation and registry metadata", async () => {
  await runPair(jwtProfile, async (s) => {
    const origin = s.profile.origin;
    const created = await signUp(s.a, origin, "facade");
    const login = { cookie: created.cookie };

    const tokenFacade = await jwtFacade(s.a, "getToken", { cookie: login.cookie });
    expect(tokenFacade.ok).toBe(true);
    expect(tokenFacade.status).toBe(200);
    expect(tokenFacade.value?.token?.split(".")).toHaveLength(3);

    const tokenDirect = await jwtDirect(s.b, "getToken", { cookie: login.cookie });
    expect(tokenDirect.ok).toBe(true);
    expect(tokenDirect.status).toBe(200);
    expect(tokenDirect.value?.token?.split(".")).toHaveLength(3);
    expect(
      tokenDirect.headers?.some(
        ([name, value]) =>
          name === "content-type" && value.includes("application/json"),
      ),
    ).toBe(true);

    const jwksFacade = await jwtFacade(s.b, "getJwks", {});
    expect(jwksFacade.ok).toBe(true);
    expect(jwksFacade.value?.keys?.length).toBeGreaterThan(0);
    const jwksDirect = await jwtDirect(s.a, "getJwks", {});
    expect(jwksDirect.ok).toBe(true);
    expect(jwksDirect.value?.keys?.length).toBeGreaterThan(0);

    const now = Math.floor(Date.now() / 1000);
    const signFacade = await jwtFacade(s.a, "signJWT", {
      body: { payload: { sub: "facade-sub", iat: now, exp: now + 300 } },
    });
    expect(signFacade.ok).toBe(true);
    expect(signFacade.status).toBe(200);
    expect(jose.decodeJwt(signFacade.value.token).sub).toBe("facade-sub");

    const signDirect = await jwtDirect(s.b, "signJWT", {
      body: { payload: { sub: "direct-sub", iat: now, exp: now + 300 } },
    });
    expect(signDirect.ok).toBe(true);
    expect(
      signDirect.headers?.some(
        ([name, value]) =>
          name === "content-type" && value.includes("application/json"),
      ),
    ).toBe(true);

    const verifyFacade = await jwtFacade(s.b, "verifyJWT", {
      body: { token: signFacade.value.token },
    });
    expect(verifyFacade.ok).toBe(true);
    expect(verifyFacade.value?.payload?.sub).toBe("facade-sub");

    const verifyDirect = await jwtDirect(s.a, "verifyJWT", {
      body: { token: signDirect.value.token },
    });
    expect(verifyDirect.ok).toBe(true);
    expect(verifyDirect.value?.payload?.sub).toBe("direct-sub");

    const verifyInvalid = await jwtFacade(s.a, "verifyJWT", {
      body: { token: "invalid" },
    });
    expect(verifyInvalid.ok).toBe(true);
    expect(verifyInvalid.value?.payload).toBeNull();

    const signValidation = await jwtFacade(s.b, "signJWT", { body: {} });
    expect(signValidation.ok).toBe(false);
    expect(signValidation.status).toBe(400);
    expect(signValidation.code).toBe("VALIDATION_ERROR");
    expect(signValidation.message).toBe(
      "[body.payload] Invalid input: expected record, received undefined",
    );
    const verifyValidation = await jwtFacade(s.a, "verifyJWT", {
      body: { token: 1 },
    });
    expect(verifyValidation.ok).toBe(false);
    expect(verifyValidation.status).toBe(400);
    expect(verifyValidation.code).toBe("VALIDATION_ERROR");
    expect(verifyValidation.message).toBe(
      "[body.token] Invalid input: expected string, received number",
    );
    const tokenUnauthorized = await jwtFacade(s.b, "getToken", {});
    expect(tokenUnauthorized.ok).toBe(false);
    expect(tokenUnauthorized.status).toBe(400);
    expect(tokenUnauthorized.code).toBe("VALIDATION_ERROR");
    expect(tokenUnauthorized.message).toBe("Headers is required");

    // Private probe operations are never mounted on public HTTP on either side.
    for (const operation of [
      "jwt.facade.signJWT",
      "jwt.direct.signJWT",
      "jwt.facade.verifyJWT",
      "jwt.direct.verifyJWT",
      "jwt.facade.getToken",
      "jwt.direct.getToken",
      "jwt.facade.getJwks",
      "jwt.direct.getJwks",
    ]) {
      for (const side of [s.a, s.b]) {
        const response = await side.request(`/${operation}`, {
          method: "POST",
          credentials: "omit",
          headers: { "content-type": "application/json" },
          body: "{}",
        });
        expect(response.status, operation).toBe(404);
      }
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
      const byId = new Map(summary.operations.map((op) => [op.id, op]));
      expect(byId.get("getJwks")?.path).toBe("/jwks");
      expect(byId.get("getJwks")?.method).toBe("GET");
      expect(byId.get("getJwks")?.visibility).toBe("public");
      expect(byId.get("getToken")?.path).toBe("/token");
      expect(byId.get("getToken")?.method).toBe("GET");
      expect(byId.get("getToken")?.visibility).toBe("public");
      expect(
        summary.operations.some((op) => op.id.startsWith("jwt.")),
      ).toBe(false);
      if (bloodSide !== null && side === bloodSide) {
        expect(summary.features).toContain("jwt");
        expect(byId.get("signJWT")?.visibility).toBe("private");
        expect(byId.get("signJWT")?.path).toBe("");
        expect(byId.get("verifyJWT")?.visibility).toBe("private");
        expect(byId.get("verifyJWT")?.path).toBe("");
      }
    }
  });
}, { timeout: 600_000 });
