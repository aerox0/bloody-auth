import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { expect, it } from "vitest";
import * as jose from "jose";
import { renderBloodHostConfig } from "../harness/blood.js";
import { runPair, scenario, type Pair, type Side } from "../harness/pair.js";
import { ensureBloodHosts, ensureSchemaTool } from "../harness/probes.js";
import { referenceProfile, type Profile } from "../harness/profile.js";
import {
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
): Promise<{
  email: string;
  password: string;
  response: Response;
  body: { user: { id: string; email: string; name?: string } };
}> {
  const email = uniqueEmail(label);
  const password = syntheticPassword();
  const response = await postJson(side, origin, "/sign-up/email", {
    name: `JWT ${label}`,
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
  cookie: string;
  sessionCookie: string;
  sessionDataCookie: string;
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
  const login = await signIn(s.a, origin, created.email, created.password);
  const user = created.body.user;

  const tokenResponse = await getWithHeaders(s.a, "/token", {
    cookie: login.cookie,
  });
  expect(tokenResponse.status).toBe(200);
  const { token } = (await tokenResponse.json()) as { token: string };
  expect(typeof token).toBe("string");
  expect(token.split(".")).toHaveLength(3);

  const peerVerified = (await directOp(s.a, "jwt.direct.verifyJWT", {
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

  const jwksResponse = await getWithHeaders(s.a, "/jwks", {});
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

  const localJwks = jose.createLocalJWKSet(jwks as jose.JSONWebKeySet);
  const independent = await jose.jwtVerify(token, localJwks, {
    issuer: origin,
    audience: origin,
  });
  expect(independent.payload.sub).toBe(user.id);
  expect(independent.payload).toEqual(peerPayload);

  const jwksRows = await rowsFor(s, "jwks");
  expect(jwksRows).toHaveLength(1);
  expect(jwksRows[0]!.privateKey).not.toContain("Ed25519");
  expect(String(jwksRows[0]!.publicKey)).toContain("OKP");

  await s.db.query('DELETE FROM "session" WHERE "userId" = $1', [user.id]);
  const read = await getWithHeaders(s.a, "/get-session", {
    cookie: `better-auth.session_data=${token}; ${login.sessionCookie}`,
  });
  expect(read.status).toBe(200);
  expect(payload.sub).toBe(user.id);
  expect(await read.json()).toBeNull();
});

// ---------------------------------------------------------------------------
// /token, /jwks, set-auth-jwt, cookie cache purpose separation
// ---------------------------------------------------------------------------

it("jwt token, jwks, set-auth-jwt header and session boundaries", { timeout: 600_000 }, async () => {
  await runPair(jwtProfile, async (s) => {
    const origin = s.profile.origin;
    const created = await signUp(s.a, origin, "headers");
    const login = await signIn(s.a, origin, created.email, created.password);

    const unauthorized = await getWithHeaders(s.a, "/token", {});
    expect(unauthorized.status).toBe(401);
    const unauthorizedBody = (await unauthorized.json()) as { code?: string; message?: string };
    expect(unauthorizedBody.code).toBe("UNAUTHORIZED");
    expect(unauthorizedBody.message).toBe("Unauthorized");

    const { token } = await getToken(s.a, login.cookie);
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

    // set-auth-jwt on /get-session for live session.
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
    const anonymous = await fetchJson(s.a, "/get-session", {});
    expect(anonymous.response.headers.get("set-auth-jwt")).toBeNull();

    // Expired session gets no header.
    const expired = await signUp(s.a, origin, "expired");
    const expiredLogin = await signIn(s.a, origin, expired.email, expired.password);
    await s.db.query(
      'UPDATE "session" SET "expiresAt" = $1 WHERE "userId" = $2',
      [new Date(Date.now() - 60_000).toISOString(), expired.body.user.id],
    );
    const expiredRead = await fetchJson(s.a, "/get-session", {
      cookie: expiredLogin.sessionCookie,
    });
    expect(expiredRead.body).toBeNull();
    expect(expiredRead.response.headers.get("set-auth-jwt")).toBeNull();

    // Revoked session gets no header.
    const revoked = await signUp(s.a, origin, "revoked");
    const revokedLogin = await signIn(s.a, origin, revoked.email, revoked.password);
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
    const cacheOnly = await fetchJson(s.a, "/get-session", {
      cookie: `better-auth.session_data=${cacheToken}`,
    });
    expect(cacheOnly.body).toBeNull();

    // Cache from another session token is ignored and falls back to DB.
    const second = await signIn(s.a, origin, created.email, created.password);
    const mixed = await fetchJson(s.a, "/get-session", {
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
    const tamperedCache = `${cacheToken.slice(0, -1)}${cacheToken.endsWith("A") ? "B" : "A"}`;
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
  });

  await runPair(jwtDisableHeaderProfile, async (s) => {
    const origin = s.profile.origin;
    const created = await signUp(s.a, origin, "disable-header");
    const login = await signIn(s.a, origin, created.email, created.password);
    const read = await fetchJson(s.a, "/get-session", { cookie: login.cookie });
    expect(read.body.user.id).toBe(created.body.user.id);
    expect(read.response.headers.get("set-auth-jwt")).toBeNull();
    const { token } = await getToken(s.a, login.cookie);
    expect(token.split(".")).toHaveLength(3);
  });
});

// ---------------------------------------------------------------------------
// All algorithms and token validation boundaries
// ---------------------------------------------------------------------------

it("jwt supported algorithms, JWKS shapes and invalid tokens", { timeout: 900_000 }, async () => {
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
      const login = await signIn(s.a, origin, created.email, created.password);
      const { token } = await getToken(s.a, login.cookie);
      const header = jose.decodeProtectedHeader(token);
      expect(header.alg, entry.alg).toBe(entry.alg);
      expect(header.kid, entry.alg).toBeTypeOf("string");

      const { jwks } = await getJwks(s.a);
      expect(jwks.keys, entry.alg).toHaveLength(1);
      const key = jwks.keys[0]!;
      expect(key.alg, entry.alg).toBe(entry.alg);
      expect(key.kty, entry.alg).toBe(entry.kty);
      expect(key.kid, entry.alg).toBe(header.kid);
      expect((key as Record<string, unknown>).d, entry.alg).toBeUndefined();
      expect((key as Record<string, unknown>).privateKey, entry.alg).toBeUndefined();
      if (entry.crv !== undefined) {
        expect(key.crv, entry.alg).toBe(entry.crv);
        expect(String(key.x).length, entry.alg).toBe(entry.coordLen);
        expect(String(key.y).length, entry.alg).toBe(entry.coordLen);
        expect(key.n, entry.alg).toBeUndefined();
      } else {
        expect(key.crv, entry.alg).toBeUndefined();
        expect(String(key.n).length, entry.alg).toBe(entry.nLen);
        expect(key.e, entry.alg).toBe("AQAB");
      }
      const verified = await verifyIndependent(token, jwks, {
        issuer: origin,
        audience: origin,
      });
      expect(verified.sub, entry.alg).toBe(created.body.user.id);
      const peer = await jwtDirect(s.a, "verifyJWT", { body: { token } });
      expect(peer.ok, entry.alg).toBe(true);
      expect(peer.value?.payload?.sub, entry.alg).toBe(created.body.user.id);

      // Direct signing with custom claims works for each algorithm.
      const now = Math.floor(Date.now() / 1000);
      const signed = await jwtDirect(s.a, "signJWT", {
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
        jwks,
        { issuer: origin, audience: origin },
      );
      expect(independentSigned.sub).toBe("custom-sub");
      expect(independentSigned.custom).toBe(entry.alg);

      // Wrong audience / issuer / expired / corrupted / wrong alg header.
      for (const payload of [
        { sub: "u", aud: "other-aud", iss: origin, exp: now + 600 },
        { sub: "u", aud: origin, iss: "https://other.example", exp: now + 600 },
        { sub: "u", aud: origin, iss: origin, exp: now - 60 },
      ]) {
        const bad = await jwtDirect(s.a, "signJWT", { body: { payload } });
        expect(bad.ok, entry.alg).toBe(true);
        const verifiedBad = await jwtDirect(s.a, "verifyJWT", {
          body: { token: bad.value.token },
        });
        expect(verifiedBad.ok, entry.alg).toBe(true);
        expect(verifiedBad.value?.payload, entry.alg).toBeNull();
      }
      const corrupt = await jwtDirect(s.a, "verifyJWT", {
        body: { token: tamperSignature(token) },
      });
      expect(corrupt.value?.payload, entry.alg).toBeNull();
      const wrongAlg = tamperHeaderAlg(token, entry.alg === "ES256" ? "ES512" : "ES256");
      const wrongAlgVerified = await jwtDirect(s.a, "verifyJWT", {
        body: { token: wrongAlg },
      });
      expect(wrongAlgVerified.value?.payload, entry.alg).toBeNull();
      const issuerOverride = await jwtDirect(s.a, "verifyJWT", {
        body: { token, issuer: "https://other.example" },
      });
      expect(issuerOverride.value?.payload, entry.alg).toBeNull();
      const issuerMatch = await jwtDirect(s.a, "verifyJWT", {
        body: { token, issuer: origin },
      });
      expect(issuerMatch.value?.payload?.sub, entry.alg).toBe(created.body.user.id);

    });
  }
});

// ---------------------------------------------------------------------------
// Direct signJWT/verifyJWT, overrides, subject/definePayload/expiration
// ---------------------------------------------------------------------------

it("jwt direct signing, verification and overrides", { timeout: 600_000 }, async () => {
  await runPair(jwtDefaultProfile, async (s) => {
    const origin = s.profile.origin;
    const created = await signUp(s.a, origin, "direct");
    const login = await signIn(s.a, origin, created.email, created.password);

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

    const verified = await jwtDirect(s.a, "verifyJWT", {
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
    const customSigned = await jwtDirect(s.a, "signJWT", {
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
    const issuerOverrideOnly = await jwtDirect(s.a, "verifyJWT", {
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
    const { jwks } = await getJwks(s.a);
    const overrideVerified = await verifyIndependent(
      overridden.value.token,
      jwks,
      { issuer: "https://override.example", audience: "override-aud" },
    );
    expect(overrideVerified.sub).toBe("u3");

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
    ] as const) {
      const result = await jwtDirect(s.a, operation, { body });
      expect(result.ok, `${operation}:${expected}`).toBe(false);
      expect(result.status, `${operation}:${expected}`).toBe(400);
      expect(result.code, `${operation}:${expected}`).toBe("VALIDATION_ERROR");
      expect(result.message, `${operation}:${expected}`).toBe(expected);
    }

    // Server-only endpoints are never public HTTP routes.
    for (const path of ["/sign-jwt", "/verify-jwt"]) {
      const response = await postJson(s.a, origin, path, {
        payload: { sub: "u" },
        token: signed.value.token,
      });
      expect(response.status, path).toBe(404);
    }

    // /token works with a live session even when no jwt options override.
    const tokenResponse = await getToken(s.a, login.cookie);
    expect(tokenResponse.token.split(".")).toHaveLength(3);
  });

  await runPair(jwtDefaultProfile, async (s) => {
    const now = Math.floor(Date.now() / 1000);
    const es256 = await jwtDirect(s.a, "signJWT", {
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

  await runPair(jwtOverridesProfile, async (s) => {
    const origin = s.profile.origin;
    const created = await signUp(s.a, origin, "overrides");
    const login = await signIn(s.a, origin, created.email, created.password);
    const { token } = await getToken(s.a, login.cookie);
    const claims = jose.decodeJwt(token);
    expect(claims.sub).toBe(created.email);
    expect(claims.role).toBe("admin");
    expect(claims.customClaim).toBe(42);
    expect(claims.id).toBeUndefined();
    expect(claims.iss).toBe("https://issuer.example.test");
    expect(claims.aud).toEqual(["aud-one", "aud-two"]);
    expect(Number(claims.exp) - Number(claims.iat)).toBe(300);
    const { jwks } = await getJwks(s.a);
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
    const peer = await jwtDirect(s.a, "verifyJWT", { body: { token } });
    expect(peer.value?.payload?.sub).toBe(created.email);
    expect(peer.value?.payload?.role).toBe("admin");
    const wrongAud = await jwtDirect(s.a, "verifyJWT", {
      body: { token, issuer: "https://issuer.example.test" },
    });
    expect(wrongAud.value?.payload?.sub).toBe(created.email);

    // Direct signJWT uses the same configured issuer/audience/expiration.
    const now = Math.floor(Date.now() / 1000);
    const direct = await jwtDirect(s.a, "signJWT", {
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
    const login = await signIn(s.a, origin, created.email, created.password);
    const { token } = await getToken(s.a, login.cookie);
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
  });
});

// ---------------------------------------------------------------------------
// Rotation, grace, key storage and key-ring rotation
// ---------------------------------------------------------------------------

it("jwt rotation, grace, encrypted/plaintext keys and key ring rotation", { timeout: 600_000 }, async () => {
  await runPair(jwtProfile, async (s) => {
    const origin = s.profile.origin;
    const created = await signUp(s.a, origin, "encrypted");
    const login = await signIn(s.a, origin, created.email, created.password);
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

    await s.rotateKeys();
    // Existing encrypted key remains decryptable after key ring rotation.
    const signed = await jwtDirect(s.a, "signJWT", {
      body: { payload: { sub: "after-rotation", iat: Math.floor(Date.now() / 1000) } },
    });
    expect(signed.ok).toBe(true);
    const verified = await jwtDirect(s.a, "verifyJWT", {
      body: { token: signed.value.token },
    });
    expect(verified.value?.payload?.sub).toBe("after-rotation");
    const oldVerified = await jwtDirect(s.a, "verifyJWT", {
      body: { token },
    });
    expect(oldVerified.value?.payload?.sub).toBe(created.body.user.id);
  });

  await runPair(jwtPlaintextKeyProfile, async (s) => {
    const origin = s.profile.origin;
    const created = await signUp(s.a, origin, "plaintext");
    const login = await signIn(s.a, origin, created.email, created.password);
    const { token } = await getToken(s.a, login.cookie);
    const rows = await rowsFor(s, "jwks");
    expect(rows).toHaveLength(1);
    const storedPrivate = String(rows[0]!.privateKey);
    expect(storedPrivate).toContain('"kty"');
    expect(storedPrivate).toContain('"d"');
    const { jwks } = await getJwks(s.a);
    const verified = await verifyIndependent(token, jwks, {
      issuer: origin,
      audience: origin,
    });
    expect(verified.sub).toBe(created.body.user.id);
  });

  await runPair(jwtRotationProfile, async (s) => {
    const origin = s.profile.origin;
    const created = await signUp(s.a, origin, "rotation");
    const login = await signIn(s.a, origin, created.email, created.password);
    const firstToken = (await getToken(s.a, login.cookie)).token;
    const firstRows = await rowsFor(s, "jwks");
    expect(firstRows).toHaveLength(1);
    const firstId = String(firstRows[0]!.id);
    expect(firstRows[0]!.expiresAt).not.toBeNull();
    const firstExpiryMs = Date.parse(String(firstRows[0]!.expiresAt));
    expect(firstExpiryMs).toBeGreaterThan(Date.now());
    expect(firstExpiryMs).toBeLessThan(Date.now() + 5_000);

    // Expire the first key; the next signing call rotates to a new key.
    await s.db.query(
      'UPDATE "jwks" SET "expiresAt" = $1 WHERE "id" = $2',
      [new Date(Date.now() - 1000).toISOString(), firstId],
    );
    const secondToken = (await getToken(s.a, login.cookie)).token;
    const secondRows = await rowsFor(s, "jwks");
    expect(secondRows).toHaveLength(2);
    const secondRow = secondRows.find((row) => String(row.id) !== firstId)!;
    const secondId = String(secondRow.id);
    expect(secondId).not.toBe(firstId);
    expect(jose.decodeProtectedHeader(firstToken).kid).toBe(firstId);
    expect(jose.decodeProtectedHeader(secondToken).kid).toBe(secondId);

    // Within grace period both keys are published and old token verifies.
    const withinGrace = await getJwks(s.a);
    expect(withinGrace.jwks.keys.map((key) => key.kid).sort()).toEqual(
      [firstId, secondId].sort(),
    );
    const oldPeer = await jwtDirect(s.a, "verifyJWT", {
      body: { token: firstToken },
    });
    expect(oldPeer.value?.payload?.sub).toBe(created.body.user.id);
    const oldIndependent = await verifyIndependent(firstToken, withinGrace.jwks, {
      issuer: origin,
      audience: origin,
    });
    expect(oldIndependent.sub).toBe(created.body.user.id);

    // After grace period the expired key is no longer published, but direct
    // verification still resolves it from stored keys.
    await s.db.query(
      'UPDATE "jwks" SET "expiresAt" = $1 WHERE "id" = $2',
      [new Date(Date.now() - 4000).toISOString(), firstId],
    );
    const afterGrace = await getJwks(s.a);
    expect(afterGrace.jwks.keys.map((key) => key.kid)).toEqual([secondId]);
    const stillPeer = await jwtDirect(s.a, "verifyJWT", {
      body: { token: firstToken },
    });
    expect(stillPeer.value?.payload?.sub).toBe(created.body.user.id);
    const secondPeer = await jwtDirect(s.a, "verifyJWT", {
      body: { token: secondToken },
    });
    expect(secondPeer.value?.payload?.sub).toBe(created.body.user.id);
  });
});

// ---------------------------------------------------------------------------
// Remote URL and custom jwksPath
// ---------------------------------------------------------------------------

it("jwt custom jwksPath and remoteUrl behavior", { timeout: 600_000 }, async () => {
  await runPair(jwtCustomPathProfile, async (s) => {
    const origin = s.profile.origin;
    const created = await signUp(s.a, origin, "custom-path");
    const login = await signIn(s.a, origin, created.email, created.password);
    const oldPath = await fetchJson(s.a, "/jwks", {});
    expect(oldPath.response.status).toBe(404);
    const custom = await fetchJson(s.a, "/.well-known/jwks.json", {});
    expect(custom.response.status).toBe(200);
    expect(custom.body.keys).toHaveLength(1);
    const { token } = await getToken(s.a, login.cookie);
    const verified = await verifyIndependent(token, custom.body, {
      issuer: origin,
      audience: origin,
    });
    expect(verified.sub).toBe(created.body.user.id);
  });

  await runPair(jwtRemoteUrlProfile, async (s) => {
    const origin = s.profile.origin;
    const created = await signUp(s.a, origin, "remote-url");
    const login = await signIn(s.a, origin, created.email, created.password);
    const jwksResponse = await fetchJson(s.a, "/jwks", {});
    expect(jwksResponse.response.status).toBe(404);
    const { token } = await getToken(s.a, login.cookie);
    expect(jose.decodeProtectedHeader(token).alg).toBe("ES256");
    const verified = await jwtDirect(s.a, "verifyJWT", { body: { token } });
    expect(verified.value?.payload?.sub).toBe(created.body.user.id);
    const rows = await rowsFor(s, "jwks");
    expect(rows).toHaveLength(1);
    const sessionRead = await fetchJson(s.a, "/get-session", {
      cookie: login.cookie,
    });
    expect(sessionRead.response.headers.get("set-auth-jwt")).toBeTruthy();
  });
});

// ---------------------------------------------------------------------------
// Mapped/UUID/serial/configured schema and CLI parity
// ---------------------------------------------------------------------------

it("jwt mapped UUID serial configured schema and CLI parity", { timeout: 600_000 }, async () => {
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
    const login = await signIn(s.a, origin, created.email, created.password);
    const { token } = await getToken(s.a, login.cookie);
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
      const created = await signUp(s.a, origin, `schema-${profile.id}`);
      const login = await signIn(s.a, origin, created.email, created.password);
      const { token } = await getToken(s.a, login.cookie);
      const kid = String(jose.decodeProtectedHeader(token).kid);
      expect(kid).toMatch(pattern);
      const rows = await rowsFor(
        s,
        "jwks",
        `"id" = '${kid.replaceAll("'", "''")}'`,
      );
      expect(rows).toHaveLength(1);
      const { jwks } = await getJwks(s.a);
      expect(jwks.keys[0]!.kid).toBe(kid);
      const verified = await jwtDirect(s.a, "verifyJWT", { body: { token } });
      expect(verified.value?.payload?.sub).toBe(created.body.user.id);
      await runSchemaTool(s);
    });
  }
});

// ---------------------------------------------------------------------------
// Disabled sibling absence, config/TOML validation and startup rejection
// ---------------------------------------------------------------------------

it("jwt disabled sibling config TOML validation and startup rejection", { timeout: 600_000 }, async () => {
  await runPair(jwtDisabledProfile, async (s) => {
    const origin = s.profile.origin;
    const created = await signUp(s.a, origin, "disabled");
    const login = await signIn(s.a, origin, created.email, created.password);
    for (const path of ["/token", "/jwks"]) {
      const response = await fetchJson(s.a, path, { cookie: login.cookie });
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
    const inventory = (await directOp(s.a, "registry.inventory", {})) as {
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
      "max_header_bytes = 16384",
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
});

// ---------------------------------------------------------------------------
// Typed facades, direct probes, isolation and registry metadata
// ---------------------------------------------------------------------------

it("jwt typed facades direct probes isolation and registry metadata", { timeout: 600_000 }, async () => {
  await runPair(jwtProfile, async (s) => {
    const origin = s.profile.origin;
    const created = await signUp(s.a, origin, "facade");
    const login = await signIn(s.a, origin, created.email, created.password);

    const tokenFacade = await jwtFacade(s.a, "getToken", { cookie: login.cookie });
    expect(tokenFacade.ok).toBe(true);
    expect(tokenFacade.status).toBe(200);
    expect(tokenFacade.value?.token?.split(".")).toHaveLength(3);

    const tokenDirect = await jwtDirect(s.a, "getToken", { cookie: login.cookie });
    expect(tokenDirect.ok).toBe(true);
    expect(tokenDirect.status).toBe(200);
    expect(tokenDirect.value?.token?.split(".")).toHaveLength(3);
    expect(
      tokenDirect.headers?.some(
        ([name, value]) =>
          name === "content-type" && value.includes("application/json"),
      ),
    ).toBe(true);

    const jwksFacade = await jwtFacade(s.a, "getJwks", {});
    expect(jwksFacade.ok).toBe(true);
    expect(jwksFacade.value?.keys?.length).toBeGreaterThan(0);
    const jwksDirect = await jwtDirect(s.a, "getJwks", {});
    expect(jwksDirect.ok).toBe(true);
    expect(jwksDirect.value?.keys?.length).toBeGreaterThan(0);

    const signFacade = await jwtFacade(s.a, "signJWT", {
      body: { payload: { sub: "facade-sub", iat: Math.floor(Date.now() / 1000), exp: Math.floor(Date.now() / 1000) + 300 } },
    });
    expect(signFacade.ok).toBe(true);
    expect(signFacade.status).toBe(200);
    expect(jose.decodeJwt(signFacade.value.token).sub).toBe("facade-sub");

    const signDirect = await jwtDirect(s.a, "signJWT", {
      body: { payload: { sub: "direct-sub", iat: Math.floor(Date.now() / 1000), exp: Math.floor(Date.now() / 1000) + 300 } },
    });
    expect(signDirect.ok).toBe(true);
    expect(
      signDirect.headers?.some(
        ([name, value]) =>
          name === "content-type" && value.includes("application/json"),
      ),
    ).toBe(true);

    const verifyFacade = await jwtFacade(s.a, "verifyJWT", {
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

    const signValidation = await jwtFacade(s.a, "signJWT", { body: {} });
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
    const tokenUnauthorized = await jwtFacade(s.a, "getToken", {});
    expect(tokenUnauthorized.ok).toBe(false);
    expect(tokenUnauthorized.status).toBe(400);
    expect(tokenUnauthorized.code).toBe("VALIDATION_ERROR");
    expect(tokenUnauthorized.message).toBe("Headers is required");

    // Private probe operations are never mounted on public HTTP.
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
});
