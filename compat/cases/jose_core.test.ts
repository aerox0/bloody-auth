import { spawn } from "node:child_process";
import {
  createCipheriv,
  createHash,
  createHmac,
  hkdfSync,
} from "node:crypto";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "bun:test";
import { renderBloodHostConfig } from "../harness/blood.js";
import { closeDatabaseFixture } from "../harness/database.js";
import { runPair, scenario, type Pair, type Side } from "../harness/pair.js";
import {
  referenceAuthOptions,
  referenceProfile,
  type Profile,
} from "../harness/profile.js";
import { ensureBloodHosts } from "../harness/probes.js";
import { pinnedReference } from "../harness/vectors.js";
import {
  JOSE_ACCOUNT_SALT,
  JOSE_CURRENT_SECRET,
  JOSE_CURRENT_VERSION,
  JOSE_LEGACY_SECRET,
  JOSE_PREVIOUS_SECRET,
  JOSE_PREVIOUS_VERSION,
  JOSE_ROTATED_SECRET,
  JOSE_SESSION_SALT,
  JOSE_WRONG_SECRET,
  joseCoreProfile,
  josePlainProfile,
  joseRetiredProfile,
  joseRotatedProfile,
} from "../profiles/jose_core.js";

afterAll(async () => {
  await closeDatabaseFixture();
});

const JWE_INFO = Buffer.from(
  "BetterAuth.js Generated Encryption Key",
  "ascii",
);
const FIXED_IAT = 1767225600;
const FIXED_EXP = 4102444800;
const FIXED_IV_HEX = "000102030405060708090a0b0c0d0e0f";
const FIXED_GCM_IV_HEX = "000102030405060708090a0b";
const UUID_V4 =
  /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

function expectString(value: unknown, label: string): string {
  if (typeof value !== "string") {
    throw new Error(`${label} must be a string`);
  }
  return value;
}

function decodeSegment(token: string, index: number): string {
  const parts = token.split(".");
  const part = parts[index];
  if (part === undefined) {
    throw new Error(`token segment ${index} is missing`);
  }
  return Buffer.from(part, "base64url").toString("utf8");
}

function mutateBase64Char(segment: string, index = 0): string {
  const current = segment[index];
  if (current === undefined) {
    throw new Error(`base64url index ${index} is out of range`);
  }
  const replacement = current === "A" ? "B" : "A";
  return `${segment.slice(0, index)}${replacement}${segment.slice(index + 1)}`;
}

function replaceTokenSegment(
  token: string,
  index: number,
  replacement: string,
): string {
  const parts = token.split(".");
  if (index < 0 || index >= parts.length) {
    throw new Error(`token segment ${index} is out of range`);
  }
  parts[index] = replacement;
  return parts.join(".");
}

function deriveJweSecret(secret: string, salt: string): Buffer {
  return Buffer.from(
    hkdfSync(
      "sha256",
      Buffer.from(secret, "utf8"),
      Buffer.from(salt, "utf8"),
      JWE_INFO,
      64,
    ),
  );
}

function nodeThumbprint(encryptionSecret: Buffer): string {
  const canonical = JSON.stringify({
    k: encryptionSecret.toString("base64url"),
    kty: "oct",
  });
  return createHash("sha256").update(canonical).digest("base64url");
}

function encodeFixedCbcJwe(
  secret: string,
  salt: string,
  header: Record<string, unknown>,
  payload: Record<string, unknown>,
  ivHex = FIXED_IV_HEX,
): string {
  const encryptionSecret = deriveJweSecret(secret, salt);
  const headerJson = JSON.stringify(header);
  const headerB64 = Buffer.from(headerJson, "utf8").toString("base64url");
  const payloadJson = JSON.stringify(payload);
  const iv = Buffer.from(ivHex, "hex");
  const cipher = createCipheriv(
    "aes-256-cbc",
    encryptionSecret.subarray(32, 64),
    iv,
  );
  const ciphertext = Buffer.concat([
    cipher.update(Buffer.from(payloadJson, "utf8")),
    cipher.final(),
  ]);
  const aad = Buffer.from(headerB64, "ascii");
  const al = Buffer.alloc(8);
  al.writeBigUInt64BE(BigInt(aad.length) * 8n);
  const tag = createHmac("sha512", encryptionSecret.subarray(0, 32))
    .update(Buffer.concat([aad, iv, ciphertext, al]))
    .digest()
    .subarray(0, 32);
  return [
    headerB64,
    "",
    iv.toString("base64url"),
    ciphertext.toString("base64url"),
    tag.toString("base64url"),
  ].join(".");
}

function encodeFixedKidCbcJwe(
  secret: string,
  salt: string,
  payload: Record<string, unknown>,
  includeKid = true,
): string {
  const encryptionSecret = deriveJweSecret(secret, salt);
  const header: Record<string, unknown> = {
    alg: "dir",
    enc: "A256CBC-HS512",
  };
  if (includeKid) {
    header.kid = nodeThumbprint(encryptionSecret);
  }
  return encodeFixedCbcJwe(secret, salt, header, payload);
}

function encodeFixedGcmJwe(
  secret: string,
  salt: string,
  payload: Record<string, unknown>,
  includeKid = true,
): string {
  const encryptionSecret = deriveJweSecret(secret, salt);
  const header: Record<string, unknown> = { alg: "dir", enc: "A256GCM" };
  if (includeKid) {
    header.kid = nodeThumbprint(encryptionSecret);
  }
  const headerB64 = Buffer.from(JSON.stringify(header), "utf8").toString(
    "base64url",
  );
  const iv = Buffer.from(FIXED_GCM_IV_HEX, "hex");
  const cipher = createCipheriv(
    "aes-256-gcm",
    encryptionSecret.subarray(0, 32),
    iv,
    { authTagLength: 16 },
  );
  cipher.setAAD(Buffer.from(headerB64, "ascii"));
  const ciphertext = Buffer.concat([
    cipher.update(Buffer.from(JSON.stringify(payload), "utf8")),
    cipher.final(),
  ]);
  return [
    headerB64,
    "",
    iv.toString("base64url"),
    ciphertext.toString("base64url"),
    cipher.getAuthTag().toString("base64url"),
  ].join(".");
}

function signNodeJwt(
  header: Record<string, unknown>,
  claims: Record<string, unknown>,
  secret: string,
  hash: "sha256" | "sha384" | null = "sha256",
): string {
  const headerB64 = Buffer.from(JSON.stringify(header), "utf8").toString(
    "base64url",
  );
  const payloadB64 = Buffer.from(JSON.stringify(claims), "utf8").toString(
    "base64url",
  );
  const signingInput = `${headerB64}.${payloadB64}`;
  if (hash === null) {
    return `${signingInput}.`;
  }
  const signature = createHmac(hash, secret)
    .update(signingInput)
    .digest("base64url");
  return `${signingInput}.${signature}`;
}

async function expectSafeFailure(
  promise: Promise<unknown>,
  forbidden: readonly string[],
): Promise<Error> {
  try {
    await promise;
  } catch (error) {
    const failure = error instanceof Error ? error : new Error(String(error));
    const text = `${failure.name}:${failure.message}`;
    for (const value of forbidden) {
      if (value.length > 0) {
        expect(text).not.toContain(value);
      }
    }
    return failure;
  }
  throw new Error("expected operation to reject");
}

async function expectSafeAuthFailure(
  promise: Promise<unknown>,
  code: string,
  forbidden: readonly string[],
): Promise<void> {
  const failure = await expectSafeFailure(promise, forbidden);
  expect(failure.name).toBe(code);
}

const BASE_FORBIDDEN = [
  JOSE_CURRENT_SECRET,
  JOSE_PREVIOUS_SECRET,
  JOSE_LEGACY_SECRET,
  JOSE_ROTATED_SECRET,
  JOSE_WRONG_SECRET,
] as const;

const PRIVATE_JOSE_OPS = [
  "jwtSign",
  "jwtVerify",
  "jweEncode",
  "jweDecode",
] as const;

async function expectPrivateOpsUnmounted(side: Side, origin: string): Promise<void> {
  for (const operation of PRIVATE_JOSE_OPS) {
    const response = await side.request(`/${operation}`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        origin,
      },
      body: JSON.stringify({}),
    });
    expect(response.status).toBe(404);
    await response.text();
  }
}

async function exerciseRotated(s: Pair): Promise<void> {
  const claims = {
    sub: "fixture",
    marker: "synthetic-rotated-claims",
    iat: FIXED_IAT,
    exp: FIXED_EXP,
  };
  const token = expectString(
    await s.a.direct("jweEncode", {
      claims: JSON.stringify(claims),
      salt: JOSE_SESSION_SALT,
    }),
    "rotated jwe token",
  );
  const header = JSON.parse(decodeSegment(token, 0)) as {
    alg: string;
    enc: string;
    kid: string;
  };
  const derived = deriveJweSecret(JOSE_ROTATED_SECRET, JOSE_SESSION_SALT);
  expect(header.kid).toBe(nodeThumbprint(derived));
  const decoded = JSON.parse(
    expectString(
      await s.b.direct("jweDecode", {
        token,
        salt: JOSE_SESSION_SALT,
      }),
      "rotated decoded claims",
    ),
  ) as { sub: string };
  expect(decoded.sub).toBe("fixture");

  const fixedPayload = {
    sub: "fixture",
    iat: FIXED_IAT,
    exp: FIXED_EXP,
  };
  for (const secret of [
    JOSE_CURRENT_SECRET,
    JOSE_PREVIOUS_SECRET,
    JOSE_LEGACY_SECRET,
  ]) {
    const kidToken = encodeFixedKidCbcJwe(
      secret,
      JOSE_SESSION_SALT,
      fixedPayload,
      true,
    );
    const noKidToken = encodeFixedKidCbcJwe(
      secret,
      JOSE_SESSION_SALT,
      fixedPayload,
      false,
    );
    for (const candidate of [kidToken, noKidToken]) {
      for (const side of [s.a, s.b]) {
        const value = JSON.parse(
          expectString(
            await side.direct("jweDecode", {
              token: candidate,
              salt: JOSE_SESSION_SALT,
            }),
            "rotated retained claims",
          ),
        ) as { sub: string };
        expect(value.sub).toBe("fixture");
      }
    }
  }
  // A retired future version kid remains unknown after rotation.
  const unknown = encodeFixedKidCbcJwe(
    "synthetic-future-secret-0123456789abcdef",
    JOSE_SESSION_SALT,
    fixedPayload,
    true,
  );
  for (const side of [s.a, s.b]) {
    expect(
      await side.direct("jweDecode", { token: unknown, salt: JOSE_SESSION_SALT }),
    ).toBeNull();
  }
}

async function exerciseRetired(s: Pair): Promise<void> {
  const fixedPayload = { sub: "fixture", iat: FIXED_IAT, exp: FIXED_EXP };
  const currentKid = encodeFixedKidCbcJwe(
    JOSE_CURRENT_SECRET,
    JOSE_SESSION_SALT,
    fixedPayload,
    true,
  );
  const currentNoKid = encodeFixedKidCbcJwe(
    JOSE_CURRENT_SECRET,
    JOSE_SESSION_SALT,
    fixedPayload,
    false,
  );
  const previousKid = encodeFixedKidCbcJwe(
    JOSE_PREVIOUS_SECRET,
    JOSE_SESSION_SALT,
    fixedPayload,
    true,
  );
  const previousNoKid = encodeFixedKidCbcJwe(
    JOSE_PREVIOUS_SECRET,
    JOSE_SESSION_SALT,
    fixedPayload,
    false,
  );
  const legacyKid = encodeFixedKidCbcJwe(
    JOSE_LEGACY_SECRET,
    JOSE_SESSION_SALT,
    fixedPayload,
    true,
  );
  for (const side of [s.a, s.b]) {
    for (const accepted of [currentKid, currentNoKid]) {
      const value = JSON.parse(
        expectString(
          await side.direct("jweDecode", {
            token: accepted,
            salt: JOSE_SESSION_SALT,
          }),
          "retired accepted claims",
        ),
      ) as { sub: string };
      expect(value.sub).toBe("fixture");
    }
    for (const rejected of [previousKid, previousNoKid, legacyKid]) {
      expect(
        await side.direct("jweDecode", {
          token: rejected,
          salt: JOSE_SESSION_SALT,
        }),
      ).toBeNull();
    }
  }
  const token = expectString(
    await s.a.direct("jweEncode", {
      claims: JSON.stringify({ sub: "fixture" }),
      salt: JOSE_SESSION_SALT,
    }),
    "retired encode token",
  );
  const decoded = JSON.parse(
    expectString(
      await s.b.direct("jweDecode", {
        token,
        salt: JOSE_SESSION_SALT,
      }),
      "retired decoded claims",
    ),
  ) as { sub: string };
  expect(decoded.sub).toBe("fixture");
}

async function exercisePlain(s: Pair): Promise<void> {
  const claims = { sub: "fixture", marker: "synthetic-plain-claims" };
  const token = expectString(
    await s.a.direct("jweEncode", {
      claims: JSON.stringify(claims),
      salt: JOSE_ACCOUNT_SALT,
    }),
    "plain jwe token",
  );
  const header = JSON.parse(decodeSegment(token, 0)) as {
    alg: string;
    enc: string;
    kid: string;
  };
  expect(header.kid).toBe(
    nodeThumbprint(deriveJweSecret(JOSE_CURRENT_SECRET, JOSE_ACCOUNT_SALT)),
  );
  const decoded = JSON.parse(
    expectString(
      await s.b.direct("jweDecode", {
        token,
        salt: JOSE_ACCOUNT_SALT,
      }),
      "plain decoded claims",
    ),
  ) as { sub: string };
  expect(decoded.sub).toBe("fixture");
  const fixed = encodeFixedKidCbcJwe(
    JOSE_CURRENT_SECRET,
    JOSE_ACCOUNT_SALT,
    { sub: "fixture", iat: FIXED_IAT, exp: FIXED_EXP },
    false,
  );
  for (const side of [s.a, s.b]) {
    const value = JSON.parse(
      expectString(
        await side.direct("jweDecode", {
          token: fixed,
          salt: JOSE_ACCOUNT_SALT,
        }),
        "plain fixed claims",
      ),
    ) as { sub: string };
    expect(value.sub).toBe("fixture");
  }
}

scenario("jose_core", async (s) => {
  for (const side of [s.a, s.b]) {
    await expectPrivateOpsUnmounted(side, s.profile.origin);
  }

  const now = Math.floor(Date.now() / 1000);
  const jwtClaims = JSON.stringify({
    sub: "fixture",
    iat: now,
    exp: now + 3600,
  });
  const token = expectString(
    await s.a.direct("jwtSign", { claims: jwtClaims }),
    "jwt token",
  );
  expect(token.split(".")).toHaveLength(3);
  expect(JSON.parse(decodeSegment(token, 0))).toEqual({ alg: "HS256" });
  expect(JSON.parse(decodeSegment(token, 1))).toEqual({
    sub: "fixture",
    iat: now,
    exp: now + 3600,
  });
  expect(token).not.toContain(JOSE_CURRENT_SECRET);
  expect(token).not.toContain(JOSE_PREVIOUS_SECRET);
  expect(token).not.toContain(JOSE_LEGACY_SECRET);
  expect(JSON.parse(String(await s.b.direct("jwtVerify", { token }))).sub).toBe(
    "fixture",
  );

  // Reverse direction and caller-supplied iat/exp preservation.
  const tokenB = expectString(
    await s.b.direct("jwtSign", { claims: jwtClaims }),
    "jwt token B",
  );
  expect(
    JSON.parse(String(await s.a.direct("jwtVerify", { token: tokenB }))).sub,
  ).toBe("fixture");
  expect(tokenB).not.toContain(JOSE_CURRENT_SECRET);

  // Independent pinned Better Auth signJWT/verifyJWT interoperability.
  const reference = await pinnedReference();
  const pinnedToken = await reference.crypto.signJWT(
    { sub: "fixture" },
    JOSE_CURRENT_SECRET,
  );
  for (const side of [s.a, s.b]) {
    const verified = JSON.parse(
      String(await side.direct("jwtVerify", { token: pinnedToken })),
    ) as { sub: string };
    expect(verified.sub).toBe("fixture");
  }
  const pinnedVerified = await reference.crypto.verifyJWT(
    token,
    JOSE_CURRENT_SECRET,
  );
  expect(pinnedVerified?.sub).toBe("fixture");
  // Reference direct signing also preserves caller-supplied claims.
  const referenceSigned = expectString(
    await s.a.direct("jwtSign", { claims: jwtClaims }),
    "reference-compatible jwt token",
  );
  expect(
    (
      await reference.crypto.verifyJWT(
        referenceSigned,
        JOSE_CURRENT_SECRET,
      )
    )?.sub,
  ).toBe("fixture");

  // Wrong secret, tampered segments, malformed tokens, and unsupported algorithms.
  const parts = token.split(".");
  const tamperedSignature = `${parts[0]}.${parts[1]}.${mutateBase64Char(parts[2]!)}`;
  const tamperedPayload = replaceTokenSegment(
    token,
    1,
    Buffer.from(
      JSON.stringify({ sub: "attacker", iat: now, exp: now + 3600 }),
      "utf8",
    ).toString("base64url"),
  );
  const tamperedHeader = replaceTokenSegment(
    token,
    0,
    Buffer.from(JSON.stringify({ alg: "HS256", kid: "x" }), "utf8").toString(
      "base64url",
    ),
  );
  const hs384 = signNodeJwt(
    { alg: "HS384" },
    { sub: "fixture", iat: now, exp: now + 3600 },
    JOSE_CURRENT_SECRET,
    "sha384",
  );
  const algNone = signNodeJwt(
    { alg: "none" },
    { sub: "fixture", iat: now, exp: now + 3600 },
    JOSE_CURRENT_SECRET,
    null,
  );
  const algNoneWithSig = `${Buffer.from(JSON.stringify({ alg: "none" })).toString(
    "base64url",
  )}.${Buffer.from(
    JSON.stringify({ sub: "fixture", iat: now, exp: now + 3600 }),
  ).toString("base64url")}.AAAA`;
  const rs256 = signNodeJwt(
    { alg: "RS256" },
    { sub: "fixture", iat: now, exp: now + 3600 },
    JOSE_CURRENT_SECRET,
    null,
  ).replace(/\.$/, ".AAAA");
  const expired = signNodeJwt(
    { alg: "HS256" },
    { sub: "fixture", iat: now - 100, exp: now - 10 },
    JOSE_CURRENT_SECRET,
  );
  const nbfFuture = signNodeJwt(
    { alg: "HS256" },
    { sub: "fixture", iat: now, exp: now + 3600, nbf: now + 30 },
    JOSE_CURRENT_SECRET,
  );
  const badIat = signNodeJwt(
    { alg: "HS256" },
    { sub: "fixture", iat: "yesterday", exp: now + 3600 },
    JOSE_CURRENT_SECRET,
  );
  const validBoundary = signNodeJwt(
    { alg: "HS256" },
    { sub: "fixture", iat: now + 30, exp: now + 30, nbf: now - 10 },
    JOSE_CURRENT_SECRET,
  );
  for (const side of [s.a, s.b]) {
    expect(
      await side.direct("jwtVerify", {
        token,
        secret: JOSE_WRONG_SECRET,
      }),
    ).toBeNull();
    for (const rejected of [
      tamperedSignature,
      tamperedPayload,
      tamperedHeader,
      hs384,
      algNone,
      algNoneWithSig,
      rs256,
      expired,
      nbfFuture,
      badIat,
      "",
      "a",
      "a.b",
      "a.b.c.d",
      "..",
      "!!!.!!!.!!!",
      "e30.e30.AAAA",
    ]) {
      expect(await side.direct("jwtVerify", { token: rejected })).toBeNull();
    }
    const boundary = JSON.parse(
      String(await side.direct("jwtVerify", { token: validBoundary })),
    ) as { sub: string };
    expect(boundary.sub).toBe("fixture");
  }

  // JWE encode/decode required round trip in both directions.
  const jweClaims = {
    sub: "fixture",
    marker: "synthetic-jwe-sensitive-marker",
    session: { id: "synthetic-session-id", user: { email: "fixture@example.test" } },
  };
  const jweToken = expectString(
    await s.a.direct("jweEncode", {
      claims: JSON.stringify(jweClaims),
      salt: JOSE_SESSION_SALT,
    }),
    "jwe token",
  );
  expect(jweToken.split(".")).toHaveLength(5);
  expect(jweToken.split(".")[1]).toBe("");
  expect(jweToken).not.toContain(JOSE_CURRENT_SECRET);
  expect(jweToken).not.toContain(JOSE_PREVIOUS_SECRET);
  expect(jweToken).not.toContain(JOSE_LEGACY_SECRET);
  expect(jweToken).not.toContain("synthetic-jwe-sensitive-marker");
  const jweHeader = JSON.parse(decodeSegment(jweToken, 0)) as {
    alg: string;
    enc: string;
    kid: string;
  };
  expect(jweHeader.alg).toBe("dir");
  expect(jweHeader.enc).toBe("A256CBC-HS512");
  const expectedDerived = deriveJweSecret(
    JOSE_CURRENT_SECRET,
    JOSE_SESSION_SALT,
  );
  const expectedKid = await reference.jose.calculateJwkThumbprint(
    {
      kty: "oct",
      k: reference.jose.base64url.encode(expectedDerived),
    },
    "sha256",
  );
  expect(jweHeader.kid).toBe(expectedKid);
  const decodedA = JSON.parse(
    expectString(
      await s.b.direct("jweDecode", {
        token: jweToken,
        salt: JOSE_SESSION_SALT,
      }),
      "jwe decoded claims",
    ),
  ) as {
    sub: string;
    marker: string;
    iat: number;
    exp: number;
    jti: string;
    session: { id: string; user: { email: string } };
  };
  expect(decodedA.sub).toBe("fixture");
  expect(decodedA.marker).toBe("synthetic-jwe-sensitive-marker");
  expect(decodedA.session).toEqual(jweClaims.session);
  expect(decodedA.iat).toBeGreaterThanOrEqual(now - 5);
  expect(decodedA.iat).toBeLessThanOrEqual(now + 60);
  expect(decodedA.exp - decodedA.iat).toBe(3600);
  expect(decodedA.jti).toMatch(UUID_V4);
  const jweTokenB = expectString(
    await s.b.direct("jweEncode", {
      claims: JSON.stringify(jweClaims),
      salt: JOSE_SESSION_SALT,
    }),
    "jwe token B",
  );
  const decodedB = JSON.parse(
    expectString(
      await s.a.direct("jweDecode", {
        token: jweTokenB,
        salt: JOSE_SESSION_SALT,
      }),
      "jwe decoded claims B",
    ),
  ) as { sub: string; jti: string };
  expect(decodedB.sub).toBe("fixture");
  expect(decodedB.jti).not.toBe(decodedA.jti);

  // Existing iat/exp/jti claims are overwritten like upstream EncryptJWT.
  const overriddenToken = expectString(
    await s.a.direct("jweEncode", {
      claims: JSON.stringify({
        sub: "fixture",
        iat: 1,
        exp: 2,
        jti: "old-jti",
      }),
      salt: JOSE_SESSION_SALT,
    }),
    "jwe override token",
  );
  const overridden = JSON.parse(
    expectString(
      await s.b.direct("jweDecode", {
        token: overriddenToken,
        salt: JOSE_SESSION_SALT,
      }),
      "jwe override claims",
    ),
  ) as { iat: number; exp: number; jti: string };
  expect(overridden.iat).toBeGreaterThanOrEqual(now - 5);
  expect(overridden.exp - overridden.iat).toBe(3600);
  expect(overridden.jti).not.toBe("old-jti");
  expect(overridden.jti).toMatch(UUID_V4);

  // Pinned Better Auth symmetricEncodeJWT/symmetricDecodeJWT interoperability.
  const pinnedJwe = await reference.crypto.symmetricEncodeJWT(
    jweClaims,
    JOSE_CURRENT_SECRET,
    JOSE_SESSION_SALT,
  );
  for (const side of [s.a, s.b]) {
    const decoded = JSON.parse(
      expectString(
        await side.direct("jweDecode", {
          token: pinnedJwe,
          salt: JOSE_SESSION_SALT,
        }),
        "pinned jwe claims",
      ),
    ) as { sub: string };
    expect(decoded.sub).toBe("fixture");
  }
  const referenceDecoded = await reference.crypto.symmetricDecodeJWT(
    jweToken,
    JOSE_CURRENT_SECRET,
    JOSE_SESSION_SALT,
  );
  expect(referenceDecoded?.sub).toBe("fixture");
  const referenceHeader = reference.jose.decodeProtectedHeader(jweToken);
  expect(referenceHeader.kid).toBe(expectedKid);

  // Independent fixed-IV fixture (kid and absent-kid, current/previous/legacy).
  const fixedPayload = { sub: "fixture", iat: FIXED_IAT, exp: FIXED_EXP };
  const fixedTokens = [
    encodeFixedKidCbcJwe(JOSE_CURRENT_SECRET, JOSE_SESSION_SALT, fixedPayload, true),
    encodeFixedKidCbcJwe(JOSE_CURRENT_SECRET, JOSE_SESSION_SALT, fixedPayload, false),
    encodeFixedKidCbcJwe(JOSE_PREVIOUS_SECRET, JOSE_SESSION_SALT, fixedPayload, true),
    encodeFixedKidCbcJwe(JOSE_PREVIOUS_SECRET, JOSE_SESSION_SALT, fixedPayload, false),
    encodeFixedKidCbcJwe(JOSE_LEGACY_SECRET, JOSE_SESSION_SALT, fixedPayload, true),
    encodeFixedKidCbcJwe(JOSE_LEGACY_SECRET, JOSE_SESSION_SALT, fixedPayload, false),
  ];
  for (const fixedToken of fixedTokens) {
    for (const side of [s.a, s.b]) {
      const decoded = JSON.parse(
        expectString(
          await side.direct("jweDecode", {
            token: fixedToken,
            salt: JOSE_SESSION_SALT,
          }),
          "fixed jwe claims",
        ),
      ) as { sub: string; exp: number };
      expect(decoded.sub).toBe("fixture");
      expect(decoded.exp).toBe(FIXED_EXP);
    }
  }

  // Legacy A256GCM read (kid and absent kid, current/previous/legacy).
  const legacyGcmTokens = [
    encodeFixedGcmJwe(JOSE_CURRENT_SECRET, JOSE_SESSION_SALT, fixedPayload, true),
    encodeFixedGcmJwe(JOSE_CURRENT_SECRET, JOSE_SESSION_SALT, fixedPayload, false),
    encodeFixedGcmJwe(JOSE_PREVIOUS_SECRET, JOSE_SESSION_SALT, fixedPayload, true),
    encodeFixedGcmJwe(JOSE_LEGACY_SECRET, JOSE_SESSION_SALT, fixedPayload, false),
  ];
  for (const legacyToken of legacyGcmTokens) {
    for (const side of [s.a, s.b]) {
      const decoded = JSON.parse(
        expectString(
          await side.direct("jweDecode", {
            token: legacyToken,
            salt: JOSE_SESSION_SALT,
          }),
          "legacy gcm claims",
        ),
      ) as { sub: string; exp: number };
      expect(decoded.sub).toBe("fixture");
      expect(decoded.exp).toBe(FIXED_EXP);
    }
  }
  const pinnedGcm = await reference.jose.jwtDecrypt(
    legacyGcmTokens[0]!,
    new Uint8Array(expectedDerived.subarray(0, 32)),
    {
      clockTolerance: 15,
      keyManagementAlgorithms: ["dir"],
      contentEncryptionAlgorithms: ["A256GCM"],
    },
  );
  expect(pinnedGcm.payload.sub).toBe("fixture");

  // Unknown/retired/absent kid behavior: present kid never falls back.
  const unknownKidToken = encodeFixedKidCbcJwe(
    JOSE_WRONG_SECRET,
    JOSE_SESSION_SALT,
    fixedPayload,
    true,
  );
  const currentDerived = deriveJweSecret(
    JOSE_CURRENT_SECRET,
    JOSE_SESSION_SALT,
  );
  const mismatchedKidToken = encodeFixedCbcJwe(
    JOSE_PREVIOUS_SECRET,
    JOSE_SESSION_SALT,
    {
      alg: "dir",
      enc: "A256CBC-HS512",
      kid: nodeThumbprint(currentDerived),
    },
    fixedPayload,
  );
  const wrongSecretNoKid = encodeFixedKidCbcJwe(
    JOSE_WRONG_SECRET,
    JOSE_SESSION_SALT,
    fixedPayload,
    false,
  );
  for (const side of [s.a, s.b]) {
    for (const rejected of [
      unknownKidToken,
      mismatchedKidToken,
      wrongSecretNoKid,
      encodeFixedGcmJwe(JOSE_WRONG_SECRET, JOSE_SESSION_SALT, fixedPayload, true),
      encodeFixedGcmJwe(JOSE_WRONG_SECRET, JOSE_SESSION_SALT, fixedPayload, false),
    ]) {
      expect(
        await side.direct("jweDecode", {
          token: rejected,
          salt: JOSE_SESSION_SALT,
        }),
      ).toBeNull();
    }
  }

  // Wrong salt, tampered segments, unsupported alg/enc, malformed structure.
  const jweParts = jweToken.split(".");
  const tamperedJweTokens = [
    replaceTokenSegment(
      jweToken,
      4,
      mutateBase64Char(jweParts[4]!),
    ),
    replaceTokenSegment(
      jweToken,
      3,
      mutateBase64Char(jweParts[3]!),
    ),
    replaceTokenSegment(
      jweToken,
      2,
      mutateBase64Char(jweParts[2]!),
    ),
    replaceTokenSegment(
      jweToken,
      0,
      mutateBase64Char(jweParts[0]!),
    ),
    replaceTokenSegment(jweToken, 1, "AAAA"),
    `${jweToken}.extra`,
    jweParts.slice(0, 4).join("."),
    "..a.b.c",
    "",
  ];
  const unsupportedHeaders = [
    { alg: "A256KW", enc: "A256CBC-HS512" },
    { alg: "none", enc: "A256CBC-HS512" },
    { alg: "dir", enc: "A128GCM" },
    { alg: "dir", enc: "A256CBC-HS256" },
    { alg: "dir", enc: "A256CBC-HS512", zip: "DEF" },
    { alg: "dir", enc: "A256CBC-HS512", crit: ["x"] },
  ];
  for (const header of unsupportedHeaders) {
    tamperedJweTokens.push(
      encodeFixedCbcJwe(
        JOSE_CURRENT_SECRET,
        JOSE_SESSION_SALT,
        header,
        fixedPayload,
      ),
    );
  }
  for (const side of [s.a, s.b]) {
    expect(
      await side.direct("jweDecode", {
        token: jweToken,
        salt: "wrong-salt",
      }),
    ).toBeNull();
    expect(
      await side.direct("jweDecode", {
        token: jweToken,
        salt: JOSE_ACCOUNT_SALT,
      }),
    ).toBeNull();
    for (const bad of tamperedJweTokens) {
      expect(
        await side.direct("jweDecode", {
          token: bad,
          salt: JOSE_SESSION_SALT,
        }),
      ).toBeNull();
    }
  }

  // JWE 15-second clock tolerance boundaries with safe real-clock margins.
  const expValid = encodeFixedKidCbcJwe(
    JOSE_CURRENT_SECRET,
    JOSE_SESSION_SALT,
    { sub: "fixture", iat: now - 100, exp: now - 8 },
  );
  const expExpired = encodeFixedKidCbcJwe(
    JOSE_CURRENT_SECRET,
    JOSE_SESSION_SALT,
    { sub: "fixture", iat: now - 100, exp: now - 25 },
  );
  const nbfValid = encodeFixedKidCbcJwe(
    JOSE_CURRENT_SECRET,
    JOSE_SESSION_SALT,
    { sub: "fixture", iat: now, exp: now + 3600, nbf: now + 8 },
  );
  const jweNbfFuture = encodeFixedKidCbcJwe(
    JOSE_CURRENT_SECRET,
    JOSE_SESSION_SALT,
    { sub: "fixture", iat: now, exp: now + 3600, nbf: now + 25 },
  );
  for (const side of [s.a, s.b]) {
    for (const accepted of [expValid, nbfValid]) {
      const decoded = JSON.parse(
        expectString(
          await side.direct("jweDecode", {
            token: accepted,
            salt: JOSE_SESSION_SALT,
          }),
          "tolerance accepted claims",
        ),
      ) as { sub: string };
      expect(decoded.sub).toBe("fixture");
    }
    for (const rejected of [expExpired, jweNbfFuture]) {
      expect(
        await side.direct("jweDecode", {
          token: rejected,
          salt: JOSE_SESSION_SALT,
        }),
      ).toBeNull();
    }
  }

  // Invalid encode inputs fail closed with sanitized errors and no secret echo.
  for (const side of [s.a, s.b]) {
    await expectSafeAuthFailure(
      side.direct("jweEncode", {
        claims: "[]",
        salt: JOSE_SESSION_SALT,
      }),
      "invalid_claims",
      [...BASE_FORBIDDEN, "synthetic-jwe-sensitive-marker"],
    );
    await expectSafeAuthFailure(
      side.direct("jweEncode", {
        claims: "{",
        salt: JOSE_SESSION_SALT,
      }),
      "invalid_claims",
      BASE_FORBIDDEN,
    );
    await expectSafeAuthFailure(
      side.direct("jweEncode", {
        claims: JSON.stringify(jweClaims),
        salt: "",
      }),
      "invalid_jose_salt",
      BASE_FORBIDDEN,
    );
    await expectSafeAuthFailure(
      side.direct("jweEncode", {
        claims: JSON.stringify(jweClaims),
        salt: "x".repeat(1025),
      }),
      "invalid_jose_salt",
      BASE_FORBIDDEN,
    );
    await expectSafeAuthFailure(
      side.direct("jwtSign", { claims: "[]" }),
      "invalid_claims",
      BASE_FORBIDDEN,
    );
    await expectSafeAuthFailure(
      side.direct("jwtSign", {
        claims: jwtClaims,
        secret: "",
      }),
      "invalid_key_ring",
      BASE_FORBIDDEN,
    );
    await expectSafeFailure(side.direct("jwtSign", {}), BASE_FORBIDDEN);
    await expectSafeFailure(
      side.direct("jwtVerify", {}),
      BASE_FORBIDDEN,
    );
    await expectSafeFailure(side.direct("jweEncode", {}), BASE_FORBIDDEN);
    await expectSafeFailure(
      side.direct("jweDecode", {}),
      BASE_FORBIDDEN,
    );
    await expectSafeFailure(
      side.direct("jweDecode", { token: jweToken, salt: 7 }),
      BASE_FORBIDDEN,
    );
  }
});

describe("jose_core profiles and startup", () => {
  it("maps key rings and explicit JOSE salts without leaking secrets", () => {
    const reference = referenceProfile(joseCoreProfile);
    expect(reference.keys).toEqual(joseCoreProfile.keys);
    const options = referenceAuthOptions(reference, { marker: "database" });
    expect(options.secrets).toEqual([
      { version: JOSE_CURRENT_VERSION, value: JOSE_CURRENT_SECRET },
      { version: JOSE_PREVIOUS_VERSION, value: JOSE_PREVIOUS_SECRET },
    ]);
    expect(options.secret).toBe(JOSE_LEGACY_SECRET);
    expect(options.database).toEqual({ marker: "database" });
    expect(JOSE_SESSION_SALT).toBe("better-auth-session");
    expect(JOSE_ACCOUNT_SALT).toBe("better-auth-account");

    const rotated = referenceAuthOptions(
      referenceProfile(joseRotatedProfile),
      {},
    );
    expect(rotated.secrets).toEqual([
      { version: 3, value: JOSE_ROTATED_SECRET },
      { version: JOSE_CURRENT_VERSION, value: JOSE_CURRENT_SECRET },
      { version: JOSE_PREVIOUS_VERSION, value: JOSE_PREVIOUS_SECRET },
    ]);
    expect(rotated.secret).toBe(JOSE_LEGACY_SECRET);

    const retired = referenceAuthOptions(
      referenceProfile(joseRetiredProfile),
      {},
    );
    expect(retired.secrets).toEqual([
      { version: JOSE_CURRENT_VERSION, value: JOSE_CURRENT_SECRET },
    ]);
    expect(retired.secret).toBe("");

    const plain = referenceAuthOptions(
      referenceProfile(josePlainProfile),
      {},
    );
    expect(plain.secret).toBe(JOSE_CURRENT_SECRET);
    expect(plain.secrets).toBeUndefined();

    const toml = renderBloodHostConfig(joseCoreProfile);
    expect(toml).toContain('secret_env = "BETTER_AUTH_SECRET"');
    expect(toml).toContain('secrets_env = "BETTER_AUTH_SECRETS"');
    for (const secret of BASE_FORBIDDEN) {
      expect(toml).not.toContain(secret);
    }
  });

  it("rejects invalid key ring profile configurations", () => {
    const withKeys = (keys: unknown): Profile =>
      ({ ...joseCoreProfile, keys }) as unknown as Profile;
    const invalidKeys: unknown[] = [
      {},
      { secret: "" },
      { secret: JOSE_CURRENT_SECRET, extra: true },
      { secret: JOSE_CURRENT_SECRET, version: "2" },
      { secret: JOSE_CURRENT_SECRET, version: -1 },
      {
        secret: JOSE_CURRENT_SECRET,
        version: 2,
        previous: [{ version: 2, secret: JOSE_PREVIOUS_SECRET }],
      },
      {
        secret: JOSE_CURRENT_SECRET,
        version: 2,
        previous: [{ version: 1, secret: "" }],
      },
      {
        secret: JOSE_CURRENT_SECRET,
        version: 2,
        legacySecret: "",
      },
      {
        secret: JOSE_CURRENT_SECRET,
        legacySecret: JOSE_LEGACY_SECRET,
      },
    ];
    for (const keys of invalidKeys) {
      expect(() => referenceProfile(withKeys(keys))).toThrow();
    }
  });

  it(
    "rejects invalid BETTER_AUTH_SECRETS key rings at host startup without leaking secrets",
    async () => {
      const hosts = await ensureBloodHosts();
      const toml = renderBloodHostConfig(joseCoreProfile);
      await mkdir("/tmp/opencode", { recursive: true });
      const directory = await mkdtemp("/tmp/opencode/jose-core-startup-");
      const configPath = join(directory, "config.toml");
      const dbUrl =
        "postgresql://postgres:synthetic-jose-password@127.0.0.1:1/unused";
      const cases = [
        `${JOSE_CURRENT_VERSION}:${JOSE_CURRENT_SECRET},${JOSE_PREVIOUS_VERSION}:${JOSE_PREVIOUS_SECRET},${JOSE_PREVIOUS_VERSION}:${JOSE_WRONG_SECRET}`,
        `${JOSE_CURRENT_VERSION}:,${JOSE_PREVIOUS_VERSION}:${JOSE_PREVIOUS_SECRET}`,
        `abc:${JOSE_CURRENT_SECRET}`,
        `${JOSE_CURRENT_VERSION}:${JOSE_CURRENT_SECRET},`,
      ];
      try {
        await writeFile(configPath, toml, { encoding: "utf8", mode: 0o600 });
        for (const secrets of cases) {
          for (const binary of [hosts.server, hosts.probe]) {
            const env: NodeJS.ProcessEnv = {
              ...process.env,
              BETTER_AUTH_URL: joseCoreProfile.origin,
              BETTER_AUTH_SECRETS: secrets,
              DATABASE_URL: dbUrl,
            };
            delete env.BETTER_AUTH_SECRET;
            const result = await new Promise<{
              exitCode: number | null;
              stderr: string;
              ready: boolean;
            }>((resolve, reject) => {
              const child = spawn(binary, ["serve", configPath], {
                cwd: process.cwd(),
                env,
                stdio: ["ignore", "pipe", "pipe"],
              });
              let stderr = "";
              let stdout = "";
              let ready = false;
              child.stderr.on("data", (chunk: Buffer) => {
                stderr = `${stderr}${chunk.toString("utf8")}`.slice(-8192);
              });
              child.stdout.on("data", (chunk: Buffer) => {
                stdout += chunk.toString("utf8");
                for (const line of stdout.split("\n")) {
                  const trimmed = line.trim();
                  if (!trimmed) continue;
                  try {
                    const parsed = JSON.parse(trimmed) as { kind?: string };
                    if (parsed.kind === "ready") ready = true;
                  } catch {
                    // Ignore non-JSON output while waiting for exit.
                  }
                }
              });
              const timer = setTimeout(() => {
                child.kill("SIGKILL");
                reject(new Error("Timed out waiting for invalid key startup"));
              }, 10_000);
              child.once("error", (error) => {
                clearTimeout(timer);
                reject(error);
              });
              child.once("exit", (code) => {
                clearTimeout(timer);
                resolve({ exitCode: code, stderr, ready });
              });
            });
            expect(result.exitCode).not.toBe(0);
            expect(result.exitCode).not.toBeNull();
            expect(result.ready).toBe(false);
            expect(result.stderr).toContain("invalid_config");
            for (const secret of BASE_FORBIDDEN) {
              expect(result.stderr).not.toContain(secret);
            }
            expect(result.stderr).not.toContain(
              "synthetic-jose-password",
            );
          }
        }
      } finally {
        await rm(directory, { recursive: true, force: true });
      }
    },
    { timeout: 180_000 },
  );

  it(
    "rotates to version 3 while retaining versions 2 and 1 and the legacy fallback",
    async () => {
      await runPair(joseRotatedProfile, exerciseRotated);
    },
  );

  it(
    "rejects retired previous/legacy keys and unknown kids in a current-only ring",
    async () => {
      await runPair(joseRetiredProfile, exerciseRetired);
    },
  );

  it(
    "uses one plain secret for JWE encode/decode and absent-kid fallback",
    async () => {
      await runPair(josePlainProfile, exercisePlain);
    },
  );
});
