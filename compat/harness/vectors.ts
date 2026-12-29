import { createCipheriv, createHash, createHmac, hkdfSync, scryptSync } from "node:crypto";
import { readFile, realpath } from "node:fs/promises";
import { createRequire } from "node:module";
import { dirname, join, resolve, sep } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { isDeepStrictEqual } from "node:util";
import { pin, validatePin, type Pin } from "./reference.js";
import { samlVectors, verifySamlReference } from "./saml-vectors.js";

const COMPAT_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

const PINNED_COMMIT = "4428f08025f4183537a6c29fc924d994a9f974a1";
const PINNED_VERSION = "1.7.31";
const PINNED_PASSWORD_VERSION = "0.5.3";
const PINNED_BETTER_CALL_VERSION = "1.4.6";
const PINNED_JOSE_VERSION = "6.2.3";
const PINNED_NOBLE_HASHES_VERSION = "2.2.0";
const PINNED_NOBLE_CIPHERS_VERSION = "2.2.0";

const SOURCE_PREFIX = `../better-auth@${PINNED_COMMIT}`;

const SYNTHETIC_SECRET = "synthetic-better-auth-secret-0123456789abcdef";
const SYNTHETIC_ROTATION_A = "synthetic-rotation-secret-a-0123456789";
const SYNTHETIC_ROTATION_B = "synthetic-rotation-secret-b-0123456789";
const SYNTHETIC_LEGACY_SECRET = "synthetic-legacy-secret-0123456789abcdef";
const SYNTHETIC_COOKIE_SECRET = "synthetic-signed-cookie-secret-0123456789abcdef";
const SYNTHETIC_COOKIE_VALUE = "synthetic-session-token-0";
const SYNTHETIC_PASSWORD = "Ａbc12345";
const SYNTHETIC_ASCII_PASSWORD = "Abc12345";
const SYNTHETIC_SALT_HEX = "00112233445566778899aabbccddeeff";
const SYNTHETIC_SCRYPT = { N: 16384, r: 16, p: 1, dkLen: 64 } as const;

const FIXED_NOW_SECONDS = 1767225600;
const FIXED_EXP_SECONDS = 4102444800;
const FIXED_EXP_MS = FIXED_EXP_SECONDS * 1000;
const FIXED_SESSION_EXPIRY = "2099-01-01T00:00:00.000Z";
const FIXED_CREATED_AT = "2026-01-01T00:00:00.000Z";

const SYNTHETIC_SESSION_DATA = {
  session: {
    id: "synthetic-session-id-0001",
    token: "synthetic-session-token-0001",
    userId: "synthetic-user-id-0001",
    expiresAt: FIXED_SESSION_EXPIRY,
    createdAt: FIXED_CREATED_AT,
    updatedAt: FIXED_CREATED_AT,
  },
  user: {
    id: "synthetic-user-id-0001",
    name: "Synthetic Fixture",
    email: "fixture@example.test",
    emailVerified: true,
    createdAt: FIXED_CREATED_AT,
    updatedAt: FIXED_CREATED_AT,
  },
  updatedAt: 1767225600000,
  version: "1",
} as const;

const JWE_INFO = Buffer.from([
  66, 101, 116, 116, 101, 114, 65, 117, 116, 104, 46, 106, 115, 32, 71, 101,
  110, 101, 114, 97, 116, 101, 100, 32, 69, 110, 99, 114, 121, 112, 116, 105,
  111, 110, 32, 75, 101, 121,
]);

export type VectorFamily =
  | "password"
  | "compact"
  | "jwt"
  | "jwe"
  | "signed-cookie"
  | "versioned-encryption"
  | "oauth-purpose"
  | "saml";

export type Vector = {
  name: string;
  family: VectorFamily;
  bytes: string;
  parameters: Record<string, unknown>;
  source: string;
  expected: Record<string, unknown>;
};

type PackageInfo = {
  name: string;
  version: string;
  manifestPath: string;
};

type PinnedPassword = {
  hashPassword(password: string): Promise<string>;
  verifyPassword(hash: string, password: string): Promise<boolean>;
};

type SecretConfigLike = {
  keys: Map<number, string>;
  currentVersion: number;
  legacySecret?: string;
};

type PinnedCrypto = {
  makeSignature(value: string, secret: string): Promise<string>;
  symmetricEncrypt(options: { key: unknown; data: string }): Promise<string>;
  symmetricDecrypt(options: { key: unknown; data: string }): Promise<string>;
  parseEnvelope(data: string): { version: number; ciphertext: string } | null;
  formatEnvelope(version: number, ciphertext: string): string;
  signJWT(
    payload: Record<string, unknown>,
    secret: string,
    expiresIn?: number,
  ): Promise<string>;
  verifyJWT(
    token: string,
    secret: string,
  ): Promise<Record<string, unknown> | null>;
  symmetricEncodeJWT(
    payload: Record<string, unknown>,
    secret: unknown,
    salt: string,
    expiresIn?: number,
  ): Promise<string>;
  symmetricDecodeJWT(
    token: string,
    secret: unknown,
    salt: string,
  ): Promise<Record<string, unknown> | null>;
};

type PinnedCookies = {
  decodeCookieCache(
    ctx: unknown,
    value: string,
  ): Promise<{ session: Record<string, unknown>; expiresAt: number } | null>;
};

type PinnedBetterCall = {
  serializeSignedCookie(
    key: string,
    value: string,
    secret: string,
    options?: Record<string, unknown>,
  ): Promise<string>;
  parseCookies(header: string): Map<string, string>;
};

type PinnedPurpose = {
  derivePurposeKey(secret: unknown, purpose: string): unknown;
};

type PinnedJose = {
  calculateJwkThumbprint(
    jwk: Record<string, unknown>,
    hash?: string,
  ): Promise<string>;
  base64url: { encode(bytes: Uint8Array): string };
  decodeProtectedHeader(token: string): Record<string, unknown>;
  jwtDecrypt(
    token: string,
    key: Uint8Array,
    options?: Record<string, unknown>,
  ): Promise<{ payload: Record<string, unknown> }>;
};

export type PinnedReference = {
  pin: Pin;
  cloneRoot: string;
  versions: {
    "better-auth": string;
    "@better-auth/utils": string;
    "better-call": string;
    jose: string;
    "@noble/hashes": string;
    "@noble/ciphers": string;
  };
  paths: {
    password: string;
    betterAuthCrypto: string;
    betterAuthCookies: string;
    betterCall: string;
    purpose: string;
    jose: string;
    nobleHashes: string;
    nobleCiphers: string;
  };
  password: PinnedPassword;
  crypto: PinnedCrypto;
  cookies: PinnedCookies;
  betterCall: PinnedBetterCall;
  purpose: PinnedPurpose;
  jose: PinnedJose;
};

function requireString(
  record: Record<string, unknown>,
  key: string,
): string {
  const value = record[key];
  if (typeof value !== "string") {
    throw new Error(`missing string field ${key}`);
  }
  return value;
}

function requireNumber(
  record: Record<string, unknown>,
  key: string,
): number {
  const value = record[key];
  if (typeof value !== "number" || !Number.isFinite(value)) {
    throw new Error(`missing numeric field ${key}`);
  }
  return value;
}

function sha256Hex(value: string | Buffer): string {
  return createHash("sha256").update(value).digest("hex");
}

function base64url(value: string | Buffer): string {
  return Buffer.from(value).toString("base64url");
}

function deriveScryptKeyHex(
  password: string,
  salt: string | Buffer,
  params: { N: number; r: number; p: number; dkLen: number } = SYNTHETIC_SCRYPT,
): string {
  return scryptSync(password.normalize("NFKC"), salt, params.dkLen, {
    N: params.N,
    r: params.r,
    p: params.p,
    maxmem: 128 * params.N * params.r * 2,
  }).toString("hex");
}

function rotl32(value: number, bits: number): number {
  return ((value << bits) | (value >>> (32 - bits))) >>> 0;
}

function quarterRound(
  state: number[],
  a: number,
  b: number,
  c: number,
  d: number,
): void {
  state[a] = (state[a]! + state[b]!) >>> 0;
  state[d] = rotl32((state[d]! ^ state[a]!) >>> 0, 16);
  state[c] = (state[c]! + state[d]!) >>> 0;
  state[b] = rotl32((state[b]! ^ state[c]!) >>> 0, 12);
  state[a] = (state[a]! + state[b]!) >>> 0;
  state[d] = rotl32((state[d]! ^ state[a]!) >>> 0, 8);
  state[c] = (state[c]! + state[d]!) >>> 0;
  state[b] = rotl32((state[b]! ^ state[c]!) >>> 0, 7);
}

function hchacha20(key: Buffer, nonce16: Buffer): Buffer {
  const state = [
    0x61707865, 0x3320646e, 0x79622d32, 0x6b206574,
    key.readUInt32LE(0),
    key.readUInt32LE(4),
    key.readUInt32LE(8),
    key.readUInt32LE(12),
    key.readUInt32LE(16),
    key.readUInt32LE(20),
    key.readUInt32LE(24),
    key.readUInt32LE(28),
    nonce16.readUInt32LE(0),
    nonce16.readUInt32LE(4),
    nonce16.readUInt32LE(8),
    nonce16.readUInt32LE(12),
  ];
  for (let round = 0; round < 10; round += 1) {
    quarterRound(state, 0, 4, 8, 12);
    quarterRound(state, 1, 5, 9, 13);
    quarterRound(state, 2, 6, 10, 14);
    quarterRound(state, 3, 7, 11, 15);
    quarterRound(state, 0, 5, 10, 15);
    quarterRound(state, 1, 6, 11, 12);
    quarterRound(state, 2, 7, 8, 13);
    quarterRound(state, 3, 4, 9, 14);
  }
  const output = Buffer.alloc(32);
  const indexes = [0, 1, 2, 3, 12, 13, 14, 15];
  for (let index = 0; index < indexes.length; index += 1) {
    output.writeUInt32LE(state[indexes[index]!]! >>> 0, index * 4);
  }
  return output;
}

function chacha20Block(key: Buffer, counter: number, nonce12: Buffer): Buffer {
  const initial = [
    0x61707865,
    0x3320646e,
    0x79622d32,
    0x6b206574,
    key.readUInt32LE(0),
    key.readUInt32LE(4),
    key.readUInt32LE(8),
    key.readUInt32LE(12),
    key.readUInt32LE(16),
    key.readUInt32LE(20),
    key.readUInt32LE(24),
    key.readUInt32LE(28),
    counter >>> 0,
    nonce12.readUInt32LE(0),
    nonce12.readUInt32LE(4),
    nonce12.readUInt32LE(8),
  ];
  const state = [...initial];
  for (let round = 0; round < 10; round += 1) {
    quarterRound(state, 0, 4, 8, 12);
    quarterRound(state, 1, 5, 9, 13);
    quarterRound(state, 2, 6, 10, 14);
    quarterRound(state, 3, 7, 11, 15);
    quarterRound(state, 0, 5, 10, 15);
    quarterRound(state, 1, 6, 11, 12);
    quarterRound(state, 2, 7, 8, 13);
    quarterRound(state, 3, 4, 9, 14);
  }
  const output = Buffer.alloc(64);
  for (let index = 0; index < 16; index += 1) {
    output.writeUInt32LE(((state[index]! + initial[index]!) >>> 0), index * 4);
  }
  return output;
}

function leBytesToBigInt(bytes: Buffer): bigint {
  let value = 0n;
  for (let index = bytes.length - 1; index >= 0; index -= 1) {
    value = (value << 8n) | BigInt(bytes[index]!);
  }
  return value;
}

function poly1305Tag(oneTimeKey: Buffer, message: Buffer): Buffer {
  const rBytes = Buffer.from(oneTimeKey.subarray(0, 16));
  rBytes[3]! &= 15;
  rBytes[7]! &= 15;
  rBytes[11]! &= 15;
  rBytes[15]! &= 15;
  rBytes[4]! &= 252;
  rBytes[8]! &= 252;
  rBytes[12]! &= 252;
  const r = leBytesToBigInt(rBytes);
  const s = leBytesToBigInt(oneTimeKey.subarray(16, 32));
  const prime = (1n << 130n) - 5n;
  let acc = 0n;
  for (let offset = 0; offset < message.length; offset += 16) {
    const chunk = message.subarray(offset, Math.min(offset + 16, message.length));
    const n = leBytesToBigInt(chunk) + (1n << BigInt(8 * chunk.length));
    acc = ((acc + n) * r) % prime;
  }
  acc = (acc + s) & ((1n << 128n) - 1n);
  const tag = Buffer.alloc(16);
  for (let index = 0; index < 16; index += 1) {
    tag[index] = Number((acc >> BigInt(8 * index)) & 0xffn);
  }
  return tag;
}

function chacha20Poly1305Seal(
  key: Buffer,
  nonce12: Buffer,
  plaintext: Buffer,
): { ciphertext: Buffer; tag: Buffer } {
  const polyKey = chacha20Block(key, 0, nonce12).subarray(0, 32);
  const ciphertext = Buffer.alloc(plaintext.length);
  for (let offset = 0, counter = 1; offset < plaintext.length; offset += 64, counter += 1) {
    const stream = chacha20Block(key, counter, nonce12);
    const end = Math.min(offset + 64, plaintext.length);
    for (let index = offset; index < end; index += 1) {
      ciphertext[index] = plaintext[index]! ^ stream[index - offset]!;
    }
  }
  const padLen = (16 - (ciphertext.length % 16)) % 16;
  const lengths = Buffer.alloc(16);
  lengths.writeBigUInt64LE(0n, 0);
  lengths.writeBigUInt64LE(BigInt(ciphertext.length), 8);
  const macData = Buffer.concat([ciphertext, Buffer.alloc(padLen), lengths]);
  return { ciphertext, tag: poly1305Tag(polyKey, macData) };
}

function xchacha20Poly1305Seal(
  secret: string,
  plaintext: string,
  nonce: Buffer,
): string {
  if (nonce.length !== 24) {
    throw new Error("XChaCha20-Poly1305 requires a 24-byte nonce");
  }
  const key = createHash("sha256").update(secret, "utf8").digest();
  const subkey = hchacha20(key, nonce.subarray(0, 16));
  const nonce12 = Buffer.concat([Buffer.alloc(4), nonce.subarray(16, 24)]);
  const { ciphertext, tag } = chacha20Poly1305Seal(
    subkey,
    nonce12,
    Buffer.from(plaintext, "utf8"),
  );
  return Buffer.concat([nonce, ciphertext, tag]).toString("hex");
}

function deriveEncryptionSecret(
  secret: string,
  salt: string,
): Buffer {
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

function derivePurposeKeyHex(secret: string, purpose: string): string {
  return Buffer.from(
    hkdfSync(
      "sha256",
      Buffer.from(secret, "utf8"),
      Buffer.from("better-auth:oauth-encryption:v1", "utf8"),
      Buffer.from(`better-auth:${purpose}:v1`, "utf8"),
      32,
    ),
  ).toString("hex");
}

function jwkThumbprint(encryptionSecret: Buffer): string {
  const canonical = JSON.stringify({
    k: encryptionSecret.toString("base64url"),
    kty: "oct",
  });
  return createHash("sha256").update(canonical).digest("base64url");
}

function encodeJwe(
  secret: string,
  salt: string,
  payload: Record<string, unknown>,
  iv: Buffer,
): {
  token: string;
  headerJson: string;
  payloadJson: string;
  kid: string;
  encryptionSecretHex: string;
} {
  const encryptionSecret = deriveEncryptionSecret(secret, salt);
  const kid = jwkThumbprint(encryptionSecret);
  const headerJson = JSON.stringify({ alg: "dir", enc: "A256CBC-HS512", kid });
  const header = Buffer.from(headerJson, "utf8").toString("base64url");
  const payloadJson = JSON.stringify(payload);
  const macKey = encryptionSecret.subarray(0, 32);
  const encKey = encryptionSecret.subarray(32, 64);
  const cipher = createCipheriv("aes-256-cbc", encKey, iv);
  const ciphertext = Buffer.concat([
    cipher.update(Buffer.from(payloadJson, "utf8")),
    cipher.final(),
  ]);
  const aad = Buffer.from(header, "ascii");
  const al = Buffer.alloc(8);
  al.writeBigUInt64BE(BigInt(aad.length) * 8n);
  const tag = createHmac("sha512", macKey)
    .update(Buffer.concat([aad, iv, ciphertext, al]))
    .digest()
    .subarray(0, 32);
  return {
    token: [
      header,
      "",
      iv.toString("base64url"),
      ciphertext.toString("base64url"),
      tag.toString("base64url"),
    ].join("."),
    headerJson,
    payloadJson,
    kid,
    encryptionSecretHex: encryptionSecret.toString("hex"),
  };
}

async function packageInfoFor(
  entry: string,
  expectedName: string,
): Promise<PackageInfo> {
  let directory = dirname(entry);
  for (;;) {
    const manifestPath = join(directory, "package.json");
    try {
      const manifest = JSON.parse(await readFile(manifestPath, "utf8")) as {
        name?: unknown;
        version?: unknown;
      };
      if (manifest.name === expectedName) {
        if (typeof manifest.version !== "string") {
          throw new Error(`package ${expectedName} has an invalid version`);
        }
        return {
          name: expectedName,
          version: manifest.version,
          manifestPath,
        };
      }
    } catch (error) {
      if (
        !(
          typeof error === "object" &&
          error !== null &&
          "code" in error &&
          error.code === "ENOENT"
        )
      ) {
        throw error;
      }
    }
    const parent = dirname(directory);
    if (parent === directory) {
      throw new Error(`Could not find ${expectedName} package.json for ${entry}`);
    }
    directory = parent;
  }
}

function packageVersionFor(
  info: PackageInfo,
  expectedName: string,
  expectedVersion: string,
): string {
  if (info.name !== expectedName) {
    throw new Error(`Expected package ${expectedName}, got ${info.name}`);
  }
  if (info.version !== expectedVersion) {
    throw new Error(
      `Pinned ${expectedName} version drift: expected ${expectedVersion}, got ${info.version}`,
    );
  }
  return info.version;
}

let referencePromise: Promise<PinnedReference> | undefined;

export function pinnedReference(): Promise<PinnedReference> {
  if (!referencePromise) {
    referencePromise = loadPinnedReference();
  }
  return referencePromise;
}

async function loadPinnedReference(): Promise<PinnedReference> {
  const pinned = await pin("../../better-auth");
  validatePin(pinned);

  const cloneRoot = await realpath(resolve(COMPAT_ROOT, "../../better-auth"));
  const realCompatRoot = await realpath(COMPAT_ROOT);
  const betterAuthPackageRoot = await realpath(
    join(cloneRoot, "packages/better-auth"),
  );
  const betterAuthManifest = JSON.parse(
    await readFile(join(betterAuthPackageRoot, "package.json"), "utf8"),
  ) as { name?: unknown; version?: unknown };
  if (
    betterAuthManifest.name !== "better-auth" ||
    betterAuthManifest.version !== PINNED_VERSION
  ) {
    throw new Error("Pinned better-auth package manifest version mismatch");
  }

  const cloneRequire = createRequire(
    join(betterAuthPackageRoot, "package.json"),
  );

  async function resolveChecked(
    specifier: string,
    expectedName: string,
    expectedVersion: string,
  ): Promise<{ entry: string; info: PackageInfo }> {
    const rawEntry = cloneRequire.resolve(specifier);
    const entry = await realpath(rawEntry);
    if (!entry.startsWith(`${cloneRoot}${sep}`)) {
      throw new Error(
        `Resolved ${specifier} outside pinned clone: ${rawEntry}`,
      );
    }
    if (entry.startsWith(`${realCompatRoot}${sep}`)) {
      throw new Error(
        `Resolved ${specifier} from compat install instead of pinned clone: ${rawEntry}`,
      );
    }
    const info = await packageInfoFor(entry, expectedName);
    packageVersionFor(info, expectedName, expectedVersion);
    return { entry, info };
  }

  const passwordResolved = await resolveChecked(
    "@better-auth/utils/password",
    "@better-auth/utils",
    PINNED_PASSWORD_VERSION,
  );
  const betterAuthCryptoResolved = await resolveChecked(
    "better-auth/crypto",
    "better-auth",
    PINNED_VERSION,
  );
  const betterAuthCookiesResolved = await resolveChecked(
    "better-auth/cookies",
    "better-auth",
    PINNED_VERSION,
  );
  const betterCallResolved = await resolveChecked(
    "better-call",
    "better-call",
    PINNED_BETTER_CALL_VERSION,
  );
  const joseResolved = await resolveChecked("jose", "jose", PINNED_JOSE_VERSION);
  const nobleHashesResolved = await resolveChecked(
    "@noble/hashes/hkdf.js",
    "@noble/hashes",
    PINNED_NOBLE_HASHES_VERSION,
  );
  const nobleCiphersResolved = await resolveChecked(
    "@noble/ciphers/chacha.js",
    "@noble/ciphers",
    PINNED_NOBLE_CIPHERS_VERSION,
  );

  const purposePath = await realpath(
    join(dirname(betterAuthCryptoResolved.entry), "purpose.mjs"),
  );
  if (!purposePath.startsWith(`${betterAuthPackageRoot}${sep}`)) {
    throw new Error(
      `Resolved purpose module outside pinned better-auth package: ${purposePath}`,
    );
  }

  const passwordModule = (await import(
    pathToFileURL(passwordResolved.entry).href
  )) as PinnedPassword;
  const cryptoModule = (await import(
    pathToFileURL(betterAuthCryptoResolved.entry).href
  )) as PinnedCrypto;
  const cookiesModule = (await import(
    pathToFileURL(betterAuthCookiesResolved.entry).href
  )) as PinnedCookies;
  const betterCallModule = (await import(
    pathToFileURL(betterCallResolved.entry).href
  )) as PinnedBetterCall;
  const joseModule = (await import(
    pathToFileURL(joseResolved.entry).href
  )) as PinnedJose;
  const purposeModule = (await import(
    pathToFileURL(purposePath).href
  )) as PinnedPurpose;

  return {
    pin: pinned,
    cloneRoot,
    versions: {
      "better-auth": packageVersionFor(
        await packageInfoFor(
          betterAuthCryptoResolved.entry,
          "better-auth",
        ),
        "better-auth",
        PINNED_VERSION,
      ),
      "@better-auth/utils": packageVersionFor(
        passwordResolved.info,
        "@better-auth/utils",
        PINNED_PASSWORD_VERSION,
      ),
      "better-call": packageVersionFor(
        betterCallResolved.info,
        "better-call",
        PINNED_BETTER_CALL_VERSION,
      ),
      jose: packageVersionFor(
        joseResolved.info,
        "jose",
        PINNED_JOSE_VERSION,
      ),
      "@noble/hashes": packageVersionFor(
        nobleHashesResolved.info,
        "@noble/hashes",
        PINNED_NOBLE_HASHES_VERSION,
      ),
      "@noble/ciphers": packageVersionFor(
        nobleCiphersResolved.info,
        "@noble/ciphers",
        PINNED_NOBLE_CIPHERS_VERSION,
      ),
    },
    paths: {
      password: passwordResolved.entry,
      betterAuthCrypto: betterAuthCryptoResolved.entry,
      betterAuthCookies: betterAuthCookiesResolved.entry,
      betterCall: betterCallResolved.entry,
      purpose: purposePath,
      jose: joseResolved.entry,
      nobleHashes: nobleHashesResolved.entry,
      nobleCiphers: nobleCiphersResolved.entry,
    },
    password: passwordModule,
    crypto: cryptoModule,
    cookies: cookiesModule,
    betterCall: betterCallModule,
    purpose: purposeModule,
    jose: joseModule,
  };
}

export async function vectors(): Promise<Vector[]> {
  const saltHex = SYNTHETIC_SALT_HEX;
  const textKeyHex = deriveScryptKeyHex(SYNTHETIC_PASSWORD, saltHex);
  const asciiKeyHex = deriveScryptKeyHex(SYNTHETIC_ASCII_PASSWORD, saltHex);
  const binaryKeyHex = deriveScryptKeyHex(
    SYNTHETIC_PASSWORD,
    Buffer.from(saltHex, "hex"),
  );
  const textSaltHash = `${saltHex}:${textKeyHex}`;
  const binarySaltHash = `${saltHex}:${binaryKeyHex}`;
  const asciiHash = `${saltHex}:${asciiKeyHex}`;

  const compactExpiresAt = FIXED_EXP_MS;
  const compactSignedPayload = JSON.stringify({
    ...SYNTHETIC_SESSION_DATA,
    expiresAt: compactExpiresAt,
  });
  const compactSignature = createHmac("sha256", SYNTHETIC_SECRET)
    .update(compactSignedPayload)
    .digest("base64url");
  const compactWireJson = JSON.stringify({
    session: SYNTHETIC_SESSION_DATA,
    expiresAt: compactExpiresAt,
    signature: compactSignature,
  });
  const compactWire = base64url(compactWireJson);

  const jwtHeaderJson = JSON.stringify({ alg: "HS256" });
  const jwtPayload = {
    ...SYNTHETIC_SESSION_DATA,
    iat: FIXED_NOW_SECONDS,
    exp: FIXED_EXP_SECONDS,
  };
  const jwtPayloadJson = JSON.stringify(jwtPayload);
  const jwtHeader = base64url(jwtHeaderJson);
  const jwtPayloadEncoded = base64url(jwtPayloadJson);
  const jwtSigningInput = `${jwtHeader}.${jwtPayloadEncoded}`;
  const jwtSignature = createHmac("sha256", SYNTHETIC_SECRET)
    .update(jwtSigningInput)
    .digest("base64url");
  const jwtToken = `${jwtSigningInput}.${jwtSignature}`;

  const jwePayload = {
    ...SYNTHETIC_SESSION_DATA,
    iat: FIXED_NOW_SECONDS,
    exp: FIXED_EXP_SECONDS,
    jti: "synthetic-jti-0001",
  };
  const jweIv = Buffer.from("000102030405060708090a0b0c0d0e0f", "hex");
  const jwe = encodeJwe(
    SYNTHETIC_SECRET,
    "better-auth-session",
    jwePayload,
    jweIv,
  );

  const cookieSignature = createHmac("sha256", SYNTHETIC_COOKIE_SECRET)
    .update(SYNTHETIC_COOKIE_VALUE)
    .digest("base64");
  const cookieDecoded = `${SYNTHETIC_COOKIE_VALUE}.${cookieSignature}`;
  const cookieWire = encodeURIComponent(cookieDecoded);
  const cookieName = "better-auth.session_token";
  const cookieAttributes = {
    path: "/",
    httpOnly: true,
    sameSite: "lax",
    maxAge: 604800,
  };
  const setCookieHeader = `${cookieName}=${cookieWire}; Max-Age=604800; Path=/; HttpOnly; SameSite=Lax`;

  const versionedNonce = Buffer.from(
    "101112131415161718191a1b1c1d1e1f2021222324252627",
    "hex",
  );
  const versionedPlaintext = "synthetic protected payload";
  const v2Sealed = xchacha20Poly1305Seal(
    SYNTHETIC_ROTATION_B,
    versionedPlaintext,
    versionedNonce,
  );
  const v1Sealed = xchacha20Poly1305Seal(
    SYNTHETIC_ROTATION_A,
    versionedPlaintext,
    versionedNonce,
  );
  const legacySealed = xchacha20Poly1305Seal(
    SYNTHETIC_LEGACY_SECRET,
    versionedPlaintext,
    versionedNonce,
  );

  const purposeNonce = Buffer.from(
    "303132333435363738393a3b3c3d3e3f4041424344454647",
    "hex",
  );
  const statePurpose = "oauth-state-cookie";
  const statePurposeKey = derivePurposeKeyHex(
    SYNTHETIC_ROTATION_B,
    statePurpose,
  );
  const statePurposeAeadKey = sha256Hex(statePurposeKey);
  const statePlaintext = JSON.stringify({
    callbackURL: "https://app.example.test/after",
    codeVerifier: "synthetic-code-verifier-0001",
    expiresAt: 1767229200000,
    oauthState: "synthetic-oauth-state-0001",
  });
  const statePurposeSealed = xchacha20Poly1305Seal(
    statePurposeKey,
    statePlaintext,
    purposeNonce,
  );

  const linkPurpose = "oauth-link-session-token";
  const linkPurposeKey = derivePurposeKeyHex(
    SYNTHETIC_ROTATION_B,
    linkPurpose,
  );
  const linkPurposeAeadKey = sha256Hex(linkPurposeKey);
  const linkPlaintext = "synthetic-link-session-token-0001";
  const linkPurposeSealed = xchacha20Poly1305Seal(
    linkPurposeKey,
    linkPlaintext,
    purposeNonce,
  );

  return [
    {
      name: "password.text-salt-nfkc",
      family: "password",
      bytes: textSaltHash,
      parameters: {
        password: SYNTHETIC_PASSWORD,
        normalizedPassword: SYNTHETIC_ASCII_PASSWORD,
        saltHex,
        saltEncoding: "text",
        kdf: "scrypt",
        normalization: "NFKC",
        scrypt: { ...SYNTHETIC_SCRYPT },
      },
      source: `${SOURCE_PREFIX}/packages/better-auth/package.json -> @better-auth/utils@${PINNED_PASSWORD_VERSION} dist/password.node.cjs#generateKey/verifyPassword`,
      expected: {
        keyHex: textKeyHex,
        storedHash: textSaltHash,
        asciiHash,
        verifyFullwidth: true,
        verifyAscii: true,
        verifyWrongPassword: false,
      },
    },
    {
      name: "password.binary-salt-control",
      family: "password",
      bytes: binarySaltHash,
      parameters: {
        password: SYNTHETIC_PASSWORD,
        normalizedPassword: SYNTHETIC_ASCII_PASSWORD,
        saltHex,
        saltEncoding: "binary",
        kdf: "scrypt",
        normalization: "NFKC",
        scrypt: { ...SYNTHETIC_SCRYPT },
      },
      source: `${SOURCE_PREFIX}/packages/better-auth/package.json -> @better-auth/utils@${PINNED_PASSWORD_VERSION} dist/password.node.cjs#generateKey/verifyPassword (salt-encoding control)`,
      expected: {
        keyHex: binaryKeyHex,
        storedHash: binarySaltHash,
        verifyFullwidth: false,
        verifyAscii: false,
        verifyWrongPassword: false,
        differsFromTextSalt: true,
      },
    },
    {
      name: "session-cache.compact",
      family: "compact",
      bytes: compactWire,
      parameters: {
        secret: SYNTHETIC_SECRET,
        strategy: "compact",
        encoding: "base64url-nopad",
        signatureInput: "json(sessionData + expiresAt)",
      },
      source: `${SOURCE_PREFIX}/packages/better-auth/src/cookies/index.ts#setCookieCache (compact strategy)`,
      expected: {
        payloadJson: JSON.stringify(SYNTHETIC_SESSION_DATA),
        expiresAt: compactExpiresAt,
        signature: compactSignature,
        wireJson: compactWireJson,
      },
    },
    {
      name: "session-cache.jwt",
      family: "jwt",
      bytes: jwtToken,
      parameters: {
        secret: SYNTHETIC_SECRET,
        strategy: "jwt",
        alg: "HS256",
        claims: { iat: FIXED_NOW_SECONDS, exp: FIXED_EXP_SECONDS },
      },
      source: `${SOURCE_PREFIX}/packages/better-auth/src/crypto/jwt.ts#signJWT (jwt cookie cache strategy)`,
      expected: {
        headerJson: jwtHeaderJson,
        payloadJson: jwtPayloadJson,
        signature: jwtSignature,
        expiresAt: FIXED_EXP_MS,
      },
    },
    {
      name: "session-cache.jwe",
      family: "jwe",
      bytes: jwe.token,
      parameters: {
        secret: SYNTHETIC_SECRET,
        salt: "better-auth-session",
        alg: "dir",
        enc: "A256CBC-HS512",
        ivHex: jweIv.toString("hex"),
        info: "BetterAuth.js Generated Encryption Key",
        claims: {
          iat: FIXED_NOW_SECONDS,
          exp: FIXED_EXP_SECONDS,
          jti: "synthetic-jti-0001",
        },
      },
      source: `${SOURCE_PREFIX}/packages/better-auth/src/crypto/jwt.ts#symmetricEncodeJWT (jwe cookie cache strategy)`,
      expected: {
        headerJson: jwe.headerJson,
        payloadJson: jwe.payloadJson,
        kid: jwe.kid,
        encryptionSecretHex: jwe.encryptionSecretHex,
        expiresAt: FIXED_EXP_MS,
        jti: "synthetic-jti-0001",
      },
    },
    {
      name: "signed-cookie.plus-signature",
      family: "signed-cookie",
      bytes: cookieWire,
      parameters: {
        secret: SYNTHETIC_COOKIE_SECRET,
        cookieName,
        attributes: { ...cookieAttributes },
        encoding: "uri-component-once",
        signatureEncoding: "base64-standard-padded",
      },
      source: `better-call@${PINNED_BETTER_CALL_VERSION} resolved from ${SOURCE_PREFIX}/packages/better-auth/package.json dist/crypto.mjs#signCookieValue + dist/cookies.mjs#serializeSignedCookie`,
      expected: {
        value: SYNTHETIC_COOKIE_VALUE,
        signature: cookieSignature,
        decodedValue: cookieDecoded,
        cookieName,
        setCookieHeader,
        escapedPlus: true,
      },
    },
    {
      name: "versioned-encryption.current-v2",
      family: "versioned-encryption",
      bytes: `$ba$2$${v2Sealed}`,
      parameters: {
        secret: SYNTHETIC_ROTATION_B,
        plaintext: versionedPlaintext,
        nonceHex: versionedNonce.toString("hex"),
        version: 2,
        keys: { "1": SYNTHETIC_ROTATION_A, "2": SYNTHETIC_ROTATION_B },
        currentVersion: 2,
      },
      source: `${SOURCE_PREFIX}/packages/better-auth/src/crypto/index.ts#symmetricEncrypt/symmetricDecrypt (versioned envelope)`,
      expected: {
        keyHex: sha256Hex(SYNTHETIC_ROTATION_B),
        plaintext: versionedPlaintext,
        version: 2,
        nonceHex: versionedNonce.toString("hex"),
      },
    },
    {
      name: "versioned-encryption.rotated-v1",
      family: "versioned-encryption",
      bytes: `$ba$1$${v1Sealed}`,
      parameters: {
        secret: SYNTHETIC_ROTATION_A,
        plaintext: versionedPlaintext,
        nonceHex: versionedNonce.toString("hex"),
        version: 1,
        keys: { "1": SYNTHETIC_ROTATION_A, "2": SYNTHETIC_ROTATION_B },
        currentVersion: 2,
      },
      source: `${SOURCE_PREFIX}/packages/better-auth/src/crypto/index.ts#symmetricDecrypt (retained key version)`,
      expected: {
        keyHex: sha256Hex(SYNTHETIC_ROTATION_A),
        plaintext: versionedPlaintext,
        version: 1,
        nonceHex: versionedNonce.toString("hex"),
      },
    },
    {
      name: "versioned-encryption.legacy-bare-hex",
      family: "versioned-encryption",
      bytes: legacySealed,
      parameters: {
        secret: SYNTHETIC_LEGACY_SECRET,
        plaintext: versionedPlaintext,
        nonceHex: versionedNonce.toString("hex"),
        version: 0,
        keys: { "2": SYNTHETIC_ROTATION_B },
        currentVersion: 2,
        legacySecret: SYNTHETIC_LEGACY_SECRET,
      },
      source: `${SOURCE_PREFIX}/packages/better-auth/src/crypto/index.ts#symmetricDecrypt (legacy bare hex)`,
      expected: {
        keyHex: sha256Hex(SYNTHETIC_LEGACY_SECRET),
        plaintext: versionedPlaintext,
        version: 0,
        nonceHex: versionedNonce.toString("hex"),
      },
    },
    {
      name: "oauth-purpose.state-cookie",
      family: "oauth-purpose",
      bytes: `$ba$2$${statePurposeSealed}`,
      parameters: {
        secret: SYNTHETIC_ROTATION_B,
        purpose: statePurpose,
        salt: "better-auth:oauth-encryption:v1",
        info: `better-auth:${statePurpose}:v1`,
        plaintext: statePlaintext,
        nonceHex: purposeNonce.toString("hex"),
        version: 2,
        keys: { "1": SYNTHETIC_ROTATION_A, "2": SYNTHETIC_ROTATION_B },
        currentVersion: 2,
        legacySecret: SYNTHETIC_LEGACY_SECRET,
      },
      source: `${SOURCE_PREFIX}/packages/better-auth/src/crypto/purpose.ts#derivePurposeKey + src/crypto/index.ts#symmetricEncrypt`,
      expected: {
        keyHex: statePurposeKey,
        aeadKeyHex: statePurposeAeadKey,
        plaintext: statePlaintext,
        version: 2,
        nonceHex: purposeNonce.toString("hex"),
      },
    },
    {
      name: "oauth-purpose.link-session-token",
      family: "oauth-purpose",
      bytes: `$ba$2$${linkPurposeSealed}`,
      parameters: {
        secret: SYNTHETIC_ROTATION_B,
        purpose: linkPurpose,
        salt: "better-auth:oauth-encryption:v1",
        info: `better-auth:${linkPurpose}:v1`,
        plaintext: linkPlaintext,
        nonceHex: purposeNonce.toString("hex"),
        version: 2,
        keys: { "1": SYNTHETIC_ROTATION_A, "2": SYNTHETIC_ROTATION_B },
        currentVersion: 2,
        legacySecret: SYNTHETIC_LEGACY_SECRET,
      },
      source: `${SOURCE_PREFIX}/packages/better-auth/src/crypto/purpose.ts#derivePurposeKey + src/crypto/index.ts#symmetricEncrypt`,
      expected: {
        keyHex: linkPurposeKey,
        aeadKeyHex: linkPurposeAeadKey,
        plaintext: linkPlaintext,
        version: 2,
        nonceHex: purposeNonce.toString("hex"),
      },
    },
    ...samlVectors(),
  ];
}

function normalizeDates(value: unknown): unknown {
  if (value instanceof Date) {
    return value.toISOString();
  }
  if (Array.isArray(value)) {
    return value.map((entry) => normalizeDates(entry));
  }
  if (typeof value === "object" && value !== null) {
    const normalized: Record<string, unknown> = {};
    for (const [key, entry] of Object.entries(value)) {
      normalized[key] = normalizeDates(entry);
    }
    return normalized;
  }
  return value;
}

function secretConfigFromParameters(
  parameters: Record<string, unknown>,
): SecretConfigLike {
  const rawKeys = parameters.keys;
  if (typeof rawKeys !== "object" || rawKeys === null) {
    throw new Error("missing keys object");
  }
  const keys = new Map<number, string>();
  for (const [version, value] of Object.entries(
    rawKeys as Record<string, unknown>,
  )) {
    if (typeof value !== "string") {
      throw new Error(`invalid secret for version ${version}`);
    }
    keys.set(Number(version), value);
  }
  const config: SecretConfigLike = {
    keys,
    currentVersion: requireNumber(parameters, "currentVersion"),
  };
  if (typeof parameters.legacySecret === "string") {
    config.legacySecret = parameters.legacySecret;
  }
  return config;
}

function assertStringField(
  record: Record<string, unknown>,
  key: string,
): string {
  return requireString(record, key);
}

function assertNumberField(
  record: Record<string, unknown>,
  key: string,
): number {
  return requireNumber(record, key);
}

function assertBooleanField(
  record: Record<string, unknown>,
  key: string,
): boolean {
  const value = record[key];
  if (typeof value !== "boolean") {
    throw new Error(`missing boolean field ${key}`);
  }
  return value;
}

export async function verifyReference(vector: Vector): Promise<{
  name: string;
  family: VectorFamily;
  verified: true;
  detail: string;
}> {
  const reference = await pinnedReference();
  let detail: string;

  switch (vector.family) {
    case "password": {
      const password = requireString(vector.parameters, "password");
      const cases: Array<[string, string, boolean]> = [
        ["fullwidth", password, assertBooleanField(vector.expected, "verifyFullwidth")],
        [
          "ascii",
          SYNTHETIC_ASCII_PASSWORD,
          assertBooleanField(vector.expected, "verifyAscii"),
        ],
        [
          "wrong",
          "Abc12346",
          assertBooleanField(vector.expected, "verifyWrongPassword"),
        ],
      ];
      for (const [label, candidate, expected] of cases) {
        const actual = await reference.password.verifyPassword(
          vector.bytes,
          candidate,
        );
        if (actual !== expected) {
          throw new Error(
            `pinned password verifier mismatch for ${vector.name} (${label}): expected ${String(expected)}, got ${String(actual)}`,
          );
        }
      }
      const [salt, key] = vector.bytes.split(":");
      if (
        !salt ||
        salt.length !== 32 ||
        !key ||
        key !== assertStringField(vector.expected, "keyHex")
      ) {
        throw new Error(`password vector ${vector.name} hash/key mismatch`);
      }
      detail = `@better-auth/utils@${PINNED_PASSWORD_VERSION} verifyPassword matched`;
      break;
    }
    case "compact": {
      const secret = requireString(vector.parameters, "secret");
      const context = {
        context: {
          options: {
            session: { cookieCache: { enabled: true, strategy: "compact" } },
          },
          secretConfig: secret,
          secret,
        },
      };
      const decoded = await reference.cookies.decodeCookieCache(
        context,
        vector.bytes,
      );
      if (!decoded) {
        throw new Error(`pinned decodeCookieCache rejected ${vector.name}`);
      }
      const expectedExpiresAt = assertNumberField(vector.expected, "expiresAt");
      if (decoded.expiresAt !== expectedExpiresAt) {
        throw new Error(`compact expiresAt mismatch for ${vector.name}`);
      }
      const expectedPayload = JSON.parse(
        assertStringField(vector.expected, "payloadJson"),
      ) as unknown;
      if (!isDeepStrictEqual(normalizeDates(decoded.session), expectedPayload)) {
        throw new Error(`compact payload mismatch for ${vector.name}`);
      }
      const wire = JSON.parse(
        Buffer.from(vector.bytes, "base64url").toString("utf8"),
      ) as Record<string, unknown>;
      if (
        wire.signature !== assertStringField(vector.expected, "signature") ||
        wire.expiresAt !== expectedExpiresAt
      ) {
        throw new Error(`compact wire/expected mismatch for ${vector.name}`);
      }
      detail = "better-auth decodeCookieCache verified compact wire";
      break;
    }
    case "jwt": {
      const secret = requireString(vector.parameters, "secret");
      const decoded = await reference.crypto.verifyJWT(vector.bytes, secret);
      if (!decoded) {
        throw new Error(`pinned verifyJWT rejected ${vector.name}`);
      }
      const expectedPayload = JSON.parse(
        assertStringField(vector.expected, "payloadJson"),
      ) as unknown;
      if (!isDeepStrictEqual(decoded, expectedPayload)) {
        throw new Error(`jwt payload mismatch for ${vector.name}`);
      }
      const parts = vector.bytes.split(".");
      if (
        parts.length !== 3 ||
        parts[2] !== assertStringField(vector.expected, "signature")
      ) {
        throw new Error(`jwt signature segment mismatch for ${vector.name}`);
      }
      const cache = await reference.cookies.decodeCookieCache(
        {
          context: {
            options: {
              session: { cookieCache: { enabled: true, strategy: "jwt" } },
            },
            secretConfig: secret,
            secret,
            sessionConfig: {},
          },
        },
        vector.bytes,
      );
      if (
        !cache ||
        cache.expiresAt !== assertNumberField(vector.expected, "expiresAt")
      ) {
        throw new Error(`jwt cookie cache mismatch for ${vector.name}`);
      }
      detail = "better-auth verifyJWT and decodeCookieCache verified jwt";
      break;
    }
    case "jwe": {
      const secret = requireString(vector.parameters, "secret");
      const salt = requireString(vector.parameters, "salt");
      const decoded = await reference.crypto.symmetricDecodeJWT(
        vector.bytes,
        secret,
        salt,
      );
      if (!decoded) {
        throw new Error(`pinned symmetricDecodeJWT rejected ${vector.name}`);
      }
      const expectedPayload = JSON.parse(
        assertStringField(vector.expected, "payloadJson"),
      ) as unknown;
      if (!isDeepStrictEqual(decoded, expectedPayload)) {
        throw new Error(`jwe payload mismatch for ${vector.name}`);
      }
      const header = reference.jose.decodeProtectedHeader(vector.bytes);
      const expectedKid = assertStringField(vector.expected, "kid");
      if (header.kid !== expectedKid) {
        throw new Error(`jwe kid mismatch for ${vector.name}`);
      }
      const encryptionSecret = Buffer.from(
        assertStringField(vector.expected, "encryptionSecretHex"),
        "hex",
      );
      const thumbprint = await reference.jose.calculateJwkThumbprint(
        { kty: "oct", k: reference.jose.base64url.encode(encryptionSecret) },
        "sha256",
      );
      if (thumbprint !== expectedKid) {
        throw new Error(`jwe thumbprint mismatch for ${vector.name}`);
      }
      const cache = await reference.cookies.decodeCookieCache(
        {
          context: {
            options: {
              session: { cookieCache: { enabled: true, strategy: "jwe" } },
            },
            secretConfig: secret,
            secret,
          },
        },
        vector.bytes,
      );
      if (
        !cache ||
        cache.expiresAt !== assertNumberField(vector.expected, "expiresAt")
      ) {
        throw new Error(`jwe cookie cache mismatch for ${vector.name}`);
      }
      detail = `better-auth symmetricDecodeJWT + jose@${PINNED_JOSE_VERSION} verified jwe`;
      break;
    }
    case "signed-cookie": {
      const secret = requireString(vector.parameters, "secret");
      const cookieName = requireString(vector.parameters, "cookieName");
      const value = assertStringField(vector.expected, "value");
      const signature = assertStringField(vector.expected, "signature");
      const attributes = vector.parameters.attributes;
      if (typeof attributes !== "object" || attributes === null) {
        throw new Error(`signed cookie ${vector.name} lacks attributes`);
      }
      const header = await reference.betterCall.serializeSignedCookie(
        cookieName,
        value,
        secret,
        attributes as Record<string, unknown>,
      );
      const expectedHeader = assertStringField(
        vector.expected,
        "setCookieHeader",
      );
      if (header !== expectedHeader) {
        throw new Error(`signed cookie header mismatch for ${vector.name}`);
      }
      if (!header.startsWith(`${cookieName}=${vector.bytes}`)) {
        throw new Error(`signed cookie wire mismatch for ${vector.name}`);
      }
      const parsed = reference.betterCall.parseCookies(
        header.split(";")[0] ?? "",
      );
      if (parsed.get(cookieName) !== `${value}.${signature}`) {
        throw new Error(`signed cookie decoded value mismatch for ${vector.name}`);
      }
      const pinnedSignature = await reference.crypto.makeSignature(
        value,
        secret,
      );
      if (pinnedSignature !== signature) {
        throw new Error(`signed cookie signature mismatch for ${vector.name}`);
      }
      if (
        assertBooleanField(vector.expected, "escapedPlus") &&
        !vector.bytes.includes("%2B")
      ) {
        throw new Error(`signed cookie ${vector.name} lacks %2B escape`);
      }
      detail = `better-call@${PINNED_BETTER_CALL_VERSION} serializeSignedCookie matched`;
      break;
    }
    case "versioned-encryption": {
      const config = secretConfigFromParameters(vector.parameters);
      const plaintext = await reference.crypto.symmetricDecrypt({
        key: config,
        data: vector.bytes,
      });
      if (plaintext !== assertStringField(vector.expected, "plaintext")) {
        throw new Error(`versioned plaintext mismatch for ${vector.name}`);
      }
      const expectedVersion = assertNumberField(vector.expected, "version");
      const envelope = reference.crypto.parseEnvelope(vector.bytes);
      if (expectedVersion === 0) {
        if (envelope !== null) {
          throw new Error(`legacy vector ${vector.name} has an envelope`);
        }
      } else if (
        !envelope ||
        envelope.version !== expectedVersion ||
        vector.bytes !==
          reference.crypto.formatEnvelope(
            expectedVersion,
            envelope.ciphertext,
          )
      ) {
        throw new Error(`versioned envelope mismatch for ${vector.name}`);
      }
      const secret = requireString(vector.parameters, "secret");
      if (sha256Hex(secret) !== assertStringField(vector.expected, "keyHex")) {
        throw new Error(`versioned key mismatch for ${vector.name}`);
      }
      detail = "better-auth symmetricDecrypt verified versioned envelope";
      break;
    }
    case "oauth-purpose": {
      const config = secretConfigFromParameters(vector.parameters);
      const purpose = requireString(vector.parameters, "purpose");
      const purposeKey = reference.purpose.derivePurposeKey(config, purpose);
      if (
        typeof purposeKey !== "object" ||
        purposeKey === null ||
        !("keys" in purposeKey)
      ) {
        throw new Error(`purpose key derivation returned unexpected value`);
      }
      const keys = (purposeKey as { keys: Map<number, string> }).keys;
      const derived = keys.get(config.currentVersion);
      const expectedKey = assertStringField(vector.expected, "keyHex");
      if (derived !== expectedKey) {
        throw new Error(`purpose key mismatch for ${vector.name}`);
      }
      if (sha256Hex(expectedKey) !== assertStringField(vector.expected, "aeadKeyHex")) {
        throw new Error(`purpose AEAD key mismatch for ${vector.name}`);
      }
      const plaintext = await reference.crypto.symmetricDecrypt({
        key: purposeKey,
        data: vector.bytes,
      });
      if (plaintext !== assertStringField(vector.expected, "plaintext")) {
        throw new Error(`purpose plaintext mismatch for ${vector.name}`);
      }
      const envelope = reference.crypto.parseEnvelope(vector.bytes);
      if (
        !envelope ||
        envelope.version !== assertNumberField(vector.expected, "version")
      ) {
        throw new Error(`purpose envelope mismatch for ${vector.name}`);
      }
      detail = "better-auth derivePurposeKey + symmetricDecrypt verified purpose envelope";
      break;
    }
    case "saml": {
      detail = await verifySamlReference(vector);
      break;
    }
  }

  return {
    name: vector.name,
    family: vector.family,
    verified: true,
    detail,
  };
}
