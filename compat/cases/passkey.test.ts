import { spawnSync } from "node:child_process";
import {
  createHash,
  createPrivateKey,
  generateKeyPairSync,
  randomBytes,
  sign,
  type KeyObject,
} from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { expect, it } from "bun:test";
import { renderBloodHostConfig } from "../harness/blood.js";
import { addVirtualAuthenticator } from "../harness/browser-runtime.js";
import { seedAuthenticatedUserForSide } from "../harness/fast-seed.js";
import { runPair, scenario, type Pair, type Side } from "../harness/pair.js";
import { ensureBloodHosts, ensureSchemaTool } from "../harness/probes.js";
import { referenceProfile, type Profile } from "../harness/profile.js";
import {
  passkeyAfterFailProfile,
  passkeyAfterMismatchProfile,
  passkeyAfterNameProfile,
  passkeyAlgorithmsProfile,
  passkeyAuthAfterFailProfile,
  passkeyConfiguredProfile,
  passkeyDisabledProfile,
  passkeyMappedProfile,
  passkeyOptionsProfile,
  passkeyPreAuthCreateProfile,
  passkeyProfile,
  passkeyRequiredUvProfile,
  passkeyResolveEmailProfile,
  passkeyResolveIdProfile,
  passkeyResolveNoneProfile,
  passkeySerialProfile,
  passkeyVetoProfile,
} from "../profiles/passkey.js";

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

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

async function passkeyDirect(
  side: Side,
  operation: string,
  input: object,
): Promise<DirectEnvelope> {
  return (await directOp(side, `passkey.direct.${operation}`, input)) as DirectEnvelope;
}

async function passkeyFacade(
  side: Side,
  operation: string,
  input: object,
): Promise<DirectEnvelope> {
  return (await directOp(side, `passkey.facade.${operation}`, input)) as DirectEnvelope;
}

function cookiesFromResponse(response: Response): string {
  return response.headers
    .getSetCookie()
    .map((entry) => entry.split(";")[0]!)
    .filter((entry) => {
      const index = entry.indexOf("=");
      return index > 0 && entry.slice(index + 1).length > 0;
    })
    .join("; ");
}

function setCookieEntry(response: Response, namePart: string): string | undefined {
  return response.headers
    .getSetCookie()
    .find((entry) => entry.startsWith(`${namePart}=`));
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
  cookie: string;
}> {
  const email = uniqueEmail(label);
  if (Object.keys(extra).length === 0) {
    const seeded = await seedAuthenticatedUserForSide(side, {
      label,
      name: `Passkey ${label}`,
      email,
    });
    if (seeded) {
      const body = {
        user: { id: seeded.userId, email: seeded.email, name: seeded.name },
        token: seeded.token,
      };
      return {
        email: seeded.email,
        password: seeded.password,
        response: new Response(JSON.stringify(body), {
          status: 200,
          headers: {
            "content-type": "application/json",
            "set-cookie": seeded.setCookieHeader,
          },
        }),
        body,
        cookie: seeded.cookie,
      };
    }
  }
  const password = syntheticPassword();
  const response = await postJson(side, origin, "/sign-up/email", {
    name: `Passkey ${label}`,
    email,
    password,
    ...extra,
  });
  expect(response.status).toBe(200);
  const body = (await response.json()) as {
    user: { id: string; email: string; name?: string };
    token?: string;
  };
  return {
    email,
    password,
    response,
    body,
    cookie: cookiesFromResponse(response),
  };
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
    .filter((entry) => entry.includes("=") && !entry.endsWith("="));
  const sessionCookie =
    cookies.find((entry) => entry.startsWith("better-auth.session_token=")) ??
    cookies.find((entry) => entry.includes("session_token=")) ??
    "";
  return {
    response,
    body,
    cookie: cookies.join("; "),
    sessionCookie,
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

async function findChallengeRow(
  s: Pair,
  challenge: string,
): Promise<Record<string, unknown>> {
  const rows = await rowsFor(s, "verification");
  for (const row of rows) {
    const value = String(row.value ?? "");
    if (value.includes(challenge)) return row;
  }
  throw new Error("challenge verification row not found");
}

function cookieToken(entry: string | undefined): string {
  if (!entry) throw new Error("missing passkey challenge cookie");
  const first = entry.split(";")[0]!;
  const raw = first.slice(first.indexOf("=") + 1);
  const decoded = decodeURIComponent(raw);
  const dot = decoded.lastIndexOf(".");
  if (dot <= 0) throw new Error("malformed signed challenge cookie");
  return decoded.slice(0, dot);
}

// ---------------------------------------------------------------------------
// Browser WebAuthn helpers (real Chromium virtual authenticator)
// ---------------------------------------------------------------------------

type BrowserJsonResult = {
  status: number;
  ok: boolean;
  text: string;
  body: any;
};

async function browserFetchJson(
  page: import("playwright").Page,
  basePath: string,
  path: string,
  init: { method?: string; body?: unknown } = {},
): Promise<BrowserJsonResult> {
  return await page.evaluate(
    async ({ basePath: base, path: requestPath, method, body }) => {
      const init: RequestInit = {
        method: method ?? "GET",
        credentials: "include",
      };
      if (body !== undefined) {
        init.headers = { "content-type": "application/json" };
        init.body = JSON.stringify(body);
      }
      const response = await fetch(`${base}${requestPath}`, init);
      const text = await response.text();
      let parsed: unknown = null;
      if (text.length > 0) {
        try {
          parsed = JSON.parse(text);
        } catch {
          parsed = text;
        }
      }
      return {
        status: response.status,
        ok: response.ok,
        text,
        body: parsed,
      };
    },
    { basePath, path, method: init.method, body: init.body },
  );
}

async function browserSignUp(
  page: import("playwright").Page,
  basePath: string,
  user: { name: string; email: string; password: string },
): Promise<{ id: string; email: string }> {
  const result = await browserFetchJson(page, basePath, "/sign-up/email", {
    method: "POST",
    body: user,
  });
  expect(result.status, result.text).toBe(200);
  return result.body.user as { id: string; email: string };
}

async function browserGetSession(
  page: import("playwright").Page,
  basePath: string,
): Promise<any> {
  const result = await browserFetchJson(page, basePath, "/get-session");
  expect(result.status).toBe(200);
  return result.body;
}

async function browserSignOut(
  page: import("playwright").Page,
  basePath: string,
): Promise<void> {
  const result = await browserFetchJson(page, basePath, "/sign-out", {
    method: "POST",
    body: {},
  });
  expect(result.status).toBe(200);
}

async function browserGetRegisterOptions(
  page: import("playwright").Page,
  basePath: string,
): Promise<any> {
  const result = await browserFetchJson(
    page,
    basePath,
    "/passkey/generate-register-options",
  );
  if (result.status !== 200) {
    throw new Error(
      `missing challenge from generate-register-options: status ${result.status} body ${result.text}`,
    );
  }
  if (!result.body || typeof result.body.challenge !== "string") {
    throw new Error(
      `missing challenge from generate-register-options: body ${result.text}`,
    );
  }
  return result.body;
}

async function browserCreateCredential(
  page: import("playwright").Page,
  options: any,
): Promise<any> {
  return await page.evaluate(async (opts) => {
    const toBuffer = (value: string): ArrayBuffer => {
      const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
      const padded = normalized + "=".repeat((4 - (normalized.length % 4)) % 4);
      const binary = atob(padded);
      const bytes = new Uint8Array(binary.length);
      for (let i = 0; i < binary.length; i += 1) {
        bytes[i] = binary.charCodeAt(i);
      }
      return bytes.buffer;
    };
    const toBase64Url = (buffer: ArrayBuffer): string => {
      const bytes = new Uint8Array(buffer);
      let binary = "";
      for (const byte of bytes) binary += String.fromCharCode(byte);
      return btoa(binary)
        .replace(/\+/g, "-")
        .replace(/\//g, "_")
        .replace(/=+$/, "");
    };
    const publicKey: any = {
      challenge: toBuffer(opts.challenge),
      rp: opts.rp,
      user: {
        id: toBuffer(opts.user.id),
        name: opts.user.name,
        displayName: opts.user.displayName,
      },
      pubKeyCredParams: opts.pubKeyCredParams,
      timeout: opts.timeout,
      attestation: opts.attestation,
      excludeCredentials: (opts.excludeCredentials ?? []).map(
        (credential: any) => ({
          id: toBuffer(credential.id),
          type: credential.type,
          transports: credential.transports,
        }),
      ),
      authenticatorSelection: opts.authenticatorSelection,
      extensions: opts.extensions,
    };
    const nav = (globalThis as any).navigator;
    const credential = await nav.credentials.create({ publicKey });
    if (!credential) throw new Error("missing credential");
    const response = credential.response;
    const transports =
      typeof response.getTransports === "function"
        ? response.getTransports()
        : undefined;
    return {
      id: credential.id,
      rawId: toBase64Url(credential.rawId),
      type: credential.type,
      response: {
        clientDataJSON: toBase64Url(response.clientDataJSON),
        attestationObject: toBase64Url(response.attestationObject),
        ...(transports !== undefined ? { transports } : {}),
      },
      clientExtensionResults: credential.getClientExtensionResults(),
      ...(credential.authenticatorAttachment
        ? { authenticatorAttachment: credential.authenticatorAttachment }
        : {}),
    };
  }, options);
}

async function browserVerifyRegistration(
  page: import("playwright").Page,
  basePath: string,
  credential: any,
): Promise<BrowserJsonResult> {
  return await browserFetchJson(page, basePath, "/passkey/verify-registration", {
    method: "POST",
    body: { response: credential },
  });
}

async function browserGetAuthenticateOptions(
  page: import("playwright").Page,
  basePath: string,
): Promise<any> {
  const result = await browserFetchJson(
    page,
    basePath,
    "/passkey/generate-authenticate-options",
  );
  if (result.status !== 200) {
    throw new Error(
      `missing challenge from generate-authenticate-options: status ${result.status} body ${result.text}`,
    );
  }
  if (!result.body || typeof result.body.challenge !== "string") {
    throw new Error(
      `missing challenge from generate-authenticate-options: body ${result.text}`,
    );
  }
  return result.body;
}

async function browserGetAssertion(
  page: import("playwright").Page,
  options: any,
): Promise<any> {
  return await page.evaluate(async (opts) => {
    const toBuffer = (value: string): ArrayBuffer => {
      const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
      const padded = normalized + "=".repeat((4 - (normalized.length % 4)) % 4);
      const binary = atob(padded);
      const bytes = new Uint8Array(binary.length);
      for (let i = 0; i < binary.length; i += 1) {
        bytes[i] = binary.charCodeAt(i);
      }
      return bytes.buffer;
    };
    const toBase64Url = (buffer: ArrayBuffer | null): string | undefined => {
      if (!buffer) return undefined;
      const bytes = new Uint8Array(buffer);
      let binary = "";
      for (const byte of bytes) binary += String.fromCharCode(byte);
      return btoa(binary)
        .replace(/\+/g, "-")
        .replace(/\//g, "_")
        .replace(/=+$/, "");
    };
    const publicKey: any = {
      challenge: toBuffer(opts.challenge),
      rpId: opts.rpId,
      timeout: opts.timeout,
      userVerification: opts.userVerification,
      ...(opts.allowCredentials !== undefined
        ? {
            allowCredentials: opts.allowCredentials.map((credential: any) => ({
              id: toBuffer(credential.id),
              type: credential.type,
              transports: credential.transports,
            })),
          }
        : {}),
      ...(opts.extensions !== undefined ? { extensions: opts.extensions } : {}),
    };
    const nav = (globalThis as any).navigator;
    const credential = await nav.credentials.get({ publicKey });
    if (!credential) throw new Error("missing assertion");
    const response = credential.response;
    const userHandle = toBase64Url(response.userHandle);
    return {
      id: credential.id,
      rawId: toBase64Url(credential.rawId),
      type: credential.type,
      response: {
        clientDataJSON: toBase64Url(response.clientDataJSON),
        authenticatorData: toBase64Url(response.authenticatorData),
        signature: toBase64Url(response.signature),
        ...(userHandle !== undefined ? { userHandle } : {}),
      },
      clientExtensionResults: credential.getClientExtensionResults(),
    };
  }, options);
}

async function browserVerifyAuthentication(
  page: import("playwright").Page,
  basePath: string,
  assertion: any,
): Promise<BrowserJsonResult> {
  return await browserFetchJson(
    page,
    basePath,
    "/passkey/verify-authentication",
    { method: "POST", body: { response: assertion } },
  );
}

// ---------------------------------------------------------------------------
// Software WebAuthn authenticator for negative / algorithm fixtures
// ---------------------------------------------------------------------------

const PASSKEY_TEST_CERT_B64 =
  "MIICITCCAcagAwIBAgIUFPi31FQsDI4QvXlGecXfSoGSa7QwCgYIKoZIzj0EAwIwXjELMAkGA1UEBhMCVVMxEDAOBgNVBAoMB0V4YW1wbGUxIjAgBgNVBAsMGUF1dGhlbnRpY2F0b3IgQXR0ZXN0YXRpb24xGTAXBgNVBAMMEFRlc3QgQXR0ZXN0YXRpb24wIBcNMjYxMjI4MDUyMTI5WhgPMjEwOTAyMTYwNTIxMjlaMF4xCzAJBgNVBAYTAlVTMRAwDgYDVQQKDAdFeGFtcGxlMSIwIAYDVQQLDBlBdXRoZW50aWNhdG9yIEF0dGVzdGF0aW9uMRkwFwYDVQQDDBBUZXN0IEF0dGVzdGF0aW9uMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEJTglwfhVFlQEVKyIF9oRHd3iu7CiYqNp5RBoSRTY+83vIUUGz+RB4a+mFWPTtmAk0AzurhRybaCPWxV/zyI+gaNgMF4wHQYDVR0OBBYEFAWT6Q2VWbtfwWvbHc6fvGDtwjSGMB8GA1UdIwQYMBaAFAWT6Q2VWbtfwWvbHc6fvGDtwjSGMAwGA1UdEwEB/wQCMAAwDgYDVR0PAQH/BAQDAgeAMAoGCCqGSM49BAMCA0kAMEYCIQCa3D1niyr6bwN2Yvvai/iVOieToleXuLRh6K3tpgw2mgIhAKwYkf4R0LWKUahZBDVilKnRq3tx964WI6eYv5X4q8yb";
void PASSKEY_TEST_CERT_B64;

const PASSKEY_TEST_KEY_PEM = `-----BEGIN EC PRIVATE KEY-----
MHcCAQEEII+0DY8+QX5XdrkveXOQeqcBBJZK9VxMCpnnwBUSbAA6oAoGCCqGSM49
AwEHoUQDQgAEJTglwfhVFlQEVKyIF9oRHd3iu7CiYqNp5RBoSRTY+83vIUUGz+RB
4a+mFWPTtmAk0AzurhRybaCPWxV/zyI+gQ==
-----END EC PRIVATE KEY-----`;

type CborValue =
  | number
  | string
  | Uint8Array
  | boolean
  | null
  | CborValue[]
  | Map<number | string, CborValue>;

function cborHeader(major: number, length: number): number[] {
  if (length < 24) return [(major << 5) | length];
  if (length < 0x100) return [(major << 5) | 24, length];
  if (length < 0x10000) {
    return [(major << 5) | 25, length >> 8, length & 0xff];
  }
  return [
    (major << 5) | 26,
    (length >>> 24) & 0xff,
    (length >>> 16) & 0xff,
    (length >>> 8) & 0xff,
    length & 0xff,
  ];
}

function encodeCbor(value: CborValue): Uint8Array {
  if (typeof value === "number") {
    return Uint8Array.from(
      value >= 0 ? cborHeader(0, value) : cborHeader(1, -1 - value),
    );
  }
  if (typeof value === "string") {
    const bytes = new TextEncoder().encode(value);
    return Uint8Array.from([...cborHeader(3, bytes.length), ...bytes]);
  }
  if (value instanceof Uint8Array) {
    return Uint8Array.from([...cborHeader(2, value.length), ...value]);
  }
  if (typeof value === "boolean") {
    return Uint8Array.from([0xf5]);
  }
  if (value === null) {
    return Uint8Array.from([0xf6]);
  }
  if (Array.isArray(value)) {
    const parts = value.flatMap((entry) => [...encodeCbor(entry)]);
    return Uint8Array.from([...cborHeader(4, value.length), ...parts]);
  }
  const entries = [...value.entries()].flatMap(([key, entry]) => [
    ...encodeCbor(key),
    ...encodeCbor(entry),
  ]);
  return Uint8Array.from([...cborHeader(5, value.size), ...entries]);
}

function concatBytes(...arrays: Uint8Array[]): Uint8Array {
  const total = arrays.reduce((sum, entry) => sum + entry.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const entry of arrays) {
    out.set(entry, offset);
    offset += entry.length;
  }
  return out;
}

const b64url = (bytes: Uint8Array): string =>
  Buffer.from(bytes).toString("base64url");

function fromBase64Url(value: string): Uint8Array {
  return new Uint8Array(Buffer.from(value, "base64url"));
}

function fromHex(value: string): Uint8Array {
  return new Uint8Array(Buffer.from(value, "hex"));
}

const sha256Bytes = (data: Uint8Array): Uint8Array =>
  new Uint8Array(createHash("sha256").update(data).digest());

type SoftwareAlgorithm = "ES256" | "ES384" | "ES512" | "EdDSA" | "RS256" | "PS256";

const SOFTWARE_ALGORITHMS: Record<
  SoftwareAlgorithm,
  {
    kind: "ec" | "ed" | "rsa";
    namedCurve?: string;
    hash?: string;
    alg: number;
    crv?: number;
    padding?: number;
    saltLength?: number;
  }
> = {
  ES256: { kind: "ec", namedCurve: "P-256", hash: "sha256", alg: -7, crv: 1 },
  ES384: { kind: "ec", namedCurve: "P-384", hash: "sha384", alg: -35, crv: 2 },
  ES512: { kind: "ec", namedCurve: "P-521", hash: "sha512", alg: -36, crv: 3 },
  EdDSA: { kind: "ed", alg: -8, crv: 6 },
  RS256: { kind: "rsa", hash: "sha256", alg: -257 },
  PS256: { kind: "rsa", hash: "sha256", alg: -37, padding: 6, saltLength: 32 },
};

function createSoftwareAuthenticator(rpID: string, algorithm: SoftwareAlgorithm) {
  const config = SOFTWARE_ALGORITHMS[algorithm];
  let privateKey: KeyObject;
  let publicJwk: Record<string, string>;
  if (config.kind === "ec") {
    const pair = generateKeyPairSync("ec", { namedCurve: config.namedCurve! });
    privateKey = pair.privateKey;
    publicJwk = pair.publicKey.export({ format: "jwk" }) as Record<string, string>;
  } else if (config.kind === "ed") {
    const pair = generateKeyPairSync("ed25519");
    privateKey = pair.privateKey;
    publicJwk = pair.publicKey.export({ format: "jwk" }) as Record<string, string>;
  } else {
    const pair = generateKeyPairSync("rsa", { modulusLength: 2048 });
    privateKey = pair.privateKey;
    publicJwk = pair.publicKey.export({ format: "jwk" }) as Record<string, string>;
  }
  const credentialId = new Uint8Array(randomBytes(16));
  const id = b64url(credentialId);
  const rpIdHash = sha256Bytes(new TextEncoder().encode(rpID));
  let coseKey: Uint8Array;
  if (config.kind === "ec") {
    const x = fromBase64Url(publicJwk.x!);
    const y = fromBase64Url(publicJwk.y!);
    coseKey = encodeCbor(
      new Map<number, CborValue>([
        [1, 2],
        [3, config.alg],
        [-1, config.crv!],
        [-2, x],
        [-3, y],
      ]),
    );
  } else if (config.kind === "ed") {
    const x = fromBase64Url(publicJwk.x!);
    coseKey = encodeCbor(
      new Map<number, CborValue>([
        [1, 1],
        [3, config.alg],
        [-1, config.crv!],
        [-2, x],
      ]),
    );
  } else {
    const n = fromBase64Url(publicJwk.n!);
    const e = fromBase64Url(publicJwk.e!);
    coseKey = encodeCbor(
      new Map<number, CborValue>([
        [1, 3],
        [3, config.alg],
        [-1, n],
        [-2, e],
      ]),
    );
  }
  let counter = 0;

  const signBytes = (data: Uint8Array): Uint8Array => {
    if (config.kind === "ec") {
      return new Uint8Array(
        sign(config.hash!, data, { key: privateKey, dsaEncoding: "der" }),
      );
    }
    if (config.kind === "ed") {
      return new Uint8Array(sign(null, data, privateKey));
    }
    return new Uint8Array(
      sign(config.hash!, data, {
        key: privateKey,
        padding: config.padding ?? 1,
        ...(config.saltLength !== undefined
          ? { saltLength: config.saltLength }
          : {}),
      }),
    );
  };

  const register = (
    challenge: string,
    options: {
      origin: string;
      userVerified?: boolean;
      flagsExtra?: number;
      aaguid?: Uint8Array;
      fmt?: string;
      transports?: string[];
      clientData?: Record<string, unknown>;
      authDataOverride?: Uint8Array;
      extensions?: Uint8Array;
    },
  ) => {
    const uv = options.userVerified ?? true;
    const flags = 0x01 | 0x40 | (uv ? 0x04 : 0) | (options.flagsExtra ?? 0) | (options.extensions ? 0x80 : 0);
    const aaguid = options.aaguid ?? new Uint8Array(16);
    const credentialLength = credentialId.length;
    let authData = concatBytes(
      rpIdHash,
      Uint8Array.from([flags, 0, 0, 0, 0]),
      aaguid,
      Uint8Array.from([
        (credentialLength >> 8) & 0xff,
        credentialLength & 0xff,
      ]),
      credentialId,
      coseKey,
      options.extensions ?? new Uint8Array(),
    );
    if (options.authDataOverride) authData = options.authDataOverride;
    const clientData =
      options.clientData !== undefined
        ? options.clientData
        : {
            type: "webauthn.create",
            challenge,
            origin: options.origin,
            crossOrigin: false,
          };
    const clientDataBytes = new TextEncoder().encode(JSON.stringify(clientData));
    const clientDataHash = sha256Bytes(clientDataBytes);
    const fmt = options.fmt ?? "none";
    let attStmt = new Map<number | string, CborValue>();
    let effectiveFmt = fmt;
    if (fmt === "packed") {
      attStmt = new Map<number | string, CborValue>([
        ["alg", config.alg],
        ["sig", signBytes(concatBytes(authData, clientDataHash))],
      ]);
    } else if (fmt === "packed-x5c" || fmt === "fido-u2f") {
      const certKey = createPrivateKey(PASSKEY_TEST_KEY_PEM);
      let signatureBase: Uint8Array;
      if (fmt === "packed-x5c") {
        effectiveFmt = "packed";
        signatureBase = concatBytes(authData, clientDataHash);
        attStmt = new Map<number | string, CborValue>([
          ["alg", -7],
          ["sig", new Uint8Array(sign("sha256", signatureBase, { key: certKey }))],
          [
            "x5c",
            [new Uint8Array(Buffer.from(PASSKEY_TEST_CERT_B64, "base64"))],
          ],
        ]);
      } else {
        if (config.kind !== "ec") {
          throw new Error("fido-u2f fixture requires EC2 credential");
        }
        const x = fromBase64Url(publicJwk.x!);
        const y = fromBase64Url(publicJwk.y!);
        signatureBase = concatBytes(
          Uint8Array.from([0x00]),
          rpIdHash,
          clientDataHash,
          credentialId,
          Uint8Array.from([0x04]),
          x,
          y,
        );
        attStmt = new Map<number | string, CborValue>([
          ["sig", new Uint8Array(sign("sha256", signatureBase, { key: certKey }))],
          [
            "x5c",
            [new Uint8Array(Buffer.from(PASSKEY_TEST_CERT_B64, "base64"))],
          ],
        ]);
      }
    } else if (fmt === "none-invalid-stmt") {
      effectiveFmt = "none";
      attStmt = new Map<number | string, CborValue>([["unexpected", true]]);
    }
    const attestationObject = encodeCbor(
      new Map<number | string, CborValue>([
        ["fmt", effectiveFmt],
        ["attStmt", attStmt],
        ["authData", authData],
      ]),
    );
    return {
      id,
      rawId: id,
      type: "public-key" as const,
      response: {
        clientDataJSON: b64url(clientDataBytes),
        attestationObject: b64url(attestationObject),
        ...(options.transports !== undefined
          ? { transports: options.transports }
          : {}),
      },
      clientExtensionResults: {},
    };
  };

  const assert = (
    challenge: string,
    options: {
      origin: string;
      userVerified?: boolean;
      flagsExtra?: number;
      clientData?: Record<string, unknown>;
      counterOverride?: number;
      signatureOverride?: Uint8Array;
      authDataOverride?: Uint8Array;
    },
  ) => {
    counter += 1;
    const useCounter = options.counterOverride ?? counter;
    const uv = options.userVerified ?? true;
    const flags = 0x01 | (uv ? 0x04 : 0) | (options.flagsExtra ?? 0);
    let authData = concatBytes(
      rpIdHash,
      Uint8Array.from([
        flags,
        (useCounter >>> 24) & 0xff,
        (useCounter >>> 16) & 0xff,
        (useCounter >>> 8) & 0xff,
        useCounter & 0xff,
      ]),
    );
    if (options.authDataOverride) authData = options.authDataOverride;
    const clientData =
      options.clientData !== undefined
        ? options.clientData
        : {
            type: "webauthn.get",
            challenge,
            origin: options.origin,
            crossOrigin: false,
          };
    const clientDataBytes = new TextEncoder().encode(JSON.stringify(clientData));
    const signed = concatBytes(authData, sha256Bytes(clientDataBytes));
    const signature = options.signatureOverride ?? signBytes(signed);
    return {
      id,
      rawId: id,
      type: "public-key" as const,
      response: {
        clientDataJSON: b64url(clientDataBytes),
        authenticatorData: b64url(authData),
        signature: b64url(signature),
      },
      clientExtensionResults: {},
    };
  };

  return { id, credentialId, coseKey, publicJwk, register, assert, algorithm };
}

// ---------------------------------------------------------------------------
// Passkey HTTP helpers
// ---------------------------------------------------------------------------

async function generateRegisterOptions(
  side: Side,
  cookie?: string,
  query = "",
): Promise<{ response: Response; body: any; text: string; cookie: string }> {
  const headers: Record<string, string> = {};
  if (cookie) headers.cookie = cookie;
  const result = await fetchJson(
    side,
    `/passkey/generate-register-options${query}`,
    headers,
  );
  return { ...result, cookie: cookiesFromResponse(result.response) };
}

async function verifyRegistration(
  side: Side,
  origin: string,
  cookie: string | undefined,
  body: object,
): Promise<{ response: Response; body: any; text: string }> {
  const headers: Record<string, string> = {};
  if (cookie) headers.cookie = cookie;
  const response = await postJson(
    side,
    origin,
    "/passkey/verify-registration",
    body,
    headers,
  );
  const text = await response.text();
  let parsed: any = null;
  try {
    parsed = text.length > 0 ? JSON.parse(text) : null;
  } catch {
    parsed = text;
  }
  return { response, body: parsed, text };
}

async function generateAuthOptions(
  side: Side,
  cookie?: string,
): Promise<{ response: Response; body: any; text: string; cookie: string }> {
  const headers: Record<string, string> = {};
  if (cookie) headers.cookie = cookie;
  const result = await fetchJson(
    side,
    "/passkey/generate-authenticate-options",
    headers,
  );
  return { ...result, cookie: cookiesFromResponse(result.response) };
}

async function verifyAuthentication(
  side: Side,
  origin: string,
  cookie: string | undefined,
  body: object,
): Promise<{ response: Response; body: any; text: string }> {
  const headers: Record<string, string> = {};
  if (cookie) headers.cookie = cookie;
  const response = await postJson(
    side,
    origin,
    "/passkey/verify-authentication",
    body,
    headers,
  );
  const text = await response.text();
  let parsed: any = null;
  try {
    parsed = text.length > 0 ? JSON.parse(text) : null;
  } catch {
    parsed = text;
  }
  return { response, body: parsed, text };
}

async function listPasskeys(
  side: Side,
  cookie?: string,
): Promise<{ response: Response; body: any }> {
  const headers: Record<string, string> = {};
  if (cookie) headers.cookie = cookie;
  const result = await fetchJson(side, "/passkey/list-user-passkeys", headers);
  return { response: result.response, body: result.body };
}

async function updatePasskey(
  side: Side,
  origin: string,
  cookie: string | undefined,
  body: object,
): Promise<{ response: Response; body: any }> {
  const headers: Record<string, string> = {};
  if (cookie) headers.cookie = cookie;
  const response = await postJson(
    side,
    origin,
    "/passkey/update-passkey",
    body,
    headers,
  );
  const text = await response.text();
  let parsed: any = null;
  try {
    parsed = text.length > 0 ? JSON.parse(text) : null;
  } catch {
    parsed = text;
  }
  return { response, body: parsed };
}

async function deletePasskey(
  side: Side,
  origin: string,
  cookie: string | undefined,
  body: object,
): Promise<{ response: Response; body: any }> {
  const headers: Record<string, string> = {};
  if (cookie) headers.cookie = cookie;
  const response = await postJson(
    side,
    origin,
    "/passkey/delete-passkey",
    body,
    headers,
  );
  const text = await response.text();
  let parsed: any = null;
  try {
    parsed = text.length > 0 ? JSON.parse(text) : null;
  } catch {
    parsed = text;
  }
  return { response, body: parsed };
}

async function registerSoftwarePasskey(
  s: Pair,
  side: Side,
  cookie: string,
  authenticator: ReturnType<typeof createSoftwareAuthenticator>,
  options: {
    name?: string;
    rpID?: string;
    origin?: string;
    userVerified?: boolean;
    flagsExtra?: number;
    aaguid?: Uint8Array;
    fmt?: string;
    transports?: string[];
    clientData?: Record<string, unknown>;
    verifySide?: Side;
  } = {},
): Promise<{
  response: Response;
  body: any;
  text: string;
  credential: any;
  optionsBody: any;
}> {
  const origin = s.profile.origin;
  const optionsSide = side;
  const verifySide = options.verifySide ?? side;
  const opts = await generateRegisterOptions(optionsSide, cookie);
  expect(opts.response.status, opts.text).toBe(200);
  const credential = authenticator.register(opts.body.challenge, {
    origin: options.origin ?? origin,
    ...(options.userVerified !== undefined
      ? { userVerified: options.userVerified }
      : {}),
    ...(options.flagsExtra !== undefined
      ? { flagsExtra: options.flagsExtra }
      : {}),
    ...(options.aaguid !== undefined ? { aaguid: options.aaguid } : {}),
    ...(options.fmt !== undefined ? { fmt: options.fmt } : {}),
    ...(options.transports !== undefined
      ? { transports: options.transports }
      : { transports: ["internal"] }),
    ...(options.clientData !== undefined
      ? { clientData: options.clientData }
      : {}),
  });
  const verify = await verifyRegistration(
    verifySide,
    origin,
    `${cookie}; ${opts.cookie}`,
    {
      response: credential,
      ...(options.name !== undefined ? { name: options.name } : {}),
    },
  );
  return { ...verify, credential, optionsBody: opts.body };
}

// ---------------------------------------------------------------------------
// Required scenario: credential survives rollback (cross-host browser ceremony)
// ---------------------------------------------------------------------------

scenario("passkey", async (s) => {
  const basePath = s.profile.basePath;
  const suffix = randomBytes(6).toString("hex");
  const ownerInput = {
    name: `Passkey Owner ${suffix}`,
    email: `passkey-owner-${suffix}@example.test`,
    password: syntheticPassword(),
  };
  await s.route(s.a);
  const owner = await browserSignUp(s.page, basePath, ownerInput);
  const signedIn = await browserGetSession(s.page, basePath);
  expect(signedIn.user.id).toBe(owner.id);

  const virtual = await addVirtualAuthenticator(s.page);
  try {
    // Registration options on one host, verification completed on the other.
    await s.route(s.b);
    const registrationOptions = await browserGetRegisterOptions(s.page, basePath);
    const credential = await browserCreateCredential(s.page, registrationOptions);
    await s.route(s.a);
    const registered = await browserVerifyRegistration(
      s.page,
      basePath,
      credential,
    );
    expect(registered.status, registered.text).toBe(200);
    expect(registered.body.userId).toBe(owner.id);
    expect(registered.body.credentialID).toBe(credential.id);

    // Sign out clears the browser session cookie.
    await s.route(s.b);
    await browserSignOut(s.page, basePath);
    expect(await browserGetSession(s.page, basePath)).toBeNull();

    // Reverse direction: authentication options on one host, assertion
    // verification on the other.
    await s.route(s.a);
    const authenticationOptions = await browserGetAuthenticateOptions(
      s.page,
      basePath,
    );
    expect(authenticationOptions.rpId).toBe(registrationOptions.rp.id);
    const assertion = await browserGetAssertion(s.page, authenticationOptions);
    await s.route(s.b);
    const verified = await browserVerifyAuthentication(
      s.page,
      basePath,
      assertion,
    );
    expect(verified.status, verified.text).toBe(200);
    const login = verified.body;
    expect(login.user.id).toBe(owner.id);
    expect(login.session.userId).toBe(owner.id);
    const afterLogin = await browserGetSession(s.page, basePath);
    expect(afterLogin.user.id).toBe(owner.id);
  } finally {
    await virtual.remove();
  }
});

// ---------------------------------------------------------------------------
// Options, registration, naming, list/update/delete, ownership, challenges
// ---------------------------------------------------------------------------

it("passkey options registration list update delete ownership and challenge races", async () => {
  await runPair(passkeyProfile, async (s) => {
    const origin = s.profile.origin;
    const owner = await signUp(s.a, origin, "owner");
    const ownerLogin = await signIn(s.b, origin, owner.email, owner.password);
    const other = await signUp(s.a, origin, "other");
    const otherLogin = await signIn(s.b, origin, other.email, other.password);

    // Session-required registration options.
    const unauthorizedOptions = await fetchJson(
      s.a,
      "/passkey/generate-register-options",
    );
    expect(unauthorizedOptions.response.status).toBe(401);
    expect(unauthorizedOptions.body).toMatchObject({
      code: "UNAUTHORIZED",
      message: "Unauthorized",
    });

    const options = await generateRegisterOptions(s.a, ownerLogin.cookie);
    expect(options.response.status).toBe(200);
    expect(options.body.challenge).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(options.body.rp).toEqual({
      name: "Better Auth",
      id: new URL(origin).hostname,
    });
    expect(options.body.user.id).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(options.body.user.name).toBe(owner.email);
    expect(options.body.user.displayName).toBe(owner.email);
    expect(options.body.pubKeyCredParams).toEqual([
      { alg: -8, type: "public-key" },
      { alg: -7, type: "public-key" },
      { alg: -257, type: "public-key" },
    ]);
    expect(options.body.timeout).toBe(60000);
    expect(options.body.attestation).toBe("none");
    expect(options.body.excludeCredentials).toEqual([]);
    expect(options.body.authenticatorSelection).toEqual({
      residentKey: "preferred",
      userVerification: "preferred",
      requireResidentKey: false,
    });
    expect(options.body.extensions).toEqual({ credProps: true });
    expect(options.body.hints).toEqual([]);

    const challengeCookie = setCookieEntry(options.response, "better-auth.better-auth-passkey");
    expect(challengeCookie).toBeDefined();
    expect(challengeCookie).toContain("HttpOnly");
    expect(challengeCookie).toContain("Path=/");
    expect(challengeCookie).toContain("SameSite=Lax");
    expect(challengeCookie).toContain("Max-Age=300");
    const token = cookieToken(challengeCookie);
    expect(token).toMatch(/^[A-Za-z0-9_-]{32}$/);

    const challengeRow = await findChallengeRow(s, options.body.challenge);
    expect(challengeRow.identifier).toBe(token);
    const stored = JSON.parse(String(challengeRow.value));
    expect(stored.type).toBe("registration");
    expect(stored.expectedChallenge).toBe(options.body.challenge);
    expect(stored.userData).toEqual({
      id: owner.body.user.id,
      name: owner.email,
      displayName: owner.email,
    });
    expect(stored.context).toBeNull();
    expect(stored.registrationSource).toBeUndefined();
    const expiresMs = new Date(String(challengeRow.expiresAt)).getTime();
    expect(expiresMs).toBeGreaterThan(Date.now() + 250_000);
    expect(expiresMs).toBeLessThanOrEqual(Date.now() + 305_000);

    // Registration without a response body fails validation before verification.
    const missingResponse = await verifyRegistration(
      s.a,
      origin,
      ownerLogin.cookie,
      {},
    );
    expect(missingResponse.response.status).toBe(400);
    expect(missingResponse.body.code).toBe("VALIDATION_ERROR");
    expect(missingResponse.body.message).toBe(
      "[body.response] Invalid input: expected nonoptional, received undefined",
    );

    // Register a real credential with trimmed naming and default flags.
    const authenticator = createSoftwareAuthenticator(
      new URL(origin).hostname,
      "ES256",
    );
    const registered = await registerSoftwarePasskey(
      s,
      s.a,
      ownerLogin.cookie,
      authenticator,
      { name: "  My Work Key  ", verifySide: s.b },
    );
    expect(registered.response.status, registered.text).toBe(200);
    expect(registered.body.name).toBe("My Work Key");
    expect(registered.body.userId).toBe(owner.body.user.id);
    expect(registered.body.credentialID).toBe(authenticator.id);
    expect(registered.body.counter).toBe(0);
    expect(registered.body.deviceType).toBe("singleDevice");
    expect(registered.body.backedUp).toBe(false);
    expect(registered.body.transports).toBe("internal");
    expect(registered.body.aaguid).toBe("00000000-0000-0000-0000-000000000000");
    expect(registered.body.publicKey).toBeTruthy();
    expect(Buffer.from(registered.body.publicKey, "base64").length).toBeGreaterThan(0);
    expect(Number.isNaN(new Date(registered.body.createdAt).getTime())).toBe(false);
    expect(typeof registered.body.id).toBe("string");

    const storedRows = await rowsFor(s, "passkey");
    expect(storedRows).toHaveLength(1);
    expect(storedRows[0]!.name).toBe("My Work Key");
    expect(storedRows[0]!.userId).toBe(owner.body.user.id);
    expect(storedRows[0]!.credentialID).toBe(authenticator.id);
    expect(Number(storedRows[0]!.counter)).toBe(0);
    expect(storedRows[0]!.deviceType).toBe("singleDevice");
    expect(storedRows[0]!.backedUp).toBe(false);
    expect(storedRows[0]!.transports).toBe("internal");
    expect(storedRows[0]!.aaguid).toBe("00000000-0000-0000-0000-000000000000");

    // Whitespace-only name stores no label; raw AAGUID persists.
    const customAaguid = fromHex("ea9b8d664d011d213ce4b6b48cb575d4");
    const secondAuth = createSoftwareAuthenticator(
      new URL(origin).hostname,
      "ES512",
    );
    const second = await registerSoftwarePasskey(
      s,
      s.b,
      ownerLogin.cookie,
      secondAuth,
      {
        name: "   ",
        aaguid: customAaguid,
        transports: ["internal", "hybrid"],
        verifySide: s.a,
      },
    );
    expect(second.response.status, second.text).toBe(200);
    expect(second.body.name ?? null).toBeNull();
    expect(second.body.aaguid).toBe("ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4");
    expect(second.body.transports).toBe("internal,hybrid");

    // Third credential with no name uses no label.
    const thirdAuth = createSoftwareAuthenticator(
      new URL(origin).hostname,
      "PS256",
    );
    const third = await registerSoftwarePasskey(
      s,
      s.a,
      ownerLogin.cookie,
      thirdAuth,
      { verifySide: s.b },
    );
    expect(third.response.status, third.text).toBe(200);
    expect(third.body.name ?? null).toBeNull();

    // Exclude credentials reflect stored passkeys.
    const nextOptions = await generateRegisterOptions(s.b, ownerLogin.cookie);
    expect(nextOptions.response.status).toBe(200);
    const excluded = nextOptions.body.excludeCredentials as Array<
      Record<string, unknown>
    >;
    expect(excluded).toHaveLength(3);
    expect(excluded.map((entry) => entry.id).sort()).toEqual(
      [authenticator.id, secondAuth.id, thirdAuth.id].sort(),
    );
    expect(
      excluded.find((entry) => entry.id === secondAuth.id)?.transports,
    ).toEqual(["internal", "hybrid"]);
    expect(
      excluded.find((entry) => entry.id === authenticator.id)?.type,
    ).toBe("public-key");

    // List passkeys: owner sees all three, other user sees none.
    const ownerList = await listPasskeys(s.b, ownerLogin.cookie);
    expect(ownerList.response.status).toBe(200);
    expect(Array.isArray(ownerList.body)).toBe(true);
    expect(ownerList.body).toHaveLength(3);
    expect(ownerList.body.map((entry: any) => entry.id).sort()).toEqual(
      [registered.body.id, second.body.id, third.body.id].sort(),
    );
    const otherList = await listPasskeys(s.a, otherLogin.cookie);
    expect(otherList.response.status).toBe(200);
    expect(otherList.body).toEqual([]);
    const listUnauthorized = await listPasskeys(s.a);
    expect(listUnauthorized.response.status).toBe(401);

    // Update: trim, validation, not-found and ownership rules.
    const updated = await updatePasskey(
      s.a,
      origin,
      ownerLogin.cookie,
      { id: registered.body.id, name: "  Renamed Key  " },
    );
    expect(updated.response.status, JSON.stringify(updated.body)).toBe(200);
    expect(updated.body.passkey.name).toBe("Renamed Key");
    expect(updated.body.passkey.id).toBe(registered.body.id);
    const whitespaceName = await updatePasskey(
      s.b,
      origin,
      ownerLogin.cookie,
      { id: registered.body.id, name: "   " },
    );
    expect(whitespaceName.response.status).toBe(400);
    expect(whitespaceName.body.code).toBe("VALIDATION_ERROR");
    expect(whitespaceName.body.message).toBe(
      "[body.name] Too small: expected string to have >=1 characters",
    );
    const missingId = await updatePasskey(
      s.a,
      origin,
      ownerLogin.cookie,
      { name: "x" },
    );
    expect(missingId.response.status).toBe(400);
    expect(missingId.body.code).toBe("VALIDATION_ERROR");
    expect(missingId.body.message).toBe(
      "[body.id] Invalid input: expected string, received undefined",
    );
    const updateUnknown = await updatePasskey(
      s.b,
      origin,
      ownerLogin.cookie,
      { id: "missing-passkey", name: "x" },
    );
    expect(updateUnknown.response.status).toBe(404);
    expect(updateUnknown.body).toMatchObject({
      code: "PASSKEY_NOT_FOUND",
      message: "Passkey not found",
    });
    const updateForeign = await updatePasskey(
      s.a,
      origin,
      otherLogin.cookie,
      { id: registered.body.id, name: "hacked" },
    );
    expect(updateForeign.response.status).toBe(401);
    expect(updateForeign.body).toMatchObject({
      code: "YOU_ARE_NOT_ALLOWED_TO_REGISTER_THIS_PASSKEY",
      message: "You are not allowed to register this passkey",
    });
    const unchanged = await rowsFor(
      s,
      "passkey",
      `"id" = '${String(registered.body.id).replaceAll("'", "''")}'`,
    );
    expect(unchanged[0]!.name).toBe("Renamed Key");

    // Delete: ownership and not-found, then successful delete.
    const deleteForeign = await deletePasskey(
      s.b,
      origin,
      otherLogin.cookie,
      { id: registered.body.id },
    );
    expect(deleteForeign.response.status).toBe(401);
    expect(deleteForeign.body).toBeNull();
    const deleteUnknown = await deletePasskey(
      s.a,
      origin,
      ownerLogin.cookie,
      { id: "missing-passkey" },
    );
    expect(deleteUnknown.response.status).toBe(404);
    expect(deleteUnknown.body).toMatchObject({
      code: "PASSKEY_NOT_FOUND",
      message: "Passkey not found",
    });
    const deleted = await deletePasskey(
      s.b,
      origin,
      ownerLogin.cookie,
      { id: third.body.id },
    );
    expect(deleted.response.status).toBe(200);
    expect(deleted.body).toEqual({ status: true });
    const deletedAgain = await deletePasskey(
      s.a,
      origin,
      ownerLogin.cookie,
      { id: third.body.id },
    );
    expect(deletedAgain.response.status).toBe(404);

    // Authentication options without a session are discoverable.
    const anonAuthOptions = await generateAuthOptions(s.a);
    expect(anonAuthOptions.response.status).toBe(200);
    expect(anonAuthOptions.body.rpId).toBe(new URL(origin).hostname);
    expect(anonAuthOptions.body.challenge).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(anonAuthOptions.body.allowCredentials).toBeUndefined();
    expect(anonAuthOptions.body.timeout).toBe(60000);
    expect(anonAuthOptions.body.userVerification).toBe("preferred");
    expect(anonAuthOptions.body.extensions).toBeUndefined();
    const anonStored = JSON.parse(
      String(
        (await findChallengeRow(s, anonAuthOptions.body.challenge)).value,
      ),
    );
    expect(anonStored).toEqual({
      type: "authentication",
      expectedChallenge: anonAuthOptions.body.challenge,
      userData: { id: "" },
    });

    const sessionAuthOptions = await generateAuthOptions(
      s.b,
      ownerLogin.cookie,
    );
    expect(sessionAuthOptions.response.status).toBe(200);
    const allowed = sessionAuthOptions.body.allowCredentials as Array<
      Record<string, unknown>
    >;
    expect(allowed).toHaveLength(2);
    expect(allowed.map((entry) => entry.id).sort()).toEqual(
      [authenticator.id, secondAuth.id].sort(),
    );
    expect(allowed[0]).toHaveProperty("type", "public-key");

    // Successful authentication: counter updates, session cookie issued.
    const authOptions = await generateAuthOptions(s.a, ownerLogin.cookie);
    const assertion = authenticator.assert(authOptions.body.challenge, {
      origin,
    });
    const auth = await verifyAuthentication(
      s.b,
      origin,
      `${ownerLogin.cookie}; ${authOptions.cookie}`,
      { response: assertion },
    );
    expect(auth.response.status, auth.text).toBe(200);
    expect(auth.body.user.id).toBe(owner.body.user.id);
    expect(auth.body.session.userId).toBe(owner.body.user.id);
    const sessionCookie = setCookieEntry(
      auth.response,
      "better-auth.session_token",
    );
    expect(sessionCookie).toBeDefined();
    const sessionRead = await fetchJson(s.a, "/get-session", {
      cookie: cookiesFromResponse(auth.response),
    });
    expect(sessionRead.response.status).toBe(200);
    expect(sessionRead.body.user.id).toBe(owner.body.user.id);
    const afterCounter = await rowsFor(
      s,
      "passkey",
      `"id" = '${String(registered.body.id).replaceAll("'", "''")}'`,
    );
    expect(Number(afterCounter[0]!.counter)).toBe(1);

    // Stale positive counter: stored counter 10 rejects counter 2.
    await s.db.query(
      'UPDATE "passkey" SET "counter" = 10 WHERE "credentialID" = $1',
      [authenticator.id],
    );
    const staleOptions = await generateAuthOptions(s.a);
    const staleAssertion = authenticator.assert(staleOptions.body.challenge, {
      origin,
    });
    const stale = await verifyAuthentication(
      s.b,
      origin,
      staleOptions.cookie,
      { response: staleAssertion },
    );
    expect(stale.response.status).toBe(400);
    expect(stale.body).toMatchObject({
      code: "AUTHENTICATION_FAILED",
      message: "Authentication failed",
    });
    expect(setCookieEntry(stale.response, "better-auth.session_token")).toBeUndefined();

    // Restore counter and test invalid origin, RP ID, signature and challenge.
    await s.db.query(
      'UPDATE "passkey" SET "counter" = 1 WHERE "credentialID" = $1',
      [authenticator.id],
    );
    const wrongOriginOptions = await generateAuthOptions(s.a);
    const wrongOriginAssertion = authenticator.assert(
      wrongOriginOptions.body.challenge,
      { origin: "https://evil.example.test" },
    );
    const wrongOrigin = await verifyAuthentication(
      s.b,
      origin,
      wrongOriginOptions.cookie,
      { response: wrongOriginAssertion },
    );
    expect(wrongOrigin.response.status).toBe(400);
    expect(wrongOrigin.body.code).toBe("AUTHENTICATION_FAILED");

    const wrongRpOptions = await generateAuthOptions(s.a);
    const wrongRpAssertion = authenticator.assert(wrongRpOptions.body.challenge, {
      origin,
      authDataOverride: concatBytes(
        sha256Bytes(new TextEncoder().encode("other.example.test")),
        Uint8Array.from([0x05, 0, 0, 0, 2]),
      ),
    });
    const wrongRp = await verifyAuthentication(
      s.b,
      origin,
      wrongRpOptions.cookie,
      { response: wrongRpAssertion },
    );
    expect(wrongRp.response.status).toBe(400);
    expect(wrongRp.body.code).toBe("AUTHENTICATION_FAILED");

    const tamperedOptions = await generateAuthOptions(s.a);
    const tamperedAssertion = authenticator.assert(tamperedOptions.body.challenge, {
      origin,
    });
    const tamperedSig = fromBase64Url(
      tamperedAssertion.response.signature as string,
    );
    tamperedSig[Math.floor(tamperedSig.length / 2)]! ^= 0x01;
    const tampered = await verifyAuthentication(
      s.b,
      origin,
      tamperedOptions.cookie,
      {
        response: {
          ...tamperedAssertion,
          response: {
            ...tamperedAssertion.response,
            signature: b64url(tamperedSig),
          },
        },
      },
    );
    expect(tampered.response.status).toBe(401);
    expect(tampered.body).toMatchObject({
      code: "AUTHENTICATION_FAILED",
      message: "Authentication failed",
    });

    // Missing challenge cookie and consumed challenges.
    const noCookie = await verifyAuthentication(s.b, origin, undefined, {
      response: assertion,
    });
    expect(noCookie.response.status).toBe(400);
    expect(noCookie.body).toMatchObject({
      code: "CHALLENGE_NOT_FOUND",
      message: "Challenge not found",
    });

    // Challenge race: two concurrent verifications of one authentication
    // challenge cannot both mint a session.
    const raceOptions = await generateAuthOptions(s.a);
    const raceAssertion = authenticator.assert(raceOptions.body.challenge, {
      origin,
    });
    const raceCookie = `${raceOptions.cookie}`;
    const [raceA, raceB] = await Promise.all([
      verifyAuthentication(s.a, origin, raceCookie, {
        response: raceAssertion,
      }),
      verifyAuthentication(s.b, origin, raceCookie, {
        response: raceAssertion,
      }),
    ]);
    const raceStatuses = [raceA.response.status, raceB.response.status].sort();
    expect(raceStatuses).toEqual([200, 400]);
    const raceLoser = raceA.response.status === 400 ? raceA : raceB;
    expect(raceLoser.body.code).toBe("CHALLENGE_NOT_FOUND");

    // Registration challenge race: at most one passkey is stored.
    const regRaceOptions = await generateRegisterOptions(s.a, ownerLogin.cookie);
    const raceAuthenticator = createSoftwareAuthenticator(
      new URL(origin).hostname,
      "EdDSA",
    );
    const raceCredential = raceAuthenticator.register(
      regRaceOptions.body.challenge,
      { origin, transports: ["internal"] },
    );
    const regCookie = `${ownerLogin.cookie}; ${regRaceOptions.cookie}`;
    const [regA, regB] = await Promise.all([
      verifyRegistration(s.a, origin, regCookie, {
        response: raceCredential,
      }),
      verifyRegistration(s.b, origin, regCookie, {
        response: raceCredential,
      }),
    ]);
    expect([regA.response.status, regB.response.status].sort()).toEqual([
      200, 400,
    ]);
    const regLoser = regA.response.status === 400 ? regA : regB;
    expect(regLoser.body.code).toBe("CHALLENGE_NOT_FOUND");
    const racedRows = await rowsFor(
      s,
      "passkey",
      `"credentialID" = '${raceAuthenticator.id.replaceAll("'", "''")}'`,
    );
    expect(racedRows).toHaveLength(1);

    // Cross-ceremony challenge reuse is rejected before verification.
    const authChallengeForReg = await generateAuthOptions(s.a);
    const crossAuth = createSoftwareAuthenticator(
      new URL(origin).hostname,
      "ES256",
    );
    const crossRegCredential = crossAuth.register(
      authChallengeForReg.body.challenge,
      { origin, transports: ["internal"] },
    );
    const crossReg = await verifyRegistration(
      s.b,
      origin,
      `${ownerLogin.cookie}; ${authChallengeForReg.cookie}`,
      { response: crossRegCredential },
    );
    expect(crossReg.response.status).toBe(400);
    expect(crossReg.body.code).toBe("CHALLENGE_NOT_FOUND");

    const regChallengeForAuth = await generateRegisterOptions(
      s.a,
      ownerLogin.cookie,
    );
    const crossAuthAssertion = authenticator.assert(
      regChallengeForAuth.body.challenge,
      { origin },
    );
    const crossAuthVerify = await verifyAuthentication(
      s.b,
      origin,
      regChallengeForAuth.cookie,
      { response: crossAuthAssertion },
    );
    expect(crossAuthVerify.response.status).toBe(400);
    expect(crossAuthVerify.body.code).toBe("CHALLENGE_NOT_FOUND");

    // Invalid registration origin, RP ID, client data type, attestation and
    // unsupported algorithm are rejected as client errors without leaking the
    // challenge or storing credentials.
    const beforeRows = (await rowsFor(s, "passkey")).length;
    for (const variant of [
      { origin: "https://evil.example.test" },
      { clientData: { type: "webauthn.get", challenge: "wrong", origin, crossOrigin: false } },
      { fmt: "none-invalid-stmt" },
      { fmt: "unsupported-format" },
    ]) {
      const badAuth = createSoftwareAuthenticator(
        new URL(origin).hostname,
        "ES256",
      );
      const result = await registerSoftwarePasskey(
        s,
        s.a,
        ownerLogin.cookie,
        badAuth,
        variant,
      );
      expect(result.response.status, JSON.stringify(variant)).toBe(400);
      expect(result.body).toMatchObject({
        code: "FAILED_TO_VERIFY_REGISTRATION",
        message: "Failed to verify registration",
      });
    }
    const badRpAuth = createSoftwareAuthenticator("other.example.test", "ES256");
    const badRp = await registerSoftwarePasskey(
      s,
      s.a,
      ownerLogin.cookie,
      badRpAuth,
      {},
    );
    expect(badRp.response.status).toBe(400);
    expect(badRp.body.code).toBe("FAILED_TO_VERIFY_REGISTRATION");
    // Default verification allowlist excludes ES384.
    const es384 = createSoftwareAuthenticator(
      new URL(origin).hostname,
      "ES384",
    );
    const es384Result = await registerSoftwarePasskey(
      s,
      s.a,
      ownerLogin.cookie,
      es384,
      {},
    );
    expect(es384Result.response.status).toBe(400);
    expect(es384Result.body.code).toBe("FAILED_TO_VERIFY_REGISTRATION");
    // Default accepts ES512.
    const defaultEs512 = createSoftwareAuthenticator(
      new URL(origin).hostname,
      "ES512",
    );
    const defaultEs512Result = await registerSoftwarePasskey(
      s,
      s.b,
      ownerLogin.cookie,
      defaultEs512,
      { verifySide: s.a },
    );
    expect(defaultEs512Result.response.status).toBe(200);
    // Unsupported algorithm profile rejection is covered below; row count grew
    // only by the successful ES512 credential.
    expect((await rowsFor(s, "passkey")).length).toBe(beforeRows + 1);
  });

  await runPair(passkeyRequiredUvProfile, async (s) => {
    const origin = s.profile.origin;
    const owner = await signUp(s.a, origin, "uv");
    const login = await signIn(s.b, origin, owner.email, owner.password);
    const auth = createSoftwareAuthenticator(
      new URL(origin).hostname,
      "ES256",
    );
    const uvOptions = await generateRegisterOptions(s.a, login.cookie);
    expect(uvOptions.body.authenticatorSelection.userVerification).toBe(
      "required",
    );
    expect(uvOptions.body.authenticatorSelection.requireResidentKey).toBe(false);

    const withoutUvCredential = auth.register(uvOptions.body.challenge, {
      origin,
      userVerified: false,
      transports: ["internal"],
    });
    const rejectedRegistration = await verifyRegistration(
      s.b,
      origin,
      `${login.cookie}; ${uvOptions.cookie}`,
      { response: withoutUvCredential },
    );
    expect(rejectedRegistration.response.status).toBe(400);
    expect(rejectedRegistration.body.code).toBe(
      "FAILED_TO_VERIFY_REGISTRATION",
    );
    expect(await rowsFor(s, "passkey")).toHaveLength(0);

    const registered = await registerSoftwarePasskey(
      s,
      s.a,
      login.cookie,
      auth,
      { verifySide: s.b },
    );
    expect(registered.response.status).toBe(200);

    const authOptions = await generateAuthOptions(s.a);
    expect(authOptions.body.userVerification).toBe("required");
    const withoutUvAssertion = auth.assert(authOptions.body.challenge, {
      origin,
      userVerified: false,
    });
    const rejectedAuth = await verifyAuthentication(
      s.b,
      origin,
      authOptions.cookie,
      { response: withoutUvAssertion },
    );
    expect(rejectedAuth.response.status).toBe(400);
    expect(rejectedAuth.body).toMatchObject({
      code: "AUTHENTICATION_FAILED",
      message: "Authentication failed",
    });
    expect(
      setCookieEntry(rejectedAuth.response, "better-auth.session_token"),
    ).toBeUndefined();

    const okOptions = await generateAuthOptions(s.a);
    const okAssertion = auth.assert(okOptions.body.challenge, {
      origin,
      userVerified: true,
    });
    const okAuth = await verifyAuthentication(s.b, origin, okOptions.cookie, {
      response: okAssertion,
    });
    expect(okAuth.response.status, okAuth.text).toBe(200);
    expect(okAuth.body.user.id).toBe(owner.body.user.id);
  });
}, { timeout: 600_000 });

// ---------------------------------------------------------------------------
// Options, algorithms, attestation, extensions, flags and expiry/veto
// ---------------------------------------------------------------------------

it("passkey options algorithms attestation flags extensions expiry and veto", async () => {
  await runPair(passkeyAlgorithmsProfile, async (s) => {
    const origin = s.profile.origin;
    const owner = await signUp(s.a, origin, "alg");
    const login = await signIn(s.b, origin, owner.email, owner.password);
    const options = await generateRegisterOptions(s.a, login.cookie);
    expect(options.body.pubKeyCredParams).toEqual([
      { alg: -257, type: "public-key" },
      { alg: -36, type: "public-key" },
      { alg: -35, type: "public-key" },
    ]);
    for (const [alg, side] of [
      ["RS256", s.a],
      ["ES512", s.b],
      ["ES384", s.a],
    ] as const) {
      const authenticator = createSoftwareAuthenticator(
        new URL(origin).hostname,
        alg,
      );
      const registered = await registerSoftwarePasskey(
        s,
        side,
        login.cookie,
        authenticator,
        { verifySide: side === s.a ? s.b : s.a },
      );
      expect(registered.response.status, `${alg}: ${registered.text}`).toBe(
        200,
      );
      const authOptions = await generateAuthOptions(side);
      const assertion = authenticator.assert(authOptions.body.challenge, {
        origin,
      });
      const verified = await verifyAuthentication(
        side === s.a ? s.b : s.a,
        origin,
        authOptions.cookie,
        { response: assertion },
      );
      expect(verified.response.status, `${alg}: ${verified.text}`).toBe(200);
      expect(verified.body.user.id).toBe(owner.body.user.id);
    }
    const excluded = createSoftwareAuthenticator(
      new URL(origin).hostname,
      "ES256",
    );
    const rejected = await registerSoftwarePasskey(
      s,
      s.a,
      login.cookie,
      excluded,
      {},
    );
    expect(rejected.response.status).toBe(400);
    expect(rejected.body.code).toBe("FAILED_TO_VERIFY_REGISTRATION");
  });

  await runPair(passkeyOptionsProfile, async (s) => {
    const origin = s.profile.origin;
    const owner = await signUp(s.a, origin, "opts");
    const login = await signIn(s.b, origin, owner.email, owner.password);
    const customOrigin = "https://app.example.test";
    const secondOrigin = "https://admin.example.test";

    const options = await generateRegisterOptions(
      s.a,
      login.cookie,
      "?authenticatorAttachment=platform&name=Custom%20Name&context=ctx-1",
    );
    expect(options.response.status, options.text).toBe(200);
    expect(options.body.rp).toEqual({ name: "Example RP", id: "example.test" });
    expect(options.body.user.name).toBe("Custom Name");
    expect(options.body.user.displayName).toBe(owner.email);
    expect(options.body.authenticatorSelection).toMatchObject({
      residentKey: "required",
      requireResidentKey: true,
      userVerification: "required",
      authenticatorAttachment: "platform",
    });
    expect(options.body.extensions).toEqual({ uvm: true, credProps: true });
    const stored = JSON.parse(
      String((await findChallengeRow(s, options.body.challenge)).value),
    );
    expect(stored.context).toBe("ctx-1");
    const customCookie = setCookieEntry(
      options.response,
      "better-auth.custom-passkey",
    );
    expect(customCookie).toBeDefined();
    expect(customCookie).toContain("Max-Age=300");

    const badQuery = await generateRegisterOptions(
      s.a,
      login.cookie,
      "?authenticatorAttachment=usb",
    );
    expect(badQuery.response.status).toBe(400);
    expect(badQuery.body.code).toBe("VALIDATION_ERROR");
    expect(badQuery.body.message).toContain("authenticatorAttachment");

    const authOptions = await generateAuthOptions(s.b, login.cookie);
    expect(authOptions.body.userVerification).toBe("required");
    expect(authOptions.body.extensions).toEqual({
      prf: { eval: { first: "c3ludGhldGlj" } },
    });

    // Configured origins are used verbatim, including the second origin.
    const authenticator = createSoftwareAuthenticator("example.test", "ES256");
    const badOriginAuth = await registerSoftwarePasskey(
      s,
      s.a,
      login.cookie,
      authenticator,
      { origin: "https://evil.example.test" },
    );
    expect(badOriginAuth.response.status).toBe(400);
    expect(badOriginAuth.body.code).toBe("FAILED_TO_VERIFY_REGISTRATION");

    const first = await registerSoftwarePasskey(
      s,
      s.b,
      login.cookie,
      authenticator,
      { origin: customOrigin, verifySide: s.a },
    );
    expect(first.response.status, first.text).toBe(200);
    const secondAuth = createSoftwareAuthenticator("example.test", "EdDSA");
    const second = await registerSoftwarePasskey(
      s,
      s.a,
      login.cookie,
      secondAuth,
      { origin: secondOrigin, verifySide: s.b },
    );
    expect(second.response.status, second.text).toBe(200);

    // Backed-up/multi-device flags are stored; invalid flags fail closed.
    const multiAuth = createSoftwareAuthenticator("example.test", "ES256");
    const multi = await registerSoftwarePasskey(
      s,
      s.a,
      login.cookie,
      multiAuth,
      { origin: customOrigin, flagsExtra: 0x08 | 0x10 },
    );
    expect(multi.response.status, multi.text).toBe(200);
    expect(multi.body.deviceType).toBe("multiDevice");
    expect(multi.body.backedUp).toBe(true);
    const multiUnbackedAuth = createSoftwareAuthenticator(
      "example.test",
      "ES256",
    );
    const multiUnbacked = await registerSoftwarePasskey(
      s,
      s.b,
      login.cookie,
      multiUnbackedAuth,
      { origin: customOrigin, flagsExtra: 0x08 },
    );
    expect(multiUnbacked.response.status, multiUnbacked.text).toBe(200);
    expect(multiUnbacked.body.deviceType).toBe("multiDevice");
    expect(multiUnbacked.body.backedUp).toBe(false);
    const invalidFlagsAuth = createSoftwareAuthenticator(
      "example.test",
      "ES256",
    );
    const invalidFlags = await registerSoftwarePasskey(
      s,
      s.a,
      login.cookie,
      invalidFlagsAuth,
      { origin: customOrigin, flagsExtra: 0x10 },
    );
    expect(invalidFlags.response.status).toBe(400);
    expect(invalidFlags.body.code).toBe("FAILED_TO_VERIFY_REGISTRATION");

    // Attestation formats: none, packed self, packed x5c and fido-u2f pass;
    // unknown formats fail closed.
    const packedAuth = createSoftwareAuthenticator("example.test", "ES256");
    const packed = await registerSoftwarePasskey(
      s,
      s.a,
      login.cookie,
      packedAuth,
      { origin: customOrigin, fmt: "packed" },
    );
    expect(packed.response.status, packed.text).toBe(200);
    const packedX5cAuth = createSoftwareAuthenticator("example.test", "ES256");
    const packedX5c = await registerSoftwarePasskey(
      s,
      s.b,
      login.cookie,
      packedX5cAuth,
      { origin: customOrigin, fmt: "packed-x5c" },
    );
    expect(packedX5c.response.status, packedX5c.text).toBe(200);
    const u2fAuth = createSoftwareAuthenticator("example.test", "ES256");
    const u2f = await registerSoftwarePasskey(
      s,
      s.a,
      login.cookie,
      u2fAuth,
      { origin: customOrigin, fmt: "fido-u2f" },
    );
    expect(u2f.response.status, u2f.text).toBe(200);
    const badFmtAuth = createSoftwareAuthenticator("example.test", "ES256");
    const badFmt = await registerSoftwarePasskey(
      s,
      s.a,
      login.cookie,
      badFmtAuth,
      { origin: customOrigin, fmt: "unknown-attestation" },
    );
    expect(badFmt.response.status).toBe(400);
    expect(badFmt.body.code).toBe("FAILED_TO_VERIFY_REGISTRATION");
    const u2fNonZeroAaguid = createSoftwareAuthenticator("example.test", "ES256");
    const u2fBad = await registerSoftwarePasskey(
      s,
      s.b,
      login.cookie,
      u2fNonZeroAaguid,
      {
        origin: customOrigin,
        fmt: "fido-u2f",
        aaguid: fromHex("00000000000000000000000000000001"),
      },
    );
    expect(u2fBad.response.status).toBe(400);
    expect(u2fBad.body.code).toBe("FAILED_TO_VERIFY_REGISTRATION");

    // Extension data in authenticatorData is parsed (valid CBOR accepted,
    // malformed CBOR rejected).
    const extAuth = createSoftwareAuthenticator("example.test", "ES256");
    const extCredential = extAuth.register(
      (
        await generateRegisterOptions(s.a, login.cookie)
      ).body.challenge,
      {
        origin: customOrigin,
        transports: ["internal"],
        extensions: encodeCbor(new Map<number | string, CborValue>([["credProps", new Map([["rk", true]])]])),
      },
    );
    const extOptions = await generateRegisterOptions(s.a, login.cookie);
    const extCredential2 = extAuth.register(extOptions.body.challenge, {
      origin: customOrigin,
      transports: ["internal"],
      extensions: encodeCbor(new Map<number | string, CborValue>([["credProps", new Map([["rk", true]])]])),
    });
    void extCredential;
    const extRegistered = await verifyRegistration(
      s.b,
      origin,
      `${login.cookie}; ${extOptions.cookie}`,
      { response: extCredential2 },
    );
    expect(extRegistered.response.status, extRegistered.text).toBe(200);

    // Challenge expiry and veto.
    const expiredOptions = await generateRegisterOptions(s.a, login.cookie);
    await s.db.query(
      'UPDATE "verification" SET "expiresAt" = $1 WHERE "identifier" = $2',
      [new Date(Date.now() - 60_000).toISOString(), cookieToken(setCookieEntry(expiredOptions.response, "better-auth.custom-passkey"))],
    );
    const expiredAuth = createSoftwareAuthenticator("example.test", "ES256");
    const expiredCredential = expiredAuth.register(
      expiredOptions.body.challenge,
      { origin: customOrigin, transports: ["internal"] },
    );
    const expired = await verifyRegistration(
      s.b,
      origin,
      `${login.cookie}; ${expiredOptions.cookie}`,
      { response: expiredCredential },
    );
    expect(expired.response.status).toBe(400);
    expect(expired.body.code).toBe("CHALLENGE_NOT_FOUND");
  });

  await runPair(passkeyVetoProfile, async (s) => {
    const origin = s.profile.origin;
    const owner = await signUp(s.a, origin, "veto");
    const login = await signIn(s.b, origin, owner.email, owner.password);
    const sideEmits = (side: Side): boolean => {
      const kind = side === s.a ? s.pairing.a : s.pairing.b;
      if (kind === "upstream") return true;
      return s.pairing.bloodMode === "embedded";
    };
    const registerOptions = await generateRegisterOptions(s.a, login.cookie);
    if (sideEmits(s.a)) {
      expect(registerOptions.response.status).toBe(500);
      expect(registerOptions.body).toMatchObject({
        code: "FAILED_TO_CREATE_VERIFICATION",
        message: "Unable to create verification",
      });
      expect(registerOptions.cookie).toBe("");
      expect(
        registerOptions.response.headers.getSetCookie().some((entry) =>
          entry.includes("passkey"),
        ),
      ).toBe(false);
    } else {
      expect(registerOptions.response.status).toBe(200);
    }
    const authOptions = await generateAuthOptions(s.b);
    if (sideEmits(s.b)) {
      expect(authOptions.response.status).toBe(500);
      expect(authOptions.body).toMatchObject({
        code: "FAILED_TO_CREATE_VERIFICATION",
        message: "Unable to create verification",
      });
      expect(
        authOptions.response.headers.getSetCookie().some((entry) =>
          entry.includes("passkey"),
        ),
      ).toBe(false);
    } else {
      expect(authOptions.response.status).toBe(200);
    }
  });
}, { timeout: 900_000 });

// ---------------------------------------------------------------------------
// User resolution, linking, session authority and naming
// ---------------------------------------------------------------------------

it("passkey user resolution linking session authority naming and failures", async () => {
  await runPair(passkeyResolveEmailProfile, async (s) => {
    const origin = s.profile.origin;
    const resolverUser = await signUp(s.a, origin, "resolve");
    // Replace email with the deterministic resolver address.
    await s.db.query('UPDATE "user" SET "email" = $1 WHERE "id" = $2', [
      "passkey-resolve@example.test",
      resolverUser.body.user.id,
    ]);
    const noSessionOptions = await generateRegisterOptions(s.a);
    expect(noSessionOptions.response.status, noSessionOptions.text).toBe(200);
    expect(noSessionOptions.body.user.name).toBe("Passkey resolve");
    expect(noSessionOptions.body.user.displayName).toBe("Passkey resolve");
    const stored = JSON.parse(
      String((await findChallengeRow(s, noSessionOptions.body.challenge)).value),
    );
    expect(stored.userData).toEqual({
      id: resolverUser.body.user.id,
      name: "Passkey resolve",
      displayName: "Passkey resolve",
    });
    expect(stored.registrationSource).toEqual({ type: "resolver" });

    const authenticator = createSoftwareAuthenticator(
      new URL(origin).hostname,
      "ES256",
    );
    const registered = await verifyRegistration(
      s.b,
      origin,
      noSessionOptions.cookie,
      {
        response: authenticator.register(noSessionOptions.body.challenge, {
          origin,
          transports: ["internal"],
        }),
      },
    );
    expect(registered.response.status, registered.text).toBe(200);
    expect(registered.body.userId).toBe(resolverUser.body.user.id);

    // A signed-in session that differs from the challenge user is rejected.
    const other = await signUp(s.a, origin, "resolve-other");
    const otherLogin = await signIn(s.b, origin, other.email, other.password);
    const mismatchOptions = await generateRegisterOptions(s.a);
    const mismatchAuth = createSoftwareAuthenticator(
      new URL(origin).hostname,
      "ES256",
    );
    const mismatchCredential = mismatchAuth.register(
      mismatchOptions.body.challenge,
      { origin, transports: ["internal"] },
    );
    const mismatch = await verifyRegistration(
      s.b,
      origin,
      `${otherLogin.cookie}; ${mismatchOptions.cookie}`,
      { response: mismatchCredential },
    );
    expect(mismatch.response.status).toBe(401);
    expect(mismatch.body).toMatchObject({
      code: "YOU_ARE_NOT_ALLOWED_TO_REGISTER_THIS_PASSKEY",
      message: "You are not allowed to register this passkey",
    });

    // Session-backed optional registration binds the challenge to a digest of
    // the session token and rejects after session revocation.
    const sessionOptions = await generateRegisterOptions(
      s.a,
      otherLogin.cookie,
    );
    expect(sessionOptions.response.status, sessionOptions.text).toBe(200);
    const sessionRow = JSON.parse(
      String((await findChallengeRow(s, sessionOptions.body.challenge)).value),
    );
    expect(sessionRow.registrationSource?.type).toBe("session");
    expect(sessionRow.registrationSource?.tokenHash).toMatch(
      /^[A-Za-z0-9_-]{43}$/,
    );
    // The stored source hash matches the presented session's token digest and
    // never contains the raw session token.
    const sessionRows = await rowsFor(
      s,
      "session",
      `"userId" = '${other.body.user.id.replaceAll("'", "''")}'`,
    );
    const signedValue = decodeURIComponent(
      otherLogin.sessionCookie.slice(otherLogin.sessionCookie.indexOf("=") + 1),
    );
    const otherSessionToken = signedValue.slice(0, signedValue.lastIndexOf("."));
    expect(sessionRows.some((row) => row.token === otherSessionToken)).toBe(true);
    expect(JSON.stringify(sessionRow)).not.toContain(otherSessionToken);
    expect(sessionRow.registrationSource.tokenHash).toBe(
      createHash("sha256").update(otherSessionToken).digest("base64url"),
    );
    await s.db.query('DELETE FROM "session" WHERE "userId" = $1', [
      other.body.user.id,
    ]);
    const revokedAuth = createSoftwareAuthenticator(
      new URL(origin).hostname,
      "ES256",
    );
    const revokedCredential = revokedAuth.register(
      sessionOptions.body.challenge,
      { origin, transports: ["internal"] },
    );
    const revoked = await verifyRegistration(
      s.b,
      origin,
      `${otherLogin.cookie}; ${sessionOptions.cookie}`,
      { response: revokedCredential },
    );
    expect(revoked.response.status).toBe(401);
    expect(revoked.body).toMatchObject({
      code: "SESSION_REQUIRED",
      message: "Passkey registration requires an authenticated session",
    });
    expect(
      await rowsFor(
        s,
        "passkey",
        `"credentialID" = '${revokedAuth.id.replaceAll("'", "''")}'`,
      ),
    ).toHaveLength(0);
  });

  await runPair(passkeyResolveIdProfile, async (s) => {
    const origin = s.profile.origin;
    await s.db.query(
      'INSERT INTO "user" ("id", "name", "email", "emailVerified", "image", "createdAt", "updatedAt") VALUES ($1, $2, $3, false, NULL, $4, $4)',
      [
        "passkey-resolve-id-user",
        "Resolved By Id",
        "resolved-id@example.test",
        new Date().toISOString(),
      ],
    );
    const options = await generateRegisterOptions(s.a);
    expect(options.response.status, options.text).toBe(200);
    expect(options.body.user.name).toBe("Resolved By Id");
    expect(options.body.user.displayName).toBe("Resolved By Id");
    const stored = JSON.parse(
      String((await findChallengeRow(s, options.body.challenge)).value),
    );
    expect(stored.userData).toEqual({
      id: "passkey-resolve-id-user",
      name: "Resolved By Id",
      displayName: "Resolved By Id",
    });
    const authenticator = createSoftwareAuthenticator(
      new URL(origin).hostname,
      "ES256",
    );
    const registered = await verifyRegistration(
      s.b,
      origin,
      options.cookie,
      {
        response: authenticator.register(options.body.challenge, {
          origin,
          transports: ["internal"],
        }),
      },
    );
    expect(registered.response.status, registered.text).toBe(200);
    expect(registered.body.userId).toBe("passkey-resolve-id-user");
  });

  await runPair(passkeyResolveNoneProfile, async (s) => {
    const missingResolver = await generateRegisterOptions(s.a);
    expect(missingResolver.response.status).toBe(400);
    expect(missingResolver.body).toMatchObject({
      code: "RESOLVE_USER_REQUIRED",
      message:
        "Passkey registration requires either an authenticated session or a resolveUser callback when requireSession is false",
    });
  });

  await runPair(passkeyAfterNameProfile, async (s) => {
    const origin = s.profile.origin;
    const owner = await signUp(s.a, origin, "after-name");
    const login = await signIn(s.b, origin, owner.email, owner.password);
    const fallbackAuth = createSoftwareAuthenticator(
      new URL(origin).hostname,
      "ES256",
    );
    const fallback = await registerSoftwarePasskey(
      s,
      s.a,
      login.cookie,
      fallbackAuth,
      {},
    );
    expect(fallback.response.status, fallback.text).toBe(200);
    expect(fallback.body.name).toBe("Fallback Passkey Name");
    const whitespaceAuth = createSoftwareAuthenticator(
      new URL(origin).hostname,
      "ES256",
    );
    const whitespace = await registerSoftwarePasskey(
      s,
      s.b,
      login.cookie,
      whitespaceAuth,
      { name: "   " },
    );
    expect(whitespace.response.status, whitespace.text).toBe(200);
    expect(whitespace.body.name).toBe("Fallback Passkey Name");
    const explicitAuth = createSoftwareAuthenticator(
      new URL(origin).hostname,
      "ES256",
    );
    const explicit = await registerSoftwarePasskey(
      s,
      s.a,
      login.cookie,
      explicitAuth,
      { name: "Explicit Name" },
    );
    expect(explicit.response.status, explicit.text).toBe(200);
    expect(explicit.body.name).toBe("Explicit Name");
  });

  await runPair(passkeyAfterMismatchProfile, async (s) => {
    const origin = s.profile.origin;
    const owner = await signUp(s.a, origin, "after-mismatch");
    const login = await signIn(s.b, origin, owner.email, owner.password);
    const auth = createSoftwareAuthenticator(
      new URL(origin).hostname,
      "ES256",
    );
    const mismatch = await registerSoftwarePasskey(
      s,
      s.a,
      login.cookie,
      auth,
      {},
    );
    expect(mismatch.response.status).toBe(401);
    expect(mismatch.body).toMatchObject({
      code: "YOU_ARE_NOT_ALLOWED_TO_REGISTER_THIS_PASSKEY",
      message: "You are not allowed to register this passkey",
    });
    expect(await rowsFor(s, "passkey")).toHaveLength(0);
  });

  await runPair(passkeyAfterFailProfile, async (s) => {
    const origin = s.profile.origin;
    await signUp(s.a, origin, "after-fail");
    await s.db.query('UPDATE "user" SET "email" = $1', [
      "passkey-resolve@example.test",
    ]);
    const options = await generateRegisterOptions(s.a);
    expect(options.response.status).toBe(200);
    const auth = createSoftwareAuthenticator(
      new URL(origin).hostname,
      "ES256",
    );
    const failed = await verifyRegistration(
      s.b,
      origin,
      options.cookie,
      {
        response: auth.register(options.body.challenge, {
          origin,
          transports: ["internal"],
        }),
      },
    );
    expect(failed.response.status).toBe(500);
    expect(failed.body).toMatchObject({
      code: "FAILED_TO_VERIFY_REGISTRATION",
      message: "Failed to verify registration",
    });
    expect(await rowsFor(s, "passkey")).toHaveLength(0);
  });

  await runPair(passkeyPreAuthCreateProfile, async (s) => {
    const origin = s.profile.origin;
    const options = await generateRegisterOptions(s.a);
    expect(options.response.status, options.text).toBe(200);
    expect(options.body.user).toEqual({
      id: expect.any(String),
      name: "pending@example.test",
      displayName: "Pending User",
    });
    const auth = createSoftwareAuthenticator(
      new URL(origin).hostname,
      "ES256",
    );
    const credential = auth.register(options.body.challenge, {
      origin,
      transports: ["internal"],
    });
    const created = await verifyRegistration(s.b, origin, options.cookie, {
      response: credential,
      createSession: true,
    });
    expect(created.response.status, created.text).toBe(200);
    expect(created.body.credentialID).toBe(auth.id);
    expect(created.body.session.userId).toBe(created.body.user.id);
    expect(created.body.user.email).toBe("passkey-first@example.test");
    expect(created.body.user.name).toBe("Passkey First");
    const sessionCookie = setCookieEntry(
      created.response,
      "better-auth.session_token",
    );
    expect(sessionCookie).toBeDefined();
    const sessionRead = await fetchJson(s.a, "/get-session", {
      cookie: cookiesFromResponse(created.response),
    });
    expect(sessionRead.response.status).toBe(200);
    expect(sessionRead.body.user.id).toBe(created.body.user.id);
    const users = await rowsFor(s, "user");
    expect(users.some((row) => row.email === "passkey-first@example.test")).toBe(
      true,
    );
    const passkeyRows = await rowsFor(s, "passkey");
    expect(passkeyRows).toHaveLength(1);
    expect(passkeyRows[0]!.userId).toBe(created.body.user.id);
  });

  await runPair(passkeyAuthAfterFailProfile, async (s) => {
    const origin = s.profile.origin;
    const owner = await signUp(s.a, origin, "auth-after-fail");
    const login = await signIn(s.b, origin, owner.email, owner.password);
    const auth = createSoftwareAuthenticator(
      new URL(origin).hostname,
      "ES256",
    );
    const registered = await registerSoftwarePasskey(
      s,
      s.a,
      login.cookie,
      auth,
      {},
    );
    expect(registered.response.status).toBe(200);
    const options = await generateAuthOptions(s.a);
    const assertion = auth.assert(options.body.challenge, { origin });
    const failed = await verifyAuthentication(s.b, origin, options.cookie, {
      response: assertion,
    });
    expect(failed.response.status).toBe(400);
    expect(failed.body).toMatchObject({
      code: "AUTHENTICATION_FAILED",
      message: "Authentication failed",
    });
    expect(
      setCookieEntry(failed.response, "better-auth.session_token"),
    ).toBeUndefined();
  });
}, { timeout: 900_000 });

// ---------------------------------------------------------------------------
// Mapped, UUID, serial and configured schema plus CLI parity
// ---------------------------------------------------------------------------

it("passkey mapped UUID serial configured schema and CLI parity", async () => {
  const runSchemaTool = async (s: Pair): Promise<void> => {
    const schemaTool = await ensureSchemaTool();
    const configPath = join(
      "/tmp/opencode",
      `passkey-schema-${randomBytes(6).toString("hex")}.toml`,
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

  await runPair(passkeyMappedProfile, async (s) => {
    const schema = s.profile.schema;
    await s.db.query(
      `ALTER TABLE "${schema}"."app_passkey" ADD COLUMN "legacy_extra" text DEFAULT 'keep'`,
    );
    const origin = s.profile.origin;
    const owner = await signUp(s.a, origin, "mapped");
    const login = await signIn(s.b, origin, owner.email, owner.password);
    const auth = createSoftwareAuthenticator(
      new URL(origin).hostname,
      "ES256",
    );
    const registered = await registerSoftwarePasskey(
      s,
      s.a,
      login.cookie,
      auth,
      { name: "Mapped Key", verifySide: s.b },
    );
    expect(registered.response.status, registered.text).toBe(200);
    expect(registered.body.id).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i,
    );
    const rows = await rowsFor(s, "app_passkey", "", schema);
    expect(rows).toHaveLength(1);
    const row = rows[0]! as Record<string, unknown>;
    expect(row.id).toBe(registered.body.id);
    expect(row.label).toBe("Mapped Key");
    expect(String(row.public_key).length).toBeGreaterThan(0);
    expect(row.user_id).toBe(owner.body.user.id);
    expect(row.credential_id).toBe(auth.id);
    expect(Number(row.sign_count)).toBe(0);
    expect(row.device_type).toBe("singleDevice");
    expect(row.backed_up).toBe(false);
    expect(row.transports).toBe("internal");
    expect(row.created_at).not.toBeNull();
    expect(row.aaguid).toBe("00000000-0000-0000-0000-000000000000");
    expect(row.legacy_extra).toBe("keep");
    const listed = await listPasskeys(s.a, login.cookie);
    expect(listed.response.status).toBe(200);
    expect(listed.body[0].id).toBe(registered.body.id);
    const updated = await updatePasskey(
      s.a,
      origin,
      login.cookie,
      { id: registered.body.id, name: "Mapped Renamed" },
    );
    expect(updated.response.status, JSON.stringify(updated.body)).toBe(200);
    expect(updated.body.passkey.name).toBe("Mapped Renamed");
    const authOptions = await generateAuthOptions(s.b, login.cookie);
    const assertion = auth.assert(authOptions.body.challenge, { origin });
    const verified = await verifyAuthentication(
      s.a,
      origin,
      `${login.cookie}; ${authOptions.cookie}`,
      { response: assertion },
    );
    expect(verified.response.status, verified.text).toBe(200);
    expect(verified.body.user.id).toBe(owner.body.user.id);
    await runSchemaTool(s);
  });

  for (const [profile, pattern] of [
    [passkeySerialProfile, /^\d+$/],
    [passkeyConfiguredProfile, /^cfg_passkey-\d+$/],
  ] as const) {
    await runPair(profile, async (s) => {
      const origin = s.profile.origin;
      const authSide = profile.id === "passkey-configured" ? s.b : s.a;
      const otherSide = authSide === s.a ? s.b : s.a;
      const owner = await signUp(authSide, origin, `schema-${profile.id}`);
      const login = await signIn(authSide, origin, owner.email, owner.password);
      const auth = createSoftwareAuthenticator(
        new URL(origin).hostname,
        "ES256",
      );
      const registered = await registerSoftwarePasskey(
        s,
        authSide,
        login.cookie,
        auth,
        { verifySide: authSide },
      );
      expect(registered.response.status, registered.text).toBe(200);
      expect(String(registered.body.id)).toMatch(pattern);
      const rows = await rowsFor(
        s,
        "passkey",
        `"id" = '${String(registered.body.id).replaceAll("'", "''")}'`,
      );
      expect(rows).toHaveLength(1);
      const listed = await listPasskeys(otherSide, login.cookie);
      expect(listed.response.status).toBe(200);
      expect(listed.body).toHaveLength(1);
      expect(listed.body[0].id).toBe(registered.body.id);
      const authOptions = await generateAuthOptions(otherSide, login.cookie);
      const assertion = auth.assert(authOptions.body.challenge, { origin });
      const verified = await verifyAuthentication(
        authSide,
        origin,
        `${login.cookie}; ${authOptions.cookie}`,
        { response: assertion },
      );
      expect(verified.response.status, verified.text).toBe(200);
      expect(verified.body.user.id).toBe(owner.body.user.id);
      await runSchemaTool(s);
    });
  }
}, { timeout: 900_000 });

// ---------------------------------------------------------------------------
// Disabled sibling, config/TOML validation and startup rejection
// ---------------------------------------------------------------------------

it("passkey disabled sibling config TOML validation and startup rejection", async () => {
  await runPair(passkeyDisabledProfile, async (s) => {
    const origin = s.profile.origin;
    const created = await signUp(s.a, origin, "disabled");
    const login = await signIn(s.b, origin, created.email, created.password);
    for (const [side, method, path, body] of [
      [s.a, "GET", "/passkey/generate-register-options", undefined],
      [s.b, "POST", "/passkey/verify-registration", {}],
      [s.a, "GET", "/passkey/generate-authenticate-options", undefined],
      [s.b, "POST", "/passkey/verify-authentication", {}],
      [s.a, "GET", "/passkey/list-user-passkeys", undefined],
      [s.b, "POST", "/passkey/update-passkey", {}],
      [s.a, "POST", "/passkey/delete-passkey", {}],
    ] as const) {
      const response =
        method === "GET"
          ? await getWithHeaders(side, path, { cookie: login.cookie })
          : await postJson(side, origin, path, body ?? {}, {
              cookie: login.cookie,
            });
      expect(response.status, path).toBe(404);
    }
    const tables = await s.db.query(
      `SELECT table_name FROM information_schema.tables WHERE table_schema = 'public' ORDER BY table_name`,
    );
    expect(
      (tables.rows as Array<{ table_name: string }>).map(
        (row) => row.table_name,
      ),
    ).toEqual(["account", "session", "user", "verification"]);
    const rendered = renderBloodHostConfig(s.profile);
    expect(rendered).toContain("passkey = false");
    expect(rendered).not.toContain("[auth.passkey]");
    for (const side of [s.a, s.b]) {
      const inventory = (await directOp(side, "registry.inventory", {})) as {
        features: string[];
        operations: Array<{ id: string }>;
      };
      expect(inventory.features).not.toContain("passkey");
      for (const operation of [
        "generatePasskeyRegistrationOptions",
        "generatePasskeyAuthenticationOptions",
        "verifyPasskeyRegistration",
        "verifyPasskeyAuthentication",
        "listPasskeys",
        "deletePasskey",
        "updatePasskey",
      ]) {
        expect(
          inventory.operations.some((entry) => entry.id === operation),
          operation,
        ).toBe(false);
      }
    }
  });

  const rendered = renderBloodHostConfig(passkeyProfile);
  expect(rendered).toContain("passkey = true");
  expect(rendered).toContain("[auth.passkey]");
  expect(rendered).toContain("enabled = true");
  expect(rendered).not.toContain(passkeyProfile.keys.secret);
  const standalone = renderBloodHostConfig(passkeyProfile, {
    includeProbeFixtures: false,
  });
  expect(standalone).toContain("[auth.passkey]");
  expect(standalone).not.toContain(passkeyProfile.keys.secret);
  const optionsRendered = renderBloodHostConfig(passkeyOptionsProfile);
  expect(optionsRendered).toContain('rp_id = "example.test"');
  expect(optionsRendered).toContain('rp_name = "Example RP"');
  expect(optionsRendered).toContain(
    'origins = ["https://app.example.test","https://admin.example.test"]',
  );
  expect(optionsRendered).toContain('cookie_name = "custom-passkey"');
  expect(optionsRendered).toContain('authenticator_attachment = "platform"');
  expect(optionsRendered).toContain('resident_key = "required"');
  expect(optionsRendered).toContain("require_resident_key = true");
  expect(optionsRendered).toContain('user_verification = "required"');
  expect(optionsRendered).toContain("registration_extensions_json = ");
  expect(optionsRendered).toContain("authentication_extensions_json = ");
  const algorithmsRendered = renderBloodHostConfig(passkeyAlgorithmsProfile);
  expect(algorithmsRendered).toContain(
    "supported_algorithm_ids = [-257,-36,-35]",
  );
  const resolveRendered = renderBloodHostConfig(passkeyResolveEmailProfile);
  expect(resolveRendered).toContain("require_session = false");
  expect(resolveRendered).toContain("resolve_user_json = ");
  const afterRendered = renderBloodHostConfig(passkeyAfterNameProfile);
  expect(afterRendered).toContain("after_verification_json = ");
  const mappedRendered = renderBloodHostConfig(passkeyMappedProfile);
  expect(mappedRendered).toContain('model = "passkey"');
  expect(mappedRendered).toContain('table = "app_passkey"');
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
    { ...passkeyProfile, passkey: { unknown: true } },
    { ...passkeyProfile, passkey: { rpID: "" } },
    { ...passkeyProfile, passkey: { rpID: 1 } },
    { ...passkeyProfile, passkey: { rpName: "" } },
    { ...passkeyProfile, passkey: { origin: 1 } },
    { ...passkeyProfile, passkey: { origin: new Array(17).fill("https://a.test") } },
    { ...passkeyProfile, passkey: { origin: "https://a.test\n" } },
    { ...passkeyProfile, passkey: { authenticatorSelection: { unknown: true } } },
    { ...passkeyProfile, passkey: { authenticatorSelection: { authenticatorAttachment: "usb" } } },
    { ...passkeyProfile, passkey: { authenticatorSelection: { residentKey: "sometimes" } } },
    { ...passkeyProfile, passkey: { authenticatorSelection: { userVerification: "sometimes" } } },
    { ...passkeyProfile, passkey: { authenticatorSelection: { requireResidentKey: "yes" } } },
    { ...passkeyProfile, passkey: { advanced: { unknown: true } } },
    { ...passkeyProfile, passkey: { advanced: { webAuthnChallengeCookie: "" } } },
    { ...passkeyProfile, passkey: { advanced: { webAuthnChallengeCookie: "bad name" } } },
    { ...passkeyProfile, passkey: { registration: { unknown: true } } },
    { ...passkeyProfile, passkey: { registration: { requireSession: "no" } } },
    { ...passkeyProfile, passkey: { registration: { resolveUser: () => ({ id: "x", name: "x" }) } } },
    { ...passkeyProfile, passkey: { registration: { resolveUser: { kind: "unknown" } } } },
    { ...passkeyProfile, passkey: { registration: { resolveUser: { kind: "fixed", id: "x", name: "x", extra: true } } } },
    { ...passkeyProfile, passkey: { registration: { afterVerification: () => ({ name: "x" }) } } },
    { ...passkeyProfile, passkey: { registration: { afterVerification: { extra: true } } } },
    { ...passkeyProfile, passkey: { registration: { afterVerification: { fail: "yes" } } } },
    { ...passkeyProfile, passkey: { registration: { afterVerification: { createUser: { name: "x" } } } } },
    { ...passkeyProfile, passkey: { registration: { extensions: [] } } },
    { ...passkeyProfile, passkey: { registration: { extensions: { fn: () => 1 } } } },
    { ...passkeyProfile, passkey: { authentication: { unknown: true } } },
    { ...passkeyProfile, passkey: { authentication: { afterVerification: () => {} } } },
    { ...passkeyProfile, passkey: { authentication: { afterVerification: { fail: "yes" } } } },
    { ...passkeyProfile, passkey: { schema: { passkey: { modelName: "bad name" } } } },
    { ...passkeyProfile, passkey: { schema: { passkey: { fields: { nope: "col" } } } } },
    { ...passkeyProfile, passkey: { schema: { passkey: { fields: { publicKey: "bad col" } } } } },
  ] as Profile[]) {
    expectBothReject(candidate);
  }
  expectBothReject(
    {
      ...passkeyProfile,
      passkey: { registration: { supportedAlgorithmIDs: [] } },
    },
    /supportedAlgorithmIDs/,
  );
  expectBothReject(
    {
      ...passkeyProfile,
      passkey: { registration: { supportedAlgorithmIDs: [-7, -7] } },
    },
    /supportedAlgorithmIDs/,
  );
  expectBothReject(
    {
      ...passkeyProfile,
      passkey: { registration: { supportedAlgorithmIDs: [-47] } },
    },
    /supportedAlgorithmIDs/,
  );

  const hosts = await ensureBloodHosts();
  const startupSecret = "synthetic-passkey-startup-secret-0123456789abcdef";
  const startupDbPassword = "synthetic-passkey-db-password";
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
    const directory = await mkdtemp("/tmp/opencode/passkey-startup-");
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
        "passkey = false",
        "",
        "[auth.passkey]",
        "enabled = true",
      ]),
      code: "invalid_config",
    },
    {
      label: "unknown passkey key",
      text: startupToml([
        "passkey = true",
        "",
        "[auth.passkey]",
        "unknownKey = true",
      ]),
      code: "unknown_config_key",
    },
    {
      label: "unsupported algorithm",
      text: startupToml([
        "passkey = true",
        "",
        "[auth.passkey]",
        "enabled = true",
        "supported_algorithm_ids = [-47]",
      ]),
      code: "invalid_config",
    },
    {
      label: "duplicate algorithm",
      text: startupToml([
        "passkey = true",
        "",
        "[auth.passkey]",
        "enabled = true",
        "supported_algorithm_ids = [-7, -7]",
      ]),
      code: "invalid_config",
    },
    {
      label: "empty algorithm list",
      text: startupToml([
        "passkey = true",
        "",
        "[auth.passkey]",
        "enabled = true",
        "supported_algorithm_ids = []",
      ]),
      code: "invalid_config",
    },
    {
      label: "invalid user verification",
      text: startupToml([
        "passkey = true",
        "",
        "[auth.passkey]",
        "enabled = true",
        'user_verification = "sometimes"',
      ]),
      code: "invalid_config",
    },
    {
      label: "invalid resident key",
      text: startupToml([
        "passkey = true",
        "",
        "[auth.passkey]",
        "enabled = true",
        'resident_key = "sometimes"',
      ]),
      code: "invalid_config",
    },
    {
      label: "invalid attachment",
      text: startupToml([
        "passkey = true",
        "",
        "[auth.passkey]",
        "enabled = true",
        'authenticator_attachment = "usb"',
      ]),
      code: "invalid_config",
    },
    {
      label: "invalid resolve user kind",
      text: startupToml([
        "passkey = true",
        "",
        "[auth.passkey]",
        "enabled = true",
        'resolve_user_json = "{\\"kind\\":\\"unknown\\"}"',
      ]),
      code: "invalid_config",
    },
    {
      label: "invalid resolve user extra field",
      text: startupToml([
        "passkey = true",
        "",
        "[auth.passkey]",
        "enabled = true",
        'resolve_user_json = "{\\"kind\\":\\"fixed\\",\\"id\\":\\"u\\",\\"name\\":\\"n\\",\\"extra\\":true}"',
      ]),
      code: "invalid_config",
    },
    {
      label: "invalid after verification json",
      text: startupToml([
        "passkey = true",
        "",
        "[auth.passkey]",
        "enabled = true",
        'after_verification_json = "{\\"extra\\":true}"',
      ]),
      code: "invalid_config",
    },
    {
      label: "invalid extensions json",
      text: startupToml([
        "passkey = true",
        "",
        "[auth.passkey]",
        "enabled = true",
        'registration_extensions_json = "[]"',
      ]),
      code: "invalid_config",
    },
    {
      label: "origin and origins both set",
      text: startupToml([
        "passkey = true",
        "",
        "[auth.passkey]",
        "enabled = true",
        'origin = "https://a.test"',
        'origins = ["https://b.test"]',
      ]),
      code: "invalid_config",
    },
    {
      label: "invalid cookie name",
      text: startupToml([
        "passkey = true",
        "",
        "[auth.passkey]",
        "enabled = true",
        'cookie_name = "bad name"',
      ]),
      code: "invalid_config",
    },
    {
      label: "disabled feature with passkey model",
      text: startupToml([
        "passkey = false",
        "",
        "[[auth.models]]",
        'model = "passkey"',
        'table = "passkey"',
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
}, { timeout: 900_000 });

// ---------------------------------------------------------------------------
// Typed facades, direct probes, isolation and registry metadata
// ---------------------------------------------------------------------------

it("passkey typed facades direct probes isolation and registry metadata", async () => {
  await runPair(passkeyProfile, async (s) => {
    const origin = s.profile.origin;
    const owner = await signUp(s.a, origin, "facade");
    const login = await signIn(s.b, origin, owner.email, owner.password);
    const auth = createSoftwareAuthenticator(
      new URL(origin).hostname,
      "ES256",
    );

    const regOptionsFacade = await passkeyFacade(
      s.a,
      "generatePasskeyRegistrationOptions",
      { cookie: login.cookie },
    );
    expect(regOptionsFacade.ok, JSON.stringify(regOptionsFacade)).toBe(true);
    expect(regOptionsFacade.status).toBe(200);
    expect(regOptionsFacade.value.challenge).toMatch(/^[A-Za-z0-9_-]{43}$/);
    const regOptionsDirect = await passkeyDirect(
      s.b,
      "generatePasskeyRegistrationOptions",
      { cookie: login.cookie },
    );
    expect(regOptionsDirect.ok, JSON.stringify(regOptionsDirect)).toBe(true);
    expect(regOptionsDirect.value.challenge).toBeTypeOf("string");
    expect(
      regOptionsDirect.headers?.some(
        ([name, value]) =>
          name === "content-type" && value.includes("application/json"),
      ),
    ).toBe(true);

    // Facade registration using the HTTP-issued challenge cookie.
    const httpOptions = await generateRegisterOptions(s.a, login.cookie);
    const credential = auth.register(httpOptions.body.challenge, {
      origin,
      transports: ["internal"],
    });
    const verifyRegFacade = await passkeyFacade(
      s.b,
      "verifyPasskeyRegistration",
      {
        cookie: `${login.cookie}; ${httpOptions.cookie}`,
        body: { response: credential, name: "Facade Key" },
      },
    );
    expect(verifyRegFacade.ok, JSON.stringify(verifyRegFacade)).toBe(true);
    expect(verifyRegFacade.status).toBe(200);
    expect(verifyRegFacade.value.name).toBe("Facade Key");
    expect(verifyRegFacade.value.credentialID).toBe(auth.id);

    const verifyRegValidation = await passkeyFacade(
      s.a,
      "verifyPasskeyRegistration",
      { cookie: login.cookie, body: {} },
    );
    expect(verifyRegValidation.ok).toBe(false);
    expect(verifyRegValidation.status).toBe(400);
    expect(verifyRegValidation.code).toBe("VALIDATION_ERROR");
    expect(verifyRegValidation.message).toBe(
      "[body.response] Invalid input: expected nonoptional, received undefined",
    );

    const listFacade = await passkeyFacade(s.a, "listPasskeys", {
      cookie: login.cookie,
    });
    expect(listFacade.ok).toBe(true);
    expect(listFacade.value).toHaveLength(1);
    expect(listFacade.value[0].id).toBe(verifyRegFacade.value.id);
    const listDirect = await passkeyDirect(s.b, "listPasskeys", {
      cookie: login.cookie,
    });
    expect(listDirect.ok).toBe(true);
    expect(listDirect.value).toHaveLength(1);
    const listUnauthorized = await passkeyFacade(s.a, "listPasskeys", {});
    expect(listUnauthorized.ok).toBe(false);
    expect(listUnauthorized.status).toBe(401);
    expect(listUnauthorized.code).toBe("UNAUTHORIZED");

    const updateFacade = await passkeyFacade(s.b, "updatePasskey", {
      cookie: login.cookie,
      body: { id: verifyRegFacade.value.id, name: "Facade Renamed" },
    });
    expect(updateFacade.ok).toBe(true);
    expect(updateFacade.value.passkey.name).toBe("Facade Renamed");
    const updateDirect = await passkeyDirect(s.a, "updatePasskey", {
      cookie: login.cookie,
      body: { id: verifyRegFacade.value.id, name: "Direct Renamed" },
    });
    expect(updateDirect.ok).toBe(true);
    expect(updateDirect.value.passkey.name).toBe("Direct Renamed");
    const updateInvalid = await passkeyFacade(s.a, "updatePasskey", {
      cookie: login.cookie,
      body: { id: verifyRegFacade.value.id, name: "   " },
    });
    expect(updateInvalid.ok).toBe(false);
    expect(updateInvalid.status).toBe(400);
    expect(updateInvalid.code).toBe("VALIDATION_ERROR");

    const authOptionsFacade = await passkeyFacade(
      s.b,
      "generatePasskeyAuthenticationOptions",
      {},
    );
    expect(authOptionsFacade.ok).toBe(true);
    expect(authOptionsFacade.value.challenge).toBeTypeOf("string");
    const authOptionsDirect = await passkeyDirect(
      s.a,
      "generatePasskeyAuthenticationOptions",
      { cookie: login.cookie },
    );
    expect(authOptionsDirect.ok).toBe(true);
    expect(authOptionsDirect.value.allowCredentials).toHaveLength(1);

    const httpAuthOptions = await generateAuthOptions(s.a);
    const assertion = auth.assert(httpAuthOptions.body.challenge, { origin });
    const verifyAuthFacade = await passkeyFacade(
      s.b,
      "verifyPasskeyAuthentication",
      {
        cookie: httpAuthOptions.cookie,
        body: { response: assertion },
      },
    );
    expect(verifyAuthFacade.ok, JSON.stringify(verifyAuthFacade)).toBe(true);
    expect(verifyAuthFacade.value.user.id).toBe(owner.body.user.id);
    const verifyAuthDirect = await passkeyDirect(
      s.a,
      "verifyPasskeyAuthentication",
      { body: { response: assertion } },
    );
    expect(verifyAuthDirect.ok).toBe(false);
    expect(verifyAuthDirect.status).toBe(400);
    expect(verifyAuthDirect.code).toBe("CHALLENGE_NOT_FOUND");

    const deleteFacade = await passkeyFacade(s.a, "deletePasskey", {
      cookie: login.cookie,
      body: { id: verifyRegFacade.value.id },
    });
    expect(deleteFacade.ok).toBe(true);
    expect(deleteFacade.value).toEqual({ status: true });

    // Private probe operations are never mounted on public HTTP.
    for (const operation of [
      "passkey.facade.generatePasskeyRegistrationOptions",
      "passkey.direct.generatePasskeyRegistrationOptions",
      "passkey.facade.verifyPasskeyRegistration",
      "passkey.direct.verifyPasskeyAuthentication",
      "passkey.facade.listPasskeys",
      "passkey.direct.deletePasskey",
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
      for (const [id, method, path] of [
        ["generatePasskeyRegistrationOptions", "GET", "/passkey/generate-register-options"],
        ["verifyPasskeyRegistration", "POST", "/passkey/verify-registration"],
        ["generatePasskeyAuthenticationOptions", "GET", "/passkey/generate-authenticate-options"],
        ["verifyPasskeyAuthentication", "POST", "/passkey/verify-authentication"],
        ["listPasskeys", "GET", "/passkey/list-user-passkeys"],
        ["deletePasskey", "POST", "/passkey/delete-passkey"],
        ["updatePasskey", "POST", "/passkey/update-passkey"],
      ] as const) {
        expect(byId.get(id)?.path, id).toBe(path);
        expect(byId.get(id)?.method, id).toBe(method);
        expect(byId.get(id)?.visibility, id).toBe("public");
      }
      expect(
        summary.operations.some((op) => op.id.startsWith("passkey.")),
      ).toBe(false);
      if (bloodSide !== null && side === bloodSide) {
        expect(summary.features).toContain("passkey");
      }
    }
  });
}, { timeout: 600_000 });
