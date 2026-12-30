import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { expect, it } from "bun:test";
import { renderBloodHostConfig } from "../harness/blood.js";
import { seedAuthenticatedUserForSide } from "../harness/fast-seed.js";
import { runPair, scenario, type Pair, type Side } from "../harness/pair.js";
import { ensureBloodHosts, ensureSchemaTool } from "../harness/probes.js";
import { referenceProfile, type Profile } from "../harness/profile.js";
import { record } from "../harness/trace.js";
import {
  siweAddressFromPrivateKey,
  siweSignMessage,
} from "../harness/siwe-wallet.js";
import {
  SIWE_ENS_WALLET_PRIVATE_KEY,
  siweAnonymousFalseProfile,
  siweBlockedProfile,
  siweConfiguredProfile,
  siweDisabledProfile,
  siweEffectsProfile,
  siweEmailDomainProfile,
  siweEnsProfile,
  siweInvalidNonceProfile,
  siweMappedProfile,
  siweProfile,
  siweSerialProfile,
  siweVetoProfile,
} from "../profiles/siwe.js";

const KEY_ONE =
  "0x0000000000000000000000000000000000000000000000000000000000000001";
const KEY_TWO =
  "0x0000000000000000000000000000000000000000000000000000000000000002";
const ADDRESS_ONE = siweAddressFromPrivateKey(KEY_ONE);
const ADDRESS_TWO = siweAddressFromPrivateKey(KEY_TWO);
const SECP256K1_N =
  0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;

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

async function siweDirect(
  side: Side,
  operation: string,
  input: object,
): Promise<DirectEnvelope> {
  return (await directOp(side, `siwe.direct.${operation}`, input)) as DirectEnvelope;
}

async function siweFacade(
  side: Side,
  operation: string,
  input: object,
): Promise<DirectEnvelope> {
  return (await directOp(side, `siwe.facade.${operation}`, input)) as DirectEnvelope;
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

function sessionCookieFromResponse(response: Response): string {
  const entry = response.headers
    .getSetCookie()
    .find((value) => value.startsWith("better-auth.session_token="));
  if (!entry) throw new Error("session cookie missing");
  return entry.split(";")[0]!;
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

function sqlText(value: string): string {
  return `'${value.replaceAll("'", "''")}'`;
}

function buildSiweMessage(input: {
  domain: string;
  address: string;
  chainId: number | string;
  nonce: string;
  statement?: string;
  issuedAt?: string;
  expirationTime?: string;
  notBefore?: string;
  requestId?: string;
  resources?: string[];
  uri?: string;
  version?: string;
}): string {
  let message =
    `${input.domain} wants you to sign in with your Ethereum account:\n` +
    `${input.address}\n\n` +
    `${input.statement ?? "Sign in."}\n\n` +
    `URI: ${input.uri ?? `https://${input.domain}`}\n` +
    `Version: ${input.version ?? "1"}\n` +
    `Chain ID: ${input.chainId}\n` +
    `Nonce: ${input.nonce}\n` +
    `Issued At: ${input.issuedAt ?? "2024-01-01T00:00:00.000Z"}`;
  if (input.expirationTime) {
    message += `\nExpiration Time: ${input.expirationTime}`;
  }
  if (input.notBefore) {
    message += `\nNot Before: ${input.notBefore}`;
  }
  if (input.requestId) {
    message += `\nRequest ID: ${input.requestId}`;
  }
  if (input.resources && input.resources.length > 0) {
    message += `\nResources:`;
    for (const resource of input.resources) {
      message += `\n- ${resource}`;
    }
  }
  return message;
}

function profileDomain(s: Pair): string {
  return s.profile.siwe?.domain ?? "example.com";
}

async function nonceFrom(
  side: Side,
  origin: string,
  path = "/siwe/nonce",
): Promise<string> {
  const response = await postJson(side, origin, path, {});
  expect(response.status).toBe(200);
  const body = (await response.json()) as { nonce: string };
  expect(body.nonce).toMatch(/^[A-Za-z0-9]{8,250}$/);
  return body.nonce;
}

async function verifySigned(
  side: Side,
  origin: string,
  message: string,
  signature: string,
  email?: string,
): Promise<Response> {
  return await postJson(side, origin, "/siwe/verify", {
    message,
    signature,
    ...(email !== undefined ? { email } : {}),
  });
}

async function verifyFresh(
  s: Pair,
  side: Side,
  input: {
    privateKey?: string;
    address?: string;
    chainId?: number | string;
    domain?: string;
    email?: string;
    noncePath?: string;
    overrides?: Partial<Parameters<typeof buildSiweMessage>[0]>;
  } = {},
): Promise<{ response: Response; body: any; nonce: string }> {
  const origin = s.profile.origin;
  const privateKey = input.privateKey ?? KEY_ONE;
  const address = input.address ?? siweAddressFromPrivateKey(privateKey);
  const nonce = await nonceFrom(side, origin, input.noncePath);
  const message = buildSiweMessage({
    domain: input.domain ?? profileDomain(s),
    address,
    chainId: input.chainId ?? 1,
    nonce,
    ...(input.overrides ?? {}),
  });
  const signature = siweSignMessage(message, privateKey);
  const response = await verifySigned(
    side,
    origin,
    message,
    signature,
    input.email,
  );
  let body: any = null;
  const text = await response.clone().text();
  if (text.length > 0) {
    try {
      body = JSON.parse(text);
    } catch {
      body = text;
    }
  }
  return { response, body, nonce };
}

async function getSession(
  side: Side,
  cookie: string,
): Promise<any> {
  const response = await getWithHeaders(side, "/get-session", { cookie });
  expect(response.status).toBe(200);
  return await response.json();
}

async function signUp(
  side: Side,
  origin: string,
  label: string,
): Promise<{
  email: string;
  password: string;
  body: { user: { id: string; email: string } };
  cookie: string;
}> {
  const email = uniqueEmail(label);
  const seeded = await seedAuthenticatedUserForSide(side, {
    label,
    name: `SIWE ${label}`,
    email,
  });
  if (seeded) {
    return {
      email: seeded.email,
      password: seeded.password,
      body: { user: { id: seeded.userId, email: seeded.email } },
      cookie: seeded.cookie,
    };
  }
  const password = syntheticPassword();
  const response = await postJson(side, origin, "/sign-up/email", {
    name: `SIWE ${label}`,
    email,
    password,
  });
  expect(response.status).toBe(200);
  const body = (await response.json()) as {
    user: { id: string; email: string };
  };
  return { email, password, body, cookie: cookiesFromResponse(response) };
}

function flipSignatureByte(signature: string, byteIndex: number, value: number): string {
  const raw = Buffer.from(signature.slice(2), "hex");
  raw[byteIndex] = value;
  return `0x${raw.toString("hex")}`;
}

function highSMalleated(signature: string): string {
  const raw = Buffer.from(signature.slice(2), "hex");
  const r = raw.subarray(0, 32);
  const s = BigInt(`0x${raw.subarray(32, 64).toString("hex")}`);
  const v = raw[64]!;
  const high = SECP256K1_N - s;
  const out = Buffer.alloc(65);
  r.copy(out, 0);
  out.write(high.toString(16).padStart(64, "0"), 32, "hex");
  out[64] = v === 27 ? 28 : 27;
  return `0x${out.toString("hex")}`;
}

function disposableWallet(): { privateKey: string; address: string } {
  const privateKey = `0x${randomBytes(32).toString("hex")}`;
  return { privateKey, address: siweAddressFromPrivateKey(privateKey) };
}

function sideEmitsEffects(s: Pair, side: Side): boolean {
  const kind = side === s.a ? s.pairing.a : s.pairing.b;
  if (kind === "upstream") return true;
  return s.pairing.bloodMode === "embedded";
}

function sideLabel(s: Pair, side: Side): "a" | "b" {
  return side === s.a ? "a" : "b";
}

// ---------------------------------------------------------------------------
// Required scenario: single wallet login
// ---------------------------------------------------------------------------

scenario("siwe", async (s: Pair) => {
  const origin = s.profile.origin;
  const wallet = disposableWallet();
  const nonce = await nonceFrom(s.a, origin);
  const message = buildSiweMessage({
    domain: profileDomain(s),
    address: wallet.address,
    chainId: 1,
    nonce,
  });
  const signature = siweSignMessage(message, wallet.privateKey);

  const firstResponse = await postJson(s.b, origin, "/siwe/verify", {
    message,
    signature,
  });
  expect(firstResponse.status).toBe(200);
  const first = (await firstResponse.json()) as {
    token?: string;
    success?: boolean;
    user?: { id: string; walletAddress: string; chainId: number };
  };
  expect(first.success).toBe(true);
  expect(first.user?.walletAddress).toBe(wallet.address);
  expect(first.user?.chainId).toBe(1);
  expect(typeof first.token).toBe("string");

  const replay = await postJson(s.a, origin, "/siwe/verify", {
    message,
    signature,
  });
  expect(replay.status).toBe(401);
});

// ---------------------------------------------------------------------------
// Nonce paths, message binding, replay/races, signature and time checks
// ---------------------------------------------------------------------------

it(
  "siwe nonce paths binding replay races signatures time and wallet mapping",
  async () => {
    await runPair(siweProfile, async (s) => {
      const origin = s.profile.origin;
      const domain = profileDomain(s);

      // Both nonce endpoints issue 17-char alphanumeric nonces with a
      // siwe:<nonce> verification row expiring in 15 minutes.
      for (const path of ["/siwe/nonce", "/siwe/get-nonce"] as const) {
        const nonce = await nonceFrom(s.a, origin, path);
        expect(nonce).toMatch(/^[A-Za-z0-9]{17}$/);
        const rows = await rowsFor(
          s,
          "verification",
          `"identifier" = ${sqlText(`siwe:${nonce}`)}`,
        );
        expect(rows).toHaveLength(1);
        expect(rows[0]!.value).toBe(nonce);
        const expiresMs = Date.parse(String(rows[0]!.expiresAt));
        const deltaMs = expiresMs - Date.now();
        expect(deltaMs).toBeGreaterThan(14 * 60 * 1000);
        expect(deltaMs).toBeLessThan(16 * 60 * 1000);
      }
      const emptyBody = await s.a.request("/siwe/nonce", {
        method: "POST",
        credentials: "omit",
        headers: { origin },
      });
      expect(emptyBody.status).toBe(200);
      for (const [path, body] of [
        ["/siwe/nonce", { walletAddress: ADDRESS_ONE, chainId: 1 }],
        ["/siwe/get-nonce", { chainId: 1 }],
        ["/siwe/nonce", { unexpected: true }],
      ] as const) {
        const rejected = await postJson(s.a, origin, path, body);
        expect(rejected.status, `${path} ${JSON.stringify(body)}`).toBe(400);
        const error = (await rejected.json()) as { code?: string };
        expect(error.code).toBe("VALIDATION_ERROR");
      }

      // Successful login creates user, walletAddress, account and session;
      // get-session resolves the session and placeholder email.
      const first = await verifyFresh(s, s.a);
      expect(first.response.status, JSON.stringify(first.body)).toBe(200);
      expect(first.body.success).toBe(true);
      expect(first.body.user.walletAddress).toBe(ADDRESS_ONE);
      expect(first.body.user.chainId).toBe(1);
      expect(typeof first.body.token).toBe("string");
      const sessionCookie = sessionCookieFromResponse(first.response);
      expect(sessionCookie).toContain("better-auth.session_token=");
      const session = await getSession(s.b, sessionCookie);
      expect(session.user.id).toBe(first.body.user.id);
      expect(session.user.email).toBe(
        `${ADDRESS_ONE.toLowerCase()}@siwe.placeholder.invalid`,
      );
      expect(session.session.token).toBe(first.body.token);
      expect(
        (await getWithHeaders(s.a, "/get-session", {})).status,
      ).toBe(200);
      const noCookie = await getWithHeaders(s.b, "/get-session", {});
      expect((await noCookie.json()) as any).toBeNull();

      const walletRows = await rowsFor(
        s,
        "walletAddress",
        `"address" = ${sqlText(ADDRESS_ONE)}`,
      );
      expect(walletRows).toHaveLength(1);
      expect(walletRows[0]!.userId).toBe(first.body.user.id);
      expect(Number(walletRows[0]!.chainId)).toBe(1);
      expect(walletRows[0]!.isPrimary).toBe(true);
      const accountRows = await rowsFor(
        s,
        "account",
        `"userId" = ${sqlText(String(first.body.user.id))}`,
      );
      expect(accountRows).toHaveLength(1);
      expect(accountRows[0]!.providerId).toBe("siwe");
      expect(accountRows[0]!.accountId).toBe(`${ADDRESS_ONE}:1`);

      // Replaying the consumed nonce fails with the pinned error code.
      const replayNonce = first.nonce;
      const replayMessage = buildSiweMessage({
        domain,
        address: ADDRESS_ONE,
        chainId: 1,
        nonce: replayNonce,
      });
      const replay = await verifySigned(
        s.b,
        origin,
        replayMessage,
        siweSignMessage(replayMessage, KEY_ONE),
      );
      expect(replay.status).toBe(401);
      expect(((await replay.json()) as any).code).toBe(
        "UNAUTHORIZED_INVALID_OR_EXPIRED_NONCE",
      );

      // Second login with the same wallet+chain reuses the user and creates
      // no duplicate wallet/account rows.
      const second = await verifyFresh(s, s.b);
      expect(second.response.status, JSON.stringify(second.body)).toBe(200);
      expect(second.body.user.id).toBe(first.body.user.id);
      expect(
        await rowsFor(s, "walletAddress", `"address" = ${sqlText(ADDRESS_ONE)}`),
      ).toHaveLength(1);
      expect(
        await rowsFor(
          s,
          "account",
          `"accountId" = ${sqlText(`${ADDRESS_ONE}:1`)}`,
        ),
      ).toHaveLength(1);

      // Same address on another chain maps to the same user with a
      // non-primary wallet row and a second siwe account.
      const polygon = await verifyFresh(s, s.a, { chainId: 137 });
      expect(polygon.response.status, JSON.stringify(polygon.body)).toBe(200);
      expect(polygon.body.user.id).toBe(first.body.user.id);
      expect(polygon.body.user.chainId).toBe(137);
      const bothChains = await rowsFor(
        s,
        "walletAddress",
        `"address" = ${sqlText(ADDRESS_ONE)}`,
      );
      expect(bothChains).toHaveLength(2);
      const chainOne = bothChains.find((row) => Number(row.chainId) === 1)!;
      const chainPolygon = bothChains.find((row) => Number(row.chainId) === 137)!;
      expect(chainOne.isPrimary).toBe(true);
      expect(chainPolygon.isPrimary).toBe(false);
      expect(chainPolygon.userId).toBe(chainOne.userId);
      expect(
        await rowsFor(
          s,
          "account",
          `"accountId" = ${sqlText(`${ADDRESS_ONE}:137`)}`,
        ),
      ).toHaveLength(1);

      // Lowercase and uppercase address spellings canonicalize to the
      // checksummed stored address and reuse the existing user.
      const lower = await verifyFresh(s, s.a, {
        address: ADDRESS_ONE.toLowerCase(),
      });
      expect(lower.response.status, JSON.stringify(lower.body)).toBe(200);
      expect(lower.body.user.walletAddress).toBe(ADDRESS_ONE);
      expect(lower.body.user.id).toBe(first.body.user.id);
      const upper = await verifyFresh(s, s.b, {
        address: `0x${ADDRESS_ONE.slice(2).toUpperCase()}`,
      });
      expect(upper.response.status, JSON.stringify(upper.body)).toBe(200);
      expect(upper.body.user.walletAddress).toBe(ADDRESS_ONE);
      expect(upper.body.user.id).toBe(first.body.user.id);
      expect(
        await rowsFor(s, "walletAddress", `"address" = ${sqlText(ADDRESS_ONE)}`),
      ).toHaveLength(2);

      // Both nonce paths can complete verification.
      const aliasLogin = await verifyFresh(s, s.a, {
        noncePath: "/siwe/get-nonce",
        chainId: 137,
      });
      expect(aliasLogin.response.status, JSON.stringify(aliasLogin.body)).toBe(
        200,
      );
      expect(aliasLogin.body.user.id).toBe(first.body.user.id);

      // Malformed messages and invalid nonce formats are rejected before
      // consumption; the valid server nonce remains redeemable.
      const keptNonce = await nonceFrom(s.a, origin);
      for (const badMessage of [
        "invalid_message",
        buildSiweMessage({
          domain,
          address: ADDRESS_ONE,
          chainId: 1,
          nonce: "abc1234",
        }),
        buildSiweMessage({
          domain,
          address: ADDRESS_ONE,
          chainId: 1,
          nonce: "bad-nonce-value",
        }),
        buildSiweMessage({
          domain,
          address: ADDRESS_ONE,
          chainId: 1,
          nonce: "A".repeat(251),
        }),
        "Approve transfer of 1 ETH",
      ]) {
        const bad = await verifySigned(
          s.a,
          origin,
          badMessage,
          siweSignMessage(badMessage, KEY_ONE),
        );
        expect(bad.status, badMessage.slice(0, 60)).toBe(401);
        expect(((await bad.json()) as any).code).toBe(
          "UNAUTHORIZED_SIWE_MESSAGE_MISMATCH",
        );
      }
      const stillRedeemable = await verifySigned(
        s.b,
        origin,
        buildSiweMessage({
          domain,
          address: ADDRESS_ONE,
          chainId: 1,
          nonce: keptNonce,
        }),
        siweSignMessage(
          buildSiweMessage({
            domain,
            address: ADDRESS_ONE,
            chainId: 1,
            nonce: keptNonce,
          }),
          KEY_ONE,
        ),
      );
      expect(stillRedeemable.status).toBe(200);

      // Invalid address, chain and domain are checked after nonce
      // consumption (each uses a fresh nonce).
      for (const badInput of [
        { overrides: { address: "invalid" } },
        { chainId: 0 },
        { domain: "other.example.com" },
      ]) {
        const invalidField = await verifyFresh(s, s.a, badInput);
        expect(invalidField.response.status).toBe(401);
        expect(invalidField.body.code).toBe(
          "UNAUTHORIZED_SIWE_MESSAGE_MISMATCH",
        );
      }

      // A valid nonce format with the wrong case is not found and does not
      // consume the original row.
      const caseNonce = "CaseSensitiveNonce1";
      const caseRows = await rowsFor(
        s,
        "verification",
        `"identifier" = ${sqlText(`siwe:${caseNonce}`)}`,
      );
      expect(caseRows).toHaveLength(0);
      const wrongCaseMessage = buildSiweMessage({
        domain,
        address: ADDRESS_ONE,
        chainId: 1,
        nonce: caseNonce,
      });
      const wrongCase = await verifySigned(
        s.a,
        origin,
        wrongCaseMessage,
        siweSignMessage(wrongCaseMessage, KEY_ONE),
      );
      expect(wrongCase.status).toBe(401);
      expect(((await wrongCase.json()) as any).code).toBe(
        "UNAUTHORIZED_INVALID_OR_EXPIRED_NONCE",
      );

      // Nonce 8 and 250 character boundaries are accepted when the row exists.
      for (const boundaryNonce of ["AbCdEf12", "B".repeat(250)]) {
        await s.db.query(
          `INSERT INTO "verification" ("id", "identifier", "value", "expiresAt", "createdAt", "updatedAt") VALUES ($1,$2,$3,$4,$5,$6)`,
          [
            `synthetic-${randomBytes(8).toString("hex")}`,
            `siwe:${boundaryNonce}`,
            boundaryNonce,
            new Date(Date.now() + 60_000).toISOString(),
            new Date().toISOString(),
            new Date().toISOString(),
          ],
        );
        const boundaryWallet = disposableWallet();
        const boundaryMessage = buildSiweMessage({
          domain,
          address: boundaryWallet.address,
          chainId: 1,
          nonce: boundaryNonce,
        });
        const boundary = await verifySigned(
          s.b,
          origin,
          boundaryMessage,
          siweSignMessage(boundaryMessage, boundaryWallet.privateKey),
        );
        expect(boundary.status, boundaryNonce.slice(0, 12)).toBe(200);
      }

      // Missing nonce field is a mismatch; unknown valid nonce is consumed
      // as invalid/expired.
      const noNonceMessage = buildSiweMessage({
        domain,
        address: ADDRESS_ONE,
        chainId: 1,
        nonce: "",
      }).replace("Nonce: \n", "");
      const noNonce = await verifySigned(
        s.a,
        origin,
        noNonceMessage,
        siweSignMessage(noNonceMessage, KEY_ONE),
      );
      expect(noNonce.status).toBe(401);
      expect(((await noNonce.json()) as any).code).toBe(
        "UNAUTHORIZED_SIWE_MESSAGE_MISMATCH",
      );
      const unknownNonceMessage = buildSiweMessage({
        domain,
        address: ADDRESS_ONE,
        chainId: 1,
        nonce: "UnknownNonce1234",
      });
      const unknownNonce = await verifySigned(
        s.a,
        origin,
        unknownNonceMessage,
        siweSignMessage(unknownNonceMessage, KEY_ONE),
      );
      expect(unknownNonce.status).toBe(401);
      expect(((await unknownNonce.json()) as any).code).toBe(
        "UNAUTHORIZED_INVALID_OR_EXPIRED_NONCE",
      );

      // Expired verification row is rejected and deleted.
      const expiredNonce = "ExpiredNonce1234";
      await s.db.query(
        `INSERT INTO "verification" ("id", "identifier", "value", "expiresAt", "createdAt", "updatedAt") VALUES ($1,$2,$3,$4,$5,$6)`,
        [
          `synthetic-${randomBytes(8).toString("hex")}`,
          `siwe:${expiredNonce}`,
          expiredNonce,
          new Date(Date.now() - 1000).toISOString(),
          new Date(Date.now() - 20 * 60 * 1000).toISOString(),
          new Date(Date.now() - 20 * 60 * 1000).toISOString(),
        ],
      );
      const expiredMessage = buildSiweMessage({
        domain,
        address: ADDRESS_ONE,
        chainId: 1,
        nonce: expiredNonce,
      });
      const expiredResponse = await verifySigned(
        s.b,
        origin,
        expiredMessage,
        siweSignMessage(expiredMessage, KEY_ONE),
      );
      expect(expiredResponse.status).toBe(401);
      expect(((await expiredResponse.json()) as any).code).toBe(
        "UNAUTHORIZED_INVALID_OR_EXPIRED_NONCE",
      );
      expect(
        await rowsFor(
          s,
          "verification",
          `"identifier" = ${sqlText(`siwe:${expiredNonce}`)}`,
        ),
      ).toHaveLength(0);

      // Signed time bounds: expired expirationTime and future notBefore are
      // rejected; old issuedAt is parsed but not gated (matching pinned
      // upstream); unparseable dates are ignored.
      const expiredMsg = await verifyFresh(s, s.a, {
        overrides: { expirationTime: "2020-01-01T00:00:00.000Z" },
      });
      expect(expiredMsg.response.status).toBe(401);
      expect(expiredMsg.body.code).toBe("UNAUTHORIZED_SIWE_MESSAGE_EXPIRED");
      const futureNbf = await verifyFresh(s, s.a, {
        overrides: { notBefore: "2999-01-01T00:00:00.000Z" },
      });
      expect(futureNbf.response.status).toBe(401);
      expect(futureNbf.body.code).toBe(
        "UNAUTHORIZED_SIWE_MESSAGE_NOT_YET_VALID",
      );
      const oldIssued = await verifyFresh(s, s.a, {
        overrides: { issuedAt: "2020-01-01T00:00:00.000Z" },
      });
      expect(oldIssued.response.status, JSON.stringify(oldIssued.body)).toBe(
        200,
      );
      const badDates = await verifyFresh(s, s.a, {
        overrides: {
          expirationTime: "not-a-date",
          notBefore: "also-not-a-date",
        },
      });
      expect(badDates.response.status, JSON.stringify(badDates.body)).toBe(200);

      // Domain normalization strips scheme/path and lowercases; extra fields,
      // CRLF lines, statement colons and request/resources are tolerated.
      const normalized = await verifyFresh(s, s.a, {
        domain: `https://${domain.toUpperCase()}/some/path`,
        overrides: {
          statement: "Sign in: with a colon",
          requestId: "req-123",
          resources: ["https://example.com/a", "ipfs://b"],
        },
      });
      expect(normalized.response.status, JSON.stringify(normalized.body)).toBe(
        200,
      );
      const crlfNonce = await nonceFrom(s.a, origin);
      const crlfMessage = buildSiweMessage({
        domain,
        address: ADDRESS_ONE,
        chainId: 1,
        nonce: crlfNonce,
      }).replaceAll("\n", "\r\n");
      const crlf = await verifySigned(
        s.b,
        origin,
        crlfMessage,
        siweSignMessage(crlfMessage, KEY_ONE),
      );
      expect(crlf.status).toBe(200);

      // Nonce is consumed before signature verification: a failed signature
      // burns the nonce, and the retry reports invalid/expired nonce.
      const burnNonce = await nonceFrom(s.a, origin);
      const burnMessage = buildSiweMessage({
        domain,
        address: ADDRESS_ONE,
        chainId: 1,
        nonce: burnNonce,
      });
      const wrongKeySig = siweSignMessage(burnMessage, KEY_TWO);
      const burned = await verifySigned(s.b, origin, burnMessage, wrongKeySig);
      expect(burned.status).toBe(401);
      expect(((await burned.json()) as any).message).toBe(
        "Unauthorized: Invalid SIWE signature",
      );
      expect(
        await rowsFor(
          s,
          "verification",
          `"identifier" = ${sqlText(`siwe:${burnNonce}`)}`,
        ),
      ).toHaveLength(0);
      const burnedRetry = await verifySigned(
        s.a,
        origin,
        burnMessage,
        siweSignMessage(burnMessage, KEY_ONE),
      );
      expect(burnedRetry.status).toBe(401);
      expect(((await burnedRetry.json()) as any).code).toBe(
        "UNAUTHORIZED_INVALID_OR_EXPIRED_NONCE",
      );

      // Invalid signature variants all fail closed (each with a fresh nonce).
      for (const mutate of [
        (sig: string) => sig.slice(0, -4),
        (sig: string) => "0x" + "zz" + sig.slice(4),
        (sig: string) => flipSignatureByte(sig, 64, 29),
        (sig: string) => highSMalleated(sig),
        (sig: string) =>
          `0x${"00".repeat(32)}${sig.slice(66)}`,
      ]) {
        const nonce = await nonceFrom(s.a, origin);
        const message = buildSiweMessage({
          domain,
          address: ADDRESS_ONE,
          chainId: 1,
          nonce,
        });
        const validSig = siweSignMessage(message, KEY_ONE);
        const invalid = await verifySigned(
          s.b,
          origin,
          message,
          mutate(validSig),
        );
        expect(invalid.status).toBe(401);
      }
      // v normalized to 0/1 is accepted.
      {
        const nonce = await nonceFrom(s.a, origin);
        const message = buildSiweMessage({
          domain,
          address: ADDRESS_ONE,
          chainId: 1,
          nonce,
        });
        const validSig = siweSignMessage(message, KEY_ONE);
        const v = Number.parseInt(validSig.slice(-2), 16);
        const normalizedSig = validSig.slice(0, -2) + (v === 27 ? "00" : "01");
        const accepted = await verifySigned(
          s.b,
          origin,
          message,
          normalizedSig,
        );
        expect(accepted.status, await accepted.clone().text()).toBe(200);
      }

      // Concurrent verification of the same nonce yields exactly one winner.
      const raceWallet = disposableWallet();
      const raceNonce = await nonceFrom(s.a, origin);
      const raceMessage = buildSiweMessage({
        domain,
        address: raceWallet.address,
        chainId: 1,
        nonce: raceNonce,
      });
      const raceSignature = siweSignMessage(raceMessage, raceWallet.privateKey);
      const [raceA, raceB] = await Promise.all([
        verifySigned(s.a, origin, raceMessage, raceSignature),
        verifySigned(s.b, origin, raceMessage, raceSignature),
      ]);
      const raceResponses: Array<{ response: Response; body: any }> = [
        { response: raceA, body: await raceA.json() },
        { response: raceB, body: await raceB.json() },
      ];
      const winners = raceResponses.filter(
        (entry) => entry.response.status === 200 && entry.body.success === true,
      );
      const losers = raceResponses.filter(
        (entry) => entry.response.status === 401,
      );
      expect(winners).toHaveLength(1);
      expect(losers).toHaveLength(1);
      expect(
        await rowsFor(
          s,
          "walletAddress",
          `"address" = ${sqlText(raceWallet.address)}`,
        ),
      ).toHaveLength(1);
      const raceSessions = await rowsFor(
        s,
        "session",
        `"userId" = ${sqlText(String(winners[0]!.body.user.id))}`,
      );
      expect(raceSessions).toHaveLength(1);

      // Account insert failure rolls back the user and wallet rows and maps
      // to the generic 401 without leaking internals.
      const accountFailureWallet = disposableWallet();
      await s.db.query(
        `CREATE OR REPLACE FUNCTION siwe_fail_account() RETURNS trigger AS $$
         BEGIN
           IF NEW."providerId" = 'siwe' THEN
             RAISE EXCEPTION 'synthetic account failure';
           END IF;
           RETURN NEW;
         END;
         $$ LANGUAGE plpgsql`,
      );
      await s.db.query(
        `CREATE TRIGGER siwe_fail_account_trg BEFORE INSERT ON "account"
         FOR EACH ROW EXECUTE FUNCTION siwe_fail_account()`,
      );
      try {
        const failedAccount = await verifyFresh(s, s.a, {
          privateKey: accountFailureWallet.privateKey,
        });
        expect(failedAccount.response.status).toBe(401);
        expect(failedAccount.body).toEqual({
          message: "Something went wrong. Please try again later.",
          status: 401,
        });
        expect(
          await rowsFor(
            s,
            "walletAddress",
            `"address" = ${sqlText(accountFailureWallet.address)}`,
          ),
        ).toHaveLength(0);
        expect(
          await rowsFor(
            s,
            "user",
            `"email" = ${sqlText(`${accountFailureWallet.address.toLowerCase()}@siwe.placeholder.invalid`)}`,
          ),
        ).toHaveLength(0);
      } finally {
        await s.db.query(
          `DROP TRIGGER IF EXISTS siwe_fail_account_trg ON "account"`,
        );
        await s.db.query(`DROP FUNCTION IF EXISTS siwe_fail_account()`);
      }

      // Session insert failure returns the generic 401 and leaks no SQL
      // details or session row.
      const sessionFailureWallet = disposableWallet();
      await s.db.query(
        `CREATE OR REPLACE FUNCTION siwe_fail_session() RETURNS trigger AS $$
         BEGIN
           RAISE EXCEPTION 'relation "session" does not exist';
         END;
         $$ LANGUAGE plpgsql`,
      );
      await s.db.query(
        `CREATE TRIGGER siwe_fail_session_trg BEFORE INSERT ON "session"
         FOR EACH ROW EXECUTE FUNCTION siwe_fail_session()`,
      );
      try {
        const failedSession = await verifyFresh(s, s.b, {
          privateKey: sessionFailureWallet.privateKey,
        });
        expect(failedSession.response.status).toBe(401);
        expect(failedSession.body).toEqual({
          message: "Something went wrong. Please try again later.",
          status: 401,
        });
        expect(JSON.stringify(failedSession.body)).not.toContain("does not exist");
      } finally {
        await s.db.query(
          `DROP TRIGGER IF EXISTS siwe_fail_session_trg ON "session"`,
        );
        await s.db.query(`DROP FUNCTION IF EXISTS siwe_fail_session()`);
      }
    });
  },
  { timeout: 600_000 },
);

// ---------------------------------------------------------------------------
// Email policy, ENS typed lookup and email reservation fallback
// ---------------------------------------------------------------------------

it(
  "siwe email policy ens lookup and reservation failure fallback",
  async () => {
    await runPair(siweEmailDomainProfile, async (s) => {
      const verified = await verifyFresh(s, s.a);
      expect(verified.response.status, JSON.stringify(verified.body)).toBe(200);
      const cookie = sessionCookieFromResponse(verified.response);
      const session = await getSession(s.b, cookie);
      expect(session.user.email).toBe(
        `${ADDRESS_ONE.toLowerCase()}@siwe.example.test`,
      );
    });

    await runPair(siweEnsProfile, async (s) => {
      const verified = await verifyFresh(s, s.a, {
        privateKey: SIWE_ENS_WALLET_PRIVATE_KEY,
      });
      expect(verified.response.status, JSON.stringify(verified.body)).toBe(200);
      expect(verified.body.user.walletAddress).toBe(ADDRESS_TWO);
      const cookie = sessionCookieFromResponse(verified.response);
      const session = await getSession(s.b, cookie);
      expect(session.user.name).toBe("alice.eth");
      expect(session.user.image).toBe(
        "https://avatars.example.test/alice.png",
      );
    });

    await runPair(siweAnonymousFalseProfile, async (s) => {
      const origin = s.profile.origin;
      const missingEmail = await postJson(s.a, origin, "/siwe/verify", {
        message: buildSiweMessage({
          domain: profileDomain(s),
          address: ADDRESS_ONE,
          chainId: 1,
          nonce: "A1b2C3d4E5f6G7h8J",
        }),
        signature: "0xdeadbeef",
      });
      expect(missingEmail.status).toBe(400);
      expect((await missingEmail.json()) as any).toMatchObject({
        code: "VALIDATION_ERROR",
        message:
          "[body.email] Email is required when the anonymous plugin option is disabled.",
      });
      const emptyEmail = await postJson(s.a, origin, "/siwe/verify", {
        message: buildSiweMessage({
          domain: profileDomain(s),
          address: ADDRESS_ONE,
          chainId: 1,
          nonce: "A1b2C3d4E5f6G7h8J",
        }),
        signature: "0xdeadbeef",
        email: "",
      });
      expect(emptyEmail.status).toBe(400);
      expect((await emptyEmail.json()) as any).toMatchObject({
        code: "VALIDATION_ERROR",
        message:
          "[body.email] Invalid email address; [body.email] Email is required when the anonymous plugin option is disabled.",
      });
      const invalidEmail = await postJson(s.a, origin, "/siwe/verify", {
        message: buildSiweMessage({
          domain: profileDomain(s),
          address: ADDRESS_ONE,
          chainId: 1,
          nonce: "A1b2C3d4E5f6G7h8J",
        }),
        signature: "0xdeadbeef",
        email: "not-an-email",
      });
      expect(invalidEmail.status).toBe(400);
      expect((await invalidEmail.json()) as any).toMatchObject({
        code: "VALIDATION_ERROR",
        message: "[body.email] Invalid email address",
      });

      // Valid claimed email is normalized and stored.
      const first = await verifyFresh(s, s.a, { email: "Mixed@Case.com" });
      expect(first.response.status, JSON.stringify(first.body)).toBe(200);
      const firstSession = await getSession(
        s.b,
        sessionCookieFromResponse(first.response),
      );
      expect(firstSession.user.email).toBe("mixed@case.com");

      // Another wallet cannot claim the same email; it silently falls back
      // to its wallet-derived address.
      const second = await verifyFresh(s, s.b, {
        privateKey: KEY_TWO,
        email: "mixed@case.com",
      });
      expect(second.response.status, JSON.stringify(second.body)).toBe(200);
      expect(second.body.success).toBe(true);
      const secondSession = await getSession(
        s.a,
        sessionCookieFromResponse(second.response),
      );
      expect(secondSession.user.email).not.toBe("mixed@case.com");
      expect(secondSession.user.email).toBe(
        `${ADDRESS_TWO.toLowerCase()}@siwe.placeholder.invalid`,
      );
      expect(
        await rowsFor(
          s,
          "user",
          `lower("email") = 'mixed@case.com'`,
        ),
      ).toHaveLength(1);

      // Existing credential email is never adopted.
      const existing = await signUp(s.a, origin, "email-owner");
      const thirdWallet = disposableWallet();
      const third = await verifyFresh(s, s.a, {
        privateKey: thirdWallet.privateKey,
        email: existing.email,
      });
      expect(third.response.status, JSON.stringify(third.body)).toBe(200);
      const thirdSession = await getSession(
        s.b,
        sessionCookieFromResponse(third.response),
      );
      expect(thirdSession.user.email).not.toBe(existing.email);
      expect(
        await rowsFor(
          s,
          "user",
          `lower("email") = ${sqlText(existing.email.toLowerCase())}`,
        ),
      ).toHaveLength(1);

      // Reservation insert failure falls back to the wallet email.
      await s.db.query(
        `CREATE OR REPLACE FUNCTION siwe_block_claim() RETURNS trigger AS $$
         BEGIN
           IF NEW."identifier" LIKE 'siwe-email-claim-%' THEN
             RAISE EXCEPTION 'blocked claim reservation';
           END IF;
           RETURN NEW;
         END;
         $$ LANGUAGE plpgsql`,
      );
      await s.db.query(
        `CREATE TRIGGER siwe_block_claim_trg BEFORE INSERT ON "verification"
         FOR EACH ROW EXECUTE FUNCTION siwe_block_claim()`,
      );
      try {
        const fourthWallet = disposableWallet();
        const fourth = await verifyFresh(s, s.a, {
          privateKey: fourthWallet.privateKey,
          email: "fallback@example.test",
        });
        expect(fourth.response.status, JSON.stringify(fourth.body)).toBe(200);
        const fourthSession = await getSession(
          s.b,
          sessionCookieFromResponse(fourth.response),
        );
        expect(fourthSession.user.email).toBe(
          `${fourthWallet.address.toLowerCase()}@siwe.placeholder.invalid`,
        );
      } finally {
        await s.db.query(
          `DROP TRIGGER IF EXISTS siwe_block_claim_trg ON "verification"`,
        );
        await s.db.query(`DROP FUNCTION IF EXISTS siwe_block_claim()`);
      }
    });
  },
  { timeout: 900_000 },
);

// ---------------------------------------------------------------------------
// Nonce runtime validation, verification veto and hook effects
// ---------------------------------------------------------------------------

it(
  "siwe invalid nonce veto and hook effects",
  async () => {
    await runPair(siweInvalidNonceProfile, async (s) => {
      const origin = s.profile.origin;
      for (const path of ["/siwe/nonce", "/siwe/get-nonce"] as const) {
        const response = await postJson(s.a, origin, path, {});
        expect(response.status).toBe(500);
        expect((await response.json()) as any).toMatchObject({
          code: "SIWE_INVALID_NONCE",
          message:
            "SIWE getNonce must return an ERC-4361 nonce: 8-250 alphanumeric characters.",
        });
      }
      expect(
        await rowsFor(
          s,
          "verification",
          `"identifier" LIKE 'siwe:%'`,
        ),
      ).toHaveLength(0);
    });

    await runPair(siweVetoProfile, async (s) => {
      const origin = s.profile.origin;
      const emits = sideEmitsEffects(s, s.a);
      const response = await postJson(s.a, origin, "/siwe/nonce", {});
      if (emits) {
        expect(response.status).toBe(500);
        expect((await response.json()) as any).toMatchObject({
          code: "FAILED_TO_CREATE_VERIFICATION",
          message: "Unable to create verification",
        });
      } else {
        expect(response.status).toBe(200);
      }
      if (emits) {
        expect(
          await rowsFor(s, "verification", `"identifier" LIKE 'siwe:%'`),
        ).toHaveLength(0);
      }
    });

    await runPair(siweBlockedProfile, async (s) => {
      const blocked = await verifyFresh(s, s.a);
      expect(blocked.response.status).toBe(403);
      expect(blocked.body).toEqual({
        code: "siwe_blocked",
        message: "SIWE sign-up is not allowed",
      });
      expect(await rowsFor(s, "walletAddress")).toHaveLength(0);
      expect(await rowsFor(s, "user")).toHaveLength(0);
      expect(
        await rowsFor(
          s,
          "verification",
          `"identifier" = ${sqlText(`siwe:${blocked.nonce}`)}`,
        ),
      ).toHaveLength(0);
    });

    await runPair(siweEffectsProfile, async (s) => {
      const origin = s.profile.origin;
      const wallet = disposableWallet();
      const nonce = await nonceFrom(s.a, origin);
      const message = buildSiweMessage({
        domain: profileDomain(s),
        address: wallet.address,
        chainId: 1,
        nonce,
      });
      const signature = siweSignMessage(message, wallet.privateKey);
      const verified = await verifySigned(s.b, origin, message, signature);
      expect(verified.status, await verified.clone().text()).toBe(200);
      const trace = await record(s);
      const peer = sideLabel(s, s.b);
      const names = trace.effects.hooks
        .filter((hook) => hook.peer === peer)
        .map((hook) => hook.name);
      if (sideEmitsEffects(s, s.b)) {
        expect(names).toContain("siwe.user.create.after");
        expect(names).toContain("siwe.verification.delete.after");
      }
      const peerA = sideLabel(s, s.a);
      const namesA = trace.effects.hooks
        .filter((hook) => hook.peer === peerA)
        .map((hook) => hook.name);
      if (sideEmitsEffects(s, s.a)) {
        expect(namesA).toContain("siwe.verification.create.after");
      }
    });
  },
  { timeout: 600_000 },
);

// ---------------------------------------------------------------------------
// Schema variants: mapped UUID, serial and configured IDs with CLI parity
// ---------------------------------------------------------------------------

it(
  "siwe mapped UUID serial configured schema and CLI parity",
  async () => {
    const runSchemaTool = async (s: Pair): Promise<void> => {
      const schemaTool = await ensureSchemaTool();
      const configPath = join(
        "/tmp/opencode",
        `siwe-schema-${randomBytes(6).toString("hex")}.toml`,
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

    await runPair(siweMappedProfile, async (s) => {
      const schema = s.profile.schema;
      await s.db.query(
        `ALTER TABLE "${schema}"."app_wallet_address" ADD COLUMN "legacy_extra" text DEFAULT 'keep'`,
      );
      const verified = await verifyFresh(s, s.a);
      expect(verified.response.status, JSON.stringify(verified.body)).toBe(200);
      expect(verified.body.user.id).toMatch(
        /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i,
      );
      const rows = await rowsFor(s, "app_wallet_address", "", schema);
      expect(rows).toHaveLength(1);
      const row = rows[0]!;
      expect(row.user_id).toBe(verified.body.user.id);
      expect(row.wallet_address).toBe(ADDRESS_ONE);
      expect(Number(row.chain_id)).toBe(1);
      expect(row.is_primary).toBe(true);
      expect(row.created_at).not.toBeNull();
      expect(row.legacy_extra).toBe("keep");
      const session = await getSession(
        s.b,
        sessionCookieFromResponse(verified.response),
      );
      expect(session.user.id).toBe(verified.body.user.id);
      await runSchemaTool(s);
    });

    await runPair(siweSerialProfile, async (s) => {
      const verified = await verifyFresh(s, s.a);
      expect(verified.response.status, JSON.stringify(verified.body)).toBe(200);
      expect(String(verified.body.user.id)).toMatch(/^\d+$/);
      const rows = await rowsFor(
        s,
        "walletAddress",
        `"userId" = ${sqlText(String(verified.body.user.id))}`,
      );
      expect(rows).toHaveLength(1);
      expect(String(rows[0]!.id)).toMatch(/^\d+$/);
      expect(rows[0]!.address).toBe(ADDRESS_ONE);
      await runSchemaTool(s);
    });

    await runPair(siweConfiguredProfile, async (s) => {
      const verified = await verifyFresh(s, s.a);
      expect(verified.response.status, JSON.stringify(verified.body)).toBe(200);
      expect(String(verified.body.user.id)).toMatch(/^cfg_user-\d+$/);
      const rows = await rowsFor(
        s,
        "walletAddress",
        `"userId" = ${sqlText(String(verified.body.user.id))}`,
      );
      expect(rows).toHaveLength(1);
      expect(String(rows[0]!.id)).toMatch(/^cfg_walletAddress-\d+$/);
      await runSchemaTool(s);
    });
  },
  { timeout: 900_000 },
);

// ---------------------------------------------------------------------------
// Disabled sibling, config/TOML validation and startup rejection
// ---------------------------------------------------------------------------

it(
  "siwe disabled sibling config TOML validation and startup rejection",
  async () => {
    await runPair(siweDisabledProfile, async (s) => {
      const origin = s.profile.origin;
      const created = await signUp(s.a, origin, "disabled");
      expect(created.cookie).toContain("better-auth.session_token=");
      for (const [side, path] of [
        [s.a, "/siwe/nonce"],
        [s.b, "/siwe/get-nonce"],
        [s.a, "/siwe/verify"],
        [s.b, "/siwe/verify"],
      ] as const) {
        const response = await postJson(side, origin, path, {});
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
      expect(rendered).toContain("siwe = false");
      expect(rendered).not.toContain("[auth.siwe]");
      for (const side of [s.a, s.b]) {
        const inventory = (await directOp(side, "registry.inventory", {})) as {
          features: string[];
          operations: Array<{ id: string }>;
        };
        expect(inventory.features).not.toContain("siwe");
        for (const operation of [
          "getSiweNonce",
          "getNonce",
          "verifySiweMessage",
        ]) {
          expect(
            inventory.operations.some((entry) => entry.id === operation),
            operation,
          ).toBe(false);
        }
      }
    });

    const rendered = renderBloodHostConfig(siweProfile);
    expect(rendered).toContain("siwe = true");
    expect(rendered).toContain("[auth.siwe]");
    expect(rendered).toContain("enabled = true");
    expect(rendered).toContain('domain = "example.com"');
    expect(rendered).not.toContain(siweProfile.keys.secret);
    const standalone = renderBloodHostConfig(siweProfile, {
      includeProbeFixtures: false,
    });
    expect(standalone).toContain("[auth.siwe]");
    expect(standalone).not.toContain(siweProfile.keys.secret);
    const emailRendered = renderBloodHostConfig(siweEmailDomainProfile);
    expect(emailRendered).toContain(
      'email_domain_name = "siwe.example.test"',
    );
    const anonymousRendered = renderBloodHostConfig(siweAnonymousFalseProfile);
    expect(anonymousRendered).toContain("anonymous = false");
    const invalidNonceRendered = renderBloodHostConfig(siweInvalidNonceProfile);
    expect(invalidNonceRendered).toContain('nonce_kind = "fixed"');
    expect(invalidNonceRendered).toContain(
      'nonce_value = "your-secure-random-nonce"',
    );
    const ensRendered = renderBloodHostConfig(siweEnsProfile);
    expect(ensRendered).toContain("ens_lookup_json = ");
    expect(ensRendered).toContain("alice.eth");
    const mappedRendered = renderBloodHostConfig(siweMappedProfile);
    expect(mappedRendered).toContain('model = "walletAddress"');
    expect(mappedRendered).toContain('table = "app_wallet_address"');
    expect(mappedRendered).toContain('canonical = "userId"');
    expect(mappedRendered).toContain('column = "user_id"');

    const expectBothReject = (candidate: Profile): void => {
      expect(() => referenceProfile(candidate)).toThrow();
      expect(() => renderBloodHostConfig(candidate)).toThrow();
    };
    for (const candidate of [
      { ...siweProfile, siwe: { domain: "example.com", unknown: true } },
      { ...siweProfile, siwe: {} },
      { ...siweProfile, siwe: { domain: "" } },
      { ...siweProfile, siwe: { domain: "bad domain" } },
      { ...siweProfile, siwe: { domain: 1 } },
      { ...siweProfile, siwe: { domain: "example.com", emailDomainName: "" } },
      { ...siweProfile, siwe: { domain: "example.com", emailDomainName: "bad domain" } },
      { ...siweProfile, siwe: { domain: "example.com", emailDomainName: "a@b" } },
      { ...siweProfile, siwe: { domain: "example.com", anonymous: "yes" } },
      { ...siweProfile, siwe: { domain: "example.com", nonce: [] } },
      { ...siweProfile, siwe: { domain: "example.com", nonce: { kind: "unknown" } } },
      { ...siweProfile, siwe: { domain: "example.com", nonce: { kind: "default", value: "x" } } },
      { ...siweProfile, siwe: { domain: "example.com", nonce: { kind: "fixed" } } },
      { ...siweProfile, siwe: { domain: "example.com", nonce: { kind: "fixed", value: 1 } } },
      { ...siweProfile, siwe: { domain: "example.com", nonce: { kind: "fixed", value: "x".repeat(4097) } } },
      { ...siweProfile, siwe: { domain: "example.com", ensLookup: {} } },
      { ...siweProfile, siwe: { domain: "example.com", ensLookup: new Array(65).fill({ walletAddress: ADDRESS_ONE }) } },
      { ...siweProfile, siwe: { domain: "example.com", ensLookup: [{ walletAddress: "invalid" }] } },
      { ...siweProfile, siwe: { domain: "example.com", ensLookup: [{ walletAddress: ADDRESS_ONE, name: 1 }] } },
      { ...siweProfile, siwe: { domain: "example.com", ensLookup: [{ walletAddress: ADDRESS_ONE, extra: true }] } },
      { ...siweProfile, siwe: { domain: "example.com", ensLookup: [{ walletAddress: ADDRESS_ONE, avatar: "bad\navatar" }] } },
      { ...siweProfile, siwe: { domain: "example.com", schema: { walletAddress: { modelName: "bad name" } } } },
      { ...siweProfile, siwe: { domain: "example.com", schema: { walletAddress: { fields: { nope: "col" } } } } },
      { ...siweProfile, siwe: { domain: "example.com", schema: { walletAddress: { fields: { address: "bad col" } } } } },
    ] as Profile[]) {
      expectBothReject(candidate);
    }
    expect(() =>
      referenceProfile({
        ...siweProfile,
        siwe: {
          domain: "example.com",
          ensLookup: [
            {
              walletAddress: ADDRESS_ONE,
              name: () => "callback",
            },
          ],
        },
      } as unknown as Profile),
    ).toThrow(/callback/i);
    expect(() =>
      renderBloodHostConfig({
        ...siweProfile,
        siwe: {
          domain: "example.com",
          ensLookup: [
            {
              walletAddress: ADDRESS_ONE,
              name: () => "callback",
            },
          ],
        },
      } as unknown as Profile),
    ).toThrow(/callback/i);

    const hosts = await ensureBloodHosts();
    const startupSecret = "synthetic-siwe-startup-secret-0123456789abcdef";
    const startupDbPassword = "synthetic-siwe-db-password";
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
      const directory = await mkdtemp("/tmp/opencode/siwe-startup-");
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
          "siwe = false",
          "",
          "[auth.siwe]",
          "enabled = true",
          'domain = "example.com"',
        ]),
        code: "invalid_config",
      },
      {
        label: "unknown siwe key",
        text: startupToml([
          "siwe = true",
          "",
          "[auth.siwe]",
          "enabled = true",
          'domain = "example.com"',
          "unknownKey = true",
        ]),
        code: "unknown_config_key",
      },
      {
        label: "missing domain",
        text: startupToml([
          "siwe = true",
          "",
          "[auth.siwe]",
          "enabled = true",
        ]),
        code: "invalid_config",
      },
      {
        label: "domain with space",
        text: startupToml([
          "siwe = true",
          "",
          "[auth.siwe]",
          "enabled = true",
          'domain = "bad domain"',
        ]),
        code: "invalid_config",
      },
      {
        label: "invalid email domain",
        text: startupToml([
          "siwe = true",
          "",
          "[auth.siwe]",
          "enabled = true",
          'domain = "example.com"',
          'email_domain_name = "a@b"',
        ]),
        code: "invalid_config",
      },
      {
        label: "invalid nonce kind",
        text: startupToml([
          "siwe = true",
          "",
          "[auth.siwe]",
          "enabled = true",
          'domain = "example.com"',
          'nonce_kind = "unknown"',
        ]),
        code: "invalid_config",
      },
      {
        label: "default nonce with value",
        text: startupToml([
          "siwe = true",
          "",
          "[auth.siwe]",
          "enabled = true",
          'domain = "example.com"',
          'nonce_kind = "default"',
          'nonce_value = "fixed-value"',
        ]),
        code: "invalid_config",
      },
      {
        label: "invalid ens json",
        text: startupToml([
          "siwe = true",
          "",
          "[auth.siwe]",
          "enabled = true",
          'domain = "example.com"',
          'ens_lookup_json = "not-json"',
        ]),
        code: "invalid_config",
      },
      {
        label: "non-array ens json",
        text: startupToml([
          "siwe = true",
          "",
          "[auth.siwe]",
          "enabled = true",
          'domain = "example.com"',
          'ens_lookup_json = "{}"',
        ]),
        code: "invalid_config",
      },
      {
        label: "ens unknown field",
        text: startupToml([
          "siwe = true",
          "",
          "[auth.siwe]",
          "enabled = true",
          'domain = "example.com"',
          'ens_lookup_json = "[{\\"walletAddress\\":\\"0x000000000000000000000000000000000000dEaD\\",\\"extra\\":true}]"',
        ]),
        code: "invalid_config",
      },
      {
        label: "ens invalid address",
        text: startupToml([
          "siwe = true",
          "",
          "[auth.siwe]",
          "enabled = true",
          'domain = "example.com"',
          'ens_lookup_json = "[{\\"walletAddress\\":\\"invalid\\"}]"',
        ]),
        code: "invalid_config",
      },
      {
        label: "disabled feature with walletAddress model",
        text: startupToml([
          "siwe = false",
          "",
          "[[auth.models]]",
          'model = "walletAddress"',
          'table = "walletAddress"',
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
  },
  { timeout: 900_000 },
);

// ---------------------------------------------------------------------------
// Typed facades, direct probes, isolation and registry metadata
// ---------------------------------------------------------------------------

it(
  "siwe typed facades direct probes isolation and registry metadata",
  async () => {
    await runPair(siweProfile, async (s) => {
      const origin = s.profile.origin;

      const nonceFacade = await siweFacade(s.a, "getSiweNonce", {});
      expect(nonceFacade.ok, JSON.stringify(nonceFacade)).toBe(true);
      expect(nonceFacade.status).toBe(200);
      expect(nonceFacade.value.nonce).toMatch(/^[A-Za-z0-9]{17}$/);
      const aliasFacade = await siweFacade(s.b, "getNonce", {});
      expect(aliasFacade.ok, JSON.stringify(aliasFacade)).toBe(true);
      expect(aliasFacade.value.nonce).toMatch(/^[A-Za-z0-9]{17}$/);
      const nonceDirect = await siweDirect(s.a, "getSiweNonce", {});
      expect(nonceDirect.ok, JSON.stringify(nonceDirect)).toBe(true);
      expect(nonceDirect.value.nonce).toMatch(/^[A-Za-z0-9]{17}$/);
      expect(
        nonceDirect.headers?.some(
          ([name, value]) =>
            name === "content-type" && value.includes("application/json"),
        ),
      ).toBe(true);
      const aliasDirect = await siweDirect(s.b, "getNonce", {});
      expect(aliasDirect.ok, JSON.stringify(aliasDirect)).toBe(true);
      expect(aliasDirect.value.nonce).toMatch(/^[A-Za-z0-9]{17}$/);

      const wallet = disposableWallet();
      const nonce = await nonceFrom(s.a, origin);
      const message = buildSiweMessage({
        domain: profileDomain(s),
        address: wallet.address,
        chainId: 1,
        nonce,
      });
      const signature = siweSignMessage(message, wallet.privateKey);
      const verifyFacade = await siweFacade(s.b, "verifySiweMessage", {
        body: { message, signature },
      });
      expect(verifyFacade.ok, JSON.stringify(verifyFacade)).toBe(true);
      expect(verifyFacade.status).toBe(200);
      expect(verifyFacade.value.success).toBe(true);
      expect(verifyFacade.value.user.walletAddress).toBe(wallet.address);
      expect(verifyFacade.value.user.chainId).toBe(1);
      expect(typeof verifyFacade.value.token).toBe("string");

      const directWallet = disposableWallet();
      const directNonce = await nonceFrom(s.a, origin);
      const directMessage = buildSiweMessage({
        domain: profileDomain(s),
        address: directWallet.address,
        chainId: 1,
        nonce: directNonce,
      });
      const directSig = siweSignMessage(directMessage, directWallet.privateKey);
      const verifyDirect = await siweDirect(s.a, "verifySiweMessage", {
        body: { message: directMessage, signature: directSig },
      });
      expect(verifyDirect.ok, JSON.stringify(verifyDirect)).toBe(true);
      expect(verifyDirect.value.success).toBe(true);
      expect(
        verifyDirect.headers?.some(
          ([name, value]) =>
            name === "set-cookie" &&
            value.includes("better-auth.session_token="),
        ),
      ).toBe(true);

      const validation = await siweFacade(s.a, "verifySiweMessage", {
        body: {},
      });
      expect(validation.ok).toBe(false);
      expect(validation.status).toBe(400);
      expect(validation.code).toBe("VALIDATION_ERROR");
      const extraField = await siweFacade(s.b, "verifySiweMessage", {
        body: {
          message: "m",
          signature: "s",
          walletAddress: ADDRESS_ONE,
        },
      });
      expect(extraField.ok).toBe(false);
      expect(extraField.status).toBe(400);
      expect(extraField.code).toBe("VALIDATION_ERROR");

      // Private probe operations are never mounted on public HTTP.
      for (const operation of [
        "siwe.facade.getSiweNonce",
        "siwe.direct.getSiweNonce",
        "siwe.facade.getNonce",
        "siwe.direct.getNonce",
        "siwe.facade.verifySiweMessage",
        "siwe.direct.verifySiweMessage",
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
          ["getSiweNonce", "POST", "/siwe/nonce"],
          ["getNonce", "POST", "/siwe/get-nonce"],
          ["verifySiweMessage", "POST", "/siwe/verify"],
        ] as const) {
          expect(byId.get(id)?.path, id).toBe(path);
          expect(byId.get(id)?.method, id).toBe(method);
          expect(byId.get(id)?.visibility, id).toBe("public");
        }
        expect(
          summary.operations.some((op) => op.id.startsWith("siwe.")),
        ).toBe(false);
        if (bloodSide !== null && side === bloodSide) {
          expect(summary.features).toContain("siwe");
        }
      }
    });
  },
  { timeout: 600_000 },
);
