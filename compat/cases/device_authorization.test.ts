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
  deviceAuthorizationCollisionProfile,
  deviceAuthorizationConfiguredProfile,
  deviceAuthorizationCookieCacheProfile,
  deviceAuthorizationCustomOptionsProfile,
  deviceAuthorizationCustomProfile,
  deviceAuthorizationDisabledProfile,
  deviceAuthorizationEffectsProfile,
  deviceAuthorizationExactUserCodeProfile,
  deviceAuthorizationMappedProfile,
  deviceAuthorizationNoClientValidationProfile,
  deviceAuthorizationOversizeDeviceProfile,
  deviceAuthorizationOversizeUserProfile,
  deviceAuthorizationProfile,
  deviceAuthorizationRateLimitProfile,
  deviceAuthorizationSequenceProfile,
  deviceAuthorizationSerialProfile,
  deviceAuthorizationUnicodeProfile,
  deviceAuthorizationVerificationAbsoluteProfile,
  deviceAuthorizationVerificationUriProfile,
} from "../profiles/device_authorization.js";

const GRANT_TYPE = "urn:ietf:params:oauth:grant-type:device_code";
const DEFAULT_USER_CODE_CHARSET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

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

async function deviceAuthDirect(
  side: Side,
  operation: string,
  input: object,
): Promise<DirectEnvelope> {
  return (await directOp(
    side,
    `deviceAuthorization.direct.${operation}`,
    input,
  )) as DirectEnvelope;
}

async function deviceAuthFacade(
  side: Side,
  operation: string,
  input: object,
): Promise<DirectEnvelope> {
  return (await directOp(
    side,
    `deviceAuthorization.facade.${operation}`,
    input,
  )) as DirectEnvelope;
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

function mergeCookies(...cookies: string[]): string {
  const entries = new Map<string, string>();
  for (const header of cookies) {
    for (const part of header.split(";")) {
      const trimmed = part.trim();
      const index = trimmed.indexOf("=");
      if (index > 0) entries.set(trimmed.slice(0, index), trimmed);
    }
  }
  return [...entries.values()].join("; ");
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
    name: `Device ${label}`,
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
    name: `Device ${label}`,
    email,
    password,
  });
  expect(response.status, await response.clone().text()).toBe(200);
  const body = (await response.json()) as {
    user: { id: string; email: string };
  };
  return { email, password, body, cookie: cookiesFromResponse(response) };
}

function deviceCodeBody(clientId: string, extra: Record<string, unknown> = {}) {
  return { client_id: clientId, ...extra };
}

async function createDeviceCode(
  side: Side,
  origin: string,
  clientId = "test-client",
  extra: Record<string, unknown> = {},
): Promise<Response> {
  return await postJson(
    side,
    origin,
    "/device/code",
    deviceCodeBody(clientId, extra),
  );
}

async function requestCode(
  side: Side,
  origin: string,
  clientId = "test-client",
  extra: Record<string, unknown> = {},
): Promise<{
  device_code: string;
  user_code: string;
  verification_uri: string;
  verification_uri_complete: string;
  expires_in: number;
  interval: number;
}> {
  const response = await createDeviceCode(side, origin, clientId, extra);
  expect(response.status, await response.clone().text()).toBe(200);
  return (await response.json()) as any;
}

function pollToken(
  side: Side,
  origin: string,
  deviceCode: string,
  clientId = "test-client",
  grantType = GRANT_TYPE,
): Promise<Response> {
  return postJson(side, origin, "/device/token", {
    grant_type: grantType,
    device_code: deviceCode,
    client_id: clientId,
  });
}

function approve(
  side: Side,
  origin: string,
  userCode: string,
  cookie?: string,
): Promise<Response> {
  return postJson(
    side,
    origin,
    "/device/approve",
    { userCode },
    cookie ? { cookie } : {},
  );
}

function deny(
  side: Side,
  origin: string,
  userCode: string,
  cookie?: string,
): Promise<Response> {
  return postJson(
    side,
    origin,
    "/device/deny",
    { userCode },
    cookie ? { cookie } : {},
  );
}

function verifyCode(
  side: Side,
  userCode: string,
  cookie?: string,
): Promise<Response> {
  const query = `user_code=${encodeURIComponent(userCode)}`;
  return side.request(`/device?${query}`, {
    method: "GET",
    credentials: "omit",
    headers: cookie ? { cookie } : {},
  });
}

async function backdateLastPoll(
  s: Pair,
  deviceCode: string,
  intervalMs = 1_000,
): Promise<void> {
  await s.db.query(
    'UPDATE "deviceCode" SET "lastPolledAt" = $1 WHERE "deviceCode" = $2',
    [new Date(Date.now() - intervalMs - 200).toISOString(), deviceCode],
  );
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
// Required scenario: poll then approve
// ---------------------------------------------------------------------------

scenario("device_authorization", async (s: Pair) => {
  const origin = s.profile.origin;
  const user = await signUp(s.a, origin, "scenario");
  const codeResponse = await createDeviceCode(s.a, origin, "test-client", {
    scope: "read write",
  });
  expect(codeResponse.status).toBe(200);
  const code = (await codeResponse.json()) as {
    device_code: string;
    user_code: string;
    verification_uri: string;
    verification_uri_complete: string;
    expires_in: number;
    interval: number;
  };
  expect(code.device_code).toMatch(/^[A-Za-z0-9]{40}$/);
  expect(code.user_code).toMatch(/^[A-Z0-9]{8}$/);
  expect(code.expires_in).toBe(300);
  expect(code.interval).toBe(1);

  const pendingResponse = await pollToken(
    s.b,
    origin,
    code.device_code,
    "test-client",
  );
  expect(pendingResponse.status).toBe(400);
  const pending = (await pendingResponse.json()) as {
    error?: string;
    error_description?: string;
  };
  expect(pending.error).toBe("authorization_pending");

  const verifyResponse = await verifyCode(
    s.b,
    code.user_code,
    user.cookie,
  );
  expect(verifyResponse.status, await verifyResponse.clone().text()).toBe(200);
  const verification = (await verifyResponse.json()) as {
    user_code: string;
    status: string;
    client_id?: string;
    scope?: string;
  };
  expect(verification.user_code).toBe(code.user_code);
  expect(verification.status).toBe("pending");
  expect(verification.client_id).toBe("test-client");
  expect(verification.scope).toBe("read write");

  const approveResponse = await approve(
    s.a,
    origin,
    code.user_code,
    user.cookie,
  );
  expect(approveResponse.status, await approveResponse.clone().text()).toBe(
    200,
  );
  expect(await approveResponse.json()).toEqual({ success: true });

  // Advance by the configured 1s polling interval before redeeming.
  await new Promise((resolve) => setTimeout(resolve, 1_100));
  const grantResponse = await pollToken(
    s.a,
    origin,
    code.device_code,
    "test-client",
  );
  expect(grantResponse.status, await grantResponse.clone().text()).toBe(200);
  const grant = (await grantResponse.json()) as {
    access_token: string;
    token_type: string;
    expires_in: number;
    scope: string;
  };
  expect(grant.token_type).toBe("Bearer");
  expect(grant.access_token).toMatch(/^[A-Za-z0-9_-]{32}$/);
  expect(grant.expires_in).toBeGreaterThan(0);
  expect(grant.scope).toBe("read write");
  expect(grantResponse.headers.get("cache-control")).toBe("no-store");
  expect(grantResponse.headers.get("pragma")).toBe("no-cache");

  const bearerSession = await getWithHeaders(s.b, "/get-session", {
    authorization: `Bearer ${grant.access_token}`,
  });
  expect(bearerSession.status).toBe(200);
  const session = (await bearerSession.json()) as {
    user: { id: string };
    session: { token: string; userId: string };
  };
  expect(session.user.id).toBe(user.body.user.id);
  expect(session.session.token).toBe(grant.access_token);
  expect(
    await rowsFor(
      s,
      "deviceCode",
      `"deviceCode" = ${sqlText(code.device_code)}`,
    ),
  ).toHaveLength(0);
});

// ---------------------------------------------------------------------------
// Flow, validation, polling, ownership, denial, expiry and concurrency
// ---------------------------------------------------------------------------

it(
  "device_authorization flow validation polling ownership denial expiry and concurrency",
  async () => {
    await runPair(deviceAuthorizationProfile, async (s) => {
      const origin = s.profile.origin;

      // Body/media validation on /device/code.
      const missingClient = await postJson(s.a, origin, "/device/code", {});
      expect(missingClient.status).toBe(400);
      expect(await missingClient.json()).toMatchObject({
        error: "invalid_request",
      });
      const missingClientBody = (await (
        await postJson(s.a, origin, "/device/code", {})
      ).json()) as { error_description?: string };
      expect(missingClientBody.error_description).toContain(
        "[body.client_id]",
      );
      const wrongType = await postJson(s.a, origin, "/device/code", {
        client_id: 42,
      });
      expect(wrongType.status).toBe(400);
      expect(await wrongType.json()).toMatchObject({
        error: "invalid_request",
      });
      const emptyClient = await postJson(s.a, origin, "/device/code", {
        client_id: "",
      });
      expect(emptyClient.status).toBe(400);
      expect(await emptyClient.json()).toEqual({
        error: "invalid_request",
        error_description: "client_id is required",
      });
      const invalidClient = await createDeviceCode(
        s.a,
        origin,
        "invalid-client",
      );
      expect(invalidClient.status).toBe(400);
      expect(await invalidClient.json()).toEqual({
        error: "invalid_client",
        error_description: "Invalid client ID",
      });
      const wrongMedia = await s.a.request("/device/code", {
        method: "POST",
        credentials: "omit",
        headers: { "content-type": "text/plain", origin },
        body: JSON.stringify({ client_id: "test-client" }),
      });
      expect(wrongMedia.status).toBe(415);
      const invalidJson = await s.a.request("/device/code", {
        method: "POST",
        credentials: "omit",
        headers: { "content-type": "application/json", origin },
        body: "{bad",
      });
      expect(invalidJson.status).toBe(400);

      // Form-urlencoded handling, empty base parameters and repeated fields.
      for (const emptyFirst of [true, false]) {
        const form = new URLSearchParams();
        for (const [field, value] of [
          ["client_id", "test-client"],
          ["scope", "read write"],
        ] as const) {
          const values = emptyFirst ? ["", value] : [value, ""];
          for (const fieldValue of values) form.append(field, fieldValue);
        }
        const response = await s.a.request("/device/code", {
          method: "POST",
          credentials: "omit",
          headers: {
            "content-type": "application/x-www-form-urlencoded",
            origin,
          },
          body: form.toString(),
        });
        expect(response.status, await response.clone().text()).toBe(200);
        const created = (await response.json()) as any;
        const verification = await verifyCode(s.a, created.user_code);
        expect(verification.status).toBe(200);
        expect(await verification.json()).toMatchObject({
          user_code: created.user_code,
          status: "pending",
        });
        const rows = await rowsFor(
          s,
          "deviceCode",
          `"userCode" = ${sqlText(created.user_code)}`,
        );
        expect(rows).toHaveLength(1);
        expect(rows[0]!.clientId).toBe("test-client");
        expect(rows[0]!.scope).toBe("read write");
      }
      const repeatedForm = await s.a.request("/device/code", {
        method: "POST",
        credentials: "omit",
        headers: {
          "content-type": "application/x-www-form-urlencoded",
          origin,
        },
        body: "client_id=test-client&client_id=valid-client-1",
      });
      expect(repeatedForm.status).toBe(400);
      expect(await repeatedForm.json()).toEqual({
        error: "invalid_request",
        error_description: "client_id must not be repeated",
      });

      // Code issuance shape, headers and database row.
      const codeResponse = await createDeviceCode(s.a, origin, "test-client", {
        scope: "read write profile",
      });
      expect(codeResponse.status).toBe(200);
      expect(codeResponse.headers.get("cache-control")).toBe("no-store");
      expect(codeResponse.headers.get("pragma")).toBe("no-cache");
      const code = (await codeResponse.json()) as any;
      expect(code.device_code).toMatch(/^[A-Za-z0-9]{40}$/);
      expect(code.user_code).toHaveLength(8);
      for (const ch of String(code.user_code)) {
        expect(DEFAULT_USER_CODE_CHARSET).toContain(ch);
      }
      expect(code.verification_uri).toBe(`${origin}/device`);
      expect(code.verification_uri_complete).toBe(
        `${origin}/device?user_code=${code.user_code}`,
      );
      expect(code.expires_in).toBe(300);
      expect(code.interval).toBe(1);
      const rows = await rowsFor(
        s,
        "deviceCode",
        `"deviceCode" = ${sqlText(code.device_code)}`,
      );
      expect(rows).toHaveLength(1);
      expect(rows[0]!.userCode).toBe(code.user_code);
      expect(rows[0]!.status).toBe("pending");
      expect(rows[0]!.clientId).toBe("test-client");
      expect(rows[0]!.scope).toBe("read write profile");
      expect(rows[0]!.userId).toBeNull();
      expect(Number(rows[0]!.pollingInterval)).toBe(1000);
      const expiresMs = Date.parse(String(rows[0]!.expiresAt));
      expect(expiresMs - Date.now()).toBeGreaterThan(4 * 60 * 1000);
      expect(expiresMs - Date.now()).toBeLessThan(6 * 60 * 1000);

      // Anonymous and authenticated verification, normalization and errors.
      const anonymousVerify = await verifyCode(s.a, code.user_code);
      expect(anonymousVerify.status).toBe(200);
      const anonymousBody = (await anonymousVerify.json()) as any;
      expect(anonymousBody).toEqual({
        user_code: code.user_code,
        status: "pending",
      });
      expect(anonymousBody).not.toHaveProperty("client_id");
      expect(anonymousBody).not.toHaveProperty("scope");

      const owner = await signUp(s.a, origin, "owner");
      const formatted = ` \t${code.user_code.slice(0, 2)}-${code.user_code.slice(2, 4)}.${code.user_code.slice(4)} \n`;
      const formattedVerify = await verifyCode(
        s.b,
        formatted,
        owner.cookie,
      );
      expect(formattedVerify.status).toBe(200);
      expect(await formattedVerify.json()).toEqual({
        user_code: formatted,
        status: "pending",
        client_id: "test-client",
        scope: "read write profile",
      });
      const lowercaseVerify = await verifyCode(
        s.a,
        code.user_code.toLowerCase(),
        owner.cookie,
      );
      expect(lowercaseVerify.status).toBe(200);
      expect(await lowercaseVerify.json()).toMatchObject({
        status: "pending",
        client_id: "test-client",
      });
      const invalidVerify = await verifyCode(s.a, "INVALID");
      expect(invalidVerify.status).toBe(400);
      expect(await invalidVerify.json()).toEqual({
        error: "invalid_request",
        error_description: "Invalid user code",
      });
      const missingQuery = await s.a.request("/device", {
        method: "GET",
        credentials: "omit",
      });
      expect(missingQuery.status).toBe(400);
      expect(await missingQuery.json()).toMatchObject({
        code: "VALIDATION_ERROR",
      });

      // Token polling validation and client mismatch.
      const badGrant = await pollToken(
        s.a,
        origin,
        code.device_code,
        "test-client",
        "wrong",
      );
      expect(badGrant.status).toBe(400);
      expect(await badGrant.json()).toMatchObject({ code: "VALIDATION_ERROR" });
      const invalidTokenClient = await pollToken(
        s.a,
        origin,
        code.device_code,
        "invalid-client",
      );
      expect(invalidTokenClient.status).toBe(400);
      expect(await invalidTokenClient.json()).toEqual({
        error: "invalid_client",
        error_description: "Invalid client ID",
      });
      const mismatched = await pollToken(
        s.a,
        origin,
        code.device_code,
        "valid-client-1",
      );
      expect(mismatched.status).toBe(400);
      expect(await mismatched.json()).toEqual({
        error: "invalid_grant",
        error_description: "Client ID mismatch",
      });
      const unknownCode = await pollToken(
        s.a,
        origin,
        "missing-device-code",
      );
      expect(unknownCode.status).toBe(400);
      expect(await unknownCode.json()).toEqual({
        error: "invalid_grant",
        error_description: "Invalid device code",
      });

      // First poll pending, immediate poll slow_down, then interval advance.
      const firstPoll = await pollToken(s.a, origin, code.device_code);
      expect(firstPoll.status).toBe(400);
      expect(await firstPoll.json()).toEqual({
        error: "authorization_pending",
        error_description: "Authorization pending",
      });
      const polledRows = await rowsFor(
        s,
        "deviceCode",
        `"deviceCode" = ${sqlText(code.device_code)}`,
      );
      expect(polledRows[0]!.lastPolledAt).not.toBeNull();
      const firstLastPolled = String(polledRows[0]!.lastPolledAt);
      const slowDown = await pollToken(s.b, origin, code.device_code);
      expect(slowDown.status).toBe(400);
      expect(await slowDown.json()).toEqual({
        error: "slow_down",
        error_description: "Polling too frequently",
      });
      const afterSlow = await rowsFor(
        s,
        "deviceCode",
        `"deviceCode" = ${sqlText(code.device_code)}`,
      );
      expect(String(afterSlow[0]!.lastPolledAt)).toBe(firstLastPolled);
      await backdateLastPoll(s, code.device_code, 1000);
      const polledAgain = await pollToken(s.a, origin, code.device_code);
      expect(polledAgain.status).toBe(400);
      expect(await polledAgain.json()).toEqual({
        error: "authorization_pending",
        error_description: "Authorization pending",
      });

      // Unauthenticated approval/denial.
      for (const [path, call] of [
        ["/device/approve", approve],
        ["/device/deny", deny],
      ] as const) {
        const unauthenticated = await call(s.a, origin, code.user_code);
        expect(unauthenticated.status, path).toBe(401);
        expect(await unauthenticated.json()).toEqual({
          error: "unauthorized",
          error_description: "Authentication required",
        });
      }
      const badApproveBody = await postJson(s.a, origin, "/device/approve", {});
      expect(badApproveBody.status).toBe(400);
      expect(await badApproveBody.json()).toMatchObject({
        code: "VALIDATION_ERROR",
      });
      const badDenyBody = await postJson(s.b, origin, "/device/deny", {});
      expect(badDenyBody.status).toBe(400);
      expect(await badDenyBody.json()).toMatchObject({
        code: "VALIDATION_ERROR",
      });
      const unknownApprove = await approve(
        s.a,
        origin,
        "UNKNOWN1",
        owner.cookie,
      );
      expect(unknownApprove.status).toBe(400);
      expect(await unknownApprove.json()).toEqual({
        error: "invalid_request",
        error_description: "Invalid user code",
      });

      // Ownership gate: a second user cannot review or approve a claimed code.
      const other = await signUp(s.b, origin, "other");
      const otherVerify = await verifyCode(s.b, code.user_code, other.cookie);
      expect(otherVerify.status).toBe(200);
      const otherVerifyBody = (await otherVerify.json()) as any;
      expect(otherVerifyBody.status).toBe("pending");
      expect(otherVerifyBody).not.toHaveProperty("client_id");
      expect(otherVerifyBody).not.toHaveProperty("scope");
      for (const [call, verb] of [
        [approve, "approve"],
        [deny, "deny"],
      ] as const) {
        const forbidden = await call(s.b, origin, code.user_code, other.cookie);
        expect(forbidden.status, verb).toBe(403);
        expect(await forbidden.json()).toEqual({
          error: "access_denied",
          error_description: `You are not authorized to ${verb} this device authorization`,
        });
      }
      const stillPending = await rowsFor(
        s,
        "deviceCode",
        `"deviceCode" = ${sqlText(code.device_code)}`,
      );
      expect(stillPending[0]!.status).toBe("pending");
      expect(stillPending[0]!.userId).toBe(owner.body.user.id);

      // Approval by the owner, re-approval and pre-bound user handling.
      const approved = await approve(
        s.a,
        origin,
        code.user_code,
        owner.cookie,
      );
      expect(approved.status).toBe(200);
      expect(await approved.json()).toEqual({ success: true });
      const reapprove = await approve(
        s.b,
        origin,
        code.user_code.toLowerCase(),
        owner.cookie,
      );
      expect(reapprove.status).toBe(400);
      expect(await reapprove.json()).toEqual({
        error: "invalid_request",
        error_description: "Device code already processed",
      });

      // Redeem approved code without prior poll race: concurrent polls yield
      // exactly one session/token and delete the row.
      await backdateLastPoll(s, code.device_code, 1000);
      const sessionsBefore = await rowsFor(
        s,
        "session",
        `"userId" = ${sqlText(owner.body.user.id)}`,
      );
      const [pollOne, pollTwo] = await Promise.all([
        pollToken(s.a, origin, code.device_code),
        pollToken(s.b, origin, code.device_code),
      ]);
      const pollResults = [
        { response: pollOne, body: (await pollOne.json()) as any },
        { response: pollTwo, body: (await pollTwo.json()) as any },
      ];
      const winners = pollResults.filter(
        (entry) => entry.response.status === 200,
      );
      const losers = pollResults.filter(
        (entry) => entry.response.status !== 200,
      );
      expect(winners).toHaveLength(1);
      expect(losers).toHaveLength(1);
      expect(winners[0]!.body.token_type).toBe("Bearer");
      expect(typeof winners[0]!.body.access_token).toBe("string");
      expect(winners[0]!.body.scope).toBe("read write profile");
      expect(losers[0]!.response.status).toBe(400);
      expect(["invalid_grant", "slow_down"]).toContain(losers[0]!.body.error);
      expect(
        await rowsFor(
          s,
          "deviceCode",
          `"deviceCode" = ${sqlText(code.device_code)}`,
        ),
      ).toHaveLength(0);
      const sessionsAfter = await rowsFor(
        s,
        "session",
        `"userId" = ${sqlText(owner.body.user.id)}`,
      );
      expect(sessionsAfter).toHaveLength(sessionsBefore.length + 1);
      const newSessions = sessionsAfter.filter(
        (row) => row.token === winners[0]!.body.access_token,
      );
      expect(newSessions).toHaveLength(1);
      expect(newSessions[0]!.userId).toBe(owner.body.user.id);
      const finalPoll = await pollToken(s.a, origin, code.device_code);
      expect(finalPoll.status).toBe(400);
      expect(await finalPoll.json()).toEqual({
        error: "invalid_grant",
        error_description: "Invalid device code",
      });

      // Unclaimed code cannot be approved or denied.
      const unclaimed = await requestCode(s.a, origin);
      for (const call of [approve, deny]) {
        const response = await call(
          s.a,
          origin,
          unclaimed.user_code,
          owner.cookie,
        );
        expect(response.status).toBe(400);
        expect(await response.json()).toEqual({
          error: "invalid_request",
          error_description:
            "Device code has not been claimed by a verifying session; call `GET /device` with the `user_code` while signed in before approving or denying",
        });
      }

      // Pre-bound user_id: matching user can approve without verify, another
      // user is forbidden; empty user_id is treated as omitted.
      const prebound = await requestCode(s.a, origin, "test-client", {
        user_id: owner.body.user.id,
      });
      const wrongPrebound = await approve(
        s.b,
        origin,
        prebound.user_code,
        other.cookie,
      );
      expect(wrongPrebound.status).toBe(403);
      const preboundApprove = await approve(
        s.a,
        origin,
        prebound.user_code,
        owner.cookie,
      );
      expect(preboundApprove.status).toBe(200);
      const emptyUser = await requestCode(s.a, origin, "test-client", {
        user_id: "",
      });
      const emptyRows = await rowsFor(
        s,
        "deviceCode",
        `"deviceCode" = ${sqlText(emptyUser.device_code)}`,
      );
      expect(emptyRows[0]!.userId).toBeNull();
      const claimEmpty = await verifyCode(
        s.b,
        emptyUser.user_code,
        other.cookie,
      );
      expect(claimEmpty.status).toBe(200);
      expect(await claimEmpty.json()).toMatchObject({
        status: "pending",
        client_id: "test-client",
      });

      // Denial flow: denied status, then access_denied and row deletion.
      const deniedCode = await requestCode(s.a, origin);
      await verifyCode(s.a, deniedCode.user_code, owner.cookie);
      const denied = await deny(
        s.b,
        origin,
        deniedCode.user_code,
        owner.cookie,
      );
      expect(denied.status).toBe(200);
      expect(await denied.json()).toEqual({ success: true });
      const deniedRows = await rowsFor(
        s,
        "deviceCode",
        `"deviceCode" = ${sqlText(deniedCode.device_code)}`,
      );
      expect(deniedRows[0]!.status).toBe("denied");
      const deniedPoll = await pollToken(
        s.a,
        origin,
        deniedCode.device_code,
      );
      expect(deniedPoll.status).toBe(400);
      expect(await deniedPoll.json()).toEqual({
        error: "access_denied",
        error_description: "Access denied",
      });
      expect(
        await rowsFor(
          s,
          "deviceCode",
          `"deviceCode" = ${sqlText(deniedCode.device_code)}`,
        ),
      ).toHaveLength(0);

      // Expiry on verify, approve and poll (row deleted only on poll).
      const expired = await requestCode(s.a, origin);
      await s.db.query(
        'UPDATE "deviceCode" SET "expiresAt" = $1 WHERE "deviceCode" = $2',
        [new Date(Date.now() - 1000).toISOString(), expired.device_code],
      );
      const expiredVerify = await verifyCode(s.a, expired.user_code);
      expect(expiredVerify.status).toBe(400);
      expect(await expiredVerify.json()).toEqual({
        error: "expired_token",
        error_description: "User code has expired",
      });
      const expiredApprove = await approve(
        s.a,
        origin,
        expired.user_code,
        owner.cookie,
      );
      expect(expiredApprove.status).toBe(400);
      expect(await expiredApprove.json()).toEqual({
        error: "expired_token",
        error_description: "User code has expired",
      });
      expect(
        await rowsFor(
          s,
          "deviceCode",
          `"deviceCode" = ${sqlText(expired.device_code)}`,
        ),
      ).toHaveLength(1);
      const expiredPoll = await pollToken(s.a, origin, expired.device_code);
      expect(expiredPoll.status).toBe(400);
      expect(await expiredPoll.json()).toEqual({
        error: "expired_token",
        error_description: "Device code has expired",
      });
      expect(
        await rowsFor(
          s,
          "deviceCode",
          `"deviceCode" = ${sqlText(expired.device_code)}`,
        ),
      ).toHaveLength(0);

      const expiredApproved = await requestCode(s.a, origin);
      await verifyCode(s.a, expiredApproved.user_code, owner.cookie);
      await approve(
        s.a,
        origin,
        expiredApproved.user_code,
        owner.cookie,
      );
      await s.db.query(
        'UPDATE "deviceCode" SET "expiresAt" = $1 WHERE "deviceCode" = $2',
        [new Date(Date.now() - 1000).toISOString(), expiredApproved.device_code],
      );
      const burned = await pollToken(
        s.b,
        origin,
        expiredApproved.device_code,
      );
      expect(burned.status).toBe(400);
      expect(await burned.json()).toEqual({
        error: "expired_token",
        error_description: "Device code has expired",
      });
      expect(
        await rowsFor(
          s,
          "deviceCode",
          `"deviceCode" = ${sqlText(expiredApproved.device_code)}`,
        ),
      ).toHaveLength(0);

      // Missing user lookup preserves the approved code.
      const missingUser = await requestCode(s.a, origin);
      await verifyCode(s.a, missingUser.user_code, owner.cookie);
      await approve(
        s.a,
        origin,
        missingUser.user_code,
        owner.cookie,
      );
      await s.db.query(
        'UPDATE "deviceCode" SET "userId" = $1 WHERE "deviceCode" = $2',
        ["missing-user-id", missingUser.device_code],
      );
      const missingPoll = await pollToken(
        s.a,
        origin,
        missingUser.device_code,
      );
      expect(missingPoll.status).toBe(500);
      expect(await missingPoll.json()).toEqual({
        error: "server_error",
        error_description: "User not found",
      });
      const preserved = await rowsFor(
        s,
        "deviceCode",
        `"deviceCode" = ${sqlText(missingUser.device_code)}`,
      );
      expect(preserved).toHaveLength(1);
      expect(preserved[0]!.status).toBe("approved");

      // Scope omitted yields empty scope in token response.
      const unscoped = await requestCode(s.a, origin);
      await verifyCode(s.a, unscoped.user_code, owner.cookie);
      await approve(s.a, origin, unscoped.user_code, owner.cookie);
      const unscopedGrant = await pollToken(
        s.b,
        origin,
        unscoped.device_code,
      );
      expect(unscopedGrant.status).toBe(200);
      const unscopedBody = (await unscopedGrant.json()) as any;
      expect(unscopedBody.scope).toBe("");

      // Concurrent verification claims exactly one owner; both see pending.
      const racer = await signUp(s.b, origin, "racer");
      const claimed = await requestCode(s.a, origin, "test-client", {
        scope: "read",
      });
      const [verifyOne, verifyTwo] = await Promise.all([
        verifyCode(s.a, claimed.user_code, owner.cookie),
        verifyCode(s.b, claimed.user_code, racer.cookie),
      ]);
      expect(verifyOne.status).toBe(200);
      expect(verifyTwo.status).toBe(200);
      const bodyOne = (await verifyOne.json()) as any;
      const bodyTwo = (await verifyTwo.json()) as any;
      const claimRows = await rowsFor(
        s,
        "deviceCode",
        `"deviceCode" = ${sqlText(claimed.device_code)}`,
      );
      expect([owner.body.user.id, racer.body.user.id]).toContain(
        String(claimRows[0]!.userId),
      );
      const winnerIsOwner = claimRows[0]!.userId === owner.body.user.id;
      const winnerBody = winnerIsOwner ? bodyOne : bodyTwo;
      const loserBody = winnerIsOwner ? bodyTwo : bodyOne;
      expect(winnerBody.client_id).toBe("test-client");
      expect(winnerBody.scope).toBe("read");
      expect(loserBody).not.toHaveProperty("client_id");
      expect(loserBody).not.toHaveProperty("scope");
    });

    // Revoked cached session cannot claim, approve or deny.
    await runPair(deviceAuthorizationCookieCacheProfile, async (s) => {
      const origin = s.profile.origin;
      const created = await signUp(s.a, origin, "cache");
      const initial = await getWithHeaders(s.a, "/get-session", {
        cookie: created.cookie,
      });
      expect(initial.status).toBe(200);
      const cookie = mergeCookies(
        created.cookie,
        cookiesFromResponse(initial),
      );
      const cached = await getWithHeaders(s.b, "/get-session", {
        cookie,
      });
      expect(cached.status).toBe(200);
      const cachedCookie = mergeCookies(cookie, cookiesFromResponse(cached));
      const firstCode = await requestCode(s.a, origin);
      await s.db.query('DELETE FROM "session" WHERE "userId" = $1', [
        created.body.user.id,
      ]);
      const revokedVerify = await verifyCode(
        s.b,
        firstCode.user_code,
        cachedCookie,
      );
      expect(revokedVerify.status).toBe(200);
      expect(await revokedVerify.json()).toEqual({
        user_code: firstCode.user_code,
        status: "pending",
      });
      const rows = await rowsFor(
        s,
        "deviceCode",
        `"deviceCode" = ${sqlText(firstCode.device_code)}`,
      );
      expect(rows[0]!.userId).toBeNull();

      const claimed = await requestCode(s.a, origin);
      const liveCreated = await signUp(s.b, origin, "cache-live");
      const liveSession = await getWithHeaders(s.b, "/get-session", {
        cookie: liveCreated.cookie,
      });
      const liveCookie = mergeCookies(
        liveCreated.cookie,
        cookiesFromResponse(liveSession),
      );
      const claimedVerify = await verifyCode(
        s.b,
        claimed.user_code,
        liveCookie,
      );
      expect(claimedVerify.status).toBe(200);
      const cachedLive = await getWithHeaders(s.a, "/get-session", {
        cookie: liveCookie,
      });
      const cachedLiveCookie = mergeCookies(
        liveCookie,
        cookiesFromResponse(cachedLive),
      );
      await s.db.query('DELETE FROM "session" WHERE "userId" = $1', [
        liveCreated.body.user.id,
      ]);
      for (const call of [approve, deny]) {
        const response = await call(
          s.a,
          origin,
          claimed.user_code,
          cachedLiveCookie,
        );
        expect(response.status).toBe(401);
        expect(await response.json()).toEqual({
          error: "unauthorized",
          error_description: "Authentication required",
        });
      }
      const claimedRows = await rowsFor(
        s,
        "deviceCode",
        `"deviceCode" = ${sqlText(claimed.device_code)}`,
      );
      expect(claimedRows[0]!.status).toBe("pending");
    });
  },
  { timeout: 900_000 },
);

// ---------------------------------------------------------------------------
// Custom generators, normalization, options, verification URI and effects
// ---------------------------------------------------------------------------

it(
  "device_authorization generators normalization options verification URI and effects",
  async () => {
    await runPair(deviceAuthorizationCustomProfile, async (s) => {
      const origin = s.profile.origin;
      const code = await requestCode(s.a, origin);
      expect(code.device_code).toBe("custom-device-code-12345");
      expect(code.user_code).toBe("CUSTOM12");
      const owner = await signUp(s.a, origin, "custom");
      const verify = await verifyCode(s.b, code.user_code, owner.cookie);
      expect(verify.status).toBe(200);
      expect(await verify.json()).toMatchObject({
        user_code: "CUSTOM12",
        status: "pending",
        client_id: "test-client",
      });
      const approveResponse = await approve(
        s.a,
        origin,
        code.user_code,
        owner.cookie,
      );
      expect(approveResponse.status).toBe(200);
      const token = await pollToken(s.b, origin, code.device_code);
      expect(token.status).toBe(200);
      expect((await token.json()) as any).toMatchObject({
        token_type: "Bearer",
      });
    });

    await runPair(deviceAuthorizationSequenceProfile, async (s) => {
      const origin = s.profile.origin;
      const first = await requestCode(s.a, origin);
      expect(first.device_code).toBe("device-code-1");
      expect(first.user_code).toBe("USERCODE1");
      const second = await requestCode(s.a, origin);
      expect(second.device_code).toBe("device-code-2");
      expect(second.user_code).toBe("USERCODE2");
      const rows = await rowsFor(s, "deviceCode");
      expect(rows.map((row) => row.deviceCode).sort()).toEqual([
        "device-code-1",
        "device-code-2",
      ]);
    });

    await runPair(deviceAuthorizationCollisionProfile, async (s) => {
      const origin = s.profile.origin;
      await requestCode(s.a, origin);
      const collision = await createDeviceCode(s.a, origin);
      expect(collision.status).toBe(500);
      expect(await collision.json()).toEqual({
        error: "server_error",
        error_description: "Failed to generate a unique device code",
      });
      expect(await rowsFor(s, "deviceCode")).toHaveLength(1);
    });

    await runPair(deviceAuthorizationOversizeDeviceProfile, async (s) => {
      const origin = s.profile.origin;
      const response = await createDeviceCode(s.a, origin);
      expect(response.status).toBe(400);
      expect(await response.json()).toEqual({
        error: "invalid_request",
        error_description:
          "Generated device code must be at most 191 characters",
      });
      expect(await rowsFor(s, "deviceCode")).toHaveLength(0);
    });

    await runPair(deviceAuthorizationOversizeUserProfile, async (s) => {
      const origin = s.profile.origin;
      const response = await createDeviceCode(s.a, origin);
      expect(response.status).toBe(400);
      expect(await response.json()).toEqual({
        error: "invalid_request",
        error_description:
          "Generated user code must be at most 191 characters",
      });
      expect(await rowsFor(s, "deviceCode")).toHaveLength(0);
    });

    await runPair(deviceAuthorizationUnicodeProfile, async (s) => {
      const origin = s.profile.origin;
      const code = await requestCode(s.a, origin);
      expect(code.device_code).toBe("🦋".repeat(191));
      const rows = await rowsFor(
        s,
        "deviceCode",
        `"deviceCode" = ${sqlText(code.device_code)}`,
      );
      expect(rows).toHaveLength(1);
    });

    await runPair(deviceAuthorizationExactUserCodeProfile, async (s) => {
      const origin = s.profile.origin;
      const owner = await signUp(s.a, origin, "exact");
      const first = await requestCode(s.a, origin);
      expect(first.user_code).toBe("Custom/User-Code");
      const wrongCase = await verifyCode(
        s.b,
        first.user_code.toLowerCase(),
        owner.cookie,
      );
      expect(wrongCase.status).toBe(400);
      expect(await wrongCase.json()).toEqual({
        error: "invalid_request",
        error_description: "Invalid user code",
      });
      const exact = await verifyCode(
        s.a,
        first.user_code,
        owner.cookie,
      );
      expect(exact.status).toBe(200);
      expect(await exact.json()).toMatchObject({ status: "pending" });
      const approved = await approve(
        s.a,
        origin,
        first.user_code,
        owner.cookie,
      );
      expect(approved.status).toBe(200);

      const second = await requestCode(s.b, origin);
      await verifyCode(s.b, second.user_code, owner.cookie);
      const denied = await deny(s.a, origin, second.user_code, owner.cookie);
      expect(denied.status).toBe(200);
    });

    await runPair(deviceAuthorizationNoClientValidationProfile, async (s) => {
      const origin = s.profile.origin;
      const code = await requestCode(s.a, origin, "any-client");
      const unknown = await pollToken(
        s.b,
        origin,
        code.device_code,
        "other-client",
      );
      expect(unknown.status).toBe(400);
      expect(await unknown.json()).toEqual({
        error: "invalid_grant",
        error_description: "Client ID mismatch",
      });
      const pending = await pollToken(
        s.b,
        origin,
        code.device_code,
        "any-client",
      );
      expect(pending.status).toBe(400);
      expect(await pending.json()).toMatchObject({
        error: "authorization_pending",
      });
    });

    await runPair(deviceAuthorizationCustomOptionsProfile, async (s) => {
      const origin = s.profile.origin;
      const code = await requestCode(s.a, origin);
      expect(code.expires_in).toBe(60);
      expect(code.interval).toBe(2);
      expect(code.device_code).toMatch(/^[A-Za-z0-9]{12}$/);
      expect(code.user_code).toHaveLength(6);
      for (const ch of code.user_code) {
        expect(DEFAULT_USER_CODE_CHARSET).toContain(ch);
      }
      const rows = await rowsFor(
        s,
        "deviceCode",
        `"deviceCode" = ${sqlText(code.device_code)}`,
      );
      expect(Number(rows[0]!.pollingInterval)).toBe(2000);
    });

    await runPair(deviceAuthorizationVerificationUriProfile, async (s) => {
      const origin = s.profile.origin;
      const code = await requestCode(s.a, origin);
      expect(code.verification_uri).toBe(`${origin}/auth/device-verify`);
      expect(code.verification_uri_complete).toBe(
        `${origin}/auth/device-verify?user_code=${code.user_code}`,
      );
    });

    await runPair(
      deviceAuthorizationVerificationAbsoluteProfile,
      async (s) => {
        const origin = s.profile.origin;
        const code = await requestCode(s.a, origin);
        expect(code.verification_uri).toBe(
          "https://myapp.example.test/device?lang=en",
        );
        expect(code.verification_uri_complete).toBe(
          `https://myapp.example.test/device?lang=en&user_code=${code.user_code}`,
        );
      },
    );

    await runPair(deviceAuthorizationEffectsProfile, async (s) => {
      const origin = s.profile.origin;
      const response = await createDeviceCode(s.a, origin, "test-client", {
        scope: "read",
      });
      expect(response.status).toBe(200);
      const trace = await record(s);
      const peer = sideLabel(s, s.a);
      const hooks = trace.effects.hooks.filter(
        (hook) =>
          hook.peer === peer && hook.name === "device.auth.request",
      );
      if (sideEmitsEffects(s, s.a)) {
        expect(hooks.length).toBeGreaterThanOrEqual(1);
        expect(hooks[0]!.data).toMatchObject({
          clientId: "test-client",
          scope: "read",
        });
      } else {
        expect(hooks).toHaveLength(0);
      }
    });
  },
  { timeout: 900_000 },
);

// ---------------------------------------------------------------------------
// Rate limiting on /device verification
// ---------------------------------------------------------------------------

it(
  "device_authorization verification rate limit does not limit token polling",
  async () => {
    await runPair(deviceAuthorizationRateLimitProfile, async (s) => {
      const origin = s.profile.origin;
      const responses: Response[] = [];
      for (let attempt = 0; attempt < 6; attempt += 1) {
        responses.push(await verifyCode(s.a, `INVALID${attempt}`));
      }
      expect(responses.slice(0, 5).map((response) => response.status)).toEqual([
        400, 400, 400, 400, 400,
      ]);
      expect(responses[5]!.status).toBe(429);

      const code = await requestCode(s.a, origin);
      for (let poll = 0; poll < 6; poll += 1) {
        const response = await pollToken(s.a, origin, code.device_code);
        expect(response.status).not.toBe(429);
      }
    });
  },
  { timeout: 600_000 },
);

// ---------------------------------------------------------------------------
// Schema variants: mapped UUID, serial and configured IDs with CLI parity
// ---------------------------------------------------------------------------

it(
  "device_authorization mapped UUID serial configured schema and CLI parity",
  async () => {
    const runSchemaTool = async (
      s: Pair,
      expectedPreview?: string[],
    ): Promise<void> => {
      const schemaTool = await ensureSchemaTool();
      const configPath = join(
        "/tmp/opencode",
        `device-auth-schema-${randomBytes(6).toString("hex")}.toml`,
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
        const commands =
          expectedPreview !== undefined
            ? ["preview", "apply", "check"]
            : ["check", "preview", "apply"];
        for (const command of commands) {
          const result = spawnSync(schemaTool, [command, configPath], {
            cwd: join(process.cwd(), ".."),
            env,
            encoding: "utf8",
            timeout: 30_000,
          });
          expect(result.status, `${command}: ${result.stderr}`).toBe(0);
          if (command === "preview") {
            if (expectedPreview !== undefined) {
              for (const fragment of expectedPreview) {
                expect(result.stdout).toContain(fragment);
              }
            } else {
              expect(result.stdout.trim()).toBe("");
            }
          }
        }
      } finally {
        await rm(configPath, { force: true });
      }
    };

    await runPair(deviceAuthorizationMappedProfile, async (s) => {
      const schema = s.profile.schema;
      await s.db.query(
        `ALTER TABLE "${schema}"."app_device_code" ADD COLUMN "legacy_extra" text DEFAULT 'keep'`,
      );
      const origin = s.profile.origin;
      const owner = await signUp(s.a, origin, "mapped");
      expect(owner.body.user.id).toMatch(
        /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i,
      );
      const code = await requestCode(s.a, origin);
      await verifyCode(s.a, code.user_code, owner.cookie);
      const approved = await approve(
        s.a,
        origin,
        code.user_code,
        owner.cookie,
      );
      expect(approved.status).toBe(200);
      const grant = await pollToken(s.b, origin, code.device_code);
      expect(grant.status).toBe(200);
      expect(((await grant.json()) as any).token_type).toBe("Bearer");
      expect(
        await rowsFor(
          s,
          "app_device_code",
          `"device_code" = ${sqlText(code.device_code)}`,
          schema,
        ),
      ).toHaveLength(0);
      const sessionRows = await rowsFor(
        s,
        "app_session",
        `"user_id" = ${sqlText(owner.body.user.id)}`,
        schema,
      );
      expect(sessionRows.length).toBeGreaterThanOrEqual(2);
      await runSchemaTool(s);
    });

    await runPair(deviceAuthorizationSerialProfile, async (s) => {
      const origin = s.profile.origin;
      const owner = await signUp(s.a, origin, "serial");
      expect(String(owner.body.user.id)).toMatch(/^\d+$/);
      const code = await requestCode(s.a, origin);
      const rows = await rowsFor(
        s,
        "deviceCode",
        `"deviceCode" = ${sqlText(code.device_code)}`,
      );
      expect(rows).toHaveLength(1);
      expect(String(rows[0]!.id)).toMatch(/^\d+$/);
      await verifyCode(s.a, code.user_code, owner.cookie);
      await approve(s.a, origin, code.user_code, owner.cookie);
      const grant = await pollToken(s.b, origin, code.device_code);
      expect(grant.status).toBe(200);
      await runSchemaTool(s);
      // Additive migration from a database without the deviceCode table.
      await s.db.query('DROP TABLE "deviceCode"');
      await runSchemaTool(s, [
        'CREATE TABLE "deviceCode"',
        'UNIQUE ("deviceCode")',
        'UNIQUE ("userCode")',
      ]);
      await runSchemaTool(s);
    });

    await runPair(deviceAuthorizationConfiguredProfile, async (s) => {
      const origin = s.profile.origin;
      const owner = await signUp(s.a, origin, "configured");
      expect(String(owner.body.user.id)).toMatch(/^cfg_user-\d+$/);
      const code = await requestCode(s.a, origin);
      const rows = await rowsFor(
        s,
        "deviceCode",
        `"deviceCode" = ${sqlText(code.device_code)}`,
      );
      expect(rows).toHaveLength(1);
      expect(String(rows[0]!.id)).toMatch(/^cfg_deviceCode-\d+$/);
      const verify = await verifyCode(s.a, code.user_code, owner.cookie);
      expect(verify.status, await verify.clone().text()).toBe(200);
      const approved = await approve(s.a, origin, code.user_code, owner.cookie);
      expect(approved.status, await approved.clone().text()).toBe(200);
      const grant = await pollToken(s.a, origin, code.device_code);
      expect(grant.status, await grant.clone().text()).toBe(200);
      const grantBody = (await grant.json()) as {
        access_token: string;
        token_type: string;
      };
      expect(grantBody.token_type).toBe("Bearer");
      const bearerSession = await getWithHeaders(s.b, "/get-session", {
        authorization: `Bearer ${grantBody.access_token}`,
      });
      expect(bearerSession.status).toBe(200);
      expect(
        ((await bearerSession.json()) as { user: { id: string } }).user.id,
      ).toBe(owner.body.user.id);
      await runSchemaTool(s);
    });
  },
  { timeout: 900_000 },
);

// ---------------------------------------------------------------------------
// Disabled sibling, config/TOML validation and startup rejection
// ---------------------------------------------------------------------------

it(
  "device_authorization disabled sibling config TOML validation and startup rejection",
  async () => {
    await runPair(deviceAuthorizationDisabledProfile, async (s) => {
      const origin = s.profile.origin;
      const created = await signUp(s.a, origin, "disabled");
      expect(created.cookie).toContain("better-auth.session_token=");
      for (const [side, method, path] of [
        [s.a, "POST", "/device/code"],
        [s.b, "POST", "/device/token"],
        [s.a, "GET", "/device?user_code=INVALID"],
        [s.b, "POST", "/device/approve"],
        [s.a, "POST", "/device/deny"],
      ] as const) {
        const response =
          method === "GET"
            ? await side.request(path, {
                method: "GET",
                credentials: "omit",
              })
            : await postJson(side, origin, path, {});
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
      expect(rendered).toContain("device_authorization = false");
      expect(rendered).not.toContain("[auth.device_authorization]");
      for (const side of [s.a, s.b]) {
        const inventory = (await directOp(side, "registry.inventory", {})) as {
          features: string[];
          operations: Array<{ id: string }>;
        };
        expect(inventory.features).not.toContain("device_authorization");
        for (const operation of [
          "deviceCode",
          "deviceToken",
          "deviceVerify",
          "deviceApprove",
          "deviceDeny",
        ]) {
          expect(
            inventory.operations.some((entry) => entry.id === operation),
            operation,
          ).toBe(false);
        }
      }
    });

    const rendered = renderBloodHostConfig(deviceAuthorizationProfile);
    expect(rendered).toContain("device_authorization = true");
    expect(rendered).toContain("[auth.device_authorization]");
    expect(rendered).toContain("enabled = true");
    expect(rendered).toContain('expires_in = "5min"');
    expect(rendered).toContain('interval = "1s"');
    expect(rendered).toContain('clients = ["test-client","valid-client-1","valid-client-2"]');
    expect(rendered).not.toContain(deviceAuthorizationProfile.keys.secret);
    const standalone = renderBloodHostConfig(deviceAuthorizationProfile, {
      includeProbeFixtures: false,
    });
    expect(standalone).toContain("[auth.device_authorization]");
    expect(standalone).not.toContain(deviceAuthorizationProfile.keys.secret);
    const optionsRendered = renderBloodHostConfig(
      deviceAuthorizationCustomOptionsProfile,
    );
    expect(optionsRendered).toContain("device_code_length = 12");
    expect(optionsRendered).toContain("user_code_length = 6");
    expect(optionsRendered).toContain('expires_in = "1min"');
    expect(optionsRendered).toContain('interval = "2s"');
    const customRendered = renderBloodHostConfig(
      deviceAuthorizationCustomProfile,
    );
    expect(customRendered).toContain('generate_device_code_kind = "fixed"');
    expect(customRendered).toContain(
      'generate_device_code_value = "custom-device-code-12345"',
    );
    expect(customRendered).toContain('generate_user_code_kind = "fixed"');
    expect(customRendered).toContain('generate_user_code_value = "CUSTOM12"');
    const sequenceRendered = renderBloodHostConfig(
      deviceAuthorizationSequenceProfile,
    );
    expect(sequenceRendered).toContain('generate_device_code_kind = "sequence"');
    expect(sequenceRendered).toContain("device-code-2");
    const verificationRendered = renderBloodHostConfig(
      deviceAuthorizationVerificationUriProfile,
    );
    expect(verificationRendered).toContain(
      'verification_uri = "/auth/device-verify"',
    );
    const mappedRendered = renderBloodHostConfig(
      deviceAuthorizationMappedProfile,
    );
    expect(mappedRendered).toContain('model = "deviceCode"');
    expect(mappedRendered).toContain('table = "app_device_code"');
    expect(mappedRendered).toContain('canonical = "deviceCode"');
    expect(mappedRendered).toContain('column = "device_code"');
    const effectsRendered = renderBloodHostConfig(
      deviceAuthorizationEffectsProfile,
    );
    expect(effectsRendered).toContain('on_device_auth_request_effects = ["device.auth.request"]');
    const standaloneEffects = renderBloodHostConfig(
      deviceAuthorizationEffectsProfile,
      { includeProbeFixtures: false },
    );
    expect(standaloneEffects).toContain("on_device_auth_request_effects = []");

    const expectBothReject = (candidate: Profile): void => {
      expect(() => referenceProfile(candidate)).toThrow();
      expect(() => renderBloodHostConfig(candidate)).toThrow();
    };
    for (const candidate of [
      {
        ...deviceAuthorizationProfile,
        deviceAuthorization: { unknown: true },
      },
      {
        ...deviceAuthorizationProfile,
        deviceAuthorization: { expiresIn: "" },
      },
      {
        ...deviceAuthorizationProfile,
        deviceAuthorization: { expiresIn: "0s" },
      },
      {
        ...deviceAuthorizationProfile,
        deviceAuthorization: { expiresIn: "-5m" },
      },
      {
        ...deviceAuthorizationProfile,
        deviceAuthorization: { expiresIn: "5 minutes ago" },
      },
      {
        ...deviceAuthorizationProfile,
        deviceAuthorization: { expiresIn: "5 fortnights" },
      },
      {
        ...deviceAuthorizationProfile,
        deviceAuthorization: { expiresIn: 300 },
      },
      {
        ...deviceAuthorizationProfile,
        deviceAuthorization: { interval: "0s" },
      },
      {
        ...deviceAuthorizationProfile,
        deviceAuthorization: { deviceCodeLength: 0 },
      },
      {
        ...deviceAuthorizationProfile,
        deviceAuthorization: { deviceCodeLength: 192 },
      },
      {
        ...deviceAuthorizationProfile,
        deviceAuthorization: { deviceCodeLength: 1.5 },
      },
      {
        ...deviceAuthorizationProfile,
        deviceAuthorization: { userCodeLength: 0 },
      },
      {
        ...deviceAuthorizationProfile,
        deviceAuthorization: { userCodeLength: 192 },
      },
      {
        ...deviceAuthorizationProfile,
        deviceAuthorization: { generateDeviceCode: [] },
      },
      {
        ...deviceAuthorizationProfile,
        deviceAuthorization: {
          generateDeviceCode: { kind: "unknown" },
        },
      },
      {
        ...deviceAuthorizationProfile,
        deviceAuthorization: {
          generateDeviceCode: { kind: "default", value: "x" },
        },
      },
      {
        ...deviceAuthorizationProfile,
        deviceAuthorization: {
          generateDeviceCode: { kind: "fixed" },
        },
      },
      {
        ...deviceAuthorizationProfile,
        deviceAuthorization: {
          generateDeviceCode: { kind: "fixed", value: "" },
        },
      },
      {
        ...deviceAuthorizationProfile,
        deviceAuthorization: {
          generateDeviceCode: { kind: "fixed", value: 1 },
        },
      },
      {
        ...deviceAuthorizationProfile,
        deviceAuthorization: {
          generateDeviceCode: { kind: "fixed", value: "x".repeat(4097) },
        },
      },
      {
        ...deviceAuthorizationProfile,
        deviceAuthorization: {
          generateUserCode: { kind: "sequence", values: [] },
        },
      },
      {
        ...deviceAuthorizationProfile,
        deviceAuthorization: {
          generateUserCode: { kind: "sequence", values: [1] },
        },
      },
      {
        ...deviceAuthorizationProfile,
        deviceAuthorization: {
          generateUserCode: {
            kind: "sequence",
            values: new Array(65).fill("x"),
          },
        },
      },
      {
        ...deviceAuthorizationProfile,
        deviceAuthorization: { clients: "test-client" },
      },
      {
        ...deviceAuthorizationProfile,
        deviceAuthorization: { clients: [""] },
      },
      {
        ...deviceAuthorizationProfile,
        deviceAuthorization: { clients: ["a", "a"] },
      },
      {
        ...deviceAuthorizationProfile,
        deviceAuthorization: { clients: new Array(65).fill("client") },
      },
      {
        ...deviceAuthorizationProfile,
        deviceAuthorization: { verificationUri: 123 },
      },
      {
        ...deviceAuthorizationProfile,
        deviceAuthorization: { verificationUri: "bad\nuri" },
      },
      {
        ...deviceAuthorizationProfile,
        deviceAuthorization: {
          verificationUri: `/${"x".repeat(2048)}`,
        },
      },
      {
        ...deviceAuthorizationProfile,
        deviceAuthorization: { onDeviceAuthRequest: "bad effect name" },
      },
      {
        ...deviceAuthorizationProfile,
        deviceAuthorization: {
          schema: { deviceCode: { modelName: "bad name" } },
        },
      },
      {
        ...deviceAuthorizationProfile,
        deviceAuthorization: {
          schema: { deviceCode: { fields: { nope: "col" } } },
        },
      },
      {
        ...deviceAuthorizationProfile,
        deviceAuthorization: {
          schema: { deviceCode: { fields: { deviceCode: "bad col" } } },
        },
      },
    ] as Profile[]) {
      expectBothReject(candidate);
    }
    expect(() =>
      referenceProfile({
        ...deviceAuthorizationProfile,
        deviceAuthorization: {
          onDeviceAuthRequest: () => undefined,
        },
      } as unknown as Profile),
    ).toThrow(/callback/i);
    expect(() =>
      renderBloodHostConfig({
        ...deviceAuthorizationProfile,
        deviceAuthorization: {
          onDeviceAuthRequest: () => undefined,
        },
      } as unknown as Profile),
    ).toThrow(/callback/i);

    const hosts = await ensureBloodHosts();
    const startupSecret =
      "synthetic-device-auth-startup-secret-0123456789abcdef";
    const startupDbPassword = "synthetic-device-auth-db-password";
    const startupDbUrl = `postgresql://postgres:${startupDbPassword}@127.0.0.1:1/unused`;
    const startupToml = (
      extra: string[],
      featuresExtra: string[] = [],
    ): string =>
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
      const directory = await mkdtemp("/tmp/opencode/device-auth-startup-");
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
    const baseSection = [
      "device_authorization = true",
      "",
      "[auth.device_authorization]",
      "enabled = true",
    ];
    const invalidCases = [
      {
        label: "feature flag mismatch",
        text: startupToml([
          "device_authorization = false",
          "",
          "[auth.device_authorization]",
          "enabled = true",
        ]),
        code: "invalid_config",
      },
      {
        label: "unknown device authorization key",
        text: startupToml([
          ...baseSection,
          "unknownKey = true",
        ]),
        code: "unknown_config_key",
      },
      {
        label: "invalid expires_in",
        text: startupToml([
          ...baseSection,
          'expires_in = "not-a-duration"',
        ]),
        code: "invalid_config",
      },
      {
        label: "negative expires_in",
        text: startupToml([
          ...baseSection,
          'expires_in = "-5m"',
        ]),
        code: "invalid_config",
      },
      {
        label: "invalid interval",
        text: startupToml([
          ...baseSection,
          'interval = "0s"',
        ]),
        code: "invalid_config",
      },
      {
        label: "invalid device code length",
        text: startupToml([
          ...baseSection,
          "device_code_length = 192",
        ]),
        code: "invalid_config",
      },
      {
        label: "invalid user code length",
        text: startupToml([
          ...baseSection,
          "user_code_length = 0",
        ]),
        code: "invalid_config",
      },
      {
        label: "invalid generator kind",
        text: startupToml([
          ...baseSection,
          'generate_device_code_kind = "unknown"',
        ]),
        code: "invalid_config",
      },
      {
        label: "fixed generator missing value",
        text: startupToml([
          ...baseSection,
          'generate_device_code_kind = "fixed"',
        ]),
        code: "invalid_config",
      },
      {
        label: "sequence generator empty values",
        text: startupToml([
          ...baseSection,
          'generate_user_code_kind = "sequence"',
          "generate_user_code_values = []",
        ]),
        code: "invalid_config",
      },
      {
        label: "invalid clients",
        text: startupToml([
          ...baseSection,
          'clients = ["a", "a"]',
        ]),
        code: "invalid_config",
      },
      {
        label: "invalid verification uri",
        text: startupToml([
          ...baseSection,
          'verification_uri = "bad\\nuri"',
        ]),
        code: "invalid_config",
      },
      {
        label: "disabled feature with deviceCode model",
        text: startupToml([
          "device_authorization = false",
          "",
          "[[auth.models]]",
          'model = "deviceCode"',
          'table = "deviceCode"',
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
  "device_authorization typed facades direct probes isolation and registry metadata",
  async () => {
    await runPair(deviceAuthorizationProfile, async (s) => {
      const origin = s.profile.origin;
      const owner = await signUp(s.a, origin, "facade");

      const codeFacade = await deviceAuthFacade(s.a, "deviceCode", {
        body: { client_id: "test-client", scope: "read" },
      });
      expect(codeFacade.ok, JSON.stringify(codeFacade)).toBe(true);
      expect(codeFacade.status).toBe(200);
      expect(codeFacade.value.device_code).toMatch(/^[A-Za-z0-9]{40}$/);
      expect(codeFacade.value.user_code).toMatch(/^[A-Z0-9]{8}$/);
      expect(codeFacade.value.expires_in).toBe(300);
      expect(codeFacade.value.interval).toBe(1);

      const anonymousVerifyFacade = await deviceAuthFacade(
        s.b,
        "deviceVerify",
        { query: { user_code: codeFacade.value.user_code } },
      );
      expect(anonymousVerifyFacade.ok, JSON.stringify(anonymousVerifyFacade)).toBe(
        true,
      );
      expect(anonymousVerifyFacade.value.status).toBe("pending");
      expect(anonymousVerifyFacade.value).not.toHaveProperty("client_id");

      const ownerVerifyFacade = await deviceAuthFacade(
        s.b,
        "deviceVerify",
        {
          query: { user_code: codeFacade.value.user_code },
          cookie: owner.cookie,
        },
      );
      expect(ownerVerifyFacade.ok, JSON.stringify(ownerVerifyFacade)).toBe(true);
      expect(ownerVerifyFacade.value.client_id).toBe("test-client");
      expect(ownerVerifyFacade.value.scope).toBe("read");

      const pendingFacade = await deviceAuthFacade(s.a, "deviceToken", {
        body: {
          grant_type: GRANT_TYPE,
          device_code: codeFacade.value.device_code,
          client_id: "test-client",
        },
      });
      expect(pendingFacade.ok).toBe(false);
      expect(pendingFacade.status).toBe(400);
      expect(pendingFacade.code).toBe("authorization_pending");
      expect(pendingFacade.message).toBe("Authorization pending");

      const approveFacade = await deviceAuthFacade(s.a, "deviceApprove", {
        body: { userCode: codeFacade.value.user_code },
        cookie: owner.cookie,
      });
      expect(approveFacade.ok, JSON.stringify(approveFacade)).toBe(true);
      expect(approveFacade.value).toEqual({ success: true });
      await backdateLastPoll(s, codeFacade.value.device_code, 1000);

      const tokenFacade = await deviceAuthFacade(s.b, "deviceToken", {
        body: {
          grant_type: GRANT_TYPE,
          device_code: codeFacade.value.device_code,
          client_id: "test-client",
        },
      });
      expect(tokenFacade.ok, JSON.stringify(tokenFacade)).toBe(true);
      expect(tokenFacade.value.token_type).toBe("Bearer");
      expect(tokenFacade.value.scope).toBe("read");
      expect(tokenFacade.value.expires_in).toBeGreaterThan(0);

      const directCode = await deviceAuthDirect(s.a, "deviceCode", {
        body: { client_id: "test-client" },
      });
      expect(directCode.ok, JSON.stringify(directCode)).toBe(true);
      expect(directCode.status).toBe(200);
      expect(directCode.value.device_code).toMatch(/^[A-Za-z0-9]{40}$/);
      expect(
        directCode.headers?.some(
          ([name, value]) =>
            name === "cache-control" && value === "no-store",
        ),
      ).toBe(true);
      expect(
        directCode.headers?.some(
          ([name, value]) => name === "content-type" && value.includes("application/json"),
        ),
      ).toBe(true);
      const directVerify = await deviceAuthDirect(s.a, "deviceVerify", {
        query: { user_code: directCode.value.user_code },
        cookie: owner.cookie,
      });
      expect(directVerify.ok, JSON.stringify(directVerify)).toBe(true);
      expect(directVerify.value.client_id).toBe("test-client");
      const directPending = await deviceAuthDirect(s.b, "deviceToken", {
        body: {
          grant_type: GRANT_TYPE,
          device_code: directCode.value.device_code,
          client_id: "test-client",
        },
      });
      expect(directPending.ok).toBe(false);
      expect(directPending.status).toBe(400);
      expect(directPending.code).toBe("authorization_pending");
      expect(directPending.message).toBe("Authorization pending");
      const directApprove = await deviceAuthDirect(s.a, "deviceApprove", {
        body: { userCode: directCode.value.user_code },
        cookie: owner.cookie,
      });
      expect(directApprove.ok, JSON.stringify(directApprove)).toBe(true);
      await backdateLastPoll(s, directCode.value.device_code, 1000);
      const directToken = await deviceAuthDirect(s.b, "deviceToken", {
        body: {
          grant_type: GRANT_TYPE,
          device_code: directCode.value.device_code,
          client_id: "test-client",
        },
      });
      expect(directToken.ok, JSON.stringify(directToken)).toBe(true);
      expect(directToken.value.token_type).toBe("Bearer");
      expect(
        directToken.headers?.some(
          ([name, value]) =>
            name === "cache-control" && value === "no-store",
        ),
      ).toBe(true);

      const denyCode = await deviceAuthDirect(s.a, "deviceCode", {
        body: { client_id: "test-client" },
      });
      await deviceAuthDirect(s.a, "deviceVerify", {
        query: { user_code: denyCode.value.user_code },
        cookie: owner.cookie,
      });
      const directDeny = await deviceAuthDirect(s.b, "deviceDeny", {
        body: { userCode: denyCode.value.user_code },
        cookie: owner.cookie,
      });
      expect(directDeny.ok, JSON.stringify(directDeny)).toBe(true);
      expect(directDeny.value).toEqual({ success: true });

      const invalidCodeFacade = await deviceAuthFacade(s.a, "deviceCode", {
        body: {},
      });
      expect(invalidCodeFacade.ok).toBe(false);
      expect(invalidCodeFacade.status).toBe(400);
      expect(invalidCodeFacade.code).toBe("invalid_request");
      expect(invalidCodeFacade.message).toContain("[body.client_id]");
      const invalidApproveFacade = await deviceAuthFacade(
        s.a,
        "deviceApprove",
        { body: {}, cookie: owner.cookie },
      );
      expect(invalidApproveFacade.ok).toBe(false);
      expect(invalidApproveFacade.status).toBe(400);
      expect(invalidApproveFacade.code).toBe("VALIDATION_ERROR");
      expect(invalidApproveFacade.message).toContain("[body.userCode]");
      const unauthorizedApprove = await deviceAuthFacade(
        s.a,
        "deviceApprove",
        { body: { userCode: "INVALID1" } },
      );
      expect(unauthorizedApprove.ok).toBe(false);
      expect(unauthorizedApprove.status).toBe(401);
      expect(unauthorizedApprove.code).toBe("unauthorized");
      expect(unauthorizedApprove.message).toBe("Authentication required");

      // Private probe operations are never mounted on public HTTP.
      for (const operation of [
        "deviceAuthorization.facade.deviceCode",
        "deviceAuthorization.direct.deviceCode",
        "deviceAuthorization.facade.deviceToken",
        "deviceAuthorization.direct.deviceToken",
        "deviceAuthorization.facade.deviceVerify",
        "deviceAuthorization.direct.deviceVerify",
        "deviceAuthorization.facade.deviceApprove",
        "deviceAuthorization.direct.deviceApprove",
        "deviceAuthorization.facade.deviceDeny",
        "deviceAuthorization.direct.deviceDeny",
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
          ["deviceCode", "POST", "/device/code"],
          ["deviceToken", "POST", "/device/token"],
          ["deviceVerify", "GET", "/device"],
          ["deviceApprove", "POST", "/device/approve"],
          ["deviceDeny", "POST", "/device/deny"],
        ] as const) {
          expect(byId.get(id)?.path, id).toBe(path);
          expect(byId.get(id)?.method, id).toBe(method);
          expect(byId.get(id)?.visibility, id).toBe("public");
        }
        expect(
          summary.operations.some((op) =>
            op.id.startsWith("deviceAuthorization."),
          ),
        ).toBe(false);
        if (bloodSide !== null && side === bloodSide) {
          expect(summary.features).toContain("device_authorization");
        }
      }
    });
  },
  { timeout: 600_000 },
);
