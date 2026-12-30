import { spawnSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { expect, it } from "bun:test";
import { renderBloodHostConfig } from "../harness/blood.js";
import {
  seedAuthenticatedUserForSide,
  seedSessionForEmail,
} from "../harness/fast-seed.js";
import { runPair, scenario, type Pair, type Side } from "../harness/pair.js";
import { ensureBloodHosts, ensureSchemaTool } from "../harness/probes.js";
import { referenceProfile, type Profile } from "../harness/profile.js";
import {
  API_KEY_FIXED_GENERATOR_VALUE,
  apiKeyConfiguredProfile,
  apiKeyCustomHeaderProfile,
  apiKeyDisabledHashingProfile,
  apiKeyDisabledProfile,
  apiKeyExpirationDisabledProfile,
  apiKeyFixedGeneratorProfile,
  apiKeyMappedProfile,
  apiKeyMultiConfigProfile,
  apiKeyNoDefaultProfile,
  apiKeyNoStartProfile,
  apiKeyOptionsProfile,
  apiKeyOrgProfile,
  apiKeyProfile,
  apiKeyRateLimitProfile,
  apiKeyRestrictedProfile,
  apiKeySerialProfile,
  apiKeySessionProfile,
  apiKeySessionRateLimitProfile,
} from "../profiles/api_key.js";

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

function getJson(
  side: Side,
  origin: string,
  path: string,
  headers: Record<string, string> = {},
): Promise<Response> {
  return side.request(path, {
    method: "GET",
    credentials: "omit",
    headers: { origin, ...headers },
  });
}

function cookieFromResponse(response: Response): string {
  const entry = response.headers
    .getSetCookie()
    .find((value) => value.startsWith("better-auth.session_token="));
  if (!entry) throw new Error("session cookie missing");
  return entry.split(";")[0]!;
}

function sha256Base64Url(value: string): string {
  return createHash("sha256").update(value).digest("base64url");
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
): Promise<{
  email: string;
  password: string;
  userId: string;
  response: Response;
}> {
  const email = uniqueEmail(label);
  const seeded = await seedAuthenticatedUserForSide(side, {
    label,
    name: `API Key ${label}`,
    email,
    createSession: false,
  });
  if (seeded) {
    return {
      email: seeded.email,
      password: seeded.password,
      userId: seeded.userId,
      response: new Response(
        JSON.stringify({ user: { id: seeded.userId, email: seeded.email } }),
        { status: 200, headers: { "content-type": "application/json" } },
      ),
    };
  }
  const password = syntheticPassword();
  const response = await postJson(side, origin, "/sign-up/email", {
    name: `API Key ${label}`,
    email,
    password,
  });
  expect(response.status).toBe(200);
  const body = (await response.json()) as { user: { id: string; email: string } };
  return { email, password, userId: String(body.user.id), response };
}

async function signIn(
  side: Side,
  origin: string,
  email: string,
  password: string,
): Promise<{ response: Response; cookie: string; userId: string }> {
  const seeded = await seedSessionForEmail(side, email);
  if (seeded) {
    return {
      response: new Response(
        JSON.stringify({
          token: seeded.token,
          user: { id: seeded.userId, email },
        }),
        {
          status: 200,
          headers: {
            "content-type": "application/json",
            "set-cookie": seeded.setCookieHeader,
          },
        },
      ),
      cookie: seeded.cookie,
      userId: seeded.userId,
    };
  }
  const response = await postJson(side, origin, "/sign-in/email", {
    email,
    password,
  });
  expect(response.status).toBe(200);
  const body = (await response.json()) as { user: { id: string } };
  return {
    response,
    cookie: cookieFromResponse(response),
    userId: String(body.user.id),
  };
}

async function createKeyDirect(
  side: Side,
  body: Record<string, unknown>,
  input: Record<string, unknown> = {},
): Promise<{
  ok: boolean;
  status?: number;
  code?: string;
  message?: string;
  value?: Record<string, any>;
}> {
  return (await directOp(side, "apiKey.direct.createApiKey", {
    ...input,
    body,
  })) as {
    ok: boolean;
    status?: number;
    code?: string;
    message?: string;
    value?: Record<string, any>;
  };
}

async function verifyDirect(
  side: Side,
  body: Record<string, unknown>,
  input: Record<string, unknown> = {},
): Promise<{
  ok: boolean;
  status?: number;
  code?: string;
  message?: string;
  value?: Record<string, any>;
}> {
  return (await directOp(side, "apiKey.direct.verifyApiKey", {
    ...input,
    body,
  })) as {
    ok: boolean;
    status?: number;
    code?: string;
    message?: string;
    value?: Record<string, any>;
  };
}

// ---------------------------------------------------------------------------
// Required scenario: last allowance race and no HTTP verification route
// ---------------------------------------------------------------------------

scenario("api_key", async (s) => {
  const origin = s.profile.origin;
  const created = await signUp(s.a, origin, "last-allowance");
  const login = await signIn(s.a, origin, created.email, created.password);
  const cookie = login.cookie;

  const keyResult = await createKeyDirect(s.a, {
    userId: created.userId,
    remaining: 1,
  });
  expect(keyResult.ok).toBe(true);
  expect(keyResult.status).toBe(200);
  const apiKey = keyResult.value!;
  expect(apiKey.remaining).toBe(1);
  expect(apiKey.refillAmount).toBeNull();
  expect(apiKey.refillInterval).toBeNull();
  expect(apiKey.referenceId).toBe(created.userId);
  expect(apiKey.configId).toBe("default");
  expect(apiKey.enabled).toBe(true);
  expect(apiKey.rateLimitEnabled).toBe(true);
  expect(apiKey.rateLimitMax).toBe(10);
  expect(apiKey.rateLimitTimeWindow).toBe(86400000);
  expect(apiKey.requestCount).toBe(0);
  expect(apiKey.metadata).toBeNull();
  expect(apiKey.permissions).toBeNull();
  expect(typeof apiKey.key).toBe("string");
  expect(apiKey.key).toMatch(/^[A-Za-z0-9]{64}$/);

  const rawRows = await rowsFor(s, "apikey", `"id" = '${String(apiKey.id).replaceAll("'", "''")}'`);
  expect(rawRows).toHaveLength(1);
  expect(rawRows[0]!.key).toBe(sha256Base64Url(apiKey.key));
  expect(rawRows[0]!.key).not.toBe(apiKey.key);

  const [first, second] = await Promise.all([
    verifyDirect(s.a, { key: apiKey.key }),
    verifyDirect(s.b, { key: apiKey.key }),
  ]);
  expect(first.ok).toBe(true);
  expect(second.ok).toBe(true);
  expect(first.status).toBe(200);
  expect(second.status).toBe(200);
  const results = [first.value!, second.value!];
  expect(results.filter((r) => r.valid)).toHaveLength(1);
  const winner = results.find((r) => r.valid)!;
  const loser = results.find((r) => !r.valid)!;
  expect(winner.error).toBeNull();
  expect(winner.key.key).toBeUndefined();
  expect(winner.key.remaining).toBe(0);
  expect(loser.key).toBeNull();
  expect(loser.error.code).toBe("USAGE_EXCEEDED");
  expect(loser.error.message).toBe("API Key has reached its usage limit");

  let finalRows = await rowsFor(
    s,
    "apikey",
    `"id" = '${String(apiKey.id).replaceAll("'", "''")}'`,
  );
  if (finalRows.length > 0) {
    expect(Number(finalRows[0]!.remaining)).toBe(0);
    expect(finalRows[0]!.lastRequest).not.toBeNull();
    expect(Number(finalRows[0]!.requestCount)).toBe(1);
    const exhausted = await verifyDirect(s.b, { key: apiKey.key });
    expect(exhausted.ok).toBe(true);
    expect(exhausted.value!.valid).toBe(false);
    expect(exhausted.value!.error.code).toBe("USAGE_EXCEEDED");
    finalRows = await rowsFor(
      s,
      "apikey",
      `"id" = '${String(apiKey.id).replaceAll("'", "''")}'`,
    );
  }
  expect(finalRows).toHaveLength(0);
  const exhaustedGet = await getJson(
    s.a,
    origin,
    `/api-key/get?id=${encodeURIComponent(String(apiKey.id))}`,
    { cookie },
  );
  expect(exhaustedGet.status).toBe(404);
  const exhaustedList = await getJson(s.a, origin, "/api-key/list", { cookie });
  expect(exhaustedList.status).toBe(200);
  expect(
    ((await exhaustedList.json()) as { apiKeys: Array<{ id: string }> }).apiKeys.some(
      (entry) => entry.id === apiKey.id,
    ),
  ).toBe(false);
  const exhaustedUpdate = await postJson(
    s.a,
    origin,
    "/api-key/update",
    { keyId: apiKey.id, name: "resurrect" },
    { cookie },
  );
  expect(exhaustedUpdate.status).toBe(404);
  expect(((await exhaustedUpdate.json()) as { code?: string }).code).toBe(
    "KEY_NOT_FOUND",
  );

  // Verification is server-only: no HTTP route is mounted on either host.
  for (const side of [s.a, s.b]) {
    const verifyHttp = await postJson(side, origin, "/api-key/verify", {
      key: apiKey.key,
    });
    expect(verifyHttp.status).toBe(404);
    const cleanupHttp = await postJson(
      side,
      origin,
      "/api-key/delete-all-expired-api-keys",
      {},
    );
    expect(cleanupHttp.status).toBe(404);
  }
});

// ---------------------------------------------------------------------------
// CRUD, redaction, metadata/scopes, expiry cleanup, disabled keys and errors
// ---------------------------------------------------------------------------

it("api_key CRUD, redaction, expiry cleanup and error behavior", async () => {
  await runPair(apiKeyProfile, async (s) => {
    const origin = s.profile.origin;
    const owner = await signUp(s.a, origin, "crud-owner");
    const login = await signIn(s.a, origin, owner.email, owner.password);
    const cookie = login.cookie;
    const other = await signUp(s.a, origin, "crud-other");
    const otherLogin = await signIn(s.a, origin, other.email, other.password);

    // Client create without session is unauthorized.
    const anonymousCreate = await postJson(s.a, origin, "/api-key/create", {});
    expect(anonymousCreate.status).toBe(401);
    const anonymousBody = (await anonymousCreate.json()) as { code?: string; message?: string };
    expect(anonymousBody.code).toBe("UNAUTHORIZED_SESSION");
    expect(anonymousBody.message).toBe("Unauthorized or invalid session");

    // Default HTTP create returns the full key once.
    const createResponse = await postJson(
      s.a,
      origin,
      "/api-key/create",
      {},
      { cookie },
    );
    expect(createResponse.status).toBe(200);
    const createdKey = (await createResponse.json()) as Record<string, any>;
    expect(createdKey.key).toMatch(/^[A-Za-z0-9]{64}$/);
    expect(createdKey.id).toBeDefined();
    expect(createdKey.configId).toBe("default");
    expect(createdKey.referenceId).toBe(owner.userId);
    expect(createdKey.name).toBeNull();
    expect(createdKey.prefix).toBeNull();
    expect(createdKey.start).toBe(createdKey.key.slice(0, 6));
    expect(createdKey.refillInterval).toBeNull();
    expect(createdKey.refillAmount).toBeNull();
    expect(createdKey.lastRefillAt).toBeNull();
    expect(createdKey.enabled).toBe(true);
    expect(createdKey.rateLimitEnabled).toBe(true);
    expect(createdKey.rateLimitTimeWindow).toBe(86400000);
    expect(createdKey.rateLimitMax).toBe(10);
    expect(createdKey.requestCount).toBe(0);
    expect(createdKey.remaining).toBeNull();
    expect(createdKey.lastRequest).toBeNull();
    expect(createdKey.expiresAt).toBeNull();
    expect(createdKey.metadata).toBeNull();
    expect(createdKey.permissions).toBeNull();
    expect(typeof createdKey.createdAt).toBe("string");
    expect(typeof createdKey.updatedAt).toBe("string");

    const stored = await rowsFor(
      s,
      "apikey",
      `"id" = '${String(createdKey.id).replaceAll("'", "''")}'`,
    );
    expect(stored).toHaveLength(1);
    expect(stored[0]!.key).toBe(sha256Base64Url(createdKey.key));
    expect(stored[0]!.key).not.toBe(createdKey.key);
    expect(stored[0]!.start).toBe(createdKey.key.slice(0, 6));

    // Client can set allowed fields.
    const allowedResponse = await postJson(
      s.a,
      origin,
      "/api-key/create",
      { name: "http key", prefix: "http_", expiresIn: 86400 },
      { cookie },
    );
    expect(allowedResponse.status).toBe(200);
    const allowedKey = (await allowedResponse.json()) as Record<string, any>;
    expect(allowedKey.name).toBe("http key");
    expect(allowedKey.prefix).toBe("http_");
    expect(allowedKey.key.startsWith("http_")).toBe(true);
    expect(allowedKey.start).toBe(allowedKey.key.slice(0, 6));
    const expiresMs = Date.parse(String(allowedKey.expiresAt));
    expect(expiresMs).toBeGreaterThan(Date.now() + 86000 * 1000);
    expect(expiresMs).toBeLessThan(Date.now() + 87000 * 1000);

    // Server-only properties are rejected from client requests.
    for (const body of [
      { remaining: 5 },
      { refillAmount: 5, refillInterval: 1000 },
      { rateLimitMax: 3 },
      { rateLimitTimeWindow: 1000 },
      { rateLimitEnabled: false },
      { permissions: { files: ["read"] } },
    ]) {
      const response = await postJson(s.a, origin, "/api-key/create", body, {
        cookie,
      });
      expect(response.status, JSON.stringify(body)).toBe(400);
      const errorBody = (await response.json()) as { code?: string; message?: string };
      expect(errorBody.code).toBe("SERVER_ONLY_PROPERTY");
      expect(errorBody.message).toBe(
        "The property you're trying to set can only be set from the server auth instance only.",
      );
    }

    // Client cannot pass userId; missing session is unauthorized.
    const userIdHttp = await postJson(
      s.a,
      origin,
      "/api-key/create",
      { userId: other.userId },
      { cookie },
    );
    expect(userIdHttp.status).toBe(401);
    expect(((await userIdHttp.json()) as { code?: string }).code).toBe(
      "UNAUTHORIZED_SESSION",
    );
    const noSessionServerOnly = await postJson(s.a, origin, "/api-key/create", {
      userId: owner.userId,
      remaining: 2,
    });
    expect(noSessionServerOnly.status).toBe(400);
    expect(((await noSessionServerOnly.json()) as { code?: string }).code).toBe(
      "SERVER_ONLY_PROPERTY",
    );

    // Prefix validation and refill pair validation.
    const badPrefix = await postJson(
      s.a,
      origin,
      "/api-key/create",
      { prefix: "bad prefix!" },
      { cookie },
    );
    expect(badPrefix.status).toBe(400);
    const badPrefixBody = (await badPrefix.json()) as { code?: string; message?: string };
    expect(badPrefixBody.code).toBe("VALIDATION_ERROR");
    expect(badPrefixBody.message).toContain(
      "Invalid prefix format, must be alphanumeric and contain only underscores and hyphens.",
    );

    const metadataDisabled = await createKeyDirect(s.a, {
      userId: owner.userId,
      metadata: { tier: "gold" },
    });
    expect(metadataDisabled.ok).toBe(false);
    expect(metadataDisabled.status).toBe(400);
    expect(metadataDisabled.code).toBe("METADATA_DISABLED");
    expect(metadataDisabled.message).toBe("Metadata is disabled.");

    const refillAmountOnly = await createKeyDirect(s.a, {
      userId: owner.userId,
      refillAmount: 5,
    });
    expect(refillAmountOnly.ok).toBe(false);
    expect(refillAmountOnly.status).toBe(400);
    expect(refillAmountOnly.code).toBe("REFILL_AMOUNT_AND_INTERVAL_REQUIRED");
    expect(refillAmountOnly.message).toBe(
      "refillAmount is required when refillInterval is provided",
    );
    const refillIntervalOnly = await createKeyDirect(s.a, {
      userId: owner.userId,
      refillInterval: 1000,
    });
    expect(refillIntervalOnly.ok).toBe(false);
    expect(refillIntervalOnly.status).toBe(400);
    expect(refillIntervalOnly.code).toBe("REFILL_INTERVAL_AND_AMOUNT_REQUIRED");
    expect(refillIntervalOnly.message).toBe(
      "refillInterval is required when refillAmount is provided",
    );

    // Server-direct create with permissions, remaining and refill fields.
    const serverCreated = await createKeyDirect(s.a, {
      userId: owner.userId,
      name: "server key",
      remaining: 5,
      permissions: { files: ["read", "write"], users: ["read"] },
      rateLimitEnabled: false,
    });
    expect(serverCreated.ok).toBe(true);
    const serverKey = serverCreated.value!;
    expect(serverKey.referenceId).toBe(owner.userId);
    expect(serverKey.remaining).toBe(5);
    expect(serverKey.rateLimitEnabled).toBe(false);
    expect(serverKey.permissions).toEqual({
      files: ["read", "write"],
      users: ["read"],
    });

    // Server create with explicit remaining null / refill fields.
    const nullRemaining = await createKeyDirect(s.a, {
      userId: owner.userId,
      remaining: null,
      refillAmount: 4,
      refillInterval: 1000,
    });
    expect(nullRemaining.ok).toBe(true);
    expect(nullRemaining.value!.remaining).toBeNull();
    expect(nullRemaining.value!.refillAmount).toBe(4);
    expect(nullRemaining.value!.refillInterval).toBe(1000);
    const zeroRemaining = await createKeyDirect(s.a, {
      userId: owner.userId,
      remaining: 0,
      refillAmount: 4,
      refillInterval: 1000,
    });
    expect(zeroRemaining.ok).toBe(true);
    expect(zeroRemaining.value!.remaining).toBe(0);

    // Get redacts key and returns parsed permissions; ownership is enforced.
    const getResponse = await getJson(
      s.a,
      origin,
      `/api-key/get?id=${encodeURIComponent(String(serverKey.id))}`,
      { cookie },
    );
    expect(getResponse.status).toBe(200);
    const got = (await getResponse.json()) as Record<string, any>;
    expect(got.id).toBe(serverKey.id);
    expect(got).not.toHaveProperty("key");
    expect(got.permissions).toEqual({
      files: ["read", "write"],
      users: ["read"],
    });
    expect(got.metadata).toBeNull();

    const getMissing = await getJson(
      s.a,
      origin,
      "/api-key/get?id=missing-id",
      { cookie },
    );
    expect(getMissing.status).toBe(404);
    expect(((await getMissing.json()) as { code?: string }).code).toBe(
      "KEY_NOT_FOUND",
    );
    const getOther = await getJson(
      s.a,
      origin,
      `/api-key/get?id=${encodeURIComponent(String(serverKey.id))}`,
      { cookie: otherLogin.cookie },
    );
    expect(getOther.status).toBe(404);
    expect(((await getOther.json()) as { code?: string }).code).toBe(
      "KEY_NOT_FOUND",
    );
    const getAnonymous = await getJson(
      s.a,
      origin,
      `/api-key/get?id=${encodeURIComponent(String(serverKey.id))}`,
    );
    expect(getAnonymous.status).toBe(401);
    const getInvalid = await getJson(s.a, origin, "/api-key/get", { cookie });
    expect(getInvalid.status).toBe(400);
    expect(((await getInvalid.json()) as { code?: string }).code).toBe(
      "VALIDATION_ERROR",
    );

    // List with pagination/sorting and redaction.
    const listResponse = await getJson(s.a, origin, "/api-key/list", { cookie });
    expect(listResponse.status).toBe(200);
    const list = (await listResponse.json()) as {
      apiKeys: Array<Record<string, any>>;
      total: number;
      limit?: number;
      offset?: number;
    };
    expect(list.total).toBeGreaterThanOrEqual(5);
    expect(list.apiKeys.length).toBe(list.total);
    expect(list).not.toHaveProperty("limit");
    expect(list).not.toHaveProperty("offset");
    for (const item of list.apiKeys) {
      expect(item).not.toHaveProperty("key");
      expect(item.referenceId).toBe(owner.userId);
    }
    const sortedResponse = await getJson(
      s.a,
      origin,
      "/api-key/list?limit=2&offset=1&sortBy=name&sortDirection=asc",
      { cookie },
    );
    expect(sortedResponse.status).toBe(200);
    const sorted = (await sortedResponse.json()) as {
      apiKeys: Array<Record<string, any>>;
      total: number;
      limit: number;
      offset: number;
    };
    expect(sorted.total).toBe(list.total);
    expect(sorted.apiKeys).toHaveLength(2);
    expect(sorted.limit).toBe(2);
    expect(sorted.offset).toBe(1);
    const names = sorted.apiKeys.map((entry) => entry.name ?? "");
    expect(names).toEqual(["server key", ""]);
    const listAnonymous = await getJson(s.a, origin, "/api-key/list");
    expect(listAnonymous.status).toBe(401);

    // Update: client allowed fields, no values, validation, redaction.
    const updateResponse = await postJson(
      s.a,
      origin,
      "/api-key/update",
      { keyId: serverKey.id, name: "renamed", enabled: false },
      { cookie },
    );
    expect(updateResponse.status).toBe(200);
    const updated = (await updateResponse.json()) as Record<string, any>;
    expect(updated.id).toBe(serverKey.id);
    expect(updated.name).toBe("renamed");
    expect(updated.enabled).toBe(false);
    expect(updated.remaining).toBe(5);
    expect(updated.lastRequest).toBeNull();
    expect(updated).not.toHaveProperty("key");

    const disabledVerify = await verifyDirect(s.a, { key: serverKey.key });
    expect(disabledVerify.ok).toBe(true);
    expect(disabledVerify.value!.valid).toBe(false);
    expect(disabledVerify.value!.error.code).toBe("KEY_DISABLED");
    expect(disabledVerify.value!.error.message).toBe("API Key is disabled");

    const enableResponse = await postJson(
      s.a,
      origin,
      "/api-key/update",
      { keyId: serverKey.id, enabled: true, expiresIn: 172800 },
      { cookie },
    );
    expect(enableResponse.status).toBe(200);
    const enabledKey = (await enableResponse.json()) as Record<string, any>;
    expect(enabledKey.enabled).toBe(true);
    expect(Date.parse(String(enabledKey.expiresAt))).toBeGreaterThan(
      Date.now() + 7000 * 1000,
    );

    const clearExpiry = await postJson(
      s.a,
      origin,
      "/api-key/update",
      { keyId: serverKey.id, expiresIn: null },
      { cookie },
    );
    expect(clearExpiry.status).toBe(200);
    expect(((await clearExpiry.json()) as { expiresAt?: unknown }).expiresAt).toBeNull();

    const noValues = await postJson(
      s.a,
      origin,
      "/api-key/update",
      { keyId: serverKey.id },
      { cookie },
    );
    expect(noValues.status).toBe(400);
    expect(((await noValues.json()) as { code?: string }).code).toBe(
      "NO_VALUES_TO_UPDATE",
    );
    for (const badName of ["", "x".repeat(33)]) {
      const bad = await postJson(
        s.a,
        origin,
        "/api-key/update",
        { keyId: serverKey.id, name: badName },
        { cookie },
      );
      expect(bad.status).toBe(400);
      const badBody = (await bad.json()) as { code?: string; message?: string };
      expect(badBody.code).toBe("INVALID_NAME_LENGTH");
      expect(badBody.message).toBe(
        "The name length is either too large or too small.",
      );
    }
    const serverOnlyUpdate = await postJson(
      s.a,
      origin,
      "/api-key/update",
      { keyId: serverKey.id, remaining: 9 },
      { cookie },
    );
    expect(serverOnlyUpdate.status).toBe(400);
    expect(((await serverOnlyUpdate.json()) as { code?: string }).code).toBe(
      "SERVER_ONLY_PROPERTY",
    );
    const anonymousUpdate = await postJson(s.a, origin, "/api-key/update", {
      keyId: serverKey.id,
      name: "x",
    });
    expect(anonymousUpdate.status).toBe(401);
    const updateMissing = await postJson(
      s.a,
      origin,
      "/api-key/update",
      { keyId: "missing", name: "x" },
      { cookie },
    );
    expect(updateMissing.status).toBe(404);
    const updateOther = await postJson(
      s.a,
      origin,
      "/api-key/update",
      { keyId: serverKey.id, name: "stolen" },
      { cookie: otherLogin.cookie },
    );
    expect(updateOther.status).toBe(404);

    // Server-direct update of server-only fields and permissions.
    const directUpdate = (await directOp(s.a, "apiKey.direct.updateApiKey", {
      body: {
        keyId: serverKey.id,
        userId: owner.userId,
        remaining: 7,
        refillAmount: 3,
        refillInterval: 60000,
        permissions: { files: ["read"], reports: ["read"] },
        metadata: { ignored: true },
      },
    })) as { ok: boolean; status?: number; value?: Record<string, any> };
    expect(directUpdate.ok).toBe(true);
    expect(directUpdate.status).toBe(200);
    expect(directUpdate.value!.remaining).toBe(7);
    expect(directUpdate.value!.refillAmount).toBe(3);
    expect(directUpdate.value!.refillInterval).toBe(60000);
    expect(directUpdate.value!.permissions).toEqual({
      files: ["read"],
      reports: ["read"],
    });
    expect(directUpdate.value!.metadata).toBeNull();
    const refillOnlyUpdate = (await directOp(
      s.a,
      "apiKey.direct.updateApiKey",
      {
        body: {
          keyId: serverKey.id,
          userId: owner.userId,
          refillInterval: 1000,
        },
      },
    )) as { ok: boolean; status?: number; code?: string; message?: string };
    expect(refillOnlyUpdate.ok).toBe(false);
    expect(refillOnlyUpdate.code).toBe("REFILL_INTERVAL_AND_AMOUNT_REQUIRED");
    const amountOnlyUpdate = (await directOp(
      s.a,
      "apiKey.direct.updateApiKey",
      {
        body: { keyId: serverKey.id, userId: owner.userId, refillAmount: 2 },
      },
    )) as { ok: boolean; status?: number; code?: string; message?: string };
    expect(amountOnlyUpdate.ok).toBe(false);
    expect(amountOnlyUpdate.code).toBe("REFILL_AMOUNT_AND_INTERVAL_REQUIRED");
    const permissionsNullUpdate = (await directOp(
      s.a,
      "apiKey.direct.updateApiKey",
      {
        body: { keyId: serverKey.id, userId: owner.userId, permissions: null },
      },
    )) as { ok: boolean; status?: number; value?: Record<string, any> };
    expect(permissionsNullUpdate.ok).toBe(true);
    expect(permissionsNullUpdate.value!.permissions).toBeNull();

    // Verify permissions matching and mismatch.
    const permKey = (await createKeyDirect(s.a, {
      userId: owner.userId,
      permissions: { files: ["read", "write"], users: ["read"] },
      rateLimitEnabled: false,
    })).value!;
    const match = await verifyDirect(s.a, {
      key: permKey.key,
      permissions: { files: ["read"] },
    });
    expect(match.ok).toBe(true);
    expect(match.value!.valid).toBe(true);
    expect(match.value!.key.permissions).toEqual({
      files: ["read", "write"],
      users: ["read"],
    });
    const mismatch = await verifyDirect(s.a, {
      key: permKey.key,
      permissions: { files: ["delete"] },
    });
    expect(mismatch.value!.valid).toBe(false);
    expect(mismatch.value!.error.code).toBe("KEY_NOT_FOUND");
    const noPermKey = (await createKeyDirect(s.a, {
      userId: owner.userId,
      rateLimitEnabled: false,
    })).value!;
    const missingPermissions = await verifyDirect(s.a, {
      key: noPermKey.key,
      permissions: { files: ["read"] },
    });
    expect(missingPermissions.value!.valid).toBe(false);
    expect(missingPermissions.value!.error.code).toBe("KEY_NOT_FOUND");

    // Verify error behavior for invalid/disabled/expired keys.
    const invalidVerify = await verifyDirect(s.a, { key: "invalid" });
    expect(invalidVerify.ok).toBe(true);
    expect(invalidVerify.value!.valid).toBe(false);
    expect(invalidVerify.value!.error.code).toBe("INVALID_API_KEY");
    expect(invalidVerify.value!.error.message).toBe("Invalid API key.");
    expect(invalidVerify.value!.key).toBeNull();

    const expiredKey = (await createKeyDirect(s.a, {
      userId: owner.userId,
      expiresIn: 86400,
      rateLimitEnabled: false,
    })).value!;
    await s.db.query(
      `UPDATE "apikey" SET "expiresAt" = $1 WHERE "id" = $2`,
      [new Date(Date.now() - 60_000).toISOString(), expiredKey.id],
    );
    const expiredVerify = await verifyDirect(s.a, { key: expiredKey.key });
    expect(expiredVerify.ok).toBe(true);
    expect(expiredVerify.value!.valid).toBe(false);
    expect(expiredVerify.value!.error.code).toBe("KEY_EXPIRED");
    expect(expiredVerify.value!.error.message).toBe("API Key has expired");
    expect(
      await rowsFor(
        s,
        "apikey",
        `"id" = '${String(expiredKey.id).replaceAll("'", "''")}'`,
      ),
    ).toHaveLength(0);

    // delete-all-expired-api-keys is server-only and removes expired rows.
    const expiredCleanup = (await createKeyDirect(s.a, {
      userId: owner.userId,
      expiresIn: 86400,
      rateLimitEnabled: false,
    })).value!;
    const liveCleanup = (await createKeyDirect(s.a, {
      userId: owner.userId,
      expiresIn: 86400,
      rateLimitEnabled: false,
    })).value!;
    await s.db.query(
      `UPDATE "apikey" SET "expiresAt" = $1 WHERE "id" = $2`,
      [new Date(Date.now() - 60_000).toISOString(), expiredCleanup.id],
    );
    const cleanup = (await directOp(
      s.a,
      "apiKey.direct.deleteAllExpiredApiKeys",
      {},
    )) as { ok: boolean; status?: number; value?: Record<string, unknown> };
    expect(cleanup.ok).toBe(true);
    expect(cleanup.status).toBe(200);
    expect(cleanup.value).toEqual({ success: true, error: null });
    expect(
      await rowsFor(
        s,
        "apikey",
        `"id" = '${String(expiredCleanup.id).replaceAll("'", "''")}'`,
      ),
    ).toHaveLength(0);
    expect(
      await rowsFor(
        s,
        "apikey",
        `"id" = '${String(liveCleanup.id).replaceAll("'", "''")}'`,
      ),
    ).toHaveLength(1);

    // Delete enforces ownership and returns success.
    const deleteResponse = await postJson(
      s.a,
      origin,
      "/api-key/delete",
      { keyId: serverKey.id },
      { cookie },
    );
    expect(deleteResponse.status).toBe(200);
    expect(await deleteResponse.json()).toEqual({ success: true });
    expect(
      await rowsFor(
        s,
        "apikey",
        `"id" = '${String(serverKey.id).replaceAll("'", "''")}'`,
      ),
    ).toHaveLength(0);
    const deleteMissing = await postJson(
      s.a,
      origin,
      "/api-key/delete",
      { keyId: serverKey.id },
      { cookie },
    );
    expect(deleteMissing.status).toBe(404);
    expect(((await deleteMissing.json()) as { code?: string }).code).toBe(
      "KEY_NOT_FOUND",
    );
    const deleteOther = await postJson(
      s.a,
      origin,
      "/api-key/delete",
      { keyId: liveCleanup.id },
      { cookie: otherLogin.cookie },
    );
    expect(deleteOther.status).toBe(404);
    const deleteAnonymous = await postJson(s.a, origin, "/api-key/delete", {
      keyId: liveCleanup.id,
    });
    expect(deleteAnonymous.status).toBe(401);

    // Concurrent revocation/usage race: a revoked key is never resurrected.
    const raceKey = (await createKeyDirect(s.a, {
      userId: owner.userId,
      remaining: 3,
      rateLimitEnabled: false,
    })).value!;
    const [raceVerify, raceDelete] = await Promise.all([
      verifyDirect(s.a, { key: raceKey.key }),
      postJson(
        s.b,
        origin,
        "/api-key/delete",
        { keyId: raceKey.id },
        { cookie },
      ),
    ]);
    expect(raceDelete.status).toBe(200);
    expect(raceVerify.ok).toBe(true);
    expect(
      await rowsFor(
        s,
        "apikey",
        `"id" = '${String(raceKey.id).replaceAll("'", "''")}'`,
      ),
    ).toHaveLength(0);
    const afterRevocation = await verifyDirect(s.b, { key: raceKey.key });
    expect(afterRevocation.value!.valid).toBe(false);
    expect(afterRevocation.value!.error.code).toBe("INVALID_API_KEY");

    // Default profile has session emulation disabled.
    const sessionHeader = await getJson(s.a, origin, "/get-session", {
      "x-api-key": createdKey.key,
    });
    expect(sessionHeader.status).toBe(200);
    expect(await sessionHeader.json()).toBeNull();
  });
}, { timeout: 600_000 });

// ---------------------------------------------------------------------------
// Options: metadata, scopes/permissions, key formats, hashing, expiry options
// ---------------------------------------------------------------------------

it("api_key options metadata permissions key formats hashing and expiry", async () => {
  await runPair(apiKeyOptionsProfile, async (s) => {
    const origin = s.profile.origin;
    const owner = await signUp(s.a, origin, "options-owner");
    const login = await signIn(s.a, origin, owner.email, owner.password);
    const cookie = login.cookie;

    const createdResponse = await postJson(
      s.a,
      origin,
      "/api-key/create",
      { name: "metadata key", metadata: { plan: "pro", nested: { a: 1 } } },
      { cookie },
    );
    expect(createdResponse.status).toBe(200);
    const created = (await createdResponse.json()) as Record<string, any>;
    expect(created.prefix).toBe("sk_");
    expect(created.key.startsWith("sk_")).toBe(true);
    expect(created.key.length).toBe(3 + 64);
    expect(created.start).toBe(created.key.slice(0, 10));
    expect(created.metadata).toEqual({ plan: "pro", nested: { a: 1 } });
    expect(created.permissions).toEqual({ files: ["read"] });
    expect(created.rateLimitEnabled).toBe(false);

    const rawRow = await rowsFor(
      s,
      "apikey",
      `"id" = '${String(created.id).replaceAll("'", "''")}'`,
    );
    expect(rawRow).toHaveLength(1);
    expect(rawRow[0]!.key).toBe(sha256Base64Url(created.key));
    expect(JSON.parse(String(rawRow[0]!.metadata))).toEqual({
      plan: "pro",
      nested: { a: 1 },
    });
    expect(JSON.parse(String(rawRow[0]!.permissions))).toEqual({
      files: ["read"],
    });

    const verify = await verifyDirect(s.a, { key: created.key });
    expect(verify.ok).toBe(true);
    expect(verify.value!.valid).toBe(true);
    expect(verify.value!.key.metadata).toEqual({ plan: "pro", nested: { a: 1 } });
    expect(verify.value!.key.permissions).toEqual({ files: ["read"] });
    expect(verify.value!.key.key).toBeUndefined();

    const invalidMetadata = await postJson(
      s.a,
      origin,
      "/api-key/create",
      { metadata: "bad" },
      { cookie },
    );
    expect(invalidMetadata.status).toBe(400);
    expect(((await invalidMetadata.json()) as { code?: string }).code).toBe(
      "INVALID_METADATA_TYPE",
    );

    const updatedMetadata = await postJson(
      s.a,
      origin,
      "/api-key/update",
      { keyId: created.id, metadata: { tier: "gold" } },
      { cookie },
    );
    expect(updatedMetadata.status).toBe(200);
    expect(
      ((await updatedMetadata.json()) as { metadata?: unknown }).metadata,
    ).toEqual({ tier: "gold" });
    const invalidUpdatedMetadata = await postJson(
      s.a,
      origin,
      "/api-key/update",
      { keyId: created.id, metadata: "bad" },
      { cookie },
    );
    expect(invalidUpdatedMetadata.status).toBe(400);
    expect(
      ((await invalidUpdatedMetadata.json()) as { code?: string }).code,
    ).toBe("INVALID_METADATA_TYPE");

    // Legacy double-stringified metadata is parsed and persisted as JSON across
    // get, list, update and verify.
    const legacyResponse = await postJson(
      s.a,
      origin,
      "/api-key/create",
      { name: "legacy metadata", metadata: { initial: true } },
      { cookie },
    );
    expect(legacyResponse.status).toBe(200);
    const legacyKey = (await legacyResponse.json()) as Record<string, any>;
    const legacyMetadata = { legacy: true, nested: { count: 2 } };
    const legacyStored = JSON.stringify(JSON.stringify(legacyMetadata));
    const seedLegacy = async (): Promise<void> => {
      await s.db.query(`UPDATE "apikey" SET "metadata" = $1 WHERE "id" = $2`, [
        legacyStored,
        legacyKey.id,
      ]);
    };
    const persistedLegacy = async (): Promise<unknown> => {
      const rows = await rowsFor(
        s,
        "apikey",
        `"id" = '${String(legacyKey.id).replaceAll("'", "''")}'`,
      );
      return JSON.parse(String(rows[0]!.metadata));
    };
    await seedLegacy();
    const legacyGet = await getJson(
      s.a,
      origin,
      `/api-key/get?id=${encodeURIComponent(String(legacyKey.id))}`,
      { cookie },
    );
    expect(legacyGet.status).toBe(200);
    expect(
      ((await legacyGet.json()) as { metadata?: unknown }).metadata,
    ).toEqual(legacyMetadata);
    expect(await persistedLegacy()).toEqual(legacyMetadata);
    await seedLegacy();
    const legacyList = await getJson(s.a, origin, "/api-key/list?limit=100", {
      cookie,
    });
    expect(legacyList.status).toBe(200);
    const legacyListEntry = (
      (await legacyList.json()) as {
        apiKeys: Array<{ id: string; metadata?: unknown }>;
      }
    ).apiKeys.find((entry) => entry.id === legacyKey.id);
    expect(legacyListEntry?.metadata).toEqual(legacyMetadata);
    expect(await persistedLegacy()).toEqual(legacyMetadata);
    await seedLegacy();
    const legacyUpdate = await postJson(
      s.a,
      origin,
      "/api-key/update",
      { keyId: legacyKey.id, name: "legacy renamed" },
      { cookie },
    );
    expect(legacyUpdate.status).toBe(200);
    expect(
      ((await legacyUpdate.json()) as { metadata?: unknown }).metadata,
    ).toEqual(legacyMetadata);
    expect(await persistedLegacy()).toEqual(legacyMetadata);
    await seedLegacy();
    const legacyVerify = await verifyDirect(s.a, { key: legacyKey.key });
    expect(legacyVerify.value!.valid).toBe(true);
    expect(legacyVerify.value!.key.metadata).toEqual(legacyMetadata);
    expect(await persistedLegacy()).toEqual(legacyMetadata);

    // Permissions/scopes checks.
    const scoped = (await createKeyDirect(s.a, {
      userId: owner.userId,
      permissions: { files: ["read", "write"], users: ["read"] },
      rateLimitEnabled: false,
    })).value!;
    for (const [requested, expected] of [
      [{ files: ["read"] }, true],
      [{ users: ["read"] }, true],
      [{ files: ["write"] }, true],
      [{ files: ["delete"] }, false],
      [{ missing: ["read"] }, false],
    ] as const) {
      const result = await verifyDirect(s.a, {
        key: scoped.key,
        permissions: requested,
      });
      expect(result.value!.valid, JSON.stringify(requested)).toBe(expected);
      if (!expected) expect(result.value!.error.code).toBe("KEY_NOT_FOUND");
    }
    const defaultPermissionsKey = (await createKeyDirect(s.a, {
      userId: owner.userId,
      rateLimitEnabled: false,
    })).value!;
    expect(defaultPermissionsKey.permissions).toEqual({ files: ["read"] });
    const defaultPermissionsVerify = await verifyDirect(s.a, {
      key: defaultPermissionsKey.key,
      permissions: { files: ["read"] },
    });
    expect(defaultPermissionsVerify.value!.valid).toBe(true);

    const updatedPermissions = await postJson(
      s.a,
      origin,
      "/api-key/update",
      {
        keyId: defaultPermissionsKey.id,
        permissions: { reports: ["read"] },
      },
      { cookie },
    );
    // HTTP update with server-only permissions is rejected; use server direct.
    expect(updatedPermissions.status).toBe(400);
    expect(
      ((await updatedPermissions.json()) as { code?: string }).code,
    ).toBe("SERVER_ONLY_PROPERTY");
    const directPermissions = (await directOp(
      s.a,
      "apiKey.direct.updateApiKey",
      {
        body: {
          keyId: defaultPermissionsKey.id,
          userId: owner.userId,
          permissions: null,
        },
      },
    )) as { ok: boolean; status?: number; value?: Record<string, any> };
    expect(directPermissions.ok).toBe(true);
    expect(directPermissions.value!.permissions).toBeNull();
    const afterPermissionsNull = await verifyDirect(s.a, {
      key: defaultPermissionsKey.key,
      permissions: { files: ["read"] },
    });
    expect(afterPermissionsNull.value!.valid).toBe(false);
    expect(afterPermissionsNull.value!.error.code).toBe("KEY_NOT_FOUND");
    const directReports = (await directOp(
      s.a,
      "apiKey.direct.updateApiKey",
      {
        body: {
          keyId: defaultPermissionsKey.id,
          userId: owner.userId,
          permissions: { reports: ["read"] },
        },
      },
    )) as { ok: boolean; status?: number; value?: Record<string, any> };
    expect(directReports.ok).toBe(true);
    expect(directReports.value!.permissions).toEqual({ reports: ["read"] });
    const reportsVerify = await verifyDirect(s.a, {
      key: defaultPermissionsKey.key,
      permissions: { reports: ["read"] },
    });
    expect(reportsVerify.value!.valid).toBe(true);
  });

  await runPair(apiKeyNoStartProfile, async (s) => {
    const origin = s.profile.origin;
    const owner = await signUp(s.a, origin, "no-start-owner");
    const login = await signIn(s.a, origin, owner.email, owner.password);
    const response = await postJson(
      s.a,
      origin,
      "/api-key/create",
      {},
      { cookie: login.cookie },
    );
    expect(response.status).toBe(200);
    const created = (await response.json()) as Record<string, any>;
    expect(created.start).toBeNull();
    expect(created.prefix).toBeNull();
    expect(created.key).toMatch(/^[A-Za-z0-9]{64}$/);
    const verify = await verifyDirect(s.a, { key: created.key });
    expect(verify.value!.valid).toBe(true);
  });

  await runPair(apiKeyFixedGeneratorProfile, async (s) => {
    const origin = s.profile.origin;
    const owner = await signUp(s.a, origin, "fixed-generator-owner");
    const login = await signIn(s.a, origin, owner.email, owner.password);
    const response = await postJson(
      s.a,
      origin,
      "/api-key/create",
      {},
      { cookie: login.cookie },
    );
    expect(response.status).toBe(200);
    const created = (await response.json()) as Record<string, any>;
    expect(created.key).toBe(API_KEY_FIXED_GENERATOR_VALUE);
    expect(created.start).toBe(API_KEY_FIXED_GENERATOR_VALUE.slice(0, 6));
    const rows = await rowsFor(
      s,
      "apikey",
      `"id" = '${String(created.id).replaceAll("'", "''")}'`,
    );
    expect(rows[0]!.key).toBe(sha256Base64Url(API_KEY_FIXED_GENERATOR_VALUE));
    const verify = await verifyDirect(s.a, { key: API_KEY_FIXED_GENERATOR_VALUE });
    expect(verify.value!.valid).toBe(true);
  });

  await runPair(apiKeyDisabledHashingProfile, async (s) => {
    const origin = s.profile.origin;
    const owner = await signUp(s.a, origin, "plain-hash-owner");
    const login = await signIn(s.a, origin, owner.email, owner.password);
    const response = await postJson(
      s.a,
      origin,
      "/api-key/create",
      {},
      { cookie: login.cookie },
    );
    expect(response.status).toBe(200);
    const created = (await response.json()) as Record<string, any>;
    const rows = await rowsFor(
      s,
      "apikey",
      `"id" = '${String(created.id).replaceAll("'", "''")}'`,
    );
    expect(rows[0]!.key).toBe(created.key);
    const verify = await verifyDirect(s.a, { key: created.key });
    expect(verify.value!.valid).toBe(true);
  });

  await runPair(apiKeyRestrictedProfile, async (s) => {
    const origin = s.profile.origin;
    const owner = await signUp(s.a, origin, "restricted-owner");
    const login = await signIn(s.a, origin, owner.email, owner.password);
    const cookie = login.cookie;
    const expectCreateError = async (
      body: Record<string, unknown>,
      code: string,
      message?: string,
    ): Promise<void> => {
      const response = await postJson(s.a, origin, "/api-key/create", body, {
        cookie,
      });
      expect(response.status, JSON.stringify(body)).toBe(400);
      const errorBody = (await response.json()) as { code?: string; message?: string };
      expect(errorBody.code).toBe(code);
      if (message !== undefined) expect(errorBody.message).toBe(message);
    };
    await expectCreateError({}, "NAME_REQUIRED", "API Key name is required.");
    await expectCreateError(
      { name: "a" },
      "INVALID_NAME_LENGTH",
      "The name length is either too large or too small.",
    );
    await expectCreateError(
      { name: "123456789" },
      "INVALID_NAME_LENGTH",
    );
    await expectCreateError(
      { name: "ok", prefix: "ab" },
      "INVALID_PREFIX_LENGTH",
      "The prefix length is either too large or too small.",
    );
    await expectCreateError(
      { name: "ok", prefix: "abcdef" },
      "INVALID_PREFIX_LENGTH",
    );
    await expectCreateError(
      { name: "ok", expiresIn: 1 },
      "EXPIRES_IN_IS_TOO_SMALL",
      "The expiresIn is smaller than the predefined minimum value.",
    );
    await expectCreateError(
      { name: "ok", expiresIn: 3 * 24 * 60 * 60 },
      "EXPIRES_IN_IS_TOO_LARGE",
      "The expiresIn is larger than the predefined maximum value.",
    );
    const defaultExpiry = await postJson(
      s.a,
      origin,
      "/api-key/create",
      { name: "ok", prefix: "pre" },
      { cookie },
    );
    expect(defaultExpiry.status).toBe(200);
    const created = (await defaultExpiry.json()) as Record<string, any>;
    expect(Date.parse(String(created.expiresAt))).toBeGreaterThan(
      Date.now() + 3500 * 1000,
    );
    const customExpiry = await postJson(
      s.a,
      origin,
      "/api-key/create",
      { name: "ok", prefix: "pre", expiresIn: 2 * 24 * 60 * 60 },
      { cookie },
    );
    expect(customExpiry.status).toBe(200);
    const custom = (await customExpiry.json()) as Record<string, any>;
    expect(Date.parse(String(custom.expiresAt))).toBeGreaterThan(
      Date.now() + 2 * 24 * 60 * 60 * 1000 - 5000,
    );
  });

  await runPair(apiKeyExpirationDisabledProfile, async (s) => {
    const origin = s.profile.origin;
    const owner = await signUp(s.a, origin, "expiration-disabled-owner");
    const login = await signIn(s.a, origin, owner.email, owner.password);
    const cookie = login.cookie;
    const denied = await postJson(
      s.a,
      origin,
      "/api-key/create",
      { expiresIn: 3600 },
      { cookie },
    );
    expect(denied.status).toBe(400);
    expect(((await denied.json()) as { code?: string }).code).toBe(
      "KEY_DISABLED_EXPIRATION",
    );
    const createdResponse = await postJson(
      s.a,
      origin,
      "/api-key/create",
      {},
      { cookie },
    );
    expect(createdResponse.status).toBe(200);
    const created = (await createdResponse.json()) as Record<string, any>;
    expect(created.expiresAt).toBeNull();
    const updateDenied = await postJson(
      s.a,
      origin,
      "/api-key/update",
      { keyId: created.id, expiresIn: 3600 },
      { cookie },
    );
    expect(updateDenied.status).toBe(400);
    expect(((await updateDenied.json()) as { code?: string }).code).toBe(
      "KEY_DISABLED_EXPIRATION",
    );
  });
}, { timeout: 600_000 });

// ---------------------------------------------------------------------------
// Rate limits, refill and concurrency accounting
// ---------------------------------------------------------------------------

it("api_key rate limits refill and concurrent accounting", async () => {
  await runPair(apiKeyRateLimitProfile, async (s) => {
    const origin = s.profile.origin;
    const owner = await signUp(s.a, origin, "rate-limit-owner");
    const login = await signIn(s.a, origin, owner.email, owner.password);
    const createdResponse = await postJson(
      s.a,
      origin,
      "/api-key/create",
      {},
      { cookie: login.cookie },
    );
    expect(createdResponse.status).toBe(200);
    const created = (await createdResponse.json()) as Record<string, any>;

    for (let index = 0; index < 2; index++) {
      const result = await verifyDirect(s.a, { key: created.key });
      expect(result.value!.valid, `request ${index}`).toBe(true);
      expect(result.value!.error).toBeNull();
    }
    const limited = await verifyDirect(s.a, { key: created.key });
    expect(limited.ok).toBe(true);
    expect(limited.value!.valid).toBe(false);
    expect(limited.value!.error.code).toBe("RATE_LIMITED");
    expect(limited.value!.error.message).toBe("Rate limit exceeded.");
    expect(limited.value!.error.details?.tryAgainIn).toBeGreaterThan(0);
    const rows = await rowsFor(
      s,
      "apikey",
      `"id" = '${String(created.id).replaceAll("'", "''")}'`,
    );
    expect(Number(rows[0]!.requestCount)).toBe(2);
    expect(rows[0]!.lastRequest).not.toBeNull();

    // Per-key rate limit override disabled.
    const override = (await createKeyDirect(s.a, {
      userId: owner.userId,
      rateLimitEnabled: false,
      rateLimitMax: 1,
      rateLimitTimeWindow: 60000,
    })).value!;
    for (let index = 0; index < 3; index++) {
      const result = await verifyDirect(s.a, { key: override.key });
      expect(result.value!.valid).toBe(true);
    }

    // Refill only after interval; lastRefillAt is stamped and remaining resets.
    const refill = (await createKeyDirect(s.a, {
      userId: owner.userId,
      remaining: 1,
      refillAmount: 3,
      refillInterval: 3600000,
      rateLimitEnabled: false,
    })).value!;
    const first = await verifyDirect(s.a, { key: refill.key });
    expect(first.value!.valid).toBe(true);
    expect(first.value!.key.remaining).toBe(0);
    const beforeDue = await verifyDirect(s.a, { key: refill.key });
    expect(beforeDue.value!.valid).toBe(false);
    expect(beforeDue.value!.error.code).toBe("USAGE_EXCEEDED");
    await s.db.query(
      `UPDATE "apikey" SET "createdAt" = $1, "lastRefillAt" = NULL WHERE "id" = $2`,
      [new Date(Date.now() - 2 * 3600 * 1000).toISOString(), refill.id],
    );
    const refilled = await verifyDirect(s.a, { key: refill.key });
    expect(refilled.value!.valid).toBe(true);
    expect(refilled.value!.key.remaining).toBe(2);
    expect(refilled.value!.key.lastRefillAt).not.toBeNull();
    const afterRefill = await verifyDirect(s.a, { key: refill.key });
    expect(afterRefill.value!.key.remaining).toBe(1);
    const afterRefill2 = await verifyDirect(s.a, { key: refill.key });
    expect(afterRefill2.value!.key.remaining).toBe(0);
    const exhausted = await verifyDirect(s.a, { key: refill.key });
    expect(exhausted.value!.valid).toBe(false);
    expect(exhausted.value!.error.code).toBe("USAGE_EXCEEDED");

    // Non-refillable exhausted keys are deleted on verification.
    const exhaustedKey = (await createKeyDirect(s.a, {
      userId: owner.userId,
      remaining: 1,
      rateLimitEnabled: false,
    })).value!;
    expect((await verifyDirect(s.a, { key: exhaustedKey.key })).value!.valid).toBe(
      true,
    );
    const deletedExhausted = await verifyDirect(s.a, { key: exhaustedKey.key });
    expect(deletedExhausted.value!.valid).toBe(false);
    expect(deletedExhausted.value!.error.code).toBe("USAGE_EXCEEDED");
    const exhaustedRows = await rowsFor(
      s,
      "apikey",
      `"id" = '${String(exhaustedKey.id).replaceAll("'", "''")}'`,
    );
    expect(exhaustedRows).toHaveLength(0);

    // Concurrent rate-limit burst: only one slot remains.
    const burst = (await createKeyDirect(s.a, {
      userId: owner.userId,
      rateLimitEnabled: true,
      rateLimitMax: 2,
      rateLimitTimeWindow: 60000,
    })).value!;
    expect((await verifyDirect(s.a, { key: burst.key })).value!.valid).toBe(true);
    const [burstA, burstB] = await Promise.all([
      verifyDirect(s.a, { key: burst.key }),
      verifyDirect(s.b, { key: burst.key }),
    ]);
    const burstResults = [burstA.value!, burstB.value!];
    expect(burstResults.filter((result) => result.valid)).toHaveLength(1);
    expect(
      burstResults.find((result) => !result.valid)!.error.code,
    ).toBe("RATE_LIMITED");
    const burstRows = await rowsFor(
      s,
      "apikey",
      `"id" = '${String(burst.id).replaceAll("'", "''")}'`,
    );
    expect(Number(burstRows[0]!.requestCount)).toBe(2);

    // Window rollover resets requestCount to 1 and allows a fresh window.
    const resetKey = (await createKeyDirect(s.a, {
      userId: owner.userId,
      rateLimitEnabled: true,
      rateLimitMax: 2,
      rateLimitTimeWindow: 1000,
    })).value!;
    expect((await verifyDirect(s.a, { key: resetKey.key })).value!.valid).toBe(
      true,
    );
    await s.db.query(
      `UPDATE "apikey" SET "lastRequest" = $1 WHERE "id" = $2`,
      [new Date(Date.now() - 10_000).toISOString(), resetKey.id],
    );
    const afterReset = await verifyDirect(s.a, { key: resetKey.key });
    expect(afterReset.value!.valid).toBe(true);
    expect(afterReset.value!.key.requestCount).toBe(1);
    const afterResetSecond = await verifyDirect(s.a, { key: resetKey.key });
    expect(afterResetSecond.value!.valid).toBe(true);
    expect(afterResetSecond.value!.key.requestCount).toBe(2);
    const afterResetDenied = await verifyDirect(s.a, { key: resetKey.key });
    expect(afterResetDenied.value!.valid).toBe(false);
    expect(afterResetDenied.value!.error.code).toBe("RATE_LIMITED");

    // Concurrent verifications at a refill boundary refill exactly once.
    const refillRace = (await createKeyDirect(s.a, {
      userId: owner.userId,
      remaining: 0,
      refillAmount: 2,
      refillInterval: 1000,
      rateLimitEnabled: false,
    })).value!;
    await s.db.query(
      `UPDATE "apikey" SET "createdAt" = $1, "lastRefillAt" = NULL WHERE "id" = $2`,
      [new Date(Date.now() - 10_000).toISOString(), refillRace.id],
    );
    const [refillA, refillB] = await Promise.all([
      verifyDirect(s.a, { key: refillRace.key }),
      verifyDirect(s.b, { key: refillRace.key }),
    ]);
    expect(refillA.value!.valid).toBe(true);
    expect(refillB.value!.valid).toBe(true);
    const refillRaceRows = await rowsFor(
      s,
      "apikey",
      `"id" = '${String(refillRace.id).replaceAll("'", "''")}'`,
    );
    expect(Number(refillRaceRows[0]!.remaining)).toBe(0);
    expect(refillRaceRows[0]!.lastRefillAt).not.toBeNull();
  });

  await runPair(apiKeyNoDefaultProfile, async (s) => {
    const origin = s.profile.origin;
    const owner = await signUp(s.a, origin, "no-default-owner");
    const created = await createKeyDirect(s.a, {
      userId: owner.userId,
      configId: "only-keys",
      rateLimitEnabled: false,
    });
    expect(created.ok).toBe(true);
    expect(created.value!.configId).toBe("only-keys");
    expect(created.value!.prefix).toBe("only_");
    const defaultError = await createKeyDirect(s.a, {
      userId: owner.userId,
    });
    expect(defaultError.ok).toBe(false);
    expect(defaultError.status).toBe(400);
    expect(defaultError.code).toBe("NO_DEFAULT_API_KEY_CONFIGURATION_FOUND");
    expect(defaultError.message).toBe("No default api-key configuration found.");
    const verifyScoped = await verifyDirect(s.a, {
      configId: "only-keys",
      key: created.value!.key,
    });
    expect(verifyScoped.ok).toBe(true);
    expect(verifyScoped.value!.valid).toBe(true);
    const verifyDefault = await verifyDirect(s.a, { key: created.value!.key });
    expect(verifyDefault.ok).toBe(false);
    expect(verifyDefault.status).toBe(400);
    expect(verifyDefault.code).toBe("NO_DEFAULT_API_KEY_CONFIGURATION_FOUND");
  });
}, { timeout: 600_000 });

// ---------------------------------------------------------------------------
// Config IDs, multiple configurations and organization permissions
// ---------------------------------------------------------------------------

it("api_key configuration IDs and organization permissions", async () => {
  await runPair(apiKeyMultiConfigProfile, async (s) => {
    const origin = s.profile.origin;
    const owner = await signUp(s.a, origin, "multi-config-owner");
    const login = await signIn(s.a, origin, owner.email, owner.password);
    const cookie = login.cookie;

    const userKey = await createKeyDirect(s.a, {
      userId: owner.userId,
      configId: "user-keys",
      rateLimitEnabled: false,
    });
    expect(userKey.ok).toBe(true);
    expect(userKey.value!.configId).toBe("user-keys");
    expect(userKey.value!.prefix).toBe("usr_");
    const defaultKey = await createKeyDirect(s.a, {
      userId: owner.userId,
      rateLimitEnabled: false,
    });
    expect(defaultKey.ok).toBe(true);
    expect(defaultKey.value!.configId).toBe("default");
    expect(defaultKey.value!.prefix).toBe("def_");

    const allKeys = await getJson(s.a, origin, "/api-key/list", { cookie });
    expect(allKeys.status).toBe(200);
    const allBody = (await allKeys.json()) as { apiKeys: Array<{ id: string; configId: string }> };
    expect(allBody.apiKeys.some((key) => key.id === userKey.value!.id)).toBe(true);
    expect(allBody.apiKeys.some((key) => key.id === defaultKey.value!.id)).toBe(true);
    const userOnly = await getJson(
      s.a,
      origin,
      "/api-key/list?configId=user-keys",
      { cookie },
    );
    const userOnlyBody = (await userOnly.json()) as { apiKeys: Array<{ configId: string }> };
    expect(userOnlyBody.apiKeys.length).toBeGreaterThanOrEqual(1);
    expect(userOnlyBody.apiKeys.every((key) => key.configId === "user-keys")).toBe(true);
    const unknownConfigList = await getJson(
      s.a,
      origin,
      "/api-key/list?configId=unknown",
      { cookie },
    );
    expect(unknownConfigList.status).toBe(200);
    expect(await unknownConfigList.json()).toEqual({ apiKeys: [], total: 0 });
    const emptyConfigList = await getJson(
      s.a,
      origin,
      "/api-key/list?configId=",
      { cookie },
    );
    expect(emptyConfigList.status).toBe(200);
    const emptyConfigBody = (await emptyConfigList.json()) as {
      apiKeys: Array<{ id: string; configId: string }>;
      total: number;
    };
    expect(emptyConfigBody.total).toBeGreaterThanOrEqual(2);
    expect(emptyConfigBody.apiKeys.some((key) => key.id === userKey.value!.id)).toBe(true);
    expect(emptyConfigBody.apiKeys.some((key) => key.id === defaultKey.value!.id)).toBe(true);
    const createNullConfig = await postJson(
      s.a,
      origin,
      "/api-key/create",
      { configId: null },
      { cookie },
    );
    expect(createNullConfig.status).toBe(400);
    const createNullConfigBody = (await createNullConfig.json()) as {
      code?: string;
      message?: string;
    };
    expect(createNullConfigBody.code).toBe("VALIDATION_ERROR");
    expect(createNullConfigBody.message).toContain("expected string");
    expect(createNullConfigBody.message).toContain("received null");

    const getDefaultWithoutConfig = await getJson(
      s.a,
      origin,
      `/api-key/get?id=${encodeURIComponent(String(defaultKey.value!.id))}`,
      { cookie },
    );
    expect(getDefaultWithoutConfig.status).toBe(200);
    const getNonDefaultWithoutConfig = await getJson(
      s.a,
      origin,
      `/api-key/get?id=${encodeURIComponent(String(userKey.value!.id))}`,
      { cookie },
    );
    expect(getNonDefaultWithoutConfig.status).toBe(404);
    const getNonDefaultWithConfig = await getJson(
      s.a,
      origin,
      `/api-key/get?id=${encodeURIComponent(String(userKey.value!.id))}&configId=user-keys`,
      { cookie },
    );
    expect(getNonDefaultWithConfig.status).toBe(200);
    const getDefaultWrongConfig = await getJson(
      s.a,
      origin,
      `/api-key/get?id=${encodeURIComponent(String(defaultKey.value!.id))}&configId=user-keys`,
      { cookie },
    );
    expect(getDefaultWrongConfig.status).toBe(404);

    const verifyUnscoped = await verifyDirect(s.a, {
      key: userKey.value!.key,
    });
    expect(verifyUnscoped.value!.valid).toBe(true);
    expect(verifyUnscoped.value!.key.configId).toBe("user-keys");
    const verifyScoped = await verifyDirect(s.a, {
      configId: "user-keys",
      key: userKey.value!.key,
    });
    expect(verifyScoped.value!.valid).toBe(true);
    const verifyWrongConfig = await verifyDirect(s.a, {
      configId: "default",
      key: userKey.value!.key,
    });
    expect(verifyWrongConfig.value!.valid).toBe(false);
    expect(verifyWrongConfig.value!.error.code).toBe("INVALID_API_KEY");
    const verifyUnknownConfig = await verifyDirect(s.a, {
      configId: "unknown",
      key: defaultKey.value!.key,
    });
    expect(verifyUnknownConfig.value!.valid).toBe(false);
    expect(verifyUnknownConfig.value!.error.code).toBe("INVALID_API_KEY");

    const updateWrongConfig = await postJson(
      s.a,
      origin,
      "/api-key/update",
      { keyId: userKey.value!.id, configId: "default", name: "x" },
      { cookie },
    );
    expect(updateWrongConfig.status).toBe(404);
    const updateRightConfig = await postJson(
      s.a,
      origin,
      "/api-key/update",
      { keyId: userKey.value!.id, configId: "user-keys", name: "updated" },
      { cookie },
    );
    expect(updateRightConfig.status).toBe(200);
    expect(((await updateRightConfig.json()) as { configId?: string }).configId).toBe(
      "user-keys",
    );
    const deleteWrongConfig = await postJson(
      s.a,
      origin,
      "/api-key/delete",
      { keyId: userKey.value!.id, configId: "default" },
      { cookie },
    );
    expect(deleteWrongConfig.status).toBe(404);
    const deleteRightConfig = await postJson(
      s.a,
      origin,
      "/api-key/delete",
      { keyId: userKey.value!.id, configId: "user-keys" },
      { cookie },
    );
    expect(deleteRightConfig.status).toBe(200);

    // Session emulation is enabled only for user-keys; a default-config key is
    // rejected by the session hook's config scope.
    const sessionKey = (await createKeyDirect(s.a, {
      userId: owner.userId,
      configId: "user-keys",
      rateLimitEnabled: false,
    })).value!;
    const sessionOk = await getJson(s.a, origin, "/get-session", {
      "x-api-key": sessionKey.key,
    });
    expect(sessionOk.status).toBe(200);
    const sessionBody = (await sessionOk.json()) as { user?: { id?: string } } | null;
    expect(sessionBody?.user?.id).toBe(owner.userId);
    const defaultSessionKey = (await createKeyDirect(s.a, {
      userId: owner.userId,
      rateLimitEnabled: false,
    })).value!;
    const sessionMismatch = await getJson(s.a, origin, "/get-session", {
      "x-api-key": defaultSessionKey.key,
    });
    expect(sessionMismatch.status).toBe(401);
    expect(((await sessionMismatch.json()) as { code?: string }).code).toBe(
      "INVALID_API_KEY",
    );
  });

  await runPair(apiKeyOrgProfile, async (s) => {
    const origin = s.profile.origin;
    const owner = await signUp(s.a, origin, "org-owner");
    await s.db.query('UPDATE "user" SET "emailVerified" = true WHERE "id" = $1', [
      owner.userId,
    ]);
    const ownerLogin = await signIn(s.a, origin, owner.email, owner.password);
    const ownerCookie = ownerLogin.cookie;

    const orgResponse = await postJson(
      s.a,
      origin,
      "/organization/create",
      { name: "API Key Org", slug: `api-key-org-${randomBytes(4).toString("hex")}` },
      { cookie: ownerCookie },
    );
    expect(orgResponse.status).toBe(200);
    const org = (await orgResponse.json()) as { id: string };

    const orgKeyResponse = await postJson(
      s.a,
      origin,
      "/api-key/create",
      { configId: "org-keys", organizationId: org.id, name: "owner org key" },
      { cookie: ownerCookie },
    );
    expect(orgKeyResponse.status).toBe(200);
    const orgKey = (await orgKeyResponse.json()) as Record<string, any>;
    expect(orgKey.referenceId).toBe(org.id);
    expect(orgKey.configId).toBe("org-keys");
    expect(orgKey.prefix).toBe("org_");

    const ownerList = await getJson(
      s.a,
      origin,
      `/api-key/list?organizationId=${encodeURIComponent(org.id)}`,
      { cookie: ownerCookie },
    );
    expect(ownerList.status).toBe(200);
    const ownerListBody = (await ownerList.json()) as { apiKeys: Array<{ id: string }> };
    expect(ownerListBody.apiKeys.some((key) => key.id === orgKey.id)).toBe(true);

    const userList = await getJson(s.a, origin, "/api-key/list", {
      cookie: ownerCookie,
    });
    const userListBody = (await userList.json()) as { apiKeys: Array<{ id: string }> };
    expect(userListBody.apiKeys.some((key) => key.id === orgKey.id)).toBe(false);

    const ownerGet = await getJson(
      s.a,
      origin,
      `/api-key/get?id=${encodeURIComponent(String(orgKey.id))}&configId=org-keys`,
      { cookie: ownerCookie },
    );
    expect(ownerGet.status).toBe(200);
    const ownerUpdate = await postJson(
      s.a,
      origin,
      "/api-key/update",
      { keyId: orgKey.id, configId: "org-keys", name: "owner updated" },
      { cookie: ownerCookie },
    );
    expect(ownerUpdate.status).toBe(200);
    const orgVerify = await verifyDirect(s.a, {
      configId: "org-keys",
      key: orgKey.key,
    });
    expect(orgVerify.value!.valid).toBe(true);
    expect(orgVerify.value!.key.referenceId).toBe(org.id);
    expect(orgVerify.value!.key.configId).toBe("org-keys");

    // Non-member is denied.
    const outsider = await signUp(s.a, origin, "org-outsider");
    const outsiderLogin = await signIn(
      s.a,
      origin,
      outsider.email,
      outsider.password,
    );
    const outsiderList = await getJson(
      s.a,
      origin,
      `/api-key/list?organizationId=${encodeURIComponent(org.id)}`,
      { cookie: outsiderLogin.cookie },
    );
    expect(outsiderList.status).toBe(403);
    expect(((await outsiderList.json()) as { code?: string }).code).toBe(
      "USER_NOT_MEMBER_OF_ORGANIZATION",
    );
    const outsiderCreate = await postJson(
      s.a,
      origin,
      "/api-key/create",
      { configId: "org-keys", organizationId: org.id },
      { cookie: outsiderLogin.cookie },
    );
    expect(outsiderCreate.status).toBe(403);
    const outsiderGet = await getJson(
      s.a,
      origin,
      `/api-key/get?id=${encodeURIComponent(String(orgKey.id))}&configId=org-keys`,
      { cookie: outsiderLogin.cookie },
    );
    expect(outsiderGet.status).toBe(403);
    const outsiderUpdate = await postJson(
      s.a,
      origin,
      "/api-key/update",
      { keyId: orgKey.id, configId: "org-keys", name: "stolen" },
      { cookie: outsiderLogin.cookie },
    );
    expect(outsiderUpdate.status).toBe(403);
    const outsiderDelete = await postJson(
      s.a,
      origin,
      "/api-key/delete",
      { keyId: orgKey.id, configId: "org-keys" },
      { cookie: outsiderLogin.cookie },
    );
    expect(outsiderDelete.status).toBe(403);

    // Member with read-only apiKey permission can read but not mutate.
    const member = await signUp(s.a, origin, "org-member");
    const memberLogin = await signIn(s.a, origin, member.email, member.password);
    const addMember = (await directOp(s.a, "organization.direct.addMember", {
      cookie: ownerCookie,
      body: { organizationId: org.id, userId: member.userId, role: "member" },
    })) as { ok: boolean; status?: number; value?: unknown };
    expect(addMember.ok).toBe(true);
    const memberList = await getJson(
      s.a,
      origin,
      `/api-key/list?organizationId=${encodeURIComponent(org.id)}`,
      { cookie: memberLogin.cookie },
    );
    expect(memberList.status).toBe(200);
    const memberGet = await getJson(
      s.a,
      origin,
      `/api-key/get?id=${encodeURIComponent(String(orgKey.id))}&configId=org-keys`,
      { cookie: memberLogin.cookie },
    );
    expect(memberGet.status).toBe(200);
    const memberCreate = await postJson(
      s.a,
      origin,
      "/api-key/create",
      { configId: "org-keys", organizationId: org.id },
      { cookie: memberLogin.cookie },
    );
    expect(memberCreate.status).toBe(403);
    expect(((await memberCreate.json()) as { code?: string }).code).toBe(
      "INSUFFICIENT_API_KEY_PERMISSIONS",
    );
    const memberUpdate = await postJson(
      s.a,
      origin,
      "/api-key/update",
      { keyId: orgKey.id, configId: "org-keys", name: "nope" },
      { cookie: memberLogin.cookie },
    );
    expect(memberUpdate.status).toBe(403);
    const memberDelete = await postJson(
      s.a,
      origin,
      "/api-key/delete",
      { keyId: orgKey.id, configId: "org-keys" },
      { cookie: memberLogin.cookie },
    );
    expect(memberDelete.status).toBe(403);

    // Restricted role with no apiKey permissions is fully denied.
    const restricted = await signUp(s.a, origin, "org-restricted");
    const restrictedLogin = await signIn(
      s.a,
      origin,
      restricted.email,
      restricted.password,
    );
    expect(
      ((await directOp(s.a, "organization.direct.addMember", {
        cookie: ownerCookie,
        body: {
          organizationId: org.id,
          userId: restricted.userId,
          role: "restricted",
        },
      })) as { ok: boolean }).ok,
    ).toBe(true);
    for (const [method, path, body] of [
      ["GET", `/api-key/list?organizationId=${encodeURIComponent(org.id)}`, undefined],
      ["GET", `/api-key/get?id=${encodeURIComponent(String(orgKey.id))}&configId=org-keys`, undefined],
      ["POST", "/api-key/create", { configId: "org-keys", organizationId: org.id }],
      ["POST", "/api-key/update", { keyId: orgKey.id, configId: "org-keys", name: "nope" }],
      ["POST", "/api-key/delete", { keyId: orgKey.id, configId: "org-keys" }],
    ] as const) {
      const response =
        method === "GET"
          ? await getJson(s.a, origin, path, { cookie: restrictedLogin.cookie })
          : await postJson(s.a, origin, path, body, {
              cookie: restrictedLogin.cookie,
            });
      expect(response.status, `${method} ${path}`).toBe(403);
      expect(
        ((await response.json()) as { code?: string }).code,
        `${method} ${path}`,
      ).toBe("INSUFFICIENT_API_KEY_PERMISSIONS");
    }

    // Admin role has full apiKey CRUD permissions.
    const admin = await signUp(s.a, origin, "org-admin");
    const adminLogin = await signIn(s.a, origin, admin.email, admin.password);
    expect(
      ((await directOp(s.a, "organization.direct.addMember", {
        cookie: ownerCookie,
        body: { organizationId: org.id, userId: admin.userId, role: "admin" },
      })) as { ok: boolean }).ok,
    ).toBe(true);
    const adminCreate = await postJson(
      s.a,
      origin,
      "/api-key/create",
      { configId: "org-keys", organizationId: org.id },
      { cookie: adminLogin.cookie },
    );
    expect(adminCreate.status).toBe(200);
    const adminKey = (await adminCreate.json()) as Record<string, any>;
    const adminUpdate = await postJson(
      s.a,
      origin,
      "/api-key/update",
      { keyId: adminKey.id, configId: "org-keys", name: "admin updated" },
      { cookie: adminLogin.cookie },
    );
    expect(adminUpdate.status).toBe(200);
    const adminDelete = await postJson(
      s.a,
      origin,
      "/api-key/delete",
      { keyId: adminKey.id, configId: "org-keys" },
      { cookie: adminLogin.cookie },
    );
    expect(adminDelete.status).toBe(200);

    // Trusted direct sessionless organization calls with body userId exercise
    // the organization_handle -> dynamic permission fallback without cookies.
    const directOwnerCreate = (await directOp(s.a, "apiKey.direct.createApiKey", {
      body: {
        configId: "org-keys",
        organizationId: org.id,
        userId: owner.userId,
        name: "direct owner org key",
      },
    })) as { ok: boolean; value?: Record<string, any> };
    expect(directOwnerCreate.ok).toBe(true);
    expect(directOwnerCreate.value!.referenceId).toBe(org.id);
    const directOwnerUpdate = (await directOp(s.a, "apiKey.direct.updateApiKey", {
      body: {
        keyId: directOwnerCreate.value!.id,
        configId: "org-keys",
        userId: owner.userId,
        name: "direct owner updated",
      },
    })) as { ok: boolean; value?: Record<string, any> };
    expect(directOwnerUpdate.ok).toBe(true);
    expect(directOwnerUpdate.value!.name).toBe("direct owner updated");
    const directAdminCreate = (await directOp(s.a, "apiKey.direct.createApiKey", {
      body: {
        configId: "org-keys",
        organizationId: org.id,
        userId: admin.userId,
        name: "direct admin org key",
      },
    })) as { ok: boolean; value?: Record<string, any> };
    expect(directAdminCreate.ok).toBe(true);
    const directAdminUpdate = (await directOp(s.a, "apiKey.direct.updateApiKey", {
      body: {
        keyId: directAdminCreate.value!.id,
        configId: "org-keys",
        userId: admin.userId,
        name: "direct admin updated",
      },
    })) as { ok: boolean; value?: Record<string, any> };
    expect(directAdminUpdate.ok).toBe(true);
    const directVerify = await verifyDirect(s.a, {
      configId: "org-keys",
      key: directAdminCreate.value!.key,
    });
    expect(directVerify.value!.valid).toBe(true);
    expect(directVerify.value!.key.referenceId).toBe(org.id);
    for (const [roleLabel, roleUserId, expectedStatus, expectedCode] of [
      ["member", member.userId, 403, "INSUFFICIENT_API_KEY_PERMISSIONS"],
      ["restricted", restricted.userId, 403, "INSUFFICIENT_API_KEY_PERMISSIONS"],
      ["outsider", outsider.userId, 403, "USER_NOT_MEMBER_OF_ORGANIZATION"],
    ] as const) {
      const directCreate = (await directOp(s.a, "apiKey.direct.createApiKey", {
        body: {
          configId: "org-keys",
          organizationId: org.id,
          userId: roleUserId,
          name: `direct ${roleLabel}`,
        },
      })) as { ok: boolean; status?: number; code?: string };
      expect(directCreate.ok, roleLabel).toBe(false);
      expect(directCreate.status, roleLabel).toBe(expectedStatus);
      expect(directCreate.code, roleLabel).toBe(expectedCode);
      const directUpdate = (await directOp(s.a, "apiKey.direct.updateApiKey", {
        body: {
          keyId: directAdminCreate.value!.id,
          configId: "org-keys",
          userId: roleUserId,
          name: `direct ${roleLabel} update`,
        },
      })) as { ok: boolean; status?: number; code?: string };
      expect(directUpdate.ok, roleLabel).toBe(false);
      expect(directUpdate.status, roleLabel).toBe(expectedStatus);
      expect(directUpdate.code, roleLabel).toBe(expectedCode);
    }
    for (const [roleLabel, cookieValue, expectAllowed] of [
      ["owner", ownerCookie, true],
      ["admin", adminLogin.cookie, true],
      ["member", memberLogin.cookie, true],
      ["restricted", restrictedLogin.cookie, false],
    ] as const) {
      const directGet = (await directOp(s.a, "apiKey.direct.getApiKey", {
        cookie: cookieValue,
        query: { id: directAdminCreate.value!.id, configId: "org-keys" },
      })) as { ok: boolean; status?: number; value?: Record<string, any>; code?: string };
      if (expectAllowed) {
        expect(directGet.ok, roleLabel).toBe(true);
        expect(directGet.value!.id).toBe(directAdminCreate.value!.id);
      } else {
        expect(directGet.ok, roleLabel).toBe(false);
        expect(directGet.status, roleLabel).toBe(403);
        expect(directGet.code, roleLabel).toBe("INSUFFICIENT_API_KEY_PERMISSIONS");
      }
      const directList = (await directOp(s.a, "apiKey.direct.listApiKeys", {
        cookie: cookieValue,
        query: { organizationId: org.id, configId: "org-keys" },
      })) as {
        ok: boolean;
        status?: number;
        value?: { apiKeys: Array<{ id: string }> };
        code?: string;
      };
      if (expectAllowed) {
        expect(directList.ok, roleLabel).toBe(true);
        expect(
          directList.value!.apiKeys.some(
            (key) => key.id === directAdminCreate.value!.id,
          ),
          roleLabel,
        ).toBe(true);
      } else {
        expect(directList.ok, roleLabel).toBe(false);
        expect(directList.status, roleLabel).toBe(403);
        expect(directList.code, roleLabel).toBe("INSUFFICIENT_API_KEY_PERMISSIONS");
      }
      if (!expectAllowed || roleLabel === "member") {
        const directDelete = (await directOp(s.a, "apiKey.direct.deleteApiKey", {
          cookie: cookieValue,
          body: { keyId: directOwnerCreate.value!.id, configId: "org-keys" },
        })) as { ok: boolean; status?: number; code?: string };
        expect(directDelete.ok, roleLabel).toBe(false);
        expect(directDelete.status, roleLabel).toBe(403);
        expect(directDelete.code, roleLabel).toBe(
          "INSUFFICIENT_API_KEY_PERMISSIONS",
        );
      }
    }
    const directDeleteAllowed = (await directOp(s.a, "apiKey.direct.deleteApiKey", {
      cookie: ownerCookie,
      body: { keyId: directAdminCreate.value!.id, configId: "org-keys" },
    })) as { ok: boolean; value?: Record<string, any> };
    expect(directDeleteAllowed.ok).toBe(true);
    expect(directDeleteAllowed.value).toEqual({ success: true });

    // Cross-organization denial: a member of org1 cannot access org2 keys.
    const org2Response = await postJson(
      s.a,
      origin,
      "/organization/create",
      { name: "Second Org", slug: `api-key-org2-${randomBytes(4).toString("hex")}` },
      { cookie: ownerCookie },
    );
    expect(org2Response.status).toBe(200);
    const org2 = (await org2Response.json()) as { id: string };
    const org2KeyResponse = await postJson(
      s.a,
      origin,
      "/api-key/create",
      { configId: "org-keys", organizationId: org2.id },
      { cookie: ownerCookie },
    );
    expect(org2KeyResponse.status).toBe(200);
    const org2Key = (await org2KeyResponse.json()) as Record<string, any>;
    const crossOrgList = await getJson(
      s.a,
      origin,
      `/api-key/list?organizationId=${encodeURIComponent(org2.id)}`,
      { cookie: memberLogin.cookie },
    );
    expect(crossOrgList.status).toBe(403);
    expect(((await crossOrgList.json()) as { code?: string }).code).toBe(
      "USER_NOT_MEMBER_OF_ORGANIZATION",
    );
    const crossOrgGet = await getJson(
      s.a,
      origin,
      `/api-key/get?id=${encodeURIComponent(String(org2Key.id))}&configId=org-keys`,
      { cookie: memberLogin.cookie },
    );
    expect(crossOrgGet.status).toBe(403);

    // Owner deletes the original org key.
    const ownerDelete = await postJson(
      s.a,
      origin,
      "/api-key/delete",
      { keyId: orgKey.id, configId: "org-keys" },
      { cookie: ownerCookie },
    );
    expect(ownerDelete.status).toBe(200);
  });
}, { timeout: 600_000 });

// ---------------------------------------------------------------------------
// Session emulation
// ---------------------------------------------------------------------------

it("api_key session emulation and custom headers", async () => {
  await runPair(apiKeySessionProfile, async (s) => {
    const origin = s.profile.origin;
    const owner = await signUp(s.a, origin, "session-owner");
    const login = await signIn(s.a, origin, owner.email, owner.password);
    const cookie = login.cookie;
    const createdResponse = await postJson(
      s.a,
      origin,
      "/api-key/create",
      { name: "session key" },
      { cookie },
    );
    expect(createdResponse.status).toBe(200);
    const apiKey = (await createdResponse.json()) as Record<string, any>;
    const beforeSessions = await rowsFor(
      s,
      "session",
      `"userId" = '${owner.userId.replaceAll("'", "''")}'`,
    );

    const readResponse = await getJson(s.a, origin, "/get-session", {
      "x-api-key": apiKey.key,
    });
    expect(readResponse.status).toBe(200);
    expect(readResponse.headers.getSetCookie()).toEqual([]);
    const sessionBody = (await readResponse.json()) as {
      session: { id: string; userId: string; token: string };
      user: { id: string; email: string };
    };
    expect(sessionBody.user.id).toBe(owner.userId);
    expect(sessionBody.user.email).toBe(owner.email);
    expect(sessionBody.session.id).toBe(apiKey.id);
    expect(sessionBody.session.userId).toBe(owner.userId);
    expect(sessionBody.session.token).toBe(apiKey.key);

    const updateUserResponse = await postJson(
      s.a,
      origin,
      "/update-user",
      { name: "Renamed Via Key" },
      { "x-api-key": apiKey.key },
    );
    expect(updateUserResponse.status).toBe(200);
    expect(updateUserResponse.headers.getSetCookie()).toEqual([]);
    expect(await updateUserResponse.json()).toEqual({ status: true });
    const userRows = await rowsFor(
      s,
      "user",
      `"id" = '${owner.userId.replaceAll("'", "''")}'`,
    );
    expect(userRows[0]!.name).toBe("Renamed Via Key");
    const afterSessions = await rowsFor(
      s,
      "session",
      `"userId" = '${owner.userId.replaceAll("'", "''")}'`,
    );
    expect(afterSessions.map((row) => row.token)).toEqual(
      beforeSessions.map((row) => row.token),
    );

    const listSessions = await getJson(s.a, origin, "/list-sessions", {
      "x-api-key": apiKey.key,
    });
    expect(listSessions.status).toBe(200);
    const sessionsBody = (await listSessions.json()) as Array<{ userId: string }>;
    expect(sessionsBody.some((entry) => entry.userId === owner.userId)).toBe(true);
    const duplicateApiKey = await s.a.request("/get-session", {
      method: "GET",
      credentials: "omit",
      headers: [
        ["origin", origin],
        ["x-api-key", apiKey.key],
        ["x-api-key", apiKey.key],
      ] as unknown as NonNullable<RequestInit["headers"]>,
    });
    expect(duplicateApiKey.status).toBe(401);
    expect(((await duplicateApiKey.json()) as { code?: string }).code).toBe(
      "INVALID_API_KEY",
    );

    // Invalid keys fail the session hook with the pinned errors.
    const shortKey = await getJson(s.a, origin, "/get-session", {
      "x-api-key": "short",
    });
    expect(shortKey.status).toBe(403);
    expect(((await shortKey.json()) as { code?: string }).code).toBe(
      "INVALID_API_KEY",
    );
    const unknownKey = await getJson(s.a, origin, "/get-session", {
      "x-api-key": "A".repeat(64),
    });
    expect(unknownKey.status).toBe(401);
    expect(((await unknownKey.json()) as { code?: string }).code).toBe(
      "INVALID_API_KEY",
    );

    const disabled = (await createKeyDirect(s.a, {
      userId: owner.userId,
      rateLimitEnabled: false,
    })).value!;
    await s.db.query(
      `UPDATE "apikey" SET "enabled" = false WHERE "id" = $1`,
      [disabled.id],
    );
    const disabledSession = await getJson(s.a, origin, "/get-session", {
      "x-api-key": disabled.key,
    });
    expect(disabledSession.status).toBe(401);
    expect(((await disabledSession.json()) as { code?: string }).code).toBe(
      "KEY_DISABLED",
    );

    const expired = (await createKeyDirect(s.a, {
      userId: owner.userId,
      expiresIn: 86400,
      rateLimitEnabled: false,
    })).value!;
    await s.db.query(
      `UPDATE "apikey" SET "expiresAt" = $1 WHERE "id" = $2`,
      [new Date(Date.now() - 60_000).toISOString(), expired.id],
    );
    const expiredSession = await getJson(s.a, origin, "/get-session", {
      "x-api-key": expired.key,
    });
    expect(expiredSession.status).toBe(401);
    expect(((await expiredSession.json()) as { code?: string }).code).toBe(
      "KEY_EXPIRED",
    );
  });

  await runPair(apiKeySessionRateLimitProfile, async (s) => {
    const origin = s.profile.origin;
    const owner = await signUp(s.a, origin, "session-rate-owner");
    const login = await signIn(s.a, origin, owner.email, owner.password);
    const createdResponse = await postJson(
      s.a,
      origin,
      "/api-key/create",
      {},
      { cookie: login.cookie },
    );
    expect(createdResponse.status).toBe(200);
    const apiKey = (await createdResponse.json()) as Record<string, any>;
    for (let index = 0; index < 2; index++) {
      const response = await getJson(s.a, origin, "/get-session", {
        "x-api-key": apiKey.key,
      });
      expect(response.status, `request ${index}`).toBe(200);
      expect(
        ((await response.json()) as { user?: { id?: string } }).user?.id,
      ).toBe(owner.userId);
    }
    const limited = await getJson(s.a, origin, "/get-session", {
      "x-api-key": apiKey.key,
    });
    expect(limited.status).toBe(429);
    const limitedBody = (await limited.json()) as {
      code?: string;
      details?: { tryAgainIn?: number };
    };
    expect(limitedBody.code).toBe("RATE_LIMITED");
    expect(limitedBody.details?.tryAgainIn).toBeGreaterThan(0);
  });

  await runPair(apiKeyCustomHeaderProfile, async (s) => {
    const origin = s.profile.origin;
    const owner = await signUp(s.a, origin, "custom-header-owner");
    const login = await signIn(s.a, origin, owner.email, owner.password);
    const createdResponse = await postJson(
      s.a,
      origin,
      "/api-key/create",
      {},
      { cookie: login.cookie },
    );
    expect(createdResponse.status).toBe(200);
    const apiKey = (await createdResponse.json()) as Record<string, any>;
    const altHeader = await getJson(s.a, origin, "/get-session", {
      "x-alt-api-key": apiKey.key,
    });
    expect(altHeader.status).toBe(200);
    expect(
      ((await altHeader.json()) as { user?: { id?: string } }).user?.id,
    ).toBe(owner.userId);
    const firstHeader = await getJson(s.a, origin, "/get-session", {
      "x-api-key": apiKey.key,
    });
    expect(firstHeader.status).toBe(200);
    const duplicateHeader = await s.a.request("/get-session", {
      method: "GET",
      credentials: "omit",
      headers: [
        ["origin", origin],
        ["x-alt-api-key", apiKey.key],
        ["x-alt-api-key", apiKey.key],
      ] as unknown as NonNullable<RequestInit["headers"]>,
    });
    expect(duplicateHeader.status).toBe(401);
    expect(((await duplicateHeader.json()) as { code?: string }).code).toBe(
      "INVALID_API_KEY",
    );
  });
}, { timeout: 600_000 });

// ---------------------------------------------------------------------------
// Mapped/UUID/serial/configured schema and CLI parity
// ---------------------------------------------------------------------------

it("api_key mapped UUID serial and configured schema and CLI parity", async () => {
  const runSchemaTool = async (s: Pair): Promise<void> => {
    const schemaTool = await ensureSchemaTool();
    const configPath = join(
      "/tmp/opencode",
      `api-key-schema-${randomBytes(6).toString("hex")}.toml`,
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

  await runPair(apiKeyMappedProfile, async (s) => {
    const schema = s.profile.schema;
    await s.db.query(
      `ALTER TABLE "${schema}"."app_api_key" ADD COLUMN "legacy_extra" text DEFAULT 'keep'`,
    );
    const origin = s.profile.origin;
    const owner = await signUp(s.a, origin, "mapped-owner");
    const login = await signIn(s.a, origin, owner.email, owner.password);
    const createdResponse = await postJson(
      s.a,
      origin,
      "/api-key/create",
      { name: "mapped key" },
      { cookie: login.cookie },
    );
    expect(createdResponse.status).toBe(200);
    const created = (await createdResponse.json()) as Record<string, any>;
    expect(created.id).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i,
    );
    const rows = await s.db.query(
      `SELECT * FROM "${schema}"."app_api_key" WHERE "id" = $1`,
      [created.id],
    );
    expect(rows.rows).toHaveLength(1);
    const row = rows.rows[0]! as Record<string, unknown>;
    expect(row.config_id).toBe("default");
    expect(row.key_name).toBe("mapped key");
    expect(row.key_start).toBe(created.key.slice(0, 6));
    expect(row.reference_id).toBe(owner.userId);
    expect(row.key_hash).toBe(sha256Base64Url(created.key));
    expect(row.is_enabled).toBe(true);
    expect(row.rate_limit_enabled).toBe(false);
    expect(Number(row.rate_limit_time_window)).toBe(86400000);
    expect(Number(row.rate_limit_max)).toBe(10);
    expect(Number(row.request_count)).toBe(0);
    expect(row.remaining).toBeNull();
    expect(row.legacy_extra).toBe("keep");
    expect(row.created_at).not.toBeNull();
    expect(row.updated_at).not.toBeNull();

    const updateResponse = await postJson(
      s.a,
      origin,
      "/api-key/update",
      { keyId: created.id, name: "mapped updated" },
      { cookie: login.cookie },
    );
    expect(updateResponse.status).toBe(200);
    const updatedRows = await s.db.query(
      `SELECT * FROM "${schema}"."app_api_key" WHERE "id" = $1`,
      [created.id],
    );
    expect(updatedRows.rows[0]!.key_name).toBe("mapped updated");
    expect(updatedRows.rows[0]!.legacy_extra).toBe("keep");

    const verify = await verifyDirect(s.a, { key: created.key });
    expect(verify.ok).toBe(true);
    expect(verify.value!.valid).toBe(true);
    expect(verify.value!.key.id).toBe(created.id);
    await runSchemaTool(s);
  });

  for (const [profile, idPattern] of [
    [apiKeySerialProfile, /^\d+$/],
    [apiKeyConfiguredProfile, /^cfg_apikey-\d+$/],
  ] as const) {
    await runPair(profile, async (s) => {
      const origin = s.profile.origin;
      const owner = await signUp(s.a, origin, `${profile.id}-owner`);
      const login = await signIn(s.a, origin, owner.email, owner.password);
      const createdResponse = await postJson(
        s.a,
        origin,
        "/api-key/create",
        {},
        { cookie: login.cookie },
      );
      expect(createdResponse.status).toBe(200);
      const created = (await createdResponse.json()) as Record<string, any>;
      expect(String(created.id)).toMatch(idPattern);
      const rows = await rowsFor(
        s,
        "apikey",
        `"id" = '${String(created.id).replaceAll("'", "''")}'`,
      );
      expect(rows).toHaveLength(1);
      if (profile === apiKeySerialProfile) {
        expect(Number.isInteger(Number(rows[0]!.id))).toBe(true);
      }
      expect(String(rows[0]!.referenceId)).toBe(owner.userId);
      expect(rows[0]!.key).toBe(sha256Base64Url(created.key));
      const verify = await verifyDirect(s.a, { key: created.key });
      expect(verify.value!.valid).toBe(true);
      await runSchemaTool(s);
    });
  }
}, { timeout: 600_000 });

// ---------------------------------------------------------------------------
// Disabled sibling absence, config/TOML validation and startup rejection
// ---------------------------------------------------------------------------

it("api_key disabled sibling config TOML validation and startup rejection", async () => {
  await runPair(apiKeyDisabledProfile, async (s) => {
    const origin = s.profile.origin;
    const owner = await signUp(s.a, origin, "disabled-owner");
    const login = await signIn(s.a, origin, owner.email, owner.password);
    const cookie = login.cookie;
    for (const [method, path, body] of [
      ["POST", "/api-key/create", {}],
      ["GET", "/api-key/get?id=x", undefined],
      ["GET", "/api-key/list", undefined],
      ["POST", "/api-key/update", { keyId: "x", name: "y" }],
      ["POST", "/api-key/delete", { keyId: "x" }],
      ["POST", "/api-key/verify", { key: "x" }],
      ["POST", "/api-key/delete-all-expired-api-keys", {}],
    ] as const) {
      const response =
        method === "GET"
          ? await getJson(s.a, origin, path, { cookie })
          : await postJson(s.a, origin, path, body, { cookie });
      expect(response.status, `${method} ${path}`).toBe(404);
    }
    const tables = await s.db.query(
      `SELECT table_name FROM information_schema.tables WHERE table_schema = 'public' ORDER BY table_name`,
    );
    expect(
      (tables.rows as Array<{ table_name: string }>).map((row) => row.table_name),
    ).toEqual(["account", "session", "user", "verification"]);
    const rendered = renderBloodHostConfig(s.profile);
    expect(rendered).toContain("api_key = false");
    expect(rendered).not.toContain("[auth.api_key]");
    const inventory = (await directOp(s.a, "registry.inventory", {})) as {
      features: string[];
      operations: Array<{ id: string }>;
    };
    expect(inventory.features).not.toContain("api_key");
    for (const operation of [
      "createApiKey",
      "getApiKey",
      "listApiKeys",
      "updateApiKey",
      "deleteApiKey",
      "verifyApiKey",
      "deleteAllExpiredApiKeys",
    ]) {
      expect(
        inventory.operations.some((entry) => entry.id === operation),
        operation,
      ).toBe(false);
    }
  });

  const rendered = renderBloodHostConfig(apiKeyProfile);
  expect(rendered).toContain("api_key = true");
  expect(rendered).toContain("[auth.api_key]");
  expect(rendered).toContain("enabled = true");
  expect(rendered).toContain("default_key_length = 64");
  expect(rendered).toContain("rate_limit_enabled = true");
  expect(rendered).toContain("rate_limit_time_window = 86400000");
  expect(rendered).toContain("rate_limit_max_requests = 10");
  expect(rendered).toContain("enable_metadata = false");
  expect(rendered).toContain('references = "user"');
  expect(rendered).not.toContain(apiKeyProfile.keys.secret);
  const standalone = renderBloodHostConfig(apiKeyProfile, {
    includeProbeFixtures: false,
  });
  expect(standalone).toContain("[auth.api_key]");
  expect(standalone).not.toContain(apiKeyProfile.keys.secret);
  expect(renderBloodHostConfig(apiKeyOptionsProfile)).toContain(
    'default_prefix = "sk_"',
  );
  expect(renderBloodHostConfig(apiKeyOptionsProfile)).toContain(
    "enable_metadata = true",
  );
  expect(renderBloodHostConfig(apiKeyOptionsProfile)).toContain(
    "starting_characters_length = 10",
  );
  expect(renderBloodHostConfig(apiKeyOptionsProfile)).toContain(
    'default_permissions_json = "{\\"files\\":[\\"read\\"]}"',
  );
  const multiRendered = renderBloodHostConfig(apiKeyMultiConfigProfile);
  expect(multiRendered).toContain("[[auth.api_key.configs]]");
  expect(multiRendered).toContain('config_id = "user-keys"');
  expect(multiRendered).toContain('config_id = "org-keys"');
  expect(multiRendered).toContain('references = "organization"');
  const mappedRendered = renderBloodHostConfig(apiKeyMappedProfile);
  expect(mappedRendered).toContain('model = "apikey"');
  expect(mappedRendered).toContain('table = "app_api_key"');
  expect(mappedRendered).toContain('canonical = "key"');
  expect(mappedRendered).toContain('column = "key_hash"');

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
    { ...apiKeyProfile, apiKey: { unknown: true } },
    {
      ...apiKeyProfile,
      apiKey: {
        configurations: [{ configId: "a" }],
        defaultPrefix: "mix_",
      },
    },
    {
      ...apiKeyProfile,
      apiKey: { configurations: [{ defaultPrefix: "no_id_" }] },
    },
    {
      ...apiKeyProfile,
      apiKey: {
        configurations: [
          { configId: "dup" },
          { configId: "dup" },
        ],
      },
    },
    {
      ...apiKeyProfile,
      apiKey: {
        configurations: [{ configId: "a" }, {}],
      },
    },
    {
      ...apiKeyProfile,
      apiKey: { configurations: [] },
    },
    {
      ...apiKeyProfile,
      apiKey: { customKeyGenerator: () => "key" },
    },
    {
      ...apiKeyProfile,
      apiKey: { customAPIKeyValidator: () => true },
    },
    {
      ...apiKeyProfile,
      apiKey: { customAPIKeyGetter: () => "key" },
    },
    {
      ...apiKeyProfile,
      apiKey: { customStorage: {} },
    },
    {
      ...apiKeyProfile,
      apiKey: { storage: "secondary-storage" },
    },
    {
      ...apiKeyProfile,
      apiKey: { fallbackToDatabase: true },
    },
    {
      ...apiKeyProfile,
      apiKey: { deferUpdates: true },
    },
    {
      ...apiKeyProfile,
      apiKey: { references: "team" },
    },
    {
      ...apiKeyProfile,
      apiKey: { defaultKeyLength: 0 },
    },
    {
      ...apiKeyProfile,
      apiKey: { apiKeyHeaders: [] },
    },
    {
      ...apiKeyProfile,
      apiKey: { keyExpiration: { defaultExpiresIn: 0 } },
    },
    {
      ...apiKeyProfile,
      apiKey: { rateLimit: { timeWindow: 0 } },
    },
    {
      ...apiKeyProfile,
      apiKey: { permissions: { defaultPermissions: { files: "read" } } },
    },
    {
      ...apiKeyProfile,
      apiKey: { keyGenerator: { kind: "fixed" } },
    },
    {
      ...apiKeyProfile,
      apiKey: { keyGenerator: { kind: "default", value: "x" } },
    },
    {
      ...apiKeyProfile,
      apiKey: { keyGenerator: { kind: "callback" } },
    },
    {
      ...apiKeyProfile,
      apiKey: { schema: { apikey: { fields: { nope: "col" } } } },
    },
    {
      ...apiKeyProfile,
      apiKey: { schema: { apikey: { modelName: "bad name" } } },
    },
  ] as Profile[]) {
    expectBothReject(candidate);
  }

  const hosts = await ensureBloodHosts();
  const startupSecret = "synthetic-api-key-startup-secret-0123456789";
  const startupDbPassword = "synthetic-api-key-db-password";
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
    const directory = await mkdtemp("/tmp/opencode/api-key-startup-");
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
        "api_key = false",
        "",
        "[auth.api_key]",
        "enabled = true",
      ]),
      code: "invalid_config",
    },
    {
      label: "unknown api-key key",
      text: startupToml([
        "api_key = true",
        "",
        "[auth.api_key]",
        "unknownKey = true",
      ]),
      code: "unknown_config_key",
    },
    {
      label: "secondary storage rejected",
      text: startupToml([
        "api_key = true",
        "",
        "[auth.api_key]",
        'storage = "secondary-storage"',
      ]),
      code: "invalid_config",
    },
    {
      label: "array config missing config_id",
      text: startupToml([
        "api_key = true",
        "",
        "[auth.api_key]",
        "enabled = true",
        "",
        "[[auth.api_key.configs]]",
        'default_prefix = "x_"',
      ]),
      code: "invalid_config",
    },
    {
      label: "duplicate config ids",
      text: startupToml([
        "api_key = true",
        "",
        "[auth.api_key]",
        "enabled = true",
        "",
        "[[auth.api_key.configs]]",
        'config_id = "dup"',
        "",
        "[[auth.api_key.configs]]",
        'config_id = "dup"',
      ]),
      code: "invalid_config",
    },
    {
      label: "invalid references",
      text: startupToml([
        "api_key = true",
        "",
        "[auth.api_key]",
        'references = "team"',
      ]),
      code: "invalid_config",
    },
    {
      label: "invalid key length",
      text: startupToml([
        "api_key = true",
        "",
        "[auth.api_key]",
        "default_key_length = 0",
      ]),
      code: "invalid_config",
    },
    {
      label: "fixed generator missing value",
      text: startupToml([
        "api_key = true",
        "",
        "[auth.api_key]",
        'key_generator_kind = "fixed"',
      ]),
      code: "invalid_config",
    },
    {
      label: "disabled feature with apikey model",
      text: startupToml([
        "api_key = false",
        "",
        "[[auth.models]]",
        'model = "apikey"',
        'table = "apikey"',
      ]),
      code: "invalid_config",
    },
    {
      label: "empty configurations array",
      text: startupToml([
        "api_key = true",
        "",
        "[auth.api_key]",
        "enabled = true",
        "configs = []",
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
// Typed facades, direct probes, probe isolation and registry metadata
// ---------------------------------------------------------------------------

it("api_key typed facades direct probes isolation and registry metadata", async () => {
  await runPair(apiKeyProfile, async (s) => {
    const origin = s.profile.origin;
    const owner = await signUp(s.a, origin, "facade-owner");
    const login = await signIn(s.a, origin, owner.email, owner.password);
    const cookie = login.cookie;

    const createFacade = (await directOp(s.a, "apiKey.facade.createApiKey", {
      cookie,
      body: { name: "facade key", expiresIn: 86400 },
    })) as {
      ok: boolean;
      status?: number;
      value?: Record<string, any>;
    };
    expect(createFacade.ok).toBe(true);
    expect(createFacade.status).toBe(200);
    expect(createFacade.value!.name).toBe("facade key");
    expect(createFacade.value!.referenceId).toBe(owner.userId);
    expect(createFacade.value!.key).toMatch(/^[A-Za-z0-9]{64}$/);
    const facadeKey = createFacade.value!;

    const createDirect = (await directOp(s.a, "apiKey.direct.createApiKey", {
      cookie,
      body: { name: "direct key" },
    })) as {
      ok: boolean;
      status?: number;
      value?: Record<string, any>;
      headers?: Array<[string, string]>;
    };
    expect(createDirect.ok).toBe(true);
    expect(createDirect.status).toBe(200);
    expect(createDirect.value!.name).toBe("direct key");
    expect(
      createDirect.headers?.some(
        ([name, value]) =>
          name === "content-type" && value.includes("application/json"),
      ),
    ).toBe(true);
    const directKey = createDirect.value!;

    const getFacade = (await directOp(s.a, "apiKey.facade.getApiKey", {
      cookie,
      query: { id: facadeKey.id },
    })) as { ok: boolean; status?: number; value?: Record<string, any> };
    expect(getFacade.ok).toBe(true);
    expect(getFacade.value!.id).toBe(facadeKey.id);
    expect(getFacade.value!.key).toBeUndefined();

    const listFacade = (await directOp(s.a, "apiKey.facade.listApiKeys", {
      cookie,
      query: { limit: 1 },
    })) as {
      ok: boolean;
      value?: { apiKeys: Array<Record<string, any>>; total: number; limit?: number };
    };
    expect(listFacade.ok).toBe(true);
    expect(listFacade.value!.apiKeys).toHaveLength(1);
    expect(listFacade.value!.limit).toBe(1);
    expect(listFacade.value!.total).toBeGreaterThanOrEqual(2);

    const updateFacade = (await directOp(s.a, "apiKey.facade.updateApiKey", {
      cookie,
      body: { keyId: facadeKey.id, name: "facade updated" },
    })) as { ok: boolean; value?: Record<string, any> };
    expect(updateFacade.ok).toBe(true);
    expect(updateFacade.value!.name).toBe("facade updated");

    const verifyFacade = (await directOp(s.a, "apiKey.facade.verifyApiKey", {
      body: { key: directKey.key },
    })) as { ok: boolean; value?: Record<string, any> };
    expect(verifyFacade.ok).toBe(true);
    expect(verifyFacade.value!.valid).toBe(true);
    expect(verifyFacade.value!.error).toBeNull();
    expect(verifyFacade.value!.key.id).toBe(directKey.id);
    expect(verifyFacade.value!.key.key).toBeUndefined();

    const verifyInvalid = (await directOp(
      s.a,
      "apiKey.facade.verifyApiKey",
      { body: { key: "invalid" } },
    )) as { ok: boolean; value?: Record<string, any> };
    expect(verifyInvalid.ok).toBe(true);
    expect(verifyInvalid.value!.valid).toBe(false);
    expect(verifyInvalid.value!.error.code).toBe("INVALID_API_KEY");
    expect(verifyInvalid.value!.key).toBeNull();

    const verifyDirectEnvelope = (await directOp(
      s.a,
      "apiKey.direct.verifyApiKey",
      { body: { key: directKey.key } },
    )) as {
      ok: boolean;
      status?: number;
      value?: Record<string, any>;
      headers?: Array<[string, string]>;
    };
    expect(verifyDirectEnvelope.ok).toBe(true);
    expect(verifyDirectEnvelope.status).toBe(200);
    expect(verifyDirectEnvelope.value!.valid).toBe(true);
    expect(
      verifyDirectEnvelope.headers?.some(
        ([name, value]) =>
          name === "content-type" && value.includes("application/json"),
      ),
    ).toBe(true);

    const deleteFacade = (await directOp(s.a, "apiKey.facade.deleteApiKey", {
      cookie,
      body: { keyId: directKey.id },
    })) as { ok: boolean; value?: Record<string, any> };
    expect(deleteFacade.ok).toBe(true);
    expect(deleteFacade.value).toEqual({ success: true });

    const cleanupFacade = (await directOp(
      s.a,
      "apiKey.facade.deleteAllExpiredApiKeys",
      {},
    )) as { ok: boolean; status?: number; value?: Record<string, any> };
    expect(cleanupFacade.ok).toBe(true);
    expect(cleanupFacade.status).toBe(200);
    expect(cleanupFacade.value).toEqual({ success: true, error: null });

    const createUnauthorized = (await directOp(
      s.a,
      "apiKey.facade.createApiKey",
      { body: {} },
    )) as { ok: boolean; status?: number; code?: string; message?: string };
    expect(createUnauthorized.ok).toBe(false);
    expect(createUnauthorized.status).toBe(401);
    expect(createUnauthorized.code).toBe("UNAUTHORIZED_SESSION");
    expect(createUnauthorized.message).toBe("Unauthorized or invalid session");

    const getMissing = (await directOp(s.a, "apiKey.facade.getApiKey", {
      cookie,
      query: { id: "missing" },
    })) as { ok: boolean; status?: number; code?: string; message?: string };
    expect(getMissing.ok).toBe(false);
    expect(getMissing.status).toBe(404);
    expect(getMissing.code).toBe("KEY_NOT_FOUND");
    expect(getMissing.message).toBe("API Key not found");

    const invalidPrefix = (await directOp(
      s.a,
      "apiKey.facade.createApiKey",
      { cookie, body: { prefix: "bad prefix!" } },
    )) as { ok: boolean; status?: number; code?: string; message?: string };
    expect(invalidPrefix.ok).toBe(false);
    expect(invalidPrefix.status).toBe(400);
    expect(invalidPrefix.code).toBe("VALIDATION_ERROR");
    expect(invalidPrefix.message).toContain("Invalid prefix format");

    // Private probe operations are never mounted on the public listener.
    for (const operation of [
      "apiKey.facade.createApiKey",
      "apiKey.direct.createApiKey",
      "apiKey.facade.verifyApiKey",
      "apiKey.direct.verifyApiKey",
      "apiKey.facade.deleteAllExpiredApiKeys",
      "apiKey.direct.deleteAllExpiredApiKeys",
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
      expect(byId.get("createApiKey")?.path).toBe("/api-key/create");
      expect(byId.get("createApiKey")?.method).toBe("POST");
      expect(byId.get("createApiKey")?.visibility).toBe("public");
      expect(byId.get("getApiKey")?.path).toBe("/api-key/get");
      expect(byId.get("getApiKey")?.method).toBe("GET");
      expect(byId.get("getApiKey")?.visibility).toBe("public");
      expect(byId.get("listApiKeys")?.path).toBe("/api-key/list");
      expect(byId.get("listApiKeys")?.method).toBe("GET");
      expect(byId.get("listApiKeys")?.visibility).toBe("public");
      expect(byId.get("updateApiKey")?.path).toBe("/api-key/update");
      expect(byId.get("updateApiKey")?.method).toBe("POST");
      expect(byId.get("updateApiKey")?.visibility).toBe("public");
      expect(byId.get("deleteApiKey")?.path).toBe("/api-key/delete");
      expect(byId.get("deleteApiKey")?.method).toBe("POST");
      expect(byId.get("deleteApiKey")?.visibility).toBe("public");
      expect(
        summary.operations.some((op) => op.id.startsWith("apiKey.")),
      ).toBe(false);
      if (bloodSide !== null && side === bloodSide) {
        expect(summary.features).toContain("api_key");
        expect(byId.get("verifyApiKey")?.visibility).toBe("private");
        expect(byId.get("verifyApiKey")?.path).toBe("");
        expect(byId.get("deleteAllExpiredApiKeys")?.visibility).toBe("private");
        expect(byId.get("deleteAllExpiredApiKeys")?.path).toBe("");
      }
    }
  });
}, { timeout: 600_000 });
