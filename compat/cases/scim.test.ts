import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { request as httpsRequest } from "node:https";
import { join } from "node:path";
import { afterAll, beforeAll, expect, it } from "bun:test";
import { renderBloodHostConfig } from "../harness/blood.js";
import { startDnsPeer } from "../harness/dns-peer.js";
import { seedAuthenticatedUserForSide } from "../harness/fast-seed.js";
import { addHostsEntries, removeHostsEntries } from "../harness/hosts-file.js";
import { runPair, scenario, type Side } from "../harness/pair.js";
import { parseScimConfig, withOrigin } from "../harness/profile.js";
import { ensureSchemaTool } from "../harness/probes.js";
import { startSsoIdpPeer } from "../harness/sso-peer.js";
import {
  SSO_DNS_ENV,
  SSO_IDP_ORIGIN_ENV,
  SSO_TRUST_ROOTS_ENV,
} from "../profiles/sso.js";
import {
  scimConfiguredProfile,
  scimDisabledProfile,
  scimDynamicProfile,
  scimEntraProfile,
  scimIdentityProfile,
  scimManagedProfile,
  scimMappedProfile,
  scimProfile,
  scimRejectIdentityProfile,
  scimSerialProfile,
  scimSsoProfile,
  scimStaticProfile,
} from "../profiles/scim.js";

const SCIM_USER_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:User";
const SCIM_GROUP_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:Group";
const SCIM_PATCH_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
const SCIM_MEDIA_TYPE = "application/scim+json";
const SCIM_SCOPES = [
  "scim.users.read",
  "scim.users.write",
  "scim.groups.read",
  "scim.groups.write",
];

void scimProfile;

let scimDnsPeer!: Awaited<ReturnType<typeof startDnsPeer>>;
let scimIdpPeer!: Awaited<ReturnType<typeof startSsoIdpPeer>>;
let scimHostsLine = "";

beforeAll(async () => {
  scimDnsPeer = await startDnsPeer();
  scimIdpPeer = await startSsoIdpPeer();
  process.env[SSO_DNS_ENV] = scimDnsPeer.address;
  process.env[SSO_IDP_ORIGIN_ENV] = scimIdpPeer.origin;
  process.env[SSO_TRUST_ROOTS_ENV] = scimIdpPeer.caPath;
  scimHostsLine = `127.0.0.1 ${scimIdpPeer.hostname}`;
  addHostsEntries([scimHostsLine]);
});

afterAll(async () => {
  try {
    if (scimHostsLine) removeHostsEntries([scimHostsLine]);
  } catch {
    // Ignore hosts cleanup failures.
  }
  if (scimDnsPeer) await scimDnsPeer.close();
  if (scimIdpPeer) await scimIdpPeer.close();
  delete process.env[SSO_DNS_ENV];
  delete process.env[SSO_IDP_ORIGIN_ENV];
  delete process.env[SSO_TRUST_ROOTS_ENV];
});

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

function postJsonScim(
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

async function scimSignUp(
  side: Side,
  origin: string,
  label: string,
): Promise<{ id: string; email: string; password: string; cookie: string }> {
  const email = `${label}-${randomBytes(6).toString("hex")}@example.test`;
  const seeded = await seedAuthenticatedUserForSide(side, {
    label,
    name: `SCIM ${label}`,
    email,
  });
  if (seeded) {
    return {
      id: seeded.userId,
      email: seeded.email,
      password: seeded.password,
      cookie: seeded.cookie,
    };
  }
  const password = `Synthetic-Pass-${randomBytes(8).toString("hex")}`;
  const response = await postJsonScim(side, origin, "/sign-up/email", {
    name: `SCIM ${label}`,
    email,
    password,
  });
  expect(response.status, await response.clone().text()).toBe(200);
  const body = (await response.json()) as { user: { id: string } };
  return { id: body.user.id, email, password, cookie: cookiesFromResponse(response) };
}

async function fetchIdpRedirect(url: string): Promise<{ status: number; location: string }> {
  return await new Promise((resolveRequest, rejectRequest) => {
    const parsed = new URL(url);
    const req = httpsRequest(
      {
        hostname: parsed.hostname,
        port: parsed.port,
        path: `${parsed.pathname}${parsed.search}`,
        method: "GET",
        ca: scimIdpPeer.caPem,
        headers: { host: parsed.host },
      },
      (res) => {
        res.resume();
        res.on("end", () => {
          resolveRequest({
            status: res.statusCode ?? 0,
            location: String(res.headers.location ?? ""),
          });
        });
      },
    );
    req.on("error", rejectRequest);
    req.end();
  });
}

function delay(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function sqlLiteral(value: string): string {
  return `'${value.replaceAll("'", "''")}'`;
}

function scimRequest(
  side: Side,
  path: string,
  token: string,
  init: { method?: string; body?: unknown } = {},
): Promise<Response> {
  const headers: Record<string, string> = {
    authorization: `Bearer ${token}`,
    accept: SCIM_MEDIA_TYPE,
  };
  if (init.body !== undefined) headers["content-type"] = SCIM_MEDIA_TYPE;
  return side.request(path, {
    method: init.method ?? "GET",
    credentials: "omit",
    headers,
    ...(init.body === undefined ? {} : { body: JSON.stringify(init.body) }),
  });
}

function directValue<T>(result: unknown): T {
  if (
    typeof result === "object" &&
    result !== null &&
    "ok" in result &&
    (result as { ok: boolean }).ok === true &&
    "value" in result
  ) {
    return (result as { value: T }).value;
  }
  throw new Error(`direct call failed: ${JSON.stringify(result)}`);
}

async function waitForBlockedAdvisoryLock(db: {
  query: (text: string, values?: unknown[]) => Promise<{ rows: unknown[] }>;
}, timeoutMs = 10_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const result = await db.query(
      "SELECT count(*)::int AS count FROM pg_locks WHERE NOT granted AND locktype = 'advisory'",
    );
    const count = (result.rows[0] as { count?: number } | undefined)?.count ?? 0;
    if (count > 0) return;
    await delay(25);
  }
  throw new Error("Timed out waiting for the SCIM addition to block");
}

scenario("tenant provisioning", async (s) => {
  const suffix = randomBytes(4).toString("hex");
  const provisioningDomainId = `workspace-${suffix}`;
  const organizationId = provisioningDomainId;
  const requestId = `scim-managed-request-${suffix}-0001`;
  const expiresAt = new Date(Date.now() + 60 * 60 * 1000).toISOString();
  const adminUserId = `manual-admin-${suffix}`;
  await s.db.query(
    'INSERT INTO "user" ("id", "name", "email", "emailVerified", "createdAt", "updatedAt") VALUES ($1, $2, $3, true, now(), now())',
    [adminUserId, "Manual Admin", `${adminUserId}@example.test`],
  );
  await s.db.query(
    'INSERT INTO "organization" ("id", "name", "slug", "createdAt") VALUES ($1, $2, $3, now())',
    [organizationId, "Tenant Organization", provisioningDomainId],
  );
  await s.db.query(
    'INSERT INTO "member" ("id", "organizationId", "userId", "role", "createdAt") VALUES ($1, $2, $3, $4, now())',
    [`manual-member-${suffix}`, organizationId, adminUserId, "member"],
  );

  // Enable organization projection with one source of membership and create
  // credentials through the server-only direct managed-connection operation.
  const createdConnection = directValue<{
    connection: { connectionId: string; provisioningDomainId: string };
    credential: { credentialId: string; scopes: string[] };
    token: string;
  }>(
    await s.a.direct("scim.direct.createSCIMManagedConnection", {
      body: {
        creationRequestId: requestId,
        provisioningDomainId,
        actorId: `admin-${suffix}`,
        scopes: SCIM_SCOPES,
        expiresAt,
      },
    }),
  );
  const connectionId = createdConnection.connection.connectionId;
  const token = createdConnection.token;
  expect(connectionId).toMatch(/^ba_scim_connection_[A-Za-z0-9_-]+$/);
  expect(token.startsWith(`${createdConnection.credential.credentialId}.`)).toBe(
    true,
  );

  const userBody = {
    schemas: [SCIM_USER_SCHEMA],
    userName: "ada@example.com",
    displayName: "Ada Lovelace",
    name: { givenName: "Ada", familyName: "Lovelace" },
    emails: [{ value: "ada@example.com", type: "work", primary: true }],
    active: true,
  };
  const created = await scimRequest(s.a, "/scim/v2/Users", token, {
    method: "POST",
    body: userBody,
  });
  expect(created.status, await created.clone().text()).toBe(201);
  expect(created.headers.get("content-type")).toBe(SCIM_MEDIA_TYPE);
  const createdUser = (await created.json()) as { id: string };
  const duplicate = await scimRequest(s.b, "/scim/v2/Users", token, {
    method: "POST",
    body: userBody,
  });
  expect([created.status, duplicate.status]).toEqual([201, 409]);
  expect(((await duplicate.json()) as { scimType?: string }).scimType).toBe(
    "uniqueness",
  );

  // Create a Group on the peer host and PATCH its membership on the first.
  const createdGroupResponse = await scimRequest(
    s.b,
    "/scim/v2/Groups",
    token,
    {
      method: "POST",
      body: {
        schemas: [SCIM_GROUP_SCHEMA],
        externalId: "finance-admins",
        displayName: "Finance administrators",
      },
    },
  );
  expect(
    createdGroupResponse.status,
    await createdGroupResponse.clone().text(),
  ).toBe(201);
  const group = (await createdGroupResponse.json()) as { id: string };
  const patched = await scimRequest(
    s.a,
    `/scim/v2/Groups/${encodeURIComponent(group.id)}`,
    token,
    {
      method: "PATCH",
      body: {
        schemas: [SCIM_PATCH_SCHEMA],
        Operations: [
          { op: "Add", path: "members", value: [{ value: createdUser.id }] },
        ],
      },
    },
  );
  expect(patched.status, await patched.clone().text()).toBe(200);
  const scimUserRow = await s.db.query(
    'SELECT "userId" FROM "scimUser" WHERE "id" = $1',
    [createdUser.id],
  );
  const adaUserId = (scimUserRow.rows[0] as { userId: string }).userId;
  const projectedBefore = await s.db.query(
    'SELECT "userId", "role" FROM "member" WHERE "organizationId" = $1 AND "userId" = $2',
    [organizationId, adaUserId],
  );
  expect(projectedBefore.rows).toEqual([
    expect.objectContaining({ userId: adaUserId, role: "admin" }),
  ]);

  // Provision a second User who will be added while decommissioning runs.
  const secondResponse = await scimRequest(s.b, "/scim/v2/Users", token, {
    method: "POST",
    body: {
      schemas: [SCIM_USER_SCHEMA],
      userName: `grace-${suffix}@example.com`,
      displayName: "Grace Hopper",
      active: true,
    },
  });
  expect(secondResponse.status, await secondResponse.clone().text()).toBe(201);
  const secondUser = (await secondResponse.json()) as { id: string };
  const secondUserRow = await s.db.query(
    'SELECT "userId" FROM "scimUser" WHERE "id" = $1',
    [secondUser.id],
  );
  const graceUserId = (secondUserRow.rows[0] as { userId: string }).userId;
  expect(
    (
      await s.db.query(
        'SELECT "userId" FROM "member" WHERE "organizationId" = $1 AND "userId" = $2',
        [organizationId, graceUserId],
      )
    ).rows,
  ).toEqual([]);

  // Hold an advisory lock in a trigger on scimGroup updates so the addition
  // transaction blocks before it changes membership, then decommission.
  const lockKey = `scim-pause-${suffix}`;
  const functionName = `scim_pause_group_update_${suffix}`;
  const triggerName = `scim_pause_group_update_trigger_${suffix}`;
  const locker = await s.db.connect();
  let addition: Promise<Response> | undefined;
  try {
    await s.db.query(
      `CREATE OR REPLACE FUNCTION public.${functionName}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW."id" = TG_ARGV[0] THEN PERFORM pg_advisory_xact_lock(hashtext(TG_ARGV[1])::bigint); END IF; RETURN NEW; END $$`,
    );
    await s.db.query(
      `DROP TRIGGER IF EXISTS ${triggerName} ON public."scimGroup"`,
    );
    await s.db.query(
      `CREATE TRIGGER ${triggerName} BEFORE UPDATE ON public."scimGroup" FOR EACH ROW EXECUTE FUNCTION public.${functionName}(${sqlLiteral(group.id)}, ${sqlLiteral(lockKey)})`,
    );
    await locker.query("BEGIN");
    await locker.query("SELECT pg_advisory_xact_lock(hashtext($1)::bigint)", [
      lockKey,
    ]);
    addition = scimRequest(
      s.a,
      `/scim/v2/Groups/${encodeURIComponent(group.id)}`,
      token,
      {
        method: "PATCH",
        body: {
          schemas: [SCIM_PATCH_SCHEMA],
          Operations: [
            { op: "Add", path: "members", value: [{ value: secondUser.id }] },
          ],
        },
      },
    );
    await waitForBlockedAdvisoryLock(s.db);
    const decommissioned = directValue<{
      connection: { status: string };
      decommission: { status: string };
    }>(
      await s.b.direct("scim.direct.decommissionSCIMManagedConnection", {
        body: {
          connectionId,
          provisioningDomainId,
          actorId: `admin-${suffix}`,
        },
      }),
    );
    expect(decommissioned.decommission.status).toBe("complete");
    expect(decommissioned.connection.status).toBe("decommissioned");
    await locker.query("COMMIT");
    const additionResponse = await addition;
    addition = undefined;
    expect(
      [401, 409].includes(additionResponse.status),
      await additionResponse.clone().text(),
    ).toBe(true);
  } finally {
    try {
      await locker.query("ROLLBACK");
    } catch {
      // ignore
    }
    locker.release();
    if (addition !== undefined) {
      await addition.catch(() => undefined);
    }
    await s.db
      .query(`DROP TRIGGER IF EXISTS ${triggerName} ON public."scimGroup"`)
      .catch(() => undefined);
    await s.db
      .query(`DROP FUNCTION IF EXISTS public.${functionName}()`)
      .catch(() => undefined);
  }

  const projectedUserIds = new Set([adaUserId, graceUserId]);
  const memberRows = await s.db.query(
    'SELECT "userId" FROM "member" WHERE "organizationId" = $1',
    [organizationId],
  );
  const restoredMembers = (memberRows.rows as Array<{ userId: string }>)
    .map((row) => row.userId)
    .filter((userId) => projectedUserIds.has(userId));
  expect(restoredMembers).toEqual([]);
  expect(
    (memberRows.rows as Array<{ userId: string }>).map((row) => row.userId),
  ).toContain(adminUserId);
});

async function createManagedConnection(
  side: Side,
  provisioningDomainId: string,
  label: string,
  scopes: string[] = SCIM_SCOPES,
  expiresAt = new Date(Date.now() + 60 * 60 * 1000).toISOString(),
): Promise<{
  connection: {
    creationRequestId: string;
    connectionId: string;
    provisioningDomainId: string;
    status: string;
  };
  credential: { credentialId: string; status: string; scopes: string[] };
  token: string;
}> {
  return directValue(
    await side.direct("scim.direct.createSCIMManagedConnection", {
      body: {
        creationRequestId: `scim-managed-request-${label}-${randomBytes(4).toString("hex")}`,
        provisioningDomainId,
        actorId: `admin-${label}`,
        scopes,
        expiresAt,
      },
    }),
  );
}

function insertOrganizationSql(domain: string) {
  return {
    text: 'INSERT INTO "organization" ("id", "name", "slug", "createdAt") VALUES ($1, $2, $3, now())',
    values: [domain, `Org ${domain}`, domain],
  };
}

it("serves SCIM discovery and User/Group resource lifecycle", async () => {
  await runPair(scimManagedProfile, async (s) => {
    const suffix = randomBytes(4).toString("hex");
    const domain = `workspace-lifecycle-${suffix}`;
    const connection = await createManagedConnection(s.a, domain, `lifecycle-${suffix}`);
    const token = connection.token;

    for (const side of [s.a, s.b]) {
      const config = await side.request("/scim/v2/ServiceProviderConfig", {
        credentials: "omit",
      });
      expect(config.status).toBe(200);
      expect(config.headers.get("content-type")).toBe(SCIM_MEDIA_TYPE);
      expect(await config.json()).toMatchObject({
        schemas: ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
        patch: { supported: true },
        bulk: { supported: false, maxOperations: 0, maxPayloadSize: 0 },
        filter: { supported: true, maxResults: 100 },
        authenticationSchemes: [expect.objectContaining({ type: "oauthbearertoken", primary: true })],
      });
    }
    const schemas = await s.b.request("/scim/v2/Schemas", { credentials: "omit" });
    expect(schemas.status).toBe(200);
    const schemasBody = (await schemas.json()) as {
      totalResults: number;
      Resources: Array<{ id: string }>;
    };
    expect(schemasBody.totalResults).toBe(3);
    expect(schemasBody.Resources.map((entry) => entry.id)).toEqual([
      SCIM_USER_SCHEMA,
      "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User",
      SCIM_GROUP_SCHEMA,
    ]);
    const enterpriseSchema = await s.a.request(
      `/scim/v2/Schemas/${encodeURIComponent("urn:ietf:params:scim:schemas:extension:enterprise:2.0:User")}`,
      { credentials: "omit" },
    );
    expect(enterpriseSchema.status).toBe(200);
    expect(await enterpriseSchema.json()).toMatchObject({
      id: "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User",
      attributes: expect.arrayContaining([
        expect.objectContaining({ name: "employeeNumber" }),
        expect.objectContaining({ name: "manager" }),
      ]),
    });
    const resourceTypes = await s.a.request("/scim/v2/ResourceTypes", {
      credentials: "omit",
    });
    expect(resourceTypes.status).toBe(200);
    expect(await resourceTypes.json()).toMatchObject({
      totalResults: 2,
      Resources: [
        expect.objectContaining({
          id: "User",
          endpoint: "/Users",
          schema: SCIM_USER_SCHEMA,
          schemaExtensions: [
            {
              schema: "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User",
              required: false,
            },
          ],
        }),
        expect.objectContaining({
          id: "Group",
          endpoint: "/Groups",
          schema: SCIM_GROUP_SCHEMA,
        }),
      ],
    });
    const unknownSchema = await s.a.request("/scim/v2/Schemas/unknown", {
      credentials: "omit",
    });
    expect(unknownSchema.status).toBe(404);
    expect(await unknownSchema.json()).toMatchObject({
      status: "404",
      detail: "Schema not found",
    });
    const unknownType = await s.b.request("/scim/v2/ResourceTypes/unknown", {
      credentials: "omit",
    });
    expect(unknownType.status).toBe(404);
    expect(await unknownType.json()).toMatchObject({
      status: "404",
      detail: "Resource type not found",
    });

    // Authentication and media-type contracts.
    const noToken = await s.a.request("/scim/v2/Users", { credentials: "omit" });
    expect(noToken.status).toBe(401);
    expect(noToken.headers.get("www-authenticate")).toBe('Bearer realm="SCIM"');
    const wrongToken = await scimRequest(s.b, "/scim/v2/Users", "not-a-token");
    expect(wrongToken.status).toBe(401);
    expect(wrongToken.headers.get("www-authenticate")).toBe('Bearer realm="SCIM"');
    const wrongMedia = await s.a.request("/scim/v2/Users", {
      method: "POST",
      credentials: "omit",
      headers: {
        authorization: `Bearer ${token}`,
        "content-type": "text/plain",
      },
      body: JSON.stringify({ schemas: [SCIM_USER_SCHEMA], userName: "media@example.com" }),
    });
    expect(wrongMedia.status).toBe(415);
    expect(await wrongMedia.json()).toMatchObject({
      schemas: ["urn:ietf:params:scim:api:messages:2.0:Error"],
      status: "415",
    });
    const malformed = await s.a.request("/scim/v2/Users", {
      method: "POST",
      credentials: "omit",
      headers: {
        authorization: `Bearer ${token}`,
        "content-type": SCIM_MEDIA_TYPE,
      },
      body: "{",
    });
    expect(malformed.status).toBe(400);
    expect(await malformed.json()).toMatchObject({
      status: "400",
      scimType: "invalidSyntax",
    });
    const missingSchema = await scimRequest(s.a, "/scim/v2/Users", token, {
      method: "POST",
      body: { userName: "missing@example.com" },
    });
    expect(missingSchema.status).toBe(400);
    expect(await missingSchema.json()).toMatchObject({
      status: "400",
      scimType: "invalidValue",
    });

    const createdUser = await scimRequest(s.a, "/scim/v2/Users", token, {
      method: "POST",
      body: {
        schemas: [SCIM_USER_SCHEMA, "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"],
        UserName: "ada-lifecycle@example.com",
        DisplayName: "Ada Lifecycle",
        Name: { GivenName: "Ada", FamilyName: "Lovelace", MiddleName: null },
        Emails: [{ Value: "ada-lifecycle@example.com", Type: "Work", Primary: true }],
        Title: null,
        Active: "True",
        Addresses: [{ Type: "work", StreetAddress: "1 Main St", Locality: "London", Formatted: null }],
        "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User": {
          Department: "R&D",
          Manager: { Value: "manager-1", DisplayName: null },
        },
      },
    });
    expect(createdUser.status, await createdUser.clone().text()).toBe(201);
    expect(createdUser.headers.get("content-type")).toBe(SCIM_MEDIA_TYPE);
    expect(createdUser.headers.get("location")).toMatch(/\/scim\/v2\/Users\/[^/]+$/);
    const createdBody = (await createdUser.json()) as Record<string, unknown>;
    expect(createdBody).toMatchObject({
      schemas: [SCIM_USER_SCHEMA, "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"],
      userName: "ada-lifecycle@example.com",
      displayName: "Ada Lifecycle",
      active: true,
      name: { formatted: "Ada Lifecycle", givenName: "Ada", familyName: "Lovelace" },
      emails: [{ value: "ada-lifecycle@example.com", type: "work", primary: true }],
      addresses: [{ type: "work", streetAddress: "1 Main St", locality: "London" }],
      "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User": {
        department: "R&D",
        manager: { value: "manager-1" },
      },
    });
    expect(createdBody).not.toHaveProperty("title");
    expect((createdBody.name as Record<string, unknown>)).not.toHaveProperty("middleName");
    const userId = String(createdBody.id);

    const duplicate = await scimRequest(s.b, "/scim/v2/Users", token, {
      method: "POST",
      body: {
        schemas: [SCIM_USER_SCHEMA],
        userName: "ADA-LIFECYCLE@example.com",
      },
    });
    expect(duplicate.status).toBe(409);
    expect(await duplicate.json()).toMatchObject({
      status: "409",
      scimType: "uniqueness",
    });

    // Race a duplicate create across both hosts: exactly one succeeds.
    const raceName = `race-${suffix}@example.com`;
    const raceResponses = await Promise.all([
      scimRequest(s.a, "/scim/v2/Users", token, {
        method: "POST",
        body: { schemas: [SCIM_USER_SCHEMA], userName: raceName },
      }),
      scimRequest(s.b, "/scim/v2/Users", token, {
        method: "POST",
        body: { schemas: [SCIM_USER_SCHEMA], userName: raceName },
      }),
    ]);
    const raceStatuses = raceResponses.map((response) => response.status).sort();
    const raceTexts = await Promise.all(raceResponses.map((response) => response.clone().text()));
    expect(raceStatuses, raceTexts.join(" | ")).toEqual([201, 409]);
    const raceDuplicate = raceResponses.find((response) => response.status === 409);
    expect(await raceDuplicate!.json()).toMatchObject({ scimType: "uniqueness" });

    // PATCH updates, null clearing, Entra string booleans, and filtered entries.
    const patched = await scimRequest(s.b, `/scim/v2/Users/${encodeURIComponent(userId)}`, token, {
      method: "PATCH",
      body: {
        schemas: [SCIM_PATCH_SCHEMA],
        Operations: [
          { op: "Replace", value: { Title: "Senior Engineer", Active: "False" } },
          { op: "Replace", path: "emails", value: [{ value: "ada-lifecycle@example.com", type: "work", primary: "True" }] },
          { op: "Replace", path: "title", value: null },
          {
            op: "Replace",
            path: "addresses[type eq \"work\"]",
            value: { type: "home", locality: "Bristol", country: null },
          },
          {
            op: "Replace",
            path: "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:manager",
            value: { value: "manager-2", displayName: null },
          },
        ],
      },
    });
    expect(patched.status, await patched.clone().text()).toBe(200);
    const patchedBody = (await patched.json()) as Record<string, unknown>;
    expect(patchedBody.active).toBe(false);
    expect(patchedBody).not.toHaveProperty("title");
    expect(patchedBody.emails).toEqual([
      { value: "ada-lifecycle@example.com", type: "work", primary: true },
    ]);
    expect(patchedBody.addresses).toEqual([
      { type: "home", streetAddress: "1 Main St", locality: "Bristol" },
    ]);
    expect(patchedBody["urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"]).toEqual({
      department: "R&D",
      manager: { value: "manager-2" },
    });

    const fetched = await scimRequest(s.a, `/scim/v2/Users/${encodeURIComponent(userId)}`, token);
    expect(fetched.status).toBe(200);
    expect(await fetched.json()).toMatchObject({
      id: userId,
      active: false,
      displayName: "Ada Lifecycle",
    });

    const projected = await scimRequest(
      s.a,
      `/scim/v2/Users?attributes=${encodeURIComponent("userName,name.givenName")}`,
      token,
    );
    expect(projected.status).toBe(200);
    const projectedBody = (await projected.json()) as {
      Resources: Array<Record<string, unknown>>;
    };
    expect(projectedBody.Resources.every((resource) => {
      const keys = Object.keys(resource).sort();
      return keys.every((key) => ["id", "name", "schemas", "userName"].includes(key));
    })).toBe(true);
    const filteredByEmail = await scimRequest(
      s.b,
      `/scim/v2/Users?filter=${encodeURIComponent('emails[ type eq "work" ].value eq "ada-lifecycle@example.com"')}`,
      token,
    );
    expect(filteredByEmail.status).toBe(200);
    expect(await filteredByEmail.json()).toMatchObject({
      totalResults: 1,
      Resources: [expect.objectContaining({ id: userId })],
    });
    const paged = await scimRequest(s.b, "/scim/v2/Users?startIndex=1&count=1", token);
    expect(paged.status).toBe(200);
    expect(await paged.json()).toMatchObject({ startIndex: 1, itemsPerPage: 1 });
    const excluded = await scimRequest(
      s.a,
      `/scim/v2/Users/${encodeURIComponent(userId)}?excludedAttributes=emails,name`,
      token,
    );
    expect(excluded.status).toBe(200);
    const excludedBody = (await excluded.json()) as Record<string, unknown>;
    expect(excludedBody).not.toHaveProperty("emails");
    expect(excludedBody).not.toHaveProperty("name");

    // PUT clears omitted/null attributes.
    const replaced = await scimRequest(s.a, `/scim/v2/Users/${encodeURIComponent(userId)}`, token, {
      method: "PUT",
      body: {
        schemas: [SCIM_USER_SCHEMA],
        userName: "ada-lifecycle@example.com",
        displayName: "Ada Replaced",
        active: true,
        title: null,
      },
    });
    expect(replaced.status, await replaced.clone().text()).toBe(200);
    const replacedBody = (await replaced.json()) as Record<string, unknown>;
    expect(replacedBody).toMatchObject({
      userName: "ada-lifecycle@example.com",
      displayName: "Ada Replaced",
      active: true,
    });
    expect(replacedBody).not.toHaveProperty("title");
    expect(replacedBody).not.toHaveProperty("urn:ietf:params:scim:schemas:extension:enterprise:2.0:User");

    // Groups: create, patch, filter, replace, delete.
    const group = await scimRequest(s.b, "/scim/v2/Groups", token, {
      method: "POST",
      body: {
        schemas: [SCIM_GROUP_SCHEMA],
        displayName: "Engineering",
        externalId: "eng",
        members: [{ value: userId }],
      },
    });
    expect(group.status, await group.clone().text()).toBe(201);
    const groupBody = (await group.json()) as { id: string };
    expect(groupBody).toMatchObject({
      displayName: "Engineering",
      externalId: "eng",
      members: [expect.objectContaining({ value: userId, type: "User" })],
    });
    const duplicateGroup = await scimRequest(s.a, "/scim/v2/Groups", token, {
      method: "POST",
      body: { schemas: [SCIM_GROUP_SCHEMA], displayName: "engineering" },
    });
    expect(duplicateGroup.status).toBe(409);
    expect(await duplicateGroup.json()).toMatchObject({ scimType: "uniqueness" });
    const invalidMember = await scimRequest(s.a, `/scim/v2/Groups/${encodeURIComponent(groupBody.id)}`, token, {
      method: "PATCH",
      body: {
        schemas: [SCIM_PATCH_SCHEMA],
        Operations: [{ op: "Add", path: "members", value: [{ value: "missing-user" }] }],
      },
    });
    expect(invalidMember.status).toBe(400);
    const noTarget = await scimRequest(s.a, `/scim/v2/Groups/${encodeURIComponent(groupBody.id)}`, token, {
      method: "PATCH",
      body: { schemas: [SCIM_PATCH_SCHEMA], Operations: [{ op: "remove" }] },
    });
    expect(noTarget.status).toBe(400);
    expect(await noTarget.json()).toMatchObject({ scimType: "noTarget" });
    const patchedGroup = await scimRequest(s.a, `/scim/v2/Groups/${encodeURIComponent(groupBody.id)}`, token, {
      method: "PATCH",
      body: {
        schemas: [SCIM_PATCH_SCHEMA],
        Operations: [
          { op: "Replace", path: "displayName", value: ["Platform"] },
          { op: "Remove", path: `members[value eq "${userId}"]` },
        ],
      },
    });
    expect(patchedGroup.status, await patchedGroup.clone().text()).toBe(200);
    expect(await patchedGroup.json()).toMatchObject({
      displayName: "Platform",
      members: [],
    });
    const groupFilter = await scimRequest(
      s.b,
      `/scim/v2/Groups?filter=${encodeURIComponent('displayName eq "Platform"')}&excludedAttributes=members`,
      token,
    );
    expect(groupFilter.status).toBe(200);
    const groupFilterBody = (await groupFilter.json()) as {
      totalResults: number;
      Resources: Array<Record<string, unknown>>;
    };
    expect(groupFilterBody.totalResults).toBe(1);
    expect(groupFilterBody.Resources[0]).not.toHaveProperty("members");
    const replacedGroup = await scimRequest(s.a, `/scim/v2/Groups/${encodeURIComponent(groupBody.id)}`, token, {
      method: "PUT",
      body: {
        schemas: [SCIM_GROUP_SCHEMA],
        displayName: "Platform Engineering",
        members: [{ value: userId }],
      },
    });
    expect(replacedGroup.status, await replacedGroup.clone().text()).toBe(200);
    const replacedGroupBody = (await replacedGroup.json()) as Record<string, unknown>;
    expect(replacedGroupBody).toMatchObject({
      displayName: "Platform Engineering",
      members: [expect.objectContaining({ value: userId })],
    });
    expect(replacedGroupBody).not.toHaveProperty("externalId");

    // Missing required value on phoneNumbers/roles/entitlements is rejected.
    const missingPhoneValue = await scimRequest(s.a, "/scim/v2/Users", token, {
      method: "POST",
      body: {
        schemas: [SCIM_USER_SCHEMA],
        userName: `invalid-phone-${suffix}@example.com`,
        phoneNumbers: [{ type: "work" }],
      },
    });
    expect(missingPhoneValue.status).toBe(400);
    expect(await missingPhoneValue.json()).toMatchObject({
      status: "400",
      scimType: "invalidValue",
    });

    // PATCH targeting a nested sub-attribute when parent complex object is absent
    // creates only the target object without nesting sibling attributes.
    const missingParentUser = await scimRequest(s.a, "/scim/v2/Users", token, {
      method: "POST",
      body: {
        schemas: [SCIM_USER_SCHEMA, "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"],
        userName: `missing-parent-${suffix}@example.com`,
        "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User": {
          department: "Security",
        },
      },
    });
    expect(missingParentUser.status, await missingParentUser.clone().text()).toBe(201);
    const missingParentId = String(((await missingParentUser.json()) as { id: string }).id);
    const patchedMissingParent = await scimRequest(
      s.b,
      `/scim/v2/Users/${encodeURIComponent(missingParentId)}`,
      token,
      {
        method: "PATCH",
        body: {
          schemas: [SCIM_PATCH_SCHEMA],
          Operations: [
            {
              op: "Add",
              path: "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:manager.value",
              value: "mgr-42",
            },
          ],
        },
      },
    );
    expect(patchedMissingParent.status, await patchedMissingParent.clone().text()).toBe(200);
    expect(
      ((await patchedMissingParent.json()) as Record<string, unknown>)[
        "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"
      ],
    ).toEqual({
      department: "Security",
      manager: { value: "mgr-42" },
    });

    // Delete user and group; Better Auth user is preserved.
    const deletedUser = await scimRequest(s.a, `/scim/v2/Users/${encodeURIComponent(userId)}`, token, {
      method: "DELETE",
    });
    expect(deletedUser.status).toBe(204);
    const missingUser = await scimRequest(s.b, `/scim/v2/Users/${encodeURIComponent(userId)}`, token);
    expect(missingUser.status).toBe(404);
    const deletedGroup = await scimRequest(s.b, `/scim/v2/Groups/${encodeURIComponent(groupBody.id)}`, token, {
      method: "DELETE",
    });
    expect(deletedGroup.status).toBe(204);
    const missingGroup = await scimRequest(s.a, `/scim/v2/Groups/${encodeURIComponent(groupBody.id)}`, token);
    expect(missingGroup.status).toBe(404);
  });
});

it("manages SCIM connections, credentials, events and direct probe isolation", async () => {
  await runPair(scimManagedProfile, async (s) => {
    const suffix = randomBytes(4).toString("hex");
    const domain = `workspace-managed-${suffix}`;
    const created = await createManagedConnection(s.a, domain, `managed-${suffix}`);
    const connectionId = created.connection.connectionId;
    expect(connectionId).toMatch(/^ba_scim_connection_[A-Za-z0-9_-]+$/);
    expect(created.credential.scopes).toEqual(SCIM_SCOPES);
    expect(created.token.startsWith(`${created.credential.credentialId}.`)).toBe(true);

    const duplicateRequest = (await s.b.direct("scim.direct.createSCIMManagedConnection", {
      body: {
        creationRequestId: created.connection.creationRequestId,
        provisioningDomainId: domain,
        actorId: "admin",
        scopes: SCIM_SCOPES,
        expiresAt: new Date(Date.now() + 3600_000).toISOString(),
      },
    })) as { ok: boolean; status: number; code: string; message: string };
    expect(duplicateRequest.ok).toBe(false);
    expect(duplicateRequest.status).toBe(409);
    expect(duplicateRequest.code).toBe("SCIM_MANAGED_CREATION_REQUEST_ID_CONFLICT");
    const tooShort = (await s.b.direct("scim.direct.createSCIMManagedConnection", {
      body: {
        creationRequestId: "short",
        provisioningDomainId: domain,
        actorId: "admin",
        scopes: SCIM_SCOPES,
        expiresAt: new Date(Date.now() + 3600_000).toISOString(),
      },
    })) as { ok: boolean; status: number };
    expect(tooShort.ok).toBe(false);
    expect(tooShort.status).toBe(400);

    const listed = directValue<{ connections: Array<{ connectionId: string }> }>(
      await s.a.direct("scim.direct.listSCIMManagedConnections", {
        body: { provisioningDomainId: domain },
      }),
    );
    expect(listed.connections.some((entry) => entry.connectionId === connectionId)).toBe(true);
    const fetched = directValue<{
      connection: { connectionId: string; status: string };
      credentials: Array<{ credentialId: string; status: string }>;
    }>(
      await s.b.direct("scim.direct.getSCIMManagedConnection", {
        body: { connectionId, provisioningDomainId: domain },
      }),
    );
    expect(fetched.connection).toMatchObject({ connectionId, status: "active" });
    expect(fetched.credentials).toEqual([
      expect.objectContaining({ credentialId: created.credential.credentialId, status: "active" }),
    ]);
    const events = directValue<{
      events: Array<{ sequence: number; type: string }>;
      total: number;
      limit: number;
      offset: number;
    }>(
      await s.a.direct("scim.direct.listSCIMManagedConnectionEvents", {
        body: { connectionId, provisioningDomainId: domain },
      }),
    );
    expect(events).toMatchObject({
      total: 2,
      limit: 100,
      offset: 0,
      events: [
        expect.objectContaining({ sequence: 1, type: "connection.created" }),
        expect.objectContaining({ sequence: 2, type: "credential.issued" }),
      ],
    });
    const descending = directValue<{ events: Array<{ sequence: number }> }>(
      await s.b.direct("scim.direct.listSCIMManagedConnectionEvents", {
        body: { connectionId, provisioningDomainId: domain, sortDirection: "desc", limit: 1 },
      }),
    );
    expect(descending.events.map((event) => event.sequence)).toEqual([2]);

    // Direct HTTP facade preserves status and headers; facade returns value/status.
    const directUser = (await s.a.direct("scim.direct.createSCIMUser", {
      token: created.token,
      body: {
        schemas: [SCIM_USER_SCHEMA],
        userName: `direct-${suffix}@example.com`,
        displayName: "Direct User",
      },
    })) as { ok: boolean; status: number; value?: { id: string; userName: string }; headers?: unknown[] };
    expect(directUser.ok).toBe(true);
    expect(directUser.status).toBe(201);
    expect(directUser.value?.userName).toBe(`direct-${suffix}@example.com`);
    const facade = (await s.a.direct("scim.facade.getSCIMServiceProviderConfig", {})) as {
      ok: boolean;
      status: number;
      value?: { schemas: string[] };
    };
    expect(facade).toMatchObject({
      ok: true,
      status: 200,
      value: { schemas: ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"] },
    });
    for (const path of ["/scim/managed-connections/create", "/scim.facade.getSCIMServiceProviderConfig"]) {
      const isolated = await s.a.request(path, {
        method: "POST",
        credentials: "omit",
        headers: { "content-type": "application/json" },
        body: "{}",
      });
      expect(isolated.status, path).toBe(404);
    }

    // Rotate, max-active conflict, revoke, and token effects.
    const rotated = directValue<{
      credential: { credentialId: string };
      token: string;
    }>(
      await s.a.direct("scim.direct.rotateSCIMManagedCredential", {
        body: {
          connectionId,
          provisioningDomainId: domain,
          actorId: "rotator",
          scopes: ["scim.users.read"],
          expiresAt: new Date(Date.now() + 3600_000).toISOString(),
        },
      }),
    );
    expect(rotated.credential.credentialId).toMatch(/^ba_scim_credential_/);
    expect(rotated.token.startsWith(`${rotated.credential.credentialId}.`)).toBe(true);
    const oldStillWorks = await scimRequest(s.b, "/scim/v2/Users", created.token);
    expect(oldStillWorks.status).toBe(200);
    const newWorks = await scimRequest(s.a, "/scim/v2/Users", rotated.token);
    expect(newWorks.status).toBe(200);
    const maxConflict = (await s.b.direct("scim.direct.rotateSCIMManagedCredential", {
      body: {
        connectionId,
        provisioningDomainId: domain,
        actorId: "rotator",
        scopes: ["scim.users.read"],
        expiresAt: new Date(Date.now() + 3600_000).toISOString(),
      },
    })) as { ok: boolean; status: number; message: string };
    expect(maxConflict.ok).toBe(false);
    expect(maxConflict.status).toBe(409);
    expect(maxConflict.message).toContain("maximum number of active credentials");
    const revoked = directValue<{
      connection: { status: string };
      credentials: Array<{ credentialId: string; status: string }>;
    }>(
      await s.a.direct("scim.direct.revokeSCIMManagedCredential", {
        body: {
          connectionId,
          provisioningDomainId: domain,
          credentialId: created.credential.credentialId,
          actorId: "revoker",
        },
      }),
    );
    expect(revoked.credentials).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ credentialId: created.credential.credentialId, status: "revoked" }),
        expect.objectContaining({ credentialId: rotated.credential.credentialId, status: "active" }),
      ]),
    );
    const revokedUse = await scimRequest(s.b, "/scim/v2/Users", created.token);
    expect(revokedUse.status).toBe(401);
    const revokedAgain = directValue<{ credentials: unknown[] }>(
      await s.b.direct("scim.direct.revokeSCIMManagedCredential", {
        body: {
          connectionId,
          provisioningDomainId: domain,
          credentialId: created.credential.credentialId,
          actorId: "revoker",
        },
      }),
    );
    expect(revokedAgain.credentials).toHaveLength(2);

    const malformedId = (await s.a.direct("scim.direct.getSCIMManagedConnection", {
      body: { connectionId: "not-managed", provisioningDomainId: domain },
    })) as { ok: boolean; status: number };
    expect(malformedId.ok).toBe(false);
    expect(malformedId.status).toBe(400);
    const missing = (await s.a.direct("scim.direct.getSCIMManagedConnection", {
      body: { connectionId: "ba_scim_connection_missing", provisioningDomainId: domain },
    })) as { ok: boolean; status: number };
    expect(missing.ok).toBe(false);
    expect(missing.status).toBe(404);

    // Never-used terminal decommission is idempotent and domain-pinned.
    const unusedConnectionId = `ba_scim_connection_unused_${suffix}`;
    const decommissioned = directValue<{
      connectionId: string;
      provisioningDomainId: string;
      status: string;
      reconciledUsers: number;
      batches: number;
    }>(
      await s.a.direct("scim.direct.decommissionSCIMConnection", {
        body: { connectionId: unusedConnectionId, provisioningDomainId: domain },
      }),
    );
    expect(decommissioned).toMatchObject({
      connectionId: unusedConnectionId,
      provisioningDomainId: domain,
      status: "complete",
      reconciledUsers: 0,
      batches: 0,
    });
    const repeated = directValue<unknown>(
      await s.b.direct("scim.direct.decommissionSCIMConnection", {
        body: { connectionId: unusedConnectionId, provisioningDomainId: domain },
      }),
    );
    expect(repeated).toEqual(decommissioned);
    const mismatch = (await s.b.direct("scim.direct.decommissionSCIMConnection", {
      body: { connectionId: unusedConnectionId, provisioningDomainId: `${domain}-other` },
    })) as { ok: boolean; status: number; message: string };
    expect(mismatch.ok).toBe(false);
    expect(mismatch.status).toBe(500);
    expect(mismatch.message).toContain("is already bound to provisioning domain");
  });
});

it("enforces SCIM tenant isolation and transaction rollback", async () => {
  await runPair(scimStaticProfile, async (s) => {
    const suffix = randomBytes(4).toString("hex");
    const workforceToken = "workforce-scim-token";
    const contractorToken = "contractor-scim-token";
    const workforceUser = await scimRequest(s.a, "/scim/v2/Users", workforceToken, {
      method: "POST",
      body: {
        schemas: [SCIM_USER_SCHEMA],
        userName: `workforce-${suffix}@example.com`,
        displayName: "Workforce User",
      },
    });
    expect(workforceUser.status, await workforceUser.clone().text()).toBe(201);
    const workforceUserBody = (await workforceUser.json()) as { id: string };

    const contractorList = await scimRequest(s.b, "/scim/v2/Users", contractorToken);
    expect(contractorList.status).toBe(200);
    expect(await contractorList.json()).toMatchObject({ totalResults: 0, Resources: [] });
    const crossTenantGet = await scimRequest(
      s.b,
      `/scim/v2/Users/${encodeURIComponent(workforceUserBody.id)}`,
      contractorToken,
    );
    expect(crossTenantGet.status).toBe(404);
    const crossTenantPatch = await scimRequest(
      s.a,
      `/scim/v2/Users/${encodeURIComponent(workforceUserBody.id)}`,
      contractorToken,
      {
        method: "PATCH",
        body: {
          schemas: [SCIM_PATCH_SCHEMA],
          Operations: [{ op: "Replace", path: "displayName", value: "Hijacked" }],
        },
      },
    );
    expect(crossTenantPatch.status).toBe(404);
    const forbiddenGroupWrite = await scimRequest(s.b, "/scim/v2/Groups", contractorToken, {
      method: "POST",
      body: { schemas: [SCIM_GROUP_SCHEMA], displayName: "Contractor Group" },
    });
    expect(forbiddenGroupWrite.status).toBe(403);

    const contractorUser = await scimRequest(s.b, "/scim/v2/Users", contractorToken, {
      method: "POST",
      body: {
        schemas: [SCIM_USER_SCHEMA],
        userName: `contractor-${suffix}@example.com`,
        displayName: "Contractor User",
      },
    });
    expect(contractorUser.status, await contractorUser.clone().text()).toBe(201);
    const workforceList = await scimRequest(s.a, "/scim/v2/Users", workforceToken);
    expect(workforceList.status).toBe(200);
    expect(await workforceList.json()).toMatchObject({
      totalResults: 1,
      Resources: [expect.objectContaining({ id: workforceUserBody.id })],
    });

    // A storage failure during SCIM User creation rolls back the backing user.
    const rollbackEmail = `rollback-${suffix}@example.com`;
    const functionName = `scim_rollback_user_${suffix}`;
    const triggerName = `scim_rollback_user_trigger_${suffix}`;
    try {
      await s.db.query(
        `CREATE OR REPLACE FUNCTION public.${functionName}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'scim rollback fixture'; END $$`,
      );
      await s.db.query(
        `CREATE TRIGGER ${triggerName} BEFORE INSERT ON public."scimUser" FOR EACH ROW WHEN (NEW."userName" = ${sqlLiteral(rollbackEmail)}) EXECUTE FUNCTION public.${functionName}()`,
      );
      const failed = await scimRequest(s.a, "/scim/v2/Users", workforceToken, {
        method: "POST",
        body: {
          schemas: [SCIM_USER_SCHEMA],
          userName: rollbackEmail,
          displayName: "Rollback User",
        },
      });
      expect(failed.status, await failed.clone().text()).toBe(500);
    } finally {
      await s.db
        .query(`DROP TRIGGER IF EXISTS ${triggerName} ON public."scimUser"`)
        .catch(() => undefined);
      await s.db
        .query(`DROP FUNCTION IF EXISTS public.${functionName}()`)
        .catch(() => undefined);
    }
    expect(
      (await s.db.query('SELECT "id" FROM "user" WHERE "email" = $1', [rollbackEmail])).rows,
    ).toEqual([]);
    expect(
      (await s.db.query('SELECT "id" FROM "scimUser" WHERE "userName" = $1', [rollbackEmail])).rows,
    ).toEqual([]);
  });
});

it("resolves SCIM identities, tombstones, and projection reconciliation", async () => {
  await runPair(scimIdentityProfile, async (s) => {
    const suffix = randomBytes(4).toString("hex");
    const token = "workforce-scim-token";
    await s.db.query(insertOrganizationSql("workforce"));
    const existingUserId = `existing-${suffix}`;
    await s.db.query(
      'INSERT INTO "user" ("id", "name", "email", "emailVerified", "createdAt", "updatedAt") VALUES ($1, $2, $3, true, now(), now())',
      [existingUserId, "Original Profile", "ada@example.com"],
    );
    const linked = await scimRequest(s.a, "/scim/v2/Users", token, {
      method: "POST",
      body: {
        schemas: [SCIM_USER_SCHEMA],
        userName: "ada.login@example.com",
        displayName: "Directory Name",
        emails: [{ value: "ada@example.com", type: "work", primary: true }],
      },
    });
    expect(linked.status, await linked.clone().text()).toBe(201);
    const linkedBody = (await linked.json()) as { id: string };
    const linkedRow = await s.db.query('SELECT "userId" FROM "scimUser" WHERE "id" = $1', [linkedBody.id]);
    expect(linkedRow.rows[0]).toMatchObject({ userId: existingUserId });
    const backing = await s.db.query('SELECT "email", "name" FROM "user" WHERE "id" = $1', [existingUserId]);
    expect(backing.rows[0]).toEqual({ email: "ada@example.com", name: "Original Profile" });

    const group = await scimRequest(s.b, "/scim/v2/Groups", token, {
      method: "POST",
      body: {
        schemas: [SCIM_GROUP_SCHEMA],
        displayName: "Finance administrators",
        externalId: "finance-admins",
        members: [{ value: linkedBody.id }],
      },
    });
    expect(group.status, await group.clone().text()).toBe(201);
    const groupBody = (await group.json()) as { id: string };
    const memberBefore = await s.db.query(
      'SELECT "userId", "role" FROM "member" WHERE "organizationId" = $1 AND "userId" = $2',
      ["workforce", existingUserId],
    );
    expect(memberBefore.rows).toEqual([{ userId: existingUserId, role: "member" }]);

    // Manual-only organization member must remain untouched when SCIM users are deleted.
    const manualMemberId = `manual-only-${suffix}`;
    await s.db.query(
      'INSERT INTO "user" ("id", "name", "email", "emailVerified", "createdAt", "updatedAt") VALUES ($1, $2, $3, true, now(), now())',
      [manualMemberId, "Manual Only", `${manualMemberId}@example.test`],
    );
    await s.db.query(
      'INSERT INTO "member" ("id", "organizationId", "userId", "role", "createdAt") VALUES ($1, $2, $3, $4, now())',
      [`manual-only-row-${suffix}`, "workforce", manualMemberId, "member"],
    );

    // Re-reconciling users who already hold active SCIM projection grants must
    // succeed across adding a second member, patching the projected user, and
    // calling reconcileSCIMProjection.
    const secondProjected = await scimRequest(s.a, "/scim/v2/Users", token, {
      method: "POST",
      body: {
        schemas: [SCIM_USER_SCHEMA],
        userName: `projected-two-${suffix}@example.com`,
        displayName: "Projected Two",
      },
    });
    expect(secondProjected.status, await secondProjected.clone().text()).toBe(201);
    const secondProjectedBody = (await secondProjected.json()) as { id: string };
    const secondProjectedRow = await s.db.query('SELECT "userId" FROM "scimUser" WHERE "id" = $1', [
      secondProjectedBody.id,
    ]);
    const secondProjectedUserId = String(secondProjectedRow.rows[0].userId);

    const addedSecond = await scimRequest(s.b, `/scim/v2/Groups/${encodeURIComponent(groupBody.id)}`, token, {
      method: "PATCH",
      body: {
        schemas: [SCIM_PATCH_SCHEMA],
        Operations: [{ op: "Add", path: "members", value: [{ value: secondProjectedBody.id }] }],
      },
    });
    expect(addedSecond.status, await addedSecond.clone().text()).toBe(200);
    const patchedProjected = await scimRequest(
      s.a,
      `/scim/v2/Users/${encodeURIComponent(secondProjectedBody.id)}`,
      token,
      {
        method: "PATCH",
        body: {
          schemas: [SCIM_PATCH_SCHEMA],
          Operations: [{ op: "Replace", path: "displayName", value: "Projected Two Updated" }],
        },
      },
    );
    expect(patchedProjected.status, await patchedProjected.clone().text()).toBe(200);
    const reconcileActive = directValue<{
      provisioningDomainId: string;
      reconciledUsers: number;
      batches: number;
    }>(
      await s.b.direct("scim.direct.reconcileSCIMProjection", {
        body: { provisioningDomainId: "workforce" },
      }),
    );
    expect(reconcileActive.reconciledUsers).toBeGreaterThanOrEqual(2);
    expect(
      (
        await s.db.query(
          'SELECT "userId", "role" FROM "member" WHERE "organizationId" = $1 AND "userId" = $2',
          ["workforce", secondProjectedUserId],
        )
      ).rows,
    ).toEqual([{ userId: secondProjectedUserId, role: "member" }]);

    // Deleting a projected SCIM User on the peer host revokes their projected
    // organization membership while preserving manual-only members.
    const deletedProjected = await scimRequest(
      s.b,
      `/scim/v2/Users/${encodeURIComponent(secondProjectedBody.id)}`,
      token,
      { method: "DELETE" },
    );
    expect(deletedProjected.status).toBe(204);
    expect(
      (
        await s.db.query(
          'SELECT "userId" FROM "member" WHERE "organizationId" = $1 AND "userId" = $2',
          ["workforce", secondProjectedUserId],
        )
      ).rows,
    ).toEqual([]);
    expect(
      (
        await s.db.query(
          'SELECT "userId" FROM "member" WHERE "organizationId" = $1 AND "userId" = $2',
          ["workforce", manualMemberId],
        )
      ).rows,
    ).toEqual([{ userId: manualMemberId }]);

    const removed = await scimRequest(s.a, `/scim/v2/Groups/${encodeURIComponent(groupBody.id)}`, token, {
      method: "PATCH",
      body: {
        schemas: [SCIM_PATCH_SCHEMA],
        Operations: [{ op: "Remove", path: "members", value: [{ value: linkedBody.id }] }],
      },
    });
    expect(removed.status, await removed.clone().text()).toBe(200);
    expect(
      (await s.db.query('SELECT "userId" FROM "member" WHERE "organizationId" = $1 AND "userId" = $2', [
        "workforce",
        existingUserId,
      ])).rows,
    ).toEqual([]);

    // Allowed link creates nothing; disallowed email creates a separate backing user.
    const created = await scimRequest(s.b, "/scim/v2/Users", token, {
      method: "POST",
      body: {
        schemas: [SCIM_USER_SCHEMA],
        userName: "grace@example.com",
        displayName: "Grace Hopper",
        externalId: "grace-external",
      },
    });
    expect(created.status, await created.clone().text()).toBe(201);
    const createdBody = (await created.json()) as { id: string };
    const createdRow = await s.db.query('SELECT "userId" FROM "scimUser" WHERE "id" = $1', [createdBody.id]);
    const graceUserId = String(createdRow.rows[0].userId);
    expect(graceUserId).not.toBe(existingUserId);

    const reconcile = directValue<{
      provisioningDomainId: string;
      reconciledUsers: number;
      batches: number;
    }>(
      await s.a.direct("scim.direct.reconcileSCIMProjection", {
        body: { provisioningDomainId: "workforce" },
      }),
    );
    expect(reconcile).toMatchObject({ provisioningDomainId: "workforce", batches: 1 });
    expect(reconcile.reconciledUsers).toBeGreaterThanOrEqual(2);

    // Delete creates a tombstone; recreating the same externalId links the same User.
    const deleted = await scimRequest(s.a, `/scim/v2/Users/${encodeURIComponent(createdBody.id)}`, token, {
      method: "DELETE",
    });
    expect(deleted.status).toBe(204);
    const tombstone = await s.db.query(
      'SELECT "userId", "externalId", "profile" FROM "scimIdentityTombstone" WHERE "connectionId" = $1 AND "externalId" = $2',
      ["workforce", "grace-external"],
    );
    expect(tombstone.rows).toEqual([
      expect.objectContaining({ userId: graceUserId, externalId: "grace-external", profile: "manage" }),
    ]);
    const restored = await scimRequest(s.b, "/scim/v2/Users", token, {
      method: "POST",
      body: {
        schemas: [SCIM_USER_SCHEMA],
        userName: "grace-restored@example.com",
        displayName: "Grace Restored",
        externalId: "grace-external",
      },
    });
    expect(restored.status, await restored.clone().text()).toBe(201);
    const restoredBody = (await restored.json()) as { id: string };
    const restoredRow = await s.db.query('SELECT "userId" FROM "scimUser" WHERE "id" = $1', [restoredBody.id]);
    expect(restoredRow.rows[0]).toMatchObject({ userId: graceUserId });
    const tombstones = await s.db.query(
      'SELECT "id" FROM "scimIdentityTombstone" WHERE "connectionId" = $1 AND "externalId" = $2',
      ["workforce", "grace-external"],
    );
    expect(tombstones.rows).toEqual([]);
    const restoredUser = await s.db.query('SELECT "email", "name" FROM "user" WHERE "id" = $1', [graceUserId]);
    expect(restoredUser.rows[0]).toEqual({ email: "grace-restored@example.com", name: "Grace Restored" });

    // Inactive reprovision keeps the same SCIM resource id and backing User.
    const inactive = await scimRequest(s.a, `/scim/v2/Users/${encodeURIComponent(restoredBody.id)}`, token, {
      method: "PATCH",
      body: {
        schemas: [SCIM_PATCH_SCHEMA],
        Operations: [{ op: "Replace", path: "active", value: false }],
      },
    });
    expect(inactive.status, await inactive.clone().text()).toBe(200);
    const reprovisioned = await scimRequest(s.b, "/scim/v2/Users", token, {
      method: "POST",
      body: {
        schemas: [SCIM_USER_SCHEMA],
        userName: "grace-active@example.com",
        displayName: "Grace Active",
        externalId: "grace-external",
      },
    });
    expect(reprovisioned.status, await reprovisioned.clone().text()).toBe(201);
    const reprovisionedBody = (await reprovisioned.json()) as { id: string; active: boolean };
    expect(reprovisionedBody.id).toBe(restoredBody.id);
    expect(reprovisionedBody.active).toBe(true);
    const activeRow = await s.db.query('SELECT "userId" FROM "scimUser" WHERE "id" = $1', [restoredBody.id]);
    expect(activeRow.rows[0]).toMatchObject({ userId: graceUserId });
  });

  await runPair(scimRejectIdentityProfile, async (s) => {
    const rejected = await scimRequest(s.a, "/scim/v2/Users", "workforce-scim-token", {
      method: "POST",
      body: { schemas: [SCIM_USER_SCHEMA], userName: "rejected@example.com" },
    });
    expect(rejected.status).toBe(500);
    expect(await rejected.json()).toMatchObject({
      status: "500",
      detail: "SCIM identity resolution failed",
    });
  });
});

it("handles Entra compatibility, dynamic credentials, schema mappings and disabled absence", async () => {
  await runPair(scimEntraProfile, async (s) => {
    const token = "entra-scim-token";
    const legacy = "http://schemas.microsoft.com/2006/11/ResourceManagement/ADSCIM/2.0/Group";
    const created = await scimRequest(s.a, "/scim/v2/Groups", token, {
      method: "POST",
      body: {
        schemas: [SCIM_GROUP_SCHEMA, legacy],
        displayName: "Marketing",
        externalId: "mkt",
        members: [],
      },
    });
    expect(created.status, await created.clone().text()).toBe(201);
    const createdGroupBody = (await created.json()) as { id: string; schemas: string[] };
    expect(createdGroupBody.schemas).toEqual([SCIM_GROUP_SCHEMA]);
    const groupId = String(createdGroupBody.id);
    const put = await scimRequest(s.b, `/scim/v2/Groups/${encodeURIComponent(groupId)}`, token, {
      method: "PUT",
      body: { schemas: [SCIM_GROUP_SCHEMA, legacy], displayName: "Marketing" },
    });
    expect(put.status).toBe(400);
    expect(await put.json()).toMatchObject({ scimType: "invalidValue" });
    const attributed = await scimRequest(s.a, "/scim/v2/Groups", token, {
      method: "POST",
      body: {
        schemas: [SCIM_GROUP_SCHEMA, legacy],
        displayName: "Attributed",
        [legacy]: {},
      },
    });
    expect(attributed.status).toBe(400);
    const graph = await scimRequest(s.a, "/scim/v2/Groups", token, {
      method: "POST",
      body: {
        schemas: [
          SCIM_GROUP_SCHEMA,
          "urn:ietf:params:scim:schemas:extension:Microsoft:Entra:2.0:Group",
        ],
        displayName: "Graph",
      },
    });
    expect(graph.status).toBe(400);

    const user = await scimRequest(s.b, "/scim/v2/Users", token, {
      method: "POST",
      body: {
        schemas: [SCIM_USER_SCHEMA],
        userName: "entra-user@example.com",
        active: "False",
        emails: [{ value: "entra-user@example.com", type: "work", primary: "True" }],
      },
    });
    expect(user.status, await user.clone().text()).toBe(201);
    const userBody = (await user.json()) as { id: string; active: boolean; emails: unknown[] };
    expect(userBody).toMatchObject({
      active: false,
      emails: [{ value: "entra-user@example.com", type: "work", primary: true }],
    });
    const userId = String(userBody.id);
    const patched = await scimRequest(s.a, `/scim/v2/Users/${encodeURIComponent(userId)}`, token, {
      method: "PATCH",
      body: {
        schemas: [SCIM_PATCH_SCHEMA],
        Operations: [
          { op: "Replace", value: { Active: "True" } },
          { op: "Replace", path: "emails", value: [{ value: "entra-user@example.com", Primary: "True" }] },
          { op: "Replace", path: 'phoneNumbers[type eq "work"].value', value: "+1-555-0100" },
          { op: "Replace", path: 'addresses[type eq "work"].postalCode', value: "94105" },
          { op: "Replace", path: 'roles[type eq "work"].value', value: "engineer" },
          { op: "Replace", path: 'entitlements[type eq "work"].value', value: "vpn" },
        ],
      },
    });
    expect(patched.status, await patched.clone().text()).toBe(200);
    expect(await patched.json()).toMatchObject({
      active: true,
      emails: [{ value: "entra-user@example.com", primary: true }],
      phoneNumbers: [{ value: "+1-555-0100", type: "work" }],
      addresses: [{ type: "work", postalCode: "94105" }],
      roles: [{ value: "engineer", type: "work" }],
      entitlements: [{ value: "vpn", type: "work" }],
    });
  });

  await runPair(scimDynamicProfile, async (s) => {
    const created = await scimRequest(s.a, "/scim/v2/Users", "dynamic-declared-token", {
      method: "POST",
      body: {
        schemas: [SCIM_USER_SCHEMA],
        userName: "dynamic@example.com",
        externalId: "shared-external",
      },
    });
    expect(created.status, await created.clone().text()).toBe(201);
    const resolved = await scimRequest(s.b, "/scim/v2/Users", "dynamic-resolved-token", {
      method: "POST",
      body: {
        schemas: [SCIM_USER_SCHEMA],
        userName: "resolved@example.com",
        externalId: "shared-external",
      },
    });
    expect(resolved.status, await resolved.clone().text()).toBe(201);
    const declaredList = await scimRequest(s.a, "/scim/v2/Users", "dynamic-declared-token");
    expect(await declaredList.json()).toMatchObject({
      totalResults: 1,
      Resources: [expect.objectContaining({ userName: "dynamic@example.com" })],
    });
    const resolvedList = await scimRequest(s.b, "/scim/v2/Users", "dynamic-resolved-token");
    expect(await resolvedList.json()).toMatchObject({
      totalResults: 1,
      Resources: [expect.objectContaining({ userName: "resolved@example.com" })],
    });
    const readonlyWrite = await scimRequest(s.a, "/scim/v2/Users", "dynamic-readonly-token", {
      method: "POST",
      body: { schemas: [SCIM_USER_SCHEMA], userName: "blocked@example.com" },
    });
    expect(readonlyWrite.status).toBe(403);
    const readonlyRead = await scimRequest(s.b, "/scim/v2/Users", "dynamic-readonly-token");
    expect(readonlyRead.status).toBe(200);
    for (const token of [
      "dynamic-invalid-token",
      "dynamic-null-token",
      "dynamic-ambiguous-token",
      "dynamic-expired-token",
    ]) {
      const response = await scimRequest(s.a, "/scim/v2/Users", token);
      expect(response.status, token).toBe(401);
      expect(response.headers.get("www-authenticate"), token).toBe('Bearer realm="SCIM"');
    }
    const failure = await scimRequest(s.a, "/scim/v2/Users", "dynamic-throw-token");
    expect(failure.status).toBe(500);
    expect(failure.headers.get("www-authenticate")).toBeNull();
  });

  await runPair(scimDisabledProfile, async (s) => {
    for (const [method, path] of [
      ["GET", "/scim/v2/ServiceProviderConfig"],
      ["GET", "/scim/v2/Schemas"],
      ["GET", "/scim/v2/ResourceTypes"],
      ["GET", "/scim/v2/Users"],
      ["POST", "/scim/v2/Users"],
      ["GET", "/scim/v2/Groups"],
      ["POST", "/scim/v2/Groups"],
      ["POST", "/scim/managed-connections/create"],
    ] as const) {
      const response = await s.a.request(path, {
        method,
        credentials: "omit",
        ...(method === "POST"
          ? { headers: { "content-type": "application/json" }, body: "{}" }
          : {}),
      });
      expect(response.status, `${method} ${path}`).toBe(404);
    }
    const tables = await s.db.query(
      "SELECT table_name FROM information_schema.tables WHERE table_schema = $1 AND table_name LIKE 'scim%'",
      [s.profile.schema],
    );
    expect(tables.rows).toEqual([]);
    const bloodSide =
      s.pairing.a === "blood" ? s.a : s.pairing.b === "blood" ? s.b : null;
    if (bloodSide !== null) {
      const summary = (await bloodSide.direct("registry.inventory", {})) as {
        features: string[];
        operations: Array<{ id: string }>;
      };
      expect(summary.features).not.toContain("scim");
      expect(summary.operations.some((op) => op.id.includes("SCIM"))).toBe(false);
      const fixtureTables = (await bloodSide.direct("fixture.tables", {})) as string[];
      expect(fixtureTables.some((table) => table.toLowerCase().includes("scim"))).toBe(false);
    }
  });

  for (const [label, profile, table, mappedColumn, expectedId] of [
    ["mapped", scimMappedProfile, "app_scim_user", "scim_connection_id", "uuid"],
    ["serial", scimSerialProfile, "scimUser", "connectionId", "serial"],
    ["configured", scimConfiguredProfile, "scimUser", "connectionId", "configured"],
  ] as const) {
    await runPair(profile, async (s) => {
      const columns = await s.db.query(
        "SELECT column_name FROM information_schema.columns WHERE table_schema = $1 AND table_name = $2",
        [s.profile.schema, table],
      );
      expect(columns.rows.map((row) => String(row.column_name)), label).toContain(mappedColumn);
      const suffix = randomBytes(4).toString("hex");
      const connection = await createManagedConnection(s.a, `workspace-${label}-${suffix}`, `${label}-${suffix}`);
      const created = await scimRequest(s.b, "/scim/v2/Users", connection.token, {
        method: "POST",
        body: { schemas: [SCIM_USER_SCHEMA], userName: `${label}-${suffix}@example.com` },
      });
      expect(created.status, await created.clone().text()).toBe(201);
      const prefix = s.profile.schema === "public" ? "" : `"${s.profile.schema}".`;
      const columnName = label === "mapped" ? "id" : "id";
      const row = await s.db.query(
        `SELECT "${columnName}" AS id, "${mappedColumn}" AS mapped FROM ${prefix}"${table}" WHERE "${mappedColumn}" = $1`,
        [label === "mapped" ? connection.connection.connectionId : connection.connection.connectionId],
      );
      expect(row.rows, `${label} row`).toHaveLength(1);
      const idValue = row.rows[0].id;
      if (expectedId === "uuid") {
        expect(String(idValue)).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i);
      } else if (expectedId === "serial") {
        expect(Number.isInteger(idValue)).toBe(true);
      } else {
        expect(String(idValue)).toMatch(/^scim_/);
      }
      const schemaTool = await ensureSchemaTool();
      const dir = await mkdtemp("/tmp/opencode/scim-schema-");
      const configPath = join(dir, "config.toml");
      await writeFile(configPath, renderBloodHostConfig(s.profile), "utf8");
      const env: NodeJS.ProcessEnv = {
        ...process.env,
        BETTER_AUTH_URL: s.profile.origin,
        BETTER_AUTH_SECRET: s.profile.keys.secret,
        DATABASE_URL: s.db.options.connectionString ?? "",
      };
      delete env.BETTER_AUTH_SECRETS;
      try {
        for (const command of ["check", "preview", "apply", "check"]) {
          const result = spawnSync(schemaTool, [command, configPath], {
            cwd: join(process.cwd(), ".."),
            env,
            encoding: "utf8",
            timeout: 30_000,
          });
          expect(result.status, `${label} ${command}: ${result.stderr}`).toBe(0);
          if (command === "preview") {
            expect(result.stdout.trim(), `${label} preview`).toBe("");
          }
        }
      } finally {
        await rm(dir, { recursive: true, force: true });
      }
    });
  }

  expect(() => parseScimConfig({})).not.toThrow();
  expect(() =>
    parseScimConfig({
      connections: [
        {
          id: "workforce",
          credentials: [{ id: "token", token: "workforce-token" }],
        },
      ],
      managedConnections: {
        credentialHashSecret: "scim-managed-test-secret-at-least-32-characters",
      },
      identity: { resolveMode: "link_by_email", linkProfile: "preserve" },
      organizationProjection: { enabled: true, membershipSource: "groups", defaultRole: "member" },
    }),
  ).not.toThrow();
  expect(() => parseScimConfig({ connections: [{ id: " padded ", credentials: [] }] })).toThrow();
  expect(() => parseScimConfig({ unknownOption: true })).toThrow();
  expect(() => parseScimConfig({ compatibility: { microsoftEntra: { acceptLegacyGroupSchema: "yes" } } })).toThrow();

  await runPair(scimProfile, async (s) => {
    const schemaTool = await ensureSchemaTool();
    const validProfile = withOrigin(scimProfile, s.profile.origin);
    const toml = renderBloodHostConfig(validProfile);
    const marker = "scim-marker-0123456789";
    const runCheck = async (text: string) => {
      const dir = await mkdtemp("/tmp/opencode/scim-invalid-");
      const configPath = join(dir, "config.toml");
      await writeFile(configPath, text, "utf8");
      const env: NodeJS.ProcessEnv = {
        ...process.env,
        BETTER_AUTH_URL: s.profile.origin,
        BETTER_AUTH_SECRET: s.profile.keys.secret,
        DATABASE_URL: s.db.options.connectionString ?? "",
      };
      delete env.BETTER_AUTH_SECRETS;
      try {
        const result = spawnSync(schemaTool, ["check", configPath], {
          cwd: join(process.cwd(), ".."),
          env,
          encoding: "utf8",
          timeout: 30_000,
        });
        return { status: result.status, output: `${result.stdout ?? ""}\n${result.stderr ?? ""}` };
      } finally {
        await rm(dir, { recursive: true, force: true });
      }
    };
    const replaceLine = (text: string, prefix: string, replacement: string) =>
      text
        .split("\n")
        .map((line) => (line.startsWith(prefix) ? replacement : line))
        .join("\n");
    const insertBefore = (text: string, prefix: string, line: string) =>
      text
        .split("\n")
        .map((existing) => (existing.startsWith(prefix) ? `${line}\n${existing}` : existing))
        .join("\n");
    const invalid = [
      {
        label: "feature mismatch",
        toml: replaceLine(toml, "scim = ", "scim = false"),
      },
      {
        label: "short managed secret",
        toml: replaceLine(
          toml,
          "managed_credential_hash_secret = ",
          `managed_credential_hash_secret = "${marker}"`,
        ),
      },
      {
        label: "invalid max active credentials",
        toml: insertBefore(
          toml,
          "managed_credential_hash_secret = ",
          "managed_max_active_credentials = 0",
        ),
      },
      {
        label: "invalid identity mode",
        toml: insertBefore(
          toml,
          "organization_projection_enabled = ",
          'identity_resolve_mode = "bogus"',
        ),
      },
      {
        label: "invalid default role",
        toml: replaceLine(
          toml,
          "organization_default_role = ",
          'organization_default_role = "bad,role"',
        ),
      },
    ];
    for (const entry of invalid) {
      const result = await runCheck(entry.toml);
      expect(result.status, entry.label).not.toBe(0);
      expect(result.output, entry.label).not.toContain(marker);
    }
    const bloodSide =
      s.pairing.a === "blood" ? s.a : s.pairing.b === "blood" ? s.b : null;
    if (bloodSide !== null) {
      const summary = (await bloodSide.direct("registry.inventory", {})) as {
        features: string[];
        operations: Array<{ id: string; visibility?: string; policy?: string; hide_metadata?: boolean }>;
      };
      expect(summary.features).toContain("scim");
      for (const op of [
        "getSCIMServiceProviderConfig",
        "getSCIMSchemas",
        "getSCIMSchema",
        "getSCIMResourceTypes",
        "getSCIMResourceType",
        "createSCIMUser",
        "getSCIMUser",
        "listSCIMUsers",
        "replaceSCIMUser",
        "patchSCIMUser",
        "deleteSCIMUser",
        "createSCIMGroup",
        "getSCIMGroup",
        "listSCIMGroups",
        "replaceSCIMGroup",
        "patchSCIMGroup",
        "deleteSCIMGroup",
        "createSCIMManagedConnection",
        "listSCIMManagedConnections",
        "getSCIMManagedConnection",
        "rotateSCIMManagedCredential",
        "revokeSCIMManagedCredential",
        "decommissionSCIMManagedConnection",
        "listSCIMManagedConnectionEvents",
        "decommissionSCIMConnection",
        "reconcileSCIMProjection",
      ]) {
        expect(summary.operations.some((entry) => entry.id === op), op).toBe(true);
      }
    }
    const facadeRoute = await s.a.request("/scim.facade.getSCIMSchemas", {
      method: "GET",
      credentials: "omit",
    });
    expect(facadeRoute.status).toBe(404);
  });
});


it("resolves SSO sign-in through active SCIM links", async () => {
  await runPair(scimSsoProfile, async (s) => {
    const origin = s.profile.origin;
    const suffix = randomBytes(4).toString("hex");
    const domain = `sso-${suffix}.example.test`;
    const providerId = "workforce";
    const externalId = `sso-subject-${suffix}`;
    const email = `ada-${suffix}@${domain}`;
    const clientId = `sso-client-${suffix}`;
    const clientSecret = `sso-secret-${randomBytes(8).toString("hex")}`;
    scimIdpPeer.reset();
    scimIdpPeer.configure({
      clientId,
      clientSecret,
      claims: {
        sub: externalId,
        email,
        email_verified: true,
        name: "SSO Ada",
      },
    });
    const owner = await scimSignUp(s.a, origin, "sso-owner");
    const register = await postJsonScim(
      s.b,
      origin,
      "/sso/register",
      {
        providerId,
        issuer: scimIdpPeer.issuer(),
        domain,
        oidcConfig: {
          clientId,
          clientSecret,
          discoveryEndpoint: scimIdpPeer.discoveryUrl(),
          pkce: true,
          scopes: ["openid", "email", "profile"],
        },
      },
      { cookie: owner.cookie },
    );
    expect(register.status, await register.clone().text()).toBe(200);
    const registered = (await register.json()) as {
      domainVerificationToken: string;
    };
    const dnsName = `_better-auth-token-${providerId}.${domain}`;
    scimDnsPeer.setTxt(dnsName, [[registered.domainVerificationToken]]);
    const requestVerification = await postJsonScim(
      s.a,
      origin,
      "/sso/request-domain-verification",
      { providerId },
      { cookie: owner.cookie },
    );
    expect(requestVerification.status, await requestVerification.clone().text()).toBe(201);
    const verify = await postJsonScim(
      s.b,
      origin,
      "/sso/verify-domain",
      { providerId },
      { cookie: owner.cookie },
    );
    expect(verify.status, await verify.clone().text()).toBe(204);

    const token = "workforce-scim-token";
    const created = await scimRequest(s.a, "/scim/v2/Users", token, {
      method: "POST",
      body: {
        schemas: [SCIM_USER_SCHEMA],
        userName: email,
        displayName: "SSO Ada",
        externalId,
        emails: [{ value: email, type: "work", primary: true }],
      },
    });
    expect(created.status, await created.clone().text()).toBe(201);
    const createdBody = (await created.json()) as { id: string };
    const scimRow = await s.db.query('SELECT "userId" FROM "scimUser" WHERE "id" = $1', [createdBody.id]);
    const userId = String(scimRow.rows[0].userId);

    const signIn = await postJsonScim(s.a, origin, "/sign-in/sso", {
      email,
      callbackURL: "/dashboard",
    });
    expect(signIn.status, await signIn.clone().text()).toBe(200);
    const signInBody = (await signIn.json()) as { url: string; redirect: boolean };
    expect(signInBody.redirect).toBe(true);
    const stateCookie = cookiesFromResponse(signIn);
    const peerRedirect = await fetchIdpRedirect(signInBody.url);
    expect(peerRedirect.status).toBe(302);
    const callbackUrl = new URL(peerRedirect.location);
    const callbackPath = `${callbackUrl.pathname.replace(/^\/api\/auth/, "")}${callbackUrl.search}`;
    const callback = await s.b.request(callbackPath, {
      method: "GET",
      credentials: "omit",
      redirect: "manual",
      headers: { cookie: stateCookie, origin },
    });
    expect(callback.status, await callback.clone().text()).toBe(302);
    expect(callback.headers.get("location")).toBe("/dashboard");
    const sessionCookie = cookiesFromResponse(callback);
    expect(sessionCookie.length).toBeGreaterThan(0);
    const session = await s.a.request("/get-session", {
      method: "GET",
      credentials: "omit",
      headers: { cookie: sessionCookie },
    });
    expect(session.status).toBe(200);
    expect(await session.json()).toMatchObject({
      user: { id: userId, email },
    });

    // Inactive directory users are rejected by the SCIM active-link resolver.
    const deactivate = await scimRequest(s.a, `/scim/v2/Users/${encodeURIComponent(createdBody.id)}`, token, {
      method: "PATCH",
      body: {
        schemas: [SCIM_PATCH_SCHEMA],
        Operations: [{ op: "Replace", path: "active", value: false }],
      },
    });
    expect(deactivate.status, await deactivate.clone().text()).toBe(200);
    const rejectedSignIn = await postJsonScim(s.b, origin, "/sign-in/sso", {
      email,
      callbackURL: "/dashboard",
    });
    expect(rejectedSignIn.status, await rejectedSignIn.clone().text()).toBe(200);
    const rejectedBody = (await rejectedSignIn.json()) as { url: string };
    const rejectedCookie = cookiesFromResponse(rejectedSignIn);
    const rejectedRedirect = await fetchIdpRedirect(rejectedBody.url);
    expect(rejectedRedirect.status).toBe(302);
    const rejectedCallbackUrl = new URL(rejectedRedirect.location);
    const rejectedCallbackPath = `${rejectedCallbackUrl.pathname.replace(/^\/api\/auth/, "")}${rejectedCallbackUrl.search}`;
    const rejectedCallback = await s.a.request(rejectedCallbackPath, {
      method: "GET",
      credentials: "omit",
      redirect: "manual",
      headers: { cookie: rejectedCookie, origin },
    });
    expect(rejectedCallback.status, await rejectedCallback.clone().text()).toBe(302);
    expect(rejectedCallback.headers.get("location")).toContain("SCIM_USER_NOT_ACTIVE");
  });
});
