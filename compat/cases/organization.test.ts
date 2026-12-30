import { spawn, spawnSync } from "node:child_process";
import { createHmac, randomBytes } from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { Pool } from "pg";
import { afterAll, beforeAll, expect, it } from "bun:test";
import { renderBloodHostConfig } from "../harness/blood.js";
import { closeDatabaseFixture, withDatabase } from "../harness/database.js";
import {
  generateDeliveryCertificates,
  startDeliverySink,
  type DeliveryCertificates,
  type DeliverySink,
} from "../harness/delivery-sink.js";
import {
  canFastSeedProfile,
  seedAuthenticatedUser,
} from "../harness/fast-seed.js";
import { runPair, scenario, type Pair, type Side } from "../harness/pair.js";
import { record, type Trace } from "../harness/trace.js";
import { migrateReference } from "../harness/peer.js";
import { ensureBloodHosts, ensureSchemaTool } from "../harness/probes.js";
import { referenceProfile } from "../harness/profile.js";
import {
  ORGANIZATION_AFTER_ACCEPT_HOOK,
  ORGANIZATION_AFTER_ACCEPT_HOOK_1,
  ORGANIZATION_AFTER_ACCEPT_HOOK_2,
  ORGANIZATION_BEFORE_ACCEPT_HOOK,
  ORGANIZATION_BEFORE_ACCEPT_HOOK_1,
  ORGANIZATION_BEFORE_ACCEPT_HOOK_2,
  ORGANIZATION_EFFECT,
  ORGANIZATION_ENV,
  ORGANIZATION_TEMPLATE,
  ORGANIZATION_VETO_INVITEE_EMAIL,
  organizationConfiguredProfile,
  organizationCustomRolesProfile,
  organizationDisabledProfile,
  organizationLimitsProfile,
  organizationMappedProfile,
  organizationMultiHookProfile,
  organizationMultiHookVetoProfile,
  organizationMutationHooksNoTeamsProfile,
  organizationMutationHooksProfile,
  organizationNoCreateProfile,
  organizationOptionsProfile,
  organizationProfile,
  organizationSerialProfile,
  organizationTwoFactorProfile,
  organizationUuidProfile,
  organizationVetoProfile,
} from "../profiles/organization.js";
import {
  TWO_FACTOR_ENV,
} from "../profiles/two_factor.js";

let certs: DeliveryCertificates | null = null;
let sink: DeliverySink | null = null;
let emailToken = "";

beforeAll(async () => {
  certs = await generateDeliveryCertificates();
  emailToken = randomBytes(24).toString("hex");
  sink = await startDeliverySink({
    certPem: certs.serverCertPem,
    keyPem: certs.serverKeyPem,
    tokens: { email: emailToken },
  });
  for (const env of [ORGANIZATION_ENV, TWO_FACTOR_ENV]) {
    process.env[env.emailUrl] = `${sink.url}/email`;
    process.env[env.emailToken] = emailToken;
    process.env[env.trustRoots] = certs.caPath;
  }
});

afterAll(async () => {
  const errors: unknown[] = [];
  for (const env of [ORGANIZATION_ENV, TWO_FACTOR_ENV]) {
    for (const key of Object.values(env)) delete process.env[key];
  }
  for (const close of [
    () => sink?.close(),
    () => certs?.close(),
    () => closeDatabaseFixture(),
  ]) {
    try {
      await close();
    } catch (error) {
      errors.push(error);
    }
  }
  if (errors.length > 0) throw errors[0];
});

function setCookieValues(response: Response): Map<string, string> {
  const map = new Map<string, string>();
  for (const entry of response.headers.getSetCookie()) {
    const first = entry.split(";")[0] ?? "";
    const eq = first.indexOf("=");
    if (eq <= 0) continue;
    const name = first.slice(0, eq);
    const value = first.slice(eq + 1);
    if (value.length === 0) map.delete(name);
    else map.set(name, value);
  }
  return map;
}

function cookieHeaderFromValues(values: Map<string, string>): string {
  return [...values.entries()].map(([name, value]) => `${name}=${value}`).join("; ");
}

function withoutCookieName(cookie: string, name: string): string {
  return cookie
    .split(";")
    .map((part) => part.trim())
    .filter((part) => part.length > 0 && !part.startsWith(`${name}=`))
    .join("; ");
}

function mergeCookies(base: string, response: Response): string {
  const values = new Map<string, string>();
  for (const part of base.split(";")) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const eq = trimmed.indexOf("=");
    if (eq > 0) values.set(trimmed.slice(0, eq), trimmed.slice(eq + 1));
  }
  for (const [name, value] of setCookieValues(response)) {
    values.set(name, value);
  }
  return cookieHeaderFromValues(values);
}

async function postJson(
  side: Side,
  origin: string,
  path: string,
  body: object,
  cookie?: string,
): Promise<Response> {
  const headers: Record<string, string> = {
    "content-type": "application/json",
    origin,
  };
  if (cookie) headers.cookie = cookie;
  return await side.request(path, {
    method: "POST",
    credentials: "omit",
    headers,
    body: JSON.stringify(body),
  });
}

async function getJson(
  side: Side,
  origin: string,
  path: string,
  cookie?: string,
): Promise<Response> {
  const headers: Record<string, string> = { origin };
  if (cookie) headers.cookie = cookie;
  return await side.request(path, {
    method: "GET",
    credentials: "omit",
    headers,
  });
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

async function clearTables(s: Pair, schema = "public"): Promise<void> {
  const tables = await s.db.query(
    "SELECT table_name FROM information_schema.tables WHERE table_schema = $1 AND table_type = 'BASE TABLE' ORDER BY table_name",
    [schema],
  );
  const names = (tables.rows as Array<{ table_name: string }>).map(
    (row) => `"${schema}"."${row.table_name.replaceAll('"', '""')}"`,
  );
  if (names.length > 0) {
    await s.db.query(`TRUNCATE ${names.join(", ")} CASCADE`);
  }
}

async function signUpVerifiedUser(
  s: Pair,
  side: Side,
  label: string,
  emailOverride?: string,
  options: { schema?: string; userTable?: string; emailColumn?: string; verifiedColumn?: string } = {},
): Promise<{ email: string; password: string; cookie: string; userId: string }> {
  if (canFastSeedProfile(s.profile)) {
    const seeded = await seedAuthenticatedUser(s, {
      label,
      email: emailOverride,
      emailVerified: true,
      ...options,
    });
    return {
      email: seeded.email,
      password: seeded.password,
      cookie: seeded.cookie,
      userId: seeded.userId,
    };
  }
  const email = emailOverride ?? `${label}-${randomBytes(6).toString("hex")}@example.test`;
  const password = `Synthetic-Pass-${randomBytes(8).toString("hex")}`;
  const signup = await postJson(side, s.profile.origin, "/sign-up/email", {
    name: `${label} User`,
    email,
    password,
  });
  expect(signup.status).toBe(200);
  const schema = options.schema ?? "public";
  const userTable = options.userTable ?? "user";
  const emailColumn = options.emailColumn ?? "email";
  const verifiedColumn = options.verifiedColumn ?? "emailVerified";
  await s.db.query(
    `UPDATE "${schema}"."${userTable}" SET "${verifiedColumn}" = true WHERE "${emailColumn}" = $1`,
    [email],
  );
  const signin = await postJson(side, s.profile.origin, "/sign-in/email", {
    email,
    password,
  });
  expect(signin.status).toBe(200);
  const cookie = cookieHeaderFromValues(setCookieValues(signin));
  const userRows = await rowsFor(
    s,
    userTable,
    `"${emailColumn}" = '${email.replaceAll("'", "''")}'`,
    schema,
  );
  const userId = String(userRows[0]!.id);
  return { email, password, cookie, userId };
}

function receiptsFor(recipient: string, template = ORGANIZATION_TEMPLATE) {
  return (sink?.receipts ?? []).filter(
    (receipt) =>
      receipt.recipient === recipient && receipt.template === template,
  );
}

function sideEmitsEffects(s: Pair, side: Side): boolean {
  const kind = side === s.a ? s.pairing.a : s.pairing.b;
  return !(kind === "blood" && s.pairing.bloodMode === "standalone");
}

async function installMembershipInsertFault(s: Pair, schema = "public", table = "member"): Promise<() => Promise<void>> {
  const suffix = randomBytes(6).toString("hex");
  const fn = `org_fail_${suffix}`;
  const trg = `org_fail_trg_${suffix}`;
  await s.db.query(
    `CREATE OR REPLACE FUNCTION "${schema}"."${fn}"() RETURNS trigger LANGUAGE plpgsql AS $$
     BEGIN
       RAISE EXCEPTION 'injected membership failure';
     END
     $$`,
  );
  await s.db.query(
    `CREATE TRIGGER "${trg}" BEFORE INSERT ON "${schema}"."${table}"
     FOR EACH ROW EXECUTE FUNCTION "${schema}"."${fn}"()`,
  );
  return async () => {
    await s.db.query(`DROP TRIGGER IF EXISTS "${trg}" ON "${schema}"."${table}"`);
    await s.db.query(`DROP FUNCTION IF EXISTS "${schema}"."${fn}"()`);
  };
}

scenario("organization", async (s) => {
  await clearTables(s);
  const origin = s.profile.origin;
  const owner = await signUpVerifiedUser(s, s.a, "owner");
  const invitee = await signUpVerifiedUser(s, s.a, "invitee");

  const created = await postJson(
    s.a,
    origin,
    "/organization/create",
    { name: "Acme", slug: "acme", metadata: { plan: "pro" } },
    owner.cookie,
  );
  expect(created.status).toBe(200);
  const organization = (await created.json()) as {
    id: string;
    name: string;
    slug: string;
    metadata?: { plan?: string };
    members?: Array<{ role?: string }>;
  };
  expect(organization.name).toBe("Acme");
  expect(organization.metadata).toEqual({ plan: "pro" });
  expect(organization.members?.[0]?.role).toBe("owner");
  const organizationId = organization.id;

  const invite = await postJson(
    s.a,
    origin,
    "/organization/invite-member",
    { organizationId, email: invitee.email, role: "member" },
    owner.cookie,
  );
  expect(invite.status).toBe(200);
  const invitation = (await invite.json()) as { id: string; email: string; role: string; status: string };
  expect(invitation.email).toBe(invitee.email);
  expect(invitation.role).toBe("member");
  expect(invitation.status).toBe("pending");
  const invitationId = invitation.id;
  const receipts = receiptsFor(invitee.email);
  expect(receipts.length).toBeGreaterThanOrEqual(1);
  const invitationReceipt = receipts[receipts.length - 1]!;
  const expectedInvitationLink = `${origin}/organization/invitation/${invitationId}`;
  expect(invitationReceipt.body).toContain(invitationId);
  expect(invitationReceipt.body).toContain(expectedInvitationLink);
  expect(invitationReceipt.link).toBe(expectedInvitationLink);
  expect(invitationReceipt.link).not.toContain("example.test/invitation");

  const [responseA, responseB] = await Promise.all([
    postJson(s.a, origin, "/organization/accept-invitation", { invitationId }, invitee.cookie),
    postJson(s.b, origin, "/organization/accept-invitation", { invitationId }, invitee.cookie),
  ]);
  const attempts = [responseA, responseB].map((response) => ({
    ok: response.ok,
    status: response.status,
  }));
  expect(attempts.filter((attempt) => attempt.ok)).toHaveLength(1);
  const loser = responseA.ok ? responseB : responseA;
  expect(loser.status).toBe(400);
  expect(((await loser.json()) as { code?: string }).code).toBe("INVITATION_NOT_FOUND");
  const inviteeMembershipRows = await rowsFor(
    s,
    "member",
    `"organizationId" = '${organizationId}' AND "userId" = '${invitee.userId}'`,
  );
  expect(inviteeMembershipRows).toHaveLength(1);

  // Failure injection: failed membership insert leaves invitation pending.
  const retryUser = await signUpVerifiedUser(s, s.a, "retry");
  const retryInvite = await postJson(
    s.a,
    origin,
    "/organization/invite-member",
    { organizationId, email: retryUser.email, role: "member" },
    owner.cookie,
  );
  expect(retryInvite.status).toBe(200);
  const retryInvitationId = ((await retryInvite.json()) as { id: string }).id;
  const removeFault = await installMembershipInsertFault(s);
  try {
    const failed = await postJson(
      s.a,
      origin,
      "/organization/accept-invitation",
      { invitationId: retryInvitationId },
      retryUser.cookie,
    );
    expect(failed.ok).toBe(false);
    const pendingRows = await rowsFor(
      s,
      "invitation",
      `"id" = '${retryInvitationId}'`,
    );
    expect(pendingRows).toHaveLength(1);
    expect(pendingRows[0]!.status).toBe("pending");
    const beforeRetry = await rowsFor(
      s,
      "member",
      `"organizationId" = '${organizationId}' AND "userId" = '${retryUser.userId}'`,
    );
    expect(beforeRetry).toHaveLength(0);
  } finally {
    await removeFault();
  }
  const retry = await postJson(
    s.a,
    origin,
    "/organization/accept-invitation",
    { invitationId: retryInvitationId },
    retryUser.cookie,
  );
  expect(retry.ok).toBe(true);
  const retryRows = await rowsFor(
    s,
    "member",
    `"organizationId" = '${organizationId}' AND "userId" = '${retryUser.userId}'`,
  );
  expect(retryRows).toHaveLength(1);

  expect((await s.a.post("/organization/add-member", {})).status).toBe(404);
});

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

function base32Decode(text: string): Buffer {
  const clean = text.toUpperCase().replace(/=+$/g, "");
  let buffer = 0;
  let bits = 0;
  const out: number[] = [];
  for (const char of clean) {
    const value = BASE32_ALPHABET.indexOf(char);
    if (value < 0) throw new Error(`invalid base32 character: ${char}`);
    buffer = (buffer << 5) | value;
    bits += 5;
    while (bits >= 8) {
      bits -= 8;
      out.push((buffer >> bits) & 0xff);
    }
  }
  return Buffer.from(out);
}

function hotp(key: Buffer, counter: number, digits: number): string {
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(counter));
  const digest = createHmac("sha1", key).update(msg).digest();
  const offset = digest[digest.length - 1]! & 0x0f;
  const binary =
    ((digest[offset]! & 0x7f) << 24) |
    ((digest[offset + 1]! & 0xff) << 16) |
    ((digest[offset + 2]! & 0xff) << 8) |
    (digest[offset + 3]! & 0xff);
  return String(binary % 10 ** digits).padStart(digits, "0");
}

function totpFromUri(uri: string, timeMs = Date.now()): string {
  const parsed = new URL(uri);
  const secret = parsed.searchParams.get("secret");
  if (!secret) throw new Error("totp URI missing secret");
  const digits = Number(parsed.searchParams.get("digits") ?? "6");
  const period = Number(parsed.searchParams.get("period") ?? "30");
  const key = base32Decode(secret);
  const counter = Math.floor(timeMs / 1000 / period);
  return hotp(key, counter, digits);
}

async function waitForHookTrace(
  s: Pair,
  predicate: (trace: Trace) => boolean,
  timeoutMs = 4000,
): Promise<Trace> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const trace = await record(s);
    if (predicate(trace)) return trace;
    if (Date.now() > deadline) {
      expect(predicate(trace)).toBe(true);
      return trace;
    }
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
}

function envelopeValue(result: unknown): unknown {
  if (typeof result === "object" && result !== null && "ok" in result) {
    const record = result as { ok: boolean; value?: unknown; status?: number; code?: string; message?: string };
    expect(record.ok, JSON.stringify(result)).toBe(true);
    return record.value;
  }
  return result;
}

async function signUpUnverifiedUser(
  s: Pair,
  side: Side,
  label: string,
  emailOverride?: string,
): Promise<{ email: string; password: string; cookie: string; userId: string }> {
  if (canFastSeedProfile(s.profile)) {
    const seeded = await seedAuthenticatedUser(s, {
      label,
      email: emailOverride,
      emailVerified: false,
    });
    return {
      email: seeded.email,
      password: seeded.password,
      cookie: seeded.cookie,
      userId: seeded.userId,
    };
  }
  const email = emailOverride ?? `${label}-${randomBytes(6).toString("hex")}@example.test`;
  const password = `Synthetic-Pass-${randomBytes(8).toString("hex")}`;
  const signup = await postJson(side, s.profile.origin, "/sign-up/email", {
    name: `${label} User`,
    email,
    password,
  });
  expect(signup.status).toBe(200);
  const signin = await postJson(side, s.profile.origin, "/sign-in/email", {
    email,
    password,
  });
  expect(signin.status).toBe(200);
  const cookie = cookieHeaderFromValues(setCookieValues(signin));
  const userRows = await rowsFor(
    s,
    "user",
    `"email" = '${email.replaceAll("'", "''")}'`,
  );
  return { email, password, cookie, userId: String(userRows[0]!.id) };
}

scenario("organization access and permissions", async (s) => {
  await clearTables(s);
  const origin = s.profile.origin;
  const owner = await signUpVerifiedUser(s, s.a, "access-owner");
  const admin = await signUpVerifiedUser(s, s.a, "access-admin");
  const member = await signUpVerifiedUser(s, s.a, "access-member");

  const created = await postJson(
    s.a,
    origin,
    "/organization/create",
    { name: "Access Org", slug: "access-org" },
    owner.cookie,
  );
  expect(created.status).toBe(200);
  const createdBody = (await created.json()) as { id: string; createdAt?: string };
  const organizationId = createdBody.id;
  expect(createdBody.createdAt).toBeTruthy();
  const ownerReadCookie = withoutCookieName(owner.cookie, "better-auth.session_data");

  const addedAdmin = await s.a.direct("organization.facade.addMember", {
    body: { organizationId, userId: admin.userId, role: "admin" },
  });
  const adminValue = envelopeValue(addedAdmin) as { role?: string; id?: string };
  expect(adminValue.role).toBe("admin");
  const addedMember = await s.a.direct("organization.direct.addMember", {
    body: { organizationId, userId: member.userId, role: ["member"] },
  });
  expect((envelopeValue(addedMember) as { role?: string }).role).toBe("member");
  const missingUser = (await s.a.direct("organization.facade.addMember", {
    body: { organizationId, userId: "missing-user", role: "member" },
  })) as { ok: boolean; status: number; code?: string };
  expect(missingUser).toMatchObject({ ok: false, status: 400, code: "USER_NOT_FOUND" });
  const noOrg = (await s.a.direct("organization.facade.addMember", {
    body: { userId: member.userId, role: "member" },
  })) as { ok: boolean; status: number; code?: string };
  expect(noOrg).toMatchObject({ ok: false, status: 400, code: "NO_ACTIVE_ORGANIZATION" });

  // hasPermission checks: AND across resources, empty/unknown denials, alias.
  const permission = await postJson(
    s.a,
    origin,
    "/organization/has-permission",
    { organizationId, permissions: { member: ["update"], invitation: ["create"] } },
    owner.cookie,
  );
  expect(permission.status).toBe(200);
  expect(await permission.json()).toEqual({ error: null, success: true });
  const alias = await postJson(
    s.a,
    origin,
    "/organization/has-permission",
    { organizationId, permission: { organization: ["update"] } },
    owner.cookie,
  );
  // Pinned handler evaluates ctx.body.permissions only; deprecated alias is false.
  expect(await alias.json()).toEqual({ error: null, success: false });
  const empty = await postJson(
    s.a,
    origin,
    "/organization/has-permission",
    { organizationId, permissions: {} },
    owner.cookie,
  );
  expect(await empty.json()).toEqual({ error: null, success: false });
  const unknown = await postJson(
    s.a,
    origin,
    "/organization/has-permission",
    { organizationId, permissions: { billing: ["read"] } },
    owner.cookie,
  );
  expect(await unknown.json()).toEqual({ error: null, success: false });
  const both = await postJson(
    s.a,
    origin,
    "/organization/has-permission",
    { organizationId, permissions: { member: ["update"] }, permission: { member: ["update"] } },
    owner.cookie,
  );
  expect(both.status).toBe(400);
  const invalidPermissionBodies: Record<string, unknown>[] = [
    { organizationId, permission: "bad" },
    { organizationId, permission: { organization: "update" } },
    { organizationId, permissions: "bad" },
    { organizationId, permissions: { organization: "update" } },
    { organizationId, permissions: { organization: [1] } },
    { organizationId, permissions: null },
  ];
  for (const body of invalidPermissionBodies) {
    const invalid = await postJson(
      s.a,
      origin,
      "/organization/has-permission",
      body,
      owner.cookie,
    );
    expect(invalid.status, JSON.stringify(body)).toBe(400);
  }

  // Access connector/unknown/empty semantics directly on both hosts.
  const accessStatements = [
    { resource: "project", actions: ["create", "update", "delete", "delete-many"] },
    { resource: "ui", actions: ["view", "edit", "comment", "hide"] },
  ];
  const accessRole = [
    { resource: "project", actions: ["create", "update", "delete"] },
    { resource: "ui", actions: ["view", "edit", "comment"] },
  ];
  const accessCases: Array<[string, object, { success: boolean; error?: string }]> = [
    ["allowed", { request: { project: ["create"] } }, { success: true }],
    ["denied", { request: { project: ["delete-many"] } }, { success: false, error: 'unauthorized to access resource "project"' }],
    ["or", { request: { project: ["create", "delete-many"], ui: ["view", "edit"] }, connector: "OR" }, { success: true }],
    ["resource-or", { request: { project: { connector: "OR", actions: ["create", "delete-many"] }, ui: ["view", "edit"] } }, { success: true }],
    ["empty", { request: { project: [] } }, { success: false, error: 'unauthorized to access resource "project"' }],
    ["empty-object", { request: { project: { actions: [], connector: "OR" } } }, { success: false, error: 'unauthorized to access resource "project"' }],
    ["unknown-and", { request: { audit: ["read"] } }, { success: false, error: "You are not allowed to access resource: audit" }],
    ["unknown-or", { request: { audit: ["read"], project: ["create"] }, connector: "OR" }, { success: true }],
    ["or-none", { request: { audit: ["read"], project: ["delete-many"] }, connector: "OR" }, { success: false, error: "Not authorized" }],
    ["bad-connector", { request: { project: { actions: ["create", "delete-many"], connector: "XOR" } } }, { success: false, error: 'unauthorized to access resource "project"' }],
  ];
  for (const [label, extra, expected] of accessCases) {
    const input = { statements: accessStatements, role: accessRole, ...extra };
    const value = await s.a.direct("access.authorize", input);
    expect(value, label).toEqual(expected);
    const other = await s.b.direct("access.authorize", input);
    expect(other, label).toEqual(expected);
  }

  // Organization switching and member/role management.
  const activeAdmin = await postJson(
    s.a,
    origin,
    "/organization/set-active",
    { organizationId },
    admin.cookie,
  );
  expect(activeAdmin.status).toBe(200);
  expect(activeAdmin.headers.getSetCookie().some((entry) => entry.startsWith("better-auth.session_token="))).toBe(true);
  expect(activeAdmin.headers.getSetCookie().some((entry) => entry.startsWith("better-auth.session_data="))).toBe(true);
  const adminCookie = mergeCookies(admin.cookie, activeAdmin);
  const sessionAfterActive = await getJson(s.a, origin, "/get-session", adminCookie);
  expect(sessionAfterActive.status).toBe(200);
  const sessionBody = (await sessionAfterActive.json()) as { session?: { activeOrganizationId?: string } };
  expect(sessionBody.session?.activeOrganizationId).toBe(organizationId);
  const activeMember = await getJson(s.a, origin, "/organization/get-active-member", adminCookie);
  expect(activeMember.status).toBe(200);
  expect(((await activeMember.json()) as { role?: string }).role).toBe("admin");
  const activeRole = await getJson(
    s.a,
    origin,
    `/organization/get-active-member-role?userId=${member.userId}`,
    adminCookie,
  );
  expect(activeRole.status).toBe(200);
  expect(await activeRole.json()).toEqual({ role: "member" });
  const members = await getJson(s.a, origin, "/organization/list-members?limit=2&sortBy=role&sortDirection=asc", ownerReadCookie);
  expect(members.status).toBe(200);
  const memberList = (await members.json()) as { members: Array<{ user?: { email?: string } }>; total: number };
  expect(memberList.total).toBe(3);
  expect(memberList.members).toHaveLength(2);
  const filtered = await getJson(
    s.a,
    origin,
    "/organization/list-members?filterField=role&filterOperator=eq&filterValue=admin",
    ownerReadCookie,
  );
  expect(((await filtered.json()) as { total: number }).total).toBe(1);
  const badSort = await getJson(
    s.a,
    origin,
    "/organization/list-members?sortDirection=sideways",
    ownerReadCookie,
  );
  expect(badSort.status).toBe(400);
  expect(((await badSort.json()) as { code?: string }).code).toBe("VALIDATION_ERROR");
  const badFilterOperator = await getJson(
    s.a,
    origin,
    "/organization/list-members?filterField=role&filterOperator=like&filterValue=admin",
    ownerReadCookie,
  );
  expect(badFilterOperator.status).toBe(400);
  expect(((await badFilterOperator.json()) as { code?: string }).code).toBe("VALIDATION_ERROR");

  const full = await getJson(s.a, origin, `/organization/get-full-organization?organizationId=${organizationId}`, ownerReadCookie);
  expect(full.status).toBe(200);
  const fullBody = (await full.json()) as { members?: unknown[]; invitations?: unknown[] };
  expect(fullBody.members).toHaveLength(3);
  expect(Array.isArray(fullBody.invitations)).toBe(true);
  const single = await getJson(s.a, origin, `/organization/get-organization?organizationSlug=access-org`, ownerReadCookie);
  expect(((await single.json()) as { slug?: string }).slug).toBe("access-org");
  const list = await getJson(s.a, origin, "/organization/list", ownerReadCookie);
  expect((await list.json()) as unknown[]).toHaveLength(1);
  const slugCheck = await postJson(s.a, origin, "/organization/check-slug", { slug: "unused-slug" }, owner.cookie);
  expect(await slugCheck.json()).toEqual({ status: true });
  const taken = await postJson(s.a, origin, "/organization/check-slug", { slug: "access-org" }, owner.cookie);
  expect(taken.status).toBe(400);
  expect(((await taken.json()) as { code?: string }).code).toBe("ORGANIZATION_SLUG_ALREADY_TAKEN");
  const unauthenticatedSlug = await postJson(
    s.a,
    origin,
    "/organization/check-slug",
    { slug: "unused-slug" },
  );
  expect(unauthenticatedSlug.status).toBe(401);
  expect(((await unauthenticatedSlug.json()) as { code?: string }).code).toBe("UNAUTHORIZED");

  const updated = await postJson(
    s.a,
    origin,
    "/organization/update",
    { organizationId, data: { name: "Access Org 2", metadata: { tier: "gold" }, logo: null } },
    owner.cookie,
  );
  expect(updated.status).toBe(200);
  const updatedBody = (await updated.json()) as {
    name?: string;
    metadata?: { tier?: string };
    createdAt?: string;
    unknownField?: unknown;
  };
  expect(updatedBody.name).toBe("Access Org 2");
  expect(updatedBody.metadata).toEqual({ tier: "gold" });
  expect(updatedBody.createdAt).toBe(createdBody.createdAt);
  const ignoredUpdate = await postJson(
    s.a,
    origin,
    "/organization/update",
    {
      organizationId,
      data: {
        name: "Access Org 2",
        createdAt: "2000-01-01T00:00:00.000Z",
        unknownField: "drop",
      },
    },
    owner.cookie,
  );
  expect(ignoredUpdate.status).toBe(200);
  const ignoredBody = (await ignoredUpdate.json()) as {
    name?: string;
    createdAt?: string;
    unknownField?: unknown;
  };
  expect(ignoredBody.name).toBe("Access Org 2");
  expect(ignoredBody.createdAt).toBe(createdBody.createdAt);
  expect(ignoredBody.unknownField).toBeUndefined();
  const emptyUpdate = await postJson(
    s.a,
    origin,
    "/organization/update",
    {
      organizationId,
      data: {
        createdAt: "2000-01-01T00:00:00.000Z",
        unknownField: "drop",
      },
    },
    owner.cookie,
  );
  expect(emptyUpdate.status).toBe(500);

  // Admin cannot remove/update owner or invite owner; owner updates member roles.
  const ownerMember = ((await fullBody.members as Array<{ id: string; role: string }>).find((m) => m.role === "owner"))!;
  const ownerInvite = await postJson(
    s.a,
    origin,
    "/organization/invite-member",
    { organizationId, email: "new-owner@example.test", role: "owner" },
    admin.cookie,
  );
  expect(ownerInvite.status).toBe(403);
  expect(((await ownerInvite.json()) as { code?: string }).code).toBe("YOU_ARE_NOT_ALLOWED_TO_INVITE_USER_WITH_THIS_ROLE");
  const roleUpdate = await postJson(
    s.a,
    origin,
    "/organization/update-member-role",
    { organizationId, memberId: adminValue.id, role: "member" },
    owner.cookie,
  );
  expect(roleUpdate.status).toBe(200);
  expect(((await roleUpdate.json()) as { role?: string }).role).toBe("member");
  const unknownRole = await postJson(
    s.a,
    origin,
    "/organization/update-member-role",
    { organizationId, memberId: adminValue.id, role: "superadmin" },
    owner.cookie,
  );
  expect(unknownRole.status).toBe(400);
  expect(((await unknownRole.json()) as { message?: string }).message).toContain("ROLE_NOT_FOUND");
  const selfDemote = await postJson(
    s.a,
    origin,
    "/organization/update-member-role",
    { organizationId, memberId: ownerMember.id, role: "admin" },
    owner.cookie,
  );
  expect(selfDemote.status).toBe(400);
  expect(((await selfDemote.json()) as { code?: string }).code).toBe(
    "YOU_CANNOT_LEAVE_THE_ORGANIZATION_WITHOUT_AN_OWNER",
  );
  const lastOwnerRemove = await postJson(
    s.a,
    origin,
    "/organization/remove-member",
    { organizationId, memberIdOrEmail: ownerMember.id },
    owner.cookie,
  );
  expect(lastOwnerRemove.status).toBe(400);
  const lastOwnerLeave = await postJson(
    s.a,
    origin,
    "/organization/leave",
    { organizationId },
    owner.cookie,
  );
  expect(lastOwnerLeave.status).toBe(400);

  // Invitation cancellation, list/get, user invitations and wrong recipient.
  const invitee = await signUpVerifiedUser(s, s.a, "access-invitee");
  const outsider = await signUpVerifiedUser(s, s.a, "access-outsider");
  const invite = await postJson(
    s.a,
    origin,
    "/organization/invite-member",
    { organizationId, email: invitee.email, role: "member" },
    owner.cookie,
  );
  expect(invite.status).toBe(200);
  const invitation = (await invite.json()) as { id: string; expiresAt?: string };
  const oldExpiry = new Date(Date.now() + 10 * 60 * 1000).toISOString();
  await s.db.query(
    'UPDATE "public"."invitation" SET "expiresAt" = $2 WHERE "id" = $1',
    [invitation.id, oldExpiry],
  );
  const resent = await postJson(
    s.a,
    origin,
    "/organization/invite-member",
    { organizationId, email: invitee.email, role: "member", resend: true },
    owner.cookie,
  );
  expect(resent.status).toBe(200);
  const resentBody = (await resent.json()) as { id?: string; expiresAt?: string };
  expect(resentBody.id).toBe(invitation.id);
  expect(new Date(resentBody.expiresAt ?? 0).getTime()).toBeGreaterThan(
    new Date(oldExpiry).getTime(),
  );
  const duplicateInvite = await postJson(
    s.a,
    origin,
    "/organization/invite-member",
    { organizationId, email: invitee.email, role: "member" },
    owner.cookie,
  );
  expect(duplicateInvite.status).toBe(400);
  expect(((await duplicateInvite.json()) as { code?: string }).code).toBe(
    "USER_IS_ALREADY_INVITED_TO_THIS_ORGANIZATION",
  );
  const listInvitations = await getJson(s.a, origin, `/organization/list-invitations?organizationId=${organizationId}`, owner.cookie);
  expect((await listInvitations.json()) as unknown[]).toHaveLength(1);
  const userInvitations = await getJson(s.a, origin, "/organization/list-user-invitations", invitee.cookie);
  expect(((await userInvitations.json()) as Array<{ id?: string }>)[0]?.id).toBe(invitation.id);
  const clientEmailQuery = await getJson(
    s.a,
    origin,
    `/organization/list-user-invitations?email=${encodeURIComponent(invitee.email)}`,
    owner.cookie,
  );
  expect(clientEmailQuery.status).toBe(400);
  expect(((await clientEmailQuery.json()) as { message?: string }).message).toBe(
    "User email cannot be passed for client side API calls.",
  );
  const trustedEmailQuery = (await s.a.direct("organization.direct.listUserInvitations", {
    query: { email: invitee.email.toUpperCase() },
  })) as { ok: boolean; value?: Array<{ id?: string }> };
  expect(trustedEmailQuery.ok).toBe(true);
  expect(trustedEmailQuery.value?.some((entry) => entry.id === invitation.id)).toBe(true);
  const unverified = await signUpUnverifiedUser(s, s.a, "access-unverified");
  const unverifiedList = await getJson(s.a, origin, "/organization/list-user-invitations", unverified.cookie);
  expect(unverifiedList.status).toBe(403);
  expect(((await unverifiedList.json()) as { code?: string }).code).toBe(
    "EMAIL_VERIFICATION_REQUIRED_FOR_INVITATION",
  );
  const wrongRecipient = await postJson(
    s.a,
    origin,
    "/organization/accept-invitation",
    { invitationId: invitation.id },
    outsider.cookie,
  );
  expect(wrongRecipient.status).toBe(403);
  expect(((await wrongRecipient.json()) as { code?: string }).code).toBe("YOU_ARE_NOT_THE_RECIPIENT_OF_THE_INVITATION");
  const gotInvitation = await getJson(s.a, origin, `/organization/get-invitation?id=${invitation.id}`, invitee.cookie);
  expect(gotInvitation.status).toBe(200);
  const gotBody = (await gotInvitation.json()) as { organizationName?: string; organizationSlug?: string; inviterEmail?: string };
  expect(gotBody.organizationName).toBe("Access Org 2");
  expect(gotBody.organizationSlug).toBe("access-org");
  expect(gotBody.inviterEmail).toBe(owner.email);
  const cancel = await postJson(
    s.a,
    origin,
    "/organization/cancel-invitation",
    { invitationId: invitation.id },
    owner.cookie,
  );
  expect(cancel.status).toBe(200);
  expect(((await cancel.json()) as { status?: string }).status).toBe("canceled");
  const afterCancel = await postJson(
    s.a,
    origin,
    "/organization/accept-invitation",
    { invitationId: invitation.id },
    invitee.cookie,
  );
  expect(afterCancel.status).toBe(400);
  expect(((await afterCancel.json()) as { code?: string }).code).toBe("INVITATION_NOT_FOUND");

  // Expired invitation cannot be accepted; rejection still marks it rejected.
  const invite2 = await postJson(
    s.a,
    origin,
    "/organization/invite-member",
    { organizationId, email: invitee.email, role: "member" },
    owner.cookie,
  );
  expect(invite2.status).toBe(200);
  const invitation2 = (await invite2.json()) as { id: string };
  await s.db.query(
    'UPDATE "public"."invitation" SET "expiresAt" = now() - interval \'1 minute\' WHERE "id" = $1',
    [invitation2.id],
  );
  const expiredAccept = await postJson(
    s.a,
    origin,
    "/organization/accept-invitation",
    { invitationId: invitation2.id },
    invitee.cookie,
  );
  expect(expiredAccept.status).toBe(400);
  expect(((await expiredAccept.json()) as { code?: string }).code).toBe("INVITATION_NOT_FOUND");
  const expiredReject = await postJson(
    s.a,
    origin,
    "/organization/reject-invitation",
    { invitationId: invitation2.id },
    invitee.cookie,
  );
  expect(expiredReject.status).toBe(200);
  expect(((await expiredReject.json()) as { invitation?: { status?: string } }).invitation?.status).toBe("rejected");

  // Remove and leave constraints.
  const removed = await postJson(
    s.a,
    origin,
    "/organization/remove-member",
    { organizationId, memberIdOrEmail: admin.email },
    owner.cookie,
  );
  expect(removed.status).toBe(200);
  const left = await postJson(
    s.a,
    origin,
    "/organization/leave",
    { organizationId },
    member.cookie,
  );
  expect(left.status).toBe(200);
  const deleted = await postJson(
    s.a,
    origin,
    "/organization/delete",
    { organizationId },
    owner.cookie,
  );
  expect(deleted.status).toBe(200);
  const afterDelete = await getJson(s.a, origin, `/organization/get-full-organization?organizationId=${organizationId}`, ownerReadCookie);
  expect(afterDelete.status).toBe(400);
  expect(((await afterDelete.json()) as { code?: string }).code).toBe("ORGANIZATION_NOT_FOUND");
});

it("organization custom roles and permissions", async () => {
  await runPair(organizationCustomRolesProfile, async (s) => {
    await clearTables(s);
    const origin = s.profile.origin;
    const owner = await signUpVerifiedUser(s, s.a, "roles-owner");
    const admin = await signUpVerifiedUser(s, s.a, "roles-admin");
    const member = await signUpVerifiedUser(s, s.a, "roles-member");
    const created = await postJson(
      s.a,
      origin,
      "/organization/create",
      { name: "Roles Org", slug: "roles-org" },
      owner.cookie,
    );
    expect(created.status).toBe(200);
    const organizationId = ((await created.json()) as { id: string }).id;
    expect(
      (await s.a.direct("organization.facade.addMember", {
        body: { organizationId, userId: admin.userId, role: "admin" },
      })),
    ).toMatchObject({ ok: true });
    expect(
      (await s.a.direct("organization.facade.addMember", {
        body: { organizationId, userId: member.userId, role: "member" },
      })),
    ).toMatchObject({ ok: true });

    const ownerProject = await postJson(
      s.a,
      origin,
      "/organization/has-permission",
      { organizationId, permissions: { project: ["delete"] } },
      owner.cookie,
    );
    expect(await ownerProject.json()).toEqual({ error: null, success: true });
    const adminProject = await postJson(
      s.a,
      origin,
      "/organization/has-permission",
      { organizationId, permissions: { project: ["create"] } },
      admin.cookie,
    );
    expect(await adminProject.json()).toEqual({ error: null, success: true });
    const adminDelete = await postJson(
      s.a,
      origin,
      "/organization/has-permission",
      { organizationId, permissions: { project: ["delete"] } },
      admin.cookie,
    );
    expect(await adminDelete.json()).toEqual({ error: null, success: false });
    const memberRead = await postJson(
      s.a,
      origin,
      "/organization/has-permission",
      { organizationId, permissions: { project: ["read"] } },
      member.cookie,
    );
    expect(await memberRead.json()).toEqual({ error: null, success: true });
    const memberCreate = await postJson(
      s.a,
      origin,
      "/organization/has-permission",
      { organizationId, permissions: { project: ["create"] } },
      member.cookie,
    );
    expect(await memberCreate.json()).toEqual({ error: null, success: false });
    const unknownInvite = await postJson(
      s.a,
      origin,
      "/organization/invite-member",
      { organizationId, email: "unknown-role@example.test", role: "nope" },
      owner.cookie,
    );
    expect(unknownInvite.status).toBe(400);
    expect(((await unknownInvite.json()) as { message?: string }).message).toContain("ROLE_NOT_FOUND");
  });
}, { timeout: 600_000 });

it("organization hook veto and hook effect ordering", async () => {
  await runPair(organizationVetoProfile, async (s) => {
    await clearTables(s);
    const origin = s.profile.origin;
    const owner = await signUpVerifiedUser(s, s.a, "veto-owner");
    const invitee = await signUpVerifiedUser(
      s,
      s.a,
      "veto-invitee",
      ORGANIZATION_VETO_INVITEE_EMAIL,
    );
    const created = await postJson(
      s.a,
      origin,
      "/organization/create",
      { name: "Veto Org", slug: "veto-org" },
      owner.cookie,
    );
    const organizationId = ((await created.json()) as { id: string }).id;
    const invite = await postJson(
      s.a,
      origin,
      "/organization/invite-member",
      { organizationId, email: invitee.email, role: "member" },
      owner.cookie,
    );
    const invitationId = ((await invite.json()) as { id: string }).id;
    const direct = (await s.a.direct("organization.facade.acceptInvitation", {
      cookie: invitee.cookie,
      body: { invitationId },
    })) as { ok: boolean; status: number; code?: string; message?: string };
    expect(direct).toMatchObject({
      ok: false,
      status: 400,
      code: "ORGANIZATION_HOOK_VETOED",
      message: "Organization hook vetoed",
    });
    const pending = await rowsFor(s, "invitation", `"id" = '${invitationId}'`);
    expect(pending[0]!.status).toBe("pending");
    const members = await rowsFor(s, "member", `"organizationId" = '${organizationId}'`);
    expect(members).toHaveLength(1);
    if (sideEmitsEffects(s, s.a)) {
      const http = await postJson(
        s.a,
        origin,
        "/organization/accept-invitation",
        { invitationId },
        invitee.cookie,
      );
      expect(http.status).toBe(400);
      expect(((await http.json()) as { code?: string }).code).toBe("ORGANIZATION_HOOK_VETOED");
      expect(await rowsFor(s, "invitation", `"id" = '${invitationId}'`)).toMatchObject([
        { status: "pending" },
      ]);
      expect(await rowsFor(s, "member", `"organizationId" = '${organizationId}'`)).toHaveLength(1);
    }
  });

  await runPair(organizationProfile, async (s) => {
    await clearTables(s);
    const origin = s.profile.origin;
    const owner = await signUpVerifiedUser(s, s.a, "hook-owner");
    const invitee = await signUpVerifiedUser(s, s.a, "hook-invitee");
    const created = await postJson(
      s.a,
      origin,
      "/organization/create",
      { name: "Hook Org", slug: "hook-org" },
      owner.cookie,
    );
    const organizationId = ((await created.json()) as { id: string }).id;
    const invite = await postJson(
      s.a,
      origin,
      "/organization/invite-member",
      { organizationId, email: invitee.email, role: "member" },
      owner.cookie,
    );
    const invitationId = ((await invite.json()) as { id: string }).id;
    const accepted = await postJson(
      s.a,
      origin,
      "/organization/accept-invitation",
      { invitationId },
      invitee.cookie,
    );
    expect(accepted.status).toBe(200);
    if (sideEmitsEffects(s, s.a)) {
      const peer = "a";
      const trace = await waitForHookTrace(s, (candidate) =>
        candidate.effects.hooks.some(
          (hook) =>
            hook.peer === peer &&
            hook.name === ORGANIZATION_AFTER_ACCEPT_HOOK,
        ),
      );
      const hooks = trace.effects.hooks.filter(
        (hook) =>
          hook.peer === peer &&
          (hook.name === ORGANIZATION_BEFORE_ACCEPT_HOOK ||
            hook.name === ORGANIZATION_AFTER_ACCEPT_HOOK),
      );
      expect(hooks.map((hook) => hook.name)).toEqual([
        ORGANIZATION_BEFORE_ACCEPT_HOOK,
        ORGANIZATION_AFTER_ACCEPT_HOOK,
      ]);
      expect(
        trace.effects.deliveries.some(
          (delivery) => delivery.peer === peer && delivery.name === ORGANIZATION_EFFECT,
        ),
      ).toBe(true);
    }
  });
}, { timeout: 600_000 });

it("organization and team hook data mutations match pinned semantics", async () => {
  await runPair(organizationMutationHooksProfile, async (s) => {
    await clearTables(s);
    const origin = s.profile.origin;
    const emits = sideEmitsEffects(s, s.a);
    const owner = await signUpVerifiedUser(s, s.a, "mutation-owner");
    const member = await signUpVerifiedUser(s, s.a, "mutation-member");

    const created = await postJson(
      s.a,
      origin,
      "/organization/create",
      { name: "Original Org", slug: "original-org", metadata: { original: true } },
      owner.cookie,
    );
    expect(created.status).toBe(200);
    const createdBody = (await created.json()) as {
      id: string;
      name?: string;
      slug?: string;
      metadata?: Record<string, unknown>;
    };
    const organizationId = createdBody.id;
    expect(createdBody.name).toBe(emits ? "Hooked Org" : "Original Org");
    expect(createdBody.slug).toBe(emits ? "hooked-org" : "original-org");
    expect(createdBody.metadata).toEqual(
      emits ? { hooked: true } : { original: true },
    );
    const orgRows = await rowsFor(s, "organization", `"id" = '${organizationId}'`);
    expect(orgRows[0]!.name).toBe(emits ? "Hooked Org" : "Original Org");
    const creatorRows = await rowsFor(
      s,
      "member",
      `"organizationId" = '${organizationId}' AND "userId" = '${owner.userId}'`,
    );
    expect(creatorRows[0]!.role).toBe(emits ? "admin" : "owner");
    const defaultTeams = await rowsFor(
      s,
      "team",
      `"organizationId" = '${organizationId}'`,
    );
    expect(defaultTeams).toHaveLength(1);
    expect(defaultTeams[0]!.name).toBe(
      emits ? "Hooked Team" : "Original Org",
    );
    const defaultTeamId = String(defaultTeams[0]!.id);
    if (emits) expect(defaultTeamId).toBe("hooked-team-id");

    const updatedOrg = await postJson(
      s.a,
      origin,
      "/organization/update",
      {
        organizationId,
        data: {
          name: "Request Org",
          slug: "request-org",
          metadata: { request: true },
          logo: "https://example.test/logo.png",
        },
      },
      owner.cookie,
    );
    expect(updatedOrg.status, await updatedOrg.clone().text()).toBe(200);
    const updatedBody = (await updatedOrg.json()) as {
      name?: string;
      slug?: string;
      logo?: string;
      metadata?: Record<string, unknown>;
    };
    expect(updatedBody.name, JSON.stringify(s.pairing)).toBe(emits ? "Hook Updated Org" : "Request Org");
    expect(updatedBody.slug).toBe("request-org");
    expect(updatedBody.logo).toBe("https://example.test/logo.png");
    expect(updatedBody.metadata).toEqual(
      emits ? { updated: true } : { request: true },
    );

    const added = await s.a.direct("organization.facade.addMember", {
      body: { organizationId, userId: member.userId, role: "member" },
    });
    const addedValue = envelopeValue(added) as { id?: string; role?: string };
    // Direct probe calls use the probe host with the full profile hooks.
    expect(addedValue.role).toBe("admin");
    const addedId = String(addedValue.id);

    const roleUpdated = await postJson(
      s.a,
      origin,
      "/organization/update-member-role",
      { organizationId, memberId: addedId, role: "admin" },
      owner.cookie,
    );
    expect(roleUpdated.status).toBe(200);
    expect(((await roleUpdated.json()) as { role?: string }).role).toBe(
      emits ? "member" : "admin",
    );

    const invite = await postJson(
      s.a,
      origin,
      "/organization/invite-member",
      { organizationId, email: "invitee@example.test", role: "member" },
      owner.cookie,
    );
    expect(invite.status).toBe(200);
    const inviteBody = (await invite.json()) as {
      id?: string;
      email?: string;
      role?: string;
      teamId?: string | null;
    };
    expect(inviteBody.id).toBe(emits ? "hooked-invitation-id" : inviteBody.id);
    expect(inviteBody.email).toBe(
      emits ? "hooked-invitee@example.test" : "invitee@example.test",
    );
    expect(inviteBody.role).toBe(emits ? "admin" : "member");
    expect(inviteBody.teamId).toBe(emits ? "hooked-team-id" : null);
    const inviteRows = await rowsFor(
      s,
      "invitation",
      `"id" = '${String(inviteBody.id)}'`,
    );
    expect(inviteRows[0]!.email).toBe(
      emits ? "hooked-invitee@example.test" : "invitee@example.test",
    );
    expect(inviteRows[0]!.role).toBe(emits ? "admin" : "member");
    expect(inviteRows[0]!.teamId).toBe(emits ? "hooked-team-id" : null);

    const teamUpdated = await postJson(
      s.a,
      origin,
      "/organization/update-team",
      { teamId: defaultTeamId, data: { name: "Request Team", organizationId } },
      owner.cookie,
    );
    expect(teamUpdated.status, await teamUpdated.clone().text()).toBe(200);
    expect(((await teamUpdated.json()) as { name?: string }).name).toBe(
      emits ? "Hooked Updated Team" : "Request Team",
    );
    const teamRows = await rowsFor(s, "team", `"id" = '${defaultTeamId}'`);
    expect(teamRows[0]!.name).toBe(
      emits ? "Hooked Updated Team" : "Request Team",
    );

    // Deleting returns the pre-delete organization snapshot (with metadata)
    // and the afterDeleteOrganization hook receives that same snapshot.
    await s.db.query(
      `UPDATE "member" SET "role" = 'owner' WHERE "organizationId" = $1 AND "userId" = $2`,
      [organizationId, owner.userId],
    );
    const deletedOrg = await postJson(
      s.a,
      origin,
      "/organization/delete",
      { organizationId },
      owner.cookie,
    );
    expect(deletedOrg.status, await deletedOrg.clone().text()).toBe(200);
    const deletedBody = (await deletedOrg.json()) as { metadata?: unknown };
    expect(
      typeof deletedBody.metadata === "string"
        ? JSON.parse(deletedBody.metadata)
        : deletedBody.metadata,
    ).toEqual(emits ? { updated: true } : { request: true });
    if (emits) {
      const trace = await waitForHookTrace(s, (candidate) =>
        candidate.effects.hooks.some(
          (hook) =>
            hook.peer === "a" &&
            hook.name === "organization.afterDeleteOrganization",
        ),
      );
      const afterDelete = trace.effects.hooks.find(
        (hook) =>
          hook.peer === "a" &&
          hook.name === "organization.afterDeleteOrganization",
      );
      const hookOrg = (afterDelete?.data as {
        organization?: { id?: string; metadata?: unknown };
      })?.organization;
      expect(hookOrg?.id).toBe(organizationId);
      expect(
        typeof hookOrg?.metadata === "string"
          ? JSON.parse(hookOrg.metadata)
          : hookOrg?.metadata,
      ).toEqual({ updated: true });
    }
  });

  await runPair(organizationMutationHooksNoTeamsProfile, async (s) => {
    await clearTables(s);
    const origin = s.profile.origin;
    const emits = sideEmitsEffects(s, s.a);
    const owner = await signUpVerifiedUser(s, s.a, "mutation-no-teams-owner");
    const created = await postJson(
      s.a,
      origin,
      "/organization/create",
      { name: "No Teams Org", slug: "no-teams-org" },
      owner.cookie,
    );
    expect(created.status).toBe(200);
    const organizationId = ((await created.json()) as { id: string }).id;
    const invite = await postJson(
      s.a,
      origin,
      "/organization/invite-member",
      { organizationId, email: "invitee-no-teams@example.test", role: "member" },
      owner.cookie,
    );
    expect(invite.status, await invite.clone().text()).toBe(200);
    const inviteBody = (await invite.json()) as {
      id?: string;
      email?: string;
      role?: string;
      teamId?: unknown;
    };
    expect(inviteBody.id).toBe(
      emits ? "hooked-invitation-no-teams" : inviteBody.id,
    );
    expect(inviteBody.email).toBe(
      emits ? "hooked-no-teams@example.test" : "invitee-no-teams@example.test",
    );
    expect(inviteBody.role).toBe(emits ? "admin" : "member");
    expect(inviteBody.teamId).toBeUndefined();
    const inviteRows = await rowsFor(
      s,
      "invitation",
      `"id" = '${String(inviteBody.id)}'`,
    );
    expect(inviteRows).toHaveLength(1);
    expect("teamId" in inviteRows[0]!).toBe(false);
  });
}, { timeout: 600_000 });

it("organization limits, owner protections and two-factor active switching", async () => {
  await runPair(organizationLimitsProfile, async (s) => {
    await clearTables(s);
    const origin = s.profile.origin;
    const owner = await signUpVerifiedUser(s, s.a, "limit-owner");
    const first = await signUpVerifiedUser(s, s.a, "limit-first");
    const second = await signUpVerifiedUser(s, s.a, "limit-second");
    const created = await postJson(
      s.a,
      origin,
      "/organization/create",
      { name: "Limit Org", slug: "limit-org" },
      owner.cookie,
    );
    expect(created.status).toBe(200);
    const organizationId = ((await created.json()) as { id: string }).id;
    const secondOrg = await postJson(
      s.a,
      origin,
      "/organization/create",
      { name: "Limit Org 2", slug: "limit-org-2" },
      owner.cookie,
    );
    expect(secondOrg.status).toBe(403);
    expect(((await secondOrg.json()) as { code?: string }).code).toBe(
      "YOU_HAVE_REACHED_THE_MAXIMUM_NUMBER_OF_ORGANIZATIONS",
    );
    const firstInvite = await postJson(
      s.a,
      origin,
      "/organization/invite-member",
      { organizationId, email: first.email, role: "member" },
      owner.cookie,
    );
    expect(firstInvite.status).toBe(200);
    const firstInvitationId = ((await firstInvite.json()) as { id: string }).id;
    const secondInvite = await postJson(
      s.a,
      origin,
      "/organization/invite-member",
      { organizationId, email: second.email, role: "member" },
      owner.cookie,
    );
    expect(secondInvite.status).toBe(403);
    expect(((await secondInvite.json()) as { code?: string }).code).toBe("INVITATION_LIMIT_REACHED");
    const firstAccept = await postJson(
      s.a,
      origin,
      "/organization/accept-invitation",
      { invitationId: firstInvitationId },
      first.cookie,
    );
    expect(firstAccept.status).toBe(200);
    const secondInviteAfter = await postJson(
      s.a,
      origin,
      "/organization/invite-member",
      { organizationId, email: second.email, role: "member" },
      owner.cookie,
    );
    expect(secondInviteAfter.status).toBe(200);
    const secondInvitationId = ((await secondInviteAfter.json()) as { id: string }).id;
    const secondAccept = await postJson(
      s.a,
      origin,
      "/organization/accept-invitation",
      { invitationId: secondInvitationId },
      second.cookie,
    );
    expect(secondAccept.status).toBe(403);
    expect(((await secondAccept.json()) as { code?: string }).code).toBe(
      "ORGANIZATION_MEMBERSHIP_LIMIT_REACHED",
    );
    const pending = await rowsFor(s, "invitation", `"id" = '${secondInvitationId}'`);
    expect(pending[0]!.status).toBe("pending");
  });

  await runPair(organizationTwoFactorProfile, async (s) => {
    await clearTables(s);
    const origin = s.profile.origin;
    const owner = await signUpVerifiedUser(s, s.a, "two-factor-owner");
    const enable = await postJson(
      s.a,
      origin,
      "/two-factor/enable",
      { password: owner.password, method: "totp" },
      owner.cookie,
    );
    expect(enable.status).toBe(200);
    const enrollment = (await enable.json()) as { totpURI: string };
    const confirm = await postJson(
      s.a,
      origin,
      "/two-factor/verify-totp",
      { code: totpFromUri(enrollment.totpURI) },
      owner.cookie,
    );
    expect(confirm.status).toBe(200);
    const signOut = await postJson(s.a, origin, "/sign-out", {}, owner.cookie);
    expect(signOut.status).toBe(200);
    const signIn = await postJson(s.a, origin, "/sign-in/email", {
      email: owner.email,
      password: owner.password,
    });
    expect(signIn.status).toBe(200);
    expect(await signIn.json()).toMatchObject({ twoFactorRedirect: true });
    const challengeCookie = signIn.headers
      .getSetCookie()
      .map((entry) => entry.split(";")[0] ?? "")
      .find((entry) => entry.startsWith("better-auth.two_factor="));
    expect(challengeCookie).toBeTruthy();
    const verified = await postJson(
      s.a,
      origin,
      "/two-factor/verify-totp",
      { code: totpFromUri(enrollment.totpURI) },
      challengeCookie,
    );
    expect(verified.status).toBe(200);
    const ownerCookie = cookieHeaderFromValues(setCookieValues(verified));
    const created = await postJson(
      s.a,
      origin,
      "/organization/create",
      { name: "Two Factor Org", slug: "two-factor-org" },
      ownerCookie,
    );
    expect(created.status).toBe(200);
    const organizationId = ((await created.json()) as { id: string }).id;
    const created2 = await postJson(
      s.a,
      origin,
      "/organization/create",
      { name: "Two Factor Org 2", slug: "two-factor-org-2" },
      ownerCookie,
    );
    expect(created2.status).toBe(200);
    const organization2Id = ((await created2.json()) as { id: string }).id;
    const active = await postJson(
      s.a,
      origin,
      "/organization/set-active",
      { organizationId },
      ownerCookie,
    );
    expect(active.status).toBe(200);
    const cookies = active.headers.getSetCookie();
    expect(cookies.some((entry) => entry.startsWith("better-auth.session_token="))).toBe(true);
    expect(cookies.some((entry) => entry.startsWith("better-auth.session_data="))).toBe(true);
    const switchedCookie = mergeCookies(ownerCookie, active);
    const session = await getJson(s.a, origin, "/get-session", switchedCookie);
    const sessionBody = (await session.json()) as { session?: { activeOrganizationId?: string } };
    expect(sessionBody.session?.activeOrganizationId).toBe(organizationId);
    const bySlug = await postJson(
      s.a,
      origin,
      "/organization/set-active",
      { organizationSlug: "two-factor-org-2" },
      switchedCookie,
    );
    expect(bySlug.status).toBe(200);
    expect(((await bySlug.json()) as { id?: string }).id).toBe(organization2Id);
    const cleared = await postJson(
      s.a,
      origin,
      "/organization/set-active",
      { organizationId: null },
      mergeCookies(switchedCookie, bySlug),
    );
    expect(cleared.status).toBe(200);
    expect(await cleared.json()).toBeNull();
  });
}, { timeout: 600_000 });

it("organization multi-hook sequential effects and veto", async () => {
  await runPair(organizationMultiHookProfile, async (s) => {
    await clearTables(s);
    const origin = s.profile.origin;
    const owner = await signUpVerifiedUser(s, s.a, "multi-hook-owner");
    const invitee = await signUpVerifiedUser(s, s.a, "multi-hook-invitee");
    const created = await postJson(
      s.a,
      origin,
      "/organization/create",
      { name: "Multi Hook Org", slug: "multi-hook-org" },
      owner.cookie,
    );
    expect(created.status).toBe(200);
    const organizationId = ((await created.json()) as { id: string }).id;
    const invite = await postJson(
      s.a,
      origin,
      "/organization/invite-member",
      { organizationId, email: invitee.email, role: "member" },
      owner.cookie,
    );
    expect(invite.status).toBe(200);
    const invitationId = ((await invite.json()) as { id: string }).id;
    const accepted = await postJson(
      s.a,
      origin,
      "/organization/accept-invitation",
      { invitationId },
      invitee.cookie,
    );
    expect(accepted.status).toBe(200);
    if (sideEmitsEffects(s, s.a)) {
      const trace = await waitForHookTrace(s, (candidate) =>
        candidate.effects.hooks.some(
          (hook) =>
            hook.peer === "a" &&
            hook.name === ORGANIZATION_AFTER_ACCEPT_HOOK_2,
        ),
      );
      const expectedNames = [
        ORGANIZATION_BEFORE_ACCEPT_HOOK_1,
        ORGANIZATION_BEFORE_ACCEPT_HOOK_2,
        ORGANIZATION_AFTER_ACCEPT_HOOK_1,
        ORGANIZATION_AFTER_ACCEPT_HOOK_2,
      ];
      const hooks = trace.effects.hooks
        .filter(
          (hook) =>
            hook.peer === "a" && expectedNames.includes(hook.name),
        )
        .map((hook) => hook.name);
      expect(hooks).toEqual(expectedNames);
    }
  });

  await runPair(organizationMultiHookVetoProfile, async (s) => {
    await clearTables(s);
    const origin = s.profile.origin;
    const owner = await signUpVerifiedUser(s, s.a, "multi-veto-owner");
    const invitee = await signUpVerifiedUser(
      s,
      s.a,
      "multi-veto-invitee",
      ORGANIZATION_VETO_INVITEE_EMAIL,
    );
    const created = await postJson(
      s.a,
      origin,
      "/organization/create",
      { name: "Multi Veto Org", slug: "multi-veto-org" },
      owner.cookie,
    );
    expect(created.status).toBe(200);
    const organizationId = ((await created.json()) as { id: string }).id;
    const invite = await postJson(
      s.a,
      origin,
      "/organization/invite-member",
      { organizationId, email: invitee.email, role: "member" },
      owner.cookie,
    );
    expect(invite.status).toBe(200);
    const invitationId = ((await invite.json()) as { id: string }).id;
    const direct = (await s.a.direct("organization.facade.acceptInvitation", {
      cookie: invitee.cookie,
      body: { invitationId },
    })) as { ok: boolean; status: number; code?: string; message?: string };
    expect(direct).toMatchObject({
      ok: false,
      status: 400,
      code: "ORGANIZATION_HOOK_VETOED",
      message: "Organization hook vetoed",
    });
    expect(await rowsFor(s, "invitation", `"id" = '${invitationId}'`)).toMatchObject([
      { status: "pending" },
    ]);
    expect(
      await rowsFor(s, "member", `"organizationId" = '${organizationId}'`),
    ).toHaveLength(1);
    if (sideEmitsEffects(s, s.a)) {
      const trace = await waitForHookTrace(s, (candidate) =>
        candidate.effects.hooks.some(
          (hook) =>
            hook.peer === "a" &&
            hook.name === ORGANIZATION_BEFORE_ACCEPT_HOOK_1,
        ),
      );
      const hooks = trace.effects.hooks
        .filter(
          (hook) =>
            hook.peer === "a" &&
            [
              ORGANIZATION_BEFORE_ACCEPT_HOOK_1,
              ORGANIZATION_BEFORE_ACCEPT_HOOK_2,
              ORGANIZATION_AFTER_ACCEPT_HOOK_1,
              ORGANIZATION_AFTER_ACCEPT_HOOK_2,
            ].includes(hook.name),
        )
        .map((hook) => hook.name);
      expect(hooks).toEqual([ORGANIZATION_BEFORE_ACCEPT_HOOK_1]);
      const rejected = await postJson(
        s.a,
        origin,
        "/organization/accept-invitation",
        { invitationId },
        invitee.cookie,
      );
      expect(rejected.status).toBe(400);
      expect(((await rejected.json()) as { code?: string }).code).toBe(
        "ORGANIZATION_HOOK_VETOED",
      );
      expect(await rowsFor(s, "invitation", `"id" = '${invitationId}'`)).toMatchObject([
        { status: "pending" },
      ]);
      expect(
        await rowsFor(s, "member", `"organizationId" = '${organizationId}'`),
      ).toHaveLength(1);
    }
  });
}, { timeout: 600_000 });

it("organization option toggles, creator role, resend/cancel and allow-create controls", async () => {
  await runPair(organizationOptionsProfile, async (s) => {
    await clearTables(s);
    const origin = s.profile.origin;
    const owner = await signUpVerifiedUser(s, s.a, "options-owner");
    const ownerReadCookie = withoutCookieName(owner.cookie, "better-auth.session_data");
    const created = await postJson(
      s.a,
      origin,
      "/organization/create",
      { name: "Options Org", slug: "options-org" },
      owner.cookie,
    );
    expect(created.status).toBe(200);
    const createdBody = (await created.json()) as {
      id: string;
      members?: Array<{ role?: string }>;
    };
    expect(createdBody.members?.[0]?.role).toBe("admin");
    const organizationId = createdBody.id;
    const activeRole = await getJson(
      s.a,
      origin,
      "/organization/get-active-member-role",
      ownerReadCookie,
    );
    expect(activeRole.status).toBe(200);
    expect(await activeRole.json()).toEqual({ role: "admin" });

    const second = await postJson(
      s.a,
      origin,
      "/organization/create",
      {
        name: "Options Org 2",
        slug: "options-org-2",
        keepCurrentActiveOrganization: true,
      },
      owner.cookie,
    );
    expect(second.status).toBe(200);
    const sessionAfterKeep = await getJson(s.a, origin, "/get-session", ownerReadCookie);
    expect(
      ((await sessionAfterKeep.json()) as { session?: { activeOrganizationId?: string } })
        .session?.activeOrganizationId,
    ).toBe(organizationId);
    const third = await postJson(
      s.a,
      origin,
      "/organization/create",
      { name: "Options Org 3", slug: "options-org-3" },
      owner.cookie,
    );
    expect(third.status).toBe(200);
    const thirdBody = (await third.json()) as { id: string };
    const sessionAfterDefault = await getJson(s.a, origin, "/get-session", ownerReadCookie);
    expect(
      ((await sessionAfterDefault.json()) as { session?: { activeOrganizationId?: string } })
        .session?.activeOrganizationId,
    ).toBe(thirdBody.id);
    const cleared = await s.a.direct("organization.facade.setActive", {
      cookie: ownerReadCookie,
      body: { organizationId: null },
    });
    expect(envelopeValue(cleared)).toBeNull();
    const sessionAfterClear = await getJson(s.a, origin, "/get-session", ownerReadCookie);
    expect(
      ((await sessionAfterClear.json()) as {
        session?: { activeOrganizationId?: string | null };
      }).session?.activeOrganizationId ?? null,
    ).toBeNull();

    const deleted = await postJson(
      s.a,
      origin,
      "/organization/delete",
      { organizationId },
      owner.cookie,
    );
    expect(deleted.status).toBe(404);
    expect(((await deleted.json()) as { code?: string }).code).toBe(
      "ORGANIZATION_DELETION_DISABLED",
    );

    const inviteEmail = `options-invite-${randomBytes(4).toString("hex")}@example.test`;
    const firstInvite = await postJson(
      s.a,
      origin,
      "/organization/invite-member",
      { organizationId, email: inviteEmail, role: "member" },
      owner.cookie,
    );
    expect(firstInvite.status).toBe(200);
    const firstInvitation = (await firstInvite.json()) as { id: string };
    const secondInvite = await postJson(
      s.a,
      origin,
      "/organization/invite-member",
      { organizationId, email: inviteEmail, role: "member" },
      owner.cookie,
    );
    expect(secondInvite.status).toBe(200);
    const secondInvitation = (await secondInvite.json()) as { id: string };
    expect(secondInvitation.id).not.toBe(firstInvitation.id);
    const oldRows = await rowsFor(s, "invitation", `"id" = '${firstInvitation.id}'`);
    expect(oldRows[0]!.status).toBe("canceled");
    const newRows = await rowsFor(s, "invitation", `"id" = '${secondInvitation.id}'`);
    expect(newRows[0]!.status).toBe("pending");
  });

  await runPair(organizationNoCreateProfile, async (s) => {
    await clearTables(s);
    const origin = s.profile.origin;
    const owner = await signUpVerifiedUser(s, s.a, "no-create-owner");
    const created = await postJson(
      s.a,
      origin,
      "/organization/create",
      { name: "Denied Org", slug: "denied-org" },
      owner.cookie,
    );
    expect(created.status).toBe(403);
    expect(((await created.json()) as { code?: string }).code).toBe(
      "YOU_ARE_NOT_ALLOWED_TO_CREATE_A_NEW_ORGANIZATION",
    );
    expect(await rowsFor(s, "organization")).toHaveLength(0);
  });
}, { timeout: 600_000 });

it("organization disabled sibling has no routes or schema", async () => {
  await runPair(organizationDisabledProfile, async (s) => {
    await clearTables(s);
    const email = `disabled-${randomBytes(6).toString("hex")}@example.test`;
    const password = `Synthetic-Pass-${randomBytes(8).toString("hex")}`;
    expect(
      (
        await postJson(s.a, s.profile.origin, "/sign-up/email", {
          name: "Disabled User",
          email,
          password,
        })
      ).status,
    ).toBe(200);
    const paths: Array<[string, string]> = [
      ["POST", "/organization/create"],
      ["POST", "/organization/update"],
      ["POST", "/organization/delete"],
      ["POST", "/organization/set-active"],
      ["GET", "/organization/get-organization"],
      ["GET", "/organization/get-full-organization"],
      ["GET", "/organization/list"],
      ["POST", "/organization/invite-member"],
      ["POST", "/organization/cancel-invitation"],
      ["POST", "/organization/accept-invitation"],
      ["GET", "/organization/get-invitation"],
      ["POST", "/organization/reject-invitation"],
      ["GET", "/organization/list-invitations"],
      ["GET", "/organization/get-active-member"],
      ["POST", "/organization/check-slug"],
      ["POST", "/organization/add-member"],
      ["POST", "/organization/remove-member"],
      ["POST", "/organization/update-member-role"],
      ["POST", "/organization/leave"],
      ["GET", "/organization/list-user-invitations"],
      ["GET", "/organization/list-members"],
      ["GET", "/organization/get-active-member-role"],
      ["POST", "/organization/has-permission"],
    ];
    for (const [method, path] of paths) {
      const response = await s.a.request(path, {
        method,
        credentials: "omit",
        headers: { "content-type": "application/json" },
        ...(method === "POST" ? { body: "{}" } : {}),
      });
      expect(response.status, `${method} ${path}`).toBe(404);
    }
    const tables = await s.db.query(
      "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public' ORDER BY table_name",
    );
    const tableNames = (tables.rows as Array<{ table_name: string }>).map(
      (row) => row.table_name,
    );
    expect(tableNames).not.toContain("organization");
    expect(tableNames).not.toContain("member");
    expect(tableNames).not.toContain("invitation");
    const columns = await s.db.query(
      "SELECT column_name FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'session'",
    );
    expect(
      (columns.rows as Array<{ column_name: string }>).map((row) => row.column_name),
    ).not.toContain("activeOrganizationId");
    expect(await s.a.direct("fixture.tables", {})).toEqual([
      "account",
      "session",
      "user",
      "verification",
    ]);
    const bloodSide =
      s.pairing.a === "blood" ? s.a : s.pairing.b === "blood" ? s.b : null;
    if (bloodSide !== null) {
      const summary = (await bloodSide.direct("registry.inventory", {})) as {
        features: string[];
        operations: Array<{ id: string }>;
      };
      expect(summary.features).not.toContain("organization");
      expect(summary.features).not.toContain("access");
      expect(summary.operations.some((op) => op.id === "createOrganization")).toBe(false);
    }
  });
}, { timeout: 600_000 });

it("organization mapped schema, additional fields, ID strategies and schema CLI parity", async () => {
  await runPair(organizationMappedProfile, async (s) => {
    await clearTables(s, "auth_alt");
    await s.db.query(
      'ALTER TABLE "auth_alt"."app_organization" ADD COLUMN IF NOT EXISTS "app_note" text DEFAULT \'keep\'',
    );
    const origin = s.profile.origin;
    const owner = await signUpVerifiedUser(s, s.a, "mapped-owner", undefined, {
      schema: "auth_alt",
      userTable: "app_user",
      emailColumn: "email_address",
      verifiedColumn: "email_verified",
    });
    const invitee = await signUpVerifiedUser(s, s.a, "mapped-invitee", undefined, {
      schema: "auth_alt",
      userTable: "app_user",
      emailColumn: "email_address",
      verifiedColumn: "email_verified",
    });
    const extra = await signUpVerifiedUser(s, s.a, "mapped-extra", undefined, {
      schema: "auth_alt",
      userTable: "app_user",
      emailColumn: "email_address",
      verifiedColumn: "email_verified",
    });
    const created = await postJson(
      s.a,
      origin,
      "/organization/create",
      { name: "Mapped Org", slug: "mapped-org", tier: "gold" },
      owner.cookie,
    );
    expect(created.status).toBe(200);
    const organization = (await created.json()) as { id: string; tier?: string };
    expect(organization.id).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/,
    );
    expect(organization.tier).toBe("gold");
    const organizationId = organization.id;
    const orgRows = await rowsFor(
      s,
      "app_organization",
      `"id" = '${organizationId}'`,
      "auth_alt",
    );
    expect(orgRows).toHaveLength(1);
    expect(orgRows[0]!.org_name).toBe("Mapped Org");
    expect(orgRows[0]!.org_slug).toBe("mapped-org");
    expect(orgRows[0]!.org_tier).toBe("gold");
    expect(orgRows[0]!.app_note).toBe("keep");
    expect(orgRows[0]!.name).toBeUndefined();
    expect(orgRows[0]!.slug).toBeUndefined();
    const orgColumns = await s.db.query(
      "SELECT column_name FROM information_schema.columns WHERE table_schema = 'auth_alt' AND table_name = 'app_organization'",
    );
    const orgColumnNames = (orgColumns.rows as Array<{ column_name: string }>).map(
      (row) => row.column_name,
    );
    expect(orgColumnNames).toEqual(
      expect.arrayContaining([
        "org_name",
        "org_slug",
        "org_logo",
        "org_created_at",
        "org_metadata",
        "org_tier",
      ]),
    );
    expect(orgColumnNames).not.toContain("name");
    expect(orgColumnNames).not.toContain("slug");
    const tierUpdate = await postJson(
      s.a,
      origin,
      "/organization/update",
      { organizationId, data: { tier: "silver" } },
      owner.cookie,
    );
    expect(tierUpdate.status).toBe(200);
    expect(((await tierUpdate.json()) as { tier?: string }).tier).toBe("silver");
    const tierRows = await rowsFor(
      s,
      "app_organization",
      `"id" = '${organizationId}'`,
      "auth_alt",
    );
    expect(tierRows[0]!.org_tier).toBe("silver");

    const invite = await postJson(
      s.a,
      origin,
      "/organization/invite-member",
      {
        organizationId,
        email: invitee.email,
        role: "member",
        source: "campaign",
      },
      owner.cookie,
    );
    expect(invite.status).toBe(200);
    const invitation = (await invite.json()) as { id: string; source?: string };
    expect(invitation.id).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/,
    );
    expect(invitation.source).toBe("campaign");
    const inviteRows = await rowsFor(
      s,
      "app_invitation",
      `"id" = '${invitation.id}'`,
      "auth_alt",
    );
    expect(inviteRows[0]!.invite_source).toBe("campaign");
    expect(inviteRows[0]!.invite_email).toBe(invitee.email);
    expect(inviteRows[0]!.invite_org_id).toBe(organizationId);
    expect(inviteRows[0]!.invite_inviter_id).toBe(owner.userId);
    expect(inviteRows[0]!.invite_status).toBe("pending");
    const accept = await postJson(
      s.a,
      origin,
      "/organization/accept-invitation",
      { invitationId: invitation.id },
      invitee.cookie,
    );
    expect(accept.status).toBe(200);
    if (sideEmitsEffects(s, s.a)) {
      const trace = await waitForHookTrace(s, (candidate) =>
        candidate.effects.hooks.some(
          (hook) =>
            hook.peer === "a" && hook.name === ORGANIZATION_AFTER_ACCEPT_HOOK,
        ),
      );
      const beforeHook = trace.effects.hooks.find(
        (hook) =>
          hook.peer === "a" && hook.name === ORGANIZATION_BEFORE_ACCEPT_HOOK,
      );
      const afterHook = trace.effects.hooks.find(
        (hook) =>
          hook.peer === "a" && hook.name === ORGANIZATION_AFTER_ACCEPT_HOOK,
      );
      expect(beforeHook).toBeDefined();
      expect(afterHook).toBeDefined();
      for (const hook of [beforeHook, afterHook]) {
        const serialized = JSON.stringify(hook?.data);
        expect(serialized).toContain("silver");
        expect(serialized).toContain("campaign");
      }
    }
    const memberRows = await rowsFor(
      s,
      "app_member",
      `"member_org_id" = '${organizationId}' AND "member_user_id" = '${invitee.userId}'`,
      "auth_alt",
    );
    expect(memberRows).toHaveLength(1);
    expect(memberRows[0]!.member_role).toBe("member");
    const added = await s.a.direct("organization.direct.addMember", {
      body: { organizationId, userId: extra.userId, role: "member", note: "vip" },
    });
    expect((envelopeValue(added) as { note?: string }).note).toBe("vip");
    const extraRows = await rowsFor(
      s,
      "app_member",
      `"member_org_id" = '${organizationId}' AND "member_user_id" = '${extra.userId}'`,
      "auth_alt",
    );
    expect(extraRows[0]!.member_note).toBe("vip");
    const filteredNote = await getJson(
      s.a,
      origin,
      `/organization/list-members?organizationId=${organizationId}&filterField=note&filterOperator=eq&filterValue=vip`,
      owner.cookie,
    );
    expect(filteredNote.status).toBe(200);
    const filteredNoteBody = (await filteredNote.json()) as {
      total: number;
      members: Array<{ note?: string; user?: { email?: string } }>;
    };
    expect(filteredNoteBody.total).toBe(1);
    expect(filteredNoteBody.members).toHaveLength(1);
    expect(filteredNoteBody.members[0]!.note).toBe("vip");
    expect(filteredNoteBody.members[0]!.user?.email).toBe(extra.email);
    await s.db.query(
      'UPDATE "auth_alt"."app_member" SET "member_note" = CASE WHEN "member_user_id" = $1 THEN \'vip\' WHEN "member_user_id" = $2 THEN \'beta\' ELSE \'alpha\' END WHERE "member_org_id" = $3',
      [extra.userId, invitee.userId, organizationId],
    );
    const sortedNote = await getJson(
      s.a,
      origin,
      `/organization/list-members?organizationId=${organizationId}&sortBy=note&sortDirection=desc`,
      owner.cookie,
    );
    expect(sortedNote.status).toBe(200);
    const sortedNoteBody = (await sortedNote.json()) as {
      total: number;
      members: Array<{ note?: string }>;
    };
    expect(sortedNoteBody.total).toBe(3);
    expect(sortedNoteBody.members[0]!.note).toBe("vip");
    const sortedNoteAsc = await getJson(
      s.a,
      origin,
      `/organization/list-members?organizationId=${organizationId}&sortBy=note&sortDirection=asc`,
      owner.cookie,
    );
    expect(sortedNoteAsc.status).toBe(200);
    const sortedNoteAscBody = (await sortedNoteAsc.json()) as {
      members: Array<{ note?: string }>;
    };
    expect(sortedNoteAscBody.members[0]!.note).toBe("alpha");
    const active = await postJson(
      s.a,
      origin,
      "/organization/set-active",
      { organizationId },
      invitee.cookie,
    );
    expect(active.status).toBe(200);
    const inviteeCookie = mergeCookies(invitee.cookie, active);
    const sessionRows = await s.db.query(
      'SELECT "active_org_id" FROM "auth_alt"."app_session" WHERE "user_id" = $1',
      [invitee.userId],
    );
    expect((sessionRows.rows[0] as { active_org_id?: string }).active_org_id).toBe(
      organizationId,
    );
    const sessionRead = await getJson(s.a, origin, "/get-session", inviteeCookie);
    expect(
      ((await sessionRead.json()) as { session?: { activeOrganizationId?: string } }).session
        ?.activeOrganizationId,
    ).toBe(organizationId);

    const schemaTool = await ensureSchemaTool();
    const configPath = join(
      "/tmp/opencode",
      `organization-schema-${randomBytes(6).toString("hex")}.toml`,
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
      const check = spawnSync(schemaTool, ["check", configPath], {
        cwd: join(process.cwd(), ".."),
        env,
        encoding: "utf8",
        timeout: 30_000,
      });
      expect(check.status, check.stderr).toBe(0);
      const preview = spawnSync(schemaTool, ["preview", configPath], {
        cwd: join(process.cwd(), ".."),
        env,
        encoding: "utf8",
        timeout: 30_000,
      });
      expect(preview.status, preview.stderr).toBe(0);
      expect(preview.stdout.trim()).toBe("");
      const apply = spawnSync(schemaTool, ["apply", configPath], {
        cwd: join(process.cwd(), ".."),
        env,
        encoding: "utf8",
        timeout: 30_000,
      });
      expect(apply.status, apply.stderr).toBe(0);
    } finally {
      await rm(configPath, { force: true });
    }
  });

  for (const profile of [
    organizationUuidProfile,
    organizationSerialProfile,
    organizationConfiguredProfile,
  ]) {
    await runPair(profile, async (s) => {
      await clearTables(s);
      const origin = s.profile.origin;
      const owner = await signUpVerifiedUser(s, s.a, `${profile.id}-owner`);
      const invitee =
        profile.id === "organization-serial"
          ? await signUpUnverifiedUser(s, s.a, `${profile.id}-invitee`)
          : await signUpVerifiedUser(s, s.a, `${profile.id}-invitee`);
      const created = await postJson(
        s.a,
        origin,
        "/organization/create",
        { name: `${profile.id} Org`, slug: `${profile.id}-org` },
        owner.cookie,
      );
      expect(created.status).toBe(200);
      const organization = (await created.json()) as { id: string; members?: Array<{ id: string }> };
      const slugLookup = await getJson(
        s.a,
        origin,
        `/organization/get-organization?organizationSlug=${encodeURIComponent(`${profile.id}-org`)}`,
        owner.cookie,
      );
      expect(slugLookup.status).toBe(200);
      expect(((await slugLookup.json()) as { id?: string }).id).toBe(organization.id);
      const fullSlugLookup = await getJson(
        s.a,
        origin,
        `/organization/get-full-organization?organizationSlug=${encodeURIComponent(`${profile.id}-org`)}`,
        owner.cookie,
      );
      expect(fullSlugLookup.status).toBe(200);
      expect(((await fullSlugLookup.json()) as { id?: string }).id).toBe(organization.id);
      const invite = await postJson(
        s.a,
        origin,
        "/organization/invite-member",
        { organizationId: organization.id, email: invitee.email, role: "member" },
        owner.cookie,
      );
      expect(invite.status).toBe(200);
      const invitation = (await invite.json()) as { id: string };
      let accept = await postJson(
        s.a,
        origin,
        "/organization/accept-invitation",
        { invitationId: invitation.id },
        invitee.cookie,
      );
      if (profile.id === "organization-serial") {
        expect(accept.status).toBe(403);
        expect(((await accept.json()) as { code?: string }).code).toBe(
          "EMAIL_VERIFICATION_REQUIRED_BEFORE_ACCEPTING_OR_REJECTING_INVITATION",
        );
        await s.db.query(
          'UPDATE "public"."user" SET "emailVerified" = true WHERE "email" = $1',
          [invitee.email],
        );
        const freshSignIn = await postJson(s.a, origin, "/sign-in/email", {
          email: invitee.email,
          password: invitee.password,
        });
        expect(freshSignIn.status).toBe(200);
        invitee.cookie = cookieHeaderFromValues(setCookieValues(freshSignIn));
        accept = await postJson(
          s.a,
          origin,
          "/organization/accept-invitation",
          { invitationId: invitation.id },
          invitee.cookie,
        );
      }
      expect(accept.status).toBe(200);
      const accepted = (await accept.json()) as { member?: { id: string } };
      const memberId = String(accepted.member?.id ?? "");
      if (profile.id === "organization-uuid") {
        const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
        expect(organization.id).toMatch(uuid);
        expect(invitation.id).toMatch(uuid);
        expect(memberId).toMatch(uuid);
      } else if (profile.id === "organization-serial") {
        expect(organization.id).toMatch(/^\d+$/);
        expect(invitation.id).toMatch(/^\d+$/);
        expect(memberId).toMatch(/^\d+$/);
      } else {
        expect(organization.id).toMatch(/^cfg_organization-\d+$/);
        expect(invitation.id).toMatch(/^cfg_invitation-\d+$/);
        expect(memberId).toMatch(/^cfg_member-\d+$/);
      }
    });
  }
}, { timeout: 600_000 });

it("validates organization profile, TOML startup and additive migrations", async () => {
  expect(() =>
    referenceProfile({
      ...organizationProfile,
      organization: { ...organizationProfile.organization!, unknown: true },
    } as never),
  ).toThrow(/organization/i);
  expect(() =>
    renderBloodHostConfig({
      ...organizationProfile,
      organization: { ...organizationProfile.organization!, unknown: true },
    } as never),
  ).toThrow(/organization/i);
  expect(() =>
    referenceProfile({
      ...organizationProfile,
      organization: {
        ...organizationProfile.organization!,
        hooks: [
          {
            hook: "organization.beforeAcceptInvitation",
            name: "hook",
            vetoValue: "",
          },
        ],
      },
    } as never),
  ).toThrow(/vetoValue/i);
  expect(() =>
    referenceProfile({
      ...organizationProfile,
      organization: {
        ...organizationProfile.organization!,
        statements: { project: ["create"] },
        roles: { owner: { project: ["publish"] } },
      },
    } as never),
  ).toThrow(/invalid action/i);
  expect(() =>
    renderBloodHostConfig({
      ...organizationProfile,
      organization: {
        ...organizationProfile.organization!,
        invitationEmail: { template: "missing.template" },
      },
    } as never),
  ).toThrow(/template/i);
  expect(() =>
    referenceProfile({
      ...organizationProfile,
      organization: {
        ...organizationProfile.organization!,
        teams: { enabled: false, maximumTeams: 2 },
      } as never,
    } as never),
  ).toThrow(/teams/i);
  expect(() =>
    referenceProfile({
      ...organizationProfile,
      organization: {
        ...organizationProfile.organization!,
        dynamicAccessControl: { enabled: true },
      } as never,
    } as never),
  ).toThrow(/dynamicAccessControl|statements|roles/i);

  const rendered = renderBloodHostConfig(organizationProfile);
  expect(rendered).toContain("organization = true");
  expect(rendered).toContain("[auth.organization]");
  expect(rendered).toContain('invitation_template = "email.organization_invitation"');
  expect(rendered).toContain('invitation_effects = ["organization.invitation"]');
  expect(rendered).toContain('kind = "beforeAcceptInvitation"');
  for (const sensitive of [
    organizationProfile.keys.secret,
    emailToken,
    sink?.url ?? "",
    certs?.caPath ?? "",
  ]) {
    expect(rendered).not.toContain(sensitive);
  }
  const standaloneRendered = renderBloodHostConfig(organizationProfile, {
    includeProbeFixtures: false,
  });
  expect(standaloneRendered).toContain("invitation_effects = []");
  expect(standaloneRendered).not.toContain("[[auth.organization.hooks]]");

  const hosts = await ensureBloodHosts();
  const secret = "synthetic-organization-startup-secret-0123456789";
  const dbPassword = "synthetic-organization-db-password";
  const dbUrl = `postgresql://postgres:${dbPassword}@127.0.0.1:1/unused`;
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
    const directory = await mkdtemp("/tmp/opencode/organization-startup-");
    try {
      const configPath = join(directory, "config.toml");
      await writeFile(configPath, text, "utf8");
      return await new Promise((resolve) => {
        const child = spawn(hosts.server, ["serve", configPath], {
          cwd: join(process.cwd(), ".."),
          env: {
            ...process.env,
            BETTER_AUTH_URL: "http://127.0.0.1:4317",
            BETTER_AUTH_SECRET: secret,
            DATABASE_URL: dbUrl,
            BETTER_AUTH_SECRETS: "",
          },
          stdio: ["ignore", "pipe", "pipe"],
        });
        let stderr = "";
        let settled = false;
        const finish = (exitCode: number | null) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          resolve({ exitCode, stderr });
        };
        const timer = setTimeout(() => {
          child.kill("SIGKILL");
          finish(null);
        }, 15_000);
        child.stderr?.on("data", (chunk: Buffer) => {
          stderr += chunk.toString("utf8");
        });
        child.once("exit", (code) => finish(code));
        child.once("error", () => finish(null));
      });
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  };
  const invalidCases: Array<{ label: string; text: string; code: string }> = [
    {
      label: "bad creator role",
      text: startupToml(["organization = true", "", "[auth.organization]", 'creator_role = "bad role!"']),
      code: "invalid_config",
    },
    {
      label: "expiry out of range",
      text: startupToml([
        "organization = true",
        "",
        "[auth.organization]",
        "invitation_expires_in = 999999999",
      ]),
      code: "invalid_config",
    },
    {
      label: "missing delivery service",
      text: startupToml([
        "organization = true",
        "",
        "[auth.organization]",
        "send_invitation_email = true",
      ]),
      code: "missing_delivery_service",
    },
    {
      label: "disabled feature with enabled table",
      text: startupToml(["organization = false", "", "[auth.organization]", "enabled = true"]),
      code: "invalid_config",
    },
    {
      label: "unsupported teams option",
      text: startupToml([
        "organization = true",
        "",
        "[auth.organization]",
        "teams = true",
      ]),
      code: "unknown_config_key",
    },
    {
      label: "template without email",
      text: startupToml([
        "organization = true",
        "",
        "[auth.organization]",
        'invitation_template = "x"',
      ]),
      code: "invalid_config",
    },
  ];
  for (const { label, text, code } of invalidCases) {
    const result = await runStartup(text);
    expect(result.exitCode, label).not.toBe(0);
    expect(result.stderr, label).toContain(`bloody_auth_server: ${code}`);
    expect(result.stderr, label).not.toContain(secret);
    expect(result.stderr, label).not.toContain(dbUrl);
    expect(result.stderr, label).not.toContain(dbPassword);
  }
  const probeOnlyStandalone = standaloneRendered.replace(
    "invitation_effects = []",
    'invitation_effects = ["organization.invitation"]',
  );
  expect(probeOnlyStandalone).not.toBe(standaloneRendered);
  const standaloneRejected = await runStartup(probeOnlyStandalone);
  expect(standaloneRejected.exitCode).not.toBe(0);
  expect(standaloneRejected.stderr).toContain("bloody_auth_server: probe_only_config");
  expect(standaloneRejected.stderr).not.toContain(secret);
  expect(standaloneRejected.stderr).not.toContain(dbUrl);
  expect(standaloneRejected.stderr).not.toContain(dbPassword);

  // Additive migration compatibility: reference migration -> Blood schema check.
  const schemaTool = await ensureSchemaTool();
  await withDatabase(async (url) => {
    await migrateReference(organizationDisabledProfile, url);
    await migrateReference(organizationProfile, url);
    const configPath = join(
      "/tmp/opencode",
      `organization-additive-${randomBytes(6).toString("hex")}.toml`,
    );
    await writeFile(configPath, renderBloodHostConfig(organizationProfile), "utf8");
    const env: NodeJS.ProcessEnv = {
      ...process.env,
      BETTER_AUTH_URL: organizationProfile.origin,
      BETTER_AUTH_SECRET: organizationProfile.keys.secret,
      DATABASE_URL: url,
    };
    delete env.BETTER_AUTH_SECRETS;
    try {
      const check = spawnSync(schemaTool, ["check", configPath], {
        cwd: join(process.cwd(), ".."),
        env,
        encoding: "utf8",
        timeout: 30_000,
      });
      expect(check.status, check.stderr).toBe(0);
      const preview = spawnSync(schemaTool, ["preview", configPath], {
        cwd: join(process.cwd(), ".."),
        env,
        encoding: "utf8",
        timeout: 30_000,
      });
      expect(preview.status, preview.stderr).toBe(0);
      expect(preview.stdout.trim()).toBe("");
    } finally {
      await rm(configPath, { force: true });
    }
  });

  // Blood-applied schema creation from an empty database.
  await withDatabase(async (url) => {
    const configPath = join(
      "/tmp/opencode",
      `organization-empty-schema-${randomBytes(6).toString("hex")}.toml`,
    );
    await writeFile(configPath, renderBloodHostConfig(organizationProfile), "utf8");
    const env: NodeJS.ProcessEnv = {
      ...process.env,
      BETTER_AUTH_URL: organizationProfile.origin,
      BETTER_AUTH_SECRET: organizationProfile.keys.secret,
      DATABASE_URL: url,
    };
    delete env.BETTER_AUTH_SECRETS;
    try {
      const apply = spawnSync(schemaTool, ["apply", configPath], {
        cwd: join(process.cwd(), ".."),
        env,
        encoding: "utf8",
        timeout: 30_000,
      });
      expect(apply.status, apply.stderr).toBe(0);
      const check = spawnSync(schemaTool, ["check", configPath], {
        cwd: join(process.cwd(), ".."),
        env,
        encoding: "utf8",
        timeout: 30_000,
      });
      expect(check.status, check.stderr).toBe(0);
      const pool = new Pool({ connectionString: url, max: 1 });
      pool.on("error", () => {});
      try {
        const tables = await pool.query(
          "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public' AND table_type = 'BASE TABLE'",
        );
        const tableNames = (tables.rows as Array<{ table_name: string }>).map(
          (row) => row.table_name,
        );
        expect(tableNames).toEqual(
          expect.arrayContaining(["organization", "member", "invitation", "session", "user"]),
        );
        const columns = await pool.query(
          "SELECT column_name FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'session'",
        );
        const columnNames = (columns.rows as Array<{ column_name: string }>).map(
          (row) => row.column_name,
        );
        expect(columnNames).toContain("activeOrganizationId");
      } finally {
        await pool.end();
      }
    } finally {
      await rm(configPath, { force: true });
    }
  });
}, { timeout: 600_000 });
