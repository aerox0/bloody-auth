import { spawn, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { Pool } from "pg";
import { afterAll, expect, it } from "bun:test";
import { renderBloodHostConfig } from "../harness/blood.js";
import { closeDatabaseFixture, withDatabase } from "../harness/database.js";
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
  TEAMS_AFTER_ADD_MEMBER_HOOK,
  TEAMS_AFTER_CREATE_HOOK,
  TEAMS_AFTER_DELETE_HOOK,
  TEAMS_AFTER_REMOVE_MEMBER_HOOK,
  TEAMS_AFTER_UPDATE_HOOK,
  TEAMS_BEFORE_ADD_MEMBER_HOOK,
  TEAMS_BEFORE_CREATE_HOOK,
  TEAMS_BEFORE_DELETE_HOOK,
  TEAMS_BEFORE_REMOVE_MEMBER_HOOK,
  TEAMS_BEFORE_UPDATE_HOOK,
  TEAMS_VETO_NAME,
  dynamicOffProfile,
  teamsConfiguredProfile,
  teamsDisabledProfile,
  teamsHooksProfile,
  teamsLimitsProfile,
  teamsMappedProfile,
  teamsOffProfile,
  teamsProfile,
  teamsSerialProfile,
  teamsVetoProfile,
} from "../profiles/teams.js";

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
  options: { schema?: string; userTable?: string; emailColumn?: string; verifiedColumn?: string } = {},
): Promise<{ email: string; password: string; cookie: string; userId: string }> {
  if (canFastSeedProfile(s.profile)) {
    const seeded = await seedAuthenticatedUser(s, {
      label,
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
  const email = `${label}-${randomBytes(6).toString("hex")}@example.test`;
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
  const cookie = withoutCookieName(
    cookieHeaderFromValues(setCookieValues(signin)),
    "better-auth.session_data",
  );
  const userRows = await rowsFor(
    s,
    userTable,
    `"${emailColumn}" = '${email.replaceAll("'", "''")}'`,
    schema,
  );
  return { email, password, cookie, userId: String(userRows[0]!.id) };
}

async function signUpJarUser(
  s: Pair,
  side: Side,
  label: string,
): Promise<{ email: string; password: string; userId: string }> {
  if (canFastSeedProfile(s.profile)) {
    const seeded = await seedAuthenticatedUser(s, {
      label,
      emailVerified: true,
      populateJar: side,
    });
    return {
      email: seeded.email,
      password: seeded.password,
      userId: seeded.userId,
    };
  }
  const email = `${label}-${randomBytes(6).toString("hex")}@example.test`;
  const password = `Synthetic-Pass-${randomBytes(8).toString("hex")}`;
  const signup = await postJson(s.a, s.profile.origin, "/sign-up/email", {
    name: `${label} User`,
    email,
    password,
  });
  expect(signup.status).toBe(200);
  await s.db.query(
    'UPDATE "public"."user" SET "emailVerified" = true WHERE "email" = $1',
    [email],
  );
  const signin = await side.post("/sign-in/email", { email, password });
  expect(signin.status).toBe(200);
  const userRows = await rowsFor(
    s,
    "user",
    `"email" = '${email.replaceAll("'", "''")}'`,
  );
  return { email, password, userId: String(userRows[0]!.id) };
}

function envelopeValue(result: unknown): unknown {
  if (typeof result === "object" && result !== null && "ok" in result) {
    const record = result as { ok: boolean; value?: unknown; status?: number; code?: string; message?: string };
    expect(record.ok, JSON.stringify(result)).toBe(true);
    return record.value;
  }
  return result;
}

function sideEmitsEffects(s: Pair, side: Side): boolean {
  const kind = side === s.a ? s.pairing.a : s.pairing.b;
  return !(kind === "blood" && s.pairing.bloodMode === "standalone");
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

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

scenario("teams", async (s) => {
  await clearTables(s);
  const origin = s.profile.origin;
  const owner = await signUpVerifiedUser(s, s.a, "teams-owner");
  const admin = await signUpVerifiedUser(s, s.a, "teams-admin");
  const b = await signUpJarUser(s, s.b, "teams-member");

  const created = await postJson(
    s.a,
    origin,
    "/organization/create",
    { name: "Teams Org", slug: "teams-org", metadata: { plan: "pro" } },
    owner.cookie,
  );
  expect(created.status).toBe(200);
  const organization = (await created.json()) as { id: string; name: string; members?: Array<{ id: string; role?: string }> };
  const organizationId = organization.id;
  expect(organization.members?.[0]?.role).toBe("owner");

  // Default team creation + creator membership + activeTeamId.
  const orgTeams = await rowsFor(s, "team", `"organizationId" = '${organizationId}'`);
  expect(orgTeams).toHaveLength(1);
  const defaultTeamId = String(orgTeams[0]!.id);
  expect(orgTeams[0]!.name).toBe("Teams Org");
  const creatorTeamRows = await rowsFor(
    s,
    "teamMember",
    `"teamId" = '${defaultTeamId}' AND "userId" = '${owner.userId}'`,
  );
  expect(creatorTeamRows).toHaveLength(1);
  expect(creatorTeamRows[0]!.membershipKey).toBeTruthy();
  const sessionRows = await rowsFor(s, "session", `"userId" = '${owner.userId}'`);
  expect(sessionRows[0]!.activeTeamId).toBe(defaultTeamId);
  const fullOrg = await getJson(s.a, origin, `/organization/get-full-organization?organizationId=${organizationId}`, owner.cookie);
  expect(fullOrg.status).toBe(200);
  const fullBody = (await fullOrg.json()) as {
    teams?: Array<{ id: string; name: string; memberCount?: number }>;
  };
  expect(fullBody.teams?.map((t) => t.id)).toContain(defaultTeamId);
  expect(fullBody.teams?.find((t) => t.id === defaultTeamId)?.memberCount).toBe(1);

  // Direct/facade probes for team and role operations.
  const facadeTeams = envelopeValue(
    await s.a.direct("organization.facade.listOrganizationTeams", {
      query: { organizationId },
      cookie: owner.cookie,
    }),
  ) as Array<{ id: string }>;
  expect(facadeTeams.map((t) => t.id)).toContain(defaultTeamId);
  const directTeams = envelopeValue(
    await s.a.direct("organization.direct.listOrganizationTeams", {
      query: { organizationId },
      cookie: owner.cookie,
    }),
  ) as Array<{ id: string }>;
  expect(directTeams.map((t) => t.id)).toContain(defaultTeamId);
  const facadeCreateTeam = envelopeValue(
    await s.a.direct("organization.facade.createTeam", {
      cookie: owner.cookie,
      body: { name: "Direct Team", organizationId },
    }),
  ) as { id?: string; name?: string };
  expect(facadeCreateTeam.name).toBe("Direct Team");
  expect(facadeCreateTeam.id).toBeTruthy();
  const facadeFull = envelopeValue(
    await s.a.direct("organization.facade.getFullOrganization", {
      cookie: owner.cookie,
      query: { organizationId },
    }),
  ) as { teams?: Array<{ id?: string }> };
  expect(facadeFull.teams?.map((t) => t.id)).toContain(facadeCreateTeam.id);

  // Team CRUD and ownership/member permissions.
  const createdTeam = await postJson(
    s.a,
    origin,
    "/organization/create-team",
    { name: "Invite Team", organizationId },
    owner.cookie,
  );
  expect(createdTeam.status).toBe(200);
  const teamBody = (await createdTeam.json()) as { id: string; name: string; organizationId: string; updatedAt?: string };
  expect(teamBody.name).toBe("Invite Team");
  expect(teamBody.organizationId).toBe(organizationId);
  expect(teamBody.updatedAt).toBeTruthy();
  const inviteTeamId = teamBody.id;

  const updatedTeam = await postJson(
    s.a,
    origin,
    "/organization/update-team",
    { teamId: inviteTeamId, data: { name: "Invite Team Updated", organizationId } },
    owner.cookie,
  );
  expect(updatedTeam.status).toBe(200);
  expect(((await updatedTeam.json()) as { name?: string }).name).toBe("Invite Team Updated");

  const listTeams = await getJson(s.a, origin, `/organization/list-teams?organizationId=${organizationId}`, owner.cookie);
  expect(listTeams.status).toBe(200);
  expect(((await listTeams.json()) as Array<{ id: string }>).map((t) => t.id)).toContain(inviteTeamId);

  // Add/remove team members via explicit organizationId.
  const addedAdmin = await s.a.direct("organization.direct.addMember", {
    body: { organizationId, userId: admin.userId, role: "admin" },
  });
  expect((envelopeValue(addedAdmin) as { role?: string }).role).toBe("admin");
  const addTeamMemberRes = await postJson(
    s.a,
    origin,
    "/organization/add-team-member",
    { teamId: inviteTeamId, userId: admin.userId, organizationId },
    owner.cookie,
  );
  expect(addTeamMemberRes.status).toBe(200);
  expect(((await addTeamMemberRes.json()) as { userId?: string }).userId).toBe(admin.userId);
  const adminTeams = await getJson(s.a, origin, "/organization/list-user-teams?organizationId=" + organizationId, admin.cookie);
  expect(((await adminTeams.json()) as Array<{ id: string }>).map((t) => t.id)).toContain(inviteTeamId);
  const listTeamMembersRes = await getJson(
    s.a,
    origin,
    `/organization/list-team-members?teamId=${inviteTeamId}`,
    admin.cookie,
  );
  expect(listTeamMembersRes.status).toBe(200);
  expect(((await listTeamMembersRes.json()) as Array<{ userId: string }>).some((m) => m.userId === admin.userId)).toBe(true);
  const removeTeamMemberRes = await postJson(
    s.a,
    origin,
    "/organization/remove-team-member",
    { teamId: inviteTeamId, userId: admin.userId, organizationId },
    owner.cookie,
  );
  expect(removeTeamMemberRes.status).toBe(200);
  expect(((await removeTeamMemberRes.json()) as { message?: string }).message).toBe("Team member removed successfully.");

  // Dynamic role CRUD, validation, escalation and limits.
  const roleCreate = await postJson(
    s.a,
    origin,
    "/organization/create-role",
    { organizationId, role: "  Team-Maker  ", permission: { team: ["create"] } },
    owner.cookie,
  );
  expect(roleCreate.status).toBe(200);
  const roleCreateBody = (await roleCreate.json()) as {
    success?: boolean;
    roleData?: { id: string; role: string; permission?: unknown };
    statements?: unknown;
  };
  expect(roleCreateBody.success).toBe(true);
  expect(roleCreateBody.roleData?.role).toBe("team-maker");
  expect(roleCreateBody.roleData?.permission).toEqual({ team: ["create"] });
  expect(roleCreateBody.statements).toEqual({ team: ["create"] });
  const teamMakerRoleId = String(roleCreateBody.roleData?.id);

  const predefinedRole = await postJson(
    s.a,
    origin,
    "/organization/create-role",
    { organizationId, role: "admin", permission: { team: ["create"] } },
    owner.cookie,
  );
  expect(predefinedRole.status).toBe(400);
  expect(((await predefinedRole.json()) as { code?: string }).code).toBe("ROLE_NAME_IS_ALREADY_TAKEN");

  for (const invalidName of ["auditor,owner", ",owner", "owner,", ",", " ", ""]) {
    const invalid = await postJson(
      s.a,
      origin,
      "/organization/create-role",
      { organizationId, role: invalidName, permission: { team: ["create"] } },
      owner.cookie,
    );
    expect(invalid.status, invalidName).toBe(400);
    expect(((await invalid.json()) as { code?: string }).code).toBe("INVALID_ROLE_NAME");
  }

  const invalidResource = await postJson(
    s.a,
    origin,
    "/organization/create-role",
    { organizationId, role: "bad-resource", permission: { ghost: ["read"] } },
    owner.cookie,
  );
  expect(invalidResource.status).toBe(400);
  expect(((await invalidResource.json()) as { code?: string }).code).toBe("INVALID_RESOURCE");

  const escalated = await postJson(
    s.a,
    origin,
    "/organization/create-role",
    {
      organizationId,
      role: "escalated",
      permission: { sales: ["create", "delete", "create", "update", "read"] },
    },
    admin.cookie,
  );
  expect(escalated.status).toBe(403);
  const escalatedBody = (await escalated.json()) as { code?: string; missingPermissions?: string[] };
  expect(escalatedBody.code).toBe("YOU_ARE_NOT_ALLOWED_TO_CREATE_A_ROLE");
  expect(escalatedBody.missingPermissions).toEqual(["sales:delete", "sales:update"]);

  const editorCreate = await postJson(
    s.a,
    origin,
    "/organization/create-role",
    { organizationId, role: "ops-reader", permission: { project: ["read"] } },
    owner.cookie,
  );
  expect(editorCreate.status).toBe(200);
  const editorId = String(((await editorCreate.json()) as { roleData?: { id?: string } }).roleData?.id);
  const malformedUpdateRole = await s.a.request("/organization/update-role", {
    method: "POST",
    credentials: "omit",
    headers: { "content-type": "application/json", origin },
    body: "{",
  });
  expect(malformedUpdateRole.status).toBe(400);
  const malformedUpdateRoleBody = (await malformedUpdateRole.json()) as { code?: string };
  expect(["invalid_input", "BAD_REQUEST"]).toContain(
    malformedUpdateRoleBody.code ?? "",
  );
  const listRoles = await getJson(s.a, origin, `/organization/list-roles?organizationId=${organizationId}`, admin.cookie);
  expect(listRoles.status).toBe(200);
  const listedRoles = (await listRoles.json()) as Array<{ id: string; role: string; permission?: unknown }>;
  expect(listedRoles.find((r) => r.id === teamMakerRoleId)?.permission).toEqual({ team: ["create"] });
  const getRole = await getJson(s.a, origin, `/organization/get-role?organizationId=${organizationId}&roleName=ops-reader`, admin.cookie);
  expect(getRole.status).toBe(200);
  expect(((await getRole.json()) as { id?: string }).id).toBe(editorId);
  const updateRole = await postJson(
    s.a,
    origin,
    "/organization/update-role",
    {
      organizationId,
      roleId: editorId,
      data: { roleName: "ops-editor", permission: { project: ["read", "update"] }, ignored: "x" },
    },
    owner.cookie,
  );
  expect(updateRole.status).toBe(200);
  const updateRoleBody = (await updateRole.json()) as { success?: boolean; roleData?: { role?: string; permission?: unknown } };
  expect(updateRoleBody.success).toBe(true);
  expect(updateRoleBody.roleData?.role).toBe("ops-editor");
  expect(updateRoleBody.roleData?.permission).toEqual({ project: ["read", "update"] });
  const renameOnly = await postJson(
    s.a,
    origin,
    "/organization/update-role",
    { organizationId, roleId: editorId, data: { roleName: "ops-editor-2" } },
    owner.cookie,
  );
  expect(renameOnly.status).toBe(200);
  const renameOnlyBody = (await renameOnly.json()) as {
    roleData?: { role?: string; permission?: unknown };
  };
  expect(renameOnlyBody.roleData?.role).toBe("ops-editor-2");
  expect(renameOnlyBody.roleData?.permission).toEqual({ project: ["read", "update"] });
  const deleteRole = await postJson(
    s.a,
    origin,
    "/organization/delete-role",
    { organizationId, roleName: "ops-editor-2" },
    owner.cookie,
  );
  expect(deleteRole.status).toBe(200);
  expect(await deleteRole.json()).toEqual({ success: true });
  const deleteMissingRole = await postJson(
    s.a,
    origin,
    "/organization/delete-role",
    { organizationId, roleName: "missing-role" },
    owner.cookie,
  );
  expect(deleteMissingRole.status).toBe(400);
  expect(((await deleteMissingRole.json()) as { code?: string }).code).toBe("ROLE_NOT_FOUND");
  const deletePredefined = await postJson(
    s.a,
    origin,
    "/organization/delete-role",
    { organizationId, roleName: "admin" },
    owner.cookie,
  );
  expect(deletePredefined.status).toBe(400);
  expect(((await deletePredefined.json()) as { code?: string }).code).toBe("CANNOT_DELETE_A_PRE_DEFINED_ROLE");

  const facadeRoles = envelopeValue(
    await s.a.direct("organization.facade.listOrgRoles", {
      cookie: owner.cookie,
      query: { organizationId },
    }),
  ) as Array<{ role?: string }>;
  expect(facadeRoles.some((r) => r.role === "team-maker")).toBe(true);

  // Invitation team assignment, accept, active team selection and cleanup.
  const invite = await postJson(
    s.a,
    origin,
    "/organization/invite-member",
    { organizationId, email: b.email, role: "member", teamId: inviteTeamId },
    owner.cookie,
  );
  expect(invite.status).toBe(200);
  const inviteBody = (await invite.json()) as { id: string; teamId?: string | null };
  expect(inviteBody.teamId).toBe(inviteTeamId);
  const accept = await s.b.post("/organization/accept-invitation", { invitationId: inviteBody.id });
  expect(accept.status).toBe(200);
  const acceptBody = (await accept.json()) as { invitation?: { teamId?: string | null }; member?: { userId?: string } };
  expect(acceptBody.invitation?.teamId).toBe(inviteTeamId);
  expect(acceptBody.member?.userId).toBe(b.userId);
  const bSetActive = await s.b.post("/organization/set-active", { organizationId });
  expect(bSetActive.status).toBe(200);
  const bTeams = await s.b.get("/organization/list-user-teams");
  expect(bTeams.status).toBe(200);
  expect(((await bTeams.json()) as Array<{ id: string }>).map((t) => t.id)).toContain(inviteTeamId);
  const bTeamMembers = await s.b.get(`/organization/list-team-members?teamId=${inviteTeamId}`);
  expect(bTeamMembers.status).toBe(200);
  expect(((await bTeamMembers.json()) as Array<{ userId: string }>).some((m) => m.userId === b.userId)).toBe(true);
  const setActiveTeamRes = await s.b.post("/organization/set-active-team", { teamId: inviteTeamId });
  expect(setActiveTeamRes.status).toBe(200);
  expect(((await setActiveTeamRes.json()) as { id?: string }).id).toBe(inviteTeamId);
  expect(setActiveTeamRes.headers.getSetCookie().some((entry) => entry.startsWith("better-auth.session_token="))).toBe(true);
  expect(setActiveTeamRes.headers.getSetCookie().some((entry) => entry.startsWith("better-auth.session_data="))).toBe(true);
  const bSession = await s.b.get("/get-session");
  expect(((await bSession.json()) as { session?: { activeTeamId?: string } }).session?.activeTeamId).toBe(inviteTeamId);
  const acceptSessionRows = await rowsFor(s, "session", `"userId" = '${b.userId}'`);
  expect(acceptSessionRows[0]!.activeTeamId).toBe(inviteTeamId);
  expect(accept.headers.getSetCookie().some((entry) => entry.startsWith("better-auth.session_token="))).toBe(true);

  // Dynamic role permissions merge with pre-defined member role statements per request.
  const memberExtraId = `member-extra-${randomBytes(6).toString("hex")}`;
  await s.db.query(
    'INSERT INTO "organizationRole" ("id", "organizationId", "role", "permission", "createdAt") VALUES ($1, $2, $3, $4, now())',
    [memberExtraId, organizationId, "member", JSON.stringify({ team: ["create"] })],
  );
  const mergedPermission = await s.b.post("/organization/has-permission", {
    permissions: { team: ["create"] },
  });
  expect(((await mergedPermission.json()) as { success?: boolean }).success).toBe(true);
  const mergedBuiltin = await s.b.post("/organization/has-permission", {
    permissions: { ac: ["read"] },
  });
  expect(((await mergedBuiltin.json()) as { success?: boolean }).success).toBe(true);
  await s.db.query('DELETE FROM "organizationRole" WHERE "id" = $1', [memberExtraId]);
  const mergedRemoved = await s.b.post("/organization/has-permission", {
    permissions: { team: ["create"] },
  });
  expect(((await mergedRemoved.json()) as { success?: boolean }).success).toBe(false);

  // Grant dynamic role to B, confirm initial access, then demote via owner on A.
  const bMemberRows = await rowsFor(
    s,
    "member",
    `"organizationId" = '${organizationId}' AND "userId" = '${b.userId}'`,
  );
  const bMemberId = String(bMemberRows[0]!.id);
  const grant = await postJson(
    s.a,
    origin,
    "/organization/update-member-role",
    { organizationId, memberId: bMemberId, role: "team-maker" },
    owner.cookie,
  );
  expect(grant.status).toBe(200);
  const assignedDelete = await postJson(
    s.a,
    origin,
    "/organization/delete-role",
    { organizationId, roleName: "team-maker" },
    owner.cookie,
  );
  expect(assignedDelete.status).toBe(400);
  expect(((await assignedDelete.json()) as { code?: string }).code).toBe("ROLE_IS_ASSIGNED_TO_MEMBERS");
  const grantedPermission = await s.b.post("/organization/has-permission", {
    permissions: { team: ["create"] },
  });
  expect(grantedPermission.status).toBe(200);
  expect(((await grantedPermission.json()) as { success?: boolean }).success).toBe(true);
  const createdByB = await s.b.post("/organization/create-team", { name: "Ops" });
  expect(createdByB.ok).toBe(true);
  const opsTeamId = String(((await createdByB.json()) as { id?: string }).id);

  const demote = await postJson(
    s.a,
    origin,
    "/organization/update-member-role",
    { organizationId, memberId: bMemberId, role: "member" },
    owner.cookie,
  );
  expect(demote.status).toBe(200);

  const body = {permissions:{team:["create"]}}
  expect(((await (await s.b.post("/organization/has-permission",body)).json()) as { success?: boolean }).success).toBe(false)
  expect((await s.b.post("/organization/create-team",{name:"Ops"})).ok).toBe(false)

  const brokenRoleId = `broken-role-${randomBytes(6).toString("hex")}`;
  await s.db.query(
    'INSERT INTO "organizationRole" ("id", "organizationId", "role", "permission", "createdAt") VALUES ($1, $2, $3, $4, now())',
    [brokenRoleId, organizationId, "broken-role", "not-json"],
  );
  const brokenPermission = await postJson(
    s.a,
    origin,
    "/organization/has-permission",
    { organizationId, permissions: { team: ["create"] } },
    owner.cookie,
  );
  expect(brokenPermission.status).toBe(500);
  const brokenList = await getJson(s.a, origin, `/organization/list-roles?organizationId=${organizationId}`, owner.cookie);
  expect(brokenList.status).toBe(500);
  const brokenGet = await getJson(
    s.a,
    origin,
    `/organization/get-role?organizationId=${organizationId}&roleName=broken-role`,
    owner.cookie,
  );
  expect(brokenGet.status).toBe(500);
  const brokenUpdate = await postJson(
    s.a,
    origin,
    "/organization/update-role",
    { organizationId, roleName: "broken-role", data: { roleName: "renamed-broken" } },
    owner.cookie,
  );
  expect(brokenUpdate.status).toBe(500);
  const brokenDelete = await postJson(
    s.a,
    origin,
    "/organization/delete-role",
    { organizationId, roleName: "broken-role" },
    owner.cookie,
  );
  expect(brokenDelete.status).toBe(500);
  await s.db.query('DELETE FROM "organizationRole" WHERE "id" = $1', [brokenRoleId]);
  const emptyRoleId = `empty-role-${randomBytes(6).toString("hex")}`;
  await s.db.query(
    'INSERT INTO "organizationRole" ("id", "organizationId", "role", "permission", "createdAt") VALUES ($1, $2, $3, $4, now())',
    [emptyRoleId, organizationId, "empty-role", ""],
  );
  const emptyList = await getJson(s.a, origin, `/organization/list-roles?organizationId=${organizationId}`, owner.cookie);
  expect(emptyList.status).toBe(500);
  const emptyGet = await getJson(
    s.a,
    origin,
    `/organization/get-role?organizationId=${organizationId}&roleName=empty-role`,
    owner.cookie,
  );
  expect(emptyGet.status).toBe(500);
  const emptyUpdate = await postJson(
    s.a,
    origin,
    "/organization/update-role",
    { organizationId, roleName: "empty-role", data: { roleName: "renamed-empty" } },
    owner.cookie,
  );
  expect(emptyUpdate.status).toBe(500);
  const emptyDelete = await postJson(
    s.a,
    origin,
    "/organization/delete-role",
    { organizationId, roleName: "empty-role" },
    owner.cookie,
  );
  expect(emptyDelete.status).toBe(500);
  await s.db.query('DELETE FROM "organizationRole" WHERE "id" = $1', [emptyRoleId]);
  const ownerOtherTeams = await getJson(s.a, origin, `/organization/list-user-teams?userId=${admin.userId}`, owner.cookie);
  expect(ownerOtherTeams.status).toBe(200);
  const memberOtherTeams = await s.b.get(`/organization/list-user-teams?userId=${admin.userId}`);
  expect(memberOtherTeams.status).toBe(403);
  expect(((await memberOtherTeams.json()) as { code?: string }).code).toBe("YOU_ARE_NOT_ALLOWED_TO_UPDATE_THIS_MEMBER");

  // Team member removal and cleanup on organization membership removal.
  const bTeamRemove = await postJson(
    s.a,
    origin,
    "/organization/remove-team-member",
    { teamId: inviteTeamId, userId: b.userId, organizationId },
    owner.cookie,
  );
  expect(bTeamRemove.status).toBe(200);
  const addBDefault = await postJson(
    s.a,
    origin,
    "/organization/add-team-member",
    { teamId: defaultTeamId, userId: b.userId, organizationId },
    owner.cookie,
  );
  expect(addBDefault.status).toBe(200);
  const removeB = await postJson(
    s.a,
    origin,
    "/organization/remove-member",
    { organizationId, memberIdOrEmail: bMemberId },
    owner.cookie,
  );
  expect(removeB.status).toBe(200);
  expect(
    await rowsFor(s, "teamMember", `"teamId" = '${defaultTeamId}' AND "userId" = '${b.userId}'`),
  ).toHaveLength(0);

  // Multi-team invitation accept does not select an active team; leave cleans teams.
  const c = await signUpVerifiedUser(s, s.a, "teams-multi");
  const multiInvite = await postJson(
    s.a,
    origin,
    "/organization/invite-member",
    { organizationId, email: c.email, role: "member", teamId: [defaultTeamId, inviteTeamId] },
    owner.cookie,
  );
  expect(multiInvite.status).toBe(200);
  const multiInviteBody = (await multiInvite.json()) as { id?: string; teamId?: string };
  expect(multiInviteBody.teamId).toBe(`${defaultTeamId},${inviteTeamId}`);
  const multiAccept = await postJson(
    s.a,
    origin,
    "/organization/accept-invitation",
    { invitationId: multiInviteBody.id },
    c.cookie,
  );
  expect(multiAccept.status).toBe(200);
  const cTeamRows = await rowsFor(s, "teamMember", `"userId" = '${c.userId}'`);
  expect(cTeamRows).toHaveLength(2);
  const cSessionRows = await rowsFor(s, "session", `"userId" = '${c.userId}'`);
  expect(cSessionRows[0]!.activeTeamId).toBeNull();
  const cLeave = await postJson(
    s.a,
    origin,
    "/organization/leave",
    { organizationId },
    c.cookie,
  );
  expect(cLeave.status).toBe(200);
  expect(await rowsFor(s, "teamMember", `"userId" = '${c.userId}'`)).toHaveLength(0);

  // Foreign team IDs are rejected across endpoints.
  const secondOrgRes = await postJson(
    s.a,
    origin,
    "/organization/create",
    { name: "Foreign Org", slug: "foreign-org" },
    owner.cookie,
  );
  expect(secondOrgRes.status).toBe(200);
  const secondOrgId = String(((await secondOrgRes.json()) as { id?: string }).id);
  const foreignTeamRes = await postJson(
    s.a,
    origin,
    "/organization/create-team",
    { name: "Foreign Team", organizationId: secondOrgId },
    owner.cookie,
  );
  expect(foreignTeamRes.status).toBe(200);
  const foreignTeamId = String(((await foreignTeamRes.json()) as { id?: string }).id);
  const backActive = await postJson(
    s.a,
    origin,
    "/organization/set-active",
    { organizationId },
    owner.cookie,
  );
  expect(backActive.status).toBe(200);
  const foreignActive = await postJson(
    s.a,
    origin,
    "/organization/set-active-team",
    { teamId: foreignTeamId },
    owner.cookie,
  );
  expect(foreignActive.status).toBe(400);
  expect(((await foreignActive.json()) as { code?: string }).code).toBe("TEAM_NOT_FOUND");
  const foreignAdd = await postJson(
    s.a,
    origin,
    "/organization/add-team-member",
    { teamId: foreignTeamId, userId: admin.userId, organizationId },
    owner.cookie,
  );
  expect(foreignAdd.status).toBe(400);
  expect(((await foreignAdd.json()) as { code?: string }).code).toBe("TEAM_NOT_FOUND");
  const foreignInvite = await postJson(
    s.a,
    origin,
    "/organization/invite-member",
    { organizationId, email: "foreign-invitee@example.test", role: "member", teamId: foreignTeamId },
    owner.cookie,
  );
  expect(foreignInvite.status).toBe(400);
  expect(((await foreignInvite.json()) as { code?: string }).code).toBe("TEAM_NOT_FOUND");
  const commaTeamId = `team,${randomBytes(4).toString("hex")}`;
  await s.db.query(
    'INSERT INTO "team" ("id", "name", "memberCount", "organizationId", "createdAt", "updatedAt") VALUES ($1, $2, 0, $3, now(), now())',
    [commaTeamId, "Comma Team", organizationId],
  );
  const commaInvite = await postJson(
    s.a,
    origin,
    "/organization/invite-member",
    { organizationId, email: "comma-invitee@example.test", role: "member", teamId: commaTeamId },
    owner.cookie,
  );
  expect(commaInvite.status).toBe(400);
  expect(((await commaInvite.json()) as { code?: string }).code).toBe("INVALID_TEAM_ID");
  await s.db.query('DELETE FROM "team" WHERE "id" = $1', [commaTeamId]);
  const foreignInvitee = await signUpVerifiedUser(s, s.a, "foreign-invitee");
  const staleForeignInvite = await postJson(
    s.a,
    origin,
    "/organization/invite-member",
    { organizationId, email: foreignInvitee.email, role: "member", teamId: inviteTeamId },
    owner.cookie,
  );
  expect(staleForeignInvite.status).toBe(200);
  const staleForeignId = String(((await staleForeignInvite.json()) as { id?: string }).id);
  await s.db.query('UPDATE "invitation" SET "teamId" = $1 WHERE "id" = $2', [foreignTeamId, staleForeignId]);
  const staleForeignAccept = await postJson(
    s.a,
    origin,
    "/organization/accept-invitation",
    { invitationId: staleForeignId },
    foreignInvitee.cookie,
  );
  expect(staleForeignAccept.status).toBe(400);
  expect(((await staleForeignAccept.json()) as { code?: string }).code).toBe("TEAM_NOT_FOUND");
  expect((await rowsFor(s, "invitation", `"id" = '${staleForeignId}'`))[0]!.status).toBe("pending");

  // removeTeam strips teamId from pending invitations and deleteOrganization cascades rows.
  const pendingInvite = await postJson(
    s.a,
    origin,
    "/organization/invite-member",
    { organizationId, email: "cleanup-invitee@example.test", role: "member", teamId: inviteTeamId },
    owner.cookie,
  );
  expect(pendingInvite.status).toBe(200);
  const pendingId = String(((await pendingInvite.json()) as { id?: string }).id);
  const multiPending = await postJson(
    s.a,
    origin,
    "/organization/invite-member",
    { organizationId, email: "cleanup-multi@example.test", role: "member", teamId: [opsTeamId, inviteTeamId] },
    owner.cookie,
  );
  expect(multiPending.status).toBe(200);
  const multiPendingId = String(((await multiPending.json()) as { id?: string }).id);
  const removedInviteTeam = await postJson(
    s.a,
    origin,
    "/organization/remove-team",
    { teamId: inviteTeamId, organizationId },
    owner.cookie,
  );
  expect(removedInviteTeam.status).toBe(200);
  expect(((await removedInviteTeam.json()) as { message?: string }).message).toBe("Team removed successfully.");
  const pendingRows = await rowsFor(s, "invitation", `"id" = '${pendingId}'`);
  expect(pendingRows[0]!.teamId).toBeNull();
  const multiPendingRows = await rowsFor(s, "invitation", `"id" = '${multiPendingId}'`);
  expect(multiPendingRows[0]!.teamId).toBe(opsTeamId);
  const removedOpsTeam = await postJson(
    s.a,
    origin,
    "/organization/remove-team",
    { teamId: opsTeamId, organizationId },
    owner.cookie,
  );
  expect(removedOpsTeam.status).toBe(200);
  const multiPendingRowsAfter = await rowsFor(s, "invitation", `"id" = '${multiPendingId}'`);
  expect(multiPendingRowsAfter[0]!.teamId).toBeNull();
  expect(opsTeamId).toBeTruthy();
  const deleteOrg = await postJson(
    s.a,
    origin,
    "/organization/delete",
    { organizationId },
    owner.cookie,
  );
  expect(deleteOrg.status).toBe(200);
  expect(await rowsFor(s, "team", `"organizationId" = '${organizationId}'`)).toHaveLength(0);
  expect(
    await rowsFor(
      s,
      "teamMember",
      `"teamId" IN ('${defaultTeamId}', '${opsTeamId}', '${inviteTeamId}')`,
    ),
  ).toHaveLength(0);
  expect(await rowsFor(s, "organizationRole", `"organizationId" = '${organizationId}'`)).toHaveLength(0);
});

it("teams limits, membership capacity and dynamic role limits", async () => {
  await runPair(teamsLimitsProfile, async (s) => {
    await clearTables(s);
    const origin = s.profile.origin;
    const owner = await signUpVerifiedUser(s, s.a, "limits-owner");
    const first = await signUpVerifiedUser(s, s.a, "limits-first");
    const second = await signUpVerifiedUser(s, s.a, "limits-second");
    const created = await postJson(
      s.a,
      origin,
      "/organization/create",
      { name: "Limits Org", slug: "limits-org" },
      owner.cookie,
    );
    expect(created.status).toBe(200);
    const organizationId = String(((await created.json()) as { id?: string }).id);
    // defaultTeam disabled
    expect(await rowsFor(s, "team", `"organizationId" = '${organizationId}'`)).toHaveLength(0);

    const teamA = await postJson(s.a, origin, "/organization/create-team", { name: "Team A", organizationId }, owner.cookie);
    const teamB = await postJson(s.a, origin, "/organization/create-team", { name: "Team B", organizationId }, owner.cookie);
    expect(teamA.status).toBe(200);
    expect(teamB.status).toBe(200);
    const teamAId = String(((await teamA.json()) as { id?: string }).id);
    const teamBId = String(((await teamB.json()) as { id?: string }).id);
    const teamC = await postJson(s.a, origin, "/organization/create-team", { name: "Team C", organizationId }, owner.cookie);
    expect(teamC.status).toBe(400);
    expect(((await teamC.json()) as { code?: string }).code).toBe("YOU_HAVE_REACHED_THE_MAXIMUM_NUMBER_OF_TEAMS");

    // max roles per organization = 1
    const role1 = await postJson(
      s.a,
      origin,
      "/organization/create-role",
      { organizationId, role: "role-one", permission: { team: ["create"] } },
      owner.cookie,
    );
    expect(role1.status).toBe(200);
    const role2 = await postJson(
      s.a,
      origin,
      "/organization/create-role",
      { organizationId, role: "role-two", permission: { team: ["create"] } },
      owner.cookie,
    );
    expect(role2.status).toBe(400);
    expect(((await role2.json()) as { code?: string }).code).toBe("TOO_MANY_ROLES");
    const deleteRole1 = await postJson(
      s.a,
      origin,
      "/organization/delete-role",
      { organizationId, roleName: "role-one" },
      owner.cookie,
    );
    expect(deleteRole1.status).toBe(200);
    const role2Retry = await postJson(
      s.a,
      origin,
      "/organization/create-role",
      { organizationId, role: "role-two", permission: { team: ["create"] } },
      owner.cookie,
    );
    expect(role2Retry.status).toBe(200);

    // membership capacity = 1 per team; trusted addMember with teamId assigns the team.
    const addFirst = (await s.a.direct("organization.direct.addMember", {
      body: { organizationId, userId: first.userId, role: "member", teamId: teamAId },
    })) as { ok: boolean; value?: { role?: string } };
    expect(addFirst.ok).toBe(true);
    expect(addFirst.value?.role).toBe("member");
    expect(
      await rowsFor(s, "teamMember", `"teamId" = '${teamAId}' AND "userId" = '${first.userId}'`),
    ).toHaveLength(1);
    const addSecondMember = await s.a.direct("organization.direct.addMember", {
      body: { organizationId, userId: second.userId, role: "member" },
    });
    expect((envelopeValue(addSecondMember) as { role?: string }).role).toBe("member");
    const addSecond = await postJson(
      s.a,
      origin,
      "/organization/add-team-member",
      { teamId: teamAId, userId: second.userId, organizationId },
      owner.cookie,
    );
    expect(addSecond.status).toBe(403);
    expect(((await addSecond.json()) as { code?: string }).code).toBe("TEAM_MEMBER_LIMIT_REACHED");

    // active team deletion guard and last-team guard
    const addOwnerB = await postJson(
      s.a,
      origin,
      "/organization/add-team-member",
      { teamId: teamBId, userId: owner.userId, organizationId },
      owner.cookie,
    );
    expect(addOwnerB.status).toBe(200);
    const setActiveB = await postJson(
      s.a,
      origin,
      "/organization/set-active-team",
      { teamId: teamBId },
      owner.cookie,
    );
    expect(setActiveB.status).toBe(200);
    const removeActive = await postJson(
      s.a,
      origin,
      "/organization/remove-team",
      { teamId: teamBId, organizationId },
      owner.cookie,
    );
    expect(removeActive.status).toBe(403);
    expect(((await removeActive.json()) as { code?: string }).code).toBe("YOU_ARE_NOT_ALLOWED_TO_DELETE_THIS_TEAM");
    const unsetActive = await postJson(
      s.a,
      origin,
      "/organization/set-active-team",
      { teamId: null },
      owner.cookie,
    );
    expect(unsetActive.status).toBe(200);
    expect(await unsetActive.json()).toBeNull();
    const removeB = await postJson(
      s.a,
      origin,
      "/organization/remove-team",
      { teamId: teamBId, organizationId },
      owner.cookie,
    );
    expect(removeB.status).toBe(200);
    const removeLast = await postJson(
      s.a,
      origin,
      "/organization/remove-team",
      { teamId: teamAId, organizationId },
      owner.cookie,
    );
    expect(removeLast.status).toBe(400);
    expect(((await removeLast.json()) as { code?: string }).code).toBe("UNABLE_TO_REMOVE_LAST_TEAM");

    // Invitation team capacity checked at creation and acceptance; failed accept releases claim.
    const invite = await postJson(
      s.a,
      origin,
      "/organization/invite-member",
      { organizationId, email: "capacity-invitee@example.test", role: "member", teamId: teamAId },
      owner.cookie,
    );
    expect(invite.status).toBe(403);
    expect(((await invite.json()) as { code?: string }).code).toBe("TEAM_MEMBER_LIMIT_REACHED");
    const capacityUser = await signUpVerifiedUser(s, s.a, "limits-capacity");
    const teamCapacity = await postJson(s.a, origin, "/organization/create-team", { name: "Team Capacity", organizationId }, owner.cookie);
    expect(teamCapacity.status).toBe(200);
    const teamCId = String(((await teamCapacity.json()) as { id?: string }).id);
    const capacityInvite = await postJson(
      s.a,
      origin,
      "/organization/invite-member",
      { organizationId, email: capacityUser.email, role: "member", teamId: teamCId },
      owner.cookie,
    );
    expect(capacityInvite.status).toBe(200);
    const capacityInviteId = String(((await capacityInvite.json()) as { id?: string }).id);
    const fillC = await postJson(
      s.a,
      origin,
      "/organization/add-team-member",
      { teamId: teamCId, userId: first.userId, organizationId },
      owner.cookie,
    );
    expect(fillC.status).toBe(200);
    const addMemberFull = (await s.a.direct("organization.direct.addMember", {
      body: { organizationId, userId: capacityUser.userId, role: "member", teamId: teamCId },
    })) as { ok: boolean; status: number; code?: string };
    expect(addMemberFull).toMatchObject({
      ok: false,
      status: 403,
      code: "TEAM_MEMBER_LIMIT_REACHED",
    });
    expect(
      await rowsFor(s, "member", `"organizationId" = '${organizationId}' AND "userId" = '${capacityUser.userId}'`),
    ).toHaveLength(0);
    const capacityAccept = await postJson(
      s.a,
      origin,
      "/organization/accept-invitation",
      { invitationId: capacityInviteId },
      capacityUser.cookie,
    );
    expect(capacityAccept.status).toBe(403);
    expect(((await capacityAccept.json()) as { code?: string }).code).toBe("TEAM_MEMBER_LIMIT_REACHED");
    expect((await rowsFor(s, "invitation", `"id" = '${capacityInviteId}'`))[0]!.status).toBe("pending");
    expect(
      await rowsFor(s, "member", `"organizationId" = '${organizationId}' AND "userId" = '${capacityUser.userId}'`),
    ).toHaveLength(0);
  });
}, { timeout: 600_000 });

it("teams hooks effects, veto and allow removing all teams", async () => {
  await runPair(teamsHooksProfile, async (s) => {
    await clearTables(s);
    const origin = s.profile.origin;
    const owner = await signUpVerifiedUser(s, s.a, "hooks-owner");
    const member = await signUpVerifiedUser(s, s.a, "hooks-member");
    const created = await postJson(
      s.a,
      origin,
      "/organization/create",
      { name: "Hooks Org", slug: "hooks-org" },
      owner.cookie,
    );
    expect(created.status).toBe(200);
    const organizationId = String(((await created.json()) as { id?: string }).id);
    await s.a.direct("organization.direct.addMember", {
      body: { organizationId, userId: member.userId, role: "member" },
    });
    const team = await postJson(
      s.a,
      origin,
      "/organization/create-team",
      { name: "Hooks Team", organizationId },
      owner.cookie,
    );
    expect(team.status).toBe(200);
    const teamId = String(((await team.json()) as { id?: string }).id);
    const updated = await postJson(
      s.a,
      origin,
      "/organization/update-team",
      { teamId, data: { name: "Hooks Team 2" } },
      owner.cookie,
    );
    expect(updated.status).toBe(200);
    const added = await postJson(
      s.a,
      origin,
      "/organization/add-team-member",
      { teamId, userId: member.userId, organizationId },
      owner.cookie,
    );
    expect(added.status).toBe(200);
    const removedMember = await postJson(
      s.a,
      origin,
      "/organization/remove-team-member",
      { teamId, userId: member.userId, organizationId },
      owner.cookie,
    );
    expect(removedMember.status).toBe(200);
    // Unset active team so the default team can be deleted with allowRemovingAllTeams.
    const unset = await postJson(s.a, origin, "/organization/set-active-team", { teamId: null }, owner.cookie);
    expect(unset.status).toBe(200);
    const defaultTeams = await rowsFor(s, "team", `"organizationId" = '${organizationId}'`);
    for (const row of defaultTeams) {
      const response = await postJson(
        s.a,
        origin,
        "/organization/remove-team",
        { teamId: String(row.id), organizationId },
        owner.cookie,
      );
      expect(response.status).toBe(200);
    }
    if (sideEmitsEffects(s, s.a)) {
      const trace = await waitForHookTrace(s, (candidate) =>
        candidate.effects.hooks.filter(
          (hook) => hook.peer === "a" && hook.name === TEAMS_AFTER_DELETE_HOOK,
        ).length >= 2,
      );
      const hooks = trace.effects.hooks.filter((hook) => hook.peer === "a");
      expect(hooks.map((hook) => hook.name)).toEqual([
        TEAMS_BEFORE_CREATE_HOOK,
        TEAMS_AFTER_CREATE_HOOK,
        TEAMS_BEFORE_CREATE_HOOK,
        TEAMS_AFTER_CREATE_HOOK,
        TEAMS_BEFORE_UPDATE_HOOK,
        TEAMS_AFTER_UPDATE_HOOK,
        TEAMS_BEFORE_ADD_MEMBER_HOOK,
        TEAMS_AFTER_ADD_MEMBER_HOOK,
        TEAMS_BEFORE_REMOVE_MEMBER_HOOK,
        TEAMS_AFTER_REMOVE_MEMBER_HOOK,
        TEAMS_BEFORE_DELETE_HOOK,
        TEAMS_AFTER_DELETE_HOOK,
        TEAMS_BEFORE_DELETE_HOOK,
        TEAMS_AFTER_DELETE_HOOK,
      ]);
      const afterCreates = hooks.filter((hook) => hook.name === TEAMS_AFTER_CREATE_HOOK);
      expect(JSON.stringify(afterCreates[1]?.data)).toContain("Hooks Team");
      const beforeUpdate = hooks.find((hook) => hook.name === TEAMS_BEFORE_UPDATE_HOOK);
      expect(JSON.stringify(beforeUpdate?.data)).toContain("Hooks Team 2");
      const beforeAdd = hooks.find((hook) => hook.name === TEAMS_BEFORE_ADD_MEMBER_HOOK);
      expect(JSON.stringify(beforeAdd?.data)).toContain(member.email);
    }
  });
  await runPair(teamsVetoProfile, async (s) => {
    await clearTables(s);
    const origin = s.profile.origin;
    const owner = await signUpVerifiedUser(s, s.a, "veto-owner");
    const created = await postJson(
      s.a,
      origin,
      "/organization/create",
      { name: "Veto Org", slug: "veto-org" },
      owner.cookie,
    );
    expect(created.status).toBe(200);
    const organizationId = String(((await created.json()) as { id?: string }).id);
    const directVeto = (await s.a.direct("organization.facade.createTeam", {
      cookie: owner.cookie,
      body: { name: TEAMS_VETO_NAME, organizationId },
    })) as { ok: boolean; status: number; code?: string };
    expect(directVeto).toMatchObject({
      ok: false,
      status: 400,
      code: "ORGANIZATION_HOOK_VETOED",
    });
    expect(
      await rowsFor(s, "team", `"organizationId" = '${organizationId}' AND "name" = '${TEAMS_VETO_NAME}'`),
    ).toHaveLength(0);
    if (sideEmitsEffects(s, s.a)) {
      const vetoed = await postJson(
        s.a,
        origin,
        "/organization/create-team",
        { name: TEAMS_VETO_NAME, organizationId },
        owner.cookie,
      );
      expect(vetoed.status).toBe(400);
      expect(((await vetoed.json()) as { code?: string }).code).toBe("ORGANIZATION_HOOK_VETOED");
      expect(
        await rowsFor(s, "team", `"organizationId" = '${organizationId}' AND "name" = '${TEAMS_VETO_NAME}'`),
      ).toHaveLength(0);
    }
  });
}, { timeout: 600_000 });

it("teams conditional disabled siblings omit routes and schema", async () => {
  const teamPaths: Array<[string, string]> = [
    ["POST", "/organization/create-team"],
    ["POST", "/organization/remove-team"],
    ["POST", "/organization/update-team"],
    ["GET", "/organization/list-teams"],
    ["POST", "/organization/set-active-team"],
    ["GET", "/organization/list-user-teams"],
    ["GET", "/organization/list-team-members"],
    ["POST", "/organization/add-team-member"],
    ["POST", "/organization/remove-team-member"],
  ];
  const rolePaths: Array<[string, string]> = [
    ["POST", "/organization/create-role"],
    ["POST", "/organization/delete-role"],
    ["GET", "/organization/list-roles"],
    ["GET", "/organization/get-role"],
    ["POST", "/organization/update-role"],
  ];
  const checkProfile = async (
    profile: typeof teamsProfile,
    expectTeams: boolean,
    expectDynamic: boolean,
  ) => {
    await runPair(profile, async (s) => {
      await clearTables(s);
      const origin = s.profile.origin;
      const owner = await signUpVerifiedUser(s, s.a, profile.id);
      const created = await postJson(
        s.a,
        origin,
        "/organization/create",
        { name: `${profile.id} Org`, slug: `${profile.id}-org` },
        owner.cookie,
      );
      expect(created.status).toBe(200);
      const organizationId = String(((await created.json()) as { id?: string }).id);
      for (const [method, path] of expectTeams ? [] : teamPaths) {
        const response = await s.a.request(path, {
          method,
          credentials: "omit",
          headers: { "content-type": "application/json", cookie: owner.cookie, origin },
          ...(method === "POST" ? { body: "{}" } : {}),
        });
        expect(response.status, `${profile.id} ${method} ${path}`).toBe(404);
      }
      for (const [method, path] of expectDynamic ? [] : rolePaths) {
        const response = await s.a.request(path, {
          method,
          credentials: "omit",
          headers: { "content-type": "application/json", cookie: owner.cookie, origin },
          ...(method === "POST" ? { body: "{}" } : {}),
        });
        expect(response.status, `${profile.id} ${method} ${path}`).toBe(404);
      }
      if (expectTeams) {
        const team = await postJson(
          s.a,
          origin,
          "/organization/create-team",
          { name: "Enabled Team", organizationId },
          owner.cookie,
        );
        expect(team.status).toBe(200);
        const list = await getJson(s.a, origin, "/organization/list-teams", owner.cookie);
        expect(list.status).toBe(200);
      }
      if (expectDynamic) {
        const role = await postJson(
          s.a,
          origin,
          "/organization/create-role",
          { organizationId, role: "sibling-role", permission: { team: ["create"] } },
          owner.cookie,
        );
        expect(role.status).toBe(200);
        const list = await getJson(s.a, origin, "/organization/list-roles", owner.cookie);
        expect(list.status).toBe(200);
      }
      const tables = await s.db.query(
        "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public' ORDER BY table_name",
      );
      const tableNames = (tables.rows as Array<{ table_name: string }>).map((r) => r.table_name);
      expect(tableNames.includes("team")).toBe(expectTeams);
      expect(tableNames.includes("teamMember")).toBe(expectTeams);
      expect(tableNames.includes("organizationRole")).toBe(expectDynamic);
      expect(tableNames).toContain("organization");
      const sessionColumns = await s.db.query(
        "SELECT column_name FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'session'",
      );
      const sessionCols = (sessionColumns.rows as Array<{ column_name: string }>).map((r) => r.column_name);
      expect(sessionCols).toContain("activeOrganizationId");
      expect(sessionCols.includes("activeTeamId")).toBe(expectTeams);
      const invitationColumns = await s.db.query(
        "SELECT column_name FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'invitation'",
      );
      const invitationCols = (invitationColumns.rows as Array<{ column_name: string }>).map((r) => r.column_name);
      expect(invitationCols.includes("teamId")).toBe(expectTeams);
      const fixtureTables = (await s.a.direct("fixture.tables", {})) as string[];
      expect(fixtureTables.includes("team")).toBe(expectTeams);
      expect(fixtureTables.includes("teamMember")).toBe(expectTeams);
      expect(fixtureTables.includes("organizationRole")).toBe(expectDynamic);
    });
  };
  await checkProfile(teamsOffProfile, false, true);
  await checkProfile(dynamicOffProfile, true, false);
  await checkProfile(teamsDisabledProfile, false, false);
}, { timeout: 600_000 });

it("teams mapped schema, additional fields, ID strategies and schema CLI parity", async () => {
  await runPair(teamsMappedProfile, async (s) => {
    await clearTables(s, "auth_alt");
    const origin = s.profile.origin;
    const owner = await signUpVerifiedUser(s, s.a, "mapped-owner", {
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
    const organizationId = String(((await created.json()) as { id?: string }).id);
    expect(organizationId).toMatch(UUID_RE);
    const defaultTeamRows = await rowsFor(s, "app_team", `"team_org_id" = '${organizationId}'`, "auth_alt");
    expect(defaultTeamRows).toHaveLength(1);
    const defaultTeamId = String(defaultTeamRows[0]!.id);
    const team = await postJson(
      s.a,
      origin,
      "/organization/create-team",
      { name: "Mapped Team", organizationId, label: "alpha" },
      owner.cookie,
    );
    expect(team.status).toBe(200);
    const teamBody = (await team.json()) as { id?: string; label?: string };
    expect(teamBody.id).toMatch(UUID_RE);
    expect(teamBody.label).toBe("alpha");
    const teamId = String(teamBody.id);
    const teamRows = await rowsFor(s, "app_team", `"id" = '${teamId}'`, "auth_alt");
    expect(teamRows[0]!.team_name).toBe("Mapped Team");
    expect(teamRows[0]!.team_org_id).toBe(organizationId);
    expect(teamRows[0]!.team_label).toBe("alpha");
    expect(teamRows[0]!.team_member_count).toBe(0);
    const role = await postJson(
      s.a,
      origin,
      "/organization/create-role",
      {
        organizationId,
        role: "mapped-role",
        permission: { team: ["create"] },
        additionalFields: { color: "#fff", ignored: "x" },
      },
      owner.cookie,
    );
    expect(role.status).toBe(200);
    const roleBody = (await role.json()) as { roleData?: { id?: string; color?: string; permission?: unknown } };
    expect(roleBody.roleData?.id).toMatch(UUID_RE);
    expect(roleBody.roleData?.color).toBe("#fff");
    expect(roleBody.roleData?.permission).toEqual({ team: ["create"] });
    const roleRows = await rowsFor(s, "app_organization_role", `"role_org_id" = '${organizationId}'`, "auth_alt");
    expect(roleRows[0]!.role_name).toBe("mapped-role");
    expect(roleRows[0]!.role_color).toBe("#fff");
    expect(String(roleRows[0]!.role_permission)).toContain("team");
    const mappedRoleId = String(roleBody.roleData?.id);
    const updateRoleAdditional = await postJson(
      s.a,
      origin,
      "/organization/update-role",
      { organizationId, roleId: mappedRoleId, data: { color: "#000" } },
      owner.cookie,
    );
    expect(updateRoleAdditional.status).toBe(200);
    const updateRoleAdditionalBody = (await updateRoleAdditional.json()) as {
      roleData?: { color?: string; permission?: unknown };
    };
    expect(updateRoleAdditionalBody.roleData?.color).toBe("#000");
    expect(updateRoleAdditionalBody.roleData?.permission).toEqual({ team: ["create"] });
    const roleRowsAfter = await rowsFor(s, "app_organization_role", `"role_org_id" = '${organizationId}'`, "auth_alt");
    expect(roleRowsAfter[0]!.role_color).toBe("#000");
    // Unknown columns are preserved on updates.
    await s.db.query('ALTER TABLE "auth_alt"."app_team" ADD COLUMN "app_unknown" text DEFAULT \'keep\'');
    const updateTeam = await postJson(
      s.a,
      origin,
      "/organization/update-team",
      { teamId, data: { label: "beta" } },
      owner.cookie,
    );
    expect(updateTeam.status).toBe(200);
    const updatedRows = await rowsFor(s, "app_team", `"id" = '${teamId}'`, "auth_alt");
    expect(updatedRows[0]!.team_label).toBe("beta");
    expect(updatedRows[0]!.app_unknown).toBe("keep");
    const invitation = await postJson(
      s.a,
      origin,
      "/organization/invite-member",
      { organizationId, email: "mapped-invitee@example.test", role: "member", teamId, source: "test" },
      owner.cookie,
    );
    expect(invitation.status).toBe(200);
    const invitationBody = (await invitation.json()) as { id?: string; teamId?: string; source?: string };
    expect(invitationBody.teamId).toBe(teamId);
    expect(invitationBody.source).toBe("test");
    const invitationRows = await rowsFor(s, "app_invitation", `"id" = '${invitationBody.id}'`, "auth_alt");
    expect(invitationRows[0]!.invite_team_id).toBe(teamId);
    expect(invitationRows[0]!.invite_source).toBe("test");
    const addOwner = await postJson(
      s.a,
      origin,
      "/organization/add-team-member",
      { teamId, userId: owner.userId, organizationId },
      owner.cookie,
    );
    expect(addOwner.status).toBe(200);
    const activeTeam = await postJson(
      s.a,
      origin,
      "/organization/set-active-team",
      { teamId },
      owner.cookie,
    );
    expect(activeTeam.status).toBe(200);
    const sessionRows = await rowsFor(s, "app_session", `"user_id" = '${owner.userId}'`, "auth_alt");
    expect(sessionRows[0]!.active_org_id).toBe(organizationId);
    expect(sessionRows[0]!.active_team_id).toBe(teamId);
    expect(defaultTeamId).not.toBe(teamId);

    const schemaTool = await ensureSchemaTool();
    const configPath = join("/tmp/opencode", `teams-schema-${randomBytes(6).toString("hex")}.toml`);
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
  for (const profile of [teamsSerialProfile, teamsConfiguredProfile]) {
    await runPair(profile, async (s) => {
      await clearTables(s);
      const origin = s.profile.origin;
      const owner = await signUpVerifiedUser(s, s.a, profile.id);
      const created = await postJson(
        s.a,
        origin,
        "/organization/create",
        { name: `${profile.id} Org`, slug: `${profile.id}-org` },
        owner.cookie,
      );
      expect(created.status).toBe(200);
      const organizationId = String(((await created.json()) as { id?: string }).id);
      const team = await postJson(
        s.a,
        origin,
        "/organization/create-team",
        { name: "ID Team", organizationId },
        owner.cookie,
      );
      expect(team.status).toBe(200);
      const teamId = String(((await team.json()) as { id?: string }).id);
      const role = await postJson(
        s.a,
        origin,
        "/organization/create-role",
        { organizationId, role: "id-role", permission: { team: ["create"] } },
        owner.cookie,
      );
      expect(role.status).toBe(200);
      const roleId = String(((await role.json()) as { roleData?: { id?: string } }).roleData?.id);
      if (profile.id === "teams-serial") {
        expect(organizationId).toMatch(/^\d+$/);
        expect(teamId).toMatch(/^\d+$/);
        expect(roleId).toMatch(/^\d+$/);
      } else {
        expect(organizationId).toMatch(/^cfg_organization-\d+$/);
        expect(teamId).toMatch(/^cfg_team-\d+$/);
        expect(roleId).toMatch(/^cfg_organizationRole-\d+$/);
      }
      const addOwner = await postJson(
        s.a,
        origin,
        "/organization/add-team-member",
        { teamId, userId: owner.userId, organizationId },
        owner.cookie,
      );
      expect(addOwner.status).toBe(200);
      const memberRows = await rowsFor(s, "teamMember", `"teamId" = '${teamId}'`);
      expect(memberRows).toHaveLength(1);
      expect(memberRows[0]!.membershipKey).toBeTruthy();
      if (profile.id === "teams-serial") {
        expect(String(memberRows[0]!.id)).toMatch(/^\d+$/);
      } else {
        expect(String(memberRows[0]!.id)).toMatch(/^cfg_teamMember-\d+$/);
      }
    });
  }
}, { timeout: 600_000 });

it("validates teams profile, TOML startup, additive migrations and Blood schema creation", async () => {
  expect(() =>
    referenceProfile({
      ...teamsProfile,
      organization: { ...teamsProfile.organization!, unknown: true },
    } as never),
  ).toThrow(/organization/i);
  expect(() =>
    renderBloodHostConfig({
      ...teamsProfile,
      organization: {
        ...teamsProfile.organization!,
        teams: { enabled: false, maximumTeams: 2 },
      },
    } as never),
  ).toThrow(/teams/i);
  expect(() =>
    renderBloodHostConfig({
      ...teamsProfile,
      organization: {
        ...teamsProfile.organization!,
        teams: { enabled: true, defaultTeam: { enabled: true, customCreateDefaultTeam: () => null } },
      },
    } as never),
  ).toThrow(/callback|Unsupported|unknown/i);
  expect(() =>
    renderBloodHostConfig({
      ...teamsProfile,
      organization: {
        ...teamsProfile.organization!,
        statements: undefined,
        roles: undefined,
        dynamicAccessControl: { enabled: true },
      },
    } as never),
  ).toThrow(/dynamicAccessControl|statements|roles/i);
  expect(() =>
    renderBloodHostConfig({
      ...teamsProfile,
      organization: {
        ...teamsProfile.organization!,
        teams: { enabled: false },
        schema: {
          team: { modelName: "app_team" },
        },
      },
    } as never),
  ).toThrow(/teams/i);
  expect(() =>
    renderBloodHostConfig({
      ...teamsProfile,
      organization: {
        ...teamsProfile.organization!,
        dynamicAccessControl: { enabled: false },
        schema: {
          organizationRole: { modelName: "app_role" },
        },
      },
    } as never),
  ).toThrow(/dynamicAccessControl/i);
  expect(() =>
    renderBloodHostConfig({
      ...teamsProfile,
      organization: {
        ...teamsProfile.organization!,
        schema: {
          teamMember: { additionalFields: { extra: { type: "string" } } },
        },
      },
    } as never),
  ).toThrow(/teamMember/i);

  const rendered = renderBloodHostConfig(teamsHooksProfile);
  expect(rendered).toContain("teams_enabled = true");
  expect(rendered).toContain("dynamic_access_control_enabled = true");
  expect(rendered).toContain("[[auth.organization.statements]]");
  expect(rendered).toContain("[[auth.organization.role_statements]]");
  expect(rendered).toContain('kind = "beforeCreateTeam"');
  expect(rendered).not.toContain(teamsHooksProfile.keys.secret);
  const standalone = renderBloodHostConfig(teamsHooksProfile, { includeProbeFixtures: false });
  expect(standalone).not.toContain("[[auth.organization.hooks]]");

  const hosts = await ensureBloodHosts();
  const secret = "synthetic-teams-startup-secret-0123456789";
  const dbPassword = "synthetic-teams-db-password";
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
  const runStartup = async (text: string): Promise<{ exitCode: number | null; stderr: string }> => {
    const directory = await mkdtemp("/tmp/opencode/teams-startup-");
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
      label: "teams option without teams enabled",
      text: startupToml([
        "organization = true",
        "",
        "[auth.organization]",
        "teams_maximum_teams = 2",
      ]),
      code: "invalid_config",
    },
    {
      label: "dynamic maximum without dynamic enabled",
      text: startupToml([
        "organization = true",
        "",
        "[auth.organization]",
        "dynamic_maximum_roles_per_organization = 2",
      ]),
      code: "invalid_config",
    },
    {
      label: "dynamic enabled without ac",
      text: startupToml([
        "organization = true",
        "",
        "[auth.organization]",
        "dynamic_access_control_enabled = true",
      ]),
      code: "invalid_config",
    },
    {
      label: "teams max out of range",
      text: startupToml([
        "organization = true",
        "",
        "[auth.organization]",
        "teams_enabled = true",
        "teams_maximum_teams = 1000001",
      ]),
      code: "invalid_config",
    },
    {
      label: "unknown teams key",
      text: startupToml([
        "organization = true",
        "",
        "[auth.organization]",
        "teams = true",
      ]),
      code: "unknown_config_key",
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
  const standaloneRendered = renderBloodHostConfig(teamsHooksProfile, { includeProbeFixtures: false });
  const probeOnly = `${standaloneRendered}\n[[auth.organization.hooks]]\nkind = "beforeCreateTeam"\nname = "organization.beforeCreateTeam"\n`;
  const standaloneRejected = await runStartup(probeOnly);
  expect(standaloneRejected.exitCode).not.toBe(0);
  expect(standaloneRejected.stderr).toContain("bloody_auth_server: probe_only_config");
  expect(standaloneRejected.stderr).not.toContain(secret);
  expect(standaloneRejected.stderr).not.toContain(dbUrl);
  expect(standaloneRejected.stderr).not.toContain(dbPassword);

  const schemaTool = await ensureSchemaTool();
  await withDatabase(async (url) => {
    await migrateReference(teamsDisabledProfile, url);
    await migrateReference(teamsProfile, url);
    const configPath = join("/tmp/opencode", `teams-additive-${randomBytes(6).toString("hex")}.toml`);
    await writeFile(configPath, renderBloodHostConfig(teamsProfile), "utf8");
    const env: NodeJS.ProcessEnv = {
      ...process.env,
      BETTER_AUTH_URL: teamsProfile.origin,
      BETTER_AUTH_SECRET: teamsProfile.keys.secret,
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
  await withDatabase(async (url) => {
    const configPath = join("/tmp/opencode", `teams-empty-schema-${randomBytes(6).toString("hex")}.toml`);
    await writeFile(configPath, renderBloodHostConfig(teamsProfile), "utf8");
    const env: NodeJS.ProcessEnv = {
      ...process.env,
      BETTER_AUTH_URL: teamsProfile.origin,
      BETTER_AUTH_SECRET: teamsProfile.keys.secret,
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
        const tableNames = (tables.rows as Array<{ table_name: string }>).map((r) => r.table_name);
        expect(tableNames).toEqual(
          expect.arrayContaining([
            "organization",
            "member",
            "invitation",
            "team",
            "teamMember",
            "organizationRole",
            "session",
            "user",
          ]),
        );
        const sessionColumns = await pool.query(
          "SELECT column_name FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'session'",
        );
        const sessionCols = (sessionColumns.rows as Array<{ column_name: string }>).map((r) => r.column_name);
        expect(sessionCols).toEqual(expect.arrayContaining(["activeOrganizationId", "activeTeamId"]));
        const invitationColumns = await pool.query(
          "SELECT column_name FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'invitation'",
        );
        const invitationCols = (invitationColumns.rows as Array<{ column_name: string }>).map((r) => r.column_name);
        expect(invitationCols).toContain("teamId");
      } finally {
        await pool.end();
      }
    } finally {
      await rm(configPath, { force: true });
    }
  });
}, { timeout: 600_000 });

afterAll(async () => {
  await closeDatabaseFixture();
});
