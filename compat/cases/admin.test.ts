import { spawn, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { afterAll, expect, it } from "bun:test";
import { renderBloodHostConfig } from "../harness/blood.js";
import { closeDatabaseFixture, withDatabase } from "../harness/database.js";
import {
  canFastSeedProfile,
  seedAuthenticatedUser,
} from "../harness/fast-seed.js";
import { runPair, scenario, type Pair, type Side } from "../harness/pair.js";
import { migrateReference } from "../harness/peer.js";
import { ensureBloodHosts, ensureSchemaTool } from "../harness/probes.js";
import { referenceProfile, type Profile } from "../harness/profile.js";
import {
  adminCustomProfile,
  adminDisabledProfile,
  adminEdgeProfile,
  adminMappedProfile,
  adminValidationProfile,
  adminOptionsProfile,
  adminProfile,
  adminSerialProfile,
} from "../profiles/admin.js";

afterAll(async () => {
  await closeDatabaseFixture();
});

function setCookieValues(response: Response): Map<string, string> {
  const map = new Map<string, string>();
  for (const entry of response.headers.getSetCookie()) {
    const first = entry.split(";")[0] ?? "";
    const eq = first.indexOf("=");
    if (eq <= 0) continue;
    const name = first.slice(0, eq);
    const value = first.slice(eq + 1);
    if (value.length === 0 || /;\s*max-age=0\b/i.test(entry)) map.delete(name);
    else map.set(name, value);
  }
  return map;
}

function cookieHeaderFromValues(values: Map<string, string>): string {
  return [...values.entries()].map(([name, value]) => `${name}=${value}`).join("; ");
}

function cookieMapFromHeader(cookie: string): Map<string, string> {
  const map = new Map<string, string>();
  for (const part of cookie.split(";")) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const eq = trimmed.indexOf("=");
    if (eq > 0) map.set(trimmed.slice(0, eq), trimmed.slice(eq + 1));
  }
  return map;
}

function applySetCookies(base: string, response: Response): string {
  const map = cookieMapFromHeader(base);
  for (const entry of response.headers.getSetCookie()) {
    const first = entry.split(";")[0] ?? "";
    const eq = first.indexOf("=");
    if (eq <= 0) continue;
    const name = first.slice(0, eq);
    const value = first.slice(eq + 1);
    if (value.length === 0 || /;\s*max-age=0\b/i.test(entry)) map.delete(name);
    else map.set(name, value);
  }
  return cookieHeaderFromValues(map);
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

async function waitForCondition(
  predicate: () => Promise<boolean>,
  label: string,
  timeoutMs = 10_000,
): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await predicate()) return;
    await new Promise((resolve) => setTimeout(resolve, 25));
  }
  throw new Error(`timed out waiting for ${label}`);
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

function envelopeValue(result: unknown): unknown {
  if (typeof result === "object" && result !== null && "ok" in result) {
    const record = result as {
      ok: boolean;
      value?: unknown;
      status?: number;
      code?: string;
      message?: string;
    };
    expect(record.ok, JSON.stringify(result)).toBe(true);
    return record.value;
  }
  return result;
}

async function signUpUser(
  s: Pair,
  side: Side,
  label: string,
  options: {
    name?: string;
    email?: string;
    signIn?: boolean;
    schema?: string;
    userTable?: string;
    emailColumn?: string;
    verifiedColumn?: string;
    roleColumn?: string;
    liveHttp?: boolean;
  } = {},
): Promise<{
  email: string;
  password: string;
  cookie: string;
  userId: string;
  signupBody: Record<string, unknown>;
}> {
  if (!options.liveHttp && canFastSeedProfile(s.profile)) {
    const seeded = await seedAuthenticatedUser(s, {
      label,
      name: options.name,
      email: options.email,
      emailVerified: true,
      schema: options.schema,
      userTable: options.userTable,
      emailColumn: options.emailColumn,
      verifiedColumn: options.verifiedColumn,
      roleColumn: options.roleColumn,
      createSession: options.signIn !== false,
    });
    return {
      email: seeded.email,
      password: seeded.password,
      cookie: seeded.cookie,
      userId: seeded.userId,
      signupBody: {
        id: seeded.userId,
        email: seeded.email,
        name: seeded.name,
        emailVerified: true,
      },
    };
  }
  const email =
    options.email ?? `${label}-${randomBytes(6).toString("hex")}@example.test`;
  const password = `Synthetic-Pass-${randomBytes(8).toString("hex")}`;
  const signup = await postJson(side, s.profile.origin, "/sign-up/email", {
    name: options.name ?? `${label} User`,
    email,
    password,
  });
  expect(signup.status).toBe(200);
  const signupJson = (await signup.json()) as {
    user?: Record<string, unknown>;
  };
  const signupBody = (signupJson.user ?? signupJson) as Record<string, unknown>;
  const schema = options.schema ?? "public";
  const userTable = options.userTable ?? "user";
  const emailColumn = options.emailColumn ?? "email";
  const verifiedColumn = options.verifiedColumn ?? "emailVerified";
  await s.db.query(
    `UPDATE "${schema}"."${userTable}" SET "${verifiedColumn}" = true WHERE "${emailColumn}" = $1`,
    [email],
  );
  const userRows = await rowsFor(
    s,
    userTable,
    `"${emailColumn}" = '${email.replaceAll("'", "''")}'`,
    schema,
  );
  let cookie = "";
  if (options.signIn !== false) {
    const signin = await postJson(side, s.profile.origin, "/sign-in/email", {
      email,
      password,
    });
    expect(signin.status).toBe(200);
    cookie = cookieHeaderFromValues(setCookieValues(signin));
  }
  return {
    email,
    password,
    cookie,
    userId: String(userRows[0]!.id),
    signupBody,
  };
}

async function makeAdminViaDb(
  s: Pair,
  side: Side,
  label: string,
  roleColumn = "role",
  schema = "public",
): Promise<{ email: string; password: string; cookie: string; userId: string }> {
  if (canFastSeedProfile(s.profile)) {
    const seeded = await seedAuthenticatedUser(s, {
      label,
      emailVerified: true,
      role: "admin",
      roleColumn,
      schema,
    });
    return {
      email: seeded.email,
      password: seeded.password,
      cookie: seeded.cookie,
      userId: seeded.userId,
    };
  }
  const created = await signUpUser(s, side, label, { signIn: false });
  await s.db.query(
    `UPDATE "${schema}"."user" SET "${roleColumn}" = $1 WHERE "id" = $2`,
    ["admin", created.userId],
  );
  const signin = await postJson(side, s.profile.origin, "/sign-in/email", {
    email: created.email,
    password: created.password,
  });
  expect(signin.status).toBe(200);
  return {
    email: created.email,
    password: created.password,
    cookie: cookieHeaderFromValues(setCookieValues(signin)),
    userId: created.userId,
  };
}

async function createUserDirect(
  side: Side,
  body: { name: string; email: string; password?: string; role?: string; data?: object },
  cookie?: string,
): Promise<Record<string, unknown>> {
  const result = envelopeValue(
    await side.direct("admin.facade.createUser", {
      body,
      ...(cookie ? { cookie } : {}),
    }),
  ) as { user: Record<string, unknown> };
  return result.user;
}

async function signInAdmin(
  s: Pair,
  side: Side,
  user: { email: string; password: string },
): Promise<string> {
  const signin = await postJson(side, s.profile.origin, "/sign-in/email", {
    email: user.email,
    password: user.password,
  });
  expect(signin.status).toBe(200);
  return cookieHeaderFromValues(setCookieValues(signin));
}

scenario("admin", async (s) => {
  await clearTables(s);
  const origin = s.profile.origin;
  const admin = await makeAdminViaDb(s, s.a, "admin");

  // --- Required ban-wins-over-refresh race ---
  const raceTarget = await signUpUser(s, s.a, "ban-race-target");
  const raceSignin = await s.b.post("/sign-in/email", {
    email: raceTarget.email,
    password: raceTarget.password,
  });
  expect(raceSignin.status).toBe(200);
  await s.db.query(
    'UPDATE "public"."session" SET "expiresAt" = now() + interval \'60 seconds\' WHERE "userId" = $1',
    [raceTarget.userId],
  );
  {
    const suffix = randomBytes(6).toString("hex");
    const triggerName = `admin_pause_refresh_${suffix}`;
    const functionName = `admin_pause_refresh_fn_${suffix}`;
    await s.db.query(
      `CREATE OR REPLACE FUNCTION public."${functionName}"()
       RETURNS trigger LANGUAGE plpgsql AS $$
       BEGIN
         PERFORM pg_sleep(0.5);
         RETURN NEW;
       END
       $$`,
    );
    await s.db.query(
      `CREATE TRIGGER "${triggerName}"
       BEFORE UPDATE ON "public"."session"
       FOR EACH ROW WHEN (OLD."userId" = '${raceTarget.userId}')
       EXECUTE FUNCTION public."${functionName}"()`,
    );
    try {
      const refresh = s.b.get("/get-session?disableCookieCache=true");
      await new Promise((resolve) => setTimeout(resolve, 120));
      const ban = await postJson(
        s.a,
        origin,
        "/admin/ban-user",
        { userId: raceTarget.userId },
        admin.cookie,
      );
      expect(((await ban.json()) as { user: { banned?: boolean } }).user.banned).toBe(true);
      await refresh;
    } finally {
      await s.db.query(
        `DROP TRIGGER IF EXISTS "${triggerName}" ON "public"."session"`,
      );
      await s.db.query(
        `DROP FUNCTION IF EXISTS public."${functionName}"()`,
      );
    }
    const userSessionRows = await rowsFor(
      s,
      "session",
      `"userId" = '${raceTarget.userId}'`,
    );
    expect(userSessionRows).toHaveLength(0);
    expect(
      await (await s.b.get("/get-session?disableCookieCache=true")).json(),
    ).toBeNull();
  }

  // Server-side direct createUser bootstrap with admin role.
  const serverAdminEmail = `server-admin-${randomBytes(6).toString("hex")}@example.test`;
  const serverAdminPassword = `Synthetic-Pass-${randomBytes(8).toString("hex")}`;
  const serverAdmin = await createUserDirect(s.a, {
    name: "Server Admin",
    email: serverAdminEmail,
    password: serverAdminPassword,
    role: "admin",
  });
  expect(serverAdmin.role).toBe("admin");
  expect(serverAdmin.banned).toBe(false);
  const serverAdminCookie = await signInAdmin(s, s.a, {
    email: serverAdminEmail,
    password: serverAdminPassword,
  });
  const adminId = String(serverAdmin.id);
  expect(adminId.length).toBeGreaterThan(0);

  // Default role and admin fields in signup/sign-in output.
  const target = await signUpUser(s, s.a, "target", {
    name: "Zulu Target",
    liveHttp: true,
  });
  const nonAdmin = await signUpUser(s, s.a, "non-admin");
  expect(target.signupBody.role).toBe("user");
  expect(target.signupBody.banned).toBe(false);
  expect(target.signupBody.banReason).toBeNull();
  expect(target.signupBody.banExpires).toBeNull();
  const targetUser = (await (
    await getJson(s.a, origin, `/admin/get-user?id=${target.userId}`, serverAdminCookie)
  ).json()) as Record<string, unknown>;
  expect(targetUser.email).toBe(target.email);
  expect(targetUser.role).toBe("user");
  expect(targetUser.banned).toBe(false);
  expect(targetUser.banReason).toBeNull();
  expect(targetUser.banExpires).toBeNull();
  expect((await getJson(s.a, origin, `/admin/get-user?id=${target.userId}`, nonAdmin.cookie)).status).toBe(403);
  expect(
    ((await (
      await getJson(s.a, origin, `/admin/get-user?id=${target.userId}`, nonAdmin.cookie)
    ).json()) as { code?: string }).code,
  ).toBe("YOU_ARE_NOT_ALLOWED_TO_GET_USER");
  const missingGet = await getJson(
    s.a,
    origin,
    "/admin/get-user?id=missing-user",
    serverAdminCookie,
  );
  expect(missingGet.status).toBe(404);
  expect(((await missingGet.json()) as { code?: string }).code).toBe("USER_NOT_FOUND");
  expect((await getJson(s.a, origin, `/admin/get-user?id=${target.userId}`)).status).toBe(401);

  // hasPermission / userHasPermission.
  const hpAdmin = await postJson(
    s.a,
    origin,
    "/admin/has-permission",
    { permissions: { user: ["list"] } },
    serverAdminCookie,
  );
  expect(hpAdmin.status).toBe(200);
  expect(await hpAdmin.json()).toEqual({ error: null, success: true });
  const hpUser = await postJson(
    s.a,
    origin,
    "/admin/has-permission",
    { permissions: { user: ["list"] } },
    nonAdmin.cookie,
  );
  expect(await hpUser.json()).toEqual({ error: null, success: false });
  expect(
    (await postJson(s.a, origin, "/admin/has-permission", { permissions: { user: ["list"] } })).status,
  ).toBe(401);
  const hpEmpty = await postJson(
    s.a,
    origin,
    "/admin/has-permission",
    {},
    serverAdminCookie,
  );
  expect(hpEmpty.status).toBe(400);
  const hpMissing = await postJson(
    s.a,
    origin,
    "/admin/has-permission",
    { permission: { user: ["list"] } },
    serverAdminCookie,
  );
  expect(hpMissing.status).toBe(400);
  expect(((await hpMissing.json()) as { message?: string }).message).toBe(
    "invalid permission check. no permission(s) were passed.",
  );
  const directNoIds = await s.a.direct("admin.direct.hasPermission", {
    body: { permissions: { user: ["list"] } },
  }) as { ok: boolean; status: number; message: string };
  expect(directNoIds.ok).toBe(false);
  expect(directNoIds.status).toBe(400);
  expect(directNoIds.message).toBe("user id or role is required");
  const directEmptyId = await s.a.direct("admin.direct.hasPermission", {
    body: { userId: "", permissions: { user: ["list"] } },
  }) as { ok: boolean; status: number; message: string };
  expect(directEmptyId.status).toBe(400);
  expect(directEmptyId.message).toBe("user id or role is required");
  const directMissingUser = await s.a.direct("admin.direct.hasPermission", {
    body: { userId: "NaN", permissions: { user: ["list"] } },
  }) as { ok: boolean; status: number; message: string };
  expect(directMissingUser.status).toBe(400);
  expect(directMissingUser.message).toBe("user not found");
  const directRoleAdmin = await s.a.direct("admin.direct.hasPermission", {
    body: { userId: target.userId, role: "admin", permissions: { user: ["create"] } },
  }) as { ok: boolean; value: { success: boolean } };
  expect(directRoleAdmin.ok).toBe(true);
  expect(directRoleAdmin.value.success).toBe(true);
  const directRoleUser = await s.a.direct("admin.direct.hasPermission", {
    body: { role: "user", permissions: { user: ["create"] } },
  }) as { ok: boolean; value: { success: boolean } };
  expect(directRoleUser.value.success).toBe(false);
  const directByUserId = await s.a.direct("admin.direct.hasPermission", {
    body: { userId: target.userId, permissions: { user: ["create"] } },
  }) as { ok: boolean; value: { success: boolean } };
  expect(directByUserId.value.success).toBe(false);

  // setRole.
  const setRole = await postJson(
    s.a,
    origin,
    "/admin/set-role",
    { userId: target.userId, role: ["user", "admin"] },
    serverAdminCookie,
  );
  expect(setRole.status).toBe(200);
  expect(((await setRole.json()) as { user: { role?: string } }).user.role).toBe(
    "user,admin",
  );
  const setRoleDenied = await postJson(
    s.a,
    origin,
    "/admin/set-role",
    { userId: target.userId, role: "user" },
    nonAdmin.cookie,
  );
  expect(setRoleDenied.status).toBe(403);
  expect(((await setRoleDenied.json()) as { code?: string }).code).toBe(
    "YOU_ARE_NOT_ALLOWED_TO_CHANGE_USERS_ROLE",
  );
  const setRoleMissing = await postJson(
    s.a,
    origin,
    "/admin/set-role",
    { userId: "missing-user", role: "user" },
    serverAdminCookie,
  );
  expect(setRoleMissing.status).toBe(404);
  await postJson(
    s.a,
    origin,
    "/admin/set-role",
    { userId: target.userId, role: "user" },
    serverAdminCookie,
  );

  // createUser with and without password, password checks.
  const createdWithPassword = await postJson(
    s.a,
    origin,
    "/admin/create-user",
    {
      name: "Created User",
      email: `created-${randomBytes(5).toString("hex")}@example.test`,
      password: "test",
    },
    serverAdminCookie,
  );
  expect(createdWithPassword.status).toBe(200);
  const createdBody = (await createdWithPassword.json()) as {
    user: { id: string; role?: string; banned?: boolean; email: string };
  };
  expect(createdBody.user.role).toBe("user");
  expect(createdBody.user.banned).toBe(false);
  const createdSignin = await postJson(s.a, origin, "/sign-in/email", {
    email: createdBody.user.email,
    password: "test",
  });
  expect(createdSignin.status).toBe(200);
  const dup = await postJson(
    s.a,
    origin,
    "/admin/create-user",
    { name: "Dup", email: createdBody.user.email.toUpperCase(), password: "test" },
    serverAdminCookie,
  );
  expect(dup.status).toBe(400);
  expect(((await dup.json()) as { code?: string }).code).toBe(
    "USER_ALREADY_EXISTS_USE_ANOTHER_EMAIL",
  );
  const badEmail = await postJson(
    s.a,
    origin,
    "/admin/create-user",
    { name: "Bad", email: "not-an-email", password: "test" },
    serverAdminCookie,
  );
  expect(badEmail.status).toBe(400);
  expect(((await badEmail.json()) as { code?: string }).code).toBe("INVALID_EMAIL");
  const longPass = await postJson(
    s.a,
    origin,
    "/admin/create-user",
    {
      name: "Long",
      email: `long-${randomBytes(4).toString("hex")}@example.test`,
      password: "a".repeat(129),
    },
    serverAdminCookie,
  );
  expect(longPass.status).toBe(400);
  expect(((await longPass.json()) as { code?: string }).code).toBe("PASSWORD_TOO_LONG");
  const passwordlessEmail = `passwordless-${randomBytes(5).toString("hex")}@example.test`;
  const passwordless = await postJson(
    s.a,
    origin,
    "/admin/create-user",
    { name: "Passwordless", email: passwordlessEmail },
    serverAdminCookie,
  );
  expect(passwordless.status).toBe(200);
  const passwordlessId = String(
    ((await passwordless.json()) as { user: { id: string } }).user.id,
  );
  expect(
    (
      await postJson(s.a, origin, "/sign-in/email", {
        email: passwordlessEmail,
        password: "any-password",
      })
    ).status,
  ).toBe(401);
  const setPassword = await postJson(
    s.a,
    origin,
    "/admin/set-user-password",
    { userId: passwordlessId, newPassword: "newPassword" },
    serverAdminCookie,
  );
  expect(setPassword.status).toBe(200);
  expect(await setPassword.json()).toEqual({ status: true });
  expect(
    (
      await postJson(s.a, origin, "/sign-in/email", {
        email: passwordlessEmail,
        password: "newPassword",
      })
    ).status,
  ).toBe(200);
  for (const [body, code, status] of [
    [{ userId: passwordlessId, newPassword: "1234567" }, "PASSWORD_TOO_SHORT", 400],
    [{ userId: passwordlessId, newPassword: "a".repeat(129) }, "PASSWORD_TOO_LONG", 400],
    [{ userId: "", newPassword: "newPassword" }, "VALIDATION_ERROR", 400],
    [{ userId: passwordlessId, newPassword: "" }, "VALIDATION_ERROR", 400],
    [{ userId: "missing-user", newPassword: "newPassword" }, "USER_NOT_FOUND", 404],
  ] as const) {
    const res = await postJson(s.a, origin, "/admin/set-user-password", body, serverAdminCookie);
    expect(res.status, JSON.stringify(body)).toBe(status);
    expect(((await res.json()) as { code?: string }).code, JSON.stringify(body)).toBe(code);
  }
  for (const [body, message] of [
    [
      { userId: "", newPassword: "newPassword" },
      "[body.userId] userId cannot be empty",
    ],
    [
      { userId: passwordlessId, newPassword: "" },
      "[body.newPassword] newPassword cannot be empty",
    ],
    [
      { userId: passwordlessId, newPassword: 12345678 },
      "[body.newPassword] Invalid input: expected string, received number",
    ],
    [
      { userId: passwordlessId },
      "[body.newPassword] Invalid input: expected string, received undefined",
    ],
  ] as const) {
    const res = await postJson(s.a, origin, "/admin/set-user-password", body, serverAdminCookie);
    expect(res.status, JSON.stringify(body)).toBe(400);
    const parsed = (await res.json()) as { code?: string; message?: string };
    expect(parsed.code, JSON.stringify(body)).toBe("VALIDATION_ERROR");
    expect(parsed.message, JSON.stringify(body)).toBe(message);
  }
  for (const userId of [null, true, 123, ["missing"]]) {
    const res = await postJson(
      s.a,
      origin,
      "/admin/set-user-password",
      { userId, newPassword: "newPassword" },
      serverAdminCookie,
    );
    expect(res.status, JSON.stringify(userId)).toBe(404);
    expect(((await res.json()) as { code?: string }).code, JSON.stringify(userId)).toBe(
      "USER_NOT_FOUND",
    );
  }
  expect(
    (
      await postJson(
        s.a,
        origin,
        "/admin/set-user-password",
        { userId: passwordlessId, newPassword: "newPassword" },
        nonAdmin.cookie,
      )
    ).status,
  ).toBe(403);

  // Top-level validated email/name win over data.email/data.name.
  const overrideEmail = `override-${randomBytes(5).toString("hex")}@example.test`;
  const overrideRes = await postJson(
    s.a,
    origin,
    "/admin/create-user",
    {
      name: "Top Level Name",
      email: overrideEmail,
      password: "test",
      data: { email: target.email, name: "Data Override Name", role: "user" },
    },
    serverAdminCookie,
  );
  expect(overrideRes.status).toBe(200);
  const overrideBody = (await overrideRes.json()) as {
    user: { id: string; email: string; name?: string; role?: string };
  };
  expect(overrideBody.user.email).toBe(overrideEmail);
  expect(overrideBody.user.name).toBe("Top Level Name");
  const overrideRows = await rowsFor(
    s,
    "user",
    `"id" = '${overrideBody.user.id}'`,
  );
  expect(overrideRows[0]!.email).toBe(overrideEmail);
  expect(overrideRows[0]!.name).toBe("Top Level Name");
  expect(
    (
      await postJson(s.a, origin, "/sign-in/email", {
        email: overrideEmail,
        password: "test",
      })
    ).status,
  ).toBe(200);
  const invalidDataEmail = `invalid-data-${randomBytes(5).toString("hex")}@example.test`;
  const invalidDataRes = await postJson(
    s.a,
    origin,
    "/admin/create-user",
    {
      name: "Invalid Data Email Name",
      email: invalidDataEmail,
      password: "test",
      data: { email: "not-an-email", name: "Ignored Data Name" },
    },
    serverAdminCookie,
  );
  expect(invalidDataRes.status).toBe(200);
  const invalidDataBody = (await invalidDataRes.json()) as {
    user: { id: string; email: string; name?: string };
  };
  expect(invalidDataBody.user.email).toBe(invalidDataEmail);
  expect(invalidDataBody.user.name).toBe("Invalid Data Email Name");
  const invalidDataRows = await rowsFor(
    s,
    "user",
    `"id" = '${invalidDataBody.user.id}'`,
  );
  expect(invalidDataRows[0]!.email).toBe(invalidDataEmail);
  expect(invalidDataRows[0]!.name).toBe("Invalid Data Email Name");

  // Empty password is treated as absent: passwordless user, no credential row.
  const emptyPasswordEmail = `empty-password-${randomBytes(5).toString("hex")}@example.test`;
  const emptyPassword = await postJson(
    s.a,
    origin,
    "/admin/create-user",
    { name: "Empty Password", email: emptyPasswordEmail, password: "" },
    serverAdminCookie,
  );
  expect(emptyPassword.status).toBe(200);
  const emptyPasswordBody = (await emptyPassword.json()) as {
    user: { id: string; email: string };
  };
  expect(emptyPasswordBody.user.email).toBe(emptyPasswordEmail);
  expect(
    await rowsFor(
      s,
      "account",
      `"userId" = '${emptyPasswordBody.user.id}' AND "providerId" = 'credential'`,
    ),
  ).toHaveLength(0);
  const emptyPasswordSignin = await postJson(s.a, origin, "/sign-in/email", {
    email: emptyPasswordEmail,
    password: "",
  });
  expect(emptyPasswordSignin.status).not.toBe(200);
  expect(
    await rowsFor(
      s,
      "account",
      `"userId" = '${createdBody.user.id}' AND "providerId" = 'credential'`,
    ),
  ).toHaveLength(1);

  // listUsers search/filter/sort/pagination.
  const listAll = await getJson(
    s.a,
    origin,
    "/admin/list-users?limit=2",
    serverAdminCookie,
  );
  expect(listAll.status).toBe(200);
  const listAllBody = (await listAll.json()) as {
    users: Array<Record<string, unknown>>;
    total: number;
    limit?: number;
    offset?: number;
  };
  expect(listAllBody.users.length).toBe(2);
  expect(listAllBody.total).toBeGreaterThanOrEqual(4);
  expect(listAllBody.limit).toBe(2);
  expect(listAllBody.offset).toBeUndefined();
  const searchName = await getJson(
    s.a,
    origin,
    "/admin/list-users?searchValue=Zulu&searchField=name&searchOperator=contains",
    serverAdminCookie,
  );
  const searchBody = (await searchName.json()) as {
    users: Array<{ email?: string }>;
    total: number;
  };
  expect(searchBody.total).toBe(1);
  expect(searchBody.users[0]?.email).toBe(target.email);
  const filterRole = await getJson(
    s.a,
    origin,
    "/admin/list-users?filterField=role&filterOperator=eq&filterValue=admin",
    serverAdminCookie,
  );
  const filterRoleBody = (await filterRole.json()) as {
    users: Array<{ role?: string }>;
    total: number;
  };
  expect(filterRoleBody.total).toBeGreaterThanOrEqual(1);
  expect(filterRoleBody.users.every((user) => user.role === "admin")).toBe(true);
  const filterBanned = envelopeValue(
    await s.a.direct("admin.facade.listUsers", {
      cookie: serverAdminCookie,
      query: {
        filterField: "banned",
        filterOperator: "eq",
        filterValue: false,
      },
    }),
  ) as { users: Array<{ banned?: boolean; id?: string }> };
  expect(filterBanned.users.every((user) => user.banned === false)).toBe(true);
  expect(filterBanned.users.some((user) => user.id === raceTarget.userId)).toBe(false);
  const sortAsc = await getJson(
    s.a,
    origin,
    "/admin/list-users?sortBy=email&sortDirection=asc",
    serverAdminCookie,
  );
  const sortAscBody = (await sortAsc.json()) as { users: Array<{ email?: string }> };
  const ascEmails = sortAscBody.users.map((user) => String(user.email));
  expect(ascEmails).toEqual([...ascEmails].sort());
  const sortDesc = await getJson(
    s.a,
    origin,
    "/admin/list-users?sortBy=email&sortDirection=desc",
    serverAdminCookie,
  );
  const sortDescBody = (await sortDesc.json()) as { users: Array<{ email?: string }> };
  const descEmails = sortDescBody.users.map((user) => String(user.email));
  expect(descEmails).toEqual([...ascEmails].reverse());
  const offsetList = await getJson(
    s.a,
    origin,
    "/admin/list-users?limit=1&offset=1",
    serverAdminCookie,
  );
  const offsetBody = (await offsetList.json()) as {
    users: unknown[];
    offset?: number;
  };
  expect(offsetBody.users).toHaveLength(1);
  expect(offsetBody.offset).toBe(1);
  const idFilter = await getJson(
    s.a,
    origin,
    `/admin/list-users?filterField=_id&filterOperator=ne&filterValue=${encodeURIComponent(target.userId)}`,
    serverAdminCookie,
  );
  const idFilterBody = (await idFilter.json()) as {
    users: Array<{ id?: string }>;
    total: number;
  };
  expect(idFilterBody.users.every((user) => user.id !== target.userId)).toBe(true);
  expect(idFilterBody.total).toBe(listAllBody.total - 1);
  expect((await getJson(s.a, origin, "/admin/list-users", nonAdmin.cookie)).status).toBe(403);
  for (const query of [
    "sortBy=unknownField&sortDirection=asc",
    "filterField=unknownField&filterValue=x",
    "limit=-1",
    "offset=-1",
    "limit=1.5",
  ]) {
    const empty = await getJson(
      s.a,
      origin,
      `/admin/list-users?${query}`,
      serverAdminCookie,
    );
    expect(empty.status, query).toBe(200);
    expect(await empty.json(), query).toEqual({ users: [], total: 0 });
  }

  // adminUpdateUser field permissions and validation.
  const updateTarget = await signUpUser(s, s.a, "update-target", { name: "Update Target" });
  const updateOk = await postJson(
    s.a,
    origin,
    "/admin/update-user",
    {
      userId: updateTarget.userId,
      data: { name: "Updated Name", role: ["member", "user"], customField: "ignored" },
    },
    serverAdminCookie,
  );
  expect(updateOk.status).toBe(200);
  const updateOkBody = (await updateOk.json()) as { name?: string; role?: string };
  expect(updateOkBody.name).toBe("Updated Name");
  expect(updateOkBody.role).toBe("member,user");
  const updateEmail = await postJson(
    s.a,
    origin,
    "/admin/update-user",
    {
      userId: updateTarget.userId,
      data: { email: "Updated-Email@Test.com", emailVerified: false },
    },
    serverAdminCookie,
  );
  expect(updateEmail.status).toBe(200);
  const updateEmailBody = (await updateEmail.json()) as {
    email?: string;
    emailVerified?: boolean;
  };
  expect(updateEmailBody.email).toBe("updated-email@test.com");
  expect(updateEmailBody.emailVerified).toBe(false);
  for (const [data, status, code] of [
    [{}, 400, "NO_DATA_TO_UPDATE"],
    [{ password: "x" }, 400, "PASSWORD_CANNOT_BE_UPDATED_VIA_UPDATE_USER"],
    [{ id: "new-id" }, 400, "USER_ID_CANNOT_BE_UPDATED"],
    [{ banned: true }, 400, "YOU_CANNOT_BAN_YOURSELF"],
    [{ email: target.email }, 400, "USER_ALREADY_EXISTS_USE_ANOTHER_EMAIL"],
  ] as const) {
    const targetIdForSelf =
      data.banned === true ? adminId : updateTarget.userId;
    const res = await postJson(
      s.a,
      origin,
      "/admin/update-user",
      { userId: targetIdForSelf, data },
      serverAdminCookie,
    );
    expect(res.status, JSON.stringify(data)).toBe(status);
    expect(((await res.json()) as { code?: string }).code, JSON.stringify(data)).toBe(code);
  }
  expect(
    (
      await postJson(
        s.a,
        origin,
        "/admin/update-user",
        { userId: updateTarget.userId, data: { name: "x" } },
        nonAdmin.cookie,
      )
    ).status,
  ).toBe(403);
  expect(
    (
      await postJson(
        s.a,
        origin,
        "/admin/update-user",
        { userId: "missing-user", data: { name: "x" } },
        serverAdminCookie,
      )
    ).status,
  ).toBe(404);
  const banViaUpdate = await postJson(
    s.a,
    origin,
    "/admin/update-user",
    { userId: updateTarget.userId, data: { banned: true, banReason: "Violation" } },
    serverAdminCookie,
  );
  expect(banViaUpdate.status).toBe(200);
  expect(((await banViaUpdate.json()) as { banned?: boolean }).banned).toBe(true);
  expect(
    await rowsFor(s, "session", `"userId" = '${updateTarget.userId}'`),
  ).toHaveLength(0);
  await postJson(
    s.a,
    origin,
    "/admin/unban-user",
    { userId: updateTarget.userId },
    serverAdminCookie,
  );

  // ban / unban / default reason / expiry / revoked sessions.
  const banTarget = await signUpUser(s, s.a, "ban-target");
  const ban = await postJson(
    s.a,
    origin,
    "/admin/ban-user",
    { userId: banTarget.userId, banReason: "Test reason", banExpiresIn: 3600 },
    serverAdminCookie,
  );
  expect(ban.status).toBe(200);
  const banBody = (await ban.json()) as {
    user: { banned?: boolean; banReason?: string; banExpires?: string | null };
  };
  expect(banBody.user.banned).toBe(true);
  expect(banBody.user.banReason).toBe("Test reason");
  expect(typeof banBody.user.banExpires).toBe("string");
  expect(await rowsFor(s, "session", `"userId" = '${banTarget.userId}'`)).toHaveLength(0);
  const bannedSignIn = await postJson(s.a, origin, "/sign-in/email", {
    email: banTarget.email,
    password: banTarget.password,
  });
  expect(bannedSignIn.status).toBe(403);
  const bannedBody = (await bannedSignIn.json()) as { code?: string; message?: string };
  expect(bannedBody.code).toBe("BANNED_USER");
  expect(bannedBody.message).toBe(
    "You have been banned from this application. Please contact support if you believe this is an error.",
  );
  const banSelf = await postJson(
    s.a,
    origin,
    "/admin/ban-user",
    { userId: adminId },
    serverAdminCookie,
  );
  expect(banSelf.status).toBe(400);
  expect(((await banSelf.json()) as { code?: string }).code).toBe("YOU_CANNOT_BAN_YOURSELF");
  expect(
    (
      await postJson(
        s.a,
        origin,
        "/admin/ban-user",
        { userId: banTarget.userId },
        nonAdmin.cookie,
      )
    ).status,
  ).toBe(403);
  expect(
    (
      await postJson(
        s.a,
        origin,
        "/admin/ban-user",
        { userId: "missing-user" },
        serverAdminCookie,
      )
    ).status,
  ).toBe(404);
  const unban = await postJson(
    s.a,
    origin,
    "/admin/unban-user",
    { userId: banTarget.userId },
    serverAdminCookie,
  );
  expect(unban.status).toBe(200);
  const unbanBody = (await unban.json()) as {
    user: { banned?: boolean; banReason?: string | null; banExpires?: string | null };
  };
  expect(unbanBody.user.banned).toBe(false);
  expect(unbanBody.user.banReason).toBeNull();
  expect(unbanBody.user.banExpires).toBeNull();
  expect(
    (
      await postJson(s.a, origin, "/sign-in/email", {
        email: banTarget.email,
        password: banTarget.password,
      })
    ).status,
  ).toBe(200);
  expect(
    (
      await postJson(
        s.a,
        origin,
        "/admin/unban-user",
        { userId: banTarget.userId },
        nonAdmin.cookie,
      )
    ).status,
  ).toBe(403);
  expect(
    (
      await postJson(
        s.a,
        origin,
        "/admin/unban-user",
        { userId: "missing-user" },
        serverAdminCookie,
      )
    ).status,
  ).toBe(404);

  // Temporary ban expiry and re-ban clears expiry.
  await postJson(
    s.a,
    origin,
    "/admin/ban-user",
    { userId: banTarget.userId, banExpiresIn: 60 },
    serverAdminCookie,
  );
  await s.db.query(
    `UPDATE "public"."user" SET "banExpires" = now() - interval '1 minute' WHERE "id" = $1`,
    [banTarget.userId],
  );
  const expiredSignIn = await postJson(s.a, origin, "/sign-in/email", {
    email: banTarget.email,
    password: banTarget.password,
  });
  expect(expiredSignIn.status).toBe(200);
  const expiredRows = await rowsFor(s, "user", `"id" = '${banTarget.userId}'`);
  expect(expiredRows[0]!.banned).toBe(false);
  expect(expiredRows[0]!.banReason).toBeNull();
  expect(expiredRows[0]!.banExpires).toBeNull();
  await postJson(
    s.a,
    origin,
    "/admin/ban-user",
    { userId: banTarget.userId, banExpiresIn: 3600 },
    serverAdminCookie,
  );
  const reban = await postJson(
    s.a,
    origin,
    "/admin/ban-user",
    { userId: banTarget.userId },
    serverAdminCookie,
  );
  const rebanBody = (await reban.json()) as {
    user: { banned?: boolean; banExpires?: string | null };
  };
  expect(rebanBody.user.banned).toBe(true);
  expect(rebanBody.user.banExpires).toBeNull();
  await postJson(
    s.a,
    origin,
    "/admin/unban-user",
    { userId: banTarget.userId },
    serverAdminCookie,
  );

  // Fractional and negative banExpiresIn follow pinned getDate semantics.
  const beforeFrac = Date.now();
  const fracBan = await postJson(
    s.a,
    origin,
    "/admin/ban-user",
    { userId: banTarget.userId, banExpiresIn: 1.5 },
    serverAdminCookie,
  );
  const afterFrac = Date.now();
  expect(fracBan.status).toBe(200);
  const fracBody = (await fracBan.json()) as {
    user: { banned?: boolean; banExpires?: string };
  };
  expect(fracBody.user.banned).toBe(true);
  const fracExpires = Date.parse(String(fracBody.user.banExpires));
  expect(fracExpires).toBeGreaterThanOrEqual(beforeFrac + 1150);
  expect(fracExpires).toBeLessThanOrEqual(afterFrac + 1850);
  await postJson(
    s.a,
    origin,
    "/admin/unban-user",
    { userId: banTarget.userId },
    serverAdminCookie,
  );
  const negBan = await postJson(
    s.a,
    origin,
    "/admin/ban-user",
    { userId: banTarget.userId, banExpiresIn: -10 },
    serverAdminCookie,
  );
  expect(negBan.status).toBe(200);
  const negBody = (await negBan.json()) as {
    user: { banned?: boolean; banExpires?: string };
  };
  expect(negBody.user.banned).toBe(true);
  expect(Date.parse(String(negBody.user.banExpires))).toBeLessThan(Date.now());
  const negSignin = await postJson(s.a, origin, "/sign-in/email", {
    email: banTarget.email,
    password: banTarget.password,
  });
  expect(negSignin.status).toBe(200);
  const negRows = await rowsFor(s, "user", `"id" = '${banTarget.userId}'`);
  expect(negRows[0]!.banned).toBe(false);
  expect(negRows[0]!.banExpires).toBeNull();

  // listUserSessions / revokeUserSession / revokeUserSessions.
  const sessionTarget = await signUpUser(s, s.a, "session-target");
  const secondSignin = await postJson(s.a, origin, "/sign-in/email", {
    email: sessionTarget.email,
    password: sessionTarget.password,
  });
  expect(secondSignin.status).toBe(200);
  const secondCookie = cookieHeaderFromValues(setCookieValues(secondSignin));
  const listSessionsRes = await postJson(
    s.a,
    origin,
    "/admin/list-user-sessions",
    { userId: sessionTarget.userId },
    serverAdminCookie,
  );
  expect(listSessionsRes.status).toBe(200);
  const listSessionsBody = (await listSessionsRes.json()) as {
    sessions: Array<{ token: string; userId?: string }>;
  };
  expect(listSessionsBody.sessions.length).toBe(2);
  expect(listSessionsBody.sessions.every((row) => row.userId === sessionTarget.userId)).toBe(true);
  expect(
    (
      await postJson(
        s.a,
        origin,
        "/admin/list-user-sessions",
        { userId: sessionTarget.userId },
        nonAdmin.cookie,
      )
    ).status,
  ).toBe(403);
  const revokeOneToken = listSessionsBody.sessions[0]!.token;
  const revokeOne = await postJson(
    s.a,
    origin,
    "/admin/revoke-user-session",
    { sessionToken: revokeOneToken },
    serverAdminCookie,
  );
  expect(revokeOne.status).toBe(200);
  expect(await revokeOne.json()).toEqual({ success: true });
  expect(await rowsFor(s, "session", `"token" = '${revokeOneToken}'`)).toHaveLength(0);
  expect(
    (
      await postJson(
        s.a,
        origin,
        "/admin/revoke-user-session",
        { sessionToken: revokeOneToken },
        nonAdmin.cookie,
      )
    ).status,
  ).toBe(403);
  const revokeAll = await postJson(
    s.a,
    origin,
    "/admin/revoke-user-sessions",
    { userId: sessionTarget.userId },
    serverAdminCookie,
  );
  expect(revokeAll.status).toBe(200);
  expect(await revokeAll.json()).toEqual({ success: true });
  expect(await rowsFor(s, "session", `"userId" = '${sessionTarget.userId}'`)).toHaveLength(0);
  expect(
    await (await getJson(s.a, origin, "/get-session?disableCookieCache=true", secondCookie)).json(),
  ).toBeNull();
  expect(
    (
      await postJson(
        s.a,
        origin,
        "/admin/revoke-user-sessions",
        { userId: sessionTarget.userId },
        nonAdmin.cookie,
      )
    ).status,
  ).toBe(403);

  // Impersonation across hosts, list-sessions filtering, stop restoration.
  const impTarget = await signUpUser(s, s.a, "imp-target");
  const impAdmin = await makeAdminViaDb(s, s.a, "imp-admin");
  const impersonate = await postJson(
    s.a,
    origin,
    "/admin/impersonate-user",
    { userId: impTarget.userId },
    impAdmin.cookie,
  );
  expect(impersonate.status).toBe(200);
  const impBody = (await impersonate.json()) as {
    session: { userId?: string; impersonatedBy?: string };
    user: { id?: string };
  };
  expect(impBody.user.id).toBe(impTarget.userId);
  expect(impBody.session.userId).toBe(impTarget.userId);
  expect(impBody.session.impersonatedBy).toBe(impAdmin.userId);
  const impSetCookies = impersonate.headers.getSetCookie();
  expect(impSetCookies.some((cookie) => cookie.startsWith("better-auth.session_token="))).toBe(true);
  expect(impSetCookies.some((cookie) => cookie.startsWith("better-auth.admin_session="))).toBe(true);
  expect(impSetCookies.some((cookie) => cookie.startsWith("better-auth.dont_remember="))).toBe(true);
  const impersonatedCookie = cookieHeaderFromValues(setCookieValues(impersonate));
  const crossHost = await getJson(
    s.b,
    origin,
    "/get-session?disableCookieCache=true",
    impersonatedCookie,
  );
  expect(crossHost.status).toBe(200);
  const crossBody = (await crossHost.json()) as {
    user: { id?: string };
    session: { impersonatedBy?: string | null };
  };
  expect(crossBody.user.id).toBe(impTarget.userId);
  expect(crossBody.session.impersonatedBy).toBe(impAdmin.userId);
  const targetOwnSignin = await postJson(s.a, origin, "/sign-in/email", {
    email: impTarget.email,
    password: impTarget.password,
  });
  expect(targetOwnSignin.status).toBe(200);
  const targetOwnCookie = cookieHeaderFromValues(setCookieValues(targetOwnSignin));
  const ownSessions = await getJson(s.a, origin, "/list-sessions", targetOwnCookie);
  expect(ownSessions.status).toBe(200);
  const ownSessionsBody = (await ownSessions.json()) as Array<{
    impersonatedBy?: string | null;
  }>;
  expect(ownSessionsBody).toHaveLength(2);
  expect(ownSessionsBody.every((row) => !row.impersonatedBy)).toBe(true);
  expect(
    await rowsFor(s, "session", `"userId" = '${impTarget.userId}'`),
  ).toHaveLength(3);
  const stop = await postJson(
    s.b,
    origin,
    "/admin/stop-impersonating",
    {},
    impersonatedCookie,
  );
  expect(stop.status).toBe(200);
  const stopBody = (await stop.json()) as {
    session: { userId?: string; impersonatedBy?: string | null };
    user: { id?: string };
  };
  expect(stopBody.user.id).toBe(impAdmin.userId);
  expect(stopBody.session.userId).toBe(impAdmin.userId);
  const stopCookies = stop.headers.getSetCookie();
  expect(
    stopCookies.some(
      (cookie) =>
        cookie.startsWith("better-auth.admin_session=;") && /max-age=0/i.test(cookie),
    ),
  ).toBe(true);
  const restoredTokenCookie = stopCookies.find((cookie) =>
    cookie.startsWith("better-auth.session_token="),
  );
  expect(restoredTokenCookie).toBeDefined();
  expect(restoredTokenCookie).toMatch(/max-age=/i);
  expect(restoredTokenCookie).not.toMatch(/max-age=0/i);
  const restoredMarkerCookie = stopCookies.find((cookie) =>
    cookie.startsWith("better-auth.dont_remember="),
  );
  expect(restoredMarkerCookie).toBeDefined();
  expect(restoredMarkerCookie).toMatch(/max-age=0/i);
  const restoredCacheCookie = stopCookies.find((cookie) =>
    cookie.startsWith("better-auth.session_data="),
  );
  expect(restoredCacheCookie).toBeDefined();
  expect(restoredCacheCookie).toMatch(/max-age=/i);
  expect(restoredCacheCookie).not.toMatch(/max-age=0/i);
  const restoredCookie = applySetCookies(impersonatedCookie, stop);
  expect(
    cookieMapFromHeader(restoredCookie).has("better-auth.admin_session"),
  ).toBe(false);
  const restoredSession = await getJson(
    s.b,
    origin,
    "/get-session?disableCookieCache=true",
    restoredCookie,
  );
  expect(((await restoredSession.json()) as { user: { id?: string } }).user.id).toBe(
    impAdmin.userId,
  );
  const restoredList = await getJson(
    s.b,
    origin,
    "/admin/list-users?limit=1",
    restoredCookie,
  );
  expect(restoredList.status).toBe(200);
  const stopAgain = await postJson(
    s.a,
    origin,
    "/admin/stop-impersonating",
    {},
    restoredCookie,
  );
  expect(stopAgain.status).toBe(400);
  expect(((await stopAgain.json()) as { message?: string }).message).toBe(
    "You are not impersonating anyone",
  );

  // dont_remember admin session restores session-only cookies and marker.
  const dontRememberSignin = await postJson(s.a, origin, "/sign-in/email", {
    email: impAdmin.email,
    password: impAdmin.password,
    rememberMe: false,
  });
  expect(dontRememberSignin.status).toBe(200);
  const dontRememberCookie = cookieHeaderFromValues(
    setCookieValues(dontRememberSignin),
  );
  expect(cookieMapFromHeader(dontRememberCookie).has("better-auth.dont_remember")).toBe(true);
  const drImpersonate = await postJson(
    s.a,
    origin,
    "/admin/impersonate-user",
    { userId: impTarget.userId },
    dontRememberCookie,
  );
  expect(drImpersonate.status).toBe(200);
  const drImpersonatedCookie = cookieHeaderFromValues(
    setCookieValues(drImpersonate),
  );
  const drStop = await postJson(
    s.b,
    origin,
    "/admin/stop-impersonating",
    {},
    drImpersonatedCookie,
  );
  expect(drStop.status).toBe(200);
  expect(
    ((await drStop.json()) as { user: { id?: string } }).user.id,
  ).toBe(impAdmin.userId);
  const drStopCookies = drStop.headers.getSetCookie();
  const drTokenCookie = drStopCookies.find((cookie) =>
    cookie.startsWith("better-auth.session_token="),
  );
  expect(drTokenCookie).toBeDefined();
  expect(drTokenCookie).not.toMatch(/max-age=/i);
  const drMarkerCookie = drStopCookies.find((cookie) =>
    cookie.startsWith("better-auth.dont_remember="),
  );
  expect(drMarkerCookie).toBeDefined();
  expect(drMarkerCookie).not.toMatch(/max-age=0/i);
  expect(drMarkerCookie).not.toMatch(/=;/);
  const drCacheCookie = drStopCookies.find((cookie) =>
    cookie.startsWith("better-auth.session_data="),
  );
  expect(drCacheCookie).toBeDefined();
  expect(drCacheCookie).not.toMatch(/max-age=/i);
  const drRestored = applySetCookies(drImpersonatedCookie, drStop);
  const drSession = await getJson(
    s.b,
    origin,
    "/get-session?disableCookieCache=true",
    drRestored,
  );
  expect(((await drSession.json()) as { user: { id?: string } }).user.id).toBe(
    impAdmin.userId,
  );
  expect(
    (
      await postJson(
        s.a,
        origin,
        "/admin/impersonate-user",
        { userId: impTarget.userId },
        nonAdmin.cookie,
      )
    ).status,
  ).toBe(403);
  expect(
    (
      await postJson(
        s.a,
        origin,
        "/admin/impersonate-user",
        { userId: "missing-user" },
        serverAdminCookie,
      )
    ).status,
  ).toBe(404);
  const adminTarget = await createUserDirect(s.a, {
    name: "Admin Target",
    email: `admin-target-${randomBytes(5).toString("hex")}@example.test`,
    password: "test",
    role: "admin",
  });
  const impAdminDenied = await postJson(
    s.a,
    origin,
    "/admin/impersonate-user",
    { userId: String(adminTarget.id) },
    serverAdminCookie,
  );
  expect(impAdminDenied.status).toBe(403);
  expect(((await impAdminDenied.json()) as { code?: string }).code).toBe(
    "YOU_CANNOT_IMPERSONATE_ADMINS",
  );

  // Revoked administrator cannot restore impersonation or continue admin ops.
  const revokedImp = await postJson(
    s.a,
    origin,
    "/admin/impersonate-user",
    { userId: impTarget.userId },
    impAdmin.cookie,
  );
  expect(revokedImp.status).toBe(200);
  const revokedImpersonatedCookie = cookieHeaderFromValues(setCookieValues(revokedImp));
  await postJson(
    s.a,
    origin,
    "/admin/revoke-user-sessions",
    { userId: impAdmin.userId },
    serverAdminCookie,
  );
  const stopRevoked = await postJson(
    s.b,
    origin,
    "/admin/stop-impersonating",
    {},
    revokedImpersonatedCookie,
  );
  expect(stopRevoked.status).toBe(500);
  expect(((await stopRevoked.json()) as { message?: string }).message).toBe(
    "Failed to find admin session",
  );
  const revokedOp = await getJson(
    s.a,
    origin,
    "/admin/list-users",
    impAdmin.cookie,
  );
  expect(revokedOp.status).toBe(401);
  const stillImpersonated = await getJson(
    s.a,
    origin,
    "/get-session?disableCookieCache=true",
    revokedImpersonatedCookie,
  );
  expect(
    ((await stillImpersonated.json()) as { user: { id?: string } }).user.id,
  ).toBe(impTarget.userId);

  // Demoted and banned admin sessions are rejected authoritatively.
  const demotedAdmin = await makeAdminViaDb(s, s.a, "demoted-admin");
  await postJson(
    s.a,
    origin,
    "/admin/set-role",
    { userId: demotedAdmin.userId, role: "user" },
    serverAdminCookie,
  );
  const demotedList = await getJson(
    s.a,
    origin,
    "/admin/list-users",
    demotedAdmin.cookie,
  );
  expect(demotedList.status).toBe(403);
  expect(((await demotedList.json()) as { code?: string }).code).toBe(
    "YOU_ARE_NOT_ALLOWED_TO_LIST_USERS",
  );
  const demotedHp = await postJson(
    s.a,
    origin,
    "/admin/has-permission",
    { permissions: { user: ["set-role"] } },
    demotedAdmin.cookie,
  );
  expect(await demotedHp.json()).toEqual({ error: null, success: false });
  await postJson(
    s.a,
    origin,
    "/admin/set-role",
    { userId: demotedAdmin.userId, role: "admin" },
    serverAdminCookie,
  );
  await postJson(
    s.a,
    origin,
    "/admin/ban-user",
    { userId: demotedAdmin.userId },
    serverAdminCookie,
  );
  const bannedAdminList = await getJson(
    s.a,
    origin,
    "/admin/list-users",
    demotedAdmin.cookie,
  );
  expect(bannedAdminList.status).toBe(401);

  // removeUser.
  const removeTarget = await signUpUser(s, s.a, "remove-target");
  const removeRes = await postJson(
    s.a,
    origin,
    "/admin/remove-user",
    { userId: removeTarget.userId },
    serverAdminCookie,
  );
  expect(removeRes.status).toBe(200);
  expect(await removeRes.json()).toEqual({ success: true });
  expect(await rowsFor(s, "user", `"id" = '${removeTarget.userId}'`)).toHaveLength(0);
  expect(await rowsFor(s, "session", `"userId" = '${removeTarget.userId}'`)).toHaveLength(0);
  expect(
    await (await getJson(s.a, origin, "/get-session?disableCookieCache=true", removeTarget.cookie)).json(),
  ).toBeNull();
  const removeSelf = await postJson(
    s.a,
    origin,
    "/admin/remove-user",
    { userId: adminId },
    serverAdminCookie,
  );
  expect(removeSelf.status).toBe(400);
  expect(((await removeSelf.json()) as { code?: string }).code).toBe(
    "YOU_CANNOT_REMOVE_YOURSELF",
  );
  expect(
    (
      await postJson(
        s.a,
        origin,
        "/admin/remove-user",
        { userId: removeTarget.userId },
        nonAdmin.cookie,
      )
    ).status,
  ).toBe(403);
  expect(
    (
      await postJson(
        s.a,
        origin,
        "/admin/remove-user",
        { userId: "missing-user" },
        serverAdminCookie,
      )
    ).status,
  ).toBe(404);

  // Facade and direct probe surfaces.
  const facadeList = envelopeValue(
    await s.a.direct("admin.facade.listUsers", {
      cookie: serverAdminCookie,
      query: { filterField: "role", filterOperator: "eq", filterValue: "admin" },
    }),
  ) as { users: Array<{ role?: string }>; total: number };
  expect(facadeList.total).toBeGreaterThanOrEqual(1);
  expect(facadeList.users.every((user) => user.role === "admin")).toBe(true);
  const facadeGet = envelopeValue(
    await s.a.direct("admin.facade.getUser", {
      cookie: serverAdminCookie,
      query: { id: target.userId },
    }),
  ) as { email?: string };
  expect(facadeGet.email).toBe(target.email);
  const directList = (await s.a.direct("admin.direct.listUsers", {
    cookie: serverAdminCookie,
    query: { limit: 1 },
  })) as { ok: boolean; value: { users: unknown[]; total: number } };
  expect(directList.ok).toBe(true);
  expect(directList.value.users).toHaveLength(1);
  const directHp = (await s.a.direct("admin.direct.hasPermission", {
    body: { role: "admin", permissions: { user: ["create"] } },
  })) as { ok: boolean; value: { error: null; success: boolean } };
  expect(directHp.ok).toBe(true);
  expect(directHp.value).toEqual({ error: null, success: true });
  // Probe operations are never public HTTP routes.
  expect((await postJson(s.a, origin, "/admin.facade.listUsers", {})).status).toBe(404);
  expect((await postJson(s.a, origin, "/admin.direct.listUsers", {})).status).toBe(404);
});

it("admin atomic refresh guard blocks ban race on Blood", async () => {
  await runPair(adminProfile, async (s) => {
    if (s.pairing.a === "upstream" && s.pairing.b === "upstream") return;
    await clearTables(s);
    const origin = s.profile.origin;
    const bloodSide = s.pairing.a === "blood" ? s.a : s.b;
    const adminSide = bloodSide === s.a ? s.b : s.a;
    const admin = await makeAdminViaDb(s, adminSide, "guard-admin");
    const target = await signUpUser(s, bloodSide, "guard-target");
    const signin = await postJson(bloodSide, origin, "/sign-in/email", {
      email: target.email,
      password: target.password,
    });
    expect(signin.status).toBe(200);
    const targetCookie = cookieHeaderFromValues(setCookieValues(signin));
    await s.db.query(
      'UPDATE "public"."session" SET "expiresAt" = now() + interval \'60 seconds\' WHERE "userId" = $1',
      [target.userId],
    );
    const suffix = randomBytes(6).toString("hex");
    const deleteTrigger = `admin_guard_delete_${suffix}`;
    const deleteFunction = `admin_guard_delete_fn_${suffix}`;
    await s.db.query(
      `CREATE OR REPLACE FUNCTION public."${deleteFunction}"()
       RETURNS trigger LANGUAGE plpgsql AS $$
       BEGIN
         PERFORM pg_sleep(0.5);
         RETURN NULL;
       END
       $$`,
    );
    await s.db.query(
      `CREATE TRIGGER "${deleteTrigger}"
       BEFORE DELETE ON "public"."session"
       FOR EACH STATEMENT
       EXECUTE FUNCTION public."${deleteFunction}"()`,
    );
    const locker = await s.db.connect();
    try {
      await locker.query("BEGIN");
      await locker.query('LOCK TABLE "public"."session" IN SHARE MODE');
      const refresh = getJson(
        bloodSide,
        origin,
        "/get-session?disableCookieCache=true",
        targetCookie,
      );
      await waitForCondition(async () => {
        const waiting = await s.db.query(
          `SELECT count(*)::int AS waiting
             FROM pg_locks l
             JOIN pg_class c ON c.oid = l.relation
            WHERE c.relname = 'session' AND NOT l.granted
              AND l.pid IN (
                SELECT pid FROM pg_stat_activity
                 WHERE datname = current_database()
              )`,
        );
        return Number(
          (waiting.rows[0] as { waiting?: number } | undefined)?.waiting ?? 0,
        ) >= 1;
      }, "refresh waiting on session table lock");
      const banPromise = postJson(
        adminSide,
        origin,
        "/admin/ban-user",
        { userId: target.userId },
        admin.cookie,
      );
      await waitForCondition(async () => {
        const row = await s.db.query(
          'SELECT "banned" FROM "public"."user" WHERE "id" = $1',
          [target.userId],
        );
        return (row.rows[0] as { banned?: boolean } | undefined)?.banned === true;
      }, "ban user update commit");
      await locker.query("COMMIT");
      const ban = await banPromise;
      expect(
        ((await ban.json()) as { user: { banned?: boolean } }).user.banned,
      ).toBe(true);
      const refreshRes = await refresh;
      const userSessionRows = await rowsFor(
        s,
        "session",
        `"userId" = '${target.userId}'`,
      );
      expect(userSessionRows).toHaveLength(0);
      expect(
        await (
          await getJson(
            bloodSide,
            origin,
            "/get-session?disableCookieCache=true",
            targetCookie,
          )
        ).json(),
      ).toBeNull();
      expect(refreshRes.status).toBe(401);
      expect(((await refreshRes.json()) as { code?: string }).code).toBe(
        "FAILED_TO_GET_SESSION",
      );
      for (const cookie of refreshRes.headers
        .getSetCookie()
        .filter((entry) => entry.startsWith("better-auth.session_token="))) {
        expect(cookie).toMatch(/max-age=0/i);
      }
    } finally {
      try {
        await locker.query("ROLLBACK");
      } catch {
        // Transaction already committed.
      }
      locker.release();
      await s.db.query(
        `DROP TRIGGER IF EXISTS "${deleteTrigger}" ON "public"."session"`,
      );
      await s.db.query(
        `DROP FUNCTION IF EXISTS public."${deleteFunction}"()`,
      );
    }
  });
}, { timeout: 600_000 });

it("admin disabled sibling has no routes, schema or features", async () => {
  await runPair(adminDisabledProfile, async (s) => {
    await clearTables(s);
    const origin = s.profile.origin;
    const email = `disabled-${randomBytes(6).toString("hex")}@example.test`;
    const password = `Synthetic-Pass-${randomBytes(8).toString("hex")}`;
    const signup = await postJson(s.a, origin, "/sign-up/email", {
      name: "Disabled User",
      email,
      password,
    });
    expect(signup.status).toBe(200);
    const signupBody = (await signup.json()) as { user: Record<string, unknown> };
    expect(signupBody.user.role).toBeUndefined();
    expect(signupBody.user.banned).toBeUndefined();
    const signin = await postJson(s.a, origin, "/sign-in/email", { email, password });
    expect(signin.status).toBe(200);
    const cookie = cookieHeaderFromValues(setCookieValues(signin));
    const paths: Array<[string, string, string?]> = [
      ["POST", "/admin/set-role", JSON.stringify({ userId: "x", role: "admin" })],
      ["GET", "/admin/get-user?id=x"],
      ["POST", "/admin/create-user", JSON.stringify({ email: "x@example.test", name: "x", password: "x" })],
      ["POST", "/admin/update-user", JSON.stringify({ userId: "x", data: { name: "y" } })],
      ["GET", "/admin/list-users"],
      ["POST", "/admin/list-user-sessions", JSON.stringify({ userId: "x" })],
      ["POST", "/admin/unban-user", JSON.stringify({ userId: "x" })],
      ["POST", "/admin/ban-user", JSON.stringify({ userId: "x" })],
      ["POST", "/admin/impersonate-user", JSON.stringify({ userId: "x" })],
      ["POST", "/admin/stop-impersonating", JSON.stringify({})],
      ["POST", "/admin/revoke-user-session", JSON.stringify({ sessionToken: "x" })],
      ["POST", "/admin/revoke-user-sessions", JSON.stringify({ userId: "x" })],
      ["POST", "/admin/remove-user", JSON.stringify({ userId: "x" })],
      ["POST", "/admin/set-user-password", JSON.stringify({ userId: "x", newPassword: "newPassword" })],
      ["POST", "/admin/has-permission", JSON.stringify({ permissions: { user: ["list"] } })],
    ];
    for (const [method, path, body] of paths) {
      const response = await s.a.request(path, {
        method,
        credentials: "omit",
        headers: { "content-type": "application/json", cookie, origin },
        ...(method === "POST" ? { body: body ?? "{}" } : {}),
      });
      expect(response.status, `${method} ${path}`).toBe(404);
    }
    const userColumns = await s.db.query(
      "SELECT column_name FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'user'",
    );
    const userCols = (userColumns.rows as Array<{ column_name: string }>).map(
      (row) => row.column_name,
    );
    for (const absent of ["role", "banned", "banReason", "banExpires"]) {
      expect(userCols).not.toContain(absent);
    }
    const sessionColumns = await s.db.query(
      "SELECT column_name FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'session'",
    );
    const sessionCols = (sessionColumns.rows as Array<{ column_name: string }>).map(
      (row) => row.column_name,
    );
    expect(sessionCols).not.toContain("impersonatedBy");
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
        public_types: string[];
      };
      expect(summary.features).not.toContain("admin");
      expect(summary.operations.some((op) => op.id === "setRole")).toBe(false);
      expect(summary.public_types).not.toContain("AdminUser");
    }
  });
}, { timeout: 600_000 });

it("admin custom roles, field permissions and adminRoles gating", async () => {
  await runPair(adminCustomProfile, async (s) => {
    await clearTables(s);
    const origin = s.profile.origin;
    const superAdmin = await signUpUser(s, s.a, "super-admin");
    await s.db.query(
      'UPDATE "public"."user" SET "role" = $1 WHERE "id" = $2',
      ["super-admin", superAdmin.userId],
    );
    const superCookie = await signInAdmin(s, s.a, superAdmin);
    const support = await signUpUser(s, s.a, "support");
    await s.db.query(
      'UPDATE "public"."user" SET "role" = $1 WHERE "id" = $2',
      ["support", support.userId],
    );
    const supportCookie = await signInAdmin(s, s.a, support);
    const creator = await signUpUser(s, s.a, "creator");
    await s.db.query(
      'UPDATE "public"."user" SET "role" = $1 WHERE "id" = $2',
      ["creator", creator.userId],
    );
    const creatorCookie = await signInAdmin(s, s.a, creator);
    const target = await signUpUser(s, s.a, "custom-target");

    // Non-existent roles are rejected with custom role definitions.
    const badRole = await postJson(
      s.a,
      origin,
      "/admin/set-role",
      { userId: target.userId, role: ["user", "non-user"] },
      superCookie,
    );
    expect(badRole.status).toBe(400);
    expect(((await badRole.json()) as { code?: string }).code).toBe(
      "YOU_ARE_NOT_ALLOWED_TO_SET_NON_EXISTENT_VALUE",
    );
    const badRoleCreate = await postJson(
      s.a,
      origin,
      "/admin/create-user",
      {
        name: "Bad Role",
        email: `bad-role-${randomBytes(4).toString("hex")}@example.test`,
        password: "test",
        data: { role: "non-user" },
      },
      superCookie,
    );
    expect(badRoleCreate.status).toBe(400);
    expect(((await badRoleCreate.json()) as { code?: string }).code).toBe(
      "YOU_ARE_NOT_ALLOWED_TO_SET_NON_EXISTENT_VALUE",
    );
    const badRoleUpdate = await postJson(
      s.a,
      origin,
      "/admin/update-user",
      { userId: target.userId, data: { role: "non-user" } },
      superCookie,
    );
    expect(badRoleUpdate.status).toBe(400);

    // Support can update name but not role/ban/email/phone.
    const supportUpdate = await postJson(
      s.a,
      origin,
      "/admin/update-user",
      { userId: target.userId, data: { name: "Support Updated" } },
      supportCookie,
    );
    expect(supportUpdate.status).toBe(200);
    expect(((await supportUpdate.json()) as { name?: string }).name).toBe("Support Updated");
    for (const [data, code] of [
      [{ role: "admin" }, "YOU_ARE_NOT_ALLOWED_TO_CHANGE_USERS_ROLE"],
      [{ banned: true, banReason: "self-served" }, "YOU_ARE_NOT_ALLOWED_TO_BAN_USERS"],
      [{ email: "new@example.test", emailVerified: true }, "YOU_ARE_NOT_ALLOWED_TO_SET_USERS_EMAIL"],
      [{ phoneNumber: "+15550000001" }, "YOU_ARE_NOT_ALLOWED_TO_SET_USERS_PHONE_NUMBER"],
    ] as const) {
      const res = await postJson(
        s.a,
        origin,
        "/admin/update-user",
        { userId: target.userId, data },
        supportCookie,
      );
      expect(res.status, JSON.stringify(data)).toBe(403);
      expect(((await res.json()) as { code?: string }).code, JSON.stringify(data)).toBe(code);
    }

    // Creator can create without role but cannot assign roles.
    const creatorOk = await postJson(
      s.a,
      origin,
      "/admin/create-user",
      {
        name: "Creator Made",
        email: `creator-made-${randomBytes(4).toString("hex")}@example.test`,
        password: "test",
      },
      creatorCookie,
    );
    expect(creatorOk.status).toBe(200);
    expect(((await creatorOk.json()) as { user: { role?: string } }).user.role).toBe("user");
    for (const body of [
      {
        name: "Creator Role",
        email: `creator-role-${randomBytes(4).toString("hex")}@example.test`,
        password: "test",
        role: "admin",
      },
      {
        name: "Creator Data Role",
        email: `creator-data-role-${randomBytes(4).toString("hex")}@example.test`,
        password: "test",
        data: { role: "admin" },
      },
    ]) {
      const res = await postJson(s.a, origin, "/admin/create-user", body, creatorCookie);
      expect(res.status).toBe(403);
      expect(((await res.json()) as { code?: string }).code).toBe(
        "YOU_ARE_NOT_ALLOWED_TO_CHANGE_USERS_ROLE",
      );
    }

    // Custom adminRoles: admin role is not an admin target, super-admin is.
    const regularAdmin = await createUserDirect(s.a, {
      name: "Regular Admin",
      email: `regular-admin-${randomBytes(4).toString("hex")}@example.test`,
      password: "test",
      role: "admin",
    });
    const regularAdminCookie = await signInAdmin(s, s.a, {
      email: String(regularAdmin.email),
      password: "test",
    });
    const impRegularAdmin = await postJson(
      s.a,
      origin,
      "/admin/impersonate-user",
      { userId: String(regularAdmin.id) },
      regularAdminCookie,
    );
    expect(impRegularAdmin.status).toBe(200);
    const superTarget = await createUserDirect(s.a, {
      name: "Super Target",
      email: `super-target-${randomBytes(4).toString("hex")}@example.test`,
      password: "test",
      role: "super-admin",
    });
    const impSuperDenied = await postJson(
      s.a,
      origin,
      "/admin/impersonate-user",
      { userId: String(superTarget.id) },
      regularAdminCookie,
    );
    expect(impSuperDenied.status).toBe(403);
    expect(((await impSuperDenied.json()) as { code?: string }).code).toBe(
      "YOU_CANNOT_IMPERSONATE_ADMINS",
    );
    const impSuperAllowed = await postJson(
      s.a,
      origin,
      "/admin/impersonate-user",
      { userId: String(superTarget.id) },
      superCookie,
    );
    expect(impSuperAllowed.status).toBe(200);
  });
}, { timeout: 600_000 });

it("admin options, adminUserIds, defaults and banned message", async () => {
  await runPair(adminOptionsProfile, async (s) => {
    await clearTables(s);
    const origin = s.profile.origin;
    const first = await signUpUser(s, s.a, "first");
    expect(first.userId).toBe("cfg_user-1");
    expect(first.signupBody.role).toBe("member");
    const second = await signUpUser(s, s.a, "second");
    expect(second.signupBody.role).toBe("member");
    // adminUserIds grants full admin permissions without an admin role.
    const list = await getJson(s.a, origin, "/admin/list-users", first.cookie);
    expect(list.status).toBe(200);
    expect(((await list.json()) as { total: number }).total).toBeGreaterThanOrEqual(2);
    const secondList = await getJson(s.a, origin, "/admin/list-users", second.cookie);
    expect(secondList.status).toBe(403);
    const hp = await postJson(
      s.a,
      origin,
      "/admin/has-permission",
      { permissions: { user: ["list"] } },
      first.cookie,
    );
    expect(await hp.json()).toEqual({ error: null, success: true });
    // Default ban reason and expiry.
    const ban = await postJson(
      s.a,
      origin,
      "/admin/ban-user",
      { userId: second.userId },
      first.cookie,
    );
    expect(ban.status).toBe(200);
    const banBody = (await ban.json()) as {
      user: { banned?: boolean; banReason?: string; banExpires?: string };
    };
    expect(banBody.user.banned).toBe(true);
    expect(banBody.user.banReason).toBe("Spam");
    expect(typeof banBody.user.banExpires).toBe("string");
    const expiresMs = Date.parse(String(banBody.user.banExpires));
    expect(expiresMs - Date.now()).toBeGreaterThan(3000_000);
    expect(expiresMs - Date.now()).toBeLessThanOrEqual(3700_000);
    const bannedSignIn = await postJson(s.a, origin, "/sign-in/email", {
      email: second.email,
      password: second.password,
    });
    expect(bannedSignIn.status).toBe(403);
    const bannedBody = (await bannedSignIn.json()) as { message?: string; code?: string };
    expect(bannedBody.code).toBe("BANNED_USER");
    expect(bannedBody.message).toBe("Custom banned user message");
    await postJson(
      s.a,
      origin,
      "/admin/unban-user",
      { userId: second.userId },
      first.cookie,
    );
    // Default impersonation session duration ~120s.
    const imp = await postJson(
      s.a,
      origin,
      "/admin/impersonate-user",
      { userId: second.userId },
      first.cookie,
    );
    expect(imp.status).toBe(200);
    const impBody = (await imp.json()) as { session: { expiresAt?: string } };
    const sessionExpires = Date.parse(String(impBody.session.expiresAt));
    expect(sessionExpires - Date.now()).toBeGreaterThan(60_000);
    expect(sessionExpires - Date.now()).toBeLessThanOrEqual(130_000);
    // allowImpersonatingAdmins lets adminUserIds impersonate an admin role user.
    const adminRoleUser = await createUserDirect(s.a, {
      name: "Admin Role",
      email: `admin-role-${randomBytes(4).toString("hex")}@example.test`,
      password: "test",
      role: "admin",
    });
    const impAdmin = await postJson(
      s.a,
      origin,
      "/admin/impersonate-user",
      { userId: String(adminRoleUser.id) },
      first.cookie,
    );
    expect(impAdmin.status).toBe(200);
    // Isolate allowImpersonatingAdmins from adminUserIds: a role-based admin
    // without impersonate-admins and not in adminUserIds can still impersonate.
    const roleAdminActor = await createUserDirect(s.a, {
      name: "Role Admin Actor",
      email: `role-admin-actor-${randomBytes(4).toString("hex")}@example.test`,
      password: "test",
      role: "admin",
    });
    const roleAdminCookie = await signInAdmin(s, s.a, {
      email: String(roleAdminActor.email),
      password: "test",
    });
    const roleAdminTarget = await createUserDirect(s.a, {
      name: "Role Admin Target",
      email: `role-admin-target-${randomBytes(4).toString("hex")}@example.test`,
      password: "test",
      role: "admin",
    });
    const impRoleAdmin = await postJson(
      s.a,
      origin,
      "/admin/impersonate-user",
      { userId: String(roleAdminTarget.id) },
      roleAdminCookie,
    );
    expect(impRoleAdmin.status).toBe(200);
  });
}, { timeout: 600_000 });

it("admin createUser honors validateUserInfo provisioning gate", async () => {
  await runPair(adminValidationProfile, async (s) => {
    await clearTables(s);
    const result = (await s.a.direct("admin.facade.createUser", {
      body: {
        name: "Blocked Admin User",
        email: `blocked-${randomBytes(5).toString("hex")}@example.test`,
        password: "test",
      },
    })) as {
      ok: boolean;
      status?: number;
      code?: string;
      message?: string;
    };
    expect(result.ok).toBe(false);
    expect(result.status).toBe(403);
    expect(result.code).toBe("admin_create_blocked");
    expect(result.message).toBe("This email domain is not allowed");
    expect(await rowsFor(s, "user")).toHaveLength(0);
  });
}, { timeout: 600_000 });

it("admin edge option values match pinned semantics", async () => {
  await runPair(adminEdgeProfile, async (s) => {
    await clearTables(s);
    const origin = s.profile.origin;
    const actor = await signUpUser(s, s.a, "edge-actor", { liveHttp: true });
    expect(actor.signupBody.role).toBe("user,admin");
    const hp = await postJson(
      s.a,
      origin,
      "/admin/has-permission",
      { permissions: { user: ["create"] } },
      actor.cookie,
    );
    expect(hp.status).toBe(200);
    expect(await hp.json()).toEqual({ error: null, success: true });
    const target = await signUpUser(s, s.a, "edge-target");
    const ban = await postJson(
      s.a,
      origin,
      "/admin/ban-user",
      { userId: target.userId },
      actor.cookie,
    );
    expect(ban.status).toBe(200);
    const banBody = (await ban.json()) as {
      user: { banned?: boolean; banExpires?: string | null };
    };
    expect(banBody.user.banned).toBe(true);
    expect(banBody.user.banExpires).toBeNull();
    const unban = await postJson(
      s.a,
      origin,
      "/admin/unban-user",
      { userId: target.userId },
      actor.cookie,
    );
    expect(unban.status).toBe(200);
    const imp = await postJson(
      s.a,
      origin,
      "/admin/impersonate-user",
      { userId: target.userId },
      actor.cookie,
    );
    expect(imp.status).toBe(200);
    const impBody = (await imp.json()) as { session: { expiresAt?: string } };
    const expiresDelta = Date.parse(String(impBody.session.expiresAt)) - Date.now();
    expect(expiresDelta).toBeGreaterThan(3500_000);
    expect(expiresDelta).toBeLessThanOrEqual(3700_000);
    const adminTarget = await createUserDirect(s.a, {
      name: "Edge Admin Target",
      email: `edge-admin-${randomBytes(4).toString("hex")}@example.test`,
      password: "test",
      role: "admin",
    });
    const impAdmin = await postJson(
      s.a,
      origin,
      "/admin/impersonate-user",
      { userId: String(adminTarget.id) },
      actor.cookie,
    );
    expect(impAdmin.status).toBe(200);
  });
}, { timeout: 600_000 });

it("admin mapped schema, migrations and schema CLI parity", async () => {
  await runPair(adminMappedProfile, async (s) => {
    await clearTables(s, "auth_alt");
    const origin = s.profile.origin;
    await s.db.query(
      'ALTER TABLE "auth_alt"."app_user" ADD COLUMN IF NOT EXISTS "app_unknown" text DEFAULT \'keep\'',
    );
    await s.db.query(
      'ALTER TABLE "auth_alt"."app_session" ADD COLUMN IF NOT EXISTS "session_unknown" text DEFAULT \'keep-session\'',
    );
    const admin = await signUpUser(s, s.a, "mapped-admin", {
      schema: "auth_alt",
      userTable: "app_user",
      emailColumn: "email_address",
      verifiedColumn: "email_verified",
      signIn: false,
    });
    expect(admin.userId).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/,
    );
    await s.db.query(
      'UPDATE "auth_alt"."app_user" SET "user_role" = $1 WHERE "id" = $2',
      ["admin", admin.userId],
    );
    const adminCookie = await signInAdmin(s, s.a, admin);
    const target = await signUpUser(s, s.a, "mapped-target", {
      schema: "auth_alt",
      userTable: "app_user",
      emailColumn: "email_address",
      verifiedColumn: "email_verified",
    });
    const mappedUser = (await (
      await getJson(
        s.a,
        origin,
        `/admin/get-user?id=${target.userId}`,
        adminCookie,
      )
    ).json()) as { role?: string; banned?: boolean; email?: string };
    expect(mappedUser.email).toBe(target.email);
    expect(mappedUser.role).toBe("user");
    expect(mappedUser.banned).toBe(false);
    const mappedBan = await postJson(
      s.a,
      origin,
      "/admin/ban-user",
      { userId: target.userId, banReason: "Mapped reason", banExpiresIn: 3600 },
      adminCookie,
    );
    expect(mappedBan.status).toBe(200);
    const mappedBanBody = (await mappedBan.json()) as {
      user: { banned?: boolean; banReason?: string; banExpires?: string };
    };
    expect(mappedBanBody.user.banned).toBe(true);
    expect(mappedBanBody.user.banReason).toBe("Mapped reason");
    const mappedRows = await rowsFor(
      s,
      "app_user",
      `"id" = '${target.userId}'`,
      "auth_alt",
    );
    expect(mappedRows[0]!.is_banned).toBe(true);
    expect(mappedRows[0]!.ban_reason).toBe("Mapped reason");
    expect(mappedRows[0]!.ban_expires).toBeTruthy();
    expect(mappedRows[0]!.app_unknown).toBe("keep");
    await postJson(
      s.a,
      origin,
      "/admin/unban-user",
      { userId: target.userId },
      adminCookie,
    );
    const mappedSignin = await signInAdmin(s, s.a, target);
    const mappedImp = await postJson(
      s.a,
      origin,
      "/admin/impersonate-user",
      { userId: target.userId },
      adminCookie,
    );
    expect(mappedImp.status).toBe(200);
    const mappedImpBody = (await mappedImp.json()) as {
      session: { impersonatedBy?: string };
    };
    expect(mappedImpBody.session.impersonatedBy).toBe(admin.userId);
    const sessionRows = await rowsFor(
      s,
      "app_session",
      `"user_id" = '${target.userId}'`,
      "auth_alt",
    );
    const impersonatedRow = sessionRows.find(
      (row) => row.impersonated_by === admin.userId,
    );
    expect(impersonatedRow).toBeDefined();
    expect(impersonatedRow!.session_unknown).toBe("keep-session");
    expect(mappedSignin.length).toBeGreaterThan(0);

    const schemaTool = await ensureSchemaTool();
    const configPath = join(
      "/tmp/opencode",
      `admin-schema-${randomBytes(6).toString("hex")}.toml`,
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

  await runPair(adminSerialProfile, async (s) => {
    await clearTables(s);
    const origin = s.profile.origin;
    const admin = await makeAdminViaDb(s, s.a, "serial-admin");
    expect(admin.userId).toMatch(/^\d+$/);
    const target = await signUpUser(s, s.a, "serial-target");
    const targetIdNumber = Number(target.userId);
    const ban = await postJson(
      s.a,
      origin,
      "/admin/ban-user",
      { userId: targetIdNumber },
      admin.cookie,
    );
    expect(ban.status).toBe(200);
    expect(((await ban.json()) as { user: { id?: string; banned?: boolean } }).user.banned).toBe(true);
    const listSessions = await postJson(
      s.a,
      origin,
      "/admin/list-user-sessions",
      { userId: targetIdNumber },
      admin.cookie,
    );
    expect(listSessions.status).toBe(200);
    const hp = (await s.a.direct("admin.direct.hasPermission", {
      body: { userId: targetIdNumber, permissions: { user: ["list"] } },
    })) as { ok: boolean; value: { error: null; success: boolean } };
    expect(hp.ok).toBe(true);
    expect(hp.value).toEqual({ error: null, success: false });
    const schemaTool = await ensureSchemaTool();
    const configPath = join(
      "/tmp/opencode",
      `admin-serial-schema-${randomBytes(6).toString("hex")}.toml`,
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
}, { timeout: 600_000 });

it("admin profile, TOML validation and additive migrations", async () => {
  expect(() =>
    referenceProfile({
      ...adminProfile,
      admin: { ...adminProfile.admin!, unknown: true },
    } as never),
  ).toThrow(/admin/i);
  expect(() =>
    referenceProfile({
      ...adminProfile,
      admin: {
        ...adminProfile.admin!,
        adminRoles: ["non-existent-role"],
        roles: { user: { user: [], session: [] } },
      },
    } as never),
  ).toThrow(/adminRoles/i);
  expect(() =>
    referenceProfile({
      ...adminProfile,
      admin: {
        ...adminProfile.admin!,
        adminRoles: ["non-existent-role"],
      },
    } as never),
  ).toThrow(/adminRoles/i);
  expect(() =>
    referenceProfile({
      ...adminProfile,
      admin: {
        ...adminProfile.admin!,
        adminRoles: "admin, user",
      },
    } as never),
  ).toThrow(/adminRoles/i);
  const edgeProfile = referenceProfile({
    ...adminProfile,
    admin: {
      ...adminProfile.admin!,
      defaultRole: "user,admin",
      adminRoles: [],
      defaultBanExpiresIn: 0,
      impersonationSessionDuration: 31_536_001,
    },
  } as never);
  expect(edgeProfile.admin?.defaultRole).toBe("user,admin");
  expect(edgeProfile.admin?.adminRoles).toEqual([]);
  expect(edgeProfile.admin?.defaultBanExpiresIn).toBe(0);
  expect(edgeProfile.admin?.impersonationSessionDuration).toBe(31_536_001);
  const edgeRendered = renderBloodHostConfig({
    ...adminProfile,
    admin: {
      ...adminProfile.admin!,
      defaultRole: "user,admin",
      adminRoles: [],
      defaultBanExpiresIn: -1.5,
      impersonationSessionDuration: 0.25,
    },
  } as never);
  expect(edgeRendered).toContain('default_role = "user,admin"');
  expect(edgeRendered).toContain("admin_roles = []");
  expect(edgeRendered).toContain("default_ban_expires_in = -1.5");
  expect(edgeRendered).toContain("impersonation_session_duration = 0.25");
  const edgeSchemaTool = await ensureSchemaTool();
  const edgeConfigPath = join(
    "/tmp/opencode",
    `admin-edge-config-${randomBytes(6).toString("hex")}.toml`,
  );
  await writeFile(edgeConfigPath, edgeRendered, "utf8");
  try {
    await withDatabase(async (url) => {
      const env: NodeJS.ProcessEnv = {
        ...process.env,
        BETTER_AUTH_URL: adminProfile.origin,
        BETTER_AUTH_SECRET: adminProfile.keys.secret,
        DATABASE_URL: url,
      };
      delete env.BETTER_AUTH_SECRETS;
      const preview = spawnSync(edgeSchemaTool, ["preview", edgeConfigPath], {
        cwd: join(process.cwd(), ".."),
        env,
        encoding: "utf8",
        timeout: 30_000,
      });
      expect(preview.status, preview.stderr).toBe(0);
      expect(preview.stdout.trim().length).toBeGreaterThan(0);
    });
  } finally {
    await rm(edgeConfigPath, { force: true });
  }
  expect(() =>
    renderBloodHostConfig({
      ...adminProfile,
      admin: {
        ...adminProfile.admin!,
        bannedUserMessage: async () => "callback",
      },
    } as never),
  ).toThrow(/callback|Unsupported|function/i);
  expect(() =>
    renderBloodHostConfig({
      ...adminProfile,
      admin: {
        ...adminProfile.admin!,
        schema: { user: { fields: { unknown: "x" } } },
      },
    } as never),
  ).toThrow(/admin/i);
  expect(() =>
    renderBloodHostConfig({
      ...adminProfile,
      admin: {
        ...adminProfile.admin!,
        schema: { session: { fields: { unknown: "x" } } },
      },
    } as never),
  ).toThrow(/admin/i);

  const rendered = renderBloodHostConfig(adminProfile);
  expect(rendered).toContain("[auth.admin]");
  expect(rendered).toContain("default_role = \"user\"");
  expect(rendered).not.toContain(adminProfile.keys.secret);
  const customRendered = renderBloodHostConfig(adminCustomProfile);
  expect(customRendered).toContain("admin_roles = [\"super-admin\"]");
  expect(customRendered).toContain("[[auth.admin.role_statements]]");
  const optionsRendered = renderBloodHostConfig(adminOptionsProfile);
  expect(optionsRendered).toContain("admin_user_ids = [\"cfg_user-1\"]");
  expect(optionsRendered).toContain("banned_user_message = \"Custom banned user message\"");
  const mappedRendered = renderBloodHostConfig(adminMappedProfile);
  expect(mappedRendered).toContain("user_role");
  expect(mappedRendered).toContain("impersonated_by");

  const hosts = await ensureBloodHosts();
  const secret = "synthetic-admin-startup-secret-0123456789";
  const dbPassword = "synthetic-admin-db-password";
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
    const directory = await mkdtemp("/tmp/opencode/admin-startup-");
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
      label: "disabled feature with enabled table",
      text: startupToml(["admin = false", "", "[auth.admin]", "enabled = true"]),
      code: "invalid_config",
    },
    {
      label: "admin roles undefined",
      text: startupToml([
        "admin = true",
        "",
        "[auth.admin]",
        'admin_roles = ["super-admin"]',
      ]),
      code: "invalid_config",
    },
    {
      label: "duration wrong type",
      text: startupToml([
        "admin = true",
        "",
        "[auth.admin]",
        'default_ban_expires_in = "zero"',
      ]),
      code: "invalid_config",
    },
    {
      label: "unknown admin key",
      text: startupToml([
        "admin = true",
        "",
        "[auth.admin]",
        "bannedUserMessage = \"x\"",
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

  // Additive migration compatibility: disabled schema -> enabled admin schema.
  const schemaTool = await ensureSchemaTool();
  await withDatabase(async (url) => {
    await migrateReference(adminDisabledProfile, url);
    const configPath = join(
      "/tmp/opencode",
      `admin-additive-${randomBytes(6).toString("hex")}.toml`,
    );
    await writeFile(configPath, renderBloodHostConfig(adminProfile), "utf8");
    const env: NodeJS.ProcessEnv = {
      ...process.env,
      BETTER_AUTH_URL: adminProfile.origin,
      BETTER_AUTH_SECRET: adminProfile.keys.secret,
      DATABASE_URL: url,
    };
    delete env.BETTER_AUTH_SECRETS;
    try {
      const preview = spawnSync(schemaTool, ["preview", configPath], {
        cwd: join(process.cwd(), ".."),
        env,
        encoding: "utf8",
        timeout: 30_000,
      });
      expect(preview.status, preview.stderr).toBe(0);
      expect(preview.stdout.trim().length).toBeGreaterThan(0);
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
    } finally {
      await rm(configPath, { force: true });
    }
  });
  await withDatabase(async (url) => {
    const configPath = join(
      "/tmp/opencode",
      `admin-empty-schema-${randomBytes(6).toString("hex")}.toml`,
    );
    await writeFile(configPath, renderBloodHostConfig(adminProfile), "utf8");
    const env: NodeJS.ProcessEnv = {
      ...process.env,
      BETTER_AUTH_URL: adminProfile.origin,
      BETTER_AUTH_SECRET: adminProfile.keys.secret,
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
    } finally {
      await rm(configPath, { force: true });
    }
  });
}, { timeout: 600_000 });

it("admin impersonation signed cookies respect key rotation", async () => {
  await runPair(adminProfile, async (s) => {
    await clearTables(s);
    const origin = s.profile.origin;
    const admin = await makeAdminViaDb(s, s.a, "rotation-admin");
    const target = await signUpUser(s, s.a, "rotation-target");
    const imp = await postJson(
      s.a,
      origin,
      "/admin/impersonate-user",
      { userId: target.userId },
      admin.cookie,
    );
    expect(imp.status).toBe(200);
    const oldCookie = cookieHeaderFromValues(setCookieValues(imp));
    const oldAdminCookie = cookieMapFromHeader(oldCookie).get(
      "better-auth.admin_session",
    );
    expect(oldAdminCookie).toBeTruthy();
    const rotated = await s.rotateKeys();
    const oldSession = await getJson(
      s.b,
      origin,
      "/get-session?disableCookieCache=true",
      oldCookie,
    );
    expect(await oldSession.json()).toBeNull();
    const oldStop = await postJson(
      s.b,
      origin,
      "/admin/stop-impersonating",
      {},
      oldCookie,
    );
    expect(oldStop.status).toBe(401);

    const freshAdminCookie = await signInAdmin(s, s.a, admin);
    const freshTargetCookie = await signInAdmin(s, s.a, target);
    expect(freshTargetCookie.length).toBeGreaterThan(0);
    const freshImp = await postJson(
      s.a,
      origin,
      "/admin/impersonate-user",
      { userId: target.userId },
      freshAdminCookie,
    );
    expect(freshImp.status).toBe(200);
    const freshCookie = cookieHeaderFromValues(setCookieValues(freshImp));
    const newAdminCookie = cookieMapFromHeader(freshCookie).get(
      "better-auth.admin_session",
    );
    expect(newAdminCookie).toBeTruthy();
    expect(newAdminCookie).not.toBe(oldAdminCookie);
    const freshStop = await postJson(
      s.b,
      origin,
      "/admin/stop-impersonating",
      {},
      freshCookie,
    );
    expect(freshStop.status).toBe(200);
    const restored = applySetCookies(freshCookie, freshStop);
    const restoredSession = await getJson(
      s.b,
      origin,
      "/get-session?disableCookieCache=true",
      restored,
    );
    expect(
      ((await restoredSession.json()) as { user: { id?: string } }).user.id,
    ).toBe(admin.userId);
    expect(rotated.keys.secret).not.toBe(adminProfile.keys.secret);
  });
}, { timeout: 600_000 });

// Keep unused profile type import referenced for strict typechecking.
const _profiles: Profile[] = [
  adminProfile,
  adminDisabledProfile,
  adminCustomProfile,
  adminOptionsProfile,
  adminMappedProfile,
  adminSerialProfile,
  adminEdgeProfile,
  adminValidationProfile,
];
void _profiles;
