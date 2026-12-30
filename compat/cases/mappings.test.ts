import { spawnSync } from "node:child_process";
import { Pool } from "pg";
import { afterAll, expect, it } from "bun:test";
import { renderBloodHostConfig, startBlood } from "../harness/blood.js";
import {
  closeDatabaseFixture,
  withDatabase,
} from "../harness/database.js";
import { migrateReference } from "../harness/peer.js";
import { runPair, type Side } from "../harness/pair.js";
import type { Profile } from "../harness/profile.js";
import { ensureProbe } from "../harness/probes.js";
import {
  mappingProfile,
  type MappingIdMode,
  type MappingSchemaMode,
} from "../profiles/mappings.js";

afterAll(async () => {
  await closeDatabaseFixture();
});

const CORE_USER_KEYS = [
  "createdAt",
  "email",
  "emailVerified",
  "id",
  "image",
  "name",
  "updatedAt",
];

const CORE_SESSION_KEYS = [
  "createdAt",
  "expiresAt",
  "id",
  "ipAddress",
  "token",
  "updatedAt",
  "userAgent",
  "userId",
];

const TEXT_ID = /^[A-Za-z0-9]{32}$/;
const UUID_ID =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const SERIAL_ID = /^[1-9][0-9]*$/;
const ISO_MILLIS = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;

type PhysicalNames = {
  schema: string;
  user: {
    table: string;
    id: string;
    name: string;
    email: string;
    emailVerified: string;
    image: string;
    createdAt: string;
    updatedAt: string;
    internal: string;
    publicNote: string;
  };
  session: {
    table: string;
    id: string;
    expiresAt: string;
    token: string;
    createdAt: string;
    updatedAt: string;
    ipAddress: string;
    userAgent: string;
    userId: string;
    internal: string;
  };
  account: {
    table: string;
    id: string;
    accountId: string;
    providerId: string;
    userId: string;
    password: string;
    meta: string;
  };
  verification: {
    table: string;
    id: string;
    identifier: string;
    value: string;
    expiresAt: string;
    createdAt: string;
    updatedAt: string;
    internal: string;
  };
  rateLimit: {
    table: string;
    id: string;
    key: string;
    count: string;
    lastRequest: string;
  };
};

function physicalNames(schemaMode: MappingSchemaMode): PhysicalNames {
  if (schemaMode === "renamed") {
    return {
      schema: "auth_alt",
      user: {
        table: "app_user",
        id: "id",
        name: "full_name",
        email: "email_address",
        emailVerified: "email_verified",
        image: "avatar_url",
        createdAt: "created_at",
        updatedAt: "updated_at",
        internal: "internal_note",
        publicNote: "public_note",
      },
      session: {
        table: "app_session",
        id: "id",
        expiresAt: "expires_at",
        token: "session_token",
        createdAt: "created_at",
        updatedAt: "updated_at",
        ipAddress: "ip_address",
        userAgent: "user_agent",
        userId: "user_id",
        internal: "session_internal",
      },
      account: {
        table: "app_account",
        id: "id",
        accountId: "account_id",
        providerId: "provider_id",
        userId: "user_id",
        password: "password_hash",
        meta: "credential_meta",
      },
      verification: {
        table: "app_verification",
        id: "id",
        identifier: "identifier_value",
        value: "stored_value",
        expiresAt: "expires_at",
        createdAt: "created_at",
        updatedAt: "updated_at",
        internal: "verification_internal",
      },
      rateLimit: {
        table: "app_rate_limit",
        id: "id",
        key: "limit_key",
        count: "hit_count",
        lastRequest: "last_request",
      },
    };
  }
  return {
    schema: "public",
    user: {
      table: "user",
      id: "id",
      name: "name",
      email: "email",
      emailVerified: "emailVerified",
      image: "image",
      createdAt: "createdAt",
      updatedAt: "updatedAt",
      internal: "internal",
      publicNote: "public_note",
    },
    session: {
      table: "session",
      id: "id",
      expiresAt: "expiresAt",
      token: "token",
      createdAt: "createdAt",
      updatedAt: "updatedAt",
      ipAddress: "ipAddress",
      userAgent: "userAgent",
      userId: "userId",
      internal: "sessionInternal",
    },
    account: {
      table: "account",
      id: "id",
      accountId: "accountId",
      providerId: "providerId",
      userId: "userId",
      password: "password",
      meta: "credentialMeta",
    },
    verification: {
      table: "verification",
      id: "id",
      identifier: "identifier",
      value: "value",
      expiresAt: "expiresAt",
      createdAt: "createdAt",
      updatedAt: "updatedAt",
      internal: "verificationInternal",
    },
    rateLimit: {
      table: "rateLimit",
      id: "id",
      key: "key",
      count: "count",
      lastRequest: "lastRequest",
    },
  };
}

function quoteIdent(name: string): string {
  return `"${name.replaceAll('"', '""')}"`;
}

function qualified(schema: string, table: string): string {
  return schema === "public"
    ? quoteIdent(table)
    : `${quoteIdent(schema)}.${quoteIdent(table)}`;
}

function expectedIdPattern(idMode: MappingIdMode): RegExp {
  if (idMode === "text") return TEXT_ID;
  if (idMode === "uuid") return UUID_ID;
  if (idMode === "serial") return SERIAL_ID;
  return /^cfg_(user|account|session)-\d+$/;
}

function expectedIdForModel(
  idMode: MappingIdMode,
  model: "user" | "account" | "session",
  value: unknown,
): void {
  const text = String(value);
  if (idMode === "configured") {
    expect(text).toMatch(new RegExp(`^cfg_${model}-[1-9][0-9]*$`));
    return;
  }
  expect(text).toMatch(expectedIdPattern(idMode));
}

async function postJson(
  side: Side,
  origin: string,
  path: string,
  payload: unknown,
): Promise<Response> {
  return await side.request(path, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      origin,
    },
    body: JSON.stringify(payload),
  });
}

async function runMappingScenario(
  idMode: MappingIdMode,
  schemaMode: MappingSchemaMode,
  s: Parameters<Parameters<typeof runPair>[1]>[0],
): Promise<void> {
  const names = physicalNames(schemaMode);
  const fixture = s.profile.fixture();
  const userTable = qualified(names.schema, names.user.table);
  const sessionTable = qualified(names.schema, names.session.table);
  const accountTable = qualified(names.schema, names.account.table);
  const notesTable = qualified(names.schema, "app_notes");

  await s.db.query(
    `ALTER TABLE ${userTable} ADD COLUMN "app_unknown" text NOT NULL DEFAULT 'keep-me'`,
  );
  await s.db.query(
    `ALTER TABLE ${sessionTable} ADD COLUMN "app_session_unknown" text NOT NULL DEFAULT 'keep-session'`,
  );
  await s.db.query(
    `CREATE TABLE ${notesTable} ("id" integer PRIMARY KEY, "note" text NOT NULL)`,
  );
  await s.db.query(
    `INSERT INTO ${notesTable} ("id", "note") VALUES (1, 'untouched')`,
  );

  const signup = await postJson(s.a, s.profile.origin, "/sign-up/email", {
    name: fixture.user.name,
    email: fixture.user.email,
    password: fixture.user.password,
    publicNote: "hello-note",
  });
  const signupText = await signup.text();
  expect(signup.status, signupText).toBe(200);
  const signupBody = JSON.parse(signupText) as {
    token: string;
    user: Record<string, unknown>;
  };
  expect(Object.keys(signupBody).sort()).toEqual(["token", "user"]);
  expect(signupBody.token).toMatch(TEXT_ID);
  const signupUser = signupBody.user;
  expect(Object.keys(signupUser).sort()).toEqual(
    [...CORE_USER_KEYS, "publicNote"].sort(),
  );
  expect(signupUser.name).toBe(fixture.user.name);
  expect(signupUser.email).toBe(fixture.user.email);
  expect(signupUser.emailVerified).toBe(false);
  expect(signupUser.image).toBeNull();
  expect(signupUser.publicNote).toBe("hello-note");
  expect(String(signupUser.createdAt)).toMatch(ISO_MILLIS);
  expect(String(signupUser.updatedAt)).toMatch(ISO_MILLIS);
  expect(typeof signupUser.id).toBe("string");
  expectedIdForModel(idMode, "user", signupUser.id);
  expect(signupUser).not.toHaveProperty("internal");
  expect(signupUser).not.toHaveProperty("password");
  expect(signupUser).not.toHaveProperty("token");
  expect(signupText).not.toContain("internal-default");

  const sessionResponse = await s.b.get("/get-session");
  const sessionText = await sessionResponse.text();
  expect(sessionResponse.status, sessionText).toBe(200);
  const sessionBody = JSON.parse(sessionText) as {
    session: Record<string, unknown>;
    user: Record<string, unknown>;
  };
  expect(Object.keys(sessionBody.session).sort()).toEqual(
    [...CORE_SESSION_KEYS].sort(),
  );
  expect(Object.keys(sessionBody.user).sort()).toEqual(
    [...CORE_USER_KEYS, "publicNote"].sort(),
  );
  expect(sessionBody.user.id).toBe(signupUser.id);
  expect(sessionBody.user.publicNote).toBe("hello-note");
  expect(sessionBody.user).not.toHaveProperty("internal");
  expect(sessionBody.user).not.toHaveProperty("password");
  expect(sessionBody.user).not.toHaveProperty("token");
  expect(sessionBody.session.token).toBe(signupBody.token);
  expect(sessionBody.session.userId).toBe(signupUser.id);
  expect(typeof sessionBody.session.id).toBe("string");
  expectedIdForModel(idMode, "session", sessionBody.session.id);
  expect(sessionBody.session).not.toHaveProperty("sessionInternal");
  expect(sessionText).not.toContain("session-hidden");
  expect(sessionText).not.toContain("internal-default");

  const userRows = await s.db.query(
    `SELECT * FROM ${userTable} WHERE ${quoteIdent(names.user.email)} = $1`,
    [fixture.user.email],
  );
  expect(userRows.rows).toHaveLength(1);
  const userRow = userRows.rows[0]!;
  expect(String(userRow[names.user.id])).toBe(String(signupUser.id));
  if (idMode === "serial") {
    expect(typeof userRow[names.user.id]).toBe("number");
  } else {
    expect(typeof userRow[names.user.id]).toBe("string");
  }
  expectedIdForModel(idMode, "user", userRow[names.user.id]);
  expect(userRow[names.user.name]).toBe(fixture.user.name);
  expect(userRow[names.user.email]).toBe(fixture.user.email);
  expect(userRow[names.user.emailVerified]).toBe(false);
  expect(userRow[names.user.image]).toBeNull();
  expect(userRow[names.user.internal]).toBe("internal-default");
  expect(userRow[names.user.publicNote]).toBe("hello-note");
  expect(userRow["app_unknown"]).toBe("keep-me");

  const accountRows = await s.db.query(
    `SELECT * FROM ${accountTable} WHERE ${quoteIdent(names.account.userId)} = $1`,
    [idMode === "serial" ? Number(signupUser.id) : signupUser.id],
  );
  expect(accountRows.rows).toHaveLength(1);
  const accountRow = accountRows.rows[0]!;
  expect(typeof accountRow[names.account.id]).toBe(
    idMode === "serial" ? "number" : "string",
  );
  expectedIdForModel(idMode, "account", accountRow[names.account.id]);
  expect(accountRow[names.account.accountId]).toBe(signupUser.id);
  expect(accountRow[names.account.providerId]).toBe("credential");
  expect(String(accountRow[names.account.userId])).toBe(String(signupUser.id));
  expect(typeof accountRow[names.account.password]).toBe("string");
  expect(String(accountRow[names.account.password]).length).toBeGreaterThan(0);
  expect(accountRow[names.account.meta]).toBe("cred-meta");

  const sessionRows = await s.db.query(
    `SELECT * FROM ${sessionTable} WHERE ${quoteIdent(names.session.token)} = $1`,
    [signupBody.token],
  );
  expect(sessionRows.rows).toHaveLength(1);
  const sessionRow = sessionRows.rows[0]!;
  expect(typeof sessionRow[names.session.id]).toBe(
    idMode === "serial" ? "number" : "string",
  );
  expectedIdForModel(idMode, "session", sessionRow[names.session.id]);
  expect(String(sessionRow[names.session.userId])).toBe(String(signupUser.id));
  expect(sessionRow[names.session.internal]).toBe("session-hidden");
  expect(sessionRow["app_session_unknown"]).toBe("keep-session");

  await s.db.query(
    `UPDATE ${sessionTable}
        SET ${quoteIdent(names.session.expiresAt)} = now() + interval '518399 seconds',
            ${quoteIdent(names.session.updatedAt)} = now() - interval '1 hour'
      WHERE ${quoteIdent(names.session.token)} = $1`,
    [signupBody.token],
  );
  const dueRefresh = await s.db.query(
    `SELECT ${quoteIdent(names.session.expiresAt)} AS expires_at,
            ${quoteIdent(names.session.updatedAt)} AS updated_at
       FROM ${sessionTable}
      WHERE ${quoteIdent(names.session.token)} = $1`,
    [signupBody.token],
  );
  const dueExpires = new Date(
    String(dueRefresh.rows[0]!.expires_at),
  ).getTime();
  const beforeUpdated = new Date(
    String(dueRefresh.rows[0]!.updated_at),
  ).getTime();
  const refreshed = await s.b.get("/get-session");
  const refreshedText = await refreshed.text();
  expect(refreshed.status, refreshedText).toBe(200);
  const refreshedBody = JSON.parse(refreshedText) as {
    session: Record<string, unknown>;
    user: Record<string, unknown>;
  };
  expect(refreshedBody.user.id).toBe(signupUser.id);
  expect(refreshedBody.session.id).toBe(String(sessionRow[names.session.id]));
  expect(refreshedBody.session).not.toHaveProperty("sessionInternal");
  const afterRefresh = await s.db.query(
    `SELECT ${quoteIdent(names.session.expiresAt)} AS expires_at,
            ${quoteIdent(names.session.updatedAt)} AS updated_at,
            ${quoteIdent(names.session.internal)} AS internal_value,
            "app_session_unknown" AS unknown_value,
            ${quoteIdent(names.session.token)} AS token_value
       FROM ${sessionTable}
      WHERE ${quoteIdent(names.session.token)} = $1`,
    [signupBody.token],
  );
  const afterRow = afterRefresh.rows[0]!;
  const afterExpires = new Date(String(afterRow.expires_at)).getTime();
  const afterUpdated = new Date(String(afterRow.updated_at)).getTime();
  expect(afterExpires).toBeGreaterThan(dueExpires);
  expect(afterUpdated).toBeGreaterThan(beforeUpdated);
  expect(afterRow.internal_value).toBe("session-hidden");
  expect(afterRow.unknown_value).toBe("keep-session");
  expect(afterRow.token_value).toBe(signupBody.token);

  const signinResponse = await postJson(
    s.a,
    s.profile.origin,
    "/sign-in/email",
    {
      email: fixture.user.email,
      password: fixture.user.password,
    },
  );
  const signinText = await signinResponse.text();
  expect(signinResponse.status, signinText).toBe(200);
  const signinBody = JSON.parse(signinText) as {
    token: string;
    user: Record<string, unknown>;
  };
  expect(signinBody.token).toMatch(TEXT_ID);
  expect(signinBody.token).not.toBe(signupBody.token);
  expect(Object.keys(signinBody.user).sort()).toEqual(
    [...CORE_USER_KEYS, "publicNote"].sort(),
  );
  expect(signinBody.user.id).toBe(signupUser.id);
  expect(signinBody.user.publicNote).toBe("hello-note");
  expect(signinBody.user).not.toHaveProperty("internal");
  expect(signinBody.user).not.toHaveProperty("password");
  expect(signinBody.user).not.toHaveProperty("token");
  expect(signinText).not.toContain("internal-default");
  const secondSessionRows = await s.db.query(
    `SELECT * FROM ${sessionTable} WHERE ${quoteIdent(names.session.token)} = $1`,
    [signinBody.token],
  );
  expect(secondSessionRows.rows).toHaveLength(1);
  const secondSessionRow = secondSessionRows.rows[0]!;
  expect(String(secondSessionRow[names.session.userId])).toBe(
    String(signupUser.id),
  );
  expect(secondSessionRow[names.session.internal]).toBe("session-hidden");
  if (idMode === "configured") {
    expect(String(secondSessionRow[names.session.id])).toBe("cfg_session-2");
  } else {
    expectedIdForModel(idMode, "session", secondSessionRow[names.session.id]);
  }

  // Remove the first session row (lowest configured suffix) and create a
  // third session; configured deterministic IDs must derive from the max
  // remaining suffix and never reuse an existing id.
  await s.db.query(
    `DELETE FROM ${sessionTable} WHERE ${quoteIdent(names.session.token)} = $1`,
    [signupBody.token],
  );
  const deletedFirst = await s.db.query(
    `SELECT ${quoteIdent(names.session.token)} AS token_value
       FROM ${sessionTable}
      WHERE ${quoteIdent(names.session.token)} = $1`,
    [signupBody.token],
  );
  expect(deletedFirst.rows).toHaveLength(0);

  const thirdResponse = await postJson(
    s.a,
    s.profile.origin,
    "/sign-in/email",
    {
      email: fixture.user.email,
      password: fixture.user.password,
    },
  );
  const thirdText = await thirdResponse.text();
  expect(thirdResponse.status, thirdText).toBe(200);
  const thirdBody = JSON.parse(thirdText) as {
    token: string;
    user: Record<string, unknown>;
  };
  expect(thirdBody.token).toMatch(TEXT_ID);
  expect(thirdBody.token).not.toBe(signupBody.token);
  expect(thirdBody.token).not.toBe(signinBody.token);
  expect(thirdBody.user.id).toBe(signupUser.id);
  expect(thirdBody.user.publicNote).toBe("hello-note");
  const thirdSessionRows = await s.db.query(
    `SELECT * FROM ${sessionTable} WHERE ${quoteIdent(names.session.token)} = $1`,
    [thirdBody.token],
  );
  expect(thirdSessionRows.rows).toHaveLength(1);
  const thirdSessionRow = thirdSessionRows.rows[0]!;
  if (idMode === "configured") {
    expect(String(thirdSessionRow[names.session.id])).toBe("cfg_session-3");
  } else {
    expectedIdForModel(idMode, "session", thirdSessionRow[names.session.id]);
  }
  expect(String(thirdSessionRow[names.session.userId])).toBe(
    String(signupUser.id),
  );
  expect(thirdSessionRow[names.session.internal]).toBe("session-hidden");

  // Sign out under the mapped session table/token column deletes the current
  // session row and invalidates the shared cookie jar.
  const signoutResponse = await s.a.request("/sign-out", {
    method: "POST",
    headers: {
      "content-type": "application/json",
      origin: s.profile.origin,
    },
    body: "{}",
  });
  const signoutText = await signoutResponse.text();
  expect(signoutResponse.status, signoutText).toBe(200);
  expect(JSON.parse(signoutText)).toEqual({ success: true });
  const afterSignoutThird = await s.db.query(
    `SELECT ${quoteIdent(names.session.token)} AS token_value
       FROM ${sessionTable}
      WHERE ${quoteIdent(names.session.token)} = $1`,
    [thirdBody.token],
  );
  expect(afterSignoutThird.rows).toHaveLength(0);
  const afterSignoutSecond = await s.db.query(
    `SELECT ${quoteIdent(names.session.token)} AS token_value
       FROM ${sessionTable}
      WHERE ${quoteIdent(names.session.token)} = $1`,
    [signinBody.token],
  );
  expect(afterSignoutSecond.rows).toHaveLength(1);
  const afterSignoutSession = await s.b.get("/get-session");
  expect(afterSignoutSession.status).toBe(200);
  expect(await afterSignoutSession.json()).toBeNull();

  const notes = await s.db.query(
    `SELECT "id", "note" FROM ${notesTable} ORDER BY "id"`,
  );
  expect(notes.rows).toEqual([{ id: 1, note: "untouched" }]);
}

it(
  "mappings",
  async () => {
    const idModes: MappingIdMode[] = ["text", "uuid", "serial", "configured"];
    const schemaModes: MappingSchemaMode[] = ["default", "renamed"];
    for (const schemaMode of schemaModes) {
      for (const idMode of idModes) {
        const profile = mappingProfile(idMode, schemaMode);
        await runPair(profile, async (s) => {
          expect(s.profile.schema).toBe(
            schemaMode === "renamed" ? "auth_alt" : "public",
          );
          expect(s.pairing.a).toBeDefined();
          await runMappingScenario(idMode, schemaMode, s);
        });
      }
    }
  },
  { timeout: 1_500_000 },
);

it("rejects unsupported mapping options before spawning a Blood host", () => {
  const profile: Profile = {
    ...mappingProfile("text", "default"),
    options: {
      ...mappingProfile("text", "default").options,
      advanced: {
        disableOriginCheck: false,
        disableCSRFCheck: false,
        database: { generateId: { fixture: "unknown-generator" } },
      } as unknown as Profile["options"]["advanced"],
    },
  };
  expect(() => renderBloodHostConfig(profile)).toThrow(/generateId|generator/i);
});

type SchemaProbeModel = {
  model: string;
  table: string;
  fields: Array<{ canonical: string; column: string }>;
  additionalFields: Array<{
    name: string;
    column: string;
    fieldType: string;
    required: boolean;
    input: boolean;
    returned: boolean;
    unique: boolean;
    index: boolean;
    bigint: boolean;
    defaultJson: string;
  }>;
};

type SchemaProbeConfig = {
  origin: string;
  basePath: string;
  secret: string;
  sessionExpiresIn: number;
  authority: "postgres";
  secondaryStore: string;
  schemaName: string;
  idGeneration: "text" | "uuid" | "serial" | "configured";
  idGeneratorKind: string;
  idGeneratorPrefix: string;
  idGeneratorStart: number;
  rateLimitStorage: "memory" | "database";
  models: SchemaProbeModel[];
};

type SchemaProbeResult = {
  operation: string;
  accepted: boolean;
  drift: string[];
  details: string[];
  checkedTables: string[];
  errorCode: string;
};

function probeConfigFor(profile: Profile): SchemaProbeConfig {
  const options = profile.options as Record<string, unknown>;
  const models: SchemaProbeModel[] = [];
  for (const model of ["user", "session", "account", "verification", "rateLimit"]) {
    const raw = options[model];
    if (raw === undefined) continue;
    const record = raw as Record<string, unknown>;
    const table =
      typeof record.modelName === "string"
        ? record.modelName
        : model === "rateLimit"
          ? "rateLimit"
          : model;
    const fields: SchemaProbeModel["fields"] = [];
    if (record.fields && typeof record.fields === "object") {
      for (const [canonical, column] of Object.entries(
        record.fields as Record<string, unknown>,
      )) {
        fields.push({ canonical, column: String(column) });
      }
    }
    const additionalFields: SchemaProbeModel["additionalFields"] = [];
    if (record.additionalFields && typeof record.additionalFields === "object") {
      for (const [name, rawSpec] of Object.entries(
        record.additionalFields as Record<string, unknown>,
      )) {
        const spec = rawSpec as Record<string, unknown>;
        additionalFields.push({
          name,
          column:
            typeof spec.fieldName === "string" ? spec.fieldName : name,
          fieldType: String(spec.type),
          required: spec.required === true,
          input: spec.input !== false,
          returned: spec.returned !== false,
          unique: spec.unique === true,
          index: spec.index === true,
          bigint: spec.bigint === true,
          defaultJson:
            Object.prototype.hasOwnProperty.call(spec, "defaultValue")
              ? JSON.stringify(spec.defaultValue)
              : "",
        });
      }
    }
    models.push({ model, table, fields, additionalFields });
  }
  const advanced = options.advanced as Record<string, unknown> | undefined;
  const database = advanced?.database as Record<string, unknown> | undefined;
  const generateId = database?.generateId;
  let idGeneration: SchemaProbeConfig["idGeneration"] = "text";
  let idGeneratorKind = "";
  let idGeneratorPrefix = "";
  let idGeneratorStart = 1;
  if (generateId === "uuid" || generateId === "serial") {
    idGeneration = generateId;
  } else if (generateId && typeof generateId === "object") {
    const fixture = generateId as Record<string, unknown>;
    idGeneration = "configured";
    idGeneratorKind = String(fixture.fixture);
    idGeneratorPrefix = String(fixture.prefix);
    idGeneratorStart =
      typeof fixture.start === "number" ? fixture.start : 1;
  }
  return {
    origin: profile.origin,
    basePath: profile.basePath,
    secret: profile.keys.secret,
    sessionExpiresIn: 604800,
    authority: "postgres",
    secondaryStore: "",
    schemaName: profile.schema,
    idGeneration,
    idGeneratorKind,
    idGeneratorPrefix,
    idGeneratorStart,
    rateLimitStorage:
      (options.rateLimit as { storage?: string } | undefined)?.storage ===
      "database"
        ? "database"
        : "memory",
    models,
  };
}

function runSchemaProbe(
  probe: string,
  databaseUrl: string,
  config: SchemaProbeConfig,
): SchemaProbeResult {
  const run = spawnSync(probe, [], {
    input: JSON.stringify({
      name: "schema.check",
      operation: "schema.check",
      databaseUrl,
      ...config,
    }),
    encoding: "utf8",
    timeout: 30_000,
    maxBuffer: 1024 * 1024,
  });
  if (run.error) {
    throw new Error(
      `native schema probe could not run at ${probe}: ${run.error.message}`,
    );
  }
  if (run.status !== 0) {
    throw new Error(
      `native schema probe exited with status ${String(run.status)}: ${run.stderr.trim()}`,
    );
  }
  if (run.stderr !== "") {
    throw new Error("native schema probe wrote stderr");
  }
  return JSON.parse(run.stdout.trim()) as SchemaProbeResult;
}

it(
  "mappings schema checks renamed models, hidden fields and precise drift",
  async () => {
    const probe = await ensureProbe("schema");
    const profile = mappingProfile("serial", "renamed");
    const config = probeConfigFor(profile);
    const secret = profile.keys.secret;

    await withDatabase(async (url) => {
      await migrateReference(profile, url);
      const pool = new Pool({ connectionString: url, max: 1 });
      pool.on("error", () => {});
      try {
        await pool.query(
          `ALTER TABLE "auth_alt"."app_user" ADD COLUMN "app_unknown" text NOT NULL DEFAULT 'keep-me'`,
        );
        await pool.query(
          `CREATE TABLE "auth_alt"."app_notes" ("id" integer PRIMARY KEY, "note" text NOT NULL)`,
        );
        const accepted = runSchemaProbe(probe, url, config);
        expect(accepted.accepted, JSON.stringify(accepted.details)).toBe(true);
        expect(accepted.errorCode).toBe("");
        expect(accepted.checkedTables).toEqual([
          "app_account",
          "app_rate_limit",
          "app_session",
          "app_user",
          "app_verification",
        ]);
        expect(JSON.stringify(accepted)).not.toContain(secret);

        await pool.query(
          `ALTER TABLE "auth_alt"."app_user" RENAME COLUMN "email_address" TO "email_wrong"`,
        );
        const renamed = runSchemaProbe(probe, url, config);
        expect(renamed.accepted).toBe(false);
        expect(renamed.errorCode).toBe("schema_mismatch");
        expect(renamed.drift).toContain("app_user.email_address");
        expect(
          renamed.details.some((detail) =>
            detail.startsWith("app_user.email_address: missing column"),
          ),
        ).toBe(true);
        expect(JSON.stringify(renamed)).not.toContain(secret);
      } finally {
        await pool.end();
      }
    });

    await withDatabase(async (url) => {
      await migrateReference(profile, url);
      const pool = new Pool({ connectionString: url, max: 1 });
      pool.on("error", () => {});
      try {
        await pool.query(
          `ALTER TABLE "auth_alt"."app_user" ALTER COLUMN "internal_note" TYPE integer USING 0`,
        );
        const drifted = runSchemaProbe(probe, url, config);
        expect(drifted.accepted).toBe(false);
        expect(drifted.errorCode).toBe("schema_mismatch");
        expect(drifted.drift).toContain("app_user.internal_note");
        expect(
          drifted.details.some(
            (detail) =>
              detail.includes("app_user.internal_note") &&
              detail.includes("expected type text, found integer"),
          ),
        ).toBe(true);
      } finally {
        await pool.end();
      }
    });

    await withDatabase(async (url) => {
      await migrateReference(profile, url);
      const pool = new Pool({ connectionString: url, max: 1 });
      pool.on("error", () => {});
      try {
        const fk = await pool.query<{ conname: string }>(
          `SELECT con.conname
             FROM pg_catalog.pg_constraint con
             JOIN pg_catalog.pg_class c ON c.oid = con.conrelid
             JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = 'auth_alt' AND c.relname = 'app_session' AND con.contype = 'f'`,
        );
        expect(fk.rows).toHaveLength(1);
        const name = fk.rows[0]!.conname.replaceAll('"', '""');
        await pool.query(
          `ALTER TABLE "auth_alt"."app_session" DROP CONSTRAINT "${name}", ADD CONSTRAINT "${name}" FOREIGN KEY ("user_id") REFERENCES "auth_alt"."app_user"("id") ON DELETE CASCADE ON UPDATE CASCADE`,
        );
        const drifted = runSchemaProbe(probe, url, config);
        expect(drifted.accepted).toBe(false);
        expect(drifted.errorCode).toBe("schema_mismatch");
        expect(drifted.drift).toContain("app_session.user_id");
        expect(
          drifted.details.some((detail) =>
            detail.includes("app_session.user_id: expected ON UPDATE NO ACTION"),
          ),
        ).toBe(true);
      } finally {
        await pool.end();
      }
    });

    await withDatabase(async (url) => {
      await migrateReference(profile, url);
      const pool = new Pool({ connectionString: url, max: 1 });
      pool.on("error", () => {});
      try {
        const unique = await pool.query<{ conname: string }>(
          `SELECT con.conname
             FROM pg_catalog.pg_constraint con
             JOIN pg_catalog.pg_class c ON c.oid = con.conrelid
             JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = 'auth_alt' AND c.relname = 'app_user'
              AND con.contype = 'u'`,
        );
        expect(unique.rows).toHaveLength(1);
        const constraintName = unique.rows[0]!.conname.replaceAll('"', '""');
        await pool.query(
          `ALTER TABLE "auth_alt"."app_user" DROP CONSTRAINT "${constraintName}"`,
        );
        await pool.query(
          `CREATE UNIQUE INDEX "partial_email" ON "auth_alt"."app_user" ("email_address") WHERE "email_address" IS NOT NULL`,
        );
        const drifted = runSchemaProbe(probe, url, config);
        expect(drifted.accepted).toBe(false);
        expect(drifted.drift).toContain("app_user.email_address");
        expect(
          drifted.details.some((detail) =>
            detail.includes(
              "app_user.email_address: unique index is not a valid btree index",
            ),
          ),
        ).toBe(true);
      } finally {
        await pool.end();
      }
    });
  },
  { timeout: 300_000 },
);

it(
  "mappings update only supplied fields and preserve unknown columns on Blood hosts",
  async () => {
    for (const mode of ["embedded", "standalone"] as const) {
      const profile = mappingProfile("configured", "renamed");
      const names = physicalNames("renamed");
      await withDatabase(async (url) => {
        await migrateReference(profile, url);
        const pool = new Pool({ connectionString: url, max: 1 });
        pool.on("error", () => {});
        const userTable = qualified(names.schema, names.user.table);
        const peer = await startBlood(mode, profile, url);
        try {
          await pool.query(
            `ALTER TABLE ${userTable} ADD COLUMN "app_unknown" text NOT NULL DEFAULT 'keep-me'`,
          );
          const fixture = profile.fixture();
          const signup = await fetch(`${peer.url}${profile.basePath}/sign-up/email`, {
            method: "POST",
            headers: {
              "content-type": "application/json",
              origin: profile.origin,
            },
            body: JSON.stringify({
              name: fixture.user.name,
              email: fixture.user.email,
              password: fixture.user.password,
              publicNote: "initial",
            }),
          });
          expect(signup.status).toBe(200);
          const body = (await signup.json()) as {
            user: Record<string, unknown>;
          };
          expect(body.user.id).toMatch(/^cfg_user-\d+$/);
          const updated = (await peer.direct("mapping.update", {
            model: "user",
            whereField: "email",
            whereValue: fixture.user.email,
            values: { publicNote: "changed" },
          })) as { updated: number };
          expect(updated.updated).toBe(1);
          const rows = await pool.query(
            `SELECT ${quoteIdent(names.user.publicNote)} AS note,
                    ${quoteIdent(names.user.internal)} AS hidden,
                    "app_unknown" AS unknown_value,
                    ${quoteIdent(names.user.name)} AS full_name,
                    ${quoteIdent(names.user.email)} AS email
               FROM ${userTable}
              WHERE ${quoteIdent(names.user.email)} = $1`,
            [fixture.user.email],
          );
          expect(rows.rows).toHaveLength(1);
          expect(rows.rows[0]).toEqual({
            note: "changed",
            hidden: "internal-default",
            unknown_value: "keep-me",
            full_name: fixture.user.name,
            email: fixture.user.email,
          });
        } finally {
          await peer.close();
          await pool.end();
        }
      });
    }
  },
  { timeout: 180_000 },
);

it(
  "mappings synthetic duplicate user ids follow the configured strategy",
  async () => {
    const idModes: MappingIdMode[] = ["text", "uuid", "serial", "configured"];
    for (const idMode of idModes) {
      const base = mappingProfile(idMode, "default");
      const baseOptions = base.options as Record<string, unknown>;
      const profile: Profile = {
        ...base,
        options: {
          ...baseOptions,
          emailAndPassword: {
            ...(baseOptions.emailAndPassword as Record<string, unknown>),
            autoSignIn: false,
          },
        } as Profile["options"],
      };
      await runPair(profile, async (s) => {
        const fixture = s.profile.fixture();
        const payload = {
          name: fixture.user.name,
          email: fixture.user.email,
          password: fixture.user.password,
          publicNote: "synthetic-note",
        };
        const firstResponse = await postJson(
          s.a,
          s.profile.origin,
          "/sign-up/email",
          payload,
        );
        const firstText = await firstResponse.text();
        expect(firstResponse.status, firstText).toBe(200);
        const first = JSON.parse(firstText) as {
          token: string | null;
          user: Record<string, unknown>;
        };
        expect(first.token).toBeNull();
        expect(typeof first.user.id).toBe("string");
        expectedIdForModel(idMode, "user", first.user.id);
        if (idMode === "configured") {
          expect(first.user.id).toBe("cfg_user-1");
        }
        expect(first.user.publicNote).toBe("synthetic-note");
        expect(first.user).not.toHaveProperty("internal");
        expect(firstText).not.toContain("internal-default");

        const duplicateResponse = await postJson(
          s.b,
          s.profile.origin,
          "/sign-up/email",
          payload,
        );
        const duplicateText = await duplicateResponse.text();
        expect(duplicateResponse.status, duplicateText).toBe(200);
        const duplicate = JSON.parse(duplicateText) as {
          token: string | null;
          user: Record<string, unknown>;
        };
        expect(duplicate.token).toBeNull();
        expect(Object.keys(duplicate.user).sort()).toEqual(
          [...CORE_USER_KEYS, "publicNote"].sort(),
        );
        expect(typeof duplicate.user.id).toBe("string");
        if (idMode === "configured") {
          // The Blood deterministic fixture derives the next id from existing
          // rows; the reference fixture is process-local per worker.
          if (s.pairing.b === "blood") {
            expect(duplicate.user.id).toBe("cfg_user-2");
          } else {
            expect(String(duplicate.user.id)).toMatch(/^cfg_user-[1-9][0-9]*$/);
          }
        } else {
          expect(duplicate.user.id).not.toBe(first.user.id);
        }
        expect(duplicate.user.publicNote).toBe("synthetic-note");
        expect(duplicate.user).not.toHaveProperty("internal");
        expect(duplicateText).not.toContain("internal-default");
        if (idMode === "configured") {
          expect(String(duplicate.user.id)).toMatch(/^cfg_user-[1-9][0-9]*$/);
        } else if (idMode === "uuid") {
          expect(String(duplicate.user.id)).toMatch(UUID_ID);
        } else if (idMode === "serial") {
          // Upstream generateId returns false for serial, so the synthetic
          // response falls back to the default 32-character text id.
          expect(String(duplicate.user.id)).toMatch(TEXT_ID);
        } else {
          expect(String(duplicate.user.id)).toMatch(TEXT_ID);
        }

        const counts = await s.db.query<{
          users: number;
          accounts: number;
          sessions: number;
        }>(
          `SELECT
             (SELECT COUNT(*)::int FROM ${qualified("public", "user")}) AS users,
             (SELECT COUNT(*)::int FROM ${qualified("public", "account")}) AS accounts,
             (SELECT COUNT(*)::int FROM ${qualified("public", "session")}) AS sessions`,
        );
        expect(counts.rows[0]).toEqual({ users: 1, accounts: 1, sessions: 0 });
      });
    }
  },
  { timeout: 600_000 },
);

it("rejects unsupported mapping profile options before spawning a Blood host", () => {
  const base = mappingProfile("text", "default");
  const baseOptions = base.options as Record<string, unknown>;
  const withOptions = (patch: Record<string, unknown>): Profile =>
    ({
      ...base,
      options: { ...baseOptions, ...patch },
    }) as unknown as Profile;
  expect(() =>
    renderBloodHostConfig(
      withOptions({
        user: { additionalFields: { internal: { type: "string", transform: { input: "x" } } } },
      }),
    ),
  ).toThrow(/transform|unsupported/i);
  expect(() =>
    renderBloodHostConfig(
      withOptions({
        user: { fields: { notAField: "column_name" } },
      }),
    ),
  ).toThrow(/notAField/i);
  expect(() =>
    renderBloodHostConfig(
      withOptions({
        user: { additionalFields: { hidden: { type: "uuid" } } },
      }),
    ),
  ).toThrow(/type/i);
  expect(() =>
    renderBloodHostConfig(
      withOptions({
        session: { cookieCache: { enabled: false }, unknownOption: true },
      }),
    ),
  ).toThrow(/unknownOption/i);
  expect(() =>
    renderBloodHostConfig(
      withOptions({
        advanced: {
          disableOriginCheck: false,
          disableCSRFCheck: false,
          database: { generateId: false },
        },
      }),
    ),
  ).toThrow(/generateId|fixture/i);
});

it(
  "mappings rate limit storage uses renamed tables and columns on Blood hosts",
  async () => {
    for (const mode of ["embedded", "standalone"] as const) {
      const base = mappingProfile("text", "renamed");
      const baseOptions = base.options as Record<string, unknown>;
      const baseRateLimit = baseOptions.rateLimit as Record<string, unknown>;
      const profile: Profile = {
        ...base,
        options: {
          ...baseOptions,
          rateLimit: { ...baseRateLimit, enabled: true },
        } as Profile["options"],
      };
      const names = physicalNames("renamed");
      await withDatabase(async (url) => {
        await migrateReference(profile, url);
        const pool = new Pool({ connectionString: url, max: 1 });
        pool.on("error", () => {});
        const peer = await startBlood(mode, profile, url);
        try {
          for (const path of ["/ok", "/ok"]) {
            const response = await fetch(`${peer.url}${profile.basePath}${path}`, {
              headers: { origin: profile.origin },
            });
            expect(response.status).toBe(200);
            await response.text();
          }
          const rows = await pool.query(
            `SELECT ${quoteIdent(names.rateLimit.key)} AS limit_key,
                    ${quoteIdent(names.rateLimit.count)} AS hit_count
               FROM ${qualified(names.schema, names.rateLimit.table)}`,
          );
          expect(rows.rows.length).toBeGreaterThanOrEqual(1);
          for (const row of rows.rows) {
            expect(String(row.limit_key).length).toBeGreaterThan(0);
            expect(Number(row.hit_count)).toBeGreaterThanOrEqual(1);
          }
        } finally {
          await peer.close();
          await pool.end();
        }
      });
    }
  },
  { timeout: 180_000 },
);

it(
  "mappings configured insert with empty user id generates and persists ids",
  async () => {
    for (const mode of ["embedded", "standalone"] as const) {
      const profile = mappingProfile("configured", "renamed");
      const names = physicalNames("renamed");
      await withDatabase(async (url) => {
        await migrateReference(profile, url);
        const pool = new Pool({ connectionString: url, max: 1 });
        pool.on("error", () => {});
        const peer = await startBlood(mode, profile, url);
        try {
          const created = (await peer.direct("identity.create", {
            user: {
              id: "",
              name: "Configured Empty",
              email: "configured-empty@example.test",
              emailVerified: false,
              image: null,
              createdAt: "2026-01-01T00:00:00.000Z",
              updatedAt: "2026-01-01T00:00:00.000Z",
            },
            encoded: "synthetic-encoded-record",
            session: true,
            call: {},
          })) as {
            userId: string;
            accountRowId: string;
            accountId: string;
            accountUserId: string;
            sessionIssued: boolean;
            sessionId: string;
            sessionUserId: string;
          };
          expect(created.userId).toBe("cfg_user-1");
          expect(created.accountId).toBe(created.userId);
          expect(created.accountUserId).toBe(created.userId);
          expect(created.accountRowId).toBe("cfg_account-1");
          expect(created.sessionIssued).toBe(true);
          expect(created.sessionId).toBe("cfg_session-1");
          expect(created.sessionUserId).toBe(created.userId);

          const userTable = qualified(names.schema, names.user.table);
          const accountTable = qualified(names.schema, names.account.table);
          const sessionTable = qualified(names.schema, names.session.table);
          const userRows = await pool.query(
            `SELECT * FROM ${userTable} WHERE ${quoteIdent(names.user.email)} = $1`,
            ["configured-empty@example.test"],
          );
          expect(userRows.rows).toHaveLength(1);
          expect(userRows.rows[0]![names.user.id]).toBe("cfg_user-1");
          expect(userRows.rows[0]![names.user.name]).toBe("Configured Empty");
          expect(userRows.rows[0]![names.user.internal]).toBe(
            "internal-default",
          );
          const accountRows = await pool.query(
            `SELECT * FROM ${accountTable} WHERE ${quoteIdent(names.account.accountId)} = $1`,
            ["cfg_user-1"],
          );
          expect(accountRows.rows).toHaveLength(1);
          expect(accountRows.rows[0]![names.account.id]).toBe("cfg_account-1");
          expect(accountRows.rows[0]![names.account.userId]).toBe("cfg_user-1");
          expect(accountRows.rows[0]![names.account.meta]).toBe("cred-meta");
          const sessionRows = await pool.query(
            `SELECT * FROM ${sessionTable} WHERE ${quoteIdent(names.session.id)} = $1`,
            ["cfg_session-1"],
          );
          expect(sessionRows.rows).toHaveLength(1);
          expect(sessionRows.rows[0]![names.session.userId]).toBe("cfg_user-1");
          expect(sessionRows.rows[0]![names.session.internal]).toBe(
            "session-hidden",
          );
        } finally {
          await peer.close();
          await pool.end();
        }
      });
    }
  },
  { timeout: 180_000 },
);

it("renders mapping profile options into matched host TOML", () => {
  const profile = mappingProfile("configured", "renamed");
  const toml = renderBloodHostConfig(profile);
  expect(toml).toContain('id_generation = "configured"');
  expect(toml).toContain("[auth.id_generator]");
  expect(toml).toContain('kind = "deterministic"');
  expect(toml).toContain('prefix = "cfg_"');
  expect(toml).toContain("start = 1");
  expect(toml).toContain("[[auth.models]]");
  expect(toml).toContain('model = "user"');
  expect(toml).toContain('table = "app_user"');
  expect(toml).toContain('canonical = "email"');
  expect(toml).toContain('column = "email_address"');
  expect(toml).toContain('name = "internal"');
  expect(toml).toContain('column = "internal_note"');
  expect(toml).toContain("returned = false");
  expect(toml).toContain('default_json = "\\"internal-default\\""');
  expect(toml).not.toContain(profile.keys.secret);
  expect(toml).not.toContain("http://127.0.0.1:4317");
});
