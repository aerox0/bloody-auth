import { spawnSync } from "node:child_process";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { Pool } from "pg";
import { afterAll, expect, it } from "bun:test";
import { renderBloodHostConfig, startBlood } from "../harness/blood.js";
import { closeDatabaseFixture, withDatabase } from "../harness/database.js";
import { migrateReference, startReference } from "../harness/peer.js";
import { scenario } from "../harness/pair.js";
import type { Profile } from "../harness/profile.js";
import { ensureSchemaTool } from "../harness/probes.js";
import {
  mappingProfile,
  type MappingIdMode,
  type MappingSchemaMode,
} from "../profiles/mappings.js";
import { migrationsProfile } from "../profiles/migrations.js";

const REPO_ROOT = resolve(
  fileURLToPath(new URL(".", import.meta.url)),
  "../..",
);

afterAll(async () => {
  await closeDatabaseFixture();
});

type ToolResult = {
  status: number | null;
  stdout: string;
  stderr: string;
};

type ToolEnv = Record<string, string>;

function runTool(
  binary: string,
  args: readonly string[],
  env: ToolEnv,
): ToolResult {
  const merged: NodeJS.ProcessEnv = { ...process.env, ...env };
  if (!Object.prototype.hasOwnProperty.call(env, "BETTER_AUTH_SECRETS")) {
    delete merged.BETTER_AUTH_SECRETS;
  }
  const run = spawnSync(binary, [...args], {
    cwd: REPO_ROOT,
    encoding: "utf8",
    timeout: 60_000,
    maxBuffer: 4 * 1024 * 1024,
    env: merged,
  });
  if (run.error) {
    throw new Error(`schema tool failed to start: ${run.error.message}`);
  }
  return {
    status: run.status,
    stdout: run.stdout ?? "",
    stderr: run.stderr ?? "",
  };
}

function toolEnv(url: string, profile: Profile): ToolEnv {
  return {
    BETTER_AUTH_URL: profile.origin,
    BETTER_AUTH_SECRET: profile.keys.secret,
    DATABASE_URL: url,
  };
}

function expectRedacted(text: string, url: string, secret: string): void {
  const parsed = new URL(url);
  const values = [
    url,
    secret,
    parsed.password,
    decodeURIComponent(parsed.password),
  ].filter((value) => value.length > 0);
  for (const value of values) {
    expect(text).not.toContain(value);
  }
}

async function withConfigFile(
  profile: Profile,
  run: (configPath: string) => Promise<void>,
  options?: { includeServer?: boolean },
): Promise<void> {
  await mkdir("/tmp/opencode", { recursive: true });
  const directory = await mkdtemp("/tmp/opencode/bloody-auth-schema-");
  try {
    let toml = renderBloodHostConfig(profile);
    if (options?.includeServer === false) {
      const authIndex = toml.indexOf("[auth]");
      if (authIndex < 0) throw new Error("rendered config has no [auth] table");
      toml = toml.slice(authIndex);
    }
    const configPath = join(directory, "config.toml");
    await writeFile(configPath, toml, { encoding: "utf8", mode: 0o600 });
    await run(configPath);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
}

function databaseUrl(pool: Pool): string {
  const url = pool.options.connectionString;
  if (!url) throw new Error("pool has no connection string");
  return url;
}

async function catalogSnapshot(pool: Pool): Promise<unknown> {
  const tables = await pool.query(`
    SELECT c.relname, c.relkind, c.relpersistence
    FROM pg_catalog.pg_class c
    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast')
    ORDER BY c.relkind, c.relname`);
  const columns = await pool.query(`
    SELECT c.relname, a.attnum, a.attname, a.atttypid, a.atttypmod,
           a.attnotnull, a.attidentity, a.attgenerated
    FROM pg_catalog.pg_class c
    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
    JOIN pg_catalog.pg_attribute a ON a.attrelid = c.oid
    WHERE n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast') AND a.attnum > 0 AND NOT a.attisdropped
    ORDER BY c.relname, a.attnum`);
  const defaults = await pool.query(`
    SELECT c.relname, a.attname,
           pg_catalog.pg_get_expr(d.adbin, d.adrelid) AS expression
    FROM pg_catalog.pg_attrdef d
    JOIN pg_catalog.pg_class c ON c.oid = d.adrelid
    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
    JOIN pg_catalog.pg_attribute a ON a.attrelid = d.adrelid AND a.attnum = d.adnum
    WHERE n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast')
    ORDER BY c.relname, a.attname`);
  const constraints = await pool.query(`
    SELECT c.relname, con.conname, con.contype::text AS contype,
           con.conkey::text AS conkey, con.confkey::text AS confkey,
           con.confdeltype::text AS confdeltype,
           con.confupdtype::text AS confupdtype,
           pg_catalog.pg_get_constraintdef(con.oid, true) AS definition
    FROM pg_catalog.pg_constraint con
    JOIN pg_catalog.pg_class c ON c.oid = con.conrelid
    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast')
    ORDER BY c.relname, con.conname`);
  const indexes = await pool.query(`
    SELECT t.relname AS table_name, i.relname AS index_name,
           ix.indisunique, ix.indisprimary, ix.indisvalid, ix.indisready,
           ix.indkey::text AS indkey, ix.indnkeyatts,
           (ix.indpred IS NOT NULL) AS is_partial
    FROM pg_catalog.pg_index ix
    JOIN pg_catalog.pg_class t ON t.oid = ix.indrelid
    JOIN pg_catalog.pg_class i ON i.oid = ix.indexrelid
    JOIN pg_catalog.pg_namespace n ON n.oid = t.relnamespace
    WHERE n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast')
    ORDER BY t.relname, i.relname`);
  const sequences = await pool.query(`
    SELECT c.relname AS sequence_name, s.seqtypid, s.seqstart,
           s.seqincrement, s.seqmax, s.seqmin, s.seqcache, s.seqcycle
    FROM pg_catalog.pg_sequence s
    JOIN pg_catalog.pg_class c ON c.oid = s.seqrelid
    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast')
    ORDER BY c.relname`);
  const namespaces = await pool.query(`
    SELECT nspname FROM pg_catalog.pg_namespace ORDER BY nspname`);
  return {
    tables: tables.rows,
    columns: columns.rows,
    defaults: defaults.rows,
    constraints: constraints.rows,
    indexes: indexes.rows,
    sequences: sequences.rows,
    namespaces: namespaces.rows,
  };
}

function profileWithRateLimitDatabase(profile: Profile): Profile {
  const options = profile.options as Record<string, unknown>;
  return {
    ...profile,
    id: `${profile.id}-ratelimit-database`,
    options: {
      ...options,
      rateLimit: {
        enabled: false,
        storage: "database",
        window: 10,
        max: 100,
      },
    } as Profile["options"],
  };
}

function withUserAdditionalField(
  profile: Profile,
  name: string,
  spec: Record<string, unknown>,
): Profile {
  const options = profile.options as Record<string, unknown>;
  const user = (options.user ?? {}) as Record<string, unknown>;
  const existing = (user.additionalFields ?? {}) as Record<string, unknown>;
  return {
    ...profile,
    id: `${profile.id}-${name}`,
    options: {
      ...options,
      user: {
        ...user,
        additionalFields: {
          ...existing,
          [name]: spec,
        },
      },
    } as Profile["options"],
  };
}

async function signupAndSession(
  baseUrl: string,
  profile: Profile,
  publicNote = "migrations-note",
): Promise<void> {
  const fixture = profile.fixture();
  const signup = await fetch(`${baseUrl}${profile.basePath}/sign-up/email`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      origin: profile.origin,
    },
    body: JSON.stringify({
      name: fixture.user.name,
      email: fixture.user.email,
      password: fixture.user.password,
      publicNote,
    }),
  });
  const signupText = await signup.text();
  expect(signup.status, signupText).toBe(200);
  const signupBody = JSON.parse(signupText) as {
    token: string;
    user: { id: string; email: string };
  };
  expect(signupBody.user.email).toBe(fixture.user.email);
  expect(typeof signupBody.user.id).toBe("string");
  const cookies = signup.headers
    .getSetCookie()
    .map((value) => value.split(";")[0])
    .join("; ");
  expect(cookies.length).toBeGreaterThan(0);
  const session = await fetch(`${baseUrl}${profile.basePath}/get-session`, {
    headers: {
      cookie: cookies,
      origin: profile.origin,
    },
  });
  const sessionText = await session.text();
  expect(session.status, sessionText).toBe(200);
  const sessionBody = JSON.parse(sessionText) as {
    user: { id: string; email: string };
    session: { userId: string };
  };
  expect(sessionBody.user.id).toBe(signupBody.user.id);
  expect(sessionBody.user.email).toBe(fixture.user.email);
  expect(sessionBody.session.userId).toBe(signupBody.user.id);
}

it(
  "migrations schema CLI check/preview/apply is idempotent on a fresh migrated database",
  async () => {
    await withDatabase(async (url) => {
      const profile = migrationsProfile;
      await migrateReference(profile, url);
      const pool = new Pool({ connectionString: url, max: 4 });
      pool.on("error", () => {});
      try {
        const tool = await ensureSchemaTool();
        const dbUrl = databaseUrl(pool);
        await withConfigFile(profile, async (configPath) => {
          const before = await catalogSnapshot(pool);
          const check = runTool(tool, ["check", configPath], toolEnv(dbUrl, profile));
          expect(check.status, check.stderr).toBe(0);
          expect(check.stderr).toBe("");
          expectRedacted(check.stdout + check.stderr, dbUrl, profile.keys.secret);

          const preview = runTool(
            tool,
            ["preview", configPath],
            toolEnv(dbUrl, profile),
          );
          expect(preview.status, preview.stderr).toBe(0);
          expect(preview.stderr).toBe("");
          expect(preview.stdout.trim()).toBe("");
          expectRedacted(
            preview.stdout + preview.stderr,
            dbUrl,
            profile.keys.secret,
          );
          const afterPreview = await catalogSnapshot(pool);
          expect(afterPreview).toEqual(before);

          const apply = runTool(
            tool,
            ["apply", configPath],
            toolEnv(dbUrl, profile),
          );
          expect(apply.status, apply.stderr).toBe(0);
          expect(apply.stderr).toBe("");
          expectRedacted(apply.stdout + apply.stderr, dbUrl, profile.keys.secret);
          const afterApply = await catalogSnapshot(pool);
          expect(afterApply).toEqual(before);
        });
      } finally {
        await pool.end();
      }
    });
  },
  { timeout: 300_000 },
);

scenario("migrations", async (s) => {
  const fixture = s.profile.fixture();
  const response = await s.a.request("/sign-up/email", {
    method: "POST",
    headers: {
      "content-type": "application/json",
      origin: s.profile.origin,
    },
    body: JSON.stringify({
      name: fixture.user.name,
      email: fixture.user.email,
      password: fixture.user.password,
      publicNote: "scenario-note",
    }),
  });
  const text = await response.text();
  expect(response.status, text).toBe(200);
  const body = JSON.parse(text) as { user: { id: string } };
  expect(typeof body.user.id).toBe("string");
});

it(
  "migrations preview is read-only and Blood-applied DDL matches upstream across mapped modes",
  async () => {
    const tool = await ensureSchemaTool();
    const idModes: MappingIdMode[] = [
      "text",
      "uuid",
      "serial",
      "configured",
    ];
    const schemaModes: MappingSchemaMode[] = ["default", "renamed"];
    const profiles: Profile[] = [];
    for (const schemaMode of schemaModes) {
      for (const idMode of idModes) {
        profiles.push(mappingProfile(idMode, schemaMode));
      }
    }
    profiles.push(
      profileWithRateLimitDatabase(mappingProfile("text", "default")),
    );
    let richProfile = mappingProfile("text", "renamed");
    richProfile = withUserAdditionalField(richProfile, "bigCount", {
      type: "number",
      bigint: true,
      required: false,
      fieldName: "big_count",
      defaultValue: 7,
    });
    richProfile = withUserAdditionalField(richProfile, "metaJson", {
      type: "json",
      required: false,
      fieldName: "meta_json",
    });
    richProfile = withUserAdditionalField(richProfile, "tags", {
      type: "string[]",
      required: false,
      fieldName: "tag_list",
      index: true,
    });
    richProfile = withUserAdditionalField(richProfile, "scores", {
      type: "number[]",
      required: false,
      fieldName: "score_list",
    });
    richProfile = withUserAdditionalField(richProfile, "flag", {
      type: "boolean",
      required: false,
      fieldName: "flag_value",
      defaultValue: true,
    });
    richProfile = withUserAdditionalField(richProfile, "handle", {
      type: "string",
      required: false,
      fieldName: "handle_code",
      unique: true,
    });
    richProfile = withUserAdditionalField(richProfile, "bornAt", {
      type: "date",
      required: false,
      fieldName: "born_at",
    });
    profiles.push(richProfile);

    for (const profile of profiles) {
      let bloodSnapshot: unknown;
      await withDatabase(async (url) => {
        await withConfigFile(profile, async (configPath) => {
          const pool = new Pool({ connectionString: url, max: 1 });
          pool.on("error", () => {});
          try {
            const before = await catalogSnapshot(pool);
            const preview = runTool(
              tool,
              ["preview", configPath],
              toolEnv(url, profile),
            );
            expect(preview.status, preview.stderr).toBe(0);
            expect(preview.stderr).toBe("");
            expect(preview.stdout).toContain("CREATE TABLE");
            expectRedacted(
              preview.stdout + preview.stderr,
              url,
              profile.keys.secret,
            );
            const afterPreview = await catalogSnapshot(pool);
            expect(afterPreview).toEqual(before);

            const apply = runTool(
              tool,
              ["apply", configPath],
              toolEnv(url, profile),
            );
            expect(apply.status, apply.stderr).toBe(0);
            expect(apply.stderr).toBe("");
            expectRedacted(
              apply.stdout + apply.stderr,
              url,
              profile.keys.secret,
            );
            const afterApply = await catalogSnapshot(pool);
            expect(afterApply).not.toEqual(before);

            const secondPreview = runTool(
              tool,
              ["preview", configPath],
              toolEnv(url, profile),
            );
            expect(secondPreview.status, secondPreview.stderr).toBe(0);
            expect(secondPreview.stdout.trim()).toBe("");
            expect(secondPreview.stderr).toBe("");
            const secondApply = runTool(
              tool,
              ["apply", configPath],
              toolEnv(url, profile),
            );
            expect(secondApply.status, secondApply.stderr).toBe(0);
            expect(secondApply.stderr).toBe("");
            const afterSecondApply = await catalogSnapshot(pool);
            expect(afterSecondApply).toEqual(afterApply);

            const check = runTool(
              tool,
              ["check", configPath],
              toolEnv(url, profile),
            );
            expect(check.status, check.stderr).toBe(0);
            expect(check.stderr).toBe("");
            expectRedacted(
              check.stdout + check.stderr,
              url,
              profile.keys.secret,
            );
            bloodSnapshot = afterApply;
          } finally {
            await pool.end();
          }
        });
      });

      await withDatabase(async (url) => {
        await migrateReference(profile, url);
        const pool = new Pool({ connectionString: url, max: 1 });
        pool.on("error", () => {});
        try {
          const upstreamSnapshot = await catalogSnapshot(pool);
          expect(bloodSnapshot).toEqual(upstreamSnapshot);
        } finally {
          await pool.end();
        }
      });
    }
  },
  { timeout: 900_000 },
);

it(
  "migrations applies additive columns and indexes on populated mapped databases",
  async () => {
    const tool = await ensureSchemaTool();
    const profile = withUserAdditionalField(
      mappingProfile("text", "renamed"),
      "legacyNote",
      {
        type: "string",
        required: true,
        defaultValue: "fallback",
        fieldName: "legacy_note",
        unique: true,
      },
    );
    await withDatabase(async (url) => {
      await migrateReference(profile, url);
      const pool = new Pool({ connectionString: url, max: 1 });
      pool.on("error", () => {});
      try {
        await pool.query(
          `ALTER TABLE "auth_alt"."app_user" DROP COLUMN "public_note", DROP COLUMN "legacy_note"`,
        );
        await pool.query(
          `INSERT INTO "auth_alt"."app_user"
             ("id", "full_name", "email_address", "email_verified", "created_at", "updated_at")
           VALUES ('legacy-user-1', 'Legacy User', 'legacy@example.test', false, now(), now())`,
        );
        await withConfigFile(profile, async (configPath) => {
          const before = await catalogSnapshot(pool);
          const preview = runTool(
            tool,
            ["preview", configPath],
            toolEnv(url, profile),
          );
          expect(preview.status, preview.stderr).toBe(0);
          expect(preview.stdout).toContain('ADD COLUMN "public_note" text');
          expect(preview.stdout).toContain('ADD COLUMN "legacy_note" text');
          expect(preview.stdout).toContain("DEFAULT 'fallback' NOT NULL");
          expect(preview.stdout).toContain("DROP DEFAULT");
          expect(preview.stdout).toContain(
            'CREATE UNIQUE INDEX "app_user_legacy_note_uidx"',
          );
          expectRedacted(
            preview.stdout + preview.stderr,
            url,
            profile.keys.secret,
          );
          const afterPreview = await catalogSnapshot(pool);
          expect(afterPreview).toEqual(before);

          const apply = runTool(
            tool,
            ["apply", configPath],
            toolEnv(url, profile),
          );
          expect(apply.status, apply.stderr).toBe(0);
          expect(apply.stderr).toBe("");
          const rows = await pool.query(
            `SELECT "public_note", "legacy_note" FROM "auth_alt"."app_user" WHERE "id" = 'legacy-user-1'`,
          );
          expect(rows.rows).toEqual([
            { public_note: null, legacy_note: "fallback" },
          ]);
          const check = runTool(
            tool,
            ["check", configPath],
            toolEnv(url, profile),
          );
          expect(check.status, check.stderr).toBe(0);
          const secondPreview = runTool(
            tool,
            ["preview", configPath],
            toolEnv(url, profile),
          );
          expect(secondPreview.status, secondPreview.stderr).toBe(0);
          expect(secondPreview.stdout.trim()).toBe("");
          const afterApply = await catalogSnapshot(pool);
          const secondApply = runTool(
            tool,
            ["apply", configPath],
            toolEnv(url, profile),
          );
          expect(secondApply.status, secondApply.stderr).toBe(0);
          expect(await catalogSnapshot(pool)).toEqual(afterApply);
        });
      } finally {
        await pool.end();
      }
    });

    const baseProfile = mappingProfile("text", "renamed");
    await withDatabase(async (url) => {
      await migrateReference(baseProfile, url);
      const pool = new Pool({ connectionString: url, max: 1 });
      pool.on("error", () => {});
      try {
        const original = await catalogSnapshot(pool);
        const fk = await pool.query<{ conname: string }>(
          `SELECT con.conname
             FROM pg_catalog.pg_constraint con
             JOIN pg_catalog.pg_class c ON c.oid = con.conrelid
             JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = 'auth_alt' AND c.relname = 'app_session' AND con.contype = 'f'`,
        );
        expect(fk.rows).toHaveLength(1);
        const fkName = fk.rows[0]!.conname.replaceAll('"', '""');
        await pool.query(
          `ALTER TABLE "auth_alt"."app_session" DROP CONSTRAINT "${fkName}"`,
        );
        await pool.query(
          `DROP INDEX "auth_alt"."app_session_user_id_idx"`,
        );
        await withConfigFile(baseProfile, async (configPath) => {
          const before = await catalogSnapshot(pool);
          const preview = runTool(
            tool,
            ["preview", configPath],
            toolEnv(url, baseProfile),
          );
          expect(preview.status, preview.stderr).toBe(0);
          expect(preview.stdout).toContain(
            'ADD CONSTRAINT "app_session_user_id_fkey"',
          );
          expect(preview.stdout).toContain(
            'CREATE INDEX "app_session_user_id_idx"',
          );
          expect(await catalogSnapshot(pool)).toEqual(before);
          const apply = runTool(
            tool,
            ["apply", configPath],
            toolEnv(url, baseProfile),
          );
          expect(apply.status, apply.stderr).toBe(0);
          expect(apply.stderr).toBe("");
          expect(await catalogSnapshot(pool)).toEqual(original);
          const check = runTool(
            tool,
            ["check", configPath],
            toolEnv(url, baseProfile),
          );
          expect(check.status, check.stderr).toBe(0);
          const secondPreview = runTool(
            tool,
            ["preview", configPath],
            toolEnv(url, baseProfile),
          );
          expect(secondPreview.stdout.trim()).toBe("");
        });
      } finally {
        await pool.end();
      }
    });

    await withDatabase(async (url) => {
      await migrateReference(baseProfile, url);
      const pool = new Pool({ connectionString: url, max: 1 });
      pool.on("error", () => {});
      try {
        const unique = await pool.query<{ conname: string }>(
          `SELECT con.conname
             FROM pg_catalog.pg_constraint con
             JOIN pg_catalog.pg_class c ON c.oid = con.conrelid
             JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = 'auth_alt' AND c.relname = 'app_user' AND con.contype = 'u'`,
        );
        expect(unique.rows).toHaveLength(1);
        const name = unique.rows[0]!.conname.replaceAll('"', '""');
        await pool.query(
          `ALTER TABLE "auth_alt"."app_user" DROP CONSTRAINT "${name}"`,
        );
        await withConfigFile(baseProfile, async (configPath) => {
          const before = await catalogSnapshot(pool);
          const preview = runTool(
            tool,
            ["preview", configPath],
            toolEnv(url, baseProfile),
          );
          expect(preview.status, preview.stderr).toBe(0);
          expect(preview.stdout).toContain(
            'CREATE UNIQUE INDEX "app_user_email_address_uidx"',
          );
          expect(await catalogSnapshot(pool)).toEqual(before);
          const apply = runTool(
            tool,
            ["apply", configPath],
            toolEnv(url, baseProfile),
          );
          expect(apply.status, apply.stderr).toBe(0);
          expect(apply.stderr).toBe("");
          const check = runTool(
            tool,
            ["check", configPath],
            toolEnv(url, baseProfile),
          );
          expect(check.status, check.stderr).toBe(0);
          const secondPreview = runTool(
            tool,
            ["preview", configPath],
            toolEnv(url, baseProfile),
          );
          expect(secondPreview.stdout.trim()).toBe("");
        });
      } finally {
        await pool.end();
      }
    });

    const unsafeProfile = withUserAdditionalField(
      mappingProfile("text", "renamed"),
      "requiredNote",
      {
        type: "string",
        required: true,
        fieldName: "required_note",
      },
    );
    await withDatabase(async (url) => {
      await migrateReference(unsafeProfile, url);
      const pool = new Pool({ connectionString: url, max: 1 });
      pool.on("error", () => {});
      try {
        await pool.query(
          `ALTER TABLE "auth_alt"."app_user" DROP COLUMN "required_note"`,
        );
        await pool.query(
          `INSERT INTO "auth_alt"."app_user"
             ("id", "full_name", "email_address", "email_verified", "created_at", "updated_at")
           VALUES ('legacy-user-2', 'Legacy User', 'legacy2@example.test', false, now(), now())`,
        );
        await withConfigFile(unsafeProfile, async (configPath) => {
          const before = await catalogSnapshot(pool);
          const preview = runTool(
            tool,
            ["preview", configPath],
            toolEnv(url, unsafeProfile),
          );
          expect(preview.status).not.toBe(0);
          expect(preview.stderr).toContain("unsafe_migration");
          expectRedacted(
            preview.stdout + preview.stderr,
            url,
            unsafeProfile.keys.secret,
          );
          const apply = runTool(
            tool,
            ["apply", configPath],
            toolEnv(url, unsafeProfile),
          );
          expect(apply.status).not.toBe(0);
          expect(apply.stderr).toContain("unsafe_migration");
          expectRedacted(
            apply.stdout + apply.stderr,
            url,
            unsafeProfile.keys.secret,
          );
          expect(await catalogSnapshot(pool)).toEqual(before);
        });
      } finally {
        await pool.end();
      }
    });

    await withDatabase(async (url) => {
      await migrateReference(unsafeProfile, url);
      const pool = new Pool({ connectionString: url, max: 1 });
      pool.on("error", () => {});
      try {
        await pool.query(
          `ALTER TABLE "auth_alt"."app_user" DROP COLUMN "required_note"`,
        );
        await withConfigFile(unsafeProfile, async (configPath) => {
          const apply = runTool(
            tool,
            ["apply", configPath],
            toolEnv(url, unsafeProfile),
          );
          expect(apply.status, apply.stderr).toBe(0);
          expect(apply.stderr).toBe("");
          const check = runTool(
            tool,
            ["check", configPath],
            toolEnv(url, unsafeProfile),
          );
          expect(check.status, check.stderr).toBe(0);
        });
      } finally {
        await pool.end();
      }
    });
  },
  { timeout: 600_000 },
);

it(
  "migrations optional unique static-default field matches upstream on populated mapped tables",
  async () => {
    const tool = await ensureSchemaTool();
    const baseProfile = mappingProfile("text", "renamed");
    const profile = withUserAdditionalField(baseProfile, "optUnique", {
      type: "string",
      required: false,
      defaultValue: "shared-default",
      fieldName: "opt_unique",
      unique: true,
    });
    const insertRows = async (pool: Pool): Promise<void> => {
      await pool.query(
        `INSERT INTO "auth_alt"."app_user"
           ("id", "full_name", "email_address", "email_verified", "created_at", "updated_at")
         VALUES
           ('opt-user-1', 'Optional One', 'opt1@example.test', false, now(), now()),
           ('opt-user-2', 'Optional Two', 'opt2@example.test', false, now(), now())`,
      );
    };
    let upstreamSnapshot: unknown;
    await withDatabase(async (url) => {
      await migrateReference(baseProfile, url);
      const pool = new Pool({ connectionString: url, max: 1 });
      pool.on("error", () => {});
      try {
        await insertRows(pool);
        await migrateReference(profile, url);
        const rows = await pool.query(
          `SELECT "opt_unique" FROM "auth_alt"."app_user" ORDER BY "id"`,
        );
        expect(rows.rows).toEqual([
          { opt_unique: null },
          { opt_unique: null },
        ]);
        upstreamSnapshot = await catalogSnapshot(pool);
      } finally {
        await pool.end();
      }
    });

    await withDatabase(async (url) => {
      await migrateReference(baseProfile, url);
      const pool = new Pool({ connectionString: url, max: 1 });
      pool.on("error", () => {});
      try {
        await insertRows(pool);
        await withConfigFile(profile, async (configPath) => {
          const before = await catalogSnapshot(pool);
          const preview = runTool(
            tool,
            ["preview", configPath],
            toolEnv(url, profile),
          );
          expect(preview.status, preview.stderr).toBe(0);
          expect(preview.stderr).toBe("");
          expect(preview.stdout).toContain('ADD COLUMN "opt_unique" text');
          expect(preview.stdout).toContain(
            'CREATE UNIQUE INDEX "app_user_opt_unique_uidx"',
          );
          expect(preview.stdout).not.toContain("DEFAULT");
          expectRedacted(
            preview.stdout + preview.stderr,
            url,
            profile.keys.secret,
          );
          expect(await catalogSnapshot(pool)).toEqual(before);

          const apply = runTool(
            tool,
            ["apply", configPath],
            toolEnv(url, profile),
          );
          expect(apply.status, apply.stderr).toBe(0);
          expect(apply.stderr).toBe("");
          expectRedacted(
            apply.stdout + apply.stderr,
            url,
            profile.keys.secret,
          );
          const rows = await pool.query(
            `SELECT "opt_unique" FROM "auth_alt"."app_user" ORDER BY "id"`,
          );
          expect(rows.rows).toEqual([
            { opt_unique: null },
            { opt_unique: null },
          ]);
          const check = runTool(
            tool,
            ["check", configPath],
            toolEnv(url, profile),
          );
          expect(check.status, check.stderr).toBe(0);
          const afterApply = await catalogSnapshot(pool);
          expect(afterApply).toEqual(upstreamSnapshot);

          const secondPreview = runTool(
            tool,
            ["preview", configPath],
            toolEnv(url, profile),
          );
          expect(secondPreview.status, secondPreview.stderr).toBe(0);
          expect(secondPreview.stdout.trim()).toBe("");
          const secondApply = runTool(
            tool,
            ["apply", configPath],
            toolEnv(url, profile),
          );
          expect(secondApply.status, secondApply.stderr).toBe(0);
          expect(await catalogSnapshot(pool)).toEqual(afterApply);
        });
      } finally {
        await pool.end();
      }
    });
  },
  { timeout: 300000 },
);

it(
  "migrations rejects incompatible drift and rolls back injected DDL failures",
  async () => {
    const tool = await ensureSchemaTool();
    const profile = mappingProfile("text", "renamed");

    await withDatabase(async (url) => {
      await migrateReference(profile, url);
      const pool = new Pool({ connectionString: url, max: 1 });
      pool.on("error", () => {});
      try {
        await pool.query(
          `ALTER TABLE "auth_alt"."app_user" ALTER COLUMN "internal_note" TYPE integer USING 0`,
        );
        await withConfigFile(profile, async (configPath) => {
          const before = await catalogSnapshot(pool);
          const preview = runTool(
            tool,
            ["preview", configPath],
            toolEnv(url, profile),
          );
          expect(preview.status).not.toBe(0);
          expect(preview.stderr).toContain("schema_incompatible_drift");
          expect(preview.stderr).toContain("app_user.internal_note");
          expectRedacted(
            preview.stdout + preview.stderr,
            url,
            profile.keys.secret,
          );
          const apply = runTool(
            tool,
            ["apply", configPath],
            toolEnv(url, profile),
          );
          expect(apply.status).not.toBe(0);
          expect(apply.stderr).toContain("schema_incompatible_drift");
          expectRedacted(
            apply.stdout + apply.stderr,
            url,
            profile.keys.secret,
          );
          expect(await catalogSnapshot(pool)).toEqual(before);
        });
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
          `INSERT INTO "auth_alt"."app_user"
             ("id", "full_name", "email_address", "email_verified", "created_at", "updated_at")
           VALUES ('rename-user-1', 'Rename User', 'rename@example.test', false, now(), now())`,
        );
        await pool.query(
          `ALTER TABLE "auth_alt"."app_user" RENAME COLUMN "email_address" TO "email_wrong"`,
        );
        await withConfigFile(profile, async (configPath) => {
          const before = await catalogSnapshot(pool);
          const apply = runTool(
            tool,
            ["apply", configPath],
            toolEnv(url, profile),
          );
          expect(apply.status).not.toBe(0);
          expect(apply.stderr).toContain("unsafe_migration");
          expectRedacted(
            apply.stdout + apply.stderr,
            url,
            profile.keys.secret,
          );
          expect(await catalogSnapshot(pool)).toEqual(before);
          const check = runTool(
            tool,
            ["check", configPath],
            toolEnv(url, profile),
          );
          expect(check.status).not.toBe(0);
          expect(check.stderr).toContain("schema_mismatch");
          expect(check.stderr).toContain("app_user.email_address");
          expectRedacted(
            check.stdout + check.stderr,
            url,
            profile.keys.secret,
          );
          expect(await catalogSnapshot(pool)).toEqual(before);
        });
      } finally {
        await pool.end();
      }
    });

    await withDatabase(async (url) => {
      const pool = new Pool({ connectionString: url, max: 1 });
      pool.on("error", () => {});
      try {
        await pool.query(`
          CREATE FUNCTION public.bloody_auth_fail_ddl() RETURNS event_trigger
          LANGUAGE plpgsql AS $$
          BEGIN
            RAISE EXCEPTION 'injected ddl failure';
          END
          $$`);
        await pool.query(`
          CREATE EVENT TRIGGER bloody_auth_fail_ddl
          ON ddl_command_start
          WHEN TAG IN ('CREATE TABLE')
          EXECUTE FUNCTION public.bloody_auth_fail_ddl()`);
        await withConfigFile(profile, async (configPath) => {
          const before = await catalogSnapshot(pool);
          const apply = runTool(
            tool,
            ["apply", configPath],
            toolEnv(url, profile),
          );
          expect(apply.status).not.toBe(0);
          expect(apply.stderr).toContain("schema_migration_failed");
          expectRedacted(
            apply.stdout + apply.stderr,
            url,
            profile.keys.secret,
          );
          const afterFailure = await catalogSnapshot(pool);
          expect(afterFailure).toEqual(before);
          const namespaces = await pool.query<{ nspname: string }>(
            `SELECT nspname FROM pg_catalog.pg_namespace WHERE nspname = 'auth_alt'`,
          );
          expect(namespaces.rows).toEqual([]);
          await pool.query(
            `DROP EVENT TRIGGER bloody_auth_fail_ddl`,
          );
          await pool.query(
            `DROP FUNCTION public.bloody_auth_fail_ddl()`,
          );
          const retry = runTool(
            tool,
            ["apply", configPath],
            toolEnv(url, profile),
          );
          expect(retry.status, retry.stderr).toBe(0);
          expect(retry.stderr).toBe("");
          const check = runTool(
            tool,
            ["check", configPath],
            toolEnv(url, profile),
          );
          expect(check.status, check.stderr).toBe(0);
        });
      } finally {
        await pool.end();
      }
    });
  },
  { timeout: 600_000 },
);

it(
  "migrations Blood-created tables serve upstream and Blood traffic",
  async () => {
    const tool = await ensureSchemaTool();
    for (const profile of [
      mappingProfile("serial", "renamed"),
      mappingProfile("uuid", "renamed"),
    ]) {
      // Upstream control first.
      await withDatabase(async (url) => {
        await migrateReference(profile, url);
        const upstream = await startReference(profile, url);
        try {
          await signupAndSession(upstream.url, profile);
        } finally {
          await upstream.close();
        }
      });

      await withDatabase(async (url) => {
        await withConfigFile(profile, async (configPath) => {
          const apply = runTool(
            tool,
            ["apply", configPath],
            toolEnv(url, profile),
          );
          expect(apply.status, apply.stderr).toBe(0);
          expect(apply.stderr).toBe("");
        });
        const pool = new Pool({ connectionString: url, max: 1 });
        pool.on("error", () => {});
        try {
          const before = await catalogSnapshot(pool);
          await migrateReference(profile, url);
          expect(await catalogSnapshot(pool)).toEqual(before);
        } finally {
          await pool.end();
        }
        const upstream = await startReference(profile, url);
        try {
          await signupAndSession(upstream.url, profile, "upstream-on-blood");
        } finally {
          await upstream.close();
        }
        for (const mode of ["embedded", "standalone"] as const) {
          const blood = await startBlood(mode, profile, url);
          try {
            await signupAndSession(blood.url, profile, `blood-${mode}`);
          } finally {
            await blood.close();
          }
        }
      });
    }
  },
  { timeout: 900_000 },
);

it(
  "migrations CLI reads shared settings without listener config and redacts secrets",
  async () => {
    const tool = await ensureSchemaTool();
    const profile = mappingProfile("text", "renamed");
    await withDatabase(async (url) => {
      const pool = new Pool({ connectionString: url, max: 1 });
      pool.on("error", () => {});
      try {
        await withConfigFile(
          profile,
          async (configPath) => {
            const before = await catalogSnapshot(pool);
            const check = runTool(
              tool,
              ["check", configPath],
              toolEnv(url, profile),
            );
            expect(check.status).not.toBe(0);
            expect(check.stderr).toContain("schema_mismatch");
            expect(check.stderr).toContain("app_user: missing table");
            expectRedacted(
              check.stdout + check.stderr,
              url,
              profile.keys.secret,
            );
            expect(await catalogSnapshot(pool)).toEqual(before);

            const preview = runTool(
              tool,
              ["preview", configPath],
              toolEnv(url, profile),
            );
            expect(preview.status, preview.stderr).toBe(0);
            expect(preview.stdout).toContain(
              'CREATE SCHEMA IF NOT EXISTS "auth_alt"',
            );
            expectRedacted(
              preview.stdout + preview.stderr,
              url,
              profile.keys.secret,
            );
            expect(await catalogSnapshot(pool)).toEqual(before);

            const apply = runTool(
              tool,
              ["apply", configPath],
              toolEnv(url, profile),
            );
            expect(apply.status, apply.stderr).toBe(0);
            expect(apply.stderr).toBe("");
            expectRedacted(
              apply.stdout + apply.stderr,
              url,
              profile.keys.secret,
            );

            const missingSecret = runTool(
              tool,
              ["check", configPath],
              { ...toolEnv(url, profile), BETTER_AUTH_SECRET: "" },
            );
            expect(missingSecret.status).not.toBe(0);
            expect(missingSecret.stderr).toContain("missing_key");
            expectRedacted(
              missingSecret.stdout + missingSecret.stderr,
              url,
              profile.keys.secret,
            );

            const badUrl =
              "postgresql://postgres:very-secret-password@127.0.0.1:1/unreachable";
            const badDatabase = runTool(
              tool,
              ["check", configPath],
              { ...toolEnv(url, profile), DATABASE_URL: badUrl },
            );
            expect(badDatabase.status).not.toBe(0);
            expect(badDatabase.stderr).toMatch(/schema_unavailable|database_error/);
            expect(badDatabase.stdout + badDatabase.stderr).not.toContain(
              badUrl,
            );
            expect(badDatabase.stdout + badDatabase.stderr).not.toContain(
              "very-secret-password",
            );

            const usage = runTool(tool, ["unknown", configPath], toolEnv(url, profile));
            expect(usage.status).not.toBe(0);
            expect(usage.stderr).toContain("usage");

            const missingArg = runTool(tool, ["check"], toolEnv(url, profile));
            expect(missingArg.status).not.toBe(0);
            expect(missingArg.stderr).toContain("usage");
          },
          { includeServer: false },
        );

        await withConfigFile(profile, async (configPath) => {
          const raw = renderBloodHostConfig(profile);
          const injected = raw.replace(
            'origin_env = "BETTER_AUTH_URL"',
            `origin_env = "BETTER_AUTH_URL"\nsecret = "${profile.keys.secret}"`,
          );
          await writeFile(configPath, injected, {
            encoding: "utf8",
            mode: 0o600,
          });
          const unknown = runTool(
            tool,
            ["check", configPath],
            toolEnv(url, profile),
          );
          expect(unknown.status).not.toBe(0);
          expect(unknown.stderr).toContain("unknown_config_key");
          expect(unknown.stdout + unknown.stderr).not.toContain(
            profile.keys.secret,
          );
        });
      } finally {
        await pool.end();
      }
    });
  },
  { timeout: 300_000 },
);
