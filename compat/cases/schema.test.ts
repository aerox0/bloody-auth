import { spawnSync } from "node:child_process";
import { Pool } from "pg";
import { afterAll, expect, it } from "bun:test";
import { closeDatabaseFixture, withDatabase } from "../harness/database.js";
import { migrateReference } from "../harness/peer.js";
import { ensureProbe } from "../harness/probes.js";
import { defaultProfile } from "../profiles/default.js";

type SchemaProbeFieldMapping = {
  canonical: string;
  column: string;
};

type SchemaProbeAdditionalField = {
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
};

type SchemaProbeModel = {
  model: string;
  table: string;
  fields: SchemaProbeFieldMapping[];
  additionalFields: SchemaProbeAdditionalField[];
};

type SchemaProbeConfig = {
  origin: string;
  basePath: string;
  secret: string;
  sessionExpiresIn: number;
  authority: "postgres" | "secondary" | "unknown";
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

const SYNTHETIC_SECRET = "synthetic-schema-probe-secret-0123456789";

afterAll(async () => {
  await closeDatabaseFixture();
});

function schemaConfig(
  overrides: Partial<SchemaProbeConfig> = {},
): SchemaProbeConfig {
  return {
    origin: defaultProfile.origin,
    basePath: defaultProfile.basePath,
    secret: SYNTHETIC_SECRET,
    sessionExpiresIn: 604800,
    authority: "postgres",
    secondaryStore: "",
    schemaName: defaultProfile.schema,
    idGeneration: "text",
    idGeneratorKind: "",
    idGeneratorPrefix: "",
    idGeneratorStart: 1,
    rateLimitStorage: "memory",
    models: [],
    ...overrides,
  };
}

function runProbe(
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

function containsSensitive(
  result: SchemaProbeResult,
  values: string[],
): boolean {
  const text = JSON.stringify(result);
  return values.some((value) => value.length > 0 && text.includes(value));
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

it(
  "checks without changing catalog",
  async () => {
  const probe = await ensureProbe("schema");

  await withDatabase(async (url) => {
    await migrateReference(defaultProfile, url);
    const pool = new Pool({ connectionString: url, max: 1 });
    pool.on("error", () => {});
    try {
      const before = await catalogSnapshot(pool);
      const intact = runProbe(probe, url, schemaConfig());
      expect(intact.operation).toBe("schema.check");
      expect(intact.errorCode).toBe("");
      expect(intact.accepted).toBe(true);
      expect(intact.drift).toEqual([]);
      expect(intact.details).toEqual([]);
      expect(intact.checkedTables).toEqual([
        "account",
        "session",
        "user",
        "verification",
      ]);
      const password = new URL(url).password;
      expect(containsSensitive(intact, [url, password, SYNTHETIC_SECRET])).toBe(
        false,
      );
      const afterCheck = await catalogSnapshot(pool);
      expect(before).toEqual(afterCheck);

      await pool.query(
        `ALTER TABLE "session" RENAME COLUMN "userId" TO "userID"`,
      );
      const beforeDriftCheck = await catalogSnapshot(pool);
      const drifted = runProbe(probe, url, schemaConfig());
      expect(drifted.accepted).toBe(false);
      expect(drifted.errorCode).toBe("schema_mismatch");
      expect(drifted.drift).toContain("session.userId");
      expect(
        drifted.details.some((detail) =>
          detail.startsWith("session.userId: missing column"),
        ),
      ).toBe(true);
      expect(containsSensitive(drifted, [url, password, SYNTHETIC_SECRET])).toBe(
        false,
      );
      const afterDriftCheck = await catalogSnapshot(pool);
      expect(beforeDriftCheck).toEqual(afterDriftCheck);
    } finally {
      await pool.end();
    }
  });

  await withDatabase(async (url) => {
    await migrateReference(defaultProfile, url);
    const pool = new Pool({ connectionString: url, max: 1 });
    pool.on("error", () => {});
    try {
      const before = await catalogSnapshot(pool);
      const secondary = runProbe(
        probe,
        url,
        schemaConfig({
          authority: "secondary",
          secondaryStore: "redis",
        }),
      );
      expect(secondary.accepted).toBe(false);
      expect(secondary.errorCode).toBe("unsupported_authority");
      expect(secondary.drift).toEqual([]);
      expect(secondary.details).toEqual([]);
      const password = new URL(url).password;
      expect(
        containsSensitive(secondary, [url, password, SYNTHETIC_SECRET]),
      ).toBe(false);
      const afterCheck = await catalogSnapshot(pool);
      expect(before).toEqual(afterCheck);
    } finally {
      await pool.end();
    }
  });
  },
  { timeout: 120_000 },
);
