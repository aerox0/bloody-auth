import { execFile, spawnSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { promisify } from "node:util";
import {
  Pool,
  type PoolClient,
  type QueryResult,
  type QueryResultRow,
} from "pg";
import { closeSharedBrowser } from "./browser-runtime.js";
import { withResourceOwner, type ResourceOwner } from "./ownership.js";
import {
  closeReferencePool,
  livePeers,
  pruneCustomEnvReferenceWorkers,
} from "./peer.js";
import {
  POSTGRES_IMAGE,
  POSTGRES_SERVER_ARGS,
  postgresTmpfsArgs,
  SHARED_PG_INFO_ENV,
} from "./postgres-image.js";

const execFileAsync = promisify(execFile);
export { POSTGRES_IMAGE };
const READY_TIMEOUT_MS = 30_000;

type FixtureContainer = {
  containerId: string;
  port: number;
  password: string;
  adminPool: Pool;
  shared?: boolean;
};

let fixture: FixtureContainer | null = null;
let fixtureStartup: Promise<FixtureContainer> | null = null;
const ownedDatabases = new Set<string>();
type TemplateDatabase = { name: string; ready: Promise<void> };
const templateDatabases = new Map<string, TemplateDatabase>();

process.once("exit", () => {
  if (fixture && !fixture.shared) {
    spawnSync("docker", ["rm", "-f", "-v", fixture.containerId], {
      stdio: "ignore",
    });
  }
});

function delay(ms: number): Promise<void> {
  return new Promise((resolveDelay) => {
    setTimeout(resolveDelay, ms);
  });
}

async function docker(
  args: string[],
  env?: NodeJS.ProcessEnv,
): Promise<string> {
  const { stdout } = await execFileAsync("docker", args, {
    encoding: "utf8",
    maxBuffer: 4 * 1024 * 1024,
    ...(env ? { env } : {}),
  });
  return stdout.trim();
}

function connectionUrl(
  password: string,
  port: number,
  database: string,
): string {
  return `postgresql://postgres:${encodeURIComponent(password)}@127.0.0.1:${port}/${encodeURIComponent(database)}`;
}

function assertOwnedUrl(url: string): {
  database: string;
  port: number;
} {
  if (!fixture) {
    throw new Error(
      "Refusing to clean up a database URL without an owned fixture container",
    );
  }
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw new Error("Refusing to clean up a malformed database URL");
  }
  if (parsed.protocol !== "postgres:" && parsed.protocol !== "postgresql:") {
    throw new Error("Refusing to clean up a non-PostgreSQL database URL");
  }
  if (parsed.hostname !== "127.0.0.1") {
    throw new Error("Refusing to clean up an external database URL");
  }
  const port = Number(parsed.port);
  if (!Number.isInteger(port) || port !== fixture.port) {
    throw new Error(
      "Refusing to clean up a database URL from another PostgreSQL instance",
    );
  }
  if (parsed.username !== "postgres" || parsed.password !== fixture.password) {
    throw new Error(
      "Refusing to clean up a database URL with different credentials",
    );
  }
  const database = decodeURIComponent(parsed.pathname.replace(/^\//, ""));
  if (!database || database === "postgres" || !ownedDatabases.has(database)) {
    throw new Error("Refusing to clean up an unowned database");
  }
  return { database, port };
}

async function waitForReady(pool: Pool): Promise<void> {
  const deadline = Date.now() + READY_TIMEOUT_MS;
  let lastError: unknown;
  while (Date.now() < deadline) {
    try {
      await pool.query("SELECT 1");
      return;
    } catch (error) {
      lastError = error;
      await delay(50);
    }
  }
  throw new Error("Timed out waiting for the PostgreSQL fixture", {
    cause: lastError,
  });
}

async function launchContainer(): Promise<FixtureContainer> {
  const password = randomBytes(24).toString("hex");
  const env = { ...process.env, POSTGRES_PASSWORD: password };
  let containerId: string | null = null;
  let adminPool: Pool | null = null;
  try {
    containerId = (
      await docker(
        [
          "run",
          "--detach",
          "--publish",
          "127.0.0.1::5432",
          "--shm-size=512m",
          ...postgresTmpfsArgs(),
          "--env",
          "POSTGRES_PASSWORD",
          "--env",
          "POSTGRES_USER=postgres",
          "--env",
          "POSTGRES_DB=postgres",
          POSTGRES_IMAGE,
          ...POSTGRES_SERVER_ARGS,
        ],
        env,
      )
    ).trim();
    if (!/^[0-9a-f]{12,64}$/i.test(containerId)) {
      throw new Error("Docker did not return a container identifier");
    }
    const portsRaw = await docker([
      "inspect",
      "--format",
      "{{json .NetworkSettings.Ports}}",
      containerId,
    ]);
    const ports = JSON.parse(portsRaw) as Record<
      string,
      Array<{ HostIp?: string; HostPort?: string }> | null
    >;
    const binding = ports["5432/tcp"]?.[0];
    if (
      !binding ||
      binding.HostIp !== "127.0.0.1" ||
      !binding.HostPort ||
      !/^\d+$/.test(binding.HostPort)
    ) {
      throw new Error("PostgreSQL container is not bound to loopback");
    }
    const port = Number(binding.HostPort);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error("PostgreSQL container reported an invalid port");
    }
    adminPool = new Pool({
      connectionString: connectionUrl(password, port, "postgres"),
      max: 1,
    });
    adminPool.on("error", () => {});
    await waitForReady(adminPool);
    return { containerId, port, password, adminPool };
  } catch (error) {
    if (adminPool) await adminPool.end().catch(() => {});
    if (containerId && /^[0-9a-f]{12,64}$/i.test(containerId)) {
      await docker(["rm", "-f", "-v", containerId]).catch(() => {});
    }
    throw error;
  }
}

type SharedPgInfo = {
  version: 1;
  runId: string;
  containerId: string;
  port: number;
  password: string;
};

function sharedFixtureInfo(): SharedPgInfo | null {
  const path = process.env[SHARED_PG_INFO_ENV];
  if (path === undefined || path.length === 0) return null;
  let parsed: Record<string, unknown>;
  try {
    parsed = JSON.parse(readFileSync(path, "utf8")) as Record<string, unknown>;
  } catch (error) {
    throw new Error(
      "Shared PostgreSQL fixture metadata is missing or unreadable",
      { cause: error },
    );
  }
  if (
    parsed.version !== 1 ||
    typeof parsed.runId !== "string" ||
    parsed.runId.length === 0 ||
    typeof parsed.containerId !== "string" ||
    !/^[0-9a-f]{12,64}$/i.test(parsed.containerId) ||
    typeof parsed.port !== "number" ||
    !Number.isInteger(parsed.port) ||
    parsed.port < 1 ||
    parsed.port > 65535 ||
    typeof parsed.password !== "string" ||
    parsed.password.length === 0
  ) {
    throw new Error("Shared PostgreSQL fixture metadata is invalid");
  }
  return {
    version: 1,
    runId: parsed.runId,
    containerId: parsed.containerId,
    port: parsed.port,
    password: parsed.password,
  };
}

async function validateSharedContainer(info: SharedPgInfo): Promise<void> {
  const inspected = await docker([
    "inspect",
    "--format",
    '{{.Id}}\n{{.State.Running}}\n{{index .Config.Labels "bloody-auth.compat.shared"}}\n{{index .Config.Labels "bloody-auth.compat.run"}}\n{{json .NetworkSettings.Ports}}',
    info.containerId,
  ]).catch((error: unknown) => {
    throw new Error(
      "Shared PostgreSQL fixture container is missing or stale",
      { cause: error },
    );
  });
  const [id, running, sharedLabel, runLabel, portsRaw] = inspected.split("\n");
  if (
    id !== info.containerId ||
    running !== "true" ||
    sharedLabel !== "1" ||
    runLabel !== info.runId
  ) {
    throw new Error(
      "Shared PostgreSQL fixture container identity does not match metadata",
    );
  }
  const ports = JSON.parse(portsRaw ?? "{}") as Record<
    string,
    Array<{ HostIp?: string; HostPort?: string }> | null
  >;
  const binding = ports["5432/tcp"]?.[0];
  if (
    !binding ||
    binding.HostIp !== "127.0.0.1" ||
    binding.HostPort !== String(info.port)
  ) {
    throw new Error(
      "Shared PostgreSQL fixture port does not match metadata",
    );
  }
}

async function connectSharedFixture(
  info: SharedPgInfo,
): Promise<FixtureContainer> {
  await validateSharedContainer(info);
  const adminPool = new Pool({
    connectionString: connectionUrl(info.password, info.port, "postgres"),
    max: 12,
  });
  adminPool.on("error", () => {});
  try {
    await waitForReady(adminPool);
  } catch (error) {
    await adminPool.end().catch(() => {});
    throw error;
  }
  return {
    containerId: info.containerId,
    port: info.port,
    password: info.password,
    adminPool,
    shared: true,
  };
}

async function ensureFixture(): Promise<FixtureContainer> {
  if (fixture) return fixture;
  if (!fixtureStartup) {
    fixtureStartup = (async () => {
      const shared = sharedFixtureInfo();
      const started = shared
        ? await connectSharedFixture(shared)
        : await launchContainer();
      fixture = started;
      return started;
    })().finally(() => {
      fixtureStartup = null;
    });
  }
  return fixtureStartup;
}

export type WithDatabaseOptions = {
  /// Cacheable migration signature. A migrated template database is created
  /// once per key and cloned for each pairing.
  templateKey?: string;
  migrate?: (url: string) => Promise<void>;
  /// Drop the isolated database immediately instead of letting fixture
  /// teardown remove it with the owned container.
  retainDatabase?: boolean;
};

export function templateDatabaseName(key: string, shared: boolean): string {
  return shared
    ? `bloody_auth_tpl_${createHash("sha256").update(key).digest("hex").slice(0, 20)}`
    : `bloody_auth_tpl_${randomBytes(8).toString("hex")}`;
}

function templateCompletionToken(key: string): string {
  return `bloody_auth_template_ready:${createHash("sha256").update(key).digest("hex")}`;
}

async function ensureTemplateDatabase(
  active: FixtureContainer,
  key: string,
  migrate: (url: string) => Promise<void>,
): Promise<string> {
  const existing = templateDatabases.get(key);
  if (existing) {
    await existing.ready;
    return existing.name;
  }
  const name = templateDatabaseName(key, Boolean(active.shared));
  const completionToken = templateCompletionToken(key);
  let resolveReady!: () => void;
  let rejectReady!: (error: unknown) => void;
  const ready = new Promise<void>((resolve, reject) => {
    resolveReady = resolve;
    rejectReady = reject;
  });
  ready.catch(() => {});
  const entry: TemplateDatabase = { name, ready };
  templateDatabases.set(key, entry);
  let client: PoolClient | null = null;
  let locked = false;
  try {
    client = await active.adminPool.connect();
    if (active.shared) {
      await client.query("SELECT pg_advisory_lock(hashtext($1)::bigint)", [
        key,
      ]);
      locked = true;
      const found = await client.query<{ comment: string | null }>(
        "SELECT shobj_description(oid, 'pg_database') AS comment FROM pg_database WHERE datname = $1",
        [name],
      );
      if ((found.rowCount ?? 0) > 0) {
        if (found.rows[0]?.comment === completionToken) {
          resolveReady();
          return name;
        }
        // A previous creator died before recording completion; never clone a
        // partially migrated template.
        await client.query(
          `DROP DATABASE IF EXISTS "${name}" WITH (FORCE)`,
        );
        ownedDatabases.delete(name);
      }
    }
    await client.query(`CREATE DATABASE "${name}"`);
    ownedDatabases.add(name);
    await migrate(connectionUrl(active.password, active.port, name));
    if (active.shared) {
      await client.query(
        `COMMENT ON DATABASE "${name}" IS '${completionToken}'`,
      );
    }
    resolveReady();
    return name;
  } catch (error) {
    rejectReady(error);
    if (templateDatabases.get(key) === entry) {
      templateDatabases.delete(key);
    }
    try {
      if (client && ownedDatabases.has(name)) {
        const owned = assertOwnedUrl(
          connectionUrl(active.password, active.port, name),
        );
        await client.query(
          `DROP DATABASE IF EXISTS "${owned.database}" WITH (FORCE)`,
        );
        ownedDatabases.delete(owned.database);
      }
    } catch {
      // Left in ownedDatabases for fixture teardown when still present.
    }
    throw error;
  } finally {
    if (client) {
      if (locked) {
        await client
          .query("SELECT pg_advisory_unlock(hashtext($1)::bigint)", [key])
          .catch(() => {});
      }
      client.release();
    }
  }
}

export async function withDatabase<T>(
  run: (url: string) => Promise<T>,
  options?: WithDatabaseOptions,
): Promise<T> {
  if (typeof run !== "function") {
    throw new TypeError("withDatabase requires a run function");
  }
  if (options?.templateKey && !options.migrate) {
    throw new TypeError("withDatabase templateKey requires migrate");
  }
  const active = await ensureFixture();
  const database = `bloody_auth_${randomBytes(8).toString("hex")}`;
  const url = connectionUrl(active.password, active.port, database);
  try {
    if (options?.templateKey && options.migrate) {
      const templateName = await ensureTemplateDatabase(
        active,
        options.templateKey,
        options.migrate,
      );
      let cloned = false;
      const cloneClient = await active.adminPool.connect();
      let cloneLocked = false;
      try {
        await cloneClient.query(
          "SELECT pg_advisory_lock(hashtext($1)::bigint)",
          [`clone:${templateName}`],
        );
        cloneLocked = true;
        await cloneClient.query(
          `CREATE DATABASE "${database}" TEMPLATE "${templateName}" STRATEGY FILE_COPY`,
        );
        ownedDatabases.add(database);
        cloned = true;
      } catch {
        // Fall back to a fresh database migrated directly when template
        // cloning is unavailable (for example if the template has a
        // lingering connection).
        await cloneClient
          .query(`DROP DATABASE IF EXISTS "${database}" WITH (FORCE)`)
          .catch(() => {});
      } finally {
        if (cloneLocked) {
          await cloneClient
            .query("SELECT pg_advisory_unlock(hashtext($1)::bigint)", [
              `clone:${templateName}`,
            ])
            .catch(() => {});
        }
        cloneClient.release();
      }
      if (!cloned) {
        await active.adminPool.query(`CREATE DATABASE "${database}"`);
        ownedDatabases.add(database);
        await options.migrate(url);
      }
    } else {
      await active.adminPool.query(`CREATE DATABASE "${database}"`);
      ownedDatabases.add(database);
      if (options?.migrate) await options.migrate(url);
    }
  } catch (error) {
    if (ownedDatabases.has(database)) {
      try {
        await active.adminPool.query(
          `DROP DATABASE IF EXISTS "${database}" WITH (FORCE)`,
        );
        ownedDatabases.delete(database);
      } catch {
        // Left for fixture teardown.
      }
    }
    throw error;
  }
  const owner: ResourceOwner = { peers: new Set() };

  let result: T | undefined;
  let runError: unknown;
  let failed = false;
  try {
    result = await withResourceOwner(owner, () => run(url));
  } catch (error) {
    failed = true;
    runError = error;
  }

  const cleanupErrors: unknown[] = [];
  const newPeers = [...owner.peers].reverse();
  const closeResults = await Promise.allSettled(
    newPeers.map((peer) => peer.close()),
  );
  for (const outcome of closeResults) {
    if (outcome.status === "rejected") {
      cleanupErrors.push(outcome.reason);
    }
  }
  if (options?.retainDatabase === false) {
    try {
      const owned = assertOwnedUrl(url);
      await active.adminPool.query(
        `DROP DATABASE IF EXISTS "${owned.database}" WITH (FORCE)`,
      );
      ownedDatabases.delete(owned.database);
    } catch (error) {
      cleanupErrors.push(error);
    }
  } else {
    assertOwnedUrl(url);
  }

  if (cleanupErrors.length > 0) {
    const message = cleanupErrors
      .map((error) => (error instanceof Error ? error.message : String(error)))
      .join("; ");
    throw new Error(
      `Fixture teardown failed: ${message}`,
      failed ? { cause: runError } : undefined,
    );
  }
  if (failed) throw runError;
  return result as T;
}

export async function queryAdmin<T extends QueryResultRow = QueryResultRow>(
  text: string,
  values?: readonly unknown[],
): Promise<QueryResult<T>> {
  const active = await ensureFixture();
  return active.adminPool.query<T>(
    text,
    values ? [...values] : undefined,
  );
}

export async function closeDatabaseFixture(options?: {
  force?: boolean;
}): Promise<void> {
  if (!options?.force && process.env.BLOODY_PERSISTENT_WORKER === "1") {
    const errors: unknown[] = [];
    for (const peer of [...livePeers].reverse()) {
      try {
        await peer.close();
      } catch (error) {
        errors.push(error);
      }
    }
    try {
      await pruneCustomEnvReferenceWorkers();
    } catch (error) {
      errors.push(error);
    }
    if (errors.length > 0) {
      const message = errors
        .map((error) => (error instanceof Error ? error.message : String(error)))
        .join("; ");
      throw new Error(`Database fixture teardown failed: ${message}`);
    }
    return;
  }
  if (fixtureStartup) {
    try {
      await fixtureStartup;
    } catch {
      // Startup already removed its partial container.
    }
  }
  const active = fixture;
  const errors: unknown[] = [];
  for (const peer of [...livePeers].reverse()) {
    try {
      await peer.close();
    } catch (error) {
      errors.push(error);
    }
  }
  try {
    await closeReferencePool();
  } catch (error) {
    errors.push(error);
  }
  if (active) {
    if (active.shared) {
      ownedDatabases.clear();
      templateDatabases.clear();
      if (fixture === active) fixture = null;
    } else {
    let removed = false;
    try {
      // The container is owned exclusively by this fixture. Removing it
      // destroys every isolated database and template at once.
      await docker(["rm", "-f", "-v", active.containerId]);
      removed = true;
    } catch (error) {
      errors.push(error);
    }
    if (removed) {
      ownedDatabases.clear();
      templateDatabases.clear();
      if (fixture === active) fixture = null;
    } else {
      for (const database of [...ownedDatabases].reverse()) {
        try {
          const owned = assertOwnedUrl(
            connectionUrl(active.password, active.port, database),
          );
          await active.adminPool.query(
            `DROP DATABASE IF EXISTS "${owned.database}" WITH (FORCE)`,
          );
          ownedDatabases.delete(database);
        } catch (error) {
          errors.push(error);
        }
      }
      templateDatabases.clear();
    }
    }
    try {
      await active.adminPool.end();
    } catch (error) {
      errors.push(error);
    }
  }
  try {
    await closeSharedBrowser();
  } catch (error) {
    errors.push(error);
  }
  if (errors.length > 0) {
    const message = errors
      .map((error) => (error instanceof Error ? error.message : String(error)))
      .join("; ");
    throw new Error(`Database fixture teardown failed: ${message}`);
  }
}

export type ObservedDDLEvent = {
  commandTag: string;
  objectType: string;
  schemaName: string | null;
  objectIdentity: string | null;
};

export type SchemaCatalogSnapshot = {
  tables: Array<{ table: string; kind: string }>;
  columns: Array<{
    table: string;
    column: string;
    type: string;
    notNull: boolean;
  }>;
  constraints: Array<{
    table: string;
    name: string;
    type: string;
    definition: string;
  }>;
  indexes: Array<{
    table: string;
    name: string;
    unique: boolean;
    primary: boolean;
  }>;
};

export type DDLObserver = {
  unplannedDDL(): Promise<string[]>;
  events(): Promise<ObservedDDLEvent[]>;
  markPlannedBoundary(): Promise<void>;
  catalogDiff(): Promise<string[]>;
  uninstall(): Promise<void>;
};

const SAFE_PG_SCHEMA = /^[A-Za-z_][A-Za-z0-9_]*$/;
const DDL_AUDIT_SCHEMA = "_bloody_ddl_audit";

async function snapshotSchemaCatalog(
  pool: Pool,
  schema: string,
): Promise<SchemaCatalogSnapshot> {
  const [tables, columns, constraints, indexes] = await Promise.all([
    pool.query<{ table: string; kind: string }>(
      `SELECT c.relname AS "table", c.relkind::text AS "kind"
         FROM pg_catalog.pg_class c
         JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = $1 AND c.relkind IN ('r', 'p', 'v', 'm', 'S')
        ORDER BY c.relkind, c.relname`,
      [schema],
    ),
    pool.query<{
      table: string;
      column: string;
      type: string;
      notNull: boolean;
    }>(
      `SELECT c.relname AS "table",
              a.attname AS "column",
              pg_catalog.format_type(a.atttypid, a.atttypmod) AS "type",
              a.attnotnull AS "notNull"
         FROM pg_catalog.pg_class c
         JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
         JOIN pg_catalog.pg_attribute a ON a.attrelid = c.oid
        WHERE n.nspname = $1 AND c.relkind IN ('r', 'p')
          AND a.attnum > 0 AND NOT a.attisdropped
        ORDER BY c.relname, a.attnum`,
      [schema],
    ),
    pool.query<{
      table: string;
      name: string;
      type: string;
      definition: string;
    }>(
      `SELECT c.relname AS "table",
              con.conname AS "name",
              con.contype::text AS "type",
              pg_catalog.pg_get_constraintdef(con.oid, true) AS "definition"
         FROM pg_catalog.pg_constraint con
         JOIN pg_catalog.pg_class c ON c.oid = con.conrelid
         JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = $1
        ORDER BY c.relname, con.conname`,
      [schema],
    ),
    pool.query<{
      table: string;
      name: string;
      unique: boolean;
      primary: boolean;
    }>(
      `SELECT t.relname AS "table",
              i.relname AS "name",
              ix.indisunique AS "unique",
              ix.indisprimary AS "primary"
         FROM pg_catalog.pg_index ix
         JOIN pg_catalog.pg_class t ON t.oid = ix.indrelid
         JOIN pg_catalog.pg_class i ON i.oid = ix.indexrelid
         JOIN pg_catalog.pg_namespace n ON n.oid = t.relnamespace
        WHERE n.nspname = $1
        ORDER BY t.relname, i.relname`,
      [schema],
    ),
  ]);
  return {
    tables: tables.rows,
    columns: columns.rows,
    constraints: constraints.rows,
    indexes: indexes.rows,
  };
}

function diffCatalogSnapshots(
  before: SchemaCatalogSnapshot,
  after: SchemaCatalogSnapshot,
): string[] {
  const diffs: string[] = [];
  const checkSection = (
    label: string,
    prev: readonly unknown[],
    next: readonly unknown[],
  ): void => {
    const prevSet = new Set(prev.map((entry) => JSON.stringify(entry)));
    const nextSet = new Set(next.map((entry) => JSON.stringify(entry)));
    for (const item of nextSet) {
      if (!prevSet.has(item)) diffs.push(`catalog_added:${label}:${item}`);
    }
    for (const item of prevSet) {
      if (!nextSet.has(item)) diffs.push(`catalog_removed:${label}:${item}`);
    }
  };
  checkSection("tables", before.tables, after.tables);
  checkSection("columns", before.columns, after.columns);
  checkSection("constraints", before.constraints, after.constraints);
  checkSection("indexes", before.indexes, after.indexes);
  return diffs;
}

/// Install an isolated PostgreSQL event-trigger + catalog-snapshot DDL observer
/// in a private `_bloody_ddl_audit` schema (invisible to `public` schema checks)
/// to detect any unplanned DDL executed during live traffic or rollback.
export async function installDDLObserver(
  pool: Pool,
  options?: { schema?: string },
): Promise<DDLObserver> {
  const schema = options?.schema ?? "public";
  if (!SAFE_PG_SCHEMA.test(schema)) {
    throw new TypeError(`Invalid schema name for DDL observer: ${schema}`);
  }
  await pool.query(`DROP EVENT TRIGGER IF EXISTS ${DDL_AUDIT_SCHEMA}_end`);
  await pool.query(`DROP EVENT TRIGGER IF EXISTS ${DDL_AUDIT_SCHEMA}_drop`);
  await pool.query(`DROP SCHEMA IF EXISTS "${DDL_AUDIT_SCHEMA}" CASCADE`);
  await pool.query(`CREATE SCHEMA "${DDL_AUDIT_SCHEMA}"`);
  await pool.query(`
    CREATE TABLE "${DDL_AUDIT_SCHEMA}"."events" (
      id bigserial PRIMARY KEY,
      command_tag text NOT NULL,
      object_type text NOT NULL,
      schema_name text,
      object_identity text,
      recorded_at timestamptz NOT NULL DEFAULT now()
    )
  `);
  await pool.query(`
    CREATE FUNCTION "${DDL_AUDIT_SCHEMA}".record_ddl()
    RETURNS event_trigger LANGUAGE plpgsql AS $$
    DECLARE
      r RECORD;
    BEGIN
      FOR r IN
        SELECT command_tag, object_type, schema_name, object_identity
        FROM pg_event_trigger_ddl_commands()
      LOOP
        IF COALESCE(r.schema_name, '') <> '${DDL_AUDIT_SCHEMA}'
           AND COALESCE(r.object_identity, '') NOT LIKE '${DDL_AUDIT_SCHEMA}.%'
           AND COALESCE(r.object_identity, '') <> '${DDL_AUDIT_SCHEMA}'
           AND COALESCE(r.object_identity, '') NOT LIKE '${DDL_AUDIT_SCHEMA}_%'
        THEN
          INSERT INTO "${DDL_AUDIT_SCHEMA}"."events"
            (command_tag, object_type, schema_name, object_identity)
          VALUES
            (r.command_tag, COALESCE(r.object_type, ''), r.schema_name, r.object_identity);
        END IF;
      END LOOP;
    END;
    $$;
  `);
  await pool.query(`
    CREATE FUNCTION "${DDL_AUDIT_SCHEMA}".record_drop()
    RETURNS event_trigger LANGUAGE plpgsql AS $$
    DECLARE
      r RECORD;
    BEGIN
      FOR r IN
        SELECT object_type, schema_name, object_identity
        FROM pg_event_trigger_dropped_objects()
      LOOP
        IF COALESCE(r.schema_name, '') <> '${DDL_AUDIT_SCHEMA}'
           AND COALESCE(r.object_identity, '') NOT LIKE '${DDL_AUDIT_SCHEMA}.%'
           AND COALESCE(r.object_identity, '') <> '${DDL_AUDIT_SCHEMA}'
           AND COALESCE(r.object_identity, '') NOT LIKE '${DDL_AUDIT_SCHEMA}_%'
        THEN
          INSERT INTO "${DDL_AUDIT_SCHEMA}"."events"
            (command_tag, object_type, schema_name, object_identity)
          VALUES
            ('DROP', COALESCE(r.object_type, ''), r.schema_name, r.object_identity);
        END IF;
      END LOOP;
    END;
    $$;
  `);
  await pool.query(`
    CREATE EVENT TRIGGER ${DDL_AUDIT_SCHEMA}_end
    ON ddl_command_end
    EXECUTE FUNCTION "${DDL_AUDIT_SCHEMA}".record_ddl()
  `);
  await pool.query(`
    CREATE EVENT TRIGGER ${DDL_AUDIT_SCHEMA}_drop
    ON sql_drop
    EXECUTE FUNCTION "${DDL_AUDIT_SCHEMA}".record_drop()
  `);

  let baselineEventId = 0;
  let baselineCatalog = await snapshotSchemaCatalog(pool, schema);
  let uninstalled = false;

  const readEvents = async (): Promise<ObservedDDLEvent[]> => {
    const rows = await pool.query<{
      command_tag: string;
      object_type: string;
      schema_name: string | null;
      object_identity: string | null;
    }>(
      `SELECT command_tag, object_type, schema_name, object_identity
         FROM "${DDL_AUDIT_SCHEMA}"."events"
        WHERE id > $1
        ORDER BY id ASC`,
      [baselineEventId],
    );
    return rows.rows.map((row) => ({
      commandTag: row.command_tag,
      objectType: row.object_type,
      schemaName: row.schema_name,
      objectIdentity: row.object_identity,
    }));
  };

  return {
    async events() {
      return await readEvents();
    },
    async catalogDiff() {
      const current = await snapshotSchemaCatalog(pool, schema);
      return diffCatalogSnapshots(baselineCatalog, current);
    },
    async unplannedDDL() {
      const [events, catalogDiffs] = await Promise.all([
        readEvents(),
        snapshotSchemaCatalog(pool, schema).then((current) =>
          diffCatalogSnapshots(baselineCatalog, current),
        ),
      ]);
      const formatted = events.map((event) =>
        [
          event.commandTag,
          event.objectType,
          event.objectIdentity ?? event.schemaName ?? "",
        ]
          .filter((part) => part.length > 0)
          .join(" "),
      );
      return [...formatted, ...catalogDiffs];
    },
    async markPlannedBoundary() {
      const maxRow = await pool.query<{ max_id: string | null }>(
        `SELECT MAX(id)::text AS max_id FROM "${DDL_AUDIT_SCHEMA}"."events"`,
      );
      baselineEventId = Number(maxRow.rows[0]?.max_id ?? "0");
      baselineCatalog = await snapshotSchemaCatalog(pool, schema);
    },
    async uninstall() {
      if (uninstalled) return;
      uninstalled = true;
      await pool.query(`DROP EVENT TRIGGER IF EXISTS ${DDL_AUDIT_SCHEMA}_end`);
      await pool.query(`DROP EVENT TRIGGER IF EXISTS ${DDL_AUDIT_SCHEMA}_drop`);
      await pool.query(`DROP SCHEMA IF EXISTS "${DDL_AUDIT_SCHEMA}" CASCADE`);
    },
  };
}

/// Count active PostgreSQL connections for the current (or named) database,
/// optionally filtered by `application_name`, excluding the querying backend.
export async function countDatabaseConnections(
  pool: Pool,
  options?: { database?: string; applicationName?: string },
): Promise<number> {
  const params: unknown[] = [];
  const clauses = ["pid <> pg_backend_pid()"];
  if (options?.database) {
    params.push(options.database);
    clauses.push(`datname = $${params.length}`);
  } else {
    clauses.push("datname = current_database()");
  }
  if (options?.applicationName) {
    params.push(options.applicationName);
    clauses.push(`application_name = $${params.length}`);
  }
  const result = await pool.query<{ count: string }>(
    `SELECT COUNT(*)::text AS count FROM pg_stat_activity WHERE ${clauses.join(" AND ")}`,
    params,
  );
  return Number(result.rows[0]?.count ?? "0");
}
