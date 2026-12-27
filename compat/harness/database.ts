import { execFile, spawnSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { promisify } from "node:util";
import {
  Pool,
  type QueryResult,
  type QueryResultRow,
} from "pg";
import { closeSharedBrowser } from "./browser-runtime.js";
import { withResourceOwner, type ResourceOwner } from "./ownership.js";
import { closeReferencePool, livePeers } from "./peer.js";
import {
  POSTGRES_IMAGE,
  POSTGRES_SERVER_ARGS,
  SHARED_PG_INFO_PATH,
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

function sharedFixtureInfo(): {
  containerId: string;
  port: number;
  password: string;
} | null {
  try {
    const path =
      process.env.BLOODY_COMPAT_SHARED_PG_INFO ?? SHARED_PG_INFO_PATH;
    const parsed = JSON.parse(readFileSync(path, "utf8")) as Record<
      string,
      unknown
    >;
    if (
      typeof parsed.containerId === "string" &&
      /^[0-9a-f]{12,64}$/i.test(parsed.containerId) &&
      typeof parsed.port === "number" &&
      Number.isInteger(parsed.port) &&
      parsed.port > 0 &&
      parsed.port < 65536 &&
      typeof parsed.password === "string" &&
      parsed.password.length > 0
    ) {
      return {
        containerId: parsed.containerId,
        port: parsed.port,
        password: parsed.password,
      };
    }
  } catch {
    // No shared fixture configured for this run.
  }
  return null;
}

async function connectSharedFixture(info: {
  containerId: string;
  port: number;
  password: string;
}): Promise<FixtureContainer> {
  const adminPool = new Pool({
    connectionString: connectionUrl(info.password, info.port, "postgres"),
    max: 4,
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
    const shared = sharedFixtureInfo();
    fixtureStartup = (shared
      ? connectSharedFixture(shared).catch(() => launchContainer())
      : launchContainer()
    )
      .then((started) => {
        fixture = started;
        return started;
      })
      .finally(() => {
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
  const name = active.shared
    ? `bloody_auth_tpl_${createHash("sha256").update(key).digest("hex").slice(0, 20)}`
    : `bloody_auth_tpl_${randomBytes(8).toString("hex")}`;
  let resolveReady!: () => void;
  let rejectReady!: (error: unknown) => void;
  const ready = new Promise<void>((resolve, reject) => {
    resolveReady = resolve;
    rejectReady = reject;
  });
  ready.catch(() => {});
  const entry: TemplateDatabase = { name, ready };
  templateDatabases.set(key, entry);
  const client = await active.adminPool.connect();
  let locked = false;
  try {
    if (active.shared) {
      await client.query("SELECT pg_advisory_lock(hashtext($1)::bigint)", [
        key,
      ]);
      locked = true;
      const found = await client.query(
        "SELECT 1 FROM pg_database WHERE datname = $1",
        [name],
      );
      if ((found.rowCount ?? 0) > 0) {
        resolveReady();
        return name;
      }
    }
    await client.query(`CREATE DATABASE "${name}"`);
    ownedDatabases.add(name);
    await migrate(connectionUrl(active.password, active.port, name));
    resolveReady();
    return name;
  } catch (error) {
    rejectReady(error);
    if (templateDatabases.get(key) === entry) {
      templateDatabases.delete(key);
    }
    try {
      const owned = assertOwnedUrl(
        connectionUrl(active.password, active.port, name),
      );
      await client.query(
        `DROP DATABASE IF EXISTS "${owned.database}" WITH (FORCE)`,
      );
      ownedDatabases.delete(owned.database);
    } catch {
      // Left in ownedDatabases for fixture teardown when still present.
    }
    throw error;
  } finally {
    if (locked) {
      await client
        .query("SELECT pg_advisory_unlock(hashtext($1)::bigint)", [key])
        .catch(() => {});
    }
    client.release();
  }
}

export async function withDatabase<T>(
  run: (url: string) => Promise<T>,
  options?: WithDatabaseOptions,
): Promise<T> {
  if (typeof run !== "function") {
    throw new TypeError("withDatabase requires a run function");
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
      try {
        await active.adminPool.query(
          `CREATE DATABASE "${database}" TEMPLATE "${templateName}"`,
        );
        ownedDatabases.add(database);
        cloned = true;
      } catch {
        // Fall back to a fresh database migrated directly when template
        // cloning is unavailable (for example if the template has a
        // lingering connection).
        await active.adminPool
          .query(`DROP DATABASE IF EXISTS "${database}" WITH (FORCE)`)
          .catch(() => {});
      }
      if (!cloned) {
        await active.adminPool.query(`CREATE DATABASE "${database}"`);
        ownedDatabases.add(database);
        await options.migrate(url);
      }
    } else {
      await active.adminPool.query(`CREATE DATABASE "${database}"`);
      ownedDatabases.add(database);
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
  for (const peer of newPeers) {
    try {
      await peer.close();
    } catch (error) {
      cleanupErrors.push(error);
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

export async function closeDatabaseFixture(): Promise<void> {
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
