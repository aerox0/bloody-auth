import { execFile, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { promisify } from "node:util";
import {
  Pool,
  type QueryResult,
  type QueryResultRow,
} from "pg";
import { withResourceOwner, type ResourceOwner } from "./ownership.js";
import { livePeers } from "./peer.js";

const execFileAsync = promisify(execFile);
export const POSTGRES_IMAGE =
  "postgres:16@sha256:8c56a5f8982cf54400049fdfa1887ac6c3894f9a3c2e1c96646a69a7b9751084";
const READY_TIMEOUT_MS = 30_000;

type FixtureContainer = {
  containerId: string;
  port: number;
  password: string;
  adminPool: Pool;
};

let fixture: FixtureContainer | null = null;
let fixtureStartup: Promise<FixtureContainer> | null = null;
const ownedDatabases = new Set<string>();

process.once("exit", () => {
  if (fixture) {
    spawnSync("docker", ["rm", "-f", fixture.containerId], {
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
      await delay(200);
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
      await docker(["rm", "-f", containerId]).catch(() => {});
    }
    throw error;
  }
}

async function ensureFixture(): Promise<FixtureContainer> {
  if (fixture) return fixture;
  if (!fixtureStartup) {
    fixtureStartup = launchContainer()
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

export async function withDatabase<T>(
  run: (url: string) => Promise<T>,
): Promise<T> {
  if (typeof run !== "function") {
    throw new TypeError("withDatabase requires a run function");
  }
  const active = await ensureFixture();
  const database = `bloody_auth_${randomBytes(8).toString("hex")}`;
  await active.adminPool.query(`CREATE DATABASE "${database}"`);
  ownedDatabases.add(database);
  const url = connectionUrl(active.password, active.port, database);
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
  try {
    const owned = assertOwnedUrl(url);
    await active.adminPool.query(
      `DROP DATABASE IF EXISTS "${owned.database}" WITH (FORCE)`,
    );
    ownedDatabases.delete(owned.database);
  } catch (error) {
    cleanupErrors.push(error);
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
  if (active) {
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
    try {
      await active.adminPool.end();
    } catch (error) {
      errors.push(error);
    }
    let removed = false;
    try {
      await docker(["rm", "-f", active.containerId]);
      removed = true;
    } catch (error) {
      errors.push(error);
    }
    if (removed) {
      ownedDatabases.clear();
      if (fixture === active) fixture = null;
    }
  }
  if (errors.length > 0) {
    const message = errors
      .map((error) => (error instanceof Error ? error.message : String(error)))
      .join("; ");
    throw new Error(`Database fixture teardown failed: ${message}`);
  }
}
