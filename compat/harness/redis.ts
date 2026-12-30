import { execFile, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { promisify } from "node:util";
import { RedisClient } from "bun";

const execFileAsync = promisify(execFile);

export const REDIS_IMAGE = "redis:7-alpine";
export const SHARED_REDIS_INFO_ENV = "BLOODY_COMPAT_SHARED_REDIS_JSON";
const READY_TIMEOUT_MS = 20_000;

type RedisFixtureContainer = {
  containerId: string;
  port: number;
  url: string;
  shared?: boolean;
};

let fixture: RedisFixtureContainer | null = null;
let fixtureStartup: Promise<RedisFixtureContainer> | null = null;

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

async function docker(args: string[]): Promise<string> {
  const { stdout } = await execFileAsync("docker", args, {
    encoding: "utf8",
    maxBuffer: 4 * 1024 * 1024,
  });
  return stdout.trim();
}

async function waitForRedisReady(url: string): Promise<void> {
  const deadline = Date.now() + READY_TIMEOUT_MS;
  let lastError: unknown;
  while (Date.now() < deadline) {
    const client = new RedisClient(url);
    try {
      await client.connect();
      const pong = await client.ping();
      client.close();
      if (pong === "PONG") {
        return;
      }
    } catch (error) {
      lastError = error;
      try {
        client.close();
      } catch {
        // ignore close failure during startup retry
      }
      await delay(100);
    }
  }
  throw new Error(
    `Redis fixture did not become ready in time: ${
      lastError instanceof Error ? lastError.message : String(lastError)
    }`,
  );
}

async function startRedisContainer(): Promise<RedisFixtureContainer> {
  const sharedRaw = process.env[SHARED_REDIS_INFO_ENV];
  if (sharedRaw) {
    const info = JSON.parse(sharedRaw) as {
      containerId: string;
      port: number;
      url: string;
    };
    await waitForRedisReady(info.url);
    fixture = {
      containerId: info.containerId,
      port: info.port,
      url: info.url,
      shared: true,
    };
    return fixture;
  }

  const name = `bloody-auth-compat-redis-${process.pid}-${randomBytes(4).toString("hex")}`;
  const containerId = await docker([
    "run",
    "-d",
    "--rm",
    "--name",
    name,
    "-p",
    "127.0.0.1:0:6379",
    REDIS_IMAGE,
    "redis-server",
    "--save",
    "",
    "--appendonly",
    "no",
  ]);
  try {
    const mapping = await docker(["port", containerId, "6379/tcp"]);
    const portMatch = mapping.match(/:(\d+)$/m);
    if (!portMatch) {
      throw new Error(`Could not determine Redis container port from: ${mapping}`);
    }
    const port = Number(portMatch[1]);
    const url = `redis://127.0.0.1:${port}/0`;
    await waitForRedisReady(url);
    fixture = { containerId, port, url };
    return fixture;
  } catch (error) {
    await docker(["rm", "-f", "-v", containerId]).catch(() => {});
    throw error;
  }
}

export async function ensureRedisFixture(): Promise<{
  url: string;
  port: number;
  containerId: string;
}> {
  if (fixture) {
    return {
      url: fixture.url,
      port: fixture.port,
      containerId: fixture.containerId,
    };
  }
  if (!fixtureStartup) {
    fixtureStartup = startRedisContainer().finally(() => {
      fixtureStartup = null;
    });
  }
  const started = await fixtureStartup;
  return {
    url: started.url,
    port: started.port,
    containerId: started.containerId,
  };
}

export async function closeRedisFixture(): Promise<void> {
  if (!fixture) return;
  const current = fixture;
  fixture = null;
  if (!current.shared) {
    await docker(["rm", "-f", "-v", current.containerId]).catch(() => {});
  }
}

export function uniqueRedisKeyPrefix(label: string): string {
  const safe = label.replace(/[^A-Za-z0-9_-]/g, "_").slice(0, 32);
  return `ba_${safe}_${randomBytes(4).toString("hex")}:`;
}

const INCREMENT_LUA = `
local value = redis.call("INCR", KEYS[1])
if value == 1 then
  redis.call("EXPIRE", KEYS[1], ARGV[1])
end
return value
`;

export type BunRedisSecondaryStorage = {
  get: (key: string) => Promise<string | null>;
  set: (key: string, value: string, ttl?: number) => Promise<void>;
  delete: (key: string) => Promise<void>;
  getAndDelete: (key: string) => Promise<string | null>;
  increment: (key: string, ttl: number) => Promise<number>;
  close: () => void;
};

/**
 * Better Auth `SecondaryStorage` adapter backed by Bun's native `RedisClient`,
 * matching `@better-auth/redis-storage` (`keyPrefix`, `SETEX`, `GETDEL`, and
 * fixed-window Lua `INCR`/`EXPIRE`) with zero extra npm dependencies.
 */
export function createBunRedisSecondaryStorage(
  url: string,
  keyPrefix = "better-auth:",
): BunRedisSecondaryStorage {
  const client = new RedisClient(url);
  const prefixKey = (key: string): string => `${keyPrefix}${key}`;
  return {
    async get(key: string): Promise<string | null> {
      return await client.get(prefixKey(key));
    },
    async set(key: string, value: string, ttl?: number): Promise<void> {
      const fullKey = prefixKey(key);
      if (ttl !== undefined && ttl > 0) {
        await client.send("SETEX", [fullKey, String(ttl), value]);
      } else {
        await client.set(fullKey, value);
      }
    },
    async delete(key: string): Promise<void> {
      await client.del(prefixKey(key));
    },
    async getAndDelete(key: string): Promise<string | null> {
      const result = await client.send("GETDEL", [prefixKey(key)]);
      return typeof result === "string" ? result : null;
    },
    async increment(key: string, ttl: number): Promise<number> {
      if (!Number.isInteger(ttl) || ttl <= 0) {
        throw new TypeError(
          "Redis storage increment ttl must be a positive integer",
        );
      }
      const result = await client.send("EVAL", [
        INCREMENT_LUA,
        "1",
        prefixKey(key),
        String(ttl),
      ]);
      return Number(result);
    },
    close(): void {
      try {
        client.close();
      } catch {
        // ignore close failure
      }
    },
  };
}

export async function withRedisClient<T>(
  url: string,
  run: (client: RedisClient) => Promise<T>,
): Promise<T> {
  const client = new RedisClient(url);
  await client.connect();
  try {
    return await run(client);
  } finally {
    try {
      client.close();
    } catch {
      // ignore close failure
    }
  }
}

export async function flushRedisPrefix(
  url: string,
  keyPrefix: string,
): Promise<void> {
  await withRedisClient(url, async (client) => {
    const keys = await client.keys(`${keyPrefix}*`);
    if (Array.isArray(keys) && keys.length > 0) {
      await client.send("DEL", keys);
    }
  });
}
