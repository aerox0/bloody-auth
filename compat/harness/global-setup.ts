import { execFile, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdir, rm, writeFile } from "node:fs/promises";
import { promisify } from "node:util";
import { Pool } from "pg";
import {
  POSTGRES_IMAGE,
  POSTGRES_SERVER_ARGS,
  SHARED_PG_INFO_PATH,
} from "./postgres-image.js";

const execFileAsync = promisify(execFile);
const READY_TIMEOUT_MS = 30_000;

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

function delay(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export async function setup(): Promise<() => Promise<void>> {
  await mkdir("/tmp/opencode", { recursive: true });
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
      throw new Error("Docker did not return a shared container identifier");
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
      throw new Error("Shared PostgreSQL container is not bound to loopback");
    }
    const port = Number(binding.HostPort);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error("Shared PostgreSQL container reported an invalid port");
    }
    const url = `postgresql://postgres:${encodeURIComponent(password)}@127.0.0.1:${port}/postgres`;
    adminPool = new Pool({ connectionString: url, max: 1 });
    adminPool.on("error", () => {});
    const deadline = Date.now() + READY_TIMEOUT_MS;
    let lastError: unknown;
    for (;;) {
      try {
        await adminPool.query("SELECT 1");
        break;
      } catch (error) {
        lastError = error;
        if (Date.now() >= deadline) {
          throw new Error("Timed out waiting for shared PostgreSQL", {
            cause: lastError,
          });
        }
        await delay(50);
      }
    }
    process.once("exit", () => {
      spawnSync("docker", ["rm", "-f", "-v", containerId!], {
        stdio: "ignore",
      });
    });
    await writeFile(
      SHARED_PG_INFO_PATH,
      JSON.stringify({ containerId, port, password }),
      { encoding: "utf8", mode: 0o600 },
    );
    process.env.BLOODY_COMPAT_SHARED_PG_INFO = SHARED_PG_INFO_PATH;
    const sharedContainer = containerId;
    const sharedPool = adminPool;
    return async () => {
      await sharedPool.end().catch(() => {});
      await docker(["rm", "-f", "-v", sharedContainer]).catch(() => {});
      await rm(SHARED_PG_INFO_PATH, { force: true }).catch(() => {});
    };
  } catch (error) {
    if (adminPool) await adminPool.end().catch(() => {});
    if (containerId && /^[0-9a-f]{12,64}$/i.test(containerId)) {
      await docker(["rm", "-f", "-v", containerId]).catch(() => {});
    }
    await rm(SHARED_PG_INFO_PATH, { force: true }).catch(() => {});
    throw error;
  }
}
