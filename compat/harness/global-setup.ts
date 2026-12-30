import { execFile, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { link, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import {
  readFileSync as readFileSyncNative,
  rmSync as rmSyncNative,
} from "node:fs";
import { promisify } from "node:util";
import { Pool } from "pg";
import {
  POSTGRES_IMAGE,
  POSTGRES_SERVER_ARGS,
  postgresTmpfsArgs,
  SHARED_PG_INFO_ENV,
} from "./postgres-image.js";

const execFileAsync = promisify(execFile);
const READY_TIMEOUT_MS = 30_000;
const SHARED_INFO_DIR = "/tmp/opencode";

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

// Starts one owned PostgreSQL container per Vitest invocation. This runs for
// every invocation (including pure files that do not query PostgreSQL) so
// workers can share templates and container lifecycle safely; the cost is one
// container startup per invocation, not per test file.
export async function setup(): Promise<() => Promise<void>> {
  await mkdir(SHARED_INFO_DIR, { recursive: true });
  const runId = randomBytes(12).toString("hex");
  const infoPath =
    process.env[SHARED_PG_INFO_ENV] && process.env[SHARED_PG_INFO_ENV]!.length > 0
      ? process.env[SHARED_PG_INFO_ENV]!
      : `${SHARED_INFO_DIR}/bloody-auth-shared-pg-${process.pid}-${runId}.json`;
  const password = randomBytes(24).toString("hex");
  const env = { ...process.env, POSTGRES_PASSWORD: password };
  let containerId: string | null = null;
  let adminPool: Pool | null = null;
  let infoCreated = false;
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
          "--label",
          "bloody-auth.compat.shared=1",
          "--label",
          `bloody-auth.compat.run=${runId}`,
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
    let serverVersion = "";
    for (;;) {
      try {
        const versionRes = await adminPool.query<{ server_version: string }>(
          "SHOW server_version",
        );
        serverVersion = versionRes.rows[0]?.server_version?.trim() ?? "";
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
    const sharedContainer = containerId;
    const sharedPool = adminPool;
    const sharedInfoPath = infoPath;
    const sharedRunId = runId;
    const removeOwnInfoFile = async (): Promise<void> => {
      try {
        const raw = await readFile(sharedInfoPath, "utf8");
        const parsed = JSON.parse(raw) as Record<string, unknown>;
        if (
          parsed.containerId === sharedContainer &&
          parsed.runId === sharedRunId
        ) {
          await rm(sharedInfoPath, { force: true });
        }
      } catch {
        // Missing or foreign file: never remove another run's metadata.
      }
    };
    process.once("exit", () => {
      spawnSync("docker", ["rm", "-f", "-v", sharedContainer], {
        stdio: "ignore",
      });
      try {
        const raw = readFileSyncNative(sharedInfoPath, "utf8");
        const parsed = JSON.parse(raw) as Record<string, unknown>;
        if (
          parsed.containerId === sharedContainer &&
          parsed.runId === sharedRunId
        ) {
          rmSyncNative(sharedInfoPath, { force: true });
        }
      } catch {
        // Missing or foreign file.
      }
    });
    const info = JSON.stringify({
      version: 1,
      runId,
      containerId,
      port,
      password,
      serverVersion,
    });
    const temporary = `${infoPath}.tmp-${process.pid}-${randomBytes(6).toString("hex")}`;
    await writeFile(temporary, info, { encoding: "utf8", mode: 0o600 });
    try {
      // `link` creates the final path atomically and fails if another run
      // already owns the same path (for example with an explicit override).
      await link(temporary, infoPath);
      infoCreated = true;
    } finally {
      await rm(temporary, { force: true }).catch(() => {});
    }
    process.env[SHARED_PG_INFO_ENV] = infoPath;
    return async () => {
      await sharedPool.end().catch(() => {});
      await removeOwnInfoFile();
      await docker(["rm", "-f", "-v", sharedContainer]).catch(() => {});
    };
  } catch (error) {
    if (adminPool) await adminPool.end().catch(() => {});
    if (containerId && /^[0-9a-f]{12,64}$/i.test(containerId)) {
      await docker(["rm", "-f", "-v", containerId]).catch(() => {});
    }
    if (infoCreated) {
      await rm(infoPath, { force: true }).catch(() => {});
    }
    throw error;
  }
}
