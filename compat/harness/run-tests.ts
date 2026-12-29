import { spawn } from "node:child_process";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { setup } from "./global-setup.js";

const COMPAT_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

function defaultWorkers(): string {
  const raw = process.env.BLOODY_MAX_WORKERS;
  if (raw !== undefined && /^\d+$/.test(raw) && Number(raw) >= 1) {
    return raw;
  }
  return "2";
}

function hasFlag(args: string[], prefix: string): boolean {
  return args.some((arg) => arg === prefix || arg.startsWith(`${prefix}=`));
}

async function main(): Promise<void> {
  const userArgs = process.argv.slice(2);
  const teardown = await setup();
  let child: ReturnType<typeof spawn> | null = null;
  let cleaned = false;

  const cleanup = async (): Promise<void> => {
    if (cleaned) return;
    cleaned = true;
    await teardown().catch(() => {});
  };

  const forwardSignal = (signal: NodeJS.Signals): void => {
    try {
      child?.kill(signal);
    } catch {
      // Child already exited.
    }
  };
  process.on("SIGINT", () => forwardSignal("SIGINT"));
  process.on("SIGTERM", () => forwardSignal("SIGTERM"));

  try {
    const bunArgs = ["--smol", "test", "--no-orphans"];
    if (!hasFlag(userArgs, "--timeout")) {
      bunArgs.push("--timeout=120000");
    }
    if (!hasFlag(userArgs, "--parallel")) {
      const workers = defaultWorkers();
      if (workers !== "1") {
        bunArgs.push(`--parallel=${workers}`);
      }
    }
    bunArgs.push(...userArgs);

    const exitCode = await new Promise<number>((resolveExit, rejectExit) => {
      child = spawn(process.execPath, bunArgs, {
        cwd: COMPAT_ROOT,
        stdio: "inherit",
        env: {
          ...process.env,
          BLOOD_JOBS: process.env.BLOOD_JOBS ?? "2",
          BLOODY_PAIR_CONCURRENCY:
            process.env.BLOODY_PAIR_CONCURRENCY ?? "2",
          BLOODY_REFERENCE_POOL_SIZE:
            process.env.BLOODY_REFERENCE_POOL_SIZE ?? "2",
        },
      });
      child.once("error", rejectExit);
      child.once("exit", (code, signal) => {
        if (signal) {
          resolveExit(128);
          return;
        }
        resolveExit(code ?? 1);
      });
    });
    await cleanup();
    process.exitCode = exitCode;
  } catch (error) {
    await cleanup();
    throw error;
  }
}

await main();
