import { spawn } from "node:child_process";
import { cp, mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { availableParallelism, tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { setup } from "./global-setup.js";
import { loadSdkBundle } from "./pair.js";
import { ensureBloodHosts } from "./probes.js";
import { emitPublicReportsFromRun } from "./report-emitter.js";

const COMPAT_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

function defaultWorkers(): string {
  const raw = process.env.BLOODY_MAX_WORKERS;
  if (raw !== undefined && /^\d+$/.test(raw) && Number(raw) >= 1) {
    return raw;
  }
  const cpus = availableParallelism();
  return String(Math.min(6, Math.max(2, cpus)));
}

function defaultPairConcurrency(fileArgs: readonly string[]): string {
  const raw = process.env.BLOODY_PAIR_CONCURRENCY;
  if (raw !== undefined && /^\d+$/.test(raw) && Number(raw) >= 1) {
    return raw;
  }
  // Run all 7 pairings in one wave for focused single-file runs; use 3 per
  // worker across multi-file parallel runs (max 18 concurrent pairings) to
  // saturate CPU cores without starving IPC readiness/direct timeouts.
  return fileArgs.length === 1 ? "7" : "3";
}

function hasFlag(args: string[], prefix: string): boolean {
  return args.some((arg) => arg === prefix || arg.startsWith(`${prefix}=`));
}

const NO_HOST_PREBUILD_CASES = new Set([
  "cases/control.test.ts",
  "cases/transport.test.ts",
  "cases/trace.test.ts",
  "cases/inventory.test.ts",
  "cases/coverage.test.ts",
  "cases/qualification.test.ts",
  "cases/report_emitter.test.ts",
  "cases/profile.test.ts",
  "cases/isolation.test.ts",
  "cases/probes.test.ts",
  "cases/native.test.ts",
  "cases/vectors.test.ts",
]);

const PURE_NON_BROWSER_CASES = new Set([
  "cases/inventory.test.ts",
  "cases/coverage.test.ts",
  "cases/qualification.test.ts",
  "cases/report_emitter.test.ts",
  "cases/profile.test.ts",
  "cases/isolation.test.ts",
  "cases/probes.test.ts",
  "cases/native.test.ts",
  "cases/vectors.test.ts",
  "cases/reference.test.ts",
  "cases/declarations.test.ts",
  "cases/tools.test.ts",
  "cases/schema.test.ts",
  "cases/migrations.test.ts",
]);

function needsHostPrebuild(fileArgs: readonly string[]): boolean {
  if (fileArgs.length === 0) return true;
  return fileArgs.some((arg) => !NO_HOST_PREBUILD_CASES.has(arg));
}

function shouldPrebundleSdk(fileArgs: readonly string[]): boolean {
  if (fileArgs.length === 0) return true;
  return fileArgs.some((arg) => !PURE_NON_BROWSER_CASES.has(arg));
}

function extractRunnerFlags(rawArgs: readonly string[]): {
  emitReportsDir: string | null;
  emitRawDir: string | null;
  forwardedArgs: string[];
} {
  const forwardedArgs: string[] = [];
  let emitDir = process.env.BLOODY_EMIT_PUBLIC_REPORTS?.trim() || null;
  let emitRawDir = process.env.BLOODY_EMIT_RAW_DIR?.trim() || null;
  for (let i = 0; i < rawArgs.length; i += 1) {
    const arg = rawArgs[i]!;
    if (arg === "--emit-reports") {
      const next = rawArgs[i + 1];
      if (!next || next.startsWith("-")) {
        throw new Error("Missing value for --emit-reports");
      }
      emitDir = next.trim();
      i += 1;
      continue;
    }
    if (arg.startsWith("--emit-reports=")) {
      const value = arg.slice("--emit-reports=".length).trim();
      if (!value) {
        throw new Error("Missing value for --emit-reports");
      }
      emitDir = value;
      continue;
    }
    if (arg === "--emit-raw-dir") {
      const next = rawArgs[i + 1];
      if (!next || next.startsWith("-")) {
        throw new Error("Missing value for --emit-raw-dir");
      }
      emitRawDir = next.trim();
      i += 1;
      continue;
    }
    if (arg.startsWith("--emit-raw-dir=")) {
      const value = arg.slice("--emit-raw-dir=".length).trim();
      if (!value) {
        throw new Error("Missing value for --emit-raw-dir");
      }
      emitRawDir = value;
      continue;
    }
    forwardedArgs.push(arg);
  }
  return {
    emitReportsDir: emitDir ? resolve(COMPAT_ROOT, emitDir) : null,
    emitRawDir: emitRawDir ? resolve(COMPAT_ROOT, emitRawDir) : null,
    forwardedArgs,
  };
}

async function main(): Promise<void> {
  const {
    emitReportsDir,
    emitRawDir,
    forwardedArgs: userArgs,
  } = extractRunnerFlags(process.argv.slice(2));
  const fileArgs = userArgs.filter((arg) => !arg.startsWith("-"));

  // Pre-build Blood host binaries once before spawning parallel test workers
  // so workers never race on the build lock or redundantly hash binaries.
  const pairMode = process.env.BLOODY_PAIR_MODE ?? process.env.BLOOD_PAIR_MODE;
  let prebuiltHostsJson: string | null = null;
  if (
    pairMode !== "control" &&
    process.env.BLOODY_SKIP_PREBUILD !== "1" &&
    needsHostPrebuild(fileArgs)
  ) {
    const hosts = await ensureBloodHosts();
    prebuiltHostsJson = JSON.stringify(hosts);
  }

  let sharedAssetsDir: string | null = null;
  let sdkBundlePath: string | null = null;

  const [teardown] = await Promise.all([
    setup(),
    (async () => {
      if (shouldPrebundleSdk(fileArgs)) {
        try {
          const bundle = await loadSdkBundle();
          sharedAssetsDir = await mkdtemp(join(tmpdir(), "bloody-auth-assets-"));
          sdkBundlePath = join(sharedAssetsDir, "sdk-bundle.js");
          await writeFile(sdkBundlePath, bundle, "utf8");
        } catch {
          // Workers fall back to on-demand bundling if pre-bundling fails.
          sdkBundlePath = null;
        }
      }
    })(),
  ]);

  let child: ReturnType<typeof spawn> | null = null;
  let cleaned = false;
  let reportTempDir: string | null = null;

  const cleanup = async (): Promise<void> => {
    if (cleaned) return;
    cleaned = true;
    await Promise.all([
      reportTempDir
        ? rm(reportTempDir, { recursive: true, force: true }).catch(() => {})
        : Promise.resolve(),
      sharedAssetsDir
        ? rm(sharedAssetsDir, { recursive: true, force: true }).catch(() => {})
        : Promise.resolve(),
      teardown().catch(() => {}),
    ]);
    reportTempDir = null;
    sharedAssetsDir = null;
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

    const collectExecution = Boolean(emitReportsDir || emitRawDir);
    let junitPath: string | null = null;
    let ledgerDir: string | null = null;
    if (collectExecution) {
      reportTempDir = await mkdtemp(join(tmpdir(), "bloody-auth-reports-"));
      junitPath = join(reportTempDir, "junit.xml");
      ledgerDir = join(reportTempDir, "ledger");
      await mkdir(ledgerDir, { recursive: true });
      if (!hasFlag(userArgs, "--reporter")) {
        bunArgs.push("--reporter=junit", `--reporter-outfile=${junitPath}`);
      }
    }

    bunArgs.push(...userArgs);

    const exitCode = await new Promise<number>((resolveExit, rejectExit) => {
      child = spawn(process.execPath, bunArgs, {
        cwd: COMPAT_ROOT,
        stdio: "inherit",
        env: {
          ...process.env,
          BLOOD_JOBS: process.env.BLOOD_JOBS ?? "1",
          BLOODY_PAIR_CONCURRENCY: defaultPairConcurrency(fileArgs),
          BLOODY_REFERENCE_POOL_SIZE:
            process.env.BLOODY_REFERENCE_POOL_SIZE ?? "8",
          ...(prebuiltHostsJson
            ? { BLOODY_PREBUILT_HOSTS_JSON: prebuiltHostsJson }
            : {}),
          ...(sdkBundlePath ? { BLOODY_SDK_BUNDLE_PATH: sdkBundlePath } : {}),
          ...(ledgerDir ? { BLOODY_PAIR_LEDGER_DIR: ledgerDir } : {}),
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

    if (emitRawDir && junitPath && ledgerDir) {
      await mkdir(emitRawDir, { recursive: true });
      await cp(junitPath, join(emitRawDir, "junit.xml"), { force: true }).catch(
        () => {},
      );
      await cp(ledgerDir, join(emitRawDir, "ledger"), {
        recursive: true,
        force: true,
      }).catch(() => {});
    }

    if (emitReportsDir && junitPath && ledgerDir) {
      const summary = await emitPublicReportsFromRun({
        junitPath,
        ledgerDir,
        outputDir: emitReportsDir,
      });
      console.log(
        `Emitted ${summary.filesWritten} redacted public report(s) (${summary.emittedCases} case observation(s), hosts=[${summary.observedHosts.join(",")}]) to ${summary.outputDir}`,
      );
    }

    await cleanup();
    process.exitCode = exitCode;
  } catch (error) {
    await cleanup();
    throw error;
  }
}

await main();
