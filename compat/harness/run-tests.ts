import { spawn, type ChildProcess } from "node:child_process";
import {
  cp,
  mkdir,
  mkdtemp,
  readdir,
  readFile,
  rm,
  writeFile,
} from "node:fs/promises";
import { availableParallelism, tmpdir } from "node:os";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { setup } from "./global-setup.js";
import { loadSdkBundle } from "./pair.js";
import { ensureBloodHosts } from "./probes.js";
import { emitPublicReportsFromRun } from "./report-emitter.js";

const COMPAT_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const CASES_DIR = resolve(COMPAT_ROOT, "cases");

// Measured per-file durations (seconds) used for LPT bin-packing across
// persistent workers and CI shards so every bucket finishes together.
const FILE_WEIGHT_SECONDS: Readonly<Record<string, number>> = {
  "cases/session_cache.test.ts": 75,
  "cases/sso.test.ts": 70,
  "cases/credentials.test.ts": 58,
  "cases/codes.test.ts": 57,
  "cases/sessions.test.ts": 53,
  "cases/mcp.test.ts": 50,
  "cases/bindings.test.ts": 50,
  "cases/redirects.test.ts": 47,
  "cases/accounts.test.ts": 43,
  "cases/two_factor.test.ts": 42,
  "cases/recovery.test.ts": 41,
  "cases/admin.test.ts": 38,
  "cases/oauth_token.test.ts": 38,
  "cases/email_links.test.ts": 37,
  "cases/user_lifecycle.test.ts": 36,
  "cases/github.test.ts": 35,
  "cases/oauth_resource.test.ts": 33,
  "cases/linked_accounts.test.ts": 32,
  "cases/jwt.test.ts": 31,
  "cases/checks.test.ts": 31,
  "cases/one_time_token.test.ts": 31,
  "cases/mobile.test.ts": 30,
  "cases/passkey.test.ts": 28,
  "cases/generic_oauth.test.ts": 27,
  "cases/oauth_provider.test.ts": 25,
  "cases/mappings.test.ts": 23,
  "cases/api_key.test.ts": 22,
  "cases/magic_link.test.ts": 22,
  "cases/stripe.test.ts": 22,
  "cases/social.test.ts": 21,
  "cases/saml.test.ts": 18,
  "cases/scim.test.ts": 18,
  "cases/rollback.test.ts": 18,
  "cases/device_authorization.test.ts": 17,
  "cases/organization.test.ts": 17,
  "cases/siwe.test.ts": 17,
  "cases/signup.test.ts": 15,
  "cases/signin.test.ts": 15,
  "cases/public_metadata.test.ts": 14,
  "cases/teams.test.ts": 14,
  "cases/policy.test.ts": 10,
  "cases/switch.test.ts": 9,
  "cases/tools.test.ts": 9,
  "cases/control.test.ts": 9,
  "cases/inventory.test.ts": 7,
  "cases/declarations.test.ts": 6,
  "cases/claims.test.ts": 5,
  "cases/refresh.test.ts": 5,
  "cases/migrations.test.ts": 5,
  "cases/native.test.ts": 5,
  "cases/report_emitter.test.ts": 4,
  "cases/vectors.test.ts": 4,
  "cases/delivery.test.ts": 4,
  "cases/trace.test.ts": 3,
  "cases/password.test.ts": 3,
  "cases/probes.test.ts": 3,
  "cases/fast_seed.test.ts": 2,
  "cases/sqlite.test.ts": 3,
  "cases/core_options.test.ts": 10,
  "cases/envelopes.test.ts": 2,
  "cases/jose_core.test.ts": 2,
  "cases/hosts.test.ts": 2,
  "cases/isolation.test.ts": 1,
  "cases/writes.test.ts": 1,
  "cases/cookies.test.ts": 1,
  "cases/reference.test.ts": 1,
  "cases/qualification.test.ts": 1,
  "cases/schema.test.ts": 1,
  "cases/coverage.test.ts": 1,
  "cases/transport.test.ts": 1,
  "cases/profile.test.ts": 1,
};

function defaultWorkers(): number {
  const raw = process.env.BLOODY_MAX_WORKERS;
  if (raw !== undefined && /^\d+$/.test(raw) && Number(raw) >= 1) {
    return Number(raw);
  }
  const cpus = availableParallelism();
  // 6 persistent workers on 8-core hosts (3 on 4-vCPU CI runners) balances
  // I/O overlap with scrypt/PostgreSQL CPU headroom across all 69 files.
  return Math.min(6, Math.max(2, Math.floor((cpus * 3) / 4)));
}

function defaultPairConcurrency(): string {
  const raw = process.env.BLOODY_PAIR_CONCURRENCY;
  if (raw !== undefined && /^\d+$/.test(raw) && Number(raw) >= 1) {
    return raw;
  }
  // Keep per-file pairing concurrency at 2 so persistent workers saturate CPU
  // cores without overwhelming Bun child-process stdio pipes or loopback sockets.
  return "2";
}

function hasFlag(args: readonly string[], prefix: string): boolean {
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

function needsHostPrebuild(files: readonly string[]): boolean {
  if (files.length === 0) return true;
  return files.some((arg) => !NO_HOST_PREBUILD_CASES.has(arg));
}

function shouldPrebundleSdk(files: readonly string[]): boolean {
  if (files.length === 0) return true;
  return files.some((arg) => !PURE_NON_BROWSER_CASES.has(arg));
}

const VALUE_FLAGS = new Set([
  "-t",
  "--test-name-pattern",
  "--timeout",
  "--reporter",
  "--reporter-outfile",
  "--preload",
  "--rerun-each",
  "--max-concurrency",
  "--bail",
  "--seed",
]);

type ParsedRunnerArgs = {
  emitReportsDir: string | null;
  emitRawDir: string | null;
  shard: { index: number; total: number } | null;
  parallelOverride: number | null;
  forceIsolate: boolean;
  explicitFiles: string[];
  forwardedFlags: string[];
};

function parseShardSpec(raw: string): { index: number; total: number } {
  const match = /^(\d+)\/(\d+)$/.exec(raw.trim());
  if (!match) {
    throw new Error(`Invalid --shard value "${raw}": expected <index>/<total>`);
  }
  const index = Number(match[1]);
  const total = Number(match[2]);
  if (!Number.isInteger(index) || !Number.isInteger(total) || total < 1 || index < 1 || index > total) {
    throw new Error(`Invalid --shard range "${raw}": expected 1 <= index <= total`);
  }
  return { index, total };
}

function normalizeCaseArg(arg: string): string {
  const abs = resolve(COMPAT_ROOT, arg);
  const rel = relative(COMPAT_ROOT, abs).replaceAll("\\", "/");
  return rel;
}

function extractRunnerFlags(rawArgs: readonly string[]): ParsedRunnerArgs {
  const forwardedFlags: string[] = [];
  const explicitFiles: string[] = [];
  let emitDir = process.env.BLOODY_EMIT_PUBLIC_REPORTS?.trim() || null;
  let emitRawDir = process.env.BLOODY_EMIT_RAW_DIR?.trim() || null;
  let shard: { index: number; total: number } | null = null;
  let parallelOverride: number | null = null;
  let forceIsolate = false;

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
      if (!value) throw new Error("Missing value for --emit-reports");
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
      if (!value) throw new Error("Missing value for --emit-raw-dir");
      emitRawDir = value;
      continue;
    }
    if (arg === "--shard") {
      const next = rawArgs[i + 1];
      if (!next || next.startsWith("-")) {
        throw new Error("Missing value for --shard");
      }
      shard = parseShardSpec(next);
      i += 1;
      continue;
    }
    if (arg.startsWith("--shard=")) {
      shard = parseShardSpec(arg.slice("--shard=".length));
      continue;
    }
    if (arg === "--parallel") {
      const next = rawArgs[i + 1];
      if (next && /^\d+$/.test(next)) {
        parallelOverride = Math.max(1, Number(next));
        i += 1;
      }
      continue;
    }
    if (arg.startsWith("--parallel=")) {
      const raw = arg.slice("--parallel=".length).trim();
      if (/^\d+$/.test(raw)) {
        parallelOverride = Math.max(1, Number(raw));
      }
      continue;
    }
    if (arg === "--isolate") {
      forceIsolate = true;
      forwardedFlags.push(arg);
      continue;
    }
    if (arg.startsWith("-")) {
      forwardedFlags.push(arg);
      if (VALUE_FLAGS.has(arg) && i + 1 < rawArgs.length) {
        forwardedFlags.push(rawArgs[i + 1]!);
        i += 1;
      }
      continue;
    }
    explicitFiles.push(normalizeCaseArg(arg));
  }
  return {
    emitReportsDir: emitDir ? resolve(COMPAT_ROOT, emitDir) : null,
    emitRawDir: emitRawDir ? resolve(COMPAT_ROOT, emitRawDir) : null,
    shard,
    parallelOverride,
    forceIsolate,
    explicitFiles,
    forwardedFlags,
  };
}

async function discoverAllCaseFiles(): Promise<string[]> {
  const entries = await readdir(CASES_DIR);
  return entries
    .filter((name) => name.endsWith(".test.ts"))
    .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))
    .map((name) => `cases/${name}`);
}

function lptPartition(files: readonly string[], buckets: number): string[][] {
  const count = Math.max(1, Math.min(buckets, files.length));
  const sorted = [...files].sort((a, b) => {
    const wa = FILE_WEIGHT_SECONDS[a] ?? 15;
    const wb = FILE_WEIGHT_SECONDS[b] ?? 15;
    if (wb !== wa) return wb - wa;
    return a < b ? -1 : a > b ? 1 : 0;
  });
  const bins: Array<{ files: string[]; weight: number }> = Array.from(
    { length: count },
    () => ({ files: [], weight: 0 }),
  );
  for (const file of sorted) {
    let best = bins[0]!;
    for (let i = 1; i < bins.length; i += 1) {
      if (bins[i]!.weight < best.weight) {
        best = bins[i]!;
      }
    }
    best.files.push(file);
    best.weight += FILE_WEIGHT_SECONDS[file] ?? 15;
  }
  return bins.map((bin) => bin.files).filter((list) => list.length > 0);
}

function parseAttrNumber(tag: string, name: string): number {
  const match = new RegExp(`\\b${name}="([^"]+)"`).exec(tag);
  if (!match) return 0;
  const parsed = Number(match[1]);
  return Number.isFinite(parsed) ? parsed : 0;
}

async function mergeJunitFiles(
  inputPaths: readonly string[],
  outputPath: string,
): Promise<void> {
  let totalTests = 0;
  let totalAssertions = 0;
  let totalFailures = 0;
  let totalSkipped = 0;
  let maxTime = 0;
  const bodies: string[] = [];

  for (const path of inputPaths) {
    let xml: string;
    try {
      xml = await readFile(path, "utf8");
    } catch {
      continue;
    }
    const openMatch = /<testsuites\b([^>]*)>/.exec(xml);
    const closeIdx = xml.lastIndexOf("</testsuites>");
    if (!openMatch || closeIdx < 0) continue;
    const attrs = openMatch[1] ?? "";
    totalTests += parseAttrNumber(attrs, "tests");
    totalAssertions += parseAttrNumber(attrs, "assertions");
    totalFailures += parseAttrNumber(attrs, "failures");
    totalSkipped += parseAttrNumber(attrs, "skipped");
    maxTime = Math.max(maxTime, parseAttrNumber(attrs, "time"));
    const inner = xml.slice(openMatch.index + openMatch[0].length, closeIdx).trim();
    if (inner.length > 0) bodies.push(inner);
  }

  const merged = [
    '<?xml version="1.0" encoding="UTF-8"?>',
    `<testsuites name="bun test" tests="${totalTests}" assertions="${totalAssertions}" failures="${totalFailures}" skipped="${totalSkipped}" time="${maxTime.toFixed(6)}">`,
    ...bodies.map((b) => `  ${b}`),
    "</testsuites>",
    "",
  ].join("\n");
  await writeFile(outputPath, merged, "utf8");
}

function pipeLineBuffered(
  stream: NodeJS.ReadableStream | null,
  target: NodeJS.WriteStream,
): void {
  if (!stream) return;
  let buffer = "";
  stream.setEncoding("utf8");
  stream.on("data", (chunk: string) => {
    buffer += chunk;
    const lines = buffer.split("\n");
    buffer = lines.pop() ?? "";
    for (const line of lines) {
      target.write(`${line}\n`);
    }
  });
  stream.on("end", () => {
    if (buffer.length > 0) {
      target.write(`${buffer}\n`);
      buffer = "";
    }
  });
}

async function main(): Promise<void> {
  const parsed = extractRunnerFlags(process.argv.slice(2));
  const {
    emitReportsDir,
    emitRawDir,
    shard,
    parallelOverride,
    forceIsolate,
    explicitFiles,
    forwardedFlags,
  } = parsed;

  const allFiles =
    explicitFiles.length > 0 ? explicitFiles : await discoverAllCaseFiles();

  let targetFiles = allFiles;
  if (shard) {
    const sharded = lptPartition(allFiles, shard.total);
    targetFiles = sharded[shard.index - 1] ?? [];
  }

  // Pre-build Blood host binaries once before spawning persistent test workers
  // so workers never race on the build lock or redundantly hash binaries.
  const pairMode = process.env.BLOODY_PAIR_MODE ?? process.env.BLOOD_PAIR_MODE;
  let prebuiltHostsJson: string | null = null;
  if (
    pairMode !== "control" &&
    process.env.BLOODY_SKIP_PREBUILD !== "1" &&
    needsHostPrebuild(targetFiles)
  ) {
    const hosts = await ensureBloodHosts();
    prebuiltHostsJson = JSON.stringify(hosts);
  }

  let sharedAssetsDir: string | null = null;
  let sdkBundlePath: string | null = null;

  const [teardown] = await Promise.all([
    setup(),
    (async () => {
      if (shouldPrebundleSdk(targetFiles)) {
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

  const activeChildren = new Set<ChildProcess>();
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
    for (const child of activeChildren) {
      try {
        child.kill(signal);
      } catch {
        // Child already exited.
      }
    }
  };
  process.on("SIGINT", () => forwardSignal("SIGINT"));
  process.on("SIGTERM", () => forwardSignal("SIGTERM"));

  try {
    const collectExecution = Boolean(emitReportsDir || emitRawDir);
    let junitPath: string | null = null;
    let ledgerDir: string | null = null;
    if (collectExecution) {
      reportTempDir = await mkdtemp(join(tmpdir(), "bloody-auth-reports-"));
      junitPath = join(reportTempDir, "junit.xml");
      ledgerDir = join(reportTempDir, "ledger");
      await mkdir(ledgerDir, { recursive: true });
    }

    if (targetFiles.length === 0) {
      if (junitPath) {
        await mergeJunitFiles([], junitPath);
      }
      await cleanup();
      process.exitCode = 0;
      return;
    }

    const requestedWorkers = parallelOverride ?? defaultWorkers();
    const workerCount = forceIsolate
      ? 1
      : Math.max(1, Math.min(requestedWorkers, targetFiles.length));
    const workerBuckets =
      workerCount === 1
        ? [targetFiles]
        : lptPartition(targetFiles, workerCount);

    const baseEnv: NodeJS.ProcessEnv = {
      ...process.env,
      BLOOD_JOBS: process.env.BLOOD_JOBS ?? "1",
      BLOODY_PAIR_CONCURRENCY: defaultPairConcurrency(),
      BLOODY_REFERENCE_POOL_SIZE:
        process.env.BLOODY_REFERENCE_POOL_SIZE ?? "4",
      ...(prebuiltHostsJson
        ? { BLOODY_PREBUILT_HOSTS_JSON: prebuiltHostsJson }
        : {}),
      ...(sdkBundlePath ? { BLOODY_SDK_BUNDLE_PATH: sdkBundlePath } : {}),
      ...(ledgerDir ? { BLOODY_PAIR_LEDGER_DIR: ledgerDir } : {}),
    };

    const userSetReporter = hasFlag(forwardedFlags, "--reporter");
    const userSetTimeout = hasFlag(forwardedFlags, "--timeout");
    const workerJunitPaths: string[] = [];

    const startedAt = Date.now();
    if (workerBuckets.length > 1) {
      console.log(
        `Running ${targetFiles.length} compat file(s) across ${workerBuckets.length} persistent Bun workers (no --isolate)`,
      );
    }

    const exitCodes = await Promise.all(
      workerBuckets.map((files, index) => {
        const bunArgs = ["--smol", "test", "--no-orphans"];
        if (!userSetTimeout) {
          bunArgs.push("--timeout=120000");
        }
        if (forceIsolate && requestedWorkers > 1) {
          bunArgs.push(`--parallel=${requestedWorkers}`);
        }
        if (collectExecution && reportTempDir && !userSetReporter) {
          const workerJunit = join(reportTempDir, `junit-worker-${index}.xml`);
          workerJunitPaths.push(workerJunit);
          bunArgs.push("--reporter=junit", `--reporter-outfile=${workerJunit}`);
        }
        bunArgs.push(...forwardedFlags, ...files);

        const persistentWorker = !forceIsolate && files.length > 1;
        const workerEnv: NodeJS.ProcessEnv = {
          ...baseEnv,
          ...(persistentWorker ? { BLOODY_PERSISTENT_WORKER: "1" } : {}),
        };

        return new Promise<number>((resolveExit, rejectExit) => {
          const child = spawn(process.execPath, bunArgs, {
            cwd: COMPAT_ROOT,
            stdio:
              workerBuckets.length === 1
                ? "inherit"
                : ["ignore", "pipe", "pipe"],
            env: workerEnv,
          });
          activeChildren.add(child);
          if (workerBuckets.length > 1) {
            pipeLineBuffered(child.stdout, process.stdout);
            pipeLineBuffered(child.stderr, process.stderr);
          }
          child.once("error", (err) => {
            activeChildren.delete(child);
            rejectExit(err);
          });
          child.once("exit", (code, signal) => {
            activeChildren.delete(child);
            if (signal) {
              resolveExit(128);
              return;
            }
            resolveExit(code ?? 1);
          });
        });
      }),
    );

    const exitCode = exitCodes.find((code) => code !== 0) ?? 0;
    if (workerBuckets.length > 1) {
      const elapsedSec = ((Date.now() - startedAt) / 1000).toFixed(2);
      console.log(
        `Finished ${targetFiles.length} compat file(s) across ${workerBuckets.length} persistent Bun workers in ${elapsedSec}s (exit ${exitCode})`,
      );
    }

    if (collectExecution && junitPath && !userSetReporter) {
      await mergeJunitFiles(workerJunitPaths, junitPath);
    }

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
