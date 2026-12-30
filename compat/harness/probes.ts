import { spawn, spawnSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { existsSync } from "node:fs";
import {
  mkdir,
  open,
  readFile,
  readdir,
  rename,
  rm,
  stat,
  unlink,
  writeFile,
} from "node:fs/promises";
import { dirname, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

const COMPAT_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const REPO_ROOT = resolve(COMPAT_ROOT, "..");
const BUILD_TIMEOUT_MS = 600_000;
const LOCK_TIMEOUT_MS = 600_000;
const STALE_LOCK_MS = 600_000;

export type ProbeName = "transport" | "formats" | "schema";
export type BloodHostName = "bloody-auth" | "probe";
export type SchemaToolName = "schema-tool";
export type TypesToolName = "types-tool";
export type AdminToolName = "admin-tool";
type BuildTargetName =
  | ProbeName
  | BloodHostName
  | SchemaToolName
  | TypesToolName
  | AdminToolName;

type ProbeDefinition = {
  entry: string;
  output: string;
};

const PROBES: Record<ProbeName, ProbeDefinition> = {
  transport: {
    entry: "bloody_auth_probe.transport.main",
    output: ".blood/transport",
  },
  formats: {
    entry: "bloody_auth_probe.formats.main",
    output: ".blood/formats",
  },
  schema: {
    entry: "bloody_auth_probe.schema.main",
    output: ".blood/schema-probe",
  },
};

const SCHEMA_TOOLS: Record<SchemaToolName, ProbeDefinition> = {
  "schema-tool": {
    entry: "bloody_auth_schema.main",
    output: ".blood/schema",
  },
};

const TYPES_TOOLS: Record<TypesToolName, ProbeDefinition> = {
  "types-tool": {
    entry: "bloody_auth_types.main",
    output: ".blood/types",
  },
};

const ADMIN_TOOLS: Record<AdminToolName, ProbeDefinition> = {
  "admin-tool": {
    entry: "bloody_auth_admin.main",
    output: ".blood/admin",
  },
};

const BLOOD_HOSTS: Record<BloodHostName, ProbeDefinition> = {
  "bloody-auth": {
    entry: "bloody_auth_server.main",
    output: ".blood/bloody-auth",
  },
  probe: {
    entry: "bloody_auth_probe.main",
    output: ".blood/probe",
  },
};

export type EnsureProbeOptions = {
  outputPath?: string;
  stampPath?: string;
};

type ProbeStamp = {
  version: 1;
  probe: string;
  entry: string;
  output: string;
  fingerprint: string;
  toolchain: string;
  outputSha256: string;
};

function delay(ms: number): Promise<void> {
  return new Promise((resolveDelay) => {
    setTimeout(resolveDelay, ms);
  });
}

function isProbeName(value: string): value is ProbeName {
  return value === "transport" || value === "formats" || value === "schema";
}

function isBloodHostName(value: string): value is BloodHostName {
  return value === "bloody-auth" || value === "probe";
}

function isSchemaToolName(value: string): value is SchemaToolName {
  return value === "schema-tool";
}

function isTypesToolName(value: string): value is TypesToolName {
  return value === "types-tool";
}

function isAdminToolName(value: string): value is AdminToolName {
  return value === "admin-tool";
}

function isBuildTargetName(value: string): value is BuildTargetName {
  return (
    isProbeName(value) ||
    isBloodHostName(value) ||
    isSchemaToolName(value) ||
    isTypesToolName(value) ||
    isAdminToolName(value)
  );
}

async function collectSourceFiles(root: string, path: string): Promise<string[]> {
  const absolute = join(root, path);
  const entries = await readdir(absolute, { withFileTypes: true });
  const files: string[] = [];
  for (const entry of entries) {
    if (entry.name.startsWith(".")) continue;
    const child = join(path, entry.name);
    if (entry.isDirectory()) {
      files.push(...(await collectSourceFiles(root, child)));
    } else if (entry.isFile()) {
      files.push(child);
    }
  }
  return files;
}

let cachedBloodVersion: string | null = null;

function bloodVersion(): string {
  if (cachedBloodVersion !== null) return cachedBloodVersion;
  const run = spawnSync("blood", ["--version"], {
    cwd: REPO_ROOT,
    encoding: "utf8",
    timeout: 30_000,
  });
  if (run.error) {
    throw new Error(
      "Blood toolchain is unavailable while preparing native probes; see docs/superpowers/plans/2026-12-23-01-reference-setup.md",
      { cause: run.error },
    );
  }
  if (run.status !== 0) {
    throw new Error(
      `blood --version failed with status ${String(run.status)}; see docs/superpowers/plans/2026-12-23-01-reference-setup.md`,
    );
  }
  const version = run.stdout.trim();
  if (version.length === 0) {
    throw new Error("blood --version returned an empty version");
  }
  cachedBloodVersion = version;
  return version;
}

function useReleaseBuild(name: BuildTargetName): boolean {
  if (process.env.BLOOD_BUILD_DEV === "1") return false;
  if (process.env.BLOOD_BUILD_RELEASE === "1") return true;
  // Build the two long-running HTTP host binaries with LLVM optimizations
  // (~2.8x faster RFC 7914 scrypt, ECDSA/RSA, and HTTP handling), while
  // keeping small one-shot CLI/probe binaries on --dev for fast rebuilds.
  return name === "bloody-auth" || name === "probe";
}

export async function probeFingerprint(name: BuildTargetName): Promise<string> {
  if (!isBuildTargetName(name)) {
    throw new TypeError(`Unknown probe ${String(name)}`);
  }
  const files = [
    "workspace.blood",
    "package.lock",
    ...(await collectSourceFiles(REPO_ROOT, "src")),
    ...(await collectSourceFiles(REPO_ROOT, "server")),
    ...(await collectSourceFiles(REPO_ROOT, "server_runtime")),
    ...(await collectSourceFiles(REPO_ROOT, "settings")),
    ...(await collectSourceFiles(REPO_ROOT, "tools")),
    ...(await collectSourceFiles(REPO_ROOT, "compat/probes")),
  ]
    .map((path) => path.split(sep).join("/"))
    .sort();
  const hash = createHash("sha256");
  hash.update("bloody-auth-probe-v2\n");
  hash.update(`mode=${useReleaseBuild(name) ? "release" : "dev"}\n`);
  hash.update(`${bloodVersion()}\n`);
  for (const file of files) {
    const content = await readFile(join(REPO_ROOT, file));
    hash.update(file);
    hash.update("\0");
    hash.update(content);
    hash.update("\0");
  }
  return hash.digest("hex");
}

function defaultPaths(
  definition: ProbeDefinition,
  options?: EnsureProbeOptions,
): {
  output: string;
  stamp: string;
} {
  const output = options?.outputPath
    ? resolve(options.outputPath)
    : resolve(REPO_ROOT, definition.output);
  const stamp = options?.stampPath
    ? resolve(options.stampPath)
    : `${output}.stamp.json`;
  return { output, stamp };
}

async function isFresh(
  output: string,
  stampPath: string,
  expected: {
    probe: string;
    entry: string;
    output: string;
    fingerprint: string;
    toolchain: string;
  },
): Promise<boolean> {
  try {
    const stampText = await readFile(stampPath, "utf8");
    const stamp = JSON.parse(stampText) as Partial<ProbeStamp>;
    if (
      stamp.version !== 1 ||
      stamp.probe !== expected.probe ||
      stamp.entry !== expected.entry ||
      stamp.output !== expected.output ||
      stamp.fingerprint !== expected.fingerprint ||
      stamp.toolchain !== expected.toolchain ||
      typeof stamp.outputSha256 !== "string"
    ) {
      return false;
    }
    const info = await stat(output);
    if (!info.isFile() || info.size === 0) return false;
    const outputBytes = await readFile(output);
    const outputSha256 = createHash("sha256")
      .update(outputBytes)
      .digest("hex");
    return outputSha256 === stamp.outputSha256;
  } catch {
    return false;
  }
}

async function acquireLock(lockPath: string): Promise<() => Promise<void>> {
  await mkdir(dirname(lockPath), { recursive: true });
  const deadline = Date.now() + LOCK_TIMEOUT_MS;
  for (;;) {
    try {
      const handle = await open(lockPath, "wx");
      await handle.writeFile(`${process.pid}\n`, "utf8");
      return async () => {
        await handle.close().catch(() => {});
        await unlink(lockPath).catch(() => {});
      };
    } catch (error) {
      const code =
        typeof error === "object" && error !== null && "code" in error
          ? error.code
          : undefined;
      if (code !== "EEXIST") throw error;
      try {
        const info = await stat(lockPath);
        if (Date.now() - info.mtimeMs > STALE_LOCK_MS) {
          await unlink(lockPath).catch(() => {});
          continue;
        }
      } catch {
        // The lock disappeared between open and stat; retry immediately.
        continue;
      }
      if (Date.now() > deadline) {
        throw new Error("Timed out waiting for the native probe build lock");
      }
      await delay(100);
    }
  }
}

async function buildProbe(
  name: BuildTargetName,
  definition: ProbeDefinition,
  output: string,
  stampPath: string,
  fingerprint: string,
  toolchain: string,
): Promise<void> {
  await mkdir(dirname(output), { recursive: true });
  const temporary = join(
    dirname(output),
    `.${name}.tmp-${process.pid}-${randomBytes(6).toString("hex")}`,
  );
  try {
    const run = await new Promise<{
      status: number | null;
      signal: NodeJS.Signals | null;
      stdout: string;
      stderr: string;
      timedOut: boolean;
    }>((resolveRun, rejectRun) => {
      const buildArgs = [
        "build",
        definition.entry,
        ...(useReleaseBuild(name) ? ["--release"] : ["--dev"]),
        "-o",
        temporary,
      ];
      const child = spawn("blood", buildArgs, {
        cwd: REPO_ROOT,
        stdio: ["ignore", "pipe", "pipe"],
        env: {
          ...process.env,
          BLOOD_JOBS: process.env.BLOOD_JOBS ?? "1",
          BLOOD_NO_VERDICT_CACHE:
            process.env.BLOOD_NO_VERDICT_CACHE ?? "1",
        },
      });
      let stdout = "";
      let stderr = "";
      let timedOut = false;
      const appendBounded = (current: string, chunk: Buffer): string =>
        (current + chunk.toString("utf8")).slice(-16384);
      child.stdout?.on("data", (chunk: Buffer) => {
        stdout = appendBounded(stdout, chunk);
      });
      child.stderr?.on("data", (chunk: Buffer) => {
        stderr = appendBounded(stderr, chunk);
      });
      const timer = setTimeout(() => {
        timedOut = true;
        try {
          child.kill("SIGKILL");
        } catch {
          // Process already exited.
        }
      }, BUILD_TIMEOUT_MS);
      child.once("error", (error) => {
        clearTimeout(timer);
        rejectRun(error);
      });
      child.once("exit", (status, signal) => {
        clearTimeout(timer);
        resolveRun({ status, signal, stdout, stderr, timedOut });
      });
    });
    if (run.timedOut) {
      throw new Error(
        `Blood build timed out for ${definition.entry} after ${String(BUILD_TIMEOUT_MS)}ms`,
      );
    }
    if (run.status !== 0) {
      const outputText = `${run.stdout}\n${run.stderr}`.trim().slice(-2048);
      throw new Error(
        `Blood build failed for ${definition.entry} (status ${String(run.status ?? run.signal)}): ${outputText}`,
      );
    }
    await rename(temporary, output);
  } catch (error) {
    await rm(temporary, { force: true }).catch(() => {});
    throw error;
  }
  const outputBytes = await readFile(output);
  const stamp: ProbeStamp = {
    version: 1,
    probe: name,
    entry: definition.entry,
    output,
    fingerprint,
    toolchain,
    outputSha256: createHash("sha256").update(outputBytes).digest("hex"),
  };
  await mkdir(dirname(stampPath), { recursive: true });
  const stampTemporary = join(
    dirname(stampPath),
    `.${name}.stamp-${process.pid}-${randomBytes(6).toString("hex")}`,
  );
  await writeFile(stampTemporary, `${JSON.stringify(stamp, null, 2)}\n`, "utf8");
  await rename(stampTemporary, stampPath);
}

const verifiedTargets = new Map<BuildTargetName, Promise<string>>();

async function ensureTargetUncached(
  name: BuildTargetName,
  definition: ProbeDefinition,
  options?: EnsureProbeOptions,
): Promise<string> {
  const { output, stamp } = defaultPaths(definition, options);
  const toolchain = bloodVersion();
  let fingerprint = await probeFingerprint(name);
  const expected = {
    probe: name,
    entry: definition.entry,
    output,
    fingerprint,
    toolchain,
  };
  if (await isFresh(output, stamp, expected)) return output;

  const lockPath = resolve(REPO_ROOT, ".blood/.probe-build.lock");
  const release = await acquireLock(lockPath);
  try {
    fingerprint = await probeFingerprint(name);
    if (await isFresh(output, stamp, { ...expected, fingerprint })) {
      return output;
    }
    await buildProbe(name, definition, output, stamp, fingerprint, toolchain);
    return output;
  } finally {
    await release();
  }
}

async function ensureTarget(
  name: BuildTargetName,
  definition: ProbeDefinition,
  options?: EnsureProbeOptions,
): Promise<string> {
  if (options !== undefined) {
    return await ensureTargetUncached(name, definition, options);
  }
  const cached = verifiedTargets.get(name);
  if (cached) return await cached;
  const pending = ensureTargetUncached(name, definition, undefined);
  verifiedTargets.set(name, pending);
  try {
    return await pending;
  } catch (error) {
    if (verifiedTargets.get(name) === pending) verifiedTargets.delete(name);
    throw error;
  }
}

export async function ensureProbe(
  name: ProbeName,
  options?: EnsureProbeOptions,
): Promise<string> {
  if (!isProbeName(name)) {
    throw new TypeError(`Unknown probe ${String(name)}`);
  }
  return await ensureTarget(name, PROBES[name], options);
}

export async function ensureBloodHosts(
  options?: EnsureProbeOptions,
): Promise<{ server: string; probe: string }> {
  if (options === undefined && process.env.BLOODY_PREBUILT_HOSTS_JSON) {
    try {
      const parsed = JSON.parse(process.env.BLOODY_PREBUILT_HOSTS_JSON) as {
        server?: unknown;
        probe?: unknown;
      };
      if (
        typeof parsed.server === "string" &&
        typeof parsed.probe === "string" &&
        existsSync(parsed.server) &&
        existsSync(parsed.probe)
      ) {
        return { server: parsed.server, probe: parsed.probe };
      }
    } catch {
      // Fall through to full fingerprint verification.
    }
  }
  const server = await ensureTarget("bloody-auth", BLOOD_HOSTS["bloody-auth"], options);
  const probe = await ensureTarget("probe", BLOOD_HOSTS.probe, options);
  return { server, probe };
}

export async function ensureSchemaTool(
  options?: EnsureProbeOptions,
): Promise<string> {
  return await ensureTarget(
    "schema-tool",
    SCHEMA_TOOLS["schema-tool"],
    options,
  );
}

export async function ensureTypesTool(
  options?: EnsureProbeOptions,
): Promise<string> {
  return await ensureTarget("types-tool", TYPES_TOOLS["types-tool"], options);
}

export async function ensureAdminTool(
  options?: EnsureProbeOptions,
): Promise<string> {
  return await ensureTarget("admin-tool", ADMIN_TOOLS["admin-tool"], options);
}

export async function ensureAllProbes(): Promise<Record<ProbeName, string>> {
  const transport = await ensureProbe("transport");
  const formats = await ensureProbe("formats");
  const schema = await ensureProbe("schema");
  return { transport, formats, schema };
}

const invokedPath = process.argv[1] ? resolve(process.argv[1]) : "";
if (invokedPath === fileURLToPath(import.meta.url)) {
  void ensureAllProbes().then(
    (paths) => {
      const relativePaths = Object.fromEntries(
        Object.entries(paths).map(([name, path]) => [
          name,
          relative(REPO_ROOT, path),
        ]),
      );
      process.stdout.write(`${JSON.stringify(relativePaths)}\n`);
    },
    (error: unknown) => {
      process.stderr.write(
        `${error instanceof Error ? error.message : String(error)}\n`,
      );
      process.exitCode = 1;
    },
  );
}
