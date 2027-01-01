import { spawn, spawnSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { existsSync } from "node:fs";
import {
  cp,
  mkdir,
  mkdtemp,
  open,
  readFile,
  readdir,
  rename,
  rm,
  stat,
  unlink,
  writeFile,
} from "node:fs/promises";
import { availableParallelism, tmpdir } from "node:os";
import { dirname, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

const COMPAT_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const REPO_ROOT = resolve(COMPAT_ROOT, "..");
const PARSED_BUILD_TIMEOUT_MS = Number(process.env.BLOOD_BUILD_TIMEOUT_MS);
const BUILD_TIMEOUT_MS =
  Number.isFinite(PARSED_BUILD_TIMEOUT_MS) && PARSED_BUILD_TIMEOUT_MS > 0
    ? PARSED_BUILD_TIMEOUT_MS
    : 1_200_000;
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
    "package.blood",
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
          BLOOD_JOBS:
            process.env.BLOOD_JOBS ??
            String(Math.min(4, Math.max(2, availableParallelism()))),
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

export async function ensureBloodServer(
  options?: EnsureProbeOptions,
): Promise<string> {
  return await ensureTarget("bloody-auth", BLOOD_HOSTS["bloody-auth"], options);
}

export async function ensureBloodProbe(
  options?: EnsureProbeOptions,
): Promise<string> {
  return await ensureTarget("probe", BLOOD_HOSTS.probe, options);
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
  const server = await ensureBloodServer(options);
  const probe = await ensureBloodProbe(options);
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

const AWSLC_CONSUMER_WORKSPACE = `Workspace {
    members: [".", "settings", "server_runtime", "consumer"]
    toolchain: "0.0.29"
    grants: [
        Grant { source: .Blood, via: ["http", "schedule"], caps: [.Clock] }
        Grant { source: .Blood, via: ["http", "tls.io"], caps: [.Fs, .Net] }
        Grant { source: .Blood, via: ["sql.sqlite", "bsqlite"], caps: [.Clock, .Fs, .Random, .Stdio] }
    ]
}
`;

const AWSLC_CONSUMER_PACKAGE = `Package {
    name: "awslc_consumer"
    entry: "awslc_consumer.main"
    caps: [.Clock, .Env, .Fs, .Net, .Process, .Random, .Scheduler, .Stdio, .Tty]
    deps: [
        Dep { name: "bloody_auth", caps: [.Clock, .Fs, .Net, .Process, .Random, .Scheduler, .Stdio] }
        Dep { name: "bloody_jose", source: .Git { url: "https://github.com/aerox0/bloody-jose.git", tag: "v0.5.1" }, caps: [.Clock, .Random] }
        Dep { name: "bloody_auth_server_runtime", caps: [.Clock, .Env, .Fs, .Net, .Process, .Random, .Scheduler, .Stdio, .Tty] }
        Dep { name: "crypto", source: .Blood }
        Dep { name: "crypto.awslc", source: .Blood, caps: [.Random], allow_ffi: true }
        Dep { name: "tls", source: .Blood, caps: [.Fs] }
        Dep { name: "tls.awslc", source: .Blood, caps: [.Fs, .Random], allow_ffi: true }
    ]
}
`;

const AWSLC_CONSUMER_MAIN = `namespace awslc_consumer

fn selfcheck() -> bool needs { crypto.Crypto } {
    let key: Vec<u8> = std.bytes.of_str("key")
    let msg: Vec<u8> = std.bytes.of_str("The quick brown fox jumps over the lazy dog")
    let mac: [u8; 32] = match try crypto.hmac.sha256(key.view_of(), msg.view_of()) {
        .Ok(bytes) => bytes,
        .Err(_) => return false,
    }
    std.enc.hex_str(mac[0u64..32u64]) == "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8"
}

pub fn main() -> u8 {
    provide {
        std.sys.Host,
        std.tasks.PoolTasks,
        crypto.awslc.Sys,
        crypto.awslc.Live,
        tls.awslc.Sys,
        tls.awslc.Live,
        bloody_jose.PureCrypto,
        bloody_auth.OAuthCustomProvider.None,
        bloody_auth.VerificationHooks.None,
        bloody_auth.VerificationCleanup.Default,
        bloody_auth.CacheSigner.Default,
    } {
        let command: Option<str> = std.sys.Env.arg(0u64)
        let path: Option<str> = std.sys.Env.arg(1u64)
        match command {
            .Some(name) => {
                if name == "--selfcheck" {
                    if selfcheck() {
                        let _ = try std.sys.Stdio.write_out("awslc-hmac-ok\\n")
                        return 0u8
                    }
                    std.sys.Stdio.eprintln("awslc-hmac-failed")
                    return 1u8
                }
                if name == "serve" {
                    match path {
                        .Some(config_path) => bloody_auth_server_runtime.run_standalone(config_path),
                        .None => {
                            std.sys.Stdio.eprintln("awslc_consumer: usage: serve <config.toml>")
                            1u8
                        },
                    }
                } else {
                    std.sys.Stdio.eprintln("awslc_consumer: usage: serve <config.toml>")
                    1u8
                }
            },
            .None => {
                std.sys.Stdio.eprintln("awslc_consumer: usage: serve <config.toml>")
                1u8
            },
        }
    }
}
`;

async function awslcConsumerFingerprint(toolchain: string): Promise<string> {
  const files = [
    "package.blood",
    ...(await collectSourceFiles(REPO_ROOT, "src")),
    ...(await collectSourceFiles(REPO_ROOT, "settings")),
    ...(await collectSourceFiles(REPO_ROOT, "server_runtime")),
  ]
    .map((path) => path.split(sep).join("/"))
    .sort();
  const hash = createHash("sha256");
  hash.update("bloody-auth-awslc-consumer-v1\n");
  hash.update(`${toolchain}\n`);
  hash.update(AWSLC_CONSUMER_WORKSPACE);
  hash.update("\0");
  hash.update(AWSLC_CONSUMER_PACKAGE);
  hash.update("\0");
  hash.update(AWSLC_CONSUMER_MAIN);
  hash.update("\0");
  for (const file of files) {
    const content = await readFile(join(REPO_ROOT, file));
    hash.update(file);
    hash.update("\0");
    hash.update(content);
    hash.update("\0");
  }
  return hash.digest("hex");
}

async function runBloodSubprocess(
  args: readonly string[],
  cwd: string,
): Promise<void> {
  const run = await new Promise<{
    status: number | null;
    signal: NodeJS.Signals | null;
    stdout: string;
    stderr: string;
    timedOut: boolean;
  }>((resolveRun, rejectRun) => {
    const child = spawn("blood", [...args], {
      cwd,
      stdio: ["ignore", "pipe", "pipe"],
      env: {
        ...process.env,
        BLOOD_JOBS:
          process.env.BLOOD_JOBS ??
          String(Math.min(4, Math.max(2, availableParallelism()))),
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
      `blood ${args.join(" ")} timed out after ${String(BUILD_TIMEOUT_MS)}ms`,
    );
  }
  if (run.status !== 0) {
    const outputText = `${run.stdout}\n${run.stderr}`.trim().slice(-2048);
    throw new Error(
      `blood ${args.join(" ")} failed (status ${String(run.status ?? run.signal)}): ${outputText}`,
    );
  }
}

let cachedAwslcConsumer: Promise<string> | null = null;

export async function ensureAwslcConsumerServer(): Promise<string> {
  if (cachedAwslcConsumer) return await cachedAwslcConsumer;
  const pending = (async () => {
    const output = resolve(REPO_ROOT, ".blood/awslc-consumer");
    const stampPath = `${output}.stamp.json`;
    const toolchain = bloodVersion();
    let fingerprint = await awslcConsumerFingerprint(toolchain);
    const expected = {
      probe: "awslc-consumer",
      entry: "awslc_consumer.main",
      output,
      fingerprint,
      toolchain,
    };
    if (await isFresh(output, stampPath, expected)) return output;

    const lockPath = resolve(REPO_ROOT, ".blood/.probe-build.lock");
    const release = await acquireLock(lockPath);
    try {
      fingerprint = await awslcConsumerFingerprint(toolchain);
      if (await isFresh(output, stampPath, { ...expected, fingerprint })) {
        return output;
      }
      const scratch = await mkdtemp(join(tmpdir(), "bloody-auth-awslc-di-"));
      const temporary = join(
        dirname(output),
        `.awslc-consumer.tmp-${process.pid}-${randomBytes(6).toString("hex")}`,
      );
      try {
        await Promise.all([
          cp(join(REPO_ROOT, "package.blood"), join(scratch, "package.blood")),
          cp(join(REPO_ROOT, "src"), join(scratch, "src"), { recursive: true }),
          cp(join(REPO_ROOT, "settings"), join(scratch, "settings"), {
            recursive: true,
          }),
          cp(
            join(REPO_ROOT, "server_runtime"),
            join(scratch, "server_runtime"),
            { recursive: true },
          ),
          mkdir(join(scratch, "consumer"), { recursive: true }),
        ]);
        await Promise.all([
          writeFile(
            join(scratch, "workspace.blood"),
            AWSLC_CONSUMER_WORKSPACE,
            "utf8",
          ),
          writeFile(
            join(scratch, "consumer/package.blood"),
            AWSLC_CONSUMER_PACKAGE,
            "utf8",
          ),
          writeFile(
            join(scratch, "consumer/main.blood"),
            AWSLC_CONSUMER_MAIN,
            "utf8",
          ),
        ]);
        await mkdir(dirname(output), { recursive: true });
        await runBloodSubprocess(["pkg", "lock"], scratch);
        await runBloodSubprocess(
          ["build", "awslc_consumer.main", "--dev", "-o", temporary],
          scratch,
        );
        await rename(temporary, output);
      } catch (error) {
        await rm(temporary, { force: true }).catch(() => {});
        throw error;
      } finally {
        await rm(scratch, { recursive: true, force: true }).catch(() => {});
      }

      const outputBytes = await readFile(output);
      const stamp: ProbeStamp = {
        version: 1,
        probe: "awslc-consumer",
        entry: "awslc_consumer.main",
        output,
        fingerprint,
        toolchain,
        outputSha256: createHash("sha256").update(outputBytes).digest("hex"),
      };
      const stampTemporary = join(
        dirname(stampPath),
        `.awslc-consumer.stamp-${process.pid}-${randomBytes(6).toString("hex")}`,
      );
      await writeFile(
        stampTemporary,
        `${JSON.stringify(stamp, null, 2)}\n`,
        "utf8",
      );
      await rename(stampTemporary, stampPath);
      return output;
    } finally {
      await release();
    }
  })();
  cachedAwslcConsumer = pending;
  try {
    return await pending;
  } catch (error) {
    if (cachedAwslcConsumer === pending) cachedAwslcConsumer = null;
    throw error;
  }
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
