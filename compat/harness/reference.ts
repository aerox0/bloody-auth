import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { readFile, realpath } from "node:fs/promises";
import { createRequire } from "node:module";
import { dirname, join, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);

const COMPAT_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

const PINNED_COMMIT = "4428f08025f4183537a6c29fc924d994a9f974a1";
const PINNED_VERSION = "1.7.31";
const PINNED_LOCKFILE_SHA256 =
  "438ac013c7b69588b8db05c9d12544c7fbd0d30e92cb45fc6694895a1eef6c37";
const PINNED_NODE_MAJOR = 26;
const PINNED_BUN_MAJOR = 1;
const PINNED_SDK_VERSION = "1.7.31";

export type Pin = {
  commit: string;
  version: string;
  lockfileSha256: string;
  nodeVersion: string;
  sdkVersion: string;
};

async function git(root: string, args: string[]): Promise<string> {
  const { stdout } = await execFileAsync("git", ["-C", root, ...args], {
    encoding: "utf8",
    maxBuffer: 32 * 1024 * 1024,
  });
  return stdout;
}

function sha256(bytes: Buffer): string {
  return createHash("sha256").update(bytes).digest("hex");
}

async function packageVersionFor(
  entry: string,
  expectedName: string,
): Promise<string> {
  let directory = dirname(entry);
  for (;;) {
    const manifestPath = join(directory, "package.json");
    try {
      const manifest: unknown = JSON.parse(
        await readFile(manifestPath, "utf8"),
      );
      if (
        typeof manifest === "object" &&
        manifest !== null &&
        "name" in manifest &&
        manifest.name === expectedName &&
        "version" in manifest &&
        typeof manifest.version === "string"
      ) {
        return manifest.version;
      }
    } catch (error) {
      if (
        !(
          typeof error === "object" &&
          error !== null &&
          "code" in error &&
          error.code === "ENOENT"
        )
      ) {
        throw error;
      }
    }
    const parent = dirname(directory);
    if (parent === directory) {
      throw new Error(`Could not find ${expectedName} package.json`);
    }
    directory = parent;
  }
}

// Relative roots are resolved against the compat/ project root, so
// pin("../../better-auth") in compat/cases refers to the sibling checkout at
// <repository-root>/../better-auth (the same root as `pnpm --dir compat`).
export async function pin(root: string): Promise<Pin> {
  const cloneRoot = resolve(COMPAT_ROOT, root);
  const realCloneRoot = await realpath(cloneRoot);
  const topLevel = (
    await git(realCloneRoot, ["rev-parse", "--show-toplevel"])
  ).trim();
  if ((await realpath(topLevel)) !== realCloneRoot) {
    throw new Error(`Not a checkout root: ${cloneRoot}`);
  }

  const commit = (await git(realCloneRoot, ["rev-parse", "HEAD"])).trim();
  if (!/^[0-9a-f]{40}$/.test(commit)) {
    throw new Error(`Invalid Better Auth commit: ${commit}`);
  }

  const status = (
    await git(realCloneRoot, [
      "status",
      "--porcelain",
      "--untracked-files=normal",
    ])
  ).trim();
  if (status !== "") {
    throw new Error(
      `Better Auth checkout has working tree changes against its pinned tree:\n${status}`,
    );
  }

  const lockfile = await readFile(join(realCloneRoot, "pnpm-lock.yaml"));
  const lockfileSha256 = sha256(lockfile);
  const pinnedLockfile = Buffer.from(
    await git(realCloneRoot, ["show", "HEAD:pnpm-lock.yaml"]),
    "utf8",
  );
  if (lockfileSha256 !== sha256(pinnedLockfile)) {
    throw new Error(
      "Better Auth working lockfile differs from the pinned tree lockfile",
    );
  }

  const manifest: unknown = JSON.parse(
    await readFile(
      join(realCloneRoot, "packages/better-auth/package.json"),
      "utf8",
    ),
  );
  if (
    typeof manifest !== "object" ||
    manifest === null ||
    !("name" in manifest) ||
    manifest.name !== "better-auth" ||
    !("version" in manifest) ||
    typeof manifest.version !== "string"
  ) {
    throw new Error("Better Auth package manifest is invalid");
  }

  const sdkEntry = await resolveCompatSdkEntry("better-auth");
  const sdkVersion = await packageVersionFor(sdkEntry, "better-auth");

  return {
    commit,
    version: manifest.version,
    lockfileSha256,
    nodeVersion: process.version,
    sdkVersion,
  };
}

export async function resolveCompatSdkEntry(specifier: string): Promise<string> {
  if (typeof specifier !== "string" || specifier.length === 0) {
    throw new TypeError("SDK specifier must be a non-empty string");
  }
  const sdkRequire = createRequire(resolve(COMPAT_ROOT, "package.json"));
  const rawEntry = sdkRequire.resolve(specifier);
  const realEntry = await realpath(rawEntry);
  const sdkPackageRoot = await realpath(
    resolve(COMPAT_ROOT, "node_modules/better-auth"),
  );
  if (!realEntry.startsWith(`${sdkPackageRoot}${sep}`)) {
    throw new Error(
      `SDK entry ${specifier} resolved outside the independent compat/node_modules/better-auth install: ${rawEntry}`,
    );
  }
  return realEntry;
}

export function validatePin(p: Pin): void {
  if (p.commit !== PINNED_COMMIT) {
    throw new Error(
      `Better Auth commit drift: expected ${PINNED_COMMIT}, got ${p.commit}`,
    );
  }
  if (p.version !== PINNED_VERSION) {
    throw new Error(
      `Better Auth version drift: expected ${PINNED_VERSION}, got ${p.version}`,
    );
  }
  if (p.lockfileSha256 !== PINNED_LOCKFILE_SHA256) {
    throw new Error(
      `Better Auth lockfile drift: expected ${PINNED_LOCKFILE_SHA256}, got ${p.lockfileSha256}`,
    );
  }
  const bunVersion =
    typeof process.versions.bun === "string" ? process.versions.bun : undefined;
  const runtimeOk =
    bunVersion !== undefined
      ? p.nodeVersion === process.version &&
        bunVersion.startsWith(`${PINNED_BUN_MAJOR}.`)
      : p.nodeVersion === process.version &&
        p.nodeVersion.startsWith(`v${PINNED_NODE_MAJOR}.`);
  if (!runtimeOk) {
    const expected =
      bunVersion !== undefined
        ? `Bun v${PINNED_BUN_MAJOR}.x (${process.version})`
        : `v${PINNED_NODE_MAJOR} at ${process.version}`;
    throw new Error(
      `Node version drift: expected ${expected}, got ${p.nodeVersion}`,
    );
  }
  if (p.sdkVersion !== PINNED_SDK_VERSION) {
    throw new Error(
      `Better Auth SDK version drift: expected ${PINNED_SDK_VERSION}, got ${p.sdkVersion}`,
    );
  }
}
