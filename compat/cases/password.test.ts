import { spawnSync } from "node:child_process";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, it } from "bun:test";
import { ensureProbe } from "../harness/probes.js";
import { pinnedReference } from "../harness/vectors.js";

const compatRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const repoRoot = resolve(compatRoot, "..");

type PasswordProbeResult = {
  status: string;
  operation: string;
  computedHash: string;
  verified: boolean;
  rejected: boolean;
  completed: number;
  peakActiveBytes: number;
  configuredBudgetBytes: number;
  derivationMemoryBytes: number;
  errorCode: string;
};

function runProbe(
  probe: string,
  operation: string,
  parameters: Record<string, unknown>,
): PasswordProbeResult {
  const run = spawnSync(probe, [], {
    input: JSON.stringify({
      name: operation,
      family: "operation",
      bytes: "",
      parameters: { operation, ...parameters },
      source: "compat/cases/password.test.ts",
      expected: {},
    }),
    encoding: "utf8",
    timeout: 180_000,
    maxBuffer: 1024 * 1024,
  });
  if (run.error) {
    throw new Error(
      `native formats probe could not run at ${probe}: ${run.error.message}`,
    );
  }
  if (run.status !== 0) {
    throw new Error(
      `native formats probe exited with status ${String(run.status)}: ${run.stderr.trim()}`,
    );
  }
  if (run.stderr !== "") {
    throw new Error("native formats probe wrote stderr");
  }
  return JSON.parse(run.stdout.trim()) as PasswordProbeResult;
}

it("accepts both hash writers", async () => {
  const reference = await pinnedReference();
  const probe = await ensureProbe("formats");
  const password = "Ａbc12345";

  const peerHash = await reference.password.hashPassword(password);
  const bloodHash = runProbe(probe, "password.hash", { password }).computedHash;

  expect(bloodHash).toMatch(/^[a-f0-9]{32}:[a-f0-9]{128}$/);

  const peerAccepts = await reference.password.verifyPassword(bloodHash, password);
  const bloodAccepts = runProbe(probe, "password.verify", {
    password,
    encoded: peerHash,
  }).verified;
  const wrongAccepted = runProbe(probe, "password.verify", {
    password: "Abc12346",
    encoded: peerHash,
  }).verified;

  expect([peerAccepts, bloodAccepts, wrongAccepted]).toEqual([true, true, false]);
  expect(
    runProbe(probe, "password.verify", {
      password: "Abc12345",
      encoded: peerHash,
    }).verified,
  ).toBe(true);

  const secondBloodHash = runProbe(probe, "password.hash", { password }).computedHash;
  expect(secondBloodHash).toMatch(/^[a-f0-9]{32}:[a-f0-9]{128}$/);
  expect(secondBloodHash).not.toBe(bloodHash);
});

it("normalizes compatibility characters and combining sequences for both writers", async () => {
  const reference = await pinnedReference();
  const probe = await ensureProbe("formats");

  const peerCombiningHash = await reference.password.hashPassword("e\u0301");
  expect(
    runProbe(probe, "password.verify", {
      password: "\u00e9",
      encoded: peerCombiningHash,
    }).verified,
  ).toBe(true);

  const bloodCombiningHash = runProbe(probe, "password.hash", {
    password: "e\u0301",
  }).computedHash;
  expect(await reference.password.verifyPassword(bloodCombiningHash, "\u00e9")).toBe(true);
  expect(await reference.password.verifyPassword(bloodCombiningHash, "E\u0301")).toBe(false);
});

it("rejects malformed password records", async () => {
  const probe = await ensureProbe("formats");
  const salt = "ab".repeat(16);
  const key = "cd".repeat(64);
  const malformed = [
    "",
    "not-a-record",
    `${salt}:`,
    `:${key}`,
    `${salt}:${"c".repeat(127)}`,
    `${salt}:${"c".repeat(129)}`,
    `${salt}:${"C".repeat(128)}`,
    `${salt.toUpperCase()}:${key}`,
    `${salt}:${key}:`,
    `${salt}:${"g".repeat(128)}`,
    `${salt}0:${key}`,
    ` ${salt}:${key}`,
  ];

  for (const encoded of malformed) {
    const result = runProbe(probe, "password.verify", {
      password: "Ａbc12345",
      encoded,
    });
    expect(result.status).toBe("rejected");
    expect(result.rejected).toBe(true);
    expect(result.verified).toBe(false);
    expect(result.errorCode).toBe("invalid_password_hash");
  }
});

it("bounds concurrent derivations with the configured memory budget", async () => {
  const probe = await ensureProbe("formats");
  const result = runProbe(probe, "password.concurrency", {
    password: "Ａbc12345",
    tasks: 2,
    budgetDerivations: 1,
  });

  expect(result.status).toBe("ok");
  expect(result.completed).toBe(2);
  expect(result.derivationMemoryBytes).toBeGreaterThan(0);
  expect(result.configuredBudgetBytes).toBe(result.derivationMemoryBytes);
  expect(result.peakActiveBytes).toBe(result.configuredBudgetBytes);
});

it("matches RFC 7914 and fixed-salt library vectors", () => {
  const run = spawnSync(
    "blood",
    ["test", "--release", "src/crypto/password_tests.blood"],
    {
      cwd: repoRoot,
      encoding: "utf8",
      timeout: 240_000,
      env: { ...process.env, BLOOD_NO_VERDICT_CACHE: "1" },
    },
  );
  if (run.error) {
    throw new Error(
      `native library password tests could not run: ${run.error.message}`,
    );
  }
  expect(run.status).toBe(0);
  const summary =
    /listed=\d+ picked=(\d+) executed=(\d+) passed=(\d+) failed=(\d+) skipped=(\d+) refused=(\d+)/.exec(
      run.stdout,
    );
  expect(summary).not.toBeNull();
  if (!summary) {
    throw new Error("native library password tests returned no summary");
  }
  const [, picked, executed, passed, failed, skipped, refused] = summary;
  expect(Number(picked)).toBeGreaterThanOrEqual(3);
  expect(Number(executed)).toBe(Number(picked));
  expect(Number(passed)).toBe(Number(picked));
  expect(Number(failed)).toBe(0);
  expect(Number(skipped)).toBe(0);
  expect(Number(refused)).toBe(0);
}, { timeout: 300_000 });
