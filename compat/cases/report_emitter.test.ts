import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { mkdir, mkdtemp, readdir, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "bun:test";
import {
  loadInteractions,
  qualify,
  requiredCases,
  withheldCases,
  type ExpectedProvenance,
} from "../harness/coverage.js";
import type { Inventory } from "../harness/inventory.js";
import { SHARED_PG_INFO_ENV } from "../harness/postgres-image.js";
import {
  assess,
  defaultPendingEvidence,
  type Decision,
} from "../harness/qualify.js";
import {
  buildExecutedReports,
  INTERACTION_CASE_FILES,
  parseJunitReport,
  parsePairingLedger,
  type CoverageMatrix,
  type ExecutedFileOutcome,
  type LiveProvenance,
  type PairingObservation,
} from "../harness/report-emitter.js";
import type { HostMode, PairingLabel } from "../harness/report.js";

const COMPAT_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const REPO_ROOT = resolve(COMPAT_ROOT, "..");

const TEST_PROVENANCE: LiveProvenance = {
  pin: {
    commit: "4428f08025f4183537a6c29fc924d994a9f974a1",
    version: "1.7.31",
    lockfileSha256:
      "438ac013c7b69588b8db05c9d12544c7fbd0d30e92cb45fc6694895a1eef6c37",
    nodeVersion: "v26.15.1",
    sdkVersion: "1.7.31",
  },
  repositoryCommit: "2ee4661996335f4cfc66ff6749408f9c42e1c440",
  blood: {
    version: "0.0.28",
    commit: "",
  },
  serverVersion: "16.16 (Debian 16.16-1.pgdg13+1)",
  suiteVersion: "1.7.31-compat.1",
};

const EXPECTED_PROVENANCE: ExpectedProvenance = {
  betterAuthCommit: TEST_PROVENANCE.pin.commit,
  betterAuthVersion: TEST_PROVENANCE.pin.version,
  betterAuthLockfileSha256: TEST_PROVENANCE.pin.lockfileSha256,
  repositoryCommit: TEST_PROVENANCE.repositoryCommit,
  bloodVersion: TEST_PROVENANCE.blood.version,
  suiteVersion: TEST_PROVENANCE.suiteVersion,
  postgresVersion: TEST_PROVENANCE.serverVersion,
  requireHosts: ["embedded", "standalone"],
};

const ALL_PAIRINGS: ReadonlyArray<{ host: HostMode; pairing: PairingLabel }> = [
  { host: "upstream", pairing: "upstream/upstream" },
  { host: "embedded", pairing: "blood/blood:embedded" },
  { host: "standalone", pairing: "blood/blood:standalone" },
  { host: "embedded", pairing: "upstream/blood:embedded" },
  { host: "standalone", pairing: "upstream/blood:standalone" },
  { host: "embedded", pairing: "blood/upstream:embedded" },
  { host: "standalone", pairing: "blood/upstream:standalone" },
];

async function loadContracts(): Promise<{
  inventory: Inventory;
  matrix: CoverageMatrix;
}> {
  const [invRaw, matRaw] = await Promise.all([
    readFile(resolve(COMPAT_ROOT, "contracts/1.7.31.json"), "utf8"),
    readFile(resolve(COMPAT_ROOT, "contracts/coverage-matrix.json"), "utf8"),
  ]);
  return {
    inventory: JSON.parse(invRaw) as Inventory,
    matrix: JSON.parse(matRaw) as CoverageMatrix,
  };
}

describe("live public report emission", () => {
  it("maps every non-host interaction entry to existing compat test files", () => {
    const interactions = loadInteractions();
    const checkFiles = (label: string, files: readonly string[] | undefined) => {
      expect(files, `missing mapping for ${label}`).toBeDefined();
      expect(files!.length, `empty mapping for ${label}`).toBeGreaterThan(0);
      for (const file of files!) {
        expect(existsSync(resolve(REPO_ROOT, file)), `missing ${file}`).toBe(
          true,
        );
      }
    };

    checkFiles("cacheMatrix", INTERACTION_CASE_FILES.cacheMatrix);
    checkFiles("idAndNaming", INTERACTION_CASE_FILES.idAndNaming);
    for (const pair of interactions.interactingPairs) {
      checkFiles(
        `interactingPairs.${pair.id}`,
        INTERACTION_CASE_FILES.interactingPairs[pair.id],
      );
    }
    for (const pair of interactions.rejectionPairs) {
      checkFiles(
        `rejectionPairs.${pair.id}`,
        INTERACTION_CASE_FILES.rejectionPairs[pair.id],
      );
    }
    for (const race of interactions.mixedRaces) {
      checkFiles(
        `mixedRaces.${race.id}`,
        INTERACTION_CASE_FILES.mixedRaces[race.id],
      );
    }
    for (const reg of interactions.regressions) {
      checkFiles(
        `regressions.${reg.id}`,
        INTERACTION_CASE_FILES.regressions[reg.id],
      );
    }
  });

  it("parses Bun JUnit XML pass, failure, and skip counts without double-counting nested suites", () => {
    const xml = `<?xml version="1.0" encoding="UTF-8"?>
<testsuites name="bun test" tests="5" failures="1" skipped="1">
  <testsuite name="cases/mobile.test.ts" file="cases/mobile.test.ts" tests="3" failures="0" skipped="0" time="0">
    <testsuite name="mobile" file="cases/mobile.test.ts" line="10" tests="3" failures="0" skipped="0" time="0">
      <testcase name="a" file="cases/mobile.test.ts" line="11" />
    </testsuite>
  </testsuite>
  <testsuite name="cases/stripe.test.ts" file="cases/stripe.test.ts" tests="2" failures="1" skipped="1" time="0">
    <testcase name="b" file="cases/stripe.test.ts" line="20"><failure type="AssertionError" /></testcase>
    <testcase name="c" file="cases/stripe.test.ts" line="25"><skipped /></testcase>
  </testsuite>
</testsuites>`;

    const parsed = parseJunitReport(xml);
    expect(parsed.get("compat/cases/mobile.test.ts")).toEqual({
      file: "compat/cases/mobile.test.ts",
      tests: 3,
      failures: 0,
      errors: 0,
      skipped: 0,
    });
    expect(parsed.get("compat/cases/stripe.test.ts")).toEqual({
      file: "compat/cases/stripe.test.ts",
      tests: 2,
      failures: 1,
      errors: 0,
      skipped: 1,
    });
  });

  it("sanitizes untrusted profileIds and drops malformed lines when parsing pairing ledgers", async () => {
    const dir = await mkdtemp(join(tmpdir(), "bloody-ledger-test-"));
    try {
      await writeFile(
        join(dir, "worker-1.ndjson"),
        [
          JSON.stringify({
            caseFile: "compat/cases/mobile.test.ts",
            profileId: "postgresql://secret:pass@db/prod",
            host: "embedded",
            pairing: "upstream/blood:embedded",
            passed: true,
          }),
          JSON.stringify({
            caseFile: "compat/cases/mobile.test.ts",
            profileId: "mobile",
            host: "invalid-host",
            pairing: "upstream/blood:embedded",
            passed: true,
          }),
          "not-valid-json",
        ].join("\n"),
        "utf8",
      );

      const obs = await parsePairingLedger(dir);
      expect(obs).toHaveLength(1);
      expect(obs[0]).toEqual({
        caseFile: "compat/cases/mobile.test.ts",
        profileId: "redacted-profile",
        host: "embedded",
        pairing: "upstream/blood:embedded",
        passed: true,
      });
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("emits only executed passing cases, fails closed on errors/skips, and never emits uncovered rows or unattested hosts", async () => {
    const { inventory, matrix } = await loadContracts();
    const interactions = loadInteractions();
    const required = requiredCases(inventory, interactions);

    const executedFiles = new Map<string, ExecutedFileOutcome>([
      [
        "compat/cases/mobile.test.ts",
        {
          file: "compat/cases/mobile.test.ts",
          tests: 10,
          failures: 0,
          errors: 0,
          skipped: 0,
        },
      ],
      [
        "compat/cases/stripe.test.ts",
        {
          file: "compat/cases/stripe.test.ts",
          tests: 10,
          failures: 1,
          errors: 0,
          skipped: 0,
        },
      ],
      [
        "compat/cases/magic_link.test.ts",
        {
          file: "compat/cases/magic_link.test.ts",
          tests: 5,
          failures: 0,
          errors: 0,
          skipped: 1,
        },
      ],
    ]);

    // Only embedded host ran (standalone never ran)
    const pairingObservations: PairingObservation[] = [
      {
        caseFile: "compat/cases/mobile.test.ts",
        profileId: "mobile",
        host: "embedded",
        pairing: "upstream/blood:embedded",
        passed: true,
      },
      {
        caseFile: "compat/cases/stripe.test.ts",
        profileId: "stripe",
        host: "embedded",
        pairing: "blood/blood:embedded",
        passed: false,
      },
    ];

    const reports = buildExecutedReports({
      inventory,
      matrix,
      interactions,
      executedFiles,
      pairingObservations,
      provenance: TEST_PROVENANCE,
    });
    const verdict = qualify(required, reports, EXPECTED_PROVENANCE);

    expect(verdict.complete).toBe(false);
    // 4 mobile inventory rows + 2 mobile-only interactions (electron race, untrusted mobile redirect)
    expect(verdict.testedScope.matched).toBe(6);
    // Stripe rows + stripe interactions + host:embedded failed because stripe failed on embedded
    expect(verdict.failed.length).toBeGreaterThanOrEqual(7);
    // Magic link rows + magic_link_single_winner_redeem_race skipped
    expect(verdict.skipped.length).toBeGreaterThanOrEqual(2);
    // Standalone never executed -> missing_host_evidence
    expect(
      verdict.stale.some((entry) => entry.code === "missing_host_evidence"),
    ).toBe(true);
    expect(verdict.testedScope.hosts).toEqual(["embedded"]);
  });

  it("emits 638/638 matched with 0 gaps, 0 stale defects, and 360 withheld tracked on a full passing run while keeping securityParity false until specialist review", async () => {
    const { inventory, matrix } = await loadContracts();
    const interactions = loadInteractions();
    const required = requiredCases(inventory, interactions);
    const withheld = withheldCases(inventory);

    const allFiles = new Set<string>();
    for (const row of matrix.rows) {
      if (row.status !== "covered") continue;
      for (const file of row.cases ?? []) {
        if (file.startsWith("compat/cases/")) allFiles.add(file);
      }
    }
    for (const list of [
      INTERACTION_CASE_FILES.cacheMatrix,
      INTERACTION_CASE_FILES.idAndNaming,
      ...Object.values(INTERACTION_CASE_FILES.interactingPairs),
      ...Object.values(INTERACTION_CASE_FILES.rejectionPairs),
      ...Object.values(INTERACTION_CASE_FILES.mixedRaces),
      ...Object.values(INTERACTION_CASE_FILES.regressions),
    ]) {
      for (const file of list) allFiles.add(file);
    }

    const executedFiles = new Map<string, ExecutedFileOutcome>();
    const pairingObservations: PairingObservation[] = [];
    for (const file of allFiles) {
      executedFiles.set(file, {
        file,
        tests: 5,
        failures: 0,
        errors: 0,
        skipped: 0,
      });
      for (const p of ALL_PAIRINGS) {
        pairingObservations.push({
          caseFile: file,
          profileId: "full_suite",
          host: p.host,
          pairing: p.pairing,
          passed: true,
        });
      }
    }

    const reports = buildExecutedReports({
      inventory,
      matrix,
      interactions,
      executedFiles,
      pairingObservations,
      provenance: TEST_PROVENANCE,
    });

    const verdict = qualify(required, reports, EXPECTED_PROVENANCE, withheld);
    expect(verdict.complete).toBe(true);
    expect(verdict.stale).toEqual([]);
    expect(verdict.failed).toEqual([]);
    expect(verdict.skipped).toEqual([]);
    expect(verdict.conflicts).toEqual([]);
    expect(verdict.testedScope.required).toBe(638);
    // 484 covered matrix rows + 154 interaction rows = 638; 0 uncovered gaps; 360 withheld rows tracked separately
    expect(verdict.testedScope.matched).toBe(638);
    expect(verdict.testedScope.gaps).toBe(0);
    expect(verdict.testedScope.withheld).toBe(360);
    expect(verdict.testedScope.hosts).toEqual([
      "embedded",
      "standalone",
      "upstream",
    ]);
    expect(verdict.testedScope.pairings).toHaveLength(7);

    const decision = assess(verdict, defaultPendingEvidence());
    expect(decision.compatibilityComplete).toBe(true);
    expect(decision.securityParity).toBe(false);
    expect(decision.productionReady).toBe(false);
    expect(decision.releaseScope.coveredRows).toBe(638);
    expect(decision.releaseScope.gapsCount).toBe(0);
    expect(decision.releaseScope.withheldCount).toBe(360);
    expect(decision.releaseScope.staleCount).toBe(0);
  });

  it("integrates end-to-end with run-tests.ts, coverage.ts, and qualify.ts on a real Bun test execution", async () => {
    const outDir = await mkdtemp(join(tmpdir(), "bloody-live-emit-"));
    try {
      const childEnv: NodeJS.ProcessEnv = {
        ...process.env,
        BLOODY_PAIR_MODE: "control",
        BLOODY_SKIP_PREBUILD: "1",
      };
      delete childEnv[SHARED_PG_INFO_ENV];
      delete childEnv.BLOODY_PAIR_LEDGER_DIR;
      delete childEnv.BLOODY_EMIT_PUBLIC_REPORTS;

      const testRun = spawnSync(
        "bun",
        [
          "--smol",
          "harness/run-tests.ts",
          `--emit-reports=${outDir}`,
          "cases/public_metadata.test.ts",
        ],
        {
          cwd: COMPAT_ROOT,
          encoding: "utf8",
          env: childEnv,
        },
      );
      expect(testRun.status, testRun.stderr || testRun.stdout).toBe(0);

      const files = (await readdir(outDir)).filter((f) => f.endsWith(".json"));
      expect(files).toContain("public_metadata.json");
      expect(files).toContain("interactions.json");

      const qualifyRun = spawnSync(
        "bun",
        [
          "harness/qualify.ts",
          "--reports-dir",
          outDir,
          "--allow-partial",
        ],
        {
          cwd: COMPAT_ROOT,
          encoding: "utf8",
        },
      );
      expect(qualifyRun.status, qualifyRun.stderr).toBe(0);
      const parsed = JSON.parse(qualifyRun.stdout) as { decision: Decision };
      expect(parsed.decision.releaseScope.coveredRows).toBe(3);
      // Control mode runs only upstream/upstream, so Blood release hosts stay empty (fail-closed)
      expect(parsed.decision.releaseScope.hosts).toEqual([]);
      expect(parsed.decision.releaseScope.pairings).toContain(
        "upstream/upstream",
      );
      const emittedReport = JSON.parse(
        await readFile(join(outDir, "public_metadata.json"), "utf8"),
      ) as { cases: Array<{ host?: string; pairing?: string }> };
      expect(emittedReport.cases[0]?.host).toBe("upstream");
      expect(emittedReport.cases[0]?.pairing).toBe("upstream/upstream");
      expect(parsed.decision.provenance.betterAuthCommit).toBe(
        "4428f08025f4183537a6c29fc924d994a9f974a1",
      );
      expect(parsed.decision.provenance.bloodVersion).toBe("0.0.28");
      expect(parsed.decision.provenance.postgresVersion).toMatch(/^16/);
      expect(parsed.decision.securityParity).toBe(false);
      expect(parsed.decision.productionReady).toBe(false);
      expect(qualifyRun.stdout).not.toMatch(/postgresql:\/\//i);
    } finally {
      await rm(outDir, { recursive: true, force: true });
    }
  });

  it("merges multi-shard raw JUnit and pairing ledger directories across shard boundaries", async () => {
    const workDir = await mkdtemp(join(tmpdir(), "bloody-shard-merge-"));
    try {
      const shard1 = join(workDir, "raw", "shard-1");
      const shard2 = join(workDir, "raw", "shard-2");
      const outDir = join(workDir, "out");
      await mkdir(join(shard1, "ledger"), { recursive: true });
      await mkdir(join(shard2, "ledger"), { recursive: true });

      // Split the 3 files required for `ok` across 2 separate shards
      await writeFile(
        join(shard1, "junit.xml"),
        `<?xml version="1.0" encoding="UTF-8"?>
<testsuites name="bun test" tests="2" failures="0" skipped="0">
  <testsuite name="cases/hosts.test.ts" file="cases/hosts.test.ts" tests="1" failures="0" skipped="0" />
  <testsuite name="cases/policy.test.ts" file="cases/policy.test.ts" tests="1" failures="0" skipped="0" />
</testsuites>`,
        "utf8",
      );
      await writeFile(
        join(shard2, "junit.xml"),
        `<?xml version="1.0" encoding="UTF-8"?>
<testsuites name="bun test" tests="1" failures="0" skipped="0">
  <testsuite name="cases/control.test.ts" file="cases/control.test.ts" tests="1" failures="0" skipped="0" />
</testsuites>`,
        "utf8",
      );
      await writeFile(
        join(shard1, "ledger", "w1.ndjson"),
        `${JSON.stringify({ caseFile: "compat/cases/hosts.test.ts", profileId: "hosts", host: "embedded", pairing: "blood/blood:embedded", passed: true })}\n`,
        "utf8",
      );
      await writeFile(
        join(shard2, "ledger", "w2.ndjson"),
        `${JSON.stringify({ caseFile: "compat/cases/control.test.ts", profileId: "control", host: "standalone", pairing: "blood/blood:standalone", passed: true })}\n`,
        "utf8",
      );

      const mergeRun = spawnSync(
        "bun",
        [
          "harness/report-emitter.ts",
          "--raw-root",
          join(workDir, "raw"),
          "--out-dir",
          outDir,
        ],
        {
          cwd: COMPAT_ROOT,
          encoding: "utf8",
          env: {
            ...process.env,
            POSTGRES_VERSION: "16.16 (Debian 16.16-1.pgdg13+1)",
          },
        },
      );
      expect(mergeRun.status, mergeRun.stderr).toBe(0);

      const qualifyRun = spawnSync(
        "bun",
        [
          "harness/qualify.ts",
          "--reports-dir",
          outDir,
          "--require-hosts",
          "embedded,standalone",
          "--allow-partial",
        ],
        {
          cwd: COMPAT_ROOT,
          encoding: "utf8",
        },
      );
      expect(qualifyRun.status, qualifyRun.stderr).toBe(0);
      const parsed = JSON.parse(qualifyRun.stdout) as { decision: Decision };
      expect(parsed.decision.releaseScope.staleCount).toBe(0);
      expect(parsed.decision.releaseScope.hosts).toEqual([
        "embedded",
        "standalone",
      ]);
      // Cross-shard `ok` + `secondary_storage+postgres_authority_required` + `csrf_and_origin_checks` + host:embedded + host:standalone (5)
      // plus 7 policy.test.ts-only covered rows (rateLimit options, storage=database/memory, rate-limiter.test.ts) = 12
      expect(parsed.decision.releaseScope.coveredRows).toBe(12);
    } finally {
      await rm(workDir, { recursive: true, force: true });
    }
  });
});
