import { spawnSync } from "node:child_process";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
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
import {
  assess,
  type Decision,
  type ReviewEvidence,
} from "../harness/qualify.js";
import type {
  CaseKey,
  HostMode,
  PairingLabel,
  PublicCase,
  PublicReport,
} from "../harness/report.js";
import type { Pin } from "../harness/reference.js";

const compatRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const repoRoot = resolve(compatRoot, "..");
const contractPath = resolve(compatRoot, "contracts/1.7.31.json");

const PINNED_BETTER_AUTH_COMMIT = "4428f08025f4183537a6c29fc924d994a9f974a1";
const PINNED_BETTER_AUTH_VERSION = "1.7.31";
const PINNED_LOCKFILE_SHA256 =
  "438ac013c7b69588b8db05c9d12544c7fbd0d30e92cb45fc6694895a1eef6c37";
const SYNTHETIC_REPO_COMMIT = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SYNTHETIC_BLOOD_VERSION = "0.0.28";
const SYNTHETIC_BLOOD_COMMIT = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const SYNTHETIC_POSTGRES_VERSION = "16.4 (Debian 16.4-1.pgdg120+1)";

function syntheticPin(overrides: Partial<Pin> = {}): Pin {
  return {
    commit: PINNED_BETTER_AUTH_COMMIT,
    version: PINNED_BETTER_AUTH_VERSION,
    lockfileSha256: PINNED_LOCKFILE_SHA256,
    nodeVersion: process.version,
    sdkVersion: PINNED_BETTER_AUTH_VERSION,
    ...overrides,
  };
}

function makeReport(
  cases: PublicCase[],
  overrides: {
    profileId: string;
    host?: HostMode;
    pairing?: PairingLabel;
  },
): PublicReport {
  const interactions = loadInteractions();
  const pin = syntheticPin();
  const match = cases.filter((entry) => entry.outcome === "match").length;
  const difference = cases.filter(
    (entry) => entry.outcome === "difference",
  ).length;
  const error = cases.filter((entry) => entry.outcome === "error").length;
  const skipped = cases.filter((entry) => entry.outcome === "skipped").length;

  const outcomes: PublicReport["outcomes"] = {
    total: cases.length,
    match,
    difference,
    error,
  };
  if (skipped > 0) {
    outcomes.skipped = skipped;
  }

  const publicReport: PublicReport = {
    schemaVersion: 1,
    profileId: overrides.profileId,
    suiteVersion: interactions.suiteVersion,
    commits: {
      betterAuth: PINNED_BETTER_AUTH_COMMIT,
      repository: SYNTHETIC_REPO_COMMIT,
      blood: SYNTHETIC_BLOOD_COMMIT,
    },
    versions: {
      node: pin.nodeVersion,
      sdk: pin.sdkVersion,
      betterAuth: PINNED_BETTER_AUTH_VERSION,
      blood: SYNTHETIC_BLOOD_VERSION,
      postgres: SYNTHETIC_POSTGRES_VERSION,
    },
    pins: {
      betterAuth: pin,
    },
    cases,
    outcomes,
  };
  if (overrides.host !== undefined) {
    publicReport.host = overrides.host;
  }
  if (overrides.pairing !== undefined) {
    publicReport.pairing = overrides.pairing;
  }
  return publicReport;
}

function makeCompleteReports(required: readonly CaseKey[]): PublicReport[] {
  const embeddedCases: PublicCase[] = [];
  const standaloneCases: PublicCase[] = [];
  required.forEach((key, index) => {
    const entry: PublicCase = {
      key,
      outcome: "match",
      differences: [],
      error: null,
    };
    if (key.mode === "host-mode" && key.operation === "host:standalone") {
      standaloneCases.push({
        ...entry,
        host: "standalone",
        pairing: "upstream/blood:standalone",
      });
    } else if (key.mode === "host-mode" && key.operation === "host:embedded") {
      embeddedCases.push({
        ...entry,
        host: "embedded",
        pairing: "upstream/blood:embedded",
      });
    } else if (index % 2 === 0) {
      embeddedCases.push({
        ...entry,
        host: "embedded",
        pairing: "blood/upstream:embedded",
      });
    } else {
      standaloneCases.push({
        ...entry,
        host: "standalone",
        pairing: "blood/upstream:standalone",
      });
    }
  });
  return [
    makeReport(embeddedCases, {
      profileId: "qual-embedded",
      host: "embedded",
      pairing: "upstream/blood:embedded",
    }),
    makeReport(standaloneCases, {
      profileId: "qual-standalone",
      host: "standalone",
      pairing: "upstream/blood:standalone",
    }),
  ];
}

function expectedProvenance(): ExpectedProvenance {
  return {
    betterAuthCommit: PINNED_BETTER_AUTH_COMMIT,
    betterAuthVersion: PINNED_BETTER_AUTH_VERSION,
    repositoryCommit: SYNTHETIC_REPO_COMMIT,
    bloodVersion: SYNTHETIC_BLOOD_VERSION,
    bloodCommit: SYNTHETIC_BLOOD_COMMIT,
    suiteVersion: loadInteractions().suiteVersion,
    postgresVersion: SYNTHETIC_POSTGRES_VERSION,
    requireHosts: ["embedded", "standalone"],
  };
}

function makeCompletedEvidence(
  overrides: Partial<ReviewEvidence> = {},
): ReviewEvidence {
  return {
    specialistReview: "completed",
    reviewer: "Independent Security Specialist",
    reviewDate: "2026-12-29",
    versionScope: {
      betterAuthCommit: PINNED_BETTER_AUTH_COMMIT,
      repositoryCommit: SYNTHETIC_REPO_COMMIT,
      bloodVersion: SYNTHETIC_BLOOD_VERSION,
      suiteVersion: loadInteractions().suiteVersion,
      postgresVersion: SYNTHETIC_POSTGRES_VERSION,
    },
    cryptoTlsReview: "completed",
    dependencyAudit: "completed",
    findings: [],
    ...overrides,
  };
}

async function loadSavedInventory(): Promise<Inventory> {
  return JSON.parse(await readFile(contractPath, "utf8")) as Inventory;
}

describe("release qualification assessment", () => {
  it("separates safety from compatibility", async () => {
    const inventory = await loadSavedInventory();
    const required = requiredCases(inventory);
    const completeReports = makeCompleteReports(required);
    const complete = qualify(required, completeReports, expectedProvenance());
    expect(complete.complete).toBe(true);

    const unresolved: ReviewEvidence = makeCompletedEvidence({
      findings: [
        {
          id: "SEC-001",
          severity: "high",
          summary: "Unresolved cryptographic review finding",
          disposition: "open",
          component: "src/crypto",
        },
      ],
    });

    const extendedInventory: Inventory = {
      ...inventory,
      rows: [
        ...inventory.rows,
        {
          feature: "core",
          operation: "simulatedQualificationRoute",
          visibility: "public",
          method: "POST",
          path: "/simulated-qualification-route",
          mode: "http",
          source: "packages/better-auth/src/api/routes/simulated.ts",
          line: 1,
          activation: "default",
          schema: {},
          publicErrors: [],
          status: "uncovered",
        },
      ],
    };
    const extendedRequired = requiredCases(extendedInventory);
    const addedRoute = extendedRequired.find(
      (entry) => entry.operation === "simulatedQualificationRoute",
    );
    expect(addedRoute).toBeDefined();

    const newCoverage = qualify(
      extendedRequired,
      completeReports,
      expectedProvenance(),
    );

    expect(assess(complete, unresolved).securityParity).toBe(false);
    expect(newCoverage.gaps).toContain(addedRoute!);

    const decisionWithOpenFinding = assess(complete, unresolved);
    expect(decisionWithOpenFinding.compatibilityComplete).toBe(true);
    expect(decisionWithOpenFinding.productionReady).toBe(false);
    expect(decisionWithOpenFinding.reviewStatus.openFindings).toBe(1);
    expect(decisionWithOpenFinding.reviewStatus.dispositions.open).toBe(1);

    const decisionWithAddedRoute = assess(newCoverage, makeCompletedEvidence());
    expect(decisionWithAddedRoute.compatibilityComplete).toBe(false);
    expect(decisionWithAddedRoute.securityParity).toBe(false);
    expect(decisionWithAddedRoute.productionReady).toBe(false);
    expect(decisionWithAddedRoute.releaseScope.gapsCount).toBe(1);
  });

  it("blocks securityParity when specialist review is pending even on a 100% complete verdict", async () => {
    const inventory = await loadSavedInventory();
    const required = requiredCases(inventory);
    const complete = qualify(
      required,
      makeCompleteReports(required),
      expectedProvenance(),
    );

    const pendingEvidence: ReviewEvidence = {
      specialistReview: "pending",
      reviewer: null,
      reviewDate: null,
      versionScope: null,
      cryptoTlsReview: "completed",
      dependencyAudit: "completed",
      findings: [],
    };

    const decision = assess(complete, pendingEvidence);
    expect(decision.compatibilityComplete).toBe(true);
    expect(decision.securityParity).toBe(false);
    expect(decision.productionReady).toBe(false);
    expect(decision.reviewStatus.specialistReview).toBe("pending");
    expect(
      decision.residualRisks.some((risk) =>
        risk.toLowerCase().includes("specialist security review is pending"),
      ),
    ).toBe(true);
  });

  it("blocks securityParity and records residual risk when Blood crypto/TLS is unaudited pre-alpha", async () => {
    const inventory = await loadSavedInventory();
    const required = requiredCases(inventory);
    const complete = qualify(
      required,
      makeCompleteReports(required),
      expectedProvenance(),
    );

    const unauditedCrypto = makeCompletedEvidence({
      cryptoTlsReview: "unaudited_pre_alpha",
    });

    const decision = assess(complete, unauditedCrypto);
    expect(decision.compatibilityComplete).toBe(true);
    expect(decision.securityParity).toBe(false);
    expect(decision.productionReady).toBe(false);
    expect(decision.reviewStatus.cryptoTlsReview).toBe("unaudited_pre_alpha");
    expect(
      decision.residualRisks.some(
        (risk) =>
          risk.includes("0.0.28") &&
          risk.toLowerCase().includes("unaudited pre-alpha"),
      ),
    ).toBe(true);

    // Downstream AWS-LC DI swap satisfies the stdlib crypto/TLS provider gate
    // once specialist review of Bloody Auth codecs/protocols is completed,
    // but still fails closed while specialistReview is pending.
    const awslcPending = makeCompletedEvidence({
      specialistReview: "pending",
      cryptoTlsReview: "provider_swapped_awslc",
    });
    expect(assess(complete, awslcPending).securityParity).toBe(false);

    const awslcReviewed = makeCompletedEvidence({
      cryptoTlsReview: "provider_swapped_awslc",
    });
    const awslcDecision = assess(complete, awslcReviewed);
    expect(awslcDecision.compatibilityComplete).toBe(true);
    expect(awslcDecision.securityParity).toBe(true);
    expect(awslcDecision.productionReady).toBe(true);
    expect(awslcDecision.reviewStatus.cryptoTlsReview).toBe(
      "provider_swapped_awslc",
    );
  });

  it("blocks securityParity when review scope mismatches verdict provenance", async () => {
    const inventory = await loadSavedInventory();
    const required = requiredCases(inventory);
    const complete = qualify(
      required,
      makeCompleteReports(required),
      expectedProvenance(),
    );

    const mismatchVariants: ReviewEvidence[] = [
      makeCompletedEvidence({
        versionScope: {
          betterAuthCommit: "0".repeat(40),
          repositoryCommit: SYNTHETIC_REPO_COMMIT,
          bloodVersion: SYNTHETIC_BLOOD_VERSION,
          suiteVersion: loadInteractions().suiteVersion,
          postgresVersion: SYNTHETIC_POSTGRES_VERSION,
        },
      }),
      makeCompletedEvidence({
        versionScope: {
          betterAuthCommit: PINNED_BETTER_AUTH_COMMIT,
          repositoryCommit: "9".repeat(40),
          bloodVersion: SYNTHETIC_BLOOD_VERSION,
          suiteVersion: loadInteractions().suiteVersion,
          postgresVersion: SYNTHETIC_POSTGRES_VERSION,
        },
      }),
      makeCompletedEvidence({
        versionScope: {
          betterAuthCommit: PINNED_BETTER_AUTH_COMMIT,
          repositoryCommit: SYNTHETIC_REPO_COMMIT,
          bloodVersion: "0.0.24",
          suiteVersion: loadInteractions().suiteVersion,
          postgresVersion: SYNTHETIC_POSTGRES_VERSION,
        },
      }),
      makeCompletedEvidence({
        versionScope: {
          betterAuthCommit: PINNED_BETTER_AUTH_COMMIT,
          repositoryCommit: SYNTHETIC_REPO_COMMIT,
          bloodVersion: SYNTHETIC_BLOOD_VERSION,
          suiteVersion: "1.7.31-compat.0",
          postgresVersion: SYNTHETIC_POSTGRES_VERSION,
        },
      }),
      makeCompletedEvidence({
        versionScope: {
          betterAuthCommit: PINNED_BETTER_AUTH_COMMIT,
          repositoryCommit: SYNTHETIC_REPO_COMMIT,
          bloodVersion: SYNTHETIC_BLOOD_VERSION,
          suiteVersion: loadInteractions().suiteVersion,
          postgresVersion: "15.8 (Debian 15.8-1.pgdg120+1)",
        },
      }),
      makeCompletedEvidence({
        versionScope: {
          betterAuthCommit: PINNED_BETTER_AUTH_COMMIT,
          repositoryCommit: SYNTHETIC_REPO_COMMIT,
          bloodVersion: SYNTHETIC_BLOOD_VERSION,
          postgresVersion: SYNTHETIC_POSTGRES_VERSION,
        } as unknown as ReviewEvidence["versionScope"],
      }),
      makeCompletedEvidence({
        versionScope: {
          betterAuthCommit: PINNED_BETTER_AUTH_COMMIT,
          repositoryCommit: SYNTHETIC_REPO_COMMIT,
          bloodVersion: SYNTHETIC_BLOOD_VERSION,
          suiteVersion: loadInteractions().suiteVersion,
        } as unknown as ReviewEvidence["versionScope"],
      }),
    ];

    for (const variant of mismatchVariants) {
      const decision = assess(complete, variant);
      expect(decision.compatibilityComplete).toBe(true);
      expect(decision.securityParity).toBe(false);
      expect(decision.productionReady).toBe(false);
      expect(decision.reviewStatus.scopeMatched).toBe(false);
      expect(decision.reviewStatus.scopeMismatchReasons.length).toBeGreaterThan(
        0,
      );
    }

    // Empty-string provenance + empty-string scope must NEVER match.
    const emptyProvenanceVerdict = {
      ...complete,
      provenance: {
        betterAuthCommits: [""],
        betterAuthVersions: [""],
        repositoryCommits: [""],
        bloodVersions: [""],
        bloodCommits: [""],
        suiteVersions: [""],
        postgresVersions: [""],
      },
    };
    const emptyScopeEvidence = makeCompletedEvidence({
      versionScope: {
        betterAuthCommit: "",
        repositoryCommit: "",
        bloodVersion: "",
        suiteVersion: "",
        postgresVersion: "",
      },
    });
    const emptyScopeDecision = assess(
      emptyProvenanceVerdict,
      emptyScopeEvidence,
    );
    expect(emptyScopeDecision.securityParity).toBe(false);
    expect(emptyScopeDecision.productionReady).toBe(false);
    expect(emptyScopeDecision.reviewStatus.scopeMatched).toBe(false);
    expect(emptyScopeDecision.reviewStatus.scopeMismatchReasons).toHaveLength(
      5,
    );
  });

  it("fails closed on non-array findings, malformed finding objects, invalid reviewers, and impossible dates", async () => {
    const inventory = await loadSavedInventory();
    const required = requiredCases(inventory);
    const complete = qualify(
      required,
      makeCompleteReports(required),
      expectedProvenance(),
    );

    // Non-array / missing findings must fail closed (never default to clean []).
    const nonArrayVariants: unknown[] = [undefined, null, "none", {}];
    for (const badFindings of nonArrayVariants) {
      const decision = assess(complete, {
        ...makeCompletedEvidence(),
        findings: badFindings as ReviewEvidence["findings"],
      });
      expect(decision.securityParity).toBe(false);
      expect(decision.productionReady).toBe(false);
      expect(decision.releaseScope.kind).toBe("blocked");
      expect(decision.blockingReasons).toContain("invalid_findings_list");
    }

    // Malformed finding entries with resolved/mitigated/accepted dispositions must fail closed.
    const secretInFinding = "postgresql://leak:pw@db.internal/auth";
    const malformedFindings: unknown[] = [
      {
        id: "",
        severity: "low",
        summary: "Missing id",
        disposition: "resolved",
      },
      {
        id: "SEC-BAD-SEV",
        severity: "urgent",
        summary: "Invalid severity",
        disposition: "mitigated",
      },
      {
        id: "SEC-EMPTY-SUMMARY",
        severity: "low",
        summary: "   ",
        disposition: "accepted",
      },
      {
        id: `SEC/${secretInFinding}`,
        severity: "high",
        summary: secretInFinding,
        disposition: "resolved",
      },
      null,
    ];
    for (const entry of malformedFindings) {
      const decision = assess(complete, {
        ...makeCompletedEvidence(),
        findings: [entry] as ReviewEvidence["findings"],
      });
      expect(decision.securityParity).toBe(false);
      expect(decision.productionReady).toBe(false);
      expect(decision.releaseScope.kind).toBe("blocked");
      expect(decision.reviewStatus.openFindings).toBe(1);
      expect(decision.blockingReasons).toContain("malformed_security_finding");
      expect(JSON.stringify(decision)).not.toContain(secretInFinding);
    }

    // Invalid/URL reviewer string must be BOTH redacted AND rejected for attestation.
    const secretReviewer = "https://token:super_secret_pw@audit.internal/run";
    const badReviewerDecision = assess(
      complete,
      makeCompletedEvidence({ reviewer: secretReviewer }),
    );
    expect(badReviewerDecision.securityParity).toBe(false);
    expect(badReviewerDecision.productionReady).toBe(false);
    expect(badReviewerDecision.reviewStatus.reviewer).toBe(
      "<redacted-reviewer>",
    );
    expect(badReviewerDecision.blockingReasons).toContain(
      "incomplete_specialist_review_attestation",
    );
    expect(JSON.stringify(badReviewerDecision)).not.toContain(secretReviewer);

    // Impossible calendar dates must fail attestation.
    for (const badDate of ["2026-99-99", "2026-02-30", "2026-02-29"]) {
      const decision = assess(
        complete,
        makeCompletedEvidence({ reviewDate: badDate }),
      );
      expect(decision.securityParity).toBe(false);
      expect(decision.productionReady).toBe(false);
      expect(decision.reviewStatus.reviewDate).toBeNull();
      expect(decision.blockingReasons).toContain(
        "incomplete_specialist_review_attestation",
      );
    }
  });

  it("fails closed on null/primitive evidence and sanitizes profileIds, hosts, and pairings in Decision and CLI output", async () => {
    const inventory = await loadSavedInventory();
    const required = requiredCases(inventory);
    const complete = qualify(
      required,
      makeCompleteReports(required),
      expectedProvenance(),
    );

    // null / primitive evidence passed to assess() must fail closed without throwing.
    for (const malformed of [null, undefined, "pending", 42, []]) {
      const decision = assess(
        complete,
        malformed as unknown as ReviewEvidence,
      );
      expect(decision.compatibilityComplete).toBe(true);
      expect(decision.securityParity).toBe(false);
      expect(decision.productionReady).toBe(false);
      expect(decision.releaseScope.kind).toBe("blocked");
      expect(decision.reviewStatus.specialistReview).toBe("pending");
      expect(decision.blockingReasons).toContain("malformed_review_evidence");
    }

    // Secret / DB-URL profileId, rogue host, and rogue pairing must never leak.
    const secretDbUrl = "postgresql://admin:leak_secret_pw@db.internal:5432/ba";
    const craftedVerdict = {
      ...complete,
      testedScope: {
        ...complete.testedScope,
        profiles: ["safe-profile", secretDbUrl],
        hosts: [
          "embedded" as HostMode,
          secretDbUrl as unknown as HostMode,
          "upstream" as HostMode,
        ],
        pairings: [
          "upstream/blood:embedded" as PairingLabel,
          secretDbUrl as unknown as PairingLabel,
        ],
      },
    };
    const sanitizedDecision = assess(craftedVerdict, makeCompletedEvidence());
    const serializedDecision = JSON.stringify(sanitizedDecision);
    expect(serializedDecision).not.toContain(secretDbUrl);
    expect(serializedDecision).not.toContain("leak_secret_pw");
    expect(sanitizedDecision.releaseScope.profiles).toEqual([
      "<redacted-profile>",
      "safe-profile",
    ]);
    expect(sanitizedDecision.releaseScope.hosts).toEqual(["embedded"]);
    expect(sanitizedDecision.releaseScope.pairings).toEqual([
      "upstream/blood:embedded",
    ]);

    // CLI handles invalid JSON / null --evidence, valueless flags, and secret profileIds cleanly.
    const scratch = await mkdtemp(join(tmpdir(), "bloody-qualify-test-"));
    try {
      const badJsonPath = join(scratch, "bad.json");
      const nullJsonPath = join(scratch, "null.json");
      const reportsDir = join(scratch, "reports");
      const secretReportPath = join(reportsDir, "report.json");
      const secretInEvidence = "postgresql://secret:do_not_print@bad.local/db";

      await writeFile(badJsonPath, `{ invalid ${secretInEvidence}`, "utf8");
      await writeFile(nullJsonPath, "null\n", "utf8");
      await mkdir(reportsDir, { recursive: true });
      const reports = makeCompleteReports(required);
      const reportWithSecretProfile: PublicReport = {
        ...reports[0]!,
        profileId: secretDbUrl,
      };
      await writeFile(
        secretReportPath,
        JSON.stringify(reportWithSecretProfile),
        "utf8",
      );

      const badJsonRun = spawnSync(
        "bun",
        ["harness/qualify.ts", "--evidence", badJsonPath],
        { cwd: compatRoot, encoding: "utf8" },
      );
      expect(badJsonRun.status).toBe(1);
      expect(badJsonRun.stdout).toBe("");
      expect(badJsonRun.stderr).toContain("invalid JSON");
      expect(badJsonRun.stderr).not.toContain(secretInEvidence);

      const nullJsonRun = spawnSync(
        "bun",
        ["harness/qualify.ts", "--evidence", nullJsonPath],
        { cwd: compatRoot, encoding: "utf8" },
      );
      expect(nullJsonRun.status).toBe(1);
      expect(nullJsonRun.stdout).toBe("");
      expect(nullJsonRun.stderr).toContain("JSON object");

      const valuelessFlagRun = spawnSync(
        "bun",
        ["harness/qualify.ts", "--evidence"],
        { cwd: compatRoot, encoding: "utf8" },
      );
      expect(valuelessFlagRun.status).toBe(1);
      expect(valuelessFlagRun.stderr).toContain("Missing value for --evidence");

      const secretProfileRun = spawnSync(
        "bun",
        ["harness/qualify.ts", "--reports-dir", reportsDir],
        { cwd: compatRoot, encoding: "utf8" },
      );
      expect(secretProfileRun.status).toBe(1);
      expect(secretProfileRun.stdout).not.toContain(secretDbUrl);
      expect(secretProfileRun.stdout).not.toContain("leak_secret_pw");
      const parsedSecretRun = JSON.parse(secretProfileRun.stdout) as {
        decision: Decision;
      };
      expect(parsedSecretRun.decision.releaseScope.profiles).toEqual([
        "<redacted-profile>",
      ]);
    } finally {
      await rm(scratch, { recursive: true, force: true });
    }
  });

  it("grants full productionReady decision only when complete verdict, specialist review, crypto/TLS audit, zero open findings, and matching scope all hold", async () => {
    const inventory = await loadSavedInventory();
    const required = requiredCases(inventory);
    const withheld = withheldCases(inventory);
    const complete = qualify(
      required,
      makeCompleteReports(required),
      expectedProvenance(),
      withheld,
    );

    const resolvedEvidence = makeCompletedEvidence({
      findings: [
        {
          id: "SEC-010",
          severity: "medium",
          summary: "Fixed during review",
          disposition: "resolved",
        },
        {
          id: "SEC-011",
          severity: "low",
          summary: "Mitigated by policy",
          disposition: "mitigated",
        },
      ],
    });

    const decision = assess(complete, resolvedEvidence);
    expect(decision.compatibilityComplete).toBe(true);
    expect(decision.securityParity).toBe(true);
    expect(decision.productionReady).toBe(true);
    expect(decision.releaseScope.kind).toBe("full");
    expect(decision.releaseScope.coveredRows).toBe(required.length);
    expect(decision.releaseScope.totalRows).toBe(required.length);
    expect(decision.releaseScope.withheldCount).toBe(withheld.length);
    expect(decision.reviewStatus.scopeMatched).toBe(true);
    expect(decision.reviewStatus.openFindings).toBe(0);
    expect(decision.reviewStatus.dispositions).toEqual({
      open: 0,
      mitigated: 1,
      accepted: 0,
      resolved: 1,
    });
    expect(decision.residualRisks).toEqual([]);
    expect(decision.blockingReasons).toEqual([]);
  });

  it("redacts untrusted finding strings and preserves accepted residual risks", async () => {
    const inventory = await loadSavedInventory();
    const required = requiredCases(inventory);
    const complete = qualify(
      required,
      makeCompleteReports(required),
      expectedProvenance(),
    );
    const secretMarker = "postgresql://admin:top_secret_pw@db.local/prod";

    const acceptedEvidence = makeCompletedEvidence({
      findings: [
        {
          id: "SEC-099",
          severity: "low",
          summary: `contains ${secretMarker}`,
          disposition: "accepted",
        },
      ],
    });

    const decision = assess(complete, acceptedEvidence);
    expect(decision.securityParity).toBe(true);
    expect(decision.residualRisks.length).toBeGreaterThan(0);
    expect(JSON.stringify(decision)).not.toContain(secretMarker);
  });

  it("CLI exits non-zero by default with clean redacted JSON and pending specialist review", () => {
    const run = spawnSync("bun", ["harness/qualify.ts"], {
      cwd: compatRoot,
      encoding: "utf8",
    });

    expect(run.status).toBe(1);
    expect(run.stderr).toBe("");

    const parsed = JSON.parse(run.stdout) as {
      decision: Decision;
      claimBoundary: {
        fixtureOnly: boolean;
        productionInterop: boolean;
        securityParity: boolean;
      };
    };
    expect(parsed.decision.schemaVersion).toBe(1);
    expect(parsed.decision.compatibilityComplete).toBe(false);
    expect(parsed.decision.securityParity).toBe(false);
    expect(parsed.decision.productionReady).toBe(false);
    expect(parsed.decision.reviewStatus.specialistReview).toBe("pending");
    expect(parsed.decision.reviewStatus.cryptoTlsReview).toBe(
      "unaudited_pre_alpha",
    );
    expect(parsed.claimBoundary.fixtureOnly).toBe(true);
    expect(parsed.claimBoundary.productionInterop).toBe(false);
    expect(parsed.claimBoundary.securityParity).toBe(false);
    expect(run.stdout).not.toMatch(/postgresql:\/\//i);
    expect(run.stdout).not.toMatch(/BETTER_AUTH_SECRET=/);

    const informational = spawnSync(
      "bun",
      ["harness/qualify.ts", "--allow-partial"],
      {
        cwd: compatRoot,
        encoding: "utf8",
      },
    );
    expect(informational.status).toBe(0);
    const infoParsed = JSON.parse(informational.stdout) as {
      decision: Decision;
    };
    expect(infoParsed.decision.securityParity).toBe(false);
    expect(infoParsed.decision.productionReady).toBe(false);
  });

  it("ships required security, upgrade, third-party notice, and CI qualification docs", async () => {
    const [securityDoc, upgradesDoc, noticesDoc, workflowDoc] =
      await Promise.all([
        readFile(resolve(repoRoot, "docs/security.md"), "utf8"),
        readFile(resolve(repoRoot, "docs/upgrades.md"), "utf8"),
        readFile(resolve(repoRoot, "THIRD_PARTY_NOTICES.md"), "utf8"),
        readFile(
          resolve(repoRoot, ".github/workflows/compatibility.yml"),
          "utf8",
        ),
      ]);

    expect(securityDoc).toContain("0.0.28");
    expect(securityDoc).toContain("pre-alpha");
    expect(securityDoc).toContain("crypto.awslc");
    expect(securityDoc).toContain("Pending");
    expect(securityDoc).toContain("package.lock");
    expect(securityDoc).toContain("sql.pg");
    expect(securityDoc).toContain("MAX_HEAD");

    expect(upgradesDoc).toContain("4428f08025f4183537a6c29fc924d994a9f974a1");
    expect(upgradesDoc).toContain("pnpm-lock.yaml");
    expect(upgradesDoc).toContain("blood build bloody_auth_server.main");
    expect(upgradesDoc).toContain("blood build bloody_auth_schema.main");
    expect(upgradesDoc).toContain("blood build bloody_auth_types.main");
    expect(upgradesDoc).toContain("blood build bloody_auth_admin.main");
    expect(upgradesDoc).toContain("cases/rollback.test.ts");

    expect(noticesDoc).toContain("Better Auth");
    expect(noticesDoc).toContain("Bereket Engida");
    expect(noticesDoc).toContain("Anomaly");
    expect(noticesDoc).toContain("UNICODE LICENSE V3");

    expect(workflowDoc).toContain("harness/qualify.ts");
  });
});
