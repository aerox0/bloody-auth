import { spawnSync } from "node:child_process";
import { realpathSync } from "node:fs";
import { mkdir, readdir, readFile, writeFile } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  loadInteractions,
  publishUncovered,
  qualify,
  requiredCases,
  type ExpectedProvenance,
  type Verdict,
} from "./coverage.js";
import type { Inventory } from "./inventory.js";
import type { HostMode, PairingLabel, PublicReport } from "./report.js";

const COMPAT_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const REPO_ROOT = resolve(COMPAT_ROOT, "..");

export type SpecialistReviewStatus = "pending" | "completed";
export type CryptoTlsReviewStatus =
  | "unaudited_pre_alpha"
  | "pending"
  | "completed";
export type DependencyAuditStatus = "pending" | "completed";
export type FindingSeverity = "critical" | "high" | "medium" | "low" | "info";
export type FindingDisposition =
  | "open"
  | "mitigated"
  | "accepted"
  | "resolved";

export type SecurityFinding = {
  id: string;
  severity: FindingSeverity;
  summary: string;
  disposition: FindingDisposition;
  component?: string;
};

export type ReviewScope = {
  betterAuthCommit: string;
  repositoryCommit: string;
  bloodVersion: string;
  suiteVersion?: string;
  postgresVersion?: string;
};

export type ReviewEvidence = {
  specialistReview: SpecialistReviewStatus;
  reviewer: string | null;
  reviewDate: string | null;
  versionScope: ReviewScope | null;
  cryptoTlsReview: CryptoTlsReviewStatus;
  dependencyAudit: DependencyAuditStatus;
  findings: readonly SecurityFinding[];
};

export type ReleaseScopeKind = "full" | "partial" | "blocked";

export type ReleaseScope = {
  kind: ReleaseScopeKind;
  coveredRows: number;
  totalRows: number;
  gapsCount: number;
  skippedCount: number;
  failedCount: number;
  conflictsCount: number;
  staleCount: number;
  hosts: HostMode[];
  pairings: PairingLabel[];
  profiles: string[];
};

export type ReviewStatusSummary = {
  specialistReview: SpecialistReviewStatus;
  cryptoTlsReview: CryptoTlsReviewStatus;
  dependencyAudit: DependencyAuditStatus;
  reviewer: string | null;
  reviewDate: string | null;
  openFindings: number;
  dispositions: Record<FindingDisposition, number>;
  scopeMatched: boolean;
  scopeMismatchReasons: string[];
};

export type DecisionProvenance = {
  betterAuthCommit: string | null;
  betterAuthVersion: string | null;
  repositoryCommit: string | null;
  bloodVersion: string | null;
  bloodCommit: string | null;
  postgresVersion: string | null;
  suiteVersion: string | null;
};

export type Decision = {
  schemaVersion: 1;
  compatibilityComplete: boolean;
  securityParity: boolean;
  productionReady: boolean;
  releaseScope: ReleaseScope;
  reviewStatus: ReviewStatusSummary;
  residualRisks: string[];
  provenance: DecisionProvenance;
  blockingReasons: string[];
};

export type QualificationReport = {
  schemaVersion: 1;
  decision: Decision;
  baseline: {
    betterAuthVersion: string;
    betterAuthCommit: string;
    suiteVersion: string;
    bloodToolchain: string;
    repositoryCommit: string | null;
  };
  claimBoundary: {
    fixtureOnly: boolean;
    productionInterop: boolean;
    securityParity: boolean;
    coveredMatrixRows: number;
    totalInventoryRows: number;
  };
  coverageSummary: ReturnType<typeof publishUncovered>["summary"];
  staleCodes: string[];
};

const SAFE_COMMIT = /^[0-9a-f]{7,64}$/i;
const SAFE_VERSION = /^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$/;
const SAFE_POSTGRES_VERSION =
  /^\d+(?:\.\d+)*(?:\s+\([A-Za-z0-9._+-]+(?:\s+[A-Za-z0-9._~+-]+)*\))?$/;
const SAFE_FINDING_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const SAFE_DATE = /^\d{4}-\d{2}-\d{2}$/;
const SAFE_REVIEWER = /^[A-Za-z0-9][A-Za-z0-9 .,_()/-]{0,127}$/;

const VALID_SEVERITIES = new Set<FindingSeverity>([
  "critical",
  "high",
  "medium",
  "low",
  "info",
]);

const VALID_DISPOSITIONS = new Set<FindingDisposition>([
  "open",
  "mitigated",
  "accepted",
  "resolved",
]);

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function sanitizeValue(
  value: string | undefined,
  pattern: RegExp,
  placeholder: string,
): string | null {
  if (typeof value !== "string" || value.length === 0) return null;
  return pattern.test(value) ? value : placeholder;
}

function singleOrNull(
  values: readonly string[],
  pattern: RegExp,
  allowEmpty = false,
): string | null {
  if (values.length !== 1) return null;
  const first = values[0]!;
  if (allowEmpty && first.length === 0) return "";
  return sanitizeValue(first, pattern, "<redacted>");
}

export function defaultPendingEvidence(): ReviewEvidence {
  return {
    specialistReview: "pending",
    reviewer: null,
    reviewDate: null,
    versionScope: null,
    cryptoTlsReview: "unaudited_pre_alpha",
    dependencyAudit: "completed",
    findings: [],
  };
}

function normalizeReviewer(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (trimmed.length === 0) return null;
  return SAFE_REVIEWER.test(trimmed) ? trimmed : "<redacted-reviewer>";
}

function normalizeReviewDate(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  return SAFE_DATE.test(trimmed) ? trimmed : null;
}

function evaluateScopeMatch(
  verdict: Verdict,
  scope: ReviewScope | null | undefined,
): { matched: boolean; reasons: string[] } {
  const reasons: string[] = [];
  if (!isRecord(scope)) {
    return { matched: false, reasons: ["missing_review_version_scope"] };
  }

  const baCommits = verdict.provenance.betterAuthCommits;
  if (
    baCommits.length !== 1 ||
    typeof scope.betterAuthCommit !== "string" ||
    baCommits[0] !== scope.betterAuthCommit
  ) {
    reasons.push("better_auth_commit_scope_mismatch");
  }

  const repoCommits = verdict.provenance.repositoryCommits;
  if (
    repoCommits.length !== 1 ||
    typeof scope.repositoryCommit !== "string" ||
    repoCommits[0] !== scope.repositoryCommit
  ) {
    reasons.push("repository_commit_scope_mismatch");
  }

  const bloodVersions = verdict.provenance.bloodVersions;
  if (
    bloodVersions.length !== 1 ||
    typeof scope.bloodVersion !== "string" ||
    bloodVersions[0] !== scope.bloodVersion
  ) {
    reasons.push("blood_version_scope_mismatch");
  }

  if (scope.suiteVersion !== undefined) {
    const suiteVersions = verdict.provenance.suiteVersions;
    if (
      suiteVersions.length !== 1 ||
      typeof scope.suiteVersion !== "string" ||
      suiteVersions[0] !== scope.suiteVersion
    ) {
      reasons.push("suite_version_scope_mismatch");
    }
  }

  if (scope.postgresVersion !== undefined) {
    const pgVersions = verdict.provenance.postgresVersions;
    if (
      pgVersions.length !== 1 ||
      typeof scope.postgresVersion !== "string" ||
      pgVersions[0] !== scope.postgresVersion
    ) {
      reasons.push("postgres_version_scope_mismatch");
    }
  }

  return { matched: reasons.length === 0, reasons };
}

export function assess(verdict: Verdict, evidence: ReviewEvidence): Decision {
  const compatibilityComplete =
    verdict.complete === true &&
    verdict.testedScope.required > 0 &&
    verdict.testedScope.matched === verdict.testedScope.required &&
    verdict.gaps.length === 0 &&
    verdict.skipped.length === 0 &&
    verdict.failed.length === 0 &&
    verdict.conflicts.length === 0 &&
    verdict.stale.length === 0;

  const specialistReview: SpecialistReviewStatus =
    evidence.specialistReview === "completed" ? "completed" : "pending";
  const cryptoTlsReview: CryptoTlsReviewStatus =
    evidence.cryptoTlsReview === "completed"
      ? "completed"
      : evidence.cryptoTlsReview === "pending"
        ? "pending"
        : "unaudited_pre_alpha";
  const dependencyAudit: DependencyAuditStatus =
    evidence.dependencyAudit === "completed" ? "completed" : "pending";

  const reviewer = normalizeReviewer(evidence.reviewer);
  const reviewDate = normalizeReviewDate(evidence.reviewDate);

  const dispositions: Record<FindingDisposition, number> = {
    open: 0,
    mitigated: 0,
    accepted: 0,
    resolved: 0,
  };
  const openFindingRefs: string[] = [];
  const acceptedFindingRefs: string[] = [];

  const rawFindings = Array.isArray(evidence.findings) ? evidence.findings : [];
  rawFindings.forEach((finding, index) => {
    if (!isRecord(finding)) {
      dispositions.open += 1;
      openFindingRefs.push(`malformed-${String(index)}(unknown)`);
      return;
    }
    const safeId =
      sanitizeValue(
        typeof finding.id === "string" ? finding.id : undefined,
        SAFE_FINDING_ID,
        `finding-${String(index)}`,
      ) ?? `finding-${String(index)}`;
    const safeSeverity =
      typeof finding.severity === "string" &&
      VALID_SEVERITIES.has(finding.severity as FindingSeverity)
        ? (finding.severity as FindingSeverity)
        : "high";
    const disposition: FindingDisposition =
      typeof finding.disposition === "string" &&
      VALID_DISPOSITIONS.has(finding.disposition as FindingDisposition)
        ? (finding.disposition as FindingDisposition)
        : "open";

    dispositions[disposition] += 1;
    if (disposition === "open") {
      openFindingRefs.push(`${safeId}(${safeSeverity})`);
    } else if (disposition === "accepted") {
      acceptedFindingRefs.push(`${safeId}(${safeSeverity})`);
    }
  });

  const openFindings = dispositions.open;
  const scopeCheck = evaluateScopeMatch(verdict, evidence.versionScope);
  const hasValidReviewerAttestation =
    specialistReview === "completed" &&
    reviewer !== null &&
    reviewDate !== null;

  const blockingReasons: string[] = [];
  const residualRisks: string[] = [];

  if (!compatibilityComplete) {
    blockingReasons.push("compatibility_verdict_incomplete");
  }
  if (verdict.gaps.length > 0) {
    residualRisks.push(
      `${String(verdict.gaps.length)} required compatibility case(s) have no executed report evidence (gaps).`,
    );
  }
  if (verdict.skipped.length > 0) {
    residualRisks.push(
      `${String(verdict.skipped.length)} required compatibility case(s) were skipped.`,
    );
  }
  if (verdict.failed.length > 0) {
    residualRisks.push(
      `${String(verdict.failed.length)} required compatibility case(s) failed or differed from reference behavior.`,
    );
  }
  if (verdict.conflicts.length > 0) {
    residualRisks.push(
      `${String(verdict.conflicts.length)} compatibility case(s) produced conflicting outcomes across reports.`,
    );
  }
  if (verdict.stale.length > 0) {
    residualRisks.push(
      `Compatibility evidence has ${String(verdict.stale.length)} staleness or provenance validation defect(s).`,
    );
  }

  if (cryptoTlsReview !== "completed") {
    blockingReasons.push(`crypto_tls_review_${cryptoTlsReview}`);
    residualRisks.push(
      "Blood 0.0.25 standard-library cryptography and TLS remain unaudited pre-alpha; pure-Blood cryptographic and TLS implementations have not completed independent specialist review.",
    );
  }

  if (specialistReview !== "completed") {
    blockingReasons.push("specialist_security_review_pending");
    residualRisks.push(
      "Independent specialist security review is pending; security parity and production readiness cannot be claimed.",
    );
  } else if (!hasValidReviewerAttestation) {
    blockingReasons.push("incomplete_specialist_review_attestation");
    residualRisks.push(
      "Specialist security review record is missing a valid reviewer identifier or ISO-8601 review date.",
    );
  }

  if (dependencyAudit !== "completed") {
    blockingReasons.push("dependency_audit_pending");
    residualRisks.push(
      "Runtime dependency audit against workspace.blood and package.lock is pending.",
    );
  }

  if (!scopeCheck.matched) {
    blockingReasons.push(...scopeCheck.reasons);
    residualRisks.push(
      `Security review version scope does not match evaluated compatibility provenance (${scopeCheck.reasons.join(", ")}).`,
    );
  }

  if (openFindings > 0) {
    blockingReasons.push("unresolved_security_findings");
    residualRisks.push(
      `${String(openFindings)} unresolved open security finding(s) remain open: ${openFindingRefs.join(", ")}.`,
    );
  }

  if (acceptedFindingRefs.length > 0) {
    residualRisks.push(
      `Accepted residual security finding(s) remain in force: ${acceptedFindingRefs.join(", ")}.`,
    );
  }

  const securityParity =
    compatibilityComplete &&
    specialistReview === "completed" &&
    hasValidReviewerAttestation &&
    cryptoTlsReview === "completed" &&
    dependencyAudit === "completed" &&
    openFindings === 0 &&
    scopeCheck.matched;

  const productionReady = compatibilityComplete && securityParity;

  let kind: ReleaseScopeKind;
  if (productionReady) {
    kind = "full";
  } else if (
    verdict.testedScope.required === 0 ||
    verdict.testedScope.matched === 0 ||
    verdict.failed.length > 0 ||
    verdict.conflicts.length > 0 ||
    verdict.stale.length > 0 ||
    openFindings > 0
  ) {
    kind = "blocked";
  } else {
    kind = "partial";
  }

  const published = publishUncovered(verdict);

  return {
    schemaVersion: 1,
    compatibilityComplete,
    securityParity,
    productionReady,
    releaseScope: {
      kind,
      coveredRows: verdict.testedScope.matched,
      totalRows: verdict.testedScope.required,
      gapsCount: verdict.gaps.length,
      skippedCount: verdict.skipped.length,
      failedCount: verdict.failed.length,
      conflictsCount: verdict.conflicts.length,
      staleCount: verdict.stale.length,
      hosts: [...verdict.testedScope.hosts],
      pairings: [...verdict.testedScope.pairings],
      profiles: [...verdict.testedScope.profiles],
    },
    reviewStatus: {
      specialistReview,
      cryptoTlsReview,
      dependencyAudit,
      reviewer,
      reviewDate,
      openFindings,
      dispositions,
      scopeMatched: scopeCheck.matched,
      scopeMismatchReasons: scopeCheck.reasons,
    },
    residualRisks,
    provenance: {
      betterAuthCommit: singleOrNull(
        published.provenance.betterAuthCommits,
        SAFE_COMMIT,
      ),
      betterAuthVersion: singleOrNull(
        published.provenance.betterAuthVersions,
        SAFE_VERSION,
      ),
      repositoryCommit: singleOrNull(
        published.provenance.repositoryCommits,
        SAFE_COMMIT,
      ),
      bloodVersion: singleOrNull(
        published.provenance.bloodVersions,
        SAFE_VERSION,
      ),
      bloodCommit: singleOrNull(
        published.provenance.bloodCommits,
        SAFE_COMMIT,
        true,
      ),
      postgresVersion: singleOrNull(
        published.provenance.postgresVersions,
        SAFE_POSTGRES_VERSION,
      ),
      suiteVersion: singleOrNull(
        published.provenance.suiteVersions,
        SAFE_VERSION,
      ),
    },
    blockingReasons,
  };
}

function parseRequireHostsArg(raw: string): ("embedded" | "standalone")[] {
  const parts = raw
    .split(",")
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0);
  if (parts.length === 0) {
    throw new Error("--require-hosts must specify at least one host");
  }
  const hosts: ("embedded" | "standalone")[] = [];
  for (const part of parts) {
    if (part !== "embedded" && part !== "standalone") {
      throw new Error(
        `Invalid host in --require-hosts: ${part} (expected embedded or standalone)`,
      );
    }
    hosts.push(part);
  }
  return hosts;
}

function readLocalRepoCommit(): string | null {
  const res = spawnSync("git", ["-C", REPO_ROOT, "rev-parse", "HEAD"], {
    encoding: "utf8",
  });
  if (res.status !== 0) return null;
  const sha = res.stdout.trim();
  return SAFE_COMMIT.test(sha) ? sha : null;
}

type MatrixFile = {
  claimBoundary?: {
    fixtureOnly?: boolean;
    productionInterop?: boolean;
    securityParity?: boolean;
  };
  rows?: Array<{ status?: string }>;
};

async function runCli(argv: readonly string[]): Promise<void> {
  let inventoryPath = resolve(COMPAT_ROOT, "contracts/1.7.31.json");
  let interactionsPath = resolve(COMPAT_ROOT, "contracts/interactions.json");
  let matrixPath = resolve(COMPAT_ROOT, "contracts/coverage-matrix.json");
  let reportsDir: string | undefined;
  let evidencePath: string | undefined;
  let outPath: string | undefined;
  let allowPartial = false;
  const expected: ExpectedProvenance = {};
  let hasExpected = false;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!;
    if (arg === "--inventory" && i + 1 < argv.length) {
      inventoryPath = resolve(argv[++i]!);
    } else if (arg === "--interactions" && i + 1 < argv.length) {
      interactionsPath = resolve(argv[++i]!);
    } else if (arg === "--matrix" && i + 1 < argv.length) {
      matrixPath = resolve(argv[++i]!);
    } else if (
      (arg === "--reports" || arg === "--reports-dir") &&
      i + 1 < argv.length
    ) {
      reportsDir = resolve(argv[++i]!);
    } else if (arg === "--evidence" && i + 1 < argv.length) {
      evidencePath = resolve(argv[++i]!);
    } else if (arg === "--out" && i + 1 < argv.length) {
      outPath = resolve(argv[++i]!);
    } else if (arg === "--repository-commit" && i + 1 < argv.length) {
      expected.repositoryCommit = argv[++i]!;
      hasExpected = true;
    } else if (arg === "--blood-version" && i + 1 < argv.length) {
      expected.bloodVersion = argv[++i]!;
      hasExpected = true;
    } else if (arg === "--blood-commit" && i + 1 < argv.length) {
      expected.bloodCommit = argv[++i]!;
      hasExpected = true;
    } else if (arg === "--postgres-version" && i + 1 < argv.length) {
      expected.postgresVersion = argv[++i]!;
      hasExpected = true;
    } else if (arg === "--suite-version" && i + 1 < argv.length) {
      expected.suiteVersion = argv[++i]!;
      hasExpected = true;
    } else if (arg === "--require-hosts" && i + 1 < argv.length) {
      expected.requireHosts = parseRequireHostsArg(argv[++i]!);
      hasExpected = true;
    } else if (arg === "--allow-partial") {
      allowPartial = true;
    } else {
      throw new Error(`Unknown CLI argument: ${arg}`);
    }
  }

  const [inventoryRaw, matrixRaw] = await Promise.all([
    readFile(inventoryPath, "utf8"),
    readFile(matrixPath, "utf8"),
  ]);
  const inventory = JSON.parse(inventoryRaw) as Inventory;
  const interactions = loadInteractions(interactionsPath);
  const matrix = JSON.parse(matrixRaw) as MatrixFile;
  const required = requiredCases(inventory, interactions);

  const reports: PublicReport[] = [];
  if (reportsDir !== undefined) {
    let entries: string[] = [];
    try {
      entries = (await readdir(reportsDir))
        .filter((name) => name.endsWith(".json"))
        .sort();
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
    for (const name of entries) {
      const parsed = JSON.parse(
        await readFile(join(reportsDir, name), "utf8"),
      ) as PublicReport;
      reports.push(parsed);
    }
  }

  const evidence: ReviewEvidence =
    evidencePath !== undefined
      ? (JSON.parse(await readFile(evidencePath, "utf8")) as ReviewEvidence)
      : defaultPendingEvidence();

  const verdict = qualify(
    required,
    reports,
    hasExpected ? expected : undefined,
  );
  const decision = assess(verdict, evidence);
  const published = publishUncovered(verdict);

  const coveredMatrixRows = Array.isArray(matrix.rows)
    ? matrix.rows.filter((row) => row.status === "covered").length
    : 0;
  const totalInventoryRows = inventory.rows.length;

  const qualificationReport: QualificationReport = {
    schemaVersion: 1,
    decision,
    baseline: {
      betterAuthVersion: interactions.betterAuth.version,
      betterAuthCommit: interactions.betterAuth.commit,
      suiteVersion: interactions.suiteVersion,
      bloodToolchain: "0.0.25",
      repositoryCommit: readLocalRepoCommit(),
    },
    claimBoundary: {
      fixtureOnly: matrix.claimBoundary?.fixtureOnly !== false,
      productionInterop:
        matrix.claimBoundary?.productionInterop === true &&
        decision.productionReady,
      securityParity:
        matrix.claimBoundary?.securityParity === true &&
        decision.securityParity,
      coveredMatrixRows,
      totalInventoryRows,
    },
    coverageSummary: published.summary,
    staleCodes: [...new Set(published.uncovered.stale.map((item) => item.code))],
  };

  const serialized = `${JSON.stringify(qualificationReport, null, 2)}\n`;
  if (outPath !== undefined) {
    await mkdir(dirname(outPath), { recursive: true });
    await writeFile(outPath, serialized, "utf8");
  }
  process.stdout.write(serialized);

  if (!decision.productionReady && !allowPartial) {
    process.exitCode = 1;
  }
}

function isMainModule(): boolean {
  if ((import.meta as { main?: boolean }).main === true) {
    return true;
  }
  const invoked = process.argv[1];
  if (typeof invoked !== "string" || invoked.length === 0) {
    return false;
  }
  const selfPath = fileURLToPath(import.meta.url);
  try {
    return realpathSync(resolve(invoked)) === realpathSync(selfPath);
  } catch {
    return resolve(invoked) === selfPath;
  }
}

if (isMainModule()) {
  await runCli(process.argv.slice(2));
}
