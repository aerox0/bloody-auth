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
  withheldCases,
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
  | "upstream_blood_audit_pending"
  | "provider_swapped_awslc"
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
  suiteVersion: string;
  postgresVersion: string;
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
  withheldCount: number;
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
    withheldMatrixRows: number;
    uncoveredMatrixRows: number;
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
const SAFE_PROFILE_ID = /^[A-Za-z0-9._-]{1,64}$/;
const SAFE_REVIEWER = /^[A-Za-z0-9][A-Za-z0-9 .,_()-]{0,127}$/;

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

const VALID_RELEASE_HOSTS = new Set<HostMode>(["embedded", "standalone"]);

const VALID_PAIRINGS = new Set<PairingLabel>([
  "upstream/upstream",
  "blood/blood:embedded",
  "blood/blood:standalone",
  "upstream/blood:embedded",
  "upstream/blood:standalone",
  "blood/upstream:embedded",
  "blood/upstream:standalone",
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

function sanitizeBaselineValue(
  value: unknown,
  pattern: RegExp,
  placeholder: string,
): string {
  if (typeof value !== "string" || value.length === 0) return placeholder;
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

function sanitizeProfiles(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [];
  const unique = new Set<string>();
  for (const entry of raw) {
    if (typeof entry === "string" && SAFE_PROFILE_ID.test(entry)) {
      unique.add(entry);
    } else {
      unique.add("<redacted-profile>");
    }
  }
  return [...unique].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

function sanitizeHosts(raw: unknown): HostMode[] {
  if (!Array.isArray(raw)) return [];
  const unique = new Set<HostMode>();
  for (const entry of raw) {
    if (typeof entry === "string" && VALID_RELEASE_HOSTS.has(entry as HostMode)) {
      unique.add(entry as HostMode);
    }
  }
  return [...unique].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

function sanitizePairings(raw: unknown): PairingLabel[] {
  if (!Array.isArray(raw)) return [];
  const unique = new Set<PairingLabel>();
  for (const entry of raw) {
    if (typeof entry === "string" && VALID_PAIRINGS.has(entry as PairingLabel)) {
      unique.add(entry as PairingLabel);
    }
  }
  return [...unique].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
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

function parseReviewer(raw: unknown): {
  display: string | null;
  valid: boolean;
} {
  if (typeof raw !== "string") {
    return { display: null, valid: false };
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    return { display: null, valid: false };
  }
  if (SAFE_REVIEWER.test(trimmed)) {
    return { display: trimmed, valid: true };
  }
  return { display: "<redacted-reviewer>", valid: false };
}

function normalizeReviewDate(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(trimmed);
  if (!match) return null;
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  if (month < 1 || month > 12 || day < 1 || day > 31) return null;
  const utc = new Date(Date.UTC(year, month - 1, day));
  if (
    utc.getUTCFullYear() !== year ||
    utc.getUTCMonth() + 1 !== month ||
    utc.getUTCDate() !== day
  ) {
    return null;
  }
  return trimmed;
}

function matchesSingleValidated(
  values: readonly string[],
  expected: unknown,
  pattern: RegExp,
): boolean {
  if (values.length !== 1) return false;
  const actual = values[0];
  if (
    typeof actual !== "string" ||
    actual.length === 0 ||
    !pattern.test(actual)
  ) {
    return false;
  }
  if (
    typeof expected !== "string" ||
    expected.length === 0 ||
    !pattern.test(expected)
  ) {
    return false;
  }
  return actual === expected;
}

function evaluateScopeMatch(
  verdict: Verdict,
  scope: unknown,
): { matched: boolean; reasons: string[] } {
  const reasons: string[] = [];
  if (!isRecord(scope)) {
    return { matched: false, reasons: ["missing_review_version_scope"] };
  }

  if (
    !matchesSingleValidated(
      verdict.provenance.betterAuthCommits,
      scope.betterAuthCommit,
      SAFE_COMMIT,
    )
  ) {
    reasons.push("better_auth_commit_scope_mismatch");
  }

  if (
    !matchesSingleValidated(
      verdict.provenance.repositoryCommits,
      scope.repositoryCommit,
      SAFE_COMMIT,
    )
  ) {
    reasons.push("repository_commit_scope_mismatch");
  }

  if (
    !matchesSingleValidated(
      verdict.provenance.bloodVersions,
      scope.bloodVersion,
      SAFE_VERSION,
    )
  ) {
    reasons.push("blood_version_scope_mismatch");
  }

  if (
    !matchesSingleValidated(
      verdict.provenance.suiteVersions,
      scope.suiteVersion,
      SAFE_VERSION,
    )
  ) {
    reasons.push("suite_version_scope_mismatch");
  }

  if (
    !matchesSingleValidated(
      verdict.provenance.postgresVersions,
      scope.postgresVersion,
      SAFE_POSTGRES_VERSION,
    )
  ) {
    reasons.push("postgres_version_scope_mismatch");
  }

  return { matched: reasons.length === 0, reasons };
}

function isVerdictShapeValid(candidate: unknown): candidate is Verdict {
  if (!isRecord(candidate)) return false;
  if (!isRecord(candidate.testedScope) || !isRecord(candidate.provenance)) {
    return false;
  }
  return (
    typeof candidate.complete === "boolean" &&
    Array.isArray(candidate.gaps) &&
    Array.isArray(candidate.skipped) &&
    Array.isArray(candidate.failed) &&
    Array.isArray(candidate.conflicts) &&
    Array.isArray(candidate.stale) &&
    typeof candidate.testedScope.required === "number" &&
    typeof candidate.testedScope.matched === "number" &&
    Array.isArray(candidate.provenance.betterAuthCommits) &&
    Array.isArray(candidate.provenance.betterAuthVersions) &&
    Array.isArray(candidate.provenance.repositoryCommits) &&
    Array.isArray(candidate.provenance.bloodVersions) &&
    Array.isArray(candidate.provenance.bloodCommits) &&
    Array.isArray(candidate.provenance.suiteVersions) &&
    Array.isArray(candidate.provenance.postgresVersions)
  );
}

function buildDecisionProvenance(verdict: Verdict): DecisionProvenance {
  const published = publishUncovered(verdict);
  return {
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
  };
}

function buildReleaseScope(
  verdict: Verdict,
  kind: ReleaseScopeKind,
): ReleaseScope {
  const withheldCount = Array.isArray(verdict.withheld)
    ? verdict.withheld.length
    : typeof verdict.testedScope.withheld === "number"
      ? verdict.testedScope.withheld
      : 0;
  return {
    kind,
    coveredRows: verdict.testedScope.matched,
    totalRows: verdict.testedScope.required,
    withheldCount,
    gapsCount: verdict.gaps.length,
    skippedCount: verdict.skipped.length,
    failedCount: verdict.failed.length,
    conflictsCount: verdict.conflicts.length,
    staleCount: verdict.stale.length,
    hosts: sanitizeHosts(verdict.testedScope.hosts),
    pairings: sanitizePairings(verdict.testedScope.pairings),
    profiles: sanitizeProfiles(verdict.testedScope.profiles),
  };
}

export function assess(verdict: Verdict, evidence: ReviewEvidence): Decision {
  if (!isVerdictShapeValid(verdict)) {
    return {
      schemaVersion: 1,
      compatibilityComplete: false,
      securityParity: false,
      productionReady: false,
      releaseScope: {
        kind: "blocked",
        coveredRows: 0,
        totalRows: 0,
        withheldCount: 0,
        gapsCount: 0,
        skippedCount: 0,
        failedCount: 0,
        conflictsCount: 0,
        staleCount: 0,
        hosts: [],
        pairings: [],
        profiles: [],
      },
      reviewStatus: {
        specialistReview: "pending",
        cryptoTlsReview: "unaudited_pre_alpha",
        dependencyAudit: "pending",
        reviewer: null,
        reviewDate: null,
        openFindings: 0,
        dispositions: {
          open: 0,
          mitigated: 0,
          accepted: 0,
          resolved: 0,
        },
        scopeMatched: false,
        scopeMismatchReasons: ["malformed_verdict"],
      },
      residualRisks: [
        "Compatibility verdict is malformed; compatibility and security parity cannot be evaluated.",
      ],
      provenance: {
        betterAuthCommit: null,
        betterAuthVersion: null,
        repositoryCommit: null,
        bloodVersion: null,
        bloodCommit: null,
        postgresVersion: null,
        suiteVersion: null,
      },
      blockingReasons: ["malformed_verdict"],
    };
  }

  const compatibilityComplete =
    verdict.complete === true &&
    verdict.testedScope.required > 0 &&
    verdict.testedScope.matched === verdict.testedScope.required &&
    verdict.gaps.length === 0 &&
    verdict.skipped.length === 0 &&
    verdict.failed.length === 0 &&
    verdict.conflicts.length === 0 &&
    verdict.stale.length === 0;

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

  if (!isRecord(evidence)) {
    blockingReasons.push("malformed_review_evidence");
    residualRisks.push(
      "Security review evidence is malformed or missing; security parity and production readiness cannot be claimed.",
    );
    return {
      schemaVersion: 1,
      compatibilityComplete,
      securityParity: false,
      productionReady: false,
      releaseScope: buildReleaseScope(verdict, "blocked"),
      reviewStatus: {
        specialistReview: "pending",
        cryptoTlsReview: "unaudited_pre_alpha",
        dependencyAudit: "pending",
        reviewer: null,
        reviewDate: null,
        openFindings: 0,
        dispositions: {
          open: 0,
          mitigated: 0,
          accepted: 0,
          resolved: 0,
        },
        scopeMatched: false,
        scopeMismatchReasons: ["malformed_review_evidence"],
      },
      residualRisks,
      provenance: buildDecisionProvenance(verdict),
      blockingReasons,
    };
  }

  const specialistReview: SpecialistReviewStatus =
    evidence.specialistReview === "completed" ? "completed" : "pending";
  const cryptoTlsReview: CryptoTlsReviewStatus =
    evidence.cryptoTlsReview === "completed"
      ? "completed"
      : evidence.cryptoTlsReview === "provider_swapped_awslc"
        ? "provider_swapped_awslc"
        : evidence.cryptoTlsReview === "upstream_blood_audit_pending"
          ? "upstream_blood_audit_pending"
          : evidence.cryptoTlsReview === "pending"
            ? "pending"
            : "unaudited_pre_alpha";
  const dependencyAudit: DependencyAuditStatus =
    evidence.dependencyAudit === "completed" ? "completed" : "pending";

  const reviewerInfo = parseReviewer(evidence.reviewer);
  const reviewDate = normalizeReviewDate(evidence.reviewDate);

  const dispositions: Record<FindingDisposition, number> = {
    open: 0,
    mitigated: 0,
    accepted: 0,
    resolved: 0,
  };
  const openFindingRefs: string[] = [];
  const acceptedFindingRefs: string[] = [];
  let malformedFindings = 0;

  const findingsArrayValid = Array.isArray(evidence.findings);
  if (!findingsArrayValid) {
    blockingReasons.push("invalid_findings_list");
    residualRisks.push(
      "Security review evidence is missing a valid findings array; failing closed.",
    );
  } else {
    evidence.findings.forEach((finding: unknown, index: number) => {
      if (!isRecord(finding)) {
        malformedFindings += 1;
        dispositions.open += 1;
        openFindingRefs.push(`malformed-${String(index)}(invalid)`);
        return;
      }

      const idValid =
        typeof finding.id === "string" && SAFE_FINDING_ID.test(finding.id);
      const severityValid =
        typeof finding.severity === "string" &&
        VALID_SEVERITIES.has(finding.severity as FindingSeverity);
      const summaryValid =
        typeof finding.summary === "string" &&
        finding.summary.trim().length > 0;
      const dispositionValid =
        typeof finding.disposition === "string" &&
        VALID_DISPOSITIONS.has(finding.disposition as FindingDisposition);

      if (!idValid || !severityValid || !summaryValid || !dispositionValid) {
        malformedFindings += 1;
        dispositions.open += 1;
        openFindingRefs.push(`malformed-${String(index)}(invalid)`);
        return;
      }

      const safeId = finding.id as string;
      const safeSeverity = finding.severity as FindingSeverity;
      const disposition = finding.disposition as FindingDisposition;

      dispositions[disposition] += 1;
      if (disposition === "open") {
        openFindingRefs.push(`${safeId}(${safeSeverity})`);
      } else if (disposition === "accepted") {
        acceptedFindingRefs.push(`${safeId}(${safeSeverity})`);
      }
    });
  }

  const openFindings = dispositions.open;
  const scopeCheck = evaluateScopeMatch(verdict, evidence.versionScope);
  const hasValidReviewerAttestation =
    specialistReview === "completed" &&
    reviewerInfo.valid &&
    reviewDate !== null;

  const cryptoTlsSatisfied =
    cryptoTlsReview === "completed" ||
    cryptoTlsReview === "provider_swapped_awslc";

  if (!cryptoTlsSatisfied) {
    blockingReasons.push(`crypto_tls_review_${cryptoTlsReview}`);
    residualRisks.push(
      "Blood 0.0.28 standard-library cryptography and TLS remain unaudited pre-alpha by default (upstream Blood stdlib audit is owned by the Blood maintainers); downstream consumers may swap crypto.Unaudited/tls.Unaudited for crypto.awslc/tls.awslc at main() via Blood DI, while pure-Blood auth codecs require independent specialist review.",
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
      "Specialist security review record is missing a valid reviewer identifier or valid ISO-8601 calendar review date.",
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

  if (malformedFindings > 0) {
    blockingReasons.push("malformed_security_finding");
    residualRisks.push(
      `${String(malformedFindings)} malformed security finding entry(ies) failed schema validation and are treated as unresolved open findings.`,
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
    cryptoTlsSatisfied &&
    dependencyAudit === "completed" &&
    findingsArrayValid &&
    malformedFindings === 0 &&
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
    !findingsArrayValid ||
    malformedFindings > 0 ||
    openFindings > 0
  ) {
    kind = "blocked";
  } else {
    kind = "partial";
  }

  return {
    schemaVersion: 1,
    compatibilityComplete,
    securityParity,
    productionReady,
    releaseScope: buildReleaseScope(verdict, kind),
    reviewStatus: {
      specialistReview,
      cryptoTlsReview,
      dependencyAudit,
      reviewer: reviewerInfo.display,
      reviewDate,
      openFindings,
      dispositions,
      scopeMatched: scopeCheck.matched,
      scopeMismatchReasons: scopeCheck.reasons,
    },
    residualRisks,
    provenance: buildDecisionProvenance(verdict),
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

function requireArgValue(
  argv: readonly string[],
  index: number,
  flag: string,
): string {
  const value = argv[index + 1];
  if (value === undefined || value.length === 0) {
    throw new Error(`Missing value for ${flag}`);
  }
  return value;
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

async function loadEvidenceFile(path: string): Promise<ReviewEvidence> {
  let rawText: string;
  try {
    rawText = await readFile(path, "utf8");
  } catch {
    throw new Error("failed to read review evidence file");
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    throw new Error("invalid JSON in review evidence file");
  }
  if (!isRecord(parsed)) {
    throw new Error("review evidence file must contain a JSON object");
  }
  return parsed as unknown as ReviewEvidence;
}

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
    if (arg === "--inventory") {
      inventoryPath = resolve(requireArgValue(argv, i, arg));
      i += 1;
    } else if (arg === "--interactions") {
      interactionsPath = resolve(requireArgValue(argv, i, arg));
      i += 1;
    } else if (arg === "--matrix") {
      matrixPath = resolve(requireArgValue(argv, i, arg));
      i += 1;
    } else if (arg === "--reports" || arg === "--reports-dir") {
      reportsDir = resolve(requireArgValue(argv, i, arg));
      i += 1;
    } else if (arg === "--evidence") {
      evidencePath = resolve(requireArgValue(argv, i, arg));
      i += 1;
    } else if (arg === "--out") {
      outPath = resolve(requireArgValue(argv, i, arg));
      i += 1;
    } else if (arg === "--repository-commit") {
      expected.repositoryCommit = requireArgValue(argv, i, arg);
      hasExpected = true;
      i += 1;
    } else if (arg === "--blood-version") {
      expected.bloodVersion = requireArgValue(argv, i, arg);
      hasExpected = true;
      i += 1;
    } else if (arg === "--blood-commit") {
      expected.bloodCommit = requireArgValue(argv, i, arg);
      hasExpected = true;
      i += 1;
    } else if (arg === "--postgres-version") {
      expected.postgresVersion = requireArgValue(argv, i, arg);
      hasExpected = true;
      i += 1;
    } else if (arg === "--suite-version") {
      expected.suiteVersion = requireArgValue(argv, i, arg);
      hasExpected = true;
      i += 1;
    } else if (arg === "--require-hosts") {
      expected.requireHosts = parseRequireHostsArg(
        requireArgValue(argv, i, arg),
      );
      hasExpected = true;
      i += 1;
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
  const withheld = withheldCases(inventory);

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
      ? await loadEvidenceFile(evidencePath)
      : defaultPendingEvidence();

  const verdict = qualify(
    required,
    reports,
    hasExpected ? expected : undefined,
    withheld,
  );
  const decision = assess(verdict, evidence);
  const published = publishUncovered(verdict);

  const coveredMatrixRows = Array.isArray(matrix.rows)
    ? matrix.rows.filter((row) => row.status === "covered").length
    : 0;
  const withheldMatrixRows = Array.isArray(matrix.rows)
    ? matrix.rows.filter((row) => row.status === "withheld").length
    : 0;
  const uncoveredMatrixRows = Array.isArray(matrix.rows)
    ? matrix.rows.filter((row) => row.status === "uncovered").length
    : 0;
  const totalInventoryRows = inventory.rows.length;

  const qualificationReport: QualificationReport = {
    schemaVersion: 1,
    decision,
    baseline: {
      betterAuthVersion: sanitizeBaselineValue(
        interactions.betterAuth.version,
        SAFE_VERSION,
        "<redacted>",
      ),
      betterAuthCommit: sanitizeBaselineValue(
        interactions.betterAuth.commit,
        SAFE_COMMIT,
        "<redacted>",
      ),
      suiteVersion: sanitizeBaselineValue(
        interactions.suiteVersion,
        SAFE_VERSION,
        "<redacted>",
      ),
      bloodToolchain: sanitizeBaselineValue(
        "0.0.28",
        SAFE_VERSION,
        "<redacted>",
      ),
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
      withheldMatrixRows,
      uncoveredMatrixRows,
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
  try {
    await runCli(process.argv.slice(2));
  } catch (error) {
    const message =
      error instanceof Error ? error.message : "release qualification failed";
    process.stderr.write(`qualify: ${message}\n`);
    process.exitCode = 1;
  }
}
