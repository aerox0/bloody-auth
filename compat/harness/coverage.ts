import { readFileSync } from "node:fs";
import { mkdir, readdir, readFile, writeFile } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import type { Inventory } from "./inventory.js";
import type {
  CaseKey,
  CaseOutcome,
  HostMode,
  PairingLabel,
  PublicReport,
} from "./report.js";

const COMPAT_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const DEFAULT_INTERACTIONS_PATH = resolve(
  COMPAT_ROOT,
  "contracts/interactions.json",
);

export type InteractionPairEntry = {
  id: string;
  left: string;
  right: string;
  path: string;
  summary: string;
};

export type NamedScenarioEntry = {
  id: string;
  feature: string;
  path: string;
  summary: string;
};

export type InteractionsContract = {
  schemaVersion: 1;
  suiteVersion: string;
  betterAuth: {
    version: string;
    commit: string;
  };
  cacheMatrix: {
    strategies: readonly string[];
    deferredRefresh: readonly string[];
    validity: readonly string[];
    issuers: readonly string[];
    readKinds: readonly string[];
  };
  idAndNaming: {
    idStrategies: readonly string[];
    schemaNamings: readonly string[];
  };
  hosts: readonly ("embedded" | "standalone")[];
  interactingPairs: readonly InteractionPairEntry[];
  rejectionPairs: readonly InteractionPairEntry[];
  mixedRaces: readonly NamedScenarioEntry[];
  regressions: readonly NamedScenarioEntry[];
};

export type ExpectedProvenance = {
  betterAuthCommit?: string;
  betterAuthVersion?: string;
  betterAuthLockfileSha256?: string;
  repositoryCommit?: string;
  bloodVersion?: string;
  bloodCommit?: string;
  suiteVersion?: string;
  postgresVersion?: string;
  requireHosts?: readonly ("embedded" | "standalone")[];
};

export type Conflict = {
  key: CaseKey;
  outcomes: CaseOutcome[];
  profileIds: string[];
  required?: boolean;
};

export type StaleReasonCode =
  | "empty_required_set"
  | "empty_reports"
  | "invalid_report_schema"
  | "pin_commit_mismatch"
  | "pin_version_mismatch"
  | "pin_sdk_mismatch"
  | "pin_node_mismatch"
  | "outcome_count_mismatch"
  | "stale_better_auth_commit"
  | "stale_better_auth_version"
  | "stale_better_auth_lockfile"
  | "mismatched_better_auth_commit"
  | "mismatched_better_auth_lockfile"
  | "mismatched_node_version"
  | "stale_repository_commit"
  | "mismatched_repository_commit"
  | "stale_blood_version"
  | "mismatched_blood_version"
  | "stale_blood_commit"
  | "mismatched_blood_commit"
  | "missing_suite_version"
  | "stale_suite_version"
  | "mismatched_suite_version"
  | "stale_postgres_version"
  | "mismatched_postgres_version"
  | "missing_host_evidence"
  | "withheld_case_claimed_matched";

export type StaleReason = {
  code: StaleReasonCode;
  detail: string;
  profileIds: string[];
};

export type ScopeBucket = {
  required: number;
  matched: number;
  uncovered: number;
};

export type TestedScope = {
  required: number;
  matched: number;
  gaps: number;
  skipped: number;
  failed: number;
  conflicts: number;
  withheld: number;
  features: Record<string, ScopeBucket>;
  modes: Record<string, ScopeBucket>;
  hosts: HostMode[];
  pairings: PairingLabel[];
  profiles: string[];
};

export type ProvenanceSummary = {
  betterAuthCommits: string[];
  betterAuthVersions: string[];
  repositoryCommits: string[];
  bloodVersions: string[];
  bloodCommits: string[];
  suiteVersions: string[];
  postgresVersions: string[];
};

export type Verdict = {
  complete: boolean;
  gaps: CaseKey[];
  skipped: CaseKey[];
  conflicts: Conflict[];
  failed: CaseKey[];
  stale: StaleReason[];
  withheld: CaseKey[];
  testedScope: TestedScope;
  provenance: ProvenanceSummary;
};

export type PublishedUncoveredReport = {
  schemaVersion: 1;
  complete: boolean;
  provenance: ProvenanceSummary;
  summary: {
    required: number;
    matched: number;
    gaps: number;
    skipped: number;
    failed: number;
    conflicts: number;
    stale: number;
    withheld: number;
  };
  withheld: CaseKey[];
  uncovered: {
    gaps: CaseKey[];
    skipped: CaseKey[];
    failed: CaseKey[];
    conflicts: Conflict[];
    stale: Array<{
      code: StaleReasonCode;
      profileIds: string[];
    }>;
  };
};

const VALID_OUTCOMES = new Set<CaseOutcome>([
  "match",
  "difference",
  "error",
  "skipped",
]);

const VALID_HOSTS = new Set<HostMode>(["upstream", "embedded", "standalone"]);

const VALID_PAIRINGS = new Set<PairingLabel>([
  "upstream/upstream",
  "blood/blood:embedded",
  "blood/blood:standalone",
  "upstream/blood:embedded",
  "upstream/blood:standalone",
  "blood/upstream:embedded",
  "blood/upstream:standalone",
]);

const ALLOWED_PUBLISHED_VISIBILITIES = new Set([
  "public",
  "server-only",
  "internal",
  "private",
  "client",
  "package",
  "option",
  "provider",
  "preset",
  "security-test",
]);

const ALLOWED_PUBLISHED_METHODS = new Set([
  "",
  "GET",
  "POST",
  "PUT",
  "PATCH",
  "DELETE",
  "HEAD",
  "OPTIONS",
  "MATRIX",
  "PAIR",
  "REJECT",
  "RACE",
  "HOST",
  "REGRESSION",
]);

const ALLOWED_PUBLISHED_MODES = new Set([
  "http",
  "library",
  "provider",
  "preset",
  "option",
  "allowed-value",
  "package",
  "package-subpath",
  "package-export",
  "plugin-export",
  "client-plugin-export",
  "security-test",
  "cache-matrix",
  "cache-matrix-base",
  "id-naming",
  "interacting-pair",
  "rejection-pair",
  "mixed-race",
  "host-mode",
  "regression",
]);

const SAFE_COMMIT = /^[0-9a-f]{7,64}$/i;
const SAFE_VERSION = /^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$/;
const SAFE_POSTGRES_VERSION =
  /^\d+(?:\.\d+)*(?:\s+\([A-Za-z0-9._+-]+(?:\s+[A-Za-z0-9._~+-]+)*\))?$/;
const SAFE_PROFILE_ID = /^[A-Za-z0-9._-]{1,64}$/;

let cachedInteractions: InteractionsContract | null = null;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0;
}

const CASE_KEY_FIELDS = [
  "feature",
  "operation",
  "visibility",
  "method",
  "path",
  "mode",
] as const;

function isValidCaseKey(value: unknown): value is CaseKey {
  if (!isRecord(value)) return false;
  return (
    typeof value.feature === "string" &&
    typeof value.operation === "string" &&
    typeof value.visibility === "string" &&
    typeof value.method === "string" &&
    typeof value.path === "string" &&
    typeof value.mode === "string"
  );
}

function isCleanCaseKey(value: unknown): value is CaseKey {
  if (!isValidCaseKey(value)) return false;
  const keys = Object.keys(value);
  if (keys.length !== CASE_KEY_FIELDS.length) return false;
  for (const field of CASE_KEY_FIELDS) {
    if (!Object.prototype.hasOwnProperty.call(value, field)) return false;
  }
  return true;
}

function assertStringArray(
  value: unknown,
  label: string,
): readonly string[] {
  if (
    !Array.isArray(value) ||
    value.length === 0 ||
    value.some((item) => typeof item !== "string" || item.length === 0)
  ) {
    throw new TypeError(`${label} must be a non-empty string array`);
  }
  const unique = new Set(value);
  if (unique.size !== value.length) {
    throw new TypeError(`${label} contains duplicate entries`);
  }
  return value as readonly string[];
}

function validateInteractionsContract(raw: unknown): InteractionsContract {
  if (!isRecord(raw) || raw.schemaVersion !== 1) {
    throw new TypeError("interactions contract requires schemaVersion 1");
  }
  if (
    typeof raw.suiteVersion !== "string" ||
    !SAFE_VERSION.test(raw.suiteVersion)
  ) {
    throw new TypeError("interactions contract requires a valid suiteVersion");
  }
  if (
    !isRecord(raw.betterAuth) ||
    typeof raw.betterAuth.version !== "string" ||
    typeof raw.betterAuth.commit !== "string" ||
    !/^[0-9a-f]{40}$/.test(raw.betterAuth.commit)
  ) {
    throw new TypeError("interactions contract requires pinned betterAuth metadata");
  }
  if (!isRecord(raw.cacheMatrix)) {
    throw new TypeError("interactions contract requires cacheMatrix");
  }
  assertStringArray(raw.cacheMatrix.strategies, "cacheMatrix.strategies");
  assertStringArray(
    raw.cacheMatrix.deferredRefresh,
    "cacheMatrix.deferredRefresh",
  );
  assertStringArray(raw.cacheMatrix.validity, "cacheMatrix.validity");
  assertStringArray(raw.cacheMatrix.issuers, "cacheMatrix.issuers");
  assertStringArray(raw.cacheMatrix.readKinds, "cacheMatrix.readKinds");

  if (!isRecord(raw.idAndNaming)) {
    throw new TypeError("interactions contract requires idAndNaming");
  }
  assertStringArray(
    raw.idAndNaming.idStrategies,
    "idAndNaming.idStrategies",
  );
  assertStringArray(
    raw.idAndNaming.schemaNamings,
    "idAndNaming.schemaNamings",
  );

  const hosts = assertStringArray(raw.hosts, "hosts");
  for (const host of hosts) {
    if (host !== "embedded" && host !== "standalone") {
      throw new TypeError(`unsupported host in interactions contract: ${host}`);
    }
  }

  const validatePairList = (
    list: unknown,
    label: string,
  ): readonly InteractionPairEntry[] => {
    if (!Array.isArray(list) || list.length === 0) {
      throw new TypeError(`${label} must be a non-empty array`);
    }
    const seen = new Set<string>();
    for (const item of list) {
      if (
        !isRecord(item) ||
        typeof item.id !== "string" ||
        typeof item.left !== "string" ||
        typeof item.right !== "string" ||
        typeof item.path !== "string" ||
        typeof item.summary !== "string"
      ) {
        throw new TypeError(`${label} entry is malformed`);
      }
      if (seen.has(item.id)) {
        throw new TypeError(`${label} has duplicate id ${item.id}`);
      }
      seen.add(item.id);
    }
    return list as readonly InteractionPairEntry[];
  };

  const validateScenarioList = (
    list: unknown,
    label: string,
  ): readonly NamedScenarioEntry[] => {
    if (!Array.isArray(list) || list.length === 0) {
      throw new TypeError(`${label} must be a non-empty array`);
    }
    const seen = new Set<string>();
    for (const item of list) {
      if (
        !isRecord(item) ||
        typeof item.id !== "string" ||
        typeof item.feature !== "string" ||
        typeof item.path !== "string" ||
        typeof item.summary !== "string"
      ) {
        throw new TypeError(`${label} entry is malformed`);
      }
      if (seen.has(item.id)) {
        throw new TypeError(`${label} has duplicate id ${item.id}`);
      }
      seen.add(item.id);
    }
    return list as readonly NamedScenarioEntry[];
  };

  validatePairList(raw.interactingPairs, "interactingPairs");
  validatePairList(raw.rejectionPairs, "rejectionPairs");
  validateScenarioList(raw.mixedRaces, "mixedRaces");
  validateScenarioList(raw.regressions, "regressions");

  return raw as unknown as InteractionsContract;
}

export function loadInteractions(
  path: string = DEFAULT_INTERACTIONS_PATH,
): InteractionsContract {
  if (path === DEFAULT_INTERACTIONS_PATH && cachedInteractions !== null) {
    return cachedInteractions;
  }
  const parsed: unknown = JSON.parse(readFileSync(path, "utf8"));
  const validated = validateInteractionsContract(parsed);
  if (path === DEFAULT_INTERACTIONS_PATH) {
    cachedInteractions = validated;
  }
  return validated;
}

export function sanitizeCaseKey(key: CaseKey): CaseKey {
  if (!isValidCaseKey(key)) {
    throw new TypeError("case key must be an object with string fields");
  }
  return {
    feature: key.feature,
    operation: key.operation,
    visibility: key.visibility,
    method: key.method,
    path: key.path,
    mode: key.mode,
  };
}

export function caseKeyId(key: CaseKey): string {
  const clean = sanitizeCaseKey(key);
  return JSON.stringify([
    clean.feature,
    clean.operation,
    clean.visibility,
    clean.method,
    clean.path,
    clean.mode,
  ]);
}

export function cacheBaseCases(
  interactions: InteractionsContract = loadInteractions(),
): CaseKey[] {
  const { strategies, deferredRefresh, validity, issuers } =
    interactions.cacheMatrix;
  const out: CaseKey[] = [];
  for (const strategy of strategies) {
    for (const deferred of deferredRefresh) {
      for (const state of validity) {
        for (const issuer of issuers) {
          out.push({
            feature: "session-cache",
            operation: `cache:${strategy}:defer_${deferred}:validity_${state}:issuer_${issuer}`,
            visibility: "public",
            method: "GET",
            path: "/get-session",
            mode: "cache-matrix-base",
          });
        }
      }
    }
  }
  return out;
}

export function cachePermutations(
  interactions: InteractionsContract = loadInteractions(),
): string[] {
  return cacheBaseCases(interactions).map(caseKeyId);
}

export function cacheReadCases(
  interactions: InteractionsContract = loadInteractions(),
): CaseKey[] {
  const { strategies, deferredRefresh, validity, issuers, readKinds } =
    interactions.cacheMatrix;
  const out: CaseKey[] = [];
  for (const strategy of strategies) {
    for (const deferred of deferredRefresh) {
      for (const state of validity) {
        for (const issuer of issuers) {
          for (const readKind of readKinds) {
            out.push({
              feature: "session-cache",
              operation: `cache:${strategy}:defer_${deferred}:validity_${state}:issuer_${issuer}:${readKind}`,
              visibility: "public",
              method: readKind === "sensitive" ? "POST" : "GET",
              path:
                readKind === "sensitive"
                  ? "/revoke-sessions"
                  : "/get-session",
              mode: "cache-matrix",
            });
          }
        }
      }
    }
  }
  return out;
}

export function withheldCases(inventory: Inventory): CaseKey[] {
  if (!isRecord(inventory) || !Array.isArray(inventory.rows)) {
    throw new TypeError("withheldCases requires a valid Inventory");
  }
  const cases: CaseKey[] = [];
  const seen = new Set<string>();
  for (const row of inventory.rows) {
    if (row.status !== "withheld") continue;
    const clean = sanitizeCaseKey({
      feature: row.feature,
      operation: row.operation,
      visibility: row.visibility,
      method: row.method,
      path: row.path,
      mode: row.mode,
    });
    const id = caseKeyId(clean);
    if (seen.has(id)) {
      throw new Error(`Duplicate withheld case key: ${id}`);
    }
    seen.add(id);
    cases.push(clean);
  }
  return cases;
}

export function requiredCases(
  inventory: Inventory,
  interactions: InteractionsContract = loadInteractions(),
): CaseKey[] {
  if (!isRecord(inventory) || !Array.isArray(inventory.rows)) {
    throw new TypeError("requiredCases requires a valid Inventory");
  }
  const cases: CaseKey[] = [];
  const seen = new Set<string>();

  const pushUnique = (key: CaseKey): void => {
    const clean = sanitizeCaseKey(key);
    const id = caseKeyId(clean);
    if (seen.has(id)) {
      throw new Error(`Duplicate required case key: ${id}`);
    }
    seen.add(id);
    cases.push(clean);
  };

  for (const row of inventory.rows) {
    if (row.status === "withheld") continue;
    pushUnique({
      feature: row.feature,
      operation: row.operation,
      visibility: row.visibility,
      method: row.method,
      path: row.path,
      mode: row.mode,
    });
  }

  for (const cacheCase of cacheReadCases(interactions)) {
    pushUnique(cacheCase);
  }

  for (const idStrategy of interactions.idAndNaming.idStrategies) {
    for (const schemaNaming of interactions.idAndNaming.schemaNamings) {
      pushUnique({
        feature: "schema-mapping",
        operation: `id_naming:${idStrategy}:${schemaNaming}`,
        visibility: "public",
        method: "MATRIX",
        path: "/schema-mapping",
        mode: "id-naming",
      });
    }
  }

  for (const pair of interactions.interactingPairs) {
    pushUnique({
      feature: "interaction",
      operation: pair.id,
      visibility: "public",
      method: "PAIR",
      path: pair.path,
      mode: "interacting-pair",
    });
  }

  for (const pair of interactions.rejectionPairs) {
    pushUnique({
      feature: "rejection",
      operation: pair.id,
      visibility: "public",
      method: "REJECT",
      path: pair.path,
      mode: "rejection-pair",
    });
  }

  for (const race of interactions.mixedRaces) {
    pushUnique({
      feature: "mixed-race",
      operation: race.id,
      visibility: "public",
      method: "RACE",
      path: race.path,
      mode: "mixed-race",
    });
  }

  for (const host of interactions.hosts) {
    pushUnique({
      feature: "host-mode",
      operation: `host:${host}`,
      visibility: "public",
      method: "HOST",
      path: "/ok",
      mode: "host-mode",
    });
  }

  for (const regression of interactions.regressions) {
    pushUnique({
      feature: "regression",
      operation: regression.id,
      visibility: "public",
      method: "REGRESSION",
      path: regression.path,
      mode: "regression",
    });
  }

  return cases;
}

type Observation = {
  key: CaseKey;
  outcome: CaseOutcome;
  profileId: string;
  lyingMatch: boolean;
  host?: HostMode;
  pairing?: PairingLabel;
};

function sortedUnique(values: Iterable<string>): string[] {
  return [...new Set(values)].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

function sanitizePublishedValue(
  value: string,
  pattern: RegExp,
  placeholder: string,
): string {
  return pattern.test(value) ? value : placeholder;
}

function sanitizeExtraConflictKey(key: CaseKey): CaseKey {
  const clean = sanitizeCaseKey(key);
  return {
    feature: "<redacted-extra-key>",
    operation: "<redacted-extra-key>",
    visibility: ALLOWED_PUBLISHED_VISIBILITIES.has(clean.visibility)
      ? clean.visibility
      : "<redacted-extra-key>",
    method: ALLOWED_PUBLISHED_METHODS.has(clean.method)
      ? clean.method
      : "<redacted-extra-key>",
    path: "<redacted-extra-key>",
    mode: ALLOWED_PUBLISHED_MODES.has(clean.mode)
      ? clean.mode
      : "<redacted-extra-key>",
  };
}

function isValidPublicReportShape(candidate: unknown): candidate is PublicReport {
  if (!isRecord(candidate)) return false;
  if (candidate.schemaVersion !== 1) return false;
  if (!isNonEmptyString(candidate.profileId)) {
    return false;
  }
  if (
    !isRecord(candidate.commits) ||
    !isNonEmptyString(candidate.commits.betterAuth) ||
    !isNonEmptyString(candidate.commits.repository) ||
    // Blood 0.0.25 stage-1 archives may omit `#commit`, so "" is allowed.
    typeof candidate.commits.blood !== "string"
  ) {
    return false;
  }
  if (
    !isRecord(candidate.versions) ||
    !isNonEmptyString(candidate.versions.node) ||
    !isNonEmptyString(candidate.versions.sdk) ||
    !isNonEmptyString(candidate.versions.betterAuth) ||
    !isNonEmptyString(candidate.versions.blood) ||
    !isNonEmptyString(candidate.versions.postgres)
  ) {
    return false;
  }
  if (
    !isRecord(candidate.pins) ||
    !isRecord(candidate.pins.betterAuth) ||
    !isNonEmptyString(candidate.pins.betterAuth.commit) ||
    !isNonEmptyString(candidate.pins.betterAuth.version) ||
    !isNonEmptyString(candidate.pins.betterAuth.lockfileSha256) ||
    !isNonEmptyString(candidate.pins.betterAuth.nodeVersion) ||
    !isNonEmptyString(candidate.pins.betterAuth.sdkVersion)
  ) {
    return false;
  }
  if (!Array.isArray(candidate.cases)) return false;
  if (
    !isRecord(candidate.outcomes) ||
    typeof candidate.outcomes.total !== "number" ||
    typeof candidate.outcomes.match !== "number" ||
    typeof candidate.outcomes.difference !== "number" ||
    typeof candidate.outcomes.error !== "number"
  ) {
    return false;
  }
  if (
    candidate.outcomes.skipped !== undefined &&
    typeof candidate.outcomes.skipped !== "number"
  ) {
    return false;
  }
  if (
    candidate.suiteVersion !== undefined &&
    typeof candidate.suiteVersion !== "string"
  ) {
    return false;
  }
  return true;
}

export function qualify(
  required: readonly CaseKey[],
  reports: readonly PublicReport[],
  expectedProvenance?: ExpectedProvenance,
  withheld: readonly CaseKey[] = [],
): Verdict {
  const interactions = loadInteractions();
  const stale: StaleReason[] = [];
  const observations = new Map<string, Observation[]>();
  const observedHosts = new Set<HostMode>();
  const observedPairings = new Set<PairingLabel>();
  const observedProfiles = new Set<string>();

  const betterAuthCommits = new Set<string>();
  const betterAuthVersions = new Set<string>();
  const betterAuthLockfiles = new Set<string>();
  const nodeVersions = new Set<string>();
  const repositoryCommits = new Set<string>();
  const bloodVersions = new Set<string>();
  const bloodCommits = new Set<string>();
  const suiteVersions = new Set<string>();
  const postgresVersions = new Set<string>();

  const expectedBetterAuthCommit =
    expectedProvenance?.betterAuthCommit ?? interactions.betterAuth.commit;
  const expectedBetterAuthVersion =
    expectedProvenance?.betterAuthVersion ?? interactions.betterAuth.version;
  const expectedSuiteVersion =
    expectedProvenance?.suiteVersion ?? interactions.suiteVersion;

  if (required.length === 0) {
    stale.push({
      code: "empty_required_set",
      detail: "required case list is empty",
      profileIds: [],
    });
  }
  if (reports.length === 0) {
    stale.push({
      code: "empty_reports",
      detail: "no reports supplied",
      profileIds: [],
    });
  }

  let reportsWithSuiteVersion = 0;
  let reportsWithoutSuiteVersion = 0;

  reports.forEach((rawReport, index) => {
    if (!isValidPublicReportShape(rawReport)) {
      stale.push({
        code: "invalid_report_schema",
        detail: `report[${String(index)}] does not match PublicReport schemaVersion 1`,
        profileIds: [`report-${String(index)}`],
      });
      return;
    }

    const profileId = rawReport.profileId;
    observedProfiles.add(profileId);
    betterAuthCommits.add(rawReport.commits.betterAuth);
    betterAuthVersions.add(rawReport.versions.betterAuth);
    betterAuthLockfiles.add(rawReport.pins.betterAuth.lockfileSha256);
    nodeVersions.add(rawReport.versions.node);
    repositoryCommits.add(rawReport.commits.repository);
    bloodVersions.add(rawReport.versions.blood);
    bloodCommits.add(rawReport.commits.blood);
    postgresVersions.add(rawReport.versions.postgres);

    let reportHost: HostMode | undefined;
    if (rawReport.host !== undefined) {
      if (VALID_HOSTS.has(rawReport.host)) {
        reportHost = rawReport.host;
        observedHosts.add(rawReport.host);
      } else {
        stale.push({
          code: "invalid_report_schema",
          detail: "report contains unrecognized host value",
          profileIds: [profileId],
        });
      }
    }
    if (rawReport.pairing !== undefined) {
      if (VALID_PAIRINGS.has(rawReport.pairing)) {
        observedPairings.add(rawReport.pairing);
      } else {
        stale.push({
          code: "invalid_report_schema",
          detail: "report contains unrecognized pairing value",
          profileIds: [profileId],
        });
      }
    }

    if (rawReport.commits.betterAuth !== rawReport.pins.betterAuth.commit) {
      stale.push({
        code: "pin_commit_mismatch",
        detail: "report commits.betterAuth disagrees with pins.betterAuth.commit",
        profileIds: [profileId],
      });
    }
    if (rawReport.versions.betterAuth !== rawReport.pins.betterAuth.version) {
      stale.push({
        code: "pin_version_mismatch",
        detail: "report versions.betterAuth disagrees with pins.betterAuth.version",
        profileIds: [profileId],
      });
    }
    if (rawReport.versions.sdk !== rawReport.pins.betterAuth.sdkVersion) {
      stale.push({
        code: "pin_sdk_mismatch",
        detail: "report versions.sdk disagrees with pins.betterAuth.sdkVersion",
        profileIds: [profileId],
      });
    }
    if (rawReport.versions.node !== rawReport.pins.betterAuth.nodeVersion) {
      stale.push({
        code: "pin_node_mismatch",
        detail: "report versions.node disagrees with pins.betterAuth.nodeVersion",
        profileIds: [profileId],
      });
    }

    if (rawReport.commits.betterAuth !== expectedBetterAuthCommit) {
      stale.push({
        code: "stale_better_auth_commit",
        detail: "report Better Auth commit does not match expected pin",
        profileIds: [profileId],
      });
    }
    if (rawReport.versions.betterAuth !== expectedBetterAuthVersion) {
      stale.push({
        code: "stale_better_auth_version",
        detail: "report Better Auth version does not match expected pin",
        profileIds: [profileId],
      });
    }
    if (
      expectedProvenance?.betterAuthLockfileSha256 !== undefined &&
      rawReport.pins.betterAuth.lockfileSha256 !==
        expectedProvenance.betterAuthLockfileSha256
    ) {
      stale.push({
        code: "stale_better_auth_lockfile",
        detail: "report Better Auth lockfileSha256 does not match expected pin",
        profileIds: [profileId],
      });
    }
    if (
      expectedProvenance?.repositoryCommit !== undefined &&
      rawReport.commits.repository !== expectedProvenance.repositoryCommit
    ) {
      stale.push({
        code: "stale_repository_commit",
        detail: "report repository commit does not match expected commit",
        profileIds: [profileId],
      });
    }
    if (
      expectedProvenance?.bloodVersion !== undefined &&
      rawReport.versions.blood !== expectedProvenance.bloodVersion
    ) {
      stale.push({
        code: "stale_blood_version",
        detail: "report Blood version does not match expected version",
        profileIds: [profileId],
      });
    }
    if (
      expectedProvenance?.bloodCommit !== undefined &&
      rawReport.commits.blood !== expectedProvenance.bloodCommit
    ) {
      stale.push({
        code: "stale_blood_commit",
        detail: "report Blood commit does not match expected commit",
        profileIds: [profileId],
      });
    }
    if (
      rawReport.suiteVersion === undefined ||
      rawReport.suiteVersion.trim().length === 0
    ) {
      reportsWithoutSuiteVersion += 1;
      stale.push({
        code: "missing_suite_version",
        detail: "report is missing required suiteVersion binding",
        profileIds: [profileId],
      });
    } else {
      reportsWithSuiteVersion += 1;
      suiteVersions.add(rawReport.suiteVersion);
      if (rawReport.suiteVersion !== expectedSuiteVersion) {
        stale.push({
          code: "stale_suite_version",
          detail: "report suiteVersion does not match expected suiteVersion",
          profileIds: [profileId],
        });
      }
    }
    if (
      expectedProvenance?.postgresVersion !== undefined &&
      rawReport.versions.postgres !== expectedProvenance.postgresVersion
    ) {
      stale.push({
        code: "stale_postgres_version",
        detail: "report PostgreSQL version does not match expected version",
        profileIds: [profileId],
      });
    }

    let matchCount = 0;
    let diffCount = 0;
    let errorCount = 0;
    let skipCount = 0;
    let recordedInvalidCaseSchema = false;
    const markInvalidCaseSchema = (detail: string): void => {
      if (recordedInvalidCaseSchema) return;
      recordedInvalidCaseSchema = true;
      stale.push({
        code: "invalid_report_schema",
        detail,
        profileIds: [profileId],
      });
    };

    for (const rawCase of rawReport.cases as readonly unknown[]) {
      if (!isRecord(rawCase) || !isValidCaseKey(rawCase.key)) {
        markInvalidCaseSchema("report contains malformed case entry");
        continue;
      }
      const cleanKey = sanitizeCaseKey(rawCase.key);
      const id = caseKeyId(cleanKey);

      const rawOutcome = rawCase.outcome;
      const validOutcome =
        typeof rawOutcome === "string" &&
        VALID_OUTCOMES.has(rawOutcome as CaseOutcome);
      if (!validOutcome) {
        markInvalidCaseSchema("report case contains unrecognized outcome");
      }
      const outcome: CaseOutcome = validOutcome
        ? (rawOutcome as CaseOutcome)
        : "error";

      const differences = Array.isArray(rawCase.differences)
        ? rawCase.differences
        : null;
      if (differences === null) {
        markInvalidCaseSchema("report case is missing differences array");
      }
      const hasValidError =
        rawCase.error === null || typeof rawCase.error === "string";
      if (!hasValidError) {
        markInvalidCaseSchema("report case has invalid error field");
      }

      const lyingMatch =
        !validOutcome ||
        (outcome === "match" &&
          (differences === null ||
            differences.length > 0 ||
            rawCase.error !== null));

      if (outcome === "match") matchCount += 1;
      else if (outcome === "difference") diffCount += 1;
      else if (outcome === "skipped") skipCount += 1;
      else errorCount += 1;

      let caseHost: HostMode | undefined;
      if (rawCase.host !== undefined) {
        if (
          typeof rawCase.host === "string" &&
          VALID_HOSTS.has(rawCase.host as HostMode)
        ) {
          caseHost = rawCase.host as HostMode;
          observedHosts.add(caseHost);
        } else {
          markInvalidCaseSchema("report case contains unrecognized host");
        }
      }

      let casePairing: PairingLabel | undefined;
      if (rawCase.pairing !== undefined) {
        if (
          typeof rawCase.pairing === "string" &&
          VALID_PAIRINGS.has(rawCase.pairing as PairingLabel)
        ) {
          casePairing = rawCase.pairing as PairingLabel;
          observedPairings.add(casePairing);
        } else {
          markInvalidCaseSchema("report case contains unrecognized pairing");
        }
      }

      const effectiveHost = caseHost ?? reportHost;
      const obs: Observation = {
        key: cleanKey,
        outcome,
        profileId,
        lyingMatch,
      };
      if (effectiveHost !== undefined) {
        obs.host = effectiveHost;
      }
      if (casePairing !== undefined) {
        obs.pairing = casePairing;
      }

      const list = observations.get(id);
      if (list) {
        list.push(obs);
      } else {
        observations.set(id, [obs]);
      }
    }

    const declaredSkipped = rawReport.outcomes.skipped ?? 0;
    if (
      rawReport.outcomes.total !== rawReport.cases.length ||
      rawReport.outcomes.match !== matchCount ||
      rawReport.outcomes.difference !== diffCount ||
      rawReport.outcomes.error !== errorCount ||
      declaredSkipped !== skipCount
    ) {
      stale.push({
        code: "outcome_count_mismatch",
        detail: "report outcomes summary does not match report cases",
        profileIds: [profileId],
      });
    }
  });

  const allProfiles = sortedUnique(observedProfiles);
  if (betterAuthCommits.size > 1) {
    stale.push({
      code: "mismatched_better_auth_commit",
      detail: "reports span multiple Better Auth commits",
      profileIds: allProfiles,
    });
  }
  if (betterAuthLockfiles.size > 1) {
    stale.push({
      code: "mismatched_better_auth_lockfile",
      detail: "reports span multiple Better Auth lockfile hashes",
      profileIds: allProfiles,
    });
  }
  if (nodeVersions.size > 1) {
    stale.push({
      code: "mismatched_node_version",
      detail: "reports span multiple Node runtime versions",
      profileIds: allProfiles,
    });
  }
  if (repositoryCommits.size > 1) {
    stale.push({
      code: "mismatched_repository_commit",
      detail: "reports span multiple repository commits",
      profileIds: allProfiles,
    });
  }
  if (bloodVersions.size > 1) {
    stale.push({
      code: "mismatched_blood_version",
      detail: "reports span multiple Blood versions",
      profileIds: allProfiles,
    });
  }
  if (bloodCommits.size > 1) {
    stale.push({
      code: "mismatched_blood_commit",
      detail: "reports span multiple Blood commits",
      profileIds: allProfiles,
    });
  }
  if (
    suiteVersions.size > 1 ||
    (reportsWithSuiteVersion > 0 && reportsWithoutSuiteVersion > 0)
  ) {
    stale.push({
      code: "mismatched_suite_version",
      detail: "reports span inconsistent suiteVersion values",
      profileIds: allProfiles,
    });
  }
  if (postgresVersions.size > 1) {
    stale.push({
      code: "mismatched_postgres_version",
      detail: "reports span multiple PostgreSQL server versions",
      profileIds: allProfiles,
    });
  }

  const seenRequiredIds = new Set<string>();
  const uniqueRequired: CaseKey[] = [];
  const derivedRequiredHosts = new Set<"embedded" | "standalone">();
  for (const rawReq of required) {
    const clean = isCleanCaseKey(rawReq) ? rawReq : sanitizeCaseKey(rawReq);
    const id = caseKeyId(clean);
    if (seenRequiredIds.has(id)) continue;
    seenRequiredIds.add(id);
    uniqueRequired.push(clean);
    if (clean.mode === "host-mode" && clean.operation.startsWith("host:")) {
      const targetHost = clean.operation.slice("host:".length);
      if (targetHost === "embedded" || targetHost === "standalone") {
        derivedRequiredHosts.add(targetHost);
      }
    }
  }

  const requiredHostsToVerify = new Set<"embedded" | "standalone">(
    derivedRequiredHosts,
  );
  if (expectedProvenance?.requireHosts !== undefined) {
    for (const host of expectedProvenance.requireHosts) {
      requiredHostsToVerify.add(host);
    }
  }
  if (reports.length > 0) {
    for (const host of requiredHostsToVerify) {
      if (!observedHosts.has(host)) {
        stale.push({
          code: "missing_host_evidence",
          detail: `missing report evidence for required Blood host mode ${host}`,
          profileIds: allProfiles,
        });
      }
    }
  }

  const gaps: CaseKey[] = [];
  const skipped: CaseKey[] = [];
  const failed: CaseKey[] = [];
  const conflicts: Conflict[] = [];
  const conflictIds = new Set<string>();

  const features: Record<string, ScopeBucket> = {};
  const modes: Record<string, ScopeBucket> = {};
  let matchedCount = 0;

  const bump = (
    map: Record<string, ScopeBucket>,
    name: string,
    matched: boolean,
  ): void => {
    const bucket = map[name] ?? { required: 0, matched: 0, uncovered: 0 };
    bucket.required += 1;
    if (matched) bucket.matched += 1;
    else bucket.uncovered += 1;
    map[name] = bucket;
  };

  for (const key of uniqueRequired) {
    const id = caseKeyId(key);
    const obsList = observations.get(id);

    if (!obsList || obsList.length === 0) {
      gaps.push(key);
      bump(features, key.feature, false);
      bump(modes, key.mode, false);
      continue;
    }

    const distinctOutcomes = new Set<CaseOutcome>(
      obsList.map((entry) => entry.outcome),
    );
    const hasSkip = distinctOutcomes.has("skipped");
    let hostAttestationFailed = false;
    if (key.mode === "host-mode" && key.operation.startsWith("host:")) {
      const targetHost = key.operation.slice("host:".length);
      const hasMatchingHost = obsList.some(
        (entry) =>
          entry.outcome === "match" &&
          !entry.lyingMatch &&
          entry.host === targetHost,
      );
      const hasWrongMatchHost = obsList.some(
        (entry) => entry.outcome === "match" && entry.host !== targetHost,
      );
      if (!hasMatchingHost || hasWrongMatchHost) {
        hostAttestationFailed = true;
      }
    }

    const hasFailure =
      distinctOutcomes.has("difference") ||
      distinctOutcomes.has("error") ||
      obsList.some((entry) => entry.lyingMatch) ||
      hostAttestationFailed;

    if (distinctOutcomes.size > 1) {
      conflictIds.add(id);
      conflicts.push({
        key,
        outcomes: [...distinctOutcomes].sort() as CaseOutcome[],
        profileIds: sortedUnique(obsList.map((entry) => entry.profileId)),
        required: true,
      });
    }

    if (hasSkip) {
      skipped.push(key);
    }
    if (hasFailure) {
      failed.push(key);
    }

    const cleanlyMatched =
      !hasSkip && !hasFailure && distinctOutcomes.size === 1;
    if (cleanlyMatched) {
      matchedCount += 1;
    }
    bump(features, key.feature, cleanlyMatched);
    bump(modes, key.mode, cleanlyMatched);
  }

  const seenWithheldIds = new Set<string>();
  const uniqueWithheld: CaseKey[] = [];
  for (const rawWithheld of withheld) {
    const clean = isCleanCaseKey(rawWithheld)
      ? rawWithheld
      : sanitizeCaseKey(rawWithheld);
    const id = caseKeyId(clean);
    if (seenWithheldIds.has(id)) continue;
    seenWithheldIds.add(id);
    uniqueWithheld.push(clean);
  }

  for (const key of uniqueWithheld) {
    const id = caseKeyId(key);
    const obsList = observations.get(id);
    if (!obsList || obsList.length === 0) continue;
    const matchedProfiles = obsList
      .filter((entry) => entry.outcome === "match")
      .map((entry) => entry.profileId);
    if (matchedProfiles.length > 0) {
      stale.push({
        code: "withheld_case_claimed_matched",
        detail: `withheld case ${key.feature}:${key.operation} was falsely claimed as matched`,
        profileIds: sortedUnique(matchedProfiles),
      });
    }
  }

  for (const [id, obsList] of observations.entries()) {
    if (conflictIds.has(id)) continue;
    const distinctOutcomes = new Set<CaseOutcome>(
      obsList.map((entry) => entry.outcome),
    );
    if (distinctOutcomes.size > 1) {
      conflicts.push({
        key: obsList[0]!.key,
        outcomes: [...distinctOutcomes].sort() as CaseOutcome[],
        profileIds: sortedUnique(obsList.map((entry) => entry.profileId)),
        required: false,
      });
    }
  }

  const complete =
    uniqueRequired.length > 0 &&
    reports.length > 0 &&
    gaps.length === 0 &&
    skipped.length === 0 &&
    failed.length === 0 &&
    conflicts.length === 0 &&
    stale.length === 0;

  return {
    complete,
    gaps,
    skipped,
    conflicts,
    failed,
    stale,
    withheld: uniqueWithheld,
    testedScope: {
      required: uniqueRequired.length,
      matched: matchedCount,
      gaps: gaps.length,
      skipped: skipped.length,
      failed: failed.length,
      conflicts: conflicts.length,
      withheld: uniqueWithheld.length,
      features,
      modes,
      hosts: [...observedHosts].sort() as HostMode[],
      pairings: [...observedPairings].sort() as PairingLabel[],
      profiles: allProfiles,
    },
    provenance: {
      betterAuthCommits: sortedUnique(betterAuthCommits),
      betterAuthVersions: sortedUnique(betterAuthVersions),
      repositoryCommits: sortedUnique(repositoryCommits),
      bloodVersions: sortedUnique(bloodVersions),
      bloodCommits: sortedUnique(bloodCommits),
      suiteVersions: sortedUnique(suiteVersions),
      postgresVersions: sortedUnique(postgresVersions),
    },
  };
}

export function publishUncovered(verdict: Verdict): PublishedUncoveredReport {
  const safeProfileIds = (ids: readonly string[]): string[] =>
    ids.map((id) =>
      sanitizePublishedValue(id, SAFE_PROFILE_ID, "<redacted-profile>"),
    );

  return {
    schemaVersion: 1,
    complete: verdict.complete,
    provenance: {
      betterAuthCommits: verdict.provenance.betterAuthCommits.map((v) =>
        sanitizePublishedValue(v, SAFE_COMMIT, "<redacted>"),
      ),
      betterAuthVersions: verdict.provenance.betterAuthVersions.map((v) =>
        sanitizePublishedValue(v, SAFE_VERSION, "<redacted>"),
      ),
      repositoryCommits: verdict.provenance.repositoryCommits.map((v) =>
        sanitizePublishedValue(v, SAFE_COMMIT, "<redacted>"),
      ),
      bloodVersions: verdict.provenance.bloodVersions.map((v) =>
        sanitizePublishedValue(v, SAFE_VERSION, "<redacted>"),
      ),
      bloodCommits: verdict.provenance.bloodCommits.map((v) =>
        v.length === 0
          ? ""
          : sanitizePublishedValue(v, SAFE_COMMIT, "<redacted>"),
      ),
      suiteVersions: verdict.provenance.suiteVersions.map((v) =>
        sanitizePublishedValue(v, SAFE_VERSION, "<redacted>"),
      ),
      postgresVersions: verdict.provenance.postgresVersions.map((v) =>
        sanitizePublishedValue(v, SAFE_POSTGRES_VERSION, "<redacted>"),
      ),
    },
    summary: {
      required: verdict.testedScope.required,
      matched: verdict.testedScope.matched,
      gaps: verdict.gaps.length,
      skipped: verdict.skipped.length,
      failed: verdict.failed.length,
      conflicts: verdict.conflicts.length,
      stale: verdict.stale.length,
      withheld: verdict.withheld.length,
    },
    withheld: verdict.withheld.map(sanitizeCaseKey),
    uncovered: {
      gaps: verdict.gaps.map(sanitizeCaseKey),
      skipped: verdict.skipped.map(sanitizeCaseKey),
      failed: verdict.failed.map(sanitizeCaseKey),
      conflicts: verdict.conflicts.map((entry) => ({
        key:
          entry.required === true
            ? sanitizeCaseKey(entry.key)
            : sanitizeExtraConflictKey(entry.key),
        outcomes: [...entry.outcomes],
        profileIds: safeProfileIds(entry.profileIds),
      })),
      stale: verdict.stale.map((entry) => ({
        code: entry.code,
        profileIds: safeProfileIds(entry.profileIds),
      })),
    },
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

async function runCli(argv: readonly string[]): Promise<void> {
  let inventoryPath = resolve(COMPAT_ROOT, "contracts/1.7.31.json");
  let reportsDir: string | undefined;
  let outPath: string | undefined;
  let strict = false;
  const expected: ExpectedProvenance = {};
  let hasExpected = false;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!;
    if (arg === "--inventory" && i + 1 < argv.length) {
      inventoryPath = resolve(argv[++i]!);
    } else if (arg === "--reports-dir" && i + 1 < argv.length) {
      reportsDir = resolve(argv[++i]!);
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
    } else if (arg === "--strict") {
      strict = true;
    } else {
      throw new Error(`Unknown CLI argument: ${arg}`);
    }
  }

  const inventory = JSON.parse(
    await readFile(inventoryPath, "utf8"),
  ) as Inventory;
  const required = requiredCases(inventory);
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

  const verdict = qualify(
    required,
    reports,
    hasExpected ? expected : undefined,
    withheld,
  );
  const published = publishUncovered(verdict);
  const serialized = `${JSON.stringify(published, null, 2)}\n`;

  if (outPath !== undefined) {
    await mkdir(dirname(outPath), { recursive: true });
    await writeFile(outPath, serialized, "utf8");
  } else {
    process.stdout.write(serialized);
  }

  if (strict && !verdict.complete) {
    process.exitCode = 1;
  }
}

if (import.meta.main) {
  await runCli(process.argv.slice(2));
}
