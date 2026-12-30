import { execFile } from "node:child_process";
import {
  mkdir,
  readdir,
  readFile,
  rename,
  rm,
  writeFile,
} from "node:fs/promises";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import {
  cacheReadCases,
  loadInteractions,
  type InteractionsContract,
} from "./coverage.js";
import type { Inventory, InventoryRow } from "./inventory.js";
import { SHARED_PG_INFO_ENV } from "./postgres-image.js";
import { pin, type Pin } from "./reference.js";
import type {
  BloodRuntime,
  CaseKey,
  CaseOutcome,
  HostMode,
  PairingLabel,
  PublicCase,
  PublicReport,
} from "./report.js";

const execFileAsync = promisify(execFile);

const COMPAT_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const REPO_ROOT = resolve(COMPAT_ROOT, "..");
const DEFAULT_INVENTORY_PATH = resolve(COMPAT_ROOT, "contracts/1.7.31.json");
const DEFAULT_MATRIX_PATH = resolve(
  COMPAT_ROOT,
  "contracts/coverage-matrix.json",
);
const DEFAULT_INTERACTIONS_PATH = resolve(
  COMPAT_ROOT,
  "contracts/interactions.json",
);

const ALLOWED_HOSTS = new Set<HostMode>(["upstream", "embedded", "standalone"]);
const ALLOWED_PAIRINGS = new Set<PairingLabel>([
  "upstream/upstream",
  "blood/blood:embedded",
  "blood/blood:standalone",
  "upstream/blood:embedded",
  "upstream/blood:standalone",
  "blood/upstream:embedded",
  "blood/upstream:standalone",
]);
const SAFE_PROFILE_ID = /^[A-Za-z0-9._-]{1,64}$/;

export type ExecutedFileOutcome = {
  file: string;
  tests: number;
  failures: number;
  errors: number;
  skipped: number;
};

export type PairingObservation = {
  caseFile: string;
  profileId: string;
  host: HostMode;
  pairing: PairingLabel;
  passed: boolean;
};

export type MatrixRow = InventoryRow & {
  cases?: readonly string[];
};

export type CoverageMatrix = {
  rows: readonly MatrixRow[];
};

export type LiveProvenance = {
  pin: Pin;
  repositoryCommit: string;
  blood: BloodRuntime;
  serverVersion: string;
  suiteVersion: string;
};

export type BuildReportsInput = {
  inventory: Inventory;
  matrix: CoverageMatrix;
  interactions: InteractionsContract;
  executedFiles: ReadonlyMap<string, ExecutedFileOutcome>;
  pairingObservations: readonly PairingObservation[];
  provenance: LiveProvenance;
};

export type EmitReportsResult = {
  outputDir: string;
  filesWritten: number;
  emittedCases: number;
  observedHosts: HostMode[];
  observedPairings: PairingLabel[];
};

// Explicit, auditable mapping from every non-host interactions.json entry to
// the real compat test file(s) that verify it. host-mode entries are NEVER
// mapped here; they require live embedded/standalone pairing ledger evidence.
export const INTERACTION_CASE_FILES: Readonly<{
  cacheMatrix: readonly string[];
  idAndNaming: readonly string[];
  interactingPairs: Readonly<Record<string, readonly string[]>>;
  rejectionPairs: Readonly<Record<string, readonly string[]>>;
  mixedRaces: Readonly<Record<string, readonly string[]>>;
  regressions: Readonly<Record<string, readonly string[]>>;
}> = {
  cacheMatrix: ["compat/cases/session_cache.test.ts"],
  idAndNaming: [
    "compat/cases/mappings.test.ts",
    "compat/cases/schema.test.ts",
  ],
  interactingPairs: {
    "two_factor+organization": [
      "compat/cases/two_factor.test.ts",
      "compat/cases/organization.test.ts",
    ],
    "two_factor+phone_number": [
      "compat/cases/two_factor.test.ts",
      "compat/cases/codes.test.ts",
    ],
    "bearer+oauth_popup": ["compat/cases/redirects.test.ts"],
    "oauth_provider+device_authorization": [
      "compat/cases/device_authorization.test.ts",
      "compat/cases/oauth_provider.test.ts",
    ],
    "sso+scim": ["compat/cases/scim.test.ts", "compat/cases/sso.test.ts"],
    "stripe+organization": ["compat/cases/stripe.test.ts"],
    "i18n+open_api": ["compat/cases/public_metadata.test.ts"],
    "multi_session+custom_session": ["compat/cases/sessions.test.ts"],
    "admin+session_refresh": ["compat/cases/admin.test.ts"],
    "api_key+organization": ["compat/cases/api_key.test.ts"],
    "recovery+key_rotation": [
      "compat/cases/recovery.test.ts",
      "compat/cases/rollback.test.ts",
    ],
    "organization+dynamic_roles": ["compat/cases/organization.test.ts"],
    "additional_fields+custom_session": [
      "compat/cases/sessions.test.ts",
      "compat/cases/declarations.test.ts",
    ],
  },
  rejectionPairs: {
    "cookie_cache+unsupported_strategy": [
      "compat/cases/session_cache.test.ts",
    ],
    "oauth_provider+without_jwt": ["compat/cases/oauth_provider.test.ts"],
    "oauth_provider_device_grant+without_oauth_provider": [
      "compat/cases/device_authorization.test.ts",
    ],
    "secondary_storage+postgres_authority_required": [
      "compat/cases/hosts.test.ts",
    ],
    "disabled_siblings+admin_off": ["compat/cases/admin.test.ts"],
    "disabled_siblings+two_factor_off": ["compat/cases/two_factor.test.ts"],
    "disabled_siblings+organization_teams_off": [
      "compat/cases/teams.test.ts",
    ],
    "disabled_siblings+stripe_off": ["compat/cases/stripe.test.ts"],
    "standalone_host+probe_only_hooks": [
      "compat/cases/tools.test.ts",
      "compat/cases/hosts.test.ts",
    ],
    "social_provider+unsupported_client_assertion": [
      "compat/cases/social.test.ts",
    ],
    "api_key+secondary_storage_mode": ["compat/cases/api_key.test.ts"],
    "passkey+vendor_attestation_formats": ["compat/cases/passkey.test.ts"],
  },
  mixedRaces: {
    one_time_token_verify_race: ["compat/cases/one_time_token.test.ts"],
    api_key_last_allowance_verify_race: ["compat/cases/api_key.test.ts"],
    organization_invitation_accept_race: ["compat/cases/organization.test.ts"],
    email_phone_otp_lockout_race: ["compat/cases/codes.test.ts"],
    magic_link_single_winner_redeem_race: ["compat/cases/magic_link.test.ts"],
    passkey_siwe_single_use_nonce_race: [
      "compat/cases/passkey.test.ts",
      "compat/cases/siwe.test.ts",
    ],
    oauth_code_refresh_rotation_race: ["compat/cases/oauth_provider.test.ts"],
    saml_assertion_replay_race: ["compat/cases/saml.test.ts"],
    scim_user_duplicate_decommission_race: ["compat/cases/scim.test.ts"],
    electron_pkce_token_replay_race: ["compat/cases/mobile.test.ts"],
    password_reset_redemption_race: ["compat/cases/recovery.test.ts"],
    admin_ban_during_refresh_race: ["compat/cases/admin.test.ts"],
    two_factor_backup_code_race: ["compat/cases/two_factor.test.ts"],
  },
  regressions: {
    revoked_session_cookie_cache_denial: [
      "compat/cases/session_cache.test.ts",
    ],
    csrf_and_origin_checks: ["compat/cases/policy.test.ts"],
    crlf_header_injection: [
      "compat/cases/mobile.test.ts",
      "compat/cases/redirects.test.ts",
    ],
    stripe_raw_byte_webhook_verification: ["compat/cases/stripe.test.ts"],
    untrusted_mobile_custom_scheme_redirect: ["compat/cases/mobile.test.ts"],
    private_field_omission_in_declarations: [
      "compat/cases/declarations.test.ts",
    ],
    server_only_route_non_exposure: [
      "compat/cases/public_metadata.test.ts",
      "compat/cases/tools.test.ts",
    ],
    open_redirect_callback_rejection: [
      "compat/cases/magic_link.test.ts",
      "compat/cases/redirects.test.ts",
    ],
    cross_origin_jwks_ssrf_rejection: [
      "compat/cases/oauth_provider.test.ts",
      "compat/cases/mcp.test.ts",
    ],
    pending_two_factor_session_isolation: [
      "compat/cases/mobile.test.ts",
      "compat/cases/two_factor.test.ts",
    ],
  },
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function normalizeCaseFilePath(raw: string): string | null {
  const normalized = raw.trim().replaceAll("\\", "/");
  if (normalized.length === 0) return null;
  if (normalized.startsWith("compat/cases/")) return normalized;
  if (normalized.startsWith("cases/")) return `compat/${normalized}`;
  const marker = "/compat/cases/";
  const idx = normalized.lastIndexOf(marker);
  if (idx !== -1) {
    return normalized.slice(idx + 1);
  }
  return null;
}

function parseXmlAttributes(tag: string): Record<string, string> {
  const attrs: Record<string, string> = {};
  const attrPattern = /\b([A-Za-z_][A-Za-z0-9_:-]*)\s*=\s*"([^"]*)"/g;
  for (const match of tag.matchAll(attrPattern)) {
    const key = match[1];
    const value = match[2];
    if (key !== undefined && value !== undefined) {
      attrs[key] = value;
    }
  }
  return attrs;
}

function parseNonNegInt(raw: string | undefined): number {
  if (raw === undefined || !/^\d+$/.test(raw)) return 0;
  return Number.parseInt(raw, 10);
}

// Parses Bun's JUnit XML output into per-file test outcomes.
// Top-level file <testsuite> elements have a `file` attribute and no `line`
// attribute (nested `describe` blocks carry `line="..."`). When top-level
// attributes are absent, falls back to aggregating <testcase> elements.
export function parseJunitReport(xml: string): Map<string, ExecutedFileOutcome> {
  const outcomes = new Map<string, ExecutedFileOutcome>();
  const suiteTagPattern = /<testsuite\b([^>]*)>/g;
  for (const match of xml.matchAll(suiteTagPattern)) {
    const attrs = parseXmlAttributes(match[1] ?? "");
    if (attrs.line !== undefined) continue;
    const file = normalizeCaseFilePath(attrs.file ?? attrs.name ?? "");
    if (!file) continue;
    const existing = outcomes.get(file);
    const tests = parseNonNegInt(attrs.tests);
    const failures = parseNonNegInt(attrs.failures);
    const errors = parseNonNegInt(attrs.errors);
    const skipped = parseNonNegInt(attrs.skipped);
    if (!existing) {
      outcomes.set(file, { file, tests, failures, errors, skipped });
    } else {
      existing.tests += tests;
      existing.failures += failures;
      existing.errors += errors;
      existing.skipped += skipped;
    }
  }
  if (outcomes.size > 0) {
    return outcomes;
  }

  // Fallback for JUnit formats that only attach `file` to <testcase>.
  const testcasePattern =
    /<testcase\b([^>]*?)(?:\/>|>([\s\S]*?)<\/testcase>)/g;
  for (const match of xml.matchAll(testcasePattern)) {
    const attrs = parseXmlAttributes(match[1] ?? "");
    const body = match[2] ?? "";
    const file = normalizeCaseFilePath(attrs.file ?? "");
    if (!file) continue;
    let entry = outcomes.get(file);
    if (!entry) {
      entry = { file, tests: 0, failures: 0, errors: 0, skipped: 0 };
      outcomes.set(file, entry);
    }
    entry.tests += 1;
    if (/<failure\b/.test(body)) entry.failures += 1;
    if (/<error\b/.test(body)) entry.errors += 1;
    if (/<skipped\b/.test(body)) entry.skipped += 1;
  }
  return outcomes;
}

export async function parsePairingLedger(
  ledgerDir: string,
): Promise<PairingObservation[]> {
  let names: string[];
  try {
    names = (await readdir(ledgerDir))
      .filter((name) => name.endsWith(".ndjson"))
      .sort();
  } catch {
    return [];
  }
  const observations: PairingObservation[] = [];
  for (const name of names) {
    const raw = await readFile(join(ledgerDir, name), "utf8");
    for (const line of raw.split("\n")) {
      const trimmed = line.trim();
      if (trimmed.length === 0) continue;
      let parsed: unknown;
      try {
        parsed = JSON.parse(trimmed);
      } catch {
        continue;
      }
      if (!isRecord(parsed)) continue;
      const caseFile =
        typeof parsed.caseFile === "string"
          ? normalizeCaseFilePath(parsed.caseFile)
          : null;
      const profileId =
        typeof parsed.profileId === "string" &&
        SAFE_PROFILE_ID.test(parsed.profileId)
          ? parsed.profileId
          : "redacted-profile";
      const host = parsed.host;
      const pairing = parsed.pairing;
      const passed = parsed.passed;
      if (
        !caseFile ||
        typeof host !== "string" ||
        !ALLOWED_HOSTS.has(host as HostMode) ||
        typeof pairing !== "string" ||
        !ALLOWED_PAIRINGS.has(pairing as PairingLabel) ||
        typeof passed !== "boolean"
      ) {
        continue;
      }
      observations.push({
        caseFile,
        profileId,
        host: host as HostMode,
        pairing: pairing as PairingLabel,
        passed,
      });
    }
  }
  return observations;
}

function caseKeyFromRow(row: InventoryRow): CaseKey {
  return {
    feature: row.feature,
    operation: row.operation,
    visibility: row.visibility,
    method: row.method,
    path: row.path,
    mode: row.mode,
  };
}

function sanitizeProfileStem(raw: string): string {
  const stem = basename(raw)
    .replace(/\.(?:test|spec)\.[^.]+$/, "")
    .replace(/[^A-Za-z0-9._-]/g, "_");
  if (SAFE_PROFILE_ID.test(stem)) return stem;
  return "compat-suite";
}

function evaluateFilesOutcome(
  requiredFiles: readonly string[],
  executedFiles: ReadonlyMap<string, ExecutedFileOutcome>,
  observationsByFile: ReadonlyMap<string, readonly PairingObservation[]>,
): {
  executed: boolean;
  outcome: CaseOutcome;
  pairings: Array<{ host: HostMode; pairing: PairingLabel; passed: boolean }>;
} {
  if (requiredFiles.length === 0) {
    return { executed: false, outcome: "skipped", pairings: [] };
  }
  let anyFailure = false;
  let anySkipped = false;
  const pairingState = new Map<
    string,
    { host: HostMode; pairing: PairingLabel; passed: boolean }
  >();

  for (const file of requiredFiles) {
    const fileResult = executedFiles.get(file);
    if (!fileResult || fileResult.tests <= 0) {
      return { executed: false, outcome: "skipped", pairings: [] };
    }
    if (fileResult.failures > 0 || fileResult.errors > 0) {
      anyFailure = true;
    }
    if (fileResult.skipped > 0) {
      anySkipped = true;
    }
    const obsList = observationsByFile.get(file) ?? [];
    for (const obs of obsList) {
      const k = `${obs.host}|${obs.pairing}`;
      const prev = pairingState.get(k);
      if (!prev) {
        pairingState.set(k, {
          host: obs.host,
          pairing: obs.pairing,
          passed: obs.passed,
        });
      } else if (!obs.passed) {
        prev.passed = false;
      }
      if (!obs.passed) {
        anyFailure = true;
      }
    }
  }

  const pairings = [...pairingState.values()].sort((a, b) =>
    a.pairing.localeCompare(b.pairing),
  );
  if (anyFailure) {
    return { executed: true, outcome: "error", pairings };
  }
  if (anySkipped) {
    return { executed: true, outcome: "skipped", pairings };
  }
  return { executed: true, outcome: "match", pairings };
}

function buildPublicReportRecord(
  profileId: string,
  cases: PublicCase[],
  provenance: LiveProvenance,
  host?: HostMode,
  pairing?: PairingLabel,
): PublicReport {
  let match = 0;
  let difference = 0;
  let error = 0;
  let skipped = 0;
  for (const entry of cases) {
    if (entry.outcome === "match") match += 1;
    else if (entry.outcome === "difference") difference += 1;
    else if (entry.outcome === "error") error += 1;
    else if (entry.outcome === "skipped") skipped += 1;
  }
  return {
    schemaVersion: 1,
    profileId,
    suiteVersion: provenance.suiteVersion,
    ...(host ? { host } : {}),
    ...(pairing ? { pairing } : {}),
    commits: {
      betterAuth: provenance.pin.commit,
      repository: provenance.repositoryCommit,
      blood: provenance.blood.commit,
    },
    versions: {
      node: provenance.pin.nodeVersion,
      sdk: provenance.pin.sdkVersion,
      betterAuth: provenance.pin.version,
      blood: provenance.blood.version,
      postgres: provenance.serverVersion,
    },
    pins: {
      betterAuth: {
        commit: provenance.pin.commit,
        version: provenance.pin.version,
        lockfileSha256: provenance.pin.lockfileSha256,
        nodeVersion: provenance.pin.nodeVersion,
        sdkVersion: provenance.pin.sdkVersion,
      },
    },
    cases,
    outcomes: {
      total: cases.length,
      match,
      difference,
      error,
      skipped,
    },
  };
}

function pushCaseEntries(
  bucket: PublicCase[],
  key: CaseKey,
  evaluation: {
    outcome: CaseOutcome;
    pairings: Array<{ host: HostMode; pairing: PairingLabel; passed: boolean }>;
  },
): void {
  if (evaluation.pairings.length === 0) {
    bucket.push({
      key,
      outcome: evaluation.outcome,
      differences: [],
      error: evaluation.outcome === "error" ? "case_error" : null,
    });
    return;
  }
  for (const obs of evaluation.pairings) {
    const entryOutcome: CaseOutcome =
      !obs.passed || evaluation.outcome === "error"
        ? "error"
        : evaluation.outcome;
    bucket.push({
      key,
      outcome: entryOutcome,
      differences: [],
      error: entryOutcome === "error" ? "case_error" : null,
      host: obs.host,
      pairing: obs.pairing,
    });
  }
}

export function buildExecutedReports(input: BuildReportsInput): PublicReport[] {
  const {
    inventory,
    matrix,
    interactions,
    executedFiles,
    pairingObservations,
    provenance,
  } = input;

  // Index inventory keys so we only emit keys that exist in the pinned inventory.
  const inventoryKeys = new Set(
    inventory.rows.map((row) =>
      JSON.stringify([
        row.feature,
        row.operation,
        row.visibility,
        row.method,
        row.path,
        row.mode,
      ]),
    ),
  );

  const observationsByFile = new Map<string, PairingObservation[]>();
  for (const obs of pairingObservations) {
    let list = observationsByFile.get(obs.caseFile);
    if (!list) {
      list = [];
      observationsByFile.set(obs.caseFile, list);
    }
    list.push(obs);
  }

  const casesByProfile = new Map<string, PublicCase[]>();
  const getBucket = (profileId: string): PublicCase[] => {
    let list = casesByProfile.get(profileId);
    if (!list) {
      list = [];
      casesByProfile.set(profileId, list);
    }
    return list;
  };

  // 1. Covered inventory rows from coverage-matrix.json (uncovered rows are
  //    never emitted as matches and remain gaps in coverage.ts).
  for (const row of matrix.rows) {
    if (row.status !== "covered") continue;
    const key = caseKeyFromRow(row);
    const id = JSON.stringify([
      key.feature,
      key.operation,
      key.visibility,
      key.method,
      key.path,
      key.mode,
    ]);
    if (!inventoryKeys.has(id)) continue;
    const compatFiles = (row.cases ?? [])
      .map((entry) => normalizeCaseFilePath(entry))
      .filter((entry): entry is string => entry !== null);
    if (compatFiles.length === 0) continue;
    const evaluation = evaluateFilesOutcome(
      compatFiles,
      executedFiles,
      observationsByFile,
    );
    if (!evaluation.executed) continue;
    const profileId = sanitizeProfileStem(compatFiles[0]!);
    pushCaseEntries(getBucket(profileId), key, evaluation);
  }

  // 2. Interaction contract keys (cache-matrix, id-naming, interacting-pair,
  //    rejection-pair, mixed-race, regression).
  const cacheEval = evaluateFilesOutcome(
    INTERACTION_CASE_FILES.cacheMatrix,
    executedFiles,
    observationsByFile,
  );
  if (cacheEval.executed) {
    const bucket = getBucket("session_cache");
    for (const key of cacheReadCases(interactions)) {
      pushCaseEntries(bucket, key, cacheEval);
    }
  }

  const idNamingEval = evaluateFilesOutcome(
    INTERACTION_CASE_FILES.idAndNaming,
    executedFiles,
    observationsByFile,
  );
  if (idNamingEval.executed) {
    const bucket = getBucket("mappings");
    for (const idStrategy of interactions.idAndNaming.idStrategies) {
      for (const schemaNaming of interactions.idAndNaming.schemaNamings) {
        const key: CaseKey = {
          feature: "schema-mapping",
          operation: `id_naming:${idStrategy}:${schemaNaming}`,
          visibility: "public",
          method: "MATRIX",
          path: "/schema-mapping",
          mode: "id-naming",
        };
        pushCaseEntries(bucket, key, idNamingEval);
      }
    }
  }

  for (const entry of interactions.interactingPairs) {
    const files = INTERACTION_CASE_FILES.interactingPairs[entry.id] ?? [];
    const evaluation = evaluateFilesOutcome(
      files,
      executedFiles,
      observationsByFile,
    );
    if (!evaluation.executed) continue;
    const key: CaseKey = {
      feature: "interaction",
      operation: entry.id,
      visibility: "public",
      method: "PAIR",
      path: entry.path,
      mode: "interacting-pair",
    };
    pushCaseEntries(getBucket("interactions"), key, evaluation);
  }

  for (const entry of interactions.rejectionPairs) {
    const files = INTERACTION_CASE_FILES.rejectionPairs[entry.id] ?? [];
    const evaluation = evaluateFilesOutcome(
      files,
      executedFiles,
      observationsByFile,
    );
    if (!evaluation.executed) continue;
    const key: CaseKey = {
      feature: "rejection",
      operation: entry.id,
      visibility: "public",
      method: "REJECT",
      path: entry.path,
      mode: "rejection-pair",
    };
    pushCaseEntries(getBucket("rejections"), key, evaluation);
  }

  for (const entry of interactions.mixedRaces) {
    const files = INTERACTION_CASE_FILES.mixedRaces[entry.id] ?? [];
    const evaluation = evaluateFilesOutcome(
      files,
      executedFiles,
      observationsByFile,
    );
    if (!evaluation.executed) continue;
    const key: CaseKey = {
      feature: "mixed-race",
      operation: entry.id,
      visibility: "public",
      method: "RACE",
      path: entry.path,
      mode: "mixed-race",
    };
    pushCaseEntries(getBucket("mixed_races"), key, evaluation);
  }

  for (const entry of interactions.regressions) {
    const files = INTERACTION_CASE_FILES.regressions[entry.id] ?? [];
    const evaluation = evaluateFilesOutcome(
      files,
      executedFiles,
      observationsByFile,
    );
    if (!evaluation.executed) continue;
    const key: CaseKey = {
      feature: "regression",
      operation: entry.id,
      visibility: "public",
      method: "REGRESSION",
      path: entry.path,
      mode: "regression",
    };
    pushCaseEntries(getBucket("regressions"), key, evaluation);
  }

  const reports: PublicReport[] = [];
  for (const [profileId, cases] of [...casesByProfile.entries()].sort((a, b) =>
    a[0].localeCompare(b[0]),
  )) {
    if (cases.length === 0) continue;
    reports.push(buildPublicReportRecord(profileId, cases, provenance));
  }

  // 3. Host-mode attestation (host:embedded, host:standalone) strictly from
  //    live pairing ledger observations (never inferred from JUnit alone).
  for (const targetHost of interactions.hosts) {
    const hostObs = pairingObservations.filter(
      (obs) => obs.host === targetHost,
    );
    if (hostObs.length === 0) continue;
    const anyFailed = hostObs.some((obs) => !obs.passed);
    const outcome: CaseOutcome = anyFailed ? "error" : "match";
    const key: CaseKey = {
      feature: "host-mode",
      operation: `host:${targetHost}`,
      visibility: "public",
      method: "HOST",
      path: "/ok",
      mode: "host-mode",
    };
    const hostCases: PublicCase[] = [
      {
        key,
        outcome,
        differences: [],
        error: outcome === "error" ? "case_error" : null,
        host: targetHost,
      },
    ];
    reports.push(
      buildPublicReportRecord(
        `host_${targetHost}`,
        hostCases,
        provenance,
        targetHost,
      ),
    );
  }

  return reports;
}

async function detectBloodRuntime(): Promise<BloodRuntime> {
  try {
    const { stdout } = await execFileAsync("blood", ["--version"], {
      encoding: "utf8",
      maxBuffer: 1024 * 1024,
    });
    const text = stdout.trim();
    const versionMatch = text.match(
      /\b(\d+\.\d+\.\d+(?:[-+][A-Za-z0-9._-]+)?)\b/,
    );
    const version = versionMatch?.[1] ?? process.env.BLOOD_VERSION ?? "0.0.25";
    const commitMatch = text.match(/\b([0-9a-f]{40})\b/i);
    const commit = commitMatch?.[1] ?? "";
    return { version, commit };
  } catch {
    return { version: process.env.BLOOD_VERSION ?? "0.0.25", commit: "" };
  }
}

async function detectRepositoryCommit(): Promise<string> {
  const fromEnv = process.env.GITHUB_SHA?.trim();
  if (fromEnv && /^[0-9a-f]{7,64}$/i.test(fromEnv)) {
    return fromEnv;
  }
  const { stdout } = await execFileAsync("git", ["rev-parse", "HEAD"], {
    cwd: REPO_ROOT,
    encoding: "utf8",
    maxBuffer: 1024 * 1024,
  });
  return stdout.trim();
}

async function detectPostgresServerVersion(): Promise<string> {
  const infoPath = process.env[SHARED_PG_INFO_ENV];
  if (infoPath) {
    try {
      const parsed = JSON.parse(await readFile(infoPath, "utf8")) as {
        serverVersion?: unknown;
      };
      if (
        typeof parsed.serverVersion === "string" &&
        parsed.serverVersion.trim().length > 0
      ) {
        return parsed.serverVersion.trim();
      }
    } catch {
      // Fall through to env fallback.
    }
  }
  const fromEnv = process.env.POSTGRES_VERSION?.trim();
  if (fromEnv && fromEnv.length > 0) {
    return fromEnv;
  }
  return "16";
}

export async function emitPublicReportsFromRun(options: {
  junitPath?: string;
  junitPaths?: readonly string[];
  ledgerDir?: string;
  ledgerDirs?: readonly string[];
  outputDir: string;
  inventoryPath?: string;
  matrixPath?: string;
  interactionsPath?: string;
}): Promise<EmitReportsResult> {
  const junitPaths = [
    ...(options.junitPath ? [options.junitPath] : []),
    ...(options.junitPaths ?? []),
  ];
  const ledgerDirs = [
    ...(options.ledgerDir ? [options.ledgerDir] : []),
    ...(options.ledgerDirs ?? []),
  ];
  const [
    junitXmlList,
    ledgerLists,
    inventoryRaw,
    matrixRaw,
    betterAuthPin,
    repositoryCommit,
    blood,
    serverVersion,
  ] = await Promise.all([
    Promise.all(junitPaths.map((p) => readFile(p, "utf8").catch(() => ""))),
    Promise.all(ledgerDirs.map((dir) => parsePairingLedger(dir))),
    readFile(options.inventoryPath ?? DEFAULT_INVENTORY_PATH, "utf8"),
    readFile(options.matrixPath ?? DEFAULT_MATRIX_PATH, "utf8"),
    pin("../../better-auth"),
    detectRepositoryCommit(),
    detectBloodRuntime(),
    detectPostgresServerVersion(),
  ]);

  const inventory = JSON.parse(inventoryRaw) as Inventory;
  const matrix = JSON.parse(matrixRaw) as CoverageMatrix;
  const interactions = loadInteractions(
    options.interactionsPath ?? DEFAULT_INTERACTIONS_PATH,
  );
  const executedFiles = new Map<string, ExecutedFileOutcome>();
  for (const xml of junitXmlList) {
    for (const [file, outcome] of parseJunitReport(xml)) {
      const prev = executedFiles.get(file);
      if (!prev) {
        executedFiles.set(file, { ...outcome });
      } else {
        prev.tests += outcome.tests;
        prev.failures += outcome.failures;
        prev.errors += outcome.errors;
        prev.skipped += outcome.skipped;
      }
    }
  }
  const pairingObservations = ledgerLists.flat();

  const reports = buildExecutedReports({
    inventory,
    matrix,
    interactions,
    executedFiles,
    pairingObservations,
    provenance: {
      pin: betterAuthPin,
      repositoryCommit,
      blood,
      serverVersion,
      suiteVersion: interactions.suiteVersion,
    },
  });

  const outputDir = resolve(options.outputDir);
  await mkdir(outputDir, { recursive: true });
  // Clear prior JSON files so stale reports from an earlier run never mix in.
  for (const existing of await readdir(outputDir)) {
    if (existing.endsWith(".json")) {
      await rm(join(outputDir, existing), { force: true });
    }
  }

  let emittedCases = 0;
  const observedHosts = new Set<HostMode>();
  const observedPairings = new Set<PairingLabel>();
  for (const report of reports) {
    emittedCases += report.cases.length;
    if (report.host) observedHosts.add(report.host);
    if (report.pairing) observedPairings.add(report.pairing);
    for (const c of report.cases) {
      if (c.host) observedHosts.add(c.host);
      if (c.pairing) observedPairings.add(c.pairing);
    }
    const filename = `${report.profileId}.json`;
    const finalPath = join(outputDir, filename);
    const tmpPath = join(
      outputDir,
      `.${filename}.tmp-${process.pid}-${Date.now()}`,
    );
    await writeFile(tmpPath, `${JSON.stringify(report, null, 2)}\n`, "utf8");
    await rename(tmpPath, finalPath);
  }

  return {
    outputDir,
    filesWritten: reports.length,
    emittedCases,
    observedHosts: [...observedHosts].sort(),
    observedPairings: [...observedPairings].sort(),
  };
}

async function discoverShardInputs(rawRoot: string): Promise<{
  junitPaths: string[];
  ledgerDirs: string[];
}> {
  const junitPaths: string[] = [];
  const ledgerDirs: string[] = [];
  const walk = async (dir: string): Promise<void> => {
    let entries;
    try {
      entries = await readdir(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      const full = join(dir, entry.name);
      if (entry.isDirectory()) {
        if (entry.name === "ledger") {
          ledgerDirs.push(full);
        } else {
          await walk(full);
        }
      } else if (entry.isFile() && entry.name.endsWith(".xml")) {
        junitPaths.push(full);
      }
    }
  };
  await walk(resolve(rawRoot));
  junitPaths.sort();
  ledgerDirs.sort();
  return { junitPaths, ledgerDirs };
}

async function runCli(): Promise<void> {
  const args = process.argv.slice(2);
  let rawRoot = "";
  let outDir = "";
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i]!;
    if (arg === "--raw-root") {
      rawRoot = args[i + 1] ?? "";
      i += 1;
      continue;
    }
    if (arg === "--out-dir") {
      outDir = args[i + 1] ?? "";
      i += 1;
      continue;
    }
    throw new Error(`Unknown CLI argument: ${arg}`);
  }
  if (!rawRoot || !outDir) {
    throw new Error(
      "Usage: bun harness/report-emitter.ts --raw-root <dir> --out-dir <dir>",
    );
  }
  const { junitPaths, ledgerDirs } = await discoverShardInputs(rawRoot);
  const summary = await emitPublicReportsFromRun({
    junitPaths,
    ledgerDirs,
    outputDir: outDir,
  });
  console.log(
    `Merged ${junitPaths.length} JUnit file(s) and ${ledgerDirs.length} ledger dir(s) -> ${summary.filesWritten} redacted public report(s) (${summary.emittedCases} case observation(s), hosts=[${summary.observedHosts.join(",")}])`,
  );
}

const invokedPath = process.argv[1] ? resolve(process.argv[1]) : "";
if (invokedPath === fileURLToPath(import.meta.url)) {
  void runCli().catch((error: unknown) => {
    console.error(error instanceof Error ? error.message : String(error));
    process.exitCode = 1;
  });
}
