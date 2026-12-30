import { readFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "bun:test";
import {
  cacheBaseCases,
  cachePermutations,
  cacheReadCases,
  caseKeyId,
  loadInteractions,
  publishUncovered,
  qualify,
  requiredCases,
  withheldCases,
  type ExpectedProvenance,
} from "../harness/coverage.js";
import type { Inventory } from "../harness/inventory.js";
import {
  report,
  type CaseKey,
  type HostMode,
  type PairingLabel,
  type PublicCase,
  type PublicReport,
  type Run,
} from "../harness/report.js";
import type { Pin } from "../harness/reference.js";

const compatRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const contractPath = resolve(compatRoot, "contracts/1.7.31.json");

const PINNED_BETTER_AUTH_COMMIT = "4428f08025f4183537a6c29fc924d994a9f974a1";
const PINNED_BETTER_AUTH_VERSION = "1.7.31";
const PINNED_LOCKFILE_SHA256 =
  "438ac013c7b69588b8db05c9d12544c7fbd0d30e92cb45fc6694895a1eef6c37";
const SYNTHETIC_REPO_COMMIT = "1111111111111111111111111111111111111111";
const SYNTHETIC_BLOOD_VERSION = "0.0.28";
const SYNTHETIC_BLOOD_COMMIT = "2222222222222222222222222222222222222222";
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
    profileId?: string;
    suiteVersion?: string | undefined;
    host?: HostMode;
    pairing?: PairingLabel;
    betterAuthCommit?: string;
    betterAuthVersion?: string;
    repositoryCommit?: string;
    bloodVersion?: string;
    bloodCommit?: string;
    postgresVersion?: string;
    pinOverrides?: Partial<Pin>;
  } = {},
): PublicReport {
  const interactions = loadInteractions();
  const betterAuthCommit =
    overrides.betterAuthCommit ?? PINNED_BETTER_AUTH_COMMIT;
  const betterAuthVersion =
    overrides.betterAuthVersion ?? PINNED_BETTER_AUTH_VERSION;
  const pinData = syntheticPin({
    commit: betterAuthCommit,
    version: betterAuthVersion,
    ...overrides.pinOverrides,
  });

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
    profileId: overrides.profileId ?? "synthetic-complete",
    commits: {
      betterAuth: betterAuthCommit,
      repository: overrides.repositoryCommit ?? SYNTHETIC_REPO_COMMIT,
      blood: overrides.bloodCommit ?? SYNTHETIC_BLOOD_COMMIT,
    },
    versions: {
      node: pinData.nodeVersion,
      sdk: pinData.sdkVersion,
      betterAuth: betterAuthVersion,
      blood: overrides.bloodVersion ?? SYNTHETIC_BLOOD_VERSION,
      postgres: overrides.postgresVersion ?? SYNTHETIC_POSTGRES_VERSION,
    },
    pins: {
      betterAuth: pinData,
    },
    cases,
    outcomes,
  };

  const hasExplicitSuiteVersion = "suiteVersion" in overrides;
  const suiteVersion = hasExplicitSuiteVersion
    ? overrides.suiteVersion
    : interactions.suiteVersion;
  if (suiteVersion !== undefined) {
    publicReport.suiteVersion = suiteVersion;
  }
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
    if (
      key.mode === "host-mode" &&
      key.operation === "host:standalone"
    ) {
      standaloneCases.push({
        ...entry,
        host: "standalone",
        pairing: "upstream/blood:standalone",
      });
    } else if (
      key.mode === "host-mode" &&
      key.operation === "host:embedded"
    ) {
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
      profileId: "synthetic-embedded",
      host: "embedded",
      pairing: "upstream/blood:embedded",
    }),
    makeReport(standaloneCases, {
      profileId: "synthetic-standalone",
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

async function loadSavedInventory(): Promise<Inventory> {
  return JSON.parse(await readFile(contractPath, "utf8")) as Inventory;
}

describe("compatibility coverage qualification", () => {
  it("rejects a partial run", async () => {
    const inventory = await loadSavedInventory();
    const required = requiredCases(inventory);
    const cacheKeys = cachePermutations();
    const complete = makeCompleteReports(required);

    const missingIssuer = complete.map((entry) => {
      const filtered = entry.cases.filter(
        (item) =>
          !(
            item.key.mode === "cache-matrix" &&
            item.key.operation.includes(":issuer_blood:")
          ),
      );
      return makeReport(filtered, {
        profileId: entry.profileId,
        ...(entry.host !== undefined ? { host: entry.host } : {}),
        ...(entry.pairing !== undefined ? { pairing: entry.pairing } : {}),
      });
    });

    let markedSkip = false;
    const withSkip = complete.map((entry) => {
      const updated = entry.cases.map((item) => {
        if (!markedSkip && item.key.feature === "core") {
          markedSkip = true;
          return {
            ...item,
            outcome: "skipped" as const,
            differences: [],
            error: null,
          };
        }
        return item;
      });
      return makeReport(updated, {
        profileId: entry.profileId,
        ...(entry.host !== undefined ? { host: entry.host } : {}),
        ...(entry.pairing !== undefined ? { pairing: entry.pairing } : {}),
      });
    });
    expect(markedSkip).toBe(true);

    expect(new Set(cacheKeys).size).toBe(48);
    expect(qualify(required, missingIssuer).complete).toBe(false);
    expect(qualify(required, withSkip).complete).toBe(false);

    const missingVerdict = qualify(required, missingIssuer);
    expect(missingVerdict.gaps).toHaveLength(48);
    expect(
      missingVerdict.gaps.every(
        (gap) =>
          gap.mode === "cache-matrix" &&
          gap.operation.includes(":issuer_blood:"),
      ),
    ).toBe(true);

    const skippedVerdict = qualify(required, withSkip);
    expect(skippedVerdict.skipped).toHaveLength(1);
    expect(skippedVerdict.gaps).toEqual([]);
  });

  it("passes a complete synthetic report set with matching provenance", async () => {
    const inventory = await loadSavedInventory();
    const required = requiredCases(inventory);
    const complete = makeCompleteReports(required);
    const verdict = qualify(required, complete, expectedProvenance());

    expect(verdict.complete).toBe(true);
    expect(verdict.gaps).toEqual([]);
    expect(verdict.skipped).toEqual([]);
    expect(verdict.conflicts).toEqual([]);
    expect(verdict.failed).toEqual([]);
    expect(verdict.stale).toEqual([]);
    expect(verdict.testedScope.required).toBe(required.length);
    expect(verdict.testedScope.matched).toBe(required.length);
    expect(verdict.testedScope.hosts.sort()).toEqual([
      "embedded",
      "standalone",
    ]);
  });

  it("expands 48 base cache permutations to 96 read-kind cases plus all interaction dimensions", async () => {
    const inventory = await loadSavedInventory();
    const required = requiredCases(inventory);
    const baseCache = cacheBaseCases();
    const readCache = cacheReadCases();

    expect(baseCache).toHaveLength(48);
    expect(new Set(baseCache.map(caseKeyId)).size).toBe(48);
    expect(readCache).toHaveLength(96);
    expect(new Set(readCache.map(caseKeyId)).size).toBe(96);

    const uniqueRequired = new Set(required.map(caseKeyId));
    const withheld = withheldCases(inventory);
    expect(uniqueRequired.size).toBe(required.length);
    expect(withheld.length).toBe(353);
    expect(required.length).toBe(inventory.rows.length - withheld.length + 154);

    // Withheld rows are explicitly tracked and must fail closed if falsely claimed matched.
    const completeWithWithheld = qualify(
      required,
      makeCompleteReports(required),
      expectedProvenance(),
      withheld,
    );
    expect(completeWithWithheld.complete).toBe(true);
    expect(completeWithWithheld.withheld).toHaveLength(withheld.length);
    expect(completeWithWithheld.testedScope.withheld).toBe(withheld.length);
    const publishedWithheld = publishUncovered(completeWithWithheld);
    expect(publishedWithheld.summary.withheld).toBe(withheld.length);
    expect(publishedWithheld.withheld).toHaveLength(withheld.length);

    const forgedWithheldReport = makeReport(
      [
        {
          key: withheld[0]!,
          outcome: "match",
          differences: [],
          error: null,
          host: "embedded",
          pairing: "upstream/blood:embedded",
        },
      ],
      {
        profileId: "forged-withheld",
        host: "embedded",
        pairing: "upstream/blood:embedded",
      },
    );
    const forgedVerdict = qualify(
      required,
      [...makeCompleteReports(required), forgedWithheldReport],
      expectedProvenance(),
      withheld,
    );
    expect(forgedVerdict.complete).toBe(false);
    expect(
      forgedVerdict.stale.some(
        (entry) => entry.code === "withheld_case_claimed_matched",
      ),
    ).toBe(true);

    const modes = new Set(required.map((entry) => entry.mode));
    for (const mode of [
      "cache-matrix",
      "id-naming",
      "interacting-pair",
      "rejection-pair",
      "mixed-race",
      "host-mode",
      "regression",
    ]) {
      expect(modes.has(mode), mode).toBe(true);
    }

    const idNaming = required.filter((entry) => entry.mode === "id-naming");
    expect(idNaming).toHaveLength(8);

    const hostModes = required.filter((entry) => entry.mode === "host-mode");
    expect(hostModes.map((entry) => entry.operation).sort()).toEqual([
      "host:embedded",
      "host:standalone",
    ]);

    const extendedInventory: Inventory = {
      ...inventory,
      rows: [
        ...inventory.rows,
        {
          feature: "core",
          operation: "simulatedNewRoute",
          visibility: "public",
          method: "POST",
          path: "/simulated-new-route",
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
    const completeOld = makeCompleteReports(required);
    const afterRouteAdded = qualify(extendedRequired, completeOld);
    expect(afterRouteAdded.complete).toBe(false);
    expect(
      afterRouteAdded.gaps.some(
        (gap) => gap.operation === "simulatedNewRoute",
      ),
    ).toBe(true);
  });

  it("blocks on failed, error, and contradictory case outcomes", async () => {
    const inventory = await loadSavedInventory();
    const required = requiredCases(inventory);
    const complete = makeCompleteReports(required);

    const withDifference = complete.map((entry, reportIndex) => {
      if (reportIndex !== 0) return entry;
      const cases = entry.cases.map((item, caseIndex) =>
        caseIndex === 0
          ? {
              ...item,
              outcome: "difference" as const,
              differences: [
                {
                  action: 0,
                  path: "actions/0/status",
                  kind: "status",
                  detail: "expected 200, got 401",
                },
              ],
            }
          : item,
      );
      return makeReport(cases, {
        profileId: entry.profileId,
        ...(entry.host !== undefined ? { host: entry.host } : {}),
        ...(entry.pairing !== undefined ? { pairing: entry.pairing } : {}),
      });
    });
    const diffVerdict = qualify(required, withDifference);
    expect(diffVerdict.complete).toBe(false);
    expect(diffVerdict.failed).toHaveLength(1);

    const withError = complete.map((entry, reportIndex) => {
      if (reportIndex !== 0) return entry;
      const cases = entry.cases.map((item, caseIndex) =>
        caseIndex === 0
          ? {
              ...item,
              outcome: "error" as const,
              error: "case_error" as const,
            }
          : item,
      );
      return makeReport(cases, {
        profileId: entry.profileId,
        ...(entry.host !== undefined ? { host: entry.host } : {}),
        ...(entry.pairing !== undefined ? { pairing: entry.pairing } : {}),
      });
    });
    const errorVerdict = qualify(required, withError);
    expect(errorVerdict.complete).toBe(false);
    expect(errorVerdict.failed).toHaveLength(1);

    const targetKey = complete[0]!.cases[0]!.key;
    const conflictingExtra = makeReport(
      [
        {
          key: targetKey,
          outcome: "difference",
          differences: [
            {
              action: 0,
              path: "actions/0/status",
              kind: "status",
              detail: "conflicting status",
            },
          ],
          error: null,
          host: "standalone",
          pairing: "blood/upstream:standalone",
        },
      ],
      {
        profileId: "synthetic-conflict",
        host: "standalone",
        pairing: "blood/upstream:standalone",
      },
    );
    const conflictVerdict = qualify(required, [...complete, conflictingExtra]);
    expect(conflictVerdict.complete).toBe(false);
    expect(conflictVerdict.conflicts).toHaveLength(1);
    expect(conflictVerdict.conflicts[0]!.outcomes).toEqual([
      "difference",
      "match",
    ]);
    expect(conflictVerdict.failed).toHaveLength(1);

    const withLyingMatch = complete.map((entry, reportIndex) => {
      if (reportIndex !== 0) return entry;
      const cases = entry.cases.map((item, caseIndex) =>
        caseIndex === 0
          ? {
              ...item,
              outcome: "match" as const,
              differences: [
                {
                  action: 0,
                  path: "actions/0/status",
                  kind: "status",
                  detail: "mismatch hidden under match outcome",
                },
              ],
            }
          : item,
      );
      return makeReport(cases, {
        profileId: entry.profileId,
        ...(entry.host !== undefined ? { host: entry.host } : {}),
        ...(entry.pairing !== undefined ? { pairing: entry.pairing } : {}),
      });
    });
    const lyingVerdict = qualify(required, withLyingMatch);
    expect(lyingVerdict.complete).toBe(false);
    expect(lyingVerdict.failed).toHaveLength(1);
  });

  it("blocks on stale or mismatched revisions, suite version, Blood version, or PostgreSQL version", async () => {
    const inventory = await loadSavedInventory();
    const required = requiredCases(inventory);
    const complete = makeCompleteReports(required);
    const expected = expectedProvenance();

    const staleBetterAuth = complete.map((entry) =>
      makeReport(entry.cases, {
        profileId: entry.profileId,
        betterAuthCommit: "0".repeat(40),
      }),
    );
    expect(qualify(required, staleBetterAuth).complete).toBe(false);
    expect(
      qualify(required, staleBetterAuth).stale.some(
        (reason) => reason.code === "stale_better_auth_commit",
      ),
    ).toBe(true);

    const staleRepo = complete.map((entry) =>
      makeReport(entry.cases, {
        profileId: entry.profileId,
        repositoryCommit: "9".repeat(40),
      }),
    );
    expect(qualify(required, staleRepo, expected).complete).toBe(false);
    expect(
      qualify(required, staleRepo, expected).stale.some(
        (reason) => reason.code === "stale_repository_commit",
      ),
    ).toBe(true);

    const staleBlood = complete.map((entry) =>
      makeReport(entry.cases, {
        profileId: entry.profileId,
        bloodVersion: "0.0.24",
      }),
    );
    expect(qualify(required, staleBlood, expected).complete).toBe(false);
    expect(
      qualify(required, staleBlood, expected).stale.some(
        (reason) => reason.code === "stale_blood_version",
      ),
    ).toBe(true);

    const staleSuite = complete.map((entry) =>
      makeReport(entry.cases, {
        profileId: entry.profileId,
        suiteVersion: "1.7.31-compat.0",
      }),
    );
    expect(qualify(required, staleSuite, expected).complete).toBe(false);
    expect(
      qualify(required, staleSuite, expected).stale.some(
        (reason) => reason.code === "stale_suite_version",
      ),
    ).toBe(true);

    const missingSuite = complete.map((entry) =>
      makeReport(entry.cases, {
        profileId: entry.profileId,
        suiteVersion: undefined,
      }),
    );
    expect(qualify(required, missingSuite).complete).toBe(false);
    expect(
      qualify(required, missingSuite).stale.some(
        (reason) => reason.code === "missing_suite_version",
      ),
    ).toBe(true);

    const mismatchedPostgres = [
      complete[0]!,
      makeReport(complete[1]!.cases, {
        profileId: complete[1]!.profileId,
        postgresVersion: "15.8 (Debian 15.8-1.pgdg120+1)",
      }),
    ];
    expect(qualify(required, mismatchedPostgres).complete).toBe(false);
    expect(
      qualify(required, mismatchedPostgres).stale.some(
        (reason) => reason.code === "mismatched_postgres_version",
      ),
    ).toBe(true);

    const tamperedCounts = complete.map((entry, idx) =>
      idx === 0
        ? {
            ...entry,
            outcomes: {
              ...entry.outcomes,
              match: entry.outcomes.match + 1,
            },
          }
        : entry,
    );
    expect(qualify(required, tamperedCounts, expected).complete).toBe(false);
    expect(
      qualify(required, tamperedCounts, expected).stale.some(
        (reason) => reason.code === "outcome_count_mismatch",
      ),
    ).toBe(true);

    const stalePostgres = complete.map((entry) =>
      makeReport(entry.cases, {
        profileId: entry.profileId,
        postgresVersion: "15.8 (Debian 15.8-1.pgdg120+1)",
      }),
    );
    expect(qualify(required, stalePostgres, expected).complete).toBe(false);
    expect(
      qualify(required, stalePostgres, expected).stale.some(
        (reason) => reason.code === "stale_postgres_version",
      ),
    ).toBe(true);

    const embeddedOnly = [
      makeReport(
        required.map((key) => ({
          key,
          outcome: "match" as const,
          differences: [],
          error: null,
          host: "embedded" as const,
          pairing: "upstream/blood:embedded" as const,
        })),
        {
          profileId: "synthetic-embedded-only",
          host: "embedded",
          pairing: "upstream/blood:embedded",
        },
      ),
    ];
    const missingHostVerdict = qualify(required, embeddedOnly, expected);
    expect(missingHostVerdict.complete).toBe(false);
    expect(
      missingHostVerdict.stale.some(
        (reason) => reason.code === "missing_host_evidence",
      ),
    ).toBe(true);

    // Even WITHOUT expectedProvenance, embedded-only reports cannot attest
    // host:standalone or pass required host-mode checks.
    const defaultHostVerdict = qualify(required, embeddedOnly);
    expect(defaultHostVerdict.complete).toBe(false);
    expect(
      defaultHostVerdict.stale.some(
        (reason) => reason.code === "missing_host_evidence",
      ),
    ).toBe(true);
    expect(
      defaultHostVerdict.failed.some(
        (entry) =>
          entry.mode === "host-mode" && entry.operation === "host:standalone",
      ),
    ).toBe(true);
  });

  it("fails closed on empty provenance, malformed case entries, missing differences, and unrecognized enums", async () => {
    const inventory = await loadSavedInventory();
    const required = requiredCases(inventory);
    const complete = makeCompleteReports(required);

    // Empty commits.blood is allowed (Blood 0.0.25 stage-1 archives omit #commit).
    const emptyBloodCommit = complete.map((entry) =>
      makeReport(entry.cases, {
        profileId: entry.profileId,
        bloodCommit: "",
        ...(entry.host !== undefined ? { host: entry.host } : {}),
        ...(entry.pairing !== undefined ? { pairing: entry.pairing } : {}),
      }),
    );
    expect(qualify(required, emptyBloodCommit).complete).toBe(true);

    // Empty provenance fields must fail closed even without expectedProvenance.
    const emptyProvenanceVariants: PublicReport[][] = [
      complete.map((entry) =>
        makeReport(entry.cases, {
          profileId: entry.profileId,
          repositoryCommit: "",
        }),
      ),
      complete.map((entry) =>
        makeReport(entry.cases, {
          profileId: entry.profileId,
          bloodVersion: "",
        }),
      ),
      complete.map((entry) =>
        makeReport(entry.cases, {
          profileId: entry.profileId,
          postgresVersion: "",
        }),
      ),
      complete.map((entry) =>
        makeReport(entry.cases, {
          profileId: entry.profileId,
          pinOverrides: { lockfileSha256: "" },
        }),
      ),
      complete.map((entry) =>
        makeReport(entry.cases, {
          profileId: entry.profileId,
          pinOverrides: { nodeVersion: "" },
        }),
      ),
    ];
    for (const variant of emptyProvenanceVariants) {
      const verdict = qualify(required, variant);
      expect(verdict.complete).toBe(false);
      expect(
        verdict.stale.some((reason) => reason.code === "invalid_report_schema"),
      ).toBe(true);
    }

    // Mismatched lockfileSha256 across reports must fail closed without expectedProvenance.
    const mismatchedLockfile = [
      complete[0]!,
      makeReport(complete[1]!.cases, {
        profileId: complete[1]!.profileId,
        host: "standalone",
        pairing: "upstream/blood:standalone",
        pinOverrides: { lockfileSha256: "f".repeat(64) },
      }),
    ];
    const lockfileVerdict = qualify(required, mismatchedLockfile);
    expect(lockfileVerdict.complete).toBe(false);
    expect(
      lockfileVerdict.stale.some(
        (reason) => reason.code === "mismatched_better_auth_lockfile",
      ),
    ).toBe(true);

    // Null / malformed case entry must record invalid_report_schema instead of throwing TypeError.
    const withNullCase = complete.map((entry, idx) =>
      idx === 0
        ? ({
            ...entry,
            cases: [null as unknown as PublicCase, ...entry.cases],
            outcomes: {
              ...entry.outcomes,
              total: entry.outcomes.total + 1,
            },
          } satisfies PublicReport)
        : entry,
    );
    const nullCaseVerdict = qualify(required, withNullCase);
    expect(nullCaseVerdict.complete).toBe(false);
    expect(
      nullCaseVerdict.stale.some(
        (reason) => reason.code === "invalid_report_schema",
      ),
    ).toBe(true);

    // Match case with missing/non-array differences must fail closed.
    const withMissingDifferences = complete.map((entry, idx) => {
      if (idx !== 0) return entry;
      const cases = entry.cases.map((item, caseIdx) =>
        caseIdx === 0
          ? ({
              ...item,
              outcome: "match",
              differences: undefined as unknown as PublicCase["differences"],
            } satisfies PublicCase)
          : item,
      );
      return makeReport(cases, {
        profileId: entry.profileId,
        ...(entry.host !== undefined ? { host: entry.host } : {}),
        ...(entry.pairing !== undefined ? { pairing: entry.pairing } : {}),
      });
    });
    const missingDiffVerdict = qualify(required, withMissingDifferences);
    expect(missingDiffVerdict.complete).toBe(false);
    expect(missingDiffVerdict.failed).toHaveLength(1);
    expect(
      missingDiffVerdict.stale.some(
        (reason) => reason.code === "invalid_report_schema",
      ),
    ).toBe(true);

    // Unrecognized outcome, host, and pairing values record invalid_report_schema.
    const withBadEnums = complete.map((entry, idx) => {
      if (idx !== 0) return entry;
      const cases = entry.cases.map((item, caseIdx) =>
        caseIdx === 0
          ? ({
              ...item,
              outcome: "unknown_outcome" as PublicCase["outcome"],
              host: "rogue-host" as HostMode,
              pairing: "rogue/pairing" as PairingLabel,
            } satisfies PublicCase)
          : item,
      );
      return {
        ...makeReport(cases, {
          profileId: entry.profileId,
          ...(entry.host !== undefined ? { host: entry.host } : {}),
          ...(entry.pairing !== undefined ? { pairing: entry.pairing } : {}),
        }),
        host: "rogue-report-host" as HostMode,
        pairing: "rogue/report-pairing" as PairingLabel,
      };
    });
    const badEnumsVerdict = qualify(required, withBadEnums);
    expect(badEnumsVerdict.complete).toBe(false);
    expect(
      badEnumsVerdict.stale.some(
        (reason) => reason.code === "invalid_report_schema",
      ),
    ).toBe(true);

    // Non-string suiteVersion must fail closed as invalid_report_schema instead of throwing.
    const withNonStringSuiteVersion = complete.map((entry, idx) =>
      idx === 0
        ? ({
            ...entry,
            suiteVersion: 12345 as unknown as string,
          } satisfies PublicReport)
        : entry,
    );
    const nonStringSuiteVerdict = qualify(required, withNonStringSuiteVersion);
    expect(nonStringSuiteVerdict.complete).toBe(false);
    expect(
      nonStringSuiteVerdict.stale.some(
        (reason) => reason.code === "invalid_report_schema",
      ),
    ).toBe(true);
  });

  it("publishes uncovered keys without secrets or raw data payloads", async () => {
    const inventory = await loadSavedInventory();
    const required = requiredCases(inventory);
    const complete = makeCompleteReports(required);

    const secretMarker = "postgresql://user:super_secret_pw@db.internal/auth";
    const cookieMarker = "better-auth.session_token=secret-cookie-value";
    const extraSecretToken = "untrusted_alphanumeric_secret_token_987654";
    const extraConflictKey: CaseKey = {
      feature: extraSecretToken,
      operation: `${extraSecretToken}_${cookieMarker}`,
      visibility: "untrusted-vis",
      method: "EVIL",
      path: `/${secretMarker}`,
      mode: "untrusted-mode",
    };
    const partial = complete.map((entry, idx) => {
      const reduced = entry.cases.slice(2).map((item) => ({
        ...item,
        key: {
          ...item.key,
          leakedPayload: cookieMarker,
        } as CaseKey,
      }));
      reduced.push({
        key: extraConflictKey,
        outcome: idx === 0 ? "match" : "difference",
        differences:
          idx === 0
            ? []
            : [
                {
                  action: 0,
                  path: "actions/0/status",
                  kind: "status",
                  detail: "conflict",
                },
              ],
        error: null,
      });
      return makeReport(reduced, {
        profileId: entry.profileId,
        postgresVersion: secretMarker,
      });
    });

    const verdict = qualify(required, partial, expectedProvenance());
    expect(verdict.complete).toBe(false);
    expect(verdict.gaps.length).toBeGreaterThan(0);
    expect(verdict.conflicts.length).toBeGreaterThan(0);

    const published = publishUncovered(verdict);
    const serialized = JSON.stringify(published);
    expect(serialized).not.toContain(secretMarker);
    expect(serialized).not.toContain("super_secret_pw");
    expect(serialized).not.toContain(cookieMarker);
    expect(serialized).not.toContain("leakedPayload");
    expect(serialized).not.toContain(extraSecretToken);
    expect(serialized).not.toContain("untrusted-vis");
    expect(serialized).not.toContain("untrusted-mode");
    expect(published.complete).toBe(false);
    expect(published.uncovered.gaps.length).toBe(verdict.gaps.length);
    expect(published.uncovered.conflicts).toHaveLength(1);
    expect(published.uncovered.conflicts[0]!.key).toEqual({
      feature: "<redacted-extra-key>",
      operation: "<redacted-extra-key>",
      visibility: "<redacted-extra-key>",
      method: "<redacted-extra-key>",
      path: "<redacted-extra-key>",
      mode: "<redacted-extra-key>",
    });
    for (const gap of published.uncovered.gaps) {
      expect(Object.keys(gap).sort()).toEqual([
        "feature",
        "method",
        "mode",
        "operation",
        "path",
        "visibility",
      ]);
    }
  });

  it("records skipped cases and provenance metadata in report() without breaking default shape", async () => {
    const inventory = await loadSavedInventory();
    const firstRow = inventory.rows[0]!;
    const key: CaseKey = {
      feature: firstRow.feature,
      operation: firstRow.operation,
      visibility: firstRow.visibility,
      method: firstRow.method,
      path: firstRow.path,
      mode: firstRow.mode,
    };

    const runWithSkip: Run = {
      profileId: "coverage-skip-test",
      pin: syntheticPin(),
      repositoryCommit: SYNTHETIC_REPO_COMMIT,
      blood: {
        version: SYNTHETIC_BLOOD_VERSION,
        commit: SYNTHETIC_BLOOD_COMMIT,
      },
      serverVersion: SYNTHETIC_POSTGRES_VERSION,
      suiteVersion: loadInteractions().suiteVersion,
      host: "embedded",
      pairing: "upstream/blood:embedded",
      cases: [
        {
          key,
          skipped: true,
          host: "embedded",
          pairing: "upstream/blood:embedded",
        },
      ],
    };

    const publicReport = report(runWithSkip);
    expect(publicReport.suiteVersion).toBe(loadInteractions().suiteVersion);
    expect(publicReport.host).toBe("embedded");
    expect(publicReport.pairing).toBe("upstream/blood:embedded");
    expect(publicReport.cases[0]!.outcome).toBe("skipped");
    expect(publicReport.cases[0]!.error).toBeNull();
    expect(publicReport.cases[0]!.differences).toEqual([]);
    expect(publicReport.outcomes).toEqual({
      total: 1,
      match: 0,
      difference: 0,
      error: 0,
      skipped: 1,
    });

    expect(() =>
      report({
        ...runWithSkip,
        suiteVersion: "postgresql://secret:pass@host/db",
      }),
    ).toThrow();
  });
});
