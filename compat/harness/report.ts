import type { InventoryRow } from "./inventory.js";
import { validatePin, type Pin } from "./reference.js";
import { compare, type Difference, type Trace } from "./trace.js";

export type CaseKey = Pick<
  InventoryRow,
  "feature" | "operation" | "visibility" | "method" | "path" | "mode"
>;

export type CaseRun = {
  key: CaseKey;
  control?: Trace;
  other?: Trace;
  error?: string;
};

export type BloodRuntime = {
  version: string;
  commit: string;
};

export type Run = {
  profileId: string;
  pin: Pin;
  repositoryCommit: string;
  blood: BloodRuntime;
  serverVersion: string;
  cases: readonly CaseRun[];
};

export type PublicCaseError =
  | "case_error"
  | "missing_traces"
  | "missing_control_trace"
  | "missing_other_trace";

export type PublicCase = {
  key: CaseKey;
  outcome: "match" | "difference" | "error";
  differences: Difference[];
  error: PublicCaseError | null;
};

export type PublicReport = {
  schemaVersion: 1;
  profileId: string;
  commits: {
    betterAuth: string;
    repository: string;
    blood: string;
  };
  versions: {
    node: string;
    sdk: string;
    betterAuth: string;
    blood: string;
    postgres: string;
  };
  pins: {
    betterAuth: Pin;
  };
  cases: PublicCase[];
  outcomes: {
    total: number;
    match: number;
    difference: number;
    error: number;
  };
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function publicKey(key: CaseKey): CaseKey {
  if (!isRecord(key)) {
    throw new TypeError("case key must be an object");
  }
  const fields = [
    "feature",
    "operation",
    "visibility",
    "method",
    "path",
    "mode",
  ] as const;
  for (const field of fields) {
    if (typeof key[field] !== "string") {
      throw new TypeError(`case key field ${field} must be a string`);
    }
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

function publicPin(pin: Pin): Pin {
  return {
    commit: pin.commit,
    version: pin.version,
    lockfileSha256: pin.lockfileSha256,
    nodeVersion: pin.nodeVersion,
    sdkVersion: pin.sdkVersion,
  };
}

function missingTraceError(
  control: Trace | undefined,
  other: Trace | undefined,
): PublicCaseError | null {
  if (control !== undefined && other !== undefined) return null;
  if (control === undefined && other === undefined) return "missing_traces";
  return control === undefined
    ? "missing_control_trace"
    : "missing_other_trace";
}

export function report(run: Run): PublicReport {
  if (
    !isRecord(run) ||
    typeof run.profileId !== "string" ||
    typeof run.repositoryCommit !== "string" ||
    typeof run.serverVersion !== "string" ||
    !isRecord(run.pin) ||
    !isRecord(run.blood) ||
    typeof run.blood.version !== "string" ||
    typeof run.blood.commit !== "string" ||
    !Array.isArray(run.cases)
  ) {
    throw new TypeError("report requires a complete Run");
  }
  validatePin(run.pin);

  const cases: PublicCase[] = run.cases.map((entry) => {
    if (!isRecord(entry)) {
      throw new TypeError("case entry must be an object");
    }
    const caseEntry = entry as unknown as CaseRun;
    const control = caseEntry.control;
    const other = caseEntry.other;
    const error: PublicCaseError | null =
      typeof caseEntry.error === "string"
        ? "case_error"
        : missingTraceError(control, other);
    const differences =
      control !== undefined && other !== undefined
        ? compare(control, other).map((difference) => ({
            action: difference.action,
            path: difference.path,
            kind: difference.kind,
            detail: difference.detail,
          }))
        : [];
    const outcome: PublicCase["outcome"] =
      error !== null
        ? "error"
        : differences.length > 0
          ? "difference"
          : "match";
    return {
      key: publicKey(caseEntry.key),
      outcome,
      differences,
      error,
    };
  });

  const outcomes = {
    total: cases.length,
    match: cases.filter((entry) => entry.outcome === "match").length,
    difference: cases.filter((entry) => entry.outcome === "difference").length,
    error: cases.filter((entry) => entry.outcome === "error").length,
  };

  return {
    schemaVersion: 1,
    profileId: run.profileId,
    commits: {
      betterAuth: run.pin.commit,
      repository: run.repositoryCommit,
      blood: run.blood.commit,
    },
    versions: {
      node: run.pin.nodeVersion,
      sdk: run.pin.sdkVersion,
      betterAuth: run.pin.version,
      blood: run.blood.version,
      postgres: run.serverVersion,
    },
    pins: {
      betterAuth: publicPin(run.pin),
    },
    cases,
    outcomes,
  };
}
