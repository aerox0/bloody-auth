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
  secrets?: readonly string[];
  cases: readonly CaseRun[];
};

export type PublicCase = {
  key: CaseKey;
  outcome: "match" | "difference" | "error";
  differences: Difference[];
  error: string | null;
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

function collectSecrets(run: Run): string[] {
  const secrets = new Set<string>();
  const add = (value: unknown) => {
    if (typeof value === "string" && value.length > 0) secrets.add(value);
  };
  const addUrl = (raw: string, includePathSegments: boolean) => {
    add(raw);
    try {
      const url = new URL(raw);
      add(url.username);
      add(url.password);
      try {
        add(decodeURIComponent(url.username));
        add(decodeURIComponent(url.password));
      } catch {
        // Keep the raw components when percent-decoding fails.
      }
      for (const [, value] of url.searchParams) add(value);
      add(url.hash);
      if (includePathSegments) {
        for (const segment of url.pathname.split("/")) {
          if (segment.length >= 8) {
            add(segment);
            try {
              add(decodeURIComponent(segment));
            } catch {
              // Keep the raw path segment when percent-decoding fails.
            }
          }
        }
      }
    } catch {
      // The raw string is still redacted when it is not a valid URL.
    }
  };

  for (const secret of run.secrets ?? []) add(secret);
  for (const entry of run.cases) {
    for (const trace of [entry.control, entry.other]) {
      if (!trace) continue;
      if (typeof trace.environment?.databaseUrl === "string") {
        addUrl(trace.environment.databaseUrl, false);
      }
      for (const cookie of Object.values(trace.final?.cookies ?? {})) {
        add(cookie.value);
      }
      for (const action of trace.actions ?? []) {
        for (const cookie of Object.values(action.cookies ?? {})) {
          add(cookie.value);
        }
      }
      for (const delivery of trace.effects?.deliveries ?? []) {
        if (typeof delivery.url === "string") addUrl(delivery.url, true);
      }
    }
  }
  return [...secrets].sort((left, right) => right.length - left.length);
}

function redactText(text: string, secrets: readonly string[]): string {
  let result = text;
  for (const secret of secrets) {
    result = result.split(secret).join("[redacted]");
  }
  return result;
}

function publicKey(key: CaseKey, secrets: readonly string[]): CaseKey {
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
    feature: redactText(key.feature, secrets),
    operation: redactText(key.operation, secrets),
    visibility: redactText(key.visibility, secrets),
    method: redactText(key.method, secrets),
    path: redactText(key.path, secrets),
    mode: redactText(key.mode, secrets),
  };
}

function publicPin(pin: Pin, secrets: readonly string[]): Pin {
  return {
    commit: redactText(pin.commit, secrets),
    version: redactText(pin.version, secrets),
    lockfileSha256: redactText(pin.lockfileSha256, secrets),
    nodeVersion: redactText(pin.nodeVersion, secrets),
    sdkVersion: redactText(pin.sdkVersion, secrets),
  };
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

  const secrets = collectSecrets(run);
  const redact = (text: string) => redactText(text, secrets);

  const cases: PublicCase[] = run.cases.map((entry) => {
    if (!isRecord(entry)) {
      throw new TypeError("case entry must be an object");
    }
    const caseEntry = entry as unknown as CaseRun;
    const control = caseEntry.control;
    const other = caseEntry.other;
    const differences =
      control !== undefined && other !== undefined
        ? compare(control, other).map((difference) => ({
            action: difference.action,
            path: redact(difference.path),
            kind: redact(difference.kind),
            detail: redact(difference.detail),
          }))
        : [];
    const error =
      typeof caseEntry.error === "string" ? redact(caseEntry.error) : null;
    const outcome: PublicCase["outcome"] =
      error !== null
        ? "error"
        : differences.length > 0
          ? "difference"
          : "match";
    return {
      key: publicKey(caseEntry.key, secrets),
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
    profileId: redact(run.profileId),
    commits: {
      betterAuth: redact(run.pin.commit),
      repository: redact(run.repositoryCommit),
      blood: redact(run.blood.commit),
    },
    versions: {
      node: redact(run.pin.nodeVersion),
      sdk: redact(run.pin.sdkVersion),
      betterAuth: redact(run.pin.version),
      blood: redact(run.blood.version),
      postgres: redact(run.serverVersion),
    },
    pins: {
      betterAuth: publicPin(run.pin, secrets),
    },
    cases,
    outcomes,
  };
}
