import type { InventoryRow } from "./inventory.js";
import { validatePin, type Pin } from "./reference.js";
import { compare, type Difference, type Trace } from "./trace.js";

export type CaseKey = Pick<
  InventoryRow,
  "feature" | "operation" | "visibility" | "method" | "path" | "mode"
>;

export type HostMode = "upstream" | "embedded" | "standalone";

export type PairingLabel =
  | "upstream/upstream"
  | "blood/blood:embedded"
  | "blood/blood:standalone"
  | "upstream/blood:embedded"
  | "upstream/blood:standalone"
  | "blood/upstream:embedded"
  | "blood/upstream:standalone";

export type CaseOutcome = "match" | "difference" | "error" | "skipped";

export type CaseRun = {
  key: CaseKey;
  control?: Trace;
  other?: Trace;
  error?: string;
  skipped?: boolean;
  host?: HostMode;
  pairing?: PairingLabel;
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
  suiteVersion?: string;
  host?: HostMode;
  pairing?: PairingLabel;
  cases: readonly CaseRun[];
};

export type PublicCaseError =
  | "case_error"
  | "missing_traces"
  | "missing_control_trace"
  | "missing_other_trace";

export type PublicCase = {
  key: CaseKey;
  outcome: CaseOutcome;
  differences: Difference[];
  error: PublicCaseError | null;
  host?: HostMode;
  pairing?: PairingLabel;
};

export type PublicReport = {
  schemaVersion: 1;
  profileId: string;
  suiteVersion?: string;
  host?: HostMode;
  pairing?: PairingLabel;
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
    skipped?: number;
  };
};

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

const SAFE_SUITE_VERSION = /^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$/;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function validateHost(host: unknown, context: string): HostMode {
  if (typeof host !== "string" || !ALLOWED_HOSTS.has(host as HostMode)) {
    throw new TypeError(`${context} host must be upstream, embedded, or standalone`);
  }
  return host as HostMode;
}

function validatePairing(pairing: unknown, context: string): PairingLabel {
  if (
    typeof pairing !== "string" ||
    !ALLOWED_PAIRINGS.has(pairing as PairingLabel)
  ) {
    throw new TypeError(`${context} pairing is not an allowed pairing label`);
  }
  return pairing as PairingLabel;
}

function validateSuiteVersion(suiteVersion: unknown): string {
  if (
    typeof suiteVersion !== "string" ||
    !SAFE_SUITE_VERSION.test(suiteVersion)
  ) {
    throw new TypeError(
      "suiteVersion must be a bounded identifier matching /^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$/",
    );
  }
  return suiteVersion;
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

const SAFE_SEGMENTS = new Set([
  // trace structure
  "actions",
  "effects",
  "final",
  "hooks",
  "deliveries",
  "cookies",
  "database",
  "tables",
  "rows",
  "columns",
  "added",
  "removed",
  "changed",
  "body",
  "sdk",
  "request",
  "data",
  "fields",
  "value",
  "error",
  "status",
  "index",
  "actor",
  "kind",
  "operation",
  "method",
  "path",
  "name",
  "channel",
  "target",
  "url",
  "peer",
  "sequence",
  "actionIndex",
  "table",
  "row",
  "before",
  "after",
  "type",
  // cookie attributes
  "expires",
  "maxAge",
  "httpOnly",
  "secure",
  "sameSite",
  "domain",
  // Better Auth tables and safe response/database field names
  "account",
  "session",
  "user",
  "verification",
  "id",
  "userId",
  "accountId",
  "email",
  "emailVerified",
  "image",
  "createdAt",
  "updatedAt",
  "expiresAt",
  "accessToken",
  "refreshToken",
  "idToken",
  "accessTokenExpiresAt",
  "refreshTokenExpiresAt",
  "providerId",
  "password",
  "token",
  "identifier",
  "verified",
  "twoFactor",
  "twoFactorEnabled",
  "twoFactorRedirect",
  "twoFactorMethods",
  "totpURI",
  "backupCodes",
  "failedVerificationCount",
  "lockedUntil",
  "callbackURL",
  "newEmail",
  "provider",
  "redirect",
  "state",
  "code",
  "scope",
  "clientId",
  "redirectUri",
  "codeVerifier",
  "oauthState",
  "nonce",
  "jti",
  "metadata",
]);

const SAFE_QUERY_PARAMETERS = new Set([
  "token",
  "callbackURL",
  "newEmail",
  "provider",
  "redirect",
  "state",
  "code",
  "error",
]);

const SAFE_COOKIE_SUFFIXES = new Set([
  "session_token",
  "session_data",
  "state",
  "pkce_code_verifier",
  "oauth_state",
  "dont_remember",
  "account_info",
  "two_factor",
  "trust_device",
  "passkey_challenge",
  "passkey_user_id",
  "webauthn_challenge",
]);

function isSafeCookieName(name: string): boolean {
  const match = /^(?:__Secure-|__Host-)?better-auth\.([A-Za-z0-9_]+)$/.exec(name);
  return Boolean(match?.[1] && SAFE_COOKIE_SUFFIXES.has(match[1]));
}

function sanitizeFieldSegment(segment: string): string {
  return segment
    .split(".")
    .map((part) => {
      const base = part.endsWith("[]") ? part.slice(0, -2) : part;
      if (base.length === 0) return "<redacted-key>";
      if (!SAFE_SEGMENTS.has(base)) return "<redacted-key>";
      return part;
    })
    .join(".");
}

function publicDifferencePath(rawPath: string): string {
  if (typeof rawPath !== "string") {
    throw new TypeError("difference path must be a string");
  }
  const segments = rawPath.split("/");
  const sanitized: string[] = [];
  for (let index = 0; index < segments.length; index++) {
    const segment = segments[index]!;
    const previous = index > 0 ? segments[index - 1] : undefined;
    if (segment.length === 0) {
      sanitized.push("<empty>");
    } else if (/^\d+$/.test(segment)) {
      sanitized.push(segment);
    } else if (segment.startsWith("query:")) {
      const name = segment.slice("query:".length);
      sanitized.push(
        `query:${SAFE_QUERY_PARAMETERS.has(name) ? name : "<redacted>"}`,
      );
    } else if (previous === "cookies") {
      sanitized.push(
        isSafeCookieName(segment) ? segment : "<redacted-cookie>",
      );
    } else if (previous === "fields") {
      sanitized.push(sanitizeFieldSegment(segment));
    } else if (SAFE_SEGMENTS.has(segment)) {
      sanitized.push(segment);
    } else {
      sanitized.push("<redacted-key>");
    }
  }
  return sanitized.join("/");
}

function publicDifference(difference: Difference): Difference {
  if (!isRecord(difference)) {
    throw new TypeError("difference entry must be an object");
  }
  if (
    typeof difference.path !== "string" ||
    typeof difference.kind !== "string" ||
    typeof difference.detail !== "string" ||
    (difference.action !== null && typeof difference.action !== "number")
  ) {
    throw new TypeError("difference entry is malformed");
  }
  return {
    action: difference.action,
    path: publicDifferencePath(difference.path),
    kind: difference.kind,
    detail: difference.detail,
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

  const suiteVersion =
    run.suiteVersion !== undefined
      ? validateSuiteVersion(run.suiteVersion)
      : undefined;
  const runHost =
    run.host !== undefined ? validateHost(run.host, "run") : undefined;
  const runPairing =
    run.pairing !== undefined
      ? validatePairing(run.pairing, "run")
      : undefined;

  const cases: PublicCase[] = run.cases.map((entry) => {
    if (!isRecord(entry)) {
      throw new TypeError("case entry must be an object");
    }
    const caseEntry = entry as unknown as CaseRun;
    const caseHost =
      caseEntry.host !== undefined
        ? validateHost(caseEntry.host, "case")
        : undefined;
    const casePairing =
      caseEntry.pairing !== undefined
        ? validatePairing(caseEntry.pairing, "case")
        : undefined;

    if (caseEntry.skipped === true) {
      const skippedCase: PublicCase = {
        key: publicKey(caseEntry.key),
        outcome: "skipped",
        differences: [],
        error: null,
      };
      if (caseHost !== undefined) skippedCase.host = caseHost;
      if (casePairing !== undefined) skippedCase.pairing = casePairing;
      return skippedCase;
    }

    const control = caseEntry.control;
    const other = caseEntry.other;
    const error: PublicCaseError | null =
      typeof caseEntry.error === "string"
        ? "case_error"
        : missingTraceError(control, other);
    const differences =
      control !== undefined && other !== undefined
        ? compare(control, other).map(publicDifference)
        : [];
    const outcome: CaseOutcome =
      error !== null
        ? "error"
        : differences.length > 0
          ? "difference"
          : "match";
    const result: PublicCase = {
      key: publicKey(caseEntry.key),
      outcome,
      differences,
      error,
    };
    if (caseHost !== undefined) result.host = caseHost;
    if (casePairing !== undefined) result.pairing = casePairing;
    return result;
  });

  const skippedCount = cases.filter((entry) => entry.outcome === "skipped").length;
  const outcomes: PublicReport["outcomes"] = {
    total: cases.length,
    match: cases.filter((entry) => entry.outcome === "match").length,
    difference: cases.filter((entry) => entry.outcome === "difference").length,
    error: cases.filter((entry) => entry.outcome === "error").length,
  };
  if (skippedCount > 0) {
    outcomes.skipped = skippedCount;
  }

  const publicReport: PublicReport = {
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
  if (suiteVersion !== undefined) publicReport.suiteVersion = suiteVersion;
  if (runHost !== undefined) publicReport.host = runHost;
  if (runPairing !== undefined) publicReport.pairing = runPairing;
  return publicReport;
}
