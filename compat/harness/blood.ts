import { spawn, type ChildProcess } from "node:child_process";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { currentResourceOwner } from "./ownership.js";
import {
  assertLoopbackPostgresUrl,
  delay,
  isRecord,
  normalizeDirectInput,
  parsePeerEffectEvent,
  redactError,
  redactionSecrets,
  redactSecrets,
} from "./peer-common.js";
import { livePeers, type Peer, type PeerEffectListener } from "./peer.js";
import {
  parseDeliveryConfig,
  parseSyntheticKeys,
  parseVerificationStoreIdentifier,
  validateGenerateIdOption,
  validateProfileDeliveryConsistency,
  type GenerateIdFixture,
  type NormalizedVerificationStoreIdentifier,
  type Profile,
} from "./profile.js";
import { ensureBloodHosts } from "./probes.js";

const COMPAT_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const REPO_ROOT = resolve(COMPAT_ROOT, "..");
const READY_TIMEOUT_MS = 30_000;
const DIRECT_TIMEOUT_MS = 15_000;
const SHUTDOWN_GRACE_MS = 6_000;

export type BloodHostMode = "embedded" | "standalone";

type ReadyMessage = {
  kind: "ready";
  url: string;
  readyUrl: string;
};

type ExitInfo = {
  code: number | null;
  signal: NodeJS.Signals | null;
};

type SpawnedProcess = {
  child: ChildProcess;
  writeLine(line: string): Promise<void>;
  waitForReady(timeoutMs: number): Promise<ReadyMessage>;
  onMessage(listener: (value: unknown) => void): () => void;
  stderr(): string;
  isExited(): boolean;
  exitInfo(): Promise<ExitInfo>;
};

function requireRecord(value: unknown, label: string): Record<string, unknown> {
  if (!isRecord(value)) {
    throw new Error(`${label} must be an object`);
  }
  return value;
}

function rejectUnknownKeys(
  value: Record<string, unknown>,
  allowed: readonly string[],
  label: string,
): void {
  const allowedSet = new Set(allowed);
  for (const key of Object.keys(value)) {
    if (!allowedSet.has(key)) {
      throw new Error(`Blood host does not support profile option ${label}.${key}`);
    }
  }
}

function stringArray(value: unknown, label: string): string[] {
  if (!Array.isArray(value)) {
    throw new Error(`${label} must be a string array`);
  }
  return value.map((entry, index) => {
    if (typeof entry !== "string" || entry.length === 0) {
      throw new Error(`${label}[${index}] must be a non-empty string`);
    }
    return entry;
  });
}

function positiveInteger(value: unknown, label: string): number {
  if (
    typeof value !== "number" ||
    !Number.isFinite(value) ||
    !Number.isInteger(value) ||
    value <= 0
  ) {
    throw new Error(`${label} must be a positive integer`);
  }
  return value;
}

function nonNegativeInteger(value: unknown, label: string): number {
  if (
    typeof value !== "number" ||
    !Number.isFinite(value) ||
    !Number.isInteger(value) ||
    value < 0
  ) {
    throw new Error(`${label} must be a non-negative integer`);
  }
  return value;
}

type HostPolicyOptions = {
  rateLimitEnabled: boolean;
  rateLimitStorage: "memory" | "database";
  rateLimitWindow: number;
  rateLimitMax: number;
  rateLimitRules: Array<{
    pattern: string;
    enabled: boolean;
    windowSeconds: number;
    maxRequests: number;
  }>;
  trustedOrigins: string[];
  trustedProxies: string[];
  ipAddressHeaders: string[];
  ipv6Subnet: number;
  disableIpTracking: boolean;
  disableOriginCheck: boolean;
  disableCsrfCheck: boolean;
};

function hostPolicyOptions(profile: Profile): HostPolicyOptions {
  const options = profile.options as Record<string, unknown>;
  const supported = [
    "emailAndPassword",
    "emailVerification",
    "session",
    "user",
    "account",
    "verification",
    "logger",
    "telemetry",
    "trustedOrigins",
    "rateLimit",
    "advanced",
  ];
  for (const key of Object.keys(options)) {
    if (key === "plugins") continue;
    if (!supported.includes(key)) {
      throw new Error(`Blood host does not support profile option ${key}`);
    }
  }
  const result: HostPolicyOptions = {
    rateLimitEnabled: false,
    rateLimitStorage: "memory",
    rateLimitWindow: 10,
    rateLimitMax: 100,
    rateLimitRules: [],
    trustedOrigins: [],
    trustedProxies: [],
    ipAddressHeaders: ["x-forwarded-for"],
    ipv6Subnet: 64,
    disableIpTracking: false,
    disableOriginCheck: false,
    disableCsrfCheck: false,
  };

  if (options.trustedOrigins !== undefined) {
    result.trustedOrigins = stringArray(
      options.trustedOrigins,
      "options.trustedOrigins",
    );
  }

  if (options.rateLimit !== undefined) {
    const rateLimit = requireRecord(options.rateLimit, "options.rateLimit");
    rejectUnknownKeys(
      rateLimit,
      [
        "enabled",
        "storage",
        "window",
        "max",
        "customRules",
        "modelName",
        "fields",
      ],
      "options.rateLimit",
    );
    if (rateLimit.enabled !== undefined) {
      if (typeof rateLimit.enabled !== "boolean") {
        throw new Error("options.rateLimit.enabled must be a boolean");
      }
      result.rateLimitEnabled = rateLimit.enabled;
    }
    if (rateLimit.storage !== undefined) {
      if (rateLimit.storage === "memory" || rateLimit.storage === "database") {
        result.rateLimitStorage = rateLimit.storage;
      } else {
        throw new Error("options.rateLimit.storage must be memory or database");
      }
    }
    if (rateLimit.window !== undefined) {
      result.rateLimitWindow = positiveInteger(
        rateLimit.window,
        "options.rateLimit.window",
      );
    }
    if (rateLimit.max !== undefined) {
      result.rateLimitMax = positiveInteger(
        rateLimit.max,
        "options.rateLimit.max",
      );
    }
    if (rateLimit.customRules !== undefined) {
      const rules = requireRecord(
        rateLimit.customRules,
        "options.rateLimit.customRules",
      );
      for (const [pattern, rule] of Object.entries(rules)) {
        if (pattern.length === 0) {
          throw new Error("options.rateLimit.customRules keys must be non-empty");
        }
        if (rule === false) {
          result.rateLimitRules.push({
            pattern,
            enabled: false,
            windowSeconds: 0,
            maxRequests: 0,
          });
          continue;
        }
        const ruleRecord = requireRecord(
          rule,
          `options.rateLimit.customRules[${pattern}]`,
        );
        rejectUnknownKeys(
          ruleRecord,
          ["window", "max"],
          `options.rateLimit.customRules[${pattern}]`,
        );
        result.rateLimitRules.push({
          pattern,
          enabled: true,
          windowSeconds: positiveInteger(
            ruleRecord.window,
            `options.rateLimit.customRules[${pattern}].window`,
          ),
          maxRequests: positiveInteger(
            ruleRecord.max,
            `options.rateLimit.customRules[${pattern}].max`,
          ),
        });
      }
    }
  }

  if (options.advanced !== undefined) {
    const advanced = requireRecord(options.advanced, "options.advanced");
    rejectUnknownKeys(
      advanced,
      ["ipAddress", "disableOriginCheck", "disableCSRFCheck", "database"],
      "options.advanced",
    );
    if (advanced.database !== undefined) {
      const database = requireRecord(advanced.database, "options.advanced.database");
      rejectUnknownKeys(
        database,
        ["generateId"],
        "options.advanced.database",
      );
    }
    if (advanced.disableOriginCheck !== undefined) {
      if (typeof advanced.disableOriginCheck !== "boolean") {
        throw new Error("options.advanced.disableOriginCheck must be a boolean");
      }
      result.disableOriginCheck = advanced.disableOriginCheck;
    }
    if (advanced.disableCSRFCheck !== undefined) {
      if (typeof advanced.disableCSRFCheck !== "boolean") {
        throw new Error("options.advanced.disableCSRFCheck must be a boolean");
      }
      result.disableCsrfCheck = advanced.disableCSRFCheck;
    }
    if (advanced.ipAddress !== undefined) {
      const ipAddress = requireRecord(
        advanced.ipAddress,
        "options.advanced.ipAddress",
      );
      rejectUnknownKeys(
        ipAddress,
        [
          "trustedProxies",
          "ipv6Subnet",
          "ipAddressHeaders",
          "disableIpTracking",
        ],
        "options.advanced.ipAddress",
      );
      if (ipAddress.trustedProxies !== undefined) {
        result.trustedProxies = stringArray(
          ipAddress.trustedProxies,
          "options.advanced.ipAddress.trustedProxies",
        );
      }
      if (ipAddress.ipAddressHeaders !== undefined) {
        result.ipAddressHeaders = stringArray(
          ipAddress.ipAddressHeaders,
          "options.advanced.ipAddress.ipAddressHeaders",
        );
      }
      if (ipAddress.ipv6Subnet !== undefined) {
        if (
          typeof ipAddress.ipv6Subnet !== "number" ||
          !Number.isInteger(ipAddress.ipv6Subnet) ||
          ipAddress.ipv6Subnet < 0 ||
          ipAddress.ipv6Subnet > 128
        ) {
          throw new Error(
            "options.advanced.ipAddress.ipv6Subnet must be an integer from 0 to 128",
          );
        }
        result.ipv6Subnet = ipAddress.ipv6Subnet;
      }
      if (ipAddress.disableIpTracking !== undefined) {
        if (typeof ipAddress.disableIpTracking !== "boolean") {
          throw new Error(
            "options.advanced.ipAddress.disableIpTracking must be a boolean",
          );
        }
        result.disableIpTracking = ipAddress.disableIpTracking;
      }
    }
  }

  return result;
}

type HostEmailPasswordOptions = {
  enabled: boolean;
  autoSignIn: boolean;
  minPasswordLength: number;
  maxPasswordLength: number;
  disableSignUp: boolean;
  requireEmailVerification: boolean;
};

function hostEmailPasswordOptions(profile: Profile): HostEmailPasswordOptions {
  const result: HostEmailPasswordOptions = {
    enabled: true,
    autoSignIn: true,
    minPasswordLength: 8,
    maxPasswordLength: 128,
    disableSignUp: false,
    requireEmailVerification: false,
  };
  const raw = profile.options.emailAndPassword;
  if (raw === undefined) return result;
  const options = requireRecord(raw, "options.emailAndPassword");
  rejectUnknownKeys(
    options,
    [
      "enabled",
      "autoSignIn",
      "minPasswordLength",
      "maxPasswordLength",
      "disableSignUp",
      "requireEmailVerification",
    ],
    "options.emailAndPassword",
  );
  if (options.enabled !== undefined) {
    if (typeof options.enabled !== "boolean") {
      throw new Error("options.emailAndPassword.enabled must be a boolean");
    }
    result.enabled = options.enabled;
  }
  if (options.autoSignIn !== undefined) {
    if (typeof options.autoSignIn !== "boolean") {
      throw new Error("options.emailAndPassword.autoSignIn must be a boolean");
    }
    result.autoSignIn = options.autoSignIn;
  }
  if (options.minPasswordLength !== undefined) {
    result.minPasswordLength = positiveInteger(
      options.minPasswordLength,
      "options.emailAndPassword.minPasswordLength",
    );
  }
  if (options.maxPasswordLength !== undefined) {
    result.maxPasswordLength = positiveInteger(
      options.maxPasswordLength,
      "options.emailAndPassword.maxPasswordLength",
    );
  }
  if (options.disableSignUp !== undefined) {
    if (typeof options.disableSignUp !== "boolean") {
      throw new Error(
        "options.emailAndPassword.disableSignUp must be a boolean",
      );
    }
    result.disableSignUp = options.disableSignUp;
  }
  if (options.requireEmailVerification !== undefined) {
    if (typeof options.requireEmailVerification !== "boolean") {
      throw new Error(
        "options.emailAndPassword.requireEmailVerification must be a boolean",
      );
    }
    result.requireEmailVerification = options.requireEmailVerification;
  }
  return result;
}

type HostSessionOptions = {
  expiresIn: number;
  updateAge: number;
  freshAge: number;
  deferSessionRefresh: boolean;
  disableSessionRefresh: boolean;
  cookieCacheEnabled: boolean;
};

function hostSessionOptions(profile: Profile): HostSessionOptions {
  const result: HostSessionOptions = {
    expiresIn: 604800,
    updateAge: 86400,
    freshAge: 86400,
    deferSessionRefresh: false,
    disableSessionRefresh: false,
    cookieCacheEnabled: false,
  };
  const raw = profile.options.session;
  if (raw === undefined) return result;
  const options = requireRecord(raw, "options.session");
  rejectUnknownKeys(
    options,
    [
      "expiresIn",
      "updateAge",
      "freshAge",
      "deferSessionRefresh",
      "disableSessionRefresh",
      "cookieCache",
      "modelName",
      "fields",
      "additionalFields",
    ],
    "options.session",
  );
  if (options.expiresIn !== undefined) {
    result.expiresIn = positiveInteger(
      options.expiresIn,
      "options.session.expiresIn",
    );
  }
  if (options.updateAge !== undefined) {
    result.updateAge = nonNegativeInteger(
      options.updateAge,
      "options.session.updateAge",
    );
  }
  if (options.freshAge !== undefined) {
    result.freshAge = nonNegativeInteger(
      options.freshAge,
      "options.session.freshAge",
    );
  }
  if (options.deferSessionRefresh !== undefined) {
    if (typeof options.deferSessionRefresh !== "boolean") {
      throw new Error("options.session.deferSessionRefresh must be a boolean");
    }
    result.deferSessionRefresh = options.deferSessionRefresh;
  }
  if (options.disableSessionRefresh !== undefined) {
    if (typeof options.disableSessionRefresh !== "boolean") {
      throw new Error("options.session.disableSessionRefresh must be a boolean");
    }
    result.disableSessionRefresh = options.disableSessionRefresh;
  }
  if (options.cookieCache !== undefined) {
    const cookieCache = requireRecord(
      options.cookieCache,
      "options.session.cookieCache",
    );
    rejectUnknownKeys(
      cookieCache,
      ["enabled"],
      "options.session.cookieCache",
    );
    if (cookieCache.enabled !== undefined) {
      if (typeof cookieCache.enabled !== "boolean") {
        throw new Error("options.session.cookieCache.enabled must be a boolean");
      }
      result.cookieCacheEnabled = cookieCache.enabled;
    }
  }
  return result;
}

const CORE_MODEL_FIELDS: Record<string, readonly string[]> = {
  user: [
    "name",
    "email",
    "emailVerified",
    "image",
    "createdAt",
    "updatedAt",
  ],
  session: [
    "expiresAt",
    "token",
    "createdAt",
    "updatedAt",
    "ipAddress",
    "userAgent",
    "userId",
  ],
  account: [
    "accountId",
    "providerId",
    "userId",
    "accessToken",
    "refreshToken",
    "idToken",
    "accessTokenExpiresAt",
    "refreshTokenExpiresAt",
    "scope",
    "password",
    "createdAt",
    "updatedAt",
  ],
  verification: [
    "identifier",
    "value",
    "expiresAt",
    "createdAt",
    "updatedAt",
  ],
  rateLimit: ["key", "count", "lastRequest"],
};

type HostFieldMapping = { canonical: string; column: string };
type HostAdditionalField = {
  name: string;
  column: string;
  type: string;
  required: boolean;
  input: boolean;
  returned: boolean;
  unique: boolean;
  index: boolean;
  bigint: boolean;
  defaultJson?: string;
};
type HostModelMapping = {
  model: string;
  table: string;
  fields: HostFieldMapping[];
  additionalFields: HostAdditionalField[];
};

function parseHostFieldMappings(
  value: unknown,
  model: string,
  label: string,
): HostFieldMapping[] {
  const record = requireRecord(value, label);
  const allowed = CORE_MODEL_FIELDS[model] ?? [];
  const out: HostFieldMapping[] = [];
  for (const [canonical, column] of Object.entries(record)) {
    if (!allowed.includes(canonical)) {
      throw new Error(`Blood host does not support ${label}.${canonical}`);
    }
    if (typeof column !== "string" || column.length === 0) {
      throw new Error(`${label}.${canonical} must be a non-empty string`);
    }
    out.push({ canonical, column });
  }
  return out;
}

function parseHostAdditionalFields(
  value: unknown,
  label: string,
): HostAdditionalField[] {
  const record = requireRecord(value, label);
  const out: HostAdditionalField[] = [];
  for (const [name, rawSpec] of Object.entries(record)) {
    if (name.length === 0) {
      throw new Error(`${label} field names must be non-empty`);
    }
    const spec = requireRecord(rawSpec, `${label}.${name}`);
    rejectUnknownKeys(
      spec,
      [
        "type",
        "required",
        "defaultValue",
        "input",
        "returned",
        "fieldName",
        "index",
        "unique",
        "bigint",
      ],
      `${label}.${name}`,
    );
    const type = spec.type;
    if (
      type !== "string" &&
      type !== "number" &&
      type !== "boolean" &&
      type !== "date" &&
      type !== "json" &&
      type !== "string[]" &&
      type !== "number[]"
    ) {
      throw new Error(`${label}.${name}.type is not supported`);
    }
    const boolValue = (key: string, fallback: boolean): boolean => {
      const entry = spec[key];
      if (entry === undefined) return fallback;
      if (typeof entry !== "boolean") {
        throw new Error(`${label}.${name}.${key} must be a boolean`);
      }
      return entry;
    };
    const fieldName = spec.fieldName;
    if (
      fieldName !== undefined &&
      (typeof fieldName !== "string" || fieldName.length === 0)
    ) {
      throw new Error(`${label}.${name}.fieldName must be a non-empty string`);
    }
    const bigint = boolValue("bigint", false);
    if (bigint && type !== "number") {
      throw new Error(`${label}.${name}.bigint requires type number`);
    }
    const field: HostAdditionalField = {
      name,
      column: (fieldName as string | undefined) ?? name,
      type,
      required: boolValue("required", false),
      input: boolValue("input", true),
      returned: boolValue("returned", true),
      unique: boolValue("unique", false),
      index: boolValue("index", false),
      bigint,
    };
    if (Object.prototype.hasOwnProperty.call(spec, "defaultValue")) {
      const defaultValue = spec.defaultValue;
      const serialized = JSON.stringify(defaultValue);
      if (serialized === undefined) {
        throw new Error(`${label}.${name}.defaultValue is not serializable`);
      }
      field.defaultJson = serialized;
    }
    out.push(field);
  }
  return out;
}

function parseHostModelMapping(
  model: string,
  raw: unknown,
  allowAdditional: boolean,
): HostModelMapping | null {
  const record = requireRecord(raw, `options.${model}`);
  const allowedKeys = ["modelName", "fields", "additionalFields"];
  const present = allowedKeys.filter((key) =>
    Object.prototype.hasOwnProperty.call(record, key),
  );
  if (present.length === 0) return null;
  if (!allowAdditional && record.additionalFields !== undefined) {
    throw new Error(`Blood host does not support options.${model}.additionalFields`);
  }
  const modelName = record.modelName;
  if (
    modelName !== undefined &&
    (typeof modelName !== "string" || modelName.length === 0)
  ) {
    throw new Error(`options.${model}.modelName must be a non-empty string`);
  }
  const table =
    (modelName as string | undefined) ??
    (model === "rateLimit" ? "rateLimit" : model);
  const fields =
    record.fields === undefined
      ? []
      : parseHostFieldMappings(record.fields, model, `options.${model}.fields`);
  const additionalFields =
    record.additionalFields === undefined
      ? []
      : parseHostAdditionalFields(
          record.additionalFields,
          `options.${model}.additionalFields`,
        );
  return { model, table, fields, additionalFields };
}

function hostModelMappings(profile: Profile): HostModelMapping[] {
  const options = profile.options as Record<string, unknown>;
  const mappings: HostModelMapping[] = [];
  for (const model of ["user", "session", "account", "verification"]) {
    const raw = options[model];
    if (raw === undefined) continue;
    const record = requireRecord(raw, `options.${model}`);
    if (model === "verification") {
      rejectUnknownKeys(
        record,
        [
          "modelName",
          "fields",
          "additionalFields",
          "storeIdentifier",
          "disableCleanup",
          "storeInDatabase",
        ],
        `options.${model}`,
      );
    } else if (model !== "session") {
      rejectUnknownKeys(
        record,
        ["modelName", "fields", "additionalFields"],
        `options.${model}`,
      );
    }
    const mapping = parseHostModelMapping(model, raw, true);
    if (mapping) mappings.push(mapping);
  }
  if (options.rateLimit !== undefined) {
    const mapping = parseHostModelMapping("rateLimit", options.rateLimit, false);
    if (mapping) mappings.push(mapping);
  }
  return mappings;
}

function hostIdGeneration(profile: Profile): {
  idGeneration: "text" | "uuid" | "serial" | "configured";
  generator?: Exclude<GenerateIdFixture, "text" | "uuid" | "serial">;
} {
  const options = profile.options as Record<string, unknown>;
  const fixture = validateGenerateIdOption(options);
  if (fixture === undefined || fixture === "text") {
    return { idGeneration: "text" };
  }
  if (fixture === "uuid" || fixture === "serial") {
    return { idGeneration: fixture };
  }
  return { idGeneration: "configured", generator: fixture };
}

function tomlString(value: string): string {
  return JSON.stringify(value);
}

type HostVerificationOptions = {
  storeInDatabase: boolean;
  disableCleanup: boolean;
  storeIdentifier: NormalizedVerificationStoreIdentifier;
};

function hostVerificationOptions(profile: Profile): HostVerificationOptions {
  const options = profile.options as Record<string, unknown>;
  const result: HostVerificationOptions = {
    storeInDatabase: true,
    disableCleanup: false,
    storeIdentifier: {
      default: { mode: "plain", salt: "" },
      overrides: [],
    },
  };
  const raw = options.verification;
  if (raw === undefined) return result;
  const record = requireRecord(raw, "options.verification");
  if (record.storeInDatabase !== undefined) {
    if (typeof record.storeInDatabase !== "boolean") {
      throw new Error("options.verification.storeInDatabase must be a boolean");
    }
    result.storeInDatabase = record.storeInDatabase;
  }
  if (record.disableCleanup !== undefined) {
    if (typeof record.disableCleanup !== "boolean") {
      throw new Error("options.verification.disableCleanup must be a boolean");
    }
    result.disableCleanup = record.disableCleanup;
  }
  if (record.storeIdentifier !== undefined) {
    result.storeIdentifier = parseVerificationStoreIdentifier(
      record.storeIdentifier,
      "options.verification.storeIdentifier",
    );
  }
  return result;
}

function hostConfigToml(profile: Profile): string {
  const emailPassword = hostEmailPasswordOptions(profile);
  const emailAndPassword = emailPassword.enabled;
  const rawEmailVerification = profile.options.emailVerification;
  if (rawEmailVerification !== undefined) {
    const record = requireRecord(
      rawEmailVerification,
      "options.emailVerification",
    );
    rejectUnknownKeys(record, ["enabled"], "options.emailVerification");
    if (
      record.enabled !== undefined &&
      typeof record.enabled !== "boolean"
    ) {
      throw new Error("options.emailVerification.enabled must be a boolean");
    }
  }
  const emailVerification =
    (rawEmailVerification as { enabled?: boolean } | undefined)?.enabled ===
    true;
  const sessionOptions = hostSessionOptions(profile);
  const sessionCache = sessionOptions.cookieCacheEnabled;
  const plugins = (profile.options as { plugins?: unknown }).plugins;
  if (Array.isArray(plugins) && plugins.length > 0) {
    throw new Error("Blood host does not support profile plugins");
  }
  const effects = profile.effects;
  // Verification hook fixtures are supplied by the probe-only direct layer
  // (never by the production server); other profile effects remain rejected.
  const unsupportedHooks = (effects?.hooks ?? []).some(
    (hook) => !hook.hook.startsWith("verification."),
  );
  if (unsupportedHooks) {
    throw new Error("Blood host does not support profile effects");
  }
  const delivery = profile.delivery !== undefined
    ? parseDeliveryConfig(profile.delivery)
    : undefined;
  validateProfileDeliveryConsistency({
    delivery,
    effects: profile.effects,
  });
  const deliveryFixtures: Array<{
    name: string;
    channel: string;
    template: string;
  }> = [];
  for (const fixture of effects?.deliveries ?? []) {
    if (fixture.delivery === "emailVerification") {
      throw new Error(
        "Blood host does not support email verification delivery fixtures",
      );
    }
    deliveryFixtures.push({
      name: fixture.name,
      channel: fixture.channel,
      template: fixture.template,
    });
  }
  const policy = hostPolicyOptions(profile);
  const mappings = hostModelMappings(profile);
  const verification = hostVerificationOptions(profile);
  const idOptions = hostIdGeneration(profile);
  const ruleLines: string[] = [];
  for (const rule of policy.rateLimitRules) {
    ruleLines.push(
      "",
      "[[auth.rate_limit_rules]]",
      `pattern = ${JSON.stringify(rule.pattern)}`,
      `enabled = ${rule.enabled ? "true" : "false"}`,
      `window_seconds = ${rule.windowSeconds}`,
      `max_requests = ${rule.maxRequests}`,
    );
  }
  return [
    "[server]",
    'host = "127.0.0.1"',
    "port = 0",
    'ready_host = "127.0.0.1"',
    "ready_port = 0",
    "",
    "[server.pool]",
    "max_size = 4",
    "min_idle = 0",
    "acquire_timeout_ms = 5000",
    "connect_timeout_ms = 10000",
    "",
    "[auth]",
    'origin_env = "BETTER_AUTH_URL"',
    'secret_env = "BETTER_AUTH_SECRET"',
    'secrets_env = "BETTER_AUTH_SECRETS"',
    'database_url_env = "DATABASE_URL"',
    `base_path = ${JSON.stringify(profile.basePath)}`,
    `schema = ${JSON.stringify(profile.schema)}`,
    'authority = "postgres"',
    `id_generation = ${tomlString(idOptions.idGeneration)}`,
    `session_expires_in = ${sessionOptions.expiresIn}`,
    `session_update_age = ${sessionOptions.updateAge}`,
    `session_fresh_age = ${sessionOptions.freshAge}`,
    `session_defer_refresh = ${sessionOptions.deferSessionRefresh ? "true" : "false"}`,
    `session_disable_refresh = ${sessionOptions.disableSessionRefresh ? "true" : "false"}`,
    "max_body_bytes = 1048576",
    "max_header_bytes = 8192",
    `rate_limit_enabled = ${policy.rateLimitEnabled ? "true" : "false"}`,
    `rate_limit_storage = ${JSON.stringify(policy.rateLimitStorage)}`,
    `rate_limit_window_seconds = ${policy.rateLimitWindow}`,
    `rate_limit_max_requests = ${policy.rateLimitMax}`,
    `trusted_origins = ${JSON.stringify(policy.trustedOrigins)}`,
    `trusted_proxies = ${JSON.stringify(policy.trustedProxies)}`,
    `ip_address_headers = ${JSON.stringify(policy.ipAddressHeaders)}`,
    `ipv6_subnet = ${policy.ipv6Subnet}`,
    `disable_ip_tracking = ${policy.disableIpTracking ? "true" : "false"}`,
    `disable_origin_check = ${policy.disableOriginCheck ? "true" : "false"}`,
    `disable_csrf_check = ${policy.disableCsrfCheck ? "true" : "false"}`,
    ...ruleLines,
    ...(idOptions.generator
      ? [
          "",
          "[auth.id_generator]",
          `kind = ${tomlString(idOptions.generator.fixture)}`,
          `prefix = ${tomlString(idOptions.generator.prefix)}`,
          ...(idOptions.generator.fixture === "deterministic"
            ? [`start = ${idOptions.generator.start ?? 1}`]
            : []),
        ]
      : []),
    ...mappings.flatMap((mapping) => [
      "",
      "[[auth.models]]",
      `model = ${tomlString(mapping.model)}`,
      `table = ${tomlString(mapping.table)}`,
      ...mapping.fields.flatMap((field) => [
        "[[auth.models.fields]]",
        `canonical = ${tomlString(field.canonical)}`,
        `column = ${tomlString(field.column)}`,
      ]),
      ...mapping.additionalFields.flatMap((field) => [
        "[[auth.models.additional_fields]]",
        `name = ${tomlString(field.name)}`,
        `column = ${tomlString(field.column)}`,
        `type = ${tomlString(field.type)}`,
        `required = ${field.required ? "true" : "false"}`,
        `input = ${field.input ? "true" : "false"}`,
        `returned = ${field.returned ? "true" : "false"}`,
        `unique = ${field.unique ? "true" : "false"}`,
        `index = ${field.index ? "true" : "false"}`,
        `bigint = ${field.bigint ? "true" : "false"}`,
        ...(field.defaultJson !== undefined
          ? [`default_json = ${tomlString(field.defaultJson)}`]
          : []),
      ]),
    ]),
    "",
    "[auth.features]",
    `email_and_password = ${emailAndPassword ? "true" : "false"}`,
    `email_verification = ${emailVerification ? "true" : "false"}`,
    `session_cache = ${sessionCache ? "true" : "false"}`,
    "",
    "[auth.email_password]",
    `auto_sign_in = ${emailPassword.autoSignIn ? "true" : "false"}`,
    `min_password_length = ${emailPassword.minPasswordLength}`,
    `max_password_length = ${emailPassword.maxPasswordLength}`,
    `disable_sign_up = ${emailPassword.disableSignUp ? "true" : "false"}`,
    `require_email_verification = ${emailPassword.requireEmailVerification ? "true" : "false"}`,
    "",
    "[auth.verification]",
    `store_in_database = ${verification.storeInDatabase ? "true" : "false"}`,
    `disable_cleanup = ${verification.disableCleanup ? "true" : "false"}`,
    `identifier_mode = ${tomlString(verification.storeIdentifier.default.mode)}`,
    `identifier_salt = ${tomlString(verification.storeIdentifier.default.salt)}`,
    ...verification.storeIdentifier.overrides.flatMap((entry) => [
      "",
      "[[auth.verification.identifier_overrides]]",
      `prefix = ${tomlString(entry.prefix)}`,
      `mode = ${tomlString(entry.identifier.mode)}`,
      `salt = ${tomlString(entry.identifier.salt)}`,
    ]),
    ...(delivery !== undefined
      ? [
          "",
          "[auth.delivery]",
          `allow_private_ips = ${delivery.allowPrivateIps === true ? "true" : "false"}`,
          ...(delivery.trustRootsEnv !== undefined
            ? [`trust_roots_env = ${tomlString(delivery.trustRootsEnv)}`]
            : []),
          ...(delivery.email !== undefined
            ? [
                "",
                "[auth.delivery.email]",
                `url_env = ${tomlString(delivery.email.urlEnv)}`,
                `token_env = ${tomlString(delivery.email.tokenEnv)}`,
                ...(delivery.email.timeoutMs !== undefined
                  ? [`timeout_ms = ${delivery.email.timeoutMs}`]
                  : []),
                ...(delivery.email.maxResponseBytes !== undefined
                  ? [`max_response_bytes = ${delivery.email.maxResponseBytes}`]
                  : []),
              ]
            : []),
          ...(delivery.sms !== undefined
            ? [
                "",
                "[auth.delivery.sms]",
                `url_env = ${tomlString(delivery.sms.urlEnv)}`,
                `token_env = ${tomlString(delivery.sms.tokenEnv)}`,
                ...(delivery.sms.timeoutMs !== undefined
                  ? [`timeout_ms = ${delivery.sms.timeoutMs}`]
                  : []),
                ...(delivery.sms.maxResponseBytes !== undefined
                  ? [`max_response_bytes = ${delivery.sms.maxResponseBytes}`]
                  : []),
              ]
            : []),
          ...delivery.templates.flatMap((template) => [
            "",
            "[[auth.delivery.templates]]",
            `name = ${tomlString(template.name)}`,
            `channel = ${tomlString(template.channel)}`,
            `body = ${tomlString(template.body)}`,
            `link = ${tomlString(template.link)}`,
          ]),
          ...deliveryFixtures.flatMap((fixture) => [
            "",
            "[[auth.delivery.effects]]",
            `name = ${tomlString(fixture.name)}`,
            `channel = ${tomlString(fixture.channel)}`,
            `template = ${tomlString(fixture.template)}`,
          ]),
        ]
      : []),
    "",
  ].join("\n");
}

/// Render the matched host TOML without spawning processes. Contains only
/// environment variable references and non-secret policy settings.
export function renderBloodHostConfig(profile: Profile): string {
  return hostConfigToml(profile);
}

function spawnProcess(
  binary: string,
  args: readonly string[],
  env: NodeJS.ProcessEnv,
  withStdin: boolean,
  redact: (text: string) => string,
): SpawnedProcess {
  const child = spawn(binary, [...args], {
    cwd: REPO_ROOT,
    env,
    stdio: withStdin ? ["pipe", "pipe", "pipe"] : ["ignore", "pipe", "pipe"],
  });
  let stderrText = "";
  let stdoutBuffer = "";
  let exited = false;
  let exitValue: ExitInfo = { code: null, signal: null };
  let resolveExit!: (info: ExitInfo) => void;
  const exitPromise = new Promise<ExitInfo>((resolveExitPromise) => {
    resolveExit = resolveExitPromise;
  });
  const listeners = new Set<(value: unknown) => void>();

  const markExited = (code: number | null, signal: NodeJS.Signals | null): void => {
    if (exited) return;
    exited = true;
    exitValue = { code, signal };
    resolveExit(exitValue);
    for (const listener of [...listeners]) {
      listener({ kind: "__exit__", code, signal });
    }
  };

  child.once("error", (error) => {
    stderrText = `${stderrText}\nprocess error: ${error.message}`.slice(-8192);
    markExited(null, null);
  });
  child.stdin?.on("error", () => {});
  child.once("exit", (code, signal) => markExited(code, signal));
  child.stderr?.on("data", (chunk: Buffer) => {
    stderrText = `${stderrText}${chunk.toString("utf8")}`.slice(-8192);
  });
  child.stdout?.on("data", (chunk: Buffer) => {
    stdoutBuffer += chunk.toString("utf8");
    let newline = stdoutBuffer.indexOf("\n");
    while (newline >= 0) {
      const line = stdoutBuffer.slice(0, newline).trim();
      stdoutBuffer = stdoutBuffer.slice(newline + 1);
      newline = stdoutBuffer.indexOf("\n");
      if (!line) continue;
      let parsed: unknown;
      try {
        parsed = JSON.parse(line);
      } catch {
        continue;
      }
      for (const listener of [...listeners]) {
        listener(parsed);
      }
    }
  });

  const onMessage = (listener: (value: unknown) => void): (() => void) => {
    listeners.add(listener);
    return () => {
      listeners.delete(listener);
    };
  };

  const exitDiagnostic = (): string => {
    const detail = [
      exitValue.code !== null ? `code ${exitValue.code}` : null,
      exitValue.signal ? `signal ${exitValue.signal}` : null,
    ]
      .filter((part): part is string => part !== null)
      .join(", ");
    const stderr = redact(stderrText.trim());
    return `Blood host exited (${detail || "unknown"})${stderr ? `: ${stderr}` : ""}`;
  };

  return {
    child,
    async writeLine(line: string): Promise<void> {
      if (exited) throw new Error("Blood host is closed");
      const stdin = child.stdin;
      if (!stdin) throw new Error("Blood host has no stdin channel");
      await new Promise<void>((resolveWrite, rejectWrite) => {
        stdin.write(`${line}\n`, (error) => {
          if (error) {
            rejectWrite(new Error(redact(error.message)));
            return;
          }
          resolveWrite();
        });
      });
    },
    waitForReady(timeoutMs: number): Promise<ReadyMessage> {
      return new Promise<ReadyMessage>((resolveReady, rejectReady) => {
        if (exited) {
          rejectReady(new Error(exitDiagnostic()));
          return;
        }
        let settled = false;
        let unsubscribe: () => void = () => {};
        const finish = (): void => {
          settled = true;
          clearTimeout(timer);
          unsubscribe();
        };
        const timer = setTimeout(() => {
          if (settled) return;
          finish();
          rejectReady(new Error("Timed out waiting for Blood host readiness"));
        }, timeoutMs);
        unsubscribe = onMessage((value) => {
          if (settled || !isRecord(value)) return;
          if (
            value.kind === "ready" &&
            typeof value.url === "string" &&
            typeof value.readyUrl === "string"
          ) {
            finish();
            resolveReady({
              kind: "ready",
              url: value.url,
              readyUrl: value.readyUrl,
            });
            return;
          }
          if (value.kind === "__exit__") {
            finish();
            rejectReady(new Error(exitDiagnostic()));
          }
        });
      });
    },
    onMessage,
    stderr(): string {
      return stderrText;
    },
    isExited(): boolean {
      return exited;
    },
    exitInfo(): Promise<ExitInfo> {
      return exitPromise;
    },
  };
}

function parseLoopbackOrigin(
  value: string,
  label: string,
  allowPath = false,
): URL {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new Error(`${label} is malformed`);
  }
  if (
    url.protocol !== "http:" ||
    url.hostname !== "127.0.0.1" ||
    !url.port ||
    url.username ||
    url.password ||
    (!allowPath && url.pathname !== "/") ||
    url.search ||
    url.hash
  ) {
    throw new Error(`${label} must be a loopback HTTP origin`);
  }
  return url;
}

async function waitForReadiness(
  readyUrl: string,
  timeoutMs: number,
  redact: (text: string) => string,
): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  let lastStatus = 0;
  while (Date.now() < deadline) {
    try {
      const response = await fetch(readyUrl, { redirect: "manual" });
      lastStatus = response.status;
      if (response.status === 200) {
        const body = (await response.json()) as { ready?: boolean };
        if (body.ready === true) return;
      } else {
        await response.text();
      }
    } catch {
      // The listener may not be accepting yet; retry until the deadline.
    }
    await delay(50);
  }
  throw new Error(
    redact(
      `Timed out waiting for Blood host readiness (last status ${lastStatus})`,
    ),
  );
}

async function terminateProcess(process: SpawnedProcess): Promise<void> {
  if (process.isExited()) return;
  process.child.kill("SIGTERM");
  const stopped = await Promise.race([
    process.exitInfo().then(() => true),
    delay(3000).then(() => false),
  ]);
  if (!stopped) {
    process.child.kill("SIGKILL");
    await process.exitInfo();
  }
}

export async function startBlood(
  mode: BloodHostMode,
  profile: Profile,
  url: string,
): Promise<Peer> {
  if (mode !== "embedded" && mode !== "standalone") {
    throw new TypeError(`Unsupported Blood host mode: ${String(mode)}`);
  }
  assertLoopbackPostgresUrl(url, "Blood");
  const secrets = redactionSecrets(url, profile);
  const redact = (text: string): string => redactSecrets(text, secrets);
  const hosts = await ensureBloodHosts();
  await mkdir("/tmp/opencode", { recursive: true });
  const directory = await mkdtemp("/tmp/opencode/bloody-auth-host-");
  const configPath = join(directory, "config.toml");
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    BETTER_AUTH_URL: profile.origin,
    DATABASE_URL: url,
  };
  const keys = parseSyntheticKeys(profile.keys, "Profile");
  if (keys.version !== undefined) {
    env.BETTER_AUTH_SECRETS = [
      `${keys.version}:${keys.secret}`,
      ...(keys.previous ?? []).map(
        (entry) => `${entry.version}:${entry.secret}`,
      ),
    ].join(",");
    if (keys.legacySecret !== undefined) {
      env.BETTER_AUTH_SECRET = keys.legacySecret;
    } else {
      delete env.BETTER_AUTH_SECRET;
    }
  } else {
    env.BETTER_AUTH_SECRET = keys.secret;
    delete env.BETTER_AUTH_SECRETS;
  }

  const processes: SpawnedProcess[] = [];
  const effectListeners = new Set<PeerEffectListener>();
  const pending = new Map<
    number,
    {
      resolve: (value: unknown) => void;
      reject: (error: Error) => void;
      timer: NodeJS.Timeout;
    }
  >();
  let probe: SpawnedProcess | null = null;
  let publicHost: SpawnedProcess | null = null;
  let nextId = 1;
  let closed = false;
  let closePromise: Promise<void> | null = null;
  let peerRef: Peer | null = null;

  const rejectPending = (error: Error): void => {
    for (const [id, entry] of pending) {
      clearTimeout(entry.timer);
      entry.reject(error);
      pending.delete(id);
    }
  };

  const attachProbeMessages = (process: SpawnedProcess): void => {
    process.onMessage((message) => {
      if (!isRecord(message)) return;
      if (message.kind === "__exit__") {
        const error = redactError(
          new Error("Blood probe host exited"),
          secrets,
        );
        rejectPending(error);
        return;
      }
      if (message.kind === "effect") {
        const event = parsePeerEffectEvent(message.effect);
        if (event) {
          for (const listener of [...effectListeners]) listener(event);
        }
        return;
      }
      if (message.kind === "result" && typeof message.id === "number") {
        const entry = pending.get(message.id);
        if (!entry) return;
        clearTimeout(entry.timer);
        pending.delete(message.id);
        if (message.ok === true) {
          entry.resolve(message.value === undefined ? null : message.value);
          return;
        }
        const errorRecord = isRecord(message.error) ? message.error : {};
        const error = new Error(
          redact(
            typeof errorRecord.message === "string"
              ? errorRecord.message
              : "Blood direct call failed",
          ),
        );
        if (typeof errorRecord.name === "string") {
          error.name = redact(errorRecord.name);
        }
        entry.reject(error);
      }
    });
  };

  const cleanupProcesses = async (): Promise<void> => {
    const cleanupErrors: unknown[] = [];
    if (probe && !probe.isExited()) {
      try {
        await probe.writeLine(JSON.stringify({ kind: "shutdown" }));
      } catch {
        // The channel may already be closed.
      }
      const stopped = await Promise.race([
        probe.exitInfo().then(() => true),
        delay(SHUTDOWN_GRACE_MS).then(() => false),
      ]);
      if (!stopped) {
        try {
          await terminateProcess(probe);
        } catch (error) {
          cleanupErrors.push(error);
        }
      }
    }
    for (const process of [...processes].reverse()) {
      try {
        await terminateProcess(process);
      } catch (error) {
        cleanupErrors.push(error);
      }
    }
    try {
      await rm(directory, { recursive: true, force: true });
    } catch (error) {
      cleanupErrors.push(error);
    }
    if (cleanupErrors.length > 0) {
      const message = cleanupErrors
        .map((error) => (error instanceof Error ? error.message : String(error)))
        .join("; ");
      throw new Error(redact(message));
    }
  };

  let hostUrl = "";
  try {
    await writeFile(configPath, hostConfigToml(profile), {
      encoding: "utf8",
      mode: 0o600,
    });
    if (mode === "embedded") {
      probe = spawnProcess(
        hosts.probe,
        ["serve", configPath],
        env,
        true,
        redact,
      );
      processes.push(probe);
      const ready = await probe.waitForReady(READY_TIMEOUT_MS);
      hostUrl = parseLoopbackOrigin(ready.url, "Blood public origin").origin;
      parseLoopbackOrigin(ready.readyUrl, "Blood readiness origin", true);
      attachProbeMessages(probe);
      await waitForReadiness(ready.readyUrl, READY_TIMEOUT_MS, redact);
    } else {
      publicHost = spawnProcess(
        hosts.server,
        ["serve", configPath],
        env,
        false,
        redact,
      );
      processes.push(publicHost);
      probe = spawnProcess(
        hosts.probe,
        ["sidecar", configPath],
        env,
        true,
        redact,
      );
      processes.push(probe);
      const [serverReady] = await Promise.all([
        publicHost.waitForReady(READY_TIMEOUT_MS),
        probe.waitForReady(READY_TIMEOUT_MS),
      ]);
      hostUrl = parseLoopbackOrigin(
        serverReady.url,
        "Blood public origin",
      ).origin;
      parseLoopbackOrigin(serverReady.readyUrl, "Blood readiness origin", true);
      attachProbeMessages(probe);
      await waitForReadiness(serverReady.readyUrl, READY_TIMEOUT_MS, redact);
    }
    const resolvedProbe = probe;
    const resolvedHost = publicHost;
    const peer: Peer = {
      url: hostUrl,
      async direct(operation, input) {
        if (typeof operation !== "string" || operation.length === 0) {
          throw new TypeError("direct operation must be a non-empty string");
        }
        if (typeof input !== "object" || input === null || Array.isArray(input)) {
          throw new TypeError("direct input must be an object");
        }
        if (closed) throw new Error("Blood peer is closed");
        if (!resolvedProbe || resolvedProbe.isExited()) {
          throw new Error("Blood probe host is closed");
        }
        const id = nextId++;
        const payload = normalizeDirectInput(input);
        return await new Promise<unknown>((resolveDirect, rejectDirect) => {
          const timer = setTimeout(() => {
            pending.delete(id);
            rejectDirect(new Error(`Direct operation timed out: ${operation}`));
          }, DIRECT_TIMEOUT_MS);
          pending.set(id, {
            resolve: resolveDirect,
            reject: rejectDirect,
            timer,
          });
          void resolvedProbe
            .writeLine(
              JSON.stringify({
                kind: "direct",
                id,
                operation,
                input: payload,
              }),
            )
            .catch((error: unknown) => {
              clearTimeout(timer);
              pending.delete(id);
              rejectDirect(
                error instanceof Error
                  ? new Error(redact(error.message))
                  : new Error(redact(String(error))),
              );
            });
        });
      },
      onEffect(listener) {
        if (typeof listener !== "function") {
          throw new TypeError("effect listener must be a function");
        }
        effectListeners.add(listener);
        return () => {
          effectListeners.delete(listener);
        };
      },
      async close() {
        if (closePromise) return closePromise;
        closePromise = (async () => {
          closed = true;
          effectListeners.clear();
          rejectPending(new Error("Blood peer is closed"));
          if (resolvedProbe && !resolvedProbe.isExited()) {
            try {
              await resolvedProbe.writeLine(JSON.stringify({ kind: "shutdown" }));
            } catch {
              // The channel may already be closed.
            }
            const stopped = await Promise.race([
              resolvedProbe.exitInfo().then(() => true),
              delay(SHUTDOWN_GRACE_MS).then(() => false),
            ]);
            if (!stopped) {
              await terminateProcess(resolvedProbe);
            }
          }
          if (resolvedHost && !resolvedHost.isExited()) {
            resolvedHost.child.kill("SIGTERM");
            const stopped = await Promise.race([
              resolvedHost.exitInfo().then(() => true),
              delay(SHUTDOWN_GRACE_MS).then(() => false),
            ]);
            if (!stopped) {
              await terminateProcess(resolvedHost);
            }
          }
          for (const process of [...processes].reverse()) {
            await terminateProcess(process);
          }
          await rm(directory, { recursive: true, force: true });
          if (peerRef) livePeers.delete(peerRef);
        })();
        return closePromise;
      },
    };
    peerRef = peer;
    livePeers.add(peer);
    currentResourceOwner()?.peers.add(peer);
    return peer;
  } catch (error) {
    rejectPending(redactError(error, secrets));
    await cleanupProcesses().catch(() => {});
    throw redactError(error, secrets);
  }
}

export { ensureBloodHosts };
