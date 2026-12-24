import { createHash, randomBytes } from "node:crypto";
import type { BetterAuthOptions } from "better-auth";

export type SyntheticKeys = {
  secret: string;
};

export type ProfileFixture = {
  user: {
    name: string;
    email: string;
    password: string;
  };
};

export type ProfileOptions = Omit<
  BetterAuthOptions,
  | "database"
  | "baseURL"
  | "basePath"
  | "secret"
  | "secrets"
  | "secondaryStorage"
>;

export type ProfileHookFixture =
  | { hook: "user.create.after"; name: string }
  | { hook: "verification.create.before"; name: string; vetoValue?: string }
  | { hook: "verification.create.after"; name: string }
  | { hook: "verification.delete.before"; name: string; vetoValue?: string }
  | { hook: "verification.delete.after"; name: string };

export type NormalizedVerificationIdentifier = {
  mode: "plain" | "hashed" | "custom_sha256_hex";
  salt: string;
};

export type NormalizedVerificationStoreIdentifier = {
  default: NormalizedVerificationIdentifier;
  overrides: Array<{
    prefix: string;
    identifier: NormalizedVerificationIdentifier;
  }>;
};

export type ProfileDeliveryFixture = {
  delivery: "emailVerification";
  name: string;
  channel: "email";
};

export type ProfileEffects = {
  hooks?: readonly ProfileHookFixture[];
  deliveries?: readonly ProfileDeliveryFixture[];
};

export type Profile = {
  id: string;
  origin: string;
  basePath: string;
  schema: string;
  keys: SyntheticKeys;
  options: ProfileOptions;
  effects?: ProfileEffects;
  fixture: () => ProfileFixture;
};

export type ReferenceProfile = Omit<Profile, "fixture">;

export const CORE_TABLES = [
  "account",
  "session",
  "user",
  "verification",
] as const;

const RESERVED_OPTION_KEYS = [
  "database",
  "baseURL",
  "basePath",
  "secret",
  "secrets",
  "secondaryStorage",
] as const;

const PROFILE_KEYS = new Set([
  "id",
  "origin",
  "basePath",
  "schema",
  "keys",
  "options",
  "effects",
  "fixture",
]);

const REFERENCE_PROFILE_KEYS = new Set([
  "id",
  "origin",
  "basePath",
  "schema",
  "keys",
  "options",
  "effects",
]);

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

function assertKnownKeys(
  value: Record<string, unknown>,
  allowed: ReadonlySet<string>,
  label: string,
): void {
  for (const key of Object.keys(value)) {
    if (!allowed.has(key)) {
      throw new TypeError(`Profile has unsupported field ${key} at ${label}`);
    }
  }
}

function cloneSerializable(
  value: unknown,
  path: string,
  seen: Set<object>,
): unknown {
  if (
    value === null ||
    typeof value === "string" ||
    typeof value === "boolean"
  ) {
    return value;
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new TypeError(
        `Unsupported number value (must be a finite number) at Profile ${path}`,
      );
    }
    return value;
  }
  if (typeof value === "undefined") {
    throw new TypeError(`Unsupported undefined value at Profile ${path}`);
  }
  if (typeof value === "function") {
    throw new TypeError(`Unsupported function callback at Profile ${path}`);
  }
  if (typeof value !== "object") {
    throw new TypeError(
      `Unsupported ${typeof value} value at Profile ${path}`,
    );
  }
  if (seen.has(value)) {
    throw new TypeError(`Circular reference at Profile ${path}`);
  }
  seen.add(value);
  try {
    if (Array.isArray(value)) {
      return value.map((entry, index) =>
        cloneSerializable(entry, `${path}[${index}]`, seen),
      );
    }
    if (!isPlainRecord(value)) {
      throw new TypeError(
        `Unsupported non-plain value (must be a plain object) at Profile ${path}`,
      );
    }
    const cloned: Record<string, unknown> = {};
    for (const key of Object.keys(value)) {
      if (key === "__proto__" || key === "constructor" || key === "prototype") {
        throw new TypeError(`Unsupported key ${key} at Profile ${path}`);
      }
      cloned[key] = cloneSerializable(value[key], `${path}.${key}`, seen);
    }
    return cloned;
  } finally {
    seen.delete(value);
  }
}

function cloneOptions(options: unknown): ProfileOptions {
  if (!isPlainRecord(options)) {
    throw new TypeError("Profile options must be a plain object");
  }
  for (const reserved of RESERVED_OPTION_KEYS) {
    if (Object.prototype.hasOwnProperty.call(options, reserved)) {
      throw new TypeError(
        `Reserved field is not allowed at Profile options.${reserved}; use profile fields instead`,
      );
    }
  }
  if (Object.prototype.hasOwnProperty.call(options, "trustedOrigins")) {
    const origins = options.trustedOrigins;
    if (!Array.isArray(origins)) {
      throw new TypeError(
        "Profile options.trustedOrigins must be a string array",
      );
    }
    origins.forEach((origin, index) => {
      if (typeof origin !== "string" || origin.length === 0) {
        throw new TypeError(
          `Profile options.trustedOrigins[${index}] must be a non-empty string`,
        );
      }
    });
  }
  const cloned = cloneSerializable(options, "options", new Set()) as Record<
    string,
    unknown
  >;
  validateGenerateIdOption(cloned);
  validateVerificationOptions(cloned);
  return cloned as ProfileOptions;
}

export function normalizeVerificationIdentifier(
  value: unknown,
  label: string,
): NormalizedVerificationIdentifier {
  if (value === "plain") return { mode: "plain", salt: "" };
  if (value === "hashed") return { mode: "hashed", salt: "" };
  if (!isPlainRecord(value)) {
    throw new TypeError(
      `${label} must be "plain", "hashed", or a serializable hasher fixture`,
    );
  }
  const allowed = new Set(["fixture", "salt"]);
  for (const key of Object.keys(value)) {
    if (!allowed.has(key)) {
      throw new TypeError(`Unsupported verification identifier field ${key} at ${label}`);
    }
  }
  if (value.fixture !== "salted-sha256-hex") {
    throw new TypeError(
      `${label} must use the serializable salted-sha256-hex fixture`,
    );
  }
  if (typeof value.salt !== "string" || value.salt.length === 0) {
    throw new TypeError(`${label}.salt must be a non-empty string`);
  }
  return { mode: "custom_sha256_hex", salt: value.salt };
}

export function parseVerificationStoreIdentifier(
  value: unknown,
  label: string,
): NormalizedVerificationStoreIdentifier {
  if (isPlainRecord(value) && Object.prototype.hasOwnProperty.call(value, "default")) {
    const allowed = new Set(["default", "overrides"]);
    for (const key of Object.keys(value)) {
      if (!allowed.has(key)) {
        throw new TypeError(`Unsupported verification storeIdentifier field ${key} at ${label}`);
      }
    }
    const defaultIdentifier = normalizeVerificationIdentifier(
      value.default,
      `${label}.default`,
    );
    const overrides: NormalizedVerificationStoreIdentifier["overrides"] = [];
    if (value.overrides !== undefined) {
      if (!isPlainRecord(value.overrides)) {
        throw new TypeError(`${label}.overrides must be a plain object`);
      }
      for (const [prefix, option] of Object.entries(value.overrides)) {
        if (prefix.length === 0) {
          throw new TypeError(`${label}.overrides keys must be non-empty`);
        }
        overrides.push({
          prefix,
          identifier: normalizeVerificationIdentifier(
            option,
            `${label}.overrides[${prefix}]`,
          ),
        });
      }
    }
    return { default: defaultIdentifier, overrides };
  }
  return {
    default: normalizeVerificationIdentifier(value, label),
    overrides: [],
  };
}

function validateVerificationOptions(options: Record<string, unknown>): void {
  if (options.verification === undefined) return;
  if (!isPlainRecord(options.verification)) {
    throw new TypeError("Profile options.verification must be a plain object");
  }
  const verification = options.verification;
  if (verification.storeInDatabase !== undefined) {
    if (typeof verification.storeInDatabase !== "boolean") {
      throw new TypeError("Profile options.verification.storeInDatabase must be a boolean");
    }
  }
  if (verification.disableCleanup !== undefined) {
    if (typeof verification.disableCleanup !== "boolean") {
      throw new TypeError("Profile options.verification.disableCleanup must be a boolean");
    }
  }
  if (verification.storeIdentifier !== undefined) {
    parseVerificationStoreIdentifier(
      verification.storeIdentifier,
      "options.verification.storeIdentifier",
    );
  }
}

function runtimeVerificationIdentifier(
  identifier: NormalizedVerificationIdentifier,
): unknown {
  if (identifier.mode === "plain") return "plain";
  if (identifier.mode === "hashed") return "hashed";
  const salt = identifier.salt;
  return {
    hash: async (value: string): Promise<string> =>
      createHash("sha256")
        .update(`${salt}:${value}`, "utf8")
        .digest("hex"),
  };
}

function runtimeVerificationStoreIdentifier(
  parsed: NormalizedVerificationStoreIdentifier,
  original: unknown,
): unknown {
  const hasOverrides =
    isPlainRecord(original) &&
    Object.prototype.hasOwnProperty.call(original, "default");
  if (!hasOverrides) {
    return runtimeVerificationIdentifier(parsed.default);
  }
  const overrides: Record<string, unknown> = {};
  for (const entry of parsed.overrides) {
    overrides[entry.prefix] = runtimeVerificationIdentifier(entry.identifier);
  }
  return {
    default: runtimeVerificationIdentifier(parsed.default),
    ...(parsed.overrides.length > 0 ? { overrides } : {}),
  };
}

export type GenerateIdFixture =
  | "text"
  | "uuid"
  | "serial"
  | { fixture: "deterministic"; prefix: string; start?: number }
  | { fixture: "prefixed"; prefix: string };

export function validateGenerateIdOption(
  options: Record<string, unknown>,
): GenerateIdFixture | undefined {
  const advanced = options.advanced;
  if (advanced === undefined) return undefined;
  if (!isPlainRecord(advanced)) {
    throw new TypeError("Profile options.advanced must be a plain object");
  }
  const database = advanced.database;
  if (database === undefined) return undefined;
  if (!isPlainRecord(database)) {
    throw new TypeError("Profile options.advanced.database must be a plain object");
  }
  const value = database.generateId;
  if (value === undefined) return undefined;
  if (typeof value === "string") {
    if (value === "text" || value === "uuid" || value === "serial") {
      return value;
    }
    throw new TypeError(
      "Profile options.advanced.database.generateId must be text, uuid, serial, or a supported fixture",
    );
  }
  if (!isPlainRecord(value)) {
    throw new TypeError(
      "Profile options.advanced.database.generateId must be a supported fixture",
    );
  }
  const allowed = new Set(["fixture", "prefix", "start"]);
  for (const key of Object.keys(value)) {
    if (!allowed.has(key)) {
      throw new TypeError(
        `Unsupported generateId fixture field ${key} at options.advanced.database.generateId`,
      );
    }
  }
  if (value.fixture !== "deterministic" && value.fixture !== "prefixed") {
    throw new TypeError(
      "Unsupported generateId fixture at options.advanced.database.generateId",
    );
  }
  if (typeof value.prefix !== "string" || value.prefix.length === 0) {
    throw new TypeError(
      "options.advanced.database.generateId.prefix must be a non-empty string",
    );
  }
  if (value.start !== undefined) {
    if (
      value.fixture !== "deterministic" ||
      typeof value.start !== "number" ||
      !Number.isInteger(value.start) ||
      value.start < 0
    ) {
      throw new TypeError(
        "options.advanced.database.generateId.start must be a non-negative integer for deterministic fixtures",
      );
    }
  }
  if (value.fixture === "deterministic") {
    return {
      fixture: "deterministic",
      prefix: value.prefix,
      ...(value.start !== undefined ? { start: value.start } : {}),
    };
  }
  return { fixture: "prefixed", prefix: value.prefix };
}

function base62(bytes: Uint8Array, length: number): string {
  const alphabet =
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
  let out = "";
  let index = 0;
  while (out.length < length) {
    if (index >= bytes.length) {
      throw new Error("Insufficient randomness for configured identifier");
    }
    const byte = bytes[index++]!;
    if (byte < 248) {
      out += alphabet[byte % 62];
    }
  }
  return out;
}

function configuredIdFunction(
  fixture: Exclude<GenerateIdFixture, "text" | "uuid" | "serial">,
): (input: { model?: string | undefined; size?: number | undefined }) => string {
  if (fixture.fixture === "prefixed") {
    return () => {
      const bytes = randomBytes(64);
      return `${fixture.prefix}${base62(bytes, 32)}`;
    };
  }
  const counters = new Map<string, number>();
  const start = fixture.start ?? 1;
  return ({ model }) => {
    const key = typeof model === "string" && model.length > 0 ? model : "unknown";
    const next = counters.get(key) ?? start;
    counters.set(key, next + 1);
    return `${fixture.prefix}${key}-${next}`;
  };
}

function cloneEffects(effects: unknown): ProfileEffects {
  if (!isPlainRecord(effects)) {
    throw new TypeError("Profile effects must be a plain object");
  }
  assertKnownKeys(effects, new Set(["hooks", "deliveries"]), "effects");
  const cloned: ProfileEffects = {};
  if (Object.prototype.hasOwnProperty.call(effects, "hooks")) {
    const hooks = effects.hooks;
    if (!Array.isArray(hooks)) {
      throw new TypeError("Profile effects.hooks must be an array");
    }
    cloned.hooks = hooks.map((hook, index) => {
      if (!isPlainRecord(hook)) {
        throw new TypeError(
          `Profile effects.hooks[${index}] must be a plain object`,
        );
      }
      const allowedHooks = new Set([
        "user.create.after",
        "verification.create.before",
        "verification.create.after",
        "verification.delete.before",
        "verification.delete.after",
      ]);
      if (typeof hook.hook !== "string" || !allowedHooks.has(hook.hook)) {
        throw new TypeError(
          `Unsupported hook fixture at Profile effects.hooks[${index}]`,
        );
      }
      const supportsVeto =
        hook.hook === "verification.create.before" ||
        hook.hook === "verification.delete.before";
      assertKnownKeys(
        hook,
        supportsVeto
          ? new Set(["hook", "name", "vetoValue"])
          : new Set(["hook", "name"]),
        `effects.hooks[${index}]`,
      );
      if (typeof hook.name !== "string" || hook.name.length === 0) {
        throw new TypeError(
          `Profile effects.hooks[${index}].name must be a non-empty string`,
        );
      }
      if (supportsVeto && hook.vetoValue !== undefined) {
        if (typeof hook.vetoValue !== "string" || hook.vetoValue.length === 0) {
          throw new TypeError(
            `Profile effects.hooks[${index}].vetoValue must be a non-empty string`,
          );
        }
      }
      if (hook.hook === "user.create.after") {
        return { hook: "user.create.after", name: hook.name };
      }
      if (supportsVeto) {
        return {
          hook: hook.hook as
            | "verification.create.before"
            | "verification.delete.before",
          name: hook.name,
          ...(hook.vetoValue !== undefined
            ? { vetoValue: hook.vetoValue as string }
            : {}),
        };
      }
      return {
        hook: hook.hook as
          | "verification.create.after"
          | "verification.delete.after",
        name: hook.name,
      };
    });
  }
  if (Object.prototype.hasOwnProperty.call(effects, "deliveries")) {
    const deliveries = effects.deliveries;
    if (!Array.isArray(deliveries)) {
      throw new TypeError("Profile effects.deliveries must be an array");
    }
    cloned.deliveries = deliveries.map((delivery, index) => {
      if (!isPlainRecord(delivery)) {
        throw new TypeError(
          `Profile effects.deliveries[${index}] must be a plain object`,
        );
      }
      assertKnownKeys(
        delivery,
        new Set(["delivery", "name", "channel"]),
        `effects.deliveries[${index}]`,
      );
      if (delivery.delivery !== "emailVerification") {
        throw new TypeError(
          `Unsupported delivery fixture at Profile effects.deliveries[${index}]`,
        );
      }
      if (typeof delivery.name !== "string" || delivery.name.length === 0) {
        throw new TypeError(
          `Profile effects.deliveries[${index}].name must be a non-empty string`,
        );
      }
      if (delivery.channel !== "email") {
        throw new TypeError(
          `Profile effects.deliveries[${index}].channel must be email`,
        );
      }
      return {
        delivery: "emailVerification",
        name: delivery.name,
        channel: "email",
      };
    });
  }
  return cloned;
}

function validateCoreFields(value: Record<string, unknown>, label: string): void {
  for (const field of ["id", "origin", "basePath", "schema"] as const) {
    if (typeof value[field] !== "string" || value[field].length === 0) {
      throw new TypeError(`${label} ${field} must be a non-empty string`);
    }
  }
  if (!isPlainRecord(value.keys)) {
    throw new TypeError(`${label} keys must be a plain object`);
  }
  assertKnownKeys(value.keys, new Set(["secret"]), `${label}.keys`);
  if (
    typeof value.keys.secret !== "string" ||
    value.keys.secret.length === 0
  ) {
    throw new TypeError(`${label} keys.secret must be a non-empty string`);
  }
}

export function referenceProfile(profile: Profile): ReferenceProfile {
  if (!isPlainRecord(profile)) {
    throw new TypeError("Profile must be a plain object");
  }
  assertKnownKeys(profile, PROFILE_KEYS, "profile");
  validateCoreFields(profile, "Profile");
  if (typeof profile.fixture !== "function") {
    throw new TypeError("Profile fixture must be a function");
  }
  const reference: ReferenceProfile = {
    id: profile.id,
    origin: profile.origin,
    basePath: profile.basePath,
    schema: profile.schema,
    keys: { secret: profile.keys.secret },
    options: cloneOptions(profile.options),
  };
  if (profile.effects !== undefined) {
    reference.effects = cloneEffects(profile.effects);
  }
  return reference;
}

export function validateReferenceProfile(
  value: unknown,
): asserts value is ReferenceProfile {
  if (!isPlainRecord(value)) {
    throw new TypeError("Reference profile must be a plain object");
  }
  assertKnownKeys(value, REFERENCE_PROFILE_KEYS, "reference profile");
  validateCoreFields(value, "Reference profile");
  cloneOptions(value.options);
  if (value.effects !== undefined) {
    cloneEffects(value.effects);
  }
}

export function withOrigin(profile: Profile, origin: string): Profile {
  if (typeof origin !== "string" || origin.length === 0) {
    throw new TypeError("Profile origin must be a non-empty string");
  }
  return { ...profile, origin };
}

export function referenceAuthOptions(
  profile: ReferenceProfile,
  database: unknown,
): Record<string, unknown> {
  validateReferenceProfile(profile);
  const { trustedOrigins: extraOrigins, ...options } = profile.options;
  const additional = Array.isArray(extraOrigins)
    ? (extraOrigins as string[])
    : [];
  const generateId = validateGenerateIdOption(
    options as Record<string, unknown>,
  );
  let resolvedOptions: Record<string, unknown> = { ...options };
  if (generateId !== undefined) {
    const advanced = isPlainRecord(options.advanced)
      ? { ...options.advanced }
      : {};
    const advancedDatabase = isPlainRecord(advanced.database)
      ? { ...advanced.database }
      : {};
    if (generateId === "text") {
      delete advancedDatabase.generateId;
    } else if (
      generateId === "uuid" ||
      generateId === "serial"
    ) {
      advancedDatabase.generateId = generateId;
    } else {
      advancedDatabase.generateId = configuredIdFunction(generateId);
    }
    advanced.database = advancedDatabase;
    resolvedOptions = { ...resolvedOptions, advanced };
  }
  if (isPlainRecord(options.verification)) {
    const originalVerification = options.verification;
    const verification: Record<string, unknown> = { ...originalVerification };
    if (originalVerification.storeIdentifier !== undefined) {
      const parsed = parseVerificationStoreIdentifier(
        originalVerification.storeIdentifier,
        "options.verification.storeIdentifier",
      );
      verification.storeIdentifier = runtimeVerificationStoreIdentifier(
        parsed,
        originalVerification.storeIdentifier,
      );
    }
    resolvedOptions = { ...resolvedOptions, verification };
  }
  return {
    ...resolvedOptions,
    baseURL: profile.origin,
    basePath: profile.basePath,
    secret: profile.keys.secret,
    trustedOrigins: [...new Set([profile.origin, ...additional])],
    database,
  };
}
