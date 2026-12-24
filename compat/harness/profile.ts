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

export type ProfileHookFixture = {
  hook: "user.create.after";
  name: string;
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
  return cloneSerializable(options, "options", new Set()) as ProfileOptions;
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
      assertKnownKeys(
        hook,
        new Set(["hook", "name"]),
        `effects.hooks[${index}]`,
      );
      if (hook.hook !== "user.create.after") {
        throw new TypeError(
          `Unsupported hook fixture at Profile effects.hooks[${index}]`,
        );
      }
      if (typeof hook.name !== "string" || hook.name.length === 0) {
        throw new TypeError(
          `Profile effects.hooks[${index}].name must be a non-empty string`,
        );
      }
      return { hook: "user.create.after", name: hook.name };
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
  return {
    ...options,
    baseURL: profile.origin,
    basePath: profile.basePath,
    secret: profile.keys.secret,
    trustedOrigins: [...new Set([profile.origin, ...additional])],
    database,
  };
}
