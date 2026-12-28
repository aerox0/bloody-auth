import { randomBytes } from "node:crypto";
import type {
  Profile,
  ProfileBearerConfig,
  ProfileOneTimeTokenConfig,
  ProfileOptions,
} from "../harness/profile.js";
import { defaultProfile } from "./default.js";
import { mappingProfile } from "./mappings.js";

function baseOptions(): Record<string, unknown> {
  const base = defaultProfile.options as Record<string, unknown>;
  return {
    ...base,
    trustedOrigins: ["https://trusted.example.test"],
    rateLimit: {
      enabled: false,
      storage: "memory",
      window: 10,
      max: 100,
    },
    emailAndPassword: {
      enabled: true,
      autoSignIn: true,
      minPasswordLength: 8,
      maxPasswordLength: 128,
      disableSignUp: false,
      requireEmailVerification: false,
    },
    session: {
      cookieCache: { enabled: false },
    },
    advanced: {
      disableOriginCheck: true,
      disableCSRFCheck: false,
    },
    logger: { disabled: true },
    telemetry: { enabled: false },
  };
}

function oneTimeTokenProfileFor(input: {
  id: string;
  bearer?: ProfileBearerConfig;
  oneTimeToken?: ProfileOneTimeTokenConfig;
  base?: Profile;
  options?: Record<string, unknown>;
  effects?: Profile["effects"];
}): Profile {
  const base = input.base ?? defaultProfile;
  const baseRecord = base.options as Record<string, unknown>;
  const baseAdvanced =
    typeof baseRecord.advanced === "object" && baseRecord.advanced !== null
      ? (baseRecord.advanced as Record<string, unknown>)
      : {};
  const baseEmail =
    typeof baseRecord.emailAndPassword === "object" &&
    baseRecord.emailAndPassword !== null
      ? (baseRecord.emailAndPassword as Record<string, unknown>)
      : {};
  const baseSession =
    typeof baseRecord.session === "object" && baseRecord.session !== null
      ? (baseRecord.session as Record<string, unknown>)
      : {};
  const defaults = baseOptions();
  const inputOptions = input.options ?? {};
  const inputAdvanced =
    typeof inputOptions.advanced === "object" && inputOptions.advanced !== null
      ? (inputOptions.advanced as Record<string, unknown>)
      : {};
  const options = {
    ...defaults,
    ...baseRecord,
    ...inputOptions,
    emailAndPassword: {
      ...baseEmail,
      ...(defaults.emailAndPassword as Record<string, unknown>),
      ...((inputOptions.emailAndPassword as Record<string, unknown>) ?? {}),
    },
    session: {
      ...baseSession,
      ...(defaults.session as Record<string, unknown>),
      ...((inputOptions.session as Record<string, unknown>) ?? {}),
    },
    rateLimit:
      inputOptions.rateLimit ?? baseRecord.rateLimit ?? defaults.rateLimit,
    trustedOrigins:
      inputOptions.trustedOrigins ??
      baseRecord.trustedOrigins ??
      defaults.trustedOrigins,
    logger: baseRecord.logger ?? defaults.logger,
    telemetry: baseRecord.telemetry ?? defaults.telemetry,
    advanced: {
      ...baseAdvanced,
      ...(defaults.advanced as Record<string, unknown>),
      ...inputAdvanced,
    },
  };
  return {
    ...base,
    id: input.id,
    keys: { secret: randomBytes(32).toString("base64url") },
    options: options as ProfileOptions,
    ...(input.bearer !== undefined ? { bearer: input.bearer } : {}),
    ...(input.oneTimeToken !== undefined
      ? { oneTimeToken: input.oneTimeToken }
      : {}),
    ...(input.effects !== undefined ? { effects: input.effects } : {}),
    fixture: () => {
      const suffix = randomBytes(8).toString("hex");
      return {
        user: {
          name: `One Time Token User ${suffix}`,
          email: `one-time-token-${suffix}@example.test`,
          password: `synthetic-pass-${randomBytes(16).toString("hex")}`,
        },
      };
    },
  };
}

export const oneTimeTokenProfile: Profile = oneTimeTokenProfileFor({
  id: "one_time_token",
  bearer: {},
  oneTimeToken: {},
});

export const oneTimeTokenDisabledProfile: Profile = oneTimeTokenProfileFor({
  id: "one_time_token-disabled",
});

export const bearerOnlyProfile: Profile = oneTimeTokenProfileFor({
  id: "one_time_token-bearer-only",
  bearer: {},
});

export const oneTimeTokenNoBearerProfile: Profile = oneTimeTokenProfileFor({
  id: "one_time_token-no-bearer",
  oneTimeToken: {},
});

export const bearerRequireSignatureProfile: Profile = oneTimeTokenProfileFor({
  id: "one_time_token-require-signature",
  bearer: { requireSignature: true },
  oneTimeToken: {},
});

export const oneTimeTokenFixedProfile: Profile = oneTimeTokenProfileFor({
  id: "one_time_token-fixed",
  bearer: {},
  oneTimeToken: {
    generateToken: { kind: "fixed", value: "fixed-one-time-token" },
  },
});

export const oneTimeTokenPrefixProfile: Profile = oneTimeTokenProfileFor({
  id: "one_time_token-prefix",
  bearer: {},
  oneTimeToken: {
    generateToken: { kind: "prefix", value: "ott_" },
  },
});

export const oneTimeTokenSuffixProfile: Profile = oneTimeTokenProfileFor({
  id: "one_time_token-suffix",
  bearer: {},
  oneTimeToken: {
    generateToken: { kind: "suffix", value: "_ott" },
  },
});

export const oneTimeTokenHashedProfile: Profile = oneTimeTokenProfileFor({
  id: "one_time_token-hashed",
  bearer: {},
  oneTimeToken: {
    storeToken: "hashed",
    generateToken: { kind: "fixed", value: "123456" },
  },
});

export const oneTimeTokenCustomHashProfile: Profile = oneTimeTokenProfileFor({
  id: "one_time_token-custom-hash",
  bearer: {},
  oneTimeToken: {
    storeToken: "custom_hash",
    generateToken: { kind: "fixed", value: "123456" },
  },
});

export const oneTimeTokenHashedIdentifierProfile: Profile = oneTimeTokenProfileFor({
  id: "one_time_token-hashed-identifier",
  bearer: {},
  oneTimeToken: {
    storeToken: "hashed",
    generateToken: { kind: "fixed", value: "123456" },
  },
  options: {
    verification: { storeIdentifier: "hashed" },
  },
});

export const oneTimeTokenOverrideIdentifierProfile: Profile = oneTimeTokenProfileFor({
  id: "one_time_token-override-identifier",
  bearer: {},
  oneTimeToken: {
    storeToken: "hashed",
    generateToken: { kind: "fixed", value: "123456" },
  },
  options: {
    verification: {
      storeIdentifier: {
        default: "plain",
        overrides: { "one-time-token:": "hashed" },
      },
    },
  },
});

export const oneTimeTokenExpiryProfile: Profile = oneTimeTokenProfileFor({
  id: "one_time_token-expiry",
  bearer: {},
  oneTimeToken: {
    expiresIn: 10,
    generateToken: { kind: "fixed", value: "expiry-token" },
  },
});

export const oneTimeTokenDisableClientProfile: Profile = oneTimeTokenProfileFor({
  id: "one_time_token-disable-client",
  bearer: {},
  oneTimeToken: { disableClientRequest: true },
});

export const oneTimeTokenCookieCacheProfile: Profile = oneTimeTokenProfileFor({
  id: "one_time_token-cookie-cache",
  bearer: {},
  oneTimeToken: {},
  options: {
    session: {
      cookieCache: {
        enabled: true,
        strategy: "compact",
        maxAge: 300,
        version: "1",
        refreshCache: false,
      },
    },
  },
});

export const oneTimeTokenDisableCookieProfile: Profile = oneTimeTokenProfileFor({
  id: "one_time_token-disable-cookie",
  bearer: {},
  oneTimeToken: { disableSetSessionCookie: true },
});

export const oneTimeTokenOttHeaderProfile: Profile = oneTimeTokenProfileFor({
  id: "one_time_token-ott-header",
  bearer: {},
  oneTimeToken: { setOttHeaderOnNewSession: true },
});

export const oneTimeTokenOttHeaderVetoProfile: Profile = oneTimeTokenProfileFor({
  id: "one_time_token-ott-header-veto",
  bearer: {},
  oneTimeToken: { setOttHeaderOnNewSession: true },
  effects: {
    hooks: [
      {
        hook: "verification.create.before",
        name: "verification.create.before",
      },
    ],
  },
});

export const oneTimeTokenCreateVetoProfile: Profile = oneTimeTokenProfileFor({
  id: "one_time_token-create-veto",
  bearer: {},
  oneTimeToken: {},
  effects: {
    hooks: [
      {
        hook: "verification.create.before",
        name: "verification.create.before",
      },
    ],
  },
});

export const oneTimeTokenMappedProfile: Profile = oneTimeTokenProfileFor({
  id: "one_time_token-mapped",
  base: mappingProfile("uuid", "renamed"),
  bearer: {},
  oneTimeToken: {
    generateToken: { kind: "fixed", value: "mapped-one-time-token" },
  },
});

export const oneTimeTokenSerialProfile: Profile = oneTimeTokenProfileFor({
  id: "one_time_token-serial",
  base: mappingProfile("serial", "default"),
  bearer: {},
  oneTimeToken: {
    generateToken: { kind: "fixed", value: "serial-one-time-token" },
  },
});

export default oneTimeTokenProfile;
