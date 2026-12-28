import { randomBytes } from "node:crypto";
import type {
  Profile,
  ProfileApiKeyConfig,
  ProfileOptions,
  ProfileOrganizationConfig,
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

function apiKeyOrganizationConfig(): ProfileOrganizationConfig {
  const standard = {
    organization: ["update", "delete"],
    member: ["create", "update", "delete"],
    invitation: ["create", "cancel"],
    team: ["create", "update", "delete"],
    ac: ["create", "read", "update", "delete"],
    apiKey: ["create", "read", "update", "delete"],
  };
  return {
    statements: standard,
    roles: {
      owner: standard,
      admin: {
        organization: ["update"],
        member: ["create", "update", "delete"],
        invitation: ["create", "cancel"],
        team: ["create", "update", "delete"],
        ac: ["create", "read", "update", "delete"],
        apiKey: ["create", "read", "update", "delete"],
      },
      member: {
        organization: [],
        member: [],
        invitation: [],
        team: [],
        ac: ["read"],
        apiKey: ["read"],
      },
      restricted: {
        organization: [],
        member: [],
        invitation: [],
        team: [],
        ac: ["read"],
      },
    },
  };
}

function apiKeyProfileFor(input: {
  id: string;
  apiKey?: ProfileApiKeyConfig;
  organization?: ProfileOrganizationConfig;
  base?: Profile;
  options?: Record<string, unknown>;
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
    ...(input.apiKey !== undefined ? { apiKey: input.apiKey } : {}),
    ...(input.organization !== undefined
      ? { organization: input.organization }
      : {}),
    fixture: () => {
      const suffix = randomBytes(8).toString("hex");
      return {
        user: {
          name: `API Key User ${suffix}`,
          email: `api-key-${suffix}@example.test`,
          password: `synthetic-pass-${randomBytes(16).toString("hex")}`,
        },
      };
    },
  };
}

export const apiKeyProfile: Profile = apiKeyProfileFor({
  id: "api_key",
  apiKey: {},
});

export const apiKeyDisabledProfile: Profile = apiKeyProfileFor({
  id: "api_key-disabled",
});

export const apiKeyOptionsProfile: Profile = apiKeyProfileFor({
  id: "api_key-options",
  apiKey: {
    enableMetadata: true,
    defaultPrefix: "sk_",
    startingCharactersConfig: { shouldStore: true, charactersLength: 10 },
    rateLimit: { enabled: false },
    permissions: { defaultPermissions: { files: ["read"] } },
  },
});

export const apiKeyNoStartProfile: Profile = apiKeyProfileFor({
  id: "api_key-no-start",
  apiKey: {
    startingCharactersConfig: { shouldStore: false },
    rateLimit: { enabled: false },
  },
});

export const apiKeyRestrictedProfile: Profile = apiKeyProfileFor({
  id: "api_key-restricted",
  apiKey: {
    requireName: true,
    minimumNameLength: 2,
    maximumNameLength: 8,
    minimumPrefixLength: 3,
    maximumPrefixLength: 5,
    keyExpiration: { defaultExpiresIn: 3600, minExpiresIn: 1, maxExpiresIn: 2 },
    rateLimit: { enabled: false },
  },
});

export const apiKeyExpirationDisabledProfile: Profile = apiKeyProfileFor({
  id: "api_key-expiration-disabled",
  apiKey: {
    keyExpiration: { disableCustomExpiresTime: true },
    rateLimit: { enabled: false },
  },
});

export const apiKeyDisabledHashingProfile: Profile = apiKeyProfileFor({
  id: "api_key-disabled-hashing",
  apiKey: {
    disableKeyHashing: true,
    rateLimit: { enabled: false },
  },
});

export const API_KEY_FIXED_GENERATOR_VALUE =
  "synthetic-fixed-api-key-0123456789abcdef0123456789abcdef-012345";

export const apiKeyFixedGeneratorProfile: Profile = apiKeyProfileFor({
  id: "api_key-fixed-generator",
  apiKey: {
    keyGenerator: { kind: "fixed", value: API_KEY_FIXED_GENERATOR_VALUE },
    rateLimit: { enabled: false },
  },
});

export const apiKeySessionProfile: Profile = apiKeyProfileFor({
  id: "api_key-session",
  apiKey: {
    enableSessionForAPIKeys: true,
    rateLimit: { enabled: false },
  },
});

export const apiKeySessionRateLimitProfile: Profile = apiKeyProfileFor({
  id: "api_key-session-rate-limit",
  apiKey: {
    enableSessionForAPIKeys: true,
    rateLimit: { enabled: true, timeWindow: 60000, maxRequests: 2 },
  },
});

export const apiKeyRateLimitProfile: Profile = apiKeyProfileFor({
  id: "api_key-rate-limit",
  apiKey: {
    rateLimit: { enabled: true, timeWindow: 60000, maxRequests: 2 },
  },
});

export const apiKeyCustomHeaderProfile: Profile = apiKeyProfileFor({
  id: "api_key-custom-header",
  apiKey: {
    apiKeyHeaders: ["x-api-key", "x-alt-api-key"],
    enableSessionForAPIKeys: true,
    rateLimit: { enabled: false },
  },
});

export const apiKeyMultiConfigProfile: Profile = apiKeyProfileFor({
  id: "api_key-multi-config",
  apiKey: {
    configurations: [
      {
        configId: "user-keys",
        defaultPrefix: "usr_",
        references: "user",
        enableSessionForAPIKeys: true,
        rateLimit: { enabled: false },
      },
      {
        configId: "org-keys",
        defaultPrefix: "org_",
        references: "organization",
        rateLimit: { enabled: false },
      },
      {
        configId: "default",
        defaultPrefix: "def_",
        rateLimit: { enabled: false },
      },
    ],
  },
  organization: apiKeyOrganizationConfig(),
});

export const apiKeyOrgProfile: Profile = apiKeyProfileFor({
  id: "api_key-org",
  apiKey: {
    configurations: [
      {
        configId: "user-keys",
        defaultPrefix: "usr_",
        references: "user",
        rateLimit: { enabled: false },
      },
      {
        configId: "org-keys",
        defaultPrefix: "org_",
        references: "organization",
        rateLimit: { enabled: false },
      },
    ],
  },
  organization: apiKeyOrganizationConfig(),
});

export const apiKeyNoDefaultProfile: Profile = apiKeyProfileFor({
  id: "api_key-no-default",
  apiKey: {
    configurations: [
      {
        configId: "only-keys",
        defaultPrefix: "only_",
        rateLimit: { enabled: false },
      },
    ],
  },
});

export const apiKeyMappedProfile: Profile = apiKeyProfileFor({
  id: "api_key-mapped",
  base: mappingProfile("uuid", "renamed"),
  apiKey: {
    rateLimit: { enabled: false },
    schema: {
      apikey: {
        modelName: "app_api_key",
        fields: {
          configId: "config_id",
          name: "key_name",
          start: "key_start",
          referenceId: "reference_id",
          prefix: "key_prefix",
          key: "key_hash",
          refillInterval: "refill_interval",
          refillAmount: "refill_amount",
          lastRefillAt: "last_refill_at",
          enabled: "is_enabled",
          rateLimitEnabled: "rate_limit_enabled",
          rateLimitTimeWindow: "rate_limit_time_window",
          rateLimitMax: "rate_limit_max",
          requestCount: "request_count",
          remaining: "remaining",
          lastRequest: "last_request",
          expiresAt: "expires_at",
          createdAt: "created_at",
          updatedAt: "updated_at",
          permissions: "permissions",
          metadata: "metadata",
        },
      },
    },
  },
});

export const apiKeySerialProfile: Profile = apiKeyProfileFor({
  id: "api_key-serial",
  base: mappingProfile("serial", "default"),
  apiKey: {
    rateLimit: { enabled: false },
  },
});

export const apiKeyConfiguredProfile: Profile = apiKeyProfileFor({
  id: "api_key-configured",
  base: mappingProfile("configured", "default"),
  apiKey: {
    rateLimit: { enabled: false },
  },
});

export default apiKeyProfile;
