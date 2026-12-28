import { randomBytes } from "node:crypto";
import type {
  Profile,
  ProfileBearerConfig,
  ProfileDeviceAuthorizationConfig,
  ProfileOptions,
} from "../harness/profile.js";
import { defaultProfile } from "./default.js";
import { mappingProfile } from "./mappings.js";

const DEFAULT_CLIENTS = ["test-client", "valid-client-1", "valid-client-2"];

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

function deviceAuthorizationProfileFor(input: {
  id: string;
  bearer?: ProfileBearerConfig;
  deviceAuthorization?: ProfileDeviceAuthorizationConfig;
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
  const inputSession =
    typeof inputOptions.session === "object" && inputOptions.session !== null
      ? (inputOptions.session as Record<string, unknown>)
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
      ...inputSession,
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
    ...(input.deviceAuthorization !== undefined
      ? { deviceAuthorization: input.deviceAuthorization }
      : {}),
    ...(input.effects !== undefined ? { effects: input.effects } : {}),
    fixture: () => {
      const suffix = randomBytes(8).toString("hex");
      return {
        user: {
          name: `Device User ${suffix}`,
          email: `device-${suffix}@example.test`,
          password: `synthetic-pass-${randomBytes(16).toString("hex")}`,
        },
      };
    },
  };
}

function defaultDeviceAuthorization(
  overrides: Partial<ProfileDeviceAuthorizationConfig> = {},
): ProfileDeviceAuthorizationConfig {
  return {
    expiresIn: "5min",
    interval: "1s",
    clients: [...DEFAULT_CLIENTS],
    ...overrides,
  };
}

export const deviceAuthorizationProfile: Profile = deviceAuthorizationProfileFor({
  id: "device_authorization",
  bearer: {},
  deviceAuthorization: defaultDeviceAuthorization(),
});

export const deviceAuthorizationDisabledProfile: Profile =
  deviceAuthorizationProfileFor({
    id: "device_authorization-disabled",
  });

export const deviceAuthorizationCustomOptionsProfile: Profile =
  deviceAuthorizationProfileFor({
    id: "device_authorization-options",
    bearer: {},
    deviceAuthorization: {
      expiresIn: "1min",
      interval: "2s",
      deviceCodeLength: 12,
      userCodeLength: 6,
      clients: [...DEFAULT_CLIENTS],
    },
  });

export const deviceAuthorizationNoClientValidationProfile: Profile =
  deviceAuthorizationProfileFor({
    id: "device_authorization-no-client-validation",
    bearer: {},
    deviceAuthorization: {
      expiresIn: "5min",
      interval: "1s",
    },
  });

export const deviceAuthorizationCustomProfile: Profile =
  deviceAuthorizationProfileFor({
    id: "device_authorization-custom",
    bearer: {},
    deviceAuthorization: defaultDeviceAuthorization({
      generateDeviceCode: { kind: "fixed", value: "custom-device-code-12345" },
      generateUserCode: { kind: "fixed", value: "CUSTOM12" },
    }),
  });

export const deviceAuthorizationSequenceProfile: Profile =
  deviceAuthorizationProfileFor({
    id: "device_authorization-sequence",
    bearer: {},
    deviceAuthorization: defaultDeviceAuthorization({
      generateDeviceCode: {
        kind: "sequence",
        values: ["device-code-1", "device-code-1", "device-code-2"],
      },
      generateUserCode: {
        kind: "sequence",
        values: ["USERCODE1", "USERCODE1", "USERCODE2"],
      },
    }),
  });

export const deviceAuthorizationCollisionProfile: Profile =
  deviceAuthorizationProfileFor({
    id: "device_authorization-collision",
    bearer: {},
    deviceAuthorization: defaultDeviceAuthorization({
      generateDeviceCode: { kind: "fixed", value: "collide-device" },
      generateUserCode: { kind: "fixed", value: "COLLIDE1" },
    }),
  });

export const deviceAuthorizationOversizeDeviceProfile: Profile =
  deviceAuthorizationProfileFor({
    id: "device_authorization-oversize-device",
    bearer: {},
    deviceAuthorization: defaultDeviceAuthorization({
      generateDeviceCode: { kind: "fixed", value: "d".repeat(192) },
    }),
  });

export const deviceAuthorizationOversizeUserProfile: Profile =
  deviceAuthorizationProfileFor({
    id: "device_authorization-oversize-user",
    bearer: {},
    deviceAuthorization: defaultDeviceAuthorization({
      generateUserCode: { kind: "fixed", value: "u".repeat(192) },
    }),
  });

export const deviceAuthorizationUnicodeProfile: Profile =
  deviceAuthorizationProfileFor({
    id: "device_authorization-unicode",
    bearer: {},
    deviceAuthorization: defaultDeviceAuthorization({
      generateDeviceCode: { kind: "fixed", value: "🦋".repeat(191) },
    }),
  });

export const deviceAuthorizationExactUserCodeProfile: Profile =
  deviceAuthorizationProfileFor({
    id: "device_authorization-exact-user-code",
    bearer: {},
    deviceAuthorization: defaultDeviceAuthorization({
      generateUserCode: {
        kind: "sequence",
        values: ["Custom/User-Code", "Custom/User-Code2"],
      },
    }),
  });

export const deviceAuthorizationVerificationUriProfile: Profile =
  deviceAuthorizationProfileFor({
    id: "device_authorization-verification-uri",
    bearer: {},
    deviceAuthorization: defaultDeviceAuthorization({
      verificationUri: "/auth/device-verify",
    }),
  });

export const deviceAuthorizationVerificationAbsoluteProfile: Profile =
  deviceAuthorizationProfileFor({
    id: "device_authorization-verification-absolute",
    bearer: {},
    deviceAuthorization: defaultDeviceAuthorization({
      verificationUri: "https://myapp.example.test/device?lang=en",
    }),
  });

export const deviceAuthorizationEffectsProfile: Profile =
  deviceAuthorizationProfileFor({
    id: "device_authorization-effects",
    bearer: {},
    deviceAuthorization: defaultDeviceAuthorization({
      onDeviceAuthRequest: "device.auth.request",
    }),
  });

export const deviceAuthorizationCookieCacheProfile: Profile =
  deviceAuthorizationProfileFor({
    id: "device_authorization-cookie-cache",
    bearer: {},
    deviceAuthorization: defaultDeviceAuthorization(),
    options: {
      session: {
        cookieCache: { enabled: true, maxAge: 60 },
      },
    },
  });

export const deviceAuthorizationRateLimitProfile: Profile =
  deviceAuthorizationProfileFor({
    id: "device_authorization-rate-limit",
    bearer: {},
    deviceAuthorization: defaultDeviceAuthorization(),
    options: {
      rateLimit: {
        enabled: true,
        storage: "memory",
        window: 60,
        max: 100,
      },
    },
  });

export const deviceAuthorizationMappedProfile: Profile =
  deviceAuthorizationProfileFor({
    id: "device_authorization-mapped",
    base: mappingProfile("uuid", "renamed"),
    bearer: {},
    deviceAuthorization: defaultDeviceAuthorization({
      schema: {
        deviceCode: {
          modelName: "app_device_code",
          fields: {
            deviceCode: "device_code",
            userCode: "user_code",
            userId: "user_id",
            expiresAt: "expires_at",
            status: "status",
            lastPolledAt: "last_polled_at",
            pollingInterval: "polling_interval",
            clientId: "client_id",
            scope: "scope",
          },
        },
      },
    }),
  });

export const deviceAuthorizationSerialProfile: Profile =
  deviceAuthorizationProfileFor({
    id: "device_authorization-serial",
    base: mappingProfile("serial", "default"),
    bearer: {},
    deviceAuthorization: defaultDeviceAuthorization(),
  });

export const deviceAuthorizationConfiguredProfile: Profile =
  deviceAuthorizationProfileFor({
    id: "device_authorization-configured",
    base: mappingProfile("configured", "default"),
    bearer: {},
    deviceAuthorization: defaultDeviceAuthorization(),
  });

export default deviceAuthorizationProfile;
