import { randomBytes } from "node:crypto";
import type {
  Profile,
  ProfileDeliveryConfig,
  ProfileOptions,
  ProfileTwoFactorConfig,
} from "../harness/profile.js";
import { defaultProfile } from "./default.js";
import { mappingProfile } from "./mappings.js";

export const TWO_FACTOR_TEMPLATE = "email.two_factor_otp";
export const TWO_FACTOR_EFFECT = "twoFactor.sendOTP";

export const TWO_FACTOR_ENV = {
  emailUrl: "BLOOD_TEST_TWO_FACTOR_EMAIL_URL",
  emailToken: "BLOOD_TEST_TWO_FACTOR_EMAIL_TOKEN",
  trustRoots: "BLOOD_TEST_TWO_FACTOR_CA_FILE",
} as const;

type TwoFactorEnvNames = {
  emailUrl: string;
  emailToken: string;
  trustRoots: string;
};

export function twoFactorDeliveryConfig(
  env: TwoFactorEnvNames,
): ProfileDeliveryConfig {
  return {
    allowPrivateIps: true,
    trustRootsEnv: env.trustRoots,
    email: {
      urlEnv: env.emailUrl,
      tokenEnv: env.emailToken,
      timeoutMs: 2000,
      maxResponseBytes: 4096,
    },
    templates: [
      {
        name: TWO_FACTOR_TEMPLATE,
        channel: "email",
        body: "Two-factor code for {{name}}: {{otp}}",
        link: "https://example.test/two-factor?code={{url:otp}}",
      },
    ],
  };
}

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
      autoSignIn: false,
      minPasswordLength: 8,
      maxPasswordLength: 128,
      disableSignUp: false,
      requireEmailVerification: false,
    },
    session: {
      cookieCache: {
        enabled: true,
        strategy: "compact",
        maxAge: 300,
        version: "1",
        refreshCache: false,
      },
    },
    advanced: {
      disableOriginCheck: true,
      disableCSRFCheck: false,
    },
  };
}

function defaultTwoFactor(): ProfileTwoFactorConfig {
  return {
    issuer: "Bloody Auth Test",
    totp: { digits: 6, period: 30 },
    otp: {
      period: 3,
      digits: 6,
      allowedAttempts: 5,
      storeOTP: "plain",
      sendOTP: {
        channel: "email",
        template: TWO_FACTOR_TEMPLATE,
        effect: TWO_FACTOR_EFFECT,
      },
    },
    backupCodes: {
      storeBackupCodes: "encrypted",
      amount: 10,
      length: 10,
    },
    accountLockout: {
      enabled: true,
      maxFailedAttempts: 10,
      durationSeconds: 900,
    },
    twoFactorCookieMaxAge: 600,
    trustDeviceMaxAge: 2592000,
  };
}

type TwoFactorProfileInput = {
  id: string;
  twoFactor?: ProfileTwoFactorConfig;
  env?: TwoFactorEnvNames;
  delivery?: ProfileDeliveryConfig;
  options?: Record<string, unknown>;
  base?: Profile;
};

function twoFactorProfileFor(input: TwoFactorProfileInput): Profile {
  const base = input.base ?? defaultProfile;
  const baseRecord = base.options as Record<string, unknown>;
  const baseAdvanced =
    typeof baseRecord.advanced === "object" && baseRecord.advanced !== null
      ? (baseRecord.advanced as Record<string, unknown>)
      : {};
  const defaults = baseOptions();
  const baseSession =
    typeof baseRecord.session === "object" && baseRecord.session !== null
      ? (baseRecord.session as Record<string, unknown>)
      : {};
  const defaultSession = defaults.session as Record<string, unknown>;
  const options = {
    ...defaults,
    ...baseRecord,
    ...(input.options ?? {}),
    emailAndPassword: defaults.emailAndPassword,
    session: {
      ...baseSession,
      cookieCache: defaultSession.cookieCache,
    },
    rateLimit: defaults.rateLimit,
    trustedOrigins: defaults.trustedOrigins,
    logger: baseRecord.logger ?? defaults.logger,
    telemetry: baseRecord.telemetry ?? defaults.telemetry,
    advanced: {
      ...baseAdvanced,
      disableOriginCheck: true,
      disableCSRFCheck: false,
    },
  };
  const twoFactor = input.twoFactor;
  return {
    ...base,
    id: input.id,
    keys: { secret: randomBytes(32).toString("base64url") },
    options: options as ProfileOptions,
    ...(input.delivery !== undefined
      ? { delivery: input.delivery }
      : twoFactor !== undefined && input.env !== undefined
        ? { delivery: twoFactorDeliveryConfig(input.env) }
        : {}),
    ...(twoFactor !== undefined ? { twoFactor } : {}),
    fixture: () => {
      const suffix = randomBytes(8).toString("hex");
      return {
        user: {
          name: `Two Factor User ${suffix}`,
          email: `two-factor-${suffix}@example.test`,
          password: `synthetic-pass-${randomBytes(16).toString("hex")}`,
        },
      };
    },
  };
}

export const twoFactorProfile: Profile = twoFactorProfileFor({
  id: "two_factor",
  twoFactor: defaultTwoFactor(),
  env: TWO_FACTOR_ENV,
});

export const twoFactorDisabledProfile: Profile = twoFactorProfileFor({
  id: "two_factor-disabled",
  env: TWO_FACTOR_ENV,
  delivery: twoFactorDeliveryConfig(TWO_FACTOR_ENV),
});

export const twoFactorSkipProfile: Profile = twoFactorProfileFor({
  id: "two_factor-skip",
  env: TWO_FACTOR_ENV,
  twoFactor: {
    ...defaultTwoFactor(),
    skipVerificationOnEnable: true,
  },
});

export const twoFactorPasswordlessProfile: Profile = twoFactorProfileFor({
  id: "two_factor-passwordless",
  env: TWO_FACTOR_ENV,
  twoFactor: {
    ...defaultTwoFactor(),
    allowPasswordless: true,
  },
});

export const twoFactorHashedOtpProfile: Profile = twoFactorProfileFor({
  id: "two_factor-hashed-otp",
  env: TWO_FACTOR_ENV,
  twoFactor: {
    ...defaultTwoFactor(),
    otp: {
      ...defaultTwoFactor().otp!,
      storeOTP: "hashed",
    },
  },
});

export const twoFactorEncryptedOtpProfile: Profile = twoFactorProfileFor({
  id: "two_factor-encrypted-otp",
  env: TWO_FACTOR_ENV,
  twoFactor: {
    ...defaultTwoFactor(),
    otp: {
      ...defaultTwoFactor().otp!,
      storeOTP: "encrypted",
    },
  },
});

export const twoFactorPlainBackupProfile: Profile = twoFactorProfileFor({
  id: "two_factor-plain-backup",
  env: TWO_FACTOR_ENV,
  twoFactor: {
    ...defaultTwoFactor(),
    backupCodes: {
      storeBackupCodes: "plain",
      amount: 10,
      length: 10,
    },
  },
});

export const twoFactorLockoutProfile: Profile = twoFactorProfileFor({
  id: "two_factor-lockout",
  env: TWO_FACTOR_ENV,
  twoFactor: {
    ...defaultTwoFactor(),
    accountLockout: {
      enabled: true,
      maxFailedAttempts: 3,
      durationSeconds: 60,
    },
  },
});

export const twoFactorCustomTableProfile: Profile = twoFactorProfileFor({
  id: "two_factor-custom-table",
  env: TWO_FACTOR_ENV,
  twoFactor: {
    ...defaultTwoFactor(),
    twoFactorTable: "custom_two_factor",
  },
});

export const twoFactorMappedProfile: Profile = twoFactorProfileFor({
  id: "two_factor-mapped",
  base: mappingProfile("uuid", "renamed"),
  env: TWO_FACTOR_ENV,
  twoFactor: {
    ...defaultTwoFactor(),
    twoFactorTable: "app_two_factor",
    schema: {
      twoFactor: {
        fields: {
          secret: "mfa_secret",
          backupCodes: "recovery_codes",
          userId: "owner_id",
          verified: "is_verified",
          failedVerificationCount: "failed_count",
          lockedUntil: "locked_until",
        },
      },
      user: {
        fields: {
          twoFactorEnabled: "mfa_enabled",
        },
      },
    },
  },
});

export const twoFactorShortAgeProfile: Profile = twoFactorProfileFor({
  id: "two_factor-short-age",
  env: TWO_FACTOR_ENV,
  twoFactor: {
    ...defaultTwoFactor(),
    twoFactorCookieMaxAge: 900,
    trustDeviceMaxAge: 604800,
  },
});

const { otp: _unusedOtp, ...twoFactorWithoutOtp } = defaultTwoFactor();
export const twoFactorNoOtpProfile: Profile = twoFactorProfileFor({
  id: "two_factor-no-otp",
  env: TWO_FACTOR_ENV,
  twoFactor: twoFactorWithoutOtp,
});

export const twoFactorTotpDisabledProfile: Profile = twoFactorProfileFor({
  id: "two_factor-totp-disabled",
  env: TWO_FACTOR_ENV,
  twoFactor: {
    ...defaultTwoFactor(),
    totp: { digits: 6, period: 30, disable: true },
  },
});
