import { randomBytes } from "node:crypto";
import type {
  Profile,
  ProfileDeliveryConfig,
  ProfileEmailOtpConfig,
  ProfileMagicLinkConfig,
  ProfileOptions,
  ProfilePhoneNumberConfig,
} from "../harness/profile.js";
import { defaultProfile } from "./default.js";
import { mappingProfile } from "./mappings.js";

export const MAGIC_LINK_TEMPLATE = "email.magic_link";
export const MAGIC_LINK_EFFECT = "magic_link.sent";

export const MAGIC_LINK_ENV = {
  emailUrl: "BLOOD_TEST_MAGIC_LINK_EMAIL_URL",
  emailToken: "BLOOD_TEST_MAGIC_LINK_EMAIL_TOKEN",
  smsUrl: "BLOOD_TEST_MAGIC_LINK_SMS_URL",
  smsToken: "BLOOD_TEST_MAGIC_LINK_SMS_TOKEN",
  trustRoots: "BLOOD_TEST_MAGIC_LINK_CA_FILE",
} as const;

export const MAGIC_LINK_FAIL_ENV = {
  emailUrl: "BLOOD_TEST_MAGIC_LINK_FAIL_EMAIL_URL",
  emailToken: "BLOOD_TEST_MAGIC_LINK_FAIL_EMAIL_TOKEN",
  smsUrl: "BLOOD_TEST_MAGIC_LINK_FAIL_SMS_URL",
  smsToken: "BLOOD_TEST_MAGIC_LINK_FAIL_SMS_TOKEN",
  trustRoots: "BLOOD_TEST_MAGIC_LINK_FAIL_CA_FILE",
} as const;

export const MAGIC_LINK_EMAIL_OTP_TEMPLATE = "email.email_otp";
export const MAGIC_LINK_VERIFICATION_TEMPLATE = "email.verification";
export const MAGIC_LINK_RESET_TEMPLATE = "email.reset_password";
export const MAGIC_LINK_PHONE_TEMPLATE = "sms.phone_number_otp";
export const MAGIC_LINK_PHONE_RESET_TEMPLATE = "sms.phone_number_reset";

export const MAGIC_LINK_USER_HOOK = "magic_link.user.created";
export const MAGIC_LINK_VERIFICATION_CREATE_HOOK =
  "magic_link.verification.created";
export const MAGIC_LINK_VERIFICATION_DELETE_HOOK =
  "magic_link.verification.deleted";

type MagicLinkEnvNames = {
  emailUrl: string;
  emailToken: string;
  trustRoots: string;
  smsUrl?: string;
  smsToken?: string;
};

export function magicLinkDeliveryConfig(
  env: MagicLinkEnvNames = MAGIC_LINK_ENV,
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
        name: MAGIC_LINK_TEMPLATE,
        channel: "email",
        body: "Sign in as {{email}} at {{url:url}}",
        link: "{{url:url}}",
      },
    ],
  };
}

function purposeDeliveryConfig(env: MagicLinkEnvNames): ProfileDeliveryConfig {
  return {
    allowPrivateIps: true,
    trustRootsEnv: env.trustRoots,
    email: {
      urlEnv: env.emailUrl,
      tokenEnv: env.emailToken,
      timeoutMs: 2000,
      maxResponseBytes: 4096,
    },
    sms: {
      urlEnv: env.smsUrl ?? MAGIC_LINK_ENV.smsUrl,
      tokenEnv: env.smsToken ?? MAGIC_LINK_ENV.smsToken,
      timeoutMs: 2000,
      maxResponseBytes: 4096,
    },
    templates: [
      {
        name: MAGIC_LINK_TEMPLATE,
        channel: "email",
        body: "Sign in as {{email}} at {{url:url}}",
        link: "{{url:url}}",
      },
      {
        name: MAGIC_LINK_EMAIL_OTP_TEMPLATE,
        channel: "email",
        body: "Your code is {{otp}} for {{type}} ({{email}})",
        link: "",
      },
      {
        name: MAGIC_LINK_VERIFICATION_TEMPLATE,
        channel: "email",
        body: "Verify {{email}} at {{url:url}}",
        link: "{{url:url}}",
      },
      {
        name: MAGIC_LINK_RESET_TEMPLATE,
        channel: "email",
        body: "Reset {{email}} at {{url:url}}",
        link: "{{url:url}}",
      },
      {
        name: MAGIC_LINK_PHONE_TEMPLATE,
        channel: "sms",
        body: "Your code is {{code}}",
        link: "",
      },
      {
        name: MAGIC_LINK_PHONE_RESET_TEMPLATE,
        channel: "sms",
        body: "Reset code {{code}}",
        link: "",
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
  };
}

export function defaultMagicLink(): ProfileMagicLinkConfig {
  return {
    expiresIn: 300,
    storeToken: "plain",
    sendMagicLink: {
      template: MAGIC_LINK_TEMPLATE,
      effect: MAGIC_LINK_EFFECT,
    },
  };
}

type MagicLinkProfileInput = {
  id: string;
  magicLink?: ProfileMagicLinkConfig;
  emailOtp?: ProfileEmailOtpConfig;
  phoneNumber?: ProfilePhoneNumberConfig;
  base?: Profile;
  options?: Record<string, unknown>;
  disableOriginCheck?: boolean;
  deliveryEnv?: MagicLinkEnvNames;
  delivery?: ProfileDeliveryConfig;
  effects?: Profile["effects"];
};

function magicLinkProfileFor(input: MagicLinkProfileInput): Profile {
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
    },
    session: {
      ...baseSession,
      ...(defaults.session as Record<string, unknown>),
    },
    rateLimit: inputOptions.rateLimit ?? baseRecord.rateLimit ?? defaults.rateLimit,
    trustedOrigins: defaults.trustedOrigins,
    logger: baseRecord.logger ?? defaults.logger,
    telemetry: baseRecord.telemetry ?? defaults.telemetry,
    advanced: {
      ...baseAdvanced,
      ...(defaults.advanced as Record<string, unknown>),
      ...(input.disableOriginCheck !== undefined
        ? { disableOriginCheck: input.disableOriginCheck }
        : {}),
      ...inputAdvanced,
    },
  };
  return {
    ...base,
    id: input.id,
    keys: { secret: randomBytes(32).toString("base64url") },
    options: options as ProfileOptions,
    delivery:
      input.delivery ??
      magicLinkDeliveryConfig(input.deliveryEnv ?? MAGIC_LINK_ENV),
    ...(input.magicLink !== undefined ? { magicLink: input.magicLink } : {}),
    ...(input.emailOtp !== undefined ? { emailOtp: input.emailOtp } : {}),
    ...(input.phoneNumber !== undefined
      ? { phoneNumber: input.phoneNumber }
      : {}),
    ...(input.effects !== undefined ? { effects: input.effects } : {}),
    fixture: () => {
      const suffix = randomBytes(8).toString("hex");
      return {
        user: {
          name: `Magic Link User ${suffix}`,
          email: `magic-link-${suffix}@example.test`,
          password: `synthetic-pass-${randomBytes(16).toString("hex")}`,
        },
      };
    },
  };
}

export const magicLinkProfile: Profile = magicLinkProfileFor({
  id: "magic_link",
  magicLink: defaultMagicLink(),
});

export const magicLinkDisabledProfile: Profile = magicLinkProfileFor({
  id: "magic_link-disabled",
});

export const magicLinkOriginProfile: Profile = magicLinkProfileFor({
  id: "magic_link-origin",
  magicLink: defaultMagicLink(),
  disableOriginCheck: false,
});

export const magicLinkAllowedAttemptsProfile: Profile = magicLinkProfileFor({
  id: "magic_link-allowed-attempts",
  magicLink: { ...defaultMagicLink(), allowedAttempts: 3 },
});

export const magicLinkHashedProfile: Profile = magicLinkProfileFor({
  id: "magic_link-hashed",
  magicLink: { ...defaultMagicLink(), storeToken: "hashed" },
});

export const magicLinkCustomHashProfile: Profile = magicLinkProfileFor({
  id: "magic_link-custom-hash",
  magicLink: { ...defaultMagicLink(), storeToken: "custom_hash" },
});

export const magicLinkHashedIdentifierProfile: Profile = magicLinkProfileFor({
  id: "magic_link-hashed-identifier",
  magicLink: { ...defaultMagicLink(), storeToken: "hashed" },
  options: {
    verification: { storeIdentifier: "hashed" },
  },
});

export const magicLinkOverrideIdentifierProfile: Profile = magicLinkProfileFor({
  id: "magic_link-override-identifier",
  magicLink: { ...defaultMagicLink(), storeToken: "hashed" },
  options: {
    verification: {
      storeIdentifier: {
        default: "plain",
        overrides: { "magic-link:": "hashed" },
      },
    },
  },
});

export const magicLinkFixedTokenProfile: Profile = magicLinkProfileFor({
  id: "magic_link-fixed-token",
  magicLink: {
    ...defaultMagicLink(),
    generateToken: { kind: "fixed", value: "fixed-magic-link-token" },
  },
});

export const magicLinkPrefixTokenProfile: Profile = magicLinkProfileFor({
  id: "magic_link-prefix-token",
  magicLink: {
    ...defaultMagicLink(),
    generateToken: { kind: "prefix", value: "ml_" },
  },
});

export const magicLinkSuffixTokenProfile: Profile = magicLinkProfileFor({
  id: "magic_link-suffix-token",
  magicLink: {
    ...defaultMagicLink(),
    generateToken: { kind: "suffix", value: "_lm" },
  },
});

export const magicLinkOptionsProfile: Profile = magicLinkProfileFor({
  id: "magic_link-options",
  magicLink: {
    expiresIn: 120,
    allowedAttempts: 3,
    disableSignUp: true,
    rateLimit: { window: 30, max: 5 },
    generateToken: { kind: "fixed", value: "options-token" },
    storeToken: "hashed",
    sendMagicLink: {
      template: MAGIC_LINK_TEMPLATE,
      effect: MAGIC_LINK_EFFECT,
    },
  },
});

export const magicLinkDisableSignUpProfile: Profile = magicLinkProfileFor({
  id: "magic_link-disable-sign-up",
  magicLink: { ...defaultMagicLink(), disableSignUp: true },
});

export const magicLinkFailureProfile: Profile = magicLinkProfileFor({
  id: "magic_link-failure",
  magicLink: defaultMagicLink(),
  deliveryEnv: MAGIC_LINK_FAIL_ENV,
});

export const magicLinkVetoProfile: Profile = magicLinkProfileFor({
  id: "magic_link-veto",
  magicLink: defaultMagicLink(),
  effects: {
    hooks: [
      {
        hook: "verification.create.before",
        name: "verification.create.before",
      },
    ],
  },
});

export const magicLinkDeleteVetoProfile: Profile = magicLinkProfileFor({
  id: "magic_link-delete-veto",
  magicLink: defaultMagicLink(),
  effects: {
    hooks: [
      {
        hook: "verification.delete.before",
        name: "verification.delete.before",
      },
    ],
  },
});

export const magicLinkValidateProfile: Profile = magicLinkProfileFor({
  id: "magic_link-validate",
  magicLink: defaultMagicLink(),
  options: {
    user: {
      validateUserInfo: {
        action: "create-user",
        method: "magic-link",
        providerId: "",
        errorCode: "magic_link_blocked",
        errorDescription: "Magic link sign-up is not allowed",
      },
    },
  },
});

export const magicLinkMappedProfile: Profile = magicLinkProfileFor({
  id: "magic_link-mapped",
  base: mappingProfile("uuid", "renamed"),
  magicLink: defaultMagicLink(),
});

export const magicLinkSerialProfile: Profile = magicLinkProfileFor({
  id: "magic_link-serial",
  base: mappingProfile("serial", "default"),
  magicLink: defaultMagicLink(),
});

export const magicLinkPurposesProfile: Profile = magicLinkProfileFor({
  id: "magic_link-purposes",
  magicLink: defaultMagicLink(),
  delivery: purposeDeliveryConfig(MAGIC_LINK_ENV),
  emailOtp: {
    otpLength: 6,
    expiresIn: 300,
    sendVerificationOTP: { template: MAGIC_LINK_EMAIL_OTP_TEMPLATE },
    allowedAttempts: 3,
    storeOTP: "plain",
    resendStrategy: "rotate",
  },
  phoneNumber: {
    otpLength: 6,
    expiresIn: 300,
    allowedAttempts: 3,
    sendOTP: { template: MAGIC_LINK_PHONE_TEMPLATE },
    sendPasswordResetOTP: { template: MAGIC_LINK_PHONE_RESET_TEMPLATE },
    signUpOnVerification: {
      getTempEmail: { kind: "prefix", value: "temp-" },
      getTempName: { kind: "fixed", value: "Phone User" },
    },
  },
  options: {
    emailVerification: {
      enabled: true,
      sendOnSignUp: false,
      sendOnSignIn: false,
      autoSignInAfterVerification: false,
    },
  },
  effects: {
    deliveries: [
      {
        delivery: "emailVerification",
        name: "email.verification",
        channel: "email",
        template: MAGIC_LINK_VERIFICATION_TEMPLATE,
      },
      {
        delivery: "resetPassword",
        name: "email.reset_password",
        channel: "email",
        template: MAGIC_LINK_RESET_TEMPLATE,
      },
    ],
  },
});

export const magicLinkRateLimitProfile: Profile = magicLinkProfileFor({
  id: "magic_link-rate-limit",
  magicLink: {
    ...defaultMagicLink(),
    rateLimit: { window: 60, max: 2 },
  },
  options: {
    rateLimit: {
      enabled: true,
      storage: "memory",
      window: 60,
      max: 100,
    },
  },
});

export const magicLinkHooksProfile: Profile = magicLinkProfileFor({
  id: "magic_link-hooks",
  magicLink: defaultMagicLink(),
  effects: {
    hooks: [
      { hook: "user.create.after", name: MAGIC_LINK_USER_HOOK },
      {
        hook: "verification.create.after",
        name: MAGIC_LINK_VERIFICATION_CREATE_HOOK,
      },
      {
        hook: "verification.delete.after",
        name: MAGIC_LINK_VERIFICATION_DELETE_HOOK,
      },
    ],
  },
});

export default magicLinkProfile;
