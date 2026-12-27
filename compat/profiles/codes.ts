import { randomBytes } from "node:crypto";
import type {
  Profile,
  ProfileDeliveryConfig,
  ProfileEmailOtpConfig,
  ProfileOptions,
  ProfilePhoneNumberConfig,
} from "../harness/profile.js";
import { defaultProfile } from "./default.js";
import { mappingProfile } from "./mappings.js";

export const CODES_EMAIL_TEMPLATE = "email.email_otp";
export const CODES_PHONE_TEMPLATE = "sms.phone_number_otp";
export const CODES_PHONE_RESET_TEMPLATE = "sms.phone_number_reset";

export const CODES_ENV = {
  emailUrl: "BLOOD_TEST_CODES_EMAIL_URL",
  emailToken: "BLOOD_TEST_CODES_EMAIL_TOKEN",
  smsUrl: "BLOOD_TEST_CODES_SMS_URL",
  smsToken: "BLOOD_TEST_CODES_SMS_TOKEN",
  trustRoots: "BLOOD_TEST_CODES_CA_FILE",
} as const;

export const CODES_FAIL_ENV = {
  emailUrl: "BLOOD_TEST_CODES_FAIL_EMAIL_URL",
  emailToken: "BLOOD_TEST_CODES_FAIL_EMAIL_TOKEN",
  smsUrl: "BLOOD_TEST_CODES_FAIL_SMS_URL",
  smsToken: "BLOOD_TEST_CODES_FAIL_SMS_TOKEN",
  trustRoots: "BLOOD_TEST_CODES_FAIL_CA_FILE",
} as const;

type CodesEnvNames = {
  emailUrl: string;
  emailToken: string;
  smsUrl: string;
  smsToken: string;
  trustRoots: string;
};

export function codesDeliveryConfig(
  env: CodesEnvNames = CODES_ENV,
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
    sms: {
      urlEnv: env.smsUrl,
      tokenEnv: env.smsToken,
      timeoutMs: 2000,
      maxResponseBytes: 4096,
    },
    templates: [
      {
        name: CODES_EMAIL_TEMPLATE,
        channel: "email",
        body: "Your code is {{otp}} for {{type}} ({{email}})",
        link: "",
      },
      {
        name: CODES_PHONE_TEMPLATE,
        channel: "sms",
        body: "Your code is {{code}}",
        link: "",
      },
      {
        name: CODES_PHONE_RESET_TEMPLATE,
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

type CodesProfileInput = {
  id: string;
  emailOtp?: ProfileEmailOtpConfig;
  phoneNumber?: ProfilePhoneNumberConfig;
  username?: Profile["username"];
  base?: Profile;
  options?: Record<string, unknown>;
  disableOriginCheck?: boolean;
  deliveryEnv?: CodesEnvNames;
  effects?: Profile["effects"];
};

function codesProfileFor(input: CodesProfileInput): Profile {
  const base = input.base ?? defaultProfile;
  const baseRecord = base.options as Record<string, unknown>;
  const baseAdvanced =
    typeof baseRecord.advanced === "object" && baseRecord.advanced !== null
      ? (baseRecord.advanced as Record<string, unknown>)
      : {};
  const defaults = baseOptions();
  const options = {
    ...defaults,
    ...baseRecord,
    ...(input.options ?? {}),
    emailAndPassword: defaults.emailAndPassword,
    session: defaults.session,
    rateLimit: defaults.rateLimit,
    trustedOrigins: defaults.trustedOrigins,
    logger: baseRecord.logger ?? defaults.logger,
    telemetry: baseRecord.telemetry ?? defaults.telemetry,
    advanced: {
      ...baseAdvanced,
      disableOriginCheck: input.disableOriginCheck ?? true,
      disableCSRFCheck: false,
    },
  };
  return {
    ...base,
    id: input.id,
    keys: { secret: randomBytes(32).toString("base64url") },
    options: options as ProfileOptions,
    delivery: codesDeliveryConfig(input.deliveryEnv ?? CODES_ENV),
    ...(input.emailOtp !== undefined ? { emailOtp: input.emailOtp } : {}),
    ...(input.phoneNumber !== undefined ? { phoneNumber: input.phoneNumber } : {}),
    ...(input.username !== undefined ? { username: input.username } : {}),
    ...(input.effects !== undefined ? { effects: input.effects } : {}),
    fixture: () => {
      const suffix = randomBytes(8).toString("hex");
      return {
        user: {
          name: `Codes User ${suffix}`,
          email: `codes-${suffix}@example.test`,
          password: `synthetic-pass-${randomBytes(16).toString("hex")}`,
        },
      };
    },
  };
}

export function defaultEmailOtp(): ProfileEmailOtpConfig {
  return {
    otpLength: 6,
    expiresIn: 300,
    sendVerificationOTP: { template: CODES_EMAIL_TEMPLATE },
    allowedAttempts: 3,
    storeOTP: "plain",
    resendStrategy: "rotate",
    changeEmail: { enabled: true, verifyCurrentEmail: false },
  };
}

export function defaultPhoneNumber(): ProfilePhoneNumberConfig {
  return {
    otpLength: 6,
    expiresIn: 300,
    allowedAttempts: 3,
    sendOTP: { template: CODES_PHONE_TEMPLATE },
    sendPasswordResetOTP: { template: CODES_PHONE_RESET_TEMPLATE },
    signUpOnVerification: {
      getTempEmail: { kind: "prefix", value: "temp-" },
      getTempName: { kind: "prefix", value: "Phone User " },
    },
  };
}

export const codesProfile: Profile = codesProfileFor({
  id: "codes",
  emailOtp: defaultEmailOtp(),
  phoneNumber: defaultPhoneNumber(),
});

export const codesDisabledProfile: Profile = codesProfileFor({
  id: "codes-disabled",
});

export const codesEmailOtpOnlyProfile: Profile = codesProfileFor({
  id: "codes-email-otp-only",
  emailOtp: defaultEmailOtp(),
});

export const codesPhoneOnlyProfile: Profile = codesProfileFor({
  id: "codes-phone-only",
  phoneNumber: defaultPhoneNumber(),
});

export const codesEmailOtpOptionsProfile: Profile = codesProfileFor({
  id: "codes-email-otp-options",
  emailOtp: {
    ...defaultEmailOtp(),
    otpLength: 8,
    expiresIn: 120,
    sendVerificationOnSignUp: true,
    disableSignUp: true,
    allowedAttempts: 2,
    rateLimit: { window: 30, max: 5 },
  },
  phoneNumber: {
    ...defaultPhoneNumber(),
    otpLength: 7,
    expiresIn: 120,
    allowedAttempts: 2,
  },
});

export const codesStoreHashedProfile: Profile = codesProfileFor({
  id: "codes-store-hashed",
  emailOtp: { ...defaultEmailOtp(), storeOTP: "hashed" },
  phoneNumber: defaultPhoneNumber(),
});

export const codesStoreEncryptedProfile: Profile = codesProfileFor({
  id: "codes-store-encrypted",
  emailOtp: { ...defaultEmailOtp(), storeOTP: "encrypted" },
  phoneNumber: defaultPhoneNumber(),
});

export const codesStoreCustomHashProfile: Profile = codesProfileFor({
  id: "codes-store-custom-hash",
  emailOtp: { ...defaultEmailOtp(), storeOTP: "custom_hash" },
  phoneNumber: defaultPhoneNumber(),
});

export const codesStoreCustomEncryptProfile: Profile = codesProfileFor({
  id: "codes-store-custom-encrypt",
  emailOtp: { ...defaultEmailOtp(), storeOTP: "custom_encrypt" },
  phoneNumber: defaultPhoneNumber(),
});

export const codesResendReuseProfile: Profile = codesProfileFor({
  id: "codes-resend-reuse",
  emailOtp: { ...defaultEmailOtp(), resendStrategy: "reuse" },
  phoneNumber: defaultPhoneNumber(),
});

export const codesChangeEmailVerifyCurrentProfile: Profile = codesProfileFor({
  id: "codes-change-email-verify-current",
  emailOtp: {
    ...defaultEmailOtp(),
    changeEmail: { enabled: true, verifyCurrentEmail: true },
  },
  phoneNumber: defaultPhoneNumber(),
});

export const codesOverrideVerificationProfile: Profile = codesProfileFor({
  id: "codes-override-verification",
  emailOtp: {
    ...defaultEmailOtp(),
    overrideDefaultEmailVerification: true,
    sendVerificationOnSignUp: true,
  },
  phoneNumber: defaultPhoneNumber(),
  options: {
    emailVerification: {
      enabled: true,
      sendOnSignUp: true,
      autoSignInAfterVerification: true,
    },
  },
});

export const codesNoSendProfile: Profile = codesProfileFor({
  id: "codes-no-send",
  emailOtp: {
    otpLength: 6,
    expiresIn: 300,
    allowedAttempts: 3,
    storeOTP: "plain",
  },
  phoneNumber: {
    otpLength: 6,
    expiresIn: 300,
    allowedAttempts: 3,
  },
});

export const codesGenerateFixedProfile: Profile = codesProfileFor({
  id: "codes-generate-fixed",
  emailOtp: {
    ...defaultEmailOtp(),
    generateOTP: { kind: "fixed", value: "123456" },
    allowedAttempts: 2,
  },
  phoneNumber: {
    ...defaultPhoneNumber(),
    allowedAttempts: 2,
  },
});

export const codesPhoneRequireVerificationProfile: Profile = codesProfileFor({
  id: "codes-phone-require-verification",
  emailOtp: defaultEmailOtp(),
  phoneNumber: {
    ...defaultPhoneNumber(),
    requireVerification: true,
  },
});

export const codesPhoneValidatorProfile: Profile = codesProfileFor({
  id: "codes-phone-validator",
  emailOtp: defaultEmailOtp(),
  phoneNumber: {
    ...defaultPhoneNumber(),
    phoneNumberValidator: { kind: "regex", value: "^\\+[0-9]{7,15}$" },
  },
});

export const codesPhoneCustomVerifyProfile: Profile = codesProfileFor({
  id: "codes-phone-custom-verify",
  emailOtp: defaultEmailOtp(),
  phoneNumber: {
    ...defaultPhoneNumber(),
    verifyOTP: { kind: "fixed", value: "654321" },
  },
});

export const codesPhoneSignUpOptionsProfile: Profile = codesProfileFor({
  id: "codes-phone-signup-options",
  emailOtp: defaultEmailOtp(),
  phoneNumber: {
    ...defaultPhoneNumber(),
    signUpOnVerification: {
      getTempEmail: { kind: "suffix", value: "@phone.example.test" },
      getTempName: { kind: "fixed", value: "Phone Signup User" },
    },
  },
});

export const codesPhoneCallbackProfile: Profile = codesProfileFor({
  id: "codes-phone-callback",
  emailOtp: defaultEmailOtp(),
  phoneNumber: {
    ...defaultPhoneNumber(),
    callbackOnVerification: "phone.verified",
  },
});

export const codesMappedProfile: Profile = codesProfileFor({
  id: "codes-mapped",
  base: mappingProfile("uuid", "renamed"),
  emailOtp: defaultEmailOtp(),
  phoneNumber: {
    ...defaultPhoneNumber(),
    schema: {
      user: {
        fields: {
          phoneNumber: "phone_number",
          phoneNumberVerified: "phone_verified",
        },
      },
    },
  },
});

export const codesSerialProfile: Profile = codesProfileFor({
  id: "codes-serial",
  base: mappingProfile("serial", "default"),
  emailOtp: defaultEmailOtp(),
  phoneNumber: defaultPhoneNumber(),
});

export const codesOriginProfile: Profile = codesProfileFor({
  id: "codes-origin",
  emailOtp: defaultEmailOtp(),
  phoneNumber: defaultPhoneNumber(),
  disableOriginCheck: false,
});

export const codesPhoneNoSignUpProfile: Profile = codesProfileFor({
  id: "codes-phone-no-signup",
  emailOtp: defaultEmailOtp(),
  phoneNumber: {
    otpLength: 6,
    expiresIn: 300,
    allowedAttempts: 3,
    sendOTP: { template: CODES_PHONE_TEMPLATE },
    sendPasswordResetOTP: { template: CODES_PHONE_RESET_TEMPLATE },
  },
});

export const codesPhoneTwoFactorProfile: Profile = codesProfileFor({
  id: "codes-phone-two-factor",
  emailOtp: defaultEmailOtp(),
  phoneNumber: defaultPhoneNumber(),
  base: {
    ...defaultProfile,
    twoFactor: {
      totp: { digits: 6, period: 30 },
      backupCodes: { storeBackupCodes: "encrypted", amount: 10, length: 10 },
    },
  },
});

export const codesZeroAttemptsProfile: Profile = codesProfileFor({
  id: "codes-zero-attempts",
  emailOtp: {
    ...defaultEmailOtp(),
    generateOTP: { kind: "fixed", value: "123456" },
    allowedAttempts: 0,
  },
  phoneNumber: {
    ...defaultPhoneNumber(),
    allowedAttempts: 0,
  },
});

export const codesHooksProfile: Profile = codesProfileFor({
  id: "codes-hooks",
  emailOtp: defaultEmailOtp(),
  phoneNumber: defaultPhoneNumber(),
  effects: {
    hooks: [
      { hook: "emailVerification.before", name: "email.verification.before" },
      { hook: "emailVerification.after", name: "email.verification.after" },
      { hook: "onPasswordReset", name: "password.reset" },
      { hook: "verification.create.after", name: "verification.create.after" },
      { hook: "verification.delete.after", name: "verification.delete.after" },
    ],
  },
});

export const codesUpdateHooksProfile: Profile = codesProfileFor({
  id: "codes-update-hooks",
  emailOtp: { ...defaultEmailOtp(), resendStrategy: "reuse" },
  phoneNumber: defaultPhoneNumber(),
  effects: {
    hooks: [
      {
        hook: "verification.update.before",
        name: "verification.update.before",
        vetoValue: "never-match-update-hook",
        data: { expiresAt: "2035-01-01T00:00:00.000Z" },
      },
      {
        hook: "verification.update.before",
        name: "verification.update.veto",
        vetoValue: "VETO-ME",
      },
      { hook: "verification.update.after", name: "verification.update.after" },
    ],
  },
});

export const codesFailureProfile: Profile = codesProfileFor({
  id: "codes-failure",
  deliveryEnv: CODES_FAIL_ENV,
  emailOtp: {
    ...defaultEmailOtp(),
    generateOTP: { kind: "fixed", value: "123456" },
  },
  phoneNumber: defaultPhoneNumber(),
});

export const codesFailureRequireProfile: Profile = codesProfileFor({
  id: "codes-failure-require",
  deliveryEnv: CODES_FAIL_ENV,
  emailOtp: defaultEmailOtp(),
  phoneNumber: {
    ...defaultPhoneNumber(),
    requireVerification: true,
  },
});

export const codesVetoProfile: Profile = codesProfileFor({
  id: "codes-veto",
  emailOtp: {
    ...defaultEmailOtp(),
    generateOTP: { kind: "fixed", value: "123456" },
  },
  phoneNumber: {
    ...defaultPhoneNumber(),
    requireVerification: true,
  },
  effects: {
    hooks: [
      { hook: "verification.create.before", name: "verification.create.before" },
    ],
  },
});

export const codesLargeNumericProfile: Profile = codesProfileFor({
  id: "codes-large-numeric",
  emailOtp: {
    ...defaultEmailOtp(),
    otpLength: 17,
    expiresIn: 400_000_000,
    allowedAttempts: 1001,
    rateLimit: { window: 90_000, max: 200_000 },
  },
  phoneNumber: {
    ...defaultPhoneNumber(),
    otpLength: 17,
    expiresIn: 400_000_000,
    allowedAttempts: 1001,
  },
});

export const codesZeroOtpLengthProfile: Profile = codesProfileFor({
  id: "codes-zero-otp-length",
  emailOtp: {
    ...defaultEmailOtp(),
    otpLength: 0,
  },
  phoneNumber: {
    ...defaultPhoneNumber(),
    otpLength: 0,
  },
});

export const codesEmailPrefixProfile: Profile = codesProfileFor({
  id: "codes-email-prefix",
  emailOtp: {
    ...defaultEmailOtp(),
    otpLength: 8,
    generateOTP: { kind: "prefix", value: "12" },
  },
  phoneNumber: defaultPhoneNumber(),
});

export const codesEmailSuffixProfile: Profile = codesProfileFor({
  id: "codes-email-suffix",
  emailOtp: {
    ...defaultEmailOtp(),
    otpLength: 8,
    generateOTP: { kind: "suffix", value: "99" },
  },
  phoneNumber: defaultPhoneNumber(),
});

export const codesValidateProfile: Profile = codesProfileFor({
  id: "codes-validate",
  emailOtp: {
    ...defaultEmailOtp(),
    generateOTP: { kind: "fixed", value: "123456" },
  },
  phoneNumber: defaultPhoneNumber(),
  options: {
    user: {
      validateUserInfo: {
        action: "create-user",
        providerId: "",
        errorCode: "codes_signup_blocked",
        errorDescription: "Codes signup blocked",
      },
    },
  },
});

export const codesPhonePrefixVerifyProfile: Profile = codesProfileFor({
  id: "codes-phone-prefix-verify",
  emailOtp: defaultEmailOtp(),
  phoneNumber: {
    ...defaultPhoneNumber(),
    verifyOTP: { kind: "prefix", value: "654" },
  },
});

export const codesNoSendChangeProfile: Profile = codesProfileFor({
  id: "codes-no-send-change",
  emailOtp: {
    otpLength: 6,
    expiresIn: 300,
    allowedAttempts: 3,
    storeOTP: "plain",
    changeEmail: { enabled: true },
  },
});

export const codesOverrideNoSendProfile: Profile = codesProfileFor({
  id: "codes-override-no-send",
  emailOtp: {
    otpLength: 6,
    expiresIn: 300,
    allowedAttempts: 3,
    storeOTP: "plain",
    overrideDefaultEmailVerification: true,
    sendVerificationOnSignUp: true,
  },
  options: {
    emailVerification: {
      enabled: true,
      sendOnSignUp: true,
    },
  },
});

export const codesPhoneTwoFactorAdminProfile: Profile = codesProfileFor({
  id: "codes-phone-two-factor-admin",
  emailOtp: defaultEmailOtp(),
  phoneNumber: defaultPhoneNumber(),
  username: {},
  base: {
    ...defaultProfile,
    twoFactor: {
      totp: { digits: 6, period: 30 },
      backupCodes: { storeBackupCodes: "encrypted", amount: 10, length: 10 },
    },
    admin: { defaultRole: "user" },
  },
});

export default codesProfile;
