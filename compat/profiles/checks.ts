import { randomBytes } from "node:crypto";
import type {
  Profile,
  ProfileAdminConfig,
  ProfileCaptchaConfig,
  ProfileDeliveryConfig,
  ProfileEmailOtpConfig,
  ProfileHaveIBeenPwnedConfig,
  ProfileOptions,
  ProfilePhoneNumberConfig,
  ProfileTwoFactorConfig,
  ProfileUsernameConfig,
} from "../harness/profile.js";
import { defaultProfile } from "./default.js";

export const CHECKS_ENV = {
  captchaUrl: "BLOOD_TEST_CHECKS_CAPTCHA_URL",
  hibpUrl: "BLOOD_TEST_CHECKS_HIBP_URL",
  botidUrl: "BLOOD_TEST_CHECKS_BOTID_URL",
  botidToken: "BLOOD_TEST_CHECKS_BOTID_TOKEN",
  trustRoots: "BLOOD_TEST_CHECKS_CA_FILE",
  emailUrl: "BLOOD_TEST_CHECKS_EMAIL_URL",
  emailToken: "BLOOD_TEST_CHECKS_EMAIL_TOKEN",
  smsUrl: "BLOOD_TEST_CHECKS_SMS_URL",
  smsToken: "BLOOD_TEST_CHECKS_SMS_TOKEN",
  deliveryTrustRoots: "BLOOD_TEST_CHECKS_DELIVERY_CA_FILE",
} as const;

export const CHECKS_RESET_TEMPLATE = "email.reset_password";
export const CHECKS_EMAIL_OTP_TEMPLATE = "email.email_otp";
export const CHECKS_PHONE_TEMPLATE = "sms.phone_number_otp";
export const CHECKS_PHONE_RESET_TEMPLATE = "sms.phone_number_reset";

export const CHECKS_CAPTCHA_SECRET = "synthetic-captcha-secret-key-0123456789";
export const CHECKS_BOTID_TOKEN = "synthetic-botid-oidc-token-0123456789";

export function checksDeliveryConfig(): ProfileDeliveryConfig {
  return {
    allowPrivateIps: true,
    trustRootsEnv: CHECKS_ENV.deliveryTrustRoots,
    email: {
      urlEnv: CHECKS_ENV.emailUrl,
      tokenEnv: CHECKS_ENV.emailToken,
      timeoutMs: 2000,
      maxResponseBytes: 4096,
    },
    sms: {
      urlEnv: CHECKS_ENV.smsUrl,
      tokenEnv: CHECKS_ENV.smsToken,
      timeoutMs: 2000,
      maxResponseBytes: 4096,
    },
    templates: [
      {
        name: CHECKS_RESET_TEMPLATE,
        channel: "email",
        body: "Reset {{email}} at {{url:url}}",
        link: "{{url:url}}",
      },
      {
        name: CHECKS_EMAIL_OTP_TEMPLATE,
        channel: "email",
        body: "Your code is {{otp}} for {{type}} ({{email}})",
        link: "",
      },
      {
        name: CHECKS_PHONE_TEMPLATE,
        channel: "sms",
        body: "Your code is {{code}}",
        link: "",
      },
      {
        name: CHECKS_PHONE_RESET_TEMPLATE,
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

type ChecksProfileInput = {
  id: string;
  captcha?: ProfileCaptchaConfig;
  haveIBeenPwned?: ProfileHaveIBeenPwnedConfig;
  admin?: ProfileAdminConfig;
  emailOtp?: ProfileEmailOtpConfig;
  phoneNumber?: ProfilePhoneNumberConfig;
  username?: ProfileUsernameConfig;
  twoFactor?: ProfileTwoFactorConfig;
  basePath?: string;
  options?: Record<string, unknown>;
  disableOriginCheck?: boolean;
  delivery?: ProfileDeliveryConfig;
  effects?: Profile["effects"];
};

function checksProfileFor(input: ChecksProfileInput): Profile {
  const base = defaultProfile;
  const baseRecord = base.options as Record<string, unknown>;
  const baseAdvanced =
    typeof baseRecord.advanced === "object" && baseRecord.advanced !== null
      ? (baseRecord.advanced as Record<string, unknown>)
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
      ...(defaults.emailAndPassword as Record<string, unknown>),
      ...(inputOptions.emailAndPassword as Record<string, unknown> | undefined),
    },
    session: {
      ...(defaults.session as Record<string, unknown>),
      ...(inputOptions.session as Record<string, unknown> | undefined),
    },
    rateLimit: inputOptions.rateLimit ?? defaults.rateLimit,
    trustedOrigins:
      inputOptions.trustedOrigins ?? defaults.trustedOrigins,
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
    basePath: input.basePath ?? base.basePath,
    keys: { secret: randomBytes(32).toString("base64url") },
    options: options as ProfileOptions,
    // Reuse the host OAuth/delivery trust-root plumbing so the controlled
    // offline checks peer is trusted by both implementations.
    oauth: {
      allowPrivateIps: true,
      trustRootsEnv: CHECKS_ENV.trustRoots,
    },
    ...(input.delivery !== undefined ? { delivery: input.delivery } : {}),
    ...(input.captcha !== undefined ? { captcha: input.captcha } : {}),
    ...(input.haveIBeenPwned !== undefined
      ? { haveIBeenPwned: input.haveIBeenPwned }
      : {}),
    ...(input.admin !== undefined ? { admin: input.admin } : {}),
    ...(input.emailOtp !== undefined ? { emailOtp: input.emailOtp } : {}),
    ...(input.phoneNumber !== undefined
      ? { phoneNumber: input.phoneNumber }
      : {}),
    ...(input.username !== undefined ? { username: input.username } : {}),
    ...(input.twoFactor !== undefined ? { twoFactor: input.twoFactor } : {}),
    ...(input.effects !== undefined ? { effects: input.effects } : {}),
    fixture: () => {
      const suffix = randomBytes(8).toString("hex");
      return {
        user: {
          name: `Checks User ${suffix}`,
          email: `checks-${suffix}@example.test`,
          password: `synthetic-pass-${randomBytes(16).toString("hex")}`,
        },
      };
    },
  };
}

function defaultCaptcha(
  overrides: Partial<ProfileCaptchaConfig> = {},
): ProfileCaptchaConfig {
  return {
    provider: "cloudflare-turnstile",
    secretKey: CHECKS_CAPTCHA_SECRET,
    siteVerifyURLEnv: CHECKS_ENV.captchaUrl,
    timeoutMs: 2000,
    ...overrides,
  };
}

function defaultHibp(
  overrides: Partial<ProfileHaveIBeenPwnedConfig> = {},
): ProfileHaveIBeenPwnedConfig {
  return {
    enabled: true,
    endpointEnv: CHECKS_ENV.hibpUrl,
    timeoutMs: 2000,
    ...overrides,
  };
}

function defaultEmailOtp(): ProfileEmailOtpConfig {
  return {
    otpLength: 6,
    expiresIn: 300,
    sendVerificationOTP: { template: CHECKS_EMAIL_OTP_TEMPLATE },
    allowedAttempts: 3,
    storeOTP: "plain",
    resendStrategy: "rotate",
  };
}

function defaultPhoneNumber(): ProfilePhoneNumberConfig {
  return {
    otpLength: 6,
    expiresIn: 300,
    allowedAttempts: 3,
    sendOTP: { template: CHECKS_PHONE_TEMPLATE },
    sendPasswordResetOTP: { template: CHECKS_PHONE_RESET_TEMPLATE },
    signUpOnVerification: {
      getTempEmail: { kind: "prefix", value: "temp-" },
      getTempName: { kind: "fixed", value: "Phone User" },
    },
  };
}

export const checksProfile: Profile = checksProfileFor({
  id: "checks",
  captcha: defaultCaptcha({
    expectedAction: "login",
    allowedHostnames: ["example.test"],
  }),
  haveIBeenPwned: defaultHibp(),
});

export const checksGoogleProfile: Profile = checksProfileFor({
  id: "checks-google",
  captcha: defaultCaptcha({
    provider: "google-recaptcha",
    minScore: 0.6,
    expectedAction: "login",
    allowedHostnames: ["example.test"],
  }),
  haveIBeenPwned: defaultHibp(),
});

export const checksHCaptchaProfile: Profile = checksProfileFor({
  id: "checks-hcaptcha",
  captcha: defaultCaptcha({
    provider: "hcaptcha",
    siteKey: "hcaptcha-site-key",
  }),
  haveIBeenPwned: defaultHibp(),
});

export const checksCaptchaFoxProfile: Profile = checksProfileFor({
  id: "checks-captchafox",
  captcha: defaultCaptcha({
    provider: "captchafox",
    siteKey: "captchafox-site-key",
  }),
  haveIBeenPwned: defaultHibp(),
});

export const checksBotIdProfile: Profile = checksProfileFor({
  id: "checks-botid",
  captcha: {
    provider: "vercel-botid",
    timeoutMs: 2000,
    botId: {
      verdict: { isBot: false, isVerifiedBot: false },
      validation: "default",
      endpointEnv: CHECKS_ENV.botidUrl,
      tokenEnv: CHECKS_ENV.botidToken,
    },
  },
  haveIBeenPwned: defaultHibp(),
});

export const checksBotIdBotProfile: Profile = checksProfileFor({
  id: "checks-botid-bot",
  captcha: {
    provider: "vercel-botid",
    timeoutMs: 2000,
    botId: {
      verdict: { isBot: true, isVerifiedBot: false },
      validation: "default",
      endpointEnv: CHECKS_ENV.botidUrl,
      tokenEnv: CHECKS_ENV.botidToken,
    },
  },
  haveIBeenPwned: defaultHibp(),
});

export const checksBotIdVerifiedProfile: Profile = checksProfileFor({
  id: "checks-botid-verified",
  captcha: {
    provider: "vercel-botid",
    timeoutMs: 2000,
    botId: {
      verdict: {
        isBot: true,
        isVerifiedBot: true,
        verifiedBotName: "trusted-agent",
        verifiedBotCategory: "search",
      },
      validation: "verified_bot",
      verifiedBotName: "trusted-agent",
      endpointEnv: CHECKS_ENV.botidUrl,
      tokenEnv: CHECKS_ENV.botidToken,
    },
  },
  haveIBeenPwned: defaultHibp(),
});

export const checksBotIdDenyProfile: Profile = checksProfileFor({
  id: "checks-botid-deny",
  captcha: {
    provider: "vercel-botid",
    timeoutMs: 2000,
    botId: {
      verdict: { isBot: false, isVerifiedBot: false },
      validation: "deny",
      endpointEnv: CHECKS_ENV.botidUrl,
      tokenEnv: CHECKS_ENV.botidToken,
    },
  },
  haveIBeenPwned: defaultHibp(),
});

export const checksBotIdErrorProfile: Profile = checksProfileFor({
  id: "checks-botid-error",
  captcha: {
    provider: "vercel-botid",
    timeoutMs: 2000,
    botId: {
      error: "private BotID failure",
    },
  },
  haveIBeenPwned: defaultHibp(),
});

export const checksBotIdTimeoutProfile: Profile = checksProfileFor({
  id: "checks-botid-timeout",
  captcha: {
    provider: "vercel-botid",
    timeoutMs: 200,
    botId: {
      hang: true,
      endpointEnv: CHECKS_ENV.botidUrl,
      tokenEnv: CHECKS_ENV.botidToken,
    },
  },
  haveIBeenPwned: defaultHibp(),
});

export const checksCaptchaTimeoutProfile: Profile = checksProfileFor({
  id: "checks-captcha-timeout",
  captcha: defaultCaptcha({ timeoutMs: 200 }),
  haveIBeenPwned: defaultHibp(),
});

export const checksCaptchaMissingSecretProfile: Profile = checksProfileFor({
  id: "checks-captcha-missing-secret",
  captcha: {
    provider: "cloudflare-turnstile",
    siteVerifyURLEnv: CHECKS_ENV.captchaUrl,
    timeoutMs: 2000,
  },
  haveIBeenPwned: defaultHibp(),
});

export const checksWildcardSingleProfile: Profile = checksProfileFor({
  id: "checks-wildcard-single",
  captcha: defaultCaptcha({ endpoints: ["/sign-in/*"] }),
  haveIBeenPwned: defaultHibp(),
});

export const checksWildcardNestedProfile: Profile = checksProfileFor({
  id: "checks-wildcard-nested",
  captcha: defaultCaptcha({ endpoints: ["/sign-in/**"] }),
  haveIBeenPwned: defaultHibp(),
});

export const checksCustomEndpointsProfile: Profile = checksProfileFor({
  id: "checks-custom-endpoints",
  captcha: defaultCaptcha({ endpoints: ["/request-password-reset"] }),
  haveIBeenPwned: defaultHibp(),
});

export const checksCustomBasePathProfile: Profile = checksProfileFor({
  id: "checks-custom-base-path",
  basePath: "/custom/auth",
  captcha: defaultCaptcha(),
  haveIBeenPwned: defaultHibp(),
});

export const checksDisabledProfile: Profile = checksProfileFor({
  id: "checks-disabled",
});

export const checksHibpDisabledProfile: Profile = checksProfileFor({
  id: "checks-hibp-disabled",
  captcha: defaultCaptcha(),
  haveIBeenPwned: { enabled: false, endpointEnv: CHECKS_ENV.hibpUrl },
});

export const checksHibpOptionsProfile: Profile = checksProfileFor({
  id: "checks-hibp-options",
  captcha: defaultCaptcha(),
  haveIBeenPwned: defaultHibp({
    customPasswordCompromisedMessage: "Use another password",
  }),
});

export const checksHibpTimeoutProfile: Profile = checksProfileFor({
  id: "checks-hibp-timeout",
  captcha: defaultCaptcha(),
  haveIBeenPwned: defaultHibp({ timeoutMs: 200 }),
});

export const checksHibpPathsProfile: Profile = checksProfileFor({
  id: "checks-hibp-paths",
  captcha: defaultCaptcha(),
  haveIBeenPwned: defaultHibp({ paths: ["/sign-in/email"] }),
});

export const checksHibpNoPathsProfile: Profile = checksProfileFor({
  id: "checks-hibp-no-paths",
  captcha: defaultCaptcha(),
  haveIBeenPwned: defaultHibp({ paths: [] }),
});

export const checksCaptchaDisabledProfile: Profile = checksProfileFor({
  id: "checks-captcha-disabled",
  haveIBeenPwned: defaultHibp(),
});

export const checksHibpSignupDuplicateProfile: Profile = checksProfileFor({
  id: "checks-hibp-signup-duplicate",
  captcha: defaultCaptcha(),
  haveIBeenPwned: defaultHibp(),
  options: {
    emailAndPassword: {
      enabled: true,
      autoSignIn: false,
    },
  },
});

export const checksTwoFactorPathsProfile: Profile = checksProfileFor({
  id: "checks-two-factor-paths",
  captcha: defaultCaptcha(),
  haveIBeenPwned: defaultHibp({
    paths: [
      "/two-factor/get-totp-uri",
      "/two-factor/generate-backup-codes",
    ],
  }),
  twoFactor: {
    issuer: "Bloody Auth Checks",
    skipVerificationOnEnable: true,
    totp: { digits: 6, period: 30 },
    backupCodes: { storeBackupCodes: "plain", amount: 10, length: 10 },
  },
});

export const checksBotIdHttpErrorProfile: Profile = checksProfileFor({
  id: "checks-botid-http-error",
  captcha: {
    provider: "vercel-botid",
    timeoutMs: 2000,
    botId: {
      error: "private BotID failure",
      endpointEnv: CHECKS_ENV.botidUrl,
      tokenEnv: CHECKS_ENV.botidToken,
    },
  },
  haveIBeenPwned: defaultHibp(),
});

export const checksHibpUsernamePathProfile: Profile = checksProfileFor({
  id: "checks-hibp-username-path",
  captcha: defaultCaptcha(),
  haveIBeenPwned: defaultHibp({ paths: ["/sign-in/username"] }),
  username: {},
});

export const checksPasswordPathsProfile: Profile = checksProfileFor({
  id: "checks-password-paths",
  captcha: defaultCaptcha(),
  haveIBeenPwned: defaultHibp(),
  admin: { defaultRole: "user", adminRoles: ["admin"] },
  emailOtp: defaultEmailOtp(),
  phoneNumber: defaultPhoneNumber(),
  delivery: checksDeliveryConfig(),
  effects: {
    deliveries: [
      {
        delivery: "resetPassword",
        name: CHECKS_RESET_TEMPLATE,
        channel: "email",
        template: CHECKS_RESET_TEMPLATE,
      },
    ],
  },
});

export const checksOriginProfile: Profile = checksProfileFor({
  id: "checks-origin",
  captcha: defaultCaptcha(),
  haveIBeenPwned: defaultHibp(),
  disableOriginCheck: false,
});

export const checksRateLimitProfile: Profile = checksProfileFor({
  id: "checks-rate-limit",
  captcha: defaultCaptcha(),
  haveIBeenPwned: defaultHibp(),
  options: {
    rateLimit: {
      enabled: true,
      storage: "memory",
      window: 60,
      max: 100,
      customRules: {
        "/sign-in/email": { window: 10, max: 1 },
      },
    },
  },
});

export default checksProfile;
