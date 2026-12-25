import { randomBytes } from "node:crypto";
import type { Profile, ProfileDeliveryConfig, ProfileEffects } from "../harness/profile.js";
import { defaultProfile } from "./default.js";
import { mappingProfile } from "./mappings.js";

export const RECOVERY_TEMPLATE = "email.reset_password";
export const RECOVERY_DELIVERY_EFFECT = "email.reset_password";
export const RECOVERY_HOOK_EFFECT = "passwordReset.after";
export const RECOVERY_VERIFICATION_CREATE_HOOK = "verification.create.after";
export const RECOVERY_VERIFICATION_DELETE_HOOK = "verification.delete.after";
export const RECOVERY_VETO_CREATE_VALUE = "synthetic-verification-veto-create";

export const RECOVERY_ENV = {
  emailUrl: "BLOOD_TEST_RECOVERY_EMAIL_URL",
  emailToken: "BLOOD_TEST_RECOVERY_EMAIL_TOKEN",
  trustRoots: "BLOOD_TEST_RECOVERY_CA_FILE",
} as const;

export const RECOVERY_FAILURE_ENV = {
  emailUrl: "BLOOD_TEST_RECOVERY_FAIL_EMAIL_URL",
  emailToken: "BLOOD_TEST_RECOVERY_FAIL_EMAIL_TOKEN",
  trustRoots: "BLOOD_TEST_RECOVERY_FAIL_CA_FILE",
} as const;

type RecoveryEnvNames = {
  emailUrl: string;
  emailToken: string;
  trustRoots: string;
};

export function recoveryDeliveryConfig(
  env: RecoveryEnvNames,
  timeoutMs = 1000,
): ProfileDeliveryConfig {
  return {
    allowPrivateIps: true,
    trustRootsEnv: env.trustRoots,
    email: {
      urlEnv: env.emailUrl,
      tokenEnv: env.emailToken,
      timeoutMs,
      maxResponseBytes: 4096,
    },
    templates: [
      {
        name: RECOVERY_TEMPLATE,
        channel: "email",
        body: "Reset {{name}} at {{url:link}} ({{url:token}})",
        link: "https://example.test/reset?token={{url:token}}",
      },
    ],
  };
}

const recoveryHooks = [
  { hook: "verification.create.after" as const, name: RECOVERY_VERIFICATION_CREATE_HOOK },
  { hook: "verification.delete.after" as const, name: RECOVERY_VERIFICATION_DELETE_HOOK },
  { hook: "onPasswordReset" as const, name: RECOVERY_HOOK_EFFECT },
];

const recoveryDeliveries = [
  {
    delivery: "resetPassword" as const,
    name: RECOVERY_DELIVERY_EFFECT,
    channel: "email" as const,
    template: RECOVERY_TEMPLATE,
  },
];

type RecoveryProfileInput = {
  id: string;
  env: RecoveryEnvNames;
  resetPasswordTokenExpiresIn?: number;
  revokeSessionsOnPasswordReset?: boolean;
  sendResetPassword?: boolean;
  effects?: ProfileEffects;
  delivery?: ProfileDeliveryConfig;
  base?: Profile;
  extraHooks?: ProfileEffects["hooks"];
};

function baseOptions(base: Profile): Record<string, unknown> {
  const baseOptionsRecord = base.options as Record<string, unknown>;
  return {
    ...baseOptionsRecord,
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
      resetPasswordTokenExpiresIn: 3600,
      revokeSessionsOnPasswordReset: false,
    },
    session: {
      ...(typeof baseOptionsRecord.session === "object" &&
      baseOptionsRecord.session !== null
        ? (baseOptionsRecord.session as Record<string, unknown>)
        : {}),
      cookieCache: {
        enabled: true,
        strategy: "compact",
        maxAge: 300,
        version: "1",
        refreshCache: false,
      },
    },
    advanced: {
      ...(typeof baseOptionsRecord.advanced === "object" &&
      baseOptionsRecord.advanced !== null
        ? (baseOptionsRecord.advanced as Record<string, unknown>)
        : {}),
      disableOriginCheck: false,
      disableCSRFCheck: false,
    },
  };
}

function recoveryProfileFor(input: RecoveryProfileInput): Profile {
  const base = input.base ?? defaultProfile;
  const options = baseOptions(base);
  const emailAndPassword = {
    ...(options.emailAndPassword as Record<string, unknown>),
  };
  if (input.resetPasswordTokenExpiresIn !== undefined) {
    emailAndPassword.resetPasswordTokenExpiresIn =
      input.resetPasswordTokenExpiresIn;
  }
  if (input.revokeSessionsOnPasswordReset !== undefined) {
    emailAndPassword.revokeSessionsOnPasswordReset =
      input.revokeSessionsOnPasswordReset;
  }
  options.emailAndPassword = emailAndPassword;
  const sendResetPassword = input.sendResetPassword ?? true;
  const effects: ProfileEffects | undefined =
    input.effects ??
    (sendResetPassword
      ? {
          hooks: [...(input.extraHooks ?? []), ...recoveryHooks],
          deliveries: recoveryDeliveries,
        }
      : {
          hooks: [...(input.extraHooks ?? []), recoveryHooks[2]!],
          deliveries: [],
        });
  return {
    ...base,
    id: input.id,
    keys: {
      secret: randomBytes(32).toString("base64url"),
    },
    options: options as Profile["options"],
    delivery:
      input.delivery ??
      (sendResetPassword ? recoveryDeliveryConfig(input.env) : undefined),
    effects,
  } as Profile;
}

/// Default recovery scenario profile: reset delivery callback + onPasswordReset
/// hook, verification create/delete hooks, explicit origin checks and default
/// 3600-second reset token expiry.
export const recoveryProfile: Profile = recoveryProfileFor({
  id: "recovery",
  env: RECOVERY_ENV,
});

/// Configured reset token expiry (120 seconds).
export const recoveryExpiryProfile: Profile = recoveryProfileFor({
  id: "recovery-expiry",
  env: RECOVERY_ENV,
  resetPasswordTokenExpiresIn: 120,
});

/// Reset revokes all existing sessions.
export const recoveryRevokeProfile: Profile = recoveryProfileFor({
  id: "recovery-revoke",
  env: RECOVERY_ENV,
  revokeSessionsOnPasswordReset: true,
});

/// Delivery provider returns 503; reset requests still return generic success
/// and keep the saved token (matching upstream runInBackgroundOrAwait).
export const recoveryFailureProfile: Profile = recoveryProfileFor({
  id: "recovery-failure",
  env: RECOVERY_FAILURE_ENV,
});

/// verification.create.before veto fixture keyed on the sentinel user id.
export const recoveryVetoProfile: Profile = recoveryProfileFor({
  id: "recovery-veto",
  env: RECOVERY_ENV,
  extraHooks: [
    {
      hook: "verification.create.before",
      name: "verification.create.before",
      vetoValue: RECOVERY_VETO_CREATE_VALUE,
    },
  ],
});

/// Renamed schema/tables/columns with verification/account additional fields.
export const recoveryMappedProfile: Profile = recoveryProfileFor({
  id: "recovery-mapped",
  env: RECOVERY_ENV,
  base: mappingProfile("text", "renamed"),
});

/// UUID identifier strategy for users/accounts/sessions/verifications.
export const recoveryUuidProfile: Profile = recoveryProfileFor({
  id: "recovery-uuid",
  env: RECOVERY_ENV,
  base: mappingProfile("uuid", "default"),
});

/// No sendResetPassword callback configured: request returns
/// RESET_PASSWORD_DISABLED while callback/reset routes remain mounted. The
/// onPasswordReset hook is still configured independently.
export const recoveryDisabledProfile: Profile = recoveryProfileFor({
  id: "recovery-disabled",
  env: RECOVERY_ENV,
  sendResetPassword: false,
});

export default recoveryProfile;
