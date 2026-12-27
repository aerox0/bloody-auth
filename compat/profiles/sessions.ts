import { randomBytes } from "node:crypto";
import type {
  Profile,
  ProfileCustomSessionConfig,
  ProfileDeliveryConfig,
  ProfileLastLoginMethodConfig,
  ProfileMultiSessionConfig,
  ProfileOptions,
} from "../harness/profile.js";
import { defaultProfile } from "./default.js";
import { GITHUB_ENV } from "./github.js";
import { mappingProfile } from "./mappings.js";

export const SESSIONS_ENV = {
  emailUrl: "BLOOD_TEST_SESSIONS_EMAIL_URL",
  emailToken: "BLOOD_TEST_SESSIONS_EMAIL_TOKEN",
  trustRoots: "BLOOD_TEST_SESSIONS_CA_FILE",
} as const;

export const SESSIONS_MAGIC_LINK_TEMPLATE = "email.magic_link";
export const SESSIONS_EMAIL_OTP_TEMPLATE = "email.email_otp";

function sessionsDeliveryConfig(): ProfileDeliveryConfig {
  return {
    allowPrivateIps: true,
    trustRootsEnv: SESSIONS_ENV.trustRoots,
    email: {
      urlEnv: SESSIONS_ENV.emailUrl,
      tokenEnv: SESSIONS_ENV.emailToken,
      timeoutMs: 2000,
      maxResponseBytes: 4096,
    },
    templates: [
      {
        name: SESSIONS_MAGIC_LINK_TEMPLATE,
        channel: "email",
        body: "Sign in as {{email}} at {{url:url}}",
        link: "{{url:url}}",
      },
      {
        name: SESSIONS_EMAIL_OTP_TEMPLATE,
        channel: "email",
        body: "Your code is {{otp}} for {{type}} ({{email}})",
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

const SESSION_USER_FIELDS = {
  nickname: {
    type: "string",
    required: false,
    input: true,
    returned: true,
  },
  staffNote: {
    type: "string",
    required: false,
    input: false,
    returned: false,
    defaultValue: "staff-only-note",
  },
};

const SESSION_SESSION_FIELDS = {
  theme: {
    type: "string",
    required: false,
    input: true,
    returned: true,
    defaultValue: "light",
  },
  sessionNote: {
    type: "string",
    required: false,
    input: false,
    returned: false,
    defaultValue: "session-hidden-note",
  },
};

function defaultCustomSession(
  partial: Partial<ProfileCustomSessionConfig> = {},
): ProfileCustomSessionConfig {
  return {
    enabled: true,
    shouldMutateListDeviceSessionsEndpoint: false,
    includeUser: true,
    includeSession: true,
    fields: [{ name: "label", source: "user.nickname" }],
    ...partial,
  };
}

function defaultLastLoginMethod(
  partial: Partial<ProfileLastLoginMethodConfig> = {},
): ProfileLastLoginMethodConfig {
  return {
    cookieName: "better-auth.last_used_login_method",
    maxAge: 60 * 60 * 24 * 30,
    storeInDatabase: false,
    customResolveMethod: [],
    beforeStoreCookie: { mode: "allow" },
    ...partial,
  };
}

function defaultMultiSession(
  partial: Partial<ProfileMultiSessionConfig> = {},
): ProfileMultiSessionConfig {
  return { maximumSessions: 5, ...partial };
}

function profileFor(input: {
  id: string;
  base?: Profile;
  options?: Record<string, unknown>;
  userFields?: Record<string, unknown>;
  sessionFields?: Record<string, unknown>;
  multiSession?: ProfileMultiSessionConfig;
  lastLoginMethod?: ProfileLastLoginMethodConfig;
  customSession?: ProfileCustomSessionConfig;
  magicLink?: boolean;
  emailOtp?: boolean;
  githubOAuth?:
    | boolean
    | {
        overrideUserInfoOnSignIn?: boolean;
        userFieldMappings?: Array<{ source: string; target: string }>;
        accountFieldMappings?: Array<{ source: string; target: string }>;
      };
  accountLinking?: Record<string, unknown>;
  delivery?: ProfileDeliveryConfig;
  extra?: Partial<Profile>;
}): Profile {
  const base = input.base ?? defaultProfile;
  const baseRecord = base.options as Record<string, unknown>;
  const baseUser =
    typeof baseRecord.user === "object" && baseRecord.user !== null
      ? (baseRecord.user as Record<string, unknown>)
      : {};
  const baseSession =
    typeof baseRecord.session === "object" && baseRecord.session !== null
      ? (baseRecord.session as Record<string, unknown>)
      : {};
  const defaults = baseOptions();
  const inputOptions = input.options ?? {};
  const baseAccount =
    typeof baseRecord.account === "object" && baseRecord.account !== null
      ? (baseRecord.account as Record<string, unknown>)
      : {};
  const inputAccount =
    typeof inputOptions.account === "object" && inputOptions.account !== null
      ? (inputOptions.account as Record<string, unknown>)
      : {};
  const baseLinking =
    typeof baseAccount.accountLinking === "object" &&
    baseAccount.accountLinking !== null
      ? (baseAccount.accountLinking as Record<string, unknown>)
      : {};
  const inputLinking =
    typeof inputAccount.accountLinking === "object" &&
    inputAccount.accountLinking !== null
      ? (inputAccount.accountLinking as Record<string, unknown>)
      : {};
  const options: Record<string, unknown> = {
    ...defaults,
    ...baseRecord,
    ...inputOptions,
    ...(input.accountLinking !== undefined ||
    inputOptions.account !== undefined ||
    baseRecord.account !== undefined
      ? {
          account: {
            ...baseAccount,
            ...inputAccount,
            accountLinking: {
              ...baseLinking,
              ...inputLinking,
              ...(input.accountLinking ?? {}),
            },
          },
        }
      : {}),
    emailAndPassword: {
      ...((baseRecord.emailAndPassword as Record<string, unknown> | undefined) ??
        {}),
      ...(defaults.emailAndPassword as Record<string, unknown>),
      ...((inputOptions.emailAndPassword as Record<string, unknown> | undefined) ??
        {}),
    },
    session: {
      ...((baseSession as Record<string, unknown>) ?? {}),
      ...(defaults.session as Record<string, unknown>),
      ...((inputOptions.session as Record<string, unknown> | undefined) ?? {}),
      ...(input.sessionFields !== undefined
        ? { additionalFields: input.sessionFields }
        : baseSession.additionalFields !== undefined
          ? { additionalFields: baseSession.additionalFields }
          : {}),
    },
    user: {
      ...baseUser,
      ...((inputOptions.user as Record<string, unknown> | undefined) ?? {}),
      ...(input.userFields !== undefined
        ? { additionalFields: input.userFields }
        : baseUser.additionalFields !== undefined
          ? { additionalFields: baseUser.additionalFields }
          : {}),
    },
    advanced: {
      ...((baseRecord.advanced as Record<string, unknown> | undefined) ?? {}),
      ...(defaults.advanced as Record<string, unknown>),
      ...((inputOptions.advanced as Record<string, unknown> | undefined) ?? {}),
    },
  };
  if (input.magicLink) {
    options.emailVerification = {
      enabled: false,
      expiresIn: 3600,
      sendOnSignUp: false,
      sendOnSignIn: false,
      autoSignInAfterVerification: false,
    };
  }
  return {
    ...base,
    id: input.id,
    keys: { secret: randomBytes(32).toString("base64url") },
    options: options as ProfileOptions,
    ...(input.multiSession !== undefined
      ? { multiSession: input.multiSession }
      : {}),
    ...(input.lastLoginMethod !== undefined
      ? { lastLoginMethod: input.lastLoginMethod }
      : {}),
    ...(input.customSession !== undefined
      ? { customSession: input.customSession }
      : {}),
    ...(input.magicLink
      ? {
          magicLink: {
            expiresIn: 300,
            storeToken: "plain",
            sendMagicLink: {
              template: SESSIONS_MAGIC_LINK_TEMPLATE,
            },
          },
        }
      : {}),
    ...(input.emailOtp
      ? {
          emailOtp: {
            otpLength: 6,
            expiresIn: 300,
            allowedAttempts: 3,
            storeOTP: "plain",
            resendStrategy: "rotate",
            sendVerificationOTP: {
              template: SESSIONS_EMAIL_OTP_TEMPLATE,
            },
          },
        }
      : {}),
    ...(input.delivery !== undefined ? { delivery: input.delivery } : {}),
    ...(input.githubOAuth
      ? (() => {
          const github = input.githubOAuth === true ? {} : input.githubOAuth;
          return {
            oauth: {
              allowPrivateIps: true,
              trustRootsEnv: GITHUB_ENV.trustRoots,
              timeoutMs: 2000,
              maxResponseBytes: 16384,
              github: {
                clientIdEnv: GITHUB_ENV.clientId,
                clientSecretEnv: GITHUB_ENV.clientSecret,
                authorizationEndpointEnv: GITHUB_ENV.authorizeUrl,
                tokenEndpointEnv: GITHUB_ENV.tokenUrl,
                userEndpointEnv: GITHUB_ENV.userUrl,
                emailsEndpointEnv: GITHUB_ENV.emailsUrl,
                disableDefaultScope: false,
                scope: [],
                disableImplicitSignUp: false,
                disableSignUp: false,
                requireEmailVerification: false,
                overrideUserInfoOnSignIn:
                  github.overrideUserInfoOnSignIn ?? false,
                requiresIdTokenNonce: false,
                userFieldMappings: github.userFieldMappings ?? [],
                accountFieldMappings: github.accountFieldMappings ?? [],
              },
            },
          };
        })()
      : {}),
    ...(input.extra ?? {}),
    fixture: () => {
      const suffix = randomBytes(8).toString("hex");
      return {
        user: {
          name: `Session User ${suffix}`,
          email: `session-${suffix}@example.test`,
          password: `synthetic-pass-${randomBytes(16).toString("hex")}`,
        },
      };
    },
  };
}

export const sessionsProfile: Profile = profileFor({
  id: "sessions",
  userFields: SESSION_USER_FIELDS,
  sessionFields: SESSION_SESSION_FIELDS,
  multiSession: defaultMultiSession(),
  lastLoginMethod: defaultLastLoginMethod(),
  customSession: defaultCustomSession(),
});

export const sessionsDisabledProfile: Profile = profileFor({
  id: "sessions-disabled",
});

export const sessionsLimitProfile: Profile = profileFor({
  id: "sessions-limit",
  userFields: SESSION_USER_FIELDS,
  multiSession: defaultMultiSession({ maximumSessions: 2 }),
});

export const sessionsZeroLimitProfile: Profile = profileFor({
  id: "sessions-zero-limit",
  userFields: SESSION_USER_FIELDS,
  multiSession: defaultMultiSession({ maximumSessions: 0 }),
});

export const sessionsOriginProfile: Profile = profileFor({
  id: "sessions-origin",
  userFields: SESSION_USER_FIELDS,
  multiSession: defaultMultiSession(),
  options: {
    advanced: { disableOriginCheck: false, disableCSRFCheck: false },
  },
});

export const sessionsLastLoginDbProfile: Profile = profileFor({
  id: "sessions-last-login-db",
  lastLoginMethod: defaultLastLoginMethod({ storeInDatabase: true }),
});

export const sessionsLastLoginCustomProfile: Profile = profileFor({
  id: "sessions-last-login-custom",
  base: mappingProfile("text", "default"),
  lastLoginMethod: defaultLastLoginMethod({
    cookieName: "custom.last_login_method",
    maxAge: 120,
    storeInDatabase: true,
    schema: { user: { lastLoginMethod: "login_method" } },
  }),
});

export const sessionsLastLoginVetoProfile: Profile = profileFor({
  id: "sessions-last-login-veto",
  lastLoginMethod: defaultLastLoginMethod({
    storeInDatabase: true,
    beforeStoreCookie: { mode: "deny" },
  }),
});

export const sessionsLastLoginFailProfile: Profile = profileFor({
  id: "sessions-last-login-fail",
  lastLoginMethod: defaultLastLoginMethod({
    beforeStoreCookie: { mode: "fail" },
  }),
});

export const sessionsLastLoginAllowMethodsProfile: Profile = profileFor({
  id: "sessions-last-login-allow-methods",
  lastLoginMethod: defaultLastLoginMethod({
    storeInDatabase: true,
    beforeStoreCookie: { mode: "allow_methods", methods: ["email"] },
  }),
  magicLink: true,
  delivery: sessionsDeliveryConfig(),
});

export const sessionsLastLoginMethodsProfile: Profile = profileFor({
  id: "sessions-last-login-methods",
  lastLoginMethod: defaultLastLoginMethod({ storeInDatabase: true }),
  multiSession: defaultMultiSession(),
  magicLink: true,
  emailOtp: true,
  githubOAuth: true,
  delivery: sessionsDeliveryConfig(),
});

export const sessionsLastLoginResolverProfile: Profile = profileFor({
  id: "sessions-last-login-resolver",
  lastLoginMethod: defaultLastLoginMethod({
    storeInDatabase: true,
    customResolveMethod: [
      { match: "exact", value: "/sign-in/username", method: "username" },
      { match: "prefix", value: "/sign-in/anonymous", method: "anonymous" },
      { match: "exact", value: "/sign-in/email", method: "custom method/%é" },
    ],
  }),
  extra: {
    username: {},
    anonymous: {},
    phoneNumber: {},
    twoFactor: {
      totp: { digits: 6, period: 30 },
      backupCodes: { storeBackupCodes: "encrypted", amount: 10, length: 10 },
    },
    admin: { defaultRole: "user" },
  },
});

const RICH_USER_FIELDS = {
  requiredNote: {
    type: "string",
    required: true,
    input: true,
    returned: true,
  },
  level: {
    type: "number",
    required: false,
    input: true,
    returned: true,
    defaultValue: 7,
  },
  active: {
    type: "boolean",
    required: false,
    input: true,
    returned: true,
    defaultValue: false,
  },
  seenAt: {
    type: "date",
    required: false,
    input: true,
    returned: true,
  },
  meta: {
    type: "json",
    required: false,
    input: true,
    returned: true,
  },
  tags: {
    type: "string[]",
    required: false,
    input: true,
    returned: true,
  },
  scores: {
    type: "number[]",
    required: false,
    input: true,
    returned: true,
  },
  contact: {
    type: "string",
    required: false,
    input: true,
    returned: true,
    validator: { kind: "email" },
    transform: { kind: "lowercase" },
  },
  prefixCode: {
    type: "string",
    required: false,
    input: true,
    returned: true,
    transform: { kind: "prefix", prefix: "X-" },
  },
  validatedOnly: {
    type: "string",
    required: false,
    input: true,
    returned: true,
    validator: { kind: "email" },
  },
  validatedPrefix: {
    type: "string",
    required: false,
    input: true,
    returned: true,
    validator: { kind: "email" },
    transform: { kind: "prefix", prefix: "V-" },
  },
  handle: {
    type: "string",
    required: false,
    input: true,
    returned: true,
    unique: true,
    index: true,
  },
  hiddenDefault: {
    type: "string",
    required: false,
    input: false,
    returned: false,
    defaultValue: "hidden-default",
    fieldName: "hidden_default",
  },
  serverOnly: {
    type: "string",
    required: false,
    input: false,
    returned: true,
  },
};

const RICH_SESSION_FIELDS = {
  sessionTheme: {
    type: "string",
    required: false,
    input: true,
    returned: true,
    defaultValue: "light",
  },
  sessionHidden: {
    type: "string",
    required: false,
    input: false,
    returned: false,
    defaultValue: "session-secret",
  },
  serverSessionOnly: {
    type: "string",
    required: false,
    input: false,
    returned: true,
  },
};

export const sessionsUnicodeUpperProfile: Profile = profileFor({
  id: "sessions-unicode-upper",
  userFields: {
    upperCode: {
      type: "string",
      required: false,
      input: true,
      returned: true,
      transform: { kind: "uppercase" },
    },
  },
});

export const sessionsAdditionalFieldsProfile: Profile = profileFor({
  id: "sessions-additional-fields",
  userFields: RICH_USER_FIELDS,
  sessionFields: RICH_SESSION_FIELDS,
});

export const sessionsAdditionalAdminProfile: Profile = profileFor({
  id: "sessions-additional-admin",
  userFields: RICH_USER_FIELDS,
  sessionFields: RICH_SESSION_FIELDS,
  extra: {
    admin: { defaultRole: "user" },
  },
});

export const sessionsAdditionalOAuthProfile: Profile = profileFor({
  id: "sessions-additional-oauth",
  userFields: RICH_USER_FIELDS,
  sessionFields: RICH_SESSION_FIELDS,
  githubOAuth: {
    overrideUserInfoOnSignIn: true,
    userFieldMappings: [
      { source: "company", target: "prefixCode" },
      { source: "twitter_username", target: "contact" },
      { source: "blog", target: "validatedPrefix" },
      { source: "location", target: "validatedOnly" },
      { source: "bio", target: "requiredNote" },
    ],
  },
  accountLinking: {
    requireLocalEmailVerified: false,
    trustedProviders: ["github"],
    allowDifferentEmails: true,
    updateUserInfoOnLink: true,
  },
  delivery: sessionsDeliveryConfig(),
});

export const sessionsCustomMutateProfile: Profile = profileFor({
  id: "sessions-custom-mutate",
  userFields: SESSION_USER_FIELDS,
  multiSession: defaultMultiSession(),
  customSession: defaultCustomSession({
    shouldMutateListDeviceSessionsEndpoint: true,
  }),
});

export const sessionsCustomCacheProfile: Profile = profileFor({
  id: "sessions-custom-cache",
  userFields: SESSION_USER_FIELDS,
  sessionFields: SESSION_SESSION_FIELDS,
  customSession: defaultCustomSession(),
  options: {
    session: {
      updateAge: 0,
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

export const sessionsCustomFlagsProfile: Profile = profileFor({
  id: "sessions-custom-flags",
  userFields: SESSION_USER_FIELDS,
  sessionFields: SESSION_SESSION_FIELDS,
  customSession: defaultCustomSession({
    includeUser: false,
    includeSession: false,
    fields: [{ name: "label", source: "user.nickname" }],
  }),
  options: {
    session: {
      updateAge: 0,
      deferSessionRefresh: true,
      cookieCache: { enabled: false },
    },
  },
});

export const sessionsMappedProfile: Profile = profileFor({
  id: "sessions-mapped",
  base: mappingProfile("uuid", "renamed"),
  userFields: {
    ...SESSION_USER_FIELDS,
    nickname: {
      ...SESSION_USER_FIELDS.nickname,
      fieldName: "nickname_value",
    },
    staffNote: {
      ...SESSION_USER_FIELDS.staffNote,
      fieldName: "staff_note",
    },
  },
  sessionFields: {
    theme: {
      ...SESSION_SESSION_FIELDS.theme,
      fieldName: "session_theme",
    },
    sessionNote: {
      ...SESSION_SESSION_FIELDS.sessionNote,
      fieldName: "session_note",
    },
  },
  multiSession: defaultMultiSession(),
  lastLoginMethod: defaultLastLoginMethod({
    storeInDatabase: true,
    schema: { user: { lastLoginMethod: "login_method" } },
  }),
  customSession: defaultCustomSession(),
});

export const sessionsSerialProfile: Profile = profileFor({
  id: "sessions-serial",
  base: mappingProfile("serial", "default"),
  userFields: SESSION_USER_FIELDS,
  sessionFields: SESSION_SESSION_FIELDS,
  multiSession: defaultMultiSession(),
  lastLoginMethod: defaultLastLoginMethod({ storeInDatabase: true }),
  customSession: defaultCustomSession(),
});

export default sessionsProfile;
