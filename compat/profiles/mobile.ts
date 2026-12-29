import { randomBytes } from "node:crypto";
import type {
  Profile,
  ProfileDeliveryConfig,
  ProfileMagicLinkConfig,
  ProfileOAuthConfig,
  ProfileOAuthProvider,
  ProfileOptions,
  ProfileTwoFactorConfig,
} from "../harness/profile.js";
import { defaultProfile } from "./default.js";
import { mappingProfile } from "./mappings.js";

export const MOBILE_TRUST_ROOTS_ENV = "BLOOD_TEST_MOBILE_CA_FILE";
export const MOBILE_DELIVERY_TRUST_ROOTS_ENV =
  "BLOOD_TEST_MOBILE_DELIVERY_CA_FILE";
export const MOBILE_MAGIC_LINK_TEMPLATE = "email.mobile_magic_link";
export const MOBILE_MAGIC_LINK_EFFECT = "mobile.magic_link.sent";
export const MOBILE_TWO_FACTOR_TEMPLATE = "email.mobile_two_factor_otp";
export const MOBILE_TWO_FACTOR_EFFECT = "mobile.two_factor.send_otp";
export const MOBILE_VERIFY_EMAIL_TEMPLATE = "email.mobile_verification";

export const MOBILE_GITHUB_ENV = {
  clientId: "BLOOD_TEST_MOBILE_GITHUB_CLIENT_ID",
  clientSecret: "BLOOD_TEST_MOBILE_GITHUB_CLIENT_SECRET",
  authorizeUrl: "BLOOD_TEST_MOBILE_GITHUB_AUTHORIZE_URL",
  tokenUrl: "BLOOD_TEST_MOBILE_GITHUB_TOKEN_URL",
  userUrl: "BLOOD_TEST_MOBILE_GITHUB_USER_URL",
  emailsUrl: "BLOOD_TEST_MOBILE_GITHUB_EMAILS_URL",
} as const;

export const MOBILE_DELIVERY_ENV = {
  emailUrl: "BLOOD_TEST_MOBILE_EMAIL_URL",
  emailToken: "BLOOD_TEST_MOBILE_EMAIL_TOKEN",
  trustRoots: MOBILE_DELIVERY_TRUST_ROOTS_ENV,
} as const;

function mobileGithubProvider(): ProfileOAuthProvider {
  return {
    clientIdEnv: MOBILE_GITHUB_ENV.clientId,
    clientSecretEnv: MOBILE_GITHUB_ENV.clientSecret,
    authorizationEndpointEnv: MOBILE_GITHUB_ENV.authorizeUrl,
    tokenEndpointEnv: MOBILE_GITHUB_ENV.tokenUrl,
    userEndpointEnv: MOBILE_GITHUB_ENV.userUrl,
    emailsEndpointEnv: MOBILE_GITHUB_ENV.emailsUrl,
    disableDefaultScope: false,
    scope: [],
    disableImplicitSignUp: false,
    disableSignUp: false,
    requireEmailVerification: false,
    overrideUserInfoOnSignIn: false,
    requiresIdTokenNonce: false,
  };
}

function mobileOAuth(): ProfileOAuthConfig {
  return {
    allowPrivateIps: true,
    trustRootsEnv: MOBILE_TRUST_ROOTS_ENV,
    timeoutMs: 3000,
    maxResponseBytes: 32768,
    github: mobileGithubProvider(),
  };
}

function mobileDelivery(): ProfileDeliveryConfig {
  return {
    allowPrivateIps: true,
    trustRootsEnv: MOBILE_DELIVERY_ENV.trustRoots,
    email: {
      urlEnv: MOBILE_DELIVERY_ENV.emailUrl,
      tokenEnv: MOBILE_DELIVERY_ENV.emailToken,
      timeoutMs: 2000,
      maxResponseBytes: 4096,
    },
    templates: [
      {
        name: MOBILE_MAGIC_LINK_TEMPLATE,
        channel: "email",
        body: "Magic link for {{email}}: {{url:url}}",
        link: "{{url:url}}",
      },
      {
        name: MOBILE_VERIFY_EMAIL_TEMPLATE,
        channel: "email",
        body: "Verify {{name}} at {{url:link}} ({{url:token}})",
        link: "https://example.test/verify?token={{url:token}}",
      },
      {
        name: MOBILE_TWO_FACTOR_TEMPLATE,
        channel: "email",
        body: "Two-factor code for {{name}}: {{otp}}",
        link: "https://example.test/two-factor?code={{url:otp}}",
      },
    ],
  };
}

function mobileMagicLink(): ProfileMagicLinkConfig {
  return {
    expiresIn: 300,
    storeToken: "plain",
    sendMagicLink: {
      template: MOBILE_MAGIC_LINK_TEMPLATE,
      effect: MOBILE_MAGIC_LINK_EFFECT,
    },
  };
}

function mobileTwoFactor(): ProfileTwoFactorConfig {
  return {
    issuer: "Mobile Test",
    totp: { digits: 6, period: 30 },
    otp: {
      period: 5,
      digits: 6,
      allowedAttempts: 5,
      storeOTP: "plain",
      sendOTP: {
        channel: "email",
        template: MOBILE_TWO_FACTOR_TEMPLATE,
        effect: MOBILE_TWO_FACTOR_EFFECT,
      },
    },
    backupCodes: {
      storeBackupCodes: "encrypted",
    },
  };
}

function baseMobileOptions(overrides?: {
  storeStateStrategy?: "database" | "cookie";
  disableCache?: boolean;
  disableOriginCheck?: boolean;
  useSecureCookies?: boolean;
  trustedOrigins?: string[];
  requireEmailVerification?: boolean;
  databaseIdGeneration?: "uuid" | "serial" | false;
  userModel?: ProfileOptions["user"];
  sessionModel?: ProfileOptions["session"];
  accountModel?: ProfileOptions["account"];
  verificationModel?: ProfileOptions["verification"];
}): ProfileOptions {
  return {
    trustedOrigins: overrides?.trustedOrigins ?? [
      "myapp://",
      "better-auth://",
      "wildapp://*",
      "https://trusted.example.test",
    ],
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
      requireEmailVerification: overrides?.requireEmailVerification ?? false,
    },
    emailVerification: {
      autoSignInAfterVerification: true,
      sendOnSignUp: overrides?.requireEmailVerification ?? false,
      expiresIn: 3600,
    },
    session: {
      expiresIn: 3600,
      updateAge: 300,
      freshAge: 60,
      cookieCache: {
        enabled: !(overrides?.disableCache ?? false),
        strategy: "compact",
        maxAge: 300,
        version: "1",
        refreshCache: false,
      },
      ...(overrides?.sessionModel ?? {}),
    },
    account: {
      storeAccountCookie: false,
      storeStateStrategy: overrides?.storeStateStrategy ?? "database",
      skipStateCookieCheck: false,
      updateAccountOnSignIn: true,
      encryptOAuthTokens: false,
      accountLinking: {
        enabled: true,
        disableImplicitLinking: false,
        requireLocalEmailVerified: true,
        allowDifferentEmails: false,
        trustedProviders: [],
        allowUnlinkingAll: false,
        updateUserInfoOnLink: false,
      },
      ...(overrides?.accountModel ?? {}),
    },
    ...(overrides?.userModel ? { user: overrides.userModel } : {}),
    ...(overrides?.verificationModel
      ? { verification: overrides.verificationModel }
      : {}),
    advanced: {
      disableOriginCheck: overrides?.disableOriginCheck ?? false,
      disableCSRFCheck: false,
      ...(overrides?.useSecureCookies !== undefined
        ? { useSecureCookies: overrides.useSecureCookies }
        : {}),
      ...(overrides?.databaseIdGeneration !== undefined
        ? { database: { generateId: overrides.databaseIdGeneration } }
        : {}),
    },
    logger: { disabled: true },
    telemetry: { enabled: false },
  };
}

function makeProfile(
  id: string,
  extra: Partial<Profile>,
  optionOverrides?: Parameters<typeof baseMobileOptions>[0],
): Profile {
  const secret = `synthetic-${id}-${randomBytes(16).toString("hex")}`;
  return {
    id,
    origin: "http://127.0.0.1:0",
    basePath: "/api/auth",
    schema: "public",
    keys: { secret },
    options: baseMobileOptions(optionOverrides),
    delivery: mobileDelivery(),
    oauth: mobileOAuth(),
    magicLink: mobileMagicLink(),
    ...extra,
    fixture() {
      return defaultProfile.fixture();
    },
  };
}

export const mobileProfile: Profile = makeProfile("mobile", {
  expo: { disableOriginOverride: false },
  electron: {},
});

export const mobileOverrideOriginProfile: Profile = makeProfile(
  "mobile-override-origin",
  {
    expo: { disableOriginOverride: false },
    electron: {},
  },
);

export const mobileDisableOriginOverrideProfile: Profile = makeProfile(
  "mobile-disable-origin-override",
  {
    expo: { disableOriginOverride: true },
    electron: {},
  },
);

export const mobileOptionsProfile: Profile = makeProfile(
  "mobile-options",
  {
    expo: { disableOriginOverride: false },
    electron: {
      codeExpiresIn: 2,
      redirectCookieExpiresIn: 60,
      cookiePrefix: "mobile-auth",
      clientID: "desktop-app",
    },
  },
  {
    disableCache: true,
  },
);

export const mobileCookieStateProfile: Profile = makeProfile(
  "mobile-cookie-state",
  {
    expo: { disableOriginOverride: false },
    electron: {},
  },
  {
    storeStateStrategy: "cookie",
  },
);

export const mobileTwoFactorProfile: Profile = makeProfile(
  "mobile-two-factor",
  {
    expo: { disableOriginOverride: false },
    electron: {},
    twoFactor: mobileTwoFactor(),
  },
);

export const mobileAdminProfile: Profile = makeProfile("mobile-admin", {
  expo: { disableOriginOverride: false },
  electron: {},
  admin: {
    defaultRole: "user",
    adminRoles: ["admin"],
  },
});

const mappedBase = mappingProfile("uuid", "renamed");

export const mobileMappedSchemaProfile: Profile = {
  ...makeProfile(
    "mobile-mapped-schema",
    {
      expo: { disableOriginOverride: false },
      electron: {},
    },
    {
      databaseIdGeneration: "uuid",
      userModel: mappedBase.options.user,
      sessionModel: mappedBase.options.session,
      accountModel: mappedBase.options.account,
      verificationModel: mappedBase.options.verification,
    },
  ),
  schema: mappedBase.schema,
};

export const mobileSerialSchemaProfile: Profile = makeProfile(
  "mobile-serial-schema",
  {
    expo: { disableOriginOverride: false },
    electron: {},
  },
  {
    databaseIdGeneration: "serial",
  },
);

export const mobileSecureCookiesProfile: Profile = makeProfile(
  "mobile-secure-cookies",
  {
    expo: { disableOriginOverride: false },
    electron: {},
  },
  {
    useSecureCookies: true,
  },
);

export const mobileDisableOriginCheckProfile: Profile = makeProfile(
  "mobile-disable-origin-check",
  {
    expo: { disableOriginOverride: false },
    electron: {},
  },
  {
    disableOriginCheck: true,
    trustedOrigins: ["myapp://"],
  },
);

export const mobileVerifyEmailProfile: Profile = makeProfile(
  "mobile-verify-email",
  {
    expo: { disableOriginOverride: false },
    electron: {},
    effects: {
      deliveries: [
        {
          delivery: "emailVerification",
          name: "mobile.email_verification",
          channel: "email",
          template: MOBILE_VERIFY_EMAIL_TEMPLATE,
        },
      ],
    },
  },
  {
    requireEmailVerification: true,
  },
);

export const mobileDisabledProfile: Profile = makeProfile("mobile-disabled", {});
