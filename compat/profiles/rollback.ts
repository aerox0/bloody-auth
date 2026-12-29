import { randomBytes } from "node:crypto";
import type {
  Profile,
  ProfileOptions,
  SyntheticKeys,
} from "../harness/profile.js";
import { defaultProfile } from "./default.js";

export const ROLLBACK_GITHUB_ENV = {
  clientId: "BLOOD_TEST_ROLLBACK_GITHUB_CLIENT_ID",
  clientSecret: "BLOOD_TEST_ROLLBACK_GITHUB_CLIENT_SECRET",
  authorizeUrl: "BLOOD_TEST_ROLLBACK_GITHUB_AUTHORIZE_URL",
  tokenUrl: "BLOOD_TEST_ROLLBACK_GITHUB_TOKEN_URL",
  userUrl: "BLOOD_TEST_ROLLBACK_GITHUB_USER_URL",
  emailsUrl: "BLOOD_TEST_ROLLBACK_GITHUB_EMAILS_URL",
  trustRoots: "BLOOD_TEST_ROLLBACK_GITHUB_CA_FILE",
} as const;

function rollbackOAuthConfig(): Record<string, unknown> {
  return {
    allowPrivateIps: true,
    trustRootsEnv: ROLLBACK_GITHUB_ENV.trustRoots,
    timeoutMs: 2000,
    maxResponseBytes: 16384,
    github: {
      clientIdEnv: ROLLBACK_GITHUB_ENV.clientId,
      clientSecretEnv: ROLLBACK_GITHUB_ENV.clientSecret,
      authorizationEndpointEnv: ROLLBACK_GITHUB_ENV.authorizeUrl,
      tokenEndpointEnv: ROLLBACK_GITHUB_ENV.tokenUrl,
      userEndpointEnv: ROLLBACK_GITHUB_ENV.userUrl,
      emailsEndpointEnv: ROLLBACK_GITHUB_ENV.emailsUrl,
      disableDefaultScope: false,
      scope: [],
      disableImplicitSignUp: false,
      disableSignUp: false,
      requireEmailVerification: false,
      overrideUserInfoOnSignIn: false,
      requiresIdTokenNonce: false,
      userFieldMappings: [],
      accountFieldMappings: [],
    },
  };
}

function rollbackBaseOptions(): Record<string, unknown> {
  return {
    ...(defaultProfile.options as Record<string, unknown>),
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
      expiresIn: 3600,
      updateAge: 300,
      freshAge: 60,
      cookieCache: {
        enabled: false,
      },
    },
    account: {
      storeAccountCookie: false,
      storeStateStrategy: "database",
      skipStateCookieCheck: false,
      updateAccountOnSignIn: true,
      encryptOAuthTokens: false,
      accountLinking: {
        enabled: true,
        disableImplicitLinking: false,
        requireLocalEmailVerified: false,
        allowDifferentEmails: false,
        trustedProviders: ["github"],
        allowUnlinkingAll: false,
        updateUserInfoOnLink: false,
      },
    },
    advanced: {
      disableOriginCheck: false,
      disableCSRFCheck: false,
    },
    logger: { disabled: true },
    telemetry: { enabled: false },
  };
}

function createFixture() {
  const suffix = randomBytes(8).toString("hex");
  return {
    user: {
      name: `Rollback User ${suffix}`,
      email: `rollback-${suffix}@example.test`,
      password: `Synthetic-Rollout-${randomBytes(12).toString("hex")}`,
    },
  };
}

export const rollbackProfile: Profile = {
  ...defaultProfile,
  id: "rollback",
  origin: "http://localhost:4317",
  proxyHost: "localhost",
  basePath: "/api/auth",
  schema: "public",
  keys: { secret: randomBytes(32).toString("base64url") },
  passkey: {},
  oauth: rollbackOAuthConfig() as never,
  options: rollbackBaseOptions() as ProfileOptions,
  fixture: createFixture,
};

/// Additive schema upgrade profile: adds an optional nullable `user.rolloutTag`
/// column and a database-backed `rateLimit` table while keeping full backward
/// compatibility with baseline `rollbackProfile` hosts during mixed traffic
/// and after traffic reversal.
export function rollbackUpgradedProfile(
  base: Profile = rollbackProfile,
): Profile {
  const baseOptions = base.options as Record<string, unknown>;
  const baseUser =
    typeof baseOptions.user === "object" && baseOptions.user !== null
      ? (baseOptions.user as Record<string, unknown>)
      : {};
  const existingFields =
    typeof baseUser.additionalFields === "object" &&
    baseUser.additionalFields !== null
      ? (baseUser.additionalFields as Record<string, unknown>)
      : {};
  return {
    ...base,
    id: `${base.id}-additive-upgrade`,
    options: {
      ...baseOptions,
      rateLimit: {
        enabled: false,
        storage: "database",
        window: 10,
        max: 100,
      },
      user: {
        ...baseUser,
        additionalFields: {
          ...existingFields,
          rolloutTag: {
            type: "string",
            required: false,
            input: true,
            returned: true,
          },
        },
      },
    } as ProfileOptions,
  };
}

export function rollbackWithKeys(
  base: Profile,
  keys: SyntheticKeys,
  idSuffix?: string,
): Profile {
  return {
    ...base,
    ...(idSuffix ? { id: `${base.id}-${idSuffix}` } : {}),
    keys,
  };
}

export function rollbackEncryptedTokensProfile(
  base: Profile = rollbackProfile,
): Profile {
  const baseOptions = base.options as Record<string, unknown>;
  const baseAccount =
    typeof baseOptions.account === "object" && baseOptions.account !== null
      ? (baseOptions.account as Record<string, unknown>)
      : {};
  return {
    ...base,
    id: `${base.id}-encrypted-tokens`,
    options: {
      ...baseOptions,
      account: {
        ...baseAccount,
        encryptOAuthTokens: true,
      },
    } as ProfileOptions,
  };
}

export default rollbackProfile;
