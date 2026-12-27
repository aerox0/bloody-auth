import { randomBytes } from "node:crypto";
import type {
  Profile,
  ProfileAnonymousConfig,
  ProfileOptions,
  ProfileTwoFactorConfig,
  ProfileUsernameConfig,
} from "../harness/profile.js";
import { defaultProfile } from "./default.js";
import { mappingProfile } from "./mappings.js";
import { GITHUB_ENV } from "./github.js";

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

type AccountsProfileInput = {
  id: string;
  anonymous?: ProfileAnonymousConfig;
  username?: ProfileUsernameConfig;
  admin?: Profile["admin"];
  twoFactor?: ProfileTwoFactorConfig;
  base?: Profile;
  options?: Record<string, unknown>;
  disableOriginCheck?: boolean;
};

function accountsProfileFor(input: AccountsProfileInput): Profile {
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
    ...(input.anonymous !== undefined ? { anonymous: input.anonymous } : {}),
    ...(input.username !== undefined ? { username: input.username } : {}),
    ...(input.admin !== undefined ? { admin: input.admin } : {}),
    ...(input.twoFactor !== undefined ? { twoFactor: input.twoFactor } : {}),
    fixture: () => {
      const suffix = randomBytes(8).toString("hex");
      return {
        user: {
          name: `Account User ${suffix}`,
          email: `account-${suffix}@example.test`,
          password: `synthetic-pass-${randomBytes(16).toString("hex")}`,
        },
      };
    },
  };
}

const LINK_EFFECT = "anonymous.link";

export const accountsProfile: Profile = accountsProfileFor({
  id: "accounts",
  anonymous: { onLinkAccount: LINK_EFFECT },
  username: {},
});

export const accountsDisabledProfile: Profile = accountsProfileFor({
  id: "accounts-disabled",
});

export const accountsOriginProfile: Profile = accountsProfileFor({
  id: "accounts-origin",
  anonymous: { onLinkAccount: LINK_EFFECT },
  username: {},
  disableOriginCheck: false,
});

export const accountsAnonymousOnlyProfile: Profile = accountsProfileFor({
  id: "accounts-anonymous-only",
  anonymous: { onLinkAccount: LINK_EFFECT },
});

export const accountsUsernameOnlyProfile: Profile = accountsProfileFor({
  id: "accounts-username-only",
  username: {},
});

export const accountsAnonymousOptionsProfile: Profile = accountsProfileFor({
  id: "accounts-anonymous-options",
  anonymous: {
    emailDomainName: "temp.example.test",
    generateName: { kind: "fixed", value: "i-am-anonymous" },
    onLinkAccount: LINK_EFFECT,
  },
  username: {},
});

export const accountsAnonymousEmailProfile: Profile = accountsProfileFor({
  id: "accounts-anonymous-email",
  anonymous: {
    generateRandomEmail: {
      kind: "fixed",
      value: "custom-123@example.test",
    },
    generateName: { kind: "prefix", value: "Guest-" },
    onLinkAccount: LINK_EFFECT,
  },
  username: {},
});

export const accountsAnonymousInvalidEmailProfile: Profile =
  accountsProfileFor({
    id: "accounts-anonymous-invalid-email",
    anonymous: {
      generateRandomEmail: { kind: "fixed", value: "not-an-email" },
    },
    username: {},
  });

export const accountsAnonymousDisableDeleteProfile: Profile =
  accountsProfileFor({
    id: "accounts-anonymous-disable-delete",
    anonymous: {
      disableDeleteAnonymousUser: true,
      onLinkAccount: LINK_EFFECT,
    },
    username: {},
  });

export const accountsAnonymousValidationProfile: Profile = accountsProfileFor({
  id: "accounts-anonymous-validation",
  anonymous: { onLinkAccount: LINK_EFFECT },
  username: {},
  options: {
    user: {
      validateUserInfo: {
        action: "create-user",
        providerId: "",
        errorCode: "anonymous_blocked",
        errorDescription: "Anonymous users are not allowed",
      },
    },
  },
});

export const accountsUsernameOptionsProfile: Profile = accountsProfileFor({
  id: "accounts-username-options",
  username: {
    minUsernameLength: 4,
    maxUsernameLength: 12,
    usernameValidator: { kind: "prefix", value: "user_" },
    displayUsernameValidator: {
      kind: "chars",
      value: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-",
    },
    usernameNormalization: {
      kind: "rule",
      lowercase: true,
      replacements: [
        { from: "0", to: "o" },
        { from: "4", to: "a" },
      ],
    },
    displayUsernameNormalization: { kind: "rule", lowercase: true },
    validationOrder: {
      username: "post-normalization",
      displayUsername: "post-normalization",
    },
  },
});

export const accountsUsernameImmutableProfile: Profile = accountsProfileFor({
  id: "accounts-username-immutable",
  username: { immutableUsername: true },
});

export const accountsUsernameNoDisplayProfile: Profile = accountsProfileFor({
  id: "accounts-username-no-display",
  username: { displayUsername: false },
});

export const accountsUsernamePostProfile: Profile = accountsProfileFor({
  id: "accounts-username-post",
  username: {
    usernameNormalization: {
      kind: "rule",
      lowercase: true,
      removeChars: " ",
    },
    validationOrder: { username: "post-normalization" },
  },
});

export const accountsUsernamePreProfile: Profile = accountsProfileFor({
  id: "accounts-username-pre",
  username: {
    usernameNormalization: {
      kind: "rule",
      lowercase: true,
      removeChars: " ",
    },
  },
});

export const accountsMappedProfile: Profile = accountsProfileFor({
  id: "accounts-mapped",
  base: mappingProfile("uuid", "renamed"),
  anonymous: {
    onLinkAccount: LINK_EFFECT,
    schema: { user: { fields: { isAnonymous: "is_anon" } } },
  },
  username: {
    schema: {
      user: {
        fields: { username: "user_name", displayUsername: "display_name" },
      },
    },
  },
});

export const accountsSerialProfile: Profile = accountsProfileFor({
  id: "accounts-serial",
  base: mappingProfile("serial", "default"),
  anonymous: { onLinkAccount: LINK_EFFECT },
  username: {},
});

export const accountsTwoFactorProfile: Profile = accountsProfileFor({
  id: "accounts-two-factor",
  anonymous: { onLinkAccount: LINK_EFFECT },
  username: {},
  twoFactor: {
    skipVerificationOnEnable: true,
    totp: { digits: 6, period: 30 },
    backupCodes: { storeBackupCodes: "encrypted", amount: 10, length: 10 },
  },
});

export const accountsOAuthProfile: Profile = {
  ...accountsProfileFor({
    id: "accounts-oauth",
    anonymous: { onLinkAccount: LINK_EFFECT },
    username: {},
  }),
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
      overrideUserInfoOnSignIn: false,
      requiresIdTokenNonce: false,
      userFieldMappings: [{ source: "login", target: "username" }],
      accountFieldMappings: [],
    },
  },
};

export const accountsAdminProfile: Profile = accountsProfileFor({
  id: "accounts-admin",
  anonymous: { onLinkAccount: LINK_EFFECT },
  username: {
    displayUsernameValidator: {
      kind: "chars",
      value: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 _-",
    },
  },
  admin: { defaultRole: "user" },
});

export default accountsProfile;
