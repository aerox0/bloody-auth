import { randomBytes } from "node:crypto";
import type { Profile, ProfileDeliveryConfig } from "../harness/profile.js";
import { defaultProfile } from "./default.js";
import { mappingProfile } from "./mappings.js";

export const GITHUB_EMAIL_TEMPLATE = "email.verification";
export const GITHUB_EMAIL_EFFECT = "github.email.verification";

export const GITHUB_ENV = {
  clientId: "BLOOD_TEST_GITHUB_CLIENT_ID",
  clientSecret: "BLOOD_TEST_GITHUB_CLIENT_SECRET",
  authorizeUrl: "BLOOD_TEST_GITHUB_AUTHORIZE_URL",
  tokenUrl: "BLOOD_TEST_GITHUB_TOKEN_URL",
  userUrl: "BLOOD_TEST_GITHUB_USER_URL",
  emailsUrl: "BLOOD_TEST_GITHUB_EMAILS_URL",
  trustRoots: "BLOOD_TEST_GITHUB_CA_FILE",
  emailUrl: "BLOOD_TEST_GITHUB_EMAIL_URL",
  emailToken: "BLOOD_TEST_GITHUB_EMAIL_TOKEN",
  emailTrustRoots: "BLOOD_TEST_GITHUB_EMAIL_CA_FILE",
} as const;

export function githubDeliveryConfig(): ProfileDeliveryConfig {
  return {
    allowPrivateIps: true,
    trustRootsEnv: GITHUB_ENV.emailTrustRoots,
    email: {
      urlEnv: GITHUB_ENV.emailUrl,
      tokenEnv: GITHUB_ENV.emailToken,
      timeoutMs: 2000,
      maxResponseBytes: 4096,
    },
    templates: [
      {
        name: GITHUB_EMAIL_TEMPLATE,
        channel: "email",
        body: "Verify {{name}} ({{email}}) at {{url:link}} token {{url:token}}",
        link: "https://example.test/verify?token={{url:token}}",
      },
    ],
  };
}

function githubDeliveryEffects(): NonNullable<Profile["effects"]> {
  return {
    deliveries: [
      {
        delivery: "emailVerification",
        name: GITHUB_EMAIL_EFFECT,
        channel: "email",
        template: GITHUB_EMAIL_TEMPLATE,
      },
    ],
  };
}

function githubOAuth(input: {
  disableDefaultScope?: boolean;
  scope?: string[];
  prompt?: string;
  disableImplicitSignUp?: boolean;
  disableSignUp?: boolean;
  requireEmailVerification?: boolean;
  overrideUserInfoOnSignIn?: boolean;
  issuer?: string;
  requiresIdTokenNonce?: boolean;
  serverContext?: Record<string, unknown>;
  userFieldMappings?: Array<{ source: string; target: string }>;
  accountFieldMappings?: Array<{ source: string; target: string }>;
} = {}): Record<string, unknown> {
  return {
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
      disableDefaultScope: input.disableDefaultScope ?? false,
      scope: input.scope ?? [],
      ...(input.prompt !== undefined ? { prompt: input.prompt } : {}),
      disableImplicitSignUp: input.disableImplicitSignUp ?? false,
      disableSignUp: input.disableSignUp ?? false,
      requireEmailVerification: input.requireEmailVerification ?? false,
      overrideUserInfoOnSignIn: input.overrideUserInfoOnSignIn ?? false,
      ...(input.issuer !== undefined ? { issuer: input.issuer } : {}),
      requiresIdTokenNonce: input.requiresIdTokenNonce ?? false,
      userFieldMappings: input.userFieldMappings ?? [
        { source: "company", target: "company" },
      ],
      accountFieldMappings: input.accountFieldMappings ?? [
        { source: "twitter_username", target: "accountTier" },
      ],
    },
    ...(input.serverContext !== undefined
      ? { serverContext: input.serverContext }
      : {}),
  };
}

function baseOptions(): Record<string, unknown> {
  return {
    ...defaultProfile.options,
    trustedOrigins: ["https://trusted.example.test"],
    rateLimit: {
      enabled: false,
      storage: "memory",
      window: 10,
      max: 100,
    },
    emailAndPassword: {
      enabled: true,
      // Sign-up creates the existing-user fixture without issuing a session so
      // the social callback is the operation that mints the first session.
      autoSignIn: false,
      minPasswordLength: 8,
      maxPasswordLength: 128,
      disableSignUp: false,
      requireEmailVerification: false,
    },
    emailVerification: {
      enabled: true,
      expiresIn: 3600,
      sendOnSignIn: false,
      autoSignInAfterVerification: false,
    },
    session: {
      expiresIn: 3600,
      updateAge: 300,
      freshAge: 60,
      cookieCache: {
        enabled: true,
        strategy: "compact",
        maxAge: 300,
        version: "1",
        refreshCache: false,
      },
    },
    user: {
      additionalFields: {
        publicNote: {
          type: "string",
          required: false,
          input: true,
          returned: true,
        },
        internal: {
          type: "string",
          required: false,
          input: false,
          returned: false,
          defaultValue: "internal-default",
        },
        company: {
          type: "string",
          required: false,
          input: true,
          returned: true,
        },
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
        requireLocalEmailVerified: true,
        allowDifferentEmails: false,
        trustedProviders: [],
        allowUnlinkingAll: false,
        updateUserInfoOnLink: false,
      },
      additionalFields: {
        accountTier: {
          type: "string",
          required: false,
          input: true,
          returned: true,
        },
      },
    },
    advanced: {
      disableOriginCheck: false,
      disableCSRFCheck: false,
    },
  };
}

function deepMergeRecord(
  base: Record<string, unknown>,
  patch: Record<string, unknown>,
): Record<string, unknown> {
  const out: Record<string, unknown> = { ...base };
  for (const [key, value] of Object.entries(patch)) {
    const current = out[key];
    if (
      typeof value === "object" &&
      value !== null &&
      !Array.isArray(value) &&
      typeof current === "object" &&
      current !== null &&
      !Array.isArray(current)
    ) {
      out[key] = deepMergeRecord(
        current as Record<string, unknown>,
        value as Record<string, unknown>,
      );
    } else {
      out[key] = value;
    }
  }
  return out;
}

function githubProfileFor(input: {
  id: string;
  base?: Profile;
  oauth?: Record<string, unknown>;
  options?: Record<string, unknown>;
  mappedFieldNames?: boolean;
  emailVerification?: Record<string, unknown>;
  account?: Record<string, unknown>;
  accountLinking?: Record<string, unknown>;
}): Profile {
  const base = input.base ?? defaultProfile;
  const mappedBase = input.mappedFieldNames
    ? mappingProfile("text", "renamed")
    : base;
  const defaults = baseOptions();
  let options =
    mappedBase !== defaultProfile
      ? deepMergeRecord(
          mappedBase.options as Record<string, unknown>,
          defaults,
        )
      : defaults;
  // Keep our explicit additional fields (and physical renames) while
  // preserving mapping modelName/fields from mappingProfile.
  options = {
    ...options,
    user: {
      ...((options.user as Record<string, unknown>) ?? {}),
      additionalFields: {
        ...(((defaults.user as Record<string, unknown>).additionalFields as Record<string, unknown>) ?? {}),
      },
    },
    account: {
      ...((options.account as Record<string, unknown>) ?? {}),
      additionalFields: {
        ...(((defaults.account as Record<string, unknown>).additionalFields as Record<string, unknown>) ?? {}),
      },
    },
  };
  options = deepMergeRecord(options, input.options ?? {});
  const baseUser = (options.user as Record<string, unknown>) ?? {};
  const baseAdditional =
    (baseUser.additionalFields as Record<string, unknown>) ?? {};
  const additionalFields: Record<string, unknown> = { ...baseAdditional };
  if (input.mappedFieldNames) {
    const company = additionalFields.company as Record<string, unknown>;
    additionalFields.company = { ...company, fieldName: "github_company" };
    const internal = additionalFields.internal as Record<string, unknown>;
    additionalFields.internal = { ...internal, fieldName: "github_internal" };
  }
  options = {
    ...options,
    user: { ...baseUser, additionalFields },
  };
  if (input.account !== undefined) {
    options = {
      ...options,
      account: deepMergeRecord(
        (options.account as Record<string, unknown>) ?? {},
        input.account,
      ),
    };
  }
  if (input.accountLinking !== undefined) {
    options = {
      ...options,
      account: {
        ...((options.account as Record<string, unknown>) ?? {}),
        accountLinking: deepMergeRecord(
          (((options.account as Record<string, unknown>) ?? {})
            .accountLinking as Record<string, unknown>) ?? {},
          input.accountLinking,
        ),
      },
    };
  }
  if (input.emailVerification !== undefined) {
    options = {
      ...options,
      emailVerification: deepMergeRecord(
        (options.emailVerification as Record<string, unknown>) ?? {},
        input.emailVerification,
      ),
    };
  }
  if (input.mappedFieldNames) {
    // Preserve mapped schema while keeping the github options above.
    const mappedAccount = {
      ...((options.account as Record<string, unknown>) ?? {}),
    };
    const accountAdditional =
      (mappedAccount.additionalFields as Record<string, unknown>) ?? {};
    mappedAccount.additionalFields = {
      accountTier: {
        ...(accountAdditional.accountTier as Record<string, unknown>),
        fieldName: "account_tier",
      },
    };
    options = { ...options, account: mappedAccount };
  }
  return {
    ...mappedBase,
    id: input.id,
    keys: {
      secret: randomBytes(32).toString("base64url"),
    },
    options: options as Profile["options"],
    delivery: githubDeliveryConfig(),
    effects: githubDeliveryEffects(),
    oauth: githubOAuth(input.oauth ?? {}) as never,
  } as Profile;
}

/// Default github scenario profile: database state storage, verified primary
/// GitHub email, mapped additional user/account fields, session cache and
/// verification-email delivery configuration.
export const githubProfile: Profile = githubProfileFor({
  id: "github",
});

export const githubCookieStateProfile: Profile = githubProfileFor({
  id: "github-cookie-state",
  account: { storeStateStrategy: "cookie" },
});

export const githubSkipStateCheckProfile: Profile = githubProfileFor({
  id: "github-skip-state-check",
  account: { skipStateCookieCheck: true },
});

export const githubAccountCookieProfile: Profile = githubProfileFor({
  id: "github-account-cookie",
  account: { storeAccountCookie: true },
});

export const githubEncryptedTokensProfile: Profile = githubProfileFor({
  id: "github-encrypted-tokens",
  account: { encryptOAuthTokens: true, storeAccountCookie: true },
});

export const githubDisableSignUpProfile: Profile = githubProfileFor({
  id: "github-disable-signup",
  oauth: { disableSignUp: true },
});

export const githubDisableImplicitSignUpProfile: Profile = githubProfileFor({
  id: "github-disable-implicit-signup",
  oauth: { disableImplicitSignUp: true },
});

export const githubRequireEmailVerificationProfile: Profile = githubProfileFor({
  id: "github-require-email-verification",
  oauth: { requireEmailVerification: true },
});

export const githubRequireEmailVerificationSignInProfile: Profile =
  githubProfileFor({
    id: "github-require-email-verification-signin",
    oauth: { requireEmailVerification: true },
    emailVerification: { sendOnSignIn: true },
  });

export const githubOverrideProfile: Profile = githubProfileFor({
  id: "github-override",
  oauth: { overrideUserInfoOnSignIn: true },
});

export const githubLinkRelaxedProfile: Profile = githubProfileFor({
  id: "github-link-relaxed",
  accountLinking: {
    requireLocalEmailVerified: false,
    trustedProviders: ["github"],
    allowDifferentEmails: true,
    updateUserInfoOnLink: true,
  },
});

export const githubLinkUntrustedProfile: Profile = githubProfileFor({
  id: "github-link-untrusted",
  accountLinking: {
    requireLocalEmailVerified: false,
    trustedProviders: [],
    allowDifferentEmails: true,
    updateUserInfoOnLink: false,
  },
});

export const githubLinkStrictEmailProfile: Profile = githubProfileFor({
  id: "github-link-strict-email",
  accountLinking: {
    requireLocalEmailVerified: false,
    trustedProviders: ["github"],
    allowDifferentEmails: false,
    updateUserInfoOnLink: false,
  },
});

export const githubTrustedLinkProfile: Profile = githubProfileFor({
  id: "github-trusted-link",
  accountLinking: {
    requireLocalEmailVerified: true,
    trustedProviders: ["github"],
    allowDifferentEmails: false,
    updateUserInfoOnLink: false,
  },
});

export const githubOnApiErrorProfile: Profile = githubProfileFor({
  id: "github-on-api-error",
  options: {
    onAPIError: { errorURL: "/custom-error" },
  },
});

export const githubLinkDisabledProfile: Profile = githubProfileFor({
  id: "github-link-disabled",
  accountLinking: { enabled: false },
});

export const githubDisableImplicitLinkingProfile: Profile = githubProfileFor({
  id: "github-disable-implicit-linking",
  accountLinking: { disableImplicitLinking: true },
});

export const githubLinkAccountCookieProfile: Profile = githubProfileFor({
  id: "github-link-account-cookie",
  account: { storeAccountCookie: true },
  accountLinking: {
    requireLocalEmailVerified: false,
    trustedProviders: ["github"],
  },
});

export const githubUpdateAccountFalseProfile: Profile = githubProfileFor({
  id: "github-update-account-false",
  account: { updateAccountOnSignIn: false },
});

export const githubMappedProfile: Profile = githubProfileFor({
  id: "github-mapped",
  mappedFieldNames: true,
});

export const githubUuidProfile: Profile = githubProfileFor({
  id: "github-uuid",
  base: mappingProfile("uuid", "default"),
});

export const githubServerContextProfile: Profile = githubProfileFor({
  id: "github-server-context",
  oauth: { serverContext: { tenant: "acme", role: "member" } },
});

export const githubIssuerProfile: Profile = githubProfileFor({
  id: "github-issuer",
  oauth: { issuer: "https://issuer.example.test" },
});

export const githubNonceProfile: Profile = githubProfileFor({
  id: "github-nonce",
  oauth: { requiresIdTokenNonce: true },
});

export const githubScopeProfile: Profile = githubProfileFor({
  id: "github-scope",
  oauth: {
    disableDefaultScope: true,
    scope: ["gist"],
    prompt: "consent",
  },
});

export const githubCacheOffProfile: Profile = githubProfileFor({
  id: "github-cache-off",
  options: {
    session: {
      cookieCache: {
        enabled: false,
      },
    },
  },
});

export default githubProfile;
