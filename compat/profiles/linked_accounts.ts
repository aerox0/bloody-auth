import { randomBytes } from "node:crypto";
import type { Profile } from "../harness/profile.js";
import {
  githubMappedProfile,
  githubProfile,
  githubUuidProfile,
} from "./github.js";

function deepMerge(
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
      out[key] = deepMerge(
        current as Record<string, unknown>,
        value as Record<string, unknown>,
      );
    } else {
      out[key] = value;
    }
  }
  return out;
}

function variant(
  base: Profile,
  id: string,
  patch: {
    options?: Record<string, unknown>;
    oauth?: Record<string, unknown>;
  } = {},
): Profile {
  const baseOptions = base.options as Record<string, unknown>;
  const baseOAuth = (base as { oauth?: Record<string, unknown> }).oauth ?? {};
  const options = patch.options
    ? deepMerge(baseOptions, patch.options)
    : { ...baseOptions };
  const oauth = patch.oauth ? deepMerge(baseOAuth, patch.oauth) : baseOAuth;
  return {
    ...base,
    id,
    keys: { secret: randomBytes(32).toString("base64url") },
    options: options as Profile["options"],
    ...(Object.keys(oauth).length > 0 ? { oauth: oauth as never } : {}),
  } as Profile;
}

const FIELDS_ADDITIONAL = {
  someAccountField: { type: "string", required: false, input: true, returned: true },
  providerEmail: { type: "string", required: false, input: true, returned: true },
  serverOwnedField: { type: "string", required: false, input: false, returned: true },
  checkedField: {
    type: "string",
    required: false,
    input: true,
    returned: true,
    validator: { kind: "email" },
    transform: { kind: "lowercase" },
  },
  prefixedField: {
    type: "string",
    required: false,
    input: true,
    returned: true,
    transform: { kind: "prefix", prefix: "prefix:" },
  },
};

const FIELDS_MAPPINGS = [
  { source: "twitter_username", target: "accountTier" },
  { source: "company", target: "someAccountField" },
  { source: "email", target: "providerEmail" },
  { source: "blog", target: "checkedField" },
  { source: "twitter_username", target: "prefixedField" },
  { source: "company", target: "serverOwnedField" },
  { source: "company", target: "providerId" },
  { source: "company", target: "accountId" },
  { source: "company", target: "notDeclared" },
];

/// Default linked-accounts scenario profile: GitHub provider peer, database
/// state storage, local session cache and account linking policy.
export const linkedAccountsProfile: Profile = variant(githubProfile, "linked_accounts");

export const linkedAccountsLinkProfile: Profile = variant(
  githubProfile,
  "linked_accounts_link",
  {
    options: {
      account: {
        accountLinking: {
          requireLocalEmailVerified: false,
          trustedProviders: ["github"],
          allowDifferentEmails: true,
          updateUserInfoOnLink: true,
        },
      },
    },
  },
);

export const linkedAccountsLinkDisabledProfile: Profile = variant(
  githubProfile,
  "linked_accounts_link_disabled",
  {
    options: {
      account: {
        accountLinking: {
          enabled: false,
        },
      },
    },
  },
);

export const linkedAccountsUntrustedProfile: Profile = variant(
  githubProfile,
  "linked_accounts_untrusted",
  {
    options: {
      account: {
        accountLinking: {
          requireLocalEmailVerified: false,
          trustedProviders: [],
          allowDifferentEmails: true,
          updateUserInfoOnLink: true,
        },
      },
    },
  },
);

export const linkedAccountsAllowUnlinkingAllProfile: Profile = variant(
  githubProfile,
  "linked_accounts_allow_unlinking_all",
  {
    options: {
      account: {
        accountLinking: {
          allowUnlinkingAll: true,
        },
      },
    },
  },
);

export const linkedAccountsAccountCookieProfile: Profile = variant(
  githubProfile,
  "linked_accounts_account_cookie",
  {
    options: {
      account: {
        storeAccountCookie: true,
      },
    },
  },
);

export const linkedAccountsEncryptedTokensProfile: Profile = variant(
  githubProfile,
  "linked_accounts_encrypted_tokens",
  {
    options: {
      account: {
        storeAccountCookie: true,
        encryptOAuthTokens: true,
      },
    },
  },
);

export const linkedAccountsUpdateFalseProfile: Profile = variant(
  githubProfile,
  "linked_accounts_update_false",
  {
    options: {
      account: {
        storeAccountCookie: true,
        updateAccountOnSignIn: false,
      },
    },
  },
);

export const linkedAccountsSessionRefreshProfile: Profile = variant(
  githubProfile,
  "linked_accounts_session_refresh",
  {
    options: {
      account: {
        storeAccountCookie: true,
      },
      session: {
        expiresIn: 60 * 60 * 24 * 7,
        updateAge: 10,
        freshAge: 60,
        cookieCache: {
          enabled: true,
          strategy: "jwe",
          maxAge: 300,
          version: "1",
          refreshCache: false,
        },
      },
    },
  },
);

export const linkedAccountsFieldsProfile: Profile = variant(
  githubProfile,
  "linked_accounts_fields",
  {
    options: {
      account: {
        additionalFields: FIELDS_ADDITIONAL,
      },
    },
    oauth: {
      github: {
        accountFieldMappings: FIELDS_MAPPINGS,
      },
    },
  },
);

export const linkedAccountsFixtureProfile: Profile = variant(
  githubProfile,
  "linked_accounts_fixture",
  {
    options: {
      account: {
        additionalFields: FIELDS_ADDITIONAL,
        accountLinking: {
          requireLocalEmailVerified: false,
          trustedProviders: [],
          allowDifferentEmails: true,
          updateUserInfoOnLink: true,
        },
      },
    },
  },
);

export const linkedAccountsValidateUserInfoProfile: Profile = variant(
  githubProfile,
  "linked_accounts_validate_user_info",
  {
    options: {
      account: {
        accountLinking: {
          requireLocalEmailVerified: false,
          trustedProviders: ["github"],
          allowDifferentEmails: true,
        },
      },
      user: {
        validateUserInfo: {
          action: "link-account",
          providerId: "github",
          errorCode: "domain_blocked",
          errorDescription: "This email domain is not allowed",
        },
      },
    },
  },
);

export const linkedAccountsValidateThrowProfile: Profile = variant(
  githubProfile,
  "linked_accounts_validate_throw",
  {
    options: {
      account: {
        accountLinking: {
          requireLocalEmailVerified: false,
          trustedProviders: ["github"],
          allowDifferentEmails: true,
        },
      },
      user: {
        validateUserInfo: {
          action: "link-account",
          providerId: "github",
          throwMessage: "validator crashed",
        },
      },
    },
  },
);

export const linkedAccountsValidateCreateUserOAuthProfile: Profile = variant(
  githubProfile,
  "linked_accounts_validate_create_user_oauth",
  {
    options: {
      user: {
        validateUserInfo: {
          action: "create-user",
          providerId: "github",
          errorCode: "registration_blocked",
          errorDescription: "Registration is blocked",
        },
      },
    },
  },
);

export const linkedAccountsValidateCreateUserEmailProfile: Profile = variant(
  githubProfile,
  "linked_accounts_validate_create_user_email",
  {
    options: {
      user: {
        validateUserInfo: {
          action: "create-user",
          providerId: "",
          errorCode: "email_registration_blocked",
          errorDescription: "Email registration is blocked",
        },
      },
    },
  },
);

export const linkedAccountsValidateCreateUserEmailStrictProfile: Profile = variant(
  githubProfile,
  "linked_accounts_validate_create_user_email_strict",
  {
    options: {
      emailAndPassword: {
        autoSignIn: true,
      },
      user: {
        validateUserInfo: {
          action: "create-user",
          providerId: "",
          errorCode: "email_registration_blocked",
          errorDescription: "Email registration is blocked",
        },
      },
    },
  },
);

export const linkedAccountsValidateWildcardProfile: Profile = variant(
  githubProfile,
  "linked_accounts_validate_wildcard",
  {
    options: {
      user: {
        validateUserInfo: {
          action: "",
          providerId: "",
          errorCode: "blocked_all",
          errorDescription: "All provisioning is blocked",
        },
      },
    },
  },
);

export const linkedAccountsValidateSignInProfile: Profile = variant(
  githubProfile,
  "linked_accounts_validate_sign_in",
  {
    options: {
      user: {
        validateUserInfo: {
          action: "sign-in",
          providerId: "github",
          errorCode: "signin_blocked",
          errorDescription: "Sign-in is blocked",
        },
      },
    },
  },
);

export const linkedAccountsUniqueFieldProfile: Profile = variant(
  githubProfile,
  "linked_accounts_unique_field",
  {
    options: {
      account: {
        accountLinking: {
          requireLocalEmailVerified: false,
          trustedProviders: [],
          allowDifferentEmails: true,
        },
        additionalFields: {
          uniqueField: {
            type: "string",
            required: false,
            input: true,
            returned: true,
            unique: true,
          },
        },
      },
    },
  },
);

export const linkedAccountsChunkedCookieProfile: Profile = variant(
  githubProfile,
  "linked_accounts_chunked_cookie",
  {
    options: {
      account: {
        storeAccountCookie: true,
        additionalFields: {
          largeField: {
            type: "string",
            required: false,
            input: true,
            returned: true,
            defaultValue: "x".repeat(5000),
          },
        },
      },
    },
  },
);

export const linkedAccountsScopeProfile: Profile = variant(
  githubProfile,
  "linked_accounts_scope",
  {
    oauth: {
      github: {
        disableDefaultScope: true,
        scope: ["gist"],
        prompt: "consent",
        requiresIdTokenNonce: true,
      },
    },
  },
);

export const linkedAccountsMappedProfile: Profile = variant(
  githubMappedProfile,
  "linked_accounts_mapped",
  {
    options: {
      account: {
        storeAccountCookie: true,
      },
    },
  },
);

export const linkedAccountsUuidProfile: Profile = variant(
  githubUuidProfile,
  "linked_accounts_uuid",
  {
    options: {
      account: {
        storeAccountCookie: true,
      },
    },
  },
);

export default linkedAccountsProfile;
