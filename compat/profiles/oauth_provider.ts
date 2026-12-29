import { randomBytes } from "node:crypto";
import type {
  Profile,
  ProfileJwtConfig,
  ProfileOAuthProviderConfig,
  ProfileOptions,
} from "../harness/profile.js";
import { defaultProfile } from "./default.js";
import { mappingProfile } from "./mappings.js";

const PAIRWISE_SECRET = "synthetic-pairwise-secret-0123456789abcdef";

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
    logger: { disabled: true },
    telemetry: { enabled: false },
  };
}

function oauthProviderProfileFor(input: {
  id: string;
  oauthProvider?: ProfileOAuthProviderConfig;
  jwt?: ProfileJwtConfig;
  base?: Profile;
  options?: Record<string, unknown>;
}): Profile {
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
  const inputSession =
    typeof inputOptions.session === "object" && inputOptions.session !== null
      ? (inputOptions.session as Record<string, unknown>)
      : {};
  const options = {
    ...defaults,
    ...baseRecord,
    ...inputOptions,
    emailAndPassword: {
      ...baseEmail,
      ...(defaults.emailAndPassword as Record<string, unknown>),
      ...((inputOptions.emailAndPassword as Record<string, unknown>) ?? {}),
    },
    session: {
      ...baseSession,
      ...(defaults.session as Record<string, unknown>),
      ...inputSession,
    },
    rateLimit:
      inputOptions.rateLimit ?? baseRecord.rateLimit ?? defaults.rateLimit,
    trustedOrigins:
      inputOptions.trustedOrigins ??
      baseRecord.trustedOrigins ??
      defaults.trustedOrigins,
    logger: baseRecord.logger ?? defaults.logger,
    telemetry: baseRecord.telemetry ?? defaults.telemetry,
    advanced: {
      ...baseAdvanced,
      ...(defaults.advanced as Record<string, unknown>),
      ...inputAdvanced,
    },
  };
  return {
    ...base,
    id: input.id,
    keys: { secret: randomBytes(32).toString("base64url") },
    options: options as ProfileOptions,
    ...(input.oauthProvider !== undefined
      ? { oauthProvider: input.oauthProvider }
      : {}),
    ...(input.jwt !== undefined ? { jwt: input.jwt } : {}),
    fixture: () => {
      const suffix = randomBytes(8).toString("hex");
      return {
        user: {
          name: `OAuth User ${suffix}`,
          email: `oauth-${suffix}@example.test`,
          password: `synthetic-pass-${randomBytes(16).toString("hex")}`,
        },
      };
    },
  };
}

function defaultOAuthProvider(
  overrides: Partial<ProfileOAuthProviderConfig> = {},
): ProfileOAuthProviderConfig {
  return {
    loginPage: "/login",
    consentPage: "/consent",
    allowDynamicClientRegistration: true,
    allowUnauthenticatedClientRegistration: true,
    allowPublicClientPrelogin: true,
    ...overrides,
  };
}

const defaultJwt: ProfileJwtConfig = { jwks: {}, jwt: {} };

export const oauthProviderProfile: Profile = oauthProviderProfileFor({
  id: "oauth_provider",
  oauthProvider: defaultOAuthProvider(),
  jwt: defaultJwt,
});

export const oauthProviderDisabledProfile: Profile = oauthProviderProfileFor({
  id: "oauth_provider-disabled",
});

export const oauthProviderDynamicDisabledProfile: Profile =
  oauthProviderProfileFor({
    id: "oauth_provider-dynamic-disabled",
    oauthProvider: defaultOAuthProvider({
      allowDynamicClientRegistration: false,
      allowUnauthenticatedClientRegistration: false,
    }),
    jwt: defaultJwt,
  });

export const oauthProviderNoOpenIdProfile: Profile = oauthProviderProfileFor({
  id: "oauth_provider-no-openid",
  oauthProvider: defaultOAuthProvider({
    scopes: ["profile", "email"],
  }),
  jwt: defaultJwt,
});

export const oauthProviderDisableJwtProfile: Profile = oauthProviderProfileFor({
  id: "oauth_provider-disable-jwt",
  oauthProvider: defaultOAuthProvider({
    disableJwtPlugin: true,
  }),
});

export const oauthProviderInsecureProfile: Profile = oauthProviderProfileFor({
  id: "oauth_provider-insecure",
  oauthProvider: defaultOAuthProvider({
    allowInsecureRedirectOrigins: ["http://192.168.1.50:8000"],
  }),
  jwt: defaultJwt,
});

export const oauthProviderValidateRedirectProfile: Profile =
  oauthProviderProfileFor({
    id: "oauth_provider-validate-redirect",
    oauthProvider: defaultOAuthProvider({
      validateRedirectOrigins: ["https://pr-123.preview.example.com"],
    }),
    jwt: defaultJwt,
  });

export const oauthProviderPairwiseProfile: Profile = oauthProviderProfileFor({
  id: "oauth_provider-pairwise",
  oauthProvider: defaultOAuthProvider({
    pairwiseSecret: PAIRWISE_SECRET,
  }),
  jwt: defaultJwt,
});

export const oauthProviderPrivilegesProfile: Profile = oauthProviderProfileFor({
  id: "oauth_provider-privileges",
  oauthProvider: defaultOAuthProvider({
    scopes: ["openid", "profile", "email", "offline_access", "m2m:read"],
    clientReferenceMode: "static",
    clientReferenceValue: "oauth-client-test",
    clientPrivileges: {
      enabled: true,
      allowedEmails: ["allowed@example.test"],
      configureClientCredentialsScopes: true,
    },
    allowClientKeyRotation: true,
  }),
  jwt: defaultJwt,
});

export const oauthProviderKeyRotationProfile: Profile = oauthProviderProfileFor({
  id: "oauth_provider-key-rotation",
  oauthProvider: defaultOAuthProvider({
    allowClientKeyRotation: true,
  }),
  jwt: defaultJwt,
});

export const oauthProviderEncryptedSecretProfile: Profile =
  oauthProviderProfileFor({
    id: "oauth_provider-encrypted-secret",
    oauthProvider: defaultOAuthProvider({
      disableJwtPlugin: true,
      storeClientSecret: "encrypted",
      prefixClientSecret: "cs_",
    }),
  });

export const oauthProviderPrefixProfile: Profile = oauthProviderProfileFor({
  id: "oauth_provider-prefix",
  oauthProvider: defaultOAuthProvider({
    prefixClientSecret: "cs_",
  }),
  jwt: defaultJwt,
});

export const oauthProviderSelectAccountProfile: Profile =
  oauthProviderProfileFor({
    id: "oauth_provider-select-account",
    oauthProvider: defaultOAuthProvider({
      selectAccount: {
        page: "/select-account",
        shouldRedirect: true,
      },
    }),
    jwt: defaultJwt,
  });

export const oauthProviderSelectAccountFallbackProfile: Profile =
  oauthProviderProfileFor({
    id: "oauth_provider-select-account-fallback",
    oauthProvider: defaultOAuthProvider({
      selectAccount: {
        shouldRedirect: true,
      },
    }),
    jwt: defaultJwt,
  });

export const oauthProviderClockToleranceProfile: Profile =
  oauthProviderProfileFor({
    id: "oauth_provider-clock-tolerance",
    oauthProvider: defaultOAuthProvider({
      allowClientKeyRotation: true,
      assertionClockTolerance: 120,
    }),
    jwt: defaultJwt,
  });

export const oauthProviderPostLoginGateProfile: Profile =
  oauthProviderProfileFor({
    id: "oauth_provider-post-login-gate",
    oauthProvider: defaultOAuthProvider({
      postLogin: {
        page: "/select-organization",
        shouldRedirect: "when_no_active_organization",
        consentReferenceId: "none",
      },
    }),
    jwt: defaultJwt,
  });

export const oauthProviderPostLoginProfile: Profile = oauthProviderProfileFor({
  id: "oauth_provider-post-login",
  oauthProvider: defaultOAuthProvider({
    signup: {
      page: "/signup",
      shouldRedirect: true,
      redirectPage: "/setup",
    },
    selectAccount: {
      page: "/select-account",
      shouldRedirect: true,
    },
    postLogin: {
      page: "/select-organization",
      shouldRedirect: "when_no_active_organization",
      consentReferenceId: "active_organization",
    },
  }),
  jwt: defaultJwt,
});

export const oauthProviderMappedProfile: Profile = oauthProviderProfileFor({
  id: "oauth_provider-mapped",
  base: mappingProfile("uuid", "renamed"),
  oauthProvider: defaultOAuthProvider({
    schema: {
      oauthClient: {
        modelName: "app_oauth_client",
        fields: {
          clientId: "client_id",
          clientSecret: "client_secret",
          clientDiscoveryId: "client_discovery_id",
          disabled: "disabled",
          skipConsent: "skip_consent",
          enableEndSession: "enable_end_session",
          subjectType: "subject_type",
          scopes: "scopes",
          clientCredentialsScopes: "client_credentials_scopes",
          userId: "user_id",
          createdAt: "created_at",
          updatedAt: "updated_at",
          name: "name",
          uri: "uri",
          icon: "icon",
          contacts: "contacts",
          tos: "tos",
          policy: "policy",
          softwareId: "software_id",
          softwareVersion: "software_version",
          softwareStatement: "software_statement",
          redirectUris: "redirect_uris",
          postLogoutRedirectUris: "post_logout_redirect_uris",
          backchannelLogoutUri: "backchannel_logout_uri",
          backchannelLogoutSessionRequired:
            "backchannel_logout_session_required",
          tokenEndpointAuthMethod: "token_endpoint_auth_method",
          applicationType: "application_type",
          jwks: "jwks",
          jwksUri: "jwks_uri",
          grantTypes: "grant_types",
          responseTypes: "response_types",
          requirePKCE: "require_pkce",
          dpopBoundAccessTokens: "dpop_bound_access_tokens",
          referenceId: "reference_id",
          metadata: "metadata",
        },
      },
      oauthConsent: {
        modelName: "app_oauth_consent",
        fields: {
          clientId: "client_id",
          userId: "user_id",
          referenceId: "reference_id",
          resources: "resources",
          requestedUserInfoClaims: "requested_user_info_claims",
          scopes: "scopes",
          createdAt: "created_at",
          updatedAt: "updated_at",
        },
      },
      oauthClientAssertion: {
        modelName: "app_oauth_client_assertion",
        fields: {
          expiresAt: "expires_at",
        },
      },
    },
  }),
  jwt: defaultJwt,
});

export const oauthProviderSerialProfile: Profile = oauthProviderProfileFor({
  id: "oauth_provider-serial",
  base: mappingProfile("serial", "default"),
  oauthProvider: defaultOAuthProvider(),
  jwt: defaultJwt,
});

export const oauthProviderConfiguredProfile: Profile = oauthProviderProfileFor({
  id: "oauth_provider-configured",
  base: mappingProfile("configured", "default"),
  oauthProvider: defaultOAuthProvider(),
  jwt: defaultJwt,
});


export const oauthProviderInitialTokenProfile: Profile = oauthProviderProfileFor({
  id: "oauth_provider-initial-token",
  oauthProvider: defaultOAuthProvider({
    allowUnauthenticatedClientRegistration: false,
    clientReferenceMode: "static",
    clientReferenceValue: "org-initial",
    initialAccessTokens: [
      { token: "initial-access-token-secret", referenceId: "org-initial" },
    ],
  }),
  jwt: defaultJwt,
});

export default oauthProviderProfile;
