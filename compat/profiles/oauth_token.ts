import { randomBytes } from "node:crypto";
import type {
  Profile,
  ProfileAdminConfig,
  ProfileAnonymousConfig,
  ProfileDeviceAuthorizationConfig,
  ProfileJwtConfig,
  ProfileOAuthConfig,
  ProfileOAuthProviderConfig,
  ProfileOptions,
} from "../harness/profile.js";
import { defaultProfile } from "./default.js";
import { mappingProfile } from "./mappings.js";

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

function oauthTokenProfileFor(input: {
  id: string;
  oauthProvider?: ProfileOAuthProviderConfig;
  jwt?: ProfileJwtConfig;
  deviceAuthorization?: ProfileDeviceAuthorizationConfig;
  oauth?: ProfileOAuthConfig;
  admin?: ProfileAdminConfig;
  anonymous?: ProfileAnonymousConfig;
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
    ...(input.deviceAuthorization !== undefined
      ? { deviceAuthorization: input.deviceAuthorization }
      : {}),
    ...(input.oauth !== undefined ? { oauth: input.oauth } : {}),
    ...(input.admin !== undefined ? { admin: input.admin } : {}),
    ...(input.anonymous !== undefined ? { anonymous: input.anonymous } : {}),
    fixture: () => {
      const suffix = randomBytes(8).toString("hex");
      return {
        user: {
          name: `OAuth Token User ${suffix}`,
          email: `oauth-token-${suffix}@example.test`,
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
    scopes: ["openid", "profile", "email", "offline_access", "m2m:read", "m2m:write"],
    allowDynamicClientRegistration: true,
    allowUnauthenticatedClientRegistration: true,
    allowPublicClientPrelogin: true,
    clientPrivileges: { enabled: true },
    ...overrides,
  };
}

const defaultJwt: ProfileJwtConfig = { jwks: {}, jwt: {} };

export const OAUTH_TOKEN_TRUST_ROOTS_ENV = "BLOOD_TEST_OAUTH_TOKEN_CA_FILE";

export const oauthTokenProfile: Profile = oauthTokenProfileFor({
  id: "oauth_token",
  oauthProvider: defaultOAuthProvider(),
  jwt: defaultJwt,
});

export const oauthTokenReuseProfile: Profile = oauthTokenProfileFor({
  id: "oauth_token-reuse",
  oauthProvider: defaultOAuthProvider({
    refreshTokenReuseInterval: 60,
    refreshTokenExpiresIn: 3600,
    accessTokenExpiresIn: 300,
    m2mAccessTokenExpiresIn: 120,
    idTokenExpiresIn: 600,
  }),
  jwt: defaultJwt,
});

export const oauthTokenDpopProfile: Profile = oauthTokenProfileFor({
  id: "oauth_token-dpop",
  oauthProvider: defaultOAuthProvider({
    dpopProofMaxAgeSeconds: 60,
    dpopSigningAlgorithms: ["ES256", "EdDSA"],
  }),
  jwt: defaultJwt,
});

export const oauthTokenPrefixProfile: Profile = oauthTokenProfileFor({
  id: "oauth_token-prefix",
  oauthProvider: defaultOAuthProvider({
    prefixClientSecret: "cs_",
    prefixOpaqueAccessToken: "at_",
    prefixRefreshToken: "rt_",
  }),
  jwt: defaultJwt,
});

export const oauthTokenDisableJwtProfile: Profile = oauthTokenProfileFor({
  id: "oauth_token-disable-jwt",
  oauthProvider: defaultOAuthProvider({
    disableJwtPlugin: true,
  }),
});

export const oauthTokenRotationProfile: Profile = oauthTokenProfileFor({
  id: "oauth_token-rotation",
  oauthProvider: defaultOAuthProvider(),
  jwt: { jwks: { rotationInterval: 1, gracePeriod: 5 }, jwt: {} },
});

const mappedOAuthProviderSchema = {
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
      backchannelLogoutSessionRequired: "backchannel_logout_session_required",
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
    fields: { expiresAt: "expires_at" },
  },
  oauthRefreshToken: {
    modelName: "app_oauth_refresh_token",
    fields: {
      token: "token",
      clientId: "client_id",
      sessionId: "session_id",
      userId: "user_id",
      referenceId: "reference_id",
      authorizationCodeId: "authorization_code_id",
      resources: "resources",
      requestedUserInfoClaims: "requested_user_info_claims",
      expiresAt: "expires_at",
      createdAt: "created_at",
      revoked: "revoked",
      rotatedAt: "rotated_at",
      rotationReplayResponse: "rotation_replay_response",
      rotationReplayExpiresAt: "rotation_replay_expires_at",
      authTime: "auth_time",
      confirmation: "confirmation",
      scopes: "scopes",
    },
  },
  oauthAccessToken: {
    modelName: "app_oauth_access_token",
    fields: {
      token: "token",
      clientId: "client_id",
      sessionId: "session_id",
      userId: "user_id",
      referenceId: "reference_id",
      authorizationCodeId: "authorization_code_id",
      resources: "resources",
      requestedUserInfoClaims: "requested_user_info_claims",
      refreshId: "refresh_id",
      expiresAt: "expires_at",
      createdAt: "created_at",
      revoked: "revoked",
      confirmation: "confirmation",
      scopes: "scopes",
    },
  },
};

export const oauthTokenMappedProfile: Profile = oauthTokenProfileFor({
  id: "oauth_token-mapped",
  base: mappingProfile("uuid", "renamed"),
  oauthProvider: defaultOAuthProvider({ schema: mappedOAuthProviderSchema }),
  jwt: defaultJwt,
});

export const oauthTokenSerialProfile: Profile = oauthTokenProfileFor({
  id: "oauth_token-serial",
  base: mappingProfile("serial", "default"),
  oauthProvider: defaultOAuthProvider(),
  jwt: defaultJwt,
});

export const oauthTokenConfiguredProfile: Profile = oauthTokenProfileFor({
  id: "oauth_token-configured",
  base: mappingProfile("configured", "default"),
  oauthProvider: defaultOAuthProvider(),
  jwt: defaultJwt,
});

export const oauthTokenSerialDpopProfile: Profile = oauthTokenProfileFor({
  id: "oauth_token-serial-dpop",
  base: mappingProfile("serial", "default"),
  oauthProvider: defaultOAuthProvider({
    dpopProofMaxAgeSeconds: 60,
    dpopSigningAlgorithms: ["ES256", "EdDSA"],
  }),
  jwt: defaultJwt,
});

export const oauthDeviceOAuthProfile: Profile = oauthTokenProfileFor({
  id: "oauth_device_oauth",
  oauthProvider: defaultOAuthProvider(),
  deviceAuthorization: {
    expiresIn: "5min",
    interval: "1s",
    oauthProviderDeviceGrant: true,
  },
  jwt: defaultJwt,
});

export const oauthDeviceSerialProfile: Profile = oauthTokenProfileFor({
  id: "oauth_device_serial",
  base: mappingProfile("serial", "default"),
  oauthProvider: defaultOAuthProvider(),
  deviceAuthorization: {
    expiresIn: "5min",
    interval: "1s",
    oauthProviderDeviceGrant: true,
  },
  jwt: defaultJwt,
});

export const oauthTokenBackchannelProfile: Profile = oauthTokenProfileFor({
  id: "oauth_token-backchannel",
  oauthProvider: defaultOAuthProvider(),
  oauth: {
    allowPrivateIps: true,
    trustRootsEnv: OAUTH_TOKEN_TRUST_ROOTS_ENV,
  },
  options: {
    advanced: {
      disableOriginCheck: false,
      disableCSRFCheck: false,
    },
  },
  admin: { defaultRole: "user" },
  anonymous: {},
  jwt: defaultJwt,
});

export default oauthTokenProfile;
