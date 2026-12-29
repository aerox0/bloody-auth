import { randomBytes } from "node:crypto";
import type {
  Profile,
  ProfileCimdConfig,
  ProfileJwtConfig,
  ProfileMcpConfig,
  ProfileOAuthConfig,
  ProfileOAuthProviderConfig,
  ProfileOAuthProviderSchemaConfig,
  ProfileOptions,
} from "../harness/profile.js";
import { defaultProfile } from "./default.js";
import { mappingProfile } from "./mappings.js";

export const MCP_TRUST_ROOTS_ENV = "BLOOD_TEST_MCP_CA_FILE";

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

function mcpProfileFor(input: {
  id: string;
  oauthProvider?: ProfileOAuthProviderConfig;
  jwt?: ProfileJwtConfig;
  oauth?: ProfileOAuthConfig;
  mcp?: ProfileMcpConfig;
  cimd?: ProfileCimdConfig;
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
    ...(input.oauth !== undefined ? { oauth: input.oauth } : {}),
    ...(input.mcp !== undefined ? { mcp: input.mcp } : {}),
    ...(input.cimd !== undefined ? { cimd: input.cimd } : {}),
    fixture: () => {
      const suffix = randomBytes(8).toString("hex");
      return {
        user: {
          name: `MCP User ${suffix}`,
          email: `mcp-${suffix}@example.test`,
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
    scopes: [
      "openid",
      "profile",
      "email",
      "offline_access",
      "mcp:read",
      "mcp:write",
      "greeting",
    ],
    allowDynamicClientRegistration: false,
    allowUnauthenticatedClientRegistration: false,
    allowPublicClientPrelogin: false,
    ...overrides,
  };
}

const defaultJwt: ProfileJwtConfig = { jwks: {}, jwt: {} };

const defaultOAuth: ProfileOAuthConfig = {
  allowPrivateIps: true,
  trustRootsEnv: MCP_TRUST_ROOTS_ENV,
};

const defaultMcp: ProfileMcpConfig = {
  resource: "{origin}/mcp",
  path: "/mcp",
  name: "bloody-auth-mcp",
  version: "1.0.0",
  requiredScopes: ["mcp:read"],
  challengeScopes: ["mcp:read"],
};

const defaultCimd: ProfileCimdConfig = {
  metadataProfile: "mcp-2026-07-28",
  metadataRevalidationInterval: 0,
  metadataStaleIfError: 3600,
  metadataFetchPolicy: { minimumFetchInterval: 0 },
  originBoundFields: ["post_logout_redirect_uris"],
};

export const mcpProfile: Profile = mcpProfileFor({
  id: "mcp",
  oauthProvider: defaultOAuthProvider(),
  jwt: defaultJwt,
  oauth: defaultOAuth,
  mcp: defaultMcp,
  cimd: defaultCimd,
});

export const mcpDisabledProfile: Profile = mcpProfileFor({
  id: "mcp-disabled",
  oauthProvider: defaultOAuthProvider(),
  jwt: defaultJwt,
});

const mappedOAuthClientSchema: ProfileOAuthProviderSchemaConfig = {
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
};

export const mcpMappedProfile: Profile = mcpProfileFor({
  id: "mcp-mapped",
  base: mappingProfile("uuid", "renamed"),
  oauthProvider: defaultOAuthProvider({ schema: mappedOAuthClientSchema }),
  jwt: defaultJwt,
  oauth: defaultOAuth,
  mcp: defaultMcp,
  cimd: defaultCimd,
});

export const mcpSerialProfile: Profile = mcpProfileFor({
  id: "mcp-serial",
  base: mappingProfile("serial", "default"),
  oauthProvider: defaultOAuthProvider(),
  jwt: defaultJwt,
  oauth: defaultOAuth,
  mcp: defaultMcp,
  cimd: defaultCimd,
});

export const mcpConfiguredProfile: Profile = mcpProfileFor({
  id: "mcp-configured",
  base: mappingProfile("configured", "default"),
  oauthProvider: defaultOAuthProvider(),
  jwt: defaultJwt,
  oauth: defaultOAuth,
  mcp: defaultMcp,
  cimd: defaultCimd,
});

export const mcpCacheProfile: Profile = mcpProfileFor({
  id: "mcp-cache",
  oauthProvider: defaultOAuthProvider(),
  jwt: defaultJwt,
  oauth: defaultOAuth,
  mcp: defaultMcp,
  cimd: {
    ...defaultCimd,
    metadataRevalidationInterval: 3600,
  },
});

export const mcpAllowedOriginsProfile: Profile = mcpProfileFor({
  id: "mcp-allowed-origins",
  oauthProvider: defaultOAuthProvider(),
  jwt: defaultJwt,
  oauth: defaultOAuth,
  mcp: defaultMcp,
  cimd: {
    ...defaultCimd,
    allowedOrigins: ["https://allowed-client.example.test"],
  },
});

export const mcpCrossOriginProfile: Profile = mcpProfileFor({
  id: "mcp-cross-origin",
  oauthProvider: defaultOAuthProvider(),
  jwt: defaultJwt,
  oauth: defaultOAuth,
  mcp: defaultMcp,
  cimd: {
    ...defaultCimd,
    allowCrossOriginJwks: true,
    crossOriginJwksOrigins: ["https://jwks.example.test"],
  },
});

export const mcpStaleShortProfile: Profile = mcpProfileFor({
  id: "mcp-stale-short",
  oauthProvider: defaultOAuthProvider(),
  jwt: defaultJwt,
  oauth: defaultOAuth,
  mcp: defaultMcp,
  cimd: {
    ...defaultCimd,
    metadataStaleIfError: 1,
  },
});

export const mcpMinIntervalProfile: Profile = mcpProfileFor({
  id: "mcp-min-interval",
  oauthProvider: defaultOAuthProvider(),
  jwt: defaultJwt,
  oauth: defaultOAuth,
  mcp: defaultMcp,
  cimd: {
    ...defaultCimd,
    metadataFetchPolicy: { minimumFetchInterval: 60 },
  },
});

export const mcpReuseProfile: Profile = mcpProfileFor({
  id: "mcp-reuse",
  oauthProvider: defaultOAuthProvider(),
  jwt: defaultJwt,
  oauth: defaultOAuth,
  mcp: { ...defaultMcp, refreshTokenReuseInterval: 5 },
  cimd: defaultCimd,
});

export const mcpCacheSmallProfile: Profile = mcpProfileFor({
  id: "mcp-cache-small",
  oauthProvider: defaultOAuthProvider(),
  jwt: defaultJwt,
  oauth: defaultOAuth,
  mcp: defaultMcp,
  cimd: {
    ...defaultCimd,
    metadataRevalidationInterval: 3600,
    maxCacheEntries: 2,
    metadataFetchPolicy: { minimumFetchInterval: 0 },
  },
});

export const mcpRateOriginProfile: Profile = mcpProfileFor({
  id: "mcp-rate-origin",
  oauthProvider: defaultOAuthProvider(),
  jwt: defaultJwt,
  oauth: defaultOAuth,
  mcp: defaultMcp,
  cimd: {
    ...defaultCimd,
    metadataFetchPolicy: {
      minimumFetchInterval: 0,
      maximumFetchesPerMinute: 10,
      maximumFetchesPerOriginPerMinute: 1,
    },
  },
});

export const mcpRateGlobalProfile: Profile = mcpProfileFor({
  id: "mcp-rate-global",
  oauthProvider: defaultOAuthProvider(),
  jwt: defaultJwt,
  oauth: defaultOAuth,
  mcp: defaultMcp,
  cimd: {
    ...defaultCimd,
    metadataFetchPolicy: {
      minimumFetchInterval: 0,
      maximumFetchesPerMinute: 1,
      maximumFetchesPerOriginPerMinute: 10,
    },
  },
});

export const mcpConcurrencyProfile: Profile = mcpProfileFor({
  id: "mcp-concurrency",
  oauthProvider: defaultOAuthProvider(),
  jwt: defaultJwt,
  oauth: defaultOAuth,
  mcp: defaultMcp,
  cimd: {
    ...defaultCimd,
    metadataFetchPolicy: {
      minimumFetchInterval: 0,
      maximumConcurrentFetches: 1,
      maximumConcurrentFetchesPerOrigin: 1,
    },
  },
});

export const mcpPairwiseProfile: Profile = mcpProfileFor({
  id: "mcp-pairwise",
  oauthProvider: defaultOAuthProvider({
    pairwiseSecret: "synthetic-mcp-pairwise-secret-0123456789",
  }),
  jwt: defaultJwt,
  oauth: defaultOAuth,
  mcp: defaultMcp,
  cimd: defaultCimd,
});

export const mcpMinIntervalShortProfile: Profile = mcpProfileFor({
  id: "mcp-min-interval-short",
  oauthProvider: defaultOAuthProvider(),
  jwt: defaultJwt,
  oauth: defaultOAuth,
  mcp: defaultMcp,
  cimd: {
    metadataProfile: "mcp-2026-07-28",
    metadataRevalidationInterval: 0,
    metadataFetchPolicy: { minimumFetchInterval: 1 },
    originBoundFields: ["post_logout_redirect_uris"],
  },
});

export default mcpProfile;
