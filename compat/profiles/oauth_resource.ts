import { randomBytes } from "node:crypto";
import type {
  Profile,
  ProfileAdminConfig,
  ProfileDeviceAuthorizationConfig,
  ProfileJwtConfig,
  ProfileOAuthProviderConfig,
  ProfileOAuthProviderSchemaConfig,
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

function oauthResourceProfileFor(input: {
  id: string;
  oauthProvider?: ProfileOAuthProviderConfig;
  jwt?: ProfileJwtConfig;
  deviceAuthorization?: ProfileDeviceAuthorizationConfig;
  admin?: ProfileAdminConfig;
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
    ...(input.admin !== undefined ? { admin: input.admin } : {}),
    fixture: () => {
      const suffix = randomBytes(8).toString("hex");
      return {
        user: {
          name: `OAuth Resource User ${suffix}`,
          email: `oauth-resource-${suffix}@example.test`,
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
      "read:data",
      "write:data",
      "read:posts",
      "write:posts",
      "m2m:read",
      "m2m:write",
    ],
    allowDynamicClientRegistration: true,
    allowUnauthenticatedClientRegistration: true,
    allowPublicClientPrelogin: true,
    clientPrivileges: { enabled: true },
    ...overrides,
  };
}

const defaultJwt: ProfileJwtConfig = { jwks: {}, jwt: {} };

export const oauthResourceProfile: Profile = oauthResourceProfileFor({
  id: "oauth_resource",
  oauthProvider: defaultOAuthProvider(),
  jwt: defaultJwt,
});

export const oauthResourceDisabledProfile: Profile = oauthResourceProfileFor({
  id: "oauth_resource-disabled",
});

const mappedOAuthResourceSchema: ProfileOAuthProviderSchemaConfig = {
  oauthResource: {
    modelName: "app_oauth_resource",
    fields: {
      identifier: "identifier",
      name: "name",
      accessTokenTtl: "access_token_ttl",
      refreshTokenTtl: "refresh_token_ttl",
      signingAlgorithm: "signing_algorithm",
      signingKeyId: "signing_key_id",
      allowedScopes: "allowed_scopes",
      customClaims: "custom_claims",
      dpopBoundAccessTokensRequired: "dpop_bound_access_tokens_required",
      disabled: "disabled",
      createdAt: "created_at",
      updatedAt: "updated_at",
      policyVersion: "policy_version",
      metadata: "metadata",
    },
  },
  oauthClientResource: {
    modelName: "app_oauth_client_resource",
    fields: {
      clientId: "client_id",
      resourceId: "resource_id",
      metadata: "metadata",
      createdAt: "created_at",
    },
  },
};

export const oauthResourceMappedProfile: Profile = oauthResourceProfileFor({
  id: "oauth_resource-mapped",
  base: mappingProfile("uuid", "renamed"),
  oauthProvider: defaultOAuthProvider({ schema: mappedOAuthResourceSchema }),
  jwt: defaultJwt,
});

export const oauthResourceSerialProfile: Profile = oauthResourceProfileFor({
  id: "oauth_resource-serial",
  base: mappingProfile("serial", "default"),
  oauthProvider: defaultOAuthProvider(),
  jwt: defaultJwt,
});

export const oauthResourceConfiguredProfile: Profile = oauthResourceProfileFor({
  id: "oauth_resource-configured",
  base: mappingProfile("configured", "default"),
  oauthProvider: defaultOAuthProvider(),
  jwt: defaultJwt,
});

export const oauthResourceSeededProfile: Profile = oauthResourceProfileFor({
  id: "oauth_resource-seeded",
  oauthProvider: defaultOAuthProvider({
    resources: [
      "https://api-seeded.example.test",
      "https://api-seeded.example.test/other",
      {
        identifier: "https://api-seeded.example.test/admin",
        name: "Seeded Admin API",
        accessTokenTtl: 300,
        refreshTokenTtl: 600,
        signingAlgorithm: "EdDSA",
        allowedScopes: ["read:data", "write:data"],
        customClaims: { department: "engineering", client_id: "override" },
        dpopBoundAccessTokensRequired: false,
        metadata: { resource_name: "Seeded Admin API", custom_extension: "kept" },
      },
    ],
    enforcePerClientResources: false,
    resourceSeedMode: "insertOnly",
    resourceSeedScope: "adapter",
    resourcePrivileges: { enabled: false },
    clientRegistrationDefaultResources: ["https://api-seeded.example.test"],
    clientRegistrationAllowedResources: [
      "https://api-seeded.example.test/admin",
    ],
    identifierValidatorDeniedPrefixes: ["https://blocked.example.test"],
  }),
  jwt: defaultJwt,
});

export const oauthResourceSeedMergeProfile: Profile = oauthResourceProfileFor({
  id: "oauth_resource-seed-merge",
  oauthProvider: defaultOAuthProvider({
    resources: [
      {
        identifier: "https://api-merge.example.test",
        name: "Config Merge Name",
        accessTokenTtl: 600,
        allowedScopes: ["read:data", "write:data"],
      },
    ],
    resourceSeedMode: "merge",
  }),
  jwt: defaultJwt,
});

export const oauthResourceSeedOverwriteProfile: Profile = oauthResourceProfileFor({
  id: "oauth_resource-seed-overwrite",
  oauthProvider: defaultOAuthProvider({
    resources: [
      {
        identifier: "https://api-overwrite.example.test",
        name: "Config Overwrite Name",
        accessTokenTtl: 240,
      },
    ],
    resourceSeedMode: "overwrite",
  }),
  jwt: defaultJwt,
});

export const oauthResourcePrivilegesProfile: Profile = oauthResourceProfileFor({
  id: "oauth_resource-privileges",
  oauthProvider: defaultOAuthProvider({
    resourcePrivileges: {
      enabled: true,
      allowedEmails: ["allowed@example.test"],
      actions: ["create", "read", "list"],
    },
  }),
  jwt: defaultJwt,
});

export const oauthResourceDisableJwtProfile: Profile = oauthResourceProfileFor({
  id: "oauth_resource-disable-jwt",
  oauthProvider: defaultOAuthProvider({
    disableJwtPlugin: true,
  }),
});

export const oauthResourceDeviceProfile: Profile = oauthResourceProfileFor({
  id: "oauth_resource-device",
  oauthProvider: defaultOAuthProvider(),
  deviceAuthorization: {
    expiresIn: "5min",
    interval: "1s",
    oauthProviderDeviceGrant: true,
  },
  jwt: defaultJwt,
});

export const oauthResourcePinsProfile: Profile = oauthResourceProfileFor({
  id: "oauth_resource-pins",
  oauthProvider: defaultOAuthProvider({
    resourcePrivileges: {
      enabled: true,
      allowedRoles: ["resource-admin"],
      actions: ["create", "read", "list", "link"],
    },
  }),
  jwt: {
    jwks: {
      keyPairConfig: { alg: "EdDSA", crv: "Ed25519" },
      keyPairConfigs: [{ alg: "ES256" }, { alg: "RS256", modulusLength: 2048 }],
    },
    jwt: {},
  },
  admin: {
    defaultRole: "resource-admin",
  },
});

export const oauthResourceRootSlashProfile: Profile = oauthResourceProfileFor({
  id: "oauth_resource-root-slash",
  oauthProvider: defaultOAuthProvider({
    resources: ["{origin}/"],
  }),
  jwt: defaultJwt,
});

export const oauthResourceRefreshReuseProfile: Profile = oauthResourceProfileFor({
  id: "oauth_resource-refresh-reuse",
  oauthProvider: defaultOAuthProvider({
    refreshTokenReuseInterval: 1,
  }),
  jwt: defaultJwt,
});

export default oauthResourceProfile;
