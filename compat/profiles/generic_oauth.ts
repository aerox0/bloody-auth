import { randomBytes } from "node:crypto";
import type {
  Profile,
  ProfileGenericOAuthConfig,
  ProfileGenericOAuthProvider,
} from "../harness/profile.js";
import type {
  GenericOAuthPresetName,
  GenericOAuthProviderBehavior,
  GenericOAuthProviderConfig,
} from "../harness/generic-oauth-peer.js";

export const GENERIC_OAUTH_TRUST_ROOTS_ENV = "BLOOD_TEST_GENERIC_OAUTH_CA_FILE";
export const GENERIC_OAUTH_CLIENT_ASSERTION_JWK_ENV =
  "BLOOD_TEST_GENERIC_OAUTH_CLIENT_ASSERTION_JWK";
export const GENERIC_OAUTH_CLIENT_ID = "synthetic-generic-oauth-client-id";
export const GENERIC_OAUTH_CLIENT_SECRET =
  "synthetic-generic-oauth-client-secret";

function envKey(id: string): string {
  return id.replace(/[^A-Za-z0-9]+/g, "_").toUpperCase();
}

export type GenericOAuthEnvSet = {
  clientId: string;
  clientSecret: string;
  discoveryUrl: string;
  authorizeUrl: string;
  tokenUrl: string;
  userInfoUrl: string;
  endSessionUrl: string;
};

export function genericOAuthEnv(id: string): GenericOAuthEnvSet {
  const prefix = `BLOOD_TEST_GENERIC_OAUTH_${envKey(id)}_`;
  return {
    clientId: `${prefix}CLIENT_ID`,
    clientSecret: `${prefix}CLIENT_SECRET`,
    discoveryUrl: `${prefix}DISCOVERY_URL`,
    authorizeUrl: `${prefix}AUTHORIZE_URL`,
    tokenUrl: `${prefix}TOKEN_URL`,
    userInfoUrl: `${prefix}USER_INFO_URL`,
    endSessionUrl: `${prefix}END_SESSION_URL`,
  };
}

type ProviderSpec = {
  providerId: string;
  preset?: GenericOAuthPresetName;
  domain?: string;
  issuer?: string;
  tenantId?: string;
  discovery?: boolean;
  endpoints?: boolean;
  authorizationOnly?: boolean;
  noEndSession?: boolean;
  noClientSecret?: boolean;
  extra?: Partial<ProfileGenericOAuthProvider>;
};

function buildProvider(spec: ProviderSpec): ProfileGenericOAuthProvider {
  const env = genericOAuthEnv(spec.providerId);
  const provider: ProfileGenericOAuthProvider = {
    providerId: spec.providerId,
    clientIdEnv: env.clientId,
    ...(spec.noClientSecret ? {} : { clientSecretEnv: env.clientSecret }),
  };
  if (spec.preset !== undefined) provider.preset = spec.preset;
  if (spec.domain !== undefined) provider.domain = spec.domain;
  if (spec.issuer !== undefined) provider.issuer = spec.issuer;
  if (spec.tenantId !== undefined) provider.tenantId = spec.tenantId;
  if (spec.discovery) provider.discoveryUrlEnv = env.discoveryUrl;
  if (spec.endpoints !== false) {
    if (spec.authorizationOnly) {
      provider.authorizationUrlEnv = env.authorizeUrl;
    } else {
      provider.authorizationUrlEnv = env.authorizeUrl;
      provider.tokenUrlEnv = env.tokenUrl;
      provider.userInfoUrlEnv = env.userInfoUrl;
    }
    if (!spec.noEndSession) provider.endSessionEndpointEnv = env.endSessionUrl;
  }
  return { ...provider, ...(spec.extra ?? {}) };
}

const MICROSOFT_TENANT = "11111111-1111-1111-1111-111111111111";
const SHARED_LOGOUT_EMAIL = "shared-logout@example.test";

const DEFAULT_PROVIDER_SPECS: ProviderSpec[] = [
  {
    providerId: "auth0",
    preset: "auth0",
    domain: "dev-tenant.auth0.test",
    discovery: true,
    endpoints: true,
  },
  {
    providerId: "gumroad",
    preset: "gumroad",
    endpoints: true,
  },
  {
    providerId: "hubspot",
    preset: "hubspot",
    endpoints: true,
  },
  {
    providerId: "keycloak",
    preset: "keycloak",
    issuer: "https://keycloak.example.test/realms/Test/",
    discovery: true,
    endpoints: true,
  },
  {
    providerId: "line",
    preset: "line",
    endpoints: true,
  },
  {
    providerId: "line-jp",
    preset: "line",
    endpoints: true,
  },
  {
    providerId: "microsoft-entra-id",
    preset: "microsoftEntraId",
    tenantId: MICROSOFT_TENANT,
    discovery: true,
    endpoints: true,
  },
  {
    providerId: "okta",
    preset: "okta",
    issuer: "https://okta.example.test/oauth2/default/",
    discovery: true,
    endpoints: true,
  },
  {
    providerId: "patreon",
    preset: "patreon",
    endpoints: true,
  },
  {
    providerId: "slack",
    preset: "slack",
    endpoints: true,
  },
  {
    providerId: "yandex",
    preset: "yandex",
    endpoints: true,
  },
  {
    providerId: "custom-discovery",
    discovery: true,
    endpoints: false,
  },
  {
    providerId: "custom-static",
    endpoints: true,
  },
  {
    providerId: "custom-options",
    endpoints: true,
    extra: {
      pkce: false,
      prompt: "consent",
      responseMode: "form_post",
      accessType: "offline",
      responseType: "code",
      scopes: ["profile", "email"],
      redirectURI: "https://app.example.test/callback/custom-options",
      authorizationUrlParams: {
        audience: "https://api.example.test",
        state: "ignored-state",
        prompt: "login",
      },
      tokenUrlParams: {
        tenant: "acme",
        grant_type: "ignored-grant",
      },
    },
  },
  {
    providerId: "custom-no-auth-url",
    endpoints: false,
  },
  {
    providerId: "custom-no-token-url",
    authorizationOnly: true,
  },
  {
    providerId: "custom-idp-initiated",
    discovery: true,
    endpoints: false,
    extra: { allowIdpInitiated: true },
  },
  {
    providerId: "custom-nonce-off",
    discovery: true,
    endpoints: false,
    extra: {
      disableIdTokenNonceBinding: true,
      authorizationUrlParams: { nonce: "configured-nonce" },
    },
  },
  {
    providerId: "custom-issuer-override",
    discovery: true,
    endpoints: false,
    extra: { issuer: "https://configured-issuer.example.test" },
  },
  {
    providerId: "custom-gated",
    discovery: true,
    endpoints: false,
    extra: { discoveryHeaders: { "x-gate": "bypass-token" } },
  },
  {
    providerId: "custom-gated-alt-jwks",
    discovery: true,
    endpoints: false,
    extra: { discoveryHeaders: { "x-gate": "bypass-token" } },
  },
  {
    providerId: "custom-same-origin-redirect",
    discovery: true,
    endpoints: false,
    extra: { discoveryHeaders: { "x-gate": "bypass-token" } },
  },
  {
    providerId: "custom-cross-origin-redirect",
    discovery: true,
    endpoints: false,
    extra: { discoveryHeaders: { "x-gate": "bypass-token" } },
  },
  {
    providerId: "custom-outage",
    discovery: true,
    endpoints: false,
  },
  {
    providerId: "custom-require-verified",
    discovery: true,
    endpoints: false,
    extra: { requireIdTokenVerification: true },
  },
  {
    providerId: "custom-malformed-jwks",
    discovery: true,
    endpoints: false,
  },
  {
    providerId: "custom-incomplete",
    discovery: true,
    endpoints: false,
  },
  {
    providerId: "custom-subject-field",
    endpoints: true,
    extra: {
      accountSubject: {
        source: "field",
        field: "custom_id",
        effect: "genericOAuth.accountSubject",
      },
    },
  },
  {
    providerId: "custom-require-email",
    endpoints: true,
    extra: { requireEmailVerification: true },
  },
  {
    providerId: "custom-signup-disabled",
    endpoints: true,
    extra: { disableSignUp: true },
  },
  {
    providerId: "custom-implicit-disabled",
    endpoints: true,
    extra: { disableImplicitSignUp: true },
  },
  {
    providerId: "custom-override",
    endpoints: true,
    extra: { overrideUserInfo: true },
  },
  {
    providerId: "custom-headers",
    endpoints: true,
    extra: {
      authorizationHeaders: { "x-custom-header": "test-value" },
    },
  },
  {
    providerId: "custom-expires",
    endpoints: true,
    extra: { accessTokenExpiresIn: 3600 },
  },
  {
    providerId: "custom-no-expires",
    endpoints: true,
  },
  {
    providerId: "custom-refresh-static",
    endpoints: true,
    extra: {
      refreshTokenParams: {
        audience: "https://api.example.test",
        grant_type: "client_credentials",
        refresh_token: "should-not-replace",
        ["__proto__"]: "polluted",
        constructor: "polluted",
        prototype: "polluted",
      } as Record<string, string>,
    },
  },
  {
    providerId: "custom-refresh-dynamic",
    endpoints: true,
    extra: {
      refreshTokenParams: {
        kind: "header_scope",
        header: "x-active-org",
        prefix: "urn:zitadel:iam:org:id:",
        param: "scope",
        effect: "genericOAuth.refreshTokenParams",
      },
    },
  },
  {
    providerId: "custom-link-wrong-email",
    endpoints: true,
  },
  {
    providerId: "custom-link-unverified",
    endpoints: true,
  },
  {
    providerId: "logout-disabled",
    endpoints: true,
    extra: { disableProviderLogout: true },
  },
  {
    providerId: "no-logout",
    endpoints: true,
    noEndSession: true,
  },
  {
    providerId: "logout-first",
    endpoints: true,
  },
  {
    providerId: "logout-second",
    endpoints: true,
  },
  {
    providerId: "logout-configured-redirect",
    endpoints: true,
    extra: { postLogoutRedirectURI: "https://app.example.test/after-logout" },
  },
];

const CALLBACK_PROVIDER_SPECS: ProviderSpec[] = [
  {
    providerId: "custom-callbacks",
    endpoints: true,
    extra: {
      accountSubject: { source: "field", field: "custom_id" },
      getToken: {
        accessToken: "fixture-access-token",
        refreshToken: "fixture-refresh-token",
        tokenType: "Bearer",
        expiresIn: 3600,
        scopes: ["profile"],
        effect: "genericOAuth.getToken",
      },
      getUserInfo: {
        profile: {
          custom_id: "callback-subject",
          name: "Callback User",
          email: "callback@example.test",
          emailVerified: true,
          image: "https://avatars.example.test/callback",
        },
        effect: "genericOAuth.getUserInfo",
      },
      mapProfileToUser: {
        name: "Mapped Callback User",
        email: "mapped-callback@example.test",
        emailVerified: true,
        effect: "genericOAuth.mapProfileToUser",
      },
    },
  },
  {
    providerId: "custom-callbacks-fail-token",
    endpoints: true,
    extra: {
      getToken: {
        fail: true,
        effect: "genericOAuth.getTokenFail",
      },
    },
  },
  {
    providerId: "custom-callbacks-null-user",
    endpoints: true,
    extra: {
      getUserInfo: {
        profile: {},
        nullResult: true,
        effect: "genericOAuth.getUserInfoNull",
      },
    },
  },
  {
    providerId: "custom-callbacks-no-email",
    endpoints: true,
    extra: {
      getUserInfo: {
        profile: {
          id: "no-email-subject",
          name: "No Email",
          emailVerified: true,
        },
        effect: "genericOAuth.getUserInfoNoEmail",
      },
      mapProfileToUser: {
        name: "No Email Mapped",
        effect: "genericOAuth.mapProfileToUserNoEmail",
      },
    },
  },
  {
    providerId: "custom-auth-basic",
    endpoints: true,
    extra: { authentication: "basic" },
  },
  {
    providerId: "custom-client-basic",
    endpoints: true,
    extra: { tokenEndpointAuth: "client_secret_basic" },
  },
  {
    providerId: "custom-client-post",
    endpoints: true,
    extra: { tokenEndpointAuth: "client_secret_post" },
  },
  {
    providerId: "custom-client-none",
    endpoints: true,
    noClientSecret: true,
    extra: { tokenEndpointAuth: "none" },
  },
  {
    providerId: "custom-client-jwt",
    endpoints: true,
    noClientSecret: true,
    extra: {
      tokenEndpointAuth: "private_key_jwt",
      clientAssertion: {
        kind: "rs256_jwk",
        privateKeyJwkEnv: GENERIC_OAUTH_CLIENT_ASSERTION_JWK_ENV,
      },
    },
  },
  {
    providerId: "custom-client-jwt-static",
    endpoints: true,
    noClientSecret: true,
    extra: {
      tokenEndpointAuth: "private_key_jwt",
      clientAssertion: {
        kind: "static",
        assertion: "synthetic-static-client-assertion",
      },
    },
  },
];

const LINK_DISABLED_PROVIDER_SPECS: ProviderSpec[] = [
  {
    providerId: "custom-static",
    endpoints: true,
  },
];

export const GENERIC_OAUTH_DEFAULT_PROVIDERS: ProfileGenericOAuthProvider[] =
  DEFAULT_PROVIDER_SPECS.map(buildProvider);
export const GENERIC_OAUTH_CALLBACK_PROVIDERS: ProfileGenericOAuthProvider[] =
  CALLBACK_PROVIDER_SPECS.map(buildProvider);
export const GENERIC_OAUTH_LINK_DISABLED_PROVIDERS: ProfileGenericOAuthProvider[] =
  LINK_DISABLED_PROVIDER_SPECS.map(buildProvider);

export const GENERIC_OAUTH_PRESET_PROVIDER_IDS: Record<string, string> = {
  auth0: "auth0",
  gumroad: "gumroad",
  hubspot: "hubspot",
  keycloak: "keycloak",
  line: "line",
  "line-jp": "line",
  "microsoft-entra-id": "microsoftEntraId",
  okta: "okta",
  patreon: "patreon",
  slack: "slack",
  yandex: "yandex",
};

export const GENERIC_OAUTH_BASE_PROVIDER_IDS = [
  "auth0",
  "gumroad",
  "hubspot",
  "keycloak",
  "line",
  "line-jp",
  "microsoft-entra-id",
  "okta",
  "patreon",
  "slack",
  "yandex",
  "custom-discovery",
  "custom-static",
];

export const GENERIC_OAUTH_ALL_PROVIDER_IDS = [
  ...GENERIC_OAUTH_DEFAULT_PROVIDERS.map((entry) => entry.providerId),
  ...GENERIC_OAUTH_CALLBACK_PROVIDERS.map((entry) => entry.providerId),
  ...GENERIC_OAUTH_LINK_DISABLED_PROVIDERS.map((entry) => entry.providerId),
];

export const GENERIC_OAUTH_PEER_PROVIDERS: Record<
  string,
  GenericOAuthProviderConfig
> = Object.fromEntries(
  [
    ...GENERIC_OAUTH_DEFAULT_PROVIDERS,
    ...GENERIC_OAUTH_CALLBACK_PROVIDERS,
    ...GENERIC_OAUTH_LINK_DISABLED_PROVIDERS,
  ].map((entry) => {
    const discovery =
      entry.discoveryUrlEnv !== undefined ||
      entry.preset === "auth0" ||
      entry.preset === "keycloak" ||
      entry.preset === "okta" ||
      entry.preset === "microsoftEntraId";
    const preset = entry.preset;
    const issueIdToken =
      discovery || preset === "line" || preset === "microsoftEntraId";
    const config: GenericOAuthProviderConfig = {
      ...(preset !== undefined ? { preset } : {}),
      issueIdToken,
    };
    if (
      entry.providerId === "custom-client-basic" ||
      entry.providerId === "custom-auth-basic"
    ) {
      config.clientAuth = "basic";
    }
    else if (entry.providerId === "custom-client-post") config.clientAuth = "post";
    else if (entry.providerId === "custom-client-none") config.clientAuth = "none";
    else if (entry.providerId === "custom-client-jwt") {
      config.clientAuth = "private_key_jwt";
    } else if (entry.providerId === "custom-client-jwt-static") {
      config.clientAuth = "private_key_jwt";
      config.staticClientAssertion = "synthetic-static-client-assertion";
    } else if (preset === undefined) {
      config.clientAuth = "auto";
    }
    return [entry.providerId, config];
  }),
);

export const GENERIC_OAUTH_INITIAL_BEHAVIORS: Record<
  string,
  Partial<GenericOAuthProviderBehavior>
> = {
  "custom-outage": { discoveryUp: false, discoveryStatus: 503 },
  "custom-require-verified": { omitJwksUri: true },
  "custom-malformed-jwks": { malformedJwksUri: true },
  "custom-incomplete": { missingAuthorizationEndpoint: true },
  "custom-gated": {
    requireDiscoveryHeader: { name: "x-gate", value: "bypass-token" },
  },
  "custom-gated-alt-jwks": {
    requireDiscoveryHeader: { name: "x-gate", value: "bypass-token" },
    jwksAltOrigin: true,
  },
  "custom-same-origin-redirect": {
    requireDiscoveryHeader: { name: "x-gate", value: "bypass-token" },
    sameOriginRedirect: true,
  },
  "custom-cross-origin-redirect": {
    requireDiscoveryHeader: { name: "x-gate", value: "bypass-token" },
    crossOriginRedirect: true,
  },
  "custom-issuer-override": {
    issuerOverride: "https://issuer-override.example.test",
  },
  "custom-callbacks": {
    profileOverride: { custom_id: "callback-subject" },
  },
  "custom-subject-field": {
    profileOverride: { custom_id: "field-subject", id: "ignored-id" },
  },
  "custom-require-email": {
    profileOverride: { email_verified: false, emailVerified: false },
  },
  "custom-link-unverified": {
    profileOverride: { email_verified: false, emailVerified: false },
  },
  "custom-link-wrong-email": {
    profileOverride: { email: "different@example.test" },
  },
  "custom-expires": { omitExpiresIn: true },
  "custom-no-expires": { omitExpiresIn: true },
  "logout-first": {
    profileOverride: { email: SHARED_LOGOUT_EMAIL },
  },
  "logout-second": {
    profileOverride: { email: SHARED_LOGOUT_EMAIL },
  },
};

function baseOptions(): Profile["options"] {
  return {
    trustedOrigins: ["https://trusted.example.test"],
    rateLimit: {
      enabled: false,
      storage: "memory",
      window: 10,
      max: 100,
    },
    emailAndPassword: {
      enabled: true,
      autoSignIn: false,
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
        strategy: "compact",
        maxAge: 300,
        version: "1",
        refreshCache: false,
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
    },
    advanced: {
      disableOriginCheck: false,
      disableCSRFCheck: false,
    },
    logger: { disabled: true },
    telemetry: { enabled: false },
  };
}

function genericOAuthProfileFor(input: {
  id: string;
  genericOAuth?: ProfileGenericOAuthConfig;
  oauthTimeoutMs?: number;
  options?: Record<string, unknown>;
}): Profile {
  const options = {
    ...baseOptions(),
    ...(input.options ?? {}),
  };
  const base: Profile = {
    id: input.id,
    origin: "http://127.0.0.1:4317",
    basePath: "/api/auth",
    schema: "public",
    keys: { secret: randomBytes(32).toString("base64url") },
    options: options as Profile["options"],
    fixture: () => {
      const suffix = randomBytes(8).toString("hex");
      return {
        user: {
          name: `Synthetic Generic User ${suffix}`,
          email: `generic-${suffix}@example.test`,
          password: `synthetic-pass-${randomBytes(16).toString("hex")}`,
        },
      };
    },
  };
  if (input.genericOAuth !== undefined) {
    base.genericOAuth = input.genericOAuth;
  }
  if (input.oauthTimeoutMs !== undefined) {
    base.oauth = {
      allowPrivateIps: true,
      trustRootsEnv: GENERIC_OAUTH_TRUST_ROOTS_ENV,
      timeoutMs: input.oauthTimeoutMs,
      maxResponseBytes: 16384,
    };
  }
  return base;
}

export const genericOAuthProfile: Profile = genericOAuthProfileFor({
  id: "generic_oauth",
  genericOAuth: { providers: GENERIC_OAUTH_DEFAULT_PROVIDERS },
  oauthTimeoutMs: 2000,
});

export const genericOAuthCallbacksProfile: Profile = genericOAuthProfileFor({
  id: "generic_oauth_callbacks",
  genericOAuth: { providers: GENERIC_OAUTH_CALLBACK_PROVIDERS },
  oauthTimeoutMs: 2000,
});

export const genericOAuthLinkDisabledProfile: Profile = genericOAuthProfileFor({
  id: "generic_oauth_link_disabled",
  genericOAuth: { providers: GENERIC_OAUTH_LINK_DISABLED_PROVIDERS },
  oauthTimeoutMs: 2000,
  options: {
    account: {
      storeAccountCookie: false,
      storeStateStrategy: "database",
      skipStateCookieCheck: false,
      updateAccountOnSignIn: true,
      encryptOAuthTokens: false,
      accountLinking: {
        enabled: false,
        disableImplicitLinking: false,
        requireLocalEmailVerified: true,
        allowDifferentEmails: false,
        trustedProviders: [],
        allowUnlinkingAll: false,
        updateUserInfoOnLink: false,
      },
    },
  },
});

export const genericOAuthDisabledProfile: Profile = genericOAuthProfileFor({
  id: "generic_oauth_disabled",
});

export default genericOAuthProfile;
