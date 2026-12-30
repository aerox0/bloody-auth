import { Buffer } from "node:buffer";
import { createHash, randomBytes } from "node:crypto";
import type { BetterAuthOptions } from "better-auth";
import {
  NON_GITHUB_SOCIAL_PROVIDERS,
  SOCIAL_COMMON_OPTION_KEYS,
  SOCIAL_PROVIDER_EXTRA_KEYS,
  type SocialProviderKey,
} from "./social-providers.js";

const BETTER_AUTH_DEFAULT_SECRET =
  "better-auth-secret-12345678901234567890";

export type SyntheticKeyEntry = {
  version: number;
  secret: string;
};

export type SyntheticKeys = {
  secret: string;
  version?: number;
  previous?: SyntheticKeyEntry[];
  legacySecret?: string;
};

export type ProfileFixture = {
  user: {
    name: string;
    email: string;
    password: string;
  };
};

export type ProfileOptions = Omit<
  BetterAuthOptions,
  | "database"
  | "baseURL"
  | "basePath"
  | "secret"
  | "secrets"
  | "secondaryStorage"
>;

export type ProfileHookFixture =
  | { hook: "user.create.after"; name: string }
  | { hook: "verification.create.before"; name: string; vetoValue?: string }
  | { hook: "verification.create.after"; name: string }
  | { hook: "verification.delete.before"; name: string; vetoValue?: string }
  | { hook: "verification.delete.after"; name: string }
  | {
      hook: "verification.update.before";
      name: string;
      vetoValue?: string;
      data?: Record<string, unknown>;
    }
  | { hook: "verification.update.after"; name: string }
  | { hook: "emailVerification.before"; name: string }
  | { hook: "emailVerification.after"; name: string }
  | { hook: "onPasswordReset"; name: string }
  | { hook: "user.delete.before"; name: string; vetoValue?: string }
  | { hook: "user.delete.after"; name: string; vetoValue?: string };

export type NormalizedVerificationIdentifier = {
  mode: "plain" | "hashed" | "custom_sha256_hex";
  salt: string;
};

export type NormalizedVerificationStoreIdentifier = {
  default: NormalizedVerificationIdentifier;
  overrides: Array<{
    prefix: string;
    identifier: NormalizedVerificationIdentifier;
  }>;
};

export type ProfileDeliveryFixture =
  | {
      delivery: "emailVerification";
      name: string;
      channel: "email";
      template?: string;
    }
  | {
      delivery: "changeEmailConfirmation";
      name: string;
      channel: "email";
      template?: string;
    }
  | {
      delivery: "resetPassword";
      name: string;
      channel: "email";
      template?: string;
    }
  | {
      delivery: "deleteAccountVerification";
      name: string;
      channel: "email";
      template?: string;
    }
  | {
      delivery: "delivery";
      name: string;
      channel: "email" | "sms";
      template: string;
    };

export type ProfileDeliveryProvider = {
  urlEnv: string;
  tokenEnv: string;
  timeoutMs?: number;
  maxResponseBytes?: number;
};

export type ProfileDeliveryTemplate = {
  name: string;
  channel: "email" | "sms";
  body: string;
  link: string;
};

export type ProfileDeliveryConfig = {
  email?: ProfileDeliveryProvider;
  sms?: ProfileDeliveryProvider;
  templates: ProfileDeliveryTemplate[];
  allowPrivateIps?: boolean;
  trustRootsEnv?: string;
};

export type ProfileEffects = {
  hooks?: readonly ProfileHookFixture[];
  deliveries?: readonly ProfileDeliveryFixture[];
};

export type ProfileOAuthFieldMapping = {
  source: string;
  target: string;
};

export type ProfileOAuthProvider = {
  clientIdEnv?: string;
  clientSecretEnv?: string;
  clientKeyEnv?: string;
  authorizationEndpointEnv?: string;
  tokenEndpointEnv?: string;
  userEndpointEnv?: string;
  emailsEndpointEnv?: string;
  jwksEndpointEnv?: string;
  verifyEndpointEnv?: string;
  photoEndpointEnv?: string;
  debugTokenEndpointEnv?: string;
  refreshEndpointEnv?: string;
  disableDefaultScope?: boolean;
  scope?: string[];
  prompt?: "select_account" | "consent" | "login" | "none" | "select_account consent";
  disableImplicitSignUp?: boolean;
  disableSignUp?: boolean;
  requireEmailVerification?: boolean;
  overrideUserInfoOnSignIn?: boolean;
  issuer?: string;
  endpointIssuer?: string;
  requiresIdTokenNonce?: boolean;
  disableIdTokenSignIn?: boolean;
  timeoutMs?: number;
  maxResponseBytes?: number;
  userFieldMappings?: ProfileOAuthFieldMapping[];
  accountFieldMappings?: ProfileOAuthFieldMapping[];
  appBundleIdentifier?: string;
  audience?: string[];
  hd?: string;
  accessType?: string;
  display?: string;
  includeGrantedScopes?: boolean;
  tenantId?: string;
  authority?: string;
  domain?: string;
  region?: string;
  userPoolId?: string;
  requireClientSecret?: boolean;
  identityProvider?: string;
  fields?: string[];
  configId?: string;
  duration?: string;
  claims?: string[];
  permissions?: number | string;
  scheme?: string;
  lang?: string;
  platformType?: string;
  environment?: string;
  loginUrl?: string;
  pkce?: boolean;
  disableProfilePhoto?: boolean;
  profilePhotoSize?: number;
  tokenEndpointAuth?: "none" | "client_secret_basic" | "client_secret_post";
};

export type ProfileOAuthConfig = {
  github?: ProfileOAuthProvider;
  providers?: Record<string, ProfileOAuthProvider>;
  serverContext?: Record<string, unknown>;
  allowPrivateIps?: boolean;
  trustRootsEnv?: string;
  timeoutMs?: number;
  maxResponseBytes?: number;
};

export type ProfileOneTapConfig = {
  clientId?: string;
  disableSignUp?: boolean;
};

export type ProfileOAuthPopupConfig = {
  enabled?: boolean;
};

export type ProfileBearerConfig = {
  requireSignature?: boolean;
};

export type ProfileOneTimeTokenTokenConfig = {
  kind: "default" | "fixed" | "prefix" | "suffix";
  value?: string;
};

export type ProfileOneTimeTokenConfig = {
  expiresIn?: number;
  disableClientRequest?: boolean;
  disableSetSessionCookie?: boolean;
  setOttHeaderOnNewSession?: boolean;
  storeToken?: "plain" | "hashed" | "custom_hash";
  generateToken?: ProfileOneTimeTokenTokenConfig;
};

export type ProfileApiKeyStartingCharactersConfig = {
  shouldStore?: boolean;
  charactersLength?: number;
};

export type ProfileApiKeyExpirationConfig = {
  defaultExpiresIn?: number | null;
  disableCustomExpiresTime?: boolean;
  maxExpiresIn?: number;
  minExpiresIn?: number;
};

export type ProfileApiKeyRateLimitConfig = {
  enabled?: boolean;
  timeWindow?: number;
  maxRequests?: number;
};

export type ProfileApiKeyGeneratorConfig = {
  kind: "default" | "fixed" | "prefix" | "suffix";
  value?: string;
};

export type ProfileApiKeyConfiguration = {
  configId?: string;
  apiKeyHeaders?: string | string[];
  disableKeyHashing?: boolean;
  startingCharactersConfig?: ProfileApiKeyStartingCharactersConfig;
  defaultKeyLength?: number;
  defaultPrefix?: string;
  maximumPrefixLength?: number;
  minimumPrefixLength?: number;
  requireName?: boolean;
  maximumNameLength?: number;
  minimumNameLength?: number;
  enableMetadata?: boolean;
  keyExpiration?: ProfileApiKeyExpirationConfig;
  rateLimit?: ProfileApiKeyRateLimitConfig;
  enableSessionForAPIKeys?: boolean;
  permissions?: { defaultPermissions?: Record<string, string[]> };
  keyGenerator?: ProfileApiKeyGeneratorConfig;
  references?: "user" | "organization";
};

export type ProfileApiKeySchemaConfig = {
  apikey?: {
    modelName?: string;
    fields?: Record<string, string>;
  };
};

export type ProfileApiKeyConfig = ProfileApiKeyConfiguration & {
  configurations?: ProfileApiKeyConfiguration[];
  schema?: ProfileApiKeySchemaConfig;
};

export type ProfileJwtAlgorithm = "EdDSA" | "ES256" | "ES512" | "PS256" | "RS256";

export type ProfileJwtKeyPairConfig = {
  alg: ProfileJwtAlgorithm;
  crv?: "Ed25519";
  modulusLength?: number;
};

export type ProfileJwtAudience = string | string[];

export type ProfileJwtPluginOptions = {
  issuer?: string;
  audience?: ProfileJwtAudience;
  expirationTime?: number | string;
  definePayload?: Record<string, unknown>;
  subject?: string;
};

export type ProfileJwtSchemaConfig = {
  jwks?: {
    modelName?: string;
    fields?: Record<string, string>;
  };
};

export type ProfilePasskeyResolveUser =
  | { kind: "fixed"; id: string; name: string; displayName?: string }
  | { kind: "existing_email"; email: string }
  | { kind: "existing_id"; id: string };

export type ProfilePasskeyAfterVerification = {
  userId?: string;
  name?: string;
  createUser?: { name: string; email: string };
  fail?: boolean;
};

export type ProfilePasskeyRegistrationConfig = {
  supportedAlgorithmIDs?: number[];
  requireSession?: boolean;
  resolveUser?: ProfilePasskeyResolveUser;
  afterVerification?: ProfilePasskeyAfterVerification;
  extensions?: Record<string, unknown>;
};

export type ProfilePasskeyAuthenticationConfig = {
  extensions?: Record<string, unknown>;
  afterVerification?: { fail?: boolean };
};

export type ProfilePasskeyAuthenticatorSelection = {
  authenticatorAttachment?: "platform" | "cross-platform";
  residentKey?: "discouraged" | "preferred" | "required";
  requireResidentKey?: boolean;
  userVerification?: "discouraged" | "preferred" | "required";
};

export type ProfilePasskeySchemaConfig = {
  passkey?: {
    modelName?: string;
    fields?: Record<string, string>;
  };
};

export type ProfilePasskeyConfig = {
  rpID?: string;
  rpName?: string;
  origin?: string | string[] | null;
  authenticatorSelection?: ProfilePasskeyAuthenticatorSelection;
  advanced?: { webAuthnChallengeCookie?: string };
  registration?: ProfilePasskeyRegistrationConfig;
  authentication?: ProfilePasskeyAuthenticationConfig;
  schema?: ProfilePasskeySchemaConfig;
};

export type ProfileSiweNonceConfig = {
  kind: "default" | "fixed" | "prefix" | "suffix";
  value?: string;
};

export type ProfileSiweEnsRecord = {
  walletAddress: string;
  name?: string;
  avatar?: string;
};

export type ProfileSiweSchemaConfig = {
  walletAddress?: {
    modelName?: string;
    fields?: Record<string, string>;
  };
};

export type ProfileSiweConfig = {
  domain: string;
  emailDomainName?: string;
  anonymous?: boolean;
  nonce?: ProfileSiweNonceConfig;
  ensLookup?: ProfileSiweEnsRecord[];
  schema?: ProfileSiweSchemaConfig;
};

export type ProfileDeviceAuthorizationGenerator =
  | { kind: "default" }
  | { kind: "fixed"; value: string }
  | { kind: "sequence"; values: string[] };

export type ProfileDeviceAuthorizationSchemaConfig = {
  deviceCode?: {
    modelName?: string;
    fields?: Record<string, string>;
  };
};

export type ProfileDeviceAuthorizationConfig = {
  expiresIn?: string;
  interval?: string;
  deviceCodeLength?: number;
  userCodeLength?: number;
  generateDeviceCode?: ProfileDeviceAuthorizationGenerator;
  generateUserCode?: ProfileDeviceAuthorizationGenerator;
  clients?: string[];
  verificationUri?: string;
  onDeviceAuthRequest?: string;
  oauthProviderDeviceGrant?: boolean;
  schema?: ProfileDeviceAuthorizationSchemaConfig;
};

export type ProfileOAuthProviderSchemaConfig = {
  oauthClient?: {
    modelName?: string;
    fields?: Record<string, string>;
  };
  oauthConsent?: {
    modelName?: string;
    fields?: Record<string, string>;
  };
  oauthClientAssertion?: {
    modelName?: string;
    fields?: Record<string, string>;
  };
  oauthRefreshToken?: {
    modelName?: string;
    fields?: Record<string, string>;
  };
  oauthAccessToken?: {
    modelName?: string;
    fields?: Record<string, string>;
  };
  oauthResource?: {
    modelName?: string;
    fields?: Record<string, string>;
  };
  oauthClientResource?: {
    modelName?: string;
    fields?: Record<string, string>;
  };
};

export type ProfileOAuthProviderPrivilegesConfig = {
  enabled: boolean;
  allowedEmails?: string[];
  allowedRoles?: string[];
  configureClientCredentialsScopes?: boolean;
};

export type ProfileOAuthProviderSignupConfig = {
  page?: string;
  shouldRedirect?: boolean;
  redirectPage?: string;
};

export type ProfileOAuthProviderSelectAccountConfig = {
  page?: string;
  shouldRedirect?: boolean;
};

export type ProfileOAuthProviderPostLoginConfig = {
  page: string;
  shouldRedirect?: boolean | "when_no_active_organization";
  consentReferenceId?: "none" | "active_organization";
};

export type ProfileOAuthProviderInitialAccessToken = {
  token: string;
  referenceId?: string;
};

export type ProfileOAuthProviderResourceConfig = {
  identifier: string;
  name?: string;
  accessTokenTtl?: number;
  refreshTokenTtl?: number;
  signingAlgorithm?: "EdDSA" | "ES256" | "ES512" | "PS256" | "RS256";
  signingKeyId?: string;
  allowedScopes?: string[];
  customClaims?: Record<string, unknown>;
  dpopBoundAccessTokensRequired?: boolean;
  disabled?: boolean;
  metadata?: Record<string, unknown>;
};

export type ProfileOAuthProviderResourcePrivilegesConfig = {
  enabled: boolean;
  allowedEmails?: string[];
  allowedRoles?: string[];
  actions?: string[];
};

export type ProfileOAuthProviderConfig = {
  scopes?: string[];
  requireOpenId?: boolean;
  loginPage?: string;
  consentPage?: string;
  allowDynamicClientRegistration?: boolean;
  allowUnauthenticatedClientRegistration?: boolean;
  allowPublicClientPrelogin?: boolean;
  disableJwtPlugin?: boolean;
  grantTypes?: string[];
  allowInsecureRedirectOrigins?: string[];
  validateRedirectOrigins?: string[];
  pairwiseSecret?: string;
  clientRegistrationDefaultScopes?: string[];
  clientRegistrationAllowedScopes?: string[];
  clientRegistrationRequirePKCE?: boolean;
  clientRegistrationDefaultApplicationType?: "web" | "native" | "infer";
  clientRegistrationClientSecretExpiration?: number;
  prefixClientSecret?: string;
  storeClientSecret?: "hashed" | "encrypted";
  advertisedScopesSupported?: string[];
  advertisedClaimsSupported?: string[];
  advertisedTokenEndpointAuthMethodsSupported?: string[];
  clientReferenceMode?: "none" | "active_organization" | "static";
  clientReferenceValue?: string;
  clientPrivileges?: ProfileOAuthProviderPrivilegesConfig;
  trustedClientIds?: string[];
  allowClientKeyRotation?: boolean;
  assertionMaxLifetime?: number;
  assertionClockTolerance?: number;
  codeExpiresIn?: number;
  accessTokenExpiresIn?: number;
  m2mAccessTokenExpiresIn?: number;
  idTokenExpiresIn?: number;
  refreshTokenExpiresIn?: number;
  refreshTokenReuseInterval?: number;
  prefixOpaqueAccessToken?: string;
  prefixRefreshToken?: string;
  dpopProofMaxAgeSeconds?: number;
  dpopSigningAlgorithms?: string[];
  signup?: ProfileOAuthProviderSignupConfig;
  selectAccount?: ProfileOAuthProviderSelectAccountConfig;
  postLogin?: ProfileOAuthProviderPostLoginConfig;
  initialAccessTokens?: ProfileOAuthProviderInitialAccessToken[];
  resources?: Array<string | ProfileOAuthProviderResourceConfig>;
  resourceSeedMode?: "insertOnly" | "merge" | "overwrite";
  resourceSeedScope?: "adapter" | "process";
  enforcePerClientResources?: boolean;
  clientRegistrationDefaultResources?: string[];
  clientRegistrationAllowedResources?: string[];
  identifierValidatorAllowedPrefixes?: string[];
  identifierValidatorDeniedPrefixes?: string[];
  resourcePrivileges?: ProfileOAuthProviderResourcePrivilegesConfig;
  schema?: ProfileOAuthProviderSchemaConfig;
};


export type ProfileMcpConfig = {
  resource: string;
  path?: string;
  name?: string;
  version?: string;
  requiredScopes?: string[];
  challengeScopes?: string[];
  issuer?: string;
  jwksUrl?: string;
  refreshTokenReuseInterval?: number;
};

export type ProfileCimdMetadataFetchPolicy = {
  minimumFetchInterval?: number | string;
  maximumConcurrentFetches?: number;
  maximumConcurrentFetchesPerOrigin?: number;
  maximumFetchesPerMinute?: number;
  maximumFetchesPerOriginPerMinute?: number;
};

export type ProfileCimdConfig = {
  metadataProfile?: "mcp-2026-07-28";
  metadataRevalidationInterval?: number | string;
  metadataStaleIfError?: number | string;
  maxCacheEntries?: number;
  originBoundFields?: string[];
  metadataFetchPolicy?: ProfileCimdMetadataFetchPolicy;
  allowedOrigins?: string[];
  allowCrossOriginJwks?: boolean;
  crossOriginJwksOrigins?: string[];
  clientStoreEnabled?: boolean;
};

export type ProfileSsoConfig = {
  domainVerification?: {
    enabled?: boolean;
    tokenPrefix?: string;
  };
  providersLimit?: number;
  disableImplicitSignUp?: boolean;
  trustEmailVerified?: boolean;
  defaultOverrideUserInfo?: boolean;
  provisionUserOnEveryLogin?: boolean;
  organizationProvisioning?: {
    disabled?: boolean;
    defaultRole?: "member" | "admin";
  };
  redirectURI?: string;
  dnsResolver?: string;
  saml?: {
    enableSingleLogout?: boolean;
    allowIdpInitiated?: boolean;
    enableInResponseToValidation?: boolean;
    requestTTL?: number;
    logoutRequestTTL?: number;
    clockSkew?: number;
    requireTimestamps?: boolean;
    maxResponseSize?: number;
    maxMetadataSize?: number;
    wantLogoutRequestSigned?: boolean;
    wantLogoutResponseSigned?: boolean;
    idpInitiatedCallbackUrl?: string;
    algorithms?: {
      onDeprecated?: "reject" | "warn" | "allow";
      allowedSignatureAlgorithms?: string[];
      allowedDigestAlgorithms?: string[];
      allowedKeyEncryptionAlgorithms?: string[];
      allowedDataEncryptionAlgorithms?: string[];
    };
  };
  defaultSSO?: Array<{
    domain: string;
    providerId: string;
    oidcConfig: {
      issuer?: string;
      clientId?: string;
      clientSecret?: string;
      authorizationEndpoint?: string;
      tokenEndpoint?: string;
      jwksEndpoint?: string;
      userInfoEndpoint?: string;
      discoveryEndpoint?: string;
      tokenEndpointAuthentication?: "client_secret_basic" | "client_secret_post";
      pkce?: boolean;
      scopes?: string[];
      overrideUserInfo?: boolean;
    };
  }>;
  resolveUser?: {
    mode: "default" | "scim_active_link";
    scimConnectionId?: string;
    rejectCode?: string;
    rejectMessage?: string;
  };
  schema?: {
    ssoProvider?: {
      modelName?: string;
      fields?: Record<string, string>;
      additionalFields?: Record<string, unknown>;
    };
  };
};

export type ProfileScimCredential = {
  id: string;
  token: string;
  scopes?: string[];
  expiresInSeconds?: number;
};

export type ProfileScimConnection = {
  id: string;
  provisioningDomainId?: string;
  credentials: ProfileScimCredential[];
};

export type ProfileScimManagedConnections = {
  credentialHashSecret?: string;
  maxActiveCredentials?: number;
  lastUsedWriteIntervalSeconds?: number;
};

export type ProfileScimDynamicCredential = {
  token: string;
  kind?: "declared" | "resolved" | "invalid" | "ambiguous" | "throw" | "null";
  connectionId?: string;
  provisioningDomainId?: string;
  credentialId?: string;
  scopes?: string[];
  expiresInSeconds?: number;
  connection?: { id: string; provisioningDomainId: string };
};

export type ProfileScimIdentityConfig = {
  resolveMode?: "create" | "link_by_email" | "reject";
  linkProfile?: "manage" | "preserve";
  linkEmails?: string[];
  rejectCode?: string;
  rejectMessage?: string;
};

export type ProfileScimRoleMapping = {
  groupExternalId?: string;
  groupDisplayName?: string;
  roles: string[];
};

export type ProfileScimOrganizationProjection = {
  enabled?: boolean;
  membershipSource?: "groups";
  defaultRole?: string;
  roleMappings?: ProfileScimRoleMapping[];
};

export type ProfileScimModelName =
  | "scimConnectionBinding"
  | "scimIdentityTombstone"
  | "scimSubject"
  | "scimUser"
  | "scimProjectionGrant"
  | "scimGroup"
  | "scimGroupMember"
  | "scimManagedConnection"
  | "scimManagedCredential"
  | "scimManagedConnectionEvent";

export type ProfileScimConfig = {
  connections?: ProfileScimConnection[];
  managedConnections?: ProfileScimManagedConnections;
  dynamicCredentials?: ProfileScimDynamicCredential[];
  identity?: ProfileScimIdentityConfig;
  organizationProjection?: ProfileScimOrganizationProjection;
  compatibility?: {
    microsoftEntra?: { acceptLegacyGroupSchema?: boolean };
  };
  schema?: Partial<
    Record<
      ProfileScimModelName,
      { modelName?: string; fields?: Record<string, string> }
    >
  >;
};

export type ProfileJwtConfig = {
  sessionCookieCache?: boolean;
  disableSettingJwtHeader?: boolean;
  jwks?: {
    remoteUrl?: string;
    keyPairConfig?: ProfileJwtKeyPairConfig;
    keyPairConfigs?: ProfileJwtKeyPairConfig[];
    disablePrivateKeyEncryption?: boolean;
    rotationInterval?: number;
    gracePeriod?: number;
    jwksPath?: string;
  };
  jwt?: ProfileJwtPluginOptions;
  schema?: ProfileJwtSchemaConfig;
};

export type ProfileOAuthProxyConfig = {
  enabled?: boolean;
  currentURL?: string;
  productionURL?: string;
  maxAge?: number;
  secret?: string;
  secretEnv?: string;
  secretsEnv?: string;
};

export type ProfileGenericOAuthPresetName =
  | "auth0"
  | "gumroad"
  | "hubspot"
  | "keycloak"
  | "line"
  | "microsoftEntraId"
  | "okta"
  | "patreon"
  | "slack"
  | "yandex";

export type ProfileGenericOAuthTokenFixture = {
  accessToken?: string;
  refreshToken?: string;
  idToken?: string;
  tokenType?: string;
  expiresIn?: number;
  scopes?: string[];
  fail?: boolean;
  effect?: string;
};

export type ProfileGenericOAuthUserInfoFixture = {
  profile: Record<string, unknown>;
  nullResult?: boolean;
  effect?: string;
};

export type ProfileGenericOAuthMapFixture = {
  name?: string;
  email?: string;
  image?: string;
  emailVerified?: boolean;
  fields?: Record<string, unknown>;
  effect?: string;
};

export type ProfileGenericOAuthAccountSubject = {
  source: "default" | "id" | "sub" | "field";
  field?: string;
  effect?: string;
};

export type ProfileGenericOAuthRefreshParamsFixture = {
  kind: "static" | "header_scope" | "none" | "fail";
  params?: Record<string, string>;
  header?: string;
  prefix?: string;
  param?: string;
  effect?: string;
};

export type ProfileGenericOAuthClientAssertion =
  | { kind: "static"; assertion: string }
  | { kind: "rs256_jwk"; privateKeyJwkEnv: string; kid?: string };

export type ProfileGenericOAuthProvider = {
  providerId: string;
  preset?: ProfileGenericOAuthPresetName;
  name?: string;
  domain?: string;
  issuer?: string;
  tenantId?: string;
  clientIdEnv: string;
  clientSecretEnv?: string;
  discoveryUrlEnv?: string;
  authorizationUrlEnv?: string;
  tokenUrlEnv?: string;
  userInfoUrlEnv?: string;
  endSessionEndpointEnv?: string;
  postLogoutRedirectURI?: string;
  disableProviderLogout?: boolean;
  requireIdTokenVerification?: boolean;
  scopes?: string[];
  redirectURI?: string;
  responseType?: string;
  responseMode?: "query" | "form_post";
  prompt?: string;
  pkce?: boolean;
  accessType?: string;
  accessTokenExpiresIn?: number;
  authorizationUrlParams?: Record<string, string>;
  tokenUrlParams?: Record<string, string>;
  refreshTokenParams?:
    | Record<string, string>
    | ProfileGenericOAuthRefreshParamsFixture;
  disableImplicitSignUp?: boolean;
  disableSignUp?: boolean;
  authentication?: "basic" | "post";
  discoveryHeaders?: Record<string, string>;
  authorizationHeaders?: Record<string, string>;
  overrideUserInfo?: boolean;
  requireEmailVerification?: boolean;
  allowIdpInitiated?: boolean;
  disableIdTokenNonceBinding?: boolean;
  tokenEndpointAuth?:
    | "none"
    | "client_secret_basic"
    | "client_secret_post"
    | "private_key_jwt";
  clientAssertion?: ProfileGenericOAuthClientAssertion;
  accountSubject?: ProfileGenericOAuthAccountSubject;
  getToken?: ProfileGenericOAuthTokenFixture;
  getUserInfo?: ProfileGenericOAuthUserInfoFixture;
  mapProfileToUser?: ProfileGenericOAuthMapFixture;
};

export type ProfileGenericOAuthConfig = {
  providers: ProfileGenericOAuthProvider[];
};

export type ProfileTwoFactorTotpConfig = {
  digits?: 6 | 8;
  period?: number;
  disable?: boolean;
  allowPasswordless?: boolean;
};

export type ProfileTwoFactorOtpSendConfig = {
  channel: "email" | "sms";
  template: string;
  effect?: string;
};

export type ProfileTwoFactorOtpConfig = {
  period?: number;
  digits?: number;
  allowedAttempts?: number;
  storeOTP?: "plain" | "hashed" | "encrypted";
  sendOTP?: ProfileTwoFactorOtpSendConfig;
};

export type ProfileTwoFactorBackupCodesConfig = {
  storeBackupCodes?: "plain" | "encrypted";
  amount?: number;
  length?: number;
  allowPasswordless?: boolean;
};

export type ProfileTwoFactorAccountLockoutConfig = {
  enabled?: boolean;
  maxFailedAttempts?: number;
  durationSeconds?: number;
};

export type ProfileTwoFactorSchemaConfig = {
  twoFactor?: { fields?: Record<string, string> };
  user?: { fields?: Record<string, string> };
};

export type ProfileTwoFactorConfig = {
  issuer?: string;
  twoFactorTable?: string;
  skipVerificationOnEnable?: boolean;
  allowPasswordless?: boolean;
  twoFactorCookieMaxAge?: number;
  trustDeviceMaxAge?: number;
  accountLockout?: ProfileTwoFactorAccountLockoutConfig;
  totp?: ProfileTwoFactorTotpConfig;
  otp?: ProfileTwoFactorOtpConfig;
  backupCodes?: ProfileTwoFactorBackupCodesConfig;
  schema?: ProfileTwoFactorSchemaConfig;
};

export type ProfileOrganizationHookFixture = {
  hook: string;
  name: string;
  vetoValue?: string;
  data?: Record<string, unknown>;
};

export type ProfileOrganizationSchemaModel = {
  modelName?: string;
  fields?: Record<string, string>;
  additionalFields?: Record<string, unknown>;
};

export type ProfileOrganizationSchemaConfig = {
  organization?: ProfileOrganizationSchemaModel;
  member?: ProfileOrganizationSchemaModel;
  invitation?: ProfileOrganizationSchemaModel;
  team?: ProfileOrganizationSchemaModel;
  teamMember?: ProfileOrganizationSchemaModel;
  organizationRole?: ProfileOrganizationSchemaModel;
  session?: {
    fields?: { activeOrganizationId?: string; activeTeamId?: string };
  };
};

export type ProfileOrganizationTeamsConfig = {
  enabled: boolean;
  defaultTeam?: { enabled?: boolean };
  maximumTeams?: number;
  maximumMembersPerTeam?: number;
  allowRemovingAllTeams?: boolean;
};

export type ProfileOrganizationDynamicAccessControlConfig = {
  enabled: boolean;
  maximumRolesPerOrganization?: number;
};

export type ProfileOrganizationInvitationEmail = {
  template: string;
  effect?: string;
};

export type ProfileOrganizationConfig = {
  allowUserToCreateOrganization?: boolean;
  organizationLimit?: number;
  creatorRole?: string;
  membershipLimit?: number;
  invitationExpiresIn?: number;
  invitationLimit?: number;
  cancelPendingInvitationsOnReInvite?: boolean;
  requireEmailVerificationOnInvitation?: boolean;
  disableOrganizationDeletion?: boolean;
  invitationEmail?: ProfileOrganizationInvitationEmail;
  statements?: Record<string, string[]>;
  roles?: Record<string, Record<string, string[]>>;
  hooks?: ProfileOrganizationHookFixture[];
  teams?: ProfileOrganizationTeamsConfig;
  dynamicAccessControl?: ProfileOrganizationDynamicAccessControlConfig;
  schema?: ProfileOrganizationSchemaConfig;
};

export type ProfileAdminSchemaConfig = {
  user?: { fields?: Record<string, string> };
  session?: { fields?: Record<string, string> };
};

export type ProfileAdminConfig = {
  defaultRole?: string;
  adminRoles?: string[];
  defaultBanReason?: string;
  defaultBanExpiresIn?: number;
  impersonationSessionDuration?: number;
  bannedUserMessage?: string;
  allowImpersonatingAdmins?: boolean;
  adminUserIds?: string[];
  statements?: Record<string, string[]>;
  roles?: Record<string, Record<string, string[]>>;
  schema?: ProfileAdminSchemaConfig;
};

export type ProfileAnonymousNameGenerator = {
  kind: "default" | "fixed" | "prefix";
  value?: string;
};

export type ProfileAnonymousEmailGenerator = {
  kind: "default" | "fixed" | "prefix";
  value?: string;
  domain?: string;
};

export type ProfileAnonymousConfig = {
  emailDomainName?: string;
  disableDeleteAnonymousUser?: boolean;
  generateName?: ProfileAnonymousNameGenerator;
  generateRandomEmail?: ProfileAnonymousEmailGenerator;
  onLinkAccount?: string;
  schema?: { user?: { fields?: { isAnonymous?: string } } };
};

export type ProfileUsernameValidatorConfig = {
  kind: "default" | "none" | "prefix" | "chars";
  value?: string;
};

export type ProfileUsernameNormalizationReplacement = {
  from: string;
  to: string;
};

export type ProfileUsernameNormalizationConfig = {
  kind?: "default" | "none" | "rule";
  lowercase?: boolean;
  removeChars?: string;
  replacements?: ProfileUsernameNormalizationReplacement[];
};

export type ProfileUsernameConfig = {
  minUsernameLength?: number;
  maxUsernameLength?: number;
  usernameValidator?: ProfileUsernameValidatorConfig;
  displayUsernameValidator?: ProfileUsernameValidatorConfig;
  usernameNormalization?: ProfileUsernameNormalizationConfig | false;
  displayUsernameNormalization?: ProfileUsernameNormalizationConfig | false;
  validationOrder?: {
    username?: "pre-normalization" | "post-normalization";
    displayUsername?: "pre-normalization" | "post-normalization";
  };
  immutableUsername?: boolean;
  displayUsername?: boolean;
  schema?: {
    user?: { fields?: { username?: string; displayUsername?: string } };
  };
};

export type ProfileOtpDeliveryConfig = {
  template: string;
  effect?: string;
};

export type ProfileEmailOtpGeneratorConfig = {
  kind: "default" | "fixed" | "prefix" | "suffix";
  value?: string;
};

export type ProfileEmailOtpConfig = {
  otpLength?: number;
  expiresIn?: number;
  sendVerificationOTP?: ProfileOtpDeliveryConfig;
  generateOTP?: ProfileEmailOtpGeneratorConfig;
  sendVerificationOnSignUp?: boolean;
  disableSignUp?: boolean;
  allowedAttempts?: number;
  storeOTP?: "plain" | "hashed" | "encrypted" | "custom_hash" | "custom_encrypt";
  resendStrategy?: "rotate" | "reuse";
  changeEmail?: { enabled?: boolean; verifyCurrentEmail?: boolean };
  overrideDefaultEmailVerification?: boolean;
  rateLimit?: { window?: number; max?: number };
};

export type ProfilePhoneValidatorConfig = {
  kind: "any" | "prefix" | "suffix" | "exact" | "chars" | "e164" | "digits" | "regex";
  value?: string;
};

export type ProfilePhoneGeneratorConfig = {
  kind: "default" | "fixed" | "prefix" | "suffix";
  value?: string;
};

export type ProfilePhoneVerifyOtpConfig = {
  kind: "default" | "fixed" | "prefix";
  value?: string;
};

export type ProfilePhoneNumberConfig = {
  otpLength?: number;
  expiresIn?: number;
  allowedAttempts?: number;
  sendOTP?: ProfileOtpDeliveryConfig;
  sendPasswordResetOTP?: ProfileOtpDeliveryConfig;
  verifyOTP?: ProfilePhoneVerifyOtpConfig;
  phoneNumberValidator?: ProfilePhoneValidatorConfig;
  requireVerification?: boolean;
  signUpOnVerification?: {
    getTempEmail: ProfilePhoneGeneratorConfig;
    getTempName?: ProfilePhoneGeneratorConfig;
  };
  callbackOnVerification?: string;
  schema?: { user?: { fields?: { phoneNumber?: string; phoneNumberVerified?: string } } };
};

export type ProfileMagicLinkTokenConfig = {
  kind: "default" | "fixed" | "prefix" | "suffix";
  value?: string;
};

export type ProfileMagicLinkConfig = {
  expiresIn?: number;
  allowedAttempts?: number;
  disableSignUp?: boolean;
  rateLimit?: { window?: number; max?: number };
  generateToken?: ProfileMagicLinkTokenConfig;
  storeToken?: "plain" | "hashed" | "custom_hash";
  sendMagicLink?: ProfileOtpDeliveryConfig;
};

export type ProfileCaptchaProvider =
  | "cloudflare-turnstile"
  | "google-recaptcha"
  | "hcaptcha"
  | "captchafox"
  | "vercel-botid";

export type ProfileCaptchaBotIdVerdict = {
  isBot: boolean;
  isVerifiedBot?: boolean;
  verifiedBotName?: string;
  verifiedBotCategory?: string;
};

export type ProfileCaptchaBotIdConfig = {
  verdict?: ProfileCaptchaBotIdVerdict;
  error?: string;
  hang?: boolean;
  validation?: "default" | "allow" | "deny" | "verified_bot";
  verifiedBotName?: string;
  verifiedBotCategory?: string;
  endpointEnv?: string;
  tokenEnv?: string;
};

export type ProfileCaptchaConfig = {
  provider: ProfileCaptchaProvider;
  secretKey?: string;
  endpoints?: string[];
  siteVerifyURLEnv?: string;
  expectedAction?: string;
  allowedHostnames?: string[];
  minScore?: number;
  siteKey?: string;
  timeoutMs?: number;
  botId?: ProfileCaptchaBotIdConfig;
};

export type ProfileHaveIBeenPwnedConfig = {
  enabled?: boolean;
  customPasswordCompromisedMessage?: string;
  paths?: string[];
  endpointEnv?: string;
  timeoutMs?: number;
};

export type ProfileMultiSessionConfig = {
  maximumSessions: number;
};

export type ProfileLastLoginMethodResolverRule = {
  match: "exact" | "prefix" | "contains";
  value: string;
  method: string;
};

export type ProfileLastLoginMethodCookiePolicy =
  | { mode: "allow" }
  | { mode: "deny" }
  | { mode: "fail" }
  | { mode: "allow_methods"; methods: string[] }
  | { mode: "deny_methods"; methods: string[] };

export type ProfileLastLoginMethodConfig = {
  cookieName: string;
  maxAge: number;
  storeInDatabase: boolean;
  schema?: { user?: { lastLoginMethod?: string } };
  customResolveMethod: ProfileLastLoginMethodResolverRule[];
  beforeStoreCookie: ProfileLastLoginMethodCookiePolicy;
};

export type ProfileCustomSessionField = {
  name: string;
  source: string;
};

export type ProfileCustomSessionConfig = {
  enabled: boolean;
  shouldMutateListDeviceSessionsEndpoint: boolean;
  includeUser: boolean;
  includeSession: boolean;
  fields: ProfileCustomSessionField[];
};

export type ProfileExpoConfig = {
  disableOriginOverride?: boolean;
};

export type ProfileElectronConfig = {
  codeExpiresIn?: number;
  redirectCookieExpiresIn?: number;
  cookiePrefix?: string;
  clientID?: string;
};

export type ProfileStripePlanLineItem = {
  price: string;
  quantity?: number;
};

export type ProfileStripePlanConfig = {
  name: string;
  priceId?: string;
  lookupKey?: string;
  annualDiscountPriceId?: string;
  annualDiscountLookupKey?: string;
  limits?: Record<string, unknown>;
  group?: string;
  seatPriceId?: string;
  prorationBehavior?: "create_prorations" | "always_invoice" | "none";
  lineItems?: ProfileStripePlanLineItem[];
  freeTrial?: {
    days: number;
    onTrialStartEffects?: string[];
    onTrialEndEffects?: string[];
    onTrialExpiredEffects?: string[];
  };
};

export type ProfileStripeAuthorizeMode =
  | "none"
  | "org_owner_admin"
  | "org_owner"
  | "org_member"
  | "allow_all"
  | "deny_all";

export type ProfileStripeSchemaConfig = {
  subscription?: {
    modelName?: string;
    fields?: Record<string, string>;
  };
  user?: {
    fields?: {
      stripeCustomerId?: string;
    };
  };
  organization?: {
    fields?: {
      stripeCustomerId?: string;
    };
  };
};

export type ProfileStripeConfig = {
  apiKeyEnv: string;
  webhookSecretEnv: string;
  apiBaseUrlEnv?: string;
  trustRootsEnv?: string;
  allowPrivateIps?: boolean;
  webhookToleranceSeconds?: number;
  createCustomerOnSignUp?: boolean;
  organization?: {
    enabled: boolean;
    onCustomerCreateEffects?: string[];
  };
  subscription?: {
    enabled: boolean;
    requireEmailVerification?: boolean;
    authorizeReferenceMode?: ProfileStripeAuthorizeMode;
    plans?: ProfileStripePlanConfig[];
    onSubscriptionCompleteEffects?: string[];
    onSubscriptionCreatedEffects?: string[];
    onSubscriptionUpdateEffects?: string[];
    onSubscriptionCancelEffects?: string[];
    onSubscriptionDeletedEffects?: string[];
  };
  onCustomerCreateEffects?: string[];
  onEventEffects?: string[];
  schema?: ProfileStripeSchemaConfig;
};

export type ProfileI18nDetection = "header" | "cookie" | "session" | "callback";

export type ProfileI18nCallback =
  | { kind: "header"; name: string }
  | { kind: "query"; name: string }
  | { kind: "fixed"; locale: string };

export type ProfileI18nConfig = {
  translations: Record<string, Record<string, string>>;
  defaultLocale?: string;
  detection?: ProfileI18nDetection[];
  localeCookie?: string;
  userLocaleField?: string;
  callback?: ProfileI18nCallback;
};

export type ProfileOpenApiTheme =
  | "alternate"
  | "default"
  | "moon"
  | "purple"
  | "solarized"
  | "bluePlanet"
  | "saturn"
  | "kepler"
  | "mars"
  | "deepSpace"
  | "laserwave"
  | "none";

export type ProfileOpenApiConfig = {
  path?: string;
  disableDefaultReference?: boolean;
  theme?: ProfileOpenApiTheme;
  nonce?: string;
};

export type ProfileTestUtilsConfig = {
  captureOTP?: boolean;
};

export type ProfileDynamicBaseURLConfig = {
  allowedHosts: string[];
  fallback?: string;
  protocol?: "auto" | "http" | "https";
};

export type ProfileSecondaryStorageConfig = {
  kind: "redis";
  url: string;
  keyPrefix?: string;
};

export type Profile = {
  id: string;
  proxyHost?: "127.0.0.1" | "localhost";
  origin: string;
  basePath: string;
  schema: string;
  databaseCasing?: "camel" | "snake";
  dynamicBaseURL?: ProfileDynamicBaseURLConfig;
  secondaryStorage?: ProfileSecondaryStorageConfig;
  keys: SyntheticKeys;
  options: ProfileOptions;
  delivery?: ProfileDeliveryConfig;
  oauth?: ProfileOAuthConfig;
  oneTap?: ProfileOneTapConfig;
  genericOAuth?: ProfileGenericOAuthConfig;
  oauthPopup?: ProfileOAuthPopupConfig;
  oauthProxy?: ProfileOAuthProxyConfig;
  expo?: ProfileExpoConfig;
  electron?: ProfileElectronConfig;
  stripe?: ProfileStripeConfig;
  i18n?: ProfileI18nConfig;
  openApi?: ProfileOpenApiConfig;
  testUtils?: ProfileTestUtilsConfig;
  bearer?: ProfileBearerConfig;
  oneTimeToken?: ProfileOneTimeTokenConfig;
  apiKey?: ProfileApiKeyConfig;
  jwt?: ProfileJwtConfig;
  passkey?: ProfilePasskeyConfig;
  siwe?: ProfileSiweConfig;
  deviceAuthorization?: ProfileDeviceAuthorizationConfig;
  oauthProvider?: ProfileOAuthProviderConfig;
  mcp?: ProfileMcpConfig;
  cimd?: ProfileCimdConfig;
  sso?: ProfileSsoConfig;
  scim?: ProfileScimConfig;
  twoFactor?: ProfileTwoFactorConfig;
  organization?: ProfileOrganizationConfig;
  admin?: ProfileAdminConfig;
  anonymous?: ProfileAnonymousConfig;
  username?: ProfileUsernameConfig;
  emailOtp?: ProfileEmailOtpConfig;
  phoneNumber?: ProfilePhoneNumberConfig;
  magicLink?: ProfileMagicLinkConfig;
  multiSession?: ProfileMultiSessionConfig;
  lastLoginMethod?: ProfileLastLoginMethodConfig;
  customSession?: ProfileCustomSessionConfig;
  captcha?: ProfileCaptchaConfig;
  haveIBeenPwned?: ProfileHaveIBeenPwnedConfig;
  effects?: ProfileEffects;
  nodeEnv?: "test" | "production";
  fixture: () => ProfileFixture;
};

export type ReferenceProfile = Omit<Profile, "fixture">;

export const CORE_TABLES = [
  "account",
  "session",
  "user",
  "verification",
] as const;

const RESERVED_OPTION_KEYS = [
  "database",
  "baseURL",
  "basePath",
  "secret",
  "secrets",
  "secondaryStorage",
] as const;

const PROFILE_KEYS = new Set([
  "id",
  "proxyHost",
  "origin",
  "basePath",
  "schema",
  "databaseCasing",
  "dynamicBaseURL",
  "secondaryStorage",
  "keys",
  "options",
  "delivery",
  "oauth",
  "oneTap",
  "genericOAuth",
  "oauthPopup",
  "oauthProxy",
  "expo",
  "electron",
  "stripe",
  "i18n",
  "openApi",
  "testUtils",
  "bearer",
  "oneTimeToken",
  "apiKey",
  "jwt",
  "passkey",
  "siwe",
  "deviceAuthorization",
  "oauthProvider",
  "mcp",
  "cimd",
  "sso",
  "scim",
  "twoFactor",
  "organization",
  "admin",
  "anonymous",
  "username",
  "emailOtp",
  "phoneNumber",
  "magicLink",
  "multiSession",
  "lastLoginMethod",
  "customSession",
  "captcha",
  "haveIBeenPwned",
  "effects",
  "nodeEnv",
  "fixture",
]);

const REFERENCE_PROFILE_KEYS = new Set([
  "id",
  "origin",
  "basePath",
  "schema",
  "databaseCasing",
  "dynamicBaseURL",
  "secondaryStorage",
  "keys",
  "options",
  "delivery",
  "oauth",
  "oneTap",
  "genericOAuth",
  "oauthPopup",
  "oauthProxy",
  "expo",
  "electron",
  "stripe",
  "i18n",
  "openApi",
  "testUtils",
  "bearer",
  "oneTimeToken",
  "apiKey",
  "jwt",
  "passkey",
  "siwe",
  "deviceAuthorization",
  "oauthProvider",
  "mcp",
  "cimd",
  "sso",
  "scim",
  "twoFactor",
  "organization",
  "admin",
  "anonymous",
  "username",
  "emailOtp",
  "phoneNumber",
  "magicLink",
  "multiSession",
  "lastLoginMethod",
  "customSession",
  "captcha",
  "haveIBeenPwned",
  "effects",
  "nodeEnv",
]);

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

function assertKnownKeys(
  value: Record<string, unknown>,
  allowed: ReadonlySet<string>,
  label: string,
): void {
  for (const key of Object.keys(value)) {
    if (!allowed.has(key)) {
      throw new TypeError(`Profile has unsupported field ${key} at ${label}`);
    }
  }
}

function cloneSerializable(
  value: unknown,
  path: string,
  seen: Set<object>,
): unknown {
  if (
    value === null ||
    typeof value === "string" ||
    typeof value === "boolean"
  ) {
    return value;
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new TypeError(
        `Unsupported number value (must be a finite number) at Profile ${path}`,
      );
    }
    return value;
  }
  if (typeof value === "undefined") {
    throw new TypeError(`Unsupported undefined value at Profile ${path}`);
  }
  if (typeof value === "function") {
    throw new TypeError(`Unsupported function callback at Profile ${path}`);
  }
  if (typeof value !== "object") {
    throw new TypeError(
      `Unsupported ${typeof value} value at Profile ${path}`,
    );
  }
  if (seen.has(value)) {
    throw new TypeError(`Circular reference at Profile ${path}`);
  }
  seen.add(value);
  try {
    if (Array.isArray(value)) {
      return value.map((entry, index) =>
        cloneSerializable(entry, `${path}[${index}]`, seen),
      );
    }
    if (!isPlainRecord(value)) {
      throw new TypeError(
        `Unsupported non-plain value (must be a plain object) at Profile ${path}`,
      );
    }
    const cloned: Record<string, unknown> = {};
    for (const key of Object.keys(value)) {
      if (key === "__proto__" || key === "constructor" || key === "prototype") {
        throw new TypeError(`Unsupported key ${key} at Profile ${path}`);
      }
      cloned[key] = cloneSerializable(value[key], `${path}.${key}`, seen);
    }
    return cloned;
  } finally {
    seen.delete(value);
  }
}

function cloneOptions(options: unknown): ProfileOptions {
  if (!isPlainRecord(options)) {
    throw new TypeError("Profile options must be a plain object");
  }
  for (const reserved of RESERVED_OPTION_KEYS) {
    if (Object.prototype.hasOwnProperty.call(options, reserved)) {
      throw new TypeError(
        `Reserved field is not allowed at Profile options.${reserved}; use profile fields instead`,
      );
    }
  }
  if (Object.prototype.hasOwnProperty.call(options, "trustedOrigins")) {
    const origins = options.trustedOrigins;
    if (!Array.isArray(origins)) {
      throw new TypeError(
        "Profile options.trustedOrigins must be a string array",
      );
    }
    origins.forEach((origin, index) => {
      if (typeof origin !== "string" || origin.length === 0) {
        throw new TypeError(
          `Profile options.trustedOrigins[${index}] must be a non-empty string`,
        );
      }
    });
  }
  const cloned = cloneSerializable(options, "options", new Set()) as Record<
    string,
    unknown
  >;
  validateGenerateIdOption(cloned);
  validateVerificationOptions(cloned);
  validateEmailPasswordOptions(cloned);
  validateEmailVerificationOptions(cloned);
  validateChangeEmailOptions(cloned);
  validateAccountOptions(cloned);
  validateOnAPIErrorOptions(cloned);
  return cloned as ProfileOptions;
}

function validateAccountOptions(options: Record<string, unknown>): void {
  if (options.account === undefined) return;
  if (!isPlainRecord(options.account)) {
    throw new TypeError("Profile options.account must be a plain object");
  }
  const account = options.account;
  const allowed = new Set([
    "storeAccountCookie",
    "storeStateStrategy",
    "skipStateCookieCheck",
    "updateAccountOnSignIn",
    "encryptOAuthTokens",
    "accountLinking",
    "modelName",
    "fields",
    "additionalFields",
  ]);
  for (const key of Object.keys(account)) {
    if (!allowed.has(key)) {
      throw new TypeError(`Unsupported field options.account.${key}`);
    }
  }
  for (const key of [
    "storeAccountCookie",
    "skipStateCookieCheck",
    "updateAccountOnSignIn",
    "encryptOAuthTokens",
  ] as const) {
    if (account[key] !== undefined && typeof account[key] !== "boolean") {
      throw new TypeError(`options.account.${key} must be a boolean`);
    }
  }
  if (account.storeStateStrategy !== undefined) {
    if (
      account.storeStateStrategy !== "database" &&
      account.storeStateStrategy !== "cookie"
    ) {
      throw new TypeError(
        "options.account.storeStateStrategy must be database or cookie",
      );
    }
  }
  const accountLinking = account.accountLinking;
  if (accountLinking !== undefined) {
    if (!isPlainRecord(accountLinking)) {
      throw new TypeError(
        "Profile options.account.accountLinking must be a plain object",
      );
    }
    const allowedLinking = new Set([
      "enabled",
      "disableImplicitLinking",
      "requireLocalEmailVerified",
      "allowDifferentEmails",
      "allowUnlinkingAll",
      "updateUserInfoOnLink",
      "trustedProviders",
    ]);
    for (const key of Object.keys(accountLinking)) {
      if (!allowedLinking.has(key)) {
        throw new TypeError(
          `Unsupported field options.account.accountLinking.${key}`,
        );
      }
    }
    for (const key of [
      "enabled",
      "disableImplicitLinking",
      "requireLocalEmailVerified",
      "allowDifferentEmails",
      "allowUnlinkingAll",
      "updateUserInfoOnLink",
    ] as const) {
      if (
        accountLinking[key] !== undefined &&
        typeof accountLinking[key] !== "boolean"
      ) {
        throw new TypeError(
          `options.account.accountLinking.${key} must be a boolean`,
        );
      }
    }
    const trustedProviders = accountLinking.trustedProviders;
    if (trustedProviders !== undefined) {
      if (typeof trustedProviders === "function") {
        throw new TypeError(
          "Unsupported callback options.account.accountLinking.trustedProviders; use a static provider array",
        );
      }
      if (!Array.isArray(trustedProviders)) {
        throw new TypeError(
          "options.account.accountLinking.trustedProviders must be a string array",
        );
      }
      trustedProviders.forEach((provider, index) => {
        if (typeof provider !== "string" || provider.length === 0) {
          throw new TypeError(
            `options.account.accountLinking.trustedProviders[${index}] must be a non-empty string`,
          );
        }
      });
    }
  }
}

function validateEmailPasswordOptions(options: Record<string, unknown>): void {
  if (options.emailAndPassword === undefined) return;
  if (!isPlainRecord(options.emailAndPassword)) {
    throw new TypeError("Profile options.emailAndPassword must be a plain object");
  }
  const record = options.emailAndPassword;
  const allowed = new Set([
    "enabled",
    "autoSignIn",
    "minPasswordLength",
    "maxPasswordLength",
    "disableSignUp",
    "requireEmailVerification",
    "resetPasswordTokenExpiresIn",
    "revokeSessionsOnPasswordReset",
  ]);
  for (const key of Object.keys(record)) {
    if (
      key === "sendResetPassword" ||
      key === "onPasswordReset" ||
      key === "password" ||
      key === "onExistingUserSignUp" ||
      key === "customSyntheticUser"
    ) {
      throw new TypeError(
        `Unsupported callback options.emailAndPassword.${key}; use effects fixtures and host services`,
      );
    }
    if (!allowed.has(key)) {
      throw new TypeError(
        `Unsupported field options.emailAndPassword.${key}`,
      );
    }
  }
  for (const key of [
    "enabled",
    "autoSignIn",
    "disableSignUp",
    "requireEmailVerification",
    "revokeSessionsOnPasswordReset",
  ] as const) {
    if (record[key] !== undefined && typeof record[key] !== "boolean") {
      throw new TypeError(`options.emailAndPassword.${key} must be a boolean`);
    }
  }
  for (const key of ["minPasswordLength", "maxPasswordLength"] as const) {
    if (
      record[key] !== undefined &&
      (typeof record[key] !== "number" ||
        !Number.isInteger(record[key]) ||
        (record[key] as number) < 0)
    ) {
      throw new TypeError(
        `options.emailAndPassword.${key} must be a non-negative integer`,
      );
    }
  }
  if (record.resetPasswordTokenExpiresIn !== undefined) {
    const value = record.resetPasswordTokenExpiresIn;
    if (
      typeof value !== "number" ||
      !Number.isInteger(value) ||
      value < 0 ||
      value > 315_576_000
    ) {
      throw new TypeError(
        "options.emailAndPassword.resetPasswordTokenExpiresIn must be a non-negative integer",
      );
    }
  }
}

export function normalizeVerificationIdentifier(
  value: unknown,
  label: string,
): NormalizedVerificationIdentifier {
  if (value === "plain") return { mode: "plain", salt: "" };
  if (value === "hashed") return { mode: "hashed", salt: "" };
  if (!isPlainRecord(value)) {
    throw new TypeError(
      `${label} must be "plain", "hashed", or a serializable hasher fixture`,
    );
  }
  const allowed = new Set(["fixture", "salt"]);
  for (const key of Object.keys(value)) {
    if (!allowed.has(key)) {
      throw new TypeError(`Unsupported verification identifier field ${key} at ${label}`);
    }
  }
  if (value.fixture !== "salted-sha256-hex") {
    throw new TypeError(
      `${label} must use the serializable salted-sha256-hex fixture`,
    );
  }
  if (typeof value.salt !== "string" || value.salt.length === 0) {
    throw new TypeError(`${label}.salt must be a non-empty string`);
  }
  return { mode: "custom_sha256_hex", salt: value.salt };
}

export function parseVerificationStoreIdentifier(
  value: unknown,
  label: string,
): NormalizedVerificationStoreIdentifier {
  if (isPlainRecord(value) && Object.prototype.hasOwnProperty.call(value, "default")) {
    const allowed = new Set(["default", "overrides"]);
    for (const key of Object.keys(value)) {
      if (!allowed.has(key)) {
        throw new TypeError(`Unsupported verification storeIdentifier field ${key} at ${label}`);
      }
    }
    const defaultIdentifier = normalizeVerificationIdentifier(
      value.default,
      `${label}.default`,
    );
    const overrides: NormalizedVerificationStoreIdentifier["overrides"] = [];
    if (value.overrides !== undefined) {
      if (!isPlainRecord(value.overrides)) {
        throw new TypeError(`${label}.overrides must be a plain object`);
      }
      for (const [prefix, option] of Object.entries(value.overrides)) {
        if (prefix.length === 0) {
          throw new TypeError(`${label}.overrides keys must be non-empty`);
        }
        overrides.push({
          prefix,
          identifier: normalizeVerificationIdentifier(
            option,
            `${label}.overrides[${prefix}]`,
          ),
        });
      }
    }
    return { default: defaultIdentifier, overrides };
  }
  return {
    default: normalizeVerificationIdentifier(value, label),
    overrides: [],
  };
}

function validateVerificationOptions(options: Record<string, unknown>): void {
  if (options.verification === undefined) return;
  if (!isPlainRecord(options.verification)) {
    throw new TypeError("Profile options.verification must be a plain object");
  }
  const verification = options.verification;
  if (verification.storeInDatabase !== undefined) {
    if (typeof verification.storeInDatabase !== "boolean") {
      throw new TypeError("Profile options.verification.storeInDatabase must be a boolean");
    }
  }
  if (verification.disableCleanup !== undefined) {
    if (typeof verification.disableCleanup !== "boolean") {
      throw new TypeError("Profile options.verification.disableCleanup must be a boolean");
    }
  }
  if (verification.storeIdentifier !== undefined) {
    parseVerificationStoreIdentifier(
      verification.storeIdentifier,
      "options.verification.storeIdentifier",
    );
  }
}

function validateEmailVerificationOptions(
  options: Record<string, unknown>,
): void {
  if (options.emailVerification === undefined) return;
  if (!isPlainRecord(options.emailVerification)) {
    throw new TypeError("Profile options.emailVerification must be a plain object");
  }
  const record = options.emailVerification;
  const allowed = new Set([
    "enabled",
    "expiresIn",
    "sendOnSignUp",
    "sendOnSignIn",
    "autoSignInAfterVerification",
  ]);
  for (const key of Object.keys(record)) {
    if (key === "sendVerificationEmail" || key === "beforeEmailVerification" || key === "afterEmailVerification") {
      throw new TypeError(
        `Unsupported callback options.emailVerification.${key}; use effects fixtures and host services`,
      );
    }
    if (!allowed.has(key)) {
      throw new TypeError(
        `Unsupported field options.emailVerification.${key}`,
      );
    }
  }
  if (record.enabled !== undefined && typeof record.enabled !== "boolean") {
    throw new TypeError("options.emailVerification.enabled must be a boolean");
  }
  if (
    record.expiresIn !== undefined &&
    (typeof record.expiresIn !== "number" ||
      !Number.isInteger(record.expiresIn) ||
      record.expiresIn <= 0 ||
      record.expiresIn > 315_576_000)
  ) {
    throw new TypeError(
      "options.emailVerification.expiresIn must be a positive integer",
    );
  }
  for (const key of [
    "sendOnSignUp",
    "sendOnSignIn",
    "autoSignInAfterVerification",
  ] as const) {
    if (record[key] !== undefined && typeof record[key] !== "boolean") {
      throw new TypeError(`options.emailVerification.${key} must be a boolean`);
    }
  }
}

function validateChangeEmailOptions(options: Record<string, unknown>): void {
  if (options.user === undefined) return;
  if (!isPlainRecord(options.user)) {
    throw new TypeError("Profile options.user must be a plain object");
  }
  const user = options.user;
  const allowedUserKeys = new Set([
    "modelName",
    "fields",
    "additionalFields",
    "changeEmail",
    "deleteUser",
    "validateUserInfo",
  ]);
  for (const key of Object.keys(user)) {
    if (!allowedUserKeys.has(key)) {
      throw new TypeError(`Unsupported field options.user.${key}`);
    }
  }
  const validateUserInfo = user.validateUserInfo;
  if (validateUserInfo !== undefined) {
    if (typeof validateUserInfo === "function") {
      throw new TypeError(
        "Unsupported callback options.user.validateUserInfo; use a typed fixture",
      );
    }
    if (!isPlainRecord(validateUserInfo)) {
      throw new TypeError("options.user.validateUserInfo must be a plain object");
    }
    const allowedValidate = new Set([
      "action",
      "method",
      "providerId",
      "errorCode",
      "errorDescription",
      "throwMessage",
    ]);
    for (const key of Object.keys(validateUserInfo)) {
      if (!allowedValidate.has(key)) {
        throw new TypeError(
          `Unsupported field options.user.validateUserInfo.${key}`,
        );
      }
      if (typeof validateUserInfo[key] !== "string") {
        throw new TypeError(
          `options.user.validateUserInfo.${key} must be a string`,
        );
      }
    }
    if (
      validateUserInfo.action !== undefined &&
      !["", "create-user", "link-account", "sign-in"].includes(
        validateUserInfo.action as string,
      )
    ) {
      throw new TypeError(
        "options.user.validateUserInfo.action is not supported",
      );
    }
  }
  const changeEmail = user.changeEmail;
  if (changeEmail !== undefined) {
    if (!isPlainRecord(changeEmail)) {
      throw new TypeError("Profile options.user.changeEmail must be a plain object");
    }
    const allowed = new Set(["enabled", "updateEmailWithoutVerification"]);
    for (const key of Object.keys(changeEmail)) {
      if (key === "sendChangeEmailConfirmation") {
        throw new TypeError(
          "Unsupported callback options.user.changeEmail.sendChangeEmailConfirmation; use effects fixtures and host services",
        );
      }
      if (!allowed.has(key)) {
        throw new TypeError(
          `Unsupported field options.user.changeEmail.${key}`,
        );
      }
    }
    if (changeEmail.enabled !== undefined && typeof changeEmail.enabled !== "boolean") {
      throw new TypeError("options.user.changeEmail.enabled must be a boolean");
    }
    if (
      changeEmail.updateEmailWithoutVerification !== undefined &&
      typeof changeEmail.updateEmailWithoutVerification !== "boolean"
    ) {
      throw new TypeError(
        "options.user.changeEmail.updateEmailWithoutVerification must be a boolean",
      );
    }
  }
  const deleteUser = user.deleteUser;
  if (deleteUser !== undefined) {
    if (!isPlainRecord(deleteUser)) {
      throw new TypeError("Profile options.user.deleteUser must be a plain object");
    }
    const allowed = new Set(["enabled", "deleteTokenExpiresIn"]);
    for (const key of Object.keys(deleteUser)) {
      if (
        key === "sendDeleteAccountVerification" ||
        key === "beforeDelete" ||
        key === "afterDelete"
      ) {
        throw new TypeError(
          `Unsupported callback options.user.deleteUser.${key}; use effects fixtures and host services`,
        );
      }
      if (!allowed.has(key)) {
        throw new TypeError(
          `Unsupported field options.user.deleteUser.${key}`,
        );
      }
    }
    if (deleteUser.enabled !== undefined && typeof deleteUser.enabled !== "boolean") {
      throw new TypeError("options.user.deleteUser.enabled must be a boolean");
    }
    if (deleteUser.deleteTokenExpiresIn !== undefined) {
      const value = deleteUser.deleteTokenExpiresIn;
      if (
        typeof value !== "number" ||
        !Number.isInteger(value) ||
        value < 0 ||
        value > 315_576_000
      ) {
        throw new TypeError(
          "options.user.deleteUser.deleteTokenExpiresIn must be a non-negative integer",
        );
      }
    }
  }
}

function validateStringRecord(
  value: unknown,
  allowed: ReadonlySet<string>,
  label: string,
): void {
  if (!isPlainRecord(value)) {
    throw new TypeError(`${label} must be a plain object`);
  }
  for (const [key, entry] of Object.entries(value)) {
    if (!allowed.has(key)) {
      throw new TypeError(`Unsupported field ${label}.${key}`);
    }
    if (typeof entry !== "string" || entry.length > 4096) {
      throw new TypeError(`${label}.${key} must be a bounded string`);
    }
  }
}

function validateOnAPIErrorOptions(options: Record<string, unknown>): void {
  if (options.onAPIError === undefined) return;
  if (!isPlainRecord(options.onAPIError)) {
    throw new TypeError("Profile options.onAPIError must be a plain object");
  }
  const record = options.onAPIError;
  for (const key of Object.keys(record)) {
    if (key === "throw" || key === "onError") {
      throw new TypeError(
        `Unsupported callback option options.onAPIError.${key}`,
      );
    }
    if (key !== "errorURL" && key !== "customizeDefaultErrorPage") {
      throw new TypeError(`Unsupported field options.onAPIError.${key}`);
    }
  }
  if (record.errorURL !== undefined) {
    if (typeof record.errorURL !== "string" || record.errorURL.length === 0) {
      throw new TypeError("options.onAPIError.errorURL must be a non-empty string");
    }
  }
  if (record.customizeDefaultErrorPage !== undefined) {
    const custom = record.customizeDefaultErrorPage;
    if (!isPlainRecord(custom)) {
      throw new TypeError(
        "options.onAPIError.customizeDefaultErrorPage must be a plain object",
      );
    }
    const allowed = new Set([
      "colors",
      "size",
      "font",
      "disableTitleBorder",
      "disableCornerDecorations",
      "disableBackgroundGrid",
    ]);
    for (const key of Object.keys(custom)) {
      if (!allowed.has(key)) {
        throw new TypeError(
          `Unsupported field options.onAPIError.customizeDefaultErrorPage.${key}`,
        );
      }
    }
    if (custom.colors !== undefined) {
      validateStringRecord(
        custom.colors,
        new Set([
          "background",
          "foreground",
          "primary",
          "primaryForeground",
          "mutedForeground",
          "border",
          "destructive",
          "titleBorder",
          "titleColor",
          "gridColor",
          "cardBackground",
          "cornerBorder",
        ]),
        "options.onAPIError.customizeDefaultErrorPage.colors",
      );
    }
    if (custom.size !== undefined) {
      validateStringRecord(
        custom.size,
        new Set([
          "radiusSm",
          "radiusMd",
          "radiusLg",
          "textSm",
          "text2xl",
          "text4xl",
          "text6xl",
        ]),
        "options.onAPIError.customizeDefaultErrorPage.size",
      );
    }
    if (custom.font !== undefined) {
      validateStringRecord(
        custom.font,
        new Set(["defaultFamily", "monoFamily"]),
        "options.onAPIError.customizeDefaultErrorPage.font",
      );
    }
    for (const flag of [
      "disableTitleBorder",
      "disableCornerDecorations",
      "disableBackgroundGrid",
    ] as const) {
      if (custom[flag] !== undefined && typeof custom[flag] !== "boolean") {
        throw new TypeError(
          `options.onAPIError.customizeDefaultErrorPage.${flag} must be a boolean`,
        );
      }
    }
  }
}

function runtimeVerificationIdentifier(
  identifier: NormalizedVerificationIdentifier,
): unknown {
  if (identifier.mode === "plain") return "plain";
  if (identifier.mode === "hashed") return "hashed";
  const salt = identifier.salt;
  return {
    hash: async (value: string): Promise<string> =>
      createHash("sha256")
        .update(`${salt}:${value}`, "utf8")
        .digest("hex"),
  };
}

function runtimeVerificationStoreIdentifier(
  parsed: NormalizedVerificationStoreIdentifier,
  original: unknown,
): unknown {
  const hasOverrides =
    isPlainRecord(original) &&
    Object.prototype.hasOwnProperty.call(original, "default");
  if (!hasOverrides) {
    return runtimeVerificationIdentifier(parsed.default);
  }
  const overrides: Record<string, unknown> = {};
  for (const entry of parsed.overrides) {
    overrides[entry.prefix] = runtimeVerificationIdentifier(entry.identifier);
  }
  return {
    default: runtimeVerificationIdentifier(parsed.default),
    ...(parsed.overrides.length > 0 ? { overrides } : {}),
  };
}

export type GenerateIdFixture =
  | "text"
  | "uuid"
  | "serial"
  | { fixture: "deterministic"; prefix: string; start?: number }
  | { fixture: "prefixed"; prefix: string };

export function validateGenerateIdOption(
  options: Record<string, unknown>,
): GenerateIdFixture | undefined {
  const advanced = options.advanced;
  if (advanced === undefined) return undefined;
  if (!isPlainRecord(advanced)) {
    throw new TypeError("Profile options.advanced must be a plain object");
  }
  const database = advanced.database;
  if (database === undefined) return undefined;
  if (!isPlainRecord(database)) {
    throw new TypeError("Profile options.advanced.database must be a plain object");
  }
  const value = database.generateId;
  if (value === undefined) return undefined;
  if (typeof value === "string") {
    if (value === "text" || value === "uuid" || value === "serial") {
      return value;
    }
    throw new TypeError(
      "Profile options.advanced.database.generateId must be text, uuid, serial, or a supported fixture",
    );
  }
  if (!isPlainRecord(value)) {
    throw new TypeError(
      "Profile options.advanced.database.generateId must be a supported fixture",
    );
  }
  const allowed = new Set(["fixture", "prefix", "start"]);
  for (const key of Object.keys(value)) {
    if (!allowed.has(key)) {
      throw new TypeError(
        `Unsupported generateId fixture field ${key} at options.advanced.database.generateId`,
      );
    }
  }
  if (value.fixture !== "deterministic" && value.fixture !== "prefixed") {
    throw new TypeError(
      "Unsupported generateId fixture at options.advanced.database.generateId",
    );
  }
  if (typeof value.prefix !== "string" || value.prefix.length === 0) {
    throw new TypeError(
      "options.advanced.database.generateId.prefix must be a non-empty string",
    );
  }
  if (value.start !== undefined) {
    if (
      value.fixture !== "deterministic" ||
      typeof value.start !== "number" ||
      !Number.isInteger(value.start) ||
      value.start < 0
    ) {
      throw new TypeError(
        "options.advanced.database.generateId.start must be a non-negative integer for deterministic fixtures",
      );
    }
  }
  if (value.fixture === "deterministic") {
    return {
      fixture: "deterministic",
      prefix: value.prefix,
      ...(value.start !== undefined ? { start: value.start } : {}),
    };
  }
  return { fixture: "prefixed", prefix: value.prefix };
}

function base62(bytes: Uint8Array, length: number): string {
  const alphabet =
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
  let out = "";
  let index = 0;
  while (out.length < length) {
    if (index >= bytes.length) {
      throw new Error("Insufficient randomness for configured identifier");
    }
    const byte = bytes[index++]!;
    if (byte < 248) {
      out += alphabet[byte % 62];
    }
  }
  return out;
}

function configuredIdFunction(
  fixture: Exclude<GenerateIdFixture, "text" | "uuid" | "serial">,
): (input: { model?: string | undefined; size?: number | undefined }) => string {
  if (fixture.fixture === "prefixed") {
    return () => {
      const bytes = randomBytes(64);
      return `${fixture.prefix}${base62(bytes, 32)}`;
    };
  }
  const counters = new Map<string, number>();
  const start = fixture.start ?? 1;
  return ({ model }) => {
    const key = typeof model === "string" && model.length > 0 ? model : "unknown";
    const next = counters.get(key) ?? start;
    counters.set(key, next + 1);
    return `${fixture.prefix}${key}-${next}`;
  };
}

function cloneEffects(effects: unknown): ProfileEffects {
  if (!isPlainRecord(effects)) {
    throw new TypeError("Profile effects must be a plain object");
  }
  assertKnownKeys(effects, new Set(["hooks", "deliveries"]), "effects");
  const cloned: ProfileEffects = {};
  if (Object.prototype.hasOwnProperty.call(effects, "hooks")) {
    const hooks = effects.hooks;
    if (!Array.isArray(hooks)) {
      throw new TypeError("Profile effects.hooks must be an array");
    }
    cloned.hooks = hooks.map((hook, index) => {
      if (!isPlainRecord(hook)) {
        throw new TypeError(
          `Profile effects.hooks[${index}] must be a plain object`,
        );
      }
      const allowedHooks = new Set([
        "user.create.after",
        "verification.create.before",
        "verification.create.after",
        "verification.delete.before",
        "verification.delete.after",
        "verification.update.before",
        "verification.update.after",
        "emailVerification.before",
        "emailVerification.after",
        "onPasswordReset",
        "user.delete.before",
        "user.delete.after",
      ]);
      if (typeof hook.hook !== "string" || !allowedHooks.has(hook.hook)) {
        throw new TypeError(
          `Unsupported hook fixture at Profile effects.hooks[${index}]`,
        );
      }
      const supportsVeto =
        hook.hook === "verification.create.before" ||
        hook.hook === "verification.delete.before" ||
        hook.hook === "verification.update.before" ||
        hook.hook === "user.delete.before" ||
        hook.hook === "user.delete.after";
      const supportsData = hook.hook === "verification.update.before";
      assertKnownKeys(
        hook,
        supportsData
          ? new Set(["hook", "name", "vetoValue", "data"])
          : supportsVeto
            ? new Set(["hook", "name", "vetoValue"])
            : new Set(["hook", "name"]),
        `effects.hooks[${index}]`,
      );
      if (typeof hook.name !== "string" || hook.name.length === 0) {
        throw new TypeError(
          `Profile effects.hooks[${index}].name must be a non-empty string`,
        );
      }
      if (supportsVeto && hook.vetoValue !== undefined) {
        if (typeof hook.vetoValue !== "string" || hook.vetoValue.length === 0) {
          throw new TypeError(
            `Profile effects.hooks[${index}].vetoValue must be a non-empty string`,
          );
        }
      }
      if (supportsData && hook.data !== undefined) {
        if (!isPlainRecord(hook.data)) {
          throw new TypeError(
            `Profile effects.hooks[${index}].data must be a plain object`,
          );
        }
        const serialized = JSON.stringify(hook.data);
        if (serialized === undefined || serialized.length > 65_536) {
          throw new TypeError(
            `Profile effects.hooks[${index}].data must be JSON-serializable and <= 64 KiB`,
          );
        }
      }
      if (hook.hook === "user.create.after") {
        return { hook: "user.create.after", name: hook.name };
      }
      if (supportsData) {
        return {
          hook: "verification.update.before",
          name: hook.name,
          ...(hook.vetoValue !== undefined
            ? { vetoValue: hook.vetoValue as string }
            : {}),
          ...(hook.data !== undefined
            ? { data: hook.data as Record<string, unknown> }
            : {}),
        };
      }
      if (supportsVeto) {
        return {
          hook: hook.hook as
            | "verification.create.before"
            | "verification.delete.before"
            | "user.delete.before"
            | "user.delete.after",
          name: hook.name,
          ...(hook.vetoValue !== undefined
            ? { vetoValue: hook.vetoValue as string }
            : {}),
        };
      }
      return {
        hook: hook.hook as
          | "verification.create.after"
          | "verification.delete.after"
          | "verification.update.after"
          | "emailVerification.before"
          | "emailVerification.after"
          | "onPasswordReset",
        name: hook.name,
      };
    });
  }
  if (Object.prototype.hasOwnProperty.call(effects, "deliveries")) {
    const deliveries = effects.deliveries;
    if (!Array.isArray(deliveries)) {
      throw new TypeError("Profile effects.deliveries must be an array");
    }
    cloned.deliveries = deliveries.map((delivery, index) => {
      if (!isPlainRecord(delivery)) {
        throw new TypeError(
          `Profile effects.deliveries[${index}] must be a plain object`,
        );
      }
      if (
        delivery.delivery === "emailVerification" ||
        delivery.delivery === "changeEmailConfirmation" ||
        delivery.delivery === "resetPassword" ||
        delivery.delivery === "deleteAccountVerification"
      ) {
        assertKnownKeys(
          delivery,
          new Set(["delivery", "name", "channel", "template"]),
          `effects.deliveries[${index}]`,
        );
        if (typeof delivery.name !== "string" || delivery.name.length === 0) {
          throw new TypeError(
            `Profile effects.deliveries[${index}].name must be a non-empty string`,
          );
        }
        if (delivery.channel !== "email") {
          throw new TypeError(
            `Profile effects.deliveries[${index}].channel must be email`,
          );
        }
        if (delivery.template !== undefined) {
          if (
            typeof delivery.template !== "string" ||
            delivery.template.length === 0
          ) {
            throw new TypeError(
              `Profile effects.deliveries[${index}].template must be a non-empty string`,
            );
          }
        }
        return {
          delivery: delivery.delivery,
          name: delivery.name,
          channel: "email",
          ...(delivery.template !== undefined
            ? { template: delivery.template as string }
            : {}),
        };
      }
      if (delivery.delivery === "delivery") {
        assertKnownKeys(
          delivery,
          new Set(["delivery", "name", "channel", "template"]),
          `effects.deliveries[${index}]`,
        );
        if (typeof delivery.name !== "string" || delivery.name.length === 0) {
          throw new TypeError(
            `Profile effects.deliveries[${index}].name must be a non-empty string`,
          );
        }
        if (delivery.channel !== "email" && delivery.channel !== "sms") {
          throw new TypeError(
            `Profile effects.deliveries[${index}].channel must be email or sms`,
          );
        }
        if (
          typeof delivery.template !== "string" ||
          delivery.template.length === 0
        ) {
          throw new TypeError(
            `Profile effects.deliveries[${index}].template must be a non-empty string`,
          );
        }
        return {
          delivery: "delivery",
          name: delivery.name,
          channel: delivery.channel,
          template: delivery.template,
        };
      }
      throw new TypeError(
        `Unsupported delivery fixture at Profile effects.deliveries[${index}]`,
      );
    });
  }
  return cloned;
}

export function parseSyntheticKeys(
  value: unknown,
  label: string,
): SyntheticKeys {
  if (!isPlainRecord(value)) {
    throw new TypeError(`${label} keys must be a plain object`);
  }
  assertKnownKeys(
    value,
    new Set(["secret", "version", "previous", "legacySecret"]),
    `${label}.keys`,
  );
  if (typeof value.secret !== "string" || value.secret.length === 0) {
    throw new TypeError(`${label} keys.secret must be a non-empty string`);
  }
  const versioned = Object.prototype.hasOwnProperty.call(value, "version");
  const hasPrevious = Object.prototype.hasOwnProperty.call(value, "previous");
  const hasLegacy = Object.prototype.hasOwnProperty.call(value, "legacySecret");
  if ((hasPrevious || hasLegacy) && !versioned) {
    throw new TypeError(
      `${label} keys.version is required for versioned or legacy key rings`,
    );
  }
  let version: number | undefined;
  if (versioned) {
    if (
      typeof value.version !== "number" ||
      !Number.isSafeInteger(value.version) ||
      value.version < 0
    ) {
      throw new TypeError(
        `${label} keys.version must be a non-negative integer`,
      );
    }
    version = value.version;
  }
  const previous: SyntheticKeyEntry[] = [];
  const seen = new Set<number>();
  if (version !== undefined) seen.add(version);
  if (hasPrevious) {
    if (!Array.isArray(value.previous)) {
      throw new TypeError(`${label} keys.previous must be an array`);
    }
    value.previous.forEach((entry, index) => {
      const entryLabel = `${label}.keys.previous[${index}]`;
      if (!isPlainRecord(entry)) {
        throw new TypeError(`${entryLabel} must be a plain object`);
      }
      assertKnownKeys(entry, new Set(["version", "secret"]), entryLabel);
      if (
        typeof entry.version !== "number" ||
        !Number.isSafeInteger(entry.version) ||
        entry.version < 0
      ) {
        throw new TypeError(
          `${entryLabel}.version must be a non-negative integer`,
        );
      }
      if (seen.has(entry.version)) {
        throw new TypeError(
          `${label} keys versions must be unique`,
        );
      }
      seen.add(entry.version);
      if (typeof entry.secret !== "string" || entry.secret.length === 0) {
        throw new TypeError(
          `${entryLabel}.secret must be a non-empty string`,
        );
      }
      previous.push({ version: entry.version, secret: entry.secret });
    });
  }
  let legacySecret: string | undefined;
  if (hasLegacy) {
    if (
      typeof value.legacySecret !== "string" ||
      value.legacySecret.length === 0
    ) {
      throw new TypeError(
        `${label} keys.legacySecret must be a non-empty string`,
      );
    }
    legacySecret = value.legacySecret;
  }
  if (version === undefined) {
    return { secret: value.secret };
  }
  return {
    secret: value.secret,
    version,
    ...(previous.length > 0 ? { previous } : {}),
    ...(legacySecret !== undefined ? { legacySecret } : {}),
  };
}

function validateCoreFields(value: Record<string, unknown>, label: string): void {
  for (const field of ["id", "origin", "basePath", "schema"] as const) {
    if (typeof value[field] !== "string" || value[field].length === 0) {
      throw new TypeError(`${label} ${field} must be a non-empty string`);
    }
  }
  parseSyntheticKeys(value.keys, label);
}

const DELIVERY_ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;
const DELIVERY_NAME = /^[A-Za-z0-9_.-]+$/;
const DELIVERY_PLACEHOLDER = /^(?:url:)?[A-Za-z0-9_.-]+$/;

function hasControlCharacter(value: string, allowNewline = false): boolean {
  for (let index = 0; index < value.length; index++) {
    const code = value.charCodeAt(index);
    if (code === 0x7f) return true;
    if (code < 0x20 && !(allowNewline && code === 0x0a)) return true;
  }
  return false;
}

export function validateDeliveryTemplateText(
  value: unknown,
  label: string,
): string {
  if (typeof value !== "string" || value.length === 0) {
    throw new TypeError(`${label} must be a non-empty string`);
  }
  if (value.length > 16384) {
    throw new TypeError(`${label} is too large`);
  }
  if (hasControlCharacter(value, true)) {
    throw new TypeError(`${label} must not contain control characters`);
  }
  let index = 0;
  while (index < value.length) {
    const open = value.indexOf("{{", index);
    const close = value.indexOf("}}", index);
    if (close >= 0 && (open < 0 || close < open)) {
      throw new TypeError(`${label} has an unmatched closing placeholder`);
    }
    if (open < 0) break;
    const end = value.indexOf("}}", open + 2);
    if (end < 0) {
      throw new TypeError(`${label} has an unclosed placeholder`);
    }
    const name = value.slice(open + 2, end);
    if (!DELIVERY_PLACEHOLDER.test(name)) {
      throw new TypeError(`${label} has an invalid placeholder`);
    }
    index = end + 2;
  }
  return value;
}

function parseDeliveryProvider(
  value: unknown,
  label: string,
): ProfileDeliveryProvider {
  if (!isPlainRecord(value)) {
    throw new TypeError(`${label} must be a plain object`);
  }
  assertKnownKeys(
    value,
    new Set(["urlEnv", "tokenEnv", "timeoutMs", "maxResponseBytes"]),
    label,
  );
  if (typeof value.urlEnv !== "string" || !DELIVERY_ENV_NAME.test(value.urlEnv)) {
    throw new TypeError(`${label}.urlEnv must be an environment variable name`);
  }
  if (
    typeof value.tokenEnv !== "string" ||
    !DELIVERY_ENV_NAME.test(value.tokenEnv)
  ) {
    throw new TypeError(`${label}.tokenEnv must be an environment variable name`);
  }
  const provider: ProfileDeliveryProvider = {
    urlEnv: value.urlEnv,
    tokenEnv: value.tokenEnv,
  };
  if (value.timeoutMs !== undefined) {
    if (
      typeof value.timeoutMs !== "number" ||
      !Number.isInteger(value.timeoutMs) ||
      value.timeoutMs <= 0 ||
      value.timeoutMs > 60000
    ) {
      throw new TypeError(`${label}.timeoutMs must be between 1 and 60000`);
    }
    provider.timeoutMs = value.timeoutMs;
  }
  if (value.maxResponseBytes !== undefined) {
    if (
      typeof value.maxResponseBytes !== "number" ||
      !Number.isInteger(value.maxResponseBytes) ||
      value.maxResponseBytes <= 0 ||
      value.maxResponseBytes > 65536
    ) {
      throw new TypeError(
        `${label}.maxResponseBytes must be between 1 and 65536`,
      );
    }
    provider.maxResponseBytes = value.maxResponseBytes;
  }
  return provider;
}

export function parseDeliveryConfig(value: unknown): ProfileDeliveryConfig {
  if (!isPlainRecord(value)) {
    throw new TypeError("Profile delivery must be a plain object");
  }
  assertKnownKeys(
    value,
    new Set([
      "email",
      "sms",
      "templates",
      "allowPrivateIps",
      "trustRootsEnv",
    ]),
    "delivery",
  );
  const config: ProfileDeliveryConfig = { templates: [] };
  if (value.email !== undefined) {
    config.email = parseDeliveryProvider(value.email, "delivery.email");
  }
  if (value.sms !== undefined) {
    config.sms = parseDeliveryProvider(value.sms, "delivery.sms");
  }
  if (!Array.isArray(value.templates)) {
    throw new TypeError("Profile delivery.templates must be an array");
  }
  const seen = new Set<string>();
  config.templates = value.templates.map((template, index) => {
    const label = `delivery.templates[${index}]`;
    if (!isPlainRecord(template)) {
      throw new TypeError(`${label} must be a plain object`);
    }
    assertKnownKeys(
      template,
      new Set(["name", "channel", "body", "link"]),
      label,
    );
    if (
      typeof template.name !== "string" ||
      !DELIVERY_NAME.test(template.name) ||
      template.name.length > 128
    ) {
      throw new TypeError(`${label}.name is invalid`);
    }
    if (seen.has(template.name)) {
      throw new TypeError(`Duplicate delivery template ${template.name}`);
    }
    seen.add(template.name);
    if (template.channel !== "email" && template.channel !== "sms") {
      throw new TypeError(`${label}.channel must be email or sms`);
    }
    const body = validateDeliveryTemplateText(template.body, `${label}.body`);
    if (typeof template.link !== "string") {
      throw new TypeError(`${label}.link must be a string`);
    }
    const link =
      template.link.length === 0
        ? ""
        : validateDeliveryTemplateText(template.link, `${label}.link`);
    return {
      name: template.name,
      channel: template.channel,
      body,
      link,
    };
  });
  if (value.allowPrivateIps !== undefined) {
    if (typeof value.allowPrivateIps !== "boolean") {
      throw new TypeError("delivery.allowPrivateIps must be a boolean");
    }
    config.allowPrivateIps = value.allowPrivateIps;
  }
  if (value.trustRootsEnv !== undefined) {
    if (
      typeof value.trustRootsEnv !== "string" ||
      !DELIVERY_ENV_NAME.test(value.trustRootsEnv)
    ) {
      throw new TypeError(
        "delivery.trustRootsEnv must be an environment variable name",
      );
    }
    config.trustRootsEnv = value.trustRootsEnv;
  }
  const hasEmailTemplate = config.templates.some(
    (template) => template.channel === "email",
  );
  const hasSmsTemplate = config.templates.some(
    (template) => template.channel === "sms",
  );
  if (config.email !== undefined && !hasEmailTemplate) {
    throw new TypeError("delivery.email requires an email template");
  }
  if (config.sms !== undefined && !hasSmsTemplate) {
    throw new TypeError("delivery.sms requires an sms template");
  }
  if (config.email === undefined && hasEmailTemplate) {
    throw new TypeError("delivery email template requires delivery.email");
  }
  if (config.sms === undefined && hasSmsTemplate) {
    throw new TypeError("delivery sms template requires delivery.sms");
  }
  return config;
}

export function validateProfileDeliveryConsistency(profile: {
  delivery?: ProfileDeliveryConfig | undefined;
  effects?: ProfileEffects | undefined;
}): void {
  const deliveryFixtures = (profile.effects?.deliveries ?? []).filter(
    (fixture) => fixture.delivery === "delivery",
  );
  if (deliveryFixtures.length > 0 && profile.delivery === undefined) {
    throw new TypeError(
      "Profile delivery fixtures require a delivery configuration",
    );
  }
  for (const fixture of deliveryFixtures) {
    const template = profile.delivery?.templates.find(
      (entry) => entry.name === fixture.template,
    );
    if (!template) {
      throw new TypeError(
        `Profile delivery fixture template ${fixture.template} is not configured`,
      );
    }
    if (template.channel !== fixture.channel) {
      throw new TypeError(
        `Profile delivery fixture channel does not match template ${fixture.template}`,
      );
    }
  }
  if (profile.delivery === undefined) return;
  for (const fixture of profile.effects?.deliveries ?? []) {
    if (
      fixture.delivery !== "emailVerification" &&
      fixture.delivery !== "changeEmailConfirmation" &&
      fixture.delivery !== "resetPassword" &&
      fixture.delivery !== "deleteAccountVerification"
    ) {
      continue;
    }
    const templateName =
      fixture.template ??
      (fixture.delivery === "emailVerification"
        ? "email.verification"
        : fixture.delivery === "changeEmailConfirmation"
          ? "email.change_email_confirmation"
          : fixture.delivery === "deleteAccountVerification"
            ? "email.delete_account"
            : "email.reset_password");
    const template = profile.delivery.templates.find(
      (entry) => entry.name === templateName,
    );
    if (!template) {
      throw new TypeError(
        `Profile ${fixture.delivery} fixture template ${templateName} is not configured`,
      );
    }
    if (template.channel !== "email") {
      throw new TypeError(
        `Profile ${fixture.delivery} fixture template ${templateName} must be an email template`,
      );
    }
  }
}

function parseOAuthFieldMappings(
  value: unknown,
  label: string,
): ProfileOAuthFieldMapping[] {
  if (!Array.isArray(value)) {
    throw new TypeError(`${label} must be an array`);
  }
  return value.map((entry, index) => {
    const entryLabel = `${label}[${index}]`;
    if (!isPlainRecord(entry)) {
      throw new TypeError(`${entryLabel} must be a plain object`);
    }
    assertKnownKeys(entry, new Set(["source", "target"]), entryLabel);
    for (const key of ["source", "target"] as const) {
      const text = entry[key];
      if (
        typeof text !== "string" ||
        text.length === 0 ||
        text.length > 128 ||
        hasControlCharacter(text)
      ) {
        throw new TypeError(
          `${entryLabel}.${key} must be a bounded non-empty string`,
        );
      }
    }
    return { source: entry.source as string, target: entry.target as string };
  });
}

export function parseOAuthPopupConfig(
  value: unknown,
): ProfileOAuthPopupConfig {
  if (!isPlainRecord(value)) {
    throw new TypeError("Profile oauthPopup must be a plain object");
  }
  assertKnownKeys(value, new Set(["enabled"]), "oauthPopup");
  rejectCallbackValue(value, "oauthPopup");
  const config: ProfileOAuthPopupConfig = {};
  if (value.enabled !== undefined) {
    if (typeof value.enabled !== "boolean") {
      throw new TypeError("oauthPopup.enabled must be a boolean");
    }
    config.enabled = value.enabled;
  }
  return config;
}

export function parseBearerConfig(value: unknown): ProfileBearerConfig {
  if (!isPlainRecord(value)) {
    throw new TypeError("Profile bearer must be a plain object");
  }
  assertKnownKeys(value, new Set(["requireSignature"]), "bearer");
  rejectCallbackValue(value, "bearer");
  const config: ProfileBearerConfig = {};
  if (value.requireSignature !== undefined) {
    if (typeof value.requireSignature !== "boolean") {
      throw new TypeError("bearer.requireSignature must be a boolean");
    }
    config.requireSignature = value.requireSignature;
  }
  return config;
}

export function parseExpoConfig(value: unknown): ProfileExpoConfig {
  if (!isPlainRecord(value)) {
    throw new TypeError("Profile expo must be a plain object");
  }
  assertKnownKeys(value, new Set(["disableOriginOverride"]), "expo");
  rejectCallbackValue(value, "expo");
  const config: ProfileExpoConfig = {};
  if (value.disableOriginOverride !== undefined) {
    if (typeof value.disableOriginOverride !== "boolean") {
      throw new TypeError("expo.disableOriginOverride must be a boolean");
    }
    config.disableOriginOverride = value.disableOriginOverride;
  }
  return config;
}

export function parseElectronConfig(value: unknown): ProfileElectronConfig {
  if (!isPlainRecord(value)) {
    throw new TypeError("Profile electron must be a plain object");
  }
  assertKnownKeys(
    value,
    new Set([
      "codeExpiresIn",
      "redirectCookieExpiresIn",
      "cookiePrefix",
      "clientID",
    ]),
    "electron",
  );
  rejectCallbackValue(value, "electron");
  const config: ProfileElectronConfig = {};
  if (value.codeExpiresIn !== undefined) {
    const codeExpiresIn = profilePositiveIntegerValue(
      value.codeExpiresIn,
      "electron.codeExpiresIn",
    );
    if (codeExpiresIn <= 0) {
      throw new TypeError("electron.codeExpiresIn must be a positive integer");
    }
    if (codeExpiresIn > 34_560_000) {
      throw new TypeError("electron.codeExpiresIn exceeds the cookie limit");
    }
    config.codeExpiresIn = codeExpiresIn;
  }
  if (value.redirectCookieExpiresIn !== undefined) {
    const redirectCookieExpiresIn = profileNonNegativeInteger(
      value.redirectCookieExpiresIn,
      "electron.redirectCookieExpiresIn",
    );
    if (redirectCookieExpiresIn > 34_560_000) {
      throw new TypeError(
        "electron.redirectCookieExpiresIn exceeds the cookie limit",
      );
    }
    config.redirectCookieExpiresIn = redirectCookieExpiresIn;
  }
  if (value.cookiePrefix !== undefined) {
    const cookiePrefix = profileOptionText(
      value.cookiePrefix,
      "electron.cookiePrefix",
      128,
    );
    if (
      cookiePrefix.length === 0 ||
      /[;,=\s\u0000-\u001f\u007f]/.test(cookiePrefix)
    ) {
      throw new TypeError("electron.cookiePrefix must be a cookie name token");
    }
    config.cookiePrefix = cookiePrefix;
  }
  if (value.clientID !== undefined) {
    const clientID = profileOptionText(
      value.clientID,
      "electron.clientID",
      128,
    );
    if (
      clientID.length === 0 ||
      /[;,=\s\u0000-\u001f\u007f]/.test(clientID)
    ) {
      throw new TypeError("electron.clientID must be a cookie name token");
    }
    config.clientID = clientID;
  }
  return config;
}

const STRIPE_PRORATION_BEHAVIORS = new Set([
  "create_prorations",
  "always_invoice",
  "none",
]);

const STRIPE_AUTHORIZE_MODES = new Set<ProfileStripeAuthorizeMode>([
  "none",
  "org_owner_admin",
  "org_owner",
  "org_member",
  "allow_all",
  "deny_all",
]);

function parseStripeEffectList(value: unknown, label: string): string[] {
  if (!Array.isArray(value)) {
    throw new TypeError(`${label} must be an array of strings`);
  }
  return value.map((item, idx) =>
    profileOptionText(item, `${label}[${idx}]`, 128),
  );
}

function parseStripePlanConfig(
  value: unknown,
  label: string,
): ProfileStripePlanConfig {
  if (!isPlainRecord(value)) {
    throw new TypeError(`${label} must be a plain object`);
  }
  assertKnownKeys(
    value,
    new Set([
      "name",
      "priceId",
      "lookupKey",
      "annualDiscountPriceId",
      "annualDiscountLookupKey",
      "limits",
      "group",
      "seatPriceId",
      "prorationBehavior",
      "lineItems",
      "freeTrial",
    ]),
    label,
  );
  rejectCallbackValue(value, label);
  const name = profileOptionText(value.name, `${label}.name`, 128);
  if (!name) throw new TypeError(`${label}.name must not be empty`);
  const plan: ProfileStripePlanConfig = { name };
  if (value.priceId !== undefined) {
    plan.priceId = profileOptionText(value.priceId, `${label}.priceId`, 256);
  }
  if (value.lookupKey !== undefined) {
    plan.lookupKey = profileOptionText(
      value.lookupKey,
      `${label}.lookupKey`,
      256,
    );
  }
  if (value.annualDiscountPriceId !== undefined) {
    plan.annualDiscountPriceId = profileOptionText(
      value.annualDiscountPriceId,
      `${label}.annualDiscountPriceId`,
      256,
    );
  }
  if (value.annualDiscountLookupKey !== undefined) {
    plan.annualDiscountLookupKey = profileOptionText(
      value.annualDiscountLookupKey,
      `${label}.annualDiscountLookupKey`,
      256,
    );
  }
  if (value.limits !== undefined) {
    if (!isPlainRecord(value.limits)) {
      throw new TypeError(`${label}.limits must be a plain object`);
    }
    plan.limits = structuredClone(value.limits);
  }
  if (value.group !== undefined) {
    plan.group = profileOptionText(value.group, `${label}.group`, 128);
  }
  if (value.seatPriceId !== undefined) {
    plan.seatPriceId = profileOptionText(
      value.seatPriceId,
      `${label}.seatPriceId`,
      256,
    );
  }
  if (value.prorationBehavior !== undefined) {
    if (
      typeof value.prorationBehavior !== "string" ||
      !STRIPE_PRORATION_BEHAVIORS.has(value.prorationBehavior)
    ) {
      throw new TypeError(`${label}.prorationBehavior is invalid`);
    }
    plan.prorationBehavior = value.prorationBehavior as
      | "create_prorations"
      | "always_invoice"
      | "none";
  }
  if (value.lineItems !== undefined) {
    if (!Array.isArray(value.lineItems)) {
      throw new TypeError(`${label}.lineItems must be an array`);
    }
    plan.lineItems = value.lineItems.map((item, idx) => {
      if (!isPlainRecord(item)) {
        throw new TypeError(`${label}.lineItems[${idx}] must be a plain object`);
      }
      assertKnownKeys(
        item,
        new Set(["price", "quantity"]),
        `${label}.lineItems[${idx}]`,
      );
      const price = profileOptionText(
        item.price,
        `${label}.lineItems[${idx}].price`,
        256,
      );
      if (!price) {
        throw new TypeError(`${label}.lineItems[${idx}].price must not be empty`);
      }
      const lineItem: ProfileStripePlanLineItem = { price };
      if (item.quantity !== undefined) {
        lineItem.quantity = profilePositiveIntegerValue(
          item.quantity,
          `${label}.lineItems[${idx}].quantity`,
        );
      }
      return lineItem;
    });
  }
  if (value.freeTrial !== undefined) {
    if (!isPlainRecord(value.freeTrial)) {
      throw new TypeError(`${label}.freeTrial must be a plain object`);
    }
    assertKnownKeys(
      value.freeTrial,
      new Set([
        "days",
        "onTrialStartEffects",
        "onTrialEndEffects",
        "onTrialExpiredEffects",
      ]),
      `${label}.freeTrial`,
    );
    const days = profilePositiveIntegerValue(
      value.freeTrial.days,
      `${label}.freeTrial.days`,
    );
    const freeTrial: NonNullable<ProfileStripePlanConfig["freeTrial"]> = {
      days,
    };
    if (value.freeTrial.onTrialStartEffects !== undefined) {
      freeTrial.onTrialStartEffects = parseStripeEffectList(
        value.freeTrial.onTrialStartEffects,
        `${label}.freeTrial.onTrialStartEffects`,
      );
    }
    if (value.freeTrial.onTrialEndEffects !== undefined) {
      freeTrial.onTrialEndEffects = parseStripeEffectList(
        value.freeTrial.onTrialEndEffects,
        `${label}.freeTrial.onTrialEndEffects`,
      );
    }
    if (value.freeTrial.onTrialExpiredEffects !== undefined) {
      freeTrial.onTrialExpiredEffects = parseStripeEffectList(
        value.freeTrial.onTrialExpiredEffects,
        `${label}.freeTrial.onTrialExpiredEffects`,
      );
    }
    plan.freeTrial = freeTrial;
  }
  return plan;
}

export function parseStripeConfig(value: unknown): ProfileStripeConfig {
  if (!isPlainRecord(value)) {
    throw new TypeError("Profile stripe must be a plain object");
  }
  assertKnownKeys(
    value,
    new Set([
      "apiKeyEnv",
      "webhookSecretEnv",
      "apiBaseUrlEnv",
      "trustRootsEnv",
      "allowPrivateIps",
      "webhookToleranceSeconds",
      "createCustomerOnSignUp",
      "organization",
      "subscription",
      "onCustomerCreateEffects",
      "onEventEffects",
      "schema",
    ]),
    "stripe",
  );
  rejectCallbackValue(value, "stripe");
  const apiKeyEnv = profileOptionText(value.apiKeyEnv, "stripe.apiKeyEnv", 128);
  const webhookSecretEnv = profileOptionText(
    value.webhookSecretEnv,
    "stripe.webhookSecretEnv",
    128,
  );
  if (!apiKeyEnv) throw new TypeError("stripe.apiKeyEnv must not be empty");
  if (!webhookSecretEnv) {
    throw new TypeError("stripe.webhookSecretEnv must not be empty");
  }
  const config: ProfileStripeConfig = {
    apiKeyEnv,
    webhookSecretEnv,
  };
  if (value.apiBaseUrlEnv !== undefined) {
    config.apiBaseUrlEnv = profileOptionText(
      value.apiBaseUrlEnv,
      "stripe.apiBaseUrlEnv",
      128,
    );
  }
  if (value.trustRootsEnv !== undefined) {
    config.trustRootsEnv = profileOptionText(
      value.trustRootsEnv,
      "stripe.trustRootsEnv",
      128,
    );
  }
  if (value.allowPrivateIps !== undefined) {
    if (typeof value.allowPrivateIps !== "boolean") {
      throw new TypeError("stripe.allowPrivateIps must be a boolean");
    }
    config.allowPrivateIps = value.allowPrivateIps;
  }
  if (value.webhookToleranceSeconds !== undefined) {
    const tol = profileNonNegativeInteger(
      value.webhookToleranceSeconds,
      "stripe.webhookToleranceSeconds",
    );
    if (tol > 86_400) {
      throw new TypeError(
        "stripe.webhookToleranceSeconds must be at most 86400",
      );
    }
    config.webhookToleranceSeconds = tol;
  }
  if (value.createCustomerOnSignUp !== undefined) {
    if (typeof value.createCustomerOnSignUp !== "boolean") {
      throw new TypeError("stripe.createCustomerOnSignUp must be a boolean");
    }
    config.createCustomerOnSignUp = value.createCustomerOnSignUp;
  }
  if (value.organization !== undefined) {
    if (!isPlainRecord(value.organization)) {
      throw new TypeError("stripe.organization must be a plain object");
    }
    assertKnownKeys(
      value.organization,
      new Set(["enabled", "onCustomerCreateEffects"]),
      "stripe.organization",
    );
    if (typeof value.organization.enabled !== "boolean") {
      throw new TypeError("stripe.organization.enabled must be a boolean");
    }
    config.organization = {
      enabled: value.organization.enabled,
      ...(value.organization.onCustomerCreateEffects !== undefined
        ? {
            onCustomerCreateEffects: parseStripeEffectList(
              value.organization.onCustomerCreateEffects,
              "stripe.organization.onCustomerCreateEffects",
            ),
          }
        : {}),
    };
  }
  if (value.subscription !== undefined) {
    if (!isPlainRecord(value.subscription)) {
      throw new TypeError("stripe.subscription must be a plain object");
    }
    assertKnownKeys(
      value.subscription,
      new Set([
        "enabled",
        "requireEmailVerification",
        "authorizeReferenceMode",
        "plans",
        "onSubscriptionCompleteEffects",
        "onSubscriptionCreatedEffects",
        "onSubscriptionUpdateEffects",
        "onSubscriptionCancelEffects",
        "onSubscriptionDeletedEffects",
      ]),
      "stripe.subscription",
    );
    if (typeof value.subscription.enabled !== "boolean") {
      throw new TypeError("stripe.subscription.enabled must be a boolean");
    }
    const sub: NonNullable<ProfileStripeConfig["subscription"]> = {
      enabled: value.subscription.enabled,
    };
    if (value.subscription.requireEmailVerification !== undefined) {
      if (typeof value.subscription.requireEmailVerification !== "boolean") {
        throw new TypeError(
          "stripe.subscription.requireEmailVerification must be a boolean",
        );
      }
      sub.requireEmailVerification = value.subscription.requireEmailVerification;
    }
    if (value.subscription.authorizeReferenceMode !== undefined) {
      if (
        typeof value.subscription.authorizeReferenceMode !== "string" ||
        !STRIPE_AUTHORIZE_MODES.has(
          value.subscription.authorizeReferenceMode as ProfileStripeAuthorizeMode,
        )
      ) {
        throw new TypeError(
          "stripe.subscription.authorizeReferenceMode is invalid",
        );
      }
      sub.authorizeReferenceMode = value.subscription
        .authorizeReferenceMode as ProfileStripeAuthorizeMode;
    }
    if (value.subscription.plans !== undefined) {
      if (!Array.isArray(value.subscription.plans)) {
        throw new TypeError("stripe.subscription.plans must be an array");
      }
      sub.plans = value.subscription.plans.map((p, idx) =>
        parseStripePlanConfig(p, `stripe.subscription.plans[${idx}]`),
      );
    }
    if (value.subscription.onSubscriptionCompleteEffects !== undefined) {
      sub.onSubscriptionCompleteEffects = parseStripeEffectList(
        value.subscription.onSubscriptionCompleteEffects,
        "stripe.subscription.onSubscriptionCompleteEffects",
      );
    }
    if (value.subscription.onSubscriptionCreatedEffects !== undefined) {
      sub.onSubscriptionCreatedEffects = parseStripeEffectList(
        value.subscription.onSubscriptionCreatedEffects,
        "stripe.subscription.onSubscriptionCreatedEffects",
      );
    }
    if (value.subscription.onSubscriptionUpdateEffects !== undefined) {
      sub.onSubscriptionUpdateEffects = parseStripeEffectList(
        value.subscription.onSubscriptionUpdateEffects,
        "stripe.subscription.onSubscriptionUpdateEffects",
      );
    }
    if (value.subscription.onSubscriptionCancelEffects !== undefined) {
      sub.onSubscriptionCancelEffects = parseStripeEffectList(
        value.subscription.onSubscriptionCancelEffects,
        "stripe.subscription.onSubscriptionCancelEffects",
      );
    }
    if (value.subscription.onSubscriptionDeletedEffects !== undefined) {
      sub.onSubscriptionDeletedEffects = parseStripeEffectList(
        value.subscription.onSubscriptionDeletedEffects,
        "stripe.subscription.onSubscriptionDeletedEffects",
      );
    }
    config.subscription = sub;
  }
  if (value.onCustomerCreateEffects !== undefined) {
    config.onCustomerCreateEffects = parseStripeEffectList(
      value.onCustomerCreateEffects,
      "stripe.onCustomerCreateEffects",
    );
  }
  if (value.onEventEffects !== undefined) {
    config.onEventEffects = parseStripeEffectList(
      value.onEventEffects,
      "stripe.onEventEffects",
    );
  }
  if (value.schema !== undefined) {
    if (!isPlainRecord(value.schema)) {
      throw new TypeError("stripe.schema must be a plain object");
    }
    assertKnownKeys(
      value.schema,
      new Set(["subscription", "user", "organization"]),
      "stripe.schema",
    );
    const schema: ProfileStripeSchemaConfig = {};
    const subscriptionFields = new Set([
      "plan",
      "referenceId",
      "stripeCustomerId",
      "stripeSubscriptionId",
      "status",
      "periodStart",
      "periodEnd",
      "cancelAtPeriodEnd",
      "cancelAt",
      "canceledAt",
      "endedAt",
      "seats",
      "trialStart",
      "trialEnd",
      "billingInterval",
      "stripeScheduleId",
    ]);
    if (value.schema.subscription !== undefined) {
      if (!isPlainRecord(value.schema.subscription)) {
        throw new TypeError("stripe.schema.subscription must be a plain object");
      }
      assertKnownKeys(
        value.schema.subscription,
        new Set(["modelName", "fields"]),
        "stripe.schema.subscription",
      );
      const subSchema: { modelName?: string; fields?: Record<string, string> } =
        {};
      if (value.schema.subscription.modelName !== undefined) {
        if (
          typeof value.schema.subscription.modelName !== "string" ||
          !API_KEY_COLUMN_NAME.test(value.schema.subscription.modelName)
        ) {
          throw new TypeError(
            "stripe.schema.subscription.modelName must be a valid table name",
          );
        }
        subSchema.modelName = value.schema.subscription.modelName;
      }
      if (value.schema.subscription.fields !== undefined) {
        if (!isPlainRecord(value.schema.subscription.fields)) {
          throw new TypeError(
            "stripe.schema.subscription.fields must be a plain object",
          );
        }
        const fields: Record<string, string> = {};
        for (const [canonical, column] of Object.entries(
          value.schema.subscription.fields,
        )) {
          if (!subscriptionFields.has(canonical)) {
            throw new TypeError(
              `stripe.schema.subscription.fields.${canonical} is not a subscription field`,
            );
          }
          if (typeof column !== "string" || !API_KEY_COLUMN_NAME.test(column)) {
            throw new TypeError(
              `stripe.schema.subscription.fields.${canonical} must be a column name`,
            );
          }
          fields[canonical] = column;
        }
        if (Object.keys(fields).length > 0) {
          subSchema.fields = fields;
        }
      }
      schema.subscription = subSchema;
    }
    for (const modelKey of ["user", "organization"] as const) {
      const modelVal = value.schema[modelKey];
      if (modelVal !== undefined) {
        if (!isPlainRecord(modelVal)) {
          throw new TypeError(`stripe.schema.${modelKey} must be a plain object`);
        }
        assertKnownKeys(
          modelVal,
          new Set(["fields"]),
          `stripe.schema.${modelKey}`,
        );
        const modelSchema: { fields?: { stripeCustomerId?: string } } = {};
        if (modelVal.fields !== undefined) {
          if (!isPlainRecord(modelVal.fields)) {
            throw new TypeError(
              `stripe.schema.${modelKey}.fields must be a plain object`,
            );
          }
          assertKnownKeys(
            modelVal.fields,
            new Set(["stripeCustomerId"]),
            `stripe.schema.${modelKey}.fields`,
          );
          if (modelVal.fields.stripeCustomerId !== undefined) {
            if (
              typeof modelVal.fields.stripeCustomerId !== "string" ||
              !API_KEY_COLUMN_NAME.test(modelVal.fields.stripeCustomerId)
            ) {
              throw new TypeError(
                `stripe.schema.${modelKey}.fields.stripeCustomerId must be a column name`,
              );
            }
            modelSchema.fields = {
              stripeCustomerId: modelVal.fields.stripeCustomerId,
            };
          }
        }
        schema[modelKey] = modelSchema;
      }
    }
    config.schema = schema;
  }
  return config;
}

const I18N_DETECTION_STRATEGIES = new Set<ProfileI18nDetection>([
  "header",
  "cookie",
  "session",
  "callback",
]);

const OPEN_API_THEMES = new Set<ProfileOpenApiTheme>([
  "alternate",
  "default",
  "moon",
  "purple",
  "solarized",
  "bluePlanet",
  "saturn",
  "kepler",
  "mars",
  "deepSpace",
  "laserwave",
  "none",
]);

const I18N_LOCALE_TOKEN = /^[A-Za-z0-9_-]{1,64}$/;
const I18N_CODE_TOKEN = /^[A-Za-z0-9_.:-]{1,128}$/;
const I18N_COOKIE_TOKEN = /^[^\x00-\x20\x7f;=]{1,128}$/;
const I18N_HEADER_TOKEN = /^[A-Za-z0-9-]{1,128}$/;
const I18N_FIELD_TOKEN = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/;
const OPEN_API_NONCE_TOKEN = /^[^\x00-\x20\x7f"'<>\\`]{1,256}$/;

export function parseI18nConfig(value: unknown): ProfileI18nConfig {
  if (!isPlainRecord(value)) {
    throw new TypeError("Profile i18n must be a plain object");
  }
  assertKnownKeys(
    value,
    new Set([
      "translations",
      "defaultLocale",
      "detection",
      "localeCookie",
      "userLocaleField",
      "callback",
    ]),
    "i18n",
  );
  rejectCallbackValue(value, "i18n");
  if (!isPlainRecord(value.translations)) {
    throw new TypeError("i18n.translations must be a plain object");
  }
  const localeEntries = Object.entries(value.translations);
  if (localeEntries.length === 0) {
    throw new TypeError(
      "i18n plugin: translations object is empty. At least one locale must be provided.",
    );
  }
  const translations: Record<string, Record<string, string>> = {};
  for (const [locale, dict] of localeEntries) {
    if (!I18N_LOCALE_TOKEN.test(locale)) {
      throw new TypeError(`i18n.translations locale "${locale}" is invalid`);
    }
    if (!isPlainRecord(dict)) {
      throw new TypeError(
        `i18n.translations.${locale} must be a plain object`,
      );
    }
    const parsedDict: Record<string, string> = {};
    for (const [code, message] of Object.entries(dict)) {
      if (!I18N_CODE_TOKEN.test(code)) {
        throw new TypeError(
          `i18n.translations.${locale}.${code} error code is invalid`,
        );
      }
      if (
        typeof message !== "string" ||
        message.length > 4096 ||
        /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(message)
      ) {
        throw new TypeError(
          `i18n.translations.${locale}.${code} must be a bounded printable string`,
        );
      }
      parsedDict[code] = message;
    }
    translations[locale] = parsedDict;
  }
  const result: ProfileI18nConfig = { translations };
  if (value.defaultLocale !== undefined) {
    if (
      typeof value.defaultLocale !== "string" ||
      !I18N_LOCALE_TOKEN.test(value.defaultLocale)
    ) {
      throw new TypeError("i18n.defaultLocale must be a valid locale token");
    }
    result.defaultLocale = value.defaultLocale;
  }
  if (value.detection !== undefined) {
    if (!Array.isArray(value.detection)) {
      throw new TypeError("i18n.detection must be an array");
    }
    const detection: ProfileI18nDetection[] = [];
    for (const strategy of value.detection) {
      if (
        typeof strategy !== "string" ||
        !I18N_DETECTION_STRATEGIES.has(strategy as ProfileI18nDetection)
      ) {
        throw new TypeError(
          `i18n.detection contains unsupported strategy "${String(strategy)}"`,
        );
      }
      detection.push(strategy as ProfileI18nDetection);
    }
    result.detection = detection;
  }
  if (value.localeCookie !== undefined) {
    if (
      typeof value.localeCookie !== "string" ||
      !I18N_COOKIE_TOKEN.test(value.localeCookie)
    ) {
      throw new TypeError("i18n.localeCookie must be a valid cookie name");
    }
    result.localeCookie = value.localeCookie;
  }
  if (value.userLocaleField !== undefined) {
    if (
      typeof value.userLocaleField !== "string" ||
      !I18N_FIELD_TOKEN.test(value.userLocaleField)
    ) {
      throw new TypeError(
        "i18n.userLocaleField must be a valid identifier",
      );
    }
    result.userLocaleField = value.userLocaleField;
  }
  if (value.callback !== undefined) {
    if (!isPlainRecord(value.callback)) {
      throw new TypeError("i18n.callback must be a plain object");
    }
    rejectCallbackValue(value.callback, "i18n.callback");
    const kind = value.callback.kind;
    if (kind === "header") {
      assertKnownKeys(value.callback, new Set(["kind", "name"]), "i18n.callback");
      if (
        typeof value.callback.name !== "string" ||
        !I18N_HEADER_TOKEN.test(value.callback.name)
      ) {
        throw new TypeError(
          "i18n.callback.name must be a valid HTTP header name",
        );
      }
      result.callback = { kind: "header", name: value.callback.name };
    } else if (kind === "query") {
      assertKnownKeys(value.callback, new Set(["kind", "name"]), "i18n.callback");
      if (
        typeof value.callback.name !== "string" ||
        !/^[A-Za-z0-9_.-]{1,128}$/.test(value.callback.name)
      ) {
        throw new TypeError(
          "i18n.callback.name must be a valid query parameter name",
        );
      }
      result.callback = { kind: "query", name: value.callback.name };
    } else if (kind === "fixed") {
      assertKnownKeys(
        value.callback,
        new Set(["kind", "locale"]),
        "i18n.callback",
      );
      if (
        typeof value.callback.locale !== "string" ||
        !I18N_LOCALE_TOKEN.test(value.callback.locale)
      ) {
        throw new TypeError(
          "i18n.callback.locale must be a valid locale token",
        );
      }
      result.callback = { kind: "fixed", locale: value.callback.locale };
    } else {
      throw new TypeError(
        `i18n.callback.kind must be "header", "query", or "fixed"`,
      );
    }
  }
  return result;
}

export function parseOpenApiConfig(value: unknown): ProfileOpenApiConfig {
  if (!isPlainRecord(value)) {
    throw new TypeError("Profile openApi must be a plain object");
  }
  assertKnownKeys(
    value,
    new Set(["path", "disableDefaultReference", "theme", "nonce"]),
    "openApi",
  );
  rejectCallbackValue(value, "openApi");
  const result: ProfileOpenApiConfig = {};
  if (value.path !== undefined) {
    if (
      typeof value.path !== "string" ||
      !value.path.startsWith("/") ||
      value.path.length > 256 ||
      /[\x00-\x20\x7f?#]/.test(value.path) ||
      value.path === "/open-api/generate-schema"
    ) {
      throw new TypeError(
        "openApi.path must be a valid route path starting with '/'",
      );
    }
    result.path = value.path;
  }
  if (value.disableDefaultReference !== undefined) {
    if (typeof value.disableDefaultReference !== "boolean") {
      throw new TypeError("openApi.disableDefaultReference must be a boolean");
    }
    result.disableDefaultReference = value.disableDefaultReference;
  }
  if (value.theme !== undefined) {
    if (
      typeof value.theme !== "string" ||
      !OPEN_API_THEMES.has(value.theme as ProfileOpenApiTheme)
    ) {
      throw new TypeError(
        `openApi.theme must be a supported Scalar theme`,
      );
    }
    result.theme = value.theme as ProfileOpenApiTheme;
  }
  if (value.nonce !== undefined) {
    if (
      typeof value.nonce !== "string" ||
      !OPEN_API_NONCE_TOKEN.test(value.nonce)
    ) {
      throw new TypeError(
        "openApi.nonce must be a safe non-empty CSP nonce token",
      );
    }
    result.nonce = value.nonce;
  }
  return result;
}

export function parseTestUtilsConfig(value: unknown): ProfileTestUtilsConfig {
  if (!isPlainRecord(value)) {
    throw new TypeError("Profile testUtils must be a plain object");
  }
  assertKnownKeys(value, new Set(["captureOTP"]), "testUtils");
  rejectCallbackValue(value, "testUtils");
  const result: ProfileTestUtilsConfig = {};
  if (value.captureOTP !== undefined) {
    if (typeof value.captureOTP !== "boolean") {
      throw new TypeError("testUtils.captureOTP must be a boolean");
    }
    result.captureOTP = value.captureOTP;
  }
  return result;
}

export function parseOneTimeTokenConfig(
  value: unknown,
): ProfileOneTimeTokenConfig {
  if (!isPlainRecord(value)) {
    throw new TypeError("Profile oneTimeToken must be a plain object");
  }
  assertKnownKeys(
    value,
    new Set([
      "expiresIn",
      "disableClientRequest",
      "disableSetSessionCookie",
      "setOttHeaderOnNewSession",
      "storeToken",
      "generateToken",
    ]),
    "oneTimeToken",
  );
  rejectCallbackValue(value, "oneTimeToken");
  const config: ProfileOneTimeTokenConfig = {};
  if (value.expiresIn !== undefined) {
    config.expiresIn = profileNonNegativeInteger(
      value.expiresIn,
      "oneTimeToken.expiresIn",
    );
  }
  for (const key of [
    "disableClientRequest",
    "disableSetSessionCookie",
    "setOttHeaderOnNewSession",
  ] as const) {
    if (value[key] !== undefined) {
      if (typeof value[key] !== "boolean") {
        throw new TypeError(`oneTimeToken.${key} must be a boolean`);
      }
      config[key] = value[key];
    }
  }
  if (value.storeToken !== undefined) {
    if (typeof value.storeToken !== "string") {
      throw new TypeError(
        "oneTimeToken.storeToken custom hasher callbacks are not supported",
      );
    }
    if (
      value.storeToken !== "plain" &&
      value.storeToken !== "hashed" &&
      value.storeToken !== "custom_hash"
    ) {
      throw new TypeError(
        "oneTimeToken.storeToken must be plain, hashed or custom_hash",
      );
    }
    config.storeToken = value.storeToken;
  }
  if (value.generateToken !== undefined) {
    if (!isPlainRecord(value.generateToken)) {
      throw new TypeError("oneTimeToken.generateToken must be a plain object");
    }
    assertKnownKeys(
      value.generateToken,
      new Set(["kind", "value"]),
      "oneTimeToken.generateToken",
    );
    const kind = value.generateToken.kind;
    if (
      kind !== "default" &&
      kind !== "fixed" &&
      kind !== "prefix" &&
      kind !== "suffix"
    ) {
      throw new TypeError("oneTimeToken.generateToken.kind is not supported");
    }
    let generatorValue: string | undefined;
    if (value.generateToken.value !== undefined) {
      generatorValue = profileOptionText(
        value.generateToken.value,
        "oneTimeToken.generateToken.value",
        1024,
      );
    }
    if (kind === "default") {
      if (generatorValue !== undefined && generatorValue.length > 0) {
        throw new TypeError(
          "oneTimeToken.generateToken.value must be empty for default kind",
        );
      }
    } else if (generatorValue === undefined || generatorValue.length === 0) {
      throw new TypeError(
        "oneTimeToken.generateToken.value is required for this kind",
      );
    }
    config.generateToken = {
      kind,
      ...(generatorValue !== undefined ? { value: generatorValue } : {}),
    };
  }
  return config;
}

export const PROFILE_API_KEY_FIELDS = [
  "configId",
  "name",
  "start",
  "referenceId",
  "prefix",
  "key",
  "refillInterval",
  "refillAmount",
  "lastRefillAt",
  "enabled",
  "rateLimitEnabled",
  "rateLimitTimeWindow",
  "rateLimitMax",
  "requestCount",
  "remaining",
  "lastRequest",
  "expiresAt",
  "createdAt",
  "updatedAt",
  "permissions",
  "metadata",
] as const;

const API_KEY_CONFIG_KEYS = [
  "configId",
  "apiKeyHeaders",
  "disableKeyHashing",
  "startingCharactersConfig",
  "defaultKeyLength",
  "defaultPrefix",
  "maximumPrefixLength",
  "minimumPrefixLength",
  "requireName",
  "maximumNameLength",
  "minimumNameLength",
  "enableMetadata",
  "keyExpiration",
  "rateLimit",
  "enableSessionForAPIKeys",
  "permissions",
  "keyGenerator",
  "references",
  "storage",
  "fallbackToDatabase",
  "deferUpdates",
  "customStorage",
  "customAPIKeyGetter",
  "customAPIKeyValidator",
  "customKeyGenerator",
] as const;

const API_KEY_SINGLE_KEYS = new Set<string>([
  ...API_KEY_CONFIG_KEYS,
  "configurations",
  "schema",
]);

const API_KEY_COLUMN_NAME = /^[A-Za-z_][A-Za-z0-9_]{0,62}$/;

function apiKeyBoundedString(
  value: unknown,
  label: string,
  maxLength: number,
  allowEmpty = false,
): string {
  if (
    typeof value !== "string" ||
    value.length > maxLength ||
    (!allowEmpty && value.length === 0) ||
    hasControlCharacter(value)
  ) {
    throw new TypeError(`${label} must be a bounded string`);
  }
  return value;
}

function apiKeyInteger(
  value: unknown,
  label: string,
  min: number,
  max: number,
): number {
  if (
    typeof value !== "number" ||
    !Number.isFinite(value) ||
    !Number.isInteger(value) ||
    value < min ||
    value > max
  ) {
    throw new TypeError(`${label} must be an integer between ${min} and ${max}`);
  }
  return value;
}

function parseApiKeyPermissionsRecord(
  value: unknown,
  label: string,
): Record<string, string[]> {
  if (!isPlainRecord(value)) {
    throw new TypeError(`${label} must be a plain object`);
  }
  const out: Record<string, string[]> = {};
  for (const [resource, rawActions] of Object.entries(value)) {
    if (
      resource.length === 0 ||
      resource.length > 128 ||
      hasControlCharacter(resource)
    ) {
      throw new TypeError(`${label} resource names must be bounded strings`);
    }
    if (!Array.isArray(rawActions)) {
      throw new TypeError(`${label}.${resource} must be an array of strings`);
    }
    const actions: string[] = [];
    for (const action of rawActions) {
      if (
        typeof action !== "string" ||
        action.length === 0 ||
        action.length > 128 ||
        hasControlCharacter(action)
      ) {
        throw new TypeError(`${label}.${resource} actions must be bounded strings`);
      }
      actions.push(action);
    }
    out[resource] = actions;
  }
  return out;
}

function parseApiKeyConfiguration(
  value: unknown,
  label: string,
  requireConfigId: boolean,
): ProfileApiKeyConfiguration {
  if (!isPlainRecord(value)) {
    throw new TypeError(`${label} must be a plain object`);
  }
  assertKnownKeys(value, new Set<string>(API_KEY_CONFIG_KEYS), label);
  rejectCallbackValue(value, label);
  for (const forbidden of [
    "customAPIKeyGetter",
    "customAPIKeyValidator",
    "customStorage",
  ] as const) {
    if (value[forbidden] !== undefined) {
      throw new TypeError(
        `${label}.${forbidden} callbacks are not supported; use typed profile fixtures`,
      );
    }
  }
  if (value.storage !== undefined) {
    if (value.storage !== "database") {
      throw new TypeError(
        `${label}.storage secondary-storage is not supported; only database storage is supported`,
      );
    }
  }
  for (const flag of ["fallbackToDatabase", "deferUpdates"] as const) {
    if (value[flag] !== undefined) {
      if (typeof value[flag] !== "boolean") {
        throw new TypeError(`${label}.${flag} must be a boolean`);
      }
      if (value[flag] === true) {
        throw new TypeError(`${label}.${flag} is not supported`);
      }
    }
  }
  const config: ProfileApiKeyConfiguration = {};
  if (value.configId !== undefined) {
    if (
      typeof value.configId !== "string" ||
      value.configId.length === 0 ||
      value.configId.length > 128 ||
      !/^[A-Za-z0-9_.-]+$/.test(value.configId)
    ) {
      throw new TypeError(`${label}.configId must be a bounded identifier`);
    }
    config.configId = value.configId;
  } else if (requireConfigId) {
    throw new TypeError(
      `${label}.configId is required for each api-key configuration`,
    );
  }
  if (value.apiKeyHeaders !== undefined) {
    if (typeof value.apiKeyHeaders === "string") {
      config.apiKeyHeaders = apiKeyBoundedString(
        value.apiKeyHeaders,
        `${label}.apiKeyHeaders`,
        256,
      );
    } else if (Array.isArray(value.apiKeyHeaders)) {
      if (value.apiKeyHeaders.length === 0 || value.apiKeyHeaders.length > 16) {
        throw new TypeError(`${label}.apiKeyHeaders must be a non-empty array`);
      }
      config.apiKeyHeaders = value.apiKeyHeaders.map((entry, index) =>
        apiKeyBoundedString(
          entry,
          `${label}.apiKeyHeaders[${index}]`,
          256,
        ),
      );
    } else {
      throw new TypeError(`${label}.apiKeyHeaders must be a string or array`);
    }
  }
  for (const key of [
    "disableKeyHashing",
    "requireName",
    "enableMetadata",
    "enableSessionForAPIKeys",
  ] as const) {
    if (value[key] !== undefined) {
      if (typeof value[key] !== "boolean") {
        throw new TypeError(`${label}.${key} must be a boolean`);
      }
      config[key] = value[key] as boolean;
    }
  }
  if (value.defaultKeyLength !== undefined) {
    config.defaultKeyLength = apiKeyInteger(
      value.defaultKeyLength,
      `${label}.defaultKeyLength`,
      1,
      4096,
    );
  }
  if (value.defaultPrefix !== undefined) {
    config.defaultPrefix = apiKeyBoundedString(
      value.defaultPrefix,
      `${label}.defaultPrefix`,
      1024,
      true,
    );
  }
  for (const key of ["maximumPrefixLength", "maximumNameLength"] as const) {
    if (value[key] !== undefined) {
      config[key] = apiKeyInteger(value[key], `${label}.${key}`, 0, 1024);
    }
  }
  for (const key of ["minimumPrefixLength", "minimumNameLength"] as const) {
    if (value[key] !== undefined) {
      config[key] = apiKeyInteger(value[key], `${label}.${key}`, 0, 1024);
    }
  }
  if (value.startingCharactersConfig !== undefined) {
    if (!isPlainRecord(value.startingCharactersConfig)) {
      throw new TypeError(
        `${label}.startingCharactersConfig must be a plain object`,
      );
    }
    assertKnownKeys(
      value.startingCharactersConfig,
      new Set(["shouldStore", "charactersLength"]),
      `${label}.startingCharactersConfig`,
    );
    const starting: ProfileApiKeyStartingCharactersConfig = {};
    if (value.startingCharactersConfig.shouldStore !== undefined) {
      if (typeof value.startingCharactersConfig.shouldStore !== "boolean") {
        throw new TypeError(
          `${label}.startingCharactersConfig.shouldStore must be a boolean`,
        );
      }
      starting.shouldStore = value.startingCharactersConfig.shouldStore;
    }
    if (value.startingCharactersConfig.charactersLength !== undefined) {
      starting.charactersLength = apiKeyInteger(
        value.startingCharactersConfig.charactersLength,
        `${label}.startingCharactersConfig.charactersLength`,
        0,
        4096,
      );
    }
    config.startingCharactersConfig = starting;
  }
  if (value.keyExpiration !== undefined) {
    if (!isPlainRecord(value.keyExpiration)) {
      throw new TypeError(`${label}.keyExpiration must be a plain object`);
    }
    assertKnownKeys(
      value.keyExpiration,
      new Set([
        "defaultExpiresIn",
        "disableCustomExpiresTime",
        "maxExpiresIn",
        "minExpiresIn",
      ]),
      `${label}.keyExpiration`,
    );
    const expiration: ProfileApiKeyExpirationConfig = {};
    if (value.keyExpiration.defaultExpiresIn !== undefined) {
      if (value.keyExpiration.defaultExpiresIn === null) {
        expiration.defaultExpiresIn = null;
      } else {
        expiration.defaultExpiresIn = apiKeyInteger(
          value.keyExpiration.defaultExpiresIn,
          `${label}.keyExpiration.defaultExpiresIn`,
          1,
          315_576_000,
        );
      }
    }
    if (value.keyExpiration.disableCustomExpiresTime !== undefined) {
      if (typeof value.keyExpiration.disableCustomExpiresTime !== "boolean") {
        throw new TypeError(
          `${label}.keyExpiration.disableCustomExpiresTime must be a boolean`,
        );
      }
      expiration.disableCustomExpiresTime =
        value.keyExpiration.disableCustomExpiresTime;
    }
    for (const key of ["maxExpiresIn", "minExpiresIn"] as const) {
      if (value.keyExpiration[key] !== undefined) {
        expiration[key] = apiKeyInteger(
          value.keyExpiration[key],
          `${label}.keyExpiration.${key}`,
          1,
          36500,
        );
      }
    }
    config.keyExpiration = expiration;
  }
  if (value.rateLimit !== undefined) {
    if (!isPlainRecord(value.rateLimit)) {
      throw new TypeError(`${label}.rateLimit must be a plain object`);
    }
    assertKnownKeys(
      value.rateLimit,
      new Set(["enabled", "timeWindow", "maxRequests"]),
      `${label}.rateLimit`,
    );
    const rateLimit: ProfileApiKeyRateLimitConfig = {};
    if (value.rateLimit.enabled !== undefined) {
      if (typeof value.rateLimit.enabled !== "boolean") {
        throw new TypeError(`${label}.rateLimit.enabled must be a boolean`);
      }
      rateLimit.enabled = value.rateLimit.enabled;
    }
    if (value.rateLimit.timeWindow !== undefined) {
      rateLimit.timeWindow = apiKeyInteger(
        value.rateLimit.timeWindow,
        `${label}.rateLimit.timeWindow`,
        1,
        315_576_000_000,
      );
    }
    if (value.rateLimit.maxRequests !== undefined) {
      rateLimit.maxRequests = apiKeyInteger(
        value.rateLimit.maxRequests,
        `${label}.rateLimit.maxRequests`,
        0,
        1_000_000,
      );
    }
    config.rateLimit = rateLimit;
  }
  if (value.permissions !== undefined) {
    if (!isPlainRecord(value.permissions)) {
      throw new TypeError(`${label}.permissions must be a plain object`);
    }
    assertKnownKeys(
      value.permissions,
      new Set(["defaultPermissions"]),
      `${label}.permissions`,
    );
    if (value.permissions.defaultPermissions !== undefined) {
      config.permissions = {
        defaultPermissions: parseApiKeyPermissionsRecord(
          value.permissions.defaultPermissions,
          `${label}.permissions.defaultPermissions`,
        ),
      };
    }
  }
  if (
    value.keyGenerator !== undefined &&
    value.customKeyGenerator !== undefined
  ) {
    throw new TypeError(
      `${label} cannot set both keyGenerator and customKeyGenerator`,
    );
  }
  const generatorSpec =
    value.keyGenerator !== undefined
      ? value.keyGenerator
      : value.customKeyGenerator;
  if (generatorSpec !== undefined) {
    if (!isPlainRecord(generatorSpec)) {
      throw new TypeError(
        `${label}.keyGenerator must be a plain object typed generator; arbitrary customKeyGenerator callbacks are not supported`,
      );
    }
    assertKnownKeys(
      generatorSpec,
      new Set(["kind", "value"]),
      `${label}.keyGenerator`,
    );
    const kind = generatorSpec.kind;
    if (
      kind !== "default" &&
      kind !== "fixed" &&
      kind !== "prefix" &&
      kind !== "suffix"
    ) {
      throw new TypeError(`${label}.keyGenerator.kind is not supported`);
    }
    let generatorValue: string | undefined;
    if (generatorSpec.value !== undefined) {
      generatorValue = profileOptionText(
        generatorSpec.value,
        `${label}.keyGenerator.value`,
        1024,
      );
    }
    if (kind === "default") {
      if (generatorValue !== undefined && generatorValue.length > 0) {
        throw new TypeError(
          `${label}.keyGenerator.value must be empty for default kind`,
        );
      }
    } else if (generatorValue === undefined || generatorValue.length === 0) {
      throw new TypeError(
        `${label}.keyGenerator.value is required for this kind`,
      );
    }
    config.keyGenerator = {
      kind,
      ...(generatorValue !== undefined ? { value: generatorValue } : {}),
    };
  }
  if (value.references !== undefined) {
    if (value.references !== "user" && value.references !== "organization") {
      throw new TypeError(`${label}.references must be user or organization`);
    }
    config.references = value.references;
  }
  return config;
}

function parseApiKeySchemaConfig(value: unknown): ProfileApiKeySchemaConfig {
  if (!isPlainRecord(value)) {
    throw new TypeError("apiKey.schema must be a plain object");
  }
  assertKnownKeys(value, new Set(["apikey"]), "apiKey.schema");
  if (value.apikey === undefined) return {};
  if (!isPlainRecord(value.apikey)) {
    throw new TypeError("apiKey.schema.apikey must be a plain object");
  }
  assertKnownKeys(
    value.apikey,
    new Set(["modelName", "fields"]),
    "apiKey.schema.apikey",
  );
  const schema: ProfileApiKeySchemaConfig = { apikey: {} };
  if (value.apikey.modelName !== undefined) {
    if (
      typeof value.apikey.modelName !== "string" ||
      !API_KEY_COLUMN_NAME.test(value.apikey.modelName)
    ) {
      throw new TypeError(
        "apiKey.schema.apikey.modelName must be a valid table name",
      );
    }
    schema.apikey!.modelName = value.apikey.modelName;
  }
  if (value.apikey.fields !== undefined) {
    if (!isPlainRecord(value.apikey.fields)) {
      throw new TypeError("apiKey.schema.apikey.fields must be a plain object");
    }
    const fields: Record<string, string> = {};
    for (const [canonical, column] of Object.entries(value.apikey.fields)) {
      if (
        !(PROFILE_API_KEY_FIELDS as readonly string[]).includes(canonical)
      ) {
        throw new TypeError(
          `apiKey.schema.apikey.fields.${canonical} is not an api-key field`,
        );
      }
      if (
        typeof column !== "string" ||
        !API_KEY_COLUMN_NAME.test(column)
      ) {
        throw new TypeError(
          `apiKey.schema.apikey.fields.${canonical} must be a column name`,
        );
      }
      fields[canonical] = column;
    }
    if (Object.keys(fields).length > 0) {
      schema.apikey!.fields = fields;
    }
  }
  return schema;
}

export function parseApiKeyConfig(value: unknown): ProfileApiKeyConfig {
  if (!isPlainRecord(value)) {
    throw new TypeError("Profile apiKey must be a plain object");
  }
  assertKnownKeys(value, API_KEY_SINGLE_KEYS, "apiKey");
  rejectCallbackValue(value, "apiKey");
  const schema =
    value.schema !== undefined
      ? parseApiKeySchemaConfig(value.schema)
      : undefined;
  if (value.configurations !== undefined) {
    for (const key of Object.keys(value)) {
      if (key !== "configurations" && key !== "schema") {
        throw new TypeError(
          `apiKey cannot mix configurations with single-configuration option ${key}`,
        );
      }
    }
    if (!Array.isArray(value.configurations)) {
      throw new TypeError("apiKey.configurations must be an array");
    }
    if (value.configurations.length === 0) {
      throw new TypeError("apiKey.configurations must be a non-empty array");
    }
    const configurations = value.configurations.map((entry, index) =>
      parseApiKeyConfiguration(
        entry,
        `apiKey.configurations[${index}]`,
        true,
      ),
    );
    const ids = configurations.map((entry) => entry.configId!);
    if (new Set(ids).size !== ids.length) {
      throw new TypeError(
        "apiKey.configId must be unique for each api-key configuration",
      );
    }
    return {
      configurations,
      ...(schema !== undefined ? { schema } : {}),
    };
  }
  const singleValue: Record<string, unknown> = {};
  for (const [key, entry] of Object.entries(value)) {
    if (key !== "schema") singleValue[key] = entry;
  }
  const single = parseApiKeyConfiguration(singleValue, "apiKey", false);
  return {
    ...single,
    ...(schema !== undefined ? { schema } : {}),
  };
}

const PROFILE_JWT_ALGORITHMS = new Set([
  "EdDSA",
  "ES256",
  "ES512",
  "PS256",
  "RS256",
] as const);

const PROFILE_JWT_FIELDS = [
  "publicKey",
  "privateKey",
  "createdAt",
  "expiresAt",
  "alg",
  "crv",
] as const;

const PROFILE_JWT_SUBJECTS = new Set([
  "user.id",
  "user.email",
  "user.name",
  "session.token",
  "session.id",
  "session.userId",
]);

const PROFILE_JWT_TIME_STRING =
  /^(\+|\-)? ?(\d+|\d+\.\d+) ?(seconds?|secs?|s|minutes?|mins?|m|hours?|hrs?|h|days?|d|weeks?|w|months?|mo|years?|yrs?|y)(?: (ago|from now))?$/i;

function parseJwtKeyPairConfig(
  value: unknown,
  label: string,
): ProfileJwtKeyPairConfig {
  if (!isPlainRecord(value)) {
    throw new TypeError(`${label} must be a plain object`);
  }
  assertKnownKeys(value, new Set(["alg", "crv", "modulusLength"]), label);
  rejectCallbackValue(value, label);
  const alg = value.alg;
  if (
    typeof alg !== "string" ||
    !PROFILE_JWT_ALGORITHMS.has(alg as ProfileJwtAlgorithm)
  ) {
    throw new TypeError(`${label}.alg is not a supported JWT algorithm`);
  }
  const config: ProfileJwtKeyPairConfig = { alg: alg as ProfileJwtAlgorithm };
  if (value.crv !== undefined) {
    if (alg !== "EdDSA" || value.crv !== "Ed25519") {
      throw new TypeError(`${label}.crv must be Ed25519 for EdDSA only`);
    }
    config.crv = "Ed25519";
  }
  if (value.modulusLength !== undefined) {
    if (alg !== "PS256" && alg !== "RS256") {
      throw new TypeError(`${label}.modulusLength is only supported for RSA algorithms`);
    }
    if (
      typeof value.modulusLength !== "number" ||
      !Number.isInteger(value.modulusLength) ||
      value.modulusLength < 2048 ||
      value.modulusLength > 8192 ||
      value.modulusLength % 8 !== 0
    ) {
      throw new TypeError(
        `${label}.modulusLength must be an integer between 2048 and 8192 divisible by 8`,
      );
    }
    config.modulusLength = value.modulusLength;
  }
  return config;
}

function parseJwtSchemaConfig(value: unknown): ProfileJwtSchemaConfig {
  if (!isPlainRecord(value)) {
    throw new TypeError("jwt.schema must be a plain object");
  }
  assertKnownKeys(value, new Set(["jwks"]), "jwt.schema");
  if (value.jwks === undefined) return {};
  if (!isPlainRecord(value.jwks)) {
    throw new TypeError("jwt.schema.jwks must be a plain object");
  }
  assertKnownKeys(
    value.jwks,
    new Set(["modelName", "fields"]),
    "jwt.schema.jwks",
  );
  const schema: ProfileJwtSchemaConfig = { jwks: {} };
  if (value.jwks.modelName !== undefined) {
    if (
      typeof value.jwks.modelName !== "string" ||
      !API_KEY_COLUMN_NAME.test(value.jwks.modelName)
    ) {
      throw new TypeError("jwt.schema.jwks.modelName must be a valid table name");
    }
    schema.jwks!.modelName = value.jwks.modelName;
  }
  if (value.jwks.fields !== undefined) {
    if (!isPlainRecord(value.jwks.fields)) {
      throw new TypeError("jwt.schema.jwks.fields must be a plain object");
    }
    const fields: Record<string, string> = {};
    for (const [canonical, column] of Object.entries(value.jwks.fields)) {
      if (
        !(PROFILE_JWT_FIELDS as readonly string[]).includes(canonical)
      ) {
        throw new TypeError(
          `jwt.schema.jwks.fields.${canonical} is not a jwks field`,
        );
      }
      if (typeof column !== "string" || !API_KEY_COLUMN_NAME.test(column)) {
        throw new TypeError(
          `jwt.schema.jwks.fields.${canonical} must be a column name`,
        );
      }
      fields[canonical] = column;
    }
    if (Object.keys(fields).length > 0) {
      schema.jwks!.fields = fields;
    }
  }
  return schema;
}

const PASSKEY_SUPPORTED_ALGORITHM_IDS = [
  -8, -7, -36, -37, -38, -39, -257, -258, -259, -65535, -35,
] as const;

function parsePasskeyResolveUser(value: unknown): ProfilePasskeyResolveUser {
  if (!isPlainRecord(value)) {
    throw new TypeError("passkey.registration.resolveUser must be a plain object");
  }
  rejectCallbackValue(value, "passkey.registration.resolveUser");
  const kind = value.kind;
  if (kind === "fixed") {
    assertKnownKeys(
      value,
      new Set(["kind", "id", "name", "displayName"]),
      "passkey.registration.resolveUser",
    );
    const id = apiKeyBoundedString(value.id, "passkey.registration.resolveUser.id", 256);
    const name = apiKeyBoundedString(value.name, "passkey.registration.resolveUser.name", 256);
    const result: ProfilePasskeyResolveUser = { kind, id, name };
    if (value.displayName !== undefined) {
      result.displayName = apiKeyBoundedString(
        value.displayName,
        "passkey.registration.resolveUser.displayName",
        256,
      );
    }
    return result;
  }
  if (kind === "existing_email") {
    assertKnownKeys(
      value,
      new Set(["kind", "email"]),
      "passkey.registration.resolveUser",
    );
    return {
      kind,
      email: apiKeyBoundedString(
        value.email,
        "passkey.registration.resolveUser.email",
        512,
      ),
    };
  }
  if (kind === "existing_id") {
    assertKnownKeys(
      value,
      new Set(["kind", "id"]),
      "passkey.registration.resolveUser",
    );
    return {
      kind,
      id: apiKeyBoundedString(value.id, "passkey.registration.resolveUser.id", 256),
    };
  }
  throw new TypeError(
    "passkey.registration.resolveUser.kind must be fixed, existing_email or existing_id",
  );
}

function parsePasskeyAfterVerification(
  value: unknown,
  label: string,
): ProfilePasskeyAfterVerification {
  if (!isPlainRecord(value)) {
    throw new TypeError(`${label} must be a plain object`);
  }
  rejectCallbackValue(value, label);
  assertKnownKeys(
    value,
    new Set(["userId", "name", "createUser", "fail"]),
    label,
  );
  const parsed: ProfilePasskeyAfterVerification = {};
  if (value.userId !== undefined) {
    parsed.userId = apiKeyBoundedString(value.userId, `${label}.userId`, 256);
  }
  if (value.name !== undefined) {
    parsed.name = apiKeyBoundedString(value.name, `${label}.name`, 256);
  }
  if (value.fail !== undefined) {
    if (typeof value.fail !== "boolean") {
      throw new TypeError(`${label}.fail must be a boolean`);
    }
    parsed.fail = value.fail;
  }
  if (value.createUser !== undefined) {
    if (!isPlainRecord(value.createUser)) {
      throw new TypeError(`${label}.createUser must be a plain object`);
    }
    rejectCallbackValue(value.createUser, `${label}.createUser`);
    assertKnownKeys(
      value.createUser,
      new Set(["name", "email"]),
      `${label}.createUser`,
    );
    parsed.createUser = {
      name: apiKeyBoundedString(
        value.createUser.name,
        `${label}.createUser.name`,
        256,
      ),
      email: apiKeyBoundedString(
        value.createUser.email,
        `${label}.createUser.email`,
        512,
      ),
    };
  }
  return parsed;
}

function parsePasskeyExtensions(
  value: unknown,
  label: string,
): Record<string, unknown> {
  if (!isPlainRecord(value)) {
    throw new TypeError(`${label} must be a plain object`);
  }
  const cloned = cloneSerializable(value, label, new Set());
  if (!isPlainRecord(cloned)) {
    throw new TypeError(`${label} must be a plain object`);
  }
  if (JSON.stringify(cloned).length > 16_384) {
    throw new TypeError(`${label} is too large`);
  }
  return cloned;
}

function parsePasskeySchemaConfig(value: unknown): ProfilePasskeySchemaConfig {
  if (!isPlainRecord(value)) {
    throw new TypeError("passkey.schema must be a plain object");
  }
  assertKnownKeys(value, new Set(["passkey"]), "passkey.schema");
  const schema: ProfilePasskeySchemaConfig = {};
  if (value.passkey !== undefined) {
    if (!isPlainRecord(value.passkey)) {
      throw new TypeError("passkey.schema.passkey must be a plain object");
    }
    assertKnownKeys(
      value.passkey,
      new Set(["modelName", "fields"]),
      "passkey.schema.passkey",
    );
    const model: NonNullable<ProfilePasskeySchemaConfig["passkey"]> = {};
    if (value.passkey.modelName !== undefined) {
      if (
        typeof value.passkey.modelName !== "string" ||
        !/^[A-Za-z_][A-Za-z0-9_]{0,62}$/.test(value.passkey.modelName)
      ) {
        throw new TypeError("passkey.schema.passkey.modelName must be a valid table name");
      }
      model.modelName = value.passkey.modelName;
    }
    if (value.passkey.fields !== undefined) {
      if (!isPlainRecord(value.passkey.fields)) {
        throw new TypeError("passkey.schema.passkey.fields must be a plain object");
      }
      const allowed = new Set([
        "name",
        "publicKey",
        "userId",
        "credentialID",
        "counter",
        "deviceType",
        "backedUp",
        "transports",
        "createdAt",
        "aaguid",
      ]);
      const fields: Record<string, string> = {};
      for (const [canonical, column] of Object.entries(value.passkey.fields)) {
        if (!allowed.has(canonical)) {
          throw new TypeError(
            `passkey.schema.passkey.fields.${canonical} is not a passkey field`,
          );
        }
        if (
          typeof column !== "string" ||
          !/^[A-Za-z_][A-Za-z0-9_]{0,62}$/.test(column)
        ) {
          throw new TypeError(
            `passkey.schema.passkey.fields.${canonical} must be a column name`,
          );
        }
        fields[canonical] = column;
      }
      if (Object.keys(fields).length > 0) model.fields = fields;
    }
    schema.passkey = model;
  }
  return schema;
}

export function parsePasskeyConfig(value: unknown): ProfilePasskeyConfig {
  if (!isPlainRecord(value)) {
    throw new TypeError("Profile passkey must be a plain object");
  }
  assertKnownKeys(
    value,
    new Set([
      "rpID",
      "rpName",
      "origin",
      "authenticatorSelection",
      "advanced",
      "registration",
      "authentication",
      "schema",
    ]),
    "passkey",
  );
  rejectCallbackValue(value, "passkey");
  const config: ProfilePasskeyConfig = {};
  if (value.rpID !== undefined) {
    config.rpID = apiKeyBoundedString(value.rpID, "passkey.rpID", 253);
  }
  if (value.rpName !== undefined) {
    config.rpName = apiKeyBoundedString(value.rpName, "passkey.rpName", 256);
  }
  if (value.origin !== undefined) {
    if (value.origin === null) {
      config.origin = null;
    } else if (typeof value.origin === "string") {
      if (value.origin.length > 2048 || hasControlCharacter(value.origin)) {
        throw new TypeError("passkey.origin must be a bounded string");
      }
      config.origin = value.origin;
    } else if (Array.isArray(value.origin)) {
      if (value.origin.length > 16) {
        throw new TypeError("passkey.origin must have at most 16 entries");
      }
      config.origin = value.origin.map((entry, index) => {
        if (
          typeof entry !== "string" ||
          entry.length > 2048 ||
          hasControlCharacter(entry)
        ) {
          throw new TypeError(
            `passkey.origin[${index}] must be a bounded string`,
          );
        }
        return entry;
      });
    } else {
      throw new TypeError("passkey.origin must be a string, string array or null");
    }
  }
  if (value.authenticatorSelection !== undefined) {
    if (!isPlainRecord(value.authenticatorSelection)) {
      throw new TypeError("passkey.authenticatorSelection must be a plain object");
    }
    rejectCallbackValue(
      value.authenticatorSelection,
      "passkey.authenticatorSelection",
    );
    assertKnownKeys(
      value.authenticatorSelection,
      new Set([
        "authenticatorAttachment",
        "residentKey",
        "requireResidentKey",
        "userVerification",
      ]),
      "passkey.authenticatorSelection",
    );
    const selection: ProfilePasskeyAuthenticatorSelection = {};
    const attachment = value.authenticatorSelection.authenticatorAttachment;
    if (attachment !== undefined) {
      if (attachment !== "platform" && attachment !== "cross-platform") {
        throw new TypeError(
          "passkey.authenticatorSelection.authenticatorAttachment must be platform or cross-platform",
        );
      }
      selection.authenticatorAttachment = attachment;
    }
    const residentKey = value.authenticatorSelection.residentKey;
    if (residentKey !== undefined) {
      if (
        residentKey !== "discouraged" &&
        residentKey !== "preferred" &&
        residentKey !== "required"
      ) {
        throw new TypeError(
          "passkey.authenticatorSelection.residentKey must be discouraged, preferred or required",
        );
      }
      selection.residentKey = residentKey;
    }
    const requireResidentKey = value.authenticatorSelection.requireResidentKey;
    if (requireResidentKey !== undefined) {
      if (typeof requireResidentKey !== "boolean") {
        throw new TypeError(
          "passkey.authenticatorSelection.requireResidentKey must be a boolean",
        );
      }
      selection.requireResidentKey = requireResidentKey;
    }
    const userVerification = value.authenticatorSelection.userVerification;
    if (userVerification !== undefined) {
      if (
        userVerification !== "discouraged" &&
        userVerification !== "preferred" &&
        userVerification !== "required"
      ) {
        throw new TypeError(
          "passkey.authenticatorSelection.userVerification must be discouraged, preferred or required",
        );
      }
      selection.userVerification = userVerification;
    }
    config.authenticatorSelection = selection;
  }
  if (value.advanced !== undefined) {
    if (!isPlainRecord(value.advanced)) {
      throw new TypeError("passkey.advanced must be a plain object");
    }
    rejectCallbackValue(value.advanced, "passkey.advanced");
    assertKnownKeys(
      value.advanced,
      new Set(["webAuthnChallengeCookie"]),
      "passkey.advanced",
    );
    if (value.advanced.webAuthnChallengeCookie !== undefined) {
      const name = value.advanced.webAuthnChallengeCookie;
      if (
        typeof name !== "string" ||
        name.length === 0 ||
        name.length > 128 ||
        /[\s;=,\x00-\x1f\x7f]/.test(name)
      ) {
        throw new TypeError(
          "passkey.advanced.webAuthnChallengeCookie must be a valid cookie name",
        );
      }
      config.advanced = { webAuthnChallengeCookie: name };
    } else {
      config.advanced = {};
    }
  }
  if (value.registration !== undefined) {
    if (!isPlainRecord(value.registration)) {
      throw new TypeError("passkey.registration must be a plain object");
    }
    rejectCallbackValue(value.registration, "passkey.registration");
    assertKnownKeys(
      value.registration,
      new Set([
        "supportedAlgorithmIDs",
        "requireSession",
        "resolveUser",
        "afterVerification",
        "extensions",
      ]),
      "passkey.registration",
    );
    for (const callback of ["resolveUser", "afterVerification"]) {
      if (
        value.registration[callback] !== undefined &&
        typeof value.registration[callback] === "function"
      ) {
        throw new TypeError(
          `passkey.registration.${callback} JavaScript callbacks are not supported; use typed configuration`,
        );
      }
    }
    const registration: ProfilePasskeyRegistrationConfig = {};
    if (value.registration.supportedAlgorithmIDs !== undefined) {
      const ids = value.registration.supportedAlgorithmIDs;
      if (!Array.isArray(ids)) {
        throw new TypeError(
          "passkey.registration.supportedAlgorithmIDs must be an array",
        );
      }
      if (ids.length === 0) {
        throw new TypeError(
          "passkey.registration.supportedAlgorithmIDs must list one or more algorithms",
        );
      }
      const seen = new Set<number>();
      const parsed: number[] = [];
      for (const id of ids) {
        if (
          typeof id !== "number" ||
          !Number.isInteger(id) ||
          !(PASSKEY_SUPPORTED_ALGORITHM_IDS as readonly number[]).includes(id)
        ) {
          throw new TypeError(
            `passkey: registration.supportedAlgorithmIDs must list one or more of ${PASSKEY_SUPPORTED_ALGORITHM_IDS.join(", ")}${typeof id === "number" && Number.isInteger(id) ? `; unsupported: ${id}` : ""}`,
          );
        }
        if (seen.has(id)) {
          throw new TypeError(
            "passkey: registration.supportedAlgorithmIDs must not repeat an algorithm",
          );
        }
        seen.add(id);
        parsed.push(id);
      }
      registration.supportedAlgorithmIDs = parsed;
    }
    if (value.registration.requireSession !== undefined) {
      if (typeof value.registration.requireSession !== "boolean") {
        throw new TypeError("passkey.registration.requireSession must be a boolean");
      }
      registration.requireSession = value.registration.requireSession;
    }
    if (value.registration.resolveUser !== undefined) {
      registration.resolveUser = parsePasskeyResolveUser(
        value.registration.resolveUser,
      );
    }
    if (value.registration.afterVerification !== undefined) {
      registration.afterVerification = parsePasskeyAfterVerification(
        value.registration.afterVerification,
        "passkey.registration.afterVerification",
      );
    }
    if (value.registration.extensions !== undefined) {
      registration.extensions = parsePasskeyExtensions(
        value.registration.extensions,
        "passkey.registration.extensions",
      );
    }
    config.registration = registration;
  }
  if (value.authentication !== undefined) {
    if (!isPlainRecord(value.authentication)) {
      throw new TypeError("passkey.authentication must be a plain object");
    }
    rejectCallbackValue(value.authentication, "passkey.authentication");
    assertKnownKeys(
      value.authentication,
      new Set(["extensions", "afterVerification"]),
      "passkey.authentication",
    );
    if (
      value.authentication.afterVerification !== undefined &&
      typeof value.authentication.afterVerification === "function"
    ) {
      throw new TypeError(
        "passkey.authentication.afterVerification JavaScript callbacks are not supported; use typed configuration",
      );
    }
    const authentication: ProfilePasskeyAuthenticationConfig = {};
    if (value.authentication.extensions !== undefined) {
      authentication.extensions = parsePasskeyExtensions(
        value.authentication.extensions,
        "passkey.authentication.extensions",
      );
    }
    if (value.authentication.afterVerification !== undefined) {
      if (!isPlainRecord(value.authentication.afterVerification)) {
        throw new TypeError(
          "passkey.authentication.afterVerification must be a plain object",
        );
      }
      assertKnownKeys(
        value.authentication.afterVerification,
        new Set(["fail"]),
        "passkey.authentication.afterVerification",
      );
      if (
        value.authentication.afterVerification.fail !== undefined &&
        typeof value.authentication.afterVerification.fail !== "boolean"
      ) {
        throw new TypeError(
          "passkey.authentication.afterVerification.fail must be a boolean",
        );
      }
      authentication.afterVerification = {
        ...(value.authentication.afterVerification.fail !== undefined
          ? { fail: value.authentication.afterVerification.fail as boolean }
          : {}),
      };
    }
    config.authentication = authentication;
  }
  if (value.schema !== undefined) {
    config.schema = parsePasskeySchemaConfig(value.schema);
  }
  return config;
}

function siweBoundedText(
  value: unknown,
  label: string,
  maxLength: number,
): string {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value.length > maxLength ||
    hasControlCharacter(value)
  ) {
    throw new TypeError(`${label} must be a bounded string`);
  }
  return value;
}

function parseSiweSchemaConfig(value: unknown): ProfileSiweSchemaConfig {
  if (!isPlainRecord(value)) {
    throw new TypeError("siwe.schema must be a plain object");
  }
  assertKnownKeys(value, new Set(["walletAddress"]), "siwe.schema");
  const schema: ProfileSiweSchemaConfig = {};
  if (value.walletAddress !== undefined) {
    if (!isPlainRecord(value.walletAddress)) {
      throw new TypeError("siwe.schema.walletAddress must be a plain object");
    }
    assertKnownKeys(
      value.walletAddress,
      new Set(["modelName", "fields"]),
      "siwe.schema.walletAddress",
    );
    const model: NonNullable<ProfileSiweSchemaConfig["walletAddress"]> = {};
    if (value.walletAddress.modelName !== undefined) {
      if (
        typeof value.walletAddress.modelName !== "string" ||
        !/^[A-Za-z_][A-Za-z0-9_]{0,62}$/.test(value.walletAddress.modelName)
      ) {
        throw new TypeError(
          "siwe.schema.walletAddress.modelName must be a valid table name",
        );
      }
      model.modelName = value.walletAddress.modelName;
    }
    if (value.walletAddress.fields !== undefined) {
      if (!isPlainRecord(value.walletAddress.fields)) {
        throw new TypeError("siwe.schema.walletAddress.fields must be a plain object");
      }
      const allowed = new Set([
        "userId",
        "address",
        "chainId",
        "isPrimary",
        "createdAt",
      ]);
      const fields: Record<string, string> = {};
      for (const [canonical, column] of Object.entries(
        value.walletAddress.fields,
      )) {
        if (!allowed.has(canonical)) {
          throw new TypeError(
            `siwe.schema.walletAddress.fields.${canonical} is not a walletAddress field`,
          );
        }
        if (
          typeof column !== "string" ||
          !/^[A-Za-z_][A-Za-z0-9_]{0,62}$/.test(column)
        ) {
          throw new TypeError(
            `siwe.schema.walletAddress.fields.${canonical} must be a column name`,
          );
        }
        fields[canonical] = column;
      }
      if (Object.keys(fields).length > 0) model.fields = fields;
    }
    schema.walletAddress = model;
  }
  return schema;
}

export function parseSiweConfig(value: unknown): ProfileSiweConfig {
  if (!isPlainRecord(value)) {
    throw new TypeError("Profile siwe must be a plain object");
  }
  assertKnownKeys(
    value,
    new Set([
      "domain",
      "emailDomainName",
      "anonymous",
      "nonce",
      "ensLookup",
      "schema",
    ]),
    "siwe",
  );
  rejectCallbackValue(value, "siwe");
  const domain = siweBoundedText(value.domain, "siwe.domain", 2048);
  if (/\s/.test(domain)) {
    throw new TypeError("siwe.domain must not contain whitespace");
  }
  const config: ProfileSiweConfig = { domain };
  if (value.emailDomainName !== undefined) {
    const emailDomainName = siweBoundedText(
      value.emailDomainName,
      "siwe.emailDomainName",
      253,
    );
    if (/[\s@]/.test(emailDomainName)) {
      throw new TypeError("siwe.emailDomainName is invalid");
    }
    config.emailDomainName = emailDomainName;
  }
  if (value.anonymous !== undefined) {
    if (typeof value.anonymous !== "boolean") {
      throw new TypeError("siwe.anonymous must be a boolean");
    }
    config.anonymous = value.anonymous;
  }
  if (value.nonce !== undefined) {
    if (!isPlainRecord(value.nonce)) {
      throw new TypeError("siwe.nonce must be a plain object");
    }
    assertKnownKeys(value.nonce, new Set(["kind", "value"]), "siwe.nonce");
    const kind = value.nonce.kind;
    if (
      kind !== "default" &&
      kind !== "fixed" &&
      kind !== "prefix" &&
      kind !== "suffix"
    ) {
      throw new TypeError(
        "siwe.nonce.kind must be default, fixed, prefix or suffix",
      );
    }
    if (kind === "default") {
      if (value.nonce.value !== undefined) {
        throw new TypeError("siwe.nonce.value is not allowed for default");
      }
      config.nonce = { kind };
    } else {
      const nonceValue = value.nonce.value;
      if (
        typeof nonceValue !== "string" ||
        nonceValue.length > 4096 ||
        hasControlCharacter(nonceValue)
      ) {
        throw new TypeError("siwe.nonce.value must be a bounded string");
      }
      config.nonce = { kind, value: nonceValue };
    }
  }
  if (value.ensLookup !== undefined) {
    if (!Array.isArray(value.ensLookup)) {
      throw new TypeError("siwe.ensLookup must be an array");
    }
    if (value.ensLookup.length > 64) {
      throw new TypeError("siwe.ensLookup must have at most 64 entries");
    }
    const records: ProfileSiweEnsRecord[] = [];
    value.ensLookup.forEach((entry, index) => {
      if (!isPlainRecord(entry)) {
        throw new TypeError(`siwe.ensLookup[${index}] must be a plain object`);
      }
      rejectCallbackValue(entry, `siwe.ensLookup[${index}]`);
      assertKnownKeys(
        entry,
        new Set(["walletAddress", "name", "avatar"]),
        `siwe.ensLookup[${index}]`,
      );
      if (
        typeof entry.walletAddress !== "string" ||
        !/^0x[a-fA-F0-9]{40}$/.test(entry.walletAddress)
      ) {
        throw new TypeError(
          `siwe.ensLookup[${index}].walletAddress must be an Ethereum address`,
        );
      }
      const record: ProfileSiweEnsRecord = {
        walletAddress: entry.walletAddress,
      };
      if (entry.name !== undefined) {
        record.name = siweBoundedText(
          entry.name,
          `siwe.ensLookup[${index}].name`,
          256,
        );
      }
      if (entry.avatar !== undefined) {
        record.avatar = siweBoundedText(
          entry.avatar,
          `siwe.ensLookup[${index}].avatar`,
          2048,
        );
      }
      records.push(record);
    });
    config.ensLookup = records;
  }
  if (value.schema !== undefined) {
    config.schema = parseSiweSchemaConfig(value.schema);
  }
  return config;
}

const DEVICE_AUTHORIZATION_TIME_REGEX =
  /^(\+|\-)? ?(\d+|\d+\.\d+) ?(seconds?|secs?|s|minutes?|mins?|m|hours?|hrs?|h|days?|d|weeks?|w|months?|mo|years?|yrs?|y)(?: (ago|from now))?$/i;
const DEVICE_AUTHORIZATION_MAX_MS = 315_576_000_000;

function deviceAuthorizationTimeString(value: unknown, label: string): string {
  if (typeof value !== "string" || value.length === 0 || value.length > 128) {
    throw new TypeError(`${label} must be a valid time string`);
  }
  const match = DEVICE_AUTHORIZATION_TIME_REGEX.exec(value);
  if (!match || (match[4] && match[1])) {
    throw new TypeError(`${label} must be a valid time string`);
  }
  const amount = Number.parseFloat(match[2]!);
  const unit = match[3]!.toLowerCase();
  const unitMs =
    unit.startsWith("y") ? 31_557_600_000 :
    unit.startsWith("mo") ? 2_592_000_000 :
    unit.startsWith("w") ? 604_800_000 :
    unit.startsWith("d") ? 86_400_000 :
    unit.startsWith("h") ? 3_600_000 :
    unit.startsWith("m") ? 60_000 :
    1_000;
  const result =
    match[1] === "-" || match[4] === "ago"
      ? -amount * unitMs
      : amount * unitMs;
  if (
    !Number.isFinite(result) ||
    result < 1 ||
    result > DEVICE_AUTHORIZATION_MAX_MS ||
    Math.floor(result) < 1
  ) {
    throw new TypeError(`${label} must be a positive bounded time string`);
  }
  return value;
}

function parseDeviceAuthorizationGenerator(
  value: unknown,
  label: string,
): ProfileDeviceAuthorizationGenerator {
  if (!isPlainRecord(value)) {
    throw new TypeError(`${label} must be a plain object`);
  }
  rejectCallbackValue(value, label);
  assertKnownKeys(value, new Set(["kind", "value", "values"]), label);
  if (value.kind === "default") {
    if (value.value !== undefined || value.values !== undefined) {
      throw new TypeError(`${label} value is not allowed for default`);
    }
    return { kind: "default" };
  }
  if (value.kind === "fixed") {
    if (
      typeof value.value !== "string" ||
      value.value.length === 0 ||
      value.value.length > 4096 ||
      value.values !== undefined
    ) {
      throw new TypeError(`${label}.value must be a bounded non-empty string`);
    }
    return { kind: "fixed", value: value.value };
  }
  if (value.kind === "sequence") {
    if (
      !Array.isArray(value.values) ||
      value.values.length === 0 ||
      value.values.length > 64 ||
      value.value !== undefined
    ) {
      throw new TypeError(`${label}.values must be a non-empty bounded array`);
    }
    const values: string[] = [];
    for (const [index, entry] of value.values.entries()) {
      if (typeof entry !== "string" || entry.length > 4096) {
        throw new TypeError(
          `${label}.values[${index}] must be a bounded string`,
        );
      }
      values.push(entry);
    }
    return { kind: "sequence", values };
  }
  throw new TypeError(`${label}.kind must be default, fixed or sequence`);
}

function parseDeviceAuthorizationSchemaConfig(
  value: unknown,
): ProfileDeviceAuthorizationSchemaConfig {
  if (!isPlainRecord(value)) {
    throw new TypeError("deviceAuthorization.schema must be a plain object");
  }
  assertKnownKeys(value, new Set(["deviceCode"]), "deviceAuthorization.schema");
  const schema: ProfileDeviceAuthorizationSchemaConfig = {};
  if (value.deviceCode !== undefined) {
    if (!isPlainRecord(value.deviceCode)) {
      throw new TypeError(
        "deviceAuthorization.schema.deviceCode must be a plain object",
      );
    }
    assertKnownKeys(
      value.deviceCode,
      new Set(["modelName", "fields"]),
      "deviceAuthorization.schema.deviceCode",
    );
    const model: NonNullable<
      ProfileDeviceAuthorizationSchemaConfig["deviceCode"]
    > = {};
    if (value.deviceCode.modelName !== undefined) {
      if (
        typeof value.deviceCode.modelName !== "string" ||
        !/^[A-Za-z_][A-Za-z0-9_]{0,62}$/.test(value.deviceCode.modelName)
      ) {
        throw new TypeError(
          "deviceAuthorization.schema.deviceCode.modelName must be a valid table name",
        );
      }
      model.modelName = value.deviceCode.modelName;
    }
    if (value.deviceCode.fields !== undefined) {
      if (!isPlainRecord(value.deviceCode.fields)) {
        throw new TypeError(
          "deviceAuthorization.schema.deviceCode.fields must be a plain object",
        );
      }
      const allowed = new Set([
        "deviceCode",
        "userCode",
        "userId",
        "expiresAt",
        "status",
        "lastPolledAt",
        "pollingInterval",
        "clientId",
        "scope",
      ]);
      const fields: Record<string, string> = {};
      for (const [canonical, column] of Object.entries(
        value.deviceCode.fields,
      )) {
        if (!allowed.has(canonical)) {
          throw new TypeError(
            `deviceAuthorization.schema.deviceCode.fields.${canonical} is not a deviceCode field`,
          );
        }
        if (
          typeof column !== "string" ||
          !/^[A-Za-z_][A-Za-z0-9_]{0,62}$/.test(column)
        ) {
          throw new TypeError(
            `deviceAuthorization.schema.deviceCode.fields.${canonical} must be a column name`,
          );
        }
        fields[canonical] = column;
      }
      if (Object.keys(fields).length > 0) model.fields = fields;
    }
    schema.deviceCode = model;
  }
  return schema;
}

export function parseDeviceAuthorizationConfig(
  value: unknown,
): ProfileDeviceAuthorizationConfig {
  if (!isPlainRecord(value)) {
    throw new TypeError("Profile deviceAuthorization must be a plain object");
  }
  assertKnownKeys(
    value,
    new Set([
      "expiresIn",
      "interval",
      "deviceCodeLength",
      "userCodeLength",
      "generateDeviceCode",
      "generateUserCode",
      "clients",
      "verificationUri",
      "onDeviceAuthRequest",
      "oauthProviderDeviceGrant",
      "schema",
    ]),
    "deviceAuthorization",
  );
  rejectCallbackValue(value, "deviceAuthorization");
  const config: ProfileDeviceAuthorizationConfig = {};
  if (value.expiresIn !== undefined) {
    config.expiresIn = deviceAuthorizationTimeString(
      value.expiresIn,
      "deviceAuthorization.expiresIn",
    );
  }
  if (value.interval !== undefined) {
    config.interval = deviceAuthorizationTimeString(
      value.interval,
      "deviceAuthorization.interval",
    );
  }
  for (const key of ["deviceCodeLength", "userCodeLength"] as const) {
    if (value[key] !== undefined) {
      if (
        typeof value[key] !== "number" ||
        !Number.isInteger(value[key]) ||
        value[key] < 1 ||
        value[key] > 191
      ) {
        throw new TypeError(
          `deviceAuthorization.${key} must be an integer from 1 to 191`,
        );
      }
      config[key] = value[key] as number;
    }
  }
  if (value.generateDeviceCode !== undefined) {
    config.generateDeviceCode = parseDeviceAuthorizationGenerator(
      value.generateDeviceCode,
      "deviceAuthorization.generateDeviceCode",
    );
  }
  if (value.generateUserCode !== undefined) {
    config.generateUserCode = parseDeviceAuthorizationGenerator(
      value.generateUserCode,
      "deviceAuthorization.generateUserCode",
    );
  }
  if (value.clients !== undefined) {
    if (!Array.isArray(value.clients) || value.clients.length > 64) {
      throw new TypeError(
        "deviceAuthorization.clients must be an array of at most 64 clients",
      );
    }
    const clients: string[] = [];
    const seen = new Set<string>();
    for (const [index, entry] of value.clients.entries()) {
      if (
        typeof entry !== "string" ||
        entry.length === 0 ||
        entry.length > 256 ||
        hasControlCharacter(entry)
      ) {
        throw new TypeError(
          `deviceAuthorization.clients[${index}] must be a bounded non-empty string`,
        );
      }
      if (seen.has(entry)) {
        throw new TypeError(
          `deviceAuthorization.clients[${index}] must not be repeated`,
        );
      }
      seen.add(entry);
      clients.push(entry);
    }
    config.clients = clients;
  }
  if (value.verificationUri !== undefined) {
    if (
      typeof value.verificationUri !== "string" ||
      value.verificationUri.length > 2048 ||
      hasControlCharacter(value.verificationUri)
    ) {
      throw new TypeError(
        "deviceAuthorization.verificationUri must be a bounded string",
      );
    }
    config.verificationUri = value.verificationUri;
  }
  if (value.onDeviceAuthRequest !== undefined) {
    config.onDeviceAuthRequest = profileBoundedName(
      value.onDeviceAuthRequest,
      "deviceAuthorization.onDeviceAuthRequest",
    );
  }
  if (value.oauthProviderDeviceGrant !== undefined) {
    if (typeof value.oauthProviderDeviceGrant !== "boolean") {
      throw new TypeError(
        "deviceAuthorization.oauthProviderDeviceGrant must be a boolean",
      );
    }
    config.oauthProviderDeviceGrant = value.oauthProviderDeviceGrant;
  }
  if (value.schema !== undefined) {
    config.schema = parseDeviceAuthorizationSchemaConfig(value.schema);
  }
  return config;
}

const OAUTH_PROVIDER_SCOPE_TOKEN = /^[\x21-\x7e]+$/;
const OAUTH_PROVIDER_GRANT_TYPES = new Set([
  "authorization_code",
  "client_credentials",
  "refresh_token",
]);
const OAUTH_PROVIDER_AUTH_METHODS = new Set([
  "none",
  "client_secret_basic",
  "client_secret_post",
  "private_key_jwt",
]);

function oauthProviderStringList(
  value: unknown,
  label: string,
  maxItems: number,
  maxLength: number,
  options: { allowEmpty?: boolean; unique?: boolean; pattern?: RegExp } = {},
): string[] {
  if (!Array.isArray(value)) {
    throw new TypeError(`${label} must be an array of strings`);
  }
  if (value.length > maxItems) {
    throw new TypeError(`${label} must have at most ${maxItems} entries`);
  }
  if (!options.allowEmpty && value.length === 0) {
    throw new TypeError(`${label} must not be empty`);
  }
  const out: string[] = [];
  const seen = new Set<string>();
  for (const [index, entry] of value.entries()) {
    if (
      typeof entry !== "string" ||
      entry.length === 0 ||
      entry.length > maxLength ||
      hasControlCharacter(entry) ||
      (options.pattern !== undefined && !options.pattern.test(entry))
    ) {
      throw new TypeError(`${label}[${index}] must be a bounded non-empty string`);
    }
    if (options.unique) {
      if (seen.has(entry)) {
        throw new TypeError(`${label}[${index}] must not be repeated`);
      }
      seen.add(entry);
    }
    out.push(entry);
  }
  return out;
}

function oauthProviderOriginList(
  value: unknown,
  label: string,
  requireHttps: boolean,
): string[] {
  const list = oauthProviderStringList(value, label, 64, 2048);
  for (const [index, entry] of list.entries()) {
    let parsed: URL;
    try {
      parsed = new URL(entry);
    } catch {
      throw new TypeError(`${label}[${index}] must be an absolute origin`);
    }
    if (
      (requireHttps && parsed.protocol !== "https:") ||
      (!requireHttps && parsed.protocol !== "http:" && parsed.protocol !== "https:") ||
      parsed.username !== "" ||
      parsed.password !== "" ||
      parsed.pathname !== "/" ||
      parsed.search !== "" ||
      parsed.hash !== "" ||
      entry !== parsed.origin
    ) {
      throw new TypeError(`${label}[${index}] must be an origin`);
    }
  }
  return list;
}

function parseOAuthProviderSchemaConfig(
  value: unknown,
): ProfileOAuthProviderSchemaConfig {
  if (!isPlainRecord(value)) {
    throw new TypeError("oauthProvider.schema must be a plain object");
  }
  assertKnownKeys(
    value,
    new Set([
      "oauthClient",
      "oauthConsent",
      "oauthClientAssertion",
      "oauthRefreshToken",
      "oauthAccessToken",
      "oauthResource",
      "oauthClientResource",
    ]),
    "oauthProvider.schema",
  );
  const schema: ProfileOAuthProviderSchemaConfig = {};
  const parseModel = (
    raw: unknown,
    label: string,
    allowedFields: readonly string[],
  ): { modelName?: string; fields?: Record<string, string> } => {
    if (!isPlainRecord(raw)) {
      throw new TypeError(`${label} must be a plain object`);
    }
    assertKnownKeys(raw, new Set(["modelName", "fields"]), label);
    const model: { modelName?: string; fields?: Record<string, string> } = {};
    if (raw.modelName !== undefined) {
      if (
        typeof raw.modelName !== "string" ||
        !/^[A-Za-z_][A-Za-z0-9_]{0,62}$/.test(raw.modelName)
      ) {
        throw new TypeError(`${label}.modelName must be a valid table name`);
      }
      model.modelName = raw.modelName;
    }
    if (raw.fields !== undefined) {
      if (!isPlainRecord(raw.fields)) {
        throw new TypeError(`${label}.fields must be a plain object`);
      }
      const allowed = new Set(allowedFields);
      const fields: Record<string, string> = {};
      for (const [canonical, column] of Object.entries(raw.fields)) {
        if (!allowed.has(canonical)) {
          throw new TypeError(
            `${label}.fields.${canonical} is not a ${label.split(".").at(-1)} field`,
          );
        }
        if (
          typeof column !== "string" ||
          !/^[A-Za-z_][A-Za-z0-9_]{0,62}$/.test(column)
        ) {
          throw new TypeError(
            `${label}.fields.${canonical} must be a column name`,
          );
        }
        fields[canonical] = column;
      }
      if (Object.keys(fields).length > 0) model.fields = fields;
    }
    return model;
  };
  if (value.oauthClient !== undefined) {
    schema.oauthClient = parseModel(value.oauthClient, "oauthProvider.schema.oauthClient", [
      "clientId",
      "clientSecret",
      "clientDiscoveryId",
      "disabled",
      "skipConsent",
      "enableEndSession",
      "subjectType",
      "scopes",
      "clientCredentialsScopes",
      "userId",
      "createdAt",
      "updatedAt",
      "name",
      "uri",
      "icon",
      "contacts",
      "tos",
      "policy",
      "softwareId",
      "softwareVersion",
      "softwareStatement",
      "redirectUris",
      "postLogoutRedirectUris",
      "backchannelLogoutUri",
      "backchannelLogoutSessionRequired",
      "tokenEndpointAuthMethod",
      "applicationType",
      "jwks",
      "jwksUri",
      "grantTypes",
      "responseTypes",
      "requirePKCE",
      "dpopBoundAccessTokens",
      "referenceId",
      "metadata",
    ]);
  }
  if (value.oauthConsent !== undefined) {
    schema.oauthConsent = parseModel(
      value.oauthConsent,
      "oauthProvider.schema.oauthConsent",
      [
        "clientId",
        "userId",
        "referenceId",
        "resources",
        "requestedUserInfoClaims",
        "scopes",
        "createdAt",
        "updatedAt",
      ],
    );
  }
  if (value.oauthClientAssertion !== undefined) {
    schema.oauthClientAssertion = parseModel(
      value.oauthClientAssertion,
      "oauthProvider.schema.oauthClientAssertion",
      ["expiresAt"],
    );
  }
  if (value.oauthRefreshToken !== undefined) {
    schema.oauthRefreshToken = parseModel(
      value.oauthRefreshToken,
      "oauthProvider.schema.oauthRefreshToken",
      [
        "token",
        "clientId",
        "sessionId",
        "userId",
        "referenceId",
        "authorizationCodeId",
        "resources",
        "requestedUserInfoClaims",
        "expiresAt",
        "createdAt",
        "revoked",
        "rotatedAt",
        "rotationReplayResponse",
        "rotationReplayExpiresAt",
        "authTime",
        "confirmation",
        "scopes",
      ],
    );
  }
  if (value.oauthAccessToken !== undefined) {
    schema.oauthAccessToken = parseModel(
      value.oauthAccessToken,
      "oauthProvider.schema.oauthAccessToken",
      [
        "token",
        "clientId",
        "sessionId",
        "userId",
        "referenceId",
        "authorizationCodeId",
        "resources",
        "requestedUserInfoClaims",
        "refreshId",
        "expiresAt",
        "createdAt",
        "revoked",
        "confirmation",
        "scopes",
      ],
    );
  }
  if (value.oauthResource !== undefined) {
    schema.oauthResource = parseModel(
      value.oauthResource,
      "oauthProvider.schema.oauthResource",
      [
        "identifier",
        "name",
        "accessTokenTtl",
        "refreshTokenTtl",
        "signingAlgorithm",
        "signingKeyId",
        "allowedScopes",
        "customClaims",
        "dpopBoundAccessTokensRequired",
        "disabled",
        "createdAt",
        "updatedAt",
        "policyVersion",
        "metadata",
      ],
    );
  }
  if (value.oauthClientResource !== undefined) {
    schema.oauthClientResource = parseModel(
      value.oauthClientResource,
      "oauthProvider.schema.oauthClientResource",
      ["clientId", "resourceId", "metadata", "createdAt"],
    );
  }
  return schema;
}

function oauthProviderResourceUri(value: unknown, label: string): string {
  if (typeof value !== "string" || value.length === 0 || value.length > 8192) {
    throw new TypeError(`${label} must be a bounded absolute URI`);
  }
  if (hasControlCharacter(value) || value.includes("#")) {
    throw new TypeError(`${label} must not contain a fragment or control characters`);
  }
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    throw new TypeError(`${label} must be an absolute URI`);
  }
  if (
    parsed.protocol === "javascript:" ||
    parsed.protocol === "data:" ||
    parsed.protocol === "vbscript:"
  ) {
    throw new TypeError(`${label} uses a disallowed URI scheme`);
  }
  return value;
}

function parseOAuthProviderResources(
  value: unknown,
): Array<string | ProfileOAuthProviderResourceConfig> {
  if (!Array.isArray(value) || value.length > 64) {
    throw new TypeError("oauthProvider.resources must be an array of at most 64 entries");
  }
  const out: Array<string | ProfileOAuthProviderResourceConfig> = [];
  const seen = new Set<string>();
  for (const [index, raw] of value.entries()) {
    const label = `oauthProvider.resources[${index}]`;
    if (typeof raw === "string") {
      const identifier = oauthProviderResourceUri(raw, label);
      if (seen.has(identifier)) {
        throw new TypeError(`${label} must not be repeated`);
      }
      seen.add(identifier);
      out.push(identifier);
      continue;
    }
    if (!isPlainRecord(raw)) {
      throw new TypeError(`${label} must be a string or plain object`);
    }
    assertKnownKeys(
      raw,
      new Set([
        "identifier",
        "name",
        "accessTokenTtl",
        "refreshTokenTtl",
        "signingAlgorithm",
        "signingKeyId",
        "allowedScopes",
        "customClaims",
        "dpopBoundAccessTokensRequired",
        "disabled",
        "metadata",
      ]),
      label,
    );
    rejectCallbackValue(raw, label);
    const identifier = oauthProviderResourceUri(raw.identifier, `${label}.identifier`);
    if (seen.has(identifier)) {
      throw new TypeError(`${label}.identifier must not be repeated`);
    }
    seen.add(identifier);
    const entry: ProfileOAuthProviderResourceConfig = { identifier };
    if (raw.name !== undefined) {
      if (typeof raw.name !== "string" || raw.name.length === 0 || raw.name.length > 512) {
        throw new TypeError(`${label}.name must be a bounded non-empty string`);
      }
      entry.name = raw.name;
    }
    for (const key of ["accessTokenTtl", "refreshTokenTtl"] as const) {
      if (raw[key] !== undefined) {
        const ttl = raw[key];
        if (
          typeof ttl !== "number" ||
          !Number.isInteger(ttl) ||
          ttl <= 0 ||
          ttl > 315_576_000
        ) {
          throw new TypeError(`${label}.${key} must be a positive integer`);
        }
        entry[key] = ttl;
      }
    }
    if (raw.signingAlgorithm !== undefined) {
      if (
        typeof raw.signingAlgorithm !== "string" ||
        !["EdDSA", "ES256", "ES512", "PS256", "RS256"].includes(raw.signingAlgorithm)
      ) {
        throw new TypeError(`${label}.signingAlgorithm is not supported`);
      }
      entry.signingAlgorithm = raw.signingAlgorithm as NonNullable<
        ProfileOAuthProviderResourceConfig["signingAlgorithm"]
      >;
    }
    if (raw.signingKeyId !== undefined) {
      if (
        typeof raw.signingKeyId !== "string" ||
        raw.signingKeyId.length === 0 ||
        raw.signingKeyId.length > 512
      ) {
        throw new TypeError(`${label}.signingKeyId must be a bounded non-empty string`);
      }
      entry.signingKeyId = raw.signingKeyId;
    }
    if (raw.allowedScopes !== undefined) {
      if (!Array.isArray(raw.allowedScopes)) {
        throw new TypeError(`${label}.allowedScopes must be an array`);
      }
      entry.allowedScopes = oauthProviderStringList(
        raw.allowedScopes,
        `${label}.allowedScopes`,
        64,
        256,
        { allowEmpty: true, unique: true, pattern: OAUTH_PROVIDER_SCOPE_TOKEN },
      );
    }
    for (const key of ["customClaims", "metadata"] as const) {
      if (raw[key] !== undefined) {
        if (!isPlainRecord(raw[key])) {
          throw new TypeError(`${label}.${key} must be a plain object`);
        }
        entry[key] = raw[key] as Record<string, unknown>;
      }
    }
    for (const key of ["dpopBoundAccessTokensRequired", "disabled"] as const) {
      if (raw[key] !== undefined) {
        if (typeof raw[key] !== "boolean") {
          throw new TypeError(`${label}.${key} must be a boolean`);
        }
        entry[key] = raw[key] as boolean;
      }
    }
    out.push(entry);
  }
  return out;
}

export function parseMcpConfig(value: unknown): ProfileMcpConfig {
  if (!isPlainRecord(value)) {
    throw new TypeError("Profile mcp must be a plain object");
  }
  assertKnownKeys(
    value,
    new Set([
      "resource",
      "path",
      "name",
      "version",
      "requiredScopes",
      "challengeScopes",
      "issuer",
      "jwksUrl",
      "refreshTokenReuseInterval",
    ]),
    "mcp",
  );
  if (typeof value.resource !== "string" || value.resource.length === 0 || value.resource.length > 8192) {
    throw new TypeError("mcp.resource must be a non-empty URL string");
  }
  const config: ProfileMcpConfig = { resource: value.resource };
  if (value.path !== undefined) {
    if (typeof value.path !== "string" || !value.path.startsWith("/") || /[?#\s]/.test(value.path) || value.path.length > 256) {
      throw new TypeError("mcp.path must be an absolute path");
    }
    config.path = value.path;
  }
  for (const key of ["name", "version"] as const) {
    if (value[key] !== undefined) {
      if (typeof value[key] !== "string" || value[key].trim().length === 0 || value[key].length > 256) {
        throw new TypeError(`mcp.${key} must be a non-empty string`);
      }
      config[key] = value[key];
    }
  }
  for (const key of ["requiredScopes", "challengeScopes"] as const) {
    if (value[key] !== undefined) {
      config[key] = oauthProviderStringList(
        value[key],
        `mcp.${key}`,
        64,
        256,
        { pattern: OAUTH_PROVIDER_SCOPE_TOKEN },
      );
    }
  }
  for (const key of ["issuer", "jwksUrl"] as const) {
    if (value[key] !== undefined) {
      if (typeof value[key] !== "string" || value[key].length === 0 || hasControlCharacter(value[key])) {
        throw new TypeError(`mcp.${key} must be a non-empty string`);
      }
      try {
        const parsed = new URL(value[key]);
        if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
          throw new Error("scheme");
        }
      } catch {
        throw new TypeError(`mcp.${key} must be an http(s) URL`);
      }
      config[key] = value[key];
    }
  }
  if (value.refreshTokenReuseInterval !== undefined) {
    config.refreshTokenReuseInterval = apiKeyInteger(
      value.refreshTokenReuseInterval,
      "mcp.refreshTokenReuseInterval",
      0,
      86_400,
    );
  }
  return config;
}

function parseCimdDurationSeconds(
  value: unknown,
  label: string,
  maxSeconds: number,
): number | string {
  if (typeof value === "number") {
    if (!Number.isFinite(value) || value < 0 || value > maxSeconds) {
      throw new TypeError(`${label} must be a non-negative number of seconds`);
    }
    return value;
  }
  if (typeof value !== "string" || value.length === 0 || hasControlCharacter(value)) {
    throw new TypeError(`${label} must be a non-negative number or duration string`);
  }
  const match = /^(\d+)(s|m|h|d)$/.exec(value);
  if (!match) {
    throw new TypeError(`${label} must be a duration string`);
  }
  const amount = Number(match[1]);
  const unit = match[2];
  const multiplier = unit === "s" ? 1 : unit === "m" ? 60 : unit === "h" ? 3600 : 86400;
  const seconds = amount * multiplier;
  if (!Number.isSafeInteger(seconds) || seconds < 0 || seconds > maxSeconds) {
    throw new TypeError(`${label} is out of range`);
  }
  return seconds;
}

export function parseSsoConfig(value: unknown): ProfileSsoConfig {
  if (!isPlainRecord(value)) {
    throw new TypeError("Profile sso must be a plain object");
  }
  assertKnownKeys(
    value,
    new Set([
      "domainVerification",
      "providersLimit",
      "disableImplicitSignUp",
      "trustEmailVerified",
      "defaultOverrideUserInfo",
      "provisionUserOnEveryLogin",
      "organizationProvisioning",
      "redirectURI",
      "dnsResolver",
      "saml",
      "defaultSSO",
      "resolveUser",
      "schema",
    ]),
    "sso",
  );
  const config: ProfileSsoConfig = {};
  if (value.domainVerification !== undefined) {
    if (!isPlainRecord(value.domainVerification)) {
      throw new TypeError("sso.domainVerification must be a plain object");
    }
    assertKnownKeys(
      value.domainVerification,
      new Set(["enabled", "tokenPrefix"]),
      "sso.domainVerification",
    );
    const domainVerification: NonNullable<ProfileSsoConfig["domainVerification"]> = {};
    if (value.domainVerification.enabled !== undefined) {
      if (typeof value.domainVerification.enabled !== "boolean") {
        throw new TypeError("sso.domainVerification.enabled must be a boolean");
      }
      domainVerification.enabled = value.domainVerification.enabled;
    }
    if (value.domainVerification.tokenPrefix !== undefined) {
      if (
        typeof value.domainVerification.tokenPrefix !== "string" ||
        value.domainVerification.tokenPrefix.length === 0 ||
        value.domainVerification.tokenPrefix.length > 48 ||
        !/^[A-Za-z0-9-]+$/.test(value.domainVerification.tokenPrefix)
      ) {
        throw new TypeError(
          "sso.domainVerification.tokenPrefix must be a DNS label of 1-48 letters, digits or hyphens",
        );
      }
      domainVerification.tokenPrefix = value.domainVerification.tokenPrefix;
    }
    config.domainVerification = domainVerification;
  }
  for (const key of [
    "disableImplicitSignUp",
    "trustEmailVerified",
    "defaultOverrideUserInfo",
    "provisionUserOnEveryLogin",
  ] as const) {
    if (value[key] !== undefined) {
      if (typeof value[key] !== "boolean") {
        throw new TypeError(`sso.${key} must be a boolean`);
      }
      config[key] = value[key];
    }
  }
  if (value.providersLimit !== undefined) {
    config.providersLimit = apiKeyInteger(
      value.providersLimit,
      "sso.providersLimit",
      0,
      1000,
    );
  }
  if (value.organizationProvisioning !== undefined) {
    if (!isPlainRecord(value.organizationProvisioning)) {
      throw new TypeError("sso.organizationProvisioning must be a plain object");
    }
    assertKnownKeys(
      value.organizationProvisioning,
      new Set(["disabled", "defaultRole"]),
      "sso.organizationProvisioning",
    );
    const org: NonNullable<ProfileSsoConfig["organizationProvisioning"]> = {};
    if (value.organizationProvisioning.disabled !== undefined) {
      if (typeof value.organizationProvisioning.disabled !== "boolean") {
        throw new TypeError(
          "sso.organizationProvisioning.disabled must be a boolean",
        );
      }
      org.disabled = value.organizationProvisioning.disabled;
    }
    if (value.organizationProvisioning.defaultRole !== undefined) {
      if (
        value.organizationProvisioning.defaultRole !== "member" &&
        value.organizationProvisioning.defaultRole !== "admin"
      ) {
        throw new TypeError(
          "sso.organizationProvisioning.defaultRole must be member or admin",
        );
      }
      org.defaultRole = value.organizationProvisioning.defaultRole;
    }
    config.organizationProvisioning = org;
  }
  for (const key of ["redirectURI", "dnsResolver"] as const) {
    if (value[key] !== undefined) {
      if (
        typeof value[key] !== "string" ||
        value[key].length === 0 ||
        value[key].length > 512 ||
        hasControlCharacter(value[key])
      ) {
        throw new TypeError(`sso.${key} must be a non-empty string`);
      }
      if (key === "redirectURI") {
        try {
          const parsed = new URL(value[key]);
          if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
            throw new Error("scheme");
          }
        } catch {
          if (!value[key].startsWith("/") || value[key].startsWith("//")) {
            throw new TypeError(
              "sso.redirectURI must be an absolute http(s) URL or root-relative path",
            );
          }
        }
      }
      config[key] = value[key];
    }
  }
  if (value.saml !== undefined) {
    if (!isPlainRecord(value.saml)) {
      throw new TypeError("sso.saml must be a plain object");
    }
    rejectCallbackValue(value.saml, "sso.saml");
    assertKnownKeys(
      value.saml,
      new Set([
        "enableSingleLogout",
        "allowIdpInitiated",
        "enableInResponseToValidation",
        "requestTTL",
        "logoutRequestTTL",
        "clockSkew",
        "requireTimestamps",
        "maxResponseSize",
        "maxMetadataSize",
        "wantLogoutRequestSigned",
        "wantLogoutResponseSigned",
        "idpInitiatedCallbackUrl",
        "algorithms",
      ]),
      "sso.saml",
    );
    const saml: NonNullable<ProfileSsoConfig["saml"]> = {};
    for (const key of [
      "enableSingleLogout",
      "allowIdpInitiated",
      "enableInResponseToValidation",
      "requireTimestamps",
      "wantLogoutRequestSigned",
      "wantLogoutResponseSigned",
    ] as const) {
      if (value.saml[key] !== undefined) {
        if (typeof value.saml[key] !== "boolean") {
          throw new TypeError(`sso.saml.${key} must be a boolean`);
        }
        saml[key] = value.saml[key];
      }
    }
    for (const [key, max] of [
      ["requestTTL", 86_400_000],
      ["logoutRequestTTL", 86_400_000],
      ["clockSkew", 3_600_000],
      ["maxResponseSize", 16_777_216],
      ["maxMetadataSize", 16_777_216],
    ] as const) {
      if (value.saml[key] !== undefined) {
        saml[key] = apiKeyInteger(value.saml[key], `sso.saml.${key}`, 0, max);
      }
    }
    if (value.saml.idpInitiatedCallbackUrl !== undefined) {
      const url = value.saml.idpInitiatedCallbackUrl;
      if (
        typeof url !== "string" ||
        url.length === 0 ||
        url.length > 2048 ||
        hasControlCharacter(url) ||
        url.includes("#")
      ) {
        throw new TypeError(
          "sso.saml.idpInitiatedCallbackUrl must be an absolute URL or root-relative path",
        );
      }
      if (url.startsWith("/")) {
        if (url.startsWith("//")) {
          throw new TypeError(
            "sso.saml.idpInitiatedCallbackUrl must be an absolute URL or root-relative path",
          );
        }
      } else {
        try {
          const parsed = new URL(url);
          if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
            throw new Error("scheme");
          }
        } catch {
          throw new TypeError(
            "sso.saml.idpInitiatedCallbackUrl must be an absolute URL or root-relative path",
          );
        }
      }
      saml.idpInitiatedCallbackUrl = url;
    }
    if (value.saml.algorithms !== undefined) {
      if (!isPlainRecord(value.saml.algorithms)) {
        throw new TypeError("sso.saml.algorithms must be a plain object");
      }
      rejectCallbackValue(value.saml.algorithms, "sso.saml.algorithms");
      assertKnownKeys(
        value.saml.algorithms,
        new Set([
          "onDeprecated",
          "allowedSignatureAlgorithms",
          "allowedDigestAlgorithms",
          "allowedKeyEncryptionAlgorithms",
          "allowedDataEncryptionAlgorithms",
        ]),
        "sso.saml.algorithms",
      );
      const algorithms: NonNullable<
        NonNullable<ProfileSsoConfig["saml"]>["algorithms"]
      > = {};
      if (value.saml.algorithms.onDeprecated !== undefined) {
        const mode = value.saml.algorithms.onDeprecated;
        if (mode !== "reject" && mode !== "warn" && mode !== "allow") {
          throw new TypeError(
            "sso.saml.algorithms.onDeprecated must be reject, warn or allow",
          );
        }
        algorithms.onDeprecated = mode;
      }
      for (const key of [
        "allowedSignatureAlgorithms",
        "allowedDigestAlgorithms",
        "allowedKeyEncryptionAlgorithms",
        "allowedDataEncryptionAlgorithms",
      ] as const) {
        const list = value.saml.algorithms[key];
        if (list !== undefined) {
          if (
            !Array.isArray(list) ||
            list.length > 64 ||
            list.some(
              (entry) =>
                typeof entry !== "string" ||
                entry.length === 0 ||
                entry.length > 256 ||
                hasControlCharacter(entry),
            )
          ) {
            throw new TypeError(
              `sso.saml.algorithms.${key} must be an array of bounded strings`,
            );
          }
          algorithms[key] = [...list];
        }
      }
      saml.algorithms = algorithms;
    }
    config.saml = saml;
  }
  if (value.defaultSSO !== undefined) {
    if (!Array.isArray(value.defaultSSO)) {
      throw new TypeError("sso.defaultSSO must be an array");
    }
    const entries: NonNullable<ProfileSsoConfig["defaultSSO"]> = [];
    for (const [index, rawEntry] of value.defaultSSO.entries()) {
      const label = `sso.defaultSSO[${index}]`;
      if (!isPlainRecord(rawEntry)) {
        throw new TypeError(`${label} must be a plain object`);
      }
      assertKnownKeys(rawEntry, new Set(["domain", "providerId", "oidcConfig"]), label);
      if (typeof rawEntry.domain !== "string" || rawEntry.domain.trim().length === 0) {
        throw new TypeError(`${label}.domain must be a non-empty string`);
      }
      if (
        typeof rawEntry.providerId !== "string" ||
        rawEntry.providerId.trim().length === 0
      ) {
        throw new TypeError(`${label}.providerId must be a non-empty string`);
      }
      if (!isPlainRecord(rawEntry.oidcConfig)) {
        throw new TypeError(`${label}.oidcConfig must be a plain object`);
      }
      rejectCallbackValue(rawEntry.oidcConfig, `${label}.oidcConfig`);
      assertKnownKeys(
        rawEntry.oidcConfig,
        new Set([
          "issuer",
          "clientId",
          "clientSecret",
          "authorizationEndpoint",
          "tokenEndpoint",
          "jwksEndpoint",
          "userInfoEndpoint",
          "discoveryEndpoint",
          "tokenEndpointAuthentication",
          "pkce",
          "scopes",
          "overrideUserInfo",
        ]),
        `${label}.oidcConfig`,
      );
      const oidc: NonNullable<
        NonNullable<ProfileSsoConfig["defaultSSO"]>[number]["oidcConfig"]
      > = {};
      for (const key of [
        "issuer",
        "clientId",
        "clientSecret",
        "authorizationEndpoint",
        "tokenEndpoint",
        "jwksEndpoint",
        "userInfoEndpoint",
        "discoveryEndpoint",
      ] as const) {
        const field = rawEntry.oidcConfig[key];
        if (field !== undefined) {
          if (
            typeof field !== "string" ||
            field.length === 0 ||
            field.length > 512 ||
            hasControlCharacter(field)
          ) {
            throw new TypeError(`${label}.oidcConfig.${key} must be a non-empty string`);
          }
          oidc[key] = field;
        }
      }
      if (rawEntry.oidcConfig.tokenEndpointAuthentication !== undefined) {
        const method = rawEntry.oidcConfig.tokenEndpointAuthentication;
        if (method !== "client_secret_basic" && method !== "client_secret_post") {
          throw new TypeError(
            `${label}.oidcConfig.tokenEndpointAuthentication must be client_secret_basic or client_secret_post`,
          );
        }
        oidc.tokenEndpointAuthentication = method;
      }
      for (const key of ["pkce", "overrideUserInfo"] as const) {
        const field = rawEntry.oidcConfig[key];
        if (field !== undefined) {
          if (typeof field !== "boolean") {
            throw new TypeError(`${label}.oidcConfig.${key} must be a boolean`);
          }
          oidc[key] = field;
        }
      }
      if (rawEntry.oidcConfig.scopes !== undefined) {
        if (
          !Array.isArray(rawEntry.oidcConfig.scopes) ||
          rawEntry.oidcConfig.scopes.some((scope) => typeof scope !== "string")
        ) {
          throw new TypeError(`${label}.oidcConfig.scopes must be an array of strings`);
        }
        oidc.scopes = [...rawEntry.oidcConfig.scopes];
      }
      if (
        oidc.issuer === undefined ||
        oidc.clientId === undefined ||
        oidc.clientSecret === undefined
      ) {
        throw new TypeError(
          `${label}.oidcConfig requires issuer, clientId and clientSecret`,
        );
      }
      entries.push({
        domain: rawEntry.domain,
        providerId: rawEntry.providerId,
        oidcConfig: oidc,
      });
    }
    config.defaultSSO = entries;
  }
  if (value.resolveUser !== undefined) {
    if (!isPlainRecord(value.resolveUser)) {
      throw new TypeError("sso.resolveUser must be a plain object");
    }
    assertKnownKeys(
      value.resolveUser,
      new Set(["mode", "scimConnectionId", "rejectCode", "rejectMessage"]),
      "sso.resolveUser",
    );
    const resolveUser: NonNullable<ProfileSsoConfig["resolveUser"]> = {
      mode: "default",
    };
    if (value.resolveUser.mode !== undefined) {
      if (
        value.resolveUser.mode !== "default" &&
        value.resolveUser.mode !== "scim_active_link"
      ) {
        throw new TypeError(
          "sso.resolveUser.mode must be default or scim_active_link",
        );
      }
      resolveUser.mode = value.resolveUser.mode;
    }
    for (const key of ["scimConnectionId", "rejectCode", "rejectMessage"] as const) {
      const raw = value.resolveUser[key];
      if (raw === undefined) continue;
      if (
        typeof raw !== "string" ||
        raw.length === 0 ||
        raw.length > 255 ||
        hasControlCharacter(raw)
      ) {
        throw new TypeError(`sso.resolveUser.${key} must be a bounded string`);
      }
      resolveUser[key] = raw;
    }
    if (resolveUser.mode === "scim_active_link" && resolveUser.scimConnectionId === undefined) {
      throw new TypeError(
        "sso.resolveUser.scimConnectionId is required for scim_active_link",
      );
    }
    config.resolveUser = resolveUser;
  }
  if (value.schema !== undefined) {
    if (!isPlainRecord(value.schema)) {
      throw new TypeError("sso.schema must be a plain object");
    }
    assertKnownKeys(value.schema, new Set(["ssoProvider"]), "sso.schema");
    if (value.schema.ssoProvider !== undefined) {
      if (!isPlainRecord(value.schema.ssoProvider)) {
        throw new TypeError("sso.schema.ssoProvider must be a plain object");
      }
      assertKnownKeys(
        value.schema.ssoProvider,
        new Set(["modelName", "fields", "additionalFields"]),
        "sso.schema.ssoProvider",
      );
      const schema: NonNullable<NonNullable<ProfileSsoConfig["schema"]>["ssoProvider"]> = {};
      if (value.schema.ssoProvider.modelName !== undefined) {
        if (
          typeof value.schema.ssoProvider.modelName !== "string" ||
          !/^[A-Za-z_][A-Za-z0-9_]{0,62}$/.test(
            value.schema.ssoProvider.modelName,
          )
        ) {
          throw new TypeError(
            "sso.schema.ssoProvider.modelName must be a valid identifier",
          );
        }
        schema.modelName = value.schema.ssoProvider.modelName;
      }
      if (value.schema.ssoProvider.fields !== undefined) {
        if (!isPlainRecord(value.schema.ssoProvider.fields)) {
          throw new TypeError(
            "sso.schema.ssoProvider.fields must be a plain object",
          );
        }
        const fields: Record<string, string> = {};
        const allowedFields = new Set([
          "issuer",
          "oidcConfig",
          "samlConfig",
          "userId",
          "providerId",
          "organizationId",
          "domain",
          "domainVerified",
        ]);
        for (const [key, raw] of Object.entries(
          value.schema.ssoProvider.fields,
        )) {
          if (!allowedFields.has(key)) {
            throw new TypeError(
              `sso.schema.ssoProvider.fields contains unsupported field ${key}`,
            );
          }
          if (
            typeof raw !== "string" ||
            !/^[A-Za-z_][A-Za-z0-9_]{0,62}$/.test(raw)
          ) {
            throw new TypeError(
              `sso.schema.ssoProvider.fields.${key} must be a valid column identifier`,
            );
          }
          fields[key] = raw;
        }
        schema.fields = fields;
      }
      if (value.schema.ssoProvider.additionalFields !== undefined) {
        if (!isPlainRecord(value.schema.ssoProvider.additionalFields)) {
          throw new TypeError(
            "sso.schema.ssoProvider.additionalFields must be a plain object",
          );
        }
        rejectCallbackValue(
          value.schema.ssoProvider.additionalFields,
          "sso.schema.ssoProvider.additionalFields",
        );
        schema.additionalFields = value.schema.ssoProvider
          .additionalFields as Record<string, unknown>;
      }
      if (Object.keys(schema).length > 0) {
        config.schema = { ssoProvider: schema };
      }
    }
  }
  return config;
}

const SCIM_SCOPE_VALUES = new Set([
  "scim.users.read",
  "scim.users.write",
  "scim.groups.read",
  "scim.groups.write",
]);

const SCIM_MODEL_NAMES: readonly ProfileScimModelName[] = [
  "scimConnectionBinding",
  "scimIdentityTombstone",
  "scimSubject",
  "scimUser",
  "scimProjectionGrant",
  "scimGroup",
  "scimGroupMember",
  "scimManagedConnection",
  "scimManagedCredential",
  "scimManagedConnectionEvent",
];

function parseScimScopes(value: unknown, label: string): string[] {
  if (!Array.isArray(value) || value.length === 0) {
    throw new TypeError(`${label} must be a non-empty array of SCIM scopes`);
  }
  const scopes: string[] = [];
  for (const entry of value) {
    if (typeof entry !== "string" || !SCIM_SCOPE_VALUES.has(entry)) {
      throw new TypeError(`${label} contains an unsupported SCIM scope`);
    }
    if (scopes.includes(entry)) {
      throw new TypeError(`${label} must not contain duplicate SCIM scopes`);
    }
    scopes.push(entry);
  }
  return scopes;
}

export function parseScimConfig(value: unknown): ProfileScimConfig {
  if (!isPlainRecord(value)) {
    throw new TypeError("Profile scim must be a plain object");
  }
  assertKnownKeys(
    value,
    new Set([
      "connections",
      "managedConnections",
      "dynamicCredentials",
      "identity",
      "organizationProjection",
      "compatibility",
      "schema",
    ]),
    "scim",
  );
  const config: ProfileScimConfig = {};
  if (value.connections !== undefined) {
    if (!Array.isArray(value.connections)) {
      throw new TypeError("scim.connections must be an array");
    }
    const connections: ProfileScimConnection[] = [];
    for (const [index, raw] of value.connections.entries()) {
      const label = `scim.connections[${index}]`;
      if (!isPlainRecord(raw)) {
        throw new TypeError(`${label} must be a plain object`);
      }
      assertKnownKeys(
        raw,
        new Set(["id", "provisioningDomainId", "credentials"]),
        label,
      );
      if (
        typeof raw.id !== "string" ||
        raw.id.length === 0 ||
        raw.id.length > 255 ||
        raw.id !== raw.id.trim() ||
        hasControlCharacter(raw.id)
      ) {
        throw new TypeError(`${label}.id must be a trimmed bounded identifier`);
      }
      if (!Array.isArray(raw.credentials)) {
        throw new TypeError(`${label}.credentials must be an array`);
      }
      const credentials: ProfileScimCredential[] = [];
      for (const [credentialIndex, rawCredential] of raw.credentials.entries()) {
        const credLabel = `${label}.credentials[${credentialIndex}]`;
        if (!isPlainRecord(rawCredential)) {
          throw new TypeError(`${credLabel} must be a plain object`);
        }
        assertKnownKeys(
          rawCredential,
          new Set(["id", "token", "scopes", "expiresInSeconds"]),
          credLabel,
        );
        if (
          typeof rawCredential.id !== "string" ||
          rawCredential.id.length === 0 ||
          rawCredential.id.length > 255 ||
          rawCredential.id !== rawCredential.id.trim()
        ) {
          throw new TypeError(`${credLabel}.id must be a trimmed identifier`);
        }
        if (
          typeof rawCredential.token !== "string" ||
          rawCredential.token.length === 0 ||
          /\s/.test(rawCredential.token)
        ) {
          throw new TypeError(`${credLabel}.token must be non-empty without whitespace`);
        }
        const credential: ProfileScimCredential = {
          id: rawCredential.id,
          token: rawCredential.token,
        };
        if (rawCredential.scopes !== undefined) {
          credential.scopes = parseScimScopes(
            rawCredential.scopes,
            `${credLabel}.scopes`,
          );
        }
        if (rawCredential.expiresInSeconds !== undefined) {
          if (
            typeof rawCredential.expiresInSeconds !== "number" ||
            !Number.isFinite(rawCredential.expiresInSeconds)
          ) {
            throw new TypeError(
              `${credLabel}.expiresInSeconds must be a finite number`,
            );
          }
          credential.expiresInSeconds = rawCredential.expiresInSeconds;
        }
        credentials.push(credential);
      }
      const connection: ProfileScimConnection = {
        id: raw.id,
        credentials,
      };
      if (raw.provisioningDomainId !== undefined) {
        if (
          typeof raw.provisioningDomainId !== "string" ||
          raw.provisioningDomainId.length === 0 ||
          raw.provisioningDomainId.length > 255 ||
          raw.provisioningDomainId !== raw.provisioningDomainId.trim()
        ) {
          throw new TypeError(
            `${label}.provisioningDomainId must be a trimmed bounded identifier`,
          );
        }
        connection.provisioningDomainId = raw.provisioningDomainId;
      }
      connections.push(connection);
    }
    config.connections = connections;
  }
  if (value.managedConnections !== undefined) {
    if (!isPlainRecord(value.managedConnections)) {
      throw new TypeError("scim.managedConnections must be a plain object");
    }
    assertKnownKeys(
      value.managedConnections,
      new Set([
        "credentialHashSecret",
        "maxActiveCredentials",
        "lastUsedWriteIntervalSeconds",
      ]),
      "scim.managedConnections",
    );
    const managed: ProfileScimManagedConnections = {};
    if (value.managedConnections.credentialHashSecret !== undefined) {
      if (
        typeof value.managedConnections.credentialHashSecret !== "string" ||
        value.managedConnections.credentialHashSecret.length < 32 ||
        hasControlCharacter(value.managedConnections.credentialHashSecret)
      ) {
        throw new TypeError(
          "scim.managedConnections.credentialHashSecret must be at least 32 characters",
        );
      }
      managed.credentialHashSecret = value.managedConnections.credentialHashSecret;
    }
    if (value.managedConnections.maxActiveCredentials !== undefined) {
      managed.maxActiveCredentials = apiKeyInteger(
        value.managedConnections.maxActiveCredentials,
        "scim.managedConnections.maxActiveCredentials",
        1,
        100,
      );
    }
    if (value.managedConnections.lastUsedWriteIntervalSeconds !== undefined) {
      managed.lastUsedWriteIntervalSeconds = apiKeyInteger(
        value.managedConnections.lastUsedWriteIntervalSeconds,
        "scim.managedConnections.lastUsedWriteIntervalSeconds",
        0,
        86_400,
      );
    }
    config.managedConnections = managed;
  }
  if (value.dynamicCredentials !== undefined) {
    if (!Array.isArray(value.dynamicCredentials)) {
      throw new TypeError("scim.dynamicCredentials must be an array");
    }
    const credentials: ProfileScimDynamicCredential[] = [];
    for (const [index, raw] of value.dynamicCredentials.entries()) {
      const label = `scim.dynamicCredentials[${index}]`;
      if (!isPlainRecord(raw)) {
        throw new TypeError(`${label} must be a plain object`);
      }
      assertKnownKeys(
        raw,
        new Set([
          "token",
          "kind",
          "connectionId",
          "provisioningDomainId",
          "credentialId",
          "scopes",
          "expiresInSeconds",
          "connection",
        ]),
        label,
      );
      if (
        typeof raw.token !== "string" ||
        raw.token.length === 0 ||
        /\s/.test(raw.token)
      ) {
        throw new TypeError(`${label}.token must be non-empty without whitespace`);
      }
      const credential: ProfileScimDynamicCredential = { token: raw.token };
      if (raw.kind !== undefined) {
        const kinds = new Set([
          "declared",
          "resolved",
          "invalid",
          "ambiguous",
          "throw",
          "null",
        ]);
        if (typeof raw.kind !== "string" || !kinds.has(raw.kind)) {
          throw new TypeError(`${label}.kind is unsupported`);
        }
        credential.kind = raw.kind as NonNullable<
          ProfileScimDynamicCredential["kind"]
        >;
      }
      for (const key of [
        "connectionId",
        "provisioningDomainId",
        "credentialId",
      ] as const) {
        if (raw[key] === undefined) continue;
        if (
          typeof raw[key] !== "string" ||
          raw[key].length === 0 ||
          raw[key].length > 255 ||
          hasControlCharacter(raw[key])
        ) {
          throw new TypeError(`${label}.${key} must be a bounded string`);
        }
        credential[key] = raw[key];
      }
      if (raw.scopes !== undefined) {
        credential.scopes = parseScimScopes(raw.scopes, `${label}.scopes`);
      }
      if (raw.expiresInSeconds !== undefined) {
        if (
          typeof raw.expiresInSeconds !== "number" ||
          !Number.isFinite(raw.expiresInSeconds)
        ) {
          throw new TypeError(`${label}.expiresInSeconds must be a finite number`);
        }
        credential.expiresInSeconds = raw.expiresInSeconds;
      }
      if (raw.connection !== undefined) {
        if (!isPlainRecord(raw.connection)) {
          throw new TypeError(`${label}.connection must be a plain object`);
        }
        assertKnownKeys(
          raw.connection,
          new Set(["id", "provisioningDomainId"]),
          `${label}.connection`,
        );
        if (
          typeof raw.connection.id !== "string" ||
          typeof raw.connection.provisioningDomainId !== "string"
        ) {
          throw new TypeError(
            `${label}.connection requires string id and provisioningDomainId`,
          );
        }
        credential.connection = {
          id: raw.connection.id,
          provisioningDomainId: raw.connection.provisioningDomainId,
        };
      }
      credentials.push(credential);
    }
    config.dynamicCredentials = credentials;
  }
  if (value.identity !== undefined) {
    if (!isPlainRecord(value.identity)) {
      throw new TypeError("scim.identity must be a plain object");
    }
    assertKnownKeys(
      value.identity,
      new Set([
        "resolveMode",
        "linkProfile",
        "linkEmails",
        "rejectCode",
        "rejectMessage",
      ]),
      "scim.identity",
    );
    const identity: ProfileScimIdentityConfig = {};
    if (value.identity.resolveMode !== undefined) {
      if (
        value.identity.resolveMode !== "create" &&
        value.identity.resolveMode !== "link_by_email" &&
        value.identity.resolveMode !== "reject"
      ) {
        throw new TypeError(
          "scim.identity.resolveMode must be create, link_by_email or reject",
        );
      }
      identity.resolveMode = value.identity.resolveMode;
    }
    if (value.identity.linkProfile !== undefined) {
      if (
        value.identity.linkProfile !== "manage" &&
        value.identity.linkProfile !== "preserve"
      ) {
        throw new TypeError(
          "scim.identity.linkProfile must be manage or preserve",
        );
      }
      identity.linkProfile = value.identity.linkProfile;
    }
    if (value.identity.linkEmails !== undefined) {
      if (
        !Array.isArray(value.identity.linkEmails) ||
        value.identity.linkEmails.some(
          (entry) => typeof entry !== "string" || entry.length === 0,
        )
      ) {
        throw new TypeError("scim.identity.linkEmails must be an array of emails");
      }
      identity.linkEmails = [...value.identity.linkEmails];
    }
    for (const key of ["rejectCode", "rejectMessage"] as const) {
      const raw = value.identity[key];
      if (raw === undefined) continue;
      if (
        typeof raw !== "string" ||
        raw.length === 0 ||
        raw.length > 255 ||
        hasControlCharacter(raw)
      ) {
        throw new TypeError(`scim.identity.${key} must be a bounded string`);
      }
      identity[key] = raw;
    }
    config.identity = identity;
  }
  if (value.organizationProjection !== undefined) {
    if (!isPlainRecord(value.organizationProjection)) {
      throw new TypeError("scim.organizationProjection must be a plain object");
    }
    assertKnownKeys(
      value.organizationProjection,
      new Set([
        "enabled",
        "membershipSource",
        "defaultRole",
        "roleMappings",
      ]),
      "scim.organizationProjection",
    );
    const projection: ProfileScimOrganizationProjection = {};
    if (value.organizationProjection.enabled !== undefined) {
      if (typeof value.organizationProjection.enabled !== "boolean") {
        throw new TypeError(
          "scim.organizationProjection.enabled must be a boolean",
        );
      }
      projection.enabled = value.organizationProjection.enabled;
    }
    if (value.organizationProjection.membershipSource !== undefined) {
      if (value.organizationProjection.membershipSource !== "groups") {
        throw new TypeError(
          "scim.organizationProjection.membershipSource must be groups",
        );
      }
      projection.membershipSource = "groups";
    }
    if (value.organizationProjection.defaultRole !== undefined) {
      if (
        typeof value.organizationProjection.defaultRole !== "string" ||
        value.organizationProjection.defaultRole.length === 0 ||
        value.organizationProjection.defaultRole.length > 64 ||
        hasControlCharacter(value.organizationProjection.defaultRole)
      ) {
        throw new TypeError(
          "scim.organizationProjection.defaultRole must be a bounded role",
        );
      }
      projection.defaultRole = value.organizationProjection.defaultRole;
    }
    if (value.organizationProjection.roleMappings !== undefined) {
      if (!Array.isArray(value.organizationProjection.roleMappings)) {
        throw new TypeError(
          "scim.organizationProjection.roleMappings must be an array",
        );
      }
      const mappings: ProfileScimRoleMapping[] = [];
      for (const [index, raw] of value.organizationProjection.roleMappings.entries()) {
        const label = `scim.organizationProjection.roleMappings[${index}]`;
        if (!isPlainRecord(raw)) {
          throw new TypeError(`${label} must be a plain object`);
        }
        assertKnownKeys(
          raw,
          new Set(["groupExternalId", "groupDisplayName", "roles"]),
          label,
        );
        if (
          raw.groupExternalId === undefined &&
          raw.groupDisplayName === undefined
        ) {
          throw new TypeError(
            `${label} requires groupExternalId or groupDisplayName`,
          );
        }
        const mapping: ProfileScimRoleMapping = { roles: [] };
        for (const key of ["groupExternalId", "groupDisplayName"] as const) {
          if (raw[key] === undefined) continue;
          if (
            typeof raw[key] !== "string" ||
            raw[key].length === 0 ||
            hasControlCharacter(raw[key])
          ) {
            throw new TypeError(`${label}.${key} must be a bounded string`);
          }
          mapping[key] = raw[key];
        }
        if (
          !Array.isArray(raw.roles) ||
          raw.roles.length === 0 ||
          raw.roles.some(
            (role) =>
              typeof role !== "string" ||
              role.length === 0 ||
              role.length > 64 ||
              hasControlCharacter(role),
          )
        ) {
          throw new TypeError(`${label}.roles must be a non-empty string array`);
        }
        mapping.roles = [...raw.roles];
        mappings.push(mapping);
      }
      projection.roleMappings = mappings;
    }
    config.organizationProjection = projection;
  }
  if (value.compatibility !== undefined) {
    if (!isPlainRecord(value.compatibility)) {
      throw new TypeError("scim.compatibility must be a plain object");
    }
    assertKnownKeys(
      value.compatibility,
      new Set(["microsoftEntra"]),
      "scim.compatibility",
    );
    if (value.compatibility.microsoftEntra !== undefined) {
      if (!isPlainRecord(value.compatibility.microsoftEntra)) {
        throw new TypeError(
          "scim.compatibility.microsoftEntra must be a plain object",
        );
      }
      assertKnownKeys(
        value.compatibility.microsoftEntra,
        new Set(["acceptLegacyGroupSchema"]),
        "scim.compatibility.microsoftEntra",
      );
      const entra: { acceptLegacyGroupSchema?: boolean } = {};
      if (
        value.compatibility.microsoftEntra.acceptLegacyGroupSchema !== undefined
      ) {
        if (
          typeof value.compatibility.microsoftEntra.acceptLegacyGroupSchema !==
          "boolean"
        ) {
          throw new TypeError(
            "scim.compatibility.microsoftEntra.acceptLegacyGroupSchema must be a boolean",
          );
        }
        entra.acceptLegacyGroupSchema =
          value.compatibility.microsoftEntra.acceptLegacyGroupSchema;
      }
      config.compatibility = { microsoftEntra: entra };
    }
  }
  if (value.schema !== undefined) {
    if (!isPlainRecord(value.schema)) {
      throw new TypeError("scim.schema must be a plain object");
    }
    assertKnownKeys(value.schema, new Set(SCIM_MODEL_NAMES), "scim.schema");
    const schema: Partial<
      Record<
        ProfileScimModelName,
        { modelName?: string; fields?: Record<string, string> }
      >
    > = {};
    for (const model of SCIM_MODEL_NAMES) {
      const raw = value.schema[model];
      if (raw === undefined) continue;
      if (!isPlainRecord(raw)) {
        throw new TypeError(`scim.schema.${model} must be a plain object`);
      }
      assertKnownKeys(
        raw,
        new Set(["modelName", "fields"]),
        `scim.schema.${model}`,
      );
      const entry: { modelName?: string; fields?: Record<string, string> } = {};
      if (raw.modelName !== undefined) {
        if (
          typeof raw.modelName !== "string" ||
          !/^[A-Za-z_][A-Za-z0-9_]{0,62}$/.test(raw.modelName)
        ) {
          throw new TypeError(
            `scim.schema.${model}.modelName must be a valid identifier`,
          );
        }
        entry.modelName = raw.modelName;
      }
      if (raw.fields !== undefined) {
        if (!isPlainRecord(raw.fields)) {
          throw new TypeError(`scim.schema.${model}.fields must be a plain object`);
        }
        const fields: Record<string, string> = {};
        for (const [key, rawColumn] of Object.entries(raw.fields)) {
          if (
            typeof rawColumn !== "string" ||
            !/^[A-Za-z_][A-Za-z0-9_]{0,62}$/.test(rawColumn)
          ) {
            throw new TypeError(
              `scim.schema.${model}.fields.${key} must be a valid column identifier`,
            );
          }
          fields[key] = rawColumn;
        }
        entry.fields = fields;
      }
      if (Object.keys(entry).length > 0) {
        schema[model] = entry;
      }
    }
    config.schema = schema;
  }
  return config;
}

export function parseCimdConfig(value: unknown): ProfileCimdConfig {
  if (!isPlainRecord(value)) {
    throw new TypeError("Profile cimd must be a plain object");
  }
  assertKnownKeys(
    value,
    new Set([
      "metadataProfile",
      "metadataRevalidationInterval",
      "metadataStaleIfError",
      "maxCacheEntries",
      "originBoundFields",
      "metadataFetchPolicy",
      "allowedOrigins",
      "allowCrossOriginJwks",
      "crossOriginJwksOrigins",
      "clientStoreEnabled",
    ]),
    "cimd",
  );
  const config: ProfileCimdConfig = {};
  if (value.metadataProfile !== undefined) {
    if (value.metadataProfile !== "mcp-2026-07-28") {
      throw new TypeError("cimd.metadataProfile is not supported");
    }
    config.metadataProfile = value.metadataProfile;
  }
  if (value.metadataRevalidationInterval !== undefined) {
    config.metadataRevalidationInterval = parseCimdDurationSeconds(
      value.metadataRevalidationInterval,
      "cimd.metadataRevalidationInterval",
      31_536_000,
    );
  }
  if (value.metadataStaleIfError !== undefined) {
    config.metadataStaleIfError = parseCimdDurationSeconds(
      value.metadataStaleIfError,
      "cimd.metadataStaleIfError",
      86_400,
    );
  }
  if (value.maxCacheEntries !== undefined) {
    config.maxCacheEntries = apiKeyInteger(value.maxCacheEntries, "cimd.maxCacheEntries", 1, 100_000);
  }
  if (value.originBoundFields !== undefined) {
    config.originBoundFields = oauthProviderStringList(
      value.originBoundFields,
      "cimd.originBoundFields",
      64,
      128,
    );
  }
  if (value.metadataFetchPolicy !== undefined) {
    if (!isPlainRecord(value.metadataFetchPolicy)) {
      throw new TypeError("cimd.metadataFetchPolicy must be a plain object");
    }
    assertKnownKeys(
      value.metadataFetchPolicy,
      new Set([
        "minimumFetchInterval",
        "maximumConcurrentFetches",
        "maximumConcurrentFetchesPerOrigin",
        "maximumFetchesPerMinute",
        "maximumFetchesPerOriginPerMinute",
      ]),
      "cimd.metadataFetchPolicy",
    );
    const policy: ProfileCimdMetadataFetchPolicy = {};
    if (value.metadataFetchPolicy.minimumFetchInterval !== undefined) {
      policy.minimumFetchInterval = parseCimdDurationSeconds(
        value.metadataFetchPolicy.minimumFetchInterval,
        "cimd.metadataFetchPolicy.minimumFetchInterval",
        86_400,
      );
    }
    for (const key of [
      "maximumConcurrentFetches",
      "maximumConcurrentFetchesPerOrigin",
      "maximumFetchesPerMinute",
      "maximumFetchesPerOriginPerMinute",
    ] as const) {
      if (value.metadataFetchPolicy[key] !== undefined) {
        policy[key] = apiKeyInteger(
          value.metadataFetchPolicy[key],
          `cimd.metadataFetchPolicy.${key}`,
          1,
          100_000,
        );
      }
    }
    config.metadataFetchPolicy = policy;
  }
  if (value.allowedOrigins !== undefined) {
    config.allowedOrigins = oauthProviderOriginList(value.allowedOrigins, "cimd.allowedOrigins", false);
  }
  if (value.allowCrossOriginJwks !== undefined) {
    if (typeof value.allowCrossOriginJwks !== "boolean") {
      throw new TypeError("cimd.allowCrossOriginJwks must be a boolean");
    }
    config.allowCrossOriginJwks = value.allowCrossOriginJwks;
  }
  if (value.crossOriginJwksOrigins !== undefined) {
    config.crossOriginJwksOrigins = oauthProviderOriginList(
      value.crossOriginJwksOrigins,
      "cimd.crossOriginJwksOrigins",
      false,
    );
  }
  if (config.allowCrossOriginJwks === true && (config.crossOriginJwksOrigins?.length ?? 0) === 0) {
    throw new TypeError("cimd.allowCrossOriginJwks requires crossOriginJwksOrigins");
  }
  if (value.clientStoreEnabled !== undefined) {
    if (value.clientStoreEnabled !== true) {
      throw new TypeError("cimd.clientStoreEnabled must be true");
    }
    config.clientStoreEnabled = true;
  }
  return config;
}

export function parseOAuthProviderConfig(
  value: unknown,
): ProfileOAuthProviderConfig {
  if (!isPlainRecord(value)) {
    throw new TypeError("Profile oauthProvider must be a plain object");
  }
  assertKnownKeys(
    value,
    new Set([
      "scopes",
      "requireOpenId",
      "loginPage",
      "consentPage",
      "allowDynamicClientRegistration",
      "allowUnauthenticatedClientRegistration",
      "allowPublicClientPrelogin",
      "disableJwtPlugin",
      "grantTypes",
      "allowInsecureRedirectOrigins",
      "validateRedirectOrigins",
      "pairwiseSecret",
      "clientRegistrationDefaultScopes",
      "clientRegistrationAllowedScopes",
      "clientRegistrationRequirePKCE",
      "clientRegistrationDefaultApplicationType",
      "clientRegistrationClientSecretExpiration",
      "prefixClientSecret",
      "storeClientSecret",
      "advertisedScopesSupported",
      "advertisedClaimsSupported",
      "advertisedTokenEndpointAuthMethodsSupported",
      "clientReferenceMode",
      "clientReferenceValue",
      "clientPrivileges",
      "trustedClientIds",
      "allowClientKeyRotation",
      "assertionMaxLifetime",
      "assertionClockTolerance",
      "codeExpiresIn",
      "accessTokenExpiresIn",
      "m2mAccessTokenExpiresIn",
      "idTokenExpiresIn",
      "refreshTokenExpiresIn",
      "refreshTokenReuseInterval",
      "prefixOpaqueAccessToken",
      "prefixRefreshToken",
      "dpopProofMaxAgeSeconds",
      "dpopSigningAlgorithms",
      "signup",
      "selectAccount",
      "postLogin",
      "initialAccessTokens",
      "resources",
      "resourceSeedMode",
      "resourceSeedScope",
      "enforcePerClientResources",
      "clientRegistrationDefaultResources",
      "clientRegistrationAllowedResources",
      "identifierValidatorAllowedPrefixes",
      "identifierValidatorDeniedPrefixes",
      "resourcePrivileges",
      "schema",
    ]),
    "oauthProvider",
  );
  rejectCallbackValue(value, "oauthProvider");
  const config: ProfileOAuthProviderConfig = {};
  const boolKey = (
    key: keyof ProfileOAuthProviderConfig,
    label: string,
  ): void => {
    const raw = value[key as string];
    if (raw === undefined) return;
    if (typeof raw !== "boolean") {
      throw new TypeError(`oauthProvider.${label} must be a boolean`);
    }
    (config as Record<string, unknown>)[key as string] = raw;
  };
  if (value.loginPage === undefined) {
    throw new TypeError("oauthProvider.loginPage is required");
  }
  if (value.consentPage === undefined) {
    throw new TypeError("oauthProvider.consentPage is required");
  }
  config.loginPage = apiKeyBoundedString(
    value.loginPage,
    "oauthProvider.loginPage",
    2048,
  );
  config.consentPage = apiKeyBoundedString(
    value.consentPage,
    "oauthProvider.consentPage",
    2048,
  );
  if (value.scopes !== undefined) {
    config.scopes = oauthProviderStringList(
      value.scopes,
      "oauthProvider.scopes",
      64,
      256,
      { pattern: OAUTH_PROVIDER_SCOPE_TOKEN },
    );
  }
  boolKey("requireOpenId", "requireOpenId");
  boolKey("allowDynamicClientRegistration", "allowDynamicClientRegistration");
  boolKey(
    "allowUnauthenticatedClientRegistration",
    "allowUnauthenticatedClientRegistration",
  );
  boolKey("allowPublicClientPrelogin", "allowPublicClientPrelogin");
  boolKey("disableJwtPlugin", "disableJwtPlugin");
  boolKey("clientRegistrationRequirePKCE", "clientRegistrationRequirePKCE");
  boolKey("allowClientKeyRotation", "allowClientKeyRotation");
  if (value.grantTypes !== undefined) {
    const grantTypes = oauthProviderStringList(
      value.grantTypes,
      "oauthProvider.grantTypes",
      16,
      128,
      { unique: true },
    );
    for (const [index, grantType] of grantTypes.entries()) {
      if (!OAUTH_PROVIDER_GRANT_TYPES.has(grantType)) {
        throw new TypeError(
          `oauthProvider.grantTypes[${index}] is not supported`,
        );
      }
    }
    if (
      grantTypes.includes("refresh_token") &&
      !grantTypes.includes("authorization_code")
    ) {
      throw new TypeError(
        "oauthProvider.grantTypes refresh_token requires authorization_code",
      );
    }
    config.grantTypes = grantTypes;
  }
  if (value.allowInsecureRedirectOrigins !== undefined) {
    config.allowInsecureRedirectOrigins = oauthProviderOriginList(
      value.allowInsecureRedirectOrigins,
      "oauthProvider.allowInsecureRedirectOrigins",
      false,
    );
  }
  if (value.validateRedirectOrigins !== undefined) {
    config.validateRedirectOrigins = oauthProviderOriginList(
      value.validateRedirectOrigins,
      "oauthProvider.validateRedirectOrigins",
      true,
    );
  }
  if (value.pairwiseSecret !== undefined) {
    if (
      typeof value.pairwiseSecret !== "string" ||
      value.pairwiseSecret.length < 32 ||
      value.pairwiseSecret.length > 4096 ||
      hasControlCharacter(value.pairwiseSecret)
    ) {
      throw new TypeError(
        "oauthProvider.pairwiseSecret must be a string of at least 32 characters",
      );
    }
    config.pairwiseSecret = value.pairwiseSecret;
  }
  for (const key of [
    "clientRegistrationDefaultScopes",
    "clientRegistrationAllowedScopes",
  ] as const) {
    if (value[key] !== undefined) {
      config[key] = oauthProviderStringList(
        value[key],
        `oauthProvider.${key}`,
        64,
        256,
        { pattern: OAUTH_PROVIDER_SCOPE_TOKEN },
      );
    }
  }
  if (value.clientRegistrationDefaultApplicationType !== undefined) {
    const kind = value.clientRegistrationDefaultApplicationType;
    if (kind !== "web" && kind !== "native" && kind !== "infer") {
      throw new TypeError(
        "oauthProvider.clientRegistrationDefaultApplicationType must be web, native or infer",
      );
    }
    config.clientRegistrationDefaultApplicationType = kind;
  }
  if (value.clientRegistrationClientSecretExpiration !== undefined) {
    config.clientRegistrationClientSecretExpiration = apiKeyInteger(
      value.clientRegistrationClientSecretExpiration,
      "oauthProvider.clientRegistrationClientSecretExpiration",
      1,
      315_576_000,
    );
  }
  if (value.prefixClientSecret !== undefined) {
    config.prefixClientSecret = apiKeyBoundedString(
      value.prefixClientSecret,
      "oauthProvider.prefixClientSecret",
      128,
    );
  }
  if (value.storeClientSecret !== undefined) {
    if (
      value.storeClientSecret !== "hashed" &&
      value.storeClientSecret !== "encrypted"
    ) {
      throw new TypeError(
        "oauthProvider.storeClientSecret must be hashed or encrypted",
      );
    }
    const disableJwt = value.disableJwtPlugin === true;
    if (disableJwt && value.storeClientSecret === "hashed") {
      throw new TypeError(
        "oauthProvider.storeClientSecret hashed requires the jwt plugin",
      );
    }
    if (!disableJwt && value.storeClientSecret === "encrypted") {
      throw new TypeError(
        "oauthProvider.storeClientSecret encrypted requires disableJwtPlugin",
      );
    }
    config.storeClientSecret = value.storeClientSecret;
  }
  for (const key of [
    "advertisedScopesSupported",
    "advertisedClaimsSupported",
    "advertisedTokenEndpointAuthMethodsSupported",
  ] as const) {
    if (value[key] !== undefined) {
      const list = oauthProviderStringList(
        value[key],
        `oauthProvider.${key}`,
        64,
        256,
        { unique: key === "advertisedTokenEndpointAuthMethodsSupported" },
      );
      if (key === "advertisedTokenEndpointAuthMethodsSupported") {
        for (const [index, method] of list.entries()) {
          if (!OAUTH_PROVIDER_AUTH_METHODS.has(method)) {
            throw new TypeError(
              `oauthProvider.${key}[${index}] is not a supported token endpoint auth method`,
            );
          }
        }
      }
      config[key] = list;
    }
  }
  const effectiveScopes = config.scopes ?? [
    "openid",
    "profile",
    "email",
    "offline_access",
  ];
  if (config.requireOpenId === true && !effectiveScopes.includes("openid")) {
    throw new TypeError("oauthProvider.requireOpenId requires openid in scopes");
  }
  if (config.advertisedScopesSupported !== undefined) {
    for (const scope of config.advertisedScopesSupported) {
      if (!effectiveScopes.includes(scope)) {
        throw new TypeError(
          `oauthProvider.advertisedScopesSupported ${scope} not found in scopes`,
        );
      }
    }
  }
  if (value.clientReferenceMode !== undefined) {
    const mode = value.clientReferenceMode;
    if (
      mode !== "none" &&
      mode !== "active_organization" &&
      mode !== "static"
    ) {
      throw new TypeError(
        "oauthProvider.clientReferenceMode must be none, active_organization or static",
      );
    }
    config.clientReferenceMode = mode;
  }
  if (value.clientReferenceValue !== undefined) {
    if (config.clientReferenceMode !== "static") {
      throw new TypeError(
        "oauthProvider.clientReferenceValue requires clientReferenceMode static",
      );
    }
    config.clientReferenceValue = apiKeyBoundedString(
      value.clientReferenceValue,
      "oauthProvider.clientReferenceValue",
      256,
    );
  }
  if (config.clientReferenceMode === "static" && !config.clientReferenceValue) {
    throw new TypeError(
      "oauthProvider.clientReferenceValue is required for static mode",
    );
  }
  if (value.clientPrivileges !== undefined) {
    if (!isPlainRecord(value.clientPrivileges)) {
      throw new TypeError("oauthProvider.clientPrivileges must be a plain object");
    }
    assertKnownKeys(
      value.clientPrivileges,
      new Set([
        "enabled",
        "allowedEmails",
        "allowedRoles",
        "configureClientCredentialsScopes",
      ]),
      "oauthProvider.clientPrivileges",
    );
    rejectCallbackValue(
      value.clientPrivileges,
      "oauthProvider.clientPrivileges",
    );
    if (typeof value.clientPrivileges.enabled !== "boolean") {
      throw new TypeError(
        "oauthProvider.clientPrivileges.enabled must be a boolean",
      );
    }
    const privileges: ProfileOAuthProviderPrivilegesConfig = {
      enabled: value.clientPrivileges.enabled,
    };
    if (value.clientPrivileges.allowedEmails !== undefined) {
      privileges.allowedEmails = oauthProviderStringList(
        value.clientPrivileges.allowedEmails,
        "oauthProvider.clientPrivileges.allowedEmails",
        64,
        320,
        { unique: true },
      );
    }
    if (value.clientPrivileges.allowedRoles !== undefined) {
      privileges.allowedRoles = oauthProviderStringList(
        value.clientPrivileges.allowedRoles,
        "oauthProvider.clientPrivileges.allowedRoles",
        32,
        128,
        { unique: true },
      );
    }
    if (value.clientPrivileges.configureClientCredentialsScopes !== undefined) {
      if (
        typeof value.clientPrivileges.configureClientCredentialsScopes !==
        "boolean"
      ) {
        throw new TypeError(
          "oauthProvider.clientPrivileges.configureClientCredentialsScopes must be a boolean",
        );
      }
      privileges.configureClientCredentialsScopes =
        value.clientPrivileges.configureClientCredentialsScopes;
    }
    config.clientPrivileges = privileges;
  }
  if (value.trustedClientIds !== undefined) {
    config.trustedClientIds = oauthProviderStringList(
      value.trustedClientIds,
      "oauthProvider.trustedClientIds",
      64,
      256,
      { unique: true },
    );
  }
  if (value.assertionMaxLifetime !== undefined) {
    config.assertionMaxLifetime = apiKeyInteger(
      value.assertionMaxLifetime,
      "oauthProvider.assertionMaxLifetime",
      1,
      86400,
    );
  }
  if (value.assertionClockTolerance !== undefined) {
    config.assertionClockTolerance = apiKeyInteger(
      value.assertionClockTolerance,
      "oauthProvider.assertionClockTolerance",
      0,
      315_576_000,
    );
  }
  if (value.codeExpiresIn !== undefined) {
    config.codeExpiresIn = apiKeyInteger(
      value.codeExpiresIn,
      "oauthProvider.codeExpiresIn",
      1,
      315_576_000,
    );
  }
  for (const key of [
    "accessTokenExpiresIn",
    "m2mAccessTokenExpiresIn",
    "idTokenExpiresIn",
    "refreshTokenExpiresIn",
  ] as const) {
    if (value[key] !== undefined) {
      config[key] = apiKeyInteger(
        value[key],
        `oauthProvider.${key}`,
        1,
        315_576_000,
      );
    }
  }
  if (value.refreshTokenReuseInterval !== undefined) {
    config.refreshTokenReuseInterval = apiKeyInteger(
      value.refreshTokenReuseInterval,
      "oauthProvider.refreshTokenReuseInterval",
      0,
      315_576_000,
    );
  }
  const refreshExpires =
    config.refreshTokenExpiresIn ?? 2_592_000;
  if (
    config.refreshTokenReuseInterval !== undefined &&
    config.refreshTokenReuseInterval > refreshExpires
  ) {
    throw new TypeError(
      "oauthProvider.refreshTokenReuseInterval must not exceed refreshTokenExpiresIn",
    );
  }
  for (const key of [
    "prefixOpaqueAccessToken",
    "prefixRefreshToken",
  ] as const) {
    const raw = value[key];
    if (raw === undefined) continue;
    if (
      typeof raw !== "string" ||
      raw.length === 0 ||
      raw.length > 64 ||
      !/^[\x21-\x7e]+$/.test(raw)
    ) {
      throw new TypeError(
        `oauthProvider.${key} must be a printable non-whitespace prefix`,
      );
    }
    config[key] = raw;
  }
  if (value.dpopProofMaxAgeSeconds !== undefined) {
    config.dpopProofMaxAgeSeconds = apiKeyInteger(
      value.dpopProofMaxAgeSeconds,
      "oauthProvider.dpopProofMaxAgeSeconds",
      1,
      86400,
    );
  }
  if (value.dpopSigningAlgorithms !== undefined) {
    const algs = oauthProviderStringList(
      value.dpopSigningAlgorithms,
      "oauthProvider.dpopSigningAlgorithms",
      5,
      32,
      { unique: true },
    );
    for (const [index, alg] of algs.entries()) {
      if (
        alg !== "EdDSA" &&
        alg !== "ES256" &&
        alg !== "ES512" &&
        alg !== "PS256" &&
        alg !== "RS256"
      ) {
        throw new TypeError(
          `oauthProvider.dpopSigningAlgorithms[${index}] is not a supported DPoP signing algorithm`,
        );
      }
    }
    config.dpopSigningAlgorithms = algs;
  }
  if (value.signup !== undefined) {
    if (!isPlainRecord(value.signup)) {
      throw new TypeError("oauthProvider.signup must be a plain object");
    }
    assertKnownKeys(
      value.signup,
      new Set(["page", "shouldRedirect", "redirectPage"]),
      "oauthProvider.signup",
    );
    rejectCallbackValue(value.signup, "oauthProvider.signup");
    const signup: ProfileOAuthProviderSignupConfig = {};
    if (value.signup.page !== undefined) {
      signup.page = apiKeyBoundedString(
        value.signup.page,
        "oauthProvider.signup.page",
        2048,
      );
    }
    if (value.signup.shouldRedirect !== undefined) {
      if (typeof value.signup.shouldRedirect !== "boolean") {
        throw new TypeError("oauthProvider.signup.shouldRedirect must be a boolean");
      }
      signup.shouldRedirect = value.signup.shouldRedirect;
    }
    if (value.signup.redirectPage !== undefined) {
      signup.redirectPage = apiKeyBoundedString(
        value.signup.redirectPage,
        "oauthProvider.signup.redirectPage",
        2048,
      );
    }
    config.signup = signup;
  }
  if (value.selectAccount !== undefined) {
    if (!isPlainRecord(value.selectAccount)) {
      throw new TypeError("oauthProvider.selectAccount must be a plain object");
    }
    assertKnownKeys(
      value.selectAccount,
      new Set(["page", "shouldRedirect"]),
      "oauthProvider.selectAccount",
    );
    rejectCallbackValue(value.selectAccount, "oauthProvider.selectAccount");
    const selectAccount: ProfileOAuthProviderSelectAccountConfig = {};
    if (value.selectAccount.page !== undefined) {
      selectAccount.page = apiKeyBoundedString(
        value.selectAccount.page,
        "oauthProvider.selectAccount.page",
        2048,
      );
    }
    if (value.selectAccount.shouldRedirect !== undefined) {
      if (typeof value.selectAccount.shouldRedirect !== "boolean") {
        throw new TypeError(
          "oauthProvider.selectAccount.shouldRedirect must be a boolean",
        );
      }
      selectAccount.shouldRedirect = value.selectAccount.shouldRedirect;
    }
    config.selectAccount = selectAccount;
  }
  if (value.postLogin !== undefined) {
    if (!isPlainRecord(value.postLogin)) {
      throw new TypeError("oauthProvider.postLogin must be a plain object");
    }
    assertKnownKeys(
      value.postLogin,
      new Set(["page", "shouldRedirect", "consentReferenceId"]),
      "oauthProvider.postLogin",
    );
    rejectCallbackValue(value.postLogin, "oauthProvider.postLogin");
    if (value.postLogin.page === undefined) {
      throw new TypeError("oauthProvider.postLogin.page is required");
    }
    const postLogin: ProfileOAuthProviderPostLoginConfig = {
      page: apiKeyBoundedString(
        value.postLogin.page,
        "oauthProvider.postLogin.page",
        2048,
      ),
    };
    if (value.postLogin.shouldRedirect !== undefined) {
      if (
        typeof value.postLogin.shouldRedirect !== "boolean" &&
        value.postLogin.shouldRedirect !== "when_no_active_organization"
      ) {
        throw new TypeError(
          "oauthProvider.postLogin.shouldRedirect must be a boolean or when_no_active_organization",
        );
      }
      postLogin.shouldRedirect = value.postLogin.shouldRedirect;
    }
    if (value.postLogin.consentReferenceId !== undefined) {
      if (
        value.postLogin.consentReferenceId !== "none" &&
        value.postLogin.consentReferenceId !== "active_organization"
      ) {
        throw new TypeError(
          "oauthProvider.postLogin.consentReferenceId must be none or active_organization",
        );
      }
      postLogin.consentReferenceId = value.postLogin.consentReferenceId;
    }
    config.postLogin = postLogin;
  }
  if (value.initialAccessTokens !== undefined) {
    if (
      !Array.isArray(value.initialAccessTokens) ||
      value.initialAccessTokens.length > 64
    ) {
      throw new TypeError(
        "oauthProvider.initialAccessTokens must be an array of at most 64 entries",
      );
    }
    const tokens: ProfileOAuthProviderInitialAccessToken[] = [];
    const seen = new Set<string>();
    for (const [index, raw] of value.initialAccessTokens.entries()) {
      if (!isPlainRecord(raw)) {
        throw new TypeError(
          `oauthProvider.initialAccessTokens[${index}] must be a plain object`,
        );
      }
      assertKnownKeys(
        raw,
        new Set(["token", "referenceId"]),
        `oauthProvider.initialAccessTokens[${index}]`,
      );
      rejectCallbackValue(raw, `oauthProvider.initialAccessTokens[${index}]`);
      const token = apiKeyBoundedString(
        raw.token,
        `oauthProvider.initialAccessTokens[${index}].token`,
        1024,
      );
      if (seen.has(token)) {
        throw new TypeError(
          `oauthProvider.initialAccessTokens[${index}].token must not be repeated`,
        );
      }
      seen.add(token);
      const entry: ProfileOAuthProviderInitialAccessToken = { token };
      if (raw.referenceId !== undefined) {
        entry.referenceId = apiKeyBoundedString(
          raw.referenceId,
          `oauthProvider.initialAccessTokens[${index}].referenceId`,
          256,
        );
      }
      tokens.push(entry);
    }
    config.initialAccessTokens = tokens;
  }
  if (value.resources !== undefined) {
    config.resources = parseOAuthProviderResources(value.resources);
  }
  if (value.resourceSeedMode !== undefined) {
    if (
      value.resourceSeedMode !== "insertOnly" &&
      value.resourceSeedMode !== "merge" &&
      value.resourceSeedMode !== "overwrite"
    ) {
      throw new TypeError(
        "oauthProvider.resourceSeedMode must be insertOnly, merge or overwrite",
      );
    }
    config.resourceSeedMode = value.resourceSeedMode;
  }
  if (value.resourceSeedScope !== undefined) {
    if (
      value.resourceSeedScope !== "adapter" &&
      value.resourceSeedScope !== "process"
    ) {
      throw new TypeError(
        "oauthProvider.resourceSeedScope must be adapter or process",
      );
    }
    config.resourceSeedScope = value.resourceSeedScope;
  }
  boolKey("enforcePerClientResources", "enforcePerClientResources");
  for (const key of [
    "clientRegistrationDefaultResources",
    "clientRegistrationAllowedResources",
  ] as const) {
    if (value[key] !== undefined) {
      const list = oauthProviderStringList(
        value[key],
        `oauthProvider.${key}`,
        64,
        8192,
        { allowEmpty: true, unique: true },
      );
      for (const [index, entry] of list.entries()) {
        oauthProviderResourceUri(entry, `oauthProvider.${key}[${index}]`);
      }
      config[key] = list;
    }
  }
  for (const key of [
    "identifierValidatorAllowedPrefixes",
    "identifierValidatorDeniedPrefixes",
  ] as const) {
    if (value[key] !== undefined) {
      config[key] = oauthProviderStringList(
        value[key],
        `oauthProvider.${key}`,
        64,
        2048,
        { allowEmpty: true, unique: true },
      );
    }
  }
  if (value.resourcePrivileges !== undefined) {
    if (!isPlainRecord(value.resourcePrivileges)) {
      throw new TypeError(
        "oauthProvider.resourcePrivileges must be a plain object",
      );
    }
    assertKnownKeys(
      value.resourcePrivileges,
      new Set(["enabled", "allowedEmails", "allowedRoles", "actions"]),
      "oauthProvider.resourcePrivileges",
    );
    rejectCallbackValue(value.resourcePrivileges, "oauthProvider.resourcePrivileges");
    if (typeof value.resourcePrivileges.enabled !== "boolean") {
      throw new TypeError(
        "oauthProvider.resourcePrivileges.enabled must be a boolean",
      );
    }
    const privileges: ProfileOAuthProviderResourcePrivilegesConfig = {
      enabled: value.resourcePrivileges.enabled,
    };
    if (value.resourcePrivileges.allowedEmails !== undefined) {
      privileges.allowedEmails = oauthProviderStringList(
        value.resourcePrivileges.allowedEmails,
        "oauthProvider.resourcePrivileges.allowedEmails",
        64,
        320,
        { allowEmpty: true, unique: true },
      );
    }
    if (value.resourcePrivileges.allowedRoles !== undefined) {
      privileges.allowedRoles = oauthProviderStringList(
        value.resourcePrivileges.allowedRoles,
        "oauthProvider.resourcePrivileges.allowedRoles",
        64,
        256,
        { allowEmpty: true, unique: true },
      );
    }
    if (value.resourcePrivileges.actions !== undefined) {
      const actions = oauthProviderStringList(
        value.resourcePrivileges.actions,
        "oauthProvider.resourcePrivileges.actions",
        7,
        64,
        { allowEmpty: true, unique: true },
      );
      for (const action of actions) {
        if (
          !["create", "read", "update", "delete", "list", "link", "unlink"].includes(
            action,
          )
        ) {
          throw new TypeError(
            "oauthProvider.resourcePrivileges.actions contains an unsupported action",
          );
        }
      }
      privileges.actions = actions;
    }
    config.resourcePrivileges = privileges;
  }
  if (config.resources !== undefined) {
    const identifiers = new Set(
      config.resources.map((entry) =>
        typeof entry === "string" ? entry : entry.identifier,
      ),
    );
    for (const key of [
      "clientRegistrationDefaultResources",
      "clientRegistrationAllowedResources",
    ] as const) {
      for (const identifier of config[key] ?? []) {
        if (!identifiers.has(identifier)) {
          throw new TypeError(
            `oauthProvider.${key} resource ${identifier} not found in resources`,
          );
        }
      }
    }
  } else {
    for (const key of [
      "clientRegistrationDefaultResources",
      "clientRegistrationAllowedResources",
    ] as const) {
      if ((config[key] ?? []).length > 0) {
        throw new TypeError(
          `oauthProvider.${key} requires configured resources`,
        );
      }
    }
  }
  if (value.schema !== undefined) {
    config.schema = parseOAuthProviderSchemaConfig(value.schema);
  }
  return config;
}

export function parseJwtConfig(value: unknown): ProfileJwtConfig {
  if (!isPlainRecord(value)) {
    throw new TypeError("Profile jwt must be a plain object");
  }
  assertKnownKeys(
    value,
    new Set([
      "sessionCookieCache",
      "disableSettingJwtHeader",
      "jwks",
      "jwt",
      "schema",
    ]),
    "jwt",
  );
  rejectCallbackValue(value, "jwt");
  for (const forbidden of ["adapter"]) {
    if ((value as Record<string, unknown>)[forbidden] !== undefined) {
      throw new TypeError(
        `jwt.${forbidden} custom callbacks are not supported; use typed local/remote JWKS configuration`,
      );
    }
  }
  const config: ProfileJwtConfig = {};
  for (const key of ["sessionCookieCache", "disableSettingJwtHeader"] as const) {
    if (value[key] !== undefined) {
      if (typeof value[key] !== "boolean") {
        throw new TypeError(`jwt.${key} must be a boolean`);
      }
      config[key] = value[key] as boolean;
    }
  }
  if (value.jwks !== undefined) {
    if (!isPlainRecord(value.jwks)) {
      throw new TypeError("jwt.jwks must be a plain object");
    }
    assertKnownKeys(
      value.jwks,
      new Set([
        "remoteUrl",
        "keyPairConfig",
        "keyPairConfigs",
        "disablePrivateKeyEncryption",
        "rotationInterval",
        "gracePeriod",
        "jwksPath",
      ]),
      "jwt.jwks",
    );
    rejectCallbackValue(value.jwks, "jwt.jwks");
    const jwks: NonNullable<ProfileJwtConfig["jwks"]> = {};
    if (value.jwks.remoteUrl !== undefined) {
      jwks.remoteUrl = apiKeyBoundedString(
        value.jwks.remoteUrl,
        "jwt.jwks.remoteUrl",
        2048,
      );
    }
    if (value.jwks.keyPairConfig !== undefined) {
      jwks.keyPairConfig = parseJwtKeyPairConfig(
        value.jwks.keyPairConfig,
        "jwt.jwks.keyPairConfig",
      );
    }
    if (value.jwks.remoteUrl !== undefined && jwks.keyPairConfig?.alg === undefined) {
      throw new TypeError(
        "jwt.jwks.remoteUrl requires keyPairConfig.alg",
      );
    }
    if (value.jwks.keyPairConfigs !== undefined) {
      if (!Array.isArray(value.jwks.keyPairConfigs)) {
        throw new TypeError("jwt.jwks.keyPairConfigs must be an array");
      }
      if (value.jwks.keyPairConfigs.length > 16) {
        throw new TypeError("jwt.jwks.keyPairConfigs must have at most 16 entries");
      }
      jwks.keyPairConfigs = value.jwks.keyPairConfigs.map((entry, index) =>
        parseJwtKeyPairConfig(entry, `jwt.jwks.keyPairConfigs[${index}]`),
      );
    }
    if (value.jwks.disablePrivateKeyEncryption !== undefined) {
      if (typeof value.jwks.disablePrivateKeyEncryption !== "boolean") {
        throw new TypeError(
          "jwt.jwks.disablePrivateKeyEncryption must be a boolean",
        );
      }
      jwks.disablePrivateKeyEncryption = value.jwks.disablePrivateKeyEncryption;
    }
    for (const key of ["rotationInterval", "gracePeriod"] as const) {
      if (value.jwks[key] !== undefined) {
        const seconds = value.jwks[key];
        if (
          typeof seconds !== "number" ||
          !Number.isInteger(seconds) ||
          seconds < 0 ||
          seconds > 315_576_000
        ) {
          throw new TypeError(
            `jwt.jwks.${key} must be an integer between 0 and 315576000`,
          );
        }
        jwks[key] = seconds;
      }
    }
    if (value.jwks.jwksPath !== undefined) {
      if (
        typeof value.jwks.jwksPath !== "string" ||
        value.jwks.jwksPath.length === 0 ||
        value.jwks.jwksPath.length > 512 ||
        !value.jwks.jwksPath.startsWith("/") ||
        value.jwks.jwksPath.includes("..") ||
        /[\s?#]/.test(value.jwks.jwksPath) ||
        hasControlCharacter(value.jwks.jwksPath)
      ) {
        throw new TypeError(
          "jwt.jwks.jwksPath must be a non-empty path starting with '/' without '..', whitespace, '?' or '#'",
        );
      }
      jwks.jwksPath = value.jwks.jwksPath;
    }
    config.jwks = jwks;
  }
  if (value.jwt !== undefined) {
    if (!isPlainRecord(value.jwt)) {
      throw new TypeError("jwt.jwt must be a plain object");
    }
    assertKnownKeys(
      value.jwt,
      new Set([
        "issuer",
        "audience",
        "expirationTime",
        "definePayload",
        "subject",
        "sign",
        "getSubject",
      ]),
      "jwt.jwt",
    );
    rejectCallbackValue(value.jwt, "jwt.jwt");
    for (const callback of ["sign", "getSubject"] as const) {
      if (value.jwt[callback] !== undefined) {
        throw new TypeError(
          `jwt.jwt.${callback} JavaScript callbacks are not supported; use typed subject/definePayload configuration`,
        );
      }
    }
    const jwtOptions: ProfileJwtPluginOptions = {};
    if (value.jwt.issuer !== undefined) {
      jwtOptions.issuer = apiKeyBoundedString(
        value.jwt.issuer,
        "jwt.jwt.issuer",
        2048,
      );
    }
    if (value.jwt.audience !== undefined) {
      if (typeof value.jwt.audience === "string") {
        jwtOptions.audience = apiKeyBoundedString(
          value.jwt.audience,
          "jwt.jwt.audience",
          2048,
        );
      } else if (Array.isArray(value.jwt.audience)) {
        if (
          value.jwt.audience.length === 0 ||
          value.jwt.audience.length > 16
        ) {
          throw new TypeError("jwt.jwt.audience must be a non-empty array");
        }
        jwtOptions.audience = value.jwt.audience.map((entry, index) =>
          apiKeyBoundedString(entry, `jwt.jwt.audience[${index}]`, 2048),
        );
      } else {
        throw new TypeError("jwt.jwt.audience must be a string or string array");
      }
    }
    if (value.jwt.expirationTime !== undefined) {
      const expiration = value.jwt.expirationTime;
      if (typeof expiration === "number") {
        if (
          !Number.isFinite(expiration) ||
          !Number.isInteger(expiration) ||
          !Number.isSafeInteger(expiration) ||
          Math.abs(expiration) > 9_000_000_000_000
        ) {
          throw new TypeError(
            "jwt.jwt.expirationTime number must be a safe integer within +/-9000000000000",
          );
        }
        jwtOptions.expirationTime = expiration;
      } else if (typeof expiration === "string") {
        if (
          expiration.length === 0 ||
          expiration.length > 128 ||
          !PROFILE_JWT_TIME_STRING.test(expiration)
        ) {
          throw new TypeError("jwt.jwt.expirationTime must be a valid time span");
        }
        const match = PROFILE_JWT_TIME_STRING.exec(expiration)!;
        if (match[4] && match[1]) {
          throw new TypeError("jwt.jwt.expirationTime must be a valid time span");
        }
        jwtOptions.expirationTime = expiration;
      } else {
        throw new TypeError(
          "jwt.jwt.expirationTime must be a number or time span string",
        );
      }
    }
    if (value.jwt.definePayload !== undefined) {
      if (!isPlainRecord(value.jwt.definePayload)) {
        throw new TypeError("jwt.jwt.definePayload must be a plain object");
      }
      const cloned = cloneSerializable(
        value.jwt.definePayload,
        "jwt.jwt.definePayload",
        new Set(),
      );
      if (!isPlainRecord(cloned)) {
        throw new TypeError("jwt.jwt.definePayload must be a plain object");
      }
      if (JSON.stringify(cloned).length > 16_384) {
        throw new TypeError("jwt.jwt.definePayload is too large");
      }
      jwtOptions.definePayload = cloned;
    }
    if (value.jwt.subject !== undefined) {
      if (
        typeof value.jwt.subject !== "string" ||
        !PROFILE_JWT_SUBJECTS.has(value.jwt.subject)
      ) {
        throw new TypeError(
          "jwt.jwt.subject must be one of user.id, user.email, user.name, session.token, session.id, session.userId",
        );
      }
      jwtOptions.subject = value.jwt.subject;
    }
    config.jwt = jwtOptions;
  }
  if (value.schema !== undefined) {
    config.schema = parseJwtSchemaConfig(value.schema);
  }
  return config;
}

const OAUTH_PROXY_URL_PLACEHOLDERS = /\{(?:origin|port|host)\}/g;

function validateOAuthProxyURL(value: unknown, label: string): string {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value.length > 2048 ||
    hasControlCharacter(value)
  ) {
    throw new TypeError(`${label} must be a bounded non-empty URL string`);
  }
  const resolved = value
    .replace(OAUTH_PROXY_URL_PLACEHOLDERS, (match) =>
      match === "{port}" ? "1" : match === "{host}" ? "127.0.0.1" : "http://127.0.0.1:1",
    );
  try {
    new URL(resolved);
  } catch {
    throw new TypeError(`${label} must be a valid URL`);
  }
  return value;
}

export function parseOAuthProxyConfig(
  value: unknown,
): ProfileOAuthProxyConfig {
  if (!isPlainRecord(value)) {
    throw new TypeError("Profile oauthProxy must be a plain object");
  }
  assertKnownKeys(
    value,
    new Set([
      "enabled",
      "currentURL",
      "productionURL",
      "maxAge",
      "secret",
      "secretEnv",
      "secretsEnv",
    ]),
    "oauthProxy",
  );
  rejectCallbackValue(value, "oauthProxy");
  const config: ProfileOAuthProxyConfig = {};
  if (value.enabled !== undefined) {
    if (typeof value.enabled !== "boolean") {
      throw new TypeError("oauthProxy.enabled must be a boolean");
    }
    config.enabled = value.enabled;
  }
  if (value.currentURL !== undefined) {
    config.currentURL = validateOAuthProxyURL(
      value.currentURL,
      "oauthProxy.currentURL",
    );
  }
  if (value.productionURL !== undefined) {
    config.productionURL = validateOAuthProxyURL(
      value.productionURL,
      "oauthProxy.productionURL",
    );
  }
  if (value.maxAge !== undefined) {
    const maxAge = value.maxAge;
    if (typeof maxAge !== "number" || !Number.isFinite(maxAge)) {
      throw new TypeError("oauthProxy.maxAge must be a finite number");
    }
    config.maxAge = maxAge;
  }
  if (
    (value.secret !== undefined && value.secretEnv !== undefined) ||
    (value.secret !== undefined && value.secretsEnv !== undefined) ||
    (value.secretEnv !== undefined && value.secretsEnv !== undefined)
  ) {
    throw new TypeError(
      "oauthProxy.secret, oauthProxy.secretEnv and oauthProxy.secretsEnv cannot both be set",
    );
  }
  if (value.secret !== undefined) {
    if (
      typeof value.secret !== "string" ||
      value.secret.length === 0 ||
      value.secret.length > 2048 ||
      hasControlCharacter(value.secret)
    ) {
      throw new TypeError("oauthProxy.secret must be a bounded non-empty string");
    }
    config.secret = value.secret;
  }
  if (value.secretEnv !== undefined) {
    if (
      typeof value.secretEnv !== "string" ||
      !DELIVERY_ENV_NAME.test(value.secretEnv)
    ) {
      throw new TypeError("oauthProxy.secretEnv must be an environment variable name");
    }
    config.secretEnv = value.secretEnv;
  }
  if (value.secretsEnv !== undefined) {
    if (
      typeof value.secretsEnv !== "string" ||
      !DELIVERY_ENV_NAME.test(value.secretsEnv)
    ) {
      throw new TypeError("oauthProxy.secretsEnv must be an environment variable name");
    }
    config.secretsEnv = value.secretsEnv;
  }
  if (
    config.enabled === false &&
    (config.currentURL !== undefined ||
      config.productionURL !== undefined ||
      config.maxAge !== undefined ||
      config.secret !== undefined ||
      config.secretEnv !== undefined ||
      config.secretsEnv !== undefined)
  ) {
    throw new TypeError("oauthProxy options require enabled true");
  }
  return config;
}

export function parseOneTapConfig(value: unknown): ProfileOneTapConfig {
  if (!isPlainRecord(value)) {
    throw new TypeError("Profile oneTap must be a plain object");
  }
  assertKnownKeys(value, new Set(["clientId", "disableSignUp"]), "oneTap");
  const config: ProfileOneTapConfig = {};
  if (value.clientId !== undefined) {
    if (
      typeof value.clientId !== "string" ||
      value.clientId.length === 0 ||
      value.clientId.length > 512 ||
      hasControlCharacter(value.clientId) ||
      /\s/.test(value.clientId)
    ) {
      throw new TypeError("oneTap.clientId must be a bounded non-empty string");
    }
    config.clientId = value.clientId;
  }
  if (value.disableSignUp !== undefined) {
    if (typeof value.disableSignUp !== "boolean") {
      throw new TypeError("oneTap.disableSignUp must be a boolean");
    }
    config.disableSignUp = value.disableSignUp;
  }
  return config;
}

function rejectCallbackValue(value: unknown, label: string): void {
  if (typeof value === "function") {
    throw new TypeError(
      `Unsupported callback ${label}; use typed profile fixtures and host services`,
    );
  }
  if (isPlainRecord(value)) {
    for (const [key, entry] of Object.entries(value)) {
      rejectCallbackValue(entry, `${label}.${key}`);
    }
  }
}

function twoFactorPositiveInteger(value: unknown, label: string): number {
  if (
    typeof value !== "number" ||
    !Number.isFinite(value) ||
    !Number.isInteger(value) ||
    value <= 0
  ) {
    throw new TypeError(`${label} must be a positive integer`);
  }
  return value;
}

function parseProfileColumnName(value: unknown, label: string): string {
  if (
    typeof value !== "string" ||
    !/^[A-Za-z_][A-Za-z0-9_]{0,62}$/.test(value)
  ) {
    throw new TypeError(`${label} must be a column name`);
  }
  return value;
}

function parseProfileBoundedString(
  value: unknown,
  label: string,
  maxLength: number,
  allowEmpty: boolean,
): string {
  if (
    typeof value !== "string" ||
    value.length > maxLength ||
    (!allowEmpty && value.length === 0) ||
    /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(value)
  ) {
    throw new TypeError(`${label} must be a bounded string`);
  }
  return value;
}

export function parseAnonymousConfig(value: unknown): ProfileAnonymousConfig {
  if (!isPlainRecord(value)) {
    throw new TypeError("Profile anonymous must be a plain object");
  }
  assertKnownKeys(
    value,
    new Set([
      "emailDomainName",
      "disableDeleteAnonymousUser",
      "generateName",
      "generateRandomEmail",
      "onLinkAccount",
      "schema",
    ]),
    "anonymous",
  );
  rejectCallbackValue(value, "anonymous");
  const config: ProfileAnonymousConfig = {};
  if (value.emailDomainName !== undefined) {
    config.emailDomainName = parseProfileBoundedString(
      value.emailDomainName,
      "anonymous.emailDomainName",
      320,
      true,
    );
  }
  if (value.disableDeleteAnonymousUser !== undefined) {
    if (typeof value.disableDeleteAnonymousUser !== "boolean") {
      throw new TypeError(
        "anonymous.disableDeleteAnonymousUser must be a boolean",
      );
    }
    config.disableDeleteAnonymousUser = value.disableDeleteAnonymousUser;
  }
  if (value.generateName !== undefined) {
    if (!isPlainRecord(value.generateName)) {
      throw new TypeError("anonymous.generateName must be a plain object");
    }
    assertKnownKeys(
      value.generateName,
      new Set(["kind", "value"]),
      "anonymous.generateName",
    );
    const kind = value.generateName.kind;
    if (kind !== "default" && kind !== "fixed" && kind !== "prefix") {
      throw new TypeError("anonymous.generateName.kind is not supported");
    }
    const parsed: ProfileAnonymousNameGenerator = { kind };
    if (value.generateName.value !== undefined) {
      parsed.value = parseProfileBoundedString(
        value.generateName.value,
        "anonymous.generateName.value",
        1024,
        true,
      );
    }
    config.generateName = parsed;
  }
  if (value.generateRandomEmail !== undefined) {
    if (!isPlainRecord(value.generateRandomEmail)) {
      throw new TypeError("anonymous.generateRandomEmail must be a plain object");
    }
    assertKnownKeys(
      value.generateRandomEmail,
      new Set(["kind", "value", "domain"]),
      "anonymous.generateRandomEmail",
    );
    const kind = value.generateRandomEmail.kind;
    if (kind !== "default" && kind !== "fixed" && kind !== "prefix") {
      throw new TypeError("anonymous.generateRandomEmail.kind is not supported");
    }
    const parsed: ProfileAnonymousEmailGenerator = { kind };
    if (value.generateRandomEmail.value !== undefined) {
      parsed.value = parseProfileBoundedString(
        value.generateRandomEmail.value,
        "anonymous.generateRandomEmail.value",
        1024,
        true,
      );
    }
    if (value.generateRandomEmail.domain !== undefined) {
      parsed.domain = parseProfileBoundedString(
        value.generateRandomEmail.domain,
        "anonymous.generateRandomEmail.domain",
        320,
        true,
      );
    }
    config.generateRandomEmail = parsed;
  }
  if (value.onLinkAccount !== undefined) {
    config.onLinkAccount = parseProfileBoundedString(
      value.onLinkAccount,
      "anonymous.onLinkAccount",
      256,
      false,
    );
  }
  if (value.schema !== undefined) {
    if (!isPlainRecord(value.schema)) {
      throw new TypeError("anonymous.schema must be a plain object");
    }
    assertKnownKeys(value.schema, new Set(["user"]), "anonymous.schema");
    if (value.schema.user !== undefined) {
      if (!isPlainRecord(value.schema.user)) {
        throw new TypeError("anonymous.schema.user must be a plain object");
      }
      assertKnownKeys(
        value.schema.user,
        new Set(["fields"]),
        "anonymous.schema.user",
      );
      if (value.schema.user.fields !== undefined) {
        if (!isPlainRecord(value.schema.user.fields)) {
          throw new TypeError(
            "anonymous.schema.user.fields must be a plain object",
          );
        }
        assertKnownKeys(
          value.schema.user.fields,
          new Set(["isAnonymous"]),
          "anonymous.schema.user.fields",
        );
        const fields: Record<string, string> = {};
        for (const [name, column] of Object.entries(
          value.schema.user.fields,
        )) {
          fields[name] = parseProfileColumnName(
            column,
            `anonymous.schema.user.fields.${name}`,
          );
        }
        if (Object.keys(fields).length > 0) {
          config.schema = { user: { fields } };
        }
      }
    }
  }
  return config;
}

function parseUsernameValidatorConfig(
  value: unknown,
  label: string,
  allowedKinds: readonly string[],
): ProfileUsernameValidatorConfig {
  if (!isPlainRecord(value)) {
    throw new TypeError(`${label} must be a plain object`);
  }
  assertKnownKeys(value, new Set(["kind", "value"]), label);
  const kind = value.kind;
  if (typeof kind !== "string" || !allowedKinds.includes(kind)) {
    throw new TypeError(`${label}.kind is not supported`);
  }
  const parsed: ProfileUsernameValidatorConfig = {
    kind: kind as ProfileUsernameValidatorConfig["kind"],
  };
  if (value.value !== undefined) {
    parsed.value = parseProfileBoundedString(
      value.value,
      `${label}.value`,
      1024,
      true,
    );
  }
  return parsed;
}

function parseUsernameNormalizationConfig(
  value: unknown,
  label: string,
): ProfileUsernameNormalizationConfig {
  if (!isPlainRecord(value)) {
    throw new TypeError(`${label} must be a plain object`);
  }
  assertKnownKeys(
    value,
    new Set(["kind", "lowercase", "removeChars", "replacements"]),
    label,
  );
  const config: ProfileUsernameNormalizationConfig = {};
  if (value.kind !== undefined) {
    if (
      value.kind !== "default" &&
      value.kind !== "none" &&
      value.kind !== "rule"
    ) {
      throw new TypeError(`${label}.kind is not supported`);
    }
    config.kind = value.kind;
  }
  if (value.lowercase !== undefined) {
    if (typeof value.lowercase !== "boolean") {
      throw new TypeError(`${label}.lowercase must be a boolean`);
    }
    config.lowercase = value.lowercase;
  }
  if (value.removeChars !== undefined) {
    config.removeChars = parseProfileBoundedString(
      value.removeChars,
      `${label}.removeChars`,
      256,
      true,
    );
  }
  if (value.replacements !== undefined) {
    if (!Array.isArray(value.replacements)) {
      throw new TypeError(`${label}.replacements must be an array`);
    }
    const replacements: ProfileUsernameNormalizationReplacement[] = [];
    for (const [index, raw] of value.replacements.entries()) {
      if (!isPlainRecord(raw)) {
        throw new TypeError(
          `${label}.replacements[${index}] must be a plain object`,
        );
      }
      assertKnownKeys(
        raw,
        new Set(["from", "to"]),
        `${label}.replacements[${index}]`,
      );
      const from = parseProfileBoundedString(
        raw.from,
        `${label}.replacements[${index}].from`,
        128,
        false,
      );
      const to = parseProfileBoundedString(
        raw.to,
        `${label}.replacements[${index}].to`,
        128,
        true,
      );
      replacements.push({ from, to });
    }
    config.replacements = replacements;
  }
  return config;
}

export function parseUsernameConfig(value: unknown): ProfileUsernameConfig {
  if (!isPlainRecord(value)) {
    throw new TypeError("Profile username must be a plain object");
  }
  assertKnownKeys(
    value,
    new Set([
      "minUsernameLength",
      "maxUsernameLength",
      "usernameValidator",
      "displayUsernameValidator",
      "usernameNormalization",
      "displayUsernameNormalization",
      "validationOrder",
      "immutableUsername",
      "displayUsername",
      "schema",
    ]),
    "username",
  );
  rejectCallbackValue(value, "username");
  const config: ProfileUsernameConfig = {};
  for (const key of ["minUsernameLength", "maxUsernameLength"] as const) {
    if (value[key] !== undefined) {
      if (
        typeof value[key] !== "number" ||
        !Number.isFinite(value[key]) ||
        !Number.isInteger(value[key]) ||
        (value[key] as number) < 0
      ) {
        throw new TypeError(`username.${key} must be a non-negative integer`);
      }
      config[key] = value[key] as number;
    }
  }
  if (value.usernameValidator !== undefined) {
    config.usernameValidator = parseUsernameValidatorConfig(
      value.usernameValidator,
      "username.usernameValidator",
      ["default", "prefix", "chars"],
    );
  }
  if (value.displayUsernameValidator !== undefined) {
    config.displayUsernameValidator = parseUsernameValidatorConfig(
      value.displayUsernameValidator,
      "username.displayUsernameValidator",
      ["none", "prefix", "chars"],
    );
  }
  for (const key of [
    "usernameNormalization",
    "displayUsernameNormalization",
  ] as const) {
    if (value[key] === false) {
      config[key] = false;
    } else if (value[key] !== undefined) {
      config[key] = parseUsernameNormalizationConfig(
        value[key],
        `username.${key}`,
      );
    }
  }
  if (value.validationOrder !== undefined) {
    if (!isPlainRecord(value.validationOrder)) {
      throw new TypeError("username.validationOrder must be a plain object");
    }
    assertKnownKeys(
      value.validationOrder,
      new Set(["username", "displayUsername"]),
      "username.validationOrder",
    );
    const order: NonNullable<ProfileUsernameConfig["validationOrder"]> = {};
    for (const key of ["username", "displayUsername"] as const) {
      const entry = value.validationOrder[key];
      if (entry !== undefined) {
        if (
          entry !== "pre-normalization" &&
          entry !== "post-normalization"
        ) {
          throw new TypeError(
            `username.validationOrder.${key} is not supported`,
          );
        }
        order[key] = entry;
      }
    }
    config.validationOrder = order;
  }
  for (const key of ["immutableUsername", "displayUsername"] as const) {
    if (value[key] !== undefined) {
      if (typeof value[key] !== "boolean") {
        throw new TypeError(`username.${key} must be a boolean`);
      }
      config[key] = value[key] as boolean;
    }
  }
  if (value.schema !== undefined) {
    if (!isPlainRecord(value.schema)) {
      throw new TypeError("username.schema must be a plain object");
    }
    assertKnownKeys(value.schema, new Set(["user"]), "username.schema");
    if (value.schema.user !== undefined) {
      if (!isPlainRecord(value.schema.user)) {
        throw new TypeError("username.schema.user must be a plain object");
      }
      assertKnownKeys(
        value.schema.user,
        new Set(["fields"]),
        "username.schema.user",
      );
      if (value.schema.user.fields !== undefined) {
        if (!isPlainRecord(value.schema.user.fields)) {
          throw new TypeError(
            "username.schema.user.fields must be a plain object",
          );
        }
        assertKnownKeys(
          value.schema.user.fields,
          new Set(["username", "displayUsername"]),
          "username.schema.user.fields",
        );
        const fields: Record<string, string> = {};
        for (const [name, column] of Object.entries(
          value.schema.user.fields,
        )) {
          fields[name] = parseProfileColumnName(
            column,
            `username.schema.user.fields.${name}`,
          );
        }
        if (Object.keys(fields).length > 0) {
          config.schema = { user: { fields } };
        }
      }
    }
  }
  return config;
}

export type ResolvedUsernameNormalization = {
  kind: "lowercase" | "none" | "rule";
  lowercase: boolean;
  removeChars: string;
  replacements: ProfileUsernameNormalizationReplacement[];
};

export function resolvedUsernameNormalization(
  value: ProfileUsernameNormalizationConfig | false | undefined,
  fallback: "lowercase" | "none",
): ResolvedUsernameNormalization {
  const empty = {
    lowercase: false,
    removeChars: "",
    replacements: [] as ProfileUsernameNormalizationReplacement[],
  };
  if (value === false) {
    return { kind: "none", ...empty };
  }
  if (value === undefined) {
    return fallback === "lowercase"
      ? { kind: "lowercase", ...empty, lowercase: true }
      : { kind: "none", ...empty };
  }
  const kind = value.kind ?? "rule";
  if (kind === "none") {
    return { kind: "none", ...empty };
  }
  if (kind === "default") {
    return fallback === "lowercase"
      ? { kind: "lowercase", ...empty, lowercase: true }
      : { kind: "none", ...empty };
  }
  return {
    kind: "rule",
    lowercase: value.lowercase ?? false,
    removeChars: value.removeChars ?? "",
    replacements: value.replacements ?? [],
  };
}

export function parseTwoFactorConfig(value: unknown): ProfileTwoFactorConfig {
  if (!isPlainRecord(value)) {
    throw new TypeError("Profile twoFactor must be a plain object");
  }
  assertKnownKeys(
    value,
    new Set([
      "issuer",
      "twoFactorTable",
      "skipVerificationOnEnable",
      "allowPasswordless",
      "twoFactorCookieMaxAge",
      "trustDeviceMaxAge",
      "accountLockout",
      "totp",
      "otp",
      "backupCodes",
      "schema",
    ]),
    "twoFactor",
  );
  rejectCallbackValue(value, "twoFactor");
  const config: ProfileTwoFactorConfig = {};
  if (value.issuer !== undefined) {
    if (
      typeof value.issuer !== "string" ||
      value.issuer.length > 512 ||
      hasControlCharacter(value.issuer)
    ) {
      throw new TypeError("twoFactor.issuer must be a bounded string");
    }
    config.issuer = value.issuer;
  }
  if (value.twoFactorTable !== undefined) {
    if (
      typeof value.twoFactorTable !== "string" ||
      !/^[A-Za-z_][A-Za-z0-9_]{0,62}$/.test(value.twoFactorTable)
    ) {
      throw new TypeError("twoFactor.twoFactorTable must be a valid table name");
    }
    config.twoFactorTable = value.twoFactorTable;
  }
  for (const key of [
    "skipVerificationOnEnable",
    "allowPasswordless",
  ] as const) {
    if (value[key] !== undefined) {
      if (typeof value[key] !== "boolean") {
        throw new TypeError(`twoFactor.${key} must be a boolean`);
      }
      config[key] = value[key] as boolean;
    }
  }
  for (const key of ["twoFactorCookieMaxAge", "trustDeviceMaxAge"] as const) {
    if (value[key] !== undefined) {
      const parsed = twoFactorPositiveInteger(value[key], `twoFactor.${key}`);
      if (parsed > 34560000) {
        throw new TypeError(`twoFactor.${key} exceeds the cookie max-age ceiling`);
      }
      config[key] = parsed;
    }
  }
  if (value.accountLockout !== undefined) {
    if (!isPlainRecord(value.accountLockout)) {
      throw new TypeError("twoFactor.accountLockout must be a plain object");
    }
    assertKnownKeys(
      value.accountLockout,
      new Set(["enabled", "maxFailedAttempts", "durationSeconds"]),
      "twoFactor.accountLockout",
    );
    const lockout: ProfileTwoFactorAccountLockoutConfig = {};
    if (value.accountLockout.enabled !== undefined) {
      if (typeof value.accountLockout.enabled !== "boolean") {
        throw new TypeError(
          "twoFactor.accountLockout.enabled must be a boolean",
        );
      }
      lockout.enabled = value.accountLockout.enabled;
    }
    if (value.accountLockout.maxFailedAttempts !== undefined) {
      lockout.maxFailedAttempts = twoFactorPositiveInteger(
        value.accountLockout.maxFailedAttempts,
        "twoFactor.accountLockout.maxFailedAttempts",
      );
    }
    if (value.accountLockout.durationSeconds !== undefined) {
      lockout.durationSeconds = twoFactorPositiveInteger(
        value.accountLockout.durationSeconds,
        "twoFactor.accountLockout.durationSeconds",
      );
    }
    config.accountLockout = lockout;
  }
  if (value.totp !== undefined) {
    if (!isPlainRecord(value.totp)) {
      throw new TypeError("twoFactor.totp must be a plain object");
    }
    assertKnownKeys(
      value.totp,
      new Set(["digits", "period", "disable", "allowPasswordless"]),
      "twoFactor.totp",
    );
    const totp: ProfileTwoFactorTotpConfig = {};
    if (value.totp.digits !== undefined) {
      if (value.totp.digits !== 6 && value.totp.digits !== 8) {
        throw new TypeError("twoFactor.totp.digits must be 6 or 8");
      }
      totp.digits = value.totp.digits;
    }
    if (value.totp.period !== undefined) {
      totp.period = twoFactorPositiveInteger(value.totp.period, "twoFactor.totp.period");
    }
    for (const key of ["disable", "allowPasswordless"] as const) {
      if (value.totp[key] !== undefined) {
        if (typeof value.totp[key] !== "boolean") {
          throw new TypeError(`twoFactor.totp.${key} must be a boolean`);
        }
        totp[key] = value.totp[key] as boolean;
      }
    }
    config.totp = totp;
  }
  if (value.otp !== undefined) {
    if (!isPlainRecord(value.otp)) {
      throw new TypeError("twoFactor.otp must be a plain object");
    }
    assertKnownKeys(
      value.otp,
      new Set(["period", "digits", "allowedAttempts", "storeOTP", "sendOTP"]),
      "twoFactor.otp",
    );
    const otp: ProfileTwoFactorOtpConfig = {};
    if (value.otp.period !== undefined) {
      otp.period = twoFactorPositiveInteger(value.otp.period, "twoFactor.otp.period");
    }
    if (value.otp.digits !== undefined) {
      const digits = twoFactorPositiveInteger(value.otp.digits, "twoFactor.otp.digits");
      if (digits > 8) throw new TypeError("twoFactor.otp.digits must be <= 8");
      otp.digits = digits;
    }
    if (value.otp.allowedAttempts !== undefined) {
      otp.allowedAttempts = twoFactorPositiveInteger(
        value.otp.allowedAttempts,
        "twoFactor.otp.allowedAttempts",
      );
    }
    if (value.otp.storeOTP !== undefined) {
      if (
        value.otp.storeOTP !== "plain" &&
        value.otp.storeOTP !== "hashed" &&
        value.otp.storeOTP !== "encrypted"
      ) {
        throw new TypeError(
          "twoFactor.otp.storeOTP must be plain, hashed or encrypted (callbacks are unsupported)",
        );
      }
      otp.storeOTP = value.otp.storeOTP;
    }
    if (value.otp.sendOTP !== undefined) {
      if (!isPlainRecord(value.otp.sendOTP)) {
        throw new TypeError(
          "twoFactor.otp.sendOTP must be a typed delivery fixture object",
        );
      }
      assertKnownKeys(
        value.otp.sendOTP,
        new Set(["channel", "template", "effect"]),
        "twoFactor.otp.sendOTP",
      );
      const send = value.otp.sendOTP;
      if (send.channel !== "email" && send.channel !== "sms") {
        throw new TypeError("twoFactor.otp.sendOTP.channel must be email or sms");
      }
      if (
        typeof send.template !== "string" ||
        !DELIVERY_NAME.test(send.template)
      ) {
        throw new TypeError(
          "twoFactor.otp.sendOTP.template must be a delivery template name",
        );
      }
      const parsedSend: ProfileTwoFactorOtpSendConfig = {
        channel: send.channel,
        template: send.template,
      };
      if (send.effect !== undefined) {
        if (
          typeof send.effect !== "string" ||
          !DELIVERY_NAME.test(send.effect)
        ) {
          throw new TypeError(
            "twoFactor.otp.sendOTP.effect must be a delivery effect name",
          );
        }
        parsedSend.effect = send.effect;
      }
      otp.sendOTP = parsedSend;
    }
    config.otp = otp;
  }
  if (value.backupCodes !== undefined) {
    if (!isPlainRecord(value.backupCodes)) {
      throw new TypeError("twoFactor.backupCodes must be a plain object");
    }
    assertKnownKeys(
      value.backupCodes,
      new Set(["storeBackupCodes", "amount", "length", "allowPasswordless"]),
      "twoFactor.backupCodes",
    );
    const backup: ProfileTwoFactorBackupCodesConfig = {};
    if (value.backupCodes.storeBackupCodes !== undefined) {
      if (
        value.backupCodes.storeBackupCodes !== "plain" &&
        value.backupCodes.storeBackupCodes !== "encrypted"
      ) {
        throw new TypeError(
          "twoFactor.backupCodes.storeBackupCodes must be plain or encrypted",
        );
      }
      backup.storeBackupCodes = value.backupCodes.storeBackupCodes;
    }
    if (value.backupCodes.amount !== undefined) {
      backup.amount = twoFactorPositiveInteger(
        value.backupCodes.amount,
        "twoFactor.backupCodes.amount",
      );
    }
    if (value.backupCodes.length !== undefined) {
      const length = twoFactorPositiveInteger(
        value.backupCodes.length,
        "twoFactor.backupCodes.length",
      );
      if (length < 1) {
        throw new TypeError("twoFactor.backupCodes.length must be at least 1");
      }
      backup.length = length;
    }
    if (value.backupCodes.allowPasswordless !== undefined) {
      if (typeof value.backupCodes.allowPasswordless !== "boolean") {
        throw new TypeError(
          "twoFactor.backupCodes.allowPasswordless must be a boolean",
        );
      }
      backup.allowPasswordless = value.backupCodes.allowPasswordless;
    }
    config.backupCodes = backup;
  }
  if (value.schema !== undefined) {
    if (!isPlainRecord(value.schema)) {
      throw new TypeError("twoFactor.schema must be a plain object");
    }
    assertKnownKeys(
      value.schema,
      new Set(["twoFactor", "user"]),
      "twoFactor.schema",
    );
    const schema: ProfileTwoFactorSchemaConfig = {};
    const parseFields = (
      raw: unknown,
      allowed: readonly string[],
      label: string,
    ): Record<string, string> => {
      if (!isPlainRecord(raw)) {
        throw new TypeError(`${label} must be a plain object`);
      }
      assertKnownKeys(raw, new Set(allowed), label);
      const fields: Record<string, string> = {};
      for (const [canonical, column] of Object.entries(raw)) {
        if (typeof column !== "string" || !/^[A-Za-z_][A-Za-z0-9_]{0,62}$/.test(column)) {
          throw new TypeError(`${label}.${canonical} must be a valid column name`);
        }
        fields[canonical] = column;
      }
      return fields;
    };
    if (value.schema.twoFactor !== undefined) {
      if (!isPlainRecord(value.schema.twoFactor)) {
        throw new TypeError("twoFactor.schema.twoFactor must be a plain object");
      }
      assertKnownKeys(
        value.schema.twoFactor,
        new Set(["fields"]),
        "twoFactor.schema.twoFactor",
      );
      if (value.schema.twoFactor.fields !== undefined) {
        const fields = parseFields(
          value.schema.twoFactor.fields,
          [
            "secret",
            "backupCodes",
            "userId",
            "verified",
            "failedVerificationCount",
            "lockedUntil",
          ],
          "twoFactor.schema.twoFactor.fields",
        );
        if (Object.keys(fields).length > 0) {
          schema.twoFactor = { fields };
        }
      }
    }
    if (value.schema.user !== undefined) {
      if (!isPlainRecord(value.schema.user)) {
        throw new TypeError("twoFactor.schema.user must be a plain object");
      }
      assertKnownKeys(
        value.schema.user,
        new Set(["fields"]),
        "twoFactor.schema.user",
      );
      if (value.schema.user.fields !== undefined) {
        const fields = parseFields(
          value.schema.user.fields,
          ["twoFactorEnabled"],
          "twoFactor.schema.user.fields",
        );
        if (Object.keys(fields).length > 0) {
          schema.user = { fields };
        }
      }
    }
    if (Object.keys(schema).length > 0) {
      config.schema = schema;
    }
  }
  return config;
}

function profileNonNegativeInteger(value: unknown, label: string): number {
  if (
    typeof value !== "number" ||
    !Number.isFinite(value) ||
    !Number.isSafeInteger(value) ||
    value < 0
  ) {
    throw new TypeError(`${label} must be a non-negative integer`);
  }
  return value;
}

function profileOptionText(
  value: unknown,
  label: string,
  maxBytes: number,
): string {
  if (typeof value !== "string") {
    throw new TypeError(`${label} must be a string`);
  }
  if (Buffer.byteLength(value, "utf8") > maxBytes) {
    throw new TypeError(`${label} exceeds ${maxBytes} bytes`);
  }
  for (let index = 0; index < value.length; index++) {
    const code = value.charCodeAt(index);
    if (code === 0x7f || (code < 0x20 && code !== 0x09 && code !== 0x0a && code !== 0x0d)) {
      throw new TypeError(`${label} contains control characters`);
    }
  }
  return value;
}

function profileBoundedName(value: unknown, label: string): string {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value.length > 128 ||
    !/^[A-Za-z0-9_.-]+$/.test(value)
  ) {
    throw new TypeError(`${label} must be a delivery template or effect name`);
  }
  return value;
}

function parseProfileOtpDelivery(
  value: unknown,
  label: string,
): ProfileOtpDeliveryConfig {
  if (!isPlainRecord(value)) {
    throw new TypeError(`${label} must be a plain object`);
  }
  assertKnownKeys(value, new Set(["template", "effect"]), label);
  const template = profileBoundedName(value.template, `${label}.template`);
  const parsed: ProfileOtpDeliveryConfig = { template };
  if (value.effect !== undefined) {
    parsed.effect = profileBoundedName(value.effect, `${label}.effect`);
  }
  return parsed;
}

export function parseEmailOtpConfig(value: unknown): ProfileEmailOtpConfig {
  if (!isPlainRecord(value)) {
    throw new TypeError("Profile emailOtp must be a plain object");
  }
  assertKnownKeys(
    value,
    new Set([
      "otpLength",
      "expiresIn",
      "sendVerificationOTP",
      "generateOTP",
      "sendVerificationOnSignUp",
      "disableSignUp",
      "allowedAttempts",
      "storeOTP",
      "resendStrategy",
      "changeEmail",
      "overrideDefaultEmailVerification",
      "rateLimit",
    ]),
    "emailOtp",
  );
  rejectCallbackValue(value, "emailOtp");
  const config: ProfileEmailOtpConfig = {};
  if (value.otpLength !== undefined) {
    config.otpLength = profileNonNegativeInteger(
      value.otpLength,
      "emailOtp.otpLength",
    );
  }
  if (value.expiresIn !== undefined) {
    config.expiresIn = profileNonNegativeInteger(
      value.expiresIn,
      "emailOtp.expiresIn",
    );
  }
  if (value.sendVerificationOTP !== undefined) {
    config.sendVerificationOTP = parseProfileOtpDelivery(
      value.sendVerificationOTP,
      "emailOtp.sendVerificationOTP",
    );
  }
  if (value.generateOTP !== undefined) {
    if (!isPlainRecord(value.generateOTP)) {
      throw new TypeError("emailOtp.generateOTP must be a plain object");
    }
    assertKnownKeys(value.generateOTP, new Set(["kind", "value"]), "emailOtp.generateOTP");
    const kind = value.generateOTP.kind;
    if (
      kind !== "default" &&
      kind !== "fixed" &&
      kind !== "prefix" &&
      kind !== "suffix"
    ) {
      throw new TypeError("emailOtp.generateOTP.kind is not supported");
    }
    let generatorValue: string | undefined;
    if (value.generateOTP.value !== undefined) {
      generatorValue = profileOptionText(
        value.generateOTP.value,
        "emailOtp.generateOTP.value",
        1024,
      );
    }
    if (kind === "default") {
      if (generatorValue !== undefined && generatorValue.length > 0) {
        throw new TypeError("emailOtp.generateOTP.value must be empty for default kind");
      }
    } else if (generatorValue === undefined || generatorValue.length === 0) {
      throw new TypeError("emailOtp.generateOTP.value is required for this kind");
    }
    const parsed: ProfileEmailOtpGeneratorConfig = {
      kind,
      ...(generatorValue !== undefined ? { value: generatorValue } : {}),
    };
    config.generateOTP = parsed;
  }
  for (const key of [
    "sendVerificationOnSignUp",
    "disableSignUp",
    "overrideDefaultEmailVerification",
  ] as const) {
    if (value[key] !== undefined) {
      if (typeof value[key] !== "boolean") {
        throw new TypeError(`emailOtp.${key} must be a boolean`);
      }
      config[key] = value[key] as boolean;
    }
  }
  if (value.allowedAttempts !== undefined) {
    config.allowedAttempts = profileNonNegativeInteger(
      value.allowedAttempts,
      "emailOtp.allowedAttempts",
    );
  }
  if (value.storeOTP !== undefined) {
    if (
      value.storeOTP !== "plain" &&
      value.storeOTP !== "hashed" &&
      value.storeOTP !== "encrypted" &&
      value.storeOTP !== "custom_hash" &&
      value.storeOTP !== "custom_encrypt"
    ) {
      throw new TypeError("emailOtp.storeOTP must be plain, hashed, encrypted, custom_hash or custom_encrypt");
    }
    config.storeOTP = value.storeOTP;
  }
  if (value.resendStrategy !== undefined) {
    if (value.resendStrategy !== "rotate" && value.resendStrategy !== "reuse") {
      throw new TypeError("emailOtp.resendStrategy must be rotate or reuse");
    }
    config.resendStrategy = value.resendStrategy;
  }
  if (value.changeEmail !== undefined) {
    if (!isPlainRecord(value.changeEmail)) {
      throw new TypeError("emailOtp.changeEmail must be a plain object");
    }
    assertKnownKeys(
      value.changeEmail,
      new Set(["enabled", "verifyCurrentEmail"]),
      "emailOtp.changeEmail",
    );
    const change: { enabled?: boolean; verifyCurrentEmail?: boolean } = {};
    for (const key of ["enabled", "verifyCurrentEmail"] as const) {
      if (value.changeEmail[key] !== undefined) {
        if (typeof value.changeEmail[key] !== "boolean") {
          throw new TypeError(`emailOtp.changeEmail.${key} must be a boolean`);
        }
        change[key] = value.changeEmail[key] as boolean;
      }
    }
    config.changeEmail = change;
  }
  if (value.rateLimit !== undefined) {
    if (!isPlainRecord(value.rateLimit)) {
      throw new TypeError("emailOtp.rateLimit must be a plain object");
    }
    assertKnownKeys(value.rateLimit, new Set(["window", "max"]), "emailOtp.rateLimit");
    const rate: { window?: number; max?: number } = {};
    for (const key of ["window", "max"] as const) {
      if (value.rateLimit[key] !== undefined) {
        rate[key] = profileNonNegativeInteger(value.rateLimit[key], `emailOtp.rateLimit.${key}`);
      }
    }
    config.rateLimit = rate;
  }
  return config;
}

export function parseMagicLinkConfig(value: unknown): ProfileMagicLinkConfig {
  if (!isPlainRecord(value)) {
    throw new TypeError("Profile magicLink must be a plain object");
  }
  assertKnownKeys(
    value,
    new Set([
      "expiresIn",
      "allowedAttempts",
      "disableSignUp",
      "rateLimit",
      "generateToken",
      "storeToken",
      "sendMagicLink",
    ]),
    "magicLink",
  );
  rejectCallbackValue(value, "magicLink");
  const config: ProfileMagicLinkConfig = {};
  if (value.expiresIn !== undefined) {
    config.expiresIn = profileNonNegativeInteger(
      value.expiresIn,
      "magicLink.expiresIn",
    );
  }
  if (value.allowedAttempts !== undefined) {
    config.allowedAttempts = profileNonNegativeInteger(
      value.allowedAttempts,
      "magicLink.allowedAttempts",
    );
  }
  if (value.disableSignUp !== undefined) {
    if (typeof value.disableSignUp !== "boolean") {
      throw new TypeError("magicLink.disableSignUp must be a boolean");
    }
    config.disableSignUp = value.disableSignUp;
  }
  if (value.rateLimit !== undefined) {
    if (!isPlainRecord(value.rateLimit)) {
      throw new TypeError("magicLink.rateLimit must be a plain object");
    }
    assertKnownKeys(value.rateLimit, new Set(["window", "max"]), "magicLink.rateLimit");
    const rate: { window?: number; max?: number } = {};
    for (const key of ["window", "max"] as const) {
      if (value.rateLimit[key] !== undefined) {
        rate[key] = profileNonNegativeInteger(
          value.rateLimit[key],
          `magicLink.rateLimit.${key}`,
        );
      }
    }
    config.rateLimit = rate;
  }
  if (value.generateToken !== undefined) {
    if (!isPlainRecord(value.generateToken)) {
      throw new TypeError("magicLink.generateToken must be a plain object");
    }
    assertKnownKeys(
      value.generateToken,
      new Set(["kind", "value"]),
      "magicLink.generateToken",
    );
    const kind = value.generateToken.kind;
    if (
      kind !== "default" &&
      kind !== "fixed" &&
      kind !== "prefix" &&
      kind !== "suffix"
    ) {
      throw new TypeError("magicLink.generateToken.kind is not supported");
    }
    let generatorValue: string | undefined;
    if (value.generateToken.value !== undefined) {
      generatorValue = profileOptionText(
        value.generateToken.value,
        "magicLink.generateToken.value",
        1024,
      );
    }
    if (kind === "default") {
      if (generatorValue !== undefined && generatorValue.length > 0) {
        throw new TypeError(
          "magicLink.generateToken.value must be empty for default kind",
        );
      }
    } else if (generatorValue === undefined || generatorValue.length === 0) {
      throw new TypeError(
        "magicLink.generateToken.value is required for this kind",
      );
    }
    config.generateToken = {
      kind,
      ...(generatorValue !== undefined ? { value: generatorValue } : {}),
    };
  }
  if (value.storeToken !== undefined) {
    if (typeof value.storeToken !== "string") {
      throw new TypeError(
        "magicLink.storeToken custom hasher callbacks are not supported",
      );
    }
    if (
      value.storeToken !== "plain" &&
      value.storeToken !== "hashed" &&
      value.storeToken !== "custom_hash"
    ) {
      throw new TypeError(
        "magicLink.storeToken must be plain, hashed or custom_hash",
      );
    }
    config.storeToken = value.storeToken;
  }
  if (value.sendMagicLink !== undefined) {
    config.sendMagicLink = parseProfileOtpDelivery(
      value.sendMagicLink,
      "magicLink.sendMagicLink",
    );
  }
  if (config.sendMagicLink === undefined) {
    throw new TypeError("magicLink.sendMagicLink is required");
  }
  return config;
}

function parseCaptchaProvider(value: unknown): ProfileCaptchaProvider {
  if (
    value !== "cloudflare-turnstile" &&
    value !== "google-recaptcha" &&
    value !== "hcaptcha" &&
    value !== "captchafox" &&
    value !== "vercel-botid"
  ) {
    throw new TypeError("captcha.provider is not supported");
  }
  return value;
}

function parseCaptchaBotIdConfig(value: unknown): ProfileCaptchaBotIdConfig {
  if (!isPlainRecord(value)) {
    throw new TypeError("captcha.botId must be a plain object");
  }
  assertKnownKeys(
    value,
    new Set([
      "verdict",
      "error",
      "hang",
      "validation",
      "verifiedBotName",
      "verifiedBotCategory",
      "endpointEnv",
      "tokenEnv",
    ]),
    "captcha.botId",
  );
  rejectCallbackValue(value, "captcha.botId");
  const config: ProfileCaptchaBotIdConfig = {};
  if (value.verdict !== undefined) {
    if (!isPlainRecord(value.verdict)) {
      throw new TypeError("captcha.botId.verdict must be a plain object");
    }
    assertKnownKeys(
      value.verdict,
      new Set([
        "isBot",
        "isVerifiedBot",
        "verifiedBotName",
        "verifiedBotCategory",
      ]),
      "captcha.botId.verdict",
    );
    if (typeof value.verdict.isBot !== "boolean") {
      throw new TypeError("captcha.botId.verdict.isBot must be a boolean");
    }
    const verdict: ProfileCaptchaBotIdVerdict = {
      isBot: value.verdict.isBot,
    };
    if (value.verdict.isVerifiedBot !== undefined) {
      if (typeof value.verdict.isVerifiedBot !== "boolean") {
        throw new TypeError(
          "captcha.botId.verdict.isVerifiedBot must be a boolean",
        );
      }
      verdict.isVerifiedBot = value.verdict.isVerifiedBot;
    }
    if (value.verdict.verifiedBotName !== undefined) {
      verdict.verifiedBotName = profileOptionText(
        value.verdict.verifiedBotName,
        "captcha.botId.verdict.verifiedBotName",
        256,
      );
    }
    if (value.verdict.verifiedBotCategory !== undefined) {
      verdict.verifiedBotCategory = profileOptionText(
        value.verdict.verifiedBotCategory,
        "captcha.botId.verdict.verifiedBotCategory",
        256,
      );
    }
    config.verdict = verdict;
  }
  if (value.error !== undefined) {
    config.error = profileOptionText(value.error, "captcha.botId.error", 1024);
  }
  if (value.hang !== undefined) {
    if (typeof value.hang !== "boolean") {
      throw new TypeError("captcha.botId.hang must be a boolean");
    }
    config.hang = value.hang;
  }
  if (value.validation !== undefined) {
    if (
      value.validation !== "default" &&
      value.validation !== "allow" &&
      value.validation !== "deny" &&
      value.validation !== "verified_bot"
    ) {
      throw new TypeError("captcha.botId.validation is not supported");
    }
    config.validation = value.validation;
  }
  if (value.verifiedBotName !== undefined) {
    config.verifiedBotName = profileOptionText(
      value.verifiedBotName,
      "captcha.botId.verifiedBotName",
      256,
    );
  }
  if (value.verifiedBotCategory !== undefined) {
    config.verifiedBotCategory = profileOptionText(
      value.verifiedBotCategory,
      "captcha.botId.verifiedBotCategory",
      256,
    );
  }
  for (const key of ["endpointEnv", "tokenEnv"] as const) {
    if (value[key] !== undefined) {
      if (
        typeof value[key] !== "string" ||
        !DELIVERY_ENV_NAME.test(value[key] as string)
      ) {
        throw new TypeError(
          `captcha.botId.${key} must be an environment variable name`,
        );
      }
      config[key] = value[key] as string;
    }
  }
  if (
    config.verdict === undefined &&
    config.error === undefined &&
    config.hang !== true
  ) {
    throw new TypeError(
      "captcha.botId requires a verdict, error or hang fixture",
    );
  }
  return config;
}

export function parseCaptchaConfig(value: unknown): ProfileCaptchaConfig {
  if (!isPlainRecord(value)) {
    throw new TypeError("Profile captcha must be a plain object");
  }
  assertKnownKeys(
    value,
    new Set([
      "provider",
      "secretKey",
      "endpoints",
      "siteVerifyURLEnv",
      "expectedAction",
      "allowedHostnames",
      "minScore",
      "siteKey",
      "timeoutMs",
      "botId",
    ]),
    "captcha",
  );
  rejectCallbackValue(value, "captcha");
  if (value.provider === undefined) {
    throw new TypeError("captcha.provider is required");
  }
  const config: ProfileCaptchaConfig = {
    provider: parseCaptchaProvider(value.provider),
  };
  if (value.secretKey !== undefined) {
    config.secretKey = profileOptionText(
      value.secretKey,
      "captcha.secretKey",
      2048,
    );
  }
  if (value.endpoints !== undefined) {
    if (!Array.isArray(value.endpoints)) {
      throw new TypeError("captcha.endpoints must be a string array");
    }
    config.endpoints = value.endpoints.map((entry, index) =>
      profileOptionText(entry, `captcha.endpoints[${index}]`, 512),
    );
  }
  if (value.siteVerifyURLEnv !== undefined) {
    if (
      typeof value.siteVerifyURLEnv !== "string" ||
      !DELIVERY_ENV_NAME.test(value.siteVerifyURLEnv)
    ) {
      throw new TypeError(
        "captcha.siteVerifyURLEnv must be an environment variable name",
      );
    }
    config.siteVerifyURLEnv = value.siteVerifyURLEnv;
  }
  if (value.expectedAction !== undefined) {
    config.expectedAction = profileOptionText(
      value.expectedAction,
      "captcha.expectedAction",
      256,
    );
  }
  if (value.allowedHostnames !== undefined) {
    if (!Array.isArray(value.allowedHostnames)) {
      throw new TypeError("captcha.allowedHostnames must be a string array");
    }
    config.allowedHostnames = value.allowedHostnames.map((entry, index) =>
      profileOptionText(
        entry,
        `captcha.allowedHostnames[${index}]`,
        256,
      ),
    );
  }
  if (value.minScore !== undefined) {
    if (
      typeof value.minScore !== "number" ||
      !Number.isFinite(value.minScore)
    ) {
      throw new TypeError("captcha.minScore must be a finite number");
    }
    config.minScore = value.minScore;
  }
  if (value.siteKey !== undefined) {
    config.siteKey = profileOptionText(value.siteKey, "captcha.siteKey", 1024);
  }
  if (value.timeoutMs !== undefined) {
    config.timeoutMs = profilePositiveIntegerValue(
      value.timeoutMs,
      "captcha.timeoutMs",
    );
    if (config.timeoutMs <= 0 || config.timeoutMs > 60_000) {
      throw new TypeError("captcha.timeoutMs must be between 1 and 60000");
    }
  }
  if (value.botId !== undefined) {
    if (config.provider !== "vercel-botid") {
      throw new TypeError(
        "captcha.botId is only supported for vercel-botid",
      );
    }
    config.botId = parseCaptchaBotIdConfig(value.botId);
  } else if (config.provider === "vercel-botid") {
    throw new TypeError("captcha.botId is required for vercel-botid");
  }
  return config;
}

export function parseHaveIBeenPwnedConfig(
  value: unknown,
): ProfileHaveIBeenPwnedConfig {
  if (!isPlainRecord(value)) {
    throw new TypeError("Profile haveIBeenPwned must be a plain object");
  }
  assertKnownKeys(
    value,
    new Set([
      "enabled",
      "customPasswordCompromisedMessage",
      "paths",
      "endpointEnv",
      "timeoutMs",
    ]),
    "haveIBeenPwned",
  );
  rejectCallbackValue(value, "haveIBeenPwned");
  const config: ProfileHaveIBeenPwnedConfig = {};
  if (value.enabled !== undefined) {
    if (typeof value.enabled !== "boolean") {
      throw new TypeError("haveIBeenPwned.enabled must be a boolean");
    }
    config.enabled = value.enabled;
  }
  if (value.customPasswordCompromisedMessage !== undefined) {
    config.customPasswordCompromisedMessage = profileOptionText(
      value.customPasswordCompromisedMessage,
      "haveIBeenPwned.customPasswordCompromisedMessage",
      4096,
    );
  }
  if (value.paths !== undefined) {
    if (!Array.isArray(value.paths)) {
      throw new TypeError("haveIBeenPwned.paths must be a string array");
    }
    config.paths = value.paths.map((entry, index) =>
      profileOptionText(entry, `haveIBeenPwned.paths[${index}]`, 512),
    );
  }
  if (value.endpointEnv !== undefined) {
    if (
      typeof value.endpointEnv !== "string" ||
      !DELIVERY_ENV_NAME.test(value.endpointEnv)
    ) {
      throw new TypeError(
        "haveIBeenPwned.endpointEnv must be an environment variable name",
      );
    }
    config.endpointEnv = value.endpointEnv;
  }
  if (value.timeoutMs !== undefined) {
    config.timeoutMs = profilePositiveIntegerValue(
      value.timeoutMs,
      "haveIBeenPwned.timeoutMs",
    );
    if (config.timeoutMs <= 0 || config.timeoutMs > 60_000) {
      throw new TypeError(
        "haveIBeenPwned.timeoutMs must be between 1 and 60000",
      );
    }
  }
  return config;
}

function profilePositiveIntegerValue(value: unknown, label: string): number {
  if (
    typeof value !== "number" ||
    !Number.isFinite(value) ||
    !Number.isInteger(value) ||
    value < 0
  ) {
    throw new TypeError(`${label} must be a non-negative integer`);
  }
  return value;
}

export function parseMultiSessionConfig(
  value: unknown,
): ProfileMultiSessionConfig {
  if (!isPlainRecord(value)) {
    throw new TypeError("Profile multiSession must be a plain object");
  }
  assertKnownKeys(value, new Set(["maximumSessions"]), "multiSession");
  rejectCallbackValue(value, "multiSession");
  const maximumSessions =
    value.maximumSessions === undefined
      ? 5
      : profilePositiveIntegerValue(
          value.maximumSessions,
          "multiSession.maximumSessions",
        );
  return { maximumSessions };
}

export function parseLastLoginMethodConfig(
  value: unknown,
): ProfileLastLoginMethodConfig {
  if (!isPlainRecord(value)) {
    throw new TypeError("Profile lastLoginMethod must be a plain object");
  }
  assertKnownKeys(
    value,
    new Set([
      "cookieName",
      "maxAge",
      "storeInDatabase",
      "schema",
      "customResolveMethod",
      "beforeStoreCookie",
    ]),
    "lastLoginMethod",
  );
  rejectCallbackValue(value, "lastLoginMethod");
  const cookieName =
    value.cookieName === undefined
      ? "better-auth.last_used_login_method"
      : profileOptionText(value.cookieName, "lastLoginMethod.cookieName", 256);
  if (cookieName.length === 0) {
    throw new TypeError("lastLoginMethod.cookieName must be a non-empty string");
  }
  if (/[;=\s\u0000-\u001f\u007f]/.test(cookieName)) {
    throw new TypeError("lastLoginMethod.cookieName must be a cookie name token");
  }
  const maxAge =
    value.maxAge === undefined
      ? 60 * 60 * 24 * 30
      : profilePositiveIntegerValue(value.maxAge, "lastLoginMethod.maxAge");
  if (maxAge > 34_560_000) {
    throw new TypeError("lastLoginMethod.maxAge exceeds the cookie limit");
  }
  let storeInDatabase = false;
  if (value.storeInDatabase !== undefined) {
    if (typeof value.storeInDatabase !== "boolean") {
      throw new TypeError("lastLoginMethod.storeInDatabase must be a boolean");
    }
    storeInDatabase = value.storeInDatabase;
  }
  let schema: { user?: { lastLoginMethod?: string } } | undefined;
  if (value.schema !== undefined) {
    if (!isPlainRecord(value.schema)) {
      throw new TypeError("lastLoginMethod.schema must be a plain object");
    }
    assertKnownKeys(value.schema, new Set(["user"]), "lastLoginMethod.schema");
    if (value.schema.user !== undefined) {
      if (!isPlainRecord(value.schema.user)) {
        throw new TypeError("lastLoginMethod.schema.user must be a plain object");
      }
      assertKnownKeys(
        value.schema.user,
        new Set(["lastLoginMethod"]),
        "lastLoginMethod.schema.user",
      );
      if (value.schema.user.lastLoginMethod !== undefined) {
        const column = profileOptionText(
          value.schema.user.lastLoginMethod,
          "lastLoginMethod.schema.user.lastLoginMethod",
          63,
        );
        if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(column)) {
          throw new TypeError(
            "lastLoginMethod.schema.user.lastLoginMethod must be a column name",
          );
        }
        schema = { user: { lastLoginMethod: column } };
      } else {
        schema = {};
      }
    } else {
      schema = {};
    }
  }
  const rules: ProfileLastLoginMethodResolverRule[] = [];
  if (value.customResolveMethod !== undefined) {
    if (!Array.isArray(value.customResolveMethod)) {
      throw new TypeError(
        "lastLoginMethod.customResolveMethod callbacks are not supported; use typed rules",
      );
    }
    for (let index = 0; index < value.customResolveMethod.length; index += 1) {
      const raw = value.customResolveMethod[index];
      const label = `lastLoginMethod.customResolveMethod[${index}]`;
      if (!isPlainRecord(raw)) {
        throw new TypeError(`${label} must be a plain object`);
      }
      assertKnownKeys(raw, new Set(["match", "value", "method"]), label);
      if (
        raw.match !== "exact" &&
        raw.match !== "prefix" &&
        raw.match !== "contains"
      ) {
        throw new TypeError(`${label}.match is not supported`);
      }
      const matchValue = profileOptionText(raw.value, `${label}.value`, 512);
      if (matchValue.length === 0) {
        throw new TypeError(`${label}.value must be non-empty`);
      }
      const method = profileOptionText(raw.method, `${label}.method`, 128);
      if (method.length === 0) {
        throw new TypeError(`${label}.method must be non-empty`);
      }
      rules.push({ match: raw.match, value: matchValue, method });
    }
  }
  let beforeStoreCookie: ProfileLastLoginMethodCookiePolicy = { mode: "allow" };
  if (value.beforeStoreCookie !== undefined) {
    if (!isPlainRecord(value.beforeStoreCookie)) {
      throw new TypeError(
        "lastLoginMethod.beforeStoreCookie callbacks are not supported; use a typed policy",
      );
    }
    const policy = value.beforeStoreCookie;
    assertKnownKeys(policy, new Set(["mode", "methods"]), "lastLoginMethod.beforeStoreCookie");
    if (
      policy.mode !== "allow" &&
      policy.mode !== "deny" &&
      policy.mode !== "fail" &&
      policy.mode !== "allow_methods" &&
      policy.mode !== "deny_methods"
    ) {
      throw new TypeError("lastLoginMethod.beforeStoreCookie.mode is not supported");
    }
    if (policy.mode === "allow_methods" || policy.mode === "deny_methods") {
      if (!Array.isArray(policy.methods) || policy.methods.length === 0) {
        throw new TypeError(
          "lastLoginMethod.beforeStoreCookie.methods must be a non-empty string array",
        );
      }
      const methods = policy.methods.map((entry, index) =>
        profileOptionText(
          entry,
          `lastLoginMethod.beforeStoreCookie.methods[${index}]`,
          128,
        ),
      );
      if (methods.some((entry) => entry.length === 0)) {
        throw new TypeError(
          "lastLoginMethod.beforeStoreCookie.methods entries must be non-empty",
        );
      }
      beforeStoreCookie = { mode: policy.mode, methods };
    } else {
      if (policy.methods !== undefined) {
        throw new TypeError(
          "lastLoginMethod.beforeStoreCookie.methods requires allow_methods or deny_methods",
        );
      }
      beforeStoreCookie = { mode: policy.mode };
    }
  }
  return {
    cookieName,
    maxAge,
    storeInDatabase,
    ...(schema !== undefined ? { schema } : {}),
    customResolveMethod: rules,
    beforeStoreCookie,
  };
}

export function parseCustomSessionConfig(
  value: unknown,
): ProfileCustomSessionConfig {
  if (!isPlainRecord(value)) {
    throw new TypeError("Profile customSession must be a plain object");
  }
  assertKnownKeys(
    value,
    new Set([
      "enabled",
      "shouldMutateListDeviceSessionsEndpoint",
      "includeUser",
      "includeSession",
      "fields",
    ]),
    "customSession",
  );
  rejectCallbackValue(value, "customSession");
  const bool = (key: string, fallback: boolean): boolean => {
    const entry = value[key];
    if (entry === undefined) return fallback;
    if (typeof entry !== "boolean") {
      throw new TypeError(`customSession.${key} must be a boolean`);
    }
    return entry;
  };
  const fields: ProfileCustomSessionField[] = [];
  if (value.fields !== undefined) {
    if (!Array.isArray(value.fields)) {
      throw new TypeError("customSession.fields must be an array");
    }
    const seen = new Set<string>();
    for (let index = 0; index < value.fields.length; index += 1) {
      const raw = value.fields[index];
      const label = `customSession.fields[${index}]`;
      if (!isPlainRecord(raw)) {
        throw new TypeError(`${label} must be a plain object`);
      }
      assertKnownKeys(raw, new Set(["name", "source"]), label);
      const name = profileOptionText(raw.name, `${label}.name`, 128);
      if (
        name.length === 0 ||
        name === "user" ||
        name === "session" ||
        /[\s\u0000-\u001f\u007f"']/.test(name)
      ) {
        throw new TypeError(`${label}.name is invalid`);
      }
      if (seen.has(name)) {
        throw new TypeError(`${label}.name is duplicated`);
      }
      seen.add(name);
      const source = profileOptionText(raw.source, `${label}.source`, 256);
      if (!source.startsWith("user.") && !source.startsWith("session.")) {
        throw new TypeError(
          `${label}.source must reference user.<field> or session.<field>`,
        );
      }
      const target = source.slice(source.indexOf(".") + 1);
      if (
        target.length === 0 ||
        /[\s\u0000-\u001f\u007f"']/.test(target)
      ) {
        throw new TypeError(`${label}.source is invalid`);
      }
      fields.push({ name, source });
    }
  }
  return {
    enabled: bool("enabled", true),
    shouldMutateListDeviceSessionsEndpoint: bool(
      "shouldMutateListDeviceSessionsEndpoint",
      false,
    ),
    includeUser: bool("includeUser", true),
    includeSession: bool("includeSession", true),
    fields,
  };
}

export function parsePhoneNumberConfig(value: unknown): ProfilePhoneNumberConfig {
  if (!isPlainRecord(value)) {
    throw new TypeError("Profile phoneNumber must be a plain object");
  }
  assertKnownKeys(
    value,
    new Set([
      "otpLength",
      "expiresIn",
      "allowedAttempts",
      "sendOTP",
      "sendPasswordResetOTP",
      "verifyOTP",
      "phoneNumberValidator",
      "requireVerification",
      "signUpOnVerification",
      "callbackOnVerification",
      "schema",
    ]),
    "phoneNumber",
  );
  rejectCallbackValue(value, "phoneNumber");
  const config: ProfilePhoneNumberConfig = {};
  if (value.otpLength !== undefined) {
    config.otpLength = profileNonNegativeInteger(
      value.otpLength,
      "phoneNumber.otpLength",
    );
  }
  if (value.expiresIn !== undefined) {
    config.expiresIn = profileNonNegativeInteger(
      value.expiresIn,
      "phoneNumber.expiresIn",
    );
  }
  if (value.allowedAttempts !== undefined) {
    config.allowedAttempts = profileNonNegativeInteger(
      value.allowedAttempts,
      "phoneNumber.allowedAttempts",
    );
  }
  if (value.sendOTP !== undefined) {
    config.sendOTP = parseProfileOtpDelivery(value.sendOTP, "phoneNumber.sendOTP");
  }
  if (value.sendPasswordResetOTP !== undefined) {
    config.sendPasswordResetOTP = parseProfileOtpDelivery(
      value.sendPasswordResetOTP,
      "phoneNumber.sendPasswordResetOTP",
    );
  }
  if (value.verifyOTP !== undefined) {
    if (!isPlainRecord(value.verifyOTP)) {
      throw new TypeError("phoneNumber.verifyOTP must be a plain object");
    }
    assertKnownKeys(value.verifyOTP, new Set(["kind", "value"]), "phoneNumber.verifyOTP");
    const kind = value.verifyOTP.kind;
    if (kind !== "default" && kind !== "fixed" && kind !== "prefix") {
      throw new TypeError("phoneNumber.verifyOTP.kind is not supported");
    }
    let verifyValue: string | undefined;
    if (value.verifyOTP.value !== undefined) {
      verifyValue = profileOptionText(
        value.verifyOTP.value,
        "phoneNumber.verifyOTP.value",
        1024,
      );
    }
    if (kind === "default") {
      if (verifyValue !== undefined && verifyValue.length > 0) {
        throw new TypeError("phoneNumber.verifyOTP.value must be empty for default kind");
      }
    } else if (verifyValue === undefined || verifyValue.length === 0) {
      throw new TypeError("phoneNumber.verifyOTP.value is required for this kind");
    }
    const parsed: ProfilePhoneVerifyOtpConfig = {
      kind,
      ...(verifyValue !== undefined ? { value: verifyValue } : {}),
    };
    config.verifyOTP = parsed;
  }
  if (value.phoneNumberValidator !== undefined) {
    if (!isPlainRecord(value.phoneNumberValidator)) {
      throw new TypeError("phoneNumber.phoneNumberValidator must be a plain object");
    }
    assertKnownKeys(
      value.phoneNumberValidator,
      new Set(["kind", "value"]),
      "phoneNumber.phoneNumberValidator",
    );
    const kind = value.phoneNumberValidator.kind;
    if (
      kind !== "any" &&
      kind !== "prefix" &&
      kind !== "suffix" &&
      kind !== "exact" &&
      kind !== "chars" &&
      kind !== "e164" &&
      kind !== "digits" &&
      kind !== "regex"
    ) {
      throw new TypeError("phoneNumber.phoneNumberValidator.kind is not supported");
    }
    let validatorValue: string | undefined;
    if (value.phoneNumberValidator.value !== undefined) {
      if (typeof value.phoneNumberValidator.value !== "string") {
        throw new TypeError("phoneNumber.phoneNumberValidator.value must be a string");
      }
      validatorValue = value.phoneNumberValidator.value;
    }
    if (kind === "any" || kind === "e164" || kind === "digits") {
      if (validatorValue !== undefined && validatorValue.length > 0) {
        throw new TypeError(
          "phoneNumber.phoneNumberValidator.value must be empty for this kind",
        );
      }
    } else if (
      kind === "prefix" ||
      kind === "suffix" ||
      kind === "exact" ||
      kind === "chars"
    ) {
      if (validatorValue === undefined || validatorValue.length === 0) {
        throw new TypeError(
          "phoneNumber.phoneNumberValidator.value is required for this kind",
        );
      }
      validatorValue = profileOptionText(
        validatorValue,
        "phoneNumber.phoneNumberValidator.value",
        256,
      );
    } else {
      if (validatorValue === undefined || validatorValue.length === 0) {
        throw new TypeError(
          "phoneNumber.phoneNumberValidator.value is required for this kind",
        );
      }
      validatorValue = profileOptionText(
        validatorValue,
        "phoneNumber.phoneNumberValidator.value",
        512,
      );
    }
    const parsed: ProfilePhoneValidatorConfig = {
      kind,
      ...(validatorValue !== undefined ? { value: validatorValue } : {}),
    };
    config.phoneNumberValidator = parsed;
  }
  if (value.requireVerification !== undefined) {
    if (typeof value.requireVerification !== "boolean") {
      throw new TypeError("phoneNumber.requireVerification must be a boolean");
    }
    config.requireVerification = value.requireVerification;
  }
  if (value.signUpOnVerification !== undefined) {
    if (!isPlainRecord(value.signUpOnVerification)) {
      throw new TypeError("phoneNumber.signUpOnVerification must be a plain object");
    }
    assertKnownKeys(
      value.signUpOnVerification,
      new Set(["getTempEmail", "getTempName"]),
      "phoneNumber.signUpOnVerification",
    );
    const parseGenerator = (
      raw: unknown,
      label: string,
      allowDefault: boolean,
      valueRule: "email" | "name",
    ): ProfilePhoneGeneratorConfig => {
      if (!isPlainRecord(raw)) {
        throw new TypeError(`${label} must be a plain object`);
      }
      assertKnownKeys(raw, new Set(["kind", "value"]), label);
      const kind = raw.kind;
      if (
        kind !== "fixed" &&
        kind !== "prefix" &&
        kind !== "suffix" &&
        !(allowDefault && kind === "default")
      ) {
        throw new TypeError(`${label}.kind is not supported`);
      }
      const maxBytes =
        valueRule === "email"
          ? kind === "fixed"
            ? 320
            : 256
          : 1024;
      let generatorValue: string | undefined;
      if (raw.value !== undefined) {
        generatorValue = profileOptionText(raw.value, `${label}.value`, maxBytes);
      }
      if (kind === "default") {
        if (generatorValue !== undefined && generatorValue.length > 0) {
          throw new TypeError(`${label}.value must be empty for default kind`);
        }
      } else if (kind === "fixed") {
        if (generatorValue === undefined || generatorValue.length === 0) {
          throw new TypeError(`${label}.value is required for fixed kind`);
        }
      }
      return {
        kind,
        ...(generatorValue !== undefined ? { value: generatorValue } : {}),
      };
    };
    const parsed: NonNullable<ProfilePhoneNumberConfig["signUpOnVerification"]> = {
      getTempEmail: parseGenerator(
        value.signUpOnVerification.getTempEmail,
        "phoneNumber.signUpOnVerification.getTempEmail",
        false,
        "email",
      ),
    };
    if (value.signUpOnVerification.getTempName !== undefined) {
      parsed.getTempName = parseGenerator(
        value.signUpOnVerification.getTempName,
        "phoneNumber.signUpOnVerification.getTempName",
        true,
        "name",
      );
    }
    config.signUpOnVerification = parsed;
  }
  if (value.callbackOnVerification !== undefined) {
    config.callbackOnVerification = profileBoundedName(
      value.callbackOnVerification,
      "phoneNumber.callbackOnVerification",
    );
  }
  if (value.schema !== undefined) {
    if (!isPlainRecord(value.schema)) {
      throw new TypeError("phoneNumber.schema must be a plain object");
    }
    assertKnownKeys(value.schema, new Set(["user"]), "phoneNumber.schema");
    if (value.schema.user !== undefined) {
      if (!isPlainRecord(value.schema.user)) {
        throw new TypeError("phoneNumber.schema.user must be a plain object");
      }
      assertKnownKeys(value.schema.user, new Set(["fields"]), "phoneNumber.schema.user");
      if (value.schema.user.fields !== undefined) {
        if (!isPlainRecord(value.schema.user.fields)) {
          throw new TypeError("phoneNumber.schema.user.fields must be a plain object");
        }
        assertKnownKeys(
          value.schema.user.fields,
          new Set(["phoneNumber", "phoneNumberVerified"]),
          "phoneNumber.schema.user.fields",
        );
        const fields: { phoneNumber?: string; phoneNumberVerified?: string } = {};
        for (const [canonical, column] of Object.entries(value.schema.user.fields)) {
          if (typeof column !== "string" || !/^[A-Za-z_][A-Za-z0-9_]{0,62}$/.test(column)) {
            throw new TypeError(
              `phoneNumber.schema.user.fields.${canonical} must be a valid column name`,
            );
          }
          fields[canonical as "phoneNumber" | "phoneNumberVerified"] = column;
        }
        config.schema = { user: { fields } };
      }
    }
  }
  return config;
}

function validateEmailOtpDeliveryConsistency(profile: {
  emailOtp?: ProfileEmailOtpConfig | undefined;
  delivery?: ProfileDeliveryConfig | undefined;
}): void {
  const send = profile.emailOtp?.sendVerificationOTP;
  if (!send) return;
  if (profile.delivery === undefined) {
    throw new TypeError(
      "Profile emailOtp.sendVerificationOTP requires a delivery configuration",
    );
  }
  const template = profile.delivery.templates.find(
    (entry) => entry.name === send.template,
  );
  if (!template) {
    throw new TypeError(
      `Profile emailOtp.sendVerificationOTP template ${send.template} is not configured`,
    );
  }
  if (template.channel !== "email") {
    throw new TypeError(
      `Profile emailOtp.sendVerificationOTP template ${send.template} must be an email template`,
    );
  }
}

function validateMagicLinkDeliveryConsistency(profile: {
  magicLink?: ProfileMagicLinkConfig | undefined;
  delivery?: ProfileDeliveryConfig | undefined;
}): void {
  const send = profile.magicLink?.sendMagicLink;
  if (!send) {
    if (profile.magicLink !== undefined) {
      throw new TypeError("Profile magicLink.sendMagicLink is required");
    }
    return;
  }
  if (profile.delivery === undefined) {
    throw new TypeError(
      "Profile magicLink.sendMagicLink requires a delivery configuration",
    );
  }
  const template = profile.delivery.templates.find(
    (entry) => entry.name === send.template,
  );
  if (!template) {
    throw new TypeError(
      `Profile magicLink.sendMagicLink template ${send.template} is not configured`,
    );
  }
  if (template.channel !== "email") {
    throw new TypeError(
      `Profile magicLink.sendMagicLink template ${send.template} must be an email template`,
    );
  }
}

function validatePhoneNumberDeliveryConsistency(profile: {
  phoneNumber?: ProfilePhoneNumberConfig | undefined;
  delivery?: ProfileDeliveryConfig | undefined;
}): void {
  for (const [key, send] of [
    ["sendOTP", profile.phoneNumber?.sendOTP],
    ["sendPasswordResetOTP", profile.phoneNumber?.sendPasswordResetOTP],
  ] as const) {
    if (!send) continue;
    if (profile.delivery === undefined) {
      throw new TypeError(
        `Profile phoneNumber.${key} requires a delivery configuration`,
      );
    }
    const template = profile.delivery.templates.find(
      (entry) => entry.name === send.template,
    );
    if (!template) {
      throw new TypeError(
        `Profile phoneNumber.${key} template ${send.template} is not configured`,
      );
    }
    if (template.channel !== "sms") {
      throw new TypeError(
        `Profile phoneNumber.${key} template ${send.template} must be an sms template`,
      );
    }
  }
}

function validateTwoFactorDeliveryConsistency(profile: {
  twoFactor?: ProfileTwoFactorConfig | undefined;
  delivery?: ProfileDeliveryConfig | undefined;
}): void {
  const send = profile.twoFactor?.otp?.sendOTP;
  if (!send) return;
  if (profile.delivery === undefined) {
    throw new TypeError(
      "Profile twoFactor.otp.sendOTP requires a delivery configuration",
    );
  }
  const template = profile.delivery.templates.find(
    (entry) => entry.name === send.template,
  );
  if (!template) {
    throw new TypeError(
      `Profile twoFactor.otp.sendOTP template ${send.template} is not configured`,
    );
  }
  if (template.channel !== send.channel) {
    throw new TypeError(
      `Profile twoFactor.otp.sendOTP channel does not match template ${send.template}`,
    );
  }
}

const ORGANIZATION_DEFAULT_STATEMENTS: Record<string, string[]> = {
  organization: ["update", "delete"],
  member: ["create", "update", "delete"],
  invitation: ["create", "cancel"],
  team: ["create", "update", "delete"],
  ac: ["create", "read", "update", "delete"],
};

const ORGANIZATION_DEFAULT_ROLES: Record<string, Record<string, string[]>> = {
  admin: {
    organization: ["update"],
    invitation: ["create", "cancel"],
    member: ["create", "update", "delete"],
    team: ["create", "update", "delete"],
    ac: ["create", "read", "update", "delete"],
  },
  owner: {
    organization: ["update", "delete"],
    member: ["create", "update", "delete"],
    invitation: ["create", "cancel"],
    team: ["create", "update", "delete"],
    ac: ["create", "read", "update", "delete"],
  },
  member: {
    organization: [],
    member: [],
    invitation: [],
    team: [],
    ac: ["read"],
  },
};

const ORGANIZATION_HOOKS = new Set([
  "beforeCreateOrganization",
  "afterCreateOrganization",
  "beforeUpdateOrganization",
  "afterUpdateOrganization",
  "beforeDeleteOrganization",
  "afterDeleteOrganization",
  "beforeAddMember",
  "afterAddMember",
  "beforeRemoveMember",
  "afterRemoveMember",
  "beforeUpdateMemberRole",
  "afterUpdateMemberRole",
  "beforeCreateInvitation",
  "afterCreateInvitation",
  "beforeAcceptInvitation",
  "afterAcceptInvitation",
  "beforeRejectInvitation",
  "afterRejectInvitation",
  "beforeCancelInvitation",
  "afterCancelInvitation",
  "beforeCreateTeam",
  "afterCreateTeam",
  "beforeUpdateTeam",
  "afterUpdateTeam",
  "beforeDeleteTeam",
  "afterDeleteTeam",
  "beforeAddTeamMember",
  "afterAddTeamMember",
  "beforeRemoveTeamMember",
  "afterRemoveTeamMember",
]);

const ORGANIZATION_MODEL_FIELDS: Record<string, readonly string[]> = {
  organization: ["name", "slug", "logo", "createdAt", "metadata"],
  member: ["organizationId", "userId", "role", "createdAt"],
  invitation: [
    "organizationId",
    "email",
    "role",
    "status",
    "expiresAt",
    "createdAt",
    "inviterId",
    "teamId",
  ],
  team: ["name", "memberCount", "organizationId", "createdAt", "updatedAt"],
  teamMember: ["teamId", "userId", "membershipKey", "createdAt"],
  organizationRole: [
    "organizationId",
    "role",
    "permission",
    "createdAt",
    "updatedAt",
  ],
};

const ORGANIZATION_TOKEN = /^[A-Za-z0-9_.:/-]{1,128}$/;

function parseOrganizationStatements(
  value: unknown,
  label: string,
): Record<string, string[]> {
  if (!isPlainRecord(value)) {
    throw new TypeError(`${label} must be a plain object`);
  }
  const out: Record<string, string[]> = {};
  for (const [resource, actions] of Object.entries(value)) {
    if (!ORGANIZATION_TOKEN.test(resource)) {
      throw new TypeError(`${label} has an invalid resource`);
    }
    if (!Array.isArray(actions) || actions.length === 0) {
      throw new TypeError(`${label}.${resource} must be a non-empty action array`);
    }
    const seen = new Set<string>();
    const list: string[] = [];
    for (const action of actions) {
      if (
        typeof action !== "string" ||
        !ORGANIZATION_TOKEN.test(action) ||
        seen.has(action)
      ) {
        throw new TypeError(`${label}.${resource} has an invalid action`);
      }
      seen.add(action);
      list.push(action);
    }
    out[resource] = list;
  }
  if (Object.keys(out).length === 0) {
    throw new TypeError(`${label} must not be empty`);
  }
  return out;
}

const ADMIN_DEFAULT_STATEMENTS: Record<string, string[]> = {
  user: [
    "create",
    "list",
    "set-role",
    "ban",
    "impersonate",
    "impersonate-admins",
    "delete",
    "set-password",
    "set-email",
    "set-phone",
    "get",
    "update",
  ],
  session: ["list", "revoke", "delete"],
};

const ADMIN_DEFAULT_ROLES: Record<string, Record<string, string[]>> = {
  admin: {
    user: [
      "create",
      "list",
      "set-role",
      "ban",
      "impersonate",
      "delete",
      "set-password",
      "set-email",
      "set-phone",
      "get",
      "update",
    ],
    session: ["list", "revoke", "delete"],
  },
  user: {
    user: [],
    session: [],
  },
};

function parseAdminString(
  value: unknown,
  label: string,
  maxLength: number,
): string {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value.length > maxLength ||
    /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(value)
  ) {
    throw new TypeError(`${label} must be a bounded string`);
  }
  return value;
}

function parseAdminDefaultRole(value: unknown): string {
  if (
    typeof value !== "string" ||
    value.length > 1024 ||
    /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(value)
  ) {
    throw new TypeError("admin.defaultRole must be a bounded string");
  }
  return value;
}

function parseAdminDuration(value: unknown, label: string): number {
  if (typeof value !== "number" || !Number.isFinite(value)) {
    throw new TypeError(`${label} must be a finite number`);
  }
  return value;
}

export function parseAdminConfig(value: unknown): ProfileAdminConfig {
  if (!isPlainRecord(value)) {
    throw new TypeError("Profile admin must be a plain object");
  }
  assertKnownKeys(
    value,
    new Set([
      "defaultRole",
      "adminRoles",
      "defaultBanReason",
      "defaultBanExpiresIn",
      "impersonationSessionDuration",
      "bannedUserMessage",
      "allowImpersonatingAdmins",
      "adminUserIds",
      "statements",
      "roles",
      "schema",
    ]),
    "admin",
  );
  rejectCallbackValue(value, "admin");
  const config: ProfileAdminConfig = {};
  if (value.defaultRole !== undefined) {
    config.defaultRole = parseAdminDefaultRole(value.defaultRole);
  }
  if (value.adminRoles !== undefined) {
    let rawRoles: unknown[];
    if (typeof value.adminRoles === "string") {
      rawRoles = value.adminRoles.split(",");
    } else if (Array.isArray(value.adminRoles)) {
      rawRoles = value.adminRoles;
    } else {
      throw new TypeError("admin.adminRoles must be a string or string array");
    }
    const roles: string[] = [];
    for (const raw of rawRoles) {
      const role = parseAdminString(raw, "admin.adminRoles", 128);
      if (!ORGANIZATION_TOKEN.test(role)) {
        throw new TypeError("admin.adminRoles has an invalid role token");
      }
      if (roles.includes(role)) {
        throw new TypeError("admin.adminRoles must not contain duplicates");
      }
      roles.push(role);
    }
    config.adminRoles = roles;
  }
  if (value.defaultBanReason !== undefined) {
    config.defaultBanReason = parseAdminString(
      value.defaultBanReason,
      "admin.defaultBanReason",
      512,
    );
  }
  if (value.defaultBanExpiresIn !== undefined) {
    config.defaultBanExpiresIn = parseAdminDuration(
      value.defaultBanExpiresIn,
      "admin.defaultBanExpiresIn",
    );
  }
  if (value.impersonationSessionDuration !== undefined) {
    config.impersonationSessionDuration = parseAdminDuration(
      value.impersonationSessionDuration,
      "admin.impersonationSessionDuration",
    );
  }
  if (value.bannedUserMessage !== undefined) {
    config.bannedUserMessage = parseAdminString(
      value.bannedUserMessage,
      "admin.bannedUserMessage",
      1024,
    );
  }
  if (value.allowImpersonatingAdmins !== undefined) {
    if (typeof value.allowImpersonatingAdmins !== "boolean") {
      throw new TypeError("admin.allowImpersonatingAdmins must be a boolean");
    }
    config.allowImpersonatingAdmins = value.allowImpersonatingAdmins;
  }
  if (value.adminUserIds !== undefined) {
    if (!Array.isArray(value.adminUserIds)) {
      throw new TypeError("admin.adminUserIds must be a string array");
    }
    const ids: string[] = [];
    for (const raw of value.adminUserIds) {
      const id = parseAdminString(raw, "admin.adminUserIds", 128);
      if (ids.includes(id)) {
        throw new TypeError("admin.adminUserIds must not contain duplicates");
      }
      ids.push(id);
    }
    config.adminUserIds = ids;
  }
  let effectiveStatements: Record<string, string[]> | null = null;
  if (value.statements !== undefined) {
    effectiveStatements = parseOrganizationStatements(
      value.statements,
      "admin.statements",
    );
    config.statements = effectiveStatements;
  }
  if (value.roles !== undefined) {
    if (!isPlainRecord(value.roles)) {
      throw new TypeError("admin.roles must be a plain object");
    }
    const roles: Record<string, Record<string, string[]>> = {};
    const statements = effectiveStatements ?? ADMIN_DEFAULT_STATEMENTS;
    for (const [name, rawStatements] of Object.entries(value.roles)) {
      if (!ORGANIZATION_TOKEN.test(name)) {
        throw new TypeError("admin.roles has an invalid role name");
      }
      if (!isPlainRecord(rawStatements)) {
        throw new TypeError(`admin.roles.${name} must be a plain object`);
      }
      const parsedStatements: Record<string, string[]> = {};
      for (const [resource, rawActions] of Object.entries(rawStatements)) {
        const allowed = statements[resource];
        if (!allowed) {
          throw new TypeError(`admin.roles.${name} references unknown resource ${resource}`);
        }
        if (!Array.isArray(rawActions)) {
          throw new TypeError(`admin.roles.${name}.${resource} must be an array`);
        }
        const actions: string[] = [];
        for (const action of rawActions) {
          if (typeof action !== "string" || !allowed.includes(action)) {
            throw new TypeError(`admin.roles.${name}.${resource} has an invalid action`);
          }
          if (actions.includes(action)) {
            throw new TypeError(`admin.roles.${name}.${resource} has duplicate actions`);
          }
          actions.push(action);
        }
        parsedStatements[resource] = actions;
      }
      roles[name] = parsedStatements;
    }
    if (Object.keys(roles).length === 0) {
      throw new TypeError("admin.roles must not be empty");
    }
    config.roles = roles;
  }
  if (config.adminRoles !== undefined) {
    const roleNames = (
      value.roles !== undefined
        ? Object.keys(config.roles ?? {})
        : Object.keys(ADMIN_DEFAULT_ROLES)
    ).map((name) => name.toLowerCase());
    for (const role of config.adminRoles) {
      if (!roleNames.includes(role.toLowerCase())) {
        throw new TypeError(
          `admin.adminRoles references undefined role ${role}`,
        );
      }
    }
  }
  if (value.schema !== undefined) {
    if (!isPlainRecord(value.schema)) {
      throw new TypeError("admin.schema must be a plain object");
    }
    assertKnownKeys(value.schema, new Set(["user", "session"]), "admin.schema");
    const schema: ProfileAdminSchemaConfig = {};
    if (value.schema.user !== undefined) {
      if (!isPlainRecord(value.schema.user)) {
        throw new TypeError("admin.schema.user must be a plain object");
      }
      assertKnownKeys(value.schema.user, new Set(["fields"]), "admin.schema.user");
      if (value.schema.user.fields !== undefined) {
        if (!isPlainRecord(value.schema.user.fields)) {
          throw new TypeError("admin.schema.user.fields must be a plain object");
        }
        assertKnownKeys(
          value.schema.user.fields,
          new Set(["role", "banned", "banReason", "banExpires"]),
          "admin.schema.user.fields",
        );
        const fields: Record<string, string> = {};
        for (const [canonical, column] of Object.entries(
          value.schema.user.fields,
        )) {
          if (
            typeof column !== "string" ||
            !/^[A-Za-z_][A-Za-z0-9_]{0,62}$/.test(column)
          ) {
            throw new TypeError(
              `admin.schema.user.fields.${canonical} must be a column name`,
            );
          }
          fields[canonical] = column;
        }
        if (Object.keys(fields).length > 0) {
          schema.user = { fields };
        }
      }
    }
    if (value.schema.session !== undefined) {
      if (!isPlainRecord(value.schema.session)) {
        throw new TypeError("admin.schema.session must be a plain object");
      }
      assertKnownKeys(
        value.schema.session,
        new Set(["fields"]),
        "admin.schema.session",
      );
      if (value.schema.session.fields !== undefined) {
        if (!isPlainRecord(value.schema.session.fields)) {
          throw new TypeError("admin.schema.session.fields must be a plain object");
        }
        assertKnownKeys(
          value.schema.session.fields,
          new Set(["impersonatedBy"]),
          "admin.schema.session.fields",
        );
        const fields: Record<string, string> = {};
        for (const [canonical, column] of Object.entries(
          value.schema.session.fields,
        )) {
          if (
            typeof column !== "string" ||
            !/^[A-Za-z_][A-Za-z0-9_]{0,62}$/.test(column)
          ) {
            throw new TypeError(
              `admin.schema.session.fields.${canonical} must be a column name`,
            );
          }
          fields[canonical] = column;
        }
        if (Object.keys(fields).length > 0) {
          schema.session = { fields };
        }
      }
    }
    if (Object.keys(schema).length > 0) {
      config.schema = schema;
    }
  }
  return config;
}

export function parseOrganizationConfig(
  value: unknown,
): ProfileOrganizationConfig {
  if (!isPlainRecord(value)) {
    throw new TypeError("Profile organization must be a plain object");
  }
  assertKnownKeys(
    value,
    new Set([
      "allowUserToCreateOrganization",
      "organizationLimit",
      "creatorRole",
      "membershipLimit",
      "invitationExpiresIn",
      "invitationLimit",
      "cancelPendingInvitationsOnReInvite",
      "requireEmailVerificationOnInvitation",
      "disableOrganizationDeletion",
      "invitationEmail",
      "statements",
      "roles",
      "hooks",
      "teams",
      "dynamicAccessControl",
      "schema",
    ]),
    "organization",
  );
  rejectCallbackValue(value, "organization");
  const config: ProfileOrganizationConfig = {};
  for (const key of [
    "allowUserToCreateOrganization",
    "cancelPendingInvitationsOnReInvite",
    "requireEmailVerificationOnInvitation",
    "disableOrganizationDeletion",
  ] as const) {
    if (value[key] !== undefined) {
      if (typeof value[key] !== "boolean") {
        throw new TypeError(`organization.${key} must be a boolean`);
      }
      config[key] = value[key] as boolean;
    }
  }
  if (value.organizationLimit !== undefined) {
    const limit = value.organizationLimit;
    if (typeof limit !== "number" || !Number.isInteger(limit) || limit < 0 || limit > 1_000_000) {
      throw new TypeError("organization.organizationLimit must be a non-negative integer");
    }
    config.organizationLimit = limit;
  }
  for (const key of ["membershipLimit", "invitationExpiresIn"] as const) {
    if (value[key] !== undefined) {
      const entry = value[key];
      if (
        typeof entry !== "number" ||
        !Number.isInteger(entry) ||
        entry <= 0 ||
        entry > (key === "membershipLimit" ? 1_000_000 : 31_536_000)
      ) {
        throw new TypeError(`organization.${key} is out of range`);
      }
      config[key] = entry;
    }
  }
  if (value.invitationLimit !== undefined) {
    const limit = value.invitationLimit;
    if (typeof limit !== "number" || !Number.isInteger(limit) || limit < 0 || limit > 1_000_000) {
      throw new TypeError("organization.invitationLimit must be a non-negative integer");
    }
    config.invitationLimit = limit;
  }
  if (value.creatorRole !== undefined) {
    if (typeof value.creatorRole !== "string" || !ORGANIZATION_TOKEN.test(value.creatorRole)) {
      throw new TypeError("organization.creatorRole must be a role token");
    }
    config.creatorRole = value.creatorRole;
  }
  if (value.invitationEmail !== undefined) {
    if (!isPlainRecord(value.invitationEmail)) {
      throw new TypeError("organization.invitationEmail must be a plain object");
    }
    assertKnownKeys(
      value.invitationEmail,
      new Set(["template", "effect"]),
      "organization.invitationEmail",
    );
    const template = value.invitationEmail.template;
    if (typeof template !== "string" || !DELIVERY_NAME.test(template)) {
      throw new TypeError("organization.invitationEmail.template must be a delivery template name");
    }
    const parsed: ProfileOrganizationInvitationEmail = { template };
    if (value.invitationEmail.effect !== undefined) {
      if (
        typeof value.invitationEmail.effect !== "string" ||
        !DELIVERY_NAME.test(value.invitationEmail.effect)
      ) {
        throw new TypeError("organization.invitationEmail.effect must be a delivery effect name");
      }
      parsed.effect = value.invitationEmail.effect;
    }
    config.invitationEmail = parsed;
  }
  let effectiveStatements: Record<string, string[]> | null = null;
  if (value.statements !== undefined) {
    effectiveStatements = parseOrganizationStatements(
      value.statements,
      "organization.statements",
    );
    config.statements = effectiveStatements;
  }
  if (value.roles !== undefined) {
    if (!isPlainRecord(value.roles)) {
      throw new TypeError("organization.roles must be a plain object");
    }
    const roles: Record<string, Record<string, string[]>> = {};
    const statements = effectiveStatements ?? ORGANIZATION_DEFAULT_STATEMENTS;
    for (const [name, rawStatements] of Object.entries(value.roles)) {
      if (!ORGANIZATION_TOKEN.test(name)) {
        throw new TypeError("organization.roles has an invalid role name");
      }
      if (!isPlainRecord(rawStatements)) {
        throw new TypeError(`organization.roles.${name} must be a plain object`);
      }
      const parsedStatements: Record<string, string[]> = {};
      for (const [resource, rawActions] of Object.entries(rawStatements)) {
        const allowed = statements[resource];
        if (!allowed) {
          throw new TypeError(`organization.roles.${name} references unknown resource ${resource}`);
        }
        if (!Array.isArray(rawActions)) {
          throw new TypeError(`organization.roles.${name}.${resource} must be an array`);
        }
        const actions: string[] = [];
        for (const action of rawActions) {
          if (typeof action !== "string" || !allowed.includes(action)) {
            throw new TypeError(`organization.roles.${name}.${resource} has an invalid action`);
          }
          actions.push(action);
        }
        parsedStatements[resource] = actions;
      }
      roles[name] = parsedStatements;
    }
    if (Object.keys(roles).length === 0) {
      throw new TypeError("organization.roles must not be empty");
    }
    config.roles = roles;
  } else if (effectiveStatements !== null) {
    for (const [name, roleStatements] of Object.entries(ORGANIZATION_DEFAULT_ROLES)) {
      for (const [resource, actions] of Object.entries(roleStatements)) {
        const allowed = effectiveStatements[resource];
        if (!allowed) {
          throw new TypeError(`organization.statements must include default resource ${resource} for role ${name}`);
        }
        for (const action of actions) {
          if (!allowed.includes(action)) {
            throw new TypeError(`organization.statements must include default action ${action} for role ${name}`);
          }
        }
      }
    }
  }
  if (value.hooks !== undefined) {
    if (!Array.isArray(value.hooks)) {
      throw new TypeError("organization.hooks must be an array");
    }
    config.hooks = value.hooks.map((hook, index) => {
      const label = `organization.hooks[${index}]`;
      if (!isPlainRecord(hook)) {
        throw new TypeError(`${label} must be a plain object`);
      }
      assertKnownKeys(
        hook,
        new Set(["hook", "name", "vetoValue", "data"]),
        label,
      );
      if (typeof hook.hook !== "string" || !hook.hook.startsWith("organization.")) {
        throw new TypeError(`${label}.hook is not a supported organization hook`);
      }
      const kind = hook.hook.slice("organization.".length);
      if (!ORGANIZATION_HOOKS.has(kind)) {
        throw new TypeError(`${label}.hook is not a supported organization hook`);
      }
      if (typeof hook.name !== "string" || !DELIVERY_NAME.test(hook.name)) {
        throw new TypeError(`${label}.name must be an effect name`);
      }
      if (hook.data !== undefined) {
        if (!isPlainRecord(hook.data)) {
          throw new TypeError(`${label}.data must be a plain object`);
        }
        const serialized = JSON.stringify(hook.data);
        if (serialized === undefined || serialized.length > 65_536) {
          throw new TypeError(`${label}.data must be JSON-serializable and <= 64 KiB`);
        }
      }
      if (hook.vetoValue !== undefined) {
        if (
          typeof hook.vetoValue !== "string" ||
          hook.vetoValue.length === 0 ||
          hook.vetoValue.length > 512 ||
          hasControlCharacter(hook.vetoValue)
        ) {
          throw new TypeError(`${label}.vetoValue is invalid`);
        }
        return {
          hook: hook.hook as string,
          name: hook.name,
          vetoValue: hook.vetoValue,
          ...(hook.data !== undefined
            ? { data: hook.data as Record<string, unknown> }
            : {}),
        };
      }
      return {
        hook: hook.hook as string,
        name: hook.name,
        ...(hook.data !== undefined
          ? { data: hook.data as Record<string, unknown> }
          : {}),
      };
    });
  }
  if (value.teams !== undefined) {
    if (!isPlainRecord(value.teams)) {
      throw new TypeError("organization.teams must be a plain object");
    }
    assertKnownKeys(
      value.teams,
      new Set([
        "enabled",
        "defaultTeam",
        "maximumTeams",
        "maximumMembersPerTeam",
        "allowRemovingAllTeams",
      ]),
      "organization.teams",
    );
    if (typeof value.teams.enabled !== "boolean") {
      throw new TypeError("organization.teams.enabled must be a boolean");
    }
    const teams: ProfileOrganizationTeamsConfig = {
      enabled: value.teams.enabled,
    };
    if (value.teams.defaultTeam !== undefined) {
      if (!isPlainRecord(value.teams.defaultTeam)) {
        throw new TypeError("organization.teams.defaultTeam must be a plain object");
      }
      assertKnownKeys(
        value.teams.defaultTeam,
        new Set(["enabled"]),
        "organization.teams.defaultTeam",
      );
      if (
        value.teams.defaultTeam.enabled !== undefined &&
        typeof value.teams.defaultTeam.enabled !== "boolean"
      ) {
        throw new TypeError(
          "organization.teams.defaultTeam.enabled must be a boolean",
        );
      }
      teams.defaultTeam = {
        ...(value.teams.defaultTeam.enabled !== undefined
          ? { enabled: value.teams.defaultTeam.enabled }
          : {}),
      };
    }
    for (const key of ["maximumTeams", "maximumMembersPerTeam"] as const) {
      if (value.teams[key] !== undefined) {
        const entry = value.teams[key];
        if (
          typeof entry !== "number" ||
          !Number.isInteger(entry) ||
          entry < 0 ||
          entry > 1_000_000
        ) {
          throw new TypeError(`organization.teams.${key} is out of range`);
        }
        teams[key] = entry;
      }
    }
    if (value.teams.allowRemovingAllTeams !== undefined) {
      if (typeof value.teams.allowRemovingAllTeams !== "boolean") {
        throw new TypeError(
          "organization.teams.allowRemovingAllTeams must be a boolean",
        );
      }
      teams.allowRemovingAllTeams = value.teams.allowRemovingAllTeams;
    }
    if (
      !teams.enabled &&
      (teams.defaultTeam !== undefined ||
        teams.maximumTeams !== undefined ||
        teams.maximumMembersPerTeam !== undefined ||
        teams.allowRemovingAllTeams !== undefined)
    ) {
      throw new TypeError(
        "organization.teams options require teams.enabled true",
      );
    }
    config.teams = teams;
  }
  if (value.dynamicAccessControl !== undefined) {
    if (!isPlainRecord(value.dynamicAccessControl)) {
      throw new TypeError(
        "organization.dynamicAccessControl must be a plain object",
      );
    }
    assertKnownKeys(
      value.dynamicAccessControl,
      new Set(["enabled", "maximumRolesPerOrganization"]),
      "organization.dynamicAccessControl",
    );
    if (typeof value.dynamicAccessControl.enabled !== "boolean") {
      throw new TypeError(
        "organization.dynamicAccessControl.enabled must be a boolean",
      );
    }
    const dynamic: ProfileOrganizationDynamicAccessControlConfig = {
      enabled: value.dynamicAccessControl.enabled,
    };
    if (value.dynamicAccessControl.maximumRolesPerOrganization !== undefined) {
      const limit = value.dynamicAccessControl.maximumRolesPerOrganization;
      if (
        typeof limit !== "number" ||
        !Number.isInteger(limit) ||
        limit < 0 ||
        limit > 1_000_000
      ) {
        throw new TypeError(
          "organization.dynamicAccessControl.maximumRolesPerOrganization is out of range",
        );
      }
      dynamic.maximumRolesPerOrganization = limit;
    }
    if (
      !dynamic.enabled &&
      dynamic.maximumRolesPerOrganization !== undefined
    ) {
      throw new TypeError(
        "organization.dynamicAccessControl options require enabled true",
      );
    }
    if (
      dynamic.enabled &&
      (config.statements === undefined || config.roles === undefined)
    ) {
      throw new TypeError(
        "organization.dynamicAccessControl requires statements and roles",
      );
    }
    config.dynamicAccessControl = dynamic;
  }
  if (value.schema !== undefined) {
    if (!isPlainRecord(value.schema)) {
      throw new TypeError("organization.schema must be a plain object");
    }
    assertKnownKeys(
      value.schema,
      new Set([
        "organization",
        "member",
        "invitation",
        "team",
        "teamMember",
        "organizationRole",
        "session",
      ]),
      "organization.schema",
    );
    const schema: ProfileOrganizationSchemaConfig = {};
    for (const model of [
      "organization",
      "member",
      "invitation",
      "team",
      "teamMember",
      "organizationRole",
    ] as const) {
      const raw = value.schema[model];
      if (raw === undefined) continue;
      if (!isPlainRecord(raw)) {
        throw new TypeError(`organization.schema.${model} must be a plain object`);
      }
      assertKnownKeys(
        raw,
        model === "teamMember"
          ? new Set(["modelName", "fields"])
          : new Set(["modelName", "fields", "additionalFields"]),
        `organization.schema.${model}`,
      );
      const parsedModel: ProfileOrganizationSchemaModel = {};
      if (raw.modelName !== undefined) {
        if (
          typeof raw.modelName !== "string" ||
          !/^[A-Za-z_][A-Za-z0-9_]{0,62}$/.test(raw.modelName)
        ) {
          throw new TypeError(`organization.schema.${model}.modelName must be a valid table name`);
        }
        parsedModel.modelName = raw.modelName;
      }
      if (raw.fields !== undefined) {
        if (!isPlainRecord(raw.fields)) {
          throw new TypeError(`organization.schema.${model}.fields must be a plain object`);
        }
        const allowed = ORGANIZATION_MODEL_FIELDS[model]!;
        const fields: Record<string, string> = {};
        for (const [canonical, column] of Object.entries(raw.fields)) {
          if (!allowed.includes(canonical)) {
            throw new TypeError(`organization.schema.${model}.fields.${canonical} is unsupported`);
          }
          if (
            typeof column !== "string" ||
            !/^[A-Za-z_][A-Za-z0-9_]{0,62}$/.test(column)
          ) {
            throw new TypeError(`organization.schema.${model}.fields.${canonical} must be a column name`);
          }
          fields[canonical] = column;
        }
        parsedModel.fields = fields;
      }
      if (raw.additionalFields !== undefined) {
        if (!isPlainRecord(raw.additionalFields)) {
          throw new TypeError(`organization.schema.${model}.additionalFields must be a plain object`);
        }
        rejectCallbackValue(
          raw.additionalFields,
          `organization.schema.${model}.additionalFields`,
        );
        parsedModel.additionalFields = raw.additionalFields as Record<string, unknown>;
      }
      schema[model] = parsedModel;
    }
    if (value.schema.session !== undefined) {
      if (!isPlainRecord(value.schema.session)) {
        throw new TypeError("organization.schema.session must be a plain object");
      }
      assertKnownKeys(
        value.schema.session,
        new Set(["fields"]),
        "organization.schema.session",
      );
      const rawFields = value.schema.session.fields;
      if (rawFields !== undefined) {
        if (!isPlainRecord(rawFields)) {
          throw new TypeError("organization.schema.session.fields must be a plain object");
        }
        assertKnownKeys(
          rawFields,
          new Set(["activeOrganizationId", "activeTeamId"]),
          "organization.schema.session.fields",
        );
        const parsedSessionFields: {
          activeOrganizationId?: string;
          activeTeamId?: string;
        } = {};
        for (const fieldName of [
          "activeOrganizationId",
          "activeTeamId",
        ] as const) {
          if (rawFields[fieldName] !== undefined) {
            if (
              typeof rawFields[fieldName] !== "string" ||
              !/^[A-Za-z_][A-Za-z0-9_]{0,62}$/.test(rawFields[fieldName] as string)
            ) {
              throw new TypeError(
                `organization.schema.session.fields.${fieldName} must be a column name`,
              );
            }
            parsedSessionFields[fieldName] = rawFields[fieldName] as string;
          }
        }
        if (Object.keys(parsedSessionFields).length > 0) {
          schema.session = { fields: parsedSessionFields };
        }
      }
    }
    if (
      !config.teams?.enabled &&
      (schema.team !== undefined ||
        schema.teamMember !== undefined ||
        schema.session?.fields?.activeTeamId !== undefined ||
        schema.invitation?.fields?.teamId !== undefined)
    ) {
      throw new TypeError(
        "organization.schema team fields require teams.enabled true",
      );
    }
    if (
      !config.dynamicAccessControl?.enabled &&
      schema.organizationRole !== undefined
    ) {
      throw new TypeError(
        "organization.schema.organizationRole requires dynamicAccessControl.enabled true",
      );
    }
    if (Object.keys(schema).length > 0) config.schema = schema;
  }
  return config;
}

export function validateOrganizationDeliveryConsistency(profile: {
  organization?: ProfileOrganizationConfig | undefined;
  delivery?: ProfileDeliveryConfig | undefined;
}): void {
  const invitation = profile.organization?.invitationEmail;
  if (!invitation) return;
  if (profile.delivery === undefined) {
    throw new TypeError(
      "Profile organization.invitationEmail requires a delivery configuration",
    );
  }
  const template = profile.delivery.templates.find(
    (entry) => entry.name === invitation.template,
  );
  if (!template) {
    throw new TypeError(
      `Profile organization.invitationEmail template ${invitation.template} is not configured`,
    );
  }
  if (template.channel !== "email") {
    throw new TypeError(
      `Profile organization.invitationEmail template ${invitation.template} must be an email template`,
    );
  }
}

export function parseOAuthConfig(value: unknown): ProfileOAuthConfig {
  if (!isPlainRecord(value)) {
    throw new TypeError("Profile oauth must be a plain object");
  }
  assertKnownKeys(
    value,
    new Set([
      "github",
      "providers",
      "serverContext",
      "allowPrivateIps",
      "trustRootsEnv",
      "timeoutMs",
      "maxResponseBytes",
    ]),
    "oauth",
  );
  const config: ProfileOAuthConfig = {};
  if (value.allowPrivateIps !== undefined) {
    if (typeof value.allowPrivateIps !== "boolean") {
      throw new TypeError("oauth.allowPrivateIps must be a boolean");
    }
    config.allowPrivateIps = value.allowPrivateIps;
  }
  if (value.trustRootsEnv !== undefined) {
    if (
      typeof value.trustRootsEnv !== "string" ||
      !DELIVERY_ENV_NAME.test(value.trustRootsEnv)
    ) {
      throw new TypeError("oauth.trustRootsEnv must be an environment variable name");
    }
    config.trustRootsEnv = value.trustRootsEnv;
  }
  if (value.timeoutMs !== undefined) {
    if (
      typeof value.timeoutMs !== "number" ||
      !Number.isInteger(value.timeoutMs) ||
      value.timeoutMs <= 0 ||
      value.timeoutMs > 60000
    ) {
      throw new TypeError("oauth.timeoutMs must be between 1 and 60000");
    }
    config.timeoutMs = value.timeoutMs;
  }
  if (value.maxResponseBytes !== undefined) {
    if (
      typeof value.maxResponseBytes !== "number" ||
      !Number.isInteger(value.maxResponseBytes) ||
      value.maxResponseBytes <= 0 ||
      value.maxResponseBytes > 65536
    ) {
      throw new TypeError("oauth.maxResponseBytes must be between 1 and 65536");
    }
    config.maxResponseBytes = value.maxResponseBytes;
  }
  if (value.serverContext !== undefined) {
    const cloned = cloneSerializable(value.serverContext, "oauth.serverContext", new Set());
    if (!isPlainRecord(cloned)) {
      throw new TypeError("oauth.serverContext must be a plain object");
    }
    config.serverContext = cloned;
  }
  if (value.github !== undefined) {
    if (!isPlainRecord(value.github)) {
      throw new TypeError("oauth.github must be a plain object");
    }
    const github = value.github;
    assertKnownKeys(
      github,
      new Set([
        "clientIdEnv",
        "clientSecretEnv",
        "authorizationEndpointEnv",
        "tokenEndpointEnv",
        "userEndpointEnv",
        "emailsEndpointEnv",
        "disableDefaultScope",
        "scope",
        "prompt",
        "disableImplicitSignUp",
        "disableSignUp",
        "requireEmailVerification",
        "overrideUserInfoOnSignIn",
        "issuer",
        "requiresIdTokenNonce",
        "userFieldMappings",
        "accountFieldMappings",
        "mapProfileToUser",
        "getUserInfo",
        "getAccountFields",
        "refreshAccessToken",
        "verifyIdToken",
      ]),
      "oauth.github",
    );
    for (const callback of [
      "mapProfileToUser",
      "getUserInfo",
      "getAccountFields",
      "refreshAccessToken",
      "verifyIdToken",
    ]) {
      if (github[callback] !== undefined) {
        throw new TypeError(
          `Unsupported callback oauth.github.${callback}; use typed mappings and host services`,
        );
      }
    }
    const envField = (key: string, required: boolean): string | undefined => {
      const entry = github[key];
      if (entry === undefined) {
        if (required) {
          throw new TypeError(`oauth.github.${key} is required`);
        }
        return undefined;
      }
      if (typeof entry !== "string" || !DELIVERY_ENV_NAME.test(entry)) {
        throw new TypeError(`oauth.github.${key} must be an environment variable name`);
      }
      return entry;
    };
    const provider: ProfileOAuthProvider = {
      clientIdEnv: envField("clientIdEnv", true)!,
      clientSecretEnv: envField("clientSecretEnv", true)!,
    };
    for (const key of [
      "authorizationEndpointEnv",
      "tokenEndpointEnv",
      "userEndpointEnv",
      "emailsEndpointEnv",
    ] as const) {
      const parsed = envField(key, false);
      if (parsed !== undefined) provider[key] = parsed;
    }
    for (const key of [
      "disableDefaultScope",
      "disableImplicitSignUp",
      "disableSignUp",
      "requireEmailVerification",
      "overrideUserInfoOnSignIn",
      "requiresIdTokenNonce",
    ] as const) {
      if (github[key] !== undefined) {
        if (typeof github[key] !== "boolean") {
          throw new TypeError(`oauth.github.${key} must be a boolean`);
        }
        provider[key] = github[key] as boolean;
      }
    }
    if (github.scope !== undefined) {
      if (!Array.isArray(github.scope)) {
        throw new TypeError("oauth.github.scope must be a string array");
      }
      provider.scope = github.scope.map((entry, index) => {
        if (
          typeof entry !== "string" ||
          entry.length === 0 ||
          entry.length > 256 ||
          /[\s\u0000-\u001f\u007f]/.test(entry)
        ) {
          throw new TypeError(
            `oauth.github.scope[${index}] must be a non-empty scope token`,
          );
        }
        return entry;
      });
    }
    if (github.prompt !== undefined) {
      const allowedPrompts = new Set([
        "select_account",
        "consent",
        "login",
        "none",
        "select_account consent",
      ]);
      if (
        typeof github.prompt !== "string" ||
        !allowedPrompts.has(github.prompt)
      ) {
        throw new TypeError("oauth.github.prompt is not supported");
      }
      provider.prompt = github.prompt as Exclude<ProfileOAuthProvider["prompt"], undefined>;
    }
    if (github.issuer !== undefined) {
      if (typeof github.issuer !== "string" || github.issuer.length === 0) {
        throw new TypeError("oauth.github.issuer must be a non-empty string");
      }
      let parsed: URL;
      try {
        parsed = new URL(github.issuer);
      } catch {
        throw new TypeError("oauth.github.issuer must be a valid URL");
      }
      if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
        throw new TypeError("oauth.github.issuer must be an http(s) URL");
      }
      provider.issuer = github.issuer;
    }
    if (github.userFieldMappings !== undefined) {
      provider.userFieldMappings = parseOAuthFieldMappings(
        github.userFieldMappings,
        "oauth.github.userFieldMappings",
      );
    }
    if (github.accountFieldMappings !== undefined) {
      provider.accountFieldMappings = parseOAuthFieldMappings(
        github.accountFieldMappings,
        "oauth.github.accountFieldMappings",
      );
    }
    config.github = provider;
  }
  if (value.providers !== undefined) {
    if (!isPlainRecord(value.providers)) {
      throw new TypeError("oauth.providers must be a plain object");
    }
    const allowedIds = new Set<string>(NON_GITHUB_SOCIAL_PROVIDERS);
    for (const id of Object.keys(value.providers)) {
      if (!allowedIds.has(id)) {
        throw new TypeError(`Unsupported oauth.providers.${id}`);
      }
    }
    const providers: Record<string, ProfileOAuthProvider> = {};
    for (const [id, entry] of Object.entries(value.providers)) {
      providers[id] = parseProfileOAuthProvider(id, entry);
    }
    config.providers = providers;
  }
  return config;
}


const OAUTH_ENV_FIELDS = [
  "clientIdEnv",
  "clientSecretEnv",
  "clientKeyEnv",
  "authorizationEndpointEnv",
  "tokenEndpointEnv",
  "userEndpointEnv",
  "emailsEndpointEnv",
  "jwksEndpointEnv",
  "verifyEndpointEnv",
  "photoEndpointEnv",
  "debugTokenEndpointEnv",
  "refreshEndpointEnv",
] as const;

const OAUTH_BOOLEAN_FIELDS = [
  "disableDefaultScope",
  "disableImplicitSignUp",
  "disableSignUp",
  "requireEmailVerification",
  "overrideUserInfoOnSignIn",
  "requiresIdTokenNonce",
  "disableIdTokenSignIn",
  "includeGrantedScopes",
  "requireClientSecret",
  "disableProfilePhoto",
  "pkce",
] as const;

const OAUTH_CALLBACK_FIELDS = [
  "mapProfileToUser",
  "getUserInfo",
  "getAccountFields",
  "refreshAccessToken",
  "verifyIdToken",
  "clientAssertion",
] as const;

function parseProfileOAuthProvider(
  id: string,
  value: unknown,
): ProfileOAuthProvider {
  const label = `oauth.providers.${id}`;
  if (!isPlainRecord(value)) {
    throw new TypeError(`${label} must be a plain object`);
  }
  const allowed = new Set<string>([
    ...SOCIAL_COMMON_OPTION_KEYS,
    ...SOCIAL_PROVIDER_EXTRA_KEYS[id as SocialProviderKey],
    ...OAUTH_CALLBACK_FIELDS,
  ]);
  assertKnownKeys(value, allowed, label);
  for (const callback of OAUTH_CALLBACK_FIELDS) {
    if (value[callback] !== undefined) {
      throw new TypeError(
        `Unsupported callback ${label}.${callback}; use typed mappings and host services`,
      );
    }
  }
  const envField = (key: string, required: boolean): string | undefined => {
    const entry = value[key];
    if (entry === undefined) {
      if (required) throw new TypeError(`${label}.${key} is required`);
      return undefined;
    }
    if (typeof entry !== "string" || !DELIVERY_ENV_NAME.test(entry)) {
      throw new TypeError(`${label}.${key} must be an environment variable name`);
    }
    return entry;
  };
  const secretlessAllowed = ["cloudflare", "vercel", "cognito", "microsoft"].includes(id);
  const provider: ProfileOAuthProvider = {};
  const clientSecretEnv = envField("clientSecretEnv", !secretlessAllowed);
  if (clientSecretEnv !== undefined) provider.clientSecretEnv = clientSecretEnv;
  if (id === "tiktok") {
    if (value.clientIdEnv !== undefined) {
      throw new TypeError(`${label}.clientIdEnv is not supported`);
    }
    const clientKeyEnv = envField("clientKeyEnv", true)!;
    provider.clientKeyEnv = clientKeyEnv;
  } else {
    provider.clientIdEnv = envField("clientIdEnv", true)!;
    const clientKeyEnv = envField("clientKeyEnv", false);
    if (clientKeyEnv !== undefined) provider.clientKeyEnv = clientKeyEnv;
  }
  for (const key of OAUTH_ENV_FIELDS) {
    if (
      key === "clientIdEnv" ||
      key === "clientSecretEnv" ||
      key === "clientKeyEnv"
    ) {
      continue;
    }
    const parsed = envField(key, false);
    if (parsed !== undefined) {
      (provider as Record<string, unknown>)[key] = parsed;
    }
  }
  for (const key of OAUTH_BOOLEAN_FIELDS) {
    if (value[key] !== undefined) {
      if (typeof value[key] !== "boolean") {
        throw new TypeError(`${label}.${key} must be a boolean`);
      }
      (provider as Record<string, unknown>)[key] = value[key];
    }
  }
  for (const key of ["timeoutMs", "maxResponseBytes"] as const) {
    if (value[key] !== undefined) {
      const entry = value[key];
      if (
        typeof entry !== "number" ||
        !Number.isInteger(entry) ||
        entry <= 0 ||
        entry > (key === "timeoutMs" ? 60000 : 65536)
      ) {
        throw new TypeError(`${label}.${key} is out of range`);
      }
      provider[key] = entry;
    }
  }
  if (value.scope !== undefined) {
    if (!Array.isArray(value.scope)) {
      throw new TypeError(`${label}.scope must be a string array`);
    }
    provider.scope = value.scope.map((entry, index) => {
      if (
        typeof entry !== "string" ||
        entry.length === 0 ||
        entry.length > 256 ||
        /[\s\u0000-\u001f\u007f]/.test(entry)
      ) {
        throw new TypeError(
          `${label}.scope[${index}] must be a non-empty scope token`,
        );
      }
      return entry;
    });
  }
  if (value.prompt !== undefined) {
    const allowedPrompts = new Set([
      "select_account",
      "consent",
      "login",
      "none",
      "select_account consent",
    ]);
    if (
      typeof value.prompt !== "string" ||
      !allowedPrompts.has(value.prompt)
    ) {
      throw new TypeError(`${label}.prompt is not supported`);
    }
    provider.prompt = value.prompt as NonNullable<ProfileOAuthProvider["prompt"]>;
  }
  for (const key of ["issuer", "endpointIssuer", "authority"] as const) {
    if (value[key] !== undefined) {
      if (typeof value[key] !== "string" || value[key].length === 0) {
        throw new TypeError(`${label}.${key} must be a non-empty string`);
      }
      let parsed: URL;
      try {
        parsed = new URL(value[key]);
      } catch {
        throw new TypeError(`${label}.${key} must be a valid URL`);
      }
      if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
        throw new TypeError(`${label}.${key} must be an http(s) URL`);
      }
      provider[key] = value[key];
    }
  }
  for (const key of ["userFieldMappings", "accountFieldMappings"] as const) {
    if (value[key] !== undefined) {
      provider[key] = parseOAuthFieldMappings(
        value[key],
        `${label}.${key}`,
      );
    }
  }
  for (const key of ["audience", "fields", "claims"] as const) {
    if (value[key] !== undefined) {
      if (!Array.isArray(value[key])) {
        throw new TypeError(`${label}.${key} must be a string array`);
      }
      const entries = value[key].map((entry, index) => {
        if (
          typeof entry !== "string" ||
          entry.length === 0 ||
          entry.length > 256 ||
          /[\u0000-\u001f\u007f]/.test(entry)
        ) {
          throw new TypeError(
            `${label}.${key}[${index}] must be a non-empty string`,
          );
        }
        return entry;
      });
      (provider as Record<string, unknown>)[key] = entries;
    }
  }
  for (const key of [
    "appBundleIdentifier",
    "hd",
    "accessType",
    "display",
    "tenantId",
    "domain",
    "region",
    "userPoolId",
    "identityProvider",
    "configId",
    "duration",
    "scheme",
    "lang",
    "platformType",
    "environment",
    "loginUrl",
  ] as const) {
    if (value[key] !== undefined) {
      if (
        typeof value[key] !== "string" ||
        value[key].length === 0 ||
        value[key].length > 512 ||
        hasControlCharacter(value[key])
      ) {
        throw new TypeError(`${label}.${key} must be a bounded string`);
      }
      provider[key] = value[key];
    }
  }
  if (value.permissions !== undefined) {
    if (
      (typeof value.permissions !== "number" ||
        !Number.isInteger(value.permissions) ||
        value.permissions < 0) &&
      typeof value.permissions !== "string"
    ) {
      throw new TypeError(`${label}.permissions must be a non-negative integer`);
    }
    provider.permissions = value.permissions;
  }
  if (value.profilePhotoSize !== undefined) {
    const size = value.profilePhotoSize;
    if (
      typeof size !== "number" ||
      ![48, 64, 96, 120, 240, 360, 432, 504, 648].includes(size)
    ) {
      throw new TypeError(`${label}.profilePhotoSize is not supported`);
    }
    provider.profilePhotoSize = size;
  }
  if (value.tokenEndpointAuth !== undefined) {
    if (id !== "cloudflare" && id !== "vercel") {
      throw new TypeError(`${label}.tokenEndpointAuth is not supported`);
    }
    if (
      typeof value.tokenEndpointAuth !== "string" ||
      !["none", "client_secret_basic", "client_secret_post"].includes(
        value.tokenEndpointAuth,
      )
    ) {
      throw new TypeError(`${label}.tokenEndpointAuth is not supported`);
    }
    provider.tokenEndpointAuth = value.tokenEndpointAuth as
      | "none"
      | "client_secret_basic"
      | "client_secret_post";
    if (
      provider.tokenEndpointAuth === "none" &&
      provider.clientSecretEnv !== undefined
    ) {
      throw new TypeError(
        `${label}.tokenEndpointAuth none cannot be combined with clientSecretEnv`,
      );
    }
    if (
      (provider.tokenEndpointAuth === "client_secret_basic" ||
        provider.tokenEndpointAuth === "client_secret_post") &&
      provider.clientSecretEnv === undefined
    ) {
      throw new TypeError(
        `${label}.tokenEndpointAuth ${provider.tokenEndpointAuth} requires clientSecretEnv`,
      );
    }
  }
  return provider;
}

const GENERIC_OAUTH_PRESETS = new Set<string>([
  "auth0",
  "gumroad",
  "hubspot",
  "keycloak",
  "line",
  "microsoftEntraId",
  "okta",
  "patreon",
  "slack",
  "yandex",
]);

const GENERIC_OAUTH_PROVIDER_KEYS = new Set([
  "providerId",
  "preset",
  "name",
  "domain",
  "issuer",
  "tenantId",
  "clientIdEnv",
  "clientSecretEnv",
  "discoveryUrlEnv",
  "authorizationUrlEnv",
  "tokenUrlEnv",
  "userInfoUrlEnv",
  "endSessionEndpointEnv",
  "postLogoutRedirectURI",
  "disableProviderLogout",
  "requireIdTokenVerification",
  "scopes",
  "redirectURI",
  "responseType",
  "responseMode",
  "prompt",
  "pkce",
  "accessType",
  "accessTokenExpiresIn",
  "authorizationUrlParams",
  "tokenUrlParams",
  "refreshTokenParams",
  "disableImplicitSignUp",
  "disableSignUp",
  "authentication",
  "discoveryHeaders",
  "authorizationHeaders",
  "overrideUserInfo",
  "requireEmailVerification",
  "allowIdpInitiated",
  "disableIdTokenNonceBinding",
  "tokenEndpointAuth",
  "clientAssertion",
  "accountSubject",
  "getToken",
  "getUserInfo",
  "mapProfileToUser",
]);

function genericOAuthEffect(value: unknown, label: string): string | undefined {
  if (value === undefined) return undefined;
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value.length > 128 ||
    hasControlCharacter(value)
  ) {
    throw new TypeError(`${label} must be a bounded effect name`);
  }
  return value;
}

function genericOAuthStringMap(
  value: unknown,
  label: string,
  kind: "params" | "headers",
): Record<string, string> {
  if (!isPlainRecord(value)) {
    throw new TypeError(`${label} must be a plain object`);
  }
  const out: Record<string, string> = {};
  for (const [key, entry] of Object.entries(value)) {
    if (
      key.length === 0 ||
      key.length > (kind === "headers" ? 128 : 256) ||
      hasControlCharacter(key)
    ) {
      throw new TypeError(`${label} keys must be bounded strings`);
    }
    if (kind === "headers" && !/^[A-Za-z0-9!#$%&'*+.^_`|~-]+$/.test(key)) {
      throw new TypeError(`${label} header name is invalid`);
    }
    if (typeof entry !== "string" || entry.length > 1024 || hasControlCharacter(entry)) {
      throw new TypeError(`${label}.${key} must be a bounded string`);
    }
    out[key] = entry;
  }
  return out;
}

function genericOAuthEnvName(value: unknown, label: string): string {
  if (typeof value !== "string" || !DELIVERY_ENV_NAME.test(value)) {
    throw new TypeError(`${label} must be an environment variable name`);
  }
  return value;
}

function validateGenericOAuthPrivateKeyJwk(value: string, label: string): void {
  if (value.length === 0 || value.length > 16_384) {
    throw new TypeError(`${label} must be a bounded RSA private JWK`);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(value);
  } catch {
    throw new TypeError(`${label} must be valid JSON`);
  }
  if (!isPlainRecord(parsed)) {
    throw new TypeError(`${label} must be a JSON object`);
  }
  if (parsed.kty !== "RSA") {
    throw new TypeError(`${label} kty must be RSA`);
  }
  if (parsed.alg !== undefined && parsed.alg !== "RS256") {
    throw new TypeError(`${label} alg must be RS256 or absent`);
  }
  if (parsed.use !== undefined && parsed.use !== "sig") {
    throw new TypeError(`${label} use must be sig or absent`);
  }
  if (
    parsed.kid !== undefined &&
    (typeof parsed.kid !== "string" ||
      parsed.kid.length > 128 ||
      hasControlCharacter(parsed.kid))
  ) {
    throw new TypeError(`${label} kid must be a bounded string`);
  }
  const decode = (field: "n" | "d"): Buffer => {
    const raw = parsed[field];
    if (
      typeof raw !== "string" ||
      raw.length === 0 ||
      raw.length > 2048 ||
      !/^[A-Za-z0-9_-]+$/.test(raw)
    ) {
      throw new TypeError(`${label}.${field} must be base64url`);
    }
    const bytes = Buffer.from(raw, "base64url");
    if (bytes.length === 0) {
      throw new TypeError(`${label}.${field} must be non-empty`);
    }
    return bytes;
  };
  const modulus = decode("n");
  const privateExponent = decode("d");
  if (modulus.length < 128 || modulus.length > 1024) {
    throw new TypeError(`${label} RSA modulus size is out of bounds`);
  }
  let modulusBits = 0;
  for (let index = 0; index < modulus.length; index++) {
    const byte = modulus[index]!;
    if (byte !== 0) {
      modulusBits =
        (modulus.length - index - 1) * 8 + (32 - Math.clz32(byte));
      break;
    }
  }
  if (modulusBits < 1024 || modulusBits > 8192) {
    throw new TypeError(`${label} RSA modulus size is out of bounds`);
  }
  if (privateExponent.length > 1024) {
    throw new TypeError(`${label} RSA private exponent is out of bounds`);
  }
  if (
    modulus.every((byte) => byte === 0) ||
    privateExponent.every((byte) => byte === 0)
  ) {
    throw new TypeError(`${label} RSA key values must be non-zero`);
  }
}


function genericOAuthOptionalString(
  value: unknown,
  label: string,
  max = 2048,
): string | undefined {
  if (value === undefined) return undefined;
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value.length > max ||
    hasControlCharacter(value)
  ) {
    throw new TypeError(`${label} must be a bounded non-empty string`);
  }
  return value;
}

function genericOAuthOptionalBool(
  value: unknown,
  label: string,
): boolean | undefined {
  if (value === undefined) return undefined;
  if (typeof value !== "boolean") {
    throw new TypeError(`${label} must be a boolean`);
  }
  return value;
}

function genericOAuthScopeList(value: unknown, label: string): string[] {
  if (!Array.isArray(value)) {
    throw new TypeError(`${label} must be a string array`);
  }
  return value.map((entry, index) => {
    if (
      typeof entry !== "string" ||
      entry.length === 0 ||
      entry.length > 256 ||
      /[\s\u0000-\u001f\u007f]/.test(entry)
    ) {
      throw new TypeError(`${label}[${index}] must be a non-empty scope token`);
    }
    return entry;
  });
}

function genericOAuthJsonObject(
  value: unknown,
  label: string,
): Record<string, unknown> {
  const cloned = cloneSerializable(value, label, new Set());
  if (!isPlainRecord(cloned)) {
    throw new TypeError(`${label} must be a plain object`);
  }
  return cloned;
}

function parseGenericOAuthProvider(
  value: unknown,
  index: number,
): ProfileGenericOAuthProvider {
  const label = `genericOAuth.providers[${index}]`;
  if (!isPlainRecord(value)) {
    throw new TypeError(`${label} must be a plain object`);
  }
  assertKnownKeys(value, GENERIC_OAUTH_PROVIDER_KEYS, label);
  for (const callback of [
    "getToken",
    "getUserInfo",
    "mapProfileToUser",
    "accountSubject",
    "clientAssertion",
    "refreshTokenParams",
  ]) {
    if (typeof value[callback] === "function") {
      throw new TypeError(
        `Unsupported callback ${label}.${callback}; use typed mappings and host services`,
      );
    }
  }
  const providerId = value.providerId;
  if (
    typeof providerId !== "string" ||
    !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(providerId)
  ) {
    throw new TypeError(`${label}.providerId must be a route-safe identifier`);
  }
  const provider: ProfileGenericOAuthProvider = { providerId, clientIdEnv: "" };
  if (value.preset !== undefined) {
    if (typeof value.preset !== "string" || !GENERIC_OAUTH_PRESETS.has(value.preset)) {
      throw new TypeError(`${label}.preset is not supported`);
    }
    provider.preset = value.preset as ProfileGenericOAuthPresetName;
  }
  const name = genericOAuthOptionalString(value.name, `${label}.name`, 256);
  if (name !== undefined) provider.name = name;
  const domain = genericOAuthOptionalString(value.domain, `${label}.domain`, 512);
  if (domain !== undefined) provider.domain = domain;
  if (value.issuer !== undefined) {
    if (typeof value.issuer !== "string" || value.issuer.length === 0) {
      throw new TypeError(`${label}.issuer must be a non-empty URL`);
    }
    let parsed: URL;
    try {
      parsed = new URL(value.issuer);
    } catch {
      throw new TypeError(`${label}.issuer must be a valid URL`);
    }
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
      throw new TypeError(`${label}.issuer must be an http(s) URL`);
    }
    provider.issuer = value.issuer;
  }
  if (value.tenantId !== undefined) {
    if (
      typeof value.tenantId !== "string" ||
      !/^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/.test(
        value.tenantId,
      )
    ) {
      throw new TypeError(
        `${label}.tenantId must be a concrete Microsoft Entra tenant GUID`,
      );
    }
    provider.tenantId = value.tenantId;
  }
  provider.clientIdEnv = genericOAuthEnvName(value.clientIdEnv, `${label}.clientIdEnv`);
  if (value.clientSecretEnv !== undefined) {
    provider.clientSecretEnv = genericOAuthEnvName(
      value.clientSecretEnv,
      `${label}.clientSecretEnv`,
    );
  }
  for (const key of [
    "discoveryUrlEnv",
    "authorizationUrlEnv",
    "tokenUrlEnv",
    "userInfoUrlEnv",
    "endSessionEndpointEnv",
  ] as const) {
    if (value[key] !== undefined) {
      provider[key] = genericOAuthEnvName(value[key], `${label}.${key}`);
    }
  }
  const postLogout = genericOAuthOptionalString(
    value.postLogoutRedirectURI,
    `${label}.postLogoutRedirectURI`,
  );
  if (postLogout !== undefined) provider.postLogoutRedirectURI = postLogout;
  for (const key of [
    "disableProviderLogout",
    "requireIdTokenVerification",
    "disableImplicitSignUp",
    "disableSignUp",
    "overrideUserInfo",
    "requireEmailVerification",
    "allowIdpInitiated",
    "disableIdTokenNonceBinding",
    "pkce",
  ] as const) {
    const parsed = genericOAuthOptionalBool(value[key], `${label}.${key}`);
    if (parsed !== undefined) provider[key] = parsed;
  }
  if (value.scopes !== undefined) {
    provider.scopes = genericOAuthScopeList(value.scopes, `${label}.scopes`);
  }
  const redirectURI = genericOAuthOptionalString(value.redirectURI, `${label}.redirectURI`);
  if (redirectURI !== undefined) provider.redirectURI = redirectURI;
  const responseType = genericOAuthOptionalString(value.responseType, `${label}.responseType`, 128);
  if (responseType !== undefined) provider.responseType = responseType;
  if (value.responseMode !== undefined) {
    if (value.responseMode !== "query" && value.responseMode !== "form_post") {
      throw new TypeError(`${label}.responseMode is not supported`);
    }
    provider.responseMode = value.responseMode;
  }
  if (value.prompt !== undefined) {
    if (
      typeof value.prompt !== "string" ||
      ![
        "none",
        "login",
        "create",
        "consent",
        "select_account",
        "select_account consent",
        "login consent",
      ].includes(value.prompt)
    ) {
      throw new TypeError(`${label}.prompt is not supported`);
    }
    provider.prompt = value.prompt;
  }
  const accessType = genericOAuthOptionalString(value.accessType, `${label}.accessType`, 128);
  if (accessType !== undefined) provider.accessType = accessType;
  if (value.accessTokenExpiresIn !== undefined) {
    if (
      typeof value.accessTokenExpiresIn !== "number" ||
      !Number.isInteger(value.accessTokenExpiresIn) ||
      value.accessTokenExpiresIn <= 0 ||
      value.accessTokenExpiresIn > 315_576_000
    ) {
      throw new TypeError(`${label}.accessTokenExpiresIn must be a positive integer`);
    }
    provider.accessTokenExpiresIn = value.accessTokenExpiresIn;
  }
  for (const key of [
    "authorizationUrlParams",
    "tokenUrlParams",
    "discoveryHeaders",
    "authorizationHeaders",
  ] as const) {
    if (value[key] !== undefined) {
      provider[key] = genericOAuthStringMap(
        value[key],
        `${label}.${key}`,
        key.endsWith("Headers") ? "headers" : "params",
      );
    }
  }
  if (value.refreshTokenParams !== undefined) {
    if (!isPlainRecord(value.refreshTokenParams)) {
      throw new TypeError(`${label}.refreshTokenParams must be an object`);
    }
    if ("kind" in value.refreshTokenParams) {
      const fixture = value.refreshTokenParams;
      assertKnownKeys(
        fixture,
        new Set(["kind", "params", "header", "prefix", "param", "effect"]),
        `${label}.refreshTokenParams`,
      );
      if (
        fixture.kind !== "static" &&
        fixture.kind !== "header_scope" &&
        fixture.kind !== "none" &&
        fixture.kind !== "fail"
      ) {
        throw new TypeError(`${label}.refreshTokenParams.kind is not supported`);
      }
      const parsed: ProfileGenericOAuthRefreshParamsFixture = {
        kind: fixture.kind,
      };
      if (fixture.params !== undefined) {
        parsed.params = genericOAuthStringMap(
          fixture.params,
          `${label}.refreshTokenParams.params`,
          "params",
        );
      }
      if (fixture.header !== undefined) {
        if (
          typeof fixture.header !== "string" ||
          !/^[A-Za-z0-9!#$%&'*+.^_`|~-]+$/.test(fixture.header)
        ) {
          throw new TypeError(`${label}.refreshTokenParams.header is invalid`);
        }
        parsed.header = fixture.header;
      }
      const prefix = genericOAuthOptionalString(
        fixture.prefix,
        `${label}.refreshTokenParams.prefix`,
        512,
      );
      if (prefix !== undefined) parsed.prefix = prefix;
      const param = genericOAuthOptionalString(
        fixture.param,
        `${label}.refreshTokenParams.param`,
        128,
      );
      if (param !== undefined) parsed.param = param;
      const effect = genericOAuthEffect(
        fixture.effect,
        `${label}.refreshTokenParams.effect`,
      );
      if (effect !== undefined) parsed.effect = effect;
      provider.refreshTokenParams = parsed;
    } else {
      provider.refreshTokenParams = genericOAuthStringMap(
        value.refreshTokenParams,
        `${label}.refreshTokenParams`,
        "params",
      );
    }
  }
  if (value.authentication !== undefined) {
    if (value.authentication !== "basic" && value.authentication !== "post") {
      throw new TypeError(`${label}.authentication is not supported`);
    }
    provider.authentication = value.authentication;
  }
  if (value.tokenEndpointAuth !== undefined) {
    if (
      typeof value.tokenEndpointAuth !== "string" ||
      ![
        "none",
        "client_secret_basic",
        "client_secret_post",
        "private_key_jwt",
      ].includes(value.tokenEndpointAuth)
    ) {
      throw new TypeError(`${label}.tokenEndpointAuth is not supported`);
    }
    provider.tokenEndpointAuth = value.tokenEndpointAuth as NonNullable<
      ProfileGenericOAuthProvider["tokenEndpointAuth"]
    >;
  }
  const secretless =
    provider.tokenEndpointAuth === "none" ||
    provider.tokenEndpointAuth === "private_key_jwt";
  const secretBased =
    provider.tokenEndpointAuth === "client_secret_basic" ||
    provider.tokenEndpointAuth === "client_secret_post";
  if (secretless && provider.clientSecretEnv !== undefined) {
    throw new TypeError(
      `${label}.tokenEndpointAuth ${provider.tokenEndpointAuth} cannot be combined with clientSecretEnv`,
    );
  }
  if (secretBased && provider.clientSecretEnv === undefined) {
    throw new TypeError(
      `${label}.tokenEndpointAuth ${provider.tokenEndpointAuth} requires clientSecretEnv`,
    );
  }
  if (
    provider.authentication === "basic" &&
    provider.tokenEndpointAuth === undefined &&
    provider.clientSecretEnv === undefined
  ) {
    throw new TypeError(`${label}.authentication basic requires clientSecretEnv`);
  }
  if (provider.tokenEndpointAuth === "private_key_jwt") {
    if (!isPlainRecord(value.clientAssertion)) {
      throw new TypeError(`${label}.clientAssertion is required for private_key_jwt`);
    }
    const assertion = value.clientAssertion;
    if (assertion.kind === "static") {
      assertKnownKeys(assertion, new Set(["kind", "assertion"]), `${label}.clientAssertion`);
      if (
        typeof assertion.assertion !== "string" ||
        assertion.assertion.length === 0 ||
        assertion.assertion.length > 8192 ||
        hasControlCharacter(assertion.assertion)
      ) {
        throw new TypeError(`${label}.clientAssertion.assertion must be a bounded string`);
      }
      provider.clientAssertion = {
        kind: "static",
        assertion: assertion.assertion,
      };
    } else if (assertion.kind === "rs256_jwk") {
      assertKnownKeys(
        assertion,
        new Set(["kind", "privateKeyJwkEnv", "kid"]),
        `${label}.clientAssertion`,
      );
      const privateKeyJwkEnv = genericOAuthEnvName(
        assertion.privateKeyJwkEnv,
        `${label}.clientAssertion.privateKeyJwkEnv`,
      );
      const kid = genericOAuthOptionalString(
        assertion.kid,
        `${label}.clientAssertion.kid`,
        128,
      );
      if (kid !== undefined && /\s/.test(kid)) {
        throw new TypeError(`${label}.clientAssertion.kid must not contain spaces`);
      }
      const jwkValue = process.env[privateKeyJwkEnv];
      if (jwkValue !== undefined) {
        validateGenericOAuthPrivateKeyJwk(
          jwkValue,
          `${label}.clientAssertion.privateKeyJwkEnv`,
        );
      }
      provider.clientAssertion = {
        kind: "rs256_jwk",
        privateKeyJwkEnv,
        ...(kid !== undefined ? { kid } : {}),
      };
    } else {
      throw new TypeError(`${label}.clientAssertion.kind is not supported`);
    }
  } else if (value.clientAssertion !== undefined) {
    throw new TypeError(`${label}.clientAssertion requires tokenEndpointAuth private_key_jwt`);
  }
  if (value.accountSubject !== undefined) {
    if (!isPlainRecord(value.accountSubject)) {
      throw new TypeError(`${label}.accountSubject must be a plain object`);
    }
    const subject = value.accountSubject;
    assertKnownKeys(subject, new Set(["source", "field", "effect"]), `${label}.accountSubject`);
    if (
      subject.source !== "default" &&
      subject.source !== "id" &&
      subject.source !== "sub" &&
      subject.source !== "field"
    ) {
      throw new TypeError(`${label}.accountSubject.source is not supported`);
    }
    const parsed: ProfileGenericOAuthAccountSubject = {
      source: subject.source,
    };
    if (subject.source === "field") {
      const field = genericOAuthOptionalString(
        subject.field,
        `${label}.accountSubject.field`,
        128,
      );
      if (field === undefined || /[\s\u0000-\u001f\u007f]/.test(field)) {
        throw new TypeError(`${label}.accountSubject.field is required`);
      }
      parsed.field = field;
    } else if (subject.field !== undefined) {
      throw new TypeError(`${label}.accountSubject.field requires source field`);
    }
    const effect = genericOAuthEffect(subject.effect, `${label}.accountSubject.effect`);
    if (effect !== undefined) parsed.effect = effect;
    provider.accountSubject = parsed;
  }
  if (value.getToken !== undefined) {
    if (!isPlainRecord(value.getToken)) {
      throw new TypeError(`${label}.getToken must be a plain object fixture`);
    }
    const fixture = value.getToken;
    assertKnownKeys(
      fixture,
      new Set([
        "accessToken",
        "refreshToken",
        "idToken",
        "tokenType",
        "expiresIn",
        "scopes",
        "fail",
        "effect",
      ]),
      `${label}.getToken`,
    );
    const parsed: ProfileGenericOAuthTokenFixture = {};
    for (const key of ["accessToken", "refreshToken", "idToken", "tokenType"] as const) {
      const text = genericOAuthOptionalString(fixture[key], `${label}.getToken.${key}`, 4096);
      if (text !== undefined) parsed[key] = text;
    }
    if (fixture.expiresIn !== undefined) {
      if (
        typeof fixture.expiresIn !== "number" ||
        !Number.isInteger(fixture.expiresIn) ||
        fixture.expiresIn < 0
      ) {
        throw new TypeError(`${label}.getToken.expiresIn must be a non-negative integer`);
      }
      parsed.expiresIn = fixture.expiresIn;
    }
    if (fixture.scopes !== undefined) {
      parsed.scopes = genericOAuthScopeList(fixture.scopes, `${label}.getToken.scopes`);
    }
    const fail = genericOAuthOptionalBool(fixture.fail, `${label}.getToken.fail`);
    if (fail !== undefined) parsed.fail = fail;
    const effect = genericOAuthEffect(fixture.effect, `${label}.getToken.effect`);
    if (effect !== undefined) parsed.effect = effect;
    provider.getToken = parsed;
  }
  if (value.getUserInfo !== undefined) {
    if (!isPlainRecord(value.getUserInfo)) {
      throw new TypeError(`${label}.getUserInfo must be a plain object fixture`);
    }
    const fixture = value.getUserInfo;
    assertKnownKeys(
      fixture,
      new Set(["profile", "nullResult", "effect"]),
      `${label}.getUserInfo`,
    );
    if (fixture.profile === undefined) {
      throw new TypeError(`${label}.getUserInfo.profile is required`);
    }
    const parsed: ProfileGenericOAuthUserInfoFixture = {
      profile: genericOAuthJsonObject(fixture.profile, `${label}.getUserInfo.profile`),
    };
    const nullResult = genericOAuthOptionalBool(
      fixture.nullResult,
      `${label}.getUserInfo.nullResult`,
    );
    if (nullResult !== undefined) parsed.nullResult = nullResult;
    const effect = genericOAuthEffect(fixture.effect, `${label}.getUserInfo.effect`);
    if (effect !== undefined) parsed.effect = effect;
    provider.getUserInfo = parsed;
  }
  if (value.mapProfileToUser !== undefined) {
    if (!isPlainRecord(value.mapProfileToUser)) {
      throw new TypeError(`${label}.mapProfileToUser must be a plain object fixture`);
    }
    const fixture = value.mapProfileToUser;
    assertKnownKeys(
      fixture,
      new Set(["name", "email", "image", "emailVerified", "fields", "effect"]),
      `${label}.mapProfileToUser`,
    );
    const parsed: ProfileGenericOAuthMapFixture = {};
    for (const key of ["name", "email", "image"] as const) {
      const text = genericOAuthOptionalString(
        fixture[key],
        `${label}.mapProfileToUser.${key}`,
        1024,
      );
      if (text !== undefined) parsed[key] = text;
    }
    const emailVerified = genericOAuthOptionalBool(
      fixture.emailVerified,
      `${label}.mapProfileToUser.emailVerified`,
    );
    if (emailVerified !== undefined) parsed.emailVerified = emailVerified;
    if (fixture.fields !== undefined) {
      parsed.fields = genericOAuthJsonObject(
        fixture.fields,
        `${label}.mapProfileToUser.fields`,
      );
    }
    const effect = genericOAuthEffect(
      fixture.effect,
      `${label}.mapProfileToUser.effect`,
    );
    if (effect !== undefined) parsed.effect = effect;
    provider.mapProfileToUser = parsed;
  }
  if (provider.preset === "auth0" && (provider.domain === undefined || provider.domain.length === 0)) {
    throw new TypeError(`${label}.domain is required for auth0`);
  }
  if (
    (provider.preset === "keycloak" || provider.preset === "okta") &&
    provider.issuer === undefined
  ) {
    throw new TypeError(`${label}.issuer is required for ${provider.preset}`);
  }
  if (provider.preset === "microsoftEntraId" && provider.tenantId === undefined) {
    throw new TypeError(`${label}.tenantId is required for microsoftEntraId`);
  }
  const hasDiscovery =
    provider.discoveryUrlEnv !== undefined ||
    provider.preset === "auth0" ||
    provider.preset === "keycloak" ||
    provider.preset === "okta" ||
    provider.preset === "microsoftEntraId";
  if (provider.requireIdTokenVerification === true && !hasDiscovery) {
    throw new TypeError(
      `${label}.requireIdTokenVerification requires a discovery provider`,
    );
  }
  return provider;
}

export function parseGenericOAuthConfig(
  value: unknown,
): ProfileGenericOAuthConfig {
  if (!isPlainRecord(value)) {
    throw new TypeError("Profile genericOAuth must be a plain object");
  }
  assertKnownKeys(value, new Set(["providers"]), "genericOAuth");
  if (!Array.isArray(value.providers) || value.providers.length === 0) {
    throw new TypeError("genericOAuth.providers must be a non-empty array");
  }
  return {
    providers: value.providers.map((entry, index) =>
      parseGenericOAuthProvider(entry, index),
    ),
  };
}

export function referenceProfile(profile: Profile): ReferenceProfile {
  if (!isPlainRecord(profile)) {
    throw new TypeError("Profile must be a plain object");
  }
  assertKnownKeys(profile, PROFILE_KEYS, "profile");
  validateCoreFields(profile, "Profile");
  if (typeof profile.fixture !== "function") {
    throw new TypeError("Profile fixture must be a function");
  }
  if (
    profile.proxyHost !== undefined &&
    profile.proxyHost !== "127.0.0.1" &&
    profile.proxyHost !== "localhost"
  ) {
    throw new TypeError("Profile proxyHost must be 127.0.0.1 or localhost");
  }
  if (
    profile.nodeEnv !== undefined &&
    profile.nodeEnv !== "test" &&
    profile.nodeEnv !== "production"
  ) {
    throw new TypeError("Profile nodeEnv must be test or production");
  }
  const reference: ReferenceProfile = {
    id: profile.id,
    origin: profile.origin,
    basePath: profile.basePath,
    schema: profile.schema,
    ...(profile.databaseCasing !== undefined
      ? { databaseCasing: profile.databaseCasing }
      : {}),
    ...(profile.dynamicBaseURL !== undefined
      ? {
          dynamicBaseURL: {
            allowedHosts: [...profile.dynamicBaseURL.allowedHosts],
            ...(profile.dynamicBaseURL.fallback !== undefined
              ? { fallback: profile.dynamicBaseURL.fallback }
              : {}),
            ...(profile.dynamicBaseURL.protocol !== undefined
              ? { protocol: profile.dynamicBaseURL.protocol }
              : {}),
          },
        }
      : {}),
    ...(profile.secondaryStorage !== undefined
      ? {
          secondaryStorage: {
            kind: profile.secondaryStorage.kind,
            url: profile.secondaryStorage.url,
            ...(profile.secondaryStorage.keyPrefix !== undefined
              ? { keyPrefix: profile.secondaryStorage.keyPrefix }
              : {}),
          },
        }
      : {}),
    keys: parseSyntheticKeys(profile.keys, "Profile"),
    options: cloneOptions(profile.options),
    ...(profile.nodeEnv !== undefined ? { nodeEnv: profile.nodeEnv } : {}),
  };
  if (profile.delivery !== undefined) {
    reference.delivery = parseDeliveryConfig(profile.delivery);
  }
  if (profile.oauth !== undefined) {
    reference.oauth = parseOAuthConfig(profile.oauth);
  }
  if (profile.oneTap !== undefined) {
    reference.oneTap = parseOneTapConfig(profile.oneTap);
  }
  if (profile.genericOAuth !== undefined) {
    reference.genericOAuth = parseGenericOAuthConfig(profile.genericOAuth);
  }
  if (profile.oauthPopup !== undefined) {
    reference.oauthPopup = parseOAuthPopupConfig(profile.oauthPopup);
  }
  if (profile.oauthProxy !== undefined) {
    reference.oauthProxy = parseOAuthProxyConfig(profile.oauthProxy);
  }
  if (profile.expo !== undefined) {
    reference.expo = parseExpoConfig(profile.expo);
  }
  if (profile.electron !== undefined) {
    reference.electron = parseElectronConfig(profile.electron);
  }
  if (profile.stripe !== undefined) {
    reference.stripe = parseStripeConfig(profile.stripe);
  }
  if (profile.i18n !== undefined) {
    reference.i18n = parseI18nConfig(profile.i18n);
  }
  if (profile.openApi !== undefined) {
    reference.openApi = parseOpenApiConfig(profile.openApi);
  }
  if (profile.testUtils !== undefined) {
    reference.testUtils = parseTestUtilsConfig(profile.testUtils);
  }
  if (profile.bearer !== undefined) {
    reference.bearer = parseBearerConfig(profile.bearer);
  }
  if (profile.oneTimeToken !== undefined) {
    reference.oneTimeToken = parseOneTimeTokenConfig(profile.oneTimeToken);
  }
  if (profile.apiKey !== undefined) {
    reference.apiKey = parseApiKeyConfig(profile.apiKey);
  }
  if (profile.jwt !== undefined) {
    reference.jwt = parseJwtConfig(profile.jwt);
  }
  if (profile.passkey !== undefined) {
    reference.passkey = parsePasskeyConfig(profile.passkey);
  }
  if (profile.siwe !== undefined) {
    reference.siwe = parseSiweConfig(profile.siwe);
  }
  if (profile.deviceAuthorization !== undefined) {
    reference.deviceAuthorization = parseDeviceAuthorizationConfig(
      profile.deviceAuthorization,
    );
  }
  if (profile.oauthProvider !== undefined) {
    reference.oauthProvider = parseOAuthProviderConfig(profile.oauthProvider);
  }
  if (profile.mcp !== undefined) {
    reference.mcp = parseMcpConfig(profile.mcp);
  }
  if (profile.cimd !== undefined) {
    reference.cimd = parseCimdConfig(profile.cimd);
  }
  if (profile.sso !== undefined) {
    reference.sso = parseSsoConfig(profile.sso);
  }
  if (profile.scim !== undefined) {
    reference.scim = parseScimConfig(profile.scim);
  }
  if (profile.twoFactor !== undefined) {
    reference.twoFactor = parseTwoFactorConfig(profile.twoFactor);
  }
  if (profile.organization !== undefined) {
    reference.organization = parseOrganizationConfig(profile.organization);
  }
  if (profile.admin !== undefined) {
    reference.admin = parseAdminConfig(profile.admin);
  }
  if (profile.anonymous !== undefined) {
    reference.anonymous = parseAnonymousConfig(profile.anonymous);
  }
  if (profile.username !== undefined) {
    reference.username = parseUsernameConfig(profile.username);
  }
  if (profile.emailOtp !== undefined) {
    reference.emailOtp = parseEmailOtpConfig(profile.emailOtp);
  }
  if (profile.phoneNumber !== undefined) {
    reference.phoneNumber = parsePhoneNumberConfig(profile.phoneNumber);
  }
  if (profile.magicLink !== undefined) {
    reference.magicLink = parseMagicLinkConfig(profile.magicLink);
  }
  if (profile.multiSession !== undefined) {
    reference.multiSession = parseMultiSessionConfig(profile.multiSession);
  }
  if (profile.lastLoginMethod !== undefined) {
    reference.lastLoginMethod = parseLastLoginMethodConfig(profile.lastLoginMethod);
  }
  if (profile.customSession !== undefined) {
    reference.customSession = parseCustomSessionConfig(profile.customSession);
  }
  if (profile.captcha !== undefined) {
    reference.captcha = parseCaptchaConfig(profile.captcha);
  }
  if (profile.haveIBeenPwned !== undefined) {
    reference.haveIBeenPwned = parseHaveIBeenPwnedConfig(profile.haveIBeenPwned);
  }
  if (profile.effects !== undefined) {
    reference.effects = cloneEffects(profile.effects);
  }
  validateProfileDeliveryConsistency(reference);
  validateTwoFactorDeliveryConsistency(reference);
  validateOrganizationDeliveryConsistency(reference);
  validateEmailOtpDeliveryConsistency(reference);
  validatePhoneNumberDeliveryConsistency(reference);
  validateMagicLinkDeliveryConsistency(reference);
  return reference;
}

export function validateReferenceProfile(
  value: unknown,
): asserts value is ReferenceProfile {
  if (!isPlainRecord(value)) {
    throw new TypeError("Reference profile must be a plain object");
  }
  assertKnownKeys(value, REFERENCE_PROFILE_KEYS, "reference profile");
  validateCoreFields(value, "Reference profile");
  cloneOptions(value.options);
  const delivery =
    value.delivery !== undefined ? parseDeliveryConfig(value.delivery) : undefined;
  if (value.oauth !== undefined) parseOAuthConfig(value.oauth);
  if (value.oneTap !== undefined) parseOneTapConfig(value.oneTap);
  if (value.genericOAuth !== undefined) parseGenericOAuthConfig(value.genericOAuth);
  if (value.oauthPopup !== undefined) parseOAuthPopupConfig(value.oauthPopup);
  if (value.oauthProxy !== undefined) parseOAuthProxyConfig(value.oauthProxy);
  if (value.expo !== undefined) parseExpoConfig(value.expo);
  if (value.electron !== undefined) parseElectronConfig(value.electron);
  if (value.stripe !== undefined) parseStripeConfig(value.stripe);
  if (value.i18n !== undefined) parseI18nConfig(value.i18n);
  if (value.openApi !== undefined) parseOpenApiConfig(value.openApi);
  if (value.testUtils !== undefined) parseTestUtilsConfig(value.testUtils);
  if (value.bearer !== undefined) parseBearerConfig(value.bearer);
  if (value.oneTimeToken !== undefined) {
    parseOneTimeTokenConfig(value.oneTimeToken);
  }
  if (value.apiKey !== undefined) parseApiKeyConfig(value.apiKey);
  if (value.jwt !== undefined) parseJwtConfig(value.jwt);
  if (value.passkey !== undefined) parsePasskeyConfig(value.passkey);
  if (value.siwe !== undefined) parseSiweConfig(value.siwe);
  if (value.deviceAuthorization !== undefined) {
    parseDeviceAuthorizationConfig(value.deviceAuthorization);
  }
  if (value.oauthProvider !== undefined) {
    parseOAuthProviderConfig(value.oauthProvider);
  }
  if (value.mcp !== undefined) parseMcpConfig(value.mcp);
  if (value.cimd !== undefined) parseCimdConfig(value.cimd);
  if (value.sso !== undefined) parseSsoConfig(value.sso);
  if (value.scim !== undefined) parseScimConfig(value.scim);
  const twoFactor =
    value.twoFactor !== undefined
      ? parseTwoFactorConfig(value.twoFactor)
      : undefined;
  const organization =
    value.organization !== undefined
      ? parseOrganizationConfig(value.organization)
      : undefined;
  if (value.admin !== undefined) parseAdminConfig(value.admin);
  if (value.anonymous !== undefined) parseAnonymousConfig(value.anonymous);
  if (value.username !== undefined) parseUsernameConfig(value.username);
  const emailOtp =
    value.emailOtp !== undefined
      ? parseEmailOtpConfig(value.emailOtp)
      : undefined;
  const phoneNumber =
    value.phoneNumber !== undefined
      ? parsePhoneNumberConfig(value.phoneNumber)
      : undefined;
  const magicLink =
    value.magicLink !== undefined
      ? parseMagicLinkConfig(value.magicLink)
      : undefined;
  if (value.multiSession !== undefined) parseMultiSessionConfig(value.multiSession);
  if (value.lastLoginMethod !== undefined) {
    parseLastLoginMethodConfig(value.lastLoginMethod);
  }
  if (value.customSession !== undefined) parseCustomSessionConfig(value.customSession);
  if (value.captcha !== undefined) parseCaptchaConfig(value.captcha);
  if (value.haveIBeenPwned !== undefined) {
    parseHaveIBeenPwnedConfig(value.haveIBeenPwned);
  }
  const effects =
    value.effects !== undefined ? cloneEffects(value.effects) : undefined;
  if (
    value.nodeEnv !== undefined &&
    value.nodeEnv !== "test" &&
    value.nodeEnv !== "production"
  ) {
    throw new TypeError("Reference profile nodeEnv must be test or production");
  }
  validateProfileDeliveryConsistency({ delivery, effects });
  validateTwoFactorDeliveryConsistency({ twoFactor, delivery });
  validateOrganizationDeliveryConsistency({ organization, delivery });
  validateEmailOtpDeliveryConsistency({ emailOtp, delivery });
  validatePhoneNumberDeliveryConsistency({ phoneNumber, delivery });
  validateMagicLinkDeliveryConsistency({ magicLink, delivery });
}

function resolveOriginTemplate(
  value: string,
  origin: string,
  parsedOrigin: URL,
): string {
  return value
    .replaceAll("{origin}", origin)
    .replaceAll("{port}", parsedOrigin.port)
    .replaceAll("{host}", parsedOrigin.hostname)
    .replaceAll("{dns}", process.env.BLOOD_TEST_DNS_RESOLVER ?? "")
    .replaceAll(
      "{ssoIdpOrigin}",
      process.env.BLOOD_TEST_SSO_IDP_ORIGIN ?? "",
    );
}

export function withOrigin(profile: Profile, origin: string): Profile {
  if (typeof origin !== "string" || origin.length === 0) {
    throw new TypeError("Profile origin must be a non-empty string");
  }
  let parsedOrigin: URL;
  try {
    parsedOrigin = new URL(origin);
  } catch {
    throw new TypeError("Profile origin must be a valid URL");
  }
  const resolve = (value: string): string =>
    resolveOriginTemplate(value, origin, parsedOrigin);
  const next: Profile = { ...profile, origin };
  if (profile.oauthProxy !== undefined) {
    next.oauthProxy = {
      ...profile.oauthProxy,
      ...(profile.oauthProxy.currentURL !== undefined
        ? { currentURL: resolve(profile.oauthProxy.currentURL) }
        : {}),
      ...(profile.oauthProxy.productionURL !== undefined
        ? { productionURL: resolve(profile.oauthProxy.productionURL) }
        : {}),
    };
  }
  if (Array.isArray(profile.options.trustedOrigins)) {
    next.options = {
      ...profile.options,
      trustedOrigins: profile.options.trustedOrigins.map((entry) =>
        typeof entry === "string" ? resolve(entry) : entry,
      ),
    };
  }
  if (profile.mcp !== undefined) {
    next.mcp = {
      ...profile.mcp,
      resource: resolve(profile.mcp.resource),
    };
  }
  if (profile.sso !== undefined) {
    const sso = { ...profile.sso };
    if (sso.redirectURI !== undefined) sso.redirectURI = resolve(sso.redirectURI);
    if (sso.dnsResolver !== undefined) sso.dnsResolver = resolve(sso.dnsResolver);
    if (sso.saml?.idpInitiatedCallbackUrl !== undefined) {
      sso.saml = {
        ...sso.saml,
        idpInitiatedCallbackUrl: resolve(sso.saml.idpInitiatedCallbackUrl),
      };
    }
    if (sso.defaultSSO !== undefined) {
      sso.defaultSSO = sso.defaultSSO.map((entry) => ({
        ...entry,
        oidcConfig: {
          ...entry.oidcConfig,
          ...(entry.oidcConfig.issuer !== undefined
            ? { issuer: resolve(entry.oidcConfig.issuer) }
            : {}),
          ...(entry.oidcConfig.authorizationEndpoint !== undefined
            ? {
                authorizationEndpoint: resolve(
                  entry.oidcConfig.authorizationEndpoint,
                ),
              }
            : {}),
          ...(entry.oidcConfig.tokenEndpoint !== undefined
            ? { tokenEndpoint: resolve(entry.oidcConfig.tokenEndpoint) }
            : {}),
          ...(entry.oidcConfig.jwksEndpoint !== undefined
            ? { jwksEndpoint: resolve(entry.oidcConfig.jwksEndpoint) }
            : {}),
          ...(entry.oidcConfig.userInfoEndpoint !== undefined
            ? { userInfoEndpoint: resolve(entry.oidcConfig.userInfoEndpoint) }
            : {}),
          ...(entry.oidcConfig.discoveryEndpoint !== undefined
            ? {
                discoveryEndpoint: resolve(
                  entry.oidcConfig.discoveryEndpoint,
                ),
              }
            : {}),
        },
      }));
    }
    next.sso = sso;
  }
  if (profile.oauthProvider !== undefined) {
    const oauthProvider = { ...profile.oauthProvider };
    if (oauthProvider.resources !== undefined) {
      oauthProvider.resources = oauthProvider.resources.map((entry) =>
        typeof entry === "string"
          ? resolve(entry)
          : { ...entry, identifier: resolve(entry.identifier) },
      );
    }
    if (oauthProvider.clientRegistrationDefaultResources !== undefined) {
      oauthProvider.clientRegistrationDefaultResources =
        oauthProvider.clientRegistrationDefaultResources.map(resolve);
    }
    if (oauthProvider.clientRegistrationAllowedResources !== undefined) {
      oauthProvider.clientRegistrationAllowedResources =
        oauthProvider.clientRegistrationAllowedResources.map(resolve);
    }
    next.oauthProvider = oauthProvider;
  }
  return next;
}

export function referenceAuthOptions(
  profile: ReferenceProfile,
  database: unknown,
): Record<string, unknown> {
  validateReferenceProfile(profile);
  const { trustedOrigins: extraOrigins, ...options } = profile.options;
  const additional = Array.isArray(extraOrigins)
    ? (extraOrigins as string[])
    : [];
  const generateId = validateGenerateIdOption(
    options as Record<string, unknown>,
  );
  let resolvedOptions: Record<string, unknown> = { ...options };
  if (generateId !== undefined) {
    const advanced = isPlainRecord(options.advanced)
      ? { ...options.advanced }
      : {};
    const advancedDatabase = isPlainRecord(advanced.database)
      ? { ...advanced.database }
      : {};
    if (generateId === "text") {
      delete advancedDatabase.generateId;
    } else if (
      generateId === "uuid" ||
      generateId === "serial"
    ) {
      advancedDatabase.generateId = generateId;
    } else {
      advancedDatabase.generateId = configuredIdFunction(generateId);
    }
    advanced.database = advancedDatabase;
    resolvedOptions = { ...resolvedOptions, advanced };
  }
  if (isPlainRecord(options.verification)) {
    const originalVerification = options.verification;
    const verification: Record<string, unknown> = { ...originalVerification };
    if (originalVerification.storeIdentifier !== undefined) {
      const parsed = parseVerificationStoreIdentifier(
        originalVerification.storeIdentifier,
        "options.verification.storeIdentifier",
      );
      verification.storeIdentifier = runtimeVerificationStoreIdentifier(
        parsed,
        originalVerification.storeIdentifier,
      );
    }
    resolvedOptions = { ...resolvedOptions, verification };
  }
  const keys = parseSyntheticKeys(profile.keys, "Reference profile");
  const keyOptions: Record<string, unknown> =
    keys.version !== undefined
      ? {
          secrets: [
            { version: keys.version, value: keys.secret },
            ...(keys.previous ?? []).map((entry) => ({
              version: entry.version,
              value: entry.secret,
            })),
          ],
          secret:
            keys.legacySecret === BETTER_AUTH_DEFAULT_SECRET
              ? ""
              : (keys.legacySecret ?? ""),
        }
      : { secret: keys.secret };
  const dynamicBaseURL = profile.dynamicBaseURL;
  return {
    ...resolvedOptions,
    ...keyOptions,
    baseURL: dynamicBaseURL ?? profile.origin,
    basePath: profile.basePath,
    trustedOrigins: dynamicBaseURL
      ? [...new Set(additional)]
      : [...new Set([profile.origin, ...additional])],
    database,
  };
}
