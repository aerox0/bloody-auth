import { randomBytes } from "node:crypto";
import type {
  Profile,
  ProfileOptions,
  ProfileSsoConfig,
} from "../harness/profile.js";
import { defaultProfile } from "./default.js";
import { OAUTH_TOKEN_TRUST_ROOTS_ENV } from "./oauth_token.js";

export const SAML_TRUST_ROOTS_ENV = "BLOOD_TEST_SAML_CA_FILE";
export const SAML_DNS_ENV = "BLOOD_TEST_DNS_RESOLVER";

function baseOptions(): Record<string, unknown> {
  const base = defaultProfile.options as Record<string, unknown>;
  return {
    ...base,
    trustedOrigins: [
      "{origin}",
      "https://trusted.example.test",
      "https://sp.example.test",
    ],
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

function samlProfileFor(input: {
  id: string;
  sso?: ProfileSsoConfig;
  options?: Record<string, unknown>;
  base?: Profile;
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
    ...(input.sso !== undefined ? { sso: input.sso } : {}),
    fixture: () => {
      const suffix = randomBytes(8).toString("hex");
      return {
        user: {
          name: `SAML User ${suffix}`,
          email: `saml-${suffix}@example.test`,
          password: `synthetic-pass-${randomBytes(16).toString("hex")}`,
        },
      };
    },
  };
}

function defaultSaml(
  overrides: Partial<ProfileSsoConfig> = {},
  samlOverrides: Partial<NonNullable<ProfileSsoConfig["saml"]>> = {},
): ProfileSsoConfig {
  return {
    domainVerification: { enabled: false },
    providersLimit: 10,
    ...overrides,
    saml: {
      enableSingleLogout: true,
      allowIdpInitiated: false,
      enableInResponseToValidation: true,
      requestTTL: 300_000,
      logoutRequestTTL: 300_000,
      clockSkew: 300_000,
      requireTimestamps: false,
      maxResponseSize: 262_144,
      maxMetadataSize: 102_400,
      wantLogoutRequestSigned: false,
      wantLogoutResponseSigned: false,
      ...samlOverrides,
    },
  };
}

export const samlProfile: Profile = samlProfileFor({
  id: "saml",
  sso: defaultSaml(),
});

export const samlIdpInitiatedProfile: Profile = samlProfileFor({
  id: "saml-idp-initiated",
  sso: defaultSaml({}, { allowIdpInitiated: true }),
});

export const samlNoSloProfile: Profile = samlProfileFor({
  id: "saml-no-slo",
  sso: defaultSaml({}, { enableSingleLogout: false }),
});

export const samlStrictClockProfile: Profile = samlProfileFor({
  id: "saml-strict-clock",
  sso: defaultSaml({}, { clockSkew: 1_000, requireTimestamps: true }),
});

export const samlAlgorithmsProfile: Profile = samlProfileFor({
  id: "saml-algorithms",
  sso: defaultSaml(
    {},
    {
      algorithms: {
        onDeprecated: "reject",
        allowedSignatureAlgorithms: [
          "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
          "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512",
        ],
        allowedDigestAlgorithms: [
          "http://www.w3.org/2001/04/xmlenc#sha256",
          "http://www.w3.org/2001/04/xmlenc#sha512",
        ],
      },
    },
  ),
});

export const samlDisabledProfile: Profile = samlProfileFor({
  id: "saml-disabled",
});

export const samlMappedProfile: Profile = samlProfileFor({
  id: "saml-mapped",
  sso: defaultSaml({
    schema: {
      ssoProvider: {
        modelName: "app_sso_provider",
        fields: {
          issuer: "issuer_url",
          oidcConfig: "oidc_config",
          samlConfig: "saml_config",
          userId: "owner_user_id",
          providerId: "provider_key",
          organizationId: "org_id",
          domain: "email_domain",
          domainVerified: "domain_verified",
        },
      },
    },
  }),
  options: {
    advanced: {
      disableOriginCheck: true,
      disableCSRFCheck: false,
      database: { generateId: "uuid" },
    },
  },
});

export const samlSerialProfile: Profile = samlProfileFor({
  id: "saml-serial",
  sso: defaultSaml(),
  options: {
    advanced: {
      disableOriginCheck: true,
      disableCSRFCheck: false,
      database: { generateId: "serial" },
    },
  },
});

export const samlConfiguredProfile: Profile = samlProfileFor({
  id: "saml-configured",
  sso: defaultSaml(),
  options: {
    advanced: {
      disableOriginCheck: true,
      disableCSRFCheck: false,
      database: {
        generateId: {
          fixture: "deterministic",
          prefix: "cfg_",
          start: 1,
        },
      },
    },
  },
});

export const samlBackchannelProfile: Profile = {
  ...samlProfile,
  id: "saml-backchannel",
  keys: { secret: randomBytes(32).toString("base64url") },
  options: {
    ...(samlProfile.options as Record<string, unknown>),
    advanced: {
      ...((samlProfile.options as Record<string, unknown>).advanced as Record<
        string,
        unknown
      >),
      disableOriginCheck: false,
      disableCSRFCheck: false,
    },
  } as ProfileOptions,
  oauthProvider: {
    loginPage: "/login",
    consentPage: "/consent",
    scopes: ["openid", "profile", "email", "offline_access"],
    allowDynamicClientRegistration: true,
    allowUnauthenticatedClientRegistration: true,
    allowPublicClientPrelogin: true,
    clientPrivileges: { enabled: true },
  },
  jwt: { jwks: {}, jwt: {} },
  oauth: {
    allowPrivateIps: true,
    trustRootsEnv: OAUTH_TOKEN_TRUST_ROOTS_ENV,
  },
  admin: { defaultRole: "user" },
  anonymous: {},
};

export const samlTrustEmailProfile: Profile = samlProfileFor({
  id: "saml-trust-email",
  sso: defaultSaml({ trustEmailVerified: true }),
});

export const samlSignedSloProfile: Profile = samlProfileFor({
  id: "saml-signed-slo",
  sso: defaultSaml(
    {},
    { wantLogoutRequestSigned: true, wantLogoutResponseSigned: true },
  ),
});
