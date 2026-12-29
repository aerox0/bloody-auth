import { randomBytes } from "node:crypto";
import type {
  Profile,
  ProfileOAuthConfig,
  ProfileOptions,
  ProfileSsoConfig,
} from "../harness/profile.js";
import { defaultProfile } from "./default.js";

export const SSO_TRUST_ROOTS_ENV = "BLOOD_TEST_SSO_CA_FILE";
export const SSO_DNS_ENV = "BLOOD_TEST_DNS_RESOLVER";
export const SSO_IDP_ORIGIN_ENV = "BLOOD_TEST_SSO_IDP_ORIGIN";

function baseOptions(): Record<string, unknown> {
  const base = defaultProfile.options as Record<string, unknown>;
  return {
    ...base,
    trustedOrigins: [
      "{origin}",
      "{ssoIdpOrigin}",
      "https://trusted.example.test",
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

function ssoProfileFor(input: {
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
  const oauth: ProfileOAuthConfig = {
    allowPrivateIps: true,
    trustRootsEnv: SSO_TRUST_ROOTS_ENV,
  };
  return {
    ...base,
    id: input.id,
    keys: { secret: randomBytes(32).toString("base64url") },
    options: options as ProfileOptions,
    oauth,
    ...(input.sso !== undefined ? { sso: input.sso } : {}),
    fixture: () => {
      const suffix = randomBytes(8).toString("hex");
      return {
        user: {
          name: `SSO User ${suffix}`,
          email: `sso-${suffix}@example.test`,
          password: `synthetic-pass-${randomBytes(16).toString("hex")}`,
        },
      };
    },
  };
}

function defaultSso(
  overrides: Partial<ProfileSsoConfig> = {},
): ProfileSsoConfig {
  return {
    domainVerification: { enabled: true },
    providersLimit: 10,
    dnsResolver: "{dns}",
    ...overrides,
  };
}

export const ssoProfile: Profile = ssoProfileFor({
  id: "sso",
  sso: defaultSso(),
});

export const ssoDisabledProfile: Profile = ssoProfileFor({
  id: "sso-disabled",
});

export const ssoDomainVerificationDisabledProfile: Profile = ssoProfileFor({
  id: "sso-domain-verification-disabled",
  sso: defaultSso({ domainVerification: { enabled: false } }),
});

export const ssoMappedProfile: Profile = ssoProfileFor({
  id: "sso-mapped",
  sso: defaultSso({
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

export const ssoSerialProfile: Profile = ssoProfileFor({
  id: "sso-serial",
  sso: defaultSso(),
  options: {
    advanced: {
      disableOriginCheck: true,
      disableCSRFCheck: false,
      database: { generateId: "serial" },
    },
  },
});

export const ssoConfiguredProfile: Profile = ssoProfileFor({
  id: "sso-configured",
  sso: defaultSso(),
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

export const ssoCustomTokenPrefixProfile: Profile = ssoProfileFor({
  id: "sso-custom-token-prefix",
  sso: defaultSso({
    domainVerification: {
      enabled: true,
      tokenPrefix: "custom-token",
    },
  }),
});

export const ssoDisabledSignupProfile: Profile = ssoProfileFor({
  id: "sso-disable-implicit-signup",
  sso: defaultSso({ disableImplicitSignUp: true }),
});

export const ssoTrustEmailVerifiedProfile: Profile = ssoProfileFor({
  id: "sso-trust-email-verified",
  sso: defaultSso({ trustEmailVerified: true }),
});

export const ssoSharedRedirectProfile: Profile = ssoProfileFor({
  id: "sso-shared-redirect",
  sso: defaultSso({ redirectURI: "/sso/callback" }),
});

export const ssoOrganizationProfile: Profile = {
  ...ssoProfileFor({
    id: "sso-organization",
    sso: defaultSso({
      organizationProvisioning: { defaultRole: "admin" },
    }),
  }),
  organization: {},
};

export const ssoProvidersLimitZeroProfile: Profile = ssoProfileFor({
  id: "sso-providers-limit-zero",
  sso: defaultSso({ providersLimit: 0 }),
});
