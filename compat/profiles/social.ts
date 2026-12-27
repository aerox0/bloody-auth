import { randomBytes } from "node:crypto";
import type {
  Profile,
  ProfileOAuthConfig,
  ProfileOAuthProvider,
} from "../harness/profile.js";
import {
  NON_GITHUB_SOCIAL_PROVIDERS,
  SOCIAL_PROVIDER_KEYS,
} from "../harness/social-providers.js";

function envPrefix(id: string): string {
  return `BLOOD_TEST_SOCIAL_${id.toUpperCase()}_`;
}

export type SocialEnvSet = {
  clientId: string;
  clientSecret: string;
  clientKey?: string;
  authorizeUrl: string;
  tokenUrl: string;
  userUrl: string;
  emailsUrl: string;
  jwksUrl: string;
  verifyUrl: string;
  photoUrl: string;
  debugTokenUrl: string;
  refreshUrl: string;
};

export const SOCIAL_ENV: Record<string, SocialEnvSet> = Object.fromEntries(
  SOCIAL_PROVIDER_KEYS.map((id) => {
    const prefix = envPrefix(id);
    const set: SocialEnvSet = {
      clientId: `${prefix}CLIENT_ID`,
      clientSecret: `${prefix}CLIENT_SECRET`,
      ...(id === "tiktok" ? { clientKey: `${prefix}CLIENT_KEY` } : {}),
      authorizeUrl: `${prefix}AUTHORIZE_URL`,
      tokenUrl: `${prefix}TOKEN_URL`,
      userUrl: `${prefix}USER_URL`,
      emailsUrl: `${prefix}EMAILS_URL`,
      jwksUrl: `${prefix}JWKS_URL`,
      verifyUrl: `${prefix}VERIFY_URL`,
      photoUrl: `${prefix}PHOTO_URL`,
      debugTokenUrl: `${prefix}DEBUG_TOKEN_URL`,
      refreshUrl: `${prefix}REFRESH_URL`,
    };
    return [id, set];
  }),
);

export const SOCIAL_TRUST_ROOTS_ENV = "BLOOD_TEST_SOCIAL_CA_FILE";

function providerConfig(id: string): ProfileOAuthProvider {
  const env = SOCIAL_ENV[id]!;
  if (id === "github") {
    return {
      clientIdEnv: env.clientId,
      clientSecretEnv: env.clientSecret,
      authorizationEndpointEnv: env.authorizeUrl,
      tokenEndpointEnv: env.tokenUrl,
      userEndpointEnv: env.userUrl,
      emailsEndpointEnv: env.emailsUrl,
      disableDefaultScope: false,
      scope: [],
      disableImplicitSignUp: false,
      disableSignUp: false,
      requireEmailVerification: false,
      overrideUserInfoOnSignIn: false,
      requiresIdTokenNonce: false,
    };
  }
  const base: ProfileOAuthProvider = {
    clientSecretEnv: env.clientSecret,
    ...(id === "tiktok"
      ? { clientKeyEnv: env.clientKey! }
      : { clientIdEnv: env.clientId }),
    authorizationEndpointEnv: env.authorizeUrl,
    tokenEndpointEnv: env.tokenUrl,
    userEndpointEnv: env.userUrl,
    jwksEndpointEnv: env.jwksUrl,
    verifyEndpointEnv: env.verifyUrl,
    photoEndpointEnv: env.photoUrl,
    debugTokenEndpointEnv: env.debugTokenUrl,
    refreshEndpointEnv: env.refreshUrl,
    disableDefaultScope: false,
    scope: [],
    disableImplicitSignUp: false,
    disableSignUp: false,
    requireEmailVerification: false,
    overrideUserInfoOnSignIn: false,
    requiresIdTokenNonce: false,
  };
  if (id === "google") {
    base.hd = "company.test";
  } else if (id === "cognito") {
    base.domain = "example.auth.us-east-1.amazoncognito.com";
    base.region = "us-east-1";
    base.userPoolId = "us-east-1_example";
  } else if (id === "microsoft") {
    base.tenantId = "common";
    base.authority = "https://login.microsoftonline.com";
    base.disableProfilePhoto = false;
    base.profilePhotoSize = 48;
  } else if (id === "paypal") {
    base.environment = "sandbox";
  } else if (id === "salesforce") {
    base.environment = "production";
  } else if (id === "wechat") {
    base.lang = "cn";
  } else if (id === "discord") {
    base.prompt = "none";
  } else if (id === "roblox") {
    base.prompt = "select_account consent";
  } else if (id === "notion") {
    // Notion ignores scopes; keep defaults.
  }
  return base;
}

function socialOAuth(
  googleOverrides?: Partial<ProfileOAuthProvider>,
): ProfileOAuthConfig {
  const github = providerConfig("github");
  const providers: Record<string, ProfileOAuthProvider> = {};
  for (const id of NON_GITHUB_SOCIAL_PROVIDERS) {
    providers[id] = providerConfig(id);
  }
  if (googleOverrides !== undefined) {
    providers.google = { ...providers.google, ...googleOverrides };
  }
  return {
    allowPrivateIps: true,
    trustRootsEnv: SOCIAL_TRUST_ROOTS_ENV,
    timeoutMs: 2000,
    maxResponseBytes: 16384,
    github,
    providers,
  };
}

function socialSecretlessOAuth(): ProfileOAuthConfig {
  const oauth = socialOAuth();
  const providers: Record<string, ProfileOAuthProvider> = {
    ...oauth.providers,
  };
  for (const id of ["cloudflare", "vercel", "cognito", "microsoft"]) {
    const provider: ProfileOAuthProvider = { ...providers[id] };
    delete provider.clientSecretEnv;
    if (id === "cloudflare" || id === "vercel") {
      provider.tokenEndpointAuth = "none";
    }
    providers[id] = provider;
  }
  return { ...oauth, providers };
}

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

function socialProfileFor(input: {
  id: string;
  oauth?: ProfileOAuthConfig;
  oneTap?: Profile["oneTap"];
  googleHd?: string;
  options?: Record<string, unknown>;
}): Profile {
  let oauth = input.oauth;
  if (oauth && input.googleHd !== undefined && oauth.providers?.google) {
    oauth = {
      ...oauth,
      providers: {
        ...oauth.providers,
        google: { ...oauth.providers.google, hd: input.googleHd },
      },
    };
  }
  const options = {
    ...baseOptions(),
    ...(input.options ?? {}),
  };
  return {
    id: input.id,
    origin: "http://127.0.0.1:4317",
    basePath: "/api/auth",
    schema: "public",
    keys: { secret: randomBytes(32).toString("base64url") },
    options: options as Profile["options"],
    ...(oauth !== undefined ? { oauth } : {}),
    ...(input.oneTap !== undefined ? { oneTap: input.oneTap } : {}),
    fixture: () => {
      const suffix = randomBytes(8).toString("hex");
      return {
        user: {
          name: `Synthetic User ${suffix}`,
          email: `synthetic-${suffix}@example.test`,
          password: `synthetic-pass-${randomBytes(16).toString("hex")}`,
        },
      };
    },
  };
}

export const socialProfile: Profile = socialProfileFor({
  id: "social",
  oauth: socialOAuth(),
  oneTap: {},
});

export const socialWildcardHdProfile: Profile = socialProfileFor({
  id: "social-wildcard-hd",
  oauth: socialOAuth(),
  googleHd: "*",
  oneTap: {},
});

export const socialOneTapClientIdProfile: Profile = socialProfileFor({
  id: "social-one-tap-client-id",
  oauth: socialOAuth(),
  oneTap: { clientId: "explicit-one-tap-client" },
});

export const socialOneTapDisableSignUpProfile: Profile = socialProfileFor({
  id: "social-one-tap-disable-signup",
  oauth: socialOAuth(),
  oneTap: { disableSignUp: true },
});

export const socialOneTapDisableImplicitSignUpProfile: Profile = socialProfileFor({
  id: "social-one-tap-disable-implicit-signup",
  oauth: socialOAuth({ disableImplicitSignUp: true }),
  oneTap: {},
});

export const socialSecretlessProfile: Profile = socialProfileFor({
  id: "social-secretless",
  oauth: socialSecretlessOAuth(),
});

export const socialCloudflarePostProfile: Profile = socialProfileFor({
  id: "social-cloudflare-post",
  oauth: (() => {
    const oauth = socialOAuth();
    const providers: Record<string, ProfileOAuthProvider> = {
      ...oauth.providers,
    };
    providers.cloudflare = {
      ...providers.cloudflare!,
      tokenEndpointAuth: "client_secret_post",
    };
    return { ...oauth, providers };
  })(),
});

export const socialDisabledProfile: Profile = socialProfileFor({
  id: "social-disabled",
});

export default socialProfile;
