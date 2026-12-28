import { randomBytes } from "node:crypto";
import type {
  Profile,
  ProfileOAuthConfig,
  ProfileOAuthProvider,
} from "../harness/profile.js";

export const REDIRECTS_TRUST_ROOTS_ENV = "BLOOD_TEST_REDIRECTS_CA_FILE";
export const REDIRECTS_PROXY_SECRET_ENV = "BLOOD_TEST_REDIRECTS_PROXY_SECRET";
export const REDIRECTS_PROXY_SECRET = "synthetic-redirects-proxy-secret-0123456789";
export const REDIRECTS_PROXY_SECRETS_ENV = "BLOOD_TEST_REDIRECTS_PROXY_SECRETS";
export const REDIRECTS_PROXY_SECRETS =
  "2:synthetic-redirects-proxy-secret-b-0123456789,1:synthetic-redirects-proxy-secret-a-0123456789";

export type RedirectsEnvSet = {
  clientId: string;
  clientSecret: string;
  authorizeUrl: string;
  tokenUrl: string;
  userUrl: string;
  emailsUrl: string;
};

export const REDIRECTS_GITHUB_ENV: RedirectsEnvSet = {
  clientId: "BLOOD_TEST_REDIRECTS_GITHUB_CLIENT_ID",
  clientSecret: "BLOOD_TEST_REDIRECTS_GITHUB_CLIENT_SECRET",
  authorizeUrl: "BLOOD_TEST_REDIRECTS_GITHUB_AUTHORIZE_URL",
  tokenUrl: "BLOOD_TEST_REDIRECTS_GITHUB_TOKEN_URL",
  userUrl: "BLOOD_TEST_REDIRECTS_GITHUB_USER_URL",
  emailsUrl: "BLOOD_TEST_REDIRECTS_GITHUB_EMAILS_URL",
};

function githubProvider(): ProfileOAuthProvider {
  return {
    clientIdEnv: REDIRECTS_GITHUB_ENV.clientId,
    clientSecretEnv: REDIRECTS_GITHUB_ENV.clientSecret,
    authorizationEndpointEnv: REDIRECTS_GITHUB_ENV.authorizeUrl,
    tokenEndpointEnv: REDIRECTS_GITHUB_ENV.tokenUrl,
    userEndpointEnv: REDIRECTS_GITHUB_ENV.userUrl,
    emailsEndpointEnv: REDIRECTS_GITHUB_ENV.emailsUrl,
    disableDefaultScope: false,
    scope: [],
    disableImplicitSignUp: false,
    disableSignUp: false,
    requireEmailVerification: false,
    overrideUserInfoOnSignIn: false,
    requiresIdTokenNonce: false,
  };
}

function redirectsOAuth(): ProfileOAuthConfig {
  return {
    allowPrivateIps: true,
    trustRootsEnv: REDIRECTS_TRUST_ROOTS_ENV,
    timeoutMs: 3000,
    maxResponseBytes: 32768,
    github: githubProvider(),
  };
}

function baseOptions(
  storeStateStrategy: "database" | "cookie" = "database",
  trustedOrigins: string[] = [
    "https://trusted.example.test",
    "https://app.example.test",
    "http://localhost:{port}",
  ],
): Profile["options"] {
  return {
    trustedOrigins,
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
        enabled: true,
        strategy: "compact",
        maxAge: 300,
        version: "1",
        refreshCache: false,
      },
    },
    account: {
      storeAccountCookie: false,
      storeStateStrategy,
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

function redirectsProfileFor(input: {
  id: string;
  oauthPopup?: boolean;
  oauthProxy?: Profile["oauthProxy"];
  bearer?: Profile["bearer"];
  storeStateStrategy?: "database" | "cookie";
  trustedOrigins?: string[];
}): Profile {
  return {
    id: input.id,
    origin: "http://127.0.0.1:4317",
    basePath: "/api/auth",
    schema: "public",
    keys: { secret: randomBytes(32).toString("base64url") },
    options: baseOptions(input.storeStateStrategy, input.trustedOrigins),
    oauth: redirectsOAuth(),
    ...(input.oauthPopup === true ? { oauthPopup: {} } : {}),
    ...(input.oauthProxy !== undefined ? { oauthProxy: input.oauthProxy } : {}),
    ...(input.bearer !== undefined ? { bearer: input.bearer } : {}),
    fixture: () => {
      const suffix = randomBytes(8).toString("hex");
      return {
        user: {
          name: `Redirects User ${suffix}`,
          email: `redirects-${suffix}@example.test`,
          password: `redirects-pass-${randomBytes(16).toString("hex")}`,
        },
      };
    },
  };
}

const proxyOptions = {
  currentURL: "http://localhost:{port}",
  productionURL: "{origin}",
  maxAge: 60,
};

export const redirectsProfile: Profile = redirectsProfileFor({
  id: "redirects",
  oauthPopup: true,
  oauthProxy: proxyOptions,
});

export const redirectsDisabledProfile: Profile = redirectsProfileFor({
  id: "redirects-disabled",
});

export const redirectsPopupOnlyProfile: Profile = redirectsProfileFor({
  id: "redirects-popup-only",
  oauthPopup: true,
});

export const redirectsPopupBearerProfile: Profile = redirectsProfileFor({
  id: "redirects-popup-bearer",
  oauthPopup: true,
  bearer: {},
});

export const redirectsProxyOnlyProfile: Profile = redirectsProfileFor({
  id: "redirects-proxy-only",
  oauthProxy: proxyOptions,
});

export const redirectsProxySecretProfile: Profile = redirectsProfileFor({
  id: "redirects-proxy-secret",
  oauthPopup: true,
  oauthProxy: {
    ...proxyOptions,
    secret: REDIRECTS_PROXY_SECRET,
  },
});

export const redirectsProxySecretEnvProfile: Profile = redirectsProfileFor({
  id: "redirects-proxy-secret-env",
  oauthProxy: {
    ...proxyOptions,
    secretEnv: REDIRECTS_PROXY_SECRET_ENV,
  },
});

export const redirectsProxySecretsProfile: Profile = redirectsProfileFor({
  id: "redirects-proxy-secrets",
  oauthPopup: true,
  oauthProxy: {
    ...proxyOptions,
    secretsEnv: REDIRECTS_PROXY_SECRETS_ENV,
  },
});

export const redirectsPopupCookieProfile: Profile = (() => {
  const profile = redirectsProfileFor({
    id: "redirects-popup-cookie",
    oauthPopup: true,
  });
  const options = profile.options as Record<string, unknown>;
  const advanced = options.advanced as Record<string, unknown>;
  return {
    ...profile,
    options: {
      ...options,
      advanced: {
        ...advanced,
        cookies: {
          oauth_popup: {
            name: "custom.oauth_popup",
            attributes: {
              path: "/auth",
              sameSite: "strict",
              maxAge: 120,
            },
          },
        },
      },
    } as Profile["options"],
  };
})();

export const redirectsPopupFailureProfile: Profile = (() => {
  const profile = redirectsProfileFor({
    id: "redirects-popup-failure",
    oauthPopup: true,
  });
  return {
    ...profile,
    genericOAuth: {
      providers: [
        {
          providerId: "broken",
          clientIdEnv: REDIRECTS_GITHUB_ENV.clientId,
          clientSecretEnv: REDIRECTS_GITHUB_ENV.clientSecret,
          tokenUrlEnv: REDIRECTS_GITHUB_ENV.tokenUrl,
          userInfoUrlEnv: REDIRECTS_GITHUB_ENV.userUrl,
        },
      ],
    },
  };
})();

export const redirectsSameOriginProfile: Profile = redirectsProfileFor({
  id: "redirects-same-origin",
  oauthPopup: true,
  oauthProxy: {
    productionURL: "{origin}",
    maxAge: 60,
  },
});

export const redirectsProxyFallbackProfile: Profile = redirectsProfileFor({
  id: "redirects-proxy-fallback",
  oauthPopup: true,
  oauthProxy: {
    maxAge: 60,
  },
});

export const redirectsProxyRequestOriginProfile: Profile = redirectsProfileFor({
  id: "redirects-proxy-request-origin",
  oauthProxy: {
    productionURL: "https://login.example.test",
    maxAge: 60,
  },
  trustedOrigins: [
    "https://trusted.example.test",
    "http://preview.example.test",
    "https://preview.example.test",
    "http://localhost:{port}",
  ],
});

export const redirectsCookieStateProfile: Profile = redirectsProfileFor({
  id: "redirects-cookie-state",
  oauthPopup: true,
  oauthProxy: proxyOptions,
  storeStateStrategy: "cookie",
});

export default redirectsProfile;
