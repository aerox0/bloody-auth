/// Shared metadata for the 36 pinned Better Auth social providers: profile
/// validation keys, authorization PKCE behavior and pinned production
/// endpoints used only by harness fetch rewrites. Production hosts keep these
/// pinned endpoints; controlled peers are selected via profile/harness config.

export const SOCIAL_PROVIDER_KEYS = [
  "apple",
  "atlassian",
  "cloudflare",
  "cognito",
  "discord",
  "facebook",
  "figma",
  "github",
  "microsoft",
  "google",
  "huggingface",
  "slack",
  "spotify",
  "twitch",
  "twitter",
  "dropbox",
  "kick",
  "linear",
  "linkedin",
  "gitlab",
  "tiktok",
  "reddit",
  "roblox",
  "salesforce",
  "vk",
  "zoom",
  "notion",
  "kakao",
  "naver",
  "line",
  "paybin",
  "paypal",
  "polar",
  "railway",
  "vercel",
  "wechat",
] as const;

export type SocialProviderKey = (typeof SOCIAL_PROVIDER_KEYS)[number];

export const NON_GITHUB_SOCIAL_PROVIDERS = SOCIAL_PROVIDER_KEYS.filter(
  (key) => key !== "github",
);

export const SOCIAL_COMMON_OPTION_KEYS = [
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
  "disableDefaultScope",
  "scope",
  "prompt",
  "disableImplicitSignUp",
  "disableSignUp",
  "requireEmailVerification",
  "overrideUserInfoOnSignIn",
  "issuer",
  "endpointIssuer",
  "requiresIdTokenNonce",
  "disableIdTokenSignIn",
  "timeoutMs",
  "maxResponseBytes",
  "userFieldMappings",
  "accountFieldMappings",
] as const;

export const SOCIAL_PROVIDER_EXTRA_KEYS: Record<SocialProviderKey, readonly string[]> = {
  apple: ["appBundleIdentifier", "audience"],
  atlassian: [],
  cloudflare: ["tokenEndpointAuth"],
  cognito: [
    "domain",
    "region",
    "userPoolId",
    "requireClientSecret",
    "identityProvider",
  ],
  discord: ["permissions"],
  dropbox: ["accessType"],
  facebook: ["fields", "configId"],
  figma: [],
  github: [],
  gitlab: [],
  google: [
    "hd",
    "accessType",
    "display",
    "includeGrantedScopes",
  ],
  huggingface: [],
  kakao: [],
  kick: [],
  line: [],
  linear: [],
  linkedin: [],
  microsoft: [
    "tenantId",
    "authority",
    "disableProfilePhoto",
    "profilePhotoSize",
  ],
  naver: [],
  notion: [],
  paybin: [],
  paypal: ["environment"],
  polar: [],
  railway: [],
  reddit: ["duration"],
  roblox: [],
  salesforce: ["environment", "loginUrl"],
  slack: [],
  spotify: [],
  tiktok: [],
  twitch: ["claims"],
  twitter: [],
  vercel: ["tokenEndpointAuth"],
  vk: ["scheme"],
  wechat: ["lang", "platformType"],
  zoom: ["pkce"],
};

/// Providers whose pinned authorization URL includes a PKCE S256 challenge.
export const SOCIAL_AUTHORIZE_PKCE = new Set<string>([
  "apple",
  "atlassian",
  "cloudflare",
  "cognito",
  "dropbox",
  "figma",
  "github",
  "gitlab",
  "google",
  "huggingface",
  "kakao",
  "kick",
  "line",
  "microsoft",
  "paybin",
  "paypal",
  "polar",
  "railway",
  "salesforce",
  "spotify",
  "twitter",
  "vercel",
  "vk",
  "zoom",
]);

/// Providers whose token exchange includes `code_verifier`.
export const SOCIAL_TOKEN_CODE_VERIFIER = new Set<string>([
  ...SOCIAL_AUTHORIZE_PKCE,
  "tiktok",
]);

export const SOCIAL_BASIC_AUTH_PROVIDERS = new Set<string>([
  "cloudflare",
  "figma",
  "notion",
  "paypal",
  "railway",
  "reddit",
  "twitter",
]);

export const SOCIAL_CLIENT_KEY_PROVIDERS = new Set<string>(["tiktok"]);
export const SOCIAL_APPID_PROVIDERS = new Set<string>(["wechat"]);

export type SocialProviderHarnessOptions = {
  clientId: string;
  clientSecret: string;
  clientKey?: string;
  domain?: string;
  region?: string;
  userPoolId?: string;
  tenantId?: string;
  authority?: string;
  endpointIssuer?: string;
  environment?: string;
  loginUrl?: string;
  profilePhotoSize?: number;
  facebookFields?: string[];
  redirectUri: string;
};

export type PinnedProviderEndpoints = {
  authorization?: string;
  token?: string;
  user?: string[];
  emails?: string[];
  jwks?: string[];
  verify?: string[];
  photo?: string[];
  debugToken?: string[];
  refresh?: string[];
};

function cleanTrailingSlash(value: string): string {
  let out = value;
  while (out.endsWith("/")) out = out.slice(0, -1);
  return out;
}

function cleanDoubleSlashes(value: string): string {
  return value
    .split("://")
    .map((part) => part.replace(/\/{2,}/g, "/"))
    .join("://");
}

/// Pinned upstream production endpoints used by the pinned provider sources.
/// The harness rewrites these only in the reference worker's test fetch.
export function pinnedProviderEndpoints(
  id: string,
  options: SocialProviderHarnessOptions,
): PinnedProviderEndpoints {
  const redirect = options.redirectUri;
  const endpoints: Record<string, PinnedProviderEndpoints> = {
    apple: {
      authorization: "https://appleid.apple.com/auth/authorize",
      token: "https://appleid.apple.com/auth/token",
      jwks: ["https://appleid.apple.com/auth/keys"],
    },
    atlassian: {
      authorization: "https://auth.atlassian.com/authorize",
      token: "https://auth.atlassian.com/oauth/token",
      user: ["https://api.atlassian.com/me"],
    },
    cloudflare: {
      authorization: "https://dash.cloudflare.com/oauth2/auth",
      token: "https://dash.cloudflare.com/oauth2/token",
      user: ["https://api.cloudflare.com/client/v4/user"],
    },
    discord: {
      authorization: "https://discord.com/api/oauth2/authorize",
      token: "https://discord.com/api/oauth2/token",
      user: ["https://discord.com/api/users/@me"],
    },
    dropbox: {
      authorization: "https://www.dropbox.com/oauth2/authorize",
      token: "https://api.dropboxapi.com/oauth2/token",
      user: ["https://api.dropboxapi.com/2/users/get_current_account"],
    },
    facebook: {
      authorization: "https://www.facebook.com/v24.0/dialog/oauth",
      token: "https://graph.facebook.com/v24.0/oauth/access_token",
      user: ["https://graph.facebook.com/me"],
      debugToken: ["https://graph.facebook.com/debug_token"],
      jwks: ["https://limited.facebook.com/.well-known/oauth/openid/jwks/"],
    },
    figma: {
      authorization: "https://www.figma.com/oauth",
      token: "https://api.figma.com/v1/oauth/token",
      user: ["https://api.figma.com/v1/me"],
    },
    github: {
      authorization: "https://github.com/login/oauth/authorize",
      token: "https://github.com/login/oauth/access_token",
      user: ["https://api.github.com/user"],
      emails: ["https://api.github.com/user/emails"],
    },
    google: {
      authorization: "https://accounts.google.com/o/oauth2/v2/auth",
      token: "https://oauth2.googleapis.com/token",
      jwks: ["https://www.googleapis.com/oauth2/v3/certs"],
    },
    huggingface: {
      authorization: "https://huggingface.co/oauth/authorize",
      token: "https://huggingface.co/oauth/token",
      user: ["https://huggingface.co/oauth/userinfo"],
    },
    kick: {
      authorization: "https://id.kick.com/oauth/authorize",
      token: "https://id.kick.com/oauth/token",
      user: ["https://api.kick.com/public/v1/users"],
    },
    linear: {
      authorization: "https://linear.app/oauth/authorize",
      token: "https://api.linear.app/oauth/token",
      user: ["https://api.linear.app/graphql"],
    },
    linkedin: {
      authorization: "https://www.linkedin.com/oauth/v2/authorization",
      token: "https://www.linkedin.com/oauth/v2/accessToken",
      user: ["https://api.linkedin.com/v2/userinfo"],
    },
    naver: {
      authorization: "https://nid.naver.com/oauth2.0/authorize",
      token: "https://nid.naver.com/oauth2.0/token",
      user: ["https://openapi.naver.com/v1/nid/me"],
    },
    notion: {
      authorization: "https://api.notion.com/v1/oauth/authorize",
      token: "https://api.notion.com/v1/oauth/token",
      user: ["https://api.notion.com/v1/users/me"],
    },
    paypal: {
      authorization:
        (options.environment ?? "sandbox") === "sandbox"
          ? "https://www.sandbox.paypal.com/signin/authorize"
          : "https://www.paypal.com/signin/authorize",
      token:
        (options.environment ?? "sandbox") === "sandbox"
          ? "https://api-m.sandbox.paypal.com/v1/oauth2/token"
          : "https://api-m.paypal.com/v1/oauth2/token",
      user: [
        (options.environment ?? "sandbox") === "sandbox"
          ? "https://api-m.sandbox.paypal.com/v1/identity/oauth2/userinfo"
          : "https://api-m.paypal.com/v1/identity/oauth2/userinfo",
      ],
    },
    polar: {
      authorization: "https://polar.sh/oauth2/authorize",
      token: "https://api.polar.sh/v1/oauth2/token",
      user: ["https://api.polar.sh/v1/oauth2/userinfo"],
    },
    railway: {
      authorization: "https://backboard.railway.com/oauth/auth",
      token: "https://backboard.railway.com/oauth/token",
      user: ["https://backboard.railway.com/oauth/me"],
    },
    reddit: {
      authorization: "https://www.reddit.com/api/v1/authorize",
      token: "https://www.reddit.com/api/v1/access_token",
      user: ["https://oauth.reddit.com/api/v1/me"],
    },
    roblox: {
      authorization: "https://apis.roblox.com/oauth/v1/authorize",
      token: "https://apis.roblox.com/oauth/v1/token",
      user: ["https://apis.roblox.com/oauth/v1/userinfo"],
    },
    slack: {
      authorization: "https://slack.com/openid/connect/authorize",
      token: "https://slack.com/api/openid.connect.token",
      user: ["https://slack.com/api/openid.connect.userInfo"],
    },
    spotify: {
      authorization: "https://accounts.spotify.com/authorize",
      token: "https://accounts.spotify.com/api/token",
      user: ["https://api.spotify.com/v1/me"],
    },
    tiktok: {
      authorization: "https://www.tiktok.com/v2/auth/authorize",
      token: "https://open.tiktokapis.com/v2/oauth/token/",
      user: ["https://open.tiktokapis.com/v2/user/info/"],
    },
    twitch: {
      authorization: "https://id.twitch.tv/oauth2/authorize",
      token: "https://id.twitch.tv/oauth2/token",
    },
    twitter: {
      authorization: "https://x.com/i/oauth2/authorize",
      token: "https://api.x.com/2/oauth2/token",
      user: ["https://api.x.com/2/users/me"],
    },
    vercel: {
      authorization: "https://vercel.com/oauth/authorize",
      token: "https://api.vercel.com/login/oauth/token",
      user: ["https://api.vercel.com/login/oauth/userinfo"],
    },
    vk: {
      authorization: "https://id.vk.com/authorize",
      token: "https://id.vk.com/oauth2/auth",
      user: ["https://id.vk.com/oauth2/user_info"],
    },
    wechat: {
      authorization: "https://open.weixin.qq.com/connect/qrconnect",
      token: "https://api.weixin.qq.com/sns/oauth2/access_token",
      refresh: ["https://api.weixin.qq.com/sns/oauth2/refresh_token"],
      user: ["https://api.weixin.qq.com/sns/userinfo"],
    },
    zoom: {
      authorization: "https://zoom.us/oauth/authorize",
      token: "https://zoom.us/oauth/token",
      user: ["https://api.zoom.us/v2/users/me"],
    },
    line: {
      authorization: "https://access.line.me/oauth2/v2.1/authorize",
      token: "https://api.line.me/oauth2/v2.1/token",
      user: ["https://api.line.me/oauth2/v2.1/userinfo"],
      verify: ["https://api.line.me/oauth2/v2.1/verify"],
    },
    kakao: {
      authorization: "https://kauth.kakao.com/oauth/authorize",
      token: "https://kauth.kakao.com/oauth/token",
      user: ["https://kapi.kakao.com/v2/user/me"],
      jwks: ["https://kauth.kakao.com/.well-known/jwks.json"],
    },
    paybin: {
      authorization: `${cleanTrailingSlash(options.endpointIssuer ?? "https://idp.paybin.io")}/oauth2/authorize`,
      token: `${cleanTrailingSlash(options.endpointIssuer ?? "https://idp.paybin.io")}/oauth2/token`,
    },
    gitlab: {
      authorization: `${cleanDoubleSlashes(`${options.endpointIssuer ?? "https://gitlab.com"}/oauth/authorize`)}`,
      token: `${cleanDoubleSlashes(`${options.endpointIssuer ?? "https://gitlab.com"}/oauth/token`)}`,
      user: [`${cleanDoubleSlashes(`${options.endpointIssuer ?? "https://gitlab.com"}/api/v4/user`)}`],
    },
    salesforce: {
      authorization: `https://${
        options.loginUrl ??
        ((options.environment ?? "production") === "sandbox"
          ? "test.salesforce.com"
          : "login.salesforce.com")
      }/services/oauth2/authorize`,
      token: `https://${
        options.loginUrl ??
        ((options.environment ?? "production") === "sandbox"
          ? "test.salesforce.com"
          : "login.salesforce.com")
      }/services/oauth2/token`,
      user: [
        `https://${
          options.loginUrl ??
          ((options.environment ?? "production") === "sandbox"
            ? "test.salesforce.com"
            : "login.salesforce.com")
        }/services/oauth2/userinfo`,
      ],
    },
    microsoft: {
      authorization: `${cleanTrailingSlash(options.authority ?? "https://login.microsoftonline.com")}/${
        options.tenantId ?? "common"
      }/oauth2/v2.0/authorize`,
      token: `${cleanTrailingSlash(options.authority ?? "https://login.microsoftonline.com")}/${
        options.tenantId ?? "common"
      }/oauth2/v2.0/token`,
      jwks: [
        `${cleanTrailingSlash(options.authority ?? "https://login.microsoftonline.com")}/${
          options.tenantId ?? "common"
        }/discovery/v2.0/keys`,
      ],
      photo: [
        `https://graph.microsoft.com/v1.0/me/photos/${options.profilePhotoSize ?? 48}x${
          options.profilePhotoSize ?? 48
        }/$value`,
      ],
    },
    cognito: {
      authorization: `https://${(options.domain ?? "example.auth.us-east-1.amazoncognito.com").replace(
        /^https?:\/\//,
        "",
      )}/oauth2/authorize`,
      token: `https://${(options.domain ?? "example.auth.us-east-1.amazoncognito.com").replace(
        /^https?:\/\//,
        "",
      )}/oauth2/token`,
      user: [
        `https://${(options.domain ?? "example.auth.us-east-1.amazoncognito.com").replace(
          /^https?:\/\//,
          "",
        )}/oauth2/userinfo`,
      ],
      jwks: [
        `https://cognito-idp.${options.region ?? "us-east-1"}.amazonaws.com/${
          options.userPoolId ?? "us-east-1_example"
        }/.well-known/jwks.json`,
      ],
    },
  };
  const found = endpoints[id];
  if (!found) {
    throw new Error(`Unknown social provider ${id}`);
  }
  // Redirect is only used by callers building profile configs.
  void redirect;
  return found;
}

export type SocialProfileFixture = {
  subject: string;
  name: string;
  email: string;
  image: string | null;
  emailVerified: boolean;
  dataEmail?: string | null;
};

const SOCIAL_PROFILE_FIXTURES: Record<SocialProviderKey, SocialProfileFixture> = {
  apple: { subject: "apple-sub-123", name: "Apple User", email: "apple@example.test", image: null, emailVerified: true },
  atlassian: { subject: "atlassian-123", name: "Atlassian User", email: "atlassian@example.test", image: "https://avatars.example.test/atlassian", emailVerified: false },
  cloudflare: { subject: "cf-123", name: "Cloud Flare", email: "cloudflare@example.test", image: null, emailVerified: false },
  cognito: { subject: "cognito-sub-123", name: "Cognito User", email: "cognito@example.test", image: "https://avatars.example.test/cognito", emailVerified: true },
  discord: { subject: "80351110224678912", name: "Discord User", email: "discord@example.test", image: "https://cdn.discordapp.com/avatars/80351110224678912/avatarhash.png", emailVerified: true },
  dropbox: { subject: "dbid:dropbox-123", name: "Dropbox User", email: "dropbox@example.test", image: "https://avatars.example.test/dropbox", emailVerified: true },
  facebook: { subject: "fb-123", name: "Facebook User", email: "facebook@example.test", image: "https://avatars.example.test/facebook", emailVerified: true },
  figma: { subject: "figma-123", name: "Figma User", email: "figma@example.test", image: "https://avatars.example.test/figma", emailVerified: false },
  github: { subject: "583231", name: "The Octocat", email: "octocat@example.test", image: "https://avatars.example.test/u/583231", emailVerified: true },
  gitlab: { subject: "123456", name: "GitLab User", email: "gitlab@example.test", image: "https://avatars.example.test/gitlab", emailVerified: true },
  google: { subject: "google-sub-123", name: "Google User", email: "google@example.test", image: "https://avatars.example.test/google", emailVerified: true },
  huggingface: { subject: "hf-123", name: "Hugging Face User", email: "huggingface@example.test", image: "https://avatars.example.test/huggingface", emailVerified: true },
  kakao: { subject: "123456789", name: "Kakao User", email: "kakao@example.test", image: "https://avatars.example.test/kakao", emailVerified: true },
  kick: { subject: "kick-123", name: "Kick User", email: "kick@example.test", image: "https://avatars.example.test/kick", emailVerified: false },
  line: { subject: "line-123", name: "LINE User", email: "line@example.test", image: "https://avatars.example.test/line", emailVerified: false },
  linear: { subject: "linear-123", name: "Linear User", email: "linear@example.test", image: "https://avatars.example.test/linear", emailVerified: false },
  linkedin: { subject: "linkedin-123", name: "LinkedIn User", email: "linkedin@example.test", image: "https://avatars.example.test/linkedin", emailVerified: true },
  microsoft: { subject: "microsoft-oid-123", name: "Microsoft User", email: "microsoft@example.test", image: "data:image/jpeg;base64, /9j/2Q==", emailVerified: true },
  naver: { subject: "naver-123", name: "Naver User", email: "naver@example.test", image: "https://avatars.example.test/naver", emailVerified: false },
  notion: { subject: "notion-123", name: "Notion User", email: "notion@example.test", image: "https://avatars.example.test/notion", emailVerified: false },
  paybin: { subject: "paybin-sub-123", name: "Paybin User", email: "paybin@example.test", image: "https://avatars.example.test/paybin", emailVerified: true },
  paypal: { subject: "paypal-123", name: "PayPal User", email: "paypal@example.test", image: "https://avatars.example.test/paypal", emailVerified: true },
  polar: { subject: "polar-123", name: "Polar User", email: "polar@example.test", image: "https://avatars.example.test/polar", emailVerified: true },
  railway: { subject: "railway-123", name: "Railway User", email: "railway@example.test", image: "https://avatars.example.test/railway", emailVerified: false },
  reddit: { subject: "reddit-123", name: "Reddit User", email: "reddit-123@reddit.placeholder.invalid", image: "https://avatars.example.test/reddit/icon.png", emailVerified: false },
  roblox: { subject: "roblox-123", name: "Roblox User", email: "roblox-123@roblox.placeholder.invalid", image: "https://avatars.example.test/roblox", emailVerified: false },
  salesforce: { subject: "salesforce-123", name: "Salesforce User", email: "salesforce@example.test", image: "https://avatars.example.test/salesforce", emailVerified: true },
  slack: { subject: "slack-123", name: "Slack User", email: "slack@example.test", image: "https://avatars.example.test/slack", emailVerified: true },
  spotify: { subject: "spotify-123", name: "Spotify User", email: "spotify@example.test", image: "https://avatars.example.test/spotify", emailVerified: false },
  tiktok: { subject: "tiktok-123", name: "TikTok User", email: "tiktok-123@tiktok.placeholder.invalid", image: "https://avatars.example.test/tiktok", emailVerified: false },
  twitch: { subject: "twitch-123", name: "Twitch User", email: "twitch@example.test", image: "https://avatars.example.test/twitch", emailVerified: true },
  twitter: { subject: "twitter-123", name: "Twitter User", email: "twitter@example.test", image: "https://avatars.example.test/twitter", emailVerified: true },
  vercel: { subject: "vercel-123", name: "Vercel User", email: "vercel@example.test", image: "https://avatars.example.test/vercel", emailVerified: true },
  vk: { subject: "vk-123", name: "VK User", email: "vk@example.test", image: "https://avatars.example.test/vk", emailVerified: false },
  wechat: { subject: "wechat-unionid-123", name: "WeChat User", email: "wechat-unionid-123@wechat.placeholder.invalid", image: "https://avatars.example.test/wechat", emailVerified: false },
  zoom: { subject: "zoom-123", name: "Zoom User", email: "zoom@example.test", image: "https://avatars.example.test/zoom", emailVerified: true },
};

export function socialProfileFixture(id: SocialProviderKey): SocialProfileFixture {
  return SOCIAL_PROFILE_FIXTURES[id];
}

export function socialDefaultScopes(id: string): string[] {
  const scopes: Record<string, string[]> = {
    apple: ["email", "name"],
    atlassian: ["read:jira-user", "offline_access"],
    cloudflare: ["user-details.read"],
    cognito: ["openid", "profile", "email"],
    discord: ["identify", "email"],
    dropbox: ["account_info.read"],
    facebook: ["email", "public_profile"],
    figma: ["current_user:read"],
    github: ["read:user", "user:email"],
    gitlab: ["read_user"],
    google: ["email", "profile", "openid"],
    huggingface: ["openid", "profile", "email"],
    kakao: ["account_email", "profile_image", "profile_nickname"],
    kick: ["user:read"],
    line: ["openid", "profile", "email"],
    linear: ["read"],
    linkedin: ["profile", "email", "openid"],
    microsoft: ["openid", "profile", "email", "User.Read", "offline_access"],
    naver: ["profile", "email"],
    notion: [],
    paybin: ["openid", "email", "profile"],
    paypal: [],
    polar: ["openid", "profile", "email"],
    railway: ["openid", "email", "profile"],
    reddit: ["identity"],
    roblox: ["openid", "profile"],
    salesforce: ["openid", "email", "profile"],
    slack: ["openid", "profile", "email"],
    spotify: ["user-read-email"],
    tiktok: ["user.info.profile"],
    twitch: ["user:read:email", "openid"],
    twitter: ["users.read", "tweet.read", "offline.access", "users.email"],
    vercel: [],
    vk: ["email", "phone"],
    wechat: ["snsapi_login"],
    zoom: [],
  };
  return scopes[id] ?? [];
}

export function socialDefaultScopeText(id: string): string {
  if (id === "tiktok" || id === "wechat") {
    return socialDefaultScopes(id).join(",");
  }
  return socialDefaultScopes(id).join(" ");
}
