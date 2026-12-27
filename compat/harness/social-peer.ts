import {
  createHash,
  createSign,
  generateKeyPairSync,
  randomBytes,
  verify as cryptoVerify,
  type KeyObject,
} from "node:crypto";
import type { IncomingMessage, ServerResponse } from "node:http";
import { createServer, type Server } from "node:https";
import type { Socket } from "node:net";
import {
  generateDeliveryCertificates,
  type DeliveryCertificates,
} from "./delivery-sink.js";
import {
  registerFixtureOrigin,
  splitPairingPath,
  unregisterFixtureOrigin,
} from "./fixture-origins.js";
import { withPairingId } from "./ownership.js";
import { pairingState } from "./pairing-state.js";
import { isRecord } from "./peer-common.js";
import {
  SOCIAL_APPID_PROVIDERS,
  SOCIAL_AUTHORIZE_PKCE,
  SOCIAL_BASIC_AUTH_PROVIDERS,
  SOCIAL_CLIENT_KEY_PROVIDERS,
  SOCIAL_PROVIDER_KEYS,
  socialDefaultScopeText,
  socialProfileFixture,
  type SocialProviderKey,
} from "./social-providers.js";

const SOCIAL_PREFIX = "/social";
const KEY_ID = "social-key-1";

export type SocialEndpointSet = {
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

export type SocialAuthorization = {
  provider: string;
  code: string;
  url: string;
  query: Record<string, string>;
  redirectUri: string;
  clientId: string;
  state: string;
  codeChallenge: string;
  codeChallengeMethod: string;
  scope: string;
};

export type SocialTokenRequest = {
  provider: string;
  method: string;
  path: string;
  headers: Record<string, string>;
  body: Record<string, string>;
  query: Record<string, string>;
};

export type SocialUserRequest = {
  provider: string;
  method: string;
  path: string;
  headers: Record<string, string>;
  body: Record<string, string>;
  query: Record<string, string>;
};

export type ProviderIdTokenInput = {
  audience?: string;
  sub?: string;
  email?: string;
  email_verified?: boolean;
  name?: string;
  picture?: string;
  hd?: string | null;
  nonce?: string;
  iat?: number;
  exp?: number;
};

export type SocialPeer = {
  url: string;
  caPath: string;
  caPem: string;
  endpoints(provider: string): SocialEndpointSet;
  authorizations: SocialAuthorization[];
  tokenRequests: SocialTokenRequest[];
  userRequests: SocialUserRequest[];
  readonly accessTokens: string[];
  readonly refreshTokens: string[];
  readonly issuedCodes: string[];
  reset(): void;
  authorizeFromUrl(provider: string, url: string): SocialAuthorization & {
    location: string;
  };
  issueAccessToken(provider: string): string;
  issueProviderIdToken(provider: string, input?: ProviderIdTokenInput): string;
  issueGoogleIdToken(input: {
    audience: string;
    sub?: string;
    email?: string;
    email_verified?: boolean;
    name?: string;
    picture?: string;
    hd?: string | null;
    nonce?: string;
    iat?: number;
    exp?: number;
  }): string;
  close(): Promise<void>;
};

type StoredCode = {
  provider: string;
  challenge: string;
  redirectUri: string;
  clientId: string;
  state: string;
  scope: string;
  used: boolean;
};

function base64Url(buffer: Buffer | string): string {
  return Buffer.from(buffer).toString("base64url");
}

function headerRecord(request: IncomingMessage): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [key, value] of Object.entries(request.headers)) {
    if (Array.isArray(value)) out[key.toLowerCase()] = value.join(", ");
    else if (typeof value === "string") out[key.toLowerCase()] = value;
  }
  return out;
}

function sendJson(
  response: ServerResponse,
  status: number,
  body: unknown,
  extraHeaders: Record<string, string> = {},
): void {
  response.writeHead(status, {
    "content-type": "application/json",
    ...extraHeaders,
  });
  response.end(JSON.stringify(body));
}

function readBody(request: IncomingMessage, limit = 65536): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    request.on("data", (chunk: Buffer) => {
      size += chunk.length;
      if (size > limit) {
        reject(new Error("request body too large"));
        request.destroy();
        return;
      }
      chunks.push(chunk);
    });
    request.on("end", () => resolve(Buffer.concat(chunks)));
    request.on("error", reject);
  });
}

function queryRecord(url: URL): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [key, value] of url.searchParams) out[key] = value;
  return out;
}

function parseForm(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [key, value] of new URLSearchParams(text)) out[key] = value;
  return out;
}

function parseBody(
  contentType: string,
  rawBody: string,
): Record<string, string> {
  if (contentType.toLowerCase().startsWith("application/json")) {
    try {
      const parsed: unknown = JSON.parse(rawBody);
      const out: Record<string, string> = {};
      if (isRecord(parsed)) {
        for (const [key, value] of Object.entries(parsed)) {
          if (typeof value === "string") out[key] = value;
        }
      }
      return out;
    } catch {
      return {};
    }
  }
  return parseForm(rawBody);
}

function basicAuthMatches(
  headers: Record<string, string>,
  clientId: string,
  clientSecret: string,
): boolean {
  const header = headers.authorization ?? "";
  const match = /^Basic +(.+)$/i.exec(header);
  if (!match) return false;
  let decoded = "";
  try {
    decoded = Buffer.from(match[1] ?? "", "base64").toString("utf8");
  } catch {
    return false;
  }
  const index = decoded.indexOf(":");
  if (index < 0) return false;
  const rawId = decoded.slice(0, index);
  const rawSecret = decoded.slice(index + 1);
  const decode = (value: string) =>
    new URLSearchParams(`v=${value}`).get("v") ?? "";
  return (
    decode(rawId) === clientId && decode(rawSecret) === clientSecret
  );
}

function defaultScopes(provider: string): string {
  return socialDefaultScopeText(provider);
}

export async function startSocialPeer(options: {
  clientId: string;
  clientSecret: string;
  clientKey?: string;
  googleHd?: string;
  cognitoRegion?: string;
  cognitoUserPoolId?: string;
  microsoftTenantId?: string;
  microsoftAuthority?: string;
}): Promise<SocialPeer> {
  const certificates: DeliveryCertificates =
    await generateDeliveryCertificates();
  const { publicKey, privateKey } = generateKeyPairSync("rsa", {
    modulusLength: 2048,
  });
  const publicJwk = publicKey.export({ format: "jwk" }) as {
    n: string;
    e: string;
  };
  const jwksValue = {
    keys: [
      {
        kty: "RSA",
        n: publicJwk.n,
        e: publicJwk.e,
        kid: KEY_ID,
        alg: "RS256",
        use: "sig",
      },
    ],
  };
  const clientKey = options.clientKey ?? "synthetic-tiktok-client-key";
  const googleHd = options.googleHd ?? "company.test";
  const cognitoRegion = options.cognitoRegion ?? "us-east-1";
  const cognitoUserPoolId =
    options.cognitoUserPoolId ?? "us-east-1_example";
  const microsoftTenantId =
    options.microsoftTenantId ?? "11111111-1111-1111-1111-111111111111";
  const microsoftAuthority =
    options.microsoftAuthority ?? "https://login.microsoftonline.com";

  const authorizations = pairingState((): SocialAuthorization[] => []);
  const tokenRequests = pairingState((): SocialTokenRequest[] => []);
  const userRequests = pairingState((): SocialUserRequest[] => []);
  const codes = pairingState(() => new Map<string, StoredCode>());
  const issuedCodes = pairingState((): string[] => []);
  const accessTokens = pairingState((): string[] => []);
  const refreshTokens = pairingState((): string[] => []);
  const tokenOwners = pairingState(() => new Map<string, string>());
  const refreshOwners = pairingState(() => new Map<string, string>());
  const sockets = new Set<Socket>();
  let origin = "";

  const signJwt = (claims: Record<string, unknown>): string => {
    const header = base64Url(
      JSON.stringify({ alg: "RS256", kid: KEY_ID, typ: "JWT" }),
    );
    const payload = base64Url(JSON.stringify(claims));
    const input = `${header}.${payload}`;
    const signer = createSign("RSA-SHA256");
    signer.update(input);
    signer.end();
    const signature = signer.sign(privateKey as KeyObject);
    return `${input}.${base64Url(signature)}`;
  };

  const issueAccessToken = (provider: string): string => {
    const token = `${provider}_access_${randomBytes(12).toString("hex")}`;
    accessTokens.push(token);
    tokenOwners.set(token, provider);
    return token;
  };

  const issueProviderIdToken = (
    provider: string,
    input: ProviderIdTokenInput = {},
  ): string => {
    const fixture = socialProfileFixture(provider as SocialProviderKey);
    const now = Math.floor(Date.now() / 1000);
    const base: Record<string, unknown> = {
      iat: input.iat ?? now,
      exp: input.exp ?? now + 3600,
      aud: input.audience ?? options.clientId,
      sub: input.sub ?? fixture.subject,
      email: input.email ?? fixture.email,
      email_verified: input.email_verified ?? fixture.emailVerified,
      name: input.name ?? fixture.name,
      picture: input.picture ?? fixture.image ?? undefined,
    };
    if (input.nonce !== undefined) base.nonce = input.nonce;
    if (provider === "google") {
      const claims: Record<string, unknown> = {
        ...base,
        iss: "https://accounts.google.com",
      };
      if (input.hd !== null) claims.hd = input.hd ?? googleHd;
      return signJwt(claims);
    }
    if (provider === "apple") {
      return signJwt({ ...base, iss: "https://appleid.apple.com" });
    }
    if (provider === "cognito") {
      return signJwt({
        ...base,
        iss: `https://cognito-idp.${cognitoRegion}.amazonaws.com/${cognitoUserPoolId}`,
      });
    }
    if (provider === "facebook") {
      return signJwt({ ...base, iss: "https://www.facebook.com" });
    }
    if (provider === "kakao") {
      return signJwt({
        ...base,
        iss: "https://kauth.kakao.com",
        nickname: input.name ?? fixture.name,
      });
    }
    if (provider === "line") {
      return signJwt({ ...base, iss: "https://access.line.me" });
    }
    if (provider === "microsoft") {
      return signJwt({
        ...base,
        iss: `${microsoftAuthority}/${microsoftTenantId}/v2.0`,
        sub: "microsoft-sub-123",
        oid: input.sub ?? fixture.subject,
        tid: microsoftTenantId,
        preferred_username: input.email ?? fixture.email,
      });
    }
    if (provider === "twitch") {
      return signJwt({
        ...base,
        iss: "https://id.twitch.tv/oauth2",
        preferred_username: input.name ?? fixture.name,
      });
    }
    if (provider === "paybin") {
      return signJwt({ ...base, iss: "https://idp.paybin.io" });
    }
    throw new Error(`Provider ${provider} does not support ID token issuance`);
  };

  const buildIdToken = (provider: string, clientId: string): string | null => {
    if (
      ![
        "google",
        "apple",
        "cognito",
        "microsoft",
        "twitch",
        "paybin",
      ].includes(provider)
    ) {
      return null;
    }
    return issueProviderIdToken(provider, { audience: clientId });
  };

  const issueGoogleIdToken = (input: {
    audience: string;
    sub?: string;
    email?: string;
    email_verified?: boolean;
    name?: string;
    picture?: string;
    hd?: string | null;
    nonce?: string;
    iat?: number;
    exp?: number;
  }): string => {
    const fixture = socialProfileFixture("google");
    const now = Math.floor(Date.now() / 1000);
    const claims: Record<string, unknown> = {
      iss: "https://accounts.google.com",
      aud: input.audience,
      sub: input.sub ?? fixture.subject,
      email: input.email ?? fixture.email,
      email_verified: input.email_verified ?? true,
      name: input.name ?? fixture.name,
      picture: input.picture ?? fixture.image,
      iat: input.iat ?? now,
      exp: input.exp ?? now + 3600,
    };
    if (input.hd !== null && input.hd !== undefined) claims.hd = input.hd;
    if (input.nonce !== undefined) claims.nonce = input.nonce;
    return signJwt(claims);
  };

  const endpoints = (provider: string): SocialEndpointSet => {
    const base = `${origin}${SOCIAL_PREFIX}/${provider}`;
    return {
      authorizeUrl: `${base}/authorize`,
      tokenUrl: `${base}/token`,
      userUrl: `${base}/user`,
      emailsUrl: `${base}/emails`,
      jwksUrl: `${base}/jwks`,
      verifyUrl: `${base}/verify`,
      photoUrl: `${base}/photo`,
      debugTokenUrl: `${base}/debug-token`,
      refreshUrl: `${base}/refresh`,
    };
  };

  const authorizeFromUrl = (
    provider: string,
    url: string,
  ): SocialAuthorization & { location: string } => {
    let parsed: URL;
    try {
      parsed = new URL(url);
    } catch {
      throw new Error(`${provider} authorize URL is malformed`);
    }
    const split = splitPairingPath(parsed.pathname);
    if (split.pairingId) parsed.pathname = split.pathname;
    const expected = endpoints(provider);
    const expectedUrl = new URL(expected.authorizeUrl);
    if (
      parsed.origin !== expectedUrl.origin ||
      parsed.pathname !== expectedUrl.pathname
    ) {
      throw new Error(
        `${provider} authorize URL must target the controlled peer (got ${parsed.origin}${parsed.pathname})`,
      );
    }
    const cleanUrl = parsed.toString();
    const query = queryRecord(parsed);
    const responseType = query.response_type ?? "";
    if (
      !(responseType === "code" ||
        (provider === "apple" && responseType === "code id_token"))
    ) {
      throw new Error(`${provider} authorize requires response_type=code`);
    }
    const clientParam = SOCIAL_CLIENT_KEY_PROVIDERS.has(provider)
      ? "client_key"
      : SOCIAL_APPID_PROVIDERS.has(provider)
        ? "appid"
        : "client_id";
    const expectedClient = SOCIAL_CLIENT_KEY_PROVIDERS.has(provider)
      ? clientKey
      : options.clientId;
    if (query[clientParam] !== expectedClient) {
      throw new Error(`${provider} authorize ${clientParam} mismatch`);
    }
    if (
      !query.redirect_uri ||
      !query.redirect_uri.endsWith(`/callback/${provider}`)
    ) {
      throw new Error(`${provider} authorize redirect_uri mismatch`);
    }
    if (!query.state) {
      throw new Error(`${provider} authorize requires state`);
    }
    if (SOCIAL_AUTHORIZE_PKCE.has(provider)) {
      if (query.code_challenge_method !== "S256") {
        throw new Error(`${provider} authorize requires PKCE S256`);
      }
      if (
        !query.code_challenge ||
        !/^[A-Za-z0-9_-]{43}$/.test(query.code_challenge)
      ) {
        throw new Error(
          `${provider} authorize requires a base64url SHA-256 challenge`,
        );
      }
    }
    const code = randomBytes(24).toString("hex");
    const authorization: SocialAuthorization = {
      provider,
      code,
      url: cleanUrl,
      query,
      redirectUri: query.redirect_uri,
      clientId: query[clientParam] ?? "",
      state: query.state,
      codeChallenge: query.code_challenge ?? "",
      codeChallengeMethod: query.code_challenge_method ?? "",
      scope: query.scope ?? "",
    };
    codes.set(code, {
      provider,
      challenge: query.code_challenge ?? "",
      redirectUri: query.redirect_uri,
      clientId: query[clientParam] ?? "",
      state: query.state,
      scope: query.scope ?? "",
      used: false,
    });
    issuedCodes.push(code);
    authorizations.push(authorization);
    const redirect = new URL(query.redirect_uri);
    redirect.searchParams.set("code", code);
    redirect.searchParams.set("state", query.state);
    return { ...authorization, location: redirect.toString() };
  };

  const profileResponse = (provider: string): Record<string, unknown> => {
    const fixture = socialProfileFixture(provider as SocialProviderKey);
    switch (provider) {
      case "github":
        return {
          login: "octocat",
          id: 583231,
          avatar_url: fixture.image,
          name: fixture.name,
          email: null,
          company: "Octo Corp",
          twitter_username: "octo_tw",
        };
      case "atlassian":
        return {
          account_id: fixture.subject,
          name: fixture.name,
          email: fixture.email,
          picture: fixture.image,
        };
      case "cloudflare":
        return {
          success: true,
          errors: [],
          result: {
            id: fixture.subject,
            email: fixture.email,
            first_name: "Cloud",
            last_name: "Flare",
          },
        };
      case "discord":
        return {
          id: fixture.subject,
          username: "discord_user",
          global_name: fixture.name,
          discriminator: "0",
          avatar: "avatarhash",
          email: fixture.email,
          verified: fixture.emailVerified,
        };
      case "dropbox":
        return {
          account_id: fixture.subject,
          name: { display_name: fixture.name },
          email: fixture.email,
          email_verified: fixture.emailVerified,
          profile_photo_url: fixture.image,
        };
      case "facebook":
        return {
          id: fixture.subject,
          name: fixture.name,
          email: fixture.email,
          email_verified: fixture.emailVerified,
          picture: {
            data: {
              url: fixture.image,
              width: 50,
              height: 50,
              is_silhouette: false,
            },
          },
        };
      case "figma":
        return {
          id: fixture.subject,
          handle: fixture.name,
          email: fixture.email,
          img_url: fixture.image,
        };
      case "gitlab":
        return {
          id: 123456,
          username: "gitlab_user",
          name: fixture.name,
          email: fixture.email,
          avatar_url: fixture.image,
          state: "active",
          email_verified: fixture.emailVerified,
        };
      case "huggingface":
        return {
          sub: fixture.subject,
          name: fixture.name,
          preferred_username: "hfuser",
          email: fixture.email,
          email_verified: fixture.emailVerified,
          picture: fixture.image,
        };
      case "kakao":
        return {
          id: 123456789,
          kakao_account: {
            name: fixture.name,
            email: fixture.email,
            is_email_valid: true,
            is_email_verified: true,
            profile: {
              nickname: fixture.name,
              profile_image_url: fixture.image,
            },
          },
        };
      case "kick":
        return {
          data: [
            {
              user_id: fixture.subject,
              name: fixture.name,
              email: fixture.email,
              profile_picture: fixture.image,
            },
          ],
        };
      case "line":
        return {
          sub: fixture.subject,
          name: fixture.name,
          email: fixture.email,
          picture: fixture.image,
        };
      case "linear":
        return {
          data: {
            viewer: {
              id: fixture.subject,
              name: fixture.name,
              email: fixture.email,
              avatarUrl: fixture.image,
              active: true,
              createdAt: "2026-01-01T00:00:00.000Z",
              updatedAt: "2026-01-01T00:00:00.000Z",
            },
          },
        };
      case "linkedin":
        return {
          sub: fixture.subject,
          name: fixture.name,
          email: fixture.email,
          email_verified: fixture.emailVerified,
          picture: fixture.image,
        };
      case "naver":
        return {
          resultcode: "00",
          message: "success",
          response: {
            id: fixture.subject,
            nickname: "NaverNick",
            name: fixture.name,
            email: fixture.email,
            profile_image: fixture.image,
          },
        };
      case "notion":
        return {
          bot: {
            owner: {
              user: {
                object: "user",
                id: fixture.subject,
                type: "person",
                name: fixture.name,
                avatar_url: fixture.image,
                person: { email: fixture.email },
              },
            },
          },
        };
      case "paypal":
        return {
          user_id: fixture.subject,
          name: fixture.name,
          email: fixture.email,
          email_verified: fixture.emailVerified,
          picture: fixture.image,
        };
      case "polar":
        return {
          id: fixture.subject,
          email: fixture.email,
          username: "polar_user",
          public_name: fixture.name,
          avatar_url: fixture.image,
          email_verified: fixture.emailVerified,
        };
      case "railway":
        return {
          sub: fixture.subject,
          email: fixture.email,
          name: fixture.name,
          picture: fixture.image,
        };
      case "reddit":
        return {
          id: fixture.subject,
          name: fixture.name,
          icon_img: `${fixture.image}?width=256`,
          has_verified_email: false,
          verified: false,
        };
      case "roblox":
        return {
          sub: fixture.subject,
          preferred_username: "roblox_user",
          nickname: fixture.name,
          name: fixture.name,
          picture: fixture.image,
        };
      case "salesforce":
        return {
          sub: fixture.subject,
          user_id: fixture.subject,
          organization_id: "org-1",
          email: fixture.email,
          email_verified: fixture.emailVerified,
          name: fixture.name,
          photos: { picture: fixture.image },
        };
      case "slack":
        return {
          ok: true,
          sub: fixture.subject,
          "https://slack.com/user_id": fixture.subject,
          email: fixture.email,
          email_verified: fixture.emailVerified,
          name: fixture.name,
          picture: fixture.image,
          "https://slack.com/user_image_512": fixture.image,
        };
      case "spotify":
        return {
          id: fixture.subject,
          display_name: fixture.name,
          email: fixture.email,
          images: [{ url: fixture.image }],
        };
      case "tiktok":
        return {
          data: {
            user: {
              open_id: fixture.subject,
              display_name: fixture.name,
              username: "tiktok_user",
              avatar_large_url: fixture.image,
            },
          },
        };
      case "twitter":
        return {
          data: {
            id: fixture.subject,
            name: fixture.name,
            username: "twitter_user",
            profile_image_url: fixture.image,
          },
        };
      case "vercel":
        return {
          sub: fixture.subject,
          name: fixture.name,
          preferred_username: "vercel_user",
          email: fixture.email,
          email_verified: fixture.emailVerified,
          picture: fixture.image,
        };
      case "vk":
        return {
          user: {
            user_id: fixture.subject,
            first_name: "VK",
            last_name: "User",
            email: fixture.email,
            avatar: fixture.image,
          },
        };
      case "wechat":
        return {
          openid: "wechat-openid-123",
          unionid: "wechat-unionid-123",
          nickname: fixture.name,
          headimgurl: fixture.image,
        };
      case "zoom":
        return {
          id: fixture.subject,
          display_name: fixture.name,
          email: fixture.email,
          pic_url: fixture.image,
          verified: 1,
        };
      default:
        return {};
    }
  };

  const tokenAuthOk = (
    provider: string,
    action: string,
    headers: Record<string, string>,
    body: Record<string, string>,
    query: Record<string, string>,
  ): boolean => {
    const isRefresh =
      action === "refresh" || body.grant_type === "refresh_token";
    if (SOCIAL_APPID_PROVIDERS.has(provider)) {
      if (provider === "wechat" && isRefresh) {
        return (
          query.appid === options.clientId &&
          !("secret" in query) &&
          query.grant_type === "refresh_token"
        );
      }
      return (
        query.appid === options.clientId &&
        query.secret === options.clientSecret
      );
    }
    if (SOCIAL_CLIENT_KEY_PROVIDERS.has(provider)) {
      return (
        body.client_key === clientKey &&
        body.client_secret === options.clientSecret
      );
    }
    if (SOCIAL_BASIC_AUTH_PROVIDERS.has(provider)) {
      if (provider === "notion" && isRefresh) {
        return (
          body.client_id === options.clientId &&
          body.client_secret === options.clientSecret
        );
      }
      if (provider === "cloudflare") {
        if (
          body.client_id === options.clientId &&
          !("client_secret" in body) &&
          !headers.authorization
        ) {
          return true;
        }
        if (
          body.client_id === options.clientId &&
          body.client_secret === options.clientSecret &&
          !headers.authorization
        ) {
          return true;
        }
      }
      return (
        !("client_secret" in body) &&
        basicAuthMatches(headers, options.clientId, options.clientSecret)
      );
    }
    if (
      ["cloudflare", "vercel", "cognito", "microsoft"].includes(provider)
    ) {
      if (
        body.client_id === options.clientId &&
        !("client_secret" in body) &&
        !headers.authorization
      ) {
        return true;
      }
      if (
        body.client_id === options.clientId &&
        body.client_secret === options.clientSecret
      ) {
        return true;
      }
      if (
        !("client_secret" in body) &&
        basicAuthMatches(headers, options.clientId, options.clientSecret)
      ) {
        return true;
      }
      return false;
    }
    return (
      body.client_id === options.clientId &&
      body.client_secret === options.clientSecret
    );
  };

  const handler = async (
    request: IncomingMessage,
    response: ServerResponse,
  ): Promise<void> => {
    const method = request.method ?? "GET";
    const parsed = new URL(request.url ?? "/", origin);
    const split = splitPairingPath(parsed.pathname);
    const path = split.pathname;
    const query = queryRecord(parsed);
    const prefix = `${SOCIAL_PREFIX}/`;
    if (!path.startsWith(prefix)) {
      request.resume();
      sendJson(response, 404, { message: "Not Found" });
      return;
    }
    const rest = path.slice(prefix.length);
    const slash = rest.indexOf("/");
    if (slash <= 0) {
      request.resume();
      sendJson(response, 404, { message: "Not Found" });
      return;
    }
    const provider = rest.slice(0, slash);
    const action = rest.slice(slash + 1);
    if (!(SOCIAL_PROVIDER_KEYS as readonly string[]).includes(provider)) {
      request.resume();
      sendJson(response, 404, { message: "Not Found" });
      return;
    }
    if (action === "jwks") {
      request.resume();
      sendJson(response, 200, jwksValue);
      return;
    }
    if (action === "authorize") {
      request.resume();
      sendJson(response, 200, { ok: true });
      return;
    }
    if (action === "token" || action === "refresh") {
      const rawBuffer = await readBody(request);
      const rawBody = rawBuffer.toString("utf8");
      const contentType = String(request.headers["content-type"] ?? "");
      const headers = headerRecord(request);
      const body =
        method === "GET" ? { ...query } : parseBody(contentType, rawBody);
      const tokenRequest: SocialTokenRequest = {
        provider,
        method,
        path,
        headers,
        body,
        query,
      };
      tokenRequests.push(tokenRequest);
      if (!tokenAuthOk(provider, action, headers, body, query)) {
        sendJson(response, 401, {
          error: "invalid_client",
          error_description: "client authentication failed",
        });
        return;
      }
      if (action === "refresh" || body.grant_type === "refresh_token") {
        const presented = body.refresh_token ?? "";
        if (refreshOwners.get(presented) !== provider) {
          sendJson(response, 400, { error: "invalid_grant" });
          return;
        }
        const accessToken = `${provider}_access_${randomBytes(12).toString("hex")}`;
        accessTokens.push(accessToken);
        tokenOwners.set(accessToken, provider);
        sendJson(response, 200, {
          token_type: "Bearer",
          access_token: accessToken,
          refresh_token: presented,
          expires_in: 3600,
          scope: defaultScopes(provider),
        });
        return;
      }
      const stored = codes.get(body.code ?? "");
      const verifier = body.code_verifier ?? "";
      const challenge = base64Url(
        createHash("sha256").update(verifier).digest(),
      );
      let valid =
        stored !== undefined &&
        !stored.used &&
        stored.provider === provider &&
        body.grant_type === "authorization_code" &&
        (provider === "wechat" || body.redirect_uri === stored.redirectUri);
      if (valid && stored && SOCIAL_AUTHORIZE_PKCE.has(provider)) {
        valid = challenge === stored.challenge;
      }
      if (!valid || !stored) {
        sendJson(response, 400, {
          error: "invalid_grant",
          error_description: "synthetic invalid grant",
        });
        return;
      }
      stored.used = true;
      const accessToken = `${provider}_access_${randomBytes(12).toString("hex")}`;
      const refreshToken = `${provider}_refresh_${randomBytes(12).toString("hex")}`;
      accessTokens.push(accessToken);
      refreshTokens.push(refreshToken);
      tokenOwners.set(accessToken, provider);
      refreshOwners.set(refreshToken, provider);
      const tokenPayload: Record<string, unknown> = {
        token_type: "Bearer",
        access_token: accessToken,
        refresh_token: refreshToken,
        expires_in: 3600,
        scope: stored.scope,
      };
      const idToken = buildIdToken(provider, options.clientId);
      if (idToken) tokenPayload.id_token = idToken;
      if (provider === "wechat") {
        tokenPayload.openid = "wechat-openid-123";
        tokenPayload.unionid = "wechat-unionid-123";
      }
      sendJson(response, 200, tokenPayload);
      return;
    }
    if (action === "verify") {
      const rawBuffer = await readBody(request);
      const rawBody = rawBuffer.toString("utf8");
      const contentType = String(request.headers["content-type"] ?? "");
      const headers = headerRecord(request);
      const body = parseBody(contentType, rawBody);
      userRequests.push({
        provider,
        method,
        path,
        headers,
        body,
        query,
      });
      const idToken = body.id_token ?? "";
      const parts = idToken.split(".");
      if (parts.length !== 3) {
        sendJson(response, 400, { error: "invalid_request" });
        return;
      }
      let header: Record<string, unknown>;
      let payload: Record<string, unknown>;
      try {
        header = JSON.parse(
          Buffer.from(parts[0] ?? "", "base64url").toString("utf8"),
        ) as Record<string, unknown>;
        payload = JSON.parse(
          Buffer.from(parts[1] ?? "", "base64url").toString("utf8"),
        ) as Record<string, unknown>;
      } catch {
        sendJson(response, 400, { error: "invalid_request" });
        return;
      }
      if (
        header.alg !== "RS256" ||
        !cryptoVerify(
          "RSA-SHA256",
          Buffer.from(`${parts[0]}.${parts[1]}`),
          publicKey,
          Buffer.from(parts[2] ?? "", "base64url"),
        )
      ) {
        sendJson(response, 400, { error: "invalid_request" });
        return;
      }
      const now = Math.floor(Date.now() / 1000);
      if (typeof payload.exp === "number" && payload.exp <= now) {
        sendJson(response, 400, { error: "invalid_request" });
        return;
      }
      if (payload.aud !== (body.client_id ?? options.clientId)) {
        sendJson(response, 400, { error: "invalid_request" });
        return;
      }
      if (body.nonce && payload.nonce && payload.nonce !== body.nonce) {
        sendJson(response, 400, { error: "invalid_request" });
        return;
      }
      sendJson(response, 200, payload);
      return;
    }
    if (action === "photo") {
      request.resume();
      userRequests.push({
        provider,
        method,
        path,
        headers: headerRecord(request),
        body: {},
        query,
      });
      const auth = String(request.headers.authorization ?? "");
      const token = auth.startsWith("Bearer ") ? auth.slice(7) : "";
      if (tokenOwners.get(token) !== provider) {
        sendJson(response, 401, { message: "Bad credentials" });
        return;
      }
      response.writeHead(200, { "content-type": "image/jpeg" });
      response.end(Buffer.from([0xff, 0xd8, 0xff, 0xd9]));
      return;
    }
    if (action === "debug-token") {
      request.resume();
      userRequests.push({
        provider,
        method,
        path,
        headers: headerRecord(request),
        body: {},
        query,
      });
      if (
        query.access_token !== `${options.clientId}|${options.clientSecret}`
      ) {
        sendJson(response, 400, { error: "invalid_token" });
        return;
      }
      const fixture = socialProfileFixture("facebook");
      const valid = tokenOwners.get(query.input_token ?? "") === "facebook";
      sendJson(response, 200, {
        data: {
          is_valid: valid,
          app_id: options.clientId,
          user_id: valid ? fixture.subject : "",
        },
      });
      return;
    }
    if (action === "user" || action === "emails") {
      const rawBuffer = await readBody(request);
      const rawBody = rawBuffer.toString("utf8");
      const contentType = String(request.headers["content-type"] ?? "");
      const headers = headerRecord(request);
      const body =
        method === "GET" ? { ...query } : parseBody(contentType, rawBody);
      userRequests.push({
        provider,
        method,
        path,
        headers,
        body,
        query,
      });
      let token = "";
      if (SOCIAL_APPID_PROVIDERS.has(provider)) {
        token = query.access_token ?? "";
      } else if (provider === "vk") {
        token = body.access_token ?? "";
      } else {
        const auth = headers.authorization ?? "";
        token = auth.startsWith("Bearer ") ? auth.slice(7) : "";
      }
      if (tokenOwners.get(token) !== provider) {
        sendJson(response, 401, { message: "Bad credentials" });
        return;
      }
      if (action === "emails") {
        const fixture = socialProfileFixture("github");
        sendJson(response, 200, [
          {
            email: fixture.email,
            primary: true,
            verified: fixture.emailVerified,
            visibility: "public",
          },
        ]);
        return;
      }
      if (provider === "facebook") {
        sendJson(response, 200, profileResponse(provider));
        return;
      }
      if (provider === "twitter") {
        const fields = query["user.fields"] ?? "";
        if (fields.includes("confirmed_email")) {
          const fixture = socialProfileFixture("twitter");
          sendJson(response, 200, {
            data: { confirmed_email: fixture.email },
          });
          return;
        }
      }
      sendJson(response, 200, profileResponse(provider));
      return;
    }
    request.resume();
    sendJson(response, 404, { message: "Not Found" });
  };

  const server: Server = createServer(
    {
      cert: certificates.serverCertPem,
      key: certificates.serverKeyPem,
      requestTimeout: 0,
      headersTimeout: 0,
      keepAliveTimeout: 0,
    },
    (request, response) => {
      let pairingId = "";
      try {
        pairingId = splitPairingPath(
          new URL(request.url ?? "/", "https://localhost").pathname,
        ).pairingId;
      } catch {
        pairingId = "";
      }
      Promise.resolve(
        withPairingId(pairingId, () => handler(request, response)),
      ).catch(() => {
        if (!response.headersSent) {
          sendJson(response, 500, { message: "synthetic peer failure" });
        } else {
          response.destroy();
        }
      });
    },
  );
  server.on("connection", (socket) => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
  });
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve());
  });
  const address = server.address();
  if (!address || typeof address === "string") {
    server.close();
    await certificates.close();
    throw new Error("social peer did not bind to a TCP port");
  }
  origin = `https://127.0.0.1:${address.port}`;
  registerFixtureOrigin(origin);

  return {
    url: origin,
    caPath: certificates.caPath,
    caPem: certificates.caPem,
    endpoints,
    authorizations,
    tokenRequests,
    userRequests,
    get accessTokens() {
      return accessTokens;
    },
    get refreshTokens() {
      return refreshTokens;
    },
    get issuedCodes() {
      return issuedCodes;
    },
    reset() {
      authorizations.length = 0;
      tokenRequests.length = 0;
      userRequests.length = 0;
      codes.clear();
      issuedCodes.length = 0;
      accessTokens.length = 0;
      refreshTokens.length = 0;
      tokenOwners.clear();
      refreshOwners.clear();
    },
    authorizeFromUrl,
    issueAccessToken,
    issueProviderIdToken,
    issueGoogleIdToken,
    async close() {
      unregisterFixtureOrigin(origin);
      for (const socket of sockets) {
        try {
          socket.destroy();
        } catch {
          // Already closed.
        }
      }
      sockets.clear();
      await new Promise<void>((resolveClose) => {
        server.close(() => resolveClose());
        server.closeAllConnections();
      });
      await certificates.close();
    },
  };
}
