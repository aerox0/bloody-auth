import {
  createHash,
  createSign,
  createVerify,
  generateKeyPairSync,
  randomBytes,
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
  prefixFixturePath,
  registerFixtureOrigin,
  splitPairingPath,
  unregisterFixtureOrigin,
} from "./fixture-origins.js";
import { withPairingId } from "./ownership.js";
import { pairingState } from "./pairing-state.js";
import { isRecord } from "./peer-common.js";

const GENERIC_PREFIX = "/generic";
const KEY_ID = "generic-oauth-key-1";

export const GENERIC_OAUTH_PRESET_NAMES = [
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
] as const;

export type GenericOAuthPresetName = (typeof GENERIC_OAUTH_PRESET_NAMES)[number];

export type GenericOAuthEndpointSet = {
  discoveryUrl: string;
  authorizeUrl: string;
  tokenUrl: string;
  userInfoUrl: string;
  jwksUrl: string;
  endSessionUrl: string;
};

export type GenericOAuthProviderConfig = {
  preset?: GenericOAuthPresetName;
  clientId?: string;
  clientSecret?: string;
  clientAuth?: "auto" | "basic" | "post" | "none" | "private_key_jwt";
  issueIdToken?: boolean;
  staticClientAssertion?: string;
};

export type GenericOAuthProviderBehavior = {
  discoveryUp: boolean;
  discoveryStatus: number;
  requireDiscoveryHeader?: { name: string; value: string };
  sameOriginRedirect: boolean;
  crossOriginRedirect: boolean;
  malformedJwksUri: boolean;
  jwksAltOrigin: boolean;
  missingAuthorizationEndpoint: boolean;
  missingTokenEndpoint: boolean;
  omitJwksUri: boolean;
  omitIssuer: boolean;
  issuerOverride?: string;
  signingAlgs: string[];
  omitEndSessionEndpoint: boolean;
  endSessionEndpointOverride?: string;
  tokenStatus: number;
  tokenError?: string;
  tokenRedirect: boolean;
  tokenMissingAccessToken: boolean;
  omitExpiresIn: boolean;
  includeRefreshToken: boolean;
  refreshBehavior: "success" | "error" | "status400" | "redirect" | "missing_access";
  refreshIdToken?: string;
  userInfoStatus: number;
  userInfoError: boolean;
  idTokenMode:
    | "valid"
    | "wrongKey"
    | "wrongIssuer"
    | "wrongAudience"
    | "missingNonce"
    | "wrongNonce"
    | "omitEmail"
    | "stringFalseVerified";
  omitIdToken: boolean;
  profileOverride?: Record<string, unknown>;
  /** hubspot custom userinfo can use signed_access_token.userId instead of user_id. */
  hubspotSignedUserId?: boolean;
};

export type GenericOAuthAuthorization = {
  providerId: string;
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

export type GenericOAuthRequestRecord = {
  providerId: string;
  method: string;
  path: string;
  url: string;
  host: string;
  headers: Record<string, string>;
  body: Record<string, string>;
  query: Record<string, string>;
};

export type GenericOAuthPeer = {
  url: string;
  altUrl: string;
  caPath: string;
  caPem: string;
  clientAssertionPrivateJwk: Record<string, unknown>;
  clientAssertionKid: string;
  endpoints(providerId: string): GenericOAuthEndpointSet;
  authorizations: GenericOAuthAuthorization[];
  tokenRequests: GenericOAuthRequestRecord[];
  userInfoRequests: GenericOAuthRequestRecord[];
  discoveryRequests: GenericOAuthRequestRecord[];
  jwksRequests: GenericOAuthRequestRecord[];
  logoutRequests: GenericOAuthRequestRecord[];
  readonly accessTokens: string[];
  readonly refreshTokens: string[];
  readonly issuedCodes: string[];
  discoveryFetchCount(providerId: string): number;
  behavior(providerId: string): GenericOAuthProviderBehavior;
  setBehavior(
    providerId: string,
    patch: {
      [K in keyof GenericOAuthProviderBehavior]?:
        | GenericOAuthProviderBehavior[K]
        | undefined;
    },
  ): void;
  resetBehaviors(): void;
  reset(): void;
  authorizeFromUrl(
    providerId: string,
    url: string,
  ): GenericOAuthAuthorization & { location: string };
  issueIdToken(
    providerId: string,
    nonce?: string,
    overrides?: Record<string, unknown>,
  ): string;
  close(): Promise<void>;
};

type StoredCode = {
  providerId: string;
  challenge: string;
  redirectUri: string;
  clientId: string;
  state: string;
  scope: string;
  nonce: string;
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
  return decode(rawId) === clientId && decode(rawSecret) === clientSecret;
}

export function genericOAuthFixture(
  providerId: string,
  preset?: string,
): {
  subject: string;
  email: string;
  name: string;
  image: string;
  emailVerified: boolean;
  expectedImage: string | null;
} {
  const subject = `${providerId}-subject`;
  const email = `${providerId}@generic.example.test`;
  const name = preset === "hubspot" ? email : `${providerId} User`;
  const image = `https://avatars.example.test/${providerId}`;
  const falseVerified =
    preset === "gumroad" ||
    preset === "hubspot" ||
    preset === "line" ||
    preset === "yandex";
  const expectedImage =
    preset === "hubspot"
      ? null
      : preset === "yandex"
        ? `https://avatars.yandex.net/get-yapic/avatar-${subject}/islands-200`
        : image;
  return {
    subject,
    email,
    name,
    image,
    emailVerified: !falseVerified,
    expectedImage,
  };
}

function defaultBehavior(): GenericOAuthProviderBehavior {
  return {
    discoveryUp: true,
    discoveryStatus: 200,
    sameOriginRedirect: false,
    crossOriginRedirect: false,
    malformedJwksUri: false,
    jwksAltOrigin: false,
    missingAuthorizationEndpoint: false,
    missingTokenEndpoint: false,
    omitJwksUri: false,
    omitIssuer: false,
    signingAlgs: ["RS256"],
    omitEndSessionEndpoint: false,
    tokenStatus: 200,
    tokenRedirect: false,
    tokenMissingAccessToken: false,
    omitExpiresIn: false,
    includeRefreshToken: true,
    refreshBehavior: "success",
    userInfoStatus: 200,
    userInfoError: false,
    idTokenMode: "valid",
    omitIdToken: false,
  };
}

export async function startGenericOAuthPeer(options: {
  clientId: string;
  clientSecret: string;
  providers?: Record<string, GenericOAuthProviderConfig>;
  behaviors?: Record<string, Partial<GenericOAuthProviderBehavior>>;
}): Promise<GenericOAuthPeer> {
  const certificates: DeliveryCertificates = await generateDeliveryCertificates();
  const { publicKey, privateKey } = generateKeyPairSync("rsa", {
    modulusLength: 2048,
  });
  const wrongPair = generateKeyPairSync("rsa", { modulusLength: 2048 });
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
  const clientAssertionPair = generateKeyPairSync("rsa", {
    modulusLength: 2048,
  });
  const clientAssertionPublicKey = clientAssertionPair.publicKey;
  const clientAssertionPrivateJwk = clientAssertionPair.privateKey.export({
    format: "jwk",
  }) as Record<string, unknown>;
  const clientAssertionKid = "client-assertion-key-1";

  const providerConfigs = options.providers ?? {};
  const behaviors = pairingState(() => {
    const map = new Map<string, GenericOAuthProviderBehavior>();
    for (const [providerId, patch] of Object.entries(options.behaviors ?? {})) {
      map.set(providerId, { ...defaultBehavior(), ...patch });
    }
    return map;
  });
  const authorizations = pairingState((): GenericOAuthAuthorization[] => []);
  const tokenRequests = pairingState((): GenericOAuthRequestRecord[] => []);
  const userInfoRequests = pairingState((): GenericOAuthRequestRecord[] => []);
  const discoveryRequests = pairingState((): GenericOAuthRequestRecord[] => []);
  const jwksRequests = pairingState((): GenericOAuthRequestRecord[] => []);
  const logoutRequests = pairingState((): GenericOAuthRequestRecord[] => []);
  const codes = pairingState(() => new Map<string, StoredCode>());
  const issuedCodes = pairingState((): string[] => []);
  const accessTokens = pairingState((): string[] => []);
  const refreshTokens = pairingState((): string[] => []);
  const tokenOwners = pairingState(() => new Map<string, string>());
  const refreshOwners = pairingState(() => new Map<string, string>());
  const refreshScopes = pairingState(() => new Map<string, string>());
  const discoveryFetches = pairingState(() => new Map<string, number>());
  const sockets = new Set<Socket>();
  let origin = "";
  let altOrigin = "";
  let port = 0;

  const providerConfig = (providerId: string): GenericOAuthProviderConfig =>
    providerConfigs[providerId] ?? {};
  const providerPreset = (providerId: string): GenericOAuthPresetName | undefined =>
    providerConfig(providerId).preset;
  const expectedClientId = (providerId: string): string =>
    providerConfig(providerId).clientId ?? options.clientId;
  const expectedClientSecret = (providerId: string): string | undefined =>
    providerConfig(providerId).clientSecret ??
    (providerConfig(providerId).clientAuth === "none" ||
    providerConfig(providerId).clientAuth === "private_key_jwt"
      ? undefined
      : options.clientSecret);

  const behavior = (providerId: string): GenericOAuthProviderBehavior => {
    const existing = behaviors.get(providerId);
    if (existing) return existing;
    const created = defaultBehavior();
    behaviors.set(providerId, created);
    return created;
  };

  const signJwt = (
    claims: Record<string, unknown>,
    key: KeyObject = privateKey,
  ): string => {
    const header = base64Url(
      JSON.stringify({ alg: "RS256", kid: KEY_ID, typ: "JWT" }),
    );
    const payload = base64Url(JSON.stringify(claims));
    const input = `${header}.${payload}`;
    const signer = createSign("RSA-SHA256");
    signer.update(input);
    signer.end();
    const signature = signer.sign(key as KeyObject);
    return `${input}.${base64Url(signature)}`;
  };

  const issueAccessToken = (providerId: string): string => {
    const token = `${providerId}_access_${randomBytes(12).toString("hex")}`;
    accessTokens.push(token);
    tokenOwners.set(token, providerId);
    return token;
  };

  const issueRefreshToken = (providerId: string, scope: string): string => {
    const token = `${providerId}_refresh_${randomBytes(12).toString("hex")}`;
    refreshTokens.push(token);
    refreshOwners.set(token, providerId);
    refreshScopes.set(token, scope);
    return token;
  };

  const issueIdToken = (
    providerId: string,
    nonce?: string,
    overrides: Record<string, unknown> = {},
  ): string => {
    const preset = providerPreset(providerId);
    const fixture = genericOAuthFixture(providerId, preset);
    const cfg = behavior(providerId);
    const now = Math.floor(Date.now() / 1000);
    const issuerBase = `${origin}${GENERIC_PREFIX}/${providerId}`;
    const claims: Record<string, unknown> = {
      iss: cfg.issuerOverride ?? issuerBase,
      aud: expectedClientId(providerId),
      sub: fixture.subject,
      email: fixture.email,
      email_verified: fixture.emailVerified,
      name: fixture.name,
      picture: fixture.image,
      iat: now,
      exp: now + 3600,
      ...overrides,
    };
    if (preset === "microsoftEntraId") {
      claims.oid = fixture.subject;
      claims.tid = "11111111-1111-1111-1111-111111111111";
    }
    if (nonce !== undefined) claims.nonce = nonce;
    if (cfg.idTokenMode === "wrongIssuer") {
      claims.iss = "https://wrong-issuer.example.test";
    } else if (cfg.idTokenMode === "wrongAudience") {
      claims.aud = "wrong-client";
    } else if (cfg.idTokenMode === "missingNonce") {
      delete claims.nonce;
    } else if (cfg.idTokenMode === "wrongNonce") {
      claims.nonce = "wrong-nonce";
    } else if (cfg.idTokenMode === "omitEmail") {
      delete claims.email;
    } else if (cfg.idTokenMode === "stringFalseVerified") {
      claims.email_verified = "false";
    }
    if (cfg.profileOverride) {
      for (const [key, value] of Object.entries(cfg.profileOverride)) {
        if (key === "email_verified" || key === "emailVerified") {
          claims.email_verified = value;
        } else if (key === "sub" || key === "email" || key === "name") {
          claims[key] = value;
        } else if (key === "picture" || key === "image") {
          claims.picture = value;
        }
      }
    }
    const key = cfg.idTokenMode === "wrongKey" ? wrongPair.privateKey : privateKey;
    return signJwt(claims, key);
  };

  const endpoints = (providerId: string): GenericOAuthEndpointSet => {
    const base = `${origin}${GENERIC_PREFIX}/${providerId}`;
    const preset = providerPreset(providerId);
    const userPath =
      preset === "hubspot"
        ? "access-tokens"
        : preset === "yandex"
          ? "info"
          : "userinfo";
    return {
      discoveryUrl: `${base}/.well-known/openid-configuration`,
      authorizeUrl: `${base}/authorize`,
      tokenUrl: `${base}/token`,
      userInfoUrl: `${base}/${userPath}`,
      jwksUrl: `${base}/jwks`,
      endSessionUrl: `${base}/logout`,
    };
  };

  const authorizeFromUrl = (
    providerId: string,
    url: string,
  ): GenericOAuthAuthorization & { location: string } => {
    let parsed: URL;
    try {
      parsed = new URL(url);
    } catch {
      throw new Error(`${providerId} authorize URL is malformed`);
    }
    const split = splitPairingPath(parsed.pathname);
    if (split.pairingId) parsed.pathname = split.pathname;
    const expected = endpoints(providerId);
    const expectedUrl = new URL(expected.authorizeUrl);
    if (
      parsed.origin !== expectedUrl.origin ||
      parsed.pathname !== expectedUrl.pathname
    ) {
      throw new Error(
        `${providerId} authorize URL must target the controlled peer (got ${parsed.origin}${parsed.pathname})`,
      );
    }
    const cleanUrl = parsed.toString();
    const query = queryRecord(parsed);
    const expectedId = expectedClientId(providerId);
    if (query.client_id !== expectedId) {
      throw new Error(`${providerId} authorize client_id mismatch`);
    }
    if (!query.state) {
      throw new Error(`${providerId} authorize requires state`);
    }
    if (!query.redirect_uri || !query.redirect_uri.includes(`/callback/${providerId}`)) {
      throw new Error(`${providerId} authorize redirect_uri mismatch`);
    }
    if (query.code_challenge !== undefined) {
      if (query.code_challenge_method !== "S256") {
        throw new Error(`${providerId} authorize requires PKCE S256`);
      }
      if (!/^[A-Za-z0-9_-]{43}$/.test(query.code_challenge)) {
        throw new Error(
          `${providerId} authorize requires a base64url SHA-256 challenge`,
        );
      }
    }
    const code = randomBytes(24).toString("hex");
    const authorization: GenericOAuthAuthorization = {
      providerId,
      code,
      url: cleanUrl,
      query,
      redirectUri: query.redirect_uri,
      clientId: query.client_id ?? "",
      state: query.state,
      codeChallenge: query.code_challenge ?? "",
      codeChallengeMethod: query.code_challenge_method ?? "",
      scope: query.scope ?? "",
    };
    codes.set(code, {
      providerId,
      challenge: query.code_challenge ?? "",
      redirectUri: query.redirect_uri,
      clientId: query.client_id ?? "",
      state: query.state,
      scope: query.scope ?? "",
      nonce: query.nonce ?? "",
      used: false,
    });
    issuedCodes.push(code);
    authorizations.push(authorization);
    const redirect = new URL(query.redirect_uri);
    redirect.searchParams.set("code", code);
    redirect.searchParams.set("state", query.state);
    return { ...authorization, location: redirect.toString() };
  };

  const defaultProfile = (providerId: string): Record<string, unknown> => {
    const preset = providerPreset(providerId);
    const fixture = genericOAuthFixture(providerId, preset);
    const cfg = behavior(providerId);
    const base: Record<string, unknown> = {
      sub: fixture.subject,
      id: fixture.subject,
      email: fixture.email,
      email_verified: fixture.emailVerified,
      name: fixture.name,
      picture: fixture.image,
    };
    if (preset === "gumroad") {
      return {
        success: true,
        user: {
          user_id: fixture.subject,
          name: fixture.name,
          email: fixture.email,
          profile_url: fixture.image,
        },
      };
    }
    if (preset === "hubspot") {
      const body: Record<string, unknown> = {
        user: fixture.email,
        user_id: cfg.hubspotSignedUserId ? undefined : fixture.subject,
        hub_domain: "example.hubspot.test",
        hub_id: "1",
      };
      if (cfg.hubspotSignedUserId) {
        body.signed_access_token = { userId: fixture.subject };
      }
      return body;
    }
    if (preset === "line") {
      return {
        sub: fixture.subject,
        name: fixture.name,
        email: fixture.email,
        picture: fixture.image,
      };
    }
    if (preset === "microsoftEntraId") {
      return {
        sub: fixture.subject,
        email: fixture.email,
        email_verified: fixture.emailVerified,
        name: fixture.name,
        picture: fixture.image,
      };
    }
    if (preset === "slack") {
      return {
        ok: true,
        sub: fixture.subject,
        "https://slack.com/user_id": fixture.subject,
        email: fixture.email,
        email_verified: fixture.emailVerified,
        name: fixture.name,
        picture: fixture.image,
      };
    }
    if (preset === "patreon") {
      return {
        data: {
          id: fixture.subject,
          attributes: {
            full_name: fixture.name,
            email: fixture.email,
            image_url: fixture.image,
            is_email_verified: fixture.emailVerified,
          },
        },
      };
    }
    if (preset === "yandex") {
      return {
        login: `${providerId}_login`,
        id: fixture.subject,
        client_id: expectedClientId(providerId),
        psuid: "psuid",
        emails: [fixture.email],
        default_email: fixture.email,
        default_avatar_id: `avatar-${fixture.subject}`,
        is_avatar_empty: false,
        display_name: fixture.name,
        real_name: fixture.name,
        first_name: fixture.name,
      };
    }
    if (cfg.profileOverride) {
      const override = cfg.profileOverride;
      const merged: Record<string, unknown> = { ...base };
      for (const [key, value] of Object.entries(override)) {
        if (key === "emailVerified") {
          merged.email_verified = value;
        } else if (key === "email_verified") {
          merged.email_verified = value;
          merged.emailVerified = value;
        } else {
          merged[key] = value;
        }
      }
      return merged;
    }
    return base;
  };

  const tokenAuthOk = (
    providerId: string,
    headers: Record<string, string>,
    body: Record<string, string>,
    tokenUrl: string,
  ): boolean => {
    const cfg = providerConfig(providerId);
    const expectedId = expectedClientId(providerId);
    const expectedSecret = expectedClientSecret(providerId);
    const mode = cfg.clientAuth ?? "auto";
    const hasBasic = (headers.authorization ?? "").startsWith("Basic ");
    const hasAssertion = typeof body.client_assertion === "string" && body.client_assertion.length > 0;
    if (mode === "basic") {
      return (
        hasBasic &&
        basicAuthMatches(headers, expectedId, expectedSecret ?? "") &&
        body.client_secret === undefined
      );
    }
    if (mode === "post") {
      return (
        !hasBasic &&
        body.client_id === expectedId &&
        expectedSecret !== undefined &&
        body.client_secret === expectedSecret
      );
    }
    if (mode === "none") {
      return (
        !hasBasic &&
        !hasAssertion &&
        body.client_id === expectedId &&
        body.client_secret === undefined
      );
    }
    if (mode === "private_key_jwt") {
      if (!hasAssertion) return false;
      if (
        typeof cfg.staticClientAssertion === "string" &&
        body.client_assertion === cfg.staticClientAssertion
      ) {
        return (
          !hasBasic &&
          body.client_id === expectedId &&
          body.client_secret === undefined &&
          body.client_assertion_type ===
            "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
        );
      }
      return verifyClientAssertion(
        body.client_assertion ?? "",
        expectedId,
        tokenUrl,
        body.client_assertion_type ?? "",
      ) && !hasBasic && body.client_secret === undefined && body.client_id === expectedId;
    }
    // auto
    if (hasBasic) {
      return (
        expectedSecret !== undefined &&
        basicAuthMatches(headers, expectedId, expectedSecret) &&
        body.client_secret === undefined
      );
    }
    if (hasAssertion) {
      return (
        body.client_secret === undefined &&
        body.client_id === expectedId &&
        (body.client_assertion_type ===
          "urn:ietf:params:oauth:client-assertion-type:jwt-bearer") &&
        (verifyClientAssertion(
          body.client_assertion ?? "",
          expectedId,
          tokenUrl,
          body.client_assertion_type ?? "",
        ) ||
          (typeof cfg.staticClientAssertion === "string" &&
            body.client_assertion === cfg.staticClientAssertion))
      );
    }
    if (body.client_id !== expectedId) return false;
    if (expectedSecret === undefined) {
      return body.client_secret === undefined;
    }
    return body.client_secret === expectedSecret;
  };

  const verifyClientAssertion = (
    assertion: string,
    clientId: string,
    tokenUrl: string,
    assertionType: string,
  ): boolean => {
    if (
      assertionType !==
      "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
    ) {
      return false;
    }
    const parts = assertion.split(".");
    if (parts.length !== 3) return false;
    try {
      const header = JSON.parse(
        Buffer.from(parts[0] ?? "", "base64url").toString("utf8"),
      ) as Record<string, unknown>;
      const payload = JSON.parse(
        Buffer.from(parts[1] ?? "", "base64url").toString("utf8"),
      ) as Record<string, unknown>;
      if (header.alg !== "RS256") return false;
      const verifier = createVerify("RSA-SHA256");
      verifier.update(`${parts[0]}.${parts[1]}`);
      verifier.end();
      const ok = verifier.verify(
        clientAssertionPublicKey,
        Buffer.from(parts[2] ?? "", "base64url"),
      );
      if (!ok) return false;
      const now = Math.floor(Date.now() / 1000);
      if (payload.iss !== clientId || payload.sub !== clientId) return false;
      if (payload.aud !== tokenUrl) return false;
      if (typeof payload.exp !== "number" || payload.exp <= now - 60) return false;
      if (typeof payload.iat !== "number" || payload.iat > now + 60) return false;
      if (typeof payload.jti !== "string" || payload.jti.length === 0) return false;
      return true;
    } catch {
      return false;
    }
  };

  const markLocalUrl = (url: string, pairingId: string): string => {
    if (!pairingId) return url;
    if (!url.startsWith(origin) && !url.startsWith(altOrigin)) return url;
    const marked = new URL(url);
    marked.pathname = prefixFixturePath(marked.pathname, pairingId);
    return marked.toString();
  };

  const handler = async (
    request: IncomingMessage,
    response: ServerResponse,
  ): Promise<void> => {
    const method = request.method ?? "GET";
    const requestHost = String(request.headers.host ?? `127.0.0.1:${port}`);
    const reqOrigin = `https://${requestHost}`;
    const parsed = new URL(request.url ?? "/", reqOrigin);
    const requestHref = parsed.href;
    const split = splitPairingPath(parsed.pathname);
    const path = split.pathname;
    const pairingId = split.pairingId;
    const query = queryRecord(parsed);
    const prefix = `${GENERIC_PREFIX}/`;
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
    const providerId = rest.slice(0, slash);
    const action = rest.slice(slash + 1);
    const headers = headerRecord(request);
    const cfg = behavior(providerId);
    const gateOk = (): boolean => {
      if (!cfg.requireDiscoveryHeader) return true;
      if (!requestHost.startsWith("127.0.0.1")) return true;
      const wanted = cfg.requireDiscoveryHeader;
      return headers[wanted.name.toLowerCase()] === wanted.value;
    };

    if (action === "authorize") {
      request.resume();
      sendJson(response, 200, { ok: true });
      return;
    }
    if (action === ".well-known/openid-configuration" || action === "discovery-final") {
      request.resume();
      discoveryRequests.push({
        providerId,
        method,
        path,
        url: requestHref,
        host: requestHost,
        headers,
        body: {},
        query,
      });
      discoveryFetches.set(providerId, (discoveryFetches.get(providerId) ?? 0) + 1);
      if (!gateOk()) {
        sendJson(response, 401, { message: "Missing gate header" });
        return;
      }
      if (cfg.sameOriginRedirect && action === ".well-known/openid-configuration") {
        response.writeHead(302, {
          location: markLocalUrl(
            `${reqOrigin}${GENERIC_PREFIX}/${providerId}/discovery-final`,
            pairingId,
          ),
        });
        response.end();
        return;
      }
      if (cfg.crossOriginRedirect && action === ".well-known/openid-configuration") {
        response.writeHead(302, {
          location: markLocalUrl(
            `${altOrigin}${GENERIC_PREFIX}/${providerId}/discovery-final`,
            pairingId,
          ),
        });
        response.end();
        return;
      }
      if (!cfg.discoveryUp) {
        sendJson(response, cfg.discoveryStatus >= 400 ? cfg.discoveryStatus : 503, {
          message: "Discovery unavailable",
        });
        return;
      }
      if (cfg.discoveryStatus < 200 || cfg.discoveryStatus >= 300) {
        sendJson(response, cfg.discoveryStatus, { message: "Discovery failure" });
        return;
      }
      const doc: Record<string, unknown> = {};
      if (!cfg.omitIssuer) {
        doc.issuer = cfg.issuerOverride ?? `${reqOrigin}${GENERIC_PREFIX}/${providerId}`;
      }
      if (!cfg.missingAuthorizationEndpoint) {
        doc.authorization_endpoint = `${reqOrigin}${GENERIC_PREFIX}/${providerId}/authorize`;
      }
      if (!cfg.missingTokenEndpoint) {
        doc.token_endpoint = markLocalUrl(
          `${reqOrigin}${GENERIC_PREFIX}/${providerId}/token`,
          pairingId,
        );
      }
      doc.userinfo_endpoint = markLocalUrl(
        `${reqOrigin}${GENERIC_PREFIX}/${providerId}/userinfo`,
        pairingId,
      );
      if (!cfg.omitEndSessionEndpoint) {
        doc.end_session_endpoint =
          cfg.endSessionEndpointOverride ??
          `${reqOrigin}${GENERIC_PREFIX}/${providerId}/logout`;
      }
      if (!cfg.omitJwksUri) {
        doc.jwks_uri = cfg.malformedJwksUri
          ? "http://[malformed"
          : markLocalUrl(
              cfg.jwksAltOrigin
                ? `${altOrigin}${GENERIC_PREFIX}/${providerId}/jwks`
                : `${reqOrigin}${GENERIC_PREFIX}/${providerId}/jwks`,
              pairingId,
            );
      }
      if (cfg.signingAlgs.length > 0) {
        doc.id_token_signing_alg_values_supported = cfg.signingAlgs;
      }
      sendJson(response, 200, doc);
      return;
    }
    if (action === "jwks") {
      request.resume();
      jwksRequests.push({
        providerId,
        method,
        path,
        url: requestHref,
        host: requestHost,
        headers,
        body: {},
        query,
      });
      if (!gateOk()) {
        sendJson(response, 401, { message: "Missing gate header" });
        return;
      }
      sendJson(response, 200, jwksValue);
      return;
    }
    if (action === "logout") {
      request.resume();
      logoutRequests.push({
        providerId,
        method,
        path,
        url: requestHref,
        host: requestHost,
        headers,
        body: {},
        query,
      });
      sendJson(response, 200, { ok: true });
      return;
    }
    if (action === "token") {
      const rawBuffer = await readBody(request);
      const rawBody = rawBuffer.toString("utf8");
      const contentType = String(request.headers["content-type"] ?? "");
      const body =
        method === "GET" ? { ...query } : parseBody(contentType, rawBody);
      const tokenRequest: GenericOAuthRequestRecord = {
        providerId,
        method,
        path,
        url: requestHref,
        host: requestHost,
        headers,
        body,
        query,
      };
      tokenRequests.push(tokenRequest);
      if (cfg.tokenRedirect) {
        response.writeHead(302, { location: "https://redirect.example.test/token" });
        response.end();
        return;
      }
      if (cfg.tokenStatus < 200 || cfg.tokenStatus >= 300) {
        sendJson(response, cfg.tokenStatus, {
          error: cfg.tokenError ?? "invalid_client",
          error_description: "synthetic token failure",
        });
        return;
      }
      const tokenUrl = markLocalUrl(
        `${reqOrigin}${GENERIC_PREFIX}/${providerId}/token`,
        pairingId,
      );
      if (!tokenAuthOk(providerId, headers, body, tokenUrl)) {
        sendJson(response, 401, {
          error: "invalid_client",
          error_description: "client authentication failed",
        });
        return;
      }
      if (body.grant_type === "refresh_token") {
        const presented = body.refresh_token ?? "";
        if (cfg.refreshBehavior === "redirect") {
          response.writeHead(302, {
            location: "https://redirect.example.test/refresh",
          });
          response.end();
          return;
        }
        if (cfg.refreshBehavior === "status400" || cfg.refreshBehavior === "error") {
          sendJson(response, 400, {
            error: "invalid_grant",
            error_description: "synthetic refresh failure",
          });
          return;
        }
        if (refreshOwners.get(presented) !== providerId) {
          sendJson(response, 400, { error: "invalid_grant" });
          return;
        }
        const accessToken = issueAccessToken(providerId);
        const scope = refreshScopes.get(presented) ?? "";
        const payload: Record<string, unknown> = {
          token_type: "Bearer",
          access_token: cfg.refreshBehavior === "missing_access" ? undefined : accessToken,
          refresh_token: presented,
          scope,
        };
        if (!cfg.omitExpiresIn) payload.expires_in = 3600;
        if (cfg.refreshIdToken !== undefined) payload.id_token = cfg.refreshIdToken;
        sendJson(response, 200, payload);
        return;
      }
      if (body.grant_type !== "authorization_code") {
        sendJson(response, 400, { error: "unsupported_grant_type" });
        return;
      }
      const stored = codes.get(body.code ?? "");
      if (!stored || stored.used || stored.providerId !== providerId) {
        sendJson(response, 400, {
          error: "invalid_grant",
          error_description: "synthetic invalid grant",
        });
        return;
      }
      if (body.redirect_uri !== stored.redirectUri) {
        sendJson(response, 400, { error: "invalid_grant" });
        return;
      }
      if (stored.challenge) {
        const verifier = body.code_verifier ?? "";
        const challenge = base64Url(
          createHash("sha256").update(verifier).digest(),
        );
        if (challenge !== stored.challenge) {
          sendJson(response, 400, { error: "invalid_grant" });
          return;
        }
      }
      stored.used = true;
      const accessToken = issueAccessToken(providerId);
      const refreshToken = issueRefreshToken(providerId, stored.scope);
      const providerCfg = providerConfig(providerId);
      const payload: Record<string, unknown> = {
        token_type: "Bearer",
        access_token: cfg.tokenMissingAccessToken ? undefined : accessToken,
        ...(cfg.includeRefreshToken && !cfg.tokenMissingAccessToken
          ? { refresh_token: refreshToken }
          : {}),
        scope: stored.scope,
      };
      if (!cfg.omitExpiresIn) payload.expires_in = 3600;
      const issueId =
        (providerCfg.issueIdToken ??
          (providerPreset(providerId) === "line" ||
            providerPreset(providerId) === "microsoftEntraId" ||
            providerPreset(providerId) === "auth0" ||
            providerPreset(providerId) === "keycloak" ||
            providerPreset(providerId) === "okta")) &&
        !cfg.omitIdToken;
      if (issueId) {
        payload.id_token = issueIdToken(
          providerId,
          stored.nonce || undefined,
        );
      }
      sendJson(response, 200, payload);
      return;
    }
    if (
      action === "userinfo" ||
      action === "info" ||
      action === "access-tokens" ||
      action.startsWith("access-tokens/")
    ) {
      request.resume();
      const userInfoRequest: GenericOAuthRequestRecord = {
        providerId,
        method,
        path,
        url: requestHref,
        host: requestHost,
        headers,
        body: {},
        query,
      };
      userInfoRequests.push(userInfoRequest);
      if (cfg.userInfoError || cfg.userInfoStatus < 200 || cfg.userInfoStatus >= 300) {
        sendJson(response, cfg.userInfoStatus >= 400 ? cfg.userInfoStatus : 500, {
          message: "userinfo failure",
        });
        return;
      }
      let token = "";
      const auth = headers.authorization ?? "";
      if (auth.startsWith("Bearer ")) token = auth.slice(7);
      else if (auth.startsWith("OAuth ")) token = auth.slice(6);
      if (action.startsWith("access-tokens/")) {
        const segment = action.slice("access-tokens/".length);
        try {
          token = decodeURIComponent(segment);
        } catch {
          token = segment;
        }
      }
      if (tokenOwners.get(token) !== providerId) {
        sendJson(response, 401, { message: "Bad credentials" });
        return;
      }
      sendJson(response, 200, defaultProfile(providerId));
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
    throw new Error("generic OAuth peer did not bind to a TCP port");
  }
  port = address.port;
  origin = `https://127.0.0.1:${port}`;
  altOrigin = `https://localhost:${port}`;
  registerFixtureOrigin(origin);
  registerFixtureOrigin(altOrigin);

  return {
    url: origin,
    altUrl: altOrigin,
    caPath: certificates.caPath,
    caPem: certificates.caPem,
    clientAssertionPrivateJwk,
    clientAssertionKid,
    endpoints,
    authorizations,
    tokenRequests,
    userInfoRequests,
    discoveryRequests,
    jwksRequests,
    logoutRequests,
    get accessTokens() {
      return accessTokens;
    },
    get refreshTokens() {
      return refreshTokens;
    },
    get issuedCodes() {
      return issuedCodes;
    },
    discoveryFetchCount(providerId: string): number {
      return discoveryFetches.get(providerId) ?? 0;
    },
    behavior(providerId: string): GenericOAuthProviderBehavior {
      return behavior(providerId);
    },
    setBehavior(
      providerId: string,
      patch: {
        [K in keyof GenericOAuthProviderBehavior]?:
          | GenericOAuthProviderBehavior[K]
          | undefined;
      },
    ): void {
      const current = behavior(providerId);
      const next: GenericOAuthProviderBehavior = { ...current };
      for (const [key, value] of Object.entries(patch)) {
        if (value === undefined) {
          delete (next as unknown as Record<string, unknown>)[key];
        } else {
          (next as unknown as Record<string, unknown>)[key] = value;
        }
      }
      behaviors.set(providerId, next);
    },
    resetBehaviors(): void {
      behaviors.clear();
    },
    reset(): void {
      authorizations.length = 0;
      tokenRequests.length = 0;
      userInfoRequests.length = 0;
      discoveryRequests.length = 0;
      jwksRequests.length = 0;
      logoutRequests.length = 0;
      codes.clear();
      issuedCodes.length = 0;
      accessTokens.length = 0;
      refreshTokens.length = 0;
      tokenOwners.clear();
      refreshOwners.clear();
      refreshScopes.clear();
      discoveryFetches.clear();
    },
    authorizeFromUrl,
    issueIdToken,
    async close() {
      unregisterFixtureOrigin(origin);
      unregisterFixtureOrigin(altOrigin);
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
