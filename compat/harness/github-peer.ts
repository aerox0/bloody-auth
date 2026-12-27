import { createHash, randomBytes } from "node:crypto";
import type { IncomingMessage, ServerResponse } from "node:http";
import { createServer, type Server } from "node:https";
import type { Socket } from "node:net";
import { generateDeliveryCertificates, type DeliveryCertificates } from "./delivery-sink.js";
import {
  prefixFixturePath,
  registerFixtureOrigin,
  splitPairingPath,
  unregisterFixtureOrigin,
} from "./fixture-origins.js";
import { withPairingId } from "./ownership.js";
import { pairingState } from "./pairing-state.js";
import { isRecord } from "./peer-common.js";

const AUTHORIZE_PATH = "/github/login/oauth/authorize";
const TOKEN_PATH = "/github/login/oauth/access_token";
const USER_PATH = "/github/user";
const EMAILS_PATH = "/github/user/emails";
const REDIRECT_TARGET_PATH = "/redirect-target";

export type GithubPeerEmail = {
  email: string;
  primary: boolean;
  verified: boolean;
  visibility?: "public" | "private";
};

export type GithubPeerBehavior = {
  profile: Record<string, unknown>;
  emails: GithubPeerEmail[] | null;
  tokenResponse: "json" | "form";
  tokenBehavior:
    | "success"
    | "error_json"
    | "status400"
    | "redirect"
    | "missing_token"
    | "invalid_json"
    | "timeout";
  userBehavior: "success" | "status500" | "status404" | "redirect" | "invalid_json";
  emailsBehavior: "success" | "status500" | "status404" | "redirect";
  tokenExpiresIn: number;
  refreshTokenBehavior:
    | "success"
    | "no_rotate"
    | "error_200"
    | "status400"
    | "missing_access";
  refreshExpiresIn: number;
  refreshScope: string;
  refreshIdToken: string;
  includeRefreshToken: boolean;
  scope: string;
  expectedClientId: string;
  expectedClientSecret: string;
};

export type GithubAuthorization = {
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

export type GithubAuthorizationResult = GithubAuthorization & {
  location: string;
};

export type GithubTokenRequest = {
  method: string;
  path: string;
  headers: Record<string, string>;
  contentType: string;
  body: Record<string, string>;
  rawBody: string;
};

export type GithubHeaderRequest = {
  method: string;
  path: string;
  headers: Record<string, string>;
};

export type GithubPeer = {
  url: string;
  caPath: string;
  caPem: string;
  authorizeUrl: string;
  tokenUrl: string;
  userUrl: string;
  emailsUrl: string;
  authorizations: GithubAuthorization[];
  tokenRequests: GithubTokenRequest[];
  userRequests: GithubHeaderRequest[];
  emailsRequests: GithubHeaderRequest[];
  readonly redirectTargetRequests: number;
  readonly issuedCodes: string[];
  readonly accessTokens: string[];
  readonly refreshTokens: string[];
  setBehavior(patch: Partial<GithubPeerBehavior>): void;
  reset(): void;
  clearRequests(): void;
  authorizeFromUrl(url: string): GithubAuthorizationResult;
  close(): Promise<void>;
};

type StoredCode = {
  challenge: string;
  redirectUri: string;
  clientId: string;
  state: string;
  used: boolean;
};

function defaultProfile(): Record<string, unknown> {
  return {
    login: "octocat",
    id: 583231,
    node_id: "MDQ6VXNlcjU4MzIzMQ==",
    avatar_url: "https://avatars.example.test/u/583231",
    gravatar_id: "",
    url: "https://api.github.com/users/octocat",
    html_url: "https://github.com/octocat",
    followers_url: "https://api.github.com/users/octocat/followers",
    following_url: "https://api.github.com/users/octocat/following{/other_user}",
    gists_url: "https://api.github.com/users/octocat/gists{/gist_id}",
    starred_url: "https://api.github.com/users/octocat/starred{/owner}{/repo}",
    subscriptions_url: "https://api.github.com/users/octocat/subscriptions",
    organizations_url: "https://api.github.com/users/octocat/orgs",
    repos_url: "https://api.github.com/users/octocat/repos",
    events_url: "https://api.github.com/users/octocat/events{/privacy}",
    received_events_url: "https://api.github.com/users/octocat/received_events",
    type: "User",
    site_admin: false,
    name: "The Octocat",
    company: "Octo Corp",
    blog: "https://example.test/octo",
    location: "San Francisco",
    email: null,
    hireable: null,
    bio: "There once was a cat from Nantucket",
    twitter_username: "octo_tw",
    public_repos: 8,
    public_gists: 8,
    followers: 1,
    following: 0,
    created_at: "2011-01-25T18:44:36Z",
    updated_at: "2026-01-01T00:00:00Z",
  };
}

export function githubPeerProfile(
  overrides: Record<string, unknown> = {},
): Record<string, unknown> {
  return { ...defaultProfile(), ...overrides };
}

function defaultEmails(): GithubPeerEmail[] {
  return [
    {
      email: "octocat@example.test",
      primary: true,
      verified: true,
      visibility: "public",
    },
    {
      email: "secondary@example.test",
      primary: false,
      verified: false,
      visibility: "private",
    },
  ];
}

function defaultBehavior(): GithubPeerBehavior {
  return {
    profile: defaultProfile(),
    emails: defaultEmails(),
    tokenResponse: "json",
    tokenBehavior: "success",
    userBehavior: "success",
    emailsBehavior: "success",
    tokenExpiresIn: 28800,
    refreshTokenBehavior: "success",
    refreshExpiresIn: 3600,
    refreshScope: "",
    refreshIdToken: "",
    includeRefreshToken: true,
    scope: "read:user,user:email",
    expectedClientId: "",
    expectedClientSecret: "",
  };
}

function headerRecord(request: IncomingMessage): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [key, value] of Object.entries(request.headers)) {
    if (Array.isArray(value)) out[key.toLowerCase()] = value.join(", ");
    else if (typeof value === "string") out[key.toLowerCase()] = value;
  }
  return out;
}

function base64Url(buffer: Buffer): string {
  return buffer.toString("base64url");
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

function parseFormBody(text: string): Record<string, string> {
  const params = new URLSearchParams(text);
  const out: Record<string, string> = {};
  for (const [key, value] of params) out[key] = value;
  return out;
}

export async function startGithubPeer(
  options: { clientId: string; clientSecret: string },
): Promise<GithubPeer> {
  const certificates: DeliveryCertificates = await generateDeliveryCertificates();
  const behavior = pairingState((): GithubPeerBehavior => ({
    ...defaultBehavior(),
    expectedClientId: options.clientId,
    expectedClientSecret: options.clientSecret,
  }));
  const authorizations = pairingState((): GithubAuthorization[] => []);
  const tokenRequests = pairingState((): GithubTokenRequest[] => []);
  const userRequests = pairingState((): GithubHeaderRequest[] => []);
  const emailsRequests = pairingState((): GithubHeaderRequest[] => []);
  const codes = pairingState(() => new Map<string, StoredCode>());
  const issuedCodes = pairingState((): string[] => []);
  const accessTokens = pairingState((): string[] => []);
  const refreshTokens = pairingState((): string[] => []);
  const redirectTargetRequests = pairingState(() => ({ count: 0 }));
  let origin = "";
  const validAccessTokens = pairingState(() => new Set<string>());
  const validRefreshTokens = pairingState(() => new Set<string>());
  const sockets = new Set<Socket>();
  const pendingResponses = new Set<ServerResponse>();

  const authorizeFromUrl = (url: string): GithubAuthorizationResult => {
    let parsed: URL;
    try {
      parsed = new URL(url);
    } catch {
      throw new Error("github peer authorize URL is malformed");
    }
    const split = splitPairingPath(parsed.pathname);
    if (split.pairingId) parsed.pathname = split.pathname;
    if (parsed.origin !== origin || parsed.pathname !== AUTHORIZE_PATH) {
      throw new Error(
        `github authorize URL must target the controlled peer (got ${parsed.origin}${parsed.pathname})`,
      );
    }
    const cleanUrl = parsed.toString();
    const query: Record<string, string> = {};
    for (const [key, value] of parsed.searchParams) query[key] = value;
    if (query.response_type !== "code") {
      throw new Error("github authorize requires response_type=code");
    }
    if (query.client_id !== behavior.expectedClientId) {
      throw new Error("github authorize client_id mismatch");
    }
    if (!query.redirect_uri || !query.redirect_uri.endsWith("/callback/github")) {
      throw new Error("github authorize redirect_uri mismatch");
    }
    if (!query.state) {
      throw new Error("github authorize requires state");
    }
    if (query.code_challenge_method !== "S256") {
      throw new Error("github authorize requires PKCE S256");
    }
    if (!query.code_challenge || !/^[A-Za-z0-9_-]{43}$/.test(query.code_challenge)) {
      throw new Error("github authorize requires a base64url SHA-256 challenge");
    }
    const code = randomBytes(24).toString("hex");
    const authorization: GithubAuthorization = {
      code,
      url: cleanUrl,
      query,
      redirectUri: query.redirect_uri,
      clientId: query.client_id,
      state: query.state,
      codeChallenge: query.code_challenge,
      codeChallengeMethod: query.code_challenge_method,
      scope: query.scope ?? "",
    };
    codes.set(code, {
      challenge: query.code_challenge,
      redirectUri: query.redirect_uri,
      clientId: query.client_id,
      state: query.state,
      used: false,
    });
    issuedCodes.push(code);
    authorizations.push(authorization);
    const redirect = new URL(query.redirect_uri);
    redirect.searchParams.set("code", code);
    redirect.searchParams.set("state", query.state);
    return { ...authorization, location: redirect.toString() };
  };

  const handler = async (
    request: IncomingMessage,
    response: ServerResponse,
  ): Promise<void> => {
    const method = request.method ?? "GET";
    const parsed = new URL(request.url ?? "/", origin);
    const split = splitPairingPath(parsed.pathname);
    const path = split.pathname;
    const pairingId = split.pairingId;
    if (path === REDIRECT_TARGET_PATH) {
      redirectTargetRequests.count += 1;
      request.resume();
      sendJson(response, 200, { redirected: true });
      return;
    }
    if (method === "POST" && path === TOKEN_PATH) {
      const rawBuffer = await readBody(request);
      const rawBody = rawBuffer.toString("utf8");
      const contentType = String(request.headers["content-type"] ?? "");
      let body: Record<string, string>;
      if (contentType.toLowerCase().startsWith("application/json")) {
        let parsedBody: unknown;
        try {
          parsedBody = JSON.parse(rawBody);
        } catch {
          parsedBody = {};
        }
        body = {};
        if (isRecord(parsedBody)) {
          for (const [key, value] of Object.entries(parsedBody)) {
            if (typeof value === "string") body[key] = value;
          }
        }
      } else {
        body = parseFormBody(rawBody);
      }
      tokenRequests.push({
        method,
        path,
        headers: headerRecord(request),
        contentType,
        body,
        rawBody,
      });
      if (body.grant_type === "refresh_token") {
        const mode = behavior.refreshTokenBehavior;
        if (mode === "error_200") {
          sendJson(response, 200, {
            error: "bad_refresh_token",
            error_description:
              "The refresh token passed is incorrect or expired.",
          });
          return;
        }
        if (mode === "status400") {
          sendJson(response, 400, {
            error: "bad_refresh_token",
            error_description:
              "The refresh token passed is incorrect or expired.",
          });
          return;
        }
        if (mode === "missing_access") {
          sendJson(response, 200, {
            token_type: "bearer",
            scope: behavior.refreshScope || behavior.scope,
          });
          return;
        }
        const presented = body.refresh_token ?? "";
        if (!validRefreshTokens.has(presented)) {
          sendJson(response, 200, {
            error: "invalid_grant",
            error_description: "synthetic invalid refresh token",
          });
          return;
        }
        const accessToken = `gho_refreshed_${randomBytes(16).toString("hex")}`;
        accessTokens.push(accessToken);
        validAccessTokens.add(accessToken);
        const tokenPayload: Record<string, unknown> = {
          token_type: "bearer",
          access_token: accessToken,
          expires_in: behavior.refreshExpiresIn,
          scope: behavior.refreshScope || behavior.scope,
        };
        if (mode !== "no_rotate") {
          const refreshToken = `ghr_refreshed_${randomBytes(16).toString("hex")}`;
          refreshTokens.push(refreshToken);
          validRefreshTokens.add(refreshToken);
          tokenPayload.refresh_token = refreshToken;
        }
        if (behavior.refreshIdToken.length > 0) {
          tokenPayload.id_token = behavior.refreshIdToken;
        }
        sendJson(response, 200, tokenPayload);
        return;
      }
      if (behavior.tokenBehavior === "timeout") {
        pendingResponses.add(response);
        response.on("close", () => pendingResponses.delete(response));
        return;
      }
      if (behavior.tokenBehavior === "redirect") {
        response.writeHead(302, {
          location: `${origin}${prefixFixturePath(REDIRECT_TARGET_PATH, pairingId)}`,
          "content-type": "application/json",
        });
        response.end(JSON.stringify({ redirect: true }));
        return;
      }
      if (behavior.tokenBehavior === "status400") {
        sendJson(response, 400, {
          error: "bad_verification_code",
          error_description: "synthetic bad verification code",
        });
        return;
      }
      if (behavior.tokenBehavior === "error_json") {
        sendJson(response, 200, {
          error: "bad_verification_code",
          error_description: "The code passed is incorrect or expired.",
        });
        return;
      }
      if (behavior.tokenBehavior === "invalid_json") {
        response.writeHead(200, { "content-type": "application/json" });
        response.end("not-json");
        return;
      }
      const stored = codes.get(body.code ?? "");
      const verifier = body.code_verifier ?? "";
      const challenge = base64Url(
        createHash("sha256").update(verifier).digest(),
      );
      const valid =
        stored !== undefined &&
        !stored.used &&
        body.grant_type === "authorization_code" &&
        body.client_id === behavior.expectedClientId &&
        body.client_secret === behavior.expectedClientSecret &&
        body.redirect_uri === stored.redirectUri &&
        challenge === stored.challenge;
      if (!valid) {
        sendJson(response, 200, {
          error: "invalid_grant",
          error_description: "synthetic invalid grant",
        });
        return;
      }
      stored.used = true;
      const accessToken = `gho_synthetic_${randomBytes(16).toString("hex")}`;
      const refreshToken = `ghr_synthetic_${randomBytes(16).toString("hex")}`;
      accessTokens.push(accessToken);
      refreshTokens.push(refreshToken);
      validRefreshTokens.add(refreshToken);
      validAccessTokens.add(accessToken);
      const tokenPayload: Record<string, unknown> = {
        token_type: "bearer",
        scope: behavior.scope,
        expires_in: behavior.tokenExpiresIn,
      };
      if (behavior.tokenBehavior !== "missing_token") {
        tokenPayload.access_token = accessToken;
      }
      if (behavior.includeRefreshToken) {
        tokenPayload.refresh_token = refreshToken;
      }
      if (behavior.tokenResponse === "form") {
        const params = new URLSearchParams();
        for (const [key, value] of Object.entries(tokenPayload)) {
          if (value !== undefined && value !== null) params.set(key, String(value));
        }
        response.writeHead(200, {
          "content-type": "application/x-www-form-urlencoded",
        });
        response.end(params.toString());
        return;
      }
      sendJson(response, 200, tokenPayload);
      return;
    }
    if (method === "GET" && path === USER_PATH) {
      request.resume();
      userRequests.push({
        method,
        path,
        headers: headerRecord(request),
      });
      const userAuth = String(request.headers.authorization ?? "");
      if (
        !userAuth.startsWith("Bearer ") ||
        !validAccessTokens.has(userAuth.slice("Bearer ".length))
      ) {
        sendJson(response, 401, { message: "Bad credentials" });
        return;
      }
      if (behavior.userBehavior === "redirect") {
        response.writeHead(302, {
          location: `${origin}${prefixFixturePath(REDIRECT_TARGET_PATH, pairingId)}`,
        });
        response.end();
        return;
      }
      if (behavior.userBehavior === "status500") {
        sendJson(response, 500, { message: "synthetic user failure" });
        return;
      }
      if (behavior.userBehavior === "status404") {
        sendJson(response, 404, { message: "Not Found" });
        return;
      }
      if (behavior.userBehavior === "invalid_json") {
        response.writeHead(200, { "content-type": "application/json" });
        response.end("not-json");
        return;
      }
      sendJson(response, 200, behavior.profile);
      return;
    }
    if (method === "GET" && path === EMAILS_PATH) {
      request.resume();
      emailsRequests.push({
        method,
        path,
        headers: headerRecord(request),
      });
      const emailsAuth = String(request.headers.authorization ?? "");
      if (
        !emailsAuth.startsWith("Bearer ") ||
        !validAccessTokens.has(emailsAuth.slice("Bearer ".length))
      ) {
        sendJson(response, 401, { message: "Bad credentials" });
        return;
      }
      if (behavior.emailsBehavior === "redirect") {
        response.writeHead(302, {
          location: `${origin}${prefixFixturePath(REDIRECT_TARGET_PATH, pairingId)}`,
        });
        response.end();
        return;
      }
      if (behavior.emailsBehavior === "status500") {
        sendJson(response, 500, { message: "synthetic emails failure" });
        return;
      }
      if (behavior.emailsBehavior === "status404" || behavior.emails === null) {
        sendJson(response, 404, { message: "Not Found" });
        return;
      }
      sendJson(response, 200, behavior.emails);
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
    throw new Error("github peer did not bind to a TCP port");
  }
  origin = `https://127.0.0.1:${address.port}`;
  registerFixtureOrigin(origin);
  return {
    url: origin,
    caPath: certificates.caPath,
    caPem: certificates.caPem,
    authorizeUrl: `${origin}${AUTHORIZE_PATH}`,
    tokenUrl: `${origin}${TOKEN_PATH}`,
    userUrl: `${origin}${USER_PATH}`,
    emailsUrl: `${origin}${EMAILS_PATH}`,
    authorizations,
    tokenRequests,
    userRequests,
    emailsRequests,
    get redirectTargetRequests() {
      return redirectTargetRequests.count;
    },
    get issuedCodes() {
      return issuedCodes;
    },
    get accessTokens() {
      return accessTokens;
    },
    get refreshTokens() {
      return refreshTokens;
    },
    setBehavior(patch: Partial<GithubPeerBehavior>) {
      Object.assign(behavior, patch);
    },
    reset() {
      Object.assign(behavior, defaultBehavior(), {
        expectedClientId: options.clientId,
        expectedClientSecret: options.clientSecret,
      });
      authorizations.length = 0;
      tokenRequests.length = 0;
      userRequests.length = 0;
      emailsRequests.length = 0;
      codes.clear();
      issuedCodes.length = 0;
      accessTokens.length = 0;
      refreshTokens.length = 0;
      validAccessTokens.clear();
      validRefreshTokens.clear();
      redirectTargetRequests.count = 0;
    },
    clearRequests() {
      authorizations.length = 0;
      tokenRequests.length = 0;
      userRequests.length = 0;
      emailsRequests.length = 0;
      redirectTargetRequests.count = 0;
    },
    authorizeFromUrl,
    async close() {
      unregisterFixtureOrigin(origin);
      for (const pending of pendingResponses) {
        try {
          pending.destroy();
        } catch {
          // Already closed.
        }
      }
      pendingResponses.clear();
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
