import { spawnSync } from "node:child_process";
import { createHash, generateKeyPairSync, randomBytes, sign } from "node:crypto";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { createServer, type Server } from "node:https";
import type { Socket } from "node:net";
import { join } from "node:path";
import {
  currentPairingId,
  registerPairingCleanupForId,
} from "./ownership.js";
import { prefixFixturePath, splitPairingPath } from "./fixture-origins.js";

export type SsoIdpErrorResponse = {
  status: number;
  body: Record<string, unknown>;
};

export type SsoIdpConfig = {
  clientId?: string;
  clientSecret?: string;
  claims?: Record<string, unknown>;
  userInfo?: Record<string, unknown> | null;
  omitUserInfoEndpoint?: boolean;
  omitIdToken?: boolean;
  tokenError?: SsoIdpErrorResponse;
  discoveryError?: { status: number; body?: string };
  discoveryDelayMs?: number;
  discoveryOverride?: Record<string, unknown>;
  jwksOverride?: Record<string, unknown>;
  authorizeError?: string;
  tokenEndpointAuthMethods?: string[];
};

export type SsoIdpRequest = {
  method: string;
  path: string;
  query?: Record<string, string>;
};

export type SsoIdpPeer = {
  origin: string;
  hostname: string;
  port: number;
  caPath: string;
  caPem: string;
  issuer(): string;
  discoveryUrl(): string;
  configure(config: SsoIdpConfig): void;
  reset(): void;
  readonly requests: SsoIdpRequest[];
  clearRequests(): void;
  close(): Promise<void>;
};

type PendingCode = {
  clientId: string;
  redirectUri: string;
  codeChallenge?: string;
  codeChallengeMethod?: string;
  nonce?: string;
  scope?: string;
};

type PairingState = {
  config: SsoIdpConfig;
  codes: Map<string, PendingCode>;
  accessTokens: Map<string, Record<string, unknown>>;
  requests: SsoIdpRequest[];
};

function openssl(args: string[]): void {
  const result = spawnSync("openssl", args, {
    encoding: "utf8",
    timeout: 30_000,
  });
  if (result.status !== 0) {
    throw new Error(`openssl failed: ${result.stderr}`);
  }
}

function base64url(value: Buffer | string): string {
  return Buffer.from(value).toString("base64url");
}

function appendQuery(url: string, params: Record<string, string>): string {
  const parsed = new URL(url);
  for (const [key, value] of Object.entries(params)) {
    parsed.searchParams.set(key, value);
  }
  return parsed.toString();
}

function pkceChallenge(verifier: string): string {
  return createHash("sha256").update(verifier).digest("base64url");
}

function defaultClaims(): Record<string, unknown> {
  return {
    sub: "ada-subject",
    email: "ada@example.com",
    email_verified: true,
    name: "Ada Lovelace",
    picture: "https://idp.example.test/ada.png",
  };
}

export async function startSsoIdpPeer(): Promise<SsoIdpPeer> {
  const directory = await mkdtemp("/tmp/opencode/bloody-auth-sso-idp-");
  const hostname = `sso-${randomBytes(6).toString("hex")}.example.test`;
  const caKey = join(directory, "ca.key");
  const caCert = join(directory, "ca.pem");
  const serverKey = join(directory, "server.key");
  const serverCsr = join(directory, "server.csr");
  const serverCert = join(directory, "server.crt");
  const extFile = join(directory, "ext.cnf");
  await writeFile(extFile, `subjectAltName=DNS:${hostname}\n`, "utf8");
  openssl([
    "req", "-x509", "-newkey", "rsa:2048", "-nodes",
    "-keyout", caKey, "-out", caCert, "-days", "2",
    "-subj", "/CN=Bloody Auth SSO Test CA",
  ]);
  openssl([
    "req", "-newkey", "rsa:2048", "-nodes",
    "-keyout", serverKey, "-out", serverCsr,
    "-subj", `/CN=${hostname}`,
  ]);
  openssl([
    "x509", "-req", "-in", serverCsr, "-CA", caCert, "-CAkey", caKey,
    "-CAcreateserial", "-out", serverCert, "-days", "2", "-extfile", extFile,
  ]);
  const caPem = await readFile(caCert, "utf8");
  const signing = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const publicJwk = signing.publicKey.export({ format: "jwk" }) as {
    n?: string;
    e?: string;
  };
  const kid = `sso-key-${randomBytes(4).toString("hex")}`;
  const jwk = {
    kty: "RSA",
    kid,
    alg: "RS256",
    use: "sig",
    n: publicJwk.n,
    e: publicJwk.e,
  };
  const signingKey = signing.privateKey;

  const states = new Map<string, PairingState>();
  const stateFor = (pairingId: string): PairingState => {
    let current = states.get(pairingId);
    if (!current) {
      current = {
        config: {},
        codes: new Map(),
        accessTokens: new Map(),
        requests: [],
      };
      states.set(pairingId, current);
      if (pairingId) {
        registerPairingCleanupForId(pairingId, () => {
          states.delete(pairingId);
        });
      }
    }
    return current;
  };
  const sockets = new Set<Socket>();
  let origin = "";

  const issuerFor = (pairingId: string): string =>
    `${origin}${prefixFixturePath("/idp", pairingId)}`;

  const signIdToken = (
    pairingId: string,
    config: SsoIdpConfig,
    pending: PendingCode,
    accessToken: string,
  ): string => {
    const now = Math.floor(Date.now() / 1000);
    const claims = {
      ...defaultClaims(),
      ...(config.claims ?? {}),
    };
    const payload: Record<string, unknown> = {
      iss: issuerFor(pairingId),
      aud: pending.clientId,
      exp: now + 3600,
      iat: now,
      ...claims,
    };
    if (pending.nonce !== undefined && payload.nonce === undefined) {
      payload.nonce = pending.nonce;
    }
    if (payload.sub === undefined || payload.sub === "") {
      payload.sub = "ada-subject";
    }
    if (pending.scope?.includes("openid") === false) {
      // Still issue an id_token for the test peer unless explicitly omitted.
    }
    const header = { alg: "RS256", typ: "JWT", kid };
    const signingInput = `${base64url(JSON.stringify(header))}.${base64url(
      JSON.stringify(payload),
    )}`;
    const signature = sign("RSA-SHA256", Buffer.from(signingInput), signingKey);
    const token = `${signingInput}.${base64url(signature)}`;
    void accessToken;
    return token;
  };

  const server: Server = createServer(
    {
      key: await readFile(serverKey),
      cert: await readFile(serverCert),
      requestTimeout: 0,
      headersTimeout: 0,
      keepAliveTimeout: 0,
    },
    (request, response) => {
      void (async () => {
        const requestUrl = new URL(
          request.url ?? "/",
          origin || "https://localhost",
        );
        const split = splitPairingPath(requestUrl.pathname);
        const state = stateFor(split.pairingId);
        const query: Record<string, string> = {};
        for (const [key, value] of requestUrl.searchParams.entries()) {
          query[key] = value;
        }
        state.requests.push({
          method: request.method ?? "GET",
          path: split.pathname,
          ...(Object.keys(query).length > 0 ? { query } : {}),
        });
        const config = state.config;
        const json = (status: number, body: unknown): void => {
          response.writeHead(status, { "content-type": "application/json" });
          response.end(JSON.stringify(body));
        };
        const issuer = issuerFor(split.pairingId);
        if (split.pathname === "/idp/.well-known/openid-configuration") {
          if (config.discoveryDelayMs !== undefined && config.discoveryDelayMs > 0) {
            await new Promise((resolveDelay) => setTimeout(resolveDelay, config.discoveryDelayMs));
          }
          if (config.discoveryError) {
            response.writeHead(config.discoveryError.status, {
              "content-type": "application/json",
            });
            response.end(
              config.discoveryError.body ??
                JSON.stringify({ error: "discovery_error" }),
            );
            return;
          }
          const doc: Record<string, unknown> = {
            issuer,
            authorization_endpoint: `${issuer}/authorize`,
            token_endpoint: `${issuer}/token`,
            jwks_uri: `${issuer}/jwks`,
            ...(config.omitUserInfoEndpoint
              ? {}
              : { userinfo_endpoint: `${issuer}/userinfo` }),
            response_types_supported: ["code"],
            subject_types_supported: ["public"],
            id_token_signing_alg_values_supported: ["RS256"],
            token_endpoint_auth_methods_supported:
              config.tokenEndpointAuthMethods ?? [
                "client_secret_basic",
                "client_secret_post",
              ],
            scopes_supported: [
              "openid",
              "email",
              "profile",
              "offline_access",
            ],
            code_challenge_methods_supported: ["S256"],
            ...(config.discoveryOverride ?? {}),
          };
          json(200, doc);
          return;
        }
        if (split.pathname === "/idp/jwks") {
          json(200, config.jwksOverride ?? { keys: [jwk] });
          return;
        }
        if (split.pathname === "/idp/authorize") {
          request.resume();
          const clientId = query.client_id ?? "";
          const redirectUri = query.redirect_uri ?? "";
          const responseType = query.response_type ?? "";
          const stateValue = query.state ?? "";
          if (!redirectUri || responseType !== "code") {
            json(400, { error: "invalid_request" });
            return;
          }
          if (config.authorizeError) {
            response.writeHead(302, {
              location: appendQuery(redirectUri, {
                error: config.authorizeError,
                ...(stateValue ? { state: stateValue } : {}),
              }),
            });
            response.end();
            return;
          }
          const code = `sso-code-${randomBytes(12).toString("hex")}`;
          state.codes.set(code, {
            clientId,
            redirectUri,
            ...(query.code_challenge
              ? { codeChallenge: query.code_challenge }
              : {}),
            ...(query.code_challenge_method
              ? { codeChallengeMethod: query.code_challenge_method }
              : {}),
            ...(query.nonce ? { nonce: query.nonce } : {}),
            ...(query.scope ? { scope: query.scope } : {}),
          });
          response.writeHead(302, {
            location: appendQuery(redirectUri, {
              code,
              ...(stateValue ? { state: stateValue } : {}),
            }),
          });
          response.end();
          return;
        }
        if (split.pathname === "/idp/token") {
          const chunks: Buffer[] = [];
          for await (const chunk of request) {
            chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
          }
          const rawBody = Buffer.concat(chunks).toString("utf8");
          const form = new URLSearchParams(rawBody);
          const grantType = form.get("grant_type") ?? "";
          const code = form.get("code") ?? "";
          const redirectUri = form.get("redirect_uri") ?? "";
          const verifier = form.get("code_verifier") ?? "";
          let clientId = form.get("client_id") ?? "";
          let clientSecret = form.get("client_secret") ?? "";
          const authHeader = request.headers.authorization;
          if (
            typeof authHeader === "string" &&
            authHeader.toLowerCase().startsWith("basic ")
          ) {
            try {
              const decoded = Buffer.from(
                authHeader.slice(6).trim(),
                "base64",
              ).toString("utf8");
              const separator = decoded.indexOf(":");
              if (separator >= 0) {
                clientId = decodeURIComponent(decoded.slice(0, separator));
                clientSecret = decodeURIComponent(decoded.slice(separator + 1));
              }
            } catch {
              // invalid basic header handled below
            }
          }
          if (grantType !== "authorization_code") {
            json(400, { error: "unsupported_grant_type" });
            return;
          }
          const pending = state.codes.get(code);
          if (!pending) {
            json(400, {
              error: "invalid_grant",
              error_description: "authorization code is invalid",
            });
            return;
          }
          if (config.tokenError) {
            json(config.tokenError.status, config.tokenError.body);
            return;
          }
          if (redirectUri !== pending.redirectUri) {
            json(400, {
              error: "invalid_grant",
              error_description: "redirect_uri mismatch",
            });
            return;
          }
          if (
            config.clientId !== undefined &&
            clientId !== config.clientId
          ) {
            json(401, {
              error: "invalid_client",
              error_description: "client_id mismatch",
            });
            return;
          }
          if (
            config.clientSecret !== undefined &&
            clientSecret !== config.clientSecret
          ) {
            json(401, {
              error: "invalid_client",
              error_description: "client_secret mismatch",
            });
            return;
          }
          if (pending.codeChallenge) {
            if (
              !verifier ||
              pkceChallenge(verifier) !== pending.codeChallenge
            ) {
              json(400, {
                error: "invalid_grant",
                error_description: "code_verifier mismatch",
              });
              return;
            }
          }
          state.codes.delete(code);
          const accessToken = `sso-access-${randomBytes(12).toString("hex")}`;
          const tokenClaims = {
            ...defaultClaims(),
            ...(config.claims ?? {}),
            ...(pending.nonce !== undefined
              ? { nonce: pending.nonce }
              : {}),
          };
          state.accessTokens.set(accessToken, tokenClaims);
          const responseBody: Record<string, unknown> = {
            access_token: accessToken,
            token_type: "Bearer",
            expires_in: 3600,
            scope: pending.scope ?? "openid email profile",
          };
          if (!config.omitIdToken) {
            responseBody.id_token = signIdToken(
              split.pairingId,
              config,
              pending,
              accessToken,
            );
          }
          json(200, responseBody);
          return;
        }
        if (split.pathname === "/idp/userinfo") {
          request.resume();
          const authHeader = request.headers.authorization;
          const token =
            typeof authHeader === "string" &&
            authHeader.toLowerCase().startsWith("bearer ")
              ? authHeader.slice(7).trim()
              : "";
          const claims = state.accessTokens.get(token);
          if (!claims) {
            json(401, { error: "invalid_token" });
            return;
          }
          if (config.userInfo === null) {
            json(401, {
              error: "invalid_token",
              error_description: "userinfo unavailable",
            });
            return;
          }
          json(200, config.userInfo ?? claims);
          return;
        }
        json(404, { error: "not_found" });
      })().catch(() => {
        if (!response.headersSent) {
          response.writeHead(500, { "content-type": "application/json" });
        }
        response.end(JSON.stringify({ error: "peer_failure" }));
      });
    },
  );
  server.on("connection", (socket) => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
  });
  await new Promise<void>((resolveListen, rejectListen) => {
    server.once("error", rejectListen);
    server.listen(0, "127.0.0.1", () => resolveListen());
  });
  const address = server.address();
  if (!address || typeof address === "string") {
    server.close();
    await rm(directory, { recursive: true, force: true });
    throw new Error("SSO IdP peer did not bind to a TCP port");
  }
  origin = `https://${hostname}:${address.port}`;
  return {
    origin,
    hostname,
    port: address.port,
    caPath: caCert,
    caPem,
    issuer(): string {
      return issuerFor(currentPairingId() ?? "");
    },
    discoveryUrl(): string {
      return `${issuerFor(currentPairingId() ?? "")}/.well-known/openid-configuration`;
    },
    configure(config: SsoIdpConfig): void {
      const state = stateFor(currentPairingId() ?? "");
      const next: SsoIdpConfig = { ...config };
      if (config.claims) next.claims = { ...config.claims };
      if (config.discoveryOverride) {
        next.discoveryOverride = { ...config.discoveryOverride };
      }
      if (config.jwksOverride) next.jwksOverride = { ...config.jwksOverride };
      state.config = next;
    },
    reset(): void {
      const state = stateFor(currentPairingId() ?? "");
      state.config = {};
      state.codes.clear();
      state.accessTokens.clear();
      state.requests.length = 0;
    },
    get requests(): SsoIdpRequest[] {
      return stateFor(currentPairingId() ?? "").requests;
    },
    clearRequests(): void {
      stateFor(currentPairingId() ?? "").requests.length = 0;
    },
    async close(): Promise<void> {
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
      states.clear();
      await rm(directory, { recursive: true, force: true });
    },
  };
}
