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

export const CHECKS_CAPTCHA_PATH = "/captcha/siteverify";
export const CHECKS_HIBP_PATH = "/hibp";
export const CHECKS_BOTID_PATH = "/botid/v1/is-bot";

export type ChecksRequestRecord = {
  method: string;
  path: string;
  rawUrl: string;
  query: Record<string, string>;
  headers: Record<string, string>;
  contentType: string;
  rawBody: string;
  body: Record<string, string>;
};

export type ChecksPeerBehavior = {
  captchaStatus: number;
  captchaBody: Record<string, unknown>;
  captchaRawBody: string | null;
  captchaContentType: string;
  captchaDelayMs: number;
  captchaHang: boolean;
  hibpStatus: number;
  hibpBody: string;
  hibpRanges: Record<string, string>;
  hibpHang: boolean;
  hibpNetworkError: boolean;
  hibpDelayMs: number;
  botidStatus: number;
  botidBody: Record<string, unknown>;
  botidRawBody: string | null;
  botidHang: boolean;
  botidDelayMs: number;
};

export type ChecksPeer = {
  url: string;
  caPath: string;
  caPem: string;
  captchaUrl: string;
  hibpUrl: string;
  botidUrl: string;
  captchaRequests: ChecksRequestRecord[];
  hibpRequests: ChecksRequestRecord[];
  botidRequests: ChecksRequestRecord[];
  behavior: ChecksPeerBehavior;
  setBehavior(patch: Partial<ChecksPeerBehavior>): void;
  reset(): void;
  clearRequests(): void;
  close(): Promise<void>;
};

function defaultCaptchaBody(): Record<string, unknown> {
  return {
    success: true,
    challenge_ts: "2026-01-01T00:00:00.000Z",
    hostname: "example.test",
    action: "login",
    score: 0.9,
    "error-codes": [],
  };
}

function defaultBehavior(): ChecksPeerBehavior {
  return {
    captchaStatus: 200,
    captchaBody: defaultCaptchaBody(),
    captchaRawBody: null,
    captchaContentType: "application/json",
    captchaDelayMs: 0,
    captchaHang: false,
    hibpStatus: 200,
    hibpBody: "0000000000000000000000000000000000:0\r\n",
    hibpRanges: {},
    hibpHang: false,
    hibpNetworkError: false,
    hibpDelayMs: 0,
    botidStatus: 200,
    botidBody: { isBot: false, isVerifiedBot: false },
    botidRawBody: null,
    botidHang: false,
    botidDelayMs: 0,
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

function readBody(request: IncomingMessage, limit = 65536): Promise<string> {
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
    request.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    request.on("error", reject);
  });
}

function parseBody(
  contentType: string,
  rawBody: string,
): Record<string, string> {
  const out: Record<string, string> = {};
  const media = contentType.split(";")[0]?.trim().toLowerCase() ?? "";
  if (media === "application/json") {
    try {
      const parsed: unknown = JSON.parse(rawBody);
      if (isRecord(parsed)) {
        for (const [key, value] of Object.entries(parsed)) {
          if (typeof value === "string") out[key] = value;
          else if (typeof value === "number" || typeof value === "boolean") {
            out[key] = String(value);
          }
        }
      }
    } catch {
      // Malformed JSON is preserved in rawBody.
    }
    return out;
  }
  if (media === "application/x-www-form-urlencoded") {
    for (const [key, value] of new URLSearchParams(rawBody)) out[key] = value;
  }
  return out;
}

function queryRecord(url: URL): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [key, value] of url.searchParams) out[key] = value;
  return out;
}

export async function startChecksPeer(): Promise<ChecksPeer> {
  const certificates: DeliveryCertificates =
    await generateDeliveryCertificates();
  const behavior = pairingState((): ChecksPeerBehavior => defaultBehavior());
  const captchaRequests = pairingState((): ChecksRequestRecord[] => []);
  const hibpRequests = pairingState((): ChecksRequestRecord[] => []);
  const botidRequests = pairingState((): ChecksRequestRecord[] => []);
  const sockets = new Set<Socket>();
  const pendingResponses = new Set<ServerResponse>();
  const pendingTimers = new Set<NodeJS.Timeout>();
  let origin = "";

  const respondJson = (
    response: ServerResponse,
    status: number,
    body: unknown,
    contentType = "application/json",
  ): void => {
    if (response.destroyed || response.writableEnded) return;
    response.writeHead(status, { "content-type": contentType });
    response.end(JSON.stringify(body));
  };

  const schedule = (delayMs: number, run: () => void): void => {
    if (delayMs <= 0) {
      run();
      return;
    }
    const timer = setTimeout(() => {
      pendingTimers.delete(timer);
      run();
    }, delayMs);
    pendingTimers.add(timer);
  };

  const hold = (response: ServerResponse): void => {
    pendingResponses.add(response);
    response.on("close", () => pendingResponses.delete(response));
  };

  const handler = async (
    request: IncomingMessage,
    response: ServerResponse,
  ): Promise<void> => {
    let parsedUrl: URL;
    try {
      parsedUrl = new URL(request.url ?? "/", origin || "https://localhost");
    } catch {
      parsedUrl = new URL("/", "https://localhost");
    }
    const split = splitPairingPath(parsedUrl.pathname);
    const path = split.pathname;
    const method = request.method ?? "GET";
    const headers = headerRecord(request);
    const contentType = headers["content-type"] ?? "";

    if (path === CHECKS_CAPTCHA_PATH) {
      const rawBody = await readBody(request);
      captchaRequests.push({
        method,
        path,
        rawUrl: parsedUrl.pathname,
        query: queryRecord(parsedUrl),
        headers,
        contentType,
        rawBody,
        body: parseBody(contentType, rawBody),
      });
      if (behavior.captchaHang) {
        hold(response);
        return;
      }
      schedule(behavior.captchaDelayMs, () => {
        if (behavior.captchaRawBody !== null) {
          if (response.destroyed || response.writableEnded) return;
          response.writeHead(behavior.captchaStatus, {
            "content-type": behavior.captchaContentType,
          });
          response.end(behavior.captchaRawBody);
          return;
        }
        respondJson(
          response,
          behavior.captchaStatus,
          behavior.captchaBody,
          behavior.captchaContentType,
        );
      });
      return;
    }

    if (path.startsWith(`${CHECKS_HIBP_PATH}/range/`)) {
      const rawBody = await readBody(request);
      const prefix = path.slice(`${CHECKS_HIBP_PATH}/range/`.length);
      hibpRequests.push({
        method,
        path,
        rawUrl: parsedUrl.pathname,
        query: queryRecord(parsedUrl),
        headers,
        contentType,
        rawBody,
        body: parseBody(contentType, rawBody),
      });
      if (behavior.hibpNetworkError) {
        request.socket.destroy();
        response.destroy();
        return;
      }
      if (behavior.hibpHang) {
        hold(response);
        return;
      }
      schedule(behavior.hibpDelayMs, () => {
        if (response.destroyed || response.writableEnded) return;
        if (behavior.hibpStatus < 200 || behavior.hibpStatus >= 300) {
          response.writeHead(behavior.hibpStatus, {
            "content-type": "application/json",
          });
          response.end(JSON.stringify({ error: "synthetic hibp failure" }));
          return;
        }
        const body =
          behavior.hibpRanges[prefix] ??
          (prefix.length === 5 ? behavior.hibpBody : "");
        response.writeHead(200, { "content-type": "text/plain" });
        response.end(body);
      });
      return;
    }

    if (path === CHECKS_BOTID_PATH) {
      const rawBody = await readBody(request);
      botidRequests.push({
        method,
        path,
        rawUrl: parsedUrl.pathname,
        query: queryRecord(parsedUrl),
        headers,
        contentType,
        rawBody,
        body: parseBody(contentType, rawBody),
      });
      if (behavior.botidHang) {
        hold(response);
        return;
      }
      schedule(behavior.botidDelayMs, () => {
        if (behavior.botidRawBody !== null) {
          if (response.destroyed || response.writableEnded) return;
          response.writeHead(behavior.botidStatus, {
            "content-type": "application/json",
          });
          response.end(behavior.botidRawBody);
          return;
        }
        respondJson(response, behavior.botidStatus, behavior.botidBody);
      });
      return;
    }

    request.resume();
    respondJson(response, 404, { error: "not found" });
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
      void withPairingId(pairingId, () => handler(request, response)).catch(
        () => {
          if (!response.headersSent) {
            respondJson(response, 500, { error: "synthetic peer failure" });
          } else {
            response.destroy();
          }
        },
      );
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
    throw new Error("checks peer did not bind to a TCP port");
  }
  origin = `https://localhost:${address.port}`;
  registerFixtureOrigin(origin);
  return {
    url: origin,
    caPath: certificates.caPath,
    caPem: certificates.caPem,
    captchaUrl: `${origin}${CHECKS_CAPTCHA_PATH}`,
    hibpUrl: `${origin}${CHECKS_HIBP_PATH}`,
    botidUrl: `${origin}${CHECKS_BOTID_PATH}`,
    captchaRequests,
    hibpRequests,
    botidRequests,
    behavior,
    setBehavior(patch: Partial<ChecksPeerBehavior>) {
      Object.assign(behavior, patch);
    },
    reset() {
      const defaults = defaultBehavior();
      for (const key of Object.keys(behavior) as Array<
        keyof ChecksPeerBehavior
      >) {
        delete (behavior as unknown as Record<string, unknown>)[key];
      }
      Object.assign(behavior, defaults);
      captchaRequests.length = 0;
      hibpRequests.length = 0;
      botidRequests.length = 0;
    },
    clearRequests() {
      captchaRequests.length = 0;
      hibpRequests.length = 0;
      botidRequests.length = 0;
    },
    async close() {
      unregisterFixtureOrigin(origin);
      for (const timer of pendingTimers) clearTimeout(timer);
      pendingTimers.clear();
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
