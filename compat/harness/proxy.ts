import {
  Agent,
  createServer,
  request as httpRequest,
  type ClientRequest,
  type IncomingMessage,
  type ServerResponse,
} from "node:http";
import { createConnection } from "node:net";
import { CookieJar } from "tough-cookie";

export type SideId = "a" | "b";

export type ProxyRequest = {
  side: SideId;
  method: string;
  path: string;
};

export type ProxyRoutePolicy =
  | { kind: "fixed"; side: SideId }
  | { kind: "alternating"; start?: SideId }
  | { kind: "weighted"; a: number; b: number };

export type ProxyFailure = {
  side: SideId;
  method: string;
  path: string;
  status: number;
  reason: string;
};

export type RedactedFailureResult<T> =
  | { ok: true; value: T }
  | { ok: false; error: { name: string; message: string; stack?: string } };

export type SideClient = {
  get(path: string): Promise<Response>;
  post(path: string, body: object): Promise<Response>;
  request(path: string, init: RequestInit): Promise<Response>;
  setCookie(setCookieHeader: string): void;
};

export type TestProxy = {
  url: string;
  side(id: SideId): SideClient;
  route(id: SideId): void;
  currentRoute(): SideId;
  routePolicy(policy: ProxyRoutePolicy): void;
  setUpstreams(upstreams: Record<SideId, string>): void;
  counts(): Record<SideId, number>;
  requests: readonly ProxyRequest[];
  failures: readonly ProxyFailure[];
  close(): Promise<void>;
};

export type StartProxyOptions = {
  origin: string;
  basePath: string;
  upstreams?: Record<SideId, string>;
};

const SELECTOR_KEY = "__bloody_test_peer";
const HOP_BY_HOP_HEADERS = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
]);

function isSideId(value: string): value is SideId {
  return value === "a" || value === "b";
}

function parseLoopbackOrigin(
  value: string,
  label: string,
  allowPortZero: boolean,
): URL {
  if (typeof value !== "string" || value.length === 0) {
    throw new TypeError(`${label} must be a non-empty URL string`);
  }
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new Error(`${label} must be a valid URL`);
  }
  if (url.protocol !== "http:") {
    throw new Error(`${label} must use http`);
  }
  if (url.hostname !== "127.0.0.1" && url.hostname !== "localhost") {
    throw new Error(`${label} must be a loopback 127.0.0.1 or localhost origin`);
  }
  if (url.username || url.password) {
    throw new Error(`${label} must not include credentials`);
  }
  if (url.pathname !== "/" || url.search || url.hash) {
    throw new Error(`${label} must be an origin without a path or query`);
  }
  if (!url.port) {
    throw new Error(`${label} must include an explicit port`);
  }
  const port = Number(url.port);
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    throw new Error(`${label} must include a valid port`);
  }
  if (port === 0 && !allowPortZero) {
    throw new Error(`${label} must use a fixed port`);
  }
  return url;
}

function normalizeBasePath(basePath: string): string {
  if (
    typeof basePath !== "string" ||
    !basePath.startsWith("/") ||
    basePath.startsWith("//") ||
    basePath.includes("?") ||
    basePath.includes("#")
  ) {
    throw new TypeError("basePath must start with a single slash and have no query");
  }
  if (basePath.length > 1 && basePath.endsWith("/")) {
    return basePath.replace(/\/+$/, "") || "/";
  }
  return basePath;
}

function resolveTargetUrl(origin: string, basePath: string, path: string): URL {
  if (typeof path !== "string" || path.length === 0) {
    throw new TypeError("path must be a non-empty string");
  }
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(path) || path.startsWith("//")) {
    throw new Error("Paths must stay on the test origin");
  }
  const originUrl = new URL(origin);
  let target: URL;
  if (path === "~" || path.startsWith("~/")) {
    const rootRelative = path === "~" ? "/" : path.slice(1);
    target = new URL(
      rootRelative.startsWith("/") ? rootRelative : `/${rootRelative}`,
      `${originUrl.origin}/`,
    );
  } else {
    const base = basePath.endsWith("/") ? basePath : `${basePath}/`;
    const mountRelative = path.startsWith("/") ? path.slice(1) : path;
    target = new URL(mountRelative, `${originUrl.origin}${base}`);
  }
  if (target.origin !== originUrl.origin) {
    throw new Error("Paths must stay on the test origin");
  }
  if (target.searchParams.has(SELECTOR_KEY)) {
    throw new Error("Path must not include the reserved test selector");
  }
  return target;
}

class OriginCookieJar {
  private readonly jar = new CookieJar();

  constructor(private readonly origin: string) {}

  private assertOrigin(url: URL): void {
    if (url.origin !== this.origin) {
      throw new Error("Cookie jar is scoped to the test origin");
    }
  }

  getCookieHeader(url: URL): string | undefined {
    this.assertOrigin(url);
    const header = this.jar.getCookieStringSync(url.href);
    return header || undefined;
  }

  store(url: URL, setCookies: readonly string[]): void {
    this.assertOrigin(url);
    for (const cookie of setCookies) {
      try {
        this.jar.setCookieSync(cookie, url.href);
      } catch {
        // Browsers ignore malformed Set-Cookie fields; mirror that behavior.
      }
    }
  }
}

function sendLoopbackWithHttp(
  fetchUrl: string,
  method: string,
  headers: Headers,
  body: string | Uint8Array,
): Promise<Response> {
  return new Promise((resolveResponse, rejectResponse) => {
    const parsed = new URL(fetchUrl);
    const rawHeaders: Record<string, string> = {};
    headers.forEach((value, key) => {
      rawHeaders[key] = value;
    });
    const payload =
      typeof body === "string" ? Buffer.from(body, "utf8") : Buffer.from(body);
    rawHeaders["content-length"] = String(payload.byteLength);
    const req = httpRequest(
      {
        protocol: parsed.protocol,
        hostname: parsed.hostname,
        port: Number(parsed.port),
        method,
        path: `${parsed.pathname}${parsed.search}`,
        headers: rawHeaders,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (chunk: Buffer) => chunks.push(chunk));
        res.on("end", () => {
          const responseHeaders = new Headers();
          for (let index = 0; index < res.rawHeaders.length; index += 2) {
            const name = res.rawHeaders[index];
            const value = res.rawHeaders[index + 1];
            if (name !== undefined && value !== undefined) {
              responseHeaders.append(name, value);
            }
          }
          const status = res.statusCode ?? 502;
          const bodyBytes =
            status === 204 || status === 304 || method === "HEAD"
              ? null
              : Buffer.concat(chunks);
          resolveResponse(
            new Response(bodyBytes, {
              status,
              statusText: res.statusMessage ?? "",
              headers: responseHeaders,
            }),
          );
        });
        res.on("error", rejectResponse);
      },
    );
    req.on("error", rejectResponse);
    req.end(payload);
  });
}

function createSideClient(
  proxyOrigin: string,
  basePath: string,
  id: SideId,
  jar: OriginCookieJar,
): SideClient {
  const isBun = typeof process.versions.bun === "string";
  const send = async (path: string, init: RequestInit = {}): Promise<Response> => {
    const target = resolveTargetUrl(proxyOrigin, basePath, path);
    const separator = target.search ? "&" : "?";
    const fetchUrl = `${target.origin}${target.pathname}${target.search}${separator}${SELECTOR_KEY}=${id}`;
    const useJar = init.credentials !== "omit";
    const headers = new Headers(init.headers);
    if (useJar && !headers.has("cookie")) {
      const cookie = jar.getCookieHeader(target);
      if (cookie) headers.set("cookie", cookie);
    }
    if (isBun && !headers.has("sec-fetch-mode")) {
      headers.set("sec-fetch-mode", "cors");
    }
    if (
      isBun &&
      typeof init.body === "string" &&
      !headers.has("content-type")
    ) {
      headers.set("content-type", "text/plain;charset=UTF-8");
    }
    const method = (init.method ?? "GET").toUpperCase();
    const response =
      isBun &&
      (method === "OPTIONS" || method === "GET" || method === "HEAD") &&
      init.body !== undefined &&
      init.body !== null &&
      (typeof init.body === "string" || init.body instanceof Uint8Array)
        ? await sendLoopbackWithHttp(fetchUrl, method, headers, init.body)
        : await fetch(fetchUrl, {
            ...init,
            method,
            headers,
            redirect: "manual",
          });
    if (useJar) {
      jar.store(target, response.headers.getSetCookie());
    }
    return response;
  };

  return {
    request(path, init) {
      return send(path, init);
    },
    get(path) {
      return send(path, { method: "GET" });
    },
    post(path, body) {
      return send(path, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body),
      });
    },
    setCookie(setCookieHeader) {
      jar.store(new URL(proxyOrigin), [setCookieHeader]);
    },
  };
}

function stripSelector(rawUrl: string): { side: SideId | null; path: string } {
  const queryIndex = rawUrl.indexOf("?");
  if (queryIndex < 0) {
    return { side: null, path: rawUrl };
  }
  const pathname = rawUrl.slice(0, queryIndex);
  const query = rawUrl.slice(queryIndex + 1);
  const parts = query.split("&");
  const kept: string[] = [];
  let side: SideId | null = null;
  let changed = false;
  for (const part of parts) {
    const equals = part.indexOf("=");
    const rawKey = equals < 0 ? part : part.slice(0, equals);
    let key: string;
    try {
      key = decodeURIComponent(rawKey.replace(/\+/g, " "));
    } catch {
      throw new Error("Malformed query string");
    }
    if (key !== SELECTOR_KEY) {
      kept.push(part);
      continue;
    }
    changed = true;
    if (side !== null) {
      throw new Error("Duplicate test selector");
    }
    const rawValue = equals < 0 ? "" : part.slice(equals + 1);
    let value: string;
    try {
      value = decodeURIComponent(rawValue.replace(/\+/g, " "));
    } catch {
      throw new Error("Malformed test selector");
    }
    if (!isSideId(value)) {
      throw new Error("Invalid test selector");
    }
    side = value;
  }
  if (!changed) {
    return { side: null, path: rawUrl };
  }
  const rebuilt = kept.length > 0 ? `${pathname}?${kept.join("&")}` : pathname;
  return { side, path: rebuilt };
}

function connectionTokens(rawHeaders: readonly string[]): Set<string> {
  const tokens = new Set<string>();
  for (let index = 0; index < rawHeaders.length; index += 2) {
    const name = rawHeaders[index];
    if (name?.toLowerCase() !== "connection") continue;
    const value = rawHeaders[index + 1] ?? "";
    for (const token of value.split(",")) {
      const normalized = token.trim().toLowerCase();
      if (normalized) tokens.add(normalized);
    }
  }
  return tokens;
}

function filterHeaders(
  rawHeaders: readonly string[],
  extraSkip: ReadonlySet<string> = new Set(),
): string[] {
  const connection = connectionTokens(rawHeaders);
  const forwarded: string[] = [];
  for (let index = 0; index < rawHeaders.length; index += 2) {
    const name = rawHeaders[index];
    const value = rawHeaders[index + 1];
    if (name === undefined || value === undefined) continue;
    const lower = name.toLowerCase();
    if (
      HOP_BY_HOP_HEADERS.has(lower) ||
      connection.has(lower) ||
      extraSkip.has(lower)
    ) {
      continue;
    }
    forwarded.push(name, value);
  }
  return forwarded;
}

function applyBrowserNavigation(
  headers: readonly string[],
): string[] {
  let requested = false;
  for (let index = 0; index < headers.length; index += 2) {
    const name = headers[index];
    const value = headers[index + 1];
    if (name === undefined || value === undefined) continue;
    if (name.toLowerCase() === "x-bloody-browser-navigation") {
      requested = value === "1" || value.toLowerCase() === "navigate";
    }
  }
  const filtered: string[] = [];
  for (let index = 0; index < headers.length; index += 2) {
    const name = headers[index];
    const value = headers[index + 1];
    if (name === undefined || value === undefined) continue;
    const lower = name.toLowerCase();
    if (lower === "x-bloody-browser-navigation") {
      continue;
    }
    if (
      requested &&
      (lower === "sec-fetch-mode" ||
        lower === "sec-fetch-dest" ||
        lower === "sec-fetch-site")
    ) {
      continue;
    }
    filtered.push(name, value);
  }
  if (!requested) return filtered;
  const out = [...filtered];
  out.push("sec-fetch-mode", "navigate", "sec-fetch-dest", "document");
  out.push("sec-fetch-site", "same-origin");
  return out;
}

function writeError(
  response: ServerResponse,
  status: number,
  message: string,
): void {
  if (!response.headersSent) {
    response.writeHead(status, { "content-type": "text/plain" });
  }
  response.end(message);
}

function redactQueryValues(path: string): string {
  const queryIndex = path.indexOf("?");
  if (queryIndex < 0) return path;
  const pathname = path.slice(0, queryIndex);
  const query = path.slice(queryIndex + 1);
  if (query.length === 0) return pathname;
  const parts = query.split("&").map((part) => {
    const equals = part.indexOf("=");
    return equals < 0 ? part : `${part.slice(0, equals)}=[redacted]`;
  });
  return `${pathname}?${parts.join("&")}`;
}

export function redactProxyText(
  text: string,
  secrets: readonly string[],
): string {
  const ordered = [...new Set(secrets)]
    .filter((secret) => secret.length > 0)
    .sort((left, right) => right.length - left.length);
  let out = text;
  for (const secret of ordered) {
    out = out.split(secret).join("[redacted]");
  }
  return out;
}

export async function captureRedactedFailure<T>(
  run: () => Promise<T>,
  secrets: readonly string[],
): Promise<RedactedFailureResult<T>> {
  try {
    return { ok: true, value: await run() };
  } catch (error) {
    if (error instanceof Error) {
      return {
        ok: false,
        error: {
          name: redactProxyText(error.name, secrets),
          message: redactProxyText(error.message, secrets),
          ...(typeof error.stack === "string"
            ? { stack: redactProxyText(error.stack, secrets) }
            : {}),
        },
      };
    }
    return {
      ok: false,
      error: {
        name: "Error",
        message: redactProxyText(String(error), secrets),
      },
    };
  }
}

function parseUpstreams(
  upstreams: Record<SideId, string>,
): Record<SideId, URL> {
  if (
    typeof upstreams !== "object" ||
    upstreams === null ||
    typeof upstreams.a !== "string" ||
    typeof upstreams.b !== "string"
  ) {
    throw new TypeError("Proxy upstreams must name both a and b");
  }
  return {
    a: parseLoopbackOrigin(upstreams.a, "Upstream a", false),
    b: parseLoopbackOrigin(upstreams.b, "Upstream b", false),
  };
}

export async function startProxy(options: StartProxyOptions): Promise<TestProxy> {
  const originUrl = parseLoopbackOrigin(options.origin, "Proxy origin", true);
  const basePath = normalizeBasePath(options.basePath);
  let upstreams: Partial<Record<SideId, URL>> = options.upstreams
    ? parseUpstreams(options.upstreams)
    : {};
  let proxyHost = originUrl.host;

  const requests: ProxyRequest[] = [];
  const failures: ProxyFailure[] = [];
  const sideCounts: Record<SideId, number> = { a: 0, b: 0 };
  const agent = new Agent({
    keepAlive: typeof process.versions.bun !== "string",
  });
  let browserSide: SideId = "a";
  let activePolicy: ProxyRoutePolicy = { kind: "fixed", side: "a" };
  let policyCursor = 0;

  const chooseUnselectedSide = (): SideId => {
    if (activePolicy.kind === "fixed") {
      browserSide = activePolicy.side;
      return activePolicy.side;
    }
    if (activePolicy.kind === "alternating") {
      const start = activePolicy.start ?? "a";
      const other: SideId = start === "a" ? "b" : "a";
      const picked = policyCursor % 2 === 0 ? start : other;
      policyCursor += 1;
      browserSide = picked;
      return picked;
    }
    const total = activePolicy.a + activePolicy.b;
    const slot = policyCursor % total;
    policyCursor += 1;
    const picked: SideId = slot < activePolicy.a ? "a" : "b";
    browserSide = picked;
    return picked;
  };

  const server = createServer((request: IncomingMessage, response: ServerResponse) => {
    const rawUrl = request.url ?? "";
    if (!rawUrl.startsWith("/") || rawUrl.startsWith("//")) {
      writeError(response, 400, "Invalid request URL");
      return;
    }
    let selected: { side: SideId | null; path: string };
    try {
      selected = stripSelector(rawUrl);
    } catch {
      writeError(response, 400, "Invalid test routing selector");
      return;
    }
    const side = selected.side ?? chooseUnselectedSide();
    const upstreamPath = selected.path;
    const redactedPath = redactQueryValues(upstreamPath);
    const methodName = request.method ?? "GET";
    sideCounts[side] += 1;
    requests.push({
      side,
      method: methodName,
      path: redactedPath,
    });

    const recordFailure = (status: number, reason: string): void => {
      failures.push({
        side,
        method: methodName,
        path: redactedPath,
        status,
        reason,
      });
    };

    const upstream = upstreams[side];
    if (!upstream) {
      recordFailure(502, "missing_upstream");
      writeError(response, 502, "Bad Gateway");
      return;
    }
    const forwardedHeaders = applyBrowserNavigation(
      filterHeaders(request.rawHeaders),
    );
    let hasHost = false;
    for (let index = 0; index < forwardedHeaders.length; index += 2) {
      if (forwardedHeaders[index]?.toLowerCase() === "host") {
        hasHost = true;
        break;
      }
    }
    if (!hasHost) {
      forwardedHeaders.push("Host", proxyHost);
    }

    const hasRepeatedHeader = (headers: readonly string[]): boolean => {
      const seen = new Set<string>();
      for (let index = 0; index < headers.length; index += 2) {
        const name = headers[index]?.toLowerCase();
        if (!name) continue;
        if (seen.has(name)) return true;
        seen.add(name);
      }
      return false;
    };

    const forwardRawHttp = (
      headersToSend: string[],
      bufferedBody: Buffer,
    ): void => {
      const method = (request.method ?? "GET").toUpperCase();
      let head = `${method} ${upstreamPath} HTTP/1.1\r\n`;
      let hasLength = false;
      for (let index = 0; index < headersToSend.length; index += 2) {
        const name = headersToSend[index];
        const value = headersToSend[index + 1];
        if (name === undefined || value === undefined) continue;
        if (name.toLowerCase() === "content-length") hasLength = true;
        head += `${name}: ${value}\r\n`;
      }
      if (bufferedBody.byteLength > 0 && !hasLength) {
        head += `Content-Length: ${String(bufferedBody.byteLength)}\r\n`;
      }
      head += "Connection: close\r\n\r\n";

      const socket = createConnection(
        { host: upstream.hostname, port: Number(upstream.port) },
        () => {
          socket.write(Buffer.from(head, "latin1"));
          if (bufferedBody.byteLength > 0) socket.write(bufferedBody);
        },
      );
      const chunks: Buffer[] = [];
      let finished = false;
      const tryFinish = (eof: boolean): void => {
        if (finished) return;
        const raw = Buffer.concat(chunks);
        const sep = raw.indexOf("\r\n\r\n");
        if (sep < 0) {
          if (eof && !response.headersSent) {
            finished = true;
            writeError(response, 502, "Bad Gateway");
          }
          return;
        }
        const headerLines = raw.subarray(0, sep).toString("latin1").split("\r\n");
        const statusLine = headerLines[0] ?? "";
        const match = /^HTTP\/\d+\.\d+\s+(\d{3})(?:\s+(.*))?$/.exec(statusLine);
        const statusCode = match ? Number(match[1]) : 502;
        const statusMessage = match?.[2] ?? "";
        const rawRespHeaders: string[] = [];
        let contentLength: number | null = null;
        let isChunked = false;
        for (const line of headerLines.slice(1)) {
          const colon = line.indexOf(":");
          if (colon <= 0) continue;
          const name = line.slice(0, colon).trim();
          const value = line.slice(colon + 1).trim();
          rawRespHeaders.push(name, value);
          const lower = name.toLowerCase();
          if (lower === "content-length") {
            const parsed = Number.parseInt(value, 10);
            if (Number.isFinite(parsed) && parsed >= 0) contentLength = parsed;
          } else if (
            lower === "transfer-encoding" &&
            value.toLowerCase().includes("chunked")
          ) {
            isChunked = true;
          }
        }
        let bodyBytes = raw.subarray(sep + 4);
        if (isChunked) {
          const decoded: Buffer[] = [];
          let cursor = 0;
          let complete = false;
          while (cursor < bodyBytes.length) {
            const lineEnd = bodyBytes.indexOf("\r\n", cursor);
            if (lineEnd < 0) break;
            const sizeHex = bodyBytes
              .subarray(cursor, lineEnd)
              .toString("ascii")
              .split(";")[0]!
              .trim();
            const size = Number.parseInt(sizeHex, 16);
            if (!Number.isFinite(size) || size < 0) break;
            const start = lineEnd + 2;
            if (size === 0) {
              if (bodyBytes.length >= start + 2) {
                complete = true;
              }
              break;
            }
            if (bodyBytes.length < start + size + 2) break;
            decoded.push(bodyBytes.subarray(start, start + size));
            cursor = start + size + 2;
          }
          if (!complete && !eof) return;
          bodyBytes = Buffer.concat(decoded);
        } else if (contentLength !== null) {
          if (bodyBytes.length < contentLength && !eof) return;
          bodyBytes = bodyBytes.subarray(0, contentLength);
        } else if (
          statusCode !== 204 &&
          statusCode !== 304 &&
          method !== "HEAD" &&
          !eof
        ) {
          return;
        }
        finished = true;
        socket.destroy();
        const responseHeaders = filterHeaders(rawRespHeaders);
        if (!response.headersSent) {
          response.writeHead(statusCode, statusMessage, responseHeaders);
        }
        response.end(bodyBytes);
      };
      socket.on("data", (chunk: Buffer) => {
        chunks.push(chunk);
        tryFinish(false);
      });
      socket.on("end", () => tryFinish(true));
      socket.on("error", () => {
        recordFailure(502, "upstream_socket_error");
        if (!response.headersSent) {
          writeError(response, 502, "Bad Gateway");
        } else if (!response.writableEnded) {
          response.destroy();
        }
      });
      response.on("close", () => {
        if (!response.writableEnded) socket.destroy();
      });
    };

    const forwardToUpstream = (
      headersToSend: string[],
      bufferedBody?: Buffer,
    ): void => {
      if (
        typeof process.versions.bun === "string" &&
        bufferedBody !== undefined &&
        hasRepeatedHeader(headersToSend)
      ) {
        forwardRawHttp(headersToSend, bufferedBody);
        return;
      }
      let upstreamRequest: ClientRequest;
      try {
        upstreamRequest = httpRequest({
          protocol: "http:",
          hostname: upstream.hostname,
          port: Number(upstream.port),
          method: request.method ?? "GET",
          path: upstreamPath,
          headers: headersToSend,
          agent,
        });
      } catch {
        recordFailure(502, "upstream_request_init_error");
        writeError(response, 502, "Bad Gateway");
        return;
      }

      upstreamRequest.on("response", (upstreamResponse) => {
        const responseHeaders = filterHeaders(upstreamResponse.rawHeaders);
        response.writeHead(
          upstreamResponse.statusCode ?? 502,
          upstreamResponse.statusMessage,
          responseHeaders,
        );
        if (typeof process.versions.bun === "string") {
          const respChunks: Buffer[] = [];
          upstreamResponse.on("data", (chunk: Buffer) => respChunks.push(chunk));
          upstreamResponse.on("end", () => {
            if (!response.writableEnded) {
              response.end(Buffer.concat(respChunks));
            }
          });
          upstreamResponse.on("error", () => {
            if (!response.writableEnded) response.destroy();
          });
        } else {
          upstreamResponse.pipe(response);
          upstreamResponse.on("error", () => {
            if (!response.writableEnded) response.destroy();
          });
        }
      });
      upstreamRequest.on("error", () => {
        recordFailure(502, "upstream_connection_error");
        if (!response.headersSent) {
          writeError(response, 502, "Bad Gateway");
        } else if (!response.writableEnded) {
          response.destroy();
        }
      });
      request.on("error", () => upstreamRequest.destroy());
      response.on("close", () => {
        if (!response.writableEnded) upstreamRequest.destroy();
      });
      if (bufferedBody !== undefined) {
        if (bufferedBody.byteLength > 0) {
          upstreamRequest.end(bufferedBody);
        } else {
          upstreamRequest.end();
        }
      } else {
        request.pipe(upstreamRequest);
      }
    };

    if (typeof process.versions.bun === "string") {
      const chunks: Buffer[] = [];
      request.on("data", (chunk: Buffer) => chunks.push(chunk));
      request.on("end", () => {
        const body = Buffer.concat(chunks);
        const method = (request.method ?? "GET").toUpperCase();
        const sanitized: string[] = [];
        for (let index = 0; index < forwardedHeaders.length; index += 2) {
          const name = forwardedHeaders[index];
          const value = forwardedHeaders[index + 1];
          if (name === undefined || value === undefined) continue;
          if (method === "OPTIONS" && name.toLowerCase() === "content-length") {
            continue;
          }
          sanitized.push(name, value);
        }
        if (method === "OPTIONS" && body.byteLength > 0) {
          sanitized.push("Content-Length", String(body.byteLength));
        }
        forwardToUpstream(sanitized, body);
      });
      request.on("error", () => {
        if (!response.headersSent) writeError(response, 400, "Bad Request");
      });
      return;
    }

    forwardToUpstream(forwardedHeaders);
  });

  try {
    await new Promise<void>((resolve, reject) => {
      server.once("error", reject);
      server.listen(
        Number(originUrl.port),
        originUrl.hostname === "localhost" ? "127.0.0.1" : originUrl.hostname,
        () => resolve(),
      );
    });
  } catch (error) {
    agent.destroy();
    throw error;
  }

  const address = server.address();
  if (!address || typeof address === "string") {
    agent.destroy();
    await new Promise<void>((resolve) => {
      server.close(() => resolve());
      server.closeAllConnections();
    });
    throw new Error("Proxy did not bind to a TCP port");
  }
  const actualUrl = `http://${originUrl.hostname === "localhost" ? "localhost" : "127.0.0.1"}:${address.port}`;
  proxyHost = new URL(actualUrl).host;
  const jar = new OriginCookieJar(actualUrl);

  let closePromise: Promise<void> | null = null;
  return {
    url: actualUrl,
    side(id) {
      if (!isSideId(id)) {
        throw new TypeError("side must be a or b");
      }
      return createSideClient(actualUrl, basePath, id, jar);
    },
    route(id) {
      if (!isSideId(id)) {
        throw new TypeError("route must be a or b");
      }
      browserSide = id;
      activePolicy = { kind: "fixed", side: id };
      policyCursor = 0;
    },
    currentRoute() {
      return browserSide;
    },
    routePolicy(policy) {
      if (policy.kind === "fixed") {
        if (!isSideId(policy.side)) {
          throw new TypeError("fixed routePolicy side must be a or b");
        }
        browserSide = policy.side;
        activePolicy = { kind: "fixed", side: policy.side };
        policyCursor = 0;
        return;
      }
      if (policy.kind === "alternating") {
        const start = policy.start ?? "a";
        if (!isSideId(start)) {
          throw new TypeError("alternating routePolicy start must be a or b");
        }
        browserSide = start;
        activePolicy = { kind: "alternating", start };
        policyCursor = 0;
        return;
      }
      if (
        !Number.isInteger(policy.a) ||
        !Number.isInteger(policy.b) ||
        policy.a < 0 ||
        policy.b < 0 ||
        policy.a + policy.b <= 0
      ) {
        throw new TypeError(
          "weighted routePolicy requires non-negative integer weights summing > 0",
        );
      }
      browserSide = policy.a > 0 ? "a" : "b";
      activePolicy = { kind: "weighted", a: policy.a, b: policy.b };
      policyCursor = 0;
    },
    setUpstreams(next) {
      upstreams = parseUpstreams(next);
    },
    counts() {
      return { a: sideCounts.a, b: sideCounts.b };
    },
    requests,
    failures,
    close() {
      if (closePromise) return closePromise;
      closePromise = (async () => {
        agent.destroy();
        await new Promise<void>((resolve) => {
          server.close(() => resolve());
          server.closeAllConnections();
        });
      })();
      return closePromise;
    },
  };
}
