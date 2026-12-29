import {
  createServer,
  request as httpRequest,
  type IncomingHttpHeaders,
  type IncomingMessage,
  type Server,
  type ServerResponse,
} from "node:http";
import type { AddressInfo } from "node:net";
import { createRequire } from "node:module";
import { dirname, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import type { Pair, Side } from "../harness/pair.js";
import { resolveCompatSdkEntry } from "../harness/reference.js";

const COMPAT_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const compatRequire = createRequire(resolve(COMPAT_ROOT, "package.json"));

export const SSR_INTEGRATIONS = [
  "node",
  "next-js",
  "svelte-kit",
  "solid-start",
  "tanstack-start",
  "tanstack-start-solid",
] as const;

export type SsrIntegrationName = (typeof SSR_INTEGRATIONS)[number];

export type SsrForwardedCookie = {
  name: string;
  value: string;
  options: Record<string, unknown>;
};

export type SsrAuthResponse = {
  status: number;
  bodyText: string;
  setCookies: string[];
  forwardedCookies?: SsrForwardedCookie[];
};

export type SsrSessionPayload = {
  user: { id: string; email: string; name: string };
  session: { id: string; token: string; activeOrganizationId?: string | null };
} | null;

export type SsrPageRender = {
  status: number;
  html: string;
  session: SsrSessionPayload;
  setCookies: string[];
};

export type SsrAuthDispatchInput = {
  method: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
  path: string;
  headers?: Record<string, string>;
  body?: string;
};

export type SsrFixture = {
  readonly integration: SsrIntegrationName;
  route(side: Side): void;
  dispatchAuth(input: SsrAuthDispatchInput): Promise<SsrAuthResponse>;
  renderPage(
    cookieHeader?: string,
    options?: { disableCookieCache?: boolean },
  ): Promise<SsrPageRender>;
  close(): Promise<void>;
};

type BetterAuthCookiesModule = {
  parseSetCookieHeader(
    setCookieHeader: string,
  ): Map<
    string,
    {
      value: string;
      "max-age"?: number;
      expires?: Date;
      domain?: string;
      path?: string;
      secure?: boolean;
      httponly?: boolean;
      samesite?: "strict" | "lax" | "none" | "Strict" | "Lax" | "None";
    }
  >;
  toCookieOptions(attrs: Record<string, unknown>): Record<string, unknown>;
};

type NodeIntegrationModule = {
  toNodeHandler(auth: {
    handler: (request: Request) => Promise<Response>;
  }): (req: IncomingMessage, res: ServerResponse) => Promise<void>;
  fromNodeHeaders(headers: IncomingHttpHeaders): Headers;
};

type NextJsIntegrationModule = {
  toNextJsHandler(auth: {
    handler: (request: Request) => Promise<Response>;
  }): {
    GET(request: Request): Promise<Response>;
    POST(request: Request): Promise<Response>;
    PATCH(request: Request): Promise<Response>;
    PUT(request: Request): Promise<Response>;
    DELETE(request: Request): Promise<Response>;
  };
  nextCookies(): { id: string };
};

type SvelteKitIntegrationModule = {
  svelteKitHandler(input: {
    auth: {
      handler: (request: Request) => Promise<Response>;
      options: { baseURL?: string; basePath?: string };
    };
    event: {
      request: Request;
      url: URL;
      cookies: {
        set(name: string, value: string, opts: Record<string, unknown>): void;
      };
    };
    resolve: (event: unknown) => Promise<Response>;
    building: boolean;
  }): Promise<Response>;
  isAuthPath(
    url: string,
    options: { baseURL?: string; basePath?: string },
  ): boolean;
  sveltekitCookies(getRequestEvent: () => unknown): { id: string };
};

type SolidStartIntegrationModule = {
  toSolidStartHandler(auth: {
    handler: (request: Request) => Promise<Response>;
  }): {
    GET(event: { request: Request }): Promise<Response>;
    POST(event: { request: Request }): Promise<Response>;
    PATCH(event: { request: Request }): Promise<Response>;
    PUT(event: { request: Request }): Promise<Response>;
    DELETE(event: { request: Request }): Promise<Response>;
  };
};

type LoadedIntegrations = {
  cookies: BetterAuthCookiesModule;
  node: NodeIntegrationModule;
  nextJs: NextJsIntegrationModule;
  svelteKit: SvelteKitIntegrationModule;
  solidStart: SolidStartIntegrationModule;
  react: {
    createElement: (
      type: string,
      props: Record<string, unknown> | null,
      ...children: unknown[]
    ) => unknown;
  };
  reactDomServer: {
    renderToString: (element: unknown) => string;
  };
};

let integrationsPromise: Promise<LoadedIntegrations> | null = null;

async function loadIntegrations(): Promise<LoadedIntegrations> {
  if (!integrationsPromise) {
    integrationsPromise = (async () => {
      const [
        cookiesPath,
        nodePath,
        nextJsPath,
        svelteKitPath,
        solidStartPath,
        tanstackPath,
        tanstackSolidPath,
      ] = await Promise.all([
        resolveCompatSdkEntry("better-auth/cookies"),
        resolveCompatSdkEntry("better-auth/node"),
        resolveCompatSdkEntry("better-auth/next-js"),
        resolveCompatSdkEntry("better-auth/svelte-kit"),
        resolveCompatSdkEntry("better-auth/solid-start"),
        resolveCompatSdkEntry("better-auth/tanstack-start"),
        resolveCompatSdkEntry("better-auth/tanstack-start/solid"),
      ]);
      // Confirm both TanStack Start integration modules load cleanly from the pinned SDK.
      const [
        cookies,
        node,
        nextJs,
        svelteKit,
        solidStart,
        tanstack,
        tanstackSolid,
        react,
        reactDomServer,
      ] = await Promise.all([
        import(pathToFileURL(cookiesPath).href) as Promise<BetterAuthCookiesModule>,
        import(pathToFileURL(nodePath).href) as Promise<NodeIntegrationModule>,
        import(pathToFileURL(nextJsPath).href) as Promise<NextJsIntegrationModule>,
        import(
          pathToFileURL(svelteKitPath).href
        ) as Promise<SvelteKitIntegrationModule>,
        import(
          pathToFileURL(solidStartPath).href
        ) as Promise<SolidStartIntegrationModule>,
        import(pathToFileURL(tanstackPath).href) as Promise<{
          tanstackStartCookies: () => { id: string };
        }>,
        import(pathToFileURL(tanstackSolidPath).href) as Promise<{
          tanstackStartCookies: () => { id: string };
        }>,
        import(
          pathToFileURL(compatRequire.resolve("react")).href
        ) as Promise<LoadedIntegrations["react"]>,
        import(
          pathToFileURL(compatRequire.resolve("react-dom/server")).href
        ) as Promise<LoadedIntegrations["reactDomServer"]>,
      ]);
      if (nextJs.nextCookies().id !== "next-cookies") {
        throw new Error("Unexpected better-auth/next-js nextCookies plugin id");
      }
      if (
        svelteKit.sveltekitCookies(() => undefined).id !== "sveltekit-cookies"
      ) {
        throw new Error(
          "Unexpected better-auth/svelte-kit sveltekitCookies plugin id",
        );
      }
      if (tanstack.tanstackStartCookies().id !== "tanstack-start-cookies") {
        throw new Error("Unexpected better-auth/tanstack-start plugin id");
      }
      if (
        tanstackSolid.tanstackStartCookies().id !==
        "tanstack-start-cookies-solid"
      ) {
        throw new Error("Unexpected better-auth/tanstack-start/solid plugin id");
      }
      return {
        cookies,
        node,
        nextJs,
        svelteKit,
        solidStart,
        react,
        reactDomServer,
      };
    })();
  }
  return integrationsPromise;
}

/// Forward a Web Request to a pair side while preserving every repeated
/// Set-Cookie header separately without comma-combining.
export async function forwardRequestToSide(
  side: Side,
  basePath: string,
  request: Request,
): Promise<Response> {
  const url = new URL(request.url);
  const normalizedBase = basePath.endsWith("/")
    ? basePath.slice(0, -1)
    : basePath;
  let relativePath = url.pathname;
  if (relativePath.startsWith(normalizedBase)) {
    relativePath = relativePath.slice(normalizedBase.length) || "/";
  }
  const pathWithQuery = `${relativePath}${url.search}`;
  const forwardedHeaders: Record<string, string> = {};
  request.headers.forEach((value, key) => {
    const lower = key.toLowerCase();
    if (lower === "host" || lower === "content-length") return;
    forwardedHeaders[key] = value;
  });

  const hasBody =
    request.method !== "GET" && request.method !== "HEAD" && request.body !== null;
  const bodyText = hasBody ? await request.text() : undefined;
  const upstream = await side.request(pathWithQuery, {
    credentials: "omit",
    method: request.method,
    headers: forwardedHeaders,
    ...(bodyText !== undefined ? { body: bodyText } : {}),
  });

  const responseHeaders = new Headers();
  upstream.headers.forEach((value, key) => {
    if (key.toLowerCase() === "set-cookie") return;
    responseHeaders.append(key, value);
  });
  for (const cookie of upstream.headers.getSetCookie()) {
    responseHeaders.append("set-cookie", cookie);
  }
  const bytes = await upstream.arrayBuffer();
  return new Response(bytes, {
    status: upstream.status,
    statusText: upstream.statusText,
    headers: responseHeaders,
  });
}

/// Assert every expected cookie name appears as its own distinct Set-Cookie
/// header entry without being comma-combined into another Set-Cookie line.
export function assertSeparateSetCookies(
  setCookies: readonly string[],
  expectedNames: readonly string[],
): void {
  const parsedNames = setCookies.map((header) => {
    const first = header.split(";")[0]?.trim() ?? "";
    const eq = first.indexOf("=");
    return eq > 0 ? first.slice(0, eq).trim() : first;
  });
  for (const expectedName of expectedNames) {
    if (!parsedNames.includes(expectedName)) {
      throw new Error(
        `Missing expected Set-Cookie "${expectedName}" in ${JSON.stringify(setCookies)}`,
      );
    }
  }
  // Verify no single Set-Cookie header contains a comma-combined second Better Auth cookie.
  for (const header of setCookies) {
    const matches = header.match(/better-auth\.[a-z_]+=/g) ?? [];
    if (matches.length > 1) {
      throw new Error(
        `Set-Cookie header was illegally comma-combined: ${header}`,
      );
    }
  }
  if (setCookies.length < expectedNames.length) {
    throw new Error(
      `Expected at least ${expectedNames.length} separate Set-Cookie headers, got ${setCookies.length}`,
    );
  }
}

function collectForwardedCookies(
  cookiesMod: BetterAuthCookiesModule,
  setCookies: readonly string[],
  defaultPath?: string,
): SsrForwardedCookie[] {
  const collected: SsrForwardedCookie[] = [];
  for (const header of setCookies) {
    const parsed = cookiesMod.parseSetCookieHeader(header);
    for (const [name, attrs] of parsed) {
      if (!name) continue;
      const opts = cookiesMod.toCookieOptions(attrs);
      if (defaultPath && !opts.path) {
        opts.path = defaultPath;
      }
      collected.push({ name, value: attrs.value, options: opts });
    }
  }
  return collected;
}

function escapeHtml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function renderHtmlEnvelope(
  integration: SsrIntegrationName,
  session: SsrSessionPayload,
  mods: LoadedIntegrations,
): string {
  if (integration === "next-js" || integration === "tanstack-start") {
    return mods.reactDomServer.renderToString(
      mods.react.createElement(
        "main",
        { "data-ssr": integration },
        session ? session.user.email : "anonymous",
      ),
    );
  }
  const label = session ? escapeHtml(session.user.email) : "anonymous";
  return `<main data-ssr="${integration}">${label}</main>`;
}

async function rawNodeHttpRequest(input: {
  port: number;
  method: string;
  path: string;
  headers: Record<string, string>;
  body?: string;
}): Promise<{
  status: number;
  bodyText: string;
  setCookies: string[];
}> {
  return await new Promise((resolvePromise, rejectPromise) => {
    const req = httpRequest(
      {
        hostname: "127.0.0.1",
        port: input.port,
        method: input.method,
        path: input.path,
        headers: input.headers,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (chunk: Buffer | string) => {
          chunks.push(typeof chunk === "string" ? Buffer.from(chunk) : chunk);
        });
        res.on("end", () => {
          const rawSetCookie = res.headers["set-cookie"];
          const setCookies = Array.isArray(rawSetCookie)
            ? rawSetCookie
            : typeof rawSetCookie === "string"
              ? [rawSetCookie]
              : [];
          resolvePromise({
            status: res.statusCode ?? 0,
            bodyText: Buffer.concat(chunks).toString("utf8"),
            setCookies,
          });
        });
      },
    );
    req.on("error", rejectPromise);
    if (input.body !== undefined) {
      req.write(input.body);
    }
    req.end();
  });
}

export async function createSsrFixture(
  integration: SsrIntegrationName,
  pair: Pair,
): Promise<SsrFixture> {
  const mods = await loadIntegrations();
  let activeSide: Side = pair.a;
  const origin = pair.profile.origin;
  const basePath = pair.profile.basePath;

  const auth = {
    options: {
      baseURL: origin,
      basePath,
    },
    handler: async (request: Request): Promise<Response> =>
      await forwardRequestToSide(activeSide, basePath, request),
  };

  const fetchSsrSession = async (
    headers: Headers,
    disableCookieCache = false,
  ): Promise<{ session: SsrSessionPayload; setCookies: string[] }> => {
    const reqHeaders = new Headers();
    const cookie = headers.get("cookie");
    if (cookie) reqHeaders.set("cookie", cookie);
    reqHeaders.set("origin", origin);
    const query = disableCookieCache ? "?disableCookieCache=true" : "";
    const res = await auth.handler(
      new Request(`${origin}${basePath}/get-session${query}`, {
        method: "GET",
        headers: reqHeaders,
      }),
    );
    const setCookies = res.headers.getSetCookie();
    if (res.status !== 200) {
      return { session: null, setCookies };
    }
    const text = await res.text();
    if (!text) return { session: null, setCookies };
    const parsed = JSON.parse(text) as SsrSessionPayload;
    return { session: parsed && parsed.user ? parsed : null, setCookies };
  };

  if (integration === "node") {
    const nodeAuthHandler = mods.node.toNodeHandler(auth);
    const server: Server = createServer((req, res) => {
      const reqUrl = req.url ?? "/";
      if (reqUrl.startsWith(basePath)) {
        void nodeAuthHandler(req, res);
        return;
      }
      if (reqUrl.startsWith("/ssr-page")) {
        void (async () => {
          const parsedReqUrl = new URL(reqUrl, origin);
          const disableCache =
            parsedReqUrl.searchParams.get("disableCookieCache") === "true";
          const webHeaders = mods.node.fromNodeHeaders(req.headers);
          const { session, setCookies } = await fetchSsrSession(
            webHeaders,
            disableCache,
          );
          const html = renderHtmlEnvelope("node", session, mods);
          if (setCookies.length > 0) {
            res.setHeader("set-cookie", setCookies);
          }
          res.statusCode = 200;
          res.setHeader("content-type", "application/json");
          res.end(JSON.stringify({ html, session }));
        })();
        return;
      }
      res.statusCode = 404;
      res.end("not found");
    });

    await new Promise<void>((resolveListen, rejectListen) => {
      server.once("error", rejectListen);
      server.listen(0, "127.0.0.1", () => {
        server.off("error", rejectListen);
        resolveListen();
      });
    });
    const address = server.address() as AddressInfo;

    return {
      integration,
      route(side) {
        activeSide = side;
      },
      async dispatchAuth(input) {
        const res = await rawNodeHttpRequest({
          port: address.port,
          method: input.method,
          path: `${basePath}${input.path}`,
          headers: input.headers ?? {},
          ...(input.body !== undefined ? { body: input.body } : {}),
        });
        return {
          status: res.status,
          bodyText: res.bodyText,
          setCookies: res.setCookies,
        };
      },
      async renderPage(cookieHeader, options) {
        const query = options?.disableCookieCache
          ? "?disableCookieCache=true"
          : "";
        const res = await rawNodeHttpRequest({
          port: address.port,
          method: "GET",
          path: `/ssr-page${query}`,
          headers: cookieHeader ? { cookie: cookieHeader } : {},
        });
        const payload = JSON.parse(res.bodyText) as {
          html: string;
          session: SsrSessionPayload;
        };
        return {
          status: res.status,
          html: payload.html,
          session: payload.session,
          setCookies: res.setCookies,
        };
      },
      async close() {
        await new Promise<void>((resolveClose, rejectClose) => {
          server.close((err) => (err ? rejectClose(err) : resolveClose()));
        });
      },
    };
  }

  if (integration === "next-js") {
    const handlers = mods.nextJs.toNextJsHandler(auth);
    return {
      integration,
      route(side) {
        activeSide = side;
      },
      async dispatchAuth(input) {
        const req = new Request(`${origin}${basePath}${input.path}`, {
          method: input.method,
          headers: input.headers ?? {},
          ...(input.body !== undefined ? { body: input.body } : {}),
        });
        const res = await handlers[input.method](req);
        const setCookies = res.headers.getSetCookie();
        const forwardedCookies = collectForwardedCookies(mods.cookies, setCookies);
        return {
          status: res.status,
          bodyText: await res.text(),
          setCookies,
          forwardedCookies,
        };
      },
      async renderPage(cookieHeader, options) {
        const headers = new Headers();
        if (cookieHeader) headers.set("cookie", cookieHeader);
        const { session, setCookies } = await fetchSsrSession(
          headers,
          Boolean(options?.disableCookieCache),
        );
        const html = renderHtmlEnvelope("next-js", session, mods);
        return { status: 200, html, session, setCookies };
      },
      async close() {},
    };
  }

  if (integration === "svelte-kit") {
    return {
      integration,
      route(side) {
        activeSide = side;
      },
      async dispatchAuth(input) {
        const url = new URL(`${origin}${basePath}${input.path}`);
        if (!mods.svelteKit.isAuthPath(url.toString(), auth.options)) {
          throw new Error(`Expected SvelteKit auth path for ${url.toString()}`);
        }
        const eventCookies: SsrForwardedCookie[] = [];
        const event = {
          request: new Request(url, {
            method: input.method,
            headers: input.headers ?? {},
            ...(input.body !== undefined ? { body: input.body } : {}),
          }),
          url,
          cookies: {
            set(name: string, value: string, opts: Record<string, unknown>) {
              eventCookies.push({ name, value, options: opts });
            },
          },
        };
        const res = await mods.svelteKit.svelteKitHandler({
          auth,
          event,
          resolve: async () => new Response("unexpected resolve", { status: 500 }),
          building: false,
        });
        const setCookies = res.headers.getSetCookie();
        for (const cookie of collectForwardedCookies(mods.cookies, setCookies, "/")) {
          event.cookies.set(cookie.name, cookie.value, cookie.options);
        }
        return {
          status: res.status,
          bodyText: await res.text(),
          setCookies,
          forwardedCookies: eventCookies,
        };
      },
      async renderPage(cookieHeader, options) {
        const url = new URL(`${origin}/ssr-page`);
        const headers = new Headers();
        if (cookieHeader) headers.set("cookie", cookieHeader);
        const request = new Request(url, { method: "GET", headers });
        let renderedSession: SsrSessionPayload = null;
        let renderedCookies: string[] = [];
        const res = await mods.svelteKit.svelteKitHandler({
          auth,
          event: {
            request,
            url,
            cookies: {
              set() {},
            },
          },
          resolve: async () => {
            const fetched = await fetchSsrSession(
              request.headers,
              Boolean(options?.disableCookieCache),
            );
            renderedSession = fetched.session;
            renderedCookies = fetched.setCookies;
            const outHeaders = new Headers({ "content-type": "text/html" });
            for (const c of fetched.setCookies) {
              outHeaders.append("set-cookie", c);
            }
            return new Response(
              renderHtmlEnvelope("svelte-kit", renderedSession, mods),
              { status: 200, headers: outHeaders },
            );
          },
          building: false,
        });
        return {
          status: res.status,
          html: await res.text(),
          session: renderedSession,
          setCookies: renderedCookies,
        };
      },
      async close() {},
    };
  }

  if (integration === "solid-start") {
    const handlers = mods.solidStart.toSolidStartHandler(auth);
    return {
      integration,
      route(side) {
        activeSide = side;
      },
      async dispatchAuth(input) {
        const request = new Request(`${origin}${basePath}${input.path}`, {
          method: input.method,
          headers: input.headers ?? {},
          ...(input.body !== undefined ? { body: input.body } : {}),
        });
        const res = await handlers[input.method]({ request });
        return {
          status: res.status,
          bodyText: await res.text(),
          setCookies: res.headers.getSetCookie(),
        };
      },
      async renderPage(cookieHeader, options) {
        const headers = new Headers();
        if (cookieHeader) headers.set("cookie", cookieHeader);
        const { session, setCookies } = await fetchSsrSession(
          headers,
          Boolean(options?.disableCookieCache),
        );
        const html = renderHtmlEnvelope("solid-start", session, mods);
        return { status: 200, html, session, setCookies };
      },
      async close() {},
    };
  }

  // tanstack-start (React) and tanstack-start-solid (Solid) server handlers
  // forward every Set-Cookie header separately via tanstackStartCookies semantics.
  return {
    integration,
    route(side) {
      activeSide = side;
    },
    async dispatchAuth(input) {
      const request = new Request(`${origin}${basePath}${input.path}`, {
        method: input.method,
        headers: input.headers ?? {},
        ...(input.body !== undefined ? { body: input.body } : {}),
      });
      const res = await auth.handler(request);
      const setCookies = res.headers.getSetCookie();
      const forwardedCookies = collectForwardedCookies(mods.cookies, setCookies);
      return {
        status: res.status,
        bodyText: await res.text(),
        setCookies,
        forwardedCookies,
      };
    },
    async renderPage(cookieHeader, options) {
      const headers = new Headers();
      if (cookieHeader) headers.set("cookie", cookieHeader);
      const { session, setCookies } = await fetchSsrSession(
        headers,
        Boolean(options?.disableCookieCache),
      );
      const html = renderHtmlEnvelope(integration, session, mods);
      return { status: 200, html, session, setCookies };
    },
    async close() {},
  };
}
