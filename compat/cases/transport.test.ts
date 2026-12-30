import {
  createServer,
  type IncomingMessage,
  type ServerResponse,
} from "node:http";
import { createConnection } from "node:net";
import { describe, expect, it } from "bun:test";
import { startProxy, type TestProxy } from "../harness/proxy.js";

type FixtureServer = {
  url: string;
  close(): Promise<void>;
};

type TransportFixture = {
  proxy: TestProxy;
  close(): Promise<void>;
};

type EchoResponse = {
  side: "a" | "b";
  method: string;
  url: string;
  headers: Record<string, string | undefined>;
  rawHeaders: string[];
  cookies: Record<string, string>;
  contentType: string | null;
  body: string;
};

function readBody(request: IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    request.on("data", (chunk: Buffer) => chunks.push(chunk));
    request.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    request.on("error", reject);
  });
}

function listenFixture(
  handler: (request: IncomingMessage, response: ServerResponse) => Promise<void> | void,
): Promise<FixtureServer> {
  const server = createServer((request, response) => {
    Promise.resolve(handler(request, response)).catch(() => {
      if (!response.headersSent) {
        response.writeHead(500, { "content-type": "text/plain" });
      }
      response.end();
    });
  });
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      if (!address || typeof address === "string") {
        server.close();
        reject(new Error("fixture server did not bind to a TCP port"));
        return;
      }
      resolve({
        url: `http://127.0.0.1:${address.port}`,
        close: () =>
          new Promise<void>((resolveClose) => {
            server.close(() => resolveClose());
            server.closeAllConnections();
          }),
      });
    });
  });
}

function parseCookies(header: string | undefined): Record<string, string> {
  const cookies: Record<string, string> = {};
  if (!header) return cookies;
  for (const part of header.split(";")) {
    const separator = part.indexOf("=");
    if (separator < 0) continue;
    const name = part.slice(0, separator).trim();
    const value = part.slice(separator + 1).trim();
    if (name) cookies[name] = value;
  }
  return cookies;
}

async function echoRequest(
  side: "a" | "b",
  request: IncomingMessage,
  response: ServerResponse,
): Promise<void> {
  const body = await readBody(request);
  response.writeHead(200, { "content-type": "application/json" });
  response.end(
    JSON.stringify({
      side,
      method: request.method,
      url: request.url,
      headers: request.headers,
      rawHeaders: request.rawHeaders,
      cookies: parseCookies(request.headers.cookie),
      contentType: request.headers["content-type"] ?? null,
      body,
    }),
  );
}

async function startFixture(): Promise<TransportFixture> {
  const serverA = await listenFixture(async (request, response) => {
    const url = request.url ?? "";
    if (url === "/api/auth/redirect") {
      response.writeHead(302, [
        "Location",
        "/api/auth/seen",
        "Set-Cookie",
        "first=one; Path=/; HttpOnly",
        "Set-Cookie",
        "second=two; Path=/; Expires=Mon, 23 Dec 2030 00:00:00 GMT",
      ]);
      response.end();
      return;
    }
    if (url === "/api/auth/set") {
      response.writeHead(200, [
        "Content-Type",
        "application/json",
        "Set-Cookie",
        "session=synthetic; Path=/api/auth; HttpOnly",
      ]);
      response.end(JSON.stringify({ side: "a" }));
      return;
    }
    if (url === "/api/auth/set-omit") {
      response.writeHead(200, [
        "Content-Type",
        "application/json",
        "Set-Cookie",
        "omitted=yes; Path=/",
      ]);
      response.end(JSON.stringify({ side: "a" }));
      return;
    }
    if (url.startsWith("/api/auth/echo") || url === "/root?x=1") {
      await echoRequest("a", request, response);
      return;
    }
    response.writeHead(404, { "content-type": "application/json" });
    response.end(JSON.stringify({ side: "a", error: "not found" }));
  });
  const serverB = await listenFixture(async (request, response) => {
    const url = request.url ?? "";
    if (url === "/api/auth/seen") {
      response.writeHead(200, { "content-type": "application/json" });
      response.end(JSON.stringify(parseCookies(request.headers.cookie)));
      return;
    }
    if (url.startsWith("/api/auth/echo") || url === "/root?x=1") {
      await echoRequest("b", request, response);
      return;
    }
    response.writeHead(404, { "content-type": "application/json" });
    response.end(JSON.stringify({ side: "b", error: "not found" }));
  });

  let proxy: TestProxy | null = null;
  try {
    proxy = await startProxy({
      origin: "http://127.0.0.1:0",
      basePath: "/api/auth",
      upstreams: { a: serverA.url, b: serverB.url },
    });
  } catch (error) {
    await serverA.close().catch(() => {});
    await serverB.close().catch(() => {});
    throw error;
  }

  const activeProxy = proxy;
  return {
    proxy: activeProxy,
    async close() {
      const errors: unknown[] = [];
      try {
        await activeProxy.close();
      } catch (error) {
        errors.push(error);
      }
      for (const server of [serverA, serverB]) {
        try {
          await server.close();
        } catch (error) {
          errors.push(error);
        }
      }
      if (errors.length > 0) {
        throw errors[0];
      }
    },
  };
}

async function withFixture(run: (proxy: TestProxy) => Promise<void>): Promise<void> {
  const fixture = await startFixture();
  try {
    await run(fixture.proxy);
  } finally {
    await fixture.close();
  }
}

describe("shared-origin test proxy transport", () => {
  it("preserves redirect cookies", async () => {
    await withFixture(async (proxy) => {
      const a = proxy.side("a");
      const b = proxy.side("b");

      const r = await a.get("/redirect");
      expect(r.status).toBe(302);
      expect(r.headers.getSetCookie()).toHaveLength(2);
      expect(r.headers.getSetCookie()).toEqual(
        expect.arrayContaining([
          expect.stringMatching(/^first=one(?:;|$)/),
          expect.stringMatching(
            /^second=two(?:;|$).*Expires=Mon, 23 Dec 2030 00:00:00 GMT/i,
          ),
        ]),
      );
      expect(r.headers.get("location")).toBe("/api/auth/seen");

      const location = r.headers.get("location");
      expect(location).toBeTruthy();
      const followed = await b.get("~" + location);
      expect(followed.status).toBe(200);
      const seen = await followed.json();
      expect(seen).toEqual({ first: "one", second: "two" });
    });
  });

  it("routes named sides and the browser route without application routing headers", async () => {
    await withFixture(async (proxy) => {
      const a = proxy.side("a");
      const b = proxy.side("b");

      const fromA = (await (
        await a.request("/echo?x=1&y=2", { headers: { "x-fixture": "yes" } })
      ).json()) as EchoResponse;
      const fromB = (await (
        await b.request("/echo?x=1&y=2", { headers: { "x-fixture": "yes" } })
      ).json()) as EchoResponse;

      expect(fromA).toMatchObject({
        side: "a",
        method: "GET",
        url: "/api/auth/echo?x=1&y=2",
      });
      expect(fromB).toMatchObject({
        side: "b",
        method: "GET",
        url: "/api/auth/echo?x=1&y=2",
      });
      expect(fromA.headers["x-fixture"]).toBe("yes");
      expect(fromB.headers["x-fixture"]).toBe("yes");
      expect(
        Object.keys(fromA.headers).filter((name) =>
          /(?:peer|side|route)/i.test(name),
        ),
      ).toEqual([]);

      proxy.route("b");
      const browserB = (await (
        await fetch(`${proxy.url}/api/auth/echo`)
      ).json()) as EchoResponse;
      expect(browserB.side).toBe("b");

      proxy.route("a");
      const browserA = (await (
        await fetch(`${proxy.url}/api/auth/echo`)
      ).json()) as EchoResponse;
      expect(browserA.side).toBe("a");
    });
  });

  it("resolves mount-relative and origin-root paths", async () => {
    await withFixture(async (proxy) => {
      const a = proxy.side("a");

      const root = (await (await a.get("~/root?x=1")).json()) as EchoResponse;
      expect(root).toMatchObject({ side: "a", url: "/root?x=1" });

      const relative = (await (
        await a.get("echo/child?q=1")
      ).json()) as EchoResponse;
      expect(relative).toMatchObject({
        side: "a",
        url: "/api/auth/echo/child?q=1",
      });

      await expect(a.get("http://127.0.0.1:1/echo")).rejects.toThrow(/test origin/i);
      await expect(a.get("//example.test/echo")).rejects.toThrow(/test origin/i);
    });
  });

  it("shares one origin-scoped cookie jar and supports credential-free requests", async () => {
    await withFixture(async (proxy) => {
      const a = proxy.side("a");
      const b = proxy.side("b");

      const set = await a.get("/set");
      expect(set.status).toBe(200);
      expect(set.headers.getSetCookie()).toEqual([
        expect.stringContaining("session=synthetic"),
      ]);

      const shared = (await (await b.get("/echo")).json()) as EchoResponse;
      expect(shared.cookies).toEqual({ session: "synthetic" });
      const outsideMount = (await (
        await a.get("~/root?x=1")
      ).json()) as EchoResponse;
      expect(outsideMount.cookies).toEqual({});

      const omitted = (await (
        await a.request("/echo", { credentials: "omit" })
      ).json()) as EchoResponse;
      expect(omitted.cookies).toEqual({});

      const explicit = (await (
        await a.request("/echo", {
          credentials: "omit",
          headers: { cookie: "explicit=yes" },
        })
      ).json()) as EchoResponse;
      expect(explicit.cookies).toEqual({ explicit: "yes" });

      const setOmitted = await a.request("/set-omit", { credentials: "omit" });
      expect(setOmitted.headers.getSetCookie()).toHaveLength(1);
      const afterOmit = (await (await b.get("/echo")).json()) as EchoResponse;
      expect(afterOmit.cookies).toEqual({ session: "synthetic" });

      const posted = (await (
        await a.post("/echo", { hello: "world" })
      ).json()) as EchoResponse;
      expect(posted).toMatchObject({
        side: "a",
        method: "POST",
        contentType: "application/json",
        body: JSON.stringify({ hello: "world" }),
      });
    });
  });

  it("redacts query values from the request log", async () => {
    await withFixture(async (proxy) => {
      const querySecret = "synthetic-query-value-9f3a";
      const response = await proxy
        .side("a")
        .get(`/echo?token=${querySecret}&plain=value`);
      expect(response.status).toBe(200);
      await response.text();
      const logged = proxy.requests[proxy.requests.length - 1]?.path ?? "";
      expect(logged.includes(querySecret)).toBe(false);
      expect(logged).toBe("/api/auth/echo?token=[redacted]&plain=[redacted]");
    });
  });

  it("forwards repeated request header fields without joining them", async () => {
    await withFixture(async (proxy) => {
      const target = new URL(`${proxy.url}/api/auth/echo`);
      const body = await new Promise<string>((resolve, reject) => {
        const socket = createConnection(
          { host: target.hostname, port: Number(target.port) },
          () => {
            socket.write(
              `GET ${target.pathname}${target.search} HTTP/1.1\r\n` +
                `Host: ${target.host}\r\n` +
                `x-repeat: one\r\n` +
                `x-repeat: two\r\n` +
                `x-fixture: yes\r\n` +
                `Connection: close\r\n\r\n`,
            );
          },
        );
        const chunks: Buffer[] = [];
        let settled = false;
        const tryParse = (eof: boolean): void => {
          if (settled) return;
          const raw = Buffer.concat(chunks);
          const sep = raw.indexOf("\r\n\r\n");
          if (sep < 0) {
            if (eof) {
              settled = true;
              reject(new Error("Missing HTTP response header terminator"));
            }
            return;
          }
          const headText = raw.subarray(0, sep).toString("latin1");
          const payload = raw.subarray(sep + 4);
          const clMatch = /^content-length:\s*(\d+)/im.exec(headText);
          if (/transfer-encoding:\s*chunked/i.test(headText)) {
            const decoded: Buffer[] = [];
            let cursor = 0;
            let complete = false;
            while (cursor < payload.length) {
              const lineEnd = payload.indexOf("\r\n", cursor);
              if (lineEnd < 0) break;
              const size = Number.parseInt(
                payload
                  .subarray(cursor, lineEnd)
                  .toString("ascii")
                  .split(";")[0]!
                  .trim(),
                16,
              );
              if (!Number.isFinite(size) || size < 0) break;
              const start = lineEnd + 2;
              if (size === 0) {
                if (payload.length >= start + 2) complete = true;
                break;
              }
              if (payload.length < start + size + 2) break;
              decoded.push(payload.subarray(start, start + size));
              cursor = start + size + 2;
            }
            if (!complete && !eof) return;
            settled = true;
            socket.destroy();
            resolve(Buffer.concat(decoded).toString("utf8"));
            return;
          }
          if (clMatch) {
            const expected = Number.parseInt(clMatch[1]!, 10);
            if (payload.length < expected && !eof) return;
            settled = true;
            socket.destroy();
            resolve(payload.subarray(0, expected).toString("utf8"));
            return;
          }
          if (eof) {
            settled = true;
            resolve(payload.toString("utf8"));
          }
        };
        socket.on("data", (chunk: Buffer) => {
          chunks.push(chunk);
          tryParse(false);
        });
        socket.on("end", () => tryParse(true));
        socket.on("error", reject);
      });
      const echo = JSON.parse(body) as {
        side: string;
        rawHeaders: string[];
      };
      expect(echo.side).toBe("a");
      const repeated: string[] = [];
      for (let index = 0; index < echo.rawHeaders.length; index += 2) {
        if (echo.rawHeaders[index]?.toLowerCase() === "x-repeat") {
          repeated.push(echo.rawHeaders[index + 1] ?? "");
        }
      }
      expect(repeated).toEqual(["one", "two"]);
    });
  });
});
