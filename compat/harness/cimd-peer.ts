import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { createServer, type Server } from "node:https";
import type { Socket } from "node:net";
import { join } from "node:path";
import { prefixFixturePath, splitPairingPath } from "./fixture-origins.js";
import { currentPairingId, registerPairingCleanupForId } from "./ownership.js";

export type CimdPeerDocument = {
  status?: number;
  headers?: Record<string, string>;
  contentType?: string;
  body?: string;
  json?: unknown;
  delayMs?: number;
  etag?: string;
  omitContentType?: boolean;
};

export type CimdPeerRequest = {
  method: string;
  path: string;
  headers: Record<string, string>;
};

export type CimdPeer = {
  origin: string;
  hostname: string;
  port: number;
  caPath: string;
  caPem: string;
  documentUrl(path: string): string;
  setDocument(path: string, document: CimdPeerDocument): void;
  clearDocument(path: string): void;
  readonly requests: CimdPeerRequest[];
  clearRequests(): void;
  close(): Promise<void>;
};

type CimdPeerState = {
  documents: Map<string, CimdPeerDocument>;
  requests: CimdPeerRequest[];
};

function openssl(args: string[]): void {
  const result = spawnSync("openssl", args, { encoding: "utf8", timeout: 30_000 });
  if (result.status !== 0) {
    throw new Error(`openssl failed: ${result.stderr}`);
  }
}

export async function startCimdPeer(): Promise<CimdPeer> {
  const directory = await mkdtemp("/tmp/opencode/bloody-auth-cimd-");
  const hostname = `cimd-${randomBytes(6).toString("hex")}.example.test`;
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
    "-subj", "/CN=Bloody Auth CIMD Test CA",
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
  const states = new Map<string, CimdPeerState>();
  const stateFor = (pairingId: string): CimdPeerState => {
    let current = states.get(pairingId);
    if (!current) {
      current = { documents: new Map(), requests: [] };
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
        const requestUrl = new URL(request.url ?? "/", origin || "https://localhost");
        const split = splitPairingPath(requestUrl.pathname);
        {
          const current = stateFor(split.pairingId);
          const headers: Record<string, string> = {};
          for (const [key, value] of Object.entries(request.headers)) {
            if (Array.isArray(value)) headers[key.toLowerCase()] = value.join(", ");
            else if (typeof value === "string") headers[key.toLowerCase()] = value;
          }
          current.requests.push({
            method: request.method ?? "GET",
            path: split.pathname,
            headers,
          });
          request.resume();
          const document = current.documents.get(split.pathname);
          if (!document) {
            response.writeHead(404, { "content-type": "application/json" });
            response.end(JSON.stringify({ error: "not_found" }));
            return;
          }
          if (typeof document.delayMs === "number" && document.delayMs > 0) {
            await new Promise((resolveDelay) => setTimeout(resolveDelay, document.delayMs));
          }
          const status = document.status ?? 200;
          if (
            document.etag !== undefined &&
            status === 200 &&
            headers["if-none-match"] === document.etag
          ) {
            response.writeHead(304, {
              ...(document.headers ?? {}),
              etag: document.etag,
            });
            response.end();
            return;
          }
          const responseHeaders: Record<string, string> = {
            ...(document.headers ?? {}),
          };
          if (!document.omitContentType && document.contentType === undefined) {
            responseHeaders["content-type"] = "application/json";
          } else if (document.contentType !== undefined) {
            responseHeaders["content-type"] = document.contentType;
          }
          if (document.etag !== undefined) responseHeaders.etag = document.etag;
          const bodyText =
            document.body !== undefined
              ? document.body
              : document.json !== undefined
                ? JSON.stringify(document.json)
                : "";
          response.writeHead(status, responseHeaders);
          response.end(request.method === "HEAD" ? undefined : bodyText);
        }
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
    throw new Error("CIMD peer did not bind to a TCP port");
  }
  origin = `https://${hostname}:${address.port}`;
  return {
    origin,
    hostname,
    port: address.port,
    caPath: caCert,
    caPem,
    documentUrl(path: string): string {
      const pairingId = currentPairingId() ?? "";
      return `${origin}${prefixFixturePath(path, pairingId)}`;
    },
    setDocument(path: string, document: CimdPeerDocument): void {
      stateFor(currentPairingId() ?? "").documents.set(path, document);
    },
    clearDocument(path: string): void {
      stateFor(currentPairingId() ?? "").documents.delete(path);
    },
    get requests(): CimdPeerRequest[] {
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
