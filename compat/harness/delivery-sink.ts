import { execFile } from "node:child_process";
import {
  chmod,
  mkdir,
  mkdtemp,
  readFile,
  rm,
  writeFile,
} from "node:fs/promises";
import { createServer, type Server } from "node:https";
import type { Socket } from "node:net";
import { join } from "node:path";
import { promisify } from "node:util";
import {
  prefixFixturePath,
  registerFixtureOrigin,
  splitPairingPath,
  unregisterFixtureOrigin,
} from "./fixture-origins.js";
import {
  currentPairingId,
  registerPairingCleanupForId,
} from "./ownership.js";
import { isRecord } from "./peer-common.js";

const execFileAsync = promisify(execFile);

export type DeliveryCertificates = {
  directory: string;
  caPath: string;
  caPem: string;
  serverCertPath: string;
  serverKeyPath: string;
  serverCertPem: string;
  serverKeyPem: string;
  untrustedCertPath: string;
  untrustedKeyPath: string;
  untrustedCertPem: string;
  untrustedKeyPem: string;
  close(): Promise<void>;
};

export async function generateDeliveryCertificates(): Promise<DeliveryCertificates> {
  await mkdir("/tmp/opencode", { recursive: true });
  const directory = await mkdtemp("/tmp/opencode/bloody-auth-delivery-");
  try {
    const tlsDir = join(directory, "tls");
    await mkdir(tlsDir, { mode: 0o700 });
    const caKey = join(tlsDir, "ca.key");
    const caPath = join(tlsDir, "ca.crt");
    const serverKeyPath = join(tlsDir, "server.key");
    const serverCsr = join(tlsDir, "server.csr");
    const serverCertPath = join(tlsDir, "server.crt");
    const serverExt = join(tlsDir, "server.ext");
    const untrustedKeyPath = join(tlsDir, "untrusted.key");
    const untrustedCertPath = join(tlsDir, "untrusted.crt");
    const untrustedExt = join(tlsDir, "untrusted.ext");

    await execFileAsync("openssl", [
      "req",
      "-x509",
      "-newkey",
      "rsa:2048",
      "-nodes",
      "-keyout",
      caKey,
      "-out",
      caPath,
      "-days",
      "2",
      "-subj",
      "/CN=bloody-auth-delivery-test-ca",
      "-addext",
      "basicConstraints=critical,CA:TRUE",
      "-addext",
      "keyUsage=critical,keyCertSign,cRLSign",
    ]);
    await execFileAsync("openssl", [
      "req",
      "-newkey",
      "rsa:2048",
      "-nodes",
      "-keyout",
      serverKeyPath,
      "-out",
      serverCsr,
      "-subj",
      "/CN=localhost",
    ]);
    await writeFile(
      serverExt,
      [
        "basicConstraints=critical,CA:FALSE",
        "keyUsage=critical,digitalSignature,keyEncipherment",
        "extendedKeyUsage=serverAuth",
        "subjectAltName=DNS:localhost,IP:127.0.0.1",
        "",
      ].join("\n"),
      "utf8",
    );
    await execFileAsync("openssl", [
      "x509",
      "-req",
      "-in",
      serverCsr,
      "-CA",
      caPath,
      "-CAkey",
      caKey,
      "-CAcreateserial",
      "-out",
      serverCertPath,
      "-days",
      "2",
      "-sha256",
      "-extfile",
      serverExt,
    ]);

    await execFileAsync("openssl", [
      "req",
      "-newkey",
      "rsa:2048",
      "-nodes",
      "-keyout",
      untrustedKeyPath,
      "-out",
      untrustedCertPath,
      "-days",
      "2",
      "-subj",
      "/CN=localhost",
    ]);
    await writeFile(
      untrustedExt,
      [
        "basicConstraints=critical,CA:FALSE",
        "keyUsage=critical,digitalSignature,keyEncipherment",
        "extendedKeyUsage=serverAuth",
        "subjectAltName=DNS:localhost,IP:127.0.0.1",
        "",
      ].join("\n"),
      "utf8",
    );
    // Self-signed untrusted certificate (not signed by the test CA).
    await execFileAsync("openssl", [
      "x509",
      "-req",
      "-in",
      untrustedCertPath,
      "-signkey",
      untrustedKeyPath,
      "-out",
      untrustedCertPath,
      "-days",
      "2",
      "-sha256",
      "-extfile",
      untrustedExt,
    ]);

    for (const path of [caKey, caPath, serverKeyPath, serverCertPath, untrustedKeyPath, untrustedCertPath]) {
      await chmod(path, path.endsWith(".key") ? 0o600 : 0o644);
    }
    const caPem = await readFile(caPath, "utf8");
    const serverCertPem = await readFile(serverCertPath, "utf8");
    const serverKeyPem = await readFile(serverKeyPath, "utf8");
    const untrustedCertPem = await readFile(untrustedCertPath, "utf8");
    const untrustedKeyPem = await readFile(untrustedKeyPath, "utf8");
    return {
      directory,
      caPath,
      caPem,
      serverCertPath,
      serverKeyPath,
      serverCertPem,
      serverKeyPem,
      untrustedCertPath,
      untrustedKeyPath,
      untrustedCertPem,
      untrustedKeyPem,
      async close() {
        await rm(directory, { recursive: true, force: true });
      },
    };
  } catch (error) {
    await rm(directory, { recursive: true, force: true }).catch(() => {});
    throw error;
  }
}

export type DeliveryReceipt = {
  channel: string;
  recipient: string;
  template: string;
  body: string;
  link: string;
  authorized: boolean;
};

export type DeliverySinkBehavior =
  | "success"
  | "redirect"
  | "timeout"
  | "status503";

export type DeliverySinkOptions = {
  certPem: string;
  keyPem: string;
  tokens: Record<string, string>;
  behavior?: DeliverySinkBehavior;
};

export type DeliverySink = {
  url: string;
  receipts: DeliveryReceipt[];
  redirectedRequests: number;
  attempts: number;
  clearReceipts(): void;
  clearCounters(): void;
  close(): Promise<void>;
};

export async function startDeliverySink(
  options: DeliverySinkOptions,
): Promise<DeliverySink> {
  const receiptEntries: Array<{
    receipt: DeliveryReceipt;
    pairingId: string | undefined;
  }> = [];
  const registeredPairings = new Set<string>();
  let totalRedirectedRequests = 0;
  let totalAttempts = 0;
  const redirectedByPairing = new Map<string, number>();
  const attemptsByPairing = new Map<string, number>();
  let origin = "";
  const sockets = new Set<Socket>();
  const pendingResponses = new Set<import("node:http").ServerResponse>();
  const behavior = options.behavior ?? "success";

  const clearReceipts = (): void => {
    const pairingId = currentPairingId();
    if (!pairingId) {
      receiptEntries.length = 0;
      return;
    }
    for (let index = receiptEntries.length - 1; index >= 0; index -= 1) {
      if (receiptEntries[index]!.pairingId === pairingId) {
        receiptEntries.splice(index, 1);
      }
    }
  };

  const visibleReceipts = (): DeliveryReceipt[] => {
    const pairingId = currentPairingId();
    if (!pairingId) return receiptEntries.map((entry) => entry.receipt);
    return receiptEntries
      .filter((entry) => entry.pairingId === pairingId)
      .map((entry) => entry.receipt);
  };

  const handler = (
    request: import("node:http").IncomingMessage,
    response: import("node:http").ServerResponse,
  ): void => {
    totalAttempts += 1;
    let requestUrl: URL;
    try {
      requestUrl = new URL(request.url ?? "/", origin || "https://localhost");
    } catch {
      requestUrl = new URL("/", "https://localhost");
    }
    const split = splitPairingPath(requestUrl.pathname);
    const path = split.pathname;
    const pairingId = split.pairingId || undefined;
    if (pairingId && !registeredPairings.has(pairingId)) {
      registeredPairings.add(pairingId);
      registerPairingCleanupForId(pairingId, () => {
        for (let index = receiptEntries.length - 1; index >= 0; index -= 1) {
          if (receiptEntries[index]!.pairingId === pairingId) {
            receiptEntries.splice(index, 1);
          }
        }
        redirectedByPairing.delete(pairingId);
        attemptsByPairing.delete(pairingId);
        registeredPairings.delete(pairingId);
      });
    }
    if (pairingId) {
      attemptsByPairing.set(
        pairingId,
        (attemptsByPairing.get(pairingId) ?? 0) + 1,
      );
    }
    if (path === "/redirect-target") {
      totalRedirectedRequests += 1;
      if (pairingId) {
        redirectedByPairing.set(
          pairingId,
          (redirectedByPairing.get(pairingId) ?? 0) + 1,
        );
      }
      request.resume();
      response.writeHead(200, { "content-type": "application/json" });
      response.end(JSON.stringify({ redirected: true }));
      return;
    }
    if (behavior === "timeout" || path === "/timeout") {
      request.resume();
      pendingResponses.add(response);
      response.on("close", () => pendingResponses.delete(response));
      return;
    }
    if (behavior === "redirect" || path === "/redirect") {
      request.resume();
      response.writeHead(302, {
        location: `${origin}${prefixFixturePath("/redirect-target", pairingId ?? "")}`,
        "content-type": "application/json",
      });
      response.end(JSON.stringify({ redirect: true }));
      return;
    }
    if (behavior === "status503" || path === "/status503") {
      request.resume();
      response.writeHead(503, { "content-type": "application/json" });
      response.end(JSON.stringify({ error: "synthetic 503" }));
      return;
    }
    const chunks: Buffer[] = [];
    let size = 0;
    request.on("data", (chunk: Buffer) => {
      size += chunk.length;
      if (size <= 65536) chunks.push(chunk);
    });
    request.on("end", () => {
      let parsed: unknown;
      try {
        parsed = JSON.parse(Buffer.concat(chunks).toString("utf8"));
      } catch {
        response.writeHead(400, { "content-type": "application/json" });
        response.end(JSON.stringify({ error: "invalid json" }));
        return;
      }
      if (!isRecord(parsed)) {
        response.writeHead(400, { "content-type": "application/json" });
        response.end(JSON.stringify({ error: "invalid payload" }));
        return;
      }
      const channel = parsed.channel;
      const recipient = parsed.recipient;
      const template = parsed.template;
      const body = parsed.body;
      const link = parsed.link;
      if (
        (channel !== "email" && channel !== "sms") ||
        typeof recipient !== "string" ||
        typeof template !== "string" ||
        typeof body !== "string" ||
        typeof link !== "string"
      ) {
        response.writeHead(400, { "content-type": "application/json" });
        response.end(JSON.stringify({ error: "invalid fields" }));
        return;
      }
      const expectedToken = options.tokens[channel];
      const authorized =
        typeof expectedToken === "string" &&
        expectedToken.length > 0 &&
        request.headers.authorization === `Bearer ${expectedToken}`;
      if (!authorized) {
        response.writeHead(401, { "content-type": "application/json" });
        response.end(JSON.stringify({ error: "unauthorized" }));
        return;
      }
      receiptEntries.push({
        receipt: {
          channel,
          recipient,
          template,
          body,
          link,
          authorized: true,
        },
        pairingId,
      });
      response.writeHead(202, { "content-type": "application/json" });
      response.end(JSON.stringify({ accepted: true }));
    });
  };

  const server: Server = createServer(
    {
      cert: options.certPem,
      key: options.keyPem,
      requestTimeout: 0,
      headersTimeout: 0,
      keepAliveTimeout: 0,
    },
    handler,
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
    throw new Error("delivery sink did not bind to a TCP port");
  }
  origin = `https://localhost:${address.port}`;
  registerFixtureOrigin(origin);
  return {
    url: origin,
    get receipts() {
      return visibleReceipts();
    },
    get redirectedRequests() {
      const pairingId = currentPairingId();
      return pairingId
        ? (redirectedByPairing.get(pairingId) ?? 0)
        : totalRedirectedRequests;
    },
    get attempts() {
      const pairingId = currentPairingId();
      return pairingId ? (attemptsByPairing.get(pairingId) ?? 0) : totalAttempts;
    },
    clearReceipts,
    clearCounters() {
      const pairingId = currentPairingId();
      if (!pairingId) {
        receiptEntries.length = 0;
        totalRedirectedRequests = 0;
        totalAttempts = 0;
        redirectedByPairing.clear();
        attemptsByPairing.clear();
        return;
      }
      clearReceipts();
      redirectedByPairing.delete(pairingId);
      attemptsByPairing.delete(pairingId);
    },
    async close() {
      unregisterFixtureOrigin(origin);
      for (const response of pendingResponses) {
        try {
          response.destroy();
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
    },
  };
}
