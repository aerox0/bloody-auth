import { execFile, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import {
  chmod,
  chown,
  mkdir,
  mkdtemp,
  readFile,
  readdir,
  rm,
  writeFile,
} from "node:fs/promises";
import { createServer } from "node:http";
import { createConnection } from "node:net";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { Client } from "pg";
import { expect, it } from "vitest";
import { POSTGRES_IMAGE } from "../harness/database.js";
import { ensureProbe } from "../harness/probes.js";

const execFileAsync = promisify(execFile);
const compatRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const repoRoot = resolve(compatRoot, "..");
const POSTGRES_UID = 999;
const POSTGRES_GID = 999;
const READY_TIMEOUT_MS = 30_000;
const UNDER_LIMIT_HEAD_BYTES = 16384;
const OVER_LIMIT_HEAD_BYTES = 16385;

const ownedContainers = new Set<string>();

process.once("exit", () => {
  for (const containerId of ownedContainers) {
    spawnSync("docker", ["rm", "-f", "-v", containerId], { stdio: "ignore" });
  }
});

type ProbeResult = {
  cookies: number;
  setCookies: string[];
  trusted: boolean;
  wrongHost: boolean;
  wrongHostReason: string;
  rolledBackRows: number;
  insertedRows: number;
  txAborted: boolean;
  dbTrusted: boolean;
  dbSsl: boolean;
  dbTlsVersion: string;
  dbUntrustedRejected: boolean;
  dbUntrustedReason: string;
  chunkedUnderLimitHeadBytes: number;
  chunkedOverLimitHeadBytes: number;
  chunkedUnderLimitStatus: number;
  chunkedOverLimitStatus: number;
};

function delay(ms: number): Promise<void> {
  return new Promise((resolveDelay) => {
    setTimeout(resolveDelay, ms);
  });
}

async function docker(args: string[], env?: NodeJS.ProcessEnv): Promise<string> {
  const { stdout } = await execFileAsync("docker", args, {
    encoding: "utf8",
    maxBuffer: 4 * 1024 * 1024,
    ...(env ? { env } : {}),
  });
  return stdout.trim();
}

async function generateCertificates(dir: string): Promise<{
  caPath: string;
  wrongCaPath: string;
  serverChainPath: string;
  serverKeyPath: string;
  mountDir: string;
}> {
  const tlsDir = join(dir, "tls");
  await mkdir(tlsDir, { mode: 0o700 });
  const mountDir = join(dir, "postgres-tls");
  await mkdir(mountDir, { mode: 0o755 });
  const caKey = join(tlsDir, "ca.key");
  const caPath = join(tlsDir, "ca.crt");
  const serverKeyPath = join(tlsDir, "server.key");
  const serverCsr = join(tlsDir, "server.csr");
  const serverCert = join(tlsDir, "server.crt");
  const serverExt = join(tlsDir, "server.ext");
  const serverChainPath = join(tlsDir, "server-chain.pem");
  const wrongCaKey = join(tlsDir, "untrusted-ca.key");
  const wrongCaPath = join(tlsDir, "untrusted-ca.crt");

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
    "/CN=bloody-auth-test-ca",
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
      "subjectAltName=DNS:localhost",
      "",
    ].join("\n"),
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
    serverCert,
    "-days",
    "2",
    "-sha256",
    "-extfile",
    serverExt,
  ]);
  await execFileAsync("openssl", [
    "req",
    "-x509",
    "-newkey",
    "rsa:2048",
    "-nodes",
    "-keyout",
    wrongCaKey,
    "-out",
    wrongCaPath,
    "-days",
    "2",
    "-subj",
    "/CN=bloody-auth-untrusted-ca",
    "-addext",
    "basicConstraints=critical,CA:TRUE",
    "-addext",
    "keyUsage=critical,keyCertSign,cRLSign",
  ]);
  const chain = `${await readFile(serverCert, "utf8")}${await readFile(caPath, "utf8")}`;
  await writeFile(serverChainPath, chain);

  const mountedCert = join(mountDir, "server.crt");
  const mountedKey = join(mountDir, "server.key");
  await writeFile(mountedCert, await readFile(serverCert));
  await writeFile(mountedKey, await readFile(serverKeyPath), { mode: 0o600 });
  await chmod(tlsDir, 0o700);
  await chmod(mountDir, 0o755);
  await chown(mountDir, POSTGRES_UID, POSTGRES_GID);
  for (const path of [caPath, serverCert, serverChainPath, wrongCaPath]) {
    await chmod(path, 0o644);
  }
  for (const path of [serverKeyPath, caKey, wrongCaKey]) {
    await chmod(path, 0o600);
  }
  await chmod(mountedCert, 0o644);
  await chmod(mountedKey, 0o600);
  await chown(mountedCert, POSTGRES_UID, POSTGRES_GID);
  await chown(mountedKey, POSTGRES_UID, POSTGRES_GID);
  return { caPath, wrongCaPath, serverChainPath, serverKeyPath, mountDir };
}

async function startTlsPostgres(
  mountDir: string,
  password: string,
): Promise<{ containerId: string; port: number }> {
  const env = { ...process.env, POSTGRES_PASSWORD: password };
  let containerId: string | null = null;
  try {
    containerId = await docker(
      [
        "run",
        "--detach",
        "--publish",
        "127.0.0.1::5432",
        "--env",
        "POSTGRES_PASSWORD",
        "--env",
        "POSTGRES_USER=postgres",
        "--env",
        "POSTGRES_DB=probedb",
        "--env",
        "POSTGRES_HOST_AUTH_METHOD=scram-sha-256",
        "--volume",
        `${mountDir}:/tls:ro`,
        POSTGRES_IMAGE,
        "-c",
        "ssl=on",
        "-c",
        "ssl_cert_file=/tls/server.crt",
        "-c",
        "ssl_key_file=/tls/server.key",
        "-c",
        "password_encryption=scram-sha-256",
        "-c",
        "log_connections=on",
      ],
      env,
    );
    if (!/^[0-9a-f]{12,64}$/i.test(containerId)) {
      throw new Error("Docker did not return a PostgreSQL container identifier");
    }
    ownedContainers.add(containerId);
    const portsRaw = await docker([
      "inspect",
      "--format",
      "{{json .NetworkSettings.Ports}}",
      containerId,
    ]);
    const ports = JSON.parse(portsRaw) as Record<
      string,
      Array<{ HostIp?: string; HostPort?: string }> | null
    >;
    const binding = ports["5432/tcp"]?.[0];
    if (
      !binding ||
      binding.HostIp !== "127.0.0.1" ||
      !binding.HostPort ||
      !/^\d+$/.test(binding.HostPort)
    ) {
      throw new Error("PostgreSQL container is not bound to loopback");
    }
    const port = Number(binding.HostPort);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error("PostgreSQL container reported an invalid port");
    }

    const deadline = Date.now() + READY_TIMEOUT_MS;
    let lastError: unknown;
    while (Date.now() < deadline) {
      const probe = spawnSync(
        "docker",
        [
          "exec",
          containerId,
          "pg_isready",
          "-h",
          "127.0.0.1",
          "-p",
          "5432",
          "-U",
          "postgres",
          "-d",
          "probedb",
        ],
        { encoding: "utf8" },
      );
      if (probe.status === 0) {
        return { containerId, port };
      }
      lastError = probe.stderr || probe.stdout || probe.error;
      await delay(200);
    }
    throw new Error(`Timed out waiting for TLS PostgreSQL fixture: ${String(lastError)}`);
  } catch (error) {
    if (containerId) {
      await docker(["rm", "-f", "-v", containerId]).catch(() => {});
      ownedContainers.delete(containerId);
    }
    throw error;
  }
}

function chunkedRequestHead(totalBytes: number): string {
  const prefix =
    "POST /chunked HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nTransfer-Encoding: chunked\r\nCookie: session=";
  const suffix = "\r\n\r\n";
  const pad = totalBytes - Buffer.byteLength(prefix) - Buffer.byteLength(suffix);
  if (pad < 0) {
    throw new Error("Requested chunked head is too small");
  }
  const head = `${prefix}${"a".repeat(pad)}${suffix}`;
  if (Buffer.byteLength(head) !== totalBytes) {
    throw new Error("Chunked request head length mismatch");
  }
  return head;
}

function rawChunkedRequest(port: number, head: string): Promise<{ status: number; body: string }> {
  return new Promise((resolveRequest, rejectRequest) => {
    const socket = createConnection({ host: "127.0.0.1", port });
    const chunks: Buffer[] = [];
    const timer = setTimeout(() => {
      socket.destroy();
      rejectRequest(new Error("Timed out waiting for raw HTTP fixture response"));
    }, 10_000);
    socket.on("error", (error) => {
      clearTimeout(timer);
      rejectRequest(new Error(`raw HTTP request failed for head ${head.length}: ${error.message}`));
    });
    socket.on("data", (chunk: Buffer) => chunks.push(chunk));
    socket.on("end", () => {
      clearTimeout(timer);
      const raw = Buffer.concat(chunks).toString("utf8");
      const statusMatch = /^HTTP\/1\.[01] (\d{3})/.exec(raw);
      if (!statusMatch) {
        rejectRequest(new Error(`Malformed raw HTTP response: ${raw.slice(0, 120)}`));
        return;
      }
      const separator = raw.indexOf("\r\n\r\n");
      resolveRequest({
        status: Number(statusMatch[1]),
        body: separator >= 0 ? raw.slice(separator + 4) : "",
      });
    });
    socket.write(`${head}c\r\nchunked-body\r\n0\r\n\r\n`);
  });
}

async function startNodePeer(): Promise<{ port: number; close(): Promise<void> }> {
  const server = createServer((request, response) => {
    const body: Buffer[] = [];
    request.on("data", (chunk: Buffer) => body.push(chunk));
    request.on("end", () => {
      const cookie = request.headers.cookie ?? "";
      const text = Buffer.concat(body).toString("utf8");
      const ok = cookie.startsWith("session=") && text === "chunked-body";
      const reply = ok ? "ok" : "bad";
      response.writeHead(ok ? 200 : 400, {
        "content-type": "text/plain",
        "content-length": String(Buffer.byteLength(reply)),
      });
      response.end(reply);
    });
  });
  await new Promise<void>((resolveListen, rejectListen) => {
    server.once("error", rejectListen);
    server.listen(0, "127.0.0.1", () => resolveListen());
  });
  const address = server.address();
  if (!address || typeof address === "string") {
    server.close();
    throw new Error("Node HTTP fixture did not bind a TCP port");
  }
  return {
    port: address.port,
    close: () =>
      new Promise<void>((resolveClose) => {
        server.close(() => resolveClose());
        server.closeAllConnections();
      }),
  };
}

async function withTrustedPg<T>(
  port: number,
  password: string,
  ca: string,
  run: (client: Client) => Promise<T>,
): Promise<T> {
  const client = new Client({
    host: "127.0.0.1",
    port,
    user: "postgres",
    password,
    database: "probedb",
    ssl: {
      ca,
      rejectUnauthorized: true,
      servername: "localhost",
    },
  });
  await client.connect();
  try {
    return await run(client);
  } finally {
    await client.end().catch(() => {});
  }
}

it("exercises native boundaries", { timeout: 120_000 }, async () => {
  const probePath = await ensureProbe("transport");
  const formatsContract = JSON.parse(
    await readFile(resolve(compatRoot, "contracts/formats.json"), "utf8"),
  ) as {
    provenance: {
      postgresql: { version: string; image: string; digest: string };
    };
  };
  expect(POSTGRES_IMAGE).toBe(formatsContract.provenance.postgresql.image);
  const repoDigests = JSON.parse(
    await docker([
      "image",
      "inspect",
      POSTGRES_IMAGE,
      "--format",
      "{{json .RepoDigests}}",
    ]),
  ) as string[];
  expect(repoDigests).toContain(
    `postgres@${formatsContract.provenance.postgresql.digest}`,
  );

  const directory = await mkdtemp("/tmp/opencode/native-probe-");
  let containerId: string | null = null;
  let nodePeer: { port: number; close(): Promise<void> } | null = null;
  try {
    const certs = await generateCertificates(directory);
    expect((await readdir(certs.mountDir)).sort()).toEqual([
      "server.crt",
      "server.key",
    ]);
    const password = randomBytes(24).toString("hex");
    const postgres = await startTlsPostgres(certs.mountDir, password);
    containerId = postgres.containerId;

    const caPem = await readFile(certs.caPath, "utf8");
    const tlsInfo = await withTrustedPg(postgres.port, password, caPem, async (client) => {
      const result = await client.query<{
        ssl: boolean;
        version: string | null;
        server_version: string;
      }>(
        "SELECT s.ssl, s.version, current_setting('server_version') AS server_version FROM pg_stat_ssl s WHERE s.pid = pg_backend_pid()",
      );
      return result.rows[0];
    });
    expect(tlsInfo).toMatchObject({ ssl: true });
    expect(tlsInfo?.version).toMatch(/^TLSv1\.3/);
    expect(tlsInfo?.server_version?.startsWith(
      `${formatsContract.provenance.postgresql.version} `,
    )).toBe(true);

    const env = {
      ...process.env,
      BLOOD_PROBE_DB_HOST: "localhost",
      BLOOD_PROBE_DB_PORT: String(postgres.port),
      BLOOD_PROBE_DB_USER: "postgres",
      BLOOD_PROBE_DB_PASSWORD: password,
      BLOOD_PROBE_DB_NAME: "probedb",
      BLOOD_PROBE_DB_WRONG_CA: certs.wrongCaPath,
      BLOOD_PROBE_TLS_CERT: certs.serverChainPath,
      BLOOD_PROBE_TLS_KEY: certs.serverKeyPath,
      BLOOD_PROBE_TLS_CA: certs.caPath,
    };
    const { stdout, stderr } = await execFileAsync(probePath, [], {
      cwd: repoRoot,
      env,
      encoding: "utf8",
      timeout: 90_000,
      maxBuffer: 1024 * 1024,
    });
    expect(stderr).toBe("");
    const result = JSON.parse(stdout.trim()) as ProbeResult;

    expect(result).toMatchObject({
      cookies: 2,
      trusted: true,
      wrongHost: false,
      rolledBackRows: 0,
    });
    expect(result.setCookies).toEqual([
      "native_one=alpha; Path=/; HttpOnly",
      "native_two=beta; Path=/; Secure",
    ]);
    expect(result.wrongHostReason).toBe("HostnameMismatch");
    expect(result.insertedRows).toBe(1);
    expect(result.txAborted).toBe(true);
    expect(result.dbTrusted).toBe(true);
    expect(result.dbSsl).toBe(true);
    expect(result.dbTlsVersion).toMatch(/^TLSv1\.3/);
    expect(result.dbUntrustedRejected).toBe(true);
    expect(result.dbUntrustedReason).toBe("UnknownIssuer");
    expect(result.chunkedUnderLimitHeadBytes).toBe(UNDER_LIMIT_HEAD_BYTES);
    expect(result.chunkedOverLimitHeadBytes).toBe(OVER_LIMIT_HEAD_BYTES);
    expect(result.chunkedUnderLimitStatus).toBe(200);
    expect(result.chunkedOverLimitStatus).toBe(431);

    const countResult = await docker([
      "exec",
      containerId,
      "psql",
      "-U",
      "postgres",
      "-d",
      "probedb",
      "-tAc",
      "SELECT count(*) FROM probe_rows",
    ]);
    expect(countResult).toBe("0");
    const { stdout: logStdout, stderr: logStderr } = await execFileAsync(
      "docker",
      ["logs", containerId],
      { encoding: "utf8", maxBuffer: 4 * 1024 * 1024 },
    );
    const logs = `${logStdout}\n${logStderr}`;
    expect(logs).toContain("method=scram-sha-256");

    nodePeer = await startNodePeer();
    const peerUnder = await rawChunkedRequest(
      nodePeer.port,
      chunkedRequestHead(UNDER_LIMIT_HEAD_BYTES),
    );
    const peerOver = await rawChunkedRequest(
      nodePeer.port,
      chunkedRequestHead(OVER_LIMIT_HEAD_BYTES),
    );
    // Reviewed Task 3.7 HTTP revision raises Blood's explicit head ceiling to
    // 16384 bytes (matching Node's default 16384 header budget). Blood accepts
    // 16384 and rejects 16385 with 431; Node's total-head boundary also depends
    // on request-line length (observed 16417 for this fixture), while Bun's
    // HTTP server enforces the 16384 head ceiling strictly (431 at 16385).
    expect(peerUnder).toEqual({ status: 200, body: "ok" });
    expect(peerOver).toEqual(
      typeof process.versions.bun === "string"
        ? { status: 431, body: "" }
        : { status: 200, body: "ok" },
    );
  } finally {
    if (nodePeer) {
      await nodePeer.close().catch(() => {});
    }
    if (containerId) {
      await docker(["rm", "-f", "-v", containerId]).catch(() => {});
      ownedContainers.delete(containerId);
    }
    await rm(directory, { recursive: true, force: true });
  }
});
