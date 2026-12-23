import { spawn } from "node:child_process";
import { createServer, type Server } from "node:http";
import { createRequire } from "node:module";
import { dirname, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { Pool } from "pg";
import {
  CORE_TABLES,
  referenceAuthOptions,
  referenceProfile,
  validateReferenceProfile,
  type Profile,
  type ProfileDeliveryFixture,
  type ProfileHookFixture,
  type ReferenceProfile,
} from "./profile.js";
import { currentResourceOwner } from "./ownership.js";
import { pin, validatePin } from "./reference.js";

const COMPAT_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const TSX_CLI = resolve(COMPAT_ROOT, "node_modules/tsx/dist/cli.mjs");
const READY_TIMEOUT_MS = 30_000;
const DIRECT_TIMEOUT_MS = 15_000;

export type PeerEffectEvent =
  | {
      kind: "hook";
      name: string;
      data?: unknown;
    }
  | {
      kind: "delivery";
      name: string;
      channel: string;
      target: string;
      url: string;
      data?: unknown;
    };

export type PeerEffectListener = (event: PeerEffectEvent) => void;

export type Peer = {
  url: string;
  direct(operation: string, input: object): Promise<unknown>;
  onEffect(listener: PeerEffectListener): () => void;
  close(): Promise<void>;
};

export const livePeers = new Set<Peer>();

function parsePeerEffectEvent(value: unknown): PeerEffectEvent | null {
  if (!isRecord(value)) return null;
  if (value.kind === "hook" && typeof value.name === "string") {
    const event: PeerEffectEvent = { kind: "hook", name: value.name };
    if (value.data !== undefined) event.data = value.data;
    return event;
  }
  if (
    value.kind === "delivery" &&
    typeof value.name === "string" &&
    typeof value.channel === "string" &&
    typeof value.target === "string" &&
    typeof value.url === "string"
  ) {
    const event: PeerEffectEvent = {
      kind: "delivery",
      name: value.name,
      channel: value.channel,
      target: value.target,
      url: value.url,
    };
    if (value.data !== undefined) event.data = value.data;
    return event;
  }
  return null;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function delay(ms: number): Promise<void> {
  return new Promise((resolve) => {
    const timer = setTimeout(resolve, ms);
    timer.unref();
  });
}

function assertLoopbackPostgresUrl(url: string): void {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw new Error("Reference database URL is malformed");
  }
  if (parsed.protocol !== "postgres:" && parsed.protocol !== "postgresql:") {
    throw new Error("Reference database URL must use PostgreSQL");
  }
  if (parsed.hostname !== "127.0.0.1") {
    throw new Error("Reference database URL must be loopback-only");
  }
  if (!parsed.port) {
    throw new Error("Reference database URL must include a port");
  }
  if (parsed.pathname.length <= 1) {
    throw new Error("Reference database URL must name a database");
  }
}

function redactionSecrets(
  url: string,
  profile: Pick<Profile, "keys">,
): string[] {
  const secrets = new Set<string>();
  if (url) secrets.add(url);
  if (profile.keys.secret) secrets.add(profile.keys.secret);
  try {
    const password = new URL(url).password;
    if (password) {
      secrets.add(password);
      const decoded = decodeURIComponent(password);
      if (decoded) secrets.add(decoded);
    }
  } catch {
    // URL validation runs before secrets are built on the normal paths.
  }
  return [...secrets]
    .filter((secret) => secret.length > 0)
    .sort((a, b) => b.length - a.length);
}

function redactSecrets(text: string, secrets: readonly string[]): string {
  let redacted = text;
  for (const secret of secrets) {
    redacted = redacted.split(secret).join("[redacted]");
  }
  return redacted;
}

function redactError(error: unknown, secrets: readonly string[]): Error {
  if (error instanceof Error) {
    const sanitized = Object.create(Object.getPrototypeOf(error)) as Error;
    sanitized.name = redactSecrets(error.name, secrets);
    sanitized.message = redactSecrets(error.message, secrets);
    if (typeof error.stack === "string") {
      sanitized.stack = redactSecrets(error.stack, secrets);
    }
    return sanitized;
  }
  return new Error(redactSecrets(String(error), secrets));
}

function normalizeDirectHeaders(headers: unknown): unknown {
  if (headers instanceof Headers) {
    return [...headers.entries()];
  }
  if (Array.isArray(headers)) {
    for (const entry of headers) {
      if (
        !Array.isArray(entry) ||
        entry.length !== 2 ||
        typeof entry[0] !== "string" ||
        typeof entry[1] !== "string"
      ) {
        throw new TypeError(
          "direct headers array entries must be [name, value] string pairs",
        );
      }
    }
    return headers;
  }
  if (isRecord(headers)) {
    const prototype = Object.getPrototypeOf(headers);
    if (prototype !== Object.prototype && prototype !== null) {
      throw new TypeError(
        "direct headers must be a Headers instance, string pairs, or a plain string map",
      );
    }
    for (const value of Object.values(headers)) {
      if (typeof value !== "string") {
        throw new TypeError("direct headers map values must be strings");
      }
    }
    return headers;
  }
  throw new TypeError(
    "direct headers must be a Headers instance, string pairs, or a plain string map",
  );
}

async function pinnedCloneRoot(): Promise<string> {
  const pinned = await pin("../../better-auth");
  validatePin(pinned);
  return resolve(COMPAT_ROOT, "../../better-auth");
}

function databaseOption(
  pool: Pool,
  schema: string,
  cloneRequire: ReturnType<typeof createRequire>,
): unknown {
  if (schema === "public") return pool;
  const { PostgresDialect } = cloneRequire("kysely") as {
    PostgresDialect: new (config: { pool: Pool }) => unknown;
  };
  return {
    dialect: new PostgresDialect({ pool }),
    type: "postgres",
    schemaName: schema,
  };
}

export async function migrateReference(
  profile: Profile,
  url: string,
): Promise<void> {
  assertLoopbackPostgresUrl(url);
  const secrets = redactionSecrets(url, profile);
  try {
    const cloneRoot = await pinnedCloneRoot();
    const cloneRequire = createRequire(
      resolve(cloneRoot, "packages/better-auth/package.json"),
    );
    const migrationEntry = cloneRequire.resolve("better-auth/db/migration");
    const { getMigrations } = (await import(
      pathToFileURL(migrationEntry).href
    )) as {
      getMigrations: (
        options: Record<string, unknown>,
      ) => Promise<{ runMigrations(): Promise<void> }>;
    };

    const pool = new Pool({ connectionString: url, max: 2 });
    pool.on("error", () => {});
    try {
      const config = referenceProfile(profile);
      const options = referenceAuthOptions(
        config,
        databaseOption(pool, config.schema, cloneRequire),
      );
      await getMigrations(options).then((migrations) =>
        migrations.runMigrations(),
      );
    } finally {
      await pool.end();
    }
  } catch (error) {
    throw redactError(error, secrets);
  }
}

export async function startReference(
  profile: Profile,
  url: string,
): Promise<Peer> {
  assertLoopbackPostgresUrl(url);
  const cloneRoot = await pinnedCloneRoot();
  const config = referenceProfile(profile);

  const child = spawn(
    process.execPath,
    [TSX_CLI, fileURLToPath(import.meta.url), "--reference-worker"],
    {
      cwd: COMPAT_ROOT,
      stdio: ["ignore", "pipe", "pipe", "ipc"],
      env: {
        ...process.env,
        BLOODY_REFERENCE_WORKER: "1",
        NODE_ENV: "test",
      },
    },
  );

  let exited = false;
  let stderr = "";
  let nextId = 1;
  let peerRef: Peer | null = null;
  let closePromise: Promise<void> | null = null;
  const effectListeners = new Set<PeerEffectListener>();
  let exitResolve!: () => void;
  const exitPromise = new Promise<void>((resolve) => {
    exitResolve = resolve;
  });
  const pending = new Map<
    number,
    {
      resolve: (value: unknown) => void;
      reject: (error: Error) => void;
      timer: NodeJS.Timeout;
    }
  >();
  let readyResolve!: (url: string) => void;
  let readyReject!: (error: Error) => void;
  const ready = new Promise<string>((resolve, reject) => {
    readyResolve = resolve;
    readyReject = reject;
  });

  const secrets = redactionSecrets(url, profile);
  const redact = (text: string): string => redactSecrets(text, secrets);
  const appendBounded = (current: string, chunk: Buffer): string =>
    (current + chunk.toString("utf8")).slice(-8192);

  child.stdout?.resume();
  child.stderr?.on("data", (chunk: Buffer) => {
    stderr = appendBounded(stderr, chunk);
  });

  const rejectPending = (error: Error): void => {
    for (const [id, entry] of pending) {
      clearTimeout(entry.timer);
      entry.reject(error);
      pending.delete(id);
    }
  };
  const markExited = (error: Error): void => {
    if (exited) return;
    exited = true;
    if (peerRef) livePeers.delete(peerRef);
    effectListeners.clear();
    rejectPending(error);
    readyReject(error);
    exitResolve();
  };
  child.once("error", (error) => {
    markExited(
      new Error(`Reference peer failed to start: ${redact(error.message)}`),
    );
  });
  child.once("exit", (code, signal) => {
    const detail = [
      code !== null ? `code ${code}` : null,
      signal ? `signal ${signal}` : null,
    ]
      .filter((part): part is string => part !== null)
      .join(", ");
    const diagnostic = stderr.trim() ? `: ${redact(stderr.trim())}` : "";
    markExited(
      new Error(
        `Reference peer exited (${detail || "unknown"})${diagnostic}`,
      ),
    );
  });
  child.on("message", (message: unknown) => {
    if (!isRecord(message)) return;
    if (message.type === "ready" && typeof message.url === "string") {
      readyResolve(message.url);
      return;
    }
    if (message.type === "init-error" && typeof message.message === "string") {
      readyReject(
        new Error(
          `Reference peer failed to initialize: ${redact(message.message)}`,
        ),
      );
      return;
    }
    if (message.type === "effect") {
      const event = parsePeerEffectEvent(message.effect);
      if (!event) return;
      for (const listener of [...effectListeners]) {
        listener(event);
      }
      return;
    }
    if (message.type === "result" && typeof message.id === "number") {
      const entry = pending.get(message.id);
      if (!entry) return;
      clearTimeout(entry.timer);
      pending.delete(message.id);
      if (message.ok === true) {
        entry.resolve(message.value);
        return;
      }
      const errorRecord = isRecord(message.error) ? message.error : {};
      const error = new Error(
        redact(
          typeof errorRecord.message === "string"
            ? errorRecord.message
            : "Reference direct call failed",
        ),
      );
      if (typeof errorRecord.name === "string") {
        error.name = redact(errorRecord.name);
      }
      entry.reject(error);
    }
  });

  const cleanupFailedStart = async (): Promise<void> => {
    if (exited) return;
    child.kill("SIGTERM");
    const terminated = await Promise.race([
      exitPromise.then(() => true),
      delay(2000).then(() => false),
    ]);
    if (!terminated) {
      child.kill("SIGKILL");
      await exitPromise;
    }
  };
  const initTimer = setTimeout(() => {
    readyReject(new Error("Timed out waiting for the reference peer"));
    child.kill("SIGTERM");
  }, READY_TIMEOUT_MS);

  try {
    child.send({
      type: "init",
      profile: config,
      databaseUrl: url,
      cloneRoot,
    });
    const localUrl = await ready;
    clearTimeout(initTimer);
    const peer: Peer = {
      url: localUrl,
      async direct(operation, input) {
        if (typeof operation !== "string" || operation.length === 0) {
          throw new TypeError("direct operation must be a non-empty string");
        }
        if (typeof input !== "object" || input === null || Array.isArray(input)) {
          throw new TypeError("direct input must be an object");
        }
        const payload: Record<string, unknown> = {
          ...(input as Record<string, unknown>),
        };
        if (
          Object.prototype.hasOwnProperty.call(payload, "headers") &&
          payload.headers !== undefined
        ) {
          payload.headers = normalizeDirectHeaders(payload.headers);
        }
        if (exited) throw new Error("Reference peer is closed");
        const id = nextId++;
        return await new Promise<unknown>((resolve, reject) => {
          const timer = setTimeout(() => {
            pending.delete(id);
            reject(new Error(`Direct operation timed out: ${operation}`));
          }, DIRECT_TIMEOUT_MS);
          pending.set(id, { resolve, reject, timer });
          try {
            child.send(
              { type: "direct", id, operation, input: payload },
              (error) => {
                if (error) {
                  clearTimeout(timer);
                  pending.delete(id);
                  reject(new Error(redact(error.message)));
                }
              },
            );
          } catch (error) {
            clearTimeout(timer);
            pending.delete(id);
            reject(
              error instanceof Error
                ? new Error(redact(error.message))
                : new Error(redact(String(error))),
            );
          }
        });
      },
      onEffect(listener) {
        if (typeof listener !== "function") {
          throw new TypeError("effect listener must be a function");
        }
        effectListeners.add(listener);
        return () => {
          effectListeners.delete(listener);
        };
      },
      async close() {
        if (closePromise) return closePromise;
        closePromise = (async () => {
          effectListeners.clear();
          if (!exited) {
            try {
              child.send({ type: "shutdown" });
            } catch {
              // The channel may already be closed.
            }
            const stopped = await Promise.race([
              exitPromise.then(() => true),
              delay(5000).then(() => false),
            ]);
            if (!stopped) {
              child.kill("SIGTERM");
              const terminated = await Promise.race([
                exitPromise.then(() => true),
                delay(2000).then(() => false),
              ]);
              if (!terminated) {
                child.kill("SIGKILL");
                await exitPromise;
              }
            }
          }
          livePeers.delete(peer);
        })();
        return closePromise;
      },
    };
    peerRef = peer;
    livePeers.add(peer);
    currentResourceOwner()?.peers.add(peer);
    return peer;
  } catch (error) {
    clearTimeout(initTimer);
    await cleanupFailedStart();
    if (error instanceof Error) throw error;
    throw new Error(String(error));
  }
}

type WorkerConfig = {
  profile: ReferenceProfile;
  databaseUrl: string;
  cloneRoot: string;
};

async function runReferenceWorker(): Promise<void> {
  const send = (message: unknown): void => {
    if (process.send) process.send(message);
  };
  let pool: Pool | null = null;
  let server: Server | null = null;
  let authApi: Record<string, unknown> | null = null;
  let schema = "public";
  let shuttingDown = false;

  const shutdown = async (code: number): Promise<void> => {
    if (shuttingDown) return;
    shuttingDown = true;
    if (server) {
      const activeServer = server;
      await new Promise<void>((resolveClose) => {
        activeServer.close(() => resolveClose());
        activeServer.closeAllConnections();
      });
    }
    if (pool) await pool.end().catch(() => {});
    process.exit(code);
  };
  process.once("disconnect", () => {
    void shutdown(0);
  });

  process.on("message", (message: unknown) => {
    void (async () => {
      if (!isRecord(message)) return;
      if (message.type === "shutdown") {
        await shutdown(0);
        return;
      }
      if (message.type === "init") {
        try {
          const config = message.profile;
          if (
            !isRecord(config) ||
            typeof message.databaseUrl !== "string" ||
            typeof message.cloneRoot !== "string"
          ) {
            throw new Error("Invalid reference worker initialization message");
          }
          validateReferenceProfile(config);
          const workerConfig: WorkerConfig = {
            profile: config,
            databaseUrl: message.databaseUrl,
            cloneRoot: message.cloneRoot,
          };
          schema = workerConfig.profile.schema;
          const cloneRequire = createRequire(
            resolve(
              workerConfig.cloneRoot,
              "packages/better-auth/package.json",
            ),
          );
          const { betterAuth } = (await import(
            pathToFileURL(cloneRequire.resolve("better-auth")).href
          )) as {
            betterAuth: (options: Record<string, unknown>) => {
              api: Record<string, unknown>;
              handler: unknown;
            };
          };
          const { toNodeHandler } = (await import(
            pathToFileURL(cloneRequire.resolve("better-auth/node")).href
          )) as {
            toNodeHandler: (
              auth: unknown,
            ) => (request: unknown, response: unknown) => Promise<void>;
          };
          pool = new Pool({
            connectionString: workerConfig.databaseUrl,
            max: 5,
          });
          pool.on("error", () => {});
          const database = databaseOption(
            pool,
            workerConfig.profile.schema,
            cloneRequire,
          );
          const options = referenceAuthOptions(
            workerConfig.profile,
            database,
          );
          const effects = workerConfig.profile.effects;
          const hookFixtures: ProfileHookFixture[] = Array.isArray(
            effects?.hooks,
          )
            ? [...effects.hooks]
            : [];
          const deliveryFixtures: ProfileDeliveryFixture[] = Array.isArray(
            effects?.deliveries,
          )
            ? [...effects.deliveries]
            : [];
          if (hookFixtures.length > 0) {
            for (const fixture of hookFixtures) {
              if (
                !isRecord(fixture) ||
                fixture.hook !== "user.create.after" ||
                typeof fixture.name !== "string" ||
                fixture.name.length === 0
              ) {
                throw new Error("Unsupported hook fixture");
              }
            }
            const databaseHooks = isRecord(options.databaseHooks)
              ? { ...options.databaseHooks }
              : {};
            const userHooks = isRecord(databaseHooks.user)
              ? { ...databaseHooks.user }
              : {};
            const createHooks = isRecord(userHooks.create)
              ? { ...userHooks.create }
              : {};
            createHooks.after = async (user: unknown) => {
              for (const fixture of hookFixtures) {
                send({
                  type: "effect",
                  effect: {
                    kind: "hook",
                    name: fixture.name,
                    data: { user },
                  },
                });
              }
            };
            userHooks.create = createHooks;
            databaseHooks.user = userHooks;
            options.databaseHooks = databaseHooks;
          }
          if (deliveryFixtures.length > 0) {
            for (const fixture of deliveryFixtures) {
              if (
                !isRecord(fixture) ||
                fixture.delivery !== "emailVerification" ||
                typeof fixture.name !== "string" ||
                fixture.name.length === 0 ||
                fixture.channel !== "email"
              ) {
                throw new Error("Unsupported delivery fixture");
              }
            }
            const emailVerification = isRecord(options.emailVerification)
              ? { ...options.emailVerification }
              : {};
            emailVerification.sendVerificationEmail = async (
              data: unknown,
            ) => {
              if (
                !isRecord(data) ||
                typeof data.url !== "string" ||
                typeof data.token !== "string" ||
                !isRecord(data.user)
              ) {
                throw new Error("Invalid email verification fixture payload");
              }
              const target =
                typeof data.user.email === "string" ? data.user.email : "";
              for (const fixture of deliveryFixtures) {
                send({
                  type: "effect",
                  effect: {
                    kind: "delivery",
                    name: fixture.name,
                    channel: fixture.channel,
                    target,
                    url: data.url,
                    data: { token: data.token, user: data.user },
                  },
                });
              }
            };
            options.emailVerification = emailVerification;
          }
          const auth = betterAuth(options);
          authApi = auth.api;
          const handler = toNodeHandler(auth);
          server = createServer((request, response) => {
            Promise.resolve(handler(request, response)).catch(() => {
              if (!response.headersSent) {
                response.writeHead(500, { "content-type": "text/plain" });
              }
              response.end();
            });
          });
          await new Promise<void>((resolveListen, rejectListen) => {
            server!.once("error", rejectListen);
            server!.listen(0, "127.0.0.1", () => resolveListen());
          });
          const address = server.address();
          if (!address || typeof address === "string") {
            throw new Error("Reference server did not bind to a TCP port");
          }
          send({
            type: "ready",
            url: `http://127.0.0.1:${address.port}`,
          });
        } catch (error) {
          send({
            type: "init-error",
            message: error instanceof Error ? error.message : String(error),
          });
          await shutdown(1);
        }
        return;
      }
      if (message.type === "direct") {
        const id = message.id;
        if (
          typeof id !== "number" ||
          typeof message.operation !== "string" ||
          !isRecord(message.input)
        ) {
          if (typeof id === "number") {
            send({
              type: "result",
              id,
              ok: false,
              error: { name: "TypeError", message: "Invalid direct call" },
            });
          }
          return;
        }
        try {
          if (!pool || !authApi) {
            throw new Error("Reference peer is not initialized");
          }
          let value: unknown;
          if (message.operation === "fixture.tables") {
            const result = await pool.query(
              "SELECT table_name FROM information_schema.tables WHERE table_schema = $1 AND table_name = ANY($2::text[]) ORDER BY table_name",
              [schema, [...CORE_TABLES]],
            );
            value = result.rows.map(
              (row: { table_name: string }) => row.table_name,
            );
          } else if (message.operation === "fixture.fail") {
            if (typeof message.input.message !== "string") {
              throw new Error("fixture.fail requires a string message");
            }
            throw new Error(message.input.message);
          } else {
            if (
              !Object.prototype.hasOwnProperty.call(
                authApi,
                message.operation,
              )
            ) {
              throw new Error(
                `Unknown direct operation: ${message.operation}`,
              );
            }
            const operation = authApi[message.operation];
            if (typeof operation !== "function") {
              throw new Error(
                `Unknown direct operation: ${message.operation}`,
              );
            }
            const input: Record<string, unknown> = { ...message.input };
            if (
              input.headers !== undefined &&
              !(input.headers instanceof Headers)
            ) {
              input.headers = new Headers(
                input.headers as ConstructorParameters<typeof Headers>[0],
              );
            }
            value = await (
              operation as (
                input: Record<string, unknown>,
              ) => Promise<unknown>
            ).call(authApi, input);
          }
          send({
            type: "result",
            id,
            ok: true,
            value: value === undefined ? null : value,
          });
        } catch (error) {
          send({
            type: "result",
            id,
            ok: false,
            error: {
              name: error instanceof Error ? error.name : "Error",
              message: error instanceof Error ? error.message : String(error),
            },
          });
        }
      }
    })();
  });
}

if (process.env.BLOODY_REFERENCE_WORKER === "1" && process.send) {
  void runReferenceWorker();
}
