import { spawn } from "node:child_process";
import { once } from "node:events";
import { mkdir, mkdtemp, rm, stat, writeFile } from "node:fs/promises";
import { createConnection } from "node:net";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "bun:test";
import { ensureBloodHosts } from "../harness/blood.js";
import { closeDatabaseFixture, withDatabase } from "../harness/database.js";
import { migrateReference } from "../harness/peer.js";
import { scenario } from "../harness/pair.js";
import { defaultProfile } from "../profiles/default.js";

afterAll(async () => {
  await closeDatabaseFixture();
});

const startedHostModes: string[] = [];

scenario("same public host", async (s) => {
  startedHostModes.push(
    `${s.pairing.a}:${s.pairing.a === "blood" ? s.pairing.bloodMode : "upstream"}`,
    `${s.pairing.b}:${s.pairing.b === "blood" ? s.pairing.bloodMode : "upstream"}`,
  );
  const first = await s.b.get("/ok");
  expect(first.status).toBe(200);
  expect(await first.json()).toEqual({ ok: true });
  expect(first.headers.getSetCookie().length).toBe(0);

  const second = await s.a.get("/ok");
  expect(second.status).toBe(200);
  expect(await second.json()).toEqual({ ok: true });
  expect(second.headers.getSetCookie().length).toBe(0);

  const root = await s.b.get("~/ok");
  expect(root.status).toBe(404);

  const publicReady = await s.b.get("/ready");
  expect(publicReady.status).toBe(404);

  expect(await s.a.direct("fixture.tables", {})).toEqual([
    "account",
    "session",
    "user",
    "verification",
  ]);
  expect(await s.b.direct("fixture.tables", {})).toEqual([
    "account",
    "session",
    "user",
    "verification",
  ]);
});

it("exercises both host modes and every pairing by default", () => {
  if (process.env.BLOODY_PAIR_MODE === "control") {
    expect(startedHostModes).toEqual(["upstream:upstream", "upstream:upstream"]);
  } else {
    expect(
      startedHostModes.filter((mode) => mode === "upstream:upstream"),
    ).toHaveLength(6);
    expect(
      startedHostModes.filter((mode) => mode === "blood:embedded"),
    ).toHaveLength(4);
    expect(
      startedHostModes.filter((mode) => mode === "blood:standalone"),
    ).toHaveLength(4);
    expect(startedHostModes).toHaveLength(14);
  }
});

const SYNTHETIC_SECRET = "synthetic-startup-secret-0123456789abcdef";
const SYNTHETIC_DB_URL =
  "postgresql://postgres:synthetic-startup-db-password@127.0.0.1:1/unused";
const SYNTHETIC_PASSWORD = "synthetic-startup-db-password";

function startupToml(overrides: {
  secretEnv?: string;
  secretsEnv?: string;
  schema?: string;
  plugins?: string[];
  maxHeaderBytes?: number;
  idGeneration?: string;
  serverExtra?: string[];
  authExtra?: string[];
}): string {
  const secretEnv = overrides.secretEnv ?? "BETTER_AUTH_SECRET";
  const secretsEnv = overrides.secretsEnv ?? "BETTER_AUTH_SECRETS";
  const schema = overrides.schema ?? "public";
  const idGeneration = overrides.idGeneration ?? "text";
  const pluginLines =
    overrides.plugins && overrides.plugins.length > 0
      ? [
          "plugins = [",
          ...overrides.plugins.map((plugin) => `  ${JSON.stringify(plugin)},`),
          "]",
        ]
      : ["plugins = []"];
  return [
    "[server]",
    'host = "127.0.0.1"',
    "port = 0",
    'ready_host = "127.0.0.1"',
    "ready_port = 0",
    ...(overrides.serverExtra ?? []),
    "",
    "[server.pool]",
    "max_size = 2",
    "min_idle = 0",
    "acquire_timeout_ms = 1000",
    "connect_timeout_ms = 1000",
    "",
    "[auth]",
    'origin_env = "BETTER_AUTH_URL"',
    `secret_env = ${JSON.stringify(secretEnv)}`,
    `secrets_env = ${JSON.stringify(secretsEnv)}`,
    'database_url_env = "DATABASE_URL"',
    'base_path = "/api/auth"',
    `schema = ${JSON.stringify(schema)}`,
    'authority = "postgres"',
    `id_generation = ${JSON.stringify(idGeneration)}`,
    "session_expires_in = 604800",
    "max_body_bytes = 1048576",
    `max_header_bytes = ${overrides.maxHeaderBytes ?? 8192}`,
    ...pluginLines,
    ...(overrides.authExtra ?? []),
    "",
    "[auth.features]",
    "email_and_password = true",
    "email_verification = false",
    "session_cache = false",
    "",
  ].join("\n");
}

type StartupResult = {
  exitCode: number | null;
  stderr: string;
  ready: boolean;
};

async function runStartup(configToml: string, env: NodeJS.ProcessEnv): Promise<StartupResult> {
  const hosts = await ensureBloodHosts();
  await mkdir("/tmp/opencode", { recursive: true });
  const directory = await mkdtemp("/tmp/opencode/bloody-auth-startup-");
  const configPath = join(directory, "config.toml");
  try {
    await writeFile(configPath, configToml, { encoding: "utf8", mode: 0o600 });
    return await new Promise<StartupResult>((resolve, reject) => {
      const child = spawn(hosts.server, ["serve", configPath], {
        cwd: process.cwd(),
        env,
        stdio: ["ignore", "pipe", "pipe"],
      });
      let stderr = "";
      let stdout = "";
      let ready = false;
      child.stderr.on("data", (chunk: Buffer) => {
        stderr = `${stderr}${chunk.toString("utf8")}`.slice(-8192);
      });
      child.stdout.on("data", (chunk: Buffer) => {
        stdout += chunk.toString("utf8");
        for (const line of stdout.split("\n")) {
          const trimmed = line.trim();
          if (!trimmed) continue;
          try {
            const parsed = JSON.parse(trimmed) as { kind?: string };
            if (parsed.kind === "ready") ready = true;
          } catch {
            // Ignore non-JSON output while waiting for an exit.
          }
        }
      });
      const timer = setTimeout(() => {
        child.kill("SIGKILL");
        reject(new Error("Timed out waiting for invalid startup to exit"));
      }, 10_000);
      child.once("error", (error) => {
        clearTimeout(timer);
        reject(error);
      });
      child.once("exit", (code) => {
        clearTimeout(timer);
        resolve({ exitCode: code, stderr, ready });
      });
    });
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
}

function startupEnv(extra: NodeJS.ProcessEnv = {}): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    BETTER_AUTH_URL: "http://127.0.0.1:4317",
    BETTER_AUTH_SECRET: SYNTHETIC_SECRET,
    DATABASE_URL: SYNTHETIC_DB_URL,
    ...extra,
  };
  delete env.BETTER_AUTH_SECRETS;
  return env;
}

describe("host startup validation", () => {
  beforeAll(
    async () => {
      await ensureBloodHosts();
    },
    120_000,
  );

  it(
    "rejects a missing key before serving without leaking configured secrets",
    async () => {
      const result = await runStartup(
        startupToml({
          secretEnv: "BLOODY_TEST_MISSING_SECRET",
          secretsEnv: "BLOODY_TEST_MISSING_SECRETS",
        }),
        startupEnv(),
      );
      expect(result.exitCode).not.toBe(0);
      expect(result.exitCode).not.toBeNull();
      expect(result.ready).toBe(false);
      expect(result.stderr).not.toContain(SYNTHETIC_SECRET);
      expect(result.stderr).not.toContain(SYNTHETIC_DB_URL);
      expect(result.stderr).not.toContain(SYNTHETIC_PASSWORD);
    },
    { timeout: 120_000 },
  );

  it(
    "rejects a bad schema before serving without leaking secrets",
    async () => {
      const result = await runStartup(
        startupToml({ schema: "bad-schema!" }),
        startupEnv(),
      );
      expect(result.exitCode).not.toBe(0);
      expect(result.exitCode).not.toBeNull();
      expect(result.ready).toBe(false);
      expect(result.stderr).not.toContain(SYNTHETIC_SECRET);
      expect(result.stderr).not.toContain(SYNTHETIC_DB_URL);
      expect(result.stderr).not.toContain(SYNTHETIC_PASSWORD);
    },
    { timeout: 120_000 },
  );

  it(
    "rejects an unknown plugin before serving without leaking secrets",
    async () => {
      const result = await runStartup(
        startupToml({ plugins: ["synthetic-unknown-plugin"] }),
        startupEnv(),
      );
      expect(result.exitCode).not.toBe(0);
      expect(result.exitCode).not.toBeNull();
      expect(result.ready).toBe(false);
      expect(result.stderr).not.toContain(SYNTHETIC_SECRET);
      expect(result.stderr).not.toContain(SYNTHETIC_DB_URL);
      expect(result.stderr).not.toContain(SYNTHETIC_PASSWORD);
    },
    { timeout: 120_000 },
  );

  it(
    "rejects configured header caps other than the fixed 8192-byte host cap",
    async () => {
      for (const maxHeaderBytes of [4096, 8193, 16384]) {
        const result = await runStartup(
          startupToml({ maxHeaderBytes }),
          startupEnv(),
        );
        expect(result.exitCode).not.toBe(0);
        expect(result.exitCode).not.toBeNull();
        expect(result.ready).toBe(false);
        expect(result.stderr).toContain("header_limit_unsupported");
        expect(result.stderr).not.toContain(SYNTHETIC_SECRET);
        expect(result.stderr).not.toContain(SYNTHETIC_DB_URL);
        expect(result.stderr).not.toContain(SYNTHETIC_PASSWORD);
      }
    },
    { timeout: 120_000 },
  );

  it(
    "accepts the documented 8192-byte header cap past configuration validation",
    async () => {
      const result = await runStartup(
        startupToml({ maxHeaderBytes: 8192 }),
        startupEnv(),
      );
      expect(result.exitCode).not.toBeNull();
      expect(result.stderr).not.toContain("header_limit_unsupported");
      expect(result.stderr).not.toContain("invalid_config");
      expect(result.stderr).not.toContain(SYNTHETIC_SECRET);
      expect(result.stderr).not.toContain(SYNTHETIC_DB_URL);
      expect(result.stderr).not.toContain(SYNTHETIC_PASSWORD);
    },
    { timeout: 120_000 },
  );

  it(
    "validates [server] workers, max_in_flight, and password_kdf_budget_bytes before serving",
    async () => {
      const accepted = await runStartup(
        startupToml({
          serverExtra: [
            "workers = 4",
            "max_in_flight = 128",
            "password_kdf_budget_bytes = 134250496",
          ],
        }),
        startupEnv(),
      );
      expect(accepted.exitCode).not.toBeNull();
      expect(accepted.stderr).not.toContain("invalid_config");
      expect(accepted.stderr).not.toContain(SYNTHETIC_SECRET);
      expect(accepted.stderr).not.toContain(SYNTHETIC_DB_URL);

      for (const badServerLine of [
        "max_in_flight = 0",
        "password_kdf_budget_bytes = 1024",
      ]) {
        const rejected = await runStartup(
          startupToml({ serverExtra: [badServerLine] }),
          startupEnv(),
        );
        expect(rejected.exitCode).not.toBe(0);
        expect(rejected.exitCode).not.toBeNull();
        expect(rejected.ready).toBe(false);
        expect(rejected.stderr).toContain("invalid_config");
        expect(rejected.stderr).not.toContain(SYNTHETIC_SECRET);
        expect(rejected.stderr).not.toContain(SYNTHETIC_DB_URL);
        expect(rejected.stderr).not.toContain(SYNTHETIC_PASSWORD);
      }
    },
    { timeout: 120_000 },
  );

  it(
    "accepts uuid, serial and configured id generation past configuration validation",
    async () => {
      const configuredExtra = [
        "",
        "[auth.id_generator]",
        'kind = "deterministic"',
        'prefix = "cfg_"',
        "start = 1",
      ];
      for (const idGeneration of ["uuid", "serial", "configured"]) {
        const result = await runStartup(
          startupToml({
            idGeneration,
            ...(idGeneration === "configured" ? { authExtra: configuredExtra } : {}),
          }),
          startupEnv(),
        );
        expect(result.exitCode).not.toBe(0);
        expect(result.exitCode).not.toBeNull();
        expect(result.ready).toBe(false);
        expect(result.stderr.includes("unsupported_id_generation")).toBe(false);
        expect(result.stderr.includes("invalid_config")).toBe(false);
        expect(result.stderr.includes(SYNTHETIC_SECRET)).toBe(false);
        expect(result.stderr.includes(SYNTHETIC_DB_URL)).toBe(false);
        expect(result.stderr.includes(SYNTHETIC_PASSWORD)).toBe(false);
      }
    },
    { timeout: 120_000 },
  );

  it(
    "rejects unknown id generation and invalid mapping configuration before serving",
    async () => {
      const invalidConfigs: string[] = [
        startupToml({ idGeneration: "bogus" }),
        startupToml({ idGeneration: "configured" }),
        startupToml({
          idGeneration: "text",
          authExtra: [
            "",
            "[auth.id_generator]",
            'kind = "deterministic"',
            'prefix = "cfg_"',
          ],
        }),
        startupToml({
          authExtra: [
            "",
            "[[auth.models]]",
            'model = "unknown"',
            'table = "unknown_table"',
          ],
        }),
        startupToml({
          authExtra: [
            "",
            "[[auth.models]]",
            'model = "user"',
            'table = "bad-table!"',
          ],
        }),
        startupToml({
          authExtra: [
            "",
            "[[auth.models]]",
            'model = "user"',
            'table = "user"',
            "[[auth.models]]",
            'model = "user"',
            'table = "user_two"',
          ],
        }),
        startupToml({
          authExtra: [
            "",
            "[[auth.models]]",
            'model = "user"',
            'table = "user"',
            "[[auth.models.fields]]",
            'canonical = "notAField"',
            'column = "other"',
          ],
        }),
        startupToml({
          authExtra: [
            "",
            "[[auth.models]]",
            'model = "user"',
            'table = "user"',
            "[[auth.models.additional_fields]]",
            'name = "hidden"',
            'column = "hidden"',
            'type = "unknown-type"',
          ],
        }),
        startupToml({
          authExtra: [
            "",
            "[[auth.models]]",
            'model = "user"',
            'table = "user"',
            "[[auth.models.additional_fields]]",
            'name = "hidden"',
            'column = "hidden"',
            'type = "string"',
            'default_json = "{not-json"',
          ],
        }),
        startupToml({
          authExtra: [
            "",
            "[[auth.models]]",
            'model = "user"',
            'table = "user"',
            "[[auth.models.additional_fields]]",
            'name = "big"',
            'column = "big"',
            'type = "string"',
            "bigint = true",
          ],
        }),
        startupToml({
          authExtra: [
            "",
            "[[auth.models]]",
            'model = "user"',
            'table = "user"',
            "[[auth.models.additional_fields]]",
            'name = "flag"',
            'column = "flag"',
            'type = "boolean"',
            'default_json = "5"',
          ],
        }),
        startupToml({
          authExtra: [
            "",
            "[[auth.models]]",
            'model = "user"',
            'table = "user"',
            "[[auth.models.additional_fields]]",
            'name = "text"',
            'column = "text"',
            'type = "string"',
            'default_json = "true"',
          ],
        }),
        startupToml({
          authExtra: [
            "",
            "[[auth.models]]",
            'model = "user"',
            'table = "user"',
            "[[auth.models.additional_fields]]",
            'name = "required"',
            'column = "required"',
            'type = "string"',
            "required = true",
            'default_json = "null"',
          ],
        }),
      ];
      for (const configToml of invalidConfigs) {
        const result = await runStartup(configToml, startupEnv());
        expect(result.exitCode).not.toBe(0);
        expect(result.exitCode).not.toBeNull();
        expect(result.ready).toBe(false);
        expect(result.stderr.includes("invalid_config")).toBe(true);
        expect(result.stderr.includes(SYNTHETIC_SECRET)).toBe(false);
        expect(result.stderr.includes(SYNTHETIC_DB_URL)).toBe(false);
        expect(result.stderr.includes(SYNTHETIC_PASSWORD)).toBe(false);
      }
    },
    { timeout: 120_000 },
  );

  it(
    "rejects delivery URLs with userinfo, fragments, bad hosts or invalid ports",
    async () => {
      const authExtra = [
        "",
        "[auth.delivery]",
        "",
        "[auth.delivery.email]",
        'url_env = "BLOOD_TEST_INVALID_DELIVERY_URL"',
        'token_env = "BLOOD_TEST_INVALID_DELIVERY_TOKEN"',
        "",
        "[[auth.delivery.templates]]",
        'name = "synthetic.template"',
        'channel = "email"',
        'body = "Verify {{name}}"',
        'link = "https://example.test/verify?token={{url:token}}"',
      ];
      const urls = [
        "https://user:pass@delivery.example.test/hook",
        "https://delivery.example.test/hook#frag",
        "https://-bad.example.test/hook",
        "https://delivery..example.test/hook",
        "https://delivery.example.test:0/hook",
        "https://delivery.example.test:99999/hook",
      ];
      for (const url of urls) {
        const result = await runStartup(
          startupToml({ authExtra }),
          startupEnv({
            BLOOD_TEST_INVALID_DELIVERY_URL: url,
            BLOOD_TEST_INVALID_DELIVERY_TOKEN: "synthetic-delivery-token-0123456789",
          }),
        );
        expect(result.exitCode).not.toBe(0);
        expect(result.exitCode).not.toBeNull();
        expect(result.ready).toBe(false);
        expect(result.stderr).toContain("invalid_delivery_config");
        expect(result.stderr).not.toContain(url);
        expect(result.stderr).not.toContain(SYNTHETIC_SECRET);
        expect(result.stderr).not.toContain(SYNTHETIC_DB_URL);
        expect(result.stderr).not.toContain(SYNTHETIC_PASSWORD);
      }
    },
    { timeout: 120_000 },
  );

  it(
    "rejects probe-only hook/effect fixtures on standalone startup",
    async () => {
      const deliveryExtra = [
        "",
        "[auth.delivery]",
        "allow_private_ips = false",
        "",
        "[auth.delivery.email]",
        'url_env = "BLOOD_TEST_VALID_DELIVERY_URL"',
        'token_env = "BLOOD_TEST_VALID_DELIVERY_TOKEN"',
        "",
        "[[auth.delivery.templates]]",
        'name = "synthetic.template"',
        'channel = "email"',
        'body = "Verify {{name}}"',
        'link = "https://example.test/verify?token={{url:token}}"',
      ];
      const cases: string[][] = [
        [
          "",
          "[auth.verification_hooks]",
          "[[auth.verification_hooks.create_before]]",
          'name = "synthetic.hook"',
        ],
        [
          "",
          "[auth.identity_hooks]",
          'after_create = ["synthetic.hook"]',
        ],
        [
          "",
          "[auth.email_verification]",
          'before_hook_effects = ["synthetic.hook"]',
        ],
        [
          "",
          "[auth.change_email]",
          "send_change_email_confirmation = true",
          'confirmation_template = "synthetic.template"',
          'confirmation_effects = ["synthetic.hook"]',
          ...deliveryExtra,
        ],
        [
          "",
          "[auth.user_delete]",
          "enabled = true",
          "send_delete_account_verification = true",
          'template = "synthetic.template"',
          'effects = ["synthetic.hook"]',
          ...deliveryExtra,
        ],
        [
          "",
          "[auth.delivery]",
          "allow_private_ips = false",
          "",
          "[auth.delivery.email]",
          'url_env = "BLOOD_TEST_VALID_DELIVERY_URL"',
          'token_env = "BLOOD_TEST_VALID_DELIVERY_TOKEN"',
          "",
          "[[auth.delivery.templates]]",
          'name = "synthetic.template"',
          'channel = "email"',
          'body = "Verify {{name}}"',
          'link = "https://example.test/verify?token={{url:token}}"',
          "",
          "[[auth.delivery.effects]]",
          'name = "synthetic.hook"',
          'channel = "email"',
          'template = "synthetic.template"',
        ],
      ];
      for (const authExtra of cases) {
        const result = await runStartup(
          startupToml({ authExtra }),
          startupEnv({
            BLOOD_TEST_VALID_DELIVERY_URL: "https://delivery.example.test/hook",
            BLOOD_TEST_VALID_DELIVERY_TOKEN:
              "synthetic-delivery-token-0123456789",
          }),
        );
        expect(result.exitCode).not.toBe(0);
        expect(result.exitCode).not.toBeNull();
        expect(result.ready).toBe(false);
        expect(result.stderr).toContain("probe_only_config");
        expect(result.stderr).not.toContain(SYNTHETIC_SECRET);
        expect(result.stderr).not.toContain(SYNTHETIC_DB_URL);
        expect(result.stderr).not.toContain(SYNTHETIC_PASSWORD);
      }
    },
    { timeout: 120_000 },
  );
});

async function waitForEmbeddedReady(
  child: ReturnType<typeof spawn>,
  timeoutMs: number,
): Promise<void> {
  await new Promise<void>((resolve, reject) => {
    let stdout = "";
    let stderr = "";
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      reject(new Error("Timed out waiting for embedded host readiness"));
    }, timeoutMs);
    const finish = (): void => {
      settled = true;
      clearTimeout(timer);
    };
    child.stderr?.on("data", (chunk: Buffer) => {
      stderr = `${stderr}${chunk.toString("utf8")}`.slice(-8192);
    });
    child.stdout?.on("data", (chunk: Buffer) => {
      stdout += chunk.toString("utf8");
      const lines = stdout.split("\n");
      stdout = lines.pop() ?? "";
      for (const line of lines) {
        const trimmed = line.trim();
        if (!trimmed) continue;
        try {
          const parsed = JSON.parse(trimmed) as { kind?: string };
          if (parsed.kind === "ready" && !settled) {
            finish();
            resolve();
            return;
          }
        } catch {
          // Ignore non-JSON output.
        }
      }
    });
    child.once("exit", (code, signal) => {
      if (settled) return;
      finish();
      reject(
        new Error(
          `Embedded host exited before ready (code ${String(code)}, signal ${String(signal)}): ${stderr.trim()}`,
        ),
      );
    });
  });
}

async function waitForExit(
  child: ReturnType<typeof spawn>,
  timeoutMs: number,
): Promise<{ code: number | null; signal: NodeJS.Signals | null; timedOut: boolean }> {
  const exited = new Promise<{
    code: number | null;
    signal: NodeJS.Signals | null;
  }>((resolve) => {
    if (child.exitCode !== null || child.signalCode !== null) {
      resolve({ code: child.exitCode, signal: child.signalCode });
      return;
    }
    child.once("exit", (code, signal) => resolve({ code, signal }));
  });
  const result = await Promise.race([
    exited.then((value) => ({ ...value, timedOut: false })),
    new Promise<{ code: null; signal: null; timedOut: true }>((resolve) => {
      const timer = setTimeout(
        () => resolve({ code: null, signal: null, timedOut: true }),
        timeoutMs,
      );
      timer.unref();
    }),
  ]);
  if (result.timedOut) {
    child.kill("SIGKILL");
    await exited;
  }
  return result;
}

async function waitForStandaloneReady(
  child: ReturnType<typeof spawn>,
  timeoutMs: number,
): Promise<{ url: string; readyUrl: string }> {
  return await new Promise<{ url: string; readyUrl: string }>((resolve, reject) => {
    let stdout = "";
    let stderr = "";
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      reject(new Error("Timed out waiting for standalone host readiness"));
    }, timeoutMs);
    const finish = (): void => {
      settled = true;
      clearTimeout(timer);
    };
    child.stderr?.on("data", (chunk: Buffer) => {
      stderr = `${stderr}${chunk.toString("utf8")}`.slice(-8192);
    });
    child.stdout?.on("data", (chunk: Buffer) => {
      stdout += chunk.toString("utf8");
      const lines = stdout.split("\n");
      stdout = lines.pop() ?? "";
      for (const line of lines) {
        const trimmed = line.trim();
        if (!trimmed) continue;
        try {
          const parsed = JSON.parse(trimmed) as {
            kind?: string;
            url?: string;
            readyUrl?: string;
          };
          if (
            parsed.kind === "ready" &&
            typeof parsed.url === "string" &&
            typeof parsed.readyUrl === "string" &&
            !settled
          ) {
            finish();
            resolve({ url: parsed.url, readyUrl: parsed.readyUrl });
            return;
          }
        } catch {
          // Ignore non-JSON output.
        }
      }
    });
    child.once("exit", (code, signal) => {
      if (settled) return;
      finish();
      reject(
        new Error(
          `Standalone host exited before ready (code ${String(code)}, signal ${String(signal)}): ${stderr.trim()}`,
        ),
      );
    });
  });
}

describe("standalone host shutdown", () => {
  it(
    "reports 503 not-ready on /ready while draining and skips IPC reload",
    async () => {
      const hosts = await ensureBloodHosts();
      await withDatabase(async (url) => {
        await migrateReference(defaultProfile, url);
        await mkdir("/tmp/opencode", { recursive: true });
        const directory = await mkdtemp("/tmp/opencode/bloody-auth-drain-");
        const configPath = join(directory, "config.toml");
        await writeFile(configPath, startupToml({}), {
          encoding: "utf8",
          mode: 0o600,
        });
        const child = spawn(hosts.server, ["serve", configPath], {
          cwd: process.cwd(),
          env: startupEnv({ DATABASE_URL: url }),
          stdio: ["ignore", "pipe", "pipe"],
        });
        let socket: ReturnType<typeof createConnection> | null = null;
        try {
          const ready = await waitForStandaloneReady(child, 15_000);
          const initial = await fetch(ready.readyUrl);
          expect(initial.status).toBe(200);
          expect(await initial.json()).toEqual({ ready: true });

          const publicUrl = new URL(ready.url);
          socket = createConnection({
            host: "127.0.0.1",
            port: Number(publicUrl.port),
          });
          await once(socket, "connect");
          // Hold an incomplete request open so graceful drain remains active
          // while /ready is polled.
          socket.write(
            "POST /api/auth/sign-up/email HTTP/1.1\r\n" +
              "Host: 127.0.0.1\r\n" +
              "Content-Type: application/json\r\n" +
              "Content-Length: 100\r\n\r\n{",
          );
          await new Promise((resolve) => setTimeout(resolve, 150));

          const started = Date.now();
          child.kill("SIGTERM");
          let notReady: { status: number; body: unknown } | null = null;
          while (Date.now() - started < 3_000) {
            try {
              const response = await fetch(ready.readyUrl);
              if (response.status === 503) {
                notReady = { status: response.status, body: await response.json() };
                break;
              }
              await response.text();
            } catch {
              // The readiness listener may close after the drain finishes.
            }
            await new Promise((resolve) => setTimeout(resolve, 50));
          }
          expect(notReady).toEqual({ status: 503, body: { ready: false } });

          socket.destroy();
          socket = null;
          const result = await waitForExit(child, 8_000);
          expect(result.timedOut).toBe(false);
          expect(result.code).toBe(0);
        } finally {
          if (socket) socket.destroy();
          if (child.exitCode === null && child.signalCode === null) {
            child.kill("SIGKILL");
            await waitForExit(child, 2_000);
          }
          await rm(directory, { recursive: true, force: true });
        }
      });
    },
    { timeout: 120_000 },
  );
});

describe("embedded host shutdown", () => {
  it(
    "exits within a bounded time on SIGTERM and SIGINT while stdin stays open",
    async () => {
      const hosts = await ensureBloodHosts();
      await withDatabase(async (url) => {
        await migrateReference(defaultProfile, url);
        for (const signal of ["SIGTERM", "SIGINT"] as const) {
          await mkdir("/tmp/opencode", { recursive: true });
          const directory = await mkdtemp("/tmp/opencode/bloody-auth-signal-");
          const configPath = join(directory, "config.toml");
          await writeFile(configPath, startupToml({}), {
            encoding: "utf8",
            mode: 0o600,
          });
          const child = spawn(hosts.probe, ["serve", configPath], {
            cwd: process.cwd(),
            env: startupEnv({ DATABASE_URL: url }),
            stdio: ["pipe", "pipe", "pipe"],
          });
          try {
            await waitForEmbeddedReady(child, 15_000);
            const started = Date.now();
            child.kill(signal);
            const result = await waitForExit(child, 5_000);
            expect(result.timedOut).toBe(false);
            expect(result.code).toBe(0);
            expect(Date.now() - started).toBeLessThan(5_000);
          } finally {
            child.stdin?.end();
            if (child.exitCode === null && child.signalCode === null) {
              child.kill("SIGKILL");
              await waitForExit(child, 2_000);
            }
            await rm(directory, { recursive: true, force: true });
          }
          expect(
            await stat(directory)
              .then(() => true)
              .catch(() => false),
          ).toBe(false);
        }
      });
    },
    { timeout: 120_000 },
  );
});
