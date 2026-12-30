import { spawn, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import {
  mkdir,
  mkdtemp,
  readdir,
  readFile,
  rm,
  writeFile,
} from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { Pool } from "pg";
import { afterAll, beforeAll, describe, expect, it } from "bun:test";
import { closeDatabaseFixture, withDatabase } from "../harness/database.js";
import {
  generateDeliveryCertificates,
  startDeliverySink,
  type DeliveryCertificates,
  type DeliverySink,
} from "../harness/delivery-sink.js";
import { runPair, scenario } from "../harness/pair.js";
import {
  ensureAdminTool,
  ensureBloodHosts,
  ensureSchemaTool,
} from "../harness/probes.js";
import {
  TOOLS_ENV,
  toolsMappedProfile,
  toolsNoOrgProfile,
  toolsProfile,
  toolsRequiredSessionProfile,
  toolsSerialProfile,
  toolsUuidProfile,
} from "../profiles/tools.js";

const COMPAT_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const REPO_ROOT = resolve(COMPAT_ROOT, "..");

let deliveryCerts: DeliveryCertificates | null = null;
let deliverySink: DeliverySink | null = null;
const savedEnv = new Map<string, string | undefined>();

function setEnv(key: string, value: string): void {
  if (!savedEnv.has(key)) savedEnv.set(key, process.env[key]);
  process.env[key] = value;
}

function restoreEnv(): void {
  for (const [key, value] of savedEnv.entries()) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
  savedEnv.clear();
}

beforeAll(async () => {
  deliveryCerts = await generateDeliveryCertificates();
  const emailToken = randomBytes(24).toString("hex");
  const smsToken = randomBytes(24).toString("hex");
  deliverySink = await startDeliverySink({
    certPem: deliveryCerts.serverCertPem,
    keyPem: deliveryCerts.serverKeyPem,
    tokens: { email: emailToken, sms: smsToken },
  });
  setEnv(TOOLS_ENV.emailUrl, `${deliverySink.url}/email`);
  setEnv(TOOLS_ENV.emailToken, emailToken);
  setEnv(TOOLS_ENV.smsUrl, `${deliverySink.url}/sms`);
  setEnv(TOOLS_ENV.smsToken, smsToken);
  setEnv(TOOLS_ENV.trustRoots, deliveryCerts.caPath);
}, 120_000);

afterAll(async () => {
  restoreEnv();
  if (deliverySink) {
    await deliverySink.close();
    deliverySink = null;
  }
  if (deliveryCerts) {
    await deliveryCerts.close();
    deliveryCerts = null;
  }
  await closeDatabaseFixture();
});

type CliRunResult = {
  status: number | null;
  stdout: string;
  stderr: string;
};

function runAdminCli(
  adminBin: string,
  args: string[],
  options: {
    env?: NodeJS.ProcessEnv;
    stdin?: string;
  } = {},
): CliRunResult {
  const result = spawnSync(adminBin, args, {
    cwd: REPO_ROOT,
    env: options.env ?? process.env,
    input: options.stdin,
    encoding: "utf8",
    timeout: 60_000,
  });
  if (result.error) throw result.error;
  return {
    status: result.status,
    stdout: result.stdout ?? "",
    stderr: result.stderr ?? "",
  };
}

function adminConfigToml(overrides: {
  adminEnabled?: boolean;
  openApiEnabled?: boolean;
  organizationEnabled?: boolean;
  idGeneration?: "text" | "uuid" | "serial";
  schema?: string;
  secretEnv?: string;
  adminRoles?: string[];
  customRoles?: Array<{ name: string; resource: string; actions: string[] }>;
  mappedUserTable?: boolean;
  probeOnlyHook?: boolean;
  maxHeaderBytes?: number;
} = {}): string {
  const adminEnabled = overrides.adminEnabled ?? true;
  const openApiEnabled = overrides.openApiEnabled ?? true;
  const organizationEnabled = overrides.organizationEnabled ?? true;
  const idGeneration = overrides.idGeneration ?? "text";
  const schema = overrides.schema ?? "public";
  const secretEnv = overrides.secretEnv ?? "BETTER_AUTH_SECRET";
  const maxHeaderBytes = overrides.maxHeaderBytes ?? 8192;

  const lines: string[] = [
    "[server]",
    'host = "127.0.0.1"',
    "port = 0",
    'ready_host = "127.0.0.1"',
    "ready_port = 0",
    "",
    "[server.pool]",
    "max_size = 4",
    "min_idle = 0",
    "acquire_timeout_ms = 5000",
    "connect_timeout_ms = 5000",
    "",
    "[auth]",
    'origin_env = "BETTER_AUTH_URL"',
    `secret_env = ${JSON.stringify(secretEnv)}`,
    'database_url_env = "DATABASE_URL"',
    'base_path = "/api/auth"',
    `schema = ${JSON.stringify(schema)}`,
    'authority = "postgres"',
    `id_generation = ${JSON.stringify(idGeneration)}`,
    "session_expires_in = 604800",
    "max_body_bytes = 1048576",
    `max_header_bytes = ${maxHeaderBytes}`,
    "plugins = []",
    "",
    "[auth.features]",
    "email_and_password = true",
    "email_verification = false",
    "session_cache = false",
    `admin = ${adminEnabled ? "true" : "false"}`,
    `organization = ${organizationEnabled ? "true" : "false"}`,
    `open_api = ${openApiEnabled ? "true" : "false"}`,
    "",
  ];

  if (adminEnabled) {
    lines.push("[auth.admin]", "enabled = true", 'default_role = "user"');
    if (overrides.adminRoles) {
      lines.push(`admin_roles = ${JSON.stringify(overrides.adminRoles)}`);
    }
    if (overrides.customRoles) {
      for (const role of overrides.customRoles) {
        lines.push(
          "",
          "[[auth.admin.role_statements]]",
          `role = ${JSON.stringify(role.name)}`,
          `resource = ${JSON.stringify(role.resource)}`,
          `actions = ${JSON.stringify(role.actions)}`,
        );
      }
    }
    lines.push("");
  }

  if (organizationEnabled) {
    lines.push("[auth.organization]", "enabled = true", "");
  }

  if (openApiEnabled) {
    lines.push("[auth.open_api]", "enabled = true", "");
  }

  if (overrides.mappedUserTable) {
    lines.push(
      "[[auth.models]]",
      'model = "user"',
      'table = "app_users"',
      "",
      "[[auth.models.fields]]",
      'canonical = "email"',
      'column = "email_address"',
      "",
      "[[auth.models.fields]]",
      'canonical = "name"',
      'column = "full_name"',
      "",
      "[[auth.models.additional_fields]]",
      'name = "role"',
      'column = "user_role"',
      'type = "string"',
      "required = false",
      "input = false",
      "returned = true",
      "",
      "[[auth.models]]",
      'model = "account"',
      'table = "app_accounts"',
      "",
      "[[auth.models.fields]]",
      'canonical = "userId"',
      'column = "owner_id"',
      "",
    );
  }

  if (overrides.probeOnlyHook) {
    lines.push(
      "[auth.identity_hooks]",
      'after_create = ["synthetic.hook"]',
      "",
    );
  }

  return `${lines.join("\n")}\n`;
}

async function withTempConfig(
  toml: string,
  fn: (configPath: string) => Promise<void>,
): Promise<void> {
  await mkdir("/tmp/opencode", { recursive: true });
  const dir = await mkdtemp("/tmp/opencode/bloody-auth-tools-");
  const configPath = join(dir, "config.toml");
  try {
    await writeFile(configPath, toml, { encoding: "utf8", mode: 0o600 });
    await fn(configPath);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

async function startStandaloneServer(
  serverBin: string,
  configPath: string,
  env: NodeJS.ProcessEnv,
): Promise<{
  url: string;
  readyUrl: string;
  stderr: () => string;
  close: () => Promise<void>;
}> {
  const child = spawn(serverBin, ["serve", configPath], {
    cwd: REPO_ROOT,
    env,
    stdio: ["ignore", "pipe", "pipe"],
  });
  let stderrBuf = "";
  const ready = await new Promise<{ url: string; readyUrl: string }>(
    (resolveReady, rejectReady) => {
      let stdoutBuf = "";
      let settled = false;
      const timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        child.kill("SIGKILL");
        rejectReady(
          new Error(`Timed out waiting for standalone server ready: ${stderrBuf}`),
        );
      }, 20_000);
      child.stderr.on("data", (chunk: Buffer) => {
        stderrBuf = `${stderrBuf}${chunk.toString("utf8")}`.slice(-16384);
      });
      child.stdout.on("data", (chunk: Buffer) => {
        stdoutBuf += chunk.toString("utf8");
        const lines = stdoutBuf.split("\n");
        stdoutBuf = lines.pop() ?? "";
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
              settled = true;
              clearTimeout(timer);
              resolveReady({ url: parsed.url, readyUrl: parsed.readyUrl });
              return;
            }
          } catch {
            // Ignore non-JSON lines.
          }
        }
      });
      child.once("exit", (code, signal) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        rejectReady(
          new Error(
            `Standalone server exited before ready (code=${String(code)}, signal=${String(signal)}): ${stderrBuf}`,
          ),
        );
      });
    },
  );
  return {
    url: ready.url,
    readyUrl: ready.readyUrl,
    stderr: () => stderrBuf,
    close: async () => {
      if (child.exitCode === null && child.signalCode === null) {
        child.kill("SIGTERM");
        await new Promise<void>((resolveExit) => {
          const timer = setTimeout(() => {
            child.kill("SIGKILL");
            resolveExit();
          }, 5_000);
          child.once("exit", () => {
            clearTimeout(timer);
            resolveExit();
          });
        });
      }
    },
  };
}

function cookiePairFromSetCookies(setCookies: string[]): string {
  return setCookies
    .map((header) => header.split(";")[0]?.trim() ?? "")
    .filter((pair) => pair.length > 0)
    .join("; ");
}

async function listBloodSourceFiles(dir: string): Promise<string[]> {
  const entries = await readdir(dir, { withFileTypes: true });
  const out: string[] = [];
  for (const entry of entries) {
    if (entry.name.startsWith(".")) continue;
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...(await listBloodSourceFiles(full)));
    } else if (entry.isFile() && entry.name.endsWith(".blood")) {
      out.push(full);
    }
  }
  return out;
}

describe("operational admin CLI and test-only fixture helpers", () => {
  it("keeps setup privileged", async () => {
    const adminBin = await ensureAdminTool();
    const schemaBin = await ensureSchemaTool();
    const hosts = await ensureBloodHosts();

    // 1. Generate a cryptographically strong secret once on stdout, zero stderr.
    const secretRun = runAdminCli(adminBin, ["secret"]);
    expect(secretRun.status).toBe(0);
    expect(secretRun.stderr).toBe("");
    const generatedSecret = secretRun.stdout.trim();
    expect(generatedSecret.length).toBeGreaterThanOrEqual(43);
    expect(Buffer.from(generatedSecret, "base64url").byteLength).toBeGreaterThanOrEqual(32);

    const adminEmail = `privileged-admin-${randomBytes(6).toString("hex")}@example.test`;
    const adminPassword = `PrivAdminPass-${randomBytes(12).toString("hex")}!`;

    await withDatabase(async (databaseUrl) => {
      const env: NodeJS.ProcessEnv = {
        ...process.env,
        BETTER_AUTH_URL: "http://127.0.0.1:4317",
        BETTER_AUTH_SECRET: generatedSecret,
        DATABASE_URL: databaseUrl,
      };
      delete env.BETTER_AUTH_SECRETS;

      await withTempConfig(adminConfigToml(), async (configPath) => {
        // 2. Validate config without binding a listener or running migrations.
        const checkRun = runAdminCli(adminBin, ["check", configPath], { env });
        expect(checkRun.status).toBe(0);
        expect(checkRun.stderr).toBe("");
        expect(checkRun.stdout).not.toContain(generatedSecret);
        expect(checkRun.stdout).not.toContain(databaseUrl);

        // Confirm `check` ran ZERO migrations on the empty DB.
        const pool = new Pool({ connectionString: databaseUrl });
        try {
          const tablesBefore = await pool.query<{ table_name: string }>(
            "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'",
          );
          expect(tablesBefore.rows).toHaveLength(0);
        } finally {
          await pool.end();
        }

        // Apply schema via the schema CLI so create-admin can persist cleanly.
        const applyRun = spawnSync(schemaBin, ["apply", configPath], {
          cwd: REPO_ROOT,
          env,
          encoding: "utf8",
          timeout: 60_000,
        });
        expect(applyRun.status).toBe(0);

        // 3. Create an admin via private stdin (never via argv).
        const createRun = runAdminCli(adminBin, ["create-admin", configPath], {
          env,
          stdin: `${JSON.stringify({
            email: adminEmail,
            password: adminPassword,
            name: "Privileged Operator",
          })}\n`,
        });
        expect(createRun.status).toBe(0);
        const stderr = `${secretRun.stderr}${checkRun.stderr}${createRun.stderr}`;
        expect(stderr).not.toContain(generatedSecret);
        expect(stderr).not.toContain(adminPassword);
        expect(stderr).not.toContain(databaseUrl);
        expect(createRun.stdout).not.toContain(generatedSecret);
        expect(createRun.stdout).not.toContain(adminPassword);
        expect(createRun.stdout).not.toContain(databaseUrl);

        const admin = JSON.parse(createRun.stdout.trim()) as {
          id: string;
          email: string;
          name: string;
          role: string;
        };
        expect(admin.id.length).toBeGreaterThan(0);
        expect(admin.email).toBe(adminEmail.toLowerCase());
        expect(admin.name).toBe("Privileged Operator");
        expect(admin.role).toBe("admin");

        // 4. Start the real standalone production binary and verify:
        //    - created admin can sign in and call /admin/list-users
        //    - /fixture_login and /test-utils/* are 404
        //    - OpenAPI schema exposes zero fixture_login or test-utils routes
        const server = await startStandaloneServer(hosts.server, configPath, env);
        try {
          const signInRes = await fetch(
            `${server.url}/api/auth/sign-in/email`,
            {
              method: "POST",
              headers: { "content-type": "application/json" },
              body: JSON.stringify({
                email: adminEmail,
                password: adminPassword,
              }),
            },
          );
          expect(signInRes.status).toBe(200);
          const cookieHeader = cookiePairFromSetCookies(
            signInRes.headers.getSetCookie(),
          );
          expect(cookieHeader).toContain("session_token=");

          const listRes = await fetch(
            `${server.url}/api/auth/admin/list-users`,
            {
              headers: { cookie: cookieHeader },
            },
          );
          expect(listRes.status).toBe(200);
          const listJson = (await listRes.json()) as {
            users: Array<{ id: string; email: string; role?: string }>;
          };
          expect(
            listJson.users.some(
              (u) => u.id === admin.id && u.role === "admin",
            ),
          ).toBe(true);

          for (const forbiddenPath of [
            "/api/auth/fixture_login",
            "/api/auth/test-utils/login",
            "/api/auth/test-utils/create-user",
            "/api/auth/test-utils/get-otp",
          ]) {
            const getRes = await fetch(`${server.url}${forbiddenPath}`);
            expect(getRes.status).toBe(404);
            const postRes = await fetch(`${server.url}${forbiddenPath}`, {
              method: "POST",
              headers: { "content-type": "application/json" },
              body: "{}",
            });
            expect(postRes.status).toBe(404);
          }

          const openApiRes = await fetch(
            `${server.url}/api/auth/open-api/generate-schema`,
          );
          expect(openApiRes.status).toBe(200);
          const openApiText = await openApiRes.text();
          expect(openApiText).not.toContain("fixture_login");
          expect(openApiText).not.toContain("test-utils");
          expect(server.stderr()).not.toContain(generatedSecret);
        } finally {
          await server.close();
        }
      });
    });

    // 5. Inspect production registry via probe direct IPC + verify test helpers
    //    (fixture_login, factories, OTP sink) work cross-host against real hosts!
    await runPair(toolsProfile, async (s) => {
      if (s.pairing.a !== "blood" || s.pairing.b !== "upstream") {
        return;
      }
      const inventory = (await s.a.direct("registry.inventory", {})) as {
        operations: Array<{
          id: string;
          visibility: string;
          path: string;
        }>;
      };
      const publicOperations = inventory.operations
        .filter((op) => op.visibility === "public")
        .map((op) => op.id);
      expect(publicOperations.length).toBeGreaterThan(0);
      expect(publicOperations).not.toContain("fixture_login");
      expect(
        inventory.operations.some(
          (op) =>
            op.id.includes("fixture_login") ||
            op.path.includes("fixture_login") ||
            op.id.includes("testUtils"),
        ),
      ).toBe(false);

      const created = (await s.a.direct("testUtils.createUser", {
        email: `fixture-user-${randomBytes(5).toString("hex")}@example.test`,
        name: "Fixture User",
      })) as { id: string; email: string; name: string };
      const saved = (await s.a.direct("testUtils.saveUser", {
        user: created,
      })) as { id: string; email: string; name: string };
      expect(saved.id).toBe(created.id);

      const org = (await s.a.direct("testUtils.createOrganization", {
        name: "Fixture Org",
      })) as { id: string; name: string; slug: string };
      const savedOrg = (await s.a.direct("testUtils.saveOrganization", {
        organization: org,
      })) as { id: string; slug: string };
      expect(savedOrg.id).toBe(org.id);

      const member = (await s.a.direct("testUtils.addMember", {
        userId: saved.id,
        organizationId: savedOrg.id,
        role: "owner",
      })) as { userId: string; organizationId: string; role: string };
      expect(member.role).toBe("owner");

      const loginResult = (await s.a.direct("testUtils.fixture_login", {
        userId: saved.id,
      })) as {
        cookieHeader: string;
        setCookieHeaders: string[];
        token: string;
      };
      expect(loginResult.cookieHeader).toContain("session_token=");
      expect(loginResult.setCookieHeaders.length).toBeGreaterThan(0);

      // Cross-host read: Blood fixture_login cookie accepted by Better Auth peer!
      const upstreamSessionRes = await s.b.request("/get-session", {
        method: "GET",
        headers: { cookie: loginResult.cookieHeader },
      });
      expect(upstreamSessionRes.status).toBe(200);
      const upstreamSession = (await upstreamSessionRes.json()) as {
        user: { id: string; email: string };
        session: { token: string };
      };
      expect(upstreamSession.user.id).toBe(saved.id);
      expect(upstreamSession.session.token).toBe(loginResult.token);

      // Live HTTP OTP capture on embedded probe host (standalone production host
      // intentionally does not run probe OTP capture hooks).
      if (s.pairing.bloodMode === "embedded") {
        await s.a.direct("testUtils.clearOTPs", {});
        const sendOtpRes = await s.a.post("/email-otp/send-verification-otp", {
          email: saved.email,
          type: "sign-in",
        });
        expect(sendOtpRes.status).toBe(200);
        const captured = (await s.a.direct("testUtils.getOTP", {
          identifier: saved.email,
        })) as { otp: string | null };
        expect(captured.otp).toMatch(/^\d{6}$/);
      }
    });

    // 6. Static boundary check: src/ and server/ never reference helpers.blood or fixture_login.
    const prodSources = [
      ...(await listBloodSourceFiles(join(REPO_ROOT, "src"))),
      ...(await listBloodSourceFiles(join(REPO_ROOT, "server"))),
    ];
    expect(prodSources.length).toBeGreaterThan(0);
    for (const file of prodSources) {
      const text = await readFile(file, "utf8");
      expect(text, file).not.toContain("fixture_login");
      expect(text, file).not.toContain("helpers.blood");
      expect(text, file).not.toContain("OtpSinkFixture");
    }
  }, { timeout: 180_000 });

  describe("bloody_auth_admin CLI", () => {
    const SYNTHETIC_SECRET = "synthetic-admin-cli-secret-0123456789abcdef";
    const SYNTHETIC_DB_PASS = "synthetic-admin-db-password-never-leak";
    const SYNTHETIC_DB_URL = `postgresql://postgres:${SYNTHETIC_DB_PASS}@127.0.0.1:1/unused_admin_db`;

    it("generates distinct >=32-byte secrets with zero stderr and rejects extra args", async () => {
      const adminBin = await ensureAdminTool();
      const first = runAdminCli(adminBin, ["secret"]);
      const second = runAdminCli(adminBin, ["secret"]);
      expect(first.status).toBe(0);
      expect(second.status).toBe(0);
      expect(first.stderr).toBe("");
      expect(second.stderr).toBe("");
      const s1 = first.stdout.trim();
      const s2 = second.stdout.trim();
      expect(s1).not.toBe(s2);
      expect(Buffer.from(s1, "base64url").byteLength).toBeGreaterThanOrEqual(32);
      expect(Buffer.from(s2, "base64url").byteLength).toBeGreaterThanOrEqual(32);
      // Emitted once (single non-empty line).
      expect(first.stdout.trim().split("\n")).toHaveLength(1);

      const extraArg = runAdminCli(adminBin, ["secret", "unexpected"]);
      expect(extraArg.status).not.toBe(0);
      expect(extraArg.stdout).toBe("");
    });

    it("validates config without binding/migrating and redacts errors on invalid config", async () => {
      const adminBin = await ensureAdminTool();
      const baseEnv: NodeJS.ProcessEnv = {
        ...process.env,
        BETTER_AUTH_URL: "http://127.0.0.1:4317",
        BETTER_AUTH_SECRET: SYNTHETIC_SECRET,
        DATABASE_URL: SYNTHETIC_DB_URL,
      };
      delete baseEnv.BETTER_AUTH_SECRETS;

      // Valid config succeeds even with an unreachable DB port (never connects or migrates).
      await withTempConfig(adminConfigToml(), async (configPath) => {
        const ok = runAdminCli(adminBin, ["check", configPath], {
          env: baseEnv,
        });
        expect(ok.status).toBe(0);
        expect(ok.stderr).toBe("");
        const summary = JSON.parse(ok.stdout.trim()) as {
          ok: boolean;
          basePath: string;
          schema: string;
          adminEnabled: boolean;
        };
        expect(summary.ok).toBe(true);
        expect(summary.basePath).toBe("/api/auth");
        expect(summary.schema).toBe("public");
        expect(summary.adminEnabled).toBe(true);
        expect(ok.stdout).not.toContain(SYNTHETIC_SECRET);
        expect(ok.stdout).not.toContain(SYNTHETIC_DB_URL);
        expect(ok.stdout).not.toContain(SYNTHETIC_DB_PASS);
      });

      // Missing env secret
      await withTempConfig(
        adminConfigToml({ secretEnv: "BLOODY_ADMIN_MISSING_SECRET" }),
        async (configPath) => {
          const res = runAdminCli(adminBin, ["check", configPath], {
            env: baseEnv,
          });
          expect(res.status).not.toBe(0);
          expect(res.stdout).toBe("");
          expect(res.stderr).not.toContain(SYNTHETIC_SECRET);
          expect(res.stderr).not.toContain(SYNTHETIC_DB_URL);
          expect(res.stderr).not.toContain(SYNTHETIC_DB_PASS);
        },
      );

      // Invalid schema / header cap / probe-only hook
      for (const badToml of [
        adminConfigToml({ schema: "bad-schema!" }),
        adminConfigToml({ maxHeaderBytes: 4096 }),
        adminConfigToml({ probeOnlyHook: true }),
      ]) {
        await withTempConfig(badToml, async (configPath) => {
          const res = runAdminCli(adminBin, ["check", configPath], {
            env: baseEnv,
          });
          expect(res.status).not.toBe(0);
          expect(res.stdout).toBe("");
          expect(res.stderr).not.toContain(SYNTHETIC_SECRET);
          expect(res.stderr).not.toContain(SYNTHETIC_DB_URL);
          expect(res.stderr).not.toContain(SYNTHETIC_DB_PASS);
        });
      }

      // Bad DB URL syntax rejected without leaking URL/password
      await withTempConfig(adminConfigToml(), async (configPath) => {
        const badUrl = `not-a-pg-url://${SYNTHETIC_DB_PASS}@broken`;
        const res = runAdminCli(adminBin, ["check", configPath], {
          env: { ...baseEnv, DATABASE_URL: badUrl },
        });
        expect(res.status).not.toBe(0);
        expect(res.stderr).not.toContain(badUrl);
        expect(res.stderr).not.toContain(SYNTHETIC_DB_PASS);
        expect(res.stderr).not.toContain(SYNTHETIC_SECRET);
      });

      // Unknown subcommand, missing args, extra args
      for (const badArgs of [
        [],
        ["unknown"],
        ["check"],
        ["check", "/tmp/a.toml", "extra"],
        ["create-admin"],
        ["create-admin", "/tmp/a.toml", "--password=secret"],
      ]) {
        const res = runAdminCli(adminBin, badArgs, { env: baseEnv });
        expect(res.status).not.toBe(0);
        expect(res.stdout).toBe("");
        expect(res.stderr).not.toContain("--password=secret");
      }
    });

    it(
      "rejects duplicate email, denied/invalid roles, disabled admin, and malformed stdin without spilling secrets",
      async () => {
        const adminBin = await ensureAdminTool();
        const schemaBin = await ensureSchemaTool();
        const secret = randomBytes(32).toString("base64url");
        const password = `AdminSecretPass-${randomBytes(12).toString("hex")}!`;
        const email = `dup-admin-${randomBytes(5).toString("hex")}@example.test`;

        await withDatabase(async (databaseUrl) => {
          const env: NodeJS.ProcessEnv = {
            ...process.env,
            BETTER_AUTH_URL: "http://127.0.0.1:4317",
            BETTER_AUTH_SECRET: secret,
            DATABASE_URL: databaseUrl,
          };
          delete env.BETTER_AUTH_SECRETS;

          await withTempConfig(adminConfigToml(), async (configPath) => {
            const applied = spawnSync(schemaBin, ["apply", configPath], {
              cwd: REPO_ROOT,
              env,
              encoding: "utf8",
              timeout: 60_000,
            });
            expect(applied.status).toBe(0);

            // First create succeeds
            const first = runAdminCli(adminBin, ["create-admin", configPath], {
              env,
              stdin: `${JSON.stringify({
                email,
                password,
                name: "Initial Admin",
              })}\n`,
            });
            expect(first.status).toBe(0);
            expect(first.stderr).toBe("");

            // Repeat duplicate email cleanly fails with no partial write
            const dup = runAdminCli(adminBin, ["create-admin", configPath], {
              env,
              stdin: `${JSON.stringify({
                email: email.toUpperCase(),
                password,
                name: "Duplicate Admin",
              })}\n`,
            });
            expect(dup.status).not.toBe(0);
            expect(dup.stdout).toBe("");
            expect(dup.stderr).not.toContain(password);
            expect(dup.stderr).not.toContain(secret);
            expect(dup.stderr).not.toContain(databaseUrl);

            // Denied / invalid roles cleanly fail
            for (const badRole of ["user", "guest", "nonexistent", ""]) {
              const badRoleRun = runAdminCli(
                adminBin,
                ["create-admin", configPath],
                {
                  env,
                  stdin: `${JSON.stringify({
                    email: `role-${randomBytes(4).toString("hex")}@example.test`,
                    password,
                    name: "Denied Role",
                    role: badRole,
                  })}\n`,
                },
              );
              expect(badRoleRun.status, `role=${badRole}`).not.toBe(0);
              expect(badRoleRun.stdout).toBe("");
              expect(badRoleRun.stderr).not.toContain(password);
              expect(badRoleRun.stderr).not.toContain(secret);
              expect(badRoleRun.stderr).not.toContain(databaseUrl);
            }

            // Empty stdin, malformed JSON, missing password/email/name, short password
            for (const badStdin of [
              "",
              "   \n",
              "{not-json",
              JSON.stringify({ email: "x@example.test", name: "No Pass" }),
              JSON.stringify({ password, name: "No Email" }),
              JSON.stringify({ email: "not-an-email", password, name: "Bad Email" }),
              JSON.stringify({ email: "short@example.test", password: "123", name: "Short" }),
            ]) {
              const badRun = runAdminCli(
                adminBin,
                ["create-admin", configPath],
                { env, stdin: badStdin },
              );
              expect(badRun.status).not.toBe(0);
              expect(badRun.stdout).toBe("");
              expect(badRun.stderr).not.toContain(password);
              expect(badRun.stderr).not.toContain(secret);
              expect(badRun.stderr).not.toContain(databaseUrl);
            }

            // Verify only the single original admin user exists in PostgreSQL.
            const pool = new Pool({ connectionString: databaseUrl });
            try {
              const count = await pool.query<{ count: string }>(
                'SELECT count(*)::text AS count FROM "public"."user"',
              );
              expect(Number(count.rows[0]?.count)).toBe(1);
            } finally {
              await pool.end();
            }
          });

          // Disabled admin config cleanly rejects create-admin
          await withTempConfig(
            adminConfigToml({ adminEnabled: false }),
            async (disabledConfigPath) => {
              const disabledRun = runAdminCli(
                adminBin,
                ["create-admin", disabledConfigPath],
                {
                  env,
                  stdin: `${JSON.stringify({
                    email: `disabled-${randomBytes(4).toString("hex")}@example.test`,
                    password,
                    name: "Disabled Admin",
                  })}\n`,
                },
              );
              expect(disabledRun.status).not.toBe(0);
              expect(disabledRun.stdout).toBe("");
              expect(disabledRun.stderr).toContain("admin_disabled");
              expect(disabledRun.stderr).not.toContain(password);
              expect(disabledRun.stderr).not.toContain(secret);
              expect(disabledRun.stderr).not.toContain(databaseUrl);
            },
          );

          // Custom admin_roles policy: accepts configured superadmin, denies unprivileged admin role
          await withTempConfig(
            adminConfigToml({
              adminRoles: ["superadmin"],
              customRoles: [
                { name: "superadmin", resource: "user", actions: ["create", "list"] },
                { name: "viewer", resource: "user", actions: ["list"] },
              ],
            }),
            async (customRoleConfigPath) => {
              const deniedDefault = runAdminCli(
                adminBin,
                ["create-admin", customRoleConfigPath],
                {
                  env,
                  stdin: `${JSON.stringify({
                    email: `viewer-${randomBytes(4).toString("hex")}@example.test`,
                    password,
                    name: "Viewer",
                    role: "viewer",
                  })}\n`,
                },
              );
              expect(deniedDefault.status).not.toBe(0);
              expect(deniedDefault.stderr).toContain("denied_role");
              expect(deniedDefault.stderr).not.toContain(password);

              const customOk = runAdminCli(
                adminBin,
                ["create-admin", customRoleConfigPath],
                {
                  env,
                  stdin: `${JSON.stringify({
                    email: `super-${randomBytes(4).toString("hex")}@example.test`,
                    password,
                    name: "Super Operator",
                    role: "superadmin",
                  })}\n`,
                },
              );
              expect(customOk.status).toBe(0);
              expect(customOk.stderr).toBe("");
              const parsed = JSON.parse(customOk.stdout.trim()) as {
                role: string;
              };
              expect(parsed.role).toBe("superadmin");
            },
          );

          // Explicit empty admin_roles = [] denies role "admin" with denied_role
          await withTempConfig(
            adminConfigToml({ adminRoles: [] }),
            async (emptyRolesConfigPath) => {
              const deniedEmpty = runAdminCli(
                adminBin,
                ["create-admin", emptyRolesConfigPath],
                {
                  env,
                  stdin: `${JSON.stringify({
                    email: `empty-roles-${randomBytes(4).toString("hex")}@example.test`,
                    password,
                    name: "Denied Empty Roles",
                    role: "admin",
                  })}\n`,
                },
              );
              expect(deniedEmpty.status).not.toBe(0);
              expect(deniedEmpty.stdout).toBe("");
              expect(deniedEmpty.stderr).toContain("denied_role");
              expect(deniedEmpty.stderr).not.toContain(password);
              expect(deniedEmpty.stderr).not.toContain(secret);
              expect(deniedEmpty.stderr).not.toContain(databaseUrl);
            },
          );
        });
      },
      { timeout: 120_000 },
    );

    it(
      "creates working admins across mapped, UUID, and serial schemas",
      async () => {
        const adminBin = await ensureAdminTool();
        const schemaBin = await ensureSchemaTool();
        const hosts = await ensureBloodHosts();

        const variants: Array<{
          label: string;
          toml: string;
          uuidCheck?: boolean;
          serialCheck?: boolean;
        }> = [
          {
            label: "mapped",
            toml: adminConfigToml({ mappedUserTable: true }),
          },
          {
            label: "uuid",
            toml: adminConfigToml({ idGeneration: "uuid" }),
            uuidCheck: true,
          },
          {
            label: "serial",
            toml: adminConfigToml({ idGeneration: "serial" }),
            serialCheck: true,
          },
        ];

        for (const variant of variants) {
          await withDatabase(async (databaseUrl) => {
            const secret = randomBytes(32).toString("base64url");
            const password = `VariantPass-${randomBytes(10).toString("hex")}!`;
            const email = `${variant.label}-admin-${randomBytes(4).toString("hex")}@example.test`;
            const env: NodeJS.ProcessEnv = {
              ...process.env,
              BETTER_AUTH_URL: "http://127.0.0.1:4317",
              BETTER_AUTH_SECRET: secret,
              DATABASE_URL: databaseUrl,
            };
            delete env.BETTER_AUTH_SECRETS;

            await withTempConfig(variant.toml, async (configPath) => {
              const applied = spawnSync(schemaBin, ["apply", configPath], {
                cwd: REPO_ROOT,
                env,
                encoding: "utf8",
                timeout: 60_000,
              });
              expect(applied.status, variant.label).toBe(0);

              const createdRun = runAdminCli(
                adminBin,
                ["create-admin", configPath],
                {
                  env,
                  stdin: `${JSON.stringify({
                    email,
                    password,
                    name: `${variant.label} Admin`,
                  })}\n`,
                },
              );
              expect(createdRun.status, variant.label).toBe(0);
              expect(createdRun.stderr).toBe("");
              const created = JSON.parse(createdRun.stdout.trim()) as {
                id: string;
                email: string;
                role: string;
              };
              expect(created.role).toBe("admin");
              if (variant.uuidCheck) {
                expect(created.id).toMatch(
                  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i,
                );
              }
              if (variant.serialCheck) {
                expect(created.id).toMatch(/^\d+$/);
              }

              const server = await startStandaloneServer(
                hosts.server,
                configPath,
                env,
              );
              try {
                const signIn = await fetch(
                  `${server.url}/api/auth/sign-in/email`,
                  {
                    method: "POST",
                    headers: { "content-type": "application/json" },
                    body: JSON.stringify({ email, password }),
                  },
                );
                expect(signIn.status, variant.label).toBe(200);
                const cookie = cookiePairFromSetCookies(
                  signIn.headers.getSetCookie(),
                );
                const list = await fetch(
                  `${server.url}/api/auth/admin/list-users`,
                  { headers: { cookie } },
                );
                expect(list.status, variant.label).toBe(200);
                const body = (await list.json()) as {
                  users: Array<{ id: string; role?: string }>;
                };
                expect(
                  body.users.some(
                    (u) => u.id === created.id && u.role === "admin",
                  ),
                ).toBe(true);
              } finally {
                await server.close();
              }
            });
          });
        }
      },
      { timeout: 180_000 },
    );
  });

  describe("test-only probe helpers parity across pairings", () => {
    scenario(
      "user/org factories, fixture_login cookies, and cross-host auth",
      async (s) => {
        // createUser does not persist until saveUser
        const draftUser = (await s.a.direct("testUtils.createUser", {
          email: `helper-${randomBytes(5).toString("hex")}@example.test`,
          name: "Helper User",
        })) as {
          id: string;
          email: string;
          name: string;
          emailVerified: boolean;
        };
        expect(draftUser.emailVerified).toBe(true);

        // fixture_login rejects unsaved user (no orphaned session)
        await expect(
          s.a.direct("testUtils.fixture_login", { userId: draftUser.id }),
        ).rejects.toThrow();

        const savedUser = (await s.a.direct("testUtils.saveUser", {
          user: draftUser,
        })) as { id: string; email: string; name: string };
        expect(savedUser.id).toBe(draftUser.id);

        // createOrganization / saveOrganization / addMember
        const draftOrg = (await s.a.direct("testUtils.createOrganization", {
          name: "Helper Org",
        })) as { id: string; name: string; slug: string };
        const savedOrg = (await s.a.direct("testUtils.saveOrganization", {
          organization: draftOrg,
        })) as { id: string; name: string; slug: string };
        expect(savedOrg.id).toBe(draftOrg.id);

        const member = (await s.a.direct("testUtils.addMember", {
          userId: savedUser.id,
          organizationId: savedOrg.id,
          role: "admin",
        })) as { userId: string; organizationId: string; role: string };
        expect(member.userId).toBe(savedUser.id);
        expect(member.organizationId).toBe(savedOrg.id);
        expect(member.role).toBe("admin");

        // login with additional session field
        const login = (await s.a.direct("testUtils.login", {
          userId: savedUser.id,
          session: { fixtureRegion: "eu-west" },
        })) as {
          token: string;
          cookieHeader: string;
          cookies: Array<{
            name: string;
            value: string;
            domain: string;
            path: string;
            httpOnly: boolean;
            sameSite: string;
          }>;
          user: { id: string };
          session: { token: string; userId: string };
        };
        expect(login.user.id).toBe(savedUser.id);
        expect(login.session.userId).toBe(savedUser.id);
        expect(login.token).toBe(login.session.token);
        expect(login.cookieHeader).toContain("session_token=");
        expect(login.cookies[0]?.httpOnly).toBe(true);
        expect(login.cookies[0]?.path).toBe("/");

        // Cross-host session & organization read on s.b using s.a's fixture cookies
        const sessionRes = await s.b.request("/get-session", {
          method: "GET",
          headers: { cookie: login.cookieHeader },
        });
        expect(sessionRes.status).toBe(200);
        const sessionBody = (await sessionRes.json()) as {
          user: { id: string; email: string };
          session: { token: string; fixtureRegion?: string };
        };
        expect(sessionBody.user.id).toBe(savedUser.id);
        expect(sessionBody.session.token).toBe(login.token);
        expect(sessionBody.session.fixtureRegion).toBe("eu-west");

        const orgsRes = await s.b.request("/organization/list", {
          method: "GET",
          headers: { cookie: login.cookieHeader },
        });
        expect(orgsRes.status).toBe(200);
        const orgsBody = (await orgsRes.json()) as Array<{
          id: string;
          slug: string;
        }>;
        expect(orgsBody.some((item) => item.id === savedOrg.id)).toBe(true);

        // getAuthHeaders and getCookies (with custom domain)
        const authHeaders = (await s.a.direct("testUtils.getAuthHeaders", {
          userId: savedUser.id,
        })) as { cookie: string };
        expect(authHeaders.cookie).toContain("session_token=");
        const secondSessionRes = await s.b.request("/get-session", {
          method: "GET",
          headers: { cookie: authHeaders.cookie },
        });
        expect(secondSessionRes.status).toBe(200);

        const cookiesRes = (await s.a.direct("testUtils.getCookies", {
          userId: savedUser.id,
          domain: "custom.example.test",
        })) as Array<{ name: string; value: string; domain: string }>;
        expect(cookiesRes[0]?.domain).toBe("custom.example.test");
        expect(cookiesRes[0]?.name).toContain("session_token");

        // OTP sink capture / list / get / clear
        await s.a.direct("testUtils.clearOTPs", {});
        await s.a.direct("testUtils.captureOTP", {
          identifier: savedUser.email,
          otp: "654321",
        });
        const gotOtp = (await s.a.direct("testUtils.getOTP", {
          identifier: savedUser.email,
        })) as { otp: string | null };
        expect(gotOtp.otp).toBe("654321");
        const listed = (await s.a.direct("testUtils.listOTPs", {})) as {
          otps: Array<{ identifier: string; otp: string }>;
        };
        expect(listed.otps).toEqual([
          { identifier: savedUser.email, otp: "654321" },
        ]);
        await s.a.direct("testUtils.clearOTPs", {});
        const afterClear = (await s.a.direct("testUtils.getOTP", {
          identifier: savedUser.email,
        })) as { otp: string | null };
        expect(afterClear.otp).toBeNull();

        // Live OTP capture when verification is created via direct sendVerificationOTP
        // (works in embedded, sidecar, and upstream reference peer).
        const sendDirect = (await s.a.direct(
          "emailOtp.direct.sendVerificationOTP",
          {
            body: { email: savedUser.email, type: "sign-in" },
          },
        )) as { status: number };
        expect(sendDirect.status).toBe(200);
        const liveOtp = (await s.a.direct("testUtils.getOTP", {
          identifier: savedUser.email,
        })) as { otp: string | null };
        expect(liveOtp.otp).toMatch(/^\d{6}$/);

        // listOTPs includes hook-captured OTPs and manual captureOTP overwrites earlier hook-captured OTP
        const liveListed = (await s.a.direct("testUtils.listOTPs", {})) as {
          otps: Array<{ identifier: string; otp: string }>;
        };
        expect(
          liveListed.otps.some(
            (entry) =>
              entry.identifier === savedUser.email && entry.otp === liveOtp.otp,
          ),
        ).toBe(true);

        await s.a.direct("testUtils.captureOTP", {
          identifier: savedUser.email,
          otp: "999888",
        });
        const overwrittenOtp = (await s.a.direct("testUtils.getOTP", {
          identifier: savedUser.email,
        })) as { otp: string | null };
        expect(overwrittenOtp.otp).toBe("999888");

        // Redeem original hook-captured OTP on s.b!
        const redeemRes = await s.b.post("/sign-in/email-otp", {
          email: savedUser.email,
          otp: liveOtp.otp,
        });
        expect(redeemRes.status).toBe(200);

        // deleteOrganization and deleteUser cleanup
        await s.a.direct("testUtils.deleteOrganization", {
          organizationId: savedOrg.id,
        });
        await s.a.direct("testUtils.deleteUser", { userId: savedUser.id });

        const revokedRes = await s.b.request("/get-session", {
          method: "GET",
          headers: { cookie: login.cookieHeader },
        });
        expect(revokedRes.status).toBe(200);
        expect(await revokedRes.json()).toBeNull();
      },
    );

    it(
      "rejects organization helpers when organization plugin is disabled",
      async () => {
        await runPair(toolsNoOrgProfile, async (s) => {
          await expect(
            s.a.direct("testUtils.createOrganization", { name: "Blocked" }),
          ).rejects.toThrow();
          await expect(
            s.b.direct("testUtils.createOrganization", { name: "Blocked" }),
          ).rejects.toThrow();
        });
      },
      { timeout: 120_000 },
    );

    it(
      "supports test helpers across mapped, UUID, and serial schemas",
      async () => {
        for (const profile of [
          toolsMappedProfile,
          toolsUuidProfile,
          toolsSerialProfile,
        ]) {
          await runPair(profile, async (s) => {
            if (s.pairing.a !== "blood" || s.pairing.b !== "upstream") {
              return;
            }
            const draftUser = (await s.a.direct("testUtils.createUser", {
              email: `${profile.id}-${randomBytes(4).toString("hex")}@example.test`,
              name: `User ${profile.id}`,
            })) as Record<string, unknown>;
            const savedUser = (await s.a.direct("testUtils.saveUser", {
              user: draftUser,
            })) as { id: string; email: string };
            expect(savedUser.id.length).toBeGreaterThan(0);

            const draftOrg = (await s.a.direct(
              "testUtils.createOrganization",
              { name: `Org ${profile.id}` },
            )) as Record<string, unknown>;
            const savedOrg = (await s.a.direct("testUtils.saveOrganization", {
              organization: draftOrg,
            })) as { id: string };
            expect(savedOrg.id.length).toBeGreaterThan(0);

            const member = (await s.a.direct("testUtils.addMember", {
              userId: savedUser.id,
              organizationId: savedOrg.id,
              role: "owner",
            })) as { userId: string; organizationId: string };
            expect(member.userId).toBe(savedUser.id);
            expect(member.organizationId).toBe(savedOrg.id);

            const fixture = (await s.a.direct("testUtils.fixture_login", {
              userId: savedUser.id,
            })) as { cookieHeader: string };

            // Verify against BOTH Blood host (s.a) and Better Auth peer (s.b)!
            const bloodSession = await s.a.request("/get-session", {
              method: "GET",
              headers: { cookie: fixture.cookieHeader },
            });
            expect(bloodSession.status, profile.id).toBe(200);
            expect(
              ((await bloodSession.json()) as { user: { id: string } }).user.id,
            ).toBe(savedUser.id);

            const upstreamSession = await s.b.request("/get-session", {
              method: "GET",
              headers: { cookie: fixture.cookieHeader },
            });
            expect(upstreamSession.status, profile.id).toBe(200);
            expect(
              ((await upstreamSession.json()) as { user: { id: string } }).user
                .id,
            ).toBe(savedUser.id);

            await s.a.direct("testUtils.deleteOrganization", {
              organizationId: savedOrg.id,
            });
            await s.a.direct("testUtils.deleteUser", { userId: savedUser.id });
          });
        }
      },
      { timeout: 240_000 },
    );

    it(
      "persists required session additional fields atomically, ignores standard overrides, and projects additional user/org fields",
      async () => {
        await runPair(toolsRequiredSessionProfile, async (s) => {
          const email = `req-session-${randomBytes(5).toString("hex")}@example.test`;
          const draftUser = (await s.a.direct("testUtils.createUser", {
            email,
            name: "Required Field User",
            tier: "enterprise",
          })) as Record<string, unknown>;
          const savedUser = (await s.a.direct("testUtils.saveUser", {
            user: draftUser,
          })) as { id: string; tier?: string };
          expect(savedUser.tier).toBe("enterprise");

          const draftOrg = (await s.a.direct("testUtils.createOrganization", {
            name: "Additional Org",
            orgCode: "ORG-77",
          })) as Record<string, unknown>;
          const savedOrg = (await s.a.direct("testUtils.saveOrganization", {
            organization: draftOrg,
          })) as { id: string; orgCode?: string };
          expect(savedOrg.orgCode).toBe("ORG-77");

          // Omitting required NOT NULL session additional field must fail cleanly
          // and leave zero orphaned session rows in PostgreSQL.
          await expect(
            s.a.direct("testUtils.login", { userId: savedUser.id }),
          ).rejects.toThrow();
          const orphaned = await s.db.query<{ count: string }>(
            'SELECT count(*)::text AS count FROM "public"."session" WHERE "userId" = $1',
            [savedUser.id],
          );
          expect(Number(orphaned.rows[0]?.count)).toBe(0);

          // Atomically persist required input:false field, override default to "",
          // and ignore supplied standard session fields.
          const loginRes = (await s.a.direct("testUtils.login", {
            userId: savedUser.id,
            session: {
              fixtureToken: "atomic-token-login",
              fixtureRegion: "",
              id: "supplied-id-ignored",
              userId: "other-user-ignored",
              token: "supplied-token-ignored",
              expiresAt: "1970-01-01T00:00:00.000Z",
            },
          })) as {
            token: string;
            cookieHeader: string;
            user: { id: string; tier?: string };
            session: {
              id: string;
              userId: string;
              token: string;
              fixtureToken?: string;
              fixtureRegion?: string;
            };
          };
          expect(loginRes.user.tier).toBe("enterprise");
          expect(loginRes.session.id).not.toBe("supplied-id-ignored");
          expect(loginRes.session.userId).toBe(savedUser.id);
          expect(loginRes.token).not.toBe("supplied-token-ignored");
          expect(loginRes.session.fixtureToken).toBe("atomic-token-login");
          expect(loginRes.session.fixtureRegion).toBe("");

          const verified = await s.b.request("/get-session", {
            method: "GET",
            headers: { cookie: loginRes.cookieHeader },
          });
          expect(verified.status).toBe(200);
          const verifiedJson = (await verified.json()) as {
            user: { id: string; tier?: string };
            session: { fixtureToken?: string; fixtureRegion?: string };
          };
          expect(verifiedJson.user.id).toBe(savedUser.id);
          expect(verifiedJson.user.tier).toBe("enterprise");
          expect(verifiedJson.session.fixtureToken).toBe("atomic-token-login");
          expect(verifiedJson.session.fixtureRegion).toBe("");

          // Also verify getAuthHeaders and getCookies persist required session fields atomically
          const headersRes = (await s.a.direct("testUtils.getAuthHeaders", {
            userId: savedUser.id,
            session: {
              fixtureToken: "atomic-token-headers",
              fixtureRegion: "ap-south",
            },
          })) as { cookie: string };
          const headersVerify = await s.b.request("/get-session", {
            method: "GET",
            headers: { cookie: headersRes.cookie },
          });
          expect(headersVerify.status).toBe(200);
          const headersVerifyJson = (await headersVerify.json()) as {
            session: { fixtureToken?: string; fixtureRegion?: string };
          };
          expect(headersVerifyJson.session.fixtureToken).toBe(
            "atomic-token-headers",
          );
          expect(headersVerifyJson.session.fixtureRegion).toBe("ap-south");

          const cookiesRes = (await s.a.direct("testUtils.getCookies", {
            userId: savedUser.id,
            session: {
              fixtureToken: "atomic-token-cookies",
            },
          })) as Array<{ name: string; value: string }>;
          const cookieWire = cookiesRes
            .map((c) => `${c.name}=${c.value}`)
            .join("; ");
          const cookiesVerify = await s.b.request("/get-session", {
            method: "GET",
            headers: { cookie: cookieWire },
          });
          expect(cookiesVerify.status).toBe(200);
          const cookiesVerifyJson = (await cookiesVerify.json()) as {
            session: { fixtureToken?: string; fixtureRegion?: string };
          };
          expect(cookiesVerifyJson.session.fixtureToken).toBe(
            "atomic-token-cookies",
          );
          expect(cookiesVerifyJson.session.fixtureRegion).toBe("us-east");

          await s.a.direct("testUtils.deleteOrganization", {
            organizationId: savedOrg.id,
          });
          await s.a.direct("testUtils.deleteUser", { userId: savedUser.id });
        });
      },
      { timeout: 180_000 },
    );
  });
});
