import { Database } from "bun:sqlite";
import { spawn, spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "bun:test";
import { betterAuth } from "better-auth";
import {
  ensureAdminTool,
  ensureBloodHosts,
  ensureSchemaTool,
} from "../harness/probes.js";

const SECRET = "sqlite-interop-secret-0123456789abcdef0123456789";

function sqliteConfigToml(opts: {
  originEnv: string;
  secretEnv: string;
  dbUrlEnv: string;
  adminEnabled?: boolean;
  idGeneration?: "text" | "uuid" | "serial";
}): string {
  const lines = [
    "[server]",
    'host = "127.0.0.1"',
    "port = 0",
    'ready_host = "127.0.0.1"',
    "ready_port = 0",
    "",
    "[auth]",
    `origin_env = "${opts.originEnv}"`,
    `secret_env = "${opts.secretEnv}"`,
    `database_url_env = "${opts.dbUrlEnv}"`,
    'authority = "sqlite"',
    'base_path = "/api/auth"',
    'schema = "public"',
    `id_generation = "${opts.idGeneration ?? "text"}"`,
    "session_expires_in = 604800",
    "max_body_bytes = 1048576",
    "max_header_bytes = 8192",
    "plugins = []",
    "",
    "[auth.features]",
    "email_and_password = true",
    "email_verification = false",
    "session_cache = false",
    `admin = ${opts.adminEnabled ? "true" : "false"}`,
  ];
  if (opts.adminEnabled) {
    lines.push("", "[auth.admin]", "enabled = true", 'default_role = "user"');
  }
  return `${lines.join("\n")}\n`;
}

function extractSessionCookie(res: Response): string {
  const setCookies =
    typeof res.headers.getSetCookie === "function"
      ? res.headers.getSetCookie()
      : (res.headers.get("set-cookie") ? [res.headers.get("set-cookie")!] : []);
  for (const raw of setCookies) {
    if (raw.startsWith("better-auth.session_token=")) {
      return raw.split(";")[0]!;
    }
  }
  return "";
}

async function startStandaloneBlood(
  serverBin: string,
  configPath: string,
  env: Record<string, string>,
): Promise<{ url: string; stop: () => Promise<void> }> {
  const proc = spawn(serverBin, ["serve", configPath], {
    env: { ...process.env, ...env },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let stdoutBuf = "";
  let stderrBuf = "";
  const url = await new Promise<string>((resolveUrl, rejectUrl) => {
    const timer = setTimeout(() => {
      rejectUrl(new Error(`Blood SQLite server timed out. stderr=${stderrBuf}`));
    }, 15_000);
    proc.stdout.on("data", (chunk: Buffer) => {
      stdoutBuf += chunk.toString("utf8");
      const lines = stdoutBuf.split("\n");
      for (const line of lines) {
        const trimmed = line.trim();
        if (!trimmed.startsWith("{")) continue;
        try {
          const parsed = JSON.parse(trimmed) as { kind?: string; url?: string };
          if (parsed.kind === "ready" && parsed.url) {
            clearTimeout(timer);
            resolveUrl(parsed.url);
            return;
          }
        } catch {
          // Wait for full JSON line.
        }
      }
    });
    proc.stderr.on("data", (chunk: Buffer) => {
      stderrBuf += chunk.toString("utf8");
    });
    proc.on("exit", (code) => {
      clearTimeout(timer);
      rejectUrl(new Error(`Blood SQLite server exited early (${code}). stderr=${stderrBuf}`));
    });
  });

  return {
    url,
    stop: async () => {
      if (proc.exitCode === null) {
        proc.kill("SIGTERM");
        await new Promise<void>((done) => {
          const t = setTimeout(() => {
            proc.kill("SIGKILL");
            done();
          }, 5_000);
          proc.once("exit", () => {
            clearTimeout(t);
            done();
          });
        });
      }
    },
  };
}

describe("pure-Blood SQLite authority & offline schema generation", () => {
  let workDir = "";
  let schemaBin = "";
  let adminBin = "";
  let serverBin = "";

  beforeAll(async () => {
    workDir = await mkdtemp(join(tmpdir(), "bloody-auth-sqlite-"));
    schemaBin = await ensureSchemaTool();
    adminBin = await ensureAdminTool();
    const hosts = await ensureBloodHosts();
    serverBin = hosts.server;
  }, 600_000);

  afterAll(async () => {
    if (workDir) {
      await rm(workDir, { recursive: true, force: true });
    }
  });

  it("generates offline SQL and Blood migrations for both PostgreSQL and SQLite without touching any DB", async () => {
    const cfgPath = join(workDir, "offline.toml");
    const dbPath = join(workDir, "never-created.db");
    await writeFile(
      cfgPath,
      sqliteConfigToml({
        originEnv: "SQLITE_OFFLINE_ORIGIN",
        secretEnv: "SQLITE_OFFLINE_SECRET",
        dbUrlEnv: "SQLITE_OFFLINE_DB",
      }),
    );
    const env = {
      ...process.env,
      SQLITE_OFFLINE_ORIGIN: "http://127.0.0.1:4101",
      SQLITE_OFFLINE_SECRET: SECRET,
      SQLITE_OFFLINE_DB: `sqlite://${dbPath}`,
    };

    const sqSql = spawnSync(schemaBin, ["generate", cfgPath, "--dialect", "sqlite", "--format", "sql"], {
      env,
      encoding: "utf8",
    });
    expect(sqSql.status).toBe(0);
    expect(sqSql.stdout).toContain('CREATE TABLE "user"');
    expect(sqSql.stdout).toContain("TEXT");
    expect(sqSql.stdout).not.toContain("timestamp with time zone");
    expect(sqSql.stdout).not.toContain(SECRET);
    expect(existsSync(dbPath)).toBe(false);

    const pgSql = spawnSync(schemaBin, ["generate", cfgPath, "--dialect", "postgres", "--format", "sql"], {
      env,
      encoding: "utf8",
    });
    expect(pgSql.status).toBe(0);
    expect(pgSql.stdout).toContain("timestamp with time zone");

    const outBlood = join(workDir, "init_auth.blood");
    const bloodGen = spawnSync(
      schemaBin,
      [
        "generate",
        cfgPath,
        "--dialect",
        "sqlite",
        "--format",
        "blood",
        "--name",
        "init_sqlite_auth",
        "--out",
        outBlood,
      ],
      { env, encoding: "utf8" },
    );
    expect(bloodGen.status).toBe(0);
    const bloodContent = await readFile(outBlood, "utf8");
    expect(bloodContent).toContain("pub fn bloody_auth_migration() -> sql.Migration");
    expect(bloodContent).toContain('"init_sqlite_auth"');
    expect(bloodContent).toContain('CREATE TABLE \\"user\\"');
    expect(bloodContent).not.toContain(SECRET);
    expect(existsSync(dbPath)).toBe(false);

    // Invalid flags fail closed.
    const badDialect = spawnSync(schemaBin, ["generate", cfgPath, "--dialect", "mysql"], {
      env,
      encoding: "utf8",
    });
    expect(badDialect.status).toBe(1);
    expect(badDialect.stderr).toContain("invalid_dialect");
  });

  it("supports live preview/apply/check, admin CLI, and shared-file Better Auth <-> Blood SQLite interop", async () => {
    const dbPath = join(workDir, "interop.db");
    const cfgPath = join(workDir, "interop.toml");
    await writeFile(
      cfgPath,
      sqliteConfigToml({
        originEnv: "SQLITE_LIVE_ORIGIN",
        secretEnv: "SQLITE_LIVE_SECRET",
        dbUrlEnv: "SQLITE_LIVE_DB",
        adminEnabled: true,
      }),
    );

    // Start standalone Blood server after applying schema via bloody_auth_schema.
    const baseEnv = {
      SQLITE_LIVE_ORIGIN: "http://127.0.0.1:4199",
      SQLITE_LIVE_SECRET: SECRET,
      SQLITE_LIVE_DB: `sqlite://${dbPath}`,
    };

    const previewBefore = spawnSync(schemaBin, ["preview", cfgPath], {
      env: { ...process.env, ...baseEnv },
      encoding: "utf8",
    });
    expect(previewBefore.status).toBe(0);
    expect(previewBefore.stdout).toContain('CREATE TABLE "user"');

    const applyRes = spawnSync(schemaBin, ["apply", cfgPath], {
      env: { ...process.env, ...baseEnv },
      encoding: "utf8",
    });
    expect(applyRes.status).toBe(0);

    const checkRes = spawnSync(schemaBin, ["check", cfgPath], {
      env: { ...process.env, ...baseEnv },
      encoding: "utf8",
    });
    expect(checkRes.status).toBe(0);

    const previewAfter = spawnSync(schemaBin, ["preview", cfgPath], {
      env: { ...process.env, ...baseEnv },
      encoding: "utf8",
    });
    expect(previewAfter.status).toBe(0);
    expect(previewAfter.stdout.trim()).toBe("");

    // Admin CLI check & create-admin on SQLite.
    const adminCheck = spawnSync(adminBin, ["check", cfgPath], {
      env: { ...process.env, ...baseEnv },
      encoding: "utf8",
    });
    expect(adminCheck.status).toBe(0);
    const adminCreate = spawnSync(adminBin, ["create-admin", cfgPath], {
      env: { ...process.env, ...baseEnv },
      input: JSON.stringify({
        name: "SQLite Admin",
        email: "sqlite-admin@example.com",
        password: "AdminPassword123!",
        role: "admin",
      }),
      encoding: "utf8",
    });
    expect(adminCreate.status).toBe(0);
    const createdAdmin = JSON.parse(adminCreate.stdout) as { email: string; role: string };
    expect(createdAdmin.email).toBe("sqlite-admin@example.com");
    expect(createdAdmin.role).toBe("admin");

    // Boot standalone Blood server against the exact same SQLite DB file.
    const blood = await startStandaloneBlood(serverBin, cfgPath, baseEnv);
    const bunDb = new Database(dbPath);
    try {
      const ba = betterAuth({
        database: bunDb,
        secret: SECRET,
        baseURL: baseEnv.SQLITE_LIVE_ORIGIN,
        basePath: "/api/auth",
        emailAndPassword: { enabled: true },
        rateLimit: { enabled: false },
      });

      // 1. Blood signs up a user -> Better Auth validates the session cookie AND signs in with password!
      const bloodSignUp = await fetch(`${blood.url}/api/auth/sign-up/email`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: baseEnv.SQLITE_LIVE_ORIGIN,
        },
        body: JSON.stringify({
          name: "From Blood",
          email: "from-blood@example.com",
          password: "SharedPassword123!",
        }),
      });
      expect(bloodSignUp.status).toBe(200);
      const bloodCookie = extractSessionCookie(bloodSignUp);
      expect(bloodCookie.length).toBeGreaterThan(20);

      const baGetSession = await ba.handler(
        new Request(`${baseEnv.SQLITE_LIVE_ORIGIN}/api/auth/get-session`, {
          method: "GET",
          headers: { cookie: bloodCookie },
        }),
      );
      expect(baGetSession.status).toBe(200);
      const baSessionJson = (await baGetSession.json()) as { user?: { email?: string } } | null;
      expect(baSessionJson?.user?.email).toBe("from-blood@example.com");

      const baSignIn = await ba.handler(
        new Request(`${baseEnv.SQLITE_LIVE_ORIGIN}/api/auth/sign-in/email`, {
          method: "POST",
          headers: {
            "content-type": "application/json",
            origin: baseEnv.SQLITE_LIVE_ORIGIN,
          },
          body: JSON.stringify({
            email: "from-blood@example.com",
            password: "SharedPassword123!",
          }),
        }),
      );
      expect(baSignIn.status).toBe(200);

      // 2. Better Auth signs up a user -> Blood validates Better Auth's session cookie AND signs in!
      const baSignUp = await ba.handler(
        new Request(`${baseEnv.SQLITE_LIVE_ORIGIN}/api/auth/sign-up/email`, {
          method: "POST",
          headers: {
            "content-type": "application/json",
            origin: baseEnv.SQLITE_LIVE_ORIGIN,
          },
          body: JSON.stringify({
            name: "From BetterAuth",
            email: "from-ba@example.com",
            password: "SharedPassword456!",
          }),
        }),
      );
      expect(baSignUp.status).toBe(200);
      const baCookie = extractSessionCookie(baSignUp);
      expect(baCookie.length).toBeGreaterThan(20);

      const bloodGetSession = await fetch(`${blood.url}/api/auth/get-session`, {
        method: "GET",
        headers: { cookie: baCookie },
      });
      expect(bloodGetSession.status).toBe(200);
      const bloodSessionJson = (await bloodGetSession.json()) as {
        user?: { email?: string };
      } | null;
      expect(bloodSessionJson?.user?.email).toBe("from-ba@example.com");

      const bloodSignIn = await fetch(`${blood.url}/api/auth/sign-in/email`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: baseEnv.SQLITE_LIVE_ORIGIN,
        },
        body: JSON.stringify({
          email: "from-ba@example.com",
          password: "SharedPassword456!",
        }),
      });
      expect(bloodSignIn.status).toBe(200);

      // 3. Sign out on Blood -> Better Auth sees null session.
      const bloodSignOut = await fetch(`${blood.url}/api/auth/sign-out`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: baseEnv.SQLITE_LIVE_ORIGIN,
          cookie: baCookie,
        },
        body: "{}",
      });
      expect(bloodSignOut.status).toBe(200);

      const baAfterSignOut = await ba.handler(
        new Request(`${baseEnv.SQLITE_LIVE_ORIGIN}/api/auth/get-session`, {
          method: "GET",
          headers: { cookie: baCookie },
        }),
      );
      expect(baAfterSignOut.status).toBe(200);
      expect(await baAfterSignOut.json()).toBeNull();
    } finally {
      bunDb.close();
      await blood.stop();
    }
  });
});
