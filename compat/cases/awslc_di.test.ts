import { spawn, spawnSync } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, it } from "bun:test";
import { renderBloodHostConfig } from "../harness/blood.js";
import { closeDatabaseFixture, withDatabase } from "../harness/database.js";
import { migrateReference } from "../harness/peer.js";
import { ensureAwslcConsumerServer } from "../harness/probes.js";
import { defaultProfile } from "../profiles/default.js";

const compatRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const repoRoot = resolve(compatRoot, "..");

afterAll(async () => {
  await closeDatabaseFixture();
});

async function waitForReady(
  stream: NodeJS.ReadableStream,
  timeoutMs = 30_000,
): Promise<{ url: string; readyUrl: string }> {
  return await new Promise((resolveReady, rejectReady) => {
    let buffer = "";
    const timer = setTimeout(() => {
      rejectReady(
        new Error(
          `Timed out waiting for AWS-LC consumer server readiness (${buffer.trim()})`,
        ),
      );
    }, timeoutMs);

    const onData = (chunk: Buffer): void => {
      buffer += chunk.toString("utf8");
      const lines = buffer.split("\n");
      buffer = lines.pop() ?? "";
      for (const line of lines) {
        const trimmed = line.trim();
        if (!trimmed.startsWith("{")) continue;
        try {
          const parsed = JSON.parse(trimmed) as {
            kind?: string;
            url?: string;
            readyUrl?: string;
          };
          if (
            parsed.kind === "ready" &&
            typeof parsed.url === "string" &&
            parsed.url.length > 0
          ) {
            clearTimeout(timer);
            stream.off("data", onData);
            resolveReady({
              url: parsed.url,
              readyUrl: parsed.readyUrl ?? "",
            });
            return;
          }
        } catch {
          // Ignore non-JSON startup lines.
        }
      }
    };

    stream.on("data", onData);
  });
}

describe("Blood 0.0.28 pluggable crypto.Crypto / tls.Tls DI (AWS-LC swap)", () => {
  it("keeps the main bloody-auth workspace pure Blood with zero FFI or AWS-LC grants", async () => {
    const [workspace, lockfile, srcPkg, runtimePkg, serverPkg] =
      await Promise.all([
        readFile(resolve(repoRoot, "workspace.blood"), "utf8"),
        readFile(resolve(repoRoot, "package.lock"), "utf8"),
        readFile(resolve(repoRoot, "src/package.blood"), "utf8"),
        readFile(resolve(repoRoot, "server_runtime/package.blood"), "utf8"),
        readFile(resolve(repoRoot, "server/package.blood"), "utf8"),
      ]);

    for (const content of [
      workspace,
      lockfile,
      srcPkg,
      runtimePkg,
      serverPkg,
    ]) {
      expect(content).not.toContain("allow_ffi");
      expect(content).not.toContain("awslc");
    }
    expect(workspace).toContain('toolchain: "0.0.28"');
  });

  it("allows downstream consumers to swap crypto.Unaudited/tls.Unaudited for crypto.awslc/tls.awslc at main() without modifying bloody-auth", async () => {
    const binary = await ensureAwslcConsumerServer();

    // 1. Verify AWS-LC symbols are statically linked into the consumer binary.
    const nm = spawnSync("nm", [binary], {
      encoding: "utf8",
      maxBuffer: 64 * 1024 * 1024,
    });
    expect(nm.status).toBe(0);
    const awslcSymbols = nm.stdout
      .split("\n")
      .filter((line) => line.includes("anomaly_awslc_"));
    expect(awslcSymbols.length).toBeGreaterThan(100);

    // 2. Verify crypto.awslc.Live executes RFC 4231 HMAC-SHA256 cleanly.
    const selfcheck = spawnSync(binary, ["--selfcheck"], {
      encoding: "utf8",
      timeout: 30_000,
    });
    expect(selfcheck.status).toBe(0);
    expect(selfcheck.stdout.trim()).toBe("awslc-hmac-ok");

    // 3. Run the AWS-LC consumer as a real standalone auth server against
    //    PostgreSQL 16 (SCRAM-SHA-256 auth via crypto.awslc) and verify HTTP
    //    sign-up, session lookup, sign-out, and sign-in end to end.
    await withDatabase(async (databaseUrl) => {
      await migrateReference(defaultProfile, databaseUrl);
      const scratch = await mkdtemp(join(tmpdir(), "bloody-awslc-run-"));
      let child: ReturnType<typeof spawn> | null = null;
      try {
        const configPath = join(scratch, "config.toml");
        const toml = renderBloodHostConfig(defaultProfile, {
          includeProbeFixtures: false,
        });
        await writeFile(configPath, toml, { encoding: "utf8", mode: 0o600 });

        const env: NodeJS.ProcessEnv = {
          ...process.env,
          DATABASE_URL: databaseUrl,
          BETTER_AUTH_URL: defaultProfile.origin,
          BETTER_AUTH_SECRET:
            "awslc-di-test-secret-0123456789abcdef0123456789abcdef",
        };

        child = spawn(binary, ["serve", configPath], {
          stdio: ["ignore", "pipe", "pipe"],
          env,
        });

        let stderr = "";
        child.stderr?.on("data", (chunk: Buffer) => {
          stderr = (stderr + chunk.toString("utf8")).slice(-8192);
        });

        const ready = await waitForReady(child.stdout!);
        const base = `${ready.url}${defaultProfile.basePath}`;

        const okRes = await fetch(`${base}/ok`);
        expect(okRes.status).toBe(200);
        expect(await okRes.json()).toEqual({ ok: true });

        const email = "awslc-di@example.test";
        const password = "awslc-di-password-1234";
        const signUpRes = await fetch(`${base}/sign-up/email`, {
          method: "POST",
          headers: {
            "content-type": "application/json",
            origin: defaultProfile.origin,
          },
          body: JSON.stringify({
            name: "AWS-LC User",
            email,
            password,
          }),
        });
        expect(signUpRes.status).toBe(200);
        const signUpBody = (await signUpRes.json()) as {
          user?: { email?: string };
        };
        expect(signUpBody.user?.email).toBe(email);

        const cookies = signUpRes.headers.getSetCookie();
        expect(cookies.length).toBeGreaterThan(0);
        const cookieHeader = cookies
          .map((entry) => entry.split(";")[0] ?? "")
          .filter((pair) => pair.length > 0)
          .join("; ");

        const sessionRes = await fetch(`${base}/get-session`, {
          headers: { cookie: cookieHeader },
        });
        expect(sessionRes.status).toBe(200);
        const sessionBody = (await sessionRes.json()) as {
          user?: { email?: string };
        };
        expect(sessionBody.user?.email).toBe(email);

        const signOutRes = await fetch(`${base}/sign-out`, {
          method: "POST",
          headers: {
            "content-type": "application/json",
            cookie: cookieHeader,
            origin: defaultProfile.origin,
          },
          body: "{}",
        });
        expect(signOutRes.status).toBe(200);

        const signInRes = await fetch(`${base}/sign-in/email`, {
          method: "POST",
          headers: {
            "content-type": "application/json",
            origin: defaultProfile.origin,
          },
          body: JSON.stringify({ email, password }),
        });
        expect(signInRes.status).toBe(200);
        const signInBody = (await signInRes.json()) as {
          user?: { email?: string };
        };
        expect(signInBody.user?.email).toBe(email);
        expect(stderr).not.toContain("DATABASE_URL");
      } finally {
        if (child && child.exitCode === null) {
          child.kill("SIGTERM");
          await new Promise<void>((resolveExit) => {
            const timer = setTimeout(() => {
              child?.kill("SIGKILL");
              resolveExit();
            }, 5_000);
            child?.once("exit", () => {
              clearTimeout(timer);
              resolveExit();
            });
          });
        }
        await rm(scratch, { recursive: true, force: true });
      }
    });
  }, 120_000);
});
