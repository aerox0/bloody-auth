import { spawnSync } from "node:child_process";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { afterAll, describe, expect, it } from "bun:test";
import { renderBloodHostConfig } from "../harness/blood.js";
import { closeDatabaseFixture } from "../harness/database.js";
import { runPair, type Side } from "../harness/pair.js";
import { ensureAdminTool } from "../harness/probes.js";
import {
  appNameProfile,
  crossSubDomainAdditionalProfile,
  databaseCasingCamelProfile,
  databaseCasingSnakeProfile,
  databaseJoinsProfile,
  defaultFindManyLimitProfile,
  disabledPathsProfile,
  dynamicBaseUrlAutoProfile,
  dynamicBaseUrlHttpProfile,
  dynamicBaseUrlHttpsProfile,
  ipDisabledProfile,
  ipHeadersIpv6Profile,
  skipTrailingSlashesProfile,
} from "../profiles/core_options.js";
import { defaultProfile } from "../profiles/default.js";

afterAll(async () => {
  await closeDatabaseFixture();
});

function cookieHeaderFrom(response: Response): string {
  return response.headers
    .getSetCookie()
    .map((entry) => entry.split(";")[0] ?? "")
    .filter((pair) => pair.length > 0)
    .join("; ");
}

async function signUpWith(
  side: Side,
  origin: string,
  email: string,
  password: string,
  headers: Record<string, string> = {},
): Promise<Response> {
  return await side.request("/sign-up/email", {
    method: "POST",
    headers: {
      "content-type": "application/json",
      origin,
      ...headers,
    },
    body: JSON.stringify({ name: "Core Options User", email, password }),
  });
}

describe("remaining Blood-compatible core options parity", () => {
  it("renders TOML cleanly for all newly wired core options", () => {
    expect(renderBloodHostConfig(ipDisabledProfile)).toContain(
      "disable_ip_tracking = true",
    );
    const ipToml = renderBloodHostConfig(ipHeadersIpv6Profile);
    expect(ipToml).toContain('ip_address_headers = ["x-real-ip"]');
    expect(ipToml).toContain("ipv6_subnet = 64");

    expect(renderBloodHostConfig(disabledPathsProfile)).toContain(
      'disabled_paths = ["/ok"]',
    );
    expect(renderBloodHostConfig(skipTrailingSlashesProfile)).toContain(
      "skip_trailing_slashes = true",
    );
    expect(renderBloodHostConfig(appNameProfile)).toContain(
      'app_name = "Bloody Custom App"',
    );
    expect(renderBloodHostConfig(defaultFindManyLimitProfile)).toContain(
      "default_find_many_limit = 2",
    );
    expect(renderBloodHostConfig(databaseJoinsProfile)).toContain(
      "database_joins = true",
    );
    expect(renderBloodHostConfig(crossSubDomainAdditionalProfile)).toContain(
      'cross_sub_domain_additional_cookies = ["custom_shared_cookie"]',
    );
    expect(renderBloodHostConfig(databaseCasingCamelProfile)).toContain(
      'database_casing = "camel"',
    );
    expect(renderBloodHostConfig(databaseCasingSnakeProfile)).toContain(
      'database_casing = "snake"',
    );
    const autoToml = renderBloodHostConfig(dynamicBaseUrlAutoProfile);
    expect(autoToml).toContain(
      'base_url_allowed_hosts = ["127.0.0.1:*","tenant-*.example.test"]',
    );
    expect(autoToml).toContain(
      'base_url_fallback = "http://fallback.example.test"',
    );
    expect(autoToml).toContain('base_url_protocol = "auto"');
  });

  it("honors options.advanced.ipAddress.disableIpTracking", async () => {
    await runPair(ipDisabledProfile, async (s) => {
      const signUp = await signUpWith(
        s.a,
        s.profile.origin,
        "ip-disabled@example.test",
        "ip-disabled-pass-1234",
        { "x-forwarded-for": "203.0.113.50" },
      );
      expect(signUp.status).toBe(200);
      const cookie = cookieHeaderFrom(signUp);

      const sessionRes = await s.b.request("/get-session", {
        headers: { cookie },
      });
      expect(sessionRes.status).toBe(200);
      const payload = (await sessionRes.json()) as {
        session?: { ipAddress?: string | null };
      };
      expect(payload.session?.ipAddress ?? "").toBe("");
    });
  });

  it("honors options.advanced.ipAddress.ipAddressHeaders and ipv6Subnet", async () => {
    await runPair(ipHeadersIpv6Profile, async (s) => {
      const signUp = await signUpWith(
        s.a,
        s.profile.origin,
        "ip-ipv6@example.test",
        "ip-ipv6-pass-1234",
        {
          "x-real-ip": "2001:db8:85a3::8a2e:370:7334",
          "x-forwarded-for": "198.51.100.99",
        },
      );
      expect(signUp.status).toBe(200);
      const cookie = cookieHeaderFrom(signUp);

      const sessionRes = await s.b.request("/get-session", {
        headers: { cookie },
      });
      expect(sessionRes.status).toBe(200);
      const payload = (await sessionRes.json()) as {
        session?: { ipAddress?: string | null };
      };
      const ip = payload.session?.ipAddress ?? "";
      expect(ip).toBe("2001:0db8:85a3:0000:0000:0000:0000:0000");
    });
  });

  it("honors options.disabledPaths across HTTP dispatch and OpenAPI schema", async () => {
    await runPair(disabledPathsProfile, async (s) => {
      const disabledA = await s.a.get("/ok");
      const disabledB = await s.b.get("/ok");
      expect(disabledA.status).toBe(404);
      expect(disabledB.status).toBe(404);

      const openApiA = await s.a.get("/open-api/generate-schema");
      const openApiB = await s.b.get("/open-api/generate-schema");
      expect(openApiA.status).toBe(200);
      expect(openApiB.status).toBe(200);
      const schemaA = (await openApiA.json()) as {
        paths?: Record<string, unknown>;
      };
      const schemaB = (await openApiB.json()) as {
        paths?: Record<string, unknown>;
      };
      expect(schemaA.paths?.["/ok"]).toBeUndefined();
      expect(schemaB.paths?.["/ok"]).toBeUndefined();
      expect(schemaA.paths?.["/sign-up/email"]).toBeDefined();
      expect(schemaB.paths?.["/sign-up/email"]).toBeDefined();
    });
  });

  it("honors options.advanced.skipTrailingSlashes", async () => {
    await runPair(defaultProfile, async (s) => {
      const defaultTrailingA = await s.a.get("/ok/");
      const defaultTrailingB = await s.b.get("/ok/");
      expect(defaultTrailingA.status).toBe(404);
      expect(defaultTrailingB.status).toBe(404);
    });

    await runPair(skipTrailingSlashesProfile, async (s) => {
      const okA = await s.a.get("/ok/");
      const okB = await s.b.get("/ok/");
      expect(okA.status).toBe(200);
      expect(okB.status).toBe(200);
      expect(await okA.json()).toEqual({ ok: true });
      expect(await okB.json()).toEqual({ ok: true });

      const signUp = await s.a.request("/sign-up/email/", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: s.profile.origin,
        },
        body: JSON.stringify({
          name: "Slash User",
          email: "slash-user@example.test",
          password: "slash-password-1234",
        }),
      });
      expect(signUp.status).toBe(200);
    });
  });

  it("honors options.appName as the default TOTP issuer", async () => {
    await runPair(appNameProfile, async (s) => {
      const email = "appname-2fa@example.test";
      const password = "appname-password-1234";
      const signUp = await signUpWith(s.a, s.profile.origin, email, password);
      expect(signUp.status).toBe(200);
      const cookie = cookieHeaderFrom(signUp);

      const enableRes = await s.b.request("/two-factor/enable", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: s.profile.origin,
          cookie,
        },
        body: JSON.stringify({ password }),
      });
      expect(enableRes.status).toBe(200);
      const enableBody = (await enableRes.json()) as { totpURI?: string };
      expect(enableBody.totpURI).toContain("Bloody%20Custom%20App");

      const uriRes = await s.a.request("/two-factor/get-totp-uri", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: s.profile.origin,
          cookie,
        },
        body: JSON.stringify({ password }),
      });
      expect(uriRes.status).toBe(200);
      const uriBody = (await uriRes.json()) as { totpURI?: string };
      expect(uriBody.totpURI).toContain("Bloody%20Custom%20App");
    });
  });

  it("honors options.advanced.database.defaultFindManyLimit on list-sessions", async () => {
    await runPair(defaultFindManyLimitProfile, async (s) => {
      const email = "limit-sessions@example.test";
      const password = "limit-password-1234";
      const signUp = await signUpWith(s.a, s.profile.origin, email, password);
      expect(signUp.status).toBe(200);
      const cookie = cookieHeaderFrom(signUp);

      for (let i = 0; i < 2; i += 1) {
        const signIn = await s.b.request("/sign-in/email", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            origin: s.profile.origin,
          },
          body: JSON.stringify({ email, password }),
        });
        expect(signIn.status).toBe(200);
      }

      const listA = await s.a.request("/list-sessions", {
        headers: { cookie },
      });
      const listB = await s.b.request("/list-sessions", {
        headers: { cookie },
      });
      expect(listA.status).toBe(200);
      expect(listB.status).toBe(200);
      const sessionsA = (await listA.json()) as unknown[];
      const sessionsB = (await listB.json()) as unknown[];
      expect(sessionsA).toHaveLength(2);
      expect(sessionsB).toHaveLength(2);
    });
  });

  it("honors options.advanced.crossSubDomainCookies.additionalCookies", async () => {
    await runPair(crossSubDomainAdditionalProfile, async (s) => {
      const signUp = await signUpWith(
        s.a,
        s.profile.origin,
        "subdomain-additional@example.test",
        "subdomain-password-1234",
      );
      expect(signUp.status).toBe(200);
      const setCookies = signUp.headers.getSetCookie();
      expect(setCookies.some((c) => /Domain=example\.test/i.test(c))).toBe(
        true,
      );
      const cookie = cookieHeaderFrom(signUp);
      const sessionRes = await s.b.request("/get-session", {
        headers: { cookie },
      });
      expect(sessionRes.status).toBe(200);
    });
  });

  it("honors options.database.casing for both camel and snake", async () => {
    for (const profile of [
      databaseCasingCamelProfile,
      databaseCasingSnakeProfile,
    ]) {
      await runPair(profile, async (s) => {
        const email = `casing-${profile.id}@example.test`;
        const password = "casing-password-1234";
        const signUp = await signUpWith(s.a, s.profile.origin, email, password);
        expect(signUp.status).toBe(200);
        const cookie = cookieHeaderFrom(signUp);

        const sessionRes = await s.b.request("/get-session", {
          headers: { cookie },
        });
        expect(sessionRes.status).toBe(200);
        const body = (await sessionRes.json()) as {
          user?: { email?: string };
        };
        expect(body.user?.email).toBe(email);
      });
    }
  });

  it("honors dynamic options.baseURL (allowedHosts, fallback, protocol=auto|http|https)", async () => {
    // 1. protocol: "auto" + wildcard allowedHosts + fallback
    await runPair(dynamicBaseUrlAutoProfile, async (s) => {
      const allowedSignUp = await signUpWith(
        s.a,
        "https://tenant-1.example.test",
        "dyn-auto@example.test",
        "dyn-auto-pass-1234",
        {
          "x-forwarded-host": "tenant-1.example.test",
          "x-forwarded-proto": "https",
        },
      );
      expect(allowedSignUp.status).toBe(200);

      // Disallowed host falls back to fallback URL; evil origin is rejected
      const badOriginRes = await s.b.request("/sign-in/email", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-forwarded-host": "evil.example.test",
          origin: "https://evil.example.test",
        },
        body: JSON.stringify({
          email: "dyn-auto@example.test",
          password: "dyn-auto-pass-1234",
        }),
      });
      expect(badOriginRes.status).toBe(403);

      // Fallback origin is trusted when host is disallowed
      const fallbackSignIn = await s.b.request("/sign-in/email", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-forwarded-host": "evil.example.test",
          origin: "http://fallback.example.test",
        },
        body: JSON.stringify({
          email: "dyn-auto@example.test",
          password: "dyn-auto-pass-1234",
        }),
      });
      expect(fallbackSignIn.status).toBe(200);
    });

    // 2. protocol: "http" + allowedHosts without fallback (disallowed host fails closed 500)
    await runPair(dynamicBaseUrlHttpProfile, async (s) => {
      const okRes = await signUpWith(
        s.a,
        "http://app.example.test",
        "dyn-http@example.test",
        "dyn-http-pass-1234",
        {
          "x-forwarded-host": "app.example.test",
        },
      );
      expect(okRes.status).toBe(200);
      const cookies = okRes.headers.getSetCookie();
      expect(cookies.some((c) => c.startsWith("__Secure-"))).toBe(false);

      const disallowedA = await s.a.request("/ok", {
        headers: { "x-forwarded-host": "unauthorized.example.test" },
      });
      const disallowedB = await s.b.request("/ok", {
        headers: { "x-forwarded-host": "unauthorized.example.test" },
      });
      expect(disallowedA.status).toBe(500);
      expect(disallowedB.status).toBe(500);
    });

    // 3. protocol: "https" forces __Secure- / Secure cookies
    await runPair(dynamicBaseUrlHttpsProfile, async (s) => {
      const signUp = await signUpWith(
        s.a,
        "https://secure.example.test",
        "dyn-https@example.test",
        "dyn-https-pass-1234",
        {
          "x-forwarded-host": "secure.example.test",
        },
      );
      expect(signUp.status).toBe(200);
      const cookies = signUp.headers.getSetCookie();
      expect(cookies.some((c) => c.startsWith("__Secure-"))).toBe(true);
      expect(cookies.some((c) => /;\s*Secure\b/i.test(c))).toBe(true);
    });
  });

  it("validates [auth.logger] and [auth.background_tasks] TOML settings via bloody_auth_admin check", async () => {
    const adminBin = await ensureAdminTool();
    const repoRoot = resolve(import.meta.dir, "../..");
    const workDir = await mkdtemp(join(tmpdir(), "bloody-logger-bg-"));
    try {
      const baseToml = renderBloodHostConfig(defaultProfile);
      const validPath = join(workDir, "valid.toml");
      await writeFile(
        validPath,
        [
          baseToml,
          "",
          "[auth.logger]",
          "disabled = false",
          'level = "info"',
          "disable_colors = true",
          "",
          "[auth.background_tasks]",
          'mode = "scoped"',
          "max_pending = 128",
          "",
          "[auth.telemetry]",
          "enabled = true",
          "debug = true",
          'endpoint = "https://telemetry.better-auth.com/v1/events"',
          "",
        ].join("\n"),
        "utf8",
      );
      const env = {
        ...process.env,
        BETTER_AUTH_URL: defaultProfile.origin,
        BETTER_AUTH_SECRET: "logger-bg-check-secret-0123456789abcdef",
        DATABASE_URL: "postgresql://postgres:unused@127.0.0.1:5432/unused",
      };
      const okCheck = spawnSync(adminBin, ["check", validPath], {
        cwd: repoRoot,
        env,
        encoding: "utf8",
        timeout: 30_000,
      });
      expect(okCheck.status, okCheck.stderr).toBe(0);

      const badTelemetryPath = join(workDir, "bad-telemetry.toml");
      await writeFile(
        badTelemetryPath,
        [
          baseToml,
          "",
          "[auth.telemetry]",
          "enabled = true",
          'endpoint = "http://insecure.example.test/events"',
          "",
        ].join("\n"),
        "utf8",
      );
      const badTelemetry = spawnSync(adminBin, ["check", badTelemetryPath], {
        cwd: repoRoot,
        env,
        encoding: "utf8",
        timeout: 30_000,
      });
      expect(badTelemetry.status).not.toBe(0);

      const badLoggerPath = join(workDir, "bad-logger.toml");
      await writeFile(
        badLoggerPath,
        [baseToml, "", "[auth.logger]", 'level = "verbose"', ""].join("\n"),
        "utf8",
      );
      const badLogger = spawnSync(adminBin, ["check", badLoggerPath], {
        cwd: repoRoot,
        env,
        encoding: "utf8",
        timeout: 30_000,
      });
      expect(badLogger.status).not.toBe(0);

      const badBgPath = join(workDir, "bad-bg.toml");
      await writeFile(
        badBgPath,
        [
          baseToml,
          "",
          "[auth.background_tasks]",
          'mode = "scoped"',
          "max_pending = 0",
          "",
        ].join("\n"),
        "utf8",
      );
      const badBg = spawnSync(adminBin, ["check", badBgPath], {
        cwd: repoRoot,
        env,
        encoding: "utf8",
        timeout: 30_000,
      });
      expect(badBg.status).not.toBe(0);

      // Experimental joins alias & [server] reuseport = true pass config check,
      // while conflicting database_joins / experimental.joins fail closed.
      const reuseAndExpPath = join(workDir, "reuse-and-exp-joins.toml");
      await writeFile(
        reuseAndExpPath,
        [
          baseToml
            .replace(
              'host = "127.0.0.1"',
              'host = "127.0.0.1"\nreuseport = true',
            )
            .replace("database_joins = false\n", ""),
          "",
          "[auth.experimental]",
          "joins = true",
          "",
        ].join("\n"),
        "utf8",
      );
      const okExp = spawnSync(adminBin, ["check", reuseAndExpPath], {
        cwd: repoRoot,
        env,
        encoding: "utf8",
        timeout: 30_000,
      });
      expect(okExp.status, okExp.stderr).toBe(0);

      const conflictJoinsPath = join(workDir, "conflict-joins.toml");
      await writeFile(
        conflictJoinsPath,
        [
          baseToml.replace("database_joins = false", "database_joins = true"),
          "",
          "[auth.experimental]",
          "joins = false",
          "",
        ].join("\n"),
        "utf8",
      );
      const badConflict = spawnSync(adminBin, ["check", conflictJoinsPath], {
        cwd: repoRoot,
        env,
        encoding: "utf8",
        timeout: 30_000,
      });
      expect(badConflict.status).not.toBe(0);
    } finally {
      await rm(workDir, { recursive: true, force: true });
    }
  });

  it("honors options.advanced.database.joins across session, organization list, and member list", async () => {
    await runPair(databaseJoinsProfile, async (s) => {
      const signUp = await signUpWith(
        s.a,
        s.profile.origin,
        "joins-parity@example.test",
        "joins-parity-pass-1234",
      );
      expect(signUp.status).toBe(200);
      const cookie = cookieHeaderFrom(signUp);

      const org1Res = await s.a.request("/organization/create", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: s.profile.origin,
          cookie,
        },
        body: JSON.stringify({ name: "Joined Org 1", slug: "joined-org-1" }),
      });
      expect(org1Res.status).toBe(200);
      const org1 = (await org1Res.json()) as { id: string; slug: string };

      const org2Res = await s.b.request("/organization/create", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: s.profile.origin,
          cookie,
        },
        body: JSON.stringify({ name: "Joined Org 2", slug: "joined-org-2" }),
      });
      expect(org2Res.status).toBe(200);

      // Cross-host DB-backed get-session with SQL JOINs enabled
      const sessA = await s.a.request("/get-session?disableCookieCache=true", {
        headers: { cookie },
      });
      const sessB = await s.b.request("/get-session?disableCookieCache=true", {
        headers: { cookie },
      });
      expect(sessA.status).toBe(200);
      expect(sessB.status).toBe(200);
      const bodyA = (await sessA.json()) as {
        user?: { email?: string; role?: string };
        session?: { token?: string };
      };
      const bodyB = (await sessB.json()) as {
        user?: { email?: string; role?: string };
        session?: { token?: string };
      };
      expect(bodyA.user?.email).toBe("joins-parity@example.test");
      expect(bodyB.user?.email).toBe("joins-parity@example.test");
      expect(bodyB.user?.role).toBe(bodyA.user?.role);
      expect(bodyB.session?.token).toBe(bodyA.session?.token);

      // Cross-host organization/list with SQL JOINs enabled
      const orgsA = await s.a.request("/organization/list", {
        headers: { cookie },
      });
      const orgsB = await s.b.request("/organization/list", {
        headers: { cookie },
      });
      expect(orgsA.status).toBe(200);
      expect(orgsB.status).toBe(200);
      const slugsA = (
        (await orgsA.json()) as Array<{ slug: string }>
      )
        .map((o) => o.slug)
        .sort();
      const slugsB = (
        (await orgsB.json()) as Array<{ slug: string }>
      )
        .map((o) => o.slug)
        .sort();
      expect(slugsA).toEqual(["joined-org-1", "joined-org-2"]);
      expect(slugsB).toEqual(["joined-org-1", "joined-org-2"]);

      // Cross-host organization/list-members with SQL JOINs enabled
      const membersA = await s.a.request(
        `/organization/list-members?organizationId=${encodeURIComponent(org1.id)}`,
        { headers: { cookie } },
      );
      const membersB = await s.b.request(
        `/organization/list-members?organizationId=${encodeURIComponent(org1.id)}`,
        { headers: { cookie } },
      );
      expect(membersA.status).toBe(200);
      expect(membersB.status).toBe(200);
      const memBodyA = (await membersA.json()) as {
        total: number;
        members: Array<{ user?: { email?: string } }>;
      };
      const memBodyB = (await membersB.json()) as {
        total: number;
        members: Array<{ user?: { email?: string } }>;
      };
      expect(memBodyA.total).toBe(1);
      expect(memBodyB.total).toBe(1);
      expect(memBodyA.members[0]?.user?.email).toBe("joins-parity@example.test");
      expect(memBodyB.members[0]?.user?.email).toBe("joins-parity@example.test");
    });
  });
});
