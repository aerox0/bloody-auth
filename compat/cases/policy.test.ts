import { afterAll, expect, it } from "bun:test";
import { renderBloodHostConfig } from "../harness/blood.js";
import { closeDatabaseFixture } from "../harness/database.js";
import { runPair, scenario } from "../harness/pair.js";
import { policyProfile } from "../profiles/policy.js";

afterAll(async () => {
  await closeDatabaseFixture();
});

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function statuses(results: Response[]): number[] {
  return results.map((result) => result.status).sort((a, b) => a - b);
}

async function expectRateLimitBody(response: Response): Promise<void> {
  expect(response.headers.get("content-type")).toBe("application/json");
  const retryAfter = Number(response.headers.get("X-Retry-After"));
  expect(Number.isFinite(retryAfter)).toBe(true);
  expect(retryAfter).toBeGreaterThan(0);
  expect(await response.json()).toEqual({
    message: "Too many requests. Please try again later.",
  });
}

scenario("one shared budget", async (s) => {
  const results = await Promise.all([
    s.a.get("/ok"),
    s.b.get("/ok"),
    s.a.get("/ok"),
    s.b.get("/ok"),
  ]);
  expect(statuses(results)).toEqual([200, 200, 200, 429]);
  const allowed = results.filter((result) => result.status === 200);
  for (const response of allowed) {
    expect(await response.json()).toEqual({ ok: true });
  }
  const limited = results.find((result) => result.status === 429);
  expect(limited).toBeDefined();
  await expectRateLimitBody(limited!);

  const rows = await s.db.query<{
    key: string;
    count: number;
    lastRequest: string;
  }>(
    'SELECT "key", "count", "lastRequest"::text AS "lastRequest" FROM "rateLimit" ORDER BY "key"',
  );
  expect(rows.rows).toHaveLength(1);
  expect(rows.rows[0]?.key).toBe("127.0.0.1|/ok");
  expect(Number(rows.rows[0]?.count)).toBe(3);
  expect(Number(rows.rows[0]?.lastRequest)).toBeGreaterThan(0);
});

it("maps matched policy profile options into Blood host TOML", () => {
  const toml = renderBloodHostConfig(policyProfile);
  expect(toml).toContain("rate_limit_enabled = true");
  expect(toml).toContain('rate_limit_storage = "database"');
  expect(toml).toContain("rate_limit_window_seconds = 10");
  expect(toml).toContain("rate_limit_max_requests = 3");
  expect(toml).toContain("disable_origin_check = false");
  expect(toml).toContain("disable_csrf_check = false");
  expect(toml).toContain('trusted_origins = ["https://trusted.example.test"]');
  expect(toml).toContain('trusted_proxies = ["10.0.0.0/8"]');
});

scenario("safe methods and unsafe route rejection", async (s) => {
  const trusted = await s.a.request("/ok", {
    headers: { origin: "https://trusted.example.test" },
  });
  expect(trusted.status).toBe(200);
  expect(await trusted.json()).toEqual({ ok: true });

  // Safe methods skip browser origin/CSRF enforcement on both peers. HTTP
  // trusted-vs-untrusted origin assertions need an unsafe route and are
  // repeated against signup once Task 2.9 mounts it.
  const untrustedGet = await s.b.request("/ok", {
    headers: {
      origin: "https://untrusted.example.test",
      "sec-fetch-site": "cross-site",
    },
  });
  expect(untrustedGet.status).toBe(200);
  expect(await untrustedGet.json()).toEqual({ ok: true });

  for (const origin of [
    "https://trusted.example.test",
    "https://untrusted.example.test",
  ]) {
    const response = await s.a.request("/ok", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-forwarded-for": "203.0.113.200",
        origin,
        cookie: "synthetic=1",
      },
      body: "{}",
    });
    expect(response.status).toBe(404);
    expect(response.headers.get("content-type")).toBeNull();
    expect(response.headers.getSetCookie()).toEqual([]);
  }
});

scenario("forwarded address chains", async (s) => {
  const realClient = "198.51.100.10";
  const trustedProxy = "10.0.0.5";
  for (let i = 0; i < 3; i++) {
    const response = await (i % 2 === 0 ? s.a : s.b).request("/ok", {
      headers: {
        "x-forwarded-for": `203.0.113.${20 + i}, ${realClient}, ${trustedProxy}`,
      },
    });
    expect(response.status).toBe(200);
  }
  const blocked = await s.a.request("/ok", {
    headers: {
      "x-forwarded-for": `203.0.113.99, ${realClient}, ${trustedProxy}`,
    },
  });
  expect(blocked.status).toBe(429);
  await expectRateLimitBody(blocked);

  const independent = await s.b.request("/ok", {
    headers: {
      "x-forwarded-for": `203.0.113.100, 198.51.100.11, ${trustedProxy}`,
    },
  });
  expect(independent.status).toBe(200);

  // A malformed hop breaks the chain and falls back to the shared fallback address.
  for (let i = 0; i < 3; i++) {
    const response = await (i % 2 === 0 ? s.a : s.b).request("/ok", {
      headers: {
        "x-forwarded-for": `203.0.113.${40 + i}, not-an-ip, ${trustedProxy}`,
      },
    });
    expect(response.status).toBe(200);
  }
  const fallbackBlocked = await s.b.request("/ok", {
    headers: {
      "x-forwarded-for": `203.0.113.50, also-not-an-ip, ${trustedProxy}`,
    },
  });
  expect(fallbackBlocked.status).toBe(429);

  const rows = await s.db.query<{ key: string; count: number }>(
    'SELECT "key", "count" FROM "rateLimit" ORDER BY "key"',
  );
  const counts = new Map(rows.rows.map((row) => [row.key, Number(row.count)]));
  expect(counts.get(`${realClient}|/ok`)).toBe(3);
  expect(counts.get("198.51.100.11|/ok")).toBe(1);
  expect(counts.get("127.0.0.1|/ok")).toBe(3);
});

it(
  "ignores untrusted forwarded chains without trusted proxies",
  async () => {
    const profile = {
      ...policyProfile,
      id: "policy-untrusted-forwarded",
      options: {
        ...policyProfile.options,
        advanced: {
          ipAddress: {
            trustedProxies: [],
          },
        },
      },
    };
    await runPair(profile, async (s) => {
      for (let i = 0; i < 3; i++) {
        const response = await (i % 2 === 0 ? s.a : s.b).request("/ok", {
          headers: {
            "x-forwarded-for": `203.0.113.${60 + i}, 198.51.100.${20 + i}`,
          },
        });
        expect(response.status).toBe(200);
      }
      const blocked = await s.a.request("/ok", {
        headers: {
          "x-forwarded-for": "203.0.113.99, 198.51.100.99",
        },
      });
      expect(blocked.status).toBe(429);
      await expectRateLimitBody(blocked);
      const rows = await s.db.query<{ key: string; count: number }>(
        'SELECT "key", "count" FROM "rateLimit" ORDER BY "key"',
      );
      expect(rows.rows).toEqual([{ key: "127.0.0.1|/ok", count: 3 }]);
    });
  },
  { timeout: 240_000 },
);

it(
  "uses the no-trusted-ip bucket without colliding with loopback clients in production",
  async () => {
    const profile = {
      ...policyProfile,
      id: "policy-production-fallback",
      nodeEnv: "production" as const,
      options: {
        ...policyProfile.options,
        rateLimit: {
          enabled: true,
          storage: "database" as const,
          window: 10,
          max: 2,
        },
      },
    };
    await runPair(profile, async (s) => {
      // No trusted forwarded header: production fallback is null, so requests
      // share the no-trusted-ip bucket.
      for (let i = 0; i < 2; i++) {
        const response = await s.a.get("/ok");
        expect(response.status).toBe(200);
      }
      // A forwarded chain resolved through the trusted proxy yields a real
      // loopback client bucket distinct from the fallback bucket.
      for (let i = 0; i < 2; i++) {
        const response = await s.b.request("/ok", {
          headers: { "x-forwarded-for": "127.0.0.1, 10.0.0.5" },
        });
        expect(response.status).toBe(200);
      }
      const fallbackBlocked = await s.a.get("/ok");
      expect(fallbackBlocked.status).toBe(429);
      await expectRateLimitBody(fallbackBlocked);
      const loopbackBlocked = await s.b.request("/ok", {
        headers: { "x-forwarded-for": "127.0.0.1, 10.0.0.5" },
      });
      expect(loopbackBlocked.status).toBe(429);
      await expectRateLimitBody(loopbackBlocked);
      const rows = await s.db.query<{ key: string; count: number }>(
        'SELECT "key", "count" FROM "rateLimit" ORDER BY "key"',
      );
      expect(rows.rows).toEqual([
        { key: "127.0.0.1|/ok", count: 2 },
        { key: "no-trusted-ip|/ok", count: 2 },
      ]);
    });
  },
  { timeout: 240_000 },
);

it(
  "applies static custom rate-limit rules",
  async () => {
    const profile = {
      ...policyProfile,
      id: "policy-custom-rule",
      options: {
        ...policyProfile.options,
        rateLimit: {
          enabled: true,
          storage: "database" as const,
          window: 10,
          max: 3,
          customRules: {
            "/ok": { window: 10, max: 1 },
          },
        },
      },
    };
    await runPair(profile, async (s) => {
      const first = await s.a.get("/ok");
      expect(first.status).toBe(200);
      const limited = await s.b.get("/ok");
      expect(limited.status).toBe(429);
      await expectRateLimitBody(limited);
    });
  },
  { timeout: 240_000 },
);

it(
  "resets a shared database limit after the rolling window",
  async () => {
    const profile = {
      ...policyProfile,
      id: "policy-expiry",
      options: {
        ...policyProfile.options,
        rateLimit: {
          enabled: true,
          storage: "database" as const,
          window: 1,
          max: 2,
        },
      },
    };
    await runPair(profile, async (s) => {
      const first = await Promise.all([s.a.get("/ok"), s.b.get("/ok")]);
      expect(statuses(first)).toEqual([200, 200]);
      const blocked = await s.a.get("/ok");
      expect(blocked.status).toBe(429);
      await expectRateLimitBody(blocked);
      await sleep(1200);
      const afterWindow = await s.b.get("/ok");
      expect(afterWindow.status).toBe(200);
      expect(await afterWindow.json()).toEqual({ ok: true });
    });
  },
  { timeout: 240_000 },
);

it(
  "keeps memory limits per process",
  async () => {
    const profile = {
      ...policyProfile,
      id: "policy-memory",
      options: {
        ...policyProfile.options,
        rateLimit: {
          enabled: true,
          storage: "memory" as const,
          window: 10,
          max: 2,
        },
      },
    };
    await runPair(profile, async (s) => {
      const results = await Promise.all([
        s.a.get("/ok"),
        s.a.get("/ok"),
        s.a.get("/ok"),
      ]);
      expect(statuses(results)).toEqual([200, 200, 429]);
      const limited = results.find((result) => result.status === 429);
      await expectRateLimitBody(limited!);
      const other = await s.b.get("/ok");
      expect(other.status).toBe(200);
      expect(await other.json()).toEqual({ ok: true });
    });
  },
  { timeout: 240_000 },
);
