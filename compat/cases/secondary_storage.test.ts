import { afterAll, describe, expect, it } from "bun:test";
import { renderBloodHostConfig } from "../harness/blood.js";
import { closeDatabaseFixture } from "../harness/database.js";
import { runPair, type Side } from "../harness/pair.js";
import {
  closeRedisFixture,
  ensureRedisFixture,
  uniqueRedisKeyPrefix,
  withRedisClient,
} from "../harness/redis.js";
import {
  redisDualStoreProfile,
  redisPreserveInDbProfile,
  redisRateLimitProfile,
  redisSessionsOnlyProfile,
  redisVerificationOnlyProfile,
} from "../profiles/secondary_storage.js";

afterAll(async () => {
  await closeDatabaseFixture();
  await closeRedisFixture();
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
  name: string,
  email: string,
  password: string,
): Promise<{
  response: Response;
  body: { token: string; user: { id: string; name: string; email: string } };
  cookie: string;
}> {
  const response = await side.request("/sign-up/email", {
    method: "POST",
    headers: {
      "content-type": "application/json",
      origin,
    },
    body: JSON.stringify({ name, email, password }),
  });
  const body = (await response.json()) as {
    token: string;
    user: { id: string; name: string; email: string };
  };
  return { response, body, cookie: cookieHeaderFrom(response) };
}

async function signInWith(
  side: Side,
  origin: string,
  email: string,
  password: string,
): Promise<{
  response: Response;
  body: { token: string; user: { id: string } };
  cookie: string;
}> {
  const response = await side.request("/sign-in/email", {
    method: "POST",
    headers: {
      "content-type": "application/json",
      origin,
    },
    body: JSON.stringify({ email, password }),
  });
  const body = (await response.json()) as {
    token: string;
    user: { id: string };
  };
  return { response, body, cookie: cookieHeaderFrom(response) };
}

describe("SecondaryStorage (pure-Blood pkg/redis) cross-host parity", () => {
  it("renders secondary_storage TOML and session/rateLimit flags cleanly", () => {
    const onlyToml = renderBloodHostConfig(
      redisSessionsOnlyProfile("redis://127.0.0.1:6379/0", "custom-pfx:"),
    );
    expect(onlyToml).toContain("[auth.secondary_storage]");
    expect(onlyToml).toContain("enabled = true");
    expect(onlyToml).toContain('kind = "redis"');
    expect(onlyToml).toContain('url_env = "REDIS_URL"');
    expect(onlyToml).toContain('key_prefix = "custom-pfx:"');
    expect(onlyToml).toContain("session_store_in_database = false");
    expect(onlyToml).toContain("session_preserve_in_database = false");
    // Must never embed raw URLs in TOML.
    expect(onlyToml).not.toContain("127.0.0.1:6379");

    const preserveToml = renderBloodHostConfig(
      redisPreserveInDbProfile("redis://127.0.0.1:6379/0", "better-auth:"),
    );
    expect(preserveToml).toContain("session_store_in_database = true");
    expect(preserveToml).toContain("session_preserve_in_database = true");

    const rlToml = renderBloodHostConfig(
      redisRateLimitProfile("redis://127.0.0.1:6379/0", "better-auth:"),
    );
    expect(rlToml).toContain('rate_limit_storage = "secondary-storage"');
  });

  it("stores sessions exclusively in Redis when storeSessionInDatabase is false and shares them across Better Auth and Blood", async () => {
    const redis = await ensureRedisFixture();
    const profile = redisSessionsOnlyProfile(
      redis.url,
      uniqueRedisKeyPrefix("sessions_only"),
    );

    await runPair(profile, async (s) => {
      const keyPrefix = s.profile.secondaryStorage!.keyPrefix!;
      const created = await signUpWith(
        s.a,
        s.profile.origin,
        "Redis Only User",
        "redis-only@example.com",
        "StrongPass123!",
      );
      expect(created.response.status).toBe(200);
      expect(created.body.token.length).toBeGreaterThan(10);

      // PostgreSQL session table must stay empty when storeSessionInDatabase is false.
      const dbRows = await s.db.query<{ count: string }>(
        'SELECT count(*)::text AS count FROM "session"',
      );
      expect(Number(dbRows.rows[0]?.count ?? "0")).toBe(0);

      // Redis must hold both `<prefix><token>` and `<prefix>active-sessions-<userId>`.
      await withRedisClient(redis.url, async (client) => {
        const rawSession = await client.get(`${keyPrefix}${created.body.token}`);
        expect(rawSession).not.toBeNull();
        const parsed = JSON.parse(rawSession!) as {
          session: { token: string; userId: string };
          user: { id: string; name: string };
        };
        expect(parsed.session.token).toBe(created.body.token);
        expect(parsed.session.userId).toBe(created.body.user.id);
        expect(parsed.user.name).toBe("Redis Only User");

        const activeRaw = await client.get(
          `${keyPrefix}active-sessions-${created.body.user.id}`,
        );
        expect(activeRaw).not.toBeNull();
        expect(activeRaw!).toContain(created.body.token);
      });

      // Opposite host reads the exact Redis session and lists it.
      const getRes = await s.b.request("/get-session", {
        method: "GET",
        headers: { cookie: created.cookie },
      });
      expect(getRes.status).toBe(200);
      const getBody = (await getRes.json()) as {
        session: { token: string; userId: string };
        user: { id: string; name: string };
      };
      expect(getBody.session.token).toBe(created.body.token);
      expect(getBody.user.name).toBe("Redis Only User");

      const listRes = await s.b.request("/list-sessions", {
        method: "GET",
        headers: { cookie: created.cookie },
      });
      expect(listRes.status).toBe(200);
      const listBody = (await listRes.json()) as Array<{ token: string }>;
      expect(listBody.map((item) => item.token)).toContain(created.body.token);

      // Updating user profile propagates into the cached Redis session.
      const updateRes = await s.b.request("/update-user", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: s.profile.origin,
          cookie: created.cookie,
        },
        body: JSON.stringify({ name: "Redis Updated Name" }),
      });
      expect(updateRes.status).toBe(200);

      const afterUpdateRes = await s.a.request("/get-session", {
        method: "GET",
        headers: { cookie: created.cookie },
      });
      expect(afterUpdateRes.status).toBe(200);
      const afterUpdateBody = (await afterUpdateRes.json()) as {
        user: { name: string };
      };
      expect(afterUpdateBody.user.name).toBe("Redis Updated Name");

      // Sign out on opposite host deletes the Redis token and invalidates the session.
      const signOutRes = await s.b.request("/sign-out", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: s.profile.origin,
          cookie: created.cookie,
        },
        body: "{}",
      });
      expect(signOutRes.status).toBe(200);

      await withRedisClient(redis.url, async (client) => {
        expect(
          await client.get(`${keyPrefix}${created.body.token}`),
        ).toBeNull();
      });

      const afterOutRes = await s.a.request("/get-session", {
        method: "GET",
        headers: { cookie: created.cookie },
      });
      expect(afterOutRes.status).toBe(200);
      expect(await afterOutRes.json()).toBeNull();
    });
  });

  it("mirrors to PostgreSQL and falls back on Redis eviction when storeSessionInDatabase is true", async () => {
    const redis = await ensureRedisFixture();
    const profile = redisDualStoreProfile(
      redis.url,
      uniqueRedisKeyPrefix("dual_store"),
    );

    await runPair(profile, async (s) => {
      const keyPrefix = s.profile.secondaryStorage!.keyPrefix!;
      const created = await signUpWith(
        s.a,
        s.profile.origin,
        "Dual Store User",
        "dual-store@example.com",
        "StrongPass123!",
      );
      expect(created.response.status).toBe(200);

      // Written to BOTH PostgreSQL and Redis.
      const dbRows = await s.db.query<{ count: string }>(
        'SELECT count(*)::text AS count FROM "session" WHERE "token" = $1',
        [created.body.token],
      );
      expect(Number(dbRows.rows[0]?.count ?? "0")).toBe(1);

      await withRedisClient(redis.url, async (client) => {
        expect(
          await client.get(`${keyPrefix}${created.body.token}`),
        ).not.toBeNull();
        // Simulate Redis eviction of the session key.
        await client.del(`${keyPrefix}${created.body.token}`);
      });

      // Opposite host falls back to PostgreSQL when preserveSessionInDatabase is false.
      const fallbackRes = await s.b.request("/get-session", {
        method: "GET",
        headers: { cookie: created.cookie },
      });
      expect(fallbackRes.status).toBe(200);
      const fallbackBody = (await fallbackRes.json()) as {
        session: { token: string };
      };
      expect(fallbackBody.session.token).toBe(created.body.token);

      // Sign out deletes from BOTH Redis and PostgreSQL.
      const outRes = await s.b.request("/sign-out", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: s.profile.origin,
          cookie: created.cookie,
        },
        body: "{}",
      });
      expect(outRes.status).toBe(200);

      const afterDbRows = await s.db.query<{ count: string }>(
        'SELECT count(*)::text AS count FROM "session" WHERE "token" = $1',
        [created.body.token],
      );
      expect(Number(afterDbRows.rows[0]?.count ?? "0")).toBe(0);
    });
  });

  it("preserves expired audit rows in PostgreSQL without reviving revoked sessions when preserveSessionInDatabase is true", async () => {
    const redis = await ensureRedisFixture();
    const profile = redisPreserveInDbProfile(
      redis.url,
      uniqueRedisKeyPrefix("preserve_db"),
    );

    await runPair(profile, async (s) => {
      const keyPrefix = s.profile.secondaryStorage!.keyPrefix!;
      const created = await signUpWith(
        s.a,
        s.profile.origin,
        "Preserve User",
        "preserve-db@example.com",
        "StrongPass123!",
      );
      expect(created.response.status).toBe(200);

      const outRes = await s.b.request("/sign-out", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: s.profile.origin,
          cookie: created.cookie,
        },
        body: "{}",
      });
      expect(outRes.status).toBe(200);

      // Removed from Redis...
      await withRedisClient(redis.url, async (client) => {
        expect(
          await client.get(`${keyPrefix}${created.body.token}`),
        ).toBeNull();
      });

      // ...preserved in PostgreSQL with expiresAt <= now...
      const preservedRows = await s.db.query<{ expired: boolean }>(
        'SELECT ("expiresAt" <= now() + interval \'2 seconds\') AS expired FROM "session" WHERE "token" = $1',
        [created.body.token],
      );
      expect(preservedRows.rows.length).toBe(1);
      expect(preservedRows.rows[0]?.expired).toBe(true);

      // ...and get-session must return null on both hosts (never revive preserved row).
      const afterA = await s.a.request("/get-session", {
        method: "GET",
        headers: { cookie: created.cookie },
      });
      expect(afterA.status).toBe(200);
      expect(await afterA.json()).toBeNull();

      const afterB = await s.b.request("/get-session", {
        method: "GET",
        headers: { cookie: created.cookie },
      });
      expect(afterB.status).toBe(200);
      expect(await afterB.json()).toBeNull();
    });
  });

  it("enforces bulk revocation cutoff (revoked-sessions-before-<userId>) across hosts", async () => {
    const redis = await ensureRedisFixture();
    const profile = redisSessionsOnlyProfile(
      redis.url,
      uniqueRedisKeyPrefix("bulk_revoke"),
    );

    await runPair(profile, async (s) => {
      const keyPrefix = s.profile.secondaryStorage!.keyPrefix!;
      const s1 = await signUpWith(
        s.a,
        s.profile.origin,
        "Revoke User",
        "bulk-revoke@example.com",
        "StrongPass123!",
      );
      expect(s1.response.status).toBe(200);

      const s2 = await signInWith(
        s.b,
        s.profile.origin,
        "bulk-revoke@example.com",
        "StrongPass123!",
      );
      expect(s2.response.status).toBe(200);

      const revokeRes = await s.a.request("/revoke-sessions", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: s.profile.origin,
          cookie: s1.cookie,
        },
        body: "{}",
      });
      expect(revokeRes.status).toBe(200);

      await withRedisClient(redis.url, async (client) => {
        const cutoff = await client.get(
          `${keyPrefix}revoked-sessions-before-${s1.body.user.id}`,
        );
        expect(cutoff).not.toBeNull();
        expect(Number(cutoff)).toBeGreaterThan(0);
      });

      for (const cookie of [s1.cookie, s2.cookie]) {
        const res = await s.b.request("/get-session", {
          method: "GET",
          headers: { cookie },
        });
        expect(res.status).toBe(200);
        expect(await res.json()).toBeNull();
      }
    });
  });

  it("shares fixed-window secondary-storage rate-limit counters across Better Auth and Blood", async () => {
    const redis = await ensureRedisFixture();
    const profile = redisRateLimitProfile(
      redis.url,
      uniqueRedisKeyPrefix("rate_limit"),
    );

    await runPair(profile, async (s) => {
      const keyPrefix = s.profile.secondaryStorage!.keyPrefix!;
      const ip = "203.0.113.42";
      const headers = { "x-forwarded-for": ip };

      // Alternate across both hosts against the same shared Redis counter (max = 3).
      const r1 = await s.a.request("/ok", { method: "GET", headers });
      const r2 = await s.b.request("/ok", { method: "GET", headers });
      const r3 = await s.a.request("/ok", { method: "GET", headers });
      const r4 = await s.b.request("/ok", { method: "GET", headers });

      expect([r1.status, r2.status, r3.status, r4.status]).toEqual([
        200, 200, 200, 429,
      ]);
      expect(Number(r4.headers.get("x-retry-after"))).toBe(60);

      await withRedisClient(redis.url, async (client) => {
        const raw = await client.get(`${keyPrefix}${ip}|/ok`);
        expect(Number(raw)).toBe(4);
      });
    });
  });

  it("stores and atomically consumes verification records in Redis via getAndDelete when verification.storeInDatabase is false", async () => {
    const redis = await ensureRedisFixture();
    const profile = redisVerificationOnlyProfile(
      redis.url,
      uniqueRedisKeyPrefix("verif_getdel"),
    );

    await runPair(profile, async (s) => {
      const keyPrefix = s.profile.secondaryStorage!.keyPrefix!;
      const id = `redis-verif-${Date.now()}`;
      const identifier = `redis-claim-${Date.now()}`;
      const value = "single-use-secret-payload";
      const nowIso = new Date().toISOString();
      const expiresAt = new Date(Date.now() + 60_000).toISOString();

      const created = (await s.a.direct("saveVerification", {
        id,
        identifier,
        value,
        expiresAt,
        createdAt: nowIso,
        updatedAt: nowIso,
      })) as { id: string; expiresAt: string } | null;
      expect(created?.id).toBe(id);

      // Zero rows in PostgreSQL verification table; entry lives in Redis under `verification:<id>`.
      const dbRows = await s.db.query<{ count: string }>(
        'SELECT count(*)::text AS count FROM "verification"',
      );
      expect(Number(dbRows.rows[0]?.count ?? "0")).toBe(0);

      await withRedisClient(redis.url, async (client) => {
        const raw = await client.get(`${keyPrefix}verification:${identifier}`);
        expect(raw).not.toBeNull();
        expect(raw!).toContain(value);
      });

      // Opposite host finds it, then atomically consumes it once via `getAndDelete`.
      const found = (await s.b.direct("findVerification", {
        identifier,
      })) as { id: string } | null;
      expect(found?.id).toBe(id);

      const consumed1 = (await s.b.direct("consumeVerification", {
        identifier,
      })) as { id: string } | null;
      expect(consumed1?.id).toBe(id);

      // Second consume must return null (atomic single-use).
      const consumed2 = (await s.a.direct("consumeVerification", {
        identifier,
      })) as { id: string } | null;
      expect(consumed2).toBeNull();
    });
  });
});
