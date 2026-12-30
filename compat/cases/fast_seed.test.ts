import { afterAll, expect, it } from "bun:test";
import { closeDatabaseFixture } from "../harness/database.js";
import {
  canFastSeedProfile,
  FAST_TEST_PASSWORD,
  precomputedScryptHash,
  seedAuthenticatedUser,
} from "../harness/fast-seed.js";
import { runPair } from "../harness/pair.js";
import { adminMappedProfile, adminOptionsProfile } from "../profiles/admin.js";
import { defaultProfile } from "../profiles/default.js";
import { mappingProfile } from "../profiles/mappings.js";

afterAll(async () => {
  await closeDatabaseFixture();
});

it("precomputedScryptHash caches real RFC 7914 scrypt hashes per NFKC password", () => {
  const a = precomputedScryptHash(FAST_TEST_PASSWORD);
  const b = precomputedScryptHash(FAST_TEST_PASSWORD);
  expect(a).toBe(b);
  expect(a).toMatch(/^[0-9a-f]{32}:[0-9a-f]{128}$/);
  expect(canFastSeedProfile(defaultProfile)).toBe(true);
  expect(canFastSeedProfile(mappingProfile("uuid", "renamed"))).toBe(true);
  expect(canFastSeedProfile(mappingProfile("serial", "default"))).toBe(true);
  expect(canFastSeedProfile(adminMappedProfile)).toBe(true);
  expect(canFastSeedProfile(adminOptionsProfile)).toBe(false);
});

it("fast seed verifies session and real scrypt sign-in across pairings", async () => {
  await runPair(defaultProfile, async (s) => {
    const seeded = await seedAuthenticatedUser(s, {
      label: "fast-seed-check",
      emailVerified: true,
    });

    for (const side of [s.a, s.b]) {
      const sessionRes = await side.request("/get-session", {
        method: "GET",
        credentials: "omit",
        headers: {
          origin: s.profile.origin,
          cookie: seeded.cookie,
        },
      });
      expect(sessionRes.status).toBe(200);
      const sessionBody = (await sessionRes.json()) as {
        user: { id: string; email: string; emailVerified: boolean };
        session: { id: string; token: string };
      };
      expect(sessionBody.user.id).toBe(seeded.userId);
      expect(sessionBody.user.email).toBe(seeded.email);
      expect(sessionBody.user.emailVerified).toBe(true);
      expect(sessionBody.session.id).toBe(seeded.sessionId);
      expect(sessionBody.session.token).toBe(seeded.token);
    }

    // Real RFC 7914 scrypt hash verifies natively on live POST /sign-in/email.
    const signIn = await s.b.request("/sign-in/email", {
      method: "POST",
      credentials: "omit",
      headers: {
        "content-type": "application/json",
        origin: s.profile.origin,
      },
      body: JSON.stringify({
        email: seeded.email,
        password: seeded.password,
      }),
    });
    expect(signIn.status).toBe(200);
    const signInBody = (await signIn.json()) as { user: { id: string } };
    expect(signInBody.user.id).toBe(seeded.userId);
  });
});

it("fast seed works on mapped UUID, serial, and admin-mapped profiles", async () => {
  const mappedUuid = mappingProfile("uuid", "renamed");
  const serialDefault = mappingProfile("serial", "default");
  for (const profile of [mappedUuid, serialDefault, adminMappedProfile]) {
    await runPair(profile, async (s) => {
      const seeded = await seedAuthenticatedUser(s, {
        label: `seed-${profile.id}`,
        emailVerified: true,
      });
      const res = await s.b.request("/get-session", {
        method: "GET",
        credentials: "omit",
        headers: {
          origin: s.profile.origin,
          cookie: seeded.cookie,
        },
      });
      expect(res.status).toBe(200);
      const body = (await res.json()) as {
        user: { id: string; email: string; role?: string };
      };
      expect(body.user.id).toBe(seeded.userId);
      expect(body.user.email).toBe(seeded.email);
      if (profile.id === "admin-mapped") {
        expect(body.user.role).toBe("user");
      }
    });
  }
});
