import { afterAll, describe, expect, it } from "bun:test";
import { closeDatabaseFixture } from "../harness/database.js";
import { runPair } from "../harness/pair.js";
import type { Profile } from "../harness/profile.js";
import { defaultProfile } from "../profiles/default.js";

afterAll(async () => {
  await closeDatabaseFixture();
});

function fvProfile(
  id: string,
  extraOptions: Record<string, unknown>,
  extraProfile: Partial<Profile> = {},
): Profile {
  return {
    ...defaultProfile,
    ...extraProfile,
    id,
    schema: "public",
    options: {
      ...defaultProfile.options,
      ...extraOptions,
    },
  };
}

describe("formal verification Z3 counterexample parity (bloody-auth vs better-auth v1.7.31)", () => {
  it("Z3-1A: disableOriginCheck=true with explicit disableCSRFCheck=false still blocks cross-site navigation login", async () => {
    const profile = fvProfile("fv-csrf-explicit-false", {
      advanced: {
        disableOriginCheck: true,
        disableCSRFCheck: false,
      },
    });
    await runPair(profile, async (s) => {
      const res = await s.a.request("/sign-in/email", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "sec-fetch-site": "cross-site",
          "sec-fetch-mode": "navigate",
        },
        body: JSON.stringify({
          email: "fv-csrf@example.test",
          password: "fv-password-1234",
        }),
      });
      expect(res.status).toBe(403);
      const body = (await res.json()) as { code?: string };
      expect(body.code).toBe("CROSS_SITE_NAVIGATION_LOGIN_BLOCKED");
    });
  });

  it("Z3-1B & Z3-2B: dynamic baseURL rejects static http://127.0.0.1 and non-IPv4 127.evil.com loopback spoofing", async () => {
    const profile = fvProfile(
      "fv-dynamic-baseurl-origin-strict",
      {
        advanced: {
          disableOriginCheck: false,
          disableCSRFCheck: false,
          trustedProxyHeaders: true,
        },
      },
      {
        dynamicBaseURL: {
          allowedHosts: ["tenant.example.test", "127.evil.test"],
          fallback: "https://fallback.example.test",
          protocol: "https",
        },
      },
    );
    await runPair(profile, async (s) => {
      // Static default http://127.0.0.1 must NOT be implicitly trusted when
      // allowedHosts only permits tenant.example.test / 127.evil.test.
      const res127 = await s.a.request("/sign-in/email", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-forwarded-host": "tenant.example.test",
          origin: "http://127.0.0.1",
          cookie: "better-auth.session_token=dummy",
        },
        body: JSON.stringify({
          email: "fv-dyn@example.test",
          password: "fv-password-1234",
        }),
      });
      expect(res127.status).toBe(403);
      const body127 = (await res127.json()) as { code?: string };
      expect(body127.code).toBe("INVALID_ORIGIN");

      // "127.evil.test" is NOT a loopback IPv4 address so under protocol="auto"
      // it resolves to https://127.evil.test and MUST reject http://127.evil.test!
      const resEvil = await s.b.request("/sign-in/email", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-forwarded-host": "127.evil.test",
          origin: "http://127.evil.test",
          cookie: "better-auth.session_token=dummy",
        },
        body: JSON.stringify({
          email: "fv-dyn@example.test",
          password: "fv-password-1234",
        }),
      });
      expect(resEvil.status).toBe(403);
      const bodyEvil = (await resEvil.json()) as { code?: string };
      expect(bodyEvil.code).toBe("INVALID_ORIGIN");
    });
  });

  it("Z3-2A/2C/2D: host-only wildcard userinfo '@' bypass, inline '**' crossing '/', and backslash '\\' are rejected on callbackURL", async () => {
    const profile = fvProfile("fv-wildcard-origin-hardening", {
      trustedOrigins: ["trusted.test*", "myapp://host/a**b", "https://*.example.test"],
      advanced: {
        disableOriginCheck: false,
        disableCSRFCheck: false,
      },
    });
    await runPair(profile, async (s) => {
      const attacks = [
        "myapp://trusted.test@evil.test/cb",
        "blob:https://a.example.test/uuid",
        "myapp://host/a/evil/b",
        "myapp://host/a\\b",
        "https://trusted.test:notaport/evil",
        "http://trusted.test:99999/evil",
      ];
      for (const callbackURL of attacks) {
        const res = await s.a.request("/sign-in/email", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            origin: s.profile.origin,
          },
          body: JSON.stringify({
            email: "fv-wc@example.test",
            password: "fv-password-1234",
            callbackURL,
          }),
        });
        expect(res.status).toBe(403);
        const body = (await res.json()) as { code?: string };
        expect(body.code).toBe("INVALID_CALLBACK_URL");
      }
    });
  });

  it("Z3-12D: malformed stored password hash returns 401 INVALID_EMAIL_OR_PASSWORD (not 500) and Unicode email validation parity", async () => {
    const profile = fvProfile("fv-unicode-email-and-hash", {
      advanced: {
        disableOriginCheck: false,
        disableCSRFCheck: false,
      },
    });
    await runPair(profile, async (s) => {
      // Upstream Zod email validation rejects non-ASCII local-part on credential sign-in.
      const nonAscii = await s.a.request("/sign-in/email", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: s.profile.origin,
        },
        body: JSON.stringify({
          email: "ÜSER@example.test",
          password: "fv-password-1234",
        }),
      });
      expect(nonAscii.status).toBe(400);
      const nonAsciiBody = (await nonAscii.json()) as { code?: string };
      expect(nonAsciiBody.code).toBe("INVALID_EMAIL");

      const signUp = await s.a.request("/sign-up/email", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: s.profile.origin,
        },
        body: JSON.stringify({
          name: "Hash Test User",
          email: "Malformed-Hash@example.test",
          password: "fv-password-1234",
        }),
      });
      expect(signUp.status).toBe(200);
      const created = (await signUp.json()) as { user?: { id?: string; email?: string } };
      expect(created.user?.email).toBe("malformed-hash@example.test");

      // Corrupt stored password hash in DB -> must return 401 INVALID_EMAIL_OR_PASSWORD, not 500!
      await s.db.query(
        'UPDATE "account" SET "password" = $1 WHERE "userId" = $2 AND "providerId" = $3',
        ["deadbeef:00112233", created.user!.id, "credential"],
      );
      const badHash = await s.b.request("/sign-in/email", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: s.profile.origin,
        },
        body: JSON.stringify({
          email: "malformed-hash@example.test",
          password: "fv-password-1234",
        }),
      });
      expect(badHash.status).toBe(401);
      const errBody = (await badHash.json()) as { code?: string };
      expect(errBody.code).toBe("INVALID_EMAIL_OR_PASSWORD");
    });
  });
});
